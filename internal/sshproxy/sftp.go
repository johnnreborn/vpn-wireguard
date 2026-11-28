package sshproxy

import (
	"encoding/binary"
	"io"
	"strings"
	"sync"

	"vpnproxy/internal/audit"
)

// SFTP 패킷 타입(RFC draft-ietf-secsh-filexfer).
const (
	fxpInit     = 1
	fxpVersion  = 2
	fxpOpen     = 3
	fxpClose    = 4
	fxpRead     = 5
	fxpWrite    = 6
	fxpLstat    = 7
	fxpRemove   = 13
	fxpMkdir    = 14
	fxpRmdir    = 15
	fxpRealpath = 16
	fxpStat     = 17
	fxpRename   = 18
	fxpOpendir  = 11
	fxpSetstat  = 9
	fxpSymlink  = 20
	fxpStatus   = 101
	fxpHandle   = 102
	fxpData     = 103
	fxpName     = 104
	fxpExtended = 200

	fxOK               = 0
	fxEOF              = 1
	fxPermissionDenied = 3

	maxSFTPPacket = 1 << 20

	// sftpKeep 은 패킷마다 해석하려고 모으는 앞부분의 상한입니다. 필요한 것은 요청 id, 핸들, 경로와
	// 데이터 길이이고, 파일 데이터 자체는 모으지 않고 건너뜁니다.
	sftpKeep = 64 << 10
	// maxSFTPFrame 을 넘는 길이는 스트림이 SFTP 가 아니거나 동기가 어긋났다는 뜻입니다.
	maxSFTPFrame = 16 << 20
	// maxSFTPHandles 와 maxSFTPPending 은 세션 하나가 추적하는 열린 파일과 응답을 기다리는 요청의
	// 상한입니다. 클라이언트와 서버가 표를 무한히 키울 수 없게 합니다.
	maxSFTPHandles = 1024
	maxSFTPPending = 4096
	maxSFTPHandle  = 256 // 프로토콜이 정한 핸들 길이의 상한
)

// SSH_FXP_OPEN 의 pflags(draft-ietf-secsh-filexfer-02 §6.3). v5 이상의 desired-access 도 하위 두
// 비트(READ_DATA, WRITE_DATA)의 뜻이 같아서 읽기/쓰기 구분은 버전과 상관없이 맞습니다.
var openFlagNames = []struct {
	bit  uint32
	name string
}{
	{0x01, "read"}, {0x02, "write"}, {0x04, "append"}, {0x08, "creat"}, {0x10, "trunc"}, {0x20, "excl"},
}

// openAccess 는 pflags 를 감사용 방향(read 는 다운로드, write 는 업로드)과 플래그 이름 목록으로
// 바꿉니다.
func openAccess(pflags uint32) (access, flags string) {
	var names []string
	for _, f := range openFlagNames {
		if pflags&f.bit != 0 {
			names = append(names, f.name)
		}
	}
	switch pflags & 0x03 {
	case 0x01:
		access = "read"
	case 0x02:
		access = "write"
	case 0x03:
		access = "read-write"
	default:
		access = "none"
	}
	return access, strings.Join(names, ",")
}

// sftpFramer 는 SFTP 스트림을 패킷 단위로 나눕니다. 패킷의 앞부분(sftpKeep)만 모으고 나머지는
// 건너뛰므로, 큰 READ/WRITE 데이터가 메모리를 늘리거나 동기를 깨지 않습니다.
type sftpFramer struct {
	buf    []byte // 길이 4바이트와 모으는 중인 앞부분
	skip   uint32 // 건너뛸 남은 바이트
	broken bool
}

// feed 는 p 를 소비하며 완성된 패킷마다 emit(타입, 타입 뒤의 앞부분)을 부릅니다.
func (f *sftpFramer) feed(p []byte, emit func(typ byte, body []byte)) {
	for len(p) > 0 && !f.broken {
		if f.skip > 0 {
			n := min(int(f.skip), len(p))
			f.skip -= uint32(n)
			p = p[n:]
			continue
		}
		if len(f.buf) < 4 {
			n := min(4-len(f.buf), len(p))
			f.buf = append(f.buf, p[:n]...)
			p = p[n:]
			if len(f.buf) < 4 {
				return
			}
		}
		length := binary.BigEndian.Uint32(f.buf[:4])
		if length == 0 || length > maxSFTPFrame {
			f.broken, f.buf = true, nil // 동기 어긋남. 이 방향의 파싱을 중단합니다
			return
		}
		keep := min(int(length), sftpKeep)
		n := min(4+keep-len(f.buf), len(p))
		f.buf = append(f.buf, p[:n]...)
		p = p[n:]
		if len(f.buf) < 4+keep {
			return
		}
		emit(f.buf[4], f.buf[5:])
		f.skip = length - uint32(keep)
		f.buf = f.buf[:0]
	}
}

// sftpFile 은 열려 있는 파일 핸들 하나의 누적 전송량입니다.
type sftpFile struct {
	path, access  string
	read, written uint64
	incomplete    bool // 상한 때문에 세지 못한 전송이 있음
}

// sftpRequest 는 응답을 기다리는 요청입니다.
type sftpRequest struct {
	typ          byte
	path, access string // open
	handle       string // read, write, close
	n            uint32 // write 의 데이터 길이
}

// sftpSniffer 는 클라이언트->서버 채널 writer 를 감쌉니다. 바이트는 항상 그대로 통과시키면서 SFTP
// 요청과 서버의 응답(observeServer)을 해석해 파일 작업과 전송량을 감사합니다. read·write 는
// 패킷마다 남기지 않고 핸들별로 더해, 파일을 닫을 때(또는 세션이 끝날 때) 한 번 남깁니다.
type sftpSniffer struct {
	w    io.Writer
	peer peer

	requests  sftpFramer // 클라이언트 방향 고루틴만 씁니다
	responses sftpFramer // 서버 방향 고루틴만 씁니다

	mu      sync.Mutex
	files   map[string]*sftpFile
	pending map[uint32]sftpRequest
	done    bool
}

func newSFTPSniffer(w io.Writer, p peer) *sftpSniffer {
	return &sftpSniffer{w: w, peer: p, files: map[string]*sftpFile{}, pending: map[uint32]sftpRequest{}}
}

func (s *sftpSniffer) Write(p []byte) (int, error) {
	// 전달하기 전에 해석합니다. 전달한 뒤라면 서버의 응답이 요청을 기록하기 전에 도착할 수 있습니다.
	s.requests.feed(p, s.handle)
	return s.w.Write(p)
}

// observeServer 는 서버가 클라이언트에게 보내는 바이트를 봅니다(전달은 호출자가 합니다).
func (s *sftpSniffer) observeServer(p []byte) { s.responses.feed(p, s.response) }

// expect 는 응답을 기다리는 요청을 기록합니다. 표가 가득 차면 그 핸들의 전송량이 불완전하다고
// 표시합니다.
func (s *sftpSniffer) expect(id []byte, r sftpRequest) {
	if len(id) < 4 {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.done {
		return
	}
	if len(s.pending) >= maxSFTPPending {
		if f := s.files[r.handle]; f != nil {
			f.incomplete = true
		}
		return
	}
	s.pending[binary.BigEndian.Uint32(id)] = r
}

func (s *sftpSniffer) response(typ byte, body []byte) {
	if (typ != fxpStatus && typ != fxpHandle && typ != fxpData) || len(body) < 4 {
		return
	}
	id, rest := binary.BigEndian.Uint32(body), body[4:]
	var logs []func()
	defer func() {
		for _, l := range logs {
			l() // 로그는 잠금을 푼 뒤에 남깁니다
		}
	}()
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.pending[id]
	if !ok || s.done {
		return
	}
	delete(s.pending, id)
	switch typ {
	case fxpHandle:
		handle, _, ok := readString(rest)
		if !ok || r.typ != fxpOpen || len(handle) > maxSFTPHandle {
			return
		}
		if len(s.files) >= maxSFTPHandles {
			logs = append(logs, func() {
				audit.Log("ssh-sftp", "handle-untracked", s.peer.kv("path", r.path, "reason", "too many open files")...)
			})
			return
		}
		s.files[handle] = &sftpFile{path: r.path, access: r.access}
	case fxpData:
		if f := s.files[r.handle]; f != nil && r.typ == fxpRead && len(rest) >= 4 {
			f.read += uint64(binary.BigEndian.Uint32(rest))
		}
	case fxpStatus:
		if len(rest) < 4 {
			return
		}
		code := binary.BigEndian.Uint32(rest)
		f := s.files[r.handle]
		switch r.typ {
		case fxpOpen:
			if code != fxOK {
				logs = append(logs, func() { audit.Log("ssh-sftp", "open-failed", s.peer.kv("path", r.path, "status", code)...) })
			}
		case fxpWrite:
			if f != nil && code == fxOK {
				f.written += uint64(r.n)
			}
		case fxpClose:
			if f != nil {
				delete(s.files, r.handle)
				logs = append(logs, s.summary(f))
			}
		}
	}
}

// summary 는 핸들 하나의 전송 결과를 남기는 함수를 만듭니다. 값은 지금 복사해 둡니다.
func (s *sftpSniffer) summary(f *sftpFile, extra ...any) func() {
	kv := s.peer.kv("path", f.path, "access", f.access, "bytes_read", f.read, "bytes_written", f.written)
	if f.incomplete {
		kv = append(kv, "bytes_incomplete", true)
	}
	kv = append(kv, extra...)
	return func() { audit.Log("ssh-sftp", "close", kv...) }
}

// finish 는 세션이 끝날 때 아직 닫지 않은 파일의 전송량을 남깁니다.
func (s *sftpSniffer) finish() {
	s.mu.Lock()
	var logs []func()
	if !s.done {
		s.done = true
		for _, f := range s.files {
			logs = append(logs, s.summary(f, "reason", "session ended before close"))
		}
		s.files, s.pending = nil, nil
	}
	s.mu.Unlock()
	for _, l := range logs {
		l()
	}
}

func (s *sftpSniffer) handle(typ byte, body []byte) {
	switch typ {
	case fxpInit:
		audit.Log("ssh-sftp", "init", s.peer.kv()...)
	case fxpOpen:
		// 경로만으로는 다운로드와 업로드를 구분할 수 없으므로 pflags 도 남깁니다.
		if path, rest, ok := readString(afterID(body)); ok {
			kv := s.peer.kv("path", path)
			access := ""
			if len(rest) >= 4 {
				var flags string
				access, flags = openAccess(binary.BigEndian.Uint32(rest))
				kv = append(kv, "access", access, "flags", flags)
			}
			audit.Log("ssh-sftp", "open", kv...)
			s.expect(body, sftpRequest{typ: fxpOpen, path: path, access: access})
		}
	case fxpRead, fxpClose:
		if h, _, ok := readString(afterID(body)); ok && len(h) <= maxSFTPHandle {
			s.expect(body, sftpRequest{typ: typ, handle: h})
		}
	case fxpWrite:
		// id, handle, offset(8), 데이터 길이(4). 데이터 자체는 보지 않습니다.
		if h, rest, ok := readString(afterID(body)); ok && len(h) <= maxSFTPHandle && len(rest) >= 12 {
			s.expect(body, sftpRequest{typ: typ, handle: h, n: binary.BigEndian.Uint32(rest[8:])})
		}
	case fxpOpendir:
		if path, ok := stringAfterID(body); ok {
			audit.Log("ssh-sftp", "opendir", s.peer.kv("path", path)...)
		}
	case fxpRemove:
		if path, ok := stringAfterID(body); ok {
			audit.Log("ssh-sftp", "remove", s.peer.kv("path", path)...)
		}
	case fxpMkdir:
		if path, ok := stringAfterID(body); ok {
			audit.Log("ssh-sftp", "mkdir", s.peer.kv("path", path)...)
		}
	case fxpRmdir:
		if path, ok := stringAfterID(body); ok {
			audit.Log("ssh-sftp", "rmdir", s.peer.kv("path", path)...)
		}
	case fxpSetstat, fxpStat, fxpLstat, fxpRealpath:
		if path, ok := stringAfterID(body); ok {
			audit.Log("ssh-sftp", "stat", s.peer.kv("path", path)...)
		}
	case fxpRename:
		s.logPathPair("rename", afterID(body))
	case fxpSymlink:
		s.logPathPair("symlink", afterID(body))
	case fxpExtended:
		// OpenSSH 클라이언트는 서버가 제공하기만 하면 확장(extension)을 통해 rename 하므로,
		// 위의 평범한 FXP_RENAME 은 원칙이 아니라 예외입니다.
		name, rest, ok := readString(afterID(body))
		if !ok {
			return
		}
		switch name {
		case "posix-rename@openssh.com":
			s.logPathPair("rename", rest)
		case "hardlink@openssh.com":
			s.logPathPair("hardlink", rest)
		default:
			audit.Log("ssh-sftp", "extended", s.peer.kv("name", name)...)
		}
	}
}

func (s *sftpSniffer) logPathPair(event string, b []byte) {
	from, rest, ok := readString(b)
	if !ok {
		return
	}
	if to, _, ok := readString(rest); ok {
		audit.Log("ssh-sftp", event, s.peer.kv("from", from, "to", to)...)
	}
}

// sftpBlocker 는 모든 동작을 정책 메시지로 거부하는 SFTP 서버로서 응답합니다. 버전
// 협상과 경로 정규화(canonicalisation)는 성공시키는데, 클라이언트가 거기서의 실패를
// 치명적으로 취급하기 때문입니다. 그러면 첫 실제 동작에서 메시지가 보입니다. 시도한
// 경로는 여전히 감사합니다.
type sftpBlocker struct {
	client io.Writer
	msg    string
	audit  *sftpSniffer
	acc    []byte
}

func newSFTPBlocker(client io.Writer, msg string, p peer) *sftpBlocker {
	audit := newSFTPSniffer(io.Discard, p)
	audit.done = true // 서버에 닿지 않으므로 응답을 기다리거나 전송량을 세지 않습니다
	return &sftpBlocker{client: client, msg: msg, audit: audit}
}

func (b *sftpBlocker) Write(p []byte) (int, error) {
	b.acc = append(b.acc, p...)
	for {
		if len(b.acc) < 5 {
			return len(p), nil
		}
		length := binary.BigEndian.Uint32(b.acc[:4])
		if length == 0 || length > maxSFTPPacket {
			b.acc = nil
			return len(p), nil
		}
		if len(b.acc) < int(4+length) {
			return len(p), nil
		}
		body := b.acc[4 : 4+length]
		b.acc = b.acc[4+length:]
		b.audit.handle(body[0], body[1:])
		if _, err := b.client.Write(b.respond(body[0], body[1:])); err != nil {
			return 0, err
		}
	}
}

func (b *sftpBlocker) respond(typ byte, body []byte) []byte {
	if typ == fxpInit {
		return sftpPacket(fxpVersion, binary.BigEndian.AppendUint32(nil, 3))
	}
	if len(body) < 4 {
		return sftpPacket(fxpStatus, statusBody(0, b.msg))
	}
	id := binary.BigEndian.Uint32(body[:4])
	if typ == fxpRealpath {
		r := binary.BigEndian.AppendUint32(nil, id)
		r = binary.BigEndian.AppendUint32(r, 1) // 개수
		r = appendSFTPString(r, "/")            // 파일 이름
		r = appendSFTPString(r, "/")            // longname 필드
		r = binary.BigEndian.AppendUint32(r, 0) // attrs: 플래그 없음
		return sftpPacket(fxpName, r)
	}
	return sftpPacket(fxpStatus, statusBody(id, b.msg))
}

func statusBody(id uint32, msg string) []byte {
	r := binary.BigEndian.AppendUint32(nil, id)
	r = binary.BigEndian.AppendUint32(r, fxPermissionDenied)
	r = appendSFTPString(r, msg)
	return appendSFTPString(r, "")
}

func sftpPacket(typ byte, body []byte) []byte {
	out := binary.BigEndian.AppendUint32(nil, uint32(1+len(body)))
	out = append(out, typ)
	return append(out, body...)
}

func appendSFTPString(b []byte, s string) []byte {
	b = binary.BigEndian.AppendUint32(b, uint32(len(s)))
	return append(b, s...)
}

// afterID 는 대부분의 SFTP 요청 본문 앞에 있는 4바이트 요청 id 를 건너뜁니다.
func afterID(body []byte) []byte {
	if len(body) < 4 {
		return nil
	}
	return body[4:]
}

func stringAfterID(body []byte) (string, bool) {
	s, _, ok := readString(afterID(body))
	return s, ok
}

func readString(b []byte) (string, []byte, bool) {
	if len(b) < 4 {
		return "", nil, false
	}
	n := binary.BigEndian.Uint32(b[:4])
	if uint64(n)+4 > uint64(len(b)) {
		return "", nil, false
	}
	return string(b[4 : 4+n]), b[4+n:], true
}
