package sshproxy

import (
	"encoding/binary"
	"io"
	"strings"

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
	fxpName     = 104
	fxpExtended = 200

	fxPermissionDenied = 3

	maxSFTPPacket = 1 << 20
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

// sftpSniffer 는 클라이언트->서버 채널 writer 를 감쌉니다. 바이트는 항상 그대로
// 통과시키면서 SFTP 요청 스트림도 파싱해서 파일 작업(open/remove/rename/mkdir/...)을
// 감사합니다.
type sftpSniffer struct {
	w    io.Writer
	peer peer

	acc []byte // 쌓아 둔, 아직 파싱하지 않은 바이트
}

func newSFTPSniffer(w io.Writer, p peer) *sftpSniffer {
	return &sftpSniffer{w: w, peer: p}
}

func (s *sftpSniffer) Write(p []byte) (int, error) {
	n, err := s.w.Write(p)
	if err == nil {
		s.acc = append(s.acc, p[:n]...)
		s.parse()
		// 패킷 하나가 거대한 경우(예: 큰 WRITE 페이로드)를 대비해 메모리를 제한합니다.
		if len(s.acc) > maxSFTPPacket {
			s.acc = nil
		}
	}
	return n, err
}

func (s *sftpSniffer) parse() {
	for {
		if len(s.acc) < 5 {
			return
		}
		length := binary.BigEndian.Uint32(s.acc[:4])
		if length == 0 || length > maxSFTPPacket {
			s.acc = nil // 동기 어긋남 / 크기 초과. 이 스트림의 파싱을 중단합니다
			return
		}
		if len(s.acc) < int(4+length) {
			return // 패킷의 나머지를 기다립니다
		}
		body := s.acc[4 : 4+length]
		s.acc = s.acc[4+length:]
		s.handle(body[0], body[1:])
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
			if len(rest) >= 4 {
				access, flags := openAccess(binary.BigEndian.Uint32(rest))
				kv = append(kv, "access", access, "flags", flags)
			}
			audit.Log("ssh-sftp", "open", kv...)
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
	return &sftpBlocker{client: client, msg: msg, audit: newSFTPSniffer(io.Discard, p)}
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
