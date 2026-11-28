package httpproxy

import (
	"encoding/binary"
	"io"

	"vpnproxy/internal/audit"
	"vpnproxy/internal/safe"
)

const (
	// sseSampleMax 는 event stream 을 로그로 남기는 양의 상한입니다. 스트림은 몇 시간씩
	// 이어질 수 있으므로, 샘플링은 순환하지 않고 상한에서 멈춥니다.
	sseSampleMax = 4096
	// wsMaxFrames 는 WebSocket 의 방향마다 로그로 남기는 프레임 수의 상한입니다.
	wsMaxFrames = 64
	// wsSampleMax 는 프레임마다 로그로 남기는 페이로드의 상한입니다.
	wsSampleMax = 256
	// wsMaxFrameLen 은 터무니없는 길이를 거부합니다. 그런 길이는 스트림이 파서가 생각하는
	// 것과 다르다는 뜻입니다.
	wsMaxFrameLen = 1 << 40
)

// reqTag 는 한 HTTP 요청에 딸린 감사 레코드의 공통 키입니다. proto 는 "http" 또는 "http3" 입니다.
type reqTag struct {
	proto, src, host, path, dst string
}

// log 는 공통 키(src·host·path·dst) 뒤에 kv 를 붙여 감사 레코드 하나를 남깁니다.
func (t reqTag) log(event string, kv ...any) {
	audit.Log(t.proto, event, append([]any{"src", t.src, "host", t.host, "path", t.path, "dst", t.dst}, kv...)...)
}

// sseTap 은 event-stream 데이터가 지나가는 대로 로그로 남깁니다. 스트림에는 기다릴 만한
// "끝"이 없으므로 읽을 때마다 즉시 로그로 남기며, 클라이언트에게 가는 것은 아무것도
// 붙잡아 두지 않습니다.
type sseTap struct {
	io.ReadCloser
	tag  reqTag
	left int
}

func newSSETap(rc io.ReadCloser, tag reqTag) *sseTap {
	return &sseTap{ReadCloser: rc, tag: tag, left: sseSampleMax}
}

func (t *sseTap) Read(p []byte) (int, error) {
	n, err := t.ReadCloser.Read(p)
	if n > 0 && t.left > 0 {
		chunk := p[:n]
		if len(chunk) > t.left {
			chunk = chunk[:t.left]
		}
		t.left -= len(chunk)
		t.tag.log("sse-data", "sample", redactCreds(string(chunk)))
	}
	return n, err
}

// wsTap 은 역프록시가 터널링하는 업그레이드된 연결 위에 놓여 양방향으로 오가는 프레임을
// 로그로 남깁니다. 바이트를 읽기만 하며, 릴레이는 이것에 의존하지 않습니다.
type wsTap struct {
	io.ReadWriteCloser
	s2c, c2s *wsFrameLog
}

func newWSTap(rwc io.ReadWriteCloser, tag reqTag) *wsTap {
	return &wsTap{
		ReadWriteCloser: rwc,
		s2c:             &wsFrameLog{tag: tag, dir: "s2c"},
		c2s:             &wsFrameLog{tag: tag, dir: "c2s"},
	}
}

func (t *wsTap) Read(p []byte) (int, error) {
	n, err := t.ReadWriteCloser.Read(p)
	t.s2c.feed(p[:n])
	return n, err
}

func (t *wsTap) Write(p []byte) (int, error) {
	t.c2s.feed(p)
	return t.ReadWriteCloser.Write(p)
}

// wsFrameLog 는 데이터 프레임을 로그로 남기는 증분(incremental) RFC 6455 프레임
// 파서입니다. 방향마다 하나씩 따로 두며, 각각 고루틴 하나가 사용합니다.
type wsFrameLog struct {
	tag reqTag
	dir string

	hdr       []byte
	inPayload bool
	opcode    byte
	rsv1      bool
	masked    bool
	mask      [4]byte
	length    uint64
	pos       uint64
	sample    []byte
	frames    int
	stopped   bool
}

func (l *wsFrameLog) feed(p []byte) {
	// 이 파서는 ReverseProxy 가 업그레이드 뒤에 띄우는 복사 고루틴에서 돕니다. 그 고루틴은
	// 표준 라이브러리가 recover 하지 않으므로, 여기서 panic 을 멈추고 로깅만 끕니다. 관찰은
	// 실패해도 릴레이는 계속되어야 합니다.
	defer safe.Recover("websocket frame log", func() { l.stopped = true })
	for len(p) > 0 && !l.stopped {
		if l.inPayload {
			p = l.payload(p)
			continue
		}
		l.hdr = append(l.hdr, p[0])
		p = p[1:]
		l.parseHeader()
	}
}

// parseHeader 는 헤더가 완성되면 프레임을 시작합니다.
func (l *wsFrameLog) parseHeader() {
	if len(l.hdr) < 2 {
		return
	}
	lenField := l.hdr[1] & 0x7f
	masked := l.hdr[1]&0x80 != 0
	need := 2
	switch lenField {
	case 126:
		need += 2
	case 127:
		need += 8
	}
	if masked {
		need += 4
	}
	if len(l.hdr) < need {
		return
	}

	var length uint64
	off := 2
	switch lenField {
	case 126:
		length = uint64(binary.BigEndian.Uint16(l.hdr[off:]))
		off += 2
	case 127:
		length = binary.BigEndian.Uint64(l.hdr[off:])
		off += 8
	default:
		length = uint64(lenField)
	}
	if length > wsMaxFrameLen {
		l.stopped = true
		return
	}
	l.opcode = l.hdr[0] & 0x0f
	l.rsv1 = l.hdr[0]&0x40 != 0
	l.masked = masked
	if masked {
		copy(l.mask[:], l.hdr[off:])
	}
	l.length, l.pos = length, 0
	l.sample = l.sample[:0]
	l.hdr = l.hdr[:0]
	l.inPayload = true
	if length == 0 {
		l.finish()
	}
}

func (l *wsFrameLog) payload(p []byte) []byte {
	n := len(p)
	if left := l.length - l.pos; uint64(n) > left {
		n = int(left)
	}
	for i := 0; i < n && len(l.sample) < wsSampleMax; i++ {
		c := p[i]
		if l.masked {
			c ^= l.mask[(l.pos+uint64(i))%4]
		}
		l.sample = append(l.sample, c)
	}
	l.pos += uint64(n)
	if l.pos == l.length {
		l.finish()
	}
	return p[n:]
}

func (l *wsFrameLog) finish() {
	l.inPayload = false
	var kind string
	switch l.opcode {
	case 0:
		kind = "continuation"
	case 1:
		kind = "text"
	case 2:
		kind = "binary"
	default:
		return // 제어 프레임: close, ping, pong
	}
	kv := []any{"dir", l.dir, "kind", kind, "len", l.length}
	switch {
	case l.rsv1:
		kv = append(kv, "compressed", true)
	case kind != "binary":
		kv = append(kv, "sample", redactCreds(string(l.sample)))
	}
	l.tag.log("ws-frame", kv...)
	if l.frames++; l.frames >= wsMaxFrames {
		l.stopped = true
		l.tag.log("ws-frames-truncated", "dir", l.dir)
	}
}

// streamReplacer 는 응답 본문이 스트리밍되는 동안 리터럴 치환을 적용하고, 변환된
// 바이트를 즉시 플러시하며 본문 전체를 절대 버퍼링하지 않습니다. event-stream(SSE)과
// chunked/길이를 알 수 없는 응답에 쓰이므로, 긴 스트림이나 끝없는 스트림도 멈추지
// 않으면서 변조하고 관찰할 수 있습니다. 두 번의 읽기에 걸쳐 있는 매치는 매치의 시작이
// 될 수 있는 꼬리 부분을 다음 읽기로 넘겨서 처리합니다. 정규식 치환은 여기서
// 적용하지 않으며(청크 단위로는 매칭할 수 없음), 호출자가 그것들을 유한한 버퍼링
// 본문용으로 따로 보관합니다.
type streamReplacer struct {
	rc    io.ReadCloser
	subs  [][2][]byte // {search, replace}
	maxS  int         // 가장 긴 검색어(carry 윈도우 계산용)
	carry []byte
	out   []byte // 반환할 준비가 된 변환된 바이트
	err   error  // rc 가 돌려준 마지막 오류(io.EOF 포함)

	event string
	tag   reqTag
	left  int // 남은 샘플 예산
	done  bool
}

func newStreamReplacer(rc io.ReadCloser, subs [][2][]byte, event string, tag reqTag) *streamReplacer {
	maxS := 0
	for _, s := range subs {
		if len(s[0]) > maxS {
			maxS = len(s[0])
		}
	}
	return &streamReplacer{rc: rc, subs: subs, maxS: maxS, event: event, tag: tag, left: sseSampleMax}
}

func (s *streamReplacer) Read(p []byte) (int, error) {
	for len(s.out) == 0 && s.err == nil {
		tmp := make([]byte, 16<<10)
		n, err := s.rc.Read(tmp)
		data := append(s.carry, tmp[:n]...)
		var emit []byte
		emit, s.carry = applyStream(data, s.subs, s.maxS, err != nil)
		if err != nil {
			s.err = err
			emit = append(emit, s.carry...) // 붙잡아 둔 것을 모두 플러시
			s.carry = nil
		}
		s.out = append(s.out, emit...)
		s.sample(emit)
	}
	n := copy(p, s.out)
	s.out = s.out[n:]
	if len(s.out) == 0 && s.err != nil {
		// 업스트림이 중간에 끊긴 오류는 그대로 전달합니다. EOF 로 바꾸면 잘린 응답이 클라이언트에게
		// 완성된 것처럼 보입니다.
		return n, s.err
	}
	return n, nil
}

func (s *streamReplacer) Close() error { return s.rc.Close() }

func (s *streamReplacer) sample(b []byte) {
	if s.done || s.left <= 0 || len(b) == 0 {
		return
	}
	chunk := b
	if len(chunk) > s.left {
		chunk = chunk[:s.left]
	}
	s.left -= len(chunk)
	s.tag.log(s.event, "sample", redactCreds(string(chunk)), "streamed", true)
}

// applyStream 은 data 안의 리터럴 매치를 치환해서, 내보내도 안전한 변환된 앞부분과
// 다음으로 넘길 꼬리 부분을 반환합니다. atEOF 가 아니면 매치의 시작이 될 수 있는 마지막
// maxS-1 바이트를 붙잡아 두어, 여러 번의 읽기에 걸쳐 쪼개진 검색어도 치환되게 합니다.
func applyStream(data []byte, subs [][2][]byte, maxS int, atEOF bool) (out, carry []byte) {
	i := 0
	for i < len(data) {
		if k := matchAt(data, i, subs); k >= 0 {
			out = append(out, subs[k][1]...)
			i += len(subs[k][0])
			continue
		}
		if !atEOF && maxS > 1 && i > len(data)-maxS && couldStartMatch(data[i:], subs) {
			break // 꼬리 부분이 다음 읽기로 이어지는 매치의 시작일 수 있음
		}
		out = append(out, data[i])
		i++
	}
	return out, append([]byte(nil), data[i:]...)
}

func matchAt(data []byte, i int, subs [][2][]byte) int {
	for k, s := range subs {
		if len(s[0]) > 0 && i+len(s[0]) <= len(data) && bytesEqual(data[i:i+len(s[0])], s[0]) {
			return k
		}
	}
	return -1
}

func couldStartMatch(tail []byte, subs [][2][]byte) bool {
	for _, s := range subs {
		if len(tail) < len(s[0]) && len(tail) > 0 && bytesEqual(tail, s[0][:len(tail)]) {
			return true
		}
	}
	return false
}

func bytesEqual(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
