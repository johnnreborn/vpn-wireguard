// Package transparent 는 투명 TCP 가로채기에 쓰는 기본 구성 요소를 구현합니다:
// 앞부분 바이트를 재생하는 연결(prefix-replaying), 먼저 말하는 쪽 탐지(first-speaker),
// ClientHello 미리 읽기(peek), passthrough 용 바이트 splice, 그리고 (Linux 에서)
// REDIRECT 된 소켓의 원 목적지 복원입니다.
package transparent

import (
	"bytes"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"vpnproxy/internal/safe"
	"vpnproxy/internal/tlsmitm"
)

// halfCloseIdle 은 half-close 된 연결이 유휴 상태로 머물 수 있는 시간을 제한합니다.
// 절대적인 제한이 아니라 유휴 제한입니다. 계속 데이터가 오가는 half-close 스트림
// (요청과 FIN 을 보낸 뒤 긴 응답을 읽는 클라이언트)은 절대 끊으면 안 되기 때문입니다.
const halfCloseIdle = 5 * time.Minute

// prefixConn 은 이미 읽은 바이트 조각을 먼저 재생한 뒤 원래 연결에서 이어서 읽습니다.
// bufio 기반 peek 과 달리, 미리 읽는 동안 발동한 읽기 데드라인이 이후의 읽기에 래치된
// 오류를 남길 수 없습니다.
type prefixConn struct {
	net.Conn
	prefix []byte
}

func (p *prefixConn) Read(b []byte) (int, error) {
	if len(p.prefix) > 0 {
		n := copy(b, p.prefix)
		p.prefix = p.prefix[n:]
		return n, nil
	}
	return p.Conn.Read(b)
}

// CloseWrite 는 지원되면 원래 conn 에 half-close 를 전달해서, prefixConn 이 Splice 의
// EOF 전파와도 계속 동작하게 합니다.
func (p *prefixConn) CloseWrite() error {
	if cw, ok := p.Conn.(closeWriter); ok {
		return cw.CloseWrite()
	}
	return nil
}

// NewPrefixConn 은 c 에서 읽기 전에 prefix 를 먼저 내주는 net.Conn 을 반환합니다.
func NewPrefixConn(c net.Conn, prefix []byte) net.Conn {
	return &prefixConn{Conn: c, prefix: prefix}
}

// ReadPrefixUntil 은 done 이 바이트로 판정 가능하다고 알리거나, max 바이트를 읽었거나,
// 상대가 멈출 때까지 c 에서 미리 읽습니다. first 는 첫 바이트를 기다리는 시간을
// 제한하고(0 이면 아예 읽지 않음) rest 는 이후 각 읽기를 제한하므로, 침묵하는 상대와
// 토큰 중간에서 멈춘 상대는 서로 다른 타임아웃을 받습니다. 읽은 바이트와 그것을
// 재생하는 net.Conn 을 반환합니다.
func ReadPrefixUntil(c net.Conn, first, rest time.Duration, max int, done func([]byte) bool) ([]byte, net.Conn) {
	if first <= 0 {
		return nil, &prefixConn{Conn: c}
	}
	buf := make([]byte, 0, 1024)
	tmp := make([]byte, 4096)
	wait := first
	for len(buf) < max {
		room := max - len(buf)
		if room > len(tmp) {
			room = len(tmp)
		}
		_ = c.SetReadDeadline(time.Now().Add(wait))
		n, err := c.Read(tmp[:room])
		if n > 0 {
			buf = append(buf, tmp[:n]...)
			if done(buf) {
				break
			}
			wait = rest
		}
		if err != nil {
			break
		}
	}
	_ = c.SetReadDeadline(time.Time{})
	return buf, &prefixConn{Conn: c, prefix: buf}
}

// Speaker 는 연결의 어느 쪽이 첫 바이트를 보냈는지 나타냅니다.
type Speaker int

const (
	SpeakerNone Speaker = iota // 아무도 바이트를 보내기 전에 한쪽이 끝남
	SpeakerClient
	SpeakerServer
)

// FirstSpeaker 는 클라이언트나 서버가 무언가를 보낼 때까지 시간 제한 없이 기다립니다.
// 그런 다음 먼저 말한 쪽의 바이트로 프로토콜을 분류하므로, 느린 클라이언트가 스니핑
// 타임아웃을 버텨서 가로채기를 피할 수 없고, 서버-우선 프로토콜은 오지 않을 클라이언트
// 바이트를 기다리느라 지연되지 않습니다. 반환되는 두 conn 은 각각에서 읽은 것을 모두
// 재생합니다.
func FirstSpeaker(client, server net.Conn) (who Speaker, cbuf, sbuf []byte, cc, sc net.Conn) {
	type result struct {
		b   []byte
		err error
	}
	read := func(c net.Conn, out chan<- result) {
		// panic 이 나도 결과는 보내서 아래의 대기가 풀리게 합니다(먼저 등록한 defer 가 마지막에 실행).
		res := result{err: io.ErrUnexpectedEOF}
		defer func() { out <- res }()
		defer safe.Recover("first-speaker read", func() { _ = client.Close() }, func() { _ = server.Close() })
		buf := make([]byte, 4096)
		n, err := c.Read(buf)
		res = result{buf[:n], err}
	}
	cch, sch := make(chan result, 1), make(chan result, 1)
	go read(client, cch)
	go read(server, sch)

	var cr, sr result
	select {
	case cr = <-cch:
		who = SpeakerClient
		_ = server.SetReadDeadline(time.Now())
		sr = <-sch
	case sr = <-sch:
		who = SpeakerServer
		_ = client.SetReadDeadline(time.Now())
		cr = <-cch
	}
	_ = client.SetReadDeadline(time.Time{})
	_ = server.SetReadDeadline(time.Time{})

	// 먼저 반환한 쪽은 데이터가 아니라 EOF 를 반환했을 수 있습니다.
	switch {
	case who == SpeakerClient && len(cr.b) == 0 && len(sr.b) > 0:
		who = SpeakerServer
	case who == SpeakerServer && len(sr.b) == 0 && len(cr.b) > 0:
		who = SpeakerClient
	case len(cr.b) == 0 && len(sr.b) == 0:
		who = SpeakerNone
	}
	return who, cr.b, sr.b, &prefixConn{Conn: client, prefix: cr.b}, &prefixConn{Conn: server, prefix: sr.b}
}

// recordingConn 은 자신을 통해 읽은 모든 것을 기록하고 쓰기는 삼켜 버립니다. 그래서
// 표준 TLS 스택이 상대에게 아무것도 보이지 않은 채 ClientHello 를 파싱할 수 있습니다.
type recordingConn struct {
	net.Conn
	buf bytes.Buffer
}

func (r *recordingConn) Read(b []byte) (int, error) {
	n, err := r.Conn.Read(b)
	r.buf.Write(b[:n])
	return n, err
}
func (r *recordingConn) Write(b []byte) (int, error) { return len(b), nil }
func (r *recordingConn) Close() error                { return nil }

var errHelloCaptured = errors.New("client hello captured")

// PeekHello 는 c 의 TLS ClientHello 를 반환하고, 읽은 모든 바이트를 재생하는 conn 도 함께
// 반환합니다. 그래서 플로우를 종단하기로 확정하기 전에 가로챌지 우회할지 결정할 수 있습니다.
// 파싱할 수 없는 hello 는 nil 이며, 바이트는 그래도 재생됩니다. 반환한 hello 의
// SupportsCertificate 는 프록시가 클라이언트에게 쓰는 버전 하한(1.0)과 호환 스위트로 판정합니다.
func PeekHello(c net.Conn, timeout time.Duration) (*tls.ClientHelloInfo, net.Conn) {
	rec := &recordingConn{Conn: c}
	var hello *tls.ClientHelloInfo
	_ = c.SetReadDeadline(time.Now().Add(timeout))
	_ = tls.Server(rec, &tls.Config{
		MinVersion:   tls.VersionTLS10,
		CipherSuites: tlsmitm.CompatCipherSuites(),
		GetConfigForClient: func(h *tls.ClientHelloInfo) (*tls.Config, error) {
			hello = h
			return nil, errHelloCaptured
		},
	}).Handshake()
	_ = c.SetReadDeadline(time.Time{})
	return hello, &prefixConn{Conn: c, prefix: rec.buf.Bytes()}
}

// closeWriter 는 *net.TCPConn 과 *tls.Conn 이 만족합니다.
type closeWriter interface{ CloseWrite() error }

func halfCloseWrite(c net.Conn) {
	if cw, ok := c.(closeWriter); ok {
		_ = cw.CloseWrite()
	}
}

// idleReader 는 half-closed 가 설정된 뒤 읽을 때마다 읽기 데드라인을 갱신합니다.
type idleReader struct {
	c          net.Conn
	idle       time.Duration
	halfClosed *atomic.Bool
}

func (r *idleReader) Read(b []byte) (int, error) {
	if r.halfClosed.Load() {
		_ = r.c.SetReadDeadline(time.Now().Add(r.idle))
	}
	return r.c.Read(b)
}

// Splice 는 양쪽이 모두 끝날 때까지 양방향으로 바이트를 복사하며, EOF 로 신호를 보내는
// 프로토콜이 계속 동작하도록 half-close 를 전파합니다. 한 방향이 끝난 뒤에도 반대
// 방향은 데이터가 흐르는 동안 계속 실행될 수 있으며, halfCloseIdle 동안 침묵이
// 이어질 때만 끊습니다. 반환할 때 두 연결을 모두 닫습니다.
func Splice(a, b net.Conn) {
	// a 나 b 중 한쪽이 가로챈 클라이언트 연결이면, 그 흐름을 강제로 끊을 때(피어 폐기) 반대쪽도
	// 함께 닫히도록 묶습니다.
	Bind(a, b)
	Bind(b, a)
	splice(a, b, halfCloseIdle)
}

func splice(a, b net.Conn, idle time.Duration) {
	var halfClosed atomic.Bool
	done := make(chan struct{}, 2)
	// panic 이 나면 두 연결을 닫아 반대 방향도 끝나게 하고, done 은 그래도 보냅니다.
	closeBoth := func() { _ = a.Close(); _ = b.Close() }
	go func() {
		defer func() { done <- struct{}{} }()
		defer safe.Recover("splice b->a", closeBoth)
		_, _ = io.Copy(a, &idleReader{c: b, idle: idle, halfClosed: &halfClosed})
		halfCloseWrite(a)
	}()
	go func() {
		defer func() { done <- struct{}{} }()
		defer safe.Recover("splice a->b", closeBoth)
		_, _ = io.Copy(b, &idleReader{c: a, idle: idle, halfClosed: &halfClosed})
		halfCloseWrite(b)
	}()
	<-done
	// 이미 블록되어 있는 읽기에 유휴 제한을 걸어 둡니다. 그 이후의 읽기마다 idleReader 가
	// 이를 갱신합니다.
	halfClosed.Store(true)
	deadline := time.Now().Add(idle)
	_ = a.SetReadDeadline(deadline)
	_ = b.SetReadDeadline(deadline)
	<-done
	_ = a.Close()
	_ = b.Close()
}

// Passthrough 는 원 목적지로 다이얼해서 바이트를 splice 하며 페이로드는 손대지 않습니다.
// 프록시가 해석하지 않는 모든 프로토콜에 사용하므로 가용성이 깨지는 일이 없습니다.
func Passthrough(client net.Conn, dst netip.AddrPort) {
	up, err := net.DialTimeout("tcp", dst.String(), 15*time.Second)
	if err != nil {
		_ = client.Close()
		return
	}
	Splice(client, up)
}

// Reset 은 연결을 RST 로 끊습니다. 투명 가로채기에서는 커널이 이미 핸드셰이크를 끝냈으므로,
// 응답할 프로토콜이 없는 흐름을 거부할 때 이것이 "연결 거부"에 가장 가까운 신호입니다. FIN 으로
// 닫으면 서버가 정상적으로 연결을 끝낸 것처럼 보입니다.
func Reset(c net.Conn) {
	if tc := tcpConnOf(c); tc != nil {
		_ = tc.SetLinger(0)
	}
	_ = c.Close()
}

// tcpConnOf 는 이 패키지의 래퍼를 벗겨 밑에 있는 *net.TCPConn 을 찾습니다(없으면 nil).
func tcpConnOf(c net.Conn) *net.TCPConn {
	for {
		switch v := c.(type) {
		case *net.TCPConn:
			return v
		case *prefixConn:
			c = v.Conn
		case *CountingConn:
			c = v.Conn
		default:
			return nil
		}
	}
}

// tlsAccessDenied 는 fatal access_denied(49) alert 레코드입니다. 버전을 협상하기 전이므로 레코드 버전은
// TLS 1.0 으로 둡니다(crypto/tls 도 협상 전의 alert 를 이렇게 보내며, 모든 버전의 클라이언트가 받음).
var tlsAccessDenied = []byte{0x15, 0x03, 0x01, 0x00, 0x02, 0x02, 0x31}

// RejectTLS 는 ClientHello 를 보낸 클라이언트를 TLS access_denied alert 로 거부하고 닫습니다. 프록시
// 인증서를 내밀지 않으므로, 인스펙션하지 않는 TLS 흐름을 차단할 때 씁니다(PRD §10.2).
func RejectTLS(c net.Conn) {
	_ = c.SetWriteDeadline(time.Now().Add(5 * time.Second))
	_, _ = c.Write(tlsAccessDenied)
	CloseAfterReply(c, time.Second)
}

// CloseAfterReply 는 방금 쓴 응답이 상대에게 닿도록 쓰기 쪽을 먼저 닫고, 상대가 이미 보낸
// 바이트를 잠시 읽어 버린 뒤 연결을 닫습니다. 읽지 않은 데이터를 남긴 채 닫으면 커널이 FIN
// 대신 RST 를 보내고, 그러면 상대가 아직 읽지 않은 응답이 버려질 수 있습니다.
func CloseAfterReply(c net.Conn, wait time.Duration) {
	halfCloseWrite(c)
	_ = c.SetReadDeadline(time.Now().Add(wait))
	_, _ = io.Copy(io.Discard, io.LimitReader(c, 256<<10))
	_ = c.Close()
}

// CountingConn 은 자신을 거쳐 읽고 쓴 바이트 수를 셉니다. 흐름이 끝날 때 양과 방향을 감사하는
// 데 씁니다. half-close 는 그대로 전달합니다.
type CountingConn struct {
	net.Conn
	in, out atomic.Int64

	mu     sync.Mutex
	linked []io.Closer // Kill 때 함께 닫는 업스트림 연결
	killed bool
}

// Kill 은 이 흐름을 즉시 끊습니다. 묶어 둔 업스트림 연결을 먼저 닫고 클라이언트 연결은 RST 로
// 끊습니다. 한쪽만 닫으면 반대 방향 읽기에서 대기하는 중계가 상대가 데이터를 보낼 때까지 남기
// 때문입니다.
func (c *CountingConn) Kill() {
	c.mu.Lock()
	linked := c.linked
	c.linked, c.killed = nil, true
	c.mu.Unlock()
	for _, up := range linked {
		_ = up.Close()
	}
	Reset(c.Conn)
}

func (c *CountingConn) link(up io.Closer) {
	c.mu.Lock()
	killed := c.killed
	if !killed {
		c.linked = append(c.linked, up)
	}
	c.mu.Unlock()
	if killed {
		_ = up.Close() // 이미 끊은 흐름에 새로 맺은 업스트림
	}
}

// Bind 는 client 밑에 가로챈 연결(CountingConn)이 있으면 up 을 그 흐름에 묶습니다. 흐름을 Kill 하면
// up 도 닫힙니다. 래퍼(prefix, TLS 등)를 벗기며 찾고, 없으면 아무것도 하지 않습니다.
func Bind(client net.Conn, up io.Closer) {
	for client != nil && up != nil {
		switch v := client.(type) {
		case *CountingConn:
			if up != io.Closer(v) {
				v.link(up)
			}
			return
		case *prefixConn:
			client = v.Conn
		case interface{ NetConn() net.Conn }:
			client = v.NetConn()
		default:
			return
		}
	}
}

// NewCountingConn 은 c 를 감싼 CountingConn 을 반환합니다.
func NewCountingConn(c net.Conn) *CountingConn { return &CountingConn{Conn: c} }

func (c *CountingConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	c.in.Add(int64(n))
	return n, err
}

func (c *CountingConn) Write(b []byte) (int, error) {
	n, err := c.Conn.Write(b)
	c.out.Add(int64(n))
	return n, err
}

// CloseWrite 는 지원되면 밑의 conn 에 half-close 를 전달합니다.
func (c *CountingConn) CloseWrite() error {
	if cw, ok := c.Conn.(closeWriter); ok {
		return cw.CloseWrite()
	}
	return nil
}

// Counts 는 지금까지 읽은 바이트(in)와 쓴 바이트(out)를 반환합니다.
func (c *CountingConn) Counts() (in, out int64) { return c.in.Load(), c.out.Load() }

// IsLocalAddr 는 a 가 이 호스트 자신의 주소(루프백, 미지정 주소, 인터페이스에 붙은 주소)인지
// 알려 줍니다. 프록시가 자기 자신에게 다시 접속하는 루프를 막는 데 씁니다.
func IsLocalAddr(a netip.Addr) bool {
	a = a.Unmap()
	if a.IsLoopback() || a.IsUnspecified() {
		return true
	}
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return false
	}
	for _, ia := range addrs {
		if n, ok := ia.(*net.IPNet); ok {
			if ip, ok := netip.AddrFromSlice(n.IP); ok && ip.Unmap() == a {
				return true
			}
		}
	}
	return false
}
