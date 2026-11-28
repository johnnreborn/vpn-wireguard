package httpproxy

// 이 파일은 WebSocket over HTTP/2(RFC 8441 Extended CONNECT, PRD §9)를 처리합니다. 클라이언트의
// Extended CONNECT 는 HTTP/1.1 Upgrade 요청 형태(GET)로 바꿔 평소의 감사 transport(auditRT)에
// 넘깁니다. 그래서 websocket 규칙, 차단 응답, 헤더 변조, 프레임 로깅이 HTTP/1.1 경로와 똑같이
// 동작합니다. 업스트림이 Extended CONNECT 를 광고하면 그것으로, 아니면 HTTP/1.1 Upgrade 로
// 연결합니다.

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/net/http2"

	"vpnproxy/internal/audit"
	"vpnproxy/internal/policy"
	"vpnproxy/internal/safe"
)

const (
	// pseudoProtocol 은 x/net 이 Extended CONNECT 의 :protocol 을 담는 헤더 이름입니다.
	pseudoProtocol = ":protocol"
	// wsHalfCloseIdle 은 클라이언트가 보내기를 끝낸 뒤 업스트림이 조용히 있을 수 있는 시간입니다.
	// 데이터가 오가는 동안은 끊지 않습니다.
	wsHalfCloseIdle = 5 * time.Minute
)

// errNoExtendedConnect 는 업스트림이 HTTP/2 Extended CONNECT 를 쓸 수 없다는 뜻입니다.
var errNoExtendedConnect = errors.New("upstream does not support extended CONNECT")

// xNetNoExtendedConnect 는 x/net 이 서버가 SETTINGS_ENABLE_CONNECT_PROTOCOL 을 광고하지 않았을 때
// 돌려주는 (공개되지 않은) 오류의 문구입니다.
const xNetNoExtendedConnect = "net/http: extended connect not supported by peer"

// EnableExtendedConnect 는 HTTP/2 서버가 RFC 8441(SETTINGS_ENABLE_CONNECT_PROTOCOL)을 광고하게
// 합니다. golang.org/x/net/http2 는 기본으로 끄고, 패키지 init() 에서 GODEBUG 환경 변수를 읽어
// 켭니다. init() 은 어떤 코드보다 먼저 실행되므로(//go:debug 도 닿지 않음), 변수를 설정한 채로 자기
// 자신을 한 번 다시 실행합니다. syscall.Exec 은 프로세스 이미지만 바꾸므로 PID 가 그대로이고,
// entrypoint 의 시그널 전달도 계속 동작합니다. 실패하면 그대로 계속 실행합니다. 그때는 브라우저가
// HTTP/1.1 WebSocket 을 씁니다.
func EnableExtendedConnect() {
	const want = "http2xconnect=1"
	cur := os.Getenv("GODEBUG")
	if strings.Contains(cur, want) {
		return // 이미 설정되어 있습니다(다시 실행한 프로세스, 또는 운영자의 설정)
	}
	if strings.Contains(cur, "http2xconnect=0") {
		return // 운영자가 명시적으로 껐습니다
	}
	next := want
	if cur != "" {
		next = cur + "," + want
	}
	exe, err := os.Executable()
	if err != nil {
		return
	}
	if err := os.Setenv("GODEBUG", next); err != nil {
		return
	}
	_ = syscall.Exec(exe, os.Args, os.Environ())
}

// wsStream 은 업그레이드한 업스트림 연결입니다. CloseWrite 는 보내는 방향만 끝냅니다.
type wsStream interface {
	io.ReadWriteCloser
	CloseWrite() error
}

// wsHolder 는 websocketUpstream 이 만든 스트림을 핸들러에게 돌려주는 자리입니다. 감사 계층이 응답
// 본문을 프레임 로거로 감싸므로, half-close 는 감싸기 전의 스트림에 해야 합니다.
type wsHolder struct{ stream wsStream }

type wsHolderKey struct{}

func isExtendedConnect(r *http.Request) bool {
	return r.Method == http.MethodConnect && r.ProtoMajor == 2 && r.Header.Get(pseudoProtocol) != ""
}

// serveExtendedConnect 는 HTTP/2 의 Extended CONNECT 스트림 하나를 처리합니다. 차단·리다이렉트·
// 오류는 그 스트림에만 응답하고 연결의 다른 스트림은 그대로 둡니다.
func (h *proxyHandler) serveExtendedConnect(w http.ResponseWriter, r *http.Request) {
	dst := h.tgt.Dst.String()
	if protocol := r.Header.Get(pseudoProtocol); !strings.EqualFold(protocol, "websocket") {
		audit.Log("http", "connect-unsupported", "src", r.RemoteAddr, "host", r.Host, "dst", dst,
			"clientProto", r.Proto, "protocol", protocol)
		http.Error(w, "VPN audit proxy: only WebSocket is supported over extended CONNECT", http.StatusNotImplemented)
		return
	}
	holder := &wsHolder{}
	in := r.WithContext(context.WithValue(r.Context(), wsHolderKey{}, holder))
	in.Header = r.Header.Clone()
	in.Header.Del(pseudoProtocol) // 의사(pseudo) 헤더이므로 감사 로그의 헤더에는 넣지 않습니다

	out := in.Clone(contextWithClientHeaders(in))
	out.Method = http.MethodGet
	out.Header.Set("Upgrade", "websocket")
	out.Header.Set("Connection", "Upgrade")
	out.URL.Scheme = h.scheme
	out.URL.Host = r.Host
	if out.URL.Host == "" {
		out.URL.Host = dst
	}
	out.RequestURI = ""
	out.Body, out.GetBody, out.ContentLength = nil, nil, 0

	resp, err := h.websocket.RoundTrip(out)
	if err != nil {
		if h.tgt.TLS {
			learnIfIncompatible(r.RemoteAddr, h.tgt.Dst, h.tgt.SNI, err)
		}
		WriteUpstreamError(w, r, "http", dst, err)
		return
	}
	defer resp.Body.Close()

	ws, upgraded := resp.Body.(io.ReadWriteCloser)
	if resp.StatusCode != http.StatusSwitchingProtocols || !upgraded || holder.stream == nil {
		// 차단 페이지, 리다이렉트, 업스트림의 거부 응답
		copyEndToEnd(w.Header(), resp.Header)
		w.WriteHeader(resp.StatusCode)
		_, _ = io.Copy(w, resp.Body)
		return
	}
	copyEndToEnd(w.Header(), resp.Header)
	w.Header().Del("Sec-WebSocket-Accept") // HTTP/2 에는 없는 HTTP/1.1 핸드셰이크 값입니다
	w.WriteHeader(http.StatusOK)
	rc := http.NewResponseController(w)
	if err := rc.Flush(); err != nil {
		return
	}
	relayWebSocket(w, rc, r, ws, holder.stream)
}

// copyEndToEnd 는 hop-by-hop 이 아닌 헤더를 복사합니다.
func copyEndToEnd(dst, src http.Header) {
	for k, v := range src {
		if !hopByHop[k] {
			dst[k] = append([]string(nil), v...)
		}
	}
}

// relayWebSocket 은 HTTP/2 스트림과 업스트림 사이를 양방향으로 중계합니다. 받은 것은 바로
// 플러시합니다.
func relayWebSocket(w io.Writer, rc *http.ResponseController, r *http.Request, ws io.ReadWriteCloser, upstream wsStream) {
	var once sync.Once
	closeUpstream := func() { once.Do(func() { _ = ws.Close() }) }
	defer closeUpstream()
	// 스트림이 리셋되거나 연결이 끊기면(피어 폐기 포함) 업스트림 읽기도 풀려야 합니다.
	stop := context.AfterFunc(r.Context(), func() {
		defer safe.Recover("websocket h2 cancel")
		closeUpstream()
	})
	defer stop()

	var idle atomic.Pointer[time.Timer]
	sent := make(chan struct{})
	go func() {
		defer close(sent)
		defer safe.Recover("websocket h2 c2s", closeUpstream)
		if _, err := io.Copy(ws, r.Body); err != nil || upstream.CloseWrite() != nil {
			closeUpstream()
			return
		}
		idle.Store(time.AfterFunc(wsHalfCloseIdle, func() {
			defer safe.Recover("websocket h2 idle")
			closeUpstream()
		}))
	}()

	buf := make([]byte, 32<<10)
	for {
		n, err := ws.Read(buf)
		if n > 0 {
			if _, werr := w.Write(buf[:n]); werr != nil {
				break
			}
			if ferr := rc.Flush(); ferr != nil {
				break
			}
			if t := idle.Load(); t != nil {
				t.Reset(wsHalfCloseIdle)
			}
		}
		if err != nil {
			break
		}
	}
	closeUpstream()
	_ = r.Body.Close() // 보내는 방향의 읽기를 풉니다
	<-sent
	if t := idle.Load(); t != nil {
		t.Stop()
	}
}

// websocketUpstream 은 HTTP/1.1 Upgrade 형태의 요청을 받아 업스트림 WebSocket 을 엽니다. 성공하면
// 어느 방식이든 101 응답과 양방향 본문(wsStream)을 돌려줍니다.
type websocketUpstream struct {
	tgt   Target
	store *policy.Store
	// h2c 는 평문 업스트림이 HTTP/2 를 쓰는지 알려 줍니다(TLS 면 nil).
	h2c func(context.Context) bool
}

func (u *websocketUpstream) RoundTrip(req *http.Request) (*http.Response, error) {
	// TLS 에서 클라이언트가 h2 라면 업스트림도 h2 를 골랐던 것입니다(ALPN 반영). 평문은 probe 합니다.
	useH2 := u.tgt.TLS && u.tgt.clientALPN == "h2"
	if !u.tgt.TLS && u.h2c != nil {
		useH2 = u.h2c(req.Context())
	}
	if useH2 {
		resp, err := u.viaHTTP2(req)
		if !errors.Is(err, errNoExtendedConnect) {
			return resp, err
		}
	}
	return u.viaHTTP1(req)
}

func (u *websocketUpstream) dial(ctx context.Context, protos []string) (net.Conn, error) {
	if !u.tgt.TLS {
		return dialer.DialContext(ctx, "tcp", u.tgt.Dst.String())
	}
	c, err := handshakeUpstream(ctx, u.store.Load().Pol, u.tgt.Dst, u.tgt.SNI, protos, nil)
	if err != nil {
		return nil, err
	}
	return c, nil
}

// viaHTTP2 는 새 HTTP/2 연결에서 Extended CONNECT 로 WebSocket 을 엽니다. 서버가 지원하지 않으면
// errNoExtendedConnect 입니다.
func (u *websocketUpstream) viaHTTP2(req *http.Request) (*http.Response, error) {
	// ctx 는 스트림의 수명입니다. 응답 헤더를 받을 때까지만 시간을 제한합니다.
	ctx, cancel := context.WithCancel(req.Context())
	deadline := time.AfterFunc(upstreamTLSTimeout, cancel)
	defer deadline.Stop()

	conn, err := u.dial(ctx, []string{"h2"})
	if err != nil {
		cancel()
		return nil, err
	}
	if tc, ok := conn.(*tls.Conn); ok && tc.ConnectionState().NegotiatedProtocol != "h2" {
		cancel()
		_ = conn.Close()
		return nil, errNoExtendedConnect
	}
	cc, err := (&http2.Transport{AllowHTTP: true, DisableCompression: true}).NewClientConn(conn)
	if err != nil {
		cancel()
		_ = conn.Close()
		return nil, err
	}
	body, send := io.Pipe()
	closeAll := func() {
		_ = send.Close()
		cancel()
		_ = cc.Close()
		_ = conn.Close()
	}

	ext := req.Clone(ctx)
	ext.Method = http.MethodConnect
	for _, k := range []string{"Upgrade", "Connection", "Sec-WebSocket-Key"} {
		ext.Header.Del(k)
	}
	if ext.Header.Get("Sec-WebSocket-Version") == "" {
		ext.Header.Set("Sec-WebSocket-Version", "13")
	}
	ext.Header[pseudoProtocol] = []string{"websocket"}
	ext.Body, ext.ContentLength = body, -1

	resp, err := cc.RoundTrip(ext)
	if err != nil {
		closeAll()
		if err.Error() == xNetNoExtendedConnect {
			return nil, errNoExtendedConnect
		}
		return nil, err
	}
	resp.Request = req
	if resp.StatusCode != http.StatusOK {
		resp.Body = &closingBody{ReadCloser: resp.Body, also: closeAll}
		return resp, nil
	}
	stream := &h2WSStream{r: resp.Body, w: send, close: closeAll}
	resp.StatusCode, resp.Status = http.StatusSwitchingProtocols, "101 Switching Protocols"
	resp.Body = stream
	holdStream(req, stream)
	return resp, nil
}

// viaHTTP1 은 HTTP/1.1 Upgrade 로 WebSocket 을 엽니다.
func (u *websocketUpstream) viaHTTP1(req *http.Request) (*http.Response, error) {
	ctx, cancel := context.WithTimeout(req.Context(), upstreamTLSTimeout)
	defer cancel()
	conn, err := u.dial(ctx, []string{"http/1.1"})
	if err != nil {
		return nil, err
	}
	_ = conn.SetDeadline(time.Now().Add(upstreamTLSTimeout))

	out := req.Clone(req.Context())
	out.Proto, out.ProtoMajor, out.ProtoMinor = "HTTP/1.1", 1, 1
	out.Header.Set("Upgrade", "websocket")
	out.Header.Set("Connection", "Upgrade")
	if out.Header.Get("Sec-WebSocket-Version") == "" {
		out.Header.Set("Sec-WebSocket-Version", "13")
	}
	// HTTP/2 에는 없는 HTTP/1.1 핸드셰이크 키입니다.
	var key [16]byte
	if _, err := rand.Read(key[:]); err != nil {
		_ = conn.Close()
		return nil, err
	}
	out.Header.Set("Sec-WebSocket-Key", base64.StdEncoding.EncodeToString(key[:]))
	if _, ok := out.Header["User-Agent"]; !ok {
		out.Header.Set("User-Agent", "") // net/http 가 자기 값을 덧붙이지 않게 합니다
	}
	if err := out.Write(conn); err != nil {
		_ = conn.Close()
		return nil, err
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, out)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	_ = conn.SetDeadline(time.Time{})
	resp.Request = req
	if resp.StatusCode != http.StatusSwitchingProtocols {
		resp.Body = &closingBody{ReadCloser: resp.Body, also: func() { _ = conn.Close() }}
		return resp, nil
	}
	stream := &h1WSStream{Conn: conn, br: br}
	resp.Body = stream
	holdStream(req, stream)
	return resp, nil
}

func holdStream(req *http.Request, s wsStream) {
	if h, ok := req.Context().Value(wsHolderKey{}).(*wsHolder); ok {
		h.stream = s
	}
}

type closingBody struct {
	io.ReadCloser
	also func()
}

func (b *closingBody) Close() error {
	err := b.ReadCloser.Close()
	b.also()
	return err
}

// h1WSStream 은 101 응답 뒤의 연결입니다. 응답과 함께 읽어 둔 바이트를 먼저 내줍니다.
type h1WSStream struct {
	net.Conn
	br *bufio.Reader
}

func (s *h1WSStream) Read(p []byte) (int, error) { return s.br.Read(p) }

func (s *h1WSStream) CloseWrite() error {
	if cw, ok := s.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return errors.New("connection cannot be half-closed")
}

// h2WSStream 은 Extended CONNECT 로 연 HTTP/2 스트림입니다.
type h2WSStream struct {
	r     io.ReadCloser
	w     *io.PipeWriter
	close func()
	once  sync.Once
}

func (s *h2WSStream) Read(p []byte) (int, error)  { return s.r.Read(p) }
func (s *h2WSStream) Write(p []byte) (int, error) { return s.w.Write(p) }
func (s *h2WSStream) CloseWrite() error           { return s.w.Close() }

func (s *h2WSStream) Close() error {
	var err error
	s.once.Do(func() {
		err = s.r.Close()
		s.close()
	})
	return err
}
