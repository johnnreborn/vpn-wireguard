package httpproxy

import (
	"bufio"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/http2"

	"vpnproxy/internal/config"
	"vpnproxy/internal/policy/policytest"
)

// wsEchoUpstream 은 WebSocket 처럼 동작하는 업스트림입니다. 업그레이드를 받으면 인사 프레임을 보내고
// 받은 바이트를 그대로 돌려줍니다. extended 면 HTTP/2 Extended CONNECT 를(x/net 서버), 아니면
// HTTP/1.1 Upgrade 만 처리합니다. 받은 방식은 seen 으로 알립니다.
func wsEchoUpstream(t *testing.T, extended bool) (netip.AddrPort, chan string) {
	t.Helper()
	seen := make(chan string, 8)
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodConnect && r.Header.Get(":protocol") == "websocket":
			seen <- "extended " + r.URL.Path + " version=" + r.Header.Get("Sec-WebSocket-Version") + " key=" + r.Header.Get("Sec-WebSocket-Key")
			w.WriteHeader(http.StatusOK)
			rc := http.NewResponseController(w)
			_, _ = w.Write(wsFrame(1, "hello-from-server", false))
			_ = rc.Flush()
			buf := make([]byte, 4096)
			for {
				n, err := r.Body.Read(buf)
				if n > 0 {
					_, _ = w.Write(buf[:n])
					_ = rc.Flush()
				}
				if err != nil {
					return
				}
			}
		case strings.EqualFold(r.Header.Get("Upgrade"), "websocket"):
			seen <- "upgrade " + r.Proto + " " + r.URL.Path + " version=" + r.Header.Get("Sec-WebSocket-Version") +
				" key=" + r.Header.Get("Sec-WebSocket-Key") + " ua=" + r.Header.Get("User-Agent")
			c, brw, err := w.(http.Hijacker).Hijack()
			if err != nil {
				return
			}
			defer c.Close()
			_, _ = io.WriteString(c, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"+
				"Sec-WebSocket-Accept: x\r\nSec-WebSocket-Protocol: chat\r\n\r\n")
			_, _ = c.Write(wsFrame(1, "hello-from-server", false))
			_, _ = io.Copy(c, brw)
		default:
			_, _ = io.WriteString(w, "plain "+r.Proto)
		}
	})
	base := httptest.NewTLSServer(http.NotFoundHandler()) // 인증서를 빌립니다
	cert := base.TLS.Certificates[0]
	base.Close()
	protos := []string{"h2", "http/1.1"}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: protos})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				tc := c.(*tls.Conn)
				defer tc.Close()
				if tc.Handshake() != nil {
					return
				}
				switch {
				case tc.ConnectionState().NegotiatedProtocol != "h2":
					_ = (&http.Server{Handler: handler}).Serve(newOnceListener(tc))
				case extended:
					(&http2.Server{}).ServeConn(tc, &http2.ServeConnOpts{Handler: handler})
				default:
					serveH2WithoutExtendedConnect(tc, handler)
				}
			}()
		}
	}()
	return netip.MustParseAddrPort(ln.Addr().String()), seen
}

// serveH2WithoutExtendedConnect 는 대부분의 서버처럼 SETTINGS_ENABLE_CONNECT_PROTOCOL 을 광고하지
// 않는 HTTP/2 연결입니다. (이 테스트 프로세스의 h2 서버는 모두 광고하도록 켜져 있어 직접 만듭니다.)
// WebSocket 이 아닌 요청은 다른 테스트가 handler 로 받습니다.
func serveH2WithoutExtendedConnect(c net.Conn, handler http.Handler) {
	preface := make([]byte, len(http2.ClientPreface))
	if _, err := io.ReadFull(c, preface); err != nil {
		return
	}
	fr := http2.NewFramer(c, c)
	if fr.WriteSettings() != nil {
		return
	}
	for {
		f, err := fr.ReadFrame()
		if err != nil {
			return
		}
		switch v := f.(type) {
		case *http2.SettingsFrame:
			if !v.IsAck() && fr.WriteSettingsAck() != nil {
				return
			}
		case *http2.HeadersFrame:
			return // 이 연결로는 요청을 보내지 않아야 합니다
		}
	}
}

// extendedConnect 는 cc 위에서 RFC 8441 WebSocket 스트림을 엽니다.
func extendedConnect(t *testing.T, cc *http2.ClientConn, scheme, path, protocol string) (*http.Response, *io.PipeWriter) {
	t.Helper()
	pr, pw := io.Pipe()
	req, err := http.NewRequest(http.MethodConnect, scheme+"://ws.test"+path, pr)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set(":protocol", protocol)
	req.Header.Set("Sec-WebSocket-Version", "13")
	req.Header.Set("Sec-WebSocket-Protocol", "chat")
	resp, err := cc.RoundTrip(req)
	if err != nil {
		t.Fatalf("extended CONNECT: %v", err)
	}
	t.Cleanup(func() { _ = pw.Close(); _ = resp.Body.Close() })
	return resp, pw
}

func h2ClientOver(t *testing.T, conn net.Conn) *http2.ClientConn {
	t.Helper()
	cc, err := (&http2.Transport{AllowHTTP: true, DisableCompression: true}).NewClientConn(conn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cc.Close(); _ = conn.Close() })
	return cc
}

func readWSPayload(t *testing.T, r io.Reader, frame []byte) {
	t.Helper()
	got := make([]byte, len(frame))
	done := make(chan error, 1)
	go func() { _, err := io.ReadFull(r, got); done <- err }()
	select {
	case err := <-done:
		if err != nil || string(got) != string(frame) {
			t.Fatalf("frame %q, want %q (%v)", got, frame, err)
		}
	case <-time.After(10 * time.Second):
		t.Fatalf("frame %q did not arrive", frame)
	}
}

// HTTP/2 의 WebSocket 은 업스트림이 지원하면 Extended CONNECT 로, 아니면 HTTP/1.1 Upgrade 로
// 중계되고, 양방향 프레임이 기록됩니다.
func TestWebSocketOverHTTP2(t *testing.T) {
	for name, extended := range map[string]bool{"upstream with extended CONNECT": true, "upstream with HTTP/1.1 only": false} {
		logs := captureAudit(t)
		dst, seen := wsEchoUpstream(t, extended)
		addr, pool := tlsFront(t, dst, &config.Config{UpstreamInsecure: true})
		conn, err := tls.Dial("tcp", addr, &tls.Config{RootCAs: pool, ServerName: "ws.test", NextProtos: []string{"h2"}})
		if err != nil {
			t.Fatal(err)
		}
		cc := h2ClientOver(t, conn)
		resp, send := extendedConnect(t, cc, "https", "/chat", "websocket")
		if resp.StatusCode != http.StatusOK {
			body, _ := io.ReadAll(resp.Body)
			t.Fatalf("%s: status=%d %s", name, resp.StatusCode, body)
		}
		if resp.Header.Get("Sec-WebSocket-Accept") != "" || resp.Header.Get("Upgrade") != "" {
			t.Errorf("%s: HTTP/1.1 handshake headers reached the h2 client: %v", name, resp.Header)
		}
		readWSPayload(t, resp.Body, wsFrame(1, "hello-from-server", false))
		for _, msg := range []string{"first-from-client", "second-from-client"} {
			frame := wsFrame(1, msg, true)
			if _, err := send.Write(frame); err != nil {
				t.Fatal(err)
			}
			readWSPayload(t, resp.Body, frame) // 다음 메시지 전에 도착해야 합니다(버퍼링 없음)
		}
		got := <-seen
		if extended {
			if got != "extended /chat version=13 key=" {
				t.Fatalf("%s: upstream saw %q", name, got)
			}
		} else if !strings.HasPrefix(got, "upgrade HTTP/1.1 /chat version=13 key=") || strings.Contains(got, "key= ") ||
			strings.HasSuffix(got, "Go-http-client/1.1") {
			t.Fatalf("%s: upstream saw %q", name, got)
		}
		_ = send.Close()
		for _, want := range []string{`"event":"upgrade"`, `"extendedConnect":true`, "hello-from-server", "first-from-client",
			`"dir":"c2s"`, `"dir":"s2c"`} {
			waitLog(t, logs, want)
		}
		wantProto := `"upstreamProto":"HTTP/1.1"`
		if extended {
			wantProto = `"upstreamProto":"HTTP/2.0"`
		}
		waitLog(t, logs, wantProto)
	}
}

// websocket 규칙의 차단은 그 스트림에만 403 으로 응답하고, 같은 연결의 다른 요청은 정상입니다.
// WebSocket 이 아닌 :protocol 은 지원하지 않습니다.
func TestWebSocketOverHTTP2Blocked(t *testing.T) {
	logs := captureAudit(t)
	dst, seen := wsEchoUpstream(t, true)
	cfg := policytest.Config(policytest.Deny("websocket", config.Match{Host: policytest.L("ws.test"), PathPrefix: "/chat",
		Method: policytest.L("GET")}))
	cfg.UpstreamInsecure = true
	addr, pool := tlsFront(t, dst, cfg)
	conn, err := tls.Dial("tcp", addr, &tls.Config{RootCAs: pool, ServerName: "ws.test", NextProtos: []string{"h2"}})
	if err != nil {
		t.Fatal(err)
	}
	cc := h2ClientOver(t, conn)

	resp, _ := extendedConnect(t, cc, "https", "/chat", "websocket")
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusForbidden || !strings.Contains(string(body), "Access blocked") {
		t.Fatalf("status=%d body=%q", resp.StatusCode, body)
	}
	waitLog(t, logs, `"event":"BLOCKED"`)
	select {
	case got := <-seen:
		t.Fatalf("a blocked upgrade reached the server: %s", got)
	default:
	}

	if resp, _ := extendedConnect(t, cc, "https", "/udp", "connect-udp"); resp.StatusCode != http.StatusNotImplemented {
		t.Fatalf("connect-udp: %d", resp.StatusCode)
	}
	req, _ := http.NewRequest("GET", "https://ws.test/other", nil)
	other, err := cc.RoundTrip(req)
	if err != nil {
		t.Fatalf("the connection broke after a blocked stream: %v", err)
	}
	defer other.Body.Close()
	if b, _ := io.ReadAll(other.Body); other.StatusCode != 200 || string(b) != "plain HTTP/2.0" {
		t.Fatalf("status=%d body=%q", other.StatusCode, b)
	}
}

// 평문 HTTP/2(h2c prior knowledge)의 Extended CONNECT 도 처리합니다.
func TestWebSocketOverH2C(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, brw, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		defer c.Close()
		_, _ = io.WriteString(c, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
		_, _ = io.Copy(c, bufio.NewReader(brw))
	}))
	defer up.Close()
	addr := serveLoop(t, netip.MustParseAddrPort(up.Listener.Addr().String()), &config.Config{})
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	cc := h2ClientOver(t, conn)
	resp, send := extendedConnect(t, cc, "http", "/c", "websocket")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status=%d", resp.StatusCode)
	}
	frame := wsFrame(1, "over-h2c", true)
	if _, err := send.Write(frame); err != nil {
		t.Fatal(err)
	}
	readWSPayload(t, resp.Body, frame)
	// 클라이언트가 보내기를 끝내면 업스트림에 half-close 가 전달되고, 스트림이 깔끔하게 끝납니다.
	_ = send.Close()
	if rest, err := io.ReadAll(resp.Body); err != nil || len(rest) != 0 {
		t.Fatalf("after half-close: %q %v", rest, err)
	}
}
