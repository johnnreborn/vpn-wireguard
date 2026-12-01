package httpproxy

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/http2"

	"vpnproxy/internal/config"
	"vpnproxy/internal/tlsmitm"
)

// 정책에 변조 규칙이 없으면 업스트림은 클라이언트가 보낸 그대로를 받아야 합니다. ReverseProxy 의
// 기본 동작처럼 X-Forwarded-For 에 VPN 내부 주소를 덧붙이거나, 클라이언트가 보낸 전달 헤더와
// 쿼리를 바꾸면 안 됩니다.
func TestNoForwardingHeadersInjected(t *testing.T) {
	type seen struct {
		h     http.Header
		query string
	}
	got := make(chan seen, 2)
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got <- seen{r.Header.Clone(), r.URL.RawQuery}
		io.WriteString(w, "ok")
	}))
	defer up.Close()
	addr := serveLoop(t, netip.MustParseAddrPort(up.Listener.Addr().String()), &config.Config{})
	client := &http.Client{Timeout: 5 * time.Second}

	resp, err := client.Get("http://" + addr + "/x?a=1;b=2")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	s := <-got
	for _, k := range forwardingHeaders {
		if v, ok := s.h[k]; ok {
			t.Errorf("proxy injected %s: %q", k, v)
		}
	}
	if s.query != "a=1;b=2" {
		t.Errorf("query changed: %q", s.query)
	}

	// 클라이언트가 직접 보낸 전달 헤더는 덧붙임 없이 그대로 전달됩니다.
	req, _ := http.NewRequest("GET", "http://"+addr+"/y", nil)
	req.Header.Set("X-Forwarded-For", "203.0.113.9")
	req.Header.Set("Forwarded", "for=203.0.113.9")
	resp, err = client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	s = <-got
	if v := s.h.Values("X-Forwarded-For"); len(v) != 1 || v[0] != "203.0.113.9" {
		t.Errorf("client X-Forwarded-For altered: %q", v)
	}
	if v := s.h.Get("Forwarded"); v != "for=203.0.113.9" {
		t.Errorf("client Forwarded altered: %q", v)
	}
}

// 감사 로그는 클라이언트가 보낸 헤더와 업스트림이 보낸 헤더를 그대로 남기고, 프록시가 바꾼 것은
// 차이로 따로 남깁니다. 모든 이벤트에는 클라이언트 주소(src)가 붙습니다.
func TestRequestLogShowsOriginalHeadersAndChanges(t *testing.T) {
	logs := captureAudit(t)
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Alt-Svc", `h3=":443"`)
		w.Header().Set("Content-Type", "text/plain")
		io.WriteString(w, "hello")
	}))
	defer up.Close()
	cfg := &config.Config{QUICMode: "block_for_fallback", Modify: config.ModifyConfig{HTTP: []config.HTTPModify{{
		Host:                 "*",
		SetRequestHeaders:    map[string]string{"X-VPN-Audit": "req"},
		RemoveRequestHeaders: []string{"X-Test"},
	}}}}
	addr := serveLoop(t, netip.MustParseAddrPort(up.Listener.Addr().String()), cfg)

	req, _ := http.NewRequest("GET", "http://"+addr+"/p", nil)
	req.Header.Set("Accept-Encoding", "br")
	req.Header.Set("X-Test", "1")
	resp, err := (&http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{DisableCompression: true}}).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()

	waitLog(t, logs, `"event":"request"`)
	var line string
	for _, l := range strings.Split(logs.String(), "\n") {
		if strings.Contains(l, `"event":"request"`) {
			line = l
		}
	}
	for _, want := range []string{
		`"src":"127.0.0.1:`,
		`"reqHeaders":"Accept-Encoding: br; User-Agent: Go-http-client/1.1; X-Test: 1"`,
		`"reqHeadersChanged":"X-Test: <removed>; X-Vpn-Audit: req"`, // Accept-Encoding 은 그대로 전달
		`Alt-Svc: h3=\":443\"`, // 업스트림이 보낸 그대로
		`"respHeadersChanged":"Alt-Svc: <removed>"`,
	} {
		if !strings.Contains(line, want) {
			t.Errorf("request log missing %s:\n%s", want, line)
		}
	}
	if strings.Contains(line, "X-Forwarded-For") {
		t.Errorf("log shows a header the client never sent:\n%s", line)
	}
	waitLog(t, logs, `"event":"response-body","src":"127.0.0.1:`)
}

func TestHeaderDiff(t *testing.T) {
	before := http.Header{"Connection": {"keep-alive"}, "Cookie": {"a=1"}, "X-A": {"1"}, "X-Same": {"s"}}
	after := http.Header{"Cookie": {"a=2"}, "X-Same": {"s"}, "X-B": {"2"}, "User-Agent": {""}}
	if got := headerDiff(before, after); got != "Cookie: <redacted>; X-A: <removed>; X-B: 2" {
		t.Fatalf("got %q", got)
	}
	if got := headerDiff(before, before.Clone()); got != "" {
		t.Fatalf("unchanged headers diff=%q", got)
	}
}

// blockedTLSClient 는 차단된 TLS 흐름의 클라이언트 쪽을 엽니다.
func blockedTLSClient(t *testing.T, port uint16, alpn ...string) *tls.Conn {
	t.Helper()
	ca, err := tlsmitm.LoadOrCreate(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	pemBytes, _ := os.ReadFile(ca.CertPath())
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(pemBytes)
	// net.Pipe 가 아니라 실제 TCP 를 씁니다. 버퍼가 없는 파이프에서는 양쪽이 동시에 close_notify 를
	// 쓰려다 서로를 기다립니다.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		if b, err := ln.Accept(); err == nil {
			WriteBlockedTLS(b, netip.AddrPortFrom(netip.MustParseAddr("192.0.2.1"), port), ca, "Blocked by ACL")
		}
	}()
	a, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	c := tls.Client(a, &tls.Config{ServerName: "svc.test", RootCAs: pool, NextProtos: alpn})
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	if err := c.Handshake(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

// HTTP 가 아닌 TLS 에 HTTP 403 을 써 넣으면 안 됩니다. 서버-우선 텍스트 프로토콜은 그 형식의
// 거부 인사말을, 그 밖의 것은 아무것도 받지 않고 닫힙니다.
func TestWriteBlockedTLSNonHTTP(t *testing.T) {
	old := blockedPeekWait
	blockedPeekWait = 200 * time.Millisecond
	t.Cleanup(func() { blockedPeekWait = old })

	// IMAPS: 인사말 자리의 BYE.
	if got, _ := io.ReadAll(blockedTLSClient(t, 993, "imap")); string(got) != "* BYE Blocked by ACL\r\n" {
		t.Fatalf("imaps got %q", got)
	}

	// 포트로 알 수 없는 서버-우선 앱: 기다린 뒤 아무것도 쓰지 않고 닫습니다.
	if got, _ := io.ReadAll(blockedTLSClient(t, 8883, "mqtt")); len(got) != 0 {
		t.Fatalf("silent non-HTTP client got %q", got)
	}

	// ALPN 없이 HTTP 가 아닌 것을 보내는 클라이언트도 마찬가지입니다.
	c := blockedTLSClient(t, 4433)
	io.WriteString(c, "HELLO\r\n")
	if got, _ := io.ReadAll(c); len(got) != 0 {
		t.Fatalf("non-HTTP client got %q", got)
	}

	// ALPN 없이 HTTP 를 보내는 클라이언트는 차단 페이지를 받습니다.
	c = blockedTLSClient(t, 443)
	io.WriteString(c, "GET / HTTP/1.1\r\nHost: svc.test\r\n\r\n")
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 403 || !strings.Contains(string(body), "Blocked by ACL") {
		t.Fatalf("status=%d body=%q", resp.StatusCode, body)
	}
}

// 평문 h2c prior-knowledge 클라이언트는 HTTP/1.1 이 아니라 HTTP/2 로 된 차단 페이지를 받아야
// 합니다.
func TestWriteBlockedH2C(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go WriteBlockedH2(c, "h2c blocked")
		}
	}()
	client := &http.Client{Timeout: 5 * time.Second, Transport: &http2.Transport{
		AllowHTTP: true,
		DialTLSContext: func(ctx context.Context, n, _ string, _ *tls.Config) (net.Conn, error) {
			return net.Dial(n, ln.Addr().String())
		},
	}}
	resp, err := client.Get("http://svc.test/")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 403 || resp.ProtoMajor != 2 || !strings.Contains(string(body), "h2c blocked") {
		t.Fatalf("status=%d proto=%d body=%q", resp.StatusCode, resp.ProtoMajor, body)
	}
}
