package httpproxy

import (
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"vpnproxy/internal/config"
)

// countingUpstream 은 핸드셰이크한 TLS 연결 수와 마지막 ClientHello 의 ALPN 목록을 세는 업스트림입니다.
func countingUpstream(t *testing.T, h2 bool) (netip.AddrPort, *atomic.Int32, *atomic.Value) {
	t.Helper()
	var handshakes atomic.Int32
	var offered atomic.Value
	up := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "upstream="+r.Proto)
	}))
	up.EnableHTTP2 = h2
	protos := []string{"http/1.1"}
	if h2 {
		protos = []string{"h2", "http/1.1"} // 실제 서버처럼 둘 다 광고합니다
	}
	up.TLS = &tls.Config{NextProtos: protos, GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
		handshakes.Add(1)
		offered.Store(append([]string(nil), hello.SupportedProtos...))
		return nil, nil
	}}
	up.StartTLS()
	t.Cleanup(up.Close)
	return netip.MustParseAddrPort(up.Listener.Addr().String()), &handshakes, &offered
}

// 업스트림이 고른 ALPN 이 클라이언트에게 그대로 전달되어 양쪽 HTTP 버전이 같아야 합니다(PRD §8.2,
// §9.1). 먼저 맺은 업스트림 연결은 첫 요청이 그대로 쓰므로 업스트림 핸드셰이크는 한 번입니다.
func TestALPNFollowsUpstream(t *testing.T) {
	for name, h2 := range map[string]bool{"upstream h2": true, "upstream http/1.1 only": false} {
		dst, handshakes, _ := countingUpstream(t, h2)
		addr, pool := tlsFront(t, dst, &config.Config{UpstreamInsecure: true})
		c := &http.Client{Timeout: 20 * time.Second, Transport: &http.Transport{
			ForceAttemptHTTP2: true,
			TLSClientConfig:   &tls.Config{RootCAs: pool, ServerName: "alpn.test"},
		}}
		resp, err := c.Get("https://" + addr + "/")
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		want := "HTTP/1.1"
		if h2 {
			want = "HTTP/2.0"
		}
		if resp.Proto != want || string(body) != "upstream="+want {
			t.Errorf("%s: client=%s body=%q, want %s on both legs", name, resp.Proto, body, want)
		}
		if n := handshakes.Load(); n != 1 {
			t.Errorf("%s: %d upstream handshakes, want 1", name, n)
		}
	}
}

// h2 를 쓸 수 없는 클라이언트의 목록에서는 업스트림에 보내기 전에 h2 를 뺍니다. 그러지 않으면
// 업스트림이 h2 를 골라 클라이언트에게 돌려줄 수 없습니다.
func TestH2NotOfferedUpstreamForLegacyClient(t *testing.T) {
	dst, _, offered := countingUpstream(t, true)
	addr, pool := tlsFront(t, dst, &config.Config{UpstreamInsecure: true})
	c, err := tls.Dial("tcp", addr, &tls.Config{RootCAs: pool, ServerName: "legacy.test", MaxVersion: tls.VersionTLS12,
		CipherSuites: []uint16{tls.TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA}, NextProtos: []string{"h2", "http/1.1"}})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if got := c.ConnectionState().NegotiatedProtocol; got != "http/1.1" {
		t.Fatalf("negotiated %q", got)
	}
	if got, _ := offered.Load().([]string); len(got) != 1 || got[0] != "http/1.1" {
		t.Fatalf("offered upstream: %v", got)
	}
}

// 애플리케이션 전용 ALPN 만 제안한 클라이언트는 업스트림에 실패하면 핸드셰이크가 실패해야 합니다
// (보여 줄 페이지가 없음, PRD §8.3).
func TestUpstreamFailureFailsNonHTTPHandshake(t *testing.T) {
	up := tlsUpstream(t) // 신뢰하지 않는 인증서
	addr, pool := tlsFront(t, netip.MustParseAddrPort(up.Listener.Addr().String()), &config.Config{})
	_, err := tls.DialWithDialer(&net.Dialer{Timeout: 20 * time.Second}, "tcp", addr,
		&tls.Config{RootCAs: pool, ServerName: "example.com", NextProtos: []string{"mqtt"}})
	if err == nil {
		t.Fatal("the handshake must fail")
	}
}

// 먼저 맺은 연결이 오래되면(preconnect 뒤 늦은 첫 요청) 버리고 새로 맺습니다.
func TestStalePrimedConnectionIsRedialed(t *testing.T) {
	a, b := net.Pipe()
	defer b.Close()
	go io.Copy(io.Discard, b)
	p := &primedUpstream{conn: tls.Client(a, &tls.Config{InsecureSkipVerify: true}), at: time.Now().Add(-primedMaxAge - time.Second)}
	if _, _, ok := p.take(); ok {
		t.Fatal("a stale connection was handed out")
	}
	if _, err := a.Write([]byte("x")); err == nil {
		t.Fatal("the stale connection was not closed")
	}
	if p.claim() != nil {
		t.Fatal("handed out twice")
	}
}
