package httpproxy

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"vpnproxy/internal/audit"
	"vpnproxy/internal/config"
	"vpnproxy/internal/tlsmitm"
)

func resetAutoBypass() {
	ResetAutoBypass()
	autoBypass.Lock()
	autoBypass.trusted = map[string]time.Time{}
	autoBypass.Unlock()
}

// tlsFront 는 up 을 원 목적지로 하는 TLS 가로채기(HandleTLS) 앞단을 띄우고, 그 주소와 프록시 CA 를
// 반환합니다.
func tlsFront(t *testing.T, up netip.AddrPort, cfg *config.Config) (string, *x509.CertPool) {
	t.Helper()
	ca, err := tlsmitm.LoadOrCreate(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	pemBytes, _ := os.ReadFile(ca.CertPath())
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(pemBytes)
	store := newStore(t, cfg)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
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
			go HandleTLS(c, up, ca, store)
		}
	}()
	return ln.Addr().String(), pool
}

// getVia 는 sni 로 프록시에 HTTPS 요청을 보냅니다(클라이언트는 프록시 CA 를 신뢰).
func getVia(t *testing.T, addr string, pool *x509.CertPool, sni string) (int, string) {
	t.Helper()
	// 업스트림 검증이 처음 시스템 루트 저장소를 읽으므로, 느린 환경을 위해 넉넉하게 기다립니다.
	c := &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{
		TLSClientConfig: &tls.Config{RootCAs: pool, ServerName: sni},
	}}
	resp, err := c.Get("https://" + addr + "/")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

func tlsUpstream(t *testing.T) *httptest.Server {
	t.Helper()
	up := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "internal app")
	}))
	t.Cleanup(up.Close)
	return up
}

// 신뢰할 수 없는 서버 인증서는 검증을 끄지 않고 거부하되, 이유 없는 연결 오류가 아니라 사유를 담은
// 페이지로 알려야 합니다.
func TestUntrustedUpstreamIsExplained(t *testing.T) {
	logs := captureAudit(t)
	up := tlsUpstream(t)
	addr, pool := tlsFront(t, netip.MustParseAddrPort(up.Listener.Addr().String()), &config.Config{})
	status, body := getVia(t, addr, pool, "example.com")
	if status != http.StatusBadGateway || !strings.Contains(body, "Untrusted server certificate") ||
		!strings.Contains(body, "unknown authority") || strings.Contains(body, "internal app") {
		t.Fatalf("status=%d body=%q", status, body)
	}
	waitLog(t, logs, `"event":"upstream-cert-invalid"`)
}

// 사내 CA 는 upstreamCAFile 로 신뢰하고, 일부 호스트만 upstreamInsecureHosts 로 검증을 건너뜁니다.
// 둘 다 전역 upstreamInsecure 와 달리 지정한 범위에만 적용되어야 합니다.
func TestUpstreamTrustOptions(t *testing.T) {
	up := tlsUpstream(t)
	dst := netip.MustParseAddrPort(up.Listener.Addr().String())

	caFile := filepath.Join(t.TempDir(), "corp-ca.pem")
	if err := os.WriteFile(caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: up.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	addr, pool := tlsFront(t, dst, &config.Config{UpstreamCAFile: caFile})
	if status, body := getVia(t, addr, pool, "example.com"); status != 200 || body != "internal app" {
		t.Fatalf("CA file: status=%d body=%q", status, body)
	}
	// CA 를 더해도 이름 검증은 그대로입니다.
	if status, _ := getVia(t, addr, pool, "other.example.net"); status != http.StatusBadGateway {
		t.Fatalf("CA file must not disable name checks: status=%d", status)
	}

	addr, pool = tlsFront(t, dst, &config.Config{UpstreamInsecureHosts: []string{"*.corp.internal"}})
	if status, body := getVia(t, addr, pool, "intranet.corp.internal"); status != 200 || body != "internal app" {
		t.Fatalf("insecure host: status=%d body=%q", status, body)
	}
	if status, _ := getVia(t, addr, pool, "example.com"); status != http.StatusBadGateway {
		t.Fatalf("unlisted host must still be verified: status=%d", status)
	}
}

// CA 를 아직 신뢰하지 않는 클라이언트의 인증서 거부는 학습하지 않습니다. 학습하면 "CA 설치 전에 먼저
// 접속해 본" 기기가 설치 뒤에도 몇 시간 동안 감청에서 빠지고, 예전에는 다른 사용자까지 빠졌습니다.
func TestCertRejectionFromUntrustedClientNotLearned(t *testing.T) {
	resetAutoBypass()
	logs := captureAudit(t)
	up := tlsUpstream(t)
	dst := netip.MustParseAddrPort(up.Listener.Addr().String())
	addr, _ := tlsFront(t, dst, &config.Config{})

	if _, err := tls.Dial("tcp", addr, &tls.Config{ServerName: "site.example"}); err == nil {
		t.Fatal("a client without the proxy CA must reject it")
	}
	waitLog(t, logs, `"event":"cert-rejected"`)
	if !strings.Contains(logs.String(), `"learned":false`) || !strings.Contains(logs.String(), "install ca.crt") {
		t.Errorf("the rejection should explain that the CA is not installed:\n%s", logs.String())
	}
	if _, ok := AutoBypassed("127.0.0.1:5555", dst, "site.example"); ok {
		t.Fatal("a rejection from a client that never accepted the proxy CA was learned")
	}
}

// CA 를 신뢰하는 클라이언트(프록시 인증서로 핸드셰이크를 마친 적이 있음)가 특정 목적지만 거부하면
// 인증서 피닝입니다. 그 클라이언트에 한해서만 학습합니다.
func TestCertRejectionFromTrustedClientLearnedForThatClient(t *testing.T) {
	resetAutoBypass()
	logs := captureAudit(t)
	up := tlsUpstream(t)
	dst := netip.MustParseAddrPort(up.Listener.Addr().String())
	addr, pool := tlsFront(t, dst, &config.Config{UpstreamInsecure: true})

	// 이 기기는 CA 를 신뢰합니다(일반 사이트는 감청된 채로 정상 동작).
	if status, _ := getVia(t, addr, pool, "normal.example"); status != http.StatusOK {
		t.Fatalf("status=%d", status)
	}
	// 같은 기기의 피닝 앱은 프록시 인증서를 거부합니다.
	if _, err := tls.Dial("tcp", addr, &tls.Config{ServerName: "pinned.example"}); err == nil {
		t.Fatal("the pinned client must reject the proxy certificate")
	}
	waitLog(t, logs, `"event":"auto-bypass-learned"`)
	if !strings.Contains(logs.String(), `"scope":"this-peer"`) {
		t.Errorf("the scope should be logged:\n%s", logs.String())
	}
	reason, ok := AutoBypassed("127.0.0.1:40000", dst, "pinned.example")
	if !ok || !strings.Contains(reason, "client rejected the proxy certificate") {
		t.Fatalf("not learned for the rejecting client: ok=%v reason=%q", ok, reason)
	}
	if _, ok := AutoBypassed("10.13.13.3:40000", dst, "pinned.example"); ok {
		t.Fatal("a client's rejection must not stop interception for other clients")
	}
	if _, ok := AutoBypassed("127.0.0.1:40000", dst, "other.example"); ok {
		t.Fatal("learning must be specific to the destination")
	}

	// TLS 가 아닌 바이트로 실패한 연결은 학습하지 않습니다.
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	io.WriteString(c, "\x16\x03\x01\x00\x05hello")
	io.Copy(io.Discard, c)
	c.Close()
	if _, ok := AutoBypassed("127.0.0.1:40000", dst, ""); ok {
		t.Fatal("a non-certificate failure was learned")
	}
}

// 클라이언트 인증서를 요구하는 서버(mTLS)는 프록시가 대신 인증할 수 없으므로 학습합니다. 학습은
// (피어, SNI) 단위입니다(PRD §7.2).
func TestAutoBypassLearnedFromClientCertRequest(t *testing.T) {
	resetAutoBypass()
	up := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "mtls app")
	}))
	up.TLS = &tls.Config{ClientAuth: tls.RequireAnyClientCert}
	up.StartTLS()
	defer up.Close()
	dst := netip.MustParseAddrPort(up.Listener.Addr().String())
	// 인증서 검증은 건너뛰어 클라이언트 인증서 단계까지 가게 합니다.
	addr, pool := tlsFront(t, dst, &config.Config{UpstreamInsecure: true})

	if status, _ := getVia(t, addr, pool, "mtls.example"); status != http.StatusBadGateway {
		t.Fatalf("status=%d", status)
	}
	reason, ok := AutoBypassed("127.0.0.1:1", dst, "mtls.example")
	if !ok || !strings.Contains(reason, "client certificate") {
		t.Fatalf("mTLS server not learned: ok=%v reason=%q", ok, reason)
	}
	if _, ok := AutoBypassed("10.13.13.3:2", dst, "mtls.example"); ok {
		t.Fatal("learning must be limited to the peer that saw it")
	}
}

// 학습의 키는 터널 주소가 아니라 피어의 공개키입니다. 같은 주소라도 키를 다시 발급하면 다른
// 피어이고, 학습 기간은 1시간입니다.
func TestAutoBypassKeyedByPeerAndExpires(t *testing.T) {
	resetAutoBypass()
	t.Cleanup(func() { audit.SetPeers(nil) })
	a, b := netip.MustParseAddr("10.13.13.2"), netip.MustParseAddr("10.13.13.3")
	audit.SetPeers(map[netip.Addr]audit.Peer{a: {Name: "peer1", PublicKey: "KEY-A"}, b: {Name: "peer2", PublicKey: "KEY-B"}})
	dst := netip.MustParseAddrPort("192.0.2.10:443")
	learnBypass("10.13.13.2:1000", dst, "App.Example.", "test")
	if _, ok := AutoBypassed("10.13.13.2:2000", netip.MustParseAddrPort("198.51.100.1:443"), "app.example"); !ok {
		t.Fatal("the same peer and SNI must match (any address)")
	}
	if _, ok := AutoBypassed("10.13.13.3:1000", dst, "app.example"); ok {
		t.Fatal("another peer matched")
	}
	audit.SetPeers(map[netip.Addr]audit.Peer{a: {Name: "peer1", PublicKey: "KEY-A2"}})
	if _, ok := AutoBypassed("10.13.13.2:2000", dst, "app.example"); ok {
		t.Fatal("a reissued key is a different peer")
	}

	autoBypass.Lock()
	var expires time.Time
	for k, e := range autoBypass.entries {
		expires = e.expires
		e.expires = time.Now().Add(-time.Second)
		autoBypass.entries[k] = e
	}
	autoBypass.Unlock()
	if d := time.Until(expires); d > time.Hour || d < 59*time.Minute {
		t.Fatalf("ttl=%v, want about 1h", d)
	}
	audit.SetPeers(map[netip.Addr]audit.Peer{a: {Name: "peer1", PublicKey: "KEY-A"}})
	if _, ok := AutoBypassed("10.13.13.2:2000", dst, "app.example"); ok {
		t.Fatal("an expired entry matched")
	}
}

// 정책 리로드는 학습 결과를 지웁니다(재시작 없이 초기화하는 수단).
func TestResetAutoBypass(t *testing.T) {
	resetAutoBypass()
	dst := netip.MustParseAddrPort("192.0.2.10:443")
	learnBypass("127.0.0.1:1", dst, "a.example", "test")
	noteClientTrust("127.0.0.1:1")
	learnClientRejection("127.0.0.1:1", dst, "b.example", "test")
	if n := ResetAutoBypass(); n != 2 {
		t.Fatalf("cleared %d entries, want 2", n)
	}
	for _, sni := range []string{"a.example", "b.example"} {
		if _, ok := AutoBypassed("127.0.0.1:1", dst, sni); ok {
			t.Fatalf("%s survived the reset", sni)
		}
	}
}

func TestBypassKey(t *testing.T) {
	dst := netip.MustParseAddrPort("[2001:db8::1]:443")
	if bypassKey(dst, "") != bypassKey(dst, "2001:db8::1") {
		t.Error("SNI-less key must not depend on how the IP is spelled")
	}
	if bypassKey(dst, "App.Example.") != bypassKey(netip.MustParseAddrPort("192.0.2.9:443"), "app.example") {
		t.Error("an SNI key must survive CDN IP changes and spelling differences")
	}
	if bypassKey(dst, "a.example") == bypassKey(dst, "b.example") {
		t.Error("different names are different services")
	}
	if bypassKey(dst, "") == bypassKey(netip.MustParseAddrPort("192.0.2.9:443"), "") {
		t.Error("without SNI the destination IP is the key")
	}
}
