package httpproxy

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"vpnproxy/internal/config"
	"vpnproxy/internal/policy"
	"vpnproxy/internal/policy/policytest"
	"vpnproxy/internal/tlsmitm"
	"vpnproxy/internal/transparent"
)

// rsaServer 는 RSA 인증서를 쓰는 업스트림을 띄웁니다. suites 가 nil 이면 Go 기본 스위트입니다.
// offered 에는 프록시가 ClientHello 로 제안한 스위트를 기록합니다.
func rsaServer(t *testing.T, suites []uint16) (*httptest.Server, *x509.CertPool, func() [][]uint16) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "legacy.test"},
		DNSNames: []string{"legacy.test"}, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, _ := x509.ParseCertificate(der)
	pool := x509.NewCertPool()
	pool.AddCert(leaf)
	var mu sync.Mutex
	var offered [][]uint16
	up := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "legacy ok")
	}))
	up.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
		MaxVersion: tls.VersionTLS12, CipherSuites: suites,
		GetConfigForClient: func(h *tls.ClientHelloInfo) (*tls.Config, error) {
			mu.Lock()
			offered = append(offered, append([]uint16(nil), h.CipherSuites...))
			mu.Unlock()
			return nil, nil
		}}
	up.StartTLS()
	t.Cleanup(up.Close)
	return up, pool, func() [][]uint16 { mu.Lock(); defer mu.Unlock(); return append([][]uint16(nil), offered...) }
}

func handshakeWith(addr, sni string, pool *x509.CertPool, suites []uint16) (*tls.ConnectionState, error) {
	c, err := tls.DialWithDialer(&net.Dialer{Timeout: 10 * time.Second}, "tcp", addr, &tls.Config{
		RootCAs: pool, ServerName: sni, MaxVersion: tls.VersionTLS12, CipherSuites: suites})
	if err != nil {
		return nil, err
	}
	defer c.Close()
	st := c.ConnectionState()
	return &st, nil
}

// 리프는 ECDSA P-256 이 기본이고, ECDSA 를 쓸 수 없는 클라이언트에게만 RSA 를 줍니다(PRD §8.1). 둘 다
// 쓸 수 없는 클라이언트만 디스패처가 ClientHello 를 보고 통과시킵니다.
func TestLeafTypePerClient(t *testing.T) {
	ca, err := tlsmitm.LoadOrCreate(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	tls12 := func(suites ...uint16) *tls.Config {
		return &tls.Config{MaxVersion: tls.VersionTLS12, CipherSuites: suites}
	}
	tls10 := func(suites ...uint16) *tls.Config {
		return &tls.Config{MinVersion: tls.VersionTLS10, MaxVersion: tls.VersionTLS10, CipherSuites: suites}
	}
	neither := tls12(tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256)
	neither.CurvePreferences = []tls.CurveID{tls.CurveP384} // P-256 리프를 쓸 수 없고 RSA 스위트도 없음
	for name, tc := range map[string]struct {
		conf *tls.Config
		want tlsmitm.LeafType
	}{
		"modern":                {&tls.Config{}, tlsmitm.LeafECDSA},
		"TLS 1.2 ECDSA":         {tls12(tls.TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA), tlsmitm.LeafECDSA},
		"TLS 1.0 ECDSA":         {tls10(tls.TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA), tlsmitm.LeafECDSA},
		"ECDSA and RSA offered": {tls12(tls.TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA, tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256), tlsmitm.LeafECDSA},
		"ECDHE-RSA only":        {tls12(tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256), tlsmitm.LeafRSA},
		"static RSA only":       {tls12(tls.TLS_RSA_WITH_AES_128_CBC_SHA), tlsmitm.LeafRSA},
		"static RSA TLS 1.0":    {tls10(tls.TLS_RSA_WITH_AES_128_CBC_SHA), tlsmitm.LeafRSA},
		"static RSA 3DES":       {tls10(tls.TLS_RSA_WITH_3DES_EDE_CBC_SHA), tlsmitm.LeafRSA},
		"neither":               {neither, tlsmitm.LeafNone},
	} {
		cli, srv := net.Pipe()
		tc.conf.ServerName, tc.conf.InsecureSkipVerify = "svc.test", true
		done := make(chan struct{})
		go func() { defer close(done); _ = tls.Client(cli, tc.conf).Handshake() }()
		hello, _ := transparent.PeekHello(srv, 5*time.Second)
		_ = srv.Close()
		_ = cli.Close()
		<-done
		if hello == nil {
			t.Fatalf("%s: ClientHello not parsed", name)
		}
		if got := ca.LeafFor(hello); got != tc.want {
			t.Errorf("%s: leaf=%v, want %v", name, got, tc.want)
		}
		if got := ca.ClientSupportsLeaf(hello); got != (tc.want != tlsmitm.LeafNone) {
			t.Errorf("%s: supports=%v", name, got)
		}
	}
	if !ca.ClientSupportsLeaf(nil) || ca.LeafFor(nil) != tlsmitm.LeafECDSA {
		t.Error("an unparsable hello must be handled as before")
	}
}

// RSA 인증 스위트만 쓰는 레거시 클라이언트도 감사를 피하지 못합니다. 프록시의 CA 가 서명한 RSA 리프로
// 가로채고, HTTP/2 는 그 리프에 맞는 AEAD 스위트가 있을 때만 씁니다.
func TestRSAClientsAreInspected(t *testing.T) {
	logs := captureAudit(t)
	up := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "app "+r.Proto)
	}))
	up.TLS = &tls.Config{NextProtos: []string{"h2", "http/1.1"}}
	up.EnableHTTP2 = true
	up.StartTLS()
	t.Cleanup(up.Close)
	cfg := policytest.Config(policytest.Deny("http", config.Match{Host: policytest.L("*"), PathPrefix: "/admin"}))
	cfg.UpstreamInsecure = true
	addr, pool := tlsFront(t, netip.MustParseAddrPort(up.Listener.Addr().String()), cfg)

	for name, tc := range map[string]struct {
		suites []uint16
		min    uint16
		proto  string
		leaf   x509.PublicKeyAlgorithm
	}{
		"static RSA":             {[]uint16{tls.TLS_RSA_WITH_AES_128_CBC_SHA}, tls.VersionTLS12, "HTTP/1.1", x509.RSA},
		"static RSA, TLS 1.0":    {[]uint16{tls.TLS_RSA_WITH_AES_128_CBC_SHA}, tls.VersionTLS10, "HTTP/1.1", x509.RSA},
		"ECDHE-RSA CBC":          {[]uint16{tls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA}, tls.VersionTLS12, "HTTP/1.1", x509.RSA},
		"ECDHE-RSA AEAD uses h2": {[]uint16{tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256}, tls.VersionTLS12, "HTTP/2.0", x509.RSA},
		// ECDSA 를 CBC 로만, AEAD 는 RSA 로만 제안: ECDSA 리프를 주므로 CBC 로 맺어지고 h2 를 쓰면 끊깁니다.
		"ECDSA CBC with RSA AEAD": {[]uint16{tls.TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA, tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256},
			tls.VersionTLS12, "HTTP/1.1", x509.ECDSA},
	} {
		maxVersion := uint16(tls.VersionTLS12)
		if tc.min == tls.VersionTLS10 {
			maxVersion = tls.VersionTLS10
		}
		var leaf x509.PublicKeyAlgorithm
		c := &http.Client{Timeout: 20 * time.Second, Transport: &http.Transport{
			ForceAttemptHTTP2: true,
			TLSClientConfig: &tls.Config{RootCAs: pool, ServerName: "rsa.test", MinVersion: tc.min, MaxVersion: maxVersion,
				CipherSuites: tc.suites, NextProtos: []string{"h2", "http/1.1"},
				VerifyConnection: func(cs tls.ConnectionState) error {
					leaf = cs.PeerCertificates[0].PublicKeyAlgorithm
					return nil
				}},
		}}
		resp, err := c.Get("https://" + addr + "/" + strings.ReplaceAll(name, " ", "-"))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK || resp.Proto != tc.proto || string(body) != "app "+tc.proto || leaf != tc.leaf {
			t.Errorf("%s: status=%d proto=%s leaf=%v body=%q", name, resp.StatusCode, resp.Proto, leaf, body)
		}
		resp, err = c.Get("https://" + addr + "/admin")
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Errorf("%s: the HTTP rule must apply: %d", name, resp.StatusCode)
		}
		c.CloseIdleConnections()
	}
	waitLog(t, logs, `"path":"/static-RSA"`)
}

// 업스트림 TLS 의 하한은 1.2 이고 upstream_tls.min_version 으로만 낮춥니다(PRD §8.3).
func TestUpstreamMinimumTLSVersion(t *testing.T) {
	old := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "tls10 ok")
	}))
	old.TLS = &tls.Config{MinVersion: tls.VersionTLS10, MaxVersion: tls.VersionTLS10}
	old.StartTLS()
	t.Cleanup(old.Close)
	dst := netip.MustParseAddrPort(old.Listener.Addr().String())

	resetAutoBypass()
	addr, pool := tlsFront(t, dst, &config.Config{UpstreamInsecure: true})
	status, body := getVia(t, addr, pool, "old.test")
	if status != http.StatusBadGateway || !strings.Contains(body, "min_version") {
		t.Fatalf("TLS 1.0 upstream accepted by default: status=%d body=%q", status, body)
	}
	resetAutoBypass()

	addr, pool = tlsFront(t, dst, &config.Config{UpstreamInsecure: true, UpstreamMinVersion: "1.0"})
	if status, body := getVia(t, addr, pool, "old.test"); status != http.StatusOK || body != "tls10 ok" {
		t.Fatalf("min_version 1.0: status=%d body=%q", status, body)
	}
	// TLS 1.0 에서 h2 를 고르는 서버(HTTP/2 를 켠 구형 설정)는 h2 로는 요청을 받지 않으므로 HTTP/1.1 로
	// 맺어야 합니다. 클라이언트도 같은 버전을 받습니다.
	h2old := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "tls10 "+r.Proto)
	}))
	h2old.EnableHTTP2 = true
	h2old.TLS = &tls.Config{MinVersion: tls.VersionTLS10, MaxVersion: tls.VersionTLS10, NextProtos: []string{"h2", "http/1.1"}}
	h2old.StartTLS()
	t.Cleanup(h2old.Close)
	addr, pool = tlsFront(t, netip.MustParseAddrPort(h2old.Listener.Addr().String()),
		&config.Config{UpstreamInsecure: true, UpstreamMinVersion: "1.0"})
	c := &http.Client{Timeout: 20 * time.Second, Transport: &http.Transport{
		ForceAttemptHTTP2: true, TLSClientConfig: &tls.Config{RootCAs: pool, ServerName: "old.test"}}}
	resp, err := c.Get("https://" + addr + "/")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(b) != "tls10 HTTP/1.1" || resp.ProtoMajor != 1 {
		t.Fatalf("h2 over TLS 1.0: status=%d client=%s body=%q", resp.StatusCode, resp.Proto, b)
	}
	if _, err := policy.Compile(&config.Config{UpstreamMinVersion: "1.4"}); err == nil {
		t.Fatal("an unknown min_version must be rejected")
	}
}

// 정적 RSA 키 교환만 지원하는 레거시 서버도 프록시를 거쳐 동작해야 합니다(예전에는 502). 레거시
// 스위트는 그것이 필요한 서버에만 쓰고, 최신 서버에는 제안하지 않습니다.
func TestLegacyUpstreamRetriedWithCompatSuites(t *testing.T) {
	legacy, _, _ := rsaServer(t, []uint16{tls.TLS_RSA_WITH_AES_128_CBC_SHA})
	ldst := netip.MustParseAddrPort(legacy.Listener.Addr().String())
	addr, pool := tlsFront(t, ldst, &config.Config{UpstreamInsecure: true})
	status, body := getVia(t, addr, pool, "legacy.test")
	if status != http.StatusOK || body != "legacy ok" {
		t.Fatalf("legacy upstream through the proxy: status=%d body=%q", status, body)
	}
	if !isLegacyUpstream(ldst) {
		t.Error("a legacy upstream should be remembered so the next connection skips the failed attempt")
	}

	modern, _, offered := rsaServer(t, nil)
	maddr, mpool := tlsFront(t, netip.MustParseAddrPort(modern.Listener.Addr().String()), &config.Config{UpstreamInsecure: true})
	if status, _ := getVia(t, maddr, mpool, "legacy.test"); status != http.StatusOK {
		t.Fatalf("modern upstream: status=%d", status)
	}
	weak := map[uint16]bool{tls.TLS_RSA_WITH_AES_128_CBC_SHA: true, tls.TLS_RSA_WITH_3DES_EDE_CBC_SHA: true,
		tls.TLS_RSA_WITH_AES_128_GCM_SHA256: true, tls.TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA: true}
	for _, hello := range offered() {
		for _, id := range hello {
			if weak[id] {
				t.Fatalf("legacy suite %#04x offered to a modern server", id)
			}
		}
	}
}

// 레거시 스위트로도 맺을 수 없는 서버는 사유를 담은 페이지로 알리고, 목적지를 통과로 학습해 다음
// 연결은 직접 맺게 합니다(지원하지 않는 상대는 손대지 않는다는 원칙).
func TestIncompatibleUpstreamLearnedAsBypass(t *testing.T) {
	resetAutoBypass()
	// 어떤 ClientHello 에도 handshake_failure 경고로 답하는 서버.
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
			go func() {
				defer c.Close()
				buf := make([]byte, 4096)
				_, _ = c.Read(buf)
				_, _ = c.Write([]byte{0x15, 0x03, 0x01, 0x00, 0x02, 0x02, 0x28})
			}()
		}
	}()
	dst := netip.MustParseAddrPort(ln.Addr().String())
	addr, pool := tlsFront(t, dst, &config.Config{UpstreamInsecure: true})
	status, body := getVia(t, addr, pool, "odd.test")
	if status != http.StatusBadGateway || !strings.Contains(body, "Incompatible TLS server") {
		t.Fatalf("status=%d body=%q", status, body)
	}
	reason, ok := AutoBypassed("127.0.0.1:1", dst, "odd.test")
	if !ok || !strings.Contains(reason, "incompatible") {
		t.Fatalf("incompatible upstream not learned: ok=%v reason=%q", ok, reason)
	}
}

// HTTP/2 는 CBC·정적 RSA 같은 금지 스위트 위에서 쓸 수 없습니다(RFC 7540 §9.2.2, Go 의 http2 서버는
// 연결을 거절). 그런 스위트만 제안하는 레거시 클라이언트에는 h2 를 제안하지 말고 HTTP/1.1 로 받아야
// 합니다. 그렇지 않으면 핸드셰이크는 되는데 응답 없이 끊깁니다.
func TestLegacyCipherClientNotOfferedH2(t *testing.T) {
	up, _, _ := rsaServer(t, nil)
	addr, pool := tlsFront(t, netip.MustParseAddrPort(up.Listener.Addr().String()), &config.Config{UpstreamInsecure: true})
	c := &http.Client{Timeout: 20 * time.Second, Transport: &http.Transport{
		ForceAttemptHTTP2: true,
		TLSClientConfig: &tls.Config{RootCAs: pool, ServerName: "legacy.test", MaxVersion: tls.VersionTLS12,
			CipherSuites: []uint16{tls.TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA}, NextProtos: []string{"h2", "http/1.1"}},
	}}
	resp, err := c.Get("https://" + addr + "/")
	if err != nil {
		t.Fatalf("legacy-cipher client with h2 in ALPN failed: %v", err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK || string(b) != "legacy ok" || resp.ProtoMajor != 1 {
		t.Fatalf("status=%d proto=%s body=%q", resp.StatusCode, resp.Proto, b)
	}
}
