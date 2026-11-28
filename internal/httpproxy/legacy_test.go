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

// RSA 인증 스위트만 쓰는 레거시 클라이언트도 가로채야 합니다. 예전에는 프록시가 ECDSA 리프만 써서
// 직접 접속은 되는데 프록시를 거치면 "handshake failure" 로 깨졌습니다.
func TestLegacyClientGetsRSALeaf(t *testing.T) {
	up, _, _ := rsaServer(t, nil)
	addr, pool := tlsFront(t, netip.MustParseAddrPort(up.Listener.Addr().String()), &config.Config{UpstreamInsecure: true})

	for name, suites := range map[string][]uint16{
		"ECDHE-RSA only":  {tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, tls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA},
		"static RSA only": {tls.TLS_RSA_WITH_AES_128_CBC_SHA},
	} {
		st, err := handshakeWith(addr, "legacy.test", pool, suites)
		if err != nil {
			t.Fatalf("%s: legacy client failed through the proxy: %v", name, err)
		}
		if alg := st.PeerCertificates[0].PublicKeyAlgorithm; alg != x509.RSA {
			t.Errorf("%s: leaf key %v, want RSA", name, alg)
		}
	}

	// 최신 클라이언트는 여전히 ECDSA 리프와 최신 스위트를 받습니다.
	c, err := tls.Dial("tcp", addr, &tls.Config{RootCAs: pool, ServerName: "modern.test"})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	st := c.ConnectionState()
	if alg := st.PeerCertificates[0].PublicKeyAlgorithm; alg != x509.ECDSA {
		t.Errorf("modern client got a %v leaf, want ECDSA", alg)
	}
	if st.Version != tls.VersionTLS13 {
		t.Errorf("modern client negotiated %x, want TLS 1.3", st.Version)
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
	reason, ok := AutoBypassed("10.13.13.9:1", dst, "odd.test")
	if !ok || !strings.Contains(reason, "incompatible") {
		t.Fatalf("incompatible upstream not learned for all clients: ok=%v reason=%q", ok, reason)
	}
}

// 업스트림 TLS 를 Transport 대신 handshakeUpstream 으로 맺어도, 서버가 h2 를 지원하면 업스트림 구간은
// 계속 HTTP/2 여야 합니다(ALPN 결과를 Transport 가 이어받음).
func TestTLSUpstreamStillNegotiatesH2(t *testing.T) {
	up := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "upstream="+r.Proto)
	}))
	up.EnableHTTP2 = true
	up.StartTLS()
	t.Cleanup(up.Close)
	addr, pool := tlsFront(t, netip.MustParseAddrPort(up.Listener.Addr().String()), &config.Config{UpstreamInsecure: true})
	status, body := getVia(t, addr, pool, "h2.test")
	if status != http.StatusOK || body != "upstream=HTTP/2.0" {
		t.Fatalf("status=%d body=%q", status, body)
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
			CipherSuites: []uint16{tls.TLS_RSA_WITH_AES_128_CBC_SHA}, NextProtos: []string{"h2", "http/1.1"}},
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
