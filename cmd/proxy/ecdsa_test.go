package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"

	"vpnproxy/internal/config"
	"vpnproxy/internal/detect"
	"vpnproxy/internal/policy"
	"vpnproxy/internal/policy/policytest"
	"vpnproxy/internal/tlsmitm"
	"vpnproxy/internal/transparent"
)

// RSA 인증 스위트만 쓰는 클라이언트도 프록시의 RSA 리프로 가로채 감사합니다. 클라이언트가 암호 스위트를
// 골라 감사를 피할 수 없어야 합니다. 두 리프를 모두 쓸 수 없는 클라이언트만 핸드셰이크 전에 통과시키고,
// 그때도 HTTP 차단 규칙이 걸릴 수 있는 호스트는 통과시키지 않습니다.
func TestLegacyClientsAtTheDispatcher(t *testing.T) {
	// 실제 서버는 P-384 ECDSA 인증서를 씁니다. 두 리프를 모두 못 쓰는 클라이언트(P-384 만 지원)가 통과하면
	// 이 인증서를 직접 확인할 수 있습니다.
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "svc.test"},
		DNSNames: []string{"svc.test", "blocked.test"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, _ := x509.ParseCertificate(der)
	realServer := x509.NewCertPool()
	realServer.AddCert(leaf)
	up := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "from-server") }))
	up.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
	up.StartTLS()
	defer up.Close()
	dst := netip.MustParseAddrPort(up.Listener.Addr().String())

	ca, err := tlsmitm.LoadOrCreate(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	proxyRoots := x509.NewCertPool()
	pemBytes, err := os.ReadFile(ca.CertPath())
	if err != nil || !proxyRoots.AppendCertsFromPEM(pemBytes) {
		t.Fatalf("proxy CA: %v", err)
	}
	cfg := policytest.Config(policytest.Deny("http", config.Match{Host: policytest.L("blocked.test")}))
	cfg.UpstreamInsecure = true
	pol, err := policy.Compile(cfg)
	if err != nil {
		t.Fatal(err)
	}
	d := &dispatcher{ca: ca, store: policy.NewStore(&policy.Snapshot{Cfg: cfg, Pol: pol})}

	dial := func(sni string, roots *x509.CertPool, conf *tls.Config) (string, error) {
		server, client := tcpPair(t)
		go func() {
			buf, conn := transparent.ReadPrefixUntil(server, 5*time.Second, 5*time.Second, detect.MaxSniff, classified)
			f := &flow{d: d, pol: pol, src: server.RemoteAddr().String(), dst: dst}
			f.serveClientFirst(conn, buf)
		}()
		conf.ServerName, conf.RootCAs, conf.MaxVersion = sni, roots, tls.VersionTLS12
		c := tls.Client(client, conf)
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(20 * time.Second))
		if err := c.Handshake(); err != nil {
			return "", err
		}
		if _, err := io.WriteString(c, "GET / HTTP/1.1\r\nHost: "+sni+"\r\nConnection: close\r\n\r\n"); err != nil {
			return "", err
		}
		b, err := io.ReadAll(c)
		return string(b), err
	}
	rsaOnly := func() *tls.Config {
		return &tls.Config{CipherSuites: []uint16{tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256}}
	}
	neither := func() *tls.Config {
		return &tls.Config{CipherSuites: []uint16{tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256},
			CurvePreferences: []tls.CurveID{tls.CurveP384}}
	}

	// RSA 전용: 프록시 CA 로 서명한 인증서를 받고(감청), HTTP 규칙이 적용됩니다.
	body, err := dial("svc.test", proxyRoots, rsaOnly())
	if err != nil || !strings.HasSuffix(body, "from-server") {
		t.Fatalf("RSA-only client through the inspection: %q %v", body, err)
	}
	if body, err = dial("blocked.test", proxyRoots, rsaOnly()); err != nil || !strings.HasPrefix(body, "HTTP/1.1 403") {
		t.Fatalf("the HTTP rule must apply to an RSA-only client: %q %v", body, err)
	}

	// 두 리프를 모두 못 쓰는 클라이언트: 통과(실제 서버 인증서).
	if body, err = dial("svc.test", realServer, neither()); err != nil || !strings.HasSuffix(body, "from-server") {
		t.Fatalf("not passed through: %q %v", body, err)
	}
	if _, err := dial("blocked.test", realServer, neither()); err == nil {
		t.Fatal("a host with an HTTP block rule must not be passed through by choosing unusual TLS settings")
	}
}
