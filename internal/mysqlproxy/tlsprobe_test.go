package mysqlproxy

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/pem"
	"net"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"

	"vpnproxy/internal/config"
	"vpnproxy/internal/policy/policytest"
)

func legacyTLSConf(cert tls.Certificate) *tls.Config {
	return &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS10, MaxVersion: tls.VersionTLS10}
}

// sslRequest 는 클라이언트처럼 SSLRequest 를 보냅니다.
func sslRequest(t *testing.T, h *harness) byte {
	t.Helper()
	seq, _, err := readPacket(h.client)
	if err != nil {
		t.Fatal(err)
	}
	ssl := make([]byte, 32)
	binary.LittleEndian.PutUint32(ssl, clientSSL|protocol41)
	if err := writePacket(h.client, seq+1, ssl); err != nil {
		t.Fatal(err)
	}
	return seq + 2
}

// TLS 1.0 만 지원하는 서버(구형 MySQL)는 프록시가 TLS 1.2 하한으로 맺을 수 없습니다. 차단 규칙이 걸리지 않는
// 서버면 첫 연결부터 통과시켜, 클라이언트가 서버와 직접 TLS 를 맺고 쿼리를 보낼 수 있어야 합니다.
func TestLegacyTLSServerIsPassedThrough(t *testing.T) {
	logs := captureLogs(t)
	cert := selfSigned(t)
	got := make(chan []byte, 4)
	addr, accepted := fakeServerTLS(t, clientSSL|protocol41, legacyTLSConf(cert), got)
	h := startProxy(t, addr, &config.Config{})
	seq := sslRequest(t, h)

	leaf, _ := x509.ParseCertificate(cert.Certificate[0])
	roots := x509.NewCertPool()
	roots.AddCert(leaf)
	tc := tls.Client(h.client, &tls.Config{MinVersion: tls.VersionTLS10, MaxVersion: tls.VersionTLS10,
		RootCAs: roots, ServerName: leaf.Subject.CommonName, InsecureSkipVerify: true})
	if err := tc.Handshake(); err != nil {
		t.Fatalf("the first connection must work: %v", err)
	}
	if !tc.ConnectionState().PeerCertificates[0].Equal(leaf) {
		t.Fatal("the client did not reach the server directly (got the proxy's certificate)")
	}
	if err := writePacket(tc, seq, handshakeResponse(clientSSL|protocol41, "u")); err != nil {
		t.Fatal(err)
	}
	if _, ok, err := readPacket(tc); err != nil || ok[0] != 0x00 {
		t.Fatalf("auth over the passed-through TLS: %x %v", ok, err)
	}
	if err := writePacket(tc, 0, append([]byte{comQuery}, "SELECT 1"...)); err != nil {
		t.Fatal(err)
	}
	select {
	case pkt := <-got:
		if string(pkt[1:]) != "SELECT 1" {
			t.Fatalf("server saw %q", pkt)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("query never reached the server")
	}
	out := logs.String()
	if !strings.Contains(out, `"event":"tls-passthrough"`) || !strings.Contains(out, "does not support TLS 1.2 or later") ||
		!strings.Contains(out, `"action":"bypass"`) {
		t.Errorf("passthrough not audited:\n%s", out)
	}
	if n := accepted.Load(); n != 2 {
		t.Errorf("want the real connection and one check, got %d connections", n)
	}
}

// 차단 규칙이 걸릴 수 있는 서버는 통과시키지 않습니다(통과시키면 그 서버에서 규칙이 적용되지 않음). 대신
// 연결 끊김이 아니라 사유와 조치를 담은 ERR 로 알립니다.
func TestLegacyTLSServerWithRulesIsExplained(t *testing.T) {
	logs := captureLogs(t)
	cert := selfSigned(t)
	addr, accepted := fakeServerTLS(t, clientSSL|protocol41, legacyTLSConf(cert), make(chan []byte, 4))
	h := startProxy(t, addr, policytest.Config(policytest.Deny("mysql", config.Match{QueryRegex: "DROP"})))
	seq := sslRequest(t, h)
	tc := tls.Client(h.client, &tls.Config{InsecureSkipVerify: true})
	if err := tc.Handshake(); err != nil {
		t.Fatal(err)
	}
	if err := writePacket(tc, seq, handshakeResponse(clientSSL|protocol41, "u")); err != nil {
		t.Fatal(err)
	}
	gotSeq, pkt, err := readPacket(tc)
	if err != nil || pkt[0] != 0xff || gotSeq != seq+1 {
		t.Fatalf("want ERR seq %d, got seq=%d %q %v", seq+1, gotSeq, pkt, err)
	}
	if msg := string(pkt[3:]); !strings.Contains(msg, "does not support TLS 1.2") || !strings.Contains(msg, "upstream_tls.min_version") {
		t.Fatalf("message %q", msg)
	}
	if n := accepted.Load(); n != 1 {
		t.Errorf("no check connection is needed when the connection cannot be passed through: %d connections", n)
	}
	if out := logs.String(); !strings.Contains(out, `"action":"block","rule_id":"builtin:mysql-upstream-tls"`) {
		t.Errorf("the refusal must be audited as a block:\n%s", out)
	}
}

// upstream_tls.min_version 을 낮추면 같은 서버도 가로채서 검사합니다.
func TestLegacyTLSServerInspectedWithLowerFloor(t *testing.T) {
	cert := selfSigned(t)
	got := make(chan []byte, 4)
	addr, _ := fakeServerTLS(t, clientSSL|protocol41, legacyTLSConf(cert), got)
	cfg := policytest.Config(policytest.Deny("mysql", config.Match{QueryRegex: "DROP"}))
	cfg.UpstreamMinVersion = "1.0"
	h := startProxy(t, addr, cfg)
	seq := sslRequest(t, h)
	tc := tls.Client(h.client, &tls.Config{InsecureSkipVerify: true})
	if err := tc.Handshake(); err != nil {
		t.Fatal(err)
	}
	if tc.ConnectionState().Version != tls.VersionTLS13 {
		t.Errorf("the client leg is independent of the server's TLS version: %x", tc.ConnectionState().Version)
	}
	if err := writePacket(tc, seq, handshakeResponse(clientSSL|protocol41, "u")); err != nil {
		t.Fatal(err)
	}
	if _, ok, err := readPacket(tc); err != nil || ok[0] != 0x00 {
		t.Fatalf("auth: %x %v", ok, err)
	}
	if err := writePacket(tc, 0, append([]byte{comQuery}, "DROP TABLE x"...)); err != nil {
		t.Fatal(err)
	}
	if _, pkt, err := readPacket(tc); err != nil || pkt[0] != 0xff {
		t.Fatalf("the rule must apply to the inspected connection: %q %v", pkt, err)
	}
}

// 서버 TLS 가 다른 이유로 실패해도(인증서 검증) 클라이언트는 사유를 봅니다.
func TestUpstreamTLSFailureIsExplained(t *testing.T) {
	cert := selfSigned(t)
	addr, _ := fakeServerTLS(t, clientSSL|protocol41, &tls.Config{Certificates: []tls.Certificate{cert}}, make(chan []byte, 4))
	caFile := t.TempDir() + "/other.pem"
	other := selfSigned(t)
	writePEM(t, caFile, other.Certificate[0])
	h := startProxy(t, addr, &config.Config{MySQL: config.MySQLConfig{UpstreamCAFile: caFile}})
	seq := sslRequest(t, h)
	tc := tls.Client(h.client, &tls.Config{InsecureSkipVerify: true})
	if err := tc.Handshake(); err != nil {
		t.Fatal(err)
	}
	_ = writePacket(tc, seq, handshakeResponse(clientSSL|protocol41, "u"))
	if _, pkt, err := readPacket(tc); err != nil || pkt[0] != 0xff || !strings.Contains(string(pkt), "TLS with the MySQL server") {
		t.Fatalf("%q %v", pkt, err)
	}
}

// 확인 결과는 서버와 버전 하한별로 기억하고, 일시적 실패는 기억하지 않습니다.
func TestTLSProbeVerdicts(t *testing.T) {
	cert := selfSigned(t)
	legacy, n := fakeServerTLS(t, clientSSL|protocol41, legacyTLSConf(cert), make(chan []byte, 1))
	modern, _ := fakeServerTLS(t, clientSSL|protocol41, &tls.Config{Certificates: []tls.Certificate{cert}}, make(chan []byte, 1))
	ap := netip.MustParseAddrPort

	if v, reason := upstreamTLSVerdict(ap(legacy), tls.VersionTLS12); v != tlsIncompatible || reason == "" {
		t.Fatalf("legacy: %v %q", v, reason)
	}
	if v, _ := upstreamTLSVerdict(ap(legacy), tls.VersionTLS12); v != tlsIncompatible || n.Load() != 1 {
		t.Fatalf("the verdict must be remembered: %v after %d connections", v, n.Load())
	}
	if v, _ := upstreamTLSVerdict(ap(legacy), tls.VersionTLS10); v != tlsCompatible {
		t.Fatalf("with a lower floor the server is compatible: %v", v)
	}
	if v, _ := upstreamTLSVerdict(ap(modern), tls.VersionTLS12); v != tlsCompatible {
		t.Fatalf("modern: %v", v)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	dead := ap(ln.Addr().String())
	ln.Close()
	if v, _ := upstreamTLSVerdict(dead, tls.VersionTLS12); v != tlsUnknown {
		t.Fatalf("unreachable: %v", v)
	}
	probes.Lock()
	_, cached := probes.m[probeKey{dst: dead, floor: tls.VersionTLS12}]
	probes.Unlock()
	if cached {
		t.Fatal("a transient failure must not be remembered")
	}
}

func writePEM(t *testing.T, path string, der []byte) {
	t.Helper()
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
}

// RSA 인증 스위트만 쓰는 구형 클라이언트(yaSSL 기반 MySQL 5.x 등)도 프록시의 RSA 리프로 가로채 쿼리를
// 감사하고 규칙을 적용합니다.
func TestRSAOnlyClientIsInspected(t *testing.T) {
	logs := captureLogs(t)
	cert := selfSigned(t)
	got := make(chan []byte, 4)
	addr := fakeServer(t, clientSSL|protocol41, &cert, got)
	h := startProxy(t, addr, policytest.Config(policytest.Deny("mysql", config.Match{QueryRegex: "DROP"})))
	seq := sslRequest(t, h)
	tc := tls.Client(h.client, &tls.Config{InsecureSkipVerify: true, MaxVersion: tls.VersionTLS12,
		CipherSuites: []uint16{tls.TLS_RSA_WITH_AES_128_CBC_SHA}})
	if err := tc.Handshake(); err != nil {
		t.Fatal(err)
	}
	if alg := tc.ConnectionState().PeerCertificates[0].PublicKeyAlgorithm; alg != x509.RSA {
		t.Fatalf("leaf %v", alg)
	}
	if err := writePacket(tc, seq, handshakeResponse(clientSSL|protocol41, "u")); err != nil {
		t.Fatal(err)
	}
	if _, ok, err := readPacket(tc); err != nil || ok[0] != 0x00 {
		t.Fatalf("auth: %x %v", ok, err)
	}
	if err := writePacket(tc, 0, append([]byte{comQuery}, "SELECT 7"...)); err != nil {
		t.Fatal(err)
	}
	<-got
	if _, pkt, err := readPacket(tc); err != nil || pkt[0] != 0x00 {
		t.Fatalf("%q %v", pkt, err)
	}
	if err := writePacket(tc, 0, append([]byte{comQuery}, "DROP TABLE x"...)); err != nil {
		t.Fatal(err)
	}
	if _, pkt, err := readPacket(tc); err != nil || pkt[0] != 0xff {
		t.Fatalf("the rule must apply: %q %v", pkt, err)
	}
	out := logs.String()
	if !strings.Contains(out, `"sql":"SELECT 7"`) || strings.Contains(out, `"event":"tls-passthrough"`) {
		t.Errorf("not inspected:\n%s", out)
	}
}
