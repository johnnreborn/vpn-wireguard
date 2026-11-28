package mysqlproxy

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"log/slog"
	"math/big"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"vpnproxy/internal/config"
	"vpnproxy/internal/policy"
	"vpnproxy/internal/tlsmitm"
)

// selfSigned 는 MySQL 이 자동 생성하는 인증서를 흉내 냅니다. IP SAN 이 없고, 검증자가
// 신뢰할 만한 어떤 곳에서도 발급되지 않았습니다.
func selfSigned(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "MySQL_Server_Auto_Generated_Server_Certificate"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// handshakeResponse 는 주어진 capability 로 HandshakeResponse41 을 만듭니다.
func handshakeResponse(caps uint32, user string) []byte {
	b := make([]byte, 32)
	binary.LittleEndian.PutUint32(b, caps)
	b = append(b, user...)
	return append(b, 0, 0) // NUL + 빈 auth response
}

const protocol41 = 0x00000200 | 0x00008000

// fakeServer 는 서버 쪽을 연기합니다. greeting, 선택적 TLS, 인증 OK 를 거친 뒤 모든
// 명령에 OK 로 응답하고, 받은 원시 명령 패킷을 보고합니다.
func fakeServer(t *testing.T, caps uint32, cert *tls.Certificate, got chan<- []byte) string {
	var conf *tls.Config
	if cert != nil {
		conf = &tls.Config{Certificates: []tls.Certificate{*cert}}
	}
	addr, _ := fakeServerTLS(t, caps, conf, got)
	return addr
}

// fakeServerTLS 는 TLS 설정을 정할 수 있는 fakeServer 입니다. 연결마다 따로 응답하며(프록시의 TLS 확인
// 연결도 받음), 받은 연결 수를 함께 돌려줍니다.
func fakeServerTLS(t *testing.T, caps uint32, conf *tls.Config, got chan<- []byte) (string, *atomic.Int32) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	var accepted atomic.Int32
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			accepted.Add(1)
			go serveFake(c, caps, conf, got)
		}
	}()
	return ln.Addr().String(), &accepted
}

func serveFake(c net.Conn, caps uint32, conf *tls.Config, got chan<- []byte) {
	{
		defer c.Close()
		if err := writePacket(c, 0, greeting(uint16(caps), uint16(caps>>16))); err != nil {
			return
		}
		seq, resp, err := readPacket(c)
		if err != nil {
			return
		}
		var conn net.Conn = c
		if binary.LittleEndian.Uint32(resp)&clientSSL != 0 && len(resp) <= 36 {
			tc := tls.Server(c, conf)
			if err := tc.Handshake(); err != nil {
				return
			}
			conn = tc
			if seq, _, err = readPacket(conn); err != nil {
				return
			}
		}
		if err := writePacket(conn, seq+1, []byte{0x00, 0, 0, 2, 0, 0, 0}); err != nil {
			return
		}
		for {
			_, pkt, err := readPacket(conn)
			if err != nil {
				return
			}
			// 실제 서버처럼 16 MiB 를 넘는 명령은 이어지는 패킷까지 모은 뒤 한 번만 응답합니다.
			for last := len(pkt); last == 0xffffff; {
				_, next, err := readPacket(conn)
				if err != nil {
					return
				}
				pkt, last = append(pkt, next...), len(next)
			}
			got <- pkt
			if err := writePacket(conn, 1, []byte{0x00, 0, 0, 2, 0, 0, 0}); err != nil {
				return
			}
		}
	}
}

type harness struct {
	client net.Conn
	done   chan struct{}
}

func startProxy(t *testing.T, serverAddr string, cfg *config.Config) *harness {
	t.Helper()
	pol, err := policy.Compile(cfg)
	if err != nil {
		t.Fatal(err)
	}
	store := policy.NewStore(&policy.Snapshot{Cfg: cfg, Pol: pol})
	ca, err := tlsmitm.LoadOrCreate(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	done := make(chan struct{})
	go func() {
		defer close(done)
		c, err := ln.Accept()
		if err != nil {
			return
		}
		up, err := net.Dial("tcp", serverAddr)
		if err != nil {
			c.Close()
			return
		}
		Handle(c, up, netip.MustParseAddrPort(serverAddr), ca, store)
	}()
	cli, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cli.Close() })
	_ = cli.SetDeadline(time.Now().Add(5 * time.Second))
	return &harness{client: cli, done: done}
}

// 배포 기본값(CA 미설정)은 자체 서명 서버 인증서를 상대로 TLS 를 완료해야 합니다.
// 그 인증서에 대해 IP 를 검증하던 것이 예전에는 모든 기본 mysql 클라이언트를
// "ERROR 2013 Lost connection" 으로 실패시켰습니다.
func TestTLSWorksAgainstSelfSignedServerByDefault(t *testing.T) {
	cert := selfSigned(t)
	got := make(chan []byte, 1)
	addr := fakeServer(t, clientSSL|protocol41, &cert, got)
	h := startProxy(t, addr, &config.Config{})

	seq, _, err := readPacket(h.client)
	if err != nil {
		t.Fatal(err)
	}
	ssl := make([]byte, 32)
	binary.LittleEndian.PutUint32(ssl, clientSSL|protocol41)
	if err := writePacket(h.client, seq+1, ssl); err != nil {
		t.Fatal(err)
	}
	tc := tls.Client(h.client, &tls.Config{InsecureSkipVerify: true})
	if err := tc.Handshake(); err != nil {
		t.Fatalf("client TLS: %v", err)
	}
	if err := writePacket(tc, seq+2, handshakeResponse(clientSSL|protocol41, "u")); err != nil {
		t.Fatal(err)
	}
	if _, ok, err := readPacket(tc); err != nil || ok[0] != 0x00 {
		t.Fatalf("auth over TLS: %v %v", ok, err)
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
}

// CA 가 설정되어 있으면 신뢰할 수 없는 서버 인증서는 거부되어야 합니다.
func TestUpstreamCAFileRejectsUntrustedServer(t *testing.T) {
	roots := x509.NewCertPool() // 서버가 제시하는 어떤 것도 신뢰하지 않음
	conf := upstreamTLSConfig("10.13.13.2:5000", netip.MustParseAddrPort("127.0.0.1:3306"), roots, tls.VersionTLS12)
	cert := selfSigned(t)
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	if err := conf.VerifyConnection(tls.ConnectionState{PeerCertificates: []*x509.Certificate{leaf}}); err == nil {
		t.Fatal("untrusted certificate accepted")
	}
	// 같은 인증서도 설정된 루트이면 통과합니다.
	roots.AddCert(leaf)
	if err := conf.VerifyConnection(tls.ConnectionState{PeerCertificates: []*x509.Certificate{leaf}}); err != nil {
		t.Fatalf("trusted certificate rejected: %v", err)
	}
}

// 최신 클라이언트는 COM_QUERY 앞에 query attributes 를 붙입니다. 앵커(^)를 쓴 규칙이
// SQL 을 볼 수 있어야 하고, 재작성은 attribute 블록을 온전하게 유지해야 합니다.
func TestQueryAttributesAnchoredBlockAndRewrite(t *testing.T) {
	got := make(chan []byte, 2)
	caps := uint32(protocol41 | clientQueryAttributes)
	addr := fakeServer(t, caps, nil, got)
	h := startProxy(t, addr, &config.Config{
		Rules: []config.Rule{{ID: "no-truncate", Protocol: "mysql",
			Match: config.Match{QueryRegex: `(?i)^\s*TRUNCATE\b`}, Action: config.Action{Type: "deny"}}},
		Modify: config.ModifyConfig{MySQLQuery: []config.BodySub{{Search: "secret", Replace: "masked"}}},
	})

	seq, _, err := readPacket(h.client)
	if err != nil {
		t.Fatal(err)
	}
	if err := writePacket(h.client, seq+1, handshakeResponse(caps, "u")); err != nil {
		t.Fatal(err)
	}
	if _, _, err := readPacket(h.client); err != nil {
		t.Fatal(err)
	}

	// 차단됨: 프록시가 ERR 로 응답하며 전달하지 않습니다.
	if err := writePacket(h.client, 0, append([]byte{comQuery, 0x00, 0x01}, "TRUNCATE TABLE t"...)); err != nil {
		t.Fatal(err)
	}
	seq, resp, err := readPacket(h.client)
	if err != nil {
		t.Fatal(err)
	}
	if resp[0] != 0xff || seq != 1 || !strings.Contains(string(resp), "blocked") {
		t.Fatalf("expected ERR, got seq=%d %q", seq, resp)
	}

	// 재작성됨: 서버는 attribute 접두 바이트와 새 텍스트를 받습니다.
	if err := writePacket(h.client, 0, append([]byte{comQuery, 0x00, 0x01}, "SELECT secret"...)); err != nil {
		t.Fatal(err)
	}
	select {
	case pkt := <-got:
		want := append([]byte{comQuery, 0x00, 0x01}, "SELECT masked"...)
		if string(pkt) != string(want) {
			t.Fatalf("server saw %q want %q", pkt, want)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("query never reached the server")
	}
}

// 압축은 클라이언트에게 숨겨져야 합니다. 릴레이가 압축을 파싱할 수 없기 때문입니다.
func TestCompressionHiddenFromClient(t *testing.T) {
	got := make(chan []byte, 1)
	addr := fakeServer(t, protocol41|clientCompress|clientZstd, nil, got)
	h := startProxy(t, addr, &config.Config{})
	_, greet, err := readPacket(h.client)
	if err != nil {
		t.Fatal(err)
	}
	if caps := greetingCaps(greet); caps&(clientCompress|clientZstd) != 0 || caps&protocol41 == 0 {
		t.Fatalf("caps=%x", caps)
	}
}

func TestRejectConnSendsPreAuthERR(t *testing.T) {
	cli, srv := net.Pipe()
	defer cli.Close()
	go RejectConn(srv, "Host blocked by ACL.")
	seq, pkt, err := readPacket(cli)
	if err != nil {
		t.Fatal(err)
	}
	if seq != 0 || pkt[0] != 0xff || string(pkt[3:]) != "Host blocked by ACL." {
		t.Fatalf("seq=%d pkt=%q", seq, pkt)
	}
}

// 명령 이벤트에는 flow 레코드와 이어 볼 수 있도록 클라이언트 주소가 붙고, 스키마 전환(USE db,
// DataGrip 의 스키마 선택)은 어느 DB 로 바꾸는지 남깁니다.
func TestCommandEventsCarrySrcAndSchema(t *testing.T) {
	var logs syncLog
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&logs, nil)))
	t.Cleanup(func() { slog.SetDefault(old) })

	got := make(chan []byte, 4)
	addr := fakeServer(t, protocol41, nil, got)
	h := startProxy(t, addr, &config.Config{})
	seq, _, err := readPacket(h.client)
	if err != nil {
		t.Fatal(err)
	}
	if err := writePacket(h.client, seq+1, handshakeResponse(protocol41, "u")); err != nil {
		t.Fatal(err)
	}
	if _, _, err := readPacket(h.client); err != nil {
		t.Fatal(err)
	}
	for _, cmd := range [][]byte{append([]byte{comInitDB}, "salesdb"...), append([]byte{comQuery}, "SELECT 1"...)} {
		if err := writePacket(h.client, 0, cmd); err != nil {
			t.Fatal(err)
		}
		if _, _, err := readPacket(h.client); err != nil {
			t.Fatal(err)
		}
	}
	out := logs.String()
	for _, want := range []string{
		`"event":"connect","src":"127.0.0.1:`,
		`"event":"command","src":"127.0.0.1:`, `"cmd":"COM_INIT_DB","db":"salesdb"`,
		`"event":"query","src":"127.0.0.1:`, `"sql":"SELECT 1"`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %s in:\n%s", want, out)
		}
	}
}

type syncLog struct {
	mu  sync.Mutex
	buf strings.Builder
}

func (s *syncLog) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.Write(p)
}

func (s *syncLog) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.String()
}
