package transparent

import (
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/netip"
	"strings"
	"syscall"
	"testing"
	"time"
)

// 프로토콜을 모르는 차단 흐름은 FIN(정상 종료처럼 보임)이 아니라 RST 로 끊겨야 합니다. 래퍼를
// 거쳐도 마찬가지입니다.
func TestResetSendsRST(t *testing.T) {
	cli, srv := tcpPair(t)
	defer cli.Close()
	wrapped := NewPrefixConn(NewCountingConn(srv), []byte("x"))
	Reset(wrapped)

	_ = cli.SetReadDeadline(time.Now().Add(3 * time.Second))
	_, err := cli.Read(make([]byte, 1))
	if !errors.Is(err, syscall.ECONNRESET) {
		t.Fatalf("read err=%v, want ECONNRESET", err)
	}
}

// 클라이언트가 보낸 데이터를 읽지 않은 채 닫아도 응답이 RST 에 묻히지 않고 전달되어야 합니다.
func TestCloseAfterReplyDeliversReply(t *testing.T) {
	cli, srv := tcpPair(t)
	defer cli.Close()
	if _, err := cli.Write(make([]byte, 64<<10)); err != nil { // 서버가 읽지 않는 요청 본문
		t.Fatal(err)
	}
	time.Sleep(50 * time.Millisecond)
	go func() {
		_, _ = srv.Write([]byte("421 blocked\r\n"))
		CloseAfterReply(srv, time.Second)
	}()

	_ = cli.SetReadDeadline(time.Now().Add(3 * time.Second))
	got, err := io.ReadAll(cli)
	if err != nil {
		t.Fatalf("read: %v (got %q)", err, got)
	}
	if string(got) != "421 blocked\r\n" {
		t.Fatalf("got %q", got)
	}
}

// 인스펙션하지 않는 TLS 의 차단은 인증서 없이 access_denied alert 로 끝나야 합니다(PRD §10.2). TLS 1.2·1.3
// 클라이언트 모두 협상 전의 TLS 1.0 레코드 버전 alert 를 받아들여야 합니다.
func TestRejectTLSSendsAccessDenied(t *testing.T) {
	for _, maxVer := range []uint16{tls.VersionTLS12, tls.VersionTLS13} {
		cli, srv := tcpPair(t)
		go func() {
			hello, conn := PeekHello(srv, 3*time.Second)
			if hello == nil {
				t.Error("no ClientHello")
			}
			RejectTLS(conn)
		}()
		c := tls.Client(cli, &tls.Config{ServerName: "blocked.test", MaxVersion: maxVer})
		_ = c.SetDeadline(time.Now().Add(5 * time.Second))
		err := c.Handshake()
		c.Close()
		if err == nil || !strings.Contains(err.Error(), "access denied") {
			t.Fatalf("max %#x: handshake err=%v, want an access_denied alert", maxVer, err)
		}
	}
}

func TestCountingConn(t *testing.T) {
	cli, srv := tcpPair(t)
	defer cli.Close()
	cc := NewCountingConn(srv)
	defer cc.Close()

	go func() { _, _ = cli.Write([]byte("hello")) }()
	buf := make([]byte, 5)
	if _, err := io.ReadFull(cc, buf); err != nil {
		t.Fatal(err)
	}
	if _, err := cc.Write([]byte("hi")); err != nil {
		t.Fatal(err)
	}
	if in, out := cc.Counts(); in != 5 || out != 2 {
		t.Fatalf("in=%d out=%d", in, out)
	}

	// half-close 는 래퍼를 지나 전달되어야 합니다(Splice 가 EOF 를 알리는 방법).
	if err := cc.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	_ = cli.SetReadDeadline(time.Now().Add(3 * time.Second))
	got, err := io.ReadAll(cli)
	if err != nil || string(got) != "hi" {
		t.Fatalf("got %q err=%v", got, err)
	}
}

func TestIsLocalAddr(t *testing.T) {
	for _, tc := range []struct {
		addr  string
		local bool
	}{
		{"127.0.0.1", true},
		{"::1", true},
		{"::ffff:127.0.0.1", true},
		{"0.0.0.0", true},
		{"192.0.2.1", false}, // TEST-NET-1, 어느 인터페이스에도 없음
		{"2001:db8::1", false},
	} {
		if got := IsLocalAddr(netip.MustParseAddr(tc.addr)); got != tc.local {
			t.Errorf("IsLocalAddr(%s)=%v, want %v", tc.addr, got, tc.local)
		}
	}
	// 이 호스트의 실제 인터페이스 주소도 로컬입니다.
	addrs, _ := net.InterfaceAddrs()
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok {
			if ip, ok := netip.AddrFromSlice(n.IP); ok && !IsLocalAddr(ip) {
				t.Errorf("interface address %s not seen as local", ip)
			}
		}
	}
}
