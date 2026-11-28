package transparent

import (
	"crypto/tls"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

func tcpPair(t *testing.T) (client, server net.Conn) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	ch := make(chan net.Conn, 1)
	go func() { c, _ := ln.Accept(); ch <- c }()
	client, err = net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	return client, <-ch
}

func atLeast(n int) func([]byte) bool {
	return func(b []byte) bool { return len(b) >= n }
}

func TestReadPrefixReplaysFullStream(t *testing.T) {
	client, server := tcpPair(t)
	defer client.Close()
	defer server.Close()

	msg := "GET / HTTP/1.1\r\nHost: x\r\n\r\n"
	go func() { _, _ = client.Write([]byte(msg)) }()

	buf, wrapped := ReadPrefixUntil(server, time.Second, time.Second, 16, atLeast(5))
	if len(buf) < 5 || string(buf[:4]) != "GET " {
		t.Fatalf("prefix wrong: %q", buf)
	}
	got, _ := io.ReadAll(io.LimitReader(wrapped, int64(len(msg))))
	if string(got) != msg {
		t.Fatalf("replayed stream mismatch:\n got=%q\nwant=%q", got, msg)
	}
}

// 침묵하는(서버-우선) 상대는 빈 prefix 로 타임아웃되어야 하고, 감싼 conn 에 대한 이후의
// 읽기는 여전히 성공해야 합니다. 즉 발동한 읽기 데드라인이 래치된 오류를 남기면
// 안 됩니다.
func TestReadPrefixNoLatchedTimeout(t *testing.T) {
	client, server := tcpPair(t)
	defer client.Close()
	defer server.Close()

	buf, wrapped := ReadPrefixUntil(server, 150*time.Millisecond, time.Second, 16, atLeast(5))
	if len(buf) != 0 {
		t.Fatalf("expected empty prefix on silent peer, got %q", buf)
	}
	go func() { time.Sleep(30 * time.Millisecond); _, _ = client.Write([]byte("LATE")) }()
	b := make([]byte, 4)
	if _, err := io.ReadFull(wrapped, b); err != nil {
		t.Fatalf("read after timed-out prefix read failed (latched error?): %v", err)
	}
	if string(b) != "LATE" {
		t.Fatalf("got %q", b)
	}
}

func TestReadPrefixZeroWaitDoesNotRead(t *testing.T) {
	client, server := tcpPair(t)
	defer client.Close()
	defer server.Close()
	_, _ = client.Write([]byte("hello"))
	buf, wrapped := ReadPrefixUntil(server, 0, time.Second, 16, atLeast(1))
	if len(buf) != 0 {
		t.Fatalf("zero wait must not read, got %q", buf)
	}
	b := make([]byte, 5)
	if _, err := io.ReadFull(wrapped, b); err != nil || string(b) != "hello" {
		t.Fatalf("got %q err=%v", b, err)
	}
}

// 상대가 토큰의 일부를 보낸 뒤에는 더 긴 "rest" 대기가 적용되므로, 토큰 중간에서 잠시
// 멈추는 것으로는 분류를 피할 수 없습니다.
func TestReadPrefixKeepsWaitingMidToken(t *testing.T) {
	client, server := tcpPair(t)
	defer client.Close()
	defer server.Close()
	go func() {
		_, _ = client.Write([]byte("GE"))
		time.Sleep(200 * time.Millisecond)
		_, _ = client.Write([]byte("T /"))
	}()
	buf, _ := ReadPrefixUntil(server, 50*time.Millisecond, 2*time.Second, 16, atLeast(5))
	if string(buf) != "GET /" {
		t.Fatalf("got %q", buf)
	}
}

func TestFirstSpeakerServer(t *testing.T) {
	cli, cliPeer := tcpPair(t)
	srv, srvPeer := tcpPair(t)
	defer cli.Close()
	defer cliPeer.Close()
	defer srv.Close()
	defer srvPeer.Close()

	_, _ = srvPeer.Write([]byte("220 hello\r\n"))
	who, cbuf, sbuf, cc, sc := FirstSpeaker(cliPeer, srv)
	if who != SpeakerServer || len(cbuf) != 0 || string(sbuf) != "220 hello\r\n" {
		t.Fatalf("who=%v cbuf=%q sbuf=%q", who, cbuf, sbuf)
	}
	// 진 쪽의 취소된 읽기는 데드라인을 남기면 안 됩니다.
	go func() { time.Sleep(30 * time.Millisecond); _, _ = cli.Write([]byte("late")) }()
	b := make([]byte, 4)
	if _, err := io.ReadFull(cc, b); err != nil || string(b) != "late" {
		t.Fatalf("client read after cancel: %q err=%v", b, err)
	}
	// 이긴 쪽의 바이트는 재생됩니다.
	b = make([]byte, 11)
	if _, err := io.ReadFull(sc, b); err != nil || string(b) != "220 hello\r\n" {
		t.Fatalf("server replay: %q err=%v", b, err)
	}
}

func TestFirstSpeakerClientAfterLongSilence(t *testing.T) {
	cli, cliPeer := tcpPair(t)
	srv, srvPeer := tcpPair(t)
	defer cli.Close()
	defer cliPeer.Close()
	defer srv.Close()
	defer srvPeer.Close()

	go func() { time.Sleep(200 * time.Millisecond); _, _ = cli.Write([]byte("GET /")) }()
	who, cbuf, _, _, _ := FirstSpeaker(cliPeer, srv)
	if who != SpeakerClient || string(cbuf) != "GET /" {
		t.Fatalf("who=%v cbuf=%q", who, cbuf)
	}
}

func TestFirstSpeakerEOFWithoutData(t *testing.T) {
	cli, cliPeer := tcpPair(t)
	srv, srvPeer := tcpPair(t)
	defer cliPeer.Close()
	defer srv.Close()
	defer srvPeer.Close()

	_ = cli.Close()
	who, _, _, _, _ := FirstSpeaker(cliPeer, srv)
	if who != SpeakerNone {
		t.Fatalf("who=%v", who)
	}
}

func TestPeekHello(t *testing.T) {
	cli, srv := tcpPair(t)
	defer cli.Close()
	defer srv.Close()

	go func() {
		_ = tls.Client(cli, &tls.Config{ServerName: "peek.example.com", InsecureSkipVerify: true}).Handshake()
	}()
	hello, wrapped := PeekHello(srv, 2*time.Second)
	if hello == nil || hello.ServerName != "peek.example.com" {
		t.Fatalf("hello=%+v", hello)
	}
	// hello 는 처음부터 여전히 읽을 수 있어야 하고, 상대는 아무것도 받지 않았어야 합니다.
	// alert 가 새어 나갔다면 위의 핸드셰이크가 실패했을 것입니다.
	head := make([]byte, 1)
	if _, err := io.ReadFull(wrapped, head); err != nil || head[0] != 0x16 {
		t.Fatalf("replay head=%x err=%v", head, err)
	}
}

func TestPeekHelloGarbageIsReplayed(t *testing.T) {
	cli, srv := tcpPair(t)
	defer cli.Close()
	defer srv.Close()
	_, _ = cli.Write([]byte("\x16not really tls"))
	hello, wrapped := PeekHello(srv, time.Second)
	if hello != nil {
		t.Fatalf("hello=%+v", hello)
	}
	b := make([]byte, 15)
	if _, err := io.ReadFull(wrapped, b); err != nil || string(b) != "\x16not really tls" {
		t.Fatalf("replay=%q err=%v", b, err)
	}
}

// half-close 한 뒤 느린 응답을 읽는 클라이언트는, 응답이 FIN 이후의 어떤 고정된 정리
// 시간보다 오래 걸리더라도 그 응답을 전부 받아야 합니다.
func TestSpliceHalfCloseKeepsStreaming(t *testing.T) {
	cli, cliPeer := tcpPair(t)
	srv, srvPeer := tcpPair(t)
	defer cli.Close()
	defer srvPeer.Close()
	go splice(cliPeer, srv, 300*time.Millisecond)

	const lines = 6
	go func() {
		_, _ = io.Copy(io.Discard, srvPeer) // 클라이언트의 FIN 까지 읽음
		for i := 0; i < lines; i++ {
			_, _ = srvPeer.Write([]byte("line\n"))
			time.Sleep(100 * time.Millisecond) // 전체 시간이 유휴 제한을 넘김
		}
		_ = srvPeer.Close()
	}()

	_, _ = cli.Write([]byte("request"))
	_ = cli.(*net.TCPConn).CloseWrite()
	got, err := io.ReadAll(cli)
	if err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(string(got), "line\n"); n != lines {
		t.Fatalf("received %d/%d lines", n, lines)
	}
}

// 침묵하는 half-close 연결은 여전히 정리되어야 합니다.
func TestSpliceHalfCloseIdleTeardown(t *testing.T) {
	cli, cliPeer := tcpPair(t)
	srv, srvPeer := tcpPair(t)
	defer cli.Close()
	defer srvPeer.Close()

	done := make(chan struct{})
	go func() { splice(cliPeer, srv, 100*time.Millisecond); close(done) }()
	_ = cli.(*net.TCPConn).CloseWrite()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("idle half-closed splice was not torn down")
	}
}
