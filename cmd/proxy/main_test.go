package main

import (
	"net"
	"net/netip"
	"testing"
	"time"
)

func TestNextBackoff(t *testing.T) {
	var d time.Duration
	var seq []time.Duration
	for i := 0; i < 12; i++ {
		d = nextBackoff(d)
		seq = append(seq, d)
	}
	if seq[0] != 5*time.Millisecond || seq[1] != 10*time.Millisecond {
		t.Fatalf("start of backoff: %v", seq[:2])
	}
	if last := seq[len(seq)-1]; last != maxAcceptBackoff {
		t.Fatalf("backoff not capped: %v", seq)
	}
}

// 프록시 자신을 목적지로 한 연결을 알아봐야 자기 자신에게 무한히 다시 접속하는 루프를 막을 수
// 있습니다.
func TestIsSelf(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	listenPort := uint16(ln.Addr().(*net.TCPAddr).Port)
	go func() {
		if c, err := net.Dial("tcp", ln.Addr().String()); err == nil {
			defer c.Close()
			time.Sleep(time.Second)
		}
	}()
	c, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	tcp := c.(*net.TCPConn)
	d := &dispatcher{listenPort: listenPort}

	for _, tc := range []struct {
		dst  netip.AddrPort
		self bool
	}{
		// REDIRECT 되지 않은 연결: 원 목적지가 곧 리스너 소켓 자신입니다.
		{netip.MustParseAddrPort(tcp.LocalAddr().String()), true},
		// 이 호스트의 다른 주소에 있는 같은 리스너 포트도 결국 자기 자신입니다.
		{netip.AddrPortFrom(netip.MustParseAddr("127.0.0.2"), listenPort), true},
		// 평범한 가로채기 흐름.
		{netip.MustParseAddrPort("93.184.216.34:443"), false},
		{netip.AddrPortFrom(netip.MustParseAddr("192.0.2.1"), listenPort), false},
		{netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), listenPort+1), false},
	} {
		if got := d.isSelf(tcp, tc.dst); got != tc.self {
			t.Errorf("isSelf(%s)=%v, want %v", tc.dst, got, tc.self)
		}
	}
}

func TestConnLimitAcquireRelease(t *testing.T) {
	// 상한이 없으면 항상 통과합니다.
	if d := (&dispatcher{}); !d.acquire() {
		t.Fatal("unlimited dispatcher refused a connection")
	}

	d := &dispatcher{slots: make(chan struct{}, 2)}
	if !d.acquire() || !d.acquire() {
		t.Fatal("acquire failed below the limit")
	}
	if d.acquire() {
		t.Fatal("acquire succeeded past the limit")
	}
	d.release()
	if !d.acquire() {
		t.Fatal("release did not free a slot")
	}
}

func TestConnLimitEnvInt(t *testing.T) {
	t.Setenv("PROXY_MAX_CONNS", "123")
	if got := envInt("PROXY_MAX_CONNS", defaultMaxConns); got != 123 {
		t.Fatalf("envInt=%d", got)
	}
	t.Setenv("PROXY_MAX_CONNS", "")
	if got := envInt("PROXY_MAX_CONNS", defaultMaxConns); got != defaultMaxConns {
		t.Fatalf("envInt default=%d", got)
	}
	t.Setenv("PROXY_MAX_CONNS", "notanumber")
	if got := envInt("PROXY_MAX_CONNS", 7); got != 7 {
		t.Fatalf("envInt bad=%d", got)
	}
}
