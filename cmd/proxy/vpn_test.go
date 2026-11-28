package main

import (
	"io"
	"net"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"vpnproxy/internal/control"
	"vpnproxy/internal/dnsproxy"
	"vpnproxy/internal/netguard"
	"vpnproxy/internal/policy"
	"vpnproxy/internal/transparent"
	"vpnproxy/internal/wgpeer"
)

func tcpPair(t *testing.T) (server, client net.Conn) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	ch := make(chan net.Conn, 1)
	go func() {
		c, _ := ln.Accept()
		ch <- c
	}()
	client, err = net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	server = <-ch
	t.Cleanup(func() { server.Close(); client.Close() })
	return server, client
}

// 피어를 폐기하면 진행 중인 중계는 업스트림이 아무것도 보내지 않아도 즉시 양쪽이 끊겨야 합니다.
// 클라이언트 쪽만 닫으면 업스트림에서 읽는 방향이 남습니다.
func TestRevokeClosesRelayedSessionOnBothSides(t *testing.T) {
	proxyClient, client := tcpPair(t)
	proxyUp, upstream := tcpPair(t)
	counted := transparent.NewCountingConn(proxyClient.(*net.TCPConn))

	var s sessions
	addr := netip.MustParseAddr("10.13.13.3")
	done, ok := s.add(addr, counted.Kill)
	if !ok {
		t.Fatal("add refused")
	}
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		defer done()
		// 핸들러처럼 접두 바이트 재생 래퍼를 통해 중계합니다.
		transparent.Splice(transparent.NewPrefixConn(counted, nil), proxyUp)
	}()
	io.WriteString(client, "hello")
	buf := make([]byte, 5)
	upstream.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := io.ReadFull(upstream, buf); err != nil {
		t.Fatal(err)
	}

	if n := s.revoke(addr); n != 1 {
		t.Fatalf("closed %d sessions", n)
	}
	select {
	case <-finished:
	case <-time.After(2 * time.Second):
		t.Fatal("the relay did not end")
	}
	upstream.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := upstream.Read(buf); err == nil || strings.Contains(err.Error(), "timeout") {
		t.Fatalf("upstream leg still open: %v", err)
	}
	if _, ok := s.add(addr, func() {}); ok {
		t.Fatal("a revoked peer's new flow was accepted")
	}
	s.restore(addr)
	if _, ok := s.add(addr, func() {}); !ok {
		t.Fatal("a reissued peer is still refused")
	}
}

// 폐기 뒤에 맺은 업스트림도 바로 닫혀야 합니다(폐기와 다이얼이 겹친 경우).
func TestBindAfterKill(t *testing.T) {
	proxyClient, _ := tcpPair(t)
	proxyUp, upstream := tcpPair(t)
	counted := transparent.NewCountingConn(proxyClient)
	counted.Kill()
	transparent.Bind(counted, proxyUp)
	upstream.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := upstream.Read(make([]byte, 1)); err != io.EOF {
		t.Fatalf("err=%v", err)
	}
}

func TestNonTCPJudge(t *testing.T) {
	snap, err := policy.BuildSnapshot("../../config/proxy.yaml", "../../config/policy.yaml")
	if err != nil {
		t.Fatal(err)
	}
	guard := &netguard.Guard{}
	guard.Set(netguard.Config{
		TunnelNets: []netip.Prefix{wgpeer.Subnet4, wgpeer.Subnet6}, Gateways: []netip.Addr{wgpeer.Gateway4},
		GatewayUDP: []uint16{53}, GatewayTCP: []uint16{53, 80},
	})
	names := &dnsproxy.Table{}
	client := netip.MustParseAddr("10.13.13.2")
	names.Record(client, netip.MustParseAddr("93.184.216.34"), "example.com", time.Minute)
	judge := nonTCPJudge(policy.NewStore(snap), guard, names, false)
	cases := []struct {
		proto        uint8
		remote       string
		port         uint16
		blocked      bool
		action, rule string
	}{
		{17, "10.13.13.1", 53, false, "allow", ""},
		{17, "10.13.13.3", 5000, true, "", netguard.RulePeerIsolation},
		{1, "169.254.169.254", 0, true, "", netguard.RuleMetadata},
		{17, "192.168.0.1", 161, true, "", netguard.RuleInternal},
		{17, "8.8.8.8", 123, false, "", ""},
		{17, "8.8.8.8", 443, true, "", "builtin:quic-block"},
		{17, "8.8.8.8", 23, true, "", "block-telnet"},
		{17, "2606:4700::1111", 53, true, "", "builtin:no-ipv6-egress"},
	}
	for _, c := range cases {
		j := judge(c.proto, client, netip.MustParseAddr(c.remote), c.port)
		if j.Blocked != c.blocked || j.Action != c.action || j.RuleID != c.rule {
			t.Errorf("%s:%d -> %+v", c.remote, c.port, j)
		}
	}
	if j := judge(17, client, netip.MustParseAddr("93.184.216.34"), 5000); j.Host != "example.com" {
		t.Errorf("host from DNS mapping: %q", j.Host)
	}
}

type fakeBackend struct{ revoked []string }

func (f *fakeBackend) Health() error { return nil }
func (f *fakeBackend) Info() control.Info {
	return control.Info{SSHFingerprint: "SHA256:x", InternalAllow: []string{"172.28.0.11 (ports 3306)", "192.168.7.0/24 (all ports)"}, Peers: []control.PeerInfo{{Name: "peer1"}, {Name: "peer2", Revoked: true}}}
}
func (f *fakeBackend) Provision(r control.ProvisionRequest) (control.ProvisionResult, error) {
	return control.ProvisionResult{Added: []string{r.Endpoint}, Warnings: r.HostAddrs, Notes: []string{"peer2 is still active"}}, nil
}
func (f *fakeBackend) Revoke(name string) error {
	f.revoked = append(f.revoked, name)
	if name != "peer2" {
		return wgpeer.ErrNoSuchPeer
	}
	return nil
}
func (f *fakeBackend) Reissue(string) error { return nil }

func TestControlCommands(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "c.sock")
	ln, err := control.Listen(sock)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	b := &fakeBackend{}
	go serveControl(ln, b)

	run := func(args ...string) (string, error) {
		var out strings.Builder
		err := runCtl(args, sock, &out)
		return out.String(), err
	}
	if _, err := run("health"); err != nil {
		t.Fatal(err)
	}
	if out, _ := run("peers"); out != "peer1\n" {
		t.Fatalf("active peers: %q", out)
	}
	if out, _ := run("info"); !strings.Contains(out, "SHA256:x") || !strings.Contains(out, "./clients/peer1.conf") ||
		!strings.Contains(out, "Internal allow list: 172.28.0.11 (ports 3306)\n") ||
		!strings.Contains(out, "192.168.7.0/24 (all ports)") || !strings.Contains(out, "internal_network.allow") {
		t.Fatalf("info:\n%s", out)
	}
	out, err := run("provision", "--peers", "2", "--endpoint", "vpn.test", "--host-addrs", "10.0.0.1, 10.0.0.2")
	if err != nil || !strings.Contains(out, "added vpn.test") || !strings.Contains(out, "10.0.0.2") ||
		!strings.Contains(out, "NOTE: peer2 is still active") {
		t.Fatalf("%q %v", out, err)
	}
	if _, err := run("revoke", "peer2"); err != nil {
		t.Fatal(err)
	}
	if _, err := run("revoke", "../x y"); err == nil || !strings.Contains(err.Error(), "no such peer") {
		t.Fatalf("err=%v", err)
	}
	if len(b.revoked) != 2 || b.revoked[1] != "../x y" {
		t.Fatalf("names %q", b.revoked)
	}
	if _, err := run("bogus"); err == nil {
		t.Fatal("unknown command accepted")
	}
}

// PEERS 를 줄여도 피어를 지우지 않으며, 남아 있는 피어를 알려 줍니다.
func TestKeptPeersNote(t *testing.T) {
	st := wgpeer.State{Peers: []wgpeer.Peer{
		{Name: "peer1", Index: 1}, {Name: "peer2", Index: 2}, {Name: "peer3", Index: 3},
		{Name: "peer4", Index: 4, Revoked: true},
	}}
	if got := keptPeersNote(st, 3); got != "" {
		t.Fatalf("nothing is beyond PEERS=3 (a revoked peer is not kept): %q", got)
	}
	one := keptPeersNote(st, 2)
	if !strings.HasPrefix(one, "peer3 is still active although PEERS=2") || !strings.HasSuffix(one, "./run.sh revoke peer3") {
		t.Fatalf("%q", one)
	}
	if two := keptPeersNote(st, 1); !strings.HasPrefix(two, "peer2, peer3 are still active") {
		t.Fatalf("%q", two)
	}
}
