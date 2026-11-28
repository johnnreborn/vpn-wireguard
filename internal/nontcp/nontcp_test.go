package nontcp

import (
	"bytes"
	"log/slog"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"vpnproxy/internal/policy"
)

func ipv4UDP(src, dst [4]byte, sport, dport uint16, total uint16) []byte {
	b := make([]byte, 28)
	b[0] = 0x45
	b[2], b[3] = byte(total>>8), byte(total)
	b[9] = protoUDP
	copy(b[12:], src[:])
	copy(b[16:], dst[:])
	b[20], b[21] = byte(sport>>8), byte(sport)
	b[22], b[23] = byte(dport>>8), byte(dport)
	return b
}

func TestParseIPv4(t *testing.T) {
	p, ok := ParsePacket(ipv4UDP([4]byte{10, 13, 13, 2}, [4]byte{1, 1, 1, 1}, 5000, 53, 1400))
	if !ok || p.Proto != protoUDP || p.DstPort != 53 || p.SrcPort != 5000 || p.Len != 1400 {
		t.Fatalf("%+v ok=%v", p, ok)
	}
	if p.Src.String() != "10.13.13.2" || p.Dst.String() != "1.1.1.1" {
		t.Fatalf("%+v", p)
	}

	icmp := make([]byte, 24)
	icmp[0], icmp[9], icmp[20] = 0x45, protoICMP, 8
	if p, ok := ParsePacket(icmp); !ok || p.Proto != protoICMP || p.ICMPType != 8 {
		t.Fatalf("icmp: %+v ok=%v", p, ok)
	}

	frag := ipv4UDP([4]byte{1, 2, 3, 4}, [4]byte{5, 6, 7, 8}, 1, 2, 28)
	frag[6], frag[7] = 0x00, 0x10 // 조각 오프셋 16
	if _, ok := ParsePacket(frag); ok {
		t.Fatal("non-first fragment should be skipped")
	}
}

func TestParseIPv6(t *testing.T) {
	b := make([]byte, 40+8)
	b[0] = 0x60
	b[4], b[5] = 0, 8
	b[6] = 0 // hop-by-hop 이 먼저
	b[8], b[24] = 0xfd, 0x20
	b[40] = protoICMPv6 // hop-by-hop 의 next header
	b[41] = 0           // 8 바이트
	h := append(b, 128) // 확장 헤더 뒤의 icmpv6 echo request
	p, ok := ParsePacket(h)
	if !ok || p.Proto != protoICMPv6 || p.ICMPType != 128 {
		t.Fatalf("%+v ok=%v", p, ok)
	}
}

func TestParseMalformedNeverPanics(t *testing.T) {
	good := ipv4UDP([4]byte{1, 2, 3, 4}, [4]byte{5, 6, 7, 8}, 1, 2, 28)
	for i := 0; i < len(good); i++ {
		ParsePacket(good[:i])
	}
	v6 := make([]byte, 48)
	v6[0], v6[6] = 0x60, 60
	v6[40], v6[41] = 60, 0xff // 확장 길이가 끝을 훌쩍 넘어감
	for i := 0; i < len(v6); i++ {
		ParsePacket(v6[:i])
	}
	if _, ok := ParsePacket([]byte{0x12, 0x34}); ok {
		t.Fatal("non-IP accepted")
	}
	bad := make([]byte, 20)
	bad[0] = 0x41 // IHL 이 최솟값 미만
	if _, ok := ParsePacket(bad); ok {
		t.Fatal("bad IHL accepted")
	}
}

type safeBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *safeBuf) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *safeBuf) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

func TestTrackerAuditsFlowsNotPackets(t *testing.T) {
	logs := &safeBuf{}
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(logs, nil)))
	defer slog.SetDefault(old)

	blockedDst := netip.MustParseAddr("192.0.2.1")
	tr := NewTracker(func(_ uint8, _, remote netip.Addr, _ uint16) Judgement {
		return Judgement{Blocked: remote == blockedDst}
	})
	client := netip.MustParseAddr("10.13.13.2")
	remote := netip.MustParseAddr("1.1.1.1")
	now := time.Now()

	up := Packet{Proto: protoUDP, Src: client, Dst: remote, SrcPort: 5000, DstPort: 53, Len: 100}
	down := Packet{Proto: protoUDP, Src: remote, Dst: client, SrcPort: 53, DstPort: 5000, Len: 300}
	tr.Observe(up, false, now)
	tr.Observe(up, false, now)
	tr.Observe(down, true, now) // 응답은 같은 플로우에 속함
	tr.Observe(Packet{Proto: protoICMP, Src: client, Dst: blockedDst, ICMPType: 8, Len: 84}, false, now)

	out := logs.String()
	if n := strings.Count(out, `"event":"flow-open"`); n != 2 {
		t.Fatalf("flow-open count=%d:\n%s", n, out)
	}
	if !strings.Contains(out, `"proto":"udp"`) || !strings.Contains(out, `"dst":"1.1.1.1:53"`) {
		t.Fatalf("udp flow missing:\n%s", out)
	}
	if !strings.Contains(out, `"proto":"icmp"`) || !strings.Contains(out, `"blocked":true`) || !strings.Contains(out, `"icmpType":8`) {
		t.Fatalf("icmp flow missing:\n%s", out)
	}

	tr.Sweep(now.Add(flowIdleTimeout - time.Second))
	if strings.Contains(logs.String(), "flow-close") {
		t.Fatal("closed too early")
	}
	tr.Sweep(now.Add(flowIdleTimeout + time.Second))
	out = logs.String()
	if n := strings.Count(out, `"event":"flow-close"`); n != 2 {
		t.Fatalf("flow-close count=%d:\n%s", n, out)
	}
	if !strings.Contains(out, `"pktsUp":2`) || !strings.Contains(out, `"bytes_up":200`) || !strings.Contains(out, `"bytes_down":300`) {
		t.Fatalf("counters wrong:\n%s", out)
	}
	if len(tr.flows) != 0 {
		t.Fatal("flows not forgotten")
	}
}

func TestTrackerBounded(t *testing.T) {
	logs := &safeBuf{}
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(logs, nil)))
	defer slog.SetDefault(old)

	tr := NewTracker(func(uint8, netip.Addr, netip.Addr, uint16) Judgement { return Judgement{} })
	client := netip.MustParseAddr("10.13.13.2")
	remote := netip.MustParseAddr("1.1.1.1")
	now := time.Now()
	for i := 0; i < maxFlows+10; i++ {
		tr.Observe(Packet{Proto: protoUDP, Src: client, Dst: remote, SrcPort: uint16(i), DstPort: uint16(i >> 16), Len: 1}, false, now)
	}
	if len(tr.flows) != maxFlows {
		t.Fatalf("flows=%d", len(tr.flows))
	}
	if n := strings.Count(logs.String(), "non-tcp-table-full"); n != 1 {
		t.Fatalf("table-full logged %d times", n)
	}
}

func TestRenderACL(t *testing.T) {
	rules := []policy.NetRule{
		{Prefix: netip.MustParsePrefix("192.0.2.0/24")},
		{Prefix: netip.MustParsePrefix("203.0.113.7/32"), Ports: []uint16{53, 123}},
		{Ports: []uint16{23}},
		{Prefix: netip.MustParsePrefix("2001:db8::/32")},
	}
	v4 := renderACL(rules, false)
	for _, want := range []string{
		"*filter\n:VPN_ACL - [0:0]\n",
		"-A VPN_ACL -d 192.0.2.0/24 ! -p tcp -j REJECT --reject-with icmp-admin-prohibited\n",
		"-A VPN_ACL -d 203.0.113.7/32 -p udp --dport 53 -j REJECT --reject-with icmp-admin-prohibited\n",
		"-A VPN_ACL -d 203.0.113.7/32 -p udp --dport 123 -j REJECT --reject-with icmp-admin-prohibited\n",
		"-A VPN_ACL -p udp --dport 23 -j REJECT --reject-with icmp-admin-prohibited\n",
		"COMMIT\n",
	} {
		if !strings.Contains(v4, want) {
			t.Errorf("v4 missing %q:\n%s", want, v4)
		}
	}
	if strings.Contains(v4, "2001:db8") {
		t.Errorf("v6 rule in v4 output:\n%s", v4)
	}
	v6 := renderACL(rules, true)
	if !strings.Contains(v6, "-d 2001:db8::/32 ! -p tcp -j REJECT --reject-with icmp6-adm-prohibited") {
		t.Errorf("v6 rule missing:\n%s", v6)
	}
	if !strings.Contains(v6, "-p udp --dport 23 -j REJECT --reject-with icmp6-adm-prohibited") {
		t.Errorf("any-address rule missing from v6:\n%s", v6)
	}
	if strings.Contains(v6, "192.0.2.0") {
		t.Errorf("v4 rule in v6 output:\n%s", v6)
	}
	if empty := renderACL(nil, false); !strings.Contains(empty, ":VPN_ACL") || strings.Contains(empty, "-A") {
		t.Errorf("empty ACL must still flush the chain:\n%s", empty)
	}
}
