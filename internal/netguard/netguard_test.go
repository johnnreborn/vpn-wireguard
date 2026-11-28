package netguard

import (
	"encoding/binary"
	"net/netip"
	"strings"
	"testing"
)

func testConfig() Config {
	a := netip.MustParseAddr
	p := netip.MustParsePrefix
	return Config{
		TunnelNets: []netip.Prefix{p("10.13.13.0/24"), p("fd00:13::/64")},
		Gateways:   []netip.Addr{a("10.13.13.1"), a("fd00:13::1")},
		GatewayUDP: []uint16{53},
		GatewayTCP: []uint16{53, 80},
		HostAddrs:  []netip.Addr{a("203.0.113.10"), a("172.28.0.2")},
		LocalNets:  []netip.Prefix{p("172.28.0.0/16"), p("198.18.0.0/24")},
		Extra:      []netip.Prefix{p("198.51.100.0/24")},
		Allow: []AllowEntry{
			{Prefix: p("172.28.0.11/32"), Ports: []uint16{3306}},
			{Prefix: p("192.168.7.0/24")},
			// 허용 목록으로도 열 수 없는 대상
			{Prefix: p("10.13.13.0/24")},
			{Prefix: p("169.254.169.254/32")},
		},
	}
}

func TestCheck(t *testing.T) {
	c := testConfig()
	cases := []struct {
		l4, addr string
		port     uint16
		rule     string // "" 이면 허용
	}{
		// 터널 게이트웨이의 DNS 와 CA 안내 페이지만 예외
		{"udp", "10.13.13.1", 53, ""},
		{"tcp", "10.13.13.1", 53, ""},
		{"tcp", "10.13.13.1", 80, ""},
		{"icmp", "10.13.13.1", 0, ""},
		{"tcp", "10.13.13.1", 22, RuleVPNHost},
		{"tcp", "10.13.13.1", 8888, RuleVPNHost},
		{"udp", "10.13.13.1", 80, RuleVPNHost},
		// 피어 간 격리
		{"tcp", "10.13.13.3", 80, RulePeerIsolation},
		{"icmp", "10.13.13.3", 0, RulePeerIsolation},
		{"udp", "fd00:13::3", 5000, RulePeerIsolation},
		// 클라우드 메타데이터
		{"tcp", "169.254.169.254", 80, RuleMetadata},
		{"tcp", "::ffff:169.254.169.254", 80, RuleMetadata},
		{"tcp", "fd00:ec2::254", 80, RuleMetadata},
		// VPN 호스트, Docker 내부 네트워크
		{"tcp", "203.0.113.10", 22, RuleVPNHost},
		{"tcp", "172.28.0.2", 8888, RuleVPNHost},
		{"tcp", "172.28.0.1", 22, RuleInternal},
		{"tcp", "198.18.0.5", 80, RuleInternal}, // 컨테이너가 붙은 네트워크는 사설 대역이 아니어도
		{"tcp", "172.17.0.1", 80, RuleInternal},
		{"tcp", "10.1.2.3", 80, RuleInternal},
		{"tcp", "192.168.1.1", 443, RuleInternal},
		{"tcp", "100.100.0.1", 80, RuleInternal},
		{"tcp", "127.0.0.1", 80, RuleVPNHost}, // 루프백은 VPN 서버 자신
		{"tcp", "169.254.1.1", 80, RuleInternal},
		{"udp", "198.51.100.9", 9, RuleInternal},
		// 허용 목록: 포트가 있으면 그 포트(tcp/udp)만
		{"tcp", "172.28.0.11", 3306, ""},
		{"tcp", "172.28.0.11", 22, RuleInternal},
		{"icmp", "172.28.0.11", 0, RuleInternal},
		{"icmp", "192.168.7.9", 0, ""},
		// 인터넷
		{"tcp", "93.184.216.34", 443, ""},
		{"udp", "1.1.1.1", 53, ""},
		{"tcp", "2606:4700::1", 443, ""},
	}
	for _, tc := range cases {
		got := c.Check(tc.l4, netip.MustParseAddr(tc.addr), tc.port)
		if got.RuleID != tc.rule || got.Blocked != (tc.rule != "") {
			t.Errorf("Check(%s, %s, %d) = %+v, want rule %q", tc.l4, tc.addr, tc.port, got, tc.rule)
		}
	}
}

func TestNilGuardAllows(t *testing.T) {
	var g *Guard
	if g.Check("tcp", netip.MustParseAddr("10.0.0.1"), 1).Blocked {
		t.Fatal("a nil guard blocks nothing")
	}
}

// 방화벽 규칙의 순서는 Check 와 같아야 합니다: 메타데이터·피어 격리 → 호스트 → 허용 목록(RETURN) → 차단.
func TestRender(t *testing.T) {
	c := testConfig()
	v4 := c.Render(false)
	order := []string{
		":VPN_GUARD - [0:0]",
		"-A VPN_GUARD -d 169.254.169.254/32 -j REJECT",
		"-A VPN_GUARD -d 10.13.13.0/24 -j REJECT",
		"-A VPN_GUARD -d 203.0.113.10/32 -j REJECT",
		"-A VPN_GUARD -d 127.0.0.0/8 -j REJECT",
		"-A VPN_GUARD -d 172.28.0.11/32 -p tcp --dport 3306 -j RETURN",
		"-A VPN_GUARD -d 172.28.0.0/16 -j REJECT",
		"-A VPN_GUARD -d 10.0.0.0/8 -j REJECT",
		"-A VPN_GUARD -d 198.51.100.0/24 -j REJECT",
		"-A VPN_GUARD -j RETURN",
		"COMMIT",
	}
	pos := 0
	for _, want := range order {
		i := strings.Index(v4[pos:], want)
		if i < 0 {
			t.Fatalf("missing or out of order %q in:\n%s", want, v4)
		}
		pos += i
	}
	if strings.Contains(v4, "ACCEPT") {
		t.Fatal("allowed targets must RETURN so that later policy still applies")
	}
	if strings.Contains(v4, "fd00") {
		t.Fatal("IPv6 prefix in the IPv4 rules")
	}
	v6 := c.Render(true)
	if !strings.Contains(v6, "-d fd00:13::/64 -j REJECT --reject-with icmp6-adm-prohibited") || strings.Contains(v6, "10.13.13") {
		t.Fatalf("IPv6 rules:\n%s", v6)
	}
}

// 대역을 허용해도 VPN 호스트는 열리면 안 됩니다. 호스트의 주소는 그 주소 하나만 가리키는 항목
// (/32, /128)으로 명시했을 때만 열립니다.
func TestBroadAllowDoesNotOpenVPNHost(t *testing.T) {
	c := testConfig()
	c.HostAddrs = []netip.Addr{netip.MustParseAddr("192.168.50.10"), netip.MustParseAddr("172.28.0.1"),
		netip.MustParseAddr("fd28:28:28::1")}
	c.Allow = []AllowEntry{
		{Prefix: netip.MustParsePrefix("192.168.0.0/16")},
		{Prefix: netip.MustParsePrefix("172.28.0.0/16")},
		{Prefix: netip.MustParsePrefix("0.0.0.0/1")},
		{Prefix: netip.MustParsePrefix("fd28:28:28::/64")},
	}
	for _, a := range []string{"192.168.50.10", "172.28.0.1", "fd28:28:28::1", "127.0.0.1", "127.8.8.8", "0.0.0.0", "::1", "::"} {
		if got := c.Check("tcp", netip.MustParseAddr(a), 22); got.RuleID != RuleVPNHost {
			t.Errorf("%s opened by a range entry: %+v", a, got)
		}
	}
	// 같은 대역의 다른 서버는 열립니다.
	for _, a := range []string{"192.168.50.9", "172.28.0.11", "fd28:28:28::11"} {
		if got := c.Check("tcp", netip.MustParseAddr(a), 22); got.Blocked {
			t.Errorf("%s should be allowed: %+v", a, got)
		}
	}
}

// 주소 하나를 명시한 항목은 호스트의 그 서비스만 엽니다.
func TestSingleAddressAllowOpensHostService(t *testing.T) {
	c := testConfig()
	host := netip.MustParseAddr("203.0.113.10")
	c.Allow = []AllowEntry{{Prefix: netip.MustParsePrefix("203.0.113.10/32"), Ports: []uint16{3306}}}
	if got := c.Check("tcp", host, 3306); got.Blocked {
		t.Fatalf("listed host service blocked: %+v", got)
	}
	if got := c.Check("tcp", host, 22); got.RuleID != RuleVPNHost || !strings.Contains(got.Hint, "single address") {
		t.Fatalf("other port: %+v", got)
	}
}

// 방화벽 규칙의 순서도 Check 와 같아야 합니다: 호스트의 단일 주소 항목 → 호스트 거부 → 대역 항목.
func TestRenderKeepsHostClosedToRanges(t *testing.T) {
	c := testConfig()
	c.HostAddrs = []netip.Addr{netip.MustParseAddr("192.168.50.10")}
	c.Allow = []AllowEntry{
		{Prefix: netip.MustParsePrefix("192.168.0.0/16")},
		{Prefix: netip.MustParsePrefix("192.168.50.10/32"), Ports: []uint16{8080}},
	}
	out := c.Render(false)
	at := func(s string) int {
		i := strings.Index(out, s)
		if i < 0 || strings.Count(out, s) != 1 {
			t.Fatalf("%q missing or repeated in:\n%s", s, out)
		}
		return i
	}
	single := at("-d 192.168.50.10/32 -p tcp --dport 8080 -j RETURN")
	deny := at("-d 192.168.50.10/32 -j REJECT")
	loopback := at("-d 127.0.0.0/8 -j REJECT")
	ranged := at("-d 192.168.0.0/16 -j RETURN")
	if !(single < deny && deny < ranged && loopback < ranged) {
		t.Fatalf("order wrong:\n%s", out)
	}
}

// 허용 목록으로 열 수 있는 차단에만 안내를 붙입니다.
func TestHintOnlyWhereAllowListHelps(t *testing.T) {
	c := testConfig()
	for addr, want := range map[string]bool{
		"10.1.2.3": true, "172.28.0.1": true, "203.0.113.10": true,
		"169.254.169.254": false, "10.13.13.3": false, "10.13.13.1": false, "127.0.0.1": false,
	} {
		got := c.Check("tcp", netip.MustParseAddr(addr), 22)
		if !got.Blocked || (got.Hint != "") != want {
			t.Errorf("%s: %+v, want hint=%v", addr, got, want)
		}
	}
}

func TestParseDefaultGateways(t *testing.T) {
	v4 := "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n" +
		"eth0\t00000000\t01001CAC\t0003\t0\t0\t0\t00000000\t0\t0\t0\n" +
		"eth0\t00001CAC\t00000000\t0001\t0\t0\t0\t0000FFFF\t0\t0\t0\n"
	// 표의 값은 호스트 바이트 순서이므로 리틀 엔디언에서 172.28.0.1 입니다.
	if binary.NativeEndian.Uint16([]byte{1, 0}) == 1 {
		if got := parseRoute4(v4); len(got) != 1 || got[0].String() != "172.28.0.1" {
			t.Fatalf("v4 gateways %v", got)
		}
	}
	zero := strings.Repeat("0", 32)
	v6 := zero + " 00 " + zero + " 00 fd280028002800000000000000000001 00000400 00000001 00000000 00000003     eth0\n" +
		"fd280028002800000000000000000000 40 " + zero + " 00 " + zero + " 00000100 00000001 00000000 00000001     eth0\n" +
		zero + " 00 " + zero + " 00 " + zero + " ffffffff 00000001 00000000 00200200       lo\n"
	if got := parseRoute6(v6); len(got) != 1 || got[0].String() != "fd28:28:28::1" {
		t.Fatalf("v6 gateways %v", got)
	}
	if parseRoute4("garbage") != nil || parseRoute6("") != nil {
		t.Fatal("garbage parsed")
	}
}

func TestAllowEntryString(t *testing.T) {
	for want, e := range map[string]AllowEntry{
		"172.28.0.11 (ports 3306)":   {Prefix: netip.MustParsePrefix("172.28.0.11/32"), Ports: []uint16{3306}},
		"192.168.7.0/24 (all ports)": {Prefix: netip.MustParsePrefix("192.168.7.0/24")},
		"fd00::1 (ports 22,80)":      {Prefix: netip.MustParsePrefix("fd00::1/128"), Ports: []uint16{22, 80}},
	} {
		if e.String() != want {
			t.Errorf("%q, want %q", e.String(), want)
		}
	}
}
