// Package netguard 는 터널에서의 내부망 접근 통제입니다. 피어 간 직접 통신, VPN 호스트, Docker
// 내부 네트워크, 사설·링크 로컬 대역, 클라우드 메타데이터로의 접근을 차단합니다. 같은 판단을 두
// 곳에서 적용합니다.
//
//   - TCP 는 프록시로 REDIRECT 되므로 디스패처가 Check 로 판단합니다.
//   - 그 밖의 트래픽(UDP, ICMP)은 커널이 포워딩하므로 Render 가 만든 VPN_GUARD 체인이 차단합니다.
//
// 예외는 터널 게이트웨이의 DNS·CA 안내 페이지와, 설정의 허용 목록에 등록한 내부 대상뿐입니다. 피어
// 간 통신과 클라우드 메타데이터는 허용 목록으로도 열 수 없습니다. VPN 호스트(서버 자신 포함)의
// 주소는 그 주소 하나만 가리키는 항목(/32, /128)으로 명시해야 열립니다. 대역을 허용하는 것만으로
// 호스트가 함께 열리면 안 되기 때문입니다.
package netguard

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
)

// 차단 사유를 나타내는 내장 규칙 ID 입니다. 감사 레코드의 rule_id 로 남습니다.
const (
	RuleMetadata      = "builtin:cloud-metadata"
	RulePeerIsolation = "builtin:peer-isolation"
	RuleVPNHost       = "builtin:vpn-host"
	RuleInternal      = "builtin:internal-network"
)

// Chain 은 entrypoint 가 만들며 FORWARD 의 첫 번째 점프 대상입니다. 내용은 Apply 가 통째로
// 교체합니다.
const Chain = "VPN_GUARD"

// metadataAddrs 는 클라우드 메타데이터 서비스 주소입니다. 인스턴스의 자격증명을 돌려주므로
// 어떤 설정으로도 열 수 없습니다.
var metadataAddrs = prefixes(
	"169.254.169.254/32", // AWS, GCP, Azure 등
	"169.254.170.2/32",   // AWS ECS 작업 자격증명
	"100.100.100.200/32", // Alibaba Cloud
	"fd00:ec2::254/128",  // AWS IPv6
)

// internalRanges 는 기본으로 차단하는 내부 대역입니다. Docker 의 기본 주소 풀도 여기에 들어갑니다.
// 루프백과 미지정 주소는 selfRanges 입니다.
var internalRanges = prefixes(
	"10.0.0.0/8", "100.64.0.0/10", "169.254.0.0/16",
	"172.16.0.0/12", "192.168.0.0/16", "255.255.255.255/32",
	"fc00::/7", "fe80::/10",
)

// selfRanges 는 VPN 서버 자신을 가리키는 대역(루프백, 미지정 주소)입니다. 호스트 주소와 똑같이
// 다룹니다.
var selfRanges = prefixes("0.0.0.0/8", "127.0.0.0/8", "::/128", "::1/128")

// 차단 레코드에 붙이는 안내입니다. 허용 목록으로 열 수 있는 차단에만 씁니다.
const (
	hintAllow     = "to allow this target, add it to internal_network.allow in config/proxy.yaml"
	hintAllowHost = "this is the VPN host: only an entry for this single address (/32 or /128) in " +
		"internal_network.allow (config/proxy.yaml) opens it; a wider range does not"
)

func prefixes(s ...string) []netip.Prefix {
	out := make([]netip.Prefix, len(s))
	for i, v := range s {
		out[i] = netip.MustParsePrefix(v)
	}
	return out
}

// AllowEntry 는 허용 목록의 항목 하나입니다.
type AllowEntry struct {
	Prefix netip.Prefix
	Ports  []uint16 // 비어 있으면 모든 포트와 프로토콜
}

// permits 는 항목의 포트 조건이 (l4, port) 를 허용하는지 알려 줍니다.
func (e AllowEntry) permits(l4 string, port uint16) bool {
	return len(e.Ports) == 0 || ((l4 == "tcp" || l4 == "udp") && slices.Contains(e.Ports, port))
}

// String 은 접속 안내에 보여 줄 표기입니다.
func (e AllowEntry) String() string {
	target := e.Prefix.String()
	if e.Prefix.IsSingleIP() {
		target = e.Prefix.Addr().String()
	}
	if len(e.Ports) == 0 {
		return target + " (all ports)"
	}
	ports := make([]string, len(e.Ports))
	for i, p := range e.Ports {
		ports[i] = strconv.Itoa(int(p))
	}
	return target + " (ports " + strings.Join(ports, ",") + ")"
}

// Config 는 가드가 판단에 쓰는 값입니다.
type Config struct {
	TunnelNets []netip.Prefix // 터널 대역(피어 간 격리)
	Gateways   []netip.Addr   // 터널 안의 VPN 서버 주소
	// GatewayUDP/GatewayTCP 는 게이트웨이에서 열어 두는 서비스 포트(DNS, CA 안내 페이지)입니다.
	GatewayUDP []uint16
	GatewayTCP []uint16
	HostAddrs  []netip.Addr   // VPN 호스트와 VPN 서버 컨테이너 자신의 주소
	LocalNets  []netip.Prefix // VPN 서버 컨테이너가 붙어 있는 Docker 네트워크
	Extra      []netip.Prefix // 설정으로 추가한 차단 대역
	Allow      []AllowEntry
}

// Result 는 Check 의 결과입니다.
type Result struct {
	Blocked bool
	RuleID  string
	Reason  string
	Hint    string // 허용 목록으로 열 수 있으면 그 방법
}

func blocked(rule, reason string) Result { return Result{Blocked: true, RuleID: rule, Reason: reason} }

func contains(ps []netip.Prefix, a netip.Addr) bool {
	for _, p := range ps {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// Check 는 터널에서 (l4, addr, port) 로 가는 트래픽을 차단할지 판단합니다. l4 는 "tcp", "udp",
// 또는 그 밖의 프로토콜 이름입니다.
func (c *Config) Check(l4 string, addr netip.Addr, port uint16) Result {
	addr = addr.Unmap().WithZone("")
	if slices.Contains(c.Gateways, addr) {
		switch {
		case l4 == "tcp" && slices.Contains(c.GatewayTCP, port),
			l4 == "udp" && slices.Contains(c.GatewayUDP, port),
			l4 == "icmp" || l4 == "icmpv6":
			return Result{}
		}
		return blocked(RuleVPNHost, "VPN server service is not exposed to the tunnel")
	}
	if contains(metadataAddrs, addr) {
		return blocked(RuleMetadata, "cloud metadata service")
	}
	if contains(c.TunnelNets, addr) {
		return blocked(RulePeerIsolation, "direct traffic between VPN peers")
	}
	host := c.isHost(addr)
	for _, e := range c.Allow {
		if !e.Prefix.Contains(addr) || (host && !e.Prefix.IsSingleIP()) {
			continue
		}
		if e.permits(l4, port) {
			return Result{}
		}
	}
	internal := func(reason string) Result {
		r := blocked(RuleInternal, reason)
		r.Hint = hintAllow
		return r
	}
	switch {
	case contains(selfRanges, addr):
		return blocked(RuleVPNHost, "the VPN server itself")
	case host:
		r := blocked(RuleVPNHost, "VPN host address")
		r.Hint = hintAllowHost
		return r
	case contains(c.LocalNets, addr):
		return internal("network attached to the VPN server")
	case contains(internalRanges, addr):
		return internal("private or link-local range")
	case contains(c.Extra, addr):
		return internal("range listed in internal_network.extra_blocked")
	}
	return Result{}
}

// isHost 는 a 가 VPN 호스트(서버 자신 포함)의 주소인지 알려 줍니다.
func (c *Config) isHost(a netip.Addr) bool {
	return slices.Contains(c.HostAddrs, a) || contains(selfRanges, a)
}

// Guard 는 실행 중에 교체할 수 있는 Config 를 보관합니다. nil *Guard 는 아무것도 차단하지
// 않습니다.
type Guard struct{ v atomic.Pointer[Config] }

// Set 은 설정을 교체합니다.
func (g *Guard) Set(c Config) { g.v.Store(&c) }

// Check 는 현재 설정으로 판단합니다.
func (g *Guard) Check(l4 string, addr netip.Addr, port uint16) Result {
	if g == nil {
		return Result{}
	}
	c := g.v.Load()
	if c == nil {
		return Result{}
	}
	return c.Check(l4, addr, port)
}

// Render 는 VPN_GUARD 체인에 대한 iptables-restore 입력을 만듭니다. 규칙의 순서는 Check 와 같습니다.
// 허용 대상은 ACCEPT 가 아니라 RETURN 입니다. 그래야 허용한 내부 대상에도 이어지는 정책(VPN_ACL,
// QUIC 차단)이 적용됩니다.
func (c *Config) Render(ipv6 bool) string {
	reject := "icmp-admin-prohibited"
	if ipv6 {
		reject = "icmp6-adm-prohibited"
	}
	var b strings.Builder
	b.WriteString("*filter\n:" + Chain + " - [0:0]\n")
	deny := func(ps []netip.Prefix) {
		for _, p := range ps {
			if p.Addr().Is6() == ipv6 {
				fmt.Fprintf(&b, "-A %s -d %s -j REJECT --reject-with %s\n", Chain, p, reject)
			}
		}
	}
	// pass 는 hostEntry 에 해당하는 허용 항목을 RETURN 규칙으로 씁니다. VPN 호스트의 주소 하나를
	// 가리키는 항목만 호스트 차단보다 앞에 두고, 나머지 항목은 뒤에 둡니다.
	pass := func(hostEntry bool) {
		for _, e := range c.Allow {
			if e.Prefix.Addr().Is6() != ipv6 || hostEntry != (e.Prefix.IsSingleIP() && c.isHost(e.Prefix.Addr())) {
				continue
			}
			if len(e.Ports) == 0 {
				fmt.Fprintf(&b, "-A %s -d %s -j RETURN\n", Chain, e.Prefix)
				continue
			}
			for _, port := range e.Ports {
				for _, proto := range []string{"tcp", "udp"} {
					fmt.Fprintf(&b, "-A %s -d %s -p %s --dport %d -j RETURN\n", Chain, e.Prefix, proto, port)
				}
			}
		}
	}
	deny(metadataAddrs)
	deny(c.TunnelNets)
	pass(true)
	var hosts []netip.Prefix
	for _, a := range c.HostAddrs {
		hosts = append(hosts, netip.PrefixFrom(a, a.BitLen()))
	}
	deny(hosts)
	deny(selfRanges)
	pass(false)
	deny(c.LocalNets)
	deny(internalRanges)
	deny(c.Extra)
	b.WriteString("-A " + Chain + " -j RETURN\nCOMMIT\n")
	return b.String()
}

// Apply 는 방화벽의 VPN_GUARD 체인을 원자적으로 교체합니다. requireV6 가 false 이면 IPv6 는
// best-effort 입니다. ip6tables 가 없는 호스트에는 보호할 IPv6 포워딩 경로가 없습니다.
func Apply(c Config, requireV6 bool) error {
	if err := restore("iptables-restore", c.Render(false)); err != nil {
		return err
	}
	if err := restore("ip6tables-restore", c.Render(true)); err != nil && requireV6 {
		return err
	}
	return nil
}

func restore(tool, rules string) error {
	cmd := exec.Command(tool, "--noflush")
	cmd.Stdin = strings.NewReader(rules)
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("%s: %w: %s", tool, err, strings.TrimSpace(out.String()))
	}
	return nil
}

// LocalInterfaces 는 이 호스트(VPN 서버 컨테이너)의 인터페이스에서 자기 주소와 붙어 있는
// 네트워크를 알아냅니다. skip 인터페이스(터널)와 루프백은 제외합니다.
func LocalInterfaces(skip string) (addrs []netip.Addr, nets []netip.Prefix, err error) {
	ifs, err := net.Interfaces()
	if err != nil {
		return nil, nil, err
	}
	for _, ifc := range ifs {
		if ifc.Name == skip || ifc.Flags&net.FlagLoopback != 0 {
			continue
		}
		as, err := ifc.Addrs()
		if err != nil {
			continue
		}
		for _, a := range as {
			p, err := netip.ParsePrefix(a.String())
			if err != nil || p.Addr().IsLinkLocalUnicast() {
				continue
			}
			addrs = append(addrs, p.Addr().Unmap())
			nets = append(nets, netip.PrefixFrom(p.Addr().Unmap(), p.Bits()).Masked())
		}
	}
	return addrs, nets, nil
}

// DefaultGateways 는 VPN 서버 컨테이너의 기본 게이트웨이를 알아냅니다. Docker 브리지에서 게이트웨이는
// VPN 호스트 자신입니다. run.sh 가 알려 주는 호스트 주소에 빠져 있어도(처음 기동, compose 를 직접
// 실행) 호스트로 다루기 위해서입니다. 읽을 수 없는 파일은 건너뜁니다.
func DefaultGateways() []netip.Addr {
	var out []netip.Addr
	if b, err := os.ReadFile("/proc/net/route"); err == nil {
		out = append(out, parseRoute4(string(b))...)
	}
	if b, err := os.ReadFile("/proc/net/ipv6_route"); err == nil {
		out = append(out, parseRoute6(string(b))...)
	}
	return out
}

// parseRoute4 는 /proc/net/route 에서 기본 경로의 게이트웨이를 읽습니다. 주소는 호스트 바이트 순서의
// 16진수로 적혀 있습니다.
func parseRoute4(table string) []netip.Addr {
	var out []netip.Addr
	for _, line := range strings.Split(table, "\n") {
		f := strings.Fields(line)
		if len(f) < 8 || f[1] != "00000000" || f[7] != "00000000" {
			continue
		}
		v, err := strconv.ParseUint(f[2], 16, 32)
		if err != nil || v == 0 {
			continue
		}
		var b [4]byte
		binary.NativeEndian.PutUint32(b[:], uint32(v))
		out = append(out, netip.AddrFrom4(b))
	}
	return out
}

// parseRoute6 는 /proc/net/ipv6_route 에서 기본 경로의 다음 홉을 읽습니다.
func parseRoute6(table string) []netip.Addr {
	var out []netip.Addr
	for _, line := range strings.Split(table, "\n") {
		f := strings.Fields(line)
		if len(f) < 10 || f[1] != "00" || strings.Trim(f[0], "0") != "" {
			continue
		}
		b, err := hex.DecodeString(f[4])
		if err != nil || len(b) != 16 {
			continue
		}
		if a := netip.AddrFrom16([16]byte(b)); !a.IsUnspecified() {
			out = append(out, a)
		}
	}
	return out
}

// ParsePrefix 는 "IP" 또는 "CIDR" 을 마스크된 프리픽스로 읽습니다.
func ParsePrefix(s string) (netip.Prefix, error) {
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return netip.Prefix{}, err
		}
		return p.Masked(), nil
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, err
	}
	a = a.Unmap()
	return netip.PrefixFrom(a, a.BitLen()), nil
}
