package nontcp

import (
	"bytes"
	"fmt"
	"os/exec"
	"strings"

	"vpnproxy/internal/policy"
)

// aclChain 은 entrypoint 가 만들며, FORWARD 에서 어떤 accept 규칙보다 먼저 이곳으로
// 점프합니다. 내용은 정책을 로드할 때마다 통째로 교체됩니다.
const aclChain = "VPN_ACL"

// renderACL 은 ACL 중 TCP 가 아닌 부분에 대한 iptables-restore 입력을 만듭니다. 포트가
// 있는 규칙은 UDP 에 적용되고, 포트가 없는 규칙은 TCP 가 아닌 모든 프로토콜에
// 적용됩니다. TCP 는 여기에 오지 않습니다. TCP 는 프록시로 리다이렉트되고, 프록시가
// 프로토콜에 맞는 응답으로 ACL 을 적용하기 때문입니다. ICMP admin-prohibited 는
// 응답할 애플리케이션 계층이 없는 트래픽에 대한 알맞은 응답입니다.
func renderACL(rules []policy.NetRule, ipv6 bool) string {
	reject := "icmp-admin-prohibited"
	if ipv6 {
		reject = "icmp6-adm-prohibited"
	}
	var b strings.Builder
	b.WriteString("*filter\n:" + aclChain + " - [0:0]\n")
	for _, r := range rules {
		match := ""
		if r.Prefix.IsValid() {
			if r.Prefix.Addr().Is6() != ipv6 {
				continue
			}
			match = "-d " + r.Prefix.String() + " "
		}
		// 허용 규칙은 체인을 빠져나가서 뒤의 차단 규칙을 건너뜁니다. ACCEPT 가 아니라 RETURN 이어야
		// 이어지는 FORWARD 규칙(QUIC 차단)이 그대로 적용됩니다.
		target := "REJECT --reject-with " + reject
		if r.Allow {
			target = "RETURN"
		}
		if len(r.Ports) == 0 {
			proto := "! -p tcp"
			if r.UDPOnly {
				proto = "-p udp"
			}
			fmt.Fprintf(&b, "-A %s %s%s -j %s\n", aclChain, match, proto, target)
			continue
		}
		for _, port := range r.Ports {
			fmt.Fprintf(&b, "-A %s %s-p udp --dport %d -j %s\n", aclChain, match, port, target)
		}
	}
	b.WriteString("COMMIT\n")
	return b.String()
}

// ApplyACL 은 방화벽 체인을 주어진 규칙으로 원자적으로 교체합니다. IPv6 는 다른 곳과
// 마찬가지로 best-effort 입니다. ip6tables 가 없는 호스트에는 보호할 IPv6 경로가
// 없습니다.
func ApplyACL(rules []policy.NetRule) error {
	if err := restore("iptables-restore", renderACL(rules, false)); err != nil {
		return err
	}
	_ = restore("ip6tables-restore", renderACL(rules, true))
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
