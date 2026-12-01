package policy

import (
	"net/netip"
	"strings"
	"testing"

	"vpnproxy/internal/config"
)

func parse(t *testing.T, proxy, policyDoc string) (*Policy, error) {
	t.Helper()
	cfg := config.Default()
	if err := cfg.ParseProxy("proxy.yaml", []byte(proxy)); err != nil {
		return nil, err
	}
	if err := cfg.ParsePolicy("policy.yaml", []byte(policyDoc)); err != nil {
		return nil, err
	}
	return Compile(cfg)
}

// intercept(대상 선별, 수동 bypass)는 정책 파일에 둡니다(PRD §7.2). 예전 위치(proxy.yaml)는 목록이
// 조용히 사라지지 않도록 받되 경고하고, 두 곳에 다 있으면 거부합니다.
func TestInterceptBelongsToThePolicyFile(t *testing.T) {
	addr := netip.MustParseAddr("192.0.2.1")
	section := "intercept:\n  bypass: [{sni: \"*.bank.example\"}]\n  auto_bypass: false\n"

	p, err := parse(t, "", "version: 1\n"+section)
	if err != nil {
		t.Fatal(err)
	}
	if p.Intercepted(InterceptTarget{Addr: addr, Port: 443, SNI: "my.bank.example", Protocol: InterceptTLS}) || !p.Intercepted(InterceptTarget{Addr: addr, Port: 443, SNI: "other.example", Protocol: InterceptTLS}) || p.AutoBypass() {
		t.Fatal("the policy file section was not applied")
	}
	if w := p.Warnings(); len(w) != 0 {
		t.Fatalf("warnings %v", w)
	}

	p, err = parse(t, section, "version: 1\n")
	if err != nil {
		t.Fatal(err)
	}
	if p.Intercepted(InterceptTarget{Addr: addr, Port: 443, SNI: "my.bank.example", Protocol: InterceptTLS}) || p.AutoBypass() {
		t.Fatal("an old proxy.yaml section was dropped")
	}
	if w := strings.Join(p.Warnings(), "\n"); !strings.Contains(w, "proxy.yaml:1") || !strings.Contains(w, "policy.yaml") {
		t.Fatalf("warnings %q", w)
	}

	if _, err = parse(t, section, "version: 1\n"+section); err == nil || !strings.Contains(err.Error(), "policy.yaml:2") {
		t.Fatalf("both files: %v", err)
	}
	// 오류 위치는 섹션을 읽은 파일을 가리킵니다.
	_, err = parse(t, "", "version: 1\nintercept:\n  bypass:\n    - {cidr: nonsense}\n")
	if err == nil || !strings.Contains(err.Error(), "policy.yaml:4") {
		t.Fatalf("error location: %v", err)
	}
}

func TestProxySettingsNewKeys(t *testing.T) {
	p, err := parse(t, "upstream_tls: {min_version: \"1.1\"}\nhttp: {block_domain_fronting: true}\n", "version: 1\n")
	if err != nil {
		t.Fatal(err)
	}
	if !p.BlockDomainFronting() || p.UpstreamMinVersion() != 0x0302 {
		t.Fatalf("fronting=%v min=%#x", p.BlockDomainFronting(), p.UpstreamMinVersion())
	}
	if p, _ = parse(t, "", "version: 1\n"); p.BlockDomainFronting() || p.UpstreamMinVersion() != 0x0303 {
		t.Fatal("defaults: no fronting block, TLS 1.2 floor")
	}
	_, err = parse(t, "upstream_tls:\n  min_version: \"1.4\"\n", "version: 1\n")
	if err == nil || !strings.Contains(err.Error(), "proxy.yaml:2") {
		t.Fatalf("bad version: %v", err)
	}
}

func TestDomainFronted(t *testing.T) {
	for _, tc := range []struct {
		sni, host string
		want      bool
	}{
		{"a.example", "a.example", false},
		{"A.Example.", "a.example:8443", false},
		{"a.example", "b.example", true},
		{"a.example", "sub.a.example", true},
		{"", "a.example", false},
		{"192.0.2.1", "a.example", false}, // SNI 가 없을 때 대신 쓰는 목적지 IP
		{"a.example", "192.0.2.1:443", false},
		{"a.example", "[2001:db8::1]:443", false},
		{"a.example", "", false},
	} {
		if got := DomainFronted(tc.sni, tc.host); got != tc.want {
			t.Errorf("DomainFronted(%q, %q)=%v", tc.sni, tc.host, got)
		}
	}
}

func TestMySQLRulesMayMatch(t *testing.T) {
	p := mustCompile(t, &config.Config{Rules: []config.Rule{
		{ID: "mon", Protocol: "mysql", Mode: "monitor", Match: config.Match{QueryRegex: "x"}, Action: config.Action{Type: "deny"}},
		{ID: "one", Protocol: "mysql", Match: config.Match{Server: config.StringList{"10.0.0.5:3306"}, User: config.StringList{"app"}},
			Action: config.Action{Type: "deny"}},
	}})
	if !p.MySQLRulesMayMatch(netip.MustParseAddrPort("10.0.0.5:3306")) {
		t.Fatal("a deny rule for the server (any user) may match")
	}
	if p.MySQLRulesMayMatch(netip.MustParseAddrPort("10.0.0.6:3306")) {
		t.Fatal("monitor rules and other servers must not count")
	}
}
