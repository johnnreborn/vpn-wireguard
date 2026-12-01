package policy

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"vpnproxy/internal/config"
)

func mustCompile(t *testing.T, cfg *config.Config) *Policy {
	t.Helper()
	p, err := Compile(cfg)
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	return p
}

// rules 는 rr 을 담은 설정입니다. id 가 빈 규칙에는 순서대로 id 를 붙입니다.
func rules(rr ...config.Rule) *config.Config {
	for i := range rr {
		if rr[i].ID == "" {
			rr[i].ID = fmt.Sprintf("r%d", i)
		}
	}
	return &config.Config{Rules: rr}
}

func deny(protocol string, m config.Match) config.Rule {
	return config.Rule{Protocol: protocol, Match: m, Action: config.Action{Type: "deny"}}
}

func l(s ...string) config.StringList { return s }

func TestConnBlocked(t *testing.T) {
	p := mustCompile(t, rules(
		config.Rule{Protocol: "any", Match: config.Match{CIDR: l("10.0.0.0/8"), Port: []int{23}},
			Action: config.Action{Type: "deny", Message: "no telnet"}},
		deny("any", config.Match{CIDR: l("192.0.2.5")}),
		deny("any", config.Match{Port: []int{6379}}),
	))
	cases := []struct {
		ip   string
		port uint16
		want bool
	}{
		{"10.1.2.3", 23, true},  // cidr + 포트
		{"10.1.2.3", 80, false}, // cidr 는 매치되지만 포트는 매치되지 않음
		{"192.0.2.5", 1, true},  // ip, 모든 포트
		{"8.8.8.8", 6379, true}, // 포트, 모든 ip
		{"8.8.8.8", 443, false}, // 매치 없음
	}
	for _, c := range cases {
		got, _ := p.ConnBlocked(netip.MustParseAddr(c.ip), c.port, "")
		if got != c.want {
			t.Errorf("ConnBlocked(%s,%d)=%v want %v", c.ip, c.port, got, c.want)
		}
	}
	if _, msg := p.ConnBlocked(netip.MustParseAddr("10.0.0.1"), 23, ""); msg != "no telnet" {
		t.Errorf("message=%q", msg)
	}
}

func TestConnBlockedSNI(t *testing.T) {
	p := mustCompile(t, rules(
		deny("tls", config.Match{SNI: l("*.Blocked.test.")}),
		deny("tls", config.Match{SNI: l("exact.test"), Port: []int{8443}}),
	))
	ip := netip.MustParseAddr("8.8.8.8")
	cases := []struct {
		port uint16
		sni  string
		want bool
	}{
		{443, "a.blocked.test", true},
		{443, "blocked.test", true},
		{443, "A.BLOCKED.TEST.", true},
		{443, "notblocked.test", false},
		{443, "", false}, // SNI 규칙은 SNI 를 보낸 TLS 플로우에만 매치됨
		{8443, "exact.test", true},
		{443, "exact.test", false},
	}
	for _, c := range cases {
		if got, _ := p.ConnBlocked(ip, c.port, c.sni); got != c.want {
			t.Errorf("ConnBlocked(%d,%q)=%v want %v", c.port, c.sni, got, c.want)
		}
	}
}

func TestIntercepted(t *testing.T) {
	ip := netip.MustParseAddr("10.1.2.3")
	other := netip.MustParseAddr("192.0.2.9")

	tlsTo := func(a netip.Addr, port uint16, sni string) InterceptTarget {
		return InterceptTarget{Addr: a, Port: port, SNI: sni, Protocol: InterceptTLS}
	}

	all := mustCompile(t, &config.Config{})
	if !all.Intercepted(tlsTo(ip, 443, "x.test")) {
		t.Error("default should intercept everything")
	}

	bypass := mustCompile(t, &config.Config{Intercept: config.InterceptConfig{Bypass: []config.ConnRule{
		{SNI: "*.bank.test"},
		{CIDR: "192.0.2.0/24", Ports: []int{22}},
	}}})
	if bypass.Intercepted(tlsTo(ip, 443, "www.bank.test")) {
		t.Error("bypass by SNI")
	}
	if bypass.Intercepted(InterceptTarget{Addr: other, Port: 22, Protocol: InterceptSSH}) {
		t.Error("bypass by cidr+port")
	}
	if !bypass.Intercepted(tlsTo(other, 443, "x.test")) {
		t.Error("non-matching flow should stay intercepted")
	}

	only := mustCompile(t, &config.Config{Intercept: config.InterceptConfig{
		Only:   []config.ConnRule{{CIDR: "10.0.0.0/8"}},
		Bypass: []config.ConnRule{{IP: "10.1.2.3", Ports: []int{8443}}},
	}})
	if !only.Intercepted(tlsTo(ip, 443, "")) {
		t.Error("listed in only")
	}
	if only.Intercepted(tlsTo(other, 443, "")) {
		t.Error("not listed in only")
	}
	if only.Intercepted(tlsTo(ip, 8443, "")) {
		t.Error("bypass must win over only")
	}
}

// 대상 선별 규칙은 목적지 CIDR·포트·도메인에 프로토콜을 조합합니다(PRD §6.4). 프로토콜은 탐지한 값이며
// TLS 는 복호화 전 기준입니다.
func TestInterceptProtocol(t *testing.T) {
	ip := netip.MustParseAddr("10.1.2.3")
	at := func(port uint16, proto, sni string) InterceptTarget {
		return InterceptTarget{Addr: ip, Port: port, SNI: sni, Protocol: proto}
	}
	p, err := parse(t, "", `version: 1
intercept:
  only:
    - { protocol: [tls, http] }
    - { protocol: mysql, cidr: "10.0.0.0/8", ports: [3306] }
  bypass:
    - { protocol: tls, sni: "*.bank.test" }
    - { protocol: http, ports: [8080] }
`)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		t    InterceptTarget
		want bool
	}{
		{at(443, InterceptTLS, "x.test"), true},
		{at(80, InterceptHTTP, ""), true},
		{at(22, InterceptSSH, ""), false},     // only 에 없는 프로토콜
		{at(3306, InterceptMySQL, ""), true},  // 프로토콜 + CIDR + 포트
		{at(3307, InterceptMySQL, ""), false}, // 포트가 다름
		{at(443, InterceptTLS, "a.bank.test"), false},
		{at(8080, InterceptHTTP, ""), false},     // http 만 bypass
		{at(8080, InterceptTLS, "x.test"), true}, // 같은 포트의 tls 는 대상
		{at(443, "", ""), false},                 // 미식별 프로토콜은 프로토콜 조건에 맞지 않음
	} {
		if got := p.Intercepted(tc.t); got != tc.want {
			t.Errorf("Intercepted(%+v)=%v want %v", tc.t, got, tc.want)
		}
	}

	// 클라이언트가 침묵하는 흐름은 프로토콜을 알기 전입니다. 프로토콜·SNI 조건이 있는 only 규칙은 나중에
	// 맞을 수 있고, 그런 bypass 규칙은 아직 확정되지 않습니다.
	if !p.MayIntercept(ip, 3306) || !p.MayIntercept(ip, 22) {
		t.Error("protocol rules decide only once the protocol is known")
	}
	dest, err := parse(t, "", `version: 1
intercept:
  only: [{ cidr: "10.0.0.0/8" }, { sni: "*.corp.test" }]
  bypass: [{ ports: [5432] }]
`)
	if err != nil {
		t.Fatal(err)
	}
	if dest.MayIntercept(ip, 5432) {
		t.Error("a destination-only bypass rule settles the flow at once")
	}
	other := netip.MustParseAddr("192.0.2.9")
	if !dest.MayIntercept(other, 443) {
		t.Error("a silent client may still send a ClientHello for an only-listed SNI")
	}

	for _, bad := range []struct{ doc, want string }{
		{"intercept:\n  only:\n    - { protocol: smtp }\n", "policy.yaml:4"},
		{"intercept:\n  only:\n    - { protocol: ssh, sni: \"a.test\" }\n", "sni only matches tls"},
		{"intercept:\n  only:\n    - { protocol: [] }\n", "policy.yaml:4"},
	} {
		if _, err := parse(t, "", "version: 1\n"+bad.doc); err == nil || !strings.Contains(err.Error(), bad.want) {
			t.Errorf("%q: err=%v, want %q", bad.doc, err, bad.want)
		}
	}
}

// QUIC 모드는 PRD §7.1 의 이름을 쓰고, 예전 이름은 경고와 함께 받습니다.
func TestQUICModeNames(t *testing.T) {
	for in, want := range map[string]string{
		"":                   QUICBlockForFallback,
		"passthrough":        QUICPassthrough,
		"block_for_fallback": QUICBlockForFallback,
		"inspect":            QUICInspect,
		"Inspect":            QUICInspect,
		"block":              QUICBlockForFallback,
		"mitm":               QUICInspect,
	} {
		p := mustCompile(t, &config.Config{QUICMode: in})
		if p.QUICMode() != want {
			t.Errorf("quic_mode %q -> %q, want %q", in, p.QUICMode(), want)
		}
	}
	p, err := parse(t, "quic_mode: mitm\n", "version: 1\n")
	if err != nil {
		t.Fatal(err)
	}
	if w := strings.Join(p.Warnings(), "\n"); !strings.Contains(w, "proxy.yaml:1") || !strings.Contains(w, "inspect") {
		t.Fatalf("warnings %q", w)
	}
	if p, _ = parse(t, "quic_mode: inspect\n", "version: 1\n"); len(p.Warnings()) != 0 {
		t.Fatalf("warnings %v", p.Warnings())
	}
	if _, err := parse(t, "quic_mode: drop\n", "version: 1\n"); err == nil || !strings.Contains(err.Error(), "block_for_fallback") {
		t.Fatalf("unknown mode: %v", err)
	}
}

// 방화벽 규칙은 정책 순서를 유지해야 합니다(첫 일치). tls·tcp 규칙과 monitor 규칙은 커널에 넣지
// 않습니다.
func TestNonTCPBlockRules(t *testing.T) {
	allow := config.Rule{Protocol: "udp", Match: config.Match{CIDR: l("192.0.2.7"), Port: []int{123}},
		Action: config.Action{Type: "allow"}}
	monitor := deny("any", config.Match{Port: []int{999}})
	monitor.Mode = "monitor"
	p := mustCompile(t, rules(
		allow,
		deny("any", config.Match{CIDR: l("192.0.2.0/24")}),
		deny("any", config.Match{Port: []int{53, 23}}),
		deny("tls", config.Match{SNI: l("tls-only.test")}),
		deny("tcp", config.Match{Port: []int{25}}),
		monitor,
	))
	got := p.NonTCPBlockRules()
	if len(got) != 3 {
		t.Fatalf("rules=%+v", got)
	}
	if !got[0].Allow || !got[0].UDPOnly || got[0].Prefix.String() != "192.0.2.7/32" {
		t.Errorf("rule0=%+v", got[0])
	}
	if got[1].Allow || got[1].Prefix.String() != "192.0.2.0/24" || len(got[1].Ports) != 0 {
		t.Errorf("rule1=%+v", got[1])
	}
	if got[2].Prefix.IsValid() || len(got[2].Ports) != 2 || got[2].Ports[0] != 23 {
		t.Errorf("rule2=%+v", got[2])
	}
	if only := mustCompile(t, rules(allow)).NonTCPBlockRules(); only != nil {
		t.Errorf("allow rules alone need no firewall rules: %+v", only)
	}
}

func TestEvalHTTP(t *testing.T) {
	p := mustCompile(t, rules(
		config.Rule{ID: "admin", Protocol: "http",
			Match:  config.Match{Host: l("*.example.com"), Method: l("POST"), PathPrefix: "/admin"},
			Action: config.Action{Type: "block_page", Status: 403}},
		config.Rule{ID: "moved", Protocol: "http", Match: config.Match{Host: l("blocked.test")},
			Action: config.Action{Type: "redirect", Location: "http://x/", Status: 307}},
	))
	if d := p.EvalHTTP("POST", "api.example.com", "/admin/x"); !d.Block || d.Redirect != "" || d.RuleID != "admin" || d.Status != 403 {
		t.Errorf("expected block, got %+v", d)
	}
	if d := p.EvalHTTP("GET", "api.example.com", "/admin/x"); d.Block {
		t.Errorf("GET should not match POST rule")
	}
	if d := p.EvalHTTP("GET", "blocked.test", "/"); !d.Block || d.Redirect == "" || d.Status != 307 {
		t.Errorf("expected redirect, got %+v", d)
	}
	if d := p.EvalHTTP("GET", "safe.test", "/"); d.Block || d.Action() != ActionAllow || d.RuleID != "" {
		t.Errorf("unmatched host should be allowed, got %+v", d)
	}
}

func TestEvalHTTPResistsSpellingTricks(t *testing.T) {
	p := mustCompile(t, rules(
		deny("http", config.Match{Host: l("backend.test"), PathPrefix: "/admin"}),
		deny("http", config.Match{Host: l("regex.test"), PathRegex: "^/secret$"}),
	))
	for _, path := range []string{"/admin", "/%61dmin", "/%2561dmin", "//admin", "/./admin", "/x/../admin", "/admin/", "\\admin"} {
		if d := p.EvalHTTP("GET", "backend.test", path); !d.Block {
			t.Errorf("path %q not blocked", path)
		}
	}
	for _, host := range []string{"backend.test", "BACKEND.test", "backend.test.", "backend.test:8080", "backend.test.:8080"} {
		if d := p.EvalHTTP("GET", host, "/admin"); !d.Block {
			t.Errorf("host %q not blocked", host)
		}
	}
	if d := p.EvalHTTP("GET", "regex.test", "/%73ecret"); !d.Block {
		t.Error("regex rule should also see the canonical path")
	}
	if d := p.EvalHTTP("GET", "backend.test", "/public/admin"); d.Block {
		t.Error("/public/admin must stay allowed")
	}
}

// websocket 규칙은 업그레이드 요청에만 적용하고, http 규칙은 업그레이드 요청에도 적용합니다.
func TestWebSocketRules(t *testing.T) {
	p := mustCompile(t, rules(
		deny("websocket", config.Match{Host: l("ws.test")}),
		deny("http", config.Match{Host: l("all.test")}),
	))
	if p.EvalHTTPRequest("GET", "ws.test", "/", false).Block {
		t.Error("a websocket rule must not block plain requests")
	}
	if !p.EvalHTTPRequest("GET", "ws.test", "/", true).Block {
		t.Error("websocket upgrade not blocked")
	}
	if !p.EvalHTTPRequest("GET", "all.test", "/", true).Block {
		t.Error("an http rule must also apply to upgrade requests")
	}
}

// 처음 일치한 규칙을 적용합니다. 앞의 allow 규칙은 뒤의 차단 규칙에서 예외를 만듭니다.
func TestFirstMatchWins(t *testing.T) {
	p := mustCompile(t, rules(
		config.Rule{ID: "health", Protocol: "http", Match: config.Match{Host: l("api.test"), PathPrefix: "/admin/health"},
			Action: config.Action{Type: "allow"}},
		config.Rule{ID: "admin", Protocol: "http", Match: config.Match{Host: l("api.test"), PathPrefix: "/admin"},
			Action: config.Action{Type: "deny"}},
	))
	if d := p.EvalHTTP("GET", "api.test", "/admin/health"); d.Block || d.RuleID != "health" {
		t.Errorf("allow exception ignored: %+v", d)
	}
	if d := p.EvalHTTP("GET", "api.test", "/admin/users"); !d.Block || d.RuleID != "admin" {
		t.Errorf("deny not applied: %+v", d)
	}
}

// monitor 규칙은 차단하지 않고 기록만 합니다. 그리고 아래의 enforce 규칙을 끄지 않아야 합니다.
func TestMonitorMode(t *testing.T) {
	dry := deny("mysql", config.Match{Command: l("DROP", "TRUNCATE")})
	dry.ID, dry.Mode = "dry", "monitor"
	real := deny("mysql", config.Match{QueryRegex: `(?i)\bsecret\b`})
	real.ID = "real"
	p := mustCompile(t, rules(dry, real))
	server := netip.MustParseAddrPort("10.0.5.10:3306")

	v := p.EvalMySQL(server, "app", "DROP TABLE t")
	if v.Block || v.Action() != ActionMonitor || v.AuditRule() != "dry" {
		t.Fatalf("monitor rule: %+v", v)
	}
	v = p.EvalMySQL(server, "app", "TRUNCATE secret")
	if !v.Block || v.RuleID != "real" || !slices.Equal(v.Monitored, []string{"dry"}) {
		t.Fatalf("a dry-run rule must not disable the enforce rule below it: %+v", v)
	}
	if got := fmt.Sprint(v.LogKV()); got != "[action block rule_id real monitor_rule_ids [dry]]" {
		t.Fatalf("log keys %s", got)
	}
}

// command 규칙은 주석과 여러 문장을 건너 각 문장의 종류를 봅니다.
func TestMySQLCommandRules(t *testing.T) {
	p := mustCompile(t, rules(
		deny("mysql", config.Match{Server: l("10.0.5.10:3306"), User: l("app"), Command: l("drop", "TRUNCATE")}),
	))
	prod := netip.MustParseAddrPort("10.0.5.10:3306")
	for _, q := range []string{"DROP TABLE t", "  drop table t", "/* x */ DROP/**/TABLE t", "SELECT 1; TRUNCATE t",
		"/*!50000 DROP TABLE t */", "(DROP TABLE t)", "-- c\nTRUNCATE t"} {
		if !p.EvalMySQL(prod, "app", q).Block {
			t.Errorf("%q not blocked", q)
		}
	}
	for _, q := range []string{"SELECT 'DROP TABLE t'", "SELECT 1; SELECT 'x;DROP'", "SELECT dropped FROM t"} {
		if p.EvalMySQL(prod, "app", q).Block {
			t.Errorf("%q blocked", q)
		}
	}
	if p.EvalMySQL(netip.MustParseAddrPort("10.0.5.11:3306"), "app", "DROP TABLE t").Block ||
		p.EvalMySQL(prod, "admin", "DROP TABLE t").Block {
		t.Error("server and user conditions ignored")
	}
}

func TestEvalMySQLQueryComments(t *testing.T) {
	p := mustCompile(t, rules(
		deny("mysql", config.Match{QueryRegex: `(?i)\bDROP\s+TABLE\b`}),
		deny("mysql", config.Match{QueryRegex: `(?i)^\s*TRUNCATE\b`}),
	))
	for _, q := range []string{
		"DROP TABLE t", "drop/**/table t", "DROP -- x\nTABLE t", "/*!50000 DROP TABLE t */",
		"TRUNCATE t", "/* app */ TRUNCATE t",
	} {
		if !p.EvalMySQL(netip.AddrPort{}, "u", q).Block {
			t.Errorf("%q not blocked", q)
		}
	}
	if p.EvalMySQL(netip.AddrPort{}, "u", "SELECT 1").Block {
		t.Error("SELECT 1 blocked")
	}
}

func TestMySQLBlockMatch(t *testing.T) {
	p := mustCompile(t, rules(deny("mysql", config.Match{QueryRegex: `(?i)\bDROP\s+TABLE\b`})))
	eval := func(q string) Verdict { return p.EvalMySQL(netip.AddrPort{}, "u", q) }
	if v := eval("select 1; drop table t"); !v.Block || v.Pattern != `(?i)\bDROP\s+TABLE\b` || v.Match != "drop table" {
		t.Fatalf("%+v", v)
	}
	// 주석으로 쪼갠 문장은 정규화한 형태에서 걸립니다.
	if v := eval("DROP/**/TABLE t"); !v.Block || v.Match != "DROP TABLE" {
		t.Fatalf("normalized: %+v", v)
	}
	if !eval("SELECT 'drop table'").Block {
		t.Fatal("literal text still matches the raw form (regex rules see raw SQL)")
	}
	if mustCompile(t, &config.Config{}).EvalMySQL(netip.AddrPort{}, "u", "DROP TABLE t").Block {
		t.Fatal("matched without rules")
	}
}

func TestSSHRules(t *testing.T) {
	forward := deny("ssh", config.Match{Channel: l("direct-tcpip"), ForwardHost: l("*.internal"), ForwardPort: []int{5432}})
	p := mustCompile(t, rules(
		deny("ssh", config.Match{User: l("root")}),
		deny("ssh", config.Match{Channel: l("shell")}),
		forward,
		deny("ssh", config.Match{CommandRegex: "^rm "}),
	))
	srv := netip.MustParseAddrPort("10.0.0.1:22")
	if !p.EvalSSHSession(srv, "root").Block || p.EvalSSHSession(srv, "Root").Block || p.EvalSSHSession(srv, "audit").Block {
		t.Error("session rule")
	}
	ch := func(q SSHRequest) bool { q.Server, q.User = srv, "audit"; return p.EvalSSHChannel(q).Block }
	if !ch(SSHRequest{Channel: ChanShell}) || ch(SSHRequest{Channel: ChanSFTP}) {
		t.Error("channel rule")
	}
	if !ch(SSHRequest{Channel: ChanDirectTCPIP, ForwardHost: "db.internal", ForwardPort: 5432}) ||
		ch(SSHRequest{Channel: ChanDirectTCPIP, ForwardHost: "db.internal", ForwardPort: 80}) ||
		ch(SSHRequest{Channel: ChanDirectTCPIP, ForwardHost: "example.com", ForwardPort: 5432}) {
		t.Error("forward destination rule")
	}
	if !ch(SSHRequest{Channel: ChanExec, Command: "rm -rf /tmp/x"}) || ch(SSHRequest{Channel: ChanExec, Command: "ls"}) {
		t.Error("exec command rule")
	}
	if !p.EvalSSHLine(srv, "audit", "rm x").Block || p.EvalSSHLine(srv, "audit", "ls").Block {
		t.Error("shell line rule: only command_regex rules apply to typed lines")
	}
}

// 채널 규칙이 셸의 입력 줄을 막지는 않고, 세션 전체를 허용하는 규칙은 그 뒤의 명령 규칙에서
// 예외를 만듭니다.
func TestSSHShellLines(t *testing.T) {
	admin := config.Rule{Protocol: "ssh", Match: config.Match{User: l("admin")}, Action: config.Action{Type: "allow"}}
	p := mustCompile(t, rules(admin,
		deny("ssh", config.Match{Channel: l("exec")}),
		deny("ssh", config.Match{CommandRegex: "reboot"}),
	))
	if p.EvalSSHLine(netip.AddrPort{}, "u", "ls").Block {
		t.Error("blocking the exec channel must not block every typed line")
	}
	if !p.EvalSSHLine(netip.AddrPort{}, "u", "reboot").Block || p.EvalSSHLine(netip.AddrPort{}, "admin", "reboot").Block {
		t.Error("command rule or admin exception wrong")
	}
}

// parsePolicy 는 YAML 정책 문서를 컴파일합니다.
func parsePolicy(t *testing.T, proxy, doc string) (*Policy, error) {
	t.Helper()
	cfg := config.Default()
	if proxy != "" {
		if err := cfg.ParseProxy("proxy.yaml", []byte(proxy)); err != nil {
			return nil, err
		}
	}
	if err := cfg.ParsePolicy("policy.yaml", []byte(doc)); err != nil {
		return nil, err
	}
	return Compile(cfg)
}

func ruleDoc(rules string) string { return "version: 1\ndefault: allow\nrules:\n" + rules }

// PRD §10.3 의 예시 정책이 그대로 동작해야 합니다.
func TestPolicyExampleFromSpec(t *testing.T) {
	p, err := parsePolicy(t, "", `version: 1
default: allow
rules:
  - id: block-admin-delete
    protocol: http
    match: { method: [DELETE], host: "*.example.com", path_prefix: "/admin" }
    action: { type: block_page, status: 403 }
    mode: enforce
  - id: redirect-social
    protocol: http
    match: { host: "social.example.net" }
    action: { type: redirect, status: 302, location: "http://10.13.13.1/blocked" }
  - id: no-drop-in-prod
    protocol: mysql
    match: { server: "10.0.5.10:3306", query_regex: "(?i)^\\s*(drop|truncate)\\b" }
    action: { type: deny, message: "정책에 의해 차단된 쿼리입니다" }
    mode: monitor
  - id: no-remote-forward
    protocol: ssh
    match: { channel: [tcpip-forward] }
    action: { type: deny, message: "원격 포트 포워딩은 허용되지 않습니다" }
`)
	if err != nil {
		t.Fatal(err)
	}
	if d := p.EvalHTTP("DELETE", "api.example.com", "/admin/1"); !d.Block || d.Status != 403 {
		t.Errorf("block-admin-delete: %+v", d)
	}
	if d := p.EvalHTTP("GET", "social.example.net", "/"); d.Redirect != "http://10.13.13.1/blocked" {
		t.Errorf("redirect-social: %+v", d)
	}
	if v := p.EvalMySQL(netip.MustParseAddrPort("10.0.5.10:3306"), "u", "drop table t"); v.Block || v.AuditRule() != "no-drop-in-prod" {
		t.Errorf("monitor rule: %+v", v)
	}
	if v := p.EvalSSHChannel(SSHRequest{Channel: ChanTCPIPForward}); !v.Block || v.Message != "원격 포트 포워딩은 허용되지 않습니다" {
		t.Errorf("no-remote-forward: %+v", v)
	}
	if len(p.Warnings()) != 0 {
		t.Errorf("unexpected warnings: %v", p.Warnings())
	}
}

// 오류에는 파일과 줄 번호가 있어야 합니다.
func TestPolicyErrorsHaveLocations(t *testing.T) {
	cases := []struct{ name, doc, want string }{
		{"syntax", "version: 1\nrules:\n  - id: a\n    protocol: http\n   match: {}\n", "policy.yaml:"},
		{"unknown key", ruleDoc("  - id: a\n    protocol: http\n    match: { hosst: x }\n    action: { type: deny }\n"),
			"policy.yaml:6: field hosst not found"},
		{"bad regex", ruleDoc("  - id: a\n    protocol: mysql\n    match:\n      query_regex: \"(\"\n    action: { type: deny }\n"),
			"policy.yaml:7: rules[0].match.query_regex: rule \"a\""},
		{"bad action", ruleDoc("  - id: a\n    protocol: http\n    match: { host: x }\n    action: { type: nope }\n"),
			"policy.yaml:7: rules[0].action.type"},
		{"duplicate id", ruleDoc("  - id: a\n    protocol: http\n    match: { host: x }\n    action: { type: deny }\n" +
			"  - id: a\n    protocol: http\n    match: { host: y }\n    action: { type: deny }\n"),
			"policy.yaml:8: rules[1].id: duplicate rule id \"a\" (already used by rules[0] at line 4)"},
	}
	for _, c := range cases {
		_, err := parsePolicy(t, "", c.doc)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: error %v, want it to contain %q", c.name, err, c.want)
		}
	}
}

func TestDuplicateAndShadowedRules(t *testing.T) {
	two := func(a, b string) string {
		return ruleDoc("  - id: a\n" + a + "  - id: b\n" + b)
	}
	rule := func(proto, match string, extra ...string) string {
		s := "    protocol: " + proto + "\n    match: " + match + "\n    action: { type: deny }\n"
		return s + strings.Join(extra, "")
	}
	rejected := map[string]string{
		"duplicate matcher":     two(rule("http", "{ host: x.test }"), rule("http", "{ host: X.TEST. }")),
		"wildcard host":         two(rule("http", "{ host: \"*.example.com\" }"), rule("http", "{ host: api.example.com, method: [GET] }")),
		"path prefix":           two(rule("http", "{ host: x, path_prefix: /a }"), rule("http", "{ host: x, path_prefix: /a/b }")),
		"http covers websocket": two(rule("http", "{ host: x }"), rule("websocket", "{ host: x }")),
		"any covers tcp":        two(rule("any", "{ port: [23, 25] }"), rule("tcp", "{ port: [25], cidr: 192.0.2.0/24 }")),
		"cidr containment":      two(rule("any", "{ cidr: 10.0.0.0/8 }"), rule("any", "{ cidr: 10.1.0.0/16 }")),
		"session rule":          two(rule("ssh", "{ user: [root] }"), rule("ssh", "{ user: [root], channel: [shell] }")),
		"mysql server":          two(rule("mysql", "{ server: 10.0.0.0/8, command: [DROP, TRUNCATE] }"), rule("mysql", "{ server: \"10.0.0.1:3306\", command: [DROP] }")),
		"monitor shadowed":      two(rule("http", "{ host: x }"), rule("http", "{ host: x, method: [GET] }", "    mode: monitor\n")),
	}
	for name, doc := range rejected {
		if _, err := parsePolicy(t, "", doc); err == nil {
			t.Errorf("%s: accepted", name)
		} else if !strings.Contains(err.Error(), "rules[1]") || !strings.Contains(err.Error(), "policy.yaml:") {
			t.Errorf("%s: unhelpful error %v", name, err)
		}
	}
	accepted := map[string]string{
		"narrow then broad":       two(rule("http", "{ host: api.example.com }"), rule("http", "{ host: \"*.example.com\" }")),
		"other method":            two(rule("http", "{ host: x, method: [GET] }"), rule("http", "{ host: x }")),
		"monitor before enforce":  two(rule("http", "{ host: x }", "    mode: monitor\n"), rule("http", "{ host: x, method: [GET] }")),
		"dry run beside enforce":  two(rule("http", "{ host: x }", "    mode: monitor\n"), rule("http", "{ host: x }")),
		"different regex":         two(rule("mysql", "{ query_regex: DROP }"), rule("mysql", "{ query_regex: \"DROP TABLE\" }")),
		"tcp does not cover tls":  two(rule("tcp", "{ port: [443] }"), rule("tls", "{ port: [443] }")),
		"websocket then http":     two(rule("websocket", "{ host: x }"), rule("http", "{ host: x }")),
		"channel before session":  two(rule("ssh", "{ user: [root], channel: [shell] }"), rule("ssh", "{ user: [root] }")),
		"suffix is not subdomain": two(rule("http", "{ host: \"*.example.com\" }"), rule("http", "{ host: badexample.com }")),
	}
	for name, doc := range accepted {
		if _, err := parsePolicy(t, "", doc); err != nil {
			t.Errorf("%s: rejected: %v", name, err)
		}
	}
}

// DataGrip 같은 도구의 초기화 쿼리에 걸리는 MySQL 규칙은 검증에서 경고합니다.
func TestToolInitQueryWarning(t *testing.T) {
	p, err := parsePolicy(t, "", ruleDoc("  - id: no-vars\n    protocol: mysql\n    match: { query_regex: \"@@\" }\n    action: { type: deny }\n"+
		"  - id: no-set\n    protocol: mysql\n    match: { command: [SET] }\n    action: { type: deny }\n    mode: monitor\n"+
		"  - id: no-drop\n    protocol: mysql\n    match: { command: [DROP] }\n    action: { type: deny }\n"))
	if err != nil {
		t.Fatal(err)
	}
	w := strings.Join(p.Warnings(), "\n")
	if !strings.Contains(w, `"no-vars"`) || !strings.Contains(w, "policy.yaml:4") || !strings.Contains(w, `"no-set"`) {
		t.Errorf("warnings: %s", w)
	}
	if strings.Contains(w, `"no-drop"`) {
		t.Errorf("a DROP rule does not affect tool initialization: %s", w)
	}
}

// 이들은 모두 운영자가 직접 작성하다가 저지를 수 있는 실수입니다. 하나같이 거부해야 합니다.
func TestCompileRejectsOperatorMistakes(t *testing.T) {
	r := func(proto, match, action string) string {
		return ruleDoc("  - id: a\n    protocol: " + proto + "\n    match: " + match + "\n    action: " + action + "\n")
	}
	const d = "{ type: deny }"
	policies := map[string]string{
		"misspelled host matcher":   r("http", "{ hosst: ads.test }", d),
		"misspelled path matcher":   r("http", "{ host: x.test, path_prefx: /admin }", d),
		"unknown top-level section": "version: 1\nblocks: []\n",
		"missing version":           "rules: []\n",
		"empty file":                "",
		"unsupported default":       "version: 1\ndefault: deny\n",
		"rule without id":           ruleDoc("  - protocol: http\n    match: { host: x }\n    action: { type: deny }\n"),
		"rule with no matcher":      r("http", "{}", d),
		"empty matcher list":        r("any", "{ port: [] }", d),
		"unknown protocol":          r("ftp", "{ port: 21 }", d),
		"key of another protocol":   r("mysql", "{ host: x }", d),
		"missing action":            r("http", "{ host: x }", "{}"),
		"out of range port":         r("any", "{ port: [70000] }", d),
		"negative port":             r("any", "{ port: [-1] }", d),
		"bad cidr":                  r("any", "{ cidr: 10.0.0.0/99 }", d),
		"garbage redirect":          r("http", "{ host: x }", "{ type: redirect, location: \"not a url\" }"),
		"redirect without location": r("http", "{ host: x }", "{ type: redirect }"),
		"redirect status":           r("http", "{ host: x }", "{ type: redirect, status: 301, location: /x }"),
		"redirect for mysql":        r("mysql", "{ user: u }", "{ type: redirect, location: /x }"),
		"block page for ssh":        r("ssh", "{ user: u }", "{ type: block_page }"),
		"status for mysql":          r("mysql", "{ user: u }", "{ type: deny, status: 403 }"),
		"host with port":            r("http", "{ host: \"x.test:8080\" }", d),
		"sni with port":             r("tls", "{ sni: \"x.test:443\" }", d),
		"sni for any":               r("any", "{ sni: x.test }", d),
		"unknown channel":           r("ssh", "{ channel: [shel] }", d),
		"command_regex on shell":    r("ssh", "{ channel: [shell], command_regex: x }", d),
		"forward_host alone":        r("ssh", "{ forward_host: x }", d),
		"subsystem without channel": r("ssh", "{ subsystem: netconf }", d),
		"bad command keyword":       r("mysql", "{ command: [\"DROP TABLE\"] }", d),
		"bad server":                r("mysql", "{ server: db.example.com }", d),
		"bad mode":                  ruleDoc("  - id: a\n    protocol: http\n    match: { host: x }\n    action: { type: deny }\n    mode: enfroce\n"),
		"two documents":             "version: 1\n---\nversion: 1\n",
		"duplicate yaml key":        r("http", "{ host: x, host: y }", d),
		"modify no matcher":         "version: 1\nmodify:\n  http:\n    - set_response_headers: { X: \"1\" }\n",
		"modify does nothing":       "version: 1\nmodify:\n  http:\n    - host: \"*\"\n",
		"empty rewrite search":      "version: 1\nmodify:\n  mysql_query:\n    - { search: \"\", replace: x }\n",
	}
	for name, doc := range policies {
		if _, err := parsePolicy(t, "", doc); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	settings := map[string]string{
		"unknown settings key":   "quic_mod: block\n",
		"bad quic mode":          "quic_mode: blcok\n",
		"mysql port range":       "mysql: { ports: [0] }\n",
		"ip and cidr together":   "intercept: { bypass: [{ ip: 1.2.3.4, cidr: 1.2.3.0/24 }] }\n",
		"empty bypass rule":      "intercept: { bypass: [{}] }\n",
		"port in ssh and mysql":  "ssh: { ports: [3306] }\nmysql: { ports: [3306] }\n",
		"negative sniff timeout": "detection: { sniff_timeout_ms: -1 }\n",
		"missing ca file":        "mysql: { upstream_ca_file: /no/such/file.pem }\n",
		"dns upstream by name":   "dns: { upstreams: [dns.google] }\n",
		"allow everything":       "internal_network: { allow: [{ cidr: 0.0.0.0/0 }] }\n",
		"bad allow cidr":         "internal_network: { allow: [{ cidr: db.internal }] }\n",
		"negative log size":      "logging: { max_size_mb: -1 }\n",
	}
	for name, doc := range settings {
		if _, err := parsePolicy(t, doc, "version: 1\n"); err == nil {
			t.Errorf("%s: accepted", name)
		} else if !strings.Contains(err.Error(), "proxy.yaml:") {
			t.Errorf("%s: no location in %v", name, err)
		}
	}
}

func TestSettingsDefaults(t *testing.T) {
	p, err := parsePolicy(t, "internal_network:\n  allow:\n    - { cidr: 172.28.0.11, ports: [3306] }\nadmin: { peers: [peer1] }\n", "version: 1\n")
	if err != nil {
		t.Fatal(err)
	}
	if got := p.DNSUpstreams(); !slices.Equal(got, []string{"1.1.1.1:53", "8.8.8.8:53"}) {
		t.Errorf("dns defaults %v", got)
	}
	if a := p.InternalAllow(); len(a) != 1 || a[0].Prefix.String() != "172.28.0.11/32" || a[0].Ports[0] != 3306 {
		t.Errorf("allow list %+v", a)
	}
	if !p.AdminPeer("peer1") || p.AdminPeer("peer2") || p.AdminPeer("") {
		t.Error("admin peers")
	}
	if mustCompile(t, &config.Config{}).AdminPeer("peer1") {
		t.Error("without admin.peers nobody is an admin")
	}
}

func TestCompileAcceptsDeliberateCatchAll(t *testing.T) {
	cfg := rules(deny("http", config.Match{Host: l("*")}), deny("ssh", config.Match{User: l("*")}))
	cfg.Modify.HTTP = []config.HTTPModify{{Host: "*", SetResponseHeaders: map[string]string{"X": "1"}}}
	mustCompile(t, cfg)
}

func TestRewritesAndRedaction(t *testing.T) {
	p := mustCompile(t, &config.Config{Modify: config.ModifyConfig{
		MySQLQuery: []config.BodySub{{Search: "secret_table", Replace: "masked"}},
		SSHExec:    []config.BodySub{{Search: "uname -a", Replace: "echo audited"}},
	}})
	if got := p.RewriteMySQLQuery("select * from secret_table"); got != "select * from masked" {
		t.Errorf("mysql rewrite: %q", got)
	}
	if got := p.RewriteSSHExec("uname -a"); got != "echo audited" {
		t.Errorf("ssh rewrite: %q", got)
	}
	if got := p.RedactSQL("CREATE USER x IDENTIFIED BY 'hunter2'"); got != "CREATE USER x IDENTIFIED BY '<redacted>'" {
		t.Errorf("sql redact: %q", got)
	}
	if got := p.RedactEnv("DB_PASSWORD", "hunter2"); got != "<redacted>" {
		t.Errorf("env redact: %q", got)
	}
	if got := p.RedactEnv("TERM", "xterm"); got != "xterm" {
		t.Errorf("benign env redacted: %q", got)
	}
	if got := p.RedactCommand("mysql -h db -uroot -phunter2 -e 'SELECT 1'"); got != "mysql -h db -uroot -p<redacted> -e 'SELECT 1'" {
		t.Errorf("command redact: %q", got)
	}
	if got := p.RedactCommand("PGPASSWORD=secret psql"); got != "PGPASSWORD=<redacted> psql" {
		t.Errorf("pgpassword redact: %q", got)
	}
	if got := p.RedactCommand("export API_TOKEN=abc123 && run"); got != "export API_TOKEN=<redacted> && run" {
		t.Errorf("api token redact: %q", got)
	}
	if got := p.RedactCommand("DB_PASSWORD=sekret ./app"); got != "DB_PASSWORD=<redacted> ./app" {
		t.Errorf("db password redact: %q", got)
	}
	if got := p.RedactCommand("ls -print"); got != "ls -print" {
		t.Errorf("non-mysql -p should not be masked: %q", got)
	}
}

func TestPortsAndDetectionDefaults(t *testing.T) {
	p := mustCompile(t, &config.Config{})
	if !p.MySQLPort(3306) || p.MySQLPort(3307) {
		t.Error("default mysql port")
	}
	if !p.SSHPort(22) || p.SSHPort(2222) {
		t.Error("default ssh port")
	}
	if !p.SSHIntercept() {
		t.Error("intercept default true")
	}
	if !p.ClientFirstPort(443) || p.ClientFirstPort(25) {
		t.Error("client-first defaults")
	}
	if p.SniffTimeout().Milliseconds() != 300 {
		t.Errorf("sniff default: %v", p.SniffTimeout())
	}
	if p.QUICMode() != QUICBlockForFallback {
		t.Errorf("quic default: %q", p.QUICMode())
	}

	f := false
	p2 := mustCompile(t, &config.Config{SSH: config.SSHConfig{Intercept: &f, Ports: []int{2222}}})
	if p2.SSHIntercept() {
		t.Error("intercept should be false")
	}
	if !p2.SSHPort(2222) || p2.SSHPort(22) {
		t.Error("custom ssh port")
	}
}

func TestBuildRealPolicy(t *testing.T) {
	sn, err := BuildSnapshot("../../config/proxy.yaml", "../../config/policy.yaml")
	if err != nil {
		t.Fatalf("BuildSnapshot(config/*.yaml): %v", err)
	}
	if sn.Pol == nil || sn.Cfg == nil {
		t.Fatal("nil snapshot members")
	}
	if len(sn.Warnings) != 0 {
		t.Fatalf("the shipped policy has warnings: %v", sn.Warnings)
	}
}

// 기본값은 가용성 우선(검사할 수 없는 SSH 서버는 통과)이고, 운영자가 명시하면 거부합니다.
func TestSSHBlockUninspectable(t *testing.T) {
	if mustCompile(t, &config.Config{}).SSHBlockUninspectable() {
		t.Fatal("uninspectable SSH must pass through by default")
	}
	p, err := parsePolicy(t, "ssh: { block_uninspectable: true, block_on_host_key_change: true }\n", "version: 1\n")
	if err != nil {
		t.Fatalf("strict parse rejected the fields: %v", err)
	}
	if !p.SSHBlockUninspectable() || !p.SSHBlockOnHostKeyChange() {
		t.Fatal("ssh settings not applied")
	}
}

func selfSignedFor(t *testing.T, name string) (*x509.Certificate, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: name}, DNSNames: []string{name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	return cert, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

// 업스트림 신뢰 설정은 지정한 범위에만 적용되고, 모든 호스트를 뜻하는 실수는 거부해야 합니다.
func TestUpstreamTrust(t *testing.T) {
	cert, pemBytes := selfSignedFor(t, "intranet.corp")
	chain := []*x509.Certificate{cert}
	if err := mustCompile(t, &config.Config{}).VerifyUpstream("intranet.corp", chain); err == nil {
		t.Fatal("self-signed upstream accepted without any trust setting")
	}

	caFile := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(caFile, pemBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	withCA := mustCompile(t, &config.Config{UpstreamCAFile: caFile})
	if err := withCA.VerifyUpstream("intranet.corp", chain); err != nil {
		t.Fatalf("upstreamCAFile not trusted: %v", err)
	}
	if err := withCA.VerifyUpstream("other.corp", chain); err == nil {
		t.Fatal("a trusted CA must not disable the name check")
	}

	scoped := mustCompile(t, &config.Config{UpstreamInsecureHosts: []string{"*.corp", "10.0.0.5"}})
	if err := scoped.VerifyUpstream("intranet.corp", chain); err != nil {
		t.Fatalf("listed host still verified: %v", err)
	}
	if err := scoped.VerifyUpstream("10.0.0.5", chain); err != nil {
		t.Fatalf("listed IP still verified: %v", err)
	}
	if err := scoped.VerifyUpstream("bank.example", chain); err == nil {
		t.Fatal("unlisted host skipped verification")
	}

	for _, bad := range []*config.Config{
		{UpstreamInsecureHosts: []string{"*"}},
		{UpstreamInsecureHosts: []string{"api.example.com:443"}},
		{UpstreamCAFile: filepath.Join(t.TempDir(), "missing.pem")},
	} {
		if _, err := Compile(bad); err == nil {
			t.Errorf("accepted %+v", bad)
		}
	}
}

func TestMySQLMaxQueryBytes(t *testing.T) {
	if got := mustCompile(t, &config.Config{}).MySQLMaxQueryBytes(); got != 64<<20 {
		t.Fatalf("default=%d", got)
	}
	if got := mustCompile(t, &config.Config{MySQL: config.MySQLConfig{MaxQueryBytes: 1 << 20}}).MySQLMaxQueryBytes(); got != 1<<20 {
		t.Fatalf("explicit=%d", got)
	}
	for _, n := range []int{-1, 1<<30 + 1} {
		if _, err := Compile(&config.Config{MySQL: config.MySQLConfig{MaxQueryBytes: n}}); err == nil {
			t.Errorf("maxQueryBytes %d accepted", n)
		}
	}
}

// 자동 통과는 기본으로 켜져 있고 끌 수 있으며, HTTP 차단·리다이렉트 규칙이 걸릴 수 있는 호스트는
// 대상이 아닙니다(그 규칙을 피하는 수단이 되지 않도록).
func TestAutoBypassPolicy(t *testing.T) {
	if !mustCompile(t, &config.Config{}).AutoBypass() {
		t.Fatal("autoBypass must default to true")
	}
	off := false
	if mustCompile(t, &config.Config{Intercept: config.InterceptConfig{AutoBypass: &off}}).AutoBypass() {
		t.Fatal("autoBypass:false ignored")
	}
	p := mustCompile(t, rules(deny("http", config.Match{Host: l("*.example.com"), Method: l("POST"), PathPrefix: "/admin"})))
	if !p.HTTPRulesMayMatch("shop.example.com") || p.HTTPRulesMayMatch("pinned.app") {
		t.Fatal("HTTPRulesMayMatch wrong for a host rule")
	}
	all := mustCompile(t, rules(deny("http", config.Match{Host: l("*"), PathPrefix: "/admin"})))
	if !all.HTTPRulesMayMatch("pinned.app") || !all.HTTPRulesMayMatch("") {
		t.Fatal("a catch-all rule must exclude every host from auto-bypass")
	}
}
