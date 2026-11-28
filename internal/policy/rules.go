package policy

// 이 파일은 policy.yaml 의 rules 목록을 컴파일하고 평가합니다.
//
// 규칙은 위에서 아래로 평가하며, 처음 일치한 enforce 규칙을 적용합니다. 일치하는 규칙이 없으면
// 허용합니다. monitor 규칙은 "차단되었을 것"만 기록하고 평가를 계속합니다. dry-run 규칙을
// 추가하는 것만으로 아래에 있는 실제 차단 규칙이 꺼지면 안 되기 때문입니다.
//
// 평가 시점마다 그 시점에 판단할 수 있는 프로토콜의 규칙만 봅니다. 연결을 받을 때는 any, tcp,
// udp, tls 규칙, HTTP 요청마다 http, websocket 규칙, MySQL 쿼리마다 mysql 규칙, SSH 세션과
// 채널마다 ssh 규칙입니다.

import (
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strings"

	"vpnproxy/internal/config"
	"vpnproxy/internal/netguard"
)

// 규칙의 프로토콜입니다.
const (
	protoAny       = "any"
	protoTCP       = "tcp"
	protoUDP       = "udp"
	protoTLS       = "tls"
	protoHTTP      = "http"
	protoWebSocket = "websocket"
	protoMySQL     = "mysql"
	protoSSH       = "ssh"
)

// SSH 규칙의 channel 값입니다.
const (
	ChanShell              = "shell"
	ChanExec               = "exec"
	ChanSFTP               = "sftp"
	ChanSubsystem          = "subsystem"
	ChanDirectTCPIP        = "direct-tcpip"
	ChanTCPIPForward       = "tcpip-forward"
	ChanDirectStreamLocal  = "direct-streamlocal"
	ChanStreamLocalForward = "streamlocal-forward"
	ChanX11                = "x11"
	ChanAgent              = "agent"
)

var sshChannels = []string{ChanShell, ChanExec, ChanSFTP, ChanSubsystem, ChanDirectTCPIP, ChanTCPIPForward,
	ChanDirectStreamLocal, ChanStreamLocalForward, ChanX11, ChanAgent}

// matchKeys 는 프로토콜별로 쓸 수 있는 match 키입니다.
var matchKeys = map[string][]string{
	protoAny:       {"cidr", "port"},
	protoTCP:       {"cidr", "port"},
	protoUDP:       {"cidr", "port"},
	protoTLS:       {"cidr", "port", "sni"},
	protoHTTP:      {"method", "host", "path_prefix", "path_regex"},
	protoWebSocket: {"method", "host", "path_prefix", "path_regex"},
	protoMySQL:     {"server", "user", "query_regex", "command"},
	protoSSH:       {"server", "user", "channel", "command_regex", "forward_host", "forward_port", "subsystem"},
}

// serverMatch 는 mysql/ssh 규칙의 대상 서버입니다.
type serverMatch struct {
	prefix netip.Prefix
	port   uint16 // 0 이면 모든 포트
}

func (m serverMatch) match(ap netip.AddrPort) bool {
	if !ap.IsValid() || !m.prefix.Contains(ap.Addr().Unmap()) {
		return false
	}
	return m.port == 0 || m.port == ap.Port()
}

// rule 은 컴파일한 접근 제어 규칙입니다. 빈 목록/nil 은 "조건 없음"입니다.
type rule struct {
	id      string
	index   int
	line    int
	proto   string
	monitor bool
	allow   bool

	message  string
	status   int
	location string

	prefixes []netip.Prefix
	ports    []uint16
	snis     []string

	methods    []string
	hosts      []string
	pathPrefix string
	pathRe     *regexp.Regexp

	servers []serverMatch
	users   []string

	queryRe  *regexp.Regexp
	commands []string

	channels   []string
	commandRe  *regexp.Regexp
	fwdHosts   []string
	fwdPorts   []uint16
	subsystems []string
}

// --- 컴파일 -------------------------------------------------------------------

func (p *Policy) compileRules() error {
	ids := map[string]int{}
	for i := range p.cfg.Rules {
		src := &p.cfg.Rules[i]
		at := fmt.Sprintf("rules[%d]", i)
		if src.ID == "" {
			return p.cfg.PolicyError(at, errors.New("every rule needs an id"))
		}
		if j, dup := ids[src.ID]; dup {
			return p.cfg.PolicyError(at+".id", fmt.Errorf("duplicate rule id %q (already used by rules[%d]%s)",
				src.ID, j, atLine(p.cfg.PolicyLine(fmt.Sprintf("rules[%d]", j)))))
		}
		ids[src.ID] = i
		r, path, err := compileRule(src)
		if err != nil {
			if path != "" {
				path = "." + path
			}
			return p.cfg.PolicyError(at+path, fmt.Errorf("rule %q: %w", src.ID, err))
		}
		r.index, r.line = i, p.cfg.PolicyLine(at)
		p.all = append(p.all, r)
		switch r.proto {
		case protoAny, protoTCP, protoUDP, protoTLS:
			p.conn = append(p.conn, r)
		case protoHTTP, protoWebSocket:
			p.http = append(p.http, r)
		case protoMySQL:
			p.mysql = append(p.mysql, r)
		case protoSSH:
			p.ssh = append(p.ssh, r)
		}
	}
	return nil
}

func atLine(n int) string {
	if n == 0 {
		return ""
	}
	return fmt.Sprintf(" at line %d", n)
}

// setKeys 는 match 에 설정된 키 이름을 반환합니다.
func setKeys(m *config.Match) []string {
	var out []string
	add := func(set bool, name string) {
		if set {
			out = append(out, name)
		}
	}
	add(m.CIDR != nil, "cidr")
	add(m.Port != nil, "port")
	add(m.SNI != nil, "sni")
	add(m.Method != nil, "method")
	add(m.Host != nil, "host")
	add(m.PathPrefix != "", "path_prefix")
	add(m.PathRegex != "", "path_regex")
	add(m.Server != nil, "server")
	add(m.User != nil, "user")
	add(m.QueryRegex != "", "query_regex")
	add(m.Command != nil, "command")
	add(m.Channel != nil, "channel")
	add(m.CommandRegex != "", "command_regex")
	add(m.ForwardHost != nil, "forward_host")
	add(m.ForwardPort != nil, "forward_port")
	add(m.Subsystem != nil, "subsystem")
	return out
}

// compileRule 은 규칙 하나를 컴파일합니다. 오류와 함께 문제가 된 키의 경로(규칙 기준)를 돌려줍니다.
func compileRule(src *config.Rule) (*rule, string, error) {
	r := &rule{id: src.ID, proto: strings.ToLower(src.Protocol)}
	allowed, ok := matchKeys[r.proto]
	if !ok {
		return nil, "protocol", fmt.Errorf("unknown protocol %q (want any, tcp, udp, tls, http, websocket, mysql or ssh)", src.Protocol)
	}
	switch src.Mode {
	case "", "enforce":
	case "monitor":
		r.monitor = true
	default:
		return nil, "mode", fmt.Errorf("unknown mode %q (want enforce or monitor)", src.Mode)
	}
	m := &src.Match
	keys := setKeys(m)
	for _, k := range keys {
		if !slices.Contains(allowed, k) {
			return nil, "match." + k, fmt.Errorf("%q does not apply to protocol %q (allowed: %s)", k, r.proto, strings.Join(allowed, ", "))
		}
	}
	// 매처가 없는 규칙은 모든 것에 매치됩니다. host: "*" 처럼 명시하도록 요구하면 이것이 오타의
	// 부작용이 아니라 의도한 선택이 됩니다.
	if len(keys) == 0 {
		return nil, "match", fmt.Errorf("needs a matcher (one of %s; use \"*\" or 0.0.0.0/0 to match everything)", strings.Join(allowed, ", "))
	}

	if path, err := compileAction(r, &src.Action); err != nil {
		return nil, path, err
	}

	var err error
	for _, s := range m.CIDR {
		pfx, err := netguard.ParsePrefix(s)
		if err != nil {
			return nil, "match.cidr", err
		}
		r.prefixes = append(r.prefixes, pfx)
	}
	if r.ports, err = compilePorts(m.Port); err != nil {
		return nil, "match.port", err
	}
	if r.snis, err = compileHostList(m.SNI); err != nil {
		return nil, "match.sni", err
	}

	for _, s := range m.Method {
		if s == "" {
			return nil, "match.method", errors.New("must not be empty")
		}
		r.methods = append(r.methods, strings.ToUpper(s))
	}
	if r.hosts, err = compileHostList(m.Host); err != nil {
		return nil, "match.host", err
	}
	r.pathPrefix = m.PathPrefix
	if r.pathRe, err = compileOptionalRegex(m.PathRegex); err != nil {
		return nil, "match.path_regex", err
	}

	for _, s := range m.Server {
		if s == "*" {
			r.servers = nil
			break
		}
		sm, err := parseServer(s)
		if err != nil {
			return nil, "match.server", err
		}
		r.servers = append(r.servers, sm)
	}
	for _, s := range m.User {
		if s == "*" {
			r.users = nil
			break
		}
		if s == "" {
			return nil, "match.user", errors.New("must not be empty")
		}
		r.users = append(r.users, s)
	}

	if r.queryRe, err = compileOptionalRegex(m.QueryRegex); err != nil {
		return nil, "match.query_regex", err
	}
	for _, s := range m.Command {
		if !sqlKeywordRe.MatchString(s) {
			return nil, "match.command", fmt.Errorf("%q is not a SQL statement keyword (for example DROP or TRUNCATE)", s)
		}
		r.commands = append(r.commands, strings.ToUpper(s))
	}

	for _, s := range m.Channel {
		c := strings.ToLower(s)
		if !slices.Contains(sshChannels, c) {
			return nil, "match.channel", fmt.Errorf("unknown channel %q (want %s)", s, strings.Join(sshChannels, ", "))
		}
		r.channels = append(r.channels, c)
	}
	if r.commandRe, err = compileOptionalRegex(m.CommandRegex); err != nil {
		return nil, "match.command_regex", err
	}
	if r.fwdHosts, err = compileForwardHosts(m.ForwardHost); err != nil {
		return nil, "match.forward_host", err
	}
	if r.fwdPorts, err = compilePorts(m.ForwardPort); err != nil {
		return nil, "match.forward_port", err
	}
	for _, s := range m.Subsystem {
		if s == "" {
			return nil, "match.subsystem", errors.New("must not be empty")
		}
		r.subsystems = append(r.subsystems, strings.ToLower(s))
	}

	// 채널별 조건은 그 채널에서만 의미가 있습니다. 다른 채널과 섞으면 절대 매치되지 않는 조합이
	// 조용히 생깁니다.
	if r.commandRe != nil {
		if r.channels == nil {
			r.channels = []string{ChanExec}
		}
		if !onlyChannels(r.channels, ChanExec) {
			return nil, "match.command_regex", errors.New("command_regex applies only to channel exec")
		}
	}
	if r.fwdHosts != nil || r.fwdPorts != nil {
		if r.channels == nil || !onlyChannels(r.channels, ChanDirectTCPIP, ChanTCPIPForward) {
			return nil, "match.channel", errors.New("forward_host and forward_port need channel: [direct-tcpip] or [tcpip-forward]")
		}
	}
	if r.subsystems != nil && (r.channels == nil || !onlyChannels(r.channels, ChanSubsystem)) {
		return nil, "match.channel", errors.New("subsystem needs channel: [subsystem]")
	}
	return r, "", nil
}

func compileAction(r *rule, a *config.Action) (string, error) {
	isHTTP := r.proto == protoHTTP || r.proto == protoWebSocket
	typ := strings.ToLower(a.Type)
	r.message, r.status, r.location = a.Message, a.Status, a.Location
	switch typ {
	case "allow":
		r.allow = true
		if a.Status != 0 || a.Location != "" {
			return "action", errors.New("allow takes no status or location")
		}
		return "", nil
	case "deny", "block_page":
		if typ == "block_page" && !isHTTP {
			return "action.type", fmt.Errorf("block_page applies only to http and websocket (use deny for %s)", r.proto)
		}
		if a.Location != "" {
			return "action.location", errors.New("location applies only to redirect")
		}
		if a.Status != 0 && (!isHTTP || a.Status < 400 || a.Status > 599) {
			return "action.status", fmt.Errorf("invalid block status %d (http block pages use 400-599)", a.Status)
		}
		return "", nil
	case "redirect":
		if r.proto != protoHTTP {
			return "action.type", fmt.Errorf("redirect applies only to http (not %s)", r.proto)
		}
		if a.Location == "" {
			return "action", errors.New("redirect requires location")
		}
		if !validRedirect(a.Location) {
			return "action.location", fmt.Errorf("%q must be an absolute http(s) URL or start with /", a.Location)
		}
		switch a.Status {
		case 0:
			r.status = 302
		case 302, 307:
		default:
			return "action.status", fmt.Errorf("redirect status must be 302 or 307, not %d", a.Status)
		}
		return "", nil
	case "":
		return "action", errors.New("action.type is required (allow, deny, block_page or redirect)")
	default:
		return "action.type", fmt.Errorf("unknown action %q", a.Type)
	}
}

var sqlKeywordRe = regexp.MustCompile(`^[A-Za-z]+$`)

func compileOptionalRegex(s string) (*regexp.Regexp, error) {
	if s == "" {
		return nil, nil
	}
	return regexp.Compile(s)
}

func compilePorts(in []int) ([]uint16, error) {
	if err := checkPorts(in); err != nil {
		return nil, err
	}
	var out []uint16
	for _, x := range in {
		if !slices.Contains(out, uint16(x)) {
			out = append(out, uint16(x))
		}
	}
	slices.Sort(out)
	return out, nil
}

// compileHostList 는 호스트 패턴 목록을 컴파일합니다. "*" 가 있으면 조건 없음(nil)입니다.
func compileHostList(in []string) ([]string, error) {
	var out []string
	for _, s := range in {
		h, err := compileHostRule(s)
		if err != nil {
			return nil, err
		}
		if h == "" {
			return nil, errors.New("must not be empty")
		}
		if h == "*" {
			return nil, nil
		}
		out = append(out, h)
	}
	return out, nil
}

// compileForwardHosts 는 포워딩 목적지 목록입니다. IPv6 리터럴도 올 수 있으므로 포트 검사를 하지
// 않습니다.
func compileForwardHosts(in []string) ([]string, error) {
	var out []string
	for _, s := range in {
		h := strings.ToLower(strings.TrimSpace(s))
		if h == "" {
			return nil, errors.New("must not be empty")
		}
		if h == "*" {
			return nil, nil
		}
		out = append(out, h)
	}
	return out, nil
}

func parseServer(s string) (serverMatch, error) {
	if pfx, err := netguard.ParsePrefix(s); err == nil {
		return serverMatch{prefix: pfx}, nil
	}
	ap, err := netip.ParseAddrPort(s)
	if err != nil || ap.Port() == 0 {
		return serverMatch{}, fmt.Errorf("%q is not an IP, IP:port, CIDR or \"*\"", s)
	}
	a := ap.Addr().Unmap()
	return serverMatch{prefix: netip.PrefixFrom(a, a.BitLen()), port: ap.Port()}, nil
}

func onlyChannels(have []string, allowed ...string) bool {
	for _, c := range have {
		if !slices.Contains(allowed, c) {
			return false
		}
	}
	return true
}

// --- 판정 ---------------------------------------------------------------------

// Verdict 는 한 평가 시점에서 규칙 목록을 평가한 결과입니다.
type Verdict struct {
	Block bool
	// RuleID 는 적용한 enforce 규칙(허용 규칙 포함)입니다. 일치한 규칙이 없으면 "" 입니다.
	RuleID string
	// Monitored 는 차단했을 monitor 규칙입니다.
	Monitored []string
	// Message, Status, Redirect 는 차단할 때의 응답입니다.
	Message  string
	Status   int
	Redirect string
	// Pattern 과 Match 는 mysql/ssh 규칙의 정규식과 그에 걸린 부분입니다.
	Pattern string
	Match   string
}

// HTTPDecision 은 HTTP 요청을 평가한 결과입니다.
type HTTPDecision = Verdict

// 감사 레코드의 action 값입니다.
const (
	ActionAllow       = "allow"
	ActionBlock       = "block"
	ActionMonitor     = "monitor"
	ActionPassthrough = "passthrough"
	ActionBypass      = "bypass"
)

// Action 은 감사 레코드에 남길 action 값입니다.
func (v Verdict) Action() string {
	switch {
	case v.Block:
		return ActionBlock
	case len(v.Monitored) > 0:
		return ActionMonitor
	}
	return ActionAllow
}

// AuditRule 은 감사 레코드의 rule_id 입니다. 차단했다면 차단한 규칙, 아니면 첫 monitor 규칙, 그것도
// 없으면 적용한 허용 규칙입니다.
func (v Verdict) AuditRule() string {
	if !v.Block && len(v.Monitored) > 0 {
		return v.Monitored[0]
	}
	return v.RuleID
}

// LogKV 는 감사 레코드에 붙일 action, rule_id, 그리고 필요하면 monitor_rule_ids 입니다.
func (v Verdict) LogKV() []any {
	kv := []any{"action", v.Action()}
	if id := v.AuditRule(); id != "" {
		kv = append(kv, "rule_id", id)
	}
	if len(v.Monitored) > 1 || (v.Block && len(v.Monitored) > 0) {
		kv = append(kv, "monitor_rule_ids", v.Monitored)
	}
	return kv
}

// Merge 는 같은 대상에 대한 두 평가(예: HTTP/3 의 authority 와 TLS 서버 이름)를 합칩니다. 어느
// 한쪽이라도 차단하면 차단합니다.
func (v Verdict) Merge(o Verdict) Verdict {
	monitored := v.Monitored
	for _, id := range o.Monitored {
		if !slices.Contains(monitored, id) {
			monitored = append(slices.Clone(monitored), id)
		}
	}
	out := v
	if !v.Block && (o.Block || v.RuleID == "") {
		out = o
	}
	out.Monitored = monitored
	return out
}

// evaluate 는 rules 를 순서대로 평가합니다. match 는 규칙이 일치하는지와, 걸린 텍스트를 돌려줍니다.
func evaluate(rules []*rule, defaultMessage string, match func(*rule) (bool, string)) Verdict {
	var v Verdict
	for _, r := range rules {
		ok, text := match(r)
		if !ok {
			continue
		}
		if r.monitor {
			if !r.allow {
				v.Monitored = append(v.Monitored, r.id)
			}
			continue
		}
		v.RuleID = r.id
		if !r.allow {
			v.Block = true
			v.Message, v.Status, v.Redirect = r.message, r.status, r.location
			if v.Message == "" {
				v.Message = defaultMessage
			}
			v.Match = text
			for _, re := range []*regexp.Regexp{r.queryRe, r.commandRe, r.pathRe} {
				if re != nil {
					v.Pattern = re.String()
					break
				}
			}
		}
		return v
	}
	return v
}

// --- 연결 ---------------------------------------------------------------------

// ConnInfo 는 연결(또는 비-TCP 흐름) 하나의 목적지 정보입니다.
type ConnInfo struct {
	L4   string // "tcp", "udp", "icmp", "icmpv6", ...
	Addr netip.Addr
	Port uint16
	SNI  string
	TLS  bool
}

func hasPort(l4 string) bool { return l4 == "tcp" || l4 == "udp" }

func prefixAny(ps []netip.Prefix, a netip.Addr) bool {
	if !a.IsValid() {
		return false
	}
	a = a.Unmap()
	for _, p := range ps {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

func hostAny(patterns []string, host string) bool {
	for _, p := range patterns {
		if hostMatch(p, host) {
			return true
		}
	}
	return false
}

func (r *rule) matchConn(c ConnInfo) bool {
	switch r.proto {
	case protoTCP:
		if c.L4 != "tcp" {
			return false
		}
	case protoUDP:
		if c.L4 != "udp" {
			return false
		}
	case protoTLS:
		if !c.TLS {
			return false
		}
	}
	if r.prefixes != nil && !prefixAny(r.prefixes, c.Addr) {
		return false
	}
	if r.ports != nil && (!hasPort(c.L4) || !slices.Contains(r.ports, c.Port)) {
		return false
	}
	if r.snis != nil && (c.SNI == "" || !hostAny(r.snis, c.SNI)) {
		return false
	}
	return true
}

// EvalConn 은 연결 레벨 규칙(any, tcp, udp, tls)을 평가합니다. passthrough 를 포함한 모든
// 흐름에 적용합니다.
func (p *Policy) EvalConn(c ConnInfo) Verdict {
	return evaluate(p.conn, "Connection blocked by VPN audit policy", func(r *rule) (bool, string) {
		return r.matchConn(c), ""
	})
}

// ConnBlocked 는 TCP (addr, port, sni) 흐름이 차단되는지와 메시지를 돌려줍니다. sni 가 있으면 TLS
// 흐름으로 봅니다.
func (p *Policy) ConnBlocked(addr netip.Addr, port uint16, sni string) (bool, string) {
	v := p.EvalConn(ConnInfo{L4: "tcp", Addr: addr, Port: port, SNI: sni, TLS: sni != ""})
	return v.Block, v.Message
}

// NetRule 은 프록시 밖(방화벽)에서 적용하기 위한 연결 규칙입니다.
type NetRule struct {
	Prefix  netip.Prefix // 영값(zero value)이면 모든 목적지
	Ports   []uint16     // 비어 있으면 모든 포트(그리고 포트가 없는 모든 프로토콜)
	UDPOnly bool         // protocol: udp 규칙
	Allow   bool         // 허용 규칙: 뒤의 차단 규칙을 건너뜁니다
}

// NonTCPBlockRules 는 TCP 가 아닌 트래픽에 방화벽으로 적용할 규칙을 정책 순서대로 반환합니다.
// tls 규칙(커널은 TLS 를 알 수 없음)과 monitor 규칙(차단하지 않음)은 제외합니다. 허용 규칙은
// 뒤의 차단 규칙보다 먼저 매치되어야 하므로 순서를 유지해 함께 돌려줍니다. 차단 규칙이 하나도
// 없으면 빈 목록입니다.
func (p *Policy) NonTCPBlockRules() []NetRule {
	var out []NetRule
	denies := false
	for _, r := range p.conn {
		if r.monitor || (r.proto != protoAny && r.proto != protoUDP) {
			continue
		}
		prefixes := r.prefixes
		if prefixes == nil {
			prefixes = []netip.Prefix{{}}
		}
		for _, pfx := range prefixes {
			out = append(out, NetRule{Prefix: pfx, Ports: r.ports, UDPOnly: r.proto == protoUDP, Allow: r.allow})
		}
		denies = denies || !r.allow
	}
	if !denies {
		return nil
	}
	return out
}

// --- HTTP ---------------------------------------------------------------------

// EvalHTTP 는 업그레이드가 아닌 HTTP 요청을 평가합니다.
func (p *Policy) EvalHTTP(method, host, path string) HTTPDecision {
	return p.EvalHTTPRequest(method, host, path, false)
}

// EvalHTTPRequest 는 HTTP 요청을 평가합니다. websocket 은 WebSocket 업그레이드 요청인지입니다.
// websocket 규칙은 업그레이드 요청에만, http 규칙은 업그레이드를 포함한 모든 요청에 적용됩니다.
func (p *Policy) EvalHTTPRequest(method, host, path string, websocket bool) HTTPDecision {
	var paths []string
	v := evaluate(p.http, "This request was blocked by the VPN audit policy.", func(r *rule) (bool, string) {
		if r.proto == protoWebSocket && !websocket {
			return false, ""
		}
		if len(r.methods) > 0 && !slices.Contains(r.methods, strings.ToUpper(method)) {
			return false, ""
		}
		if r.hosts != nil && !hostAny(r.hosts, host) {
			return false, ""
		}
		if r.pathPrefix == "" && r.pathRe == nil {
			return true, ""
		}
		if paths == nil {
			paths = pathForms(path)
		}
		return matchPath(paths, r.pathPrefix, r.pathRe), ""
	})
	if v.Block && v.Redirect == "" && v.Status == 0 {
		v.Status = 403
	}
	return v
}

// HTTPRulesMayMatch 는 host 로 가는 요청에 HTTP 차단·리다이렉트 규칙이 걸릴 수 있는지 알려
// 줍니다(메서드·경로는 따지지 않음). 자동 통과는 이런 호스트에 적용하지 않습니다. 그러지 않으면
// 클라이언트가 핸드셰이크를 한 번 일부러 실패시키는 것만으로 명시적인 HTTP 정책을 피할 수 있습니다.
func (p *Policy) HTTPRulesMayMatch(host string) bool {
	for _, r := range p.http {
		if !r.allow && !r.monitor && (r.hosts == nil || hostAny(r.hosts, host)) {
			return true
		}
	}
	return false
}

// --- MySQL --------------------------------------------------------------------

// MySQLRulesMayMatch 는 server 로 가는 쿼리에 MySQL 차단 규칙이 걸릴 수 있는지 알려 줍니다(사용자는
// TLS 를 맺기 전에 알 수 없으므로 따지지 않음). 가로챌 수 없는 클라이언트를 통과시킬지 정할 때
// 씁니다. 그러지 않으면 클라이언트가 TLS 설정만 바꿔 명시적인 정책을 피할 수 있습니다.
func (p *Policy) MySQLRulesMayMatch(server netip.AddrPort) bool {
	for _, r := range p.mysql {
		if r.allow || r.monitor {
			continue
		}
		if r.servers == nil || slices.ContainsFunc(r.servers, func(m serverMatch) bool { return m.match(server) }) {
			return true
		}
	}
	return false
}

func (r *rule) matchEndpoint(server netip.AddrPort, user string) bool {
	if r.servers != nil && !slices.ContainsFunc(r.servers, func(m serverMatch) bool { return m.match(server) }) {
		return false
	}
	return r.users == nil || slices.Contains(r.users, user)
}

// sqlText 는 쿼리의 비교용 형태를 필요할 때 한 번만 만듭니다. 쿼리는 수십 MiB 일 수도 있습니다.
type sqlText struct {
	raw        string
	norm       string
	normalized bool
	keywords   []string
	split      bool
}

func (t *sqlText) normal() string {
	if !t.normalized {
		t.norm, t.normalized = NormalizeSQL(t.raw), true
	}
	return t.norm
}

// match 는 규칙의 query_regex 와 command 가 모두 맞는지 확인합니다. 정규식은 보낸 그대로와 주석을
// 제거한 형태 모두에 대해 검사합니다. MySQL 은 주석을 공백으로 취급하고("DROP/**/TABLE") 실행
// 가능한 주석의 내용은 실행하기 때문입니다("/*!50000 DROP TABLE t */").
func (t *sqlText) match(r *rule) (bool, string) {
	text := ""
	if r.commands != nil {
		if !t.split {
			t.keywords, t.split = statementKeywords(t.normal()), true
		}
		i := slices.IndexFunc(t.keywords, func(k string) bool { return slices.Contains(r.commands, k) })
		if i < 0 {
			return false, ""
		}
		text = t.keywords[i]
	}
	if r.queryRe != nil {
		if loc := r.queryRe.FindStringIndex(t.raw); loc != nil {
			return true, t.raw[loc[0]:loc[1]]
		}
		n := t.normal()
		if loc := r.queryRe.FindStringIndex(n); loc != nil {
			return true, n[loc[0]:loc[1]]
		}
		return false, ""
	}
	return true, text
}

// maxStatements 는 한 쿼리에서 종류를 확인하는 문장 수의 상한입니다.
const maxStatements = 10000

// statementKeywords 는 정규화한 SQL 의 각 문장(';' 로 구분, 따옴표 안은 제외)의 첫 키워드를
// 대문자로 돌려줍니다. 여러 문장 중 하나라도 해당 종류이면 command 규칙에 걸립니다.
func statementKeywords(norm string) []string {
	var out []string
	start := true
	for i := 0; i < len(norm) && len(out) < maxStatements; {
		c := norm[i]
		switch {
		case c == '\'' || c == '"' || c == '`':
			i = quotedEnd(norm, i)
			start = false
		case c == ';':
			start = true
			i++
		case start && (c == ' ' || c == '('):
			i++
		case start && isLetter(c):
			j := i + 1
			for j < len(norm) && isLetter(norm[j]) {
				j++
			}
			out = append(out, strings.ToUpper(norm[i:j]))
			start = false
			i = j
		default:
			start = false
			i++
		}
	}
	return out
}

func isLetter(c byte) bool { return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' }

// EvalMySQL 은 server 에 user 로 보내는 쿼리를 평가합니다.
func (p *Policy) EvalMySQL(server netip.AddrPort, user, query string) Verdict {
	t := &sqlText{raw: query}
	return evaluate(p.mysql, "Query blocked by VPN audit policy", func(r *rule) (bool, string) {
		if !r.matchEndpoint(server, user) {
			return false, ""
		}
		return t.match(r)
	})
}

// --- SSH ----------------------------------------------------------------------

// sessionScoped 는 채널 조건 없이 세션 전체(대상 서버, 사용자)에 적용되는 규칙인지 알려 줍니다.
func (r *rule) sessionScoped() bool {
	return r.channels == nil && r.commandRe == nil && r.fwdHosts == nil && r.fwdPorts == nil && r.subsystems == nil
}

// EvalSSHSession 은 server 에 user 로 여는 SSH 세션 전체를 평가합니다(인증 전).
func (p *Policy) EvalSSHSession(server netip.AddrPort, user string) Verdict {
	return evaluate(p.ssh, fmt.Sprintf("User %q is blocked by VPN audit policy", user), func(r *rule) (bool, string) {
		return r.sessionScoped() && r.matchEndpoint(server, user), ""
	})
}

// SSHRequest 는 SSH 채널(또는 채널 요청) 하나입니다.
type SSHRequest struct {
	Server      netip.AddrPort
	User        string
	Channel     string // Chan* 상수
	Command     string // exec
	ForwardHost string // direct-tcpip 목적지, tcpip-forward 바인드 주소
	ForwardPort uint16
	Subsystem   string
}

// EvalSSHChannel 은 SSH 채널 하나를 평가합니다. 채널 조건이 없는 규칙은 모든 채널에 적용됩니다.
func (p *Policy) EvalSSHChannel(q SSHRequest) Verdict {
	msg := q.Channel + " is blocked by VPN audit policy"
	switch q.Channel {
	case ChanExec:
		msg = "Command blocked by VPN audit policy"
	case ChanShell:
		msg = "Interactive shell blocked by VPN audit policy"
	case ChanDirectTCPIP, ChanTCPIPForward, ChanDirectStreamLocal, ChanStreamLocalForward:
		msg = "Port forwarding blocked by VPN audit policy"
	case ChanSubsystem:
		msg = "subsystem " + q.Subsystem + " blocked by VPN audit policy"
	}
	return evaluate(p.ssh, msg, func(r *rule) (bool, string) {
		if !r.matchEndpoint(q.Server, q.User) {
			return false, ""
		}
		if r.channels != nil && !slices.Contains(r.channels, q.Channel) {
			return false, ""
		}
		if r.fwdHosts != nil && !slices.ContainsFunc(r.fwdHosts, func(h string) bool {
			return hostMatch(h, q.ForwardHost) || strings.EqualFold(h, q.ForwardHost)
		}) {
			return false, ""
		}
		if r.fwdPorts != nil && !slices.Contains(r.fwdPorts, q.ForwardPort) {
			return false, ""
		}
		if r.subsystems != nil && !slices.Contains(r.subsystems, strings.ToLower(q.Subsystem)) {
			return false, ""
		}
		if r.commandRe != nil {
			loc := r.commandRe.FindStringIndex(q.Command)
			if loc == nil {
				return false, ""
			}
			return true, q.Command[loc[0]:loc[1]]
		}
		return true, ""
	})
}

// EvalSSHLine 은 대화형 세션에 입력된 줄을 평가합니다. 명령을 보는 command_regex 규칙과, 그보다
// 앞에서 세션 전체를 허용하는 규칙만 적용합니다. exec 채널 자체를 막는 규칙이 셸의 모든 입력을
// 막지는 않습니다.
func (p *Policy) EvalSSHLine(server netip.AddrPort, user, line string) Verdict {
	return evaluate(p.ssh, "Command blocked by VPN audit policy", func(r *rule) (bool, string) {
		if !r.matchEndpoint(server, user) {
			return false, ""
		}
		if r.commandRe == nil {
			return r.allow && r.sessionScoped(), ""
		}
		loc := r.commandRe.FindStringIndex(line)
		if loc == nil {
			return false, ""
		}
		return true, line[loc[0]:loc[1]]
	})
}

// RuleSummary 는 관리 화면에 보여 줄 규칙 요약입니다.
type RuleSummary struct {
	ID       string
	Protocol string
	Mode     string
	Action   string
	Line     int
}

// Rules 는 정책 파일 순서의 규칙 요약입니다.
func (p *Policy) Rules() []RuleSummary {
	out := make([]RuleSummary, 0, len(p.all))
	for i, r := range p.all {
		mode := "enforce"
		if r.monitor {
			mode = "monitor"
		}
		out = append(out, RuleSummary{ID: r.id, Protocol: r.proto, Mode: mode,
			Action: strings.ToLower(p.cfg.Rules[i].Action.Type), Line: r.line})
	}
	return out
}
