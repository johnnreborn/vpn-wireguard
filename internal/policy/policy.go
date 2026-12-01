// Package policy 는 프로토콜별 접근 제어 결정을 평가합니다. 기본 입장은 Allow+Audit 이며,
// policy.yaml 의 rules 목록(위에서 아래로, 처음 일치한 enforce 규칙 적용)이 차단·리다이렉트를,
// modify 가 전송 중 변조를 정합니다.
//
// Policy 는 한 번 컴파일되면 불변입니다. 실시간 재구성은 새 Snapshot 을 만들어 Store 에서
// 원자적으로 교체하는 방식으로 하므로, 처리 중인 요청은 일관된 시점을 유지하고 새 연결은
// 새 정책을 가져갑니다.
package policy

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"vpnproxy/internal/config"
	"vpnproxy/internal/netguard"
)

type Policy struct {
	cfg    *config.Config
	only   []connRule
	bypass []connRule

	conn       []*rule // any, tcp, udp, tls 규칙(정책 파일 순서)
	http       []*rule // http, websocket 규칙
	mysql      []*rule
	ssh        []*rule
	all        []*rule
	httpMod    []httpModRule
	mysqlRw    []BodySub
	mysqlRoots *x509.CertPool
	mysqlMaxQ  int
	sshExecRw  []BodySub

	upstreamRoots    *x509.CertPool // nil 이면 시스템 루트
	upstreamInsecure []string       // 검증을 건너뛸 호스트 패턴
	upstreamMin      uint16         // 업스트림 TLS 버전 하한

	dnsUpstreams []string
	allow        []netguard.AllowEntry
	extraBlocked []netip.Prefix
}

const (
	// defaultMaxQueryBytes 는 MySQL 8 의 max_allowed_packet 기본값입니다. 이보다 큰 쿼리는 기본
	// 설정의 서버도 거부합니다.
	defaultMaxQueryBytes = 64 << 20
	// maxMaxQueryBytes 는 MySQL 프로토콜의 최대 패킷 크기(1 GiB)입니다.
	maxMaxQueryBytes = 1 << 30
)

// 대상 선별(intercept)의 protocol 값입니다. 바이트로 탐지한 프로토콜이며, TLS 는 복호화 전 기준입니다.
const (
	InterceptTLS   = "tls"
	InterceptHTTP  = "http" // HTTP/1.1 과 h2c(평문 HTTP/2)
	InterceptSSH   = "ssh"
	InterceptMySQL = "mysql"
)

var interceptProtocols = []string{InterceptTLS, InterceptHTTP, InterceptSSH, InterceptMySQL}

// InterceptTarget 은 대상 선별에 쓰는 흐름 정보입니다. SNI 는 TLS 흐름에만 있고, Protocol 은 탐지한
// 프로토콜(Intercept* 값, 모르면 빈 값)입니다.
type InterceptTarget struct {
	Addr     netip.Addr
	Port     uint16
	SNI      string
	Protocol string
}

// connRule 은 가로채기 대상 선별(intercept.only/bypass)의 매처입니다.
type connRule struct {
	prefix netip.Prefix
	hasNet bool
	ports  map[uint16]bool
	sni    string
	protos map[string]bool // nil 이면 모든 프로토콜
}

func (r connRule) match(t InterceptTarget) bool {
	if r.hasNet && !r.prefix.Contains(t.Addr.Unmap()) {
		return false
	}
	if r.ports != nil && !r.ports[t.Port] {
		return false
	}
	if r.sni != "" && (t.SNI == "" || !hostMatch(r.sni, t.SNI)) {
		return false
	}
	if r.protos != nil && !r.protos[t.Protocol] {
		return false
	}
	return true
}

// destOnly 는 r 이 목적지(IP·포트)만 보는지 알려 줍니다. 그런 규칙은 프로토콜을 알기 전에도 판정이
// 확정됩니다.
func (r connRule) destOnly() bool { return r.sni == "" && r.protos == nil }

type httpModRule struct {
	host       string
	method     string
	pathPrefix string
	pathRe     *regexp.Regexp
	setReq     map[string]string
	delReq     []string
	setResp    map[string]string
	delResp    []string
	reqBody    []BodySub
	respBody   []BodySub
}

// BodySub 는 컴파일된 본문 치환(리터럴 또는 정규식)입니다.
type BodySub struct {
	re      *regexp.Regexp
	search  string
	replace string
}

// Apply 는 치환을 적용한 src 를 반환합니다.
func (b BodySub) Apply(src []byte) []byte {
	if b.re != nil {
		return b.re.ReplaceAll(src, []byte(b.replace))
	}
	if b.search == "" {
		return src
	}
	return bytes.ReplaceAll(src, []byte(b.search), []byte(b.replace))
}

// Literal 은 정규식이 아닌 치환의 검색어/대체어를 반환합니다. 정규식 치환은 스트리밍되는
// 본문에 청크 단위로 적용할 수 없으므로 ok 가 false 입니다.
func (b BodySub) Literal() (search, replace []byte, ok bool) {
	if b.re != nil || b.search == "" {
		return nil, nil, false
	}
	return []byte(b.search), []byte(b.replace), true
}

// HasRegex 는 subs 중에 정규식 치환이 하나라도 있는지 알려 줍니다.
func HasRegex(subs []BodySub) bool {
	for _, s := range subs {
		if s.re != nil {
			return true
		}
	}
	return false
}

func applySubs(subs []BodySub, s string) string {
	if len(subs) == 0 {
		return s
	}
	b := []byte(s)
	for _, sub := range subs {
		b = sub.Apply(b)
	}
	return string(b)
}

// 내장 마스킹 패턴(MySQL 쿼리 / SSH env 를 로그로 남길 때 사용).
var (
	sqlRedactRe = []*regexp.Regexp{
		regexp.MustCompile(`(?i)(identified\s+(?:with\s+\S+\s+)?(?:by|as)\s+)('(?:[^']|'')*'|"(?:[^"]|"")*"|\S+)`),
		regexp.MustCompile(`(?i)(password\s*\(\s*)('(?:[^']|'')*'|"(?:[^"]|"")*")`),
		regexp.MustCompile(`(?i)(password\s*=\s*)('(?:[^']|'')*'|"(?:[^"]|"")*")`),
	}
	envSecretKeyRe = regexp.MustCompile(`(?i)(pass|pwd|secret|token|key|auth|credential|session)`)

	// cmdRedactRe 는 로그에 남기기 전에 셸 명령 안의 인라인 자격증명을 마스킹합니다.
	cmdRedactRe = []*regexp.Regexp{
		regexp.MustCompile(`(?i)(--password[=\s]+)(\S+)`),
		regexp.MustCompile(`(?i)((?:PGPASSWORD|MYSQL_PWD|PASSWORD)=)(\S+)`),
		regexp.MustCompile(`(?i)(sshpass\s+-p\s*)(\S+)`),
		// mysql/mariadb/mysqldump 클라이언트: 플래그에 붙여 쓴 -p<password>.
		regexp.MustCompile(`(?i)(\bmysql\w*\b[^\n]*?\s-p)([^\s]+)`),
		// 자격증명처럼 보이는 환경 변수 할당. 예: API_TOKEN=..., DB_PASSWORD=...
		regexp.MustCompile(`(?i)\b([A-Z0-9_]*(?:PASSWORD|PASSWD|SECRET|TOKEN|API[_-]?KEY|ACCESS[_-]?KEY)[A-Z0-9_]*=)(\S+)`),
	}
)

// Compile 은 cfg 를 검증하고 불변 Policy 를 만듭니다. 유효하지 않은 정규식이나 형식이
// 잘못된 규칙, 중복되거나 도달할 수 없는 규칙이 있으면 오류를 반환하므로, 잘못된 설정이 조용히
// 적용되는 일이 없습니다(그리고 리로드 때는 이전 정책이 그대로 유지됩니다).
func Compile(cfg *config.Config) (*Policy, error) {
	p := &Policy{cfg: cfg}
	if err := p.compileSettings(); err != nil {
		return nil, err
	}
	if err := p.compileRules(); err != nil {
		return nil, err
	}
	if err := p.checkDuplicateAndShadowed(); err != nil {
		return nil, err
	}
	for i, m := range cfg.Modify.HTTP {
		mr, err := compileModify(m)
		if err != nil {
			return nil, cfg.PolicyError(fmt.Sprintf("modify.http[%d]", i), err)
		}
		p.httpMod = append(p.httpMod, mr)
	}
	var err error
	if p.mysqlRw, err = compileSubs(cfg.Modify.MySQLQuery); err != nil {
		return nil, cfg.PolicyError("modify.mysql_query", err)
	}
	if p.sshExecRw, err = compileSubs(cfg.Modify.SSHExec); err != nil {
		return nil, cfg.PolicyError("modify.ssh_exec", err)
	}
	return p, nil
}

// compileSettings 는 동작 설정(proxy.yaml)을 검증합니다.
func (p *Policy) compileSettings() error {
	cfg := p.cfg
	bad := cfg.ProxyError

	if _, ok := CanonicalQUICMode(cfg.QUICMode); !ok {
		return bad("quic_mode", fmt.Errorf("unknown mode %q (want %s, %s or %s)", cfg.QUICMode,
			QUICPassthrough, QUICBlockForFallback, QUICInspect))
	}
	if cfg.Detection.SniffTimeoutMs < 0 {
		return bad("detection.sniff_timeout_ms", errors.New("must not be negative"))
	}
	if err := checkPorts(cfg.Detection.ClientFirstPorts); err != nil {
		return bad("detection.client_first_ports", err)
	}

	var err error
	if p.only, err = compileConnRules(cfg, "intercept.only", cfg.Intercept.Only); err != nil {
		return err
	}
	if p.bypass, err = compileConnRules(cfg, "intercept.bypass", cfg.Intercept.Bypass); err != nil {
		return err
	}

	if err := checkPorts(cfg.MySQL.Ports); err != nil {
		return bad("mysql.ports", err)
	}
	if path := cfg.MySQL.UpstreamCAFile; path != "" {
		pemBytes, err := os.ReadFile(path)
		if err != nil {
			return bad("mysql.upstream_ca_file", err)
		}
		p.mysqlRoots = x509.NewCertPool()
		if !p.mysqlRoots.AppendCertsFromPEM(pemBytes) {
			return bad("mysql.upstream_ca_file", fmt.Errorf("no certificates found in %s", path))
		}
	}
	switch n := cfg.MySQL.MaxQueryBytes; {
	case n < 0 || n > maxMaxQueryBytes:
		return bad("mysql.max_query_bytes", fmt.Errorf("%d is out of range (0 for the default, at most %d)", n, maxMaxQueryBytes))
	case n == 0:
		p.mysqlMaxQ = defaultMaxQueryBytes
	default:
		p.mysqlMaxQ = n
	}

	switch cfg.UpstreamMinVersion {
	case "", "1.2":
		p.upstreamMin = tls.VersionTLS12
	case "1.1":
		p.upstreamMin = tls.VersionTLS11
	case "1.0":
		p.upstreamMin = tls.VersionTLS10
	default:
		return bad("upstream_tls.min_version", fmt.Errorf("unknown version %q (want \"1.2\", \"1.1\" or \"1.0\")", cfg.UpstreamMinVersion))
	}

	if path := cfg.UpstreamCAFile; path != "" {
		pemBytes, err := os.ReadFile(path)
		if err != nil {
			return bad("upstream_tls.ca_file", err)
		}
		// 시스템 루트를 대신하는 것이 아니라 더하는 것입니다. 사내 CA 를 넣었다고 공개 사이트가 깨지면 안 됩니다.
		if p.upstreamRoots, err = x509.SystemCertPool(); err != nil || p.upstreamRoots == nil {
			p.upstreamRoots = x509.NewCertPool()
		}
		if !p.upstreamRoots.AppendCertsFromPEM(pemBytes) {
			return bad("upstream_tls.ca_file", fmt.Errorf("no certificates found in %s", path))
		}
	}
	for i, h := range cfg.UpstreamInsecureHosts {
		at := fmt.Sprintf("upstream_tls.insecure_hosts[%d]", i)
		r, err := compileHostRule(h)
		if err != nil {
			return bad(at, err)
		}
		// 모든 호스트를 뜻하는 값은 거부합니다. 그 의도라면 눈에 잘 띄는 전역 insecure 를 써야
		// 합니다. 그렇지 않으면 목록 하나의 실수가 조용히 모든 업스트림 검증을 끕니다.
		if r == "" || r == "*" {
			return bad(at, fmt.Errorf("%q matches every host; use upstream_tls.insecure if that is really intended", h))
		}
		p.upstreamInsecure = append(p.upstreamInsecure, r)
	}

	if err := checkPorts(cfg.SSH.Ports); err != nil {
		return bad("ssh.ports", err)
	}
	for _, x := range cfg.SSH.Ports {
		for _, y := range cfg.MySQL.Ports {
			if x == y {
				return bad("ssh.ports", fmt.Errorf("port %d is listed in both ssh.ports and mysql.ports", x))
			}
		}
	}

	for i, u := range cfg.DNS.Upstreams {
		ap, err := parseResolver(u)
		if err != nil {
			return bad(fmt.Sprintf("dns.upstreams[%d]", i), err)
		}
		p.dnsUpstreams = append(p.dnsUpstreams, ap)
	}
	if len(p.dnsUpstreams) == 0 {
		p.dnsUpstreams = []string{"1.1.1.1:53", "8.8.8.8:53"}
	}

	for i, a := range cfg.InternalNetwork.Allow {
		at := fmt.Sprintf("internal_network.allow[%d]", i)
		pfx, err := netguard.ParsePrefix(a.CIDR)
		if err != nil {
			return bad(at+".cidr", err)
		}
		// 모든 목적지를 허용하면 내부망 보호 전체가 꺼집니다.
		if pfx.Bits() == 0 {
			return bad(at+".cidr", fmt.Errorf("%q would disable internal network protection; list specific targets", a.CIDR))
		}
		if err := checkPorts(a.Ports); err != nil {
			return bad(at+".ports", err)
		}
		e := netguard.AllowEntry{Prefix: pfx}
		for _, port := range a.Ports {
			e.Ports = append(e.Ports, uint16(port))
		}
		p.allow = append(p.allow, e)
	}
	for i, s := range cfg.InternalNetwork.ExtraBlocked {
		pfx, err := netguard.ParsePrefix(s)
		if err != nil {
			return bad(fmt.Sprintf("internal_network.extra_blocked[%d]", i), err)
		}
		p.extraBlocked = append(p.extraBlocked, pfx)
	}

	for i, name := range cfg.Admin.Peers {
		if strings.TrimSpace(name) == "" {
			return bad(fmt.Sprintf("admin.peers[%d]", i), errors.New("must not be empty"))
		}
	}
	if l := cfg.Logging; l.MaxSizeMB < 0 || l.RetentionDays < 0 || l.MaxFiles < 0 {
		return bad("logging", errors.New("values must not be negative (0 means the default)"))
	}
	return nil
}

// parseResolver 는 "IP" 또는 "IP:포트" 형태의 리졸버 주소를 "IP:포트" 로 정규화합니다. 이름은
// 받지 않습니다. 리졸버 이름을 해석할 리졸버가 필요해지기 때문입니다.
func parseResolver(s string) (string, error) {
	if a, err := netip.ParseAddr(s); err == nil {
		return netip.AddrPortFrom(a, 53).String(), nil
	}
	ap, err := netip.ParseAddrPort(s)
	if err != nil || ap.Port() == 0 {
		return "", fmt.Errorf("%q is not an IP address or IP:port", s)
	}
	return ap.String(), nil
}

// DNSUpstreams 는 터널 DNS 리졸버가 질의를 전달할 업스트림("IP:포트")입니다.
func (p *Policy) DNSUpstreams() []string { return p.dnsUpstreams }

// InternalAllow 는 내부망 보호의 허용 목록입니다.
func (p *Policy) InternalAllow() []netguard.AllowEntry { return p.allow }

// InternalExtraBlocked 는 설정으로 추가한 차단 대역입니다.
func (p *Policy) InternalExtraBlocked() []netip.Prefix { return p.extraBlocked }

// AdminPeer 는 name 피어가 관리 화면 접근 허용 목록에 있는지 알려 줍니다.
func (p *Policy) AdminPeer(name string) bool {
	return name != "" && slices.Contains(p.cfg.Admin.Peers, name)
}

func compileConnRules(cfg *config.Config, section string, in []config.ConnRule) ([]connRule, error) {
	var out []connRule
	for i, r := range in {
		at := fmt.Sprintf("%s[%d]", section, i)
		var cr connRule
		if r.CIDR != "" && r.IP != "" {
			return nil, cfg.InterceptError(at, errors.New("set either ip or cidr, not both"))
		}
		switch {
		case r.CIDR != "":
			pfx, err := netip.ParsePrefix(r.CIDR)
			if err != nil {
				return nil, cfg.InterceptError(at+".cidr", err)
			}
			cr.prefix, cr.hasNet = pfx.Masked(), true
		case r.IP != "":
			a, err := netip.ParseAddr(r.IP)
			if err != nil {
				return nil, cfg.InterceptError(at+".ip", err)
			}
			a = a.Unmap()
			cr.prefix, cr.hasNet = netip.PrefixFrom(a, a.BitLen()), true
		}
		if err := checkPorts(r.Ports); err != nil {
			return nil, cfg.InterceptError(at+".ports", err)
		}
		if len(r.Ports) > 0 {
			cr.ports = map[uint16]bool{}
			for _, x := range r.Ports {
				cr.ports[uint16(x)] = true
			}
		}
		var err error
		if cr.sni, err = compileHostRule(r.SNI); err != nil {
			return nil, cfg.InterceptError(at+".sni", err)
		}
		if r.Protocol != nil {
			cr.protos = map[string]bool{}
			for _, name := range r.Protocol {
				name = strings.ToLower(strings.TrimSpace(name))
				if !slices.Contains(interceptProtocols, name) {
					return nil, cfg.InterceptError(at+".protocol", fmt.Errorf("unknown protocol %q (want one of %s)",
						name, strings.Join(interceptProtocols, ", ")))
				}
				cr.protos[name] = true
			}
			// SNI 는 TLS 흐름에만 있으므로, tls 가 없는 프로토콜 조건과 함께 쓴 규칙은 절대 일치하지 않습니다.
			if cr.sni != "" && !cr.protos[InterceptTLS] {
				return nil, cfg.InterceptError(at+".sni", errors.New("sni only matches tls flows; add tls to protocol or remove sni"))
			}
		}
		if !cr.hasNet && cr.ports == nil && cr.sni == "" && cr.protos == nil {
			return nil, cfg.InterceptError(at, errors.New("needs at least one of ip, cidr, ports, sni, protocol"))
		}
		out = append(out, cr)
	}
	return out, nil
}

// checkPorts 는 범위를 벗어난 값을 거부합니다. 거부하지 않으면 그 값이 버려져서
// 조용히 절대 매치되지 않는 규칙이 남게 됩니다.
func checkPorts(ports []int) error {
	for _, x := range ports {
		if x <= 0 || x > 65535 {
			return fmt.Errorf("invalid port %d", x)
		}
	}
	return nil
}

func compileHostRule(h string) (string, error) {
	h = strings.ToLower(strings.TrimSpace(h))
	if h == "" || h == "*" {
		return h, nil
	}
	if strings.HasPrefix(h, "[") && strings.HasSuffix(h, "]") {
		h = h[1 : len(h)-1]
	}
	if strings.Count(h, ":") == 1 {
		return "", fmt.Errorf("%q must not include a port", h)
	}
	return strings.TrimRight(h, "."), nil
}

func validRedirect(to string) bool {
	if strings.HasPrefix(to, "/") {
		return true
	}
	u, err := url.Parse(to)
	return err == nil && (u.Scheme == "http" || u.Scheme == "https") && u.Host != ""
}

func compileModify(m config.HTTPModify) (httpModRule, error) {
	r := httpModRule{
		method:     strings.ToUpper(m.Method),
		pathPrefix: m.PathPrefix,
		setReq:     m.SetRequestHeaders,
		delReq:     m.RemoveRequestHeaders,
		setResp:    m.SetResponseHeaders,
		delResp:    m.RemoveResponseHeaders,
	}
	var err error
	if r.host, err = compileHostRule(m.Host); err != nil {
		return r, fmt.Errorf("host: %w", err)
	}
	if m.Host == "" && m.Method == "" && m.PathPrefix == "" && m.PathRegex == "" {
		return r, fmt.Errorf("needs a matcher (use \"host\": \"*\" to match everything)")
	}
	if len(m.SetRequestHeaders)+len(m.RemoveRequestHeaders)+len(m.SetResponseHeaders)+
		len(m.RemoveResponseHeaders)+len(m.RequestBodyReplace)+len(m.ResponseBodyReplace) == 0 {
		return r, fmt.Errorf("rule modifies nothing")
	}
	if m.PathRegex != "" {
		re, err := regexp.Compile(m.PathRegex)
		if err != nil {
			return r, fmt.Errorf("path_regex: %w", err)
		}
		r.pathRe = re
	}
	if r.reqBody, err = compileSubs(m.RequestBodyReplace); err != nil {
		return r, fmt.Errorf("request_body_replace: %w", err)
	}
	if r.respBody, err = compileSubs(m.ResponseBodyReplace); err != nil {
		return r, fmt.Errorf("response_body_replace: %w", err)
	}
	return r, nil
}

func compileSubs(in []config.BodySub) ([]BodySub, error) {
	var out []BodySub
	for i, s := range in {
		if s.Search == "" {
			return nil, fmt.Errorf("[%d]: search must not be empty", i)
		}
		if s.Regex {
			re, err := regexp.Compile(s.Search)
			if err != nil {
				return nil, err
			}
			out = append(out, BodySub{re: re, replace: s.Replace})
		} else {
			out = append(out, BodySub{search: s.Search, replace: s.Replace})
		}
	}
	return out, nil
}

// HTTPMods 는 한 요청에 대한 전송 중 변조를 병합한 집합입니다.
type HTTPMods struct {
	Any      bool
	SetReq   map[string]string
	DelReq   []string
	SetResp  map[string]string
	DelResp  []string
	ReqBody  []BodySub
	RespBody []BodySub
}

// Intercepted 는 플로우를 종단해서 해석해야 하는지 알려 줍니다. 그 반대는 플로우 수준에서
// 감사하고 손대지 않고 그대로 통과시키는 경우입니다. bypass 가 only 보다 우선합니다.
func (p *Policy) Intercepted(t InterceptTarget) bool {
	for _, r := range p.bypass {
		if r.match(t) {
			return false
		}
	}
	if len(p.only) == 0 {
		return true
	}
	for _, r := range p.only {
		if r.match(t) {
			return true
		}
	}
	return false
}

// MayIntercept 는 아직 프로토콜도 SNI 도 모르는(클라이언트가 침묵하는) 흐름이 탐지 뒤에 인스펙션
// 대상이 될 수 있는지 알려 줍니다. false 이면 어떤 프로토콜로 드러나도 대상이 아니므로 바로 통과시켜도
// 됩니다. 프로토콜·SNI 조건이 있는 규칙은 나중에 일치할 수 있으므로, only 에서는 일치할 수 있는 것으로,
// bypass 에서는 아직 확정되지 않은 것으로 봅니다. 그래서 침묵하다가 TLS 를 보내는 클라이언트도 SNI
// 규칙으로 선별됩니다.
func (p *Policy) MayIntercept(addr netip.Addr, port uint16) bool {
	t := InterceptTarget{Addr: addr, Port: port}
	for _, r := range p.bypass {
		if r.destOnly() && r.match(t) {
			return false
		}
	}
	if len(p.only) == 0 {
		return true
	}
	for _, r := range p.only {
		dest := r
		dest.sni, dest.protos = "", nil
		if dest.match(t) {
			return true
		}
	}
	return false
}

func hostMatch(rule, host string) bool {
	if rule == "" || rule == "*" {
		return true
	}
	host = normalizeHost(host)
	if strings.HasPrefix(rule, "*.") {
		return host == rule[2:] || strings.HasSuffix(host, rule[1:])
	}
	return host == rule
}

// matchRule 은 요청 경로의 모든 형태에 대해 규칙을 검사합니다. 어느 한 형태라도
// 매치되는 규칙은 적용됩니다. 업스트림이 어느 형태로 처리할지 결정하기 때문입니다.
func matchRule(method, host string, paths []string, rHost, rMethod, rPrefix string, rRe *regexp.Regexp) bool {
	if rMethod != "" && rMethod != strings.ToUpper(method) {
		return false
	}
	if !hostMatch(rHost, host) {
		return false
	}
	if rPrefix == "" && rRe == nil {
		return true
	}
	return matchPath(paths, rPrefix, rRe)
}

// matchPath 는 경로의 어느 한 형태가 접두사와 정규식을 모두 만족하는지 알려 줍니다.
func matchPath(paths []string, prefix string, re *regexp.Regexp) bool {
	for _, path := range paths {
		if prefix != "" && !strings.HasPrefix(path, prefix) {
			continue
		}
		if re != nil && !re.MatchString(path) {
			continue
		}
		return true
	}
	return false
}

// EvalHTTPModify 는 매치되는 모든 modify 규칙을 (순서대로) 하나의 집합으로 병합합니다.
func (p *Policy) EvalHTTPModify(method, host, path string) HTTPMods {
	var m HTTPMods
	paths := pathForms(path)
	for _, r := range p.httpMod {
		if !matchRule(method, host, paths, r.host, r.method, r.pathPrefix, r.pathRe) {
			continue
		}
		m.Any = true
		for k, v := range r.setReq {
			if m.SetReq == nil {
				m.SetReq = map[string]string{}
			}
			m.SetReq[k] = v
		}
		for k, v := range r.setResp {
			if m.SetResp == nil {
				m.SetResp = map[string]string{}
			}
			m.SetResp[k] = v
		}
		m.DelReq = append(m.DelReq, r.delReq...)
		m.DelResp = append(m.DelResp, r.delResp...)
		m.ReqBody = append(m.ReqBody, r.reqBody...)
		m.RespBody = append(m.RespBody, r.respBody...)
	}
	return m
}

// MySQLUpstreamRoots 는 업스트림 검증용 CA 풀을 반환하며, 없으면 nil 을 반환합니다.
func (p *Policy) MySQLUpstreamRoots() *x509.CertPool { return p.mysqlRoots }

// MySQLMaxQueryBytes 는 검사할 쿼리 하나의 최대 크기입니다.
func (p *Policy) MySQLMaxQueryBytes() int { return p.mysqlMaxQ }

// VerifyUpstream 은 프록시가 다시 맺는 TLS 에서 실제 서버의 인증서 체인을 name(SNI, 없으면 목적지
// IP)에 대해 검증합니다. 시스템 루트에 upstreamCAFile 을 더한 저장소를 쓰고, 전역
// upstreamInsecure 이거나 name 이 upstreamInsecureHosts 에 맞으면 검증하지 않습니다.
func (p *Policy) VerifyUpstream(name string, chain []*x509.Certificate) error {
	if p.cfg.UpstreamInsecure {
		return nil
	}
	for _, r := range p.upstreamInsecure {
		if hostMatch(r, name) {
			return nil
		}
	}
	if len(chain) == 0 {
		return errors.New("server sent no certificate")
	}
	inter := x509.NewCertPool()
	for _, c := range chain[1:] {
		inter.AddCert(c)
	}
	_, err := chain[0].Verify(x509.VerifyOptions{DNSName: name, Roots: p.upstreamRoots, Intermediates: inter})
	return err
}

// UpstreamMinVersion 은 프록시가 업스트림에 맺는 TLS 의 버전 하한입니다(기본 1.2).
func (p *Policy) UpstreamMinVersion() uint16 {
	if p.upstreamMin == 0 {
		return tls.VersionTLS12
	}
	return p.upstreamMin
}

// BlockDomainFronting 은 TLS SNI 와 Host 가 다른 HTTP 요청을 차단하는지 알려 줍니다(기본값 false).
func (p *Policy) BlockDomainFronting() bool { return p.cfg.HTTP.BlockDomainFronting }

// AutoBypass 는 MITM 이 불가능하다고 드러난 TLS 목적지를 자동으로 통과시키는지 알려 줍니다(기본값 true).
func (p *Policy) AutoBypass() bool {
	if p.cfg.Intercept.AutoBypass == nil {
		return true
	}
	return *p.cfg.Intercept.AutoBypass
}

// RewriteMySQLQuery 는 쿼리 재작성 규칙(변조)을 적용해서 새 쿼리를 반환합니다.
func (p *Policy) RewriteMySQLQuery(q string) string { return applySubs(p.mysqlRw, q) }

// RewriteSSHExec 는 exec 명령 재작성 규칙(변조)을 적용합니다.
func (p *Policy) RewriteSSHExec(cmd string) string { return applySubs(p.sshExecRw, cmd) }

// SSHBlockUninspectable 은 MITM 할 수 없는 SSH 서버로 가는 연결을 통과시키는 대신 거부하는지
// 알려 줍니다.
func (p *Policy) SSHBlockUninspectable() bool { return p.cfg.SSH.BlockUninspectable }

// SSHBlockOnHostKeyChange 는 업스트림 호스트 키가 처음 본 것과 다르면 연결을 거부하는지
// 알려 줍니다.
func (p *Policy) SSHBlockOnHostKeyChange() bool { return p.cfg.SSH.BlockOnHostKeyChange }

// SSHIntercept 는 SSH 를 MITM 해야 하는지 알려 줍니다(기본값 true).
func (p *Policy) SSHIntercept() bool {
	if p.cfg.SSH.Intercept == nil {
		return true
	}
	return *p.cfg.SSH.Intercept
}

// MySQLPort 는 port 가 MySQL 로 설정되어 있는지 알려 줍니다(기본값 3306).
func (p *Policy) MySQLPort(port uint16) bool {
	return portMatch(p.cfg.MySQL.Ports, port, 3306)
}

// SSHPort 는 port 가 SSH 로 설정되어 있는지 알려 줍니다(기본값 22).
func (p *Policy) SSHPort(port uint16) bool {
	return portMatch(p.cfg.SSH.Ports, port, 22)
}

func portMatch(ports []int, port uint16, def uint16) bool {
	if len(ports) == 0 {
		return port == def
	}
	for _, x := range ports {
		if x > 0 && x < 65536 && uint16(x) == port {
			return true
		}
	}
	return false
}

// defaultSniffTimeout 은 클라이언트 첫 데이터를 기다리는 기본 시간입니다(PRD §6.2).
const defaultSniffTimeout = 300 * time.Millisecond

// SniffTimeout 은 힌트가 없는 포트에서 내용 스니핑을 기다리는 시간입니다(기본값 300ms).
func (p *Policy) SniffTimeout() time.Duration {
	if p.cfg.Detection.SniffTimeoutMs > 0 {
		return time.Duration(p.cfg.Detection.SniffTimeoutMs) * time.Millisecond
	}
	return defaultSniffTimeout
}

// ClientFirstPort 는 port 가 클라이언트가 먼저 말하는 것으로 알려진 포트인지 알려 줍니다.
// 이런 포트에서는 탐지가 넉넉하게 기다릴 수 있습니다(교착 위험 없음). 기본값은 웹
// 포트입니다.
func (p *Policy) ClientFirstPort(port uint16) bool {
	ports := p.cfg.Detection.ClientFirstPorts
	if len(ports) == 0 {
		switch port {
		case 80, 443, 8000, 8080, 8443:
			return true
		}
		return false
	}
	for _, x := range ports {
		if x > 0 && x < 65536 && uint16(x) == port {
			return true
		}
	}
	return false
}

// QUIC(UDP/443) 처리 모드입니다(PRD §7.1).
const (
	// QUICPassthrough 는 QUIC 을 그대로 중계합니다. 가용성은 최대, 감사 범위는 최소입니다.
	QUICPassthrough = "passthrough"
	// QUICBlockForFallback 은 UDP/443 을 거부해 브라우저가 검사 가능한 TCP 경로(h2)로 폴백하게 합니다.
	QUICBlockForFallback = "block_for_fallback"
	// QUICInspect 는 QUIC 을 종단해 HTTP/3 를 인스펙션합니다.
	QUICInspect = "inspect"
)

// legacyQUICModes 는 예전 이름과 지금 이름의 대응입니다. 기존 설정이 깨지지 않도록 받되 경고합니다.
var legacyQUICModes = map[string]string{"block": QUICBlockForFallback, "mitm": QUICInspect}

// CanonicalQUICMode 는 설정값(대소문자 무시, 예전 이름 포함)을 모드 이름으로 바꿉니다. 빈 값은 기본값
// (block_for_fallback)입니다. 알 수 없는 값이면 ok 가 false 입니다.
func CanonicalQUICMode(s string) (mode string, ok bool) {
	s = strings.ToLower(strings.TrimSpace(s))
	switch s {
	case "":
		return QUICBlockForFallback, true
	case QUICPassthrough, QUICBlockForFallback, QUICInspect:
		return s, true
	}
	if m, legacy := legacyQUICModes[s]; legacy {
		return m, true
	}
	return "", false
}

// QUICMode 는 QUICPassthrough, QUICBlockForFallback(기본값), QUICInspect 중 하나를 반환합니다.
func (p *Policy) QUICMode() string {
	m, _ := CanonicalQUICMode(p.cfg.QUICMode) // Compile 이 이미 검증했습니다
	return m
}

// RedactSQL 은 로그에 남기기 전에 쿼리 안의 자격증명 리터럴을 마스킹합니다.
func (p *Policy) RedactSQL(q string) string {
	for _, re := range sqlRedactRe {
		q = re.ReplaceAllString(q, "$1'<redacted>'")
	}
	return q
}

// RedactEnv 는 키가 민감해 보이면 SSH env 값을 마스킹합니다.
func (p *Policy) RedactEnv(key, val string) string {
	if envSecretKeyRe.MatchString(key) {
		return "<redacted>"
	}
	return val
}

// RedactCommand 는 로그에 남기기 전에 셸 명령 안의 인라인 자격증명을 마스킹합니다.
func (p *Policy) RedactCommand(cmd string) string {
	for _, re := range cmdRedactRe {
		cmd = re.ReplaceAllString(cmd, "$1<redacted>")
	}
	return cmd
}

// --- 실시간 재구성 ------------------------------------------------------------

// Snapshot 은 원자적 교체를 위해 설정과 컴파일된 정책을 하나로 묶습니다.
type Snapshot struct {
	Cfg      *config.Config
	Pol      *Policy
	Warnings []string // 적용은 하지만 운영자가 확인해야 할 내용
}

// Store 는 현재 Snapshot 을 원자적 포인터 뒤에 보관합니다.
type Store struct {
	v atomic.Pointer[Snapshot]
}

func NewStore(s *Snapshot) *Store {
	st := &Store{}
	st.v.Store(s)
	return st
}

func (s *Store) Load() *Snapshot    { return s.v.Load() }
func (s *Store) Store(sn *Snapshot) { s.v.Store(sn) }

// BuildSnapshot 은 동작 설정과 정책 파일을 로드하고 컴파일해서 Snapshot 으로 만듭니다.
// proxyPath 가 비어 있으면 동작 설정은 기본값입니다.
func BuildSnapshot(proxyPath, policyPath string) (*Snapshot, error) {
	cfg, err := config.Load(proxyPath, policyPath)
	if err != nil {
		return nil, err
	}
	pol, err := Compile(cfg)
	if err != nil {
		return nil, err
	}
	return &Snapshot{Cfg: cfg, Pol: pol, Warnings: pol.Warnings()}, nil
}
