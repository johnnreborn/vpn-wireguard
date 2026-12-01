// Package config 는 프록시의 두 설정 파일을 읽습니다.
//
//   - proxy.yaml: 동작 설정(QUIC 모드, DNS, 내부망 허용 목록, 관리 화면, 로깅 등)
//   - policy.yaml: 접근 제어 정책(위에서 아래로 평가하는 rules 목록과 전송 중 변조 modify),
//     인스펙션 대상 선별과 수동 bypass 목록(intercept)
//
// 두 파일 모두 알 수 없는 키를 오류로 처리합니다. "hosst" 처럼 철자가 틀린 매처는 그대로 두면
// 조용히 사라져서, 운영자가 의도한 것보다 훨씬 넓은 규칙이 남게 되기 때문입니다. 오류에는 파일과
// 줄 번호를 붙입니다.
package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

// Config 는 두 파일을 합친 전체 설정입니다.
type Config struct {
	// --- proxy.yaml -----------------------------------------------------------

	// UpstreamInsecure 는 프록시가 TLS 연결을 업스트림으로 다시 맺을 때 *모든* 실제 서버
	// 인증서의 검증을 끕니다. 실제 서버에 대해서는 false 로 두고, 자체 서명 인증서를
	// 쓰는 랩(lab) 백엔드에서만 켜세요. 일부 서버만 예외로 할 때는 UpstreamCAFile 이나
	// UpstreamInsecureHosts 를 쓰세요.
	UpstreamInsecure bool
	// UpstreamCAFile 은 HTTPS·TLS 업스트림 검증에 시스템 루트와 함께 신뢰할 PEM 번들입니다.
	// 사내 CA 로 서명된 내부 사이트를 검증을 끄지 않고 쓰기 위한 것입니다.
	UpstreamCAFile string
	// UpstreamInsecureHosts 는 인증서 검증을 건너뛸 업스트림 호스트(정확히 일치, "*.example.com",
	// 또는 IP)입니다. TLS 서버 이름(SNI, 없으면 목적지 IP)과 비교합니다. 전역 UpstreamInsecure 와
	// 달리 나열한 호스트에만 적용됩니다.
	UpstreamInsecureHosts []string

	// UpstreamMinVersion 은 업스트림 TLS 의 버전 하한("1.0", "1.1", "1.2")입니다. 비어 있으면 1.2 이며,
	// 1.0·1.1 만 지원하는 서버에 접속해야 할 때만 낮춥니다(PRD §8.3).
	UpstreamMinVersion string

	// QUICMode 는 QUIC(UDP/443) 처리 모드입니다(PRD §7.1). "block_for_fallback"(기본값)은 UDP/443 을
	// 거부하고 Alt-Svc 를 제거해서 클라이언트가 검사 가능한 TCP 경로를 쓰게 하고, "inspect" 는 QUIC 을
	// 종단해 HTTP/3 를 인스펙션하며, "passthrough" 는 그대로 통과시킵니다. 예전 이름 "block"·"mitm" 도
	// 받습니다. 값은 policy.CanonicalQUICMode 로 정규화해서 읽으세요.
	QUICMode string

	Detection       DetectionConfig
	HTTP            HTTPConfig
	DNS             DNSConfig
	InternalNetwork InternalNetworkConfig
	Admin           AdminConfig
	Logging         LoggingConfig
	MySQL           MySQLConfig
	SSH             SSHConfig

	// --- policy.yaml ------------------------------------------------------------

	// Rules 는 위에서 아래로 평가하는 접근 제어 규칙입니다. 처음 일치한 enforce 규칙을 적용하고,
	// 일치하는 규칙이 없으면 허용합니다.
	Rules []Rule
	// Modify 는 전송 중 변조입니다. 접근 제어가 아니므로 rules 와 달리 일치하는 항목을 모두
	// 적용합니다.
	Modify ModifyConfig
	// Intercept 는 인스펙션 대상 선별과 수동 bypass 목록입니다(PRD §6.4, §7.2).
	Intercept InterceptConfig
	// InterceptInProxy 는 intercept 를 예전 위치(proxy.yaml)에서 읽었다는 뜻입니다.
	InterceptInProxy bool

	// 오류 위치 표시에 쓰는 정보입니다(파일에서 읽었을 때만 채워집니다).
	policySrc source
	proxySrc  source
}

// source 는 설정 파일 하나의 이름과, 문서 안 경로("rules[2].match.host")별 줄 번호입니다.
type source struct {
	file  string
	lines map[string]int
}

// LocError 는 설정 파일의 위치를 담은 오류입니다.
type LocError struct {
	File string
	Line int // 0 이면 알 수 없음
	Path string
	Err  error
}

func (e *LocError) Error() string {
	var b strings.Builder
	if e.File != "" {
		b.WriteString(e.File)
		if e.Line > 0 {
			fmt.Fprintf(&b, ":%d", e.Line)
		}
		b.WriteString(": ")
	}
	if e.Path != "" {
		b.WriteString(e.Path)
		b.WriteString(": ")
	}
	b.WriteString(e.Err.Error())
	return b.String()
}

func (e *LocError) Unwrap() error { return e.Err }

// PolicyError 는 정책 파일의 path 위치에 대한 오류를 만듭니다.
func (c *Config) PolicyError(path string, err error) error {
	return c.policySrc.error(path, err)
}

// InterceptError 는 intercept 섹션의 path 위치에 대한 오류를 만듭니다. 그 섹션을 읽은 파일을
// 가리킵니다.
func (c *Config) InterceptError(path string, err error) error {
	if c.InterceptInProxy {
		return c.ProxyError(path, err)
	}
	return c.PolicyError(path, err)
}

// ProxyError 는 동작 설정 파일의 path 위치에 대한 오류를 만듭니다.
func (c *Config) ProxyError(path string, err error) error {
	return c.proxySrc.error(path, err)
}

// PolicyLine 은 정책 파일에서 path 의 줄 번호를 반환합니다(모르면 0).
func (c *Config) PolicyLine(path string) int { return c.policySrc.line(path) }

// line 은 path 의 줄 번호를 찾습니다. 정확한 항목이 없으면(빠진 키) 가장 가까운 상위 항목의
// 줄을 씁니다.
func (s source) line(path string) int {
	for path != "" {
		if n, ok := s.lines[path]; ok {
			return n
		}
		cut := strings.LastIndexAny(path, ".[")
		if cut < 0 {
			break
		}
		path = path[:cut]
	}
	return 0
}

func (s source) error(path string, err error) error {
	return &LocError{File: s.file, Line: s.line(path), Path: path, Err: err}
}

// DetectionConfig 는 프로토콜 내용 스니핑을 조정합니다.
type DetectionConfig struct {
	// SniffTimeoutMs 는 힌트가 없는 포트에서 클라이언트의 첫 바이트를 기다리는 시간을
	// 제한합니다(기본값 300, PRD §6.2). 지원하지 않는 서버-우선 플로우가 passthrough 되기 전에
	// 지연되지 않도록 작게 유지하세요.
	SniffTimeoutMs int `yaml:"sniff_timeout_ms"`
	// ClientFirstPorts 는 클라이언트가 먼저 말하는(HTTP/TLS) 것으로 알려진 포트입니다.
	// 그래서 탐지가 교착 위험 없이 이곳에서 넉넉하게 기다릴 수 있고, 느린 클라이언트도
	// 가로채기를 피하지 못합니다. 기본값은 흔히 쓰는 웹 포트입니다.
	ClientFirstPorts []int `yaml:"client_first_ports"`
}

// HTTPConfig 는 HTTP 처리 설정입니다.
type HTTPConfig struct {
	// BlockDomainFronting 은 TLS SNI 와 Host(:authority)가 다른 요청을 차단합니다. 기본값(false)은
	// 경고만 남깁니다(PRD §6.3).
	BlockDomainFronting bool `yaml:"block_domain_fronting"`
}

// InterceptConfig 는 관심 있는 트래픽으로 가로채기를 좁힙니다. 두 목록이 모두 비어
// 있으면 인식된 모든 프로토콜을 가로챕니다.
type InterceptConfig struct {
	// Only 는 비어 있지 않으면 가로채기를 일치하는 플로우로 제한합니다.
	Only []ConnRule `yaml:"only"`
	// Bypass 는 절대 가로채지 않으며 Only 보다 우선합니다. 상호 TLS(mutual TLS)나
	// 인증서가 고정된(certificate-pinned) 앱처럼 MITM 아래에서 깨지는 목적지에
	// 사용하세요.
	Bypass []ConnRule `yaml:"bypass"`
	// AutoBypass 는 MITM 이 불가능하다고 드러난 TLS 목적지(클라이언트가 프록시 인증서를
	// 거부했거나 업스트림이 클라이언트 인증서를 요구함)를 잠시 동안 자동으로 통과시킵니다.
	// HTTP 차단·리다이렉트 규칙이 걸릴 수 있는 호스트에는 적용하지 않습니다. nil 이거나
	// 생략하면 true 입니다. false 이면 그런 연결은 계속 실패합니다(검사 우선).
	AutoBypass *bool `yaml:"auto_bypass"`
}

// ConnRule 은 가로채기 대상 선별에서 목적지와 프로토콜로 플로우를 매칭합니다(PRD §6.4). 설정된
// 모든 필드가 일치해야 합니다.
type ConnRule struct {
	IP    string `yaml:"ip"`    // 정확히 일치하는 목적지 IP
	CIDR  string `yaml:"cidr"`  // 목적지 CIDR
	Ports []int  `yaml:"ports"` // 목적지 포트([] = 모두)
	SNI   string `yaml:"sni"`   // TLS SNI: 정확히 일치하거나 "*.example.com"; TLS 플로우에만 적용
	// Protocol 은 바이트로 탐지한 프로토콜입니다(복호화 전 기준): tls, http(HTTP/1.1·h2c), ssh, mysql.
	// 하나 또는 목록으로 씁니다.
	Protocol StringList `yaml:"protocol"`
}

// DNSConfig 는 터널 안 DNS 리졸버(터널 게이트웨이의 53 포트)를 설정합니다.
type DNSConfig struct {
	// Upstreams 는 질의를 전달할 업스트림 리졸버("IP" 또는 "IP:포트")입니다. 위에서부터 시도합니다.
	// 비어 있으면 1.1.1.1 과 8.8.8.8 입니다.
	Upstreams []string `yaml:"upstreams"`
}

// InternalNetworkConfig 는 터널에서의 내부망 접근 통제입니다. VPN 호스트, Docker 내부 네트워크,
// 사설·링크 로컬 대역은 기본으로 차단하며, 아래 허용 목록에 등록한 대상만 예외입니다. 피어 간
// 직접 통신과 클라우드 메타데이터는 허용 목록으로도 열 수 없습니다.
type InternalNetworkConfig struct {
	Allow []AllowTarget `yaml:"allow"`
	// ExtraBlocked 는 기본 목록에 더해 차단할 대역입니다.
	ExtraBlocked []string `yaml:"extra_blocked"`
}

// AllowTarget 은 허용할 내부 대상 하나입니다.
type AllowTarget struct {
	CIDR  string `yaml:"cidr"`  // IP 또는 CIDR
	Ports []int  `yaml:"ports"` // 비어 있으면 모든 포트와 프로토콜(ping 포함)
}

// AdminConfig 는 관리 화면 설정입니다. 관리 화면은 여기 나열한 피어에서, 관리자 비밀번호로
// 인증해야 열립니다.
type AdminConfig struct {
	// Peers 는 관리 화면에 접근할 수 있는 피어 이름입니다. 비어 있으면 누구도 접근할 수 없습니다.
	Peers []string `yaml:"peers"`
}

// LoggingConfig 는 감사 로그 파일의 로테이션과 보존입니다.
type LoggingConfig struct {
	MaxSizeMB     int `yaml:"max_size_mb"`    // 파일 하나의 최대 크기(기본 100)
	RetentionDays int `yaml:"retention_days"` // 로테이션한 파일의 보존 일수(기본 30)
	MaxFiles      int `yaml:"max_files"`      // 보관할 로테이션 파일 수의 상한(기본 20)
}

type MySQLConfig struct {
	// Ports 는 (서버-우선) MySQL 로 취급하는 포트 목록입니다. 기본값은 [3306] 입니다.
	Ports []int `yaml:"ports"`
	// UpstreamCAFile 은 설정하면, 업스트림 서버 인증서 체인이 검증되어야 하는 PEM
	// 번들입니다. 호스트 이름은 검사하지 않습니다. MySQL 프로토콜에는 호스트 이름이
	// 없기 때문입니다. 비어 있으면 인증서를 로그로 남기기만 하고 검증하지는 않는데, 이는
	// 기본 클라이언트 모드(PREFERRED)와, MySQL 이 자동 생성하는 자체 서명 인증서에 맞춘
	// 동작입니다.
	UpstreamCAFile string `yaml:"upstream_ca_file"`
	// MaxQueryBytes 는 프록시가 검사할 쿼리(COM_QUERY/COM_STMT_PREPARE) 하나의 최대
	// 크기입니다. 16 MiB 가 넘는 쿼리는 여러 패킷으로 오므로 끝까지 모아서 검사하며, 이보다
	// 큰 쿼리는 검사하지 못했다고 기록하고 그대로 릴레이합니다. 0 이면 64 MiB(MySQL 8 의
	// max_allowed_packet 기본값)입니다.
	MaxQueryBytes int `yaml:"max_query_bytes"`
}

type SSHConfig struct {
	// Intercept 는 SSH MITM 을 켜고 끕니다. false 이면 SSH 를 손대지 않고 그대로
	// 통과시킵니다(가용성을 위한 탈출구). nil 이거나 생략하면 true 입니다.
	Intercept *bool `yaml:"intercept"`
	// Ports 는 (서버-우선) SSH 로 취급하는 포트 목록입니다. 기본값은 [22] 입니다.
	Ports []int `yaml:"ports"`
	// BlockUninspectable 은 프록시가 MITM 할 수 없는 서버(공개키 인증만 받거나 공통 알고리즘이
	// 없는 서버)로 가는 SSH 를 메시지와 함께 거부합니다. 기본값(false)은 가용성을 위해 그런
	// 연결을 손대지 않고 통과시키며, 흐름과 서버 식별 정보만 감사합니다.
	BlockUninspectable bool `yaml:"block_uninspectable"`
	// BlockOnHostKeyChange 는 업스트림 서버의 호스트 키가 처음 본 것(TOFU)과 다르면 연결을
	// 거부합니다. 기본값(false)은 경고만 남깁니다.
	BlockOnHostKeyChange bool `yaml:"block_on_host_key_change"`
}

// Rule 은 접근 제어 규칙 하나입니다.
type Rule struct {
	ID string `yaml:"id"`
	// Protocol 은 any, tcp, udp, tls, http, websocket, mysql, ssh 중 하나입니다.
	Protocol string `yaml:"protocol"`
	Match    Match  `yaml:"match"`
	Action   Action `yaml:"action"`
	// Mode 는 "enforce"(기본값) 또는 "monitor" 입니다. monitor 는 차단하지 않고 차단되었을 것을
	// 기록만 합니다(dry-run).
	Mode string `yaml:"mode"`
}

// Match 는 규칙의 매칭 조건입니다. 설정한 조건이 모두 맞아야 규칙이 일치하고, 목록 조건은 그중
// 하나라도 맞으면 됩니다. 프로토콜마다 쓸 수 있는 키가 다릅니다.
type Match struct {
	// any, tcp, udp, tls
	CIDR StringList `yaml:"cidr"` // 목적지 IP 또는 CIDR
	Port IntList    `yaml:"port"` // 목적지 포트
	SNI  StringList `yaml:"sni"`  // tls: SNI, "*.example.com" 가능

	// http, websocket
	Method     StringList `yaml:"method"`
	Host       StringList `yaml:"host"`
	PathPrefix string     `yaml:"path_prefix"`
	PathRegex  string     `yaml:"path_regex"`

	// mysql, ssh
	Server StringList `yaml:"server"` // "IP", "IP:포트", CIDR, 또는 "*"
	User   StringList `yaml:"user"`   // 로그인 이름 또는 "*"

	// mysql
	QueryRegex string     `yaml:"query_regex"`
	Command    StringList `yaml:"command"` // SQL 문 종류: DROP, TRUNCATE, ...

	// ssh
	Channel      StringList `yaml:"channel"`
	CommandRegex string     `yaml:"command_regex"` // exec 명령과 대화형 입력 줄
	ForwardHost  StringList `yaml:"forward_host"`  // direct-tcpip 목적지, tcpip-forward 바인드 주소
	ForwardPort  IntList    `yaml:"forward_port"`
	Subsystem    StringList `yaml:"subsystem"` // channel: subsystem
}

// Action 은 규칙이 일치했을 때의 동작입니다.
type Action struct {
	// Type 은 allow, deny, block_page(HTTP), redirect(HTTP) 중 하나입니다.
	Type     string `yaml:"type"`
	Status   int    `yaml:"status"`   // block_page: 기본 403, redirect: 302(기본) 또는 307
	Location string `yaml:"location"` // redirect 의 Location
	Message  string `yaml:"message"`  // 차단 사유
}

// ModifyConfig 는 전송 중 변조입니다.
type ModifyConfig struct {
	HTTP       []HTTPModify `yaml:"http"`
	MySQLQuery []BodySub    `yaml:"mysql_query"` // COM_QUERY/COM_STMT_PREPARE 텍스트 재작성
	SSHExec    []BodySub    `yaml:"ssh_exec"`    // exec 명령 재작성
}

// BodySub 는 변조 중에 본문이나 프로토콜 페이로드(HTTP 본문, MySQL 쿼리, SSH 명령)에
// 적용하는 리터럴 또는 정규식 치환입니다.
type BodySub struct {
	Search  string `yaml:"search"`  // 리터럴 텍스트, Regex 가 true 이면 정규식
	Replace string `yaml:"replace"` // 치환할 내용(Regex 이면 정규식 확장)
	Regex   bool   `yaml:"regex"`
}

// HTTPModify 는 요청을 매칭해서 전송 중에 헤더나 본문(또는 둘 다)을 재작성합니다.
type HTTPModify struct {
	Host       string `yaml:"host"`
	Method     string `yaml:"method"`
	PathPrefix string `yaml:"path_prefix"`
	PathRegex  string `yaml:"path_regex"`

	SetRequestHeaders     map[string]string `yaml:"set_request_headers"`
	RemoveRequestHeaders  []string          `yaml:"remove_request_headers"`
	SetResponseHeaders    map[string]string `yaml:"set_response_headers"`
	RemoveResponseHeaders []string          `yaml:"remove_response_headers"`
	RequestBodyReplace    []BodySub         `yaml:"request_body_replace"`
	ResponseBodyReplace   []BodySub         `yaml:"response_body_replace"`
}

// StringList 는 YAML 에서 값 하나 또는 목록을 받습니다.
type StringList []string

// UnmarshalYAML 은 yaml.Unmarshaler 를 구현합니다.
func (l *StringList) UnmarshalYAML(n *yaml.Node) error {
	switch n.Kind {
	case yaml.ScalarNode:
		if n.Tag == "!!null" {
			return nil
		}
		*l = StringList{n.Value}
		return nil
	case yaml.SequenceNode:
		out := StringList{}
		for _, item := range n.Content {
			if item.Kind != yaml.ScalarNode || item.Tag == "!!null" {
				return &yaml.TypeError{Errors: []string{fmt.Sprintf("line %d: expected a string", item.Line)}}
			}
			out = append(out, item.Value)
		}
		// 빈 목록은 "조건 없음"으로 읽혀 규칙이 넓어지므로 거부합니다.
		if len(out) == 0 {
			return &yaml.TypeError{Errors: []string{fmt.Sprintf("line %d: the list must not be empty", n.Line)}}
		}
		*l = out
		return nil
	}
	return &yaml.TypeError{Errors: []string{fmt.Sprintf("line %d: expected a string or a list of strings", n.Line)}}
}

// IntList 는 YAML 에서 정수 하나 또는 목록을 받습니다.
type IntList []int

// UnmarshalYAML 은 yaml.Unmarshaler 를 구현합니다.
func (l *IntList) UnmarshalYAML(n *yaml.Node) error {
	var items []*yaml.Node
	switch n.Kind {
	case yaml.ScalarNode:
		if n.Tag == "!!null" {
			return nil
		}
		items = []*yaml.Node{n}
	case yaml.SequenceNode:
		items = n.Content
		if len(items) == 0 {
			return &yaml.TypeError{Errors: []string{fmt.Sprintf("line %d: the list must not be empty", n.Line)}}
		}
	default:
		return &yaml.TypeError{Errors: []string{fmt.Sprintf("line %d: expected a number or a list of numbers", n.Line)}}
	}
	out := IntList{}
	for _, item := range items {
		v, err := strconv.Atoi(item.Value)
		if item.Kind != yaml.ScalarNode || err != nil {
			return &yaml.TypeError{Errors: []string{fmt.Sprintf("line %d: %q is not a number", item.Line, item.Value)}}
		}
		out = append(out, v)
	}
	*l = out
	return nil
}

// proxyFile 은 proxy.yaml 의 형식입니다.
type proxyFile struct {
	QUICMode    string `yaml:"quic_mode"`
	UpstreamTLS struct {
		Insecure      bool     `yaml:"insecure"`
		CAFile        string   `yaml:"ca_file"`
		InsecureHosts []string `yaml:"insecure_hosts"`
		MinVersion    string   `yaml:"min_version"`
	} `yaml:"upstream_tls"`
	Detection DetectionConfig `yaml:"detection"`
	HTTP      HTTPConfig      `yaml:"http"`
	// Intercept 는 policy.yaml 로 옮겼습니다. 예전 설정이 조용히 사라지지 않도록 여기에서도 받고
	// 경고합니다.
	Intercept       *InterceptConfig      `yaml:"intercept"`
	DNS             DNSConfig             `yaml:"dns"`
	InternalNetwork InternalNetworkConfig `yaml:"internal_network"`
	Admin           AdminConfig           `yaml:"admin"`
	Logging         LoggingConfig         `yaml:"logging"`
	MySQL           MySQLConfig           `yaml:"mysql"`
	SSH             SSHConfig             `yaml:"ssh"`
}

// policyFile 은 policy.yaml 의 형식입니다.
type policyFile struct {
	Version   int              `yaml:"version"`
	Default   string           `yaml:"default"`
	Intercept *InterceptConfig `yaml:"intercept"`
	Rules     []Rule           `yaml:"rules"`
	Modify    ModifyConfig     `yaml:"modify"`
}

// Default 는 빈(감사 전용, 모두 허용) 설정을 반환합니다.
func Default() *Config { return &Config{} }

// Load 는 두 설정 파일을 읽은 뒤 환경 변수 재정의를 적용합니다. proxyPath 가 비어 있으면 동작
// 설정은 기본값입니다.
func Load(proxyPath, policyPath string) (*Config, error) {
	c := Default()
	if proxyPath != "" {
		b, err := os.ReadFile(proxyPath)
		if err != nil {
			return nil, err
		}
		if err := c.ParseProxy(proxyPath, b); err != nil {
			return nil, err
		}
	}
	b, err := os.ReadFile(policyPath)
	if err != nil {
		return nil, err
	}
	if err := c.ParsePolicy(policyPath, b); err != nil {
		return nil, err
	}
	applyEnv(c)
	return c, nil
}

// ParseProxy 는 동작 설정 문서를 엄격하게 디코딩해서 c 에 채웁니다. name 은 오류에 표시할 파일
// 이름입니다.
func (c *Config) ParseProxy(name string, b []byte) error {
	var f proxyFile
	src, _, err := decode(name, b, &f)
	if err != nil {
		return err
	}
	c.proxySrc = src
	c.QUICMode = f.QUICMode
	c.UpstreamInsecure = f.UpstreamTLS.Insecure
	c.UpstreamCAFile = f.UpstreamTLS.CAFile
	c.UpstreamInsecureHosts = f.UpstreamTLS.InsecureHosts
	c.UpstreamMinVersion = f.UpstreamTLS.MinVersion
	c.Detection, c.HTTP, c.DNS = f.Detection, f.HTTP, f.DNS
	if f.Intercept != nil {
		c.Intercept, c.InterceptInProxy = *f.Intercept, true
	}
	c.InternalNetwork, c.Admin, c.Logging = f.InternalNetwork, f.Admin, f.Logging
	c.MySQL, c.SSH = f.MySQL, f.SSH
	return nil
}

// ParsePolicy 는 정책 문서를 엄격하게 디코딩해서 c 에 채웁니다.
func (c *Config) ParsePolicy(name string, b []byte) error {
	var f policyFile
	src, empty, err := decode(name, b, &f)
	if err != nil {
		return err
	}
	// 빈 파일은 "모두 허용"으로 읽힐 수 있지만, 잘리거나 잘못 저장한 파일일 가능성이 더 높습니다.
	// 모든 차단이 조용히 꺼지지 않도록 version 을 요구합니다.
	if empty || f.Version == 0 {
		return &LocError{File: name, Line: 1, Path: "version", Err: errors.New("is required (version: 1)")}
	}
	if f.Version != 1 {
		return src.error("version", fmt.Errorf("unsupported version %d (want 1)", f.Version))
	}
	if f.Default != "" && f.Default != "allow" {
		return src.error("default", fmt.Errorf("unsupported default %q (only \"allow\"; add explicit deny rules instead)", f.Default))
	}
	c.policySrc = src
	c.Rules, c.Modify = f.Rules, f.Modify
	if f.Intercept != nil {
		if c.InterceptInProxy {
			return src.error("intercept", errors.New("is also set in the proxy settings file; keep it only in the policy file"))
		}
		c.Intercept = *f.Intercept
	}
	return nil
}

// decode 는 YAML 문서 하나를 out 에 엄격하게 디코딩하고, 오류 위치를 찾는 데 쓸 줄 번호 표를
// 만듭니다.
func decode(name string, b []byte, out any) (src source, empty bool, err error) {
	src = source{file: name, lines: map[string]int{}}

	// 먼저 노드 트리로 읽어 문법을 검사하고 줄 번호를 모읍니다.
	var root yaml.Node
	nd := yaml.NewDecoder(bytes.NewReader(b))
	switch err := nd.Decode(&root); {
	case errors.Is(err, io.EOF):
		return src, true, nil
	case err != nil:
		return src, false, yamlError(name, err)
	}
	var extra yaml.Node
	switch err := nd.Decode(&extra); {
	case err == nil:
		return src, false, &LocError{File: name, Line: extra.Line, Err: errors.New("only one YAML document is allowed")}
	case !errors.Is(err, io.EOF):
		return src, false, yamlError(name, err)
	}
	budget := maxIndexedNodes
	index(&root, "", src.lines, &budget)

	d := yaml.NewDecoder(bytes.NewReader(b))
	d.KnownFields(true)
	if err := d.Decode(out); err != nil && !errors.Is(err, io.EOF) {
		return src, false, yamlError(name, err)
	}
	return src, false, nil
}

// maxIndexedNodes 는 줄 번호를 모으는 노드 수의 상한입니다. 별칭(alias)으로 부풀린 문서가
// 색인 단계에서 메모리를 다 쓰지 않도록 합니다.
const maxIndexedNodes = 20000

func index(n *yaml.Node, path string, lines map[string]int, budget *int) {
	if *budget <= 0 {
		return
	}
	*budget--
	switch n.Kind {
	case yaml.DocumentNode:
		for _, c := range n.Content {
			index(c, path, lines, budget)
		}
	case yaml.MappingNode:
		for i := 0; i+1 < len(n.Content); i += 2 {
			k, v := n.Content[i], n.Content[i+1]
			p := k.Value
			if path != "" {
				p = path + "." + k.Value
			}
			lines[p] = k.Line
			index(v, p, lines, budget)
		}
	case yaml.SequenceNode:
		for i, c := range n.Content {
			p := fmt.Sprintf("%s[%d]", path, i)
			lines[p] = c.Line
			index(c, p, lines, budget)
		}
	}
}

var yamlLineRe = regexp.MustCompile(`^(?:yaml: )?line (\d+): (.*)$`)

// yamlError 는 yaml.v3 의 "line N: ..." 오류를 "파일:N: ..." 형태로 바꿉니다.
func yamlError(name string, err error) error {
	var msgs []string
	var te *yaml.TypeError
	if errors.As(err, &te) {
		msgs = te.Errors
	} else {
		msgs = []string{err.Error()}
	}
	var out []error
	for _, m := range msgs {
		le := &LocError{File: name, Err: errors.New(strings.TrimPrefix(m, "yaml: "))}
		if g := yamlLineRe.FindStringSubmatch(m); g != nil {
			le.Line, _ = strconv.Atoi(g[1])
			le.Err = errors.New(g[2])
		}
		out = append(out, le)
	}
	return errors.Join(out...)
}

func applyEnv(c *Config) {
	if v := os.Getenv("PROXY_UPSTREAM_INSECURE"); v == "1" || v == "true" {
		c.UpstreamInsecure = true
	}
	if v := strings.ToLower(os.Getenv("QUIC_MODE")); v != "" {
		c.QUICMode = v
	}
	// 하위 호환: BLOCK_QUIC=0 은 차단하지 않음(passthrough)을 뜻합니다. 단, QUIC_MODE 가
	// 이미 명시적으로 값을 정한 경우는 제외합니다.
	if c.QUICMode == "" {
		if os.Getenv("BLOCK_QUIC") == "0" {
			c.QUICMode = "passthrough"
		} else {
			c.QUICMode = "block_for_fallback"
		}
	}
}
