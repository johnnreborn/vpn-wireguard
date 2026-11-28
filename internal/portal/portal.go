// Package portal 은 터널 안(http://10.13.13.1)에서 제공하는 웹 서비스입니다.
//
//   - CA 안내 페이지: Root CA 다운로드(PEM, DER), OS 별 설치 안내, SSH 호스트 키 fingerprint
//   - 관리 화면(/admin/): 피어 상태, 진행 중인 세션, 최근 감사 이벤트, 적용 중인 규칙(읽기 전용)
//
// 감사 대상인 모든 VPN 사용자도 터널 안에 있으므로, 관리 화면은 터널 내부 접근만으로 보호되지
// 않습니다. 관리자 피어 허용 목록과 관리자 인증을 함께 적용합니다. 어느 화면에도 개인키나
// 감청한 내용(본문, 쿼리)을 보여 주지 않습니다.
package portal

import (
	"crypto/sha256"
	"crypto/subtle"
	"embed"
	"html/template"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"time"

	"vpnproxy/internal/audit"
	"vpnproxy/internal/policy"
)

//go:embed templates/*.html
var templateFS embed.FS

var pages = template.Must(template.New("").Funcs(template.FuncMap{
	"since": func(t time.Time) string {
		if t.IsZero() {
			return "-"
		}
		return time.Since(t).Round(time.Second).String() + " 전"
	},
	"clock": func(t time.Time) string { return t.Format("15:04:05") },
}).ParseFS(templateFS, "templates/*.html"))

const (
	adminUser = "admin"
	// maxFailures 번 틀리면 lockFor 동안 그 주소의 인증 시도를 받지 않습니다.
	maxFailures = 5
	lockFor     = time.Minute
	maxTracked  = 1024
)

// PeerStatus 는 관리 화면의 피어 한 줄입니다.
type PeerStatus struct {
	Name, Address, PublicKey, State, Endpoint string
	LastHandshake                             time.Time
	RxBytes, TxBytes                          uint64
}

// Status 는 관리 화면에 보여 줄 현재 상태입니다.
type Status struct {
	Peers       []PeerStatus
	Rules       []policy.RuleSummary
	Flows       []audit.FlowSnapshot
	ActiveFlows int
	Events      []audit.Event
}

// Info 는 CA 안내 페이지의 내용입니다.
type Info struct {
	CAPEM, CADER   []byte
	CAFingerprint  string // SHA-256
	SSHFingerprint string // SHA256:...
	SSHMD5         string
}

// Portal 은 터널 웹 서비스입니다.
type Portal struct {
	Info Info
	// Address 는 이 서비스의 주소(10.13.13.1)입니다. 관리 화면은 Host 헤더가 이 주소일 때만
	// 응답합니다. 그렇지 않으면 관리자의 브라우저에서 열린 외부 페이지가 DNS 리바인딩으로 관리
	// 화면을 읽을 수 있습니다.
	Address netip.Addr
	// Password 는 관리자 비밀번호입니다. 비어 있으면 관리 화면은 닫힙니다.
	Password string
	// AdminPeer 는 피어 이름이 관리자 허용 목록에 있는지 알려 줍니다.
	AdminPeer func(name string) bool
	// Status 는 관리 화면의 내용입니다.
	Status func() Status

	now func() time.Time

	mu       sync.Mutex
	failures map[netip.Addr]*attempts
}

type attempts struct {
	count int
	since time.Time
}

func (p *Portal) time() time.Time {
	if p.now != nil {
		return p.now()
	}
	return time.Now()
}

// Handler 는 포털의 HTTP 핸들러입니다.
func (p *Portal) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", p.guide)
	mux.HandleFunc("GET /proxy-root-ca.crt", func(w http.ResponseWriter, r *http.Request) {
		p.download(w, r, "proxy-root-ca.crt", "application/x-x509-ca-cert", p.Info.CAPEM)
	})
	mux.HandleFunc("GET /proxy-root-ca.cer", func(w http.ResponseWriter, r *http.Request) {
		p.download(w, r, "proxy-root-ca.cer", "application/pkix-cert", p.Info.CADER)
	})
	mux.HandleFunc("GET /blocked", func(w http.ResponseWriter, r *http.Request) {
		render(w, http.StatusOK, "blocked.html", nil)
	})
	mux.HandleFunc("GET /admin", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/admin/", http.StatusMovedPermanently)
	})
	mux.HandleFunc("GET /admin/{$}", p.admin)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'")
		h.Set("Cache-Control", "no-store")
		mux.ServeHTTP(w, r)
	})
}

func render(w http.ResponseWriter, status int, name string, data any) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_ = pages.ExecuteTemplate(w, name, data)
}

func (p *Portal) guide(w http.ResponseWriter, r *http.Request) {
	audit.Log("portal", "guide", "src", r.RemoteAddr, "path", r.URL.Path, "action", policy.ActionAllow)
	render(w, http.StatusOK, "guide.html", p.Info)
}

func (p *Portal) download(w http.ResponseWriter, r *http.Request, name, ctype string, body []byte) {
	audit.Log("portal", "ca-download", "src", r.RemoteAddr, "file", name, "action", policy.ActionAllow)
	w.Header().Set("Content-Type", ctype)
	w.Header().Set("Content-Disposition", `attachment; filename="`+name+`"`)
	_, _ = w.Write(body)
}

// peerOf 는 요청의 터널 주소와 피어 이름입니다. WireGuard 가 피어마다 허용한 출발지 주소만
// 받아들이므로(cryptokey routing) 이 대응은 위조할 수 없습니다.
func peerOf(r *http.Request) (netip.Addr, string) {
	ap, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil {
		return netip.Addr{}, ""
	}
	a := ap.Addr().Unmap()
	peer, _ := audit.PeerOf(a)
	return a, peer.Name
}

func (p *Portal) hostAllowed(host string) bool {
	if h, port, err := net.SplitHostPort(host); err == nil {
		if port != "80" {
			return false
		}
		host = h
	}
	return host == p.Address.String()
}

// locked 는 addr 의 인증 시도를 지금 받지 않는지 알려 줍니다.
func (p *Portal) locked(addr netip.Addr) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	a := p.failures[addr]
	if a == nil {
		return false
	}
	if p.time().Sub(a.since) >= lockFor {
		delete(p.failures, addr)
		return false
	}
	return a.count >= maxFailures
}

func (p *Portal) fail(addr netip.Addr) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.failures == nil || len(p.failures) >= maxTracked {
		p.failures = map[netip.Addr]*attempts{}
	}
	a := p.failures[addr]
	if a == nil || p.time().Sub(a.since) >= lockFor {
		a = &attempts{since: p.time()}
		p.failures[addr] = a
	}
	a.count++
	if a.count == maxFailures {
		a.since = p.time() // 잠금 시간은 마지막 실패부터 셉니다
	}
}

func (p *Portal) succeed(addr netip.Addr) {
	p.mu.Lock()
	defer p.mu.Unlock()
	delete(p.failures, addr)
}

func equalSecret(a, b string) bool {
	x, y := sha256.Sum256([]byte(a)), sha256.Sum256([]byte(b))
	return subtle.ConstantTimeCompare(x[:], y[:]) == 1
}

func (p *Portal) admin(w http.ResponseWriter, r *http.Request) {
	addr, name := peerOf(r)
	deny := func(status int, reason, rule, body string) {
		audit.Log("portal", "admin-denied", "src", r.RemoteAddr, "reason", reason,
			"action", policy.ActionBlock, "rule_id", rule)
		http.Error(w, body, status)
	}
	if !p.hostAllowed(r.Host) {
		deny(http.StatusForbidden, "unexpected Host header", "builtin:admin-host", "forbidden")
		return
	}
	// 허용 목록을 먼저 봅니다. 일반 피어에게는 비밀번호를 시험할 기회도 주지 않습니다.
	if name == "" || p.AdminPeer == nil || !p.AdminPeer(name) {
		deny(http.StatusForbidden, "peer is not in admin.peers", "builtin:admin-peer",
			"이 피어는 관리 화면에 접근할 수 없습니다.")
		return
	}
	if p.locked(addr) {
		deny(http.StatusTooManyRequests, "too many failed logins", "builtin:admin-lockout",
			"로그인에 여러 번 실패했습니다. 잠시 후 다시 시도하세요.")
		return
	}
	user, pass, ok := r.BasicAuth()
	if !ok || p.Password == "" || !equalSecret(user, adminUser) || !equalSecret(pass, p.Password) {
		if ok {
			p.fail(addr)
			audit.Log("portal", "admin-auth-failed", "src", r.RemoteAddr, "action", policy.ActionBlock,
				"rule_id", "builtin:admin-auth")
		}
		w.Header().Set("WWW-Authenticate", `Basic realm="VPN Audit Proxy admin", charset="UTF-8"`)
		http.Error(w, "authentication required", http.StatusUnauthorized)
		return
	}
	p.succeed(addr)
	audit.Log("portal", "admin-access", "src", r.RemoteAddr, "action", policy.ActionAllow)
	render(w, http.StatusOK, "admin.html", p.Status())
}
