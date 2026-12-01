// Package quicproxy 는 가로챈 HTTP/3(QUIC) 트래픽을 종단해서 HTTP/3 로 업스트림에
// 역프록시합니다. TCP 경로가 h1/h2 에 대해 하는 것과 똑같이 h3 에 대해서도 평문 관찰과
// 정책 적용을 제공합니다.
//
// QUIC 모드가 inspect(PRD §7.1)일 때만 활성화됩니다. 클라이언트의 UDP/443 은 entrypoint 가 이
// 리스너로 REDIRECT 하며, conntrack 이 응답 경로에서 원래 서버 주소를 복원하므로
// SO_ORIGINAL_DST 가 필요 없고 업스트림은 요청 authority(SNI/Host)로 다이얼합니다.
// 비활성화되면 QUIC 은 예전처럼 차단(기본값)되거나 그대로 통과합니다.
package quicproxy

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"strconv"
	"strings"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"

	"vpnproxy/internal/audit"
	"vpnproxy/internal/httpproxy"
	"vpnproxy/internal/netguard"
	"vpnproxy/internal/policy"
	"vpnproxy/internal/tlsmitm"
	"vpnproxy/internal/transparent"
)

const alpnH3 = "h3"

// errSelfDial 은 업스트림 authority 가 이 리스너 자신을 가리킬 때의 오류입니다.
var errSelfDial = errors.New("upstream is this proxy's own HTTP/3 listener")

// errInternalDial 은 업스트림 authority 가 내부망 보호 대상일 때의 오류입니다.
var errInternalDial = errors.New("upstream is blocked by internal network protection")

// Run 은 UDP 리스너를 바인딩하고 HTTP/3 요청을 처리하며, 실패할 때까지 블록됩니다.
func Run(listen string, ca *tlsmitm.CA, store *policy.Store, guard *netguard.Guard) error {
	udpAddr, err := net.ResolveUDPAddr("udp", listen)
	if err != nil {
		return err
	}
	pc, err := net.ListenUDP("udp", udpAddr)
	if err != nil {
		return err
	}
	listenPort := pc.LocalAddr().(*net.UDPAddr).Port // ":0" 이어도 실제로 바인딩된 포트
	dialConn, err := net.ListenUDP("udp", nil)
	if err != nil {
		return err
	}
	dialer := &quic.Transport{Conn: dialConn}

	upstream := &http3.Transport{
		TLSClientConfig:    &tls.Config{NextProtos: []string{alpnH3}},
		DisableCompression: true, // 원본 인코딩 그대로 전달합니다(TCP 경로와 같음)
		Dial: func(ctx context.Context, addr string, tlsCfg *tls.Config, qc *quic.Config) (quic.EarlyConnection, error) {
			ua, err := net.ResolveUDPAddr("udp", addr)
			if err != nil {
				return nil, err
			}
			// 업스트림은 요청 authority 로 다이얼하므로, 클라이언트가 authority 를 이 리스너(로컬 주소의
			// 같은 포트)로 정하면 프록시가 자기 자신에게 요청을 보내는 루프가 생깁니다. 이름을 해석한 실제
			// 주소로 그런 경우를 거절합니다.
			if isSelf(ua.AddrPort(), listenPort) {
				return nil, errSelfDial
			}
			// 같은 이유로 클라이언트가 authority 에 내부 주소(이름)를 적어 프록시를 통해 내부망에 닿을 수
			// 있으므로, 해석한 실제 주소에 내부망 보호를 적용합니다.
			if res := guard.Check("udp", ua.AddrPort().Addr(), ua.AddrPort().Port()); res.Blocked {
				audit.Log("http3", "blocked", "dst", ua.String(), "host", addr, "l4", "udp",
					"action", policy.ActionBlock, "rule_id", res.RuleID, "reason", res.Reason, "hint", res.Hint)
				return nil, errInternalDial
			}
			// 업스트림 인증서는 TCP 경로와 같은 정책(시스템 루트 + upstreamCAFile, upstreamInsecure,
			// upstreamInsecureHosts)으로 검증합니다. ServerName 은 quic-go 가 authority 로 채워 둡니다.
			tlsCfg.InsecureSkipVerify = true
			tlsCfg.VerifyConnection = httpproxy.VerifyUpstream(store.Load().Pol, tlsCfg.ServerName)
			return dialer.DialEarly(ctx, ua, tlsCfg, qc)
		},
	}

	srv := &http3.Server{
		TLSConfig: &tls.Config{
			NextProtos: []string{alpnH3},
			GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
				cn := hello.ServerName
				if cn == "" {
					cn = "localhost"
				}
				cert, err := ca.CertFor(cn)
				if err != nil {
					return nil, err
				}
				return &tls.Config{Certificates: []tls.Certificate{*cert}, NextProtos: []string{alpnH3}}, nil
			},
		},
		Handler: newHandler(store, upstream),
	}
	audit.Log("http3", "listening", "addr", listen)
	return srv.Serve(pc)
}

// newHandler 는 h3 요청을 upstream 으로 역프록시하는 핸들러입니다. 정책(차단·리다이렉트·변조)과
// 감사(헤더, 본문 샘플, 자격증명 마스킹)는 TCP 경로와 같은 httpproxy.NewAuditTransport 가 맡고,
// 여기서는 h3 에만 필요한 연결 레벨 ACL 을 앞에 붙입니다. Director 대신 Rewrite 를 쓰는 이유도 TCP
// 경로와 같습니다(X-Forwarded-For 를 몰래 붙이지 않음).
func newHandler(store *policy.Store, upstream http.RoundTripper) http.Handler {
	rp := &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			httpproxy.PreserveClientRequest(pr)
			pr.Out.URL.Scheme = "https"
			pr.Out.URL.Host = withPort(pr.Out.Host, "443")
		},
		Transport:     &aclRT{base: httpproxy.NewAuditTransport(upstream, store, "http3", "https"), store: store},
		FlushInterval: -1, // 즉시 스트리밍(SSE)
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			httpproxy.WriteUpstreamError(w, r, "http3", r.Host, err)
		},
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rp.ServeHTTP(w, httpproxy.WithClientHeaders(r))
	})
}

// withPort 는 authority 에 포트가 없으면 def 를 붙입니다(HTTP/3 transport 가 다이얼할 수 있도록).
// 대괄호로 감싼 IPv6 리터럴도 처리합니다.
func withPort(host, def string) string {
	if host == "" {
		return host
	}
	if _, _, err := net.SplitHostPort(host); err == nil {
		return host
	}
	return net.JoinHostPort(strings.TrimSuffix(strings.TrimPrefix(host, "["), "]"), def)
}

// isSelf 는 업스트림 주소가 이 호스트에서 listenPort 로 리슨하는 이 프록시 자신인지 알려 줍니다.
func isSelf(ap netip.AddrPort, listenPort int) bool {
	return int(ap.Port()) == listenPort && transparent.IsLocalAddr(ap.Addr())
}

// aclRT 는 h3 요청마다 연결 레벨 ACL 을 적용합니다. QUIC mitm 에서는 원 목적지 IP 를 복원할 수
// 없습니다(conntrack 이 응답을 un-NAT 하므로 SO_ORIGINAL_DST 가 없음). 그래서 IP/CIDR 규칙과
// intercept.bypass 는 적용할 수 없고, SNI 규칙과 포트 규칙은 요청 authority 와 TLS 서버 이름으로
// 적용합니다. 이 제약은 ARCHITECTURE.md 를 참고하세요.
type aclRT struct {
	base  http.RoundTripper
	store *policy.Store
}

func (rt *aclRT) RoundTrip(req *http.Request) (*http.Response, error) {
	pol := rt.store.Load().Pol
	hostname := req.URL.Hostname()
	port := uint16(443)
	if p := req.URL.Port(); p != "" {
		if n, err := strconv.Atoi(p); err == nil && n > 0 && n < 65536 {
			port = uint16(n)
		}
	}
	eval := func(name string) policy.Verdict {
		return pol.EvalConn(policy.ConnInfo{L4: "udp", Port: port, SNI: name, TLS: true})
	}
	v := eval(hostname)
	if req.TLS != nil && req.TLS.ServerName != "" && req.TLS.ServerName != hostname {
		v = v.Merge(eval(req.TLS.ServerName))
	}
	if v.Block {
		audit.Log("http3", "blocked", append([]any{"src", req.RemoteAddr, "method", req.Method, "host", req.Host,
			"sni", hostname, "l4", "udp"}, v.LogKV()...)...)
		return httpproxy.BlockResponse(req, http.StatusForbidden, v.Message), nil
	}
	return rt.base.RoundTrip(req)
}
