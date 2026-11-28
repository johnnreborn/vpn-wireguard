package httpproxy

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"strings"
	"sync"
	"syscall"
	"time"

	"vpnproxy/internal/audit"
	"vpnproxy/internal/policy"
	"vpnproxy/internal/tlsmitm"
)

// --- 업스트림 TLS 검증 ----------------------------------------------------------

// UpstreamCertError 는 실제 서버의 인증서를 신뢰할 수 없어서 업스트림 TLS 를 맺지 않았다는 뜻입니다.
type UpstreamCertError struct {
	Host string
	Err  error
}

func (e *UpstreamCertError) Error() string {
	return fmt.Sprintf("certificate of %s is not trusted: %v", e.Host, e.Err)
}

func (e *UpstreamCertError) Unwrap() error { return e.Err }

// VerifyUpstream 은 업스트림 TLS 의 VerifyConnection 으로 쓸 검증 함수를 반환합니다. 검증 규칙(시스템
// 루트 + upstreamCAFile, upstreamInsecure, upstreamInsecureHosts)은 정책이 정하고, name 은 기대하는
// 서버 이름(SNI, 없으면 목적지 IP)입니다. 클라이언트 쪽 ConnectionState.ServerName 은 IP 일 때 비어
// 있으므로 이름은 따로 받습니다. 실패는 UpstreamCertError 로 감싸서 호출자가 사유를 보여 줄 수 있게
// 합니다.
func VerifyUpstream(pol *policy.Policy, name string) func(tls.ConnectionState) error {
	return func(cs tls.ConnectionState) error {
		if err := pol.VerifyUpstream(name, cs.PeerCertificates); err != nil {
			return &UpstreamCertError{Host: name, Err: err}
		}
		return nil
	}
}

// upstreamTLSConfig 는 프록시가 실제 서버로 다시 맺는 TLS 의 설정입니다. 표준 검증 대신 정책의
// 검증을 쓰고(InsecureSkipVerify 는 기본 검증을 끄고 VerifyConnection 이 대신하기 위한 것),
// 서버가 클라이언트 인증서를 요청하면 onCertRequest 를 부릅니다. 프록시에는 클라이언트의 인증서가
// 없으므로 빈 인증서로 응답합니다.
func upstreamTLSConfig(pol *policy.Policy, name string, protos []string, onCertRequest func()) *tls.Config {
	return &tls.Config{
		ServerName:         name,
		NextProtos:         protos,
		MinVersion:         pol.UpstreamMinVersion(), // 기본 1.2. upstream_tls.min_version 으로만 낮춥니다(PRD §8.3)
		InsecureSkipVerify: true,
		VerifyConnection:   VerifyUpstream(pol, name),
		GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
			if onCertRequest != nil {
				onCertRequest()
			}
			return &tls.Certificate{}, nil
		},
	}
}

// WriteUpstreamError 는 요청을 실제 서버로 전달하지 못했을 때 502 로 응답합니다. 서버 인증서를
// 신뢰할 수 없어서라면 그 사유를 담은 페이지를 보여 줍니다. 이유 없는 연결 오류만으로는 사용자가
// 사이트가 죽었는지 막혔는지 알 수 없습니다. TCP 경로와 HTTP/3 경로가 같이 씁니다.
func WriteUpstreamError(w http.ResponseWriter, r *http.Request, proto, dst string, err error) {
	var ce *UpstreamCertError
	if errors.As(err, &ce) {
		audit.Log(proto, "upstream-cert-invalid", "src", r.RemoteAddr, "dst", dst, "host", r.Host, "err", ce.Err.Error())
		writePage(w, http.StatusBadGateway, "&#9888;", "Untrusted server certificate",
			"The VPN audit proxy did not connect to "+ce.Host+" because the server's certificate could not be verified: "+
				ce.Err.Error()+". If this is an internal site, the operator can trust its CA with upstreamCAFile.")
		return
	}
	var ie *IncompatibleUpstreamError
	if errors.As(err, &ie) {
		audit.Log(proto, "upstream-tls-incompatible", "src", r.RemoteAddr, "dst", dst, "host", r.Host, "err", ie.Err.Error())
		writePage(w, http.StatusBadGateway, "&#9888;", "Incompatible TLS server",
			"The server at "+r.Host+" uses a TLS version or cipher the VPN audit proxy cannot speak ("+ie.Err.Error()+
				"). Reload the page: the next connection is passed through to the server without inspection. "+
				"If the server only speaks TLS 1.0 or 1.1, the operator can instead lower upstream_tls.min_version.")
		return
	}
	audit.Log(proto, "upstream error", "src", r.RemoteAddr, "dst", dst, "host", r.Host, "err", err.Error())
	w.WriteHeader(http.StatusBadGateway)
	_, _ = io.WriteString(w, "VPN audit proxy: upstream connection error\n")
}

// --- HTTP/3 경로와 공유하는 부분 -------------------------------------------------

// NewAuditTransport 는 HTTP 정책(차단·리다이렉트·변조)과 감사를 base 앞에 붙인 RoundTripper 를
// 반환합니다. HTTP/3 경로가 TCP 경로와 같은 것을 써서 헤더·본문 기록, 자격증명 마스킹, 변조가
// 똑같이 동작합니다. 목적지와 SNI 는 요청마다 URL 과 TLS 상태에서 정합니다.
func NewAuditTransport(base http.RoundTripper, store *policy.Store, proto, scheme string) http.RoundTripper {
	return &auditRT{base: base, store: store, proto: proto, scheme: scheme}
}

// WithClientHeaders 는 클라이언트가 보낸 원래 헤더를 담은 r 을 반환합니다. 감사 로그가 프록시와
// 정책이 바꾸기 전의 헤더를 남기려면 ReverseProxy 에 넘기기 전에 불러야 합니다.
func WithClientHeaders(r *http.Request) *http.Request {
	return r.WithContext(contextWithClientHeaders(r))
}

// PreserveClientRequest 는 ReverseProxy 의 Rewrite 경로가 미리 지운, 클라이언트가 보낸 전달 헤더와
// 쿼리를 들어온 그대로 되돌립니다. Director 를 쓰면 ReverseProxy 가 X-Forwarded-For 에 클라이언트
// (VPN 내부) 주소를 몰래 덧붙이므로 Rewrite 를 쓰는데, 투명 프록시는 정책이 정한 것 말고는 요청을
// 바꾸면 안 됩니다.
func PreserveClientRequest(pr *httputil.ProxyRequest) {
	for _, k := range forwardingHeaders {
		if v, ok := pr.In.Header[k]; ok {
			pr.Out.Header[k] = v
		}
	}
	pr.Out.URL.RawQuery = pr.In.URL.RawQuery
}

// BlockResponse 는 req 에 대한 HTML 차단 페이지 응답을 만듭니다(HTTP/3 의 연결 레벨 차단용).
func BlockResponse(req *http.Request, status int, msg string) *http.Response {
	return synthBlock(req, policy.HTTPDecision{Block: true, Message: msg, Status: status})
}

// --- 자동 통과(auto-bypass) -------------------------------------------------------

const (
	// autoBypassTTL 동안 학습한 (피어, SNI)를 통과시킵니다(PRD §7.2). 영구히 두지 않아야 상황이
	// 바뀌면 다시 검사합니다.
	autoBypassTTL = time.Hour
	// maxAutoBypass 는 학습 테이블 크기의 상한입니다.
	maxAutoBypass = 4096
	// echReason 은 ECH 를 쓰는 클라이언트의 거부를 학습할 때의 사유입니다.
	echReason = "client requires Encrypted Client Hello (ech_required)"
)

type bypassEntry struct {
	reason  string
	expires time.Time
}

// 학습은 항상 (피어, SNI) 단위입니다. 한 피어에서 배운 것이 다른 피어의 감청을 끄지 않습니다. 원인은
// 세 가지입니다: 클라이언트가 프록시 인증서를 거부함(인증서 피닝), 업스트림이 클라이언트 인증서를
// 요청함(mTLS), ECH 를 쓰는 클라이언트가 거부함. 프록시가 맺을 수 없는 업스트림 TLS 도 같은
// 방식으로 통과시킵니다.
//
// 인증서 거부의 학습에는 조건이 하나 더 있습니다. 그 피어가 최근에 프록시 인증서를 받아들인 적이
// 있어야 합니다(trusted). CA 를 설치한 기기에서 특정 목적지만 거부한다면 인증서 피닝이므로
// 통과시켜 가용성을 지키고, CA 를 아직 설치하지 않은 기기의 거부는 학습하지 않습니다. 그렇게 해야
// "CA 설치 전에 먼저 접속해 본" 기기가 설치 뒤에도 감청에서 빠지는 일이 없고, 사용자는 인증서
// 오류를 보고 CA 를 설치하게 됩니다.
var autoBypass = struct {
	sync.Mutex
	entries map[string]bypassEntry // 피어 + "|" + bypassKey -> 항목
	trusted map[string]time.Time   // 프록시 인증서를 받아들인 피어 -> 마지막 시각
}{entries: map[string]bypassEntry{}, trusted: map[string]time.Time{}}

// trustWindow 는 클라이언트가 프록시 인증서를 받아들인 뒤, 그 기기를 "CA 를 신뢰하는 기기"로 보는
// 기간입니다. 기기는 보통 계속 새 연결을 맺으므로 그때마다 갱신됩니다.
const trustWindow = 24 * time.Hour

// clientIP 는 "주소:포트" 형태의 src 에서 클라이언트(VPN 피어) 주소를 꺼냅니다.
func clientIP(src string) (netip.Addr, bool) {
	ap, err := netip.ParseAddrPort(src)
	if err != nil {
		return netip.Addr{}, false
	}
	return ap.Addr().Unmap(), true
}

// peerID 는 src 의 피어를 식별합니다. WireGuard 공개키이고, 피어를 모르는 구성(VPN 인터페이스를
// 관리하지 않음)에서는 클라이언트 주소입니다. 같은 터널 주소라도 키를 다시 발급하면 다른 피어입니다.
func peerID(src string) (string, bool) {
	ip, ok := clientIP(src)
	if !ok {
		return "", false
	}
	if p, ok := audit.PeerOf(ip); ok && p.PublicKey != "" {
		return p.PublicKey, true
	}
	return ip.String(), true
}

// noteClientTrust 는 src 의 클라이언트가 프록시 인증서로 핸드셰이크를 마쳤음을 기록합니다.
func noteClientTrust(src string) {
	peer, ok := peerID(src)
	if !ok {
		return
	}
	now := time.Now()
	autoBypass.Lock()
	defer autoBypass.Unlock()
	if _, known := autoBypass.trusted[peer]; !known && len(autoBypass.trusted) >= maxAutoBypass {
		for k, t := range autoBypass.trusted {
			if now.Sub(t) > trustWindow {
				delete(autoBypass.trusted, k)
			}
		}
		if len(autoBypass.trusted) >= maxAutoBypass {
			autoBypass.trusted = map[string]time.Time{}
		}
	}
	autoBypass.trusted[peer] = now
}

// putBypass 는 항목을 넣고(상한을 지키며) 새로 학습했는지 알려 줍니다. 락을 쥔 채로 부릅니다.
func putBypass(k, reason string, now time.Time) bool {
	e, known := autoBypass.entries[k]
	if !known && len(autoBypass.entries) >= maxAutoBypass {
		for key, old := range autoBypass.entries {
			if now.After(old.expires) {
				delete(autoBypass.entries, key)
			}
		}
		if len(autoBypass.entries) >= maxAutoBypass {
			autoBypass.entries = map[string]bypassEntry{}
		}
	}
	autoBypass.entries[k] = bypassEntry{reason: reason, expires: now.Add(autoBypassTTL)}
	return !known || now.After(e.expires)
}

// learnBypass 는 src 의 피어에 대해 목적지를 학습합니다. 지금 연결은 이미 프록시 인증서를 내민 뒤라
// 되돌릴 수 없고, 앱이 다시 연결하면 디스패처가 통과시킵니다. 실제로 통과시킬지는 그때의
// 정책(intercept.auto_bypass, HTTP 규칙)이 정합니다.
func learnBypass(src string, dst netip.AddrPort, sni, reason string) {
	peer, ok := peerID(src)
	if !ok {
		return
	}
	autoBypass.Lock()
	learned := putBypass(peer+"|"+bypassKey(dst, sni), reason, time.Now())
	autoBypass.Unlock()
	if learned {
		audit.Log("tls", "auto-bypass-learned", "src", src, "dst", dst.String(), "sni", sni, "reason", reason,
			"scope", "this-peer", "ttlMin", int(autoBypassTTL/time.Minute))
	}
}

// learnClientRejection 은 클라이언트가 프록시 인증서를 거부한 목적지를 학습합니다. 그 피어가 최근
// 프록시 인증서를 받아들인 적이 없으면(CA 미설치로 보임) 학습하지 않고, 운영자가 원인을 알 수 있게
// 기록만 남깁니다.
func learnClientRejection(src string, dst netip.AddrPort, sni, reason string) {
	peer, ok := peerID(src)
	if !ok {
		return
	}
	autoBypass.Lock()
	last, seen := autoBypass.trusted[peer]
	trusted := seen && time.Since(last) <= trustWindow
	autoBypass.Unlock()
	if !trusted {
		audit.Log("tls", "cert-rejected", "src", src, "dst", dst.String(), "sni", sni, "reason", reason,
			"learned", false, "hint", "this client has not accepted the proxy CA yet; install ca.crt as a trusted root")
		return
	}
	learnBypass(src, dst, sni, reason)
}

// AutoBypassed 는 src 의 피어에서 dst/sni 로 가는 연결이 MITM 불가로 학습되어 있으면 그 이유를
// 반환합니다.
func AutoBypassed(src string, dst netip.AddrPort, sni string) (string, bool) {
	peer, ok := peerID(src)
	if !ok {
		return "", false
	}
	k := peer + "|" + bypassKey(dst, sni)
	autoBypass.Lock()
	defer autoBypass.Unlock()
	e, ok := autoBypass.entries[k]
	if !ok {
		return "", false
	}
	if time.Now().After(e.expires) {
		delete(autoBypass.entries, k)
		return "", false
	}
	return e.reason, true
}

// ResetAutoBypass 는 학습한 통과 대상을 모두 지우고 지운 개수를 반환합니다. 정책을 리로드할 때
// 불러서, 운영자가 재시작 없이 학습 결과를 초기화할 수 있게 합니다. 클라이언트의 CA 신뢰 기록은
// 기기의 상태이므로 그대로 둡니다.
func ResetAutoBypass() int {
	autoBypass.Lock()
	defer autoBypass.Unlock()
	n := len(autoBypass.entries)
	autoBypass.entries = map[string]bypassEntry{}
	return n
}

// bypassKey 는 SNI 가 있으면 SNI 로(CDN 처럼 IP 가 바뀌어도 같은 서비스), 없으면 목적지 IP 로
// 목적지를 식별합니다.
func bypassKey(dst netip.AddrPort, sni string) string {
	if sni == "" || sni == dst.Addr().String() {
		return dst.Addr().String()
	}
	return strings.ToLower(strings.TrimRight(sni, "."))
}

// compatSuites 는 레거시 상대와도 TLS 를 맺을 수 있는 스위트 목록이고(tlsmitm.CompatCipherSuites),
// modernSuites 는 업스트림에 처음 제안하는 안전한 스위트 목록입니다(tlsmitm.ModernCipherSuites).
var (
	compatSuites = tlsmitm.CompatCipherSuites()
	modernSuites = tlsmitm.ModernCipherSuites()
)

const (
	// legacyUpstreamTTL 동안 레거시 스위트가 필요했던 업스트림을 기억해서 바로 레거시 설정으로 맺습니다.
	legacyUpstreamTTL = 6 * time.Hour
	maxLegacyUpstream = 4096
)

var legacyUpstream = struct {
	sync.Mutex
	m map[netip.AddrPort]time.Time
}{m: map[netip.AddrPort]time.Time{}}

func isLegacyUpstream(dst netip.AddrPort) bool {
	legacyUpstream.Lock()
	defer legacyUpstream.Unlock()
	t, ok := legacyUpstream.m[dst]
	if ok && time.Since(t) > legacyUpstreamTTL {
		delete(legacyUpstream.m, dst)
		return false
	}
	return ok
}

func markLegacyUpstream(dst netip.AddrPort) {
	legacyUpstream.Lock()
	defer legacyUpstream.Unlock()
	if _, ok := legacyUpstream.m[dst]; !ok && len(legacyUpstream.m) >= maxLegacyUpstream {
		legacyUpstream.m = map[netip.AddrPort]time.Time{}
	}
	legacyUpstream.m[dst] = time.Now()
}

// IncompatibleUpstreamError 는 레거시 스위트로 다시 시도해도 업스트림과 TLS 를 맺을 수 없었다는
// 뜻입니다(프록시가 지원하지 않는 프로토콜 버전·키 교환만 쓰는 서버). 이런 목적지는 통과로 학습합니다.
type IncompatibleUpstreamError struct{ Err error }

func (e *IncompatibleUpstreamError) Error() string {
	return "upstream TLS is incompatible with the proxy: " + e.Err.Error()
}

func (e *IncompatibleUpstreamError) Unwrap() error { return e.Err }

// tlsIncompatible 은 핸드셰이크 실패가 버전·스위트 비호환 때문인지 판별합니다.
func tlsIncompatible(err error) bool { return tlsmitm.Incompatible(err) }

// handshakeUpstream 은 dst 에 연결해 TLS 를 맺습니다. 먼저 Go 기본 스위트(최신)로 시도하고, 서버가
// 버전·스위트 비호환으로 거절하거나 핸드셰이크 중에 연결을 끊으면 레거시 스위트(TLS 1.2 이하)로 한 번
// 더 시도합니다. 레거시 스위트를 모든 서버에 제안하지 않고 그것이 필요한 서버에만 쓰기 위해서이며,
// 성공한 목적지는 기억해 다음부터 바로 레거시 설정으로 맺습니다. 서버가 클라이언트 인증서를 요청해서
// 실패한 경우는 스위트와 무관하므로 다시 시도하지 않습니다(mTLS 학습은 호출자가 합니다).
func handshakeUpstream(ctx context.Context, pol *policy.Policy, dst netip.AddrPort, sni string, protos []string, onCertRequest func()) (*tls.Conn, error) {
	legacy := isLegacyUpstream(dst)
	for {
		raw, err := dialer.DialContext(ctx, "tcp", dst.String())
		if err != nil {
			return nil, err
		}
		requested := false
		cfg := upstreamTLSConfig(pol, sni, protos, func() {
			requested = true
			if onCertRequest != nil {
				onCertRequest()
			}
		})
		cfg.CipherSuites = modernSuites
		if legacy {
			cfg.CipherSuites = compatSuites
			cfg.MaxVersion = tls.VersionTLS12
		}
		up := tls.Client(raw, cfg)
		err = up.HandshakeContext(ctx)
		if err == nil {
			// HTTP/2 는 TLS 1.2 이상에서만 쓸 수 있습니다(RFC 7540 §9.2). upstream_tls.min_version 을 낮춰
			// 맺은 연결에서 h2 를 고르는 서버는 요청을 보내면 연결을 끊으므로, h2 없이 다시 맺습니다.
			if st := up.ConnectionState(); st.NegotiatedProtocol == "h2" && st.Version < tls.VersionTLS12 {
				_ = raw.Close()
				protos = withoutH2(protos)
				continue
			}
			if legacy {
				markLegacyUpstream(dst)
			}
			return up, nil
		}
		_ = raw.Close()
		var certErr *UpstreamCertError
		switch {
		case requested || errors.As(err, &certErr) || ctx.Err() != nil:
			return nil, err
		case !legacy && (tlsIncompatible(err) || errors.Is(err, io.EOF) || errors.Is(err, syscall.ECONNRESET)):
			legacy = true // 레거시 스위트로 한 번 더
		case legacy && tlsIncompatible(err):
			return nil, &IncompatibleUpstreamError{Err: err}
		default:
			return nil, err
		}
	}
}

// learnIfIncompatible 은 업스트림이 프록시와 TLS 를 맺을 수 없는 서버이면 그 목적지를 이 피어의
// 통과 대상으로 학습합니다. 지원하지 않는 상대는 손대지 않고 통과시킨다는 원칙(가용성)에 따른 것으로,
// 지금 연결은 이미 종단한 뒤라 실패하지만 다음 연결부터는 직접 맺습니다.
func learnIfIncompatible(src string, dst netip.AddrPort, sni string, err error) {
	var ie *IncompatibleUpstreamError
	if errors.As(err, &ie) {
		learnBypass(src, dst, sni, "upstream TLS is incompatible with the proxy ("+ie.Err.Error()+")")
	}
}

// certAlerts 는 클라이언트가 프록시의 인증서를 받아들이지 않을 때 보내는 TLS 경고입니다(인증서
// 피닝, 자체 신뢰 저장소, 프록시 CA 를 설치하지 않은 기기).
var certAlerts = map[string]bool{
	"bad certificate": true, "unsupported certificate": true, "revoked certificate": true,
	"expired certificate": true, "unknown certificate": true, "unknown certificate authority": true,
}

// isECHRequired 는 오류가 클라이언트의 ech_required 경고(코드 121)인지 알려 줍니다. 경고 이름을
// 모르는 Go 버전은 번호로 표시합니다.
func isECHRequired(err error) bool {
	var op *net.OpError
	if !errors.As(err, &op) || op.Op != "remote error" || op.Err == nil {
		return false
	}
	text := strings.TrimPrefix(op.Err.Error(), "tls: ")
	return text == "encrypted client hello required" || text == "alert(121)"
}

// certRejection 은 핸드셰이크 오류가 클라이언트의 인증서 거부 경고이면 그 경고를 반환합니다.
func certRejection(err error) (string, bool) {
	var op *net.OpError
	if !errors.As(err, &op) || op.Op != "remote error" || op.Err == nil {
		return "", false
	}
	text := strings.TrimPrefix(op.Err.Error(), "tls: ")
	return text, certAlerts[text]
}

// isRemoteTLSAlert 는 업스트림이 TLS 경고로 연결을 거부했는지 알려 줍니다. HTTP/2 전송 계층처럼
// 오류를 감싸면서 원래 타입을 잃는 경로가 있어 문자열로 확인합니다.
func isRemoteTLSAlert(err error) bool {
	return err != nil && strings.Contains(err.Error(), "remote error: tls:")
}
