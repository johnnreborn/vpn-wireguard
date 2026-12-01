package httpproxy

import (
	"fmt"
	"io"
	"net"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"vpnproxy/internal/audit"
	"vpnproxy/internal/policy"
	"vpnproxy/internal/transparent"
)

// ruleDomainFronting 은 SNI 와 Host 불일치를 차단할 때의 rule_id 입니다.
const ruleDomainFronting = "builtin:domain-fronting"

// modBodyCap 은 전송 중 재작성을 위해 본문을 버퍼링하는 양의 상한입니다. 더 큰
// 본문은 가용성을 지키기 위해 수정하지 않고 그대로 스트리밍합니다.
const modBodyCap = 2 << 20 // 2 MiB

// auditRT 는 실제 transport 를 감쌉니다. HTTP 정책(block/redirect)을 적용하고,
// 요청/응답 메타데이터를 로그로 남기며, 텍스트 성격의 본문 중 상한이 있는 일부를
// 샘플링합니다. 업그레이드(WebSocket) 응답에 대해서는 완전히 투명하게 동작합니다.
type auditRT struct {
	base   http.RoundTripper
	store  *policy.Store
	proto  string // 감사 레코드의 proto: "http", HTTP/3 경로에서는 "http3"
	scheme string
	dst    string // 원 목적지. 비어 있으면(HTTP/3) 요청마다 URL 의 authority
	sni    string // 플로우가 TLS 일 때의 TLS 서버 이름. 비어 있으면 요청의 TLS 상태에서 가져옴
}

func (rt *auditRT) RoundTrip(req *http.Request) (*http.Response, error) {
	// 요청마다 현재 정책을 로드하므로 핫 리로드가 이미 열려 있는 연결에도 적용됩니다
	// (브라우저와 DB 도구는 연결을 오래 유지하며, 운영자는 호스트를 차단하면 즉시
	// 효과가 나기를 기대합니다).
	pol := rt.store.Load().Pol

	src := req.RemoteAddr // 클라이언트(VPN) 주소. ReverseProxy 가 들어온 요청에서 복사합니다
	proto, dst, sni := rt.proto, rt.dst, rt.sni
	if proto == "" {
		proto = "http"
	}
	if dst == "" {
		dst = req.URL.Host
	}
	if sni == "" && req.TLS != nil {
		sni = req.TLS.ServerName
	}
	host := req.Host
	if host == "" {
		host = req.URL.Host
	}
	path := req.URL.RequestURI()
	logPath := redactCreds(path) // 쿼리에는 토큰이 들어 있을 수 있으므로 원문 그대로 로그에 남기지 않습니다

	// 감사 로그에는 클라이언트가 실제로 보낸 헤더를 남깁니다. 아래에서 바뀌는 것은 차이로 따로
	// 남깁니다.
	clientHdr, _ := req.Context().Value(clientHeaderKey{}).(http.Header)
	if clientHdr == nil {
		clientHdr = req.Header.Clone()
	}

	// HTTP 규칙은 Host(:authority) 기준입니다(PRD §6.3). TLS SNI 는 tls 연결 규칙이 봅니다.
	websocket := strings.EqualFold(req.Header.Get("Upgrade"), "websocket")
	dec := pol.EvalHTTPRequest(req.Method, host, path, websocket)
	if policy.DomainFronted(sni, host) {
		block := pol.BlockDomainFronting()
		if block && !dec.Block {
			dec = policy.HTTPDecision{Block: true, RuleID: ruleDomainFronting, Status: http.StatusForbidden,
				Message:   "Blocked by the VPN audit policy: the TLS server name (" + sni + ") and the Host (" + host + ") differ.",
				Monitored: dec.Monitored}
		}
		audit.Log(proto, "domain-fronting", "src", src, "dst", dst, "sni", sni, "host", host, "method", req.Method,
			"path", logPath, "warning", "the TLS server name and the Host header differ", "blocked", dec.Block)
	}
	if dec.Block {
		kv := append([]any{"src", src, "method", req.Method, "host", host, "path", logPath, "dst", dst}, dec.LogKV()...)
		if dec.Redirect != "" {
			audit.Log(proto, "REDIRECT", append(kv, "to", dec.Redirect, "reqHeaders", headerSample(clientHdr))...)
			return synthRedirect(req, dec.Redirect, dec.Status), nil
		}
		audit.Log(proto, "BLOCKED", append(kv, "reqHeaders", headerSample(clientHdr))...)
		return synthBlock(req, dec), nil
	}

	// HTTP 본문의 압축 협상(Accept-Encoding)은 건드리지 않습니다. 본문은 원본 인코딩 그대로
	// 전달하고 로깅할 때만 풉니다(PRD §9.1). 압축된 WebSocket 프레임은 불투명하므로 확장 협상은
	// 지웁니다(RFC 7692 는 선택 사항입니다).
	if strings.EqualFold(req.Header.Get("Upgrade"), "websocket") {
		req.Header.Del("Sec-WebSocket-Extensions")
	}

	// 전송 중 변조: 정책에 따라 요청 헤더/본문을 재작성합니다.
	mods := pol.EvalHTTPModify(req.Method, host, path)
	if mods.Any {
		ApplyRequestMods(req, mods)
	}

	// 스트림을 깨뜨리지 않으면서 요청 본문의 앞부분을 상한을 두고 샘플링합니다.
	var reqBuf *bodySample
	reqEnc, reqKnown := contentCoding(req.Header)
	if req.Body != nil && req.Body != http.NoBody && reqKnown && sampleable(req.Header.Get("Content-Type")) {
		reqBuf = newBodySample(reqEnc)
		req.Body = &teeReadCloser{rc: req.Body, w: reqBuf}
	}

	start := time.Now()
	resp, err := rt.base.RoundTrip(req)
	if err != nil {
		return nil, err
	}
	upstreamHdr := resp.Header.Clone()

	// Alt-Svc 를 제거해서 HTTP/3 지원 클라이언트가 h3 엔드포인트를 발견하고 검사 가능한
	// TCP/TLS 경로를 벗어나지 못하게 합니다(UDP/443 차단을 보완함). QUIC 을 MITM 하거나
	// passthrough 하는 중에는 건너뜁니다.
	if pol.QUICMode() == policy.QUICBlockForFallback && resp.Header.Get("Alt-Svc") != "" {
		resp.Header.Del("Alt-Svc")
	}

	// 감사/전달하기 전에 응답 헤더 변조를 적용합니다.
	if mods.Any {
		applyRespHeaders(resp, mods)
	}

	// 헤더는 양쪽 끝이 실제로 보낸 그대로(클라이언트의 요청, 업스트림의 응답) 남기고, 프록시가
	// 바꾼 것은 *HeadersChanged 로 따로 남깁니다. 그래야 로그만 보고도 누가 무엇을 보냈는지와
	// 프록시가 무엇을 바꿨는지를 구분할 수 있습니다.
	kv := []any{
		"src", src,
		"method", req.Method,
		"clientProto", req.Proto,
		"upstreamProto", resp.Proto,
		"scheme", rt.scheme,
		"host", host,
		"path", logPath,
		"dst", dst,
		"status", resp.StatusCode,
		"reqContentType", clientHdr.Get("Content-Type"),
		"respContentType", upstreamHdr.Get("Content-Type"),
		"reqHeaders", headerSample(clientHdr),
		"respHeaders", headerSample(upstreamHdr),
	}
	if d := headerDiff(clientHdr, req.Header); d != "" {
		kv = append(kv, "reqHeadersChanged", d)
	}
	if d := headerDiff(upstreamHdr, resp.Header); d != "" {
		kv = append(kv, "respHeadersChanged", d)
	}
	reqText, reqErr := reqBuf.text()
	kv = append(kv, "reqBodySample", reqText, "duration_ms", time.Since(start).Milliseconds())
	if _, ok := req.Context().Value(wsHolderKey{}).(*wsHolder); ok {
		// 클라이언트는 HTTP/2 Extended CONNECT 를 보냈습니다. 규칙은 HTTP/1.1 Upgrade 와 같게 GET 으로
		// 평가했습니다.
		kv = append(kv, "extendedConnect", true, "clientMethod", http.MethodConnect)
	}
	if reqEnc != "" && reqBuf != nil {
		kv = append(kv, "reqBodyEncoding", reqEnc)
		if reqErr != nil {
			kv = append(kv, "reqBodySampleError", reqErr.Error())
		}
	}
	audit.Log(proto, "request", append(kv, dec.LogKV()...)...)

	tag := reqTag{proto: proto, src: src, host: host, path: logPath, dst: dst}

	// 업그레이드 응답(101)은 절대 건드리지 않습니다. ReverseProxy 가 WebSocket 프레임을
	// 하이재킹해서 터널링하려면 원본 본문이 필요합니다.
	if resp.StatusCode == http.StatusSwitchingProtocols {
		protocol := resp.Header.Get("Upgrade")
		if protocol == "" && websocket {
			protocol = "websocket" // HTTP/2 업스트림의 응답에는 Upgrade 헤더가 없습니다
		}
		tag.log("upgrade", "protocol", protocol)
		if strings.EqualFold(protocol, "websocket") {
			if rwc, ok := resp.Body.(io.ReadWriteCloser); ok {
				resp.Body = newWSTap(rwc, tag)
			}
		}
		return resp, nil
	}

	// 본문이 없는 응답(HEAD, 1xx, 204, 304)은 정확히 그대로 둬야 합니다. 읽거나
	// 재작성하면 프레이밍이 깨지고, HEAD 의 경우 (GET 본문을 설명하는) 실제
	// Content-Length 가 0 으로 바뀝니다.
	if bodiless(req.Method, resp.StatusCode) {
		return resp, nil
	}

	wantMod := mods.Any && len(mods.RespBody) > 0
	ct := resp.Header.Get("Content-Type")
	enc, known := contentCoding(resp.Header)
	switch {
	case !known:
		// 풀 수 없는 인코딩입니다. 손대지 않고 전달하며, 샘플링하면 압축된 바이트만 남으므로 남기지
		// 않습니다.
		if wantMod {
			tag.log("modify-response", "bodyRewritten", false, "reason", "unsupported content encoding")
		}
		tag.log("response-encoded", "encoding", resp.Header.Get("Content-Encoding"))

	case resp.ContentLength < 0 || isEventStream(ct):
		// 스트리밍 본문(chunked / 길이를 알 수 없음, 또는 event-stream): 긴 스트림이나 끝없는
		// 스트림이 멈추는 일이 없도록 즉석에서 변환하고 관찰합니다. 리터럴 치환은 바이트가
		// 흐르는 대로 적용하고, 정규식 치환은 청크 단위로는 매칭할 수 없습니다.
		event := "response-body"
		if isEventStream(ct) {
			event = "sse-data"
		}
		lit := literalPairs(mods.RespBody)
		if wantMod && policy.HasRegex(mods.RespBody) {
			tag.log("modify-response", "regexOnStreamSkipped", true)
		}
		switch {
		case wantMod && len(lit) > 0:
			if enc == "" {
				resp.Body = newStreamReplacer(resp.Body, lit, event, tag)
			} else {
				resp.Body = newRecodingBody(resp.Body, enc, lit, event, tag)
			}
			// 길이가 바뀔 수 있으므로 길이를 알리지 않습니다.
			resp.ContentLength = -1
			resp.Header.Del("Content-Length")
		case !isEventStream(ct) && !sampleable(ct):
		case enc != "":
			resp.Body = newEncodedTap(resp.Body, enc, event, tag)
		case isEventStream(ct):
			resp.Body = newSSETap(resp.Body, tag)
		default:
			resp.Body = newStreamReplacer(resp.Body, nil, event, tag)
		}

	default:
		// 유한 본문: 상한까지 버퍼링해서 정확히 재작성(정규식 포함)한 뒤 샘플링합니다. 인코딩된
		// 본문은 풀어서 치환하고 같은 인코딩으로 다시 압축합니다. 상한을 넘거나 풀 수 없으면 원본
		// 그대로 전달합니다(ok=false).
		if wantMod {
			nb, n, ok := rewriteBody(resp.Body, enc, mods.RespBody)
			resp.Body = nb
			if ok {
				resp.ContentLength = n
				resp.Header.Set("Content-Length", strconv.FormatInt(n, 10))
				resp.Header.Del("Transfer-Encoding")
			}
			tag.log("modify-response", "bodyRewritten", ok)
		}
		if sampleable(ct) {
			sample := newBodySample(enc)
			resp.Body = &teeLogReadCloser{
				rc:  resp.Body,
				buf: sample,
				onClose: func() {
					text, err := sample.text()
					switch {
					case err != nil:
						tag.log("response-encoded", "encoding", enc, "reason", "could not decode: "+err.Error())
					case enc != "":
						tag.log("response-body", "sample", text, "encoding", enc)
					default:
						tag.log("response-body", "sample", text)
					}
				},
			}
		}
	}
	return resp, nil
}

// bodiless 는 응답에 메시지 본문이 없는지 알려 줍니다.
func bodiless(method string, status int) bool {
	return method == http.MethodHead || status/100 == 1 ||
		status == http.StatusNoContent || status == http.StatusNotModified
}

// literalPairs 는 스트림에 쓸 수 있는 리터럴(정규식이 아닌) 치환을 추출합니다.
func literalPairs(subs []policy.BodySub) [][2][]byte {
	var out [][2][]byte
	for _, s := range subs {
		if se, re, ok := s.Literal(); ok {
			out = append(out, [2][]byte{se, re})
		}
	}
	return out
}

// ApplyRequestMods 는 요청 쪽 헤더와 본문 변조를 제자리에서 적용합니다.
func ApplyRequestMods(req *http.Request, m policy.HTTPMods) {
	if !m.Any {
		return
	}
	applyReqHeaders(req, m)
	enc, known := contentCoding(req.Header)
	if len(m.ReqBody) > 0 && req.Body != nil && req.Body != http.NoBody && known && !isEventStream(req.Header.Get("Content-Type")) {
		nb, n, ok := rewriteBody(req.Body, enc, m.ReqBody)
		req.Body = nb
		if ok {
			req.ContentLength = n
			req.Header.Set("Content-Length", strconv.FormatInt(n, 10))
			req.Header.Del("Transfer-Encoding")
		}
	}
}

// applyReqHeaders 는 정책에 따라 요청 헤더를 설정/제거합니다. net/http 는 "Host" 를
// 헤더 맵이 아니라 req.Host 에 담기 때문에 "Host" 는 특별 취급합니다.
func applyReqHeaders(req *http.Request, m policy.HTTPMods) {
	for k, v := range m.SetReq {
		if strings.EqualFold(k, "Host") {
			req.Host = v
			continue
		}
		req.Header.Set(k, v)
	}
	for _, k := range m.DelReq {
		if strings.EqualFold(k, "Host") {
			continue
		}
		req.Header.Del(k)
	}
}

func applyRespHeaders(resp *http.Response, m policy.HTTPMods) {
	for k, v := range m.SetResp {
		resp.Header.Set(k, v)
	}
	for _, k := range m.DelResp {
		resp.Header.Del(k)
	}
}

func isEventStream(ct string) bool {
	return strings.Contains(strings.ToLower(ct), "event-stream")
}

// joinReadCloser 는 접두 바이트를 먼저 내보낸 뒤 나머지 reader 를 이어서 스트리밍하며,
// Close 할 때 원래 본문을 닫습니다.
type joinReadCloser struct {
	r io.Reader
	c io.Closer
}

func (j *joinReadCloser) Read(p []byte) (int, error) { return j.r.Read(p) }
func (j *joinReadCloser) Close() error               { return j.c.Close() }

// WriteBlockedConn 은 독립적인 HTTP/1.1 403 차단 페이지를 원시(평문) 연결에 쓰고 연결을
// 닫습니다. HTTP 로 탐지된 플로우에 대한 연결 레벨 IP/포트 차단에 사용합니다. 클라이언트가
// 아직 보내는 중인 요청 본문을 남긴 채 닫으면 RST 가 차단 페이지를 덮어쓸 수 있으므로, 쓰기를
// 먼저 닫고 남은 입력을 비운 뒤 닫습니다.
func WriteBlockedConn(conn net.Conn, msg string) {
	if msg == "" {
		msg = "This connection was blocked by the VPN audit policy."
	}
	body := blockHTML(http.StatusForbidden, msg)
	_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	fmt.Fprintf(conn, "HTTP/1.1 403 Forbidden\r\nContent-Type: text/html; charset=utf-8\r\n"+
		"X-VPN-Audit: blocked\r\nConnection: close\r\nContent-Length: %d\r\n\r\n%s", len(body), body)
	transparent.CloseAfterReply(conn, time.Second)
}

// writeDecision 은 역프록시에 도달하지 않는 요청을 위해 차단 페이지나 리다이렉트를
// 클라이언트에게 바로 씁니다.
func writeDecision(w http.ResponseWriter, dec policy.HTTPDecision) {
	if dec.Redirect != "" {
		w.Header().Set("Location", dec.Redirect)
		w.Header().Set("X-VPN-Audit", "redirect")
		w.WriteHeader(redirectStatus(dec.Status))
		return
	}
	status := dec.Status
	if status == 0 {
		status = http.StatusForbidden
	}
	msg := dec.Message
	if msg == "" {
		msg = "This request was blocked by the VPN audit policy."
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("X-VPN-Audit", "blocked")
	w.WriteHeader(status)
	_, _ = io.WriteString(w, blockHTML(status, msg))
}

func synthBlock(req *http.Request, dec policy.HTTPDecision) *http.Response {
	status := dec.Status
	if status == 0 {
		status = http.StatusForbidden
	}
	msg := dec.Message
	if msg == "" {
		msg = "This request was blocked by the VPN audit policy."
	}
	body := blockHTML(status, msg)
	h := http.Header{}
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("X-VPN-Audit", "blocked")
	return &http.Response{
		StatusCode:    status,
		Proto:         req.Proto,
		ProtoMajor:    req.ProtoMajor,
		ProtoMinor:    req.ProtoMinor,
		Request:       req,
		Header:        h,
		Body:          io.NopCloser(strings.NewReader(body)),
		ContentLength: int64(len(body)),
	}
}

// redirectStatus 는 리다이렉트 상태 코드입니다(정책이 정한 302 또는 307, 기본 302).
func redirectStatus(s int) int {
	if s == http.StatusTemporaryRedirect {
		return s
	}
	return http.StatusFound
}

func synthRedirect(req *http.Request, to string, status int) *http.Response {
	h := http.Header{}
	h.Set("Location", to)
	h.Set("X-VPN-Audit", "redirect")
	h.Set("Content-Length", "0")
	return &http.Response{
		StatusCode: redirectStatus(status),
		Proto:      req.Proto,
		ProtoMajor: req.ProtoMajor,
		ProtoMinor: req.ProtoMinor,
		Request:    req,
		Header:     h,
		Body:       http.NoBody,
	}
}

func blockHTML(status int, msg string) string {
	return pageHTML("&#128683;", "Access blocked", status, msg)
}

// writePage 는 HTML 안내 페이지로 응답합니다.
func writePage(w http.ResponseWriter, status int, icon, title, msg string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("X-VPN-Audit", "upstream-error")
	w.WriteHeader(status)
	_, _ = io.WriteString(w, pageHTML(icon, title, status, msg))
}

// pageHTML 은 차단·오류 안내 페이지를 만듭니다. icon 은 HTML 엔티티, msg 는 이스케이프됩니다.
func pageHTML(icon, title string, status int, msg string) string {
	return fmt.Sprintf(`<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>%s</title>
<style>body{font-family:system-ui,sans-serif;background:#0f172a;color:#e2e8f0;display:flex;
align-items:center;justify-content:center;height:100vh;margin:0}
.card{max-width:32rem;padding:2rem;background:#1e293b;border-radius:12px;box-shadow:0 10px 30px rgba(0,0,0,.4)}
h1{margin:0 0 .5rem;font-size:1.4rem}code{color:#38bdf8}</style></head>
<body><div class="card"><h1>%s %s</h1>
<p>%s</p><p><code>HTTP %d &middot; VPN Audit Proxy</code></p></div></body></html>`, title, icon, title, htmlEscape(msg), status)
}

func htmlEscape(s string) string {
	r := strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;")
	return r.Replace(s)
}

// --- 헤더 + 본문 샘플링 헬퍼 ----------------------------------------

var sensitiveHeaders = map[string]bool{
	"authorization":        true,
	"proxy-authorization":  true,
	"www-authenticate":     true,
	"cookie":               true,
	"set-cookie":           true,
	"x-api-key":            true,
	"api-key":              true,
	"x-auth-token":         true,
	"x-amz-security-token": true,
	"x-csrf-token":         true,
	"x-xsrf-token":         true,
}

// 쿼리 문자열과 본문에서 마스킹할 자격증명 필드 이름.
const credKeys = `(?:pass(?:word|wd)?|pwd|secret|token|api[-_]?key|apikey|access[-_]?token|refresh[-_]?token|id[-_]?token|auth[-_]?token|client[-_]?secret|credential|signature|sig|session[-_]?id)`

var (
	credForm = regexp.MustCompile(`(?i)\b(` + credKeys + `)(=)[^&\s"']*`)
	// 값이 샘플 경계에서 잘려 닫는 따옴표가 없어도 가립니다. 이스케이프한 따옴표는 값의 일부입니다.
	credJSON = regexp.MustCompile(`(?i)("` + credKeys + `"\s*:\s*)"(?:[^"\\]|\\.)*(?:"|\\?$)`)
)

// redactCreds 는 로그에 남기기 전에 쿼리 문자열이나 본문 샘플의 자격증명 값을
// 마스킹합니다. 휴리스틱(폼 `key=value`, JSON `"key":"value"`)이므로 모르는 필드는
// 여전히 로그에 남을 수 있어, 보장이 아니라 안전망입니다.
func redactCreds(s string) string {
	s = credForm.ReplaceAllString(s, "$1=<redacted>")
	s = credJSON.ReplaceAllString(s, "$1\"<redacted>\"")
	return s
}

// headerSample 은 헤더를 이름 순으로 한 줄에 적습니다. 순서가 고정되어야 같은 요청의 로그를
// 서로 비교하거나 걸러낼 수 있습니다. 민감한 헤더의 값은 마스킹합니다.
func headerSample(h http.Header) string {
	keys := make([]string, 0, len(h))
	for k := range h {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var sb strings.Builder
	for i, k := range keys {
		if i > 0 {
			sb.WriteString("; ")
		}
		sb.WriteString(k)
		sb.WriteString(": ")
		sb.WriteString(headerValue(k, h[k]))
	}
	return sb.String()
}

func headerValue(k string, vs []string) string {
	if sensitiveHeaders[strings.ToLower(k)] {
		return "<redacted>"
	}
	return strings.Join(vs, ",")
}

// hopByHop 은 프록시가 규격상 다음 홉으로 넘기지 않는 헤더입니다(RFC 9110 §7.6.1). 이것들이
// 바뀌는 것은 변조가 아니므로 차이에서 뺍니다.
var hopByHop = map[string]bool{
	"Connection": true, "Keep-Alive": true, "Proxy-Connection": true, "Proxy-Authenticate": true,
	"Proxy-Authorization": true, "Te": true, "Trailer": true, "Transfer-Encoding": true, "Upgrade": true,
}

// headerDiff 는 before 에서 after 로 바뀐 끝-대-끝 헤더를 "이름: 새 값" 또는 "이름: <removed>"
// 형태로 이름 순으로 적습니다. 바뀐 것이 없으면 빈 문자열입니다. 값이 빈 헤더는 보내지 않으므로
// 없는 것으로 봅니다.
func headerDiff(before, after http.Header) string {
	seen := map[string]bool{}
	var keys []string
	for _, h := range []http.Header{before, after} {
		for k := range h {
			if !seen[k] && !hopByHop[k] {
				seen[k] = true
				keys = append(keys, k)
			}
		}
	}
	sort.Strings(keys)
	var sb strings.Builder
	for _, k := range keys {
		b, a := nonEmpty(before[k]), nonEmpty(after[k])
		if strings.Join(b, "\x00") == strings.Join(a, "\x00") {
			continue
		}
		if sb.Len() > 0 {
			sb.WriteString("; ")
		}
		sb.WriteString(k)
		sb.WriteString(": ")
		if len(a) == 0 {
			sb.WriteString("<removed>")
		} else {
			sb.WriteString(headerValue(k, a))
		}
	}
	return sb.String()
}

func nonEmpty(vs []string) []string {
	var out []string
	for _, v := range vs {
		if v != "" {
			out = append(out, v)
		}
	}
	return out
}

func sampleable(ct string) bool {
	ct = strings.ToLower(ct)
	if ct == "" || strings.Contains(ct, "event-stream") {
		return false // 스트리밍 응답은 버퍼링하지 않습니다
	}
	for _, t := range []string{"text/", "json", "xml", "x-www-form-urlencoded", "javascript", "graphql"} {
		if strings.Contains(ct, t) {
			return true
		}
	}
	return false
}

// teeReadCloser 는 읽은 바이트를 w 로 미러링합니다(요청 본문에 사용).
type teeReadCloser struct {
	rc io.ReadCloser
	w  io.Writer
}

func (t *teeReadCloser) Read(p []byte) (int, error) {
	n, err := t.rc.Read(p)
	if n > 0 {
		_, _ = t.w.Write(p[:n])
	}
	return n, err
}
func (t *teeReadCloser) Close() error { return t.rc.Close() }

// teeLogReadCloser 는 응답 바이트를 미러링하다가 Close 할 때 샘플을 로그로 남깁니다.
type teeLogReadCloser struct {
	rc      io.ReadCloser
	buf     *bodySample
	onClose func()
	logged  bool
}

func (t *teeLogReadCloser) Read(p []byte) (int, error) {
	n, err := t.rc.Read(p)
	if n > 0 {
		_, _ = t.buf.Write(p[:n])
	}
	return n, err
}
func (t *teeLogReadCloser) Close() error {
	if !t.logged {
		t.logged = true
		t.onClose()
	}
	return t.rc.Close()
}
