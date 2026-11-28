// Package httpproxy 는 HTTP/1.1 과 HTTP/2(TLS 위의 h2, h2c prior knowledge 및
// Upgrade)를 처리하며, 스트리밍 응답(SSE)과 연결 업그레이드(WebSocket)도 포함합니다.
// 가로챈 HTTPS 의 TLS 종단도 이 패키지가 맡습니다.
package httpproxy

import (
	"bytes"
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
	"sync/atomic"
	"time"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/h2c"

	"vpnproxy/internal/audit"
	"vpnproxy/internal/detect"
	"vpnproxy/internal/policy"
	"vpnproxy/internal/refusal"
	"vpnproxy/internal/safe"
	"vpnproxy/internal/tlsmitm"
	"vpnproxy/internal/transparent"
)

const (
	// httpALPNWait 는 http/1.1 을 협상한 클라이언트를 기다리는 시간입니다. 이런 클라이언트는
	// 먼저 말하겠다고 약속한 셈입니다. 서버-우선 애플리케이션은 이것을 절대 협상하지 않습니다.
	httpALPNWait = 5 * time.Second
	// partialWait 는 첫 바이트가 도착했고 아직 요청 라인이 될 수 있을 때 적용되는 대기
	// 시간입니다. 그래서 토큰 중간에서 잠시 멈추는 것으로는 분류를 피할 수 없습니다.
	partialWait = 5 * time.Second
	// upstreamTLSTimeout 은 프록시가 실제 서버와 직접 수행하는 핸드셰이크의 시간을 제한합니다.
	upstreamTLSTimeout = 15 * time.Second
	// h2cProbeTimeout 은 업스트림이 h2c 를 쓰는지 확인하는 시간을 제한합니다.
	h2cProbeTimeout = 2 * time.Second
)

// Target 은 가로챈 HTTP 연결을 어디로 전달해야 하는지를 설명합니다.
type Target struct {
	Dst netip.AddrPort // 다이얼할 원래(DNAT 이전) 목적지
	TLS bool           // 업스트림과 TLS 로 통신할지 여부
	SNI string         // 업스트림 ServerName / 리프 CN

	// upstream 은 클라이언트 핸드셰이크 전에 맺은 업스트림이고, clientALPN 은 클라이언트와 협상한
	// ALPN 입니다. HandleTLS 만 채웁니다. 업스트림을 새로 맺을 때도 클라이언트와 같은 HTTP 버전을
	// 제안합니다.
	upstream   *primedUpstream
	clientALPN string
}

// upstreamALPN 은 업스트림을 새로 맺을 때 제안할 ALPN 입니다.
func (t Target) upstreamALPN() []string {
	switch {
	case t.upstream == nil || t.clientALPN == "h2":
		return []string{"h2", "http/1.1"}
	case t.clientALPN == "http/1.1":
		return []string{"http/1.1"}
	}
	return nil // ALPN 없는 클라이언트: 업스트림도 HTTP/1.1
}

var dialer = &net.Dialer{Timeout: 15 * time.Second, KeepAlive: 30 * time.Second}

// blockedPeekWait 는 ALPN 이 없는 차단된 TLS 흐름이 HTTP 인지 보려고 클라이언트의 첫 바이트를
// 기다리는 시간입니다. 서버-우선 프로토콜은 이 시간이 지나면 그냥 닫습니다. 테스트에서 줄일 수
// 있도록 변수로 둡니다.
var blockedPeekWait = 2 * time.Second

func classified(b []byte) bool { return detect.Classify(b) != detect.NeedMore }

func isHTTP(p detect.Proto) bool { return p == detect.HTTP1 || p == detect.H2C }

// HandleTLS 는 즉석에서 만든 리프 인증서로 클라이언트의 TLS 핸드셰이크를 종단한 뒤,
// 복호화된 스트림이 무엇인지 알아냅니다. 핸드셰이크 전에 업스트림과 먼저 TLS 를 맺고, 업스트림이
// 고른 ALPN 을 클라이언트에게 그대로 돌려줍니다(PRD §8.2). HTTP 는 해석하고, 그 밖의 것은 먼저
// 맺은 연결로 평문을 샘플링하며 릴레이합니다. 클라이언트-우선 애플리케이션과 서버-우선
// 애플리케이션을 모두 처리합니다. 클라이언트가 침묵하면 어느 쪽이든 먼저 보내는 쪽이 정체를
// 정하는데, IMAPS 같은 애플리케이션은 서버가 먼저 인사하기 전에는 아무것도 보내지 않기
// 때문입니다.
func HandleTLS(client net.Conn, dst netip.AddrPort, ca *tlsmitm.CA, store *policy.Store) {
	src := client.RemoteAddr().String()
	pol := store.Load().Pol
	var primed *primedUpstream
	var helloSNI string // 자동 통과를 학습할 때의 키(클라이언트가 보낸 SNI 그대로)

	// 클라이언트 레그의 TLS 하한은 1.0 입니다. 레거시만 지원하는 클라이언트를 깨뜨리지 않고
	// 가로채기 위해서입니다(가용성 우선). 최신 클라이언트는 여전히 1.3 을 협상합니다. 업스트림
	// 레그의 하한은 정책(upstream_tls.min_version, 기본 1.2)이 정합니다.
	tconf := &tls.Config{
		MinVersion: tls.VersionTLS10,
		// GetConfigForClient 에서 리프 종류를 고를 때 이 설정으로 판정하므로, 돌려주는 설정과 같은 스위트를
		// 둡니다. 비워 두면 Go 기본값에서 정적 RSA 가 빠져 그런 클라이언트를 "쓸 수 없음"으로 봅니다.
		CipherSuites: compatSuites,
		GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			helloSNI = hello.ServerName
			cn := hello.ServerName
			if cn == "" {
				cn = dst.Addr().String()
			}
			// TLS 1.2 를 쓸 수 없는 클라이언트는 HTTP/2 도 쓸 수 없습니다(RFC 7540 §9.2).
			// 그래서 그런 클라이언트에는 하한을 1.0 으로 두고 h2 는 절대 제안하지 않습니다.
			// 그렇지 않으면 핸드셰이크가 "TLS 1.1 위의 h2" 로 정해져서 HTTP/2 서버가 이를
			// 거부하고 연결이 깨집니다. 최신 클라이언트는 하한 1.2 와 h2 를 그대로 유지합니다.
			minVer := uint16(tls.VersionTLS12)
			offer := hello.SupportedProtos
			if maxClientTLS(hello.SupportedVersions) < tls.VersionTLS12 {
				minVer = tls.VersionTLS10
				offer = withoutH2(offer)
			}
			// TLS 1.2 를 쓰더라도 h2 에 허용되는 스위트를 하나도 제안하지 않는 레거시 클라이언트는
			// CBC 스위트로 맺게 되는데, HTTP/2 는 그 위에서 쓸 수 없습니다(RFC 7540 §9.2.2, http2 서버가
			// 연결을 거절). 그런 클라이언트에는 h2 를 뺍니다. 업스트림에 제안하는 목록에서도 빼야
			// 업스트림이 h2 를 고르지 않습니다.
			if !h2Capable(hello, ca.LeafFor(hello)) {
				offer = withoutH2(offer)
			}
			primed = primeUpstream(pol, client, src, dst, cn, helloSNI, offer)
			protos, err := primed.clientProtos(offer)
			if err != nil {
				return nil, err
			}
			return &tls.Config{
				MinVersion: minVer,
				// 레거시 클라이언트도 가로챌 수 있도록 Go 가 기본에서 뺀 스위트까지 허용합니다. 선호 순서는
				// Go 가 정하므로 최신 클라이언트는 여전히 최신 스위트를 협상합니다. 이 구간은 WireGuard
				// 터널 안입니다.
				CipherSuites: compatSuites,
				// ECDSA 를 쓸 수 없는 레거시 클라이언트에게만 RSA 리프를 줍니다.
				GetCertificate: func(h *tls.ClientHelloInfo) (*tls.Certificate, error) {
					return ca.CertForHello(cn, h)
				},
				NextProtos: protos,
			}, nil
		},
	}

	tconn := tls.Server(client, tconf)
	err := tconn.Handshake()
	defer primed.discard() // 아무에게도 넘기지 않은 업스트림은 닫습니다
	if err != nil {
		audit.Log("tls", "client handshake failed", "src", src, "dst", dst.String(), "err", err.Error())
		_ = tconn.Close()
		// 클라이언트가 프록시 인증서를 거부했습니다. CA 를 신뢰하는 기기라면 인증서 피닝이므로 이
		// 피어에 한해 목적지를 학습해 다음 연결은 통과시키고, CA 를 아직 신뢰하지 않는 기기라면
		// 학습하지 않습니다(learnClientRejection 참고).
		if alert, ok := certRejection(err); ok {
			learnClientRejection(src, dst, helloSNI, "client rejected the proxy certificate ("+alert+")")
		} else if isECHRequired(err) {
			learnBypass(src, dst, helloSNI, echReason)
		}
		return
	}
	// 핸드셰이크가 끝났다는 것은 클라이언트가 프록시 인증서를 받아들였다는 뜻입니다(TLS 1.3 에서도
	// 서버는 클라이언트의 Finished 를 받은 뒤에야 끝납니다). 이 기기는 CA 를 신뢰합니다.
	noteClientTrust(src)
	st := tconn.ConnectionState()
	sni := st.ServerName
	if sni == "" {
		sni = dst.Addr().String()
	}
	tgt := Target{Dst: dst, TLS: true, SNI: sni, upstream: primed, clientALPN: st.NegotiatedProtocol}
	audit.Log("tls", "intercepted", "src", src, "dst", dst.String(), "sni", sni, "alpn", st.NegotiatedProtocol, "version", tlsVersion(st.Version))
	// ECH 를 쓰던 클라이언트의 거부는 핸드셰이크가 끝난 뒤에 도착하므로 읽기를 지켜봅니다.
	watched := &echWatch{Conn: tconn, src: src, dst: dst, sni: helloSNI}

	if st.NegotiatedProtocol == "h2" {
		Serve(watched, tgt, true, store)
		return
	}

	wait := pol.SniffTimeout()
	if st.NegotiatedProtocol == "http/1.1" {
		wait = httpALPNWait
	}
	buf, conn := transparent.ReadPrefixUntil(watched, wait, partialWait, detect.MaxSniff, classified)

	if len(buf) == 0 {
		// 침묵하는 클라이언트: 어느 쪽이든 먼저 보내는 쪽이 정하게 합니다.
		up := primed.live()
		if up == nil {
			_ = conn.Close() // 업스트림을 맺지 못했습니다(사유는 위에서 남겼습니다)
			return
		}
		who, _, sbuf, cc, sc := transparent.FirstSpeaker(conn, up)
		conn = cc
		if who == transparent.SpeakerClient {
			buf, conn = transparent.ReadPrefixUntil(cc, partialWait, partialWait, detect.MaxSniff, classified)
		}
		if isHTTP(detect.Classify(buf)) {
			if len(sbuf) > 0 {
				primed.discard() // 서버가 보낸 바이트를 이미 읽었으므로 이 연결은 HTTP 에 쓸 수 없습니다
			}
			ServeSniffed(conn, buf, tgt, store)
			return
		}
		alpn := up.ConnectionState().NegotiatedProtocol
		primed.claim()
		relayOpaqueTLS(conn, sc, src, tgt, alpn)
		return
	}

	if isHTTP(detect.Classify(buf)) {
		ServeSniffed(conn, buf, tgt, store)
		return
	}
	up := primed.claim()
	if up == nil {
		_ = conn.Close()
		return
	}
	relayOpaqueTLS(conn, up, src, tgt, up.ConnectionState().NegotiatedProtocol)
}

// echWatch 는 핸드셰이크 뒤에 오는 ech_required 경고를 지켜봅니다. ECH 를 쓰는 클라이언트는 서버가
// ECH 를 받아들이지 않으면, 바깥 이름의 인증서를 확인하고 핸드셰이크를 마친 다음(Finished 뒤) 이
// 경고를 보내고 끊습니다. 그래서 핸드셰이크 오류만 봐서는 알 수 없습니다.
type echWatch struct {
	*tls.Conn
	src  string
	dst  netip.AddrPort
	sni  string // 바깥 ClientHello 의 SNI
	once sync.Once
}

func (w *echWatch) Read(p []byte) (int, error) {
	n, err := w.Conn.Read(p)
	if err != nil && isECHRequired(err) {
		w.once.Do(func() { learnBypass(w.src, w.dst, w.sni, echReason) })
	}
	return n, err
}

// logUpstreamTLSError 는 업스트림 TLS 실패를 남깁니다. 인증서 문제는 따로 구분합니다.
func logUpstreamTLSError(src string, dst netip.AddrPort, err error) {
	event := "upstream handshake failed"
	var ce *UpstreamCertError
	if errors.As(err, &ce) {
		event = "upstream-cert-invalid"
	}
	audit.Log("tls", event, "src", src, "dst", dst.String(), "err", err.Error())
}

// dialUpstreamTLS 는 실제 서버와 TLS 를 맺습니다. certReq 는 서버가 클라이언트 인증서를 요청했는지
// 입니다(프록시는 빈 인증서로 응답합니다).
func dialUpstreamTLS(pol *policy.Policy, dst netip.AddrPort, sni string, protos []string) (up *tls.Conn, certReq bool, err error) {
	ctx, cancel := context.WithTimeout(context.Background(), upstreamTLSTimeout)
	defer cancel()
	up, err = handshakeUpstream(ctx, pol, dst, sni, protos, func() { certReq = true })
	return up, certReq, err
}

func relayOpaqueTLS(client, up net.Conn, src string, tgt Target, alpn string) {
	audit.Log("tls-passthrough", "opaque tls intercepted", "src", src, "dst", tgt.Dst.String(), "sni", tgt.SNI, "alpn", alpn)
	// (HTTP 가 아닌) 애플리케이션을 파싱하지는 않지만, 여전히 종단·복호화한 상태이므로
	// 관찰할 수 있도록 각 방향의 평문을 샘플링합니다.
	observeSplice(client, up, src, tgt.Dst.String(), tgt.SNI)
}

// observeSplice 는 양방향을 복사하면서 각 방향에서 처음 복호화된 바이트의 일부를
// 상한을 두고 로그로 남깁니다. 그래서 HTTP 가 아닌 TLS 도 평문 수준에서 관찰됩니다.
func observeSplice(client, up net.Conn, src, dst, sni string) {
	c2s := &sampleOnce{w: up, max: 512, dir: "c2s-sample", src: src, dst: dst, sni: sni}
	s2c := &sampleOnce{w: client, max: 512, dir: "s2c-sample", src: src, dst: dst, sni: sni}
	done := make(chan struct{}, 2)
	// 샘플러는 우리 코드입니다. panic 이 나면 양쪽을 닫아 반대 방향 고루틴도 풀려나게 하고,
	// done 은 그래도 보내서(먼저 등록한 defer 가 마지막에 실행) 아래의 대기가 끝나게 합니다.
	closeBoth := func() { _ = client.Close(); _ = up.Close() }
	transparent.Bind(client, up)
	go func() {
		defer func() { done <- struct{}{} }()
		defer safe.Recover("tls relay c2s", closeBoth)
		_, _ = io.Copy(c2s, client)
		c2s.flush()
		halfCloseWrite(up)
	}()
	go func() {
		defer func() { done <- struct{}{} }()
		defer safe.Recover("tls relay s2c", closeBoth)
		_, _ = io.Copy(s2c, up)
		s2c.flush()
		halfCloseWrite(client)
	}()
	<-done
	<-done
	_ = client.Close()
	_ = up.Close()
}

func halfCloseWrite(c net.Conn) {
	if cw, ok := c.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
	}
}

// sampleOnce 는 자신을 통과하는 처음 max 바이트를 감사 로그 한 줄로 복사(tee)하고,
// 그 뒤로는 그냥 통과시킵니다.
type sampleOnce struct {
	w                  io.Writer
	buf                []byte
	max                int
	dir, src, dst, sni string
	done               bool
}

func (s *sampleOnce) Write(p []byte) (int, error) {
	if !s.done {
		if room := s.max - len(s.buf); room > 0 {
			take := len(p)
			if take > room {
				take = room
			}
			s.buf = append(s.buf, p[:take]...)
		}
		if len(s.buf) >= s.max {
			s.flush()
		}
	}
	return s.w.Write(p)
}

func (s *sampleOnce) flush() {
	if !s.done && len(s.buf) > 0 {
		audit.Log("tls-passthrough", s.dir, "src", s.src, "dst", s.dst, "sni", s.sni, "sample", string(s.buf))
		s.done = true
	}
}

// WriteBlockedTLS 는 리프 인증서로 클라이언트의 TLS 를 종단한 뒤, 안쪽 프로토콜에 맞는 형식으로
// 차단을 알립니다. HTTP(ALPN 이나 클라이언트의 첫 바이트로 판별)에는 협상한 버전의 403 차단
// 페이지를, 포트로 알 수 있는 서버-우선 텍스트 프로토콜(IMAPS, SMTPS, POP3S, FTPS)에는 그
// 프로토콜의 거부 인사말을 보내고, 그 밖의 TLS 는 핸드셰이크를 마친 뒤 깔끔하게 닫습니다. HTTP 가
// 아닌 프로토콜에 HTTP 응답을 쓰면 클라이언트에게는 깨진 데이터일 뿐입니다. TLS 플로우에 대한
// 연결 레벨 차단에 사용합니다.
func WriteBlockedTLS(client net.Conn, dst netip.AddrPort, ca *tlsmitm.CA, msg string) {
	tconf := &tls.Config{
		MinVersion:   tls.VersionTLS10,
		CipherSuites: compatSuites, // 리프 종류를 HandleTLS 와 같게 판정합니다
		GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			cn := hello.ServerName
			if cn == "" {
				cn = dst.Addr().String()
			}
			// HandleTLS 와 같은 이유로 TLS 1.2 를 쓸 수 없는 클라이언트에는 h2 를 제안하지
			// 않습니다. HTTP/2 서버는 1.2 미만의 h2 를 거부하므로 차단 페이지조차 보이지 않습니다.
			protos := filterALPN(hello.SupportedProtos)
			if maxClientTLS(hello.SupportedVersions) < tls.VersionTLS12 || !h2Capable(hello, ca.LeafFor(hello)) {
				protos = withoutH2(protos)
			}
			// 레거시 클라이언트에도 차단 응답이 보이도록 HandleTLS 와 같은 리프·스위트를 씁니다.
			return &tls.Config{
				MinVersion:   tls.VersionTLS10,
				CipherSuites: compatSuites,
				GetCertificate: func(h *tls.ClientHelloInfo) (*tls.Certificate, error) {
					return ca.CertForHello(cn, h)
				},
				NextProtos: protos,
			}, nil
		},
	}
	tconn := tls.Server(client, tconf)
	if err := tconn.Handshake(); err != nil {
		_ = client.Close()
		return
	}
	switch tconn.ConnectionState().NegotiatedProtocol {
	case "h2":
		WriteBlockedH2(tconn, msg)
		return
	case "http/1.1":
		WriteBlockedConn(tconn, msg)
		return
	}
	if g := refusal.Greeting(dst.Port(), msg); g != nil {
		_ = tconn.SetWriteDeadline(time.Now().Add(5 * time.Second))
		_, _ = tconn.Write(g)
		transparent.CloseAfterReply(tconn, time.Second)
		return
	}
	// ALPN 이 없거나 HTTP 가 아닌 ALPN 입니다. 클라이언트가 보내는 것을 보고 판단하며, 침묵하는
	// 서버-우선 애플리케이션은 기다린 뒤 close_notify 로 닫습니다.
	buf, conn := transparent.ReadPrefixUntil(tconn, blockedPeekWait, blockedPeekWait, detect.MaxSniff, classified)
	switch detect.Classify(buf) {
	case detect.HTTP1:
		WriteBlockedConn(conn, msg)
	case detect.H2C:
		WriteBlockedH2(conn, msg)
	default:
		_ = tconn.Close()
	}
}

// WriteBlockedH2 는 HTTP/2 연결(TLS 위의 h2, 또는 평문 h2c prior-knowledge)의 모든 요청에 403
// 차단 페이지로 응답합니다. HTTP/2 클라이언트에게 HTTP/1.1 응답을 쓰면 프로토콜 오류일 뿐이라
// 메시지가 보이지 않습니다. 차단된 연결을 클라이언트가 붙잡아 두지 못하도록 유휴 시간을
// 제한합니다.
func WriteBlockedH2(conn net.Conn, msg string) {
	defer conn.Close()
	srv := &http2.Server{IdleTimeout: 30 * time.Second}
	srv.ServeConn(conn, &http2.ServeConnOpts{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		writeDecision(w, policy.HTTPDecision{Block: true, Message: msg, Status: http.StatusForbidden})
	})})
}

// Serve 는 이미 수립된(평문 또는 복호화된) 연결 위에서 HTTP 를 구동합니다. h2 가
// true(ALPN 으로 협상된 TLS 위의 HTTP/2)이면 연결을 HTTP/2 서버로 직접 처리합니다.
// 그렇지 않으면 평문 연결을 h2c 를 인식하는 핸들러로 처리해서, HTTP/1.1, h2c
// prior-knowledge, 그리고 HTTP/1.1 "Upgrade: h2c" 경로를 모두 같은 연결에서
// 처리합니다.
func Serve(client net.Conn, tgt Target, h2 bool, store *policy.Store) {
	handler := newProxyHandler(tgt, store)
	if h2 {
		(&http2.Server{}).ServeConn(client, &http2.ServeConnOpts{Handler: handler})
		return
	}
	h2s := &http2.Server{}
	l := newOnceListener(client)
	srv := &http.Server{
		Handler:           h2c.NewHandler(handler, h2s),
		ReadHeaderTimeout: 30 * time.Second,
		IdleTimeout:       75 * time.Second,
	}
	_ = srv.Serve(l) // 그 하나뿐인 연결이 닫히면 반환합니다
}

// ServeSniffed 는 첫 바이트를 이미 buf 에 읽었고 conn 이 그것을 재생(replay)하는
// 연결을 처리합니다. 첫 요청 라인 앞의 빈 줄은 버립니다. RFC 9112 §2.2 는 서버가 이를
// 허용하라고 요구하지만 net/http 는 허용하지 않기 때문입니다.
func ServeSniffed(conn net.Conn, buf []byte, tgt Target, store *policy.Store) {
	if n := detect.LeadingNewlines(buf); n > 0 {
		_, _ = io.CopyN(io.Discard, conn, int64(n))
	}
	Serve(conn, tgt, false, store)
}

// proxyHandler 는 클라이언트 연결 하나를 위한 HTTP 핸들러입니다.
type proxyHandler struct {
	proxy  *httputil.ReverseProxy
	tgt    Target
	store  *policy.Store
	scheme string
	// websocket 은 HTTP/2 Extended CONNECT 로 온 WebSocket 의 감사 transport 입니다.
	websocket http.RoundTripper
}

// clientHeaderKey 는 클라이언트가 보낸 원래 요청 헤더를 요청 컨텍스트에 담는 키입니다. 감사
// 로그는 프록시와 정책이 바꾸기 전의 헤더를 기록해야 하는데, auditRT 에 도착할 즈음에는 이미
// ReverseProxy 와 정책이 헤더를 바꿔 놓았기 때문입니다.
type clientHeaderKey struct{}

func (h *proxyHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if isExtendedConnect(r) {
		h.serveExtendedConnect(w, r)
		return
	}
	if r.Method == http.MethodConnect {
		h.serveConnect(w, r)
		return
	}
	h.proxy.ServeHTTP(w, normalizeH2CUpgrade(WithClientHeaders(r)))
}

func contextWithClientHeaders(r *http.Request) context.Context {
	return context.WithValue(r.Context(), clientHeaderKey{}, r.Header.Clone())
}

// normalizeH2CUpgrade 는 "Upgrade: h2c" 를 실어 온 요청을 바로잡습니다. 이 함수에
// 도달할 즈음 h2c 핸들러는 이미 연결을 HTTP/2 로 전환해서 스트림 1 에서 응답하고
// 있지만, 요청은 여전히 업그레이드 헤더가 붙은 HTTP/1.1 처럼 보입니다. 그대로 두면
// 업스트림은 HTTP/1.1 요청과, 프록시가 완료할 방법이 없는 업그레이드 제안을 받게 됩니다.
func normalizeH2CUpgrade(r *http.Request) *http.Request {
	if !strings.EqualFold(r.Header.Get("Upgrade"), "h2c") || r.Header.Get("Http2-Settings") == "" {
		return r
	}
	out := r.WithContext(r.Context())
	out.Proto, out.ProtoMajor, out.ProtoMinor = "HTTP/2.0", 2, 0
	out.Header = r.Header.Clone()
	out.Header.Del("Upgrade")
	out.Header.Del("Connection")
	out.Header.Del("Http2-Settings")
	return out
}

// serveConnect 는 클라이언트가 VPN 을 통해 도달하는 포워드 프록시를 겨냥한 CONNECT 를
// 처리합니다. 역프록시로는 이를 실어 나를 수 없습니다. 터널 바이트가 요청 뒤에, 어떤
// 본문 바깥에서 오기 때문입니다. 그래서 요청에 정책을 적용한 다음, 연결을 바이트
// 스트림으로 업스트림 프록시에 넘깁니다. 터널의 내용은 클라이언트가 최종 목적지를
// 위해 암호화한 것이므로 불투명한 채로 남습니다.
func (h *proxyHandler) serveConnect(w http.ResponseWriter, r *http.Request) {
	dst := h.tgt.Dst.String()
	dec := h.store.Load().Pol.EvalHTTP(r.Method, r.Host, "/")
	if dec.Block {
		audit.Log("http", "BLOCKED", append([]any{"src", r.RemoteAddr, "method", r.Method, "host", r.Host, "dst", dst},
			dec.LogKV()...)...)
		writeDecision(w, dec)
		return
	}
	hj, ok := w.(http.Hijacker)
	if !ok || r.ProtoMajor != 1 {
		audit.Log("http", "connect-unsupported", "src", r.RemoteAddr, "host", r.Host, "dst", dst, "clientProto", r.Proto)
		http.Error(w, "VPN audit proxy: CONNECT is only supported over HTTP/1.1", http.StatusNotImplemented)
		return
	}
	up, err := h.dialUpstream(r.Context())
	if err != nil {
		audit.Log("http", "upstream error", "src", r.RemoteAddr, "dst", dst, "host", r.Host, "err", err.Error())
		http.Error(w, "VPN audit proxy: upstream connection error", http.StatusBadGateway)
		return
	}
	cc, brw, err := hj.Hijack()
	if err != nil {
		_ = up.Close()
		return
	}
	_ = cc.SetDeadline(time.Time{})
	audit.Log("http", "connect-tunnel", append([]any{"src", r.RemoteAddr, "host", r.Host, "dst", dst}, dec.LogKV()...)...)

	var req bytes.Buffer
	fmt.Fprintf(&req, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n", r.RequestURI, r.Host)
	_ = r.Header.Write(&req)
	req.WriteString("\r\n")
	if _, err := up.Write(req.Bytes()); err != nil {
		_ = up.Close()
		_ = cc.Close()
		return
	}
	buffered := make([]byte, brw.Reader.Buffered())
	_, _ = io.ReadFull(brw.Reader, buffered)
	transparent.Splice(transparent.NewPrefixConn(cc, buffered), up)
}

func (h *proxyHandler) dialUpstream(ctx context.Context) (net.Conn, error) {
	if h.tgt.TLS {
		if c, err, ok := h.tgt.upstream.take(); ok {
			if err != nil {
				return nil, err
			}
			return c, nil
		}
		up, _, err := dialUpstreamTLS(h.store.Load().Pol, h.tgt.Dst, h.tgt.SNI, nil)
		if err != nil {
			return nil, err
		}
		return up, nil
	}
	return dialer.DialContext(ctx, "tcp", h.tgt.Dst.String())
}

// h2cRoundTripper 는 클라이언트의 h2c 를 업스트림 쪽에서도 h2c 로 유지합니다. 평문
// HTTP/2 에는 협상 절차가 없고 그것만 쓰는 서버도 있으므로(대표적으로 평문 gRPC),
// 클라이언트 연결마다 한 번씩 업스트림을 probe 합니다. HTTP/2 로 응답하지 않는 서버에는
// HTTP/1.1 을 사용하는데, 그 서버가 처리할 수 있었던 것은 그것뿐이기 때문입니다.
type h2cRoundTripper struct {
	h1, h2 http.RoundTripper
	dst    string

	once sync.Once
	h2c  bool
}

func (t *h2cRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.ProtoMajor == 2 && t.supportsH2C(req.Context(), req.RemoteAddr) {
		return t.h2.RoundTrip(req)
	}
	return t.h1.RoundTrip(req)
}

// supportsH2C 는 업스트림이 평문 HTTP/2 를 쓰는지 알려 줍니다(처음 한 번 probe).
func (t *h2cRoundTripper) supportsH2C(ctx context.Context, src string) bool {
	t.once.Do(func() {
		t.h2c = probeH2C(ctx, t.dst)
		audit.Log("http", "upstream-h2c-probe", "src", src, "dst", t.dst, "h2c", t.h2c)
	})
	return t.h2c
}

// probeH2C 는 일회용 연결로 HTTP/2 preface 와 빈 SETTINGS 프레임을 보내고, 서버가
// SETTINGS 프레임으로 응답하는지 확인합니다.
func probeH2C(ctx context.Context, dst string) bool {
	ctx, cancel := context.WithTimeout(ctx, h2cProbeTimeout)
	defer cancel()
	c, err := dialer.DialContext(ctx, "tcp", dst)
	if err != nil {
		return false
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(h2cProbeTimeout))
	settings := []byte{0, 0, 0, 0x4, 0, 0, 0, 0, 0}
	if _, err := c.Write(append([]byte(http2.ClientPreface), settings...)); err != nil {
		return false
	}
	var hdr [9]byte
	if _, err := io.ReadFull(c, hdr[:]); err != nil {
		return false
	}
	return hdr[3] == 0x4 && hdr[4]&0x1 == 0 && hdr[5]&0x7f == 0 && hdr[6] == 0 && hdr[7] == 0 && hdr[8] == 0
}

func newProxyHandler(tgt Target, store *policy.Store) http.Handler {
	scheme := "http"
	if tgt.TLS {
		scheme = "https"
	}
	// 업스트림이 클라이언트 인증서를 요청했는지. 요청이 실패하면 이것으로 mTLS 를 알아봅니다.
	var certRequested atomic.Bool

	base := &http.Transport{
		ForceAttemptHTTP2: true,
		// 압축 협상과 해제는 클라이언트와 서버의 몫입니다. 켜 두면 transport 가 Accept-Encoding 을
		// 더하고 몰래 풀어, 원본 인코딩이 전달되지 않습니다.
		DisableCompression:  true,
		MaxIdleConns:        64,
		IdleConnTimeout:     90 * time.Second,
		TLSHandshakeTimeout: 15 * time.Second,
		// 항상 복원한 원 목적지로 다이얼하고, (위조될 수 있는) Host 헤더를 DNS 로
		// 해석하지 않습니다.
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return dialer.DialContext(ctx, "tcp", tgt.Dst.String())
		},
	}
	var rt http.RoundTripper = base
	sni := ""
	ws := &websocketUpstream{tgt: tgt, store: store}
	if tgt.TLS {
		// 업스트림 TLS 핸드셰이크는 handshakeUpstream 으로 직접 맺습니다(레거시 서버 재시도를 위해). 돌려준 *tls.Conn 이
		// ALPN 으로 h2 를 협상했으면 Transport 가 HTTP/2 를 그대로 씁니다(ForceAttemptHTTP2). 정책은
		// 연결을 맺을 때마다 다시 읽으므로 리로드한 신뢰 설정이 새 업스트림 연결에 바로 반영됩니다.
		// 첫 연결은 클라이언트 핸드셰이크 전에 맺은 것을 그대로 씁니다(두 번 다이얼하지 않음). 그때
		// 실패했으면 그 오류를 첫 요청에 돌려주어, 정책 판정과 오류 페이지가 평소처럼 동작하게 합니다.
		base.DialTLSContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
			if c, err, ok := tgt.upstream.take(); ok {
				if err != nil {
					return nil, err
				}
				return c, nil
			}
			ctx, cancel := context.WithTimeout(ctx, upstreamTLSTimeout)
			defer cancel()
			c, err := handshakeUpstream(ctx, store.Load().Pol, tgt.Dst, tgt.SNI, tgt.upstreamALPN(),
				func() { certRequested.Store(true) })
			if err != nil {
				return nil, err // 타입이 있는 nil 을 net.Conn 으로 돌려주지 않습니다
			}
			return c, nil
		}
		sni = tgt.SNI
	} else {
		cleartext := &h2cRoundTripper{
			h1:  base,
			dst: tgt.Dst.String(),
			h2: &http2.Transport{
				AllowHTTP:          true,
				DisableCompression: true,
				IdleConnTimeout:    90 * time.Second,
				DialTLSContext: func(ctx context.Context, _, _ string, _ *tls.Config) (net.Conn, error) {
					return dialer.DialContext(ctx, "tcp", tgt.Dst.String())
				},
			},
		}
		rt = cleartext
		ws.h2c = func(ctx context.Context) bool { return cleartext.supportsH2C(ctx, "") }
	}

	rp := &httputil.ReverseProxy{
		// Director 가 아니라 Rewrite 를 씁니다. Director 를 쓰면 ReverseProxy 가 X-Forwarded-For 에
		// 클라이언트 주소(VPN 내부 주소)를 몰래 덧붙이는데, 투명 프록시는 정책이 정한 것 말고는
		// 요청을 바꾸면 안 됩니다. Rewrite 경로는 아무것도 덧붙이지 않는 대신 클라이언트가 보낸
		// 전달 헤더와 해석할 수 없는 쿼리 파라미터를 미리 지우므로, 들어온 그대로 되돌려 둡니다.
		Rewrite: func(pr *httputil.ProxyRequest) {
			PreserveClientRequest(pr)
			pr.Out.URL.Scheme = scheme
			if pr.Out.Host != "" {
				pr.Out.URL.Host = pr.Out.Host
			} else {
				pr.Out.URL.Host = tgt.Dst.String()
			}
		},
		Transport:     &auditRT{base: rt, store: store, proto: "http", scheme: scheme, dst: tgt.Dst.String(), sni: sni},
		FlushInterval: -1, // 즉시 플러시: SSE / 스트리밍에 필요
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			// 클라이언트 인증서를 요구하는 서버(mTLS)는 프록시가 대신 인증할 수 없습니다. 목적지를 학습해서
			// 앱이 다시 연결하면 통과시킵니다.
			if tgt.TLS && certRequested.Load() && isRemoteTLSAlert(err) {
				learnBypass(r.RemoteAddr, tgt.Dst, tgt.SNI, "upstream requires a client certificate")
			}
			if tgt.TLS {
				learnIfIncompatible(r.RemoteAddr, tgt.Dst, tgt.SNI, err)
			}
			WriteUpstreamError(w, r, "http", tgt.Dst.String(), err)
		},
	}
	return &proxyHandler{proxy: rp, tgt: tgt, store: store, scheme: scheme,
		websocket: &auditRT{base: ws, store: store, proto: "http", scheme: scheme, dst: tgt.Dst.String(), sni: sni}}
}

// forwardingHeaders 는 ReverseProxy 의 Rewrite 경로가 지우는, 클라이언트가 보낸 전달 헤더입니다.
var forwardingHeaders = []string{"Forwarded", "X-Forwarded-For", "X-Forwarded-Host", "X-Forwarded-Proto"}

// h2Capable 은 클라이언트가 HTTP/2 에 허용되는 조건으로 TLS 를 맺을 수 있는지 알려 줍니다. TLS 1.3 을
// 지원하거나, TLS 1.2 에서 이번에 줄 리프(leaf)의 키 종류와 맞는 ECDHE + AEAD 스위트를 하나라도 제안해야
// 합니다. 다른 키 종류의 AEAD 스위트는 쓸 수 없어 CBC 로 맺어지기 때문입니다. 프록시(Go)는 제안된 것 중
// 이런 스위트를 우선 고르므로, 하나라도 있으면 h2 금지 스위트로 맺어질 일이 없습니다.
func h2Capable(hello *tls.ClientHelloInfo, leaf tlsmitm.LeafType) bool {
	if maxClientTLS(hello.SupportedVersions) >= tls.VersionTLS13 {
		return true
	}
	for _, id := range hello.CipherSuites {
		switch id {
		case tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256:
			if leaf == tlsmitm.LeafECDSA {
				return true
			}
		case tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256:
			if leaf == tlsmitm.LeafRSA {
				return true
			}
		}
	}
	return false
}

// maxClientTLS 는 클라이언트가 제안한 가장 높은 TLS 버전을 반환합니다(없으면 0).
func maxClientTLS(versions []uint16) uint16 {
	var max uint16
	for _, v := range versions {
		if v > max {
			max = v
		}
	}
	return max
}

// withoutH2 는 ALPN 목록에서 h2 를 뺍니다(h2 가 유효하지 않은 TLS 1.2 미만에서 사용).
func withoutH2(protos []string) []string {
	out := protos[:0:0]
	for _, p := range protos {
		if p != "h2" {
			out = append(out, p)
		}
	}
	return out
}

// filterALPN 은 프록시가 직접 처리할 수 있는 HTTP 프로토콜만 남깁니다. 제안은
// 비어 있지 않은데 결과가 비어 있다면 클라이언트가 애플리케이션 전용의 무언가를
// 원한다는 뜻입니다.
func filterALPN(offered []string) []string {
	var out []string
	for _, p := range offered {
		if p == "h2" || p == "http/1.1" {
			out = append(out, p)
		}
	}
	return out
}

func tlsVersion(v uint16) string {
	switch v {
	case tls.VersionTLS13:
		return "1.3"
	case tls.VersionTLS12:
		return "1.2"
	case tls.VersionTLS11:
		return "1.1"
	case tls.VersionTLS10:
		return "1.0"
	default:
		return "unknown"
	}
}
