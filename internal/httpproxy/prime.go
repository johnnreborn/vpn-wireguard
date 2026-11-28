package httpproxy

// 이 파일은 클라이언트 핸드셰이크보다 먼저 맺는 업스트림 TLS(PRD §8.2)를 다룹니다. 프록시는
// ClientHello 의 SNI·ALPN 목록으로 업스트림과 먼저 핸드셰이크하고, 업스트림이 고른 ALPN 을
// 클라이언트에게 그대로 돌려줍니다. 그래서 양쪽 HTTP 버전이 같아집니다. 그때 맺은 연결은 그
// 클라이언트 연결의 첫 업스트림으로 그대로 씁니다.

import (
	"crypto/tls"
	"errors"
	"net"
	"net/netip"
	"sync"
	"time"

	"vpnproxy/internal/policy"
	"vpnproxy/internal/transparent"
)

// primedMaxAge 는 먼저 맺은 연결을 첫 요청에 써도 되는 기간입니다. 브라우저의 preconnect 처럼 첫
// 요청이 한참 뒤에 오면 서버가 쓰지 않은 연결을 이미 닫았을 수 있는데, net/http 는 새 연결의
// 실패를 재시도하지 않아 요청이 502 로 끝납니다. 그보다 오래되었으면 버리고 새로 맺습니다.
const primedMaxAge = 5 * time.Second

// primedUpstream 은 클라이언트 핸드셰이크 전에 업스트림과 맺은 결과(연결 또는 오류)입니다. 한 번만
// 넘겨줍니다. nil 은 "먼저 맺은 것이 없음"입니다.
type primedUpstream struct {
	mu   sync.Mutex
	conn *tls.Conn
	err  error
	at   time.Time
	used bool
}

// primeUpstream 은 offer(클라이언트가 제안한 ALPN)로 업스트림과 핸드셰이크합니다. 서버가
// 클라이언트 인증서를 요청하면(mTLS) 프록시가 대신 인증할 수 없으므로 자동 통과로 학습합니다.
func primeUpstream(pol *policy.Policy, client net.Conn, src string, dst netip.AddrPort, name, helloSNI string, offer []string) *primedUpstream {
	up, certReq, err := dialUpstreamTLS(pol, dst, name, offer)
	if certReq {
		learnBypass(src, dst, helloSNI, "upstream requires a client certificate")
	}
	if err != nil {
		logUpstreamTLSError(src, dst, err)
		learnIfIncompatible(src, dst, helloSNI, err)
		return &primedUpstream{err: err}
	}
	// 애플리케이션 전용 ALPN 의 mTLS 는 프록시가 중계해 봐야 서버가 거부합니다. 핸드셰이크를 실패시켜
	// 앱이 다시 연결하게 하면, 그때는 학습한 대로 통과해 클라이언트가 자기 인증서로 직접 맺습니다.
	if certReq && len(offer) > 0 && len(filterALPN(offer)) == 0 {
		_ = up.Close()
		return &primedUpstream{err: errors.New("upstream requires a client certificate")}
	}
	transparent.Bind(client, up) // 피어를 폐기하면 업스트림도 함께 닫힙니다
	return &primedUpstream{conn: up, at: time.Now()}
}

// clientProtos 는 클라이언트 핸드셰이크에 제안할 ALPN 입니다. 업스트림이 고른 값 하나를 그대로
// 돌려주고, 업스트림이 고르지 않았으면 제안하지 않습니다. 업스트림에 실패했을 때, 클라이언트가
// HTTP 를 쓸 수 있으면(HTTP ALPN 을 제안했거나 ALPN 이 없음) 핸드셰이크를 마치고 사유를 담은
// 페이지를 보여 줄 수 있게 HTTP ALPN 을 제안합니다. 애플리케이션 전용 ALPN 만 제안했다면
// 핸드셰이크를 실패시킵니다(PRD §8.3).
func (p *primedUpstream) clientProtos(offer []string) ([]string, error) {
	if p.err == nil {
		if np := p.conn.ConnectionState().NegotiatedProtocol; np != "" {
			return []string{np}, nil
		}
		return nil, nil
	}
	web := filterALPN(offer)
	if len(offer) > 0 && len(web) == 0 {
		return nil, p.err
	}
	return web, nil
}

// live 는 아직 아무에게도 넘기지 않은 성공한 연결을 반환합니다(없으면 nil). 넘기지는 않습니다.
func (p *primedUpstream) live() *tls.Conn {
	if p == nil {
		return nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.used {
		return nil
	}
	return p.conn
}

// take 는 결과를 한 번만 넘깁니다. ok 가 false 면 호출자가 새로 다이얼해야 합니다. 너무 오래된
// 연결은 닫고 새로 맺게 합니다.
func (p *primedUpstream) take() (conn *tls.Conn, err error, ok bool) {
	if p == nil {
		return nil, nil, false
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.used {
		return nil, nil, false
	}
	p.used = true
	if p.err != nil {
		return nil, p.err, true
	}
	if time.Since(p.at) > primedMaxAge {
		_ = p.conn.Close()
		return nil, nil, false
	}
	return p.conn, nil, true
}

// claim 은 불투명 TLS 를 중계하려고 연결을 가져갑니다(나이와 무관). 실패했거나 이미 넘겼으면
// nil 입니다.
func (p *primedUpstream) claim() *tls.Conn {
	if p == nil {
		return nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.used || p.conn == nil {
		return nil
	}
	p.used = true
	return p.conn
}

// discard 는 아무에게도 넘기지 않은 연결을 닫습니다.
func (p *primedUpstream) discard() {
	if c := p.claim(); c != nil {
		_ = c.Close()
	}
}
