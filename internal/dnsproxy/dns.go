// Package dnsproxy 는 터널 안의 DNS 리졸버(터널 게이트웨이의 53 포트, UDP 와 TCP)입니다. 질의를
// 업스트림 리졸버로 그대로 전달하고, 질의와 응답을 감사 로그에 남기며, 응답의 IP 와 도메인의
// 대응을 피어별로 TTL 동안 기억해 호스트 식별(TLS SNI, HTTP Host 다음 순위)에 씁니다.
package dnsproxy

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"vpnproxy/internal/audit"
	"vpnproxy/internal/safe"
)

const (
	upstreamTimeout = 3 * time.Second
	tcpIdleTimeout  = 15 * time.Second
	maxMessage      = 65535
	// maxInflight 는 동시에 처리하는 질의 수의 상한이고, maxPerClient 는 그중 한 주소가 차지할 수
	// 있는 몫입니다. 한 피어의 질의 폭주가 다른 피어의 이름 해석을 막지 않게 합니다.
	maxInflight  = 512
	maxPerClient = 96
	maxTCPConns  = 128
	// maxLoggedAnswers 는 레코드 하나에 남기는 응답 수의 상한입니다.
	maxLoggedAnswers = 32
)

// Server 는 전달 리졸버입니다.
type Server struct {
	// Upstreams 는 현재 업스트림("IP:포트") 목록입니다. 질의마다 불러서 리로드가 반영됩니다.
	Upstreams func() []string
	// Table 은 응답의 IP -> 도메인 대응을 기억합니다.
	Table *Table

	mu        sync.Mutex
	inflight  int
	perClient map[netip.Addr]int
}

func (s *Server) acquire(client netip.Addr) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.inflight >= maxInflight || s.perClient[client] >= maxPerClient {
		return false
	}
	if s.perClient == nil {
		s.perClient = map[netip.Addr]int{}
	}
	s.inflight++
	s.perClient[client]++
	return true
}

func (s *Server) release(client netip.Addr) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.inflight--
	if s.perClient[client]--; s.perClient[client] <= 0 {
		delete(s.perClient, client)
	}
}

// ServeUDP 는 pc 로 들어오는 질의를 처리합니다. pc 가 닫히면 반환합니다.
func (s *Server) ServeUDP(pc *net.UDPConn) error {
	buf := make([]byte, maxMessage)
	for {
		n, from, err := pc.ReadFromUDPAddrPort(buf)
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return err
			}
			time.Sleep(10 * time.Millisecond)
			continue
		}
		client := from.Addr().Unmap()
		if !s.acquire(client) {
			continue // 클라이언트는 다시 질의합니다
		}
		query := bytes.Clone(buf[:n])
		go func() {
			defer s.release(client)
			defer safe.Recover("dns udp query")
			local := pc.LocalAddr().String()
			if resp := s.handle(context.Background(), "udp", netip.AddrPortFrom(client, from.Port()), local, query); resp != nil {
				_, _ = pc.WriteToUDPAddrPort(resp, from)
			}
		}()
	}
}

// ServeTCP 는 ln 으로 들어오는 DNS-over-TCP 연결을 처리합니다.
func (s *Server) ServeTCP(ln net.Listener) error {
	slots := make(chan struct{}, maxTCPConns)
	for {
		c, err := ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return err
			}
			time.Sleep(10 * time.Millisecond)
			continue
		}
		select {
		case slots <- struct{}{}:
		default:
			_ = c.Close()
			continue
		}
		go func() {
			defer func() { <-slots }()
			defer safe.Recover("dns tcp conn", func() { _ = c.Close() })
			s.serveConn(c)
		}()
	}
}

func (s *Server) serveConn(c net.Conn) {
	defer c.Close()
	src, err := netip.ParseAddrPort(c.RemoteAddr().String())
	if err != nil {
		return
	}
	src = netip.AddrPortFrom(src.Addr().Unmap(), src.Port())
	for {
		_ = c.SetDeadline(time.Now().Add(tcpIdleTimeout))
		query, err := readFramed(c)
		if err != nil || !s.acquire(src.Addr()) {
			return
		}
		resp := func() []byte {
			defer s.release(src.Addr())
			return s.handle(context.Background(), "tcp", src, c.LocalAddr().String(), query)
		}()
		if resp == nil || writeFramed(c, resp) != nil {
			return
		}
	}
}

func readFramed(r io.Reader) ([]byte, error) {
	var l [2]byte
	if _, err := io.ReadFull(r, l[:]); err != nil {
		return nil, err
	}
	b := make([]byte, binary.BigEndian.Uint16(l[:]))
	_, err := io.ReadFull(r, b)
	return b, err
}

func writeFramed(w io.Writer, b []byte) error {
	if len(b) > maxMessage {
		return errors.New("DNS message too large")
	}
	out := make([]byte, 2+len(b))
	binary.BigEndian.PutUint16(out, uint16(len(b)))
	copy(out[2:], b)
	_, err := w.Write(out)
	return err
}

// question 은 질의에서 감사와 응답 확인에 쓰는 값입니다.
type question struct {
	id   uint16
	q    dnsmessage.Question
	name string // 소문자, 끝의 점 없음
}

func normalizeName(n string) string {
	if n == "." {
		return n
	}
	return strings.ToLower(strings.TrimSuffix(n, "."))
}

// parseQuery 는 질의 메시지의 ID 와 첫 질문을 읽습니다.
func parseQuery(b []byte) (question, error) {
	var p dnsmessage.Parser
	h, err := p.Start(b)
	if err != nil {
		return question{}, err
	}
	if h.Response {
		return question{}, errors.New("not a query")
	}
	q, err := p.Question()
	if err != nil {
		return question{}, err
	}
	return question{id: h.ID, q: q, name: normalizeName(q.Name.String())}, nil
}

// answer 는 응답 레코드 하나입니다.
type answer struct {
	Type  string
	Value string
	TTL   uint32
	IP    netip.Addr // A, AAAA 만
}

func (a answer) String() string { return fmt.Sprintf("%s %s ttl=%d", a.Type, a.Value, a.TTL) }

func typeName(t dnsmessage.Type) string {
	switch t {
	case 65:
		return "HTTPS"
	case 64:
		return "SVCB"
	}
	return strings.TrimPrefix(t.String(), "Type")
}

func rcodeName(c dnsmessage.RCode) string {
	switch c {
	case dnsmessage.RCodeSuccess:
		return "NOERROR"
	case dnsmessage.RCodeFormatError:
		return "FORMERR"
	case dnsmessage.RCodeServerFailure:
		return "SERVFAIL"
	case dnsmessage.RCodeNameError:
		return "NXDOMAIN"
	case dnsmessage.RCodeNotImplemented:
		return "NOTIMP"
	case dnsmessage.RCodeRefused:
		return "REFUSED"
	}
	return fmt.Sprintf("RCODE%d", c)
}

// parseResponse 는 응답의 코드와 answer 섹션을 읽습니다. 해석하지 못한 부분은 건너뜁니다. 응답
// 자체는 해석 결과와 관계없이 그대로 전달합니다.
func parseResponse(b []byte) (rcode dnsmessage.RCode, truncated bool, answers []answer, err error) {
	var p dnsmessage.Parser
	h, err := p.Start(b)
	if err != nil {
		return 0, false, nil, err
	}
	rcode, truncated = h.RCode, h.Truncated
	if err := p.SkipAllQuestions(); err != nil {
		return rcode, truncated, nil, err
	}
	for len(answers) < 256 {
		rh, err := p.AnswerHeader()
		if errors.Is(err, dnsmessage.ErrSectionDone) {
			return rcode, truncated, answers, nil
		}
		if err != nil {
			return rcode, truncated, answers, err
		}
		a := answer{Type: typeName(rh.Type), TTL: rh.TTL}
		switch rh.Type {
		case dnsmessage.TypeA:
			r, e := p.AResource()
			err, a.IP = e, netip.AddrFrom4(r.A)
			a.Value = a.IP.String()
		case dnsmessage.TypeAAAA:
			r, e := p.AAAAResource()
			err, a.IP = e, netip.AddrFrom16(r.AAAA).Unmap()
			a.Value = a.IP.String()
		case dnsmessage.TypeCNAME:
			r, e := p.CNAMEResource()
			err, a.Value = e, normalizeName(r.CNAME.String())
		case dnsmessage.TypePTR:
			r, e := p.PTRResource()
			err, a.Value = e, normalizeName(r.PTR.String())
		case dnsmessage.TypeNS:
			r, e := p.NSResource()
			err, a.Value = e, normalizeName(r.NS.String())
		case dnsmessage.TypeMX:
			r, e := p.MXResource()
			err, a.Value = e, fmt.Sprintf("%d %s", r.Pref, normalizeName(r.MX.String()))
		case dnsmessage.TypeTXT:
			r, e := p.TXTResource()
			err, a.Value = e, clip(strings.Join(r.TXT, ""), 200)
		default:
			err = p.SkipAnswer()
		}
		if err != nil {
			return rcode, truncated, answers, err
		}
		answers = append(answers, a)
	}
	return rcode, truncated, answers, nil
}

func clip(s string, n int) string {
	if len(s) > n {
		return s[:n] + "..."
	}
	return s
}

// matches 는 resp 가 q 에 대한 응답인지(ID, 응답 비트, 질문) 확인합니다.
func matches(q question, resp []byte) bool {
	var p dnsmessage.Parser
	h, err := p.Start(resp)
	if err != nil || !h.Response || h.ID != q.id {
		return false
	}
	rq, err := p.Question()
	if errors.Is(err, dnsmessage.ErrSectionDone) {
		return h.RCode != dnsmessage.RCodeSuccess // 질문 없는 오류 응답
	}
	return err == nil && rq.Type == q.q.Type && rq.Class == q.q.Class && normalizeName(rq.Name.String()) == q.name
}

func exchange(ctx context.Context, network, upstream string, q question, query []byte) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, upstreamTimeout)
	defer cancel()
	var d net.Dialer
	c, err := d.DialContext(ctx, network, upstream)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	dl, _ := ctx.Deadline()
	_ = c.SetDeadline(dl)
	if network == "tcp" {
		if err := writeFramed(c, query); err != nil {
			return nil, err
		}
		resp, err := readFramed(c)
		if err == nil && !matches(q, resp) {
			err = errors.New("upstream answered a different question")
		}
		return resp, err
	}
	if _, err := c.Write(query); err != nil {
		return nil, err
	}
	buf := make([]byte, maxMessage)
	for {
		n, err := c.Read(buf)
		if err != nil {
			return nil, err
		}
		// 질문이 다른 패킷은 위조이거나 늦게 온 응답이므로 버리고 기다립니다.
		if matches(q, buf[:n]) {
			return buf[:n], nil
		}
	}
}

func servfail(q question) []byte {
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: q.id, Response: true, RecursionDesired: true,
		RecursionAvailable: true, RCode: dnsmessage.RCodeServerFailure})
	if b.StartQuestions() != nil || b.Question(q.q) != nil {
		return nil
	}
	out, err := b.Finish()
	if err != nil {
		return nil
	}
	return out
}

// handle 은 질의 하나를 전달하고 감사한 뒤, 클라이언트에게 보낼 응답을 반환합니다. 해석할 수 없는
// 질의는 nil 입니다.
func (s *Server) handle(ctx context.Context, l4 string, src netip.AddrPort, local string, query []byte) []byte {
	q, err := parseQuery(query)
	if err != nil {
		audit.Log("dns", "malformed", "src", src.String(), "dst", local, "l4", l4, "err", err.Error())
		return nil
	}
	start := time.Now()
	var resp []byte
	var used string
	var lastErr error
	for _, up := range s.Upstreams() {
		if resp, lastErr = exchange(ctx, l4, up, q, query); lastErr == nil {
			used = up
			break
		}
	}
	kv := []any{"flow_id", audit.FlowID(src.String(), local, l4, start), "src", src.String(), "dst", local, "l4", l4,
		"host", q.name, "name", q.name, "qtype", typeName(q.q.Type), "action", "allow"}
	if resp == nil {
		msg := "no upstream resolver configured"
		if lastErr != nil {
			msg = lastErr.Error()
		}
		resp = servfail(q)
		audit.Log("dns", "query", append(kv, "rcode", "SERVFAIL", "err", msg, "bytes_up", len(query),
			"bytes_down", len(resp), "duration_ms", time.Since(start).Milliseconds())...)
		return resp
	}
	rcode, truncated, answers, parseErr := parseResponse(resp)
	logged := make([]string, 0, min(len(answers), maxLoggedAnswers))
	for _, a := range answers {
		if len(logged) < maxLoggedAnswers {
			logged = append(logged, a.String())
		}
		// CNAME 체인의 끝 주소도 클라이언트가 물은 이름에 대응시킵니다.
		if rcode == dnsmessage.RCodeSuccess && a.IP.IsValid() && s.Table != nil {
			s.Table.Record(src.Addr(), a.IP, q.name, time.Duration(a.TTL)*time.Second)
		}
	}
	kv = append(kv, "rcode", rcodeName(rcode), "answers", logged, "answerCount", len(answers), "upstream", used,
		"bytes_up", len(query), "bytes_down", len(resp), "duration_ms", time.Since(start).Milliseconds())
	if truncated {
		kv = append(kv, "truncated", true)
	}
	if parseErr != nil {
		kv = append(kv, "parseError", parseErr.Error())
	}
	audit.Log("dns", "query", kv...)
	return resp
}
