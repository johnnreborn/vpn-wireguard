package dnsproxy

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

type safeBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *safeBuf) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}
func (s *safeBuf) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

func captureLogs(t *testing.T) *safeBuf {
	t.Helper()
	buf := &safeBuf{}
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(buf, nil)))
	t.Cleanup(func() { slog.SetDefault(old) })
	return buf
}

func name(s string) dnsmessage.Name { return dnsmessage.MustNewName(s) }

func query(t *testing.T, id uint16, host string, typ dnsmessage.Type) []byte {
	t.Helper()
	m := dnsmessage.Message{Header: dnsmessage.Header{ID: id, RecursionDesired: true},
		Questions: []dnsmessage.Question{{Name: name(host), Type: typ, Class: dnsmessage.ClassINET}}}
	b, err := m.Pack()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// reply 는 CNAME 을 거쳐 A 레코드를 돌려주는 응답입니다.
func reply(t *testing.T, q []byte, id uint16, ttl uint32) []byte {
	t.Helper()
	var m dnsmessage.Message
	if err := m.Unpack(q); err != nil {
		t.Fatal(err)
	}
	m.Header = dnsmessage.Header{ID: id, Response: true, RecursionAvailable: true}
	m.Answers = []dnsmessage.Resource{
		{Header: dnsmessage.ResourceHeader{Name: m.Questions[0].Name, Type: dnsmessage.TypeCNAME, Class: dnsmessage.ClassINET, TTL: ttl},
			Body: &dnsmessage.CNAMEResource{CNAME: name("edge.cdn.test.")}},
		{Header: dnsmessage.ResourceHeader{Name: name("edge.cdn.test."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: ttl},
			Body: &dnsmessage.AResource{A: [4]byte{93, 184, 216, 34}}},
	}
	b, err := m.Pack()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// fakeUpstream 은 먼저 ID 가 틀린(위조) 응답을 보낸 뒤 올바른 응답을 보냅니다.
func fakeUpstream(t *testing.T) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	go func() {
		buf := make([]byte, 4096)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			q := bytes.Clone(buf[:n])
			id := uint16(q[0])<<8 | uint16(q[1])
			pc.WriteTo(reply(t, q, id+1, 300), from)
			pc.WriteTo(reply(t, q, id, 300), from)
		}
	}()
	return pc.LocalAddr().String()
}

func TestForwardLogAndMapping(t *testing.T) {
	logs := captureLogs(t)
	up := fakeUpstream(t)
	table := &Table{}
	s := &Server{Upstreams: func() []string { return []string{up} }, Table: table}
	pc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	go s.ServeUDP(pc)

	c, err := net.Dial("udp", pc.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	c.Write(query(t, 42, "WWW.Example.test.", dnsmessage.TypeA))
	buf := make([]byte, 4096)
	n, err := c.Read(buf)
	if err != nil {
		t.Fatal(err)
	}
	var m dnsmessage.Message
	if err := m.Unpack(buf[:n]); err != nil || m.Header.ID != 42 || len(m.Answers) != 2 {
		t.Fatalf("response %+v %v", m.Header, err)
	}

	client := netip.MustParseAddr("127.0.0.1")
	ip := netip.MustParseAddr("93.184.216.34")
	if got, ok := table.Lookup(client, ip); !ok || got != "www.example.test" {
		t.Fatalf("mapping %q %v (CNAME targets map to the queried name)", got, ok)
	}
	if _, ok := table.Lookup(netip.MustParseAddr("10.13.13.3"), ip); ok {
		t.Fatal("another peer must not see this peer's mapping")
	}
	deadline := time.Now().Add(2 * time.Second)
	for !strings.Contains(logs.String(), `"event":"query"`) && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	for _, want := range []string{`"name":"www.example.test"`, `"qtype":"A"`, `"rcode":"NOERROR"`,
		`"CNAME edge.cdn.test ttl=300"`, `"A 93.184.216.34 ttl=300"`, `"flow_id"`} {
		if !strings.Contains(logs.String(), want) {
			t.Errorf("log missing %s:\n%s", want, logs.String())
		}
	}
}

func TestTCPAndServfail(t *testing.T) {
	captureLogs(t)
	// 닫힌 포트뿐인 업스트림
	s := &Server{Upstreams: func() []string { return []string{"127.0.0.1:1"} }, Table: &Table{}}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go s.ServeTCP(ln)
	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(10 * time.Second))
	for _, id := range []uint16{1, 2} { // 같은 연결에서 여러 질의
		if err := writeFramed(c, query(t, id, "x.test.", dnsmessage.TypeAAAA)); err != nil {
			t.Fatal(err)
		}
		resp, err := readFramed(c)
		if err != nil && err != io.EOF {
			t.Fatal(err)
		}
		var m dnsmessage.Message
		if err := m.Unpack(resp); err != nil || m.Header.ID != id || m.Header.RCode != dnsmessage.RCodeServerFailure {
			t.Fatalf("%+v %v", m.Header, err)
		}
	}
	if s.handle(context.Background(), "udp", netip.MustParseAddrPort("127.0.0.1:5"), "x", []byte("junk")) != nil {
		t.Fatal("a malformed query must be dropped")
	}
}

func TestTableTTLAndBounds(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	tb := &Table{now: func() time.Time { return now }}
	client := netip.MustParseAddr("10.13.13.2")
	ip := netip.MustParseAddr("192.0.2.1")
	tb.Record(client, ip, "a.test", 60*time.Second)
	now = now.Add(59 * time.Second)
	if _, ok := tb.Lookup(client, ip); !ok {
		t.Fatal("expired early")
	}
	now = now.Add(2 * time.Second)
	if _, ok := tb.Lookup(client, ip); ok {
		t.Fatal("TTL not honoured")
	}
	tb.Record(client, ip, "zero.test", 0) // TTL 0 도 바로 뒤의 연결까지는 유지
	if _, ok := tb.Lookup(client, ip); !ok {
		t.Fatal("TTL 0 must survive the connection that follows")
	}
	for i := 0; i < maxPerPeer+100; i++ {
		tb.Record(client, netip.AddrFrom4([4]byte{198, 18, byte(i >> 8), byte(i)}), "x", time.Hour)
	}
	if n := len(tb.peers[client.String()]); n > maxPerPeer {
		t.Fatalf("table grew to %d", n)
	}
}

func FuzzDNSMessages(f *testing.F) {
	q := []byte{0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 1, 'a', 0, 0, 1, 0, 1}
	f.Add(q)
	f.Add([]byte{0, 1, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0, 1, 'a', 0, 0, 1, 0, 1, 0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 1, 2, 3, 4})
	f.Fuzz(func(t *testing.T, b []byte) {
		if pq, err := parseQuery(b); err == nil {
			servfail(pq)
			matches(pq, b)
		}
		parseResponse(b)
	})
}
