package httpproxy

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/http2"

	"vpnproxy/internal/config"
	"vpnproxy/internal/policy"
	"vpnproxy/internal/policy/policytest"
	"vpnproxy/internal/tlsmitm"
)

// newStore 는 테스트 대상 핸들러를 위해 설정을 정책 Store 로 감쌉니다.
func newStore(t *testing.T, cfg *config.Config) *policy.Store {
	t.Helper()
	pol, err := policy.Compile(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return policy.NewStore(&policy.Snapshot{Cfg: cfg, Pol: pol})
}

func serveLoop(t *testing.T, ap netip.AddrPort, cfg *config.Config) string {
	t.Helper()
	store := newStore(t, cfg)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, e := ln.Accept()
			if e != nil {
				return
			}
			go Serve(c, Target{Dst: ap}, false, store)
		}
	}()
	return ln.Addr().String()
}

func TestServeModifyAndAltSvcStrip(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-VPN-Audit") != "req" {
			t.Errorf("request header modify not seen upstream: %q", r.Header.Get("X-VPN-Audit"))
		}
		w.Header().Set("Alt-Svc", `h3=":443"`)
		w.Header().Set("Content-Type", "text/plain")
		io.WriteString(w, "hello world")
	}))
	defer up.Close()

	cfg := &config.Config{QUICMode: "block_for_fallback", Modify: config.ModifyConfig{HTTP: []config.HTTPModify{{
		Host:                "*",
		SetRequestHeaders:   map[string]string{"X-VPN-Audit": "req"},
		SetResponseHeaders:  map[string]string{"X-VPN-Audit": "resp"},
		ResponseBodyReplace: []config.BodySub{{Search: "world", Replace: "MARS"}},
	}}}}
	addr := serveLoop(t, netip.MustParseAddrPort(up.Listener.Addr().String()), cfg)

	resp, err := (&http.Client{Timeout: 5 * time.Second}).Get("http://" + addr + "/")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.Header.Get("Alt-Svc") != "" {
		t.Errorf("Alt-Svc not stripped")
	}
	if resp.Header.Get("X-VPN-Audit") != "resp" {
		t.Errorf("response header modify not applied: %q", resp.Header.Get("X-VPN-Audit"))
	}
	if string(body) != "hello MARS" {
		t.Errorf("body not rewritten: %q", body)
	}
}

func TestServeBlockRule(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "should not reach")
	}))
	defer up.Close()
	cfg := policytest.Config(config.Rule{Protocol: "http", Match: config.Match{Host: policytest.L("*")},
		Action: config.Action{Type: "block_page", Status: 403}})
	addr := serveLoop(t, netip.MustParseAddrPort(up.Listener.Addr().String()), cfg)
	resp, err := (&http.Client{Timeout: 5 * time.Second}).Get("http://" + addr + "/")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 403 {
		t.Fatalf("status=%d", resp.StatusCode)
	}
}

func TestSSEStreaming(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		fl := w.(http.Flusher)
		for i := 0; i < 3; i++ {
			io.WriteString(w, "data: tick\n\n")
			fl.Flush()
			time.Sleep(10 * time.Millisecond)
		}
	}))
	defer up.Close()
	addr := serveLoop(t, netip.MustParseAddrPort(up.Listener.Addr().String()), &config.Config{})
	resp, err := (&http.Client{Timeout: 5 * time.Second}).Get("http://" + addr + "/")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if n := strings.Count(string(b), "data: tick"); n != 3 {
		t.Fatalf("SSE events=%d", n)
	}
}

func TestWebSocketTunnel(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
			w.WriteHeader(400)
			return
		}
		c, _, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		io.WriteString(c, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
		io.Copy(c, c)
		c.Close()
	}))
	defer up.Close()
	addr := serveLoop(t, netip.MustParseAddrPort(up.Listener.Addr().String()), &config.Config{})

	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	io.WriteString(c, "GET /ws HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n")
	br := bufio.NewReader(c)
	status, _ := br.ReadString('\n')
	if !strings.Contains(status, "101") {
		t.Fatalf("no 101: %q", status)
	}
	for {
		line, _ := br.ReadString('\n')
		if line == "\r\n" || line == "" {
			break
		}
	}
	io.WriteString(c, "PING")
	c.SetReadDeadline(time.Now().Add(2 * time.Second))
	b := make([]byte, 4)
	if _, err := io.ReadFull(br, b); err != nil || string(b) != "PING" {
		t.Fatalf("ws echo=%q err=%v", b, err)
	}
}

func h2cClient(addr string) *http.Client {
	return &http.Client{Timeout: 5 * time.Second, Transport: &http2.Transport{
		AllowHTTP: true,
		DialTLSContext: func(ctx context.Context, network, _ string, _ *tls.Config) (net.Conn, error) {
			return net.Dial(network, addr)
		},
	}}
}

// HTTP/1.1 만 이해하는 서버도 h2c 클라이언트 뒤에서 여전히 동작합니다.
func TestH2CFallsBackToHTTP1Upstream(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "upstream=%s", r.Proto)
	}))
	defer up.Close()
	addr := serveLoop(t, netip.MustParseAddrPort(up.Listener.Addr().String()), &config.Config{})
	resp, err := h2cClient(addr).Get("http://" + addr + "/")
	if err != nil {
		t.Fatalf("h2c get: %v", err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if resp.ProtoMajor != 2 || string(b) != "upstream=HTTP/1.1" {
		t.Fatalf("h2c proto=%d body=%q", resp.ProtoMajor, b)
	}
}

// h2cOnlyServer 는 평문 gRPC 처럼 HTTP/2 외에는 아무것에도 응답하지 않습니다.
func h2cOnlyServer(t *testing.T, h http.Handler) netip.AddrPort {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				(&http2.Server{}).ServeConn(c, &http2.ServeConnOpts{Handler: h})
			}()
		}
	}()
	return netip.MustParseAddrPort(ln.Addr().String())
}

func TestH2CStaysH2COnTheUpstream(t *testing.T) {
	ap := h2cOnlyServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		w.Header().Set("Trailer", "Grpc-Status")
		fmt.Fprintf(w, "upstream=%s body=%s", r.Proto, body)
		w.Header().Set("Grpc-Status", "0")
	}))
	addr := serveLoop(t, ap, &config.Config{})
	resp, err := h2cClient(addr).Post("http://"+addr+"/svc", "application/grpc", strings.NewReader("ping"))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if string(b) != "upstream=HTTP/2.0 body=ping" {
		t.Fatalf("body=%q", b)
	}
	if resp.Trailer.Get("Grpc-Status") != "0" {
		t.Fatalf("trailers lost: %v", resp.Trailer)
	}
}

// "Upgrade: h2c" 를 실어 온 요청은 그 자체로 HTTP/2 로 업스트림에 가야 하며, 업그레이드
// 헤더가 남아 있으면 안 됩니다.
func TestH2CUpgradeReachesH2COnlyUpstream(t *testing.T) {
	ap := h2cOnlyServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "upstream=%s upgrade=%q", r.Proto, r.Header.Get("Upgrade"))
	}))
	addr := serveLoop(t, ap, &config.Config{})
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	io.WriteString(c, "GET / HTTP/1.1\r\nHost: x\r\nConnection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMAAABkAAQCAAAAAAIAAAAA\r\n\r\n")
	br := bufio.NewReader(c)
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			t.Fatal(err)
		}
		if strings.HasPrefix(line, "HTTP/1.1") && !strings.Contains(line, "101") {
			t.Fatalf("status=%q", line)
		}
		if line == "\r\n" {
			break
		}
	}

	// 업그레이드 요청에 대한 응답은 스트림 1 로 도착합니다.
	io.WriteString(c, http2.ClientPreface)
	fr := http2.NewFramer(c, br)
	if err := fr.WriteSettings(); err != nil {
		t.Fatal(err)
	}
	var body bytes.Buffer
	for {
		f, err := fr.ReadFrame()
		if err != nil {
			t.Fatalf("read frame: %v (body so far %q)", err, body.String())
		}
		switch f := f.(type) {
		case *http2.SettingsFrame:
			if !f.IsAck() {
				_ = fr.WriteSettingsAck()
			}
		case *http2.DataFrame:
			if f.StreamID == 1 {
				body.Write(f.Data())
				if f.StreamEnded() {
					if body.String() != `upstream=HTTP/2.0 upgrade=""` {
						t.Fatalf("body=%q", body.String())
					}
					return
				}
			}
		case *http2.GoAwayFrame:
			t.Fatalf("goaway: %v", f.ErrCode)
		}
	}
}

// 아래 단언(assertion)을 위한 감사 로그 캡처.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.String()
}

func captureAudit(t *testing.T) *syncBuffer {
	t.Helper()
	rec := &syncBuffer{}
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(rec, nil)))
	t.Cleanup(func() { slog.SetDefault(old) })
	return rec
}

func waitLog(t *testing.T, rec *syncBuffer, want string) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if strings.Contains(rec.String(), want) {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("%q not in log:\n%s", want, rec.String())
}

// gzipServer 는 실제 서버처럼 요청받으면 압축합니다.
func gzipServer(t *testing.T, body string) *httptest.Server {
	t.Helper()
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		if !strings.Contains(r.Header.Get("Accept-Encoding"), "gzip") {
			io.WriteString(w, body)
			return
		}
		w.Header().Set("Content-Encoding", "gzip")
		gz := gzip.NewWriter(w)
		io.WriteString(gz, body)
		gz.Close()
	}))
	t.Cleanup(up.Close)
	return up
}

// 압축 본문은 원본 인코딩으로 전달하면서도, 변조 규칙과 감사는 평문을 봅니다(PRD §9.1).
func TestCompressedResponseIsModifiedAndLoggedAsPlaintext(t *testing.T) {
	logs := captureAudit(t)
	up := gzipServer(t, "<html>foo marker plaintext</html>")
	cfg := &config.Config{Modify: config.ModifyConfig{HTTP: []config.HTTPModify{{
		Host: "*", ResponseBodyReplace: []config.BodySub{{Search: "foo", Replace: "bar"}},
	}}}}
	addr := serveLoop(t, netip.MustParseAddrPort(up.Listener.Addr().String()), cfg)

	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	io.WriteString(c, "GET / HTTP/1.1\r\nHost: x\r\nAccept-Encoding: gzip, deflate, br, zstd\r\nConnection: close\r\n\r\n")
	resp, err := http.ReadResponse(bufio.NewReader(c), &http.Request{Method: "GET"})
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	if ce := resp.Header.Get("Content-Encoding"); ce != "gzip" {
		t.Fatalf("the original encoding must be kept: %q", ce)
	}
	if resp.ContentLength != int64(len(raw)) {
		t.Fatalf("Content-Length %d, body %d", resp.ContentLength, len(raw))
	}
	body, err := decodeAll("gzip", raw, modBodyCap)
	if err != nil || string(body) != "<html>bar marker plaintext</html>" {
		t.Fatalf("body=%q err=%v", body, err)
	}
	waitLog(t, logs, "bar marker plaintext")
}

// 요청과 무관하게 압축하는 서버는 손상 없이, 샘플링 없이 통과해야 합니다.
func TestForcedCompressionPassesThrough(t *testing.T) {
	logs := captureAudit(t)
	var enc bytes.Buffer
	gz := gzip.NewWriter(&enc)
	io.WriteString(gz, "secret")
	gz.Close()
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		w.Header().Set("Content-Encoding", "br")
		w.Write(enc.Bytes())
	}))
	defer up.Close()
	addr := serveLoop(t, netip.MustParseAddrPort(up.Listener.Addr().String()), &config.Config{})
	resp, err := (&http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{DisableCompression: true}}).Get("http://" + addr + "/")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if !bytes.Equal(b, enc.Bytes()) {
		t.Fatalf("body altered: %x", b)
	}
	waitLog(t, logs, `"event":"response-encoded"`)
}

func TestSSEContentIsLogged(t *testing.T) {
	logs := captureAudit(t)
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		io.WriteString(w, "data: sse-payload\n\n")
		w.(http.Flusher).Flush()
	}))
	defer up.Close()
	addr := serveLoop(t, netip.MustParseAddrPort(up.Listener.Addr().String()), &config.Config{})
	resp, err := (&http.Client{Timeout: 5 * time.Second}).Get("http://" + addr + "/")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	_, _ = io.ReadAll(resp.Body)
	waitLog(t, logs, `"event":"sse-data"`)
	waitLog(t, logs, "sse-payload")
}

func TestSSETapStopsAtLimit(t *testing.T) {
	logs := captureAudit(t)
	tap := newSSETap(io.NopCloser(strings.NewReader(strings.Repeat("x", sseSampleMax*2))), reqTag{proto: "http", src: "10.13.13.2:5000", host: "h", path: "/", dst: "d"})
	got, err := io.ReadAll(tap)
	if err != nil || len(got) != sseSampleMax*2 {
		t.Fatalf("relay must not be limited: %d %v", len(got), err)
	}
	if n := strings.Count(logs.String(), "x"); n > sseSampleMax+10 {
		t.Fatalf("logged %d bytes", n)
	}
}

func wsFrame(opcode byte, payload string, mask bool) []byte {
	b := []byte{0x80 | opcode}
	n := len(payload)
	switch {
	case n < 126:
		l := byte(n)
		if mask {
			l |= 0x80
		}
		b = append(b, l)
	default:
		l := byte(126)
		if mask {
			l |= 0x80
		}
		b = append(b, l, byte(n>>8), byte(n))
	}
	if !mask {
		return append(b, payload...)
	}
	key := []byte{1, 2, 3, 4}
	b = append(b, key...)
	for i := 0; i < n; i++ {
		b = append(b, payload[i]^key[i%4])
	}
	return b
}

func TestWebSocketFramesAreLoggedAndCompressionRemoved(t *testing.T) {
	logs := captureAudit(t)
	extensions := make(chan string, 1)
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		extensions <- r.Header.Get("Sec-WebSocket-Extensions")
		c, _, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		defer c.Close()
		io.WriteString(c, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
		c.Write(wsFrame(1, "from-server", false))
		io.Copy(io.Discard, c)
	}))
	defer up.Close()
	addr := serveLoop(t, netip.MustParseAddrPort(up.Listener.Addr().String()), &config.Config{})

	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	io.WriteString(c, "GET /ws HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZQ==\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Extensions: permessage-deflate\r\n\r\n")
	br := bufio.NewReader(c)
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			t.Fatal(err)
		}
		if line == "\r\n" {
			break
		}
	}
	if got := <-extensions; got != "" {
		t.Fatalf("extension offer reached the server: %q", got)
	}
	got := make([]byte, 13)
	if _, err := io.ReadFull(br, got); err != nil || !bytes.Contains(got, []byte("from-server")) {
		t.Fatalf("frame=%q err=%v", got, err)
	}
	c.Write(wsFrame(1, "from-client", true))
	waitLog(t, logs, `"event":"ws-frame"`)
	waitLog(t, logs, "from-server")
	waitLog(t, logs, "from-client") // 로그에는 마스크를 해제한 상태로 남음
}

func TestWSFrameLogParsesSplitAndLargeFrames(t *testing.T) {
	logs := captureAudit(t)
	l := &wsFrameLog{tag: reqTag{proto: "http", host: "h", path: "/", dst: "d"}, dir: "c2s"}
	frame := wsFrame(1, strings.Repeat("a", 300), true)
	for _, b := range frame { // 한 번에 한 바이트씩
		l.feed([]byte{b})
	}
	l.feed(wsFrame(2, "bin", false))
	l.feed(wsFrame(9, "ping", false))
	if n := strings.Count(logs.String(), `"event":"ws-frame"`); n != 2 {
		t.Fatalf("frames logged=%d: %s", n, logs.String())
	}
	if strings.Contains(logs.String(), "ping") || strings.Contains(logs.String(), "bin\"") {
		t.Fatalf("control/binary payload logged: %s", logs.String())
	}
	if n := strings.Count(logs.String(), "a"); n > wsSampleMax+20 {
		t.Fatalf("sample not bounded: %d", n)
	}

	// 엉뚱한 길이는 파싱을 멈출 뿐입니다.
	bad := &wsFrameLog{}
	bad.feed([]byte{0x81, 127, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 1, 2, 3})
	if !bad.stopped {
		t.Fatal("absurd length should stop the parser")
	}

	// 그리고 프레임 예산을 넘으면 로깅이 멈춥니다.
	many := &wsFrameLog{}
	for i := 0; i < wsMaxFrames+5; i++ {
		many.feed(wsFrame(1, "x", false))
	}
	if !many.stopped || many.frames != wsMaxFrames {
		t.Fatalf("frames=%d stopped=%v", many.frames, many.stopped)
	}
}

// startForwardProxy 는 고정된 echo 대상으로 터널링하는 CONNECT 프록시입니다.
func startForwardProxy(t *testing.T) netip.AddrPort {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				br := bufio.NewReader(c)
				req, err := http.ReadRequest(br)
				if err != nil || req.Method != "CONNECT" {
					io.WriteString(c, "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
					return
				}
				fmt.Fprintf(c, "HTTP/1.1 200 Connection established\r\nX-Saw-Auth: %s\r\n\r\n", req.Header.Get("Proxy-Authorization"))
				io.Copy(c, br) // EOF 까지 터널을 통해 echo
			}()
		}
	}()
	return netip.MustParseAddrPort(ln.Addr().String())
}

func TestConnectTunnelRelays(t *testing.T) {
	logs := captureAudit(t)
	addr := serveLoop(t, startForwardProxy(t), &config.Config{})
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	// 요청과 함께 파이프라인으로 들어온 터널 바이트가 유실되어서는 안 됩니다.
	io.WriteString(c, "CONNECT target.test:443 HTTP/1.1\r\nHost: target.test:443\r\nProxy-Authorization: Basic abc\r\n\r\nearly")
	br := bufio.NewReader(c)
	resp, err := http.ReadResponse(br, &http.Request{Method: "CONNECT"})
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != 200 || resp.Header.Get("X-Saw-Auth") != "Basic abc" {
		t.Fatalf("status=%d headers=%v", resp.StatusCode, resp.Header)
	}
	io.WriteString(c, "-late")
	_ = c.(*net.TCPConn).CloseWrite()
	got, err := io.ReadAll(br)
	if err != nil || string(got) != "early-late" {
		t.Fatalf("tunnel data=%q err=%v", got, err)
	}
	waitLog(t, logs, `"event":"connect-tunnel"`)
}

func TestConnectPolicyBlock(t *testing.T) {
	cfg := policytest.Config(config.Rule{Protocol: "http", Match: config.Match{Host: policytest.L("blocked.test")},
		Action: config.Action{Type: "deny", Message: "nope"}})
	addr := serveLoop(t, startForwardProxy(t), cfg)
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	io.WriteString(c, "CONNECT blocked.test:443 HTTP/1.1\r\nHost: blocked.test:443\r\n\r\n")
	resp, err := http.ReadResponse(bufio.NewReader(c), &http.Request{Method: "CONNECT"})
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != 403 {
		t.Fatalf("status=%d", resp.StatusCode)
	}
}

// 규칙은 업스트림이 차단된 경로로 취급할 표기 변형도 꿰뚫어 봐야 합니다.
func TestServeBlocksPathSpellings(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
	}))
	defer up.Close()
	cfg := policytest.Config(policytest.Deny("http", config.Match{Host: policytest.L("backend.test"), PathPrefix: "/admin"}))
	addr := serveLoop(t, netip.MustParseAddrPort(up.Listener.Addr().String()), cfg)
	for _, tc := range []struct{ path, host string }{
		{"/admin", "backend.test"},
		{"/%61dmin", "backend.test"},
		{"//admin", "backend.test"},
		{"/x/../admin", "backend.test"},
		{"/admin", "backend.test."},
		{"/admin", "BACKEND.TEST"},
	} {
		c, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		_ = c.SetDeadline(time.Now().Add(5 * time.Second))
		fmt.Fprintf(c, "GET %s HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", tc.path, tc.host)
		resp, err := http.ReadResponse(bufio.NewReader(c), &http.Request{Method: "GET"})
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		c.Close()
		if resp.StatusCode != 403 {
			t.Errorf("%s host=%s: status=%d", tc.path, tc.host, resp.StatusCode)
		}
	}
}

func TestServeSniffedDropsLeadingNewlines(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "ok")
	}))
	defer up.Close()
	ap := netip.MustParseAddrPort(up.Listener.Addr().String())
	store := newStore(t, &config.Config{})
	cli, srv := net.Pipe()
	defer cli.Close()
	msg := "\r\nGET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"
	go func() { cli.Write([]byte(msg)) }()
	head := make([]byte, 2)
	if _, err := io.ReadFull(srv, head); err != nil {
		t.Fatal(err)
	}
	go ServeSniffed(prefixed(srv, head), head, Target{Dst: ap}, store)
	resp, err := http.ReadResponse(bufio.NewReader(cli), &http.Request{Method: "GET"})
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("status=%d", resp.StatusCode)
	}
}

// prefixed 는 디스패처의 스니핑된 conn 처럼, c 에서 읽기 전에 head 를 먼저 재생(replay)합니다.
func prefixed(c net.Conn, head []byte) net.Conn {
	return &replayConn{Conn: c, r: io.MultiReader(bytes.NewReader(head), c)}
}

type replayConn struct {
	net.Conn
	r io.Reader
}

func (c *replayConn) Read(p []byte) (int, error) { return c.r.Read(p) }

// --- TLS ---------------------------------------------------------------------

type tlsHarness struct {
	addr string
	ca   *tlsmitm.CA
	pool *x509.CertPool
}

// startTLSProxy 는 주어진 대상으로 모든 연결에 HandleTLS 를 실행합니다.
func startTLSProxy(t *testing.T, ap netip.AddrPort, cfg *config.Config) *tlsHarness {
	t.Helper()
	cfg.UpstreamInsecure = true
	store := newStore(t, cfg)
	ca, err := tlsmitm.LoadOrCreate(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	pem, err := os.ReadFile(ca.CertPath())
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(pem)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go HandleTLS(c, ap, ca, store)
		}
	}()
	return &tlsHarness{addr: ln.Addr().String(), ca: ca, pool: pool}
}

// upstreamTLS 는 일회용 CA 가 발급한 인증서를 사용하는 TLS 서버를 시작하고, 모든
// 연결에서 app 을 실행합니다.
func upstreamTLS(t *testing.T, protos []string, app func(*tls.Conn)) netip.AddrPort {
	t.Helper()
	ca, err := tlsmitm.LoadOrCreate(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	cert, err := ca.CertFor("upstream.test")
	if err != nil {
		t.Fatal(err)
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{*cert}, NextProtos: protos})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				tc := c.(*tls.Conn)
				if tc.Handshake() == nil {
					app(tc)
				}
			}()
		}
	}()
	return netip.MustParseAddrPort(ln.Addr().String())
}

func (h *tlsHarness) dial(t *testing.T, protos ...string) *tls.Conn {
	t.Helper()
	c, err := tls.Dial("tcp", h.addr, &tls.Config{ServerName: "svc.test", RootCAs: h.pool, NextProtos: protos})
	if err != nil {
		t.Fatalf("client handshake: %v", err)
	}
	t.Cleanup(func() { c.Close() })
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	return c
}

// IMAPS, SMTPS 같은 프로토콜: 서버가 핸드셰이크 뒤에 먼저 인사하고, 클라이언트는 그
// 전까지 아무것도 보내지 않습니다. 예전에는 클라이언트 바이트를 기다리다가 영원히
// 교착되었습니다.
func TestServerFirstTLSDoesNotHang(t *testing.T) {
	ap := upstreamTLS(t, nil, func(c *tls.Conn) {
		io.WriteString(c, "* OK IMAP ready\r\n")
		s := bufio.NewScanner(c)
		for s.Scan() {
			io.WriteString(c, "echo "+s.Text()+"\r\n")
		}
	})
	h := startTLSProxy(t, ap, &config.Config{Detection: config.DetectionConfig{SniffTimeoutMs: 50}})
	c := h.dial(t)
	br := bufio.NewReader(c)
	line, err := br.ReadString('\n')
	if err != nil || line != "* OK IMAP ready\r\n" {
		t.Fatalf("banner=%q err=%v", line, err)
	}
	io.WriteString(c, "A1 NOOP\n")
	if line, err := br.ReadString('\n'); err != nil || line != "echo A1 NOOP\r\n" {
		t.Fatalf("reply=%q err=%v", line, err)
	}
}

// 애플리케이션 전용 ALPN 은 서버에 도달해야 하고, 클라이언트는 서버의 실제 답을
// 받아야 합니다. 예전에는 http/1.1 로 응답해서 핸드셰이크가 중단되었습니다.
func TestNonHTTPALPNIsMirrored(t *testing.T) {
	ap := upstreamTLS(t, []string{"mqtt"}, func(c *tls.Conn) {
		if c.ConnectionState().NegotiatedProtocol != "mqtt" {
			io.WriteString(c, "wrong-alpn\n")
			return
		}
		s := bufio.NewScanner(c)
		for s.Scan() {
			io.WriteString(c, "mqtt-echo "+s.Text()+"\n")
		}
	})
	h := startTLSProxy(t, ap, &config.Config{})
	c := h.dial(t, "mqtt")
	if np := c.ConnectionState().NegotiatedProtocol; np != "mqtt" {
		t.Fatalf("negotiated %q", np)
	}
	io.WriteString(c, "hello\n")
	line, err := bufio.NewReader(c).ReadString('\n')
	if err != nil || line != "mqtt-echo hello\n" {
		t.Fatalf("reply=%q err=%v", line, err)
	}
}

func TestNonHTTPALPNServerWithoutALPN(t *testing.T) {
	ap := upstreamTLS(t, nil, func(c *tls.Conn) {
		io.WriteString(c, "ok\n")
	})
	h := startTLSProxy(t, ap, &config.Config{Detection: config.DetectionConfig{SniffTimeoutMs: 50}})
	c := h.dial(t, "custom-proto")
	if np := c.ConnectionState().NegotiatedProtocol; np != "" {
		t.Fatalf("negotiated %q", np)
	}
	line, err := bufio.NewReader(c).ReadString('\n')
	if err != nil || line != "ok\n" {
		t.Fatalf("reply=%q err=%v", line, err)
	}
}

// 애플리케이션 전용 ALPN 뒤의 HTTP 도 여전히 HTTP 입니다: 우회는 없습니다.
func TestHTTPBehindCustomALPNIsInterpreted(t *testing.T) {
	ap := upstreamTLS(t, nil, func(c *tls.Conn) { io.Copy(io.Discard, c) })
	cfg := policytest.Config(policytest.Deny("http", config.Match{Host: policytest.L("*"), PathPrefix: "/admin"}))
	h := startTLSProxy(t, ap, cfg)
	c := h.dial(t, "custom-proto")
	io.WriteString(c, "GET /admin HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
	resp, err := http.ReadResponse(bufio.NewReader(c), &http.Request{Method: "GET"})
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 403 {
		t.Fatalf("status=%d", resp.StatusCode)
	}
}

func TestClientFirstOpaqueTLSObserved(t *testing.T) {
	logs := captureAudit(t)
	ap := upstreamTLS(t, nil, func(c *tls.Conn) {
		s := bufio.NewScanner(c)
		for s.Scan() {
			io.WriteString(c, "tls-echo "+s.Text()+"\n")
		}
	})
	h := startTLSProxy(t, ap, &config.Config{})
	c := h.dial(t)
	io.WriteString(c, "observe-me\n")
	line, err := bufio.NewReader(c).ReadString('\n')
	if err != nil || line != "tls-echo observe-me\n" {
		t.Fatalf("reply=%q err=%v", line, err)
	}
	c.Close() // 짧은 샘플은 연결이 끝날 때 기록됩니다
	waitLog(t, logs, "observe-me")
}

// 스니핑 시간보다 오래 아무 말도 하지 않다가 HTTP 를 보내는 클라이언트도 여전히
// 해석되어야 합니다. 그렇지 않으면 기다리는 것만으로 정책을 우회할 수 있습니다.
func TestSlowHTTPOverTLSIsStillInterpreted(t *testing.T) {
	ap := upstreamTLS(t, nil, func(c *tls.Conn) { io.Copy(io.Discard, c) })
	cfg := policytest.Config(policytest.Deny("http", config.Match{Host: policytest.L("*"), PathPrefix: "/admin"}))
	cfg.Detection = config.DetectionConfig{SniffTimeoutMs: 30}
	h := startTLSProxy(t, ap, cfg)
	c := h.dial(t)
	time.Sleep(150 * time.Millisecond)
	io.WriteString(c, "GET /admin HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
	resp, err := http.ReadResponse(bufio.NewReader(c), &http.Request{Method: "GET"})
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 403 {
		t.Fatalf("status=%d", resp.StatusCode)
	}
}

// WebDAV 와 고정된 목록에 없는 그 밖의 메서드도 HTTP 입니다.
func TestUnlistedMethodOverTLSIsInterpreted(t *testing.T) {
	ap := upstreamTLS(t, nil, func(c *tls.Conn) { io.Copy(io.Discard, c) })
	cfg := policytest.Config(policytest.Deny("http", config.Match{Host: policytest.L("*"), Method: policytest.L("PROPFIND")}))
	h := startTLSProxy(t, ap, cfg)
	c := h.dial(t)
	io.WriteString(c, "PROPFIND / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
	resp, err := http.ReadResponse(bufio.NewReader(c), &http.Request{Method: "PROPFIND"})
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 403 {
		t.Fatalf("status=%d", resp.StatusCode)
	}
}

// HTTP 규칙은 Host 기준입니다. SNI 와 Host 가 다르면 경고를 남기고, 옵션을 켜면 차단합니다(PRD §6.3).
func TestHTTPRulesFollowHostAndDomainFrontingIsFlagged(t *testing.T) {
	ap := upstreamTLS(t, nil, func(c *tls.Conn) {
		br := bufio.NewReader(c)
		if _, err := http.ReadRequest(br); err == nil {
			io.WriteString(c, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
		}
	})
	get := func(h *tlsHarness, host string) int {
		c := h.dial(t) // SNI 는 svc.test
		io.WriteString(c, "GET / HTTP/1.1\r\nHost: "+host+"\r\nConnection: close\r\n\r\n")
		resp, err := http.ReadResponse(bufio.NewReader(c), &http.Request{Method: "GET"})
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		return resp.StatusCode
	}
	rules := func() *config.Config {
		return policytest.Config(
			policytest.Deny("http", config.Match{Host: policytest.L("svc.test")}),
			policytest.Deny("http", config.Match{Host: policytest.L("blocked.test")}))
	}

	logs := captureAudit(t)
	h := startTLSProxy(t, ap, rules())
	if got := get(h, "innocent.test"); got != 200 {
		t.Fatalf("a rule for the SNI must not apply to another Host: %d", got)
	}
	waitLog(t, logs, `"event":"domain-fronting"`)
	waitLog(t, logs, `"sni":"svc.test"`)
	if got := get(h, "blocked.test"); got != 403 {
		t.Fatalf("the Host rule must apply: %d", got)
	}
	// 같은 이름(대소문자·끝의 점·포트만 다름)과 IP 리터럴 Host 는 불일치가 아닙니다.
	before := strings.Count(logs.String(), `"event":"domain-fronting"`)
	for _, host := range []string{"SVC.test.:443", "192.0.2.1"} {
		get(h, host)
	}
	if after := strings.Count(logs.String(), `"event":"domain-fronting"`); after != before {
		t.Fatalf("false domain-fronting warning:\n%s", logs.String())
	}

	cfg := rules()
	cfg.HTTP.BlockDomainFronting = true
	h = startTLSProxy(t, ap, cfg)
	if got := get(h, "innocent.test"); got != 403 {
		t.Fatalf("block_domain_fronting: %d", got)
	}
	waitLog(t, logs, `"rule_id":"builtin:domain-fronting"`)
}

func TestWriteBlockedTLS(t *testing.T) {
	ca, err := tlsmitm.LoadOrCreate(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	pem, err := os.ReadFile(ca.CertPath())
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(pem)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	dst := netip.MustParseAddrPort("192.0.2.1:443")
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go WriteBlockedTLS(c, dst, ca, "blocked host")
		}
	}()

	// HTTP/1.1 클라이언트.
	c1 := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{
		DialContext:     func(ctx context.Context, n, _ string) (net.Conn, error) { return net.Dial(n, ln.Addr().String()) },
		TLSClientConfig: &tls.Config{RootCAs: pool},
	}}
	resp, err := c1.Get("https://svc.test/")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 403 || !strings.Contains(string(b), "blocked host") {
		t.Fatalf("h1: status=%d body=%q", resp.StatusCode, b)
	}

	// HTTP/2 만 쓰는(gRPC 방식) 클라이언트는 실제 HTTP/2 응답을 받습니다.
	c2 := &http.Client{Timeout: 5 * time.Second, Transport: &http2.Transport{
		DialTLSContext: func(ctx context.Context, n, _ string, cfg *tls.Config) (net.Conn, error) {
			return tls.Dial(n, ln.Addr().String(), cfg)
		},
		TLSClientConfig: &tls.Config{RootCAs: pool},
	}}
	resp, err = c2.Get("https://svc.test/")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 403 || resp.ProtoMajor != 2 {
		t.Fatalf("h2: status=%d proto=%d", resp.StatusCode, resp.ProtoMajor)
	}
}

func TestWriteBlockedConn(t *testing.T) {
	cli, srv := net.Pipe()
	go WriteBlockedConn(srv, "nope")
	resp, err := http.ReadResponse(bufio.NewReader(cli), &http.Request{Method: "GET"})
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != 403 {
		t.Fatalf("status=%d", resp.StatusCode)
	}
	b, _ := io.ReadAll(resp.Body)
	if !strings.Contains(string(b), "nope") {
		t.Fatalf("missing msg: %q", b)
	}
	cli.Close()
}

// 정책 리로드는 이미 열려 있는 연결에도 적용되어야 합니다. 브라우저와 DB 도구는 연결을
// 유지하며, 호스트를 차단한 운영자는 재접속을 기다리지 않고 바로 효과가 나기를
// 기대합니다.
func TestPolicyReloadAppliesToOpenConnection(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "upstream")
	}))
	defer up.Close()
	ap := netip.MustParseAddrPort(up.Listener.Addr().String())

	allow := newStore(t, &config.Config{})
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, e := ln.Accept()
			if e != nil {
				return
			}
			go Serve(c, Target{Dst: ap}, false, allow)
		}
	}()

	// 두 요청 모두에 keep-alive 연결 하나를 재사용합니다.
	tr := &http.Transport{}
	defer tr.CloseIdleConnections()
	client := &http.Client{Timeout: 5 * time.Second, Transport: tr}

	r1, err := client.Get("http://" + ln.Addr().String() + "/x")
	if err != nil {
		t.Fatal(err)
	}
	r1.Body.Close()
	if r1.StatusCode != 200 {
		t.Fatalf("before reload: status=%d", r1.StatusCode)
	}

	// 핸들러가 읽는 것과 같은 store 에 차단 정책을 바꿔 넣습니다.
	blockCfg := policytest.Config(policytest.Deny("http", config.Match{Host: policytest.L("*")}))
	blockPol, err := policy.Compile(blockCfg)
	if err != nil {
		t.Fatal(err)
	}
	allow.Store(&policy.Snapshot{Cfg: blockCfg, Pol: blockPol})

	r2, err := client.Get("http://" + ln.Addr().String() + "/x")
	if err != nil {
		t.Fatal(err)
	}
	r2.Body.Close()
	if r2.StatusCode != 403 {
		t.Fatalf("after reload on the SAME connection: status=%d (want 403)", r2.StatusCode)
	}
}

func TestRedactCreds(t *testing.T) {
	cases := map[string]string{
		"username=alice&password=hunter2":   "username=alice&password=<redacted>",
		`{"user":"a","password":"hunter2"}`: `{"user":"a","password":"<redacted>"}`,
		"/cb?access_token=abc&state=ok":     "/cb?access_token=<redacted>&state=ok",
		"q=password":                        "q=password", // 필드 이름 'q' 는 민감하지 않음
		"api_key=XYZ":                       "api_key=<redacted>",
		`{"client_secret" : "s3cr3t"}`:      `{"client_secret" : "<redacted>"}`,
		"nothing to see":                    "nothing to see",
	}
	for in, want := range cases {
		if got := redactCreds(in); got != want {
			t.Errorf("redactCreds(%q)=%q want %q", in, got, want)
		}
	}
}

// 규칙이 있는 SSE 본문은 버퍼링하지 않고 즉시 변환해서 플러시해야 합니다.
func TestSSEBodyTamperedAndStreamed(t *testing.T) {
	logs := captureAudit(t)
	release := make(chan struct{})
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		fl := w.(http.Flusher)
		io.WriteString(w, "data: secret-1\n\n")
		fl.Flush()
		<-release // 스트림을 열어 둡니다. 버퍼링하는 프록시라면 여기서 클라이언트가 막힙니다
		io.WriteString(w, "data: secret-2\n\n")
		fl.Flush()
	}))
	defer up.Close()
	cfg := &config.Config{Modify: config.ModifyConfig{HTTP: []config.HTTPModify{{
		Host: "*", ResponseBodyReplace: []config.BodySub{{Search: "secret", Replace: "MASKED"}},
	}}}}
	addr := serveLoop(t, netip.MustParseAddrPort(up.Listener.Addr().String()), cfg)

	resp, err := (&http.Client{Timeout: 5 * time.Second}).Get("http://" + addr + "/")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	br := bufio.NewReader(resp.Body)
	line, err := br.ReadString('\n')
	if err != nil || line != "data: MASKED-1\n" {
		close(release)
		t.Fatalf("first SSE line=%q err=%v (buffered or not tampered?)", line, err)
	}
	close(release)
	rest, _ := io.ReadAll(br)
	if !strings.Contains(string(rest), "MASKED-2") {
		t.Fatalf("second event not tampered: %q", rest)
	}
	waitLog(t, logs, `"event":"sse-data"`)
}

// 검색어가 두 번의 네트워크 읽기에 걸쳐 쪼개진 리터럴 규칙도 여전히 매치되어야 합니다.
func TestStreamReplacerAcrossChunkBoundary(t *testing.T) {
	pr, pw := io.Pipe()
	sr := newStreamReplacer(pr, [][2][]byte{{[]byte("secret"), []byte("MASKED")}}, "response-body", reqTag{proto: "http", src: "10.13.13.2:5000", host: "h", path: "/", dst: "d"})
	go func() {
		pw.Write([]byte("abc sec"))
		pw.Write([]byte("ret xyz"))
		pw.Close()
	}()
	got, err := io.ReadAll(sr)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "abc MASKED xyz" {
		t.Fatalf("got %q", got)
	}
}

// HEAD 응답의 Content-Length 는 GET 본문을 설명합니다. 본문 규칙이 (없는) 본문을 읽어서
// 이를 0 으로 초기화해서는 안 됩니다.
func TestHeadResponseContentLengthPreserved(t *testing.T) {
	const body = "<html>foo marker plain-response</html>" // 38 바이트
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.Header().Set("Content-Length", strconv.Itoa(len(body)))
		if r.Method != http.MethodHead {
			io.WriteString(w, body)
		}
	}))
	defer up.Close()
	cfg := &config.Config{Modify: config.ModifyConfig{HTTP: []config.HTTPModify{{
		Host: "*", ResponseBodyReplace: []config.BodySub{{Search: "foo", Replace: "bar"}},
	}}}}
	addr := serveLoop(t, netip.MustParseAddrPort(up.Listener.Addr().String()), cfg)

	req, _ := http.NewRequest("HEAD", "http://"+addr+"/", nil)
	resp, err := (&http.Client{Timeout: 5 * time.Second}).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.Header.Get("Content-Length") != strconv.Itoa(len(body)) {
		t.Fatalf("HEAD Content-Length=%q want %d", resp.Header.Get("Content-Length"), len(body))
	}
}

func TestCredentialsRedactedInRequestLog(t *testing.T) {
	logs := captureAudit(t)
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, r.Body)
		io.WriteString(w, "ok")
	}))
	defer up.Close()
	addr := serveLoop(t, netip.MustParseAddrPort(up.Listener.Addr().String()), &config.Config{})

	req, _ := http.NewRequest("POST", "http://"+addr+"/login?access_token=QUERYSECRET",
		strings.NewReader("username=alice&password=BODYSECRET"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("X-Api-Key", "HEADERSECRET")
	resp, err := (&http.Client{Timeout: 5 * time.Second}).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	waitLog(t, logs, `"event":"request"`)
	for _, leak := range []string{"QUERYSECRET", "BODYSECRET", "HEADERSECRET"} {
		if strings.Contains(logs.String(), leak) {
			t.Errorf("credential %q leaked into the audit log", leak)
		}
	}
	if !strings.Contains(logs.String(), "<redacted>") {
		t.Fatalf("nothing was redacted:\n%s", logs.String())
	}
}
