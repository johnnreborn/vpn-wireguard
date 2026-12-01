package quicproxy

import (
	"crypto/tls"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"vpnproxy/internal/config"
	"vpnproxy/internal/policy"
)

// authority 를 이 리스너 자신으로 정한 요청이 프록시 자신에게 다시 전달되는 루프를 막아야 합니다.
func TestIsSelf(t *testing.T) {
	for _, tc := range []struct {
		ap   string
		self bool
	}{
		{"127.0.0.1:8889", true},
		{"[::1]:8889", true},
		{"127.0.0.1:443", false},
		{"192.0.2.1:8889", false},
		{"93.184.216.34:443", false},
	} {
		if got := isSelf(netip.MustParseAddrPort(tc.ap), 8889); got != tc.self {
			t.Errorf("isSelf(%s)=%v, want %v", tc.ap, got, tc.self)
		}
	}
}

type syncBuf struct {
	mu  sync.Mutex
	buf strings.Builder
}

func (s *syncBuf) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.Write(p)
}

func (s *syncBuf) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.String()
}

// HTTP/3 경로는 TCP 경로와 같은 감사·정책 엔진을 써야 합니다. 헤더와 본문 샘플을 남기고, URL 의
// 자격증명을 가리고, 전달 헤더를 덧붙이지 않아야 합니다. 핸들러는 전송 계층과 무관하므로 QUIC 없이
// 평문 HTTP 로 구동합니다.
func TestHandlerAuditsLikeTCP(t *testing.T) {
	logs := &syncBuf{}
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(logs, nil)))
	t.Cleanup(func() { slog.SetDefault(old) })

	type seen struct {
		h     http.Header
		query string
	}
	got := make(chan seen, 1)
	up := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got <- seen{r.Header.Clone(), r.URL.RawQuery}
		w.Header().Set("Content-Type", "text/plain")
		io.WriteString(w, "h3 body")
	}))
	defer up.Close()

	cfg := &config.Config{QUICMode: "inspect", Rules: []config.Rule{{ID: "no-h3-host", Protocol: "tls",
		Match: config.Match{SNI: []string{"blocked.test"}}, Action: config.Action{Type: "deny", Message: "h3 host blocked"}}}}
	pol, err := policy.Compile(cfg)
	if err != nil {
		t.Fatal(err)
	}
	store := policy.NewStore(&policy.Snapshot{Cfg: cfg, Pol: pol})
	base := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}} // 테스트용 업스트림
	front := httptest.NewServer(newHandler(store, base))
	defer front.Close()

	req, _ := http.NewRequest("GET", front.URL+"/p?token=s3cret&a=1;b=2", nil)
	req.Host = up.Listener.Addr().String() // h3 의 :authority
	req.Header.Set("X-Client", "yes")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || string(body) != "h3 body" {
		t.Fatalf("status=%d body=%q", resp.StatusCode, body)
	}
	s := <-got
	if v := s.h.Get("X-Forwarded-For"); v != "" {
		t.Errorf("X-Forwarded-For injected: %q", v)
	}
	if s.query != "token=s3cret&a=1;b=2" {
		t.Errorf("query changed: %q", s.query)
	}
	// response-body 는 프록시가 업스트림 본문을 닫을 때 남으므로 클라이언트가 다 읽은 직후일 수 있습니다.
	deadline := time.Now().Add(3 * time.Second)
	for !strings.Contains(logs.String(), `"event":"response-body"`) && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	out := logs.String()
	for _, want := range []string{`"proto":"http3","event":"request","src":"127.0.0.1:`, `"reqHeaders":"`, `X-Client: yes`,
		`"path":"/p?token=<redacted>&a=1;b=2"`, `"proto":"http3","event":"response-body"`, `"sample":"h3 body"`} {
		if !strings.Contains(out, want) {
			t.Errorf("log missing %s", want)
		}
	}
	if strings.Contains(out, "s3cret") {
		t.Errorf("credential in the URL was logged:\n%s", out)
	}

	// 연결 레벨 ACL(SNI 규칙)은 authority 로 적용하고 HTML 차단 페이지로 응답합니다.
	req, _ = http.NewRequest("GET", front.URL+"/", nil)
	req.Host = "blocked.test"
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 403 || !strings.Contains(string(body), "h3 host blocked") || !strings.Contains(resp.Header.Get("Content-Type"), "text/html") {
		t.Fatalf("ACL block: status=%d type=%q body=%q", resp.StatusCode, resp.Header.Get("Content-Type"), body)
	}
}

func TestWithPort(t *testing.T) {
	for in, want := range map[string]string{
		"example.com": "example.com:443", "example.com:8443": "example.com:8443",
		"[2001:db8::1]": "[2001:db8::1]:443", "[2001:db8::1]:8443": "[2001:db8::1]:8443", "": "",
	} {
		if got := withPort(in, "443"); got != want {
			t.Errorf("withPort(%q)=%q want %q", in, got, want)
		}
	}
}
