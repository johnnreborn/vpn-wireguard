package portal

import (
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"vpnproxy/internal/audit"
)

func newPortal(t *testing.T) *Portal {
	t.Helper()
	audit.SetPeers(map[netip.Addr]audit.Peer{
		netip.MustParseAddr("10.13.13.2"): {Name: "peer1", PublicKey: "ADMINKEY="},
		netip.MustParseAddr("10.13.13.3"): {Name: "peer2", PublicKey: "USERKEY="},
	})
	t.Cleanup(func() { audit.SetPeers(nil) })
	return &Portal{
		Info: Info{CAPEM: []byte("-----BEGIN CERTIFICATE-----\n"), CADER: []byte{0x30, 0x82},
			CAFingerprint: "AA:BB", SSHFingerprint: "SHA256:abc", SSHMD5: "MD5:11:22"},
		Address: netip.MustParseAddr("10.13.13.1"), Password: "correct horse",
		AdminPeer: func(n string) bool { return n == "peer1" },
		Status: func() Status {
			return Status{Peers: []PeerStatus{{Name: "peer2", PublicKey: "USERKEY=", State: "<script>x</script>"}}}
		},
	}
}

func do(p *Portal, remote, host, path, user, pass string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodGet, "http://"+host+path, nil)
	r.RemoteAddr = remote
	if user != "" {
		r.SetBasicAuth(user, pass)
	}
	w := httptest.NewRecorder()
	p.Handler().ServeHTTP(w, r)
	return w
}

func TestGuideAndDownloads(t *testing.T) {
	p := newPortal(t)
	w := do(p, "10.13.13.3:1000", "10.13.13.1", "/", "", "")
	body := w.Body.String()
	for _, want := range []string{"Windows", "macOS", "iOS", "Android", "Linux", "SHA256:abc", "MD5:11:22",
		"/proxy-root-ca.crt", "/proxy-root-ca.cer", "AA:BB"} {
		if !strings.Contains(body, want) {
			t.Errorf("guide lacks %q", want)
		}
	}
	for path, ct := range map[string]string{"/proxy-root-ca.crt": "application/x-x509-ca-cert", "/proxy-root-ca.cer": "application/pkix-cert"} {
		w := do(p, "10.13.13.3:1000", "10.13.13.1", path, "", "")
		if w.Code != 200 || w.Header().Get("Content-Type") != ct || w.Body.Len() == 0 {
			t.Errorf("%s: %d %s", path, w.Code, w.Header().Get("Content-Type"))
		}
	}
	if w := do(p, "10.13.13.3:1000", "10.13.13.1", "/blocked", "", ""); w.Code != 200 {
		t.Errorf("/blocked %d", w.Code)
	}
	if w := do(p, "10.13.13.3:1000", "10.13.13.1", "/nope", "", ""); w.Code != 404 {
		t.Errorf("unknown path %d", w.Code)
	}
}

// 관리 화면은 관리자 피어에서, 인증한 뒤에만 열립니다(AC-16).
func TestAdminAccessControl(t *testing.T) {
	p := newPortal(t)
	cases := []struct {
		name, remote, host, user, pass string
		want                           int
	}{
		{"user peer with the right password", "10.13.13.3:1", "10.13.13.1", "admin", "correct horse", 403},
		{"unknown address", "172.28.0.9:1", "10.13.13.1", "admin", "correct horse", 403},
		{"admin peer without credentials", "10.13.13.2:1", "10.13.13.1", "", "", 401},
		{"admin peer wrong password", "10.13.13.2:1", "10.13.13.1", "admin", "nope", 401},
		{"admin peer wrong user", "10.13.13.2:1", "10.13.13.1", "root", "correct horse", 401},
		{"admin peer authenticated", "10.13.13.2:1", "10.13.13.1", "admin", "correct horse", 200},
		{"with port", "10.13.13.2:1", "10.13.13.1:80", "admin", "correct horse", 200},
		{"DNS rebinding host", "10.13.13.2:1", "evil.example", "admin", "correct horse", 403},
	}
	for _, c := range cases {
		if w := do(p, c.remote, c.host, "/admin/", c.user, c.pass); w.Code != c.want {
			t.Errorf("%s: %d want %d", c.name, w.Code, c.want)
		}
	}
	w := do(p, "10.13.13.2:1", "10.13.13.1", "/admin/", "admin", "correct horse")
	if !strings.Contains(w.Body.String(), "USERKEY=") || strings.Contains(w.Body.String(), "<script>x") {
		t.Errorf("content missing or not escaped:\n%s", w.Body.String())
	}
	if w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("X-Frame-Options") != "DENY" {
		t.Error("security headers")
	}
	// 비밀번호가 없으면 관리 화면은 닫힙니다.
	p.Password = ""
	if w := do(p, "10.13.13.2:1", "10.13.13.1", "/admin/", "admin", ""); w.Code != 401 {
		t.Errorf("empty password: %d", w.Code)
	}
}

func TestAdminLockout(t *testing.T) {
	p := newPortal(t)
	now := time.Unix(1000, 0)
	p.now = func() time.Time { return now }
	for i := 0; i < maxFailures; i++ {
		if w := do(p, "10.13.13.2:1", "10.13.13.1", "/admin/", "admin", "guess"); w.Code != 401 {
			t.Fatalf("attempt %d: %d", i, w.Code)
		}
	}
	if w := do(p, "10.13.13.2:9", "10.13.13.1", "/admin/", "admin", "correct horse"); w.Code != 429 {
		t.Fatalf("not locked: %d", w.Code)
	}
	now = now.Add(lockFor)
	if w := do(p, "10.13.13.2:1", "10.13.13.1", "/admin/", "admin", "correct horse"); w.Code != 200 {
		t.Fatalf("still locked: %d", w.Code)
	}
}
