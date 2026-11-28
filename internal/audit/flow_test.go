package audit

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func capture(t *testing.T) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	prev := logger
	logger = slog.New(NewHandler(&buf))
	t.Cleanup(func() { logger = prev; SetPeers(nil) })
	return &buf
}

func decode(t *testing.T, buf *bytes.Buffer) map[string]any {
	t.Helper()
	line := strings.TrimSpace(buf.String())
	// 같은 키가 두 번 나오면 로그 필터가 깨집니다.
	d := json.NewDecoder(strings.NewReader(line))
	seen := map[string]bool{}
	d.Token()
	for d.More() {
		k, _ := d.Token()
		if seen[k.(string)] {
			t.Fatalf("duplicate key %q in %s", k, line)
		}
		seen[k.(string)] = true
		var v any
		d.Decode(&v)
	}
	m := map[string]any{}
	if err := json.Unmarshal([]byte(line), &m); err != nil {
		t.Fatal(err)
	}
	buf.Reset()
	return m
}

// 흐름에 속한 레코드에는 공통 필드가 붙고, 핸들러가 넘긴 값은 덮어쓰지 않습니다.
func TestCommonFields(t *testing.T) {
	buf := capture(t)
	SetPeers(map[netip.Addr]Peer{netip.MustParseAddr("10.13.13.2"): {Name: "peer1", PublicKey: "PUB="}})
	start := time.Now()
	f := StartFlow("tcp", "10.13.13.2:5000", "93.184.216.34:443", start)
	defer f.End()
	f.Update(func(s *FlowSnapshot) {
		s.Host, s.HostSource, s.Action, s.RuleID = "example.com", "sni", "allow", "r1"
	})

	Log("mysql", "quit", "src", "10.13.13.2:5000", "user", "u")
	m := decode(t, buf)
	for k, want := range map[string]any{"proto": "mysql", "flow_id": f.Snapshot().ID, "peer": "peer1", "peer_key": "PUB=",
		"src": "10.13.13.2:5000", "dst": "93.184.216.34:443", "l4": "tcp", "host": "example.com", "host_source": "sni",
		"action": "allow", "rule_id": "r1"} {
		if m[k] != want {
			t.Errorf("%s=%v want %v (%v)", k, m[k], want, m)
		}
	}
	if _, ok := m["ts"]; !ok {
		t.Errorf("the timestamp key must be ts: %v", m)
	}

	// 자기 판정을 가진 레코드에는 흐름의 rule_id 를 섞지 않고, 넘긴 host 를 유지합니다.
	Log("http", "request", "src", "10.13.13.2:5000", "host", "other.test", "action", "monitor")
	m = decode(t, buf)
	if m["host"] != "other.test" || m["action"] != "monitor" || m["rule_id"] != nil || m["flow_id"] != f.Snapshot().ID {
		t.Errorf("%v", m)
	}

	// 같은 출발지라도 UDP(HTTP/3) 레코드는 TCP 흐름의 필드를 받지 않습니다.
	Log("http3", "request", "src", "10.13.13.2:5000")
	if m = decode(t, buf); m["flow_id"] != nil || m["l4"] != "udp" {
		t.Errorf("%v", m)
	}

	f.End()
	Log("tls", "late", "src", "10.13.13.2:5000")
	if m = decode(t, buf); m["flow_id"] != nil {
		t.Errorf("ended flow still attached: %v", m)
	}
}

func TestFlowID(t *testing.T) {
	capture(t)
	at := time.Unix(1, 2)
	a := FlowID("10.13.13.2:1", "1.1.1.1:443", "tcp", at)
	if a != FlowID("10.13.13.2:1", "1.1.1.1:443", "tcp", at) || len(a) != 16 {
		t.Fatal("not stable")
	}
	SetPeers(map[netip.Addr]Peer{netip.MustParseAddr("10.13.13.2"): {Name: "peer1", PublicKey: "A="}})
	withKey := FlowID("10.13.13.2:1", "1.1.1.1:443", "tcp", at)
	for _, other := range []string{a, FlowID("10.13.13.2:1", "1.1.1.1:443", "udp", at),
		FlowID("10.13.13.2:1", "1.1.1.1:443", "tcp", at.Add(1))} {
		if other == withKey {
			t.Fatal("peer key, L4 and start time must all be part of the id")
		}
	}
}

func TestRotationAndRetention(t *testing.T) {
	dir := t.TempDir()
	r, err := OpenRotatingFile(dir, RotateLimits{MaxSizeMB: 1, RetentionDays: 2, MaxFiles: 3}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	now := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
	r.now = func() time.Time { return now }
	r.opened = now
	line := append(bytes.Repeat([]byte("a"), 400<<10), '\n')
	rotated := func() []string {
		m, _ := filepath.Glob(filepath.Join(dir, "audit-*.log"))
		return m
	}
	for i := 0; i < 20; i++ {
		now = now.Add(time.Second)
		if _, err := r.Write(line); err != nil {
			t.Fatal(err)
		}
	}
	files := rotated()
	if len(files) != 3 {
		t.Fatalf("max_files not enforced: %v", files)
	}
	for _, f := range append(files, filepath.Join(dir, "audit.log")) {
		st, err := os.Stat(f)
		if err != nil || st.Size() > 1<<20 || st.Size()%int64(len(line)) != 0 {
			t.Fatalf("%s: size %v (records must not be split) %v", f, st.Size(), err)
		}
		if st.Mode().Perm()&0o007 != 0 {
			t.Fatalf("%s is world readable", f)
		}
	}
	// 하루가 지나면 크기와 관계없이 로테이션하고, 보존 기간이 지난 파일은 지웁니다.
	now = now.Add(72 * time.Hour)
	r.Write([]byte("x\n"))
	if files = rotated(); len(files) != 1 {
		t.Fatalf("retention: %v", files)
	}
}

func TestRecentOmitsContent(t *testing.T) {
	capture(t)
	Log("mysql", "query", "src", "10.0.0.1:1", "sql", "SELECT secret")
	e := Recent(1)[0]
	if e.Proto != "mysql" || e.Event != "query" || e.Src != "10.0.0.1:1" {
		t.Fatalf("%+v", e)
	}
}
