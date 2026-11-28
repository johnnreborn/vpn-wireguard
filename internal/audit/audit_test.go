package audit

import (
	"bytes"
	"log/slog"
	"net/netip"
	"strings"
	"testing"
)

// 감사 레코드에 "src" 가 있으면 그 터널 주소의 WireGuard 피어 이름이 "peer" 로 붙어야 합니다. 그래야
// 감사 로그만으로 어느 기기(사용자)의 트래픽인지 구분할 수 있습니다.
func TestPeerNameFromSrc(t *testing.T) {
	var buf bytes.Buffer
	prev := logger
	logger = slog.New(slog.NewJSONHandler(&buf, nil))
	t.Cleanup(func() { logger = prev; SetPeers(nil) })
	SetPeers(map[netip.Addr]Peer{
		netip.MustParseAddr("10.13.13.3"): {Name: "client2", PublicKey: "KEY2="},
		netip.MustParseAddr("fd00:13::3"): {Name: "client2", PublicKey: "KEY2="},
	})

	for _, c := range []struct{ src, want string }{
		{"10.13.13.3:51515", `"peer":"client2"`},
		{"[fd00:13::3]:443", `"peer":"client2","peer_key":"KEY2="`},
		{"[::ffff:10.13.13.3]:80", `"peer":"client2"`},
		{"10.13.13.99:1", ""},
	} {
		buf.Reset()
		Log("flow", "accepted", "src", c.src, "dst", "1.1.1.1:443")
		got := buf.String()
		if c.want != "" && !strings.Contains(got, c.want) {
			t.Errorf("src=%s: missing %s in %s", c.src, c.want, got)
		}
		if c.want == "" && strings.Contains(got, `"peer"`) {
			t.Errorf("src=%s: unexpected peer in %s", c.src, got)
		}
	}
	buf.Reset()
	Log("mysql", "quit", "dst", "1.1.1.1:3306")
	if strings.Contains(buf.String(), `"peer"`) {
		t.Errorf("a record without src got a peer: %s", buf.String())
	}
}
