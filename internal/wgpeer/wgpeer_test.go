package wgpeer

import (
	"bufio"
	"encoding/base64"
	"encoding/hex"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

func open(t *testing.T, dir, legacy string) *Store {
	t.Helper()
	s, err := Open(filepath.Join(dir, "peers.json"), legacy)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// wg pubkey 와 같은 값이어야 합니다(RFC 7748 §6.1 의 시험 벡터).
func TestPublicKeyVector(t *testing.T) {
	priv, _ := hex.DecodeString("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
	want, _ := hex.DecodeString("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")
	got, err := PublicKey(base64.StdEncoding.EncodeToString(priv))
	if err != nil || got != base64.StdEncoding.EncodeToString(want) {
		t.Fatalf("got %s %v", got, err)
	}
}

func TestProvisioningIsIdempotentAndAdditive(t *testing.T) {
	dir := t.TempDir()
	s := open(t, dir, "")
	added, err := s.Ensure(1)
	if err != nil || len(added) != 1 || added[0].Name != "peer1" {
		t.Fatalf("added=%v err=%v", added, err)
	}
	first := s.Snapshot()
	p1 := first.Peers[0]
	if p1.Addr4().String() != "10.13.13.2" || p1.Addr6().String() != "fd00:13::2" {
		t.Fatalf("peer1 addresses %s %s", p1.Addr4(), p1.Addr6())
	}
	if p1.PresharedKey == "" || p1.PrivateKey == "" || first.ServerPublicKey() == "" {
		t.Fatal("missing keys")
	}

	// 재실행(프로세스 재시작)해도 값이 유지되고, PEERS 를 늘리면 새 피어만 추가합니다.
	s = open(t, dir, "")
	added, err = s.Ensure(3)
	if err != nil || len(added) != 2 {
		t.Fatalf("added=%v err=%v", added, err)
	}
	st := s.Snapshot()
	if st.ServerPrivateKey != first.ServerPrivateKey || st.Peers[0] != p1 {
		t.Fatal("existing keys changed")
	}
	if st.Peers[2].Addr4().String() != "10.13.13.4" || st.Peers[2].Addr6().String() != "fd00:13::4" {
		t.Fatalf("peer3 address %s %s", st.Peers[2].Addr4(), st.Peers[2].Addr6())
	}
	if st.Peers[1].PresharedKey == st.Peers[2].PresharedKey {
		t.Fatal("every peer needs its own preshared key")
	}
	// PEERS 를 줄여 다시 실행해도 기존 피어를 지우지 않습니다.
	if added, _ = s.Ensure(1); len(added) != 0 || len(s.Snapshot().Active()) != 3 {
		t.Fatal("lowering PEERS removed peers")
	}
	info, err := os.Stat(filepath.Join(dir, "peers.json"))
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("state file mode %v %v", info.Mode(), err)
	}
	if _, err := s.Ensure(MaxPeers + 1); err == nil {
		t.Fatal("too many peers accepted")
	}
}

func TestRevokeAndReissue(t *testing.T) {
	s := open(t, t.TempDir(), "")
	if _, err := s.Ensure(2); err != nil {
		t.Fatal(err)
	}
	old, _ := s.Snapshot().ByName("peer2")
	if _, err := s.Revoke("peer2"); err != nil {
		t.Fatal(err)
	}
	p, _ := s.Snapshot().ByName("peer2")
	if !p.Revoked || p.PrivateKey != "" || p.PresharedKey != "" || p.PublicKey != old.PublicKey {
		t.Fatalf("revoked peer %+v", p)
	}
	if _, err := s.Revoke("peer2"); err == nil {
		t.Fatal("revoking twice accepted")
	}
	if _, err := s.Revoke("peer9"); err == nil {
		t.Fatal("unknown peer accepted")
	}
	// run.sh 를 PEERS=2 로 다시 실행해도 폐기한 피어는 되살아나지 않습니다.
	if added, _ := s.Ensure(2); len(added) != 0 || len(s.Snapshot().Active()) != 1 {
		t.Fatal("Ensure revived a revoked peer")
	}
	fresh, err := s.Reissue("peer2")
	if err != nil {
		t.Fatal(err)
	}
	if fresh.Revoked || fresh.PublicKey == old.PublicKey || fresh.PrivateKey == old.PrivateKey ||
		fresh.PresharedKey == old.PresharedKey || fresh.Addr4() != old.Addr4() {
		t.Fatalf("reissue must create new keys at the same address: %+v", fresh)
	}
}

// 예전 배치의 서버 키와 피어 키를 이어받아 신원과 주소를 유지합니다.
func TestLegacyKeysAreAdopted(t *testing.T) {
	legacy := t.TempDir()
	keys := map[string]string{}
	for _, f := range []string{"server.key", "client.key", "client2.key"} {
		k, err := newPrivateKey()
		if err != nil {
			t.Fatal(err)
		}
		keys[f] = k
		os.WriteFile(filepath.Join(legacy, f), []byte(k+"\n"), 0o600)
	}
	s := open(t, t.TempDir(), legacy)
	if _, err := s.Ensure(3); err != nil {
		t.Fatal(err)
	}
	st := s.Snapshot()
	if st.ServerPrivateKey != keys["server.key"] || st.Peers[0].PrivateKey != keys["client.key"] ||
		st.Peers[1].PrivateKey != keys["client2.key"] || st.Peers[2].PrivateKey == "" {
		t.Fatal("legacy keys not adopted")
	}
}

func TestCorruptStateIsRejected(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "peers.json"), []byte("{"), 0o600)
	if _, err := Open(filepath.Join(dir, "peers.json"), ""); err == nil {
		t.Fatal("a corrupt state file must not be replaced with new keys")
	}
}

func TestSettingsValidation(t *testing.T) {
	s := open(t, t.TempDir(), "")
	for _, bad := range []Settings{
		{MTU: 1279}, {MTU: 70000}, {Endpoint: "a b"}, {Endpoint: "host:51820"},
		{Endpoint: "x\nPostUp = rm -rf /"}, {HostAddrs: []string{"nope"}},
	} {
		if err := s.SetSettings(bad); err == nil {
			t.Errorf("accepted %+v", bad)
		}
	}
	for _, ok := range []Settings{{}, {MTU: 1380, Endpoint: "vpn.example.com"}, {Endpoint: "2001:db8::1"},
		{Endpoint: "[2001:db8::1]"}, {Endpoint: "203.0.113.5", HostAddrs: []string{"10.0.0.1", "fe80::1"}}} {
		if err := s.SetSettings(ok); err != nil {
			t.Errorf("rejected %+v: %v", ok, err)
		}
	}
	if err := s.SetSettings(Settings{}); err != nil || s.Snapshot().Settings.MTU != DefaultMTU {
		t.Fatal("default MTU")
	}
}

func TestClientConfig(t *testing.T) {
	s := open(t, t.TempDir(), "")
	s.Ensure(1)
	s.SetSettings(Settings{Endpoint: "2001:db8::1", MTU: 1380})
	st := s.Snapshot()
	p := st.Peers[0]
	conf := ClientConfig(st, p, 51999)
	for _, want := range []string{
		"PrivateKey = " + p.PrivateKey, "Address = 10.13.13.2/32, fd00:13::2/128", "DNS = 10.13.13.1\n",
		"MTU = 1380", "PublicKey = " + st.ServerPublicKey(), "PresharedKey = " + p.PresharedKey,
		"Endpoint = [2001:db8::1]:51999", "AllowedIPs = 0.0.0.0/0, ::/0", "PersistentKeepalive = 25",
	} {
		if !strings.Contains(conf, want) {
			t.Errorf("missing %q in\n%s", want, conf)
		}
	}
	if got := FormatEndpoint("[2001:db8::1]", 1); got != "[2001:db8::1]:1" {
		t.Errorf("bracketed: %s", got)
	}
	if got := FormatEndpoint("vpn.example.com", 51820); got != "vpn.example.com:51820" {
		t.Errorf("name: %s", got)
	}
}

func TestFileWriter(t *testing.T) {
	s := open(t, t.TempDir(), "")
	s.Ensure(2)
	dir := filepath.Join(t.TempDir(), "clients")
	calls := 0
	w := FileWriter{Dir: dir, QR: func(b []byte) ([]byte, error) { calls++; return []byte("png"), nil }}
	if _, err := w.Write(s.Snapshot(), 51820); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"peer1.conf", "peer1.png", "peer2.conf", "peer2.png"} {
		info, err := os.Stat(filepath.Join(dir, f))
		if err != nil || info.Mode().Perm() != 0o600 {
			t.Fatalf("%s: %v %v", f, info, err)
		}
	}
	if info, _ := os.Stat(dir); info.Mode().Perm() != 0o700 {
		t.Fatalf("directory mode %v", info.Mode())
	}
	// 변하지 않으면 QR 을 다시 만들지 않고, 폐기한 피어의 파일은 지웁니다.
	s.Revoke("peer2")
	if _, err := w.Write(s.Snapshot(), 51820); err != nil {
		t.Fatal(err)
	}
	if calls != 2 {
		t.Fatalf("QR regenerated for unchanged configs (%d calls)", calls)
	}
	for _, f := range []string{"peer2.conf", "peer2.png"} {
		if _, err := os.Stat(filepath.Join(dir, f)); !os.IsNotExist(err) {
			t.Fatalf("%s of a revoked peer remains", f)
		}
	}
}

// fakeDevice 는 wireguard-go 의 UAPI 를 흉내 내는 유닉스 소켓 서버입니다.
type fakeDevice struct {
	mu    sync.Mutex
	sets  []string
	peers map[string]map[string][]string // 공개키(hex) -> key -> values
	priv  string
	port  string
}

func startFakeDevice(t *testing.T) (*fakeDevice, UAPI) {
	t.Helper()
	d := &fakeDevice{peers: map[string]map[string][]string{}}
	path := filepath.Join(t.TempDir(), "wg.sock")
	ln, err := net.Listen("unix", path)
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
			go d.serve(c)
		}
	}()
	return d, UAPI{Path: path}
}

func (d *fakeDevice) serve(c net.Conn) {
	defer c.Close()
	r := bufio.NewReader(c)
	var lines []string
	for {
		l, err := r.ReadString('\n')
		if err != nil {
			return
		}
		if l == "\n" {
			break
		}
		lines = append(lines, strings.TrimSuffix(l, "\n"))
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if lines[0] == "get=1" {
		var b strings.Builder
		if d.priv != "" {
			b.WriteString("private_key=" + d.priv + "\nlisten_port=" + d.port + "\n")
		}
		for pub, kv := range d.peers {
			b.WriteString("public_key=" + pub + "\n")
			for k, vs := range kv {
				for _, v := range vs {
					b.WriteString(k + "=" + v + "\n")
				}
			}
		}
		b.WriteString("errno=0\n\n")
		c.Write([]byte(b.String()))
		return
	}
	d.sets = append(d.sets, strings.Join(lines[1:], "\n"))
	var cur string
	for _, l := range lines[1:] {
		k, v, _ := strings.Cut(l, "=")
		switch k {
		case "private_key":
			d.priv = v
		case "listen_port":
			d.port = v
		case "public_key":
			cur = v
			if d.peers[cur] == nil {
				d.peers[cur] = map[string][]string{}
			}
		case "remove":
			delete(d.peers, cur)
		case "replace_allowed_ips":
			delete(d.peers[cur], "allowed_ip")
		case "preshared_key":
			d.peers[cur][k] = []string{v}
		case "allowed_ip":
			d.peers[cur][k] = append(d.peers[cur][k], v)
		}
	}
	c.Write([]byte("errno=0\n\n"))
}

// 동기화는 바뀐 피어만 보냅니다. 피어를 추가해도 기존 피어의 설정은 건드리지 않고(세션 유지),
// 폐기한 피어는 제거합니다.
func TestSyncIsIncremental(t *testing.T) {
	d, dev := startFakeDevice(t)
	s := open(t, t.TempDir(), "")
	s.Ensure(1)
	added, removed, err := Sync(dev, s.Snapshot(), 51820)
	if err != nil || len(added) != 1 || len(removed) != 0 {
		t.Fatalf("first sync %v %v %v", added, removed, err)
	}
	if !strings.Contains(d.sets[0], "allowed_ip=10.13.13.2/32") || !strings.Contains(d.sets[0], "allowed_ip=fd00:13::2/128") ||
		strings.Contains(d.sets[0], "0.0.0.0/0") || strings.Contains(d.sets[0], "replace_peers") {
		t.Fatalf("server peer config:\n%s", d.sets[0])
	}
	if _, _, err := Sync(dev, s.Snapshot(), 51820); err != nil || len(d.sets) != 1 {
		t.Fatalf("a no-op sync sent a configuration: %v %q", err, d.sets)
	}

	s.Ensure(2)
	p1, _ := s.Snapshot().ByName("peer1")
	p1hex, _ := hexFromB64(p1.PublicKey)
	added, _, err = Sync(dev, s.Snapshot(), 51820)
	if err != nil || len(added) != 1 {
		t.Fatalf("add %v %v", added, err)
	}
	if strings.Contains(d.sets[1], p1hex) || strings.Contains(d.sets[1], "private_key") {
		t.Fatalf("adding a peer touched existing ones:\n%s", d.sets[1])
	}

	p2, _ := s.Snapshot().ByName("peer2")
	p2hex, _ := hexFromB64(p2.PublicKey)
	s.Revoke("peer2")
	_, removed, err = Sync(dev, s.Snapshot(), 51820)
	if err != nil || !slices.Equal(removed, []string{p2.PublicKey}) || d.sets[2] != "public_key="+p2hex+"\nremove=true" {
		t.Fatalf("revoke %v %v:\n%s", removed, err, d.sets[2])
	}
	st, err := dev.Get()
	if err != nil || len(st.Peers) != 1 || st.ListenPort != 51820 || st.Peers[p1.PublicKey].PresharedKey != p1.PresharedKey {
		t.Fatalf("state %+v %v", st, err)
	}
}

func TestParseGet(t *testing.T) {
	k := strings.Repeat("ab", 32)
	st, err := parseGet("private_key=" + k + "\nlisten_port=51820\npublic_key=" + k + "\n" +
		"preshared_key=" + strings.Repeat("0", 64) + "\nendpoint=198.51.100.1:4000\n" +
		"last_handshake_time_sec=1700000000\nlast_handshake_time_nsec=5\ntx_bytes=10\nrx_bytes=20\nallowed_ip=10.13.13.2/32\nerrno=0\n")
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range st.Peers {
		if p.PresharedKey != "" || p.Endpoint != "198.51.100.1:4000" || p.LastHandshake.Unix() != 1700000000 ||
			p.TxBytes != 10 || p.RxBytes != 20 || len(p.AllowedIPs) != 1 {
			t.Fatalf("%+v", p)
		}
	}
	if _, err := parseGet("errno=1\n"); err == nil {
		t.Fatal("errno ignored")
	}
}

func TestMonitorEvents(t *testing.T) {
	var m Monitor
	t0 := time.Unix(1_700_000_000, 0)
	state := func(ep string, hs time.Time) DeviceState {
		return DeviceState{Peers: map[string]PeerStatus{"K": {PublicKey: "K", Endpoint: ep, LastHandshake: hs, RxBytes: 1, TxBytes: 2}}}
	}
	types := func(ev []Event) string {
		var s []string
		for _, e := range ev {
			s = append(s, e.Type)
		}
		return strings.Join(s, ",")
	}
	step := func(at time.Duration, ep string, hs time.Time, want string) []Event {
		t.Helper()
		ev := m.Observe(t0.Add(at), state(ep, hs))
		if types(ev) != want {
			t.Fatalf("at %v: events %q, want %q", at, types(ev), want)
		}
		return ev
	}
	step(0, "", time.Time{}, "")
	step(10*time.Second, "198.51.100.1:1000", t0.Add(9*time.Second), EventConnect)
	step(20*time.Second, "198.51.100.1:1000", t0.Add(9*time.Second), "")
	ev := step(30*time.Second, "198.51.100.2:2000", t0.Add(29*time.Second), EventRoaming)
	if ev[0].PreviousEndpoint != "198.51.100.1:1000" || ev[0].RxBytes != 1 {
		t.Fatalf("%+v", ev[0])
	}
	// 방금 떠난 주소로 되돌아옵니다: 설정 공유 의심
	step(40*time.Second, "198.51.100.1:1000", t0.Add(39*time.Second), EventRoaming+","+EventSharing)
	// 계속 오가도 경고는 일정 간격으로만 남깁니다
	step(50*time.Second, "198.51.100.2:2000", t0.Add(49*time.Second), EventRoaming)
	// 마지막 핸드셰이크 후 180초가 지나면 비활성
	step(49*time.Second+InactiveAfter, "198.51.100.2:2000", t0.Add(49*time.Second), EventInactive)
	step(10*time.Minute, "198.51.100.2:2000", t0.Add(49*time.Second), "")
	step(11*time.Minute, "198.51.100.2:2000", t0.Add(11*time.Minute), EventConnect)
}
