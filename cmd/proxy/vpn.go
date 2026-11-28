package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/netutil"

	"vpnproxy/internal/audit"
	"vpnproxy/internal/control"
	"vpnproxy/internal/dnsproxy"
	"vpnproxy/internal/netguard"
	"vpnproxy/internal/policy"
	"vpnproxy/internal/portal"
	"vpnproxy/internal/safe"
	"vpnproxy/internal/sshproxy"
	"vpnproxy/internal/tlsmitm"
	"vpnproxy/internal/wgpeer"
)

const (
	dnsPort    = 53
	portalPort = 80
	// monitorInterval 은 접속 이벤트를 위해 WireGuard 상태를 읽는 주기입니다.
	monitorInterval = 10 * time.Second
	maxPortalConns  = 256
)

// owner 는 컨테이너가 만든 파일의 소유자를 run.sh 를 실행한 호스트 사용자로 바꿉니다. 그래야
// 0600 인 피어 설정을 그 사용자가 sudo 없이 읽을 수 있습니다.
type owner struct{ uid, gid int }

func ownerFromEnv() owner {
	return owner{uid: envInt("HOST_UID", -1), gid: envInt("HOST_GID", -1)}
}

func (o owner) apply(path string) {
	if o.uid < 0 {
		return
	}
	if err := os.Chown(path, o.uid, o.gid); err != nil {
		slog.Warn("could not change file owner", "path", path, "err", err)
	}
}

func (o owner) applyTree(root string) {
	_ = filepath.WalkDir(root, func(path string, _ fs.DirEntry, err error) error {
		if err == nil {
			o.apply(path)
		}
		return nil
	})
}

// writeOwned 는 파일을 원자적으로 쓰고 소유자를 맞춥니다.
func writeOwned(o owner, path string, b []byte, mode os.FileMode) error {
	tmp := path + ".tmp"
	_ = os.Remove(tmp)
	if err := os.WriteFile(tmp, b, mode); err != nil {
		return err
	}
	if err := os.Chmod(tmp, mode); err != nil { // umask 와 무관하게
		return err
	}
	o.apply(tmp)
	return os.Rename(tmp, path)
}

// publishCA 는 Root CA 의 공개 인증서를 PEM(.crt)과 DER(.cer)로 내보냅니다. 개인키는 CA
// 디렉터리를 벗어나지 않습니다.
func publishCA(o owner, ca *tlsmitm.CA, dir string) (certPEM, certDER []byte, err error) {
	certPEM, err = os.ReadFile(ca.CertPath())
	if err != nil {
		return nil, nil, err
	}
	block, _ := pem.Decode(certPEM)
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, nil, fmt.Errorf("%s does not contain a certificate", ca.CertPath())
	}
	certDER = block.Bytes
	if dir == "" {
		return certPEM, certDER, nil
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, nil, err
	}
	o.apply(dir)
	if err := writeOwned(o, filepath.Join(dir, "proxy-root-ca.crt"), certPEM, 0o644); err != nil {
		return nil, nil, err
	}
	return certPEM, certDER, writeOwned(o, filepath.Join(dir, "proxy-root-ca.cer"), certDER, 0o644)
}

func fingerprint(der []byte) string {
	sum := sha256.Sum256(der)
	parts := make([]string, len(sum))
	for i, b := range sum {
		parts[i] = fmt.Sprintf("%02X", b)
	}
	return strings.Join(parts, ":")
}

// adminPassword 는 관리 화면 비밀번호를 돌려줍니다. ADMIN_PASSWORD 가 없으면 한 번 만들어
// 영속화합니다. 운영자가 읽을 수 있도록 클라이언트 산출물 디렉터리에 0600 으로도 둡니다. 로그에는
// 남기지 않습니다.
func adminPassword(o owner, stateDir, clientsDir string) (string, error) {
	pw := os.Getenv("ADMIN_PASSWORD")
	if pw == "" {
		path := filepath.Join(stateDir, "admin.password")
		b, err := os.ReadFile(path)
		switch {
		case err == nil:
			pw = strings.TrimSpace(string(b))
		case !errors.Is(err, fs.ErrNotExist):
			return "", err
		}
		if pw == "" {
			var raw [15]byte
			if _, err := rand.Read(raw[:]); err != nil {
				return "", err
			}
			pw = strings.ToLower(base32.StdEncoding.EncodeToString(raw[:]))
			if err := writeOwned(o, path, []byte(pw+"\n"), 0o600); err != nil {
				return "", err
			}
		}
	}
	if clientsDir != "" {
		if err := writeOwned(o, filepath.Join(clientsDir, "admin-password.txt"), []byte(pw+"\n"), 0o600); err != nil {
			return "", err
		}
	}
	return pw, nil
}

// vpnConfig 는 VPN 서버 서비스를 시작하는 데 필요한 값입니다.
type vpnConfig struct {
	iface      string
	port       int
	stateDir   string
	clientsDir string
	caDir      string
}

// vpnServer 는 WireGuard 피어, 내부망 보호, 터널 DNS, CA 안내 페이지·관리 화면, 접속 이벤트를
// 담당합니다. control.Backend 를 구현합니다.
type vpnServer struct {
	cfg      vpnConfig
	own      owner
	store    *wgpeer.Store
	dev      wgpeer.Device
	files    wgpeer.FileWriter
	policies *policy.Store
	guard    *netguard.Guard
	dns      *dnsproxy.Table
	sessions *sessions
	info     portal.Info
	password string

	// mu 는 피어·설정 변경과 그 반영을 직렬화합니다.
	mu    sync.Mutex
	ready atomic.Bool

	monitorMu sync.Mutex
	monitor   wgpeer.Monitor
}

// start 는 서비스를 모두 시작합니다. 하나라도 시작하지 못하면 오류를 돌려주고, 호출자는 프록시를
// 종료합니다. 내부망 보호나 DNS 없이 터널을 열어 두지 않습니다.
func (v *vpnServer) start(ctx context.Context) error {
	store, err := wgpeer.Open(filepath.Join(v.cfg.stateDir, "peers.json"), filepath.Join(v.cfg.stateDir, "wg"))
	if err != nil {
		return err
	}
	v.store = store
	// 첫 기동에는 피어 하나를 만듭니다. 더 필요하면 run.sh(PEERS=N)가 provision 으로 추가합니다.
	if len(store.Snapshot().Peers) == 0 {
		if _, err := store.Ensure(1); err != nil {
			return err
		}
		v.logPeers("peer-added", store.Snapshot().Peers)
	}
	if v.cfg.clientsDir != "" {
		if err := os.MkdirAll(v.cfg.clientsDir, 0o700); err != nil {
			return err
		}
		if err := os.Chmod(v.cfg.clientsDir, 0o700); err != nil {
			return err
		}
		v.own.apply(v.cfg.clientsDir)
	}
	if v.password, err = adminPassword(v.own, v.cfg.stateDir, v.cfg.clientsDir); err != nil {
		return fmt.Errorf("admin password: %w", err)
	}

	st := store.Snapshot()
	v.publishPeers(st)
	for _, p := range st.Peers {
		if p.Revoked {
			v.sessions.revoke(p.Addr4(), p.Addr6())
		}
	}
	// 피어를 장치에 올리기 전에 내부망 보호를 먼저 적용합니다.
	if err := v.applyGuard(v.policies.Load().Pol); err != nil {
		return fmt.Errorf("internal network protection: %w", err)
	}
	if err := v.setMTU(st.Settings.MTU); err != nil {
		return err
	}
	if _, _, err := wgpeer.Sync(v.dev, st, v.cfg.port); err != nil {
		return fmt.Errorf("configure WireGuard: %w", err)
	}
	if warnings, err := v.writeClientFiles(st); err != nil {
		return fmt.Errorf("client configs: %w", err)
	} else {
		for _, w := range warnings {
			slog.Warn(w)
		}
	}

	if err := v.startDNS(); err != nil {
		return fmt.Errorf("tunnel DNS resolver: %w", err)
	}
	if err := v.startPortal(); err != nil {
		return fmt.Errorf("CA guide and admin page: %w", err)
	}
	safe.Go("wireguard monitor", func() { v.watch(ctx) })
	v.ready.Store(true)
	return nil
}

func (v *vpnServer) startDNS() error {
	addr := netip.AddrPortFrom(wgpeer.Gateway4, dnsPort)
	pc, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(addr))
	if err != nil {
		return err
	}
	ln, err := net.Listen("tcp", addr.String())
	if err != nil {
		_ = pc.Close()
		return err
	}
	srv := &dnsproxy.Server{
		Upstreams: func() []string { return v.policies.Load().Pol.DNSUpstreams() },
		Table:     v.dns,
	}
	safe.Go("dns udp", func() { slog.Error("DNS (udp) stopped", "err", srv.ServeUDP(pc)) })
	safe.Go("dns tcp", func() { slog.Error("DNS (tcp) stopped", "err", srv.ServeTCP(ln)) })
	slog.Info("tunnel DNS resolver listening", "addr", addr.String())
	return nil
}

func (v *vpnServer) startPortal() error {
	addr := netip.AddrPortFrom(wgpeer.Gateway4, portalPort)
	ln, err := net.Listen("tcp", addr.String())
	if err != nil {
		return err
	}
	p := &portal.Portal{
		Info:      v.info,
		Address:   wgpeer.Gateway4,
		Password:  v.password,
		AdminPeer: func(name string) bool { return v.policies.Load().Pol.AdminPeer(name) },
		Status:    v.status,
	}
	srv := &http.Server{
		Handler:           p.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    16 << 10,
	}
	safe.Go("portal", func() { slog.Error("portal stopped", "err", srv.Serve(netutil.LimitListener(ln, maxPortalConns))) })
	slog.Info("CA guide and admin page listening", "addr", addr.String())
	return nil
}

// publishPeers 는 감사 로그가 터널 주소로 피어를 식별할 수 있게 합니다. 폐기한 피어의 주소도
// 남겨, 끊기는 흐름의 마지막 기록에 이름이 남게 합니다.
func (v *vpnServer) publishPeers(st wgpeer.State) {
	m := map[netip.Addr]audit.Peer{}
	for _, p := range st.Peers {
		info := audit.Peer{Name: p.Name, PublicKey: p.PublicKey}
		m[p.Addr4()], m[p.Addr6()] = info, info
	}
	audit.SetPeers(m)
}

func (v *vpnServer) logPeers(event string, peers []wgpeer.Peer) {
	for _, p := range peers {
		audit.Log("wg", event, "peer", p.Name, "peer_key", p.PublicKey,
			"address", p.Addr4().String(), "address6", p.Addr6().String(), "action", policy.ActionAllow)
	}
}

func (v *vpnServer) writeClientFiles(st wgpeer.State) ([]string, error) {
	if v.cfg.clientsDir == "" {
		return nil, nil
	}
	return v.files.Write(st, v.cfg.port)
}

// applyGuard 는 내부망 보호를 현재 정책과 접속 설정으로 갱신합니다. 방화벽에 적용하지 못하면
// 이전 규칙이 남고 오류를 반환합니다.
func (v *vpnServer) applyGuard(pol *policy.Policy) error {
	local, nets, err := netguard.LocalInterfaces(v.cfg.iface)
	if err != nil {
		return err
	}
	settings := v.store.Snapshot().Settings
	hosts := slices.Clone(local)
	addHost := func(a netip.Addr) {
		a = a.Unmap()
		if !slices.Contains(hosts, a) {
			hosts = append(hosts, a)
		}
	}
	for _, s := range settings.HostAddrs {
		if a, err := netip.ParseAddr(s); err == nil {
			addHost(a)
		}
	}
	// Docker 브리지의 게이트웨이는 VPN 호스트입니다.
	for _, a := range netguard.DefaultGateways() {
		addHost(a)
	}
	// 접속 주소(Endpoint)도 VPN 호스트입니다. NAT 뒤라면 공인 주소가 호스트로 되돌아옵니다.
	if ep := strings.Trim(settings.Endpoint, "[]"); ep != "" {
		if a, err := netip.ParseAddr(ep); err == nil {
			addHost(a)
		} else {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", ep)
			if err != nil {
				slog.Warn("could not resolve the endpoint for internal network protection", "endpoint", ep, "err", err)
			}
			for _, a := range ips {
				addHost(a)
			}
		}
	}
	cfg := netguard.Config{
		TunnelNets: []netip.Prefix{wgpeer.Subnet4, wgpeer.Subnet6},
		Gateways:   []netip.Addr{wgpeer.Gateway4, wgpeer.Gateway6},
		GatewayUDP: []uint16{dnsPort},
		GatewayTCP: []uint16{dnsPort, portalPort},
		HostAddrs:  hosts,
		LocalNets:  nets,
		Extra:      pol.InternalExtraBlocked(),
		Allow:      pol.InternalAllow(),
	}
	if err := netguard.Apply(cfg, false); err != nil {
		return err
	}
	v.guard.Set(cfg)
	return nil
}

func (v *vpnServer) setMTU(mtu int) error {
	if out, err := exec.Command("ip", "link", "set", "dev", v.cfg.iface, "mtu", strconv.Itoa(mtu)).CombinedOutput(); err != nil {
		return fmt.Errorf("set MTU %d on %s: %w: %s", mtu, v.cfg.iface, err, strings.TrimSpace(string(out)))
	}
	return nil
}

// reload 는 정책 리로드를 VPN 서비스에 반영합니다.
func (v *vpnServer) reload(pol *policy.Policy) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if err := v.applyGuard(pol); err != nil {
		slog.Error("could not update internal network protection; keeping the previous rules", "err", err)
	}
}

// --- control.Backend -------------------------------------------------------------

// Health 는 서비스가 모두 떠 있고 WireGuard 가 응답하는지 확인합니다.
func (v *vpnServer) Health() error {
	if !v.ready.Load() {
		return errors.New("still starting")
	}
	_, err := v.dev.Get()
	return err
}

// Info 는 접속 안내 정보입니다. 비밀 값은 담지 않습니다.
func (v *vpnServer) Info() control.Info {
	st := v.store.Snapshot()
	endpoint := st.Settings.Endpoint
	if endpoint == "" {
		endpoint = "127.0.0.1"
	}
	info := control.Info{
		Endpoint:        wgpeer.FormatEndpoint(endpoint, v.cfg.port),
		MTU:             st.Settings.MTU,
		ServerPublicKey: st.ServerPublicKey(),
		CAFingerprint:   v.info.CAFingerprint,
		SSHFingerprint:  v.info.SSHFingerprint,
		SSHMD5:          v.info.SSHMD5,
		CAURL:           "http://" + wgpeer.Gateway4.String() + "/",
		AdminURL:        "http://" + wgpeer.Gateway4.String() + "/admin/",
		AdminPeers:      v.policies.Load().Cfg.Admin.Peers,
	}
	for _, e := range v.policies.Load().Pol.InternalAllow() {
		info.InternalAllow = append(info.InternalAllow, e.String())
	}
	for _, p := range st.Peers {
		info.Peers = append(info.Peers, control.PeerInfo{Name: p.Name, PublicKey: p.PublicKey,
			Address4: p.Addr4().String(), Address6: p.Addr6().String(), Revoked: p.Revoked})
	}
	return info
}

// Provision 은 run.sh 의 접속 설정을 적용합니다. 진행 중인 세션은 끊지 않습니다. 새 피어는 UAPI
// 로 추가하고 기존 피어는 건드리지 않습니다.
func (v *vpnServer) Provision(req control.ProvisionRequest) (control.ProvisionResult, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	var res control.ProvisionResult
	if req.Peers < 0 || req.Peers > wgpeer.MaxPeers {
		return res, fmt.Errorf("PEERS=%d is out of range (1-%d)", req.Peers, wgpeer.MaxPeers)
	}
	set := wgpeer.Settings{Endpoint: req.Endpoint, MTU: req.MTU, HostAddrs: req.HostAddrs}
	previous := v.store.Snapshot().Settings
	if err := v.store.SetSettings(set); err != nil {
		return res, err
	}
	added, err := v.store.Ensure(req.Peers)
	if err != nil {
		return res, err
	}
	st := v.store.Snapshot()
	v.publishPeers(st)
	if st.Settings.MTU != previous.MTU {
		if err := v.setMTU(st.Settings.MTU); err != nil {
			return res, err
		}
	}
	if err := v.applyGuard(v.policies.Load().Pol); err != nil {
		return res, fmt.Errorf("internal network protection: %w", err)
	}
	if _, _, err := wgpeer.Sync(v.dev, st, v.cfg.port); err != nil {
		return res, fmt.Errorf("configure WireGuard: %w", err)
	}
	v.logPeers("peer-added", added)
	for _, p := range added {
		res.Added = append(res.Added, p.Name)
	}
	if res.Warnings, err = v.writeClientFiles(st); err != nil {
		return res, fmt.Errorf("client configs: %w", err)
	}
	for _, p := range st.Peers {
		if p.Revoked && p.Index <= req.Peers {
			res.Warnings = append(res.Warnings, fmt.Sprintf("%s is revoked and stays revoked (./run.sh reissue %s)", p.Name, p.Name))
		}
	}
	if note := keptPeersNote(st, req.Peers); note != "" {
		res.Notes = append(res.Notes, note)
	}
	v.own.applyTree(v.cfg.stateDir)
	res.Info = v.Info()
	return res, nil
}

// keptPeersNote 는 요청한 피어 수보다 번호가 큰 활성 피어가 남아 있으면 알립니다. PEERS 를 줄여도
// 피어를 지우지 않으므로(접근을 없애는 것은 revoke 만), 줄이면 지워진다고 기대한 운영자에게 알려
// 줍니다.
func keptPeersNote(st wgpeer.State, want int) string {
	var extra []string
	for _, p := range st.Active() {
		if p.Index > want {
			extra = append(extra, p.Name)
		}
	}
	if len(extra) == 0 {
		return ""
	}
	verb := "is"
	if len(extra) > 1 {
		verb = "are"
	}
	return fmt.Sprintf("%s %s still active although PEERS=%d: lowering PEERS never removes a peer. To remove one: ./run.sh revoke %s",
		strings.Join(extra, ", "), verb, want, extra[len(extra)-1])
}

// Revoke 는 피어를 폐기합니다. WireGuard 에서 제거해 핸드셰이크를 즉시 거부하고, 그 터널 주소의
// 진행 중인 프록시 세션을 끊습니다.
func (v *vpnServer) Revoke(name string) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	p, err := v.store.Revoke(name)
	if err != nil {
		return err
	}
	st := v.store.Snapshot()
	_, _, syncErr := wgpeer.Sync(v.dev, st, v.cfg.port)
	closed := v.sessions.revoke(p.Addr4(), p.Addr6())
	audit.Log("wg", "peer-revoked", "peer", p.Name, "peer_key", p.PublicKey, "address", p.Addr4().String(),
		"sessions_closed", closed, "action", policy.ActionBlock)
	if _, err := v.writeClientFiles(st); err != nil {
		slog.Warn("could not remove the revoked client config", "peer", name, "err", err)
	}
	v.own.applyTree(v.cfg.stateDir)
	if syncErr != nil {
		return fmt.Errorf("%s is marked revoked and its sessions were closed, but WireGuard was not updated: %w", name, syncErr)
	}
	return nil
}

// Reissue 는 피어에 새 키를 발급합니다. 이전 키로의 접속과 진행 중인 세션은 끊깁니다.
func (v *vpnServer) Reissue(name string) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	old, ok := v.store.Snapshot().ByName(name)
	if !ok {
		return fmt.Errorf("%w: %q", wgpeer.ErrNoSuchPeer, name)
	}
	p, err := v.store.Reissue(name)
	if err != nil {
		return err
	}
	if !old.Revoked {
		v.sessions.revoke(old.Addr4(), old.Addr6())
	}
	st := v.store.Snapshot()
	v.publishPeers(st)
	if _, _, err := wgpeer.Sync(v.dev, st, v.cfg.port); err != nil {
		return fmt.Errorf("configure WireGuard: %w", err)
	}
	v.sessions.restore(p.Addr4(), p.Addr6())
	audit.Log("wg", "peer-reissued", "peer", p.Name, "peer_key", p.PublicKey, "previous_peer_key", old.PublicKey,
		"address", p.Addr4().String(), "action", policy.ActionAllow)
	if _, err := v.writeClientFiles(st); err != nil {
		return fmt.Errorf("client config: %w", err)
	}
	v.own.applyTree(v.cfg.stateDir)
	return nil
}

// --- 접속 이벤트 -----------------------------------------------------------------

func (v *vpnServer) watch(ctx context.Context) {
	tick := time.NewTicker(monitorInterval)
	defer tick.Stop()
	failing := false
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
		err := v.poll(time.Now())
		if err != nil && !failing {
			slog.Error("could not read WireGuard state; connection events are paused", "err", err)
		}
		failing = err != nil
	}
}

func (v *vpnServer) poll(now time.Time) error {
	dev, err := v.dev.Get()
	if err != nil {
		return err
	}
	st := v.store.Snapshot()
	names := map[string]wgpeer.Peer{}
	for _, p := range st.Peers {
		names[p.PublicKey] = p
	}
	v.monitorMu.Lock()
	events := v.monitor.Observe(now, dev)
	v.monitorMu.Unlock()
	for _, e := range events {
		p := names[e.PublicKey]
		kv := []any{"peer", p.Name, "peer_key", e.PublicKey, "endpoint", e.Endpoint,
			"last_handshake", e.LastHandshake.UTC().Format(time.RFC3339), "rx_bytes", e.RxBytes, "tx_bytes", e.TxBytes}
		if e.PreviousEndpoint != "" {
			kv = append(kv, "previous_endpoint", e.PreviousEndpoint)
		}
		if e.Type == wgpeer.EventSharing {
			kv = append(kv, "warning", "the same config appears to be used by more than one device; give each device its own peer")
		}
		audit.Log("wg", e.Type, append(kv, "action", policy.ActionAllow)...)
	}
	return nil
}

// status 는 관리 화면의 내용입니다.
func (v *vpnServer) status() portal.Status {
	st := v.store.Snapshot()
	dev, err := v.dev.Get()
	if err != nil {
		slog.Warn("admin page: could not read WireGuard state", "err", err)
	}
	var s portal.Status
	for _, p := range st.Peers {
		row := portal.PeerStatus{Name: p.Name, Address: p.Addr4().String(), PublicKey: p.PublicKey, State: "미접속"}
		if d, ok := dev.Peers[p.PublicKey]; ok {
			row.Endpoint, row.LastHandshake, row.RxBytes, row.TxBytes = d.Endpoint, d.LastHandshake, d.RxBytes, d.TxBytes
			if !d.LastHandshake.IsZero() {
				row.State = "비활성"
				if time.Since(d.LastHandshake) < wgpeer.InactiveAfter {
					row.State = "접속 중"
				}
			}
		}
		if p.Revoked {
			row.State = "폐기됨"
		}
		s.Peers = append(s.Peers, row)
	}
	s.Rules = v.policies.Load().Pol.Rules()
	s.Flows, s.ActiveFlows = audit.ActiveFlows(100)
	s.Events = audit.Recent(100)
	return s
}

// portalInfo 는 CA 안내 페이지의 내용을 만듭니다.
func portalInfo(certPEM, certDER []byte, caDir string) (portal.Info, error) {
	sshSHA, sshMD5, err := sshproxy.HostKeyFingerprints(caDir)
	if err != nil {
		return portal.Info{}, fmt.Errorf("SSH host key: %w", err)
	}
	return portal.Info{CAPEM: certPEM, CADER: certDER, CAFingerprint: fingerprint(certDER),
		SSHFingerprint: sshSHA, SSHMD5: sshMD5}, nil
}
