// Command proxy 는 투명 VPN 감사 프록시입니다. VPN 클라이언트의 TCP 플로우는
// iptables 가 이곳으로 REDIRECT 합니다. 각 연결은 원 목적지를 복원하고 프로토콜을
// 탐지한 뒤, 해석(HTTP/TLS, MySQL, SSH)해서 감사와 정책을 적용하거나 손대지 않고
// 그대로 통과시킵니다. 가로챈 HTTP/3(QUIC) 은 QUIC 모드가 inspect 일 때 별도의 UDP
// 리스너가 처리합니다. TCP 가 아닌 트래픽은 internal/nontcp 가 감사하고 제어합니다.
package main

import (
	"context"
	"crypto/tls"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"sync/atomic"
	"syscall"
	"time"

	"vpnproxy/internal/audit"
	"vpnproxy/internal/control"
	"vpnproxy/internal/detect"
	"vpnproxy/internal/dnsproxy"
	"vpnproxy/internal/httpproxy"
	"vpnproxy/internal/mysqlproxy"
	"vpnproxy/internal/netguard"
	"vpnproxy/internal/nontcp"
	"vpnproxy/internal/policy"
	"vpnproxy/internal/quicproxy"
	"vpnproxy/internal/refusal"
	"vpnproxy/internal/safe"
	"vpnproxy/internal/sshproxy"
	"vpnproxy/internal/tlsmitm"
	"vpnproxy/internal/transparent"
	"vpnproxy/internal/wgpeer"
)

const (
	// clientFirstTimeout 은 알려진 클라이언트-우선 포트에서 넉넉하게 기다리는 스니핑
	// 대기 시간입니다. 이런 포트에서는 클라이언트가 항상 먼저 보내므로 기다려도 교착되지 않습니다.
	clientFirstTimeout = 5 * time.Second
	// partialHold 는 아직 인식 가능한 프로토콜이 될 수 있는 바이트가 도착한 뒤 기다리는
	// 시간입니다. 그래서 토큰 중간에서 잠시 멈추는 것으로는 분류를 피할 수 없습니다.
	partialHold = 5 * time.Second
	// helloTimeout 은 TLS ClientHello 의 나머지를 읽는 시간을 제한합니다.
	helloTimeout = 5 * time.Second
	// upstreamDialTimeout 은 원 목적지로 연결하는 시간을 제한합니다.
	upstreamDialTimeout = 15 * time.Second
	// maxAcceptBackoff 는 accept 가 계속 실패할 때(예: fd 고갈) 다시 시도하기 전에 쉬는 시간의
	// 상한입니다. 쉬지 않고 재시도하면 CPU 를 다 쓰면서 초당 수십만 줄의 로그로 디스크를 채웁니다.
	maxAcceptBackoff = time.Second
	// defaultMaxConns 는 동시에 처리하는 연결 수의 기본 상한입니다(PROXY_MAX_CONNS 로 조정, 0 이면
	// 무제한). 이 상한이 없으면 연결 폭주가 goroutine 과 메모리를 무한히 늘립니다. 상한에 도달하면
	// 새 연결은 블로킹하지 않고 깔끔히 닫습니다. 리스너를 멈춰 세우면 WireGuard 핸드셰이크 같은 다른
	// 트래픽까지 막히기 때문입니다. SSH·WebSocket 같은 장수 세션을 넉넉히 수용할 만큼 크게 둡니다.
	defaultMaxConns = 8192

	// quicListen 은 HTTP/3 MITM 리스너가 바인딩하는 UDP 주소입니다(QUIC 모드 inspect).
	quicListen = ":8889"
	// lastGoodDir 은 CA 디렉터리와 같은 볼륨에 있는 디렉터리로, 가장 최근에 컴파일에 성공한
	// 동작 설정과 정책의 사본을 보관합니다.
	lastGoodDir      = "last-good"
	lastGoodSettings = "proxy.yaml"
	lastGoodPolicy   = "policy.yaml"
)

// configPaths 는 동작 설정과 정책 파일의 경로입니다.
type configPaths struct{ settings, policy string }

func (p configPaths) build() (*policy.Snapshot, error) {
	return policy.BuildSnapshot(p.settings, p.policy)
}

func lastGoodPaths(caDir string) configPaths {
	d := filepath.Join(caDir, lastGoodDir)
	return configPaths{settings: filepath.Join(d, lastGoodSettings), policy: filepath.Join(d, lastGoodPolicy)}
}

func main() {
	// ctl 은 실행 중인 프록시에 명령을 보내는 짧은 클라이언트입니다.
	if len(os.Args) > 1 && os.Args[1] == "ctl" {
		if err := runCtl(os.Args[2:], envOr("PROXY_CONTROL_SOCKET", control.DefaultSocket), os.Stdout); err != nil {
			fmt.Fprintln(os.Stderr, "ERROR:", err)
			os.Exit(1)
		}
		return
	}
	// WebSocket over HTTP/2(RFC 8441)를 광고합니다. 다시 실행하므로 다른 초기화보다 먼저 합니다.
	httpproxy.EnableExtendedConnect()

	var listen, caDir, vpnIface, stateDir, clientsDir, certsDir, logDir, socket string
	var paths configPaths
	var checkOnly, printQUIC, v6Egress bool
	var maxConns, wgPort int
	flag.StringVar(&listen, "listen", envOr("PROXY_LISTEN", ":8888"), "transparent proxy listen address")
	flag.StringVar(&paths.policy, "config", envOr("PROXY_CONFIG", "/etc/vpnproxy/policy.yaml"), "access control policy path")
	flag.StringVar(&paths.settings, "settings", envOr("PROXY_SETTINGS", "/etc/vpnproxy/proxy.yaml"), "proxy settings path")
	flag.StringVar(&caDir, "ca-dir", envOr("PROXY_CA_DIR", "/etc/vpnproxy/ca"), "CA + SSH host key directory")
	flag.StringVar(&vpnIface, "vpn-iface", envOr("PROXY_VPN_IFACE", ""),
		"WireGuard interface to manage (peers, firewall, tunnel DNS and web pages); empty disables")
	flag.StringVar(&stateDir, "state-dir", envOr("PROXY_STATE_DIR", "/config"), "WireGuard peer state directory")
	flag.StringVar(&clientsDir, "clients-dir", envOr("PROXY_CLIENTS_DIR", ""), "where client configs are written")
	flag.StringVar(&certsDir, "certs-dir", envOr("PROXY_CERTS_DIR", ""), "where the public root CA certificate is written")
	flag.StringVar(&logDir, "log-dir", envOr("PROXY_LOG_DIR", ""), "audit log directory (empty logs to stdout only)")
	flag.StringVar(&socket, "control-socket", envOr("PROXY_CONTROL_SOCKET", control.DefaultSocket), "control socket path")
	flag.IntVar(&wgPort, "wg-port", envInt("WG_PORT", wgpeer.DefaultPort), "WireGuard UDP port")
	flag.BoolVar(&checkOnly, "check", false, "validate the settings and policy files and exit")
	flag.BoolVar(&printQUIC, "print-quic-mode", false, "print the effective QUIC mode and exit (used by the entrypoint to set the firewall)")
	flag.BoolVar(&v6Egress, "ipv6-egress", envBool("PROXY_IPV6_EGRESS", true),
		"whether the server can carry tunnel IPv6 to the internet; when false the firewall refuses it and the non-TCP audit records those attempts as blocked")
	flag.IntVar(&maxConns, "max-conns", envInt("PROXY_MAX_CONNS", defaultMaxConns),
		"maximum concurrent connections (0 = unlimited); excess connections are closed cleanly")
	flag.Parse()

	// entrypoint 는 감사 로깅이 시작되기 전에 이것을 호출해 방화벽이 적용할 QUIC 모드를
	// 알아냅니다. 그러므로 stdout 에는 모드 단어 하나만 출력되어야 합니다. 프록시가 실제로 적용할
	// 설정과 같도록 같은 폴백 순서를 씁니다.
	if printQUIC {
		snap, err := paths.build()
		if err != nil {
			if prev, prevErr := lastGoodPaths(caDir).build(); prevErr == nil {
				snap, err = prev, nil
			}
		}
		if err != nil {
			fmt.Fprintf(os.Stderr, "cannot read the configuration: %v\n", err)
			os.Exit(1)
		}
		fmt.Println(snap.Pol.QUICMode())
		return
	}

	if checkOnly {
		snap, err := paths.build()
		if err != nil {
			fmt.Fprintf(os.Stderr, "configuration is invalid; it would be rejected:\n%v\n", err)
			os.Exit(1)
		}
		for _, w := range snap.Warnings {
			fmt.Printf("WARNING: %s\n", w)
		}
		fmt.Printf("%s and %s are valid (%d rules)\n", paths.settings, paths.policy, len(snap.Pol.Rules()))
		return
	}

	audit.Init()
	log := slog.Default()
	own := ownerFromEnv()

	// 설정을 읽기 전의 기록(거부 사유 등)도 로그 파일에 남도록 파일을 먼저 엽니다. 보존 설정은 정책을
	// 읽은 뒤에 반영합니다.
	var logFile *audit.RotatingFile
	if logDir != "" {
		f, err := audit.OpenRotatingFile(logDir, audit.RotateLimits{}, own.apply)
		if err != nil {
			// 가용성: stdout(docker logs) 기록은 계속됩니다.
			log.Error("could not open the audit log file; logging to stdout only", "dir", logDir, "err", err)
		} else {
			logFile = f
			own.apply(logDir)
			audit.SetFile(f)
		}
	}

	lastGood := lastGoodPaths(caDir)
	snap, fromFile, err := loadStartupPolicy(paths, lastGood)
	if err != nil {
		log.Error("refusing to start without a valid policy", "err", err)
		os.Exit(1)
	}
	store := policy.NewStore(snap)
	applyLogSettings(logFile, snap)
	logWarnings(snap)

	ca, err := tlsmitm.LoadOrCreate(caDir)
	if err != nil {
		log.Error("CA init failed", "err", err)
		os.Exit(1)
	}
	log.Info("CA ready", "cert", ca.CertPath())
	certPEM, certDER, err := publishCA(own, ca, certsDir)
	if err != nil {
		log.Error("could not publish the root CA certificate", "dir", certsDir, "err", err)
		os.Exit(1)
	}
	info, err := portalInfo(certPEM, certDER, caDir)
	if err != nil {
		log.Error("SSH host key init failed", "err", err)
		os.Exit(1)
	}
	log.Info("SSH host key ready", "sha256", info.SSHFingerprint)
	if fromFile {
		rememberPolicy(paths, lastGood)
	}

	ln, err := net.Listen("tcp", listen)
	if err != nil {
		log.Error("listen failed", "addr", listen, "err", err)
		os.Exit(1)
	}
	log.Info("transparent proxy listening", "addr", listen,
		"upstreamInsecure", snap.Cfg.UpstreamInsecure, "quicMode", snap.Pol.QUICMode(), "ipv6Egress", v6Egress,
		"maxConns", maxConns)
	if snap.Cfg.UpstreamInsecure {
		// 실수로 켜 둔 채 운영하면 모든 HTTPS 업스트림이 검증 없이 맺어지므로 눈에 띄게 남깁니다.
		log.Warn("upstream TLS verification is DISABLED for every host (upstream_tls.insecure); prefer ca_file or insecure_hosts")
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	d := &dispatcher{ca: ca, store: store, caDir: caDir, listenPort: uint16(ln.Addr().(*net.TCPAddr).Port)}
	if maxConns > 0 {
		d.slots = make(chan struct{}, maxConns)
	}

	var vpn *vpnServer
	if vpnIface != "" {
		d.guard, d.dns, d.sessions = &netguard.Guard{}, &dnsproxy.Table{}, &sessions{}
		vpn = &vpnServer{
			cfg: vpnConfig{iface: vpnIface, port: wgPort, stateDir: stateDir, clientsDir: clientsDir, caDir: caDir},
			own: own, dev: wgpeer.UAPI{Path: "/var/run/wireguard/" + vpnIface + ".sock"},
			files:    wgpeer.FileWriter{Dir: clientsDir, QR: wgpeer.QREncode, Own: own.apply},
			policies: store, guard: d.guard, dns: d.dns, sessions: d.sessions, info: info,
		}
		if err := vpn.start(ctx); err != nil {
			log.Error("VPN server init failed", "err", err)
			os.Exit(1)
		}
		ctlLn, err := control.Listen(socket)
		if err != nil {
			log.Error("control socket failed", "path", socket, "err", err)
			os.Exit(1)
		}
		safe.Go("control socket", func() { log.Error("control socket stopped", "err", serveControl(ctlLn, vpn)) })
		own.applyTree(stateDir)

		startNonTCP(vpnIface, store, d.guard, d.dns, v6Egress)
		applyNonTCPACL(snap.Pol)
	}

	// HTTP/3 MITM 리스너(opt-in). 표준 격리 경로(QUIC 차단 + Alt-Svc 제거)가 bring-up 을
	// 좌우하도록 기본적으로는 꺼 둡니다.
	if snap.Pol.QUICMode() == policy.QUICInspect {
		safe.Go("http3 proxy", func() {
			if err := quicproxy.Run(quicListen, ca, store, d.guard); err != nil {
				log.Error("http3 proxy exited", "addr", quicListen, "err", err)
			}
		})
	}

	// SIGHUP 은 연결을 끊지 않고 정책을 리로드합니다. 로드나 검증에 실패한 설정은
	// 거부되고 실행 중인 정책이 유지되므로, 운영자의 실수로 감사가 도중에 꺼지는 일은
	// 없습니다.
	hup := make(chan os.Signal, 1)
	signal.Notify(hup, syscall.SIGHUP)
	reload := func() {
		// 설정 파싱·컴파일 중의 panic 도 잘못된 설정과 똑같이 취급합니다: 리로드를 거부하고
		// 실행 중인 정책을 유지합니다(Store 는 성공한 뒤에만 바꿉니다).
		defer safe.Recover("policy reload")
		sn, err := paths.build()
		if err != nil {
			// 오류 메시지에는 파일과 줄 번호가 들어 있습니다.
			log.Error("policy reload rejected; keeping current policy", "path", paths.policy, "err", err.Error())
			return
		}
		store.Store(sn)
		applyLogSettings(logFile, sn)
		logWarnings(sn)
		if vpn != nil {
			vpn.reload(sn.Pol)
			applyNonTCPACL(sn.Pol)
		}
		rememberPolicy(paths, lastGood)
		own.applyTree(filepath.Dir(lastGood.policy))
		// 리로드는 자동 통과 학습을 초기화하는 수단이기도 합니다. 필요한 목적지(피닝 앱, mTLS)는 다음
		// 실패 때 다시 학습됩니다.
		log.Info("policy reloaded", "path", paths.policy, "rules", len(sn.Pol.Rules()),
			"autoBypassCleared", httpproxy.ResetAutoBypass())
	}
	go func() {
		for range hup {
			reload()
		}
	}()

	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()

	var backoff time.Duration
	for {
		c, err := ln.Accept()
		if err != nil {
			select {
			case <-ctx.Done():
				log.Info("shutting down")
				return
			default:
			}
			backoff = nextBackoff(backoff)
			log.Warn("accept error; backing off", "err", err, "retryMs", backoff.Milliseconds())
			select {
			case <-ctx.Done():
			case <-time.After(backoff):
			}
			continue
		}
		backoff = 0
		if !d.acquire() {
			// 상한 도달: 새 연결은 블로킹 없이 닫습니다. 리스너는 계속 받아들여, 핸드셰이크나
			// 짧은 연결이 장수 세션 뒤에서 굶지 않게 합니다.
			d.overflow(c)
			continue
		}
		go d.handle(c)
	}
}

// nextBackoff 는 accept 실패가 이어질 때 기다릴 시간을 5ms 부터 두 배씩 늘려 maxAcceptBackoff 에서
// 멈춥니다(net/http 의 Server 와 같은 방식).
func nextBackoff(d time.Duration) time.Duration {
	if d == 0 {
		return 5 * time.Millisecond
	}
	if d *= 2; d > maxAcceptBackoff {
		d = maxAcceptBackoff
	}
	return d
}

// loadStartupPolicy 는 설정된 정책을 로드하고, 실패하면 마지막으로 컴파일에 성공한
// 정책으로 폴백합니다. 규칙 없이 시작하면 모든 차단이 조용히 꺼지므로, 적용할 유효한
// 정책이 하나도 없으면 프록시는 이유를 밝히고 시작을 거부합니다. fromFile 은 설정된
// 파일 자체를 사용했는지를 알려 줍니다.
func loadStartupPolicy(paths, lastGood configPaths) (snap *policy.Snapshot, fromFile bool, err error) {
	snap, err = paths.build()
	if err == nil {
		return snap, true, nil
	}
	slog.Error("policy file rejected", "path", paths.policy, "err", err.Error())
	prev, prevErr := lastGood.build()
	if prevErr != nil {
		return nil, false, fmt.Errorf("%w (and no last-known-good policy at %s)", err, lastGood.policy)
	}
	slog.Error("enforcing the last-known-good policy until the file is fixed", "path", lastGood.policy)
	return prev, false, nil
}

// rememberPolicy 는 컴파일에 성공한 동작 설정과 정책의 사본을 보관합니다.
func rememberPolicy(paths, lastGood configPaths) {
	for _, f := range []struct{ from, to string }{{paths.settings, lastGood.settings}, {paths.policy, lastGood.policy}} {
		b, err := os.ReadFile(f.from)
		if err == nil {
			if err = os.MkdirAll(filepath.Dir(f.to), 0o700); err == nil {
				tmp := f.to + ".tmp"
				if err = os.WriteFile(tmp, b, 0o600); err == nil {
					err = os.Rename(tmp, f.to)
				}
			}
		}
		if err != nil {
			slog.Warn("could not save last-known-good policy", "path", f.to, "err", err)
		}
	}
}

func applyLogSettings(f *audit.RotatingFile, sn *policy.Snapshot) {
	if f != nil {
		l := sn.Cfg.Logging
		f.SetLimits(audit.RotateLimits{MaxSizeMB: l.MaxSizeMB, RetentionDays: l.RetentionDays, MaxFiles: l.MaxFiles})
	}
}

func logWarnings(sn *policy.Snapshot) {
	for _, w := range sn.Warnings {
		slog.Warn("policy warning", "warning", w)
	}
}

// startNonTCP 는 UDP, ICMP 및 그 밖의 TCP 가 아닌 트래픽의 감사를 시작합니다. 여기서
// 실패하면 보고만 하고 이 감사만 잃습니다. 포워딩은 이것에 의존하지 않습니다. 서버에 IPv6
// 출구가 없으면(v6Egress false) entrypoint 가 터널의 IPv6 를 모두 거부하므로, 그 흐름은 TCP 를
// 포함해 차단된 것으로 기록합니다.
func startNonTCP(iface string, store *policy.Store, guard *netguard.Guard, names *dnsproxy.Table, v6Egress bool) {
	tracker := nontcp.NewTracker(nonTCPJudge(store, guard, names, v6Egress))
	go func() {
		// 관찰 전용이라 멈춰도 포워딩에는 영향이 없지만, 감사가 끊기지 않도록 panic 뒤에는
		// 잠시 쉬었다가 다시 시작합니다. 정상적인 종료(오류 반환)는 재시작하지 않습니다.
		for {
			panicked := true
			func() {
				defer safe.Recover("non-TCP audit")
				if err := nontcp.Run(iface, tracker, !v6Egress); err != nil {
					slog.Error("non-TCP audit stopped", "iface", iface, "err", err)
				}
				panicked = false
			}()
			if !panicked {
				return
			}
			time.Sleep(time.Second)
		}
	}()
}

// nonTCPJudge 는 TCP 가 아닌 흐름이 방화벽에서 어떻게 처리되는지를 감사 레코드용으로 판정합니다.
// 판단 순서는 방화벽 규칙의 순서(VPN_GUARD, VPN_ACL, QUIC 차단)와 같습니다.
func nonTCPJudge(store *policy.Store, guard *netguard.Guard, names *dnsproxy.Table, v6Egress bool) nontcp.JudgeFunc {
	const (
		protoICMP, protoTCP, protoUDP, protoICMPv6 = 1, 6, 17, 58
	)
	return func(proto uint8, client, remote netip.Addr, port uint16) nontcp.Judgement {
		l4 := "other"
		switch proto {
		case protoTCP:
			l4 = "tcp"
		case protoUDP:
			l4 = "udp"
		case protoICMP:
			l4 = "icmp"
		case protoICMPv6:
			l4 = "icmpv6"
		}
		host, _ := names.Lookup(client, remote)
		builtin := func(rule string) nontcp.Judgement {
			return nontcp.Judgement{Blocked: true, RuleID: rule, Host: host}
		}
		if !v6Egress && remote.Is6() && !remote.Is4In6() {
			return builtin("builtin:no-ipv6-egress")
		}
		if res := guard.Check(l4, remote, port); res.Blocked {
			j := builtin(res.RuleID)
			j.Hint = res.Hint
			return j
		}
		pol := store.Load().Pol
		v := pol.EvalConn(policy.ConnInfo{L4: l4, Addr: remote, Port: port})
		j := nontcp.Judgement{Blocked: v.Block, RuleID: v.AuditRule(), Host: host}
		switch {
		case v.Block:
			return j
		case proto == protoUDP && port == 443 && pol.QUICMode() == policy.QUICBlockForFallback:
			return builtin("builtin:quic-block")
		case len(v.Monitored) > 0:
			j.Action = policy.ActionMonitor
		case remote == wgpeer.Gateway4:
			j.Action = policy.ActionAllow // 터널 DNS
		}
		return j
	}
}

func applyNonTCPACL(pol *policy.Policy) {
	if err := nontcp.ApplyACL(pol.NonTCPBlockRules()); err != nil {
		slog.Error("could not apply the non-TCP ACL", "err", err)
	}
}

type dispatcher struct {
	ca         *tlsmitm.CA
	store      *policy.Store
	caDir      string
	listenPort uint16

	// guard, dns, sessions 는 VPN 인터페이스를 관리할 때만 있습니다(nil 이면 쓰지 않음).
	guard    *netguard.Guard // 내부망 보호
	dns      *dnsproxy.Table // 터널 DNS 의 IP -> 도메인 대응(호스트 식별)
	sessions *sessions       // 폐기한 피어의 흐름을 끊기 위한 목록

	slots     chan struct{} // 동시 연결 상한. nil 이면 무제한
	overflown atomic.Int64  // 상한 초과로 닫은 연결 수(로그를 묶기 위한 카운터)
}

// acquire 는 연결 슬롯을 블로킹 없이 잡습니다. 상한에 도달했으면 false 입니다.
func (d *dispatcher) acquire() bool {
	if d.slots == nil {
		return true
	}
	select {
	case d.slots <- struct{}{}:
		return true
	default:
		return false
	}
}

// release 는 연결 슬롯을 돌려줍니다.
func (d *dispatcher) release() {
	if d.slots != nil {
		<-d.slots
	}
}

// overflow 는 상한을 넘겨 받은 연결을 닫고, 로그가 폭주하지 않도록 횟수를 묶어서 기록합니다.
func (d *dispatcher) overflow(c net.Conn) {
	_ = c.Close()
	n := d.overflown.Add(1)
	if n == 1 || n%1000 == 0 {
		slog.Warn("connection limit reached; closing new connections", "limit", cap(d.slots), "dropped", n)
	}
}

// flow 는 수락된 연결 하나와, 그 연결이 시작될 때의 정책 스냅샷입니다.
type flow struct {
	d     *dispatcher
	pol   *policy.Policy
	src   string
	dst   netip.AddrPort
	start time.Time
	conn  *transparent.CountingConn
	audit *audit.Flow // 이 흐름의 감사 레코드에 공통으로 붙는 필드

	// 마지막으로 판단한 L7 프로토콜과 가로채기 여부입니다. 흐름 종료 기록에 씁니다.
	l7          detect.Proto
	intercepted bool
}

func classified(b []byte) bool { return detect.Classify(b) != detect.NeedMore }

func (d *dispatcher) handle(c net.Conn) {
	defer d.release()
	// 이 연결의 처리 중에 panic 이 나도 그 연결만 닫고 나머지 사용자는 그대로 둡니다. defer 는
	// 역순으로 실행되므로 아래에서 등록하는 흐름 종료 기록(logClosed)이 먼저 남고, 슬롯 반환이
	// 마지막에 일어납니다.
	defer safe.Recover("dispatcher", func() { _ = c.Close() })
	tcp, ok := c.(*net.TCPConn)
	if !ok {
		_ = c.Close()
		return
	}
	dst, err := transparent.OriginalDst(tcp)
	if err != nil {
		slog.Warn("original destination lookup failed", "err", err)
		_ = c.Close()
		return
	}
	snap := d.store.Load()
	f := &flow{d: d, pol: snap.Pol, src: c.RemoteAddr().String(), dst: dst, start: time.Now()}
	f.audit = audit.StartFlow("tcp", f.src, dst.String(), f.start)
	defer f.audit.End() // 가장 먼저 등록해, 종료 기록까지 공통 필드가 붙은 뒤에 해제합니다
	client := clientAddr(c)
	f.identifyHost("", client)

	// 프록시 자신을 목적지로 한 연결은 어떤 정책보다 먼저 거부합니다. 그대로 두면 원 목적지(자기
	// 자신)로 다시 다이얼하고, 그 연결이 또 자신에게 들어오는 일이 끝없이 이어져서 연결 하나로
	// fd 와 메모리를 다 쓰게 만들 수 있습니다.
	if d.isSelf(tcp, dst) {
		f.logFlow("blocked", detect.Unknown, "", false, decision{action: policy.ActionBlock, rule: "builtin:self"},
			"reason", "connection to the proxy itself")
		transparent.Reset(c)
		return
	}
	// 내부망 보호: 차단 대상에는 접속하지 않고, 클라이언트의 바이트도 읽지 않습니다.
	if res := d.guard.Check("tcp", dst.Addr(), dst.Port()); res.Blocked {
		why := []any{"reason", res.Reason}
		if res.Hint != "" {
			why = append(why, "hint", res.Hint)
		}
		f.logFlow("blocked", detect.Unknown, "", false, decision{action: policy.ActionBlock, rule: res.RuleID}, why...)
		transparent.Reset(c)
		return
	}
	f.conn = transparent.NewCountingConn(tcp)
	// 피어를 폐기하면 이 흐름을 끊을 수 있게 등록합니다.
	done, ok := d.sessions.add(client, f.conn.Kill)
	if !ok {
		f.logFlow("blocked", detect.Unknown, "", false, decision{action: policy.ActionBlock, rule: "builtin:peer-revoked"},
			"reason", "the peer is revoked")
		transparent.Reset(c)
		return
	}
	defer done()
	defer f.logClosed()

	// 클라이언트의 바이트로 어떤 포트에서든 TLS, HTTP, h2c, SSH 를 식별합니다. 첫 대기는
	// 알 수 없는 포트에서는 짧고(서버-우선 프로토콜을 지연시키지 않도록), 알려진
	// 클라이언트-우선 포트에서는 넉넉합니다. 이 대기는 업스트림을 언제 다이얼할지만 정할 뿐,
	// 플로우를 여전히 식별할 수 있는지는 정하지 않습니다. serveSilent 를 참고하세요.
	wait := f.pol.SniffTimeout()
	switch port := dst.Port(); {
	case f.pol.MySQLPort(port):
		wait = 0 // 클라이언트는 서버의 greeting 을 기다립니다
	case f.pol.ClientFirstPort(port):
		wait = clientFirstTimeout
	}
	buf, conn := transparent.ReadPrefixUntil(f.conn, wait, partialHold, detect.MaxSniff, classified)
	if len(buf) == 0 {
		f.serveSilent(conn)
		return
	}
	f.serveClientFirst(conn, buf)
}

// isSelf 는 연결의 원 목적지가 프록시 자신인지 알려 줍니다. REDIRECT 되지 않은 연결(원 목적지가
// 소켓의 로컬 주소와 같음)은 리스너에 직접 접속한 것이고, 이 호스트 주소의 리스너 포트로 가는
// 연결도 결국 같은 리스너로 돌아옵니다.
func (d *dispatcher) isSelf(c *net.TCPConn, dst netip.AddrPort) bool {
	if la, ok := c.LocalAddr().(*net.TCPAddr); ok {
		if local := la.AddrPort(); local.Addr().Unmap() == dst.Addr().Unmap() && local.Port() == dst.Port() {
			return true
		}
	}
	return dst.Port() == d.listenPort && transparent.IsLocalAddr(dst.Addr())
}

// serveClientFirst 는 클라이언트의 첫 바이트가 buf 에 읽혀 있고 conn 이 그것을
// 재생(replay)하는 플로우를 처리합니다.
func (f *flow) serveClientFirst(conn net.Conn, buf []byte) {
	proto := detect.Classify(buf)
	if proto == detect.NeedMore {
		proto = detect.Unknown // 상대가 토큰 중간에서 멈췄으므로 알려진 프로토콜이 아닙니다
	}
	addr, port := f.dst.Addr(), f.dst.Port()

	sni := ""
	var hello *tls.ClientHelloInfo
	if proto == detect.TLS {
		hello, conn = transparent.PeekHello(conn, helloTimeout)
		if hello != nil {
			sni = hello.ServerName
		}
		f.identifyHost(sni, clientAddrString(f.src))
	}

	// 인스펙션 여부를 차단 응답보다 먼저 정합니다. 인스펙션하지 않는 TLS 는 차단할 때도 프록시 인증서를
	// 내밀지 않아야 하기 때문입니다(PRD §10.2).
	bypassReason := f.bypassReason(proto, sni, hello)

	// 연결 레벨 ACL: passthrough 를 포함해 모든 프로토콜에 적용되며, 탐지한 프로토콜의 형식으로
	// 거부합니다. HTTP 가 아닌 것에 HTTP 응답을 쓰면 클라이언트에게는 깨진 데이터일 뿐입니다.
	verdict := f.pol.EvalConn(policy.ConnInfo{L4: "tcp", Addr: addr, Port: port, SNI: sni, TLS: proto == detect.TLS})
	if verdict.Block {
		msg := verdict.Message
		if proto == detect.TLS && bypassReason != "" {
			// 인스펙션 대상이 아닌 TLS(대상 선별 밖, 수동·자동 bypass, 프록시 리프를 쓸 수 없는
			// 클라이언트)는 종단하지 않고 TLS access_denied alert 로 거부합니다.
			f.logFlow("blocked", proto, sni, false, verdictDecision(verdict), "bypass_reason", bypassReason)
			transparent.RejectTLS(conn)
			return
		}
		f.logFlow("blocked", proto, sni, true, verdictDecision(verdict))
		switch proto {
		case detect.HTTP1:
			httpproxy.WriteBlockedConn(conn, msg)
		case detect.H2C:
			httpproxy.WriteBlockedH2(conn, msg)
		case detect.TLS:
			httpproxy.WriteBlockedTLS(conn, f.dst, f.d.ca, msg)
		case detect.SSH:
			sshproxy.RejectConn(conn, f.dst, f.d.caDir, msg)
		default:
			f.refuse(conn, msg)
		}
		return
	}

	if bypassReason != "" {
		f.logFlow("accepted", proto, sni, false, bypass(verdict), "bypass_reason", bypassReason)
		transparent.Passthrough(conn, f.dst)
		return
	}

	switch proto {
	case detect.TLS:
		f.logFlow("accepted", proto, sni, true, verdictDecision(verdict))
		httpproxy.HandleTLS(conn, f.dst, f.d.ca, f.d.store)
	case detect.HTTP1, detect.H2C:
		// 평문 서버는 HTTP/1.1, h2c prior-knowledge, HTTP/1.1 Upgrade: h2c 경로를 똑같이
		// 지원합니다(httpproxy.Serve 참고).
		f.logFlow("accepted", proto, sni, true, verdictDecision(verdict))
		httpproxy.ServeSniffed(conn, buf, httpproxy.Target{Dst: f.dst}, f.d.store)
	case detect.SSH:
		f.serveSSH(conn, verdict)
	default:
		f.logFlow("accepted", proto, sni, false, passthrough(verdict))
		transparent.Passthrough(conn, f.dst)
	}
}

// bypassReason 은 이 흐름을 인스펙션하지 않고 통과시킬 이유를 돌려줍니다. 빈 값이면 인스펙션합니다.
func (f *flow) bypassReason(proto detect.Proto, sni string, hello *tls.ClientHelloInfo) string {
	if !f.isInspectionTarget(proto, sni) {
		return "intercept policy"
	}
	// 아래 둘은 TLS 에만 해당합니다. HTTP 차단·리다이렉트 규칙이 걸릴 수 있는 호스트는 제외합니다.
	// 핸드셰이크를 일부러 한 번 실패시키거나 TLS 설정만 바꿔 명시적인 정책을 피할 수 없게 하기
	// 위해서입니다.
	if proto != detect.TLS || f.pol.HTTPRulesMayMatch(sni) {
		return ""
	}
	// MITM 이 불가능하다고 드러난 TLS 목적지는 손대지 않고 통과시킵니다. 계속 MITM 하면 그 앱은 영영
	// 접속하지 못합니다. 학습은 (피어, SNI) 단위입니다(httpproxy.AutoBypassed).
	if f.pol.AutoBypass() {
		if reason, ok := httpproxy.AutoBypassed(f.src, f.dst, sni); ok {
			return "auto-bypass: " + reason
		}
	}
	// 프록시의 리프는 ECDSA P-256 이고, ECDSA 를 쓸 수 없는 클라이언트에게는 RSA 를 줍니다. 어느 것도
	// 쓸 수 없는 클라이언트는 핸드셰이크를 시작하기 전에 통과시킵니다(시작한 뒤에는 되돌릴 수 없음).
	if !f.d.ca.ClientSupportsLeaf(hello) {
		return "the client cannot use the proxy certificate"
	}
	return ""
}

// isInspectionTarget 은 탐지한 프로토콜로 대상 선별(intercept, PRD §6.4)을 평가합니다.
func (f *flow) isInspectionTarget(proto detect.Proto, sni string) bool {
	return f.pol.Intercepted(policy.InterceptTarget{Addr: f.dst.Addr(), Port: f.dst.Port(), SNI: sni,
		Protocol: interceptProtocol(proto)})
}

// interceptProtocol 은 탐지한 프로토콜을 대상 선별 규칙의 protocol 값으로 바꿉니다.
func interceptProtocol(p detect.Proto) string {
	switch p {
	case detect.TLS:
		return policy.InterceptTLS
	case detect.HTTP1, detect.H2C:
		return policy.InterceptHTTP
	case detect.SSH:
		return policy.InterceptSSH
	case detect.MySQL:
		return policy.InterceptMySQL
	}
	return ""
}

// serveSilent 는 클라이언트가 아직 아무것도 보내지 않은 플로우를 처리합니다. 업스트림을
// 다이얼하고, 어느 쪽이든 먼저 보내는 쪽이 플로우의 정체를 정합니다. 이 대기에는 시간
// 제한이 없습니다. 스니핑 시간을 버티는 것이 감사를 피하는 수단이 되어서는 안 되며,
// 서버-우선 프로토콜은 서버가 배너를 보내는 즉시 그 배너가 전달됩니다.
func (f *flow) serveSilent(conn net.Conn) {
	addr, port := f.dst.Addr(), f.dst.Port()

	// 차단된 목적지에는 절대 접속하지 않습니다. 판단 근거는 포트뿐이며, greeting 을
	// 기다리는 클라이언트에게는 그 클라이언트가 기대하는 프로토콜로 응답해야 합니다.
	verdict := f.pol.EvalConn(policy.ConnInfo{L4: "tcp", Addr: addr, Port: port})
	if verdict.Block {
		msg, why := verdict.Message, verdictDecision(verdict)
		switch {
		case f.pol.MySQLPort(port):
			f.logFlow("blocked", detect.MySQL, "", true, why)
			mysqlproxy.RejectConn(conn, msg)
		case f.pol.SSHPort(port):
			f.logFlow("blocked", detect.SSH, "", true, why)
			sshproxy.RejectConn(conn, f.dst, f.d.caDir, msg)
		default:
			f.logFlow("blocked", detect.Unknown, "", true, why)
			f.refuse(conn, msg)
		}
		return
	}

	// 프로토콜·SNI 조건이 있는 대상 선별 규칙은 아직 판정할 수 없으므로, 어떤 프로토콜로 드러나도 대상이
	// 아닌 흐름만 여기서 통과시킵니다. 나머지는 먼저 말한 쪽으로 프로토콜을 안 뒤에 판정합니다.
	if !f.pol.MayIntercept(addr, port) {
		f.logFlow("accepted", detect.Unknown, "", false, bypass(verdict), "bypass_reason", "intercept policy")
		transparent.Passthrough(conn, f.dst)
		return
	}

	up, err := net.DialTimeout("tcp", f.dst.String(), upstreamDialTimeout)
	if err != nil {
		f.logFlow("dial-failed", detect.Unknown, "", false, passthrough(verdict))
		_ = conn.Close()
		return
	}
	transparent.Bind(conn, up)

	who, _, sbuf, cc, sc := transparent.FirstSpeaker(conn, up)
	switch who {
	case transparent.SpeakerClient:
		buf, cc := transparent.ReadPrefixUntil(cc, partialHold, partialHold, detect.MaxSniff, classified)
		switch detect.Classify(buf) {
		case detect.Unknown, detect.NeedMore:
			f.logFlow("accepted", detect.Unknown, "", false, passthrough(verdict))
			transparent.Splice(cc, sc)
		default:
			_ = up.Close() // 핸들러가 직접 다이얼합니다
			f.serveClientFirst(cc, buf)
		}
	case transparent.SpeakerServer:
		proto := detect.Unknown
		switch {
		case detect.LooksMySQLGreeting(sbuf):
			proto = detect.MySQL
		case detect.LooksSSHBanner(sbuf):
			proto = detect.SSH
		}
		if proto != detect.Unknown && !f.isInspectionTarget(proto, "") {
			// 이미 연결한 업스트림을 그대로 씁니다. 서버의 첫 바이트는 sc 가 재생합니다.
			f.logFlow("accepted", proto, "", false, bypass(verdict), "bypass_reason", "intercept policy")
			transparent.Splice(cc, sc)
			return
		}
		switch proto {
		case detect.MySQL:
			f.logFlow("accepted", detect.MySQL, "", true, verdictDecision(verdict))
			mysqlproxy.Handle(cc, sc, f.dst, f.d.ca, f.d.store)
		case detect.SSH:
			_ = up.Close() // 인증 과정에서 사용자의 자격증명으로 업스트림을 다이얼합니다
			f.serveSSH(cc, verdict)
		default:
			f.logFlow("accepted", detect.Unknown, "", false, passthrough(verdict))
			transparent.Splice(cc, sc)
		}
	default:
		f.logFlow("accepted", detect.Unknown, "", false, passthrough(verdict))
		transparent.Splice(cc, sc)
	}
}

// refuse 는 전용 핸들러가 없는 차단된 흐름에 프로토콜에 맞는 거부 응답을 보냅니다. 포트로 알 수
// 있는 서버-우선 텍스트 프로토콜(FTP, SMTP, POP3, IMAP, Telnet)에는 그 프로토콜의 거부 인사말에
// 운영자 메시지를 담아 보내고, 그 밖의 것은 TCP RST 로 끊습니다.
func (f *flow) refuse(conn net.Conn, msg string) {
	if g := refusal.Greeting(f.dst.Port(), msg); g != nil {
		_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
		_, _ = conn.Write(g)
		transparent.CloseAfterReply(conn, time.Second)
		return
	}
	transparent.Reset(conn)
}

func (f *flow) serveSSH(conn net.Conn, verdict policy.Verdict) {
	if !f.pol.SSHIntercept() {
		f.logFlow("accepted", detect.SSH, "", false, bypass(verdict), "bypass_reason", "ssh.intercept is false")
		transparent.Passthrough(conn, f.dst)
		return
	}
	// 프록시의 호스트 키를 내밀고 나면 되돌릴 수 없으므로, 그 전에 MITM 이 성공할 수 있는
	// 서버인지 확인합니다. 공개키만 받는 서버(GitHub 등)는 프록시가 대신 인증할 수 없어서
	// MITM 하면 접속 자체가 불가능해집니다.
	up := sshproxy.CheckUpstream(f.dst)
	// 업스트림 호스트 키가 처음 본 것과 다르고 정책이 막으면, 비밀번호를 묻기 전에 사유와 함께
	// 거부합니다(실제 연결에서도 다시 확인합니다).
	if previous, changed := sshproxy.UpstreamKeyChanged(f.d.caDir, f.dst, up.HostKey); changed && f.pol.SSHBlockOnHostKeyChange() {
		audit.Log("ssh", "upstream-hostkey-changed", "src", f.src, "dst", f.dst.String(), "sha256", up.HostKey,
			"changedFrom", previous, "blocked", true, "action", policy.ActionBlock)
		f.logFlow("blocked", detect.SSH, "", true, decision{action: policy.ActionBlock, rule: "builtin:ssh-hostkey-changed"})
		sshproxy.RejectConn(conn, f.dst, f.d.caDir, fmt.Sprintf(
			"SSH to %s is blocked: the server host key changed (%s, was %s).", f.dst, up.HostKey, previous))
		return
	}
	switch {
	case !up.Reachable:
		// 존재하지 않는 서버를 흉내 내며 쓸모없는 비밀번호를 묻는 대신 바로 끊습니다.
		f.logFlow("dial-failed", detect.SSH, "", false, verdictDecision(verdict), "reason", up.Reason)
		transparent.Reset(conn)
		return
	case up.Uninspectable:
		block := f.pol.SSHBlockUninspectable()
		audit.Log("ssh", "uninspectable", "src", f.src, "dst", f.dst.String(), "reason", up.Reason,
			"serverVersion", up.ServerVersion, "hostKeySha256", up.HostKey, "blocked", block)
		if block {
			f.logFlow("blocked", detect.SSH, "", true, decision{action: policy.ActionBlock, rule: "builtin:ssh-uninspectable"})
			sshproxy.RejectConn(conn, f.dst, f.d.caDir, fmt.Sprintf(
				"SSH to %s is blocked by VPN audit policy: the server cannot be inspected (%s).", f.dst, up.Reason))
			return
		}
		// 가용성 우선: 손대지 않고 통과시키며, 흐름과 서버 식별 정보는 위에서 감사했습니다.
		f.logFlow("accepted", detect.SSH, "", false, bypass(verdict), "bypass_reason", "uninspectable: "+up.Reason)
		transparent.Passthrough(conn, f.dst)
		return
	}
	f.logFlow("accepted", detect.SSH, "", true, verdictDecision(verdict))
	sshproxy.Handle(conn, f.dst, f.d.store, f.d.caDir)
}

// decision 은 흐름 레코드의 action 과 rule_id 입니다.
type decision struct{ action, rule string }

// verdictDecision 은 연결 규칙의 판정을 그대로 씁니다(allow, block, monitor).
func verdictDecision(v policy.Verdict) decision {
	return decision{action: v.Action(), rule: v.AuditRule()}
}

// passthrough 는 해석하지 않고 중계하는 흐름, bypass 는 인스펙션 대상에서 제외한 흐름입니다.
// monitor 규칙에 걸렸다면 그 사실을 남깁니다.
func passthrough(v policy.Verdict) decision { return relayDecision(policy.ActionPassthrough, v) }
func bypass(v policy.Verdict) decision      { return relayDecision(policy.ActionBypass, v) }

func relayDecision(action string, v policy.Verdict) decision {
	if len(v.Monitored) > 0 {
		action = policy.ActionMonitor
	}
	return decision{action: action, rule: v.AuditRule()}
}

func clientAddr(c net.Conn) netip.Addr { return clientAddrString(c.RemoteAddr().String()) }

func clientAddrString(s string) netip.Addr {
	ap, _ := netip.ParseAddrPort(s)
	return ap.Addr().Unmap()
}

// identifyHost 는 흐름의 목적지 호스트를 TLS SNI, 이 피어의 DNS 응답 대응, 목적지 IP 순으로
// 정합니다(HTTP 요청 레코드는 Host/:authority 를 씁니다).
func (f *flow) identifyHost(sni string, client netip.Addr) {
	host, source := sni, "sni"
	if host == "" {
		if name, ok := f.d.dns.Lookup(client, f.dst.Addr()); ok {
			host, source = name, "dns"
		} else {
			host, source = f.dst.Addr().String(), "ip"
		}
	}
	f.audit.Update(func(s *audit.FlowSnapshot) { s.Host, s.HostSource = host, source })
}

// protoName 은 흐름 레코드의 proto 값입니다.
func protoName(p detect.Proto) string {
	if p == detect.Unknown {
		return "unknown"
	}
	return p.String()
}

func (f *flow) logFlow(event string, proto detect.Proto, sni string, intercepted bool, d decision, extra ...any) {
	f.l7, f.intercepted = proto, intercepted
	f.audit.Update(func(s *audit.FlowSnapshot) {
		s.Proto, s.Action, s.RuleID = protoName(proto), d.action, d.rule
	})
	kv := []any{"category", "flow", "src", f.src, "dst", f.dst.String(), "l7", proto.String(), "intercepted", intercepted,
		"action", d.action}
	if d.rule != "" {
		kv = append(kv, "rule_id", d.rule)
	}
	if sni != "" {
		kv = append(kv, "sni", sni)
	}
	audit.Log(protoName(proto), event, append(kv, extra...)...)
}

// logClosed 는 흐름이 끝날 때 방향별 바이트 수와 지속 시간을 남깁니다. UDP/ICMP 의 flow-close 와
// 같은 키를 쓰며, bytes_up 은 클라이언트가 보낸 양, bytes_down 은 클라이언트가 받은 양입니다(암호화된
// 흐름은 암호문 기준).
func (f *flow) logClosed() {
	up, down := f.conn.Counts()
	audit.Log(protoName(f.l7), "closed", "category", "flow", "src", f.src, "dst", f.dst.String(), "l7", f.l7.String(),
		"intercepted", f.intercepted, "bytes_up", up, "bytes_down", down, "duration_ms", time.Since(f.start).Milliseconds())
}

func envOr(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

// envBool 은 환경 변수를 불리언으로 읽습니다. 비어 있거나 해석할 수 없으면 def 입니다.
func envBool(key string, def bool) bool {
	if v, err := strconv.ParseBool(os.Getenv(key)); err == nil {
		return v
	}
	return def
}

// envInt 는 환경 변수를 정수로 읽습니다. 비어 있거나 해석할 수 없으면 def 입니다.
func envInt(key string, def int) int {
	if v, err := strconv.Atoi(os.Getenv(key)); err == nil {
		return v
	}
	return def
}
