package sshproxy

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"vpnproxy/internal/config"
	"vpnproxy/internal/policy/policytest"
)

// authServer 는 주어진 방식만 받는 SSH 서버입니다. 비밀번호 시도 횟수를 셉니다.
type authServer struct {
	addr          string
	passwordTries atomic.Int32
	authed        atomic.Int32
}

func startAuthServer(t *testing.T, password bool, allowedKey ssh.PublicKey, onSession func(*ssh.ServerConn, <-chan *ssh.Request)) *authServer {
	t.Helper()
	_, hpriv, _ := ed25519.GenerateKey(rand.Reader)
	hs, _ := ssh.NewSignerFromKey(hpriv)
	s := &authServer{}
	conf := &ssh.ServerConfig{}
	if password {
		conf.PasswordCallback = func(_ ssh.ConnMetadata, p []byte) (*ssh.Permissions, error) {
			s.passwordTries.Add(1)
			if string(p) == testPassword {
				return &ssh.Permissions{}, nil
			}
			return nil, errors.New("bad password")
		}
	}
	if allowedKey != nil {
		conf.PublicKeyCallback = func(_ ssh.ConnMetadata, k ssh.PublicKey) (*ssh.Permissions, error) {
			if string(k.Marshal()) == string(allowedKey.Marshal()) {
				return &ssh.Permissions{}, nil
			}
			return nil, errors.New("denied")
		}
	}
	conf.AddHostKey(hs)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	s.addr = ln.Addr().String()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				sc, chans, reqs, err := ssh.NewServerConn(c, conf)
				if err != nil {
					return
				}
				s.authed.Add(1)
				go ssh.DiscardRequests(reqs)
				for nc := range chans {
					_, creqs, err := nc.Accept()
					if err != nil {
						continue
					}
					if onSession != nil {
						go onSession(sc, creqs)
					} else {
						go ssh.DiscardRequests(creqs)
					}
				}
			}(c)
		}
	}()
	return s
}

func resetProbeCache() {
	probeCache.Lock()
	probeCache.m = map[netip.AddrPort]cachedUpstream{}
	probeCache.Unlock()
}

func TestCheckUpstreamPasswordServer(t *testing.T) {
	resetProbeCache()
	s := startAuthServer(t, true, nil, nil)
	u := CheckUpstream(netip.MustParseAddrPort(s.addr))
	if !u.Reachable || u.Uninspectable {
		t.Fatalf("password server should be inspectable: %+v", u)
	}
	if !strings.HasPrefix(u.ServerVersion, "SSH-2.0-") || !strings.HasPrefix(u.HostKey, "SHA256:") {
		t.Fatalf("server identity not recorded: %+v", u)
	}
	// 확인 연결은 자격증명을 절대 보내지 않고 인증도 끝내지 않습니다.
	if n := s.passwordTries.Load(); n != 0 {
		t.Fatalf("probe sent %d password attempts", n)
	}
	if n := s.authed.Load(); n != 0 {
		t.Fatalf("probe authenticated %d times", n)
	}
}

// GitHub 처럼 공개키만 받는 서버는 MITM 할 수 없다고 판정하고, 그 결과는 캐시됩니다.
func TestCheckUpstreamKeyOnlyServerIsUninspectableAndCached(t *testing.T) {
	resetProbeCache()
	_, kpriv, _ := ed25519.GenerateKey(rand.Reader)
	key, _ := ssh.NewSignerFromKey(kpriv)
	s := startAuthServer(t, false, key.PublicKey(), nil)
	dst := netip.MustParseAddrPort(s.addr)
	u := CheckUpstream(dst)
	if !u.Reachable || !u.Uninspectable || !strings.Contains(u.Reason, "public key") {
		t.Fatalf("key-only server: %+v", u)
	}
	probeCache.Lock()
	_, cached := probeCache.m[dst]
	probeCache.Unlock()
	if !cached {
		t.Fatal("definite result was not cached")
	}
}

func TestCheckUpstreamUnreachableAndNonSSH(t *testing.T) {
	resetProbeCache()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closed := netip.MustParseAddrPort(ln.Addr().String())
	ln.Close()
	if u := CheckUpstream(closed); u.Reachable || u.Uninspectable {
		t.Fatalf("closed port: %+v", u)
	}

	// SSH 처럼 시작했다가 끊는 서버: 일시적일 수 있으므로 평소처럼 MITM 하고(Uninspectable 아님)
	// 캐시하지 않습니다.
	ln, err = net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_, _ = c.Write([]byte("SSH-2.0-flaky\r\n"))
			_ = c.Close()
		}
	}()
	flaky := netip.MustParseAddrPort(ln.Addr().String())
	if u := CheckUpstream(flaky); !u.Reachable || u.Uninspectable || u.ServerVersion != "SSH-2.0-flaky" {
		t.Fatalf("flaky server: %+v", u)
	}
	probeCache.Lock()
	defer probeCache.Unlock()
	if len(probeCache.m) != 0 {
		t.Fatalf("uncertain results were cached: %v", probeCache.m)
	}
}

// 서버가 되돌려 여는 에이전트(-A)·X11(-X) 채널은 클라이언트에게 전달되어야 합니다. 요청을 승인해
// 놓고 채널을 거절하면 기능이 조용히 실패합니다.
func TestServerOpenedAgentAndX11ChannelsRelayed(t *testing.T) {
	for _, tc := range []struct{ chanType, trigger string }{
		{"auth-agent@openssh.com", "auth-agent-req@openssh.com"},
		{"x11", "x11-req"},
	} {
		t.Run(tc.chanType, func(t *testing.T) {
			logs := captureAudit(t)
			opened := make(chan error, 1)
			s := startAuthServer(t, true, nil, func(sc *ssh.ServerConn, reqs <-chan *ssh.Request) {
				for r := range reqs {
					_ = r.Reply(true, nil)
					if r.Type == tc.trigger {
						ch, creqs, err := sc.OpenChannel(tc.chanType, nil)
						if err == nil {
							go ssh.DiscardRequests(creqs)
							_ = ch.Close()
						}
						opened <- err
					}
				}
			})
			c := dial(t, startProxy(t, s.addr, &config.Config{}), "u")
			in := c.HandleChannelOpen(tc.chanType)
			go func() {
				for nc := range in {
					ch, reqs, _ := nc.Accept()
					go ssh.DiscardRequests(reqs)
					_ = ch.Close()
				}
			}()
			sess, err := c.NewSession()
			if err != nil {
				t.Fatal(err)
			}
			defer sess.Close()
			if ok, err := sess.SendRequest(tc.trigger, true, nil); err != nil || !ok {
				t.Fatalf("request ok=%v err=%v", ok, err)
			}
			select {
			case err := <-opened:
				if err != nil {
					t.Fatalf("server-opened %s channel failed through the proxy: %v", tc.chanType, err)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("server never opened the channel")
			}
			waitFor(t, logs, `"event":"forward-request","src":"127.0.0.1:`)
			waitFor(t, logs, `"type":"`+tc.trigger+`"`)
			waitFor(t, logs, `"event":"reverse-channel"`)
		})
	}
}

// SFTP open 은 경로만으로는 업로드인지 다운로드인지 알 수 없으므로 pflags 도 남겨야 합니다.
func TestSFTPOpenAccessLogged(t *testing.T) {
	logs := captureAudit(t)
	sn := newSFTPSniffer(&recorder{}, peer{src: "10.13.13.2:5000", dst: "127.0.0.1:22", user: "u"})
	open := func(id uint32, path string, pflags uint32) []byte {
		b := appendSFTPString(binary.BigEndian.AppendUint32(nil, id), path)
		b = binary.BigEndian.AppendUint32(b, pflags)
		return sftpPacket(fxpOpen, binary.BigEndian.AppendUint32(b, 0)) // attrs: 플래그 없음
	}
	_, _ = sn.Write(open(1, "/srv/report.pdf", 0x01))
	_, _ = sn.Write(open(2, "/srv/upload.bin", 0x02|0x08|0x10))
	waitFor(t, logs, `"path":"/srv/report.pdf","access":"read","flags":"read"`)
	waitFor(t, logs, `"path":"/srv/upload.bin","access":"write","flags":"write,creat,trunc"`)
}

// 세션 이벤트에는 flow 레코드와 이어 볼 수 있도록 클라이언트 주소가, session-open 에는 실제
// 서버의 식별 문자열이 붙습니다.
func TestSessionEventsCarrySrcAndServerVersion(t *testing.T) {
	logs := captureAudit(t)
	d := startFakeSSHD(t)
	c := dial(t, startProxy(t, d.addr, &config.Config{}), "u")
	if out, err := runOne(t, c, "id"); err != nil || out != "ran: id" {
		t.Fatalf("out=%q err=%v", out, err)
	}
	waitFor(t, logs, `"event":"session-open","src":"127.0.0.1:`)
	waitFor(t, logs, `"serverVersion":"SSH-2.0-Go"`)
	waitFor(t, logs, `"event":"exec","src":"127.0.0.1:`)
}

// 정책으로 에이전트·X11 포워딩을 막으면 요청은 거부되고(클라이언트에게는 "forwarding request failed"),
// 이유는 stderr 로 전달되며, 서버에는 요청이 닿지 않아야 합니다. 세션 자체는 계속 쓸 수 있습니다.
func TestForwardingRequestsBlockedByPolicy(t *testing.T) {
	logs := captureAudit(t)
	seen := make(chan string, 8)
	s := startAuthServer(t, true, nil, func(_ *ssh.ServerConn, reqs <-chan *ssh.Request) {
		for r := range reqs {
			seen <- r.Type
			_ = r.Reply(true, nil)
		}
	})
	cfg := denySSH(config.Match{Channel: policytest.L("agent", "x11")})
	c := dial(t, startProxy(t, s.addr, cfg), "u")
	sess, err := c.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	defer sess.Close()
	stderr, err := sess.StderrPipe()
	if err != nil {
		t.Fatal(err)
	}
	for _, typ := range []string{"auth-agent-req@openssh.com", "x11-req"} {
		if ok, err := sess.SendRequest(typ, true, nil); err != nil || ok {
			t.Fatalf("%s: ok=%v err=%v (want refused)", typ, ok, err)
		}
	}
	msg := make([]byte, 256)
	n, _ := io.ReadAtLeast(stderr, msg, len("Agent forwarding is blocked"))
	if !strings.Contains(string(msg[:n]), "forwarding is blocked by VPN audit policy") {
		t.Fatalf("stderr=%q", msg[:n])
	}
	// 막지 않은 요청은 여전히 서버에 닿습니다.
	if ok, err := sess.SendRequest("env", true, ssh.Marshal(envReq{Name: "LANG", Value: "C"})); err != nil || !ok {
		t.Fatalf("env: ok=%v err=%v", ok, err)
	}
	if got := <-seen; got != "env" {
		t.Fatalf("server saw %q before env; blocked requests must not reach it", got)
	}
	waitFor(t, logs, `"type":"auth-agent-req@openssh.com","blocked":true`)
	waitFor(t, logs, `"type":"x11-req","blocked":true`)
}

func TestReverseChannelPolicy(t *testing.T) {
	open := mustSnapshot(t, &config.Config{}).Pol
	strict := mustSnapshot(t, denySSH(config.Match{Channel: policytest.L("agent", "x11")}, forwardRule())).Pol
	p := peer{src: "10.13.13.2:5000", dst: "127.0.0.1:22", user: "u"}
	for _, ct := range []string{"x11", "auth-agent@openssh.com", "forwarded-tcpip", "forwarded-streamlocal@openssh.com"} {
		if reverseChannelVerdict(open, p, ct, nil).Block {
			t.Errorf("%s blocked without a rule", ct)
		}
		if !reverseChannelVerdict(strict, p, ct, nil).Block {
			t.Errorf("%s allowed despite the rule", ct)
		}
	}
}

// 프록시는 고정된 Ed25519 호스트 키 하나를 내밀고, 재시작해도 같아야 합니다. 그래야 사용자가 공개한
// fingerprint 를 확인하고 한 번만 신뢰하면 됩니다.
func TestHostKeyIsFixedAndPersisted(t *testing.T) {
	dir := t.TempDir()
	k1, err := HostSigner(dir)
	if err != nil {
		t.Fatal(err)
	}
	if k1.PublicKey().Type() != ssh.KeyAlgoED25519 {
		t.Fatalf("key type %s, want ed25519", k1.PublicKey().Type())
	}
	hostKeys.Lock()
	hostKeys.m = nil // 재시작
	hostKeys.Unlock()
	k2, err := HostSigner(dir)
	if err != nil {
		t.Fatal(err)
	}
	if ssh.FingerprintSHA256(k1.PublicKey()) != ssh.FingerprintSHA256(k2.PublicKey()) {
		t.Fatal("the host key changed across a restart")
	}
	sha, md5, err := HostKeyFingerprints(dir)
	if err != nil || sha != ssh.FingerprintSHA256(k1.PublicKey()) || md5 == "" {
		t.Fatalf("fingerprints %q %q %v", sha, md5, err)
	}
	st, err := os.Stat(filepath.Join(dir, hostKeyFile))
	if err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("host key file mode %v %v, want 0600", st.Mode(), err)
	}

	// 손상된 키 파일은 조용히 새 키로 바꾸지 않습니다.
	bad := t.TempDir()
	if err := os.WriteFile(filepath.Join(bad, hostKeyFile), []byte("short"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := HostSigner(bad); err == nil {
		t.Fatal("a corrupt host key file must be an error, not a new key")
	}
}

// 업스트림 호스트 키는 처음 본 것을 기록하고(TOFU), 달라지면 알립니다. 기록은 운영자가 지울 때까지
// 유지됩니다.
func TestUpstreamHostKeyTOFU(t *testing.T) {
	dir := t.TempDir()
	dst := netip.MustParseAddrPort("10.0.0.1:22")
	if _, changed := UpstreamKeyChanged(dir, dst, "SHA256:a"); changed {
		t.Fatal("an unknown server cannot have changed")
	}
	if _, changed, err := trustUpstreamKey(dir, dst, "SHA256:a"); changed || err != nil {
		t.Fatalf("first use: changed=%v err=%v", changed, err)
	}
	if _, changed, err := trustUpstreamKey(dir, dst, "SHA256:a"); changed || err != nil {
		t.Fatalf("same key: changed=%v err=%v", changed, err)
	}
	for i := 0; i < 2; i++ { // 경고만 하는 모드에서도 기록은 바뀌지 않습니다
		prev, changed, err := trustUpstreamKey(dir, dst, "SHA256:b")
		if !changed || prev != "SHA256:a" || err != nil {
			t.Fatalf("changed key: prev=%q changed=%v err=%v", prev, changed, err)
		}
	}
	if prev, changed := UpstreamKeyChanged(dir, dst, "SHA256:b"); !changed || prev != "SHA256:a" {
		t.Fatalf("UpstreamKeyChanged: %q %v", prev, changed)
	}
	// 운영자가 항목을 지우면 다음 키를 새로 기록합니다.
	if err := os.WriteFile(filepath.Join(dir, knownUpstreamsFile), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, changed, err := trustUpstreamKey(dir, dst, "SHA256:b"); changed || err != nil {
		t.Fatalf("after reset: changed=%v err=%v", changed, err)
	}
}
