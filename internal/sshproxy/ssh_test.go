package sshproxy

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"vpnproxy/internal/config"
	"vpnproxy/internal/policy"
	"vpnproxy/internal/policy/policytest"
)

const testPassword = "pw"

func mustSnapshot(t *testing.T, cfg *config.Config) *policy.Snapshot {
	t.Helper()
	pol, err := policy.Compile(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return &policy.Snapshot{Cfg: cfg, Pol: pol}
}

// fakeSSHD 는 릴레이에 중요한 부분에서 OpenSSH 처럼 동작합니다. 출력, EOF, exit-status,
// Close 순으로 보내고, no-more-sessions@openssh.com 뒤에 session 이 열리면 연결을
// 끊습니다.
type fakeSSHD struct {
	addr string

	mu             sync.Mutex
	globalReqs     []string
	shells         int
	execs          []string
	connections    int
	noMoreSessions bool
	remoteBinds    map[string]*ssh.ServerConn
}

func startFakeSSHD(t *testing.T) *fakeSSHD {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	conf := &ssh.ServerConfig{
		PasswordCallback: func(_ ssh.ConnMetadata, pass []byte) (*ssh.Permissions, error) {
			if string(pass) != testPassword {
				return nil, errors.New("bad password")
			}
			return &ssh.Permissions{}, nil
		},
	}
	conf.AddHostKey(signer)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	d := &fakeSSHD{addr: ln.Addr().String(), remoteBinds: map[string]*ssh.ServerConn{}}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go d.serve(c, conf)
		}
	}()
	return d
}

func (d *fakeSSHD) serve(c net.Conn, conf *ssh.ServerConfig) {
	defer c.Close()
	sc, chans, reqs, err := ssh.NewServerConn(c, conf)
	if err != nil {
		return
	}
	defer sc.Close()
	d.mu.Lock()
	d.connections++
	d.mu.Unlock()
	go func() {
		for req := range reqs {
			d.mu.Lock()
			d.globalReqs = append(d.globalReqs, req.Type)
			if req.Type == "no-more-sessions@openssh.com" {
				d.noMoreSessions = true
			}
			if req.Type == "tcpip-forward" {
				var tf tcpipForward
				_ = ssh.Unmarshal(req.Payload, &tf)
				d.remoteBinds[fmt.Sprintf("%s:%d", tf.BindAddr, tf.BindPort)] = sc
			}
			d.mu.Unlock()
			if req.WantReply {
				_ = req.Reply(true, nil)
			}
		}
	}()
	for nc := range chans {
		switch nc.ChannelType() {
		case "session":
			d.mu.Lock()
			noMore := d.noMoreSessions
			d.mu.Unlock()
			if noMore {
				return // "Possible attack": 연결 전체를 끊습니다
			}
			go d.session(nc)
		case "direct-tcpip":
			go d.directTCPIP(nc)
		default:
			_ = nc.Reject(ssh.UnknownChannelType, "unknown")
		}
	}
}

func (d *fakeSSHD) session(nc ssh.NewChannel) {
	ch, reqs, err := nc.Accept()
	if err != nil {
		return
	}
	defer ch.Close()
	for req := range reqs {
		switch req.Type {
		case "exec":
			var e execReq
			_ = ssh.Unmarshal(req.Payload, &e)
			d.mu.Lock()
			d.execs = append(d.execs, e.Command)
			d.mu.Unlock()
			replyTo(req, true)
			go ssh.DiscardRequests(reqs)
			d.runExec(ch, e.Command)
			return
		case "shell":
			d.mu.Lock()
			d.shells++
			d.mu.Unlock()
			replyTo(req, true)
			go ssh.DiscardRequests(reqs)
			_, _ = io.Copy(ch, ch) // EOF 까지 echo
			_ = ch.CloseWrite()
			_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(exitStatus{Status: 0}))
			return
		case "subsystem":
			replyTo(req, true)
			go ssh.DiscardRequests(reqs)
			_, _ = io.Copy(io.Discard, ch)
			return
		default:
			replyTo(req, true)
		}
	}
}

// runExec 은 테스트가 사용하는 작은 명령 언어를 구현합니다.
func (d *fakeSSHD) runExec(ch ssh.Channel, cmd string) {
	status := uint32(0)
	switch {
	case strings.HasPrefix(cmd, "bytes "):
		var n int
		var code uint32
		_, _ = fmt.Sscanf(cmd, "bytes %d %d", &n, &code)
		status = code
		chunk := bytes.Repeat([]byte("x"), 32*1024)
		for n > 0 {
			w := chunk
			if n < len(w) {
				w = w[:n]
			}
			if _, err := ch.Write(w); err != nil {
				return
			}
			n -= len(w)
		}
	case cmd == "stderr":
		_, _ = io.WriteString(ch, "to-stdout")
		_, _ = io.WriteString(ch.Stderr(), "to-stderr")
	case cmd == "cat":
		_, _ = io.Copy(ch, ch)
	default:
		_, _ = io.WriteString(ch, "ran: "+cmd)
	}
	_ = ch.CloseWrite()
	_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(exitStatus{Status: status}))
}

func (d *fakeSSHD) directTCPIP(nc ssh.NewChannel) {
	var t directTCPIP
	_ = ssh.Unmarshal(nc.ExtraData(), &t)
	up, err := net.Dial("tcp", net.JoinHostPort(t.DestHost, strconv.Itoa(int(t.DestPort))))
	if err != nil {
		_ = nc.Reject(ssh.ConnectionFailed, err.Error())
		return
	}
	defer up.Close()
	ch, reqs, err := nc.Accept()
	if err != nil {
		return
	}
	defer ch.Close()
	go ssh.DiscardRequests(reqs)
	done := make(chan struct{})
	go func() {
		_, _ = io.Copy(ch, up)
		_ = ch.CloseWrite()
		close(done)
	}()
	_, _ = io.Copy(up, ch)
	_ = up.(*net.TCPConn).CloseWrite()
	<-done
}

func (d *fakeSSHD) sawGlobal(name string) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, r := range d.globalReqs {
		if r == name {
			return true
		}
	}
	return false
}

func (d *fakeSSHD) connectionCount() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.connections
}

// startProxy 는 가짜 서버 앞에서 Handle 을 실행하고 그 주소를 반환합니다.
func startProxy(t *testing.T, up string, cfg *config.Config) string {
	t.Helper()
	store := policy.NewStore(mustSnapshot(t, cfg))
	dir := t.TempDir()
	if _, err := HostSigner(dir); err != nil { // 키를 미리 만들어 둠
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	dst := netip.MustParseAddrPort(up)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go Handle(c, dst, store, dir)
		}
	}()
	return ln.Addr().String()
}

func dial(t *testing.T, addr, user string, auth ...ssh.AuthMethod) *ssh.Client {
	t.Helper()
	if len(auth) == 0 {
		auth = []ssh.AuthMethod{ssh.Password(testPassword)}
	}
	c, err := ssh.Dial("tcp", addr, &ssh.ClientConfig{
		User:            user,
		Auth:            auth,
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         5 * time.Second,
	})
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

// OpenSSH 의 순서: session 채널을 연 뒤 곧바로 no-more-sessions 를 보냅니다. 프록시는
// 그 요청이 업스트림의 채널 open 을 앞지르지 못하게 해야 합니다.
func TestNoMoreSessionsDoesNotKillSession(t *testing.T) {
	d := startFakeSSHD(t)
	addr := startProxy(t, d.addr, &config.Config{})
	for i := 0; i < 20; i++ {
		c := dial(t, addr, "u")
		done := make(chan error, 1)
		var out []byte
		go func() {
			s, err := c.NewSession()
			if err != nil {
				done <- err
				return
			}
			defer s.Close()
			out, err = s.Output("hello")
			done <- err
		}()
		if _, _, err := c.SendRequest("no-more-sessions@openssh.com", false, nil); err != nil {
			t.Fatal(err)
		}
		select {
		case err := <-done:
			if err != nil {
				t.Fatalf("run %d: %v", i, err)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("run %d: session hung", i)
		}
		if string(out) != "ran: hello" {
			t.Fatalf("run %d: out=%q", i, out)
		}
		c.Close()
	}
	if d.sawGlobal("no-more-sessions@openssh.com") {
		t.Fatal("request reached the upstream")
	}
}

// 서버의 EOF 뒤에 쌓여 있는 출력과 그 뒤에 보낸 종료 상태는 살아남아야 합니다. 예전에는
// EOF 에서 닫아 버려서 대부분의 실행에서 출력이 잘리고 종료 상태를 잃었습니다.
func TestExecOutputAndExitStatusIntact(t *testing.T) {
	d := startFakeSSHD(t)
	addr := startProxy(t, d.addr, &config.Config{})
	c := dial(t, addr, "u")
	const size = 4 << 20
	for i := 0; i < 10; i++ {
		s, err := c.NewSession()
		if err != nil {
			t.Fatal(err)
		}
		out, err := s.Output(fmt.Sprintf("bytes %d 3", size))
		s.Close()
		if len(out) != size {
			t.Fatalf("run %d: got %d/%d bytes", i, len(out), size)
		}
		var ee *ssh.ExitError
		if !errors.As(err, &ee) || ee.ExitStatus() != 3 {
			t.Fatalf("run %d: exit status lost: %v", i, err)
		}
	}
	for i := 0; i < 30; i++ {
		s, err := c.NewSession()
		if err != nil {
			t.Fatal(err)
		}
		out, err := s.Output("small")
		s.Close()
		if err != nil || string(out) != "ran: small" {
			t.Fatalf("small run %d: out=%q err=%v", i, out, err)
		}
	}
}

func TestStderrRelayed(t *testing.T) {
	d := startFakeSSHD(t)
	addr := startProxy(t, d.addr, &config.Config{})
	c := dial(t, addr, "u")
	for i := 0; i < 10; i++ {
		s, err := c.NewSession()
		if err != nil {
			t.Fatal(err)
		}
		var stdout, stderr bytes.Buffer
		s.Stdout, s.Stderr = &stdout, &stderr
		if err := s.Run("stderr"); err != nil {
			t.Fatal(err)
		}
		s.Close()
		if stdout.String() != "to-stdout" || stderr.String() != "to-stderr" {
			t.Fatalf("stdout=%q stderr=%q", stdout.String(), stderr.String())
		}
	}
}

func TestStdinEOFKeepsOutputFlowing(t *testing.T) {
	d := startFakeSSHD(t)
	addr := startProxy(t, d.addr, &config.Config{})
	c := dial(t, addr, "u")
	s, err := c.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	s.Stdin = strings.NewReader("round trip")
	out, err := s.Output("cat")
	if err != nil || string(out) != "round trip" {
		t.Fatalf("out=%q err=%v", out, err)
	}
}

// 포워딩된 연결을 half-close 한 클라이언트도 응답을 받아야 합니다.
func TestDirectTCPIPHalfClose(t *testing.T) {
	target, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer target.Close()
	go func() {
		c, err := target.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		req, _ := io.ReadAll(c) // 클라이언트의 EOF 를 기다림
		_, _ = c.Write([]byte("reply-to:" + string(req)))
	}()

	d := startFakeSSHD(t)
	addr := startProxy(t, d.addr, &config.Config{})
	c := dial(t, addr, "u")
	conn, err := c.Dial("tcp", target.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_, _ = conn.Write([]byte("req"))
	if err := conn.(interface{ CloseWrite() error }).CloseWrite(); err != nil {
		t.Fatal(err)
	}
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	got, err := io.ReadAll(conn)
	if err != nil || string(got) != "reply-to:req" {
		t.Fatalf("got=%q err=%v", got, err)
	}
}

func TestPortForwardPolicy(t *testing.T) {
	d := startFakeSSHD(t)

	allowed := dial(t, startProxy(t, d.addr, &config.Config{}), "u")
	ok, _, err := allowed.SendRequest("tcpip-forward", true, ssh.Marshal(tcpipForward{BindAddr: "127.0.0.1", BindPort: 1234}))
	if err != nil || !ok {
		t.Fatalf("allowed forward: ok=%v err=%v", ok, err)
	}
	if !d.sawGlobal("tcpip-forward") {
		t.Fatal("allowed forward didn't reach the server")
	}

	d2 := startFakeSSHD(t)
	blocked := dial(t, startProxy(t, d2.addr, denySSH(forwardRule())), "u")
	ok, _, err = blocked.SendRequest("tcpip-forward", true, ssh.Marshal(tcpipForward{BindAddr: "127.0.0.1", BindPort: 1234}))
	if err != nil || ok {
		t.Fatalf("blocked forward: ok=%v err=%v", ok, err)
	}
	if d2.sawGlobal("tcpip-forward") {
		t.Fatal("blocked remote forward reached the server")
	}
	if _, err := blocked.Dial("tcp", "127.0.0.1:1"); err == nil {
		t.Fatal("blocked local forward succeeded")
	} else if !strings.Contains(err.Error(), "blocked by VPN audit policy") {
		t.Fatalf("local forward err=%v", err)
	}
}

func TestExecBlockedMessageAndStatus(t *testing.T) {
	d := startFakeSSHD(t)
	addr := startProxy(t, d.addr, denySSH(config.Match{CommandRegex: "^forbidden"}))
	c := dial(t, addr, "u")
	s, err := c.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	// 사유는 stderr 로, 종료 상태는 1 입니다(PRD §10.2). stdout 은 명령의 출력처럼 보이면 안 됩니다.
	var stdout, stderr bytes.Buffer
	s.Stdout, s.Stderr = &stdout, &stderr
	err = s.Run("forbidden thing")
	if !strings.Contains(stderr.String(), "blocked by VPN audit policy") || stdout.Len() != 0 {
		t.Fatalf("stdout=%q stderr=%q", stdout.String(), stderr.String())
	}
	var ee *ssh.ExitError
	if !errors.As(err, &ee) || ee.ExitStatus() != 1 {
		t.Fatalf("err=%v", err)
	}
	if len(d.execs) != 0 {
		t.Fatalf("command reached the server: %v", d.execs)
	}
}

func TestBlockShell(t *testing.T) {
	d := startFakeSSHD(t)
	addr := startProxy(t, d.addr, denySSH(config.Match{Channel: policytest.L("shell")}))
	c := dial(t, addr, "u")
	s, err := c.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	var stdout, stderr bytes.Buffer
	s.Stdout, s.Stderr = &stdout, &stderr
	if err := s.Shell(); err != nil {
		t.Fatalf("shell request should succeed so the message displays: %v", err)
	}
	err = s.Wait()
	var ee *ssh.ExitError
	if !errors.As(err, &ee) || ee.ExitStatus() != 1 {
		t.Fatalf("wait: %v", err)
	}
	if !strings.Contains(stderr.String(), "blocked by VPN audit policy") || stdout.Len() != 0 {
		t.Fatalf("stdout=%q stderr=%q", stdout.String(), stderr.String())
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.shells != 0 {
		t.Fatal("shell reached the server")
	}
}

// 차단된 사용자는 SSH_MSG_USERAUTH_BANNER 로 사유를 본 뒤 인증에 실패합니다(PRD §10.2). 그 뒤에 보낸
// 비밀번호는 업스트림에 가지도, 기록되지도 않고, keyboard-interactive 질문도 하지 않습니다.
func TestBlockUsers(t *testing.T) {
	d := startFakeSSHD(t)
	addr := startProxy(t, d.addr, denySSH(config.Match{User: policytest.L("root")}))
	logs := captureAudit(t)

	var banners []string
	asked := false
	_, err := ssh.Dial("tcp", addr, &ssh.ClientConfig{
		User: "root",
		Auth: []ssh.AuthMethod{
			ssh.Password("s3cret-root-pw"),
			ssh.KeyboardInteractive(func(_, _ string, q []string, _ []bool) ([]string, error) {
				asked = true
				return make([]string, len(q)), nil
			}),
		},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		BannerCallback:  func(m string) error { banners = append(banners, m); return nil },
		Timeout:         5 * time.Second,
	})
	if err == nil {
		t.Fatal("a blocked user authenticated")
	}
	if len(banners) != 1 || !strings.Contains(banners[0], "blocked by VPN audit policy") {
		t.Fatalf("banners=%q (want the reason once)", banners)
	}
	if asked {
		t.Fatal("the proxy asked a blocked user for a password")
	}
	if d.connectionCount() != 0 {
		t.Fatal("upstream was contacted for a blocked user")
	}
	waitFor(t, logs, `"event":"session-blocked"`)
	if out := logs.String(); strings.Contains(out, "s3cret-root-pw") || strings.Contains(out, "handshake-fail") {
		t.Fatalf("logs: %s", out)
	}

	// 다른 사용자는 영향을 받지 않으며 여전히 인증할 수 있어야 합니다.
	if _, err := ssh.Dial("tcp", addr, &ssh.ClientConfig{
		User:            "other",
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         5 * time.Second,
	}); err == nil {
		t.Fatal("no-password login accepted for an unblocked user")
	}
	if out, err := runOne(t, dial(t, addr, "other"), "fine"); err != nil || out != "ran: fine" {
		t.Fatalf("out=%q err=%v", out, err)
	}
}

func runOne(t *testing.T, c *ssh.Client, cmd string) (string, error) {
	t.Helper()
	s, err := c.NewSession()
	if err != nil {
		return "", err
	}
	defer s.Close()
	out, err := s.Output(cmd)
	return string(out), err
}

// 연결 전체 차단은 USERAUTH_BANNER 로 사유를 보낸 뒤 인증을 실패시킵니다(PRD §10.2). 비밀번호 방식을
// 알리지 않으므로 클라이언트는 비밀번호를 묻지 않고, 공개키도 모두 거절됩니다.
func TestRejectConnBannerThenAuthFailure(t *testing.T) {
	dir := t.TempDir()
	if _, err := HostSigner(dir); err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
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
			go RejectConn(c, netip.MustParseAddrPort("192.0.2.1:22"), dir, "Host blocked by ACL.")
		}
	}()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	key, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	for _, auth := range [][]ssh.AuthMethod{
		{ssh.PasswordCallback(func() (string, error) { t.Error("password asked"); return "", errors.New("no") })},
		{ssh.PublicKeys(key)},
	} {
		var banner string
		_, err := ssh.Dial("tcp", ln.Addr().String(), &ssh.ClientConfig{
			User:            "anyone",
			Auth:            auth,
			HostKeyCallback: ssh.InsecureIgnoreHostKey(),
			BannerCallback:  func(m string) error { banner += m; return nil },
			Timeout:         5 * time.Second,
		})
		if err == nil {
			t.Fatal("a blocked connection authenticated")
		}
		if banner != "Host blocked by ACL.\r\n" {
			t.Fatalf("banner=%q", banner)
		}
	}
}

// 차단된 SFTP subsystem 은 메시지를 전달할 만큼만 SFTP 로 말합니다.
func TestBlockedSFTPDeniesWithMessage(t *testing.T) {
	d := startFakeSSHD(t)
	addr := startProxy(t, d.addr, denySSH(config.Match{Channel: policytest.L("sftp")}))
	c := dial(t, addr, "u")
	s, err := c.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	stdin, err := s.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := s.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	stderr, err := s.StderrPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := s.RequestSubsystem("sftp"); err != nil {
		t.Fatalf("subsystem should be accepted: %v", err)
	}
	line := make([]byte, 128)
	n, _ := stderr.Read(line)
	if !strings.Contains(string(line[:n]), "blocked by VPN audit policy") {
		t.Fatalf("stderr=%q", line[:n])
	}

	send := func(typ byte, body []byte) {
		t.Helper()
		if _, err := stdin.Write(sftpPacket(typ, body)); err != nil {
			t.Fatal(err)
		}
	}
	recv := func() (byte, []byte) {
		t.Helper()
		hdr := make([]byte, 4)
		if _, err := io.ReadFull(stdout, hdr); err != nil {
			t.Fatal(err)
		}
		body := make([]byte, binary.BigEndian.Uint32(hdr))
		if _, err := io.ReadFull(stdout, body); err != nil {
			t.Fatal(err)
		}
		return body[0], body[1:]
	}

	send(fxpInit, binary.BigEndian.AppendUint32(nil, 3))
	if typ, body := recv(); typ != fxpVersion || binary.BigEndian.Uint32(body) != 3 {
		t.Fatalf("version: typ=%d body=%x", typ, body)
	}

	req := appendSFTPString(binary.BigEndian.AppendUint32(nil, 7), ".")
	send(fxpRealpath, req)
	if typ, body := recv(); typ != fxpName || binary.BigEndian.Uint32(body) != 7 {
		t.Fatalf("realpath: typ=%d body=%x", typ, body)
	}

	// 두 번의 채널 쓰기로 쪼개진 쓰기도 여전히 파싱되어야 합니다.
	open := sftpPacket(fxpOpen, appendSFTPString(binary.BigEndian.AppendUint32(nil, 8), "/etc/passwd"))
	_, _ = stdin.Write(open[:3])
	_, _ = stdin.Write(open[3:])
	typ, body := recv()
	if typ != fxpStatus || binary.BigEndian.Uint32(body) != 8 || binary.BigEndian.Uint32(body[4:]) != fxPermissionDenied {
		t.Fatalf("open: typ=%d body=%x", typ, body)
	}
	if msg, _, ok := readString(body[8:]); !ok || !strings.Contains(msg, "blocked by VPN audit policy") {
		t.Fatalf("status message=%q", msg)
	}
}

// 그 밖의 subsystem 은 프로토콜이 정한 대로 아예 거부됩니다.
func TestBlockedOtherSubsystem(t *testing.T) {
	d := startFakeSSHD(t)
	addr := startProxy(t, d.addr, denySSH(config.Match{Channel: policytest.L("subsystem"), Subsystem: policytest.L("netconf")}))
	c := dial(t, addr, "u")
	s, err := c.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err := s.RequestSubsystem("netconf"); err == nil {
		t.Fatal("blocked subsystem request should fail")
	}
}

func TestSFTPSnifferLogsRenames(t *testing.T) {
	logs := captureAudit(t)
	var up bytes.Buffer
	sn := newSFTPSniffer(&up, peer{src: "10.13.13.2:5000", dst: "127.0.0.1:22", user: "u"})
	id := binary.BigEndian.AppendUint32(nil, 1)
	pair := func(prefix []byte, a, b string) []byte {
		return appendSFTPString(appendSFTPString(append([]byte{}, prefix...), a), b)
	}
	packets := [][]byte{
		sftpPacket(fxpRename, pair(id, "/plain-from", "/plain-to")),
		sftpPacket(fxpExtended, pair(appendSFTPString(append([]byte{}, id...), "posix-rename@openssh.com"), "/ext-from", "/ext-to")),
		sftpPacket(fxpExtended, pair(appendSFTPString(append([]byte{}, id...), "hardlink@openssh.com"), "/hl-from", "/hl-to")),
		sftpPacket(fxpSymlink, pair(id, "/sl-from", "/sl-to")),
		sftpPacket(fxpExtended, appendSFTPString(append([]byte{}, id...), "limits@openssh.com")),
		sftpPacket(fxpExtended, []byte{0, 0}), // 형식이 잘못됨, 패닉이 나면 안 됨
	}
	var sent bytes.Buffer
	for _, p := range packets {
		sent.Write(p)
		if _, err := sn.Write(p); err != nil {
			t.Fatal(err)
		}
	}
	if !bytes.Equal(up.Bytes(), sent.Bytes()) {
		t.Fatal("bytes must be forwarded unchanged")
	}
	for _, want := range []string{
		`"event":"rename","src":"10.13.13.2:5000","dst":"127.0.0.1:22","user":"u","from":"/plain-from","to":"/plain-to"`,
		`"from":"/ext-from","to":"/ext-to"`,
		`"event":"hardlink"`, `"event":"symlink"`, `"name":"limits@openssh.com"`,
	} {
		waitFor(t, logs, want)
	}
}

// --- shell guard -------------------------------------------------------------

type recorder struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (r *recorder) Write(p []byte) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.buf.Write(p)
}

func (r *recorder) String() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.buf.String()
}

// captureAudit 는 테스트가 진행되는 동안 감사 레코드를 버퍼로 보냅니다.
func captureAudit(t *testing.T) *recorder {
	t.Helper()
	rec := &recorder{}
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(rec, nil)))
	oldWait := echoWait
	echoWait = 20 * time.Millisecond
	t.Cleanup(func() {
		slog.SetDefault(old)
		echoWait = oldWait
	})
	return rec
}

func newGuard(t *testing.T, pty bool, regex ...string) (*shellGuard, *recorder, *recorder) {
	t.Helper()
	var matches []config.Match
	for _, r := range regex {
		matches = append(matches, config.Match{CommandRegex: r})
	}
	cfg := denySSH(matches...)
	store := policy.NewStore(mustSnapshot(t, cfg))
	up, client := &recorder{}, &recorder{}
	return newShellGuard(up, client, store, peer{src: "10.13.13.2:5000", dst: "127.0.0.1:22", user: "u"}, pty), up, client
}

func waitFor(t *testing.T, rec *recorder, want string) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if strings.Contains(rec.String(), want) {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("%q not found in %q", want, rec.String())
}

func TestShellGuardBlocksTypedCommand(t *testing.T) {
	logs := captureAudit(t)
	g, up, client := newGuard(t, true, "^forbidden")
	g.Observe([]byte("$ "))
	_, _ = g.Write([]byte("forbidden-cmd"))
	g.Observe([]byte("forbidden-cmd"))
	_, _ = g.Write([]byte("\r"))
	if got := up.String(); got != "forbidden-cmd\x05\x15\r" {
		t.Fatalf("upstream=%q", got)
	}
	if !strings.Contains(client.String(), "blocked by VPN audit policy") {
		t.Fatalf("client=%q", client.String())
	}
	waitFor(t, logs, `"blocked":true`)
	waitFor(t, logs, `forbidden-cmd`)
}

func TestShellGuardBlocksBeforeEchoArrives(t *testing.T) {
	captureAudit(t)
	g, up, _ := newGuard(t, true, "^forbidden")
	_, _ = g.Write([]byte("forbidden-cmd\n"))
	if !strings.HasSuffix(up.String(), "\x05\x15\n") {
		t.Fatalf("upstream=%q", up.String())
	}
}

func TestShellGuardBackspaceAndAllowed(t *testing.T) {
	logs := captureAudit(t)
	g, up, _ := newGuard(t, true, "^forbidden")
	g.Observe([]byte("$ "))
	_, _ = g.Write([]byte("forbiddex\x7f"))
	_, _ = g.Write([]byte("\x7fx"))
	g.Observe([]byte("forbiddex\b\x1b[K\b\x1b[Kx"))
	_, _ = g.Write([]byte("\r"))
	if strings.Contains(up.String(), "\x15") {
		t.Fatalf("allowed line was killed: %q", up.String())
	}
	waitFor(t, logs, `"cmd":"forbiddx"`)
}

// 탭 자동 완성: 입력된 바이트는 "forb\t" 이지만 화면에는 명령이 보입니다.
func TestShellGuardUsesEchoForEditedLines(t *testing.T) {
	logs := captureAudit(t)
	g, up, client := newGuard(t, true, "^forbidden")
	g.Observe([]byte("user@host:~$ "))
	_, _ = g.Write([]byte("forb"))
	g.Observe([]byte("forb"))
	_, _ = g.Write([]byte("\t"))
	g.Observe([]byte("idden-cmd"))
	_, _ = g.Write([]byte("\r"))
	if !strings.Contains(up.String(), "\x05\x15\r") {
		t.Fatalf("completed command not blocked: %q", up.String())
	}
	if !strings.Contains(client.String(), "blocked") {
		t.Fatalf("client=%q", client.String())
	}
	waitFor(t, logs, `"cmd":"forbidden-cmd"`)
}

// 히스토리 불러오기: 입력된 것은 화살표 키뿐인데 화면에는 그 줄이 있습니다.
func TestShellGuardHistoryRecall(t *testing.T) {
	logs := captureAudit(t)
	g, _, _ := newGuard(t, true)
	g.Observe([]byte("$ "))
	_, _ = g.Write([]byte("\x1b[A"))
	g.Observe([]byte("ls -la"))
	_, _ = g.Write([]byte("\r"))
	waitFor(t, logs, `"cmd":"ls -la"`)
}

func TestShellGuardPasswordNotLogged(t *testing.T) {
	logs := captureAudit(t)
	g, up, _ := newGuard(t, true)
	g.Observe([]byte("[sudo] password: "))
	_, _ = g.Write([]byte("hunter2\r"))
	if up.String() != "hunter2\r" {
		t.Fatalf("upstream=%q", up.String())
	}
	waitFor(t, logs, notEchoedMark)
	if strings.Contains(logs.String(), "hunter2") {
		t.Fatalf("password logged: %s", logs.String())
	}
}

func TestShellGuardEchoedLineIsLogged(t *testing.T) {
	logs := captureAudit(t)
	g, _, _ := newGuard(t, true)
	g.Observe([]byte("$ "))
	_, _ = g.Write([]byte("whoami\r")) // 빠른 붙여넣기처럼 에코가 Enter 뒤에 도착함
	g.Observe([]byte("whoami\r\nroot\r\n"))
	waitFor(t, logs, `"cmd":"whoami"`)
}

func TestShellGuardSkipsFullScreenPrograms(t *testing.T) {
	logs := captureAudit(t)
	g, up, _ := newGuard(t, true, "^forbidden")
	g.Observe([]byte("\x1b[?1049h"))
	_, _ = g.Write([]byte("forbidden text in an editor\r"))
	if strings.Contains(up.String(), "\x15") {
		t.Fatalf("editor input was killed: %q", up.String())
	}
	g.Observe([]byte("\x1b[?1049l$ "))
	_, _ = g.Write([]byte("forbidden\r"))
	if !strings.Contains(up.String(), "\x05\x15\r") {
		t.Fatalf("back in shell, should block: %q", up.String())
	}
	waitFor(t, logs, `"blocked":true`)
	if strings.Contains(logs.String(), "in an editor") {
		t.Fatalf("editor content logged: %s", logs.String())
	}
}

func TestShellGuardWithoutTerminalIsLineBased(t *testing.T) {
	logs := captureAudit(t)
	g, up, client := newGuard(t, false, "^forbidden")
	_, _ = g.Write([]byte("ls\nforb"))
	if up.String() != "ls\n" {
		t.Fatalf("partial line must wait: %q", up.String())
	}
	_, _ = g.Write([]byte("idden\necho ok\nlast"))
	if up.String() != "ls\n\necho ok\n" {
		t.Fatalf("upstream=%q", up.String())
	}
	if !strings.Contains(client.String(), "blocked") {
		t.Fatalf("client=%q", client.String())
	}
	g.Flush()
	if up.String() != "ls\n\necho ok\nlast" {
		t.Fatalf("flush: %q", up.String())
	}
	waitFor(t, logs, `"cmd":"forbidden"`)
	waitFor(t, logs, `"cmd":"last"`)
}

func TestShellGuardRedactsInlineCredentials(t *testing.T) {
	logs := captureAudit(t)
	g, _, _ := newGuard(t, false)
	_, _ = g.Write([]byte("mysql -uroot -phunter2\n"))
	waitFor(t, logs, "<redacted>")
	if strings.Contains(logs.String(), "hunter2") {
		t.Fatalf("credential logged: %s", logs.String())
	}
}

func TestTermLine(t *testing.T) {
	cases := []struct{ name, in, want string }{
		{"plain", "hello", "hello"},
		{"carriage return overwrites", "abc\rX", "Xbc"},
		{"newline resets", "abc\r\ndef", "def"},
		{"backspace overwrite", "abc\bX", "abX"},
		{"erase to end", "abcdef\b\b\b\x1b[K", "abc"},
		{"erase whole line", "abc\x1b[2K", ""},
		{"cursor left and overwrite", "abc\x1b[2DX", "aXc"},
		{"cursor right pads", "ab\x1b[2CX", "ab  X"},
		{"column absolute", "abc\x1b[1GX", "Xbc"},
		{"delete chars", "abcd\x1b[3D\x1b[2P", "ad"},
		{"insert chars", "ad\x1b[1D\x1b[2@bc", "abcd"},
		{"colors ignored", "\x1b[01;32muser\x1b[00m$ ", "user$ "},
		{"title ignored", "\x1b]0;title\x07$ ", "$ "},
		{"title with st", "\x1b]0;title\x1b\\$ ", "$ "},
		{"bracketed paste mode ignored", "\x1b[?2004h$ ", "$ "},
		{"charset ignored", "\x1b(B$ ", "$ "},
		{"clear screen", "abc\x1b[2J", ""},
		{"split escape", "a\x1b", "a"},
	}
	for _, c := range cases {
		var tl termLine
		tl.feed([]byte(c.in))
		if got := tl.from(0); got != c.want {
			t.Errorf("%s: got %q want %q", c.name, got, c.want)
		}
	}

	var alt termLine
	alt.feed([]byte("\x1b[?1049h"))
	if !alt.alt {
		t.Error("alt screen not detected")
	}
	alt.feed([]byte("\x1b[?1049l"))
	if alt.alt {
		t.Error("alt screen not left")
	}

	var seen termLine
	seen.feed([]byte("echoed-line\r\nnext"))
	if !seen.seen("echoed-line") || !seen.seen("next") || seen.seen("never") {
		t.Error("seen")
	}

	// 쏟아지는 출력도 상한 안에 머물러야 합니다.
	var flood termLine
	flood.feed(bytes.Repeat([]byte("x\n"), maxTermRecent))
	flood.feed(bytes.Repeat([]byte("y"), maxTermLine*2))
	if len(flood.recent) > maxTermRecent || len(flood.buf) > maxTermLine {
		t.Errorf("unbounded: recent=%d buf=%d", len(flood.recent), len(flood.buf))
	}
}

// denySSH 는 각 match 를 차단하는 ssh 규칙으로 된 설정입니다.
func denySSH(matches ...config.Match) *config.Config {
	rules := make([]config.Rule, len(matches))
	for i, m := range matches {
		rules[i] = policytest.Deny("ssh", m)
	}
	return policytest.Config(rules...)
}

// forwardRule 은 모든 종류의 포트 포워딩(-L, -R, 유닉스 소켓)에 일치합니다.
func forwardRule() config.Match {
	return config.Match{Channel: policytest.L("direct-tcpip", "tcpip-forward", "direct-streamlocal", "streamlocal-forward")}
}
