// Package sshproxy 는 중간자(man-in-the-middle) SSH 프록시를 구현합니다. 자신의 호스트
// 키로 클라이언트의 SSH 연결을 종단하고, (지원하는 방식인 비밀번호 인증의 경우) 가로챈
// 자격증명으로 실제 서버에 다시 인증합니다. 그런 다음 세션, exec/shell, SFTP
// subsystem, TCP/IP 포트 포워딩 채널을 릴레이하고 감사하며 필요하면 차단합니다.
// 공개키 인증은 MITM 할 수 없으므로(프록시에는 클라이언트의 개인키가 없음) 제공하지
// 않습니다.
package sshproxy

import (
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"

	"vpnproxy/internal/audit"
	"vpnproxy/internal/policy"
	"vpnproxy/internal/safe"
	"vpnproxy/internal/transparent"
)

const (
	serverVersion = "SSH-2.0-OpenSSH_8.9"

	// refusedSessionTimeout 은 차단 메시지를 보여 주기 위해서만 존재하는 연결의 시간을
	// 제한합니다. 그래서 채널을 열지 않는 클라이언트가 연결을 영원히 붙잡아 둘 수 없습니다.
	refusedSessionTimeout = 30 * time.Second
)

// peer 는 SSH 감사 레코드가 어느 연결의 누구에게 속하는지 나타내는 공통 키입니다. 모든 이벤트에
// 같은 순서로 붙으므로 flow 레코드(src, dst)와 이어서 볼 수 있습니다.
type peer struct {
	src, dst, user string
	server         netip.AddrPort // 정책의 대상 서버 조건에 씁니다
}

func newPeer(client net.Conn, dst netip.AddrPort, user string) peer {
	p := peer{src: client.RemoteAddr().String(), user: user, server: dst}
	if dst.IsValid() {
		p.dst = dst.String()
	}
	return p
}

// kv 는 공통 키 뒤에 extra 를 붙인 감사 키/값 목록을 반환합니다.
func (p peer) kv(extra ...any) []any {
	return append([]any{"src", p.src, "dst", p.dst, "user", p.user}, extra...)
}

// channel 은 이 세션의 채널 하나에 대한 정책 평가 대상입니다.
func (p peer) channel(name string) policy.SSHRequest {
	return policy.SSHRequest{Server: p.server, User: p.user, Channel: name}
}

// RejectConn 은 정책 메시지와 함께 SSH 연결을 거부합니다. 비밀번호를 묻지 않고 인증을
// 성공시키므로 자격증명을 수집하지 않으며, PuTTY 같은 클라이언트는 접근 거부의 반복이나
// 단순한 TCP reset 을 보고하는 대신 메시지를 일반 세션 출력으로 보여 주고 0 이 아닌
// 상태로 종료합니다. 연결 레벨 차단에 사용합니다.
func RejectConn(client net.Conn, dst netip.AddrPort, keyDir, msg string) {
	defer client.Close()
	signer, err := HostSigner(keyDir)
	if err != nil {
		return
	}
	if msg == "" {
		msg = "Connection blocked by VPN audit policy"
	}
	conf := &ssh.ServerConfig{ServerVersion: serverVersion, NoClientAuth: true}
	conf.AddHostKey(signer)
	_ = client.SetDeadline(time.Now().Add(refusedSessionTimeout))
	sc, chans, reqs, err := ssh.NewServerConn(client, conf)
	if err != nil {
		return
	}
	defer sc.Close()
	refuseChannels(chans, reqs, msg, newPeer(client, dst, sc.User()), func() { _ = sc.Close() })
}

// refuseChannels 는 거부한 연결의 채널마다 메시지로 응답합니다. 거부 SFTP 서버처럼 클라이언트
// 바이트를 해석하는 경로가 있으므로, panic 이 나면 이 연결만 닫습니다(closeConn).
func refuseChannels(chans <-chan ssh.NewChannel, reqs <-chan *ssh.Request, msg string, p peer, closeConn func()) {
	go ssh.DiscardRequests(reqs)
	for nc := range chans {
		go func() {
			defer safe.Recover("ssh refused channel", closeConn)
			refuseChannel(nc, msg, p)
		}()
	}
}

// refuseChannel 은 거부된 연결의 채널 하나에 응답합니다. 클라이언트가 기대하는 형태로
// 메시지를 전달할 수 있도록 session 채널은 수락합니다.
func refuseChannel(nc ssh.NewChannel, msg string, p peer) {
	if nc.ChannelType() != "session" {
		_ = nc.Reject(ssh.Prohibited, msg)
		return
	}
	ch, reqs, err := nc.Accept()
	if err != nil {
		return
	}
	for req := range reqs {
		switch req.Type {
		case "shell", "exec":
			replyTo(req, true)
			go ssh.DiscardRequests(reqs)
			writeRefusal(ch, msg)
			return
		case "subsystem":
			var s subsystemReq
			_ = ssh.Unmarshal(req.Payload, &s)
			go ssh.DiscardRequests(reqs)
			if s.Name == "sftp" {
				replyTo(req, true)
				_, _ = io.WriteString(ch.Stderr(), msg+"\r\n")
				_, _ = io.Copy(newSFTPBlocker(ch, msg, p), ch)
			} else {
				replyTo(req, false)
				_, _ = io.WriteString(ch.Stderr(), msg+"\r\n")
			}
			_ = ch.Close()
			return
		default: // pty-req, env, window-change 등
			replyTo(req, true)
		}
	}
	_ = ch.Close()
}

// writeRefusal 은 session 채널에 차단 메시지를 전달하고 실패 종료 상태로 채널을
// 닫습니다.
func writeRefusal(ch ssh.Channel, msg string) {
	_, _ = io.WriteString(ch, "\r\n"+msg+"\r\n")
	_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(exitStatus{Status: 1}))
	_ = ch.Close()
}

func replyTo(req *ssh.Request, ok bool) {
	if req.WantReply {
		_ = req.Reply(ok, nil)
	}
}

// Handle 은 SSH 연결 하나를 프록시합니다. 프록시 호스트 키와 업스트림 TOFU 기록은 keyDir 에
// 영속화됩니다.
func Handle(client net.Conn, dst netip.AddrPort, store *policy.Store, keyDir string) {
	defer client.Close()
	conn := newPeer(client, dst, "")

	signer, err := HostSigner(keyDir)
	if err != nil {
		audit.Log("ssh", "host key error", conn.kv("err", err.Error())...)
		return
	}

	// 우리 호스트 키를 내밀기 전에 실제 서버를 먼저 probe 합니다. 서버에 닿을 수 없으면
	// (닫힌 포트, 내려간 호스트) 핸드셰이크를 끝내고 쓸 수도 없는 비밀번호를 묻는 대신 지금
	// 바로 연결을 닫습니다. 투명 프록시는 커널이 보낸 SYN-ACK 를 되돌릴 수 없지만, 존재하지
	// 않는 서버를 사칭하는 일은 피할 수 있습니다.
	if probe, derr := net.DialTimeout("tcp", dst.String(), 10*time.Second); derr != nil {
		audit.Log("ssh", "upstream unreachable", conn.kv("err", derr.Error())...)
		return
	} else {
		_ = probe.Close()
	}

	var upstream *ssh.Client
	refusal := "" // 비어 있지 않으면 세션 전체를 이 메시지와 함께 거부

	// sessionVerdict 는 user 의 세션 전체에 대한 정책 판정입니다.
	sessionVerdict := func(user string) policy.Verdict {
		return store.Load().Pol.EvalSSHSession(dst, user)
	}
	// refuseUser 는 세션이 정책에 의해 거부되었음을 표시합니다. 메시지가 세션 출력으로
	// 보이도록 성공시키며, 업스트림에는 절대 접속하지 않습니다.
	refuseUser := func(user string, v policy.Verdict) (*ssh.Permissions, error) {
		refusal = v.Message
		audit.Log("ssh", "session-blocked", newPeer(client, dst, user).kv(v.LogKV()...)...)
		return &ssh.Permissions{}, nil
	}

	// authUpstream 은 가로챈 비밀번호로 실제 서버에 다시 인증하며, password 와
	// keyboard-interactive 방식을 모두 시도해서 둘 중 하나만 제공하는 서버에서도
	// 동작하게 합니다.
	authUpstream := func(user, pass string) (*ssh.Permissions, error) {
		cc := &ssh.ClientConfig{
			User: user,
			Auth: []ssh.AuthMethod{
				ssh.Password(pass),
				ssh.KeyboardInteractive(func(_, _ string, questions []string, _ []bool) ([]string, error) {
					ans := make([]string, len(questions))
					for i := range ans {
						ans[i] = pass
					}
					return ans, nil
				}),
			},
			// 클라이언트는 프록시의 키만 보므로, 업스트림 키의 확인은 프록시가 TOFU 로 합니다. 이
			// 콜백이 오류를 돌려주면 비밀번호를 보내기 전에 연결이 끝납니다.
			HostKeyCallback: func(_ string, _ net.Addr, key ssh.PublicKey) error {
				fp := ssh.FingerprintSHA256(key)
				who := newPeer(client, dst, user)
				audit.Log("ssh", "upstream-hostkey", who.kv("keyType", key.Type(), "sha256", fp)...)
				previous, changed, err := trustUpstreamKey(keyDir, dst, fp)
				if err != nil {
					audit.Log("ssh", "upstream-hostkey-unpinned", who.kv("err", err.Error())...)
				}
				if !changed {
					return nil
				}
				// 캐시한 확인 결과에는 예전 키가 남아 있습니다. 버려야 다음 연결에서 디스패처가 비밀번호를
				// 묻기 전에 변경을 알아채고 사유를 보여 줄 수 있습니다.
				forgetProbe(dst)
				block := store.Load().Pol.SSHBlockOnHostKeyChange()
				action := policy.ActionMonitor
				if block {
					action = policy.ActionBlock
				}
				audit.Log("ssh", "upstream-hostkey-changed", who.kv("sha256", fp, "changedFrom", previous,
					"blocked", block, "action", action)...)
				if block {
					return errors.New("upstream host key changed")
				}
				return nil
			},
			Timeout: 15 * time.Second,
		}
		up, err := ssh.Dial("tcp", dst.String(), cc)
		if err != nil {
			audit.Log("ssh", "auth-fail", newPeer(client, dst, user).kv("err", err.Error())...)
			return nil, errors.New("authentication failed")
		}
		if upstream != nil {
			_ = upstream.Close()
		}
		upstream = up
		transparent.Bind(client, up)
		audit.Log("ssh", "auth-ok", newPeer(client, dst, user).kv()...)
		return &ssh.Permissions{}, nil
	}

	serverConf := &ssh.ServerConfig{
		ServerVersion: serverVersion,
		// 클라이언트는 "none" 을 먼저 시도하는데, 덕분에 차단된 사용자는 비밀번호를 묻지 않고도
		// 정책 메시지를 볼 수 있습니다. 그 밖의 모든 사용자는 여기서 거부되어 평소처럼
		// password 나 keyboard-interactive 로 넘어갑니다.
		NoClientAuth: true,
		NoClientAuthCallback: func(meta ssh.ConnMetadata) (*ssh.Permissions, error) {
			if v := sessionVerdict(meta.User()); v.Block {
				return refuseUser(meta.User(), v)
			}
			return nil, errors.New("password required")
		},
		PasswordCallback: func(meta ssh.ConnMetadata, pass []byte) (*ssh.Permissions, error) {
			if v := sessionVerdict(meta.User()); v.Block {
				return refuseUser(meta.User(), v)
			}
			return authUpstream(meta.User(), string(pass))
		},
		// 많은 GUI 클라이언트(PuTTY 등)는 비밀번호에 keyboard-interactive 를 사용합니다.
		KeyboardInteractiveCallback: func(meta ssh.ConnMetadata, challenge ssh.KeyboardInteractiveChallenge) (*ssh.Permissions, error) {
			if v := sessionVerdict(meta.User()); v.Block {
				return refuseUser(meta.User(), v)
			}
			ans, err := challenge(meta.User(), "", []string{"Password: "}, []bool{false})
			if err != nil || len(ans) == 0 {
				return nil, errors.New("authentication failed")
			}
			return authUpstream(meta.User(), ans[0])
		},
		// 공개키 인증은 MITM 할 수 없습니다(클라이언트의 개인키가 없음). 방식을 아예 빼는
		// 대신 키마다 거절하면 클라이언트가 곧바로 실패하지 않고 password/keyboard-interactive
		// 로 넘어가며, 그 시도도 기록됩니다.
		PublicKeyCallback: func(meta ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			audit.Log("ssh", "pubkey-declined", newPeer(client, dst, meta.User()).kv("keyType", key.Type())...)
			return nil, errors.New("publickey authentication is not supported by the audit proxy; use password")
		},
	}
	serverConf.AddHostKey(signer)

	sconn, chans, reqs, err := ssh.NewServerConn(client, serverConf)
	if err != nil {
		audit.Log("ssh", "handshake-fail", conn.kv("err", err.Error())...)
		return
	}
	defer sconn.Close()

	if refusal != "" {
		_ = client.SetDeadline(time.Now().Add(refusedSessionTimeout))
		refuseChannels(chans, reqs, refusal,
			newPeer(client, dst, sconn.User()), func() { _ = sconn.Close() })
		return
	}
	if upstream == nil {
		return
	}
	defer upstream.Close()

	p := newPeer(client, dst, sconn.User())
	audit.Log("ssh", "session-open", p.kv(append([]any{"clientVersion", string(sconn.ClientVersion()),
		"serverVersion", string(upstream.ServerVersion())}, sessionVerdict(p.user).LogKV()...)...)...)

	// 이 SSH 연결의 고루틴에서 panic 이 나면 이 연결(클라이언트와 업스트림)만 닫습니다.
	closeAll := func() { _ = sconn.Close(); _ = upstream.Close() }

	// 서버가 사라지면 클라이언트를 멈춘 채로 두지 않고 연결을 끊습니다.
	go func() {
		defer safe.Recover("ssh upstream wait", closeAll)
		_ = upstream.Wait()
		_ = sconn.Close()
	}()

	// 연결 레벨(전역) 요청. 예: 원격 포트 포워딩.
	go func() {
		defer safe.Recover("ssh global requests", closeAll)
		pumpConnRequests(reqs, upstream, p, store)
	}()

	// 서버가 우리 쪽으로 다시 여는 채널: 원격 포워딩(-R), X11 포워딩(-X), 에이전트 포워딩(-A).
	// 여기 없는 종류는 x/crypto 가 "unknown channel type" 으로 거절하므로, 클라이언트가 요청해서
	// 서버가 승인한 기능이 조용히 실패합니다.
	for _, ct := range []string{"forwarded-tcpip", "forwarded-streamlocal@openssh.com", "x11", "auth-agent@openssh.com"} {
		if in := upstream.HandleChannelOpen(ct); in != nil {
			go func(ct string, in <-chan ssh.NewChannel) {
				defer safe.Recover("ssh reverse channels", closeAll)
				for nc := range in {
					// 요청 단계에서 이미 막지만, 정책이 리로드되었거나 서버가 요청 없이 채널을 여는 경우를
					// 위해 채널마다 현재 정책을 다시 확인합니다.
					if v := reverseChannelVerdict(store.Load().Pol, p, ct, nc.ExtraData()); v.Block {
						audit.Log("ssh", "reverse-channel-blocked", p.kv(append([]any{"type", ct}, v.LogKV()...)...)...)
						_ = nc.Reject(ssh.Prohibited, v.Message)
						continue
					}
					go func() {
						defer safe.Recover("ssh reverse channel", closeAll)
						proxyUpstreamChannel(nc, sconn, p)
					}()
				}
			}(ct, in)
		}
	}

	// 클라이언트가 여는 채널.
	for nc := range chans {
		go func() {
			defer safe.Recover("ssh client channel", closeAll)
			handleClientChannel(nc, upstream, p, store)
		}()
	}
}

// reverseChannelVerdict 는 서버가 되돌려 여는 채널에 대한 정책 판정입니다. 각 채널은 그것을
// 요청한 클라이언트 쪽 기능(원격 포워딩, X11, 에이전트)의 channel 로 평가합니다.
func reverseChannelVerdict(pol *policy.Policy, p peer, chanType string, extra []byte) policy.Verdict {
	var q policy.SSHRequest
	switch chanType {
	case "x11":
		q = p.channel(policy.ChanX11)
	case "auth-agent@openssh.com":
		q = p.channel(policy.ChanAgent)
	case "forwarded-streamlocal@openssh.com":
		q = p.channel(policy.ChanStreamLocalForward)
	default: // forwarded-tcpip
		q = p.channel(policy.ChanTCPIPForward)
		// 서버가 알려 주는 "연결된 주소"는 클라이언트가 요청한 바인드 주소와 포트입니다.
		var f forwardedTCPIP
		if ssh.Unmarshal(extra, &f) == nil {
			q.ForwardHost, q.ForwardPort = f.Addr, uint16(f.Port)
		}
	}
	return pol.EvalSSHChannel(q)
}

func pumpConnRequests(reqs <-chan *ssh.Request, upstream *ssh.Client, p peer, store *policy.Store) {
	for req := range reqs {
		switch req.Type {
		case "no-more-sessions@openssh.com":
			// OpenSSH 는 session 채널을 연 직후에 이것을 보냅니다. 요청과 채널은 서로 다른 큐로
			// 이곳에 도착하므로 이것을 전달하면 채널 open 을 앞지를 수 있고, sshd 는 이 요청 뒤에
			// 열린 session 에 대해 연결을 끊는 것으로 응답합니다("Possible attack"). 이것은 클라이언트
			// 쪽 보안 강화를 위한 힌트일 뿐이고 프록시는 클라이언트를 대신해서만 업스트림 session 을
			// 열므로, 여기서 소비하고 전달하지 않습니다.
			replyTo(req, true)
			continue
		case "tcpip-forward", "cancel-tcpip-forward":
			var tf tcpipForward
			_ = ssh.Unmarshal(req.Payload, &tf)
			bind := fmt.Sprintf("%s:%d", tf.BindAddr, tf.BindPort)
			var v policy.Verdict
			if req.Type == "tcpip-forward" {
				q := p.channel(policy.ChanTCPIPForward)
				q.ForwardHost, q.ForwardPort = tf.BindAddr, uint16(tf.BindPort)
				v = store.Load().Pol.EvalSSHChannel(q)
			}
			audit.Log("ssh", "remote-forward", p.kv(append([]any{"type", req.Type, "bind", bind, "blocked", v.Block}, v.LogKV()...)...)...)
			if v.Block {
				replyTo(req, false)
				continue
			}
		case "streamlocal-forward@openssh.com", "cancel-streamlocal-forward@openssh.com":
			var sf streamLocalForward
			_ = ssh.Unmarshal(req.Payload, &sf)
			var v policy.Verdict
			if req.Type == "streamlocal-forward@openssh.com" {
				v = store.Load().Pol.EvalSSHChannel(p.channel(policy.ChanStreamLocalForward))
			}
			audit.Log("ssh", "remote-forward", p.kv(append([]any{"type", req.Type, "bind", sf.Path, "blocked", v.Block}, v.LogKV()...)...)...)
			if v.Block {
				replyTo(req, false)
				continue
			}
		}
		ok, payload, err := upstream.SendRequest(req.Type, req.WantReply, req.Payload)
		if err != nil {
			replyTo(req, false)
			continue
		}
		if req.WantReply {
			_ = req.Reply(ok, payload)
		}
	}
}

func handleClientChannel(nc ssh.NewChannel, upstream *ssh.Client, p peer, store *policy.Store) {
	switch nc.ChannelType() {
	case "session":
		handleSession(nc, upstream, p, store)
	case "direct-tcpip":
		handleDirectTCPIP(nc, upstream, p, store)
	case "direct-streamlocal@openssh.com":
		v := store.Load().Pol.EvalSSHChannel(p.channel(policy.ChanDirectStreamLocal))
		if v.Block {
			audit.Log("ssh", "port-forward-blocked", p.kv(append([]any{"type", nc.ChannelType()}, v.LogKV()...)...)...)
			_ = nc.Reject(ssh.Prohibited, v.Message)
			return
		}
		proxyGenericChannel(nc, upstream, p)
	default:
		proxyGenericChannel(nc, upstream, p)
	}
}

func handleDirectTCPIP(nc ssh.NewChannel, upstream *ssh.Client, p peer, store *policy.Store) {
	var d directTCPIP
	_ = ssh.Unmarshal(nc.ExtraData(), &d)
	target := fmt.Sprintf("%s:%d", d.DestHost, d.DestPort)
	q := p.channel(policy.ChanDirectTCPIP)
	q.ForwardHost, q.ForwardPort = d.DestHost, uint16(d.DestPort)
	v := store.Load().Pol.EvalSSHChannel(q)
	audit.Log("ssh", "port-forward", p.kv(append([]any{"target", target,
		"origin", fmt.Sprintf("%s:%d", d.SrcHost, d.SrcPort)}, v.LogKV()...)...)...)
	if v.Block {
		audit.Log("ssh", "port-forward-blocked", p.kv(append([]any{"target", target}, v.LogKV()...)...)...)
		_ = nc.Reject(ssh.Prohibited, v.Message+" ("+target+")")
		return
	}
	proxyGenericChannel(nc, upstream, p)
}

// proxyGenericChannel 은 같은 타입의 채널을 업스트림에 열고 데이터와 요청을 양방향으로
// splice 합니다.
func proxyGenericChannel(nc ssh.NewChannel, upstream *ssh.Client, p peer) {
	upChan, upReqs, err := upstream.OpenChannel(nc.ChannelType(), nc.ExtraData())
	if err != nil {
		rejectFromErr(nc, err)
		return
	}
	clientChan, clientReqs, err := nc.Accept()
	if err != nil {
		_ = upChan.Close()
		return
	}
	audit.Log("ssh", "channel-open", p.kv("type", nc.ChannelType())...)
	spliceChannels(clientChan, clientReqs, upChan, upReqs)
}

func proxyUpstreamChannel(nc ssh.NewChannel, sconn *ssh.ServerConn, p peer) {
	clientChan, clientReqs, err := sconn.OpenChannel(nc.ChannelType(), nc.ExtraData())
	if err != nil {
		rejectFromErr(nc, err)
		return
	}
	upChan, upReqs, err := nc.Accept()
	if err != nil {
		_ = clientChan.Close()
		return
	}
	audit.Log("ssh", "reverse-channel", p.kv("type", nc.ChannelType())...)
	spliceChannels(clientChan, clientReqs, upChan, upReqs)
}

// relayChannel 은 src 의 stdout(w 를 거침)과 stderr 를 둘 다 끝날 때까지 dst 로 복사하고,
// flush 를 실행한 뒤에야 dst 를 half-close 합니다. 채널의 stdout 과 stderr 스트림은 함께
// EOF 를 맞으므로, 둘 중 하나만 끝났을 때 EOF 를 보내면 다른 쪽에 아직 쌓여 있던
// 내용이 사라집니다.
func relayChannel(dst, src ssh.Channel, w io.Writer, flush func()) <-chan struct{} {
	done := make(chan struct{})
	// w 는 SFTP 스니퍼나 대화형 입력 감사처럼 바이트를 해석하는 우리 코드일 수 있습니다. panic 이
	// 나면 이 채널 한 쌍만 닫고, done 은 그래도 닫아서(먼저 등록한 defer 가 마지막) 기다리는 쪽이
	// 풀리게 합니다.
	closePair := func() { _ = dst.Close(); _ = src.Close() }
	go func() {
		defer close(done)
		defer safe.Recover("ssh channel relay", closePair)
		var wg sync.WaitGroup
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer safe.Recover("ssh channel stderr", closePair)
			_, _ = io.Copy(dst.Stderr(), src.Stderr())
		}()
		_, _ = io.Copy(w, src)
		wg.Wait()
		if flush != nil {
			flush()
		}
		_ = dst.CloseWrite()
	}()
	return done
}

// spliceChannels 는 두 채널을 릴레이하며 half-close 가 계속 동작하게 합니다. 한쪽 상대의
// EOF 는 그 방향만 끝내므로, 요청과 EOF 를 보낸 클라이언트도 응답을 받습니다. 상대의
// 완전한 Close(요청 큐가 끝남)는 반대편을 닫지만, 그 상대가 보낸 것이 모두 전달된
// 뒤에야 닫습니다.
func spliceChannels(a ssh.Channel, aReqs <-chan *ssh.Request, b ssh.Channel, bReqs <-chan *ssh.Request) {
	aToB := relayChannel(b, a, b, nil)
	bToA := relayChannel(a, b, a, nil)
	var wg sync.WaitGroup
	wg.Add(2)
	closeAB := func() { _ = a.Close(); _ = b.Close() }
	go func() {
		defer wg.Done()
		defer safe.Recover("ssh channel requests a->b", closeAB)
		pumpChannelRequests(aReqs, b)
		<-aToB
		_ = b.Close()
	}()
	go func() {
		defer wg.Done()
		defer safe.Recover("ssh channel requests b->a", closeAB)
		pumpChannelRequests(bReqs, a)
		<-bToA
		_ = a.Close()
	}()
	wg.Wait()
}

// pumpChannelRequests 는 원본 채널이 닫힐 때까지 요청을 전달합니다. 오류가 난 뒤에도
// 계속 비웁니다. 비워지지 않은 요청 큐는 연결 전체를 멈추게 하기 때문입니다.
func pumpChannelRequests(in <-chan *ssh.Request, dst ssh.Channel) {
	for req := range in {
		ok, err := dst.SendRequest(req.Type, req.WantReply, req.Payload)
		if err != nil {
			replyTo(req, false)
			continue
		}
		replyTo(req, ok)
	}
}

func rejectFromErr(nc ssh.NewChannel, err error) {
	var oce *ssh.OpenChannelError
	if errors.As(err, &oce) {
		_ = nc.Reject(oce.Reason, oce.Message)
		return
	}
	_ = nc.Reject(ssh.ConnectionFailed, err.Error())
}
