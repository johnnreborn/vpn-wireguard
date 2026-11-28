package sshproxy

import (
	"io"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/ssh"

	"vpnproxy/internal/audit"
	"vpnproxy/internal/policy"
	"vpnproxy/internal/safe"
)

// clientCloseGrace 는 닫힌 클라이언트 채널이 마지막 stdin 바이트가 읽기를 멈춘 서버에
// 도달하기를 기다리는 시간을 제한합니다.
const clientCloseGrace = 30 * time.Second

// session 은 릴레이되는 "session" 채널 하나입니다.
type session struct {
	clientChan ssh.Channel
	upChan     ssh.Channel
	input      *sessionInput
	peer       peer
	store      *policy.Store
	pty        atomic.Bool
	closeOnce  sync.Once

	// reqMu 는 클라이언트 요청에 응답하는 동안 잡고 있습니다. 명령이 자신의 exec 요청에
	// 대한 응답이 클라이언트에 돌아가기도 전에 끝날 수 있는데, 그 순간 채널을 닫으면
	// 성공이 오류로 바뀌기 때문입니다.
	reqMu sync.Mutex
}

func (s *session) closeBoth() {
	s.closeOnce.Do(func() {
		_ = s.clientChan.Close()
		_ = s.upChan.Close()
	})
}

// handleSession 은 session 채널을 릴레이합니다. 정리(teardown) 순서가 중요합니다.
// sshd 는 출력, EOF, exit-status, 그리고 Close 순으로 보냅니다. EOF 만으로는 나머지에
// 대해 아무것도 알 수 없고 그 뒤에 출력이 아직 대기 중일 수 있으므로, 클라이언트
// 채널은 서버가 자기 쪽을 닫았고(그래서 exit-status 가 전달되었고) 모든 출력을 다
// 쓴 뒤에만 닫습니다. 그보다 일찍 닫으면 출력이 잘리고 클라이언트가 종료 상태를
// 찾을 수 없다고 보고하게 됩니다.
func handleSession(nc ssh.NewChannel, upstream *ssh.Client, p peer, store *policy.Store) {
	upChan, upReqs, err := upstream.OpenChannel("session", nil)
	if err != nil {
		rejectFromErr(nc, err)
		return
	}
	clientChan, clientReqs, err := nc.Accept()
	if err != nil {
		_ = upChan.Close()
		return
	}
	audit.Log("ssh", "channel-open", p.kv("type", "session")...)

	s := &session{
		clientChan: clientChan,
		upChan:     upChan,
		input:      newSessionInput(upChan, clientChan, p, store),
		peer:       p,
		store:      store,
	}

	c2s := relayChannel(upChan, clientChan, s.input, s.input.Flush)
	s2c := relayChannel(clientChan, upChan, &sessionOutput{w: clientChan, in: s.input}, nil)

	// 클라이언트 -> 서버 요청(exec/shell/subsystem 을 가로채서 정책을 적용). 클라이언트가
	// 채널을 닫으면 큐가 끝납니다.
	go func() {
		// 요청 처리(정책 적용, 명령 감사)는 우리 코드입니다. panic 이 나면 이 세션 채널만 닫고,
		// 락은 defer 로 풀어 반대 방향이 reqMu 에서 멈추지 않게 합니다.
		defer safe.Recover("ssh session requests", s.closeBoth)
		for req := range clientReqs {
			func() {
				s.reqMu.Lock()
				defer s.reqMu.Unlock()
				s.forwardRequest(req)
			}()
		}
		select {
		case <-c2s:
		case <-time.After(clientCloseGrace):
		}
		s.closeBoth()
	}()

	// 서버 -> 클라이언트 요청(exit-status, exit-signal, ...). 서버가 채널을 닫으면 큐가
	// 끝납니다.
	for req := range upReqs {
		ok, _ := clientChan.SendRequest(req.Type, req.WantReply, req.Payload)
		replyTo(req, ok)
	}
	<-s2c
	s.reqMu.Lock()
	s.closeBoth()
	s.reqMu.Unlock()
	s.input.finish()
}

func (s *session) forwardRequest(req *ssh.Request) {
	if !s.interceptRequest(req) {
		return
	}
	ok, err := s.upChan.SendRequest(req.Type, req.WantReply, req.Payload)
	if err != nil {
		replyTo(req, false)
		s.closeBoth()
		return
	}
	replyTo(req, ok)
}

// interceptRequest 는 세션 요청을 감사하고 정책을 적용합니다. 요청이 완전히 처리되어
// 업스트림으로 전달하면 안 될 때 false 를 반환합니다.
func (s *session) interceptRequest(req *ssh.Request) bool {
	p, pol := s.peer, s.store.Load().Pol
	switch req.Type {
	case "exec":
		var e execReq
		_ = ssh.Unmarshal(req.Payload, &e)
		q := p.channel(policy.ChanExec)
		q.Command = e.Command
		v := pol.EvalSSHChannel(q)
		audit.Log("ssh", "exec", p.kv(append([]any{"cmd", pol.RedactCommand(e.Command), "blocked", v.Block}, v.LogKV()...)...)...)
		if v.Block {
			replyTo(req, true)
			writeRefusal(s.clientChan, v.Message)
			s.closeBoth()
			return false
		}
		// 전송 중 exec 명령 재작성(변조): 재작성한 명령을 전달합니다.
		if nc := pol.RewriteSSHExec(e.Command); nc != e.Command {
			audit.Log("ssh", "exec-rewrite", p.kv("from", pol.RedactCommand(e.Command), "to", pol.RedactCommand(nc))...)
			req.Payload = ssh.Marshal(execReq{Command: nc})
		}
		// 터미널이 있는 exec 요청은 대화형입니다(ssh -t host bash). 터미널이 없는 요청은 임의의
		// 바이너리 stdin 을 실을 수 있으므로 그대로 둡니다.
		if s.pty.Load() {
			s.input.enableShell(true)
		}
	case "shell":
		v := pol.EvalSSHChannel(p.channel(policy.ChanShell))
		audit.Log("ssh", "shell", p.kv(append([]any{"blocked", v.Block}, v.LogKV()...)...)...)
		if v.Block {
			replyTo(req, true)
			writeRefusal(s.clientChan, v.Message)
			s.closeBoth()
			return false
		}
		s.input.enableShell(s.pty.Load())
	case "pty-req":
		var pr ptyReq
		_ = ssh.Unmarshal(req.Payload, &pr)
		audit.Log("ssh", "pty-req", s.peer.kv("term", pr.Term)...)
		s.pty.Store(true)
	case "subsystem":
		var sub subsystemReq
		_ = ssh.Unmarshal(req.Payload, &sub)
		q := p.channel(policy.ChanSubsystem)
		q.Subsystem = sub.Name
		if sub.Name == "sftp" {
			q.Channel = policy.ChanSFTP
		}
		v := pol.EvalSSHChannel(q)
		audit.Log("ssh", "subsystem", p.kv(append([]any{"name", sub.Name, "blocked", v.Block}, v.LogKV()...)...)...)
		if v.Block {
			msg := v.Message
			_, _ = io.WriteString(s.clientChan.Stderr(), msg+"\r\n")
			if sub.Name == "sftp" {
				// 요청을 아예 거부하면 SFTP 클라이언트가 설명 없이 치명적인 오류로 중단됩니다. 모든
				// 동작을 거부하는 SFTP 서버로서 응답하면 대신 정책 메시지가 보입니다.
				s.input.blockSFTP(msg)
				replyTo(req, true)
				return false
			}
			replyTo(req, false)
			s.closeBoth()
			return false
		}
		if sub.Name == "sftp" {
			s.input.sniffSFTP()
		}
	case "env":
		var e envReq
		_ = ssh.Unmarshal(req.Payload, &e)
		audit.Log("ssh", "env", p.kv("key", e.Name, "value", pol.RedactEnv(e.Name, e.Value))...)
	case "x11-req", "auth-agent-req@openssh.com":
		// X11·에이전트 포워딩 요청입니다. 승인되면 서버가 x11 / auth-agent@openssh.com 채널을 되돌려
		// 엽니다(Handle 이 클라이언트에게 릴레이). 에이전트 포워딩은 원격 서버가 클라이언트의
		// 키로 다른 곳에 인증할 수 있게 하므로 감사에 남기고, 정책이 막으면 거부합니다.
		kind, channel := "X11", policy.ChanX11
		if req.Type != "x11-req" {
			kind, channel = "Agent", policy.ChanAgent
		}
		v := pol.EvalSSHChannel(p.channel(channel))
		audit.Log("ssh", "forward-request", p.kv(append([]any{"type", req.Type, "blocked", v.Block}, v.LogKV()...)...)...)
		if v.Block {
			// 요청 실패가 프로토콜에 맞는 거부입니다. 클라이언트는 "forwarding request failed" 를
			// 보여 주고 세션은 그대로 쓸 수 있으며, 이유는 stderr 로 알립니다.
			_, _ = io.WriteString(s.clientChan.Stderr(), kind+" forwarding is blocked by VPN audit policy\r\n")
			replyTo(req, false)
			return false
		}
	case "window-change":
		// 너무 빈번하므로 로그 없이 전달합니다
	}
	return true
}

type inputMode int32

const (
	modeRaw inputMode = iota
	modeSFTP
	modeSFTPBlocked
	modeShell
)

// sessionInput 은 세션이 결국 무엇으로 판명되었는지에 따라 클라이언트 stdin 을
// 라우팅합니다. 모드는 해당 데이터가 도착하기 전에 요청 고루틴이 설정하며, 정책이
// 달리 정하지 않는 한 바이트는 항상 전달됩니다.
type sessionInput struct {
	up     io.Writer
	client ssh.Channel
	peer   peer
	store  *policy.Store

	mode    atomic.Int32
	sftp    *sftpSniffer
	blocker *sftpBlocker
	shell   *shellGuard
}

func newSessionInput(up io.Writer, client ssh.Channel, p peer, store *policy.Store) *sessionInput {
	return &sessionInput{up: up, client: client, peer: p, store: store}
}

func (in *sessionInput) sniffSFTP() {
	in.sftp = newSFTPSniffer(in.up, in.peer)
	in.mode.Store(int32(modeSFTP))
}

func (in *sessionInput) blockSFTP(msg string) {
	in.blocker = newSFTPBlocker(in.client, msg, in.peer)
	in.mode.Store(int32(modeSFTPBlocked))
}

func (in *sessionInput) enableShell(pty bool) {
	in.shell = newShellGuard(in.up, in.client, in.store, in.peer, pty)
	in.mode.Store(int32(modeShell))
}

func (in *sessionInput) Write(p []byte) (int, error) {
	switch inputMode(in.mode.Load()) {
	case modeSFTP:
		return in.sftp.Write(p)
	case modeSFTPBlocked:
		return in.blocker.Write(p)
	case modeShell:
		return in.shell.Write(p)
	}
	return in.up.Write(p)
}

// Flush 는 stdin 이 끝나면 아직 버퍼에 남아 있는 것을 모두 전달합니다.
func (in *sessionInput) Flush() {
	if inputMode(in.mode.Load()) == modeShell {
		in.shell.Flush()
	}
}

// finish 는 세션이 끝날 때 남은 감사 기록(닫지 않은 SFTP 파일의 전송량)을 남깁니다.
func (in *sessionInput) finish() {
	if inputMode(in.mode.Load()) == modeSFTP {
		in.sftp.finish()
	}
}

// sessionOutput 은 서버 출력을 shell guard(터미널 에코로 실제 입력을 판별)나 SFTP 감사에
// 보여 줍니다.
type sessionOutput struct {
	w  io.Writer
	in *sessionInput
}

func (o *sessionOutput) Write(p []byte) (int, error) {
	switch inputMode(o.in.mode.Load()) {
	case modeShell:
		o.in.shell.Observe(p)
	case modeSFTP:
		// 파일 핸들과 실제로 전송한 바이트 수는 서버의 응답에 있습니다.
		o.in.sftp.observeServer(p)
	}
	return o.w.Write(p)
}
