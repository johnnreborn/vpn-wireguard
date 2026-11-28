package sshproxy

import (
	"bytes"
	"io"
	"strconv"
	"strings"
	"sync"
	"time"

	"vpnproxy/internal/audit"
	"vpnproxy/internal/policy"
	"vpnproxy/internal/safe"
)

const (
	maxTypedLine   = 4096
	maxLoggedCmd   = 1024
	maxShellLogs   = 2000
	maxPendingLine = 64 << 10
	maxTermLine    = 8 << 10
	maxTermRecent  = 8 << 10
	notEchoedMark  = "<redacted: not echoed>"
)

// echoWait 는 입력된 줄이 터미널 에코를 기다릴 수 있는 시간으로, 이 시간이 지나면
// 에코되지 않은 입력(비밀번호)으로 취급합니다. 테스트에서 줄일 수 있도록 변수로 둡니다.
var echoWait = 150 * time.Millisecond

// lineKill 은 셸의 편집 버퍼를 비웁니다. Ctrl-E 로 줄 끝으로 이동한 뒤 Ctrl-U 가 줄 전체를
// 지우므로, 커서가 왼쪽으로 움직여 있었더라도 모두 지워집니다.
var lineKill = []byte{0x05, 0x15}

// shellGuard 는 대화형 입력을 감사하고 여기에 command_regex 규칙을 적용합니다. 이것은
// 본질적으로 best-effort 입니다. 프록시가 보는 것은 명령이 아니라 키 입력이므로, 런타임에
// 명령을 만들어 내는 것(alias, 스크립트, `eval`)은 보이지 않습니다. 문턱을 높이고 감사
// 기록을 남길 뿐이며, 확실한 보장이 필요한 곳에서는 channel: [shell] 규칙으로 셸을 막아야 합니다.
//
// 터미널이 있을 때 한 줄은 마지막 Enter 이후에 입력된 바이트이고, 자동 완성, 히스토리,
// 커서 키 때문에 입력된 바이트가 의미를 잃으면 에코된 화면의 줄입니다. 터미널이
// 에코하지 않는 입력은 비밀번호 프롬프트이므로 평문으로 로그에 남기지 않습니다. 터미널이
// 없으면 입력은 단순히 줄 단위로 처리합니다.
type shellGuard struct {
	up, client io.Writer
	store      *policy.Store
	peer       peer
	pty        bool

	mu        sync.Mutex
	term      termLine
	typed     []byte
	edited    bool
	esc       escState
	typing    bool
	promptEnd int
	logged    int

	pending []byte // 터미널 없는 모드. 쓰기를 하는 고루틴이 소유함
}

type escState int

const (
	escNone escState = iota
	escStart
	escSeq
)

func newShellGuard(up, client io.Writer, store *policy.Store, p peer, pty bool) *shellGuard {
	return &shellGuard{up: up, client: client, store: store, peer: p, pty: pty}
}

// Observe 는 서버 출력을 터미널 모델에 공급합니다.
func (g *shellGuard) Observe(p []byte) {
	g.mu.Lock()
	defer g.mu.Unlock() // 파서가 panic 해도 락은 풀려야 다른 방향이 멈추지 않습니다
	g.term.feed(p)
}

// lockedKey 는 키 입력 하나를 락 안에서 처리합니다. panic 이 나도 defer 로 락을 풉니다.
func (g *shellGuard) lockedKey(c byte) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.key(c)
}

// Write 는 클라이언트 입력을 검사하고 전달합니다. 네트워크 쓰기 동안에는 락을 쥐고 있지
// 않습니다. 업스트림이 멈추더라도 출력 관찰이 멈추면 안 되며, 그렇지 않으면 두 방향이
// 서로의 flow-control 윈도우를 기다리다 교착될 수 있습니다.
func (g *shellGuard) Write(p []byte) (int, error) {
	if !g.pty {
		return g.writeLines(p)
	}
	start := 0
	for i, c := range p {
		if c != '\r' && c != '\n' {
			g.lockedKey(c)
			continue
		}
		if i > start {
			if _, err := g.up.Write(p[start:i]); err != nil {
				return i, err
			}
		}
		start = i + 1
		if err := g.enter(c); err != nil {
			return i, err
		}
	}
	if start < len(p) {
		if _, err := g.up.Write(p[start:]); err != nil {
			return start, err
		}
	}
	return len(p), nil
}

// key 는 입력 중인 줄의 키 입력 하나를 추적합니다.
func (g *shellGuard) key(c byte) {
	if !g.typing {
		g.typing = true
		g.promptEnd = g.term.col
	}
	switch g.esc {
	case escStart:
		g.esc = escNone
		if c == '[' || c == 'O' {
			g.esc = escSeq
		}
		return
	case escSeq:
		if c >= 0x40 && c <= 0x7e {
			g.esc = escNone
		}
		return
	}
	switch c {
	case 0x1b:
		g.esc = escStart
		g.edited = true
	case 0x7f, 0x08:
		if n := len(g.typed); n > 0 {
			g.typed = g.typed[:n-1]
		}
	case 0x15: // Ctrl-U
		g.typed = g.typed[:0]
	case 0x17: // Ctrl-W
		trimmed := bytes.TrimRight(g.typed, " ")
		g.typed = g.typed[:bytes.LastIndexByte(trimmed, ' ')+1]
	case 0x03: // Ctrl-C 는 그 줄을 버립니다
		g.typed = g.typed[:0]
		g.edited = false
		g.typing = false
	default:
		if c < 0x20 { // Tab, Ctrl-R, Ctrl-P, Ctrl-A, ...: 이제는 화면이 더 정확합니다
			g.edited = true
			return
		}
		if len(g.typed) < maxTypedLine {
			g.typed = append(g.typed, c)
		}
	}
}

// enter 는 사용자가 Enter 를 눌렀을 때 그 줄을 어떻게 할지 결정합니다.
func (g *shellGuard) enter(c byte) error {
	var typed, rendered string
	var edited, alt bool
	func() {
		g.mu.Lock()
		defer g.mu.Unlock()
		typed = strings.TrimSpace(string(g.typed))
		rendered = strings.TrimSpace(g.term.from(g.promptEnd))
		edited, alt = g.edited, g.term.alt
		g.typed, g.edited, g.typing, g.esc = g.typed[:0], false, false, escNone
	}()

	// 전체 화면 프로그램(에디터, 페이저)은 셸 명령을 실행하는 것이 아닙니다.
	if alt {
		_, err := g.up.Write([]byte{c})
		return err
	}

	cmd := typed
	if edited {
		cmd = rendered
	}
	verdict := g.evaluate(typed)
	if !verdict.Block {
		verdict = verdict.Merge(g.evaluate(rendered))
	}
	if verdict.Block {
		if _, err := g.up.Write(append(append([]byte{}, lineKill...), c)); err != nil {
			return err
		}
		if cmd == "" {
			cmd = rendered
		}
		g.log(cmd, verdict)
		_, err := io.WriteString(g.client, "\r\n"+verdict.Message+"\r\n")
		return err
	}

	if _, err := g.up.Write([]byte{c}); err != nil {
		return err
	}
	if cmd == "" {
		return nil
	}
	if edited {
		g.log(cmd, verdict)
		return nil
	}
	// 에코가 도착할 시간을 잠시 준 뒤에 판단해서, 빠른 붙여넣기가 비밀번호로 오인되지
	// 않게 합니다.
	time.AfterFunc(echoWait, func() {
		// AfterFunc 의 함수는 런타임이 별도 고루틴에서 실행하므로 여기서도 panic 을 멈춰야
		// 프로세스 전체가 끝나지 않습니다. 이 확인은 로깅용이라 실패해도 세션은 계속됩니다.
		defer safe.Recover("ssh shell echo check")
		echoed := func() bool {
			g.mu.Lock()
			defer g.mu.Unlock()
			return g.term.seen(cmd)
		}()
		if echoed {
			g.log(cmd, verdict)
		} else {
			g.log(notEchoedMark, verdict)
		}
	})
	return nil
}

// writeLines 는 터미널이 없는 모드입니다. stdin 은 셸이 완성되는 대로 실행하는 줄의
// 스트림이므로, 한 줄은 완성될 때까지 그냥 붙잡아 두면 됩니다.
func (g *shellGuard) writeLines(p []byte) (int, error) {
	g.pending = append(g.pending, p...)
	for {
		i := bytes.IndexByte(g.pending, '\n')
		if i < 0 {
			break
		}
		if err := g.forwardLine(g.pending[:i+1]); err != nil {
			return 0, err
		}
		g.pending = g.pending[i+1:]
	}
	if len(g.pending) > maxPendingLine {
		_, err := g.up.Write(g.pending)
		g.pending = nil
		if err != nil {
			return 0, err
		}
	}
	return len(p), nil
}

func (g *shellGuard) forwardLine(line []byte) error {
	cmd := strings.TrimSpace(string(line))
	if cmd != "" {
		v := g.evaluate(cmd)
		if v.Block {
			g.log(cmd, v)
			if _, err := io.WriteString(g.client, v.Message+"\n"); err != nil {
				return err
			}
			_, err := g.up.Write([]byte("\n"))
			return err
		}
		g.log(cmd, v)
	}
	_, err := g.up.Write(line)
	return err
}

// Flush 는 stdin 이 끝났을 때 개행이 없던 마지막 줄을 전달합니다.
func (g *shellGuard) Flush() {
	if !g.pty && len(g.pending) > 0 {
		_ = g.forwardLine(g.pending)
		g.pending = nil
	}
}

// evaluate 는 입력된 줄에 대한 현재 정책의 판정입니다.
func (g *shellGuard) evaluate(line string) policy.Verdict {
	return g.store.Load().Pol.EvalSSHLine(g.peer.server, g.peer.user, line)
}

func (g *shellGuard) log(cmd string, v policy.Verdict) {
	g.mu.Lock()
	g.logged++
	n := g.logged
	g.mu.Unlock()
	if n > maxShellLogs {
		if n == maxShellLogs+1 {
			audit.Log("ssh", "shell-input-truncated", g.peer.kv()...)
		}
		return
	}
	cmd = g.store.Load().Pol.RedactCommand(cmd)
	if len(cmd) > maxLoggedCmd {
		cmd = cmd[:maxLoggedCmd] + "...(truncated)"
	}
	audit.Log("ssh", "shell-input", g.peer.kv(append([]any{"cmd", cmd, "blocked", v.Block}, v.LogKV()...)...)...)
}

// termLine 은 현재 줄에 무엇이 보이는지 알 만큼만 터미널을 모델링합니다: 커서 위치에
// 쓰인 텍스트, 커서 이동, 지우기, 전체 화면 모드입니다. 터미널 너비라는 개념이 없어서
// 줄 바꿈이 일어날 만큼 긴 명령은 잘못 읽을 수 있지만, 그 줄을 편집하지 않았다면
// 입력된 바이트가 그 경우를 보완합니다.
type termLine struct {
	buf    []byte
	col    int
	state  termState
	params []byte
	alt    bool
	recent []byte
}

type termState int

const (
	termNormal termState = iota
	termEsc
	termCSI
	termOSC
	termOSCEsc
	termCharset
)

func (t *termLine) feed(p []byte) {
	for _, c := range p {
		switch t.state {
		case termNormal:
			switch {
			case c == 0x1b:
				t.state = termEsc
			case c == '\r':
				t.col = 0
			case c == '\n':
				t.newline()
			case c == '\b':
				if t.col > 0 {
					t.col--
				}
			case c < 0x20 || c == 0x7f:
				// BEL 등은 우리가 신경 쓰는 것을 움직이지 않습니다.
			default:
				t.put(c)
			}
		case termEsc:
			switch c {
			case '[':
				t.state = termCSI
				t.params = t.params[:0]
			case ']', 'P', 'X', '^', '_':
				t.state = termOSC
			case '(', ')', '*', '+', '#', '%':
				t.state = termCharset
			default:
				t.state = termNormal
			}
		case termCSI:
			if c >= 0x40 && c <= 0x7e {
				t.csi(c)
				t.state = termNormal
			} else if len(t.params) < 32 {
				t.params = append(t.params, c)
			}
		case termOSC:
			if c == 0x07 {
				t.state = termNormal
			} else if c == 0x1b {
				t.state = termOSCEsc
			}
		case termOSCEsc, termCharset:
			t.state = termNormal
		}
	}
}

func (t *termLine) put(c byte) {
	if t.col >= maxTermLine {
		return
	}
	for len(t.buf) < t.col {
		t.buf = append(t.buf, ' ')
	}
	if t.col < len(t.buf) {
		t.buf[t.col] = c
	} else {
		t.buf = append(t.buf, c)
	}
	t.col++
}

func (t *termLine) newline() {
	t.recent = append(append(t.recent, t.buf...), '\n')
	if over := len(t.recent) - maxTermRecent; over > 0 {
		t.recent = append(t.recent[:0], t.recent[over:]...)
	}
	t.buf = t.buf[:0]
	t.col = 0
}

// csi 는 마지막 바이트가 c 인 제어 시퀀스를 적용합니다.
func (t *termLine) csi(c byte) {
	params := string(t.params)
	switch c {
	case 'h', 'l':
		switch params {
		case "?1049", "?47", "?1047":
			t.alt = c == 'h'
		}
		return
	}
	n := 0
	if first, _, _ := strings.Cut(params, ";"); first != "" {
		n, _ = strconv.Atoi(first)
	}
	count := n
	if count <= 0 {
		count = 1
	}
	switch c {
	case 'D':
		t.col = max(t.col-count, 0)
	case 'C':
		t.col = min(t.col+count, maxTermLine)
	case 'G':
		t.col = min(count-1, maxTermLine)
	case 'K':
		switch n {
		case 0:
			if t.col < len(t.buf) {
				t.buf = t.buf[:t.col]
			}
		case 1:
			for i := 0; i < t.col && i < len(t.buf); i++ {
				t.buf[i] = ' '
			}
		case 2:
			t.buf = t.buf[:0]
		}
	case 'P':
		if t.col < len(t.buf) {
			end := min(t.col+count, len(t.buf))
			t.buf = append(t.buf[:t.col], t.buf[end:]...)
		}
	case '@':
		if t.col < len(t.buf) && len(t.buf)+count <= maxTermLine {
			t.buf = append(t.buf[:t.col], append(bytes.Repeat([]byte{' '}, count), t.buf[t.col:]...)...)
		}
	case 'J':
		if n >= 2 {
			t.buf = t.buf[:0]
			t.col = 0
		}
	}
}

// from 은 i 번째 열부터 시작하는 현재 줄을 반환합니다.
func (t *termLine) from(i int) string {
	if i >= len(t.buf) {
		return ""
	}
	return string(t.buf[i:])
}

// seen 은 s 가 최근에 표시되었는지 알려 줍니다.
func (t *termLine) seen(s string) bool {
	b := []byte(s)
	return bytes.Contains(t.recent, b) || bytes.Contains(t.buf, b)
}
