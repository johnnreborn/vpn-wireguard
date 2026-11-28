// Package audit 은 관찰된 모든 플로우에 대한 구조화된 JSON Lines 감사 로깅을 제공합니다.
//
// 모든 레코드에는 ts, proto, event 가 있고, 흐름에 속한 레코드에는 공통 필드 flow_id, peer,
// peer_key, src, dst, l4, host, action(과 일치한 규칙이 있으면 rule_id)이 붙습니다. 공통 필드는
// StartFlow 로 등록한 흐름에서 "src" 로 찾아 채우므로, 프로토콜 핸들러는 자기가 아는 값만 넘기면
// 됩니다. 핸들러가 직접 넘긴 키는 덮어쓰지 않습니다(JSON 키가 중복되면 로그 필터가 깨집니다).
package audit

import (
	"context"
	"io"
	"log/slog"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"time"
)

var logger *slog.Logger

// Peer 는 터널 주소에 대응하는 WireGuard 피어입니다.
type Peer struct {
	Name      string
	PublicKey string
}

// peers 는 터널 주소 -> WireGuard 피어입니다(SetPeers). 레코드에 "src" 가 있으면 Log 가 그
// 주소의 피어 이름과 공개키를 덧붙여, 감사 로그만 보고도 어느 기기(사용자)의 트래픽인지 알 수 있게
// 합니다. 패킷에는 피어 정보가 없지만 WireGuard 는 피어마다 허용된 출발지 주소(cryptokey
// routing)만 받아들이므로 이 대응은 신뢰할 수 있습니다.
var peers atomic.Pointer[map[netip.Addr]Peer]

// SetPeers 는 터널 주소와 피어의 대응을 교체합니다. 피어를 추가·폐기할 때마다 부릅니다.
func SetPeers(m map[netip.Addr]Peer) {
	cp := make(map[netip.Addr]Peer, len(m))
	for k, v := range m {
		cp[k.Unmap()] = v
	}
	peers.Store(&cp)
}

// PeerOf 는 터널 주소의 피어를 반환합니다.
func PeerOf(a netip.Addr) (Peer, bool) {
	m := peers.Load()
	if m == nil {
		return Peer{}, false
	}
	p, ok := (*m)[a.Unmap()]
	return p, ok
}

// peerOfSrc 는 "주소:포트" 또는 "주소" 형태의 src 에 해당하는 피어를 반환합니다.
func peerOfSrc(src string) (Peer, bool) {
	if src == "" || peers.Load() == nil {
		return Peer{}, false
	}
	var a netip.Addr
	if ap, err := netip.ParseAddrPort(src); err == nil {
		a = ap.Addr()
	} else if a, err = netip.ParseAddr(src); err != nil {
		return Peer{}, false
	}
	return PeerOf(a)
}

// PeerName 은 src 에 해당하는 피어 이름을 반환합니다(없으면 "").
func PeerName(src string) string {
	p, _ := peerOfSrc(src)
	return p.Name
}

// output 은 레코드를 stdout(docker logs)과, 설정되어 있으면 로그 파일에 함께 씁니다. 파일 쓰기
// 실패(디스크 가득 참 등)는 삼킵니다. 감사 파일 때문에 트래픽이나 stdout 로그가 멈추면 안 됩니다.
type output struct {
	mu   sync.Mutex
	std  io.Writer
	file io.Writer
}

func (o *output) Write(p []byte) (int, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	n, err := o.std.Write(p)
	if o.file != nil {
		_, _ = o.file.Write(p)
	}
	return n, err
}

var out = &output{std: os.Stdout}

// SetFile 은 stdout 과 함께 기록할 파일을 설정합니다(nil 이면 끕니다).
func SetFile(w io.Writer) {
	out.mu.Lock()
	defer out.mu.Unlock()
	out.file = w
}

// NewHandler 는 w 에 JSON Lines 를 쓰는 핸들러입니다. 시각 키는 "ts" 입니다.
func NewHandler(w io.Writer) slog.Handler {
	return slog.NewJSONHandler(w, &slog.HandlerOptions{
		Level: slog.LevelInfo,
		ReplaceAttr: func(groups []string, a slog.Attr) slog.Attr {
			if len(groups) == 0 && a.Key == slog.TimeKey && a.Value.Kind() == slog.KindTime {
				a.Key = "ts"
			}
			return a
		},
	})
}

// Init 은 JSON slog 핸들러를 프로세스 기본값으로 설치합니다.
func Init() {
	logger = slog.New(NewHandler(out))
	slog.SetDefault(logger)
}

// Log 는 감사 레코드 하나를 출력합니다. proto 는 L7 프로토콜("http", "mysql", "ssh",
// "tls", ...), event 는 짧은 동사, kv 는 구조화된 키/값 쌍입니다.
func Log(proto, event string, kv ...any) {
	l := logger
	if l == nil {
		l = slog.Default()
	}
	args := make([]any, 0, len(kv)+20)
	args = append(args, "proto", proto, "event", event)
	args = append(args, kv...)
	args = append(args, commonFields(proto, kv)...)
	l.Log(context.Background(), slog.LevelInfo, "audit", args...)
	remember(proto, event, args)
}

// lookupString 은 kv 에서 key 의 문자열 값을 찾습니다.
func lookupString(kv []any, key string) (string, bool) {
	for i := 0; i+1 < len(kv); i += 2 {
		if k, ok := kv[i].(string); ok && k == key {
			s, _ := kv[i+1].(string)
			return s, true
		}
	}
	return "", false
}

func has(kv []any, key string) bool {
	_, ok := lookupString(kv, key)
	return ok
}

// commonFields 는 kv 에 없는 공통 필드를 만듭니다.
func commonFields(proto string, kv []any) []any {
	src, ok := lookupString(kv, "src")
	if !ok || src == "" {
		return nil
	}
	var add []any
	put := func(k, v string) {
		if v != "" && !has(kv, k) && !has(add, k) {
			add = append(add, k, v)
		}
	}
	l4, explicitL4 := lookupString(kv, "l4")
	if !explicitL4 {
		l4 = "tcp"
		if proto == "http3" {
			l4 = "udp"
		}
		put("l4", l4)
	}
	if f := findFlow(l4, src); f != nil {
		s := f.Snapshot()
		put("flow_id", s.ID)
		put("l4", s.L4)
		put("dst", s.Dst)
		if !has(kv, "host") {
			put("host", s.Host)
			put("host_source", s.HostSource)
		}
		// 레코드가 자기 판정(action)을 가지고 있으면 흐름의 rule_id 를 섞지 않습니다.
		if !has(kv, "action") {
			put("action", s.Action)
			put("rule_id", s.RuleID)
		}
	}
	if p, ok := peerOfSrc(src); ok {
		put("peer", p.Name)
		put("peer_key", p.PublicKey)
	}
	return add
}

// --- 최근 레코드 ----------------------------------------------------------------

// Event 는 관리 화면에 보여 줄 최근 레코드의 요약입니다. 본문 샘플이나 SQL 같은 내용은 담지
// 않습니다.
type Event struct {
	Time                               time.Time
	Proto, Event                       string
	Peer, Src, Dst, Host, Action, Rule string
}

const recentCap = 300

var recent struct {
	sync.Mutex
	buf  []Event
	next int
}

func remember(proto, event string, args []any) {
	e := Event{Time: time.Now(), Proto: proto, Event: event}
	e.Peer, _ = lookupString(args, "peer")
	e.Src, _ = lookupString(args, "src")
	e.Dst, _ = lookupString(args, "dst")
	e.Host, _ = lookupString(args, "host")
	e.Action, _ = lookupString(args, "action")
	e.Rule, _ = lookupString(args, "rule_id")
	recent.Lock()
	defer recent.Unlock()
	if len(recent.buf) < recentCap {
		recent.buf = append(recent.buf, e)
		return
	}
	recent.buf[recent.next] = e
	recent.next = (recent.next + 1) % recentCap
}

// Recent 는 최근 레코드를 새것부터 최대 n 개 반환합니다.
func Recent(n int) []Event {
	recent.Lock()
	defer recent.Unlock()
	total := len(recent.buf)
	if n > total {
		n = total
	}
	res := make([]Event, 0, n)
	for i := 0; i < n; i++ {
		res = append(res, recent.buf[(recent.next+total-1-i)%total])
	}
	return res
}
