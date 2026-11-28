package audit

import (
	"crypto/sha256"
	"encoding/hex"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// FlowID 는 세션 식별자를 만듭니다. 구성 요소는 피어 공개키, 출발지 IP:Port, 목적지 IP:Port,
// L4 프로토콜, 시작 시각입니다.
func FlowID(src, dst, l4 string, start time.Time) string {
	p, _ := peerOfSrc(src)
	sum := sha256.Sum256([]byte(strings.Join([]string{p.PublicKey, src, dst, l4,
		strconv.FormatInt(start.UnixNano(), 10)}, "|")))
	return hex.EncodeToString(sum[:8])
}

// Flow 는 진행 중인 세션 하나의 공통 감사 필드입니다.
type Flow struct {
	mu sync.Mutex
	s  FlowSnapshot
}

// FlowSnapshot 은 어느 시점의 흐름 상태입니다.
type FlowSnapshot struct {
	ID, L4, Src, Dst string
	// Proto 는 탐지한 L7 프로토콜, Host 는 식별한 호스트(SNI, DNS 매핑, 목적지 IP 순)입니다.
	// HostSource 는 Host 를 정한 근거("sni", "dns", "ip")입니다.
	Proto, Host, HostSource string
	Action, RuleID          string
	Start                   time.Time
}

// flows 는 "l4|src" -> 흐름입니다. 투명 프록시에서 살아 있는 흐름의 출발지 IP:Port 는 L4 별로
// 유일합니다.
var flows struct {
	sync.RWMutex
	m map[string]*Flow
}

func flowKey(l4, src string) string { return l4 + "|" + src }

// StartFlow 는 흐름을 등록합니다. 흐름이 끝나면 End 를 불러야 합니다.
func StartFlow(l4, src, dst string, start time.Time) *Flow {
	f := &Flow{s: FlowSnapshot{ID: FlowID(src, dst, l4, start), L4: l4, Src: src, Dst: dst, Start: start}}
	flows.Lock()
	defer flows.Unlock()
	if flows.m == nil {
		flows.m = map[string]*Flow{}
	}
	flows.m[flowKey(l4, src)] = f
	return f
}

// End 는 흐름의 등록을 해제합니다.
func (f *Flow) End() {
	if f == nil {
		return
	}
	s := f.Snapshot()
	flows.Lock()
	defer flows.Unlock()
	// 같은 출발지로 새 흐름이 이미 등록되었으면 그것은 건드리지 않습니다.
	if flows.m[flowKey(s.L4, s.Src)] == f {
		delete(flows.m, flowKey(s.L4, s.Src))
	}
}

// Snapshot 은 현재 상태의 사본입니다. nil 흐름은 빈 값입니다.
func (f *Flow) Snapshot() FlowSnapshot {
	if f == nil {
		return FlowSnapshot{}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.s
}

// Update 는 흐름의 필드를 바꿉니다. nil 흐름에는 아무것도 하지 않습니다.
func (f *Flow) Update(fn func(*FlowSnapshot)) {
	if f == nil {
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	fn(&f.s)
}

func findFlow(l4, src string) *Flow {
	flows.RLock()
	defer flows.RUnlock()
	return flows.m[flowKey(l4, src)]
}

// ActiveFlows 는 진행 중인 흐름을 최근 시작 순으로 최대 n 개 반환합니다(관리 화면).
func ActiveFlows(n int) (list []FlowSnapshot, total int) {
	flows.RLock()
	all := make([]*Flow, 0, len(flows.m))
	for _, f := range flows.m {
		all = append(all, f)
	}
	flows.RUnlock()
	for _, f := range all {
		list = append(list, f.Snapshot())
	}
	slices.SortFunc(list, func(a, b FlowSnapshot) int { return b.Start.Compare(a.Start) })
	total = len(list)
	if len(list) > n {
		list = list[:n]
	}
	return list, total
}
