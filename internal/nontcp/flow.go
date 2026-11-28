// Package nontcp 는 투명 TCP 프록시가 볼 수 없는 VPN 트래픽, 즉 UDP, ICMP 와 그 밖의
// 모든 TCP 가 아닌 프로토콜을 감사하고 제어합니다. 이런 패킷은 커널이 포워딩하므로
// VPN 인터페이스의 패킷 소켓으로 관찰하고, TCP 경로가 쓰는 것과 같은 ACL 에서 생성한
// 방화벽 규칙으로 차단합니다.
package nontcp

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"sync"
	"time"

	"vpnproxy/internal/audit"
)

const (
	protoICMP   = 1
	protoTCP    = 6
	protoUDP    = 17
	protoICMPv6 = 58

	flowIdleTimeout = 60 * time.Second
	maxFlows        = 1 << 16
)

// Packet 은 감사가 IP 패킷에서 필요로 하는 정보입니다.
type Packet struct {
	Proto            uint8
	Src, Dst         netip.Addr
	SrcPort, DstPort uint16
	ICMPType         uint8
	Len              int // IP 헤더에서 가져오므로 snap-length 로 잘려도 유지됨
}

// ParsePacket 은 IPv4 또는 IPv6 패킷을 디코딩합니다. 그 밖의 것과, 귀속시킬 전송 계층
// 헤더가 없는 첫 번째가 아닌 조각(fragment)에 대해서는 false 를 반환합니다.
func ParsePacket(b []byte) (Packet, bool) {
	if len(b) == 0 {
		return Packet{}, false
	}
	switch b[0] >> 4 {
	case 4:
		return parseIPv4(b)
	case 6:
		return parseIPv6(b)
	}
	return Packet{}, false
}

func parseIPv4(b []byte) (Packet, bool) {
	if len(b) < 20 {
		return Packet{}, false
	}
	ihl := int(b[0]&0x0f) * 4
	if ihl < 20 {
		return Packet{}, false
	}
	if binary.BigEndian.Uint16(b[6:8])&0x1fff != 0 {
		return Packet{}, false
	}
	p := Packet{
		Proto: b[9],
		Src:   netip.AddrFrom4([4]byte(b[12:16])),
		Dst:   netip.AddrFrom4([4]byte(b[16:20])),
		Len:   int(binary.BigEndian.Uint16(b[2:4])),
	}
	if ihl <= len(b) {
		p.transport(b[ihl:])
	}
	return p, true
}

func parseIPv6(b []byte) (Packet, bool) {
	if len(b) < 40 {
		return Packet{}, false
	}
	p := Packet{
		Src: netip.AddrFrom16([16]byte(b[8:24])),
		Dst: netip.AddrFrom16([16]byte(b[24:40])),
		Len: 40 + int(binary.BigEndian.Uint16(b[4:6])),
	}
	next, off := b[6], 40
	// 확장 헤더를 따라갑니다. 반복 횟수 상한이 있어서 조작된 체인이 비용을 유발하지 못합니다.
	for i := 0; i < 8; i++ {
		switch next {
		case 0, 43, 60: // hop-by-hop, routing, destination 옵션
			if off+2 > len(b) {
				p.Proto = next
				return p, true
			}
			next, off = b[off], off+(int(b[off+1])+1)*8
			continue
		case 51: // 인증 헤더(authentication header)
			if off+2 > len(b) {
				p.Proto = next
				return p, true
			}
			next, off = b[off], off+(int(b[off+1])+2)*4
			continue
		case 44: // 조각(fragment)
			if off+8 > len(b) {
				p.Proto = next
				return p, true
			}
			if binary.BigEndian.Uint16(b[off+2:off+4])&0xfff8 != 0 {
				return Packet{}, false
			}
			next, off = b[off], off+8
			continue
		}
		break
	}
	p.Proto = next
	if off <= len(b) {
		p.transport(b[off:])
	}
	return p, true
}

func (p *Packet) transport(b []byte) {
	switch p.Proto {
	case protoUDP, protoTCP: // 두 헤더 모두 출발지·목적지 포트로 시작합니다
		if len(b) >= 4 {
			p.SrcPort = binary.BigEndian.Uint16(b[0:2])
			p.DstPort = binary.BigEndian.Uint16(b[2:4])
		}
	case protoICMP, protoICMPv6:
		if len(b) >= 1 {
			p.ICMPType = b[0]
		}
	}
}

func protoName(n uint8) string {
	switch n {
	case protoTCP:
		return "tcp"
	case protoUDP:
		return "udp"
	case protoICMP:
		return "icmp"
	case protoICMPv6:
		return "icmpv6"
	}
	return fmt.Sprintf("ip-%d", n)
}

type flowKey struct {
	proto          uint8
	client, remote netip.Addr
	cport, rport   uint16
}

type flow struct {
	first, last         time.Time
	pktsUp, bytesUp     uint64
	pktsDown, bytesDown uint64
	id, host            string
	verdict             Judgement
}

// Judgement 는 흐름 하나에 대한 판정입니다.
type Judgement struct {
	Blocked bool
	// Action 은 감사 레코드의 action 입니다. 비어 있으면 block 또는 passthrough 입니다.
	Action string
	RuleID string
	// Host 는 식별한 목적지 호스트 이름(DNS 매핑)입니다.
	Host string
	// Hint 는 차단을 푸는 방법 안내입니다(흐름 시작 레코드에만 남깁니다).
	Hint string
}

func (j Judgement) action() string {
	switch {
	case j.Action != "":
		return j.Action
	case j.Blocked:
		return "block"
	}
	return "passthrough"
}

// JudgeFunc 는 client 에서 원격 주소와 포트로 가는 트래픽을 판정합니다.
type JudgeFunc func(proto uint8, client, remote netip.Addr, port uint16) Judgement

// Tracker 는 패킷을 플로우로 묶어서 각 플로우가 시작되고 끝날 때 감사합니다. 패킷이
// 아니라 플로우를 추적하면 로그의 양이 이동한 데이터의 양이 아니라 네트워크에서 일어난
// 일에 비례합니다.
type Tracker struct {
	judge JudgeFunc

	mu    sync.Mutex
	flows map[flowKey]*flow
	full  bool
}

// NewTracker 는 흐름마다 judge 로 판정하는 추적기를 만듭니다.
func NewTracker(judge JudgeFunc) *Tracker {
	return &Tracker{judge: judge, flows: map[flowKey]*flow{}}
}

// record 는 흐름 레코드의 공통 키입니다.
func (f *flow) record(k flowKey, extra ...any) []any {
	src, dst := endpoint(k.client, k.cport), endpoint(k.remote, k.rport)
	host := f.host
	if host == "" {
		host = k.remote.String()
	}
	kv := []any{"flow_id", f.id, "src", src, "dst", dst, "l4", protoName(k.proto), "host", host,
		"action", f.verdict.action(), "blocked", f.verdict.Blocked}
	if f.verdict.RuleID != "" {
		kv = append(kv, "rule_id", f.verdict.RuleID)
	}
	return append(kv, extra...)
}

// Observe 는 패킷 하나를 집계합니다. toClient 는 VPN 인터페이스에서 클라이언트
// 쪽으로 나가는 패킷이면 true 입니다.
func (t *Tracker) Observe(p Packet, toClient bool, now time.Time) {
	// 링크 로컬 범위의 패킷(라우터 요청·이웃 탐색·MLD 등)은 터널 양 끝의 OS 가 주고받는 제어
	// 트래픽이고 어디로도 포워딩되지 않습니다. 흐름으로 기록하면 클라이언트 트래픽처럼 보이는
	// 잡음일 뿐입니다.
	if linkLocalControl(p.Src, p.Dst) {
		return
	}
	k := flowKey{proto: p.Proto, client: p.Src, remote: p.Dst, cport: p.SrcPort, rport: p.DstPort}
	if toClient {
		k = flowKey{proto: p.Proto, client: p.Dst, remote: p.Src, cport: p.DstPort, rport: p.SrcPort}
	}

	t.mu.Lock()
	defer t.mu.Unlock()
	f := t.flows[k]
	if f == nil {
		if len(t.flows) >= maxFlows {
			if !t.full {
				t.full = true
				audit.Log("flow", "non-tcp-table-full", "max", maxFlows)
			}
			return
		}
		v := t.judge(k.proto, k.client, k.remote, k.rport)
		f = &flow{first: now, verdict: v, host: v.Host,
			id: audit.FlowID(endpoint(k.client, k.cport), endpoint(k.remote, k.rport), protoName(k.proto), now)}
		t.flows[k] = f
		kv := f.record(k)
		if v.Hint != "" {
			kv = append(kv, "hint", v.Hint)
		}
		if k.proto == protoICMP || k.proto == protoICMPv6 {
			kv = append(kv, "icmpType", p.ICMPType)
		}
		audit.Log(protoName(k.proto), "flow-open", kv...)
	}
	f.last = now
	if toClient {
		f.pktsDown++
		f.bytesDown += uint64(p.Len)
	} else {
		f.pktsUp++
		f.bytesUp += uint64(p.Len)
	}
}

// Sweep 은 flowIdleTimeout 동안 유휴 상태였던 플로우를 감사하고 잊습니다.
func (t *Tracker) Sweep(now time.Time) {
	t.mu.Lock()
	defer t.mu.Unlock()
	for k, f := range t.flows {
		if now.Sub(f.last) < flowIdleTimeout {
			continue
		}
		delete(t.flows, k)
		audit.Log(protoName(k.proto), "flow-close", f.record(k,
			"pktsUp", f.pktsUp, "bytes_up", f.bytesUp, "pktsDown", f.pktsDown, "bytes_down", f.bytesDown,
			"duration_ms", f.last.Sub(f.first).Milliseconds())...)
	}
	t.full = len(t.flows) >= maxFlows
}

// linkLocalControl 은 터널 양 끝의 링크 로컬 제어 트래픽인지 알려 줍니다. IPv4 의 링크 로컬
// 유니캐스트(169.254/16)를 *목적지*로 하는 패킷은 제외하지 않습니다. 클라우드 메타데이터
// (169.254.169.254)로의 접근 시도이며, 차단한 사실이 감사에 남아야 합니다.
func linkLocalControl(src, dst netip.Addr) bool {
	multicast := func(a netip.Addr) bool { return a.IsLinkLocalMulticast() || a.IsInterfaceLocalMulticast() }
	if src.IsLinkLocalUnicast() || multicast(src) || multicast(dst) {
		return true
	}
	return dst.Is6() && dst.IsLinkLocalUnicast()
}

func endpoint(a netip.Addr, port uint16) string {
	if port == 0 {
		return a.String()
	}
	return netip.AddrPortFrom(a, port).String()
}
