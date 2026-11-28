package nontcp

import (
	"log/slog"
	"net/netip"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/bpf"
)

func ipv6Packet(next byte, sport, dport uint16) []byte {
	b := make([]byte, 40+20)
	b[0] = 0x60
	b[5] = 20
	b[6] = next
	b[8], b[23] = 0xfd, 2                  // 출발지 fd..::2
	b[24], b[25], b[39] = 0x26, 0x06, 0x11 // 목적지 2606::11
	b[40], b[41] = byte(sport>>8), byte(sport)
	b[42], b[43] = byte(dport>>8), byte(dport)
	return b
}

func ipv4Packet(proto byte) []byte {
	b := ipv4UDP([4]byte{10, 13, 13, 2}, [4]byte{1, 1, 1, 1}, 5000, 443, 60)
	b[9] = proto
	return b
}

// 필터는 커널에서 돌기 때문에 x/net/bpf 의 VM 으로 같은 프로그램을 실행해 확인합니다.
func TestNonTCPFilter(t *testing.T) {
	run := func(keepV6TCP bool, pkt []byte) int {
		t.Helper()
		vm, err := bpf.NewVM(nonTCPFilter(keepV6TCP))
		if err != nil {
			t.Fatal(err)
		}
		n, err := vm.Run(pkt)
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	for _, tc := range []struct {
		name      string
		pkt       []byte
		keepV6TCP bool
		kept      bool
	}{
		{"v4 tcp is proxied", ipv4Packet(protoTCP), false, false},
		{"v4 tcp is proxied even when v6 is refused", ipv4Packet(protoTCP), true, false},
		{"v4 udp", ipv4Packet(protoUDP), false, true},
		{"v6 tcp is proxied with egress", ipv6Packet(protoTCP, 5000, 443), false, false},
		{"v6 tcp is audited when refused", ipv6Packet(protoTCP, 5000, 443), true, true},
		{"v6 udp", ipv6Packet(protoUDP, 5000, 53), false, true},
		{"v6 udp when refused", ipv6Packet(protoUDP, 5000, 53), true, true},
	} {
		if got := run(tc.keepV6TCP, tc.pkt) > 0; got != tc.kept {
			t.Errorf("%s: kept=%v, want %v", tc.name, got, tc.kept)
		}
	}
}

// IPv6 출구가 없을 때 거부된 TCP 시도도 포트와 함께 흐름으로 감사됩니다.
func TestRefusedIPv6TCPIsAudited(t *testing.T) {
	p, ok := ParsePacket(ipv6Packet(protoTCP, 5000, 443))
	if !ok || p.Proto != protoTCP || p.SrcPort != 5000 || p.DstPort != 443 {
		t.Fatalf("%+v ok=%v", p, ok)
	}

	logs := &safeBuf{}
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(logs, nil)))
	defer slog.SetDefault(old)
	tr := NewTracker(func(_ uint8, _, remote netip.Addr, _ uint16) Judgement { return Judgement{Blocked: remote.Is6()} })
	tr.Observe(p, false, time.Now())
	out := logs.String()
	if !strings.Contains(out, `"proto":"tcp","event":"flow-open"`) || !strings.Contains(out, `"dst":"[2606::11]:443"`) || !strings.Contains(out, `"action":"block","blocked":true`) {
		t.Fatalf("refused v6 tcp not audited:\n%s", out)
	}
}

// 서버 자신의 라우터 요청(fe80:: → ff02::2) 같은 링크 로컬 제어 트래픽은 클라이언트 흐름이 아닙니다.
func TestLinkScopeTrafficIgnored(t *testing.T) {
	logs := &safeBuf{}
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(logs, nil)))
	defer slog.SetDefault(old)
	tr := NewTracker(func(uint8, netip.Addr, netip.Addr, uint16) Judgement { return Judgement{Blocked: true} })
	now := time.Now()
	tr.Observe(Packet{Proto: protoICMPv6, Src: netip.MustParseAddr("fe80::1"), Dst: netip.MustParseAddr("ff02::2"), ICMPType: 133}, true, now)
	tr.Observe(Packet{Proto: protoUDP, Src: netip.MustParseAddr("10.13.13.2"), Dst: netip.MustParseAddr("224.0.0.251"), SrcPort: 5353, DstPort: 5353}, false, now)
	if out := logs.String(); out != "" || len(tr.flows) != 0 {
		t.Fatalf("link-scope traffic recorded:\n%s", out)
	}
}

// 클라이언트가 클라우드 메타데이터(링크 로컬 대역)에 접근한 시도는 차단과 함께 기록해야 합니다.
func TestMetadataAttemptsAreAudited(t *testing.T) {
	logs := &safeBuf{}
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(logs, nil)))
	defer slog.SetDefault(old)
	tr := NewTracker(func(uint8, netip.Addr, netip.Addr, uint16) Judgement { return Judgement{Blocked: true} })
	tr.Observe(Packet{Proto: protoICMP, Src: netip.MustParseAddr("10.13.13.2"),
		Dst: netip.MustParseAddr("169.254.169.254"), ICMPType: 8}, false, time.Now())
	if !strings.Contains(logs.String(), `"dst":"169.254.169.254"`) {
		t.Fatalf("not audited:\n%s", logs.String())
	}
}
