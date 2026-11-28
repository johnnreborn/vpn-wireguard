package nontcp

import "golang.org/x/net/bpf"

// snapLen 은 패킷마다 유저스페이스로 복사하는 양입니다: 헤더만 복사합니다. 길이는 IP
// 헤더에서 가져오며, 감사는 페이로드를 보지 않습니다.
const snapLen = 128

// nonTCPFilter 는 커널에서 TCP 를 버리는 BPF 프로그램입니다. 프록시를 거치는 트래픽은 모두
// TCP 이고 풀터널 트래픽의 압도적인 대부분이므로, 패킷마다 캡처 고루틴을 깨우면 안 됩니다.
// keepV6TCP 이면 IPv6 TCP 는 남깁니다. 그 경우 IPv6 는 프록시를 거치지 않고 커널이 첫 SYN 에서
// 거부하므로 양이 적습니다. tun 디바이스에는 링크 헤더가 없으므로 IP 헤더는 오프셋 0 에
// 있습니다.
func nonTCPFilter(keepV6TCP bool) []bpf.Instruction {
	if keepV6TCP {
		return []bpf.Instruction{
			bpf.LoadAbsolute{Off: 0, Size: 1},
			bpf.ALUOpConstant{Op: bpf.ALUOpShiftRight, Val: 4},
			bpf.JumpIf{Cond: bpf.JumpEqual, Val: 4, SkipFalse: 2}, // IPv4 가 아니면 모두 남김
			bpf.LoadAbsolute{Off: 9, Size: 1},                     // IPv4 프로토콜
			bpf.JumpIf{Cond: bpf.JumpEqual, Val: protoTCP, SkipTrue: 1},
			bpf.RetConstant{Val: snapLen},
			bpf.RetConstant{Val: 0},
		}
	}
	return []bpf.Instruction{
		bpf.LoadAbsolute{Off: 0, Size: 1},
		bpf.ALUOpConstant{Op: bpf.ALUOpShiftRight, Val: 4},
		bpf.JumpIf{Cond: bpf.JumpEqual, Val: 4, SkipFalse: 2},
		bpf.LoadAbsolute{Off: 9, Size: 1}, // IPv4 프로토콜
		bpf.Jump{Skip: 1},
		bpf.LoadAbsolute{Off: 6, Size: 1}, // IPv6 다음 헤더(next header)
		bpf.JumpIf{Cond: bpf.JumpEqual, Val: protoTCP, SkipTrue: 1},
		bpf.RetConstant{Val: snapLen},
		bpf.RetConstant{Val: 0},
	}
}
