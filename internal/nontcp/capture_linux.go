//go:build linux

package nontcp

import (
	"errors"
	"fmt"
	"net"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/net/bpf"

	"vpnproxy/internal/safe"
)

func htons(v uint16) uint16 { return v<<8 | v>>8 }

// Run 은 iface 에서 TCP 가 아닌 패킷을 캡처해서 오류가 발생할 때까지 t 에 넘깁니다.
// 순전히 관찰용입니다. 포워딩은 이것에 의존하지 않으므로, 실패해도 트래픽은 계속
// 흐르고 이 감사만 잃습니다. auditV6TCP 가 true 이면 IPv6 TCP 도 캡처합니다. 서버에 IPv6
// 출구가 없어 터널로 들어온 IPv6 를 커널이 거부할 때 쓰며, 그 시도들은 프록시를 거치지 않으므로
// 여기서 감사하지 않으면 기록이 남지 않습니다.
func Run(iface string, t *Tracker, auditV6TCP bool) error {
	ifi, err := net.InterfaceByName(iface)
	if err != nil {
		return err
	}
	fd, err := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_DGRAM|syscall.SOCK_CLOEXEC, int(htons(syscall.ETH_P_ALL)))
	if err != nil {
		return fmt.Errorf("packet socket: %w", err)
	}
	defer syscall.Close(fd)
	if err := attachFilter(fd, nonTCPFilter(auditV6TCP)); err != nil {
		return fmt.Errorf("attach filter: %w", err)
	}
	if err := syscall.Bind(fd, &syscall.SockaddrLinklayer{Protocol: htons(syscall.ETH_P_ALL), Ifindex: ifi.Index}); err != nil {
		return fmt.Errorf("bind %s: %w", iface, err)
	}

	// 유휴 흐름 정리는 Run 이 끝나면 함께 멈춥니다. 호출자가 panic 뒤에 Run 을 다시 시작해도
	// 정리 고루틴이 쌓이지 않습니다.
	stop := make(chan struct{})
	defer close(stop)
	safe.Go("non-TCP flow sweep", func() {
		tk := time.NewTicker(15 * time.Second)
		defer tk.Stop()
		for {
			select {
			case <-stop:
				return
			case now := <-tk.C:
				t.Sweep(now)
			}
		}
	})

	buf := make([]byte, snapLen)
	for {
		n, from, err := syscall.Recvfrom(fd, buf, 0)
		if err != nil {
			if errors.Is(err, syscall.EINTR) {
				continue
			}
			return err
		}
		sa, ok := from.(*syscall.SockaddrLinklayer)
		if !ok {
			continue
		}
		p, ok := ParsePacket(buf[:n])
		if !ok || (p.Proto == protoTCP && !(auditV6TCP && p.Src.Is6())) { // 필터가 붙기 전에 큐에 쌓인 패킷
			continue
		}
		t.Observe(p, sa.Pkttype == syscall.PACKET_OUTGOING, time.Now())
	}
}

// attachFilter 는 소켓에 BPF 필터를 붙입니다.
func attachFilter(fd int, insns []bpf.Instruction) error {
	prog, err := bpf.Assemble(insns)
	if err != nil {
		return err
	}
	filters := make([]syscall.SockFilter, len(prog))
	for i, in := range prog {
		filters[i] = syscall.SockFilter{Code: in.Op, Jt: in.Jt, Jf: in.Jf, K: in.K}
	}
	fprog := syscall.SockFprog{Len: uint16(len(filters)), Filter: &filters[0]}
	_, _, errno := syscall.Syscall6(syscall.SYS_SETSOCKOPT, uintptr(fd), syscall.SOL_SOCKET, syscall.SO_ATTACH_FILTER,
		uintptr(unsafe.Pointer(&fprog)), unsafe.Sizeof(fprog), 0)
	if errno != 0 {
		return errno
	}
	return nil
}
