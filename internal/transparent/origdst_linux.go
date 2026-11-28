//go:build linux

package transparent

import (
	"fmt"
	"net"
	"net/netip"
	"syscall"
	"unsafe"
)

// soOriginalDst 는 <linux/netfilter_ipv4.h> 의 SO_ORIGINAL_DST 입니다. IPv6 형태
// (<linux/netfilter_ipv6/ip6_tables.h> 의 IP6T_SO_ORIGINAL_DST)는 숫자 값이 같지만
// IPPROTO_IPV6 레벨에서 읽습니다. 커널은 iptables/ip6tables 의 REDIRECT 타깃이 주소를
// 바꾼 연결에 대해 DNAT 이전의 목적지를 여기에 기록하며, 우리의 PREROUTING 규칙이
// 바로 그렇게 동작합니다.
const (
	soOriginalDst  = 80
	ip6OriginalDst = 80
)

// OriginalDst 는 REDIRECT 규칙이 목적지를 로컬 프록시로 바꾸기 전에 VPN 클라이언트가
// 원래 연결했던 목적지를 반환합니다. IPv4(듀얼 스택 리스너의 v4-mapped 연결 포함)와
// IPv6 를 모두 처리합니다.
func OriginalDst(conn *net.TCPConn) (netip.AddrPort, error) {
	raw, err := conn.SyscallConn()
	if err != nil {
		return netip.AddrPort{}, err
	}

	// 진짜 IPv6 연결은 16바이트이면서 v4-mapped 가 아닌 로컬 주소를 보고합니다. 그 밖의
	// 모든 경우(IPv4, 또는 듀얼 스택 소켓의 v4-mapped)는 검증된 경로인 IPv4 getsockopt 를
	// 사용합니다.
	v6 := false
	if la, ok := conn.LocalAddr().(*net.TCPAddr); ok {
		if la.IP.To4() == nil && la.IP.To16() != nil {
			v6 = true
		}
	}

	var ap netip.AddrPort
	var opErr error
	if err := raw.Control(func(fd uintptr) {
		if v6 {
			ap, opErr = origDstV6(fd)
		} else {
			ap, opErr = origDstV4(fd)
		}
	}); err != nil {
		return netip.AddrPort{}, err
	}
	return ap, opErr
}

func origDstV4(fd uintptr) (netip.AddrPort, error) {
	// struct sockaddr_in { family(2) port(2, be) addr(4) zero(8) } = 16바이트.
	var buf [16]byte
	size := uint32(len(buf))
	_, _, errno := syscall.Syscall6(
		syscall.SYS_GETSOCKOPT,
		fd,
		uintptr(syscall.IPPROTO_IP),
		uintptr(soOriginalDst),
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(unsafe.Pointer(&size)),
		0,
	)
	if errno != 0 {
		return netip.AddrPort{}, fmt.Errorf("getsockopt SO_ORIGINAL_DST: %w", errno)
	}
	port := uint16(buf[2])<<8 | uint16(buf[3])
	addr := netip.AddrFrom4([4]byte{buf[4], buf[5], buf[6], buf[7]})
	return netip.AddrPortFrom(addr, port), nil
}

func origDstV6(fd uintptr) (netip.AddrPort, error) {
	// struct sockaddr_in6 { family(2) port(2, be) flowinfo(4) addr(16) scope(4) }
	// = 28바이트.
	var buf [28]byte
	size := uint32(len(buf))
	_, _, errno := syscall.Syscall6(
		syscall.SYS_GETSOCKOPT,
		fd,
		uintptr(syscall.IPPROTO_IPV6),
		uintptr(ip6OriginalDst),
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(unsafe.Pointer(&size)),
		0,
	)
	if errno != 0 {
		return netip.AddrPort{}, fmt.Errorf("getsockopt IP6T_SO_ORIGINAL_DST: %w", errno)
	}
	port := uint16(buf[2])<<8 | uint16(buf[3])
	var a [16]byte
	copy(a[:], buf[8:24])
	return netip.AddrPortFrom(netip.AddrFrom16(a), port), nil
}
