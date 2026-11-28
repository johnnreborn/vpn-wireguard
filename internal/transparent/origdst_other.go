//go:build !linux

package transparent

import (
	"errors"
	"net"
	"net/netip"
)

// OriginalDst 는 Linux(배포 대상)에서만 구현되어 있습니다. 이 스텁은 에디터/도구
// 용도로 다른 플랫폼에서도 모듈이 컴파일되게 합니다.
func OriginalDst(conn *net.TCPConn) (netip.AddrPort, error) {
	return netip.AddrPort{}, errors.New("SO_ORIGINAL_DST is only supported on Linux")
}
