package nontcp

import "testing"

// FuzzParsePacket 은 터널로 들어온 원시 IP 패킷 파서를 확인합니다. 클라이언트는 패킷을 마음대로
// 만들 수 있습니다.
func FuzzParsePacket(f *testing.F) {
	f.Add([]byte{0x45, 0, 0, 28, 0, 0, 0, 0, 64, 17, 0, 0, 10, 0, 0, 1, 10, 0, 0, 2, 0, 53, 0, 53, 0, 8, 0, 0})
	f.Add(append([]byte{0x60, 0, 0, 0, 0, 8, 58, 64}, make([]byte, 40)...))
	f.Add([]byte{0x4f, 0, 0, 20})
	f.Fuzz(func(t *testing.T, b []byte) { ParsePacket(b) })
}
