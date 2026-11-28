package httpproxy

import (
	"os"
	"testing"
)

// TestMain 은 프록시의 main 과 같이 HTTP/2 Extended CONNECT 광고를 켭니다. x/net 은 init() 에서
// GODEBUG 를 읽으므로 테스트 바이너리도 설정한 채로 다시 실행해야 합니다.
func TestMain(m *testing.M) {
	EnableExtendedConnect()
	os.Exit(m.Run())
}
