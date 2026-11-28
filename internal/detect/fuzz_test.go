package detect

import "testing"

// FuzzClassify 는 클라이언트·서버의 첫 바이트를 분류하는 함수가 어떤 입력에도 panic 하지 않는지
// 확인합니다. 모든 TCP 흐름이 이 경로를 지납니다.
func FuzzClassify(f *testing.F) {
	for _, s := range []string{
		"GET / HTTP/1.1\r\n", "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n", "SSH-2.0-x\r\n",
		"\x16\x03\x01\x00\x05\x01\x00\x00\x01\x00", "\r\n\r\nGET", "\x4a\x00\x00\x00\x0a8.0\x00",
	} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		Classify(b)
		LeadingNewlines(b)
		LooksMySQLGreeting(b)
		LooksSSHBanner(b)
	})
}
