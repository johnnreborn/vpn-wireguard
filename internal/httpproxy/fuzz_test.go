package httpproxy

import (
	"io"
	"log/slog"
	"testing"

	"vpnproxy/internal/safe"
)

// FuzzRedactCreds 는 로그에 남기기 전에 자격증명을 가리는 함수를 확인합니다(경로·본문 샘플).
func FuzzRedactCreds(f *testing.F) {
	f.Add(`{"password":"x","token":"y"} a=1&api_key=2`)
	f.Add(`password=&token`)
	f.Fuzz(func(t *testing.T, s string) { redactCreds(s) })
}

// FuzzWebSocketFrames 는 WebSocket 프레임 로거를 확인합니다. 이 로거는 panic 을 스스로 멈추고
// 로깅만 끄도록 되어 있으므로, 멈춘 panic 이 있었는지를 직접 검사합니다.
func FuzzWebSocketFrames(f *testing.F) {
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(io.Discard, nil)))
	f.Cleanup(func() { slog.SetDefault(prev) })
	f.Add([]byte{0x81, 0x85, 1, 2, 3, 4, 'h' ^ 1, 'e' ^ 2, 'l' ^ 3, 'l' ^ 4, 'o' ^ 1})
	f.Add([]byte{0x82, 0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff})
	f.Add([]byte{0x01, 0x7e, 0x00})
	f.Fuzz(func(t *testing.T, b []byte) {
		before := safe.Recovered()
		l := &wsFrameLog{dir: "c2s"}
		l.feed(b)
		l.feed(b)
		if safe.Recovered() != before {
			t.Fatalf("the frame logger panicked on %x", b)
		}
	})
}
