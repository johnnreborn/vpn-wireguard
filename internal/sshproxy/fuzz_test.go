package sshproxy

import (
	"io"
	"log/slog"
	"testing"

	"vpnproxy/internal/policy"
)

func quietLogs(f *testing.F) {
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(io.Discard, nil)))
	f.Cleanup(func() { slog.SetDefault(prev) })
}

// FuzzSFTP 는 클라이언트가 보내는 SFTP 바이트를 해석하는 스니퍼와 거부 서버를 확인합니다.
// 같은 바이트를 두 번에 나눠 넣어 경계에 걸친 패킷도 다룹니다.
func FuzzSFTP(f *testing.F) {
	quietLogs(f)
	f.Add([]byte{0, 0, 0, 5, 1, 0, 0, 0, 3}, 3)
	f.Add([]byte{0, 0, 0, 20, 3, 0, 0, 0, 1, 0, 0, 0, 4, 'f', 'i', 'l', 'e', 0, 0, 0, 1, 0, 0, 0, 0}, 7)
	f.Add([]byte{0xff, 0xff, 0xff, 0xff, 3}, 2)
	f.Fuzz(func(t *testing.T, b []byte, split int) {
		// 서버 방향의 응답 파서: 앞에서 요청을 기록해 두고 같은 바이트를 응답으로도 해석합니다.
		both := newSFTPSniffer(io.Discard, peer{})
		_, _ = both.Write(b)
		if split >= 0 && split < len(b) {
			both.observeServer(b[:split])
			both.observeServer(b[split:])
		} else {
			both.observeServer(b)
		}
		both.finish()
		for _, w := range []io.Writer{newSFTPSniffer(io.Discard, peer{}), newSFTPBlocker(io.Discard, "blocked", peer{})} {
			if split >= 0 && split < len(b) {
				_, _ = w.Write(b[:split])
				_, _ = w.Write(b[split:])
			} else {
				_, _ = w.Write(b)
			}
		}
	})
}

// FuzzShell 은 대화형 입력 감사를 확인합니다. 서버 출력(터미널 모델)과 키 입력을 번갈아 넣습니다.
func FuzzShell(f *testing.F) {
	quietLogs(f)
	snap, err := policy.BuildSnapshot("../../config/proxy.yaml", "../../config/policy.yaml")
	if err != nil {
		f.Fatal(err)
	}
	store := policy.NewStore(snap)
	f.Add([]byte("$ "), []byte("ls -la\x1b[D\x1b[3~\x7f\r"))
	f.Add([]byte("\x1b]0;title\x07\x1b[?1049h\x1b(B\x1b[2J"), []byte("rm -rf /\r"))
	f.Fuzz(func(t *testing.T, out, in []byte) {
		var tl termLine
		tl.feed(out)
		g := newShellGuard(io.Discard, io.Discard, store, peer{}, true)
		g.Observe(out)
		_, _ = g.Write(in)
		g.Observe(out)
		_, _ = g.Write(in)
	})
}
