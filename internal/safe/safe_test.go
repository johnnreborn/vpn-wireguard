package safe

import (
	"io"
	"log/slog"
	"testing"
	"time"
)

func quiet(t *testing.T) {
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(io.Discard, nil)))
	t.Cleanup(func() { slog.SetDefault(prev) })
}

// defer 로 부른 Recover 는 panic 을 멈추고 cleanup 을 실행해야 합니다. 고루틴 안의 panic 이
// 프로세스를 끝내면 이 테스트 바이너리 자체가 죽습니다.
func TestRecoverStopsPanicAndRunsCleanup(t *testing.T) {
	quiet(t)
	before := Recovered()
	cleaned := make(chan struct{})
	Go("test", func() { panic("boom") }, func() { close(cleaned) })
	select {
	case <-cleaned:
	case <-time.After(5 * time.Second):
		t.Fatal("cleanup did not run")
	}
	if Recovered() != before+1 {
		t.Fatalf("recovered count %d, want %d", Recovered(), before+1)
	}
}

// 정상 종료에서는 cleanup 을 실행하지 않습니다.
func TestRecoverNoPanicNoCleanup(t *testing.T) {
	quiet(t)
	ran := false
	func() {
		defer Recover("test", func() { ran = true })
	}()
	if ran {
		t.Fatal("cleanup ran without a panic")
	}
}

// cleanup 안의 panic 도 퍼지지 않아야 하고, 뒤의 cleanup 은 계속 실행됩니다.
func TestRecoverCleanupPanicContained(t *testing.T) {
	quiet(t)
	second := false
	func() {
		defer Recover("test", func() { panic("cleanup boom") }, func() { second = true })
		panic("boom")
	}()
	if !second {
		t.Fatal("later cleanup skipped after an earlier cleanup panicked")
	}
}
