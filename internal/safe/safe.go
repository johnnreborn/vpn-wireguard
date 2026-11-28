// Package safe 는 연결 하나에서 난 panic 이 프록시 전체를 끝내지 않게 합니다.
//
// Go 에서는 어느 고루틴이든 recover 되지 않은 panic 이 나면 프로세스 전체가 종료됩니다.
// 프록시는 클라이언트와 서버가 보낸 바이트를 직접 파싱하므로, 파서의 결함 하나가 모든
// 사용자의 연결과 터널을 끊는 일이 없도록 연결마다 띄우는 고루틴은 모두 Recover 로
// 감쌉니다. panic 을 멈추면 그 연결만 정리(cleanup)하고 스택과 함께 기록합니다.
package safe

import (
	"fmt"
	"log/slog"
	"runtime/debug"
	"sync/atomic"
)

// recovered 는 지금까지 멈춘 panic 의 개수입니다(테스트와 진단용).
var recovered atomic.Int64

// Recover 는 반드시 defer 로 호출합니다(defer safe.Recover("where", cleanup)). recover 는
// defer 된 함수 안에서 직접 불려야만 panic 을 멈추므로, 다른 함수로 감싸면 안 됩니다.
// panic 이 있었으면 where 와 스택을 기록하고 cleanup 을 순서대로 실행합니다. cleanup 은
// 보통 그 연결의 소켓을 닫아, 짝을 이루는 고루틴도 풀려나게 합니다.
func Recover(where string, cleanup ...func()) {
	r := recover()
	if r == nil {
		return
	}
	recovered.Add(1)
	slog.Error("recovered from a panic; closing the affected connection only",
		"where", where, "panic", fmt.Sprint(r), "stack", string(debug.Stack()))
	for _, f := range cleanup {
		if f != nil {
			func() {
				defer func() { _ = recover() }() // 정리 도중의 panic 도 퍼지지 않게 합니다
				f()
			}()
		}
	}
}

// Go 는 f 를 새 고루틴에서 실행하고, panic 이 나면 Recover 로 처리합니다.
func Go(where string, f func(), cleanup ...func()) {
	go func() {
		defer Recover(where, cleanup...)
		f()
	}()
}

// Recovered 는 지금까지 멈춘 panic 의 개수를 반환합니다.
func Recovered() int64 { return recovered.Load() }
