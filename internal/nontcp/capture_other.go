//go:build !linux

package nontcp

import "errors"

// Run 은 Linux 패킷 소켓이 필요합니다. 프로덕션에서 프록시는 Linux 에서만 실행됩니다.
func Run(string, *Tracker, bool) error { return errors.New("non-TCP audit requires Linux") }
