package main

import (
	"net/netip"
	"sync"
)

// sessions 는 진행 중인 흐름을 클라이언트 터널 주소별로 기억합니다. 피어를 폐기하면 그 주소의
// 흐름을 모두 끊습니다. nil 은 아무것도 추적하지 않습니다.
type sessions struct {
	mu      sync.Mutex
	next    uint64
	live    map[netip.Addr]map[uint64]func()
	revoked map[netip.Addr]bool
}

// add 는 addr 의 흐름을 등록합니다. kill 은 그 흐름을 끊는 함수입니다. addr 이 폐기된 피어의
// 주소이면 ok 가 false 이며 호출자는 흐름을 처리하지 않아야 합니다. 폐기와 동시에 수락된 흐름이
// 목록에서 빠지지 않도록 확인과 등록을 한 락 안에서 합니다.
func (s *sessions) add(addr netip.Addr, kill func()) (done func(), ok bool) {
	if s == nil {
		return func() {}, true
	}
	addr = addr.Unmap()
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.revoked[addr] {
		return func() {}, false
	}
	s.next++
	id := s.next
	if s.live == nil {
		s.live = map[netip.Addr]map[uint64]func(){}
	}
	if s.live[addr] == nil {
		s.live[addr] = map[uint64]func(){}
	}
	s.live[addr][id] = kill
	return func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		delete(s.live[addr], id)
		if len(s.live[addr]) == 0 {
			delete(s.live, addr)
		}
	}, true
}

// revoke 는 addrs 를 폐기 상태로 두고 진행 중인 흐름을 끊습니다. 끊은 흐름 수를 반환합니다.
func (s *sessions) revoke(addrs ...netip.Addr) int {
	if s == nil {
		return 0
	}
	var kills []func()
	s.mu.Lock()
	if s.revoked == nil {
		s.revoked = map[netip.Addr]bool{}
	}
	for _, a := range addrs {
		a = a.Unmap()
		s.revoked[a] = true
		for _, k := range s.live[a] {
			kills = append(kills, k)
		}
	}
	s.mu.Unlock()
	// 끊는 동작은 네트워크 쓰기를 하므로 락 밖에서 합니다.
	for _, k := range kills {
		k()
	}
	return len(kills)
}

// restore 는 재발급한 피어의 주소를 다시 받습니다.
func (s *sessions) restore(addrs ...netip.Addr) {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, a := range addrs {
		delete(s.revoked, a.Unmap())
	}
}
