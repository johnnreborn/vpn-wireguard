package dnsproxy

import (
	"net/netip"
	"sync"
	"time"

	"vpnproxy/internal/audit"
)

const (
	// minTTL 은 TTL 이 0 에 가까운 응답에도 적용하는 최소 유지 시간입니다. 클라이언트는 응답을 받은
	// 직후에 그 주소로 접속하므로, 그 연결까지는 대응이 남아 있어야 합니다.
	minTTL = 5 * time.Second
	maxTTL = 24 * time.Hour
	// maxPerPeer 와 maxPeers 는 기억하는 대응의 상한입니다. 피어별로 나눠 두어 한 피어가 많이
	// 질의해도 다른 피어의 대응을 밀어내지 못합니다.
	maxPerPeer = 4096
	maxPeers   = 512
)

type mapping struct {
	name    string
	expires time.Time
}

// Table 은 피어별 "응답 IP -> 질의 도메인" 대응입니다.
type Table struct {
	now func() time.Time

	mu    sync.Mutex
	peers map[string]map[netip.Addr]mapping
}

// peerKey 는 터널 주소가 속한 피어의 키입니다. 같은 피어가 IPv4 로 AAAA 를 묻고 IPv6 로 접속해도
// 대응이 이어집니다.
func peerKey(a netip.Addr) string {
	if p, ok := audit.PeerOf(a); ok {
		return p.PublicKey + "/" + p.Name
	}
	return a.Unmap().String()
}

func (t *Table) time() time.Time {
	if t.now != nil {
		return t.now()
	}
	return time.Now()
}

// Record 는 client 피어가 name 을 질의해 ip 를 받은 것을 ttl 동안 기억합니다.
func (t *Table) Record(client, ip netip.Addr, name string, ttl time.Duration) {
	ttl = min(max(ttl, minTTL), maxTTL)
	key, now := peerKey(client), t.time()
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.peers == nil {
		t.peers = map[string]map[netip.Addr]mapping{}
	}
	m := t.peers[key]
	if m == nil {
		if len(t.peers) >= maxPeers {
			t.peers = map[string]map[netip.Addr]mapping{}
		}
		m = map[netip.Addr]mapping{}
		t.peers[key] = m
	}
	ip = ip.Unmap()
	if _, ok := m[ip]; !ok && len(m) >= maxPerPeer {
		var oldest netip.Addr
		var oldestAt time.Time
		for a, e := range m {
			if now.After(e.expires) {
				delete(m, a)
				continue
			}
			if oldestAt.IsZero() || e.expires.Before(oldestAt) {
				oldest, oldestAt = a, e.expires
			}
		}
		if len(m) >= maxPerPeer {
			delete(m, oldest)
		}
	}
	m[ip] = mapping{name: name, expires: now.Add(ttl)}
}

// Lookup 은 client 피어가 최근에 ip 를 얻은 도메인을 돌려줍니다(TTL 이 지나면 없음).
func (t *Table) Lookup(client, ip netip.Addr) (string, bool) {
	if t == nil {
		return "", false
	}
	key, now := peerKey(client), t.time()
	t.mu.Lock()
	defer t.mu.Unlock()
	e, ok := t.peers[key][ip.Unmap()]
	if !ok || now.After(e.expires) {
		return "", false
	}
	return e.name, true
}
