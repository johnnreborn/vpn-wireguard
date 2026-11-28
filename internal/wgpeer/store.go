// Package wgpeer 는 WireGuard 피어의 수명주기를 관리합니다. 서버·피어 키와 피어별 PresharedKey 를
// 생성해 영속화하고, 터널 주소를 고정 할당하며, userspace WireGuard 에 UAPI 로 무중단 반영하고,
// 클라이언트 설정 파일을 만들고, 핸드셰이크 상태로 접속 이벤트를 판정합니다.
package wgpeer

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// 터널 주소 체계입니다. 피어 N 의 주소는 10.13.13.(N+1), fd00:13::(N+1) 로 고정합니다.
var (
	Subnet4  = netip.MustParsePrefix("10.13.13.0/24")
	Subnet6  = netip.MustParsePrefix("fd00:13::/64")
	Gateway4 = netip.MustParseAddr("10.13.13.1")
	Gateway6 = netip.MustParseAddr("fd00:13::1")
)

const (
	// MaxPeers 는 /24 터널 대역에 들어가는 피어 수입니다(.2 ~ .254).
	MaxPeers = 253

	DefaultMTU  = 1420
	DefaultPort = 51820
	// minMTU 는 IPv6 가 요구하는 최소 MTU 입니다.
	minMTU = 1280
	maxMTU = 8920
)

// Peer 는 클라이언트 피어 하나입니다. 키는 wg 도구와 같은 base64 표기입니다.
type Peer struct {
	Name  string `json:"name"`
	Index int    `json:"index"` // 1부터. 터널 주소를 정합니다

	PrivateKey   string `json:"private_key,omitempty"`
	PublicKey    string `json:"public_key"`
	PresharedKey string `json:"preshared_key,omitempty"`

	Created   time.Time  `json:"created"`
	Revoked   bool       `json:"revoked,omitempty"`
	RevokedAt *time.Time `json:"revoked_at,omitempty"`
}

// Addr4 는 피어의 IPv4 터널 주소입니다.
func (p Peer) Addr4() netip.Addr {
	a := Subnet4.Addr().As4()
	a[3] = byte(p.Index + 1)
	return netip.AddrFrom4(a)
}

// Addr6 은 피어의 IPv6 터널 주소입니다.
func (p Peer) Addr6() netip.Addr {
	a := Subnet6.Addr().As16()
	n := p.Index + 1
	a[14], a[15] = byte(n>>8), byte(n)
	return netip.AddrFrom16(a)
}

// Settings 는 run.sh 가 정하는 접속 설정입니다. 컨테이너를 다시 만들지 않고 바꿀 수 있도록
// 환경 변수가 아니라 상태 파일에 둡니다.
type Settings struct {
	// Endpoint 는 클라이언트가 접속할 호스트(이름 또는 IP)입니다.
	Endpoint string `json:"endpoint"`
	MTU      int    `json:"mtu"`
	// HostAddrs 는 VPN 호스트의 주소입니다. 터널에서의 접근을 차단합니다.
	HostAddrs []string `json:"host_addrs,omitempty"`
}

// State 는 영속화하는 전체 상태입니다.
type State struct {
	Version          int      `json:"version"`
	ServerPrivateKey string   `json:"server_private_key"`
	Settings         Settings `json:"settings"`
	Peers            []Peer   `json:"peers"`
}

// ServerPublicKey 는 서버 공개키입니다.
func (s State) ServerPublicKey() string {
	pub, err := PublicKey(s.ServerPrivateKey)
	if err != nil {
		return ""
	}
	return pub
}

// Active 는 폐기되지 않은 피어입니다.
func (s State) Active() []Peer {
	var out []Peer
	for _, p := range s.Peers {
		if !p.Revoked {
			out = append(out, p)
		}
	}
	return out
}

// ByName 은 이름으로 피어를 찾습니다.
func (s State) ByName(name string) (Peer, bool) {
	for _, p := range s.Peers {
		if p.Name == name {
			return p, true
		}
	}
	return Peer{}, false
}

// Store 는 상태 파일을 소유합니다. 모든 변경은 파일에 원자적으로 쓴 뒤에 반영합니다.
type Store struct {
	path      string
	legacyDir string
	now       func() time.Time

	mu    sync.Mutex
	state State
}

// Open 은 path 의 상태를 읽거나 새로 만듭니다. legacyDir 은 예전 배치(wg/server.key,
// wg/client*.key)의 디렉터리로, 있으면 서버 키와 같은 번호 피어의 키를 이어받아 신원과 터널
// 주소를 유지합니다("" 이면 무시).
func Open(path, legacyDir string) (*Store, error) {
	s := &Store{path: path, legacyDir: legacyDir, now: time.Now}
	b, err := os.ReadFile(path)
	switch {
	case err == nil:
		if err := json.Unmarshal(b, &s.state); err != nil {
			// 손상된 상태를 새로 만들면 모든 클라이언트의 키가 바뀌므로 거부합니다.
			return nil, fmt.Errorf("%s is corrupt (restore it or delete it to re-provision every peer): %w", path, err)
		}
		if s.state.Version != 1 || !validKey(s.state.ServerPrivateKey) {
			return nil, fmt.Errorf("%s: unsupported or incomplete state", path)
		}
	case errors.Is(err, fs.ErrNotExist):
		key, ok := s.legacyKey("server.key")
		if !ok {
			if key, err = newPrivateKey(); err != nil {
				return nil, err
			}
		}
		s.state = State{Version: 1, ServerPrivateKey: key, Settings: Settings{MTU: DefaultMTU}}
		if err := s.save(s.state); err != nil {
			return nil, err
		}
	default:
		return nil, err
	}
	return s, nil
}

func (s *Store) legacyKey(file string) (string, bool) {
	if s.legacyDir == "" {
		return "", false
	}
	b, err := os.ReadFile(filepath.Join(s.legacyDir, file))
	if err != nil {
		return "", false
	}
	key := strings.TrimSpace(string(b))
	return key, validKey(key)
}

// Snapshot 은 현재 상태의 사본입니다.
func (s *Store) Snapshot() State {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.clone()
}

func (s *Store) clone() State {
	c := s.state
	c.Peers = slices.Clone(s.state.Peers)
	c.Settings.HostAddrs = slices.Clone(s.state.Settings.HostAddrs)
	return c
}

func (s *Store) save(st State) error {
	b, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(s.path), 0o700); err != nil {
		return err
	}
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, s.path)
}

// update 는 상태의 사본을 바꾸고, 파일에 쓴 뒤에만 반영합니다.
func (s *Store) update(fn func(*State) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	next := s.clone()
	if err := fn(&next); err != nil {
		return err
	}
	if err := s.save(next); err != nil {
		return err
	}
	s.state = next
	return nil
}

// Ensure 는 피어 peer1..peerN 이 있게 합니다. 기존 피어는 건드리지 않고, 폐기한 피어는 되살리지
// 않으며, n 이 줄어도 피어를 지우지 않습니다(접근을 없애는 것은 Revoke 만 합니다).
func (s *Store) Ensure(n int) (added []Peer, err error) {
	if n < 0 || n > MaxPeers {
		return nil, fmt.Errorf("peer count %d is out of range (0-%d)", n, MaxPeers)
	}
	err = s.update(func(st *State) error {
		added = nil
		for i := 1; i <= n; i++ {
			if slices.ContainsFunc(st.Peers, func(p Peer) bool { return p.Index == i }) {
				continue
			}
			p := Peer{Name: PeerName(i), Index: i, Created: s.now().UTC()}
			legacy := "client.key"
			if i > 1 {
				legacy = "client" + strconv.Itoa(i) + ".key"
			}
			key, ok := s.legacyKey(legacy)
			if !ok {
				var err error
				if key, err = newPrivateKey(); err != nil {
					return err
				}
			}
			if err := p.setKeys(key); err != nil {
				return err
			}
			st.Peers = append(st.Peers, p)
			added = append(added, p)
		}
		slices.SortFunc(st.Peers, func(a, b Peer) int { return a.Index - b.Index })
		return nil
	})
	return added, err
}

func (p *Peer) setKeys(private string) error {
	pub, err := PublicKey(private)
	if err != nil {
		return err
	}
	psk, err := newPresharedKey()
	if err != nil {
		return err
	}
	p.PrivateKey, p.PublicKey, p.PresharedKey = private, pub, psk
	return nil
}

// ErrNoSuchPeer 는 이름에 해당하는 피어가 없다는 오류입니다.
var ErrNoSuchPeer = errors.New("no such peer")

func (s *Store) modify(name string, fn func(*Peer) error) (Peer, error) {
	var out Peer
	err := s.update(func(st *State) error {
		i := slices.IndexFunc(st.Peers, func(p Peer) bool { return p.Name == name })
		if i < 0 {
			return fmt.Errorf("%w: %q", ErrNoSuchPeer, name)
		}
		if err := fn(&st.Peers[i]); err != nil {
			return err
		}
		out = st.Peers[i]
		return nil
	})
	return out, err
}

// Revoke 는 피어를 폐기합니다. 비밀 키는 지우고, 감사 기록과 대조할 공개키만 남깁니다.
func (s *Store) Revoke(name string) (Peer, error) {
	return s.modify(name, func(p *Peer) error {
		if p.Revoked {
			return fmt.Errorf("%s is already revoked", name)
		}
		now := s.now().UTC()
		p.Revoked, p.RevokedAt = true, &now
		p.PrivateKey, p.PresharedKey = "", ""
		return nil
	})
}

// Reissue 는 같은 피어(이름·터널 주소)에 새 키와 새 PresharedKey 를 발급합니다. 폐기한 피어를
// 다시 쓸 수 있게 하며, 이전 키는 되살아나지 않습니다.
func (s *Store) Reissue(name string) (Peer, error) {
	return s.modify(name, func(p *Peer) error {
		key, err := newPrivateKey()
		if err != nil {
			return err
		}
		if err := p.setKeys(key); err != nil {
			return err
		}
		p.Revoked, p.RevokedAt, p.Created = false, nil, s.now().UTC()
		return nil
	})
}

// SetSettings 는 접속 설정을 검증해서 저장합니다.
func (s *Store) SetSettings(set Settings) error {
	if set.MTU == 0 {
		set.MTU = DefaultMTU
	}
	if err := set.Validate(); err != nil {
		return err
	}
	return s.update(func(st *State) error { st.Settings = set; return nil })
}

var hostnameRe = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9_.-]{0,251}[A-Za-z0-9_.])?$`)

// Validate 는 설정 값을 검증합니다. Endpoint 는 설정 파일에 그대로 쓰이므로 호스트 이름이나 IP
// 만 받습니다.
func (s Settings) Validate() error {
	if s.MTU < minMTU || s.MTU > maxMTU {
		return fmt.Errorf("MTU %d is out of range (%d-%d; IPv6 needs at least %d)", s.MTU, minMTU, maxMTU, minMTU)
	}
	if s.Endpoint != "" {
		h := strings.TrimSuffix(strings.TrimPrefix(s.Endpoint, "["), "]")
		if _, err := netip.ParseAddr(h); err != nil && !hostnameRe.MatchString(s.Endpoint) {
			return fmt.Errorf("endpoint %q must be a host name or an IP address without a port", s.Endpoint)
		}
	}
	for _, a := range s.HostAddrs {
		if _, err := netip.ParseAddr(a); err != nil {
			return fmt.Errorf("host address %q: %w", a, err)
		}
	}
	return nil
}

// PeerName 은 i 번째 피어의 이름입니다.
func PeerName(i int) string { return "peer" + strconv.Itoa(i) }

// --- 키 ------------------------------------------------------------------------

func validKey(s string) bool {
	b, err := base64.StdEncoding.DecodeString(s)
	return err == nil && len(b) == 32
}

// newPrivateKey 는 wg genkey 와 같은 형식(클램프한 Curve25519 스칼라)의 개인키를 만듭니다.
func newPrivateKey() (string, error) {
	var k [32]byte
	if _, err := rand.Read(k[:]); err != nil {
		return "", err
	}
	k[0] &= 248
	k[31] = k[31]&127 | 64
	return base64.StdEncoding.EncodeToString(k[:]), nil
}

func newPresharedKey() (string, error) {
	var k [32]byte
	if _, err := rand.Read(k[:]); err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(k[:]), nil
}

// PublicKey 는 개인키의 공개키입니다(wg pubkey).
func PublicKey(private string) (string, error) {
	b, err := base64.StdEncoding.DecodeString(private)
	if err != nil {
		return "", errors.New("invalid private key encoding")
	}
	k, err := ecdh.X25519().NewPrivateKey(b)
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(k.PublicKey().Bytes()), nil
}
