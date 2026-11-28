package wgpeer

// 이 파일은 userspace WireGuard(wireguard-go)의 설정 프로토콜(UAPI)입니다.
// https://www.wireguard.com/xplatform/ 참고.

import (
	"bufio"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
	"strconv"
	"strings"
	"time"
)

const uapiTimeout = 10 * time.Second

// maxUAPIResponse 는 get 응답의 상한입니다.
const maxUAPIResponse = 4 << 20

// Device 는 실행 중인 WireGuard 장치입니다.
type Device interface {
	Get() (DeviceState, error)
	// Set 은 "key=value\n" 줄들로 된 설정을 적용합니다.
	Set(config string) error
}

// DeviceState 는 장치의 현재 상태입니다. 키는 base64 입니다.
type DeviceState struct {
	PrivateKey string
	ListenPort int
	Peers      map[string]PeerStatus // 공개키 -> 상태
}

// PeerStatus 는 장치에 등록된 피어 하나의 상태입니다.
type PeerStatus struct {
	PublicKey     string
	PresharedKey  string
	Endpoint      string
	LastHandshake time.Time // 핸드셰이크한 적이 없으면 영값
	RxBytes       uint64    // 피어에게서 받은 바이트
	TxBytes       uint64    // 피어에게 보낸 바이트
	AllowedIPs    []string
}

// UAPI 는 wireguard-go 의 제어 소켓입니다(/var/run/wireguard/<iface>.sock).
type UAPI struct{ Path string }

func (u UAPI) roundTrip(request string) (string, error) {
	c, err := net.DialTimeout("unix", u.Path, uapiTimeout)
	if err != nil {
		return "", fmt.Errorf("WireGuard control socket: %w", err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(uapiTimeout))
	if _, err := io.WriteString(c, request); err != nil {
		return "", err
	}
	// 응답은 빈 줄로 끝납니다. 연결은 열린 채로 남으므로 EOF 를 기다리지 않습니다.
	var b strings.Builder
	r := bufio.NewReader(io.LimitReader(c, maxUAPIResponse))
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return "", fmt.Errorf("WireGuard control socket: truncated response: %w", err)
		}
		if line == "\n" {
			return b.String(), nil
		}
		b.WriteString(line)
	}
}

// Get 은 Device 를 구현합니다.
func (u UAPI) Get() (DeviceState, error) {
	resp, err := u.roundTrip("get=1\n\n")
	if err != nil {
		return DeviceState{}, err
	}
	return parseGet(resp)
}

// Set 은 Device 를 구현합니다.
func (u UAPI) Set(config string) error {
	resp, err := u.roundTrip("set=1\n" + config + "\n")
	if err != nil {
		return err
	}
	if code := errnoOf(resp); code != "0" {
		return fmt.Errorf("WireGuard rejected the configuration (errno=%s)", code)
	}
	return nil
}

func errnoOf(resp string) string {
	for _, line := range strings.Split(resp, "\n") {
		if v, ok := strings.CutPrefix(line, "errno="); ok {
			return v
		}
	}
	return "missing"
}

func b64FromHex(h string) (string, error) {
	b, err := hex.DecodeString(h)
	if err != nil || len(b) != 32 {
		return "", errors.New("invalid key in WireGuard response")
	}
	return base64.StdEncoding.EncodeToString(b), nil
}

func hexFromB64(s string) (string, error) {
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil || len(b) != 32 {
		return "", errors.New("invalid key")
	}
	return hex.EncodeToString(b), nil
}

// parseGet 은 get 응답을 해석합니다. public_key 줄이 새 피어의 시작입니다.
func parseGet(resp string) (DeviceState, error) {
	st := DeviceState{Peers: map[string]PeerStatus{}}
	var cur *PeerStatus
	var sec, nsec int64
	flush := func() {
		if cur == nil {
			return
		}
		if sec != 0 || nsec != 0 {
			cur.LastHandshake = time.Unix(sec, nsec)
		}
		st.Peers[cur.PublicKey] = *cur
		cur, sec, nsec = nil, 0, 0
	}
	if code := errnoOf(resp); code != "0" {
		return st, fmt.Errorf("WireGuard get failed (errno=%s)", code)
	}
	for _, line := range strings.Split(resp, "\n") {
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		var err error
		switch k {
		case "private_key":
			st.PrivateKey, err = b64FromHex(v)
		case "listen_port":
			st.ListenPort, err = strconv.Atoi(v)
		case "public_key":
			flush()
			var pub string
			if pub, err = b64FromHex(v); err == nil {
				cur = &PeerStatus{PublicKey: pub}
			}
		}
		if err != nil {
			return st, fmt.Errorf("WireGuard get: %s: %w", k, err)
		}
		if cur == nil {
			continue
		}
		switch k {
		case "preshared_key":
			// 설정하지 않은 PSK 는 0 으로 채워져 옵니다.
			if strings.Trim(v, "0") != "" {
				cur.PresharedKey, err = b64FromHex(v)
			}
		case "endpoint":
			cur.Endpoint = v
		case "last_handshake_time_sec":
			sec, err = strconv.ParseInt(v, 10, 64)
		case "last_handshake_time_nsec":
			nsec, err = strconv.ParseInt(v, 10, 64)
		case "rx_bytes":
			cur.RxBytes, err = strconv.ParseUint(v, 10, 64)
		case "tx_bytes":
			cur.TxBytes, err = strconv.ParseUint(v, 10, 64)
		case "allowed_ip":
			cur.AllowedIPs = append(cur.AllowedIPs, v)
		}
		if err != nil {
			return st, fmt.Errorf("WireGuard get: %s: %w", k, err)
		}
	}
	flush()
	return st, nil
}

// allowedIPs 는 서버 쪽 피어의 AllowedIPs 입니다. 그 클라이언트의 터널 주소만 넣습니다
// (cryptokey routing). 0/0 을 넣으면 피어 간 경로가 충돌하고 출발지 주소 검증이 무력화됩니다.
func allowedIPs(p Peer) []string {
	return []string{p.Addr4().String() + "/32", p.Addr6().String() + "/128"}
}

func sameSet(a, b []string) bool {
	x, y := slices.Clone(a), slices.Clone(b)
	slices.Sort(x)
	slices.Sort(y)
	return slices.Equal(x, y)
}

// Sync 는 장치를 상태에 맞춥니다. 바뀐 것만 보냅니다. replace_peers 를 쓰지 않으므로 변하지 않은
// 피어의 세션은 끊기지 않습니다. 폐기한 피어는 장치에서 제거해 즉시 핸드셰이크를 거부합니다.
func Sync(dev Device, st State, listenPort int) (added, removed []string, err error) {
	cur, err := dev.Get()
	if err != nil {
		return nil, nil, err
	}
	var b strings.Builder
	if cur.PrivateKey != st.ServerPrivateKey {
		h, err := hexFromB64(st.ServerPrivateKey)
		if err != nil {
			return nil, nil, fmt.Errorf("server key: %w", err)
		}
		fmt.Fprintf(&b, "private_key=%s\n", h)
	}
	if cur.ListenPort != listenPort {
		fmt.Fprintf(&b, "listen_port=%d\n", listenPort)
	}

	want := map[string]Peer{}
	for _, p := range st.Active() {
		want[p.PublicKey] = p
	}
	// 제거를 먼저 보냅니다. 재발급한 피어는 같은 AllowedIPs 를 새 키가 이어받아야 합니다.
	stale := make([]string, 0, len(cur.Peers))
	for pub := range cur.Peers {
		if _, ok := want[pub]; !ok {
			stale = append(stale, pub)
		}
	}
	slices.Sort(stale)
	for _, pub := range stale {
		h, err := hexFromB64(pub)
		if err != nil {
			return nil, nil, err
		}
		fmt.Fprintf(&b, "public_key=%s\nremove=true\n", h)
		removed = append(removed, pub)
	}
	for _, p := range st.Active() {
		have, ok := cur.Peers[p.PublicKey]
		if ok && have.PresharedKey == p.PresharedKey && sameSet(have.AllowedIPs, allowedIPs(p)) {
			continue
		}
		pub, err := hexFromB64(p.PublicKey)
		if err != nil {
			return nil, nil, fmt.Errorf("%s public key: %w", p.Name, err)
		}
		psk, err := hexFromB64(p.PresharedKey)
		if err != nil {
			return nil, nil, fmt.Errorf("%s preshared key: %w", p.Name, err)
		}
		fmt.Fprintf(&b, "public_key=%s\npreshared_key=%s\nreplace_allowed_ips=true\n", pub, psk)
		for _, ip := range allowedIPs(p) {
			fmt.Fprintf(&b, "allowed_ip=%s\n", ip)
		}
		if !ok {
			added = append(added, p.PublicKey)
		}
	}
	if b.Len() == 0 {
		return nil, nil, nil
	}
	if err := dev.Set(b.String()); err != nil {
		return nil, nil, err
	}
	return added, removed, nil
}
