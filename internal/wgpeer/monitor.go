package wgpeer

// WireGuard 에는 세션 개념이 없으므로, 접속과 종료는 핸드셰이크 상태로 판정합니다.

import "time"

const (
	// InactiveAfter 는 마지막 핸드셰이크 후 이만큼 지나면 비활성(종료)으로 보는 시간입니다.
	// WireGuard 의 세션 키가 만료되는 시간입니다.
	InactiveAfter = 180 * time.Second
	// sharingWindow 안에 방금 떠난 주소로 되돌아오면 같은 설정을 두 단말이 쓰는 것으로 의심합니다.
	sharingWindow = 3 * time.Minute
	// sharingRepeat 는 같은 피어에 대해 의심 경고를 다시 남기기까지의 간격입니다.
	sharingRepeat = 10 * time.Minute
	maxMoves      = 16
)

// 접속 이벤트의 종류입니다.
const (
	EventConnect  = "connect"
	EventRoaming  = "roaming"
	EventInactive = "inactive"
	EventSharing  = "config-sharing-suspected"
)

// Event 는 접속 이벤트 하나입니다.
type Event struct {
	Type             string
	PublicKey        string
	Endpoint         string
	PreviousEndpoint string
	LastHandshake    time.Time
	RxBytes, TxBytes uint64
}

type departure struct {
	endpoint string
	at       time.Time
}

type watched struct {
	connected bool
	endpoint  string
	left      []departure // 최근에 떠난 주소
	warned    time.Time
}

// Monitor 는 주기적으로 읽은 장치 상태의 변화를 접속 이벤트로 바꿉니다. 동시에 부르면 안 됩니다.
type Monitor struct {
	peers map[string]*watched
}

// Observe 는 now 시점의 장치 상태에서 새로 생긴 이벤트를 반환합니다.
func (m *Monitor) Observe(now time.Time, st DeviceState) []Event {
	if m.peers == nil {
		m.peers = map[string]*watched{}
	}
	var out []Event
	for pub := range m.peers {
		if _, ok := st.Peers[pub]; !ok {
			delete(m.peers, pub) // 제거한 피어(폐기는 따로 기록합니다)
		}
	}
	for pub, s := range st.Peers {
		w := m.peers[pub]
		if w == nil {
			w = &watched{}
			m.peers[pub] = w
		}
		ev := Event{PublicKey: pub, Endpoint: s.Endpoint, LastHandshake: s.LastHandshake,
			RxBytes: s.RxBytes, TxBytes: s.TxBytes}
		emit := func(typ, prev string) {
			e := ev
			e.Type, e.PreviousEndpoint = typ, prev
			out = append(out, e)
		}
		active := !s.LastHandshake.IsZero() && now.Sub(s.LastHandshake) < InactiveAfter
		switch {
		case active && !w.connected:
			w.connected, w.endpoint = true, s.Endpoint
			emit(EventConnect, "")
		case !active && w.connected:
			w.connected = false
			emit(EventInactive, "")
		case active && s.Endpoint != "" && s.Endpoint != w.endpoint:
			prev := w.endpoint
			emit(EventRoaming, prev)
			returned := false
			kept := w.left[:0]
			for _, d := range w.left {
				if now.Sub(d.at) <= sharingWindow {
					kept = append(kept, d)
					returned = returned || d.endpoint == s.Endpoint
				}
			}
			w.left = append(kept, departure{endpoint: prev, at: now})
			if len(w.left) > maxMoves {
				w.left = w.left[len(w.left)-maxMoves:]
			}
			w.endpoint = s.Endpoint
			if returned && (w.warned.IsZero() || now.Sub(w.warned) >= sharingRepeat) {
				w.warned = now
				emit(EventSharing, prev)
			}
		}
	}
	return out
}
