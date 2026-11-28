package sshproxy

import (
	"bytes"
	"errors"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
)

const (
	// probeUser 는 업스트림이 받는 인증 방식을 물을 때 쓰는 사용자 이름입니다. 이 시점에는 실제
	// 사용자를 알 수 없습니다(사용자 이름은 클라이언트와의 키 교환이 끝난 뒤에야 옵니다). 거의
	// 모든 서버에 있는 계정이라 "Invalid user" 로 기록되지 않고, 비밀번호는 절대 보내지 않으므로
	// 인증 실패로 세지도 않습니다(fail2ban 의 기본 규칙에 걸리지 않음).
	probeUser = "root"
	// probeTimeout 은 확인 연결 전체(TCP, 키 교환, 인증 방식 조회)의 시간을 제한합니다.
	probeTimeout = 10 * time.Second
	// probeTTL 동안 확정된 결과를 재사용해서 서버마다 확인 연결이 시간당 한 번을 넘지 않게 합니다.
	probeTTL = time.Hour
	// maxProbeCache 는 캐시 항목 수의 상한입니다.
	maxProbeCache = 4096
)

var errProbeDone = errors.New("password authentication offered")

// Upstream 은 MITM 하기 전에 실제 SSH 서버에 물어본 결과입니다.
type Upstream struct {
	// Reachable 은 TCP 연결이 되었는지입니다. false 이면 존재하지 않는 서버를 흉내 내며 쓸모없는
	// 비밀번호를 묻는 대신 클라이언트 연결을 바로 닫아야 합니다.
	Reachable bool
	// Uninspectable 은 프록시가 이 서버를 MITM 할 수 없다는 것이 확실할 때 true 입니다. 비밀번호
	// 계열(password, keyboard-interactive) 인증을 받지 않거나(공개키 전용) 프록시와 공통된 SSH
	// 알고리즘이 없는 경우입니다. 그 밖의 실패(시간 초과, 끊김)는 일시적일 수 있으므로 false 로
	// 두어 평소처럼 MITM 을 시도합니다.
	Uninspectable bool
	// Reason 은 Uninspectable 이거나 도달할 수 없는 이유입니다.
	Reason string
	// ServerVersion 은 서버의 SSH 식별 문자열이고, HostKey 는 호스트 키의 SHA256 지문입니다.
	ServerVersion string
	HostKey       string
}

type cachedUpstream struct {
	u       Upstream
	expires time.Time
}

var probeCache = struct {
	sync.Mutex
	m map[netip.AddrPort]cachedUpstream
}{m: map[netip.AddrPort]cachedUpstream{}}

// CheckUpstream 은 dst 의 SSH 서버를 프록시가 MITM 할 수 있는지 확인합니다. 클라이언트에게 프록시의
// 호스트 키를 내밀고 나면 되돌릴 수 없으므로 그 전에 불러야 합니다. 그래야 MITM 이 성공할 수 없는
// 서버(GitHub 처럼 공개키만 받는 서버)를 passthrough 로 넘겨 가용성을 지킬 수 있습니다. 확정된
// 결과는 probeTTL 동안 캐시합니다.
func CheckUpstream(dst netip.AddrPort) Upstream {
	now := time.Now()
	probeCache.Lock()
	if c, ok := probeCache.m[dst]; ok && now.Before(c.expires) {
		probeCache.Unlock()
		return c.u
	}
	probeCache.Unlock()

	u, definite := probeUpstream(dst, probeTimeout)
	if definite {
		probeCache.Lock()
		if len(probeCache.m) >= maxProbeCache {
			for k, c := range probeCache.m {
				if now.After(c.expires) {
					delete(probeCache.m, k)
				}
			}
			if len(probeCache.m) >= maxProbeCache {
				probeCache.m = map[netip.AddrPort]cachedUpstream{}
			}
		}
		probeCache.m[dst] = cachedUpstream{u: u, expires: now.Add(probeTTL)}
		probeCache.Unlock()
	}
	return u
}

// forgetProbe 는 dst 의 캐시한 확인 결과를 버립니다.
func forgetProbe(dst netip.AddrPort) {
	probeCache.Lock()
	defer probeCache.Unlock()
	delete(probeCache.m, dst)
}

// probeUpstream 은 실제로 SSH 핸드셰이크를 하고 "none" 인증의 응답으로 서버가 받는 방식을
// 알아냅니다. 비밀번호 계열 방식을 발견하는 즉시 연결을 끊으므로 자격증명은 보내지 않습니다.
// definite 는 결과를 캐시해도 될 만큼 확정적인지입니다.
func probeUpstream(dst netip.AddrPort, timeout time.Duration) (u Upstream, definite bool) {
	raw, err := net.DialTimeout("tcp", dst.String(), timeout)
	if err != nil {
		return Upstream{Reason: err.Error()}, false
	}
	u.Reachable = true
	banner := &bannerConn{Conn: raw}
	defer banner.Close()
	_ = raw.SetDeadline(time.Now().Add(timeout))

	var kexDone, passwordOK bool
	found := func() {
		passwordOK = true
		_ = raw.Close() // 더 볼 것이 없으므로 다음 인증 시도를 보내기 전에 끊습니다
	}
	cfg := &ssh.ClientConfig{
		User: probeUser,
		Auth: []ssh.AuthMethod{
			// 서버가 password 를 받을 때만 불립니다. 비밀번호를 보내기 전에 오류를 돌려주므로
			// 서버에는 아무 시도도 기록되지 않습니다.
			ssh.PasswordCallback(func() (string, error) { found(); return "", errProbeDone }),
			// 서버가 keyboard-interactive 로 실제 프롬프트를 보낼 때만 불립니다.
			ssh.KeyboardInteractive(func(string, string, []string, []bool) ([]string, error) {
				found()
				return nil, errProbeDone
			}),
		},
		HostKeyCallback: func(_ string, _ net.Addr, key ssh.PublicKey) error {
			kexDone = true
			u.HostKey = ssh.FingerprintSHA256(key)
			return nil
		},
	}
	c, chans, reqs, err := ssh.NewClientConn(banner, dst.String(), cfg)
	u.ServerVersion = banner.version()
	switch {
	case err == nil:
		// "none" 인증이 통하는 서버입니다. 프록시도 같은 방법으로 들어갈 수 있습니다.
		_ = ssh.NewClient(c, chans, reqs).Close()
		return u, true
	case passwordOK:
		return u, true
	case kexDone && strings.Contains(err.Error(), "unable to authenticate"):
		u.Uninspectable = true
		u.Reason = "server accepts no password authentication (public key only)"
		return u, true
	case !kexDone && strings.Contains(err.Error(), "no common algorithm"):
		u.Uninspectable = true
		u.Reason = "no SSH algorithms in common with the proxy"
		return u, true
	default:
		u.Reason = err.Error()
		return u, false
	}
}

// bannerConn 은 서버가 보낸 SSH 식별 문자열을 기록합니다. 핸드셰이크가 실패해도 감사 로그에
// 어떤 서버였는지 남기기 위해서입니다.
type bannerConn struct {
	net.Conn
	head []byte
}

func (b *bannerConn) Read(p []byte) (int, error) {
	n, err := b.Conn.Read(p)
	if room := 1024 - len(b.head); room > 0 && n > 0 {
		b.head = append(b.head, p[:min(n, room)]...)
	}
	return n, err
}

// version 은 기록한 바이트에서 "SSH-" 로 시작하는 첫 줄을 반환합니다(그 앞의 안내 문구는 건너뜀).
func (b *bannerConn) version() string {
	for _, line := range bytes.Split(b.head, []byte("\n")) {
		if bytes.HasPrefix(line, []byte("SSH-")) {
			return strings.TrimRight(string(line), "\r")
		}
	}
	return ""
}
