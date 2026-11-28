package mysqlproxy

// 이 파일은 MySQL 서버 레그의 TLS 를 프록시가 맺을 수 없을 때의 처리입니다.
//
// MySQL 의 TLS 는 SSLRequest 뒤에 시작하고, 클라이언트는 그 연결의 greeting 에 든 scramble 로
// 인증합니다. 그래서 프록시가 서버 연결에서 TLS 를 한 번 시도하면 그 연결은 통과(passthrough)로
// 되돌릴 수 없습니다. 서버에 다시 연결하면 scramble 이 달라져 클라이언트의 인증이 실패합니다. HTTPS 처럼
// "실패한 뒤 다음 연결부터 통과"가 아니라, 시도하기 전에 별도 연결로 서버가 프록시의 업스트림 TLS 조건
// (upstream_tls.min_version, 호환 스위트)을 맞출 수 있는지 확인합니다(SSH 의 CheckUpstream 과 같은 이유).
// 확인 연결은 SSLRequest 와 TLS 핸드셰이크까지만 하고 자격증명은 보내지 않습니다.

import (
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"time"

	"vpnproxy/internal/audit"
	"vpnproxy/internal/policy"
	"vpnproxy/internal/tlsmitm"
	"vpnproxy/internal/transparent"
)

const (
	// probeTimeout 은 확인 연결 전체(연결, greeting, TLS 핸드셰이크)의 시간을 제한합니다. 그동안 실제
	// 연결은 서버에서 기다리므로 서버의 connect_timeout(기본 10초)보다 짧아야 합니다.
	probeTimeout = 5 * time.Second
	// probeTTL 동안 확정된 결과(맺을 수 있음, 맺을 수 없음)를 기억합니다. 일시적 실패는 기억하지 않습니다.
	probeTTL = time.Hour
	// maxProbeCache 는 결과 표 크기의 상한입니다.
	maxProbeCache = 4096
	// ruleUpstreamTLS 는 서버와 TLS 를 맺지 못해 거절한 연결의 rule_id 입니다.
	ruleUpstreamTLS = "builtin:mysql-upstream-tls"
)

type tlsVerdict int

const (
	tlsUnknown      tlsVerdict = iota // 확인하지 못함(연결 실패, 시간 초과 등): 평소대로 가로챕니다
	tlsCompatible                     // 프록시가 서버와 TLS 를 맺을 수 있음
	tlsIncompatible                   // 버전·스위트 때문에 맺을 수 없음
)

// probeKey 는 서버와 그때의 버전 하한입니다. 운영자가 하한을 바꾸면 다시 확인합니다.
type probeKey struct {
	dst   netip.AddrPort
	floor uint16
}

type probeEntry struct {
	verdict tlsVerdict
	reason  string
	expires time.Time
}

var probes = struct {
	sync.Mutex
	m map[probeKey]probeEntry
}{m: map[probeKey]probeEntry{}}

// upstreamTLSVerdict 는 dst 의 서버와 floor 이상의 TLS 를 맺을 수 있는지 알려 줍니다. 기억해 둔 결과가
// 없으면 확인 연결을 엽니다. reason 은 맺을 수 없을 때의 사유입니다.
func upstreamTLSVerdict(dst netip.AddrPort, floor uint16) (tlsVerdict, string) {
	k := probeKey{dst: dst, floor: floor}
	probes.Lock()
	e, ok := probes.m[k]
	probes.Unlock()
	if ok && time.Now().Before(e.expires) {
		return e.verdict, e.reason
	}
	v, reason := probeTLS(dst, floor)
	if v != tlsUnknown {
		rememberVerdict(dst, floor, v, reason)
	}
	return v, reason
}

// rememberVerdict 는 확정된 결과를 기억합니다(상한을 지키며).
func rememberVerdict(dst netip.AddrPort, floor uint16, v tlsVerdict, reason string) {
	k := probeKey{dst: dst, floor: floor}
	now := time.Now()
	probes.Lock()
	defer probes.Unlock()
	if _, known := probes.m[k]; !known && len(probes.m) >= maxProbeCache {
		for key, e := range probes.m {
			if now.After(e.expires) {
				delete(probes.m, key)
			}
		}
		if len(probes.m) >= maxProbeCache {
			probes.m = map[probeKey]probeEntry{}
		}
	}
	probes.m[k] = probeEntry{verdict: v, reason: reason, expires: now.Add(probeTTL)}
}

// probeTLS 는 dst 에 연결해 greeting 을 읽고 SSLRequest 를 보낸 뒤, 실제 연결과 같은 조건으로 TLS
// 핸드셰이크만 해 봅니다.
func probeTLS(dst netip.AddrPort, floor uint16) (tlsVerdict, string) {
	deadline := time.Now().Add(probeTimeout)
	c, err := (&net.Dialer{Deadline: deadline}).Dial("tcp", dst.String())
	if err != nil {
		return tlsUnknown, ""
	}
	defer c.Close()
	_ = c.SetDeadline(deadline)
	seq, greet, err := readPacket(c)
	if err != nil || greetingCaps(greet)&clientSSL == 0 {
		return tlsUnknown, "" // ERR greeting(연결 수 초과 등)이나 TLS 를 지원하지 않는 서버
	}
	req := make([]byte, 32) // capability(4), 최대 패킷(4), charset(1), 예약(23)
	binary.LittleEndian.PutUint32(req, clientSSL|clientProtocol41|clientSecureConn)
	binary.LittleEndian.PutUint32(req[4:], maxPacketPayload)
	req[8] = 0x21 // utf8_general_ci
	if err := writePacket(c, seq+1, req); err != nil {
		return tlsUnknown, ""
	}
	err = tls.Client(c, &tls.Config{
		InsecureSkipVerify: true, // 맺을 수 있는지만 봅니다. 실제 연결은 평소대로 검증합니다
		MinVersion:         floor,
		CipherSuites:       tlsmitm.CompatCipherSuites(),
	}).Handshake()
	switch {
	case err == nil:
		return tlsCompatible, ""
	case tlsmitm.Incompatible(err):
		return tlsIncompatible, err.Error()
	}
	return tlsUnknown, ""
}

// passTLS 는 TLS 를 시작하려는 클라이언트를 서버에 그대로 이어 줍니다. 서버에는 SSLRequest 까지만 보냈으므로
// 클라이언트와 서버가 직접 TLS 를 맺습니다. 흐름의 바이트 수와 지속 시간은 디스패처의 closed 레코드에 남습니다.
func passTLS(client, server net.Conn, src string, dst netip.AddrPort, reason string) {
	audit.Log("mysql", "tls-passthrough", "src", src, "dst", dst.String(), "action", policy.ActionBypass,
		"bypass_reason", reason)
	transparent.Splice(client, server)
}

// refuseUpstreamTLS 는 서버와 TLS 를 맺지 못한 연결을 사유와 함께 끝냅니다. 클라이언트와는 이미 TLS 를 맺었으므로
// 핸드셰이크 응답을 읽고(인증 데이터는 해석하지도 기록하지도 않음) 그 다음 순서의 ERR 패킷을 보냅니다.
func refuseUpstreamTLS(c net.Conn, src string, dst netip.AddrPort, upErr error, ruled bool, floor uint16) {
	incompatible := tlsmitm.Incompatible(upErr)
	var msg string
	switch {
	case incompatible && ruled:
		msg = fmt.Sprintf("VPN audit proxy: the MySQL server at %s does not support TLS %s or later (%v). MySQL rules apply "+
			"to this server, so the connection is not passed through without inspection. The operator can allow older TLS "+
			"with upstream_tls.min_version.", dst, versionName(floor), upErr)
	case incompatible:
		msg = fmt.Sprintf("VPN audit proxy: the MySQL server at %s does not support TLS %s or later (%v). Connect again: "+
			"the next connection is passed through to the server without inspection.", dst, versionName(floor), upErr)
	default:
		msg = fmt.Sprintf("VPN audit proxy: TLS with the MySQL server at %s failed: %v", dst, upErr)
	}
	// 프록시가 연결을 거절한 것이므로 흐름의 판정(allow)을 물려받지 않게 action 을 직접 남깁니다.
	audit.Log("mysql", "upstream TLS failed", "src", src, "dst", dst.String(), "err", upErr.Error(),
		"incompatible", incompatible, "rules_apply", ruled, "action", policy.ActionBlock, "rule_id", ruleUpstreamTLS)

	_ = c.SetDeadline(time.Now().Add(clientHelloTimeout))
	seq, _, err := readPacket(c)
	if err != nil {
		_ = c.Close()
		return
	}
	_ = writePacket(c, seq+1, buildPreAuthERR(erUnknownError, msg))
	transparent.CloseAfterReply(c, time.Second)
}

// versionName 은 TLS 버전 번호를 "1.2" 같은 이름으로 바꿉니다.
func versionName(v uint16) string {
	switch v {
	case tls.VersionTLS10:
		return "1.0"
	case tls.VersionTLS11:
		return "1.1"
	case tls.VersionTLS12:
		return "1.2"
	case tls.VersionTLS13:
		return "1.3"
	}
	return fmt.Sprintf("%#04x", v)
}
