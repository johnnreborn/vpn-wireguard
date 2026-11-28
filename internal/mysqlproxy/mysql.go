// Package mysqlproxy 는 MySQL 클라이언트/서버 프로토콜용 MITM 프록시를 구현합니다.
// MySQL 인증(mysql_native_password 와 caching_sha2_password, RSA/공개키 교환 포함)은
// 서버에 묶인 챌린지/응답 방식이므로, 프록시는 인증 단계를 양방향으로 바이트 단위
// 그대로 릴레이하고 명령 단계만 디코딩합니다. 덕분에 평문이든 TLS 위든 두 인증
// 플러그인 모두에서 쿼리 관찰과 정책 기반 차단이 동작합니다.
package mysqlproxy

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"vpnproxy/internal/audit"
	"vpnproxy/internal/policy"
	"vpnproxy/internal/safe"
	"vpnproxy/internal/tlsmitm"
	"vpnproxy/internal/transparent"
)

const (
	comQuit        = 0x01
	comInitDB      = 0x02
	comQuery       = 0x03
	comChangeUser  = 0x11
	comStmtPrepare = 0x16
	comStmtExecute = 0x17

	clientCompress        = 0x00000020
	clientProtocol41      = 0x00000200
	clientSSL             = 0x00000800
	clientSecureConn      = 0x00008000
	clientZstd            = 0x04000000
	clientQueryAttributes = 0x08000000

	// paramCountAvailable 은 명시적인 파라미터 개수를 알리는 COM_STMT_EXECUTE
	// 플래그입니다(PARAMETER_COUNT_AVAILABLE).
	paramCountAvailable = 0x08

	// clientHelloTimeout 은 SSLRequest 뒤의 ClientHello 를 미리 읽는 시간을 제한합니다.
	clientHelloTimeout = 10 * time.Second
	// upstreamTLSTimeout 은 서버와 맺는 TLS 핸드셰이크의 시간을 제한합니다.
	upstreamTLSTimeout = 15 * time.Second
	// erUnknownError 는 프록시가 사유를 알리는 ERR 패킷의 오류 코드입니다(ER_UNKNOWN_ERROR).
	erUnknownError = 1105
)

// RejectConn 은 초기 핸드셰이크 대신 ERR 패킷(seq 0)을 보낸 뒤 연결을 닫는 방식으로
// MySQL 연결을 거부합니다. 클라이언트(DataGrip, mysql CLI)는 강제 연결 오류 대신 이
// 메시지를 깔끔하게 보여 줍니다. 연결 레벨 IP/포트 차단에 사용합니다.
func RejectConn(client net.Conn, msg string) {
	defer client.Close()
	if msg == "" {
		msg = "Connection blocked by VPN audit policy"
	}
	_ = client.SetWriteDeadline(time.Now().Add(5 * time.Second))
	_ = writePacket(client, 0, buildPreAuthERR(1045, msg))
}

// Handle 은 이미 다이얼된 서버 conn 위에서 MySQL 연결 하나를 프록시합니다. 이 conn 은
// 디스패처가 프로토콜을 식별하면서 읽은 greeting 을 재생(replay)할 수 있습니다.
func Handle(client, server net.Conn, dst netip.AddrPort, ca *tlsmitm.CA, store *policy.Store) {
	defer client.Close()
	defer server.Close()
	transparent.Bind(client, server)
	src := client.RemoteAddr().String()

	// 1) 서버 greeting(Initial Handshake) -> 클라이언트. 압축은 클라이언트에게 숨깁니다.
	// 압축된 패킷은 여기서 파싱할 수 없으므로 압축을 협상하면 릴레이의 동기가 어긋나고
	// 모든 쿼리가 감사에서 가려집니다. 서버가 압축을 제안하지 않으면 클라이언트는
	// 비압축으로 폴백합니다.
	seq, greet, err := readPacket(server)
	if err != nil {
		return
	}
	serverCaps := greetingCaps(greet)
	serverVersion := greetingVersion(greet)
	serverPlugin := greetingAuthPlugin(greet)
	if err := writePacket(client, seq, stripCapabilities(greet, clientCompress|clientZstd)); err != nil {
		return
	}

	// 2) 클라이언트 핸드셰이크 응답.
	seq, hs, err := readPacket(client)
	if err != nil {
		return
	}

	usingTLS := false
	if len(hs) >= 4 {
		caps := uint32(hs[0]) | uint32(hs[1])<<8 | uint32(hs[2])<<16 | uint32(hs[3])<<24
		// CLIENT_SSL 이 설정된 짧은 응답은 SSLRequest 입니다. 클라이언트가 다음으로 TLS
		// 핸드셰이크를 시작할 것입니다. 양쪽 레그를 모두 MITM 한 다음 TLS 위에서 실제
		// 핸드셰이크 응답을 읽습니다.
		if caps&clientSSL != 0 && len(hs) <= 36 {
			if err := writePacket(server, seq, hs); err != nil {
				return
			}
			// 프록시가 TLS 를 시작하기 전에 통과시킬지 정합니다. MySQL 클라이언트는 이 연결의 greeting 에 든
			// scramble 로 인증하므로, 프록시가 서버 연결에서 TLS 를 시도한 뒤에는 통과로 되돌릴 수 없습니다(다시
			// 연결하면 scramble 이 달라집니다). 차단 규칙이 걸릴 수 있는 서버는 통과시키지 않습니다. 통과시키면 그
			// 서버에서 규칙이 적용되지 않고, 클라이언트는 TLS 설정만 바꿔 정책을 피할 수 있게 됩니다.
			_ = client.SetReadDeadline(time.Time{})
			hello, peeked := transparent.PeekHello(client, clientHelloTimeout)
			pol := store.Load().Pol
			floor := pol.UpstreamMinVersion()
			ruled := pol.MySQLRulesMayMatch(dst)
			// 프록시의 리프(ECDSA, 쓸 수 없으면 RSA) 중 어느 것도 쓸 수 없는 클라이언트와는 TLS 를 맺을 수
			// 없습니다.
			if !ruled && !ca.ClientSupportsLeaf(hello) {
				passTLS(peeked, server, src, dst, "the client cannot use the proxy certificate")
				return
			}
			// 프록시의 업스트림 TLS 조건(upstream_tls.min_version, 기본 1.2)을 맞출 수 없는 서버(TLS 1.0·1.1 전용)는
			// 별도 연결로 미리 확인해 두고 통과시킵니다(PRD §8.3, G4). 서버와 클라이언트가 직접 TLS 를 맺습니다.
			if !ruled {
				if v, reason := upstreamTLSVerdict(dst, floor); v == tlsIncompatible {
					passTLS(peeked, server, src, dst, "the server does not support TLS "+versionName(floor)+" or later ("+reason+")")
					return
				}
			}

			// 서버와 먼저 TLS 를 맺습니다. 실패해도 클라이언트와는 TLS 를 마치고 사유를 담은 ERR 로 알립니다. 그 전에
			// 끊으면 클라이언트에는 원인을 알 수 없는 연결 끊김만 보입니다.
			stls := tls.Client(server, upstreamTLSConfig(src, dst, pol.MySQLUpstreamRoots(), floor))
			_ = server.SetDeadline(time.Now().Add(upstreamTLSTimeout))
			upErr := stls.Handshake()
			_ = server.SetDeadline(time.Time{})
			if upErr != nil && tlsmitm.Incompatible(upErr) {
				rememberVerdict(dst, floor, tlsIncompatible, upErr.Error())
			}
			ctls := tls.Server(peeked, &tls.Config{
				MinVersion: tls.VersionTLS10, // 가용성: 레거시 클라이언트도 가로챔
				// 구형 클라이언트는 Go 가 기본에서 뺀 스위트만 쓰기도 합니다. HTTPS 와 같은 스위트를 허용하며,
				// 최신 클라이언트는 영향이 없습니다.
				CipherSuites: tlsmitm.CompatCipherSuites(),
				GetCertificate: func(h *tls.ClientHelloInfo) (*tls.Certificate, error) {
					name := h.ServerName
					if name == "" {
						name = dst.Addr().String()
					}
					return ca.CertForHello(name, h)
				},
			})
			if err := ctls.Handshake(); err != nil {
				audit.Log("mysql", "client TLS failed", "src", src, "dst", dst.String(), "err", err.Error())
				return
			}
			if upErr != nil {
				refuseUpstreamTLS(ctls, src, dst, upErr, ruled, floor)
				return
			}
			client, server = ctls, stls
			usingTLS = true

			seq, hs, err = readPacket(client)
			if err != nil {
				return
			}
		}
	}

	user, db, plugin := parseHandshakeResponse(hs)
	if plugin == "" {
		plugin = serverPlugin // 클라이언트가 이름을 보내지 않으면 서버가 알린 방식을 씁니다
	}
	if err := writePacket(server, seq, hs); err != nil {
		return
	}
	audit.Log("mysql", "connect", "src", src, "dst", dst.String(), "serverVersion", serverVersion,
		"user", user, "db", db, "tls", usingTLS, "auth_plugin", plugin, "server_auth_plugin", serverPlugin)
	caps := serverCaps & handshakeCaps(hs)
	queryAttrs := caps&clientQueryAttributes != 0

	// 3) (여러 번 왕복할 수도 있는) 인증 단계를 릴레이합니다.
	ok, switched := relayAuth(client, server)
	if switched != "" {
		plugin = switched // 서버가 AuthSwitchRequest 로 바꾼 방식
	}
	if !ok {
		audit.Log("mysql", "auth failed or closed", "src", src, "dst", dst.String(), "user", user, "db", db,
			"tls", usingTLS, "auth_plugin", plugin)
		return
	}
	audit.Log("mysql", "authenticated", "src", src, "dst", dst.String(), "user", user, "db", db,
		"tls", usingTLS, "auth_plugin", plugin)

	// 4) 명령 단계.
	commandLoop(client, server, src, dst, user, store, queryAttrs, newResultTracker(caps))
}

// upstreamTLSConfig 는 서버 레그용 TLS 설정을 만듭니다. 호스트 이름은 검증할 수
// 없습니다. MySQL 은 와이어에 호스트 이름이 없고, 프록시는 IP 만 아는데 자동 생성된
// 서버 인증서에는 IP 가 들어 있지 않기 때문입니다. roots 가 설정되어 있으면 체인이
// 그것으로 검증되어야 하고, 없으면 인증서를 감사 로그에 기록합니다. 이는 기본
// PREFERRED 모드의 클라이언트가 그 인증서에 주었을 신뢰와 같은 수준입니다. minVersion 은 HTTPS
// 업스트림과 같은 버전 하한(upstream_tls.min_version)입니다.
func upstreamTLSConfig(src string, dst netip.AddrPort, roots *x509.CertPool, minVersion uint16) *tls.Config {
	return &tls.Config{
		InsecureSkipVerify: true, // 아래의 VerifyConnection 으로 대체됨
		MinVersion:         minVersion,
		// MySQL 은 SSLRequest 뒤에 TLS 를 맺으므로 HTTPS 처럼 실패 후 다시 연결해 재시도할 수 없습니다.
		// 그래서 레거시 스위트까지 처음부터 허용합니다. Go 클라이언트는 자기 선호 순서(ECDHE·AEAD 우선)로
		// 제안하므로 최신 서버는 최신 스위트를 고르고, 레거시만 지원하는 서버만 레거시를 씁니다.
		CipherSuites: tlsmitm.CompatCipherSuites(),
		VerifyConnection: func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 {
				return nil
			}
			leaf := cs.PeerCertificates[0]
			if roots != nil {
				inter := x509.NewCertPool()
				for _, c := range cs.PeerCertificates[1:] {
					inter.AddCert(c)
				}
				if _, err := leaf.Verify(x509.VerifyOptions{Roots: roots, Intermediates: inter}); err != nil {
					return err
				}
			}
			audit.Log("mysql", "upstream-cert", "src", src, "dst", dst.String(), "subject", leaf.Subject.String(),
				"issuer", leaf.Issuer.String(), "sha256", fmt.Sprintf("%x", sha256.Sum256(leaf.Raw)), "verified", roots != nil)
			return nil
		},
	}
}

// relayAuth 는 서버가 OK(0x00)나 ERR(0xff)로 끝낼 때까지 인증 패킷을 양방향으로
// 전달합니다. AuthSwitchRequest(0xfe)와 AuthMoreData(0x01)를 이해하며,
// caching_sha2_password 의 fast-auth(0x01 0x03)와 full-auth(공개키 교환) 시퀀스도
// 포함합니다. switched 는 AuthSwitchRequest 로 바뀐 플러그인입니다(없으면 ""). 인증 데이터는 해석하지도
// 기록하지도 않습니다.
func relayAuth(client, server net.Conn) (ok bool, switched string) {
	for {
		seq, pkt, err := readPacket(server)
		if err != nil {
			return false, switched
		}
		if err := writePacket(client, seq, pkt); err != nil {
			return false, switched
		}
		if len(pkt) == 0 {
			continue
		}
		switch pkt[0] {
		case 0x00: // OK: 인증 성공
			return true, switched
		case 0xff: // ERR
			return false, switched
		case 0x01: // AuthMoreData
			if len(pkt) >= 2 && pkt[1] == 0x03 {
				continue // fast-auth 성공; 다음 서버 패킷이 OK
			}
			// full auth: 클라이언트가 데이터를 더 보내야 함(키 요청 / 암호화된 비밀번호)
			if !relayOneFromClient(client, server) {
				return false, switched
			}
		case 0xfe: // AuthSwitchRequest
			switched = authSwitchPlugin(pkt)
			if !relayOneFromClient(client, server) {
				return false, switched
			}
		default:
			return true, switched
		}
	}
}

func relayOneFromClient(client, server net.Conn) bool {
	seq, pkt, err := readPacket(client)
	if err != nil {
		return false
	}
	return writePacket(server, seq, pkt) == nil
}

// stmtTable 은 COM_STMT_EXECUTE 파라미터를 감사용으로 디코딩할 수 있도록 prepared
// statement 의 파라미터 개수를 추적합니다. 명령 단계의 두 고루틴이 공유합니다
// (MySQL 은 요청/응답 방식이라 경합이 적습니다).
type stmtTable struct {
	mu      sync.Mutex
	params  map[uint32]uint16
	types   map[uint32][]byte // statement id 별로 마지막에 본 파라미터 타입
	pending bool              // COM_STMT_PREPARE 가 PREPARE_OK 를 기다리는 중
}

func (t *stmtTable) markPending() {
	t.mu.Lock()
	t.pending = true
	t.mu.Unlock()
}

// observeServer 는 COM_STMT_PREPARE 뒤에 오는 PREPARE_OK(statement id + 파라미터
// 개수)를 포착합니다. 서버->클라이언트 패킷마다 호출됩니다.
func (t *stmtTable) observeServer(pkt []byte) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if !t.pending || len(pkt) < 9 || pkt[0] != 0x00 {
		return
	}
	t.pending = false
	id := uint32(pkt[1]) | uint32(pkt[2])<<8 | uint32(pkt[3])<<16 | uint32(pkt[4])<<24
	nParams := uint16(pkt[7]) | uint16(pkt[8])<<8
	if t.params == nil {
		t.params = map[uint32]uint16{}
	}
	t.params[id] = nParams
}

// decodeExecute 는 COM_STMT_EXECUTE 패킷에 바인딩된 파라미터를 디코딩합니다.
// PREPARE_OK 에서 얻은 파라미터 개수를 사용하고, 파라미터 타입은 패킷에 인라인으로
// 들어 있거나(새 파라미터 바인딩) 같은 statement 의 이전 execute 에서 기억해 둔
// 것을 씁니다. query attributes 가 협상되었다면 패킷에는 명시적인 파라미터 개수와
// 파라미터별 이름도 들어 있으며, statement 자체의 파라미터를 넘어서는 attributes 는
// 건너뜁니다. 읽기 전용이고 모든 경계를 검사합니다(짧거나 알 수 없는 필드가 하나라도
// 있으면 ok=false).
func (t *stmtTable) decodeExecute(pkt []byte, queryAttrs bool) (uint32, []string, bool) {
	if len(pkt) < 10 {
		return 0, nil, false
	}
	id := binary.LittleEndian.Uint32(pkt[1:5])
	flags := pkt[5]

	t.mu.Lock()
	n, okN := t.params[id]
	saved := t.types[id]
	t.mu.Unlock()
	if !okN {
		return id, nil, false
	}

	pos := 10
	total := int(n)
	if queryAttrs && (n > 0 || flags&paramCountAvailable != 0) {
		v, adv := readLenEnc(pkt[pos:])
		if adv == 0 || v > 0xffff || int(v) < int(n) {
			return id, nil, false
		}
		pos += adv
		total = int(v)
	}
	if total == 0 {
		return id, []string{}, true
	}

	nullLen := (total + 7) / 8
	if pos+nullLen+1 > len(pkt) {
		return id, nil, false
	}
	nullBitmap := pkt[pos : pos+nullLen]
	pos += nullLen
	newBound := pkt[pos]
	pos++

	var types []byte
	if newBound == 1 {
		types = make([]byte, total)
		for i := 0; i < total; i++ {
			if pos+2 > len(pkt) {
				return id, nil, false
			}
			types[i] = pkt[pos] // 낮은 바이트는 타입, 높은 바이트는 unsigned 플래그
			pos += 2
			if queryAttrs {
				l, adv := readLenEnc(pkt[pos:])
				if adv == 0 || l > uint64(len(pkt)) || pos+adv+int(l) > len(pkt) {
					return id, nil, false
				}
				pos += adv + int(l)
			}
		}
		t.mu.Lock()
		if t.types == nil {
			t.types = map[uint32][]byte{}
		}
		t.types[id] = types
		t.mu.Unlock()
	} else {
		if len(saved) < total {
			return id, nil, false // 타입을 재사용하라는데 그 타입을 본 적이 없음
		}
		types = saved
	}

	params := make([]string, 0, n)
	for i := 0; i < int(n); i++ {
		if nullBitmap[i/8]&(1<<(uint(i)%8)) != 0 {
			params = append(params, "NULL")
			continue
		}
		v, used, ok := decodeBinaryValue(types[i], pkt[pos:])
		if !ok {
			return id, params, false
		}
		params = append(params, v)
		pos += used
	}
	return id, params, true
}

// splitQuery 는 COM_QUERY/COM_STMT_PREPARE 패킷을 SQL 텍스트 앞의 바이트와 텍스트
// 자체로 나눕니다. query attributes 가 협상되면 최신 클라이언트는 COM_QUERY 텍스트
// 앞에 파라미터 블록을 붙이는데, 그 블록을 SQL 로 취급하면 감사 로그가 오염되고
// 앵커(^)를 쓴 차단 규칙이 무력해집니다. 블록을 디코딩할 수 없으면 페이로드 전체를
// 텍스트로 반환해서, 앵커를 쓰지 않은 규칙은 여전히 SQL 을 볼 수 있고 재작성이
// 이해하지 못한 부분을 망가뜨릴 수도 없게 합니다.
func splitQuery(pkt []byte, queryAttrs bool) (head []byte, query string) {
	if pkt[0] != comQuery || !queryAttrs {
		return pkt[:1], string(pkt[1:])
	}
	n, ok := queryAttrsLen(pkt[1:])
	if !ok {
		return pkt[:1], string(pkt[1:])
	}
	return pkt[:1+n], string(pkt[1+n:])
}

// queryAttrsLen 은 b 의 시작에 있는 query-attribute 블록의 길이를 반환합니다.
// parameter_count, parameter_set_count 와, attributes 가 있으면 null 비트맵,
// 타입/이름 쌍, 값으로 이루어집니다. 모든 경계를 검사합니다.
func queryAttrsLen(b []byte) (int, bool) {
	count, adv := readLenEnc(b)
	if adv == 0 {
		return 0, false
	}
	pos := adv
	if _, adv = readLenEnc(b[pos:]); adv == 0 {
		return 0, false
	}
	pos += adv
	if count == 0 {
		return pos, true
	}
	if count > 0xffff {
		return 0, false
	}
	total := int(count)
	nullLen := (total + 7) / 8
	if pos+nullLen+1 > len(b) {
		return 0, false
	}
	nulls := b[pos : pos+nullLen]
	pos += nullLen
	if b[pos] != 1 { // attributes 에는 new_params_bind_flag 가 항상 설정됨
		return 0, false
	}
	pos++
	types := make([]byte, total)
	for i := range types {
		if pos+2 > len(b) {
			return 0, false
		}
		types[i] = b[pos]
		pos += 2
		l, adv := readLenEnc(b[pos:])
		if adv == 0 || l > uint64(len(b)) || pos+adv+int(l) > len(b) {
			return 0, false
		}
		pos += adv + int(l)
	}
	for i, typ := range types {
		if nulls[i/8]&(1<<(uint(i)%8)) != 0 {
			continue
		}
		_, used, ok := decodeBinaryValue(typ, b[pos:])
		if !ok {
			return 0, false
		}
		pos += used
	}
	return pos, true
}

// commandLoop 는 클라이언트 명령을 읽고, 쿼리를 감사하며 필요하면 차단/재작성하고,
// 서버 응답은 백그라운드 복사기로 릴레이합니다. MySQL 클라이언트는 엄격한
// 요청/응답 방식이므로, 전달하지 않은 쿼리에 차단용 ERR 패킷을 주입해도 실제 응답과
// 경합하는 일이 없습니다.
func commandLoop(client, server net.Conn, src string, dst netip.AddrPort, user string, store *policy.Store, queryAttrs bool, results *resultTracker) {
	var queryID uint64 // 쿼리 레코드와 결과 레코드를 잇는, 연결 안의 일련번호
	var wmu sync.Mutex
	writeClient := func(seq byte, p []byte) error {
		wmu.Lock()
		defer wmu.Unlock()
		return writePacket(client, seq, p)
	}

	stmts := &stmtTable{}

	// LOAD DATA LOCAL INFILE 은 연결을 클라이언트가 명령이 아닌 원시 파일 내용을 패킷으로
	// 스트리밍하는 상태로 만듭니다. pendingQuery 는 COM_QUERY 가 첫 응답을 기다리는
	// 중임을 표시하고, 그 응답이 LOCAL INFILE Request(0xfb)이면 localInfile 을 설정해서
	// 빈 종료 패킷이 올 때까지 클라이언트의 뒤따르는 패킷을 그대로 릴레이합니다. 이것이
	// 없으면 파일 바이트 0x01 이 COM_QUIT 으로 잘못 해석되어 연결이 끊어집니다.
	var pendingQuery, localInfile atomic.Bool

	go func() {
		// 서버가 보낸 바이트를 해석하는 고루틴입니다. panic 이 나도 이 MySQL 연결만 닫습니다.
		defer safe.Recover("mysql server reader", func() { _ = client.Close() }, func() { _ = server.Close() })
		for {
			seq, pkt, err := readPacket(server)
			if err != nil {
				_ = client.Close()
				return
			}
			if pendingQuery.CompareAndSwap(true, false) && len(pkt) > 0 && pkt[0] == 0xfb {
				localInfile.Store(true)
			}
			stmts.observeServer(pkt)
			// 클라이언트에게 넘기기 전에 봅니다. 넘긴 뒤라면 클라이언트의 다음 명령이 추적 대상을 바꾼
			// 다음에 이 응답의 마지막 패킷을 해석하게 될 수 있습니다.
			if res := results.observe(pkt); res != nil {
				logResult(store.Load().Pol, src, dst, res)
			}
			if writeClient(seq, pkt) != nil {
				return
			}
		}
	}()

	for {
		seq, pkt, err := readPacket(client)
		if err != nil {
			return
		}
		if len(pkt) == 0 {
			// 빈 패킷은 LOCAL INFILE 업로드나, 길이가 0xffffff 의 배수인 명령을 끝냅니다. 그 밖에는
			// 무해합니다.
			localInfile.Store(false)
			_ = writePacket(server, seq, pkt)
			continue
		}
		// 로컬 파일을 업로드하는 동안 패킷은 명령이 아니라 파일 데이터입니다. 파일이 길면 시퀀스
		// 번호가 한 바퀴 돌아 0 이 되기도 하므로 아래의 시퀀스 규칙보다 먼저 봅니다.
		if localInfile.Load() {
			if err := writePacket(server, seq, pkt); err != nil {
				return
			}
			continue
		}
		// 명령은 언제나 시퀀스 0 으로 시작합니다(서버도 다른 번호로 온 명령은 "Got packets out of
		// order" 로 거부합니다). 0 이 아닌 패킷은 진행 중인 교환의 일부이므로 해석하지 않고 그대로
		// 넘깁니다. 16 MiB 가 넘는 명령의 이어지는 패킷, COM_CHANGE_USER 의 인증 응답 등입니다. 이것을
		// 새 명령으로 읽으면 데이터 바이트 0x01 이 COM_QUIT 이 되어 연결이 끊깁니다.
		if seq != 0 {
			if err := writePacket(server, seq, pkt); err != nil {
				return
			}
			continue
		}
		// 현재 정책. 명령마다 다시 로드하므로 핫 리로드가 열려 있는 세션에도 반영됩니다.
		pol := store.Load().Pol
		cmd := pkt[0]
		assembled := false // pkt 가 여러 패킷을 모은 명령 전체인지
		switch cmd {
		case comQuery, comStmtPrepare:
			// 상한을 넘는 쿼리는 모으는 도중에 서버로 흘려보내므로, 그 전에 결과 추적을 시작합니다.
			queryID++
			results.begin(queryID, cmd, user)
			// 정책은 쿼리 전체에 적용해야 합니다. 16 MiB 가 넘는 쿼리는 이어지는 패킷까지 모읍니다.
			// 첫 패킷만 보면 패딩 뒤에 둔 문장이 차단도 감사도 없이 서버에 닿습니다.
			full, lastSeq, inspected, err := assembleQuery(client, server, pkt, seq, pol.MySQLMaxQueryBytes())
			if err != nil {
				return
			}
			if !inspected {
				// maxQueryBytes 를 넘는 쿼리입니다. 가용성 우선: assembleQuery 가 이미 서버로
				// 흘려보냈습니다(버퍼링 없이). 검사를 못 했다는 사실을 로그로 남겨, 감사자가 이
				// 틈을 볼 수 있게 합니다. ERR 로 끊지 않습니다. 서버라면 받아들였을 수 있는 쿼리를
				// 프록시가 깨뜨리면 안 됩니다.
				audit.Log("mysql", "query", "src", src, "dst", dst.String(), "user", user, "blocked", false,
					"inspected", false, "cmd", commandName(cmd), "query_id", queryID,
					"reason", "larger than mysql.maxQueryBytes", "maxQueryBytes", pol.MySQLMaxQueryBytes())
				if cmd == comStmtPrepare {
					stmts.markPending()
				}
				pendingQuery.Store(true) // LOCAL INFILE 탐지도 그대로 무장
				continue
			}
			pkt, assembled = full, true
			head, q := splitQuery(pkt, queryAttrs)
			verdict := pol.EvalMySQL(dst, user, q)
			if verdict.Block {
				// 긴 쿼리는 앞부분만 남으므로 걸린 규칙과 걸린 부분, 전체 크기를 함께 남깁니다.
				results.clear() // 서버에 보내지 않습니다
				audit.Log("mysql", "query", append([]any{"src", src, "dst", dst.String(), "user", user,
					"blocked", true, "sql", logSQL(pol, q, 800), "query_id", queryID, "sqlBytes", len(q),
					"pattern", verdict.Pattern, "match", logSQL(pol, verdict.Match, 200)}, verdict.LogKV()...)...)
				// 1148 ER_NOT_ALLOWED_COMMAND, SQLSTATE 42000. 제대로 된 ERR 패킷을 돌려주면
				// DataGrip 같은 클라이언트가 깔끔한 메시지와 함께 연결을 유지합니다. 응답의 시퀀스는
				// 클라이언트가 보낸 마지막 패킷 다음 번호입니다.
				_ = writeClient(lastSeq+1, buildERR(1148, "42000", verdict.Message))
				continue
			}
			// 전송 중 쿼리 재작성(변조): 재작성한 텍스트를 전달합니다.
			if nq := pol.RewriteMySQLQuery(q); nq != q {
				audit.Log("mysql", "query", append([]any{"src", src, "dst", dst.String(), "user", user, "blocked", false,
					"rewritten", true, "sql", logSQL(pol, nq, 800), "query_id", queryID, "origSql", logSQL(pol, q, 400)}, verdict.LogKV()...)...)
				pkt = append(append([]byte{}, head...), nq...)
			} else {
				audit.Log("mysql", "query", append([]any{"src", src, "dst", dst.String(), "user", user,
					"blocked", false, "sql", logSQL(pol, q, 800), "query_id", queryID}, verdict.LogKV()...)...)
			}
			if cmd == comStmtPrepare {
				stmts.markPending()
			}
		case comStmtExecute:
			queryID++
			results.begin(queryID, cmd, user)
			id, params, ok := stmts.decodeExecute(pkt, queryAttrs)
			kv := []any{"src", src, "dst", dst.String(), "user", user, "stmtId", id, "query_id", queryID}
			if ok {
				kv = append(kv, "params", truncateParams(params))
			} else {
				kv = append(kv, "params", "<not decoded>")
			}
			audit.Log("mysql", "stmt-execute", kv...)
		case comQuit:
			audit.Log("mysql", "quit", "src", src, "dst", dst.String(), "user", user)
			_ = writePacket(server, seq, pkt)
			return
		case comStmtFetch:
			queryID++
			results.begin(queryID, cmd, user)
			audit.Log("mysql", "command", "src", src, "dst", dst.String(), "user", user, "cmd", commandName(cmd),
				"query_id", queryID)
		case comInitDB:
			results.clear()
			// 스키마 전환(USE db, DataGrip 의 스키마 선택)은 어느 DB 를 쓰는지 바꾸므로 이름을 남깁니다.
			audit.Log("mysql", "command", "src", src, "dst", dst.String(), "user", user, "cmd", commandName(cmd),
				"db", truncate(string(pkt[1:]), 256))
		case comChangeUser:
			results.clear()
			// 같은 연결에서 다른 계정으로 다시 인증합니다. 뒤따르는 인증 교환은 시퀀스 규칙이 그대로
			// 넘기고, 이후의 감사 레코드는 새 계정에 귀속시킵니다.
			newUser := cString(pkt[1:])
			audit.Log("mysql", "command", "src", src, "dst", dst.String(), "user", user, "cmd", commandName(cmd),
				"newUser", newUser)
			user = newUser
		default:
			// 응답이 없는 명령(STMT_CLOSE, SEND_LONG_DATA)은 진행 중인 추적을 건드리지 않습니다.
			if cmd != comStmtClose && cmd != comStmtSendLongData {
				results.clear()
			}
			audit.Log("mysql", "command", "src", src, "dst", dst.String(), "user", user, "cmd", commandName(cmd))
		}
		// 이 쿼리의 응답에 대해 LOCAL INFILE 탐지를 준비(arm)합니다.
		if cmd == comQuery {
			pendingQuery.Store(true)
		}
		// 모은 명령은 MySQL 규칙대로 다시 나눠 보냅니다. 그 밖의 명령은 첫 패킷만 보내고, 이어지는
		// 패킷(시퀀스 1 이상)은 위의 시퀀스 규칙이 그대로 넘깁니다.
		if assembled {
			_, err = writeCommand(server, seq, pkt)
		} else {
			err = writePacket(server, seq, pkt)
		}
		if err != nil {
			return
		}
	}
}

// logResult 는 쿼리 결과를 남깁니다. query_id 로 쿼리 레코드와 이어집니다. 서버의 오류 메시지는 쿼리의
// 일부를 되풀이하기도 하므로 자격증명을 가립니다.
func logResult(pol *policy.Policy, src string, dst netip.AddrPort, r *queryResult) {
	kv := []any{"src", src, "dst", dst.String(), "user", r.user, "query_id", r.id, "cmd", commandName(r.cmd)}
	if r.isError {
		kv = append(kv, "status", "error", "error_code", r.errCode, "sqlstate", r.sqlState,
			"error", logSQL(pol, r.errMessage, 300))
	} else {
		kv = append(kv, "status", "ok")
	}
	if r.hasRows {
		kv = append(kv, "rows", r.rows)
	}
	if r.hasOK {
		kv = append(kv, "affected_rows", r.affected)
	}
	if r.results > 1 {
		kv = append(kv, "result_sets", r.results)
	}
	if r.cursor {
		kv = append(kv, "cursor", true)
	}
	audit.Log("mysql", "query-result", append(kv, "duration_ms", r.elapsed.Milliseconds())...)
}

// logSQL 은 로그에 남길 쿼리 앞부분을 자격증명을 가린 뒤 n 바이트로 자릅니다. 마스킹은 남길 길이보다
// 넉넉한 앞부분에만 합니다. 쿼리 전체(수십 MiB 일 수 있음)를 정규식으로 훑을 필요는 없고, 여유를 두면
// 잘린 경계에 걸린 비밀 값도 가려집니다.
func logSQL(pol *policy.Policy, q string, n int) string {
	const redactWindow = 4096
	if len(q) > redactWindow {
		q = q[:redactWindow]
	}
	return truncate(pol.RedactSQL(q), n)
}

// truncateParams 는 로그에 남기는 각 파라미터 값의 길이를 제한합니다.
func truncateParams(params []string) []string {
	out := make([]string, len(params))
	for i, p := range params {
		out[i] = truncate(p, 256)
	}
	return out
}

// greetingCapsOffsets 는 v10 Initial Handshake 에서 capability 플래그의 위치를 찾습니다:
// protocol(1) version(NUL) thread(4) auth-data(8) filler(1) caps-low(2) charset(1)
// status(2) caps-high(2). 아주 오래된 서버에는 상위 절반이 없습니다(high=-1).
func greetingCapsOffsets(g []byte) (low, high int, ok bool) {
	if len(g) < 2 || g[0] != 0x0a {
		return 0, 0, false
	}
	nul := bytes.IndexByte(g[1:], 0)
	if nul < 0 {
		return 0, 0, false
	}
	low = 1 + nul + 1 + 4 + 8 + 1
	if low+2 > len(g) {
		return 0, 0, false
	}
	high = low + 2 + 1 + 2
	if high+2 > len(g) {
		high = -1
	}
	return low, high, true
}

// greetingCaps 는 서버의 capability 플래그를 반환하며, v10 greeting 이 아닌 것
// (예: ERR 패킷)에 대해서는 0 을 반환합니다.
func greetingCaps(g []byte) uint32 {
	low, high, ok := greetingCapsOffsets(g)
	if !ok {
		return 0
	}
	caps := uint32(binary.LittleEndian.Uint16(g[low:]))
	if high >= 0 {
		caps |= uint32(binary.LittleEndian.Uint16(g[high:])) << 16
	}
	return caps
}

// stripCapabilities 는 주어진 capability 비트를 지운 greeting 을 반환합니다. v10
// greeting 이 아닌 것은 그대로 반환합니다.
func stripCapabilities(g []byte, mask uint32) []byte {
	low, high, ok := greetingCapsOffsets(g)
	if !ok {
		return g
	}
	out := append([]byte{}, g...)
	binary.LittleEndian.PutUint16(out[low:], binary.LittleEndian.Uint16(out[low:])&^uint16(mask))
	if high >= 0 {
		binary.LittleEndian.PutUint16(out[high:], binary.LittleEndian.Uint16(out[high:])&^uint16(mask>>16))
	}
	return out
}

func greetingVersion(g []byte) string {
	if len(g) < 2 || g[0] != 0x0a {
		return ""
	}
	if nul := bytes.IndexByte(g[1:], 0); nul >= 0 {
		return string(g[1 : 1+nul])
	}
	return ""
}

func handshakeCaps(hs []byte) uint32 {
	if len(hs) < 4 {
		return 0
	}
	return binary.LittleEndian.Uint32(hs)
}

// parseHandshakeResponse 는 HandshakeResponse41 패킷에서 사용자 이름과 (있다면)
// 기본 스키마, 인증 플러그인 이름을 추출합니다.
func parseHandshakeResponse(hs []byte) (user, db, plugin string) {
	if len(hs) < 33 {
		return "", "", ""
	}
	caps := uint32(hs[0]) | uint32(hs[1])<<8 | uint32(hs[2])<<16 | uint32(hs[3])<<24
	rest := hs[32:] // caps(4)+maxPacket(4)+charset(1)+reserved(23) 건너뜀
	i := bytes.IndexByte(rest, 0)
	if i < 0 {
		return "", "", ""
	}
	user = string(rest[:i])
	rest = rest[i+1:]

	// auth-response: 길이 인코딩(CLIENT_PLUGIN_AUTH_LENENC_CLIENT_DATA)이거나 1바이트
	// 길이 접두사가 붙습니다. 스키마 이름에 도달하려면 이것을 건너뜁니다.
	const capLenencClientData = 0x00200000
	const capConnectWithDB = 0x00000008
	const capSecureConn = 0x00008000
	if caps&capLenencClientData != 0 {
		// 인증 전 입력입니다. 길이를 uint64 그대로 비교해야 2^63 이상인 값이 음수로 바뀌어
		// 검사를 통과하는 일이 없습니다(그러면 슬라이싱에서 panic).
		n, adv := readLenEnc(rest)
		if adv == 0 || n > uint64(len(rest)-adv) {
			return user, "", ""
		}
		rest = rest[adv+int(n):]
	} else if caps&capSecureConn != 0 {
		if len(rest) < 1 {
			return user, "", ""
		}
		n := int(rest[0])
		if 1+n > len(rest) {
			return user, "", ""
		}
		rest = rest[1+n:]
	} else {
		if j := bytes.IndexByte(rest, 0); j >= 0 {
			rest = rest[j+1:]
		}
	}
	if caps&capConnectWithDB != 0 {
		j := bytes.IndexByte(rest, 0)
		if j < 0 {
			return user, "", ""
		}
		db = string(rest[:j])
		rest = rest[j+1:]
	}
	if caps&clientPluginAuth != 0 {
		plugin = truncate(cString(rest), maxPluginName)
	}
	return user, db, plugin
}

func readLenEnc(b []byte) (val uint64, advance int) {
	if len(b) == 0 {
		return 0, 0
	}
	switch b[0] {
	case 0xfb:
		return 0, 1
	case 0xfc:
		if len(b) < 3 {
			return 0, 0
		}
		return uint64(b[1]) | uint64(b[2])<<8, 3
	case 0xfd:
		if len(b) < 4 {
			return 0, 0
		}
		return uint64(b[1]) | uint64(b[2])<<8 | uint64(b[3])<<16, 4
	case 0xfe:
		if len(b) < 9 {
			return 0, 0
		}
		v := uint64(0)
		for i := 0; i < 8; i++ {
			v |= uint64(b[1+i]) << (8 * i)
		}
		return v, 9
	default:
		return uint64(b[0]), 1
	}
}
