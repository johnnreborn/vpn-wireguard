package mysqlproxy

// 이 파일은 서버 응답에서 쿼리 결과(행 수, 영향받은 행 수, 오류 코드)를 읽습니다(PRD §11.2).
// 로그 전용이며 릴레이하는 바이트는 보기만 합니다. 모델에 맞지 않는 응답이 오면 그 쿼리의 결과
// 기록만 포기합니다. MySQL 은 요청/응답 방식이라 한 번에 명령 하나의 응답만 추적합니다.

import (
	"encoding/binary"
	"sync"
	"time"
)

const (
	comStmtSendLongData = 0x18
	comStmtClose        = 0x19
	comStmtFetch        = 0x1c

	clientDeprecateEOF              = 0x01000000
	clientOptionalResultsetMetadata = 0x02000000

	serverMoreResultsExists = 0x0008
	serverStatusCursorExist = 0x0040

	// maxResultColumns 는 MySQL 의 컬럼 수 상한(4096)보다 넉넉한 값입니다. 이보다 크면 결과 집합이
	// 아닌 것을 해석하고 있는 것입니다.
	maxResultColumns = 1 << 16
)

// queryResult 는 쿼리 하나의 결과입니다.
type queryResult struct {
	id   uint64
	cmd  byte
	user string

	hasRows    bool // 결과 집합이 있었음
	rows       uint64
	hasOK      bool // OK 패킷이 있었음(INSERT, UPDATE 등)
	affected   uint64
	results    int // 다중 결과 집합의 수
	cursor     bool
	isError    bool
	errCode    uint16
	sqlState   string
	errMessage string
	elapsed    time.Duration
}

type resultPhase int

const (
	phaseFirst      resultPhase = iota // 응답의 첫 패킷(OK, ERR, 컬럼 수)
	phaseColumns                       // 컬럼 정의
	phaseColumnsEOF                    // 컬럼 정의 뒤의 EOF(CLIENT_DEPRECATE_EOF 가 아닐 때)
	phaseRows                          // 행, 그리고 끝을 알리는 EOF/OK
)

type pendingResult struct {
	queryResult
	start     time.Time
	phase     resultPhase
	columns   uint64
	continued bool // 앞 패킷이 최대 길이여서 이번 패킷은 그 이어지는 부분
}

// resultTracker 는 클라이언트 고루틴이 명령을 알리고(begin, clear) 서버 고루틴이 응답을 보여
// 줍니다(observe).
type resultTracker struct {
	mu           sync.Mutex
	deprecateEOF bool
	disabled     bool // 모델링하지 않는 응답 형식을 협상함
	cur          *pendingResult
}

func newResultTracker(caps uint32) *resultTracker {
	return &resultTracker{
		deprecateEOF: caps&clientDeprecateEOF != 0,
		disabled:     caps&clientOptionalResultsetMetadata != 0,
	}
}

// begin 은 결과를 기록할 명령을 서버에 보내기 전에 부릅니다.
func (t *resultTracker) begin(id uint64, cmd byte, user string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.disabled {
		return
	}
	t.cur = &pendingResult{queryResult: queryResult{id: id, cmd: cmd, user: user}, start: time.Now()}
	if cmd == comStmtFetch {
		t.cur.phase, t.cur.hasRows = phaseRows, true // FETCH 의 응답은 행만 옵니다
	}
}

// clear 는 결과를 기록하지 않는 명령(또는 서버에 보내지 않은 명령) 앞에서 부릅니다.
func (t *resultTracker) clear() {
	t.mu.Lock()
	t.cur = nil
	t.mu.Unlock()
}

// observe 는 서버 패킷 하나를 해석합니다. 추적 중인 명령의 응답이 끝나면 결과를 돌려줍니다.
func (t *resultTracker) observe(pkt []byte) *queryResult {
	t.mu.Lock()
	defer t.mu.Unlock()
	p := t.cur
	if p == nil {
		return nil
	}
	if p.continued {
		p.continued = len(pkt) == maxPacketPayload
		return nil
	}
	if len(pkt) == 0 {
		return nil
	}
	done := func() *queryResult {
		t.cur = nil
		p.elapsed = time.Since(p.start)
		return &p.queryResult
	}
	// 행의 첫 바이트(길이 인코딩 접두)는 0xff 일 수 없으므로 0xff 는 언제나 ERR 입니다.
	if pkt[0] == 0xff && p.phase != phaseColumns {
		p.isError = true
		p.errCode, p.sqlState, p.errMessage = parseERR(pkt)
		return done()
	}
	switch p.phase {
	case phaseFirst:
		switch {
		case p.cmd == comStmtPrepare:
			if pkt[0] != 0x00 {
				t.cur = nil
				return nil
			}
			return done() // PREPARE_OK. 뒤따르는 정의는 보지 않습니다
		case pkt[0] == 0x00:
			affected, status, ok := parseOK(pkt)
			if !ok {
				t.cur = nil
				return nil
			}
			p.hasOK = true
			p.affected += affected
			p.results++
			if status&serverMoreResultsExists != 0 {
				return nil
			}
			return done()
		case pkt[0] == 0xfb:
			return nil // LOCAL INFILE 요청. 업로드가 끝난 뒤의 OK/ERR 가 결과입니다
		default:
			n, adv := readLenEnc(pkt)
			if adv == 0 || adv != len(pkt) || n == 0 || n > maxResultColumns {
				t.cur = nil
				return nil
			}
			p.columns, p.phase, p.hasRows = n, phaseColumns, true
		}
	case phaseColumns:
		if p.columns--; p.columns == 0 {
			p.phase = phaseRows
			if !t.deprecateEOF {
				p.phase = phaseColumnsEOF
			}
		}
	case phaseColumnsEOF:
		if pkt[0] != 0xfe || len(pkt) >= 9 {
			t.cur = nil
			return nil
		}
		if eofStatus(pkt)&serverStatusCursorExist != 0 {
			p.cursor = true // 행은 COM_STMT_FETCH 로 가져갑니다
			p.results++
			return done()
		}
		p.phase = phaseRows
	case phaseRows:
		// 결과의 끝: 예전 형식은 9바이트 미만의 EOF, CLIENT_DEPRECATE_EOF 는 0xfe 로 시작하는 OK 입니다.
		// 0xfe 로 시작하는 행은 첫 값이 16 MiB 이상일 때뿐이라 패킷이 최대 길이입니다.
		limit := 9
		if t.deprecateEOF {
			limit = maxPacketPayload
		}
		if pkt[0] != 0xfe || len(pkt) >= limit {
			p.rows++
			p.continued = len(pkt) == maxPacketPayload
			return nil
		}
		var status uint16
		if t.deprecateEOF {
			var ok bool
			if _, status, ok = parseOK(pkt); !ok {
				t.cur = nil
				return nil
			}
		} else {
			status = eofStatus(pkt)
		}
		p.results++
		if status&serverStatusCursorExist != 0 && p.rows == 0 && p.cmd == comStmtExecute {
			p.cursor = true
		}
		if status&serverMoreResultsExists != 0 {
			p.phase = phaseFirst
			return nil
		}
		return done()
	}
	return nil
}

// parseOK 는 OK 패킷(머리 0x00 또는 0xfe)의 영향받은 행 수와 상태 플래그를 읽습니다.
func parseOK(pkt []byte) (affected uint64, status uint16, ok bool) {
	pos := 1
	affected, adv := readLenEnc(pkt[pos:])
	if adv == 0 {
		return 0, 0, false
	}
	pos += adv
	if _, adv = readLenEnc(pkt[pos:]); adv == 0 { // last_insert_id
		return 0, 0, false
	}
	pos += adv
	if pos+2 <= len(pkt) {
		status = binary.LittleEndian.Uint16(pkt[pos:])
	}
	return affected, status, true
}

// eofStatus 는 EOF 패킷(0xfe, 경고 수 2, 상태 2)의 상태 플래그입니다.
func eofStatus(pkt []byte) uint16 {
	if len(pkt) < 5 {
		return 0
	}
	return binary.LittleEndian.Uint16(pkt[3:])
}

// parseERR 는 ERR 패킷의 오류 코드, SQLSTATE, 메시지입니다.
func parseERR(pkt []byte) (code uint16, state, msg string) {
	if len(pkt) < 3 {
		return 0, "", ""
	}
	code = binary.LittleEndian.Uint16(pkt[1:])
	rest := pkt[3:]
	if len(rest) >= 6 && rest[0] == '#' {
		state, rest = string(rest[1:6]), rest[6:]
	}
	return code, state, string(rest)
}

// --- 인증 플러그인 --------------------------------------------------------------

const (
	clientPluginAuth = 0x00080000
	maxPluginName    = 64
)

// greetingAuthPlugin 은 서버 greeting 이 알리는 인증 플러그인 이름입니다(없으면 "").
func greetingAuthPlugin(g []byte) string {
	_, high, ok := greetingCapsOffsets(g)
	if !ok || high < 0 || greetingCaps(g)&clientPluginAuth == 0 {
		return ""
	}
	// caps-high(2), auth-plugin-data 길이(1), 예약(10), auth-data-2(max(13, 길이-8)), 플러그인 이름
	pos := high + 2
	if pos >= len(g) {
		return ""
	}
	dataLen := int(g[pos])
	pos += 1 + 10 + max(13, dataLen-8)
	if pos >= len(g) {
		return ""
	}
	return truncate(cString(g[pos:]), maxPluginName)
}

// authSwitchPlugin 은 AuthSwitchRequest(0xfe)가 요구하는 플러그인입니다. 이름 없이 한 바이트만 오는
// 것은 예전 mysql_old_password 요청입니다.
func authSwitchPlugin(pkt []byte) string {
	if len(pkt) <= 1 {
		return "mysql_old_password"
	}
	return truncate(cString(pkt[1:]), maxPluginName)
}
