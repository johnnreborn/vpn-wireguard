package mysqlproxy

import (
	"bytes"
	"encoding/binary"
	"strings"
	"testing"

	"vpnproxy/internal/config"
)

func ok(affected byte, status uint16) []byte {
	return []byte{0x00, affected, 0, byte(status), byte(status >> 8), 0, 0}
}

func eof(status uint16) []byte { return []byte{0xfe, 0, 0, byte(status), byte(status >> 8)} }

// okEOF 는 CLIENT_DEPRECATE_EOF 에서 결과를 끝내는 OK(머리 0xfe)입니다.
func okEOF(status uint16) []byte {
	b := ok(0, status)
	b[0] = 0xfe
	return b
}

var def = []byte("\x03def\x00\x00\x00\x01a\x00\x0c?\x00\x01\x00\x00\x00\x03\x00\x00\x00\x00\x00")

func feed(t *testing.T, tr *resultTracker, cmd byte, pkts ...[]byte) *queryResult {
	t.Helper()
	tr.begin(1, cmd, "u")
	for i, p := range pkts {
		if r := tr.observe(p); r != nil {
			if i != len(pkts)-1 {
				t.Fatalf("finished early at packet %d of %d: %+v", i, len(pkts), r)
			}
			return r
		}
	}
	t.Fatalf("the response never finished")
	return nil
}

// 결과 기록은 행 수, 영향받은 행 수, 오류 코드를 정확히 읽어야 합니다(PRD §11.2).
func TestQueryResults(t *testing.T) {
	legacy, modern := newResultTracker(0), newResultTracker(clientDeprecateEOF)

	r := feed(t, legacy, comQuery, []byte{2}, def, def, eof(2), []byte{1, 'a', 1, 'b'}, []byte{0xfb, 1, 'c'}, []byte{0, 0}, eof(2))
	if !r.hasRows || r.rows != 3 || r.isError || r.results != 1 {
		t.Fatalf("text rows (legacy EOF): %+v", r)
	}
	r = feed(t, modern, comQuery, []byte{1}, def, []byte{1, 'a'}, []byte{1, 'b'}, okEOF(2))
	if r.rows != 2 {
		t.Fatalf("deprecate EOF: %+v", r)
	}
	// 예전 형식에서는 9바이트 이상의 0xfe 패킷은 EOF 가 아니라 행입니다.
	r = feed(t, legacy, comQuery, []byte{1}, def, eof(2), append([]byte{0xfe}, make([]byte, 12)...), eof(2))
	if r.rows != 1 {
		t.Fatalf("0xfe row: %+v", r)
	}
	// 빈 결과 집합
	if r = feed(t, modern, comQuery, []byte{1}, def, okEOF(2)); r.rows != 0 || !r.hasRows {
		t.Fatalf("empty: %+v", r)
	}
	r = feed(t, legacy, comQuery, ok(7, 2))
	if !r.hasOK || r.affected != 7 || r.hasRows {
		t.Fatalf("OK: %+v", r)
	}
	// 다중 결과(저장 프로시저, 다중 문장)
	r = feed(t, legacy, comQuery, ok(1, serverMoreResultsExists), []byte{1}, def, eof(2), []byte{1, 'x'},
		eof(serverMoreResultsExists), ok(2, 2))
	if r.results != 3 || r.rows != 1 || r.affected != 3 {
		t.Fatalf("multi: %+v", r)
	}
	errPkt := append([]byte{0xff, 0x7a, 0x04, '#'}, "42S02Table 'x' doesn't exist"...)
	r = feed(t, legacy, comQuery, errPkt)
	if !r.isError || r.errCode != 1146 || r.sqlState != "42S02" || !strings.Contains(r.errMessage, "doesn't exist") {
		t.Fatalf("ERR: %+v", r)
	}
	if r = feed(t, modern, comQuery, []byte{1}, def, []byte{1, 'a'}, errPkt); !r.isError || r.rows != 1 {
		t.Fatalf("ERR mid-result: %+v", r)
	}
	// LOAD DATA LOCAL INFILE: 요청 뒤의 OK 가 결과입니다.
	if r = feed(t, legacy, comQuery, []byte{0xfb, '/', 'f'}, ok(9, 2)); r.affected != 9 {
		t.Fatalf("local infile: %+v", r)
	}
	// 바이너리 행(0x00 으로 시작)
	if r = feed(t, modern, comStmtExecute, []byte{1}, def, []byte{0, 0, 5, 0, 0, 0}, []byte{0, 0, 6, 0, 0, 0}, okEOF(2)); r.rows != 2 {
		t.Fatalf("binary rows: %+v", r)
	}
	// 커서: 행은 FETCH 로 옵니다.
	if r = feed(t, legacy, comStmtExecute, []byte{1}, def, eof(serverStatusCursorExist)); !r.cursor {
		t.Fatalf("cursor: %+v", r)
	}
	if r = feed(t, modern, comStmtExecute, []byte{1}, def, okEOF(serverStatusCursorExist)); !r.cursor {
		t.Fatalf("cursor (deprecate EOF): %+v", r)
	}
	if r = feed(t, legacy, comStmtFetch, []byte{0, 0, 1}, []byte{0, 0, 2}, eof(0x40)); r.rows != 2 {
		t.Fatalf("fetch: %+v", r)
	}
	if r = feed(t, legacy, comStmtPrepare, []byte{0x00, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0}); r.isError {
		t.Fatalf("prepare: %+v", r)
	}
	// 16 MiB 를 넘는 행은 여러 패킷이며 한 행으로 셉니다. 이어지는 패킷이 0xff 로 시작해도 오류가
	// 아닙니다.
	big := bytes.Repeat([]byte{'x'}, maxPacketPayload)
	if r = feed(t, modern, comQuery, []byte{1}, def, big, []byte{0xff, 0xff}, okEOF(2)); r.rows != 1 || r.isError {
		t.Fatalf("split row: %+v", r)
	}
}

// 모델에 없는 응답이나 추적하지 않는 명령 뒤의 패킷은 결과를 만들지 않습니다.
func TestResultTrackerGivesUp(t *testing.T) {
	tr := newResultTracker(0)
	tr.begin(1, comQuery, "u")
	if tr.observe([]byte("not a column count")) != nil || tr.observe(ok(1, 2)) != nil {
		t.Fatal("a result was made from an unknown response")
	}
	tr.begin(2, comQuery, "u")
	tr.clear()
	if tr.observe(ok(1, 2)) != nil {
		t.Fatal("cleared")
	}
	opt := newResultTracker(clientOptionalResultsetMetadata)
	opt.begin(3, comQuery, "u")
	if opt.observe(ok(1, 2)) != nil {
		t.Fatal("optional metadata is not modelled")
	}
}

func TestAuthPluginParsing(t *testing.T) {
	g := []byte{10}
	g = append(g, "8.0.36\x00"...)
	g = append(g, 1, 0, 0, 0)
	g = append(g, "abcdefgh\x00"...)
	caps := uint32(clientPluginAuth | protocol41)
	g = binary.LittleEndian.AppendUint16(g, uint16(caps))
	g = append(g, 0xff, 2, 0)
	g = binary.LittleEndian.AppendUint16(g, uint16(caps>>16))
	g = append(g, 21)
	g = append(g, make([]byte, 10)...)
	g = append(g, "ijklmnopqrst\x00caching_sha2_password\x00"...)
	if got := greetingAuthPlugin(g); got != "caching_sha2_password" {
		t.Fatalf("greeting plugin %q", got)
	}

	hs := make([]byte, 32)
	binary.LittleEndian.PutUint32(hs, uint32(protocol41|clientPluginAuth|0x8)) // CONNECT_WITH_DB
	hs = append(hs, "bob\x00"...)
	hs = append(hs, 2, 'p', 'w')
	hs = append(hs, "shop\x00mysql_native_password\x00"...)
	if user, db, plugin := parseHandshakeResponse(hs); user != "bob" || db != "shop" || plugin != "mysql_native_password" {
		t.Fatalf("%q %q %q", user, db, plugin)
	}
	if got := authSwitchPlugin(append([]byte{0xfe}, "caching_sha2_password\x00salt"...)); got != "caching_sha2_password" {
		t.Fatal(got)
	}
	if got := authSwitchPlugin([]byte{0xfe}); got != "mysql_old_password" {
		t.Fatal(got)
	}
}

// 프록시를 거친 연결의 감사 로그에는 인증 플러그인과, query_id 로 쿼리와 이어지는 결과가 남습니다.
func TestResultIsLoggedThroughTheProxy(t *testing.T) {
	logs := captureLogs(t)
	got := make(chan []byte, 4)
	h := startProxy(t, fakeServer(t, protocol41, nil, got), &config.Config{})
	login(t, h)
	if err := writePacket(h.client, 0, append([]byte{comQuery}, "UPDATE t SET a=1"...)); err != nil {
		t.Fatal(err)
	}
	<-got
	expectOK(t, h)
	out := logs.String()
	for _, want := range []string{`"event":"authenticated"`, `"auth_plugin":`, `"sql":"UPDATE t SET a=1","query_id":1`,
		`"event":"query-result"`, `"query_id":1,"cmd":"COM_QUERY","status":"ok","affected_rows":0`} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %s in:\n%s", want, out)
		}
	}
}
