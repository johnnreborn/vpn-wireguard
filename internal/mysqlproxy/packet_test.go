package mysqlproxy

import (
	"bytes"
	"testing"
)

func TestReadWritePacketRoundTrip(t *testing.T) {
	payload := []byte("hello mysql")
	var buf bytes.Buffer
	if err := writePacket(&buf, 7, payload); err != nil {
		t.Fatal(err)
	}
	seq, got, err := readPacket(&buf)
	if err != nil || seq != 7 || string(got) != string(payload) {
		t.Fatalf("roundtrip: seq=%d got=%q err=%v", seq, got, err)
	}
}

func TestBuildERR(t *testing.T) {
	p := buildERR(1148, "42000", "nope")
	if p[0] != 0xff {
		t.Fatalf("not an ERR packet: %x", p[0])
	}
	if code := uint16(p[1]) | uint16(p[2])<<8; code != 1148 {
		t.Fatalf("code=%d", code)
	}
	if p[3] != '#' || string(p[4:9]) != "42000" {
		t.Fatalf("sqlstate block wrong: %q", p[3:9])
	}
	if string(p[9:]) != "nope" {
		t.Fatalf("msg=%q", p[9:])
	}
}

func TestParseHandshakeResponse(t *testing.T) {
	// CLIENT_PROTOCOL_41 | SECURE_CONNECTION | CONNECT_WITH_DB 를 가진 caps
	caps := uint32(0x00000200 | 0x00008000 | 0x00000008)
	pkt := make([]byte, 4)
	pkt[0] = byte(caps)
	pkt[1] = byte(caps >> 8)
	pkt[2] = byte(caps >> 16)
	pkt[3] = byte(caps >> 24)
	pkt = append(pkt, make([]byte, 28)...) // maxpacket(4)+charset(1)+reserved(23)
	pkt = append(pkt, []byte("auditor")...)
	pkt = append(pkt, 0) // 사용자 이름 NUL
	pkt = append(pkt, 0) // auth-response 길이(secure conn, 1바이트 길이 = 0)
	pkt = append(pkt, []byte("demo")...)
	pkt = append(pkt, 0) // 스키마 NUL

	user, db, _ := parseHandshakeResponse(pkt)
	if user != "auditor" || db != "demo" {
		t.Fatalf("user=%q db=%q", user, db)
	}
}

func TestDecodeExecute(t *testing.T) {
	st := &stmtTable{params: map[uint32]uint16{1: 2}}
	// new-params-bound: 타입 LONG(0x03), VAR_STRING(0xfd); 값 42, "hi"
	pkt := []byte{
		0x17, 0x01, 0, 0, 0, 0x00, 0x01, 0, 0, 0,
		0x00,       // null 비트맵(파라미터 2개)
		0x01,       // 새 파라미터 바인딩됨
		0x03, 0x00, // LONG
		0xfd, 0x00, // VAR_STRING
		0x2a, 0, 0, 0, // 42
		0x02, 'h', 'i', // 길이 인코딩된 "hi"
	}
	id, params, ok := st.decodeExecute(pkt, false)
	if !ok || id != 1 || len(params) != 2 || params[0] != "42" || params[1] != "hi" {
		t.Fatalf("decode: id=%d params=%v ok=%v", id, params, ok)
	}

	// 두 번째 execute 는 타입을 재사용합니다(new_params_bound=0). 저장된 타입으로 여전히 디코딩되어야 합니다.
	pkt2 := []byte{
		0x17, 0x01, 0, 0, 0, 0x00, 0x01, 0, 0, 0,
		0x00,          // null 비트맵
		0x00,          // 새 파라미터가 바인딩되지 않음 -> 저장된 타입 재사용
		0x63, 0, 0, 0, // 99
		0x03, 'b', 'y', 'e',
	}
	_, params2, ok2 := st.decodeExecute(pkt2, false)
	if !ok2 || params2[0] != "99" || params2[1] != "bye" {
		t.Fatalf("type-reuse decode: params=%v ok=%v", params2, ok2)
	}

	// 비트맵으로 표현한 NULL.
	st3 := &stmtTable{params: map[uint32]uint16{5: 1}}
	pkt3 := []byte{0x17, 0x05, 0, 0, 0, 0x00, 0x01, 0, 0, 0, 0x01 /*p0 는 null*/, 0x01, 0x03, 0x00}
	_, p3, ok3 := st3.decodeExecute(pkt3, false)
	if !ok3 || p3[0] != "NULL" {
		t.Fatalf("null decode: %v ok=%v", p3, ok3)
	}

	// 알 수 없는 statement id -> 디코딩하지 않음(패닉 없음).
	if _, _, ok := st.decodeExecute([]byte{0x17, 0x09, 0, 0, 0, 0, 1, 0, 0, 0}, false); ok {
		t.Fatal("unknown stmt should not decode")
	}
	// 잘린 값 -> ok 가 아님, 패닉 없음.
	if _, _, ok := st.decodeExecute([]byte{0x17, 0x01, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0x01, 0x03, 0x00}, false); ok {
		t.Fatal("truncated should not decode")
	}
}

func TestDecodeExecuteWithQueryAttributes(t *testing.T) {
	st := &stmtTable{params: map[uint32]uint16{1: 1}}
	// 최신 클라이언트: 명시적인 개수, 실제 파라미터 하나와 attribute 하나, 파라미터별
	// 이름. 타입은 LONG + VAR_STRING, 값은 7 과 attribute "v".
	pkt := []byte{
		0x17, 0x01, 0, 0, 0, paramCountAvailable, 0x01, 0, 0, 0,
		0x02,       // parameter_count
		0x00,       // null 비트맵
		0x01,       // 새 파라미터 바인딩됨
		0x03, 0x00, // LONG
		0x00,       // 빈 이름
		0xfd, 0x00, // VAR_STRING
		0x01, 'a', // 이름 "a"
		0x07, 0, 0, 0, // 7
		0x01, 'v', // attribute 값
	}
	id, params, ok := st.decodeExecute(pkt, true)
	if !ok || id != 1 || len(params) != 1 || params[0] != "7" {
		t.Fatalf("decode: id=%d params=%v ok=%v", id, params, ok)
	}

	// 파라미터도 attributes 도 없는 statement.
	st2 := &stmtTable{params: map[uint32]uint16{2: 0}}
	_, p2, ok2 := st2.decodeExecute([]byte{0x17, 0x02, 0, 0, 0, paramCountAvailable, 0x01, 0, 0, 0, 0x00}, true)
	if !ok2 || len(p2) != 0 {
		t.Fatalf("zero params: %v ok=%v", p2, ok2)
	}

	// prepare 된 개수보다 작게 선언된 개수는 형식이 잘못된 것입니다.
	if _, _, ok := st.decodeExecute([]byte{0x17, 0x01, 0, 0, 0, paramCountAvailable, 0x01, 0, 0, 0, 0x00}, true); ok {
		t.Fatal("short count should not decode")
	}
}

func TestSplitQuery(t *testing.T) {
	cases := []struct {
		name  string
		pkt   []byte
		attrs bool
		want  string
		head  int
	}{
		{"legacy", append([]byte{comQuery}, "SELECT 1"...), false, "SELECT 1", 1},
		{"attrs, none set", append([]byte{comQuery, 0x00, 0x01}, "SELECT 1"...), true, "SELECT 1", 3},
		{"prepare has no block", append([]byte{comStmtPrepare}, "SELECT ?"...), true, "SELECT ?", 1},
		{"attrs with one value", append([]byte{
			comQuery, 0x01, 0x01, // count=1, sets=1
			0x00,       // null 비트맵
			0x01,       // 새 파라미터 바인딩됨
			0xfd, 0x00, // VAR_STRING
			0x01, 'k', // 이름
			0x01, 'v', // 값
		}, "SELECT 1"...), true, "SELECT 1", 11},
		{"attrs with null value", append([]byte{
			comQuery, 0x01, 0x01,
			0x01,       // null
			0x01,       // 새 파라미터 바인딩됨
			0xfd, 0x00, // VAR_STRING
			0x01, 'k',
		}, "SELECT 1"...), true, "SELECT 1", 9},
	}
	for _, c := range cases {
		head, q := splitQuery(c.pkt, c.attrs)
		if q != c.want || len(head) != c.head {
			t.Errorf("%s: head=%d q=%q", c.name, len(head), q)
		}
	}
	// 디코딩할 수 없는 블록은 버려지지 않고 텍스트에 남습니다.
	bad := []byte{comQuery, 0xfc, 0xff}
	if head, q := splitQuery(bad, true); len(head) != 1 || q != string(bad[1:]) {
		t.Errorf("undecodable: head=%d q=%q", len(head), q)
	}
	// 잘린 패킷이 패닉을 일으켜서는 안 됩니다.
	for i := 1; i < 12; i++ {
		splitQuery([]byte{comQuery, 0x01, 0x01, 0x00, 0x01, 0xfd, 0x00, 0x01, 'k', 0x01, 'v'}[:i], true)
	}
}

func TestPreAuthERRHasNoSQLState(t *testing.T) {
	p := buildPreAuthERR(1045, "Host blocked")
	if p[0] != 0xff || p[1] != 0x15 || p[2] != 0x04 || string(p[3:]) != "Host blocked" {
		t.Fatalf("packet=%q", p)
	}
}

func greeting(capsLow, capsHigh uint16) []byte {
	g := append([]byte{0x0a}, "8.0.40\x00"...)
	g = append(g, 1, 0, 0, 0)         // 스레드 id
	g = append(g, make([]byte, 8)...) // auth data 1
	g = append(g, 0)                  // 채움(filler) 바이트
	g = append(g, byte(capsLow), byte(capsLow>>8))
	g = append(g, 0xff, 2, 0) // 문자 집합(charset), 상태(status)
	g = append(g, byte(capsHigh), byte(capsHigh>>8))
	return append(g, make([]byte, 24)...)
}

func TestGreetingCapabilities(t *testing.T) {
	g := greeting(clientCompress|clientSSL, (clientZstd|clientQueryAttributes)>>16)
	caps := greetingCaps(g)
	if caps != clientCompress|clientSSL|clientZstd|clientQueryAttributes {
		t.Fatalf("caps=%x", caps)
	}
	out := greetingCaps(stripCapabilities(g, clientCompress|clientZstd))
	if out != clientSSL|clientQueryAttributes {
		t.Fatalf("stripped caps=%x", out)
	}
	if greetingCaps(g) != caps {
		t.Fatal("stripCapabilities must not modify its input")
	}
	if v := greetingVersion(g); v != "8.0.40" {
		t.Fatalf("version=%q", v)
	}
	// ERR 패킷과 잘린 greeting 은 손대지 않고 그대로 통과합니다.
	errPkt := []byte{0xff, 0x6a, 0x04, 'n', 'o'}
	if !bytes.Equal(stripCapabilities(errPkt, clientCompress), errPkt) || greetingCaps(errPkt) != 0 {
		t.Fatal("ERR greeting mishandled")
	}
	for i := 0; i < len(g); i++ {
		stripCapabilities(g[:i], clientCompress)
		greetingCaps(g[:i])
		greetingVersion(g[:i])
	}
}
