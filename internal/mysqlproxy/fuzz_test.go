package mysqlproxy

import (
	"bytes"
	"testing"
)

// 길이 인코딩 정수가 2^63 이상이면 int 로 바꿀 때 음수가 됩니다. 인증 전 핸드셰이크 응답에서
// 이 값을 그대로 쓰면 슬라이싱에서 panic 이 나고, 연결 고루틴의 panic 은 프록시 전체를
// 끝냅니다. 거절하고 사용자 이름만 돌려줘야 합니다.
func TestHandshakeResponseLenencOverflow(t *testing.T) {
	hs := []byte{0x00, 0x82, 0x20, 0x00} // SECURE_CONNECTION | PLUGIN_AUTH_LENENC_CLIENT_DATA
	hs = append(hs, make([]byte, 28)...)
	hs = append(hs, 'u', 0x00)
	for _, top := range []byte{0x80, 0xff} {
		bad := append(append([]byte{}, hs...), 0xfe, 0, 0, 0, 0, 0, 0, 0, top)
		bad = append(bad, make([]byte, 16)...)
		user, db, _ := parseHandshakeResponse(bad)
		if user != "u" || db != "" {
			t.Fatalf("top=%#x: user=%q db=%q", top, user, db)
		}
	}
}

// COM_STMT_EXECUTE 의 문자열 파라미터 길이도 같은 방식으로 검사해야 합니다(퍼징으로 찾은 입력).
func TestExecuteLenencOverflow(t *testing.T) {
	var st stmtTable
	st.markPending()
	st.observeServer([]byte{0x00, 0x00, 0x00, 0x00, 0x00, '0', '0', 0x02, 0x00})
	pkt := append([]byte{comStmtExecute}, []byte("\x00\x00\x00\x00000000\x010000\xfe0000000\x81")...)
	if _, _, ok := st.decodeExecute(pkt, false); ok {
		t.Fatal("an impossible parameter length was decoded")
	}
	if _, _, ok := decodeBinaryValue(0xfd, []byte{0xfe, 0, 0, 0, 0, 0, 0, 0, 0x80, 'x'}); ok {
		t.Fatal("decodeBinaryValue accepted a length beyond the packet")
	}
}

// FuzzDecoders 는 클라이언트·서버가 마음대로 정하는 바이트를 해석하는 함수들이 어떤 입력에도
// panic 하지 않는지 확인합니다. 평소 go test 에서는 시드만 실행하고, -fuzz 로 확장합니다.
// 입력은 실제 명령 루프의 전제를 따릅니다: 빈 패킷은 먼저 걸러지므로 명령에는 명령 바이트가
// 있습니다.
func FuzzDecoders(f *testing.F) {
	prepOK := []byte{0x00, 1, 0, 0, 0, 1, 0, 2, 0, 0, 0, 0}
	exec := []byte{1, 0, 0, 0, 0, 1, 0, 0, 0, 0x00, 0x01, 0x03, 0x00, 0x0f, 0x00, 1, 0, 0, 0, 2, 'h', 'i'}
	f.Add(prepOK, exec, false)
	f.Add(prepOK, exec, true)
	f.Add([]byte{0x00, 0x00, 0x00, 0x00, 0x00, '0', '0', 0x02, 0x00}, []byte("\x00\x00\x00\x00000000\x010000\xfe0000000\x81"), false)
	f.Fuzz(func(t *testing.T, srv, cli []byte, qa bool) {
		var st stmtTable
		st.markPending()
		st.observeServer(srv)
		execPkt := append([]byte{comStmtExecute}, cli...)
		st.decodeExecute(execPkt, qa)
		st.decodeExecute(execPkt, qa) // 기억해 둔 타입을 재사용하는 경로
		splitQuery(append([]byte{comQuery}, cli...), qa)
		splitQuery(append([]byte{comStmtPrepare}, cli...), qa)
		queryAttrsLen(cli)
		readLenEnc(cli)
		for typ := 0; typ < 256; typ += 17 {
			decodeBinaryValue(byte(typ), cli)
		}
	})
}

// FuzzHandshakeResponse 는 인증 전 클라이언트 입력(핸드셰이크 응답) 파서를 확인합니다.
func FuzzHandshakeResponse(f *testing.F) {
	base := append([]byte{0x00, 0xa2, 0x20, 0x00}, make([]byte, 28)...)
	f.Add(append(append([]byte{}, base...), []byte("user\x00\x14aaaaaaaaaaaaaaaaaaaadb\x00")...))
	f.Add(append(append([]byte{}, base...), 'u', 0, 0xfe, 0, 0, 0, 0, 0, 0, 0, 0x80))
	f.Add(bytes.Repeat([]byte{0xff}, 40))
	f.Fuzz(func(t *testing.T, hs []byte) {
		parseHandshakeResponse(hs)
	})
}

// FuzzGreeting 은 서버가 정하는 greeting 을 해석·수정하는 함수를 확인합니다. 프록시는 인터넷의
// 어떤 MySQL 서버에도 연결하므로 서버 바이트도 신뢰할 수 없습니다.
func FuzzGreeting(f *testing.F) {
	g := []byte{10}
	g = append(g, "8.0.36\x00"...)
	g = append(g, 1, 0, 0, 0)
	g = append(g, "abcdefgh\x00"...)
	g = append(g, 0xff, 0xff, 0xff, 0x02, 0x00, 0xff, 0xdf, 0x15)
	g = append(g, make([]byte, 10)...)
	g = append(g, "ijklmnopqrst\x00caching_sha2_password\x00"...)
	f.Add(g)
	f.Add([]byte{10, 0})
	f.Fuzz(func(t *testing.T, g []byte) {
		greetingCaps(g)
		greetingAuthPlugin(g)
		authSwitchPlugin(g)
		greetingVersion(g)
		stripCapabilities(append([]byte{}, g...), 0x20|0x04000000)
		handshakeCaps(g)
		cString(g)
	})
}

// FuzzResultTracker 는 서버가 정하는 응답 패킷 순서를 해석하는 결과 추적기를 확인합니다. 입력을
// 길이 접두 패킷들로 나눠 순서대로 보여 줍니다.
func FuzzResultTracker(f *testing.F) {
	f.Add([]byte{1, 0x00, 3, 0x00, 1, 0}, uint32(0), byte(comQuery))
	f.Add([]byte{1, 1, 3, 'd', 'e', 'f', 5, 0xfe, 0, 0, 2, 0, 2, 1, 'a', 5, 0xfe, 0, 0, 2, 0}, uint32(0), byte(comQuery))
	f.Add([]byte{1, 2, 1, 'c', 1, 'c', 7, 0xfe, 0, 0, 2, 0, 0, 0}, uint32(clientDeprecateEOF), byte(comStmtExecute))
	f.Add([]byte{9, 0xff, 0x48, 0x04, '#', '4', '2', '0', '0', '0'}, uint32(0), byte(comStmtPrepare))
	f.Fuzz(func(t *testing.T, b []byte, caps uint32, cmd byte) {
		tr := newResultTracker(caps)
		tr.begin(1, cmd, "u")
		for len(b) > 0 {
			n := min(int(b[0]), len(b)-1)
			if tr.observe(b[1:1+n]) != nil {
				tr.begin(2, cmd, "u")
			}
			b = b[1+n:]
		}
	})
}
