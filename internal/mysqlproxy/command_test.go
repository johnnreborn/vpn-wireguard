package mysqlproxy

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"
	"time"

	"vpnproxy/internal/config"
	"vpnproxy/internal/policy/policytest"
)

func captureLogs(t *testing.T) *syncLog {
	t.Helper()
	logs := &syncLog{}
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(logs, nil)))
	t.Cleanup(func() { slog.SetDefault(old) })
	return logs
}

// login 은 프록시를 거쳐 인증을 마칩니다.
func login(t *testing.T, h *harness) {
	t.Helper()
	seq, _, err := readPacket(h.client)
	if err != nil {
		t.Fatal(err)
	}
	if err := writePacket(h.client, seq+1, handshakeResponse(protocol41, "u")); err != nil {
		t.Fatal(err)
	}
	if _, _, err := readPacket(h.client); err != nil {
		t.Fatal(err)
	}
}

// sendSplit 은 MySQL 클라이언트처럼 긴 페이로드를 0xffffff 바이트 패킷들로 나눠 보내고 마지막 패킷의
// 시퀀스를 반환합니다. 테스트 대상 코드와 독립적으로 구현합니다.
func sendSplit(t *testing.T, h *harness, payload []byte) byte {
	t.Helper()
	seq := byte(0)
	for len(payload) >= 0xffffff {
		if err := writePacket(h.client, seq, payload[:0xffffff]); err != nil {
			t.Fatal(err)
		}
		payload, seq = payload[0xffffff:], seq+1
	}
	if err := writePacket(h.client, seq, payload); err != nil {
		t.Fatal(err)
	}
	return seq
}

// slowDeadline 은 16 MiB 를 넘는 페이로드를 다루는 테스트의 시간 한도입니다. 하네스의 기본 5초는 메모리
// 복사가 느린 환경(가상 머신 등)에서 모자랄 수 있습니다.
const slowDeadline = 2 * time.Minute

func expectNothing(t *testing.T, got <-chan []byte) {
	t.Helper()
	select {
	case p := <-got:
		t.Fatalf("server received %d bytes it should not have", len(p))
	case <-time.After(200 * time.Millisecond):
	}
}

func expectOK(t *testing.T, h *harness) {
	t.Helper()
	if _, resp, err := readPacket(h.client); err != nil || resp[0] != 0x00 {
		t.Fatalf("want OK, got %x err=%v", resp, err)
	}
}

// 16 MiB 가 넘는 쿼리는 여러 패킷으로 옵니다. 패딩 뒤에 둔 문장도 차단되어야 하고, 서버에는 아무것도
// 가지 않으며, 차단 응답의 시퀀스는 마지막 패킷 다음 번호여야 합니다. 규칙은 리터럴로 둡니다. 확인할 것은
// 쿼리 전체가 검사된다는 점이고, 대소문자 무시 정규식은 접두사 가속이 없어 race 빌드에서 16 MiB 를 훑는
// 데 수십 초가 걸립니다.
func TestOversizedQueryIsInspectedWhole(t *testing.T) {
	logs := captureLogs(t)
	got := make(chan []byte, 4)
	h := startProxy(t, fakeServer(t, protocol41, nil, got), policytest.Config(policytest.Deny("mysql", config.Match{QueryRegex: `DROP TABLE`})))
	_ = h.client.SetDeadline(time.Now().Add(slowDeadline))
	login(t, h)

	q := append([]byte{comQuery}, "SELECT 1; /*"...)
	q = append(q, bytes.Repeat([]byte("x"), maxPacketPayload)...)
	q = append(q, "*/ DROP TABLE users"...)
	last := sendSplit(t, h, q)
	seq, resp, err := readPacket(h.client)
	if err != nil || resp[0] != 0xff || seq != last+1 {
		t.Fatalf("want ERR seq %d, got seq=%d %.40q err=%v", last+1, seq, resp, err)
	}
	expectNothing(t, got)
	out := logs.String()
	for _, want := range []string{`"blocked":true`, `"match":"DROP TABLE"`, `"pattern":"DROP TABLE"`, `"rule_id":"r0"`, `"action":"block"`, `"sqlBytes":16777246`} { // 명령 바이트를 뺀 SQL 길이
		if !strings.Contains(out, want) {
			t.Errorf("log missing %s", want)
		}
	}

	// 연결은 계속 쓸 수 있습니다.
	if err := writePacket(h.client, 0, append([]byte{comQuery}, "SELECT 2"...)); err != nil {
		t.Fatal(err)
	}
	expectOK(t, h)
}

// 차단 대상이 아닌 긴 쿼리는 바이트 하나 바뀌지 않고 전달되어야 합니다. 이어지는 패킷이 0x01 로
// 시작해도 COM_QUIT 으로 오인해 연결을 끊으면 안 됩니다.
func TestOversizedQueryRelayedIntact(t *testing.T) {
	got := make(chan []byte, 4)
	h := startProxy(t, fakeServer(t, protocol41, nil, got), &config.Config{})
	_ = h.client.SetDeadline(time.Now().Add(slowDeadline))
	login(t, h)

	q := append([]byte{comQuery}, "INSERT INTO t VALUES ('"...)
	q = append(q, bytes.Repeat([]byte("y"), maxPacketPayload-len(q))...)
	q = append(q, 0x01) // 두 번째 패킷의 첫 바이트
	q = append(q, "rest')"...)
	sendSplit(t, h, q)
	select {
	case p := <-got:
		if !bytes.Equal(p, q) {
			t.Fatalf("server got %d bytes, want %d identical bytes", len(p), len(q))
		}
	case <-time.After(slowDeadline):
		t.Fatal("query never reached the server")
	}
	expectOK(t, h)

	// 길이가 정확히 0xffffff 인 쿼리는 빈 패킷으로 끝납니다.
	exact := append([]byte{comQuery}, bytes.Repeat([]byte("z"), maxPacketPayload-1)...)
	sendSplit(t, h, exact)
	select {
	case p := <-got:
		if !bytes.Equal(p, exact) {
			t.Fatalf("exact-size query altered: %d bytes", len(p))
		}
	case <-time.After(slowDeadline):
		t.Fatal("exact-size query never reached the server")
	}
	expectOK(t, h)
}

// 검사 상한을 넘는 쿼리는 끊지 않고(가용성 우선) 검사 없이 서버로 흘려보내며, 검사하지 못했다는
// 사실을 로그로 남깁니다. 서버는 쿼리 전체를 원본 그대로 받아야 하고, 연결은 계속 쓸 수 있어야 합니다.
func TestQueryOverInspectionLimitRelayed(t *testing.T) {
	logs := captureLogs(t)
	got := make(chan []byte, 4)
	h := startProxy(t, fakeServer(t, protocol41, nil, got), withMaxQueryBytes(1<<20,
		// 검사했다면 걸렸을 규칙 — 무검사로 통과해야 함
		policytest.Deny("mysql", config.Match{QueryRegex: "SELECT"})))
	_ = h.client.SetDeadline(time.Now().Add(slowDeadline))
	login(t, h)

	big := append([]byte{comQuery}, "SELECT '"...)
	big = append(big, bytes.Repeat([]byte("a"), 2<<20)...)
	big = append(big, '\'')
	sendSplit(t, h, big)
	select {
	case p := <-got:
		if !bytes.Equal(p, big) {
			t.Fatalf("server received %d bytes, want %d identical bytes", len(p), len(big))
		}
	case <-time.After(slowDeadline):
		t.Fatal("oversized query never reached the server")
	}
	expectOK(t, h)
	if !strings.Contains(logs.String(), `"inspected":false`) || !strings.Contains(logs.String(), `"reason":"larger than mysql.maxQueryBytes"`) {
		t.Errorf("uninspected relay not logged:\n%s", logs.String())
	}
	if err := writePacket(h.client, 0, append([]byte{comQuery}, "SELECT 2"...)); err != nil {
		t.Fatal(err)
	}
	// 상한 이하의 쿼리는 다시 검사되어 규칙에 걸립니다.
	if _, resp, err := readPacket(h.client); err != nil || resp[0] != 0xff {
		t.Fatalf("small query should be blocked: %x err=%v", resp, err)
	}
}

// 시퀀스가 0 이 아닌 패킷은 명령이 아니라 진행 중인 교환(여기서는 COM_CHANGE_USER 의 인증 응답)의
// 일부입니다. 첫 바이트가 0x01 이어도 COM_QUIT 으로 해석하면 안 되고, 이후 감사는 새 계정에
// 귀속됩니다.
func TestNonZeroSequenceIsNotACommand(t *testing.T) {
	logs := captureLogs(t)
	got := make(chan []byte, 4)
	h := startProxy(t, fakeServer(t, protocol41, nil, got), &config.Config{})
	login(t, h)

	changeUser := append([]byte{comChangeUser}, "bob\x00"...)
	if err := writePacket(h.client, 0, changeUser); err != nil {
		t.Fatal(err)
	}
	<-got
	expectOK(t, h) // 가짜 서버는 인증 교환 대신 바로 OK 를 줍니다

	authResponse := []byte{0x01, 0x02, 0x03}
	if err := writePacket(h.client, 2, authResponse); err != nil {
		t.Fatal(err)
	}
	select {
	case p := <-got:
		if !bytes.Equal(p, authResponse) {
			t.Fatalf("auth response altered: %x", p)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("auth response was not relayed (treated as COM_QUIT?)")
	}
	expectOK(t, h)

	if err := writePacket(h.client, 0, append([]byte{comQuery}, "SELECT 3"...)); err != nil {
		t.Fatal(err)
	}
	expectOK(t, h)
	out := logs.String()
	if !strings.Contains(out, `"cmd":"COM_CHANGE_USER","newUser":"bob"`) || !strings.Contains(out, `"user":"bob","blocked":false,"sql":"SELECT 3"`) {
		t.Errorf("change of user not reflected in the audit:\n%s", out)
	}
	if strings.Contains(out, `"event":"quit"`) {
		t.Error("auth bytes were treated as COM_QUIT")
	}
}

func TestCommandFraming(t *testing.T) {
	for _, n := range []int{0, 1, maxPacketPayload - 1, maxPacketPayload, maxPacketPayload + 1} {
		payload := bytes.Repeat([]byte{0x5a}, n)
		var wire bytes.Buffer
		last, err := writeCommand(&wire, 0, payload)
		if err != nil {
			t.Fatal(err)
		}
		if want := byte(n / maxPacketPayload); last != want {
			t.Errorf("n=%d: last seq %d, want %d", n, last, want)
		}
		seq, first, err := readPacket(&wire)
		if err != nil || seq != 0 {
			t.Fatalf("n=%d: first packet seq=%d err=%v", n, seq, err)
		}
		// limit 이내: assembleQuery 가 전체를 모아 돌려주고 서버로는 아무것도 보내지 않습니다.
		var toServer bytes.Buffer
		got, gotLast, inspected, err := assembleQuery(&wire, &toServer, first, seq, 1<<30)
		if err != nil || !inspected || gotLast != last || !bytes.Equal(got, payload) {
			t.Errorf("n=%d: round trip got %d bytes last=%d inspected=%v err=%v", n, len(got), gotLast, inspected, err)
		}
		if toServer.Len() != 0 {
			t.Errorf("n=%d: inspected command should not be forwarded yet (%d bytes)", n, toServer.Len())
		}
		if wire.Len() != 0 {
			t.Errorf("n=%d: %d bytes left unread", n, wire.Len())
		}
	}
}

// flushRaw 는 모은 접두부를 원래 패킷 경계·시퀀스 그대로 재현해야 합니다(무검사 릴레이의 핵심).
// 종료용 짧은 패킷은 덧붙이지 않습니다(명령이 이어질 수 있으므로). 배수가 아니면 패킷 수는
// full+1, 정확한 배수면 full 개이며 마지막 패킷도 maxPacketPayload 입니다.
func TestFlushRawPreservesFraming(t *testing.T) {
	for _, n := range []int{1, maxPacketPayload, maxPacketPayload + 5, 3 * maxPacketPayload} {
		buf := bytes.Repeat([]byte{0x5a}, n)
		var wire bytes.Buffer
		if err := flushRaw(&wire, 0, buf); err != nil {
			t.Fatal(err)
		}
		want := n / maxPacketPayload
		if n%maxPacketPayload != 0 {
			want++
		}
		var reassembled []byte
		for i := 0; i < want; i++ {
			s, p, err := readPacket(&wire)
			if err != nil {
				t.Fatalf("n=%d read %d: %v", n, i, err)
			}
			if s != byte(i) {
				t.Fatalf("n=%d packet %d: seq=%d want %d", n, i, s, i)
			}
			if i < want-1 && len(p) != maxPacketPayload {
				t.Fatalf("n=%d packet %d: size %d, non-final must be max", n, i, len(p))
			}
			reassembled = append(reassembled, p...)
		}
		if !bytes.Equal(reassembled, buf) {
			t.Fatalf("n=%d: reassembled %d bytes != %d", n, len(reassembled), n)
		}
		if wire.Len() != 0 {
			t.Fatalf("n=%d: %d trailing bytes", n, wire.Len())
		}
	}
}

func withMaxQueryBytes(n int, rules ...config.Rule) *config.Config {
	cfg := policytest.Config(rules...)
	cfg.MySQL.MaxQueryBytes = n
	return cfg
}
