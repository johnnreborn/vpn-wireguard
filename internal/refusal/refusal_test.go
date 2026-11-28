package refusal

import "testing"

func TestGreeting(t *testing.T) {
	for _, tc := range []struct {
		port uint16
		want string
	}{
		{21, "421 nope\r\n"},
		{990, "421 nope\r\n"},
		{23, "\r\nnope\r\n"},
		{25, "554 nope\r\n"},
		{465, "554 nope\r\n"},
		{587, "554 nope\r\n"},
		{110, "-ERR nope\r\n"},
		{995, "-ERR nope\r\n"},
		{143, "* BYE nope\r\n"},
		{993, "* BYE nope\r\n"},
	} {
		if got := string(Greeting(tc.port, "nope")); got != tc.want {
			t.Errorf("port %d: got %q want %q", tc.port, got, tc.want)
		}
	}
	if g := Greeting(6379, "nope"); g != nil {
		t.Errorf("unknown protocol got a greeting: %q", g)
	}
}

// 운영자 메시지의 줄바꿈이 두 번째 프로토콜 줄(예: 가짜 SMTP 응답)이 되면 안 됩니다.
func TestGreetingIsOneLine(t *testing.T) {
	got := string(Greeting(25, "blocked\r\n250 OK\n  by policy"))
	if got != "554 blocked 250 OK by policy\r\n" {
		t.Fatalf("got %q", got)
	}
}
