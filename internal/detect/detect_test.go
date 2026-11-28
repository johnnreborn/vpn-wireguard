package detect

import (
	"strings"
	"testing"
)

func TestClassify(t *testing.T) {
	cases := []struct {
		name string
		in   string
		want Proto
	}{
		// TLS 는 첫 바이트가 0x16 인 것만으로는 안 되고 실제 ClientHello 레코드 헤더가 있어야 합니다.
		{"tls client hello", "\x16\x03\x01\x02\x00\x01", TLS},
		{"tls partial header", "\x16\x03\x01", NeedMore},
		{"0x16 binary protocol", "\x16\x00\x01\x02\x03\x04", Unknown},
		{"0x16 wrong handshake type", "\x16\x03\x01\x02\x00\x02", Unknown},
		{"0x16 absurd record length", "\x16\x03\x01\xff\xff\x01", Unknown},

		// HTTP 는 어떤 메서드 토큰이든 인식합니다.
		{"get", "GET / HTTP/1.1\r\n", HTTP1},
		{"post", "POST /x HTTP/1.1", HTTP1},
		{"webdav propfind", "PROPFIND / HTTP/1.1\r\n", HTTP1},
		{"webdav mkcol", "MKCOL /d HTTP/1.1\r\n", HTTP1},
		{"custom method", "FOOBAR /x HTTP/1.1\r\n", HTTP1},
		{"connect", "CONNECT a.test:443 HTTP/1.1\r\n", HTTP1},
		{"lowercase method", "get / HTTP/1.1\r\n", HTTP1},
		{"leading crlf", "\r\nGET /admin HTTP/1.1\r\n", HTTP1},
		{"double space", "GET  /admin HTTP/1.1\r\n", HTTP1},
		{"http 0.9 simple request", "GET /admin\r\n", HTTP1},
		{"h2c preface", "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n", H2C},

		// 불완전한 요청 라인은 계속 읽습니다.
		{"one byte", "G", NeedMore},
		{"method only", "DELETE ", NeedMore},
		{"no version yet", "DELETE /x", NeedMore},
		{"partial version", "GET / HT", NeedMore},
		{"only newlines", "\r\n", NeedMore},

		// 비슷하게 생긴 프로토콜은 passthrough 로 남아야 합니다.
		{"rtsp", "OPTIONS rtsp://cam/stream RTSP/1.0\r\n", Unknown},
		{"sip", "OPTIONS sip:a@b SIP/2.0\r\n", Unknown},
		{"redis inline get", "GET foo\r\n", Unknown},
		{"redis inline set", "SET foo bar\r\n", Unknown},
		{"redis resp", "*1\r\n$4\r\nPING\r\n", Unknown},
		{"memcached", "get foo\r\n", Unknown},
		{"bare token line", "hello\n", Unknown},
		{"postgres startup", "\x00\x00\x00\x08\x04\xd2\x16\x2f", Unknown},
		{"git protocol", "0032git-upload-pack /p.git\x00host=x\x00", Unknown},
		{"long token", strings.Repeat("A", maxMethodLen+1), Unknown},
		{"too many newlines", strings.Repeat("\r\n", maxLeadingNewlines), Unknown},

		// SSH 클라이언트는 어떤 포트에서든 배너를 먼저 보냅니다.
		{"ssh banner", "SSH-2.0-OpenSSH_9.2\r\n", SSH},
		{"ssh partial", "SSH", NeedMore},

		{"empty", "", NeedMore},
	}
	for _, c := range cases {
		if got := Classify([]byte(c.in)); got != c.want {
			t.Errorf("%s: Classify(%q)=%v want %v", c.name, c.in, got, c.want)
		}
	}
}

func TestClassifyLongTargetIsHTTP(t *testing.T) {
	long := "GET /" + strings.Repeat("a", MaxSniff)
	if got := Classify([]byte(long)); got != HTTP1 {
		t.Fatalf("long request target: got %v", got)
	}
}

func TestLooksMySQLGreeting(t *testing.T) {
	real := append([]byte{0x4a, 0, 0, 0, 0x0a}, "8.0.40\x00"...)
	real = append(real, make([]byte, 40)...)
	if !LooksMySQLGreeting(real) {
		t.Error("v10 greeting not recognised")
	}
	for name, b := range map[string][]byte{
		"short":       {0x0a, 0, 0},
		"smtp":        []byte("220 mail.example.com ESMTP\r\n"),
		"err packet":  {0x20, 0, 0, 0, 0xff, 0x6a, 0x04, 'H', 'o', 's', 't'},
		"bad seq":     append([]byte{0x4a, 0, 0, 1, 0x0a}, "8.0\x00"...),
		"bad version": append([]byte{0x4a, 0, 0, 0, 0x0a}, 0x01, 0x02, 0x00),
	} {
		if LooksMySQLGreeting(b) {
			t.Errorf("%s: false positive", name)
		}
	}
}

func TestProtoString(t *testing.T) {
	for p, want := range map[Proto]string{
		TLS: "tls", HTTP1: "http/1.1", H2C: "h2c", MySQL: "mysql", SSH: "ssh", Unknown: "passthrough",
	} {
		if p.String() != want {
			t.Errorf("Proto(%d).String()=%q want %q", p, p.String(), want)
		}
	}
}
