// Package detect 는 방금 수락한, REDIRECT 로 넘어온 연결을 애플리케이션 프로토콜로
// 분류해서 디스패처가 핸들러를 고를 수 있게 합니다.
//
// 분류는 포트나 짧은 매직 프리픽스 목록이 아니라 실제 바이트 형식(wire format)을
// 봅니다. 이를 잘못하면 양쪽 방향 모두에서 실제 문제가 생기기 때문입니다.
//   - 오탐(false positive)은 passthrough 로 남았어야 할 미지원 프로토콜을 깨뜨립니다
//     (RTSP 의 "OPTIONS rtsp://...", Redis 의 inline "GET foo", 우연히 첫 바이트가
//     0x16 인 바이너리 프로토콜).
//   - 미탐(false negative)은 트래픽이 감사와 정책을 빠져나가게 합니다(WebDAV 의
//     PROPFIND 나, 고정된 목록에 빠진 그 밖의 HTTP 메서드).
//
// 클라이언트-우선 프로토콜(TLS, HTTP/1.x, h2c, SSH)은 어떤 포트에서든 클라이언트의
// 첫 바이트로 식별합니다. 서버-우선 프로토콜(MySQL 과, 서버 배너를 기다리는 SSH
// 클라이언트)은 서버의 첫 바이트로 식별합니다.
package detect

import "bytes"

type Proto int

const (
	Unknown Proto = iota
	TLS
	HTTP1
	H2C
	MySQL
	SSH
	// NeedMore 는 지금까지의 바이트가 인식 가능한 프로토콜의 유효한 접두사이므로, 더 읽으면
	// 답이 바뀔 수 있다는 뜻입니다.
	NeedMore
)

// MaxSniff 는 분류가 버퍼링할 수 있는 클라이언트 바이트 수의 상한입니다. 이만큼의
// 바이트가 지난 뒤에도 여전히 올바른 형식인 요청 라인은 HTTP 로 취급합니다.
const MaxSniff = 16 << 10

const (
	maxMethodLen       = 32
	maxLeadingNewlines = 16
)

func (p Proto) String() string {
	switch p {
	case TLS:
		return "tls"
	case HTTP1:
		return "http/1.1"
	case H2C:
		return "h2c"
	case MySQL:
		return "mysql"
	case SSH:
		return "ssh"
	default:
		return "passthrough"
	}
}

// Classify 는 연결의 첫 클라이언트 바이트를 검사합니다. 포트와 무관하며, 답이 아직 바뀔
// 수 있는 동안에는 NeedMore 를 반환합니다.
func Classify(buf []byte) Proto {
	if len(buf) == 0 {
		return NeedMore
	}
	if buf[0] == 0x16 {
		return classifyTLS(buf)
	}
	if bytes.HasPrefix(buf, []byte("SSH-")) {
		return SSH
	}
	return classifyHTTP(buf)
}

// classifyTLS 는 TLS 레코드 헤더와, 그 레코드가 ClientHello 를 담고 있는지를
// 확인합니다: {0x16, 3, minor, len_hi, len_lo, 0x01}.
func classifyTLS(b []byte) Proto {
	if len(b) > 1 && b[1] != 3 {
		return Unknown
	}
	if len(b) > 2 && b[2] > 4 {
		return Unknown
	}
	if len(b) > 4 {
		if n := int(b[3])<<8 | int(b[4]); n == 0 || n > 16384+2048 {
			return Unknown
		}
	}
	if len(b) > 5 && b[5] != 1 {
		return Unknown
	}
	if len(b) < 6 {
		return NeedMore
	}
	return TLS
}

// classifyHTTP 는 임의의 메서드 토큰에 대해 `token SP target SP HTTP/...` 형식을
// 인식합니다. HTTP 를 그와 비슷하게 생긴 프로토콜(RTSP, SIP)과 가르는 것은 버전
// 토큰입니다. 공백이 연속되거나 앞에 빈 줄이 있는 경우는 모든 서버가 받아들이는 것은
// 아니지만 HTTP 로 칩니다. 받아들이는 서버도 있으므로 이를 "HTTP 가 아님"으로 취급하면
// 정책 우회가 되는 반면, HTTP 경로로 넘기면 기껏해야 400 이 돌아올 뿐이기 때문입니다.
func classifyHTTP(buf []byte) Proto {
	n := LeadingNewlines(buf)
	if n > maxLeadingNewlines {
		return Unknown
	}
	b := buf[n:]
	if len(b) == 0 {
		return NeedMore
	}

	// 메서드 토큰.
	i := 0
	for i < len(b) && isTokenChar(b[i]) {
		i++
	}
	if i > maxMethodLen {
		return Unknown
	}
	if i == len(b) {
		return NeedMore
	}
	if i == 0 || !isSpace(b[i]) {
		return Unknown
	}
	method := b[:i]

	// 요청 대상(target).
	j := skipSpaces(b, i)
	if j == len(b) {
		return NeedMore
	}
	k := j
	for k < len(b) && isTargetChar(b[k]) {
		k++
	}
	if k == j {
		return Unknown
	}
	if k == len(b) {
		if len(buf) >= MaxSniff {
			return HTTP1
		}
		return NeedMore
	}
	target := b[j:k]

	switch {
	case isSpace(b[k]):
		rest := b[skipSpaces(b, k):]
		const version = "HTTP/"
		if len(rest) < len(version) {
			if bytes.HasPrefix([]byte(version), rest) {
				return NeedMore
			}
			return Unknown
		}
		if !bytes.HasPrefix(rest, []byte(version)) {
			return Unknown
		}
		if string(method) == "PRI" && string(target) == "*" {
			return H2C
		}
		return HTTP1
	case b[k] == '\r' || b[k] == '\n':
		// HTTP/0.9 단순 요청. 아직도 이에 응답하는 서버가 있으므로 정책을 빠져나가게 둬서는
		// 안 되며, HTTP 경로가 400 으로 거부합니다. Redis 의 inline "GET foo" 는 선행 슬래시가
		// 없으므로 passthrough 로 남습니다.
		if string(method) == "GET" && target[0] == '/' {
			return HTTP1
		}
		return Unknown
	default:
		return Unknown
	}
}

// LeadingNewlines 는 요청 라인 앞에 있는 CR/LF 바이트의 개수를 셉니다. RFC 9112 §2.2 가
// 서버에 이를 허용하라고 요구하므로, 스트림이 HTTP 가 아니라는 증거로 취급하지 않고
// 건너뜁니다.
func LeadingNewlines(b []byte) int {
	n := 0
	for n < len(b) && (b[n] == '\r' || b[n] == '\n') {
		n++
	}
	return n
}

// LooksMySQLGreeting 은 서버의 첫 바이트가 MySQL v10 Initial Handshake 패킷(헤더 seq 0,
// 프로토콜 10, 출력 가능한 버전 문자열)인지 알려 줍니다.
func LooksMySQLGreeting(b []byte) bool {
	if len(b) < 6 || b[3] != 0 || b[4] != 0x0a {
		return false
	}
	if n := int(b[0]) | int(b[1])<<8 | int(b[2])<<16; n < 17 || n > 2048 {
		return false
	}
	for _, c := range b[5:] {
		if c == 0 {
			return true
		}
		if c < 0x20 || c >= 0x7f {
			return false
		}
	}
	return false
}

// LooksSSHBanner 는 서버의 첫 바이트가 SSH 식별 문자열(RFC 4253 §4.2)인지 알려
// 줍니다.
func LooksSSHBanner(b []byte) bool { return bytes.HasPrefix(b, []byte("SSH-")) }

func skipSpaces(b []byte, i int) int {
	for i < len(b) && isSpace(b[i]) {
		i++
	}
	return i
}

func isSpace(c byte) bool { return c == ' ' || c == '\t' }

// 원시 UTF-8 도 허용합니다. 서버가 그 바이트를 보므로 우리도 봐야 합니다.
func isTargetChar(c byte) bool { return c > 0x20 && c != 0x7f }

// isTokenChar 는 RFC 9110 의 tchar 를 구현합니다.
func isTokenChar(c byte) bool {
	switch {
	case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		return true
	}
	switch c {
	case '!', '#', '$', '%', '&', '\'', '*', '+', '-', '.', '^', '_', '`', '|', '~':
		return true
	}
	return false
}
