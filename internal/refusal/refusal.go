// Package refusal 은 차단한 흐름에 돌려줄, 프로토콜 규격에 맞는 거부 응답을 만듭니다.
//
// 자체 핸들러가 없는 서버-우선 텍스트 프로토콜(FTP, SMTP, POP3, IMAP, Telnet)은 포트로
// 알아보고, 연결 직후 서버가 인사말을 보내는 자리에 그 프로토콜의 거부 응답을 보냅니다.
// 클라이언트는 이것을 서버가 보낸 오류 메시지로 보여 주므로, 연결이 그냥 끊어지는 것보다
// 사용자가 차단 사유를 알 수 있습니다. 바이트로 판별하는 프로토콜(HTTP, TLS, SSH, MySQL)은
// 각 핸들러가 자기 형식으로 거부합니다.
package refusal

import "strings"

// Greeting 은 port 의 프로토콜이 연결을 거부할 때 보내는 첫 줄을 반환하며, 알려진 프로토콜이
// 아니면 nil 을 반환합니다. TLS 로 감싼 변형(FTPS, SMTPS, POP3S, IMAPS)은 TLS 를 종단한 뒤에
// 씁니다. msg 는 한 줄로 만들어서 운영자 메시지의 줄바꿈이 프로토콜 명령처럼 해석되지 않게
// 합니다.
func Greeting(port uint16, msg string) []byte {
	msg = strings.Join(strings.Fields(msg), " ")
	switch port {
	case 21, 990: // FTP(RFC 959): 421 은 서비스를 쓸 수 없어 제어 연결을 닫는다는 뜻입니다
		return []byte("421 " + msg + "\r\n")
	case 23: // Telnet: NVT 텍스트이므로 메시지를 그대로 보여 줍니다
		return []byte("\r\n" + msg + "\r\n")
	case 25, 465, 587: // SMTP(RFC 5321 §3.1): 220 인사말 대신 554 로 서비스를 거부합니다
		return []byte("554 " + msg + "\r\n")
	case 110, 995: // POP3(RFC 1939): +OK 인사말 대신 -ERR 입니다
		return []byte("-ERR " + msg + "\r\n")
	case 143, 993: // IMAP(RFC 9051 §7.1.5): 인사말 자리의 BYE 는 연결 거부입니다
		return []byte("* BYE " + msg + "\r\n")
	}
	return nil
}
