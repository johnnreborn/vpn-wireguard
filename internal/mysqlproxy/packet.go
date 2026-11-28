package mysqlproxy

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"math"
)

// COM_STMT_EXECUTE 를 디코딩하는 데 쓰는 MySQL 바이너리 프로토콜 필드 타입(일부).
const (
	mtTiny      = 0x01
	mtShort     = 0x02
	mtLong      = 0x03
	mtFloat     = 0x04
	mtDouble    = 0x05
	mtNull      = 0x06
	mtTimestamp = 0x07
	mtLongLong  = 0x08
	mtInt24     = 0x09
	mtDate      = 0x0a
	mtTime      = 0x0b
	mtDatetime  = 0x0c
	mtYear      = 0x0d
	mtVarchar   = 0x0f
	mtNewDec    = 0xf6
	mtBlob      = 0xfc
	mtVarString = 0xfd
	mtString    = 0xfe
)

// decodeBinaryValue 는 주어진 타입의 MySQL 바이너리 프로토콜 값 하나를 디코딩해서
// 문자열 형태와 소비한 바이트 수를 반환합니다. 모든 경계를 검사합니다.
func decodeBinaryValue(typ byte, b []byte) (string, int, bool) {
	switch typ {
	case mtTiny:
		if len(b) < 1 {
			return "", 0, false
		}
		return fmt.Sprintf("%d", int8(b[0])), 1, true
	case mtShort, mtYear:
		if len(b) < 2 {
			return "", 0, false
		}
		return fmt.Sprintf("%d", int16(binary.LittleEndian.Uint16(b))), 2, true
	case mtLong, mtInt24:
		if len(b) < 4 {
			return "", 0, false
		}
		return fmt.Sprintf("%d", int32(binary.LittleEndian.Uint32(b))), 4, true
	case mtLongLong:
		if len(b) < 8 {
			return "", 0, false
		}
		return fmt.Sprintf("%d", int64(binary.LittleEndian.Uint64(b))), 8, true
	case mtFloat:
		if len(b) < 4 {
			return "", 0, false
		}
		return fmt.Sprintf("%g", math.Float32frombits(binary.LittleEndian.Uint32(b))), 4, true
	case mtDouble:
		if len(b) < 8 {
			return "", 0, false
		}
		return fmt.Sprintf("%g", math.Float64frombits(binary.LittleEndian.Uint64(b))), 8, true
	case mtNull:
		return "NULL", 0, true
	case mtDate, mtDatetime, mtTimestamp, mtTime:
		// 길이 접두사가 붙은 시간(temporal) 값입니다. 완전히 파싱하지 않고 소비만 합니다.
		if len(b) < 1 {
			return "", 0, false
		}
		l := int(b[0])
		if 1+l > len(b) {
			return "", 0, false
		}
		return "<temporal>", 1 + l, true
	default:
		// 문자열/blob/decimal/bit 와 그 밖의 모든 것: 길이 인코딩된 문자열.
		// 길이는 uint64 그대로 남은 바이트 수와 비교합니다. int 로 먼저 바꾸면 2^63 이상인 값이
		// 음수가 되어 검사를 통과하고, 이어지는 슬라이싱에서 panic 이 납니다.
		val, adv := readLenEnc(b)
		if adv == 0 || val > uint64(len(b)-adv) {
			return "", 0, false
		}
		n := int(val)
		return string(b[adv : adv+n]), adv + n, true
	}
}

// readPacket 은 MySQL 프로토콜 패킷 하나를 읽습니다: 3바이트 리틀 엔디언 길이,
// 1바이트 시퀀스 id, 그리고 페이로드.
func readPacket(r io.Reader) (seq byte, payload []byte, err error) {
	var hdr [4]byte
	if _, err = io.ReadFull(r, hdr[:]); err != nil {
		return 0, nil, err
	}
	n := int(hdr[0]) | int(hdr[1])<<8 | int(hdr[2])<<16
	seq = hdr[3]
	payload = make([]byte, n)
	if n > 0 {
		_, err = io.ReadFull(r, payload)
	}
	return seq, payload, err
}

// maxPacketPayload 는 패킷 하나에 담을 수 있는 최대 페이로드(3바이트 길이)입니다. 이보다 긴
// 페이로드는 이 크기의 패킷 여러 개와 더 짧은 마지막 패킷으로 나뉩니다(길이가 정확히 배수이면
// 빈 패킷으로 끝남). 시퀀스 번호는 패킷마다 1 씩 늘어납니다.
const maxPacketPayload = 0xffffff

// assembleQuery 는 first(시퀀스 firstSeq)로 시작한 논리 명령 하나를 처리합니다. 명령이 limit 이내면
// 전체를 모아서 돌려주며(inspected=true, 아직 server 로 보내지 않음) 호출자가 검사·차단·재작성한 뒤
// 보냅니다. limit 을 넘으면 메모리에 다 담지 않고 읽는 족족 server 로 흘려보낸 뒤 inspected=false 를
// 돌려줍니다(호출자는 다시 보내면 안 됨). 버퍼는 limit + 패킷 하나로 묶여, 거대한 쿼리가 메모리를
// 소진시키지 못합니다. lastSeq 는 클라이언트가 보낸 마지막 패킷의 시퀀스입니다(차단 ERR 의 시퀀스 계산용).
func assembleQuery(client io.Reader, server io.Writer, first []byte, firstSeq byte, limit int) (payload []byte, lastSeq byte, inspected bool, err error) {
	buf, lastSeq, relaying := first, firstSeq, false
	if len(buf) > limit {
		if err = flushRaw(server, firstSeq, buf); err != nil {
			return nil, lastSeq, false, err
		}
		buf, relaying = nil, true
	}
	for last := len(first); last == maxPacketPayload; {
		var seq byte
		var p []byte
		if seq, p, err = readPacket(client); err != nil {
			return nil, lastSeq, false, err
		}
		lastSeq, last = seq, len(p)
		if relaying {
			if err = writePacket(server, seq, p); err != nil {
				return nil, lastSeq, false, err
			}
			continue
		}
		buf = append(buf, p...)
		if len(buf) > limit {
			if err = flushRaw(server, firstSeq, buf); err != nil {
				return nil, lastSeq, false, err
			}
			buf, relaying = nil, true
		}
	}
	if relaying {
		return nil, lastSeq, false, nil
	}
	return buf, lastSeq, true, nil
}

// flushRaw 는 buf 를 maxPacketPayload 크기 패킷들로 쪼개 firstSeq 부터 보냅니다. buf 는 각
// maxPacketPayload 패킷의 연결이므로(마지막만 더 짧을 수 있음) 원래의 패킷 경계와 시퀀스를 그대로
// 재현합니다. writeCommand 와 달리 종료용 짧은/빈 패킷을 덧붙이지 않습니다. 명령이 아직 이어질 수도
// 있기 때문입니다.
func flushRaw(w io.Writer, firstSeq byte, buf []byte) error {
	seq := firstSeq
	for len(buf) > maxPacketPayload {
		if err := writePacket(w, seq, buf[:maxPacketPayload]); err != nil {
			return err
		}
		buf, seq = buf[maxPacketPayload:], seq+1
	}
	return writePacket(w, seq, buf)
}

// writeCommand 는 논리 페이로드를 MySQL 규칙대로 패킷으로 나눠 seq 부터 보내고, 마지막 패킷의
// 시퀀스를 반환합니다. writePacket 은 3바이트 길이를 넘는 페이로드를 표현할 수 없으므로, 모으거나
// 재작성한 명령은 반드시 이것으로 보내야 합니다.
func writeCommand(w io.Writer, seq byte, payload []byte) (byte, error) {
	for {
		n := min(len(payload), maxPacketPayload)
		if err := writePacket(w, seq, payload[:n]); err != nil {
			return seq, err
		}
		if n < maxPacketPayload {
			return seq, nil
		}
		payload = payload[n:]
		seq++
	}
}

// cString 은 b 의 첫 NUL 앞까지를 반환합니다(NUL 이 없으면 전체).
func cString(b []byte) string {
	if i := bytes.IndexByte(b, 0); i >= 0 {
		return string(b[:i])
	}
	return string(b)
}

func writePacket(w io.Writer, seq byte, payload []byte) error {
	n := len(payload)
	hdr := [4]byte{byte(n), byte(n >> 8), byte(n >> 16), seq}
	if _, err := w.Write(hdr[:]); err != nil {
		return err
	}
	if n == 0 {
		return nil
	}
	_, err := w.Write(payload)
	return err
}

// buildERR 는 CLIENT_PROTOCOL_41 SQL state 블록이 있는 ERR_Packet 을 만듭니다.
func buildERR(code uint16, sqlState, msg string) []byte {
	b := make([]byte, 0, 9+len(msg))
	b = append(b, 0xff, byte(code), byte(code>>8), '#')
	st := []byte(sqlState)
	for len(st) < 5 {
		st = append(st, '0')
	}
	b = append(b, st[:5]...)
	b = append(b, msg...)
	return b
}

// buildPreAuthERR 는 핸드셰이크 전에 쓰는 ERR_Packet 을 만듭니다. 그 시점에는 합의된
// capability 가 없으므로 SQL-state 블록이 없습니다. 있으면 클라이언트가 "#28000"
// 표시를 메시지의 일부로 출력하게 됩니다.
func buildPreAuthERR(code uint16, msg string) []byte {
	b := make([]byte, 0, 3+len(msg))
	b = append(b, 0xff, byte(code), byte(code>>8))
	return append(b, msg...)
}

func commandName(c byte) string {
	switch c {
	case 0x00:
		return "COM_SLEEP"
	case 0x01:
		return "COM_QUIT"
	case 0x02:
		return "COM_INIT_DB"
	case 0x03:
		return "COM_QUERY"
	case 0x04:
		return "COM_FIELD_LIST"
	case 0x0e:
		return "COM_PING"
	case 0x11:
		return "COM_CHANGE_USER"
	case 0x16:
		return "COM_STMT_PREPARE"
	case 0x17:
		return "COM_STMT_EXECUTE"
	case 0x18:
		return "COM_STMT_SEND_LONG_DATA"
	case 0x19:
		return "COM_STMT_CLOSE"
	case 0x1a:
		return "COM_STMT_RESET"
	case comStmtFetch:
		return "COM_STMT_FETCH"
	case 0x1f:
		return "COM_RESET_CONNECTION"
	default:
		return "COM_0x" + hex(c)
	}
}

func hex(b byte) string {
	const digits = "0123456789abcdef"
	return string([]byte{digits[b>>4], digits[b&0xf]})
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "...(truncated)"
}
