package sshproxy

import (
	"bytes"
	"encoding/binary"
	"io"
	"strings"
	"testing"
)

func u32(v uint32) []byte { return binary.BigEndian.AppendUint32(nil, v) }

func join(parts ...[]byte) []byte { return bytes.Join(parts, nil) }

func sftpString(s string) []byte { return appendSFTPString(nil, s) }

// SFTP 감사는 read·write 의 대상 경로와 실제로 전송한 바이트 수를 파일마다 닫을 때 한 번 남깁니다
// (PRD §9.3). read 는 서버의 DATA, write 는 서버가 성공으로 응답한 것만 셉니다.
func TestSFTPByteCounts(t *testing.T) {
	logs := captureAudit(t)
	var upstream bytes.Buffer
	s := newSFTPSniffer(&upstream, peer{src: "10.13.13.2:5000", dst: "192.0.2.1:22", user: "u"})
	var sent []byte
	// 스트림은 패킷 경계와 무관하게 잘려서 옵니다.
	client := func(typ byte, body ...[]byte) {
		p := sftpPacket(typ, join(body...))
		sent = append(sent, p...)
		for len(p) > 0 {
			n := min(7, len(p))
			if len(p) > 4096 {
				n = 4096
			}
			if _, err := s.Write(p[:n]); err != nil {
				t.Fatal(err)
			}
			p = p[n:]
		}
	}
	server := func(typ byte, body ...[]byte) {
		p := sftpPacket(typ, join(body...))
		for len(p) > 0 {
			n := min(1000, len(p))
			s.observeServer(p[:n])
			p = p[n:]
		}
	}
	status := func(id, code uint32) { server(fxpStatus, u32(id), u32(code), sftpString(""), sftpString("")) }
	write := func(id uint32, handle string, n int) {
		client(fxpWrite, u32(id), sftpString(handle), make([]byte, 8), u32(uint32(n)), make([]byte, n))
	}

	client(fxpOpen, u32(1), sftpString("/srv/down.bin"), u32(0x01), u32(0))
	server(fxpHandle, u32(1), sftpString("H1"))
	client(fxpOpen, u32(2), sftpString("/srv/up.bin"), u32(0x1a), u32(0))
	server(fxpHandle, u32(2), sftpString("H2"))
	client(fxpOpen, u32(3), sftpString("/root/secret"), u32(0x01), u32(0))
	status(3, fxPermissionDenied)

	// 요청을 먼저 여럿 보내고 응답은 나중에 옵니다(OpenSSH 의 파이프라인).
	client(fxpRead, u32(10), sftpString("H1"), make([]byte, 8), u32(32768))
	client(fxpRead, u32(11), sftpString("H1"), make([]byte, 8), u32(32768))
	client(fxpRead, u32(12), sftpString("H1"), make([]byte, 8), u32(32768))
	write(20, "H2", 256<<10) // 모으는 앞부분(64KB)보다 큰 패킷
	write(21, "H2", 100)
	write(22, "H2", 999) // 실패할 쓰기
	server(fxpData, u32(11), u32(300000), make([]byte, 300000))
	server(fxpData, u32(10), u32(32768), make([]byte, 32768))
	status(12, fxEOF)
	status(20, fxOK)
	status(21, fxOK)
	status(22, fxPermissionDenied)
	client(fxpClose, u32(30), sftpString("H1"))
	status(30, fxOK)
	client(fxpClose, u32(31), sftpString("H2"))
	status(31, fxOK)
	// 큰 패킷 뒤에도 동기가 맞아야 합니다.
	client(fxpRemove, u32(40), sftpString("/srv/old"))

	if !bytes.Equal(upstream.Bytes(), sent) {
		t.Fatal("the stream must be forwarded unchanged")
	}
	out := logs.String()
	for _, want := range []string{
		`"event":"close","src":"10.13.13.2:5000","dst":"192.0.2.1:22","user":"u","path":"/srv/down.bin","access":"read","bytes_read":332768,"bytes_written":0`,
		`"path":"/srv/up.bin","access":"write","bytes_read":0,"bytes_written":262244`,
		`"event":"open-failed"`,
		`"path":"/srv/old"`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %s in:\n%s", want, out)
		}
	}
	if n := strings.Count(out, `"event":"close"`); n != 2 {
		t.Errorf("one summary per file, got %d", n)
	}
}

// 닫지 않고 세션이 끝나도 그때까지의 전송량을 한 번 남깁니다.
func TestSFTPByteCountsAtSessionEnd(t *testing.T) {
	logs := captureAudit(t)
	s := newSFTPSniffer(io.Discard, peer{})
	_, _ = s.Write(sftpPacket(fxpOpen, join(u32(1), sftpString("/a"), u32(0x02), u32(0))))
	s.observeServer(sftpPacket(fxpHandle, join(u32(1), sftpString("h"))))
	_, _ = s.Write(sftpPacket(fxpWrite, join(u32(2), sftpString("h"), make([]byte, 8), u32(5), []byte("hello"))))
	s.observeServer(sftpPacket(fxpStatus, join(u32(2), u32(fxOK))))
	s.finish()
	s.finish()
	if n := strings.Count(logs.String(), `"bytes_written":5`); n != 1 {
		t.Fatalf("%d summaries:\n%s", n, logs.String())
	}
	if !strings.Contains(logs.String(), "session ended before close") {
		t.Fatal(logs.String())
	}
}

// 서버나 클라이언트가 표를 무한히 키울 수 없습니다.
func TestSFTPTablesAreBounded(t *testing.T) {
	captureAudit(t)
	s := newSFTPSniffer(io.Discard, peer{})
	for i := uint32(0); i < maxSFTPPending+100; i++ {
		_, _ = s.Write(sftpPacket(fxpOpen, join(u32(i), sftpString("/f"), u32(1), u32(0))))
	}
	if n := len(s.pending); n != maxSFTPPending {
		t.Fatalf("pending=%d", n)
	}
	for i := uint32(0); i < maxSFTPPending; i++ {
		s.observeServer(sftpPacket(fxpHandle, join(u32(i), sftpString(string(u32(i))))))
	}
	if n := len(s.files); n != maxSFTPHandles {
		t.Fatalf("handles=%d", n)
	}
}
