//go:build go1.23

package httpproxy

import (
	"crypto/ecdh"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"net/netip"
	"strings"
	"testing"
	"time"

	"vpnproxy/internal/config"
)

// echConfigList 는 publicName 을 바깥 이름으로 쓰는 ECHConfigList 하나를 만듭니다(draft-ietf-tls-esni
// 0xfe0d, X25519, HKDF-SHA256, AES-128-GCM).
func echConfigList(t *testing.T, publicName string) []byte {
	t.Helper()
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	u16 := func(b []byte, v int) []byte { return binary.BigEndian.AppendUint16(b, uint16(v)) }
	body := []byte{1}      // config_id
	body = u16(body, 0x20) // kem_id
	body = u16(body, len(key.PublicKey().Bytes()))
	body = append(body, key.PublicKey().Bytes()...)
	body = u16(body, 4) // cipher_suites
	body = u16(u16(body, 1), 1)
	body = append(body, 64, byte(len(publicName)))
	body = append(body, publicName...)
	body = u16(body, 0) // extensions
	cfg := u16(u16(nil, 0xfe0d), len(body))
	cfg = append(cfg, body...)
	return append(u16(nil, len(cfg)), cfg...)
}

// 실제 ECH 를 쓰는 클라이언트는 프록시(ECH 를 받아들이지 않는 서버)와 핸드셰이크를 마친 뒤
// ech_required 로 끊습니다. 그러면 바깥 이름을 학습해 다음 연결은 통과해야 합니다.
func TestECHRejectionIsLearned(t *testing.T) {
	for _, alpn := range [][]string{{"h2", "http/1.1"}, {"http/1.1"}, nil} {
		resetAutoBypass()
		logs := captureAudit(t)
		up := tlsUpstream(t)
		dst := netip.MustParseAddrPort(up.Listener.Addr().String())
		addr, pool := tlsFront(t, dst, &config.Config{UpstreamInsecure: true, Detection: config.DetectionConfig{SniffTimeoutMs: 50}})

		c, err := tls.Dial("tcp", addr, &tls.Config{RootCAs: pool, ServerName: "secret.example", NextProtos: alpn,
			MinVersion: tls.VersionTLS13, EncryptedClientHelloConfigList: echConfigList(t, "public.example")})
		var rejected *tls.ECHRejectionError
		if !errors.As(err, &rejected) {
			if c != nil {
				c.Close()
			}
			t.Fatalf("%v: expected the client to reject, got %v", alpn, err)
		}
		waitLog(t, logs, `"event":"auto-bypass-learned"`)
		reason, ok := AutoBypassed("127.0.0.1:9", dst, "public.example")
		if !ok || !strings.Contains(reason, "ech_required") {
			t.Fatalf("%v: not learned for the outer name: ok=%v reason=%q", alpn, ok, reason)
		}
		if _, ok := AutoBypassed("127.0.0.1:9", dst, "secret.example"); ok {
			t.Fatalf("%v: the inner name is not visible to the proxy", alpn)
		}
	}
}

// 핸드셰이크가 정상으로 끝나고 아무 경고 없이 끊긴 연결은 학습하지 않습니다. 브라우저의 GREASE ECH
// 확장이 있는 연결도 이렇게 정상으로 끝납니다.
func TestCleanCloseIsNotLearned(t *testing.T) {
	resetAutoBypass()
	up := tlsUpstream(t)
	dst := netip.MustParseAddrPort(up.Listener.Addr().String())
	addr, pool := tlsFront(t, dst, &config.Config{UpstreamInsecure: true})
	c, err := tls.Dial("tcp", addr, &tls.Config{RootCAs: pool, ServerName: "plain.example"})
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.WriteString(c, "GET / HTTP/1.1\r\nHost: plain.example\r\nConnection: close\r\n\r\n")
	_, _ = io.ReadAll(c)
	c.Close()
	time.Sleep(100 * time.Millisecond)
	if _, ok := AutoBypassed("127.0.0.1:9", dst, "plain.example"); ok {
		t.Fatal("a clean connection was learned")
	}
}
