package main

import (
	"crypto/tls"
	"io"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"vpnproxy/internal/config"
	"vpnproxy/internal/detect"
	"vpnproxy/internal/policy"
	"vpnproxy/internal/policy/policytest"
	"vpnproxy/internal/tlsmitm"
	"vpnproxy/internal/transparent"
)

// testDispatcher 는 cfg 를 적용한 디스패처입니다.
func testDispatcher(t *testing.T, cfg *config.Config) *dispatcher {
	t.Helper()
	pol, err := policy.Compile(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := tlsmitm.LoadOrCreate(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return &dispatcher{ca: ca, caDir: t.TempDir(), store: policy.NewStore(&policy.Snapshot{Cfg: cfg, Pol: pol})}
}

// 연결 규칙으로 TLS 를 차단할 때, 인스펙션 대상이면 프록시 인증서로 종단한 뒤 안쪽 프로토콜(HTTP 403)로
// 알리고, 인스펙션하지 않는 TLS(수동 bypass 등)는 프록시 인증서를 내밀지 않고 access_denied alert 로
// 거부합니다(PRD §10.2).
func TestBlockedTLSResponseDependsOnInspection(t *testing.T) {
	cfg := policytest.Config(policytest.Deny("tls", config.Match{SNI: policytest.L("*.blocked.test")}))
	cfg.Intercept.Bypass = []config.ConnRule{{SNI: "bank.blocked.test"}}
	d := testDispatcher(t, cfg)
	dst := netip.MustParseAddrPort("192.0.2.10:443") // 다이얼하지 않습니다(차단)

	dial := func(sni string) (string, error) {
		server, client := tcpPair(t)
		go func() {
			buf, conn := transparent.ReadPrefixUntil(server, 5*time.Second, 5*time.Second, detect.MaxSniff, classified)
			f := &flow{d: d, pol: d.store.Load().Pol, src: server.RemoteAddr().String(), dst: dst}
			f.serveClientFirst(conn, buf)
		}()
		c := tls.Client(client, &tls.Config{ServerName: sni, InsecureSkipVerify: true, NextProtos: []string{"http/1.1"}})
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(10 * time.Second))
		if err := c.Handshake(); err != nil {
			return "", err
		}
		if _, err := io.WriteString(c, "GET / HTTP/1.1\r\nHost: "+sni+"\r\n\r\n"); err != nil {
			return "", err
		}
		b, err := io.ReadAll(c)
		return string(b), err
	}

	if body, err := dial("www.blocked.test"); !strings.HasPrefix(body, "HTTP/1.1 403") {
		t.Fatalf("inspected TLS: want a 403 page, got %q %v", body, err)
	}
	if _, err := dial("bank.blocked.test"); err == nil || !strings.Contains(err.Error(), "access denied") {
		t.Fatalf("bypassed TLS: want an access_denied alert, got %v", err)
	}
}

// 서버가 먼저 말하는 흐름은 탐지한 프로토콜로 대상 선별을 적용합니다(PRD §6.4). 대상이 아니면 이미 연결한
// 업스트림과 그대로 중계합니다.
func TestSilentFlowInterceptByProtocol(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				_, _ = io.WriteString(c, "SSH-2.0-TestServer\r\n")
				_, _ = io.Copy(c, c)
			}()
		}
	}()
	dst := netip.MustParseAddrPort(ln.Addr().String())

	cfg := &config.Config{}
	cfg.Intercept.Only = []config.ConnRule{{Protocol: policytest.L("tls", "http")}}
	d := testDispatcher(t, cfg)

	server, client := tcpPair(t)
	defer client.Close()
	go func() {
		f := &flow{d: d, pol: d.store.Load().Pol, src: server.RemoteAddr().String(), dst: dst}
		f.serveSilent(server)
	}()
	_ = client.SetDeadline(time.Now().Add(5 * time.Second))
	banner := make([]byte, len("SSH-2.0-TestServer\r\n"))
	if _, err := io.ReadFull(client, banner); err != nil || string(banner) != "SSH-2.0-TestServer\r\n" {
		t.Fatalf("banner %q %v: the server's bytes must be relayed untouched", banner, err)
	}
	if _, err := io.WriteString(client, "echo"); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, 4)
	if _, err := io.ReadFull(client, got); err != nil || string(got) != "echo" {
		t.Fatalf("relay %q %v", got, err)
	}
}
