// Package control 은 실행 중인 프록시를 관리하는 유닉스 소켓 API 입니다. `vpnproxy ctl` 명령과
// run.sh(docker compose exec 경유)가 씁니다. 피어 변경은 모두 실행 중인 프록시를 거치므로 상태
// 파일과 WireGuard 장치, 진행 중인 세션이 어긋나지 않습니다. 소켓은 컨테이너 안에서 root 만 열 수
// 있습니다.
package control

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"time"
)

// DefaultSocket 은 컨트롤 소켓의 기본 경로입니다.
const DefaultSocket = "/run/vpnproxy/control.sock"

// PeerInfo 는 피어 하나의 공개 정보입니다. 비밀 키는 담지 않습니다.
type PeerInfo struct {
	Name      string `json:"name"`
	PublicKey string `json:"public_key"`
	Address4  string `json:"address4"`
	Address6  string `json:"address6"`
	Revoked   bool   `json:"revoked,omitempty"`
}

// Info 는 접속 안내에 필요한 정보입니다.
type Info struct {
	Endpoint        string   `json:"endpoint"` // "호스트:포트"
	MTU             int      `json:"mtu"`
	ServerPublicKey string   `json:"server_public_key"`
	CAFingerprint   string   `json:"ca_fingerprint"`
	SSHFingerprint  string   `json:"ssh_fingerprint_sha256"`
	SSHMD5          string   `json:"ssh_fingerprint_md5"`
	CAURL           string   `json:"ca_url"`
	AdminURL        string   `json:"admin_url"`
	AdminPeers      []string `json:"admin_peers"`
	// InternalAllow 는 터널에서 접속할 수 있는 내부 대상(내부망 보호의 허용 목록)입니다.
	InternalAllow []string   `json:"internal_allow"`
	Peers         []PeerInfo `json:"peers"`
}

// ProvisionRequest 는 run.sh 가 정하는 접속 설정입니다.
type ProvisionRequest struct {
	// Peers 는 있어야 하는 피어 수입니다. 기존 피어는 그대로 두고 모자란 것만 추가합니다.
	Peers     int      `json:"peers"`
	Endpoint  string   `json:"endpoint"`
	MTU       int      `json:"mtu"`
	HostAddrs []string `json:"host_addrs"`
}

// ProvisionResult 는 적용 결과입니다.
type ProvisionResult struct {
	Added    []string `json:"added"`
	Warnings []string `json:"warnings,omitempty"`
	Notes    []string `json:"notes,omitempty"` // 문제는 아니지만 운영자가 알아야 할 내용
	Info     Info     `json:"info"`
}

// Backend 는 실행 중인 프록시입니다.
type Backend interface {
	Health() error
	Info() Info
	Provision(ProvisionRequest) (ProvisionResult, error)
	Revoke(name string) error
	Reissue(name string) error
}

type errorBody struct {
	Error string `json:"error"`
}

func reply(w http.ResponseWriter, v any, err error) {
	w.Header().Set("Content-Type", "application/json")
	if err != nil {
		w.WriteHeader(http.StatusBadRequest)
		v = errorBody{Error: err.Error()}
	}
	_ = json.NewEncoder(w).Encode(v)
}

// Handler 는 b 를 노출하는 HTTP 핸들러입니다.
func Handler(b Backend) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /health", func(w http.ResponseWriter, _ *http.Request) {
		reply(w, struct {
			OK bool `json:"ok"`
		}{true}, b.Health())
	})
	mux.HandleFunc("GET /info", func(w http.ResponseWriter, _ *http.Request) { reply(w, b.Info(), nil) })
	mux.HandleFunc("POST /provision", func(w http.ResponseWriter, r *http.Request) {
		var req ProvisionRequest
		d := json.NewDecoder(io.LimitReader(r.Body, 1<<16))
		d.DisallowUnknownFields()
		if err := d.Decode(&req); err != nil {
			reply(w, nil, err)
			return
		}
		res, err := b.Provision(req)
		reply(w, res, err)
	})
	mux.HandleFunc("POST /peers/{name}/revoke", func(w http.ResponseWriter, r *http.Request) {
		reply(w, struct{}{}, b.Revoke(r.PathValue("name")))
	})
	mux.HandleFunc("POST /peers/{name}/reissue", func(w http.ResponseWriter, r *http.Request) {
		reply(w, struct{}{}, b.Reissue(r.PathValue("name")))
	})
	return mux
}

// Listen 은 컨트롤 소켓을 만듭니다.
func Listen(path string) (net.Listener, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	_ = os.Remove(path) // 이전 프로세스가 남긴 소켓
	ln, err := net.Listen("unix", path)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(path, 0o600); err != nil {
		_ = ln.Close()
		return nil, err
	}
	return ln, nil
}

// Client 는 컨트롤 소켓의 클라이언트입니다.
type Client struct{ http *http.Client }

// Dial 은 path 의 소켓을 쓰는 클라이언트를 만듭니다.
func Dial(path string) *Client {
	return &Client{http: &http.Client{
		Timeout: 60 * time.Second,
		Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", path)
		}},
	}}
}

func (c *Client) do(method, path string, in, out any) error {
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, "http://control"+path, body)
	if err != nil {
		return err
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("the proxy is not reachable (is it running?): %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		var e errorBody
		if json.NewDecoder(resp.Body).Decode(&e) == nil && e.Error != "" {
			return errors.New(e.Error)
		}
		return fmt.Errorf("control request failed: %s", resp.Status)
	}
	if out == nil {
		return nil
	}
	return json.NewDecoder(resp.Body).Decode(out)
}

// Health 는 프록시가 모든 서비스를 제공하고 있는지 확인합니다.
func (c *Client) Health() error { return c.do(http.MethodGet, "/health", nil, nil) }

// Info 는 접속 안내 정보를 가져옵니다.
func (c *Client) Info() (Info, error) {
	var i Info
	return i, c.do(http.MethodGet, "/info", nil, &i)
}

// Provision 은 접속 설정을 적용합니다.
func (c *Client) Provision(r ProvisionRequest) (ProvisionResult, error) {
	var res ProvisionResult
	return res, c.do(http.MethodPost, "/provision", r, &res)
}

// Peer 는 피어에 대한 동작("revoke", "reissue")을 요청합니다.
func (c *Client) Peer(name, op string) error {
	return c.do(http.MethodPost, "/peers/"+urlSegment(name)+"/"+op, struct{}{}, nil)
}

func urlSegment(s string) string {
	var b bytes.Buffer
	for _, r := range []byte(s) {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_' {
			b.WriteByte(r)
		} else {
			fmt.Fprintf(&b, "%%%02X", r)
		}
	}
	return b.String()
}
