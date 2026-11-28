package wgpeer

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// FormatEndpoint 는 설정 파일의 Endpoint 값을 만듭니다. IPv6 주소는 "[주소]:포트" 로 씁니다.
func FormatEndpoint(host string, port int) string {
	return net.JoinHostPort(strings.TrimSuffix(strings.TrimPrefix(host, "["), "]"), strconv.Itoa(port))
}

// ClientConfig 는 피어의 WireGuard 클라이언트 설정입니다. IPv6 도 항상 터널로 보냅니다(::/0).
// 빼면 IPv6 가 있는 클라이언트의 v6 트래픽이 VPN 을 우회해 감사·정책 밖으로 나갑니다.
func ClientConfig(st State, p Peer, port int) string {
	endpoint := st.Settings.Endpoint
	if endpoint == "" {
		endpoint = "127.0.0.1"
	}
	return fmt.Sprintf(`[Interface]
PrivateKey = %s
Address = %s/32, %s/128
DNS = %s
MTU = %d

[Peer]
PublicKey = %s
PresharedKey = %s
Endpoint = %s
AllowedIPs = 0.0.0.0/0, ::/0
PersistentKeepalive = 25
`, p.PrivateKey, p.Addr4(), p.Addr6(), Gateway4, st.Settings.MTU,
		st.ServerPublicKey(), p.PresharedKey, FormatEndpoint(endpoint, port))
}

// FileWriter 는 클라이언트 설정 파일과 QR 코드 PNG 를 씁니다. 두 파일에는 개인키가 담기므로
// 0600 으로 만듭니다.
type FileWriter struct {
	Dir string
	// QR 은 설정 내용을 QR 코드 PNG 로 만듭니다(nil 이면 PNG 를 만들지 않습니다).
	QR func(conf []byte) ([]byte, error)
	// Own 은 만든 파일의 소유자를 조정합니다(nil 가능).
	Own func(path string)
}

// QREncode 는 qrencode 도구로 PNG 를 만듭니다. 개인키가 명령 인자에 남지 않도록 표준 입력으로
// 넘깁니다.
func QREncode(conf []byte) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "qrencode", "-t", "PNG", "-l", "L", "-o", "-")
	cmd.Stdin = bytes.NewReader(conf)
	return cmd.Output()
}

// Write 는 활성 피어의 파일을 만들고 폐기한 피어의 파일을 지웁니다. QR 생성 실패는 설정 파일에
// 영향을 주지 않고 warnings 로 알립니다.
func (w FileWriter) Write(st State, port int) (warnings []string, err error) {
	if err := os.MkdirAll(w.Dir, 0o700); err != nil {
		return nil, err
	}
	for _, p := range st.Peers {
		conf := filepath.Join(w.Dir, p.Name+".conf")
		png := filepath.Join(w.Dir, p.Name+".png")
		if p.Revoked {
			for _, f := range []string{conf, png} {
				if err := os.Remove(f); err != nil && !errors.Is(err, fs.ErrNotExist) {
					return warnings, err
				}
			}
			continue
		}
		body := []byte(ClientConfig(st, p, port))
		old, readErr := os.ReadFile(conf)
		changed := readErr != nil || !bytes.Equal(old, body)
		if changed {
			if err := w.put(conf, body); err != nil {
				return warnings, err
			}
		}
		if w.QR == nil {
			continue
		}
		if _, err := os.Stat(png); err == nil && !changed {
			continue
		}
		img, err := w.QR(body)
		if err == nil {
			err = w.put(png, img)
		}
		if err != nil {
			// 이전 설정의 QR 이 남아 있으면 그것을 스캔하게 되므로 지웁니다.
			_ = os.Remove(png)
			warnings = append(warnings, fmt.Sprintf("%s: could not create the QR code: %v", p.Name, err))
		}
	}
	return warnings, nil
}

func (w FileWriter) put(path string, b []byte) error {
	tmp := path + ".tmp"
	_ = os.Remove(tmp)
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	if w.Own != nil {
		w.Own(tmp)
	}
	return os.Rename(tmp, path)
}
