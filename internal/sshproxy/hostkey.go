package sshproxy

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"syscall"

	"golang.org/x/crypto/ssh"
)

// 프록시는 고정된 Ed25519 호스트 키 하나를 씁니다. 키 디렉터리에 영속화해서 재시작해도 같으며,
// fingerprint 를 CA 안내 페이지와 run.sh 출력에 공개하므로 사용자는 한 번만 신뢰하면 됩니다.
//
// 클라이언트는 더 이상 실제 서버의 키가 바뀐 것을 직접 볼 수 없으므로, 그 확인은 프록시가 대신
// 합니다. 목적지별로 처음 본 업스트림 호스트 키를 기록하고(TOFU), 달라지면 경고를 남기며 정책
// (ssh.block_on_host_key_change)으로 차단할 수 있습니다.

const (
	// hostKeyFile 은 호스트 키의 Ed25519 시드(32바이트)입니다.
	hostKeyFile = "ssh_host_seed"
	// knownUpstreamsFile 은 TOFU 로 기록한 업스트림 호스트 키 지문입니다. 서버의 키를 정상적으로
	// 교체했다면 운영자가 이 파일에서 해당 항목을 지웁니다(다음 연결에서 바로 반영).
	knownUpstreamsFile = "ssh_known_upstreams.json"
	// maxKnownUpstreams 는 기록하는 목적지 수의 상한입니다. 가득 차면 새 항목을 추가하지 않습니다.
	// 오래된 항목을 밀어내면 접속을 많이 만드는 것만으로 기록을 지울 수 있기 때문입니다.
	maxKnownUpstreams = 4096
)

var hostKeys struct {
	sync.Mutex
	m map[string]ssh.Signer // 키 디렉터리 -> signer
}

// HostSigner 는 프록시의 SSH 호스트 키를 돌려줍니다. 없으면 만들어 영속화합니다. 파일이 있는데
// 읽을 수 없거나 손상되었으면 새로 만들지 않고 오류를 냅니다. 키를 조용히 바꾸면 모든 클라이언트가
// 호스트 키 불일치로 접속을 끊기 때문입니다.
func HostSigner(dir string) (ssh.Signer, error) {
	hostKeys.Lock()
	defer hostKeys.Unlock()
	if s, ok := hostKeys.m[dir]; ok {
		return s, nil
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	path := filepath.Join(dir, hostKeyFile)
	seed, err := os.ReadFile(path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		seed = make([]byte, ed25519.SeedSize)
		if _, err := rand.Read(seed); err != nil {
			return nil, err
		}
		if err := writeFileAtomic(path, seed); err != nil {
			return nil, err
		}
	case err != nil:
		return nil, err
	case len(seed) != ed25519.SeedSize:
		return nil, fmt.Errorf("%s is %d bytes, want %d; delete it to generate a new SSH host key", path, len(seed), ed25519.SeedSize)
	}
	signer, err := ssh.NewSignerFromKey(ed25519.NewKeyFromSeed(seed))
	if err != nil {
		return nil, err
	}
	if hostKeys.m == nil {
		hostKeys.m = map[string]ssh.Signer{}
	}
	hostKeys.m[dir] = signer
	return signer, nil
}

// HostKeyFingerprints 는 공개할 호스트 키 fingerprint 입니다. OpenSSH 와 최신 PuTTY 는 SHA256 을,
// 구버전 도구는 MD5 를 보여 줍니다.
func HostKeyFingerprints(dir string) (sha256, md5 string, err error) {
	s, err := HostSigner(dir)
	if err != nil {
		return "", "", err
	}
	return ssh.FingerprintSHA256(s.PublicKey()), ssh.FingerprintLegacyMD5(s.PublicKey()), nil
}

func writeFileAtomic(path string, b []byte) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	// 소유자를 디렉터리에 맞춥니다. 프록시(root)가 실행 중에 만든 0600 파일도 상태 디렉터리의 주인인
	// 운영자가 읽고 고칠 수 있어야 합니다(TOFU 기록 초기화). 실패해도 동작에는 영향이 없습니다.
	if st, err := os.Stat(filepath.Dir(path)); err == nil {
		if sys, ok := st.Sys().(*syscall.Stat_t); ok {
			_ = os.Chown(tmp, int(sys.Uid), int(sys.Gid))
		}
	}
	return os.Rename(tmp, path)
}

var tofuMu sync.Mutex

func loadKnownUpstreams(dir string) (map[string]string, error) {
	b, err := os.ReadFile(filepath.Join(dir, knownUpstreamsFile))
	if errors.Is(err, fs.ErrNotExist) {
		return map[string]string{}, nil
	}
	if err != nil {
		return nil, err
	}
	m := map[string]string{}
	if err := json.Unmarshal(b, &m); err != nil {
		return nil, fmt.Errorf("%s: %w", knownUpstreamsFile, err)
	}
	return m, nil
}

// UpstreamKeyChanged 는 dst 의 서버 키 지문 fp 가 처음 기록한 것과 다른지 알려 줍니다. 기록은
// 바꾸지 않습니다.
func UpstreamKeyChanged(dir string, dst netip.AddrPort, fp string) (previous string, changed bool) {
	tofuMu.Lock()
	defer tofuMu.Unlock()
	m, err := loadKnownUpstreams(dir)
	if err != nil {
		return "", false
	}
	old, ok := m[dst.String()]
	return old, ok && fp != "" && old != fp
}

// trustUpstreamKey 는 dst 에서 본 서버 키를 TOFU 로 확인합니다. 처음 보는 목적지면 기록합니다.
// 다르면 이전 지문과 changed=true 를 돌려주며 기록은 그대로 둡니다. 그래야 운영자가 확인해서
// 지우기 전까지 매번 경고(또는 차단)합니다. 오류는 기록하지 못했다는 뜻입니다.
func trustUpstreamKey(dir string, dst netip.AddrPort, fp string) (previous string, changed bool, err error) {
	tofuMu.Lock()
	defer tofuMu.Unlock()
	m, err := loadKnownUpstreams(dir)
	if err != nil {
		return "", false, err
	}
	if old, ok := m[dst.String()]; ok {
		return old, old != fp, nil
	}
	if len(m) >= maxKnownUpstreams {
		return "", false, fmt.Errorf("%s is full (%d entries); new servers are not pinned", knownUpstreamsFile, len(m))
	}
	m[dst.String()] = fp
	b, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return "", false, err
	}
	return "", false, writeFileAtomic(filepath.Join(dir, knownUpstreamsFile), b)
}
