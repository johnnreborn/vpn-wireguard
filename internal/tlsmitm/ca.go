// Package tlsmitm 은 TLS 를 종단하고 다시 맺는 데 쓰는 로컬 인증 기관(CA)을 담고
// 있습니다. CA 인증서는 한 번 생성해서 영속화하며, VPN 클라이언트가 이를 신뢰하므로(루트로
// 설치됨) 가로챈 TLS 에도 경고가 표시되지 않습니다. 리프 인증서는 SNI/호스트마다 필요할 때
// 발급하고 캐시합니다.
package tlsmitm

import (
	"container/list"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// maxLeafCache 는 캐시하는 리프 인증서의 최대 개수입니다. 리프 발급마다 키를 새로 생성하므로,
// 터널 안 클라이언트가 서로 다른 SNI/목적지로 TLS 를 많이 열어도 메모리와 CPU 가 무한히 늘지
// 않도록 LRU 로 가장 오래 안 쓴 것부터 버립니다. 버려진 이름은 다음에 쓰일 때 다시 발급됩니다.
const maxLeafCache = 1024

type CA struct {
	dir     string
	cert    *x509.Certificate
	key     *ecdsa.PrivateKey
	certPEM []byte

	mu    sync.Mutex
	cache map[string]*list.Element // name -> *lruEntry 를 담은 리스트 원소
	lru   *list.List               // 앞이 가장 최근, 뒤가 가장 오래됨
}

// lruEntry 는 LRU 리스트의 한 원소입니다.
type lruEntry struct {
	name string
	cert *tls.Certificate
}

// LoadOrCreate 는 dir 에서 ca.crt/ca.key 를 로드하고, 처음 실행할 때는 새로 생성합니다.
func LoadOrCreate(dir string) (*CA, error) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	certPath := filepath.Join(dir, "ca.crt")
	keyPath := filepath.Join(dir, "ca.key")

	if fileExists(certPath) && fileExists(keyPath) {
		return load(dir, certPath, keyPath)
	}
	return create(dir, certPath, keyPath)
}

func load(dir, certPath, keyPath string) (*CA, error) {
	certPEM, err := os.ReadFile(certPath)
	if err != nil {
		return nil, err
	}
	keyPEM, err := os.ReadFile(keyPath)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(certPEM)
	if block == nil {
		return nil, fmt.Errorf("ca.crt: bad PEM")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, err
	}
	kb, _ := pem.Decode(keyPEM)
	if kb == nil {
		return nil, fmt.Errorf("ca.key: bad PEM")
	}
	key, err := x509.ParseECPrivateKey(kb.Bytes)
	if err != nil {
		return nil, err
	}
	return newCA(dir, cert, key, certPEM), nil
}

func create(dir, certPath, keyPath string) (*CA, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: randSerial(),
		Subject: pkix.Name{
			CommonName:   "VPN Audit Proxy Root CA",
			Organization: []string{"VPN Audit Proxy"},
		},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().AddDate(10, 0, 0),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLenZero:        true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, err
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})

	if err := os.WriteFile(certPath, certPEM, 0o644); err != nil {
		return nil, err
	}
	if err := os.WriteFile(keyPath, keyPEM, 0o600); err != nil {
		return nil, err
	}
	return newCA(dir, cert, key, certPEM), nil
}

// newCA 는 빈 LRU 캐시를 가진 CA 를 만듭니다.
func newCA(dir string, cert *x509.Certificate, key *ecdsa.PrivateKey, certPEM []byte) *CA {
	return &CA{dir: dir, cert: cert, key: key, certPEM: certPEM, cache: map[string]*list.Element{}, lru: list.New()}
}

// CertPath 는 CA 인증서가 디스크에 있는 경로를 반환합니다(운영자 출력용).
func (c *CA) CertPath() string { return filepath.Join(c.dir, "ca.crt") }

// CertFor 는 name(호스트 이름 또는 IP)에 유효하고 CA 가 서명한 ECDSA P-256 리프 인증서를 반환하며,
// 처음 사용할 때 발급해서 캐시합니다. 최신 클라이언트는 모두 이것을 씁니다.
func (c *CA) CertFor(name string) (*tls.Certificate, error) { return c.certFor(name, false) }

// CertForHello 는 클라이언트의 ClientHello 에 맞는 리프를 고릅니다. 기본은 ECDSA 이고, 클라이언트가
// ECDSA 인증서로는 핸드셰이크할 수 없을 때만(RSA 인증 스위트만 쓰는 레거시 클라이언트: 구형 Java·
// 임베디드 TLS 스택 등) RSA 리프를 발급합니다. RSA 키 생성은 비싸므로 필요한 이름에만, 한 번만
// 만들어 같은 LRU 에 캐시합니다. 둘 다 맞지 않으면 ECDSA 를 돌려주고 핸드셰이크가 판정하게 둡니다.
func (c *CA) CertForHello(name string, hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	ec, err := c.certFor(name, false)
	if err != nil || hello == nil || hello.SupportsCertificate(ec) == nil {
		return ec, err
	}
	rc, err := c.certFor(name, true)
	if err != nil {
		return ec, nil
	}
	if hello.SupportsCertificate(rc) == nil {
		return rc, nil
	}
	return ec, nil
}

func (c *CA) certFor(name string, rsaKey bool) (*tls.Certificate, error) {
	key := name
	if rsaKey {
		key = "rsa|" + name
	}
	c.mu.Lock()
	if el, ok := c.cache[key]; ok {
		c.lru.MoveToFront(el)
		tc := el.Value.(*lruEntry).cert
		c.mu.Unlock()
		return tc, nil
	}
	c.mu.Unlock()

	var priv crypto.Signer
	var err error
	if rsaKey {
		priv, err = rsa.GenerateKey(rand.Reader, 2048)
	} else {
		priv, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	}
	if err != nil {
		return nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: randSerial(),
		Subject:      pkix.Name{CommonName: name},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().AddDate(1, 0, 0),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	if ip := net.ParseIP(name); ip != nil {
		tmpl.IPAddresses = []net.IP{ip}
	} else {
		tmpl.DNSNames = []string{name}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, c.cert, priv.Public(), c.key)
	if err != nil {
		return nil, err
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	tc := &tls.Certificate{
		Certificate: [][]byte{der, c.cert.Raw},
		PrivateKey:  priv,
		Leaf:        leaf, // SupportsCertificate 가 핸드셰이크마다 다시 파싱하지 않게 합니다
	}
	c.mu.Lock()
	// 발급하는 사이 다른 고루틴이 같은 이름을 먼저 넣었을 수 있습니다. 그러면 그것을 재사용합니다.
	if el, ok := c.cache[key]; ok {
		c.lru.MoveToFront(el)
		tc = el.Value.(*lruEntry).cert
	} else {
		c.cache[key] = c.lru.PushFront(&lruEntry{name: key, cert: tc})
		for c.lru.Len() > maxLeafCache {
			oldest := c.lru.Back()
			c.lru.Remove(oldest)
			delete(c.cache, oldest.Value.(*lruEntry).name)
		}
	}
	c.mu.Unlock()
	return tc, nil
}

// ModernCipherSuites 는 Go 가 안전하다고 분류한 스위트(ECDHE 키 교환, AEAD 또는 AES-CBC-SHA)만의
// 목록입니다. go.mod 의 Go 버전에 따라 달라지는 기본값(예: go 1.22 기본값에는 3DES 가 남아 있음)에
// 기대지 않고, 업스트림에 처음 제안하는 스위트를 명시하는 데 씁니다.
func ModernCipherSuites() []uint16 {
	var ids []uint16
	for _, s := range tls.CipherSuites() {
		ids = append(ids, s.ID)
	}
	return ids
}

// CompatCipherSuites 는 레거시 상대와도 TLS 1.0~1.2 를 맺을 수 있도록, Go 가 기본에서 뺀 스위트(정적
// RSA 키 교환, 3DES, CBC-SHA256)를 더한 목록입니다. RC4 는 넣지 않습니다. Go 는 이 목록을 "허용 집합"
// 으로만 쓰고 선호 순서는 자체 순서(ECDHE·AEAD 우선)를 따르므로, 최신 상대는 여전히 최신 스위트를
// 협상하고 레거시만 아는 상대만 레거시 스위트를 씁니다. TLS 1.3 스위트는 이 설정과 무관하게 켜져 있습니다.
func CompatCipherSuites() []uint16 {
	var ids []uint16
	for _, s := range tls.CipherSuites() {
		ids = append(ids, s.ID)
	}
	for _, s := range tls.InsecureCipherSuites() {
		if !strings.Contains(s.Name, "RC4") {
			ids = append(ids, s.ID)
		}
	}
	return ids
}

func randSerial() *big.Int {
	max := new(big.Int).Lsh(big.NewInt(1), 128)
	n, _ := rand.Int(rand.Reader, max)
	if n == nil {
		return big.NewInt(time.Now().UnixNano())
	}
	return n
}

func fileExists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}
