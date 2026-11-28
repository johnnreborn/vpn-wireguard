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

// maxLeafCache 는 캐시하는 리프 인증서의 최대 개수입니다. 터널 안 클라이언트가 서로 다른
// SNI/목적지로 TLS 를 많이 열어도 메모리가 무한히 늘지 않도록 LRU 로 가장 오래 안 쓴 것부터
// 버립니다. 버려진 이름은 다음에 쓰일 때 다시 발급됩니다.
const maxLeafCache = 1024

const (
	// leafValidity 는 리프 인증서의 유효기간입니다(PRD §8.1).
	leafValidity = 7 * 24 * time.Hour
	// leafBackdate 는 클라이언트 시계가 늦어도 "아직 유효하지 않은" 인증서가 되지 않도록
	// NotBefore 를 앞당기는 시간입니다.
	leafBackdate = time.Hour
	// leafRenewBefore 안에 만료되는 캐시 항목은 다시 발급합니다. 프로세스가 유효기간보다 오래
	// 돌아도 만료된 인증서를 내주지 않고, 클라이언트 시계가 조금 빨라도 통과합니다.
	leafRenewBefore = 24 * time.Hour
	// probeName 은 클라이언트가 리프를 쓸 수 있는지 판정할 때 쓰는 인증서의 이름입니다.
	probeName = "probe.invalid"
	// rsaLeafBits 는 ECDSA 를 쓸 수 없는 클라이언트에게 주는 리프의 RSA 키 크기입니다.
	rsaLeafBits = 2048
)

// LeafType 은 리프 인증서의 키 종류입니다.
type LeafType int

const (
	LeafECDSA LeafType = iota // 기본. 대부분의 클라이언트
	LeafRSA                   // ECDSA 를 쓸 수 없는 레거시 클라이언트(RSA 인증 스위트만 제안)
	LeafNone                  // 어느 리프도 쓸 수 없음
)

type CA struct {
	dir     string
	cert    *x509.Certificate
	key     *ecdsa.PrivateKey
	certPEM []byte
	// leafKey 는 ECDSA 리프가 같이 쓰는 P-256 키입니다(PRD §8.1). 프로세스마다 새로 만들고 저장하지
	// 않습니다.
	leafKey *ecdsa.PrivateKey
	// rsaKey 는 RSA 리프가 같이 쓰는 키입니다. RSA 키 생성은 비싸고 필요한 클라이언트가 드물어, 처음
	// 필요할 때 한 번만 만듭니다. 마찬가지로 저장하지 않습니다.
	rsaOnce sync.Once
	rsaKey  *rsa.PrivateKey
	rsaErr  error
	now     func() time.Time // 테스트에서 시간을 바꿉니다

	mu    sync.Mutex
	cache map[cacheKey]*list.Element // -> *lruEntry 를 담은 리스트 원소
	lru   *list.List                 // 앞이 가장 최근, 뒤가 가장 오래됨
}

// cacheKey 는 이름과 키 종류입니다. 이름은 클라이언트가 보낸 SNI 이므로, 이름에 접두사를 붙여 구분하면
// 그런 SNI 를 보내 다른 클라이언트의 캐시 항목을 덮을 수 있습니다.
type cacheKey struct {
	name string
	leaf LeafType
}

// lruEntry 는 LRU 리스트의 한 원소입니다.
type lruEntry struct {
	key  cacheKey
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
	return newCA(dir, cert, key, certPEM)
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
	return newCA(dir, cert, key, certPEM)
}

// newCA 는 새 리프 키와 빈 LRU 캐시를 가진 CA 를 만듭니다.
func newCA(dir string, cert *x509.Certificate, key *ecdsa.PrivateKey, certPEM []byte) (*CA, error) {
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("leaf key: %w", err)
	}
	return &CA{dir: dir, cert: cert, key: key, certPEM: certPEM, leafKey: leafKey, now: time.Now,
		cache: map[cacheKey]*list.Element{}, lru: list.New()}, nil
}

// CertPath 는 CA 인증서가 디스크에 있는 경로를 반환합니다(운영자 출력용).
func (c *CA) CertPath() string { return filepath.Join(c.dir, "ca.crt") }

// CertFor 는 name(호스트 이름 또는 IP)에 유효하고 CA 가 서명한 ECDSA 리프 인증서를 반환합니다.
func (c *CA) CertFor(name string) (*tls.Certificate, error) { return c.leaf(name, LeafECDSA) }

// CertForHello 는 name 의 리프를 hello 의 클라이언트가 쓸 수 있는 종류로 반환합니다. ECDSA 가 기본이고,
// ECDSA 를 쓸 수 없는 클라이언트에게만 RSA 리프를 줍니다. 어느 것도 쓸 수 없으면 ECDSA 리프를 돌려주고
// 핸드셰이크가 판정하게 둡니다. hello 는 프록시가 클라이언트에게 쓰는 설정(버전 하한 1.0, 호환
// 스위트)으로 받은 것이어야 합니다.
func (c *CA) CertForHello(name string, hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	if c.LeafFor(hello) == LeafRSA {
		return c.leaf(name, LeafRSA)
	}
	return c.leaf(name, LeafECDSA)
}

// LeafFor 는 hello 를 보낸 클라이언트에게 줄 리프의 종류를 고릅니다. hello 의 조건은 CertForHello 와
// 같습니다. 판정할 수 없으면(nil) LeafECDSA 를 돌려줘 평소대로 처리하게 합니다.
func (c *CA) LeafFor(hello *tls.ClientHelloInfo) LeafType {
	if hello == nil {
		return LeafECDSA
	}
	h := *hello
	h.ServerName = "" // 이름이 아니라 키 종류만 봅니다
	probe, err := c.leaf(probeName, LeafECDSA)
	if err != nil || h.SupportsCertificate(probe) == nil {
		return LeafECDSA
	}
	// RSA 키는 ECDSA 를 쓸 수 없는 클라이언트가 처음 올 때 만들어집니다.
	if probe, err = c.leaf(probeName, LeafRSA); err == nil && h.SupportsCertificate(probe) == nil {
		return LeafRSA
	}
	return LeafNone
}

// ClientSupportsLeaf 는 hello 를 보낸 클라이언트가 이 CA 의 리프(ECDSA 나 RSA)로 핸드셰이크할 수 있는지
// 알려 줍니다. 쓸 수 없는 연결은 핸드셰이크를 시작하기 전에 통과시켜야 합니다(시작한 뒤에는 되돌릴 수
// 없음). hello 는 transparent.PeekHello 가 돌려준 것이어야 합니다.
func (c *CA) ClientSupportsLeaf(hello *tls.ClientHelloInfo) bool { return c.LeafFor(hello) != LeafNone }

// leaf 는 name 의 kind 리프를 돌려줍니다. 발급 결과는 캐시해서 만료가 가까워질 때까지 재사용합니다.
func (c *CA) leaf(name string, kind LeafType) (*tls.Certificate, error) {
	key := cacheKey{name: name, leaf: kind}
	now := c.now()
	c.mu.Lock()
	if el, ok := c.cache[key]; ok {
		if tc := el.Value.(*lruEntry).cert; fresh(tc, now) {
			c.lru.MoveToFront(el)
			c.mu.Unlock()
			return tc, nil
		}
		c.lru.Remove(el)
		delete(c.cache, key)
	}
	c.mu.Unlock()

	tc, err := c.issue(name, kind, now)
	if err != nil {
		return nil, err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	// 발급하는 사이 다른 고루틴이 같은 이름을 먼저 넣었을 수 있습니다. 그러면 그것을 재사용합니다.
	if el, ok := c.cache[key]; ok {
		c.lru.MoveToFront(el)
		return el.Value.(*lruEntry).cert, nil
	}
	c.cache[key] = c.lru.PushFront(&lruEntry{key: key, cert: tc})
	for c.lru.Len() > maxLeafCache {
		oldest := c.lru.Back()
		c.lru.Remove(oldest)
		delete(c.cache, oldest.Value.(*lruEntry).key)
	}
	return tc, nil
}

// fresh 는 캐시한 리프를 그대로 써도 되는지 알려 줍니다.
func fresh(tc *tls.Certificate, now time.Time) bool {
	return now.Before(tc.Leaf.NotAfter.Add(-leafRenewBefore))
}

// signer 는 kind 리프의 개인키와 키 용도입니다.
func (c *CA) signer(kind LeafType) (crypto.Signer, x509.KeyUsage, error) {
	if kind != LeafRSA {
		return c.leafKey, x509.KeyUsageDigitalSignature, nil
	}
	c.rsaOnce.Do(func() { c.rsaKey, c.rsaErr = rsa.GenerateKey(rand.Reader, rsaLeafBits) })
	if c.rsaErr != nil {
		return nil, 0, fmt.Errorf("RSA leaf key: %w", c.rsaErr)
	}
	// 정적 RSA 키 교환은 클라이언트가 이 키로 암호화하므로 keyEncipherment 가 필요합니다.
	return c.rsaKey, x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment, nil
}

func (c *CA) issue(name string, kind LeafType, now time.Time) (*tls.Certificate, error) {
	priv, usage, err := c.signer(kind)
	if err != nil {
		return nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: randSerial(),
		Subject:      pkix.Name{CommonName: name},
		NotBefore:    now.Add(-leafBackdate),
		NotAfter:     now.Add(leafValidity),
		KeyUsage:     usage,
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
	return &tls.Certificate{
		Certificate: [][]byte{der, c.cert.Raw},
		PrivateKey:  priv,
		Leaf:        leaf, // SupportsCertificate 가 핸드셰이크마다 다시 파싱하지 않게 합니다
	}, nil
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

// Incompatible 은 TLS 핸드셰이크 오류가 프로토콜 버전·암호 스위트 비호환 때문인지 판별합니다(상대가 보낸
// 경고, 또는 상대가 고른 버전·스위트를 Go 가 거부한 오류). 인증서 문제나 연결 끊김은 해당하지 않습니다.
func Incompatible(err error) bool {
	if err == nil {
		return false
	}
	s := err.Error()
	for _, k := range []string{"handshake failure", "protocol version not supported", "insufficient security level",
		"unsupported protocol version", "unconfigured cipher suite", "no cipher suite supported", "no supported versions"} {
		if strings.Contains(s, k) {
			return true
		}
	}
	return false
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
