package tlsmitm

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/x509"
	"testing"
	"time"
)

// 리프는 ECDSA P-256 키 하나를 같이 쓰고 7일 동안 유효하며, SNI 는 DNS SAN, IP 접속은 IP SAN 에
// 넣습니다(PRD §8.1).
func TestLeafKeyValidityAndSAN(t *testing.T) {
	ca, err := LoadOrCreate(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	a, err := ca.CertFor("a.example")
	if err != nil {
		t.Fatal(err)
	}
	b, err := ca.CertFor("192.0.2.7")
	if err != nil {
		t.Fatal(err)
	}
	pa, ok := a.Leaf.PublicKey.(*ecdsa.PublicKey)
	if !ok || pa.Curve != elliptic.P256() {
		t.Fatalf("leaf key %T", a.Leaf.PublicKey)
	}
	if !pa.Equal(b.Leaf.PublicKey) || a.PrivateKey != b.PrivateKey {
		t.Fatal("leaves must share one key")
	}
	if life := time.Until(a.Leaf.NotAfter); life > 7*24*time.Hour || life < 7*24*time.Hour-time.Minute {
		t.Fatalf("validity %v", life)
	}
	if !a.Leaf.NotBefore.Before(time.Now().Add(-30 * time.Minute)) {
		t.Fatal("NotBefore must be backdated for clock skew")
	}
	if len(a.Leaf.DNSNames) != 1 || a.Leaf.DNSNames[0] != "a.example" {
		t.Fatalf("DNS SAN %v", a.Leaf.DNSNames)
	}
	if len(b.Leaf.IPAddresses) != 1 || b.Leaf.IPAddresses[0].String() != "192.0.2.7" || len(b.Leaf.DNSNames) != 0 {
		t.Fatalf("IP SAN %v %v", b.Leaf.IPAddresses, b.Leaf.DNSNames)
	}
	roots := x509.NewCertPool()
	roots.AddCert(ca.cert)
	if _, err := a.Leaf.Verify(x509.VerifyOptions{Roots: roots, DNSName: "a.example"}); err != nil {
		t.Fatal(err)
	}

	other, err := LoadOrCreate(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	o, _ := other.CertFor("a.example")
	if pa.Equal(o.Leaf.PublicKey) {
		t.Fatal("the leaf key must be generated, not fixed")
	}
}

// 프로세스가 유효기간보다 오래 돌아도 만료된 인증서를 내주면 안 됩니다.
func TestExpiringLeafIsReissued(t *testing.T) {
	ca, err := LoadOrCreate(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	ca.now = func() time.Time { return now }
	first, _ := ca.CertFor("a.example")

	now = now.Add(5 * 24 * time.Hour)
	if again, _ := ca.CertFor("a.example"); again != first {
		t.Fatal("a leaf with more than a day left should be reused")
	}
	now = now.Add(36 * time.Hour) // 만료까지 12시간
	second, _ := ca.CertFor("a.example")
	if second == first || !second.Leaf.NotAfter.After(now.Add(6*24*time.Hour)) {
		t.Fatalf("not reissued: %v", second.Leaf.NotAfter)
	}
	ca.mu.Lock()
	n := ca.lru.Len()
	ca.mu.Unlock()
	if n != 1 {
		t.Fatalf("cache entries %d", n)
	}
}

// RSA 리프는 ECDSA 를 쓸 수 없는 클라이언트용입니다. 키는 처음 필요할 때 한 번 만들어 같이 쓰고, 유효기간·
// SAN 은 ECDSA 리프와 같으며, 정적 RSA 키 교환을 위해 keyEncipherment 가 있어야 합니다.
func TestRSALeaf(t *testing.T) {
	ca, err := LoadOrCreate(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ca.CertFor("a.example"); err != nil {
		t.Fatal(err)
	}
	if ca.rsaKey != nil {
		t.Fatal("the RSA key must be created only when needed")
	}
	a, err := ca.leaf("a.example", LeafRSA)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := ca.leaf("192.0.2.7", LeafRSA)
	pub, ok := a.Leaf.PublicKey.(*rsa.PublicKey)
	if !ok || pub.N.BitLen() != 2048 {
		t.Fatalf("leaf key %T", a.Leaf.PublicKey)
	}
	if !pub.Equal(b.Leaf.PublicKey) || a.PrivateKey != b.PrivateKey {
		t.Fatal("RSA leaves must share one key")
	}
	want := x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment
	if a.Leaf.KeyUsage != want {
		t.Fatalf("key usage %v", a.Leaf.KeyUsage)
	}
	if life := time.Until(a.Leaf.NotAfter); life > 7*24*time.Hour || life < 7*24*time.Hour-time.Minute {
		t.Fatalf("validity %v", life)
	}
	if len(a.Leaf.DNSNames) != 1 || a.Leaf.DNSNames[0] != "a.example" || len(b.Leaf.IPAddresses) != 1 {
		t.Fatalf("SAN %v %v", a.Leaf.DNSNames, b.Leaf.IPAddresses)
	}
	roots := x509.NewCertPool()
	roots.AddCert(ca.cert)
	if _, err := a.Leaf.Verify(x509.VerifyOptions{Roots: roots, DNSName: "a.example"}); err != nil {
		t.Fatal(err)
	}
	// 같은 이름의 두 종류는 따로 캐시합니다. 클라이언트가 보내는 SNI 로 상대 종류의 항목을 덮을 수 없어야 합니다.
	ec, _ := ca.CertFor("a.example")
	if _, isRSA := ec.Leaf.PublicKey.(*rsa.PublicKey); isRSA {
		t.Fatal("the RSA leaf replaced the ECDSA one")
	}
	if _, err := ca.CertFor("rsa|a.example"); err != nil {
		t.Fatal(err)
	}
	if again, _ := ca.leaf("a.example", LeafRSA); again != a {
		t.Fatal("an ECDSA request for a crafted name replaced the cached RSA leaf")
	}

	now := time.Now().Add(6*24*time.Hour + time.Hour)
	ca.now = func() time.Time { return now }
	renewed, _ := ca.leaf("a.example", LeafRSA)
	if renewed == a || !renewed.Leaf.NotAfter.After(now.Add(6*24*time.Hour)) {
		t.Fatal("an expiring RSA leaf must be reissued")
	}
}
