package tlsmitm

import (
	"fmt"
	"testing"
)

// 리프 캐시는 같은 이름에 대해 같은 인증서를 돌려주고, 상한을 넘으면 가장 오래 안 쓴 것부터
// 버려서 무한히 늘지 않아야 합니다.
func TestLeafCacheBoundedLRU(t *testing.T) {
	ca, err := LoadOrCreate(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	// 같은 이름은 캐시되어 동일한 포인터를 돌려줍니다.
	a1, _ := ca.CertFor("example.com")
	a2, _ := ca.CertFor("example.com")
	if a1 != a2 {
		t.Fatal("same name should return the cached certificate")
	}

	// "example.com" 을 계속 써서 최근 상태로 유지하면서 상한을 넘겨 채웁니다.
	for i := 0; i < maxLeafCache+50; i++ {
		if _, err := ca.CertFor(fmt.Sprintf("host-%d.test", i)); err != nil {
			t.Fatal(err)
		}
		if i%7 == 0 {
			_, _ = ca.CertFor("example.com")
		}
	}
	ca.mu.Lock()
	n := ca.lru.Len()
	_, hot := ca.cache[cacheKey{name: "example.com"}]
	ca.mu.Unlock()
	if n > maxLeafCache {
		t.Fatalf("cache grew past the bound: %d", n)
	}
	if !hot {
		t.Fatal("a name kept in use was evicted")
	}
	// 버려진 오래된 이름은 다시 발급되어 새 포인터가 나옵니다.
	if again, _ := ca.CertFor("host-0.test"); again == nil {
		t.Fatal("evicted name should be reissued")
	}
}
