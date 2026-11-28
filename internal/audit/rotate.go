package audit

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
)

const (
	logName       = "audit.log"
	rotatedPrefix = "audit-"
	rotatedSuffix = ".log"
	rotatedLayout = "20060102T150405.000000000Z"

	defaultMaxSizeMB     = 100
	defaultRetentionDays = 30
	defaultMaxFiles      = 20

	// maxActiveAge 가 지나면 크기와 관계없이 로테이션합니다. 트래픽이 적어 크기 상한에 닿지 않는
	// 파일에도 보존 기간이 적용되어야 합니다.
	maxActiveAge = 24 * time.Hour
)

// RotateLimits 는 로그 파일의 로테이션·보존 설정입니다. 0 은 기본값입니다.
type RotateLimits struct {
	MaxSizeMB     int
	RetentionDays int
	MaxFiles      int
}

// RotatingFile 은 크기(와 하루) 기준으로 로테이션하고, 보존 기간과 파일 수를 넘긴 파일을 지우는
// 감사 로그 파일입니다. 레코드 하나는 항상 한 번의 Write 로 오므로 줄 중간에서 나뉘지 않습니다.
type RotatingFile struct {
	dir string
	// OnCreate 는 새 파일을 만들 때 부릅니다(소유자 조정).
	OnCreate func(path string)
	now      func() time.Time

	mu        sync.Mutex
	maxBytes  int64
	retention time.Duration
	maxFiles  int
	f         *os.File
	size      int64
	opened    time.Time
	lastPrune time.Time
}

// OpenRotatingFile 은 dir 에 감사 로그 파일을 엽니다.
func OpenRotatingFile(dir string, limits RotateLimits, onCreate func(string)) (*RotatingFile, error) {
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return nil, err
	}
	r := &RotatingFile{dir: dir, OnCreate: onCreate, now: time.Now}
	r.SetLimits(limits)
	r.mu.Lock()
	defer r.mu.Unlock()
	if err := r.open(); err != nil {
		return nil, err
	}
	r.prune()
	return r, nil
}

// SetLimits 는 설정을 바꿉니다(정책 리로드).
func (r *RotatingFile) SetLimits(l RotateLimits) {
	if l.MaxSizeMB <= 0 {
		l.MaxSizeMB = defaultMaxSizeMB
	}
	if l.RetentionDays <= 0 {
		l.RetentionDays = defaultRetentionDays
	}
	if l.MaxFiles <= 0 {
		l.MaxFiles = defaultMaxFiles
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.maxBytes = int64(l.MaxSizeMB) << 20
	r.retention = time.Duration(l.RetentionDays) * 24 * time.Hour
	r.maxFiles = l.MaxFiles
}

func (r *RotatingFile) open() error {
	path := filepath.Join(r.dir, logName)
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o640)
	if err != nil {
		return err
	}
	st, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return err
	}
	r.f, r.size, r.opened = f, st.Size(), r.now()
	if st.Size() > 0 {
		// 이어 쓰는 파일의 나이는 알 수 없으므로 마지막 수정 시각을 씁니다.
		r.opened = st.ModTime()
	}
	if r.OnCreate != nil {
		r.OnCreate(path)
	}
	return nil
}

// Write 는 io.Writer 를 구현합니다.
func (r *RotatingFile) Write(p []byte) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.now()
	if r.f != nil && r.size > 0 && (r.size+int64(len(p)) > r.maxBytes || now.Sub(r.opened) >= maxActiveAge) {
		r.rotate()
	}
	if r.f == nil {
		if err := r.open(); err != nil {
			return 0, err
		}
	}
	n, err := r.f.Write(p)
	r.size += int64(n)
	if now.Sub(r.lastPrune) >= time.Hour {
		r.prune()
	}
	return n, err
}

func (r *RotatingFile) rotate() {
	_ = r.f.Close()
	r.f = nil
	old := filepath.Join(r.dir, logName)
	// 이름이 이미 있으면(같은 시각의 로테이션) 덮어쓰지 않도록 시각을 조금 늦춥니다.
	t := r.now().UTC()
	var next string
	for {
		next = filepath.Join(r.dir, rotatedPrefix+t.Format(rotatedLayout)+rotatedSuffix)
		if _, err := os.Lstat(next); os.IsNotExist(err) {
			break
		}
		t = t.Add(time.Nanosecond)
	}
	if err := os.Rename(old, next); err == nil {
		if err := r.open(); err == nil {
			r.prune()
		}
	}
}

// prune 은 보존 기간이 지났거나 파일 수 상한을 넘은 로테이션 파일을 지웁니다.
func (r *RotatingFile) prune() {
	now := r.now()
	r.lastPrune = now
	entries, err := os.ReadDir(r.dir)
	if err != nil {
		return
	}
	var rotated []string
	for _, e := range entries {
		if n := e.Name(); strings.HasPrefix(n, rotatedPrefix) && strings.HasSuffix(n, rotatedSuffix) {
			rotated = append(rotated, n)
		}
	}
	slices.Sort(rotated) // 이름의 시각 순 = 오래된 것부터
	for i, n := range rotated {
		stamp := strings.TrimSuffix(strings.TrimPrefix(n, rotatedPrefix), rotatedSuffix)
		t, err := time.Parse(rotatedLayout, stamp)
		if err != nil {
			continue // 우리가 만든 파일이 아닙니다
		}
		if now.Sub(t) > r.retention || len(rotated)-i > r.maxFiles {
			_ = os.Remove(filepath.Join(r.dir, n))
		}
	}
}

// Close 는 파일을 닫습니다.
func (r *RotatingFile) Close() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.f == nil {
		return nil
	}
	err := r.f.Close()
	r.f = nil
	return err
}
