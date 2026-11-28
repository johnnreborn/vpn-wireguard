package httpproxy

// 이 파일은 압축 본문을 다룹니다(PRD §9.1). 본문은 원본 인코딩 그대로 전달하고, 로깅할 때만
// 풉니다. 본문 변조 규칙이 인코딩된 본문에 걸릴 때만 풀어서 치환한 뒤 같은 인코딩으로 다시
// 압축합니다. 프록시가 풀 수 있는 것은 gzip, br, zstd 입니다.

import (
	"bytes"
	"compress/gzip"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync"

	"github.com/andybalholm/brotli"
	"github.com/klauspost/compress/zstd"

	"vpnproxy/internal/policy"
)

const (
	// bodySampleCap 은 감사 로그에 남기는 본문 앞부분의 크기입니다(PRD §11.2).
	bodySampleCap = 4096
	// redactSlack 은 남길 길이보다 더 읽는 양입니다. 잘리는 경계에 걸친 자격증명도 가릴 수 있게
	// 합니다.
	redactSlack = 1024
	// encodedSampleRaw 는 인코딩된 본문을 샘플링하려고 모으는 원본의 상한입니다. zstd 는 블록(최대
	// 128 KiB) 하나가 통째로 있어야 풀립니다.
	encodedSampleRaw = 132 << 10
	// maxDecodeWindow 는 zstd 디코더가 받아들이는 창 크기의 상한입니다(HTTP 의 권고 상한). 창 크기를
	// 크게 선언한 본문이 메모리를 키우지 못하게 합니다.
	maxDecodeWindow = 8 << 20
	// maxSampleDecodes 는 스트림 하나에서 샘플을 얻으려고 앞부분을 다시 푸는 횟수의 상한입니다.
	// 아주 잘게 끊긴 스트림이 CPU 를 쓰게 만들 수 없게 합니다.
	maxSampleDecodes = 128
	// maxRecodePrelude 는 첫 출력이 나오기 전에 실패하면 원본을 그대로 돌려주려고 보관하는 원본의
	// 상한입니다.
	maxRecodePrelude = 1 << 20
)

var errBodyTooLarge = errors.New("decoded body is larger than the rewrite limit")

// contentCoding 은 본문의 Content-Encoding 을 판별합니다. enc 는 ""(인코딩 없음), "gzip", "br",
// "zstd" 이고, ok 가 false 면 프록시가 풀 수 없는 인코딩(deflate, 여러 겹 등)입니다.
func contentCoding(h http.Header) (enc string, ok bool) {
	vs := h.Values("Content-Encoding")
	switch len(vs) {
	case 0:
		return "", true
	case 1:
	default:
		return "", false
	}
	switch e := strings.ToLower(strings.TrimSpace(vs[0])); e {
	case "", "identity":
		return "", true
	case "gzip", "x-gzip":
		return "gzip", true
	case "br", "zstd":
		return e, true
	}
	return "", false
}

// newDecoder 는 r 을 푸는 디코더입니다. 어느 것도 고루틴을 띄우지 않으므로 파서의 panic 은 호출한
// 고루틴의 recover 가 받습니다.
func newDecoder(enc string, r io.Reader) (io.ReadCloser, error) {
	switch enc {
	case "gzip":
		return gzip.NewReader(r)
	case "br":
		return io.NopCloser(brotli.NewReader(r)), nil
	case "zstd":
		d, err := zstd.NewReader(r, zstd.WithDecoderConcurrency(1), zstd.WithDecoderMaxWindow(maxDecodeWindow),
			zstd.WithDecoderLowmem(true))
		if err != nil {
			return nil, err
		}
		return d.IOReadCloser(), nil
	}
	return nil, errors.New("unsupported content encoding " + enc)
}

type flushWriteCloser interface {
	io.WriteCloser
	Flush() error
}

func newEncoder(enc string, w io.Writer) (flushWriteCloser, error) {
	switch enc {
	case "gzip":
		return gzip.NewWriter(w), nil
	case "br":
		return brotli.NewWriterLevel(w, 5), nil // 기본 수준(11)은 실시간 중계에는 너무 느립니다
	case "zstd":
		return zstd.NewWriter(w, zstd.WithEncoderConcurrency(1), zstd.WithWindowSize(1<<20))
	}
	return nil, errors.New("unsupported content encoding " + enc)
}

// decodePrefix 는 인코딩된 본문의 앞부분 raw 를 풀어 최대 n 바이트를 돌려줍니다. raw 는 중간에서
// 잘려 있어도 되고, 풀린 것이 있으면 오류가 아닙니다. n 바이트만 풀고 멈추므로 압축 폭탄이
// 메모리를 키우지 못합니다.
func decodePrefix(enc string, raw []byte, n int) ([]byte, error) {
	d, err := newDecoder(enc, bytes.NewReader(raw))
	if err != nil {
		return nil, err
	}
	defer d.Close()
	out := make([]byte, n)
	got, err := io.ReadFull(d, out)
	if got > 0 || errors.Is(err, io.EOF) {
		return out[:got], nil
	}
	return nil, err
}

// decodeAll 은 본문 전체를 풉니다. 푼 크기가 limit 을 넘으면 실패합니다.
func decodeAll(enc string, raw []byte, limit int) ([]byte, error) {
	d, err := newDecoder(enc, bytes.NewReader(raw))
	if err != nil {
		return nil, err
	}
	defer d.Close()
	out, err := io.ReadAll(io.LimitReader(d, int64(limit)+1))
	if err != nil {
		return nil, err
	}
	if len(out) > limit {
		return nil, errBodyTooLarge
	}
	return out, nil
}

func encodeAll(enc string, b []byte) ([]byte, error) {
	var buf bytes.Buffer
	w, err := newEncoder(enc, &buf)
	if err != nil {
		return nil, err
	}
	if _, err := w.Write(b); err != nil {
		return nil, err
	}
	if err := w.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// rewriteBody 는 modBodyCap 바이트까지 버퍼링해서 치환을 적용하고, 새 본문과 그 길이를
// 반환합니다. 인코딩된 본문은 풀어서 치환한 뒤 같은 인코딩(enc)으로 다시 압축합니다. 상한보다 크거나
// 풀 수 없는 본문은 원본 그대로 돌려주므로(ok=false), 큰 다운로드·업로드가 버퍼링되는 일도, 본문이
// 망가지는 일도 없습니다.
func rewriteBody(rc io.ReadCloser, enc string, subs []policy.BodySub) (io.ReadCloser, int64, bool) {
	if rc == nil {
		return rc, 0, false
	}
	head, err := io.ReadAll(io.LimitReader(rc, modBodyCap+1))
	if err != nil || len(head) > modBodyCap {
		return &joinReadCloser{r: io.MultiReader(bytes.NewReader(head), rc), c: rc}, -1, false
	}
	_ = rc.Close()
	original := func(ok bool) (io.ReadCloser, int64, bool) {
		return io.NopCloser(bytes.NewReader(head)), int64(len(head)), ok
	}
	plain := head
	if enc != "" {
		if plain, err = decodeAll(enc, head, modBodyCap); err != nil {
			return original(false)
		}
	}
	changed := plain
	for _, s := range subs {
		changed = s.Apply(changed)
	}
	if bytes.Equal(changed, plain) {
		return original(true) // 바꿀 것이 없으면 다시 압축하지 않고 원본을 보냅니다
	}
	if enc != "" {
		if changed, err = encodeAll(enc, changed); err != nil {
			return original(false)
		}
	}
	return io.NopCloser(bytes.NewReader(changed)), int64(len(changed)), true
}

// --- 샘플링 ---------------------------------------------------------------------

// sampleText 는 본문 앞부분을 로그에 남길 형태로 만듭니다. 자르기 전에 자격증명을 가립니다.
func sampleText(b []byte) string {
	s := redactCreds(string(b))
	if len(s) > bodySampleCap {
		s = s[:bodySampleCap]
	}
	return s
}

// bodySample 은 지나가는 본문의 앞부분을 모읍니다. 인코딩된 본문은 원본 바이트를 모아 두었다가
// 로그를 남길 때만 풉니다. 요청 본문은 transport 의 고루틴이 쓰는 동안 응답 쪽에서 읽을 수 있으므로
// 잠금이 필요합니다.
type bodySample struct {
	enc   string
	limit int

	mu  sync.Mutex
	raw []byte
}

func newBodySample(enc string) *bodySample {
	limit := bodySampleCap + redactSlack
	if enc != "" {
		limit = encodedSampleRaw
	}
	return &bodySample{enc: enc, limit: limit}
}

func (s *bodySample) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if room := s.limit - len(s.raw); room > 0 {
		s.raw = append(s.raw, p[:min(room, len(p))]...)
	}
	return len(p), nil
}

// text 는 로그에 남길 앞부분입니다. 인코딩된 본문을 풀 수 없으면 오류입니다. nil 은 빈 문자열입니다.
func (s *bodySample) text() (string, error) {
	if s == nil {
		return "", nil
	}
	s.mu.Lock()
	raw := append([]byte(nil), s.raw...)
	s.mu.Unlock()
	if s.enc == "" || len(raw) == 0 {
		return sampleText(raw), nil
	}
	plain, err := decodePrefix(s.enc, raw, bodySampleCap+redactSlack)
	if err != nil {
		return "", err
	}
	return sampleText(plain), nil
}

// encodedTap 은 인코딩된 스트림(chunked, SSE)을 그대로 전달하면서, 지금까지 받은 앞부분을 풀어 새로
// 풀린 만큼을 로그에 남깁니다. 전달에는 영향이 없고, 상한에 닿으면 멈춥니다.
type encodedTap struct {
	io.ReadCloser
	tag        reqTag
	event, enc string

	raw      []byte
	logged   int
	attempts int
	lastErr  error
	done     bool
}

func newEncodedTap(rc io.ReadCloser, enc, event string, tag reqTag) *encodedTap {
	return &encodedTap{ReadCloser: rc, tag: tag, event: event, enc: enc}
}

func (t *encodedTap) Read(p []byte) (int, error) {
	n, err := t.ReadCloser.Read(p)
	if n > 0 && !t.done {
		t.raw = append(t.raw, p[:min(n, encodedSampleRaw-len(t.raw))]...)
		t.sample()
	}
	if err != nil {
		t.finish()
	}
	return n, err
}

func (t *encodedTap) Close() error {
	t.finish()
	return t.ReadCloser.Close()
}

func (t *encodedTap) sample() {
	t.attempts++
	plain, err := decodePrefix(t.enc, t.raw, sseSampleMax)
	t.lastErr = err
	if len(plain) > t.logged {
		t.tag.log(t.event, "sample", redactCreds(string(plain[t.logged:])), "streamed", true, "encoding", t.enc)
		t.logged = len(plain)
	}
	if t.logged >= sseSampleMax || len(t.raw) >= encodedSampleRaw || t.attempts >= maxSampleDecodes {
		t.finish()
	}
}

func (t *encodedTap) finish() {
	if t.done {
		return
	}
	t.done = true
	if t.logged == 0 && t.lastErr != nil {
		t.tag.log("response-encoded", "encoding", t.enc, "reason", "could not decode: "+t.lastErr.Error())
	}
	t.raw = nil
}

// --- 스트림 재인코딩 ------------------------------------------------------------

// encodingReader 는 src 를 읽는 대로 압축해서 바로 플러시합니다. 고루틴 없이 읽는 쪽이 끌어갑니다.
type encodingReader struct {
	src io.Reader
	enc flushWriteCloser
	buf bytes.Buffer
	tmp []byte
	err error
}

func (r *encodingReader) Read(p []byte) (int, error) {
	for r.buf.Len() == 0 && r.err == nil {
		n, err := r.src.Read(r.tmp)
		if n > 0 {
			if _, werr := r.enc.Write(r.tmp[:n]); werr != nil {
				r.err = werr
				break
			}
			if ferr := r.enc.Flush(); ferr != nil {
				r.err = ferr
				break
			}
		}
		if err != nil {
			if err == io.EOF {
				if cerr := r.enc.Close(); cerr != nil {
					err = cerr
				}
			}
			r.err = err // 풀기 실패나 업스트림 오류는 그대로 전달해, 잘린 응답이 완성된 것처럼 보이지 않게 합니다
		}
	}
	if r.buf.Len() > 0 {
		return r.buf.Read(p)
	}
	return 0, r.err
}

// preludeReader 는 recording 인 동안 읽은 원본을 보관합니다.
type preludeReader struct {
	r         io.Reader
	prelude   []byte
	recording bool
	overflow  bool
}

func (p *preludeReader) Read(b []byte) (int, error) {
	n, err := p.r.Read(b)
	if p.recording && n > 0 {
		if len(p.prelude)+n > maxRecodePrelude {
			p.recording, p.overflow, p.prelude = false, true, nil
		} else {
			p.prelude = append(p.prelude, b[:n]...)
		}
	}
	return n, err
}

// recodingBody 는 인코딩된 스트림을 풀어 리터럴 치환을 적용하고 같은 인코딩으로 다시 압축합니다.
// 버퍼링하지 않고 받은 만큼 풀어 바로 내보냅니다. 첫 출력이 나오기 전에 풀기에 실패하면 원본
// 바이트를 그대로 전달합니다(가용성).
type recodingBody struct {
	orig       io.ReadCloser
	enc, event string
	subs       [][2][]byte
	tag        reqTag

	out     io.Reader
	src     *preludeReader
	dec     io.Closer
	started bool
}

func newRecodingBody(rc io.ReadCloser, enc string, subs [][2][]byte, event string, tag reqTag) *recodingBody {
	return &recodingBody{orig: rc, enc: enc, subs: subs, event: event, tag: tag}
}

func (b *recodingBody) Read(p []byte) (int, error) {
	if b.started {
		return b.out.Read(p)
	}
	b.started = true
	b.src = &preludeReader{r: b.orig, recording: true}
	chain, err := b.chain()
	var n int
	if err == nil {
		n, err = chain.Read(p)
		if n > 0 || err == nil || err == io.EOF {
			b.out, b.src.recording, b.src.prelude = chain, false, nil
			return n, err
		}
	}
	if b.src.overflow {
		return 0, err
	}
	b.tag.log("modify-response", "bodyRewritten", false, "encoding", b.enc, "reason", "could not decode: "+err.Error())
	b.out = io.MultiReader(bytes.NewReader(b.src.prelude), b.orig)
	b.src.recording = false
	return b.out.Read(p)
}

func (b *recodingBody) chain() (io.Reader, error) {
	dec, err := newDecoder(b.enc, b.src)
	if err != nil {
		return nil, err
	}
	b.dec = dec
	plain := newStreamReplacer(dec, b.subs, b.event, b.tag)
	r := &encodingReader{src: plain, tmp: make([]byte, 16<<10)}
	if r.enc, err = newEncoder(b.enc, &r.buf); err != nil {
		return nil, err
	}
	return r, nil
}

func (b *recodingBody) Close() error {
	if b.dec != nil {
		_ = b.dec.Close()
	}
	return b.orig.Close()
}
