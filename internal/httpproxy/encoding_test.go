package httpproxy

import (
	"bufio"
	"bytes"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strconv"
	"strings"
	"testing"
	"time"

	"vpnproxy/internal/config"
	"vpnproxy/internal/policy"
)

func encode(t testing.TB, enc string, b []byte) []byte {
	t.Helper()
	out, err := encodeAll(enc, b)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// rawGet 은 압축을 풀지 않는 클라이언트로 요청합니다.
func rawGet(t *testing.T, addr string, body io.Reader, hdr map[string]string) (*http.Response, []byte, error) {
	t.Helper()
	method := "GET"
	if body != nil {
		method = "POST"
	}
	req, err := http.NewRequest(method, "http://"+addr+"/", body)
	if err != nil {
		t.Fatal(err)
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := (&http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{DisableCompression: true}}).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	return resp, b, err
}

func serveBytes(t *testing.T, hdr map[string]string, body []byte, chunked bool) netip.AddrPort {
	t.Helper()
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		for k, v := range hdr {
			w.Header().Set(k, v)
		}
		if chunked {
			w.(http.Flusher).Flush()
		} else {
			// 지정하지 않으면 서버가 2KB 를 넘는 본문을 chunked 로 보내 유한 본문 경로를 시험하지 못합니다.
			w.Header().Set("Content-Length", strconv.Itoa(len(body)))
		}
		_, _ = w.Write(body)
	}))
	t.Cleanup(up.Close)
	return netip.MustParseAddrPort(up.Listener.Addr().String())
}

func replaceFoo() *config.Config {
	return &config.Config{Modify: config.ModifyConfig{HTTP: []config.HTTPModify{{
		Host: "*", ResponseBodyReplace: []config.BodySub{{Search: "foo", Replace: "bar"}},
		RequestBodyReplace: []config.BodySub{{Search: "foo", Replace: "bar"}},
	}}}}
}

// gzip, br, zstd 모두 원본 인코딩을 유지한 채 변조하고 평문을 샘플링합니다. 길이를 아는 본문과
// chunked 본문 둘 다입니다.
func TestEveryEncodingIsModifiedInPlace(t *testing.T) {
	plain := []byte("<p>foo and foo, encoded marker</p>" + strings.Repeat(" padding", 2000))
	want := bytes.ReplaceAll(plain, []byte("foo"), []byte("bar"))
	for _, enc := range []string{"gzip", "br", "zstd"} {
		for _, chunked := range []bool{false, true} {
			logs := captureAudit(t)
			up := serveBytes(t, map[string]string{"Content-Type": "text/html", "Content-Encoding": enc},
				encode(t, enc, plain), chunked)
			resp, raw, err := rawGet(t, serveLoop(t, up, replaceFoo()), nil, map[string]string{"Accept-Encoding": enc})
			if err != nil {
				t.Fatalf("%s chunked=%v: %v", enc, chunked, err)
			}
			got, derr := decodeAll(enc, raw, modBodyCap)
			if resp.Header.Get("Content-Encoding") != enc || derr != nil || !bytes.Equal(got, want) {
				t.Fatalf("%s chunked=%v: ce=%q err=%v got %d bytes", enc, chunked, resp.Header.Get("Content-Encoding"), derr, len(got))
			}
			waitLog(t, logs, "bar and bar, encoded marker")
		}
	}
}

// 변조 규칙이 없으면 바이트 하나 바꾸지 않고, Accept-Encoding 도 그대로 서버에 갑니다. 샘플은 앞부분
// 4KB 를 푼 것입니다.
func TestEncodedBodyIsForwardedUntouchedAndSampled(t *testing.T) {
	plain := []byte("sample-start " + strings.Repeat("a", 10000) + " sample-end")
	for _, enc := range []string{"gzip", "br", "zstd"} {
		for _, chunked := range []bool{false, true} {
			logs := captureAudit(t)
			wire := encode(t, enc, plain)
			seen := make(chan string, 1)
			up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				seen <- r.Header.Get("Accept-Encoding")
				w.Header().Set("Content-Type", "text/plain")
				w.Header().Set("Content-Encoding", enc)
				if chunked {
					w.(http.Flusher).Flush()
				} else {
					w.Header().Set("Content-Length", strconv.Itoa(len(wire)))
				}
				_, _ = w.Write(wire)
			}))
			_, raw, err := rawGet(t, serveLoop(t, netip.MustParseAddrPort(up.Listener.Addr().String()), &config.Config{}),
				nil, map[string]string{"Accept-Encoding": "zstd, br, gzip;q=0.5"})
			up.Close()
			if err != nil || !bytes.Equal(raw, wire) {
				t.Fatalf("%s chunked=%v: body altered (%v)", enc, chunked, err)
			}
			if got := <-seen; got != "zstd, br, gzip;q=0.5" {
				t.Fatalf("Accept-Encoding changed: %q", got)
			}
			waitLog(t, logs, "sample-start ")
			if strings.Contains(logs.String(), "sample-end") {
				t.Fatalf("%s: logged more than the sample", enc)
			}
			if n := strings.Count(logs.String(), "a"); n < 3900 || n > 5000 {
				t.Fatalf("%s chunked=%v: sample is about %d bytes, want 4KB", enc, chunked, n)
			}
		}
	}
}

// 압축한 SSE 를 변조해도 이벤트는 도착하는 즉시 전달되어야 합니다(버퍼링 금지).
func TestEncodedSSEIsRewrittenWithoutBuffering(t *testing.T) {
	for _, enc := range []string{"gzip", "br", "zstd"} {
		release := make(chan struct{})
		up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "text/event-stream")
			w.Header().Set("Content-Encoding", enc)
			ew, _ := newEncoder(enc, w)
			_, _ = io.WriteString(ew, "data: foo first\n\n")
			_ = ew.Flush()
			w.(http.Flusher).Flush()
			<-release // 두 번째 이벤트는 첫 번째를 받은 뒤에 보냅니다
			_, _ = io.WriteString(ew, "data: foo second\n\n")
			_ = ew.Close()
		}))
		addr := serveLoop(t, netip.MustParseAddrPort(up.Listener.Addr().String()), replaceFoo())
		resp, err := (&http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{DisableCompression: true}}).Get("http://" + addr + "/")
		if err != nil {
			t.Fatal(err)
		}
		dec, err := newDecoder(enc, resp.Body)
		if err != nil {
			t.Fatalf("%s: %v", enc, err)
		}
		br := bufio.NewReader(dec)
		line, err := br.ReadString('\n')
		if err != nil || line != "data: bar first\n" {
			t.Fatalf("%s: first event %q %v", enc, line, err)
		}
		close(release)
		rest, err := io.ReadAll(br)
		if err != nil || !strings.Contains(string(rest), "data: bar second") {
			t.Fatalf("%s: rest %q %v", enc, rest, err)
		}
		resp.Body.Close()
		up.Close()
	}
}

// 풀 수 없는 본문은 변조하지 않고 원본 그대로 전달합니다: 모르는 인코딩, 깨진 데이터, 상한을 넘게
// 풀리는 본문(압축 폭탄).
func TestUnrewritableBodiesPassThroughUntouched(t *testing.T) {
	bomb := encode(t, "gzip", bytes.Repeat([]byte("foo "), modBodyCap)) // 8 MiB 로 풀립니다
	for name, tc := range map[string]struct {
		enc     string
		body    []byte
		chunked bool
	}{
		"deflate":         {"deflate", []byte("foo not really deflate"), false},
		"stacked":         {"gzip, br", []byte("foo stacked"), false},
		"corrupt finite":  {"gzip", []byte("foo this is not gzip"), false},
		"corrupt chunked": {"gzip", []byte("foo this is not gzip"), true},
		"corrupt zstd":    {"zstd", []byte("foo this is not zstd at all"), true},
		"corrupt br":      {"br", []byte("\xff\xff\xff\xff foo this is not brotli"), true},
		"bomb":            {"gzip", bomb, false},
	} {
		logs := captureAudit(t)
		up := serveBytes(t, map[string]string{"Content-Type": "text/plain", "Content-Encoding": tc.enc}, tc.body, tc.chunked)
		_, raw, err := rawGet(t, serveLoop(t, up, replaceFoo()), nil, nil)
		if err != nil || !bytes.Equal(raw, tc.body) {
			t.Fatalf("%s: altered or cut (%d of %d bytes, %v)", name, len(raw), len(tc.body), err)
		}
		waitLog(t, logs, `"bodyRewritten":false`)
	}
}

// 인코딩된 요청 본문도 변조하고(다시 압축, Content-Length 갱신) 평문을 샘플링합니다.
func TestEncodedRequestBody(t *testing.T) {
	logs := captureAudit(t)
	got := make(chan []byte, 1)
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		if r.ContentLength != int64(len(b)) || r.Header.Get("Content-Encoding") != "gzip" {
			b = nil
		}
		got <- b
	}))
	defer up.Close()
	addr := serveLoop(t, netip.MustParseAddrPort(up.Listener.Addr().String()), replaceFoo())
	body := encode(t, "gzip", []byte(`{"name":"foo request","password":"hunter2"}`))
	if _, _, err := rawGet(t, addr, bytes.NewReader(body), map[string]string{"Content-Type": "application/json", "Content-Encoding": "gzip"}); err != nil {
		t.Fatal(err)
	}
	plain, err := decodeAll("gzip", <-got, modBodyCap)
	if err != nil || !strings.Contains(string(plain), "bar request") {
		t.Fatalf("upstream got %q %v", plain, err)
	}
	waitLog(t, logs, `"reqBodyEncoding":"gzip"`)
	waitLog(t, logs, "bar request")
	if strings.Contains(logs.String(), "hunter2") {
		t.Fatal("credential logged")
	}
}

// 샘플 경계에서 잘린 자격증명 값도 가려야 합니다.
func TestTruncatedCredentialIsRedacted(t *testing.T) {
	in := strings.Repeat("x", bodySampleCap-30) + `{"password":"s3cr3t` + strings.Repeat("Z", 4000)
	s := newBodySample("")
	_, _ = s.Write([]byte(in))
	got, err := s.text()
	if err != nil || strings.Contains(got, "s3cr3t") || strings.Contains(got, "ZZZ") {
		t.Fatalf("leaked: %q %v", got[len(got)-60:], err)
	}
	if got := redactCreds(`{"token":"a\"b","x":1}`); strings.Contains(got, `b"`) || !strings.Contains(got, `"x":1`) {
		t.Fatalf("escaped quote: %s", got)
	}
}

// 업스트림이 중간에 끊긴 응답은 클라이언트에게도 끊긴 것으로 보여야 합니다. 샘플링이나 재작성이
// 오류를 정상 종료로 바꾸면 안 됩니다.
func TestTruncatedUpstreamStaysTruncated(t *testing.T) {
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
				_, _ = http.ReadRequest(bufio.NewReader(c))
				_, _ = io.WriteString(c, "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n")
			}()
		}
	}()
	dst := netip.MustParseAddrPort(ln.Addr().String())
	for name, cfg := range map[string]*config.Config{"sampled": {}, "rewritten": replaceFoo()} {
		if _, body, err := rawGet(t, serveLoop(t, dst, cfg), nil, nil); err == nil {
			t.Fatalf("%s: a truncated response looked complete: %q", name, body)
		}
	}
}

// FuzzContentDecoding 은 인코딩 본문의 샘플링·재작성 경로에 임의의 바이트를 넣습니다. 서버가 보내는
// 값이므로 panic 이 나면 안 됩니다. 풀 수 없는 본문은 원본 그대로여야 합니다.
func FuzzContentDecoding(f *testing.F) {
	for i, enc := range []string{"gzip", "br", "zstd"} {
		b, _ := encodeAll(enc, []byte("foo foo foo"))
		f.Add(b, uint8(i))
		f.Add(b[:len(b)/2], uint8(i))
	}
	slog.SetDefault(slog.New(slog.NewTextHandler(io.Discard, nil)))
	pol, err := policy.Compile(replaceFoo())
	if err != nil {
		f.Fatal(err)
	}
	mods := pol.EvalHTTPModify("GET", "x", "/")
	f.Fuzz(func(t *testing.T, b []byte, which uint8) {
		enc := []string{"gzip", "br", "zstd"}[int(which)%3]
		_, _ = decodePrefix(enc, b, bodySampleCap)
		nb, _, ok := rewriteBody(io.NopCloser(bytes.NewReader(b)), enc, mods.RespBody)
		out, err := io.ReadAll(nb)
		if err != nil {
			t.Fatal(err)
		}
		if !ok && !bytes.Equal(out, b) {
			t.Fatal("a body that could not be rewritten was altered")
		}
		rb := newRecodingBody(io.NopCloser(bytes.NewReader(b)), enc, literalPairs(mods.RespBody), "response-body", reqTag{})
		_, _ = io.Copy(io.Discard, io.LimitReader(rb, 1<<20))
		_ = rb.Close()
		tap := newEncodedTap(io.NopCloser(bytes.NewReader(b)), enc, "response-body", reqTag{})
		through, _ := io.ReadAll(tap)
		if !bytes.Equal(through, b) {
			t.Fatal("the tap altered the stream")
		}
	})
}
