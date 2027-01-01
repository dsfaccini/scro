package proxy

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/dsfaccini/scro/proxy/internal/store"
)

// TestUpstreamResponseHeaderTimeout: an upstream may take 10 minutes to send
// its response headers, the openai and anthropic SDK default (D142), and the
// S3 client keeps it.
func TestUpstreamResponseHeaderTimeout(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	for name, c := range map[string]*http.Client{"upstream": h.proxy.upstream, "s3": h.proxy.s3Upstream} {
		tr, ok := c.Transport.(*http.Transport)
		if !ok {
			t.Fatalf("%s transport is a %T", name, c.Transport)
		}
		if tr.ResponseHeaderTimeout != 10*time.Minute {
			t.Errorf("%s ResponseHeaderTimeout = %v, want 10m", name, tr.ResponseHeaderTimeout)
		}
	}
}

// TestEventsReachClientAsWritten: a fake upstream writes one server-sent event
// at a time and writes the next only after the client has read this one
// through the proxy, or after ackWait.
func TestEventsReachClientAsWritten(t *testing.T) {
	t.Parallel()
	const ackWait = time.Second
	h := newHarness(t)
	events := []string{
		"event: ping\ndata: {}\n\n",
		`data: {"delta":"hello"}` + "\n\n",
		`data: {"auth":"token ` + string(h.secretMain) + `"}` + "\n\n",
		"data: [DONE]\n\n",
	}
	written := make(chan time.Time, len(events))
	// One slot: an ack sent before the upstream waits for it is kept, not lost.
	ack := make(chan struct{}, 1)
	late := make(chan int, len(events))
	h.mu.Lock()
	h.events = func(w http.ResponseWriter) {
		w.Header().Set("Content-Type", "text/event-stream")
		rc := http.NewResponseController(w)
		for i, e := range events {
			io.WriteString(w, e)
			rc.Flush()
			written <- time.Now()
			select {
			case <-ack:
			case <-time.After(ackWait):
				late <- i
			}
		}
	}
	h.mu.Unlock()

	conn, br := h.terminated(h.ghHost)
	conn.SetDeadline(time.Now().Add(time.Duration(len(events)+5) * ackWait))
	req, _ := http.NewRequest(http.MethodGet, "https://"+h.ghHost+"/repos/o/r/events", nil)
	if err := req.Write(conn); err != nil {
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(br, req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK || resp.Header.Get("Content-Type") != "text/event-stream" {
		t.Fatalf("got %d %q", resp.StatusCode, resp.Header.Get("Content-Type"))
	}
	body := bufio.NewReader(resp.Body)
	for i, want := range events {
		got, err := readEvent(body)
		if err != nil {
			t.Fatalf("event %d: %v", i, err)
		}
		at := <-written
		t.Logf("event %d: %v after the upstream wrote it", i, time.Since(at))
		select {
		case ack <- struct{}{}:
		default:
		}
		if want = strings.ReplaceAll(want, "token "+string(h.secretMain), Redacted); got != want {
			t.Errorf("event %d = %q, want %q", i, got, want)
		}
	}
	select {
	case i := <-late:
		t.Fatalf("event %d did not reach the client within %v of being written", i, ackWait)
	default:
	}
}

// readEvent reads through the blank line that ends a server-sent event.
func readEvent(r *bufio.Reader) (string, error) {
	var b strings.Builder
	for {
		line, err := r.ReadString('\n')
		b.WriteString(line)
		if err != nil {
			return b.String(), err
		}
		if line == "\n" {
			return b.String(), nil
		}
	}
}

// segmentReader returns one segment per Read.
type segmentReader struct{ segs []string }

func (s *segmentReader) Read(p []byte) (int, error) {
	if len(s.segs) == 0 {
		return 0, io.EOF
	}
	n := copy(p, s.segs[0])
	if s.segs[0] = s.segs[0][n:]; s.segs[0] == "" {
		s.segs = s.segs[1:]
	}
	return n, nil
}

// TestScrubReaderEveryReadBoundary splits each stream at every pair of
// positions, so each wire form is cut at every offset, twice over, and at the
// end of the stream.
func TestScrubReaderEveryReadBoundary(t *testing.T) {
	t.Parallel()
	secret := []byte("sk-proj-abc123")
	for _, scheme := range []store.Scheme{store.SchemeBearer, store.SchemeToken, store.SchemeKey, store.SchemeBasic, store.SchemeHeader} {
		forms := WireForms(store.Injection{Scheme: scheme, Name: "x-access-token"}, secret, "")
		for _, in := range []string{
			`data: {"a":"` + string(forms[0]) + `"}` + "\n\ndata: " + string(secret) + "\n\n",
			"data: x " + string(forms[0]),
			"data: x " + string(secret),
			string(forms[0]) + string(secret) + string(forms[0]),
		} {
			want := in
			for _, f := range forms {
				want = strings.ReplaceAll(want, string(f), Redacted)
			}
			for i := 0; i <= len(in); i++ {
				for j := i; j <= len(in); j++ {
					red := newRedactor(forms...)
					r := newScrubReader(&segmentReader{segs: []string{in[:i], in[i:j], in[j:]}}, red)
					out, err := io.ReadAll(r)
					red.Clear()
					if err != nil {
						t.Fatal(err)
					}
					if string(out) != want || bytes.Contains(out, secret) {
						t.Fatalf("%s %q split at %d, %d: %q", scheme, in, i, j, out)
					}
				}
			}
		}
	}
}

// TestScrubReaderReleasesWholeEvents: a read that ends in '\n' leaves whole; a
// read that ends mid-line holds back the bytes after its last '\n', up to
// maxExpandedPatternLen-1, whether or not they begin a secret.
func TestScrubReaderReleasesWholeEvents(t *testing.T) {
	t.Parallel()
	secret := []byte("sk-proj-abc123")
	forms := WireForms(store.Injection{Scheme: store.SchemeBearer}, secret, "")
	red := newRedactor(forms...)
	defer red.Clear()
	keep := red.MaxPatternLen() - 1
	r := newScrubReader(&segmentReader{segs: []string{
		"data: one\n\n",
		`data: {"auth":"Bearer ` + string(secret) + `"}` + "\n\n",
		"data: two\n\n",
	}}, red)
	p := make([]byte, 1<<10)
	for _, want := range []string{"data: one\n\n", `data: {"auth":"` + Redacted + `"}` + "\n\n", "data: two\n\n"} {
		n, err := r.Read(p)
		if err != nil || string(p[:n]) != want {
			t.Fatalf("read %q %v, want %q", p[:n], err, want)
		}
	}

	for _, tail := range []string{"Bearer sk-pr", "zzzzzzzzzzzz", "Bearer sk-proj-abc12", "zzzzzzzzzzzzzzzzzzzz"} {
		r := newScrubReader(&segmentReader{segs: []string{"data: one\n\n" + tail, "\n\n"}}, red)
		n, err := r.Read(p)
		if want := "data: one\n\n"; err != nil || string(p[:n]) != want {
			t.Errorf("tail %q: read %q %v, want %q", tail, p[:n], err, want)
		}
	}

	// A line longer than the longest expanded pattern holds back maxExpandedPatternLen-1 bytes.
	long := "data: " + strings.Repeat("x", keep+100)
	r = newScrubReader(&segmentReader{segs: []string{long, "\n\n"}}, red)
	if n, _ := r.Read(p); n != len(long)-keep {
		t.Errorf("long line: released %d bytes, want %d", n, len(long)-keep)
	}
}

// TestScrubReaderSecretWithNewline: a secret that contains '\n' (the seam
// secret, scrubbed on the agent host path, is only checked for length) keeps
// the fixed hold-back.
func TestScrubReaderSecretWithNewline(t *testing.T) {
	t.Parallel()
	secret := []byte("line1\nline2")
	red := newRedactor(secret)
	defer red.Clear()
	in := "data: line1\nline2\n\n"
	for i := 0; i <= len(in); i++ {
		r := newScrubReader(&segmentReader{segs: []string{in[:i], in[i:]}}, red)
		out, _ := io.ReadAll(r)
		if bytes.Contains(out, secret) {
			t.Fatalf("split at %d: %q", i, out)
		}
	}
}

// TestScrubReaderBasicWireFormHasNoNewline: the Basic wire form is single-line
// base64, so it does not turn off the line rule.
func TestScrubReaderBasicWireFormHasNoNewline(t *testing.T) {
	t.Parallel()
	secret := bytes.Repeat([]byte("s"), 200)
	forms, spec := WireSpec(store.Injection{Scheme: store.SchemeBasic, Name: "x-access-token"}, secret, "")
	defer clearAll(forms)
	if want := base64.StdEncoding.EncodeToString([]byte("x-access-token:" + string(secret))); string(forms[0]) != want {
		t.Fatalf("basic form %q", forms[0])
	}
	red := newRedactorSpec(spec)
	defer red.Clear()
	if !red.LineSafe() {
		t.Fatal("basic wire form turned off the line rule")
	}
}

// TestMultiEncodingScrubbedHTTPAndSSE verifies that upper/lower percent-encoded
// and 3-alignment base64 variants of a credential are scrubbed across response
// headers, bodies, and chunked SSE events.
func TestMultiEncodingScrubbedHTTPAndSSE(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	// Use a secret with characters that trigger percent-encoding and JSON escaping.
	special := []byte("ghp_ab/cd+ef gh&12345")
	h.state.mu.Lock()
	h.state.secrets["github-main"] = special
	h.state.mu.Unlock()

	qUpper := strings.ReplaceAll(strings.ReplaceAll(string(special), "/", "%2F"), "+", "%2B")
	qUpper = strings.ReplaceAll(strings.ReplaceAll(qUpper, " ", "%20"), "&", "%26")
	qLower := strings.ToLower(qUpper)

	for _, offset := range []int{0, 1, 2} {
		prefix := bytes.Repeat([]byte{0x42}, offset)
		wrap := append(append(prefix, special...), 0x99, 0x88)
		b64 := base64.StdEncoding.EncodeToString(wrap)
		lead := [3]int{0, 2, 3}[offset]
		trail := 1
		if (offset+len(special))%3 == 0 {
			trail = 0
		}
		core := base64.RawStdEncoding.EncodeToString(append(bytes.Repeat([]byte{0x42}, offset), special...))
		core = core[lead : len(core)-trail]

		h.mu.Lock()
		h.events = func(w http.ResponseWriter) {
			w.Header().Set("Content-Type", "text/event-stream")
			w.Header().Set("X-Pct-Upper", "v="+qUpper)
			w.Header().Set("X-Pct-Lower", "v="+qLower)
			w.Header().Set("X-B64", "blob="+b64)
			rc := http.NewResponseController(w)
			// Split the encoded base64 core across two flushed SSE writes.
			mid := len(b64) / 2
			io.WriteString(w, "data: "+b64[:mid])
			rc.Flush()
			io.WriteString(w, b64[mid:]+"\n\n")
			rc.Flush()
			io.WriteString(w, "data: "+qUpper+"\n\n")
			rc.Flush()
		}
		h.mu.Unlock()

		conn, br := h.terminated(h.ghHost)
		conn.SetDeadline(time.Now().Add(5 * time.Second))
		req, _ := http.NewRequest(http.MethodGet, "https://"+h.ghHost+"/repos/o/r/events", nil)
		if err := req.Write(conn); err != nil {
			t.Fatal(err)
		}
		resp, err := http.ReadResponse(br, req)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		conn.Close()

		for _, hdr := range []string{"X-Pct-Upper", "X-Pct-Lower", "X-B64"} {
			v := resp.Header.Get(hdr)
			if !strings.Contains(v, Redacted) {
				t.Errorf("offset %d header %s = %q, missing %s", offset, hdr, v, Redacted)
			}
			if strings.Contains(v, core) || strings.Contains(v, qUpper) || strings.Contains(v, qLower) {
				t.Errorf("offset %d header %s leaked secret variant: %q", offset, hdr, v)
			}
		}
		if strings.Contains(string(body), core) || strings.Contains(string(body), qUpper) {
			t.Errorf("offset %d body leaked secret variant: %q", offset, body)
		}
		if strings.Count(string(body), Redacted) < 2 {
			t.Errorf("offset %d body = %q, expected at least 2 redactions", offset, body)
		}
	}
}
