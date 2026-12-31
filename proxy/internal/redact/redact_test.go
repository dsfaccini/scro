package redact

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"strings"
	"testing"
)

const testRepl = "[scro:redacted]"

func TestPercentEncodersMatchStdlibAllBytes(t *testing.T) {
	t.Parallel()
	all := make([]byte, 256)
	for i := range all {
		all[i] = byte(i)
	}
	s := string(all)

	if got, want := string(percentEncode(all, true, false)), url.QueryEscape(s); got != want {
		t.Errorf("query escape mismatch:\ngot:  %q\nwant: %q", got, want)
	}
	if got, want := string(percentEncode(all, false, false)), strings.ReplaceAll(url.QueryEscape(s), "+", "%20"); got != want {
		t.Errorf("rfc3986 escape mismatch:\ngot:  %q\nwant: %q", got, want)
	}
	if got, want := string(percentEncode(all, false, true)), url.PathEscape(s); got != want {
		t.Errorf("path escape mismatch:\ngot:  %q\nwant: %q", got, want)
	}
}

func TestLeftmostLongestAndOverlap(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name     string
		literals []string
		in       string
		want     string
	}{
		{
			name:     "prefix_nested_prefers_longer",
			literals: []string{"ab", "abcd", "abc"},
			in:       "xabcdy",
			want:     "x" + testRepl + "y",
		},
		{
			name:     "leftmost_beats_longer_right",
			literals: []string{"abc", "bcde"},
			in:       "abcde",
			want:     testRepl + "de",
		},
		{
			name:     "failure_suffix_beaten_by_earlier_start",
			literals: []string{"bc", "abcd"},
			in:       "abcd",
			want:     testRepl,
		},
		{
			name:     "truncated_longer_prefix_commits_shorter_then_rescans_tail",
			literals: []string{"abc", "abcdef", "de"},
			in:       "abcde",
			want:     testRepl + testRepl,
		},
		{
			name:     "adjacent_matches_never_overlap",
			literals: []string{"ab", "bc"},
			in:       "abcbc",
			want:     testRepl + "c" + testRepl,
		},
		{
			name:     "replacement_never_rescanned",
			literals: []string{"scro", "redacted", "tok"},
			in:       "tok",
			want:     testRepl,
		},
		{
			name:     "wire_form_beats_bare_secret",
			literals: []string{"Bearer secret123", "secret123"},
			in:       "auth: Bearer secret123 and secret123",
			want:     "auth: " + testRepl + " and " + testRepl,
		},
		{
			name:     "clean_returns_same_slice",
			literals: []string{"secret123"},
			in:       "nothing sensitive here",
			want:     "nothing sensitive here",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			lits := make([][]byte, len(tc.literals))
			for i, s := range tc.literals {
				lits[i] = []byte(s)
			}
			red := New(Spec{Literals: lits}, []byte(testRepl))
			defer red.Clear()

			in := []byte(tc.in)
			got := red.RedactBytes(in)
			if string(got) != tc.want {
				t.Fatalf("RedactBytes(%q) = %q, want %q", tc.in, got, tc.want)
			}
			if gotS := red.RedactString(tc.in); gotS != tc.want {
				t.Fatalf("RedactString(%q) = %q, want %q", tc.in, gotS, tc.want)
			}
			wantContains := tc.in != tc.want
			if red.Contains(in) != wantContains {
				t.Fatalf("Contains(%q) = %v, want %v", tc.in, !wantContains, wantContains)
			}
			if !wantContains && len(in) > 0 && &got[0] != &in[0] {
				t.Fatalf("clean fast path copied input slice")
			}
		})
	}
}

func TestShortSecretThreshold(t *testing.T) {
	t.Parallel()
	short := []byte("a/b+c=d") // 7 bytes < MinEncodedLen (8)
	red := New(Spec{Seeds: [][]byte{short}}, []byte(testRepl))
	defer red.Clear()

	if got := string(red.RedactBytes([]byte("raw: " + string(short)))); got != "raw: "+testRepl {
		t.Fatalf("short raw not redacted: %q", got)
	}
	// Encoded variants of a <8-byte seed must NOT be generated or redacted.
	encoded := url.QueryEscape(string(short))
	if got := string(red.RedactBytes([]byte(encoded))); got != encoded {
		t.Fatalf("short percent-encoded was unexpectedly redacted: %q", got)
	}
	b64 := base64.StdEncoding.EncodeToString(short)
	if got := string(red.RedactBytes([]byte(b64))); got != b64 {
		t.Fatalf("short base64 was unexpectedly redacted: %q", got)
	}
}

func TestMultiEncodingAllVariantsAndAlignments(t *testing.T) {
	t.Parallel()
	lengths := []int{8, 9, 10, 11, 20, 40, 64}
	// Alphabet exercises RFC3986 escaping, spaces, JSON escapes, and base64 '/' '+'.
	alphabet := `Ab3/x+y z"&<>=\!~.-_?#@:;,$()*[]`
	for _, n := range lengths {
		t.Run(fmt.Sprintf("len_%d", n), func(t *testing.T) {
			t.Parallel()
			seed := make([]byte, n)
			for i := range seed {
				seed[i] = alphabet[(i*7+n)%len(alphabet)]
			}
			red := New(Spec{Seeds: [][]byte{seed}}, []byte(testRepl))
			defer red.Clear()

			s := string(seed)
			rfcUpper := strings.ReplaceAll(url.QueryEscape(s), "+", "%20")
			rfcLower := string(lowerPercentHex([]byte(rfcUpper)))
			qUpper := url.QueryEscape(s)
			qLower := string(lowerPercentHex([]byte(qUpper)))
			pUpper := url.PathEscape(s)
			pLower := string(lowerPercentHex([]byte(pUpper)))

			checkPayload := func(label string, payload []byte, forbidden []byte) {
				t.Helper()
				if !red.Contains(payload) {
					t.Errorf("%s: Contains = false", label)
				}
				got := red.RedactBytes(payload)
				if !bytes.Contains(got, []byte(testRepl)) {
					t.Errorf("%s: replacement missing in %q", label, got)
				}
				if len(forbidden) > 0 && bytes.Contains(got, forbidden) {
					t.Errorf("%s: forbidden core %q survived in %q", label, forbidden, got)
				}
			}

			// Raw and percent-encoded variants.
			checkPayload("raw", []byte("hdr:"+s+":end"), seed)
			checkPayload("rfc_upper", []byte("u="+rfcUpper+"&k=1"), []byte(rfcUpper))
			checkPayload("rfc_lower", []byte("u="+rfcLower+"&k=1"), []byte(rfcLower))
			checkPayload("query_upper", []byte("q="+qUpper+"&k=1"), []byte(qUpper))
			checkPayload("query_lower", []byte("q="+qLower+"&k=1"), []byte(qLower))
			checkPayload("path_upper", []byte("/p/"+pUpper+"/x"), []byte(pUpper))
			checkPayload("path_lower", []byte("/p/"+pLower+"/x"), []byte(pLower))

			// Standalone offset-0 full forms (including padding).
			for _, tc := range []struct {
				name string
				enc  *base64.Encoding
			}{
				{"std_padded", base64.StdEncoding},
				{"std_raw", base64.RawStdEncoding},
				{"url_padded", base64.URLEncoding},
				{"url_raw", base64.RawURLEncoding},
			} {
				e := tc.enc.EncodeToString(seed)
				got := string(red.RedactBytes([]byte(`"` + e + `"`)))
				if got != `"`+testRepl+`"` {
					t.Errorf("%s: got %q, want %q", tc.name, got, `"`+testRepl+`"`)
				}
				if tc.enc == base64.StdEncoding || tc.enc == base64.RawStdEncoding {
					if strings.Contains(e, "/") {
						esc := strings.ReplaceAll(e, "/", `\/`)
						got = string(red.RedactBytes([]byte(`"` + esc + `"`)))
						if got != `"`+testRepl+`"` {
							t.Errorf("%s_json_slash: got %q, want %q", tc.name, got, `"`+testRepl+`"`)
						}
					}
				}
			}

			// Embedded base64 across all 3 byte alignments (0, 1, 2 mod 3).
			prefixes := [][]byte{{}, {0xAB}, {0xAB, 0xCD}}
			suffix := []byte{0xEF, 0x12, 0x34}
			for offset, pref := range prefixes {
				wrap := append(append(bytes.Clone(pref), seed...), suffix...)
				for _, enc := range []struct {
					name string
					e    *base64.Encoding
				}{
					{"rawstd", base64.RawStdEncoding},
					{"rawurl", base64.RawURLEncoding},
				} {
					full := enc.e.EncodeToString(wrap)
					lead := b64LeadTrim[offset]
					trail := 1
					if (offset+len(seed))%3 == 0 {
						trail = 0
					}
					probe := append(bytes.Clone(pref), seed...)
					probeEnc := enc.e.EncodeToString(probe)
					core := probeEnc[lead : len(probeEnc)-trail]
					payload := []byte(`{"blob":"` + full + `"}`)
					checkPayload(fmt.Sprintf("embedded_%s_off%d", enc.name, offset), payload, []byte(core))
				}
			}

			// JSON escaping.
			if bytes.IndexByte(seed, '/') >= 0 {
				esc := strings.ReplaceAll(s, "/", `\/`)
				checkPayload("json_slash", []byte(`{"v":"`+esc+`"}`), []byte(esc))
			}
			if jb, err := json.Marshal(s); err == nil {
				inner := jb[1 : len(jb)-1]
				checkPayload("json_marshal", append(append([]byte(`{"v":`), jb...), '}'), inner)
			}
		})
	}
}

type segReader struct {
	segs []string
}

func (s *segReader) Read(p []byte) (int, error) {
	if len(s.segs) == 0 {
		return 0, io.EOF
	}
	n := copy(p, s.segs[0])
	if s.segs[0] = s.segs[0][n:]; s.segs[0] == "" {
		s.segs = s.segs[1:]
	}
	return n, nil
}

func TestStreamMatchesWholeExhaustiveSplits(t *testing.T) {
	t.Parallel()
	seed := []byte("sk-proj-Ab/1+2=3")
	red := New(Spec{Seeds: [][]byte{seed}}, []byte(testRepl))
	defer red.Clear()

	b64 := base64.StdEncoding.EncodeToString(seed)
	// Also embed at offset 1 so trimmed core ends immediately before boundary char.
	embedded := base64.StdEncoding.EncodeToString(append([]byte{'Z'}, seed...))
	in := "p=" + string(seed) + "&q=" + url.QueryEscape(string(seed)) + "&b=" + b64 + "&e=" + embedded + "\n" + b64

	want := string(red.RedactBytes([]byte(in)))

	// 1-byte reads.
	r := red.NewReader(&segReader{segs: splitEvery(in, 1)})
	got, err := io.ReadAll(r)
	if err != nil {
		t.Fatalf("1-byte stream error: %v", err)
	}
	if string(got) != want {
		t.Fatalf("1-byte mismatch:\ngot:  %q\nwant: %q", got, want)
	}

	// Exhaustive 2-split boundaries.
	for i := 0; i <= len(in); i++ {
		for j := i; j <= len(in); j++ {
			r.Reset(&segReader{segs: []string{in[:i], in[i:j], in[j:]}})
			got, err := io.ReadAll(r)
			if err != nil {
				t.Fatalf("split(%d,%d) error: %v", i, j, err)
			}
			if string(got) != want {
				t.Fatalf("split(%d,%d) mismatch:\ngot:  %q\nwant: %q", i, j, got, want)
			}
		}
	}
}

func splitEvery(s string, n int) []string {
	var out []string
	for len(s) > 0 {
		k := min(n, len(s))
		out = append(out, s[:k])
		s = s[k:]
	}
	return out
}

func TestStreamSSEReleaseAndContentIndependentHoldback(t *testing.T) {
	t.Parallel()
	seed := []byte("sk-proj-abc123")
	red := New(Spec{Seeds: [][]byte{seed}}, []byte(testRepl))
	defer red.Clear()

	if !red.LineSafe() {
		t.Fatal("expected LineSafe = true")
	}

	// Newline-terminated chunks release immediately.
	r := red.NewReader(&segReader{segs: []string{
		"data: one\n\n",
		"data: " + string(seed) + "\n\n",
		"data: two\n\n",
	}})
	buf := make([]byte, 4096)
	for _, want := range []string{"data: one\n\n", "data: " + testRepl + "\n\n", "data: two\n\n"} {
		n, err := r.Read(buf)
		if err != nil || string(buf[:n]) != want {
			t.Fatalf("read %q %v, want %q", buf[:n], err, want)
		}
	}

	// Content-independent holdback: matching prefix vs random bytes release the exact same prefix.
	keep := red.MaxPatternLen() - 1
	for _, tail := range []string{
		"sk-proj-ab",
		"zzzzzzzzzz",
		strings.Repeat("a", keep+20),
		strings.Repeat("z", keep+20),
	} {
		r.Reset(&segReader{segs: []string{"data: one\n\n" + tail, "\n\n"}})
		n, err := r.Read(buf)
		wantLen := len("data: one\n\n") + max(0, len(tail)-keep)
		if err != nil || n != wantLen {
			t.Errorf("tail len %d: released %d bytes (err=%v), want %d", len(tail), n, err, wantLen)
		}
	}
}

func TestStreamNonEOFErrorDiscardsCarry(t *testing.T) {
	t.Parallel()
	secret := []byte("sk-super-secret-value")
	red := New(Spec{Seeds: [][]byte{secret}}, []byte(testRepl))
	defer red.Clear()

	boom := errors.New("upstream reset")
	pr, pw := io.Pipe()
	go func() {
		pw.Write(append([]byte("ok\n"), secret[:10]...))
		pw.CloseWithError(boom)
	}()

	r := red.NewReader(pr)
	buf := make([]byte, 1024)
	n1, err1 := r.Read(buf)
	if err1 != nil || string(buf[:n1]) != "ok\n" {
		t.Fatalf("first read = %q, %v; want %q, nil", buf[:n1], err1, "ok\n")
	}
	n2, err2 := r.Read(buf)
	if !errors.Is(err2, boom) || n2 != 0 {
		t.Fatalf("second read = %d (%q), %v; want 0, boom", n2, buf[:n2], err2)
	}
}

func TestStreamNonEOFErrorWithDataDiscardsTail(t *testing.T) {
	t.Parallel()
	secret := []byte("sk-super-secret-value")
	red := New(Spec{Seeds: [][]byte{secret}}, []byte(testRepl))
	defer red.Clear()

	boom := errors.New("connection aborted")
	r := red.NewReader(&errWithDataReader{data: secret, err: boom})
	buf := make([]byte, 1024)
	n, err := r.Read(buf)
	if !errors.Is(err, boom) || n != 0 {
		t.Fatalf("got %d (%q), %v; want 0, boom", n, buf[:n], err)
	}
}

type errWithDataReader struct {
	data []byte
	err  error
}

func (e *errWithDataReader) Read(p []byte) (int, error) {
	n := copy(p, e.data)
	return n, e.err
}

func TestClearZeroesAutomaton(t *testing.T) {
	t.Parallel()
	var nilRed *Redactor
	nilRed.Clear()
	if !nilRed.Empty() || nilRed.MaxPatternLen() != 0 || !nilRed.LineSafe() {
		t.Fatal("nil Redactor accessors unexpected")
	}

	red := New(Spec{Seeds: [][]byte{[]byte("sk-secret-token-12345")}}, []byte(testRepl))
	states := red.states
	edges := red.edges
	repl := red.replacement

	red.Clear()

	if !red.Empty() || red.MaxPatternLen() != 0 || !red.LineSafe() {
		t.Fatal("cleared Redactor accessors unexpected")
	}
	for i, v := range red.root {
		if v != 0 {
			t.Fatalf("root[%d] = %d after Clear", i, v)
		}
	}
	for i, s := range states {
		if s != (acState{}) {
			t.Fatalf("states[%d] = %+v after Clear", i, s)
		}
	}
	for i, e := range edges {
		if e != (acEdge{}) {
			t.Fatalf("edges[%d] = %+v after Clear", i, e)
		}
	}
	for i, b := range repl {
		if b != 0 {
			t.Fatalf("replacement[%d] = %d after Clear", i, b)
		}
	}
	if red.Contains([]byte("sk-secret-token-12345")) {
		t.Fatal("cleared Redactor still matches")
	}
	// Idempotent.
	red.Clear()
}

func TestStreamSecretWithNewline(t *testing.T) {
	t.Parallel()
	secret := []byte("line1\nline2\nline3")
	red := New(Spec{Seeds: [][]byte{secret}}, []byte(testRepl))
	defer red.Clear()

	if red.LineSafe() {
		t.Fatal("expected LineSafe = false for secret containing newline")
	}
	in := "before " + string(secret) + " after"
	want := "before " + testRepl + " after"
	for size := 1; size <= len(in); size++ {
		r := red.NewReader(&segReader{segs: splitEvery(in, size)})
		got, err := io.ReadAll(r)
		if err != nil {
			t.Fatalf("size %d: %v", size, err)
		}
		if string(got) != want {
			t.Fatalf("size %d: got %q, want %q", size, got, want)
		}
	}
}

func TestStreamMultilinePEMAndPrefixNested(t *testing.T) {
	t.Parallel()
	pem := []byte("-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASC\n-----END PRIVATE KEY-----")
	red := New(Spec{Seeds: [][]byte{pem}}, []byte(testRepl))
	defer red.Clear()

	if red.LineSafe() {
		t.Fatal("PEM secret must disable lineSafe")
	}
	in := "ok\n" + string(pem) + "\ntail\n"
	want := "ok\n" + testRepl + "\ntail\n"
	// 1-byte chunks across every byte including every '\n'.
	r := red.NewReader(&segReader{segs: splitEvery(in, 1)})
	if got, err := io.ReadAll(r); err != nil || string(got) != want {
		t.Fatalf("PEM 1-byte: got %q (err=%v), want %q", got, err, want)
	}
	// Line-delimited chunks (split right after each '\n').
	var lines []string
	for _, part := range strings.SplitAfter(in, "\n") {
		if part != "" {
			lines = append(lines, part)
		}
	}
	r.Reset(&segReader{segs: lines})
	if got, err := io.ReadAll(r); err != nil || string(got) != want {
		t.Fatalf("PEM line-split: got %q (err=%v), want %q", got, err, want)
	}
	// Verify holdback never releases prematurely on '\n'.
	probe := "hdr\n-----BEGIN PRIVATE KEY-----\n"
	if got := r.holdBack([]byte(probe)); got != min(r.keep, len(probe)) {
		t.Fatalf("PEM holdBack(%d) = %d, want %d", len(probe), got, min(r.keep, len(probe)))
	}

	// Prefix-nested custom literals (P1 prefix of P2) with lineSafe = true and false.
	for _, tc := range []struct {
		name string
		lits [][]byte
		in   string
		want string
	}{
		{
			name: "lineSafe_true_nested",
			lits: [][]byte{[]byte("abc"), []byte("abcdef"), []byte("abcdefghi")},
			in:   "x\nabcdefghi\nabcdef\nabc\ny",
			want: "x\n" + testRepl + "\n" + testRepl + "\n" + testRepl + "\ny",
		},
		{
			name: "lineSafe_false_nested_multiline",
			lits: [][]byte{[]byte("KEY"), []byte("KEY\nLINE2"), []byte("KEY\nLINE2\nLINE3")},
			in:   "a\nKEY\nLINE2\nLINE3\nb\nKEY\nLINE2\nc\nKEY\n",
			want: "a\n" + testRepl + "\nb\n" + testRepl + "\nc\n" + testRepl + "\n",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pr := New(Spec{Literals: tc.lits}, []byte(testRepl))
			defer pr.Clear()
			if got := string(pr.RedactBytes([]byte(tc.in))); got != tc.want {
				t.Fatalf("whole: got %q, want %q", got, tc.want)
			}
			rd := pr.NewReader(&segReader{segs: splitEvery(tc.in, 1)})
			if got, err := io.ReadAll(rd); err != nil || string(got) != tc.want {
				t.Fatalf("1-byte: got %q (err=%v), want %q", got, err, tc.want)
			}
			var nlSegs []string
			for _, part := range strings.SplitAfter(tc.in, "\n") {
				if part != "" {
					nlSegs = append(nlSegs, part)
				}
			}
			rd.Reset(&segReader{segs: nlSegs})
			if got, err := io.ReadAll(rd); err != nil || string(got) != tc.want {
				t.Fatalf("nl-split: got %q (err=%v), want %q", got, err, tc.want)
			}
			for i := 0; i <= len(tc.in); i++ {
				rd.Reset(&segReader{segs: []string{tc.in[:i], tc.in[i:]}})
				if got, err := io.ReadAll(rd); err != nil || string(got) != tc.want {
					t.Fatalf("split(%d): got %q (err=%v), want %q", i, got, err, tc.want)
				}
			}
		})
	}
}

func FuzzStreamMatchesWhole(f *testing.F) {
	f.Add([]byte("sk-proj-ab/cd+ef==12"), []byte("hello sk-proj-ab/cd+ef==12 world\nnext"), []byte{1, 3, 5, 2})
	f.Add([]byte("alpha\nbeta"), []byte("alpha\nbeta alpha\nbeta"), []byte{2, 4, 1})
	f.Add([]byte("short"), []byte("short and shorter and short"), []byte{1, 1, 2})
	f.Add([]byte("-----BEGIN KEY-----\nABCD\n-----END KEY-----"), []byte("x\n-----BEGIN KEY-----\nABCD\n-----END KEY-----\ny"), []byte{5, 1, 10, 1})

	f.Fuzz(func(t *testing.T, seed, input, splits []byte) {
		if len(seed) == 0 || len(seed) > 128 || len(input) > 2048 {
			return
		}
		red := New(Spec{Seeds: [][]byte{seed}}, []byte(testRepl))
		defer red.Clear()

		want := red.RedactBytes(input)
		var segs []string
		pos := 0
		for i := 0; i < len(splits) && pos < len(input); i++ {
			step := int(splits[i]%16) + 1
			end := min(pos+step, len(input))
			segs = append(segs, string(input[pos:end]))
			pos = end
		}
		if pos < len(input) {
			segs = append(segs, string(input[pos:]))
		}
		got, err := io.ReadAll(red.NewReader(&segReader{segs: segs}))
		if err != nil {
			t.Fatalf("stream error: %v", err)
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("stream mismatch:\ngot:  %q\nwant: %q\nseed: %q", got, want, seed)
		}
	})
}

func TestJSONEscapeVariants(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name  string
		seed  string
		probe string
	}{
		{
			name:  "multiline_newline_json",
			seed:  "-----BEGIN KEY-----\nABCDEFGH\n-----END KEY-----",
			probe: `{"k":"-----BEGIN KEY-----\nABCDEFGH\n-----END KEY-----"}`,
		},
		{
			name:  "rfc8259_non_html_quote_amp",
			seed:  `abc"def&ghi<j>`,
			probe: `{"k":"abc\"def&ghi<j>"}`,
		},
		{
			name:  "html_escaped_quote_amp",
			seed:  `abc"def&ghi<j>`,
			probe: `{"k":"abc\"def\u0026ghi\u003cj\u003e"}`,
		},
		{
			name:  "php_style_slash_and_quote",
			seed:  `a/b"c&d/e`,
			probe: `{"k":"a\/b\"c&d\/e"}`,
		},
		{
			name:  "control_tab_cr",
			seed:  "tok\tval\r\nend",
			probe: `{"k":"tok\tval\r\nend"}`,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			red := New(Spec{Seeds: [][]byte{[]byte(tc.seed)}}, []byte(testRepl))
			defer red.Clear()
			if got := red.RedactString(tc.probe); got != `{"k":"`+testRepl+`"}` {
				t.Fatalf("RedactString(%q) = %q, want %q", tc.probe, got, `{"k":"`+testRepl+`"}`)
			}
		})
	}
}

func TestReaderClearAndEmptyReadGuard(t *testing.T) {
	t.Parallel()
	secret := []byte("sk-reader-clear-12345")
	red := New(Spec{Seeds: [][]byte{secret}}, []byte(testRepl))
	defer red.Clear()

	rd := red.NewReader(&emptyReader{})
	rd.buf[0] = 'x'
	rd.carry = append(rd.carry, secret[:8]...)
	rd.work = append(rd.work, secret...)
	rd.scratch = append(rd.scratch, secret...)

	buf := make([]byte, 64)
	n, err := rd.Read(buf)
	if !errors.Is(err, io.ErrNoProgress) || n != 0 {
		t.Fatalf("empty reader: got (%d, %v), want (0, io.ErrNoProgress)", n, err)
	}

	rd = red.NewReader(bytes.NewReader(secret))
	bufCopy := rd.buf
	rd.work = append(rd.work, secret...)
	workCopy := rd.work[:cap(rd.work)]
	rd.Clear()
	for i, b := range bufCopy {
		if b != 0 {
			t.Fatalf("buf[%d] = %d after Clear", i, b)
		}
	}
	for i, b := range workCopy {
		if b != 0 {
			t.Fatalf("work[%d] = %d after Clear", i, b)
		}
	}
	// Idempotent and nil-safe.
	rd.Clear()
	var nilRD *Reader
	nilRD.Clear()
}

type emptyReader struct{}

func (emptyReader) Read([]byte) (int, error) { return 0, nil }

func TestRedactStringCleanZeroAllocs(t *testing.T) {
	red := New(Spec{Seeds: [][]byte{[]byte("sk-zero-alloc-secret-12345")}}, []byte(testRepl))
	defer red.Clear()
	clean := "ordinary response header value without secrets"
	allocs := testing.AllocsPerRun(100, func() {
		if got := red.RedactString(clean); got != clean {
			t.Fatalf("unexpected change: %q", got)
		}
	})
	if allocs != 0 {
		t.Fatalf("RedactString clean allocs = %v, want 0", allocs)
	}
}
