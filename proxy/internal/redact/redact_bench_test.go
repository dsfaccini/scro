package redact

import (
	"bytes"
	"io"
	"testing"
)

func benchSingleSpec() Spec {
	return Spec{
		Seeds: [][]byte{
			[]byte("sk-proj-0123456789abcdefghijklmnopqrstuvwxyz"),
			[]byte("Bearer sk-proj-0123456789abcdefghijklmnopqrstuvwxyz"),
		},
	}
}

func benchMultiField8Spec() Spec {
	return Spec{
		Seeds: [][]byte{
			[]byte("ak-0123456789abcdef0123456789"),
			[]byte("sk-fedcba9876543210fedcba9876/54+3210="),
			[]byte("tok-alpha-beta-gamma-delta-123456"),
			[]byte("pin-99887766554433221100"),
			[]byte("sess-abcDEF1234567890+/ghijkl"),
			[]byte("refresh-00112233445566778899aabbccdd"),
			[]byte("hmac-sign-abcdef0123456789abcdef"),
			[]byte("basic-user:sk-fedcba9876543210fedcba9876/54+3210="),
		},
	}
}

func BenchmarkCompileSingleSecret(b *testing.B) {
	spec := benchSingleSpec()
	repl := []byte(testRepl)
	b.ReportAllocs()
	for b.Loop() {
		r := New(spec, repl)
		r.Clear()
	}
}

func BenchmarkCompileMultiField8(b *testing.B) {
	spec := benchMultiField8Spec()
	repl := []byte(testRepl)
	b.ReportAllocs()
	for b.Loop() {
		r := New(spec, repl)
		r.Clear()
	}
}

func BenchmarkRedactBytesClean32K(b *testing.B) {
	red := New(benchSingleSpec(), []byte(testRepl))
	defer red.Clear()
	payload := bytes.Repeat([]byte(`{"event":"delta","text":"ordinary streaming output line"}`+"\n"), 600)
	payload = payload[:32<<10]
	b.SetBytes(int64(len(payload)))
	b.ReportAllocs()
	for b.Loop() {
		_ = red.RedactBytes(payload)
	}
}

func BenchmarkRedactBytesDirty32K(b *testing.B) {
	secret := []byte("sk-proj-0123456789abcdefghijklmnopqrstuvwxyz")
	red := New(benchSingleSpec(), []byte(testRepl))
	defer red.Clear()
	chunk := append([]byte(`{"event":"delta","text":"ordinary output "`), secret...)
	chunk = append(chunk, []byte(`"}\n`)...)
	var buf bytes.Buffer
	for buf.Len() < 32<<10 {
		buf.Write(bytes.Repeat([]byte(`{"event":"delta","text":"ordinary streaming output line"}`+"\n"), 20))
		buf.Write(chunk)
	}
	payload := buf.Bytes()[:32<<10]
	b.SetBytes(int64(len(payload)))
	b.ReportAllocs()
	for b.Loop() {
		_ = red.RedactBytes(payload)
	}
}

func BenchmarkStreamReaderClean1M(b *testing.B) {
	red := New(benchSingleSpec(), []byte(testRepl))
	defer red.Clear()
	payload := bytes.Repeat([]byte(`{"event":"delta","text":"ordinary streaming output line"}`+"\n"), 19000)
	payload = payload[:1<<20]
	var br bytes.Reader
	rd := red.NewReader(&br)
	b.SetBytes(int64(len(payload)))
	b.ReportAllocs()
	for b.Loop() {
		br.Reset(payload)
		rd.Reset(&br)
		if _, err := io.Copy(io.Discard, rd); err != nil {
			b.Fatal(err)
		}
	}
}
