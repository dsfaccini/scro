package audit

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func BenchmarkAuditTailLarge(b *testing.B) {
	path := filepath.Join(b.TempDir(), "audit.jsonl")
	l, err := Open(path)
	if err != nil {
		b.Fatal(err)
	}
	defer l.Close()

	// Write ~2 MiB of records directly using Append's line format to avoid
	// 2000+ fsyncs during benchmark setup.
	t0 := time.Date(2026, 10, 23, 12, 0, 0, 0, time.UTC)
	payload := strings.Repeat("a", 512)
	action := json.RawMessage(`{"credential_id":"github-main","gate":"github","host":"api.github.com","kind":"fetch.get","path":"/repos/o/r/` + payload + `"}`)
	var prev string
	const numRecords = 2500
	buf := make([]byte, 0, numRecords*900)
	for i := range numRecords {
		r := record{
			Prev:   prev,
			Time:   t0.Add(time.Duration(i) * time.Second).UTC(),
			Kind:   KindFetchGet,
			Action: action,
		}
		line, err := encode(r)
		if err != nil {
			b.Fatal(err)
		}
		prev = hashLine(line)
		buf = append(buf, line...)
		buf = append(buf, '\n')
	}
	if _, err := l.f.Write(buf); err != nil {
		b.Fatal(err)
	}
	l.prev = prev
	l.n = numRecords

	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		lines, err := l.Tail(20)
		if err != nil {
			b.Fatal(err)
		}
		if len(lines) != 20 {
			b.Fatalf("Tail(20) returned %d lines, want 20", len(lines))
		}
	}
}
