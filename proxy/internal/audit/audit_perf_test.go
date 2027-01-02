package audit

import (
	"crypto/rand"
	"encoding/json"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestTailMultiChunkAndEdgeCases(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	l, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()

	// Empty log.
	if got, err := l.Tail(5); err != nil || len(got) != 0 {
		t.Fatalf("empty Tail(5) = %v, %v", got, err)
	}
	if got, err := l.Tail(0); err != nil || len(got) != 0 {
		t.Fatalf("empty Tail(0) = %v, %v", got, err)
	}

	// Write records totaling > 3 * tailChunkSize (including one line > tailChunkSize).
	t0 := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	small := json.RawMessage(`{"credential_id":"c","gate":"github","host":"api.github.com","kind":"fetch.get","path":"/p/` + strings.Repeat("x", 1024) + `"}`)
	big := json.RawMessage(`{"credential_id":"c","gate":"github","host":"api.github.com","kind":"fetch.get","path":"/p/` + strings.Repeat("y", tailChunkSize+2048) + `"}`)
	for i := range 80 {
		act := small
		if i == 78 {
			act = big
		}
		if err := l.Append(Entry{Time: t0.Add(time.Duration(i) * time.Second), Kind: KindFetchGet, Action: act}); err != nil {
			t.Fatal(err)
		}
	}

	last3, err := l.Tail(3)
	if err != nil {
		t.Fatal(err)
	}
	if len(last3) != 3 {
		t.Fatalf("Tail(3) len = %d, want 3", len(last3))
	}
	if !strings.Contains(string(last3[1]), strings.Repeat("y", 100)) {
		t.Fatalf("Tail(3)[1] did not contain oversized record")
	}
	all, err := l.Tail(-1)
	if err != nil || len(all) != 80 {
		t.Fatalf("Tail(-1) len = %d, err = %v; want 80", len(all), err)
	}
	for i := range 3 {
		if string(last3[i]) != string(all[77+i]) {
			t.Fatalf("Tail(3)[%d] mismatch against Tail(-1)", i)
		}
	}
}

func TestTailConcurrentWithAppendAndRotate(t *testing.T) {
	key := make([]byte, MinCheckpointKeyLen)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	l, err := OpenWithCheckpointKey(path, key)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()

	t0 := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	act := json.RawMessage(`{"credential_id":"c","gate":"github","host":"api.github.com","kind":"fetch.get","path":"/ok"}`)
	if err := l.Append(Entry{Time: t0, Kind: KindFetchGet, Action: act}); err != nil {
		t.Fatal(err)
	}

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 1; i <= 40; i++ {
			if err := l.Append(Entry{Time: t0.Add(time.Duration(i) * time.Second), Kind: KindFetchGet, Action: act}); err != nil {
				t.Errorf("Append %d: %v", i, err)
				return
			}
			if i == 20 {
				if _, err := l.Rotate(key); err != nil {
					t.Errorf("Rotate: %v", err)
					return
				}
			}
		}
	}()
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 40 {
				lines, err := l.Tail(5)
				if err != nil {
					t.Errorf("Tail: %v", err)
					return
				}
				for _, line := range lines {
					if !json.Valid(line) {
						t.Errorf("Tail returned partial/invalid JSON line: %q", line)
						return
					}
				}
			}
		}()
	}
	wg.Wait()
}
