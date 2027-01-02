package redact

import (
	"bytes"
	"context"
	"io"
	"strings"
	"sync"
	"testing"
)

func TestAcquireReaderZeroesAndPoolsBuffers(t *testing.T) {
	secret := []byte("sk-pool-zero-check-0123456789abcdef")
	red := New(Spec{Seeds: [][]byte{secret}}, []byte(testRepl))
	defer red.Clear()

	payload := append([]byte("prefix "), secret...)
	payload = append(payload, []byte(" suffix")...)

	rd := red.AcquireReader(bytes.NewReader(payload))
	got, err := io.ReadAll(rd)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(got, secret) || !bytes.Contains(got, []byte(testRepl)) {
		t.Fatalf("unexpected redacted output: %q", got)
	}
	workRef := rd.work[:cap(rd.work)]
	scratchRef := rd.scratch[:cap(rd.scratch)]
	rd.Release()

	for i, b := range workRef {
		if b != 0 {
			t.Fatalf("work buffer byte %d not zeroed on Release: %#x", i, b)
		}
	}
	for i, b := range scratchRef {
		if b != 0 {
			t.Fatalf("scratch buffer byte %d not zeroed on Release: %#x", i, b)
		}
	}
	// Double release is a safe no-op.
	rd.Release()
}

func TestAcquireReaderDropsOversizedBuffer(t *testing.T) {
	// A pattern larger than maxPooledReaderCap forces work buffer past the pool cap.
	huge := bytes.Repeat([]byte("A"), maxPooledReaderCap+1024)
	red := New(Spec{Literals: [][]byte{huge}}, []byte(testRepl))
	defer red.Clear()

	rd := red.AcquireReader(bytes.NewReader([]byte("clean")))
	if cap(rd.work) <= maxPooledReaderCap {
		t.Fatalf("expected oversized work buffer > %d, got %d", maxPooledReaderCap, cap(rd.work))
	}
	workRef := rd.work[:cap(rd.work)]
	if _, err := io.ReadAll(rd); err != nil {
		t.Fatal(err)
	}
	rd.Release()
	if rd.work != nil || rd.scratch != nil {
		t.Fatalf("expected oversized buffers dropped on Release")
	}
	for i, b := range workRef {
		if b != 0 {
			t.Fatalf("oversized work buffer byte %d not zeroed on Release: %#x", i, b)
		}
	}
}

func TestAcquireReaderConcurrentRace(t *testing.T) {
	secretA := []byte("sk-concurrent-secret-AAAAAA-0123456789")
	secretB := []byte("sk-concurrent-secret-BBBBBB-9876543210")
	redA := New(Spec{Seeds: [][]byte{secretA}}, []byte(testRepl))
	redB := New(Spec{Seeds: [][]byte{secretB}}, []byte(testRepl))
	defer redA.Clear()
	defer redB.Clear()

	inputA := strings.Repeat("hello "+string(secretA)+" world\n", 100)
	inputB := strings.Repeat("alpha "+string(secretB)+" omega\n", 100)

	var wg sync.WaitGroup
	for g := range 16 {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for range 25 {
				red, in, sec, other := redA, inputA, secretA, secretB
				if id%2 == 1 {
					red, in, sec, other = redB, inputB, secretB, secretA
				}
				rd := red.AcquireReader(strings.NewReader(in))
				out, err := io.ReadAll(rd)
				rd.Release()
				if err != nil {
					t.Errorf("ReadAll failed: %v", err)
					return
				}
				if bytes.Contains(out, sec) || bytes.Contains(out, other) {
					t.Errorf("secret leaked across pooled reader")
					return
				}
			}
		}(g)
	}
	wg.Wait()
}

func TestBudgetEvictorReclaimsIdleCapacity(t *testing.T) {
	b := NewBudget(100)
	rel, err := b.Reserve(context.Background(), 80)
	if err != nil {
		t.Fatal(err)
	}
	called := 0
	b.SetEvictor(func(need int64) int64 {
		called++
		if called == 1 {
			rel()
			return 80
		}
		return 0
	})
	rel2, err := b.Reserve(context.Background(), 100)
	if err != nil {
		t.Fatalf("Reserve failed after evictor freed capacity: %v", err)
	}
	defer rel2()
	if called != 1 {
		t.Fatalf("evictor called %d times, want 1", called)
	}
	if b.Free() != 0 {
		t.Fatalf("Free() = %d, want 0", b.Free())
	}
}
