package redact

import (
	"context"
	"errors"
	"fmt"
	"runtime"
	"sync"
	"testing"
	"time"
)

func TestBudgetAdmissionWaitReleaseAndCancel(t *testing.T) {
	t.Parallel()
	b := NewBudget(1 << 20)
	if b.Size() != 1<<20 || b.Free() != 1<<20 {
		t.Fatalf("unexpected initial budget: size=%d free=%d", b.Size(), b.Free())
	}

	// Reservation exceeding total size fails closed immediately.
	if _, err := b.Reserve(context.Background(), (1<<20)+1); !errors.Is(err, ErrBudgetExceeded) {
		t.Fatalf("oversized Reserve err = %v, want ErrBudgetExceeded", err)
	}

	rel1, err := b.Reserve(context.Background(), 700<<10)
	if err != nil {
		t.Fatalf("first Reserve: %v", err)
	}
	if b.Free() != 1<<20-700<<10 {
		t.Fatalf("free after first reserve = %d", b.Free())
	}

	// Second request waits until first releases.
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	acquired := make(chan func(), 1)
	go func() {
		rel2, err := b.Reserve(ctx, 700<<10)
		if err != nil {
			t.Errorf("waiting Reserve: %v", err)
			return
		}
		acquired <- rel2
	}()

	// Context cancel on a third request fails closed without taking room.
	shortCtx, shortCancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer shortCancel()
	if _, err := b.Reserve(shortCtx, 700<<10); !errors.Is(err, ErrBudgetExceeded) {
		t.Fatalf("canceled Reserve err = %v, want ErrBudgetExceeded", err)
	}

	// Release first (and verify idempotency).
	rel1()
	rel1()

	select {
	case rel2 := <-acquired:
		rel2()
		rel2()
	case <-time.After(2 * time.Second):
		t.Fatal("waiting Reserve did not acquire after release")
	}

	if b.Free() != b.Size() {
		t.Fatalf("free after all releases = %d, want %d", b.Free(), b.Size())
	}
}

func TestBudgetCompileExactAccountingAndClear(t *testing.T) {
	t.Parallel()
	b := NewBudget(DefaultBudgetBytes)
	spec := Spec{Seeds: [][]byte{[]byte("sk-budget-test-secret-0123456789")}}
	red, release, err := b.Compile(context.Background(), spec, []byte("[scro:redacted]"))
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	mem := red.MemoryBytes()
	if mem <= 0 {
		t.Fatalf("MemoryBytes = %d", mem)
	}
	if got, want := b.Free(), b.Size()-mem; got != want {
		t.Fatalf("Free() = %d, want %d (mem=%d)", got, want, mem)
	}

	// Concurrent compiles all release cleanly back to full capacity.
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r, rel, err := b.Compile(context.Background(), spec, []byte("[scro:redacted]"))
			if err != nil {
				t.Errorf("concurrent Compile: %v", err)
				return
			}
			if !r.Contains([]byte("sk-budget-test-secret-0123456789")) {
				t.Errorf("compiled redactor missed seed")
			}
			rel()
			rel()
		}()
	}
	wg.Wait()

	release()
	release()
	if !red.Empty() {
		t.Fatal("expected redactor cleared on release")
	}
	if b.Free() != b.Size() {
		t.Fatalf("Free() = %d, want %d", b.Free(), b.Size())
	}
}

func TestBudgetWorstCaseConcurrentHeap(t *testing.T) {
	const (
		fieldCount = 8
		fieldSize  = 4 << 10
		streams    = 4
	)
	seeds := make([][]byte, 0, fieldCount*2)
	for i := range fieldCount {
		buf := make([]byte, fieldSize)
		for j := range buf {
			buf[j] = byte('!' + ((i*37 + j*13 + 7) % 90))
		}
		seeds = append(seeds, buf, append([]byte(fmt.Sprintf("P%d:", i)), buf...))
	}
	spec := Spec{Seeds: seeds}
	b := NewBudget(DefaultBudgetBytes)

	runtime.GC()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)

	reds := make([]*Redactor, streams)
	releases := make([]func(), streams)
	var totalTable int64
	for i := range streams {
		r, rel, err := b.Compile(context.Background(), spec, []byte("[scro:redacted]"))
		if err != nil {
			t.Fatalf("stream %d Compile: %v", i, err)
		}
		reds[i] = r
		releases[i] = rel
		totalTable += r.MemoryBytes()
	}

	runtime.GC()
	runtime.ReadMemStats(&after)
	t.Logf("%d concurrent 8x4KiB+8 placements: totalTable=%d bytes (%.2f MiB), liveHeapDelta=%d bytes (%.2f MiB), budgetFree=%d bytes",
		streams, totalTable, float64(totalTable)/(1<<20),
		int64(after.HeapAlloc)-int64(before.HeapAlloc), float64(int64(after.HeapAlloc)-int64(before.HeapAlloc))/(1<<20),
		b.Free())

	if totalTable > b.Size() {
		t.Fatalf("totalTable %d exceeds budget %d", totalTable, b.Size())
	}
	if int64(after.HeapAlloc) > 32<<20 {
		t.Fatalf("post-GC HeapAlloc = %.2f MiB, exceeds 32 MiB sanity cap", float64(after.HeapAlloc)/(1<<20))
	}
	for _, rel := range releases {
		rel()
	}
	if b.Free() != b.Size() {
		t.Fatalf("Free() = %d, want %d", b.Free(), b.Size())
	}
}

func BenchmarkCompileWorstCase8x4KiB(b *testing.B) {
	const (
		fieldCount = 8
		fieldSize  = 4 << 10
	)
	seeds := make([][]byte, 0, fieldCount*2)
	for i := range fieldCount {
		buf := make([]byte, fieldSize)
		for j := range buf {
			buf[j] = byte('!' + ((i*37 + j*13 + 7) % 90))
		}
		seeds = append(seeds, buf, append([]byte(fmt.Sprintf("Hdr-%d: ", i)), buf...))
	}
	spec := Spec{Seeds: seeds}
	repl := []byte("[scro:redacted]")
	b.ReportAllocs()
	b.ResetTimer()
	var mem int64
	for range b.N {
		r := New(spec, repl)
		mem = r.MemoryBytes()
		r.Clear()
	}
	b.ReportMetric(float64(mem), "table_bytes")
}
