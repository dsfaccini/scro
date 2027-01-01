package redact

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"runtime"
	"sync"
	"sync/atomic"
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

func TestBudgetCanceledBeforeAndAfterNew(t *testing.T) {
	t.Parallel()
	b := NewBudget(DefaultBudgetBytes)
	canceledCtx, cancel := context.WithCancel(context.Background())
	cancel()

	// Immediate free-capacity already-canceled ctx on Reserve.
	if rel, err := b.Reserve(canceledCtx, 1024); err == nil || rel != nil {
		t.Fatalf("Reserve with canceled ctx: err=%v, hasRelease=%t, want error and nil release", err, rel != nil)
	} else if !errors.Is(err, ErrBudgetExceeded) || !errors.Is(err, context.Canceled) {
		t.Fatalf("Reserve with canceled ctx err = %v, want ErrBudgetExceeded and context.Canceled", err)
	}
	if b.Free() != b.Size() {
		t.Fatalf("Free() = %d, want %d after canceled Reserve", b.Free(), b.Size())
	}

	// Immediate free-capacity already-canceled ctx on Compile.
	spec := Spec{Seeds: [][]byte{[]byte("sk-cancel-test-secret-0123456789")}}
	if red, rel, err := b.Compile(canceledCtx, spec, []byte("[scro:redacted]")); err == nil || red != nil || rel != nil {
		t.Fatalf("Compile with canceled ctx: red=%v, hasRelease=%t, err=%v, want nil redactor and error", red, rel != nil, err)
	} else if !errors.Is(err, ErrBudgetExceeded) || !errors.Is(err, context.Canceled) {
		t.Fatalf("Compile with canceled ctx err = %v, want ErrBudgetExceeded and context.Canceled", err)
	}
	if b.Free() != b.Size() {
		t.Fatalf("Free() = %d, want %d after canceled Compile", b.Free(), b.Size())
	}

	// Post-New cancellation during Compile via afterNew hook.
	b2 := NewBudget(DefaultBudgetBytes)
	ctx2, cancel2 := context.WithCancel(context.Background())
	defer cancel2()
	b2.afterNew = func() {
		cancel2()
	}
	if red, rel, err := b2.Compile(ctx2, spec, []byte("[scro:redacted]")); err == nil || red != nil || rel != nil {
		t.Fatalf("Compile canceled after New: red=%v, hasRelease=%t, err=%v, want nil redactor and error", red, rel != nil, err)
	} else if !errors.Is(err, ErrBudgetExceeded) || !errors.Is(err, context.Canceled) {
		t.Fatalf("Compile canceled after New err = %v, want ErrBudgetExceeded and context.Canceled", err)
	}
	if b2.Free() != b2.Size() {
		t.Fatalf("Free() = %d, want %d after post-New canceled Compile", b2.Free(), b2.Size())
	}
}

func TestBudgetConcurrentOverlappingWorstCaseHeap(t *testing.T) {
	const (
		fieldCount = 8
		fieldSize  = 4 << 10
		workers    = 8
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
	var sampleMu sync.Mutex
	var maxHeapAlloc uint64
	var maxHeapInuse uint64
	sample := func() {
		var ms runtime.MemStats
		runtime.ReadMemStats(&ms)
		sampleMu.Lock()
		if ms.HeapAlloc > maxHeapAlloc {
			maxHeapAlloc = ms.HeapAlloc
		}
		if ms.HeapInuse > maxHeapInuse {
			maxHeapInuse = ms.HeapInuse
		}
		sampleMu.Unlock()
	}
	sample()

	start := make(chan struct{})
	done := make(chan struct{})
	var samplerWG sync.WaitGroup
	samplerWG.Add(1)
	go func() {
		defer samplerWG.Done()
		for {
			sample()
			select {
			case <-done:
				return
			default:
				runtime.Gosched()
			}
		}
	}()

	var wg sync.WaitGroup
	errs := make(chan error, workers)
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			red, rel, err := b.Compile(context.Background(), spec, []byte("[scro:redacted]"))
			if err != nil {
				errs <- err
				return
			}
			sample()
			if !red.Contains(seeds[0]) {
				rel()
				errs <- errors.New("compiled redactor missed seed")
				return
			}
			rel()
		}()
	}
	close(start)
	wg.Wait()
	close(done)
	samplerWG.Wait()
	close(errs)
	for err := range errs {
		t.Errorf("concurrent worst-case Compile: %v", err)
	}

	runtime.GC()
	var after runtime.MemStats
	runtime.ReadMemStats(&after)
	t.Logf("%d overlapping 8x4KiB+8 placements: maxHeapAlloc=%.2f MiB, maxHeapInuse=%.2f MiB, postGCHeapAlloc=%.2f MiB, free=%d",
		workers, float64(maxHeapAlloc)/(1<<20), float64(maxHeapInuse)/(1<<20), float64(after.HeapAlloc)/(1<<20), b.Free())

	if maxHeapAlloc > 48<<20 {
		t.Fatalf("peak HeapAlloc = %.2f MiB, exceeds 48 MiB envelope", float64(maxHeapAlloc)/(1<<20))
	}
	if maxHeapInuse > 64<<20 {
		t.Fatalf("peak HeapInuse = %.2f MiB, exceeds 64 MiB envelope", float64(maxHeapInuse)/(1<<20))
	}
	if b.Free() != b.Size() {
		t.Fatalf("Free() = %d, want %d after all releases", b.Free(), b.Size())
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

func TestEstimateCompileBytesUpperBound(t *testing.T) {
	t.Parallel()
	repl := []byte("[scro:redacted]")
	cases := []struct {
		name string
		spec Spec
	}{
		{name: "empty", spec: Spec{}},
		{name: "tiny_literal", spec: Spec{Literals: [][]byte{[]byte("x")}}},
		{name: "short_seed", spec: Spec{Seeds: [][]byte{[]byte("abc123")}}},
		{name: "derived_only_small", spec: Spec{DerivedLiterals: [][]byte{[]byte("derived-token-123")}}},
		{name: "derived_only_skipped", spec: Spec{DerivedLiterals: [][]byte{make([]byte, DefaultMaxStates)}}},
		{name: "single_seed_ascii", spec: Spec{Seeds: [][]byte{[]byte("sk-proj-0123456789abcdef/+?=&<>\"")}}},
		{name: "single_seed_all_slash_8", spec: Spec{Seeds: [][]byte{[]byte("////////")}}},
		{name: "single_seed_all_nul_16", spec: Spec{Seeds: [][]byte{make([]byte, 16)}}},
		{name: "single_seed_all_lt_64", spec: Spec{Seeds: [][]byte{[]byte(fmt.Sprintf("%0*s", 64, ""))}}},
		{name: "single_seed_all_nul_512", spec: Spec{Seeds: [][]byte{make([]byte, 512)}}},
		{name: "single_seed_all_nul_1024", spec: Spec{Seeds: [][]byte{make([]byte, 1024)}}},
	}
	// Replace "single_seed_all_lt_64" payload with 64 '<' chars.
	lt64 := make([]byte, 64)
	for i := range lt64 {
		lt64[i] = '<'
	}
	cases[8].spec.Seeds[0] = lt64

	// Add 8 x 4 KiB + 8 distinct placements.
	wSeeds := make([][]byte, 0, 16)
	for i := range 8 {
		buf := make([]byte, 4<<10)
		for j := range buf {
			buf[j] = byte('!' + ((i*37 + j*13 + 7) % 90))
		}
		wSeeds = append(wSeeds, buf, append([]byte(fmt.Sprintf("Hdr-%d: ", i)), buf...))
	}
	cases = append(cases, struct {
		name string
		spec Spec
	}{name: "worst_8x4kib_8placements", spec: Spec{Seeds: wSeeds}})

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			est := estimateCompileBytes(tc.spec, repl)
			b := NewBudget(est)
			red, rel, err := b.Compile(context.Background(), tc.spec, repl)
			if err != nil {
				t.Fatalf("Compile at exact est=%d failed: %v", est, err)
			}
			mem := red.MemoryBytes()
			free := b.Free()
			rel()
			if mem > est {
				t.Fatalf("MemoryBytes()=%d exceeded estimateCompileBytes()=%d", mem, est)
			}
			if free < 0 {
				t.Fatalf("budget Free() dipped negative: %d (est=%d mem=%d)", free, est, mem)
			}
			if b.Free() != b.Size() {
				t.Fatalf("budget Free()=%d != Size()=%d after release", b.Free(), b.Size())
			}
		})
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

func TestBudgetFreeOSMemoryTracksCommittedAndThrottles(t *testing.T) {
	t.Parallel()

	// (a) A 120-byte Bearer seed produces a compile estimate > budgetReleaseAfter (1 MiB)
	// while its committed retained redactor is far smaller. Idle release must NOT trigger freeOS.
	b := NewBudget(DefaultBudgetBytes)
	now := time.Unix(1_700_000_000, 0)
	var mu sync.Mutex
	calls := 0
	b.now = func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return now
	}
	b.freeOS = func() {
		mu.Lock()
		calls++
		mu.Unlock()
	}

	seed := bytes.Repeat([]byte("k"), 300)
	spec := Spec{Seeds: [][]byte{seed}}
	est := estimateCompileBytes(spec, []byte("[scro:redacted]"))
	if est <= budgetReleaseAfter {
		t.Fatalf("test setup: expected est=%d > budgetReleaseAfter=%d", est, budgetReleaseAfter)
	}
	red, rel, err := b.Compile(context.Background(), spec, []byte("[scro:redacted]"))
	if err != nil {
		t.Fatalf("Compile failed: %v", err)
	}
	if mem := red.MemoryBytes(); mem >= budgetReleaseAfter {
		t.Fatalf("test setup: expected retained MemoryBytes=%d < budgetReleaseAfter=%d", mem, budgetReleaseAfter)
	}
	rel()
	mu.Lock()
	gotSmall := calls
	gotHigh := b.high
	mu.Unlock()
	if gotSmall != 0 || gotHigh != 0 {
		t.Fatalf("small retained compile tripped scavenging: calls=%d high=%d", gotSmall, gotHigh)
	}

	// (b) Single-flight + cooldown throttling for genuinely large committed occupancy.
	entered := make(chan struct{}, 4)
	proceed := make(chan struct{})
	var scavengeCalls atomic.Int64
	b.freeOS = func() {
		scavengeCalls.Add(1)
		entered <- struct{}{}
		<-proceed
	}

	// First idle transition starts scavenging.
	r1, err := b.Reserve(context.Background(), budgetReleaseAfter+1)
	if err != nil {
		t.Fatalf("Reserve 1 failed: %v", err)
	}
	r1()
	<-entered
	if scavengeCalls.Load() != 1 {
		t.Fatalf("expected 1 scavenge call, got %d", scavengeCalls.Load())
	}

	// Concurrent idle transition while first is still running (even after cooldown elapses)
	// must NOT spawn a second concurrent scavenge.
	mu.Lock()
	now = now.Add(freeOSMemoryCooldown + time.Second)
	mu.Unlock()
	r2, err := b.Reserve(context.Background(), budgetReleaseAfter+1)
	if err != nil {
		t.Fatalf("Reserve 2 failed: %v", err)
	}
	r2()

	// Complete first scavenge deterministically and wait until scavenging flag clears.
	close(proceed)
	for {
		b.mu.Lock()
		busy := b.scavenging
		b.mu.Unlock()
		if !busy {
			break
		}
		runtime.Gosched()
	}
	if scavengeCalls.Load() != 1 {
		t.Fatalf("concurrent idle transition bypassed single-flight guard: calls=%d", scavengeCalls.Load())
	}

	// Within cooldown after first invocation, another idle transition must NOT trigger scavenging.
	mu.Lock()
	now = time.Unix(1_700_000_000, 0).Add(freeOSMemoryCooldown - time.Second)
	mu.Unlock()
	r3, err := b.Reserve(context.Background(), budgetReleaseAfter+1)
	if err != nil {
		t.Fatalf("Reserve 3 failed: %v", err)
	}
	r3()
	if scavengeCalls.Load() != 1 {
		t.Fatalf("cooldown failed to throttle idle transition: calls=%d", scavengeCalls.Load())
	}

	// Once cooldown has elapsed and no scavenge is in flight, next idle transition runs.
	done2 := make(chan struct{})
	b.freeOS = func() {
		scavengeCalls.Add(1)
		close(done2)
	}
	mu.Lock()
	now = time.Unix(1_700_000_000, 0).Add(freeOSMemoryCooldown)
	mu.Unlock()
	r4, err := b.Reserve(context.Background(), budgetReleaseAfter+1)
	if err != nil {
		t.Fatalf("Reserve 4 failed: %v", err)
	}
	r4()
	<-done2
	if scavengeCalls.Load() != 2 {
		t.Fatalf("expected second scavenge after cooldown, got %d", scavengeCalls.Load())
	}
}

func TestBudgetReleaseThenCancelTriggersIdleScavenge(t *testing.T) {
	t.Parallel()
	b := NewBudget(DefaultBudgetBytes)
	now := time.Unix(1_700_001_000, 0)
	b.now = func() time.Time { return now }

	var scavengeCalls atomic.Int64
	scavenged := make(chan struct{}, 2)
	b.freeOS = func() {
		scavengeCalls.Add(1)
		scavenged <- struct{}{}
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Hold a large committed reservation so b.high > budgetReleaseAfter.
	relLive, err := b.Reserve(context.Background(), budgetReleaseAfter+1)
	if err != nil {
		t.Fatalf("Reserve failed: %v", err)
	}

	// Start a Compile that pauses inside afterNew while holding its transient estimate.
	// Release the live reservation while Compile is still active (so give() is not idle),
	// verify lastFree is still zero immediately, then cancel ctx so abortTake() transitions
	// the budget to idle and invokes freeOS exactly once.
	b.afterNew = func() {
		relLive()
		b.mu.Lock()
		lf := b.lastFree
		b.mu.Unlock()
		if !lf.IsZero() {
			t.Errorf("lastFree set to %v before canceled compile released its transient estimate", lf)
		}
		cancel()
	}

	_, _, err = b.Compile(ctx, Spec{Seeds: [][]byte{[]byte("sk-release-cancel-seed")}}, []byte("[scro:redacted]"))
	if !errors.Is(err, ErrBudgetExceeded) || !errors.Is(err, context.Canceled) {
		t.Fatalf("expected canceled ErrBudgetExceeded, got %v", err)
	}
	<-scavenged
	b.mu.Lock()
	lf := b.lastFree
	b.mu.Unlock()
	if !lf.Equal(now) {
		t.Fatalf("lastFree = %v, want %v", lf, now)
	}
	if got := scavengeCalls.Load(); got != 1 {
		t.Fatalf("scavengeCalls = %d, want 1", got)
	}
	if b.Free() != b.Size() {
		t.Fatalf("budget leaked: free=%d size=%d", b.Free(), b.Size())
	}
}
