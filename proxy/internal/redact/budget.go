package redact

import (
	"context"
	"errors"
	"fmt"
	"runtime/debug"
	"sync"
	"time"
	"unsafe"
)

// DefaultBudgetBytes bounds the total live automaton memory held concurrently
// across a proxy process (12 MiB, sized alongside bodyBudget for small-VM
// memory limits).
const DefaultBudgetBytes = 12 << 20

const (
	budgetReleaseAfter   = 1 << 20
	freeOSMemoryCooldown = 10 * time.Second
)

// ErrBudgetExceeded is returned when a reservation exceeds the Budget's total
// size or ctx ends before sufficient capacity frees up.
var ErrBudgetExceeded = errors.New("redactor memory budget exceeded")

// MemoryBytes returns the live heap footprint of r's automaton tables and
// replacement bytes (plus struct overhead). Safe on a nil or cleared Redactor.
func (r *Redactor) MemoryBytes() int64 {
	if r == nil {
		return 0
	}
	return int64(unsafe.Sizeof(*r)) +
		int64(cap(r.states))*int64(unsafe.Sizeof(acState{})) +
		int64(cap(r.edges))*int64(unsafe.Sizeof(acEdge{})) +
		int64(cap(r.replacement))
}

// Budget bounds the total live automaton memory held concurrently by active
// requests and sockets. Callers must call the returned release function when
// done so the Redactor is cleared and its bytes are returned to the budget.
type Budget struct {
	size int64

	mu          sync.Mutex
	free        int64
	live        int64 // committed retained bytes (excludes transient compile estimates)
	high        int64 // peak committed retained bytes since last idle transition
	scavenging  bool
	lastFree    time.Time
	freed       chan struct{}
	waiters     int
	waitChanged chan struct{}
	now         func() time.Time
	freeOS      func()
	evictor     func(need int64) int64
	afterNew    func() // test hook invoked right after New returns
}

// SetEvictor installs a callback invoked without holding b.mu when a take
// request sees insufficient free capacity. The callback should evict idle
// retained entries (returning their bytes via their release functions) and
// return the number of bytes evicted so take can re-check capacity before
// parking.
func (b *Budget) SetEvictor(fn func(need int64) int64) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.evictor = fn
}

// NewBudget returns a Budget holding maxBytes. If maxBytes <= 0,
// DefaultBudgetBytes is used.
func NewBudget(maxBytes int64) *Budget {
	if maxBytes <= 0 {
		maxBytes = DefaultBudgetBytes
	}
	return &Budget{
		size:        maxBytes,
		free:        maxBytes,
		freed:       make(chan struct{}),
		waitChanged: make(chan struct{}),
		now:         time.Now,
		freeOS:      debug.FreeOSMemory,
	}
}

// WaitForWaiters blocks until at least n callers are parked waiting on b or
// ctx ends.
func (b *Budget) WaitForWaiters(ctx context.Context, n int) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	for b.waiters < n {
		ch := b.waitChanged
		b.mu.Unlock()
		select {
		case <-ch:
		case <-ctx.Done():
			b.mu.Lock()
			return false
		}
		b.mu.Lock()
	}
	return true
}

// Size returns the Budget's configured total capacity in bytes.
func (b *Budget) Size() int64 { return b.size }

// Free returns the currently unreserved bytes in the Budget.
func (b *Budget) Free() int64 {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.free
}

// Reserve holds n bytes from b until the returned release function is called,
// waiting until capacity frees up or ctx ends. Returns ErrBudgetExceeded if
// n > b.Size() or ctx ends before room becomes available.
func (b *Budget) Reserve(ctx context.Context, n int64) (func(), error) {
	if n < 0 {
		n = 0
	}
	if err := b.take(ctx, n, true); err != nil {
		return nil, err
	}
	var once sync.Once
	return func() {
		once.Do(func() {
			b.give(n)
		})
	}, nil
}

// Compile reserves a conservative compile estimate from b, compiles spec into
// a Redactor, then immediately adjusts the held reservation to the Redactor's
// exact MemoryBytes. Call the returned release function when finished to clear
// the Redactor and return its bytes to b.
func (b *Budget) Compile(ctx context.Context, spec Spec, replacement []byte) (*Redactor, func(), error) {
	est := estimateCompileBytes(spec, replacement)
	if err := b.take(ctx, est, false); err != nil {
		return nil, nil, err
	}
	committed := false
	defer func() {
		if !committed {
			b.abortTake(est)
		}
	}()
	red := New(spec, replacement)
	if b.afterNew != nil {
		b.afterNew()
	}
	if err := ctx.Err(); err != nil {
		red.Clear()
		return nil, nil, fmt.Errorf("%w: %w", ErrBudgetExceeded, err)
	}
	held := red.MemoryBytes()
	b.commit(est, held)
	committed = true
	var once sync.Once
	release := func() {
		once.Do(func() {
			red.Clear()
			b.give(held)
		})
	}
	return red, release, nil
}

// capRoundOverhead bounds Go runtime mallocgc size-class / 8 KiB span rounding
// for a single slice allocation of n bytes.
func capRoundOverhead(n int64) int64 {
	if n <= 0 {
		return 0
	}
	if n <= 32<<10 {
		return n/4 + 64
	}
	return 8 << 10
}

func estimateCompileBytes(spec Spec, replacement []byte) int64 {
	var tier1Bytes int64
	for _, s := range spec.Seeds {
		tier1Bytes += int64(len(s))
	}
	for _, l := range spec.Literals {
		tier1Bytes += int64(len(l))
	}
	if tier1Bytes == 0 && len(spec.DerivedLiterals) == 0 {
		return int64(unsafe.Sizeof(Redactor{}))
	}

	var potentialDerived int64
	for _, d := range spec.DerivedLiterals {
		potentialDerived += int64(len(d))
	}
	for _, s := range spec.Seeds {
		if len(s) >= MinEncodedLen {
			potentialDerived += min(int64(len(s))*72+80, int64(DefaultMaxDerivedPatternBytes))
		}
	}
	derivedCap := min(potentialDerived, int64(DefaultMaxDerivedPatternBytes))

	tier1States := tier1Bytes + 1
	maxTier2States := max(int64(0), int64(DefaultMaxStates)-tier1States)
	derivedBytes := min(derivedCap, maxTier2States)

	states := tier1States + derivedBytes
	edges := max(int64(0), states-1)
	stateBytes := states * int64(unsafe.Sizeof(acState{}))
	edgeBytes := edges * int64(unsafe.Sizeof(acEdge{}))
	replBytes := int64(len(replacement))

	retained := int64(unsafe.Sizeof(Redactor{})) +
		stateBytes + capRoundOverhead(stateBytes) +
		edgeBytes + capRoundOverhead(edgeBytes) +
		replBytes + capRoundOverhead(replBytes)
	buildNodesBytes := states * int64(unsafe.Sizeof(buildNode{}))
	buildEdgesBytes := states * int64(unsafe.Sizeof(buildEdge{}))
	patternScratch := (tier1Bytes+derivedCap)*2 + 4096

	return retained +
		buildNodesBytes + capRoundOverhead(buildNodesBytes) +
		buildEdgesBytes + capRoundOverhead(buildEdgesBytes) +
		patternScratch
}

func (b *Budget) take(ctx context.Context, n int64, commitNow bool) error {
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("%w: %w", ErrBudgetExceeded, err)
	}
	if n > b.size {
		return ErrBudgetExceeded
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	for b.free < n {
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("%w: %w", ErrBudgetExceeded, err)
		}
		if b.evictor != nil {
			need := n - b.free
			evictor := b.evictor
			b.mu.Unlock()
			freed := evictor(need)
			b.mu.Lock()
			if freed > 0 {
				continue
			}
			if b.free >= n {
				break
			}
		}
		freed := b.freed
		b.waiters++
		close(b.waitChanged)
		b.waitChanged = make(chan struct{})
		b.mu.Unlock()
		select {
		case <-freed:
		case <-ctx.Done():
		}
		b.mu.Lock()
		b.waiters--
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("%w: %w", ErrBudgetExceeded, err)
		}
	}
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("%w: %w", ErrBudgetExceeded, err)
	}
	b.free -= n
	if commitNow {
		b.live += n
		b.high = max(b.high, b.live)
	}
	return nil
}

// commit converts a transient pre-compile reservation of est bytes into a
// committed retained reservation of actual bytes. Peak occupancy (b.high)
// tracks only committed retained bytes so transient compile estimates never
// trigger OS memory scavenging.
func (b *Budget) commit(est, actual int64) {
	b.mu.Lock()
	defer b.mu.Unlock()
	delta := actual - est
	b.free -= delta
	b.live += actual
	b.high = max(b.high, b.live)
	if delta < 0 {
		close(b.freed)
		b.freed = make(chan struct{})
	}
}

// onIdleLocked checks whether the budget has returned to idle
// (b.free == b.size). If committed peak occupancy exceeded budgetReleaseAfter,
// returns the scavenge function to run outside b.mu (subject to single-flight
// and freeOSMemoryCooldown). Resets b.high in either case.
func (b *Budget) onIdleLocked() func() {
	if b.free != b.size {
		return nil
	}
	var runScavenge func()
	if b.high > budgetReleaseAfter && !b.scavenging {
		nowFn := b.now
		if nowFn == nil {
			nowFn = time.Now
		}
		now := nowFn()
		if b.lastFree.IsZero() || now.Sub(b.lastFree) >= freeOSMemoryCooldown {
			freeOS := b.freeOS
			if freeOS == nil {
				freeOS = debug.FreeOSMemory
			}
			b.scavenging = true
			b.lastFree = now
			runScavenge = freeOS
		}
	}
	b.high = 0
	return runScavenge
}

func (b *Budget) maybeScavenge(runScavenge func()) {
	if runScavenge == nil {
		return
	}
	go func() {
		defer func() {
			b.mu.Lock()
			b.scavenging = false
			b.mu.Unlock()
		}()
		runScavenge()
	}()
}

// abortTake releases an uncommitted transient compile reservation without
// modifying committed occupancy, while still running idle scavenge checks if
// this release brings the budget back to idle.
func (b *Budget) abortTake(n int64) {
	if n <= 0 {
		return
	}
	b.mu.Lock()
	b.free += n
	close(b.freed)
	b.freed = make(chan struct{})
	runScavenge := b.onIdleLocked()
	b.mu.Unlock()
	b.maybeScavenge(runScavenge)
}

func (b *Budget) give(n int64) {
	if n <= 0 {
		return
	}
	b.mu.Lock()
	b.free += n
	b.live -= n
	close(b.freed)
	b.freed = make(chan struct{})
	runScavenge := b.onIdleLocked()
	b.mu.Unlock()
	b.maybeScavenge(runScavenge)
}
