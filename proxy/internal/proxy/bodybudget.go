package proxy

import (
	"context"
	"runtime/debug"
	"sync"
	"time"
)

// bodyHeadroom is the room of the body budget beyond MaxBodyBytes by default:
// the short bodies in flight fit beside one body of the largest size.
const bodyHeadroom = 16 << 20

// bodyFirstRead is the most of a body a request reads before it takes room
// for the rest. A body this short, as most API calls send, waits only for
// room a large body does not hold.
const bodyFirstRead = 64 << 10

// bodyReleaseAfter is the room held since the budget was last empty past
// which an empty budget returns the freed memory to the system.
const bodyReleaseAfter = 1 << 20

// bodyFreeOSMemoryCooldown bounds how often draining the budget to empty
// triggers debug.FreeOSMemory, matching redact.Budget's cooldown.
const bodyFreeOSMemoryCooldown = 10 * time.Second

// bodyBudget bounds the request body bytes the proxy process holds at once
// (C303). A request takes room before it reads and gives it back when its
// response is written. When the budget is empty again after a large body, it
// returns the freed memory to the system, which the collector would keep for
// minutes.
type bodyBudget struct {
	size int64

	mu   sync.Mutex
	free int64
	// waiting is the room held by requests that wait for more.
	waiting int64
	// high is the most room held since the budget was last empty.
	high int64
	// scavenging guards single-flight FreeOSMemory calls; lastFree records
	// when the last call began.
	scavenging bool
	lastFree   time.Time
	// freed is closed, and replaced, when room is given back.
	freed  chan struct{}
	now    func() time.Time
	freeOS func()
}

func newBodyBudget(size int64) *bodyBudget {
	return &bodyBudget{
		size:   size,
		free:   size,
		freed:  make(chan struct{}),
		now:    time.Now,
		freeOS: debug.FreeOSMemory,
	}
}

// take takes n bytes of room, waiting until they are free or ctx ends. held is
// the room the caller holds while it waits. A request waits only for room
// that frees up while every waiting request keeps what it holds, so waiting
// requests never hold the room each other needs; otherwise take returns false
// at once.
func (b *bodyBudget) take(ctx context.Context, n, held int64) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if n > b.size-b.waiting-held {
		return false
	}
	b.waiting += held
	defer func() { b.waiting -= held }()
	for b.free < n {
		freed := b.freed
		b.mu.Unlock()
		select {
		case <-freed:
		case <-ctx.Done():
		}
		b.mu.Lock()
		if ctx.Err() != nil {
			return false
		}
	}
	b.free -= n
	b.high = max(b.high, b.size-b.free)
	return true
}

// give gives back n bytes of room.
func (b *bodyBudget) give(n int64) {
	if n <= 0 {
		return
	}
	b.mu.Lock()
	b.free += n
	close(b.freed)
	b.freed = make(chan struct{})
	var runScavenge func()
	if b.free == b.size {
		if b.high > bodyReleaseAfter && !b.scavenging {
			nowFn := b.now
			if nowFn == nil {
				nowFn = time.Now
			}
			now := nowFn()
			if b.lastFree.IsZero() || now.Sub(b.lastFree) >= bodyFreeOSMemoryCooldown {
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
	}
	b.mu.Unlock()
	if runScavenge != nil {
		go func() {
			defer func() {
				b.mu.Lock()
				b.scavenging = false
				b.mu.Unlock()
			}()
			runScavenge()
		}()
	}
}
