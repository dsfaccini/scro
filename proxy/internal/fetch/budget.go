package fetch

import (
	"sync"
	"time"
)

// budget holds every gate's fetch budget (D117): one token bucket per gate,
// in memory, so a restart refills it. Tokens are counted as time:
// a fetch GET costs time.Minute/perMinute of credit, the bucket holds perMinute
// fetch GETs' worth, and credit accrues one-for-one with elapsed time.
type budget struct {
	mu      sync.Mutex
	buckets map[string]*bucket
}

type bucket struct {
	cost, capacity, credit time.Duration
	last                   time.Time
	// pausedUntil stops the gate's fetches while an upstream's rate limit
	// is under its floor, such as Railway's (railway.Pause).
	pausedUntil time.Time
}

// newBudget returns full buckets, one per gate id with its per-minute
// value, each at least 1.
func newBudget(perMinute map[string]int, now time.Time) *budget {
	now = now.Round(0)
	b := &budget{buckets: map[string]*bucket{}}
	for name, n := range perMinute {
		cost := max(time.Minute/time.Duration(n), 1)
		b.buckets[name] = &bucket{cost: cost, capacity: cost * time.Duration(n), credit: cost * time.Duration(n), last: now}
	}
	return b
}

// take charges one fetch to the gate's bucket. When the bucket holds less
// than one, it charges nothing and returns how long until it holds one; while
// the gate is paused, how long until the pause ends, and paused. A gate
// without a bucket is refused.
func (b *budget) take(gate string, now time.Time) (ok bool, wait time.Duration, paused bool) {
	now = now.Round(0)
	b.mu.Lock()
	defer b.mu.Unlock()
	k, found := b.buckets[gate]
	if !found {
		return false, time.Minute, false
	}
	if now.Before(k.pausedUntil) {
		return false, k.pausedUntil.Sub(now), true
	}
	if elapsed := now.Sub(k.last); elapsed > 0 {
		k.credit += min(elapsed, k.capacity-k.credit)
		k.last = now
	}
	if k.credit < k.cost {
		return false, k.cost - k.credit, false
	}
	k.credit -= k.cost
	return true, 0, false
}

// pause stops the gate's fetches until until, or keeps a later pause.
func (b *budget) pause(gate string, until time.Time) {
	until = until.Round(0)
	b.mu.Lock()
	defer b.mu.Unlock()
	if k, found := b.buckets[gate]; found && until.After(k.pausedUntil) {
		k.pausedUntil = until
	}
}

// update replaces per-gate rates after a SIGHUP fetch-lists reload, preserving
// existing credit (clamped to the new capacity) and pause deadlines.
func (b *budget) update(perMinute map[string]int, now time.Time) {
	now = now.Round(0)
	b.mu.Lock()
	defer b.mu.Unlock()
	next := make(map[string]*bucket, len(perMinute))
	for name, n := range perMinute {
		cost := max(time.Minute/time.Duration(n), 1)
		cap := cost * time.Duration(n)
		if prev, ok := b.buckets[name]; ok {
			if elapsed := now.Sub(prev.last); elapsed > 0 {
				prev.credit += min(elapsed, prev.capacity-prev.credit)
				prev.last = now
			}
			prev.cost = cost
			prev.capacity = cap
			if prev.credit > cap {
				prev.credit = cap
			}
			next[name] = prev
		} else {
			next[name] = &bucket{cost: cost, capacity: cap, credit: cap, last: now}
		}
	}
	b.buckets = next
}

// retryAfterSeconds is wait in whole seconds, rounded up, at least 1.
func retryAfterSeconds(wait time.Duration) int64 {
	return max(int64((wait+time.Second-1)/time.Second), 1)
}
