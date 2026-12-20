package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"math"
	"sync"
	"time"
)

// limiter is a token bucket per key, in this instance's memory only
// (push-relay.md §5): burst at once, then one more each interval.
type limiter struct {
	burst    float64
	interval time.Duration
	hashKey  []byte

	mu      sync.Mutex
	buckets map[[sha256.Size]byte]*bucket
}

type bucket struct {
	tokens float64
	at     time.Time
}

// newLimiter keys its buckets by an HMAC of each key under hashKey, a random
// key of this instance, so its memory holds no device token or address.
func newLimiter(burst int, interval time.Duration, hashKey []byte) *limiter {
	return &limiter{burst: float64(burst), interval: interval, hashKey: hashKey, buckets: map[[sha256.Size]byte]*bucket{}}
}

func (l *limiter) hash(key string) [sha256.Size]byte {
	m := hmac.New(sha256.New, l.hashKey)
	m.Write([]byte(key))
	var h [sha256.Size]byte
	m.Sum(h[:0])
	return h
}

// allow takes one token from key's bucket. When none is left it returns the
// whole seconds until one is.
func (l *limiter) allow(key string, now time.Time) (bool, int) {
	h := l.hash(key)
	l.mu.Lock()
	defer l.mu.Unlock()
	b, ok := l.buckets[h]
	if !ok {
		b = &bucket{tokens: l.burst, at: now}
		l.buckets[h] = b
	}
	b.tokens = l.refilled(b, now)
	b.at = now
	if b.tokens >= 1 {
		b.tokens--
		return true, 0
	}
	wait := (1 - b.tokens) * l.interval.Seconds()
	return false, max(1, int(math.Ceil(wait)))
}

func (l *limiter) refilled(b *bucket, now time.Time) float64 {
	return min(l.burst, b.tokens+float64(now.Sub(b.at))/float64(l.interval))
}

// sweep drops each full bucket: a key that comes back starts full anyway.
func (l *limiter) sweep(now time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for h, b := range l.buckets {
		if l.refilled(b, now) >= l.burst {
			delete(l.buckets, h)
		}
	}
}
