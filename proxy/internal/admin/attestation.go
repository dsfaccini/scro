package admin

import (
	"math"
	"net/netip"
	"sync"
	"time"
)

const (
	// Per-IP token bucket: burst of 5, refilling at 30 req/min (1 token every 2s).
	attestationPerIPBurst      = 5.0
	attestationPerIPRatePerMin = 30.0
	// Global token bucket: burst of 20, refilling at 120 req/min (2 tokens/s),
	// so distributed floods cannot saturate the TEE attestation ioctl.
	attestationGlobalBurst      = 20.0
	attestationGlobalRatePerMin = 120.0
	// Cap tracked IP buckets so a random-IP spray cannot grow memory unboundedly.
	attestationMaxIPs    = 1024
	attestationIdleEvict = 5 * time.Minute
)

type attestationBucket struct {
	tokens float64
	last   time.Time
}

// attestationRateLimiter enforces both a bounded per-IP (IPv6 /64) token bucket
// and a global token bucket for GET /v1/attestation.
type attestationRateLimiter struct {
	mu      sync.Mutex
	now     func() time.Time
	global  attestationBucket
	buckets map[netip.Addr]*attestationBucket
}

func newAttestationRateLimiter(now func() time.Time) *attestationRateLimiter {
	if now == nil {
		now = time.Now
	}
	return &attestationRateLimiter{
		now:     now,
		global:  attestationBucket{tokens: attestationGlobalBurst, last: now()},
		buckets: map[netip.Addr]*attestationBucket{},
	}
}

func attestationBucketKey(addr netip.Addr) netip.Addr {
	if !addr.IsValid() {
		return netip.Addr{}
	}
	addr = addr.Unmap().WithZone("")
	if addr.Is6() {
		if p, err := addr.Prefix(64); err == nil {
			return p.Masked().Addr()
		}
	}
	return addr
}

func refillBucket(b *attestationBucket, now time.Time, burst, ratePerSec float64) {
	elapsed := now.Sub(b.last).Seconds()
	if elapsed > 0 {
		b.tokens += elapsed * ratePerSec
		if b.tokens > burst {
			b.tokens = burst
		}
		b.last = now
	}
}

func retryAfterSeconds(tokens, ratePerSec float64) int {
	if tokens >= 1.0 || ratePerSec <= 0 {
		return 1
	}
	secs := int(math.Ceil((1.0 - tokens) / ratePerSec))
	if secs < 1 {
		return 1
	}
	return secs
}

// allow reports whether addr may proceed with an attestation request.
// When rejected, retryAfter is the integer Retry-After delay in seconds (>= 1).
func (l *attestationRateLimiter) allow(addr netip.Addr) (allowed bool, retryAfter int) {
	const (
		perIPRatePerSec  = attestationPerIPRatePerMin / 60.0
		globalRatePerSec = attestationGlobalRatePerMin / 60.0
	)
	key := attestationBucketKey(addr)
	now := l.now()

	l.mu.Lock()
	defer l.mu.Unlock()

	refillBucket(&l.global, now, attestationGlobalBurst, globalRatePerSec)

	b, exists := l.buckets[key]
	if exists {
		refillBucket(b, now, attestationPerIPBurst, perIPRatePerSec)
		if b.tokens < 1.0 {
			wait := retryAfterSeconds(b.tokens, perIPRatePerSec)
			if l.global.tokens < 1.0 {
				if gWait := retryAfterSeconds(l.global.tokens, globalRatePerSec); gWait > wait {
					wait = gWait
				}
			}
			return false, wait
		}
	}

	if l.global.tokens < 1.0 {
		// Reject without allocating or evicting a per-IP entry when the global
		// bucket is already exhausted, and without charging an existing IP bucket.
		return false, retryAfterSeconds(l.global.tokens, globalRatePerSec)
	}

	if !exists {
		if len(l.buckets) >= attestationMaxIPs {
			l.evictLocked(now)
		}
		b = &attestationBucket{tokens: attestationPerIPBurst, last: now}
		l.buckets[key] = b
	}

	b.tokens -= 1.0
	l.global.tokens -= 1.0
	return true, 0
}

func (l *attestationRateLimiter) evictLocked(now time.Time) {
	for k, existing := range l.buckets {
		if now.Sub(existing.last) > attestationIdleEvict {
			delete(l.buckets, k)
		}
	}
	if len(l.buckets) < attestationMaxIPs {
		return
	}
	var oldestKey netip.Addr
	var oldestTime time.Time
	first := true
	for k, existing := range l.buckets {
		if first || existing.last.Before(oldestTime) {
			oldestKey = k
			oldestTime = existing.last
			first = false
		}
	}
	if !first {
		delete(l.buckets, oldestKey)
	}
}
