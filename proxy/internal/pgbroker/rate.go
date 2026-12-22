package pgbroker

import (
	"sync"
	"time"
)

const (
	// MaxConcurrentReadsPerTarget caps simultaneous read connections per target.
	MaxConcurrentReadsPerTarget = 4
	// MaxTotalPGConns caps simultaneous PostgreSQL connections across all targets.
	MaxTotalPGConns = 8
)

type bucket struct {
	tokens   float64
	capacity float64
	perSec   float64
	last     time.Time
}

type rateLimiter struct {
	mu      sync.Mutex
	now     func() time.Time
	buckets map[string]*bucket
}

func newRateLimiter(now func() time.Time) *rateLimiter {
	if now == nil {
		now = time.Now
	}
	return &rateLimiter{now: now, buckets: map[string]*bucket{}}
}

func (rl *rateLimiter) allow(key string, ratePerMinute, burst int) bool {
	if ratePerMinute <= 0 {
		return true
	}
	if burst <= 0 {
		burst = ratePerMinute
	}
	now := rl.now()
	rl.mu.Lock()
	defer rl.mu.Unlock()
	b, ok := rl.buckets[key]
	if !ok {
		b = &bucket{
			tokens:   float64(burst),
			capacity: float64(burst),
			perSec:   float64(ratePerMinute) / 60.0,
			last:     now,
		}
		rl.buckets[key] = b
	} else {
		elapsed := now.Sub(b.last).Seconds()
		if elapsed > 0 {
			b.tokens += elapsed * b.perSec
			if b.tokens > b.capacity {
				b.tokens = b.capacity
			}
		}
		b.last = now
	}
	if b.tokens < 1.0 {
		return false
	}
	b.tokens -= 1.0
	return true
}

func (rl *rateLimiter) clear() {
	rl.mu.Lock()
	defer rl.mu.Unlock()
	clear(rl.buckets)
}

type connPoolSem struct {
	global chan struct{}
	mu     sync.Mutex
	target map[string]chan struct{}
}

func newConnPoolSem() *connPoolSem {
	return &connPoolSem{
		global: make(chan struct{}, MaxTotalPGConns),
		target: map[string]chan struct{}{},
	}
}

func (s *connPoolSem) targetChan(targetID string) chan struct{} {
	s.mu.Lock()
	defer s.mu.Unlock()
	ch, ok := s.target[targetID]
	if !ok {
		ch = make(chan struct{}, MaxConcurrentReadsPerTarget)
		s.target[targetID] = ch
	}
	return ch
}

func (s *connPoolSem) acquireRead(targetID string) (func(), bool) {
	tch := s.targetChan(targetID)
	select {
	case s.global <- struct{}{}:
	default:
		return nil, false
	}
	select {
	case tch <- struct{}{}:
		return func() {
			<-tch
			<-s.global
		}, true
	default:
		<-s.global
		return nil, false
	}
}

func (s *connPoolSem) acquireExec() (func(), bool) {
	select {
	case s.global <- struct{}{}:
		return func() { <-s.global }, true
	default:
		return nil, false
	}
}
