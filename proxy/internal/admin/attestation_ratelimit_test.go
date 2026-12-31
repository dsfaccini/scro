package admin

import (
	"net/netip"
	"testing"
	"time"
)

func TestAttestationRateLimiterCapAndIPv6(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	l := newAttestationRateLimiter(func() time.Time { return now })

	// Spray more distinct IPs than attestationMaxIPs within the idle window to
	// verify LRU eviction keeps the map strictly capped at attestationMaxIPs.
	addr := func(i int) netip.Addr {
		return netip.AddrFrom4([4]byte{198, 51, byte(i >> 8), byte(i)})
	}
	for i := range attestationMaxIPs + 250 {
		now = now.Add(time.Millisecond)
		l.global.tokens = attestationGlobalBurst
		allowed, retry := l.allow(addr(i))
		if !allowed {
			t.Fatalf("ip %d rejected unexpectedly (retry=%d)", i, retry)
		}
		if got := len(l.buckets); got > attestationMaxIPs {
			t.Fatalf("bucket table grew to %d, cap is %d", got, attestationMaxIPs)
		}
	}
	if got := len(l.buckets); got != attestationMaxIPs {
		t.Fatalf("bucket table size = %d, want %d", got, attestationMaxIPs)
	}
	// Oldest entry (0) must have been evicted; most recent must remain.
	if _, ok := l.buckets[addr(0)]; ok {
		t.Fatal("oldest IP entry was not evicted")
	}
	if _, ok := l.buckets[addr(attestationMaxIPs+249)]; !ok {
		t.Fatal("most recent IP entry was evicted")
	}

	// Stale entries (> attestationIdleEvict) are pruned when the cap is hit.
	now = now.Add(attestationIdleEvict + time.Second)
	if allowed, _ := l.allow(netip.MustParseAddr("203.0.113.99")); !allowed {
		t.Fatal("new IP rejected after idle window")
	}
	if got := len(l.buckets); got != 1 {
		t.Fatalf("stale entries not pruned: len=%d, want 1", got)
	}

	// IPv6 addresses in the same /64 share one bucket; a different /64 is distinct.
	l6 := newAttestationRateLimiter(func() time.Time { return now })
	for i := range int(attestationPerIPBurst) {
		if allowed, _ := l6.allow(netip.MustParseAddr("2001:db8:1:2::1")); !allowed {
			t.Fatalf("IPv6 request %d refused within burst", i)
		}
	}
	if allowed, retry := l6.allow(netip.MustParseAddr("2001:db8:1:2:ffff:ffff:ffff:ffff")); allowed || retry < 1 {
		t.Fatalf("same /64 bypassed per-IP limit: allowed=%v retry=%d", allowed, retry)
	}
	if allowed, _ := l6.allow(netip.MustParseAddr("2001:db8:1:3::1")); !allowed {
		t.Fatal("distinct /64 was incorrectly rate-limited")
	}
}

func TestAttestationRateLimiterGlobalRefillAndNoPollute(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	l := newAttestationRateLimiter(func() time.Time { return now })

	// Exhaust the global bucket using distinct IPs.
	for i := range int(attestationGlobalBurst) {
		ip := netip.AddrFrom4([4]byte{192, 0, 2, byte(i + 1)})
		if allowed, _ := l.allow(ip); !allowed {
			t.Fatalf("request %d refused before global burst exhausted", i)
		}
	}
	sizeBefore := len(l.buckets)

	// An unseen IP rejected by the global cap must not allocate a bucket entry.
	freshIP := netip.MustParseAddr("203.0.113.55")
	if allowed, retry := l.allow(freshIP); allowed || retry < 1 {
		t.Fatalf("expected global rejection, got allowed=%v retry=%d", allowed, retry)
	}
	if len(l.buckets) != sizeBefore {
		t.Fatalf("global rejection allocated map entry: got %d, want %d", len(l.buckets), sizeBefore)
	}

	// Advancing just enough for 1 global token allows the fresh IP without charging it earlier.
	now = now.Add(500 * time.Millisecond)
	if allowed, retry := l.allow(freshIP); !allowed {
		t.Fatalf("expected refill after 500ms, got retry=%d", retry)
	}
	if got := l.buckets[freshIP].tokens; got != attestationPerIPBurst-1 {
		t.Fatalf("fresh IP tokens = %v, want %v", got, attestationPerIPBurst-1)
	}
}

func TestAttestationRateLimiterPerIPDoesNotDrainGlobal(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	l := newAttestationRateLimiter(func() time.Time { return now })

	abuser := netip.MustParseAddr("198.51.100.10")
	for i := range int(attestationPerIPBurst) {
		if allowed, _ := l.allow(abuser); !allowed {
			t.Fatalf("abuser request %d refused within per-IP burst", i)
		}
	}
	globalBefore := l.global.tokens
	for range 10 {
		if allowed, retry := l.allow(abuser); allowed || retry != 2 {
			t.Fatalf("expected per-IP 429 retry=2, got allowed=%v retry=%d", allowed, retry)
		}
	}
	if l.global.tokens != globalBefore {
		t.Fatalf("per-IP rejection drained global bucket: got %v, want %v", l.global.tokens, globalBefore)
	}
}
