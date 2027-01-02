package ca

import (
	"fmt"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

func newBenchCA(b *testing.B) *CA {
	b.Helper()
	dir := filepath.Join(b.TempDir(), "data")
	now := time.Date(2026, 10, 23, 12, 0, 0, 0, time.UTC)
	c, err := LoadOrCreate(dir, func() time.Time { return now })
	if err != nil {
		b.Fatal(err)
	}
	return c
}

func BenchmarkCACachedHitParallel(b *testing.B) {
	c := newBenchCA(b)
	if _, err := c.Leaf("api.github.com"); err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			if _, err := c.Leaf("api.github.com"); err != nil {
				b.Fatal(err)
			}
		}
	})
}

func BenchmarkCACachedMissWithConcurrentHits(b *testing.B) {
	c := newBenchCA(b)
	if _, err := c.Leaf("api.github.com"); err != nil {
		b.Fatal(err)
	}
	var seq atomic.Uint64
	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		i := seq.Add(1)
		// 1 in 8 goroutines continuously mints distinct hosts; the rest hit cache.
		if i%8 == 0 {
			var n uint64
			for pb.Next() {
				n++
				host := fmt.Sprintf("miss-%d-%d.example.test", i, n)
				if _, err := c.Leaf(host); err != nil {
					b.Fatal(err)
				}
			}
			return
		}
		for pb.Next() {
			if _, err := c.Leaf("api.github.com"); err != nil {
				b.Fatal(err)
			}
		}
	})
}
