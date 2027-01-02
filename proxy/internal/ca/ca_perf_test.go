package ca

import (
	"fmt"
	"sync"
	"testing"
)

func TestCACachedConcurrentSingleflightAndLRU(t *testing.T) {
	c, _, _ := newTestCA(t)

	// Concurrent misses for the same host coalesce into one certificate.
	const workers = 16
	certs := make([]*byte, workers)
	serials := make([]string, workers)
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := range workers {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			<-start
			leaf, err := c.Leaf("coalesce.example.test")
			if err != nil {
				t.Errorf("Leaf: %v", err)
				return
			}
			_ = certs[idx]
			serials[idx] = leaf.Leaf.SerialNumber.String()
		}(i)
	}
	close(start)
	wg.Wait()
	for i := 1; i < workers; i++ {
		if serials[i] == "" || serials[i] != serials[0] {
			t.Fatalf("expected singleflight to return one cert: serials[0]=%q serials[%d]=%q", serials[0], i, serials[i])
		}
	}

	// Deterministic LRU eviction: fill to maxCachedLeaves (pre-seeding filler
	// entries sharing one minted cert so the test stays fast under -race),
	// touch lru-0, insert one more host, and verify lru-1 (LRU) is evicted
	// while lru-0 stays.
	c2, _, _ := newTestCA(t)
	leaf0, err := c2.Leaf("lru-0.example.test")
	if err != nil {
		t.Fatal(err)
	}
	leaf1, err := c2.Leaf("lru-1.example.test")
	if err != nil {
		t.Fatal(err)
	}
	filler, err := c2.Leaf("lru-filler.example.test")
	if err != nil {
		t.Fatal(err)
	}
	c2.mu.Lock()
	for i := 3; i < maxCachedLeaves; i++ {
		k := fmt.Sprintf("lru-%d.example.test", i)
		e := &leafEntry{key: k, cert: filler, gen: c2.gen}
		e.elem = c2.order.PushFront(e)
		c2.leaves[k] = e
	}
	c2.mu.Unlock()
	// Touch lru-0 so it moves to the front of the LRU list.
	got0, err := c2.Leaf("lru-0.example.test")
	if err != nil || got0.Leaf.SerialNumber.Cmp(leaf0.Leaf.SerialNumber) != 0 {
		t.Fatalf("lru-0 unexpectedly evicted before overflow")
	}
	// Adding one more entry must evict lru-1 (now the least recently used).
	if _, err := c2.Leaf("lru-overflow.example.test"); err != nil {
		t.Fatal(err)
	}
	got0After, err := c2.Leaf("lru-0.example.test")
	if err != nil || got0After.Leaf.SerialNumber.Cmp(leaf0.Leaf.SerialNumber) != 0 {
		t.Fatalf("lru-0 should have stayed cached after touching it")
	}
	got1After, err := c2.Leaf("lru-1.example.test")
	if err != nil || got1After.Leaf.SerialNumber.Cmp(leaf1.Leaf.SerialNumber) == 0 {
		t.Fatalf("lru-1 should have been evicted as LRU")
	}
}

func TestCACachedConcurrentRotateRace(t *testing.T) {
	c, _, _ := newTestCA(t)
	var wg sync.WaitGroup
	for g := range 8 {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := range 10 {
				host := fmt.Sprintf("rot-%d-%d.example.test", id, i%3)
				if _, err := c.Leaf(host); err != nil {
					t.Errorf("Leaf(%s): %v", host, err)
				}
			}
		}(g)
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		for range 3 {
			if err := c.Rotate(); err != nil {
				t.Errorf("Rotate: %v", err)
			}
		}
	}()
	wg.Wait()
	// Every newly served leaf after Rotate must chain to the current CA.
	leaf, err := c.Leaf("rot-0-0.example.test")
	if err != nil {
		t.Fatal(err)
	}
	if err := verify(t, c, leaf, "rot-0-0.example.test", c.now()); err != nil {
		t.Fatalf("leaf after concurrent Rotate did not verify against current CA: %v", err)
	}
}
