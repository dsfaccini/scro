package proxy

import (
	"crypto/sha256"
	"encoding/binary"
	"sync"

	"github.com/dsfaccini/scro/proxy/internal/redact"
	"github.com/dsfaccini/scro/proxy/internal/store"
)

// maxCachedRedactors caps the number of compiled static credential redactors
// retained concurrently in memory (independent of the redact.Budget byte cap).
const maxCachedRedactors = 64

// redactorCacheKey uniquely identifies a static compiled credential redactor.
// Only non-secret metadata enters the key.
type redactorCacheKey struct {
	credID  string
	stamp   string
	host    string
	injHash [32]byte
}

// isCacheableRedactorScheme reports whether a credential's injection scheme
// produces a deterministic spec strictly from its vaulted secret and metadata,
// with no ephemeral per-request signature or minted access token.
func isCacheableRedactorScheme(scheme store.Scheme) bool {
	switch scheme {
	case store.SchemeBearer, store.SchemeToken, store.SchemeKey,
		store.SchemeBasic, store.SchemeHeader, store.SchemeFlyV1,
		store.SchemeFields:
		return true
	default:
		return false
	}
}

// redactorKeyFor builds the static redactor cache key from non-secret
// credential and injection metadata.
func redactorKeyFor(cred store.Credential, inj store.Injection) redactorCacheKey {
	h := sha256.New()
	var lenBuf [8]byte
	writeField := func(s string) {
		binary.BigEndian.PutUint64(lenBuf[:], uint64(len(s)))
		h.Write(lenBuf[:])
		h.Write([]byte(s))
	}
	writeField(string(inj.Scheme))
	writeField(inj.Host)
	writeField(inj.Name)
	binary.BigEndian.PutUint64(lenBuf[:], uint64(len(inj.Place)))
	h.Write(lenBuf[:])
	for _, p := range inj.Place {
		writeField(string(p.In))
		writeField(p.Name)
		writeField(p.Value)
	}
	binary.BigEndian.PutUint64(lenBuf[:], uint64(len(cred.Fields)))
	h.Write(lenBuf[:])
	for _, f := range cred.Fields {
		writeField(f.Name)
		writeField(string(f.Kind))
		writeField(f.Value)
	}
	var digest [32]byte
	h.Sum(digest[:0])
	return redactorCacheKey{
		credID:  cred.ID,
		stamp:   cred.Stamp(),
		host:    inj.Host,
		injHash: digest,
	}
}

type cachedRedactor struct {
	key      redactorCacheKey
	budget   *redact.Budget
	gen      uint64
	red      *redact.Redactor
	held     int64
	release  func()
	refs     int
	evicted  bool
	lastUsed uint64
}

// redactorCache retains compiled immutable Redactor instances for static
// vault-backed credentials. Each entry retains its exact MemoryBytes inside
// the redact.Budget it was compiled from, and every entry is evicted and
// deterministically zeroed on vault lock, credential replace/delete/rule
// change, stamp mismatch, or budget pressure.
//
// Lock ordering: c.mu is a leaf lock. release() (which calls Redactor.Clear
// and Budget.give) is always called after releasing c.mu.
type redactorCache struct {
	maxEntries int

	mu      sync.Mutex
	gen     uint64
	credGen map[string]uint64
	useSeq  uint64
	count   int
	byCred  map[string]map[redactorCacheKey]*cachedRedactor
}

func newRedactorCache(maxEntries int) *redactorCache {
	if maxEntries <= 0 {
		maxEntries = maxCachedRedactors
	}
	return &redactorCache{
		maxEntries: maxEntries,
		credGen:    map[string]uint64{},
		byCred:     map[string]map[redactorCacheKey]*cachedRedactor{},
	}
}

func (c *redactorCache) generation(credID string) (uint64, uint64) {
	c.mu.Lock()
	g, cg := c.gen, c.credGen[credID]
	c.mu.Unlock()
	return g, cg
}

func (c *redactorCache) releaseFunc(entry *cachedRedactor) func() {
	var once sync.Once
	return func() {
		once.Do(func() {
			c.mu.Lock()
			entry.refs--
			shouldFree := entry.evicted && entry.refs == 0
			c.mu.Unlock()
			if shouldFree {
				entry.release()
			}
		})
	}
}

func (c *redactorCache) deleteEntryLocked(entry *cachedRedactor) {
	entry.evicted = true
	m := c.byCred[entry.key.credID]
	if m != nil {
		if m[entry.key] == entry {
			delete(m, entry.key)
			c.count--
		}
		if len(m) == 0 {
			delete(c.byCred, entry.key.credID)
		}
	}
}

// get returns a referenced cached Redactor matching (budget, key, gen, credGen). Any
// stale entry stored under key.credID with a different stamp or budget is
// immediately evicted and zeroed once unreferenced.
func (c *redactorCache) get(budget *redact.Budget, key redactorCacheKey, gen, credGen uint64) (*redact.Redactor, func(), bool) {
	var toFree []*cachedRedactor
	c.mu.Lock()
	if c.gen != gen || c.credGen[key.credID] != credGen {
		c.mu.Unlock()
		return nil, nil, false
	}
	if m := c.byCred[key.credID]; m != nil {
		for k, e := range m {
			if k.stamp != key.stamp || e.budget != budget || e.gen != c.gen {
				c.deleteEntryLocked(e)
				if e.refs == 0 {
					toFree = append(toFree, e)
				}
			}
		}
	}
	var hit *cachedRedactor
	if m := c.byCred[key.credID]; m != nil {
		if e := m[key]; e != nil && !e.evicted && e.budget == budget && e.gen == c.gen {
			c.useSeq++
			e.lastUsed = c.useSeq
			e.refs++
			hit = e
		}
	}
	c.mu.Unlock()
	for _, e := range toFree {
		e.release()
	}
	if hit == nil {
		return nil, nil, false
	}
	return hit.red, c.releaseFunc(hit), true
}

// store inserts a freshly compiled static Redactor (with its budget release
// callback) under key and returns a referenced handle to the cached entry. If
// the window or credential generation changed during compilation, or if the
// cache is full of actively referenced entries, rawRelease is returned directly
// without caching.
func (c *redactorCache) store(budget *redact.Budget, key redactorCacheKey, gen, credGen uint64, red *redact.Redactor, rawRelease func()) (*redact.Redactor, func()) {
	held := red.MemoryBytes()
	var toFree []*cachedRedactor
	var result *cachedRedactor
	uncached := false

	c.mu.Lock()
	if c.gen != gen || c.credGen[key.credID] != credGen {
		// Vault locked or credential evicted while compiling; never insert into the cache.
		c.mu.Unlock()
		return red, rawRelease
	}
	if m := c.byCred[key.credID]; m != nil {
		// Evict any older stamp or mismatched budget/gen entries for this credential.
		for k, e := range m {
			if k.stamp != key.stamp || e.budget != budget || e.gen != c.gen {
				c.deleteEntryLocked(e)
				if e.refs == 0 {
					toFree = append(toFree, e)
				}
			}
		}
	}
	if m := c.byCred[key.credID]; m != nil {
		if existing := m[key]; existing != nil && !existing.evicted && existing.budget == budget && existing.gen == c.gen {
			// Another goroutine won the compile race; keep its entry and drop ours.
			c.useSeq++
			existing.lastUsed = c.useSeq
			existing.refs++
			result = existing
		}
	}
	if result == nil {
		for c.count >= c.maxEntries {
			victim := c.oldestIdleLocked()
			if victim == nil {
				uncached = true
				break
			}
			c.deleteEntryLocked(victim)
			toFree = append(toFree, victim)
		}
		if !uncached {
			c.useSeq++
			entry := &cachedRedactor{
				key:      key,
				budget:   budget,
				gen:      gen,
				red:      red,
				held:     held,
				release:  rawRelease,
				refs:     1,
				lastUsed: c.useSeq,
			}
			m := c.byCred[key.credID]
			if m == nil {
				m = map[redactorCacheKey]*cachedRedactor{}
				c.byCred[key.credID] = m
			}
			m[key] = entry
			c.count++
			result = entry
		}
	}
	c.mu.Unlock()

	for _, e := range toFree {
		e.release()
	}
	if uncached {
		return red, rawRelease
	}
	if result.red != red {
		// Duplicate compile lost the race; zero and return its budget bytes now.
		rawRelease()
	}
	return result.red, c.releaseFunc(result)
}

func (c *redactorCache) oldestIdleLocked() *cachedRedactor {
	var oldest *cachedRedactor
	for _, m := range c.byCred {
		for _, e := range m {
			if e.refs != 0 {
				continue
			}
			if oldest == nil || e.lastUsed < oldest.lastUsed {
				oldest = e
			}
		}
	}
	return oldest
}

// evictIdle evicts and zeroes least-recently-used idle entries (refs == 0)
// belonging to budget until at least need bytes have been freed or no idle
// entries remain. Safe to call from redact.Budget's evictor hook.
func (c *redactorCache) evictIdle(budget *redact.Budget, need int64) int64 {
	var toFree []*cachedRedactor
	var freed int64
	c.mu.Lock()
	for freed < need {
		var victim *cachedRedactor
		for _, m := range c.byCred {
			for _, e := range m {
				if e.refs != 0 || e.budget != budget {
					continue
				}
				if victim == nil || e.lastUsed < victim.lastUsed {
					victim = e
				}
			}
		}
		if victim == nil {
			break
		}
		c.deleteEntryLocked(victim)
		toFree = append(toFree, victim)
		freed += victim.held
	}
	c.mu.Unlock()
	for _, e := range toFree {
		e.release()
	}
	return freed
}

// evictCredential immediately removes all cached redactors for credID and
// zeroes every unreferenced entry. Referenced in-flight entries are marked
// evicted and zeroed when their last caller calls release.
func (c *redactorCache) evictCredential(credID string) {
	var toFree []*cachedRedactor
	c.mu.Lock()
	c.credGen[credID]++
	if m := c.byCred[credID]; m != nil {
		for _, e := range m {
			e.evicted = true
			if e.refs == 0 {
				toFree = append(toFree, e)
			}
			c.count--
		}
		delete(c.byCred, credID)
	}
	c.mu.Unlock()
	for _, e := range toFree {
		e.release()
	}
}

// clear advances the window generation (preventing in-flight pre-lock compiles
// from entering the cache), removes every cached entry, and zeroes all
// unreferenced entries immediately. Referenced in-flight entries are zeroed
// when their last caller calls release.
func (c *redactorCache) clear() {
	var toFree []*cachedRedactor
	c.mu.Lock()
	c.gen++
	for _, m := range c.byCred {
		for _, e := range m {
			e.evicted = true
			if e.refs == 0 {
				toFree = append(toFree, e)
			}
		}
	}
	c.count = 0
	clear(c.credGen)
	clear(c.byCred)
	c.mu.Unlock()
	for _, e := range toFree {
		e.release()
	}
}

func (c *redactorCache) len() int {
	c.mu.Lock()
	n := c.count
	c.mu.Unlock()
	return n
}
