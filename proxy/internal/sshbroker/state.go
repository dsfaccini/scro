package sshbroker

import (
	"context"
	"sync"
	"time"
)

const (
	// maxGrantMinutes and maxGrantUses cap a grant whatever the gate allows.
	maxGrantMinutes = 480
	maxGrantUses    = 200
	maxGrants       = 1024
	maxPending      = 64
)

// loginScope is what one approval or grant covers: one caller, key, server
// and remote user, at the key's and the target's stored contents.
type loginScope struct {
	agentID         string
	tokenID         string
	groupID         string
	credentialID    string
	credentialStamp string
	targetID        string
	targetCreatedAt int64
	contractSHA256  string
	remoteUser      string
}

// pending is one login that waits for the person. Its nonce is good for one
// assertion.
type pending struct {
	nonce [32]byte
	scope loginScope
	epoch uint64
	// deadline is a wall-clock time: a timer may stand still while the machine sleeps.
	deadline time.Time
	cancel   context.CancelFunc
}

// grant is a timed grant whose passkey assertion the broker verified.
type grant struct {
	scope     loginScope
	expiresAt time.Time
	remaining int
}

// memory holds the logins that wait and the verified grants. Both live only
// in memory and end when the vault closes, so neither the gate's database nor
// a restart can bring one back.
type memory struct {
	mu  sync.Mutex
	now func() time.Time
	// lockEpoch moves at each lock, blockEpochs at each block of a machine,
	// targetEpochs at each edit or delete of an SSH target, and
	// credentialEpochs at each delete or replace of an SSH key, so a login
	// checked across one can neither sign nor leave a grant.
	lockEpoch        uint64
	blockEpochs      map[string]uint64
	targetEpochs     map[string]uint64
	credentialEpochs map[string]uint64
	pending          map[string]pending
	grants           map[string]grant
}

func newMemory(now func() time.Time) *memory {
	return &memory{
		now:              now,
		blockEpochs:      map[string]uint64{},
		targetEpochs:     map[string]uint64{},
		credentialEpochs: map[string]uint64{},
		pending:          map[string]pending{},
		grants:           map[string]grant{},
	}
}

// clear ends every waiting login and every grant.
func (m *memory) clear() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.lockEpoch++
	for _, p := range m.pending {
		p.cancel()
	}
	clear(m.pending)
	clear(m.grants)
}

// clearAgent ends what agentID holds: a block takes its grants for good.
func (m *memory) clearAgent(agentID string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.blockEpochs[agentID]++
	for id, p := range m.pending {
		if p.scope.agentID == agentID {
			p.cancel()
			delete(m.pending, id)
		}
	}
	for id, g := range m.grants {
		if g.scope.agentID == agentID {
			delete(m.grants, id)
		}
	}
}

// clearTarget ends every waiting login and grant for targetID after an SSH
// target edit or delete, so a deleted and re-enrolled target never resurrects
// a pre-deletion grant.
func (m *memory) clearTarget(targetID string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.targetEpochs[targetID]++
	for id, p := range m.pending {
		if p.scope.targetID == targetID {
			p.cancel()
			delete(m.pending, id)
		}
	}
	for id, g := range m.grants {
		if g.scope.targetID == targetID {
			delete(m.grants, id)
		}
	}
}

// clearCredential ends every waiting login and grant for credentialID after
// an SSH key delete or replace.
func (m *memory) clearCredential(credentialID string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.credentialEpochs[credentialID]++
	for id, p := range m.pending {
		if p.scope.credentialID == credentialID {
			p.cancel()
			delete(m.pending, id)
		}
	}
	for id, g := range m.grants {
		if g.scope.credentialID == credentialID {
			delete(m.grants, id)
		}
	}
}

// currentAgent is the lock+block epoch of agentID before its target/key are resolved.
func (m *memory) currentAgent(agentID string) uint64 {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.lockEpoch + m.blockEpochs[agentID]
}

// current is the full epoch a login of scope starts in.
func (m *memory) current(s loginScope) uint64 {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.epochLocked(s)
}

// epochLocked adds the monotonic counters: none goes down, so the sum moves
// when any of them does.
func (m *memory) epochLocked(s loginScope) uint64 {
	return m.lockEpoch + m.blockEpochs[s.agentID] + m.targetEpochs[s.targetID] + m.credentialEpochs[s.credentialID]
}

// hold keeps p under requestID, or reports that too many logins wait or that
// its epoch ended.
func (m *memory) hold(requestID string, p pending) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.pending) >= maxPending || p.epoch != m.epochLocked(p.scope) {
		return false
	}
	m.pending[requestID] = p
	return true
}

// take removes and returns the login waiting under requestID, so its nonce
// serves once.
func (m *memory) take(requestID string) (pending, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	p, ok := m.pending[requestID]
	delete(m.pending, requestID)
	return p, ok
}

func (m *memory) sweepLocked() {
	now := m.now()
	for id, g := range m.grants {
		if g.remaining <= 0 || !now.Before(g.expiresAt) {
			delete(m.grants, id)
		}
	}
}

// live lists the ids of the grants that cover s.
func (m *memory) live(s loginScope) []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.sweepLocked()
	ids := []string{}
	for id, g := range m.grants {
		if g.covers(s) {
			ids = append(ids, id)
		}
	}
	return ids
}

// covers reports whether g lets s in. A grant for the whole machine has no
// group and covers every session of it.
func (g grant) covers(s loginScope) bool {
	if g.scope.groupID == "" {
		s.groupID = ""
	}
	return g.scope == s
}

// add keeps a grant verified in epoch. An id already held is refused.
func (m *memory) add(id string, g grant, epoch uint64) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.sweepLocked()
	if _, ok := m.grants[id]; ok || id == "" || epoch != m.epochLocked(g.scope) || len(m.grants) >= maxGrants {
		return false
	}
	if g.remaining > 0 {
		m.grants[id] = g
	}
	return true
}

// use takes one use of grant id for s, or reports that it does not cover it.
func (m *memory) use(id string, s loginScope) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.sweepLocked()
	g, ok := m.grants[id]
	if !ok || !g.covers(s) {
		return false
	}
	g.remaining--
	m.grants[id] = g
	return true
}
