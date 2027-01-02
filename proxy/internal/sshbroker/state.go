package sshbroker

import (
	"context"
	"slices"
	"sync"
	"time"

	"github.com/dsfaccini/scro/proxy/internal/store"
)

const (
	// maxGrantMinutes and maxGrantUses cap a grant whatever the gate allows.
	maxGrantMinutes = 480
	maxGrantUses    = 200
	maxGrants       = 1024
	maxPending      = 64
)

// loginScope is what one approval or grant covers: one caller, key, server,
// remote user, and host-bound proof status, at the key's and the target's stored contents.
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
	hostBound       bool
}

// pending is one login that waits for the person. Its nonce is good for one
// assertion.
type pending struct {
	nonce [32]byte
	scope loginScope
	// sessions are the instance ids a block of the login's machine may name:
	// its own, and the sessions it was spawned from.
	sessions []string
	epoch    uint64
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
	// a session group or one session, targetEpochs at each edit or delete of an SSH target, and
	// credentialEpochs at each delete or replace of an SSH key, so a login
	// checked across one can neither sign nor leave a grant.
	lockEpoch        uint64
	blockEpochs      map[blocked]uint64
	targetEpochs     map[string]uint64
	credentialEpochs map[string]uint64
	pending          map[string]pending
	grants           map[string]grant
}

func newMemory(now func() time.Time) *memory {
	return &memory{
		now:              now,
		blockEpochs:      map[blocked]uint64{},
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

// blocked is what a block names: a machine, or with selector one of its
// sessions or, as fw:<token_id>:g_<group>/*, one session group.
type blocked struct{ agentID, selector string }

// covers reports whether the block stops a login of agentID from sessions.
func (b blocked) covers(agentID string, sessions []string) bool {
	return b.agentID == agentID && (b.selector == "" || slices.Contains(selectors(sessions), b.selector))
}

// selectors are the block selectors that stop a login from sessions.
func selectors(sessions []string) []string {
	var out []string
	for _, s := range sessions {
		if s == "" {
			continue
		}
		out = append(out, s)
		if group := store.GroupOfInstance(s) + "/*"; store.GroupOfBlockSelector(group) != "" && !slices.Contains(out, group) {
			out = append(out, group)
		}
	}
	return out
}

// clearBlock ends what b stops. As in the gate process, the block of a machine
// ends all its grants, the block of a group that group's, and the block of one
// session none, since the rest of its group still holds them.
func (m *memory) clearBlock(b blocked) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.blockEpochs[b]++
	for id, p := range m.pending {
		if b.covers(p.scope.agentID, p.sessions) {
			p.cancel()
			delete(m.pending, id)
		}
	}
	group := store.GroupOfBlockSelector(b.selector)
	for id, g := range m.grants {
		if g.scope.agentID == b.agentID && (b.selector == "" || (group != "" && g.scope.groupID == group) || (b.selector != "" && g.scope.groupID == b.selector)) {
			delete(m.grants, id)
		}
	}
}

// clearTarget ends every waiting login and grant for targetID after an SSH
// target edit or delete, and cancels waiting unknown-host logins so a newly
// enrolled target is re-evaluated rather than signed as unenrolled.
func (m *memory) clearTarget(targetID string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.targetEpochs[targetID]++
	m.targetEpochs[unknownTarget]++
	for id, p := range m.pending {
		if p.scope.targetID == targetID || p.scope.targetID == unknownTarget {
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

// currentCaller is the lock and block epoch of a caller before its target and key are resolved.
func (m *memory) currentCaller(agentID string, sessions []string) uint64 {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.callerEpochLocked(agentID, sessions)
}

// current is the full epoch a login of scope from sessions starts in.
func (m *memory) current(s loginScope, sessions []string) uint64 {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.epochLocked(s, sessions)
}

func (m *memory) callerEpochLocked(agentID string, sessions []string) uint64 {
	epoch := m.lockEpoch + m.blockEpochs[blocked{agentID: agentID}]
	for _, s := range selectors(sessions) {
		epoch += m.blockEpochs[blocked{agentID, s}]
	}
	return epoch
}

// epochLocked adds the monotonic counters: none goes down, so the sum moves
// when any of them does.
func (m *memory) epochLocked(s loginScope, sessions []string) uint64 {
	return m.callerEpochLocked(s.agentID, sessions) + m.targetEpochs[s.targetID] + m.credentialEpochs[s.credentialID]
}

type holdResult int

const (
	holdOK holdResult = iota
	holdFull
	holdEnded
)

// hold keeps p under requestID, or reports that too many logins wait or that
// its epoch ended.
func (m *memory) hold(requestID string, p pending) holdResult {
	m.mu.Lock()
	defer m.mu.Unlock()
	if p.epoch != m.epochLocked(p.scope, p.sessions) {
		return holdEnded
	}
	if len(m.pending) >= maxPending {
		return holdFull
	}
	m.pending[requestID] = p
	return holdOK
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

// add keeps a grant that login p verified. An id already held, a passed
// deadline, or a moved epoch is refused.
func (m *memory) add(id string, g grant, p pending) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.sweepLocked()
	if _, ok := m.grants[id]; ok || id == "" || !m.now().Before(p.deadline) || p.epoch != m.epochLocked(p.scope, p.sessions) || len(m.grants) >= maxGrants {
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
