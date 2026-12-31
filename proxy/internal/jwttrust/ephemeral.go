// Package jwttrust verifies inbound OIDC/WIF and WAG JWTs against passkey-signed
// jwt_trust records and manages in-memory ephemeral tokens (docs/design/jwt-trust.md).
package jwttrust

import (
	"cmp"
	"errors"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/dsfaccini/scro/proxy/internal/store"
)

const (
	// MaxEphemeralTokens bounds total live in-memory ephemeral tokens (M3).
	MaxEphemeralTokens = 10000
	// MaxEphemeralPerTrust bounds live in-memory ephemeral tokens per trust (M3).
	MaxEphemeralPerTrust = 2000
	// RecentRunWindow is how long a disconnected run stays listed for single-run blocking.
	RecentRunWindow = time.Hour
	// MaxRecentRunsPerTrust bounds retained disconnected runs per trust.
	MaxRecentRunsPerTrust = 64
)

var (
	// ErrEphemeralStoreFull is returned when the ephemeral token store is at capacity.
	ErrEphemeralStoreFull = errors.New("ephemeral token store is full")
	// ErrStaleExchangeState is returned when the vault locked or the trust changed while verification was in flight.
	ErrStaleExchangeState = errors.New("vault or trust state changed during exchange")
)

// EphemeralToken is a short-lived capability token minted at POST /v1/oidc/exchange.
// It lives in proxy memory only and never reaches state.json.
type EphemeralToken struct {
	Token       store.Token
	TrustID     string
	Issuer      string
	Sub         string
	InstanceID  string
	DisplayHint string
}

// EphemeralStore holds live in-memory ephemeral tokens. Safe for concurrent use.
type EphemeralStore struct {
	mu        sync.RWMutex
	now       func() time.Time
	tokens    map[string]EphemeralToken
	recent    map[string]map[string]Run
	lockEpoch uint64
	trustRevs map[string]uint64
}

// NewEphemeralStore creates an empty in-memory ephemeral token store.
func NewEphemeralStore(now func() time.Time) *EphemeralStore {
	if now == nil {
		now = func() time.Time { return time.Now().Round(0) }
	}
	return &EphemeralStore{
		now:       now,
		tokens:    map[string]EphemeralToken{},
		recent:    map[string]map[string]Run{},
		trustRevs: map[string]uint64{},
	}
}

// SnapshotRevisions captures the current lock epoch and trust revisions before
// an in-flight JWT verification so MintIfCurrent rejects stale exchanges (H2).
func (s *EphemeralStore) SnapshotRevisions(trustIDs []string) (uint64, map[string]uint64) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	revs := make(map[string]uint64, len(trustIDs))
	for _, id := range trustIDs {
		revs[id] = s.trustRevs[id]
	}
	return s.lockEpoch, revs
}

// Mint creates and stores a fresh in-memory ephemeral token scoped to trust.
// It returns the raw scro_<id>_<secret> token string and the stored metadata.
func (s *EphemeralStore) Mint(trust store.JWTTrust, sub, instanceID, displayHint string, ttl time.Duration) (string, EphemeralToken, error) {
	return s.mint(trust, sub, instanceID, displayHint, ttl, false, 0, 0)
}

// MintIfCurrent mints a token only if the store's lockEpoch and trust revision
// still match the snapshot captured before JWT verification (H2).
func (s *EphemeralStore) MintIfCurrent(trust store.JWTTrust, sub, instanceID, displayHint string, ttl time.Duration, lockEpoch, trustRev uint64) (string, EphemeralToken, error) {
	return s.mint(trust, sub, instanceID, displayHint, ttl, true, lockEpoch, trustRev)
}

func (s *EphemeralStore) mint(trust store.JWTTrust, sub, instanceID, displayHint string, ttl time.Duration, checkRev bool, lockEpoch, trustRev uint64) (string, EphemeralToken, error) {
	id, secret, err := store.NewTokenSecret()
	if err != nil {
		return "", EphemeralToken{}, err
	}
	now := s.now().UTC().Round(0)
	tok := store.Token{
		ID:          id,
		AgentID:     trust.CanonicalAgentID(),
		SecretHash:  store.HashSecret(secret),
		Credentials: slices.Clone(trust.Credentials),
		CreatedAt:   now,
		ExpiresAt:   now.Add(ttl),
	}
	et := EphemeralToken{
		Token:       tok,
		TrustID:     trust.ID,
		Issuer:      trust.Issuer,
		Sub:         sub,
		InstanceID:  instanceID,
		DisplayHint: displayHint,
	}
	raw := store.FormatToken(id, secret)
	clear(secret)

	s.mu.Lock()
	defer s.mu.Unlock()
	if checkRev && (s.lockEpoch != lockEpoch || s.trustRevs[trust.ID] != trustRev) {
		return "", EphemeralToken{}, ErrStaleExchangeState
	}
	s.pruneLocked(now)
	if len(s.tokens) >= MaxEphemeralTokens {
		return "", EphemeralToken{}, ErrEphemeralStoreFull
	}
	trustCount := 0
	for _, existing := range s.tokens {
		if existing.TrustID == trust.ID {
			trustCount++
		}
	}
	if trustCount >= MaxEphemeralPerTrust {
		return "", EphemeralToken{}, ErrEphemeralStoreFull
	}
	s.tokens[id] = et
	s.recordRecentLocked(trust.ID, et.InstanceID, et.DisplayHint, now)
	return raw, et, nil
}

// Lookup returns the live ephemeral token with id if it exists and has not expired.
func (s *EphemeralStore) Lookup(id string) (EphemeralToken, bool) {
	now := s.now().UTC().Round(0)
	s.mu.RLock()
	et, ok := s.tokens[id]
	s.mu.RUnlock()
	if !ok {
		return EphemeralToken{}, false
	}
	if !now.Before(et.Token.ExpiresAt) {
		s.mu.Lock()
		if cur, exists := s.tokens[id]; exists && !now.Before(cur.Token.ExpiresAt) {
			delete(s.tokens, id)
		}
		s.mu.Unlock()
		return EphemeralToken{}, false
	}
	et.Token.Credentials = slices.Clone(et.Token.Credentials)
	return et, true
}

// RevokeToken removes a single ephemeral token by id. Returns whether one existed.
func (s *EphemeralStore) RevokeToken(id string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, ok := s.tokens[id]
	delete(s.tokens, id)
	return ok
}

// RevokeTrust removes every ephemeral token minted under trustID.
func (s *EphemeralStore) RevokeTrust(trustID string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.trustRevs[trustID]++
	delete(s.recent, trustID)
	removed := 0
	for id, et := range s.tokens {
		if et.TrustID == trustID {
			delete(s.tokens, id)
			removed++
		}
	}
	return removed
}

// ClearAll ends every live ephemeral token, called when the vault locks.
func (s *EphemeralStore) ClearAll() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.lockEpoch++
	clear(s.tokens)
}

// Run is one run of a cloud job that holds a live ephemeral token or signed in
// within RecentRunWindow.
type Run struct {
	InstanceID string
	// DisplayHint is the run's own untrusted label, "" for none.
	DisplayHint string
	// ConnectedAt is when its newest token was minted.
	ConnectedAt time.Time
	// Connected reports whether the run currently holds a live ephemeral token.
	Connected bool
}

// Runs lists the runs under trustID that hold a live token or signed in within
// RecentRunWindow, connected runs first and newest first within each group.
func (s *EphemeralStore) Runs(trustID string) []Run {
	now := s.now().UTC().Round(0)
	runs := map[string]Run{}
	s.mu.RLock()
	for _, et := range s.tokens {
		if et.TrustID != trustID || !now.Before(et.Token.ExpiresAt) {
			continue
		}
		if r, ok := runs[et.InstanceID]; !ok || et.Token.CreatedAt.After(r.ConnectedAt) {
			runs[et.InstanceID] = Run{InstanceID: et.InstanceID, DisplayHint: et.DisplayHint, ConnectedAt: et.Token.CreatedAt, Connected: true}
		}
	}
	for id, rec := range s.recent[trustID] {
		if _, live := runs[id]; live {
			continue
		}
		if now.Sub(rec.ConnectedAt) >= RecentRunWindow {
			continue
		}
		rec.Connected = false
		runs[id] = rec
	}
	s.mu.RUnlock()
	return slices.SortedFunc(maps.Values(runs), func(a, b Run) int {
		if a.Connected != b.Connected {
			if a.Connected {
				return -1
			}
			return 1
		}
		return cmp.Or(b.ConnectedAt.Compare(a.ConnectedAt), strings.Compare(a.InstanceID, b.InstanceID))
	})
}

func (s *EphemeralStore) recordRecentLocked(trustID, instanceID, displayHint string, now time.Time) {
	if instanceID == "" {
		return
	}
	byInst := s.recent[trustID]
	if byInst == nil {
		byInst = map[string]Run{}
		s.recent[trustID] = byInst
	}
	for id, r := range byInst {
		if now.Sub(r.ConnectedAt) >= RecentRunWindow {
			delete(byInst, id)
		}
	}
	byInst[instanceID] = Run{InstanceID: instanceID, DisplayHint: displayHint, ConnectedAt: now}
	for len(byInst) > MaxRecentRunsPerTrust {
		oldestID := ""
		var oldestAt time.Time
		for id, r := range byInst {
			if oldestID == "" || r.ConnectedAt.Before(oldestAt) || (r.ConnectedAt.Equal(oldestAt) && id < oldestID) {
				oldestID = id
				oldestAt = r.ConnectedAt
			}
		}
		delete(byInst, oldestID)
	}
}

// Len returns the number of currently stored ephemeral tokens.
func (s *EphemeralStore) Len() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.tokens)
}

func (s *EphemeralStore) pruneLocked(now time.Time) {
	for id, et := range s.tokens {
		if !now.Before(et.Token.ExpiresAt) {
			delete(s.tokens, id)
		}
	}
}
