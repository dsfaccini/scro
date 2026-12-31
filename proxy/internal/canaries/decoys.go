package canaries

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base32"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/dsfaccini/scro/proxy/internal/store"
)

func isLowerHex64(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func validateLocalPeer(p *LocalPeerEvidence) error {
	if p == nil || p.ExecutablePath == "" {
		return nil
	}
	if len(p.ExecutablePath) > MaxExecutablePathBytes {
		return errors.New("canaries: executable_path exceeds maximum length")
	}
	if !utf8.ValidString(p.ExecutablePath) {
		return errors.New("canaries: executable_path must be valid UTF-8")
	}
	for i := 0; i < len(p.ExecutablePath); i++ {
		b := p.ExecutablePath[i]
		if b < 0x20 || b == 0x7f {
			return errors.New("canaries: executable_path must not contain control characters")
		}
	}
	return nil
}

const placeholderBase32Alphabet = "abcdefghijklmnopqrstuvwxyz234567"

var (
	placeholderB32         = base32.NewEncoding(placeholderBase32Alphabet).WithPadding(base32.NoPadding)
	placeholderPresetShape = regexp.MustCompile(`^[a-z0-9-]+$`)
)

// SampleProxyTokenDecoy mints a decoy indistinguishable in syntax from a real
// machine bearer token (scro_<11-char-id>_<43-char-b64url>), collision-checked
// against existing token ids and active decoys.
func (m *Manager) SampleProxyTokenDecoy(exists func(id string) bool) (string, error) {
	for attempt := 0; attempt < 16; attempt++ {
		id, secret, err := store.NewTokenSecret()
		if err != nil {
			return "", err
		}
		if exists != nil && exists(id) {
			continue
		}
		raw := store.FormatToken(id, secret)
		if _, hit, _ := m.MatchTokenDecoy(raw); hit {
			continue
		}
		return raw, nil
	}
	return "", errors.New("canaries: could not sample unique proxy token decoy")
}

// SamplePlaceholderDecoy mints a decoy matching the real placeholder grammar
// (scro-<preset>-<8-char-base32>), validated with store.ValidatePlaceholder and
// collision-checked against existing placeholders and active decoys.
func (m *Manager) SamplePlaceholderDecoy(preset string, exists func(p string) bool) (string, error) {
	return m.SamplePlaceholderDecoyWithFormat(preset, store.PlaceholderFormatDefault, exists)
}

// SamplePlaceholderDecoyWithFormat mints a decoy matching the real placeholder
// grammar in either the default format or the unsigned 3-segment JWT format.
// Validated with store.ValidatePlaceholder and collision-checked against
// existing placeholders and active decoys.
func (m *Manager) SamplePlaceholderDecoyWithFormat(preset, format string, exists func(p string) bool) (string, error) {
	if err := store.ValidatePlaceholderFormat(format); err != nil {
		return "", err
	}
	cleanPreset := strings.ToLower(strings.TrimSpace(preset))
	if cleanPreset == "" {
		cleanPreset = "api"
	}
	if !placeholderPresetShape.MatchString(cleanPreset) {
		return "", fmt.Errorf("canaries: invalid placeholder preset %q: expected lowercase alphanumeric characters or hyphens", preset)
	}
	for attempt := 0; attempt < 16; attempt++ {
		raw := make([]byte, 5)
		if _, err := rand.Read(raw); err != nil {
			return "", err
		}
		suffix := placeholderB32.EncodeToString(raw)[:8]
		candidate := "scro-" + cleanPreset + "-" + suffix
		if format == store.PlaceholderFormatJWT {
			var err error
			candidate, err = store.FormatJWTPlaceholder(candidate)
			if err != nil {
				return "", err
			}
		} else if err := store.ValidatePlaceholder(candidate); err != nil {
			return "", err
		}
		if exists != nil && exists(candidate) {
			continue
		}
		if _, hit, _ := m.MatchPlaceholderDecoy(candidate); hit {
			continue
		}
		return candidate, nil
	}
	return "", errors.New("canaries: could not sample unique placeholder decoy")
}

// RegisterPreparedSampled samples a proxy_connect or proxy_http_header decoy
// on the proxy, stores only its canary-meta.key HMAC tag in prepared state
// bound to the token's current generation, and returns the entry plus the
// one-time raw decoy value.
func (m *Manager) RegisterPreparedSampled(tokenID, agentID, surface, preset string, exists func(string) bool) (DecoyEntry, string, error) {
	return m.RegisterPreparedSampledWithFormat(tokenID, agentID, surface, preset, store.PlaceholderFormatDefault, exists)
}

// RegisterPreparedSampledWithFormat is RegisterPreparedSampled with an explicit
// placeholder format ("" or "jwt") for proxy_http_header decoys.
func (m *Manager) RegisterPreparedSampledWithFormat(tokenID, agentID, surface, preset, format string, exists func(string) bool) (DecoyEntry, string, error) {
	if err := store.ValidatePlaceholderFormat(format); err != nil {
		return DecoyEntry{}, "", err
	}
	var raw string
	var tag string
	var err error
	switch surface {
	case SurfaceProxyConnect:
		raw, err = m.SampleProxyTokenDecoy(exists)
		if err != nil {
			return DecoyEntry{}, "", err
		}
		tag = TokenDecoyTag(m.key, raw)
	case SurfaceProxyHTTPHeader:
		raw, err = m.SamplePlaceholderDecoyWithFormat(preset, format, exists)
		if err != nil {
			return DecoyEntry{}, "", err
		}
		tag = PlaceholderDecoyTag(m.key, raw)
	default:
		return DecoyEntry{}, "", fmt.Errorf("canaries: server-side sampling unsupported for surface %q", surface)
	}
	entry, err := m.RegisterPrepared(tokenID, agentID, surface, tag, 0)
	if err != nil {
		return DecoyEntry{}, "", err
	}
	return entry, raw, nil
}

// RegisterPrepared adds a decoy entry in the prepared state (denies on wire,
// never alerts or enforces until activated). Always binds the entry to the
// token's authoritative current TokenMirror.TokenGeneration (>= 1).
func (m *Manager) RegisterPrepared(tokenID, agentID, surface, hmacTag string, _ uint64) (DecoyEntry, error) {
	if !IsValidDecoySurface(surface) {
		return DecoyEntry{}, fmt.Errorf("canaries: unsupported surface %q", surface)
	}
	if !isLowerHex64(hmacTag) {
		return DecoyEntry{}, errors.New("canaries: hmac_tag must be 64 lowercase hex chars")
	}
	if tokenID == "" || agentID == "" {
		return DecoyEntry{}, errors.New("canaries: token_id and agent_id are required")
	}
	now := m.now().UTC()
	nowStr := formatUTCSeconds(now)

	m.mu.Lock()
	m.pruneRetiredLocked(now)
	if len(m.decoys) >= MaxDecoysTotal {
		m.mu.Unlock()
		return DecoyEntry{}, errors.New("canaries: total decoy limit reached")
	}
	tokenCount := 0
	for _, d := range m.decoys {
		if d.TokenID == tokenID {
			tokenCount++
		}
	}
	if tokenCount >= MaxDecoysPerToken {
		m.mu.Unlock()
		return DecoyEntry{}, errors.New("canaries: per-token decoy limit reached")
	}
	generation := uint64(1)
	if tm, ok := m.tokens[tokenID]; ok && tm.TokenGeneration > 0 {
		generation = tm.TokenGeneration
	}
	// Ensure token mirror exists.
	if _, ok := m.tokens[tokenID]; !ok {
		m.tokens[tokenID] = TokenMirror{
			TokenID:         tokenID,
			AgentID:         strings.ToLower(agentID),
			TokenGeneration: generation,
			CanaryPolicy:    store.CanaryPolicyAlert,
		}
	}
	entry := DecoyEntry{
		CanaryID:   randomPrefixedHex("can_", 12),
		TokenID:    tokenID,
		AgentID:    strings.ToLower(agentID),
		Surface:    surface,
		State:      StatePrepared,
		Generation: generation,
		HMACTag:    hmacTag,
		Health:     HealthUnknown,
		CreatedAt:  nowStr,
	}
	m.decoys = append(m.decoys, entry)
	m.dirtyCanaries = true
	m.mu.Unlock()
	if err := m.Flush(); err != nil {
		return DecoyEntry{}, err
	}
	return entry, nil
}

// Activate transitions a prepared decoy owned by tokenID into active.
func (m *Manager) Activate(tokenID, canaryID, receiptSHA256 string) (DecoyEntry, error) {
	if !isLowerHex64(receiptSHA256) {
		return DecoyEntry{}, errors.New("canaries: receipt_sha256 must be 64 lowercase hex chars")
	}
	m.mu.Lock()
	idx := slices.IndexFunc(m.decoys, func(d DecoyEntry) bool {
		return d.CanaryID == canaryID && d.TokenID == tokenID
	})
	if idx < 0 {
		m.mu.Unlock()
		return DecoyEntry{}, ErrNotFound
	}
	d := &m.decoys[idx]
	if !IsValidDecoyTransition(d.State, StateActive) {
		m.mu.Unlock()
		return DecoyEntry{}, fmt.Errorf("%w: %s -> %s", ErrIllegalTransition, d.State, StateActive)
	}
	d.State = StateActive
	d.ReceiptSHA256 = receiptSHA256
	d.Health = HealthHealthy
	out := *d
	m.dirtyCanaries = true
	m.mu.Unlock()
	if err := m.Flush(); err != nil {
		return DecoyEntry{}, err
	}
	return out, nil
}

// Retire transitions a prepared or active decoy owned by tokenID into retired.
// Retired entries keep denying silently for RetiredTombstoneRetention.
func (m *Manager) Retire(tokenID, canaryID string) (DecoyEntry, error) {
	nowStr := formatUTCSeconds(m.now())
	m.mu.Lock()
	idx := slices.IndexFunc(m.decoys, func(d DecoyEntry) bool {
		return d.CanaryID == canaryID && d.TokenID == tokenID
	})
	if idx < 0 {
		m.mu.Unlock()
		return DecoyEntry{}, ErrNotFound
	}
	d := &m.decoys[idx]
	if d.State == StateRetired {
		out := *d
		m.mu.Unlock()
		return out, nil
	}
	if !IsValidDecoyTransition(d.State, StateRetired) {
		m.mu.Unlock()
		return DecoyEntry{}, fmt.Errorf("%w: %s -> %s", ErrIllegalTransition, d.State, StateRetired)
	}
	d.State = StateRetired
	d.RetiredAt = nowStr
	out := *d
	m.dirtyCanaries = true
	m.mu.Unlock()
	if err := m.Flush(); err != nil {
		return DecoyEntry{}, err
	}
	return out, nil
}

// UpdateHealth updates receipt health for one enrolled decoy owned by tokenID.
func (m *Manager) UpdateHealth(tokenID, canaryID, health string) error {
	switch health {
	case HealthHealthy, HealthMissing, HealthModified:
	default:
		return fmt.Errorf("canaries: invalid health %q", health)
	}
	m.mu.Lock()
	idx := slices.IndexFunc(m.decoys, func(d DecoyEntry) bool {
		return d.CanaryID == canaryID && d.TokenID == tokenID
	})
	if idx < 0 {
		m.mu.Unlock()
		return ErrNotFound
	}
	m.decoys[idx].Health = health
	m.dirtyCanaries = true
	m.mu.Unlock()
	m.scheduleFlush()
	return nil
}

// MatchTokenDecoy checks a presented raw proxy CONNECT token against all
// non-expired decoy HMAC tags. Returns (entry, matched, shouldAlert).
func (m *Manager) MatchTokenDecoy(rawToken string) (DecoyEntry, bool, bool) {
	if rawToken == "" {
		return DecoyEntry{}, false, false
	}
	tag := TokenDecoyTag(m.key, rawToken)
	return m.matchByTag(SurfaceProxyConnect, tag)
}

// MatchPlaceholderDecoy checks a presented decrypted auth header value against
// all non-expired placeholder decoy HMAC tags.
func (m *Manager) MatchPlaceholderDecoy(value string) (DecoyEntry, bool, bool) {
	if value == "" || !store.HoldsPlaceholderMarker(value) {
		return DecoyEntry{}, false, false
	}
	tag := PlaceholderDecoyTag(m.key, value)
	return m.matchByTag(SurfaceProxyHTTPHeader, tag)
}

func (m *Manager) matchByTag(surface, tag string) (DecoyEntry, bool, bool) {
	tagBytes := []byte(tag)
	m.mu.Lock()
	defer m.mu.Unlock()
	var found DecoyEntry
	matched := false
	activeMatch := false
	for _, d := range m.decoys {
		if d.Surface != surface {
			continue
		}
		if len(d.HMACTag) == len(tagBytes) && subtle.ConstantTimeCompare([]byte(d.HMACTag), tagBytes) == 1 && !matched {
			currentGen := uint64(0)
			if tm, ok := m.tokens[d.TokenID]; ok {
				currentGen = tm.TokenGeneration
			}
			found = d
			matched = true
			activeMatch = d.State == StateActive && (currentGen == 0 || d.Generation == currentGen)
		}
	}
	return found, matched, activeMatch
}

// RecordDecoyHit records a matched decoy hit if it is active and matches the
// token's current generation. Prepared, retired, and stale-generation entries
// still deny on wire but never emit alerts or enforce policies.
func (m *Manager) RecordDecoyHit(entry DecoyEntry, sourceIP, instanceID string, localPeer *LocalPeerEvidence) {
	m.mu.Lock()
	currentGen := uint64(0)
	if tm, ok := m.tokens[entry.TokenID]; ok {
		currentGen = tm.TokenGeneration
	}
	m.mu.Unlock()
	if entry.State != StateActive || (currentGen > 0 && entry.Generation != currentGen) {
		return
	}
	kind := KindCanaryProxyToken
	switch entry.Surface {
	case SurfaceLocalForwarder:
		kind = KindCanaryForwarderToken
	case SurfaceProxyHTTPHeader:
		kind = KindCanaryPlaceholder
	}
	_, _ = m.RecordHit(HitInput{
		Kind:       kind,
		Surface:    entry.Surface,
		AgentID:    entry.AgentID,
		TokenID:    entry.TokenID,
		SourceKey:  entry.CanaryID,
		SourceIP:   sourceIP,
		LocalPeer:  localPeer,
		InstanceID: instanceID,
		Generation: entry.Generation,
	})
}

// RecordForwarderReport validates and records an authenticated forwarder decoy
// hit report deduplicated by eventID.
func (m *Manager) RecordForwarderReport(tokenID, agentID, eventID, canaryID string, generation uint64, peer *LocalPeerEvidence) (bool, error) {
	if eventID == "" || canaryID == "" {
		return false, errors.New("event_id and canary_id are required")
	}
	if err := validateLocalPeer(peer); err != nil {
		return false, err
	}
	m.mu.Lock()
	idx := slices.IndexFunc(m.decoys, func(d DecoyEntry) bool {
		return d.CanaryID == canaryID && d.TokenID == tokenID && d.Surface == SurfaceLocalForwarder
	})
	if idx < 0 {
		m.mu.Unlock()
		return false, ErrNotFound
	}
	d := m.decoys[idx]
	currentGen := uint64(0)
	if tm, ok := m.tokens[tokenID]; ok {
		currentGen = tm.TokenGeneration
	}
	m.mu.Unlock()
	if d.State != StateActive || (currentGen > 0 && d.Generation != currentGen) || (generation > 0 && d.Generation != generation) {
		// Stale/prepared/retired reports are acknowledged silently without alerting or enforcing.
		return false, nil
	}
	_, dup := m.RecordHit(HitInput{
		EventID:    eventID,
		Kind:       KindCanaryForwarderToken,
		Surface:    SurfaceLocalForwarder,
		AgentID:    agentID,
		TokenID:    tokenID,
		SourceKey:  d.CanaryID,
		LocalPeer:  peer,
		Generation: d.Generation,
	})
	return dup, nil
}

func (m *Manager) pruneRetiredLocked(now time.Time) {
	cutoff := now.Add(-RetiredTombstoneRetention)
	m.decoys = slices.DeleteFunc(m.decoys, func(d DecoyEntry) bool {
		if d.State != StateRetired {
			return false
		}
		t, ok := parseUTCSeconds(d.RetiredAt)
		return ok && t.Before(cutoff)
	})
}
