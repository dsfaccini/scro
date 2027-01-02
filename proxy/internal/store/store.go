package store

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/dsfaccini/scro/proxy/internal/allowlist"
	"github.com/dsfaccini/scro/proxy/internal/claim"
)

// FileName is the state file in the data directory (DECISIONS D3).
const FileName = "state.json"

// baseStateVersion is the state.json version written when every stored
// credential fits within the legacy placeholder rules (non-JWT and at most
// LegacyMaxPlaceholderLen bytes). Version 2 (C492) added the credential key
// hint (C472), version 3 added jwt_trusts, version 4 added native passkey
// offer status, and version 5 adds R21 known-device confirmation cutover
// protection.
const baseStateVersion = 5

// stateVersion is the highest state.json version this build writes. Version 6
// is written whenever any stored credential carries a JWT-shaped placeholder
// or a placeholder longer than LegacyMaxPlaceholderLen bytes. Open accepts
// prior versions.
const stateVersion = 6

// requiredVersion returns the minimum state.json version needed for st.
func (st State) requiredVersion() int {
	for _, c := range st.Credentials {
		if IsJWTPlaceholder(c.Placeholder) || len(c.Placeholder) > LegacyMaxPlaceholderLen {
			return stateVersion
		}
	}
	return baseStateVersion
}

var ErrInvalidState = errors.New("invalid state")

// Passkey kinds (C2): a passkey that holds a PRF salt and a wrapped vault key
// unlocks; one that holds neither approves only.
const (
	PasskeyUnlocks      = "unlocks"
	PasskeyApprovesOnly = "approves only"
)

// DefaultPrincipalID and DefaultRole are the solo-mode defaults for passkeys
// stored without explicit principal separation fields.
const (
	DefaultPrincipalID = "owner"
	DefaultRole        = "owner"
)

// ValidRoles is the closed set of recognized principal role assignments.
var ValidRoles = []string{
	"owner",
	"org_admin",
	"security_owner",
	"approver",
	"developer",
	"auditor",
}

// ValidatePrincipalID checks an optional passkey principal identifier. Empty is
// valid and means DefaultPrincipalID.
func ValidatePrincipalID(id string) error {
	if id == "" {
		return nil
	}
	if len(id) > 128 {
		return errors.New("principal_id exceeds 128 bytes")
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
			c == '.' || c == '_' || c == ':' || c == '@' || c == '+' || c == '-'
		if !ok {
			return fmt.Errorf("principal_id contains invalid byte %q", c)
		}
	}
	return nil
}

// ValidateRoles checks an optional passkey role list. Empty is valid and means
// [DefaultRole]. Non-empty lists must contain unique entries from ValidRoles.
func ValidateRoles(roles []string) error {
	if len(roles) == 0 {
		return nil
	}
	seen := make(map[string]bool, len(roles))
	for _, r := range roles {
		if !slices.Contains(ValidRoles, r) {
			return fmt.Errorf("unknown role %q", r)
		}
		if seen[r] {
			return fmt.Errorf("duplicate role %q", r)
		}
		seen[r] = true
	}
	return nil
}

// Passkey is a registered passkey: its verification material plus, for a
// passkey that unlocks, the vault key wrapped under its KEK. It holds no PRF
// output and no vault key.
type Passkey struct {
	CredentialID []byte `json:"credential_id"`
	Name         string `json:"name"`
	PublicKey    []byte `json:"public_key"` // SPKI DER
	Alg          int    `json:"alg"`
	SignCount    uint32 `json:"sign_count"`
	// PRFSalt and WrappedVaultKey are both set for a passkey that unlocks and
	// both empty for one that approves only. Empty is absent from state.json
	// and the canonical record, so a passkey stored before kinds keeps its
	// record MAC (the D108 pattern).
	PRFSalt         []byte `json:"prf_salt,omitempty"`
	WrappedVaultKey []byte `json:"wrapped_vault_key,omitempty"`
	// UnwrapKey is a scro app passkey's key-agreement point, 65 bytes, in
	// place of PRFSalt: its WrappedVaultKey is the vault key sealed to it
	// (docs/formats.md, "Vault crypto"). Absent for every other passkey.
	UnwrapKey []byte `json:"unwrap_key,omitempty"`
	// ReviewDemo marks an app passkey added automatically by the review demo.
	ReviewDemo bool `json:"review_demo,omitempty"`
	// BackupEligible is the BE flag of the passkey's registration, which its
	// possession assertion repeated: whether it can sync. Absent from
	// state.json and the canonical record when nil, as for a passkey stored
	// before it was read, which keeps its record MAC and skips the check of
	// each assertion's BE against it.
	BackupEligible *bool `json:"backup_eligible,omitempty"`
	// Recovery is when the recovery role took effect. Absence keeps the legacy record MAC.
	Recovery *time.Time `json:"recovery,omitempty"`
	// PrincipalID is the durable human principal owning this passkey. Empty
	// means DefaultPrincipalID ("owner") and is omitted from state.json and
	// the canonical record MAC so legacy vaults verify unchanged.
	PrincipalID string `json:"principal_id,omitempty"`
	// Roles are optional enterprise role assignments bound to this passkey's
	// principal. Empty means [DefaultRole] (["owner"]) and is omitted from
	// state.json and the canonical record MAC so legacy vaults verify unchanged.
	Roles     []string  `json:"roles,omitempty"`
	CreatedAt time.Time `json:"created_at"`
	// MAC is the record MAC (docs/formats.md, "Record MAC"). The vault page
	// computes the first passkey's at setup; the proxy process computes every other.
	MAC []byte `json:"mac"`
}

// State is everything state.json holds. No field holds a secret, a vault key
// or a PRF output: credentials are ciphertext, tokens are hashes, vault keys are
// wrapped.
type State struct {
	Version int `json:"version"`
	// HostedClaims records the initial link and each rotation in order. The
	// final link can authorize setup only while VaultCheck is nil.
	HostedClaims []claim.Link `json:"hosted_claims,omitempty"`
	// VaultCheck is nil until setup.
	VaultCheck  []byte       `json:"vault_check"`
	Passkeys    []Passkey    `json:"passkeys"`
	Credentials []Credential `json:"credentials"`
	Tokens      []Token      `json:"tokens"`
	// ReviewDemo persists after the first automatic app pairing, even after
	// its passkeys leave. Serve requires the demo switches for these data.
	ReviewDemo bool `json:"review_demo,omitempty"`
	// RetiredCredentialIDs are the ids of the credentials credential.delete
	// removed, sorted and unique, so a new credential never takes one (C149)
	// and a policy, token or audit record that names an old id never comes to
	// mean another secret. None is a stored credential's. Empty is absent
	// from state.json.
	RetiredCredentialIDs []string `json:"retired_credential_ids,omitempty"`
	// SecurityChanges are the pending security changes, and cancelled ones
	// within their signer's cooldown (C289). Empty is absent from state.json
	// and the state MAC's canonical state.
	SecurityChanges []SecurityChange `json:"security_changes,omitempty"`
	// PasskeyOfferStatuses contains activated offer bindings and their outcomes.
	PasskeyOfferStatuses []PasskeyOfferStatus `json:"passkey_offer_statuses,omitempty"`
	// JWTTrusts are the passkey-signed inbound JWT trusts
	// (docs/design/jwt-trust.md §1). Empty is absent from state.json and the
	// state MAC's canonical state.
	JWTTrusts []JWTTrust `json:"jwt_trusts,omitempty"`
	// PGTargets are the passkey-signed declarative PostgreSQL operation targets
	// (pg.target.v1). Empty is absent from state.json and the state MAC's canonical state.
	PGTargets []PGTarget `json:"pg_targets,omitempty"`
	// SSHTargets are the servers the person enrolled for SSH logins
	// (ssh.target.v1). Empty is absent from state.json and the state MAC's
	// canonical state.
	SSHTargets []SSHTarget `json:"ssh_targets,omitempty"`
	// SignedWhileLocked are the cancels and removals signed while the vault
	// was locked, which the next unlock applies (C-cancel-while-locked). They
	// lie outside the state MAC's canonical state, since no state MAC can be
	// computed while locked. Empty is absent from state.json.
	SignedWhileLocked []SignedWhileLocked `json:"signed_while_locked,omitempty"`
	// StateSeq counts the changes since setup: 1 after setup, one more for every
	// later write (D82).
	StateSeq uint64 `json:"state_seq"`
	// StateMAC binds StateSeq to the records (docs/formats.md, "State MAC"). It
	// is absent only in the state vault.setup writes, which the proxy process cannot
	// MAC; the first unlock adds it.
	StateMAC []byte `json:"state_mac,omitempty"`
}

// stateSnapshot is an immutable snapshot published via atomic.Pointer so
// concurrent readers never contend on Store.mu or clone unrelated sections of
// State.
type stateSnapshot struct {
	state      State
	credByID   map[string]int
	tokenByID  map[string]int
	retiredSet map[string]struct{}
}

func newStateSnapshot(st State) *stateSnapshot {
	snap := &stateSnapshot{
		state: st,
	}
	if len(st.Credentials) > 0 {
		snap.credByID = make(map[string]int, len(st.Credentials))
		for i, c := range st.Credentials {
			snap.credByID[c.ID] = i
		}
	}
	if len(st.Tokens) > 0 {
		snap.tokenByID = make(map[string]int, len(st.Tokens))
		for i, t := range st.Tokens {
			snap.tokenByID[t.ID] = i
		}
	}
	if len(st.RetiredCredentialIDs) > 0 {
		snap.retiredSet = make(map[string]struct{}, len(st.RetiredCredentialIDs))
		for _, id := range st.RetiredCredentialIDs {
			snap.retiredSet[id] = struct{}{}
		}
	}
	return snap
}

func clearBytesList(bufs [][]byte) {
	for _, b := range bufs {
		clear(b)
	}
}

// Store is state.json loaded in memory. Every Update writes the file
// atomically before it takes effect. It is safe for concurrent use.
type Store struct {
	mu    sync.Mutex
	path  string
	state State
	snap  atomic.Pointer[stateSnapshot]
	// An error syncing the directory after a rename leaves durability
	// uncertain. Refuse further writes until the store is reopened.
	uncertain atomic.Bool
	// beforePersist runs right before state.json is atomically written so the
	// caller can persist write-ahead intent metadata first.
	beforePersist func(State) error
}

// SetBeforePersist installs or clears a hook invoked inside Update after
// validation and before state.json is written to disk.
func (s *Store) SetBeforePersist(fn func(State) error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.beforePersist = fn
}

// Open loads dir/state.json, or starts empty if the file does not exist. A file
// that does not parse, carries unknown fields or fails validation is an error,
// so startup stops instead of running on state it misread.
func Open(dir string) (*Store, error) {
	path := filepath.Join(dir, FileName)
	s := &Store{path: path, state: State{Version: baseStateVersion}}
	s.snap.Store(newStateSnapshot(s.state))
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var st State
	if err := dec.Decode(&st); err != nil {
		return nil, fmt.Errorf("%s: %w: cannot decode file", FileName, ErrInvalidState)
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, fmt.Errorf("%s: %w: trailing data", FileName, ErrInvalidState)
	}
	if st.Version >= 1 && st.Version < baseStateVersion {
		st.Version = baseStateVersion
	}
	if err := st.Validate(); err != nil {
		return nil, fmt.Errorf("%s: %w", FileName, err)
	}
	s.state = st
	s.snap.Store(newStateSnapshot(st))
	return s, nil
}

// Snapshot returns a deep copy of the current state.
func (s *Store) Snapshot() State {
	snap := s.snap.Load()
	out := snap.state.Clone()
	runtime.KeepAlive(snap)
	return out
}

// DurableSnapshot refuses to authorize from the in-memory state after an uncertain write.
func (s *Store) DurableSnapshot() (State, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.uncertain.Load() {
		return State{}, errors.New("vault state durability is uncertain")
	}
	return s.state.Clone(), nil
}

// HostedSetup returns the durable setup fence and operation receipts.
func (s *Store) HostedSetup() (setup bool, links []claim.Link, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.uncertain.Load() {
		return false, nil, errors.New("vault state durability is uncertain")
	}
	return s.state.VaultCheck != nil, slices.Clone(s.state.HostedClaims), nil
}

// StateSeq returns state_seq, which needs no vault key to read (D82).
func (s *Store) StateSeq() uint64 {
	snap := s.snap.Load()
	seq := snap.state.StateSeq
	runtime.KeepAlive(snap)
	return seq
}

// VaultID returns the lowercase hex SHA-256 of vault_check, or "" before setup.
// Every vault.setup generates a fresh vault key and vault_check, so the id
// changes on a start-over and stays through restarts, locks and unlocks.
func (s *Store) VaultID() string {
	snap := s.snap.Load()
	id := snap.state.VaultID()
	runtime.KeepAlive(snap)
	return id
}

// VaultID returns the lowercase hex SHA-256 of st.VaultCheck, or "" before setup.
func (st State) VaultID() string {
	if len(st.VaultCheck) == 0 {
		return ""
	}
	sum := sha256.Sum256(st.VaultCheck)
	return hex.EncodeToString(sum[:])
}

// VaultStateProjection builds the canonical Vault-key-sealed state.json projection
// witnessed by the R21 external Fence (§2.1 #1), excluding signed_while_locked.
func (st State) VaultStateProjection() map[string]any {
	claims := make([]map[string]any, 0, len(st.HostedClaims))
	for i, c := range st.HostedClaims {
		status := "active"
		switch {
		case i != len(st.HostedClaims)-1:
			status = "superseded"
		case st.VaultCheck != nil:
			status = "used"
		}
		claims = append(claims, map[string]any{
			"claim_hash":   c.Hash,
			"deadline":     c.ExpiresAt.UTC().Format("2006-01-02T15:04:05Z"),
			"generation":   i + 1,
			"operation_id": c.OperationID,
			"status":       status,
		})
	}
	pks := make([]map[string]any, 0, len(st.Passkeys))
	for _, p := range st.Passkeys {
		var rec any
		if p.Recovery != nil {
			rec = p.Recovery.UTC().Format("2006-01-02T15:04:05Z")
		}
		var be any
		if p.BackupEligible != nil {
			be = *p.BackupEligible
		}
		pks = append(pks, map[string]any{
			"alg":             p.Alg,
			"backup_eligible": be,
			"credential_id":   base64RawURL(p.CredentialID),
			"kind":            p.Kind(),
			"recovery":        rec,
		})
	}
	changes := make([]map[string]any, 0, len(st.SecurityChanges))
	for _, sc := range st.SecurityChanges {
		var cancelled any
		if sc.CancelledAt != nil {
			cancelled = sc.CancelledAt.UTC().Format("2006-01-02T15:04:05Z")
		}
		changes = append(changes, map[string]any{
			"cancelled_at":       cancelled,
			"earliest_finish_at": sc.EarliestFinishAt.UTC().Format("2006-01-02T15:04:05Z"),
			"id":                 base64RawURL(sc.ID),
			"kind":               sc.Kind,
			"latest_finish_at":   sc.LatestFinishAt.UTC().Format("2006-01-02T15:04:05Z"),
			"signer":             base64RawURL(sc.Signer),
			"started_at":         sc.StartedAt.UTC().Format("2006-01-02T15:04:05Z"),
			"target":             base64RawURL(sc.Target),
		})
	}
	return map[string]any{
		"hosted_claims":    claims,
		"passkeys":         pks,
		"security_changes": changes,
		"state_mac":        base64RawURL(st.StateMAC),
		"state_seq":        fmt.Sprintf("%d", st.StateSeq),
		"vault_check":      base64RawURL(st.VaultCheck),
		"version":          st.Version,
	}
}

// LockedDefensesProjection builds the canonical signed_while_locked overlay array
// witnessed separately by the R21 external Fence (§2.1 #2) so locked unfenced
// defenses never require the Vault key.
func (st State) LockedDefensesProjection() []map[string]any {
	out := make([]map[string]any, 0, len(st.SignedWhileLocked))
	for _, x := range st.SignedWhileLocked {
		h := sha256.New()
		h.Write(x.ClientDataJSON)
		h.Write(x.AuthenticatorData)
		h.Write(x.Signature)
		entry := map[string]any{
			"at":                        x.At.UTC().Format("2006-01-02T15:04:05Z"),
			"kind":                      x.Kind,
			"signer_credential_id":      base64RawURL(x.Signer),
			"webauthn_assertion_sha256": hex.EncodeToString(h.Sum(nil)),
		}
		if len(x.ID) > 0 {
			entry["change_id"] = base64RawURL(x.ID)
		}
		if len(x.Target) > 0 {
			entry["target_credential_id"] = base64RawURL(x.Target)
		}
		out = append(out, entry)
	}
	return out
}

func base64RawURL(b []byte) string {
	if len(b) == 0 {
		return ""
	}
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	n := len(b)
	out := make([]byte, 0, (n*4+2)/3)
	for i := 0; i < n; i += 3 {
		var v uint32
		rem := n - i
		v = uint32(b[i]) << 16
		if rem > 1 {
			v |= uint32(b[i+1]) << 8
		}
		if rem > 2 {
			v |= uint32(b[i+2])
		}
		out = append(out, alphabet[(v>>18)&0x3f], alphabet[(v>>12)&0x3f])
		if rem > 1 {
			out = append(out, alphabet[(v>>6)&0x3f])
		}
		if rem > 2 {
			out = append(out, alphabet[v&0x3f])
		}
	}
	return string(out)
}

// Credentials returns deep copies of every stored credential without taking
// Store.mu or cloning the rest of State. Callers cannot mutate the store's
// immutable snapshot through the returned slice or its nested slices/pointers.
func (s *Store) Credentials() []Credential {
	snap := s.snap.Load()
	creds := snap.state.Credentials
	out := make([]Credential, len(creds))
	for i, c := range creds {
		out[i] = c.clone()
	}
	runtime.KeepAlive(snap)
	return out
}

// IsCredentialRetired reports whether id was retired by credential.delete.
func (s *Store) IsCredentialRetired(id string) bool {
	snap := s.snap.Load()
	_, ok := snap.retiredSet[id]
	runtime.KeepAlive(snap)
	return ok
}

// Credential returns a copy of the credential with id.
func (s *Store) Credential(id string) (Credential, bool) {
	snap := s.snap.Load()
	idx, ok := snap.credByID[id]
	if !ok {
		runtime.KeepAlive(snap)
		return Credential{}, false
	}
	c := snap.state.Credentials[idx].clone()
	runtime.KeepAlive(snap)
	return c, true
}

// Token returns a copy of the capability token record with id.
func (s *Store) Token(id string) (Token, bool) {
	snap := s.snap.Load()
	idx, ok := snap.tokenByID[id]
	if !ok {
		runtime.KeepAlive(snap)
		return Token{}, false
	}
	t := snap.state.Tokens[idx].clone()
	runtime.KeepAlive(snap)
	return t, true
}

// JWTTrust returns a copy of the JWT trust record with id.
func (s *Store) JWTTrust(id string) (JWTTrust, bool) {
	snap := s.snap.Load()
	for _, t := range snap.state.JWTTrusts {
		if t.ID == id {
			out := t.clone()
			runtime.KeepAlive(snap)
			return out, true
		}
	}
	runtime.KeepAlive(snap)
	return JWTTrust{}, false
}

// JWTTrusts returns copies of every stored JWT trust record.
func (s *Store) JWTTrusts() []JWTTrust {
	snap := s.snap.Load()
	out := make([]JWTTrust, len(snap.state.JWTTrusts))
	for i, t := range snap.state.JWTTrusts {
		out[i] = t.clone()
	}
	runtime.KeepAlive(snap)
	return out
}

// PGTarget returns a copy of the PostgreSQL target record with targetID.
func (s *Store) PGTarget(targetID string) (PGTarget, bool) {
	snap := s.snap.Load()
	for _, t := range snap.state.PGTargets {
		if t.TargetID == targetID {
			out := t.Clone()
			runtime.KeepAlive(snap)
			return out, true
		}
	}
	runtime.KeepAlive(snap)
	return PGTarget{}, false
}

// PGTargets returns copies of every stored PostgreSQL target record.
func (s *Store) PGTargets() []PGTarget {
	snap := s.snap.Load()
	out := make([]PGTarget, len(snap.state.PGTargets))
	for i, t := range snap.state.PGTargets {
		out[i] = t.Clone()
	}
	runtime.KeepAlive(snap)
	return out
}

// Update applies f to a copy of the state, validates the result, writes it to
// state.json atomically and only then makes it current. If f, validation or the
// write fails, the state is unchanged.
func (s *Store) Update(f func(*State) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.uncertain.Load() {
		return errors.New("vault state durability is uncertain")
	}
	next := s.state.Clone()
	if err := f(&next); err != nil {
		return err
	}
	next.Version = next.requiredVersion()
	if err := next.Validate(); err != nil {
		return err
	}
	data, err := json.MarshalIndent(next, "", "  ")
	if err != nil {
		return err
	}
	if s.beforePersist != nil {
		if err := s.beforePersist(next.Clone()); err != nil {
			return err
		}
	}
	if renamed, err := writeAtomic(s.path, append(data, '\n')); err != nil {
		s.uncertain.Store(renamed)
		return err
	}
	oldSnap := s.snap.Load()
	s.state = next
	s.snap.Store(newStateSnapshot(next))
	if oldSnap != nil && len(oldSnap.state.Credentials) > 0 {
		// Schedule deterministic zeroing of replaced/deleted snapshot ciphertext
		// and MAC buffers once GC proves no concurrent reader still holds oldSnap.
		bufs := make([][]byte, 0, len(oldSnap.state.Credentials)*2)
		for _, c := range oldSnap.state.Credentials {
			bufs = append(bufs, c.Ciphertext, c.MAC)
		}
		runtime.AddCleanup(oldSnap, clearBytesList, bufs)
	}
	return nil
}

// Validate checks the invariants every stored state must hold.
func (st State) Validate() error {
	fail := func(format string, a ...any) error {
		return fmt.Errorf("%w: %s", ErrInvalidState, fmt.Sprintf(format, a...))
	}
	req := st.requiredVersion()
	if st.Version < req || st.Version > stateVersion {
		return fail("version %d must be between %d and %d", st.Version, req, stateVersion)
	}
	hashes := make(map[string]bool, len(st.HostedClaims))
	rotations := make(map[string]bool, len(st.HostedClaims))
	for i, link := range st.HostedClaims {
		if !link.Valid() || hashes[link.Hash] || (i > 0 && rotations[link.OperationID]) {
			return fail("invalid hosted claim history")
		}
		hashes[link.Hash] = true
		if i > 0 {
			rotations[link.OperationID] = true
		}
	}
	if st.VaultCheck == nil {
		if len(st.Passkeys)+len(st.Credentials)+len(st.Tokens)+len(st.RetiredCredentialIDs)+len(st.SecurityChanges)+len(st.PasskeyOfferStatuses)+len(st.JWTTrusts)+len(st.PGTargets)+len(st.SSHTargets)+len(st.SignedWhileLocked) > 0 || st.StateSeq != 0 || st.StateMAC != nil || st.ReviewDemo {
			return fail("records without a vault check")
		}
		return nil
	}
	if len(st.Passkeys) == 0 {
		return fail("vault check without a passkey")
	}
	if st.StateSeq == 0 {
		return fail("state_seq is 0 after setup")
	}
	if st.StateMAC == nil {
		if !st.SetupOnly() {
			return fail("no state MAC")
		}
	} else if len(st.StateMAC) != 32 {
		return fail("state MAC is not 32 bytes")
	}
	seen := map[string]bool{}
	for i, p := range st.Passkeys {
		if len(p.CredentialID) == 0 || len(p.PublicKey) == 0 || len(p.MAC) != 32 {
			return fail("passkey %d has an empty field", i)
		}
		if (len(p.PRFSalt) > 0 || len(p.UnwrapKey) > 0) != (len(p.WrappedVaultKey) > 0) || (len(p.PRFSalt) > 0 && len(p.UnwrapKey) > 0) {
			return fail("passkey %d needs a wrapped vault key with exactly one of a PRF salt and an unwrap key, or none of them", i)
		}
		if p.ReviewDemo && (!st.ReviewDemo || len(p.UnwrapKey) == 0) {
			return fail("passkey %d needs an unwrap key and review demo state", i)
		}
		if p.Recovery != nil && (!p.RecoveryEligible() || p.Recovery.IsZero()) {
			return fail("passkey %d has an invalid recovery role", i)
		}
		if err := ValidatePrincipalID(p.PrincipalID); err != nil {
			return fail("passkey %d: %v", i, err)
		}
		if err := ValidateRoles(p.Roles); err != nil {
			return fail("passkey %d: %v", i, err)
		}
		if !p.Unlocks() {
			for _, role := range p.Roles {
				if role == "owner" || role == "security_owner" || role == "org_admin" {
					return fail("passkey %d: approves-only passkey cannot hold role %q", i, role)
				}
			}
		}
		if seen[string(p.CredentialID)] {
			return fail("passkey %d is a duplicate", i)
		}
		seen[string(p.CredentialID)] = true
	}
	if !slices.ContainsFunc(st.Passkeys, Passkey.Unlocks) {
		return fail("no passkey unlocks the vault")
	}
	if err := validateSecurityChanges(st.SecurityChanges); err != nil {
		return fail("%v", err)
	}
	if err := st.validatePasskeyOfferStatuses(); err != nil {
		return fail("%v", err)
	}
	if err := validateSignedWhileLocked(st.SignedWhileLocked); err != nil {
		return fail("%v", err)
	}
	clear(seen)
	for _, c := range st.Credentials {
		if c.ID == "" || len(c.Ciphertext) == 0 || len(c.MAC) != 32 {
			return fail("credential %q has an empty field", c.ID)
		}
		if seen[c.ID] {
			return fail("credential %q is a duplicate", c.ID)
		}
		seen[c.ID] = true
		if err := allowlist.ValidateRules(c.Allow); err != nil {
			return fail("credential %q allow: %v", c.ID, err)
		}
		if err := allowlist.ValidateRules(c.Deny); err != nil {
			return fail("credential %q deny: %v", c.ID, err)
		}
		if err := ValidateEnv(c.Env); err != nil {
			return fail("credential %q: %v", c.ID, err)
		}
		if err := ValidateGate(c.Gate); err != nil {
			return fail("credential %q: %v", c.ID, err)
		}
		if err := ValidatePlaceholder(c.Placeholder); err != nil {
			return fail("credential %q: %v", c.ID, err)
		}
		if err := ValidateFolder(c.Folder); err != nil {
			return fail("credential %q: %v", c.ID, err)
		}
		if err := ValidateLabel(c.Label); err != nil {
			return fail("credential %q: %v", c.ID, err)
		}
		if err := ValidateMCPOAuth(c.MCPOAuth); err != nil {
			return fail("credential %q: %v", c.ID, err)
		}
		if err := ValidateGoogleGrant(c.GoogleGrant); err != nil {
			return fail("credential %q: %v", c.ID, err)
		}
		if err := ValidateAzureIdentity(c.Azure); err != nil {
			return fail("credential %q: %v", c.ID, err)
		}
		if err := ValidatePGPrincipal(c.PGPrincipal); err != nil {
			return fail("credential %q: %v", c.ID, err)
		}
		if err := ValidateFields(c); err != nil {
			return fail("credential %q: %v", c.ID, err)
		}
		if c.PGPrincipal != nil {
			if c.Gate != "pg" || len(c.Allow) > 0 || len(c.Ask) > 0 || len(c.Inject) > 0 {
				return fail("credential %q: pg_password credential must carry gate \"pg\" and zero HTTP allow/ask/inject rules", c.ID)
			}
		}
		for _, in := range c.Inject {
			if in.Scheme == SchemePGPassword {
				return fail("credential %q: pg_password scheme cannot be used in HTTP inject rules", c.ID)
			}
		}
		if err := ValidateSSHCredential(c); err != nil {
			return fail("credential %q: %v", c.ID, err)
		}
	}
	for i, id := range st.RetiredCredentialIDs {
		if id == "" || i > 0 && st.RetiredCredentialIDs[i-1] >= id {
			return fail("retired credential ids must be non-empty, sorted and unique")
		}
		if seen[id] {
			return fail("credential %q is stored and retired", id)
		}
	}
	if err := CheckGroups(st.Credentials); err != nil {
		return fail("%v", err)
	}
	if err := CheckPlaceholders(st.Credentials); err != nil {
		return fail("%v", err)
	}
	clear(seen)
	for _, t := range st.Tokens {
		if t.ID == "" || len(t.SecretHash) != 32 || len(t.MAC) != 32 {
			return fail("token %q has an empty field", t.ID)
		}
		if seen[t.ID] {
			return fail("token %q is a duplicate", t.ID)
		}
		seen[t.ID] = true
		if err := ValidateLabel(t.Label); err != nil {
			return fail("token %q: %v", t.ID, err)
		}
		if err := ValidateAlerts(t.Alerts); err != nil {
			return fail("token %q: %v", t.ID, err)
		}
		if t.BindFirstUse && (len(t.SourceCIDRs) != 0 || !t.BoundAt.IsZero()) {
			return fail("token %q waits for its first use but has source CIDRs or a bind time", t.ID)
		}
		if !t.BoundAt.IsZero() && len(t.SourceCIDRs) != 1 {
			return fail("token %q was bound at its first use but holds %d source CIDRs", t.ID, len(t.SourceCIDRs))
		}
		if len(t.PublicKey) > 0 || t.KeyTier != "" {
			if err := ValidateMachinePublicKey(t.PublicKey); err != nil {
				return fail("token %q: %v", t.ID, err)
			}
			if t.KeyTier == "" {
				return fail("token %q has public_key without key_tier", t.ID)
			}
			if err := ValidateKeyTier(t.KeyTier); err != nil {
				return fail("token %q: %v", t.ID, err)
			}
			if t.BindFirstUse {
				return fail("token %q is key-bound and cannot wait for first-use address binding", t.ID)
			}
		}
	}
	clear(seen)
	for _, jt := range st.JWTTrusts {
		if len(jt.MAC) != 32 {
			return fail("cloud job %q has an empty or invalid MAC", jt.ID)
		}
		if seen[jt.ID] {
			return fail("cloud job %q is a duplicate", jt.ID)
		}
		seen[jt.ID] = true
		if err := ValidateJWTTrust(jt); err != nil {
			return fail("cloud job %q: %v", jt.ID, err)
		}
	}
	if err := CheckPGTargets(st.PGTargets, st.Credentials); err != nil {
		return fail("%v", err)
	}
	if err := CheckSSHTargets(st.SSHTargets, st.Credentials); err != nil {
		return fail("%v", err)
	}
	return nil
}

// CheckGroups checks the credential group invariant (D106): a credential in a
// group carries a gate, and every member of a group carries the same one.
func CheckGroups(creds []Credential) error {
	gates := map[string]string{}
	for _, c := range creds {
		if c.Group == "" {
			continue
		}
		if c.Gate == "" {
			return fmt.Errorf("credential %q is in group %q but carries no gate", c.ID, c.Group)
		}
		if g, ok := gates[c.Group]; ok && g != c.Gate {
			return fmt.Errorf("credential group %q has gates %q and %q; members must share one", c.Group, g, c.Gate)
		}
		gates[c.Group] = c.Gate
	}
	return nil
}

// Unlocks reports whether p holds a wrapped vault key with a PRF salt, or
// with an unwrap key for a scro app passkey, so it can unlock the vault and
// add or remove passkeys (C2).
func (p Passkey) Unlocks() bool {
	return len(p.WrappedVaultKey) > 0 && (len(p.PRFSalt) > 0 || len(p.UnwrapKey) > 0)
}

// IsApp reports whether p is a passkey of the scro app on a phone.
func (p Passkey) IsApp() bool { return len(p.UnwrapKey) > 0 && !p.ReviewDemo }

// RecoveryEligible requires a PRF passkey whose signed backup eligibility is false.
func (p Passkey) RecoveryEligible() bool {
	return p.Unlocks() && len(p.PRFSalt) > 0 && p.BackupEligible != nil && !*p.BackupEligible
}

// Kind is p's passkey kind: PasskeyUnlocks or PasskeyApprovesOnly.
func (p Passkey) Kind() string {
	if p.Unlocks() {
		return PasskeyUnlocks
	}
	return PasskeyApprovesOnly
}

// EffectivePrincipalID returns p.PrincipalID, or DefaultPrincipalID ("owner")
// when unset.
func (p Passkey) EffectivePrincipalID() string {
	if p.PrincipalID == "" {
		return DefaultPrincipalID
	}
	return p.PrincipalID
}

// EffectiveRoles returns a copy of p.Roles, or [DefaultRole] (["owner"]) for
// an unlocking passkey and ["approver"] for an approves-only passkey when unset.
func (p Passkey) EffectiveRoles() []string {
	if len(p.Roles) == 0 {
		if p.Unlocks() {
			return []string{DefaultRole}
		}
		return []string{"approver"}
	}
	return slices.Clone(p.Roles)
}

// SetupOnly reports whether st is exactly what vault.setup writes: state_seq 1,
// one passkey and nothing else. Only such a state may lack a state MAC.
func (st State) SetupOnly() bool {
	return st.VaultCheck != nil && st.StateSeq == 1 && len(st.Passkeys) == 1 && st.Passkeys[0].Recovery == nil && len(st.Credentials) == 0 && len(st.Tokens) == 0 && len(st.RetiredCredentialIDs) == 0 && len(st.SecurityChanges) == 0 && len(st.PasskeyOfferStatuses) == 0 && len(st.JWTTrusts) == 0 && len(st.PGTargets) == 0 && len(st.SSHTargets) == 0 && !st.ReviewDemo
}

// CredentialIDTaken reports why a new credential may not take id: a stored
// credential has it, or a deleted one had it (C149).
func (st State) CredentialIDTaken(id string) (stored, retired bool) {
	stored = slices.ContainsFunc(st.Credentials, func(c Credential) bool { return c.ID == id })
	_, retired = slices.BinarySearch(st.RetiredCredentialIDs, id)
	return stored, retired
}

// Retire removes the stored credential with id and records id as retired.
func (st *State) Retire(id string) {
	st.Credentials = slices.DeleteFunc(st.Credentials, func(c Credential) bool { return c.ID == id })
	if i, found := slices.BinarySearch(st.RetiredCredentialIDs, id); !found {
		st.RetiredCredentialIDs = slices.Insert(st.RetiredCredentialIDs, i, id)
	}
}

// Clone returns a deep copy.
func (st State) Clone() State {
	out := State{Version: st.Version, VaultCheck: bytes.Clone(st.VaultCheck), RetiredCredentialIDs: slices.Clone(st.RetiredCredentialIDs), StateSeq: st.StateSeq, StateMAC: bytes.Clone(st.StateMAC)}
	out.HostedClaims = slices.Clone(st.HostedClaims)
	out.ReviewDemo = st.ReviewDemo
	for _, p := range st.Passkeys {
		out.Passkeys = append(out.Passkeys, p.clone())
	}
	for _, c := range st.Credentials {
		out.Credentials = append(out.Credentials, c.clone())
	}
	for _, t := range st.Tokens {
		out.Tokens = append(out.Tokens, t.clone())
	}
	for _, c := range st.SecurityChanges {
		out.SecurityChanges = append(out.SecurityChanges, c.clone())
	}
	for _, offer := range st.PasskeyOfferStatuses {
		out.PasskeyOfferStatuses = append(out.PasskeyOfferStatuses, offer.clone())
	}
	for _, jt := range st.JWTTrusts {
		out.JWTTrusts = append(out.JWTTrusts, jt.clone())
	}
	for _, pt := range st.PGTargets {
		out.PGTargets = append(out.PGTargets, pt.Clone())
	}
	for _, t := range st.SSHTargets {
		out.SSHTargets = append(out.SSHTargets, t.Clone())
	}
	for _, x := range st.SignedWhileLocked {
		out.SignedWhileLocked = append(out.SignedWhileLocked, x.clone())
	}
	return out
}

func (p Passkey) clone() Passkey {
	p.CredentialID = bytes.Clone(p.CredentialID)
	p.PublicKey = bytes.Clone(p.PublicKey)
	p.PRFSalt = bytes.Clone(p.PRFSalt)
	p.WrappedVaultKey = bytes.Clone(p.WrappedVaultKey)
	p.UnwrapKey = bytes.Clone(p.UnwrapKey)
	p.MAC = bytes.Clone(p.MAC)
	if p.BackupEligible != nil {
		be := *p.BackupEligible
		p.BackupEligible = &be
	}
	if p.Recovery != nil {
		at := *p.Recovery
		p.Recovery = &at
	}
	p.Roles = slices.Clone(p.Roles)
	return p
}

func (c Credential) clone() Credential {
	c.Ciphertext = bytes.Clone(c.Ciphertext)
	c.MAC = bytes.Clone(c.MAC)
	c.Allow = cloneRules(c.Allow)
	c.Ask = cloneRules(c.Ask)
	c.Deny = cloneRules(c.Deny)
	c.Inject = CloneInjections(c.Inject)
	c.Fields = slices.Clone(c.Fields)
	c.Env = slices.Clone(c.Env)
	if c.MCPOAuth != nil {
		m := *c.MCPOAuth
		m.Scopes = slices.Clone(m.Scopes)
		c.MCPOAuth = &m
	}
	if c.GoogleGrant != nil {
		g := *c.GoogleGrant
		g.Scopes = slices.Clone(g.Scopes)
		c.GoogleGrant = &g
	}
	if c.Azure != nil {
		a := *c.Azure
		c.Azure = &a
	}
	if c.PGPrincipal != nil {
		p := *c.PGPrincipal
		c.PGPrincipal = &p
	}
	if c.SSH != nil {
		m := *c.SSH
		c.SSH = &m
	}
	return c
}

func cloneRules(rules []allowlist.Rule) []allowlist.Rule {
	if rules == nil {
		return nil
	}
	out := make([]allowlist.Rule, len(rules))
	for i, r := range rules {
		r.Methods = slices.Clone(r.Methods)
		out[i] = r
	}
	return out
}

func (t Token) clone() Token {
	t.SecretHash = bytes.Clone(t.SecretHash)
	t.MAC = bytes.Clone(t.MAC)
	t.Credentials = slices.Clone(t.Credentials)
	t.SourceCIDRs = slices.Clone(t.SourceCIDRs)
	t.Alerts = slices.Clone(t.Alerts)
	t.PublicKey = bytes.Clone(t.PublicKey)
	return t
}

// WriteAtomic writes data to a temporary file in the same directory with mode
// 0600, syncs it, renames it over path and syncs the directory, so a crash
// leaves either the old file or the new one.
func WriteAtomic(path string, data []byte) error {
	_, err := writeAtomic(path, data)
	return err
}

func writeAtomic(path string, data []byte) (renamed bool, err error) {
	dir := filepath.Dir(path)
	d, err := os.Open(dir)
	if err != nil {
		return false, err
	}
	defer d.Close()
	f, err := os.CreateTemp(dir, "."+filepath.Base(path)+".tmp*")
	if err != nil {
		return false, err
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	if err := f.Chmod(0o600); err != nil {
		f.Close()
		return false, err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return false, err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return false, err
	}
	if err := f.Close(); err != nil {
		return false, err
	}
	if err := os.Rename(tmp, path); err != nil {
		return false, err
	}
	return true, d.Sync()
}
