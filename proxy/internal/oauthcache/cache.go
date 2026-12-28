// Package oauthcache provides per-credential singleflight OAuth access-token
// caching with epoch-guarded memory wipe on vault lock and AEAD-sealed
// oauth_sessions.json persistence bound to (credID, credStamp).
package oauthcache

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"time"
)

const (
	// RefreshBefore is how long before expiry the cache refreshes a token.
	RefreshBefore = 5 * time.Minute
	// RetryAfter is how long a failed refresh is not retried for the same key.
	RetryAfter = 30 * time.Second
	// HKDFInfo is the HKDF-SHA256 info label for the oauth_sessions.json key.
	HKDFInfo = "scro/v1/mcp-oauth-session"
	// SessionsFile is the filename of the encrypted session cache in the proxy data dir.
	SessionsFile = "oauth_sessions.json"

	keySize   = 32
	nonceSize = 12
	tagSize   = 16
	aadSep    = 0x00
	fileVer   = 1
)

var (
	// ErrCleared is returned when the cache is cleared (vault lock / window close)
	// before or during a token lookup or refresh.
	ErrCleared = errors.New("oauth tokens cleared")
	// ErrStampMismatch is returned when a credential's stamp changed (credential.replace)
	// before or during a refresh, or when the disk entry's AAD fails to verify.
	ErrStampMismatch = errors.New("oauth credential stamp mismatch")
	// ErrNoSession is returned when no session exists for the credential and stamp.
	ErrNoSession = errors.New("no oauth session stored")
	// ErrPersist is returned when sealing or fsyncing oauth_sessions.json fails.
	ErrPersist = errors.New("could not persist oauth session")
)

// DeriveSessionKey derives the 32-byte oauth_sessions.json AES-256-GCM key from vaultKey.
func DeriveSessionKey(vaultKey []byte) ([]byte, error) {
	if len(vaultKey) != keySize {
		return nil, errors.New("oauthcache: vault key must be 32 bytes")
	}
	return hkdf.Key(sha256.New, vaultKey, nil, HKDFInfo, keySize)
}

// SessionAAD returns credID || 0x00 || credStamp.
func SessionAAD(credID, credStamp string) []byte {
	aad := make([]byte, len(credID)+1+len(credStamp))
	n := copy(aad, credID)
	aad[n] = aadSep
	copy(aad[n+1:], credStamp)
	return aad
}

// Result is the output of one upstream token exchange or refresh.
type Result struct {
	AccessToken  []byte
	RefreshToken []byte
	Expiry       time.Time
}

// Zero zeroes secret byte slices in r.
func (r *Result) Zero() {
	clear(r.AccessToken)
	clear(r.RefreshToken)
	r.AccessToken = nil
	r.RefreshToken = nil
	r.Expiry = time.Time{}
}

// Singleflight caches in-memory access tokens per key (credID + "\x00" + credStamp),
// running at most one refresh per key at a time. Clear zeroes all held tokens
// immediately without blocking on in-flight refreshes; any in-flight refresh that
// finishes after Clear zeroes its token and returns ErrCleared.
type Singleflight struct {
	Now func() time.Time

	mu      sync.Mutex
	entries map[string]*sfEntry
	epoch   uint64
}

type sfEntry struct {
	mu      sync.Mutex
	token   []byte
	expiry  time.Time
	failed  time.Time
	failure error
}

// NewSingleflight returns a Singleflight using now (time.Now if nil).
func NewSingleflight(now func() time.Time) *Singleflight {
	if now == nil {
		now = time.Now
	}
	return &Singleflight{Now: now}
}

// Get returns a clone of the cached access token for key, calling refresh when
// absent or within RefreshBefore of expiry. The caller must clear the returned slice.
func (s *Singleflight) Get(ctx context.Context, key string, refresh func(ctx context.Context, now time.Time) ([]byte, time.Duration, error)) ([]byte, error) {
	return s.GetWithClock(ctx, key, s.Now, refresh)
}

// GetWithClock is Get using an explicit clock function without mutating s.Now.
func (s *Singleflight) GetWithClock(ctx context.Context, key string, nowFn func() time.Time, refresh func(ctx context.Context, now time.Time) ([]byte, time.Duration, error)) ([]byte, error) {
	if nowFn == nil {
		nowFn = time.Now
	}
	s.mu.Lock()
	if s.entries == nil {
		s.entries = map[string]*sfEntry{}
	}
	e := s.entries[key]
	if e == nil {
		e = &sfEntry{}
		s.entries[key] = e
	}
	epoch := s.epoch
	s.mu.Unlock()

	cleared := func() bool {
		s.mu.Lock()
		defer s.mu.Unlock()
		return s.epoch != epoch
	}

	e.mu.Lock()
	defer e.mu.Unlock()
	now := nowFn()
	if e.token != nil && now.Add(RefreshBefore).Before(e.expiry) {
		if cleared() {
			return nil, ErrCleared
		}
		return bytes.Clone(e.token), nil
	}
	if e.failure != nil && now.Sub(e.failed) < RetryAfter {
		return nil, e.failure
	}
	token, life, err := refresh(ctx, now)
	if err != nil {
		if ctx.Err() == nil {
			e.failed, e.failure = now, err
		}
		return nil, err
	}
	if cleared() {
		clear(token)
		return nil, ErrCleared
	}
	clear(e.token)
	e.token, e.expiry, e.failure = token, now.Add(life), nil
	return bytes.Clone(token), nil
}

// Clear zeroes and drops every cached token and advances the epoch. It never
// waits for an in-flight refresh; that entry is zeroed once its refresh returns.
func (s *Singleflight) Clear() {
	s.mu.Lock()
	entries := s.entries
	s.entries = nil
	s.epoch++
	s.mu.Unlock()
	for _, e := range entries {
		if e.mu.TryLock() {
			e.zero()
			e.mu.Unlock()
			continue
		}
		go func(en *sfEntry) {
			en.mu.Lock()
			defer en.mu.Unlock()
			en.zero()
		}(e)
	}
}

// Forget zeroes and drops the token held under key if it is still token, so
// the next Get refreshes it.
func (s *Singleflight) Forget(key string, token []byte) {
	s.mu.Lock()
	e := s.entries[key]
	s.mu.Unlock()
	// An entry being refreshed gets a new token anyway.
	if e == nil || !e.mu.TryLock() {
		return
	}
	defer e.mu.Unlock()
	if bytes.Equal(e.token, token) {
		e.zero()
	}
}

// Len returns the number of cached entries currently held in memory.
func (s *Singleflight) Len() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.entries)
}

func (e *sfEntry) zero() {
	clear(e.token)
	e.token, e.expiry = nil, time.Time{}
}

// Session is the decrypted payload persisted inside oauth_sessions.json.
type Session struct {
	AccessToken  []byte
	RefreshToken []byte
	ExpiresAt    time.Time
	RotationSeq  uint64
}

// Zero clears all secret bytes in s.
func (s *Session) Zero() {
	clear(s.AccessToken)
	clear(s.RefreshToken)
	s.AccessToken = nil
	s.RefreshToken = nil
	s.ExpiresAt = time.Time{}
}

type sealedFile struct {
	Version int               `json:"version"`
	Entries map[string]string `json:"entries"`
}

type sessionWire struct {
	AccessToken  json.RawMessage `json:"access_token"`
	RefreshToken json.RawMessage `json:"refresh_token"`
	ExpiresAt    time.Time       `json:"expires_at"`
	RotationSeq  uint64          `json:"rotation_seq"`
}

// Cache holds per-credential singleflight MCP OAuth sessions in memory and
// persists rotated tokens atomically to oauth_sessions.json, sealed with
// AES-256-GCM(HKDF-SHA256(vault_key, "scro/v1/mcp-oauth-session"), aad = credID || 0x00 || credStamp).
type Cache struct {
	// Path is the oauth_sessions.json path on disk. Empty disables disk persistence (tests only).
	Path string
	// KeySource returns the derived 32-byte session key while the vault is unlocked.
	// The caller clears the returned slice.
	KeySource func() ([]byte, error)
	// CurrentStamp, when set, verifies credStamp is still the credential's active
	// stamp in state.json. Returns false after credential.replace or delete.
	CurrentStamp func(credID, credStamp string) bool
	Now          func() time.Time
	// Refreshed, when set, runs once for each upstream refresh persisted.
	Refreshed func()

	mu      sync.Mutex
	fileMu  sync.Mutex
	entries map[string]*cacheEntry
	epoch   uint64
}

type cacheEntry struct {
	mu          sync.Mutex
	access      []byte
	refresh     []byte
	expiry      time.Time
	rotationSeq uint64
	failed      time.Time
	failure     error
}

func (e *cacheEntry) zero() {
	clear(e.access)
	clear(e.refresh)
	e.access, e.refresh, e.expiry = nil, nil, time.Time{}
}

// NewCache returns an empty Cache.
func NewCache(path string, keySource func() ([]byte, error), currentStamp func(credID, credStamp string) bool, now func() time.Time) *Cache {
	if now == nil {
		now = time.Now
	}
	return &Cache{
		Path:         path,
		KeySource:    keySource,
		CurrentStamp: currentStamp,
		Now:          now,
	}
}

func entryKey(credID, credStamp string) string {
	return credID + "\x00" + credStamp
}

// Epoch returns the current lock/close epoch (exposed for deterministic replay tests).
func (c *Cache) Epoch() uint64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.epoch
}

// Clear zeroes all in-memory access and refresh tokens and advances the epoch.
// Must be registered with Vault.OnClose. Never blocks on an in-flight refresh;
// any in-flight refresh completing after Clear zeroes its tokens without
// persisting to oauth_sessions.json or returning them to the caller.
func (c *Cache) Clear() {
	c.mu.Lock()
	entries := c.entries
	c.entries = nil
	c.epoch++
	c.mu.Unlock()
	for _, e := range entries {
		if e.mu.TryLock() {
			e.zero()
			e.mu.Unlock()
			continue
		}
		go func(en *cacheEntry) {
			en.mu.Lock()
			defer en.mu.Unlock()
			en.zero()
		}(e)
	}
}

func (c *Cache) stampValid(credID, credStamp string) bool {
	if c.CurrentStamp == nil {
		return true
	}
	return c.CurrentStamp(credID, credStamp)
}

func (c *Cache) clearedSince(epoch uint64) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.epoch != epoch
}

func (c *Cache) entryFor(credID, credStamp string) (*cacheEntry, uint64) {
	key := entryKey(credID, credStamp)
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.entries == nil {
		c.entries = map[string]*cacheEntry{}
	}
	e := c.entries[key]
	if e == nil {
		e = &cacheEntry{}
		c.entries[key] = e
	}
	return e, c.epoch
}

// Seed persists an initial session (seq=1) to oauth_sessions.json via atomic
// tmp+fsync+rename and caches it in memory. Zeroes caller copies on failure.
func (c *Cache) Seed(credID, credStamp string, s Session) error {
	if !c.stampValid(credID, credStamp) {
		return ErrStampMismatch
	}
	e, epoch := c.entryFor(credID, credStamp)
	e.mu.Lock()
	defer e.mu.Unlock()
	if c.clearedSince(epoch) {
		return ErrCleared
	}
	if !c.stampValid(credID, credStamp) {
		return ErrStampMismatch
	}
	seq := s.RotationSeq
	if seq == 0 {
		seq = 1
	}
	toSave := Session{
		AccessToken:  bytes.Clone(s.AccessToken),
		RefreshToken: bytes.Clone(s.RefreshToken),
		ExpiresAt:    s.ExpiresAt,
		RotationSeq:  seq,
	}
	if err := c.persist(credID, credStamp, toSave, epoch); err != nil {
		toSave.Zero()
		return err
	}
	if c.clearedSince(epoch) {
		toSave.Zero()
		return ErrCleared
	}
	e.zero()
	e.access = toSave.AccessToken
	e.refresh = toSave.RefreshToken
	e.expiry = toSave.ExpiresAt
	e.rotationSeq = toSave.RotationSeq
	e.failure = nil
	return nil
}

// AccessToken returns a clone of a valid access token for (credID, credStamp),
// loading from oauth_sessions.json on cache miss (e.g., after unlock/restart)
// and running a singleflight refresh when within RefreshBefore of expiry.
// The rotated refresh token is persisted with atomic tmp+fsync+rename BEFORE
// the new access token is cached in RAM or returned to any caller.
// The caller must clear the returned slice.
func (c *Cache) AccessToken(
	ctx context.Context,
	credID, credStamp string,
	refresh func(ctx context.Context, currentRefresh []byte, now time.Time) (Result, error),
) ([]byte, error) {
	if !c.stampValid(credID, credStamp) {
		return nil, ErrStampMismatch
	}
	e, epoch := c.entryFor(credID, credStamp)
	e.mu.Lock()
	defer e.mu.Unlock()

	if c.clearedSince(epoch) {
		return nil, ErrCleared
	}
	if !c.stampValid(credID, credStamp) {
		e.zero()
		return nil, ErrStampMismatch
	}
	now := c.Now()
	if e.access == nil && e.refresh == nil {
		loaded, err := c.load(credID, credStamp)
		if err != nil {
			if errors.Is(err, ErrNoSession) {
				return nil, err
			}
			return nil, err
		}
		if c.clearedSince(epoch) {
			loaded.Zero()
			return nil, ErrCleared
		}
		if !c.stampValid(credID, credStamp) {
			loaded.Zero()
			return nil, ErrStampMismatch
		}
		e.access = loaded.AccessToken
		e.refresh = loaded.RefreshToken
		e.expiry = loaded.ExpiresAt
		e.rotationSeq = loaded.RotationSeq
	}
	if e.access != nil && now.Add(RefreshBefore).Before(e.expiry) {
		if c.clearedSince(epoch) {
			e.zero()
			return nil, ErrCleared
		}
		if !c.stampValid(credID, credStamp) {
			e.zero()
			return nil, ErrStampMismatch
		}
		return bytes.Clone(e.access), nil
	}
	if e.failure != nil && now.Sub(e.failed) < RetryAfter {
		return nil, e.failure
	}
	if len(e.refresh) == 0 {
		return nil, ErrNoSession
	}
	refreshCopy := bytes.Clone(e.refresh)
	res, err := refresh(ctx, refreshCopy, now)
	clear(refreshCopy)
	if err != nil {
		res.Zero()
		if ctx.Err() == nil && !c.clearedSince(epoch) {
			e.failed, e.failure = now, err
		}
		return nil, err
	}
	// Check lock/close epoch and credential stamp before persisting or attaching.
	if c.clearedSince(epoch) {
		res.Zero()
		return nil, ErrCleared
	}
	if !c.stampValid(credID, credStamp) {
		res.Zero()
		e.zero()
		return nil, ErrStampMismatch
	}
	nextRefresh := res.RefreshToken
	if len(nextRefresh) == 0 {
		nextRefresh = bytes.Clone(e.refresh)
	}
	next := Session{
		AccessToken:  res.AccessToken,
		RefreshToken: nextRefresh,
		ExpiresAt:    res.Expiry,
		RotationSeq:  e.rotationSeq + 1,
	}
	// Persist BEFORE storing in RAM or returning access token to caller.
	if err := c.persist(credID, credStamp, next, epoch); err != nil {
		next.Zero()
		if c.clearedSince(epoch) {
			return nil, ErrCleared
		}
		if !c.stampValid(credID, credStamp) {
			e.zero()
			return nil, ErrStampMismatch
		}
		e.failed, e.failure = now, err
		return nil, err
	}
	if c.Refreshed != nil {
		c.Refreshed()
	}
	// Re-check after disk write in case Vault.OnClose or credential.replace raced with fsync.
	if c.clearedSince(epoch) {
		next.Zero()
		return nil, ErrCleared
	}
	if !c.stampValid(credID, credStamp) {
		next.Zero()
		e.zero()
		return nil, ErrStampMismatch
	}
	e.zero()
	e.access = next.AccessToken
	e.refresh = next.RefreshToken
	e.expiry = next.ExpiresAt
	e.rotationSeq = next.RotationSeq
	e.failure = nil
	return bytes.Clone(e.access), nil
}

// RefreshTokenCopy returns a cloned copy of the cached active refresh token
// for (credID, credStamp), or nil when absent or invalidated. The caller must
// zero the returned slice.
func (c *Cache) RefreshTokenCopy(credID, credStamp string) []byte {
	if !c.stampValid(credID, credStamp) {
		return nil
	}
	c.mu.Lock()
	e := c.entries[entryKey(credID, credStamp)]
	epoch := c.epoch
	c.mu.Unlock()
	if e == nil {
		return nil
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if c.clearedSince(epoch) || !c.stampValid(credID, credStamp) || len(e.refresh) == 0 {
		return nil
	}
	return bytes.Clone(e.refresh)
}

// Delete removes credID's entry from memory and oauth_sessions.json.
func (c *Cache) Delete(credID string) error {
	c.mu.Lock()
	for k, e := range c.entries {
		if len(k) > len(credID) && k[:len(credID)] == credID && k[len(credID)] == aadSep {
			delete(c.entries, k)
			if e.mu.TryLock() {
				e.zero()
				e.mu.Unlock()
			} else {
				go func(en *cacheEntry) {
					en.mu.Lock()
					defer en.mu.Unlock()
					en.zero()
				}(e)
			}
		}
	}
	c.mu.Unlock()
	if c.Path == "" {
		return nil
	}
	c.fileMu.Lock()
	defer c.fileMu.Unlock()
	sf, err := readSealedFile(c.Path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if _, ok := sf.Entries[credID]; !ok {
		return nil
	}
	delete(sf.Entries, credID)
	return writeSealedFileAtomic(c.Path, sf)
}

func (c *Cache) load(credID, credStamp string) (Session, error) {
	if c.Path == "" {
		return Session{}, ErrNoSession
	}
	if c.KeySource == nil {
		return Session{}, ErrCleared
	}
	c.fileMu.Lock()
	sf, err := readSealedFile(c.Path)
	c.fileMu.Unlock()
	if errors.Is(err, os.ErrNotExist) {
		return Session{}, ErrNoSession
	}
	if err != nil {
		return Session{}, err
	}
	enc, ok := sf.Entries[credID]
	if !ok {
		return Session{}, ErrNoSession
	}
	blob, err := base64.RawURLEncoding.DecodeString(enc)
	if err != nil {
		return Session{}, ErrStampMismatch
	}
	key, err := c.KeySource()
	if err != nil {
		return Session{}, ErrCleared
	}
	defer clear(key)
	plaintext, err := openGCM(key, blob, SessionAAD(credID, credStamp))
	if err != nil {
		return Session{}, ErrStampMismatch
	}
	defer clear(plaintext)
	var wire sessionWire
	if err := json.Unmarshal(plaintext, &wire); err != nil {
		return Session{}, ErrStampMismatch
	}
	defer clear(wire.AccessToken)
	defer clear(wire.RefreshToken)
	access, err := decodeJSONStringBytes(wire.AccessToken)
	if err != nil {
		return Session{}, ErrStampMismatch
	}
	refresh, err := decodeJSONStringBytes(wire.RefreshToken)
	if err != nil {
		clear(access)
		return Session{}, ErrStampMismatch
	}
	return Session{
		AccessToken:  access,
		RefreshToken: refresh,
		ExpiresAt:    wire.ExpiresAt,
		RotationSeq:  wire.RotationSeq,
	}, nil
}

func (c *Cache) persist(credID, credStamp string, s Session, epoch uint64) error {
	if c.Path == "" {
		return nil
	}
	if c.KeySource == nil {
		return ErrCleared
	}
	if c.clearedSince(epoch) {
		return ErrCleared
	}
	if !c.stampValid(credID, credStamp) {
		return ErrStampMismatch
	}
	key, err := c.KeySource()
	if err != nil {
		return ErrCleared
	}
	defer clear(key)
	accessRaw := encodeJSONStringBytes(s.AccessToken)
	defer clear(accessRaw)
	refreshRaw := encodeJSONStringBytes(s.RefreshToken)
	defer clear(refreshRaw)
	wire := sessionWire{
		AccessToken:  accessRaw,
		RefreshToken: refreshRaw,
		ExpiresAt:    s.ExpiresAt,
		RotationSeq:  s.RotationSeq,
	}
	plaintext, err := json.Marshal(wire)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrPersist, err)
	}
	defer clear(plaintext)
	blob, err := sealGCM(key, plaintext, SessionAAD(credID, credStamp))
	if err != nil {
		return fmt.Errorf("%w: %v", ErrPersist, err)
	}
	if c.clearedSince(epoch) {
		return ErrCleared
	}
	if !c.stampValid(credID, credStamp) {
		return ErrStampMismatch
	}
	c.fileMu.Lock()
	defer c.fileMu.Unlock()
	sf, err := readSealedFile(c.Path)
	if errors.Is(err, os.ErrNotExist) {
		sf = sealedFile{Version: fileVer, Entries: map[string]string{}}
	} else if err != nil {
		return fmt.Errorf("%w: %v", ErrPersist, err)
	}
	if sf.Entries == nil {
		sf.Entries = map[string]string{}
	}
	sf.Version = fileVer
	sf.Entries[credID] = base64.RawURLEncoding.EncodeToString(blob)
	if c.clearedSince(epoch) {
		return ErrCleared
	}
	if !c.stampValid(credID, credStamp) {
		return ErrStampMismatch
	}
	if err := writeSealedFileAtomic(c.Path, sf); err != nil {
		return fmt.Errorf("%w: %v", ErrPersist, err)
	}
	return nil
}

func sealGCM(key, plaintext, aad []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, nonceSize, nonceSize+len(plaintext)+tagSize)
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}
	return gcm.Seal(nonce, nonce, plaintext, aad), nil
}

func openGCM(key, blob, aad []byte) ([]byte, error) {
	if len(blob) < nonceSize+tagSize {
		return nil, errors.New("ciphertext too short")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return gcm.Open(nil, blob[:nonceSize], blob[nonceSize:], aad)
}

func readSealedFile(path string) (sealedFile, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return sealedFile{}, err
	}
	var sf sealedFile
	if err := json.Unmarshal(data, &sf); err != nil {
		return sealedFile{}, err
	}
	if sf.Version != fileVer {
		return sealedFile{}, fmt.Errorf("unsupported oauth_sessions.json version %d", sf.Version)
	}
	if sf.Entries == nil {
		sf.Entries = map[string]string{}
	}
	return sf, nil
}

func writeSealedFileAtomic(path string, sf sealedFile) error {
	data, err := json.MarshalIndent(sf, "", "  ")
	if err != nil {
		return err
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".oauth_sessions.*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	cleanup = false
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}

func encodeJSONStringBytes(src []byte) []byte {
	const hexDigits = "0123456789abcdef"
	out := make([]byte, 0, len(src)+2)
	out = append(out, '"')
	for _, b := range src {
		switch b {
		case '"', '\\':
			out = append(out, '\\', b)
		case '\b':
			out = append(out, '\\', 'b')
		case '\f':
			out = append(out, '\\', 'f')
		case '\n':
			out = append(out, '\\', 'n')
		case '\r':
			out = append(out, '\\', 'r')
		case '\t':
			out = append(out, '\\', 't')
		default:
			if b < 0x20 {
				out = append(out, '\\', 'u', '0', '0', hexDigits[b>>4], hexDigits[b&0x0f])
			} else {
				out = append(out, b)
			}
		}
	}
	out = append(out, '"')
	return out
}

func decodeJSONStringBytes(raw json.RawMessage) ([]byte, error) {
	t := bytes.TrimSpace(raw)
	if len(t) < 2 || t[0] != '"' || t[len(t)-1] != '"' {
		return nil, errors.New("expected JSON string")
	}
	inner := t[1 : len(t)-1]
	if bytes.IndexByte(inner, '\\') < 0 {
		return bytes.Clone(inner), nil
	}
	out := make([]byte, 0, len(inner))
	for i := 0; i < len(inner); i++ {
		c := inner[i]
		if c != '\\' {
			out = append(out, c)
			continue
		}
		i++
		if i >= len(inner) {
			clear(out)
			return nil, errors.New("truncated escape")
		}
		switch inner[i] {
		case '"', '\\', '/':
			out = append(out, inner[i])
		case 'b':
			out = append(out, '\b')
		case 'f':
			out = append(out, '\f')
		case 'n':
			out = append(out, '\n')
		case 'r':
			out = append(out, '\r')
		case 't':
			out = append(out, '\t')
		case 'u':
			if i+4 >= len(inner) {
				clear(out)
				return nil, errors.New("truncated unicode escape")
			}
			r, err := parseHex4(inner[i+1 : i+5])
			if err != nil {
				clear(out)
				return nil, err
			}
			i += 4
			if r >= 0xd800 && r <= 0xdbff && i+6 < len(inner) && inner[i+1] == '\\' && inner[i+2] == 'u' {
				lo, err := parseHex4(inner[i+3 : i+7])
				if err != nil || lo < 0xdc00 || lo > 0xdfff {
					clear(out)
					return nil, errors.New("invalid surrogate pair")
				}
				r = 0x10000 + ((r - 0xd800) << 10) + (lo - 0xdc00)
				i += 6
			}
			var buf [4]byte
			n := encodeRuneUTF8(buf[:], r)
			out = append(out, buf[:n]...)
		default:
			clear(out)
			return nil, errors.New("invalid escape")
		}
	}
	return out, nil
}

func parseHex4(b []byte) (rune, error) {
	var r rune
	for _, c := range b {
		r <<= 4
		switch {
		case c >= '0' && c <= '9':
			r |= rune(c - '0')
		case c >= 'a' && c <= 'f':
			r |= rune(c - 'a' + 10)
		case c >= 'A' && c <= 'F':
			r |= rune(c - 'A' + 10)
		default:
			return 0, errors.New("invalid hex digit")
		}
	}
	return r, nil
}

func encodeRuneUTF8(dst []byte, r rune) int {
	switch {
	case r < 0x80:
		dst[0] = byte(r)
		return 1
	case r < 0x800:
		dst[0] = 0xc0 | byte(r>>6)
		dst[1] = 0x80 | byte(r&0x3f)
		return 2
	case r < 0x10000:
		dst[0] = 0xe0 | byte(r>>12)
		dst[1] = 0x80 | byte((r>>6)&0x3f)
		dst[2] = 0x80 | byte(r&0x3f)
		return 3
	default:
		dst[0] = 0xf0 | byte(r>>18)
		dst[1] = 0x80 | byte((r>>12)&0x3f)
		dst[2] = 0x80 | byte((r>>6)&0x3f)
		dst[3] = 0x80 | byte(r&0x3f)
		return 4
	}
}
