// Package vault holds the vault state machine and the vault crypto
// (docs/ARCHITECTURE.md "Vault", docs/formats.md "Vault crypto"). The vault key
// lives in memory only while the vault is unlocked.
package vault

import (
	"bytes"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/hpke"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"sync"
	"time"
)

// State is a vault lifecycle state.
type State uint8

const (
	Uninitialized State = iota
	Locked
	Unlocked
)

func (s State) String() string {
	switch s {
	case Uninitialized:
		return "uninitialized"
	case Locked:
		return "locked"
	case Unlocked:
		return "unlocked"
	}
	return fmt.Sprintf("State(%d)", uint8(s))
}

// Event is something that moves the vault between states.
type Event uint8

const (
	EventSetup Event = iota
	EventUnlock
	// EventLock is a passkey's vault.lock.
	EventLock
	// EventExpire is the window's end.
	EventExpire
	// EventExtend sets a new end for the open window (vault.extend).
	EventExtend
	// EventLocalLock is a lock from the VM: scro-proxy lock, or SIGUSR1 to
	// serve (D45).
	EventLocalLock
	// EventErrorLock is the proxy process's own lock after a failed write: an
	// audit append (D52) or the state commit after an unlock.
	EventErrorLock
	// EventStart is the process start. Transition never takes it: New starts
	// a vault with a vault check Locked, and one without Uninitialized (D5).
	EventStart
	// EventUpgrade is a planned restart announced by planned-restart.json
	// (docs/design/upgrade-robustness.md §3.3, Q8). Transition never takes it.
	EventUpgrade
)

func (e Event) String() string {
	switch e {
	case EventSetup:
		return "setup"
	case EventUnlock:
		return "unlock"
	case EventLock:
		return "lock"
	case EventExpire:
		return "expire"
	case EventExtend:
		return "extend"
	case EventLocalLock:
		return "local lock"
	case EventErrorLock:
		return "error lock"
	case EventStart:
		return "start"
	case EventUpgrade:
		return "upgrade"
	}
	return fmt.Sprintf("Event(%d)", uint8(e))
}

var (
	ErrIllegalTransition = errors.New("illegal vault transition")
	// ErrLocked means a credential cannot be opened because no window is open.
	ErrLocked        = errors.New("vault locked")
	ErrWrongVaultKey = errors.New("vault key does not open the vault check")
	ErrBadDuration   = errors.New("window duration must be positive")
	ErrMalformed     = errors.New("malformed vault check")
	// ErrRecordMAC means a stored record does not carry a valid record MAC.
	ErrRecordMAC = errors.New("record MAC does not verify")
	// ErrEmptySecret means a credential ciphertext opens to an empty secret.
	ErrEmptySecret = errors.New("credential secret is empty")
)

// Transition returns the state after e in s. Every pair not listed is illegal.
func Transition(s State, e Event) (State, error) {
	switch {
	case s == Uninitialized && e == EventSetup:
		return Locked, nil
	case s == Locked && e == EventUnlock:
		return Unlocked, nil
	case s == Unlocked && (e == EventLock || e == EventLocalLock || e == EventErrorLock || e == EventExpire):
		return Locked, nil
	case s == Unlocked && e == EventExtend:
		return Unlocked, nil
	}
	return s, fmt.Errorf("%w: %s in %s", ErrIllegalTransition, e, s)
}

// Clock is the time source for window expiry. AfterFunc schedules f after d and
// returns a function that cancels it.
type Clock interface {
	Now() time.Time
	AfterFunc(d time.Duration, f func()) (stop func() bool)
}

type systemClock struct {
	maxSlice time.Duration
}

// Now returns the current wall-clock time with Go's paused monotonic reading
// stripped so sleep counts toward elapsed durations.
func (systemClock) Now() time.Time { return time.Now().Round(0) }

// ContinuousNow returns the OS continuous clock reading (CLOCK_BOOTTIME on
// Linux, wall minus kern.boottime on Darwin). Returns 0 when unavailable.
func (systemClock) ContinuousNow() time.Duration {
	d, _ := continuousNow()
	return d
}

func (c systemClock) AfterFunc(d time.Duration, f func()) func() bool {
	return afterFuncBounded(c, d, c.maxSlice, f)
}

// SystemClock is the wall clock with OS continuous-time awareness and
// bounded-slice wake timers so expiry fires promptly after laptop wake.
func SystemClock() Clock { return systemClock{maxSlice: DefaultWakeSlice} }

// Status is the vault at one instant, as the vault state read serves it
// (docs/seam.md §7).
type Status struct {
	State State
	// Since is when the vault entered State. An extend leaves it.
	Since time.Time
	// Cause is the event that entered State: EventStart after a process start,
	// EventUpgrade after a planned restart.
	Cause Event
	// WindowEndsAt is the open window's end; zero unless Unlocked.
	WindowEndsAt time.Time
	// UpgradeVersion is the version from planned-restart.json while Cause is
	// EventUpgrade and State is Locked; empty otherwise.
	UpgradeVersion string
}

// LockedBy names what locked a locked vault, the vault state read's
// locked_by: "start", "upgrade", "setup", "passkey", "local", "window" or
// "error". It is "" unless the vault is locked.
func (s Status) LockedBy() string {
	if s.State != Locked {
		return ""
	}
	switch s.Cause {
	case EventStart:
		return "start"
	case EventUpgrade:
		return "upgrade"
	case EventSetup:
		return "setup"
	case EventLock:
		return "passkey"
	case EventLocalLock:
		return "local"
	case EventExpire:
		return "window"
	case EventErrorLock:
		return "error"
	}
	return ""
}

// Vault is the running vault. It is safe for concurrent use.
type Vault struct {
	mu       sync.Mutex
	expireMu sync.Mutex
	clock    Clock
	onExpire func(expiresAt time.Time)
	// pendingExpires holds window end times committed by expireDueLocked whose
	// onExpire callback has not yet been delivered; protected by mu and drained
	// under expireMu so SnapshotStatus never tears status against audit count.
	pendingExpires []time.Time
	state          State
	// since is when the vault entered state, and cause the event that entered it.
	since          time.Time
	cause          Event
	upgradeVersion string
	check          []byte
	key            []byte // set only in Unlocked
	macKey         []byte // record MAC key, set only in Unlocked
	// sealKey and sealKeyPQ are the seal keys, derived from key at the unlock
	// and dropped with it (docs/formats.md, "Seal key"). Go's ecdh keys cannot
	// be zeroed in place; dropping the last reference is what it allows.
	sealKey          hpke.PrivateKey
	sealKeyPQ        hpke.PrivateKey
	expiresAt        time.Time
	expiresAtCont    time.Duration
	hasExpiresAtCont bool
	stopTimer        func() bool
	// onClose run each time a window closes, with mu held (OnClose).
	onClose []func()
}

// New returns a vault. A nil check means no setup yet (Uninitialized); otherwise
// the vault starts Locked, as after every process restart. onExpire, if non-nil,
// is called once per window that ends by expiry, outside the vault's lock.
func New(check []byte, clock Clock, onExpire func(expiresAt time.Time)) *Vault {
	v := &Vault{clock: clock, onExpire: onExpire, since: clock.Now(), cause: EventStart}
	if check != nil {
		v.state = Locked
		v.check = bytes.Clone(check)
	}
	return v
}

// NewForUpgrade is New for a planned restart announced by planned-restart.json
// (docs/design/upgrade-robustness.md §3.3, Q8). When check is non-nil the vault
// starts Locked with cause EventUpgrade and version; an uninitialized vault
// ignores the marker.
func NewForUpgrade(check []byte, clock Clock, onExpire func(expiresAt time.Time), version string) *Vault {
	v := New(check, clock, onExpire)
	if v.state == Locked {
		v.cause = EventUpgrade
		v.upgradeVersion = version
	}
	return v
}

// State returns the current state, applying an expiry that is due.
func (v *Vault) State() State {
	v.mu.Lock()
	expired := v.expireDueLocked()
	s := v.state
	v.mu.Unlock()
	v.notify(expired)
	return s
}

// Status returns the vault's state, since when, what entered it and the
// window's end, applying an expiry that is due.
func (v *Vault) Status() Status {
	v.mu.Lock()
	expired := v.expireDueLocked()
	s := v.statusLocked()
	v.mu.Unlock()
	v.notify(expired)
	return s
}

func (v *Vault) statusLocked() Status {
	s := Status{State: v.state, Since: v.since, Cause: v.cause}
	if v.state == Locked && v.cause == EventUpgrade {
		s.UpgradeVersion = v.upgradeVersion
	}
	if v.state == Unlocked {
		s.WindowEndsAt = v.expiresAt
	}
	return s
}

// SnapshotStatus drains any due or pending window expiry callbacks and then
// invokes capture with the vault's Status and the exact observation timestamp
// while holding expireMu and mu so no concurrent timer or lazy expiry can
// transition the vault or append a vault.expire audit record while capture
// reads companion state such as the audit record count. capture must not call
// back into Vault.
func (v *Vault) SnapshotStatus(capture func(Status, time.Time)) {
	v.expireMu.Lock()
	defer v.expireMu.Unlock()
	for {
		v.mu.Lock()
		now := v.clock.Now()
		contNow, hasCont := readContinuous(v.clock)
		v.expireDueAtLocked(now, contNow, hasCont)
		if len(v.pendingExpires) > 0 && v.onExpire != nil {
			ts := v.pendingExpires[0]
			v.pendingExpires = v.pendingExpires[1:]
			v.mu.Unlock()
			v.onExpire(ts)
			continue
		}
		s := v.statusLocked()
		capture(s, now)
		v.mu.Unlock()
		return
	}
}

// ExpiresAt returns when the open window ends; ok is false unless unlocked.
func (v *Vault) ExpiresAt() (expiresAt time.Time, ok bool) {
	v.mu.Lock()
	expired := v.expireDueLocked()
	expiresAt, ok = v.expiresAt, v.state == Unlocked
	v.mu.Unlock()
	v.notify(expired)
	return expiresAt, ok
}

// CheckWellFormed reports whether check has the shape of a vault check. Without
// the vault key the proxy process cannot tell more.
func CheckWellFormed(check []byte) error {
	if len(check) != nonceSize+len(checkText)+tagSize {
		return ErrMalformed
	}
	return nil
}

// Setup stores the vault check the browser sealed with a vault key the proxy process never sees.
func (v *Vault) Setup(check []byte) error {
	if err := CheckWellFormed(check); err != nil {
		return err
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	next, err := Transition(v.state, EventSetup)
	if err != nil {
		return err
	}
	v.check = bytes.Clone(check)
	v.setStateLocked(next, EventSetup, v.clock.Now())
	return nil
}

// Unlock opens a window of duration d with vaultKey, which must open the vault
// check. The vault keeps its own copy; the caller should clear vaultKey.
func (v *Vault) Unlock(vaultKey []byte, d time.Duration) error {
	if d <= 0 {
		return ErrBadDuration
	}
	v.mu.Lock()
	expired := v.expireDueLocked()
	defer v.notify(expired)
	defer v.mu.Unlock()
	next, err := Transition(v.state, EventUnlock)
	if err != nil {
		return err
	}
	if err := openVaultCheck(vaultKey, v.check); err != nil {
		return ErrWrongVaultKey
	}
	macKey, err := deriveRecordMACKey(vaultKey)
	if err != nil {
		return err
	}
	sealKey, err := DeriveSealKey(vaultKey)
	if err != nil {
		clear(macKey)
		return err
	}
	sealKeyPQ, err := DeriveSealKeyPQ(vaultKey)
	if err != nil {
		clear(macKey)
		return err
	}
	now := v.clock.Now()
	contNow, hasCont := readContinuous(v.clock)
	v.setStateLocked(next, EventUnlock, now)
	v.key = bytes.Clone(vaultKey)
	v.macKey = macKey
	v.sealKey = sealKey
	v.sealKeyPQ = sealKeyPQ
	v.expiresAt = now.Add(d)
	v.expiresAtCont, v.hasExpiresAtCont = addContinuous(contNow, d, hasCont)
	v.stopTimer = v.clock.AfterFunc(d, v.expireByTimer)
	return nil
}

// Extend sets the open window to end d from now, keeping the vault key, so
// requests in flight go on. A window whose end has passed is closed first, so
// it cannot be extended.
func (v *Vault) Extend(d time.Duration) error {
	if d <= 0 {
		return ErrBadDuration
	}
	v.mu.Lock()
	expired := v.expireDueLocked()
	defer v.notify(expired)
	defer v.mu.Unlock()
	next, err := Transition(v.state, EventExtend)
	if err != nil {
		return err
	}
	if v.stopTimer != nil {
		v.stopTimer()
	}
	now := v.clock.Now()
	contNow, hasCont := readContinuous(v.clock)
	v.setStateLocked(next, EventExtend, now)
	v.expiresAt = now.Add(d)
	v.expiresAtCont, v.hasExpiresAtCont = addContinuous(contNow, d, hasCont)
	v.stopTimer = v.clock.AfterFunc(d, v.expireByTimer)
	return nil
}

// Lock ends the open window now. e says who locks: EventLock for a passkey,
// EventLocalLock from the VM, EventErrorLock after a failed write.
func (v *Vault) Lock(e Event) error {
	if e != EventLock && e != EventLocalLock && e != EventErrorLock {
		return fmt.Errorf("%w: %s is not a lock", ErrIllegalTransition, e)
	}
	v.mu.Lock()
	expired := v.expireDueLocked()
	defer v.notify(expired)
	defer v.mu.Unlock()
	next, err := Transition(v.state, e)
	if err != nil {
		return err
	}
	v.closeWindowLocked(next, e, v.clock.Now())
	return nil
}

// CheckKey reports whether vaultKey opens the vault check, without changing state.
func (v *Vault) CheckKey(vaultKey []byte) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.state == Uninitialized {
		return fmt.Errorf("%w: check key in %s", ErrIllegalTransition, v.state)
	}
	if openVaultCheck(vaultKey, v.check) != nil {
		return ErrWrongVaultKey
	}
	return nil
}

// OpenCredential checks the record MAC over macMessage (docs/formats.md, "Record
// MAC"), then decrypts the credential ciphertext stored for credentialID. A
// record whose MAC fails is never opened. It returns ErrLocked unless a window
// is open. The caller should clear the secret after use.
func (v *Vault) OpenCredential(credentialID string, ciphertext, macMessage, mac []byte) ([]byte, error) {
	v.mu.Lock()
	expired := v.expireDueLocked()
	defer v.notify(expired)
	defer v.mu.Unlock()
	if v.state != Unlocked {
		return nil, ErrLocked
	}
	if !hmac.Equal(recordMAC(v.macKey, macMessage), mac) {
		return nil, ErrRecordMAC
	}
	return open(v.key, ciphertext, credentialAAD(credentialID))
}

// CheckCiphertext reports whether ciphertext opens for credentialID to a
// non-empty secret that check, when not nil, accepts, without returning the
// secret: check's error is returned as it is, and the secret is cleared after.
// It returns ErrLocked unless a window is open.
func (v *Vault) CheckCiphertext(credentialID string, ciphertext []byte, check func(secret []byte) error) error {
	secret, err := v.openUnverified(credentialID, ciphertext)
	if err != nil {
		return err
	}
	defer clear(secret)
	if len(secret) == 0 {
		return ErrEmptySecret
	}
	if check != nil {
		return check(secret)
	}
	return nil
}

// SealKey returns the P-256 seal key's public half, an uncompressed P-256
// point. It returns ErrLocked unless a window is open.
func (v *Vault) SealKey() ([]byte, error) {
	v.mu.Lock()
	expired := v.expireDueLocked()
	defer v.notify(expired)
	defer v.mu.Unlock()
	if v.state != Unlocked {
		return nil, ErrLocked
	}
	return v.sealKey.PublicKey().Bytes(), nil
}

// SealKeyPQ returns the MLKEM768-X25519 seal key's public half (1216 bytes).
// It returns ErrLocked unless a window is open.
func (v *Vault) SealKeyPQ() ([]byte, error) {
	v.mu.Lock()
	expired := v.expireDueLocked()
	defer v.notify(expired)
	defer v.mu.Unlock()
	if v.state != Unlocked {
		return nil, ErrLocked
	}
	return v.sealKeyPQ.PublicKey().Bytes(), nil
}

// DeriveSessionKey derives a 32-byte HKDF-SHA256 subkey from the vault key
// for info while a window is open, without exposing the vault key. Returns
// ErrLocked while locked.
func (v *Vault) DeriveSessionKey(info string) ([]byte, error) {
	v.mu.Lock()
	expired := v.expireDueLocked()
	defer v.notify(expired)
	defer v.mu.Unlock()
	if v.state != Unlocked {
		return nil, ErrLocked
	}
	return hkdf.Key(sha256.New, v.key, nil, info, KeySize)
}

// SealToSealKey seals secret to the current P-256 seal key for info while the
// vault is unlocked, so the proxy process can stage a credential offer without
// exposing the vault key. Returns ErrLocked while locked.
func (v *Vault) SealToSealKey(info, secret []byte) (enc, ciphertext []byte, err error) {
	pub, err := v.SealKey()
	if err != nil {
		return nil, nil, err
	}
	return SealToKey(pub, info, secret)
}

func (v *Vault) sealKeyForLocked(enc []byte) hpke.PrivateKey {
	if len(enc) == SealedPQEncSize {
		return v.sealKeyPQ
	}
	return v.sealKey
}

// Reseal opens enc ‖ ciphertext, sealed to a seal key for info, checks the
// secret (1 byte to 8 KiB, no U+0000, then check when not nil) and returns it
// sealed under the vault key for credentialID, as credential.put stores it.
// The plaintext never leaves the vault and is cleared after. It returns
// ErrLocked unless a window is open, ErrSealed for a secret that does not
// open or fails the bounds, and check's error as it is.
func (v *Vault) Reseal(info, enc, ciphertext []byte, credentialID string, check func(secret []byte) error) ([]byte, error) {
	v.mu.Lock()
	expired := v.expireDueLocked()
	defer v.notify(expired)
	defer v.mu.Unlock()
	if v.state != Unlocked {
		return nil, ErrLocked
	}
	secret, err := openSealed(v.sealKeyForLocked(enc), info, enc, ciphertext)
	if err != nil {
		return nil, err
	}
	defer clear(secret)
	if check != nil {
		if err := check(secret); err != nil {
			return nil, err
		}
	}
	return sealCredential(rand.Reader, v.key, credentialID, secret)
}

// OpenSealed opens a secret sealed to a seal key for info while the vault
// is unlocked, passes it to use outside the vault lock, and zeroes it before
// returning. It returns ErrLocked while locked or ErrSealed if it does not open.
func (v *Vault) OpenSealed(info, enc, ciphertext []byte, use func(secret []byte) error) error {
	v.mu.Lock()
	expired := v.expireDueLocked()
	var secret []byte
	var err error
	if v.state != Unlocked {
		err = ErrLocked
	} else {
		secret, err = openSealed(v.sealKeyForLocked(enc), info, enc, ciphertext)
	}
	v.mu.Unlock()
	v.notify(expired)
	if err != nil {
		return err
	}
	defer clear(secret)
	return use(secret)
}

// RecordMAC returns the record MAC of macMessage. It returns ErrLocked unless a
// window is open.
func (v *Vault) RecordMAC(macMessage []byte) ([]byte, error) {
	v.mu.Lock()
	expired := v.expireDueLocked()
	defer v.notify(expired)
	defer v.mu.Unlock()
	if v.state != Unlocked {
		return nil, ErrLocked
	}
	return recordMAC(v.macKey, macMessage), nil
}

// CheckRecordMAC reports whether mac is the record MAC of macMessage. It
// returns ErrLocked unless a window is open, since only the vault key can tell.
func (v *Vault) CheckRecordMAC(macMessage, mac []byte) error {
	want, err := v.RecordMAC(macMessage)
	if err != nil {
		return err
	}
	if !hmac.Equal(want, mac) {
		return ErrRecordMAC
	}
	return nil
}

// openUnverified decrypts a credential without a record MAC check. Only
// CheckCiphertext and tests use it.
func (v *Vault) openUnverified(credentialID string, ciphertext []byte) ([]byte, error) {
	v.mu.Lock()
	expired := v.expireDueLocked()
	defer v.notify(expired)
	defer v.mu.Unlock()
	if v.state != Unlocked {
		return nil, ErrLocked
	}
	return open(v.key, ciphertext, credentialAAD(credentialID))
}

func (v *Vault) expireByTimer() {
	v.mu.Lock()
	expired := v.expireDueLocked()
	v.mu.Unlock()
	v.notify(expired)
}

// expireDueLocked closes a window whose end has passed and returns its end time.
func (v *Vault) expireDueLocked() *time.Time {
	contNow, hasCont := readContinuous(v.clock)
	return v.expireDueAtLocked(v.clock.Now(), contNow, hasCont)
}

func (v *Vault) expireDueAtLocked(wallNow time.Time, contNow time.Duration, hasCont bool) *time.Time {
	if v.state != Unlocked {
		return nil
	}
	wallExpired := !wallNow.Before(v.expiresAt)
	contExpired := v.hasExpiresAtCont && hasCont && contNow >= v.expiresAtCont
	if !wallExpired && !contExpired {
		return nil
	}
	next, err := Transition(v.state, EventExpire)
	if err != nil {
		return nil
	}
	expiresAt := v.expiresAt
	v.closeWindowLocked(next, EventExpire, expiresAt)
	if v.onExpire != nil {
		v.pendingExpires = append(v.pendingExpires, expiresAt)
	}
	return &expiresAt
}

// setStateLocked moves the vault to next on e at time at. Since and the cause
// change only when the state does, so an extend leaves them. The caller holds mu.
func (v *Vault) setStateLocked(next State, e Event, at time.Time) {
	if next != v.state {
		v.since, v.cause = at, e
		if e != EventUpgrade {
			v.upgradeVersion = ""
		}
	}
	v.state = next
}

// OnClose registers f to run each time a window closes, at a lock or at an
// expiry, after the vault key is dropped. f runs with the vault's lock held, so
// it must not call the vault. The proxy process drops what it derived from
// secrets there, such as Google access tokens.
func (v *Vault) OnClose(f func()) {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.onClose = append(v.onClose, f)
}

func (v *Vault) closeWindowLocked(next State, e Event, at time.Time) {
	defer func() {
		for _, f := range v.onClose {
			f()
		}
	}()
	clear(v.key)
	clear(v.macKey)
	if v.sealKeyPQ != nil {
		if seed, err := v.sealKeyPQ.Bytes(); err == nil {
			clear(seed)
		}
	}
	v.key, v.macKey, v.sealKey, v.sealKeyPQ = nil, nil, nil, nil
	v.expiresAt = time.Time{}
	v.expiresAtCont, v.hasExpiresAtCont = 0, false
	if v.stopTimer != nil {
		v.stopTimer()
		v.stopTimer = nil
	}
	v.setStateLocked(next, e, at)
}

func (v *Vault) notify(expired *time.Time) {
	if expired == nil || v.onExpire == nil {
		return
	}
	v.expireMu.Lock()
	defer v.expireMu.Unlock()
	for {
		v.mu.Lock()
		if len(v.pendingExpires) == 0 {
			v.mu.Unlock()
			return
		}
		ts := v.pendingExpires[0]
		v.pendingExpires = v.pendingExpires[1:]
		v.mu.Unlock()
		v.onExpire(ts)
	}
}
