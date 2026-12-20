package vault

import (
	"bytes"
	"errors"
	"sync"
	"testing"
	"time"
)

type fakeTimer struct {
	at      time.Time
	f       func()
	stopped bool
}

type fakeClock struct {
	mu     sync.Mutex
	now    time.Time
	timers []*fakeTimer
}

func newFakeClock() *fakeClock {
	return &fakeClock{now: time.Date(2026, 10, 23, 12, 0, 0, 0, time.UTC)}
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) AfterFunc(d time.Duration, f func()) func() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	t := &fakeTimer{at: c.now.Add(d), f: f}
	c.timers = append(c.timers, t)
	return func() bool {
		c.mu.Lock()
		defer c.mu.Unlock()
		was := !t.stopped
		t.stopped = true
		return was
	}
}

// Advance moves time forward without firing timers.
func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	c.mu.Unlock()
}

// Fire runs every timer that is due and not stopped.
func (c *fakeClock) Fire() {
	c.mu.Lock()
	var due []func()
	for _, t := range c.timers {
		if !t.stopped && !c.now.Before(t.at) {
			t.stopped = true
			due = append(due, t.f)
		}
	}
	c.mu.Unlock()
	for _, f := range due {
		f()
	}
}

func testKey() []byte {
	return bytes.Repeat([]byte{0x42}, KeySize)
}

func setupVault(t *testing.T, clock Clock, onExpire func(time.Time)) (*Vault, []byte) {
	t.Helper()
	key := testKey()
	check, err := SealVaultCheck(key)
	if err != nil {
		t.Fatal(err)
	}
	v := New(nil, clock, onExpire)
	if err := v.Setup(check); err != nil {
		t.Fatal(err)
	}
	return v, key
}

func TestTransitionTable(t *testing.T) {
	legal := map[[2]uint8]State{
		{uint8(Uninitialized), uint8(EventSetup)}: Locked,
		{uint8(Locked), uint8(EventUnlock)}:       Unlocked,
		{uint8(Unlocked), uint8(EventLock)}:       Locked,
		{uint8(Unlocked), uint8(EventLocalLock)}:  Locked,
		{uint8(Unlocked), uint8(EventErrorLock)}:  Locked,
		{uint8(Unlocked), uint8(EventExpire)}:     Locked,
		{uint8(Unlocked), uint8(EventExtend)}:     Unlocked,
	}
	for _, s := range []State{Uninitialized, Locked, Unlocked, State(9)} {
		for _, e := range []Event{EventSetup, EventUnlock, EventLock, EventExpire, EventExtend, EventLocalLock, EventErrorLock, EventStart, Event(9)} {
			got, err := Transition(s, e)
			want, ok := legal[[2]uint8{uint8(s), uint8(e)}]
			switch {
			case ok && (err != nil || got != want):
				t.Errorf("%s in %s: got %s, %v; want %s", e, s, got, err, want)
			case !ok && !errors.Is(err, ErrIllegalTransition):
				t.Errorf("%s in %s: accepted, want ErrIllegalTransition", e, s)
			case !ok && got != s:
				t.Errorf("%s in %s: rejected but state changed to %s", e, s, got)
			}
		}
	}
}

func TestIllegalVaultOperations(t *testing.T) {
	clock := newFakeClock()
	key := testKey()
	check, _ := SealVaultCheck(key)

	// Uninitialized: unlock, extend, lock and open are illegal.
	v := New(nil, clock, nil)
	if err := v.Unlock(key, time.Hour); !errors.Is(err, ErrIllegalTransition) {
		t.Errorf("unlock uninitialized: %v", err)
	}
	if err := v.Extend(time.Hour); !errors.Is(err, ErrIllegalTransition) {
		t.Errorf("extend uninitialized: %v", err)
	}
	if err := v.Lock(EventLock); !errors.Is(err, ErrIllegalTransition) {
		t.Errorf("lock uninitialized: %v", err)
	}
	if _, err := v.openUnverified("x", nil); !errors.Is(err, ErrLocked) {
		t.Errorf("open uninitialized: %v", err)
	}

	// Locked: setup, extend and lock are illegal.
	v = New(check, clock, nil)
	if v.State() != Locked {
		t.Fatalf("restart state = %s, want locked", v.State())
	}
	if err := v.Setup(check); !errors.Is(err, ErrIllegalTransition) {
		t.Errorf("setup locked: %v", err)
	}
	if err := v.Extend(time.Hour); !errors.Is(err, ErrIllegalTransition) {
		t.Errorf("extend locked: %v", err)
	}
	if err := v.Lock(EventLock); !errors.Is(err, ErrIllegalTransition) {
		t.Errorf("lock locked: %v", err)
	}

	// Unlocked: setup and a second unlock are illegal; Extend sets a new end.
	if err := v.Unlock(key, time.Hour); err != nil {
		t.Fatal(err)
	}
	if err := v.Setup(check); !errors.Is(err, ErrIllegalTransition) {
		t.Errorf("setup unlocked: %v", err)
	}
	if err := v.Unlock(key, 2*time.Hour); !errors.Is(err, ErrIllegalTransition) {
		t.Errorf("unlock unlocked: %v", err)
	}
	if at, _ := v.ExpiresAt(); !at.Equal(clock.Now().Add(time.Hour)) {
		t.Errorf("rejected unlock changed the window end to %s", at)
	}
}

// TestExtend: an extension sets the window's end d from now and keeps the
// vault key; the old end's timer no longer closes it, the new one does. A
// window whose end has passed is closed, not extended.
func TestExtend(t *testing.T) {
	clock := newFakeClock()
	var expired []time.Time
	v, key := setupVault(t, clock, func(at time.Time) { expired = append(expired, at) })
	ct, err := SealCredential(key, "github-main", []byte("ghp_secret"))
	if err != nil {
		t.Fatal(err)
	}
	if err := v.Unlock(key, time.Hour); err != nil {
		t.Fatal(err)
	}
	for _, d := range []time.Duration{0, -time.Second} {
		if err := v.Extend(d); !errors.Is(err, ErrBadDuration) {
			t.Errorf("extend by %s: %v, want ErrBadDuration", d, err)
		}
	}
	clock.Advance(45 * time.Minute)
	if err := v.Extend(2 * time.Hour); err != nil {
		t.Fatal(err)
	}
	newEnd := clock.Now().Add(2 * time.Hour)
	if at, ok := v.ExpiresAt(); !ok || !at.Equal(newEnd) {
		t.Fatalf("window end after extend = %s, %t; want %s", at, ok, newEnd)
	}
	clock.Advance(30 * time.Minute) // past the old end
	clock.Fire()
	if got, err := v.openUnverified("github-main", ct); v.State() != Unlocked || err != nil || string(got) != "ghp_secret" {
		t.Fatalf("after the old end: %s, %q, %v", v.State(), got, err)
	}
	clock.Advance(90 * time.Minute)
	clock.Fire()
	if v.State() != Locked || len(expired) != 1 || !expired[0].Equal(newEnd) {
		t.Fatalf("after the new end: %s, expiries %v; want locked at %s", v.State(), expired, newEnd)
	}

	// A window whose end passed before any timer fired expires, and is not extended.
	if err := v.Unlock(key, time.Hour); err != nil {
		t.Fatal(err)
	}
	clock.Advance(time.Hour)
	if err := v.Extend(time.Hour); !errors.Is(err, ErrIllegalTransition) {
		t.Fatalf("extend a window past its end: %v, want ErrIllegalTransition", err)
	}
	if v.State() != Locked || len(expired) != 2 || v.key != nil {
		t.Fatalf("after extending a window past its end: %s, expiries %v", v.State(), expired)
	}
}

func TestUnlockOpenLock(t *testing.T) {
	clock := newFakeClock()
	v, key := setupVault(t, clock, nil)
	ct, err := SealCredential(key, "github-main", []byte("ghp_secret"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := v.openUnverified("github-main", ct); !errors.Is(err, ErrLocked) {
		t.Fatalf("open while locked: %v, want ErrLocked", err)
	}
	if err := v.Unlock(key, time.Hour); err != nil {
		t.Fatal(err)
	}
	clear(key) // the vault keeps its own copy
	got, err := v.openUnverified("github-main", ct)
	if err != nil || string(got) != "ghp_secret" {
		t.Fatalf("open = %q, %v", got, err)
	}
	if _, err := v.openUnverified("github-other", ct); !errors.Is(err, ErrDoesNotOpen) {
		t.Errorf("open under another credential id: %v, want ErrDoesNotOpen", err)
	}
	held := v.key
	if err := v.Lock(EventLock); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(held, make([]byte, KeySize)) || v.key != nil {
		t.Error("lock did not zero the vault key")
	}
	if _, err := v.openUnverified("github-main", ct); !errors.Is(err, ErrLocked) {
		t.Errorf("open after lock: %v, want ErrLocked", err)
	}
}

func TestUnlockRejects(t *testing.T) {
	clock := newFakeClock()
	v, key := setupVault(t, clock, nil)
	wrong := bytes.Repeat([]byte{0x43}, KeySize)
	for name, k := range map[string][]byte{"wrong key": wrong, "short key": key[:16], "nil key": nil} {
		if err := v.Unlock(k, time.Hour); !errors.Is(err, ErrWrongVaultKey) {
			t.Errorf("%s: %v, want ErrWrongVaultKey", name, err)
		}
	}
	for _, d := range []time.Duration{0, -time.Second} {
		if err := v.Unlock(key, d); !errors.Is(err, ErrBadDuration) {
			t.Errorf("duration %s: %v, want ErrBadDuration", d, err)
		}
	}
	if v.State() != Locked {
		t.Errorf("state after rejected unlocks = %s", v.State())
	}
}

func TestSetupRejectsMalformedCheck(t *testing.T) {
	v := New(nil, newFakeClock(), nil)
	if err := v.Setup([]byte("short")); !errors.Is(err, ErrMalformed) {
		t.Errorf("setup short check: %v", err)
	}
	if v.State() != Uninitialized {
		t.Errorf("state = %s", v.State())
	}
}

func TestExpiryLazy(t *testing.T) {
	clock := newFakeClock()
	var expired []time.Time
	v, key := setupVault(t, clock, func(at time.Time) { expired = append(expired, at) })
	ct, _ := SealCredential(key, "c", []byte("s"))
	if err := v.Unlock(key, time.Minute); err != nil {
		t.Fatal(err)
	}
	end := clock.Now().Add(time.Minute)
	held := v.key
	clock.Advance(time.Minute - time.Nanosecond)
	if _, err := v.openUnverified("c", ct); err != nil {
		t.Fatalf("open just before expiry: %v", err)
	}
	clock.Advance(time.Nanosecond)
	if _, err := v.openUnverified("c", ct); !errors.Is(err, ErrLocked) {
		t.Fatalf("open at expiry: %v, want ErrLocked", err)
	}
	if !bytes.Equal(held, make([]byte, KeySize)) {
		t.Error("expiry did not zero the vault key")
	}
	if v.State() != Locked {
		t.Errorf("state = %s", v.State())
	}
	if len(expired) != 1 || !expired[0].Equal(end) {
		t.Errorf("onExpire calls = %v, want one at %s", expired, end)
	}
	clock.Fire() // the stopped timer must not report a second expiry
	if len(expired) != 1 {
		t.Errorf("onExpire called %d times", len(expired))
	}
}

func TestExpiryByTimer(t *testing.T) {
	clock := newFakeClock()
	var expired int
	v, key := setupVault(t, clock, func(time.Time) { expired++ })
	if err := v.Unlock(key, time.Minute); err != nil {
		t.Fatal(err)
	}
	held := v.key
	clock.Advance(time.Minute)
	clock.Fire()
	if !bytes.Equal(held, make([]byte, KeySize)) {
		t.Error("timer expiry did not zero the vault key")
	}
	if expired != 1 {
		t.Errorf("onExpire called %d times", expired)
	}
	// A new window after expiry is legal and gets its own timer.
	if err := v.Unlock(key, time.Hour); err != nil {
		t.Fatal(err)
	}
	if v.State() != Unlocked {
		t.Errorf("state = %s", v.State())
	}
}

func TestLockStopsTimer(t *testing.T) {
	clock := newFakeClock()
	var expired int
	v, key := setupVault(t, clock, func(time.Time) { expired++ })
	_ = v.Unlock(key, time.Minute)
	_ = v.Lock(EventLock)
	_ = v.Unlock(key, time.Hour)
	clock.Advance(time.Minute)
	clock.Fire()
	if v.State() != Unlocked || expired != 0 {
		t.Errorf("the first window's timer ended the second window: state %s, expiries %d", v.State(), expired)
	}
}

func TestUnlockAfterDueExpiryReportsIt(t *testing.T) {
	clock := newFakeClock()
	var expired int
	v, key := setupVault(t, clock, func(time.Time) { expired++ })
	_ = v.Unlock(key, time.Minute)
	clock.Advance(time.Hour)
	if err := v.Unlock(key, time.Minute); err != nil {
		t.Fatalf("unlock after an unnoticed expiry: %v", err)
	}
	if expired != 1 {
		t.Errorf("onExpire called %d times", expired)
	}
}

func TestKEKWrap(t *testing.T) {
	prf := bytes.Repeat([]byte{7}, KeySize)
	kek, err := DeriveKEK(prf)
	if err != nil {
		t.Fatal(err)
	}
	key := testKey()
	wrapped, err := WrapVaultKey(kek, key)
	if err != nil {
		t.Fatal(err)
	}
	got, err := UnwrapVaultKey(kek, wrapped)
	if err != nil || !bytes.Equal(got, key) {
		t.Fatalf("unwrap = %x, %v", got, err)
	}
	otherKEK, _ := DeriveKEK(bytes.Repeat([]byte{8}, KeySize))
	if _, err := UnwrapVaultKey(otherKEK, wrapped); !errors.Is(err, ErrDoesNotOpen) {
		t.Errorf("unwrap with another KEK: %v", err)
	}
	wrapped[len(wrapped)-1] ^= 1
	if _, err := UnwrapVaultKey(kek, wrapped); !errors.Is(err, ErrDoesNotOpen) {
		t.Errorf("unwrap tampered: %v", err)
	}
	if _, err := DeriveKEK(prf[:31]); !errors.Is(err, ErrKeySize) {
		t.Errorf("short PRF output: %v", err)
	}
	if _, err := WrapVaultKey(kek, key[:31]); !errors.Is(err, ErrKeySize) {
		t.Errorf("short vault key: %v", err)
	}
}

func TestCiphertextIsDomainSeparated(t *testing.T) {
	key := testKey()
	check, _ := SealVaultCheck(key)
	// A vault check is not a credential, and a wrapped key is not a vault check.
	if _, err := open(key, check, credentialAAD("")); !errors.Is(err, ErrDoesNotOpen) {
		t.Errorf("vault check opened as credential: %v", err)
	}
	wrapped, _ := WrapVaultKey(key, key)
	if err := openVaultCheck(key, wrapped); !errors.Is(err, ErrDoesNotOpen) {
		t.Errorf("wrapped key opened as vault check: %v", err)
	}
}

func TestRecordMACAndChecks(t *testing.T) {
	clock := newFakeClock()
	v, key := setupVault(t, clock, nil)
	if err := v.CheckKey(key); err != nil {
		t.Fatalf("CheckKey(right) = %v", err)
	}
	if err := v.CheckKey(bytes.Repeat([]byte{1}, KeySize)); !errors.Is(err, ErrWrongVaultKey) {
		t.Fatalf("CheckKey(wrong) = %v", err)
	}
	if v.State() != Locked {
		t.Fatal("CheckKey changed state")
	}
	ct, _ := SealCredential(key, "c", []byte("s"))
	empty, _ := SealCredential(key, "c", nil)
	if _, err := v.RecordMAC([]byte("m")); !errors.Is(err, ErrLocked) {
		t.Fatalf("RecordMAC locked = %v", err)
	}
	if err := v.CheckCiphertext("c", ct, nil); !errors.Is(err, ErrLocked) {
		t.Fatalf("CheckCiphertext locked = %v", err)
	}
	if err := v.Unlock(key, time.Hour); err != nil {
		t.Fatal(err)
	}
	if err := v.CheckCiphertext("c", ct, nil); err != nil {
		t.Fatal(err)
	}
	if err := v.CheckCiphertext("d", ct, nil); !errors.Is(err, ErrDoesNotOpen) {
		t.Fatalf("CheckCiphertext wrong id = %v", err)
	}
	if err := v.CheckCiphertext("c", empty, nil); !errors.Is(err, ErrEmptySecret) {
		t.Fatalf("CheckCiphertext empty = %v", err)
	}
	var seen []byte
	errShape := errors.New("shape")
	if err := v.CheckCiphertext("c", ct, func(s []byte) error { seen = s; return errShape }); err != errShape {
		t.Fatalf("CheckCiphertext check = %v, want the check's error", err)
	}
	if string(seen) != "\x00" {
		t.Fatalf("the secret the check saw is %q after the call, want it cleared", seen)
	}
	mac, err := v.RecordMAC([]byte("m"))
	if err != nil {
		t.Fatal(err)
	}
	if err := v.CheckRecordMAC([]byte("m"), mac); err != nil {
		t.Fatal(err)
	}
	if err := v.CheckRecordMAC([]byte("n"), mac); !errors.Is(err, ErrRecordMAC) {
		t.Fatalf("CheckRecordMAC other = %v", err)
	}
	if got, err := v.OpenCredential("c", ct, []byte("m"), mac); err != nil || string(got) != "s" {
		t.Fatalf("OpenCredential = %q, %v", got, err)
	}
	if _, err := v.OpenCredential("c", ct, []byte("n"), mac); !errors.Is(err, ErrRecordMAC) {
		t.Fatalf("OpenCredential bad MAC = %v", err)
	}
	// The MAC key is derived from the vault key, so it is the same after re-unlock.
	_ = v.Lock(EventLock)
	_ = v.Unlock(key, time.Hour)
	if err := v.CheckRecordMAC([]byte("m"), mac); err != nil {
		t.Fatalf("MAC after re-unlock = %v", err)
	}
}

// The vault state read's members: since moves when the state does, the lock
// reason names each event that locks, and an extend moves only the window's end.
func TestStatus(t *testing.T) {
	clock := newFakeClock()
	start := clock.Now()
	want := func(t *testing.T, v *Vault, state State, since time.Time, lockedBy string, windowEndsAt time.Time) {
		t.Helper()
		s := v.Status()
		if s.State != state || !s.Since.Equal(since) || s.LockedBy() != lockedBy || !s.WindowEndsAt.Equal(windowEndsAt) {
			t.Fatalf("status = %s since %s, locked by %q, window ends %s; want %s since %s, locked by %q, window ends %s",
				s.State, s.Since, s.LockedBy(), s.WindowEndsAt, state, since, lockedBy, windowEndsAt)
		}
	}
	key := testKey()
	check, err := SealVaultCheck(key)
	if err != nil {
		t.Fatal(err)
	}

	v := New(nil, clock, nil)
	want(t, v, Uninitialized, start, "", time.Time{})
	clock.Advance(time.Minute)
	if err := v.Setup(check); err != nil {
		t.Fatal(err)
	}
	want(t, v, Locked, start.Add(time.Minute), "setup", time.Time{})

	v = New(check, clock, nil)
	want(t, v, Locked, start.Add(time.Minute), "start", time.Time{})

	clock.Advance(time.Minute)
	unlockedAt := clock.Now()
	if err := v.Unlock(key, time.Hour); err != nil {
		t.Fatal(err)
	}
	want(t, v, Unlocked, unlockedAt, "", unlockedAt.Add(time.Hour))
	clock.Advance(10 * time.Minute)
	if err := v.Extend(2 * time.Hour); err != nil {
		t.Fatal(err)
	}
	want(t, v, Unlocked, unlockedAt, "", clock.Now().Add(2*time.Hour))

	for _, c := range []struct {
		event    Event
		lockedBy string
	}{{EventLock, "passkey"}, {EventLocalLock, "local"}, {EventErrorLock, "error"}} {
		clock.Advance(time.Minute)
		if err := v.Lock(c.event); err != nil {
			t.Fatal(err)
		}
		want(t, v, Locked, clock.Now(), c.lockedBy, time.Time{})
		if err := v.Lock(c.event); !errors.Is(err, ErrIllegalTransition) {
			t.Fatalf("%s while locked: %v", c.event, err)
		}
		want(t, v, Locked, clock.Now(), c.lockedBy, time.Time{})
		if err := v.Unlock(key, time.Hour); err != nil {
			t.Fatal(err)
		}
	}

	// The window's end locks at that end, whether its timer fires or a read
	// finds it past.
	end := clock.Now().Add(time.Hour)
	clock.Advance(90 * time.Minute)
	want(t, v, Locked, end, "window", time.Time{})
	if err := v.Unlock(key, time.Hour); err != nil {
		t.Fatal(err)
	}
	end = clock.Now().Add(time.Hour)
	clock.Advance(time.Hour)
	clock.Fire()
	want(t, v, Locked, end, "window", time.Time{})

	// Only the three lock events lock; the others leave the window open.
	if err := v.Unlock(key, time.Hour); err != nil {
		t.Fatal(err)
	}
	for _, e := range []Event{EventExpire, EventExtend, EventStart, EventSetup, EventUnlock, Event(9)} {
		if err := v.Lock(e); !errors.Is(err, ErrIllegalTransition) {
			t.Errorf("Lock(%s) = %v, want ErrIllegalTransition", e, err)
		}
	}
	if v.State() != Unlocked {
		t.Fatalf("a refused Lock changed the state to %s", v.State())
	}
}
