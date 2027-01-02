package vault

import (
	"bytes"
	"context"
	"errors"
	"math"
	"strings"
	"sync"
	"testing"
	"time"
)

type dualTimer struct {
	d       time.Duration
	f       func()
	stopped bool
}

type fakeDualClock struct {
	mu      sync.Mutex
	wallNow time.Time
	contNow time.Duration
	timers  []*dualTimer
}

func newFakeDualClock() *fakeDualClock {
	return &fakeDualClock{
		wallNow: time.Date(2026, 12, 31, 12, 0, 0, 0, time.UTC),
		contNow: 0, // intentionally exercises contNow starting at zero
	}
}

func (c *fakeDualClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.wallNow
}

func (c *fakeDualClock) ContinuousNow() time.Duration {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.contNow
}

func (c *fakeDualClock) AfterFunc(d time.Duration, f func()) func() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	t := &dualTimer{d: d, f: f}
	c.timers = append(c.timers, t)
	return func() bool {
		c.mu.Lock()
		defer c.mu.Unlock()
		if t.stopped {
			return false
		}
		t.stopped = true
		return true
	}
}

func (c *fakeDualClock) Jump(wallDelta, contDelta time.Duration) {
	c.mu.Lock()
	c.wallNow = c.wallNow.Add(wallDelta)
	c.contNow += contDelta
	c.mu.Unlock()
}

// FireAll runs every currently active scheduled timer slice once.
func (c *fakeDualClock) FireAll() int {
	c.mu.Lock()
	var due []*dualTimer
	for _, t := range c.timers {
		if !t.stopped {
			t.stopped = true
			due = append(due, t)
		}
	}
	c.mu.Unlock()
	for _, t := range due {
		t.f()
	}
	return len(due)
}

func (c *fakeDualClock) LastDuration() (time.Duration, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for i := len(c.timers) - 1; i >= 0; i-- {
		if !c.timers[i].stopped {
			return c.timers[i].d, true
		}
	}
	return 0, false
}

func TestSystemClockStripsMonotonicAndContinuousIsNonDecreasing(t *testing.T) {
	clk := SystemClock()
	now := clk.Now()
	if strings.Contains(now.String(), "m=") {
		t.Fatalf("SystemClock().Now() kept monotonic reading: %s", now.String())
	}
	cc, ok := clk.(ContinuousClock)
	if !ok {
		t.Fatalf("SystemClock() does not implement ContinuousClock")
	}
	prev := cc.ContinuousNow()
	if prev <= 0 {
		t.Fatalf("ContinuousNow() = %s, want > 0 on this platform", prev)
	}
	for i := range 20 {
		cur := cc.ContinuousNow()
		if cur < prev {
			t.Fatalf("sample %d regressed: %s < %s", i, cur, prev)
		}
		prev = cur
		time.Sleep(time.Millisecond)
	}
}

func TestSuspendSleepPastUnlockWindow(t *testing.T) {
	clk := newFakeDualClock()
	var closed, expired int
	v, key := setupVault(t, clk, func(time.Time) { expired++ })
	v.OnClose(func() { closed++ })
	ct, err := SealCredential(key, "cred-1", []byte("secret"))
	if err != nil {
		t.Fatal(err)
	}
	if err := v.Unlock(key, 15*time.Minute); err != nil {
		t.Fatal(err)
	}
	mac, err := v.RecordMAC([]byte("msg"))
	if err != nil {
		t.Fatal(err)
	}
	held := v.key

	// Simulate laptop sleep past the 15m unlock window, then timer slice wakes.
	clk.Jump(20*time.Minute, 20*time.Minute)
	if fired := clk.FireAll(); fired != 1 {
		t.Fatalf("expected 1 timer fired, got %d", fired)
	}
	if !bytes.Equal(held, make([]byte, KeySize)) {
		t.Fatal("vault key was not zeroed on wake expiry")
	}
	if closed != 1 || expired != 1 {
		t.Fatalf("closed=%d expired=%d, want 1, 1", closed, expired)
	}
	if _, err := v.OpenCredential("cred-1", ct, []byte("msg"), mac); !errors.Is(err, ErrLocked) {
		t.Fatalf("OpenCredential after wake = %v, want ErrLocked", err)
	}
	if err := v.CheckRecordMAC([]byte("msg"), mac); !errors.Is(err, ErrLocked) {
		t.Fatalf("CheckRecordMAC after wake = %v, want ErrLocked", err)
	}
	if got := v.State(); got != Locked {
		t.Fatalf("State() = %s, want Locked", got)
	}
	if s := v.Status(); s.State != Locked || s.LockedBy() != "window" {
		t.Fatalf("Status() = %+v, want Locked by window", s)
	}
}

func TestNoExtensionOnBackwardClockStep(t *testing.T) {
	cases := []struct {
		name  string
		probe func(*testing.T, *Vault, []byte, []byte)
	}{
		{"OpenCredential", func(t *testing.T, v *Vault, ct, mac []byte) {
			if _, err := v.OpenCredential("cred-1", ct, []byte("msg"), mac); !errors.Is(err, ErrLocked) {
				t.Fatalf("OpenCredential = %v, want ErrLocked", err)
			}
		}},
		{"State", func(t *testing.T, v *Vault, _, _ []byte) {
			if s := v.State(); s != Locked {
				t.Fatalf("State() = %s, want Locked", s)
			}
		}},
		{"Status", func(t *testing.T, v *Vault, _, _ []byte) {
			if s := v.Status(); s.State != Locked || s.LockedBy() != "window" {
				t.Fatalf("Status() = %+v, want Locked by window", s)
			}
		}},
		{"SnapshotStatus", func(t *testing.T, v *Vault, _, _ []byte) {
			var snap Status
			v.SnapshotStatus(func(s Status, _ time.Time) { snap = s })
			if snap.State != Locked || snap.LockedBy() != "window" {
				t.Fatalf("SnapshotStatus = %+v, want Locked by window", snap)
			}
		}},
		{"CheckRecordMAC", func(t *testing.T, v *Vault, _, mac []byte) {
			if err := v.CheckRecordMAC([]byte("msg"), mac); !errors.Is(err, ErrLocked) {
				t.Fatalf("CheckRecordMAC = %v, want ErrLocked", err)
			}
		}},
		{"TimerWake", func(t *testing.T, v *Vault, _, _ []byte) {
			// Exercised by firing the timer before probe in the loop below.
			if s := v.State(); s != Locked {
				t.Fatalf("State() = %s, want Locked", s)
			}
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			clk := newFakeDualClock()
			var closed, expired int
			v, key := setupVault(t, clk, func(time.Time) { expired++ })
			v.OnClose(func() { closed++ })
			ct, err := SealCredential(key, "cred-1", []byte("secret"))
			if err != nil {
				t.Fatal(err)
			}
			if err := v.Unlock(key, 15*time.Minute); err != nil {
				t.Fatal(err)
			}
			mac, err := v.RecordMAC([]byte("msg"))
			if err != nil {
				t.Fatal(err)
			}

			// Wall steps backward 30m (NTP), while continuous time advances 20m past the 15m window.
			clk.Jump(-30*time.Minute, 20*time.Minute)
			if tc.name == "TimerWake" {
				clk.FireAll()
			}
			tc.probe(t, v, ct, mac)
			if closed != 1 || expired != 1 {
				t.Fatalf("closed=%d expired=%d, want 1, 1", closed, expired)
			}
		})
	}
}

func TestForwardWallStepFailsClosedEarly(t *testing.T) {
	clk := newFakeDualClock()
	var closed, expired int
	v, key := setupVault(t, clk, func(time.Time) { expired++ })
	v.OnClose(func() { closed++ })
	ct, err := SealCredential(key, "cred-1", []byte("secret"))
	if err != nil {
		t.Fatal(err)
	}
	if err := v.Unlock(key, 15*time.Minute); err != nil {
		t.Fatal(err)
	}
	wantEnd := clk.Now().Add(15 * time.Minute)
	mac, err := v.RecordMAC([]byte("msg"))
	if err != nil {
		t.Fatal(err)
	}

	// Wall steps forward 20m past displayed WindowEndsAt while continuous only moved 1s.
	clk.Jump(20*time.Minute, time.Second)
	if _, err := v.OpenCredential("cred-1", ct, []byte("msg"), mac); !errors.Is(err, ErrLocked) {
		t.Fatalf("OpenCredential after forward wall step = %v, want ErrLocked", err)
	}
	if s := v.Status(); s.State != Locked || s.LockedBy() != "window" || !s.Since.Equal(wantEnd) {
		t.Fatalf("Status = %+v, want Locked by window at %s", s, wantEnd)
	}
	if closed != 1 || expired != 1 {
		t.Fatalf("closed=%d expired=%d, want 1, 1", closed, expired)
	}
}

func TestExtendUpdatesBothDeadlines(t *testing.T) {
	clk := newFakeDualClock()
	var closed int
	v, key := setupVault(t, clk, nil)
	v.OnClose(func() { closed++ })
	if err := v.Unlock(key, 10*time.Minute); err != nil {
		t.Fatal(err)
	}
	clk.Jump(5*time.Minute, 5*time.Minute)
	if err := v.Extend(20 * time.Minute); err != nil {
		t.Fatal(err)
	}
	// Past original 10m deadline but within extended 20m window.
	clk.Jump(10*time.Minute, 10*time.Minute)
	if v.State() != Unlocked {
		t.Fatalf("expected Unlocked after Extend")
	}
	// Backward wall step + continuous past new 20m window (5m + 10m + 11m = 26m > 25m).
	clk.Jump(-time.Hour, 11*time.Minute)
	if v.State() != Locked || closed != 1 {
		t.Fatalf("expected Locked after extended continuous deadline, state=%s closed=%d", v.State(), closed)
	}
}

func TestAfterFuncBoundedReactsToDualClockJump(t *testing.T) {
	clk := newFakeDualClock()
	fired := make(chan struct{}, 1)
	stop := afterFuncBounded(clk, 15*time.Minute, 5*time.Millisecond, func() {
		fired <- struct{}{}
	})
	defer stop()

	// Jump continuous past deadline while wall jumps backward.
	clk.Jump(-30*time.Minute, 20*time.Minute)
	select {
	case <-fired:
	case <-time.After(time.Second):
		t.Fatal("bounded-slice timer did not fire promptly after continuous deadline passed")
	}

	// Verify stop cancels before firing.
	clk2 := newFakeDualClock()
	fired2 := make(chan struct{}, 1)
	stop2 := afterFuncBounded(clk2, 15*time.Minute, 5*time.Millisecond, func() {
		fired2 <- struct{}{}
	})
	if !stop2() {
		t.Fatal("expected stop2() to return true")
	}
	if stop2() {
		t.Fatal("expected second stop2() to return false")
	}
	clk2.Jump(20*time.Minute, 20*time.Minute)
	select {
	case <-fired2:
		t.Fatal("stopped timer fired")
	case <-time.After(25 * time.Millisecond):
	}
}

func TestWithSuspendTimeoutAcrossSleepAndClockFaults(t *testing.T) {
	cases := []struct {
		name      string
		wallDelta time.Duration
		contDelta time.Duration
		wantDone  bool
	}{
		{"sleep past timeout", 20 * time.Minute, 20 * time.Minute, true},
		{"backward wall step with continuous past timeout", -30 * time.Minute, 20 * time.Minute, true},
		{"forward wall step before continuous timeout", 20 * time.Minute, time.Second, true},
		{"still within both deadlines", 2 * time.Minute, 2 * time.Minute, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			clk := newFakeDualClock()
			ctx, cancel := withSuspendTimeout(t.Context(), clk, 15*time.Minute, 10*time.Second)
			defer cancel()

			slice, ok := clk.LastDuration()
			if !ok || slice != 10*time.Second {
				t.Fatalf("initial wake slice = %s (ok=%v), want 10s", slice, ok)
			}

			clk.Jump(tc.wallDelta, tc.contDelta)
			clk.FireAll()

			if tc.wantDone {
				if ctx.Err() != context.DeadlineExceeded {
					t.Fatalf("ctx.Err() = %v, want context.DeadlineExceeded", ctx.Err())
				}
			} else {
				if ctx.Err() != nil {
					t.Fatalf("ctx.Err() = %v, want nil", ctx.Err())
				}
				// Next slice must remain bounded.
				nextSlice, ok := clk.LastDuration()
				if !ok || nextSlice != 10*time.Second {
					t.Fatalf("next wake slice = %s (ok=%v), want 10s", nextSlice, ok)
				}
			}
		})
	}
}

func TestWithSuspendTimeoutRealClockAndCancel(t *testing.T) {
	ctx, cancel := WithSuspendTimeout(t.Context(), SystemClock(), 20*time.Millisecond)
	defer cancel()
	select {
	case <-ctx.Done():
		if !errors.Is(ctx.Err(), context.DeadlineExceeded) {
			t.Fatalf("ctx.Err() = %v, want DeadlineExceeded", ctx.Err())
		}
	case <-time.After(time.Second):
		t.Fatal("WithSuspendTimeout did not expire")
	}

	// Zero duration expires immediately.
	zeroCtx, zeroCancel := WithSuspendTimeout(t.Context(), SystemClock(), 0)
	defer zeroCancel()
	if !errors.Is(zeroCtx.Err(), context.DeadlineExceeded) {
		t.Fatalf("zero duration Err() = %v, want DeadlineExceeded", zeroCtx.Err())
	}

	// Explicit cancel yields context.Canceled.
	cancelCtx, doCancel := WithSuspendTimeout(t.Context(), SystemClock(), time.Minute)
	doCancel()
	if !errors.Is(cancelCtx.Err(), context.Canceled) {
		t.Fatalf("canceled Err() = %v, want Canceled", cancelCtx.Err())
	}

	// Parent cancellation stops timer and propagates parent error.
	parent, cancelParent := context.WithCancel(t.Context())
	clk := newFakeDualClock()
	child, cancelChild := withSuspendTimeout(parent, clk, time.Hour, 10*time.Second)
	defer cancelChild()
	cancelParent()
	if !errors.Is(child.Err(), context.Canceled) {
		t.Fatalf("child Err() = %v, want Canceled", child.Err())
	}
}

func TestAddContinuousOverflowGuard(t *testing.T) {
	if _, ok := addContinuous(math.MaxInt64-5, 10, true); ok {
		t.Fatal("expected overflow to return ok=false")
	}
	if _, ok := addContinuous(10, -1, true); ok {
		t.Fatal("expected negative duration to return ok=false")
	}
	if got, ok := addContinuous(10, 5, true); !ok || got != 15 {
		t.Fatalf("got (%v, %v), want (15, true)", got, ok)
	}
}

func TestWithSuspendTimeoutErrImmutabilityAndRace(t *testing.T) {
	// Timeout wins: subsequent cancel() must not flip Err() from DeadlineExceeded.
	clk := newFakeDualClock()
	ctx, cancel := withSuspendTimeout(t.Context(), clk, 15*time.Minute, 10*time.Second)
	if ctx.Err() != nil {
		t.Fatalf("Err() before close = %v, want nil", ctx.Err())
	}
	clk.Jump(20*time.Minute, 20*time.Minute)
	clk.FireAll()
	if ctx.Err() != context.DeadlineExceeded {
		t.Fatalf("Err() after timeout = %v, want DeadlineExceeded", ctx.Err())
	}
	cancel()
	if ctx.Err() != context.DeadlineExceeded {
		t.Fatalf("Err() after cancel following timeout = %v, want DeadlineExceeded", ctx.Err())
	}

	// Already-canceled parent with d == 0 preserves parent error.
	canceledParent, cpCancel := context.WithCancel(t.Context())
	cpCancel()
	zeroAfterParent, zapCancel := WithSuspendTimeout(canceledParent, SystemClock(), 0)
	defer zapCancel()
	if zeroAfterParent.Err() != context.Canceled {
		t.Fatalf("zero duration with canceled parent Err() = %v, want Canceled", zeroAfterParent.Err())
	}

	// Concurrent parent cancel vs timer expiry: Err() is nil until Done closes
	// and never changes once observed non-nil.
	for range 200 {
		parent, cancelParent := context.WithCancel(t.Context())
		c := newFakeDualClock()
		child, cancelChild := withSuspendTimeout(parent, c, 15*time.Minute, 10*time.Second)

		start := make(chan struct{})
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			<-start
			cancelParent()
		}()
		go func() {
			defer wg.Done()
			<-start
			c.Jump(20*time.Minute, 20*time.Minute)
			c.FireAll()
		}()
		close(start)

		// Poll until Done closes: Err() must never be non-nil while Done is open.
		for {
			select {
			case <-child.Done():
				goto done
			default:
				if err := child.Err(); err != nil {
					select {
					case <-child.Done():
						goto done
					default:
						t.Fatalf("Err() = %v while Done() still open", err)
					}
				}
			}
		}
	done:
		first := child.Err()
		if first != context.Canceled && first != context.DeadlineExceeded {
			t.Fatalf("unexpected terminal Err() = %v", first)
		}
		wg.Wait()
		cancelChild()
		for range 5 {
			if got := child.Err(); got != first {
				t.Fatalf("Err() flipped from %v to %v", first, got)
			}
		}
	}
}
