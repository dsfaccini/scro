package vault

import (
	"context"
	"errors"
	"math"
	"sync"
	"time"
)

var errSuspendDeadline = errors.New("suspend deadline exceeded")

// DefaultWakeSlice bounds how long systemClock.AfterFunc and WithSuspendTimeout
// sleep between deadline re-checks so an elapsed deadline fires promptly after
// laptop wake even with zero traffic.
const DefaultWakeSlice = 10 * time.Second

// ContinuousClock is an optional extension of Clock whose ContinuousNow reading
// advances monotonically across OS suspend and is immune to NTP wall steps.
type ContinuousClock interface {
	Clock
	ContinuousNow() time.Duration
}

// ContinuousNow returns clk's suspend-aware monotonic reading when available.
// A nil clk returns (0, false). For systemClock it honors OS availability so an
// unavailable continuous clock never yields a bogus zero deadline.
func ContinuousNow(clk Clock) (time.Duration, bool) {
	if clk == nil {
		return 0, false
	}
	return readContinuous(clk)
}

// readContinuous returns clk's continuous reading when available.
// For systemClock it honors OS availability so an unavailable continuous clock
// never yields a bogus zero deadline.
func readContinuous(clk Clock) (time.Duration, bool) {
	if _, isSys := clk.(systemClock); isSys {
		return continuousNow()
	}
	cc, ok := clk.(ContinuousClock)
	if !ok {
		return 0, false
	}
	return cc.ContinuousNow(), true
}

func addContinuous(base, d time.Duration, hasBase bool) (time.Duration, bool) {
	if !hasBase || d < 0 || base > math.MaxInt64-d {
		return 0, false
	}
	return base + d, true
}

// afterFuncBounded schedules f once d has elapsed on either clk's wall clock or
// its continuous clock, re-checking both deadlines at least every maxSlice so a
// wake from suspend fires f promptly without waiting for a paused monotonic timer.
func afterFuncBounded(clk Clock, d, maxSlice time.Duration, f func()) func() bool {
	if maxSlice <= 0 {
		maxSlice = DefaultWakeSlice
	}
	wallDeadline := clk.Now().Add(d)
	contNow, hasCont := readContinuous(clk)
	contDeadline, hasCont := addContinuous(contNow, d, hasCont)

	var (
		mu      sync.Mutex
		stopped bool
		fired   bool
		timer   *time.Timer
	)
	remaining := func() (time.Duration, bool) {
		wn := clk.Now()
		if !wn.Before(wallDeadline) {
			return 0, true
		}
		rem := wallDeadline.Sub(wn)
		if hasCont {
			if cn, ok := readContinuous(clk); ok {
				if cn >= contDeadline {
					return 0, true
				}
				if cr := contDeadline - cn; cr < rem {
					rem = cr
				}
			}
		}
		if rem > maxSlice {
			rem = maxSlice
		}
		return rem, false
	}

	var tick func()
	tick = func() {
		mu.Lock()
		if stopped || fired {
			mu.Unlock()
			return
		}
		rem, due := remaining()
		if due {
			fired = true
			timer = nil
			mu.Unlock()
			f()
			return
		}
		timer = time.AfterFunc(rem, tick)
		mu.Unlock()
	}

	rem, due := remaining()
	mu.Lock()
	if due {
		timer = time.AfterFunc(0, func() {
			mu.Lock()
			if stopped || fired {
				mu.Unlock()
				return
			}
			fired = true
			timer = nil
			mu.Unlock()
			f()
		})
	} else {
		timer = time.AfterFunc(rem, tick)
	}
	mu.Unlock()
	return func() bool {
		mu.Lock()
		if stopped || fired {
			mu.Unlock()
			return false
		}
		stopped = true
		t := timer
		timer = nil
		mu.Unlock()
		if t != nil {
			t.Stop()
		}
		return true
	}
}

type suspendCtx struct {
	context.Context
	deadline  time.Time
	mu        sync.Mutex
	gen       uint64
	stopped   bool
	stopTimer func() bool
}

func (s *suspendCtx) Deadline() (time.Time, bool) {
	return s.deadline, true
}

func (s *suspendCtx) Err() error {
	if s.Context.Err() == nil {
		return nil
	}
	if errors.Is(context.Cause(s.Context), errSuspendDeadline) {
		return context.DeadlineExceeded
	}
	return s.Context.Err()
}

// WithSuspendTimeout returns a context canceled when parent ends or when d
// elapses on either clk's wall clock or its continuous clock (when clk
// implements ContinuousClock). It wakes in bounded slices so an elapsed hold,
// relay, or wait ends promptly on laptop wake without granting a fresh budget.
// A nil clk uses SystemClock().
func WithSuspendTimeout(parent context.Context, clk Clock, d time.Duration) (context.Context, context.CancelFunc) {
	return withSuspendTimeout(parent, clk, d, DefaultWakeSlice)
}

func withSuspendTimeout(parent context.Context, clk Clock, d, maxSlice time.Duration) (context.Context, context.CancelFunc) {
	if clk == nil {
		clk = SystemClock()
	}
	if maxSlice <= 0 {
		maxSlice = DefaultWakeSlice
	}
	wallNow := clk.Now()
	wallDeadline := wallNow.Add(d)
	deadline := wallDeadline
	if pd, ok := parent.Deadline(); ok && pd.Before(deadline) {
		deadline = pd
	}
	inner, cancelInner := context.WithCancelCause(parent)
	if d <= 0 {
		cancelInner(errSuspendDeadline)
		return &suspendCtx{Context: inner, deadline: deadline, stopped: true}, func() {}
	}
	contNow, hasCont := readContinuous(clk)
	contDeadline, hasCont := addContinuous(contNow, d, hasCont)
	sc := &suspendCtx{Context: inner, deadline: deadline}
	remaining := func() (time.Duration, bool) {
		wn := clk.Now()
		if !wn.Before(wallDeadline) {
			return 0, true
		}
		rem := wallDeadline.Sub(wn)
		if hasCont {
			if cn, ok := readContinuous(clk); ok {
				if cn >= contDeadline {
					return 0, true
				}
				if cr := contDeadline - cn; cr < rem {
					rem = cr
				}
			}
		}
		if rem > maxSlice {
			rem = maxSlice
		}
		return rem, false
	}

	var stopParent func() bool
	var tick func()
	tick = func() {
		sc.mu.Lock()
		if sc.stopped {
			sc.mu.Unlock()
			return
		}
		sc.gen++
		myGen := sc.gen
		if parent.Err() != nil {
			sc.stopped = true
			sc.stopTimer = nil
			sc.mu.Unlock()
			return
		}
		rem, due := remaining()
		if due {
			sc.stopped = true
			sc.stopTimer = nil
			sc.mu.Unlock()
			stopParent()
			cancelInner(errSuspendDeadline)
			return
		}
		sc.stopTimer = nil
		sc.mu.Unlock()
		st := clk.AfterFunc(rem, tick)
		sc.mu.Lock()
		if sc.stopped || sc.gen != myGen {
			sc.mu.Unlock()
			if st != nil {
				st()
			}
			return
		}
		sc.stopTimer = st
		sc.mu.Unlock()
	}

	rem, due := remaining()
	if due {
		sc.stopped = true
		cancelInner(errSuspendDeadline)
		return sc, func() {}
	}
	stopParent = context.AfterFunc(parent, func() {
		sc.mu.Lock()
		sc.gen++
		sc.stopped = true
		st := sc.stopTimer
		sc.stopTimer = nil
		sc.mu.Unlock()
		if st != nil {
			st()
		}
	})
	sc.mu.Lock()
	myGen := sc.gen
	sc.mu.Unlock()
	st := clk.AfterFunc(rem, tick)
	sc.mu.Lock()
	if sc.stopped || sc.gen != myGen {
		sc.mu.Unlock()
		if st != nil {
			st()
		}
	} else {
		sc.stopTimer = st
		sc.mu.Unlock()
	}
	cancel := func() {
		stopParent()
		sc.mu.Lock()
		sc.gen++
		sc.stopped = true
		st := sc.stopTimer
		sc.stopTimer = nil
		sc.mu.Unlock()
		if st != nil {
			st()
		}
		cancelInner(context.Canceled)
	}
	return sc, cancel
}
