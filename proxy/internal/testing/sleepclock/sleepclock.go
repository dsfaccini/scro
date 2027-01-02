// Package sleepclock is a vault.Clock for tests of deadlines that must count
// the time a machine sleeps.
package sleepclock

import (
	"sync"
	"time"
)

// Clock starts at the real time and moves only through Sleep. Timers wait for
// Sleep too, so a deadline passes at no other moment.
type Clock struct {
	// Armed receives a value each time a timer is scheduled.
	Armed chan struct{}

	mu     sync.Mutex
	wall   time.Time
	cont   time.Duration
	nextID int
	timers map[int]func()
}

// New returns a clock set to the real time.
func New() *Clock {
	return &Clock{Armed: make(chan struct{}, 16), wall: time.Now().Round(0), timers: map[int]func(){}}
}

// Now implements vault.Clock.
func (c *Clock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.wall
}

// ContinuousNow implements vault.ContinuousClock.
func (c *Clock) ContinuousNow() time.Duration {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.cont
}

// AfterFunc implements vault.Clock.
func (c *Clock) AfterFunc(_ time.Duration, f func()) func() bool {
	c.mu.Lock()
	id := c.nextID
	c.nextID++
	c.timers[id] = f
	c.mu.Unlock()
	select {
	case c.Armed <- struct{}{}:
	default:
	}
	return func() bool {
		c.mu.Lock()
		defer c.mu.Unlock()
		_, ok := c.timers[id]
		delete(c.timers, id)
		return ok
	}
}

// Sleep moves both clocks by d, then runs every pending timer, as the first
// wake slice after a laptop wakes does.
func (c *Clock) Sleep(d time.Duration) {
	c.mu.Lock()
	c.wall = c.wall.Add(d)
	c.cont += d
	due := c.timers
	c.timers = map[int]func(){}
	c.mu.Unlock()
	for _, f := range due {
		f()
	}
}
