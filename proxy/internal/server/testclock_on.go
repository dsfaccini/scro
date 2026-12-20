//go:build proxytest

package server

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

const testClockFileVar = "SCRO_PROXY_TEST_CLOCK_FILE"

// testClock adds a fixture-controlled time offset. Timers check the same
// clock as requests, so advancing it also ends a vault's open window.
type testClock struct {
	path   string
	offset atomic.Int64
}

func newTestClock(path string) (*testClock, error) {
	clock := &testClock{path: path}
	if !filepath.IsAbs(path) || !clock.refresh() {
		return nil, fmt.Errorf("%s needs an absolute path to a file containing a non-negative time offset in seconds", testClockFileVar)
	}
	return clock, nil
}

func (c *testClock) refresh() bool {
	b, err := os.ReadFile(c.path)
	if err != nil {
		return false
	}
	seconds, err := strconv.ParseInt(strings.TrimSpace(string(b)), 10, 32)
	if err != nil || seconds < 0 {
		return false
	}
	for last := c.offset.Load(); seconds > last; last = c.offset.Load() {
		if c.offset.CompareAndSwap(last, seconds) {
			break
		}
	}
	return true
}

func (c *testClock) Now() time.Time {
	c.refresh()
	return time.Now().Add(time.Duration(c.offset.Load()) * time.Second)
}

func (c *testClock) AfterFunc(d time.Duration, f func()) func() bool {
	deadline := c.Now().Add(d)
	stop := make(chan struct{})
	var done atomic.Bool
	go func() {
		ticker := time.NewTicker(50 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-stop:
				return
			case <-ticker.C:
				if !c.Now().Before(deadline) {
					if done.CompareAndSwap(false, true) {
						f()
					}
					return
				}
			}
		}
	}()
	return func() bool {
		if !done.CompareAndSwap(false, true) {
			return false
		}
		close(stop)
		return true
	}
}
