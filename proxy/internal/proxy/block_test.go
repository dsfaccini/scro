package proxy

import (
	"errors"
	"net/http"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dsfaccini/scro/proxy/internal/blocks"
)

// testBlocks blocks agent, or one run of it, while end is set.
type testBlocks struct {
	mu              sync.Mutex
	agent, instance string
	end             time.Time
}

func (b *testBlocks) Until(agentID, instanceID string) (time.Time, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	in := agentID == b.agent && (b.instance == "" || b.instance == instanceID)
	return b.end, in && !b.end.IsZero()
}

func (b *testBlocks) set(agent, instance string, end time.Time) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.agent, b.instance, b.end = agent, instance, end
}

// block blocks the harness's machine for an hour.
func (h *harness) block() {
	h.proxy.cfg.Blocks.(*testBlocks).set(agentID, "", h.clock().Add(time.Hour))
}

const blockedText = "the person blocked your requests until 2026-10-23 13:00 UTC; stop work through scro and tell the person"

func TestBlockedMachine(t *testing.T) {
	t.Parallel()
	blocks := &testBlocks{}
	h := newHarness(t, func(cfg *Config) { cfg.Blocks = blocks })
	for _, path := range []string{"/user", "/gated/x", "/nowhere"} {
		h.block()
		if r := h.get(path, nil); r.status != http.StatusForbidden || !strings.Contains(r.body, blockedText) {
			t.Errorf("%s: got %d %q", path, r.status, r.body)
		}
	}
	if n := len(h.hits()); n != 0 {
		t.Errorf("%d requests went upstream", n)
	}
	if h.state.opens != 0 {
		t.Errorf("%d secrets opened", h.state.opens)
	}
	// The agent host answers, so the agent reads why it is blocked.
	conn, br := h.terminated(agentHostName + ":443")
	if r := do(t, conn, br, http.MethodGet, "https://"+agentHostName+"/v1/agents", nil, ""); r.status == http.StatusForbidden {
		t.Errorf("the agent host: %d %q", r.status, r.body)
	}
	for _, other := range []struct{ agent, instance string }{{"another", ""}, {agentID, "jwt:ci:run:1"}} {
		blocks.set(other.agent, other.instance, h.clock().Add(time.Hour))
		if r := h.get("/user", nil); r.status != http.StatusOK {
			t.Errorf("%v blocked: got %d %q", other, r.status, r.body)
		}
	}
}

// TestBlockedRun: a run's block stops that run and no other.
func TestBlockedRun(t *testing.T) {
	t.Parallel()
	h, _ := newEphemeralTokenHarness(t)
	blocks := &testBlocks{}
	h.proxy.cfg.Blocks = blocks
	blocks.set(agentID, "jwt:ci:other", h.clock().Add(time.Hour))
	if r := h.get("/user", nil); r.status != http.StatusOK {
		t.Errorf("another run blocked: got %d %q", r.status, r.body)
	}
	for _, instance := range []string{"jwt:ci:sub", ""} {
		blocks.set(agentID, instance, h.clock().Add(time.Hour))
		if r := h.get("/user", nil); r.status != http.StatusForbidden || !strings.Contains(r.body, blockedText) {
			t.Errorf("%q blocked: got %d %q", instance, r.status, r.body)
		}
	}
}

// TestBlockWhileRequestWaits: a block stops the requests under way.
func TestBlockWhileRequestWaits(t *testing.T) {
	t.Parallel()
	for wait, w := range requestWaits {
		t.Run(wait, func(t *testing.T) {
			h := newHarness(t, func(cfg *Config) { cfg.Blocks = &testBlocks{} })
			r := w.run(h, h.block)
			if r.status != http.StatusForbidden || !strings.Contains(r.body, blockedText) {
				t.Errorf("got %d %q", r.status, r.body)
			}
			if n := len(h.hits()); n != 0 {
				t.Errorf("%d requests went upstream", n)
			}
		})
	}
}

// TestBlockWhileSocketCarries: a block closes an open socket.
func TestBlockWhileSocketCarries(t *testing.T) {
	t.Parallel()
	h := newHarness(t, func(cfg *Config) { cfg.Blocks = &testBlocks{} })
	h.socketRoute("github-main", "/socket/**")
	h.serveSocket(nil)
	closed := h.watchSockets()
	s, r := h.openSocket("/socket/a", "")
	if r.status != http.StatusSwitchingProtocols {
		t.Fatalf("got %d %q", r.status, r.body)
	}
	h.block()
	if code, reason := s.closed(t); code != 1008 || reason != "scro: "+blockedText {
		t.Errorf("close %d %q", code, reason)
	}
	h.waitClosed(closed)
}

// A block's end is rounded up to the minute, so an agent that retries at the
// time it read is past it; a token's expiry, which has passed, is not.
func TestBlockEndRoundsUp(t *testing.T) {
	t.Parallel()
	at := time.Date(2026, 10, 23, 13, 0, 37, 0, time.UTC)
	for _, c := range []struct {
		got, want string
	}{
		{untilMessage(refBlocked, at), "until 2026-10-23 13:01 UTC;"},
		{untilMessage(refBlocked, at.Truncate(time.Minute)), "until 2026-10-23 13:00 UTC;"},
		{expiredMessage(at), "expired at 2026-10-23 13:00 UTC;"},
	} {
		if !strings.Contains(c.got, c.want) {
			t.Errorf("%q lacks %q", c.got, c.want)
		}
	}
}

// TestBlockedUncertainAdmissionAndSocketRecheck verifies real live Proxy
// credential attachment and WebSocket recheck against *blocks.List under
// ErrUncertain: an ambiguous unsynced or corrupt Start blocks immediately and
// closes live sockets, and an ambiguous unsynced Lift keeps blocking (never widens).
func TestBlockedUncertainAdmissionAndSocketRecheck(t *testing.T) {
	t.Parallel()
	unsyncedRenameFail := func(path string, data []byte) error {
		tmp := path + ".unsynced.tmp"
		if err := os.WriteFile(tmp, data, 0o600); err != nil {
			return err
		}
		if err := os.Rename(tmp, path); err != nil {
			return err
		}
		return errors.New("simulated dir fsync EIO after unsynced rename")
	}

	t.Run("ambiguous_unsynced_start_blocks_http_and_closes_live_socket", func(t *testing.T) {
		var bl *blocks.List
		h := newHarness(t, func(cfg *Config) {
			var err error
			bl, err = blocks.OpenWithOptions(t.TempDir(), cfg.Now, blocks.OpenOptions{PersistOnInit: true})
			if err != nil {
				t.Fatal(err)
			}
			cfg.Blocks = bl
		})
		h.socketRoute("github-main", "/socket/**")
		h.serveSocket(nil)
		closed := h.watchSockets()
		s, r := h.openSocket("/socket/a", "")
		if r.status != http.StatusSwitchingProtocols {
			t.Fatalf("openSocket = %d %q", r.status, r.body)
		}

		bl.SetWriteBlocksFileHook(unsyncedRenameFail)
		if _, err := bl.Start(agentID, ""); !errors.Is(err, blocks.ErrUncertain) {
			t.Fatalf("expected ErrUncertain on unsynced Start, got %v", err)
		}
		if code, reason := s.closed(t); code != 1008 || reason != "scro: "+blockedText {
			t.Fatalf("live socket not closed under uncertain Start: close %d %q", code, reason)
		}
		h.waitClosed(closed)

		hitsBefore := len(h.hits())
		opensBefore := h.state.opens
		if resp := h.get("/user", nil); resp.status != http.StatusForbidden || !strings.Contains(resp.body, blockedText) {
			t.Fatalf("HTTP credential request not blocked under uncertain Start: %d %q", resp.status, resp.body)
		}
		if n := len(h.hits()); n != hitsBefore {
			t.Fatalf("%d new requests went upstream despite uncertain Start", n-hitsBefore)
		}
		if h.state.opens != opensBefore {
			t.Fatalf("%d new secrets opened despite uncertain Start", h.state.opens-opensBefore)
		}
	})

	t.Run("ambiguous_unsynced_lift_keeps_http_blocked", func(t *testing.T) {
		var bl *blocks.List
		h := newHarness(t, func(cfg *Config) {
			var err error
			bl, err = blocks.OpenWithOptions(t.TempDir(), cfg.Now, blocks.OpenOptions{PersistOnInit: true})
			if err != nil {
				t.Fatal(err)
			}
			cfg.Blocks = bl
		})
		if _, err := bl.Start(agentID, ""); err != nil {
			t.Fatal(err)
		}
		bl.SetWriteBlocksFileHook(unsyncedRenameFail)
		if _, err := bl.Lift(agentID, ""); !errors.Is(err, blocks.ErrUncertain) {
			t.Fatalf("expected ErrUncertain on unsynced Lift, got %v", err)
		}
		if resp := h.get("/user", nil); resp.status != http.StatusForbidden || !strings.Contains(resp.body, blockedText) {
			t.Fatalf("HTTP credential request widened after ambiguous Lift: %d %q", resp.status, resp.body)
		}
		if n := len(h.hits()); n != 0 || h.state.opens != 0 {
			t.Fatalf("upstream/secret leak after ambiguous Lift: hits=%d opens=%d", n, h.state.opens)
		}
	})

	t.Run("corrupt_disk_start_blocks_http", func(t *testing.T) {
		var bl *blocks.List
		h := newHarness(t, func(cfg *Config) {
			var err error
			bl, err = blocks.OpenWithOptions(t.TempDir(), cfg.Now, blocks.OpenOptions{PersistOnInit: true})
			if err != nil {
				t.Fatal(err)
			}
			cfg.Blocks = bl
		})
		bl.SetWriteBlocksFileHook(func(path string, data []byte) error {
			_ = os.WriteFile(path, []byte("corrupt-partial"), 0o600)
			return errors.New("simulated corrupt write failure")
		})
		if _, err := bl.Start(agentID, ""); !errors.Is(err, blocks.ErrUncertain) {
			t.Fatalf("expected ErrUncertain on corrupt Start, got %v", err)
		}
		if resp := h.get("/user", nil); resp.status != http.StatusForbidden || !strings.Contains(resp.body, blockedText) {
			t.Fatalf("HTTP credential request not blocked under corrupt Start: %d %q", resp.status, resp.body)
		}
		if n := len(h.hits()); n != 0 || h.state.opens != 0 {
			t.Fatalf("upstream/secret leak under corrupt Start: hits=%d opens=%d", n, h.state.opens)
		}
	})
}
