package oauthcache

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func testKey() []byte {
	k := make([]byte, 32)
	for i := range k {
		k[i] = byte(i + 1)
	}
	return k
}

func TestSeedPersistAndEncryptOnDisk(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, SessionsFile)
	vk := testKey()
	now := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)

	c := NewCache(path, func() ([]byte, error) {
		return DeriveSessionKey(vk)
	}, func(id, stamp string) bool {
		return id == "mcp-1" && stamp == "stamp-1"
	}, func() time.Time { return now })

	secretAT := "at-super-secret-001"
	secretRT := "rt-super-secret-001"
	if err := c.Seed("mcp-1", "stamp-1", Session{
		AccessToken:  []byte(secretAT),
		RefreshToken: []byte(secretRT),
		ExpiresAt:    now.Add(time.Hour),
	}); err != nil {
		t.Fatalf("Seed: %v", err)
	}

	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read oauth_sessions.json: %v", err)
	}
	if strings.Contains(string(raw), secretAT) || strings.Contains(string(raw), secretRT) {
		t.Fatalf("plaintext token leaked into oauth_sessions.json")
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("oauth_sessions.json mode = %o, want 0600", info.Mode().Perm())
	}

	// Simulate vault lock + unlock recovery (fresh Cache with empty RAM).
	c.Clear()
	c2 := NewCache(path, func() ([]byte, error) {
		return DeriveSessionKey(vk)
	}, func(id, stamp string) bool {
		return id == "mcp-1" && stamp == "stamp-1"
	}, func() time.Time { return now })

	got, err := c2.AccessToken(context.Background(), "mcp-1", "stamp-1", func(context.Context, []byte, time.Time) (Result, error) {
		t.Fatal("should not refresh unexpired session loaded from disk")
		return Result{}, nil
	})
	if err != nil {
		t.Fatalf("AccessToken after unlock: %v", err)
	}
	if string(got) != secretAT {
		t.Fatalf("got %q, want %q", got, secretAT)
	}
}

// Replay of McpOAuthRefresh.tla Schedule 1: concurrent R1 & R2 hit expiry
// against a single-use rotating refresh token -> singleflight refreshes once,
// persists RT2 BEFORE returning AT2 to either caller.
func TestReplayConcurrentSingleflightAndPersistBeforeAttach(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, SessionsFile)
	vk := testKey()
	now := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)

	c := NewCache(path, func() ([]byte, error) {
		return DeriveSessionKey(vk)
	}, func(id, stamp string) bool { return stamp == "S1" }, func() time.Time { return now })

	if err := c.Seed("mcp-1", "S1", Session{
		AccessToken:  []byte("AT1"),
		RefreshToken: []byte("RT1"),
		ExpiresAt:    now.Add(1 * time.Minute), // inside RefreshBefore (5m)
	}); err != nil {
		t.Fatal(err)
	}

	var calls atomic.Int32
	var currentRT atomic.Value
	currentRT.Store("RT1")
	started := make(chan struct{})
	release := make(chan struct{})

	refresh := func(_ context.Context, rt []byte, ts time.Time) (Result, error) {
		n := calls.Add(1)
		if n == 1 {
			close(started)
			<-release
		}
		if string(rt) != currentRT.Load().(string) {
			return Result{}, errors.New("replayed single-use refresh token")
		}
		currentRT.Store("RT2")
		return Result{
			AccessToken:  []byte("AT2"),
			RefreshToken: []byte("RT2"),
			Expiry:       ts.Add(time.Hour),
		}, nil
	}

	var wg sync.WaitGroup
	errs := make([]error, 2)
	outs := make([][]byte, 2)
	for i := range 2 {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			outs[idx], errs[idx] = c.AccessToken(context.Background(), "mcp-1", "S1", refresh)
		}(i)
	}
	<-started
	close(release)
	wg.Wait()

	if calls.Load() != 1 {
		t.Fatalf("refresh calls = %d, want 1 (singleflight)", calls.Load())
	}
	for i := range 2 {
		if errs[i] != nil {
			t.Fatalf("caller %d err = %v", i, errs[i])
		}
		if string(outs[i]) != "AT2" {
			t.Fatalf("caller %d got %q, want AT2", i, outs[i])
		}
	}

	// Verify RT2 was persisted with RotationSeq == 2.
	loaded, err := c.load("mcp-1", "S1")
	if err != nil {
		t.Fatalf("load after refresh: %v", err)
	}
	if string(loaded.RefreshToken) != "RT2" || loaded.RotationSeq != 2 {
		t.Fatalf("persisted session = (%q, seq=%d), want (RT2, seq=2)", loaded.RefreshToken, loaded.RotationSeq)
	}
}

// Replay of McpOAuthRefresh.tla Schedule 2: Vault.OnClose (Clear) fires while
// R1's refresh is in flight -> R1 zeroes its tokens, returns ErrCleared, and
// oauth_sessions.json keeps RT1 (never overwritten after lock).
func TestReplayMidFlightLockZeroesAndNeverPersists(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, SessionsFile)
	vk := testKey()
	now := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)

	c := NewCache(path, func() ([]byte, error) {
		return DeriveSessionKey(vk)
	}, func(id, stamp string) bool { return stamp == "S1" }, func() time.Time { return now })

	if err := c.Seed("mcp-1", "S1", Session{
		AccessToken:  []byte("AT1"),
		RefreshToken: []byte("RT1"),
		ExpiresAt:    now.Add(1 * time.Minute),
	}); err != nil {
		t.Fatal(err)
	}

	arrived := make(chan struct{})
	release := make(chan struct{})
	var leakedAT, leakedRT []byte
	done := make(chan error, 1)
	go func() {
		_, err := c.AccessToken(context.Background(), "mcp-1", "S1", func(_ context.Context, _ []byte, ts time.Time) (Result, error) {
			close(arrived)
			<-release
			leakedAT = []byte("AT2-LOCK")
			leakedRT = []byte("RT2-LOCK")
			return Result{AccessToken: leakedAT, RefreshToken: leakedRT, Expiry: ts.Add(time.Hour)}, nil
		})
		done <- err
	}()
	<-arrived

	cleared := make(chan struct{})
	go func() {
		c.Clear()
		close(cleared)
	}()
	select {
	case <-cleared:
	case <-time.After(5 * time.Second):
		t.Fatal("Clear blocked on in-flight refresh")
	}

	close(release)
	if err := <-done; !errors.Is(err, ErrCleared) {
		t.Fatalf("got err = %v, want ErrCleared", err)
	}
	if !allZero(leakedAT) || !allZero(leakedRT) {
		t.Fatalf("in-flight token slices were not zeroed after Clear")
	}

	loaded, err := c.load("mcp-1", "S1")
	if err != nil {
		t.Fatalf("reload after unlock: %v", err)
	}
	if string(loaded.RefreshToken) != "RT1" || loaded.RotationSeq != 1 {
		t.Fatalf("disk session overwritten across lock: (%q, seq=%d)", loaded.RefreshToken, loaded.RotationSeq)
	}
}

// Replay of McpOAuthRefresh.tla Schedule 3: credential.replace changes
// credStamp from S1 to S2 mid-flight -> R1 aborts with ErrStampMismatch,
// zeroes its tokens without persisting, and S2 cannot decrypt S1's disk entry.
func TestReplayStampAADIsolationAndMidFlightReplace(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, SessionsFile)
	vk := testKey()
	now := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)

	var activeStamp atomic.Value
	activeStamp.Store("S1")
	c := NewCache(path, func() ([]byte, error) {
		return DeriveSessionKey(vk)
	}, func(_ string, stamp string) bool {
		return stamp == activeStamp.Load().(string)
	}, func() time.Time { return now })

	if err := c.Seed("mcp-1", "S1", Session{
		AccessToken:  []byte("AT1"),
		RefreshToken: []byte("RT1"),
		ExpiresAt:    now.Add(1 * time.Minute),
	}); err != nil {
		t.Fatal(err)
	}

	arrived := make(chan struct{})
	release := make(chan struct{})
	var leakedAT, leakedRT []byte
	done := make(chan error, 1)
	go func() {
		_, err := c.AccessToken(context.Background(), "mcp-1", "S1", func(_ context.Context, _ []byte, ts time.Time) (Result, error) {
			close(arrived)
			<-release
			leakedAT = []byte("AT2-STALE")
			leakedRT = []byte("RT2-STALE")
			return Result{AccessToken: leakedAT, RefreshToken: leakedRT, Expiry: ts.Add(time.Hour)}, nil
		})
		done <- err
	}()
	<-arrived

	// credential.replace swaps stamp to S2.
	activeStamp.Store("S2")
	close(release)

	if err := <-done; !errors.Is(err, ErrStampMismatch) {
		t.Fatalf("got err = %v, want ErrStampMismatch", err)
	}
	if !allZero(leakedAT) || !allZero(leakedRT) {
		t.Fatalf("in-flight token slices were not zeroed after stamp replace")
	}

	// Reading S2 against S1's disk entry must fail AAD verification.
	_, err := c.AccessToken(context.Background(), "mcp-1", "S2", func(context.Context, []byte, time.Time) (Result, error) {
		t.Fatal("must never refresh using prior stamp's disk entry")
		return Result{}, nil
	})
	if !errors.Is(err, ErrStampMismatch) {
		t.Fatalf("S2 reading S1 disk entry: err = %v, want ErrStampMismatch", err)
	}
}

// Persist failure must never return or cache the new access token.
func TestPersistFailureBlocksAttach(t *testing.T) {
	dir := t.TempDir()
	// Point Path at an existing directory so atomic rename fails.
	badPath := filepath.Join(dir, "is-a-dir")
	if err := os.Mkdir(badPath, 0o700); err != nil {
		t.Fatal(err)
	}
	vk := testKey()
	now := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)

	c := NewCache("", func() ([]byte, error) {
		return DeriveSessionKey(vk)
	}, nil, func() time.Time { return now })
	if err := c.Seed("mcp-1", "S1", Session{
		AccessToken:  []byte("AT1"),
		RefreshToken: []byte("RT1"),
		ExpiresAt:    now.Add(1 * time.Minute),
	}); err != nil {
		t.Fatal(err)
	}
	c.Path = badPath

	var refreshedAT []byte
	got, err := c.AccessToken(context.Background(), "mcp-1", "S1", func(_ context.Context, _ []byte, ts time.Time) (Result, error) {
		refreshedAT = []byte("AT2-UNPERSISTED")
		return Result{AccessToken: refreshedAT, RefreshToken: []byte("RT2"), Expiry: ts.Add(time.Hour)}, nil
	})
	if !errors.Is(err, ErrPersist) {
		t.Fatalf("got err = %v, want ErrPersist", err)
	}
	if got != nil {
		t.Fatalf("returned unpersisted token %q", got)
	}
	if !allZero(refreshedAT) {
		t.Fatalf("unpersisted access token not zeroed")
	}
}

func TestParseMCPRoot(t *testing.T) {
	valid := MCPRoot{
		ClientSecret:              "cs-123",
		InitialRefreshTokenSHA256: strings.Repeat("a", 64),
		EnrolledAt:                "2026-12-21T12:00:00Z",
	}
	raw, err := valid.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	got, err := ParseMCPRoot(raw)
	if err != nil || got != valid {
		t.Fatalf("ParseMCPRoot = (%+v, %v), want %+v", got, err, valid)
	}
	if _, err := ParseMCPRoot([]byte(`{"extra":1}`)); !errors.Is(err, ErrMCPRoot) {
		t.Fatalf("expected ErrMCPRoot on unknown field, got %v", err)
	}
}

func TestJSONByteRoundTripAndRefreshCopyDelete(t *testing.T) {
	samples := []string{
		"plain-token-123",
		"quote\"and\\slash\nline\ttab\x01ctrl",
		"utf8-é-🔐",
	}
	for _, s := range samples {
		enc := encodeJSONStringBytes([]byte(s))
		dec, err := decodeJSONStringBytes(enc)
		if err != nil {
			t.Fatalf("decodeJSONStringBytes(%q): %v", enc, err)
		}
		if string(dec) != s {
			t.Fatalf("round-trip mismatch: got %q, want %q", dec, s)
		}
	}

	vk := testKey()
	path := filepath.Join(t.TempDir(), SessionsFile)
	now := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
	c := NewCache(path, func() ([]byte, error) { return DeriveSessionKey(vk) }, nil, func() time.Time { return now })
	if err := c.Seed("mcp-1", "S1", Session{
		AccessToken:  []byte("at\"special"),
		RefreshToken: []byte("rt\\special\n"),
		ExpiresAt:    now.Add(time.Hour),
	}); err != nil {
		t.Fatal(err)
	}
	if rt := c.RefreshTokenCopy("mcp-1", "S1"); string(rt) != "rt\\special\n" {
		t.Fatalf("RefreshTokenCopy = %q", rt)
	}
	// Reload from disk via a fresh Cache.
	c2 := NewCache(path, func() ([]byte, error) { return DeriveSessionKey(vk) }, nil, func() time.Time { return now })
	at, err := c2.AccessToken(context.Background(), "mcp-1", "S1", nil)
	if err != nil || string(at) != "at\"special" {
		t.Fatalf("reloaded AccessToken = (%q, %v)", at, err)
	}
	if err := c2.Delete("mcp-1"); err != nil {
		t.Fatal(err)
	}
	if rt := c2.RefreshTokenCopy("mcp-1", "S1"); rt != nil {
		t.Fatalf("expected nil refresh token after Delete, got %q", rt)
	}
	if _, err := c2.AccessToken(context.Background(), "mcp-1", "S1", nil); !errors.Is(err, ErrNoSession) {
		t.Fatalf("expected ErrNoSession after Delete, got %v", err)
	}
}

func allZero(b []byte) bool {
	return len(b) > 0 && bytes.Equal(b, make([]byte, len(b)))
}
