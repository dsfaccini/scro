package canaries

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dsfaccini/scro/proxy/internal/store"
)

func TestDecoySamplersMatchRealGrammarAndLifecycle(t *testing.T) {
	now := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
	m, err := Open(Options{DataDir: t.TempDir(), Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()

	// Proxy token decoys must match the real machine token prefix grammar (scro_<11>_<43>) rather than a canary prefix.
	const wantProxyTokenLen = len("scro_") + 11 + 1 + 43
	var rawTok string
	nonCanaryPrefixed := false
	for i := 0; i < 8; i++ {
		tok, err := m.SampleProxyTokenDecoy(nil)
		if err != nil {
			t.Fatal(err)
		}
		if i == 0 {
			rawTok = tok
		}
		if !strings.HasPrefix(tok, "scro_") || len(tok) != wantProxyTokenLen {
			t.Fatalf("proxy token decoy failed real prefix/length grammar: %q (len=%d)", tok, len(tok))
		}
		if strings.HasPrefix(tok, "scro_c_") && len(tok) == wantProxyTokenLen+len("c_") {
			t.Fatalf("proxy token decoy must not carry scro_c_ prefix: %s", tok)
		}
		if !strings.HasPrefix(tok, "scro_c_") {
			nonCanaryPrefixed = true
		}
		id, secret, err := store.ParseToken(tok)
		if err != nil || len(id) != 11 || len(secret) != 32 {
			t.Fatalf("proxy token decoy failed real ParseToken: id=%q err=%v", id, err)
		}
	}
	if !nonCanaryPrefixed {
		t.Fatal("expected sampled proxy token decoys not to carry a fixed scro_c_ prefix")
	}
	// A real-grammar token whose random base64url bytes contain "_c_" must still parse cleanly.
	withUnderscoreC := store.FormatToken("aaaaaaaaa_c", make([]byte, 32))
	if id, secret, err := store.ParseToken(withUnderscoreC); err != nil || id != "aaaaaaaaa_c" || len(secret) != 32 {
		t.Fatalf("real-grammar token containing _c_ failed ParseToken: id=%q err=%v", id, err)
	}

	// Placeholder decoy must validate identically to a real placeholder.
	ph, err := m.SamplePlaceholderDecoy("github", nil)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(ph, "scro-github-") || len(ph) != len("scro-github-")+8 {
		t.Fatalf("unexpected placeholder decoy format: %q", ph)
	}
	if err := store.ValidatePlaceholder(ph); err != nil {
		t.Fatalf("placeholder decoy failed real ValidatePlaceholder: %v", err)
	}

	// 2-phase lifecycle: prepared denies silently; active denies and alerts; retired denies silently.
	tag := TokenDecoyTag(m.Key(), rawTok)
	entry, err := m.RegisterPrepared("tokAAAAAAAA", "m1", SurfaceProxyConnect, tag, 1)
	if err != nil {
		t.Fatal(err)
	}
	if _, matched, shouldAlert := m.MatchTokenDecoy(rawTok); !matched || shouldAlert {
		t.Fatalf("prepared decoy must deny silently: matched=%v shouldAlert=%v", matched, shouldAlert)
	}
	if _, err := m.Activate("tokAAAAAAAA", entry.CanaryID, strings.Repeat("a", 64)); err != nil {
		t.Fatal(err)
	}
	active, matched, shouldAlert := m.MatchTokenDecoy(rawTok)
	if !matched || !shouldAlert {
		t.Fatalf("active decoy must deny and alert: matched=%v shouldAlert=%v", matched, shouldAlert)
	}
	m.RecordDecoyHit(active, "203.0.113.5", "", nil)
	if len(m.Incidents()) != 1 {
		t.Fatalf("expected 1 incident on active decoy hit, got %d", len(m.Incidents()))
	}
	if _, err := m.Retire("tokAAAAAAAA", entry.CanaryID); err != nil {
		t.Fatal(err)
	}
	if _, matched, shouldAlert := m.MatchTokenDecoy(rawTok); !matched || shouldAlert {
		t.Fatalf("retired decoy must deny silently: matched=%v shouldAlert=%v", matched, shouldAlert)
	}
	// Illegal reactivation retired -> active must fail.
	if _, err := m.Activate("tokAAAAAAAA", entry.CanaryID, strings.Repeat("b", 64)); err == nil {
		t.Fatal("retired -> active transition must fail")
	}

	// Uppercase / non-hex hmac_tag and receipt_sha256 rejected.
	if _, err := m.RegisterPrepared("tokAAAAAAAA", "m1", SurfaceProxyConnect, strings.Repeat("A", 64), 1); err == nil {
		t.Fatal("uppercase hmac_tag must be rejected")
	}
	p2, err := m.RegisterPrepared("tokAAAAAAAA", "m1", SurfaceLocalForwarder, strings.Repeat("1", 64), 1)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.Activate("tokAAAAAAAA", p2.CanaryID, strings.Repeat("Z", 64)); err == nil {
		t.Fatal("non-hex receipt_sha256 must be rejected")
	}
	if _, err := m.Activate("tokAAAAAAAA", p2.CanaryID, strings.Repeat("c", 64)); err != nil {
		t.Fatal(err)
	}
	// LocalPeer.ExecutablePath control char & length validation.
	if _, err := m.RecordForwarderReport("tokAAAAAAAA", "m1", "evt_ctrl", p2.CanaryID, 1, &LocalPeerEvidence{ExecutablePath: "/bin/sh\x00evil"}); err == nil {
		t.Fatal("control char in executable_path must be rejected")
	}
	if _, err := m.RecordForwarderReport("tokAAAAAAAA", "m1", "evt_long", p2.CanaryID, 1, &LocalPeerEvidence{ExecutablePath: "/" + strings.Repeat("a", MaxExecutablePathBytes)}); err == nil {
		t.Fatal("oversized executable_path must be rejected")
	}

	// Per-token bound MaxDecoysPerToken enforced.
	for i := len(m.DecoySummaries()); i < MaxDecoysPerToken; i++ {
		if _, err := m.RegisterPrepared("tokAAAAAAAA", "m1", SurfaceProxyConnect, strings.Repeat("2", 64), 1); err != nil {
			t.Fatalf("unexpected error registering decoy %d: %v", i, err)
		}
	}
	if _, err := m.RegisterPrepared("tokAAAAAAAA", "m1", SurfaceProxyConnect, strings.Repeat("3", 64), 1); err == nil {
		t.Fatal("exceeding MaxDecoysPerToken must fail")
	}
}

func TestBumpTokenGenerationRetiresDecoysAndMetaKeyChecksModeAndSymlink(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
	m, err := Open(Options{DataDir: dir, Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()

	entry, rawTok, err := m.RegisterPreparedSampled("tokBBBBBBBB", "m2", SurfaceProxyConnect, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	if entry.Generation != 1 || entry.State != StatePrepared {
		t.Fatalf("unexpected sampled entry: %+v", entry)
	}
	if _, err := m.Activate("tokBBBBBBBB", entry.CanaryID, strings.Repeat("e", 64)); err != nil {
		t.Fatal(err)
	}
	gen, err := m.BumpTokenGeneration("tokBBBBBBBB", "m2", store.CanaryPolicyAlert)
	if err != nil {
		t.Fatal(err)
	}
	if gen != 2 {
		t.Fatalf("expected generation 2 after bump, got %d", gen)
	}
	for _, s := range m.DecoySummaries() {
		if s.TokenID == "tokBBBBBBBB" && s.State != StateRetired {
			t.Fatalf("expected prior decoy retired after generation bump, got %+v", s)
		}
	}
	if _, matched, shouldAlert := m.MatchTokenDecoy(rawTok); !matched || shouldAlert {
		t.Fatalf("rotated decoy must deny silently: matched=%v shouldAlert=%v", matched, shouldAlert)
	}
	nextEntry, _, err := m.RegisterPreparedSampled("tokBBBBBBBB", "m2", SurfaceProxyHTTPHeader, "gemini", nil)
	if err != nil {
		t.Fatal(err)
	}
	if nextEntry.Generation != 2 {
		t.Fatalf("new decoy must bind to current generation 2, got %d", nextEntry.Generation)
	}

	// LoadOrCreateMetaKey rejects group/world permissions and symlinks.
	badModeDir := t.TempDir()
	keyPath := filepath.Join(badModeDir, MetaKeyFile)
	if err := os.WriteFile(keyPath, make([]byte, 32), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadOrCreateMetaKey(badModeDir); err == nil {
		t.Fatal("expected insecure mode canary-meta.key to be rejected")
	}
	symDir := t.TempDir()
	target := filepath.Join(t.TempDir(), "real.key")
	if err := os.WriteFile(target, make([]byte, 32), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(symDir, MetaKeyFile)); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadOrCreateMetaKey(symDir); err == nil {
		t.Fatal("expected symlink canary-meta.key to be rejected")
	}
}
