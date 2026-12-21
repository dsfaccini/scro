package canaries

import (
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

	// Proxy token decoy must parse identically to a real machine token and carry zero "_c_".
	rawTok, err := m.SampleProxyTokenDecoy(nil)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(rawTok, "_c_") {
		t.Fatalf("proxy token decoy must not carry _c_ prefix: %s", rawTok)
	}
	id, secret, err := store.ParseToken(rawTok)
	if err != nil || len(id) != 11 || len(secret) != 32 {
		t.Fatalf("proxy token decoy failed real ParseToken: id=%q err=%v", id, err)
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
}
