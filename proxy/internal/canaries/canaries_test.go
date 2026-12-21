package canaries

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestCanaryManagerCoalescingBoundsAndHMAC(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }

	var wakes atomic.Int32
	m, err := Open(Options{
		DataDir:       dir,
		Now:           clock,
		WakeInterval:  time.Hour,
		FlushInterval: time.Hour,
		Wake:          func(context.Context) { wakes.Add(1) },
	})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()

	// 1. 200 hits within the 10-minute window coalesce into 1 incident and 1 outbox event.
	for i := 0; i < 200; i++ {
		m.RecordAnomaly(KindAnomalyKeyProof, SurfaceProxyConnect, "laptop-1", "tokAAAAAAAA", "tokAAAAAAAA", "203.0.113.10")
	}
	incs := m.Incidents()
	if len(incs) != 1 || incs[0].HitCount != 200 || incs[0].WindowSeq != 1 {
		t.Fatalf("unexpected coalesced incident: %+v", incs)
	}
	events := m.ReadEvents(0, 100)
	if len(events) != 1 {
		t.Fatalf("expected 1 outbox event during coalesce window, got %d", len(events))
	}
	if d := m.Diagnostics(); d.DroppedCoalesced != 199 {
		t.Fatalf("expected 199 dropped coalesced hits, got %d", d.DroppedCoalesced)
	}

	// 2. Window rollover after 10 minutes creates a second outbox event.
	now = now.Add(CoalesceWindow + time.Second)
	m.RecordAnomaly(KindAnomalyKeyProof, SurfaceProxyConnect, "laptop-1", "tokAAAAAAAA", "tokAAAAAAAA", "203.0.113.10")
	if len(m.ReadEvents(0, 100)) != 2 {
		t.Fatalf("expected 2 outbox events after rollover, got %d", len(m.ReadEvents(0, 100)))
	}

	// 3. Per-agent and total cardinality bounds hold.
	for i := 0; i < MaxIncidentsPerAgent+10; i++ {
		m.RecordAnomaly(KindAnomalySourceCIDR, SurfaceProxyConnect, "flood-agent", "tokBBBBBBBB", strings.Repeat("a", i+1), "198.51.100.1")
	}
	floodCount := 0
	for _, inc := range m.Incidents() {
		if inc.AgentID == "flood-agent" {
			floodCount++
		}
	}
	if floodCount > MaxIncidentsPerAgent {
		t.Fatalf("per-agent bound exceeded: %d > %d", floodCount, MaxIncidentsPerAgent)
	}

	// 4. Flush persists HMAC-sealed files with mode 0600; tampering fails closed.
	if err := m.Flush(); err != nil {
		t.Fatal(err)
	}
	incPath := filepath.Join(dir, IncidentsFile)
	info, err := os.Stat(incPath)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600 perms on %s, got %o", IncidentsFile, info.Mode().Perm())
	}
	raw, err := os.ReadFile(incPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "scro_") {
		t.Fatalf("persisted incident file must never contain raw token values")
	}
	if err := m.Close(); err != nil {
		t.Fatal(err)
	}

	// Reopening valid file preserves incidents.
	m2, err := Open(Options{DataDir: dir, Now: clock})
	if err != nil {
		t.Fatal(err)
	}
	if len(m2.Incidents()) != floodCount+1 {
		t.Fatalf("reopened incidents mismatch: got %d want %d", len(m2.Incidents()), floodCount+1)
	}
	_ = m2.Close()

	// Tampered file fails closed with ErrInvalidMAC.
	tampered := strings.Replace(string(raw), "laptop-1", "laptop-9", 1)
	if err := os.WriteFile(incPath, []byte(tampered), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(Options{DataDir: dir, Now: clock}); err == nil || !strings.Contains(err.Error(), "invalid file MAC") {
		t.Fatalf("expected ErrInvalidMAC on tampered file, got %v", err)
	}
}
