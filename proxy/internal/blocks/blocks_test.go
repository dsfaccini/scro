package blocks

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"
)

func TestList(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2026, 12, 10, 12, 0, 0, 500, time.UTC)
	clock := func() time.Time { return now }
	open := func() *List {
		t.Helper()
		l, err := Open(dir, clock)
		if err != nil {
			t.Fatal(err)
		}
		return l
	}
	start := func(l *List, agentID, instanceID string) {
		t.Helper()
		if _, err := l.Start(agentID, instanceID); err != nil {
			t.Fatal(err)
		}
	}
	blocked := func(l *List, agentID, instanceID, want string) {
		t.Helper()
		got := ""
		if until, ok := l.Until(agentID, instanceID); ok {
			got = until.Format(time.TimeOnly)
		}
		if got != want {
			t.Errorf("%s %s is blocked until %q, want %q", agentID, instanceID, got, want)
		}
	}

	l := open()
	if got := l.Active(); got == nil || len(got) != 0 {
		t.Fatalf("a new list = %#v", got)
	}
	start(l, "laptop", "")
	now = now.Add(10 * time.Minute)
	start(l, "ci", "jwt:ci:run:1")
	blocked(l, "laptop", "", "13:00:00")
	blocked(l, "ci", "jwt:ci:run:1", "13:10:00")
	blocked(l, "ci", "jwt:ci:run:2", "")
	blocked(l, "ci", "", "")
	blocked(l, "cloud", "jwt:ci:run:1", "")

	// A restart keeps them, and a file only the owner reads holds them.
	l = open()
	blocked(l, "laptop", "", "13:00:00")
	info, err := os.Stat(filepath.Join(dir, FileName))
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("%v %v", info, err)
	}

	// A block of every run is in force beside a run's: the later end holds.
	now = now.Add(10 * time.Minute)
	start(l, "ci", "")
	blocked(l, "ci", "jwt:ci:run:1", "13:20:00")
	if lifted, err := l.Lift("ci", ""); !lifted || err != nil {
		t.Fatal(lifted, err)
	}
	blocked(l, "ci", "jwt:ci:run:1", "13:10:00")
	// Rapid block+lift still retains the block start episode in Recent() for RecentRetention.
	if recent := l.Recent(); len(recent) < 3 {
		t.Fatalf("Recent() after lift = %v, want at least 3 episodes including lifted ci block", recent)
	}

	// Starting again starts the hour over, and one block stays listed.
	start(l, "laptop", "")
	want := []Block{
		{"ci", "jwt:ci:run:1", now.Add(-10 * time.Minute).Truncate(time.Second), now.Add(50 * time.Minute).Truncate(time.Second)},
		{"laptop", "", now.Truncate(time.Second), now.Add(time.Hour).Truncate(time.Second)},
	}
	if got := l.Active(); !reflect.DeepEqual(got, want) {
		t.Fatalf("active %v, want %v", got, want)
	}

	// It ends by itself.
	now = now.Add(time.Hour)
	blocked(l, "laptop", "", "")
	if lifted, err := l.Lift("laptop", ""); lifted || err != nil {
		t.Fatalf("lifted an ended block: %v %v", lifted, err)
	}
	if got := open().Active(); len(got) != 0 {
		t.Fatalf("active after the hour: %v", got)
	}
}

func TestOpenRefusesABrokenFile(t *testing.T) {
	for name, data := range map[string]string{
		"not JSON":       "{",
		"trailing data":  `{"blocks":[]}{}`,
		"unknown member": `{"blocks":[],"version":2}`,
		"no agent":       `{"blocks":[{"started_at":"2026-12-10T12:00:00Z","ends_at":"2026-12-10T13:00:00Z"}]}`,
		"no end":         `{"blocks":[{"agent_id":"laptop"}]}`,
	} {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, FileName), []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := Open(dir, time.Now); !errors.Is(err, ErrInvalidFile) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestBlocksRevPersistenceCrashRecoveryAndOldImageCompat(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }

	// 1. Fresh producer starts at rev 0 with no mutations.
	l, err := Open(dir, clock)
	if err != nil {
		t.Fatal(err)
	}
	if active, rev, err := l.ActiveWithRev(); err != nil || len(active) != 0 || rev != 0 {
		t.Fatalf("fresh producer = (%v, %d, %v), want ([], 0, nil)", active, rev, err)
	}

	// 2. Start advances rev 0 -> 1 while keeping blocks.json 100% v0.10.0-compatible.
	if _, err := l.Start("laptop", ""); err != nil {
		t.Fatal(err)
	}
	if _, rev, err := l.ActiveWithRev(); err != nil || rev != 1 {
		t.Fatalf("after Start rev = (%d, %v), want (1, nil)", rev, err)
	}
	rawBlocks, err := os.ReadFile(filepath.Join(dir, FileName))
	if err != nil {
		t.Fatal(err)
	}
	// Exact v0.10.0 decoder with DisallowUnknownFields must accept blocks.json.
	var v010 struct {
		Blocks []Block `json:"blocks"`
	}
	dec := json.NewDecoder(bytes.NewReader(rawBlocks))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&v010); err != nil || len(v010.Blocks) != 1 || v010.Blocks[0].AgentID != "laptop" {
		t.Fatalf("v0.10.0 strict decode failed: err=%v got=%+v", err, v010)
	}

	// 3. Clean restart preserves rev 1; Lift advances 1 -> 2; no-op Lift keeps 2.
	l, err = Open(dir, clock)
	if err != nil {
		t.Fatal(err)
	}
	if _, rev, err := l.ActiveWithRev(); err != nil || rev != 1 {
		t.Fatalf("after restart rev = (%d, %v), want (1, nil)", rev, err)
	}
	if lifted, err := l.Lift("laptop", ""); !lifted || err != nil {
		t.Fatalf("Lift = (%v, %v)", lifted, err)
	}
	if _, rev, err := l.ActiveWithRev(); err != nil || rev != 2 {
		t.Fatalf("after Lift rev = (%d, %v), want (2, nil)", rev, err)
	}
	if lifted, err := l.Lift("laptop", ""); lifted || err != nil {
		t.Fatalf("no-op Lift = (%v, %v)", lifted, err)
	}
	if rev := l.Rev(); rev != 2 {
		t.Fatalf("after no-op Lift rev = %d, want 2", rev)
	}

	// 4. Crash after Phase 1 (intent written, before Phase 2 writes blocks.json): Open rolls back to rev 2.
	now = now.Add(time.Minute)
	l.afterPhase1 = func() error { return errors.New("simulated crash after phase 1") }
	if _, err := l.Start("laptop", ""); err == nil {
		t.Fatal("expected injected crash after phase 1")
	}
	l.afterPhase1 = nil
	l, err = Open(dir, clock)
	if err != nil {
		t.Fatalf("Open after phase-1 crash: %v", err)
	}
	if active, rev, err := l.ActiveWithRev(); err != nil || len(active) != 0 || rev != 2 {
		t.Fatalf("after phase-1 rollback = (%v, %d, %v), want ([], 2, nil)", active, rev, err)
	}

	// 5. Crash after Phase 2 (blocks.json updated, before Phase 3 commits blocks-rev.json): Open rolls forward to rev 3.
	now = now.Add(time.Minute)
	l.afterPhase2 = func() error { return errors.New("simulated crash after phase 2") }
	if _, err := l.Start("laptop", ""); err == nil {
		t.Fatal("expected injected crash after phase 2")
	}
	l.afterPhase2 = nil
	l, err = Open(dir, clock)
	if err != nil {
		t.Fatalf("Open after phase-2 crash: %v", err)
	}
	if active, rev, err := l.ActiveWithRev(); err != nil || len(active) != 1 || active[0].AgentID != "laptop" || rev != 3 {
		t.Fatalf("after phase-2 roll-forward = (%v, %d, %v), want ([laptop], 3, nil)", active, rev, err)
	}

	// 6. Simulate old-image v0.10.0 rollback modifying blocks.json without touching blocks-rev.json:
	// (a) Default / enforced mode (AllowLegacyBlocksMutation=false) FAILS CLOSED on unexplained checksum mismatch.
	oldImgBytes := []byte(`{"blocks":[{"agent_id":"ci","started_at":"2026-12-14T12:02:00Z","ends_at":"2026-12-14T13:02:00Z"}]}` + "\n")
	if err := os.WriteFile(filepath.Join(dir, FileName), oldImgBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenWithOptions(dir, clock, OpenOptions{RequireSidecar: true, AllowLegacyBlocksMutation: false}); !errors.Is(err, ErrInvalidFile) {
		t.Fatalf("enforced mode must fail closed on unexplained blocks.json checksum mismatch, got %v", err)
	}
	// (b) Supported staged rollback (AllowLegacyBlocksMutation=true) advances rev strictly 3 -> 4.
	l, err = OpenWithOptions(dir, clock, OpenOptions{RequireSidecar: true, AllowLegacyBlocksMutation: true})
	if err != nil {
		t.Fatalf("OpenWithOptions after staged v0.10.0 rollback edit: %v", err)
	}
	if active, rev, err := l.ActiveWithRev(); err != nil || len(active) != 1 || active[0].AgentID != "ci" || rev != 4 {
		t.Fatalf("after v0.10.0 rollback edit = (%v, %d, %v), want ([ci], 4, nil)", active, rev, err)
	}

	// 7. Upgrade from v0.10.0 (blocks.json exists without blocks-rev.json) vs established sidecar loss.
	upgDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(upgDir, FileName), oldImgBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	lUpg, err := OpenWithOptions(upgDir, clock, OpenOptions{PersistOnInit: true, RequireSidecar: false})
	if err != nil {
		t.Fatalf("Open v0.10.0 upgrade: %v", err)
	}
	if active, rev, err := lUpg.ActiveWithRev(); err != nil || len(active) != 1 || rev != 1 {
		t.Fatalf("v0.10.0 upgrade with block = (%v, %d, %v), want ([ci], 1, nil)", active, rev, err)
	}
	// Advance established volume to rev 3, then simulate restore omitting blocks-rev.json:
	// with RequireSidecar=true, OpenWithOptions MUST fail closed instead of resetting to 0 or 1.
	now = now.Add(time.Minute)
	if _, err := lUpg.Start("laptop", ""); err != nil {
		t.Fatal(err)
	}
	if _, err := lUpg.Lift("laptop", ""); err != nil {
		t.Fatal(err)
	}
	if lUpg.Rev() != 3 {
		t.Fatalf("expected established rev 3, got %d", lUpg.Rev())
	}
	if err := os.Remove(filepath.Join(upgDir, RevFileName)); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenWithOptions(upgDir, clock, OpenOptions{RequireSidecar: true}); !errors.Is(err, ErrInvalidFile) {
		t.Fatalf("established volume missing blocks-rev.json must fail closed ErrInvalidFile, got %v", err)
	}

	// 8. Corrupt blocks-rev.json or missing blocks.json for committed rev fails closed.
	for name, revContent := range map[string]string{
		"non-canonical rev":    `{"blocks_rev":"01","blocks_sha256":"` + sha256Hex(oldImgBytes) + `"}`,
		"unknown member":       `{"blocks_rev":"1","blocks_sha256":"` + sha256Hex(oldImgBytes) + `","extra":1}`,
		"bad pending_rev step": `{"blocks_rev":"1","blocks_sha256":"` + sha256Hex(oldImgBytes) + `","pending_rev":"3","pending_blocks_sha256":"` + sha256Hex(oldImgBytes) + `"}`,
		"incomplete pending":   `{"blocks_rev":"1","blocks_sha256":"` + sha256Hex(oldImgBytes) + `","pending_rev":"2"}`,
	} {
		badDir := t.TempDir()
		if err := os.WriteFile(filepath.Join(badDir, FileName), oldImgBytes, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(badDir, RevFileName), []byte(revContent), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := Open(badDir, clock); !errors.Is(err, ErrInvalidFile) {
			t.Errorf("%s: got %v, want ErrInvalidFile", name, err)
		}
	}
	missingBlocksDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(missingBlocksDir, RevFileName), []byte(`{"blocks_rev":"2","blocks_sha256":"`+sha256Hex(oldImgBytes)+`"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(missingBlocksDir, clock); !errors.Is(err, ErrInvalidFile) {
		t.Errorf("missing blocks.json for committed rev: got %v, want ErrInvalidFile", err)
	}
}

func TestBlocksAmbiguousPhase2UnsyncedRenameAndUncertain(t *testing.T) {
	now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }

	// unsyncedRenameFail writes temp file and renames it into place WITHOUT
	// calling dir.Sync(), then returns a simulated directory-sync failure.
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

	// 1. Unsynced post-rename failure on Start: preserves Phase-1 intent,
	// holds committed rev=0 (never publishes uncommitted rev=1), latches
	// ErrUncertain on authoritative reads and mutations, enforces immediate
	// conservative narrowing on live Until("laptop", ""), and reconciles cleanly
	// across BOTH crash outcomes (survived rename -> rev 1; reverted rename -> rev 0).
	t.Run("unsynced_rename_start_both_crash_outcomes", func(t *testing.T) {
		dir := t.TempDir()
		l, err := OpenWithOptions(dir, clock, OpenOptions{PersistOnInit: true})
		if err != nil {
			t.Fatal(err)
		}
		l.SetWriteBlocksFileHook(unsyncedRenameFail)
		if _, err := l.Start("laptop", ""); !errors.Is(err, ErrUncertain) {
			t.Fatalf("expected ErrUncertain on unsynced rename Start, got %v", err)
		}
		l.SetWriteBlocksFileHook(nil)

		// Phase-1 intent must still be present on disk.
		revBytes, err := os.ReadFile(filepath.Join(dir, RevFileName))
		if err != nil {
			t.Fatal(err)
		}
		rf, committedRev, pendingRev, hasPending, err := parseRevFile(revBytes)
		if err != nil || !hasPending || committedRev != 0 || pendingRev != 1 {
			t.Fatalf("expected preserved intent (0->1), got rf=%+v hasPending=%v err=%v", rf, hasPending, err)
		}
		// Committed revision must NOT advance; authoritative reads and mutations fail closed.
		if l.Rev() != 0 {
			t.Fatalf("committed rev advanced on unsynced Start: got %d, want 0", l.Rev())
		}
		if !errors.Is(l.Err(), ErrUncertain) {
			t.Fatalf("Err() = %v, want ErrUncertain", l.Err())
		}
		if _, _, err := l.ActiveWithRev(); !errors.Is(err, ErrUncertain) {
			t.Fatalf("ActiveWithRev() err = %v, want ErrUncertain", err)
		}
		if _, _, err := l.ActiveWithRevAt(now); !errors.Is(err, ErrUncertain) {
			t.Fatalf("ActiveWithRevAt() err = %v, want ErrUncertain", err)
		}
		if _, err := l.Start("ci", ""); !errors.Is(err, ErrUncertain) {
			t.Fatalf("subsequent Start err = %v, want ErrUncertain", err)
		}
		if _, err := l.Lift("laptop", ""); !errors.Is(err, ErrUncertain) {
			t.Fatalf("subsequent Lift err = %v, want ErrUncertain", err)
		}
		// Live admission MUST immediately narrow (block laptop) while leaving uninvolved agents alone.
		if until, blocked := l.Until("laptop", ""); !blocked || !until.Equal(now.Add(Duration)) {
			t.Fatalf("Until(laptop) = (%v, %v), want (%v, true)", until, blocked, now.Add(Duration))
		}
		if _, blocked := l.Until("other", ""); blocked {
			t.Fatal("uninvolved agent unexpectedly blocked")
		}

		// Crash outcome A: unsynced rename SURVIVED -> restart rolls forward to ([laptop], rev=1).
		survived, err := OpenWithOptions(dir, clock, OpenOptions{RequireSidecar: true})
		if err != nil {
			t.Fatalf("Open survived-rename Start: %v", err)
		}
		if active, rev, err := survived.ActiveWithRev(); err != nil || len(active) != 1 || active[0].AgentID != "laptop" || rev != 1 {
			t.Fatalf("survived-rename state = (%+v, %d, %v), want ([laptop], 1, nil)", active, rev, err)
		}

		// Crash outcome B: unsynced rename REVERTED (blocks.json absent as before Start,
		// blocks-rev.json still holds Phase-1 intent) -> restart rolls back cleanly to ([], rev=0)
		// with ZERO revision regression because rev=1 was never published.
		dirRev := t.TempDir()
		lRev, err := OpenWithOptions(dirRev, clock, OpenOptions{PersistOnInit: true})
		if err != nil {
			t.Fatal(err)
		}
		lRev.SetWriteBlocksFileHook(unsyncedRenameFail)
		if _, err := lRev.Start("laptop", ""); !errors.Is(err, ErrUncertain) {
			t.Fatalf("expected ErrUncertain, got %v", err)
		}
		// Simulate crash reverting the unsynced directory entry by removing blocks.json.
		if err := os.Remove(filepath.Join(dirRev, FileName)); err != nil {
			t.Fatal(err)
		}
		reverted, err := OpenWithOptions(dirRev, clock, OpenOptions{RequireSidecar: true})
		if err != nil {
			t.Fatalf("Open reverted-rename Start: %v", err)
		}
		if active, rev, err := reverted.ActiveWithRev(); err != nil || len(active) != 0 || rev != 0 {
			t.Fatalf("reverted-rename state = (%+v, %d, %v), want ([], 0, nil)", active, rev, err)
		}
	})

	// 2. Unsynced post-rename failure on Lift: MUST NOT widen live admission
	// (laptop stays blocked!), MUST NOT publish uncommitted rev=2, fails closed
	// on authoritative reads, and reconciles cleanly across BOTH crash outcomes.
	t.Run("unsynced_rename_lift_no_widening_both_crash_outcomes", func(t *testing.T) {
		setupCommitted := func(t *testing.T) (string, *List, []byte) {
			t.Helper()
			dir := t.TempDir()
			l, err := OpenWithOptions(dir, clock, OpenOptions{PersistOnInit: true})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := l.Start("laptop", ""); err != nil {
				t.Fatal(err)
			}
			preLiftBytes, err := os.ReadFile(filepath.Join(dir, FileName))
			if err != nil {
				t.Fatal(err)
			}
			return dir, l, preLiftBytes
		}

		// Crash outcome A: survived rename after unsynced Lift.
		dir, l, _ := setupCommitted(t)
		l.SetWriteBlocksFileHook(unsyncedRenameFail)
		if _, err := l.Lift("laptop", ""); !errors.Is(err, ErrUncertain) {
			t.Fatalf("expected ErrUncertain on unsynced Lift, got %v", err)
		}
		l.SetWriteBlocksFileHook(nil)

		// Live admission MUST STILL BLOCK laptop (zero widening on failed lift!).
		if until, blocked := l.Until("laptop", ""); !blocked || !until.Equal(now.Add(Duration)) {
			t.Fatalf("ambiguous Lift widened admission: Until(laptop) = (%v, %v), want (%v, true)", until, blocked, now.Add(Duration))
		}
		if l.Rev() != 1 {
			t.Fatalf("committed rev advanced on unsynced Lift: got %d, want 1", l.Rev())
		}
		if _, _, err := l.ActiveWithRevAt(now); !errors.Is(err, ErrUncertain) {
			t.Fatalf("ActiveWithRevAt() err = %v, want ErrUncertain", err)
		}
		survived, err := OpenWithOptions(dir, clock, OpenOptions{RequireSidecar: true})
		if err != nil {
			t.Fatalf("Open survived-rename Lift: %v", err)
		}
		if active, rev, err := survived.ActiveWithRev(); err != nil || len(active) != 0 || rev != 2 {
			t.Fatalf("survived-rename Lift state = (%+v, %d, %v), want ([], 2, nil)", active, rev, err)
		}

		// Crash outcome B: reverted rename (restore pre-lift blocks.json) -> rolls back to ([laptop], rev=1).
		dirRev, lRev, preLiftBytes := setupCommitted(t)
		lRev.SetWriteBlocksFileHook(unsyncedRenameFail)
		if _, err := lRev.Lift("laptop", ""); !errors.Is(err, ErrUncertain) {
			t.Fatalf("expected ErrUncertain, got %v", err)
		}
		if _, blocked := lRev.Until("laptop", ""); !blocked {
			t.Fatal("ambiguous Lift widened admission")
		}
		if err := os.WriteFile(filepath.Join(dirRev, FileName), preLiftBytes, 0o600); err != nil {
			t.Fatal(err)
		}
		reverted, err := OpenWithOptions(dirRev, clock, OpenOptions{RequireSidecar: true})
		if err != nil {
			t.Fatalf("Open reverted-rename Lift: %v", err)
		}
		if active, rev, err := reverted.ActiveWithRev(); err != nil || len(active) != 1 || active[0].AgentID != "laptop" || rev != 1 {
			t.Fatalf("reverted-rename Lift state = (%+v, %d, %v), want ([laptop], 1, nil)", active, rev, err)
		}
	})

	// 3. Definite pre-rename error: blocks.json untouched -> safe to clear intent and retain old state.
	t.Run("definite_pre_rename_error_clears_intent", func(t *testing.T) {
		dir := t.TempDir()
		l, err := OpenWithOptions(dir, clock, OpenOptions{PersistOnInit: true})
		if err != nil {
			t.Fatal(err)
		}
		l.SetWriteBlocksFileHook(func(path string, data []byte) error {
			return errors.New("simulated pre-rename write failure")
		})
		if _, err := l.Start("laptop", ""); err == nil || errors.Is(err, ErrUncertain) {
			t.Fatalf("expected plain pre-rename error (not ErrUncertain), got %v", err)
		}
		l.SetWriteBlocksFileHook(nil)
		if active, rev, err := l.ActiveWithRev(); err != nil || len(active) != 0 || rev != 0 {
			t.Fatalf("pre-rename error changed in-memory state: (%+v, %d, %v)", active, rev, err)
		}
		revBytes, err := os.ReadFile(filepath.Join(dir, RevFileName))
		if err != nil {
			t.Fatal(err)
		}
		if _, _, _, hasPending, err := parseRevFile(revBytes); err != nil || hasPending {
			t.Fatalf("expected cleared intent after definite pre-rename failure, hasPending=%v err=%v", hasPending, err)
		}
		// Clean retry succeeds and advances 0 -> 1.
		if _, err := l.Start("laptop", ""); err != nil {
			t.Fatalf("retry Start after definite pre-rename failure: %v", err)
		}
		if active, rev, err := l.ActiveWithRev(); err != nil || len(active) != 1 || rev != 1 {
			t.Fatalf("after retry = (%+v, %d, %v), want ([laptop], 1, nil)", active, rev, err)
		}
	})

	// 4. Unexpected/unreadable post-error disk state: preserves intent, closes
	// authoritative reads & mutations with ErrUncertain, and keeps live admission
	// conservatively narrowed on both Start and Lift.
	t.Run("unexpected_disk_state_closes_reads_and_keeps_narrowing", func(t *testing.T) {
		dir := t.TempDir()
		l, err := OpenWithOptions(dir, clock, OpenOptions{PersistOnInit: true})
		if err != nil {
			t.Fatal(err)
		}
		l.SetWriteBlocksFileHook(func(path string, data []byte) error {
			_ = os.WriteFile(path, []byte("corrupt-partial"), 0o600)
			return errors.New("simulated write failure")
		})
		if _, err := l.Start("laptop", ""); !errors.Is(err, ErrUncertain) {
			t.Fatalf("expected ErrUncertain, got %v", err)
		}
		l.SetWriteBlocksFileHook(nil)
		if _, blocked := l.Until("laptop", ""); !blocked {
			t.Fatal("Until(laptop) must enforce conservative narrowing under corrupt post-error disk state")
		}
		if _, _, err := l.ActiveWithRevAt(now); !errors.Is(err, ErrUncertain) {
			t.Fatalf("ActiveWithRevAt err = %v, want ErrUncertain", err)
		}
		if _, err := l.Start("ci", ""); !errors.Is(err, ErrUncertain) {
			t.Fatalf("expected subsequent Start to stay closed with ErrUncertain, got %v", err)
		}
		revBytes, err := os.ReadFile(filepath.Join(dir, RevFileName))
		if err != nil {
			t.Fatal(err)
		}
		if _, _, pendingRev, hasPending, err := parseRevFile(revBytes); err != nil || !hasPending || pendingRev != 1 {
			t.Fatalf("expected preserved intent under ErrUncertain, hasPending=%v pendingRev=%d err=%v", hasPending, pendingRev, err)
		}

		// Also verify corrupt post-error disk state on Lift retains prior narrowing.
		dirLift := t.TempDir()
		lLift, err := OpenWithOptions(dirLift, clock, OpenOptions{PersistOnInit: true})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := lLift.Start("laptop", ""); err != nil {
			t.Fatal(err)
		}
		lLift.SetWriteBlocksFileHook(func(path string, data []byte) error {
			_ = os.WriteFile(path, []byte("corrupt-partial"), 0o600)
			return errors.New("simulated lift write failure")
		})
		if _, err := lLift.Lift("laptop", ""); !errors.Is(err, ErrUncertain) {
			t.Fatalf("expected ErrUncertain on corrupt Lift, got %v", err)
		}
		if _, blocked := lLift.Until("laptop", ""); !blocked {
			t.Fatal("Until(laptop) must keep prior block after corrupt Lift")
		}
		if _, _, err := lLift.ActiveWithRev(); !errors.Is(err, ErrUncertain) {
			t.Fatalf("ActiveWithRev err = %v, want ErrUncertain", err)
		}
	})

	// 5. Unresolved pending intent with a structurally valid but unrelated
	// blocks.json MUST fail closed with ErrInvalidFile even in staged mode
	// (AllowLegacyBlocksMutation=true), preserving the pending intent on disk.
	t.Run("unresolved_intent_with_unrelated_valid_blocks_fails_closed_even_in_staged_mode", func(t *testing.T) {
		unrelatedValid := []byte(`{"blocks":[{"agent_id":"unrelated","started_at":"2026-12-14T12:00:00Z","ends_at":"2026-12-14T13:00:00Z"}]}` + "\n")

		// (a) Unresolved Start intent + unrelated valid blocks.json.
		dirStart := t.TempDir()
		lStart, err := OpenWithOptions(dirStart, clock, OpenOptions{PersistOnInit: true})
		if err != nil {
			t.Fatal(err)
		}
		lStart.SetWriteBlocksFileHook(func(path string, data []byte) error {
			_ = os.WriteFile(path, unrelatedValid, 0o600)
			return errors.New("simulated ambiguous write replaced by unrelated valid file")
		})
		if _, err := lStart.Start("laptop", ""); !errors.Is(err, ErrUncertain) {
			t.Fatalf("expected ErrUncertain on unrelated Start failure, got %v", err)
		}
		if _, err := OpenWithOptions(dirStart, clock, OpenOptions{RequireSidecar: true, AllowLegacyBlocksMutation: true}); !errors.Is(err, ErrInvalidFile) {
			t.Fatalf("staged OpenWithOptions must fail closed on unresolved Start intent + unrelated valid blocks.json, got %v", err)
		}
		revBytes, err := os.ReadFile(filepath.Join(dirStart, RevFileName))
		if err != nil {
			t.Fatal(err)
		}
		if _, _, pendingRev, hasPending, err := parseRevFile(revBytes); err != nil || !hasPending || pendingRev != 1 {
			t.Fatalf("unresolved Start intent must remain preserved on disk, hasPending=%v pendingRev=%d err=%v", hasPending, pendingRev, err)
		}

		// (b) Unresolved Lift intent + unrelated valid blocks.json.
		dirLift := t.TempDir()
		lLift, err := OpenWithOptions(dirLift, clock, OpenOptions{PersistOnInit: true})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := lLift.Start("laptop", ""); err != nil {
			t.Fatal(err)
		}
		lLift.SetWriteBlocksFileHook(func(path string, data []byte) error {
			_ = os.WriteFile(path, unrelatedValid, 0o600)
			return errors.New("simulated ambiguous lift replaced by unrelated valid file")
		})
		if _, err := lLift.Lift("laptop", ""); !errors.Is(err, ErrUncertain) {
			t.Fatalf("expected ErrUncertain on unrelated Lift failure, got %v", err)
		}
		if _, err := OpenWithOptions(dirLift, clock, OpenOptions{RequireSidecar: true, AllowLegacyBlocksMutation: true}); !errors.Is(err, ErrInvalidFile) {
			t.Fatalf("staged OpenWithOptions must fail closed on unresolved Lift intent + unrelated valid blocks.json, got %v", err)
		}
		revLiftBytes, err := os.ReadFile(filepath.Join(dirLift, RevFileName))
		if err != nil {
			t.Fatal(err)
		}
		if _, committedRev, pendingRev, hasPending, err := parseRevFile(revLiftBytes); err != nil || !hasPending || committedRev != 1 || pendingRev != 2 {
			t.Fatalf("unresolved Lift intent must remain preserved on disk, committed=%d pending=%d hasPending=%v err=%v", committedRev, pendingRev, hasPending, err)
		}
	})
}
