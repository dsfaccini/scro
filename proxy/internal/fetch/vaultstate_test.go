package fetch

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dsfaccini/scro/proxy/internal/config"
)

type fakeVaultState struct {
	mu    sync.Mutex
	state VaultState
}

func (f *fakeVaultState) VaultState() VaultState {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.state
}

func (f *fakeVaultState) set(s VaultState) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.state = s
}

func (hs *harness) readVaultState(t *testing.T, method, secret string) *httptest.ResponseRecorder {
	t.Helper()
	r := httptest.NewRequest(method, VaultStatePath, nil)
	if secret != "" {
		r.Header.Set("Authorization", "Bearer "+secret)
	}
	w := httptest.NewRecorder()
	hs.h.ServeHTTP(w, r)
	return w
}

// GET /v1/vault-state serves exactly the seam members, times in UTC whole
// seconds, null where a member does not apply, and logs nothing on success.
func TestVaultStateRead(t *testing.T) {
	hs := newHarness(t)
	at := time.Date(2026, 11, 24, 10, 30, 0, 123456789, time.FixedZone("CET", 3600))
	vid := strings.Repeat("ab", 32)
	for _, c := range []struct {
		state VaultState
		want  string
	}{
		{VaultState{Vault: "unlocked", Since: at, WindowEndsAt: at.Add(12 * time.Hour), StateSeq: 12, AuditRecords: 40, VaultID: vid},
			`{"vault":"unlocked","since":"2026-11-24T09:30:00Z","window_ends_at":"2026-11-24T21:30:00Z","locked_by":null,"state_seq":12,"audit_records":40,"vault_id":"` + vid + `","security_changes":[],"blocks":[]}`},
		// While locked too: both are plaintext (C281).
		{VaultState{Vault: "locked", Since: at.Add(12 * time.Hour), LockedBy: "window", StateSeq: 12, AuditRecords: 41, VaultID: vid},
			`{"vault":"locked","since":"2026-11-24T21:30:00Z","window_ends_at":null,"locked_by":"window","state_seq":12,"audit_records":41,"vault_id":"` + vid + `","security_changes":[],"blocks":[]}`},
		{VaultState{Vault: "uninitialized", Since: at},
			`{"vault":"uninitialized","since":"2026-11-24T09:30:00Z","window_ends_at":null,"locked_by":null,"state_seq":0,"audit_records":0,"vault_id":null,"security_changes":[],"blocks":[]}`},
		// Canonical uint64 decimal blocks_rev ("0" for a new producer, advancing monotonically).
		{VaultState{Vault: "unlocked", Since: at, WindowEndsAt: at.Add(12 * time.Hour), StateSeq: 12, AuditRecords: 40, VaultID: vid, BlocksRev: "0"},
			`{"vault":"unlocked","since":"2026-11-24T09:30:00Z","window_ends_at":"2026-11-24T21:30:00Z","locked_by":null,"state_seq":12,"audit_records":40,"vault_id":"` + vid + `","security_changes":[],"blocks":[],"blocks_rev":"0"}`},
		{VaultState{Vault: "unlocked", Since: at, WindowEndsAt: at.Add(12 * time.Hour), StateSeq: 12, AuditRecords: 40, VaultID: vid, BlocksRev: "7"},
			`{"vault":"unlocked","since":"2026-11-24T09:30:00Z","window_ends_at":"2026-11-24T21:30:00Z","locked_by":null,"state_seq":12,"audit_records":40,"vault_id":"` + vid + `","security_changes":[],"blocks":[],"blocks_rev":"7"}`},
	} {
		hs.vaultState.set(c.state)
		w := hs.readVaultState(t, http.MethodGet, seamSecret)
		if w.Code != http.StatusOK || w.Header().Get("Content-Type") != "application/json" || w.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("read = %d %v %s", w.Code, w.Header(), w.Body.String())
		}
		if w.Body.String() != c.want+"\n" {
			t.Fatalf("read body\n got %s\nwant %s", w.Body.String(), c.want)
		}
	}
	if logs := hs.logs.String(); strings.Contains(logs, "vault state read") || strings.Contains(logs, seamSecret) {
		t.Fatalf("a served read logged:\n%s", logs)
	}
}

// The read authenticates as a fetch does, takes only GET, logs each refusal,
// and spends no fetch budget and writes no audit record.
func TestVaultStateReadRefusals(t *testing.T) {
	hs := newHarness(t, "SCRO_PROXY_GATE_GITHUB_FETCH_GET_PER_MINUTE=1")
	hs.vaultState.set(VaultState{Vault: "locked", Since: t0, LockedBy: "start"})
	for _, secret := range []string{"", otherSecret, seamSecret + "x"} {
		w := hs.readVaultState(t, http.MethodGet, secret)
		if w.Code != http.StatusUnauthorized || w.Header().Get("WWW-Authenticate") == "" || strings.Contains(w.Body.String(), "locked_by") {
			t.Fatalf("bearer %q: %d %s", secret, w.Code, w.Body.String())
		}
	}
	for _, method := range []string{http.MethodPost, http.MethodPut, http.MethodDelete, http.MethodHead} {
		if w := hs.readVaultState(t, method, seamSecret); w.Code != http.StatusMethodNotAllowed || w.Header().Get("Allow") != http.MethodGet {
			t.Fatalf("%s: %d", method, w.Code)
		}
	}
	logs := hs.logs.String()
	if n := strings.Count(logs, `msg="vault state read refused" status=401`); n != 3 {
		t.Errorf("%d log lines for the 3 refused bearers:\n%s", n, logs)
	}
	if n := strings.Count(logs, `msg="vault state read refused" status=405`); n != 4 {
		t.Errorf("%d log lines for the 4 refused methods:\n%s", n, logs)
	}
	if strings.Contains(logs, seamSecret) || strings.Contains(logs, otherSecret) {
		t.Errorf("the log holds a bearer:\n%s", logs)
	}
	for range 5 {
		if w := hs.readVaultState(t, http.MethodGet, seamSecret); w.Code != http.StatusOK {
			t.Fatalf("read = %d", w.Code)
		}
	}
	if n := len(hs.audit.records()); n != 0 {
		t.Fatalf("vault state reads wrote %d audit records", n)
	}
	// The one fetch GET the budget holds still goes through.
	if w := hs.do(t, seamSecret, fetchBody("github-ro", "GET", "https://api.example.com/repos/o/r/pulls/2", "")); w.Code != http.StatusOK {
		t.Fatalf("fetch GET after vault state reads = %d %s", w.Code, w.Body.String())
	}

	// Without a gate process there is no seam secret, and nothing authenticates.
	cfg := hs.h.cfg
	cfg.SeamSecret = config.Secret{}
	h, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	hs.h = h
	for _, secret := range []string{seamSecret, ""} {
		if w := hs.readVaultState(t, http.MethodGet, secret); w.Code != http.StatusUnauthorized {
			t.Fatalf("no gate process, bearer %q: %d", secret, w.Code)
		}
	}
}

func TestVaultStateBlocksUnavailableFailsClosed(t *testing.T) {
	hs := newHarness(t)
	hs.vaultState.set(VaultState{
		Vault:             "unlocked",
		Since:             t0,
		WindowEndsAt:      t0.Add(time.Hour),
		BlocksUnavailable: true,
	})
	w := hs.readVaultState(t, http.MethodGet, seamSecret)
	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("BlocksUnavailable status = %d %s, want 503", w.Code, w.Body.String())
	}
	if got := w.Body.String(); got != `{"error":"blocks state unavailable"}`+"\n" {
		t.Fatalf("BlocksUnavailable body = %q", got)
	}
	if logs := hs.logs.String(); !strings.Contains(logs, `msg="vault state read refused" status=503`) {
		t.Fatalf("expected 503 refusal log, got:\n%s", logs)
	}
}
