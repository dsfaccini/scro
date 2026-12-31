package fetch

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/dsfaccini/scro/proxy/internal/counters"
)

type fakeCounters struct {
	inventory    *counters.Inventory
	week         counters.Week
	live         counters.Live
	settings     counters.Settings
	machines     uint64
	err          error
	since, until time.Time
}

func (f *fakeCounters) CounterInventory() *counters.Inventory { return f.inventory }
func (f *fakeCounters) CounterWeek(since, until time.Time) (counters.Week, error) {
	f.since, f.until = since, until
	return f.week, f.err
}
func (f *fakeCounters) CounterLive() counters.Live         { return f.live }
func (f *fakeCounters) CounterSettings() counters.Settings { return f.settings }
func (f *fakeCounters) MachinesWithCanaries() uint64       { return f.machines }

const countersQuery = "?since=2026-11-23T00:00:00Z&until=2026-11-30T00:00:00Z"

func (hs *harness) readCounters(t *testing.T, method, query, secret string) *httptest.ResponseRecorder {
	t.Helper()
	r := httptest.NewRequest(method, CountersPath+query, nil)
	if secret != "" {
		r.Header.Set("Authorization", "Bearer "+secret)
	}
	w := httptest.NewRecorder()
	hs.h.ServeHTTP(w, r)
	return w
}

func filledCounters() *fakeCounters {
	n := func(kv map[string]uint64) counters.Counts { return kv }
	return &fakeCounters{
		inventory: &counters.Inventory{
			Credentials: 8, CredentialsByGate: n(map[string]uint64{"github": 2, "llm": 1, "none": 5}),
			CredentialsSkippingGate:   n(map[string]uint64{"hetzner": 1}),
			CredentialsByPreset:       n(map[string]uint64{"github": 2, "openai": 3, "custom": 3}),
			CredentialFieldPlacements: n(map[string]uint64{"header": 1, "query": 1}),
			GoogleWorkspaceAccess:     n(map[string]uint64{"gmail.readonly": 1}),
			Tokens:                    9, TokensByKeyTier: n(map[string]uint64{"tpm2": 1, "bearer": 8}), TokensWide: 1, TokensWithAlerts: 4,
			JWTTrusts: 1, JWTTrustsByProfile: n(map[string]uint64{"github-actions": 1}),
			Passkeys: n(map[string]uint64{"unlocks": 2, "approves only": 1}),
		},
		week: counters.Week{
			VaultChanges:           n(map[string]uint64{"vault.unlock": 4, "token.mint": 2, "block.start": 1}),
			UnlockWindows:          n(map[string]uint64{"24h": 4}),
			SecurityIncidentsTotal: n(map[string]uint64{"canary.placeholder": 1}),
		},
		live: counters.Live{
			Refusals: n(map[string]uint64{"vault_locked": 40}), CarriedSockets: n(map[string]uint64{"openai": 3}),
			OwnLoginRequests: n(map[string]uint64{"anthropic": 120}), PublicGitHubReleaseRedirects: 5, MCPOAuthEnrollments: 1, MCPOAuthRefreshes: 7,
			GoogleSearchConsoleTokens: n(map[string]uint64{"webmasters.readonly": 2}), RecoveryRoles: n(map[string]uint64{"started": 1}),
			CredentialRequests: n(map[string]uint64{"plain": 2, "named": 1}), BatchOffers: n(map[string]uint64{"stored": 1}),
			MachineOffers: n(map[string]uint64{"accepted": 2}), ReadTaps: 6,
		},
		settings: counters.Settings{MountWait: true, BodyPreviewOverrides: map[string]bool{"default": true, "llm": true}},
		machines: 2,
	}
}

// GET /v1/counters serves exactly the members of the seam contract, which the
// gate process's decoder tests against the same file.
func TestCounterRead(t *testing.T) {
	raw, err := os.ReadFile("../../docs/testdata/counter_read.json")
	if err != nil {
		t.Fatal(err)
	}
	var contract struct {
		Answers struct {
			Unlocked json.RawMessage `json:"unlocked"`
			Locked   json.RawMessage `json:"locked"`
		} `json:"answers"`
	}
	if err := json.Unmarshal(raw, &contract); err != nil {
		t.Fatal(err)
	}
	hs := newHarness(t)
	hs.vaultState.set(VaultState{Vault: "unlocked", StartedAt: time.Date(2026, 11, 20, 8, 0, 0, 0, time.UTC)})
	src := filledCounters()
	hs.h.cfg.Counters = src
	check := func(want json.RawMessage) {
		t.Helper()
		w := hs.readCounters(t, http.MethodGet, countersQuery, seamSecret)
		if w.Code != http.StatusOK || w.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("read = %d %v %s", w.Code, w.Header(), w.Body.String())
		}
		var compact bytes.Buffer
		if err := json.Compact(&compact, want); err != nil {
			t.Fatal(err)
		}
		if got := strings.TrimSpace(w.Body.String()); got != compact.String() {
			t.Fatalf("read body\n got %s\nwant %s", got, compact.String())
		}
	}
	check(contract.Answers.Unlocked)
	if !src.since.Equal(time.Date(2026, 11, 23, 0, 0, 0, 0, time.UTC)) || !src.until.Equal(time.Date(2026, 11, 30, 0, 0, 0, 0, time.UTC)) {
		t.Fatalf("range = %v to %v", src.since, src.until)
	}
	src.inventory = nil
	check(contract.Answers.Locked)
	if n := len(hs.audit.records()); n != 0 {
		t.Fatalf("counter reads wrote %d audit records", n)
	}
	if logs := hs.logs.String(); strings.Contains(logs, "counter read") {
		t.Fatalf("a served read logged:\n%s", logs)
	}
}

func TestCounterReadRefusals(t *testing.T) {
	hs := newHarness(t)
	if w := hs.readCounters(t, http.MethodGet, countersQuery, seamSecret); w.Code != http.StatusNotFound {
		t.Fatalf("no source: %d", w.Code)
	}
	src := filledCounters()
	hs.h.cfg.Counters = src
	for _, secret := range []string{"", otherSecret, seamSecret + "x"} {
		if w := hs.readCounters(t, http.MethodGet, countersQuery, secret); w.Code != http.StatusUnauthorized || strings.Contains(w.Body.String(), "inventory") {
			t.Fatalf("bearer refusal = %d %s", w.Code, w.Body.String())
		}
	}
	if w := hs.readCounters(t, http.MethodPost, countersQuery, seamSecret); w.Code != http.StatusMethodNotAllowed || w.Header().Get("Allow") != http.MethodGet {
		t.Fatalf("POST = %d", w.Code)
	}
	for _, q := range []string{
		"", "?since=2026-11-23T00:00:00Z", countersQuery + "&since=2026-11-23T00:00:00Z", countersQuery + "&x=1",
		"?since=2026-11-30T00:00:00Z&until=2026-11-23T00:00:00Z", "?since=2026-01-01T00:00:00Z&until=2026-11-23T00:00:00Z",
		"?since=2026-11-23&until=2026-11-30", "?since=2026-11-23T00:00:00Z&until=%zz",
	} {
		if w := hs.readCounters(t, http.MethodGet, q, seamSecret); w.Code != http.StatusBadRequest {
			t.Fatalf("query %q = %d", q, w.Code)
		}
	}
	src.err = errors.New("open /data/audit.jsonl: no such file")
	if w := hs.readCounters(t, http.MethodGet, countersQuery, seamSecret); w.Code != http.StatusInternalServerError || strings.Contains(w.Body.String(), "audit") {
		t.Fatalf("failed scan = %d %s", w.Code, w.Body.String())
	}
}
