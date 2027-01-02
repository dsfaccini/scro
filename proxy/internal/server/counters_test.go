package server

import (
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/dsfaccini/scro/proxy/internal/admin"
	"github.com/dsfaccini/scro/proxy/internal/allowlist"
	"github.com/dsfaccini/scro/proxy/internal/audit"
	"github.com/dsfaccini/scro/proxy/internal/canaries"
	"github.com/dsfaccini/scro/proxy/internal/config"
	"github.com/dsfaccini/scro/proxy/internal/counters"
	"github.com/dsfaccini/scro/proxy/internal/gate"
	"github.com/dsfaccini/scro/proxy/internal/presets"
	"github.com/dsfaccini/scro/proxy/internal/route"
	"github.com/dsfaccini/scro/proxy/internal/store"
	"github.com/dsfaccini/scro/proxy/internal/vault"
)

// TestCounterLists pins the closed lists to the file the gate process's schema
// is tested against, so a key added on one side alone fails a check.
func TestCounterLists(t *testing.T) {
	raw, err := os.ReadFile("../../docs/testdata/counter_read.json")
	if err != nil {
		t.Fatal(err)
	}
	var contract struct {
		Lists map[string][]string `json:"lists"`
	}
	if err := json.Unmarshal(raw, &contract); err != nil {
		t.Fatal(err)
	}
	gates := admin.CounterGates()
	want := map[string][]string{
		"presets":               append(presets.Names(), counters.Custom),
		"gates":                 gates,
		"credential_gates":      append(slices.Clone(gates), counters.NoGate),
		"preview_overrides":     append([]string{"default", route.Gate}, admin.PresetGates()...),
		"vault_changes":         admin.CounterChanges(),
		"refusals":              counters.RefusalKinds,
		"windows":               counters.Windows,
		"key_tiers":             counters.KeyTiers,
		"jwt_profiles":          counters.JWTProfiles,
		"passkey_kinds":         counters.PasskeyKinds,
		"google_scopes":         counters.GoogleWorkspaceScopes,
		"field_placements":      counters.FieldPlacements,
		"incidents":             counters.IncidentKinds,
		"recovery_roles":        counters.RecoveryTransitions,
		"credential_requests":   counters.RequestKinds,
		"batch_offers":          counters.BatchOutcomes,
		"machine_offers":        counters.MachineOfferOutcomes,
		"search_console_tokens": counters.SearchConsoleModes,
	}
	if !reflect.DeepEqual(contract.Lists, want) {
		got, err := json.MarshalIndent(want, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		t.Fatalf("docs/testdata/counter_read.json lists differ from the code; the code holds\n%s", got)
	}
}

type counterClock struct{ now time.Time }

func (c *counterClock) Now() time.Time { return c.now }
func (c *counterClock) AfterFunc(d time.Duration, f func()) (stop func() bool) {
	return func() bool { return true }
}

// marker is in every free-text field of the records below.
const marker = "acme-internal"

// TestCountersHoldNoRecordText fills every free-text field of the vault's
// records with a marker and checks that none reaches the answer, whose every
// key is on a closed list.
func TestCountersHoldNoRecordText(t *testing.T) {
	now := time.Date(2026, 11, 25, 12, 0, 0, 0, time.UTC)
	clock := &counterClock{now}
	dir := t.TempDir()
	st, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	rule := func(host string) []allowlist.Rule {
		return []allowlist.Rule{{Host: host, Methods: []string{"*"}, Path: "/" + marker + "/**"}}
	}
	state := store.State{
		Credentials: []store.Credential{
			{ID: "github-" + marker, Gate: "github", Allow: rule("api.github.com"), Label: marker, Folder: marker, Env: []string{"ACME_INTERNAL_KEY"}},
			{ID: marker, Allow: rule(marker + ".example.com"), Placeholder: "scro-" + marker},
			{ID: "custom-x1", Allow: rule(marker + ".example.com"), Fields: []store.Field{{Name: "acme", Kind: store.FieldSecret, Env: "ACME_INTERNAL_KEY"}},
				Inject: []store.Injection{{Host: marker + ".example.com", Scheme: store.SchemeFields, Place: []store.Placement{
					{In: store.PlaceHeader, Name: marker, Value: "{acme}"}, {In: store.PlaceHeader, Name: "X-" + marker, Value: "{acme}"}, {In: store.PlaceQuery, Name: marker, Value: "{acme}"},
					{In: marker, Value: "{acme}"}}}}},
			{ID: "old-" + marker, Allow: rule("api.hetzner.cloud")},
			{ID: "old-ask-" + marker, Ask: rule("api.hetzner.cloud")},
			{ID: "pypi-" + marker, Ask: rule("upload.pypi.org")},
			{ID: "zai-coding-plan-x1", Allow: rule("api.z.ai")},
			{ID: "openai-x1", Gate: "llm", Allow: rule("api.openai.com")},
			{ID: "stray-gate", Gate: "acmeinternal", Allow: rule(marker + ".example.com")},
			{ID: "google-workspace-x1", Gate: "googleworkspace", GoogleGrant: &store.GoogleGrant{Account: marker + "@example.com", Scopes: []string{
				"https://www.googleapis.com/auth/gmail.readonly", "https://www.googleapis.com/auth/" + marker, marker}}},
		},
		Tokens: []store.Token{
			{ID: marker, AgentID: marker, Label: marker, SourceCIDRs: []netip.Prefix{netip.MustParsePrefix("203.0.113.7/32")}, Alerts: []int64{3600}},
			{ID: "b", AgentID: marker, SourceCIDRs: []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")}, PublicKey: []byte(marker), KeyTier: "tpm2"},
			{ID: "c", AgentID: marker, BindFirstUse: true, PublicKey: []byte(marker), KeyTier: marker},
			{ID: "d", AgentID: marker, SourceCIDRs: []netip.Prefix{netip.MustParsePrefix("2001:db8::/64")}},
		},
		JWTTrusts: []store.JWTTrust{{ID: marker, Issuer: "https://" + marker, Profile: "oidc", AgentID: marker}, {ID: "x", Profile: marker}},
		Passkeys:  []store.Passkey{{CredentialID: []byte(marker), Name: marker}},
	}
	inv := admin.CounterInventory(state)
	want := counters.Inventory{
		Credentials:               10,
		CredentialsByGate:         counters.Counts{"github": 1, "llm": 1, "googleworkspace": 1, "none": 6},
		CredentialsSkippingGate:   counters.Counts{"hetzner": 2},
		CredentialsByPreset:       counters.Counts{"github": 1, "custom": 3, "hetzner-cloud": 2, "pypi": 1, "zai-coding-plan": 1, "openai": 1, "google-workspace": 1},
		CredentialFieldPlacements: counters.Counts{"header": 1, "query": 1},
		GoogleWorkspaceAccess:     counters.Counts{"gmail.readonly": 1},
		Tokens:                    4, TokensByKeyTier: counters.Counts{"tpm2": 1, "bearer": 2}, TokensWide: 1, TokensWithAlerts: 1,
		JWTTrusts: 2, JWTTrustsByProfile: counters.Counts{"oidc": 1}, Passkeys: counters.Counts{"approves only": 1},
	}
	if !reflect.DeepEqual(inv, want) {
		t.Fatalf("inventory\n got %+v\nwant %+v", inv, want)
	}

	log, err := audit.Open(filepath.Join(dir, AuditFile))
	if err != nil {
		t.Fatal(err)
	}
	defer log.Close()
	for _, at := range []time.Time{now.Add(-48 * time.Hour), now} {
		e, err := audit.BlockStart(at, marker, "")
		if err != nil {
			t.Fatal(err)
		}
		if err := log.Append(e); err != nil {
			t.Fatal(err)
		}
		if e, err = audit.FetchGet(at, "github", marker, marker+".example.com", "/"+marker, ""); err != nil {
			t.Fatal(err)
		}
		if err := log.Append(e); err != nil {
			t.Fatal(err)
		}
	}
	if err := log.Append(audit.Entry{Time: now, Kind: admin.KindVaultUnlock, Duration: 13 * time.Hour}); err != nil {
		t.Fatal(err)
	}
	if err := log.Append(audit.Entry{Time: now, Kind: marker}); err != nil {
		t.Fatal(err)
	}
	mgr, err := canaries.Open(canaries.Options{DataDir: dir, Now: clock.Now})
	if err != nil {
		t.Fatal(err)
	}
	defer mgr.Close()
	mgr.RecordAnomaly(canaries.KindAnomalySourceCIDR, canaries.SurfaceProxyConnect, marker, marker, marker, "203.0.113.7")

	counts := counters.New(presets.Names())
	counts.Refusal(marker)
	counts.Refusal(counters.RefusalKeyProof)
	counts.OwnLoginRequest(presets.CounterNameOfHost(marker + ".example.com:443"))
	counts.CarriedSocket(marker)
	src := &counterSource{store: st, vault: vault.New(nil, vault.SystemClock(), nil), audit: log, counts: counts, canaries: mgr}
	src.setPreviewLimits(gate.PreviewLimitsFromConfig(64<<10, map[string]config.Gate{
		"github": {BodyPreviewLimit: 1 << 20}, "llm": {BodyPreviewLimit: 1 << 20}, marker: {BodyPreviewLimit: 8 << 10},
	}))
	if src.CounterInventory() != nil {
		t.Fatal("a vault that is not unlocked served an inventory")
	}
	week, err := src.CounterWeek(now.Add(-time.Hour), now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	wantWeek := counters.Week{
		VaultChanges:           counters.Counts{"block.start": 1, "vault.unlock": 1},
		UnlockWindows:          counters.Counts{"24h": 1},
		SecurityIncidentsTotal: counters.Counts{"anomaly.source_cidr": 1},
	}
	if !reflect.DeepEqual(week, wantWeek) {
		t.Fatalf("week\n got %+v\nwant %+v", week, wantWeek)
	}
	live := src.CounterLive()
	if !reflect.DeepEqual(live.Refusals, counters.Counts{"key_proof": 1}) || !reflect.DeepEqual(live.OwnLoginRequests, counters.Counts{"custom": 1}) || len(live.CarriedSockets) != 0 {
		t.Fatalf("live = %+v", live)
	}
	settings := src.CounterSettings()
	if !reflect.DeepEqual(settings.BodyPreviewOverrides, map[string]bool{"llm": true}) {
		t.Fatalf("overrides = %v", settings.BodyPreviewOverrides)
	}
	if n := src.MachinesWithCanaries(); n != 0 {
		t.Fatalf("machines with canaries = %d", n)
	}
	out, err := json.Marshal([]any{inv, week, live, settings})
	if err != nil {
		t.Fatal(err)
	}
	for _, leak := range []string{marker, "acmeinternal", "ACME", "example.com", "203.0.113", "2001:db8"} {
		if strings.Contains(string(out), leak) {
			t.Errorf("the counts hold %q: %s", leak, out)
		}
	}
}
