package fetch

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/dsfaccini/scro/proxy/internal/allowlist"
	"github.com/dsfaccini/scro/proxy/internal/keybox"
	"github.com/dsfaccini/scro/proxy/internal/presets"
	"github.com/dsfaccini/scro/proxy/internal/store"
)

type fakeNotices struct {
	offers   []keybox.Offer
	requests []keybox.Request
}

func (f *fakeNotices) Offers() []keybox.Offer     { return f.offers }
func (f *fakeNotices) Requests() []keybox.Request { return f.requests }

// fakePasskeyOffers shows one passkey offer while shown is set.
type fakePasskeyOffers struct {
	shown     bool
	id        []byte
	code      string
	expiresAt time.Time
}

func (f *fakePasskeyOffers) ShownPasskeyOffer() ([]byte, string, time.Time, bool) {
	return f.id, f.code, f.expiresAt, f.shown
}

// GET /v1/notices serves, while unlocked, the passkey offer the vault page
// shows, each credential offer that waits and each open credential request
// its token's credentials do not answer yet: kind, id, preset, title, sender,
// an offer's code and the expiry, a passkey offer's id, code and expiry, and
// no sealed byte or passkey name (docs/seam.md §10). It answers 503 while the vault is not
// unlocked and logs only a refused bearer or method.
func TestNoticesRead(t *testing.T) {
	hs := newHarness(t)
	read := func(method, secret string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, NoticesPath, nil)
		if secret != "" {
			r.Header.Set("Authorization", "Bearer "+secret)
		}
		w := httptest.NewRecorder()
		hs.h.ServeHTTP(w, r)
		return w
	}
	expires := time.Date(2026, 11, 26, 12, 14, 0, 0, time.UTC)
	hs.notices.offers = []keybox.Offer{{ID: bytes.Repeat([]byte{1}, 16), Preset: "typesafe", Code: "4821 9930", Ciphertext: []byte("sealed secret"),
		Enc: []byte("enc"), Sender: keybox.Sender{AgentID: "zeppelin-claude", TokenID: "AAECAwQFBgc", TokenLabel: "Mac"}, ExpiresAt: expires}}
	ts := presets.TypeSafe()
	hs.state.mu.Lock()
	hs.state.tokens = []store.Token{{ID: "BBECAwQFBgc", AgentID: "buildbox"}, {ID: "CCECAwQFBgc", AgentID: "ci", Credentials: []string{"typesafe-k3n9x2ab"}}}
	hs.state.creds = append(hs.state.creds, store.Credential{ID: "typesafe-k3n9x2ab", Allow: ts.Allow, Deny: ts.Deny, Inject: ts.Inject})
	hs.state.mu.Unlock()
	hs.notices.requests = []keybox.Request{
		{ID: bytes.Repeat([]byte{2}, 16), Preset: "typesafe", Sender: keybox.Sender{AgentID: "buildbox", TokenID: "BBECAwQFBgc"}, ExpiresAt: expires.Add(time.Hour)},
		// Answered: its token uses a TypeSafe credential.
		{ID: bytes.Repeat([]byte{3}, 16), Preset: "typesafe", Sender: keybox.Sender{AgentID: "ci", TokenID: "CCECAwQFBgc"}, ExpiresAt: expires},
		// A names request, open until the credential has its names.
		{ID: bytes.Repeat([]byte{5}, 16), Preset: "typesafe", NamesOf: "typesafe-k3n9x2ab", Env: []string{"TS_KEY"}, Sender: keybox.Sender{AgentID: "ci", TokenID: "CCECAwQFBgc"}, ExpiresAt: expires},
		// A rules request, open until credential.set_rules commits or rules match.
		{
			ID:      bytes.Repeat([]byte{6}, 16),
			Preset:  "typesafe",
			RulesOf: "typesafe-k3n9x2ab",
			Rules: &keybox.RulesProposal{
				Allow:  append(ts.Allow, allowlist.Rule{Host: "api.typesafe.example", Methods: []string{"POST"}, Path: "/v1/jobs"}),
				Deny:   ts.Deny,
				Inject: ts.Inject,
			},
			Sender:    keybox.Sender{AgentID: "ci", TokenID: "CCECAwQFBgc"},
			ExpiresAt: expires,
		},
		// Answered rules request: rules already match the stored credential.
		{
			ID:        bytes.Repeat([]byte{7}, 16),
			Preset:    "typesafe",
			RulesOf:   "typesafe-k3n9x2ab",
			Rules:     &keybox.RulesProposal{Allow: ts.Allow, Deny: ts.Deny, Inject: ts.Inject},
			Sender:    keybox.Sender{AgentID: "ci", TokenID: "CCECAwQFBgc"},
			ExpiresAt: expires,
		},
		// A release, a delete and a custom request.
		{ID: bytes.Repeat([]byte{8}, 16), Release: []string{"typesafe-k3n9x2ab"}, Sender: keybox.Sender{AgentID: "ci", TokenID: "CCECAwQFBgc"}, ExpiresAt: expires},
		{ID: bytes.Repeat([]byte{9}, 16), Preset: "typesafe", DeleteOf: "typesafe-k3n9x2ab", Reason: "never in a notice", Sender: keybox.Sender{AgentID: "ci", TokenID: "CCECAwQFBgc"}, ExpiresAt: expires},
		{ID: bytes.Repeat([]byte{10}, 16), Preset: "custom", Custom: &keybox.CustomProposal{Hosts: []string{"api.example.com"}}, Env: []string{"EXAMPLE_KEY"}, Sender: keybox.Sender{AgentID: "ci", TokenID: "CCECAwQFBgc"}, ExpiresAt: expires},
		// Answered: the vault no longer holds the credential.
		{ID: bytes.Repeat([]byte{11}, 16), Preset: "custom", DeleteOf: "custom-gone", Sender: keybox.Sender{AgentID: "ci", TokenID: "CCECAwQFBgc"}, ExpiresAt: expires},
	}
	hs.vaultState.set(VaultState{Vault: "locked", Since: t0, LockedBy: "start"})
	if w := read(http.MethodGet, seamSecret); w.Code != http.StatusServiceUnavailable || w.Body.String() != `{"error":"vault locked"}`+"\n" {
		t.Fatalf("locked: %d %s", w.Code, w.Body.String())
	}
	hs.vaultState.set(VaultState{Vault: "unlocked", Since: t0, WindowEndsAt: t0.Add(time.Hour)})
	w := read(http.MethodGet, seamSecret)
	want := `{"notices":[` +
		`{"kind":"credential_offer","id":"AQEBAQEBAQEBAQEBAQEBAQ","preset":"typesafe","title":"TypeSafe","agent_id":"zeppelin-claude","token_label":"Mac","code":"4821 9930","expires_at":"2026-11-26T12:14:00Z"},` +
		`{"kind":"credential_request","id":"AgICAgICAgICAgICAgICAg","preset":"typesafe","title":"TypeSafe","agent_id":"buildbox","token_label":"","expires_at":"2026-11-26T13:14:00Z"},` +
		`{"kind":"credential_request","id":"BQUFBQUFBQUFBQUFBQUFBQ","preset":"typesafe","title":"TypeSafe","agent_id":"ci","token_label":"","expires_at":"2026-11-26T12:14:00Z","names":true},` +
		`{"kind":"credential_request","id":"BgYGBgYGBgYGBgYGBgYGBg","preset":"typesafe","title":"TypeSafe","agent_id":"ci","token_label":"","expires_at":"2026-11-26T12:14:00Z","rules":true},` +
		`{"kind":"credential_request","id":"CAgICAgICAgICAgICAgICA","agent_id":"ci","token_label":"","expires_at":"2026-11-26T12:14:00Z","add":0,"remove":1},` +
		`{"kind":"credential_request","id":"CQkJCQkJCQkJCQkJCQkJCQ","preset":"typesafe","title":"TypeSafe","agent_id":"ci","token_label":"","expires_at":"2026-11-26T12:14:00Z","delete":true},` +
		`{"kind":"credential_request","id":"CgoKCgoKCgoKCgoKCgoKCg","preset":"custom","title":"custom","agent_id":"ci","token_label":"","expires_at":"2026-11-26T12:14:00Z"}]}` + "\n"
	if w.Code != http.StatusOK || w.Body.String() != want {
		t.Fatalf("read = %d\n got %s\nwant %s", w.Code, w.Body.String(), want)
	}
	// The passkey offer comes first, with members of its own.
	hs.passkeyOffers.shown, hs.passkeyOffers.id, hs.passkeyOffers.code, hs.passkeyOffers.expiresAt = true, bytes.Repeat([]byte{4}, 16), "0584 9215", expires
	w = read(http.MethodGet, seamSecret)
	want = `{"notices":[{"kind":"passkey_offer","id":"BAQEBAQEBAQEBAQEBAQEBA","code":"0584 9215","expires_at":"2026-11-26T12:14:00Z"},` + strings.TrimPrefix(want, `{"notices":[`)
	if w.Code != http.StatusOK || w.Body.String() != want {
		t.Fatalf("read with a passkey offer = %d\n got %s\nwant %s", w.Code, w.Body.String(), want)
	}
	if w := read(http.MethodGet, otherSecret); w.Code != http.StatusUnauthorized {
		t.Fatalf("other bearer: %d", w.Code)
	}
	if w := read(http.MethodPost, seamSecret); w.Code != http.StatusMethodNotAllowed || w.Header().Get("Allow") != http.MethodGet {
		t.Fatalf("POST: %d", w.Code)
	}
	logs := hs.logs.String()
	if strings.Count(logs, `msg="notice read refused"`) != 2 || strings.Contains(logs, "status=503") {
		t.Errorf("logs:\n%s", logs)
	}
}
