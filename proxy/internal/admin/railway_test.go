package admin_test

import (
	"slices"
	"testing"

	"github.com/dsfaccini/scro/proxy/internal/presets"
	"github.com/dsfaccini/scro/proxy/internal/vault"
	"github.com/dsfaccini/scro/proxy/internal/webauthn"
)

// TestSeveralRailwayCredentials (docs/design/railway.md §7.1): a capability
// token may hold several Railway credentials, since the placeholder a request
// carries picks one, but no two under one placeholder name, which the setup
// lines would give only the first one's placeholder. token.set_credentials
// and credential.add refuse a shared name at the challenge, before a tap,
// and write no audit record.
func TestSeveralRailwayCredentials(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	first, vaultKey := e.setUp()
	e.unlock(first, 3600)
	put := func(id string, p presets.Preset, secret string, env []string) {
		ct, _ := vault.SealCredential(vaultKey, id, []byte(secret))
		e.mustAct(presetPut(id, p, ct, env), first.cred, nil, map[string]any{"ciphertext": webauthn.Base64URL(ct)})
	}
	put("railway-ws", presets.Railway(), "rw-ws", presets.Railway().Env)
	put("railway-account", presets.Railway(), "rw-account", []string{"RAILWAY_ACCOUNT_API_TOKEN"})
	put("railway-ws2", presets.Railway(), "rw-ws2", presets.Railway().Env)
	put("railway-project", presets.RailwayProject(), "rw-project", presets.RailwayProject().Env)
	records := countAudit(t, e)

	mint := tokenMint()
	held := []string{"railway-ws", "railway-account", "railway-project"}
	mint["credentials"] = held
	id := e.mustAct(mint, first.cred, nil, nil)["id"].(string)
	records++

	refused := func(what string, action map[string]any) {
		t.Helper()
		status, resp := e.do("POST", "/v1/challenges", map[string]any{"action": action})
		wantError(t, what, status, resp, 409, "name_taken")
	}
	refused("set_credentials with RAILWAY_API_TOKEN twice", setCredentials(id, "railway-ws", "railway-ws2"))
	pk := e.sealKey()
	enc, ct, _ := vault.SealToKey(pk, vault.AddInfo("railway-ws3"), []byte("rw-ws3"))
	add := addAction("railway-ws3", presets.Railway(), enc, ct, []string{"RAILWAY_API_TOKEN"})
	add["tokens"] = []string{id}
	refused("add under a held name", add)

	if got := countAudit(t, e); got != records {
		t.Fatalf("%d audit records, want %d: a refused change wrote one", got, records)
	}
	if tok, _ := e.store.Token(id); !slices.Equal(tok.Credentials, held) {
		t.Fatalf("token credentials %v, want %v", tok.Credentials, held)
	}
}

// TestOfferOverlapPlaceholderGates: a key offer for a gate that picks its
// credential by the placeholder a request carries, Railway's, Fly.io's or Slack's,
// clashes with a credential of that gate on the token under the same
// placeholder name, since the setup lines would give the name only the first
// one's placeholder; under names of its own it does not. The GitHub gate
// picks between its credentials itself, so two may share a name.
func TestOfferOverlapPlaceholderGates(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	first, vaultKey := e.setUp()
	e.unlock(first, 3600)
	held := map[string]presets.Preset{"railway-ws": presets.Railway(), "fly-org": presets.Fly(), "slack-bot": presets.Slack(), "github-one": presets.GitHub()}
	secrets := map[string]string{"railway-ws": "rw-ws", "fly-org": "fm2_permission,fm2_discharge", "slack-bot": "xoxb-1-2-abc", "github-one": "ghp_x"}
	ids := []string{"fly-org", "github-one", "railway-ws", "slack-bot"}
	for _, id := range ids {
		p := held[id]
		ct, _ := vault.SealCredential(vaultKey, id, []byte(secrets[id]))
		e.mustAct(presetPut(id, p, ct, p.Env), first.cred, nil, map[string]any{"ciphertext": webauthn.Base64URL(ct)})
	}
	mint := tokenMint()
	mint["agent_id"], mint["credentials"] = "picks", ids
	tokID := e.mustAct(mint, first.cred, nil, nil)["id"].(string)
	for preset, id := range map[string]string{"railway": "railway-ws", "fly": "fly-org", "slack": "slack-bot"} {
		if ov := e.h.CheckOfferOverlap(preset, nil, []string{"picks"}); ov == nil || ov.Code != "name_taken" || ov.CredentialID != id {
			t.Errorf("CheckOfferOverlap(%s) = %+v, want name_taken for %s", preset, ov, id)
		}
		if ov := e.h.CheckOfferOverlap(preset, []string{"SECOND_TOKEN"}, []string{"picks"}); ov != nil {
			t.Errorf("CheckOfferOverlap(%s) under a name of its own = %+v, want nil", preset, ov)
		}
	}
	// The user token has a name of its own.
	if ov := e.h.CheckOfferOverlap("slack-user", nil, []string{"picks"}); ov != nil {
		t.Errorf("CheckOfferOverlap(slack-user) beside a bot token = %+v, want nil", ov)
	}
	if ov := e.h.CheckOfferOverlap("github", nil, []string{"picks"}); ov != nil {
		t.Errorf("CheckOfferOverlap(github) = %+v, want nil: the GitHub gate picks", ov)
	}
	// A stored second Fly token may not join the token under the name the first holds.
	ct, _ := vault.SealCredential(vaultKey, "fly-other", []byte("fm2_other,fm2_discharge"))
	e.mustAct(presetPut("fly-other", presets.Fly(), ct, presets.Fly().Env), first.cred, nil, map[string]any{"ciphertext": webauthn.Base64URL(ct)})
	status, resp := e.do("POST", "/v1/challenges", map[string]any{"action": setCredentials(tokID, "fly-org", "fly-other")})
	wantError(t, "set_credentials with FLY_API_TOKEN twice", status, resp, 409, "name_taken")
}
