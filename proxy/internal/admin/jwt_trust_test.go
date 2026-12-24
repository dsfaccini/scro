package admin_test

import (
	"bytes"
	"context"
	"maps"
	"net/http"
	"path/filepath"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/dsfaccini/scro/proxy/internal/admin"
	"github.com/dsfaccini/scro/proxy/internal/audit"
	"github.com/dsfaccini/scro/proxy/internal/jwttrust"
	"github.com/dsfaccini/scro/proxy/internal/presets"
	"github.com/dsfaccini/scro/proxy/internal/server"
	"github.com/dsfaccini/scro/proxy/internal/store"
	"github.com/dsfaccini/scro/proxy/internal/vault"
	"github.com/dsfaccini/scro/proxy/internal/webauthn"
)

func TestJWTTrustLifecycleAndUnlocksGate(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	first, _ := e.setUp()
	e.unlock(first, 600)

	// Add an approves-only passkey.
	approver := e.newApprovesOnly()
	e.mustAct(approver.fields(admin.KindPasskeyAdd, "teammate"), first.cred, approver.cred, map[string]any{"registration": approver.reg})

	// Shared issuer without tenant pinning is refused at challenge.
	unpinned := map[string]any{
		"kind":        admin.KindJWTTrustPut,
		"id":          "claude-tag",
		"issuer":      store.IssuerAnthropicAgents,
		"profile":     store.JWTProfileClaudeTag,
		"algorithms":  []string{store.JWTAlgES256},
		"agent_id":    "claude-fleet",
		"credentials": []string{},
		"ttl_s":       3600,
	}
	if status, _ := e.do("POST", "/v1/challenges", map[string]any{"action": unpinned}); status != http.StatusBadRequest {
		t.Fatalf("unpinned shared issuer challenge status = %d, want 400", status)
	}

	// Valid WAG trust put.
	putAction := map[string]any{
		"kind":        admin.KindJWTTrustPut,
		"id":          "wag-cma",
		"label":       "Managed Agents",
		"issuer":      "https://identity.anthropic.com/issuers/iss_12345",
		"profile":     store.JWTProfileWAG,
		"algorithms":  []string{store.JWTAlgES256},
		"require_typ": "oauth-wag+jwt",
		"require_jti": true,
		"claims":      map[string]string{"tenant": "org_1"},
		"agent_id":    "managed-fleet",
		"credentials": []string{},
		"ttl_s":       3600,
		"control_sub": "control_sub_1",
	}

	// Approves-only passkey is refused on jwt_trust.put.
	if status, resp := e.act(putAction, approver.cred, nil, nil); status != http.StatusForbidden || resp["error"] != "approves_only" {
		t.Fatalf("approves-only jwt_trust.put = %d %v, want 403 approves_only", status, resp)
	}

	// Unlocks passkey succeeds.
	res := e.mustAct(putAction, first.cred, nil, nil)
	if res["ok"] != true {
		t.Fatalf("jwt_trust.put response = %v", res)
	}

	// GET /v1/jwt-trusts lists the stored trust.
	status, listed := e.do("GET", "/v1/jwt-trusts", nil)
	if status != http.StatusOK {
		t.Fatalf("GET /v1/jwt-trusts status = %d %v", status, listed)
	}
	items := listed["jwt_trusts"].([]any)
	if len(items) != 1 || items[0].(map[string]any)["id"] != "wag-cma" {
		t.Fatalf("unexpected jwt_trusts list: %v", items)
	}

	// Approves-only passkey is refused on jwt_trust.remove.
	rmAction := map[string]any{"kind": admin.KindJWTTrustRemove, "id": "wag-cma"}
	if status, resp := e.act(rmAction, approver.cred, nil, nil); status != http.StatusForbidden || resp["error"] != "approves_only" {
		t.Fatalf("approves-only jwt_trust.remove = %d %v, want 403 approves_only", status, resp)
	}

	// Unlocks passkey removes it.
	e.mustAct(rmAction, first.cred, nil, nil)

	// Audit chain verifies cleanly (including jwt_trust.put and jwt_trust.remove).
	if _, err := audit.VerifyChain(filepath.Join(e.dir, "audit.jsonl")); err != nil {
		t.Fatalf("audit.VerifyChain failed: %v", err)
	}
}

// stubTrustChecker answers every setup-time trust check OK and counts calls.
type stubTrustChecker struct{ calls int }

func (s *stubTrustChecker) CheckTrust(_ context.Context, trust store.JWTTrust, _, _, _ string) jwttrust.CheckResult {
	s.calls++
	return jwttrust.CheckResult{OK: true, JWKSURI: trust.Issuer + "/jwks", KeyCount: 1}
}

// customTrustPut is a jwt_trust.put on an issuer outside the shared-issuer
// list, with no claims and no sub_prefix until edit adds them.
func customTrustPut(id string, edit func(map[string]any)) map[string]any {
	a := map[string]any{
		"kind":        admin.KindJWTTrustPut,
		"id":          id,
		"issuer":      "https://agent.buildkite.com",
		"profile":     store.JWTProfileOIDC,
		"algorithms":  []string{store.JWTAlgRS256},
		"agent_id":    "bk-fleet",
		"credentials": []string{},
		"ttl_s":       900,
	}
	if edit != nil {
		edit(a)
	}
	return a
}

func pinOrg(org string) func(map[string]any) {
	return func(a map[string]any) { a["claims"] = map[string]string{"organization_slug": org} }
}

// TestJWTTrustPinningAtPutAndCheck: jwt_trust.put and POST
// /v1/jwt-trusts/check refuse a trust that pins neither an exact claim nor a
// sub_prefix, on any issuer, and a put that would replace a stored trust with
// such a one; a pinned trust passes both.
func TestJWTTrustPinningAtPutAndCheck(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	checker := &stubTrustChecker{}
	e.jwtTrustChecker = checker
	e.open()
	first, _ := e.setUp()
	e.unlock(first, 600)
	checkBody := func(put map[string]any) map[string]any {
		b := maps.Clone(put)
		delete(b, "kind")
		return b
	}

	for name, edit := range map[string]func(map[string]any){
		"no claims and no sub_prefix": nil,
		"wildcard claims only": func(a map[string]any) {
			a["claims"] = map[string]string{"organization_slug": "*", "pipeline_slug": "deploy-*"}
		},
	} {
		status, resp := e.do("POST", "/v1/challenges", map[string]any{"action": customTrustPut("bk", edit)})
		wantError(t, "put, "+name, status, resp, http.StatusBadRequest, "bad_request")
		status, resp = e.do("POST", "/v1/jwt-trusts/check", checkBody(customTrustPut("bk", edit)))
		wantError(t, "check, "+name, status, resp, http.StatusBadRequest, "bad_request")
	}
	if checker.calls != 0 {
		t.Fatalf("an unpinned trust reached the checker %d times", checker.calls)
	}

	pinned := customTrustPut("bk", pinOrg("acme"))
	if status, resp := e.do("POST", "/v1/jwt-trusts/check", checkBody(pinned)); status != http.StatusOK || resp["ok"] != true || checker.calls != 1 {
		t.Fatalf("check of a pinned trust = %d %v, %d checker calls", status, resp, checker.calls)
	}
	e.mustAct(pinned, first.cred, nil, nil)
	e.mustAct(customTrustPut("bk-prefix", func(a map[string]any) {
		a["sub_prefix"] = "organization:acme:pipeline:deploy:"
		a["agent_id"] = "bk-deploy"
	}), first.cred, nil, nil)

	status, resp := e.do("POST", "/v1/challenges", map[string]any{"action": customTrustPut("bk", nil)})
	wantError(t, "replace with an unpinned trust", status, resp, http.StatusBadRequest, "bad_request")
	if jt, ok := e.store.JWTTrust("bk"); !ok || jt.Claims["organization_slug"] != "acme" {
		t.Fatalf("stored trust after the refused replace = %+v, %v", jt, ok)
	}
}

// TestJWTTrustAgentIDConflict: a JWT trust may not take the agent id of a
// capability token from token.mint, a legacy mixed-case one included, and a
// token.mint or token.replace may not take a JWT trust's agent id.
func TestJWTTrustAgentIDConflict(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	first, _ := e.setUp()
	e.unlock(first, 600)
	mint := tokenMint()
	mint["credentials"] = []string{}
	tokID, _, err := store.ParseToken(e.mustAct(mint, first.cred, nil, nil)["token"].(string))
	if err != nil {
		t.Fatal(err)
	}

	status, resp := e.act(customTrustPut("bk", func(a map[string]any) {
		pinOrg("acme")(a)
		a["agent_id"] = "laptop-claude"
	}), first.cred, nil, nil)
	wantError(t, "trust on a token's machine name", status, resp, http.StatusConflict, "agent_id_conflict")

	legacyID, secret, err := store.NewTokenSecret()
	if err != nil {
		t.Fatal(err)
	}
	legacy := store.Token{
		ID: legacyID, AgentID: "Mac", SecretHash: store.HashSecret(secret), Credentials: []string{},
		CreatedAt: e.clock.Now(), ExpiresAt: e.clock.Now().Add(time.Hour),
	}
	msg, err := legacy.MACMessage()
	if err != nil {
		t.Fatal(err)
	}
	if legacy.MAC, err = e.vault.RecordMAC(msg); err != nil {
		t.Fatal(err)
	}
	if err := e.store.Update(func(st *store.State) error {
		st.Tokens = append(st.Tokens, legacy)
		return st.Seal(e.vault)
	}); err != nil {
		t.Fatal(err)
	}
	status, resp = e.act(customTrustPut("bk", func(a map[string]any) {
		pinOrg("acme")(a)
		a["agent_id"] = "mac"
	}), first.cred, nil, nil)
	wantError(t, "trust on a legacy token's machine name", status, resp, http.StatusConflict, "agent_id_conflict")
	if n := len(e.store.Snapshot().JWTTrusts); n != 0 {
		t.Fatalf("%d trusts stored after the conflicts", n)
	}

	e.mustAct(customTrustPut("bk", func(a map[string]any) {
		pinOrg("acme")(a)
		a["agent_id"] = "ci-fleet"
	}), first.cred, nil, nil)
	mint["agent_id"] = "ci-fleet"
	status, resp = e.act(mint, first.cred, nil, nil)
	wantError(t, "token.mint on a trust's machine name", status, resp, http.StatusConflict, "agent_id_conflict")
	replace := tokenReplace(tokID)
	replace["agent_id"] = "ci-fleet"
	replace["credentials"] = []string{}
	status, resp = e.act(replace, first.cred, nil, nil)
	wantError(t, "token.replace on a trust's machine name", status, resp, http.StatusConflict, "agent_id_conflict")
	if _, ok := e.store.Token(tokID); !ok || len(e.store.Snapshot().Tokens) != 2 {
		t.Fatal("a refused token.mint or token.replace changed the stored tokens")
	}
}

// TestCredentialDeleteDropsItFromJWTTrusts: deleting a credential drops its
// id from every JWT trust that lists it, seals the trust's record MAC again
// and ends the live ephemeral tokens minted under that trust, and leaves
// every other trust and its tokens as they were.
func TestCredentialDeleteDropsItFromJWTTrusts(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	eph := jwttrust.NewEphemeralStore(e.clock.Now)
	e.onJWTTrustChanged = func(id string) { eph.RevokeTrust(id) }
	e.open()
	first, vaultKey := e.setUp()
	e.unlock(first, 3600)
	gh, _ := vault.SealCredential(vaultKey, "github-main", []byte("ghp_x"))
	e.mustAct(credentialPut("github-main", gh), first.cred, nil, map[string]any{"ciphertext": webauthn.Base64URL(gh)})
	oai, _ := vault.SealCredential(vaultKey, "openai", []byte("sk-x"))
	e.mustAct(presetPut("openai", presets.OpenAI(), oai, []string{"OPENAI_API_KEY"}), first.cred, nil, map[string]any{"ciphertext": webauthn.Base64URL(oai)})
	put := func(id string, creds ...string) store.JWTTrust {
		t.Helper()
		e.mustAct(customTrustPut(id, func(a map[string]any) {
			pinOrg(id)(a)
			a["agent_id"] = id + "-fleet"
			a["credentials"] = creds
		}), first.cred, nil, nil)
		jt, _ := e.store.JWTTrust(id)
		return jt
	}
	both := put("both", "github-main", "openai")
	other := put("other", "openai")
	mintUnder := func(jt store.JWTTrust) string {
		t.Helper()
		_, et, err := eph.Mint(jt, "sub-1", store.FormatInstanceID(jt.ID, "sub-1"), "", time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		return et.Token.ID
	}
	bothTok, otherTok := mintUnder(both), mintUnder(other)

	e.mustAct(map[string]any{"kind": admin.KindCredentialDelete, "id": "github-main"}, first.cred, nil, nil)
	dropped, _ := e.store.JWTTrust("both")
	if !slices.Equal(dropped.Credentials, []string{"openai"}) {
		t.Fatalf("trust credentials after the delete = %v, want [openai]", dropped.Credentials)
	}
	if bytes.Equal(dropped.MAC, both.MAC) {
		t.Fatal("the trust's record MAC was not sealed again")
	}
	if err := store.CheckJWTTrustMAC(e.vault, dropped); err != nil {
		t.Fatalf("trust MAC after the delete: %v", err)
	}
	if kept, _ := e.store.JWTTrust("other"); !reflect.DeepEqual(kept, other) {
		t.Fatal("the delete changed a trust that did not list the credential")
	}
	if _, ok := eph.Lookup(bothTok); ok {
		t.Fatal("an ephemeral token of the changed trust survived the delete")
	}
	if _, ok := eph.Lookup(otherTok); !ok {
		t.Fatal("the delete ended an ephemeral token of an unchanged trust")
	}
	if err := e.store.Snapshot().CheckRecords(e.vault); err != nil {
		t.Fatalf("state after the delete: %v", err)
	}
	if _, err := server.VerifyAudit(e.dir); err != nil {
		t.Fatal(err)
	}
}
