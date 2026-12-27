package admin_test

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"github.com/dsfaccini/scro/proxy/internal/admin"
	"github.com/dsfaccini/scro/proxy/internal/keybox"
	"github.com/dsfaccini/scro/proxy/internal/keycheck"
	"github.com/dsfaccini/scro/proxy/internal/presets"
	"github.com/dsfaccini/scro/proxy/internal/vault"
	"github.com/dsfaccini/scro/proxy/internal/webauthn"
)

type stubKeyChecker struct {
	got keycheck.Input
	res keycheck.Result
}

func (s *stubKeyChecker) Check(_ context.Context, in keycheck.Input) keycheck.Result {
	s.got = keycheck.Input{
		Preset:     in.Preset,
		Secret:     bytes.Clone(in.Secret),
		Env:        append([]string(nil), in.Env...),
		SecretPage: in.SecretPage,
	}
	return s.res
}

// TestCheckKey: POST /v1/check-key requires a read
// cookie and an unlocked vault, opens either a waiting offer or a key the vault
// page sealed, passes the secret and any answered request's secret page to the
// KeyChecker, and never logs the secret.
func TestCheckKey(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	stub := &stubKeyChecker{res: keycheck.Result{Status: keycheck.StatusOK, Summary: "Valid GitHub token."}}
	e.keyChecker = stub
	e.open()
	first, _ := e.setUp()
	e.unlock(first, 3600)
	pk := e.sealKey()

	// Offer answering a Cloudflare Workers AI request.
	aiPage, err := presets.Cloudflare().RequestSecretPage([]byte(`{"permissions":[{"key":"workers_ai","type":"read"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	req, _, err := e.keys.Ask("cloudflare", aiPage, []string{"CLOUDFLARE_WORKERS_AI_API_TOKEN"}, keybox.Sender{AgentID: "buildbox", TokenID: "AAECAwQFBgc"})
	if err != nil {
		t.Fatal(err)
	}
	offerID := bytes.Repeat([]byte{9}, 16)
	const secretVal = "cf_secret_must_never_be_logged"
	enc, ct, err := vault.SealToKey(pk, vault.OfferInfo(offerID, "cloudflare"), []byte(secretVal))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.keys.Send(keybox.Offer{
		ID: offerID, Preset: "cloudflare", Env: []string{"CLOUDFLARE_WORKERS_AI_API_TOKEN"},
		Enc: enc, Ciphertext: ct, SealedSHA256: vault.SealedSHA256(enc, ct),
		Sender: keybox.Sender{AgentID: "mac", TokenID: "BBBBBBBBBBB"},
	}, vault.OfferCode); err != nil {
		t.Fatal(err)
	}

	// Without a read cookie -> 401.
	savedCookie := e.readCookie
	e.readCookie = ""
	status, resp := e.do("POST", "/v1/check-key", map[string]any{"offer": webauthn.Base64URL(offerID)})
	wantError(t, "no read cookie", status, resp, 401, "read_tap_needed")
	e.readCookie = savedCookie

	// With read cookie: opens offer and passes answered request's secret page.
	stub.res = keycheck.Result{Status: keycheck.StatusFailed, Summary: "Token is active, but Cloudflare refused Workers AI (HTTP 403, code 10000)."}
	status, resp = e.do("POST", "/v1/check-key", map[string]any{"offer": webauthn.Base64URL(offerID)})
	if status != 200 || resp["status"] != "failed" || !strings.Contains(resp["summary"].(string), "Workers AI") {
		t.Fatalf("offer check = %d %v", status, resp)
	}
	if stub.got.Preset != "cloudflare" || string(stub.got.Secret) != secretVal || stub.got.SecretPage != aiPage {
		t.Fatalf("stub saw %+v", stub.got)
	}

	// Vault-page-sealed key (Add credential or paste on phone).
	const pasteSecret = "ghp_pasted_never_logged"
	pEnc, pCT, err := vault.SealToKey(pk, vault.AddInfo("github-k3n9x2ab"), []byte(pasteSecret))
	if err != nil {
		t.Fatal(err)
	}
	stub.res = keycheck.Result{Status: keycheck.StatusOK, Summary: "Valid for GitHub user octocat."}
	status, resp = e.do("POST", "/v1/check-key", map[string]any{
		"preset":  "github",
		"id":      "github-k3n9x2ab",
		"sealed":  map[string]any{"enc": webauthn.Base64URL(pEnc), "ciphertext": webauthn.Base64URL(pCT)},
		"request": webauthn.Base64URL(req.ID),
	})
	if status != 200 || resp["status"] != "ok" || resp["summary"] != "Valid for GitHub user octocat." {
		t.Fatalf("sealed check = %d %v", status, resp)
	}
	if stub.got.Preset != "github" || string(stub.got.Secret) != pasteSecret || stub.got.SecretPage != aiPage {
		t.Fatalf("stub saw %+v", stub.got)
	}

	// Bad inputs.
	status, resp = e.do("POST", "/v1/check-key", map[string]any{"offer": webauthn.Base64URL(offerID), "preset": "github"})
	wantError(t, "offer with extra fields", status, resp, 400, "bad_request")
	status, resp = e.do("POST", "/v1/check-key", map[string]any{
		"preset": "github", "id": "github-otherid",
		"sealed": map[string]any{"enc": webauthn.Base64URL(pEnc), "ciphertext": webauthn.Base64URL(pCT)},
	})
	wantError(t, "wrong credential id for seal", status, resp, 400, "bad_request")

	// Locked vault -> 409 vault_locked.
	e.mustAct(map[string]any{"kind": admin.KindVaultLock}, first.cred, nil, nil)
	status, resp = e.do("POST", "/v1/check-key", map[string]any{
		"preset": "github", "id": "github-k3n9x2ab",
		"sealed": map[string]any{"enc": webauthn.Base64URL(pEnc), "ciphertext": webauthn.Base64URL(pCT)},
	})
	wantError(t, "while locked", status, resp, 409, "vault_locked")

	// Neither secret ever appeared in logs.
	if logs := e.logs.String(); strings.Contains(logs, secretVal) || strings.Contains(logs, pasteSecret) {
		t.Fatalf("secret leaked into logs: %s", logs)
	}
}

type stubCFPolicyRelay struct {
	gotAccount string
	calls      int
	allows     bool
	version    *int
	ok         bool
}

func (s *stubCFPolicyRelay) Relay(_ context.Context, _, _ string, _ []byte) (int, []byte, error) {
	return 200, []byte(`{}`), nil
}

func (s *stubCFPolicyRelay) CloudflareStoreChoice(_ context.Context, accountID string) (bool, *int, bool) {
	s.calls++
	s.gotAccount = accountID
	return s.allows, s.version, s.ok
}

// TestCheckKeyCloudflarePolicy verifies that POST /v1/check-key reads the
// account's current Cloudflare policy state from the gate for single-account
// Cloudflare keys, distinguishes policy-allows from policy-asks, and omits
// policy state when unavailable or when a token reaches multiple accounts.
func TestCheckKeyCloudflarePolicy(t *testing.T) {
	t.Parallel()
	const acc1 = "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4"
	const acc2 = "9a7806061c88ada191ed06f989cc3dac"
	v4 := 4
	v2 := 2

	e := newEnv(t)
	stub := &stubKeyChecker{}
	relay := &stubCFPolicyRelay{}
	e.keyChecker = stub
	e.relay = relay
	e.open()
	first, _ := e.setUp()
	e.unlock(first, 3600)
	pk := e.sealKey()

	pEnc, pCT, err := vault.SealToKey(pk, vault.AddInfo("cloudflare-k3n9x2ab"), []byte("cf_token_policy_test"))
	if err != nil {
		t.Fatal(err)
	}
	body := map[string]any{
		"preset": "cloudflare",
		"id":     "cloudflare-k3n9x2ab",
		"sealed": map[string]any{"enc": webauthn.Base64URL(pEnc), "ciphertext": webauthn.Base64URL(pCT)},
	}

	// Policy already allows (policy v4).
	stub.res = keycheck.Result{
		Status:   keycheck.StatusOK,
		Summary:  "Active Cloudflare token on Acme.",
		Accounts: []keycheck.CloudflareAccount{{ID: acc1, Name: "Acme"}},
	}
	relay.allows, relay.version, relay.ok = true, &v4, true
	status, resp := e.do("POST", "/v1/check-key", body)
	if status != 200 {
		t.Fatalf("allows check = %d %v", status, resp)
	}
	if relay.gotAccount != acc1 || relay.calls != 1 {
		t.Fatalf("relay saw account=%q calls=%d", relay.gotAccount, relay.calls)
	}
	cfPol, ok := resp["cloudflare_policy"].(map[string]any)
	if !ok || cfPol["account_id"] != acc1 || cfPol["account_name"] != "Acme" || cfPol["allows"] != true || cfPol["policy_version"] != float64(4) {
		t.Fatalf("cloudflare_policy = %#v", resp["cloudflare_policy"])
	}

	// Policy asks (default policy: policy_version null).
	relay.allows, relay.version, relay.ok = false, nil, true
	status, resp = e.do("POST", "/v1/check-key", body)
	if status != 200 {
		t.Fatalf("asks default check = %d %v", status, resp)
	}
	cfPol, ok = resp["cloudflare_policy"].(map[string]any)
	if !ok || cfPol["allows"] != false || cfPol["policy_version"] != nil {
		t.Fatalf("cloudflare_policy (default asks) = %#v", resp["cloudflare_policy"])
	}

	// Policy asks (narrower signed policy v2).
	relay.allows, relay.version, relay.ok = false, &v2, true
	status, resp = e.do("POST", "/v1/check-key", body)
	if status != 200 {
		t.Fatalf("asks v2 check = %d %v", status, resp)
	}
	cfPol, ok = resp["cloudflare_policy"].(map[string]any)
	if !ok || cfPol["allows"] != false || cfPol["policy_version"] != float64(2) {
		t.Fatalf("cloudflare_policy (asks v2) = %#v", resp["cloudflare_policy"])
	}

	// Gate unavailable / older gate -> omits cloudflare_policy, check still succeeds.
	relay.ok = false
	status, resp = e.do("POST", "/v1/check-key", body)
	if status != 200 {
		t.Fatalf("gate unavailable check = %d %v", status, resp)
	}
	if _, exists := resp["cloudflare_policy"]; exists {
		t.Fatalf("expected cloudflare_policy omitted when gate unavailable, got %#v", resp["cloudflare_policy"])
	}

	// Multi-account token -> does not call gate or report a single account policy.
	callsBefore := relay.calls
	relay.allows, relay.version, relay.ok = true, &v4, true
	stub.res = keycheck.Result{
		Status:   keycheck.StatusOK,
		Summary:  "Active Cloudflare token on Acme.",
		Accounts: []keycheck.CloudflareAccount{{ID: acc1, Name: "Acme"}, {ID: acc2, Name: "Staging"}},
	}
	status, resp = e.do("POST", "/v1/check-key", body)
	if status != 200 {
		t.Fatalf("multi-account check = %d %v", status, resp)
	}
	if relay.calls != callsBefore {
		t.Fatalf("multi-account token called gate %d times, want 0", relay.calls-callsBefore)
	}
	if _, exists := resp["cloudflare_policy"]; exists {
		t.Fatalf("expected cloudflare_policy omitted for multi-account token, got %#v", resp["cloudflare_policy"])
	}
}
