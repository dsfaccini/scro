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
