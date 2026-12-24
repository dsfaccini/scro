package admin_test

import (
	"bytes"
	"crypto/ecdh"
	"crypto/hpke"
	"crypto/sha256"
	"net/http"
	"testing"

	"github.com/dsfaccini/scro/proxy/internal/admin"
	"github.com/dsfaccini/scro/proxy/internal/server"
	"github.com/dsfaccini/scro/proxy/internal/vault"
	"github.com/dsfaccini/scro/proxy/internal/webauthn"
)

// TestAppPasskeyOffer: the scro app's offer, with SCRO_PROXY_PASSKEY_OFFERS
// off, adds a passkey that unlocks (docs/design/native-app.md §3.4, §3.5).
// The offer challenge covers the unwrap key; the passkey.add carries the
// unwrap key and the vault key sealed to it; GET /v1/wrapped-vault-keys
// serves both; the app passkey then unlocks with the vault key it opened.
// The audit log verifies, and a restart verifies the record MAC.
func TestAppPasskeyOffer(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	first, vaultKey := e.setUp()
	e.unlock(first, 3600)

	app := e.newApprovesOnly()
	unwrap, err := hpke.DHKEM(ecdh.P256()).GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	unwrapKey := unwrap.PublicKey().Bytes()
	const name = "scro app · iPhone"
	key := bytes.Repeat([]byte{0x42}, sha256.Size)
	digest := sha256.Sum256(key)
	request := map[string]any{"name": name, "registration": app.reg, "unwrap_key": webauthn.Base64URL(unwrapKey)}
	status, resp := e.do("POST", "/v1/passkey-offers", request)
	wantError(t, "legacy native offer", status, resp, http.StatusConflict, "scoped_offer_required")
	request["status_key_sha256"] = webauthn.Base64URL(digest[:])

	// A bad unwrap key is refused before any offer opens.
	request["unwrap_key"] = webauthn.Base64URL(unwrapKey[:64])
	status, resp = e.do("POST", "/v1/passkey-offers", request)
	wantError(t, "short unwrap key", status, resp, http.StatusBadRequest, "bad_request")
	request["unwrap_key"] = webauthn.Base64URL(unwrapKey)

	status, resp = e.do("POST", "/v1/passkey-offers", request)
	if status != http.StatusOK {
		t.Fatalf("open the app's offer: %d %v", status, resp)
	}
	o := offered{p: app, id: fromB64(t, resp["offer_id"]), challenge: fromB64(t, resp["challenge"]), code: resp["code"].(string)}
	if want := webauthn.OfferChallenge(o.id, app.reg.PublicKey, unwrapKey); !bytes.Equal(o.challenge, want) || o.code != webauthn.OfferCode(want) {
		t.Fatalf("challenge %x code %q; want %x", o.challenge, o.code, want)
	}
	// A possession over the challenge without the unwrap key does not verify.
	status, resp = e.possess(o.id, app.cred, webauthn.OfferChallenge(o.id, app.reg.PublicKey, nil))
	wantError(t, "possession without the unwrap key", status, resp, http.StatusUnauthorized, "possession_failed")

	status, resp = e.do("POST", "/v1/passkey-offers", request)
	if status != http.StatusOK {
		t.Fatalf("open the app's offer again: %d %v", status, resp)
	}
	o = offered{p: app, id: fromB64(t, resp["offer_id"]), challenge: fromB64(t, resp["challenge"]), code: resp["code"].(string)}
	o.challenge = webauthn.OfferStatusChallenge(o.challenge, digest[:])
	e.mustPossess(o)
	list := e.offerList()
	if len(list) != 1 || list[0]["unwrap_key"] != b64(unwrapKey) || list[0]["name"] != name {
		t.Fatalf("offer list = %v", list)
	}
	if _, code, _, ok := e.h.ShownPasskeyOffer(); !ok || code != o.code {
		t.Fatalf("the notice read gets %q %v", code, ok)
	}

	// The vault page seals the vault key to the unwrap key.
	enc, ct, err := vault.SealToKey(unwrapKey, vault.AppVaultKeyInfo(app.cred.ID), vaultKey)
	if err != nil {
		t.Fatal(err)
	}
	sealed := append(enc, ct...)
	add := func(mutate func(map[string]any)) map[string]any {
		a := offerAddAction(o, name)
		a["unwrap_key"] = webauthn.Base64URL(unwrapKey)
		a["wrapped_vault_key"] = webauthn.Base64URL(sealed)
		if mutate != nil {
			mutate(a)
		}
		return a
	}
	for what, mutate := range map[string]func(map[string]any){
		"no wrapped vault key": func(a map[string]any) { delete(a, "wrapped_vault_key") },
		"a prf_salt":           func(a map[string]any) { a["prf_salt"] = webauthn.Base64URL(make([]byte, 32)) },
		"a short sealed key":   func(a map[string]any) { a["wrapped_vault_key"] = webauthn.Base64URL(sealed[:100]) },
		"an unwrap key off P-256": func(a map[string]any) {
			bad := bytes.Clone(unwrapKey)
			bad[64] ^= 1
			a["unwrap_key"] = webauthn.Base64URL(bad)
		},
		"an unwrap key without offer": func(a map[string]any) { delete(a, "offer") },
	} {
		status, resp := e.do("POST", "/v1/challenges", map[string]any{"action": add(mutate)})
		wantError(t, what, status, resp, http.StatusBadRequest, "bad_request")
	}
	other, _ := hpke.DHKEM(ecdh.P256()).GenerateKey()
	status, resp = e.act(add(func(a map[string]any) { a["unwrap_key"] = webauthn.Base64URL(other.PublicKey().Bytes()) }), first.cred, nil, nil)
	wantError(t, "another unwrap key than the offer's", status, resp, http.StatusBadRequest, "bad_request")

	e.mustAct(add(nil), first.cred, nil, nil)
	if got := e.passkeyKinds(); got[name] != "unlocks" {
		t.Fatalf("status kinds = %v", got)
	}
	_, resp = e.do("GET", "/v1/status", nil)
	for _, p := range resp["passkeys"].([]any) {
		if m := p.(map[string]any); (m["name"] == name) != (m["app"] == true) {
			t.Fatalf("status passkey %v: app should be true only for the app's passkey", m)
		}
	}
	_, resp = e.do("GET", "/v1/wrapped-vault-keys", nil)
	var served map[string]any
	for _, w := range resp["wrapped_vault_keys"].([]any) {
		if m := w.(map[string]any); m["credential_id"] == b64(app.cred.ID) {
			served = m
		}
	}
	if served == nil || served["unwrap_key"] != b64(unwrapKey) || served["wrapped_vault_key"] != b64(sealed) || served["prf_salt"] != nil {
		t.Fatalf("wrapped vault keys = %v", resp)
	}

	// The app opens the vault key and unlocks with its passkey.
	opened, err := vault.OpenAppVaultKey(unwrap, app.cred.ID, fromB64(t, served["wrapped_vault_key"]))
	if err != nil || !bytes.Equal(opened, vaultKey) {
		t.Fatalf("open: %x %v", opened, err)
	}
	e.mustAct(map[string]any{"kind": admin.KindVaultLock}, app.cred, nil, nil)
	e.mustAct(unlockAction(600), app.cred, nil, map[string]any{"vault_key": webauthn.Base64URL(opened)})
	if _, err := server.VerifyAudit(e.dir); err != nil {
		t.Fatalf("audit verify: %v", err)
	}

	// After a restart the first unlock verifies the app passkey's record MAC.
	e.open()
	e.mustAct(unlockAction(600), app.cred, nil, map[string]any{"vault_key": webauthn.Base64URL(opened)})
}
