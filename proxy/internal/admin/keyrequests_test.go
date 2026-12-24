package admin_test

import (
	"bytes"
	"encoding/base64"
	"testing"

	"github.com/dsfaccini/scro/proxy/internal/admin"
	"github.com/dsfaccini/scro/proxy/internal/keybox"
	"github.com/dsfaccini/scro/proxy/internal/presets"
	"github.com/dsfaccini/scro/proxy/internal/vault"
	"github.com/dsfaccini/scro/proxy/internal/webauthn"
)

// TestCredentialRequestReads (C222): the vault page reads an open credential
// request with no assertion, by the list and by id; answered is read, not
// stored: once the asking token uses a credential of the preset, the list
// leaves it out and the read says answered; a lock closes it; a request
// serves the secret page its preset built from the ask's params.
func TestCredentialRequestReads(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	first, _ := e.setUp()
	e.unlock(first, 3600)
	mint := tokenMint()
	mint["credentials"], mint["agent_id"] = []string{}, "buildbox"
	buildbox := e.mustAct(mint, first.cred, nil, nil)["id"].(string)
	r, _, err := e.keys.Ask("typesafe", "", nil, keybox.Sender{AgentID: "buildbox", TokenID: buildbox, AgentAddr: "100.64.0.3"})
	if err != nil {
		t.Fatal(err)
	}
	path := "/v1/credential-requests/" + base64.RawURLEncoding.EncodeToString(r.ID)
	status, list := e.do("GET", "/v1/credential-requests", nil)
	requests, _ := list["requests"].([]any)
	if status != 200 || len(requests) != 1 {
		t.Fatalf("request list %d %v", status, list)
	}
	view := requests[0].(map[string]any)
	if view["title"] != "TypeSafe" || view["agent_id"] != "buildbox" || view["token_id"] != buildbox || view["answered"] != false || view["secret_page"] != "" {
		t.Fatalf("request view %v", view)
	}
	if status, one := e.do("GET", path, nil); status != 200 || one["answered"] != false {
		t.Fatalf("request read %d %v", status, one)
	}
	const id = "typesafe-k3n9x2ab"
	enc, ct, _ := vault.SealToKey(e.sealKey(), vault.AddInfo(id), []byte("ts_live_secret"))
	add := addAction(id, presets.TypeSafe(), enc, ct, []string{"TYPESAFE_API_KEY"})
	add["tokens"] = []string{buildbox}
	e.mustAct(add, first.cred, nil, map[string]any{"sealed": map[string]any{"enc": webauthn.Base64URL(enc), "ciphertext": webauthn.Base64URL(ct)}})
	if _, list := e.do("GET", "/v1/credential-requests", nil); len(list["requests"].([]any)) != 0 {
		t.Fatalf("an answered request is still listed: %v", list)
	}
	if status, one := e.do("GET", path, nil); status != 200 || one["answered"] != true || one["credential_id"] != id {
		t.Fatalf("answered read %d %v", status, one)
	}
	status, resp := e.do("GET", "/v1/credential-requests/"+base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{9}, 16)), nil)
	wantError(t, "an unknown request", status, resp, 404, "not_found")
	status, resp = e.do("GET", "/v1/credential-requests/short", nil)
	wantError(t, "a short id", status, resp, 404, "not_found")

	e.mustAct(map[string]any{"kind": admin.KindVaultLock}, first.cred, nil, nil)
	e.unlock(first, 600)
	status, resp = e.do("GET", path, nil)
	wantError(t, "a request after a lock", status, resp, 404, "not_found")
	// A request whose ask carried secret page params serves the page the preset built.
	page, err := presets.Cloudflare().RequestSecretPage([]byte(`{"permissions":[{"key":"dns","type":"edit"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	cf, _, err := e.keys.Ask("cloudflare", page, nil, keybox.Sender{AgentID: "buildbox", TokenID: buildbox, AgentAddr: "100.64.0.3"})
	if err != nil {
		t.Fatal(err)
	}
	if status, one := e.do("GET", "/v1/credential-requests/"+base64.RawURLEncoding.EncodeToString(cf.ID), nil); status != 200 || one["secret_page"] != page {
		t.Fatalf("a request with a secret page %d %v", status, one)
	}
}
