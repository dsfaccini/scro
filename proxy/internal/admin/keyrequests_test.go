package admin_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"testing"

	"github.com/dsfaccini/scro/proxy/internal/admin"
	"github.com/dsfaccini/scro/proxy/internal/allowlist"
	"github.com/dsfaccini/scro/proxy/internal/keybox"
	"github.com/dsfaccini/scro/proxy/internal/presets"
	"github.com/dsfaccini/scro/proxy/internal/store"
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

// TestRulesRequestAdminFlow: a rules proposal request is readable on the vault
// page, disappears from Waiting once credential.set_rules commits, and records
// matched=true (exact) or matched=false (owner-adjusted).
func TestRulesRequestAdminFlow(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	first, vaultKey := e.setUp()
	e.unlock(first, 3600)
	const id = "custom-h4k8n2qt"
	baseAllow := []allowlist.Rule{{Host: "api.example.com", Methods: []string{"GET"}, Path: "/v1/**"}}
	baseInject := []store.Injection{{Host: "api.example.com", Scheme: store.SchemeBearer}}
	ct, _ := vault.SealCredential(vaultKey, id, []byte("sk-example"))
	sum := sha256.Sum256(ct)
	put := map[string]any{
		"kind": admin.KindCredentialPut, "id": id,
		"ciphertext_sha256": hex.EncodeToString(sum[:]),
		"allow":             baseAllow, "deny": []allowlist.Rule{}, "inject": baseInject,
		"gate": "", "group": "", "env": []string{"EXAMPLE_API_KEY"},
	}
	e.mustAct(put, first.cred, nil, map[string]any{"ciphertext": webauthn.Base64URL(ct)})
	mint := tokenMint()
	mint["credentials"], mint["agent_id"] = []string{id}, "buildbox"
	buildbox := e.mustAct(mint, first.cred, nil, nil)["id"].(string)

	addedAllow := allowlist.Rule{Host: "api2.example.com", Methods: []string{"POST"}, Path: "/v2/jobs"}
	propAllow := append(baseAllow, addedAllow)
	propInject := append(baseInject, store.Injection{Host: "api2.example.com", Scheme: store.SchemeBearer})
	r, _, err := e.keys.AskRules(id, presets.Custom, keybox.RulesProposal{
		Allow:      propAllow,
		Deny:       []allowlist.Rule{},
		Inject:     propInject,
		AddedHosts: []string{"api2.example.com"},
		AddAllow:   []allowlist.Rule{addedAllow},
	}, keybox.Sender{AgentID: "buildbox", TokenID: buildbox, AgentAddr: "100.64.0.3"})
	if err != nil {
		t.Fatal(err)
	}
	path := "/v1/credential-requests/" + base64.RawURLEncoding.EncodeToString(r.ID)
	status, list := e.do("GET", "/v1/credential-requests", nil)
	reqs, _ := list["requests"].([]any)
	if status != 200 || len(reqs) != 1 {
		t.Fatalf("request list = %d %v", status, list)
	}
	view := reqs[0].(map[string]any)
	if view["rules_of"] != id || view["answered"] != false || view["rules_proposal"] == nil {
		t.Fatalf("rules request view = %v", view)
	}
	// Sign credential.set_rules with a passkey -> marks request answered.
	e.mustAct(setRules(id, propAllow, []allowlist.Rule{}, propInject), first.cred, nil, nil)
	if _, list := e.do("GET", "/v1/credential-requests", nil); len(list["requests"].([]any)) != 0 {
		t.Fatalf("answered rules request still listed: %v", list)
	}
	if status, one := e.do("GET", path, nil); status != 200 || one["answered"] != true || one["credential_id"] != id {
		t.Fatalf("answered rules read = %d %v", status, one)
	}
	decided, err := e.keys.Request(r.ID)
	if err != nil || decided.State != keybox.Decided || !decided.DecidedMatched {
		t.Fatalf("decided request = %+v %v", decided, err)
	}
}
