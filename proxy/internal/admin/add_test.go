package admin_test

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"net/http"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/dsfaccini/scro/proxy/internal/admin"
	"github.com/dsfaccini/scro/proxy/internal/allowlist"
	"github.com/dsfaccini/scro/proxy/internal/audit"
	"github.com/dsfaccini/scro/proxy/internal/keybox"
	"github.com/dsfaccini/scro/proxy/internal/presets"
	"github.com/dsfaccini/scro/proxy/internal/server"
	"github.com/dsfaccini/scro/proxy/internal/store"
	"github.com/dsfaccini/scro/proxy/internal/testing/softpasskey"
	"github.com/dsfaccini/scro/proxy/internal/vault"
	"github.com/dsfaccini/scro/proxy/internal/webauthn"
)

// addAction is a credential.add of preset p for id with a secret sealed as
// enc ‖ ciphertext.
func addAction(id string, p presets.Preset, enc, ct []byte, env []string) map[string]any {
	sum := vault.SealedSHA256(enc, ct)
	return map[string]any{
		"kind": admin.KindCredentialAdd, "id": id, "sealed_sha256": hex.EncodeToString(sum[:]),
		"allow": p.Allow, "deny": p.Deny, "inject": p.Inject, "gate": p.Gate, "group": "", "env": env,
		"placeholder": "scro-" + id,
	}
}

// sealKey reads the seal key from GET /v1/status, as the vault page does.
func (e *env) sealKey() []byte {
	e.t.Helper()
	_, resp := e.do("GET", "/v1/status", nil)
	s, _ := resp["seal_key"].(string)
	k, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil || len(k) != 65 {
		e.t.Fatalf("status seal_key = %v", resp["seal_key"])
	}
	return k
}

// TestCredentialAdd (C219): the vault page seals a pasted secret to the seal
// key and one credential.add stores it under the vault key and adds it to the
// tokens it names, with one tap and one audit record that names the stored
// ciphertext. The seal key is served only while unlocked, and a seal opens
// only for the credential id it names.
func TestCredentialAdd(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	first, _ := e.setUp()
	_, resp := e.do("GET", "/v1/status", nil)
	if _, ok := resp["seal_key"]; ok {
		t.Fatal("seal_key served while locked")
	}
	e.unlock(first, 3600)
	pk := e.sealKey()
	ts := presets.TypeSafe()
	const id = "typesafe-k3n9x2ab"

	// Two tokens, one of which gains it; mint names no credential.
	mint := tokenMint()
	mint["credentials"], mint["agent_id"] = []string{}, "buildbox"
	buildbox := e.mustAct(mint, first.cred, nil, nil)["id"].(string)
	mint["agent_id"] = "mac"
	mac := e.mustAct(mint, first.cred, nil, nil)["id"].(string)

	enc, ct, _ := vault.SealToKey(pk, vault.AddInfo(id), []byte("ts_live_secret"))
	sealed := map[string]any{"sealed": map[string]any{"enc": webauthn.Base64URL(enc), "ciphertext": webauthn.Base64URL(ct)}}
	add := addAction(id, ts, enc, ct, []string{"TYPESAFE_API_KEY"})
	add["tokens"] = []string{buildbox}

	otherEnc, otherCT, _ := vault.SealToKey(pk, vault.AddInfo("typesafe-other"), []byte("ts_live_secret"))
	for name, c := range map[string]struct {
		edit   func(map[string]any)
		extra  map[string]any
		status int
		code   string
	}{
		"no sealed member":       {func(map[string]any) {}, nil, 400, "bad_request"},
		"an unknown token":       {func(a map[string]any) { a["tokens"] = []string{"AAAAAAAAAAA"} }, sealed, 400, "bad_request"},
		"tokens unsorted":        {func(a map[string]any) { a["tokens"] = []string{"zzzzzzzzzzz", "AAAAAAAAAAA"} }, sealed, 400, "bad_request"},
		"refused name":           {func(a map[string]any) { a["env"] = []string{"PATH"} }, sealed, 400, "bad_request"},
		"an unknown offer":       {func(a map[string]any) { a["offer"] = webauthn.Base64URL(bytes.Repeat([]byte{7}, 16)) }, nil, 404, "not_found"},
		"sealed for another id":  {func(map[string]any) {}, map[string]any{"sealed": map[string]any{"enc": webauthn.Base64URL(otherEnc), "ciphertext": webauthn.Base64URL(otherCT)}}, 400, "bad_request"},
		"ciphertext_sha256 kind": {func(a map[string]any) { a["ciphertext_sha256"] = a["sealed_sha256"]; delete(a, "sealed_sha256") }, sealed, 400, "bad_request"},
	} {
		a := addAction(id, ts, enc, ct, []string{"TYPESAFE_API_KEY"})
		a["tokens"] = []string{buildbox}
		c.edit(a)
		if name == "sealed for another id" {
			// The action names the other seal's hash, so only the open refuses it.
			sum := vault.SealedSHA256(otherEnc, otherCT)
			a["sealed_sha256"] = hex.EncodeToString(sum[:])
		}
		status, resp := e.tryAct(a, first.cred, c.extra)
		wantError(t, name, status, resp, c.status, c.code)
	}
	if len(e.store.Snapshot().Credentials) != 0 {
		t.Fatal("a refused add was stored")
	}

	records := countAudit(t, e)
	out := e.mustAct(add, first.cred, nil, sealed)
	if out["id"] != id || len(out["tokens"].([]any)) != 1 {
		t.Fatalf("add answered %v", out)
	}
	cred, ok := e.store.Credential(id)
	if !ok || cred.Placeholder != "scro-"+id || !slices.Equal(cred.Env, []string{"TYPESAFE_API_KEY"}) {
		t.Fatalf("stored %+v", cred)
	}
	if secret, err := store.OpenCredential(e.vault, cred); err != nil || string(secret) != "ts_live_secret" {
		t.Fatalf("open stored: %q, %v", secret, err)
	}
	h, _ := e.store.Token(buildbox)
	m, _ := e.store.Token(mac)
	if !slices.Equal(h.Credentials, []string{id}) || len(m.Credentials) != 0 {
		t.Fatalf("buildbox %v, mac %v", h.Credentials, m.Credentials)
	}
	if got := countAudit(t, e); got != records+1 {
		t.Fatalf("audit records %d, want %d", got, records+1)
	}
	if err := e.store.Snapshot().CheckRecords(e.vault); err != nil {
		t.Fatal(err)
	}
	if _, err := server.VerifyAudit(e.dir); err != nil {
		t.Fatal(err)
	}
	// The id is taken now.
	status, resp := e.tryAct(add, first.cred, sealed)
	wantError(t, "the same id again", status, resp, 409, "credential_exists")
}

// TestCredentialAddOffer (C219): an offer's sealed key is stored by a
// credential.add that names it, only on the hosts of the offer's preset, and
// the offer moves to stored with what was stored; a lock closes it.
func TestCredentialAddOffer(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	first, _ := e.setUp()
	e.unlock(first, 3600)
	pk := e.sealKey()
	mint := tokenMint()
	mint["credentials"], mint["agent_id"] = []string{}, "buildbox"
	buildbox := e.mustAct(mint, first.cred, nil, nil)["id"].(string)

	offerID := bytes.Repeat([]byte{1}, 16)
	enc, ct, _ := vault.SealToKey(pk, vault.OfferInfo(offerID, "typesafe"), []byte("ts_live_offered"))
	o, err := e.keys.Send(keybox.Offer{ID: offerID, Preset: "typesafe", For: []string{"buildbox"}, Enc: enc, Ciphertext: ct,
		SealedSHA256: vault.SealedSHA256(enc, ct), Sender: keybox.Sender{AgentID: "mac", TokenID: "AAECAwQFBgc", TokenLabel: "Mac"}}, vault.OfferCode)
	if err != nil {
		t.Fatal(err)
	}
	status, list := e.do("GET", "/v1/credential-offers", nil)
	offers, _ := list["offers"].([]any)
	if status != 200 || len(offers) != 1 {
		t.Fatalf("offer list %d %v", status, list)
	}
	view := offers[0].(map[string]any)
	sum := vault.SealedSHA256(enc, ct)
	if view["title"] != "TypeSafe" || view["sealed_sha256"] != hex.EncodeToString(sum[:]) || view["length"] != float64(len("ts_live_offered")) ||
		view["token_label"] != "Mac" || view["agent_id"] != "mac" || view["ciphertext"] != nil || view["enc"] != nil {
		t.Fatalf("offer view %v", view)
	}
	if vault.OfferCode(offerID, sum) != o.Code {
		t.Fatal("the box's code is not the offer code")
	}

	const id = "typesafe-k3n9x2ab"
	add := addAction(id, presets.TypeSafe(), enc, ct, []string{"TYPESAFE_API_KEY"})
	add["tokens"], add["offer"] = []string{buildbox}, webauthn.Base64URL(offerID)
	// A host the preset does not name: a key sent for TypeSafe is attached
	// only on TypeSafe's hosts.
	wide := addAction(id, presets.TypeSafe(), enc, ct, []string{"TYPESAFE_API_KEY"})
	wide["offer"] = webauthn.Base64URL(offerID)
	wide["allow"] = append(slices.Clone(presets.TypeSafe().Allow), allowlist.Rule{Host: "api.openai.com", Methods: []string{"*"}, Path: "/v1/**"})
	wide["inject"] = append(slices.Clone(presets.TypeSafe().Inject), store.Injection{Host: "api.openai.com", Scheme: store.SchemeBearer})
	status, resp := e.do("POST", "/v1/challenges", map[string]any{"action": wide})
	wantError(t, "a host of another preset", status, resp, 400, "bad_request")
	status, resp = e.tryAct(add, first.cred, map[string]any{"sealed": map[string]any{"enc": webauthn.Base64URL(enc), "ciphertext": webauthn.Base64URL(ct)}})
	wantError(t, "an offer and a sealed member", status, resp, 400, "bad_request")

	e.mustAct(add, first.cred, nil, nil)
	stored, err := e.keys.Result(offerID, "AAECAwQFBgc")
	if err != nil || stored.State != keybox.Stored || stored.Result.CredentialID != id || !slices.Equal(stored.Result.Agents, []string{"buildbox"}) {
		t.Fatalf("offer after the add %+v, %v", stored, err)
	}
	if c, _ := e.store.Credential(id); c.ID != id {
		t.Fatal("not stored")
	}

	// An MLKEM768-X25519-sealed offer stores the same way.
	pkPQ, err := e.vault.SealKeyPQ()
	if err != nil {
		t.Fatal(err)
	}
	pqOfferID := bytes.Repeat([]byte{3}, 16)
	pqEnc, pqCT, err := vault.SealToKey(pkPQ, vault.OfferInfo(pqOfferID, "typesafe"), []byte("ts_live_pq_offered"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.keys.Send(keybox.Offer{ID: pqOfferID, Preset: "typesafe", For: []string{"buildbox"}, Enc: pqEnc, Ciphertext: pqCT,
		SealedSHA256: vault.SealedSHA256(pqEnc, pqCT), Sender: keybox.Sender{AgentID: "mac", TokenID: "AAECAwQFBgc", TokenLabel: "Mac"}}, vault.OfferCode); err != nil {
		t.Fatal(err)
	}
	pqAdd := addAction("typesafe-pq123456", presets.TypeSafe(), pqEnc, pqCT, []string{"TYPESAFE_API_KEY"})
	pqAdd["offer"] = webauthn.Base64URL(pqOfferID)
	e.mustAct(pqAdd, first.cred, nil, nil)
	pqCred, ok := e.store.Credential("typesafe-pq123456")
	if !ok {
		t.Fatal("PQ offered credential not stored")
	}
	if secret, err := store.OpenCredential(e.vault, pqCred); err != nil || string(secret) != "ts_live_pq_offered" {
		t.Fatalf("open stored PQ: %q, %v", secret, err)
	}
	if _, list := e.do("GET", "/v1/credential-offers", nil); len(list["offers"].([]any)) != 0 {
		t.Fatal("a stored offer is still listed as waiting")
	}
	again := addAction("typesafe-x8k2m4pq", presets.TypeSafe(), enc, ct, []string{"TYPESAFE_API_KEY"})
	again["offer"] = webauthn.Base64URL(offerID)
	status, resp = e.do("POST", "/v1/challenges", map[string]any{"action": again})
	wantError(t, "a stored offer again", status, resp, 404, "not_found")

	// A lock closes every offer.
	e.keys.Send(keybox.Offer{ID: bytes.Repeat([]byte{2}, 16), Preset: "typesafe", Enc: enc, Ciphertext: ct, SealedSHA256: sum}, vault.OfferCode)
	e.mustAct(map[string]any{"kind": admin.KindVaultLock}, first.cred, nil, nil)
	e.unlock(first, 600)
	if len(e.keys.Offers()) != 0 {
		t.Fatal("an offer outlived the lock")
	}
}

// TestCredentialAddGoogleRootOffer: an offer of the preset gcp carries its
// locations as regions and names its Google root's kind and client, which
// the offer view serves for the vault page to show; credential.add stores
// the key only when it is that root.
func TestCredentialAddGoogleRootOffer(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	first, _ := e.setUp()
	e.unlock(first, 3600)
	pk := e.sealKey()
	root := []byte(`{"type":"authorized_user","client_id":"764086051850.apps.googleusercontent.com","client_secret":"d-FL95Q19q7MQm","refresh_token":"1//0real"}`)
	gcp := presets.GCP().ForRegions([]string{"us-central1"})
	send := func(id byte, named keybox.GoogleRoot) ([]byte, []byte, []byte) {
		offerID := bytes.Repeat([]byte{id}, 16)
		enc, ct, _ := vault.SealToKey(pk, vault.OfferInfo(offerID, "gcp"), root)
		if err := named.Check("gcp"); err != nil {
			t.Fatal(err)
		}
		if _, err := e.keys.Send(keybox.Offer{ID: offerID, Preset: "gcp", Regions: []string{"us-central1"}, GoogleRoot: &named, Enc: enc, Ciphertext: ct,
			SealedSHA256: vault.SealedSHA256(enc, ct)}, vault.OfferCode); err != nil {
			t.Fatal(err)
		}
		return offerID, enc, ct
	}
	offerID, enc, ct := send(6, keybox.GoogleRoot{Type: "authorized_user", ClientID: "764086051850.apps.googleusercontent.com"})
	_, list := e.do("GET", "/v1/credential-offers", nil)
	view := list["offers"].([]any)[0].(map[string]any)
	named, _ := view["google_root"].(map[string]any)
	if view["title"] != "Google Cloud" || named["type"] != "authorized_user" || named["client_id"] != "764086051850.apps.googleusercontent.com" ||
		named["client_email"] != nil || len(view["regions"].([]any)) != 1 {
		t.Fatalf("gcp offer view %v", view)
	}
	const id = "gcp-k3n9x2ab"
	add := addAction(id, gcp, enc, ct, []string{"GOOGLE_OAUTH_ACCESS_TOKEN"})
	add["offer"] = webauthn.Base64URL(offerID)
	e.mustAct(add, first.cred, nil, nil)
	if c, _ := e.store.Credential(id); c.Gate != "gcp" || !slices.ContainsFunc(c.Allow, func(r allowlist.Rule) bool { return r.Host == "us-central1-aiplatform.googleapis.com" }) {
		t.Fatalf("stored %+v", c)
	}

	// The same root offered under another client: the tap is refused.
	otherID, enc, ct := send(7, keybox.GoogleRoot{Type: "authorized_user", ClientID: "another.apps.googleusercontent.com"})
	other := addAction("gcp-x8k2m4pq", gcp, enc, ct, []string{"GOOGLE_OAUTH_ACCESS_TOKEN"})
	other["offer"] = webauthn.Base64URL(otherID)
	other["placeholder"] = "scro-gcp-x8k2m4pq"
	status, resp := e.tryAct(other, first.cred, nil)
	wantError(t, "a root the offer does not name", status, resp, 400, "bad_request")
	if msg, _ := resp["message"].(string); !strings.Contains(msg, "not the Google root the offer names: its kind or client differs") {
		t.Fatalf("message %q", msg)
	}
	for _, bad := range []keybox.GoogleRoot{{Type: "authorized_user"}, {Type: "service_account", ClientID: "x"}, {Type: "external_account", ClientID: "x"}, {Type: "authorized_user", ClientID: "a b"}} {
		if bad.Check("gcp") == nil {
			t.Errorf("%+v passes Check", bad)
		}
	}
}

// TestCredentialAddAzureRootOffer: credential.add stores an offered Azure root
// only when it is the service principal the vault page showed, with its tenant
// and client id beside it, which the setup lines print; credential.replace
// moves both to the new root's.
func TestCredentialAddAzureRootOffer(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	first, _ := e.setUp()
	e.unlock(first, 3600)
	pk := e.sealKey()
	const tenant, client, client2 = "11111111-2222-3333-4444-555555555555", "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee", "ffffffff-bbbb-cccc-dddd-eeeeeeeeeeee"
	preset := presets.Azure().ForRegions([]string{"my-vault"})
	send := func(n byte, holds, named, replaces string) ([]byte, []byte, []byte) {
		offerID := bytes.Repeat([]byte{n}, 16)
		enc, ct, _ := vault.SealToKey(pk, vault.OfferInfo(offerID, "azure"), []byte(`{"tenant":"`+tenant+`","appId":"`+holds+`","password":"s3cret"}`))
		if _, err := e.keys.Send(keybox.Offer{ID: offerID, Preset: "azure", Regions: []string{"my-vault"}, Replaces: replaces, Enc: enc, Ciphertext: ct,
			AzureRoot: &keybox.AzureRoot{Type: "client_secret", TenantID: tenant, ClientID: named}, SealedSHA256: vault.SealedSHA256(enc, ct)}, vault.OfferCode); err != nil {
			t.Fatal(err)
		}
		return offerID, enc, ct
	}
	const id = "azure-k3n9x2ab"
	wrong, enc, ct := send(6, client2, client, "")
	add := addAction(id, preset, enc, ct, preset.Env)
	add["offer"] = webauthn.Base64URL(wrong)
	status, resp := e.tryAct(add, first.cred, nil)
	wantError(t, "a root the offer does not name", status, resp, 400, "bad_request")
	if msg, _ := resp["message"].(string); !strings.Contains(msg, "its kind, tenant or client differs") {
		t.Fatalf("message %q", msg)
	}

	offerID, enc, ct := send(7, client, client, "")
	add = addAction(id, preset, enc, ct, preset.Env)
	add["offer"] = webauthn.Base64URL(offerID)
	e.mustAct(add, first.cred, nil, nil)
	stored := func() store.Credential {
		c, ok := e.store.Credential(id)
		if !ok {
			t.Fatal("not stored")
		}
		return c
	}
	if c := stored(); c.Gate != "azure" || c.Azure == nil || *c.Azure != (store.AzureIdentity{TenantID: tenant, ClientID: client}) || c.Hint.ProviderID != client || c.Hint.Last4 != "" {
		t.Fatalf("stored %+v", c)
	}
	if lines := presets.PresetLines(presets.Azure(), []store.Credential{stored()}, false); !slices.Contains(lines, "export AZURE_CLIENT_ID="+client) || !slices.Contains(lines, "export AZURE_TENANT_ID="+tenant) {
		t.Fatalf("setup lines %q", lines)
	}

	offerID, enc, ct = send(8, client2, client2, id)
	sum := vault.SealedSHA256(enc, ct)
	e.mustAct(map[string]any{"kind": admin.KindCredentialReplace, "id": id, "sealed_sha256": hex.EncodeToString(sum[:]), "offer": webauthn.Base64URL(offerID)}, first.cred, nil, nil)
	if c := stored(); c.Azure.ClientID != client2 || c.Hint.ProviderID != client2 {
		t.Fatalf("replaced %+v", c)
	}
}

// TestCredentialAddActionOff: with SCRO_PROXY_TOKEN_SET_CREDENTIALS=off a
// credential.add with tokens is refused at the challenge already (D135),
// and one without tokens stores.
// TestCredentialAddCustomOffer (C297): a Custom offer's key is stored with
// the offer's own hosts, rules, injection and placeholder names, and only
// on its hosts; the offer view carries them for the vault page to show in
// red, and its title is its first host.
func TestCredentialAddCustomOffer(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	first, _ := e.setUp()
	e.unlock(first, 3600)
	pk := e.sealKey()
	mint := tokenMint()
	mint["credentials"], mint["agent_id"] = []string{}, "buildbox"
	buildbox := e.mustAct(mint, first.cred, nil, nil)["id"].(string)

	offerID := bytes.Repeat([]byte{5}, 16)
	enc, ct, _ := vault.SealToKey(pk, vault.OfferInfo(offerID, presets.Custom), []byte("pw_offered"))
	allow := []allowlist.Rule{{Host: "team.example.com", Methods: []string{"GET"}, Path: "/api/**"}}
	inject := []store.Injection{{Host: "team.example.com", Scheme: store.SchemeBearer}}
	offer := keybox.Offer{ID: offerID, Preset: presets.Custom, For: []string{"buildbox"}, Hosts: []string{"team.example.com"}, Allow: allow,
		Inject: inject, Env: []string{"TEAM_API_KEY"}, Enc: enc, Ciphertext: ct, SealedSHA256: vault.SealedSHA256(enc, ct)}
	if err := admin.CheckCustomOffer(offer); err != nil {
		t.Fatal(err)
	}
	if _, err := e.keys.Send(offer, vault.OfferCode); err != nil {
		t.Fatal(err)
	}
	_, list := e.do("GET", "/v1/credential-offers", nil)
	view := list["offers"].([]any)[0].(map[string]any)
	if view["title"] != "team.example.com" || view["preset"] != presets.Custom || len(view["hosts"].([]any)) != 1 || len(view["inject"].([]any)) != 1 ||
		len(view["env"].([]any)) != 1 || len(view["deny"].([]any)) != 0 || len(view["drop_deny"].([]any)) != 0 {
		t.Fatalf("custom offer view %v", view)
	}

	const id = "custom-k3n9x2ab"
	sum := vault.SealedSHA256(enc, ct)
	add := map[string]any{
		"kind": admin.KindCredentialAdd, "id": id, "sealed_sha256": hex.EncodeToString(sum[:]),
		"allow": allow, "deny": []allowlist.Rule{}, "inject": inject, "gate": "", "group": "", "env": []string{"TEAM_API_KEY"},
		"placeholder": "scro-" + id, "tokens": []string{buildbox}, "offer": webauthn.Base64URL(offerID),
	}
	wide := map[string]any{}
	for k, v := range add {
		wide[k] = v
	}
	wide["allow"] = append(slices.Clone(allow), allowlist.Rule{Host: "api.openai.com", Methods: []string{"*"}, Path: "/v1/**"})
	wide["inject"] = append(slices.Clone(inject), store.Injection{Host: "api.openai.com", Scheme: store.SchemeBearer})
	status, resp := e.do("POST", "/v1/challenges", map[string]any{"action": wide})
	wantError(t, "a host the custom offer does not name", status, resp, 400, "bad_request")

	e.mustAct(add, first.cred, nil, nil)
	c, _ := e.store.Credential(id)
	if c.ID != id || c.Gate != "" || !slices.Equal(c.Env, []string{"TEAM_API_KEY"}) || len(c.Inject) != 1 || c.Inject[0].Host != "team.example.com" {
		t.Fatalf("stored %+v", c)
	}
	if stored, err := e.keys.Result(offerID, ""); err != nil || stored.State != keybox.Stored || !slices.Equal(stored.Result.Env, []string{"TEAM_API_KEY"}) {
		t.Fatalf("offer after the add %+v, %v", stored, err)
	}
}

func TestCredentialAddActionOff(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.setCredentialsOff = true
	e.open()
	first, _ := e.setUp()
	e.unlock(first, 3600)
	mint := tokenMint()
	mint["credentials"] = []string{}
	tok := e.mustAct(mint, first.cred, nil, nil)["id"].(string)
	pk := e.sealKey()
	enc, ct, _ := vault.SealToKey(pk, vault.AddInfo("typesafe-k3n9x2ab"), []byte("ts_live_secret"))
	add := addAction("typesafe-k3n9x2ab", presets.TypeSafe(), enc, ct, []string{"TYPESAFE_API_KEY"})
	add["tokens"] = []string{tok}
	status, resp := e.do("POST", "/v1/challenges", map[string]any{"action": add})
	wantError(t, "tokens while set_credentials is off", status, resp, 403, "action_off")
	delete(add, "tokens")
	e.mustAct(add, first.cred, nil, map[string]any{"sealed": map[string]any{"enc": webauthn.Base64URL(enc), "ciphertext": webauthn.Base64URL(ct)}})
}

// tryAct asks for a challenge and, when one is issued, signs and sends the
// action: the answer is the challenge's refusal or the action's.
func (e *env) tryAct(action map[string]any, signer *softpasskey.Credential, extra map[string]any) (int, map[string]any) {
	e.t.Helper()
	status, resp := e.do("POST", "/v1/challenges", map[string]any{"action": action})
	if status != 200 {
		return status, resp
	}
	nonce, _ := base64.RawURLEncoding.DecodeString(resp["nonce"].(string))
	ch, _ := base64.RawURLEncoding.DecodeString(resp["challenge"].(string))
	return e.do("POST", "/v1/actions", e.request(action, issued{nonce, ch}, signer, nil, extra))
}

// TestCredentialReplaceOffer: credential.replace
// rotates a stored credential's secret in place from a waiting replace offer,
// keeping its id, rules, gate, placeholder names, label, folder and tokens,
// and verifying in the audit log; CheckOfferOverlap catches placeholder clashes
// while respecting GatePicks.
func TestCredentialReplaceOffer(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	first, _ := e.setUp()
	e.unlock(first, 3600)
	box := e.keys

	// Store an initial TypeSafe credential and attach it to a token.
	const id = "typesafe-k3n9x2ab"
	ts := presets.TypeSafe()
	enc1, ct1, err := vault.SealToKey(e.sealKey(), vault.AddInfo(id), []byte("ts_live_initial"))
	if err != nil {
		t.Fatal(err)
	}
	add := addAction(id, ts, enc1, ct1, ts.Env)
	add["label"] = "work"
	add["folder"] = "team"
	e.mustAct(add, first.cred, nil, map[string]any{"sealed": map[string]any{"enc": webauthn.Base64URL(enc1), "ciphertext": webauthn.Base64URL(ct1)}})
	mintResp := e.mustAct(map[string]any{
		"kind": admin.KindTokenMint, "agent_id": "buildbox", "credentials": []string{id}, "ttl_s": 3600, "source_cidrs": []string{"127.0.0.1/32"},
	}, first.cred, nil, nil)
	tokID := mintResp["id"].(string)

	// CheckOfferOverlap catches a second TypeSafe key on buildbox with the default name,
	// allows one with its own --env, and respects GatePicks for GitHub.
	if ov := e.h.CheckOfferOverlap("typesafe", nil, []string{"buildbox"}); ov == nil || ov.Code != "name_taken" || ov.CredentialID != id {
		t.Fatalf("CheckOfferOverlap(typesafe, nil, [buildbox]) = %+v, want name_taken for %s", ov, id)
	}
	if ov := e.h.CheckOfferOverlap("typesafe", []string{"OTHER_TYPESAFE_KEY"}, []string{"buildbox"}); ov != nil {
		t.Fatalf("CheckOfferOverlap with distinct env = %+v, want nil", ov)
	}

	// Send a replace offer targeting id.
	offerID := []byte("0123456789abcdef")
	enc2, ct2, err := vault.SealToKey(e.sealKey(), vault.OfferInfo(offerID, "typesafe"), []byte("ts_live_rotated"))
	if err != nil {
		t.Fatal(err)
	}
	sum2 := vault.SealedSHA256(enc2, ct2)
	sent, err := box.Send(keybox.Offer{
		ID: offerID, Preset: "typesafe", Replaces: id,
		Enc: enc2, Ciphertext: ct2, SealedSHA256: sum2,
		Sender: keybox.Sender{AgentID: "mac", TokenID: tokID},
	}, vault.OfferCode)
	if err != nil {
		t.Fatal(err)
	}

	// Replacing another id with this offer is refused at the challenge.
	status, resp := e.tryAct(map[string]any{
		"kind": admin.KindCredentialReplace, "id": "typesafe-other", "sealed_sha256": hex.EncodeToString(sum2[:]), "offer": webauthn.Base64URL(sent.ID),
	}, first.cred, nil)
	wantError(t, "replace unknown id", status, resp, http.StatusNotFound, "not_found")

	// Replacing id succeeds with one tap, keeps label/folder/env/tokens, updates secret and offer result, and passes audit verification.
	repResp := e.mustAct(map[string]any{
		"kind": admin.KindCredentialReplace, "id": id, "sealed_sha256": hex.EncodeToString(sum2[:]), "offer": webauthn.Base64URL(sent.ID),
	}, first.cred, nil, nil)
	if repResp["id"] != id {
		t.Fatalf("replace response id = %v, want %s", repResp["id"], id)
	}
	st := e.store.Snapshot()
	var got store.Credential
	for _, c := range st.Credentials {
		if c.ID == id {
			got = c
		}
	}
	if got.Label != "work" || got.Folder != "team" || len(got.Env) != 1 || got.Env[0] != "TYPESAFE_API_KEY" {
		t.Fatalf("stored credential metadata changed after replace: %+v", got)
	}
	secret, err := store.OpenCredential(e.vault, got)
	if err != nil {
		t.Fatal(err)
	}
	if string(secret) != "ts_live_rotated" {
		t.Fatalf("opened secret = %q, want ts_live_rotated", string(secret))
	}
	resOffer, err := box.Result(offerID, tokID)
	if err != nil || resOffer.State != keybox.Stored || resOffer.Result == nil || resOffer.Result.CredentialID != id {
		t.Fatalf("offer result after replace = %+v, err=%v", resOffer, err)
	}
	if _, _, err := audit.Verify(filepath.Join(e.dir, "audit.jsonl")); err != nil {
		t.Fatalf("audit.Verify failed after credential.replace: %v", err)
	}
}

// TestReplaceAskOnlyCoversAskHosts verifies that credential.replace checks
// stored.Ask hosts (such as pypi's upload.pypi.org) against a custom offer's
// Hosts, refusing offers that omit them and accepting offers that cover them.
func TestReplaceAskOnlyCoversAskHosts(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	first, _ := e.setUp()
	e.unlock(first, 3600)
	pk := e.sealKey()
	pypi := presets.PyPI()
	const id = "custom-pypiask1"
	enc, ct, err := vault.SealToKey(pk, vault.AddInfo(id), []byte("pypi-initial-token"))
	if err != nil {
		t.Fatal(err)
	}
	sum := vault.SealedSHA256(enc, ct)
	e.mustAct(map[string]any{
		"kind": admin.KindCredentialAdd, "id": id, "sealed_sha256": hex.EncodeToString(sum[:]),
		"allow": pypi.Allow, "ask": pypi.Ask, "deny": pypi.Deny, "inject": pypi.Inject,
		"gate": "", "group": "", "env": pypi.Env, "placeholder": "scro-" + id,
	}, first.cred, nil, map[string]any{"sealed": map[string]any{"enc": webauthn.Base64URL(enc), "ciphertext": webauthn.Base64URL(ct)}})

	offerCustom := func(offerID []byte, host, secret string) [32]byte {
		t.Helper()
		oe, oc, err := vault.SealToKey(pk, vault.OfferInfo(offerID, presets.Custom), []byte(secret))
		if err != nil {
			t.Fatal(err)
		}
		sum := vault.SealedSHA256(oe, oc)
		if _, err := e.keys.Send(keybox.Offer{
			ID: offerID, Preset: presets.Custom, Hosts: []string{host},
			Allow:  []allowlist.Rule{{Host: host, Methods: []string{"POST"}, Path: "/legacy"}},
			Inject: []store.Injection{{Host: host, Scheme: store.SchemeBasic, Name: "__token__"}},
			Label:  "pypi-rotated", Enc: oe, Ciphertext: oc, SealedSHA256: sum,
		}, vault.OfferCode); err != nil {
			t.Fatal(err)
		}
		return sum
	}

	missID := bytes.Repeat([]byte{0x41}, keybox.IDSize)
	missSum := offerCustom(missID, "other.example.com", "pypi-miss-token")
	status, resp := e.do("POST", "/v1/challenges", map[string]any{"action": map[string]any{
		"kind": admin.KindCredentialReplace, "id": id, "sealed_sha256": hex.EncodeToString(missSum[:]), "offer": webauthn.Base64URL(missID),
	}})
	wantError(t, "custom offer omitting ask-only host", status, resp, http.StatusBadRequest, "bad_request")

	hitID := bytes.Repeat([]byte{0x42}, keybox.IDSize)
	hitSum := offerCustom(hitID, "upload.pypi.org", "pypi-hit-token")
	e.mustAct(map[string]any{
		"kind": admin.KindCredentialReplace, "id": id, "sealed_sha256": hex.EncodeToString(hitSum[:]), "offer": webauthn.Base64URL(hitID),
	}, first.cred, nil, nil)
	got, ok := e.store.Credential(id)
	if !ok {
		t.Fatalf("missing credential %s", id)
	}
	if secret, err := store.OpenCredential(e.vault, got); err != nil || string(secret) != "pypi-hit-token" {
		t.Fatalf("opened secret = %q, %v; want pypi-hit-token", string(secret), err)
	}
}

// TestCredentialAddLlmOfferGate verifies that a credential offer carrying
// gate "llm" exposes gate in GET /v1/credential-offers and rejects a
// credential.add whose gate does not match the offer's gate.
func TestCredentialAddLlmOfferGate(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	first, _ := e.setUp()
	e.unlock(first, 3600)
	box := e.keys
	oa := presets.OpenAI()
	offerID := []byte("fedcba9876543210")
	enc, ct, err := vault.SealToKey(e.sealKey(), vault.OfferInfo(offerID, "openai"), []byte("sk-live-openai"))
	if err != nil {
		t.Fatal(err)
	}
	sum := vault.SealedSHA256(enc, ct)
	if _, err := box.Send(keybox.Offer{
		ID: offerID, Preset: "openai", Label: "work", Gate: "llm",
		Enc: enc, Ciphertext: ct, SealedSHA256: sum,
		Sender: keybox.Sender{AgentID: "mac", TokenID: "AAAAAAAAAAA"},
	}, vault.OfferCode); err != nil {
		t.Fatal(err)
	}
	status, list := e.do("GET", "/v1/credential-offers", nil)
	if status != http.StatusOK {
		t.Fatalf("GET /v1/credential-offers = %d %v", status, list)
	}
	offers := list["offers"].([]any)
	if len(offers) != 1 || offers[0].(map[string]any)["gate"] != "llm" {
		t.Fatalf("offer view missing gate llm: %v", offers)
	}

	const id = "openai-llm12345"
	bad := addAction(id, oa, enc, ct, oa.Env)
	bad["offer"] = webauthn.Base64URL(offerID)
	bad["gate"] = ""
	status, resp := e.tryAct(bad, first.cred, nil)
	wantError(t, "offer gate mismatch", status, resp, http.StatusBadRequest, "bad_request")

	good := addAction(id, oa, enc, ct, oa.Env)
	good["offer"] = webauthn.Base64URL(offerID)
	good["gate"], good["group"] = "llm", "llm"
	e.mustAct(good, first.cred, nil, nil)
	cred, ok := e.store.Credential(id)
	if !ok || cred.Gate != "llm" || cred.Group != "llm" {
		t.Fatalf("stored credential = %+v, ok=%v", cred, ok)
	}
}

func TestCredentialAddCustomOfferAsk(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	first, _ := e.setUp()
	e.unlock(first, 3600)
	offerID := []byte("0123456789abcdef")
	enc, ct, err := vault.SealToKey(e.sealKey(), vault.OfferInfo(offerID, presets.Custom), []byte("tok-custom-ask"))
	if err != nil {
		t.Fatal(err)
	}
	sum := vault.SealedSHA256(enc, ct)
	allowRules := []allowlist.Rule{{Host: "team.example.com", Methods: []string{"GET"}, Path: "/api/**"}}
	askRules := []allowlist.Rule{{Host: "team.example.com", Methods: []string{"DELETE"}, Path: "/api/devices/*"}}
	denyRules := []allowlist.Rule{{Host: "team.example.com", Methods: []string{"*"}, Path: "/api/admin/**"}}
	inject := []store.Injection{{Host: "team.example.com", Scheme: "bearer"}}
	if _, err := e.keys.Send(keybox.Offer{
		ID: offerID, Preset: presets.Custom, Label: "team",
		Hosts: []string{"team.example.com"}, Allow: allowRules, Ask: askRules, Deny: denyRules,
		Inject: inject, Env: []string{"TEAM_API_KEY"},
		Enc: enc, Ciphertext: ct, SealedSHA256: sum,
		Sender: keybox.Sender{AgentID: "mac", TokenID: "AAAAAAAAAAA"},
	}, vault.OfferCode); err != nil {
		t.Fatal(err)
	}
	status, list := e.do("GET", "/v1/credential-offers", nil)
	if status != http.StatusOK {
		t.Fatalf("GET /v1/credential-offers = %d %v", status, list)
	}
	offers := list["offers"].([]any)
	if len(offers) != 1 {
		t.Fatalf("offers = %v", offers)
	}
	offerView := offers[0].(map[string]any)
	gotAsk, ok := offerView["ask"].([]any)
	if !ok || len(gotAsk) != 1 {
		t.Fatalf("offer view missing ask rules: %v", offerView)
	}

	const id = "custom-ask12345"
	act := map[string]any{
		"kind": admin.KindCredentialAdd, "id": id, "sealed_sha256": hex.EncodeToString(sum[:]),
		"allow": allowRules, "ask": askRules, "deny": denyRules, "inject": inject,
		"gate": "", "group": "", "env": []string{"TEAM_API_KEY"},
		"placeholder": "scro-" + id, "offer": webauthn.Base64URL(offerID),
	}
	e.mustAct(act, first.cred, nil, nil)
	cred, ok := e.store.Credential(id)
	if !ok || len(cred.Ask) != 1 || cred.Ask[0].Path != "/api/devices/*" {
		t.Fatalf("stored credential = %+v, ok=%v", cred, ok)
	}
}
