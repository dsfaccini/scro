package admin_test

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/dsfaccini/scro/proxy/internal/admin"
	"github.com/dsfaccini/scro/proxy/internal/allowlist"
	"github.com/dsfaccini/scro/proxy/internal/keybox"
	"github.com/dsfaccini/scro/proxy/internal/presets"
	"github.com/dsfaccini/scro/proxy/internal/server"
	"github.com/dsfaccini/scro/proxy/internal/store"
	"github.com/dsfaccini/scro/proxy/internal/vault"
	"github.com/dsfaccini/scro/proxy/internal/webauthn"
)

const fieldsHost = "api.example.com"

func twoKeyFields() []store.Field {
	return []store.Field{
		{Name: "client_id", Kind: store.FieldIdentifier, Value: "abc.access", Env: "EXAMPLE_CLIENT_ID"},
		{Name: "app_key", Kind: store.FieldSecret, Env: "EXAMPLE_APP_KEY"},
		{Name: "pin", Kind: store.FieldSecret},
	}
}

func fieldsInject(place ...store.Placement) []store.Injection {
	return []store.Injection{{Host: fieldsHost, Scheme: store.SchemeFields, Place: append([]store.Placement{
		{In: store.PlaceHeader, Name: "X-Client-Id", Value: "{client_id}"},
		{In: store.PlaceHeader, Name: "X-App-Key", Value: "{app_key}"},
	}, place...)}}
}

var pinQuery = store.Placement{In: store.PlaceQuery, Name: "pin", Value: "{pin}"}

// fieldsAdd is a credential.add of the two-key credential sealed as enc and ct.
func fieldsAdd(id string, enc, ct []byte) map[string]any {
	sum := vault.SealedSHA256(enc, ct)
	return map[string]any{
		"kind": admin.KindCredentialAdd, "id": id, "sealed_sha256": hex.EncodeToString(sum[:]),
		"allow": []allowlist.Rule{{Host: fieldsHost, Methods: []string{"GET"}, Path: "/**"}}, "deny": []allowlist.Rule{},
		"inject": fieldsInject(pinQuery), "fields": twoKeyFields(), "gate": "", "group": "",
		"env": []string{"EXAMPLE_APP_KEY", "EXAMPLE_CLIENT_ID"}, "placeholder": "scro-" + id,
	}
}

// TestCredentialFields: one credential.add stores a credential with several
// fields, whose secret must hold exactly the secret ones; its rules and its
// secret change afterwards, its names do not, and the audit log verifies.
func TestCredentialFields(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	first, _ := e.setUp()
	e.unlock(first, 3600)
	pk := e.sealKey()
	seal := func(id, secret string) ([]byte, []byte, map[string]any) {
		t.Helper()
		enc, ct, err := vault.SealToKey(pk, vault.AddInfo(id), []byte(secret))
		if err != nil {
			t.Fatal(err)
		}
		return enc, ct, map[string]any{"sealed": map[string]any{"enc": webauthn.Base64URL(enc), "ciphertext": webauthn.Base64URL(ct)}}
	}

	const id = "custom-k3n9x2ab"
	enc, ct, sealed := seal(id, `{"app_key":"value-one"}`)
	status, resp := e.tryAct(fieldsAdd(id, enc, ct), first.cred, sealed)
	wantError(t, "a secret that lacks a field", status, resp, 400, "bad_request")
	if b, _ := json.Marshal(resp); strings.Contains(string(b), "value-one") {
		t.Fatal("the refusal carries the secret")
	}
	enc, ct, sealed = seal(id, `{"app_key":"value-one","pin":"1234"}`)
	for name, edit := range map[string]func(map[string]any){
		"no fields":           func(a map[string]any) { delete(a, "fields") },
		"names not of fields": func(a map[string]any) { a["env"] = []string{"EXAMPLE_APP_KEY"} },
		"a secret field unused": func(a map[string]any) {
			a["inject"] = fieldsInject()
		},
		"a listed secret": func(a map[string]any) {
			f := twoKeyFields()
			f[2].Value = "1234"
			a["fields"] = f
		},
	} {
		a := fieldsAdd(id, enc, ct)
		edit(a)
		status, resp := e.do("POST", "/v1/challenges", map[string]any{"action": a})
		wantError(t, name, status, resp, 400, "bad_request")
	}
	e.mustAct(fieldsAdd(id, enc, ct), first.cred, nil, sealed)
	c, _ := e.store.Credential(id)
	if !slices.Equal(c.Fields, twoKeyFields()) || len(c.Inject) != 1 || len(c.Inject[0].Place) != 3 || c.Hint != (store.KeyHint{}) {
		t.Fatalf("stored %+v", c)
	}

	// The rules change only with every field still used, and the names never.
	rules := func(place ...store.Placement) map[string]any {
		return setRules(id, c.Allow, []allowlist.Rule{}, fieldsInject(place...))
	}
	status, resp = e.do("POST", "/v1/challenges", map[string]any{"action": rules()})
	wantError(t, "rules that use no pin", status, resp, 400, "bad_request")
	e.mustAct(rules(store.Placement{In: store.PlaceHeader, Name: "X-Pin", Value: "{pin}"}), first.cred, nil, nil)
	status, resp = e.do("POST", "/v1/challenges", map[string]any{"action": map[string]any{"kind": admin.KindCredentialSetEnv, "id": id, "env": []string{"OTHER"}}})
	wantError(t, "other names", status, resp, 400, "bad_request")

	// A replacement offer holds the same secret fields.
	offer := func(n byte, secret string) map[string]any {
		t.Helper()
		offerID := slices.Repeat([]byte{n}, keybox.IDSize)
		enc, ct, err := vault.SealToKey(pk, vault.OfferInfo(offerID, presets.Custom), []byte(secret))
		if err != nil {
			t.Fatal(err)
		}
		sum := vault.SealedSHA256(enc, ct)
		if _, err := e.keys.Send(keybox.Offer{ID: offerID, Preset: presets.Custom, Replaces: id, Enc: enc, Ciphertext: ct, SealedSHA256: sum}, vault.OfferCode); err != nil {
			t.Fatal(err)
		}
		return map[string]any{"kind": admin.KindCredentialReplace, "id": id, "sealed_sha256": hex.EncodeToString(sum[:]), "offer": webauthn.Base64URL(offerID)}
	}
	status, resp = e.tryAct(offer(1, "plain"), first.cred, nil)
	wantError(t, "a replacement with one secret", status, resp, 400, "bad_request")
	e.mustAct(offer(2, `{"pin":"5678","app_key":"value-two"}`), first.cred, nil, nil)
	c, _ = e.store.Credential(id)
	secret, err := store.OpenCredential(e.vault, c)
	if err != nil {
		t.Fatal(err)
	}
	if v, err := store.FieldValues(c, secret); err != nil || v["pin"] != "5678" || v["client_id"] != "abc.access" {
		t.Fatalf("fields after the replacement: %v", err)
	}

	if _, err := server.VerifyAudit(e.dir); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"audit.jsonl", "state.json"} {
		b, err := os.ReadFile(filepath.Join(e.dir, name))
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(b), "value-one") || strings.Contains(string(b), "value-two") {
			t.Errorf("%s holds a secret field", name)
		}
	}
}

// TestPutManyFields: credential.put and credential.put_many take fields under
// the same checks, and their audit records verify.
func TestPutManyFields(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	first, vaultKey := e.setUp()
	e.unlock(first, 3600)
	item := func(id, host, secret string) bulkItem {
		p := presets.Preset{Allow: []allowlist.Rule{{Host: host, Methods: []string{"GET"}, Path: "/**"}}, Deny: []allowlist.Rule{},
			Inject: fieldsInject(pinQuery), Env: []string{"EXAMPLE_APP_KEY", "EXAMPLE_CLIENT_ID"}}
		p.Inject[0].Host = host
		it := presetItem(t, vaultKey, id, p, secret, false)
		it.fields["fields"], it.fields["placeholder"] = twoKeyFields(), "scro-"+id
		return it
	}
	const good = `{"app_key":"value-one","pin":"1234"}`
	action, extra := putMany(item("custom-a", "a.example.com", good), item("custom-b", "b.example.com", "plain"))
	status, resp := e.tryAct(action, first.cred, extra)
	wantError(t, "an item whose secret holds no fields", status, resp, 400, "bad_request")
	action, extra = putMany(item("custom-a", "a.example.com", good), item("custom-b", "b.example.com", good))
	e.mustAct(action, first.cred, nil, extra)

	one := item("custom-a", "a.example.com", `{"app_key":"value-two","pin":"1234"}`)
	one.fields["kind"], one.fields["replaces"] = admin.KindCredentialPut, true
	e.mustAct(one.fields, first.cred, nil, map[string]any{"ciphertext": webauthn.Base64URL(one.ciphertext)})
	c, _ := e.store.Credential("custom-a")
	secret, err := store.OpenCredential(e.vault, c)
	if err != nil {
		t.Fatal(err)
	}
	if v, err := store.FieldValues(c, secret); err != nil || v["app_key"] != "value-two" {
		t.Fatalf("fields after the put: %v", err)
	}
	if _, err := server.VerifyAudit(e.dir); err != nil {
		t.Fatal(err)
	}
}

// TestCustomOfferFields: a Custom offer carries its fields to the vault page.
func TestCustomOfferFields(t *testing.T) {
	t.Parallel()
	o := keybox.Offer{Preset: presets.Custom, Hosts: []string{fieldsHost}, Allow: []allowlist.Rule{{Host: fieldsHost, Methods: []string{"GET"}, Path: "/**"}},
		Inject: fieldsInject(pinQuery), Env: []string{"EXAMPLE_APP_KEY", "EXAMPLE_CLIENT_ID"}, Fields: twoKeyFields()}
	if err := admin.CheckCustomOffer(o); err != nil {
		t.Fatal(err)
	}
	o.Fields = nil
	if err := admin.CheckCustomOffer(o); err == nil {
		t.Fatal("an offer whose placements name no field was accepted")
	}
}
