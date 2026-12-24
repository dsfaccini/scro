package admin_test

import (
	"bytes"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/dsfaccini/scro/proxy/internal/admin"
	"github.com/dsfaccini/scro/proxy/internal/presets"
	"github.com/dsfaccini/scro/proxy/internal/server"
	"github.com/dsfaccini/scro/proxy/internal/store"
	"github.com/dsfaccini/scro/proxy/internal/vault"
	"github.com/dsfaccini/scro/proxy/internal/webauthn"
)

func setCredentialLabel(id, label string) map[string]any {
	return map[string]any{"kind": admin.KindCredentialSetLabel, "id": id, "label": label}
}

// TestCredentialIDsNeverReused (C149): a put of a new credential takes an id
// no stored credential has and no deleted one had, and says it is new; a put
// that replaces says so and keeps the id. Deleting a credential retires its
// id for good, through a lock and a restart.
func TestCredentialIDsNeverReused(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	first, vaultKey := e.setUp()
	e.unlock(first, 3600)
	const id = "github-k3n9x2ab"
	put := func(secret string, members map[string]any) (int, map[string]any) {
		ct, _ := vault.SealCredential(vaultKey, id, []byte(secret))
		a := credentialPut(id, ct)
		a["group"] = "github"
		for k, v := range members {
			a[k] = v
		}
		return e.act(a, first.cred, nil, map[string]any{"ciphertext": webauthn.Base64URL(ct)})
	}

	if status, resp := put("ghp_first", map[string]any{"replaces": true}); status != 404 || resp["error"] != "not_found" {
		t.Fatalf("replace of an id never stored: %d %v", status, resp)
	}
	if status, resp := put("ghp_first", nil); status != 200 {
		t.Fatalf("new credential: %d %v", status, resp)
	}
	first1, _ := e.store.Credential(id)
	if status, resp := put("ghp_second", nil); status != 409 || resp["error"] != "credential_exists" {
		t.Fatalf("new credential over a stored id: %d %v", status, resp)
	}
	if c, _ := e.store.Credential(id); c.Stamp() != first1.Stamp() {
		t.Fatal("a refused put changed the stored secret")
	}
	if status, resp := put("ghp_second", map[string]any{"replaces": true}); status != 200 {
		t.Fatalf("replace: %d %v", status, resp)
	}
	replaced, _ := e.store.Credential(id)
	if replaced.ID != id || replaced.Stamp() == first1.Stamp() {
		t.Fatalf("replace = %s stamp %s, want the same id and a new stamp", replaced.ID, replaced.Stamp())
	}
	if secret, err := store.OpenCredential(e.vault, replaced); err != nil || string(secret) != "ghp_second" {
		t.Fatalf("replaced secret = %q, %v", secret, err)
	}

	records := countAudit(t, e)
	e.mustAct(map[string]any{"kind": admin.KindCredentialDelete, "id": id}, first.cred, nil, nil)
	if got := e.store.Snapshot().RetiredCredentialIDs; !slices.Equal(got, []string{id}) {
		t.Fatalf("retired = %v, want [%s]", got, id)
	}
	_, list := e.do("GET", "/v1/credentials", nil)
	if got := list["retired_credential_ids"]; !reflect.DeepEqual(got, []any{id}) {
		t.Fatalf("credentials view retired_credential_ids = %v", got)
	}
	refusedNew := func(when string) {
		t.Helper()
		status, resp := put("ghp_third", nil)
		wantError(t, when+": put of a retired id", status, resp, 409, "credential_id_retired")
		status, resp = put("ghp_third", map[string]any{"replaces": true})
		wantError(t, when+": replace of a retired id", status, resp, 404, "not_found")
		a, x := putMany(presetItem(t, vaultKey, id, presets.OpenAI(), "sk-third", false))
		status, resp = e.act(a, first.cred, nil, x)
		wantError(t, when+": put_many of a retired id", status, resp, 409, "credential_id_retired")
	}
	refusedNew("unlocked")
	if got := countAudit(t, e); got != records+1 {
		t.Fatalf("refused puts wrote %d audit records", got-records-1)
	}

	e.mustAct(map[string]any{"kind": admin.KindVaultLock}, first.cred, nil, nil)
	e.open()
	e.unlock(first, 3600)
	refusedNew("after a lock and a restart")
	if err := e.store.Snapshot().CheckRecords(e.vault); err != nil {
		t.Fatal(err)
	}
	if _, err := server.VerifyAudit(e.dir); err != nil {
		t.Fatal(err)
	}
}

// TestCredentialLabel (C149): a credential's display label is set by the put
// of a new credential or by credential.set_label, and is no part of the
// record that credential.put signs: setting it keeps the record MAC, the
// sealed secret, the credential stamp and updated_at, and a put that
// replaces keeps it and may not carry one. The state MAC covers it.
func TestCredentialLabel(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	first, vaultKey := e.setUp()
	status, resp := e.act(setCredentialLabel("openai-x8k2m4pq", "work"), first.cred, nil, nil)
	wantError(t, "set_label while locked", status, resp, 409, "vault_locked")
	e.unlock(first, 3600)
	const id = "openai-x8k2m4pq"
	ct, _ := vault.SealCredential(vaultKey, id, []byte("sk-x"))
	extra := map[string]any{"ciphertext": webauthn.Base64URL(ct)}
	a := presetPut(id, presets.OpenAI(), ct, []string{"OPENAI_API_KEY"})
	for name, edit := range map[string]func(map[string]any){
		"empty label":           func(a map[string]any) { a["label"] = "" },
		"label control":         func(a map[string]any) { a["label"] = "work\tkeys" },
		"label 101":             func(a map[string]any) { a["label"] = string(bytes.Repeat([]byte("l"), 101)) },
		"label with replaces":   func(a map[string]any) { a["label"], a["replaces"] = "work", true },
		"replaces false member": func(a map[string]any) { a["replaces"] = false },
	} {
		b := presetPut(id, presets.OpenAI(), ct, []string{"OPENAI_API_KEY"})
		edit(b)
		status, resp := e.do("POST", "/v1/challenges", map[string]any{"action": b})
		wantError(t, name, status, resp, 400, "bad_request")
	}
	for name, b := range map[string]map[string]any{
		"set_label control":    setCredentialLabel(id, "a\nb"),
		"set_label invalid id": setCredentialLabel("OpenAI", "work"),
		"set_label no label":   {"kind": admin.KindCredentialSetLabel, "id": id},
	} {
		status, resp := e.do("POST", "/v1/challenges", map[string]any{"action": b})
		wantError(t, name, status, resp, 400, "bad_request")
	}
	status, resp = e.act(setCredentialLabel(id, "work"), first.cred, nil, nil)
	wantError(t, "set_label of an unknown credential", status, resp, 404, "not_found")

	a["label"] = "Personal key, rotates in March"
	e.mustAct(a, first.cred, nil, extra)
	before := e.store.Snapshot()
	c := before.Credentials[0]
	if c.Label != "Personal key, rotates in March" {
		t.Fatalf("label = %q", c.Label)
	}
	e.clock.Advance(time.Minute)
	e.mustAct(setCredentialLabel(id, "Work key"), first.cred, nil, nil)
	after := e.store.Snapshot()
	got := after.Credentials[0]
	if got.Label != "Work key" || after.StateSeq != before.StateSeq+1 {
		t.Fatalf("after set_label: label %q, state_seq %d", got.Label, after.StateSeq)
	}
	same := got
	same.Label = c.Label
	if !reflect.DeepEqual(same, c) {
		t.Fatalf("set_label changed more than the label:\n%+v\n%+v", got, c)
	}
	if _, err := store.OpenCredential(e.vault, got); err != nil {
		t.Fatalf("record MAC after set_label: %v", err)
	}
	_, list := e.do("GET", "/v1/credentials", nil)
	if l := list["credentials"].([]any)[0].(map[string]any)["label"]; l != "Work key" {
		t.Fatalf("credentials view label = %v", l)
	}

	again, _ := vault.SealCredential(vaultKey, id, []byte("sk-y"))
	replace := presetPut(id, presets.OpenAI(), again, []string{"OPENAI_API_KEY"})
	replace["replaces"] = true
	e.mustAct(replace, first.cred, nil, map[string]any{"ciphertext": webauthn.Base64URL(again)})
	if c, _ := e.store.Credential(id); c.Label != "Work key" || c.Stamp() == got.Stamp() {
		t.Fatalf("after a replace: label %q, stamp kept %v", c.Label, c.Stamp() == got.Stamp())
	}
	e.mustAct(setCredentialLabel(id, ""), first.cred, nil, nil)
	if c, _ := e.store.Credential(id); c.Label != "" {
		t.Fatalf("label %q after clearing it", c.Label)
	}

	it := presetItem(t, vaultKey, "anthropic-p7q4m1zz", presets.Anthropic(), "sk-ant-x", false)
	it.fields["label"] = "from .env"
	pm, x := putMany(it)
	e.mustAct(pm, first.cred, nil, x)
	if c, _ := e.store.Credential("anthropic-p7q4m1zz"); c.Label != "from .env" {
		t.Fatalf("put_many label = %q", c.Label)
	}
	if err := e.store.Snapshot().CheckRecords(e.vault); err != nil {
		t.Fatal(err)
	}
	if _, err := server.VerifyAudit(e.dir); err != nil {
		t.Fatal(err)
	}
}
