package admin_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dsfaccini/scro/proxy/internal/admin"
	"github.com/dsfaccini/scro/proxy/internal/presets"
	"github.com/dsfaccini/scro/proxy/internal/server"
	"github.com/dsfaccini/scro/proxy/internal/store"
	"github.com/dsfaccini/scro/proxy/internal/testing/softpasskey"
	"github.com/dsfaccini/scro/proxy/internal/vault"
	"github.com/dsfaccini/scro/proxy/internal/webauthn"
)

// bulkItem is one credential.put_many item and its ciphertext.
type bulkItem struct {
	fields     map[string]any
	ciphertext []byte
}

// presetItem seals secret for id under vaultKey and fills the item from p.
func presetItem(t *testing.T, vaultKey []byte, id string, p presets.Preset, secret string, replaces bool) bulkItem {
	t.Helper()
	ct, err := vault.SealCredential(vaultKey, id, []byte(secret))
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(ct)
	return bulkItem{map[string]any{
		"id": id, "ciphertext_sha256": hex.EncodeToString(sum[:]), "allow": p.Allow, "deny": p.Deny,
		"inject": p.Inject, "gate": p.Gate, "group": "", "env": p.Env, "replaces": replaces,
	}, ct}
}

// putMany returns the action and the request's extra members for items, in the given order.
func putMany(items ...bulkItem) (map[string]any, map[string]any) {
	creds := []map[string]any{}
	cts := []webauthn.Base64URL{}
	for _, it := range items {
		creds = append(creds, it.fields)
		cts = append(cts, it.ciphertext)
	}
	return map[string]any{"kind": admin.KindCredentialPutMany, "credentials": creds},
		map[string]any{"ciphertexts": cts}
}

func llmItems(t *testing.T, vaultKey []byte) []bulkItem {
	t.Helper()
	return []bulkItem{
		presetItem(t, vaultKey, "anthropic", presets.Anthropic(), "sk-ant-bulk", false),
		presetItem(t, vaultKey, "gemini", presets.Gemini(), "AIza-bulk", false),
		presetItem(t, vaultKey, "openai", presets.OpenAI(), "sk-proj-bulk", false),
	}
}

func TestCredentialPutMany(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	first, vaultKey := e.setUp()
	e.unlock(first, 3600)
	seq := e.stateSeq()
	records := countAudit(t, e)

	action, extra := putMany(llmItems(t, vaultKey)...)
	e.mustAct(action, first.cred, nil, extra)

	if got := e.stateSeq(); got != seq+1 {
		t.Fatalf("state_seq = %d, want %d: one write for the whole action", got, seq+1)
	}
	if n := countAudit(t, e); n != records+1 {
		t.Fatalf("audit records = %d, want %d", n, records+1)
	}
	for id, secret := range map[string]string{"anthropic": "sk-ant-bulk", "gemini": "AIza-bulk", "openai": "sk-proj-bulk"} {
		c, ok := e.store.Credential(id)
		if !ok || len(c.MAC) != 32 || c.Gate != "" {
			t.Fatalf("%s stored = %+v, %v", id, c, ok)
		}
		if got, err := store.OpenCredential(e.vault, c); err != nil || string(got) != secret {
			t.Fatalf("%s opens to %q, %v", id, got, err)
		}
	}
	log, err := os.ReadFile(filepath.Join(e.dir, "audit.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	last := log[bytes.LastIndexByte(log[:len(log)-1], '\n')+1:]
	if !bytes.Contains(last, []byte(`"kind":"credential.put_many"`)) || bytes.Contains(last, []byte("ciphertexts")) ||
		bytes.Contains(last, []byte(`"ciphertext"`)) {
		t.Fatalf("audit record = %s, want credential.put_many with no ciphertext", last)
	}
	if _, err := server.VerifyAudit(e.dir); err != nil {
		t.Fatalf("audit verify: %v", err)
	}
	// Every record MAC and the state MAC verify at the next unlock.
	e.mustAct(map[string]any{"kind": admin.KindVaultLock}, first.cred, nil, nil)
	e.unlock(first, 600)

	// replaces must say whether the id is stored.
	rotated := presetItem(t, vaultKey, "openai", presets.OpenAI(), "sk-proj-rotated", true)
	fresh := presetItem(t, vaultKey, "openai-2", presets.OpenAI(), "sk-proj-second", false)
	action, extra = putMany(rotated, fresh)
	e.mustAct(action, first.cred, nil, extra)
	if c, _ := e.store.Credential("openai"); string(must(store.OpenCredential(e.vault, c))) != "sk-proj-rotated" {
		t.Fatal("replaces did not replace the stored credential")
	}
	if len(e.store.Snapshot().Credentials) != 4 {
		t.Fatalf("credentials = %d, want 4", len(e.store.Snapshot().Credentials))
	}
}

func must(b []byte, err error) []byte {
	if err != nil {
		panic(err)
	}
	return b
}

// TestCredentialPutManyAllOrNothing: a failure in any item stores nothing,
// writes no audit record and leaves state_seq.
func TestCredentialPutManyAllOrNothing(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	first, vaultKey := e.setUp()
	ghCT, _ := vault.SealCredential(vaultKey, "github-main", []byte("ghp_x"))

	action, extra := putMany(llmItems(t, vaultKey)...)
	status, resp := e.act(action, first.cred, nil, extra)
	wantError(t, "while locked", status, resp, 409, "vault_locked")

	e.unlock(first, 3600)
	e.mustAct(credentialPut("github-main", ghCT), first.cred, nil, map[string]any{"ciphertext": webauthn.Base64URL(ghCT)})
	stored := presetItem(t, vaultKey, "stored", presets.OpenAI(), "sk-stored", false)
	action, extra = putMany(stored)
	e.mustAct(action, first.cred, nil, extra)
	seq, records, creds := e.stateSeq(), countAudit(t, e), len(e.store.Snapshot().Credentials)

	edit := func(f func(items []bulkItem, extra map[string]any)) (map[string]any, map[string]any) {
		items := llmItems(t, vaultKey)
		action, extra := putMany(items...)
		f(items, extra)
		return action, extra
	}
	cases := map[string]struct {
		action, extra map[string]any
		status        int
		code          string
	}{}
	add := func(name string, status int, code string, f func(items []bulkItem, extra map[string]any)) {
		a, x := edit(f)
		cases[name] = struct {
			action, extra map[string]any
			status        int
			code          string
		}{a, x, status, code}
	}
	add("ciphertext for another id", 400, "bad_request", func(items []bulkItem, x map[string]any) {
		other, _ := vault.SealCredential(vaultKey, "elsewhere", []byte("sk"))
		sum := sha256.Sum256(other)
		items[2].fields["ciphertext_sha256"] = hex.EncodeToString(sum[:])
		x["ciphertexts"].([]webauthn.Base64URL)[2] = other
	})
	add("ciphertext under another key", 400, "bad_request", func(items []bulkItem, x map[string]any) {
		other, _ := vault.SealCredential(softpasskey.NewVaultKey(), "openai", []byte("sk"))
		sum := sha256.Sum256(other)
		items[2].fields["ciphertext_sha256"] = hex.EncodeToString(sum[:])
		x["ciphertexts"].([]webauthn.Base64URL)[2] = other
	})
	add("empty secret", 400, "bad_request", func(items []bulkItem, x map[string]any) {
		empty, _ := vault.SealCredential(vaultKey, "openai", nil)
		sum := sha256.Sum256(empty)
		items[2].fields["ciphertext_sha256"] = hex.EncodeToString(sum[:])
		x["ciphertexts"].([]webauthn.Base64URL)[2] = empty
	})
	add("hash mismatch", 400, "bad_request", func(items []bulkItem, x map[string]any) {
		cts := x["ciphertexts"].([]webauthn.Base64URL)
		cts[0], cts[1] = cts[1], cts[0]
	})
	add("one ciphertext short", 400, "bad_request", func(items []bulkItem, x map[string]any) {
		x["ciphertexts"] = x["ciphertexts"].([]webauthn.Base64URL)[:2]
	})
	// swap puts next in place of item i of the action and the request.
	swap := func(items []bulkItem, x map[string]any, i int, next bulkItem) {
		for k, v := range next.fields {
			items[i].fields[k] = v
		}
		x["ciphertexts"].([]webauthn.Base64URL)[i] = next.ciphertext
	}
	add("existing id without replaces", 409, "credential_exists", func(items []bulkItem, x map[string]any) {
		swap(items, x, 2, presetItem(t, vaultKey, "stored", presets.OpenAI(), "sk-new", false))
	})
	add("replaces a missing id", 404, "not_found", func(items []bulkItem, x map[string]any) {
		items[2].fields["replaces"] = true
	})
	add("replaces a GitHub credential", 400, "bad_request", func(items []bulkItem, x map[string]any) {
		swap(items, x, 1, presetItem(t, vaultKey, "github-main", presets.Anthropic(), "sk-ant", true))
	})
	for name, c := range cases {
		status, resp := e.act(c.action, first.cred, nil, c.extra)
		wantError(t, name, status, resp, c.status, c.code)
		if e.stateSeq() != seq || countAudit(t, e) != records || len(e.store.Snapshot().Credentials) != creds {
			t.Fatalf("%s: a refused credential.put_many changed state or the audit log", name)
		}
	}
	if _, ok := e.store.Credential("anthropic"); ok {
		t.Fatal("a refused credential.put_many stored an item")
	}

	// Without ciphertexts, or with a single ciphertext, the request is refused.
	action, extra = putMany(llmItems(t, vaultKey)...)
	status, resp = e.act(action, first.cred, nil, nil)
	wantError(t, "no ciphertexts", status, resp, 400, "bad_request")
	status, resp = e.act(action, first.cred, nil, map[string]any{"ciphertexts": extra["ciphertexts"], "ciphertext": webauthn.Base64URL(ghCT)})
	wantError(t, "ciphertext beside ciphertexts", status, resp, 400, "bad_request")
}

// TestCredentialPutManyRejects: what the action itself must hold, refused at
// the challenge already.
func TestCredentialPutManyRejects(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	first, vaultKey := e.setUp()
	e.unlock(first, 600)
	items := llmItems(t, vaultKey)
	gh := presets.GitHub()
	ghItem := presetItem(t, vaultKey, "github-main", gh, "ghp_x", false)
	noGate := presetItem(t, vaultKey, "github-main", gh, "ghp_x", false)
	noGate.fields["gate"] = ""
	many := []bulkItem{}
	for i := range 33 {
		many = append(many, presetItem(t, vaultKey, fmt.Sprintf("k%02d", i), presets.OpenAI(), "sk", false))
	}
	cases := map[string]map[string]any{}
	add := func(name string, items []bulkItem, edit func(a map[string]any)) {
		a, _ := putMany(items...)
		if edit != nil {
			edit(a)
		}
		cases[name] = a
	}
	add("GitHub preset host (D134)", []bulkItem{items[0], ghItem}, nil)
	add("GitHub preset host with no gate", []bulkItem{items[0], noGate}, nil)
	add("unsorted", []bulkItem{items[2], items[0]}, nil)
	add("duplicate id", []bulkItem{items[0], items[0]}, nil)
	add("no credentials", nil, nil)
	add("33 credentials", many, nil)
	add("no_authorizer member", items, func(a map[string]any) {
		a["credentials"].([]map[string]any)[0]["no_authorizer"] = false
	})
	add("authorizer member", items, func(a map[string]any) {
		c := a["credentials"].([]map[string]any)[0]
		delete(c, "gate")
		c["authorizer"] = ""
	})
	add("unknown gate", items, func(a map[string]any) { a["credentials"].([]map[string]any)[1]["gate"] = "nobody" })
	add("group without gate", items, func(a map[string]any) { a["credentials"].([]map[string]any)[1]["group"] = "llm" })
	add("missing replaces", items, func(a map[string]any) { delete(a["credentials"].([]map[string]any)[1], "replaces") })
	add("missing group", items, func(a map[string]any) { delete(a["credentials"].([]map[string]any)[1], "group") })
	add("extra member", items, func(a map[string]any) { a["note"] = "x" })
	add("item fails the credential.put check", items, func(a map[string]any) {
		a["credentials"].([]map[string]any)[1]["inject"] = []any{}
	})
	add("credentials not a list", nil, func(a map[string]any) { a["credentials"] = map[string]any{} })
	for name, a := range cases {
		status, resp := e.do("POST", "/v1/challenges", map[string]any{"action": a})
		wantError(t, name, status, resp, 400, "bad_request")
	}
}

// TestCredentialPutManyBodyCap: credential.put_many may exceed the 64 KiB cap
// of every other kind, up to 512 KiB.
func TestCredentialPutManyBodyCap(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	first, vaultKey := e.setUp()
	e.unlock(first, 600)
	p := presets.OpenAI()
	for i := range 40 {
		p.Deny = append(p.Deny, p.Deny[0])
		p.Deny[len(p.Deny)-1].Path = fmt.Sprintf("/v1/denied-route-number-%03d/**", i)
	}
	var items []bulkItem
	for i := range 32 {
		items = append(items, presetItem(t, vaultKey, fmt.Sprintf("k%02d", i), p, "sk", false))
	}
	action, extra := putMany(items...)
	raw, _ := json.Marshal(map[string]any{"action": action})
	if len(raw) <= admin.MaxBodyBytes || len(raw) > admin.MaxPutManyBodyBytes/2 {
		t.Fatalf("challenge body is %d bytes; the test needs one between %d and %d", len(raw), admin.MaxBodyBytes, admin.MaxPutManyBodyBytes/2)
	}
	e.mustAct(action, first.cred, nil, extra)
	if len(e.store.Snapshot().Credentials) != 32 {
		t.Fatal("not every credential was stored")
	}
}

// TestCredentialPutManyVector: the action and ciphertexts of
// docs/testdata/vectors.json, which the vault page reproduces, apply as they are.
func TestCredentialPutManyVector(t *testing.T) {
	t.Parallel()
	raw, err := os.ReadFile("../../docs/testdata/vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var vf struct {
		Vault struct {
			VaultKey webauthn.Base64URL `json:"vault_key"`
		} `json:"vault"`
		PutMany struct {
			Canonical   string               `json:"canonical"`
			Ciphertexts []webauthn.Base64URL `json:"ciphertexts"`
		} `json:"put_many"`
	}
	if err := json.Unmarshal(raw, &vf); err != nil {
		t.Fatal(err)
	}
	e := newEnv(t)
	vaultKey := []byte(vf.Vault.VaultKey)
	first := e.newPasskey(vaultKey)
	check, _ := vault.SealVaultCheck(vaultKey)
	e.mustAct(setupAction(first, check), nil, first.cred, map[string]any{
		"registration": first.reg, "setup_code": e.setupCode(), "passkey_mac": first.mac(t, "phone", vaultKey),
	})
	e.unlock(first, 600)
	// The vector's gemini item replaces a stored credential.
	gemini := presetItem(t, vaultKey, "gemini", presets.Gemini(), "AIza-old", false)
	a, x := putMany(gemini)
	e.mustAct(a, first.cred, nil, x)

	var action map[string]any
	if err := json.Unmarshal([]byte(vf.PutMany.Canonical), &action); err != nil {
		t.Fatal(err)
	}
	e.mustAct(action, first.cred, nil, map[string]any{"ciphertexts": vf.PutMany.Ciphertexts})
	for _, id := range []string{"anthropic", "gemini", "openai"} {
		c, _ := e.store.Credential(id)
		if got := string(must(store.OpenCredential(e.vault, c))); !strings.HasPrefix(got, "sk-"+id) {
			t.Fatalf("%s opens to %q", id, got)
		}
	}
}
