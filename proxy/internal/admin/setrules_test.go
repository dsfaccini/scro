package admin_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/dsfaccini/scro/proxy/internal/admin"
	"github.com/dsfaccini/scro/proxy/internal/allowlist"
	"github.com/dsfaccini/scro/proxy/internal/presets"
	"github.com/dsfaccini/scro/proxy/internal/server"
	"github.com/dsfaccini/scro/proxy/internal/store"
	"github.com/dsfaccini/scro/proxy/internal/vault"
	"github.com/dsfaccini/scro/proxy/internal/webauthn"
)

func setRules(id string, allow, deny []allowlist.Rule, inject []store.Injection) map[string]any {
	return map[string]any{"kind": admin.KindCredentialSetRules, "id": id, "allow": allow, "deny": deny, "inject": inject}
}

// TestCredentialSetRules (C205): credential.set_rules replaces a stored
// credential's allow rules, deny rules and injections with one tap, checked
// as credential.put checks them against the gate the credential carries, and
// refused at the challenge already. It keeps the sealed secret and so the
// credential stamp, the gate, group, placeholder names, placeholder, folder
// and label; it computes the record MAC again and moves updated_at.
func TestCredentialSetRules(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	first, vaultKey := e.setUp()
	e.unlock(first, 3600)
	const id = "cloudflare-k3n9x2ab"
	cf := presets.Cloudflare()
	ct, _ := vault.SealCredential(vaultKey, id, []byte("cf-token"))
	put := presetPut(id, cf, ct, cf.Env)
	put["placeholder"], put["folder"], put["label"] = "scro-cloudflare-k3n9x2ab", "Infra", "owner account"
	e.mustAct(put, first.cred, nil, map[string]any{"ciphertext": webauthn.Base64URL(ct)})
	gh, _ := vault.SealCredential(vaultKey, "github-main", []byte("ghp_x"))
	e.mustAct(credentialPut("github-main", gh), first.cred, nil, map[string]any{"ciphertext": webauthn.Base64URL(gh)})
	before, _ := e.store.Credential(id)

	tunnel := allowlist.Rule{Host: "api.cloudflare.com", Methods: []string{"*"}, Path: "/client/v4/accounts/*/cfd_tunnel/*/token"}
	deny := slices.DeleteFunc(slices.Clone(cf.Deny), func(r allowlist.Rule) bool { return reflect.DeepEqual(r, tunnel) })
	if len(deny) != len(cf.Deny)-1 {
		t.Fatal("the Cloudflare preset denies no tunnel token route")
	}
	example := allowlist.Rule{Host: "api.example.com", Methods: []string{"GET"}, Path: "/**"}
	ghAPI := allowlist.Rule{Host: "api.github.com", Methods: []string{"GET"}, Path: "/repos/**"}
	sts := allowlist.Rule{Host: "sts.us-east-1.amazonaws.com", Methods: []string{"POST"}, Path: "/"}
	ghToken := []store.Injection{{Host: "api.github.com", Scheme: store.SchemeToken}}
	for name, a := range map[string]map[string]any{
		"invalid id":                  setRules("Cloudflare", cf.Allow, deny, cf.Inject),
		"no allow rule":               setRules(id, []allowlist.Rule{}, deny, cf.Inject),
		"deny null":                   setRules(id, cf.Allow, nil, cf.Inject),
		"no inject member":            {"kind": admin.KindCredentialSetRules, "id": id, "allow": cf.Allow, "deny": deny},
		"a gate member":               {"kind": admin.KindCredentialSetRules, "id": id, "allow": cf.Allow, "deny": deny, "inject": cf.Inject, "gate": ""},
		"host without an injection":   setRules(id, append(slices.Clone(cf.Allow), example), deny, cf.Inject),
		"bad path":                    setRules(id, []allowlist.Rule{{Host: "api.cloudflare.com", Methods: []string{"GET"}, Path: "client"}}, deny, cf.Inject),
		"a GitHub host, no gate":      setRules(id, []allowlist.Rule{ghAPI}, []allowlist.Rule{}, ghToken),
		"gate github on an AWS host":  setRules("github-main", []allowlist.Rule{ghAPI, sts}, []allowlist.Rule{}, ghToken),
		"gate github, sigv4 injected": setRules("github-main", []allowlist.Rule{ghAPI}, []allowlist.Rule{}, []store.Injection{{Host: "api.github.com", Scheme: store.SchemeSigV4}}),
	} {
		status, resp := e.do("POST", "/v1/challenges", map[string]any{"action": a})
		wantError(t, name, status, resp, 400, "bad_request")
	}
	status, resp := e.do("POST", "/v1/challenges", map[string]any{"action": setRules("openai-x8k2m4pq", cf.Allow, deny, cf.Inject)})
	wantError(t, "an unknown credential", status, resp, 404, "not_found")

	records := countAudit(t, e)
	seq := e.store.Snapshot().StateSeq
	e.clock.Advance(time.Minute)
	e.mustAct(setRules(id, cf.Allow, deny, cf.Inject), first.cred, nil, nil)
	after, _ := e.store.Credential(id)
	want := before
	want.Deny, want.UpdatedAt, want.MAC = deny, e.clock.Now(), after.MAC
	if !reflect.DeepEqual(after, want) {
		t.Fatalf("set_rules changed more than the rules and updated_at:\n%+v\n%+v", after, want)
	}
	if after.Stamp() != before.Stamp() || bytes.Equal(after.MAC, before.MAC) {
		t.Fatalf("stamp kept %v, record MAC kept %v", after.Stamp() == before.Stamp(), bytes.Equal(after.MAC, before.MAC))
	}
	if secret, err := store.OpenCredential(e.vault, after); err != nil || string(secret) != "cf-token" {
		t.Fatalf("open after set_rules: %q, %v", secret, err)
	}
	if got := countAudit(t, e); got != records+1 || e.store.Snapshot().StateSeq != seq+1 {
		t.Fatalf("audit records %d, want %d; state_seq %d, want %d", got, records+1, e.store.Snapshot().StateSeq, seq+1)
	}

	// A credential with a gate keeps it: other rules on its hosts are taken.
	e.mustAct(setRules("github-main", []allowlist.Rule{ghAPI}, []allowlist.Rule{}, ghToken), first.cred, nil, nil)
	if c, _ := e.store.Credential("github-main"); c.Gate != "github" || !reflect.DeepEqual(c.Allow, []allowlist.Rule{ghAPI}) || len(c.Deny) != 0 {
		t.Fatalf("github-main after set_rules: %+v", c)
	}
	if err := e.store.Snapshot().CheckRecords(e.vault); err != nil {
		t.Fatal(err)
	}
	if _, err := server.VerifyAudit(e.dir); err != nil {
		t.Fatal(err)
	}

	e.mustAct(map[string]any{"kind": admin.KindVaultLock}, first.cred, nil, nil)
	status, resp = e.act(setRules(id, cf.Allow, cf.Deny, cf.Inject), first.cred, nil, nil)
	wantError(t, "set_rules while locked", status, resp, 409, "vault_locked")
}

// TestAskOnlyCredentialsVerifyAudit round-trips credential.add,
// credential.set_rules and credential.put_many with ask-only rules (allow: [],
// non-empty ask) followed by a later record, and checks that server.VerifyAudit
// accepts the full chain.
func TestAskOnlyCredentialsVerifyAudit(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	first, vaultKey := e.setUp()
	e.unlock(first, 3600)
	pk := e.sealKey()

	ask1 := []allowlist.Rule{{Host: "api.example.com", Methods: []string{"POST"}, Path: "/v1/jobs"}}
	ask2 := []allowlist.Rule{{Host: "api.example.com", Methods: []string{"DELETE"}, Path: "/v1/jobs/*"}}
	inject := []store.Injection{{Host: "api.example.com", Scheme: store.SchemeBearer}}

	const addID = "custom-askadd1"
	enc, ct, err := vault.SealToKey(pk, vault.AddInfo(addID), []byte("example-secret-1"))
	if err != nil {
		t.Fatal(err)
	}
	sum := vault.SealedSHA256(enc, ct)
	e.mustAct(map[string]any{
		"kind": admin.KindCredentialAdd, "id": addID, "sealed_sha256": hex.EncodeToString(sum[:]),
		"allow": []allowlist.Rule{}, "ask": ask1, "deny": []allowlist.Rule{}, "inject": inject,
		"gate": "", "group": "", "env": []string{"EXAMPLE_API_KEY"},
	}, first.cred, nil, map[string]any{"sealed": map[string]any{"enc": webauthn.Base64URL(enc), "ciphertext": webauthn.Base64URL(ct)}})

	e.mustAct(map[string]any{
		"kind": admin.KindCredentialSetRules, "id": addID,
		"allow": []allowlist.Rule{}, "ask": ask2, "deny": []allowlist.Rule{}, "inject": inject,
	}, first.cred, nil, nil)

	const bulkID = "custom-askbulk1"
	bulkCT, err := vault.SealCredential(vaultKey, bulkID, []byte("example-secret-2"))
	if err != nil {
		t.Fatal(err)
	}
	bulkSum := sha256.Sum256(bulkCT)
	e.mustAct(map[string]any{
		"kind": admin.KindCredentialPutMany,
		"credentials": []map[string]any{{
			"id": bulkID, "ciphertext_sha256": hex.EncodeToString(bulkSum[:]),
			"allow": []allowlist.Rule{}, "ask": ask1, "deny": []allowlist.Rule{}, "inject": inject,
			"gate": "", "group": "", "env": []string{"EXAMPLE_BULK_KEY"}, "replaces": false,
		}},
	}, first.cred, nil, map[string]any{"ciphertexts": []webauthn.Base64URL{bulkCT}})

	// Append one more record after the ask-only credentials to ensure verification continues past them.
	e.mustAct(map[string]any{"kind": admin.KindVaultLock}, first.cred, nil, nil)

	if _, err := server.VerifyAudit(e.dir); err != nil {
		t.Fatalf("VerifyAudit failed with ask-only credentials: %v", err)
	}
}

// TestReplaceBeforeGate (C315, C366): a Cloudflare credential stored before
// the preset named the gate cloudflare carries no gate, and its deny rules
// are the old floor, which denied every method on /memberships/** and the
// Pages upload token. A Replace that keeps the empty gate is refused, as the
// gate's host needs it, and so is an Edit rules that adds no gate. A Replace
// that carries the gate, and an Edit rules that adds it, each end with the
// gate, its group and the preset's rules; Edit rules keeps the sealed secret.
func TestReplaceBeforeGate(t *testing.T) {
	e := newEnv(t)
	first, vaultKey := e.setUp()
	e.unlock(first, 3600)
	const replaced, edited = "cloudflare-b4g8t2kq", "cloudflare-r7m3w9xz"
	cf := presets.Cloudflare()
	old := append(slices.Clone(cf.Deny),
		allowlist.Rule{Host: "api.cloudflare.com", Methods: []string{"*"}, Path: "/client/v4/memberships/**"},
		allowlist.Rule{Host: "api.cloudflare.com", Methods: []string{"*"}, Path: "/client/v4/accounts/*/pages/projects/*/upload-token"})
	seal := func(id, secret string) []byte {
		ct, _ := vault.SealCredential(vaultKey, id, []byte(secret))
		return ct
	}
	put := func(id string, ct []byte, deny []allowlist.Rule, gate, group string) map[string]any {
		a := presetPut(id, cf, ct, cf.Env)
		a["deny"], a["gate"], a["group"] = deny, gate, group
		return a
	}
	restore := admin.WithoutPresetGate("cloudflare")
	for _, id := range []string{replaced, edited} {
		ct := seal(id, "cf-old")
		e.mustAct(put(id, ct, old, "", ""), first.cred, nil, map[string]any{"ciphertext": webauthn.Base64URL(ct)})
	}
	restore()
	ending := func(what, id string) store.Credential {
		t.Helper()
		c, _ := e.store.Credential(id)
		if c.Gate != "cloudflare" || c.Group != "cloudflare" || !reflect.DeepEqual(c.Allow, cf.Allow) || !reflect.DeepEqual(c.Deny, cf.Deny) || !reflect.DeepEqual(c.Inject, cf.Inject) {
			t.Fatalf("after %s: gate %q, group %q, allow %v, deny %v, inject %v", what, c.Gate, c.Group, c.Allow, c.Deny, c.Inject)
		}
		return c
	}

	ct := seal(replaced, "cf-new")
	keep := put(replaced, ct, cf.Deny, "", "")
	keep["replaces"] = true
	status, resp := e.do("POST", "/v1/challenges", map[string]any{"action": keep})
	wantError(t, "a Replace that keeps no gate", status, resp, 400, "bad_request")
	gated := put(replaced, ct, cf.Deny, "cloudflare", "cloudflare")
	gated["replaces"] = true
	e.mustAct(gated, first.cred, nil, map[string]any{"ciphertext": webauthn.Base64URL(ct)})
	ending("the Replace", replaced)

	status, resp = e.do("POST", "/v1/challenges", map[string]any{"action": setRules(edited, cf.Allow, cf.Deny, cf.Inject)})
	wantError(t, "Edit rules that adds no gate", status, resp, 400, "bad_request")
	before, _ := e.store.Credential(edited)
	add := setRules(edited, cf.Allow, cf.Deny, cf.Inject)
	add["gate"], add["group"] = "cloudflare", "cloudflare"
	e.mustAct(add, first.cred, nil, nil)
	after := ending("Edit rules", edited)
	if after.Stamp() != before.Stamp() || !reflect.DeepEqual(after.Env, before.Env) || after.Placeholder != before.Placeholder {
		t.Fatalf("Edit rules changed the sealed secret, env or placeholder:\n%+v\n%+v", after, before)
	}
	if secret, err := store.OpenCredential(e.vault, after); err != nil || string(secret) != "cf-old" {
		t.Fatalf("open after Edit rules: %q, %v", secret, err)
	}
	if err := e.store.Snapshot().CheckRecords(e.vault); err != nil {
		t.Fatal(err)
	}
	if _, err := server.VerifyAudit(e.dir); err != nil {
		t.Fatal(err)
	}
}

// TestSetRulesGate (C366): credential.set_rules adds a gate only to a
// credential stored with none, only the gate its new allow rules' hosts
// carry, and only into a group whose members share it. It never changes a
// gate, and an empty gate member, which would remove one, is not its form.
func TestSetRulesGate(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	first, vaultKey := e.setUp()
	e.unlock(first, 3600)
	gh, _ := vault.SealCredential(vaultKey, "github-main", []byte("ghp_x"))
	ghPut := credentialPut("github-main", gh)
	ghPut["group"] = "github"
	e.mustAct(ghPut, first.cred, nil, map[string]any{"ciphertext": webauthn.Base64URL(gh)})
	const custom = "custom-h4k8n2qt"
	example := []allowlist.Rule{{Host: "api.example.com", Methods: []string{"GET"}, Path: "/**"}}
	exampleBearer := []store.Injection{{Host: "api.example.com", Scheme: store.SchemeBearer}}
	ct, _ := vault.SealCredential(vaultKey, custom, []byte("sk-example"))
	sum := sha256.Sum256(ct)
	e.mustAct(map[string]any{"kind": admin.KindCredentialPut, "id": custom, "ciphertext_sha256": hex.EncodeToString(sum[:]),
		"allow": example, "deny": []allowlist.Rule{}, "inject": exampleBearer, "gate": "", "group": "", "env": []string{}},
		first.cred, nil, map[string]any{"ciphertext": webauthn.Base64URL(ct)})
	cf := presets.Cloudflare()
	gh0 := presets.GitHub()
	with := func(a map[string]any, gate, group string) map[string]any {
		if gate != "" {
			a["gate"] = gate
		}
		if group != "" {
			a["group"] = group
		}
		return a
	}
	removes := setRules("github-main", gh0.Allow, gh0.Deny, gh0.Inject)
	removes["gate"] = ""
	for name, a := range map[string]map[string]any{
		"changes a gate":                with(setRules("github-main", cf.Allow, cf.Deny, cf.Inject), "cloudflare", ""),
		"names the gate it carries":     with(setRules("github-main", gh0.Allow, gh0.Deny, gh0.Inject), "github", ""),
		"removes a gate":                removes,
		"a gate its hosts do not carry": with(setRules(custom, example, []allowlist.Rule{}, exampleBearer), "cloudflare", ""),
		"another gate than its hosts'":  with(setRules(custom, cf.Allow, cf.Deny, cf.Inject), "github", ""),
		"a group without a gate":        with(setRules(custom, example, []allowlist.Rule{}, exampleBearer), "", "cloudflare"),
		"a group of another gate":       with(setRules(custom, cf.Allow, cf.Deny, cf.Inject), "cloudflare", "github"),
		"a group that is no group name": with(setRules(custom, cf.Allow, cf.Deny, cf.Inject), "cloudflare", "Cloudflare"),
	} {
		status, resp := e.do("POST", "/v1/challenges", map[string]any{"action": a})
		wantError(t, name, status, resp, 400, "bad_request")
	}
	if c, _ := e.store.Credential("github-main"); c.Gate != "github" || c.Group != "github" {
		t.Fatalf("github-main after the refusals: %+v", c)
	}
	// The same credential, moved to a host of the gate cloudflare, gains it.
	e.mustAct(with(setRules(custom, cf.Allow, cf.Deny, cf.Inject), "cloudflare", ""), first.cred, nil, nil)
	if c, _ := e.store.Credential(custom); c.Gate != "cloudflare" || c.Group != "" {
		t.Fatalf("%s after set_rules: gate %q, group %q", custom, c.Gate, c.Group)
	}
	// A credential whose gated host lives only in ask rules gains the gate too.
	const askOnlyID = "custom-askgate1"
	askCT, _ := vault.SealCredential(vaultKey, askOnlyID, []byte("sk-ask-gate"))
	askSum := sha256.Sum256(askCT)
	e.mustAct(map[string]any{"kind": admin.KindCredentialPut, "id": askOnlyID, "ciphertext_sha256": hex.EncodeToString(askSum[:]),
		"allow": example, "deny": []allowlist.Rule{}, "inject": exampleBearer, "gate": "", "group": "", "env": []string{}},
		first.cred, nil, map[string]any{"ciphertext": webauthn.Base64URL(askCT)})
	badAskGate := setRules(askOnlyID, []allowlist.Rule{}, []allowlist.Rule{}, gh0.Inject)
	badAskGate["ask"] = gh0.Allow
	badAskGate["gate"] = "cloudflare"
	status, resp := e.do("POST", "/v1/challenges", map[string]any{"action": badAskGate})
	wantError(t, "ask-only wrong gate", status, resp, 400, "bad_request")
	goodAskGate := setRules(askOnlyID, []allowlist.Rule{}, []allowlist.Rule{}, gh0.Inject)
	goodAskGate["ask"] = gh0.Allow
	goodAskGate["gate"] = "github"
	e.mustAct(goodAskGate, first.cred, nil, nil)
	if c, _ := e.store.Credential(askOnlyID); c.Gate != "github" {
		t.Fatalf("%s after ask-only set_rules: gate %q, want github", askOnlyID, c.Gate)
	}
}

// TestSetRulesLlmGate (C366, C-llm-gate): an ungated Tier-1 credential
// (openai, anthropic, gemini, openrouter) may opt in to gate "llm" via one
// credential.set_rules call while keeping its sealed secret, id, placeholder,
// and tokens intact. Non-Tier-1 hosts, mixed providers, and non-:443 ports are
// rejected. Once gated "llm", passing any non-empty gate (including "llm") is
// rejected, and omitting gate keeps "llm".
func TestSetRulesLlmGate(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	first, vaultKey := e.setUp()
	e.unlock(first, 3600)

	tier1 := []struct {
		id     string
		preset presets.Preset
		secret string
	}{
		{"openai-t1", presets.OpenAI(), "sk-openai"},
		{"anthropic-t1", presets.Anthropic(), "sk-anthropic"},
		{"gemini-t1", presets.Gemini(), "AIza-gemini"},
		{"openrouter-t1", presets.OpenRouter(), "sk-or-openrouter"},
	}

	mint := tokenMint()
	mint["credentials"], mint["agent_id"] = []string{}, "laptop"
	tokID := e.mustAct(mint, first.cred, nil, nil)["id"].(string)

	for _, tc := range tier1 {
		ct, _ := vault.SealCredential(vaultKey, tc.id, []byte(tc.secret))
		put := presetPut(tc.id, tc.preset, ct, tc.preset.Env)
		put["placeholder"] = "scro-" + tc.id
		put["gate"], put["group"] = "", ""
		e.mustAct(put, first.cred, nil, map[string]any{"ciphertext": webauthn.Base64URL(ct)})

		setTok := map[string]any{"kind": admin.KindTokenSetCredentials, "id": tokID, "credentials": append(func() []string {
			tok, _ := e.store.Token(tokID)
			return slices.Clone(tok.Credentials)
		}(), tc.id)}
		e.mustAct(setTok, first.cred, nil, nil)

		before, _ := e.store.Credential(tc.id)
		records := countAudit(t, e)
		e.clock.Advance(time.Minute)

		upgrade := setRules(tc.id, tc.preset.Allow, tc.preset.Deny, tc.preset.Inject)
		upgrade["gate"], upgrade["group"] = "llm", "llm"
		e.mustAct(upgrade, first.cred, nil, nil)

		after, _ := e.store.Credential(tc.id)
		if after.Gate != "llm" || after.Group != "llm" {
			t.Fatalf("%s after upgrade: gate=%q group=%q, want llm/llm", tc.id, after.Gate, after.Group)
		}
		if after.ID != before.ID || after.Stamp() != before.Stamp() || after.Placeholder != before.Placeholder || !slices.Equal(after.Env, before.Env) {
			t.Fatalf("%s after upgrade lost metadata or sealed secret:\n%+v\n%+v", tc.id, after, before)
		}
		if tok, _ := e.store.Token(tokID); !slices.Contains(tok.Credentials, tc.id) {
			t.Fatalf("%s detached from token %s after upgrade", tc.id, tokID)
		}
		if secret, err := store.OpenCredential(e.vault, after); err != nil || string(secret) != tc.secret {
			t.Fatalf("%s open after upgrade: %q, %v", tc.id, secret, err)
		}
		if got := countAudit(t, e); got != records+1 {
			t.Fatalf("%s audit records %d, want %d", tc.id, got, records+1)
		}

		// Already-gated "llm" + non-empty gate (including "llm" again) rejects.
		for _, g := range []string{"llm", "github", "cloudflare"} {
			again := setRules(tc.id, tc.preset.Allow, tc.preset.Deny, tc.preset.Inject)
			again["gate"] = g
			status, resp := e.do("POST", "/v1/challenges", map[string]any{"action": again})
			wantError(t, tc.id+" re-gate "+g, status, resp, 400, "bad_request")
		}
		// Already-gated "llm" + absent gate keeps "llm".
		e.mustAct(setRules(tc.id, tc.preset.Allow, tc.preset.Deny, tc.preset.Inject), first.cred, nil, nil)
		if kept, _ := e.store.Credential(tc.id); kept.Gate != "llm" {
			t.Fatalf("%s gate after omitted set_rules = %q, want llm", tc.id, kept.Gate)
		}
	}

	// Reject non-Tier-1 (Groq), mixed-provider, non-:443, and bad ask host.
	groq := presets.Groq()
	groqCT, _ := vault.SealCredential(vaultKey, "groq-u1", []byte("gsk_x"))
	groqPut := presetPut("groq-u1", groq, groqCT, groq.Env)
	groqPut["gate"], groqPut["group"] = "", ""
	e.mustAct(groqPut, first.cred, nil, map[string]any{"ciphertext": webauthn.Base64URL(groqCT)})

	groqOptIn := setRules("groq-u1", groq.Allow, groq.Deny, groq.Inject)
	groqOptIn["gate"] = "llm"
	status, resp := e.do("POST", "/v1/challenges", map[string]any{"action": groqOptIn})
	wantError(t, "groq gate llm", status, resp, 400, "bad_request")

	oa := presets.OpenAI()
	mixedAllow := []allowlist.Rule{
		{Host: "api.openai.com", Methods: []string{"POST"}, Path: "/v1/chat/completions"},
		{Host: "api.anthropic.com", Methods: []string{"POST"}, Path: "/v1/messages"},
	}
	mixedInject := []store.Injection{
		{Host: "api.openai.com", Scheme: store.SchemeBearer},
		{Host: "api.anthropic.com", Scheme: store.SchemeHeader, Name: "x-api-key"},
	}
	badPortAllow := []allowlist.Rule{{Host: "api.openai.com:8443", Methods: []string{"POST"}, Path: "/v1/chat/completions"}}
	badPortInject := []store.Injection{{Host: "api.openai.com:8443", Scheme: store.SchemeBearer}}
	mixedAsk := setRules("groq-u1", []allowlist.Rule{{Host: "api.openai.com", Methods: []string{"POST"}, Path: "/v1/chat/completions"}}, []allowlist.Rule{}, oa.Inject)
	mixedAsk["ask"] = []allowlist.Rule{{Host: "api.anthropic.com", Methods: []string{"POST"}, Path: "/v1/messages"}}
	mixedAsk["gate"] = "llm"

	for name, a := range map[string]map[string]any{
		"mixed provider allow": func() map[string]any {
			m := setRules("groq-u1", mixedAllow, []allowlist.Rule{}, mixedInject)
			m["gate"] = "llm"
			return m
		}(),
		"non-443 port": func() map[string]any {
			m := setRules("groq-u1", badPortAllow, []allowlist.Rule{}, badPortInject)
			m["gate"] = "llm"
			return m
		}(),
		"mixed provider ask": mixedAsk,
	} {
		status, resp = e.do("POST", "/v1/challenges", map[string]any{"action": a})
		wantError(t, name, status, resp, 400, "bad_request")
	}

	if err := e.store.Snapshot().CheckRecords(e.vault); err != nil {
		t.Fatal(err)
	}
	if _, err := server.VerifyAudit(e.dir); err != nil {
		t.Fatal(err)
	}
}
