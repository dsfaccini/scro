package admin_test

import (
	"bytes"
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

func setEnv(id string, env []string) map[string]any {
	return map[string]any{"kind": admin.KindCredentialSetEnv, "id": id, "env": env}
}

// TestCredentialSetEnv (C209): credential.set_env replaces a stored
// credential's placeholder names with one tap, checked as credential.put
// checks env, C204's refused names included, and refused at the challenge
// already. It keeps the sealed secret and so the credential stamp, the rules,
// gate, group, placeholder, folder, label and updated_at; it computes the
// record MAC again.
func TestCredentialSetEnv(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	first, vaultKey := e.setUp()
	e.unlock(first, 3600)
	const id = "cloudflare-k3n9x2ab"
	cf := presets.Cloudflare()
	ct, _ := vault.SealCredential(vaultKey, id, []byte("cf-token"))
	put := presetPut(id, cf, ct, []string{"CF_API_TOKEN"})
	put["placeholder"], put["folder"], put["label"] = "scro-cloudflare-k3n9x2ab", "Infra", "owner account"
	e.mustAct(put, first.cred, nil, map[string]any{"ciphertext": webauthn.Base64URL(ct)})
	before, _ := e.store.Credential(id)

	for name, a := range map[string]map[string]any{
		"invalid id":    setEnv("Cloudflare", []string{"CF_API_TOKEN"}),
		"env null":      {"kind": admin.KindCredentialSetEnv, "id": id, "env": nil},
		"no env member": {"kind": admin.KindCredentialSetEnv, "id": id},
		"unsorted":      setEnv(id, []string{"CLOUDFLARE_API_TOKEN", "CF_API_TOKEN"}),
		"repeated":      setEnv(id, []string{"CF_API_TOKEN", "CF_API_TOKEN"}),
		"bad name":      setEnv(id, []string{"CF-TOKEN"}),
		"nine names":    setEnv(id, []string{"A1", "A2", "A3", "A4", "A5", "A6", "A7", "A8", "A9"}),
		"refused name":  setEnv(id, []string{"CF_API_TOKEN", "NODE_OPTIONS"}),
		"refused case":  setEnv(id, []string{"CF_API_TOKEN", "path"}),
		"refused DYLD_": setEnv(id, []string{"DYLD_INSERT_LIBRARIES"}),
		"a placeholder": {"kind": admin.KindCredentialSetEnv, "id": id, "env": []string{}, "placeholder": "scro-x"},
	} {
		status, resp := e.do("POST", "/v1/challenges", map[string]any{"action": a})
		wantError(t, name, status, resp, 400, "bad_request")
	}
	status, resp := e.do("POST", "/v1/challenges", map[string]any{"action": setEnv("openai-x8k2m4pq", []string{})})
	wantError(t, "an unknown credential", status, resp, 404, "not_found")

	records := countAudit(t, e)
	seq := e.store.Snapshot().StateSeq
	e.clock.Advance(time.Minute)
	names := []string{"CF_API_TOKEN", "CLOUDFLARE_API_TOKEN"}
	e.mustAct(setEnv(id, names), first.cred, nil, nil)
	after, _ := e.store.Credential(id)
	want := before
	want.Env, want.MAC = names, after.MAC
	if !reflect.DeepEqual(after, want) {
		t.Fatalf("set_env changed more than the names:\n%+v\n%+v", after, want)
	}
	if after.Stamp() != before.Stamp() || bytes.Equal(after.MAC, before.MAC) {
		t.Fatalf("stamp kept %v, record MAC kept %v", after.Stamp() == before.Stamp(), bytes.Equal(after.MAC, before.MAC))
	}
	if secret, err := store.OpenCredential(e.vault, after); err != nil || string(secret) != "cf-token" {
		t.Fatalf("open after set_env: %q, %v", secret, err)
	}
	if got := countAudit(t, e); got != records+1 || e.store.Snapshot().StateSeq != seq+1 {
		t.Fatalf("audit records %d, want %d; state_seq %d, want %d", got, records+1, e.store.Snapshot().StateSeq, seq+1)
	}
	e.mustAct(setEnv(id, []string{}), first.cred, nil, nil)
	if c, _ := e.store.Credential(id); len(c.Env) != 0 || c.Env == nil {
		t.Fatalf("env after clearing: %#v", c.Env)
	}
	if err := e.store.Snapshot().CheckRecords(e.vault); err != nil {
		t.Fatal(err)
	}
	if _, err := server.VerifyAudit(e.dir); err != nil {
		t.Fatal(err)
	}

	e.mustAct(map[string]any{"kind": admin.KindVaultLock}, first.cred, nil, nil)
	status, resp = e.act(setEnv(id, names), first.cred, nil, nil)
	wantError(t, "set_env while locked", status, resp, 409, "vault_locked")
}

// TestNamesOnce: a change that gives a token a placeholder name
// another of its credentials holds is refused at the challenge, before any
// tap: set_env, a mint, set_credentials, credential.add and credential.put,
// which names the credential the token already lists. A change that leaves the
// shared name alone, such as a removal, goes through, and so do credential.add
// and Replace of a second credential whose gate picks between them, such as
// GitHub (presets.GatePicks).
func TestNamesOnce(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	first, vaultKey := e.setUp()
	e.unlock(first, 3600)
	pk := e.sealKey()
	cf := presets.Cloudflare()
	for _, id := range []string{"cloudflare-ypaaqvqu", "cloudflare-w8h3n6ka"} {
		ct, _ := vault.SealCredential(vaultKey, id, []byte("cf-token"))
		e.mustAct(presetPut(id, cf, ct, []string{"CLOUDFLARE_API_TOKEN"}), first.cred, nil, map[string]any{"ciphertext": webauthn.Base64URL(ct)})
	}
	mint := tokenMint()
	mint["credentials"] = []string{"cloudflare-w8h3n6ka", "cloudflare-ypaaqvqu"}
	status, resp := e.do("POST", "/v1/challenges", map[string]any{"action": mint})
	wantError(t, "a mint with two holders of one name", status, resp, 409, "name_taken")
	mint["credentials"] = []string{"cloudflare-ypaaqvqu"}
	minted := e.mustAct(mint, first.cred, nil, nil)
	id, _, err := store.ParseToken(minted["token"].(string))
	if err != nil {
		t.Fatal(err)
	}
	cfAddEnc, cfAddCT, _ := vault.SealToKey(pk, vault.AddInfo("cloudflare-r4m8p2qx"), []byte("cf-token-3"))
	cfAdd := addAction("cloudflare-r4m8p2qx", cf, cfAddEnc, cfAddCT, []string{"CLOUDFLARE_API_TOKEN"})
	cfAdd["tokens"] = []string{id}
	status, resp = e.do("POST", "/v1/challenges", map[string]any{"action": cfAdd})
	wantError(t, "credential.add of a second Cloudflare holder", status, resp, 409, "name_taken")
	status, resp = e.do("POST", "/v1/challenges", map[string]any{"action": setCredentials(id, "cloudflare-ypaaqvqu", "cloudflare-w8h3n6ka")})
	wantError(t, "set_credentials adding a second holder", status, resp, 409, "name_taken")
	e.mustAct(setEnv("cloudflare-w8h3n6ka", []string{"CLOUDFLARE_WORKERS_AI_API_TOKEN"}), first.cred, nil, nil)
	e.mustAct(setCredentials(id, "cloudflare-ypaaqvqu", "cloudflare-w8h3n6ka"), first.cred, nil, nil)
	status, resp = e.do("POST", "/v1/challenges", map[string]any{"action": setEnv("cloudflare-w8h3n6ka", []string{"CLOUDFLARE_API_TOKEN"})})
	wantError(t, "set_env to a name another credential of the token holds", status, resp, 409, "name_taken")
	ct, _ := vault.SealCredential(vaultKey, "cloudflare-w8h3n6ka", []byte("cf-token-2"))
	status, resp = e.do("POST", "/v1/challenges", map[string]any{"action": presetPut("cloudflare-w8h3n6ka", cf, ct, []string{"CLOUDFLARE_API_TOKEN"})})
	wantError(t, "a Replace under a name another credential of the token holds", status, resp, 409, "name_taken")
	e.mustAct(setCredentials(id, "cloudflare-ypaaqvqu"), first.cred, nil, nil)

	// GitHub: the gate picks between credentials, so a second GitHub credential
	// sharing GH_TOKEN on one token goes through on credential.add and Replace.
	gh := presets.GitHub()
	const gh1, gh2 = "github-k3n9x2ab", "github-x8m2p4qr"
	gh1CT, _ := vault.SealCredential(vaultKey, gh1, []byte("ghp_first"))
	gh1Put := presetPut(gh1, gh, gh1CT, []string{"GH_TOKEN"})
	gh1Put["group"] = "github"
	e.mustAct(gh1Put, first.cred, nil, map[string]any{"ciphertext": webauthn.Base64URL(gh1CT)})
	ghMint := tokenMint()
	ghMint["credentials"] = []string{gh1}
	ghTokID, _, err := store.ParseToken(e.mustAct(ghMint, first.cred, nil, nil)["token"].(string))
	if err != nil {
		t.Fatal(err)
	}
	gh2Enc, gh2CT, _ := vault.SealToKey(pk, vault.AddInfo(gh2), []byte("ghp_second"))
	gh2Add := addAction(gh2, gh, gh2Enc, gh2CT, []string{"GH_TOKEN"})
	gh2Add["group"], gh2Add["tokens"] = "github", []string{ghTokID}
	e.mustAct(gh2Add, first.cred, nil, map[string]any{"sealed": map[string]any{"enc": webauthn.Base64URL(gh2Enc), "ciphertext": webauthn.Base64URL(gh2CT)}})
	if tok, _ := e.store.Token(ghTokID); !slices.Equal(tok.Credentials, []string{gh1, gh2}) {
		t.Fatalf("token credentials after second GitHub credential.add = %v, want [%s %s]", tok.Credentials, gh1, gh2)
	}
	gh2ReplaceCT, _ := vault.SealCredential(vaultKey, gh2, []byte("ghp_second_rotated"))
	gh2Replace := presetPut(gh2, gh, gh2ReplaceCT, []string{"GH_TOKEN"})
	gh2Replace["group"], gh2Replace["replaces"] = "github", true
	e.mustAct(gh2Replace, first.cred, nil, map[string]any{"ciphertext": webauthn.Base64URL(gh2ReplaceCT)})

	// Hetzner Cloud, LLM, and MCP pick by placeholder, so sharing one env name on
	// the same machine token is refused with 409 name_taken while distinct names pass.
	hz := presets.HetznerCloud()
	const hz1, hz2 = "hetzner-a1b2c3d4", "hetzner-e5f6g7h8"
	hz1CT, _ := vault.SealCredential(vaultKey, hz1, []byte("hcloud-1"))
	hz2CT, _ := vault.SealCredential(vaultKey, hz2, []byte("hcloud-2"))
	e.mustAct(presetPut(hz1, hz, hz1CT, []string{"HCLOUD_TOKEN"}), first.cred, nil, map[string]any{"ciphertext": webauthn.Base64URL(hz1CT)})
	e.mustAct(presetPut(hz2, hz, hz2CT, []string{"HCLOUD_TOKEN"}), first.cred, nil, map[string]any{"ciphertext": webauthn.Base64URL(hz2CT)})
	hzMint := tokenMint()
	hzMint["credentials"] = []string{hz1, hz2}
	status, resp = e.do("POST", "/v1/challenges", map[string]any{"action": hzMint})
	wantError(t, "two Hetzner credentials sharing HCLOUD_TOKEN", status, resp, 409, "name_taken")
	e.mustAct(setEnv(hz2, []string{"HCLOUD_PROD_TOKEN"}), first.cred, nil, nil)
	e.mustAct(hzMint, first.cred, nil, nil)

	oa := presets.OpenAI()
	const llm1, llm2 = "openai-llm11111", "openai-llm22222"
	llm1CT, _ := vault.SealCredential(vaultKey, llm1, []byte("sk-llm-1"))
	llm2CT, _ := vault.SealCredential(vaultKey, llm2, []byte("sk-llm-2"))
	llm1Put := presetPut(llm1, oa, llm1CT, []string{"OPENAI_API_KEY"})
	llm1Put["gate"], llm1Put["group"] = "llm", "llm"
	llm2Put := presetPut(llm2, oa, llm2CT, []string{"OPENAI_API_KEY"})
	llm2Put["gate"], llm2Put["group"] = "llm", "llm"
	e.mustAct(llm1Put, first.cred, nil, map[string]any{"ciphertext": webauthn.Base64URL(llm1CT)})
	e.mustAct(llm2Put, first.cred, nil, map[string]any{"ciphertext": webauthn.Base64URL(llm2CT)})
	llmMint := tokenMint()
	llmMint["credentials"] = []string{llm1, llm2}
	status, resp = e.do("POST", "/v1/challenges", map[string]any{"action": llmMint})
	wantError(t, "two LLM credentials sharing OPENAI_API_KEY", status, resp, 409, "name_taken")
	e.mustAct(setEnv(llm2, []string{"OPENAI_WORK_KEY"}), first.cred, nil, nil)
	e.mustAct(llmMint, first.cred, nil, nil)

	const mcp1, mcp2 = "mcp-aaa11111", "mcp-bbb22222"
	mcp1CT, _ := vault.SealCredential(vaultKey, mcp1, []byte("mcp-secret-1"))
	mcp2CT, _ := vault.SealCredential(vaultKey, mcp2, []byte("mcp-secret-2"))
	mcpPreset := presets.Preset{
		Allow:  []allowlist.Rule{{Host: "mcp.example.com", Methods: []string{"*"}, Path: "/**"}},
		Deny:   []allowlist.Rule{},
		Inject: []store.Injection{{Host: "mcp.example.com", Scheme: store.SchemeBearer}},
		Gate:   "mcp",
	}
	mcp1Put := presetPut(mcp1, mcpPreset, mcp1CT, []string{"MCP_TOKEN"})
	mcp1Put["group"] = "mcp"
	mcp2Put := presetPut(mcp2, mcpPreset, mcp2CT, []string{"MCP_TOKEN"})
	mcp2Put["group"] = "mcp"
	e.mustAct(mcp1Put, first.cred, nil, map[string]any{"ciphertext": webauthn.Base64URL(mcp1CT)})
	e.mustAct(mcp2Put, first.cred, nil, map[string]any{"ciphertext": webauthn.Base64URL(mcp2CT)})
	mcpMint := tokenMint()
	mcpMint["credentials"] = []string{mcp1, mcp2}
	status, resp = e.do("POST", "/v1/challenges", map[string]any{"action": mcpMint})
	wantError(t, "two MCP credentials sharing MCP_TOKEN", status, resp, 409, "name_taken")
	e.mustAct(setEnv(mcp2, []string{"MCP_ALT_TOKEN"}), first.cred, nil, nil)
	e.mustAct(mcpMint, first.cred, nil, nil)
}
