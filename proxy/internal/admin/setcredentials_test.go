package admin_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/dsfaccini/scro/proxy/internal/admin"
	"github.com/dsfaccini/scro/proxy/internal/presets"
	"github.com/dsfaccini/scro/proxy/internal/server"
	"github.com/dsfaccini/scro/proxy/internal/store"
	"github.com/dsfaccini/scro/proxy/internal/vault"
	"github.com/dsfaccini/scro/proxy/internal/webauthn"
)

func setCredentials(id string, ids ...string) map[string]any {
	return map[string]any{"kind": admin.KindTokenSetCredentials, "id": id, "credentials": ids}
}

// presetPut is credential.put of preset p under id with env and its gate.
func presetPut(id string, p presets.Preset, ct []byte, env []string) map[string]any {
	sum := sha256.Sum256(ct)
	return map[string]any{
		"kind": admin.KindCredentialPut, "id": id, "ciphertext_sha256": hex.EncodeToString(sum[:]),
		"allow": p.Allow, "deny": p.Deny, "inject": p.Inject, "gate": p.Gate, "group": "", "env": env,
	}
}

func TestTokenSetCredentials(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	first, vaultKey := e.setUp()
	_, resp := e.do("GET", "/v1/status", nil)
	if resp["token_set_credentials"] != "on" {
		t.Fatalf("status token_set_credentials = %v, want on by default", resp["token_set_credentials"])
	}
	status, resp := e.act(setCredentials("AAAAAAAAAAA", "github-main"), first.cred, nil, nil)
	wantError(t, "set_credentials while locked", status, resp, 409, "vault_locked")

	e.unlock(first, 3600)
	gh, _ := vault.SealCredential(vaultKey, "github-main", []byte("ghp_x"))
	e.mustAct(credentialPut("github-main", gh), first.cred, nil, map[string]any{"ciphertext": webauthn.Base64URL(gh)})
	oai, _ := vault.SealCredential(vaultKey, "openai", []byte("sk-x"))
	e.mustAct(presetPut("openai", presets.OpenAI(), oai, []string{"OPENAI_API_KEY"}), first.cred, nil, map[string]any{"ciphertext": webauthn.Base64URL(oai)})
	resp = e.mustAct(tokenMint(), first.cred, nil, nil)
	id, secret, err := store.ParseToken(resp["token"].(string))
	if err != nil {
		t.Fatal(err)
	}
	minted, _ := e.store.Token(id)

	for name, a := range map[string]map[string]any{
		"no credentials":     {"kind": admin.KindTokenSetCredentials, "id": id},
		"null credentials":   setCredentials(id),
		"duplicate":          setCredentials(id, "openai", "openai"),
		"invalid id":         setCredentials(id, "OpenAI"),
		"bad token id":       setCredentials("short", "openai"),
		"missing id":         {"kind": admin.KindTokenSetCredentials, "credentials": []string{"openai"}},
		"extra member":       {"kind": admin.KindTokenSetCredentials, "id": id, "credentials": []string{"openai"}, "ttl_s": 60},
		"credentials folded": {"kind": admin.KindTokenSetCredentials, "id": id, "Credentials": []string{"openai"}},
	} {
		status, resp := e.do("POST", "/v1/challenges", map[string]any{"action": a})
		wantError(t, name, status, resp, 400, "bad_request")
	}
	records := countAudit(t, e)
	status, resp = e.act(setCredentials(id, "github-main", "mistral"), first.cred, nil, nil)
	wantError(t, "unknown credential", status, resp, 400, "bad_request")
	status, resp = e.act(setCredentials("AAAAAAAAAAA", "openai"), first.cred, nil, nil)
	wantError(t, "unknown token", status, resp, 404, "not_found")
	if got := countAudit(t, e); got != records {
		t.Fatalf("refused set_credentials wrote %d audit records", got-records)
	}

	// An expired token takes the change, like renew (D122): only its
	// credentials and record MAC change, and it stays expired.
	e.clock.Advance(2 * time.Hour)
	e.unlock(first, 3600)
	seq := e.store.Snapshot().StateSeq
	resp = e.mustAct(setCredentials(id, "openai", "github-main"), first.cred, nil, nil)
	if resp["id"] != id || resp["agent_id"] != "laptop-claude" || !reflect.DeepEqual(resp["credentials"], []any{"openai", "github-main"}) {
		t.Fatalf("set_credentials response = %v", resp)
	}
	changed, _ := e.store.Token(id)
	if !reflect.DeepEqual(changed.Credentials, []string{"openai", "github-main"}) {
		t.Fatalf("stored credentials = %v", changed.Credentials)
	}
	same := changed
	same.Credentials, same.MAC = minted.Credentials, minted.MAC
	if !reflect.DeepEqual(same, minted) {
		t.Fatalf("set_credentials changed more than the credentials:\n%+v\n%+v", changed, minted)
	}
	if bytes.Equal(changed.MAC, minted.MAC) {
		t.Fatal("set_credentials kept the old record MAC")
	}
	if err := store.CheckTokenMAC(e.vault, changed); err != nil {
		t.Fatalf("token MAC after set_credentials: %v", err)
	}
	if err := e.store.Snapshot().CheckRecords(e.vault); err != nil {
		t.Fatalf("state after set_credentials: %v", err)
	}
	if got := e.store.Snapshot().StateSeq; got != seq+1 {
		t.Fatalf("state_seq = %d, want %d", got, seq+1)
	}
	if changed.Accepts(secret, e.clock.Now(), netip.MustParseAddr("203.0.113.9")) {
		t.Fatal("set_credentials revived an expired token")
	}
	_, resp = e.do("GET", "/v1/audit?limit=1", nil)
	if last := resp["records"].([]any)[0].(map[string]any); last["kind"] != admin.KindTokenSetCredentials {
		t.Fatalf("last audit record = %v", last)
	}
	if _, err := server.VerifyAudit(e.dir); err != nil {
		t.Fatal(err)
	}
	// Narrowing works the same way, and the reads show the new list.
	e.mustAct(setCredentials(id, "openai"), first.cred, nil, nil)
	_, resp = e.do("GET", "/v1/tokens", nil)
	if got := resp["tokens"].([]any)[0].(map[string]any)["credentials"]; !reflect.DeepEqual(got, []any{"openai"}) {
		t.Fatalf("GET /v1/tokens credentials = %v", got)
	}
	// [] leaves the token no credential: the agent host and blind tunnels only (C138).
	e.mustAct(setCredentials(id, []string{}...), first.cred, nil, nil)
	_, resp = e.do("GET", "/v1/tokens", nil)
	if got := resp["tokens"].([]any)[0].(map[string]any)["credentials"]; !reflect.DeepEqual(got, []any{}) {
		t.Fatalf("GET /v1/tokens credentials after [] = %v", got)
	}
	if err := e.store.Snapshot().CheckRecords(e.vault); err != nil {
		t.Fatalf("state after set_credentials []: %v", err)
	}
	if _, err := server.VerifyAudit(e.dir); err != nil {
		t.Fatal(err)
	}

	e.mustAct(map[string]any{"kind": admin.KindTokenRevoke, "id": id}, first.cred, nil, nil)
	status, resp = e.act(setCredentials(id, "openai"), first.cred, nil, nil)
	wantError(t, "set_credentials on a revoked token", status, resp, 404, "not_found")
}

// TestTokenMintNoCredentials: a token.mint with credentials [] mints a token
// with no credential, before any is stored, for scro import (C138); null or
// no member is refused.
func TestTokenMintNoCredentials(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	first, _ := e.setUp()
	e.unlock(first, 3600)
	for name, creds := range map[string]any{"null": nil, "absent": "absent"} {
		a := tokenMint()
		if creds == nil {
			a["credentials"] = nil
		} else {
			delete(a, "credentials")
		}
		status, resp := e.do("POST", "/v1/challenges", map[string]any{"action": a})
		wantError(t, name+" credentials", status, resp, 400, "bad_request")
	}
	a := tokenMint()
	a["credentials"] = []string{}
	resp := e.mustAct(a, first.cred, nil, nil)
	id, _, err := store.ParseToken(resp["token"].(string))
	if err != nil {
		t.Fatal(err)
	}
	tok, _ := e.store.Token(id)
	if tok.Credentials == nil || len(tok.Credentials) != 0 {
		t.Fatalf("stored credentials = %#v, want []", tok.Credentials)
	}
	if err := e.store.Snapshot().CheckRecords(e.vault); err != nil {
		t.Fatalf("state after a mint with no credentials: %v", err)
	}
	_, resp = e.do("GET", "/v1/tokens", nil)
	if got := resp["tokens"].([]any)[0].(map[string]any)["credentials"]; !reflect.DeepEqual(got, []any{}) {
		t.Fatalf("GET /v1/tokens credentials = %v", got)
	}
	if _, err := server.VerifyAudit(e.dir); err != nil {
		t.Fatal(err)
	}
}

// TestTokenSetCredentialsOff: SCRO_PROXY_TOKEN_SET_CREDENTIALS=off refuses the
// action at the challenge and at the action, and status says so (D135).
func TestTokenSetCredentialsOff(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	first, vaultKey := e.setUp()
	e.unlock(first, 3600)
	ct, _ := vault.SealCredential(vaultKey, "github-main", []byte("ghp_x"))
	e.mustAct(credentialPut("github-main", ct), first.cred, nil, map[string]any{"ciphertext": webauthn.Base64URL(ct)})
	id, _, _ := store.ParseToken(e.mustAct(tokenMint(), first.cred, nil, nil)["token"].(string))
	action := setCredentials(id, "github-main")

	e.setCredentialsOff = true
	e.open()
	e.unlock(first, 3600)
	_, resp := e.do("GET", "/v1/status", nil)
	if resp["token_set_credentials"] != "off" {
		t.Fatalf("status token_set_credentials = %v, want off", resp["token_set_credentials"])
	}
	status, resp := e.do("POST", "/v1/challenges", map[string]any{"action": action})
	wantError(t, "challenge while off", status, resp, 403, "action_off")
	cookie := e.readCookie
	e.readCookie = ""
	iss := e.challenge(action)
	e.readCookie = cookie
	records := countAudit(t, e)
	status, resp = e.do("POST", "/v1/actions", e.request(action, iss, first.cred, nil, nil))
	wantError(t, "action while off", status, resp, 403, "action_off")
	if got := countAudit(t, e); got != records {
		t.Fatalf("refused action wrote %d audit records", got-records)
	}
	// Renew is unaffected.
	e.mustAct(tokenRenew(id, 3600), first.cred, nil, nil)
}

// TestCredentialEnv: credential.put and credential.put_many carry env, which
// the proxy process checks, stores, covers by the record MAC and serves; an empty
// env leaves state.json as it was before env existed (D160).
func TestCredentialEnv(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	first, vaultKey := e.setUp()
	e.unlock(first, 3600)
	ct, _ := vault.SealCredential(vaultKey, "openai", []byte("sk-x"))
	tooMany := []string{}
	for i := range 9 {
		tooMany = append(tooMany, "K"+string(rune('A'+i)))
	}
	for name, env := range map[string]any{
		"null":        nil,
		"unsorted":    []string{"OPENAI_KEY", "OPENAI_API_KEY"},
		"duplicate":   []string{"OPENAI_API_KEY", "OPENAI_API_KEY"},
		"digit first": []string{"1KEY"},
		"dash":        []string{"OPENAI-API-KEY"},
		"space":       []string{"OPENAI API KEY"},
		"shell":       []string{"$(id)"},
		"empty name":  []string{""},
		"65 bytes":    []string{strings.Repeat("A", 65)},
		"nine names":  tooMany,
		"not a list":  "OPENAI_API_KEY",
	} {
		a := presetPut("openai", presets.OpenAI(), ct, nil)
		a["env"] = env
		status, resp := e.do("POST", "/v1/challenges", map[string]any{"action": a})
		wantError(t, "env "+name, status, resp, 400, "bad_request")
	}
	missing := presetPut("openai", presets.OpenAI(), ct, nil)
	delete(missing, "env")
	status, resp := e.do("POST", "/v1/challenges", map[string]any{"action": missing})
	wantError(t, "env missing", status, resp, 400, "bad_request")

	// A put_many item is checked the same way.
	bad := presetItem(t, vaultKey, "gemini", presets.Gemini(), "AIza-x", false)
	bad.fields["env"] = []string{"GOOGLE_API_KEY", "GEMINI_API_KEY"}
	a, _ := putMany(bad)
	status, resp = e.do("POST", "/v1/challenges", map[string]any{"action": a})
	wantError(t, "put_many unsorted env", status, resp, 400, "bad_request")

	e.mustAct(presetPut("openai", presets.OpenAI(), ct, []string{"OPENAI_API_KEY", "_Other1"}), first.cred, nil, map[string]any{"ciphertext": webauthn.Base64URL(ct)})
	a, x := putMany(presetItem(t, vaultKey, "gemini", presets.Gemini(), "AIza-x", false), presetItem(t, vaultKey, "plain", presets.Anthropic(), "sk-ant-x", false))
	a["credentials"].([]map[string]any)[1]["env"] = []string{}
	e.mustAct(a, first.cred, nil, x)

	for id, want := range map[string][]string{"openai": {"OPENAI_API_KEY", "_Other1"}, "gemini": {"GEMINI_API_KEY", "GOOGLE_API_KEY"}, "plain": nil} {
		c, _ := e.store.Credential(id)
		if !reflect.DeepEqual(c.Env, want) && !(len(want) == 0 && len(c.Env) == 0) {
			t.Fatalf("%s env = %#v, want %v", id, c.Env, want)
		}
		if _, err := store.OpenCredential(e.vault, c); err != nil {
			t.Fatalf("%s record MAC: %v", id, err)
		}
		c.Env = append(c.Env, "ZZ_EXTRA")
		if _, err := store.OpenCredential(e.vault, c); err == nil {
			t.Fatalf("%s: an added env name left the record MAC valid", id)
		}
	}
	_, resp = e.do("GET", "/v1/credentials", nil)
	for _, c := range resp["credentials"].([]any) {
		c := c.(map[string]any)
		if _, ok := c["env"].([]any); !ok {
			t.Fatalf("GET /v1/credentials %s env = %v, want a list", c["id"], c["env"])
		}
	}
	raw, err := os.ReadFile(filepath.Join(e.dir, store.FileName))
	if err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(string(raw), `"env"`); n != 2 {
		t.Fatalf("state.json holds env %d times, want 2: an empty env is absent", n)
	}
	if _, err := server.VerifyAudit(e.dir); err != nil {
		t.Fatal(err)
	}
}

// The credential stamp changes whenever a secret is sealed and stored again,
// the same secret included, since each seal draws a fresh nonce. It stays
// through every change that keeps the sealed secret: a put that resends the
// stored ciphertext with other members, a token mint, a lock and a restart.
func TestCredentialStamp(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	first, vaultKey := e.setUp()
	e.unlock(first, 3600)
	stamp := func() string {
		c, ok := e.store.Credential("github-main")
		if !ok {
			t.Fatal("github-main not stored")
		}
		return c.Stamp()
	}
	put := func(ct []byte, env []string) {
		a := credentialPut("github-main", ct)
		a["env"] = env
		if _, ok := e.store.Credential("github-main"); ok {
			a["replaces"] = true
		}
		e.mustAct(a, first.cred, nil, map[string]any{"ciphertext": webauthn.Base64URL(ct)})
	}
	ct, _ := vault.SealCredential(vaultKey, "github-main", []byte("ghp_x"))
	put(ct, []string{})
	stored := stamp()
	sum := sha256.Sum256(ct)
	if stored != hex.EncodeToString(sum[:16]) {
		t.Fatalf("stamp %s, want the first 16 bytes of SHA-256 over the ciphertext in hex", stored)
	}

	put(ct, []string{"GH_TOKEN"})
	e.mustAct(tokenMint(), first.cred, nil, nil)
	e.mustAct(map[string]any{"kind": admin.KindVaultLock}, first.cred, nil, nil)
	e.open()
	if got := stamp(); got != stored {
		t.Fatalf("stamp %s after changes that keep the sealed secret, want %s", got, stored)
	}

	e.unlock(first, 3600)
	again, _ := vault.SealCredential(vaultKey, "github-main", []byte("ghp_x"))
	put(again, []string{"GH_TOKEN"})
	if got := stamp(); got == stored {
		t.Fatal("the stamp stayed when the same secret was sealed and stored again")
	}
}
