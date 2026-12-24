package admin_test

import (
	"net/netip"
	"reflect"
	"slices"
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

// readTokens are the stored tokens with ids as GET /v1/tokens serves them
// now, as credential.set_tokens names them: id and stamp, sorted by id.
func (e *env) readTokens(ids ...string) []map[string]any {
	e.t.Helper()
	_, resp := e.do("GET", "/v1/tokens", nil)
	out := []map[string]any{}
	for _, tok := range resp["tokens"].([]any) {
		tok := tok.(map[string]any)
		if slices.Contains(ids, tok["id"].(string)) {
			out = append(out, map[string]any{"id": tok["id"], "stamp": tok["stamp"]})
		}
	}
	if len(out) != len(ids) {
		e.t.Fatalf("GET /v1/tokens serves %d of the tokens %v", len(out), ids)
	}
	slices.SortFunc(out, func(a, b map[string]any) int { return strings.Compare(a["id"].(string), b["id"].(string)) })
	return out
}

func setTokens(id string, add, remove []map[string]any) map[string]any {
	a := map[string]any{"kind": admin.KindCredentialSetTokens, "id": id}
	if len(add) > 0 {
		a["add"] = add
	}
	if len(remove) > 0 {
		a["remove"] = remove
	}
	return a
}

// mintFor mints a token of agent that may use creds and returns its id.
func (e *env) mintFor(p passkey, agent string, creds ...string) string {
	e.t.Helper()
	a := tokenMint()
	a["agent_id"], a["credentials"] = agent, append([]string{}, creds...)
	id, _, err := store.ParseToken(e.mustAct(a, p.cred, nil, nil)["token"].(string))
	if err != nil {
		e.t.Fatal(err)
	}
	return id
}

func (e *env) putPreset(p passkey, vaultKey []byte, id string, preset presets.Preset, env ...string) {
	e.t.Helper()
	ct, _ := vault.SealCredential(vaultKey, id, []byte("secret-of-"+id))
	e.mustAct(presetPut(id, preset, ct, env), p.cred, nil, map[string]any{"ciphertext": webauthn.Base64URL(ct)})
}

func (e *env) tokenUses(id string, want ...string) {
	e.t.Helper()
	tok, ok := e.store.Token(id)
	if !ok || !slices.Equal(tok.Credentials, want) {
		e.t.Fatalf("token %s uses %v, want %v", id, tok.Credentials, want)
	}
}

// TestCredentialSetTokens: one tap gives a credential to some tokens and
// takes it from others. Only their credential lists and record MACs change,
// under one state_seq step and one audit record.
func TestCredentialSetTokens(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	first, vaultKey := e.setUp()
	e.unlock(first, 3600)
	e.putPreset(first, vaultKey, "openai", presets.OpenAI(), "OPENAI_API_KEY")
	e.putPreset(first, vaultKey, "mistral", presets.Mistral(), "MISTRAL_API_KEY")
	gains1 := e.mintFor(first, "gains-one")
	gains2 := e.mintFor(first, "gains-two", "mistral")
	loses := e.mintFor(first, "loses", "openai", "mistral")
	keeps := e.mintFor(first, "keeps", "openai")
	before := map[string]store.Token{}
	for _, tok := range e.store.Snapshot().Tokens {
		before[tok.ID] = tok
	}

	seq, records := e.stateSeq(), countAudit(t, e)
	resp := e.mustAct(setTokens("openai", e.readTokens(gains1, gains2), e.readTokens(loses)), first.cred, nil, nil)
	if !reflect.DeepEqual(resp, map[string]any{"ok": true}) {
		t.Fatalf("response = %v", resp)
	}
	e.tokenUses(gains1, "openai")
	e.tokenUses(gains2, "mistral", "openai")
	e.tokenUses(loses, "mistral")
	e.tokenUses(keeps, "openai")
	if e.stateSeq() != seq+1 || countAudit(t, e) != records+1 {
		t.Fatalf("state_seq rose by %d and the audit log by %d, want 1 each", e.stateSeq()-seq, countAudit(t, e)-records)
	}
	for _, tok := range e.store.Snapshot().Tokens {
		if err := store.CheckTokenMAC(e.vault, tok); err != nil {
			t.Fatalf("token MAC of %s: %v", tok.AgentID, err)
		}
		tok.Credentials, tok.MAC = before[tok.ID].Credentials, before[tok.ID].MAC
		if !reflect.DeepEqual(tok, before[tok.ID]) {
			t.Fatalf("set_tokens changed more than the credentials of %s", tok.AgentID)
		}
	}
	_, resp = e.do("GET", "/v1/audit?limit=1", nil)
	if last := resp["records"].([]any)[0].(map[string]any); last["kind"] != admin.KindCredentialSetTokens {
		t.Fatalf("last audit record = %v", last)
	}

	// Each list works alone; the last credential leaves a token with none (C138).
	e.mustAct(setTokens("openai", nil, e.readTokens(gains1, keeps)), first.cred, nil, nil)
	e.tokenUses(gains1)
	e.mustAct(setTokens("openai", e.readTokens(gains1), nil), first.cred, nil, nil)
	e.tokenUses(gains1, "openai")
	if err := e.store.Snapshot().CheckRecords(e.vault); err != nil {
		t.Fatal(err)
	}
	if _, err := server.VerifyAudit(e.dir); err != nil {
		t.Fatal(err)
	}

	action := setTokens("openai", e.readTokens(keeps), nil)
	e.mustAct(map[string]any{"kind": admin.KindVaultLock}, first.cred, nil, nil)
	status, resp := e.act(action, first.cred, nil, nil)
	wantError(t, "set_tokens while locked", status, resp, 409, "vault_locked")
}

// TestCredentialSetTokensForm: the action carries exactly its members, and
// each token sorted, once and with a well-formed stamp, at the challenge
// already.
func TestCredentialSetTokensForm(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	first, vaultKey := e.setUp()
	e.unlock(first, 3600)
	e.putPreset(first, vaultKey, "openai", presets.OpenAI(), "OPENAI_API_KEY")
	a, b := e.mintFor(first, "one"), e.mintFor(first, "two", "openai")
	one, two := e.readTokens(a), e.readTokens(b)
	both := e.readTokens(a, b)
	stamped := func(stamp string) []map[string]any { return []map[string]any{{"id": a, "stamp": stamp}} }
	for name, action := range map[string]map[string]any{
		"no token":         setTokens("openai", nil, nil),
		"empty add":        {"kind": admin.KindCredentialSetTokens, "id": "openai", "add": []any{}, "remove": two},
		"null add":         {"kind": admin.KindCredentialSetTokens, "id": "openai", "add": nil, "remove": two},
		"no id":            {"kind": admin.KindCredentialSetTokens, "add": one},
		"invalid id":       setTokens("OpenAI", one, nil),
		"token id":         setTokens("openai", []map[string]any{{"id": "short", "stamp": one[0]["stamp"]}}, nil),
		"no stamp":         setTokens("openai", []map[string]any{{"id": a}}, nil),
		"short stamp":      setTokens("openai", stamped("00ff"), nil),
		"upper-case stamp": setTokens("openai", stamped(strings.Repeat("A", 32)), nil),
		"unsorted":         setTokens("openai", []map[string]any{both[1], both[0]}, nil),
		"repeated":         setTokens("openai", []map[string]any{one[0], one[0]}, nil),
		"in both":          setTokens("openai", one, one),
		"extra member":     {"kind": admin.KindCredentialSetTokens, "id": "openai", "add": one, "request": "AAECAwQFBgcICQoLDA0ODw"},
		"extra in a token": setTokens("openai", []map[string]any{{"id": a, "stamp": one[0]["stamp"], "agent_id": "one"}}, nil),
		// Well formed, but what the state already says.
		"add to a user":         setTokens("openai", two, nil),
		"remove from a nonuser": setTokens("openai", nil, one),
	} {
		status, resp := e.do("POST", "/v1/challenges", map[string]any{"action": action})
		wantError(t, name, status, resp, 400, "bad_request")
	}
	status, resp := e.do("POST", "/v1/challenges", map[string]any{"action": setTokens("mistral", one, nil)})
	wantError(t, "unknown credential", status, resp, 404, "not_found")
}

// TestCredentialSetTokensStale: a token that changed, expired or was revoked
// since the person read it refuses the whole change, at the challenge and at
// an action whose challenge came before. No token changes and no record is
// written.
func TestCredentialSetTokensStale(t *testing.T) {
	t.Parallel()
	for name, change := range map[string]func(e *env, p passkey, id string){
		"its credentials changed": func(e *env, p passkey, id string) {
			e.mustAct(setCredentials(id, "mistral"), p.cred, nil, nil)
		},
		"its agent released a credential": func(e *env, _ passkey, id string) {
			if _, _, _, err := e.h.ReleaseCredentials(id, "198.51.100.7", []string{"gemini"}); err != nil {
				e.t.Fatal(err)
			}
		},
		"it was renewed": func(e *env, p passkey, id string) { e.mustAct(tokenRenew(id, 7200), p.cred, nil, nil) },
		"its CIDRs changed": func(e *env, p passkey, id string) {
			e.mustAct(map[string]any{"kind": admin.KindTokenSetCIDRs, "id": id, "source_cidrs": []string{"0.0.0.0/0"}}, p.cred, nil, nil)
		},
		"it was revoked": func(e *env, p passkey, id string) {
			e.mustAct(map[string]any{"kind": admin.KindTokenRevoke, "id": id}, p.cred, nil, nil)
		},
		"it expired": func(e *env, _ passkey, id string) { e.clock.Advance(2 * time.Minute) },
	} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t)
			first, vaultKey := e.setUp()
			e.unlock(first, 3600)
			e.putPreset(first, vaultKey, "openai", presets.OpenAI(), "OPENAI_API_KEY")
			e.putPreset(first, vaultKey, "mistral", presets.Mistral(), "MISTRAL_API_KEY")
			e.putPreset(first, vaultKey, "gemini", presets.Gemini(), "GEMINI_API_KEY")
			steady, loses := e.mintFor(first, "steady"), e.mintFor(first, "loses", "openai")
			mint := tokenMint()
			mint["agent_id"], mint["credentials"], mint["ttl_s"] = "stale", []string{"gemini"}, 60
			stale := e.mustAct(mint, first.cred, nil, nil)["id"].(string)

			action := setTokens("openai", e.readTokens(steady, stale), e.readTokens(loses))
			iss := e.challenge(action)
			change(e, first, stale)
			seq, records := e.stateSeq(), countAudit(t, e)
			status, resp := e.do("POST", "/v1/actions", e.request(action, iss, first.cred, nil, nil))
			wantError(t, "the action", status, resp, 409, "token_changed")
			status, resp = e.do("POST", "/v1/challenges", map[string]any{"action": action})
			wantError(t, "a new challenge", status, resp, 409, "token_changed")
			e.tokenUses(steady)
			e.tokenUses(loses, "openai")
			if e.stateSeq() != seq || countAudit(t, e) != records {
				t.Fatal("a refused set_tokens changed the state or the audit log")
			}
		})
	}

	// A token read as expired takes the change, as token.set_credentials
	// does, and stays expired.
	e := newEnv(t)
	first, vaultKey := e.setUp()
	e.unlock(first, 3600)
	e.putPreset(first, vaultKey, "openai", presets.OpenAI(), "OPENAI_API_KEY")
	id := e.mintFor(first, "expired")
	e.clock.Advance(2 * time.Hour)
	e.unlock(first, 3600)
	e.mustAct(setTokens("openai", e.readTokens(id), nil), first.cred, nil, nil)
	e.tokenUses(id, "openai")
	if tok, _ := e.store.Token(id); e.clock.Now().Before(tok.ExpiresAt) {
		t.Fatal("set_tokens revived an expired token")
	}

	// So does the first use that binds a token (C159).
	mint := tokenMint()
	mint["agent_id"], mint["credentials"], mint["source_cidrs"], mint["bind_first_use"] = "waits", []string{}, []string{}, true
	waits := e.mustAct(mint, first.cred, nil, nil)["id"].(string)
	action := setTokens("openai", e.readTokens(waits), nil)
	if _, err := e.h.BindFirstUse(waits, netip.MustParseAddr("198.51.100.7")); err != nil {
		t.Fatal(err)
	}
	status, resp := e.do("POST", "/v1/challenges", map[string]any{"action": action})
	wantError(t, "a token bound since the read", status, resp, 409, "token_changed")
}

// TestCredentialSetTokensRefused: set_tokens keeps what token.set_credentials
// refuses: a second holder of a placeholder name, a Railway one too, and,
// with SCRO_PROXY_TOKEN_SET_CREDENTIALS=off, the change.
func TestCredentialSetTokensRefused(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	first, vaultKey := e.setUp()
	e.unlock(first, 3600)
	e.putPreset(first, vaultKey, "cloudflare-one", presets.Cloudflare(), "CLOUDFLARE_API_TOKEN")
	e.putPreset(first, vaultKey, "cloudflare-two", presets.Cloudflare(), "CLOUDFLARE_API_TOKEN")
	e.putPreset(first, vaultKey, "railway-ws", presets.Railway(), "RAILWAY_API_TOKEN")
	e.putPreset(first, vaultKey, "railway-ws2", presets.Railway(), "RAILWAY_API_TOKEN")
	e.putPreset(first, vaultKey, "github-one", presets.GitHub(), "GH_TOKEN")
	e.putPreset(first, vaultKey, "github-two", presets.GitHub(), "GH_TOKEN")
	free := e.mintFor(first, "free")
	cf := e.mintFor(first, "cf", "cloudflare-one")
	rw := e.mintFor(first, "rw", "railway-ws")
	gh := e.mintFor(first, "gh", "github-one")
	seq, records := e.stateSeq(), countAudit(t, e)
	for _, c := range []struct{ what, id, holder, code string }{
		{"a second holder of CLOUDFLARE_API_TOKEN", "cloudflare-two", cf, "name_taken"},
		{"a second holder of RAILWAY_API_TOKEN", "railway-ws2", rw, "name_taken"},
	} {
		action := setTokens(c.id, e.readTokens(free, c.holder), nil)
		status, resp := e.do("POST", "/v1/challenges", map[string]any{"action": action})
		wantError(t, c.what, status, resp, 409, c.code)
	}
	e.tokenUses(free)
	if e.stateSeq() != seq || countAudit(t, e) != records {
		t.Fatal("a refused set_tokens changed the state or the audit log")
	}
	// The GitHub gate picks between two GitHub credentials (C456).
	e.mustAct(setTokens("github-two", e.readTokens(gh), nil), first.cred, nil, nil)
	e.tokenUses(gh, "github-one", "github-two")

	action := setTokens("github-one", e.readTokens(free), e.readTokens(gh))
	e.setCredentialsOff = true
	e.open()
	e.unlock(first, 3600)
	status, resp := e.do("POST", "/v1/challenges", map[string]any{"action": action})
	wantError(t, "challenge while off", status, resp, 403, "action_off")
	cookie := e.readCookie
	e.readCookie = ""
	iss := e.challenge(action)
	e.readCookie = cookie
	status, resp = e.do("POST", "/v1/actions", e.request(action, iss, first.cred, nil, nil))
	wantError(t, "action while off", status, resp, 403, "action_off")
	e.tokenUses(gh, "github-one", "github-two")
}

// TestCredentialSetTokensApprovesOnly: a passkey that approves only may sign
// a set_tokens that only takes the credential from tokens, and none that
// gives it to one (C275, C486).
func TestCredentialSetTokensApprovesOnly(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	first, vaultKey := e.setUp()
	e.unlock(first, 3600)
	e.putPreset(first, vaultKey, "openai", presets.OpenAI(), "OPENAI_API_KEY")
	approver := e.newApprovesOnly()
	e.mustAct(approver.fields(admin.KindPasskeyAdd, "laptop"), first.cred, approver.cred, map[string]any{"registration": approver.reg})
	gains, loses := e.mintFor(first, "gains"), e.mintFor(first, "loses", "openai")
	seq, records := e.stateSeq(), countAudit(t, e)
	for _, remove := range [][]map[string]any{nil, e.readTokens(loses)} {
		status, resp := e.act(setTokens("openai", e.readTokens(gains), remove), approver.cred, nil, nil)
		wantError(t, "approves only gives a credential", status, resp, 403, "approves_only")
	}
	if e.stateSeq() != seq || countAudit(t, e) != records {
		t.Fatal("a refused set_tokens changed the state or the audit log")
	}
	e.mustAct(setTokens("openai", nil, e.readTokens(loses)), approver.cred, nil, nil)
	e.tokenUses(loses)
	e.tokenUses(gains)
}

// TestTokenStampRead: GET /v1/tokens serves the store's token stamp.
func TestTokenStampRead(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	first, _ := e.setUp()
	e.unlock(first, 3600)
	id := e.mintFor(first, "laptop")
	tok, _ := e.store.Token(id)
	want, err := tok.Stamp(e.clock.Now())
	if err != nil {
		t.Fatal(err)
	}
	if got := e.readTokens(id)[0]["stamp"]; got != want {
		t.Fatalf("served stamp %v, want %s", got, want)
	}
}
