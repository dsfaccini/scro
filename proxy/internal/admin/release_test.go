package admin_test

import (
	"encoding/base64"
	"encoding/hex"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/dsfaccini/scro/proxy/internal/admin"
	"github.com/dsfaccini/scro/proxy/internal/allowlist"
	"github.com/dsfaccini/scro/proxy/internal/audit"
	"github.com/dsfaccini/scro/proxy/internal/keybox"
	"github.com/dsfaccini/scro/proxy/internal/store"
	"github.com/dsfaccini/scro/proxy/internal/testing/softpasskey"
	"github.com/dsfaccini/scro/proxy/internal/vault"
	"github.com/dsfaccini/scro/proxy/internal/webauthn"
)

func putSimpleCred(t *testing.T, e *env, vaultKey []byte, signer *softpasskey.Credential, id, host, secret string) {
	t.Helper()
	ct, err := vault.SealCredential(vaultKey, id, []byte(secret))
	if err != nil {
		t.Fatal(err)
	}
	a := credentialPut(id, ct)
	a["allow"] = []map[string]any{{"host": host, "methods": []string{"*"}, "path": "/**"}}
	a["deny"] = []map[string]any{}
	a["inject"] = []map[string]any{{"host": host, "scheme": "bearer"}}
	a["gate"] = ""
	a["env"] = []string{}
	e.mustAct(a, signer, nil, map[string]any{"ciphertext": webauthn.Base64URL(ct)})
}

// openRequest is the path of the credential request r on the vault page's API,
// and its id as an action names it.
func openRequest(r keybox.Request, err error) (path, id string) {
	if err != nil {
		panic(err)
	}
	id = base64.RawURLEncoding.EncodeToString(r.ID)
	return "/v1/credential-requests/" + id, id
}

// tokenStamp is the stamp of the token id as the vault page reads it now.
func tokenStamp(t *testing.T, e *env, id string) string {
	t.Helper()
	_, resp := e.do("GET", "/v1/tokens", nil)
	for _, v := range resp["tokens"].([]any) {
		if tok := v.(map[string]any); tok["id"] == id {
			return tok["stamp"].(string)
		}
	}
	t.Fatalf("no token %s", id)
	return ""
}

// TestReleaseRequest covers a release (docs/design/credential-prompts.md §4):
// the request alone changes nothing, a rejected one can no longer be signed,
// and a signed one is remembered for the refusal message.
func TestReleaseRequest(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	hp := e.runHappyPath()
	first := hp.second
	putSimpleCred(t, e, hp.vaultKey, first.cred, "openai", "api.openai.com", "sk-openai-test-secret-012345")
	tokID := e.mintFor(first, "agent-one", "github-main", "openai")
	sender := keybox.Sender{AgentID: "agent-one", TokenID: tokID, AgentAddr: "127.0.0.1"}

	req, _, err := e.keys.AskCredentials(nil, []string{"openai"}, sender)
	path, id := openRequest(req, err)
	if status, view := e.do("GET", path, nil); status != 200 || view["answered"] != false || !reflect.DeepEqual(view["release"], []any{"openai"}) {
		t.Fatalf("GET request = %d %v", status, view)
	}
	if tok, _ := e.store.Token(tokID); !reflect.DeepEqual(tok.Credentials, []string{"github-main", "openai"}) {
		t.Fatalf("an undecided release changed the token: %v", tok.Credentials)
	}
	action := setCredentials(tokID, "github-main")
	action["request"] = id
	status, resp := e.act(action, first.cred, nil, nil)
	wantError(t, "a request with no stamp", status, resp, 400, "bad_request")
	action["stamp"] = tokenStamp(t, e, tokID)

	if status, resp := e.do("DELETE", path, nil); status != 200 {
		t.Fatalf("reject = %d %v", status, resp)
	}
	status, resp = e.do("DELETE", path, nil)
	wantError(t, "rejected twice", status, resp, 409, "request_decided")
	if _, resp := e.do("GET", "/v1/credential-requests", nil); len(resp["requests"].([]any)) != 0 {
		t.Fatalf("a rejected request still waits: %v", resp)
	}
	status, resp = e.act(action, first.cred, nil, nil)
	wantError(t, "signing a rejected request", status, resp, 409, "request_decided")
	if got := e.keys.ReleasesFor(tokID); len(got) != 0 {
		t.Fatalf("a rejected release was recorded: %v", got)
	}

	// The same ask again reads the rejection; it opens no second request.
	again, created, err := e.keys.AskCredentials(nil, []string{"openai"}, sender)
	if _, againID := openRequest(again, err); created || againID != id || again.State != keybox.RequestRejected {
		t.Fatalf("asked again: created %v, %+v", created, again)
	}

	// A token that changed since the page read it refuses the stale list,
	// which would put back or drop what changed.
	req, _, err = e.keys.AskCredentials(nil, []string{"github-main"}, sender)
	_, id = openRequest(req, err)
	stale := setCredentials(tokID, "openai")
	stale["request"], stale["stamp"] = id, tokenStamp(t, e, tokID)
	putSimpleCred(t, e, hp.vaultKey, first.cred, "extra", "api.extra.example", "sk-extra-test-secret-0123456")
	e.mustAct(setCredentials(tokID, "github-main", "openai", "extra"), first.cred, nil, nil)
	status, resp = e.act(stale, first.cred, nil, nil)
	wantError(t, "a stale list", status, resp, 409, "token_changed")

	fresh := setCredentials(tokID, "openai", "extra")
	fresh["request"], fresh["stamp"] = id, tokenStamp(t, e, tokID)
	e.mustAct(fresh, first.cred, nil, nil)
	if tok, _ := e.store.Token(tokID); !reflect.DeepEqual(tok.Credentials, []string{"openai", "extra"}) {
		t.Fatalf("after the release: %v", tok.Credentials)
	}
	if got := e.keys.ReleasesFor(tokID); len(got) != 1 || got[0].CredentialID != "github-main" {
		t.Fatalf("releases = %v", got)
	}
}

// TestDeleteRequest covers a delete request (docs/design/credential-prompts.md
// §5.7): it carries the agent's reason, changes nothing until credential.delete
// is signed, and is decided by it.
func TestDeleteRequest(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	hp := e.runHappyPath()
	first := hp.second
	putSimpleCred(t, e, hp.vaultKey, first.cred, "openai", "api.openai.com", "sk-openai-test-secret-012345")
	tokID := e.mintFor(first, "agent-one", "github-main")
	other := e.mintFor(first, "agent-two", "openai")
	req, _, err := e.keys.AskDelete("openai", "openai", "replaced by openai-2", keybox.Sender{AgentID: "agent-one", TokenID: tokID, AgentAddr: "127.0.0.1"})
	path, _ := openRequest(req, err)
	if status, view := e.do("GET", path, nil); status != 200 || view["answered"] != false || view["delete_of"] != "openai" || view["reason"] != "replaced by openai-2" {
		t.Fatalf("GET request = %d %v", status, view)
	}
	del := map[string]any{"kind": admin.KindCredentialDelete, "id": "openai"}
	// A tap open on one device cannot delete what the person kept on another.
	kept, _, err := e.keys.AskDelete("openai", "openai", "a first reason", keybox.Sender{AgentID: "agent-two", TokenID: other, AgentAddr: "127.0.0.1"})
	keptPath, keptID := openRequest(kept, err)
	if status, resp := e.do("DELETE", keptPath, nil); status != 200 {
		t.Fatalf("reject = %d %v", status, resp)
	}
	status, resp := e.act(del, first.cred, nil, map[string]any{"request": keptID})
	wantError(t, "deleting for a rejected request", status, resp, 409, "request_decided")
	// A request for another credential or another kind is refused as not_found.
	otherDel, _, err := e.keys.AskDelete("github-main", "github", "wrong target", keybox.Sender{AgentID: "agent-one", TokenID: tokID, AgentAddr: "127.0.0.1"})
	_, otherDelID := openRequest(otherDel, err)
	status, resp = e.act(del, first.cred, nil, map[string]any{"request": otherDelID})
	wantError(t, "deleting with another credential's request", status, resp, 404, "not_found")
	_, id := openRequest(req, nil)
	e.mustAct(del, first.cred, nil, map[string]any{"request": id})
	if tok, _ := e.store.Token(other); len(tok.Credentials) != 0 {
		t.Fatalf("agent-two still lists %v", tok.Credentials)
	}
	if status, view := e.do("GET", path, nil); status != 200 || view["answered"] != true || view["decided"] != true {
		t.Fatalf("GET decided request = %d %v", status, view)
	}
	if r, ok := e.keys.DeletedFor(tokID, "openai"); !ok || r.State != keybox.Decided {
		t.Fatalf("DeletedFor = %+v %v", r, ok)
	}
	status, resp = e.do("DELETE", path, nil)
	wantError(t, "rejecting a decided request", status, resp, 409, "request_decided")
}

// TestRejectRequestKinds: a request for a preset's key cannot be rejected,
// since the CLI that asks one reads no rejection; a custom request can.
func TestRejectRequestKinds(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	hp := e.runHappyPath()
	tokID := e.mintFor(hp.second, "agent-one", "github-main")
	sender := keybox.Sender{AgentID: "agent-one", TokenID: tokID, AgentAddr: "127.0.0.1"}
	plain, _, err := e.keys.Ask("tailscale", "", nil, sender)
	path, _ := openRequest(plain, err)
	status, resp := e.do("DELETE", path, nil)
	wantError(t, "rejecting a preset request", status, resp, 404, "not_found")
	custom, _, err := e.keys.AskCustom(keybox.CustomProposal{Hosts: []string{"api.example.com"}, Label: "Example"}, []string{"EXAMPLE_API_KEY"}, sender)
	path, _ = openRequest(custom, err)
	status, view := e.do("GET", path, nil)
	proposal, ok := view["custom"].(map[string]any)
	if status != 200 || !ok || !reflect.DeepEqual(proposal["hosts"], []any{"api.example.com"}) || proposal["label"] != "Example" {
		t.Fatalf("GET custom request = %d %v", status, view)
	}
	if status, resp := e.do("DELETE", path, nil); status != 200 {
		t.Fatalf("reject = %d %v", status, resp)
	}
	if status, view := e.do("GET", path, nil); status != 200 || view["rejected"] != true || view["answered"] != true {
		t.Fatalf("GET rejected request = %d %v", status, view)
	}
}

// TestCustomRequestDecideAndKindCheck verifies that credential.add naming a
// custom request refuses non-custom request ids, transitions the custom
// request out of Asked (freeing its open slot and stopping later rejection),
// and marks it answered in the vault view even when stored without the asking
// token ticked.
func TestCustomRequestDecideAndKindCheck(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	hp := e.runHappyPath()
	first := hp.second
	tokID := e.mintFor(first, "agent-one", "github-main")
	sender := keybox.Sender{AgentID: "agent-one", TokenID: tokID, AgentAddr: "127.0.0.1"}

	allow := []allowlist.Rule{{Host: "api.example.com", Methods: []string{"GET"}, Path: "/v1/app-*"}}
	inject := []store.Injection{{Host: "api.example.com", Scheme: store.SchemeBearer}}
	custom, _, err := e.keys.AskCustom(keybox.CustomProposal{
		Hosts: []string{"api.example.com"}, Allow: allow, Inject: inject, Label: "Example",
	}, []string{"EXAMPLE_API_KEY"}, sender)
	path, reqID := openRequest(custom, err)

	delReq, _, err := e.keys.AskDelete("github-main", "github", "old", sender)
	_, delReqID := openRequest(delReq, err)

	const credID = "custom-c1234567"
	enc, ct, err := vault.SealToKey(e.sealKey(), vault.AddInfo(credID), []byte("example-secret-value-012345"))
	if err != nil {
		t.Fatal(err)
	}
	sum := vault.SealedSHA256(enc, ct)
	add := map[string]any{
		"kind": admin.KindCredentialAdd, "id": credID, "sealed_sha256": hex.EncodeToString(sum[:]),
		"allow": allow, "deny": []allowlist.Rule{}, "inject": inject, "gate": "", "group": "",
		"env": []string{"EXAMPLE_API_KEY"}, "placeholder": "scro-" + credID, "label": "Example",
	}
	sealed := map[string]any{"enc": webauthn.Base64URL(enc), "ciphertext": webauthn.Base64URL(ct)}

	// Passing a delete request id to credential.add fails closed.
	status, resp := e.act(add, first.cred, nil, map[string]any{"sealed": sealed, "request": delReqID})
	wantError(t, "adding with a delete request id", status, resp, 404, "not_found")

	// Passing a mismatched host, rule, or preset id fails closed with 400 and leaves the custom request open.
	wrongRuleAllow := []allowlist.Rule{{Host: "api.example.com", Methods: []string{"POST"}, Path: "/v1/app-*"}}
	wrongHostAllow := []allowlist.Rule{{Host: "other.example.com", Methods: []string{"GET"}, Path: "/v1/app-*"}}
	wrongHostInject := []store.Injection{{Host: "other.example.com", Scheme: store.SchemeBearer}}
	for name, bad := range map[string]struct {
		id     string
		allow  []allowlist.Rule
		inject []store.Injection
	}{
		"wrong preset id": {id: "openai-c1234567", allow: allow, inject: inject},
		"wrong rule":      {id: "custom-w1234567", allow: wrongRuleAllow, inject: inject},
		"wrong host":      {id: "custom-h1234567", allow: wrongHostAllow, inject: wrongHostInject},
	} {
		be, bc, err := vault.SealToKey(e.sealKey(), vault.AddInfo(bad.id), []byte("example-secret-mismatch-0123"))
		if err != nil {
			t.Fatal(err)
		}
		bsum := vault.SealedSHA256(be, bc)
		badAdd := map[string]any{
			"kind": admin.KindCredentialAdd, "id": bad.id, "sealed_sha256": hex.EncodeToString(bsum[:]),
			"allow": bad.allow, "deny": []allowlist.Rule{}, "inject": bad.inject, "gate": "", "group": "",
			"env": []string{"EXAMPLE_API_KEY"}, "placeholder": "scro-" + bad.id, "label": "Mismatch",
		}
		badSealed := map[string]any{"enc": webauthn.Base64URL(be), "ciphertext": webauthn.Base64URL(bc)}
		status, resp = e.act(badAdd, first.cred, nil, map[string]any{"sealed": badSealed, "request": reqID})
		wantError(t, name, status, resp, 400, "bad_request")
		if st, view := e.do("GET", path, nil); st != 200 || view["answered"] != false || view["decided"] != false {
			t.Fatalf("%s unexpectedly changed custom request: %d %v", name, st, view)
		}
	}

	// Storing for no tokens still decides the custom request, freeing its slot and stopping later rejection.
	e.mustAct(add, first.cred, nil, map[string]any{"sealed": sealed, "request": reqID})
	if status, view := e.do("GET", path, nil); status != 200 || view["answered"] != true || view["decided"] != true {
		t.Fatalf("GET decided custom request = %d %v", status, view)
	}
	status, resp = e.do("DELETE", path, nil)
	wantError(t, "rejecting a decided custom request", status, resp, 409, "request_decided")
	const credID2 = "custom-c2234567"
	enc2, ct2, err := vault.SealToKey(e.sealKey(), vault.AddInfo(credID2), []byte("example-secret-value-987654"))
	if err != nil {
		t.Fatal(err)
	}
	sum2 := vault.SealedSHA256(enc2, ct2)
	add2 := map[string]any{
		"kind": admin.KindCredentialAdd, "id": credID2, "sealed_sha256": hex.EncodeToString(sum2[:]),
		"allow": allow, "deny": []allowlist.Rule{}, "inject": inject, "gate": "", "group": "",
		"env": []string{"EXAMPLE_API_KEY"}, "placeholder": "scro-" + credID2, "label": "Example 2",
	}
	sealed2 := map[string]any{"enc": webauthn.Base64URL(enc2), "ciphertext": webauthn.Base64URL(ct2)}
	status, resp = e.act(add2, first.cred, nil, map[string]any{"sealed": sealed2, "request": reqID})
	wantError(t, "reusing a decided custom request", status, resp, 409, "request_decided")
}

// TestSetCredentialsRequestAndApprovesOnly covers Q3/Q5:
//   - token.set_credentials with request id marks the change request decided
//     and refuses a second commit for the same request;
//   - an approves-only passkey may sign a token.set_credentials that only
//     removes credentials, and cannot sign one that adds any.
func TestSetCredentialsRequestAndApprovesOnly(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	first, vaultKey := e.setUp()
	e.unlock(first, 600)
	ghCT, _ := vault.SealCredential(vaultKey, "github-main", []byte("ghp_test_secret_0123456789"))
	e.mustAct(credentialPut("github-main", ghCT), first.cred, nil, map[string]any{"ciphertext": webauthn.Base64URL(ghCT)})
	putSimpleCred(t, e, vaultKey, first.cred, "openai", "api.openai.com", "sk-openai-test-secret-012345")
	putSimpleCred(t, e, vaultKey, first.cred, "tailscale", "api.tailscale.com", "tskey-api-test-secret-012345")

	// Register an approves-only passkey (no wrapped_vault_key) as the second passkey.
	approver := e.newApprovesOnly()
	e.mustAct(approver.fields(admin.KindPasskeyAdd, "approver"), first.cred, approver.cred, map[string]any{"registration": approver.reg})

	minted := e.mustAct(map[string]any{
		"kind": admin.KindTokenMint, "agent_id": "agent-one",
		"credentials": []string{"github-main", "openai"}, "source_cidrs": []string{"127.0.0.1/32"}, "ttl_s": 3600,
	}, first.cred, nil, nil)
	tokID, _, _ := store.ParseToken(minted["token"].(string))

	// Q5: approves-only CANNOT add tailscale.
	status, resp := e.act(setCredentials(tokID, "github-main", "openai", "tailscale"), approver.cred, nil, nil)
	wantError(t, "approves-only add", status, resp, 403, "approves_only")

	// Q5: approves-only CAN remove openai (subset of stored list).
	e.mustAct(setCredentials(tokID, "github-main"), approver.cred, nil, nil)
	tok, _ := e.store.Token(tokID)
	if !reflect.DeepEqual(tok.Credentials, []string{"github-main"}) {
		t.Fatalf("after approves-only remove = %v", tok.Credentials)
	}

	// Open a change-by-ids request and commit it with token.set_credentials + request.
	req, created, err := e.keys.AskCredentials([]string{"tailscale"}, []string{"github-main"}, keybox.Sender{
		AgentID: "agent-one", TokenID: tokID, AgentAddr: "127.0.0.1",
	})
	if err != nil || !created {
		t.Fatalf("AskCredentials: created=%v err=%v", created, err)
	}
	reqB64 := base64.RawURLEncoding.EncodeToString(req.ID)
	status, view := e.do("GET", "/v1/credential-requests/"+reqB64, nil)
	if status != 200 || view["answered"] != false || !reflect.DeepEqual(view["credentials"], []any{"tailscale"}) || !reflect.DeepEqual(view["release"], []any{"github-main"}) {
		t.Fatalf("GET request = %d %v", status, view)
	}
	action := map[string]any{
		"kind": admin.KindTokenSetCredentials, "id": tokID,
		"credentials": []string{"tailscale"}, "request": reqB64, "stamp": tokenStamp(t, e, tokID),
	}
	e.mustAct(action, first.cred, nil, nil)
	// Second commit naming the same request is refused.
	status, resp = e.act(action, first.cred, nil, nil)
	wantError(t, "already decided", status, resp, 409, "request_decided")
	// Audit log verifies with token.set_credentials carrying request.
	if _, _, err := audit.Verify(filepath.Join(e.dir, "audit.jsonl")); err != nil {
		t.Fatalf("audit.Verify: %v", err)
	}
}
