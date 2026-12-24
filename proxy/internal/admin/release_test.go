package admin_test

import (
	"encoding/base64"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/dsfaccini/scro/proxy/internal/admin"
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

// TestReleaseCredentials covers credential releases without a passkey tap
// (docs/design/credential-prompts.md §4): unlocked only, keeps record and
// state MACs, writes token.release_credentials, leaves other tokens untouched,
// and locks the vault if audit append fails.
func TestReleaseCredentials(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	hp := e.runHappyPath()
	first := hp.second
	putSimpleCred(t, e, hp.vaultKey, first.cred, "openai", "api.openai.com", "sk-openai-test-secret-012345")
	putSimpleCred(t, e, hp.vaultKey, first.cred, "tailscale", "api.tailscale.com", "tskey-api-test-secret-012345")

	minted1 := e.mustAct(map[string]any{
		"kind": admin.KindTokenMint, "agent_id": "agent-one",
		"credentials": []string{"github-main", "openai", "tailscale"}, "source_cidrs": []string{"127.0.0.1/32"}, "ttl_s": 3600,
	}, first.cred, nil, nil)
	id1, _, _ := store.ParseToken(minted1["token"].(string))
	minted2 := e.mustAct(map[string]any{
		"kind": admin.KindTokenMint, "agent_id": "agent-two",
		"credentials": []string{"github-main", "tailscale"}, "source_cidrs": []string{"127.0.0.1/32"}, "ttl_s": 3600,
	}, first.cred, nil, nil)
	id2, _, _ := store.ParseToken(minted2["token"].(string))

	// Locked vault refuses without changing anything.
	e.mustAct(map[string]any{"kind": admin.KindVaultLock}, first.cred, nil, nil)
	if _, _, _, err := e.h.ReleaseCredentials(id1, "127.0.0.1", []string{"tailscale"}); err != vault.ErrLocked {
		t.Fatalf("locked release err = %v, want vault.ErrLocked", err)
	}
	e.unlock(first, 600)

	seq := e.store.Snapshot().StateSeq
	rel, notUsed, rem, err := e.h.ReleaseCredentials(id1, "198.51.100.7", []string{"tailscale", "openai", "nonexistent"})
	if err != nil {
		t.Fatalf("ReleaseCredentials: %v", err)
	}
	if !reflect.DeepEqual(rel, []string{"openai", "tailscale"}) || !reflect.DeepEqual(notUsed, []string{"nonexistent"}) || !reflect.DeepEqual(rem, []string{"github-main"}) {
		t.Fatalf("rel=%v notUsed=%v rem=%v", rel, notUsed, rem)
	}
	tok1, _ := e.store.Token(id1)
	if !reflect.DeepEqual(tok1.Credentials, []string{"github-main"}) || store.CheckTokenMAC(e.vault, tok1) != nil || e.store.Snapshot().StateSeq != seq+1 {
		t.Fatalf("tok1=%+v seq=%d (was %d)", tok1, e.store.Snapshot().StateSeq, seq)
	}
	// Other token stays untouched.
	tok2, _ := e.store.Token(id2)
	if !reflect.DeepEqual(tok2.Credentials, []string{"github-main", "tailscale"}) {
		t.Fatalf("tok2 changed: %+v", tok2.Credentials)
	}
	// Audit log verifies with the token.release_credentials record.
	if _, _, err := audit.Verify(filepath.Join(e.dir, "audit.jsonl")); err != nil {
		t.Fatalf("audit.Verify: %v", err)
	}
	// Releasing nothing writes no state bump or audit record.
	seq = e.store.Snapshot().StateSeq
	rel, notUsed, rem, err = e.h.ReleaseCredentials(id1, "198.51.100.7", []string{"tailscale"})
	if err != nil || len(rel) != 0 || !reflect.DeepEqual(notUsed, []string{"tailscale"}) || !reflect.DeepEqual(rem, []string{"github-main"}) {
		t.Fatalf("noop release = rel=%v notUsed=%v rem=%v err=%v", rel, notUsed, rem, err)
	}
	if e.store.Snapshot().StateSeq != seq {
		t.Fatalf("noop release bumped state_seq to %d", e.store.Snapshot().StateSeq)
	}

	// Failed audit append locks the vault and leaves the token unchanged.
	e.audit.Close()
	if _, _, _, err := e.h.ReleaseCredentials(id1, "198.51.100.7", []string{"github-main"}); err == nil {
		t.Fatal("release with broken audit succeeded")
	}
	if e.vault.State() != vault.Locked {
		t.Fatalf("vault state = %v, want Locked after failed audit append", e.vault.State())
	}
	tok1, _ = e.store.Token(id1)
	if !reflect.DeepEqual(tok1.Credentials, []string{"github-main"}) {
		t.Fatalf("failed audit changed tok1: %+v", tok1.Credentials)
	}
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
		"credentials": []string{"tailscale"}, "request": reqB64,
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
