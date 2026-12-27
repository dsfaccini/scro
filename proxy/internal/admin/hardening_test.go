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
	"sync"
	"testing"
	"time"

	"github.com/dsfaccini/scro/proxy/internal/admin"
	"github.com/dsfaccini/scro/proxy/internal/audit"
	"github.com/dsfaccini/scro/proxy/internal/presets"
	"github.com/dsfaccini/scro/proxy/internal/store"
	"github.com/dsfaccini/scro/proxy/internal/testing/softpasskey"
	"github.com/dsfaccini/scro/proxy/internal/vault"
	"github.com/dsfaccini/scro/proxy/internal/webauthn"
)

// appendPasskey writes p into the state the way a state.json writer would: a
// well-formed record whose MAC was not made with the vault key.
func (e *env) appendPasskey(p passkey) {
	e.t.Helper()
	err := e.store.Update(func(st *store.State) error {
		st.Passkeys = append(st.Passkeys, store.Passkey{
			CredentialID: p.cred.ID, Name: "attacker", PublicKey: p.reg.PublicKey, Alg: p.reg.Alg,
			PRFSalt: p.salt, WrappedVaultKey: p.wrapped, MAC: bytes.Repeat([]byte{1}, 32),
		})
		return nil
	})
	if err != nil {
		e.t.Fatal(err)
	}
}

// TestAppendedPasskeyCannotSign: a passkey record without a valid record MAC
// cannot sign an access change while unlocked, nor passkey.remove while
// locked, and its presence refuses the unlock (D76).
func TestAppendedPasskeyCannotSign(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	first, vaultKey := e.setUp()
	e.unlock(first, 600)
	attacker := e.newPasskey(vaultKey)
	e.appendPasskey(attacker)

	ct, _ := vault.SealCredential(vaultKey, "github-main", []byte("ghp_x"))
	put := credentialPut("github-main", ct)
	status, resp := e.act(put, attacker.cred, nil, map[string]any{"ciphertext": webauthn.Base64URL(ct)})
	wantError(t, "appended passkey signs credential.put while unlocked", status, resp, 403, "passkey_mac")
	// The state no longer verifies either, so the person's own passkey is refused too.
	status, resp = e.act(credentialPut("github-main", ct), first.cred, nil, map[string]any{"ciphertext": webauthn.Base64URL(ct)})
	wantError(t, "put on a state changed outside the admin API", status, resp, 403, "state_mac")
	if len(e.store.Snapshot().Credentials) != 0 {
		t.Fatal("a credential was stored")
	}

	// After a restart the vault is locked: the appended passkey cannot remove the
	// person's passkey, and the person's unlock is refused.
	e.open()
	remove := map[string]any{"kind": admin.KindPasskeyRemove, "credential_id": webauthn.Base64URL(first.cred.ID)}
	status, resp = e.act(remove, attacker.cred, nil, nil)
	wantError(t, "appended passkey signs passkey.remove while locked", status, resp, 409, "vault_locked")
	if n := len(e.store.Snapshot().Passkeys); n != 2 {
		t.Fatalf("passkeys = %d, want 2", n)
	}
	key := unwrapKey(t, first)
	status, resp = e.act(unlockAction(60), first.cred, nil, map[string]any{"vault_key": webauthn.Base64URL(key)})
	wantError(t, "unlock with an appended passkey", status, resp, 403, "state_mac")
	if e.vault.State() != vault.Locked {
		t.Fatal("the vault unlocked with an appended passkey")
	}
}

// TestSetupPasskeyMACCheckedAtFirstUnlock: the proxy process stores the page's MAC at
// setup and refuses the first unlock when it does not verify (D76).
func TestSetupPasskeyMACCheckedAtFirstUnlock(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	vaultKey := []byte("0123456789abcdef0123456789abcdef")
	first := e.newPasskey(vaultKey)
	check, _ := vault.SealVaultCheck(vaultKey)
	e.mustAct(setupAction(first, check), nil, first.cred, map[string]any{
		"registration": first.reg, "setup_code": e.setupCode(), "passkey_mac": webauthn.Base64URL(bytes.Repeat([]byte{7}, 32)),
	})
	status, resp := e.act(unlockAction(60), first.cred, nil, map[string]any{"vault_key": webauthn.Base64URL(vaultKey)})
	wantError(t, "first unlock with a wrong passkey MAC", status, resp, 403, "state_mac")
	if e.vault.State() != vault.Locked {
		t.Fatal("unlocked with a wrong passkey MAC")
	}
}

func unwrapKey(t *testing.T, p passkey) []byte {
	t.Helper()
	key, err := softpasskey.UnwrapWithPRF(p.prf, p.wrapped)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

// TestGateOnGitHubHost: a credential on a GitHub preset host carries the
// GitHub preset's gate, whether or not a gate process is configured, and no
// member opts out (C4). A credential on another host may carry no gate.
func TestGateOnGitHubHost(t *testing.T) {
	t.Parallel()
	for name, configured := range map[string][]string{"no gate process": nil, "gate process configured": {"github", "second"}} {
		t.Run(name, func(t *testing.T) {
			e := newEnvWith(t, configured)
			first, vaultKey := e.setUp()
			e.unlock(first, 600)
			ct, _ := vault.SealCredential(vaultKey, "github-main", []byte("ghp_x"))
			extra := map[string]any{"ciphertext": webauthn.Base64URL(ct)}
			lock := map[string]any{"kind": admin.KindVaultLock}
			custom := func(a map[string]any) {
				a["allow"] = []map[string]any{{"host": "api.github.com", "methods": []string{"GET"}, "path": "/repos/**"}}
				a["deny"] = []any{}
				a["inject"] = []map[string]any{{"host": "api.github.com", "scheme": "token"}}
			}
			for what, edit := range map[string]func(a map[string]any){
				"no gate":           func(a map[string]any) { a["gate"] = "" },
				"no_authorizer":     func(a map[string]any) { a["gate"], a["no_authorizer"] = "", true },
				"authorizer member": func(a map[string]any) { delete(a, "gate"); a["authorizer"] = "github" },
				"unknown gate":      func(a map[string]any) { a["gate"] = "second" },
				"gate not an id":    func(a map[string]any) { a["gate"] = "Git-Hub" },
				"custom rules, no gate": func(a map[string]any) {
					custom(a)
					a["gate"] = ""
				},
			} {
				a := credentialPut("github-main", ct)
				edit(a)
				status, resp := e.do("POST", "/v1/challenges", map[string]any{"action": a})
				wantError(t, "challenge, "+what, status, resp, 400, "bad_request")
				status, resp = e.do("POST", "/v1/actions", e.request(a, e.challenge(lock), first.cred, nil, extra))
				wantError(t, "action, "+what, status, resp, 400, "bad_request")
			}
			a := credentialPut("github-main", ct)
			custom(a)
			a["gate"] = ""
			if _, resp := e.do("POST", "/v1/challenges", map[string]any{"action": a}); !strings.Contains(fmt.Sprint(resp["message"]), "must carry gate github") {
				t.Errorf("custom rules on api.github.com with no gate: %v, want the reason", resp)
			}
			if len(e.store.Snapshot().Credentials) != 0 {
				t.Fatal("a refused credential was stored")
			}

			e.mustAct(credentialPut("github-main", ct), first.cred, nil, extra)
			if c, _ := e.store.Credential("github-main"); c.Gate != "github" {
				t.Fatalf("stored = %+v", c)
			}
			_, list := e.do("GET", "/v1/credentials", nil)
			if g := list["credentials"].([]any)[0].(map[string]any)["gate"]; g != "github" {
				t.Fatalf("credentials view gate = %v", g)
			}
			for id, gate := range map[string]string{"other": "", "ghe": "github"} {
				other, _ := vault.SealCredential(vaultKey, id, []byte("key"))
				sum := sha256.Sum256(other)
				e.mustAct(map[string]any{
					"kind": admin.KindCredentialPut, "id": id, "ciphertext_sha256": hex.EncodeToString(sum[:]),
					"allow":  []map[string]any{{"host": id + ".example.com", "methods": []string{"GET"}, "path": "/**"}},
					"deny":   []any{},
					"inject": []map[string]any{{"host": id + ".example.com", "scheme": "bearer"}},
					"gate":   gate, "group": "", "env": []string{},
				}, first.cred, nil, map[string]any{"ciphertext": webauthn.Base64URL(other)})
				if c, _ := e.store.Credential(id); c.Gate != gate {
					t.Fatalf("%s stored = %+v, want gate %q", id, c, gate)
				}
			}
		})
	}
}

func (e *env) stateSeq() uint64 {
	e.t.Helper()
	_, resp := e.do("GET", "/v1/status", nil)
	return uint64(resp["state_seq"].(float64))
}

// TestStateRollbackRefusedAtUnlock: state_seq counts every change and the state
// MAC binds it to the records; a state.json whose records, state_seq or state
// MAC were changed outside the admin API is refused at unlock (D82).
func TestStateRollbackRefusedAtUnlock(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	first, vaultKey := e.setUp()
	if got := e.stateSeq(); got != 1 {
		t.Fatalf("state_seq after setup = %d, want 1", got)
	}
	e.unlock(first, 600)
	ct, _ := vault.SealCredential(vaultKey, "github-main", []byte("ghp_x"))
	e.mustAct(credentialPut("github-main", ct), first.cred, nil, map[string]any{"ciphertext": webauthn.Base64URL(ct)})
	id := e.mustAct(tokenMint(), first.cred, nil, nil)["id"].(string)
	withToken, err := os.ReadFile(filepath.Join(e.dir, store.FileName))
	if err != nil {
		t.Fatal(err)
	}
	e.mustAct(map[string]any{"kind": admin.KindTokenRevoke, "id": id}, first.cred, nil, nil)
	e.mustAct(map[string]any{"kind": admin.KindVaultLock}, first.cred, nil, nil)
	// setup, unlock, put, mint, revoke, lock
	if got := e.stateSeq(); got != 6 {
		t.Fatalf("state_seq = %d, want 6", got)
	}
	current, _ := os.ReadFile(filepath.Join(e.dir, store.FileName))

	var old, cur map[string]json.RawMessage
	json.Unmarshal(withToken, &old)
	json.Unmarshal(current, &cur)
	edits := map[string]func(st map[string]json.RawMessage){
		// The revoked token brought back under the current state_seq and MAC.
		"revoked token restored": func(st map[string]json.RawMessage) { st["tokens"] = old["tokens"] },
		"state_seq lowered":      func(st map[string]json.RawMessage) { st["state_seq"] = old["state_seq"] },
		"state MAC tampered": func(st map[string]json.RawMessage) {
			st["state_mac"], _ = json.Marshal(bytes.Repeat([]byte{3}, 32))
		},
		"state MAC removed": func(st map[string]json.RawMessage) { delete(st, "state_mac") },
	}
	key := unwrapKey(t, first)
	for name, edit := range edits {
		st := map[string]json.RawMessage{}
		for k, v := range cur {
			st[k] = v
		}
		edit(st)
		raw, _ := json.Marshal(st)
		if err := os.WriteFile(filepath.Join(e.dir, store.FileName), raw, 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := store.Open(e.dir); err != nil {
			continue // refused even earlier, at load
		}
		e.open()
		status, resp := e.act(unlockAction(60), first.cred, nil, map[string]any{"vault_key": webauthn.Base64URL(key)})
		wantError(t, name, status, resp, 403, "state_mac")
		if e.vault.State() != vault.Locked {
			t.Fatalf("%s: unlocked", name)
		}
	}

	// A whole older state.json is consistent under the vault key; the proxy process
	// reports its lower state_seq so the vault page warns (D82).
	if err := os.WriteFile(filepath.Join(e.dir, store.FileName), withToken, 0o600); err != nil {
		t.Fatal(err)
	}
	e.open()
	if got := e.stateSeq(); got != 4 {
		t.Fatalf("state_seq of the older file = %d, want 4", got)
	}
}

// TestLocalLock: the local lock records vault.lock with no passkey id, does
// nothing on a vault that is not unlocked, and locks even when the append fails.
func TestLocalLock(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	first, _ := e.setUp()
	e.unlock(first, 600)
	before := countAudit(t, e)
	e.h.LocalLock()
	if s := e.vault.Status(); s.State != vault.Locked || s.LockedBy() != "local" {
		t.Fatalf("after local lock: %s, locked by %q", s.State, s.LockedBy())
	}
	e.h.LocalLock()
	recs, _ := e.audit.Tail(1)
	var rec map[string]any
	json.Unmarshal(recs[0], &rec)
	if countAudit(t, e) != before+1 || rec["kind"] != admin.KindVaultLock || rec["passkey_id"] != nil {
		t.Fatalf("records = %d, last = %s", countAudit(t, e)-before, recs[0])
	}

	e.unlock(first, 600)
	e.audit.failNext = true
	e.h.LocalLock()
	if s := e.vault.Status(); s.State != vault.Locked || s.LockedBy() != "local" {
		t.Fatalf("local lock with a failing audit log: %s, locked by %q", s.State, s.LockedBy())
	}
}

// TestLocalLockDuringUnlock: a local lock that arrives while an admin unlock
// is in flight waits for it, so the vault ends locked.
func TestLocalLockDuringUnlock(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	first, _ := e.setUp()
	inUnlock, release := make(chan struct{}), make(chan struct{})
	e.audit.onAppend = func(en audit.Entry) {
		if en.Kind == admin.KindVaultUnlock {
			close(inUnlock)
			<-release
		}
	}
	key := unwrapKey(t, first)
	req := e.request(unlockAction(600), e.challenge(unlockAction(600)), first.cred, nil, map[string]any{"vault_key": webauthn.Base64URL(key)})
	var wg sync.WaitGroup
	wg.Add(2)
	unlockStatus := 0
	go func() {
		defer wg.Done()
		unlockStatus, _ = e.do("POST", "/v1/actions", req)
	}()
	<-inUnlock
	go func() {
		defer wg.Done()
		e.h.LocalLock()
	}()
	time.Sleep(50 * time.Millisecond) // let the local lock reach the mutation lock
	close(release)
	wg.Wait()
	if unlockStatus != 200 {
		t.Fatalf("unlock = %d", unlockStatus)
	}
	if e.vault.State() != vault.Locked {
		t.Fatalf("after a local lock during an unlock: %s", e.vault.State())
	}
	recs, _ := e.audit.Tail(1)
	if !bytes.Contains(recs[0], []byte(`"kind":"vault.lock"`)) {
		t.Fatalf("last record = %s, want the local vault.lock", recs[0])
	}
}

// TestCredentialGroupPut: a credential in a group needs a gate, and every
// member of a group carries the same one (D106); store.CheckGroups tests
// members with two gates, which the presets do not have.
func TestCredentialGroupPut(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	first, vaultKey := e.setUp()
	e.unlock(first, 600)
	put := func(id, group, gate string) (int, map[string]any) {
		ct, _ := vault.SealCredential(vaultKey, id, []byte("ghp_"+id))
		a := credentialPut(id, ct)
		a["group"], a["gate"] = group, gate
		if _, ok := e.store.Credential(id); ok {
			a["replaces"] = true
		}
		return e.act(a, first.cred, nil, map[string]any{"ciphertext": webauthn.Base64URL(ct)})
	}
	ct, _ := vault.SealCredential(vaultKey, "github-acme", []byte("ghp_x"))
	for name, edit := range map[string]func(a map[string]any){
		"group without gate": func(a map[string]any) {
			a["group"], a["gate"] = "github", ""
			a["allow"] = []map[string]any{{"host": "api.example.com", "methods": []string{"GET"}, "path": "/**"}}
			a["deny"] = []any{}
			a["inject"] = []map[string]any{{"host": "api.example.com", "scheme": "bearer"}}
		},
		"group not an id":                    func(a map[string]any) { a["group"] = "GitHub owners" },
		"group too long":                     func(a map[string]any) { a["group"] = strings.Repeat("g", 65) },
		"member with a gate no preset names": func(a map[string]any) { a["group"], a["gate"] = "github", "second" },
	} {
		a := credentialPut("github-acme", ct)
		edit(a)
		status, resp := e.do("POST", "/v1/challenges", map[string]any{"action": a})
		wantError(t, name, status, resp, 400, "bad_request")
	}

	if status, resp := put("github-acme", "github", "github"); status != 200 {
		t.Fatalf("first member: %d %v", status, resp)
	}
	if status, resp := put("github-alice", "github", "github"); status != 200 {
		t.Fatalf("second member: %d %v", status, resp)
	}
	if status, resp := put("github-other", "other", "github"); status != 200 {
		t.Fatalf("another group: %d %v", status, resp)
	}
	if c, _ := e.store.Credential("github-acme"); c.Group != "github" || c.Gate != "github" {
		t.Fatalf("stored = %+v", c)
	}
	_, list := e.do("GET", "/v1/credentials", nil)
	creds := list["credentials"].([]any)
	if g := creds[0].(map[string]any)["group"]; g != "github" {
		t.Fatalf("credentials view group = %v", g)
	}
	if status, resp := put("github-alice", "", "github"); status != 200 {
		t.Fatalf("leave group: %d %v", status, resp)
	}
}

// TestOtherPresetsHaveNoGate: every preset other than GitHub and AWS is
// stored as it comes, with no gate, even with gates configured (C4).
func TestOtherPresetsHaveNoGate(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	first, vaultKey := e.setUp()
	e.unlock(first, 600)
	for _, p := range presets.All() {
		if p.Gate != "" {
			continue
		}
		secret := []byte("sk-test")
		if p.Name == "google-search-console" {
			secret = []byte(`{"type":"authorized_user","client_id":"cid.apps.googleusercontent.com","client_secret":"sec","refresh_token":"1//ref"}`)
		}
		ct, _ := vault.SealCredential(vaultKey, p.Name, secret)
		sum := sha256.Sum256(ct)
		action := map[string]any{
			"kind": admin.KindCredentialPut, "id": p.Name, "ciphertext_sha256": hex.EncodeToString(sum[:]),
			"allow": p.Allow, "deny": p.Deny, "inject": p.Inject, "gate": p.Gate, "group": "", "env": []string{},
		}
		if len(p.Ask) > 0 {
			action["ask"] = p.Ask
		}
		e.mustAct(action, first.cred, nil, map[string]any{"ciphertext": webauthn.Base64URL(ct)})
		if c, ok := e.store.Credential(p.Name); !ok || c.Gate != "" || len(c.Deny) != len(p.Deny) {
			t.Fatalf("%s stored = %+v", p.Name, c)
		}
	}
}
