package admin_test

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/dsfaccini/scro/proxy/internal/admin"
	"github.com/dsfaccini/scro/proxy/internal/allowlist"
	"github.com/dsfaccini/scro/proxy/internal/presets"
	"github.com/dsfaccini/scro/proxy/internal/server"
	"github.com/dsfaccini/scro/proxy/internal/store"
	"github.com/dsfaccini/scro/proxy/internal/testing/softpasskey"
	"github.com/dsfaccini/scro/proxy/internal/vault"
	"github.com/dsfaccini/scro/proxy/internal/webauthn"
)

// newApprovesOnly creates a passkey that approves only: no PRF salt and no
// wrapped vault key (C2).
func (e *env) newApprovesOnly() passkey {
	e.t.Helper()
	cred, reg, err := e.auth.Register(softpasskey.NewPRFSalt())
	if err != nil {
		e.t.Fatal(err)
	}
	return passkey{cred: cred, reg: reg}
}

func removeAction(p passkey) map[string]any {
	return map[string]any{"kind": admin.KindPasskeyRemove, "credential_id": webauthn.Base64URL(p.cred.ID)}
}

// passkeyKinds reads each passkey's kind from GET /v1/status, by name.
func (e *env) passkeyKinds() map[string]string {
	e.t.Helper()
	_, resp := e.do("GET", "/v1/status", nil)
	kinds := map[string]string{}
	for _, p := range resp["passkeys"].([]any) {
		m := p.(map[string]any)
		kinds[m["name"].(string)] = m["kind"].(string)
	}
	return kinds
}

// TestApprovesOnlyPasskey: passkey.add takes a passkey without prf_salt and
// wrapped_vault_key, signed by one that unlocks. The new passkey signs changes
// that need no vault key and widen nothing, and never vault.unlock,
// passkey.add or passkey.remove (C2). The last passkey that unlocks cannot be
// removed.
func TestApprovesOnlyPasskey(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	first, vaultKey := e.setUp()
	e.unlock(first, 600)
	approver := e.newApprovesOnly()
	e.mustAct(approver.fields(admin.KindPasskeyAdd, "laptop"), first.cred, approver.cred, map[string]any{"registration": approver.reg})

	if got := e.passkeyKinds(); got["phone"] != "unlocks" || got["laptop"] != "approves only" || len(got) != 2 {
		t.Fatalf("status kinds = %v", got)
	}
	_, resp := e.do("GET", "/v1/wrapped-vault-keys", nil)
	keys := resp["wrapped_vault_keys"].([]any)
	if len(keys) != 1 || keys[0].(map[string]any)["credential_id"] != string(mustJSONString(t, webauthn.Base64URL(first.cred.ID))) {
		t.Fatalf("wrapped vault keys = %v, want only the passkey that unlocks", keys)
	}
	var onDisk struct {
		Passkeys []map[string]json.RawMessage `json:"passkeys"`
	}
	raw, err := os.ReadFile(filepath.Join(e.dir, store.FileName))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &onDisk); err != nil {
		t.Fatal(err)
	}
	if _, ok := onDisk.Passkeys[1]["prf_salt"]; ok || len(onDisk.Passkeys) != 2 {
		t.Fatalf("approves only record in state.json: %v", onDisk.Passkeys)
	}
	if _, ok := onDisk.Passkeys[1]["wrapped_vault_key"]; ok {
		t.Fatalf("approves only record in state.json: %v", onDisk.Passkeys)
	}

	// Changes that need no vault key and widen nothing: it may sign them.
	ct, _ := vault.SealCredential(vaultKey, "github-main", []byte("ghp_x"))
	e.mustAct(credentialPut("github-main", ct), first.cred, nil, map[string]any{"ciphertext": webauthn.Base64URL(ct)})
	id := e.mustAct(tokenMint(), first.cred, nil, nil)["id"].(string)
	e.mustAct(map[string]any{"kind": admin.KindTokenSetLabel, "id": id, "label": "CI"}, approver.cred, nil, nil)
	e.mustAct(map[string]any{"kind": admin.KindTokenRevoke, "id": id}, approver.cred, nil, nil)

	// Adding or removing a passkey needs a passkey that unlocks.
	third := e.newPasskey(vaultKey)
	status, resp := e.act(third.fields(admin.KindPasskeyAdd, "key"), approver.cred, third.cred, map[string]any{"registration": third.reg})
	wantError(t, "approves only signs passkey.add", status, resp, 403, "approves_only")
	fourth := e.newApprovesOnly()
	status, resp = e.act(fourth.fields(admin.KindPasskeyAdd, "key2"), approver.cred, fourth.cred, map[string]any{"registration": fourth.reg})
	wantError(t, "approves only signs an approves only passkey.add", status, resp, 403, "approves_only")
	status, resp = e.act(removeAction(first), approver.cred, nil, nil)
	wantError(t, "approves only removes the passkey that unlocks", status, resp, 403, "approves_only")
	status, resp = e.act(removeAction(approver), approver.cred, nil, nil)
	wantError(t, "approves only removes itself", status, resp, 403, "approves_only")
	status, resp = e.act(removeAction(first), first.cred, nil, nil)
	wantError(t, "remove the last passkey that unlocks", status, resp, 409, "last_unlocks_passkey")
	if n := len(e.store.Snapshot().Passkeys); n != 2 {
		t.Fatalf("passkeys = %d, want 2", n)
	}

	// It locks the vault, and cannot unlock it, even with the right vault key.
	e.mustAct(map[string]any{"kind": admin.KindVaultLock}, approver.cred, nil, nil)
	status, resp = e.act(unlockAction(600), approver.cred, nil, map[string]any{"vault_key": webauthn.Base64URL(vaultKey)})
	wantError(t, "approves only signs vault.unlock", status, resp, 403, "approves_only")
	if e.vault.State() != vault.Locked {
		t.Fatalf("vault after a refused unlock: %s", e.vault.State())
	}

	// After a restart the first unlock verifies its record MAC; the audit log
	// verifies with its passkey.add record.
	e.open()
	e.unlock(first, 600)
	if _, err := server.VerifyAudit(e.dir); err != nil {
		t.Fatalf("audit verify: %v", err)
	}
	e.mustAct(removeAction(approver), first.cred, nil, nil)
	if got := e.passkeyKinds(); len(got) != 1 || got["phone"] != "unlocks" {
		t.Fatalf("after remove: %v", got)
	}
}

// TestApprovesOnlyCannotWiden: a passkey that approves only cannot sign a
// change that gives a token a credential, a longer life or more addresses,
// or a credential more reach (C275). Each kind gets 403 approves_only,
// changes nothing, and succeeds from the passkey that unlocks.
func TestApprovesOnlyCannotWiden(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	first, vaultKey := e.setUp()
	e.unlock(first, 3600)
	approver := e.newApprovesOnly()
	e.mustAct(approver.fields(admin.KindPasskeyAdd, "laptop"), first.cred, approver.cred, map[string]any{"registration": approver.reg})
	ct, _ := vault.SealCredential(vaultKey, "github-main", []byte("ghp_x"))
	e.mustAct(credentialPut("github-main", ct), first.cred, nil, map[string]any{"ciphertext": webauthn.Base64URL(ct)})
	token := e.mustAct(tokenMint(), first.cred, nil, nil)["id"].(string)

	gh := presets.GitHub()
	cases := []struct {
		kind   string
		action func() (map[string]any, map[string]any)
	}{
		{admin.KindCredentialPut, func() (map[string]any, map[string]any) {
			ct, _ := vault.SealCredential(vaultKey, "github-two", []byte("ghp_y"))
			return credentialPut("github-two", ct), map[string]any{"ciphertext": webauthn.Base64URL(ct)}
		}},
		{admin.KindCredentialPutMany, func() (map[string]any, map[string]any) {
			return putMany(presetItem(t, vaultKey, "openai", presets.OpenAI(), "sk-proj-x", false))
		}},
		{admin.KindCredentialAdd, func() (map[string]any, map[string]any) {
			const id = "typesafe-k3n9x2ab"
			enc, ct, _ := vault.SealToKey(e.sealKey(), vault.AddInfo(id), []byte("ts_live_secret"))
			return addAction(id, presets.TypeSafe(), enc, ct, []string{"TYPESAFE_API_KEY"}),
				map[string]any{"sealed": map[string]any{"enc": webauthn.Base64URL(enc), "ciphertext": webauthn.Base64URL(ct)}}
		}},
		{admin.KindCredentialReplace, func() (map[string]any, map[string]any) {
			const id = "github-main"
			enc, ct, _ := vault.SealToKey(e.sealKey(), vault.AddInfo(id), []byte("ghp_rotated"))
			sum := vault.SealedSHA256(enc, ct)
			return map[string]any{"kind": admin.KindCredentialReplace, "id": id, "sealed_sha256": hex.EncodeToString(sum[:])},
				map[string]any{"sealed": map[string]any{"enc": webauthn.Base64URL(enc), "ciphertext": webauthn.Base64URL(ct)}}
		}},
		{admin.KindCredentialSetRules, func() (map[string]any, map[string]any) {
			return setRules("github-main", gh.Allow, []allowlist.Rule{}, gh.Inject), nil
		}},
		{admin.KindTokenMint, func() (map[string]any, map[string]any) { return tokenMint(), nil }},
		{admin.KindTokenSetCredentials, func() (map[string]any, map[string]any) {
			return setCredentials(token, "github-main", "github-two"), nil
		}},
		{admin.KindCredentialSetTokens, func() (map[string]any, map[string]any) {
			id := e.mintFor(first, "gains")
			return setTokens("github-two", e.readTokens(id), nil), nil
		}},
		{admin.KindTokenSetCIDRs, func() (map[string]any, map[string]any) {
			return map[string]any{"kind": admin.KindTokenSetCIDRs, "id": token, "source_cidrs": []string{"0.0.0.0/0"}}, nil
		}},
		{admin.KindTokenRenew, func() (map[string]any, map[string]any) { return tokenRenew(token, 7200), nil }},
		{admin.KindTokenReplace, func() (map[string]any, map[string]any) { return tokenReplace(token), nil }},
	}
	for _, c := range cases {
		action, extra := c.action()
		seq, records := e.stateSeq(), countAudit(t, e)
		status, resp := e.act(action, approver.cred, nil, extra)
		wantError(t, "approves only signs "+c.kind, status, resp, http.StatusForbidden, "approves_only")
		if e.stateSeq() != seq || countAudit(t, e) != records {
			t.Fatalf("%s from a passkey that approves only changed the state or the audit log", c.kind)
		}
		action, extra = c.action()
		e.mustAct(action, first.cred, nil, extra)
	}
}

// TestBackupEligibleRecorded (C280): vault.setup and passkey.add record
// the new passkey's BE flag as backup_eligible, under its record MAC, and
// GET /v1/status serves it. An assertion whose BE differs is refused. A
// record from before, without the member, keeps its record MAC and takes
// either.
func TestBackupEligibleRecorded(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	first, vaultKey := e.setUp()
	e.unlock(first, 3600)
	// The laptop's passkey comes from an authenticator that syncs.
	phone := e.auth
	laptop := *phone
	laptop.BE, laptop.BS = true, true
	e.auth = &laptop
	synced := e.newPasskey(vaultKey)
	e.auth = phone
	e.mustAct(synced.fields(admin.KindPasskeyAdd, "laptop"), first.cred, synced.cred, map[string]any{"registration": synced.reg})
	_, resp := e.do("GET", "/v1/status", nil)
	be := map[string]any{}
	for _, p := range resp["passkeys"].([]any) {
		m := p.(map[string]any)
		be[m["name"].(string)] = m["backup_eligible"]
	}
	if be["phone"] != false || be["laptop"] != true {
		t.Fatalf("status backup_eligible = %v", be)
	}
	phone.BE = true
	status, resp := e.act(map[string]any{"kind": admin.KindVaultLock}, first.cred, nil, nil)
	wantError(t, "BE flipped on", status, resp, http.StatusForbidden, "backup_eligibility")
	phone.BE = false
	e.mustAct(map[string]any{"kind": admin.KindVaultLock}, synced.cred, nil, nil)
	laptop.BE, laptop.BS = false, false
	status, resp = e.act(unlockAction(600), synced.cred, nil, map[string]any{"vault_key": webauthn.Base64URL(vaultKey)})
	wantError(t, "BE flipped off", status, resp, http.StatusForbidden, "backup_eligibility")
	e.unlock(first, 600)
}

// TestBackupEligibleOlderRecord: a passkey record without backup_eligible,
// as an earlier build stored it, keeps its record MAC and takes an assertion
// with BE set or clear.
func TestBackupEligibleOlderRecord(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	vaultKey := softpasskey.NewVaultKey()
	first := e.newPasskey(vaultKey)
	check, _ := vault.SealVaultCheck(vaultKey)
	older, err := store.Passkey{
		CredentialID: first.cred.ID, Name: "phone", PublicKey: first.reg.PublicKey, Alg: first.reg.Alg,
		PRFSalt: first.salt, WrappedVaultKey: first.wrapped,
	}.MACMessage()
	if err != nil {
		t.Fatal(err)
	}
	key, _ := vault.NewMACKey(vaultKey)
	mac, _ := key.RecordMAC(older)
	e.mustAct(setupAction(first, check), nil, first.cred, map[string]any{
		"registration": first.reg, "setup_code": e.setupCode(), "passkey_mac": webauthn.Base64URL(mac),
	})
	path := filepath.Join(e.dir, store.FileName)
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var st map[string]any
	if err := json.Unmarshal(raw, &st); err != nil {
		t.Fatal(err)
	}
	rec := st["passkeys"].([]any)[0].(map[string]any)
	if rec["backup_eligible"] != false {
		t.Fatalf("setup recorded backup_eligible = %v", rec["backup_eligible"])
	}
	delete(rec, "backup_eligible")
	if raw, err = json.Marshal(st); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	e.open()
	e.auth.BE = true
	e.unlock(first, 600)
	e.auth.BE = false
	e.mustAct(map[string]any{"kind": admin.KindVaultLock}, first.cred, nil, nil)
}

func mustJSONString(t *testing.T, v any) []byte {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return bytes.Trim(raw, `"`)
}

// TestPasskeyKindMembers: prf_salt and wrapped_vault_key go together, an
// empty member is not an absent one, and vault.setup refuses a first passkey
// that approves only, at the challenge already.
func TestPasskeyKindMembers(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	vaultKey := softpasskey.NewVaultKey()
	p := e.newPasskey(vaultKey)
	check, _ := vault.SealVaultCheck(vaultKey)
	for name, mutate := range map[string]func(map[string]any){
		"salt only":    func(a map[string]any) { delete(a, "wrapped_vault_key") },
		"wrapped only": func(a map[string]any) { delete(a, "prf_salt") },
		"empty both":   func(a map[string]any) { a["prf_salt"], a["wrapped_vault_key"] = "", "" },
	} {
		a := p.fields(admin.KindPasskeyAdd, "laptop")
		mutate(a)
		status, resp := e.do("POST", "/v1/challenges", map[string]any{"action": a})
		wantError(t, "passkey.add "+name, status, resp, 400, "bad_request")
	}
	setup := setupAction(p, check)
	delete(setup, "prf_salt")
	delete(setup, "wrapped_vault_key")
	status, resp := e.do("POST", "/v1/challenges", map[string]any{"action": setup})
	wantError(t, "vault.setup with a first passkey that approves only", status, resp, 400, "bad_request")
	if msg, _ := resp["message"].(string); !strings.Contains(msg, "first passkey must unlock") {
		t.Fatalf("message = %q", msg)
	}
	status, resp = e.do("POST", "/v1/challenges", map[string]any{"action": p.fields(admin.KindPasskeyAdd, "laptop")})
	if status != http.StatusOK {
		t.Fatalf("passkey.add that unlocks: %d %v", status, resp)
	}
}

// TestVerifiedPasskeys: the list the passkey read serves is unset after start
// and after setup, set by the first unlock, follows every passkey change, and
// stays while locked. A record a state.json writer added is never in it (C2).
// GET /v1/status's passkeys_verified says whether it is set.
func TestVerifiedPasskeys(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	listed := func() ([]string, bool) {
		t.Helper()
		ps, ok := e.h.VerifiedPasskeys()
		var names []string
		for _, p := range ps {
			names = append(names, p.Name+"/"+p.Kind())
		}
		return names, ok
	}
	want := func(when string, wantOK bool, wantNames ...string) {
		t.Helper()
		names, ok := listed()
		if ok != wantOK || strings.Join(names, ",") != strings.Join(wantNames, ",") {
			t.Fatalf("%s: verified passkeys = %v, %t; want %v, %t", when, names, ok, wantNames, wantOK)
		}
		if _, resp := e.do("GET", "/v1/status", nil); resp["passkeys_verified"] != wantOK {
			t.Fatalf("%s: status passkeys_verified = %v, want %t", when, resp["passkeys_verified"], wantOK)
		}
	}
	want("before setup", false)
	first, vaultKey := e.setUp()
	want("after setup", false)
	e.unlock(first, 600)
	want("after unlock", true, "phone/unlocks")
	approver := e.newApprovesOnly()
	e.mustAct(approver.fields(admin.KindPasskeyAdd, "laptop"), first.cred, approver.cred, map[string]any{"registration": approver.reg})
	want("after add", true, "phone/unlocks", "laptop/approves only")

	// A record written outside the admin API while unlocked is not served.
	attacker := e.newPasskey(vaultKey)
	e.appendPasskey(attacker)
	want("after a state.json writer added a passkey", true, "phone/unlocks", "laptop/approves only")
	// The state no longer verifies, so a signed lock is refused; the local lock is not.
	e.h.LocalLock()
	want("after lock", true, "phone/unlocks", "laptop/approves only")

	// After a restart nothing is served until an unlock verifies the records;
	// one that fails, on the appended record, serves nothing.
	e.open()
	want("after restart", false)
	key, _ := softpasskey.UnwrapWithPRF(first.prf, first.wrapped)
	status, resp := e.act(unlockAction(600), first.cred, nil, map[string]any{"vault_key": webauthn.Base64URL(key)})
	wantError(t, "unlock with an appended passkey", status, resp, 403, "state_mac")
	want("after a refused unlock", false)
}

func extendAction(seconds int64) map[string]any {
	return map[string]any{"kind": admin.KindVaultExtend, "duration_s": seconds}
}

// windowEnd reads the window end GET /v1/status reports, or "" while locked.
func (e *env) windowEnd() string {
	e.t.Helper()
	_, resp := e.do("GET", "/v1/status", nil)
	end, _ := resp["window_ends_at"].(string)
	return end
}

// TestVaultExtend: vault.extend sets the open window to end duration_s from
// now, up to SCRO_PROXY_MAX_WINDOW, with a passkey that unlocks; the vault key
// stays, so a credential still opens. A passkey that approves only, a locked
// vault and a window past its end are refused, and audit verify takes the
// record.
func TestVaultExtend(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	first, vaultKey := e.setUp()
	e.unlock(first, 600)
	approver := e.newApprovesOnly()
	e.mustAct(approver.fields(admin.KindPasskeyAdd, "laptop"), first.cred, approver.cred, map[string]any{"registration": approver.reg})

	maxS := int64(admin.DefaultMaxWindow / time.Second)
	for _, d := range []any{0, maxS + 1, 60.5, "60"} {
		status, resp := e.do("POST", "/v1/challenges", map[string]any{"action": map[string]any{"kind": admin.KindVaultExtend, "duration_s": d}})
		wantError(t, fmt.Sprintf("extend by %v", d), status, resp, 400, "bad_request")
	}
	req := e.request(extendAction(60), e.challenge(extendAction(60)), first.cred, nil, map[string]any{"vault_key": webauthn.Base64URL(vaultKey)})
	status, resp := e.do("POST", "/v1/actions", req)
	wantError(t, "extend with a vault key", status, resp, 400, "bad_request")

	e.clock.Advance(5 * time.Minute)
	before := e.windowEnd()
	status, resp = e.act(extendAction(maxS), approver.cred, nil, nil)
	wantError(t, "approves only signs vault.extend", status, resp, 403, "approves_only")
	if got := e.windowEnd(); got != before {
		t.Fatalf("window end after a refused extend = %s, want %s", got, before)
	}

	e.mustAct(extendAction(maxS), first.cred, nil, nil)
	want := e.clock.Now().Add(admin.DefaultMaxWindow).Format(time.RFC3339Nano)
	if got := e.windowEnd(); got != want {
		t.Fatalf("window end after extend = %s, want %s", got, want)
	}
	e.clock.Advance(10 * time.Minute) // past the window's first end
	ct, _ := vault.SealCredential(vaultKey, "github-main", []byte("ghp_x"))
	e.mustAct(credentialPut("github-main", ct), first.cred, nil, map[string]any{"ciphertext": webauthn.Base64URL(ct)})

	// A window past its end has locked: nothing to extend.
	e.clock.Advance(admin.DefaultMaxWindow)
	status, resp = e.act(extendAction(600), first.cred, nil, nil)
	wantError(t, "extend after the window ended", status, resp, 409, "vault_locked")
	if e.vault.State() != vault.Locked {
		t.Fatalf("vault after extending an ended window: %s", e.vault.State())
	}

	e.open()
	e.unlock(first, 600)
	if _, err := server.VerifyAudit(e.dir); err != nil {
		t.Fatalf("audit verify: %v", err)
	}
	var kinds []string
	_, tail := e.do("GET", "/v1/audit?limit=1000", nil)
	for _, r := range tail["records"].([]any) {
		kinds = append(kinds, r.(map[string]any)["kind"].(string))
	}
	if !slices.Contains(kinds, admin.KindVaultExtend) || slices.Contains(kinds[slices.Index(kinds, admin.KindVaultExtend)+1:], admin.KindVaultExtend) {
		t.Fatalf("audit kinds = %v, want one vault.extend", kinds)
	}
}
