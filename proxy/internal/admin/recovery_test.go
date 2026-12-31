package admin_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"net/http"
	"path/filepath"
	"testing"
	"time"

	"github.com/dsfaccini/scro/proxy/internal/admin"
	"github.com/dsfaccini/scro/proxy/internal/server"
	"github.com/dsfaccini/scro/proxy/internal/store"
	"github.com/dsfaccini/scro/proxy/internal/testing/softpasskey"
	"github.com/dsfaccini/scro/proxy/internal/vault"
	"github.com/dsfaccini/scro/proxy/internal/webauthn"
)

func recoveryAction(kind string, p passkey) map[string]any {
	var credentialID webauthn.Base64URL = p.cred.ID
	return map[string]any{"kind": kind, "credential_id": credentialID}
}

func TestRecoveryRoleDelay(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	first, key := e.setUp()
	e.unlock(first, 3600)
	enable := recoveryAction(admin.KindRecoveryEnable, first)
	id := e.pendingID(enable, first.cred, nil, nil)
	finish := securityAction(admin.KindSecurityFinish, id)
	if e.store.Snapshot().Passkeys[0].Recovery != nil {
		t.Fatal("starting the recovery role activated it")
	}
	// The same sole unlocking signer can still add an ordinary passkey immediately.
	second := e.newPasskey(key)
	resp := e.mustAct(second.fields(admin.KindPasskeyAdd, "spare"), first.cred, second.cred, map[string]any{"registration": second.reg})
	if resp["pending"] != nil {
		t.Fatalf("ordinary add waited: %v", resp)
	}
	early := e.request(finish, e.challenge(finish), first.cred, nil, nil)
	code, resp := e.do("POST", "/v1/actions", early)
	wantError(t, "early role finish", code, resp, http.StatusConflict, "security_delay")
	e.mustAct(map[string]any{"kind": admin.KindVaultLock}, first.cred, nil, nil)
	e.open()
	e.clock.Advance(store.SecurityDelay - time.Second)
	code, resp = e.act(finish, first.cred, nil, nil)
	wantError(t, "role finish while locked", code, resp, http.StatusConflict, "vault_locked")
	e.unlock(second, 3600)
	presigned := e.request(finish, e.challenge(finish), first.cred, nil, nil)
	e.clock.Advance(time.Second)
	code, resp = e.do("POST", "/v1/actions", presigned)
	wantError(t, "finish tap before eligibility", code, resp, http.StatusConflict, "recovery_finish_fresh")
	code, resp = e.do("POST", "/v1/actions", early)
	wantError(t, "stale finish tap", code, resp, http.StatusUnauthorized, "bad_nonce")
	code, resp = e.act(finish, second.cred, nil, nil)
	wantError(t, "different finish signer", code, resp, http.StatusForbidden, "not_starter")
	e.mustAct(finish, first.cred, nil, nil)
	st := e.store.Snapshot()
	if st.Passkeys[0].Recovery == nil || !st.Passkeys[0].Recovery.Equal(e.clock.Now()) || st.Passkeys[1].Recovery != nil {
		t.Fatalf("unexpected recovery activation: %v, %v", st.Passkeys[0].Recovery, st.Passkeys[1].Recovery)
	}
	third := e.newPasskey(key)
	id = e.pendingID(third.fields(admin.KindPasskeyAdd, "third"), first.cred, third.cred, map[string]any{"registration": third.reg})
	e.mustAct(securityAction(admin.KindSecurityCancel, id), second.cred, nil, nil)
	for _, action := range []map[string]any{removeAction(second), recoveryAction(admin.KindRecoveryDisable, first)} {
		e.clock.Advance(store.SecurityCooldown)
		e.unlock(first, 3600)
		id = e.pendingID(action, first.cred, nil, nil)
		e.mustAct(map[string]any{"kind": admin.KindVaultLock}, first.cred, nil, nil)
		e.mustAct(securityAction(admin.KindSecurityCancel, id), second.cred, nil, nil)
		e.unlock(second, 3600)
		if len(e.securityChanges()) != 0 || len(e.store.Snapshot().Passkeys) != 2 || e.store.Snapshot().Passkeys[0].Recovery == nil {
			t.Fatalf("locked cancellation did not preserve both passkeys and the role for %v", action["kind"])
		}
	}
	if _, err := server.VerifyAudit(e.dir); err != nil {
		t.Fatal(err)
	}
	// The cancelled revocation leaves the role, so it counts nowhere.
	if got := e.counts.Snapshot().RecoveryRoles; got["started"] != 1 || got["activated"] != 1 || len(got) != 2 {
		t.Fatalf("recovery role counts = %v", got)
	}
}

func TestRecoveryRolePreservesPendingOfferAndCooldown(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	first, vaultKey := e.setUp()
	e.unlock(first, 3600)
	second := e.newPasskey(vaultKey)
	e.mustAct(second.fields(admin.KindPasskeyAdd, "daily"), first.cred, second.cred, map[string]any{"registration": second.reg})
	activation := e.pendingID(recoveryAction(admin.KindRecoveryEnable, first), second.cred, nil, nil)
	e.clock.Advance(store.SecurityDelay)
	e.unlock(first, 3600)
	key := bytes.Repeat([]byte{0x41}, sha256.Size)
	o, action := e.nativeOffer(key, vaultKey)
	e.mustPossess(o)
	add := e.pendingID(action, first.cred, nil, nil)
	start := e.clock.Now()
	waiting := map[string]any{"state": "waiting", "earliest_finish_at": start.Add(store.SecurityDelay).UTC().Format(time.RFC3339),
		"latest_finish_at": start.Add(store.SecurityDelay + store.SecurityFinishWindow).UTC().Format(time.RFC3339)}
	e.nativeOfferStatus(o, key, waiting)
	e.mustAct(securityAction(admin.KindSecurityFinish, activation), second.cred, nil, nil)
	e.nativeOfferStatus(o, key, waiting)
	revocation := e.pendingID(recoveryAction(admin.KindRecoveryDisable, first), second.cred, nil, nil)
	e.clock.Advance(store.SecurityDelay)
	e.unlock(first, 3600)
	e.mustAct(securityAction(admin.KindSecurityFinish, add), first.cred, nil, nil)
	e.nativeOfferStatus(o, key, map[string]any{"state": "admitted"})
	removal := e.pendingID(removeAction(second), first.cred, nil, nil)
	e.mustAct(securityAction(admin.KindSecurityCancel, removal), second.cred, nil, nil)
	e.mustAct(securityAction(admin.KindSecurityFinish, revocation), second.cred, nil, nil)
	st := e.store.Snapshot()
	if st.Passkeys[0].Recovery != nil || len(st.SecurityChanges) != 1 || st.SecurityChanges[0].CancelledAt == nil {
		t.Fatal("role revocation did not preserve the cancelled change")
	}
	if got := e.counts.Snapshot().RecoveryRoles; got["started"] != 1 || got["activated"] != 1 || got["revoked"] != 1 || len(got) != 3 {
		t.Fatalf("recovery role counts = %v", got)
	}
	code, resp := e.act(removeAction(second), first.cred, nil, nil)
	wantError(t, "cooldown after role revocation", code, resp, http.StatusConflict, "security_change_cancelled")
	if _, err := server.VerifyAudit(e.dir); err != nil {
		t.Fatal(err)
	}
}

func TestRecoveryStatusRequiresVerifiedPasskey(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	first, key := e.setUp()
	e.unlock(first, 3600)
	second := e.newPasskey(key)
	e.mustAct(second.fields(admin.KindPasskeyAdd, "daily"), first.cred, second.cred, map[string]any{"registration": second.reg})
	id := e.pendingID(recoveryAction(admin.KindRecoveryEnable, first), first.cred, nil, nil)
	e.clock.Advance(store.SecurityDelay)
	e.unlock(first, 3600)
	e.mustAct(securityAction(admin.KindSecurityFinish, id), first.cred, nil, nil)
	activation := e.clock.Now()

	check := func(phase string, verified, enrolled bool) {
		t.Helper()
		code, _ := e.do("GET", "/v1/status", nil)
		var status struct {
			Verified bool `json:"passkeys_verified"`
			Passkeys []struct {
				ID       webauthn.Base64URL `json:"credential_id"`
				Name     string             `json:"name"`
				Recovery *time.Time         `json:"recovery"`
			} `json:"passkeys"`
		}
		if err := json.Unmarshal([]byte(e.responses[len(e.responses)-1]), &status); err != nil {
			t.Fatal(err)
		}
		if code != http.StatusOK || status.Verified != verified || len(status.Passkeys) != 2 {
			t.Fatalf("%s: status %d, verified %t, passkeys %v", phase, code, status.Verified, status.Passkeys)
		}
		for _, p := range status.Passkeys {
			if p.Name == "" {
				t.Fatalf("%s: read tap did not give access to passkey metadata", phase)
			}
			want := enrolled && bytes.Equal(p.ID, first.cred.ID)
			if (p.Recovery != nil) != want || want && !p.Recovery.Equal(activation) {
				t.Fatalf("%s: %s recovery = %v, want enrolled %t", phase, p.Name, p.Recovery, want)
			}
		}
	}

	check("after activation", true, true)
	e.mustAct(map[string]any{"kind": admin.KindVaultLock}, first.cred, nil, nil)
	e.open()
	e.readCookie = ""
	e.mustAct(map[string]any{"kind": admin.KindVaultRead}, second.cred, nil, nil)
	check("locked read after restart", false, false)
	e.unlock(second, 3600)
	check("after verification", true, true)
	e.mustAct(map[string]any{"kind": admin.KindVaultLock}, second.cred, nil, nil)
	check("after an ordinary lock", true, true)
	if err := e.store.Update(func(st *store.State) error {
		unverified := activation.Add(time.Hour)
		st.Passkeys[0].Recovery = &unverified
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	check("a changed raw timestamp", true, true)
	if err := e.store.Update(func(st *store.State) error {
		st.Passkeys[0].PublicKey = bytes.Clone(st.Passkeys[1].PublicKey)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	check("a nonmatching passkey record", true, false)
}

func TestRecoveryRoleRequiresDeviceBoundPRF(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	first, key := e.setUp()
	e.unlock(first, 3600)
	e.auth = softpasskey.New(rpID, origin)
	e.auth.BE = true
	synced := e.newPasskey(key)
	e.mustAct(synced.fields(admin.KindPasskeyAdd, "synced"), first.cred, synced.cred, map[string]any{"registration": synced.reg})
	code, resp := e.act(recoveryAction(admin.KindRecoveryEnable, synced), first.cred, nil, nil)
	wantError(t, "backup-eligible key", code, resp, http.StatusForbidden, "recovery_ineligible")

	// An enrolled record from before BE was stored can still unlock and sign.
	mac, err := vault.NewMACKey(key)
	if err != nil {
		t.Fatal(err)
	}
	defer mac.Clear()
	if err := e.store.Update(func(st *store.State) error {
		p := &st.Passkeys[0]
		p.BackupEligible = nil
		msg, err := p.MACMessage()
		if err != nil {
			return err
		}
		p.MAC, err = mac.RecordMAC(msg)
		if err != nil {
			return err
		}
		return st.Seal(mac)
	}); err != nil {
		t.Fatal(err)
	}
	e.mustAct(map[string]any{"kind": admin.KindVaultLock}, first.cred, nil, nil)
	e.open()
	e.unlock(first, 3600)
	code, resp = e.act(recoveryAction(admin.KindRecoveryEnable, first), first.cred, nil, nil)
	wantError(t, "legacy backup eligibility", code, resp, http.StatusForbidden, "recovery_ineligible")
}

func TestRecoveryCancelBeforeFinish(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	first, key := e.setUp()
	e.unlock(first, 3600)
	second := e.newPasskey(key)
	e.mustAct(second.fields(admin.KindPasskeyAdd, "daily"), first.cred, second.cred, map[string]any{"registration": second.reg})
	id := e.pendingID(recoveryAction(admin.KindRecoveryEnable, first), first.cred, nil, nil)
	e.mustAct(map[string]any{"kind": admin.KindVaultLock}, first.cred, nil, nil)
	e.clock.Advance(store.SecurityDelay)
	finish := securityAction(admin.KindSecurityFinish, id)
	signedFinish := e.request(finish, e.challenge(finish), first.cred, nil, nil)
	e.mustAct(securityAction(admin.KindSecurityCancel, id), second.cred, nil, nil)
	e.unlock(second, 3600)
	code, resp := e.do("POST", "/v1/actions", signedFinish)
	wantError(t, "cancel before finish", code, resp, http.StatusNotFound, "not_found")
	e.clock.Advance(store.SecurityCooldown)
	e.unlock(first, 3600)
	id = e.pendingID(recoveryAction(admin.KindRecoveryEnable, first), first.cred, nil, nil)
	e.clock.Advance(store.SecurityDelay)
	e.unlock(first, 3600)
	e.mustAct(securityAction(admin.KindSecurityFinish, id), first.cred, nil, nil)
	code, resp = e.act(securityAction(admin.KindSecurityCancel, id), second.cred, nil, nil)
	wantError(t, "finish before cancel", code, resp, http.StatusNotFound, "not_found")
}

func TestLockedRecoveryProof(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	first, key := e.setUp()
	e.unlock(first, 3600)
	id := e.pendingID(recoveryAction(admin.KindRecoveryEnable, first), first.cred, nil, nil)
	e.clock.Advance(store.SecurityDelay)
	e.unlock(first, 3600)
	e.mustAct(securityAction(admin.KindSecurityFinish, id), first.cred, nil, nil)
	e.clock.Advance(time.Second)
	e.mustAct(map[string]any{"kind": admin.KindVaultLock}, first.cred, nil, nil)
	e.open()
	enrolled := e.store.Snapshot()
	scope := admin.RecoveryProofScope{VaultID: e.store.VaultID(), AttemptID: []byte("test attempt"), Installation: sha256.Sum256([]byte("test installation")), StartedAt: e.clock.Now()}
	e.clock.Advance(store.SecurityDelay)
	sealed, err := vault.SealCredential(key, "test", []byte("synthetic credential"))
	if err != nil {
		t.Fatal(err)
	}
	issue := func(scope admin.RecoveryProofScope) (webauthn.Issued, webauthn.Assertion) {
		t.Helper()
		ch, err := e.h.IssueRecoveryProofForTest(scope)
		if err != nil {
			t.Fatal(err)
		}
		as, err := first.cred.Assert(ch.Challenge)
		if err != nil {
			t.Fatal(err)
		}
		return ch, as
	}
	check := func(scope admin.RecoveryProofScope, witness []byte, ch webauthn.Issued, as webauthn.Assertion) error {
		t.Helper()
		candidate := bytes.Clone(key)
		err := e.h.VerifyLockedRecoveryForTest(scope, witness, ch.Nonce, candidate, as)
		if !bytes.Equal(candidate, make([]byte, len(key))) || e.vault.State() != vault.Locked {
			t.Fatal("the locked proof retained its key or opened an unlock window")
		}
		if err := e.vault.CheckCiphertext("test", sealed, func([]byte) error {
			t.Fatal("a locked vault released data")
			return nil
		}); !errors.Is(err, vault.ErrLocked) {
			t.Fatalf("locked credential check: %v", err)
		}
		return err
	}

	ch, as := issue(scope)
	for _, path := range []string{"/v1/challenges", "/v1/actions"} {
		code, resp := e.do("POST", path, map[string]any{"action": map[string]any{"kind": "device.enrollment.recover"}})
		wantError(t, "public recovery proof at "+path, code, resp, http.StatusBadRequest, "bad_request")
	}
	statePath := filepath.Join(e.dir, store.FileName)
	before, records := readFile(t, statePath), e.audit.Records()
	otherAttempt := scope
	otherAttempt.AttemptID = []byte("other attempt")
	otherInstallation := scope
	otherInstallation.Installation = sha256.Sum256([]byte("other installation"))
	otherVault := scope
	otherVault.VaultID = "other vault"
	oldAttempt := scope
	oldAttempt.StartedAt = *enrolled.Passkeys[0].Recovery
	for _, invalidScope := range []admin.RecoveryProofScope{otherAttempt, otherInstallation, otherVault, oldAttempt} {
		if err := check(invalidScope, enrolled.StateMAC, ch, as); err == nil {
			t.Fatalf("wrong recovery scope verified: %+v", invalidScope)
		}
	}
	if err := check(scope, nil, ch, as); err == nil {
		t.Fatal("proof without a current-state witness verified")
	}
	unlockChallenge := e.challenge(unlockAction(3600))
	unlockAssertion, err := first.cred.Assert(unlockChallenge.challenge)
	if err != nil {
		t.Fatal(err)
	}
	if err := check(scope, enrolled.StateMAC, webauthn.Issued{Nonce: unlockChallenge.nonce}, unlockAssertion); err == nil {
		t.Fatal("an unlock tap verified as recovery")
	}
	if err := check(scope, enrolled.StateMAC, ch, as); err != nil {
		t.Fatal(err)
	}
	if err := check(scope, enrolled.StateMAC, ch, as); err == nil {
		t.Fatal("replayed proof verified")
	}
	if !bytes.Equal(readFile(t, statePath), before) || e.audit.Records() != records {
		t.Fatal("verifying the locked proof wrote state or audit")
	}

	e.unlock(first, 3600)
	id = e.pendingID(recoveryAction(admin.KindRecoveryDisable, first), first.cred, nil, nil)
	e.clock.Advance(store.SecurityDelay)
	e.unlock(first, 3600)
	ch, as = issue(scope)
	e.mustAct(securityAction(admin.KindSecurityFinish, id), first.cred, nil, nil)
	e.mustAct(map[string]any{"kind": admin.KindVaultLock}, first.cred, nil, nil)
	revoked := e.store.Snapshot()
	if err := check(scope, revoked.StateMAC, ch, as); err == nil {
		t.Fatal("a tap issued before revocation verified")
	}
	if err := e.store.Update(func(st *store.State) error {
		st.Passkeys[0].Recovery = enrolled.Passkeys[0].Recovery
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	ch, as = issue(scope)
	if err := check(scope, revoked.StateMAC, ch, as); err == nil {
		t.Fatal("a recovery role written without a matching record MAC verified")
	}
	if err := e.store.Update(func(st *store.State) error {
		*st = enrolled
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	e.open()
	ch, as = issue(scope)
	if err := check(scope, revoked.StateMAC, ch, as); err == nil {
		t.Fatal("restoring an authenticated older state revived the revoked recovery role")
	}
}
