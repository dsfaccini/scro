package admin_test

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/dsfaccini/scro/proxy/internal/admin"
	"github.com/dsfaccini/scro/proxy/internal/server"
	"github.com/dsfaccini/scro/proxy/internal/store"
	"github.com/dsfaccini/scro/proxy/internal/webauthn"
)

var lockAction = map[string]any{"kind": admin.KindVaultLock}

// TestCancelWhileLocked (C-cancel-while-locked): any passkey on the list
// cancels a pending change while the vault is locked. The cancel survives a
// restart, the next unlock applies it before any other change, and the
// change's signer's cooldown counts from the cancel.
func TestCancelWhileLocked(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	a, vaultKey := e.setUp()
	e.unlock(a, 3600)
	b := e.newPasskey(vaultKey)
	e.mustAct(b.fields(admin.KindPasskeyAdd, "laptop"), a.cred, b.cred, map[string]any{"registration": b.reg})
	id := e.pendingID(removeAction(a), b.cred, nil, nil)
	e.mustAct(lockAction, b.cred, nil, nil)

	cancelledAt, seq := e.clock.Now(), e.store.Snapshot().StateSeq
	e.mustAct(securityAction(admin.KindSecurityCancel, id), a.cred, nil, nil)
	if got := e.store.Snapshot().StateSeq; got != seq {
		t.Fatalf("a cancel while locked counted a sealed change: state_seq %d, was %d", got, seq)
	}
	if changes := e.securityChanges(); len(changes) != 0 {
		t.Fatalf("a change cancelled while locked still waits in status: %v", changes)
	}
	code, resp := e.act(securityAction(admin.KindSecurityCancel, id), a.cred, nil, nil)
	wantError(t, "a second cancel while locked", code, resp, http.StatusNotFound, "not_found")

	e.open()
	if changes := e.securityChanges(); len(changes) != 0 {
		t.Fatalf("a restart brought back the change cancelled while locked: %v", changes)
	}
	e.clock.Advance(time.Hour)
	e.unlock(b, 3600)
	if len(e.store.Snapshot().SignedWhileLocked) != 0 {
		t.Fatal("the unlock left the cancel waiting")
	}
	code, resp = e.act(securityAction(admin.KindSecurityFinish, id), b.cred, nil, nil)
	wantError(t, "finish after a cancel while locked", code, resp, http.StatusNotFound, "not_found")
	code, resp = e.act(removeAction(a), b.cred, nil, nil)
	wantError(t, "B starts again within 24 h of the cancel", code, resp, http.StatusConflict, "security_change_cancelled")
	if msg, _ := resp["message"].(string); !strings.Contains(msg, cancelledAt.Add(store.SecurityCooldown).UTC().Format(time.RFC3339)) {
		t.Fatalf("the cooldown does not count from the cancel's signing: %s", msg)
	}
	if got := e.passkeyKinds(); len(got) != 2 || got["phone"] != "unlocks" {
		t.Fatalf("passkeys: %v", got)
	}
	if _, err := server.VerifyAudit(e.dir); err != nil {
		t.Fatalf("audit verify: %v", err)
	}
}

// TestCancelWhileLockedPastDue: a change cancelled while locked does not
// finish even when its signer unlocks after it fell due: the unlock applies
// the cancel first.
func TestCancelWhileLockedPastDue(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	a, vaultKey := e.setUp()
	e.unlock(a, 3600)
	b := e.newPasskey(vaultKey)
	e.mustAct(b.fields(admin.KindPasskeyAdd, "laptop"), a.cred, b.cred, map[string]any{"registration": b.reg})
	id := e.pendingID(removeAction(a), b.cred, nil, nil)
	e.mustAct(lockAction, b.cred, nil, nil)
	e.mustAct(securityAction(admin.KindSecurityCancel, id), a.cred, nil, nil)

	e.clock.Advance(store.SecurityDelay + time.Hour)
	e.unlock(b, 3600)
	code, resp := e.act(securityAction(admin.KindSecurityFinish, id), b.cred, nil, nil)
	wantError(t, "finish past due after a cancel while locked", code, resp, http.StatusNotFound, "not_found")
	if got := e.passkeyKinds(); len(got) != 2 || got["phone"] != "unlocks" {
		t.Fatalf("the change removed the person's passkey: %v", got)
	}
	if _, err := server.VerifyAudit(e.dir); err != nil {
		t.Fatalf("audit verify: %v", err)
	}
}

// TestCancelWhileLockedNeedsItsKey: a cancel signed while locked under a
// record that state.json held then, but that differs from the record the
// unlock verifies, is dropped: writing state.json without the vault key
// cancels nothing: the change still waits, and the person cancels it again.
func TestCancelWhileLockedNeedsItsKey(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	a, vaultKey := e.setUp()
	e.unlock(a, 3600)
	b := e.newPasskey(vaultKey)
	e.mustAct(b.fields(admin.KindPasskeyAdd, "laptop"), a.cred, b.cred, map[string]any{"registration": b.reg})
	id := e.pendingID(removeAction(b), a.cred, nil, nil)
	e.mustAct(lockAction, a.cred, nil, nil)

	// Another key under B's credential id, in B's record while it signs.
	other := e.newPasskey(vaultKey)
	other.cred.ID, other.cred.SignCount = b.cred.ID, b.cred.SignCount
	setKey := func(key []byte) {
		t.Helper()
		err := e.store.Update(func(st *store.State) error {
			for i := range st.Passkeys {
				if bytes.Equal(st.Passkeys[i].CredentialID, b.cred.ID) {
					st.Passkeys[i].PublicKey = key
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	setKey(other.reg.PublicKey)
	e.mustAct(securityAction(admin.KindSecurityCancel, id), other.cred, nil, nil)
	setKey(b.reg.PublicKey)

	e.unlock(a, 3600)
	if changes := e.securityChanges(); len(changes) != 1 {
		t.Fatalf("a cancel under another key applied: %v", changes)
	}
	if !strings.Contains(e.logs.String(), "dropped a security.cancel signed while locked") {
		t.Fatalf("no log of the dropped cancel: %s", e.logs.String())
	}
	e.mustAct(securityAction(admin.KindSecurityCancel, id), b.cred, nil, nil)
	if changes := e.securityChanges(); len(changes) != 0 {
		t.Fatalf("the cancel again left the change waiting: %v", changes)
	}
}

// TestRemoveWhileLocked (C-cancel-while-locked): a passkey that unlocks
// removes one that approves only while the vault is locked. From then on the
// removed passkey signs nothing, a lock included, and approves nothing; the
// next unlock removes it. A passkey that unlocks still needs an unlocked
// vault to be removed.
func TestRemoveWhileLocked(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	a, vaultKey := e.setUp()
	e.unlock(a, 3600)
	approver := e.newApprovesOnly()
	e.mustAct(approver.fields(admin.KindPasskeyAdd, "work"), a.cred, approver.cred, map[string]any{"registration": approver.reg})
	b := e.newPasskey(vaultKey)
	e.mustAct(b.fields(admin.KindPasskeyAdd, "laptop"), a.cred, b.cred, map[string]any{"registration": b.reg})
	e.readCookie = ""
	e.mustAct(lockAction, approver.cred, nil, nil)
	approverCookie := e.readCookie
	if approverCookie == "" {
		t.Fatal("the lock set no read cookie")
	}

	code, resp := e.act(removeAction(b), approver.cred, nil, nil)
	wantError(t, "a removal by a passkey that approves only", code, resp, http.StatusForbidden, "approves_only")
	code, resp = e.act(removeAction(b), a.cred, nil, nil)
	wantError(t, "removing a passkey that unlocks while locked", code, resp, http.StatusConflict, "vault_locked")

	e.mustAct(removeAction(approver), a.cred, nil, nil)
	code, resp = e.act(lockAction, approver.cred, nil, nil)
	wantError(t, "a lock by the removed passkey", code, resp, http.StatusUnauthorized, "passkey_removed")
	code, resp = e.act(removeAction(approver), a.cred, nil, nil)
	wantError(t, "a second removal while locked", code, resp, http.StatusNotFound, "not_found")
	byApprover, _ := approver.cred.Assert(digest(change))
	if code, resp := e.checkAssertion(digest(change), gateAssertionJSON(byApprover)); code != http.StatusOK || resp["verified"] != false {
		t.Fatalf("the removed passkey still approves: %d %v", code, resp)
	}
	if got := e.passkeyKinds(); len(got) != 2 || got["work"] != "" {
		t.Fatalf("status still lists the removed passkey: %v", got)
	}
	e.readCookie = approverCookie
	e.wantNoRead("its passkey removed while locked")

	e.open()
	e.unlock(a, 3600)
	if got := e.passkeyKinds(); len(got) != 2 || got["phone"] != "unlocks" || got["laptop"] != "unlocks" {
		t.Fatalf("passkeys after the unlock: %v", got)
	}
	code, resp = e.act(lockAction, approver.cred, nil, nil)
	wantError(t, "a lock by the removed passkey after the unlock", code, resp, http.StatusUnauthorized, "unknown_passkey")
	if _, err := server.VerifyAudit(e.dir); err != nil {
		t.Fatalf("audit verify: %v", err)
	}
}

// TestSignedWhileLockedNeedsTheSignersAssertion: an entry written into
// state.json without the signer's passkey applies nothing at the unlock,
// which verifies each entry's assertion against the verified record, and it
// never keeps a passkey that unlocks from signing.
func TestSignedWhileLockedNeedsTheSignersAssertion(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	a, vaultKey := e.setUp()
	e.unlock(a, 3600)
	approver := e.newApprovesOnly()
	e.mustAct(approver.fields(admin.KindPasskeyAdd, "work"), a.cred, approver.cred, map[string]any{"registration": approver.reg})
	b := e.newPasskey(vaultKey)
	e.mustAct(b.fields(admin.KindPasskeyAdd, "laptop"), a.cred, b.cred, map[string]any{"registration": b.reg})
	e.mustAct(lockAction, a.cred, nil, nil)

	forged := func(target []byte) store.SignedWhileLocked {
		action, err := json.Marshal(map[string]any{"kind": admin.KindPasskeyRemove, "credential_id": webauthn.Base64URL(target)})
		if err != nil {
			t.Fatal(err)
		}
		return store.SignedWhileLocked{Kind: admin.KindPasskeyRemove, Target: target, Signer: a.cred.ID, At: e.clock.Now(),
			Action: action, Nonce: make([]byte, 40), ClientDataJSON: []byte("{}"), AuthenticatorData: make([]byte, 37), Signature: []byte{1}}
	}
	err := e.store.Update(func(st *store.State) error {
		st.SignedWhileLocked = append(st.SignedWhileLocked, forged(approver.cred.ID), forged(b.cred.ID))
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}

	e.unlock(b, 3600)
	if got := e.passkeyKinds(); len(got) != 3 || got["work"] != "approves only" {
		t.Fatalf("a forged removal applied: %v", got)
	}
	if !strings.Contains(e.logs.String(), "dropped a passkey.remove signed while locked") {
		t.Fatalf("no log of the dropped removal: %s", e.logs.String())
	}
	e.mustAct(lockAction, approver.cred, nil, nil)
}

// TestSignedWhileLockedDropsAtStartWhatNoPasskeySigned: the proxy process
// drops, at start, each entry in state.json that no passkey signed, so it
// hides no change and refuses no real cancel.
func TestSignedWhileLockedDropsAtStartWhatNoPasskeySigned(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	a, vaultKey := e.setUp()
	e.unlock(a, 3600)
	b := e.newPasskey(vaultKey)
	e.mustAct(b.fields(admin.KindPasskeyAdd, "laptop"), a.cred, b.cred, map[string]any{"registration": b.reg})
	id := e.pendingID(removeAction(a), b.cred, nil, nil)
	e.mustAct(lockAction, a.cred, nil, nil)

	action, err := json.Marshal(map[string]any{"kind": admin.KindSecurityCancel, "id": id})
	if err != nil {
		t.Fatal(err)
	}
	changeID, err := base64.RawURLEncoding.DecodeString(id.(string))
	if err != nil {
		t.Fatal(err)
	}
	err = e.store.Update(func(st *store.State) error {
		st.SignedWhileLocked = append(st.SignedWhileLocked, store.SignedWhileLocked{Kind: admin.KindSecurityCancel, ID: changeID, Signer: b.cred.ID, At: e.clock.Now(),
			Action: action, Nonce: make([]byte, 40), ClientDataJSON: []byte("{}"), AuthenticatorData: make([]byte, 37), Signature: []byte{1}})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	e.open()
	if changes := e.securityChanges(); len(changes) != 1 {
		t.Fatalf("an entry no passkey signed hides the change: %v", changes)
	}
	if !strings.Contains(e.logs.String(), "dropped a security.cancel signed while locked at start") {
		t.Fatalf("no log of the dropped cancel: %s", e.logs.String())
	}
	e.mustAct(securityAction(admin.KindSecurityCancel, id), a.cred, nil, nil)
	e.clock.Advance(store.SecurityDelay + time.Hour)
	e.unlock(b, 3600)
	code, resp := e.act(securityAction(admin.KindSecurityFinish, id), b.cred, nil, nil)
	wantError(t, "finish after the person's cancel", code, resp, http.StatusNotFound, "not_found")
	if _, err := server.VerifyAudit(e.dir); err != nil {
		t.Fatalf("audit verify: %v", err)
	}
}
