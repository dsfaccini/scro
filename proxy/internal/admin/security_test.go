package admin_test

import (
	"net/http"
	"testing"
	"time"

	"github.com/dsfaccini/scro/proxy/internal/admin"
	"github.com/dsfaccini/scro/proxy/internal/server"
	"github.com/dsfaccini/scro/proxy/internal/store"
	"github.com/dsfaccini/scro/proxy/internal/testing/softpasskey"
)

func securityAction(kind string, id any) map[string]any {
	return map[string]any{"kind": kind, "id": id}
}

// pendingID signs a, checks that it waits the security delay with its finish
// window, and returns the change's id.
func (e *env) pendingID(a map[string]any, signer, possessor *softpasskey.Credential, extra map[string]any) any {
	e.t.Helper()
	now := e.clock.Now()
	resp := e.mustAct(a, signer, possessor, extra)
	pending, ok := resp["pending"].(map[string]any)
	if !ok {
		e.t.Fatalf("%s applied at once: %v", a["kind"], resp)
	}
	if pending["earliest_finish_at"] != now.Add(store.SecurityDelay).UTC().Format(time.RFC3339) ||
		pending["latest_finish_at"] != now.Add(store.SecurityDelay+store.SecurityFinishWindow).UTC().Format(time.RFC3339) {
		e.t.Fatalf("pending = %v", pending)
	}
	return pending["id"]
}

// securityChanges reads GET /v1/status's security_changes.
func (e *env) securityChanges() []any {
	e.t.Helper()
	_, status := e.do("GET", "/v1/status", nil)
	return status["security_changes"].([]any)
}

// TestSecurityDelay (C289): with two passkeys that unlock, A's removal
// of B waits 24 h and B still signs; B cancels, and A starts no other for
// 24 h; then A's next removal finishes after 24 h, by A only. A restart keeps
// the change, and audit verify checks its records.
func TestSecurityDelay(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	a, vaultKey := e.setUp()
	e.unlock(a, 3600)
	b := e.newPasskey(vaultKey)
	// A is the only passkey that unlocks: its add applies at once.
	if resp := e.mustAct(b.fields(admin.KindPasskeyAdd, "laptop"), a.cred, b.cred, map[string]any{"registration": b.reg}); resp["pending"] != nil {
		t.Fatalf("the add by the only passkey that unlocks waits: %v", resp)
	}

	id := e.pendingID(removeAction(b), a.cred, nil, nil)
	if got := e.passkeyKinds(); len(got) != 2 {
		t.Fatalf("passkeys after a pending removal: %v", got)
	}
	changes := e.securityChanges()
	if len(changes) != 1 {
		t.Fatalf("status security_changes = %v", changes)
	}
	if c := changes[0].(map[string]any); c["kind"] != admin.KindPasskeyRemove || c["target_name"] != "laptop" || c["signer_name"] != "phone" {
		t.Fatalf("status security_changes = %v", changes)
	}
	e.mustAct(map[string]any{"kind": admin.KindVaultExtend, "duration_s": 3600}, b.cred, nil, nil)
	c := e.newPasskey(vaultKey)
	code, resp := e.act(c.fields(admin.KindPasskeyAdd, "key"), a.cred, c.cred, map[string]any{"registration": c.reg})
	wantError(t, "a second change by A", code, resp, http.StatusConflict, "security_change_pending")
	code, resp = e.act(securityAction(admin.KindSecurityFinish, id), a.cred, nil, nil)
	wantError(t, "finish before 24 h", code, resp, http.StatusConflict, "security_delay")
	code, resp = e.act(securityAction(admin.KindSecurityFinish, id), b.cred, nil, nil)
	wantError(t, "finish by B", code, resp, http.StatusForbidden, "not_starter")

	e.mustAct(securityAction(admin.KindSecurityCancel, id), b.cred, nil, nil)
	code, resp = e.act(securityAction(admin.KindSecurityFinish, id), a.cred, nil, nil)
	wantError(t, "finish after a cancel", code, resp, http.StatusNotFound, "not_found")
	code, resp = e.act(removeAction(b), a.cred, nil, nil)
	wantError(t, "A starts again within 24 h of a cancel", code, resp, http.StatusConflict, "security_change_cancelled")

	e.clock.Advance(store.SecurityCooldown)
	e.unlock(a, 3600)
	id = e.pendingID(removeAction(b), a.cred, nil, nil)
	// A restart keeps the pending change. The lock first stops the window's
	// timer, which would otherwise end the old process's window on its log.
	e.mustAct(map[string]any{"kind": admin.KindVaultLock}, a.cred, nil, nil)
	e.open()
	e.unlock(b, 3600)
	if len(e.securityChanges()) != 1 {
		t.Fatal("the restart dropped the pending change")
	}
	e.clock.Advance(store.SecurityDelay)
	e.unlock(a, 3600)
	e.mustAct(securityAction(admin.KindSecurityFinish, id), a.cred, nil, nil)
	if got := e.passkeyKinds(); len(got) != 1 || got["phone"] != "unlocks" {
		t.Fatalf("passkeys after the finish: %v", got)
	}
	if _, err := server.VerifyAudit(e.dir); err != nil {
		t.Fatalf("audit verify: %v", err)
	}
}

// TestSecurityDelayLapses: a change not finished within 7 days after the
// security delay lapses, and its signer may start another.
func TestSecurityDelayLapses(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	a, vaultKey := e.setUp()
	e.unlock(a, 3600)
	b := e.newPasskey(vaultKey)
	e.mustAct(b.fields(admin.KindPasskeyAdd, "laptop"), a.cred, b.cred, map[string]any{"registration": b.reg})
	id := e.pendingID(removeAction(b), a.cred, nil, nil)
	e.clock.Advance(store.SecurityDelay + store.SecurityFinishWindow + time.Second)
	e.unlock(a, 3600)
	if len(e.securityChanges()) != 0 {
		t.Fatal("a lapsed change still waits")
	}
	code, resp := e.act(securityAction(admin.KindSecurityFinish, id), a.cred, nil, nil)
	wantError(t, "finish after the latest finish", code, resp, http.StatusNotFound, "not_found")
	e.pendingID(removeAction(b), a.cred, nil, nil)
}

// TestSecurityDelayAdd: with two passkeys that unlock, an add waits, and the
// passkey it adds signs nothing until its signer finishes it. A passkey that
// unlocks removes one that approves only at once, a passkey removes itself
// at once, and a removed signer's change goes with it.
func TestSecurityDelayAdd(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	a, vaultKey := e.setUp()
	e.unlock(a, 3600)
	approver := e.newApprovesOnly()
	e.mustAct(approver.fields(admin.KindPasskeyAdd, "work"), a.cred, approver.cred, map[string]any{"registration": approver.reg})
	b := e.newPasskey(vaultKey)
	e.mustAct(b.fields(admin.KindPasskeyAdd, "laptop"), a.cred, b.cred, map[string]any{"registration": b.reg})

	c := e.newPasskey(vaultKey)
	id := e.pendingID(c.fields(admin.KindPasskeyAdd, "key"), a.cred, c.cred, map[string]any{"registration": c.reg})
	code, resp := e.act(map[string]any{"kind": admin.KindVaultLock}, c.cred, nil, nil)
	wantError(t, "the pending passkey signs", code, resp, http.StatusUnauthorized, "unknown_passkey")
	code, resp = e.act(c.fields(admin.KindPasskeyAdd, "key"), b.cred, c.cred, map[string]any{"registration": c.reg})
	wantError(t, "a second add of the pending passkey", code, resp, http.StatusConflict, "passkey_pending")
	e.clock.Advance(store.SecurityDelay)
	e.unlock(a, 3600)
	e.mustAct(securityAction(admin.KindSecurityFinish, id), a.cred, nil, nil)
	if got := e.passkeyKinds(); got["key"] != "unlocks" || len(got) != 4 {
		t.Fatalf("passkeys after the add's finish: %v", got)
	}
	e.mustAct(map[string]any{"kind": admin.KindVaultExtend, "duration_s": 3600}, c.cred, nil, nil)
	if _, err := server.VerifyAudit(e.dir); err != nil {
		t.Fatalf("audit verify after an add's finish: %v", err)
	}

	if resp := e.mustAct(removeAction(approver), b.cred, nil, nil); resp["pending"] != nil {
		t.Fatalf("removing a passkey that approves only waits: %v", resp)
	}
	// B's pending removal of A goes when B removes itself, at once.
	e.pendingID(removeAction(a), b.cred, nil, nil)
	if resp := e.mustAct(removeAction(b), b.cred, nil, nil); resp["pending"] != nil {
		t.Fatalf("a passkey removing itself waits: %v", resp)
	}
	e.mustAct(map[string]any{"kind": admin.KindVaultRead}, a.cred, nil, nil)
	if changes := e.securityChanges(); len(changes) != 0 {
		t.Fatalf("the removed signer's change stays: %v", changes)
	}
	if got := e.passkeyKinds(); len(got) != 2 || got["phone"] != "unlocks" || got["key"] != "unlocks" {
		t.Fatalf("passkeys at the end: %v", got)
	}
}
