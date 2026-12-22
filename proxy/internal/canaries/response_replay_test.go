package canaries

import (
	"testing"
	"time"

	"github.com/dsfaccini/scro/proxy/internal/blocks"
	"github.com/dsfaccini/scro/proxy/internal/store"
	"github.com/dsfaccini/scro/proxy/internal/vault"
)

type replayVaultLocker struct {
	state  vault.State
	locked int
	events []vault.Event
}

func (v *replayVaultLocker) State() vault.State {
	return v.state
}

func (v *replayVaultLocker) Lock(e vault.Event) error {
	v.locked++
	v.state = vault.Locked
	v.events = append(v.events, e)
	return nil
}

func TestCanaryResponseReplayInvariants(t *testing.T) {
	now := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }
	bl, err := blocks.Open(t.TempDir(), clock)
	if err != nil {
		t.Fatal(err)
	}
	vl := &replayVaultLocker{state: vault.Unlocked}
	exec := &PolicyExecutor{Blocker: bl, Vault: vl, Now: clock}

	// 1. Default alert policy never blocks or locks vault.
	disp := exec.Enforce(HitInput{
		Kind:       KindCanaryProxyToken,
		Surface:    SurfaceProxyConnect,
		AgentID:    "m1",
		TokenID:    "tokAAAAAAAA",
		Generation: 1,
	}, "inc_00000000000000000000000000000001", store.CanaryPolicyAlert, 1)
	if disp != DispositionAlert || vl.locked != 0 || len(bl.Active()) != 0 {
		t.Fatalf("default alert mutated state: disp=%s locked=%d blocks=%v", disp, vl.locked, bl.Active())
	}

	// 2. Anomalies always alert only even under lock_vault policy.
	for _, kind := range []string{KindAnomalyKeyProof, KindAnomalySourceCIDR} {
		d := exec.Enforce(HitInput{Kind: kind, AgentID: "m1", TokenID: "tokAAAAAAAA"}, "inc_00000000000000000000000000000002", store.CanaryPolicyLockVault, 1)
		if d != DispositionAlert || vl.locked != 0 {
			t.Fatalf("anomaly %s escalated: disp=%s locked=%d", kind, d, vl.locked)
		}
	}

	// 3. Stale-generation and zero-generation decoy hits never enforce.
	d := exec.Enforce(HitInput{
		Kind:       KindCanaryProxyToken,
		AgentID:    "m1",
		TokenID:    "tokAAAAAAAA",
		Generation: 1,
	}, "inc_00000000000000000000000000000003", store.CanaryPolicyLockVault, 2)
	if d != DispositionAlert || vl.locked != 0 {
		t.Fatalf("stale generation enforced: disp=%s locked=%d", d, vl.locked)
	}
	d = exec.Enforce(HitInput{
		Kind:       KindCanaryProxyToken,
		AgentID:    "m1",
		TokenID:    "tokAAAAAAAA",
		Generation: 0,
	}, "inc_00000000000000000000000000000003", store.CanaryPolicyLockVault, 0)
	if d != DispositionAlert || vl.locked != 0 {
		t.Fatalf("unknown generation (0) enforced: disp=%s locked=%d", d, vl.locked)
	}

	// 4. Unattributed block_session falls back to alert_only_unattributed_session.
	d = exec.Enforce(HitInput{
		Kind:       KindCanaryForwarderToken,
		AgentID:    "m1",
		TokenID:    "tokAAAAAAAA",
		Generation: 2,
	}, "inc_00000000000000000000000000000004", store.CanaryPolicyBlockSession, 2)
	if d != DispositionAlertOnlyUnattributedSession || len(bl.Active()) != 0 {
		t.Fatalf("unattributed block_session escalated: disp=%s blocks=%v", d, bl.Active())
	}

	// 5. Attributed block_session isolates only g_alpha, preserves g_beta & m2, never extends on repeat.
	d = exec.Enforce(HitInput{
		Kind:       KindCanaryForwarderToken,
		AgentID:    "m1",
		TokenID:    "tokAAAAAAAA",
		InstanceID: "fw:tokAAAAAAAA:g_alpha/m_1",
		Generation: 2,
	}, "inc_00000000000000000000000000000005", store.CanaryPolicyBlockSession, 2)
	if d != DispositionBlockSession {
		t.Fatalf("expected block_session, got %s", d)
	}
	firstUntil, ok := bl.Until("m1", "fw:tokAAAAAAAA:g_alpha/m_1")
	if !ok {
		t.Fatal("expected g_alpha to be blocked")
	}
	if _, siblingBlocked := bl.Until("m1", "fw:tokAAAAAAAA:g_beta/m_1"); siblingBlocked {
		t.Fatal("sibling group g_beta must remain unblocked")
	}
	if _, m2Blocked := bl.Until("m2", ""); m2Blocked {
		t.Fatal("sibling machine m2 must remain unblocked")
	}
	now = now.Add(5 * time.Minute)
	_ = exec.Enforce(HitInput{
		Kind:       KindCanaryForwarderToken,
		AgentID:    "m1",
		TokenID:    "tokAAAAAAAA",
		InstanceID: "fw:tokAAAAAAAA:g_alpha/m_1",
		Generation: 2,
	}, "inc_00000000000000000000000000000005", store.CanaryPolicyBlockSession, 2)
	secondUntil, _ := bl.Until("m1", "fw:tokAAAAAAAA:g_alpha/m_1")
	if !secondUntil.Equal(firstUntil) {
		t.Fatalf("repeat canary hit extended block expiry: first=%v second=%v", firstUntil, secondUntil)
	}

	// 6. block_machine blocks m1 only and preserves m2.
	d = exec.Enforce(HitInput{
		Kind:       KindCanaryProxyToken,
		AgentID:    "m1",
		TokenID:    "tokAAAAAAAA",
		Generation: 2,
	}, "inc_00000000000000000000000000000006", store.CanaryPolicyBlockMachine, 2)
	if d != DispositionBlockMachine {
		t.Fatalf("expected block_machine, got %s", d)
	}
	if _, blocked := bl.Until("m1", ""); !blocked {
		t.Fatal("expected m1 blocked")
	}
	if _, m2Blocked := bl.Until("m2", ""); m2Blocked {
		t.Fatal("expected m2 unblocked")
	}

	// 7. lock_vault uses EventLocalLock and does not re-lock an already locked vault.
	d = exec.Enforce(HitInput{
		Kind:       KindCanaryProxyToken,
		AgentID:    "m1",
		TokenID:    "tokAAAAAAAA",
		Generation: 2,
	}, "inc_00000000000000000000000000000007", store.CanaryPolicyLockVault, 2)
	if d != DispositionLockVault || vl.locked != 1 || vl.events[0] != vault.EventLocalLock {
		t.Fatalf("expected EventLocalLock, got disp=%s locked=%d events=%v", d, vl.locked, vl.events)
	}
	d = exec.Enforce(HitInput{
		Kind:       KindCanaryProxyToken,
		AgentID:    "m1",
		TokenID:    "tokAAAAAAAA",
		Generation: 2,
	}, "inc_00000000000000000000000000000007", store.CanaryPolicyLockVault, 2)
	if d != DispositionLockVault || vl.locked != 1 {
		t.Fatalf("repeat lock_vault called Lock on already locked vault: disp=%s locked=%d", d, vl.locked)
	}
}
