package sshbroker

import (
	"errors"
	"testing"
	"time"

	"github.com/dsfaccini/scro/proxy/internal/gate"
	"github.com/dsfaccini/scro/proxy/internal/store"
)

// The schedules of verification/tla/SshHostboundSign.tla that one call at a
// time does not reach, driven against the broker. The hooks of world place each
// event between two of the broker's own steps.

// code is the refusal code of err, "" for none.
func code(t *testing.T, err error) string {
	t.Helper()
	if err == nil {
		return ""
	}
	r, ok := errors.AsType[*Refusal](err)
	if !ok {
		t.Fatalf("%v is no refusal", err)
	}
	return r.Code
}

// relock locks the vault and opens it again: only the epoch tells.
func (w *world) relock() { w.b.Clear() }

func (w *world) lock() {
	w.mu.Lock()
	w.unlocked = false
	w.mu.Unlock()
	w.b.Clear()
}

// TestReplayEndBetweenSteps: a lock or a block that comes after the gate
// answered, while the assertion is checked or the key is open, leaves no
// signature and no grant.
func TestReplayEndBetweenSteps(t *testing.T) {
	ends := map[string]struct {
		end  func(w *world)
		want string
	}{
		"lock":            {(*world).lock, "vault_locked"},
		"lock and unlock": {(*world).relock, "ended"},
		"block":           {func(w *world) { w.b.ClearBlock("box", "") }, "ended"},
	}
	for name, tc := range ends {
		t.Run(name+" while the assertion is checked", func(t *testing.T) {
			w, taps := newWorld(t), 0
			w.byGrant(15, 9, nil, &taps)
			w.onVerify = func() { tc.end(w) }
			signature, err := w.sign(w.login("web", nil))
			// A lock also fails the grant this tap would have made.
			if got := code(t, err); signature != nil || got != tc.want && got != "approval_not_proven" {
				t.Errorf("signed %v, %v", signature != nil, err)
			}
			if w.opened != 0 || len(w.b.memory.grants) != 0 {
				t.Errorf("opened the key %d times and kept %d grants", w.opened, len(w.b.memory.grants))
			}
		})
		t.Run(name+" while the key is open", func(t *testing.T) {
			w, taps := newWorld(t), 0
			w.byGrant(15, 9, nil, &taps)
			w.onOpen = func() { tc.end(w) }
			signature, err := w.sign(w.login("web", nil))
			if got := code(t, err); signature != nil || got != "vault_locked" && got != "ended" {
				t.Errorf("signed %v, %v", signature != nil, err)
			}
			if len(w.b.memory.grants) != 0 {
				t.Error("a grant outlived what ended it")
			}
		})
	}
}

// TestReplayBlockLeavesOtherMachine: machine b's login waits while machine
// box is blocked, and is signed once approved.
func TestReplayBlockLeavesOtherMachine(t *testing.T) {
	w := newWorld(t)
	w.decide = func(a gate.ActionV1) (gate.ActionV1Decision, error) {
		d := w.tap(a, w.phone, scope(a, 15, 2, nil))
		w.b.ClearBlock("box", "")
		return d, nil
	}
	c := w.caller()
	c.AgentID = "b"
	if _, err := w.b.Sign(t.Context(), c, w.login("web", nil)); err != nil {
		t.Error(err)
	}
}

// TestReplayCrossedAnswers: two logins wait at once and the gate process gives
// each the other's approval. Neither is signed.
func TestReplayCrossedAnswers(t *testing.T) {
	w := newWorld(t)
	type waiting struct {
		action gate.ActionV1
		answer chan gate.ActionV1Decision
	}
	arrived := make(chan waiting)
	w.decide = func(a gate.ActionV1) (gate.ActionV1Decision, error) {
		one := waiting{a, make(chan gate.ActionV1Decision)}
		arrived <- one
		return <-one.answer, nil
	}
	results := make(chan error, 2)
	for range 2 {
		r := w.login("web", nil)
		go func() {
			_, err := w.sign(r)
			results <- err
		}()
	}
	first, second := <-arrived, <-arrived
	forFirst, forSecond := w.tap(first.action, w.phone, nil), w.tap(second.action, w.phone, nil)
	first.answer <- forSecond
	second.answer <- forFirst
	for range 2 {
		w.wantRefusal(<-results, "approval_not_proven")
	}
}

// TestReplayCorruptGrants: a gate process whose database was edited names a
// grant that is used up, that covers another server, or for a forwarded login.
func TestReplayCorruptGrants(t *testing.T) {
	w, grantID := newWorld(t), ""
	w.targets = append(w.targets, w.target("other", "other.example.com", "root"))
	w.decide = func(a gate.ActionV1) (gate.ActionV1Decision, error) {
		if grantID != "" {
			return gate.ActionV1Decision{Decision: "allow", GrantID: grantID}, nil
		}
		d := w.tap(a, w.phone, scope(a, 15, 2, nil))
		grantID = d.GrantID
		return d, nil
	}
	try := func(host string, edit func(*loginOpts)) string {
		_, err := w.sign(w.login(host, edit))
		return code(t, err)
	}
	for i, step := range []struct {
		host string
		edit func(*loginOpts)
		want string
	}{
		{"web", nil, ""}, // the approved login, the grant's first use
		{"other", nil, "approval_not_proven"},
		{"web", func(o *loginOpts) { o.forwarded = true }, "approval_not_proven"},
		{"web", func(o *loginOpts) { o.user = "deploy" }, "approval_not_proven"},
		{"web", nil, ""}, // the second use
		{"web", nil, "approval_not_proven"},
	} {
		if got := try(step.host, step.edit); got != step.want {
			t.Errorf("step %d: %q, want %q", i, got, step.want)
		}
	}
	if w.opened != 2 {
		t.Errorf("opened the key %d times, want 2", w.opened)
	}
}

// TestReplayTargetMutationAndGrantSleepExpiry drives the expanded TLA+
// schedules against the broker: target delete+re-enroll at rev 1 while an
// assertion is checked, phone-vs-browser approver check, and wall-clock grant
// expiry across host sleep.
func TestReplayTargetMutationAndGrantSleepExpiry(t *testing.T) {
	t.Run("target delete and re-enroll while assertion is verified leaves no grant", func(t *testing.T) {
		w, taps := newWorld(t), 0
		w.byGrant(15, 5, nil, &taps)
		w.onVerify = func() {
			saved := w.targets[0].Clone()
			w.mu.Lock()
			w.targets = nil
			w.mu.Unlock()
			w.b.ClearTarget(saved.ID)
			saved.CreatedAt = saved.CreatedAt.Add(time.Second)
			w.mu.Lock()
			w.targets = []store.SSHTarget{saved}
			w.mu.Unlock()
		}
		sig, err := w.sign(w.login("web", nil))
		if sig != nil || (code(t, err) != "ended" && code(t, err) != "approval_not_proven") {
			t.Fatalf("sig=%v err=%v, want ended or approval_not_proven", sig != nil, err)
		}
		if w.opened != 0 || len(w.b.memory.grants) != 0 {
			t.Fatalf("opened=%d grants=%d, want 0/0", w.opened, len(w.b.memory.grants))
		}
	})

	t.Run("grant expires on wall-clock sleep without timer firing", func(t *testing.T) {
		w, grantID := newWorld(t), ""
		w.decide = func(a gate.ActionV1) (gate.ActionV1Decision, error) {
			if grantID != "" {
				return gate.ActionV1Decision{Decision: "allow", GrantID: grantID}, nil
			}
			d := w.tap(a, w.phone, scope(a, 15, 5, nil))
			grantID = d.GrantID
			return d, nil
		}
		if _, err := w.sign(w.login("web", nil)); err != nil {
			t.Fatal(err)
		}
		// Jump wall-clock past the 15-minute grant window.
		w.advance(16 * time.Minute)
		w.opened = 0
		_, err := w.sign(w.login("web", nil))
		w.wantRefusal(err, "approval_not_proven")
	})

	t.Run("browser passkey refused when phone required and accepted when allowed", func(t *testing.T) {
		w := newWorld(t)
		w.paired = true
		w.decide = func(a gate.ActionV1) (gate.ActionV1Decision, error) {
			return w.tap(a, w.browser, nil), nil
		}
		_, err := w.sign(w.login("web", nil))
		w.wantRefusal(err, "approval_not_proven")

		w.paired = false
		w.targets[0].ApproverRequirement = store.ApproverAnyPasskey
		if _, err := w.sign(w.login("web", nil)); err != nil {
			t.Fatalf("browser passkey when allowed: %v", err)
		}
	})
}

// TestReplayLateGrantNeverSignsNextLogin verifies that a post-deadline
// approval carrying a multi-use grant neither signs the late login nor
// installs a grant in memory for a later login.
func TestReplayLateGrantNeverSignsNextLogin(t *testing.T) {
	w := newWorld(t)
	var leakedGrantID string
	w.decide = func(a gate.ActionV1) (gate.ActionV1Decision, error) {
		d := w.tap(a, w.phone, scope(a, 15, 5, nil))
		leakedGrantID = d.GrantID
		w.advance(HoldTimeout)
		return d, nil
	}
	_, err := w.sign(w.login("web", nil))
	w.wantRefusal(err, "approval_too_late")
	if len(w.b.memory.grants) != 0 {
		t.Fatalf("late approval leaked %d grants into memory", len(w.b.memory.grants))
	}

	// Next login must see no verified grants and must reject the stale grant ID.
	var sawLive int
	w.decide = func(a gate.ActionV1) (gate.ActionV1Decision, error) {
		sawLive = len(a.ProxyVerifiedGrantIDs)
		return gate.ActionV1Decision{Decision: "allow", GrantID: leakedGrantID}, nil
	}
	_, err = w.sign(w.login("web", nil))
	w.wantRefusal(err, "approval_not_proven")
	if sawLive != 0 {
		t.Fatalf("expected 0 live grants after late approval refusal, saw %d", sawLive)
	}
}
