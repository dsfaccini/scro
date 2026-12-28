package admin

import (
	"bytes"
	"net/http"
	"slices"
	"time"

	"github.com/dsfaccini/scro/proxy/internal/audit"
	"github.com/dsfaccini/scro/proxy/internal/counters"
	"github.com/dsfaccini/scro/proxy/internal/store"
	"github.com/dsfaccini/scro/proxy/internal/vault"
	"github.com/dsfaccini/scro/proxy/internal/webauthn"
)

// Security changes (C289, docs/design/recovery.md §6.2): a passkey that
// unlocks adds or removes a passkey at once only where nobody else is there to
// protect. Every other add or remove waits the security delay, any passkey on
// the list may cancel it, and only its signer finishes it, so a thief with
// one passkey cannot evict the person before an alert reaches them.

// atOnce reports whether a passkey add or removal takes effect immediately.
func atOnce(st store.State, kind string, signer store.Passkey, target []byte) bool {
	if kind == KindPasskeyAdd {
		unlocks := 0
		for _, p := range st.Passkeys {
			if p.Unlocks() {
				unlocks++
			}
		}
		return unlocks == 1 && signer.Unlocks()
	}
	if bytes.Equal(target, signer.CredentialID) {
		return true
	}
	i := slices.IndexFunc(st.Passkeys, func(p store.Passkey) bool { return bytes.Equal(p.CredentialID, target) })
	return i >= 0 && !st.Passkeys[i].Unlocks()
}

// pendingAdd reports whether a pending change adds the passkey with credentialID.
func pendingAdd(st store.State, credentialID []byte, now time.Time) bool {
	return slices.ContainsFunc(st.SecurityChanges, func(c store.SecurityChange) bool {
		return c.Kind == KindPasskeyAdd && c.Pending(now) && bytes.Equal(c.Target, credentialID)
	})
}

// startSecurityChange stores a passkey add, removal or role change as a pending security
// change: the audit record security.start over the signed action, then the
// change in state.json. pk is the passkey an add adds, nil for other changes.
func (h *Handler) startSecurityChange(a parsedAction, req *actionRequest, signer store.Passkey, target []byte, pk *store.Passkey, scopedOfferID []byte) (any, error) {
	now := h.o.Now()
	for _, c := range h.o.Store.Snapshot().SecurityChanges {
		if !bytes.Equal(c.Signer, signer.CredentialID) {
			continue
		}
		if c.Pending(now) {
			return nil, conflict("security_change_pending", "this passkey already started a passkey change that waits; finish or cancel it first")
		}
		if c.CancelledAt != nil && now.Sub(*c.CancelledAt) < store.SecurityCooldown {
			return nil, conflict("security_change_cancelled", "a passkey cancelled this passkey's last passkey change; it can start another after "+
				c.CancelledAt.Add(store.SecurityCooldown).UTC().Format(time.RFC3339))
		}
	}
	change := store.SecurityChange{
		ID: store.SecurityChangeID(req.Nonce), Kind: a.kind, Signer: signer.CredentialID, Target: target, Passkey: pk,
		StartedAt: now, EarliestFinishAt: now.Add(store.SecurityDelay), LatestFinishAt: now.Add(store.SecurityDelay + store.SecurityFinishWindow),
	}
	if err := h.recordEntry(parsedAction{kind: KindSecurityStart, canonical: a.canonical}, signer.CredentialID, req, audit.Entry{Time: now}); err != nil {
		return nil, err
	}
	err := h.commit(func(st *store.State) error {
		if scopedOfferID != nil && !st.TransferPasskeyOffer(scopedOfferID, target, change.ID, h.o.Now()) {
			return noOffer()
		}
		setSignCount(st, signer)
		st.SecurityChanges = append(st.SecurityChanges, change)
		return nil
	})
	if err != nil {
		return nil, err
	}
	h.o.Logger.Info("security change started", "kind", a.kind, "passkey", passkeyIDString(signer.CredentialID))
	return map[string]any{"ok": true, "pending": map[string]any{
		"id":                 webauthn.Base64URL(change.ID),
		"earliest_finish_at": change.EarliestFinishAt.UTC().Format(time.RFC3339),
		"latest_finish_at":   change.LatestFinishAt.UTC().Format(time.RFC3339),
	}}, nil
}

// pendingChange returns the change with id that waits at now.
func pendingChange(st store.State, id []byte, now time.Time) (store.SecurityChange, error) {
	for _, c := range st.SecurityChanges {
		if bytes.Equal(c.ID, id) && st.Waits(c, now) {
			return c, nil
		}
	}
	return store.SecurityChange{}, &apiError{http.StatusNotFound, "not_found", "no passkey change with this id waits: it was finished, cancelled or lapsed"}
}

// securityCancel cancels a pending change, signed by any passkey on the list.
// Its signer starts no other for the cooldown. A cancel works whether the
// vault is locked or not: while locked it waits in state.json's
// signed_while_locked, and the next unlock applies it before any other change
// (C-cancel-while-locked).
func (h *Handler) securityCancel(a parsedAction, body *securityChangeAction, req *actionRequest, signer store.Passkey) error {
	now := h.o.Now()
	c, err := pendingChange(h.o.Store.Snapshot(), body.ID, now)
	if err != nil {
		return err
	}
	if err := h.record(a, signer.CredentialID, req, req.Assertion, 0); err != nil {
		return err
	}
	if h.o.Vault.State() != vault.Unlocked {
		err = h.signedWhileLocked(a, req, store.SignedWhileLocked{Kind: a.kind, ID: body.ID}, signer, now)
	} else {
		err = h.commit(func(st *store.State) error {
			setSignCount(st, signer)
			for i := range st.SecurityChanges {
				if bytes.Equal(st.SecurityChanges[i].ID, body.ID) {
					st.FinishPasskeyOfferChange(body.ID, st.SecurityChanges[i].Target, store.OfferEnded, now)
					st.SecurityChanges[i].CancelledAt = &now
				}
			}
			return nil
		})
	}
	if err == nil && c.Kind == KindRecoveryEnable {
		h.o.Counters.RecoveryRole(counters.RecoveryCancelled)
	}
	return err
}

// securityFinish applies a pending change once the security delay has
// passed, signed by the passkey that started it, after every check of its
// kind again on the state of now.
func (h *Handler) securityFinish(a parsedAction, body *securityChangeAction, req *actionRequest, signer store.Passkey) error {
	if err := h.requireUnlocked(); err != nil {
		return err
	}
	now := h.o.Now()
	st := h.o.Store.Snapshot()
	c, err := pendingChange(st, body.ID, now)
	if err != nil {
		return err
	}
	if !bytes.Equal(c.Signer, signer.CredentialID) {
		return &apiError{http.StatusForbidden, "not_starter", "only the passkey that started this change finishes it"}
	}
	if now.Before(c.EarliestFinishAt) {
		return conflict("security_delay", "this change can finish after "+c.EarliestFinishAt.UTC().Format(time.RFC3339))
	}
	if c.Kind == KindRecoveryEnable || c.Kind == KindRecoveryDisable {
		issuedAt, err := h.challenges.IssuedAt(a.kind, req.Nonce)
		if err != nil || issuedAt.Before(c.EarliestFinishAt) {
			return conflict("recovery_finish_fresh", "request a new finish tap after the security delay")
		}
	}
	if err := checkSignerKind(c.Kind, signer); err != nil {
		return err
	}
	var changed store.Passkey
	switch c.Kind {
	case KindPasskeyAdd:
		if slices.ContainsFunc(st.Passkeys, func(p store.Passkey) bool { return bytes.Equal(p.CredentialID, c.Target) }) {
			return conflict("passkey_exists", "this passkey is already registered")
		}
		changed = *c.Passkey
		if err := h.seal(&changed.MAC, changed.MACMessage); err != nil {
			return err
		}
	case KindPasskeyRemove:
		if err := checkRemove(st, c.Target); err != nil {
			return err
		}
	case KindRecoveryEnable, KindRecoveryDisable:
		changed, err = h.recoveryRoleRecord(st, c.Kind, c.Target, now)
		if err != nil {
			return err
		}
	}
	if err := h.recordEntry(a, signer.CredentialID, req, audit.Entry{Time: now}); err != nil {
		return err
	}
	err = h.commit(func(st *store.State) error {
		if _, err := pendingChange(*st, c.ID, now); err != nil {
			return err
		}
		setSignCount(st, signer)
		st.SecurityChanges = slices.DeleteFunc(st.SecurityChanges, func(x store.SecurityChange) bool { return bytes.Equal(x.ID, c.ID) })
		switch c.Kind {
		case KindPasskeyAdd:
			st.FinishPasskeyOfferChange(c.ID, c.Target, store.OfferAdmitted, now)
			st.Passkeys = append(st.Passkeys, changed)
			return nil
		case KindRecoveryEnable, KindRecoveryDisable:
			setRecoveryRole(st, changed)
			return nil
		}
		st.Passkeys = slices.DeleteFunc(st.Passkeys, func(p store.Passkey) bool { return bytes.Equal(p.CredentialID, c.Target) })
		st.DropSecurityChangesBy(c.Target, now)
		st.DropRecoveryChangesFor(c.Target)
		return checkRemove(*st, nil)
	})
	if err != nil {
		return err
	}
	switch c.Kind {
	case KindRecoveryEnable:
		h.o.Counters.RecoveryRole(counters.RecoveryActivated)
	case KindRecoveryDisable:
		h.o.Counters.RecoveryRole(counters.RecoveryRevoked)
	}
	return nil
}

// checkRemove refuses removing target where it is not on the list or where
// the list would keep no passkey, or none that unlocks (C2, D124). A nil
// target checks the list as it is.
func checkRemove(st store.State, target []byte) error {
	if target != nil && !slices.ContainsFunc(st.Passkeys, func(p store.Passkey) bool { return bytes.Equal(p.CredentialID, target) }) {
		return &apiError{http.StatusNotFound, "not_found", "no passkey with this credential id"}
	}
	kept := slices.DeleteFunc(slices.Clone(st.Passkeys), func(p store.Passkey) bool { return target != nil && bytes.Equal(p.CredentialID, target) })
	if len(kept) == 0 {
		return conflict("last_passkey", "the last passkey cannot be removed")
	}
	if !slices.ContainsFunc(kept, store.Passkey.Unlocks) {
		return conflict("last_unlocks_passkey", "the last passkey that unlocks cannot be removed; add another passkey that unlocks first")
	}
	return nil
}

// removeWhileLocked takes the removal of a passkey that approves only, signed
// by one that unlocks, while the vault is locked (C-cancel-while-locked): the
// passkey signs and approves nothing from now on, and the next unlock removes
// it. Every other removal needs an unlocked vault.
func (h *Handler) removeWhileLocked(a parsedAction, body *passkeyRemoveAction, req *actionRequest, signer store.Passkey) error {
	st := h.o.Store.Snapshot()
	i := slices.IndexFunc(st.Passkeys, func(p store.Passkey) bool { return bytes.Equal(p.CredentialID, body.CredentialID) })
	if i >= 0 && st.Passkeys[i].Unlocks() {
		return conflict("vault_locked", "removing a passkey that unlocks needs an unlocked vault; a locked vault removes only a passkey that approves only")
	}
	if err := checkRemove(st, body.CredentialID); err != nil {
		return err
	}
	if st.RemovedWhileLocked(body.CredentialID) {
		return &apiError{http.StatusNotFound, "not_found", "this passkey was already removed while the vault was locked"}
	}
	if err := h.record(a, signer.CredentialID, req, req.Assertion, 0); err != nil {
		return err
	}
	return h.signedWhileLocked(a, req, store.SignedWhileLocked{Kind: a.kind, Target: body.CredentialID}, signer, h.o.Now())
}

// signedWhileLocked stores x, the action a that signer signed at now, with
// its nonce and assertion, in state.json for the next unlock to verify and
// apply. It writes no state MAC, which needs the vault key, and so does not
// count a change in state_seq.
func (h *Handler) signedWhileLocked(a parsedAction, req *actionRequest, x store.SignedWhileLocked, signer store.Passkey, now time.Time) error {
	x.Signer, x.At, x.Action, x.Nonce = signer.CredentialID, now, a.canonical, req.Nonce
	x.ClientDataJSON, x.AuthenticatorData, x.Signature = req.Assertion.ClientDataJSON, req.Assertion.AuthenticatorData, req.Assertion.Signature
	return h.o.Store.Update(func(st *store.State) error {
		st.SignedWhileLocked = append(st.SignedWhileLocked, x)
		return nil
	})
}

// verifySignedWhileLocked checks x against signer, its record as verified
// under the vault key: its action is the one x names, and its assertion
// verifies over that action and its nonce. It returns the assertion's sign
// count.
func (h *Handler) verifySignedWhileLocked(x store.SignedWhileLocked, signer store.Passkey) (uint32, bool) {
	a, err := parseAction(x.Action, h.limits)
	if err != nil || a.kind != x.Kind {
		return 0, false
	}
	switch body := a.body.(type) {
	case *securityChangeAction:
		if !bytes.Equal(body.ID, x.ID) {
			return 0, false
		}
	case *passkeyRemoveAction:
		if !bytes.Equal(body.CredentialID, x.Target) {
			return 0, false
		}
	default:
		return 0, false
	}
	challenge, err := webauthn.ChallengeFor(x.Action, x.Nonce)
	if err != nil {
		return 0, false
	}
	count, err := h.o.RelyingParty.VerifyAssertion(challenge, webauthn.Passkey{
		CredentialID: signer.CredentialID, PublicKey: signer.PublicKey, Alg: signer.Alg, SignCount: signer.SignCount, BackupEligible: signer.BackupEligible,
	}, webauthn.Assertion{CredentialID: signer.CredentialID, ClientDataJSON: x.ClientDataJSON, AuthenticatorData: x.AuthenticatorData, Signature: x.Signature})
	return count, err == nil
}

// checkSignedWhileLocked drops, at start, each entry of signed_while_locked
// whose assertion does not verify against its signer's record as state.json
// holds it. The proxy process reads state.json only at start and verifies
// each entry it takes while running, so every entry it holds was signed by
// the passkey of a record on the list: one written without a passkey hides
// no change, keeps no passkey from signing and refuses no real cancel or
// removal. The unlock verifies each again under the vault key.
func (h *Handler) checkSignedWhileLocked() error {
	st := h.o.Store.Snapshot()
	var keep, dropped []store.SignedWhileLocked
	for _, x := range st.SignedWhileLocked {
		i := slices.IndexFunc(st.Passkeys, func(p store.Passkey) bool { return bytes.Equal(p.CredentialID, x.Signer) })
		if i >= 0 {
			if _, ok := h.verifySignedWhileLocked(x, st.Passkeys[i]); ok {
				keep = append(keep, x)
				continue
			}
		}
		dropped = append(dropped, x)
	}
	if len(dropped) == 0 {
		return nil
	}
	for _, x := range dropped {
		h.o.Logger.Error("dropped a "+x.Kind+" signed while locked at start: its assertion does not verify against the signer's record in state.json", "passkey", passkeyIDString(x.Signer))
	}
	return h.o.Store.Update(func(st *store.State) error {
		st.SignedWhileLocked = keep
		return nil
	})
}
