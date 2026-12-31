package admin

import (
	"bytes"
	"net/http"
	"slices"
	"time"

	"github.com/dsfaccini/scro/proxy/internal/counters"
	"github.com/dsfaccini/scro/proxy/internal/store"
)

func (h *Handler) changeRecoveryRole(a parsedAction, target []byte, req *actionRequest, signer store.Passkey) (any, error) {
	if err := h.requireUnlocked(); err != nil {
		return nil, err
	}
	st, now := h.o.Store.Snapshot(), h.o.Now()
	if _, err := recoveryRoleTarget(st, a.kind, target); err != nil {
		return nil, err
	}
	for _, c := range st.SecurityChanges {
		if c.Kind == a.kind && bytes.Equal(c.Target, target) && st.Waits(c, now) {
			return nil, conflict("recovery_role_pending", "a change to this passkey's recovery role is already waiting")
		}
	}
	resp, err := h.startSecurityChange(a, req, signer, target, nil, nil)
	if err == nil && a.kind == KindRecoveryEnable {
		h.o.Counters.RecoveryRole(counters.RecoveryStarted)
	}
	return resp, err
}

func recoveryRoleTarget(st store.State, kind string, target []byte) (store.Passkey, error) {
	i := slices.IndexFunc(st.Passkeys, func(p store.Passkey) bool { return bytes.Equal(p.CredentialID, target) })
	if i < 0 {
		return store.Passkey{}, &apiError{http.StatusNotFound, "not_found", "no passkey with this credential id"}
	}
	p := st.Passkeys[i]
	if kind == KindRecoveryEnable && !p.RecoveryEligible() {
		return store.Passkey{}, &apiError{http.StatusForbidden, "recovery_ineligible", "choose a separate security key that unlocks and cannot sync"}
	}
	if (kind == KindRecoveryEnable) == (p.Recovery != nil) {
		return store.Passkey{}, conflict("recovery_role_unchanged", "this passkey already has the requested recovery role")
	}
	return p, nil
}

func (h *Handler) recoveryRoleRecord(st store.State, kind string, target []byte, now time.Time) (store.Passkey, error) {
	p, err := recoveryRoleTarget(st, kind, target)
	if err != nil {
		return store.Passkey{}, err
	}
	p.Recovery = nil
	if kind == KindRecoveryEnable {
		p.Recovery = &now
	}
	err = h.seal(&p.MAC, p.MACMessage)
	return p, err
}

func setRecoveryRole(st *store.State, changed store.Passkey) {
	for i := range st.Passkeys {
		p := &st.Passkeys[i]
		if bytes.Equal(p.CredentialID, changed.CredentialID) {
			p.Recovery, p.MAC = changed.Recovery, changed.MAC
			return
		}
	}
}
