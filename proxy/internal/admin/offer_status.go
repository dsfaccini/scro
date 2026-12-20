package admin

import (
	"bytes"
	"crypto/sha256"
	"net/http"
	"slices"
	"time"

	"github.com/dsfaccini/scro/proxy/internal/devices"
	"github.com/dsfaccini/scro/proxy/internal/store"
	"github.com/dsfaccini/scro/proxy/internal/vault"
	"github.com/dsfaccini/scro/proxy/internal/webauthn"
)

type offerStatusView struct {
	State            string `json:"state"`
	ExpiresAt        string `json:"expires_at,omitempty"`
	EarliestFinishAt string `json:"earliest_finish_at,omitempty"`
	LatestFinishAt   string `json:"latest_finish_at,omitempty"`
}

func (h *Handler) readOfferStatus(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ID  webauthn.Base64URL `json:"offer_id"`
		Key webauthn.Base64URL `json:"status_key"`
	}
	defer func() { clear(req.Key) }()
	if _, err := decodeBody(w, r, &req, 1024); err != nil {
		h.writeError(w, err)
		return
	}
	if view, ok := h.offerStatus(req.ID, req.Key); ok {
		writeJSON(w, http.StatusOK, view)
		return
	}
	h.writeError(w, &apiError{http.StatusNotFound, "offer_status_unavailable", "Passkey offer status is unavailable."})
}

func (h *Handler) offerStatus(id, key []byte) (offerStatusView, bool) {
	if len(id) != webauthn.OfferIDSize || len(key) != sha256.Size {
		return offerStatusView{}, false
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if _, ok := h.VerifiedPasskeys(); !ok {
		return offerStatusView{}, false
	}
	var st store.State
	if h.dev == nil {
		st = h.o.Store.Snapshot()
	} else {
		var err error
		st, err = h.o.Store.DurableSnapshot()
		if err != nil {
			return offerStatusView{}, false
		}
	}
	o, ok := st.OfferStatus(id, sha256.Sum256(key))
	if !ok || o.Origin != h.o.RelyingPartyOrigin() {
		return offerStatusView{}, false
	}
	if h.dev != nil && !h.offerStatusFenceCoherentLocked(st) {
		return offerStatusView{}, false
	}
	now := h.o.Now()
	switch o.State {
	case store.OfferOffered:
		window := h.o.Vault.Status()
		deadline := o.OpenDeadline()
		if window.State == vault.Locked && window.Since.Before(deadline) {
			// A failed seal during an early lock leaves no verified receipt.
			return offerStatusView{}, false
		}
		if !now.Before(deadline) {
			return endedOfferStatus(now, deadline)
		}
		return offerStatusView{State: o.State, ExpiresAt: o.ExpiresAt.UTC().Format(time.RFC3339)}, true
	case store.OfferWaiting:
		// A cancel signed while locked is folded into the same sealed update
		// as its receipt, once an unlock verifies the assertion again.
		if slices.ContainsFunc(st.SignedWhileLocked, func(c store.SignedWhileLocked) bool { return bytes.Equal(c.ID, o.ChangeID) }) {
			return offerStatusView{}, false
		}
		for _, c := range st.SecurityChanges {
			if !bytes.Equal(c.ID, o.ChangeID) || !bytes.Equal(c.Target, o.CredentialID) {
				continue
			}
			if now.After(c.LatestFinishAt) {
				return endedOfferStatus(now, c.LatestFinishAt)
			}
			return offerStatusView{State: o.State, EarliestFinishAt: c.EarliestFinishAt.UTC().Format(time.RFC3339),
				LatestFinishAt: c.LatestFinishAt.UTC().Format(time.RFC3339)}, true
		}
	case store.OfferAdmitted, store.OfferEnded:
		if now.Before(o.ExpiresAt) {
			return offerStatusView{State: o.State}, true
		}
	}
	return offerStatusView{}, false
}

// offerStatusFenceCoherentLocked checks the snapshot used for the receipt without
// changing fence state or the vault window. The caller holds h.mu.
func (h *Handler) offerStatusFenceCoherentLocked(st store.State) bool {
	d := h.dev
	if d.fenceUncertain || d.fenced || d.setupInterrupted || d.state == nil {
		return false
	}
	live, err := d.fence.Read()
	if err != nil || live == nil || live.V != 1 || live.MinProtocolVersion != devices.MinProtocolVersion || live.VaultID == nil ||
		(live.EnforcementMode != devices.ModeEnforced && live.EnforcementMode != devices.ModeStaged) {
		return false
	}
	local, err := devices.ReadDevicesFile(d.dataDir, d.deviceMetaKey)
	if err != nil || local.WitnessHash != d.state.WitnessHash {
		return false
	}
	proj := &local.Projection
	if *live.VaultID != proj.VaultID || live.EnforcementMode != proj.EnforcementMode ||
		live.EnforcementGeneration != proj.EnforcementGeneration || live.FenceSeq != proj.FenceSeq ||
		live.GlobalSignoutEpoch != proj.GlobalSignoutEpoch || live.PrevWitnessHash != local.PrevWitnessHash {
		return false
	}
	_, stateHash, err := devices.VaultStateProjectionSHA256(st.VaultStateProjection())
	if err != nil || stateHash != live.VaultStateSHA256 {
		return false
	}
	_, lockedHash, err := devices.LockedDefensesProjectionSHA256(st.LockedDefensesProjection())
	if err != nil || lockedHash != live.LockedDefensesSHA256 {
		return false
	}
	_, deviceHash, err := devices.DevicesStoreProjectionSHA256(proj)
	if err != nil || deviceHash != live.DevicesStoreSHA256 {
		return false
	}
	_, witness, err := devices.ComputeWitness(proj.VaultID, proj.EnforcementGeneration, proj.FenceSeq,
		local.PrevWitnessHash, stateHash, lockedHash, deviceHash)
	return err == nil && witness == live.WitnessHash && witness == local.WitnessHash
}

func endedOfferStatus(now, endedAt time.Time) (offerStatusView, bool) {
	return offerStatusView{State: store.OfferEnded}, now.Before(endedAt.Add(store.OfferReceiptLifetime))
}
