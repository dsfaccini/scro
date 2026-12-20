package admin

import (
	"net/http"

	"github.com/dsfaccini/scro/proxy/internal/devices"
	"github.com/dsfaccini/scro/proxy/internal/vault"
)

// HealthView is the cookie-free capability & admission discovery response (§2.3).
type HealthView struct {
	OK                    bool    `json:"ok"`
	R21DeviceAuthV1       bool    `json:"r21_device_auth_v1"`
	BootID                string  `json:"boot_id"`
	VaultID               *string `json:"vault_id"`
	Mode                  string  `json:"mode"`
	EnforcementGeneration string  `json:"enforcement_generation"`
	FenceWitnessHash      string  `json:"fence_witness_hash,omitempty"`
}

// health serves cookie-free GET /v1/health (§2.3).
func (h *Handler) health(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")

	h.mu.Lock()
	view := h.healthViewLocked()
	h.mu.Unlock()

	if nonce := r.Header.Get("X-Scro-Admission-Nonce"); nonce != "" && len(h.o.AdmissionKey) == 32 {
		if _, err := devices.ValidateB16(nonce); err == nil {
			ack := devices.ComputeAdmissionAck(
				h.o.AdmissionKey,
				"proxy",
				view.BootID,
				nonce,
				view.EnforcementGeneration,
				view.Mode,
				view.FenceWitnessHash,
			)
			w.Header().Set("X-Scro-Admission-Ack", ack)
		}
	}
	writeJSON(w, http.StatusOK, view)
}

func (h *Handler) healthViewLocked() HealthView {
	var vaultIDPtr *string
	if vid := h.vaultIDLocked(); vid != "" {
		vaultIDPtr = &vid
	}
	if h.dev != nil {
		mode, gen, witness := h.dev.healthSnapshotLocked()
		return HealthView{
			OK:                    true,
			R21DeviceAuthV1:       true,
			BootID:                h.bootID,
			VaultID:               vaultIDPtr,
			Mode:                  mode,
			EnforcementGeneration: gen,
			FenceWitnessHash:      witness,
		}
	}
	mode := devices.ModeStaged
	if h.o.Vault.State() == vault.Uninitialized {
		mode = devices.ModeUninitialized
	}
	return HealthView{
		OK:                    true,
		R21DeviceAuthV1:       true,
		BootID:                h.bootID,
		VaultID:               vaultIDPtr,
		Mode:                  mode,
		EnforcementGeneration: "0",
	}
}

func (h *Handler) vaultIDLocked() string {
	st := h.o.Store.Snapshot()
	if len(st.VaultCheck) == 0 {
		return ""
	}
	return devices.SHA256Hex(st.VaultCheck)
}
