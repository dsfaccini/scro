package fetch

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"time"

	"github.com/dsfaccini/scro/proxy/internal/store"
	"github.com/dsfaccini/scro/proxy/internal/webauthn"
)

// PasskeysPath is the passkey read (docs/seam.md §4).
const PasskeysPath = "/v1/passkeys"

// Passkeys gives the passkey list as last verified under the vault key (C2);
// *admin.Handler implements it. ok is false before the first unlock since the
// proxy process started. The caller must not modify the list.
type Passkeys interface {
	VerifiedPasskeys() (passkeys []store.Passkey, ok bool)
	// IOSDeviceEnrolled reports whether a known iPhone is paired with the passkey.
	IOSDeviceEnrolled(credentialID []byte) bool
}

type passkeyView struct {
	CredentialID webauthn.Base64URL `json:"credential_id"`
	Name         string             `json:"name"`
	PublicKey    webauthn.Base64URL `json:"public_key"` // SPKI DER
	Alg          int                `json:"alg"`
	Kind         string             `json:"kind"`
	// BackupEligible is whether it can sync, absent when not recorded.
	BackupEligible *bool `json:"backup_eligible,omitempty"`
	// PrincipalID is the durable principal owning this passkey, absent for legacy solo passkeys.
	PrincipalID string `json:"principal_id,omitempty"`
	// Roles are optional role assignments for this passkey, absent for legacy solo passkeys.
	Roles []string `json:"roles,omitempty"`
	// App is set for a passkey of the scro app on a phone.
	App bool `json:"app,omitempty"`
	// IOSDeviceEnrolled is set for a passkey whose iPhone is a known device.
	IOSDeviceEnrolled bool      `json:"ios_device_enrolled,omitempty"`
	CreatedAt         time.Time `json:"created_at"`
}

// servePasskeys answers GET /v1/passkeys: the public keys the gate process
// verifies its ceremonies against. It serves only records whose record MAC
// verified: while locked the list as last verified, and 503 before the first
// unlock, since a state.json writer could otherwise add their own signer
// (docs/design/ui-merge.md §1). It spends no fetch budget and writes no audit
// record.
func (h *Handler) servePasskeys(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		h.passkeysFail(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if !h.authenticate(r.Header.Get("Authorization")) {
		w.Header().Set("WWW-Authenticate", `Bearer realm="scro"`)
		h.passkeysFail(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	list, ok := h.cfg.Passkeys.VerifiedPasskeys()
	if !ok {
		h.passkeysFail(w, http.StatusServiceUnavailable, "passkey list not verified since the proxy process started; unlock the vault")
		return
	}
	out := make([]passkeyView, 0, len(list))
	for _, p := range list {
		out = append(out, passkeyView{p.CredentialID, p.Name, p.PublicKey, p.Alg, passkeyKindForGate(p), p.BackupEligible, p.PrincipalID, p.Roles, p.IsApp(), h.cfg.Passkeys.IOSDeviceEnrolled(p.CredentialID), p.CreatedAt})
	}
	body, err := json.Marshal(map[string]any{"passkeys": out})
	if err != nil {
		h.passkeysFail(w, http.StatusInternalServerError, "internal error")
		return
	}
	h.passkeysLog(http.StatusOK, len(out), "")
	writeJSON(w, http.StatusOK, body)
}

// passkeysLog writes the one log line of a passkey read: status, the number
// of passkeys served and the reason of a refusal. It never carries a key.
func (h *Handler) passkeysLog(status, served int, reason string) {
	attrs := []slog.Attr{slog.Int("status", status), slog.Int("passkeys", served)}
	if reason != "" {
		attrs = append(attrs, slog.String("reason", reason))
	}
	h.log.LogAttrs(context.Background(), slog.LevelInfo, "passkey read", attrs...)
}

func (h *Handler) passkeysFail(w http.ResponseWriter, status int, msg string) {
	h.passkeysLog(status, 0, msg)
	body, err := json.Marshal(errorBody{Error: msg})
	if err != nil {
		status, body = http.StatusInternalServerError, []byte(`{"error":"internal error"}`)
	}
	writeJSON(w, status, body)
}
