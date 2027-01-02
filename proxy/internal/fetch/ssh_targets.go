package fetch

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"

	"github.com/dsfaccini/scro/proxy/internal/store"
)

// SSHTargetsPath is the non-secret SSH target summary read on
// the fetch listener.
const SSHTargetsPath = "/v1/ssh-targets"

// SSHTargets lists the stored ssh.target.v1 targets.
type SSHTargets interface {
	SSHTargets() []store.SSHTarget
}

// serveSSHTargets answers GET /v1/ssh-targets with verified non-secret target
// summaries while the vault is unlocked (matching GET /v1/credentials).
func (h *Handler) serveSSHTargets(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		h.sshTargetsFail(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if !h.authenticate(r.Header.Get("Authorization")) {
		w.Header().Set("WWW-Authenticate", `Bearer realm="scro"`)
		h.sshTargetsFail(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	if h.cfg.VaultStates.VaultState().Vault != "unlocked" {
		h.sshTargetsFail(w, http.StatusServiceUnavailable, "vault locked")
		return
	}
	out := []store.SSHTargetSummary{}
	if h.cfg.SSHTargets != nil {
		for _, t := range h.cfg.SSHTargets.SSHTargets() {
			s, err := t.Summary()
			if err != nil {
				h.sshTargetsFail(w, http.StatusInternalServerError, "internal error")
				return
			}
			out = append(out, s)
		}
	}
	body, err := json.Marshal(struct {
		Targets []store.SSHTargetSummary `json:"targets"`
	}{out})
	if err != nil {
		h.sshTargetsFail(w, http.StatusInternalServerError, "internal error")
		return
	}
	writeJSON(w, http.StatusOK, body)
}

func (h *Handler) sshTargetsFail(w http.ResponseWriter, status int, msg string) {
	h.log.LogAttrs(context.Background(), slog.LevelInfo, "ssh targets read refused", slog.Int("status", status), slog.String("reason", msg))
	body, err := json.Marshal(errorBody{Error: msg})
	if err != nil {
		status, body = http.StatusInternalServerError, []byte(`{"error":"internal error"}`)
	}
	writeJSON(w, status, body)
}
