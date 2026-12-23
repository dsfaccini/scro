package fetch

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"

	"github.com/dsfaccini/scro/proxy/internal/store"
)

// PGTargetsPath is the non-secret PostgreSQL target contract summary read on
// the fetch listener.
const PGTargetsPath = "/v1/pg-targets"

// PGTargets lists the stored pg.target.v1 target contracts.
type PGTargets interface {
	PGTargets() []store.PGTarget
}

// servePGTargets answers GET /v1/pg-targets with verified non-secret target
// summaries while the vault is unlocked (matching GET /v1/credentials).
func (h *Handler) servePGTargets(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		h.pgTargetsFail(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if !h.authenticate(r.Header.Get("Authorization")) {
		w.Header().Set("WWW-Authenticate", `Bearer realm="scro"`)
		h.pgTargetsFail(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	if h.cfg.VaultStates.VaultState().Vault != "unlocked" {
		h.pgTargetsFail(w, http.StatusServiceUnavailable, "vault locked")
		return
	}
	out := []store.PGTargetSummary{}
	if h.cfg.PGTargets != nil {
		for _, t := range h.cfg.PGTargets.PGTargets() {
			s, err := t.Summary()
			if err != nil {
				h.pgTargetsFail(w, http.StatusInternalServerError, "internal error")
				return
			}
			out = append(out, s)
		}
	}
	body, err := json.Marshal(struct {
		Targets []store.PGTargetSummary `json:"targets"`
	}{out})
	if err != nil {
		h.pgTargetsFail(w, http.StatusInternalServerError, "internal error")
		return
	}
	writeJSON(w, http.StatusOK, body)
}

func (h *Handler) pgTargetsFail(w http.ResponseWriter, status int, msg string) {
	h.log.LogAttrs(context.Background(), slog.LevelInfo, "pg targets read refused", slog.Int("status", status), slog.String("reason", msg))
	body, err := json.Marshal(errorBody{Error: msg})
	if err != nil {
		status, body = http.StatusInternalServerError, []byte(`{"error":"internal error"}`)
	}
	writeJSON(w, status, body)
}
