package fetch

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"

	"github.com/dsfaccini/scro/proxy/internal/store"
)

// TokenExpiriesPath is the token expiry read (docs/seam.md §9).
const TokenExpiriesPath = "/v1/token-expiries"

// Tokens gives the stored capability tokens and JWT trusts; the server's
// adapter implements it.
type Tokens interface {
	Tokens() []store.Token
	JWTTrusts() []store.JWTTrust
}

type tokenExpiryView struct {
	ID        string  `json:"id"`
	AgentID   string  `json:"agent_id"`
	Label     string  `json:"label"`
	ExpiresAt string  `json:"expires_at"`
	Alerts    []int64 `json:"alerts_s"`
}

// serveTokenExpiries answers GET /v1/token-expiries: the id, agent id, label,
// expiry and expiry alerts of every stored token with at least one alert, in
// state.json order, for the gate's expiry alerts (C179). It serves only while
// unlocked, as the credential read does, so it never serves a token a
// state.json writer added. No secret hash, credential or source CIDR is
// served. It spends no fetch budget and writes no audit record. The gate
// process polls it every minute, so only a refused bearer or method is
// logged: a read while locked is the expected answer.
func (h *Handler) serveTokenExpiries(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		h.tokenExpiriesFail(w, http.StatusMethodNotAllowed, "method not allowed", true)
		return
	}
	if !h.authenticate(r.Header.Get("Authorization")) {
		w.Header().Set("WWW-Authenticate", `Bearer realm="scro"`)
		h.tokenExpiriesFail(w, http.StatusUnauthorized, "unauthorized", true)
		return
	}
	if h.cfg.VaultStates.VaultState().Vault != "unlocked" {
		h.tokenExpiriesFail(w, http.StatusServiceUnavailable, "vault locked", false)
		return
	}
	out := []tokenExpiryView{}
	for _, t := range h.cfg.Tokens.Tokens() {
		if len(t.Alerts) > 0 {
			out = append(out, tokenExpiryView{t.ID, t.CanonicalAgentID(), t.Label, utcSeconds(t.ExpiresAt), t.Alerts})
		}
	}
	body, err := json.Marshal(struct {
		Tokens []tokenExpiryView `json:"tokens"`
	}{out})
	if err != nil {
		h.tokenExpiriesFail(w, http.StatusInternalServerError, "internal error", true)
		return
	}
	writeJSON(w, http.StatusOK, body)
}

func (h *Handler) tokenExpiriesFail(w http.ResponseWriter, status int, msg string, logged bool) {
	if logged {
		h.log.LogAttrs(context.Background(), slog.LevelInfo, "token expiry read refused", slog.Int("status", status), slog.String("reason", msg))
	}
	body, err := json.Marshal(errorBody{Error: msg})
	if err != nil {
		status, body = http.StatusInternalServerError, []byte(`{"error":"internal error"}`)
	}
	writeJSON(w, status, body)
}
