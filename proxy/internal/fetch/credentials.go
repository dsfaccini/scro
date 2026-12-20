package fetch

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
)

// CredentialsPath is the credential read (docs/seam.md §8).
const CredentialsPath = "/v1/credentials"

type credentialView struct {
	ID    string `json:"id"`
	Gate  string `json:"gate"`
	Group string `json:"group"`
	Label string `json:"label"`
}

// serveCredentials answers GET /v1/credentials: the id, gate, credential
// group and display label of every stored credential that carries a gate, in
// state.json order, so the gate process can name the one it reads with when
// no one typed an id (C149). It serves only while unlocked: the unlock
// verified every record and the state MAC, and every later record is the
// proxy process's own, so it never serves one a state.json writer added. A
// credential without a gate, which the gate process never reads with or
// picks, is left out. No secret, placeholder, env or rule is served. It
// spends no fetch budget, writes no audit record, and logs only a refused
// read, since the gate process reads it for each decision while its policy
// maps no credential.
func (h *Handler) serveCredentials(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		h.credentialsFail(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if !h.authenticate(r.Header.Get("Authorization")) {
		w.Header().Set("WWW-Authenticate", `Bearer realm="scro"`)
		h.credentialsFail(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	if h.cfg.VaultStates.VaultState().Vault != "unlocked" {
		h.credentialsFail(w, http.StatusServiceUnavailable, "vault locked")
		return
	}
	out := []credentialView{}
	for _, c := range h.cfg.Credentials.Credentials() {
		if c.Gate != "" {
			out = append(out, credentialView{c.ID, c.Gate, c.Group, c.Label})
		}
	}
	body, err := json.Marshal(struct {
		Credentials []credentialView `json:"credentials"`
	}{out})
	if err != nil {
		h.credentialsFail(w, http.StatusInternalServerError, "internal error")
		return
	}
	writeJSON(w, http.StatusOK, body)
}

func (h *Handler) credentialsFail(w http.ResponseWriter, status int, msg string) {
	h.log.LogAttrs(context.Background(), slog.LevelInfo, "credential read refused", slog.Int("status", status), slog.String("reason", msg))
	body, err := json.Marshal(errorBody{Error: msg})
	if err != nil {
		status, body = http.StatusInternalServerError, []byte(`{"error":"internal error"}`)
	}
	writeJSON(w, status, body)
}
