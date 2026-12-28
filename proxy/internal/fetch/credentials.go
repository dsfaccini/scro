package fetch

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"slices"
	"strings"

	"github.com/dsfaccini/scro/proxy/internal/allowlist"
	"github.com/dsfaccini/scro/proxy/internal/sigv4"
	"github.com/dsfaccini/scro/proxy/internal/store"
)

// CredentialsPath is the credential read (docs/seam.md §8).
const CredentialsPath = "/v1/credentials"

type credentialView struct {
	ID         string   `json:"id"`
	Gate       string   `json:"gate"`
	Group      string   `json:"group"`
	Label      string   `json:"label"`
	STSRegions []string `json:"sts_regions,omitempty"`
	// Stamp and Agents are pointers, so an AWS credential no machine holds
	// serves an empty list and any other gate's serves neither.
	Stamp  *string   `json:"stamp,omitempty"`
	Agents *[]string `json:"agents,omitempty"`
}

// holders returns the agent ids whose stored token or JWT trust lists
// credentialID, sorted and unique. An expired token counts: a renewal keeps
// its credentials.
func holders(credentialID string, tokens []store.Token, trusts []store.JWTTrust) []string {
	ids := []string{}
	for _, t := range tokens {
		if slices.Contains(t.Credentials, credentialID) {
			ids = append(ids, t.CanonicalAgentID())
		}
	}
	for _, t := range trusts {
		if slices.Contains(t.Credentials, credentialID) {
			ids = append(ids, t.CanonicalAgentID())
		}
	}
	slices.Sort(ids)
	return slices.Compact(ids)
}

// stsRegions returns the AWS regions whose regional STS endpoint
// (sts.<region>.amazonaws.com) c's allowlist permits for POST /, in allowlist
// order without duplicates. Empty for non-AWS credentials or credentials that
// name no regional STS host.
func stsRegions(c store.Credential) []string {
	if c.Gate != sigv4.Gate {
		return nil
	}
	var out []string
	seen := make(map[string]struct{})
	for _, r := range c.Allow {
		host := strings.ToLower(strings.TrimSuffix(r.Host, ":443"))
		region, ok := strings.CutPrefix(host, "sts.")
		if !ok {
			continue
		}
		region, ok = strings.CutSuffix(region, ".amazonaws.com")
		if !ok || region == "" {
			continue
		}
		row, ok := sigv4.Lookup(host)
		if !ok || row.ServiceModel != "sts" || row.Region != region {
			continue
		}
		if _, dup := seen[region]; dup {
			continue
		}
		if !allowlist.Match(allowlist.Request{Method: http.MethodPost, Host: host, Path: "/"}, []allowlist.Rule{r}, c.Deny).Allowed {
			continue
		}
		seen[region] = struct{}{}
		out = append(out, region)
	}
	return out
}

// serveCredentials answers GET /v1/credentials: the id, gate, credential
// group and display label of every stored credential that carries a gate, in
// state.json order, so the gate process can name the one it reads with when
// no one typed an id (C149). For AWS credentials, it also returns sts_regions:
// the regions whose regional sts.<region>.amazonaws.com host allows POST /, the
// credential stamp, and the agent ids that hold the credential, which the gate
// checks an agent's proposed account mapping against.
// It serves only while unlocked: the unlock verified every record and the
// state MAC, and every later record is the proxy process's own, so it never
// serves one a state.json writer added. A credential without a gate, which the
// gate process never reads with or picks, is left out. No secret, placeholder,
// env or raw rule is served. It spends no fetch budget, writes no audit
// record, and logs only a refused read, since the gate process reads it for
// each decision while its policy maps no credential.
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
	tokens, trusts := h.cfg.Tokens.Tokens(), h.cfg.Tokens.JWTTrusts()
	out := []credentialView{}
	for _, c := range h.cfg.Credentials.Credentials() {
		if c.Gate == "" {
			continue
		}
		view := credentialView{ID: c.ID, Gate: c.Gate, Group: c.Group, Label: c.Label, STSRegions: stsRegions(c)}
		if c.Gate == sigv4.Gate {
			stamp, agents := c.Stamp(), holders(c.ID, tokens, trusts)
			view.Stamp, view.Agents = &stamp, &agents
		}
		out = append(out, view)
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
