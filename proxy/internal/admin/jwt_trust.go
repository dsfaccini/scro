package admin

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/dsfaccini/scro/proxy/internal/jwttrust"
	"github.com/dsfaccini/scro/proxy/internal/store"
	"github.com/dsfaccini/scro/proxy/internal/vault"
	"github.com/dsfaccini/scro/proxy/internal/webauthn"
)

// JWTTrustChecker tests JWKS reachability and optional control/foreign JWTs
// at setup time (docs/design/jwt-trust.md §2). *jwttrust.Verifier implements it.
type JWTTrustChecker interface {
	CheckTrust(ctx context.Context, trust store.JWTTrust, vaultOrigin, controlJWT, foreignJWT string) jwttrust.CheckResult
}

type jwtTrustPutAction struct {
	kindField
	ID          string            `json:"id"`
	Label       string            `json:"label,omitempty"`
	Issuer      string            `json:"issuer"`
	JWKSURI     string            `json:"jwks_uri,omitempty"`
	Profile     string            `json:"profile"`
	Algorithms  []string          `json:"algorithms"`
	RequireTyp  string            `json:"require_typ,omitempty"`
	RequireJTI  bool              `json:"require_jti,omitempty"`
	Claims      map[string]string `json:"claims,omitempty"`
	SubPrefix   string            `json:"sub_prefix,omitempty"`
	AgentID     string            `json:"agent_id"`
	Credentials []string          `json:"credentials"`
	TTLS        int64             `json:"ttl_s"`
	ControlSub  string            `json:"control_sub,omitempty"`
}

func (a *jwtTrustPutAction) check(l limits) error {
	if a.Credentials == nil {
		return errors.New("credentials must be an array (use [] for none)")
	}
	if a.TTLS > l.maxTokenTTLS {
		return fmt.Errorf("ttl_s %d exceeds the maximum %d", a.TTLS, l.maxTokenTTLS)
	}
	rec := a.toRecord(time.Time{}, time.Time{})
	if err := store.ValidateJWTTrust(rec); err != nil {
		return err
	}
	return store.RequireJWTTrustPinning(rec)
}

func (a *jwtTrustPutAction) toRecord(createdAt, updatedAt time.Time) store.JWTTrust {
	return store.JWTTrust{
		ID:          a.ID,
		Label:       a.Label,
		Issuer:      a.Issuer,
		JWKSURI:     a.JWKSURI,
		Profile:     a.Profile,
		Algorithms:  slices.Clone(a.Algorithms),
		RequireTyp:  a.RequireTyp,
		RequireJTI:  a.RequireJTI,
		Claims:      maps.Clone(a.Claims),
		SubPrefix:   a.SubPrefix,
		AgentID:     a.AgentID,
		Credentials: slices.Clone(a.Credentials),
		TTLS:        a.TTLS,
		ControlSub:  a.ControlSub,
		CreatedAt:   createdAt,
		UpdatedAt:   updatedAt,
	}
}

type jwtTrustRemoveAction struct {
	kindField
	ID string `json:"id"`
}

func (a *jwtTrustRemoveAction) check(limits) error {
	return store.ValidateJWTTrustID(a.ID)
}

type jwtTrustView struct {
	ID          string            `json:"id"`
	Label       string            `json:"label"`
	Issuer      string            `json:"issuer"`
	JWKSURI     string            `json:"jwks_uri"`
	Profile     string            `json:"profile"`
	Algorithms  []string          `json:"algorithms"`
	RequireTyp  string            `json:"require_typ"`
	RequireJTI  bool              `json:"require_jti"`
	Claims      map[string]string `json:"claims"`
	SubPrefix   string            `json:"sub_prefix"`
	AgentID     string            `json:"agent_id"`
	Credentials []string          `json:"credentials"`
	TTLS        int64             `json:"ttl_s"`
	ControlSub  string            `json:"control_sub"`
	CreatedAt   time.Time         `json:"created_at"`
	UpdatedAt   time.Time         `json:"updated_at"`
	// Runs are connected and recently signed-in runs (within RecentRunWindow),
	// connected first and newest first.
	Runs []runView `json:"runs"`
}

// runView is one run of a cloud job. Its display hint is the run's own
// untrusted label.
type runView struct {
	InstanceID  string    `json:"instance_id"`
	DisplayHint string    `json:"display_hint"`
	ConnectedAt time.Time `json:"connected_at"`
	Connected   bool      `json:"connected"`
}

func (h *Handler) runs(trustID string) []runView {
	out := []runView{}
	if h.o.Runs == nil {
		return out
	}
	for _, r := range h.o.Runs(trustID) {
		out = append(out, runView{r.InstanceID, r.DisplayHint, r.ConnectedAt, r.Connected})
	}
	return out
}

func toJWTTrustView(t store.JWTTrust) jwtTrustView {
	claims := maps.Clone(t.Claims)
	if claims == nil {
		claims = map[string]string{}
	}
	return jwtTrustView{
		ID:          t.ID,
		Label:       t.Label,
		Issuer:      t.Issuer,
		JWKSURI:     t.JWKSURI,
		Profile:     t.Profile,
		Algorithms:  nonNilStrings(t.Algorithms),
		RequireTyp:  t.RequireTyp,
		RequireJTI:  t.RequireJTI,
		Claims:      claims,
		SubPrefix:   t.SubPrefix,
		AgentID:     t.CanonicalAgentID(),
		Credentials: nonNilStrings(t.Credentials),
		TTLS:        t.TTLS,
		ControlSub:  t.ControlSub,
		CreatedAt:   t.CreatedAt,
		UpdatedAt:   t.UpdatedAt,
		Runs:        []runView{},
	}
}

type jwtTrustPresetView struct {
	Key        string   `json:"key"`
	Label      string   `json:"label"`
	Profile    string   `json:"profile"`
	Issuer     string   `json:"issuer"`
	Algorithms []string `json:"algorithms"`
	RequireTyp string   `json:"require_typ"`
	RequireJTI bool     `json:"require_jti"`
	ClaimsHint string   `json:"claims_hint"`
	// IssuerHint is the issuer field's placeholder when Issuer is empty
	// because each customer has an issuer of its own.
	IssuerHint string `json:"issuer_hint,omitempty"`
	TTLS       int64  `json:"ttl_s"`
}

var jwtTrustPresets = []jwtTrustPresetView{
	{
		Key:        "github-actions",
		Label:      "GitHub Actions",
		Profile:    store.JWTProfileGitHubActions,
		Issuer:     store.IssuerGitHubActions,
		Algorithms: []string{store.JWTAlgRS256},
		RequireJTI: true,
		ClaimsHint: "repository_owner_id=\nrepository_id=",
		TTLS:       900,
	},
	{
		Key:     "wag",
		Label:   "Anthropic Managed Agents (WAG)",
		Profile: store.JWTProfileWAG,
		// Each customer has its own issuer; the shared /agents issuer is Claude Tag's.
		Issuer:     "",
		IssuerHint: "https://identity.anthropic.com/issuers/iss_…",
		Algorithms: []string{store.JWTAlgES256},
		RequireTyp: "oauth-wag+jwt",
		RequireJTI: true,
		ClaimsHint: "tenant=",
		TTLS:       900,
	},
	{
		Key:        "claude-tag",
		Label:      "Anthropic Claude Tag",
		Profile:    store.JWTProfileClaudeTag,
		Issuer:     store.IssuerAnthropicAgents,
		Algorithms: []string{store.JWTAlgES256},
		RequireTyp: "oauth-wag+jwt",
		RequireJTI: false,
		ClaimsHint: "tenant=",
		TTLS:       900,
	},
	{
		Key:        "oidc",
		Label:      "Custom OIDC / WAG",
		Profile:    store.JWTProfileOIDC,
		Issuer:     "",
		Algorithms: []string{store.JWTAlgES256, store.JWTAlgEdDSA, store.JWTAlgRS256},
		ClaimsHint: "",
		TTLS:       900,
	},
}

// jwtTrusts serves GET /v1/jwt-trusts (read-cookie protected).
func (h *Handler) jwtTrusts(w http.ResponseWriter, _ *http.Request) {
	st := h.o.Store.Snapshot()
	out := make([]jwtTrustView, 0, len(st.JWTTrusts))
	for _, jt := range st.JWTTrusts {
		view := toJWTTrustView(jt)
		view.Runs = h.runs(jt.ID)
		out = append(out, view)
	}
	writeJSON(w, http.StatusOK, map[string]any{"jwt_trusts": out, "presets": jwtTrustPresets})
}

type checkJWTTrustRequest struct {
	ID          string            `json:"id"`
	Issuer      string            `json:"issuer"`
	JWKSURI     string            `json:"jwks_uri"`
	Profile     string            `json:"profile"`
	Algorithms  []string          `json:"algorithms"`
	RequireTyp  string            `json:"require_typ"`
	RequireJTI  bool              `json:"require_jti"`
	Claims      map[string]string `json:"claims"`
	SubPrefix   string            `json:"sub_prefix"`
	AgentID     string            `json:"agent_id"`
	Credentials []string          `json:"credentials"`
	TTLS        int64             `json:"ttl_s"`
	ControlSub  string            `json:"control_sub"`
	ControlJWT  string            `json:"control_jwt"`
	ForeignJWT  string            `json:"foreign_jwt"`
}

// checkJWTTrust serves POST /v1/jwt-trusts/check: setup-time connection check
// verifying JWKS discovery and optional control/foreign JWTs.
func (h *Handler) checkJWTTrust(w http.ResponseWriter, r *http.Request) {
	if h.o.JWTTrustChecker == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "unavailable", "message": "cloud job checker is not configured"})
		return
	}
	if h.o.Vault.State() != vault.Unlocked {
		writeJSON(w, http.StatusLocked, map[string]string{"error": "vault_locked", "message": "unlock the vault before checking a cloud job"})
		return
	}
	var req checkJWTTrustRequest
	if _, err := decodeBody(w, r, &req, MaxBodyBytes); err != nil {
		h.writeError(w, err)
		return
	}
	var trust store.JWTTrust
	if req.Issuer == "" && req.ID != "" {
		st := h.o.Store.Snapshot()
		idx := slices.IndexFunc(st.JWTTrusts, func(t store.JWTTrust) bool { return t.ID == req.ID })
		if idx < 0 {
			h.writeError(w, &apiError{http.StatusNotFound, "not_found", "no cloud job with this id"})
			return
		}
		trust = st.JWTTrusts[idx]
	} else {
		if req.ID == "" {
			req.ID = "check"
		}
		if req.AgentID == "" {
			req.AgentID = "check"
		}
		if req.TTLS == 0 {
			req.TTLS = 3600
		}
		if req.Profile == "" {
			req.Profile = store.JWTProfileOIDC
		}
		if len(req.Algorithms) == 0 {
			req.Algorithms = store.DefaultAlgorithmsForProfile(req.Profile)
		}
		if req.Credentials == nil {
			req.Credentials = []string{}
		}
		trust = store.JWTTrust{
			ID:          req.ID,
			Issuer:      req.Issuer,
			JWKSURI:     req.JWKSURI,
			Profile:     req.Profile,
			Algorithms:  req.Algorithms,
			RequireTyp:  req.RequireTyp,
			RequireJTI:  req.RequireJTI,
			Claims:      req.Claims,
			SubPrefix:   req.SubPrefix,
			AgentID:     req.AgentID,
			Credentials: req.Credentials,
			TTLS:        req.TTLS,
			ControlSub:  req.ControlSub,
		}
		if err := store.ValidateJWTTrust(trust); err != nil {
			h.writeError(w, badRequest(err.Error()))
			return
		}
		if err := store.RequireJWTTrustPinning(trust); err != nil {
			h.writeError(w, badRequest(err.Error()))
			return
		}
	}
	res := h.o.JWTTrustChecker.CheckTrust(r.Context(), trust, h.o.RelyingPartyOrigin(), req.ControlJWT, req.ForeignJWT)
	writeJSON(w, http.StatusOK, res)
}

// RelyingPartyOrigin returns the vault origin configured on the handler.
func (o Options) RelyingPartyOrigin() string {
	if rp, ok := o.RelyingParty.(webauthn.RelyingParty); ok {
		return rp.Origin
	}
	if rp, ok := o.RelyingParty.(*webauthn.RelyingParty); ok && rp != nil {
		return rp.Origin
	}
	return ""
}

func (h *Handler) jwtTrustPut(a parsedAction, body *jwtTrustPutAction, req *actionRequest, signer store.Passkey) (any, error) {
	if err := h.requireUnlocked(); err != nil {
		return nil, err
	}
	st := h.o.Store.Snapshot()
	wantAgent := strings.ToLower(body.AgentID)
	if slices.ContainsFunc(st.Tokens, func(t store.Token) bool { return t.CanonicalAgentID() == wantAgent }) {
		return nil, conflict("agent_id_conflict", "a machine has this name already; choose another name in approvals for this cloud job")
	}
	for _, cid := range body.Credentials {
		if !slices.ContainsFunc(st.Credentials, func(c store.Credential) bool { return c.ID == cid }) {
			return nil, badRequest("unknown credential " + cid)
		}
	}
	if err := checkCredentialsNoProxy(st.Credentials, body.Credentials); err != nil {
		return nil, err
	}
	now := h.o.Now().UTC()
	createdAt := now
	if i := slices.IndexFunc(st.JWTTrusts, func(t store.JWTTrust) bool { return t.ID == body.ID }); i >= 0 {
		createdAt = st.JWTTrusts[i].CreatedAt
	}
	jt := body.toRecord(createdAt, now)
	if err := h.seal(&jt.MAC, jt.MACMessage); err != nil {
		return nil, err
	}
	if err := h.record(a, signer.CredentialID, req, req.Assertion, 0); err != nil {
		return nil, err
	}
	err := h.commit(func(st *store.State) error {
		setSignCount(st, signer)
		if i := slices.IndexFunc(st.JWTTrusts, func(t store.JWTTrust) bool { return t.ID == jt.ID }); i >= 0 {
			st.JWTTrusts[i] = jt
		} else {
			st.JWTTrusts = append(st.JWTTrusts, jt)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if h.o.OnJWTTrustChanged != nil {
		h.o.OnJWTTrustChanged(jt.ID)
	}
	return map[string]any{"ok": true, "jwt_trust": toJWTTrustView(jt)}, nil
}

func (h *Handler) jwtTrustRemove(a parsedAction, body *jwtTrustRemoveAction, req *actionRequest, signer store.Passkey) error {
	if err := h.requireUnlocked(); err != nil {
		return err
	}
	st := h.o.Store.Snapshot()
	if !slices.ContainsFunc(st.JWTTrusts, func(t store.JWTTrust) bool { return t.ID == body.ID }) {
		return &apiError{http.StatusNotFound, "not_found", "no cloud job with this id"}
	}
	if err := h.record(a, signer.CredentialID, req, req.Assertion, 0); err != nil {
		return err
	}
	err := h.commit(func(st *store.State) error {
		setSignCount(st, signer)
		st.JWTTrusts = slices.DeleteFunc(st.JWTTrusts, func(t store.JWTTrust) bool { return t.ID == body.ID })
		return nil
	})
	if err == nil && h.o.OnJWTTrustChanged != nil {
		h.o.OnJWTTrustChanged(body.ID)
	}
	return err
}
