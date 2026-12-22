package admin

import (
	"net/http"
	"slices"

	"github.com/dsfaccini/scro/proxy/internal/canaries"
	"github.com/dsfaccini/scro/proxy/internal/store"
)

// CanaryStore is the subset of *canaries.Manager consumed by admin.
type CanaryStore interface {
	Incidents() []canaries.Incident
	AckIncident(incidentID string) (canaries.Incident, error)
	AllTokenMirrors() []canaries.TokenMirror
	SyncTokenMirror(tokenID, agentID, canaryPolicy string) error
	BumpTokenGeneration(tokenID, agentID, canaryPolicy string) (uint64, error)
	DecoySummaries() []canaries.PublicDecoySummary
	Diagnostics() canaries.Diagnostics
}

type canaryTokenPolicyView struct {
	TokenID         string `json:"token_id"`
	AgentID         string `json:"agent_id"`
	CanaryPolicy    string `json:"canary_policy"`
	TokenGeneration uint64 `json:"token_generation"`
}

const breachCanariesDisabledMsg = "breach canaries are disabled on this proxy; set SCRO_PROXY_BREACH_CANARIES=on"

type canariesReadResponse struct {
	Incidents   []canaries.Incident           `json:"incidents"`
	Policies    []canaryTokenPolicyView       `json:"policies"`
	Decoys      []canaries.PublicDecoySummary `json:"decoys"`
	Diagnostics canaries.Diagnostics          `json:"diagnostics"`
}

type canaryRotateRemoteResponse struct {
	ID              string `json:"id"`
	AgentID         string `json:"agent_id"`
	TokenGeneration uint64 `json:"token_generation"`
}

func (h *Handler) canariesRead(w http.ResponseWriter, _ *http.Request) {
	if h.o.Canaries == nil {
		writeJSON(w, http.StatusNotFound, map[string]string{
			"error":   "breach_canaries_disabled",
			"message": breachCanariesDisabledMsg,
		})
		return
	}
	incidents := []canaries.Incident{}
	decoys := []canaries.PublicDecoySummary{}
	var diag canaries.Diagnostics
	mirrors := map[string]canaries.TokenMirror{}
	if list := h.o.Canaries.Incidents(); list != nil {
		incidents = list
	}
	if d := h.o.Canaries.DecoySummaries(); d != nil {
		decoys = d
	}
	for _, m := range h.o.Canaries.AllTokenMirrors() {
		mirrors[m.TokenID] = m
	}
	diag = h.o.Canaries.Diagnostics()
	policies := []canaryTokenPolicyView{}
	for _, t := range h.o.Store.Snapshot().Tokens {
		gen := uint64(1)
		if m, ok := mirrors[t.ID]; ok && m.TokenGeneration > 0 {
			gen = m.TokenGeneration
		}
		policies = append(policies, canaryTokenPolicyView{
			TokenID:         t.ID,
			AgentID:         t.CanonicalAgentID(),
			CanaryPolicy:    store.EffectiveCanaryPolicy(t.CanaryPolicy),
			TokenGeneration: gen,
		})
	}
	writeJSON(w, http.StatusOK, canariesReadResponse{
		Incidents:   incidents,
		Policies:    policies,
		Decoys:      decoys,
		Diagnostics: diag,
	})
}

type setCanaryPolicyResponse struct {
	ID           string `json:"id"`
	AgentID      string `json:"agent_id"`
	CanaryPolicy string `json:"canary_policy"`
}

func (h *Handler) tokenSetCanaryPolicy(a parsedAction, body *tokenSetCanaryPolicyAction, req *actionRequest, signer store.Passkey) (any, error) {
	if h.o.Canaries == nil {
		return nil, &apiError{http.StatusNotFound, "breach_canaries_disabled", "breach canaries are disabled on this proxy"}
	}
	if err := store.ValidateCanaryPolicy(body.CanaryPolicy); err != nil {
		return nil, badRequest(err.Error())
	}
	eff := store.EffectiveCanaryPolicy(body.CanaryPolicy)
	storedPolicy := eff
	if eff == store.CanaryPolicyAlert {
		storedPolicy = ""
	}
	tok, err := h.updateToken(a, body.ID, func(t *store.Token) { t.CanaryPolicy = storedPolicy }, req, signer)
	if err != nil {
		return nil, err
	}
	if err := h.o.Canaries.SyncTokenMirror(tok.ID, tok.CanonicalAgentID(), eff); err != nil {
		h.o.Logger.Error("canaries: mirror policy update failed", "token", tok.ID, "err", err)
		return nil, &apiError{http.StatusInternalServerError, "canary_mirror_failed", "policy saved, but breach-canary mirror failed to persist"}
	}
	return setCanaryPolicyResponse{ID: tok.ID, AgentID: tok.CanonicalAgentID(), CanaryPolicy: eff}, nil
}

func (h *Handler) canaryAckIncident(a parsedAction, body *canaryAckIncidentAction, req *actionRequest, signer store.Passkey) (any, error) {
	if h.o.Canaries == nil {
		return nil, &apiError{http.StatusNotFound, "breach_canaries_disabled", "breach canaries are disabled on this proxy"}
	}
	if !slices.ContainsFunc(h.o.Canaries.Incidents(), func(inc canaries.Incident) bool { return inc.IncidentID == body.IncidentID }) {
		return nil, &apiError{http.StatusNotFound, "not_found", "no incident with this id"}
	}
	if err := h.record(a, signer.CredentialID, req, req.Assertion, 0); err != nil {
		return nil, err
	}
	inc, err := h.o.Canaries.AckIncident(body.IncidentID)
	if err != nil {
		return nil, &apiError{http.StatusInternalServerError, "canary_ack_failed", err.Error()}
	}
	return inc, nil
}

func (h *Handler) canaryRotateRemote(a parsedAction, body *canaryRotateRemoteAction, req *actionRequest, signer store.Passkey) (any, error) {
	if h.o.Canaries == nil {
		return nil, &apiError{http.StatusNotFound, "breach_canaries_disabled", "breach canaries are disabled on this proxy"}
	}
	if err := h.requireUnlocked(); err != nil {
		return nil, err
	}
	st := h.o.Store.Snapshot()
	i := slices.IndexFunc(st.Tokens, func(t store.Token) bool { return t.ID == body.ID })
	if i < 0 {
		return nil, &apiError{http.StatusNotFound, "not_found", "no token with this id"}
	}
	tok := st.Tokens[i]
	if err := h.record(a, signer.CredentialID, req, req.Assertion, 0); err != nil {
		return nil, err
	}
	gen, err := h.o.Canaries.BumpTokenGeneration(tok.ID, tok.CanonicalAgentID(), tok.CanaryPolicy)
	if err != nil {
		return nil, err
	}
	return canaryRotateRemoteResponse{ID: tok.ID, AgentID: tok.CanonicalAgentID(), TokenGeneration: gen}, nil
}
