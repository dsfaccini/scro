package admin

import (
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/dsfaccini/scro/proxy/internal/allowlist"
	"github.com/dsfaccini/scro/proxy/internal/keybox"
	"github.com/dsfaccini/scro/proxy/internal/presets"
	"github.com/dsfaccini/scro/proxy/internal/store"
	"github.com/dsfaccini/scro/proxy/internal/webauthn"
)

// KeyRequests are the credential requests scro request-key asks
// (docs/design/key-onboarding.md §4.4, docs/design/credential-prompts.md §5).
type KeyRequests interface {
	Requests() []keybox.Request
	Request(id []byte) (keybox.Request, error)
	CheckRequest(id []byte, tokenID string) error
	DecideRequest(id []byte, tokenID string, credentials []string) error
	DecideDeleteRequests(credID string)
	CheckCustomRequest(id []byte, cred store.Credential) error
	DecideCustomRequest(id []byte)
	CheckDeleteRequest(id []byte, credID string) error
	RejectRequest(id []byte) error
	DecideRulesRequests(credID string, allow, ask, deny []allowlist.Rule, inject []store.Injection)
}

func noCredentialRequest() error {
	return &apiError{http.StatusNotFound, "not_found", "this request is closed: it was not answered within an hour, the vault locked, or the proxy process restarted"}
}

type rulesProposalView struct {
	Replace       bool              `json:"replace"`
	Allow         []allowlist.Rule  `json:"allow"`
	Ask           []allowlist.Rule  `json:"ask"`
	Deny          []allowlist.Rule  `json:"deny"`
	Inject        []store.Injection `json:"inject"`
	AddedHosts    []string          `json:"added_hosts"`
	BaseUpdatedAt *time.Time        `json:"base_updated_at,omitempty"`
	AddAllow      []allowlist.Rule  `json:"add_allow"`
	AddAsk        []allowlist.Rule  `json:"add_ask"`
	AddDeny       []allowlist.Rule  `json:"add_deny"`
	RemoveAllow   []allowlist.Rule  `json:"remove_allow"`
	RemoveAsk     []allowlist.Rule  `json:"remove_ask"`
	RemoveDeny    []allowlist.Rule  `json:"remove_deny"`
}

type customProposalView struct {
	Hosts  []string          `json:"hosts"`
	Allow  []allowlist.Rule  `json:"allow"`
	Ask    []allowlist.Rule  `json:"ask"`
	Deny   []allowlist.Rule  `json:"deny"`
	Inject []store.Injection `json:"inject"`
	Label  string            `json:"label"`
}

// credentialRequestView is a credential request as the vault page reads it. Answered
// is read, not stored: the asking token uses a credential of the preset, with
// the names Env when the request names them, or
// for a change-by-ids request, the person signed it or the token's list
// already matches what it asked (docs/design/credential-prompts.md §5.2).
// SecretPage is the preset's secret page built from the ask's params, empty
// when it carried none.
type credentialRequestView struct {
	RequestID         webauthn.Base64URL `json:"request_id"`
	Preset            string             `json:"preset"`
	Title             string             `json:"title"`
	SecretPage        string             `json:"secret_page"`
	Env               []string           `json:"env"`
	PlaceholderFormat string             `json:"placeholder_format,omitempty"`
	Credentials       []string           `json:"credentials"`
	Release           []string           `json:"release"`
	Decided           bool               `json:"decided"`
	AgentID           string             `json:"agent_id"`
	TokenID           string             `json:"token_id"`
	TokenLabel        string             `json:"token_label"`
	AgentAddr         string             `json:"agent_addr"`
	AskedAt           time.Time          `json:"asked_at"`
	ExpiresAt         time.Time          `json:"expires_at"`
	Answered          bool               `json:"answered"`
	CredentialID      string             `json:"credential_id"`
	// NamesOf is the credential whose placeholder names a names request
	// asks to change to Env; "" for a request for a key.
	NamesOf string `json:"names_of"`
	// RulesOf is the credential whose rules a rules request asks to change
	// to RulesProposal; "" for any other request kind.
	RulesOf       string             `json:"rules_of,omitempty"`
	RulesProposal *rulesProposalView `json:"rules_proposal,omitempty"`
	// Custom is what a custom request proposes; absent for any other kind.
	Custom *customProposalView `json:"custom,omitempty"`
	// DeleteOf is the credential a delete request asks to delete, and Reason
	// the agent's text; absent for any other kind.
	DeleteOf string `json:"delete_of,omitempty"`
	Reason   string `json:"reason,omitempty"`
	Rejected bool   `json:"rejected"`
}

// changeRequestMatched reports whether tok holds every credential r asks to
// add and none of those r asks to release.
func changeRequestMatched(tok store.Token, r keybox.Request) bool {
	for _, id := range r.Credentials {
		if !tok.MayUse(id) {
			return false
		}
	}
	for _, id := range r.Release {
		if tok.MayUse(id) {
			return false
		}
	}
	return true
}

func viewCredentialRequest(r keybox.Request, st store.State) credentialRequestView {
	title := r.Preset
	if p, ok := presets.Named(r.Preset); ok {
		title = p.Title
	}
	v := credentialRequestView{
		RequestID: r.ID, Preset: r.Preset, Title: title, SecretPage: r.SecretPage,
		Env: nonNilStrings(r.Env), PlaceholderFormat: r.PlaceholderFormat, Credentials: nonNilStrings(r.Credentials), Release: nonNilStrings(r.Release),
		Decided: r.State == keybox.Decided, Rejected: r.State == keybox.RequestRejected, NamesOf: r.NamesOf,
		AgentID: r.Sender.AgentID, TokenID: r.Sender.TokenID, TokenLabel: r.Sender.TokenLabel, AgentAddr: r.Sender.AgentAddr,
		AskedAt: r.AskedAt, ExpiresAt: r.ExpiresAt,
	}
	if r.State == keybox.RequestRejected {
		v.Answered = true
	}
	if r.IsDelete() {
		v.DeleteOf, v.Reason = r.DeleteOf, r.Reason
		if r.State == keybox.Decided || !slices.ContainsFunc(st.Credentials, func(c store.Credential) bool { return c.ID == r.DeleteOf }) {
			v.Answered = true
		}
		return v
	}
	if r.Custom != nil {
		v.Title = r.Custom.Hosts[0]
		v.Custom = &customProposalView{
			Hosts: nonNilStrings(r.Custom.Hosts), Allow: nonNilRules(r.Custom.Allow), Ask: nonNilRules(r.Custom.Ask), Deny: nonNilRules(r.Custom.Deny),
			Inject: nonNilInjections(r.Custom.Inject), Label: r.Custom.Label,
		}
		if r.State != keybox.Asked {
			v.Answered = true
		}
		if i := slices.IndexFunc(st.Tokens, func(t store.Token) bool { return t.ID == r.Sender.TokenID }); i >= 0 {
			if c, ok := r.Custom.AnsweredBy(presets.TokenCredentials(st.Tokens[i], st.Credentials), r.Env, r.PlaceholderFormat); ok {
				v.Answered, v.CredentialID = true, c.ID
			}
		}
		return v
	}
	if r.IsRules() {
		v.RulesOf = r.RulesOf
		var baseUpdatedAt *time.Time
		if !r.Rules.BaseUpdatedAt.IsZero() {
			t := r.Rules.BaseUpdatedAt.UTC()
			baseUpdatedAt = &t
		}
		v.RulesProposal = &rulesProposalView{
			Replace:       r.Rules.Replace,
			Allow:         nonNilRules(r.Rules.Allow),
			Ask:           nonNilRules(r.Rules.Ask),
			Deny:          nonNilRules(r.Rules.Deny),
			Inject:        nonNilInjections(r.Rules.Inject),
			AddedHosts:    nonNilStrings(r.Rules.AddedHosts),
			BaseUpdatedAt: baseUpdatedAt,
			AddAllow:      nonNilRules(r.Rules.AddAllow),
			AddAsk:        nonNilRules(r.Rules.AddAsk),
			AddDeny:       nonNilRules(r.Rules.AddDeny),
			RemoveAllow:   nonNilRules(r.Rules.RemoveAllow),
			RemoveAsk:     nonNilRules(r.Rules.RemoveAsk),
			RemoveDeny:    nonNilRules(r.Rules.RemoveDeny),
		}
		if r.State == keybox.Decided {
			v.Answered, v.CredentialID = true, r.RulesOf
		} else if i := slices.IndexFunc(st.Tokens, func(t store.Token) bool { return t.ID == r.Sender.TokenID }); i >= 0 && st.Tokens[i].MayUse(r.RulesOf) {
			if ci := slices.IndexFunc(st.Credentials, func(c store.Credential) bool { return c.ID == r.RulesOf }); ci >= 0 {
				c := st.Credentials[ci]
				if r.Rules.RulesMatch(c.Allow, c.Ask, c.Deny, c.Inject) {
					v.Answered, v.CredentialID = true, c.ID
				}
			}
		}
		return v
	}
	if r.IsChange() {
		if r.State != keybox.Asked {
			v.Answered = true
		} else if i := slices.IndexFunc(st.Tokens, func(t store.Token) bool { return t.ID == r.Sender.TokenID }); i >= 0 {
			v.Answered = changeRequestMatched(st.Tokens[i], r)
		}
		return v
	}
	if i := slices.IndexFunc(st.Tokens, func(t store.Token) bool { return t.ID == r.Sender.TokenID }); i >= 0 {
		if c, ok := presets.AnswerWithFormat(st.Tokens[i], st.Credentials, r.Preset, r.Env, r.NamesOf, r.PlaceholderFormat); ok {
			v.Answered, v.CredentialID = true, c.ID
		}
	}
	return v
}

// requestList serves GET /v1/credential-requests: the open requests no
// token's credentials answer yet.
func (h *Handler) credentialRequestList(w http.ResponseWriter, _ *http.Request) {
	if h.o.Keys == nil {
		h.writeError(w, keysOff())
		return
	}
	st := h.o.Store.Snapshot()
	out := []credentialRequestView{}
	for _, r := range h.o.Keys.Requests() {
		if v := viewCredentialRequest(r, st); !v.Answered {
			out = append(out, v)
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"requests": out})
}

// credentialRequestRead serves answered and pending requests to a browser
// with a read cookie. A closed or unknown request gets 404.
func (h *Handler) credentialRequestRead(w http.ResponseWriter, r *http.Request) {
	if h.o.Keys == nil {
		h.writeError(w, keysOff())
		return
	}
	id, ok := pathID(r, "request_id")
	if !ok {
		h.writeError(w, noCredentialRequest())
		return
	}
	req, err := h.o.Keys.Request(id)
	if err != nil {
		h.writeError(w, noCredentialRequest())
		return
	}
	writeJSON(w, http.StatusOK, viewCredentialRequest(req, h.o.Store.Snapshot()))
}

// checkRequestOpen maps a keybox open-request check error to an HTTP error.
// No id passes. The caller holds h.mu.
func (h *Handler) checkRequestOpen(id []byte, check func() error) error {
	if len(id) == 0 {
		return nil
	}
	if h.o.Keys == nil {
		return keysOff()
	}
	err := check()
	if errors.Is(err, keybox.ErrRequestDecided) {
		return conflict("request_decided", "this credential request was already decided")
	}
	if errors.Is(err, keybox.ErrRequestMismatch) {
		return badRequest(err.Error())
	}
	if err != nil {
		return noCredentialRequest()
	}
	return nil
}

func (h *Handler) checkCustomRequest(id []byte, cred store.Credential, offer keybox.Offer) error {
	if err := h.checkRequestOpen(id, func() error { return h.o.Keys.CheckCustomRequest(id, cred) }); err != nil {
		return err
	}
	if len(id) == 0 {
		return nil
	}
	if offer.Preset != "" && offer.Preset != presets.Custom {
		return badRequest("this credential offer does not match the custom credential request")
	}
	if !strings.HasPrefix(cred.ID, presets.Custom+"-") {
		return badRequest("this credential does not match the custom credential request")
	}
	return nil
}

func (h *Handler) checkDeleteRequest(id []byte, credID string) error {
	return h.checkRequestOpen(id, func() error { return h.o.Keys.CheckDeleteRequest(id, credID) })
}

// credentialRequestReject serves DELETE /v1/credential-requests/{request_id}:
// the person rejects a change, custom or delete request, which can then change
// nothing. Like a batch offer's rejection it only ends what waits in memory,
// so it takes a reader and no assertion. It holds h.mu, so a request is
// signed or rejected, never both.
func (h *Handler) credentialRequestReject(w http.ResponseWriter, r *http.Request) {
	if h.o.Keys == nil {
		h.writeError(w, keysOff())
		return
	}
	id, ok := pathID(r, "request_id")
	if !ok {
		h.writeError(w, noCredentialRequest())
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	err := h.o.Keys.RejectRequest(id)
	if errors.Is(err, keybox.ErrRequestDecided) {
		h.writeError(w, conflict("request_decided", "this credential request was already decided"))
		return
	}
	if err != nil {
		h.writeError(w, noCredentialRequest())
		return
	}
	h.o.Logger.Info("credential request rejected")
	writeJSON(w, http.StatusOK, okResponse)
}
