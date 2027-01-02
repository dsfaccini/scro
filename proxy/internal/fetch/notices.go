package fetch

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"slices"
	"time"

	"github.com/dsfaccini/scro/proxy/internal/keybox"
	"github.com/dsfaccini/scro/proxy/internal/presets"
	"github.com/dsfaccini/scro/proxy/internal/store"
	"github.com/dsfaccini/scro/proxy/internal/webauthn"
)

// NoticesPath is the notice read (docs/seam.md §10).
const NoticesPath = "/v1/notices"

// Notices gives the credential offers that wait and the open credential
// requests; *keybox.Box implements it.
type Notices interface {
	Offers() []keybox.Offer
	Requests() []keybox.Request
}

// PasskeyOffers gives the passkey offer the vault page shows, once possessed
// and while open; *admin.Handler implements it.
type PasskeyOffers interface {
	ShownPasskeyOffer() (id []byte, code string, expiresAt time.Time, ok bool)
}

// MachineOfferNotice is one waiting machine enrollment offer for GET /v1/notices.
type MachineOfferNotice struct {
	ID        []byte
	Code      string
	KeyTier   string
	ExpiresAt time.Time
}

// MachineOffers lists waiting machine enrollment offers for GET /v1/notices.
type MachineOffers interface {
	ShownMachineOffers() []MachineOfferNotice
}

// machineOfferNoticeView is a machine offer's notice: its id, its verification
// code, its key custody tier and when it expires (never the untrusted machine
// name proposed by the enrolling host, matching C-offer-code-first).
type machineOfferNoticeView struct {
	Kind      string             `json:"kind"`
	ID        webauthn.Base64URL `json:"id"`
	Code      string             `json:"code"`
	KeyTier   string             `json:"key_tier"`
	ExpiresAt string             `json:"expires_at"`
}

// passkeyOfferView is a passkey offer's notice: its id, its code and when it
// closes, never its name, which whoever opened the offer wrote.
type passkeyOfferView struct {
	Kind      string             `json:"kind"`
	ID        webauthn.Base64URL `json:"id"`
	Code      string             `json:"code"`
	ExpiresAt string             `json:"expires_at"`
}

type noticeView struct {
	Kind       string             `json:"kind"`
	ID         webauthn.Base64URL `json:"id"`
	Preset     string             `json:"preset"`
	Title      string             `json:"title"`
	AgentID    string             `json:"agent_id"`
	TokenLabel string             `json:"token_label"`
	Code       string             `json:"code,omitempty"`
	ExpiresAt  string             `json:"expires_at"`
	// Names marks a names request, whose preset is its credential's.
	Names bool `json:"names,omitempty"`
	// Rules marks a rules request, whose preset is its credential's.
	Rules bool `json:"rules,omitempty"`
	// Delete marks a delete request, whose preset is its credential's.
	Delete bool `json:"delete,omitempty"`
}

// changeRequestNoticeView is a credential request by stored credential ids
// (docs/design/credential-prompts.md §5.2): no preset or title, only the
// counts of additions and removals asked for.
type changeRequestNoticeView struct {
	Kind       string             `json:"kind"`
	ID         webauthn.Base64URL `json:"id"`
	AgentID    string             `json:"agent_id"`
	TokenLabel string             `json:"token_label"`
	ExpiresAt  string             `json:"expires_at"`
	Add        int                `json:"add"`
	Remove     int                `json:"remove"`
}

func changeRequestAnswered(tok store.Token, q keybox.Request) bool {
	for _, id := range q.Credentials {
		if !tok.MayUse(id) {
			return false
		}
	}
	for _, id := range q.Release {
		if tok.MayUse(id) {
			return false
		}
	}
	return true
}

func presetTitle(name string) string {
	if p, ok := presets.Named(name); ok {
		return p.Title
	}
	return name
}

// serveNotices answers GET /v1/notices: the passkey offer the vault page
// shows, then each credential offer that waits and each open credential
// request no token's credentials answer yet, for the gate's notices
// (docs/design/key-onboarding.md §4.5, docs/seam.md §10). No secret and no
// sealed bytes: the kind, the id, the preset and its title, the sender's
// agent id and token label, an offer's code and the expiry. It serves only
// while unlocked, as the token expiry read does; with no key box it lists
// only a passkey offer. The gate process polls it every 3 s, so only a
// refused bearer or method is logged.
func (h *Handler) serveNotices(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		h.noticesFail(w, http.StatusMethodNotAllowed, "method not allowed", true)
		return
	}
	if !h.authenticate(r.Header.Get("Authorization")) {
		w.Header().Set("WWW-Authenticate", `Bearer realm="scro"`)
		h.noticesFail(w, http.StatusUnauthorized, "unauthorized", true)
		return
	}
	if h.cfg.VaultStates.VaultState().Vault != "unlocked" {
		h.noticesFail(w, http.StatusServiceUnavailable, "vault locked", false)
		return
	}
	// A passkey offer's view has members of its own, so each view is encoded
	// on its own.
	views := []json.RawMessage{}
	var err error
	add := func(view []byte, viewErr error) {
		if viewErr != nil {
			err = viewErr
		}
		views = append(views, view)
	}
	if h.cfg.PasskeyOffers != nil {
		if id, code, expiresAt, ok := h.cfg.PasskeyOffers.ShownPasskeyOffer(); ok {
			add(json.Marshal(passkeyOfferView{"passkey_offer", id, code, utcSeconds(expiresAt)}))
		}
	}
	if h.cfg.MachineOffers != nil {
		for _, o := range h.cfg.MachineOffers.ShownMachineOffers() {
			add(json.Marshal(machineOfferNoticeView{"machine_offer", o.ID, o.Code, o.KeyTier, utcSeconds(o.ExpiresAt)}))
		}
	}
	if h.cfg.Notices != nil {
		for _, o := range h.cfg.Notices.Offers() {
			title := presetTitle(o.Preset)
			if o.Batch != nil {
				title = o.Batch.Title()
			}
			add(json.Marshal(noticeView{"credential_offer", o.ID, o.Preset, title, o.Sender.AgentID, o.Sender.TokenLabel, o.Code, utcSeconds(o.ExpiresAt), false, false, false}))
		}
		tokens, creds := h.cfg.Tokens.Tokens(), h.cfg.Credentials.Credentials()
		for _, q := range h.cfg.Notices.Requests() {
			if q.IsRules() {
				if q.State == keybox.Decided {
					continue
				}
				if i := slices.IndexFunc(tokens, func(t store.Token) bool { return t.ID == q.Sender.TokenID }); i >= 0 && tokens[i].MayUse(q.RulesOf) {
					if ci := slices.IndexFunc(creds, func(c store.Credential) bool { return c.ID == q.RulesOf }); ci >= 0 {
						c := creds[ci]
						if q.Rules.RulesMatch(c.Allow, c.Ask, c.Deny, c.Inject) {
							continue
						}
					}
				}
				add(json.Marshal(noticeView{"credential_request", q.ID, q.Preset, presetTitle(q.Preset), q.Sender.AgentID, q.Sender.TokenLabel, "", utcSeconds(q.ExpiresAt), false, true, false}))
				continue
			}
			if q.IsDelete() {
				if slices.ContainsFunc(creds, func(c store.Credential) bool { return c.ID == q.DeleteOf }) {
					add(json.Marshal(noticeView{"credential_request", q.ID, q.Preset, presetTitle(q.Preset), q.Sender.AgentID, q.Sender.TokenLabel, "", utcSeconds(q.ExpiresAt), false, false, true}))
				}
				continue
			}
			if q.IsChange() {
				if i := slices.IndexFunc(tokens, func(t store.Token) bool { return t.ID == q.Sender.TokenID }); i >= 0 {
					if changeRequestAnswered(tokens[i], q) {
						continue
					}
				}
				add(json.Marshal(changeRequestNoticeView{"credential_request", q.ID, q.Sender.AgentID, q.Sender.TokenLabel, utcSeconds(q.ExpiresAt), len(q.Credentials), len(q.Release)}))
				continue
			}
			if i := slices.IndexFunc(tokens, func(t store.Token) bool { return t.ID == q.Sender.TokenID }); i >= 0 {
				_, answered := presets.AnswerWithFormat(tokens[i], creds, q.Preset, q.Env, q.NamesOf, q.PlaceholderFormat)
				if q.Custom != nil {
					_, answered = q.Custom.AnsweredBy(presets.TokenCredentials(tokens[i], creds), q.Env, q.PlaceholderFormat)
				}
				if answered {
					continue
				}
			}
			add(json.Marshal(noticeView{"credential_request", q.ID, q.Preset, presetTitle(q.Preset), q.Sender.AgentID, q.Sender.TokenLabel, "", utcSeconds(q.ExpiresAt), q.NamesOf != "", false, false}))
		}
	}
	var body []byte
	if err == nil {
		body, err = json.Marshal(struct {
			Notices []json.RawMessage `json:"notices"`
		}{views})
	}
	if err != nil {
		h.noticesFail(w, http.StatusInternalServerError, "internal error", true)
		return
	}
	writeJSON(w, http.StatusOK, body)
}

func (h *Handler) noticesFail(w http.ResponseWriter, status int, msg string, logged bool) {
	if logged {
		h.log.LogAttrs(context.Background(), slog.LevelInfo, "notice read refused", slog.Int("status", status), slog.String("reason", msg))
	}
	body, err := json.Marshal(errorBody{Error: msg})
	if err != nil {
		status, body = http.StatusInternalServerError, []byte(`{"error":"internal error"}`)
	}
	writeJSON(w, status, body)
}
