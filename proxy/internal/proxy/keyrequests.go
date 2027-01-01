package proxy

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/dsfaccini/scro/proxy/internal/allowlist"
	"github.com/dsfaccini/scro/proxy/internal/counters"
	"github.com/dsfaccini/scro/proxy/internal/intake"
	"github.com/dsfaccini/scro/proxy/internal/keybox"
	"github.com/dsfaccini/scro/proxy/internal/presets"
	"github.com/dsfaccini/scro/proxy/internal/store"
	"github.com/dsfaccini/scro/proxy/internal/webauthn"
)

// KeyRequests are the credential requests for scro request-key
// (docs/design/key-onboarding.md §4.4, docs/design/credential-prompts.md §5).
type KeyRequests interface {
	Ask(preset, secretPage string, env []string, s keybox.Sender) (keybox.Request, bool, error)
	AskWithFormat(preset, secretPage string, env []string, placeholderFormat string, s keybox.Sender) (keybox.Request, bool, error)
	AskNames(id, preset string, env []string, s keybox.Sender) (keybox.Request, bool, error)
	AskRules(id, preset string, prop keybox.RulesProposal, s keybox.Sender) (keybox.Request, bool, error)
	AskCustom(prop keybox.CustomProposal, env []string, s keybox.Sender) (keybox.Request, bool, error)
	AskCustomWithFormat(prop keybox.CustomProposal, env []string, placeholderFormat string, s keybox.Sender) (keybox.Request, bool, error)
	AskDelete(id, preset, reason string, s keybox.Sender) (keybox.Request, bool, error)
	DeletedFor(tokenID, id string) (keybox.Request, bool)
	AskCredentials(credentials, release []string, s keybox.Sender) (keybox.Request, bool, error)
	Request(id []byte) (keybox.Request, error)
	RequestFor(id []byte, tokenID string) (keybox.Request, error)
}

var (
	keysReqsFull = intakeRefusal{http.StatusConflict, "requests_full", "16 requests already wait for the person. Ask again later"}
	// keysReleaseAsks answers POST /v1/credential-releases, which an older CLI
	// still calls: a release needs the person's tap. That CLI reads a 403 as a
	// proxy process older than itself, so this is a 409.
	keysReleaseAsks = intakeRefusal{http.StatusConflict, "approval_required", "taking a credential off this token needs the person's approval. Update the scro CLI on this machine, then run scro key release again"}
	keysNoRequest   = intakeRefusal{http.StatusNotFound, "not_found", "the request is closed: it was not answered within an hour, the vault locked, or the proxy process restarted. Ask again once the vault is unlocked"}
)

// answersView is the open request an offer answers.
type answersView struct {
	RequestID webauthn.Base64URL `json:"request_id"`
	AgentID   string             `json:"agent_id"`
	AskedAt   time.Time          `json:"asked_at"`
}

func (p *Proxy) answersOf(o keybox.Offer) *answersView {
	if o.Answers == nil {
		return nil
	}
	r, err := p.cfg.Keys.Request(o.Answers)
	if err != nil {
		return nil
	}
	return &answersView{r.ID, r.Sender.AgentID, r.AskedAt}
}

type requestResultView struct {
	State        string    `json:"state"`
	CredentialID string    `json:"credential_id"`
	Env          []string  `json:"env"`
	ExpiresAt    time.Time `json:"expires_at"`
	AgentID      string    `json:"agent_id,omitempty"`
	Credentials  []string  `json:"credentials,omitempty"`
	Matched      *bool     `json:"matched,omitempty"`
	// Rejected reports that the person rejected the request.
	Rejected bool `json:"rejected,omitempty"`
}

// resolveReleaseArgs resolves each argument (a stored credential id or a
// preset name) into the credential ids to release from tok, plus any preset or
// id the token does not use. Returns an unknown name if an argument matches
// neither a stored credential nor a preset.
func resolveReleaseArgs(args []string, tok store.Token, creds []store.Credential) (ids, notUsed []string, unknown string) {
	for _, arg := range args {
		if slices.ContainsFunc(creds, func(c store.Credential) bool { return c.ID == arg }) {
			if tok.MayUse(arg) {
				if !slices.Contains(ids, arg) {
					ids = append(ids, arg)
				}
			} else if !slices.Contains(notUsed, arg) {
				notUsed = append(notUsed, arg)
			}
			continue
		}
		if _, ok := presets.Named(arg); ok {
			matches := presets.TokenUsesAll(tok, creds, arg)
			if len(matches) == 0 {
				if !slices.Contains(notUsed, arg) {
					notUsed = append(notUsed, arg)
				}
				continue
			}
			for _, c := range matches {
				if !slices.Contains(ids, c.ID) {
					ids = append(ids, c.ID)
				}
			}
			continue
		}
		return nil, nil, arg
	}
	return ids, notUsed, ""
}

func safeName(s string) string {
	var b strings.Builder
	for i := 0; i < len(s) && i < 64; i++ {
		if c := s[i]; c >= 0x20 && c < 0x7f {
			b.WriteByte(c)
		}
	}
	return b.String()
}

// serveRequests serves POST /v1/credential-requests, which asks for a key of
// a preset the token uses no credential of, and its result, which answers
// "answered" once the token uses one: answered is read, never stored. The ask
// may carry secret_page, the params the preset builds its secret page from,
// such as Cloudflare's permission groups; the preset checks them strictly.
// With env, the ask is for a key under those placeholder names, which a token
// that uses a credential of the preset may make too: answered once the
// token uses a credential of the preset whose names hold them, and refused
// when another credential the token uses holds one of them. With credential
// in place of preset, it is a names request: new placeholder names for
// a credential the token uses, answered once the credential has them. With
// custom, it asks for a key of a service with no preset. With delete, it asks
// to delete a stored credential.
type rulesAskBody struct {
	Replace     bool              `json:"replace,omitempty"`
	Allow       []allowlist.Rule  `json:"allow,omitempty"`
	Ask         []allowlist.Rule  `json:"ask,omitempty"`
	Deny        []allowlist.Rule  `json:"deny,omitempty"`
	RemoveAllow []allowlist.Rule  `json:"remove_allow,omitempty"`
	RemoveAsk   []allowlist.Rule  `json:"remove_ask,omitempty"`
	RemoveDeny  []allowlist.Rule  `json:"remove_deny,omitempty"`
	Hosts       []string          `json:"hosts,omitempty"`
	Inject      []store.Injection `json:"inject,omitempty"`
}

func placeholderFormatLabel(format string) string {
	if store.EffectivePlaceholderFormat(format) == store.PlaceholderFormatJWT {
		return "jwt"
	}
	return "default"
}

func oppositePlaceholderFormat(format string) string {
	if store.EffectivePlaceholderFormat(format) == store.PlaceholderFormatJWT {
		return store.PlaceholderFormatDefault
	}
	return store.PlaceholderFormatJWT
}

func (p *Proxy) serveRequests(path string, body []byte, tok store.Token, sender keybox.Sender,
	answer func(int, any) bool, refuse func(intakeRefusal, string) bool, fail func(error) bool) bool {
	switch path {
	case requestsPath:
		var in struct {
			Preset            string          `json:"preset,omitempty"`
			SecretPage        json.RawMessage `json:"secret_page,omitempty"`
			Env               []string        `json:"env,omitempty"`
			PlaceholderFormat string          `json:"placeholder_format,omitempty"`
			Credential        string          `json:"credential,omitempty"`
			Credentials       []string        `json:"credentials,omitempty"`
			Release           []string        `json:"release,omitempty"`
			Rules             *rulesAskBody   `json:"rules,omitempty"`
			Custom            *customAskBody  `json:"custom,omitempty"`
			Delete            string          `json:"delete,omitempty"`
			Reason            string          `json:"reason,omitempty"`
		}
		if err := intake.DecodeStrict(body, &in); err != nil {
			return refuse(keysBadBody, "")
		}
		others := in.Preset != "" || in.SecretPage != nil || in.Credential != "" || len(in.Credentials) > 0 || len(in.Release) > 0 || in.Rules != nil
		if in.Custom != nil {
			if others || in.Delete != "" || in.Reason != "" {
				return refuse(keysBadBody, "a custom request names custom, env and optional placeholder_format alone")
			}
			if problem := checkOfferPlaceholderFormat(presets.Custom, in.PlaceholderFormat); problem != "" {
				return refuse(intakeRefusal{http.StatusBadRequest, "bad_request", problem}, "")
			}
			return p.askCustom(*in.Custom, in.Env, in.PlaceholderFormat, tok, sender, answer, refuse, fail)
		}
		if in.Delete != "" || in.Reason != "" {
			if others || len(in.Env) > 0 || in.PlaceholderFormat != "" {
				return refuse(keysBadBody, "a delete request names delete and reason alone")
			}
			return p.askDelete(in.Delete, in.Reason, sender, answer, refuse, fail)
		}
		if in.Rules != nil {
			if in.Credential == "" || in.Preset != "" || in.SecretPage != nil || len(in.Env) > 0 || in.PlaceholderFormat != "" || len(in.Credentials) > 0 || len(in.Release) > 0 {
				return refuse(keysBadBody, "a rules request names a credential and rules, and no preset, env, credentials or release")
			}
			return p.askRules(in.Credential, *in.Rules, tok, sender, answer, refuse, fail)
		}
		if len(in.Credentials) > 0 || len(in.Release) > 0 {
			if in.Preset != "" || in.SecretPage != nil || len(in.Env) > 0 || in.PlaceholderFormat != "" || in.Credential != "" {
				return refuse(keysBadBody, "a request by ids names credentials and release, and no preset or env")
			}
			return p.askCredentials(in.Credentials, in.Release, tok, sender, answer, refuse, fail)
		}
		if in.Credential != "" {
			if in.Preset != "" || in.SecretPage != nil || in.PlaceholderFormat != "" {
				return refuse(keysBadBody, "a names request names a credential and placeholder names, and no preset")
			}
			return p.askNames(in.Credential, in.Env, tok, sender, answer, refuse, fail)
		}
		preset, ok := presets.Named(in.Preset)
		if !ok {
			return refuse(noPreset(), "")
		}
		if problem := checkOfferPlaceholderFormat(in.Preset, in.PlaceholderFormat); problem != "" {
			return refuse(intakeRefusal{http.StatusBadRequest, "bad_request", problem}, "")
		}
		page := ""
		if in.SecretPage != nil {
			var err error
			if page, err = preset.RequestSecretPage(in.SecretPage); err != nil {
				return refuse(intakeRefusal{http.StatusBadRequest, "bad_request", err.Error()}, "")
			}
		}
		if len(in.Env) > 0 {
			if err := presets.CheckEnv(in.Env); err != nil {
				return refuse(intakeRefusal{http.StatusBadRequest, "bad_request", err.Error()}, "")
			}
		}
		creds := p.cfg.Credentials.Credentials()
		wantFormat := store.EffectivePlaceholderFormat(in.PlaceholderFormat)
		if c, ok := presets.RequestAnswerWithFormat(tok, creds, in.Preset, in.Env, wantFormat); ok {
			second := ""
			if len(in.Env) == 0 {
				second = "; for a second key of " + in.Preset + ", ask with --env and names of its own"
			}
			return refuse(intakeRefusal{http.StatusConflict, "has_credential",
				"this token already uses " + c.ID + " (" + strings.Join(c.Env, ", ") + "). If the env file lacks it, run scro setup env" + second}, "")
		}
		if c, ok := presets.RequestAnswerWithFormat(tok, creds, in.Preset, in.Env, oppositePlaceholderFormat(wantFormat)); ok {
			return refuse(intakeRefusal{http.StatusConflict, "name_taken",
				"this token already uses " + c.ID + " (" + strings.Join(c.Env, ", ") + ") with " +
					placeholderFormatLabel(oppositePlaceholderFormat(wantFormat)) + " placeholder format, not " +
					placeholderFormatLabel(wantFormat) + "; ask under a separate --env name for a " +
					placeholderFormatLabel(wantFormat) + " key"}, "")
		}
		for _, name := range in.Env {
			if c, ok := presets.NameHolder(tok, creds, name, store.Credential{Gate: preset.Gate}); ok {
				if !store.MatchesPlaceholderFormat(c, wantFormat) {
					return refuse(intakeRefusal{http.StatusConflict, "name_taken",
						name + " is held by " + c.ID + " with " + placeholderFormatLabel(store.CredentialPlaceholderFormat(c)) +
							" placeholder format, not " + placeholderFormatLabel(wantFormat) +
							"; ask under a separate --env name for a " + placeholderFormatLabel(wantFormat) + " key"}, "")
				}
				return refuse(intakeRefusal{http.StatusConflict, "name_taken",
					name + " is a placeholder name of " + c.ID + ", which this token uses; ask under a name of its own"}, "")
			}
		}
		r, created, err := p.cfg.Keys.AskWithFormat(in.Preset, page, in.Env, in.PlaceholderFormat, sender)
		if err != nil {
			return fail(err)
		}
		return answer(p.asked(r, created))
	default:
		var in struct {
			RequestID webauthn.Base64URL `json:"request_id"`
		}
		if err := intake.DecodeStrict(body, &in); err != nil {
			return refuse(keysBadBody, "")
		}
		r, err := p.cfg.Keys.RequestFor(in.RequestID, tok.ID)
		if err != nil {
			return fail(err)
		}
		if r.IsDelete() {
			v := requestResultView{State: "asked", CredentialID: r.DeleteOf, Env: []string{}, ExpiresAt: r.ExpiresAt}
			_, stored := p.storedCredentialByID(r.DeleteOf)
			switch {
			case r.State == keybox.Decided, !stored:
				v.State = "answered"
			case r.State == keybox.RequestRejected:
				v.State, v.Rejected = "rejected", true
			}
			return answer(http.StatusOK, v)
		}
		if r.Custom != nil {
			v := requestResultView{State: "asked", Env: []string{}, ExpiresAt: r.ExpiresAt}
			if c, ok := r.Custom.AnsweredBy(presets.TokenCredentials(tok, p.cfg.Credentials.Credentials()), r.Env, r.PlaceholderFormat); ok {
				v.State, v.CredentialID, v.Env = "answered", c.ID, nonNil(c.Env)
			} else if r.State == keybox.RequestRejected {
				v.State, v.Rejected = "rejected", true
			} else if r.State == keybox.Decided {
				matched := false
				v.State, v.Matched = "decided", &matched
			}
			return answer(http.StatusOK, v)
		}
		if r.IsRules() {
			v := requestResultView{State: "asked", Env: []string{}, ExpiresAt: r.ExpiresAt}
			creds := p.cfg.Credentials.Credentials()
			if r.State == keybox.Decided {
				m := r.DecidedMatched
				v.State, v.CredentialID, v.Matched = "answered", r.RulesOf, &m
				if ci := slices.IndexFunc(creds, func(c store.Credential) bool { return c.ID == r.RulesOf }); ci >= 0 {
					v.Env = nonNil(creds[ci].Env)
				}
			} else if tok.MayUse(r.RulesOf) {
				if ci := slices.IndexFunc(creds, func(c store.Credential) bool { return c.ID == r.RulesOf }); ci >= 0 {
					c := creds[ci]
					if r.Rules.RulesMatch(c.Allow, c.Ask, c.Deny, c.Inject) {
						m := true
						v.State, v.CredentialID, v.Env, v.Matched = "answered", c.ID, nonNil(c.Env), &m
					}
				}
			}
			return answer(http.StatusOK, v)
		}
		if r.IsChange() {
			v := requestResultView{State: "asked", Env: []string{}, ExpiresAt: r.ExpiresAt, AgentID: tok.CanonicalAgentID()}
			var list []string
			decided := false
			if r.State == keybox.Decided {
				decided = true
				list = nonNil(r.DecidedCredentials)
			} else if r.State == keybox.RequestRejected {
				// A CLI that knows no rejection reads it as decided otherwise.
				decided, v.Rejected = true, true
				list = nonNil(tok.Credentials)
			} else if changeMatched(tok.Credentials, r.Credentials, r.Release) {
				decided = true
				list = nonNil(tok.Credentials)
			}
			if decided {
				m := changeMatched(list, r.Credentials, r.Release)
				v.State, v.Credentials, v.Matched = "decided", list, &m
			}
			return answer(http.StatusOK, v)
		}
		v := requestResultView{State: "asked", Env: []string{}, ExpiresAt: r.ExpiresAt}
		if c, ok := presets.AnswerWithFormat(tok, p.cfg.Credentials.Credentials(), r.Preset, r.Env, r.NamesOf, r.PlaceholderFormat); ok {
			v.State, v.CredentialID, v.Env = "answered", c.ID, nonNil(c.Env)
		}
		return answer(http.StatusOK, v)
	}
}

// askedView is the answer to a request asked: its id, its end, the vault
// page's link that opens it, empty when this proxy process knows no vault
// origin, and the title of the preset it asks a key of, which scro
// request-key prints, empty for a names, rules, change or delete request.
type askedView struct {
	RequestID   webauthn.Base64URL `json:"request_id"`
	ExpiresAt   time.Time          `json:"expires_at"`
	URL         string             `json:"url"`
	Title       string             `json:"title"`
	Credentials []string           `json:"credentials,omitempty"`
	Release     []string           `json:"release,omitempty"`
	NotUsed     []string           `json:"not_used,omitempty"`
}

// countRequest counts an opened request by kind. A preset request with a
// secret page and placeholder names counts under both.
func (p *Proxy) countRequest(r keybox.Request) {
	switch {
	case r.IsRelease():
		p.cfg.Counters.CredentialRequest(counters.RequestRelease)
	case r.Custom != nil:
		p.cfg.Counters.CredentialRequest(counters.RequestCustom)
	case r.IsDelete():
		p.cfg.Counters.CredentialRequest(counters.RequestDelete)
	case r.IsChange():
		p.cfg.Counters.CredentialRequest(counters.RequestChange)
	case r.IsRules():
		p.cfg.Counters.CredentialRequest(counters.RequestRules)
	case r.NamesOf != "":
		p.cfg.Counters.CredentialRequest(counters.RequestNames)
	case r.SecretPage == "" && len(r.Env) == 0:
		p.cfg.Counters.CredentialRequest(counters.RequestPlain)
	default:
		if r.SecretPage != "" {
			p.cfg.Counters.CredentialRequest(counters.RequestSecretPage)
		}
		if len(r.Env) > 0 {
			p.cfg.Counters.CredentialRequest(counters.RequestNamed)
		}
	}
}

// asked is the status and answer of request r, 201 when the ask opened it.
func (p *Proxy) asked(r keybox.Request, created bool) (int, askedView) {
	status := http.StatusOK
	if created {
		status = http.StatusCreated
		p.countRequest(r)
	}
	url := ""
	if p.cfg.VaultOrigin != "" {
		url = p.cfg.VaultOrigin + "/#request=" + base64.RawURLEncoding.EncodeToString(r.ID)
	}
	title := ""
	if r.NamesOf == "" && !r.IsChange() && !r.IsRules() && !r.IsDelete() {
		if preset, ok := presets.Named(r.Preset); ok {
			title = preset.Title
		}
	}
	return status, askedView{RequestID: r.ID, ExpiresAt: r.ExpiresAt, URL: url, Title: title, Credentials: r.Credentials, Release: r.Release}
}

func changeMatched(have, wantAdd, wantRelease []string) bool {
	for _, id := range wantAdd {
		if !slices.Contains(have, id) {
			return false
		}
	}
	for _, id := range wantRelease {
		if slices.Contains(have, id) {
			return false
		}
	}
	return true
}

// askCredentials serves a request by stored credential ids to add, release
// or both at one tap (docs/design/credential-prompts.md §4, §5.1).
func (p *Proxy) askCredentials(credentials, release []string, tok store.Token, sender keybox.Sender,
	answer func(int, any) bool, refuse func(intakeRefusal, string) bool, fail func(error) bool) bool {
	if len(credentials) > 64 || len(release) > 64 {
		return refuse(intakeRefusal{http.StatusBadRequest, "bad_request", "name at most 64 credentials to add and 64 to release"}, "")
	}
	if p.cfg.Keys.SetCredentialsOff() {
		return refuse(intakeRefusal{http.StatusForbidden, "action_off", "token.set_credentials is disabled on this proxy process (SCRO_PROXY_TOKEN_SET_CREDENTIALS=off)"}, "")
	}
	creds := p.cfg.Credentials.Credentials()
	var addIDs []string
	for _, id := range credentials {
		if !slices.ContainsFunc(creds, func(c store.Credential) bool { return c.ID == id }) {
			return refuse(intakeRefusal{http.StatusBadRequest, "unknown_credential", "no stored credential is named " + safeName(id)}, "")
		}
		if !slices.Contains(addIDs, id) {
			addIDs = append(addIDs, id)
		}
	}
	releaseIDs, notUsed, unknown := resolveReleaseArgs(release, tok, creds)
	if unknown != "" {
		return refuse(intakeRefusal{http.StatusBadRequest, "unknown_credential", "no stored credential or preset is named " + safeName(unknown)}, "")
	}
	for _, id := range addIDs {
		if slices.Contains(releaseIDs, id) {
			return refuse(intakeRefusal{http.StatusBadRequest, "bad_request", id + " is in both credentials and release"}, "")
		}
	}
	var toAdd []string
	for _, id := range addIDs {
		if !tok.MayUse(id) {
			toAdd = append(toAdd, id)
		}
	}
	slices.Sort(toAdd)
	slices.Sort(releaseIDs)
	if len(credentials) == 0 && len(releaseIDs) == 0 {
		return refuse(intakeRefusal{http.StatusConflict, "not_used", tok.CanonicalAgentID() + " does not use " + strings.Join(notUsed, ", ") + ". Nothing changed"}, "")
	}
	if len(toAdd) == 0 && len(releaseIDs) == 0 {
		return refuse(intakeRefusal{http.StatusConflict, "has_credential", "this token already has these credentials. If the env file lacks them, run scro setup env"}, "")
	}
	if len(credentials) > 0 && len(toAdd) == 0 {
		return refuse(intakeRefusal{http.StatusBadRequest, "bad_request", "this token already uses those credentials; to only remove credentials, run scro key release"}, "")
	}
	r, created, err := p.cfg.Keys.AskCredentials(toAdd, releaseIDs, sender)
	if err != nil {
		return fail(err)
	}
	status, v := p.asked(r, created)
	v.NotUsed = notUsed
	return answer(status, v)
}

// customAskBody is a custom request's proposal, as scro key request custom
// writes it.
type customAskBody struct {
	Hosts  []string          `json:"hosts"`
	Allow  []allowlist.Rule  `json:"allow,omitempty"`
	Ask    []allowlist.Rule  `json:"ask,omitempty"`
	Deny   []allowlist.Rule  `json:"deny,omitempty"`
	Inject []store.Injection `json:"inject"`
	Label  string            `json:"label"`
}

// askCustom serves a custom request: a key of a service with no preset, whose
// hosts, rules, injections and placeholder names the agent proposes and the
// person reviews. The proposal passes the checks of a custom offer. It needs a
// placeholder name, since the agent uses the key only by its name. A key with
// several values has no single paste, so it goes through scro key add.
func (p *Proxy) askCustom(in customAskBody, env []string, placeholderFormat string, tok store.Token, sender keybox.Sender,
	answer func(int, any) bool, refuse func(intakeRefusal, string) bool, fail func(error) bool) bool {
	bad := func(msg string) bool {
		return refuse(intakeRefusal{http.StatusBadRequest, "bad_request", msg}, "")
	}
	if len(env) == 0 {
		return bad("name at least one placeholder name with --env")
	}
	in.Label = strings.TrimSpace(in.Label)
	if in.Label == "" {
		return bad("give a label of 1 to 100 characters on one line")
	}
	if err := store.ValidateLabel(in.Label); err != nil {
		return bad(err.Error())
	}
	if strings.IndexFunc(in.Label, func(r rune) bool { return unicode.Is(unicode.Cf, r) || breaksLine(r) }) >= 0 {
		return bad("the label holds an invisible character")
	}
	for _, inj := range in.Inject {
		if inj.Scheme == store.SchemeFields {
			return bad("a key with several values cannot be pasted on the vault page: ask the person to run scro key add custom")
		}
		if !isCustomInjectScheme(inj.Scheme) {
			return bad("inject supports bearer, token, key, basic or header only")
		}
	}
	names := slices.Sorted(slices.Values(env))
	wantFormat := store.EffectivePlaceholderFormat(placeholderFormat)
	if err := p.cfg.Keys.CheckCustomOffer(keybox.Offer{Preset: presets.Custom, Hosts: in.Hosts, Allow: in.Allow, Ask: in.Ask, Deny: in.Deny, Inject: in.Inject, Env: names, PlaceholderFormat: wantFormat}); err != nil {
		return bad(err.Error())
	}
	prop := keybox.CustomProposal{Hosts: sortedUnique(in.Hosts), Allow: in.Allow, Ask: in.Ask, Deny: in.Deny, Inject: in.Inject, Label: in.Label}
	creds := p.cfg.Credentials.Credentials()
	tokCreds := presets.TokenCredentials(tok, creds)
	if c, ok := prop.AnsweredBy(tokCreds, names, wantFormat); ok {
		return refuse(intakeRefusal{http.StatusConflict, "has_credential",
			"this token already uses " + c.ID + " (" + strings.Join(c.Env, ", ") + "). If the env file lacks it, run scro setup env"}, "")
	}
	if c, ok := prop.AnsweredBy(tokCreds, names, oppositePlaceholderFormat(wantFormat)); ok {
		return refuse(intakeRefusal{http.StatusConflict, "name_taken",
			"this token already uses " + c.ID + " (" + strings.Join(c.Env, ", ") + ") with " +
				placeholderFormatLabel(oppositePlaceholderFormat(wantFormat)) + " placeholder format, not " +
				placeholderFormatLabel(wantFormat) + "; ask under a separate --env name for a " +
				placeholderFormatLabel(wantFormat) + " key"}, "")
	}
	for _, name := range names {
		if c, ok := presets.NameHolder(tok, creds, name, store.Credential{}); ok {
			if !store.MatchesPlaceholderFormat(c, wantFormat) {
				return refuse(intakeRefusal{http.StatusConflict, "name_taken",
					name + " is held by " + c.ID + " with " + placeholderFormatLabel(store.CredentialPlaceholderFormat(c)) +
						" placeholder format, not " + placeholderFormatLabel(wantFormat) +
						"; ask under a separate --env name for a " + placeholderFormatLabel(wantFormat) + " key"}, "")
			}
			return refuse(intakeRefusal{http.StatusConflict, "name_taken",
				name + " is a placeholder name of " + c.ID + ", which this token uses; ask under a name of its own"}, "")
		}
	}
	r, created, err := p.cfg.Keys.AskCustomWithFormat(prop, names, placeholderFormat, sender)
	if err != nil {
		return fail(err)
	}
	return answer(p.asked(r, created))
}

// breaksLine reports a control character or a Unicode line or paragraph
// separator.
func breaksLine(r rune) bool { return unicode.IsControl(r) || r == '\u2028' || r == '\u2029' }

// maxReasonLen bounds a delete request's reason, in characters.
const maxReasonLen = 200

// askDelete serves a delete request: the agent names a stored credential and
// why it is obsolete, and the person deletes it with a tap or rejects it. The
// credential need not be one the asking token uses.
func (p *Proxy) askDelete(id, reason string, sender keybox.Sender,
	answer func(int, any) bool, refuse func(intakeRefusal, string) bool, fail func(error) bool) bool {
	reason = strings.TrimSpace(reason)
	if reason == "" || !utf8.ValidString(reason) || utf8.RuneCountInString(reason) > maxReasonLen || strings.IndexFunc(reason, breaksLine) >= 0 {
		return refuse(intakeRefusal{http.StatusBadRequest, "bad_request", "give a reason of 1 to 200 characters on one line"}, "")
	}
	c, ok := p.storedCredentialByID(id)
	if !ok {
		if r, deleted := p.cfg.Keys.DeletedFor(sender.TokenID, id); deleted {
			return answer(p.asked(r, false))
		}
		return refuse(intakeRefusal{http.StatusBadRequest, "unknown_credential", "no stored credential is named " + safeName(id)}, "")
	}
	r, created, err := p.cfg.Keys.AskDelete(c.ID, presets.PresetOf(c), reason, sender)
	if err != nil {
		return fail(err)
	}
	return answer(p.asked(r, created))
}

// askNames serves a names request: placeholder names env for the
// credential id, which the asking token must use. The person's tap on Edit
// names decides; it is answered once the credential has exactly env. Names
// the credential has already, a name another credential of the token holds,
// and a credential the token does not use are refused.
func (p *Proxy) askNames(id string, env []string, tok store.Token, sender keybox.Sender,
	answer func(int, any) bool, refuse func(intakeRefusal, string) bool, fail func(error) bool) bool {
	if len(env) == 0 {
		return refuse(intakeRefusal{http.StatusBadRequest, "bad_request", "name at least one placeholder name"}, "")
	}
	if err := presets.CheckEnv(env); err != nil {
		return refuse(intakeRefusal{http.StatusBadRequest, "bad_request", err.Error()}, "")
	}
	creds := p.cfg.Credentials.Credentials()
	i := slices.IndexFunc(presets.TokenCredentials(tok, creds), func(c store.Credential) bool { return c.ID == id })
	if i < 0 {
		return refuse(intakeRefusal{http.StatusNotFound, "unknown_credential", "this token uses no credential with this id; name one it uses, such as the id in a placeholder of the env file"}, "")
	}
	c := presets.TokenCredentials(tok, creds)[i]
	if len(c.Fields) > 0 {
		return refuse(intakeRefusal{http.StatusConflict, "has_fields", "each placeholder name of " + c.ID + " belongs to one of its fields, so they change only when the credential is stored again"}, "")
	}
	if slices.Equal(c.Env, env) {
		return refuse(intakeRefusal{http.StatusConflict, "has_names", "the credential " + c.ID + " already has these placeholder names. If the env file lacks them, run scro setup env"}, "")
	}
	for _, name := range env {
		if holder, ok := presets.NameHolder(tok, creds, name, c); ok {
			return refuse(intakeRefusal{http.StatusConflict, "name_taken",
				name + " is a placeholder name of " + holder.ID + ", which this token uses; ask for a name of its own"}, "")
		}
	}
	r, created, err := p.cfg.Keys.AskNames(c.ID, presets.PresetOf(c), env, sender)
	if err != nil {
		return fail(err)
	}
	return answer(p.asked(r, created))
}

const (
	maxRulesProposalList  = 128
	maxRulesProposalHosts = 16
)

func isCustomInjectScheme(s store.Scheme) bool {
	switch s {
	case store.SchemeBearer, store.SchemeToken, store.SchemeKey, store.SchemeBasic, store.SchemeHeader, store.SchemeFields:
		return true
	}
	return false
}

func dedupeProposalRules(in []allowlist.Rule) []allowlist.Rule {
	out := make([]allowlist.Rule, 0, len(in))
	for _, r := range in {
		if !slices.ContainsFunc(out, func(existing allowlist.Rule) bool { return keybox.SameRule(existing, r) }) {
			out = append(out, allowlist.Rule{Host: r.Host, Methods: slices.Clone(r.Methods), Path: r.Path})
		}
	}
	return out
}

func applyRuleDiff(current, add, remove []allowlist.Rule, removeLabel, credID string) ([]allowlist.Rule, string) {
	out := make([]allowlist.Rule, 0, len(current)+len(add))
	for _, r := range current {
		out = append(out, allowlist.Rule{Host: r.Host, Methods: slices.Clone(r.Methods), Path: r.Path})
	}
	for _, rem := range remove {
		i := slices.IndexFunc(out, func(existing allowlist.Rule) bool { return keybox.SameRule(existing, rem) })
		if i < 0 {
			return nil, removeLabel + " rule " + allowlist.FormatRule(rem) + " is not on " + credID
		}
		out = slices.Delete(out, i, i+1)
	}
	for _, r := range add {
		if !slices.ContainsFunc(out, func(existing allowlist.Rule) bool { return keybox.SameRule(existing, r) }) {
			out = append(out, allowlist.Rule{Host: r.Host, Methods: slices.Clone(r.Methods), Path: r.Path})
		}
	}
	return out, ""
}

// askRules serves a rules proposal request (`scro key rules propose`):
// validates the proposed allow/ask/deny rules, removals, and optional custom
// credential host/injection widening against the stored credential and
// credential.set_rules invariants before opening a request the vault page
// opens prefilled in Edit rules.
func (p *Proxy) askRules(id string, in rulesAskBody, tok store.Token, sender keybox.Sender,
	answer func(int, any) bool, refuse func(intakeRefusal, string) bool, fail func(error) bool) bool {
	bad := func(msg string) bool {
		return refuse(intakeRefusal{http.StatusBadRequest, "bad_request", msg}, "")
	}
	if in.Replace {
		if len(in.RemoveAllow)+len(in.RemoveAsk)+len(in.RemoveDeny) > 0 {
			return bad("--replace replaces all rules and cannot be combined with --remove-allow, --remove-ask or --remove-deny")
		}
		if len(in.Allow) == 0 && len(in.Ask) == 0 {
			return bad("--replace needs at least one --allow or --ask rule")
		}
	} else if len(in.Allow)+len(in.Ask)+len(in.Deny)+len(in.RemoveAllow)+len(in.RemoveAsk)+len(in.RemoveDeny)+len(in.Hosts)+len(in.Inject) == 0 {
		return bad("propose at least one rule, removal, host or injection change")
	}
	for label, list := range map[string][]allowlist.Rule{
		"allow":        in.Allow,
		"ask":          in.Ask,
		"deny":         in.Deny,
		"remove_allow": in.RemoveAllow,
		"remove_ask":   in.RemoveAsk,
		"remove_deny":  in.RemoveDeny,
	} {
		if len(list) > maxRulesProposalList {
			return bad(label + " names at most 128 rules")
		}
		if err := allowlist.ValidateRules(list); err != nil {
			return bad(label + ": " + err.Error())
		}
	}
	if len(in.Hosts) > maxRulesProposalHosts {
		return bad("hosts names at most 16 hosts")
	}
	if len(in.Inject) > maxRulesProposalHosts {
		return bad("inject names at most 16 injections")
	}
	creds := p.cfg.Credentials.Credentials()
	tokCreds := presets.TokenCredentials(tok, creds)
	i := slices.IndexFunc(tokCreds, func(c store.Credential) bool { return c.ID == id })
	if i < 0 {
		return refuse(intakeRefusal{http.StatusNotFound, "unknown_credential", "this token uses no credential with this id; name one it uses, such as the id in a placeholder of the env file"}, "")
	}
	c := tokCreds[i]
	isCustom := c.Gate == "" && presets.PresetOf(c) == presets.Custom
	if !isCustom && (len(in.Hosts) > 0 || len(in.Inject) > 0) {
		return bad("widening hosts or changing injections is supported only for custom credentials")
	}
	requestedHosts := map[string]string{}
	for _, host := range in.Hosts {
		if host != strings.ToLower(host) {
			return bad("host " + safeName(host) + " must be lowercase")
		}
		canon, err := allowlist.CanonicalHost(host)
		if err != nil {
			return bad("host " + safeName(host) + ": " + err.Error())
		}
		requestedHosts[canon] = host
	}
	injectByHost := map[string]store.Injection{}
	for idx, inj := range in.Inject {
		if inj.Host != strings.ToLower(inj.Host) {
			return bad("inject host must be lowercase")
		}
		canon, err := allowlist.CanonicalHost(inj.Host)
		if err != nil {
			return bad("inject host: " + err.Error())
		}
		if !isCustomInjectScheme(inj.Scheme) {
			return bad("inject supports bearer, token, key, basic, header or fields only")
		}
		if _, dup := injectByHost[canon]; dup {
			return bad("inject names host " + safeName(inj.Host) + " more than once")
		}
		injectByHost[canon] = in.Inject[idx]
	}
	existingHosts := map[string]string{}
	for _, r := range slices.Concat(c.Allow, c.Ask) {
		if canon, err := allowlist.CanonicalHost(r.Host); err == nil {
			existingHosts[canon] = r.Host
		}
	}
	for _, inj := range c.Inject {
		if canon, err := allowlist.CanonicalHost(inj.Host); err == nil {
			if _, ok := existingHosts[canon]; !ok {
				existingHosts[canon] = inj.Host
			}
		}
	}
	var nextAllow, nextAsk, nextDeny []allowlist.Rule
	if in.Replace {
		nextAllow = dedupeProposalRules(in.Allow)
		nextAsk = dedupeProposalRules(in.Ask)
		nextDeny = dedupeProposalRules(in.Deny)
	} else {
		var problem string
		if nextAllow, problem = applyRuleDiff(c.Allow, in.Allow, in.RemoveAllow, "remove_allow", c.ID); problem != "" {
			return bad(problem)
		}
		if nextAsk, problem = applyRuleDiff(c.Ask, in.Ask, in.RemoveAsk, "remove_ask", c.ID); problem != "" {
			return bad(problem)
		}
		if nextDeny, problem = applyRuleDiff(c.Deny, in.Deny, in.RemoveDeny, "remove_deny", c.ID); problem != "" {
			return bad(problem)
		}
	}
	if nextDeny == nil {
		nextDeny = []allowlist.Rule{}
	}
	coveredHosts := map[string]string{}
	coveredOrder := make([]string, 0)
	for _, r := range slices.Concat(nextAllow, nextAsk) {
		canon, err := allowlist.CanonicalHost(r.Host)
		if err != nil {
			return bad(err.Error())
		}
		if _, ok := existingHosts[canon]; !ok {
			if _, widened := requestedHosts[canon]; !widened {
				if isCustom {
					return bad("host " + r.Host + " is not on " + c.ID + "; pass --host " + r.Host + " to widen a custom credential to a new host")
				}
				return bad("host " + r.Host + " is not a host of " + c.ID)
			}
		}
		if _, seen := coveredHosts[canon]; !seen {
			if display, ok := requestedHosts[canon]; ok {
				coveredHosts[canon] = display
			} else {
				coveredHosts[canon] = r.Host
			}
			coveredOrder = append(coveredOrder, canon)
		}
	}
	for _, r := range nextDeny {
		canon, err := allowlist.CanonicalHost(r.Host)
		if err != nil {
			return bad(err.Error())
		}
		if _, ok := existingHosts[canon]; !ok {
			if _, widened := requestedHosts[canon]; !widened {
				if isCustom {
					return bad("deny host " + r.Host + " is not on " + c.ID + "; pass --host " + r.Host + " to widen a custom credential to a new host")
				}
				return bad("deny host " + r.Host + " is not a host of " + c.ID)
			}
		}
	}
	for canon, host := range requestedHosts {
		if _, ok := coveredHosts[canon]; !ok {
			return bad("host " + host + " needs at least one --allow or --ask rule")
		}
	}
	for canon, inj := range injectByHost {
		if _, ok := coveredHosts[canon]; !ok {
			return bad("inject host " + inj.Host + " is not named in any allow or ask rule")
		}
	}
	// Build nextInject: start from existing injections, apply explicit
	// custom overrides, drop hosts no longer in allow/ask, and infer the
	// shared custom scheme for new --host entries when unambiguous.
	existingInject := map[string]store.Injection{}
	var shared store.Injection
	sharedOK := len(c.Inject) > 0
	for idx, inj := range c.Inject {
		if canon, err := allowlist.CanonicalHost(inj.Host); err == nil {
			existingInject[canon] = inj
		}
		if !isCustomInjectScheme(inj.Scheme) {
			sharedOK = false
		} else if idx == 0 {
			shared = inj
		} else if !store.SameInjection(inj, shared) {
			sharedOK = false
		}
	}
	nextInject := make([]store.Injection, 0, len(coveredOrder))
	for _, canon := range coveredOrder {
		if inj, ok := injectByHost[canon]; ok {
			nextInject = append(nextInject, inj)
		} else if inj, ok := existingInject[canon]; ok {
			nextInject = append(nextInject, inj)
		} else if sharedOK {
			nextInject = append(nextInject, store.Injection{Host: coveredHosts[canon], Scheme: shared.Scheme, Name: shared.Name, Place: slices.Clone(shared.Place)})
		} else {
			display := coveredHosts[canon]
			return bad("host " + display + " needs --inject (e.g. --inject \"" + display + " bearer\") because " + c.ID + " uses more than one injection scheme")
		}
	}
	if err := p.cfg.Keys.CheckSetRules(c, nextAllow, nextAsk, nextDeny, nextInject); err != nil {
		return bad(err.Error())
	}
	if keybox.RulesEqual(c.Allow, nextAllow) && keybox.RulesEqual(c.Ask, nextAsk) && keybox.RulesEqual(c.Deny, nextDeny) && keybox.InjectionsEqual(c.Inject, nextInject) {
		return refuse(intakeRefusal{http.StatusConflict, "has_rules", "the credential " + c.ID + " already has these rules"}, "")
	}
	var addedHosts []string
	for _, canon := range coveredOrder {
		if _, existed := existingHosts[canon]; !existed {
			addedHosts = append(addedHosts, coveredHosts[canon])
		}
	}
	slices.Sort(addedHosts)
	prop := keybox.RulesProposal{
		Replace:       in.Replace,
		Allow:         nextAllow,
		Ask:           nextAsk,
		Deny:          nextDeny,
		Inject:        nextInject,
		AddedHosts:    addedHosts,
		BaseUpdatedAt: c.UpdatedAt,
		AddAllow:      dedupeProposalRules(in.Allow),
		AddAsk:        dedupeProposalRules(in.Ask),
		AddDeny:       dedupeProposalRules(in.Deny),
		RemoveAllow:   dedupeProposalRules(in.RemoveAllow),
		RemoveAsk:     dedupeProposalRules(in.RemoveAsk),
		RemoveDeny:    dedupeProposalRules(in.RemoveDeny),
	}
	r, created, err := p.cfg.Keys.AskRules(c.ID, presets.PresetOf(c), prop, sender)
	if err != nil {
		return fail(err)
	}
	return answer(p.asked(r, created))
}

// releasedMatchMessage returns the agent-facing refusal message when a
// credential tok released within the last hour would have allowed req, or ""
// for none (docs/design/credential-prompts.md §4.4).
func (p *Proxy) releasedMatchMessage(tok store.Token, req *http.Request, host string, encodedSlash bool) string {
	if p.cfg.Keys == nil {
		return ""
	}
	releases := p.cfg.Keys.ReleasesFor(tok.ID)
	if len(releases) == 0 {
		return ""
	}
	creds := p.cfg.Credentials.Credentials()
	alReq := matchRequest(req, host, encodedSlash)
	for _, rel := range releases {
		if tok.MayUse(rel.CredentialID) {
			continue
		}
		i := slices.IndexFunc(creds, func(c store.Credential) bool { return c.ID == rel.CredentialID })
		if i < 0 {
			continue
		}
		c := creds[i]
		if allowlist.MatchWithAsk(alReq, c.Allow, c.Ask, c.Deny).Allowed {
			route := req.Method + " " + pathOnly(req.RequestURI)
			return "scro: no credential allows " + route + ": " + tok.CanonicalAgentID() + " released " + c.ID + " at " + rel.At.UTC().Format("15:04") + " (scro key release); scro key request " + c.ID + " asks the person to put it back"
		}
	}
	return ""
}

// requestFail is the refusal of a request route's box error, or false.
func requestFail(err error) (intakeRefusal, bool) {
	switch {
	case errors.Is(err, keybox.ErrRequestsFull):
		return keysReqsFull, true
	case errors.Is(err, keybox.ErrNoRequest):
		return keysNoRequest, true
	}
	return intakeRefusal{}, false
}
