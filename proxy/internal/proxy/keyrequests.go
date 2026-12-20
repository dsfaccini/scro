package proxy

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/dsfaccini/scro/proxy/internal/allowlist"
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
	AskNames(id, preset string, env []string, s keybox.Sender) (keybox.Request, bool, error)
	AskCredentials(credentials, release []string, s keybox.Sender) (keybox.Request, bool, error)
	Request(id []byte) (keybox.Request, error)
	RequestFor(id []byte, tokenID string) (keybox.Request, error)
}

var (
	keysReqsFull  = intakeRefusal{http.StatusConflict, "requests_full", "16 requests already wait for the person. Ask again later"}
	keysNoRequest = intakeRefusal{http.StatusNotFound, "not_found", "the request is closed: it was not answered within an hour, the vault locked, or the proxy process restarted. Ask again once the vault is unlocked"}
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

// serveRelease serves POST /v1/credential-releases: removes the named
// credentials (by id or preset) from tok with no passkey tap, while unlocked
// (docs/design/credential-prompts.md §4).
func (p *Proxy) serveRelease(body []byte, tok store.Token, sender keybox.Sender,
	answer func(int, any) bool, refuse func(intakeRefusal, string) bool, fail func(error) bool) bool {
	var in struct {
		Credentials []string `json:"credentials"`
	}
	if err := intake.DecodeStrict(body, &in); err != nil {
		return refuse(keysBadBody, "")
	}
	if len(in.Credentials) == 0 || len(in.Credentials) > 64 {
		return refuse(intakeRefusal{http.StatusBadRequest, "bad_request", "name between 1 and 64 credential ids or presets"}, "")
	}
	creds := p.cfg.Credentials.Credentials()
	ids, notUsedPresets, unknown := resolveReleaseArgs(in.Credentials, tok, creds)
	if unknown != "" {
		return refuse(intakeRefusal{http.StatusBadRequest, "unknown_credential", "no stored credential or preset is named " + safeName(unknown)}, "")
	}
	released, notUsedIDs, remaining, err := p.cfg.Keys.ReleaseCredentials(tok.ID, sender.AgentAddr, ids)
	if err != nil {
		return fail(err)
	}
	notUsed := append([]string{}, notUsedPresets...)
	for _, id := range notUsedIDs {
		if !slices.Contains(notUsed, id) {
			notUsed = append(notUsed, id)
		}
	}
	if remaining == nil {
		remaining = tok.Credentials
	}
	stillEnv := map[string]bool{}
	for _, c := range creds {
		if slices.Contains(remaining, c.ID) {
			for _, name := range c.Env {
				stillEnv[name] = true
			}
		}
	}
	var removedEnv []string
	for _, id := range released {
		if i := slices.IndexFunc(creds, func(c store.Credential) bool { return c.ID == id }); i >= 0 {
			for _, name := range creds[i].Env {
				if !stillEnv[name] && !slices.Contains(removedEnv, name) {
					removedEnv = append(removedEnv, name)
				}
			}
		}
	}
	return answer(http.StatusOK, struct {
		AgentID     string   `json:"agent_id"`
		Released    []string `json:"released"`
		NotUsed     []string `json:"not_used"`
		Credentials []string `json:"credentials"`
		RemovedEnv  []string `json:"removed_env"`
	}{tok.CanonicalAgentID(), nonNil(released), nonNil(notUsed), nonNil(remaining), nonNil(removedEnv)})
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
// a credential the token uses, answered once the credential has them.
func (p *Proxy) serveRequests(path string, body []byte, tok store.Token, sender keybox.Sender,
	answer func(int, any) bool, refuse func(intakeRefusal, string) bool, fail func(error) bool) bool {
	switch path {
	case requestsPath:
		var in struct {
			Preset      string          `json:"preset,omitempty"`
			SecretPage  json.RawMessage `json:"secret_page,omitempty"`
			Env         []string        `json:"env,omitempty"`
			Credential  string          `json:"credential,omitempty"`
			Credentials []string        `json:"credentials,omitempty"`
			Release     []string        `json:"release,omitempty"`
		}
		if err := intake.DecodeStrict(body, &in); err != nil {
			return refuse(keysBadBody, "")
		}
		if len(in.Credentials) > 0 || len(in.Release) > 0 {
			if in.Preset != "" || in.SecretPage != nil || len(in.Env) > 0 || in.Credential != "" {
				return refuse(keysBadBody, "a request by ids names credentials and release, and no preset or env")
			}
			return p.askCredentials(in.Credentials, in.Release, tok, sender, answer, refuse, fail)
		}
		if in.Credential != "" {
			if in.Preset != "" || in.SecretPage != nil {
				return refuse(keysBadBody, "a names request names a credential and placeholder names, and no preset")
			}
			return p.askNames(in.Credential, in.Env, tok, sender, answer, refuse, fail)
		}
		preset, ok := presets.Named(in.Preset)
		if !ok {
			return refuse(noPreset(), "")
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
		if c, ok := presets.RequestAnswer(tok, creds, in.Preset, in.Env); ok {
			second := ""
			if len(in.Env) == 0 {
				second = "; for a second key of " + in.Preset + ", ask with --env and names of its own"
			}
			return refuse(intakeRefusal{http.StatusConflict, "has_credential",
				"this token already uses " + c.ID + " (" + strings.Join(c.Env, ", ") + "). If the env file lacks it, run scro setup env" + second}, "")
		}
		for _, name := range in.Env {
			if c, ok := presets.NameHolder(tok, creds, name, store.Credential{Gate: preset.Gate}); ok {
				return refuse(intakeRefusal{http.StatusConflict, "name_taken",
					name + " is a placeholder name of " + c.ID + ", which this token uses; ask under a name of its own"}, "")
			}
		}
		r, created, err := p.cfg.Keys.Ask(in.Preset, page, in.Env, sender)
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
		if r.IsChange() {
			v := requestResultView{State: "asked", Env: []string{}, ExpiresAt: r.ExpiresAt, AgentID: tok.CanonicalAgentID()}
			var list []string
			decided := false
			if r.State == keybox.Decided {
				decided = true
				list = nonNil(r.DecidedCredentials)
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
		if c, ok := presets.Answer(tok, p.cfg.Credentials.Credentials(), r.Preset, r.Env, r.NamesOf); ok {
			v.State, v.CredentialID, v.Env = "answered", c.ID, nonNil(c.Env)
		}
		return answer(http.StatusOK, v)
	}
}

// askedView is the answer to a request asked: its id, its end, the vault
// page's link that opens it, empty when this proxy process knows no vault
// origin, and the title of the preset it asks a key of, which scro
// request-key prints, empty for a names request.
type askedView struct {
	RequestID   webauthn.Base64URL `json:"request_id"`
	ExpiresAt   time.Time          `json:"expires_at"`
	URL         string             `json:"url"`
	Title       string             `json:"title"`
	Credentials []string           `json:"credentials,omitempty"`
	Release     []string           `json:"release,omitempty"`
}

// asked is the status and answer of request r, 201 when the ask opened it.
func (p *Proxy) asked(r keybox.Request, created bool) (int, askedView) {
	status := http.StatusOK
	if created {
		status = http.StatusCreated
	}
	url := ""
	if p.cfg.VaultOrigin != "" {
		url = p.cfg.VaultOrigin + "/#request=" + base64.RawURLEncoding.EncodeToString(r.ID)
	}
	title := ""
	if r.NamesOf == "" && !r.IsChange() {
		if preset, ok := presets.Named(r.Preset); ok {
			title = preset.Title
		}
	}
	return status, askedView{r.ID, r.ExpiresAt, url, title, r.Credentials, r.Release}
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

// askCredentials serves a request by stored credential ids, with optional
// releases at the same tap (docs/design/credential-prompts.md §5.1).
func (p *Proxy) askCredentials(credentials, release []string, tok store.Token, sender keybox.Sender,
	answer func(int, any) bool, refuse func(intakeRefusal, string) bool, fail func(error) bool) bool {
	if len(credentials) == 0 {
		return refuse(intakeRefusal{http.StatusBadRequest, "bad_request", "a release alone needs no tap: run scro key release"}, "")
	}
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
	releaseIDs, _, unknown := resolveReleaseArgs(release, tok, creds)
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
	if len(toAdd) == 0 && len(releaseIDs) == 0 {
		return refuse(intakeRefusal{http.StatusConflict, "has_credential", "this token already has these credentials. If the env file lacks them, run scro setup env"}, "")
	}
	if len(toAdd) == 0 {
		return refuse(intakeRefusal{http.StatusBadRequest, "bad_request", "this token already uses those credentials; to only remove credentials, run scro key release"}, "")
	}
	r, created, err := p.cfg.Keys.AskCredentials(toAdd, releaseIDs, sender)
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
