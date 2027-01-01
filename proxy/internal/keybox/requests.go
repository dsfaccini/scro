package keybox

import (
	"bytes"
	"errors"
	"io"
	"slices"
	"time"

	"github.com/dsfaccini/scro/proxy/internal/allowlist"
	"github.com/dsfaccini/scro/proxy/internal/store"
)

const (
	// RequestTTL is how long a request lives from its ask.
	RequestTTL = time.Hour
	// ReleaseTTL is how long a credential release is kept in memory for
	// refusal messages (docs/design/credential-prompts.md §4.4).
	ReleaseTTL = time.Hour
	// MaxRequests bounds the requests open at once.
	MaxRequests = 16
)

var (
	ErrNoRequest       = errors.New("no open credential request has this id")
	ErrRequestDecided  = errors.New("this credential request was already decided")
	ErrRequestMismatch = errors.New("this credential does not match the open custom credential request")
	ErrRequestsFull    = errors.New("16 credential requests are open already")
)

// RequestState is a credential request's state: asked until 1 hour since
// the ask, a vault lock or a restart close it. A change-by-ids request moves
// to decided when token.set_credentials naming it commits, and a delete
// request when its credential is deleted. Any request the person can reject
// moves to rejected. A decided or rejected request stays readable until its
// hour ends.
type RequestState uint8

const (
	Asked RequestState = iota
	Decided
	RequestRejected
	RequestClosed
)

func (s RequestState) String() string {
	switch s {
	case Asked:
		return "asked"
	case Decided:
		return "decided"
	case RequestRejected:
		return "rejected"
	default:
		return "closed"
	}
}

// RulesProposal is the rules change a rules request (`scro key rules propose`)
// asks the person to review and sign via `credential.set_rules` on the vault page.
type RulesProposal struct {
	Replace       bool
	Allow         []allowlist.Rule
	Ask           []allowlist.Rule
	Deny          []allowlist.Rule
	Inject        []store.Injection
	AddedHosts    []string
	BaseUpdatedAt time.Time
	AddAllow      []allowlist.Rule
	AddAsk        []allowlist.Rule
	AddDeny       []allowlist.Rule
	RemoveAllow   []allowlist.Rule
	RemoveAsk     []allowlist.Rule
	RemoveDeny    []allowlist.Rule
}

// CustomProposal is the key an agent asks for under the preset custom (scro
// key request custom): the hosts it reaches, its rules, how it is sent and
// the label proposed for it. It holds no secret. Request.Env are its
// placeholder names.
type CustomProposal struct {
	Hosts  []string
	Allow  []allowlist.Rule
	Ask    []allowlist.Rule
	Deny   []allowlist.Rule
	Inject []store.Injection
	Label  string
}

func (p *CustomProposal) copy() *CustomProposal {
	if p == nil {
		return nil
	}
	return &CustomProposal{
		Hosts: slices.Clone(p.Hosts), Allow: cloneRules(p.Allow), Ask: cloneRules(p.Ask), Deny: cloneRules(p.Deny),
		Inject: store.CloneInjections(p.Inject), Label: p.Label,
	}
}

func (p *CustomProposal) equal(q *CustomProposal) bool {
	return p.Label == q.Label && slices.Equal(p.Hosts, q.Hosts) && RulesEqual(p.Allow, q.Allow) && RulesEqual(p.Ask, q.Ask) && RulesEqual(p.Deny, q.Deny) && InjectionsEqual(p.Inject, q.Inject)
}

// AnsweredBy is the first of creds that answers a request for p under names
// env with placeholder format placeholderFormat: it has every name, allows or
// asks on every host of p, and matches the requested placeholder format.
func (p *CustomProposal) AnsweredBy(creds []store.Credential, env []string, placeholderFormat string) (store.Credential, bool) {
	for _, c := range creds {
		if !store.MatchesPlaceholderFormat(c, placeholderFormat) {
			continue
		}
		hosts := map[string]bool{}
		for _, r := range slices.Concat(c.Allow, c.Ask) {
			if h, err := allowlist.CanonicalHost(r.Host); err == nil {
				hosts[h] = true
			}
		}
		covers := !slices.ContainsFunc(p.Hosts, func(host string) bool {
			h, err := allowlist.CanonicalHost(host)
			return err != nil || !hosts[h]
		})
		if covers && !slices.ContainsFunc(env, func(name string) bool { return !slices.Contains(c.Env, name) }) {
			return c, true
		}
	}
	return store.Credential{}, false
}

func cloneRules(in []allowlist.Rule) []allowlist.Rule {
	if len(in) == 0 {
		return nil
	}
	out := make([]allowlist.Rule, len(in))
	for i, r := range in {
		out[i] = allowlist.Rule{Host: r.Host, Methods: slices.Clone(r.Methods), Path: r.Path}
	}
	return out
}

func (p *RulesProposal) copy() *RulesProposal {
	if p == nil {
		return nil
	}
	return &RulesProposal{
		Replace:       p.Replace,
		Allow:         cloneRules(p.Allow),
		Ask:           cloneRules(p.Ask),
		Deny:          cloneRules(p.Deny),
		Inject:        store.CloneInjections(p.Inject),
		AddedHosts:    slices.Clone(p.AddedHosts),
		BaseUpdatedAt: p.BaseUpdatedAt,
		AddAllow:      cloneRules(p.AddAllow),
		AddAsk:        cloneRules(p.AddAsk),
		AddDeny:       cloneRules(p.AddDeny),
		RemoveAllow:   cloneRules(p.RemoveAllow),
		RemoveAsk:     cloneRules(p.RemoveAsk),
		RemoveDeny:    cloneRules(p.RemoveDeny),
	}
}

// SameRule reports whether a and b match the same canonical host, path, and
// method set (ignoring method order).
func SameRule(a, b allowlist.Rule) bool {
	if a.Path != b.Path {
		return false
	}
	ah, errA := allowlist.CanonicalHost(a.Host)
	bh, errB := allowlist.CanonicalHost(b.Host)
	if errA != nil || errB != nil || ah != bh {
		return false
	}
	return slices.Equal(slices.Sorted(slices.Values(a.Methods)), slices.Sorted(slices.Values(b.Methods)))
}

// RulesEqual reports whether a and b hold the same set of rules regardless of order.
func RulesEqual(a, b []allowlist.Rule) bool {
	if len(a) != len(b) {
		return false
	}
	used := make([]bool, len(b))
	for _, ra := range a {
		found := false
		for j, rb := range b {
			if !used[j] && SameRule(ra, rb) {
				used[j] = true
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}

// InjectionsEqual reports whether a and b hold the same injections regardless of order.
func InjectionsEqual(a, b []store.Injection) bool {
	if len(a) != len(b) {
		return false
	}
	used := make([]bool, len(b))
	for _, ia := range a {
		ah, errA := allowlist.CanonicalHost(ia.Host)
		found := false
		for j, ib := range b {
			if used[j] {
				continue
			}
			bh, errB := allowlist.CanonicalHost(ib.Host)
			if errA == nil && errB == nil && ah == bh && store.SameInjection(ia, ib) {
				used[j] = true
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}

// RulesMatch reports whether the given credential rules equal p's target rules.
func (p *RulesProposal) RulesMatch(allow, ask, deny []allowlist.Rule, inject []store.Injection) bool {
	if p == nil {
		return false
	}
	return RulesEqual(p.Allow, allow) && RulesEqual(p.Ask, ask) && RulesEqual(p.Deny, deny) && InjectionsEqual(p.Inject, inject)
}

// Request is one credential request: an agent's ask for a key of a preset,
// a names request for new placeholder names of a credential its token uses,
// a rules request for new allow/ask/deny rules of a credential its token uses,
// a custom request for a key of a service with no preset, a delete request
// for a stored credential, or a change request by stored credential ids to
// add, release or both at one tap (docs/design/credential-prompts.md §4, §5).
type Request struct {
	ID     []byte
	Preset string
	// NamesOf is the credential whose placeholder names a names request asks
	// to change to Env; empty for a request for a key, rules, or by ids.
	NamesOf string
	// RulesOf is the credential whose rules a rules request asks to change
	// to Rules; empty for any other request kind.
	RulesOf string
	// Rules is the proposed rules change when RulesOf is set.
	Rules *RulesProposal
	// DecidedMatched reports whether the committed credential.set_rules matched
	// Rules exactly, set once a rules request moves to Decided.
	DecidedMatched bool
	// Custom is the proposal of a custom request, whose Preset is custom; nil
	// for any other request kind.
	Custom *CustomProposal
	// DeleteOf is the credential a delete request asks to delete, and Reason
	// why, in the agent's words; empty for any other request kind.
	DeleteOf string
	Reason   string
	// Env are the placeholder names the asked key is to take in place of the
	// preset's, sorted and unique (scro request-key --env); empty for
	// the preset's. A token may then ask for a second key of a preset.
	Env []string
	// Credentials and Release are the stored credential ids a change request
	// asks to add to and remove from the asking token, each sorted and unique;
	// empty for a preset, names, or rules request.
	Credentials []string
	Release     []string
	// DecidedCredentials is the asking token's credential list at the commit
	// of token.set_credentials naming this request, set once State == Decided.
	DecidedCredentials []string
	// SecretPage is the preset's secret page built from the latest ask's
	// params (presets.Preset.SecretPageFor); empty when it carried none.
	SecretPage string
	// PlaceholderFormat requests an opt-in placeholder shape ("jwt"); ""
	// keeps the default placeholder shape.
	PlaceholderFormat string
	Sender            Sender
	AskedAt           time.Time
	ExpiresAt         time.Time
	State             RequestState
}

// IsChange reports whether r is a request to change a token's credentials by id.
func (r Request) IsChange() bool {
	return len(r.Credentials) > 0 || len(r.Release) > 0
}

// IsRules reports whether r is a request to change a credential's rules.
func (r Request) IsRules() bool {
	return r.RulesOf != "" && r.Rules != nil
}

// IsDelete reports whether r is a request to delete a stored credential.
func (r Request) IsDelete() bool { return r.DeleteOf != "" }

// IsRelease reports whether r only takes credentials off its token.
func (r Request) IsRelease() bool { return len(r.Credentials) == 0 && len(r.Release) > 0 }

// Rejectable reports whether the person can reject r: the agent that asked
// can tell a rejection from a request that closed.
func (r Request) Rejectable() bool { return r.IsChange() || r.IsDelete() || r.Custom != nil }

// isPreset reports whether r asks for a key of its preset.
func (r Request) isPreset() bool {
	return r.NamesOf == "" && !r.IsChange() && !r.IsRules() && !r.IsDelete() && r.Custom == nil
}

// Release records one credential taken off a token by scro key release, kept
// in memory for ReleaseTTL so a refusal can name it (no secret).
type Release struct {
	TokenID      string
	CredentialID string
	At           time.Time
}

func (b *Box) sweepRequestsLocked(now time.Time, unlocked bool) {
	b.requests = slices.DeleteFunc(b.requests, func(r *Request) bool {
		if unlocked && now.Before(r.ExpiresAt) {
			return false
		}
		r.State = RequestClosed
		return true
	})
}

func (b *Box) closeRequestsLocked() {
	for _, r := range b.requests {
		r.State = RequestClosed
	}
	b.requests = nil
}

// answersLocked is the open request of preset a new offer o answers, nil for
// none, and the offer's proposed agents with that request's asking agent: a
// request with names takes an offer with the same names, and both must share
// the same effective placeholder format.
func (b *Box) answersLocked(o Offer) ([]byte, []string) {
	agents := o.For
	wantFormat := store.EffectivePlaceholderFormat(o.PlaceholderFormat)
	for _, r := range b.requests {
		if r.State == Asked && r.isPreset() && r.Preset == o.Preset &&
			(len(r.Env) == 0 || slices.Equal(r.Env, o.Env)) &&
			store.EffectivePlaceholderFormat(r.PlaceholderFormat) == wantFormat {
			if !slices.Contains(agents, r.Sender.AgentID) {
				agents = append(agents, r.Sender.AgentID)
				slices.Sort(agents)
			}
			return bytes.Clone(r.ID), agents
		}
	}
	return nil, agents
}

// Ask opens a request for preset under names env from sender with
// secretPage, or returns the open one of the same token, preset and names
// with created false and secretPage in place of its own: the latest ask names
// the page. It needs an unlocked vault and fewer than MaxRequests open.
func (b *Box) Ask(preset, secretPage string, env []string, sender Sender) (Request, bool, error) {
	return b.AskWithFormat(preset, secretPage, env, store.PlaceholderFormatDefault, sender)
}

// AskWithFormat is Ask with an explicit opt-in placeholder format ("" or "jwt").
func (b *Box) AskWithFormat(preset, secretPage string, env []string, placeholderFormat string, sender Sender) (Request, bool, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.sweepLocked()
	if !b.o.Unlocked() {
		return Request{}, false, ErrLocked
	}
	for i, r := range b.requests {
		if r.State == Asked && r.Sender.TokenID == sender.TokenID && r.isPreset() && r.Preset == preset && slices.Equal(r.Env, env) {
			if r.PlaceholderFormat == placeholderFormat {
				r.SecretPage = secretPage
				return r.copy(), false, nil
			}
			r.State = RequestClosed
			b.requests = slices.Delete(b.requests, i, i+1)
			break
		}
	}
	return b.openLocked(Request{Preset: preset, Env: slices.Clone(env), SecretPage: secretPage, PlaceholderFormat: placeholderFormat, Sender: sender})
}

// AskNames opens a names request from sender for the credential id under
// names env, of the credential's preset, or returns the open one of the
// same token and credential with created false and env in place of its own:
// the latest ask names the names. It needs an unlocked vault and fewer
// than MaxRequests open.
func (b *Box) AskNames(id, preset string, env []string, sender Sender) (Request, bool, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.sweepLocked()
	if !b.o.Unlocked() {
		return Request{}, false, ErrLocked
	}
	for _, r := range b.requests {
		if r.State == Asked && r.Sender.TokenID == sender.TokenID && r.NamesOf == id {
			r.Env = slices.Clone(env)
			return r.copy(), false, nil
		}
	}
	return b.openLocked(Request{Preset: preset, NamesOf: id, Env: slices.Clone(env), Sender: sender})
}

// AskRules opens a rules request from sender for credential id with proposal
// prop, or updates the open rules request of the same token and credential
// with created false: the latest ask names the proposed rules. It needs an
// unlocked vault and fewer than MaxRequests open.
func (b *Box) AskRules(id, preset string, prop RulesProposal, sender Sender) (Request, bool, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.sweepLocked()
	if !b.o.Unlocked() {
		return Request{}, false, ErrLocked
	}
	for _, r := range b.requests {
		if r.State == Asked && r.Sender.TokenID == sender.TokenID && r.RulesOf == id {
			r.Preset = preset
			r.Rules = prop.copy()
			return r.copy(), false, nil
		}
	}
	return b.openLocked(Request{Preset: preset, RulesOf: id, Rules: prop.copy(), Sender: sender})
}

// DecideRulesRequests marks every open rules request targeting credID as
// decided after credential.set_rules commits, recording whether the committed
// rules match the proposal exactly.
func (b *Box) DecideRulesRequests(credID string, allow, ask, deny []allowlist.Rule, inject []store.Injection) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.sweepLocked()
	for _, r := range b.requests {
		if r.State == Asked && r.IsRules() && r.RulesOf == credID {
			r.State = Decided
			r.DecidedMatched = r.Rules.RulesMatch(allow, ask, deny, inject)
		}
	}
}

// AskCustom opens a custom request from sender for prop under names env. One
// open custom request per token and names: asking again with the same proposal
// returns it, and a different proposal closes it for a new one, so what the
// person reads under an id never changes.
func (b *Box) AskCustom(prop CustomProposal, env []string, sender Sender) (Request, bool, error) {
	return b.AskCustomWithFormat(prop, env, store.PlaceholderFormatDefault, sender)
}

// AskCustomWithFormat is AskCustom with an explicit opt-in placeholder format ("" or "jwt").
func (b *Box) AskCustomWithFormat(prop CustomProposal, env []string, placeholderFormat string, sender Sender) (Request, bool, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.sweepLocked()
	if !b.o.Unlocked() {
		return Request{}, false, ErrLocked
	}
	if r, ok := b.rejectedLocked(func(r *Request) bool {
		return r.Sender.TokenID == sender.TokenID && r.Custom != nil && slices.Equal(r.Env, env) && r.PlaceholderFormat == placeholderFormat && r.Custom.equal(&prop)
	}); ok {
		return r, false, nil
	}
	for i, r := range b.requests {
		if r.State == Asked && r.Sender.TokenID == sender.TokenID && r.Custom != nil && slices.Equal(r.Env, env) {
			if r.PlaceholderFormat == placeholderFormat && r.Custom.equal(&prop) {
				return r.copy(), false, nil
			}
			r.State = RequestClosed
			b.requests = slices.Delete(b.requests, i, i+1)
			break
		}
	}
	return b.openLocked(Request{Preset: "custom", Custom: prop.copy(), Env: slices.Clone(env), PlaceholderFormat: placeholderFormat, Sender: sender})
}

// AskDelete opens a delete request from sender for the stored credential id
// with the agent's reason, or returns the open one of the same token,
// credential and reason with created false. Another reason opens a new
// request in its place.
func (b *Box) AskDelete(id, preset, reason string, sender Sender) (Request, bool, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.sweepLocked()
	if !b.o.Unlocked() {
		return Request{}, false, ErrLocked
	}
	if r, ok := b.rejectedLocked(func(r *Request) bool {
		return r.Sender.TokenID == sender.TokenID && r.DeleteOf == id && r.Reason == reason
	}); ok {
		return r, false, nil
	}
	for i, r := range b.requests {
		if r.State == Asked && r.Sender.TokenID == sender.TokenID && r.DeleteOf == id {
			if r.Reason == reason {
				return r.copy(), false, nil
			}
			r.State = RequestClosed
			b.requests = slices.Delete(b.requests, i, i+1)
			break
		}
	}
	return b.openLocked(Request{Preset: preset, DeleteOf: id, Reason: reason, Sender: sender})
}

// rejectedLocked is the rejected request that same picks, while its hour
// lasts. The same ask again gives it, so an agent that stopped waiting reads
// the answer and the person is not asked twice.
func (b *Box) rejectedLocked(same func(*Request) bool) (Request, bool) {
	for _, r := range b.requests {
		if r.State == RequestRejected && same(r) {
			return r.copy(), true
		}
	}
	return Request{}, false
}

// DeletedFor is the delete request of tokenID for the credential id that ended
// in its deletion, while its hour lasts.
func (b *Box) DeletedFor(tokenID, id string) (Request, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.sweepLocked()
	for _, r := range b.requests {
		if r.State == Decided && r.Sender.TokenID == tokenID && r.DeleteOf == id {
			return r.copy(), true
		}
	}
	return Request{}, false
}

// Matches reports whether cred satisfies the custom credential proposal p:
// no gate or fields, matching placeholder format, matching rule and injection
// sets, and every rule and injection host contained in p.Hosts.
func (p *CustomProposal) Matches(cred store.Credential, wantFormat string) bool {
	if p == nil || cred.Gate != "" || len(cred.Fields) > 0 {
		return false
	}
	if !store.MatchesPlaceholderFormat(cred, wantFormat) {
		return false
	}
	if !RulesEqual(p.Allow, cred.Allow) ||
		!RulesEqual(p.Ask, cred.Ask) ||
		!RulesEqual(p.Deny, cred.Deny) ||
		!InjectionsEqual(p.Inject, cred.Inject) {
		return false
	}
	hosts := make(map[string]bool, len(p.Hosts))
	for _, host := range p.Hosts {
		if h, err := allowlist.CanonicalHost(host); err == nil {
			hosts[h] = true
		}
	}
	for _, r := range slices.Concat(cred.Allow, cred.Ask, cred.Deny) {
		h, err := allowlist.CanonicalHost(r.Host)
		if err != nil || !hosts[h] {
			return false
		}
	}
	for _, inj := range cred.Inject {
		h, err := allowlist.CanonicalHost(inj.Host)
		if err != nil || !hosts[h] {
			return false
		}
	}
	return true
}

// CheckCustomRequest checks that id names an open custom request matching cred.
func (b *Box) CheckCustomRequest(id []byte, cred store.Credential) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.sweepLocked()
	if !b.o.Unlocked() {
		return ErrLocked
	}
	for _, r := range b.requests {
		if sameID(r.ID, id) {
			if r.Custom == nil {
				return ErrNoRequest
			}
			if r.State != Asked {
				return ErrRequestDecided
			}
			if !r.Custom.Matches(cred, r.PlaceholderFormat) {
				return ErrRequestMismatch
			}
			return nil
		}
	}
	return ErrNoRequest
}

// DecideCustomRequest marks the open custom request id as decided after
// credential.add commits, freeing its open slot and stopping later rejection.
func (b *Box) DecideCustomRequest(id []byte) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.sweepLocked()
	for _, r := range b.requests {
		if sameID(r.ID, id) && r.Custom != nil && r.State == Asked {
			r.State = Decided
			return
		}
	}
}

// CheckDeleteRequest checks that id names an open delete request for credID.
func (b *Box) CheckDeleteRequest(id []byte, credID string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.sweepLocked()
	if !b.o.Unlocked() {
		return ErrLocked
	}
	for _, r := range b.requests {
		if sameID(r.ID, id) {
			if !r.IsDelete() || r.DeleteOf != credID {
				return ErrNoRequest
			}
			if r.State != Asked {
				return ErrRequestDecided
			}
			return nil
		}
	}
	return ErrNoRequest
}

// DecideDeleteRequests marks every open delete request for credID decided
// after credential.delete commits.
func (b *Box) DecideDeleteRequests(credID string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.sweepLocked()
	for _, r := range b.requests {
		if r.State == Asked && r.DeleteOf == credID {
			r.State = Decided
		}
	}
}

// RejectRequest marks the open request id rejected: it can change nothing
// any more, and the agent that asked reads that the person said no.
func (b *Box) RejectRequest(id []byte) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.sweepLocked()
	for _, r := range b.requests {
		if sameID(r.ID, id) && r.Rejectable() {
			if r.State != Asked {
				return ErrRequestDecided
			}
			r.State = RequestRejected
			return nil
		}
	}
	return ErrNoRequest
}

// AskCredentials opens a change request from sender for stored credentials to
// add and release at one tap (docs/design/credential-prompts.md §5.1). One open
// change request per token: asking again with the same sets returns it; with
// different sets replaces it with a new request.
func (b *Box) AskCredentials(credentials, release []string, sender Sender) (Request, bool, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.sweepLocked()
	if !b.o.Unlocked() {
		return Request{}, false, ErrLocked
	}
	if r, ok := b.rejectedLocked(func(r *Request) bool {
		return r.Sender.TokenID == sender.TokenID && r.IsChange() && slices.Equal(r.Credentials, credentials) && slices.Equal(r.Release, release)
	}); ok {
		return r, false, nil
	}
	for i, r := range b.requests {
		if r.State == Asked && r.Sender.TokenID == sender.TokenID && r.IsChange() {
			if slices.Equal(r.Credentials, credentials) && slices.Equal(r.Release, release) {
				return r.copy(), false, nil
			}
			r.State = RequestClosed
			b.requests = slices.Delete(b.requests, i, i+1)
			break
		}
	}
	return b.openLocked(Request{Credentials: slices.Clone(credentials), Release: slices.Clone(release), Sender: sender})
}

// CheckRequest checks that id names an open, undecided change request for tokenID.
func (b *Box) CheckRequest(id []byte, tokenID string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.sweepLocked()
	if !b.o.Unlocked() {
		return ErrLocked
	}
	for _, r := range b.requests {
		if sameID(r.ID, id) {
			if !r.IsChange() || r.Sender.TokenID != tokenID {
				return ErrNoRequest
			}
			if r.State != Asked {
				return ErrRequestDecided
			}
			return nil
		}
	}
	return ErrNoRequest
}

// DecideRequest marks the open change request id for tokenID as decided with
// the token's committed credential list, keeping it readable until its hour
// ends, and records each credential it released for ReleasesFor.
func (b *Box) DecideRequest(id []byte, tokenID string, credentials []string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.sweepLocked()
	if !b.o.Unlocked() {
		return ErrLocked
	}
	for _, r := range b.requests {
		if sameID(r.ID, id) {
			if !r.IsChange() || r.Sender.TokenID != tokenID {
				return ErrNoRequest
			}
			if r.State != Asked {
				return ErrRequestDecided
			}
			r.State = Decided
			r.DecidedCredentials = slices.Clone(credentials)
			b.recordReleasesLocked(tokenID, slices.DeleteFunc(slices.Clone(r.Release), func(id string) bool { return slices.Contains(credentials, id) }))
			return nil
		}
	}
	return ErrNoRequest
}

// openLocked opens r with a new id, now as its ask and an hour to live.
func (b *Box) openLocked(r Request) (Request, bool, error) {
	open := 0
	for _, existing := range b.requests {
		if existing.State == Asked {
			open++
		}
	}
	if open >= MaxRequests {
		return Request{}, false, ErrRequestsFull
	}
	r.ID = make([]byte, IDSize)
	if _, err := io.ReadFull(b.o.Rand, r.ID); err != nil {
		return Request{}, false, err
	}
	r.AskedAt = b.o.Now().Round(0)
	r.ExpiresAt, r.State = r.AskedAt.Add(RequestTTL), Asked
	b.requests = append(b.requests, &r)
	return r.copy(), true, nil
}

// copy is r with its slices its own.
func (r *Request) copy() Request {
	c := *r
	c.ID = bytes.Clone(r.ID)
	c.Rules = r.Rules.copy()
	c.Custom = r.Custom.copy()
	c.Env = slices.Clone(r.Env)
	c.Credentials = slices.Clone(r.Credentials)
	c.Release = slices.Clone(r.Release)
	c.DecidedCredentials = slices.Clone(r.DecidedCredentials)
	return c
}

// Requests returns the open, undecided requests, in ask order.
func (b *Box) Requests() []Request {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.sweepLocked()
	out := make([]Request, 0, len(b.requests))
	for _, r := range b.requests {
		if r.State == Asked {
			out = append(out, r.copy())
		}
	}
	return out
}

func (b *Box) sweepReleasesLocked(now time.Time) {
	b.releases = slices.DeleteFunc(b.releases, func(r Release) bool {
		return !now.Before(r.At.Add(ReleaseTTL))
	})
}

// recordReleasesLocked remembers that tokenID released ids now, for ReleaseTTL,
// replacing any earlier record of the same token and credential.
func (b *Box) recordReleasesLocked(tokenID string, ids []string) {
	if len(ids) == 0 {
		return
	}
	now := b.o.Now().Round(0)
	b.sweepReleasesLocked(now)
	b.releases = slices.DeleteFunc(b.releases, func(r Release) bool {
		return r.TokenID == tokenID && slices.Contains(ids, r.CredentialID)
	})
	for _, id := range ids {
		b.releases = append(b.releases, Release{TokenID: tokenID, CredentialID: id, At: now})
	}
}

// ReleasesFor returns the non-expired credential releases of tokenID, most
// recent first.
func (b *Box) ReleasesFor(tokenID string) []Release {
	b.mu.Lock()
	defer b.mu.Unlock()
	now := b.o.Now().Round(0)
	b.sweepReleasesLocked(now)
	var out []Release
	for i := len(b.releases) - 1; i >= 0; i-- {
		if b.releases[i].TokenID == tokenID {
			out = append(out, b.releases[i])
		}
	}
	return out
}

// Request returns the open request id names.
func (b *Box) Request(id []byte) (Request, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.sweepLocked()
	for _, r := range b.requests {
		if sameID(r.ID, id) {
			return r.copy(), nil
		}
	}
	return Request{}, ErrNoRequest
}

// RequestFor returns the open request id names for the token that asked it:
// another token gets ErrNoRequest, as for a request that never was.
func (b *Box) RequestFor(id []byte, tokenID string) (Request, error) {
	r, err := b.Request(id)
	if err != nil || r.Sender.TokenID != tokenID {
		return Request{}, ErrNoRequest
	}
	return r, nil
}
