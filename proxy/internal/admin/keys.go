package admin

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/http"
	"slices"
	"time"

	"github.com/dsfaccini/scro/proxy/internal/allowlist"
	"github.com/dsfaccini/scro/proxy/internal/audit"
	"github.com/dsfaccini/scro/proxy/internal/azure"
	"github.com/dsfaccini/scro/proxy/internal/gcp"
	"github.com/dsfaccini/scro/proxy/internal/keybox"
	"github.com/dsfaccini/scro/proxy/internal/keycheck"
	"github.com/dsfaccini/scro/proxy/internal/mcp"
	"github.com/dsfaccini/scro/proxy/internal/presets"
	"github.com/dsfaccini/scro/proxy/internal/store"
	"github.com/dsfaccini/scro/proxy/internal/vault"
	"github.com/dsfaccini/scro/proxy/internal/webauthn"
)

// KeyBox holds the credential offers and requests the agent host takes
// (docs/design/key-onboarding.md §4.3, §4.4); *keybox.Box implements it.
type KeyBox interface {
	Offers() []keybox.Offer
	Offer(id []byte) (keybox.Offer, error)
	Store(id []byte, r keybox.StoredResult) error
	SetChecks(id []byte, checks []keybox.CheckState) error
	StoreBatch(id []byte, results []keybox.StoredResult) error
	Reject(id []byte) error
	KeyRequests
	Close()
}

// KeyChecker verifies a candidate key against its service before the store
// tap; *keycheck.Checker implements it.
type KeyChecker interface {
	Check(ctx context.Context, in keycheck.Input) keycheck.Result
}

func keysOff() error {
	return &apiError{http.StatusNotFound, "keys_off", "this proxy process takes no credential offers or requests: scro key add and scro key request reach them only through the agent host (SCRO_PROXY_AGENT_HOST)"}
}

func noCredentialOffer() error {
	return &apiError{http.StatusNotFound, "not_found", "this key no longer waits: it was stored, it was not stored within 10 minutes, the vault locked, or the proxy process restarted"}
}

// closeKeys closes every offer and request, at a lock and at an unlock: they
// live in the one window they were made in.
func (h *Handler) closeKeys() {
	if h.o.Keys != nil {
		h.o.Keys.Close()
	}
}

// credentialAddAction stores a new credential from a secret sealed to the
// seal key and adds it to the tokens it names, with one assertion (C219,
// docs/formats.md, "Seal key").
type credentialAddAction struct {
	kindField
	addFields
	// Offer is the credential offer whose sealed secret this stores; absent
	// when the vault page sealed it and the request carries it.
	Offer webauthn.Base64URL `json:"offer,omitempty"`
	// MCPOAuth binds a SchemeMCPOAuth credential to its immutable enrollment target.
	MCPOAuth *store.MCPOAuth `json:"mcp_oauth,omitempty"`
	// SSH names the public half of an SSH key, which the sealed secret must
	// match; absent for any other key.
	SSH *sshKeyMember `json:"ssh,omitempty"`
}

// addFields are the members credential.add and each credential.add_many item
// share: the whole of one new credential and the tokens that gain it.
type addFields struct {
	ID string `json:"id"`
	// SealedSHA256 is SHA-256(enc ‖ ciphertext) of the sealed secret, hex.
	SealedSHA256 string            `json:"sealed_sha256"`
	Allow        []allowlist.Rule  `json:"allow"`
	Ask          []allowlist.Rule  `json:"ask,omitempty"`
	Deny         []allowlist.Rule  `json:"deny"`
	Inject       []store.Injection `json:"inject"`
	Gate         string            `json:"gate"`
	Group        string            `json:"group"`
	Env          []string          `json:"env"`
	Placeholder  string            `json:"placeholder,omitempty"`
	Folder       string            `json:"folder,omitempty"`
	Label        string            `json:"label,omitempty"`
	Fields       []store.Field     `json:"fields,omitempty"`
	// Tokens are the stored tokens that gain the credential, sorted, unique;
	// absent for none.
	Tokens []string `json:"tokens,omitempty"`
}

// fields are the members a credential.put of a new credential shares, so
// they are checked by the same rules.
func (a addFields) fields() credentialFields {
	return credentialFields{ID: a.ID, CiphertextSHA256: a.SealedSHA256, Allow: a.Allow, Ask: a.Ask, Deny: a.Deny, Inject: a.Inject,
		Gate: a.Gate, Group: a.Group, Env: a.Env, Placeholder: a.Placeholder, Folder: a.Folder, Fields: a.Fields}
}

func (a *credentialAddAction) fields() credentialFields {
	f := a.addFields.fields()
	f.MCPOAuth = a.MCPOAuth
	if a.SSH != nil {
		// check refuses a member meta does not take.
		f.SSH, _ = a.SSH.meta()
	}
	return f
}

func (a *credentialAddAction) check(limits) error {
	if a.SSH != nil {
		if _, err := a.SSH.meta(); err != nil {
			return err
		}
	}
	if err := a.addFields.check(a.fields()); err != nil {
		return err
	}
	if len(a.Offer) > 0 && len(a.Offer) != keybox.IDSize {
		return errors.New("offer must be a 16-byte credential offer id")
	}
	return nil
}

// check validates what credential.add and a credential.add_many item share;
// f is a's fields with what the action adds to them.
func (a addFields) check(f credentialFields) error {
	if !sha256HexPattern.MatchString(a.SealedSHA256) {
		return errors.New("sealed_sha256 must be 64 lowercase hex digits")
	}
	if err := f.check(); err != nil {
		return err
	}
	if err := store.ValidateLabel(a.Label); err != nil {
		return err
	}
	return checkTokenIDs(a.Tokens)
}

func checkTokenIDs(ids []string) error {
	for i, id := range ids {
		if !tokenIDPattern.MatchString(id) {
			return errors.New("tokens holds an invalid token id")
		}
		if i > 0 && ids[i-1] >= id {
			return errors.New("tokens must be sorted and unique")
		}
	}
	return nil
}

// credentialReplaceAction replaces a stored credential's secret in place from
// a secret sealed to the seal key (an offer from scro key replace, or the
// vault page), keeping its id, rules, injections, gate, group, placeholder
// names, label, folder and every token and policy that names it.
type credentialReplaceAction struct {
	kindField
	ID           string             `json:"id"`
	SealedSHA256 string             `json:"sealed_sha256"`
	Offer        webauthn.Base64URL `json:"offer,omitempty"`
}

func (a *credentialReplaceAction) check(limits) error {
	if !credentialIDPattern.MatchString(a.ID) {
		return errors.New("id must be 1 to 64 of a-z, 0-9, '.', '_', '-', starting with a letter or digit")
	}
	if !sha256HexPattern.MatchString(a.SealedSHA256) {
		return errors.New("sealed_sha256 must be 64 lowercase hex digits")
	}
	if len(a.Offer) > 0 && len(a.Offer) != keybox.IDSize {
		return errors.New("offer must be a 16-byte credential offer id")
	}
	return nil
}

// OfferOverlap reports a placeholder-name clash when an offer would be added
// to one of the named agents.
type OfferOverlap struct {
	Code         string
	CredentialID string
	AgentID      string
	EnvName      string
	Message      string
}

// CheckOfferOverlap checks whether adding a credential of preset (with
// optional custom env) to any stored token whose agent id is in forAgents
// would clash on a placeholder name.
func (h *Handler) CheckOfferOverlap(preset string, env, forAgents []string) *OfferOverlap {
	if len(forAgents) == 0 {
		return nil
	}
	st := h.o.Store.Snapshot()
	byID := map[string]store.Credential{}
	for _, c := range st.Credentials {
		byID[c.ID] = c
	}
	var candGate string
	candEnv := env
	if p, ok := presets.Named(preset); ok {
		candGate = p.Gate
		if len(candEnv) == 0 {
			candEnv = p.Env
		}
	}
	cand := store.Credential{ID: "new", Gate: candGate, Env: candEnv}
	for _, tok := range st.Tokens {
		agent := tok.CanonicalAgentID()
		if !slices.Contains(forAgents, agent) {
			continue
		}
		for _, name := range candEnv {
			for _, id := range tok.Credentials {
				c, ok := byID[id]
				if !ok || !slices.Contains(c.Env, name) {
					continue
				}
				if presets.GatePicks(c, cand) {
					continue
				}
				return &OfferOverlap{
					Code:         "name_taken",
					CredentialID: c.ID,
					AgentID:      agent,
					EnvName:      name,
					Message:      fmt.Sprintf("%s is already a placeholder name of %s on the machine token %s", name, c.ID, agent),
				}
			}
		}
	}
	return nil
}

// maxCustomHosts bounds the hosts a Custom offer names.
const maxCustomHosts = 16

// CheckCustomOffer checks a Custom offer (presets.Custom, C297) by the
// credential form's rules, so the agent host refuses one before the phone
// hears of it: one to 16 hosts, none of a preset with a gate or of the sigv4
// host table, each named by an allow rule; allow and deny rules and
// injections on those hosts only, every allow host with one injection; and
// placeholder names by D150 and C204. An SSH key's offer names none of these:
// CheckSSHOffer checks it. credential.add checks the same at the
// challenge and again at the action.
func CheckCustomOffer(o keybox.Offer) error {
	if o.Preset == keybox.SSHPreset && o.SSH != nil {
		return CheckSSHOffer(*o.SSH)
	}
	if len(o.Hosts) == 0 || len(o.Hosts) > maxCustomHosts {
		return errors.New("a custom offer names 1 to 16 hosts")
	}
	hosts := map[string]bool{}
	for _, host := range o.Hosts {
		h, err := allowlist.CanonicalHost(host)
		if err != nil || host != toLowerASCII(host) {
			return fmt.Errorf("host %q is not a lowercase host name, with a port or without", host)
		}
		if gate, where := presetGates.gateOf(h); gate != "" {
			return fmt.Errorf("host %s is %s: store its key from that preset", host, where)
		}
		if presets.OverlapsReleaseAssetsHost(host) {
			return fmt.Errorf("host %s overlaps %s, which scro puts in NO_PROXY for direct public GitHub release downloads; credentials cannot target it or its subdomains", host, presets.ReleaseAssetsHost)
		}
		hosts[h] = true
	}
	named := map[string]bool{}
	outside := func(host string) bool {
		h, err := allowlist.CanonicalHost(host)
		named[h] = true
		return err != nil || !hosts[h]
	}
	for _, r := range o.Allow {
		if outside(r.Host) {
			return fmt.Errorf("allow: the rule on %s names a host the offer does not name with --host", r.Host)
		}
	}
	for _, r := range o.Ask {
		if outside(r.Host) {
			return fmt.Errorf("ask: the rule on %s names a host the offer does not name with --host", r.Host)
		}
	}
	for h := range hosts {
		if !named[h] {
			return fmt.Errorf("host %s has no allow or ask rule", h)
		}
	}
	for _, r := range o.Deny {
		if outside(r.Host) {
			return fmt.Errorf("deny: the rule on %s names a host the offer does not name with --host", r.Host)
		}
	}
	for _, in := range o.Inject {
		if outside(in.Host) {
			return fmt.Errorf("inject: %s is not a host the offer names with --host", in.Host)
		}
	}
	deny := o.Deny
	if deny == nil {
		deny = []allowlist.Rule{}
	}
	gate := ""
	if o.Preset == mcp.Gate {
		gate = mcp.Gate
	}
	if err := checkRules(o.Allow, o.Ask, deny, o.Inject, gate); err != nil {
		return err
	}
	env := o.Env
	if env == nil {
		env = []string{}
	}
	if err := store.ValidateFields(store.Credential{Gate: gate, Inject: o.Inject, Env: env, Fields: o.Fields}); err != nil {
		return err
	}
	if err := store.ValidatePlacementBounds(store.Credential{Gate: gate, Inject: o.Inject, Env: env, Fields: o.Fields}); err != nil {
		return err
	}
	if err := presets.CheckPlaceholderFormatEligibility(o.PlaceholderFormat, gate, o.Allow, o.Ask, deny, o.Inject, o.Fields); err != nil {
		return err
	}
	return checkEnv(env)
}

// CheckSetRules checks a proposed credential.set_rules change for stored
// credential c by the same rules credential.set_rules enforces at challenge
// time, plus the custom-credential host cap and gated-host check.
func CheckSetRules(c store.Credential, allow, ask, deny []allowlist.Rule, inject []store.Injection) error {
	if c.Gate == "" && presets.PresetOf(c) == presets.Custom {
		hosts := map[string]bool{}
		for _, r := range slices.Concat(allow, ask) {
			h, err := allowlist.CanonicalHost(r.Host)
			if err != nil {
				return err
			}
			if gate, where := presetGates.gateOf(h); gate != "" {
				return fmt.Errorf("host %s is %s: store its key from that preset", r.Host, where)
			}
			if presets.OverlapsReleaseAssetsHost(r.Host) {
				return fmt.Errorf("host %s overlaps %s, which scro puts in NO_PROXY for direct public GitHub release downloads; credentials cannot target it or its subdomains", r.Host, presets.ReleaseAssetsHost)
			}
			hosts[h] = true
		}
		if len(hosts) > maxCustomHosts {
			return fmt.Errorf("a custom credential names at most %d hosts", maxCustomHosts)
		}
	}
	c.Inject = inject
	if err := store.ValidateFields(c); err != nil {
		return err
	}
	if err := store.ValidatePlacementBounds(c); err != nil {
		return err
	}
	if err := presets.CheckPlaceholderFormatEligibility(store.CredentialPlaceholderFormat(c), c.Gate, allow, ask, deny, inject, c.Fields); err != nil {
		return err
	}
	return checkRules(allow, ask, deny, inject, c.Gate)
}

// sealedSecret is credential.add's request member when the action names no
// offer: the secret the vault page sealed to the seal key.
type sealedSecret struct {
	Enc        webauthn.Base64URL `json:"enc"`
	Ciphertext webauthn.Base64URL `json:"ciphertext"`
}

// checkAdd checks credential.add against the state, at the challenge and
// again at the action: the id is new and was never stored (C149); each
// token is stored, and none with SCRO_PROXY_TOKEN_SET_CREDENTIALS=off
// (D135); the group invariant and placeholders hold over the result (D106);
// each token gets no placeholder name another of its credentials holds
// (checkNamesOnce);
// a named offer waits, holds the action's sealed secret, and every host the
// action names is a host of the offer's preset, so a key sent for one
// service is only ever attached on its hosts. It returns the offer.
func (h *Handler) checkAdd(st store.State, a *credentialAddAction) (keybox.Offer, error) {
	if a.SSH != nil && h.sshKeyOffers == nil {
		return keybox.Offer{}, sshBrokerOff()
	}
	if err := h.checkNewCredentials(st, []addFields{a.addFields}, []store.Credential{a.fields().credential()}); err != nil {
		return keybox.Offer{}, err
	}
	if len(a.Offer) == 0 {
		return keybox.Offer{}, nil
	}
	if h.o.Keys == nil {
		return keybox.Offer{}, keysOff()
	}
	o, err := h.o.Keys.Offer(a.Offer)
	if err != nil || o.State != keybox.Waiting || o.Batch != nil {
		return keybox.Offer{}, noCredentialOffer()
	}
	if hex.EncodeToString(o.SealedSHA256[:]) != a.SealedSHA256 {
		return keybox.Offer{}, badRequest("sealed_sha256 is not the offer's sealed key")
	}
	if err := checkOfferReach(o, a.addFields); err != nil {
		return keybox.Offer{}, err
	}
	if (o.SSH != nil) != (a.SSH != nil) || o.SSH != nil && !sameSSHOffer(*o.SSH, *a.SSH) {
		return keybox.Offer{}, badRequest("the action's SSH key is not the offer's")
	}
	if !store.MatchesPlaceholderFormat(a.fields().credential(), o.PlaceholderFormat) {
		return keybox.Offer{}, badRequest("the action placeholder format does not match the offer's placeholder_format")
	}
	if o.MCPOAuth != nil {
		if a.MCPOAuth == nil ||
			a.MCPOAuth.ResourceOrigin != o.MCPOAuth.ResourceOrigin ||
			a.MCPOAuth.TokenEndpoint != o.MCPOAuth.TokenEndpoint ||
			a.MCPOAuth.ClientID != o.MCPOAuth.ClientID ||
			!slices.Equal(a.MCPOAuth.Scopes, o.MCPOAuth.Scopes) {
			return keybox.Offer{}, badRequest("mcp_oauth binding must match the credential offer")
		}
	}
	return o, nil
}

// checkNewCredentials checks the new credentials of one action against the
// state together: items are its members and creds their records, in order.
func (h *Handler) checkNewCredentials(st store.State, items []addFields, creds []store.Credential) error {
	ids := make([]string, len(items))
	for i, a := range items {
		if len(a.Tokens) > 0 && h.o.TokenSetCredentialsOff {
			return &apiError{http.StatusForbidden, "action_off", "token.set_credentials is off on this proxy process (SCRO_PROXY_TOKEN_SET_CREDENTIALS=off), and so is credential.add with tokens; store the credential without tokens and mint a token for it"}
		}
		if err := checkReplaces(st, a.ID, false); err != nil {
			return err
		}
		for _, id := range a.Tokens {
			if !slices.ContainsFunc(st.Tokens, func(t store.Token) bool { return t.ID == id }) {
				return badRequest("tokens names a token that is not stored")
			}
		}
		ids[i] = a.ID
	}
	next := putCredentials(st.Credentials, creds...)
	if err := checkStored(next); err != nil {
		return err
	}
	return checkNamesOnce(gainingTokens(st, items), next, ids...)
}

// gainingTokens are the stored tokens that gain a credential of items, each
// with the ids it gains appended in the order of items.
func gainingTokens(st store.State, items []addFields) []store.Token {
	var gaining []store.Token
	for _, tok := range st.Tokens {
		had := len(tok.Credentials)
		tok.Credentials = slices.Clone(tok.Credentials)
		for _, a := range items {
			if slices.Contains(a.Tokens, tok.ID) && !slices.Contains(tok.Credentials, a.ID) {
				tok.Credentials = append(tok.Credentials, a.ID)
			}
		}
		if len(tok.Credentials) > had {
			gaining = append(gaining, tok)
		}
	}
	return gaining
}

// checkOfferReach refuses an action that names a host its offer o does not
// reach, or another gate than the one o asks for: a key sent for one service
// is only ever attached on its hosts.
func checkOfferReach(o keybox.Offer, a addFields) error {
	var hosts []string
	if o.Preset == presets.Custom || o.Preset == mcp.Gate {
		for _, host := range o.Hosts {
			if h, err := allowlist.CanonicalHost(host); err == nil {
				hosts = append(hosts, h)
			}
		}
	} else if o.SSH != nil {
		// An SSH key reaches no HTTP host: hosts stays empty.
	} else if p, ok := presets.Named(o.Preset); ok {
		hosts = p.ForRegions(o.Regions).Hosts()
	} else {
		return noCredentialOffer()
	}
	named := func(host string) bool {
		h, err := allowlist.CanonicalHost(host)
		return err == nil && slices.Contains(hosts, h)
	}
	for _, r := range slices.Concat(a.Allow, a.Ask, a.Deny) {
		if !named(r.Host) {
			return badRequest(outsideOffer(o))
		}
	}
	for _, in := range a.Inject {
		if !named(in.Host) {
			return badRequest(outsideOffer(o))
		}
	}
	if o.Gate != "" && a.Gate != o.Gate {
		return badRequest(fmt.Sprintf("the action gate %q does not match the offer's gate %q", a.Gate, o.Gate))
	}
	return nil
}

// outsideOffer is the refusal of an action that names a host its offer does not reach.
func outsideOffer(o keybox.Offer) string {
	if o.Preset == presets.Custom {
		return "the action names a host the custom offer does not name"
	}
	return "the action names a host that is not a host of the offer's preset, " + o.Preset
}

type addResponse struct {
	ID          string         `json:"id"`
	Tokens      []addedToToken `json:"tokens"`
	RedirectURL string         `json:"redirect_url,omitempty"`
}

type addedToToken struct {
	ID      string `json:"id"`
	AgentID string `json:"agent_id"`
}

func addedTokens(toks []store.Token) []addedToToken {
	out := []addedToToken{}
	for _, tok := range toks {
		out = append(out, addedToToken{tok.ID, tok.CanonicalAgentID()})
	}
	return out
}

// credentialAdd opens the sealed secret with the seal key, checks it as the
// intake checks a value, and for a sigv4 credential as an AWS key pair, seals
// it under the vault key for the new id, and stores it with one commit: the
// credential, and each named token's credential list with it appended. One
// vault audit record holds the action and the ciphertext_sha256 stored. An
// offer it names moves to stored, so scro add-key reads the result.
func (h *Handler) credentialAdd(a parsedAction, body *credentialAddAction, req *actionRequest, signer store.Passkey) (any, error) {
	if err := h.requireUnlocked(); err != nil {
		return nil, err
	}
	st := h.o.Store.Snapshot()
	offer, err := h.checkAdd(st, body)
	if err != nil {
		return nil, err
	}
	if err := h.checkCustomRequest(req.Request, body.fields().credential(), offer); err != nil {
		return nil, err
	}
	enc, ciphertext, info := offer.Enc, offer.Ciphertext, vault.OfferInfo(offer.ID, offer.Preset)
	if len(body.Offer) == 0 {
		enc, ciphertext, info = req.Sealed.Enc, req.Sealed.Ciphertext, vault.AddInfo(body.ID)
	}
	cred, ciphertextSHA256, err := h.openNewCredential(body.fields(), body.Label, offer, sealedFor{info, enc, ciphertext}, time.Now().Add(hintReadTimeout))
	if err != nil {
		return nil, err
	}
	toks := gainingTokens(st, []addFields{body.addFields})
	if err := h.sealTokens(toks); err != nil {
		return nil, err
	}
	if err := h.recordEntry(a, signer.CredentialID, req, audit.Entry{CiphertextSHA256: ciphertextSHA256}); err != nil {
		return nil, err
	}
	err = h.commit(func(st *store.State) error {
		setSignCount(st, signer)
		return commitNewCredentials(st, []store.Credential{cred}, toks)
	})
	if err != nil {
		return nil, err
	}
	resp := addResponse{ID: cred.ID, Tokens: addedTokens(toks)}
	var agents []string
	for _, tok := range toks {
		agents = append(agents, tok.CanonicalAgentID())
	}
	if len(body.Offer) > 0 {
		if err := h.o.Keys.Store(body.Offer, keybox.StoredResult{CredentialID: cred.ID, Agents: agents, Env: cred.Env}); err != nil {
			h.o.Logger.Warn("credential stored, but its offer closed before the store; scro key add reads no result", "err", err)
		}
		if offer.MCPOAuth != nil && h.o.OnMCPOAuthStored != nil {
			redirectURL, err := h.o.OnMCPOAuthStored(body.Offer, cred.ID, cred.Stamp())
			if err != nil {
				h.o.Logger.Warn("mcp_oauth credential stored, but oauth session seed failed", "err", err)
			} else {
				resp.RedirectURL = redirectURL
			}
		}
	}
	if len(req.Request) > 0 && h.o.Keys != nil {
		h.o.Keys.DecideCustomRequest(req.Request)
	}
	return resp, nil
}

// sealedFor is a secret sealed to the seal key, with the HPKE info it opens for.
type sealedFor struct{ info, enc, ciphertext []byte }

// openNewCredential opens in with the seal key, checks it as the intake
// checks a value and as the root offer names, and seals it under the vault
// key for f's id: the sealed record of a new credential and its stored
// ciphertext's SHA-256, hex. It stores nothing.
func (h *Handler) openNewCredential(f credentialFields, label string, offer keybox.Offer, in sealedFor, readBy time.Time) (store.Credential, string, error) {
	fail := func(err error) (store.Credential, string, error) { return store.Credential{}, "", err }
	if sum := vault.SealedSHA256(in.enc, in.ciphertext); hex.EncodeToString(sum[:]) != f.CiphertextSHA256 {
		return fail(badRequest("the sealed secret does not match sealed_sha256"))
	}
	var secretErr error
	check, want := secretCheck(f.credential(), &secretErr)
	if rootCheck, named := offerRootCheck(offer, &secretErr); rootCheck != nil {
		check, want = rootCheck, named
	}
	stored, err := h.o.Vault.Reseal(in.info, in.enc, in.ciphertext, f.ID, check)
	switch {
	case errors.Is(err, vault.ErrLocked):
		return fail(conflict("vault_locked", "this action needs an unlocked vault"))
	case errors.Is(err, vault.ErrSealed):
		return fail(badRequest("the sealed secret does not open with the seal key for this credential, or opens to a secret outside 1 byte to 8 KiB or with U+0000"))
	case secretErr != nil:
		return fail(badRequest("the sealed secret is not " + want + ": " + secretErr.Error()))
	case err != nil:
		return fail(err)
	}
	sum := sha256.Sum256(stored)
	f.CiphertextSHA256 = hex.EncodeToString(sum[:])
	cred, err := h.newCredential(f, stored, readBy)
	if err != nil {
		return fail(err)
	}
	if offer.GoogleRoot != nil && cred.GoogleGrant != nil && !offer.GoogleRoot.Grants(cred.GoogleGrant) {
		return fail(badRequest(otherGrant))
	}
	cred.Label = label
	if err := h.seal(&cred.MAC, cred.MACMessage); err != nil {
		return fail(err)
	}
	return cred, f.CiphertextSHA256, nil
}

// sealTokens gives each of toks the record MAC of its new credential list.
func (h *Handler) sealTokens(toks []store.Token) error {
	for i := range toks {
		if err := h.seal(&toks[i].MAC, toks[i].MACMessage); err != nil {
			return err
		}
	}
	return nil
}

// commitNewCredentials puts creds, whose ids must be new, and the changed
// toks in st. On an error the caller's commit writes nothing.
func commitNewCredentials(st *store.State, creds []store.Credential, toks []store.Token) error {
	for _, cred := range creds {
		if stored, retired := st.CredentialIDTaken(cred.ID); stored || retired {
			return conflict("credential_exists", "a credential with this id is stored or was")
		}
	}
	for _, tok := range toks {
		i := slices.IndexFunc(st.Tokens, func(t store.Token) bool { return t.ID == tok.ID })
		if i < 0 {
			return badRequest("tokens names a token that is not stored")
		}
		st.Tokens[i] = tok
	}
	st.Credentials = putCredentials(st.Credentials, creds...)
	return nil
}

// checkReplace checks credential.replace against the state, at the challenge
// and again at the action: id is a stored credential, and any named offer
// waits, holds the action's sealed secret, and either targets id directly or
// matches the stored credential's preset and gate (so an add offer can resolve
// a clash on the store screen by replacing the existing credential).
func (h *Handler) checkReplace(st store.State, a *credentialReplaceAction) (store.Credential, keybox.Offer, error) {
	i := slices.IndexFunc(st.Credentials, func(c store.Credential) bool { return c.ID == a.ID })
	if i < 0 {
		return store.Credential{}, keybox.Offer{}, &apiError{http.StatusNotFound, "not_found", "no credential with this id is stored"}
	}
	stored := st.Credentials[i]
	if err := checkNotSSH(st, a.ID, "takes no replacement"); err != nil {
		return store.Credential{}, keybox.Offer{}, err
	}
	if len(a.Offer) == 0 {
		return stored, keybox.Offer{}, nil
	}
	if h.o.Keys == nil {
		return store.Credential{}, keybox.Offer{}, keysOff()
	}
	o, err := h.o.Keys.Offer(a.Offer)
	if err != nil || o.State != keybox.Waiting || o.Batch != nil {
		return store.Credential{}, keybox.Offer{}, noCredentialOffer()
	}
	if hex.EncodeToString(o.SealedSHA256[:]) != a.SealedSHA256 {
		return store.Credential{}, keybox.Offer{}, badRequest("sealed_sha256 is not the offer's sealed key")
	}
	switch {
	case o.Replaces != "":
		if o.Replaces != stored.ID {
			return store.Credential{}, keybox.Offer{}, badRequest("this offer replaces another credential")
		}
	case o.Preset == presets.Custom:
		if !slices.Equal(o.Fields, stored.Fields) {
			return store.Credential{}, keybox.Offer{}, badRequest("the offer's fields are not those of the stored credential")
		}
		if stored.Gate != "" {
			return store.Credential{}, keybox.Offer{}, badRequest("a custom offer cannot replace a gated credential")
		}
		offerHosts := make(map[string]bool, len(o.Hosts))
		for _, host := range o.Hosts {
			if h, err := allowlist.CanonicalHost(host); err == nil {
				offerHosts[h] = true
			}
		}
		for _, r := range slices.Concat(stored.Allow, stored.Ask) {
			h, err := allowlist.CanonicalHost(r.Host)
			if err != nil || !offerHosts[h] {
				return store.Credential{}, keybox.Offer{}, badRequest("the offer does not cover all hosts of the stored credential")
			}
		}
	default:
		want := presets.PresetOf(stored)
		if want == "" || o.Preset != want {
			return store.Credential{}, keybox.Offer{}, badRequest("this offer's preset does not match the stored credential")
		}
	}
	if o.Replaces == "" && !store.MatchesPlaceholderFormat(stored, o.PlaceholderFormat) {
		return store.Credential{}, keybox.Offer{}, badRequest("the stored credential's placeholder format does not match the offer's placeholder_format")
	}
	sealsGoogle := slices.ContainsFunc(stored.Inject, func(i store.Injection) bool { return i.Scheme == store.SchemeGoogleOAuth })
	if err := keybox.CheckRoots(stored.Gate, sealsGoogle, o.GoogleRoot, o.AzureRoot); err != nil {
		return store.Credential{}, keybox.Offer{}, badRequest(err.Error())
	}
	return stored, o, nil
}

// credentialReplace opens the sealed secret with the seal key, verifies its
// shape against the stored credential's injections (and the root the offer names),
// reseals it under the vault key for the same id, refreshes the key hint, and
// commits in place while keeping every rule, placeholder name, label, folder
// and token reference.
func (h *Handler) credentialReplace(a parsedAction, body *credentialReplaceAction, req *actionRequest, signer store.Passkey) (any, error) {
	if err := h.requireUnlocked(); err != nil {
		return nil, err
	}
	st := h.o.Store.Snapshot()
	stored, offer, err := h.checkReplace(st, body)
	if err != nil {
		return nil, err
	}
	enc, ciphertext, info := offer.Enc, offer.Ciphertext, vault.OfferInfo(offer.ID, offer.Preset)
	if len(body.Offer) == 0 {
		enc, ciphertext, info = req.Sealed.Enc, req.Sealed.Ciphertext, vault.AddInfo(body.ID)
	}
	if sum := vault.SealedSHA256(enc, ciphertext); hex.EncodeToString(sum[:]) != body.SealedSHA256 {
		return nil, badRequest("the sealed secret does not match sealed_sha256")
	}
	var secretErr error
	check, want := secretCheck(stored, &secretErr)
	if rootCheck, named := offerRootCheck(offer, &secretErr); rootCheck != nil {
		check, want = rootCheck, named
	}
	readBy := time.Now().Add(hintReadTimeout)
	var hint store.KeyHint
	var grant *store.GoogleGrant
	var grantErr error
	var identity *store.AzureIdentity
	withHint := func(secret []byte) error {
		if check != nil {
			if err := check(secret); err != nil {
				return err
			}
		}
		if grant, grantErr = h.googleGrant(stored.Gate, secret, readBy); grantErr != nil {
			return grantErr
		}
		hint = h.keyHint(stored, secret, readBy)
		identity = azureIdentity(stored.Inject, secret)
		return nil
	}
	resealed, err := h.o.Vault.Reseal(info, enc, ciphertext, stored.ID, withHint)
	switch {
	case errors.Is(err, vault.ErrLocked):
		return nil, conflict("vault_locked", "this action needs an unlocked vault")
	case errors.Is(err, vault.ErrSealed):
		return nil, badRequest("the sealed secret does not open with the seal key for this credential, or opens to a secret outside 1 byte to 8 KiB or with U+0000")
	case secretErr != nil:
		return nil, badRequest("the sealed secret is not " + want + ": " + secretErr.Error())
	case grantErr != nil:
		return nil, badRequest(grantErr.Error())
	case err != nil:
		return nil, err
	}
	if err := checkSameAccount(stored, grant); err != nil {
		return nil, err
	}
	if offer.GoogleRoot != nil && grant != nil && !offer.GoogleRoot.Grants(grant) {
		return nil, badRequest(otherGrant)
	}
	cred := stored
	cred.GoogleGrant = grant
	cred.Ciphertext = resealed
	cred.Hint = hint
	cred.Azure = identity
	cred.UpdatedAt = time.Now().UTC()
	if err := checkPGTargetCreds(st.PGTargets, putCredentials(st.Credentials, cred)); err != nil {
		return nil, err
	}
	if err := h.seal(&cred.MAC, cred.MACMessage); err != nil {
		return nil, err
	}
	sum := sha256.Sum256(resealed)
	if err := h.recordEntry(a, signer.CredentialID, req, audit.Entry{CiphertextSHA256: hex.EncodeToString(sum[:])}); err != nil {
		return nil, err
	}
	err = h.commit(func(st *store.State) error {
		setSignCount(st, signer)
		if !slices.ContainsFunc(st.Credentials, func(c store.Credential) bool { return c.ID == cred.ID }) {
			return &apiError{http.StatusNotFound, "not_found", "no credential with this id is stored"}
		}
		st.Credentials = putCredentials(st.Credentials, cred)
		return nil
	})
	if err != nil {
		return nil, err
	}
	resp := addResponse{ID: cred.ID, Tokens: []addedToToken{}}
	var agents []string
	for _, tok := range st.Tokens {
		if slices.Contains(tok.Credentials, cred.ID) {
			resp.Tokens = append(resp.Tokens, addedToToken{tok.ID, tok.CanonicalAgentID()})
			agents = append(agents, tok.CanonicalAgentID())
		}
	}
	if len(body.Offer) > 0 {
		if err := h.o.Keys.Store(body.Offer, keybox.StoredResult{CredentialID: cred.ID, Agents: agents, Env: cred.Env}); err != nil {
			h.o.Logger.Warn("credential replaced, but its offer closed before the store; scro key replace reads no result", "err", err)
		}
	}
	if stored.MCPOAuth != nil && h.o.OnMCPOAuthEvict != nil {
		h.o.OnMCPOAuthEvict(cred.ID)
	}
	if h.o.OnCredentialEvict != nil {
		h.o.OnCredentialEvict(cred.ID)
	}
	if stored.SSH != nil && h.o.OnSSHCredentialChanged != nil {
		h.o.OnSSHCredentialChanged(cred.ID)
	}
	return resp, nil
}

// offerRootCheck is the secret check of an offer that names the root it
// seals, and the name of what the secret must be; nil for any other offer.
func offerRootCheck(o keybox.Offer, failed *error) (func([]byte) error, string) {
	switch {
	case o.GoogleRoot != nil:
		return googleRootCheck(*o.GoogleRoot, failed), "the Google root the offer names"
	case o.AzureRoot != nil:
		return func(s []byte) error {
			root, err := azure.ParseRoot(s)
			switch {
			case err != nil:
				*failed = err
			case !o.AzureRoot.Names(root):
				*failed = errors.New("its kind, tenant or client differs")
			}
			return *failed
		}, "the Azure root the offer names"
	}
	return nil, ""
}

// azureIdentity is the service principal of a credential whose secret is an
// Azure root, nil for any other credential.
func azureIdentity(inject []store.Injection, secret []byte) *store.AzureIdentity {
	if !slices.ContainsFunc(inject, func(i store.Injection) bool { return i.Scheme == store.SchemeAzureOAuth }) {
		return nil
	}
	root, err := azure.ParseRoot(secret)
	if err != nil {
		return nil
	}
	return &store.AzureIdentity{TenantID: root.TenantID, ClientID: root.ClientID}
}

// googleRootCheck is the secret check of an offer that names a Google root:
// a Google root (gcp.ParseRoot) of the kind and client the vault page showed
// before the tap. It keeps its error in *failed.
func googleRootCheck(want keybox.GoogleRoot, failed *error) func([]byte) error {
	return func(s []byte) error {
		root, err := gcp.ParseRoot(s)
		switch {
		case err != nil:
			*failed = err
		case !want.Names(root):
			*failed = errors.New("its kind or client differs")
		}
		return *failed
	}
}

// credentialOfferView is a credential offer as the vault page reads it: no sealed
// bytes, only their hash and the secret's length.
type credentialOfferView struct {
	OfferID  webauthn.Base64URL `json:"offer_id"`
	State    string             `json:"state"`
	Preset   string             `json:"preset"`
	Title    string             `json:"title"`
	Label    string             `json:"label"`
	Folder   string             `json:"folder"`
	For      []string           `json:"for"`
	Regions  []string           `json:"regions"`
	Allow    []allowlist.Rule   `json:"allow"`
	DropDeny []allowlist.Rule   `json:"drop_deny"`
	// Hosts, Ask, Deny and Inject are a Custom offer's; [] for a preset's. Env
	// is a Custom offer's names, or a preset offer's own; [] for the
	// preset's.
	Hosts             []string              `json:"hosts"`
	Ask               []allowlist.Rule      `json:"ask"`
	Deny              []allowlist.Rule      `json:"deny"`
	Inject            []store.Injection     `json:"inject"`
	Fields            []store.Field         `json:"fields,omitempty"`
	Env               []string              `json:"env"`
	GoogleRoot        *keybox.GoogleRoot    `json:"google_root"`
	AzureRoot         *keybox.AzureRoot     `json:"azure_root"`
	Gate              string                `json:"gate,omitempty"`
	PlaceholderFormat string                `json:"placeholder_format,omitempty"`
	SSH               *keybox.SSHOffer      `json:"ssh,omitempty"`
	MCPOAuth          *keybox.MCPOAuthOffer `json:"mcp_oauth,omitempty"`
	Replaces          string                `json:"replaces,omitempty"`
	AgentID           string                `json:"agent_id"`
	TokenID           string                `json:"token_id"`
	TokenLabel        string                `json:"token_label"`
	AgentAddr         string                `json:"agent_addr"`
	SentAt            time.Time             `json:"sent_at"`
	ExpiresAt         time.Time             `json:"expires_at"`
	SealedSHA256      string                `json:"sealed_sha256"`
	Length            int                   `json:"length"`
	Answers           *webauthn.Base64URL   `json:"answers"`
	CredentialID      string                `json:"credential_id"`
	// Batch are a batch offer's entries, absent from any other offer.
	Batch []batchEntryView `json:"batch,omitempty"`
}

func viewCredentialOffer(o keybox.Offer) credentialOfferView {
	title := o.Preset
	if o.Batch != nil {
		title = o.Batch.Title()
	} else if o.SSH != nil {
		title = "SSH key"
	} else if p, ok := presets.Named(o.Preset); ok {
		title = p.Title
	} else if o.MCPOAuth != nil && len(o.Hosts) > 0 {
		if h, port, err := net.SplitHostPort(o.Hosts[0]); err == nil && port == "443" {
			title = h
		} else {
			title = o.Hosts[0]
		}
	} else if (o.Preset == presets.Custom || o.Preset == mcp.Gate) && len(o.Hosts) > 0 {
		title = o.Hosts[0]
	}
	v := credentialOfferView{
		OfferID: o.ID, State: o.State.String(), Preset: o.Preset, Title: title, Label: o.Label, Folder: o.Folder,
		For: nonNilStrings(o.For), Regions: nonNilStrings(o.Regions), Allow: nonNilRules(o.Allow), DropDeny: nonNilRules(o.DropDeny),
		Hosts: nonNilStrings(o.Hosts), Ask: nonNilRules(o.Ask), Deny: nonNilRules(o.Deny), Inject: nonNilInjections(o.Inject), Env: nonNilStrings(o.Env), GoogleRoot: o.GoogleRoot, AzureRoot: o.AzureRoot, Gate: o.Gate, PlaceholderFormat: o.PlaceholderFormat, SSH: o.SSH, MCPOAuth: o.MCPOAuth, Replaces: o.Replaces, Fields: o.Fields,
		AgentID: o.Sender.AgentID, TokenID: o.Sender.TokenID, TokenLabel: o.Sender.TokenLabel, AgentAddr: o.Sender.AgentAddr,
		SentAt: o.SentAt, ExpiresAt: o.ExpiresAt, SealedSHA256: hex.EncodeToString(o.SealedSHA256[:]),
		Length: max(len(o.Ciphertext)-16, 0),
	}
	if o.Answers != nil {
		a := webauthn.Base64URL(o.Answers)
		v.Answers = &a
	}
	v.Batch = viewBatch(o)
	if o.Result != nil {
		v.CredentialID = o.Result.CredentialID
	}
	return v
}

func nonNilInjections(in []store.Injection) []store.Injection {
	if in == nil {
		return []store.Injection{}
	}
	return in
}

func nonNilRules(r []allowlist.Rule) []allowlist.Rule {
	if r == nil {
		return []allowlist.Rule{}
	}
	return r
}

func pathID(r *http.Request, name string) ([]byte, bool) {
	id, err := base64.RawURLEncoding.Strict().DecodeString(r.PathValue(name))
	return id, err == nil && len(id) == keybox.IDSize
}

// offerList serves GET /v1/credential-offers: the offers that wait, with no
// assertion, as the intake read; only the unlocked proxy process opens one.
func (h *Handler) credentialOfferList(w http.ResponseWriter, _ *http.Request) {
	if h.o.Keys == nil {
		h.writeError(w, keysOff())
		return
	}
	out := []credentialOfferView{}
	for _, o := range h.o.Keys.Offers() {
		out = append(out, viewCredentialOffer(o))
	}
	writeJSON(w, http.StatusOK, map[string]any{"offers": out})
}

// credentialOfferRead serves GET /v1/credential-offers/{offer_id} to a browser
// with a read cookie. A closed or unknown offer gets 404.
func (h *Handler) credentialOfferRead(w http.ResponseWriter, r *http.Request) {
	if h.o.Keys == nil {
		h.writeError(w, keysOff())
		return
	}
	id, ok := pathID(r, "offer_id")
	if !ok {
		h.writeError(w, noCredentialOffer())
		return
	}
	o, err := h.o.Keys.Offer(id)
	if err != nil {
		h.writeError(w, noCredentialOffer())
		return
	}
	writeJSON(w, http.StatusOK, viewCredentialOffer(o))
}

type cloudflareStoreChoiceReader interface {
	CloudflareStoreChoice(ctx context.Context, accountID string) (allows bool, policyVersion *int, ok bool)
}

type checkKeyRequest struct {
	Offer   webauthn.Base64URL `json:"offer,omitempty"`
	Preset  string             `json:"preset,omitempty"`
	ID      string             `json:"id,omitempty"`
	Sealed  *sealedSecret      `json:"sealed,omitempty"`
	Env     []string           `json:"env,omitempty"`
	Request webauthn.Base64URL `json:"request,omitempty"`
}

// checkSealed opens sealed and runs in's preset's read-only service check on it.
func (h *Handler) checkSealed(ctx context.Context, in keycheck.Input, sealed sealedFor) (keycheck.Result, error) {
	res := keycheck.Result{Status: keycheck.StatusNotChecked, Summary: "Not checked for this service."}
	if h.o.KeyChecker == nil {
		return res, nil
	}
	err := h.o.Vault.OpenSealed(sealed.info, sealed.enc, sealed.ciphertext, func(secret []byte) error {
		in.Secret = secret
		res = h.o.KeyChecker.Check(ctx, in)
		return nil
	})
	switch {
	case errors.Is(err, vault.ErrLocked):
		return keycheck.Result{}, conflict("vault_locked", "this action needs an unlocked vault")
	case errors.Is(err, vault.ErrSealed):
		return keycheck.Result{}, badRequest("the sealed secret does not open with the seal key for this credential")
	}
	return res, err
}

// checkKey serves POST /v1/check-key: opens a
// waiting credential offer or a key the vault page sealed to the seal key,
// runs the preset's read-only service check, and returns ok, failed or
// not_checked before the store tap; for a batch offer it answers one result
// per entry and records them. Never logs the secret or response body.
func (h *Handler) checkKey(w http.ResponseWriter, r *http.Request) {
	if err := h.requireUnlocked(); err != nil {
		h.writeError(w, err)
		return
	}
	var req checkKeyRequest
	if _, err := decodeBody(w, r, &req, MaxBodyBytes); err != nil {
		h.writeError(w, err)
		return
	}
	var preset string
	var info, enc, ciphertext []byte
	var env []string
	var secretPage string
	switch {
	case len(req.Offer) > 0:
		if req.Preset != "" || req.ID != "" || req.Sealed != nil || len(req.Env) > 0 || len(req.Request) > 0 {
			h.writeError(w, badRequest("check-key with offer takes only offer"))
			return
		}
		if len(req.Offer) != keybox.IDSize {
			h.writeError(w, noCredentialOffer())
			return
		}
		if h.o.Keys == nil {
			h.writeError(w, keysOff())
			return
		}
		o, err := h.o.Keys.Offer(req.Offer)
		if err != nil || o.State != keybox.Waiting {
			h.writeError(w, noCredentialOffer())
			return
		}
		if o.Batch != nil {
			results, err := h.checkBatchKeys(r.Context(), o)
			if err != nil {
				h.writeError(w, err)
				return
			}
			h.o.Logger.Info("batch key check", "entries", len(results))
			writeJSON(w, http.StatusOK, map[string]any{"entries": results})
			return
		}
		preset, info, enc, ciphertext, env = o.Preset, vault.OfferInfo(o.ID, o.Preset), o.Enc, o.Ciphertext, o.Env
		if o.Replaces != "" && len(env) == 0 {
			st := h.o.Store.Snapshot()
			if i := slices.IndexFunc(st.Credentials, func(c store.Credential) bool { return c.ID == o.Replaces }); i >= 0 {
				env = st.Credentials[i].Env
			}
		}
		if len(o.Answers) > 0 {
			if kr, err := h.o.Keys.Request(o.Answers); err == nil {
				secretPage = kr.SecretPage
				if len(env) == 0 {
					env = kr.Env
				}
			}
		}
	case req.Sealed != nil:
		if req.Preset == "" || !credentialIDPattern.MatchString(req.ID) {
			h.writeError(w, badRequest("check-key with sealed requires preset and a valid credential id"))
			return
		}
		if vault.CheckSealedSize(req.Sealed.Enc, req.Sealed.Ciphertext) != nil {
			h.writeError(w, badRequest("sealed must hold enc (65-byte P-256 point or 1120-byte MLKEM768-X25519 encapsulation) and a ciphertext of 17 bytes to 8 KiB and 16"))
			return
		}
		preset, info, enc, ciphertext, env = req.Preset, vault.AddInfo(req.ID), req.Sealed.Enc, req.Sealed.Ciphertext, req.Env
		if len(req.Request) == keybox.IDSize && h.o.Keys != nil {
			if kr, err := h.o.Keys.Request(req.Request); err == nil {
				secretPage = kr.SecretPage
				if len(env) == 0 {
					env = kr.Env
				}
			}
		}
	default:
		h.writeError(w, badRequest("check-key requires offer or sealed"))
		return
	}
	res, err := h.checkSealed(r.Context(), keycheck.Input{Preset: preset, Env: env, SecretPage: secretPage}, sealedFor{info, enc, ciphertext})
	if err != nil {
		h.writeError(w, err)
		return
	}
	if preset == "cloudflare" && len(res.Accounts) == 1 && h.o.Relay != nil {
		if reader, ok := h.o.Relay.(cloudflareStoreChoiceReader); ok {
			if allows, policyVersion, ok := reader.CloudflareStoreChoice(r.Context(), res.Accounts[0].ID); ok {
				res.CloudflarePolicy = &keycheck.CloudflarePolicyState{
					AccountID:     res.Accounts[0].ID,
					AccountName:   res.Accounts[0].Name,
					Allows:        allows,
					PolicyVersion: policyVersion,
				}
			}
		}
	}
	h.o.Logger.Info("key check", "preset", preset, "status", res.Status)
	writeJSON(w, http.StatusOK, res)
}
