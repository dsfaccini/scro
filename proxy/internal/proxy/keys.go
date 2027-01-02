package proxy

import (
	"bufio"
	"errors"
	"net/http"
	"os"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/dsfaccini/scro/proxy/internal/allowlist"
	"github.com/dsfaccini/scro/proxy/internal/azure"
	"github.com/dsfaccini/scro/proxy/internal/cloudflare"
	"github.com/dsfaccini/scro/proxy/internal/gcp"
	"github.com/dsfaccini/scro/proxy/internal/intake"
	"github.com/dsfaccini/scro/proxy/internal/keybox"
	"github.com/dsfaccini/scro/proxy/internal/llm"
	"github.com/dsfaccini/scro/proxy/internal/mcp"
	"github.com/dsfaccini/scro/proxy/internal/presets"
	"github.com/dsfaccini/scro/proxy/internal/sigv4"
	"github.com/dsfaccini/scro/proxy/internal/ssbroker"
	"github.com/dsfaccini/scro/proxy/internal/sshbroker"
	"github.com/dsfaccini/scro/proxy/internal/store"
	"github.com/dsfaccini/scro/proxy/internal/vault"
	"github.com/dsfaccini/scro/proxy/internal/webauthn"
	"github.com/dsfaccini/scro/proxy/internal/workspace"
)

// Keys serves the agent host's key routes (docs/design/key-onboarding.md §4):
// the seal key, credential offers for scro add-key and credential requests
// for scro request-key. The server's keys type implements it.
type Keys interface {
	// SealKey returns the P-256 seal key's public half while unlocked.
	SealKey() ([]byte, error)
	// SealKeyPQ returns the MLKEM768-X25519 seal key's public half while unlocked.
	SealKeyPQ() ([]byte, error)
	Send(o keybox.Offer, code func(id []byte, sealed [32]byte) string) (keybox.Offer, error)
	Result(id []byte, tokenID string) (keybox.Offer, error)
	// CheckCustomOffer checks a Custom offer's hosts, rules, injections and
	// placeholder names by the credential form's rules (C297).
	CheckCustomOffer(o keybox.Offer) error
	// CheckSetRules checks a proposed credential.set_rules change for stored
	// credential c by the same rules credential.set_rules enforces.
	CheckSetRules(c store.Credential, allow, ask, deny []allowlist.Rule, inject []store.Injection) error
	// CheckOfferOverlap checks whether adding preset (with env) to forAgents
	// would clash with a stored credential on any of those tokens.
	CheckOfferOverlap(preset string, env, forAgents []string) (code, credentialID, message string)
	// CheckBatchOverlap checks whether a batch's entries, stored together,
	// would give a stored token one placeholder name twice.
	CheckBatchOverlap(entries []keybox.BatchEntry) (code, message string)
	// ReleasesFor returns recent credential releases of tokenID (1 h TTL).
	ReleasesFor(tokenID string) []keybox.Release
	// SetCredentialsOff reports whether SCRO_PROXY_TOKEN_SET_CREDENTIALS=off.
	SetCredentialsOff() bool
	KeyRequests
}

// The key routes, served by the proxy process itself on the agent host;
// nothing under them reaches the gate process. Each has its method and body
// bound.
const (
	sealKeyPath        = "/v1/seal-key"
	setupLinesPath     = "/v1/setup-lines"
	tokenPath          = "/v1/token"
	agentsPath         = "/v1/agents"
	offersPath         = "/v1/credential-offers"
	offerCheckPath     = "/v1/credential-offers/check"
	batchPath          = "/v1/credential-offers/batch"
	batchCheckPath     = "/v1/credential-offers/batch/check"
	offerResultPath    = "/v1/credential-offers/result"
	requestsPath       = "/v1/credential-requests"
	requestResultPath  = "/v1/credential-requests/result"
	releasesPath       = "/v1/credential-releases"
	enrollIntentPath   = "/v1/mcp/enroll-intent"
	pgTargetOffersPath = "/v1/pg-target-offers"

	sshKeyOffersPath         = "/v1/ssh-key-offers"
	sshKeyOfferResultPath    = "/v1/ssh-key-offers/result"
	sshTargetOffersPath      = "/v1/ssh-target-offers"
	sshTargetOfferResultPath = "/v1/ssh-target-offers/result"
	// noProxyHostsHeader opts GET /v1/setup-lines into public hostname NO_PROXY
	// entries (such as release-assets.githubusercontent.com) so released CLIs
	// whose setup-line check predates hyphenated hostnames keep refreshing.
	noProxyHostsHeader = "X-Scro-No-Proxy-Hosts"
)

type keyRoute struct {
	method string
	limit  int64
}

var keyRoutes = map[string]keyRoute{
	sealKeyPath:        {http.MethodGet, 0},
	setupLinesPath:     {http.MethodGet, 0},
	tokenPath:          {http.MethodGet, 0},
	agentsPath:         {http.MethodGet, 0},
	offersPath:         {http.MethodPost, 32 << 10},
	offerCheckPath:     {http.MethodPost, 16 << 10},
	batchPath:          {http.MethodPost, 640 << 10}, // 32 sealed keys of 8 KiB, 400 KiB in base64url, and the entries' 128 KiB
	batchCheckPath:     {http.MethodPost, 128 << 10},
	offerResultPath:    {http.MethodPost, 1 << 10},
	requestsPath:       {http.MethodPost, 16 << 10},
	requestResultPath:  {http.MethodPost, 1 << 10},
	releasesPath:       {http.MethodPost, 4 << 10},
	enrollIntentPath:   {http.MethodPost, 4 << 10},
	pgTargetOffersPath: {http.MethodPost, 128 << 10},

	sshKeyOffersPath:         {http.MethodPost, 4 << 10},
	sshKeyOfferResultPath:    {http.MethodPost, 1 << 10},
	sshTargetOffersPath:      {http.MethodPost, 64 << 10},
	sshTargetOfferResultPath: {http.MethodPost, 1 << 10},
}

// isKeyPath reports whether a request-target is a key route, query or not.
func isKeyPath(target string) bool {
	_, ok := keyRoutes[pathOnly(target)]
	return ok
}

// isProxyRoute reports whether a request-target on the agent host is one the
// proxy process serves itself: the intake's and the key routes. Their
// refusals are {error, message}.
func isProxyRoute(target string) bool {
	return isIntakePath(target) || isKeyPath(target)
}

var (
	keysQuery      = intakeRefusal{http.StatusBadRequest, "bad_request", "the key routes take no query string; send the ids in the body"}
	keysMethod     = intakeRefusal{http.StatusMethodNotAllowed, "method_not_allowed", "GET /v1/seal-key, /v1/setup-lines, /v1/token and /v1/agents; POST /v1/credential-offers, /v1/credential-offers/check, /v1/credential-offers/batch, /v1/credential-offers/batch/check, /v1/credential-offers/result, /v1/credential-requests, /v1/credential-requests/result, /v1/credential-releases, /v1/mcp/enroll-intent, /v1/pg-target-offers, /v1/ssh-key-offers, /v1/ssh-key-offers/result, /v1/ssh-target-offers and /v1/ssh-target-offers/result"}
	keysNone       = intakeRefusal{http.StatusNotFound, "not_found", "this proxy process serves no credential offers or requests"}
	keysBadBody    = intakeRefusal{http.StatusBadRequest, "bad_request", "the body must be strict JSON with exactly this route's members (docs/design/key-onboarding.md §4)"}
	keysTooLarge   = intakeRefusal{http.StatusRequestEntityTooLarge, "too_large", "the body is over this route's bound; a sealed key is at most 8 KiB"}
	keysBadCustom  = intakeRefusal{http.StatusBadRequest, "bad_request", "this custom key is refused"}
	keysBadNames   = intakeRefusal{http.StatusBadRequest, "bad_request", "these placeholder names are refused"}
	keysBadOffer   = intakeRefusal{http.StatusBadRequest, "bad_request", "offer_id must be 16 bytes, enc a 65-byte P-256 point or 1120-byte MLKEM768-X25519 encapsulation, and the ciphertext 17 bytes to 8 KiB and 16, all base64url"}
	keysOfferTaken = intakeRefusal{http.StatusConflict, "offer_exists", "a credential offer with this offer_id exists; make a new offer id"}
	keysFull       = intakeRefusal{http.StatusConflict, "offers_full", "8 keys already wait on the vault page. Store or dismiss them there, then run this again"}
	keysNoOffer    = intakeRefusal{http.StatusNotFound, "not_found", "this key no longer waits: it was not stored within 10 minutes, the vault locked, or the proxy process restarted"}
	keysLocked     = intakeRefusal{http.StatusServiceUnavailable, "vault_locked", "vault locked; ask the person to open an unlock window on the vault page"}
	keysInternal   = intakeRefusal{http.StatusInternalServerError, "internal", "the key route failed; see the proxy process log"}
)

// offerBody is POST /v1/credential-offers for a new key.
type offerBody struct {
	OfferID webauthn.Base64URL `json:"offer_id"`
	Preset  string             `json:"preset"`
	Label   string             `json:"label"`
	Folder  string             `json:"folder"`
	For     []string           `json:"for"`
	Regions []string           `json:"regions"`
	// Allow and DropDeny are the rules the offer proposes beside the
	// preset's and the preset's deny rules it proposes to leave out.
	Allow    []allowlist.Rule `json:"allow"`
	DropDeny []allowlist.Rule `json:"drop_deny"`
	customFields
	// GoogleRoot is what an offer of a preset that seals a Google root (gcp,
	// google-workspace) names of its Google
	// root, which the vault page shows and credential.add checks the key
	// against; absent from any other offer.
	GoogleRoot *keybox.GoogleRoot `json:"google_root,omitempty"`
	// AzureRoot is the same for the preset azure.
	AzureRoot *keybox.AzureRoot `json:"azure_root,omitempty"`
	// Gate is an opt-in gate requested by the offer ("llm" for Tier-1 direct
	// LLM presets); absent keeps the preset's gate.
	Gate string `json:"gate,omitempty"`
	// SSH names the SSH key an offer of the preset ssh seals, absent from any other.
	SSH *keybox.SSHOffer `json:"ssh,omitempty"`
	// PlaceholderFormat requests an opt-in placeholder shape ("jwt"); absent
	// keeps the default placeholder shape.
	PlaceholderFormat string             `json:"placeholder_format,omitempty"`
	Enc               webauthn.Base64URL `json:"enc"`
	Ciphertext        webauthn.Base64URL `json:"ciphertext"`
}

// replaceOfferBody is POST /v1/credential-offers for an in-place rotation
// (scro key replace): takes only the credential id
// it replaces, its preset, its google_root (for gcp and google-workspace) or
// azure_root (for azure) and the sealed key.
type replaceOfferBody struct {
	OfferID    webauthn.Base64URL `json:"offer_id"`
	Preset     string             `json:"preset"`
	Replaces   string             `json:"replaces"`
	GoogleRoot *keybox.GoogleRoot `json:"google_root,omitempty"`
	AzureRoot  *keybox.AzureRoot  `json:"azure_root,omitempty"`
	Enc        webauthn.Base64URL `json:"enc"`
	Ciphertext webauthn.Base64URL `json:"ciphertext"`
}

// customFields are what a Custom offer names beside its allow rules (C297):
// absent from a preset's offer, so an older scro add-key's body still
// decodes, and from a Custom offer that has none of one. A preset's offer
// may name Env alone: the placeholder names that replace its preset's.
type customFields struct {
	Hosts  []string          `json:"hosts,omitempty"`
	Ask    []allowlist.Rule  `json:"ask,omitempty"`
	Deny   []allowlist.Rule  `json:"deny,omitempty"`
	Inject []store.Injection `json:"inject,omitempty"`
	Env    []string          `json:"env,omitempty"`
	// Fields are the named fields of a key with several values. A secret
	// field's value travels only in the sealed key.
	Fields []store.Field `json:"fields,omitempty"`
}

// offerCheckBody is POST /v1/credential-offers/check: a Custom offer's
// hosts, rules, injections and placeholder names, or with Preset a preset
// offer's placeholder names and --for overlap, which scro key add checks
// before it reads the key.
type offerCheckBody struct {
	Preset            string           `json:"preset,omitempty"`
	Gate              string           `json:"gate,omitempty"`
	PlaceholderFormat string           `json:"placeholder_format,omitempty"`
	Allow             []allowlist.Rule `json:"allow"`
	For               []string         `json:"for,omitempty"`
	customFields
}

// replaceCheckBody is POST /v1/credential-offers/check for scro key replace.
type replaceCheckBody struct {
	Replace string `json:"replace"`
}

// secretKindOf reports the secret prompt shape scro key replace uses for c.
func secretKindOf(c store.Credential, preset string) string {
	if len(c.Fields) > 0 {
		return "fields"
	}
	for _, in := range c.Inject {
		if in.Scheme == "sigv4" {
			if c.Gate == cloudflare.Gate {
				return "r2"
			}
			return "aws"
		}
	}
	if c.Gate == workspace.Gate {
		return "google-workspace"
	}
	if c.Gate == gcp.Gate || preset == "gcp" || preset == "google-search-console" || slices.ContainsFunc(c.Inject, func(i store.Injection) bool { return i.Scheme == store.SchemeGoogleOAuth }) {
		return "gcp"
	}
	if c.Gate == azure.Gate {
		return "azure"
	}
	if preset == "fly" {
		return "fly"
	}
	return "secret"
}

// storedCredentialByID finds id in the proxy's credential snapshot.
func (p *Proxy) storedCredentialByID(id string) (store.Credential, bool) {
	if p.cfg.Credentials == nil {
		return store.Credential{}, false
	}
	for _, c := range p.cfg.Credentials.Credentials() {
		if c.ID == id {
			return c, true
		}
	}
	return store.Credential{}, false
}

// checkPresetNames checks what a preset's offer names beside the preset's
// own members: placeholder names alone, by presets.CheckEnv.
func checkPresetNames(c customFields) string {
	if len(c.Hosts)+len(c.Ask)+len(c.Deny)+len(c.Inject)+len(c.Fields) > 0 {
		return "only a custom offer names hosts, ask rules, deny rules, injections and fields; a preset's come with it"
	}
	if len(c.Env) > 0 {
		if err := presets.CheckEnv(c.Env); err != nil {
			return err.Error()
		}
	}
	return ""
}

// offerWithPreset is the keybox offer a Custom or static-key MCP offer's fields make, for the check.
func (c customFields) offerWithPreset(preset, placeholderFormat string, allow []allowlist.Rule) keybox.Offer {
	return keybox.Offer{Preset: preset, Hosts: c.Hosts, Allow: allow, Ask: c.Ask, Deny: c.Deny, Inject: c.Inject, Env: c.Env, Fields: c.Fields, PlaceholderFormat: placeholderFormat}
}

// offer is the keybox offer a Custom offer's fields make, for the check.
func (c customFields) offer(allow []allowlist.Rule) keybox.Offer {
	return c.offerWithPreset(presets.Custom, store.PlaceholderFormatDefault, allow)
}

var (
	agentIDShape = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)
	regionShape  = regexp.MustCompile(sigv4.RegionPattern)
)

// maxOfferAgents bounds an offer's for and regions.
const maxOfferAgents = 16

// noPreset is the refusal of an unknown preset; it names every preset, never
// the name sent.
func noPreset() intakeRefusal {
	var names []string
	for _, p := range presets.All() {
		names = append(names, p.Name)
	}
	return intakeRefusal{http.StatusBadRequest, "bad_request", "no such preset. Presets: " + strings.Join(names, ", ")}
}

func checkOfferPlaceholderFormat(presetName, format string) string {
	if err := store.ValidatePlaceholderFormat(format); err != nil {
		return err.Error()
	}
	if format == store.PlaceholderFormatJWT && !presets.SupportsJWTPlaceholder(presetName) {
		return "placeholder_format jwt is not supported for preset " + presetName
	}
	return ""
}

func checkOfferGate(gate string, preset presets.Preset, extraAllow []allowlist.Rule) string {
	if gate == "" {
		return ""
	}
	if gate != llm.Gate {
		return "gate accepts llm only, not " + gate
	}
	if preset.Name == "" || preset.Name == presets.Custom || preset.Name == mcp.Gate {
		return "gate llm is supported only for Tier-1 LLM presets: openai, anthropic, gemini, openrouter"
	}
	if err := llm.CheckAllow(slices.Concat(preset.Allow, extraAllow)); err != nil {
		return "gate llm is supported only for Tier-1 LLM presets: openai, anthropic, gemini, openrouter (" + err.Error() + ")"
	}
	return ""
}

// checkOffer checks an offer's proposals against its preset: agent ids,
// regions only for the preset aws, which needs at least one, the preset gcp,
// whose regions are Vertex AI locations, and the preset azure, whose regions
// are Key Vault names, and the preset ss-broker, whose one region is the
// broker's admin host, a label and a
// folder by the store's rules, allow rules on the preset's hosts and deny
// rules to drop that are the preset's. It returns the sorted, unique for and
// regions.
func checkOffer(in offerBody, p presets.Preset) ([]string, []string, string) {
	if err := store.ValidateLabel(in.Label); err != nil {
		return nil, nil, "label: " + err.Error()
	}
	if err := store.ValidateFolder(in.Folder); err != nil {
		return nil, nil, "folder: " + err.Error()
	}
	if len(in.For) > maxOfferAgents || len(in.Regions) > maxOfferAgents {
		return nil, nil, "for and regions hold at most 16 each"
	}
	forAgents := make([]string, 0, len(in.For))
	for _, a := range in.For {
		lower := strings.ToLower(a)
		if !agentIDShape.MatchString(lower) {
			return nil, nil, "for holds a machine name outside the machine name rule"
		}
		forAgents = append(forAgents, lower)
	}
	templated := len(p.HostParams) > 0
	param := p.OfferParam()
	shape := regionShape
	if templated {
		shape = regexp.MustCompile(p.HostParams[param])
	}
	for _, r := range in.Regions {
		if !shape.MatchString(r) || (param == presets.HostParam && len(r) > ssbroker.MaxHostLen) {
			switch param {
			case presets.LocationParam:
				return nil, nil, "regions holds a value that is not a Google Cloud location, such as us-central1"
			case presets.VaultParam:
				return nil, nil, "regions holds a value that is not a Key Vault name in lowercase, such as my-vault"
			case presets.AccountParam:
				return nil, nil, "regions holds a value that is not a Cloudflare account id, 32 lowercase hex digits"
			case presets.HostParam:
				return nil, nil, "regions holds a value that is not a host name in lowercase with no port, such as broker-admin.example.com"
			}
			return nil, nil, "regions holds a value that is not an AWS region, such as us-east-1"
		}
	}
	switch {
	// The preset gcp names Vertex AI's global host whatever the locations, and
	// the preset azure names Resource Manager whatever the vaults.
	case templated && len(in.Regions) == 0 && param == presets.RegionParam:
		return nil, nil, "the preset " + p.Name + " needs at least one region: pass --region"
	case param == presets.HostParam && len(in.Regions) != 1:
		return nil, nil, "the preset " + p.Name + " needs exactly one host: pass --host"
	case param == presets.AccountParam && len(in.Regions) != 1:
		return nil, nil, "the preset " + p.Name + " needs exactly one account id: pass --account"
	case !templated && len(in.Regions) > 0:
		return nil, nil, "only the presets aws, gcp, azure, ss-broker and cloudflare-r2 take regions"
	}
	filled := p.ForRegions(in.Regions)
	hosts := filled.Hosts()
	if err := allowlist.ValidateRules(in.Allow); err != nil {
		return nil, nil, "allow: " + err.Error()
	}
	for _, r := range in.Allow {
		if h, err := allowlist.CanonicalHost(r.Host); err != nil || !slices.Contains(hosts, h) {
			return nil, nil, "allow: an offer's allow rule names a host of its preset only"
		}
	}
	for _, r := range in.DropDeny {
		if !slices.ContainsFunc(filled.Deny, func(d allowlist.Rule) bool { return sameRule(d, r) }) {
			return nil, nil, "drop_deny: each rule must be one of the preset's deny rules, as GET /v1/presets serves it"
		}
	}
	return sortedUnique(forAgents), sortedUnique(in.Regions), ""
}

// checkCustomOffer checks what a Custom offer shares with a preset's: a
// label, a folder and agent ids, and no regions or deny rules to drop. The
// Keys backend checks its hosts, rules, injections and names. It returns the
// sorted, unique for.
func checkCustomOffer(in offerBody) ([]string, string) {
	if len(in.Regions) > 0 || len(in.DropDeny) > 0 {
		return nil, "a custom offer takes no regions and drops no preset deny rule: write its rules with allow and deny"
	}
	agents, _, problem := checkOffer(offerBody{Label: in.Label, Folder: in.Folder, For: in.For}, presets.Preset{})
	return agents, problem
}

// sameRule reports whether a and b are one rule, its methods in any order.
func sameRule(a, b allowlist.Rule) bool {
	return a.Host == b.Host && a.Path == b.Path && slices.Equal(slices.Sorted(slices.Values(a.Methods)), slices.Sorted(slices.Values(b.Methods)))
}

func sortedUnique(s []string) []string {
	return slices.Compact(slices.Sorted(slices.Values(s)))
}

// checkOfferBody checks what an offer proposes, all but its id and its sealed
// key. It returns the sorted, unique for and regions, or the refusal with
// its detail.
func (p *Proxy) checkOfferBody(in offerBody) (agents, regions []string, refused *intakeRefusal, detail string) {
	var problem string
	if (in.SSH != nil) != (in.Preset == keybox.SSHPreset) {
		return nil, nil, &keysBadBody, "ssh names the key of an offer of the preset ssh, and only of one"
	}
	if in.Preset == keybox.SSHPreset {
		if p.cfg.SSHOffers == nil {
			return nil, nil, &intakeRefusal{http.StatusServiceUnavailable, "ssh_broker_disabled", sshBrokerOff}, ""
		}
		if agents, problem = checkSSHOffer(in); problem == "" {
			if err := p.cfg.Keys.CheckCustomOffer(in.proposal(agents, nil)); err != nil {
				problem = err.Error()
			}
		}
	} else if in.Preset == presets.Custom || in.Preset == mcp.Gate {
		agents, problem = checkCustomOffer(in)
		if in.Gate != "" {
			problem = checkOfferGate(in.Gate, presets.Preset{Name: in.Preset}, in.Allow)
		}
		if problem == "" {
			problem = checkOfferPlaceholderFormat(in.Preset, in.PlaceholderFormat)
		}
		if err := keybox.CheckRoots("", false, in.GoogleRoot, in.AzureRoot); err != nil {
			problem = err.Error()
		}
		if problem == "" {
			if err := p.cfg.Keys.CheckCustomOffer(in.customFields.offerWithPreset(in.Preset, in.PlaceholderFormat, in.Allow)); err != nil {
				return nil, nil, &keysBadCustom, err.Error()
			}
		}
	} else {
		preset, ok := presets.Named(in.Preset)
		if !ok {
			none := noPreset()
			return nil, nil, &none, ""
		}
		agents, regions, problem = checkOffer(in, preset)
		if problem == "" {
			problem = checkOfferGate(in.Gate, preset.ForRegions(regions), in.Allow)
		}
		if problem == "" {
			problem = checkOfferPlaceholderFormat(in.Preset, in.PlaceholderFormat)
		}
		if names := checkPresetNames(in.customFields); names != "" {
			problem = names
		}
		if problem == "" {
			if err := keybox.CheckRoots(preset.Gate, sealsGoogle(preset), in.GoogleRoot, in.AzureRoot); err != nil {
				problem = err.Error()
			}
		}
	}
	if problem != "" {
		return nil, nil, &keysBadBody, problem
	}
	return agents, regions, nil, ""
}

// sealsGoogle reports whether p's key is a Google root.
func sealsGoogle(p presets.Preset) bool {
	return slices.ContainsFunc(p.Inject, func(i store.Injection) bool { return i.Scheme == store.SchemeGoogleOAuth })
}

// proposal is the offer in proposes for the checked agents and regions,
// without its id, sealed key and sender.
func (in offerBody) proposal(agents, regions []string) keybox.Offer {
	return keybox.Offer{
		Preset: in.Preset, Label: in.Label, Folder: in.Folder, For: agents, Regions: regions,
		Allow: in.Allow, Ask: in.Ask, DropDeny: in.DropDeny, Hosts: in.Hosts, Deny: in.Deny, Inject: in.Inject, Env: in.Env, Fields: in.Fields,
		GoogleRoot: in.GoogleRoot, AzureRoot: in.AzureRoot, Gate: in.Gate, PlaceholderFormat: in.PlaceholderFormat, SSH: in.SSH,
	}
}

// serveKeys serves one key route on the agent host. It needs the capability
// token and the unlocked vault serveRequest already checked (proxy D58), and
// forwards nothing.
func (p *Proxy) serveKeys(bw *bufio.Writer, req *http.Request, s *session, tok store.Token, l requestLog) bool {
	refuse := func(r intakeRefusal, detail string) bool {
		reason := r.message
		if detail != "" {
			reason += " (" + detail + ")"
		}
		p.logRequest(l, "keys", r.status, reason)
		msg := r.message
		if detail != "" {
			msg += ": " + detail
		}
		writeIntakeJSON(bw, req, r.status, map[string]string{"error": r.code, "message": "scro: " + msg}, true)
		return false
	}
	if strings.Contains(req.RequestURI, "?") {
		return refuse(keysQuery, "")
	}
	route := keyRoutes[req.RequestURI]
	if req.Method != route.method {
		return refuse(keysMethod, "")
	}
	if p.cfg.Keys == nil && req.RequestURI != tokenPath {
		return refuse(keysNone, "")
	}
	var body []byte
	if route.limit > 0 {
		var err error
		body, err = p.readIntakeBody(bw, req, route.limit)
		defer clear(body)
		if errors.Is(err, errIntakeTooLarge) {
			return refuse(keysTooLarge, "")
		}
		if errors.Is(err, os.ErrDeadlineExceeded) {
			return p.reject(bw, req, s, refBodyStalled, "", &l)
		}
		if err != nil {
			return refuse(keysBadBody, "unreadable body")
		}
		// The token may have ended while the body arrived.
		if tok, err = p.verifiedToken(s); err != nil {
			return p.refuseToken(bw, req, s, err, l)
		}
	}
	keep := !req.Close && req.ProtoAtLeast(1, 1)
	answer := func(status int, v any) bool {
		p.logRequest(l, "keys", status, "")
		return writeIntakeJSON(bw, req, status, v, !keep) == nil && keep
	}
	fail := func(err error) bool {
		switch {
		case errors.Is(err, keybox.ErrLocked), errors.Is(err, vault.ErrLocked):
			return refuse(keysLocked, "")
		case errors.Is(err, keybox.ErrOfferExists):
			return refuse(keysOfferTaken, "")
		case errors.Is(err, keybox.ErrOffersFull):
			return refuse(keysFull, "")
		case errors.Is(err, keybox.ErrNoOffer):
			return refuse(keysNoOffer, "")
		}
		if r, ok := requestFail(err); ok {
			return refuse(r, "")
		}
		p.log.Error("key route failed", "path", req.RequestURI, "err", err)
		return refuse(keysInternal, "")
	}
	sender := keybox.Sender{AgentID: tok.CanonicalAgentID(), TokenID: tok.ID, TokenLabel: tok.Label, AgentAddr: s.agentAddr()}
	switch req.RequestURI {
	case sealKeyPath:
		k, err := p.cfg.Keys.SealKey()
		if err != nil {
			return fail(err)
		}
		pq, err := p.cfg.Keys.SealKeyPQ()
		if err != nil {
			return fail(err)
		}
		reply := map[string]webauthn.Base64URL{"seal_key": k}
		if len(pq) > 0 {
			reply["seal_key_mlkem768_x25519"] = pq
		}
		return answer(http.StatusOK, reply)
	case setupLinesPath:
		tokCreds := presets.TokenCredentials(tok, p.cfg.Credentials.Credentials())
		caHash := p.cfg.CAHash
		if p.cfg.CAHashFunc != nil {
			caHash = p.cfg.CAHashFunc()
		}
		noProxy := p.noProxy()
		if strings.TrimSpace(req.Header.Get(noProxyHostsHeader)) != "1" {
			noProxy = slices.DeleteFunc(slices.Clone(noProxy), func(e string) bool { return e == presets.ReleaseAssetsHost })
		}
		lines := presets.RefreshSetupLines(tokCreds, caHash, noProxy)
		credsView := make([]setupCredentialView, 0, len(tokCreds))
		for _, c := range tokCreds {
			credsView = append(credsView, setupCredentialView{ID: c.ID, Preset: presets.PresetOf(c), Label: c.Label, Env: nonNil(c.Env)})
		}
		return answer(http.StatusOK, struct {
			Lines       []string              `json:"lines"`
			Credentials []setupCredentialView `json:"credentials"`
		}{lines, credsView})
	case tokenPath:
		return answer(http.StatusOK, p.tokenReply(tok))
	case agentsPath:
		var agents []string
		if p.cfg.Agents != nil {
			agents = p.cfg.Agents()
		}
		return answer(http.StatusOK, struct {
			Agents      []string `json:"agents"`
			VaultOrigin string   `json:"vault_origin,omitempty"`
		}{nonNil(agents), p.cfg.VaultOrigin})
	case releasesPath:
		return refuse(keysReleaseAsks, "")
	case enrollIntentPath:
		return p.serveMCPEnrollIntent(body, tok, answer, refuse)
	case pgTargetOffersPath:
		if s.ephemeral || s.isSubsession {
			return refuse(intakeRefusal{http.StatusForbidden, "forbidden", "pg target offers require a primary machine token"}, "")
		}
		if p.cfg.PGBroker == nil || p.cfg.PGTargetOffer == nil {
			return refuse(intakeRefusal{http.StatusServiceUnavailable, "pg_broker_disabled", "PostgreSQL broker is disabled (SCRO_PROXY_PG_BROKER=off)"}, "")
		}
		var target store.PGTarget
		if err := intake.DecodeStrict(body, &target); err != nil {
			return refuse(keysBadBody, err.Error())
		}
		if err := store.ValidatePGTarget(target); err != nil {
			return refuse(keysBadBody, err.Error())
		}
		offer, err := p.cfg.PGTargetOffer(target)
		if err != nil {
			if errors.Is(err, ErrVaultLocked) {
				return refuse(keysLocked, "")
			}
			if errors.Is(err, ErrPGBrokerDisabled) {
				return refuse(intakeRefusal{http.StatusServiceUnavailable, "pg_broker_disabled", "PostgreSQL broker is disabled (SCRO_PROXY_PG_BROKER=off)"}, "")
			}
			return refuse(intakeRefusal{http.StatusConflict, "pg_target_offer_refused", err.Error()}, "")
		}
		if p.cfg.VaultOrigin != "" && offer.ReviewURL == "" {
			offer.ReviewURL = strings.TrimRight(p.cfg.VaultOrigin, "/") + "/#pg-target=" + offer.OfferID
		}
		return answer(http.StatusOK, offer)
	case sshKeyOffersPath, sshKeyOfferResultPath, sshTargetOffersPath, sshTargetOfferResultPath:
		return p.serveSSHOffers(req.RequestURI, body, s, sender, answer, refuse)
	case offersPath:
		var rep replaceOfferBody
		if err := intake.DecodeStrict(body, &rep); err == nil {
			defer clear(rep.Ciphertext)
			if rep.Replaces == "" {
				return refuse(keysBadBody, "replaces must name a stored credential id")
			}
			if len(rep.OfferID) != keybox.IDSize || vault.CheckSealed(rep.Enc, rep.Ciphertext) != nil {
				return refuse(keysBadOffer, "")
			}
			stored, ok := p.storedCredentialByID(rep.Replaces)
			if !ok {
				return refuse(intakeRefusal{http.StatusNotFound, "not_found", "no stored credential with id " + rep.Replaces}, "")
			}
			if stored.SSH != nil {
				return refuse(keysBadBody, "an SSH key is not replaced in place: run scro ssh key create with a new id, install its public key, then delete the old one on the vault page")
			}
			wantPreset := presets.PresetOf(stored)
			if wantPreset == "" {
				wantPreset = presets.Custom
			}
			if rep.Preset != wantPreset {
				return refuse(keysBadBody, "replaces preset must match the stored credential's preset ("+wantPreset+")")
			}
			sealsGoogle := slices.ContainsFunc(stored.Inject, func(i store.Injection) bool { return i.Scheme == store.SchemeGoogleOAuth })
			if err := keybox.CheckRoots(stored.Gate, sealsGoogle, rep.GoogleRoot, rep.AzureRoot); err != nil {
				return refuse(keysBadBody, err.Error())
			}
			o, err := p.cfg.Keys.Send(keybox.Offer{
				ID: rep.OfferID, Preset: rep.Preset, Replaces: stored.ID, GoogleRoot: rep.GoogleRoot, AzureRoot: rep.AzureRoot,
				Enc: rep.Enc, Ciphertext: rep.Ciphertext, SealedSHA256: vault.SealedSHA256(rep.Enc, rep.Ciphertext), Sender: sender,
			}, vault.OfferCode)
			if err != nil {
				return fail(err)
			}
			return answer(http.StatusCreated, struct {
				OfferID   webauthn.Base64URL `json:"offer_id"`
				Code      string             `json:"code"`
				For       []string           `json:"for"`
				ExpiresAt time.Time          `json:"expires_at"`
				Answers   *answersView       `json:"answers"`
			}{o.ID, o.Code, nonNil(o.For), o.ExpiresAt, p.answersOf(o)})
		}
		var in offerBody
		if err := intake.DecodeStrict(body, &in); err != nil {
			return refuse(keysBadBody, "")
		}
		defer clear(in.Ciphertext)
		if len(in.OfferID) != keybox.IDSize || vault.CheckSealed(in.Enc, in.Ciphertext) != nil {
			return refuse(keysBadOffer, "")
		}
		agents, regions, refused, detail := p.checkOfferBody(in)
		if refused != nil {
			return refuse(*refused, detail)
		}
		o := in.proposal(agents, regions)
		o.ID, o.Enc, o.Ciphertext, o.SealedSHA256, o.Sender = in.OfferID, in.Enc, in.Ciphertext, vault.SealedSHA256(in.Enc, in.Ciphertext), sender
		o, err := p.cfg.Keys.Send(o, vault.OfferCode)
		if err != nil {
			return fail(err)
		}
		return answer(http.StatusCreated, struct {
			OfferID   webauthn.Base64URL `json:"offer_id"`
			Code      string             `json:"code"`
			For       []string           `json:"for"`
			ExpiresAt time.Time          `json:"expires_at"`
			Answers   *answersView       `json:"answers"`
		}{o.ID, o.Code, nonNil(o.For), o.ExpiresAt, p.answersOf(o)})
	case offerCheckPath:
		var rep replaceCheckBody
		if err := intake.DecodeStrict(body, &rep); err == nil {
			if rep.Replace == "" {
				return refuse(keysBadBody, "replace must name a stored credential id")
			}
			stored, ok := p.storedCredentialByID(rep.Replace)
			if !ok {
				return refuse(intakeRefusal{http.StatusNotFound, "not_found", "no stored credential with id " + rep.Replace}, "")
			}
			preset := presets.PresetOf(stored)
			if preset == "" {
				preset = presets.Custom
			}
			return answer(http.StatusOK, struct {
				ID         string `json:"id"`
				Preset     string `json:"preset"`
				Label      string `json:"label"`
				SecretKind string `json:"secret_kind"`
				// SecretFields are the names of the secret fields the new key
				// holds, absent unless SecretKind is fields.
				SecretFields []string `json:"secret_fields,omitempty"`
			}{stored.ID, preset, stored.Label, secretKindOf(stored, preset), stored.SecretFields()})
		}
		var in offerCheckBody
		if err := intake.DecodeStrict(body, &in); err != nil {
			return refuse(keysBadBody, "")
		}
		forAgents := make([]string, 0, len(in.For))
		for _, a := range in.For {
			lower := strings.ToLower(a)
			if !agentIDShape.MatchString(lower) {
				return refuse(keysBadBody, "for holds a machine name outside the machine name rule")
			}
			forAgents = append(forAgents, lower)
		}
		forAgents = sortedUnique(forAgents)
		if in.Preset != "" && in.Preset != presets.Custom && in.Preset != mcp.Gate {
			preset, ok := presets.Named(in.Preset)
			if !ok {
				return refuse(noPreset(), "")
			}
			if problem := checkOfferGate(in.Gate, preset, in.Allow); problem != "" {
				return refuse(keysBadBody, problem)
			}
			if problem := checkOfferPlaceholderFormat(in.Preset, in.PlaceholderFormat); problem != "" {
				return refuse(keysBadBody, problem)
			}
			if problem := checkPresetNames(in.customFields); problem != "" {
				return refuse(keysBadNames, problem)
			}
			if code, credID, msg := p.cfg.Keys.CheckOfferOverlap(in.Preset, in.Env, forAgents); code != "" {
				p.logRequest(l, "keys", http.StatusConflict, msg)
				writeIntakeJSON(bw, req, http.StatusConflict, map[string]string{"error": code, "message": "scro: " + msg, "credential_id": credID}, true)
				return false
			}
			return answer(http.StatusOK, struct{}{})
		}
		preset := in.Preset
		if preset == "" {
			preset = presets.Custom
		}
		if problem := checkOfferGate(in.Gate, presets.Preset{Name: preset}, in.Allow); problem != "" {
			return refuse(keysBadBody, problem)
		}
		if problem := checkOfferPlaceholderFormat(preset, in.PlaceholderFormat); problem != "" {
			return refuse(keysBadBody, problem)
		}
		if err := p.cfg.Keys.CheckCustomOffer(in.customFields.offerWithPreset(preset, in.PlaceholderFormat, in.Allow)); err != nil {
			return refuse(keysBadCustom, err.Error())
		}
		if code, credID, msg := p.cfg.Keys.CheckOfferOverlap(preset, in.Env, forAgents); code != "" {
			p.logRequest(l, "keys", http.StatusConflict, msg)
			writeIntakeJSON(bw, req, http.StatusConflict, map[string]string{"error": code, "message": "scro: " + msg, "credential_id": credID}, true)
			return false
		}
		return answer(http.StatusOK, struct{}{})
	case batchPath, batchCheckPath:
		return p.serveBatch(req.RequestURI, body, sender, answer, refuse, fail)
	case offerResultPath:
		var in struct {
			OfferID webauthn.Base64URL `json:"offer_id"`
		}
		if err := intake.DecodeStrict(body, &in); err != nil {
			return refuse(keysBadBody, "")
		}
		o, err := p.cfg.Keys.Result(in.OfferID, tok.ID)
		if err != nil {
			return fail(err)
		}
		v := offerResultView{State: o.State.String(), Agents: []string{}, Env: []string{}}
		if o.Result != nil {
			v.CredentialID, v.Agents, v.Env = o.Result.CredentialID, nonNil(o.Result.Agents), nonNil(o.Result.Env)
		}
		if o.Batch != nil {
			for _, r := range o.Batch.Results {
				v.Credentials = append(v.Credentials, storedCredentialView{r.CredentialID, nonNil(r.Agents), nonNil(r.Env)})
			}
		}
		return answer(http.StatusOK, v)
	default:
		return p.serveRequests(req.RequestURI, body, tok, sender, answer, refuse, fail)
	}
}

type setupCredentialView struct {
	ID     string   `json:"id"`
	Preset string   `json:"preset"`
	Label  string   `json:"label"`
	Env    []string `json:"env"`
}

type offerResultView struct {
	State        string   `json:"state"`
	CredentialID string   `json:"credential_id"`
	Agents       []string `json:"agents"`
	Env          []string `json:"env"`
	// Credentials are what a stored batch offer became, one per entry in
	// order; absent from any other result.
	Credentials []storedCredentialView `json:"credentials,omitempty"`
}

type storedCredentialView struct {
	CredentialID string   `json:"credential_id"`
	Agents       []string `json:"agents"`
	Env          []string `json:"env"`
}

type tokenReplyBody struct {
	Token       tokenInfo         `json:"token"`
	Credentials []tokenCredential `json:"credentials"`
}

type tokenInfo struct {
	ID        string     `json:"id"`
	AgentID   string     `json:"agent_id"`
	Label     string     `json:"label"`
	ExpiresAt time.Time  `json:"expires_at"`
	BoundAt   *time.Time `json:"bound_at"`
}

type tokenUpstream struct {
	LastStatus               int        `json:"last_status"`
	LastAt                   time.Time  `json:"last_at"`
	Last401At                *time.Time `json:"last_401_at"`
	Last401MissingPermission string     `json:"last_401_missing_permission,omitempty"`
}

type tokenCredential struct {
	ID          string         `json:"id"`
	Status      string         `json:"status"`
	Preset      string         `json:"preset,omitempty"`
	Gate        string         `json:"gate,omitempty"`
	Group       string         `json:"group,omitempty"`
	Label       string         `json:"label,omitempty"`
	Env         []string       `json:"env,omitempty"`
	Placeholder string         `json:"placeholder,omitempty"`
	Hosts       []string       `json:"hosts,omitempty"`
	UpdatedAt   *time.Time     `json:"updated_at,omitempty"`
	Upstream    *tokenUpstream `json:"upstream,omitempty"`
}

// tokenReply builds GET /v1/token for tok alone.
// Never includes secrets, ciphertext, MACs, stamps, injections, allow paths,
// deny rules, or any other token.
func (p *Proxy) tokenReply(tok store.Token) tokenReplyBody {
	var boundAt *time.Time
	if !tok.BoundAt.IsZero() {
		t := tok.BoundAt.UTC()
		boundAt = &t
	}
	stored := map[string]store.Credential{}
	for _, c := range p.cfg.Credentials.Credentials() {
		stored[c.ID] = c
	}
	creds := make([]tokenCredential, 0, len(tok.Credentials))
	for _, id := range tok.Credentials {
		c, ok := stored[id]
		if !ok {
			creds = append(creds, tokenCredential{ID: id, Status: "deleted"})
			continue
		}
		preset := ""
		if named := presets.Of(c); len(named) > 0 {
			preset = named[0].Name
		}
		var hosts []string
		for _, r := range slices.Concat(c.Allow, c.Ask) {
			hosts = append(hosts, r.Host)
		}
		if c.Gate == "pg" && p.cfg.PGBroker != nil {
			hosts = append(hosts, "pg.scro.agent")
		}
		if c.SSH != nil && p.cfg.SSHBroker != nil {
			hosts = append(hosts, sshbroker.VirtualHost)
		}
		hosts = sortedUnique(hosts)
		var updatedAt *time.Time
		if !c.UpdatedAt.IsZero() {
			t := c.UpdatedAt.UTC()
			updatedAt = &t
		}
		creds = append(creds, tokenCredential{
			ID:          c.ID,
			Status:      "stored",
			Preset:      preset,
			Gate:        c.Gate,
			Group:       c.Group,
			Label:       c.Label,
			Env:         slices.Clone(c.Env),
			Placeholder: presets.PlaceholderOf(c),
			Hosts:       hosts,
			UpdatedAt:   updatedAt,
			Upstream:    p.upstreamFor(c.ID, c.Stamp()),
		})
	}
	return tokenReplyBody{
		Token: tokenInfo{
			ID:        tok.ID,
			AgentID:   tok.CanonicalAgentID(),
			Label:     tok.Label,
			ExpiresAt: tok.ExpiresAt.UTC(),
			BoundAt:   boundAt,
		},
		Credentials: creds,
	}
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}
