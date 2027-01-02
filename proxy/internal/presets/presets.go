// Package presets holds templates of allow rules, deny rules and injections
// for one service each. Pure: no I/O.
package presets

import (
	"fmt"
	"net/url"
	"slices"
	"strings"

	"github.com/dsfaccini/scro/proxy/internal/allowlist"
	"github.com/dsfaccini/scro/proxy/internal/gcp"
	"github.com/dsfaccini/scro/proxy/internal/railway"
	"github.com/dsfaccini/scro/proxy/internal/sigv4"
	"github.com/dsfaccini/scro/proxy/internal/slack"
	"github.com/dsfaccini/scro/proxy/internal/store"
)

// Preset is a template of allow rules, deny rules and injections for one service.
type Preset struct {
	Name string
	// Title is the preset's display name, which the vault page shows and
	// the notices name (docs/design/key-onboarding.md §4.5).
	Title  string
	Allow  []allowlist.Rule
	Ask    []allowlist.Rule
	Deny   []allowlist.Rule
	Inject []store.Injection
	// Env are the environment variable names the service's CLI or SDK reads its
	// key from, sorted: the placeholder names a credential from this preset
	// starts with (D160).
	Env []string
	// Placeholder is the fake value the setup lines give each placeholder
	// name; empty means DefaultPlaceholder. A CLI or SDK that checks a key's
	// shape needs one it accepts (D163).
	Placeholder string
	// PlaceholderFormat is the optional placeholder shape override ("" for
	// default, "jwt" for unsigned 3-segment JWT). Empty on all built-in
	// presets so existing placeholders and setup_lines.json stay unchanged.
	PlaceholderFormat string
	// Setup are the shell lines an agent machine needs, besides HTTPS_PROXY,
	// the CA lines and the placeholders, when a token uses a credential on one
	// of the preset's hosts (D163).
	Setup []string
	// HostEnv are environment variable names, first one wins, that hold a base
	// URL the service's SDK sends to instead of the preset's hosts. The .env
	// import reads the host of the first one the file sets and puts that one
	// host in place of the preset's hosts; the proxy process never reads it.
	HostEnv []string
	// Gate is the gate id the preset's credentials carry (C4), by
	// store.ValidateGate; empty for none. A credential whose allow rules name
	// one of the preset's hosts must carry it.
	Gate string
	// SecretPage is the provider's page where the person creates the secret of
	// a credential from this preset, prefilled where the provider allows; the
	// vault page links it from the credential form. Empty for none.
	SecretPage string
	// SecretPageFor builds the secret page from the params a credential
	// request carries, which an agent writes: it decodes them strictly, refuses
	// any it does not know with ErrSecretPageParams, and builds the URL from
	// the preset's own base, never from the agent's text. The vault page links
	// the result from the request's screen. Nil for a preset whose secret page
	// takes none.
	SecretPageFor func(params []byte) (string, error)
	// HostParams names the host params the preset's host templates hold, such
	// as {r} in bedrock-runtime.{r}.amazonaws.com, each with the pattern its
	// value matches, which Go and JavaScript read alike. The vault page fills
	// them in; credential.put sees only real hosts. Nil for a preset with no
	// host template.
	HostParams map[string]string
	// MintNotes are the preset's routes that answer a secret which works
	// without scro, or start a call whose audio flows outside scro; the vault
	// page warns of each (docs/design/websocket.md §8.3). Nil for none.
	MintNotes []MintNote
	// DenyNotes say why the preset denies a route and what the agent can do
	// instead; the proxy process puts them in the refusal of a request that
	// one of these deny rules refuses. The vault page never reads them. Nil
	// for none.
	DenyNotes []DenyNote
}

// MintKind says how long the secret of a mint note's route works.
type MintKind string

const (
	// MintCapped: the request names the lifetime, and the proxy process
	// refuses one over the lifetime cap (docs/design/websocket.md §8.1).
	MintCapped MintKind = "capped"
	// MintFixed: the provider fixes a short lifetime (§8.2).
	MintFixed MintKind = "fixed"
	// MintUnbounded: the lifetime is long or unknown, and the preset denies
	// the route (§8.3).
	MintUnbounded MintKind = "unbounded"
	// MintCall: the route starts a call whose audio flows between the client
	// and the provider outside scro, for the life of the call.
	MintCall MintKind = "call"
)

// MintNote is what a preset says about one route that answers a secret
// which works without scro.
type MintNote struct {
	Method string `json:"method"`
	Host   string `json:"host"`
	// Path is a pattern in the rules' syntax.
	Path string   `json:"path"`
	Kind MintKind `json:"kind"`
	// Seconds is how long the secret works: the lifetime cap for a capped
	// route, the lifetime for a fixed one, for an unbounded one the
	// provider's default, and for a call the longest a call lasts; 0 when
	// unknown.
	Seconds int `json:"seconds"`
}

// DenyNote is what a preset says about one of its deny rules, for the agent
// whose request it refuses: why the rule is there and what to do instead.
type DenyNote struct {
	// Rule is one of the preset's deny rules, as written there.
	Rule allowlist.Rule
	// Why is the reason, as a clause: "it answers a secret that ...".
	Why string
	// Instead is what the agent can do instead, as a clause; empty for
	// nothing.
	Instead string
}

// DenyNoteFor returns p's note on r, a deny rule as a credential stores it: the
// note's own rule, with any host template filled in.
func (p Preset) DenyNoteFor(r allowlist.Rule) (DenyNote, bool) {
	for _, n := range p.DenyNotes {
		if _, ok := p.bind(n.Rule.Host, r.Host); ok && slices.Equal(n.Rule.Methods, r.Methods) && n.Rule.Path == r.Path {
			return n, true
		}
	}
	return DenyNote{}, false
}

// DefaultPlaceholder is the placeholder value of a preset that names none.
const DefaultPlaceholder = "scro"

// PlaceholderValue returns p's placeholder value.
func (p Preset) PlaceholderValue() string {
	if p.Placeholder == "" {
		return DefaultPlaceholder
	}
	return p.Placeholder
}

// jwtIncompatiblePresets lists presets whose client parser or protocol
// disambiguation requires a non-JWT placeholder shape:
//   - aws, cloudflare-r2: SigV4 access key IDs
//   - slack, slack-user: xoxb-/xoxp- prefix selects bot vs user preset
//   - mcp, mcp-oauth: dynamic scro-mcp- OAuth 2.1 placeholder
//   - pydantic-ai-gateway: client parses region from pylf_v1_{region}_scro
var jwtIncompatiblePresets = map[string]bool{
	"aws":                 true,
	"cloudflare-r2":       true,
	"slack":               true,
	"slack-user":          true,
	"mcp":                 true,
	"mcp-oauth":           true,
	"pydantic-ai-gateway": true,
}

// SupportsJWTPlaceholder reports whether p allows opt-in JWT-shaped
// placeholders.
func (p Preset) SupportsJWTPlaceholder() bool {
	if jwtIncompatiblePresets[p.Name] {
		return false
	}
	if p.Gate == sigv4.Gate || p.Gate == slack.Gate || p.Gate == "mcp" {
		return false
	}
	for _, inj := range p.Inject {
		switch inj.Scheme {
		case store.SchemeSigV4, store.SchemeMCPOAuth, store.SchemePGPassword:
			return false
		}
	}
	return true
}

// SupportsJWTPlaceholder reports whether presetName allows opt-in JWT-shaped
// placeholders. Custom and unknown presets default to true only when presetName
// is Custom; unknown names return false.
func SupportsJWTPlaceholder(presetName string) bool {
	if presetName == "" || jwtIncompatiblePresets[presetName] {
		return false
	}
	if presetName == Custom {
		return true
	}
	p, ok := Named(presetName)
	if !ok {
		return false
	}
	return p.SupportsJWTPlaceholder()
}

// CheckPlaceholderFormatEligibility checks whether format is permitted for a
// credential with the given gate, rules, injections, and fields. When
// store.EffectivePlaceholderFormat(format) is not "jwt", it returns nil.
func CheckPlaceholderFormatEligibility(format, gate string, allow, ask, deny []allowlist.Rule, inject []store.Injection, fields []store.Field) error {
	if store.EffectivePlaceholderFormat(format) != store.PlaceholderFormatJWT {
		return nil
	}
	switch gate {
	case sigv4.Gate, slack.Gate, "mcp", "pg":
		return fmt.Errorf("JWT-shaped placeholder is not allowed for gate %s", gate)
	}
	for _, inj := range inject {
		switch inj.Scheme {
		case store.SchemeSigV4, store.SchemeMCPOAuth, store.SchemePGPassword:
			return fmt.Errorf("JWT-shaped placeholder is not allowed for injection scheme %s", inj.Scheme)
		}
	}
	for _, p := range Of(store.Credential{Allow: allow, Ask: ask, Deny: deny, Inject: inject, Gate: gate, Fields: fields}) {
		if !p.SupportsJWTPlaceholder() {
			return fmt.Errorf("JWT-shaped placeholder is not allowed for preset %s", p.Name)
		}
	}
	for _, r := range slices.Concat(allow, ask, deny) {
		if isPydanticGatewayHost(r.Host) {
			return fmt.Errorf("JWT-shaped placeholder is not allowed for preset pydantic-ai-gateway")
		}
	}
	for _, inj := range inject {
		if isPydanticGatewayHost(inj.Host) {
			return fmt.Errorf("JWT-shaped placeholder is not allowed for preset pydantic-ai-gateway")
		}
	}
	return nil
}

// RequestSecretPage is the secret page of a credential request of p that
// carries params, by p.SecretPageFor. A preset whose secret page takes no
// params refuses any.
func (p Preset) RequestSecretPage(params []byte) (string, error) {
	if p.SecretPageFor == nil {
		return "", fmt.Errorf("%w: the secret page of %s takes none", ErrSecretPageParams, p.Name)
	}
	return p.SecretPageFor(params)
}

const (
	githubAPI     = "api.github.com"
	githubUploads = "uploads.github.com"
	githubWeb     = "github.com"
)

func rule(host string, methods []string, path string) allowlist.Rule {
	return allowlist.Rule{Host: host, Methods: append([]string(nil), methods...), Path: path}
}

var (
	anyMethod = []string{"*"}
	get       = []string{"GET"}
	post      = []string{"POST"}
	// writeMethods are the methods that create or change a grant; DELETE,
	// which removes one, stays allowed.
	writeMethods = []string{"POST", "PUT", "PATCH"}
	// websocket makes an allow rule's route a socket route: it matches a
	// WebSocket upgrade there, and nothing else (docs/design/websocket.md §3).
	websocket = []string{allowlist.MethodWebSocket}
)

// Hosts returns the canonical host:port of every host p names in an allow
// rule, a deny rule or an injection (D92). A host template is not a host.
func (p Preset) Hosts() []string {
	var names []string
	for _, r := range p.Allow {
		names = append(names, r.Host)
	}
	for _, r := range p.Ask {
		names = append(names, r.Host)
	}
	for _, r := range p.Deny {
		names = append(names, r.Host)
	}
	for _, i := range p.Inject {
		names = append(names, i.Host)
	}
	var out []string
	for _, n := range names {
		if h, err := allowlist.CanonicalHost(n); err == nil && !slices.Contains(out, h) {
			out = append(out, h)
		}
	}
	return out
}

// Naming returns the presets, in All's order, that name a host one of allow's
// rules names, or whose host templates it fills, and, for a preset without a
// gate, that inject as inject does on each host both name: the presets whose
// placeholder and setup lines apply to a credential with those allow rules
// and injections (D163). Two presets on one host, such as anthropic and
// claude-code, differ in their injection there, and so do Railway's two,
// whose credentials one token may hold side by side (docs/design/railway.md
// §7.1); another gate's presets stay named by host, since the gate covers
// the host. A host of the sigv4 host table names the preset aws, as every
// credential on one carries the AWS gate. Google's token host, which the
// presets gcp and google-workspace share, names a preset only when no rule
// names another host. A preset whose hosts are whatever host a person names
// (AnyHost) is never named by host.
func Naming(allow []allowlist.Rule, inject []store.Injection) []Preset {
	var hosts []string
	for _, r := range allow {
		if h, err := allowlist.CanonicalHost(r.Host); err == nil {
			hosts = append(hosts, h)
		}
	}
	if other := slices.DeleteFunc(slices.Clone(hosts), func(h string) bool { return h == gcp.TokenHost+":443" }); len(other) > 0 {
		hosts = other
	}
	var out []Preset
	for _, p := range All() {
		if p.AnyHost() {
			continue
		}
		if slices.ContainsFunc(hosts, func(h string) bool {
			_, table := sigv4.Lookup(h)
			return p.names(h) || p.Gate == sigv4.Gate && table
		}) && (p.Gate != "" && p.Gate != railway.Gate || p.injectsAs(inject)) {
			out = append(out, p)
		}
	}
	return out
}

// Of returns the presets c is of, in All's order: those Naming finds for its
// rules and injections. Slack's two presets share both, so there c's
// placeholder tells them apart, and one that starts as neither's leaves both.
// A credential with the gate of a preset whose hosts are whatever host a person
// names is of that preset alone, whatever else its host names.
func Of(c store.Credential) []Preset {
	if c.Gate != "" {
		for _, p := range All() {
			if p.AnyHost() && p.Gate == c.Gate {
				return []Preset{p}
			}
		}
	}
	kind := slack.KindOfPlaceholder(c.Placeholder)
	return slices.DeleteFunc(Naming(slices.Concat(c.Allow, c.Ask), c.Inject), func(p Preset) bool {
		return p.Gate == slack.Gate && kind != slack.KindAny && slack.KindOfPlaceholder(p.Placeholder) != kind
	})
}

// injectsAs reports whether p injects as inject does, by scheme and header
// name, on each host p and inject both name.
func (p Preset) injectsAs(inject []store.Injection) bool {
	for _, i := range inject {
		h, err := allowlist.CanonicalHost(i.Host)
		if err != nil {
			continue
		}
		for _, q := range p.Inject {
			if qh, err := allowlist.CanonicalHost(q.Host); err == nil && qh == h && (q.Scheme != i.Scheme || !strings.EqualFold(q.Name, i.Name)) {
				return false
			}
		}
	}
	return true
}

// Gates returns the distinct gates the presets name, sorted: the gates the
// proxy process knows.
func Gates() []string {
	var out []string
	for _, p := range All() {
		if p.Gate != "" && !slices.Contains(out, p.Gate) {
			out = append(out, p.Gate)
		}
	}
	slices.Sort(out)
	return out
}

// GatedHosts maps the canonical host:port of every host a preset with a gate
// names to that gate. TestGates pins that no host belongs to two gates, or to a
// preset with a gate and one without, but for Google's token host: the gates
// gcp and googleworkspace share it, the proxy process answers it itself, and
// the map gives gcp.
func GatedHosts() map[string]string {
	out := map[string]string{}
	for _, p := range All() {
		if p.Gate == "" {
			continue
		}
		for _, h := range p.Hosts() {
			if _, taken := out[h]; !taken {
				out[h] = p.Gate
			}
		}
	}
	return out
}

// All returns every preset, in the order the vault page lists them. Each call
// returns fresh slices.
func All() []Preset {
	return []Preset{
		GitHub(), AWS(), GCP(), GoogleWorkspace(), GoogleSearchConsole(), Azure(), OpenAI(), Anthropic(), ClaudeCode(), Gemini(), Groq(), Mistral(), Cohere(), OpenRouter(), HuggingFace(), DeepSeek(),
		Cerebras(), Fireworks(), Together(), DeepInfra(), MoonshotAI(), XAI(), ZAI(), ZAICodingPlan(), MiniMax(), TypeSafe(), PydanticAIGateway(), Refuseless(), OrcaRouter(), Meta(),
		Logfire(), LogfireRead(), Tavily(), Tinify(), Pinecone(), ElevenLabs(), FishAudio(), Cloudflare(), CloudflareR2(), HetznerCloud(), Scaleway(), Tailscale(), Railway(), RailwayProject(), Fly(), Slack(), SlackUser(), Vultr(), E2B(), Polar(), PolarSandbox(), Fal(), Vercel(), PlanetScale(), ScrapeCreators(), Agent37(), NPM(), PyPI(), TestPyPI(), CratesIO(), MCP(), SSBroker(),
	}
}

// GitHub returns the GitHub preset: the REST and GraphQL API, release asset
// uploads, and git smart HTTP. Each call returns fresh slices.
func GitHub() Preset {
	return Preset{
		Name:  "github",
		Title: "GitHub",
		Allow: []allowlist.Rule{
			rule(githubAPI, anyMethod, "/**"),
			// https://docs.github.com/en/rest/releases/assets#upload-a-release-asset
			rule(githubUploads, post, "/repos/*/*/releases/*/assets"),
			// Git smart HTTP: https://git-scm.com/docs/http-protocol
			rule(githubWeb, get, "/*/*/info/refs"),
			rule(githubWeb, post, "/*/*/git-upload-pack"),
			rule(githubWeb, post, "/*/*/git-receive-pack"),
		},
		Deny: githubDeny(),
		Inject: []store.Injection{
			{Host: githubAPI, Scheme: store.SchemeToken},
			{Host: githubUploads, Scheme: store.SchemeToken},
			{Host: githubWeb, Scheme: store.SchemeBasic, Name: "x-access-token"},
		},
		// gh reads GH_TOKEN before GITHUB_TOKEN (gh help environment).
		Env:        []string{"GH_TOKEN"},
		Gate:       "github",
		SecretPage: githubSecretPage(),
		// git verifies the proxy process's leaf and the TLS proxy with these and sends
		// the proxy credentials only with basic auth named (D95).
		Setup: []string{
			`export GIT_SSL_CAINFO="$SSL_CERT_FILE"`,
			`export GIT_PROXY_SSL_CAINFO="$SSL_CERT_FILE"`,
			"export GIT_HTTP_PROXY_AUTHMETHOD=basic",
		},
	}
}

// githubTokenPermissions are the repository permissions GitHub's secret page
// asks for, each at write: what the setup guide advises
// (gate/docs/getting-started.md), and never Workflows, so GitHub refuses a
// push that changes a workflow. GitHub adds metadata read. The canary's token
// asks more, from its own list (gate/scripts/canary/src/permissions.ts).
var githubTokenPermissions = []string{"contents", "pull_requests", "issues"}

const githubTokensPath = "/settings/personal-access-tokens"

// GitHubTokenEditPage is GitHub's fine-grained personal access tokens page,
// where the person opens an existing token to add a repository permission.
func GitHubTokenEditPage() string {
	u := url.URL{Scheme: "https", Host: githubWeb, Path: githubTokensPath}
	return u.String()
}

// githubSecretPage is GitHub's new fine-grained token page with the name,
// description and githubTokenPermissions filled in, per "Pre-filling
// fine-grained personal access token details using URL parameters" in
// https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/managing-your-personal-access-tokens.
// It sets no target_name, since the vault page does not know the owner, and no
// URL parameter sets repository access: the person picks both on GitHub's page.
func githubSecretPage() string {
	q := url.Values{
		"name":        {"scro"},
		"description": {"Held in the scro vault. Agents use it only through the scro proxy process and its GitHub gate."},
	}
	for _, p := range githubTokenPermissions {
		q.Set(p, "write")
	}
	u := url.URL{Scheme: "https", Host: githubWeb, Path: githubTokensPath + "/new", RawQuery: q.Encode()}
	return u.String()
}

// githubDeny lists every GitHub route whose response contains a new
// credential, plus routes that register a key the agent would hold outside the
// broker. Deny rules use any method where the route exists only to mint.
func githubDeny() []allowlist.Rule {
	return []allowlist.Rule{
		// GitHub App routes authenticate with an app JWT; this one returns an
		// installation access token.
		// https://docs.github.com/en/rest/apps/apps#create-an-installation-access-token-for-an-app
		rule(githubAPI, anyMethod, "/app/**"),
		// Returns the new app's client secret, webhook secret and private key.
		// https://docs.github.com/en/rest/apps/apps#create-a-github-app-from-a-manifest
		rule(githubAPI, anyMethod, "/app-manifests/**"),
		// Check, reset and scope an OAuth or app token; each returns a token.
		// https://docs.github.com/en/rest/apps/oauth-applications#check-a-token
		// https://docs.github.com/en/rest/apps/oauth-applications#reset-a-token
		// https://docs.github.com/en/rest/apps/apps#create-a-scoped-access-token
		rule(githubAPI, anyMethod, "/applications/**"),
		// OAuth Authorizations API, which created tokens; still served by older GHES.
		// https://docs.github.com/en/enterprise-server@3.0/rest/oauth-authorizations/oauth-authorizations
		rule(githubAPI, anyMethod, "/authorizations/**"),

		// Self-hosted runner registration and remove tokens, and just-in-time
		// runner configs that embed a runner credential.
		// https://docs.github.com/en/rest/actions/self-hosted-runners#create-a-registration-token-for-a-repository
		// https://docs.github.com/en/rest/actions/self-hosted-runners#create-a-remove-token-for-a-repository
		// https://docs.github.com/en/rest/actions/self-hosted-runners#create-configuration-for-a-just-in-time-runner-for-a-repository
		rule(githubAPI, anyMethod, "/repos/*/*/actions/runners/registration-token"),
		rule(githubAPI, anyMethod, "/repos/*/*/actions/runners/remove-token"),
		rule(githubAPI, anyMethod, "/repos/*/*/actions/runners/generate-jitconfig"),
		// https://docs.github.com/en/rest/actions/self-hosted-runners#create-a-registration-token-for-an-organization
		// https://docs.github.com/en/rest/actions/self-hosted-runners#create-a-remove-token-for-an-organization
		// https://docs.github.com/en/rest/actions/self-hosted-runners#create-configuration-for-a-just-in-time-runner-for-an-organization
		rule(githubAPI, anyMethod, "/orgs/*/actions/runners/registration-token"),
		rule(githubAPI, anyMethod, "/orgs/*/actions/runners/remove-token"),
		rule(githubAPI, anyMethod, "/orgs/*/actions/runners/generate-jitconfig"),
		// https://docs.github.com/en/enterprise-cloud@latest/rest/actions/self-hosted-runners#create-a-registration-token-for-an-enterprise
		// https://docs.github.com/en/enterprise-cloud@latest/rest/actions/self-hosted-runners#create-a-remove-token-for-an-enterprise
		// https://docs.github.com/en/enterprise-cloud@latest/rest/actions/self-hosted-runners#create-configuration-for-a-just-in-time-runner-for-an-enterprise
		rule(githubAPI, anyMethod, "/enterprises/*/actions/runners/registration-token"),
		rule(githubAPI, anyMethod, "/enterprises/*/actions/runners/remove-token"),
		rule(githubAPI, anyMethod, "/enterprises/*/actions/runners/generate-jitconfig"),

		// Codespaces. GET /user/codespaces/{name}?internal=true returns
		// connection and tunnel tokens (gh cli internal/codespaces/api), and a
		// codespace holds a GitHub token for its owner. The query is ignored for
		// matching, so every codespace route is denied.
		// https://docs.github.com/en/rest/codespaces/codespaces
		// https://docs.github.com/en/rest/codespaces/organizations
		rule(githubAPI, anyMethod, "/user/codespaces/**"),
		rule(githubAPI, anyMethod, "/repos/*/*/codespaces/**"),
		rule(githubAPI, anyMethod, "/orgs/*/codespaces/**"),
		rule(githubAPI, anyMethod, "/orgs/*/members/*/codespaces/**"),
		// Internal Codespaces API that returns connection tokens.
		rule(githubAPI, anyMethod, "/vscs_internal/**"),

		// Internal Copilot API: GET /copilot_internal/v2/token returns a Copilot token.
		rule(githubAPI, anyMethod, "/copilot_internal/**"),

		// Keys the agent would hold and use outside the proxy process (scro
		// docs/actions.md, credential.write). Listing stays allowed.
		// https://docs.github.com/en/rest/users/keys#create-a-public-ssh-key-for-the-authenticated-user
		// https://docs.github.com/en/rest/deploy-keys/deploy-keys#create-a-deploy-key
		// https://docs.github.com/en/rest/users/ssh-signing-keys#create-a-ssh-signing-key-for-the-authenticated-user
		// https://docs.github.com/en/rest/users/gpg-keys#create-a-gpg-key-for-the-authenticated-user
		rule(githubAPI, post, "/user/keys"),
		rule(githubAPI, post, "/repos/*/*/keys"),
		rule(githubAPI, post, "/user/ssh_signing_keys"),
		rule(githubAPI, post, "/user/gpg_keys"),

		// Standing access for another account: collaborators, invitations, org
		// and team membership. It outlives the window and bypasses the proxy process
		// (DECISIONS.md D46).
		// https://docs.github.com/en/rest/collaborators/collaborators#add-a-repository-collaborator
		// https://docs.github.com/en/rest/collaborators/invitations#update-a-repository-invitation
		// https://docs.github.com/en/rest/orgs/members#create-an-organization-invitation
		// https://docs.github.com/en/rest/orgs/members#set-organization-membership-for-a-user
		// https://docs.github.com/en/rest/teams/members#add-or-update-team-membership-for-a-user
		// https://docs.github.com/en/rest/teams/teams#add-or-update-team-repository-permissions
		rule(githubAPI, writeMethods, "/repos/*/*/collaborators/*"),
		rule(githubAPI, writeMethods, "/repos/*/*/invitations/*"),
		rule(githubAPI, writeMethods, "/orgs/*/invitations"),
		rule(githubAPI, writeMethods, "/orgs/*/memberships/*"),
		rule(githubAPI, writeMethods, "/orgs/*/teams/*/memberships/*"),
		rule(githubAPI, writeMethods, "/orgs/*/teams/*/repos/*/*"),
		// Webhooks are a persistent exfiltration channel.
		// https://docs.github.com/en/rest/repos/webhooks#create-a-repository-webhook
		// https://docs.github.com/en/rest/orgs/webhooks#create-an-organization-webhook
		rule(githubAPI, writeMethods, "/repos/*/*/hooks/**"),
		rule(githubAPI, writeMethods, "/orgs/*/hooks/**"),
		// Repository transfer moves the repo to another owner.
		// https://docs.github.com/en/rest/repos/repos#transfer-a-repository
		rule(githubAPI, anyMethod, "/repos/*/*/transfer"),
		// Adds a repository to an app installation.
		// https://docs.github.com/en/rest/apps/installations#add-a-repository-to-an-app-installation
		rule(githubAPI, writeMethods, "/user/installations/*/repositories/*"),

		// OAuth web and device flows return access tokens.
		// https://docs.github.com/en/apps/oauth-apps/building-oauth-apps/authorizing-oauth-apps
		rule(githubWeb, anyMethod, "/login/**"),
		// Git LFS batch responses carry short-lived transfer tokens.
		// https://github.com/git-lfs/git-lfs/blob/main/docs/api/batch.md
		rule(githubWeb, anyMethod, "/*/*/info/lfs/**"),
	}
}
