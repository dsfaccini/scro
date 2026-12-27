package presets

import (
	"github.com/dsfaccini/scro/proxy/internal/allowlist"
	"github.com/dsfaccini/scro/proxy/internal/cloudflare"
	"github.com/dsfaccini/scro/proxy/internal/fly"
	"github.com/dsfaccini/scro/proxy/internal/hetzner"
	"github.com/dsfaccini/scro/proxy/internal/lifetimecap"
	"github.com/dsfaccini/scro/proxy/internal/mcp"
	"github.com/dsfaccini/scro/proxy/internal/railway"
	"github.com/dsfaccini/scro/proxy/internal/slack"
	"github.com/dsfaccini/scro/proxy/internal/ssbroker"
	"github.com/dsfaccini/scro/proxy/internal/store"
)

// Presets for API services an agent calls besides model providers. Like the
// LLM presets they allow the service's API and deny the routes that return a
// credential or manage keys, members, billing or the organization. They have
// no gate, but Cloudflare's, Railway's, Fly.io's, Hetzner Cloud's and Slack's.

const (
	logfireUS      = "logfire-us.pydantic.dev"
	logfireEU      = "logfire-eu.pydantic.dev"
	tavilyAPI      = "api.tavily.com"
	tinifyAPI      = "api.tinify.com"
	pineconeAPI    = "api.pinecone.io"
	elevenAPI      = "api.elevenlabs.io"
	cfAPI          = "api.cloudflare.com"
	hetznerAPI     = "api.hetzner.cloud"
	tsAPI          = "api.tailscale.com"
	vultrAPI       = "api.vultr.com"
	e2bAPI         = "api.e2b.app"
	polarAPI       = "api.polar.sh"
	polarSandAPI   = "sandbox-api.polar.sh"
	falRun         = "fal.run"
	falQueue       = "queue.fal.run"
	falStorage     = "rest.alpha.fal.ai"
	falAPI         = "api.fal.ai"
	vercelAPI      = "api.vercel.com"
	planetscaleAPI = "api.planetscale.com"
	scrapecreators = "api.scrapecreators.com"
	agent37API     = "api.agent37.com"
	agent37Sandbox = "sandbox.agent37.app"
	fishAudioAPI   = "api.fish.audio"
	scalewayAPI    = "api.scaleway.com"
)

// logfireInject sends a Logfire token as the whole Authorization value, as the
// logfire SDK does for write tokens (_internal/config.py: headers
// {'Authorization': token}) and read tokens (query_client.py:
// headers['authorization'] = read_token).
func logfireInject() []store.Injection {
	return []store.Injection{
		{Host: logfireUS, Scheme: store.SchemeHeader, Name: "Authorization"},
		{Host: logfireEU, Scheme: store.SchemeHeader, Name: "Authorization"},
	}
}

// Logfire returns the Logfire write token preset: OTLP export of traces,
// metrics and logs, and the token check the SDK makes at configure, on the US
// and EU hosts. The SDK picks the host from the region in the token (`pylf_v1_us_…`;
// _internal/config.py get_base_url_from_token, auth.py REGIONS) and sends
// gzipped protobuf over HTTP with requests (OTLPSpanExporter and friends at
// {base}/v1/traces, /v1/metrics, /v1/logs; LogfireCredentials.from_token GET
// /v1/info). A token with no region goes to the US host, so the default
// placeholder does; an EU project sets LOGFIRE_BASE_URL on the agent machine.
// Its allow rules name only those routes, and a read token is a separate
// preset, so a token holding both credentials still matches one per request.
// Each call returns fresh slices.
// https://pydantic.dev/docs/logfire/
func Logfire() Preset {
	var allow []allowlist.Rule
	for _, host := range []string{logfireUS, logfireEU} {
		allow = append(allow,
			rule(host, post, "/v1/traces"),
			rule(host, post, "/v1/metrics"),
			rule(host, post, "/v1/logs"),
			rule(host, get, "/v1/info"),
		)
	}
	return Preset{
		Name:   "logfire",
		Title:  "Logfire write token",
		Allow:  allow,
		Deny:   []allowlist.Rule{},
		Inject: logfireInject(),
		// _internal/config_params.py: TOKEN = ConfigParam(env_vars=['LOGFIRE_TOKEN']).
		Env: []string{"LOGFIRE_TOKEN"},
	}
}

// LogfireRead returns the Logfire read token preset: the query API, the read
// token's own info and the schema the Logfire MCP server reads, on the US and
// EU hosts. LogfireQueryClient posts SQL to /v2/query and reads
// /v1/read-token-info (query_client.py); logfire-mcp also reads /v1/schemas
// (logfire_mcp/main.py). Each call returns fresh slices.
// https://pydantic.dev/docs/logfire/manage/query-api/
func LogfireRead() Preset {
	var allow []allowlist.Rule
	for _, host := range []string{logfireUS, logfireEU} {
		allow = append(allow,
			rule(host, post, "/v2/query"),
			rule(host, get, "/v1/read-token-info"),
			rule(host, get, "/v1/schemas"),
		)
	}
	return Preset{
		Name:   "logfire-read",
		Title:  "Logfire read token",
		Allow:  allow,
		Deny:   []allowlist.Rule{},
		Inject: logfireInject(),
		// logfire-mcp reads LOGFIRE_READ_TOKEN (logfire_mcp/__main__.py).
		Env: []string{"LOGFIRE_READ_TOKEN"},
	}
}

// Tavily returns the Tavily preset: search, extract, crawl, map, research and
// usage on api.tavily.com, with the key as a bearer token (tavily-python
// tavily.py and async_tavily.py: base URL https://api.tavily.com,
// "Authorization": f"Bearer {api_key}"). A client with no key switches to
// keyless mode, so the agent machine needs the placeholder. Key generation
// lives on another host, api-key-generator.tavily.com, which is not in it.
// Each call returns fresh slices.
// https://docs.tavily.com/documentation/api-reference/openapi.json
// https://docs.tavily.com/documentation/enterprise/generate-keys
func Tavily() Preset {
	return Preset{
		Name:  "tavily",
		Title: "Tavily",
		Allow: []allowlist.Rule{rule(tavilyAPI, anyMethod, "/**")},
		Deny: []allowlist.Rule{
			// Organization-wide usage, for the org owner's key.
			// https://docs.tavily.com/documentation/enterprise/org-usage
			rule(tavilyAPI, anyMethod, "/org-usage/**"),
			// Request logs of every key in the account or organization.
			// https://docs.tavily.com/documentation/api-reference/endpoint/logs
			rule(tavilyAPI, anyMethod, "/logs/**"),
		},
		Inject: []store.Injection{{Host: tavilyAPI, Scheme: store.SchemeBearer}},
		// tavily.py: os.getenv("TAVILY_API_KEY").
		Env: []string{"TAVILY_API_KEY"},
	}
}

// Tinify returns the Tinify (TinyPNG) preset: compress with POST /shrink, then
// download or convert, resize and store the result at its output URL on the
// same host, with HTTP Basic auth, user `api` and the key as password
// (tinify-python client.py: session.auth = ('api', key)). The API reference
// names no other route. Storing to S3 or GCS sends the agent's own cloud
// credentials in the body. Each call returns fresh slices.
// https://tinypng.com/developers/reference
func Tinify() Preset {
	return Preset{
		Name:  "tinify",
		Title: "Tinify",
		Allow: []allowlist.Rule{
			rule(tinifyAPI, post, "/shrink"),
			rule(tinifyAPI, []string{"GET", "POST"}, "/output/*"),
		},
		Deny:   []allowlist.Rule{},
		Inject: []store.Injection{{Host: tinifyAPI, Scheme: store.SchemeBasic, Name: "api"}},
		// The SDK reads no variable (tinify.key = …); its README and
		// integration tests use TINIFY_KEY.
		Env: []string{"TINIFY_KEY"},
	}
}

// Pinecone returns the Pinecone preset: the control plane, inference and the
// Assistant control API on api.pinecone.io, with the key in Api-Key (pinecone
// _internal/http_client.py; the Api-Key security scheme of every OpenAPI
// spec). Data-plane calls go to a host per index,
// {index}-{project}.svc.{environment}.pinecone.io, and Assistant data calls to
// the assistant's host; the allowlist has no wildcard hosts, so a person adds
// each index host to the credential with Replace, with an Api-Key injection.
// The pinecone.grpc client speaks HTTP/2, which the proxy process does not carry.
// Each call returns fresh slices.
// https://docs.pinecone.io/reference/api/authentication
// https://docs.pinecone.io/reference/api/versioning
func Pinecone() Preset {
	return Preset{
		Name:  "pinecone",
		Title: "Pinecone",
		Allow: []allowlist.Rule{rule(pineconeAPI, anyMethod, "/**")},
		Deny: []allowlist.Rule{
			// Admin API: projects, organizations, API keys (create returns the
			// key's value), users, invites, service accounts, role bindings,
			// cost exports. It takes a service account's OAuth token, never an
			// API key.
			// https://github.com/pinecone-io/pinecone-api/blob/main/2026-07/admin_2026-07.oas.yaml
			// https://docs.pinecone.io/guides/projects/manage-api-keys
			rule(pineconeAPI, anyMethod, "/admin/**"),
		},
		Inject: []store.Injection{{Host: pineconeAPI, Scheme: store.SchemeHeader, Name: "Api-Key"}},
		// pinecone _internal/config.py: os.getenv("PINECONE_API_KEY").
		Env: []string{"PINECONE_API_KEY"},
	}
}

// ElevenLabs returns the ElevenLabs preset: the API on api.elevenlabs.io,
// with the key in xi-api-key (elevenlabs-python core/client_wrapper.py,
// environment.py). The residency hosts, api.{eu,in,sg}.residency.elevenlabs.io,
// belong to separate accounts with their own keys, and api.us.elevenlabs.io
// is left out until a default key is shown to work there. Its socket routes
// are Eleven Realtime, agent conversations, text to speech input streams and
// realtime speech to text. It denies the routes that manage keys, members,
// sharing, webhooks, stored secrets and billing, and those that return a
// token usable without the proxy process for an unknown time. Each call
// returns fresh slices.
// https://api.elevenlabs.io/openapi.json
func ElevenLabs() Preset {
	deny := func(path string) allowlist.Rule { return rule(elevenAPI, anyMethod, path) }
	socket := func(path string) allowlist.Rule { return rule(elevenAPI, websocket, path) }
	return Preset{
		Name:  "elevenlabs",
		Title: "ElevenLabs",
		Allow: []allowlist.Rule{
			rule(elevenAPI, anyMethod, "/**"),
			// Eleven Realtime speaks OpenAI Realtime's client events; none
			// mints a key, a secret or a webhook.
			// https://elevenlabs.io/docs/eleven-agents/guides/openai-realtime-compatibility
			socket("/v1/convai/realtime"),
			// An agent conversation's client messages send audio, text,
			// feedback, context and tool results; none mints a key, a secret
			// or a webhook.
			// https://elevenlabs.io/docs/asyncapi/elevenagents.json
			socket("/v1/convai/conversation"),
			// Text to speech input streams take text, flushes and context
			// changes, and realtime speech to text takes audio and key terms;
			// none mints a key, a secret or a webhook.
			// https://elevenlabs.io/docs/asyncapi/api-reference-2.json
			socket("/v1/text-to-speech/*/stream-input"),
			socket("/v1/text-to-speech/*/multi-stream-input"),
			socket("/v1/speech-to-text/realtime"),
		},
		Deny: []allowlist.Rule{
			// Keys.
			deny("/v1/service-accounts/**"),
			deny("/v1/workspaces/api-keys/**"),
			// A WebRTC token of unknown lifetime and an agent's share link,
			// each usable without the proxy process.
			deny("/v1/convai/conversation/token"),
			deny("/v1/convai/agents/*/link"),
			// Members and sharing.
			deny("/v1/workspace/members/**"),
			deny("/v1/workspace/invites/**"),
			deny("/v1/workspace/groups/**"),
			deny("/v1/workspace/resources/*/share"),
			deny("/v1/reception/team/**"),
			// Webhooks are a persistent exfiltration channel.
			deny("/v1/workspace/webhooks/**"),
			// Stored secrets.
			deny("/v1/workspace/auth-connections/**"),
			deny("/v1/convai/secrets/**"),
			deny("/v1/convai/environment-variables/**"),
			// Billing.
			deny("/v1/user/subscription"),
			deny("/v1/reception/reseller/**"),
		},
		Inject: []store.Injection{{Host: elevenAPI, Scheme: store.SchemeHeader, Name: "xi-api-key"}},
		// elevenlabs-python client.py: os.getenv("ELEVENLABS_API_KEY").
		Env: []string{"ELEVENLABS_API_KEY"},
		MintNotes: []MintNote{
			// A client secret for Eleven Realtime, which the request names a
			// lifetime for.
			// https://elevenlabs.io/docs/eleven-agents/guides/openai-realtime-compatibility
			{"POST", elevenAPI, "/v1/convai/realtime/client_secrets", MintCapped, lifetimecap.Cap},
			// A signed URL starts an agent conversation within 15 minutes.
			// https://elevenlabs.io/docs/eleven-agents/customization/authentication
			{"GET", elevenAPI, "/v1/convai/conversation/get-signed-url", MintFixed, 15 * 60},
			{"GET", elevenAPI, "/v1/convai/conversation/get_signed_url", MintFixed, 15 * 60},
			// A single-use token works once, within 15 minutes.
			// https://elevenlabs.io/docs/api-reference/tokens/create
			{"POST", elevenAPI, "/v1/single-use-token/*", MintFixed, 15 * 60},
			// The WebRTC token, which a deny rule names.
			{"GET", elevenAPI, "/v1/convai/conversation/token", MintUnbounded, 0},
		},
		DenyNotes: []DenyNote{
			{deny("/v1/convai/conversation/token"), "it answers a WebRTC token that works without scro for a time scro cannot cap",
				"use GET /v1/convai/conversation/get-signed-url"},
		},
	}
}

// Cloudflare returns the Cloudflare preset: the v4 API under /client/v4 on
// api.cloudflare.com, with an API token as a bearer token, and the gate
// cloudflare. Its deny rules are the floor: the routes the gate locks or
// denies, method by method, so the gate decides reads and removals
// (docs/design/cloudflare.md §7.2). They deny making, changing or rolling a
// token, so that GET /user/tokens/verify, which wrangler whoami calls, stays
// open; the writes that grant membership, roles and organizations; billing
// and profile writes; and the routes that mint another credential or answer
// a signing key, an override code or a deploy hook, from the secret sweep of
// docs/design/cloudflare.md §8.5 and
// docs/reviews/cloudflare-gate-design-2026-11-28.md. The global API key, CLOUDFLARE_API_KEY, is not for
// agents: it carries the user's full permissions and goes with X-Auth-Email,
// so it has no preset. Each call returns fresh slices.
// https://github.com/cloudflare/api-schemas
// https://developers.cloudflare.com/fundamentals/api/get-started/keys/
func Cloudflare() Preset {
	deny := func(methods []string, path string) allowlist.Rule { return rule(cfAPI, methods, "/client/v4"+path) }
	put, putDelete := []string{"PUT"}, []string{"PUT", "DELETE"}
	writes := []string{"POST", "PUT", "DELETE"}
	// The gate decides a read, and a removal, which hands out nothing (C34).
	noRead := []string{"POST", "PUT", "PATCH", "DELETE"}
	noRemove := []string{"GET", "POST", "PUT", "PATCH"}
	return Preset{
		Name:  "cloudflare",
		Title: "Cloudflare",
		Allow: []allowlist.Rule{rule(cfAPI, anyMethod, "/client/v4/**")},
		Deny: []allowlist.Rule{
			// Tokens: create, update and roll.
			deny(post, "/user/tokens"),
			deny(put, "/user/tokens/*"),
			deny(put, "/user/tokens/*/value"),
			deny(post, "/accounts/*/tokens"),
			deny(put, "/accounts/*/tokens/*"),
			deny(put, "/accounts/*/tokens/*/value"),
			// Membership writes; the gate decides reads and a member's removal.
			deny(writeMethods, "/accounts/*/members/**"),
			deny(noRead, "/accounts/*/roles/**"),
			deny(noRead, "/accounts/*/iam/**"),
			// Only the writes: Wrangler reads GET /memberships beside
			// GET /accounts to pick an account, and fails on any refusal there
			// but Cloudflare's codes 9106 and 10000 (workers-auth
			// core/factory.ts, fetchAllAccounts).
			deny(putDelete, "/memberships/*"),
			deny(noRead, "/user/invites/**"),
			deny(noRead, "/organizations/**"),
			deny([]string{"PATCH"}, "/user"),
			// Billing.
			deny(noRead, "/accounts/*/billing/**"),
			deny(noRead, "/accounts/*/subscriptions/**"),
			deny(noRead, "/user/billing/**"),
			// A Stripe setup intent for a payment method.
			deny(anyMethod, "/accounts/*/client-secret"),
			deny(post, "/accounts/*/pay-invoice"),
			deny(post, "/accounts/*/bulk/subscriptions"),
			deny(writes, "/zones/*/subscription"),
			deny(writes, "/zones/*/subscriptions"),
			deny(writes, "/user/subscriptions"),
			deny(writes, "/user/subscriptions/*"),
			deny(anyMethod, "/accounts/*/ai-gateway/billing/topup"),
			deny(noRead, "/accounts/*/ai-gateway/billing/topup/config"),
			deny([]string{"DELETE"}, "/accounts/*/ai-gateway/billing/spending-limit"),
			// Routes that mint another credential.
			deny(anyMethod, "/accounts/*/r2/temp-access-credentials"),
			deny(anyMethod, "/accounts/*/cfd_tunnel/*/token"),
			deny(writeMethods, "/accounts/*/access/service_tokens/**"),
			deny(writeMethods, "/zones/*/access/service_tokens/**"),
			deny(post, "/accounts/*/oauth_clients"),
			deny(post, "/accounts/*/oauth_clients/*/rotate_secret"),
			deny(post, "/accounts/*/stream/keys"),
			deny(post, "/accounts/*/media/keys"),
			deny(anyMethod, "/accounts/*/images/v1/keys/**"),
			deny(post, "/accounts/*/artifacts/namespaces/*/tokens"),
			deny(anyMethod, "/accounts/*/devices/override_codes"),
			deny(anyMethod, "/accounts/*/devices/*/override_codes"),
			deny(anyMethod, "/accounts/*/devices/registrations/*/override_codes"),
			deny(noRemove, "/accounts/*/builds/workers/*/deploy_hooks/**"),
			deny(anyMethod, "/accounts/*/cfd_tunnel/*/management"),
			deny(anyMethod, "/accounts/*/warp_connector/*/token"),
			deny(post, "/accounts/*/magic/ipsec_tunnels/psk"),
			deny(post, "/accounts/*/magic/ipsec_tunnels/*/psk_generate"),
			deny(post, "/accounts/*/mnm/vpc-flows/token"),
			deny(post, "/zones/*/client_certificates"),
			// Instant Logs: a WebSocket URL that streams a zone's request
			// logs without the proxy process.
			deny(anyMethod, "/zones/*/logpush/edge/jobs"),
		},
		Inject: []store.Injection{{Host: cfAPI, Scheme: store.SchemeBearer}},
		// wrangler env-vars.ts: CLOUDFLARE_API_TOKEN, and the legacy CF_API_TOKEN.
		Env:  []string{"CF_API_TOKEN", "CLOUDFLARE_API_TOKEN"},
		Gate: cloudflare.Gate,
		// An account token, which no person's account stands behind, with
		// no permission preselected (cloudflare.go).
		SecretPage:    cloudflareTokenPage(nil),
		SecretPageFor: cloudflareSecretPageFor,
	}
}

// HetznerCloud returns the Hetzner Cloud preset: the Cloud API under /v1 on
// api.hetzner.cloud, with a project's API token as a bearer token. It denies
// the server actions whose response carries a root or console password,
// reset_password, request_console, enable_rescue and rebuild, and those that
// copy a server's disk, create_image and enable_backup, since root on a copy
// reads every secret the server holds. No route manages tokens, members or
// billing: tokens are made in the Hetzner Console. Creating and deleting
// servers stays open, so two cases stay open with it: POST /v1/servers
// returns root_password when the request names no SSH key, and a server
// created from an existing snapshot or backup copies that disk. No route rule
// tells either apart from a plain create. The Hetzner API on api.hetzner.com
// (Storage Boxes) takes the same token and is not in the preset. Each call
// returns fresh slices.
// https://docs.hetzner.cloud/cloud.spec.json
// https://docs.hetzner.cloud/hetzner.spec.json
func HetznerCloud() Preset {
	deny := func(action string) allowlist.Rule {
		return rule(hetznerAPI, anyMethod, "/v1/servers/*/actions/"+action)
	}
	return Preset{
		Name:  "hetzner-cloud",
		Title: "Hetzner Cloud",
		Gate:  hetzner.Gate,
		Allow: []allowlist.Rule{rule(hetznerAPI, anyMethod, "/v1/**")},
		Deny: []allowlist.Rule{
			// Passwords: the root password, the VNC console's URL and password,
			// the rescue system's root password, and the rebuilt server's.
			deny("reset_password"),
			deny("request_console"),
			deny("enable_rescue"),
			deny("rebuild"),
			// Disk copies: a snapshot, and daily backups, each of which a new
			// server can boot from.
			deny("create_image"),
			deny("enable_backup"),
		},
		Inject: []store.Injection{{Host: hetznerAPI, Scheme: store.SchemeBearer}},
		// hcloud internal/state/config/options.go: HCLOUD_ + the option token.
		Env: []string{"HCLOUD_TOKEN"},
	}
}

// Tailscale returns the Tailscale preset: the v2 API under /api/v2 on
// api.tailscale.com, with an API access token as a bearer token. An access
// token holds every permission of its user, so the deny rules are the whole
// limit. They deny the routes that delete a device or expire its key, which
// reach every node, the scro host among them; that create, change or revoke
// an auth key or trust credential; that change who may join the tailnet or
// what a device may reach: the policy file, device authorization, tags, key
// expiry, posture attributes and integrations, users and tailnet settings;
// invites, whose link anyone may accept and whose read returns it; OAuth
// apps; deleting or creating a tailnet and its contacts; and the webhooks and
// log streams that send the tailnet's events out. Reading, validating and
// previewing the policy file stay open; a device's nodeKey, machineKey and
// tailnetLockKey are public keys. Each call returns fresh slices.
// https://tailscale.com/api
// https://api.tailscale.com/api/v2?outputOpenapiSchema=true
// https://tailscale.com/kb/1215/oauth-clients
func Tailscale() Preset {
	deny := func(methods []string, path string) allowlist.Rule { return rule(tsAPI, methods, "/api/v2"+path) }
	del, patch := []string{"DELETE"}, []string{"PATCH"}
	return Preset{
		Name:  "tailscale",
		Title: "Tailscale",
		Allow: []allowlist.Rule{rule(tsAPI, anyMethod, "/api/v2/**")},
		Ask: []allowlist.Rule{
			// Destroying or stopping a device asks the person with the device
			// looked up (docs/design/credential-prompts.md Q4).
			deny(del, "/device/*"),
			deny(anyMethod, "/device/*/expire"),
		},
		Deny: []allowlist.Rule{
			// Devices: authorize, tag, turn key expiry off, and set the
			// posture attributes a policy grants by.
			deny(anyMethod, "/device/*/authorized"),
			deny(anyMethod, "/device/*/tags"),
			deny(anyMethod, "/device/*/key"),
			deny(anyMethod, "/device/*/attributes/*"),
			deny(anyMethod, "/tailnet/*/device-attributes"),
			// Auth keys and trust credentials: create returns the key, set
			// changes a trust credential's scopes. Listing returns no key.
			deny(post, "/tailnet/*/keys"),
			deny([]string{"PUT", "DELETE"}, "/tailnet/*/keys/*"),
			// An OAuth client's secret exchanged for an access token.
			deny(anyMethod, "/oauth/**"),
			// Who may join and what a device may reach.
			deny(post, "/tailnet/*/acl"),
			deny(patch, "/tailnet/*/settings"),
			deny(post, "/users/**"),
			deny(post, "/tailnet/*/posture/integrations"),
			deny([]string{"PATCH", "DELETE"}, "/posture/integrations/*"),
			// Invites: create and read return the link.
			deny(anyMethod, "/tailnet/*/user-invites"),
			deny(anyMethod, "/user-invites/**"),
			deny(anyMethod, "/device/*/device-invites"),
			deny(anyMethod, "/device-invites/**"),
			// OAuth apps: create returns the client secret.
			deny(anyMethod, "/tailnet/*/oauth-apps/**"),
			// The organization: delete a tailnet, create one, which returns an
			// OAuth client secret, and change its contacts.
			deny(del, "/tailnet/*"),
			deny(anyMethod, "/organizations/**"),
			deny(anyMethod, "/tailnet/*/contacts/*/**"),
			// Webhooks and log streams are a persistent exfiltration channel;
			// a webhook's create and rotate return its signing secret.
			deny(anyMethod, "/tailnet/*/webhooks"),
			deny(anyMethod, "/webhooks/**"),
			deny(anyMethod, "/tailnet/*/logging/*/stream"),
			deny(anyMethod, "/tailnet/*/aws-external-id/**"),
		},
		Inject: []store.Injection{{Host: tsAPI, Scheme: store.SchemeBearer}},
		Env:    []string{"TS_API_KEY"},
	}
}

// railwaySetup are the setup lines of both Railway presets
// (docs/design/railway.md §7.1). RAILWAY_NO_TELEMETRY: after each command
// the CLI sends cliEventTrack with the error it printed, so every scro
// message with its approval URL, to Railway's analytics (src/telemetry.rs
// is_telemetry_disabled_by_env, which takes 1). RAILWAY_HTTP_TIMEOUT: the
// CLI's 90 s per request must cover a tarball's upload to the proxy process,
// the gate's hold and the upload to Railway (src/client.rs).
func railwaySetup() []string {
	return []string{"export RAILWAY_NO_TELEMETRY=1", "export RAILWAY_HTTP_TIMEOUT=300"}
}

// railwayAllow are the allow rules of both Railway presets, the floor
// (docs/design/railway.md §7.1): the GraphQL API, which every CLI call but
// railway up's upload posts to, and that upload. Nothing else on the host
// has an allow rule, so the proxy process refuses the WebSocket
// subscriptions, /graphql/internal and the login flow before the gate.
// GraphQL carries reads, secret reads, deploys and credential mints on one
// path, so no deny rule tells them apart: the gate decides inside both.
func railwayAllow() []allowlist.Rule {
	return []allowlist.Rule{
		rule(railway.Host, post, railway.GraphQLPath),
		rule(railway.Host, post, "/project/*/environment/*/up"),
	}
}

// Railway returns the preset for a Railway workspace or account token, sent
// as a bearer token (src/client.rs GQLClient::new_authorized), with the gate
// railway. A workspace token reaches every project of one workspace, an
// account token every workspace of its person; neither carries scopes.
// scro advises a workspace token first, and an account token for an agent
// that runs the CLI's commands that send the me query, which Railway refuses
// to a workspace token (docs/design/railway.md §3). A capability token may
// hold several Railway credentials, each under placeholder names of its own,
// and the placeholder a request carries picks one (§7.1); with RAILWAY_TOKEN
// set, the CLI sends the project token for every call.
// Each call returns fresh slices.
// https://docs.railway.com/integrations/api
func Railway() Preset {
	return Preset{
		Name:   "railway",
		Title:  "Railway workspace or account token",
		Allow:  railwayAllow(),
		Deny:   []allowlist.Rule{},
		Inject: []store.Injection{{Host: railway.Host, Scheme: store.SchemeBearer}},
		// src/consts.rs: RAILWAY_API_TOKEN.
		Env:   []string{"RAILWAY_API_TOKEN"},
		Gate:  railway.Gate,
		Setup: railwaySetup(),
		// The tokens page, where the person picks the workspace; whether a
		// query prefills it is unverified (docs/design/railway.md §3).
		SecretPage: "https://railway.com/account/tokens",
	}
}

// RailwayProject returns the preset for a Railway project token, which
// reaches one environment of one project and cannot create projects, sent
// in the project-access-token header, which the CLI sends for RAILWAY_TOKEN
// in place of a bearer token (src/client.rs GQLClient::new_authorized), with
// the gate railway. Each call returns fresh slices.
func RailwayProject() Preset {
	return Preset{
		Name:   "railway-project",
		Title:  "Railway project token",
		Allow:  railwayAllow(),
		Deny:   []allowlist.Rule{},
		Inject: []store.Injection{{Host: railway.Host, Scheme: store.SchemeHeader, Name: railway.ProjectTokenHeader}},
		// src/consts.rs: RAILWAY_TOKEN.
		Env:   []string{"RAILWAY_TOKEN"},
		Gate:  railway.Gate,
		Setup: railwaySetup(),
		// A project's tokens page needs its id; the dashboard lists the
		// projects (docs/design/railway.md §3).
		SecretPage: "https://railway.com/dashboard",
	}
}

// Fly returns the preset for a Fly.io token, with the gate fly
// (docs/design/fly.md §5): GraphQL and flyctl's REST routes on api.fly.io,
// the Machines API, read-only billing routes on fly.io (where flyctl's
// `fly billing` and `fly billing usage` send GETs), with the token as FlyV1,
// and the registry, with basic auth as the user x, as flyctl's registryAuth
// sends it. Each call returns fresh slices.
//
// The floor denies the routes that answer a credential (§5.2): the email and
// password login and the web login, which answer an access token; an app's
// deploy token; the OIDC and KMS tokens a Machine requests; and a Managed
// Postgres user's credentials and rotated password. GraphQL mints sit behind
// one path, so the gate is their only control. The Depot builder route stays
// off the floor: the gate denies it with a message that names --local-only.
// https://docs.fly.io/security/tokens/
func Fly() Preset {
	api, machines, registry, web := fly.APIHost, fly.MachinesHost, fly.RegistryHost, fly.WebHost
	return Preset{
		Name:  "fly",
		Title: "Fly.io",
		Allow: []allowlist.Rule{
			rule(api, post, fly.GraphQLPath),
			rule(api, anyMethod, "/api/v1/**"),
			rule(machines, anyMethod, "/v1/**"),
			rule(registry, anyMethod, "/v2/**"),
			rule(web, get, "/api/v1/organizations/*/billing"),
			rule(web, get, "/api/v1/organizations/*/billing/usage"),
			rule(web, get, "/api/v1/organizations/*/billing/spend_alert"),
		},
		Deny: []allowlist.Rule{
			// fly-go client.go: POST /api/v1/sessions answers an access token
			// for an email and password; flyctl's web login polls
			// /api/v1/cli_sessions/{id} for its token.
			rule(api, anyMethod, "/api/v1/sessions/**"),
			rule(api, anyMethod, "/api/v1/cli_sessions/**"),
			rule(api, get, "/api/v1/postgres/*/users/*/credentials"),
			rule(api, get, "/api/v1/postgresv2/*/users/*/credentials"),
			rule(api, anyMethod, "/api/v1/postgres/*/users/*/rotate_password"),
			rule(api, anyMethod, "/api/v1/postgresv2/*/users/*/rotate_password"),
			// The Machines OpenAPI: App_create_deploy_token, Tokens_request_OIDC,
			// Tokens_request_Kms, Postgres_users_credentials,
			// Postgres_users_rotate_password.
			rule(machines, anyMethod, "/v1/apps/*/deploy_token"),
			rule(machines, anyMethod, "/v1/tokens/oidc"),
			rule(machines, anyMethod, "/v1/tokens/kms"),
			rule(machines, get, "/v1/postgres/*/users/*/credentials"),
			rule(machines, anyMethod, "/v1/postgres/*/users/*/rotate_password"),
		},
		Inject: []store.Injection{
			{Host: api, Scheme: store.SchemeFlyV1},
			{Host: machines, Scheme: store.SchemeFlyV1},
			{Host: registry, Scheme: store.SchemeBasic, Name: "x"},
			{Host: web, Scheme: store.SchemeFlyV1},
		},
		// flyctl internal/config/config.go: FLY_ACCESS_TOKEN, then FLY_API_TOKEN.
		Env:  []string{"FLY_ACCESS_TOKEN", "FLY_API_TOKEN"},
		Gate: fly.Gate,
		// FLY_SEND_METRICS: flyctl posts usage metrics to flyctl-metrics.fly.dev
		// with the token, a host no credential names. FLY_NO_UPDATE_CHECK:
		// the release check goes elsewhere on every command.
		Setup: []string{"export FLY_SEND_METRICS=0", "export FLY_NO_UPDATE_CHECK=1"},
		// The dashboard's tokens page, which the Machines API docs link; no
		// prefill is documented.
		SecretPage: "https://fly.io/tokens",
	}
}

// Slack returns the preset for a Slack bot token, xoxb-, with the gate slack:
// the Web API at slack.com/api/{method} and file downloads on
// files.slack.com, with the token as a bearer token. A bot token reads only
// the conversations the bot is in and posts as the bot. www.slack.com,
// api.slack.com and each workspace's own host serve the Web API too; no
// preset names them, so the token never goes there. An upload's
// POST files.slack.com/upload/v1/… is a pass route (internal/passroute). Each
// call returns fresh slices.
// https://docs.slack.dev/authentication/tokens
func Slack() Preset {
	p := slackPreset()
	p.Name, p.Title, p.Env, p.Placeholder = "slack", "Slack bot token", []string{"SLACK_BOT_TOKEN"}, slack.BotPlaceholder
	return p
}

// SlackUser returns the preset for a Slack user token, xoxp-, which reads and
// posts as the person, their direct messages included, with the rules and the
// gate of Slack. A machine token may hold both: the placeholder a request
// carries picks one. Each call returns fresh slices.
func SlackUser() Preset {
	p := slackPreset()
	p.Name, p.Title, p.Env, p.Placeholder = "slack-user", "Slack user token", []string{"SLACK_USER_TOKEN"}, slack.UserPlaceholder
	return p
}

// slackPreset is what both Slack presets share. Any method reaches the gate,
// since Slack reads a method's name and never the HTTP verb. The deny rules
// are the floor, the methods that answer a credential or a socket and those
// that manage the organization or its apps; a deny segment matches
// {segment}.* too, so /api/admin covers every admin.* method.
func slackPreset() Preset {
	api, files := slack.APIHost, slack.FilesHost
	notes := []DenyNote{
		{rule(api, anyMethod, "/api/admin"), "it manages the whole Slack organization",
			"ask the person to do this in Slack's admin settings"},
		{rule(api, anyMethod, "/api/oauth"), "it answers a Slack token that works without scro",
			"use the token this machine already has a placeholder for"},
		{rule(api, anyMethod, "/api/openid"), "it answers a Slack token that works without scro",
			"use the token this machine already has a placeholder for"},
		{rule(api, anyMethod, "/api/tooling"), "it answers an app configuration token that works without scro",
			"ask the person to change the app at api.slack.com/apps"},
		{rule(api, anyMethod, "/api/apps.manifest"), "it creates or changes a Slack app and can answer its secrets",
			"ask the person to change the app at api.slack.com/apps"},
		{rule(api, anyMethod, "/api/apps.auth"), "it answers another service's token, which works without scro",
			"store that service's key in scro"},
		{rule(api, anyMethod, "/api/apps.connections"), "it answers a WebSocket address that works without scro",
			"read messages with conversations.history"},
		{rule(api, anyMethod, "/api/rtm"), "it answers a WebSocket address that works without scro",
			"read messages with conversations.history"},
	}
	var deny []allowlist.Rule
	for _, n := range notes {
		deny = append(deny, rule(n.Rule.Host, n.Rule.Methods, n.Rule.Path))
	}
	return Preset{
		Allow: []allowlist.Rule{
			rule(api, anyMethod, "/api/*"),
			rule(files, get, "/files-pri/**"),
		},
		Deny:      deny,
		DenyNotes: notes,
		Inject:    []store.Injection{{Host: api, Scheme: store.SchemeBearer}, {Host: files, Scheme: store.SchemeBearer}},
		Gate:      slack.Gate,
		// The person's Slack apps, where an app's page shows its tokens.
		SecretPage: "https://api.slack.com/apps",
	}
}

// Vultr returns the Vultr preset: the v2 API under /v2 on api.vultr.com, with
// an API key as a bearer token (vultr/govultr govultr.go, www.vultr.com/api).
// It denies every route that creates, widens, rotates or reads credentials,
// sub-users, API keys, IAM roles/policies/trusts/sessions, OIDC tokens,
// sub-accounts, registry or object-storage keys, kubeconfigs, database users,
// inference keys, VPN endpoint configs, bare-metal VNC consoles, and OS
// reinstalls that return a fresh root password. Destroying, halting or
// restoring compute, storage and network resources asks through the generic
// gate. Each call returns fresh slices.
// https://www.vultr.com/api/
// https://github.com/vultr/govultr
func Vultr() Preset {
	deny := func(methods []string, path string) allowlist.Rule { return rule(vultrAPI, methods, "/v2"+path) }
	del := []string{"DELETE"}
	denyNotes := []DenyNote{
		// Sub-users and API keys: POST /v2/users returns api_key and PATCH
		// enables api_enabled or widens acls (govultr user.go); /v2/apikeys
		// manages API keys directly (Vultr API v2).
		{deny(anyMethod, "/users/**"), "it creates or changes sub-users and can return or widen API keys", ""},
		{deny(anyMethod, "/apikeys/**"), "it creates, lists or deletes Vultr API keys", ""},
		// Organizations, invitations, IAM groups/roles/policies/trusts/sessions,
		// OIDC and sub-accounts (govultr organization.go, oidc.go, subaccount.go).
		{deny(anyMethod, "/organizations/**"), "it manages Vultr organizations and their user memberships", ""},
		{deny(anyMethod, "/invitation/**"), "it creates, reads or resends organization user invitations", ""},
		{deny(anyMethod, "/groups/**"), "it manages IAM groups and their memberships", ""},
		{deny(anyMethod, "/roles/**"), "it manages IAM roles and attaches policies or principals to them", ""},
		{deny(anyMethod, "/policies/**"), "it manages IAM policies and attaches them to users or groups", ""},
		{deny(anyMethod, "/role-trusts/**"), "it changes who may assume IAM roles", ""},
		{deny(anyMethod, "/assumed-roles/**"), "it mints or reads assumed-role session tokens usable outside scro", ""},
		{deny(anyMethod, "/oidc/**"), "it manages OIDC providers or issuers and mints OIDC tokens usable outside scro", ""},
		{deny(anyMethod, "/subaccounts/**"), "it creates or lists separate Vultr sub-accounts under parent billing", ""},
		// Service credentials, consoles and password-returning reinstalls
		// (govultr object_storage.go, container_registry.go, kubernetes.go,
		// database.go, inference.go, vpn.go, bare_metal_server.go, instance.go).
		{deny(anyMethod, "/object-storage/*/regenerate-keys"), "it rotates and returns S3 access and secret keys usable outside scro", ""},
		{deny(anyMethod, "/registry/*/docker-credentials"), "it mints Docker and Kubernetes registry credentials usable outside scro", ""},
		{deny(anyMethod, "/registry/*/robots"), "it lists registry robot accounts and their secrets", ""},
		{deny(anyMethod, "/registry/*/robot/**"), "it reads or changes a registry robot account and its secret", ""},
		{deny(anyMethod, "/kubernetes/clusters/*/config"), "it returns the cluster kubeconfig with admin credentials usable outside scro", ""},
		{deny(anyMethod, "/databases/*/users/**"), "it creates, reads or widens database users and returns passwords or access keys", ""},
		{deny(anyMethod, "/inference/**"), "it creates or reads Serverless Inference subscriptions and their API keys", ""},
		{deny(anyMethod, "/vpns/*/endpoints/**"), "it creates or reads VPN endpoints and configs with private keys", ""},
		{deny(anyMethod, "/bare-metals/*/vnc"), "it returns an authenticated VNC console URL for the server", ""},
		{deny(anyMethod, "/instances/*/reinstall"), "it wipes the instance OS and returns a fresh root password", ""},
		{deny(anyMethod, "/bare-metals/*/reinstall"), "it wipes the bare metal OS and returns a fresh root password", ""},
	}
	denyRules := make([]allowlist.Rule, len(denyNotes))
	for i, n := range denyNotes {
		denyRules[i] = n.Rule
	}
	return Preset{
		Name:  "vultr",
		Title: "Vultr",
		Allow: []allowlist.Rule{rule(vultrAPI, anyMethod, "/v2/**")},
		Ask: []allowlist.Rule{
			// Destroying, halting or restoring compute, storage and network
			// resources asks the person through the generic gate
			// (govultr instance.go, bare_metal_server.go, block_storage.go,
			// snapshot.go, database.go, kubernetes.go, object_storage.go,
			// container_registry.go, virtual_file_system_storage.go,
			// domain.go, load_balancer.go, firewall_group.go, vpc.go, vpn.go,
			// reserved_ip.go).
			deny(del, "/instances/*"),
			deny(post, "/instances/*/halt"),
			deny(post, "/instances/halt"),
			deny(post, "/instances/*/restore"),
			deny(del, "/bare-metals/*"),
			deny(post, "/bare-metals/*/halt"),
			deny(post, "/bare-metals/halt"),
			deny(del, "/blocks/*"),
			deny(del, "/blocks/snapshots/*"),
			deny(del, "/snapshots/*"),
			deny(del, "/databases/*"),
			deny(del, "/databases/*/dbs/*"),
			deny(post, "/databases/*/restore"),
			deny(del, "/kubernetes/clusters/*"),
			deny(del, "/kubernetes/clusters/*/delete-with-linked-resources"),
			deny(del, "/object-storage/*"),
			deny(del, "/object-storage/*/bucket/*"),
			deny(del, "/registry/*"),
			deny(del, "/vfs/*"),
			deny(del, "/domains/*"),
			deny(del, "/load-balancers/*"),
			deny(del, "/firewalls/*"),
			deny(del, "/vpcs/*"),
			deny(del, "/vpns/*"),
			deny(del, "/reserved-ips/*"),
		},
		Deny:      denyRules,
		DenyNotes: denyNotes,
		Inject:    []store.Injection{{Host: vultrAPI, Scheme: store.SchemeBearer}},
		// vultr-cli cmd/root.go and terraform-provider-vultr vultr/provider.go read VULTR_API_KEY.
		Env: []string{"VULTR_API_KEY"},
	}
}

// E2B returns the E2B preset: the management API on api.e2b.app, with a team
// API key in X-API-Key (e2b-dev/E2B spec/openapi.yml ApiKeyAuth,
// packages/js-sdk/src/api/index.ts, packages/python-sdk/e2b/api/__init__.py,
// packages/cli/src/api.ts). Allow rules list only the verified ApiKeyAuth
// routes for sandboxes, snapshots, templates and builds (including scoped
// layer upload URLs on GET /templates/*/files/*), tags, volume management,
// sandbox events, team metrics and build/template queries; per-sandbox envd
// traffic goes to sandbox.e2b.app or <port>-<id>.e2b.app and volume content
// goes through passroute with its volume token, so neither receives the
// vaulted management key. Sandbox creation (POST /sandboxes and
// POST /v2/sandboxes) is additionally inspected fail-closed by internal/e2b,
// refusing iam, network.rules and network.egressProxy while allowing ordinary
// sandbox creation. Denies team API keys, project secrets (whose reads return
// resolvable secret placeholders), event webhooks, template visibility
// publishing (PATCH /templates/* and /v2/templates/*), existing-sandbox
// network replacement (PUT /sandboxes/*/network), and cluster/node/admin
// routes with C536 deny notes. Destructive deletes of sandboxes, templates,
// template tags and volumes ask through the generic gate. Each call returns
// fresh slices.
// https://github.com/e2b-dev/E2B
// https://e2b.dev/docs
func E2B() Preset {
	allow := func(methods []string, path string) allowlist.Rule { return rule(e2bAPI, methods, path) }
	del := []string{"DELETE"}
	put := []string{"PUT"}
	patch := []string{"PATCH"}
	postGet := []string{"POST", "GET"}
	denyNotes := []DenyNote{
		// Team API keys (spec/openapi.yml /api-keys).
		{allow(anyMethod, "/api-keys/**"), "it creates, lists, changes or deletes E2B team API keys usable outside scro", ""},
		// Project secrets: creates/updates/deletes secrets, and reads return
		// resolvable secret placeholders (spec/openapi.yml /secrets, secret.ts).
		{allow(anyMethod, "/secrets/**"), "it manages E2B project secrets or reads resolvable secret placeholders", ""},
		// Event webhooks are a persistent external delivery channel.
		{allow(anyMethod, "/events/webhooks/**"), "it creates, changes, deletes or reads E2B event webhooks", ""},
		// TemplateUpdateRequest carries only public: boolean, publishing a
		// private template to everyone outside the project (publish.ts).
		{allow(patch, "/templates/*"), "it changes whether a private E2B template is public outside the project", ""},
		{allow(patch, "/v2/templates/*"), "it changes whether a private E2B template is public outside the project", ""},
		// SandboxNetworkUpdateConfig replaces egress restrictions, upstream
		// SOCKS5 proxy, and egress credential transform rules on a running sandbox.
		{allow(put, "/sandboxes/*/network"), "it replaces an existing sandbox's egress restrictions, upstream SOCKS5 proxy, and egress credential transform rules", ""},
		// Cluster, node and platform administration routes.
		{allow(anyMethod, "/admin/**"), "it calls E2B administration routes including team API keys and bulk kills", ""},
		{allow(anyMethod, "/nodes/**"), "it calls E2B cluster node administration routes", ""},
		{allow(anyMethod, "/clusters/**"), "it calls E2B cluster rig and capacity administration routes", ""},
		{allow(anyMethod, "/unstable/admin/**"), "it calls E2B administration routes for teams, clusters and templates", ""},
		{allow(anyMethod, "/unstable/management/**"), "it calls E2B cluster and project management routes", ""},
	}
	denyRules := make([]allowlist.Rule, len(denyNotes))
	for i, n := range denyNotes {
		denyRules[i] = n.Rule
	}
	return Preset{
		Name:  "e2b",
		Title: "E2B",
		Allow: []allowlist.Rule{
			// Sandboxes (spec/openapi.yml tags: sandboxes). POST precedes GET
			// on Allow[0] so TestPresetsReturnFreshSlices mutating Methods[0]
			// to GET detects shared slices.
			allow(postGet, "/sandboxes"),
			allow(get, "/sandboxes/metrics"),
			allow(get, "/sandboxes/*"),
			allow(get, "/sandboxes/*/logs"),
			allow(get, "/sandboxes/*/metrics"),
			allow(post, "/sandboxes/*/pause"),
			allow(post, "/sandboxes/*/resume"),
			allow(post, "/sandboxes/*/fork"),
			allow(post, "/sandboxes/*/connect"),
			allow(post, "/sandboxes/*/timeout"),
			allow(put, "/sandboxes/*/paused-retention"),
			allow(post, "/sandboxes/*/refreshes"),
			allow(post, "/sandboxes/*/snapshots"),
			allow(postGet, "/v2/sandboxes"),
			allow(get, "/v2/sandboxes/*/logs"),
			allow(post, "/v2/sandboxes/*/connect"),
			// Snapshots (deletion uses DELETE /templates/*, which asks).
			allow(get, "/snapshots"),
			// Templates and template tags (spec/openapi.yml tags: templates, tags).
			allow(get, "/templates"),
			allow(get, "/default-templates"),
			allow(get, "/templates/*"),
			allow(get, "/templates/*/builds"),
			allow(get, "/templates/*/builds/*/status"),
			allow(get, "/templates/*/builds/*/logs"),
			allow(get, "/templates/*/files/*"),
			allow(get, "/templates/aliases/*"),
			allow(post, "/templates/tags"),
			allow(get, "/templates/*/tags"),
			allow(get, "/templates/*/tags/groups"),
			allow(get, "/templates/*/tags/count"),
			allow(get, "/templates/*/tags/exists"),
			allow(get, "/templates/*/tags/*/assignments"),
			allow(get, "/v2/templates"),
			allow(get, "/v2/templates/*"),
			allow(post, "/v2/templates/*/builds/*"),
			allow(post, "/v3/templates"),
			// Volume management (content operations on /volumecontent/{volumeID}/(path|dir|file)
			// use volume tokens through internal/passroute, never X-API-Key).
			allow(postGet, "/volumes"),
			allow(get, "/volumes/*"),
			// Sandbox event reads (/events/webhooks/** is denied).
			allow(get, "/events/sandboxes"),
			allow(get, "/events/sandboxes/*"),
			// Read-only team metrics.
			allow(get, "/teams/*/metrics"),
			allow(get, "/teams/*/metrics/max"),
			// Unstable read-only template search and build inspection (ApiKeyAuth).
			allow(get, "/unstable/templates/search"),
			allow(get, "/unstable/builds"),
			allow(get, "/unstable/builds/statuses"),
			allow(get, "/unstable/builds/*"),
		},
		Ask: []allowlist.Rule{
			// Killing sandboxes, deleting templates/snapshots/tags, and
			// destroying persistent volumes ask through the generic gate.
			allow(del, "/sandboxes/*"),
			allow(del, "/templates/*"),
			allow(del, "/volumes/*"),
		},
		Deny:      denyRules,
		DenyNotes: denyNotes,
		Inject:    []store.Injection{{Host: e2bAPI, Scheme: store.SchemeHeader, Name: "X-API-Key"}},
		// e2b-dev/E2B connectionConfig.ts, connection_config.py and cli/src/api.ts read E2B_API_KEY.
		Env: []string{"E2B_API_KEY"},
		// Preserves the e2b_ key prefix expected by older E2B SDKs and server format checks.
		Placeholder: "e2b_scro",
	}
}

// Polar returns the preset for Polar production, api.polar.sh, with an
// organization access token as a bearer token. Reads and writes that add
// without moving money run alone, each write that changes or removes something
// is named by an ask rule, and every other route is refused until it is
// classified. It denies the routes that answer a credential that works without
// scro, payout writes, and the two writes whose body alone says how much money
// moves: a refund and a subscription change. Each call returns fresh slices.
// https://api.polar.sh/openapi.json
// https://polar.sh/docs/integrate/oat
func Polar() Preset {
	at := func(methods []string, path string) allowlist.Rule { return rule(polarAPI, methods, "/v1"+path) }
	del, patch := []string{"DELETE"}, []string{"PATCH"}
	change := []string{"PATCH", "DELETE"}
	writes := []string{"POST", "PUT", "PATCH", "DELETE"}
	const inDashboard = "ask the person to do it in the Polar dashboard"
	const newToken = "ask the person to create a token in the Polar dashboard"
	const noToken = "it makes or answers a token that works without scro"
	const noEndpoints = "it answers a webhook secret or sends data to a new URL"
	const endpointsInstead = "read GET /v1/webhooks/deliveries, the person manages endpoints in the dashboard"
	const noSession = "it answers a token that acts as the customer without scro"
	const sessionInstead = "send the customer to https://polar.sh/<org-slug>/portal"
	denyNotes := []DenyNote{
		{at(anyMethod, "/organization-access-tokens/**"), noToken, newToken},
		{at(anyMethod, "/personal_access_tokens/**"), noToken, newToken},
		{at(anyMethod, "/oauth2/**"), noToken, newToken},
		{at(post, "/cli/identity-token"), noToken, newToken},
		{at(anyMethod, "/webhooks/endpoints/**"), noEndpoints, endpointsInstead},
		{at(anyMethod, "/platforms/webhooks/endpoints/**"), noEndpoints, endpointsInstead},
		{at(post, "/customer-sessions/**"), noSession, sessionInstead},
		{at(post, "/organizations/*/customer-session"), noSession, sessionInstead},
		{at(writes, "/payouts/**"), "it moves money out of the organization's balance", inDashboard},
		{at(writes, "/payout-accounts/**"), "it changes where the organization's money is paid out", inDashboard},
		{at(post, "/refunds/**"), "the approval cannot show the order or amount yet",
			"ask the person to refund in the dashboard, or use the sandbox"},
		{at(patch, "/subscriptions/*"), "the approval cannot show if it cancels or charges",
			"DELETE asks and ends it now, else use the dashboard"},
	}
	denyRules := make([]allowlist.Rule, len(denyNotes))
	for i, n := range denyNotes {
		denyRules[i] = n.Rule
	}
	return Preset{
		Name:  "polar",
		Title: "Polar",
		Allow: []allowlist.Rule{
			at(post, "/products"),
			at(get, "/**"),
			at(post, "/benefits"),
			at(post, "/meters"),
			at(post, "/custom-fields"),
			at(patch, "/custom-fields/*"),
			at(post, "/checkouts"),
			at(patch, "/checkouts/*"),
			at(post, "/checkout-links"),
			at(post, "/orders"),
			at(patch, "/orders/*"),
			at(post, "/orders/*/invoice"),
			at(post, "/customers"),
			at(post, "/customer-seats"),
			at(post, "/customer-seats/*/resend"),
			at(post, "/license-keys/validate"),
			at(post, "/license-keys/activate"),
			at(post, "/license-keys/deactivate"),
			// Apps ingest usage constantly; events add to usage-based bills.
			at(post, "/events/ingest"),
			at(patch, "/event-types/*"),
			at(post, "/files"),
			at(post, "/files/*/uploaded"),
			at(patch, "/files/*"),
			at(post, "/webhooks/events/*/redeliver"),
			// Pricing as Code, which the CLI calls and the OpenAPI document
			// leaves out; prune only reports.
			// https://github.com/polarsource/polar/tree/main/server/polar/declarative_config
			at(post, "/config/validate"),
			at(post, "/config/draft"),
			at(post, "/config/prune"),
		},
		Ask: []allowlist.Rule{
			at(patch, "/organizations/*"),
			at(patch, "/organizations/external/*"),
			at(post, "/organizations/*/domains"),
			at(post, "/organizations/*/domains/*/verify"),
			at(del, "/organizations/*/domains/*"),
			at([]string{"POST", "DELETE"}, "/organizations/*/embed-hosts"),
			at(writes, "/merchant-migrations/**"),
			at(change, "/products/*"),
			// Replaces the product's whole benefit list.
			at(post, "/products/*/benefits"),
			at(change, "/benefits/*"),
			at(change, "/meters/*"),
			at(del, "/custom-fields/*"),
			at(post, "/discounts"),
			at(change, "/discounts/*"),
			at(change, "/checkout-links/*"),
			// Charges the customer's saved card.
			at(post, "/orders/*/finalize"),
			at(post, "/disputes/*/accept"),
			// Creating one grants benefits for free.
			at(post, "/subscriptions"),
			at(del, "/subscriptions/*"),
			// A new email hands the customer's portal to someone else.
			at(change, "/customers/*"),
			at(change, "/customers/external/*"),
			at(post, "/customers/*/members"),
			at(change, "/customers/*/members/*"),
			at(post, "/customers/external/*/members"),
			at(change, "/customers/external/*/members/*"),
			at(del, "/customer-seats/*"),
			at(patch, "/license-keys/*"),
			at(post, "/license-keys/*/rotate"),
			at(post, "/benefit-grants"),
			at(change, "/benefit-grants/*"),
			at(post, "/customer-meters/credits"),
			at(post, "/customer-meters/credits/*/reverse"),
			at(del, "/files/*"),
			at(post, "/config/init"),
			at(post, "/config/disable"),
			at(post, "/catalogs/*/publish"),
			at(post, "/catalogs/migrations"),
		},
		Deny:      denyRules,
		DenyNotes: denyNotes,
		Inject:    []store.Injection{{Host: polarAPI, Scheme: store.SchemeBearer}},
		// @polar-sh/cli and Polar's docs read POLAR_ACCESS_TOKEN in both
		// environments.
		Env: []string{"POLAR_ACCESS_TOKEN"},
		// The CLI reports each failed command's error message, which would
		// include a scro refusal and its approval URL, unless opted out.
		Setup:      []string{"export POLAR_CLI_TELEMETRY_OPTOUT=1"},
		SecretPage: "https://polar.sh/to/dashboard/settings/access-tokens",
	}
}

// PolarSandbox returns the preset for Polar's sandbox, sandbox-api.polar.sh,
// where no real money moves: every /v1 route runs, with no gate and no ask or
// deny rules. Its tokens, accounts and data are apart from production's. Each
// call returns fresh slices.
// https://polar.sh/docs/integrate/sandbox
func PolarSandbox() Preset {
	return Preset{
		Name:   "polar-sandbox",
		Title:  "Polar sandbox",
		Allow:  []allowlist.Rule{rule(polarSandAPI, anyMethod, "/v1/**")},
		Deny:   []allowlist.Rule{},
		Inject: []store.Injection{{Host: polarSandAPI, Scheme: store.SchemeBearer}},
		Env:    []string{"POLAR_ACCESS_TOKEN"},
		// POLAR_ENVIRONMENT points the CLI at the sandbox.
		Setup:      []string{"export POLAR_CLI_TELEMETRY_OPTOUT=1", "export POLAR_ENVIRONMENT=sandbox"},
		SecretPage: "https://sandbox.polar.sh/to/dashboard/settings/access-tokens",
		MintNotes: []MintNote{
			// A customer session token, which works for an hour.
			// https://polar.sh/docs/api-reference/customer-sessions/create
			{"POST", polarSandAPI, "/v1/customer-sessions", MintFixed, 60 * 60},
		},
	}
}

// Fal returns the fal.ai preset: synchronous model calls on fal.run, queued
// inference on queue.fal.run, file upload initiation under /storage/upload/**
// on rest.alpha.fal.ai, and read-only model/platform metadata on api.fal.ai,
// all authenticated with Authorization: Key {secret} (SchemeKey). Key, auth,
// secret, admin, account and billing routes on api.fal.ai are denied with
// deny notes, and unlisted routes on rest.alpha.fal.ai and api.fal.ai are
// refused by default. Each call returns fresh slices.
// https://docs.fal.ai/model-endpoints
func Fal() Preset {
	deny := func(path string) allowlist.Rule { return rule(falAPI, anyMethod, path) }
	denyNotes := []DenyNote{
		{deny("/v1/keys/**"), "it creates, lists or revokes fal API keys", "manage keys at fal.ai/dashboard/keys"},
		{deny("/v1/auth/**"), "it manages fal auth or mints tokens usable without scro", "manage keys at fal.ai/dashboard/keys"},
		{deny("/v1/secrets/**"), "it reads or writes fal serverless secrets", "manage secrets in the fal dashboard"},
		{deny("/v1/admin/**"), "it calls fal workspace administration routes", "make workspace changes in the fal dashboard"},
		{deny("/v1/account/**"), "it reads or changes fal account and billing settings", "manage the account in the fal dashboard"},
		{deny("/v1/billing/**"), "it changes fal billing or payment settings", "manage billing in the fal dashboard"},
	}
	denyRules := make([]allowlist.Rule, len(denyNotes))
	for i, n := range denyNotes {
		denyRules[i] = n.Rule
	}
	return Preset{
		Name:  "fal",
		Title: "fal.ai",
		Allow: []allowlist.Rule{
			rule(falRun, anyMethod, "/**"),
			rule(falQueue, anyMethod, "/**"),
			rule(falStorage, []string{"POST", "GET"}, "/storage/upload/**"),
			rule(falAPI, get, "/v1/models/**"),
			rule(falAPI, get, "/v1/openapi.json"),
			rule(falAPI, get, "/v1/meta"),
		},
		Deny:      denyRules,
		DenyNotes: denyNotes,
		Inject: []store.Injection{
			{Host: falRun, Scheme: store.SchemeKey},
			{Host: falQueue, Scheme: store.SchemeKey},
			{Host: falStorage, Scheme: store.SchemeKey},
			{Host: falAPI, Scheme: store.SchemeKey},
		},
		// fal-client and @fal-ai/client read FAL_KEY.
		Env: []string{"FAL_KEY"},
	}
}

// Vercel returns the Vercel phase 1 preset on api.vercel.com with a Bearer
// access token (Project-Scoped, Team or Account token). Safe read routes
// (including masked project env lists on v9/v10 where decrypt=true is ignored)
// run alone; production promotes, alias reassignments, env var writes/deletes,
// DNS record mutations, webhook writes and deployment creates/deletes/cancels
// ask through the generic gate. Token minting/revocation, OAuth routes,
// single-env secret decryption across every API version, team member/invite
// and RBAC access-group grants, domain purchases/transfers/auth-codes, and
// project/domain/team deletes are denied with deny notes. Each call returns
// fresh slices.
// https://vercel.com/docs/rest-api
// https://vercel.com/docs/accounts/access-tokens
func Vercel() Preset {
	at := func(methods []string, path string) allowlist.Rule { return rule(vercelAPI, methods, path) }
	del, patch := []string{"DELETE"}, []string{"PATCH"}
	writes := []string{"POST", "PUT", "PATCH", "DELETE"}
	denyNotes := []DenyNote{
		{at(writes, "/*/user/tokens/**"), "it mints, changes or revokes Vercel tokens", "manage tokens in Vercel settings"},
		{at(anyMethod, "/*/oauth/**"), "it manages Vercel OAuth tokens or apps", "use the token vaulted in scro"},
		{at(get, "/*/projects/*/env/*"), "it returns a decrypted project env value", "use GET /v10/projects/<id>/env"},
		{at(get, "/*/env/*"), "it returns a decrypted shared env var value", "inspect shared secrets in Vercel"},
		{at(writes, "/*/teams/*/members/**"), "it invites members or changes Vercel team roles", "manage members in Vercel"},
		{at(writes, "/*/teams/*/invites/**"), "it creates or changes Vercel team invite codes", "manage invites in Vercel"},
		{at(writes, "/*/access-groups/**"), "it changes Vercel RBAC access groups", "manage access groups in Vercel"},
		{at(del, "/*/teams/*"), "it deletes a Vercel team and its projects", "manage teams in Vercel"},
		{at(post, "/*/registrar/domains/*/buy"), "it buys a domain and charges the Vercel account", "buy domains in Vercel"},
		{at(post, "/*/registrar/domains/*/transfer"), "it transfers a domain and charges the account", "transfer domains in Vercel"},
		{at(get, "/*/registrar/domains/*/auth-code"), "it returns the domain EPP transfer auth code", "export transfer codes in Vercel"},
		{at(del, "/*/projects/*"), "it permanently deletes a Vercel project", "delete projects in Vercel"},
		{at(del, "/*/domains/*"), "it removes a domain from the Vercel account", "remove domains in Vercel"},
	}
	denyRules := make([]allowlist.Rule, len(denyNotes))
	for i, n := range denyNotes {
		denyRules[i] = n.Rule
	}
	return Preset{
		Name:  "vercel",
		Title: "Vercel",
		Allow: []allowlist.Rule{
			// User and team metadata reads.
			at(get, "/v2/user"),
			at(get, "/v2/teams"),
			at(get, "/v2/teams/*"),
			// Projects and masked env lists (v9/v10 ignore ?decrypt=true;
			// older versions are omitted so query decryption cannot bypass).
			at(get, "/v9/projects"),
			at(get, "/v9/projects/*"),
			at(get, "/v9/projects/*/domains"),
			at(get, "/v9/projects/*/domains/*"),
			at(get, "/v9/projects/*/env"),
			at(get, "/v10/projects"),
			at(get, "/v10/projects/*"),
			at(get, "/v10/projects/*/domains"),
			at(get, "/v10/projects/*/domains/*"),
			at(get, "/v10/projects/*/env"),
			at(get, "/v1/projects/*/promote/aliases"),
			// Deployments, aliases, events and files reads.
			at(get, "/v6/deployments"),
			at(get, "/v7/deployments"),
			at(get, "/v13/deployments/*"),
			at(get, "/v2/deployments/*/aliases"),
			at(get, "/v3/deployments/*/events"),
			at(get, "/v6/deployments/*/files"),
			at(get, "/v4/aliases"),
			at(get, "/v4/aliases/*"),
			// Domains, DNS records and webhooks reads.
			at(get, "/v5/domains"),
			at(get, "/v5/domains/*"),
			at(get, "/v6/domains/*/config"),
			at(get, "/v4/domains/*/records"),
			at(get, "/v5/domains/*/records"),
			at(get, "/v1/webhooks"),
			at(get, "/v1/webhooks/*"),
		},
		Ask: []allowlist.Rule{
			// Production promotion and alias reassignment/removal.
			at(post, "/*/projects/*/promote/*"),
			at(post, "/*/deployments/*/aliases"),
			at(del, "/*/aliases/*"),
			// Environment variable writes and deletes (GET by id is denied).
			at(post, "/*/projects/*/env"),
			at([]string{"PATCH", "DELETE"}, "/*/projects/*/env/*"),
			// DNS record mutations.
			at(post, "/*/domains/*/records"),
			at(patch, "/*/domains/records/*"),
			at(del, "/*/domains/*/records/*"),
			// Webhook create/delete.
			at(post, "/*/webhooks"),
			at(del, "/*/webhooks/*"),
			// Deployment creates, cancels and deletes.
			at(post, "/*/deployments"),
			at(patch, "/*/deployments/*/cancel"),
			at(del, "/*/deployments/*"),
		},
		Deny:      denyRules,
		DenyNotes: denyNotes,
		Inject:    []store.Injection{{Host: vercelAPI, Scheme: store.SchemeBearer}},
		Env:       []string{"VERCEL_TOKEN"},
	}
}

// PlanetScale returns the PlanetScale preset on api.planetscale.com using the
// raw Authorization header for a service token pair (<SERVICE_TOKEN_ID>:<SERVICE_TOKEN>),
// as PlanetScale's API docs, planetscale-go and pscale CLI send it without a
// Bearer scheme word. Exports both PLANETSCALE_SERVICE_TOKEN and
// PLANETSCALE_SERVICE_TOKEN_ID placeholders for pscale CLI and direct REST
// calls. Allows read-only organization/database/branch metadata routes under
// GET /v1/organizations/**, asks on branch and backup deletes, and denies
// SQL password/role minting, service-token and OAuth management, membership
// changes, webhooks and database deletion with deny notes. Each call returns
// fresh slices.
// https://api-docs.planetscale.com/reference/getting-started-with-planetscale-api
func PlanetScale() Preset {
	at := func(methods []string, path string) allowlist.Rule { return rule(planetscaleAPI, methods, path) }
	del := []string{"DELETE"}
	writes := []string{"POST", "PUT", "PATCH", "DELETE"}
	denyNotes := []DenyNote{
		{at(post, "/v1/organizations/*/databases/*/branches/*/passwords/**"), "it mints a branch password", "use dashboard"},
		{at(post, "/v1/organizations/*/databases/*/branches/*/roles/**"), "it mints or resets a Postgres role password", ""},
		{at(anyMethod, "/v1/organizations/*/service-tokens/**"), "it manages PlanetScale API service tokens", "manage tokens in PlanetScale"},
		{at(anyMethod, "/v1/organizations/*/oauth-applications/**"), "it manages PlanetScale OAuth applications", "manage OAuth apps in PlanetScale"},
		{at(anyMethod, "/v1/oauth/**"), "it exchanges or manages PlanetScale OAuth tokens", "use the vaulted service token"},
		{at(writes, "/v1/organizations/*/members/**"), "it changes PlanetScale organization members", "manage members in PlanetScale"},
		{at(writes, "/v1/organizations/*/invitations/**"), "it invites users to the PlanetScale organization", "manage invites in PlanetScale"},
		{at(writes, "/v1/organizations/*/teams/**"), "it changes PlanetScale team permissions", "manage teams in PlanetScale"},
		{at(writes, "/v1/organizations/*/databases/*/webhooks/**"), "it creates or changes database webhooks", "use the dashboard"},
		{at(del, "/v1/organizations/*/databases/*"), "it permanently deletes a PlanetScale database", "delete it in PlanetScale"},
	}
	denyRules := make([]allowlist.Rule, len(denyNotes))
	for i, n := range denyNotes {
		denyRules[i] = n.Rule
	}
	return Preset{
		Name:  "planetscale",
		Title: "PlanetScale",
		Allow: []allowlist.Rule{
			at(get, "/v1/organizations/**"),
			at(get, "/v1/user"),
		},
		Ask: []allowlist.Rule{
			at(del, "/v1/organizations/*/databases/*/branches/*"),
			at(del, "/v1/organizations/*/databases/*/branches/*/backups/*"),
		},
		Deny:      denyRules,
		DenyNotes: denyNotes,
		Inject:    []store.Injection{{Host: planetscaleAPI, Scheme: store.SchemeHeader, Name: "Authorization"}},
		// pscale CLI reads both PLANETSCALE_SERVICE_TOKEN and PLANETSCALE_SERVICE_TOKEN_ID.
		Env: []string{"PLANETSCALE_SERVICE_TOKEN", "PLANETSCALE_SERVICE_TOKEN_ID"},
	}
}

// ScrapeCreators returns the ScrapeCreators preset on api.scrapecreators.com
// with x-api-key header injection and SCRAPECREATORS_API_KEY. Allows GET and
// POST routes (Meta Ad Library uses both GET and POST; Google/LinkedIn Ad
// Library, YouTube, TikTok, social endpoints and credit-balance use GET).
// Each call returns fresh slices.
// https://docs.scrapecreators.com/
func ScrapeCreators() Preset {
	return Preset{
		Name:   "scrapecreators",
		Title:  "ScrapeCreators",
		Allow:  []allowlist.Rule{rule(scrapecreators, []string{"GET", "POST"}, "/**")},
		Deny:   []allowlist.Rule{},
		Inject: []store.Injection{{Host: scrapecreators, Scheme: store.SchemeHeader, Name: "x-api-key"}},
		Env:    []string{"SCRAPECREATORS_API_KEY"},
	}
}

// Agent37 returns the Agent37 sandbox preset using one workspace key
// (AGENT37_API_KEY) across two hosts: Bearer auth on the control API
// (api.agent37.com) for instance lifecycle and templates, and X-Agent37-Key on
// the execution plane (sandbox.agent37.app) for command execution. Permissions
// apply across the entire Agent37 workspace because Agent37 API keys are
// workspace-scoped. Instance deletion asks through the generic gate; key,
// workspace, billing, public-port exposure and signed-URL minting routes are
// denied with deny notes. Each call returns fresh slices.
// https://www.agent37.com/docs/agents-api/concepts
// https://www.agent37.com/docs/agents-api/exec
func Agent37() Preset {
	api := func(methods []string, path string) allowlist.Rule { return rule(agent37API, methods, path) }
	del := []string{"DELETE"}
	postGet := []string{"POST", "GET"}
	denyNotes := []DenyNote{
		{api(anyMethod, "/v1/keys/**"), "it creates, lists or revokes Agent37 workspace keys", "manage keys in Agent37"},
		{api(anyMethod, "/v1/api-keys/**"), "it creates, lists or revokes Agent37 workspace keys", "manage keys in Agent37"},
		{api(anyMethod, "/v1/workspace/**"), "it changes Agent37 workspace settings or members", "manage workspace in Agent37"},
		{api(anyMethod, "/v1/billing/**"), "it reads or changes Agent37 workspace billing", "manage billing in Agent37"},
		{api(post, "/v1/instances/*/public-ports/**"), "it exposes a sandbox port on a public URL", "expose ports in Agent37"},
		{api(post, "/v1/instances/*/signed-urls/**"), "it mints a signed URL usable without scro", "use sandbox.agent37.app exec"},
	}
	denyRules := make([]allowlist.Rule, len(denyNotes))
	for i, n := range denyNotes {
		denyRules[i] = n.Rule
	}
	return Preset{
		Name:  "agent37",
		Title: "Agent37",
		Allow: []allowlist.Rule{
			// Control plane: instance lifecycle and template reads across the workspace.
			api(postGet, "/v1/instances"),
			api(get, "/v1/instances/*"),
			api(post, "/v1/instances/*/start"),
			api(post, "/v1/instances/*/stop"),
			api(post, "/v1/instances/*/sleep"),
			api(post, "/v1/instances/*/wake"),
			api(post, "/v1/instances/*/update"),
			api(post, "/v1/instances/*/fork"),
			api(get, "/v1/instances/*/logs"),
			api(get, "/v1/instances/*/status"),
			api(get, "/v1/templates"),
			api(get, "/v1/templates/*"),
			// Execution plane: remote command execution inside workspace instances.
			rule(agent37Sandbox, post, "/v1/instances/*/exec"),
		},
		Ask: []allowlist.Rule{
			api(del, "/v1/instances/*"),
		},
		Deny:      denyRules,
		DenyNotes: denyNotes,
		Inject: []store.Injection{
			{Host: agent37API, Scheme: store.SchemeBearer},
			{Host: agent37Sandbox, Scheme: store.SchemeHeader, Name: "X-Agent37-Key"},
		},
		Env: []string{"AGENT37_API_KEY"},
	}
}

// FishAudio returns the Fish Audio preset on api.fish.audio with Bearer auth
// (FISH_API_KEY). Allows Voice Agents, inference (TTS, ASR, audio, voice
// design), model management, and key introspection (/apikey/self); denies
// ephemeral token minting, key revocation/management, wallet/billing, and
// audit logs by default with deny notes. Each call returns fresh slices.
// https://docs.fish.audio/developer-guide/getting-started/api-keys-and-scopes.md
func FishAudio() Preset {
	at := func(methods []string, path string) allowlist.Rule { return rule(fishAudioAPI, methods, path) }
	crud := []string{"GET", "POST", "PATCH", "DELETE"}
	denyNotes := []DenyNote{
		{at(anyMethod, "/v1/auth/tokens/**"), "it mints an ephemeral Fish Audio token usable without scro", "use the key vaulted in scro"},
		{at(anyMethod, "/v1/api-keys/**"), "it revokes or manages Fish Audio API keys", "manage keys at fish.audio/app/api-keys/"},
		{at(anyMethod, "/wallet/**"), "it reads or changes Fish Audio wallet and billing", "manage billing in Fish Audio"},
		{at(anyMethod, "/v1/audit-logs/**"), "it reads Fish Audio account audit logs", "view audit logs in Fish Audio"},
	}
	denyRules := make([]allowlist.Rule, len(denyNotes))
	for i, n := range denyNotes {
		denyRules[i] = n.Rule
	}
	return Preset{
		Name:  "fishaudio",
		Title: "Fish Audio",
		Allow: []allowlist.Rule{
			at(crud, "/v1/agent/**"),
			at(post, "/v1/tts/**"),
			at(post, "/v1/asr"),
			at(post, "/v1/audio/**"),
			at(post, "/v1/voice-design"),
			at(crud, "/model/**"),
			at(get, "/apikey/self"),
		},
		Deny:       denyRules,
		DenyNotes:  denyNotes,
		Inject:     []store.Injection{{Host: fishAudioAPI, Scheme: store.SchemeBearer}},
		Env:        []string{"FISH_API_KEY"},
		SecretPage: "https://fish.audio/app/api-keys/",
	}
}

// Scaleway returns the Scaleway preset on api.scaleway.com with X-Auth-Token
// header injection (SCW_SECRET_KEY). Allows read-only GET requests by default,
// asks through the generic gate on write/destructive methods (POST, PUT,
// PATCH, DELETE), and denies IAM API-key/JWT minting, standing IAM
// policy/rule/group/user/SSH-key mutations, Secret Manager access, and
// Kubernetes kubeconfig downloads with deny notes. Scaleway IAM generates an
// Access Key (SCW...) plus Secret Key pair; paste only the Secret Key scoped
// to a least-privilege IAM Application. Each call returns fresh slices.
// https://www.scaleway.com/en/developers/api/
func Scaleway() Preset {
	at := func(methods []string, path string) allowlist.Rule { return rule(scalewayAPI, methods, path) }
	writes := []string{"POST", "PUT", "PATCH", "DELETE"}
	denyNotes := []DenyNote{
		{at(writes, "/iam/*/api-keys/**"), "it mints, changes or revokes Scaleway IAM API keys", "manage API keys in the Scaleway console"},
		{at(writes, "/iam/*/jwts/**"), "it mints or changes Scaleway IAM JWTs usable without scro", "use the Secret Key vaulted in scro"},
		{at(writes, "/iam/*/policies/**"), "it changes Scaleway IAM policies", "manage IAM policies in the Scaleway console"},
		{at(writes, "/iam/*/rules/**"), "it changes Scaleway IAM policy rules", "manage IAM rules in the Scaleway console"},
		{at(writes, "/iam/*/groups/**"), "it changes Scaleway IAM groups or membership", "manage IAM groups in the Scaleway console"},
		{at(writes, "/iam/*/users/**"), "it changes Scaleway IAM users or membership", "manage IAM users in the Scaleway console"},
		{at(writes, "/iam/*/ssh-keys/**"), "it registers or changes Scaleway SSH keys usable outside scro", "manage SSH keys in the Scaleway console"},
		{at(anyMethod, "/secret-manager/**"), "it reads or writes Scaleway Secret Manager secrets", "manage secrets in the Scaleway console"},
		{at(anyMethod, "/k8s/*/regions/*/clusters/*/kubeconfig"), "it answers a cluster kubeconfig", "use the Scaleway console"},
	}
	denyRules := make([]allowlist.Rule, len(denyNotes))
	for i, n := range denyNotes {
		denyRules[i] = n.Rule
	}
	return Preset{
		Name:       "scaleway",
		Title:      "Scaleway",
		Allow:      []allowlist.Rule{at(get, "/**")},
		Ask:        []allowlist.Rule{at(writes, "/**")},
		Deny:       denyRules,
		DenyNotes:  denyNotes,
		Inject:     []store.Injection{{Host: scalewayAPI, Scheme: store.SchemeHeader, Name: "X-Auth-Token"}},
		Env:        []string{"SCW_SECRET_KEY"},
		SecretPage: "https://console.scaleway.com/iam/api-keys",
	}
}

// MCP returns the preset marker for remote Streamable HTTP MCP servers gated
// by Gate: "mcp". MCP credentials name arbitrary user-specified HTTPS hosts
// (excluding presets.GatedHosts() and the sigv4/google tables) and support
// bearer, header, basic and token injections. Each call returns fresh slices.
func MCP() Preset {
	return Preset{
		Name:   "mcp",
		Title:  "MCP server",
		Gate:   mcp.Gate,
		Allow:  []allowlist.Rule{},
		Deny:   []allowlist.Rule{},
		Inject: []store.Injection{},
		Env:    []string{"MCP_API_KEY"},
	}
}

// SSBroker returns the preset of the admin API of session-syncer's message
// broker, on the admin host the person names, with the broker's admin token as
// a bearer token. It allows only the routes its gate classifies
// (ssbroker.Routes), so the proxy process refuses any other. Reads go through;
// enrolling or revoking a machine, publishing the peer directory and deleting
// a pending device ask by the gate's policy. Each call returns fresh slices.
func SSBroker() Preset {
	var allow []allowlist.Rule
	for _, r := range ssbroker.Routes {
		allow = append(allow, rule(hostTemplate, []string{r.Method}, r.Path))
	}
	return Preset{
		Name:   "ss-broker",
		Title:  "Session Syncer broker",
		Gate:   ssbroker.Gate,
		Allow:  allow,
		Deny:   []allowlist.Rule{},
		Inject: []store.Injection{{Host: hostTemplate, Scheme: store.SchemeBearer}},
		// The name session-syncer's admin client reads.
		Env:        []string{"SS_BROKER_ADMIN_TOKEN"},
		HostParams: map[string]string{HostParam: ssbroker.HostPattern},
	}
}
