package presets

import (
	"github.com/dsfaccini/scro/proxy/internal/allowlist"
	"github.com/dsfaccini/scro/proxy/internal/lifetimecap"
	"github.com/dsfaccini/scro/proxy/internal/store"
)

// The LLM presets have no gate (docs/design/credential-sets.md, section
// 6). Allow rules are broad per API prefix; deny rules carry the control: each
// covers a route that returns a credential, mints a token usable without the
// broker, grants another account access, or manages keys, members, billing or
// the organization. A standard key is usually refused by those routes anyway;
// the deny rule holds when it is not.

const (
	openaiAPI      = "api.openai.com"
	anthropicAPI   = "api.anthropic.com"
	geminiAPI      = "generativelanguage.googleapis.com"
	groqAPI        = "api.groq.com"
	mistralAPI     = "api.mistral.ai"
	mistralConsole = "console.mistral.ai"
	mistralChat    = "chat.mistral.ai"
	cohereAPI      = "api.cohere.com"
	openrouterAPI  = "openrouter.ai"
	hfRouter       = "router.huggingface.co"
	hfHub          = "huggingface.co"
	deepseekAPI    = "api.deepseek.com"
	cerebrasAPI    = "api.cerebras.ai"
	fireworksAPI   = "api.fireworks.ai"
	togetherXYZ    = "api.together.xyz"
	togetherAI     = "api.together.ai"
	deepinfraAPI   = "api.deepinfra.com"
	moonshotAPI    = "api.moonshot.ai"
	xaiAPI         = "api.x.ai"
	xaiUS          = "us.api.x.ai"
	zaiAPI         = "api.z.ai"
	minimaxAPI     = "api.minimax.io"
	typesafeAPI    = "api.typesafe.ai"
	refuselessAPI  = "api.refuseless.com"
	orcarouterAPI  = "api.orcarouter.ai"
	metaAPI        = "api.meta.ai"
	gatewayUS      = "gateway-us.pydantic.dev"
	gatewayEU      = "gateway-eu.pydantic.dev"
)

// OpenAI returns the OpenAI preset: the REST API under /v1 and the realtime,
// translation and Responses sockets, with the key as a bearer token. Each
// call returns fresh slices.
// https://developers.openai.com/api/reference/overview
func OpenAI() Preset {
	return Preset{
		Name:  "openai",
		Title: "OpenAI",
		Allow: []allowlist.Rule{
			rule(openaiAPI, anyMethod, "/v1/**"),
			// Realtime: its client events set the session, send audio and
			// items, and run responses; none mints a key, a secret or a webhook.
			// https://developers.openai.com/api/reference/resources/realtime/client-events
			rule(openaiAPI, websocket, "/v1/realtime"),
			// Realtime translation: its client events set the session, send
			// audio and close; none mints a key, a secret or a webhook.
			// https://developers.openai.com/api/reference/resources/realtime/subresources/translations
			rule(openaiAPI, websocket, "/v1/realtime/translations"),
			// Responses: its messages create and steer responses as POST
			// /v1/responses does; none mints a key, a secret or a webhook.
			// https://developers.openai.com/api/docs/guides/websocket-mode
			rule(openaiAPI, websocket, "/v1/responses"),
		},
		Deny: []allowlist.Rule{
			// Admin API: admin keys, project and service account keys (the
			// create response holds the key's value), users, invites, roles,
			// certificates, spend limits and usage.
			// https://developers.openai.com/api/docs/guides/admin-apis
			// https://developers.openai.com/api/reference/administration/overview
			rule(openaiAPI, anyMethod, "/v1/organization/**"),
			// Project roles for users and groups (openai-python
			// resources/admin/organization/projects/roles.py).
			// https://developers.openai.com/api/reference/resources/projects/subresources/roles/methods/create
			rule(openaiAPI, anyMethod, "/v1/projects/**"),
			// The beta Realtime interface's mint routes answer a client secret
			// that works without the proxy process, and name its lifetime in
			// other fields than the lifetime cap reads (openai-python
			// resources/beta/realtime/sessions.py, transcription_sessions.py).
			rule(openaiAPI, anyMethod, "/v1/realtime/sessions/**"),
			rule(openaiAPI, anyMethod, "/v1/realtime/transcription_sessions/**"),
			// A SIP call reaches a phone number: accept and reject answer an
			// incoming call, and refer transfers one to another number. A
			// WebRTC call, its create and hangup, stays allowed: the mint
			// notes warn that its audio flows outside the proxy process.
			// https://developers.openai.com/api/reference/resources/realtime/subresources/calls/methods/refer.md
			rule(openaiAPI, anyMethod, "/v1/realtime/calls/*/accept/**"),
			rule(openaiAPI, anyMethod, "/v1/realtime/calls/*/reject/**"),
			rule(openaiAPI, anyMethod, "/v1/realtime/calls/*/refer/**"),
			// The reference documents no other call route: each of create,
			// accept, reject, refer and hangup is a POST. A POST to another
			// action of a call, /v1/realtime/calls/{id}/{action}, stays
			// allowed: no rule denies every action but hangup.
			// https://developers.openai.com/api/reference/resources/realtime/subresources/calls/methods/hangup.md
			rule(openaiAPI, anyMethod, "/v1/realtime/calls/*"),
			rule(openaiAPI, anyMethod, "/v1/realtime/calls/*/*/*/**"),
			rule(openaiAPI, notPost, "/v1/realtime/calls/*/*"),
			// GPT-Live's SIP routes, as the Realtime calls' (openai-python
			// v3.66.0 src/openai/resources/live/api.md). A session's create
			// with a SIP transport places a phone call; the proxy process
			// refuses that whatever the rules (internal/sipcall).
			// https://developers.openai.com/api/docs/guides/voice-sip.md
			rule(openaiAPI, anyMethod, "/v1/live/sessions/*/accept/**"),
			rule(openaiAPI, anyMethod, "/v1/live/sessions/*/reject/**"),
			rule(openaiAPI, anyMethod, "/v1/live/sessions/*/refer/**"),
			// A ChatKit session's response holds a client_secret.
			// https://developers.openai.com/api/reference/resources/beta/subresources/chatkit/subresources/sessions/methods/create
			rule(openaiAPI, anyMethod, "/v1/chatkit/sessions/**"),
			// Webhook endpoints send events to any URL, and create and
			// rotate_secret return the signing secret (openai-python
			// resources/webhooks/webhooks.py).
			// https://developers.openai.com/api/docs/guides/webhooks#creating-webhook-endpoints
			rule(openaiAPI, anyMethod, "/v1/webhook_endpoints/**"),
			// Shares a fine-tuned model with other projects; needs an admin key.
			// https://developers.openai.com/api/reference/resources/fine_tuning/subresources/checkpoints/subresources/permissions/methods/create
			rule(openaiAPI, anyMethod, "/v1/fine_tuning/checkpoints/*/permissions/**"),
		},
		Inject: []store.Injection{{Host: openaiAPI, Scheme: store.SchemeBearer}},
		// openai-python _client.py: os.environ.get("OPENAI_API_KEY").
		Env: []string{"OPENAI_API_KEY"},
		MintNotes: []MintNote{
			// An ephemeral key (ek_…) for the realtime sockets, which the
			// request names a lifetime for.
			// https://developers.openai.com/api/reference/resources/realtime/subresources/client_secrets/methods/create
			// https://developers.openai.com/api/reference/resources/realtime/subresources/translations/subresources/client_secrets/methods/create
			{"POST", openaiAPI, "/v1/realtime/client_secrets", MintCapped, lifetimecap.Cap},
			{"POST", openaiAPI, "/v1/realtime/translations/client_secrets", MintCapped, lifetimecap.Cap},
			// The beta Realtime interface's mint routes, which the deny rules
			// name.
			{"POST", openaiAPI, "/v1/realtime/sessions", MintUnbounded, 0},
			{"POST", openaiAPI, "/v1/realtime/transcription_sessions", MintUnbounded, 0},
			// A WebRTC call: its audio and events flow between the client and
			// OpenAI, peer to peer. That the 60-minute Realtime session limit
			// ends a call is unconfirmed, so no length is given.
			// https://developers.openai.com/api/docs/guides/voice-webrtc.md
			{"POST", openaiAPI, "/v1/realtime/calls", MintCall, 0},
			{"POST", openaiAPI, "/v1/live/sessions", MintCall, 0},
		},
		DenyNotes: []DenyNote{
			{rule(openaiAPI, anyMethod, "/v1/realtime/sessions/**"), "it answers a client secret whose lifetime scro cannot cap", "use POST /v1/realtime/client_secrets"},
			{rule(openaiAPI, anyMethod, "/v1/realtime/transcription_sessions/**"), "it answers a client secret whose lifetime scro cannot cap",
				"use POST /v1/realtime/client_secrets with session.type transcription"},
			{rule(openaiAPI, anyMethod, "/v1/realtime/calls/*/accept/**"), "it answers a SIP phone call", phoneCalls},
			{rule(openaiAPI, anyMethod, "/v1/realtime/calls/*/reject/**"), "it rejects a SIP phone call", phoneCalls},
			{rule(openaiAPI, anyMethod, "/v1/realtime/calls/*/refer/**"), "it transfers a SIP phone call to another number", phoneCalls},
			{rule(openaiAPI, anyMethod, "/v1/realtime/calls/*"), callRoutes, ""},
			{rule(openaiAPI, anyMethod, "/v1/realtime/calls/*/*/*/**"), callRoutes, ""},
			{rule(openaiAPI, notPost, "/v1/realtime/calls/*/*"), callRoutes, ""},
			{rule(openaiAPI, anyMethod, "/v1/live/sessions/*/accept/**"), "it answers a SIP phone call", phoneCalls},
			{rule(openaiAPI, anyMethod, "/v1/live/sessions/*/reject/**"), "it rejects a SIP phone call", phoneCalls},
			{rule(openaiAPI, anyMethod, "/v1/live/sessions/*/refer/**"), "it transfers a SIP phone call to another number", phoneCalls},
		},
	}
}

// notPost are the methods but POST, for a route documented for POST alone.
var notPost = []string{"GET", "PUT", "PATCH", "DELETE", "OPTIONS"}

const (
	// phoneCalls is a deny note's instead for a SIP call route.
	phoneCalls = "phone calls stay outside scro"
	// callRoutes is the deny note of a Realtime call route OpenAI does not
	// document.
	callRoutes = "OpenAI documents no such call route"
)

// Anthropic returns the Anthropic preset: the Claude API under /v1 with the
// key in x-api-key. Each call returns fresh slices.
// https://platform.claude.com/docs/en/api/overview
func Anthropic() Preset {
	return Preset{
		Name:  "anthropic",
		Title: "Anthropic",
		Allow: []allowlist.Rule{rule(anthropicAPI, anyMethod, "/v1/**")},
		Deny: []allowlist.Rule{
			// Admin API: API keys, members, invites, workspaces, service
			// accounts, federation, spend limits. A personal or service account
			// key not scoped to one workspace "has the same permissions as the
			// linked account" there.
			// https://platform.claude.com/docs/en/manage-claude/admin-api
			rule(anthropicAPI, anyMethod, "/v1/organizations/**"),
			// rotate_token and reveal_token return the tunnel token: "Treat as a
			// credential".
			// https://platform.claude.com/docs/en/api/beta/tunnels/rotate_token
			// https://platform.claude.com/docs/en/api/beta/tunnels/reveal_token
			rule(anthropicAPI, anyMethod, "/v1/tunnels/**"),
			// Polled work carries a `secret`, the "credential payload used by the
			// environment worker".
			// https://platform.claude.com/docs/en/api/beta/environments/work/poll
			rule(anthropicAPI, anyMethod, "/v1/environments/*/work/**"),
			// The OAuth token endpoint exchanges a JWT or refresh token for an
			// access token.
			// https://platform.claude.com/docs/en/manage-claude/workload-identity-federation
			rule(anthropicAPI, anyMethod, "/v1/oauth/**"),
			// Managed Agents credential vaults store third-party secrets
			// (mcp_oauth, static_bearer, wag, environment_variable) outside
			// scro's custody.
			rule(anthropicAPI, anyMethod, "/v1/vaults/**"),
			// Managed Agents sessions bind workspace vault_ids and wield
			// stored credentials inside Anthropic's managed environment without
			// custody visibility.
			rule(anthropicAPI, anyMethod, "/v1/sessions/**"),
		},
		Inject: []store.Injection{{Host: anthropicAPI, Scheme: store.SchemeHeader, Name: "x-api-key"}},
		// anthropic-sdk-python _client.py: os.environ.get("ANTHROPIC_API_KEY").
		Env: []string{"ANTHROPIC_API_KEY"},
		DenyNotes: []DenyNote{
			{rule(anthropicAPI, anyMethod, "/v1/vaults/**"), "Managed Agents credential vaults store third-party secrets outside scro's custody", ""},
			{rule(anthropicAPI, anyMethod, "/v1/sessions/**"), "Managed Agents sessions bind workspace vaults and wield stored credentials without scro's custody", ""},
		},
	}
}

// ClaudeCode returns the Claude Code preset: the one-year token `claude
// setup-token` makes, which Claude Code reads from CLAUDE_CODE_OAUTH_TOKEN
// and sends as a bearer token. The token "can only make model requests", so
// the preset allows the model routes alone, and denies what Anthropic()
// denies plus Claude Code's OAuth routes, where a login reaches the account.
// Claude Code 2.1.336 accepts a token of any shape; the placeholder keeps the
// token's prefix in case a later version checks it
// (docs/login-migration.md §3.1). Each call returns fresh slices.
// https://code.claude.com/docs/en/authentication
func ClaudeCode() Preset {
	return Preset{
		Name:  "claude-code",
		Title: "Claude Code",
		Allow: []allowlist.Rule{
			rule(anthropicAPI, post, "/v1/messages"),
			rule(anthropicAPI, post, "/v1/messages/count_tokens"),
		},
		// /api/oauth/claude_cli/create_api_key mints an API key.
		Deny:        append(Anthropic().Deny, rule(anthropicAPI, anyMethod, "/api/oauth/**")),
		DenyNotes:   Anthropic().DenyNotes,
		Inject:      []store.Injection{{Host: anthropicAPI, Scheme: store.SchemeBearer}},
		Env:         []string{"CLAUDE_CODE_OAUTH_TOKEN"},
		Placeholder: "sk-ant-oat01-scro",
	}
}

// Gemini returns the Gemini API preset: every API version, resumable uploads
// and the Live API socket, with the key in x-goog-api-key (google-genai sends
// that header, not the ?key= parameter). Each call returns fresh slices.
// https://ai.google.dev/gemini-api/docs/api-key
// https://ai.google.dev/api/all-methods
func Gemini() Preset {
	return Preset{
		Name:  "gemini",
		Title: "Gemini",
		Allow: []allowlist.Rule{
			rule(geminiAPI, anyMethod, "/v1/**"),
			rule(geminiAPI, anyMethod, "/v1beta/**"),
			rule(geminiAPI, anyMethod, "/v1alpha/**"),
			// https://ai.google.dev/gemini-api/docs/files
			rule(geminiAPI, anyMethod, "/upload/**"),
			// Live API, v1beta and v1alpha: its client messages are setup,
			// clientContent, realtimeInput and toolResponse; none mints a key,
			// a secret or a webhook.
			// https://ai.google.dev/api/live
			rule(geminiAPI, websocket, "/ws/google.ai.generativelanguage.v1beta.GenerativeService.BidiGenerateContent"),
			rule(geminiAPI, websocket, "/ws/google.ai.generativelanguage.v1alpha.GenerativeService.BidiGenerateContent"),
		},
		Deny: []allowlist.Rule{
			// Ephemeral tokens work as an API key without the proxy process.
			// https://ai.google.dev/gemini-api/docs/live-api/ephemeral-tokens
			rule(geminiAPI, anyMethod, "/*/auth_tokens/**"),
			// Permissions grant another user, group or everyone access to a
			// tuned model or a corpus (REST resources
			// v1beta.tunedModels.permissions and v1beta.corpora.permissions).
			// https://ai.google.dev/api/all-methods
			rule(geminiAPI, anyMethod, "/*/tunedModels/*/permissions/**"),
			rule(geminiAPI, anyMethod, "/*/corpora/*/permissions/**"),
		},
		Inject: []store.Injection{{Host: geminiAPI, Scheme: store.SchemeHeader, Name: "x-goog-api-key"}},
		// google-genai _api_client.py reads GOOGLE_API_KEY, then GEMINI_API_KEY,
		// and warns when both are set; tools differ in which one they read.
		Env: []string{"GEMINI_API_KEY", "GOOGLE_API_KEY"},
		MintNotes: []MintNote{
			// An ephemeral token's expireTime is an absolute time, up to 20
			// hours ahead.
			// https://ai.google.dev/gemini-api/docs/live-api/ephemeral-tokens
			{"POST", geminiAPI, "/*/auth_tokens", MintUnbounded, 0},
		},
		DenyNotes: []DenyNote{
			{rule(geminiAPI, anyMethod, "/*/auth_tokens/**"), "it answers an ephemeral token that works without scro for a time scro cannot cap", ""},
		},
	}
}

// Groq returns the Groq preset: the OpenAI-compatible API under /openai/v1 and
// fine-tuning under /v1/fine_tunings, with the key as a bearer token (groq
// _client.py: base URL https://api.groq.com, auth_headers). Neither the API
// reference nor the SDK names a route that returns or manages a key, so it
// denies nothing. Each call returns fresh slices.
// https://console.groq.com/docs/api-reference
func Groq() Preset {
	return Preset{
		Name:  "groq",
		Title: "Groq",
		Allow: []allowlist.Rule{
			rule(groqAPI, anyMethod, "/openai/v1/**"),
			rule(groqAPI, anyMethod, "/v1/fine_tunings/**"),
		},
		Deny:   []allowlist.Rule{},
		Inject: []store.Injection{{Host: groqAPI, Scheme: store.SchemeBearer}},
		Env:    []string{"GROQ_API_KEY"},
	}
}

// Mistral returns the Mistral preset: the API under /v1, and prompts and skills
// under /v2, with the key as a bearer token (mistralai client/sdkconfiguration.py
// SERVERS, client/models/security.py), and the exact routes Mistral Vibe sends
// the same key to on console.mistral.ai and chat.mistral.ai (mistral-vibe
// 3.2.0 and 3.1.5: vibe/core/config/_defaults.py, the bearer header in
// vibe/core/platform_auth/_api_key.py). Those hosts serve more routes than
// Vibe's, none of them documented, so each is named. The EU and US hosts are
// not in it. Each call returns fresh slices.
// https://docs.mistral.ai/api/
// https://docs.mistral.ai/vibe/code/cli/admin-config
func Mistral() Preset {
	return Preset{
		Name:  "mistral",
		Title: "Mistral",
		Allow: []allowlist.Rule{
			rule(mistralAPI, anyMethod, "/v1/**"),
			rule(mistralAPI, anyMethod, "/v2/**"),
			// Vibe's account read: the plan and the tenant's own hosts
			// (vibe/setup/auth/whoami.py; admin-config, "Check endpoint
			// access"). GET /api/vibe/account-context takes an OIDC ID token,
			// never the key.
			rule(mistralConsole, get, "/api/vibe/whoami"),
			// The organization's managed config (vibe/core/config/admin_config.py;
			// admin-config, "Check endpoint access").
			rule(mistralChat, get, "/api/v1/code/managed-config"),
			// Remote plugins, with experimental_enable_remote_plugins: the
			// list, a version's archive, and turning one on or off
			// (vibe/core/plugins/remote.py). Undocumented.
			rule(mistralChat, get, "/api/v1/code/plugins"),
			rule(mistralChat, get, "/api/v1/code/plugins/*/versions/*/content"),
			rule(mistralChat, []string{"PUT"}, "/api/v1/code/plugins/*/enabled"),
		},
		Deny: []allowlist.Rule{
			// Admin API: users, invites, workspaces, groups, roles, API keys,
			// spend and rate limits. It takes an Admin API key, never a
			// standard one.
			// https://docs.mistral.ai/admin/admin-api/overview
			// https://docs.mistral.ai/admin/admin-api/authentication
			rule(mistralAPI, anyMethod, "/v1/admin/**"),
			// Service account roles; a service account holds its own API keys.
			// https://docs.mistral.ai/admin/identity-access/service-accounts
			rule(mistralAPI, anyMethod, "/v1/service_accounts/**"),
			// Share a library with another user, workspace or organization, and
			// a private connector with the workspace (mistralai
			// client/accesses.py, client/connectors.py share).
			rule(mistralAPI, anyMethod, "/v1/libraries/*/share/**"),
			rule(mistralAPI, anyMethod, "/v1/connectors/*/share/**"),
			// Vibe's browser sign-in, whose exchange answers a new API key
			// (vibe/setup/auth/http_browser_sign_in_gateway.py). Outside the
			// allow rules; the deny rule holds if a person widens them.
			rule(mistralConsole, anyMethod, "/api/vibe/sign-in/**"),
		},
		Inject: []store.Injection{
			{Host: mistralAPI, Scheme: store.SchemeBearer},
			{Host: mistralConsole, Scheme: store.SchemeBearer},
			{Host: mistralChat, Scheme: store.SchemeBearer},
		},
		Env: []string{"MISTRAL_API_KEY"},
	}
}

// Cohere returns the Cohere preset: the v1 and v2 APIs with the key as a bearer
// token (cohere environment.py https://api.cohere.com,
// core/client_wrapper.py). Keys and team members are managed only in the
// dashboard, and a connector's OAuth client secret "is never returned in a
// response" (types/connector_o_auth.py), so it denies nothing. Each call
// returns fresh slices.
// https://docs.cohere.com/reference/about
// https://docs.cohere.com/reference/teams-and-roles
func Cohere() Preset {
	return Preset{
		Name:  "cohere",
		Title: "Cohere",
		Allow: []allowlist.Rule{
			rule(cohereAPI, anyMethod, "/v1/**"),
			rule(cohereAPI, anyMethod, "/v2/**"),
		},
		Deny:   []allowlist.Rule{},
		Inject: []store.Injection{{Host: cohereAPI, Scheme: store.SchemeBearer}},
		// pydantic-ai reads CO_API_KEY, the cohere SDK COHERE_API_KEY.
		Env: []string{"COHERE_API_KEY", "CO_API_KEY"},
	}
}

// OpenRouter returns the OpenRouter preset: the API under /api/v1 with the key
// as a bearer token. pydantic-ai drives it with the openai SDK and base URL
// https://openrouter.ai/api/v1 (providers/openrouter.py). Paths come from the
// OpenAPI operation on each API reference page. GET /api/v1/key, the current
// key's limits and usage, stays allowed. Each call returns fresh slices.
// https://openrouter.ai/docs/api_reference/authentication
func OpenRouter() Preset {
	return Preset{
		Name:  "openrouter",
		Title: "OpenRouter",
		Allow: []allowlist.Rule{rule(openrouterAPI, anyMethod, "/api/v1/**")},
		Deny: []allowlist.Rule{
			// Key management: create returns the new key's plaintext.
			// https://openrouter.ai/docs/guides/overview/auth/management-api-keys
			// https://openrouter.ai/docs/api/api-reference/api-keys/create-a-new-api-key
			rule(openrouterAPI, anyMethod, "/api/v1/keys/**"),
			// OAuth PKCE: POST /auth/keys/code creates an authorization code and
			// POST /auth/keys exchanges it for a key.
			// https://openrouter.ai/docs/api/api-reference/oauth/create-authorization-code
			// https://openrouter.ai/docs/api/api-reference/oauth/exchange-authorization-code-for-api-key
			rule(openrouterAPI, anyMethod, "/api/v1/auth/**"),
			// Workload identity exchange returns an access token "that acts as
			// the API key".
			// https://openrouter.ai/docs/api/api-reference/oauth/exchange-a-workload-identity-token
			rule(openrouterAPI, anyMethod, "/api/v1/oauth/**"),
			// Provider keys (BYOK) and workspace and intern secrets: keys other
			// requests are sent with.
			// https://openrouter.ai/docs/api/api-reference/byok/create-a-byok-provider-credential
			// https://openrouter.ai/docs/api/api-reference/vault/store-a-workspace-secret
			rule(openrouterAPI, anyMethod, "/api/v1/byok/**"),
			rule(openrouterAPI, anyMethod, "/api/v1/vault/**"),
			// Guardrails cap spend and models per key and member; unassigning
			// one lifts the cap (D139).
			// https://openrouter.ai/docs/api/api-reference/guardrails/bulk-unassign-keys-from-a-guardrail
			rule(openrouterAPI, anyMethod, "/api/v1/guardrails/**"),
			// The organization: settings, members, workspaces and their budgets,
			// SCIM, external users, private endpoints, credits.
			// https://openrouter.ai/docs/api/api-reference/organization/update-organization-settings
			// https://openrouter.ai/docs/api/api-reference/workspaces/bulk-add-members-to-a-workspace
			// https://openrouter.ai/docs/api/api-reference/scim/create-a-scim-group-mapping
			// https://openrouter.ai/docs/api/api-reference/external-users/register-an-external-user
			// https://openrouter.ai/docs/api/api-reference/private-endpoints/create-a-private-endpoint
			// https://openrouter.ai/docs/api/api-reference/credits/get-remaining-credits
			rule(openrouterAPI, anyMethod, "/api/v1/organization/**"),
			rule(openrouterAPI, anyMethod, "/api/v1/workspaces/**"),
			rule(openrouterAPI, anyMethod, "/api/v1/scim/**"),
			rule(openrouterAPI, anyMethod, "/api/v1/external-users/**"),
			rule(openrouterAPI, anyMethod, "/api/v1/private-endpoints/**"),
			rule(openrouterAPI, anyMethod, "/api/v1/credits/**"),
			// Observability destinations send every request's trace to any
			// endpoint.
			// https://openrouter.ai/docs/api/api-reference/observability/create-an-observability-destination
			rule(openrouterAPI, anyMethod, "/api/v1/observability/**"),
		},
		Inject: []store.Injection{{Host: openrouterAPI, Scheme: store.SchemeBearer}},
		Env:    []string{"OPENROUTER_API_KEY"},
	}
}

// HuggingFace returns the Hugging Face preset, read-only (D137): Inference
// Providers through the router, and hub reads and file downloads on
// huggingface.co, with the token as a bearer token on both (huggingface_hub
// constants.py ENDPOINT and INFERENCE_PROXY_TEMPLATE, utils/_headers.py
// build_hf_headers). Each call returns fresh slices.
// https://huggingface.co/docs/inference-providers/index
// https://huggingface.co/docs/hub/api
//
// A download of a Xet or LFS file answers 302 to a URL signed for that file on
// a CDN host (us.aws.cdn.hf.co); the client follows it through a blind tunnel
// and drops Authorization for the other host (file_download.py
// _get_metadata_or_catch_error). A small file answers 307 to
// /api/resolve-cache/…, which GET /api/** allows.
func HuggingFace() Preset {
	return Preset{
		Name:  "huggingface",
		Title: "Hugging Face",
		Allow: []allowlist.Rule{
			rule(hfRouter, anyMethod, "/**"),
			rule(hfHub, get, "/api/**"),
			// Models, legacy single-name models, datasets and Spaces
			// (constants.py HUGGINGFACE_CO_URL_TEMPLATE, file_download.py
			// hf_hub_url).
			rule(hfHub, get, "/*/resolve/**"),
			rule(hfHub, get, "/*/*/resolve/**"),
			rule(hfHub, get, "/datasets/*/*/resolve/**"),
			rule(hfHub, get, "/spaces/*/*/resolve/**"),
		},
		Deny: []allowlist.Rule{
			// Xet read and write tokens for a model, dataset, Space, bucket or
			// container: short-lived bearer tokens for the Xet storage service
			// that work without the proxy process. hf_xet asks for one before each Xet
			// download (file_download.py xet_get, utils/_xet.py), so downloads
			// need HF_HUB_DISABLE_XET=1 and take the signed CDN redirect.
			// https://huggingface.co/.well-known/openapi.json
			// https://huggingface.co/docs/huggingface_hub/package_reference/environment_variables
			rule(hfHub, anyMethod, "/api/*/*/*/xet-read-token/**"),
			rule(hfHub, anyMethod, "/api/*/*/*/xet-write-token/**"),
			// "Generate a JWT token for accessing a repository", with write
			// access for a Space in dev mode, and the container registry's JWT
			// (OpenAPI GET /api/models/{namespace}/{repo}/jwt and GET
			// /api/registry/token).
			rule(hfHub, anyMethod, "/api/*/*/*/jwt/**"),
			rule(hfHub, anyMethod, "/api/registry/**"),
			// OAuth token and device endpoints, which the GET-only allow rules
			// leave out; the deny rule holds if a person widens them.
			// https://huggingface.co/docs/hub/oauth
			rule(hfHub, anyMethod, "/oauth/**"),
		},
		Inject: []store.Injection{
			{Host: hfRouter, Scheme: store.SchemeBearer},
			{Host: hfHub, Scheme: store.SchemeBearer},
		},
		// huggingface_hub reads HF_TOKEN, and HUGGING_FACE_HUB_TOKEN as its
		// older name (constants.py).
		Env: []string{"HF_TOKEN", "HUGGING_FACE_HUB_TOKEN"},
		// InferenceClient routes through the router only for a token that
		// starts with hf_ (inference/_client.py, _providers/_common.py).
		Placeholder: "hf_scro",
		// The Xet read token route is denied, so downloads take the signed CDN
		// redirect instead (D157).
		Setup: []string{"export HF_HUB_DISABLE_XET=1"},
	}
}

// DeepSeek returns the DeepSeek preset: every path on api.deepseek.com with the
// key as a bearer token. That covers the OpenAI-compatible API at the root and
// under /v1, FIM completion under /beta, and the Anthropic-compatible API under
// /anthropic, which takes the key as a bearer token too (its Claude Code guide
// sets ANTHROPIC_AUTH_TOKEN). pydantic-ai uses the openai SDK with base URL
// https://api.deepseek.com (providers/deepseek.py). Keys are managed only on
// the platform and the API reference lists no route that returns or manages
// one, so it denies nothing. Each call returns fresh slices.
// https://api-docs.deepseek.com/
// https://api-docs.deepseek.com/guides/anthropic_api
// https://api-docs.deepseek.com/quick_start/agent_integrations/claude_code
func DeepSeek() Preset {
	return Preset{
		Name:   "deepseek",
		Title:  "DeepSeek",
		Allow:  []allowlist.Rule{rule(deepseekAPI, anyMethod, "/**")},
		Deny:   []allowlist.Rule{},
		Inject: []store.Injection{{Host: deepseekAPI, Scheme: store.SchemeBearer}},
		Env:    []string{"DEEPSEEK_API_KEY"},
	}
}

// Cerebras returns the Cerebras preset: the inference API under /v1 (chat,
// completions, models, batches, files), with the key as a bearer token.
// pydantic-ai uses the openai SDK with base URL https://api.cerebras.ai/v1
// (providers/cerebras.py); cerebras-cloud-sdk-python sends the same bearer
// (_client.py auth_headers). The Dedicated Inference Management API under
// /management/v1 takes a separate management key and is not in it. Neither
// OpenAPI spec names a route that returns or manages a key, so it denies
// nothing. Each call returns fresh slices.
// https://inference-docs.cerebras.ai/api-reference/authentication
// https://inference-docs.cerebras.ai/api-reference/openapi.yaml
func Cerebras() Preset {
	return Preset{
		Name:   "cerebras",
		Title:  "Cerebras",
		Allow:  []allowlist.Rule{rule(cerebrasAPI, anyMethod, "/v1/**")},
		Deny:   []allowlist.Rule{},
		Inject: []store.Injection{{Host: cerebrasAPI, Scheme: store.SchemeBearer}},
		// providers/cerebras.py and the SDK's _client.py:
		// os.environ.get("CEREBRAS_API_KEY").
		Env: []string{"CEREBRAS_API_KEY"},
	}
}

// Fireworks returns the Fireworks preset: inference under /inference/v1 and the
// control plane under /v1 (accounts, models, datasets, deployments,
// fine-tuning and batch jobs), with the key as a bearer token. pydantic-ai uses
// the openai SDK with base URL https://api.fireworks.ai/inference/v1
// (providers/fireworks.py); fw-ai python-sdk uses https://api.fireworks.ai
// (_client.py). Each call returns fresh slices.
// https://docs.fireworks.ai/api-reference/introduction
// https://docs.fireworks.ai/merged.openapi.yaml
//
// A `public: true` field on a model, deployed model or router lets any
// account query it; a path rule cannot see a body field, so it stays allowed.
func Fireworks() Preset {
	account := func(resource string) allowlist.Rule {
		return rule(fireworksAPI, anyMethod, "/v1/accounts/*/"+resource+"/**")
	}
	return Preset{
		Name:  "fireworks",
		Title: "Fireworks",
		Allow: []allowlist.Rule{
			rule(fireworksAPI, anyMethod, "/inference/v1/**"),
			rule(fireworksAPI, anyMethod, "/v1/**"),
		},
		Deny: []allowlist.Rule{
			// Users and service accounts and their API keys: create returns
			// the key, and every role may manage its own keys.
			// https://docs.fireworks.ai/api-reference/create-api-key
			// https://docs.fireworks.ai/accounts/users
			account("users"),
			// Secrets, MCP servers that send a stored secret to any URL, and
			// trace exports whose config holds credentials (python-sdk
			// Stainless spec: gatewayMcpServer, gatewayTrail).
			// https://docs.fireworks.ai/api-reference/create-secret
			account("secrets"),
			account("mcpServers"),
			account("trails"),
			// Customer-managed keys, SSO, and bindings that let another
			// principal assume an AWS role or use a node pool.
			// https://docs.fireworks.ai/tools-sdks/firectl/commands/identity-provider-create
			account("externalKeys"),
			account("identityProviders"),
			account("awsIamRoleBindings"),
			account("nodePoolBindings"),
			// Data retention and model access policy.
			// https://docs.fireworks.ai/api-reference/update-policy-settings
			account("policySettings"),
			// Spend caps (D139): quotas and usage limits.
			// https://docs.fireworks.ai/api-reference/update-quota
			account("quotas"),
			account("usageLimits"),
			account("userUsageLimits"),
			account("usageLimitIncreaseRequests"),
			// Billing, credits, plans and paid passes.
			// https://docs.fireworks.ai/api-reference/get-billing-summary
			// https://docs.fireworks.ai/api-reference/query-usage-costs
			account("billing"),
			account("billingUsage"),
			account("usageCosts"),
			account("billingSettings"),
			account("creditRedemptions"),
			account("pricingPlans"),
			account("developerPasses"),
			rule(fireworksAPI, anyMethod, "/v1/creditCodes/**"),
			// https://docs.fireworks.ai/api-reference/list-audit-logs
			account("auditLogs"),
			// POST /v1/auth/refresh refreshes a session JWT (merged spec).
			rule(fireworksAPI, anyMethod, "/v1/auth/**"),
		},
		Inject: []store.Injection{{Host: fireworksAPI, Scheme: store.SchemeBearer}},
		// providers/fireworks.py and python-sdk _client.py:
		// os.environ.get("FIREWORKS_API_KEY").
		Env: []string{"FIREWORKS_API_KEY"},
	}
}

// Together returns the Together AI preset: the v1, v2 and v3 APIs on
// api.together.xyz, which pydantic-ai and the legacy together-python use
// (providers/together.py, constants.py), and api.together.ai, which together-py
// v2 uses (_client.py), with the key as a bearer token. The console also lives
// on api.together.ai, so the rules name the API version prefixes only. The
// OpenAPI spec has no API key, member or invite route; keys are made in the
// console. Each call returns fresh slices.
// https://docs.together.ai/docs/api-keys-authentication
// https://docs.together.ai/openapi.yaml
func Together() Preset {
	var allow, deny []allowlist.Rule
	for _, host := range []string{togetherXYZ, togetherAI} {
		allow = append(allow,
			rule(host, anyMethod, "/v1/**"),
			rule(host, anyMethod, "/v2/**"),
			rule(host, anyMethod, "/v3/**"),
		)
		deny = append(deny,
			// Deployment secrets: create and update take a secret's value.
			// https://docs.together.ai/reference/deployments-secrets-create
			rule(host, anyMethod, "/v1/deployments/secrets/**"),
			// https://docs.together.ai/reference/billing-usage
			rule(host, anyMethod, "/v1/billing/**"),
		)
	}
	// OAuth token, token exchange and device authorization
	// (api.together.ai/.well-known/openid-configuration, together-py
	// lib/cli/auth.py); outside the allow rules, the deny rule holds if a
	// person widens them.
	deny = append(deny, rule(togetherAI, anyMethod, "/oauth/**"))
	return Preset{
		Name:  "together",
		Title: "Together AI",
		Allow: allow,
		Deny:  deny,
		Inject: []store.Injection{
			{Host: togetherXYZ, Scheme: store.SchemeBearer},
			{Host: togetherAI, Scheme: store.SchemeBearer},
		},
		// providers/together.py and together-py _client.py:
		// os.environ.get("TOGETHER_API_KEY").
		Env: []string{"TOGETHER_API_KEY"},
	}
}

// DeepInfra returns the DeepInfra preset: the API under /v1, which holds the
// OpenAI-compatible API under /v1/openai and the native inference API under
// /v1/inference, the Anthropic-compatible API under /anthropic, and the
// realtime transcription socket, with the key as a bearer token
// (openapi.json, security scheme HTTPBearer). Every SDK
// sends to api.deepinfra.com alone: deepinfra-python and deepinfra-node
// DEFAULT_BASE_URL, LiteLLM and langchain-deepinfra
// https://api.deepinfra.com/v1/openai. Custom deployments outside /v1
// (/deploy/**) and private models (/models/**) are not in it: a deployment's
// read answers its Hugging Face token field (DeploymentOut.config.weights,
// HFWeights.token). Payment, sign-in and OAuth routes are outside /v1 too.
// Each call returns fresh slices.
// https://api.deepinfra.com/openapi.json
// https://docs.deepinfra.com/chat/overview.md
// https://docs.deepinfra.com/apis/deepinfra-native.md
// https://docs.deepinfra.com/integrations/anthropic.md
func DeepInfra() Preset {
	return Preset{
		Name:  "deepinfra",
		Title: "DeepInfra",
		Allow: []allowlist.Rule{
			rule(deepinfraAPI, anyMethod, "/v1/**"),
			rule(deepinfraAPI, anyMethod, "/anthropic/**"),
			// Realtime transcription, at its own path and where the openai SDK
			// dials it under /v1/openai: its client events set the session,
			// send audio and close; none mints a key, a secret or a webhook.
			// https://docs.deepinfra.com/apis/realtime-transcription.md
			rule(deepinfraAPI, websocket, "/v1/realtime"),
			rule(deepinfraAPI, websocket, "/v1/openai/realtime"),
		},
		Deny: []allowlist.Rule{
			// API keys: create answers the new key, "the only place it is
			// ever returned" (openapi.json, CreatedApiToken.token); PATCH
			// changes a key's scopes; vercel_export writes a key into a
			// Vercel project (use the vercel preset directly for scoped
			// Vercel env var writes, which ask through the generic gate).
			// https://docs.deepinfra.com/account/authentication.md
			rule(deepinfraAPI, anyMethod, "/v1/api-tokens/**"),
			// A scoped JWT works like an API key, for up to a year.
			// https://docs.deepinfra.com/account/authentication.md
			rule(deepinfraAPI, anyMethod, "/v1/scoped-jwt/**"),
			// The token for a browser's realtime session, of unknown lifetime
			// (the dashboard's call, undocumented).
			rule(deepinfraAPI, anyMethod, "/v1/realtime/token/**"),
			// Hosted agents: each instance gets its own DeepInfra API key, on
			// a VM reached over SSH, and launch_token answers a dashboard link.
			// https://docs.deepinfra.com/agents/introduction.md
			rule(deepinfraAPI, anyMethod, "/v1/agents/**"),
			// An SSH key registered here is "installed on every instance you
			// create", hosted agents and their keys included.
			// https://docs.deepinfra.com/agents/introduction.md
			rule(deepinfraAPI, anyMethod, "/v1/ssh_keys/**"),
			// The account: DELETE /v1/me deletes it, PATCH changes it, and
			// /v1/me/** holds its team, rate limit and GPU pool requests.
			// https://api.deepinfra.com/openapi.json
			rule(deepinfraAPI, anyMethod, "/v1/me/**"),
		},
		Inject: []store.Injection{{Host: deepinfraAPI, Scheme: store.SchemeBearer}},
		// DeepInfra's docs, deepinfra-python, deepinfra-node and LiteLLM read
		// DEEPINFRA_API_KEY; langchain-deepinfra reads DEEPINFRA_API_TOKEN.
		Env: []string{"DEEPINFRA_API_KEY", "DEEPINFRA_API_TOKEN"},
		MintNotes: []MintNote{
			// A scoped JWT that names no lifetime works for a year, counted
			// here as 365 days.
			// https://docs.deepinfra.com/account/authentication.md
			{"POST", deepinfraAPI, "/v1/scoped-jwt", MintUnbounded, 365 * 24 * 60 * 60},
			{"POST", deepinfraAPI, "/v1/realtime/token", MintUnbounded, 0},
		},
		DenyNotes: []DenyNote{
			{rule(deepinfraAPI, anyMethod, "/v1/scoped-jwt/**"), "it answers a token that works like the key without scro, for up to a year", ""},
			{rule(deepinfraAPI, anyMethod, "/v1/realtime/token/**"), "it answers a token that works without scro for a time no one documents", ""},
		},
	}
}

// MoonshotAI returns the Moonshot AI (Kimi) preset: the OpenAI-compatible API
// under /v1 and the Anthropic-compatible API under /anthropic on the
// international host, with the key as a bearer token. pydantic-ai uses the
// openai SDK with base URL MOONSHOTAI_BASE_URL, else https://api.moonshot.ai/v1
// (providers/moonshotai.py). The China host api.moonshot.cn takes keys from
// its own console, so it is not in it. Keys, projects and members are managed
// only in the console and neither OpenAPI spec names a route for them, so it
// denies nothing. POST /v1/tools/fetch makes Moonshot fetch a URL server-side,
// like any model's web tool (inference). Each call returns fresh slices.
// https://platform.kimi.ai/docs/api/overview
// https://platform.kimi.ai/docs/api/messages
func MoonshotAI() Preset {
	return Preset{
		Name:  "moonshotai",
		Title: "Moonshot AI",
		Allow: []allowlist.Rule{
			rule(moonshotAPI, anyMethod, "/v1/**"),
			rule(moonshotAPI, anyMethod, "/anthropic/**"),
		},
		Deny:   []allowlist.Rule{},
		Inject: []store.Injection{{Host: moonshotAPI, Scheme: store.SchemeBearer}},
		// pydantic-ai reads MOONSHOTAI_API_KEY; Moonshot's docs use
		// MOONSHOT_API_KEY (https://platform.kimi.ai/docs/get-your-api-key).
		Env: []string{"MOONSHOTAI_API_KEY", "MOONSHOT_API_KEY"},
	}
}

// XAI returns the xAI preset: the REST API under /v1 and the realtime and
// Responses sockets on api.x.ai and its US regional host, with the key as a
// bearer token. It serves the OpenAI and Anthropic SDKs pointed at
// https://api.x.ai/v1. xai_sdk, which pydantic-ai's XaiProvider uses, speaks
// gRPC over HTTP/2 (xai_sdk client.py api_host, grpc.secure_channel), which
// the proxy process does not carry. The Management API
// on management-api.x.ai creates and rotates keys and manages billing; it
// takes a management key, which the .env import refuses, and no host of it is
// here. Each call returns fresh slices.
// https://docs.x.ai/developers/rest-api-reference/inference/chat
// https://docs.x.ai/developers/advanced-api-usage/regions
func XAI() Preset {
	return Preset{
		Name:  "xai",
		Title: "xAI",
		Allow: []allowlist.Rule{
			rule(xaiAPI, anyMethod, "/v1/**"),
			rule(xaiUS, anyMethod, "/v1/**"),
			// Realtime: its client events set the session, send audio and
			// items, and run responses; none mints a key, a secret or a webhook.
			// https://docs.x.ai/developers/rest-api-reference/inference/voice
			rule(xaiAPI, websocket, "/v1/realtime"),
			rule(xaiUS, websocket, "/v1/realtime"),
			// Responses: its one message, response.create, is what POST
			// /v1/responses takes; it mints no key, secret or webhook.
			// https://docs.x.ai/developers/advanced-api-usage/websocket-mode
			rule(xaiAPI, websocket, "/v1/responses"),
			rule(xaiUS, websocket, "/v1/responses"),
		},
		Deny: []allowlist.Rule{
			// A file's public URL serves it to anyone without a key (OpenAPI
			// POST /v1/files/{file_id}/public-url).
			// https://docs.x.ai/openapi.json
			rule(xaiAPI, anyMethod, "/v1/files/*/public-url/**"),
			rule(xaiUS, anyMethod, "/v1/files/*/public-url/**"),
			// A WebRTC or SIP call's media flows outside the proxy process, and
			// a SIP call reaches a phone number.
			// https://docs.x.ai/developers/rest-api-reference/inference/voice
			rule(xaiAPI, anyMethod, "/v1/realtime/calls/**"),
			rule(xaiUS, anyMethod, "/v1/realtime/calls/**"),
		},
		Inject: []store.Injection{
			{Host: xaiAPI, Scheme: store.SchemeBearer},
			{Host: xaiUS, Scheme: store.SchemeBearer},
		},
		// xai_sdk sync/client.py and pydantic-ai providers/xai.py:
		// os.getenv("XAI_API_KEY").
		Env: []string{"XAI_API_KEY"},
		MintNotes: []MintNote{
			// An ephemeral token for the realtime socket, which the request
			// names a lifetime for.
			// https://docs.x.ai/developers/rest-api-reference/inference/voice
			{"POST", xaiAPI, "/v1/realtime/client_secrets", MintCapped, lifetimecap.Cap},
			{"POST", xaiUS, "/v1/realtime/client_secrets", MintCapped, lifetimecap.Cap},
		},
		DenyNotes: []DenyNote{
			{rule(xaiAPI, anyMethod, "/v1/realtime/calls/**"), "it controls a call whose audio flows outside scro and may reach a phone number", ""},
			{rule(xaiUS, anyMethod, "/v1/realtime/calls/**"), "it controls a call whose audio flows outside scro and may reach a phone number", ""},
		},
	}
}

// ZAI returns the Z.ai preset for a standard key: the general API and the
// Responses and agents API on api.z.ai, with the key as a bearer token.
// pydantic-ai uses the openai SDK with base URL https://api.z.ai/api/paas/v4
// (providers/zai.py). Since 2026-10-16 a key's type sets its billing, not the
// endpoint, so each preset holds the routes its tools send that key to;
// ZAICodingPlan holds the Coding Plan's. Neither the OpenAPI spec nor the
// docs index names a route that returns or manages a key, so it denies
// nothing. Each call returns fresh slices.
// https://docs.z.ai/api-reference/introduction
// https://docs.z.ai/devpack/notice/api-key-management.md
func ZAI() Preset {
	return Preset{
		Name:  "zai",
		Title: "Z.ai",
		Allow: []allowlist.Rule{
			rule(zaiAPI, anyMethod, "/api/paas/v4/**"),
			rule(zaiAPI, anyMethod, "/api/v1/**"),
		},
		Deny:   []allowlist.Rule{},
		Inject: []store.Injection{{Host: zaiAPI, Scheme: store.SchemeBearer}},
		// providers/zai.py: os.getenv('ZAI_API_KEY').
		Env: []string{"ZAI_API_KEY"},
	}
}

// ZAICodingPlan returns the Z.ai preset for a GLM Coding Plan key: the
// Coding Plan's OpenAI-compatible API, the Anthropic-compatible API and the
// MCP servers, which take plan keys only, plus /api/paas/v4, where Z.ai's
// Vision MCP sends the key (@z_ai/mcp-server 0.1.6 loadEnvironmentConfig).
// It shares /api/paas/v4 with ZAI, so a token that holds both picks by the
// request's placeholder there. Each call returns fresh slices.
// https://docs.z.ai/devpack/faq.md
// https://docs.z.ai/devpack/tool/claude
// https://docs.z.ai/devpack/mcp/search-mcp-server
func ZAICodingPlan() Preset {
	return Preset{
		Name:  "zai-coding-plan",
		Title: "Z.ai Coding Plan",
		Allow: []allowlist.Rule{
			rule(zaiAPI, anyMethod, "/api/coding/paas/v4/**"),
			rule(zaiAPI, anyMethod, "/api/anthropic/**"),
			rule(zaiAPI, anyMethod, "/api/mcp/**"),
			rule(zaiAPI, anyMethod, "/api/paas/v4/**"),
		},
		Deny:   []allowlist.Rule{},
		Inject: []store.Injection{{Host: zaiAPI, Scheme: store.SchemeBearer}},
		// Goose reads ZAI_CODING_PLAN_API_KEY; Z.ai's Vision MCP reads
		// Z_AI_API_KEY (@z_ai/mcp-server 0.1.6 loadEnvironmentConfig).
		Env: []string{"ZAI_CODING_PLAN_API_KEY", "Z_AI_API_KEY"},
	}
}

// MiniMax returns the MiniMax preset: the international API's /v1 and /v2
// routes (text, speech, voice, image, music, video, files) and its
// Anthropic-compatible API under /anthropic, on api.minimax.io, with the key
// as a bearer token. pydantic-ai has no MiniMax provider; the OpenAI and
// Anthropic SDKs reach it with these base URLs. The China host api.minimax.cn
// is not in it. No OpenAPI spec in the docs index names a route that returns
// or manages a key, so it denies nothing. Each call returns fresh slices.
// https://platform.minimax.io/docs/guides/quickstart-preparation
// https://platform.minimax.io/docs/api-reference/text-anthropic-api
// https://platform.minimax.io/docs/llms.txt
func MiniMax() Preset {
	return Preset{
		Name:  "minimax",
		Title: "MiniMax",
		Allow: []allowlist.Rule{
			rule(minimaxAPI, anyMethod, "/v1/**"),
			rule(minimaxAPI, anyMethod, "/v2/**"),
			rule(minimaxAPI, anyMethod, "/anthropic/**"),
		},
		Deny:   []allowlist.Rule{},
		Inject: []store.Injection{{Host: minimaxAPI, Scheme: store.SchemeBearer}},
		// MiniMax's AI SDK provider reads MINIMAX_API_KEY.
		// https://platform.minimax.io/docs/api-reference/text-ai-sdk
		Env: []string{"MINIMAX_API_KEY"},
	}
}

// TypeSafe returns the TypeSafe preset: the two routes of its API on
// api.typesafe.ai, with the key as a bearer token (typesafe-sdk 0.6.0:
// constants.py DEFAULT_BASE_URL, _core/constants.py SYSTEM_ONE_PATH and
// MODELS_PATH, _core/transport.py `Authorization: Bearer`). pydantic-ai's
// TypeSafeProvider wraps that SDK. The API reference and the OpenAPI spec it
// links list only these two, and no route returns, mints or manages a key or
// manages members or billing: keys are made in the console
// (https://console.typesafe.ai/keys), so it denies nothing. Each route is
// named, so a route added under /v1 later is not allowed until it is
// checked. TYPESAFE_BASE_URL is the SDK's base URL. Each call returns fresh
// slices.
// https://docs.typesafe.ai/api/system-one.md
// https://docs.typesafe.ai/api/list-models.md
// https://api.typesafe.ai/openapi.json
func TypeSafe() Preset {
	return Preset{
		Name:  "typesafe",
		Title: "TypeSafe",
		Allow: []allowlist.Rule{
			rule(typesafeAPI, post, "/v1/systemone"),
			rule(typesafeAPI, get, "/v1/models"),
		},
		Deny:   []allowlist.Rule{},
		Inject: []store.Injection{{Host: typesafeAPI, Scheme: store.SchemeBearer}},
		// typesafe-sdk constants.py and pydantic-ai providers/typesafe.py
		// read TYPESAFE_API_KEY.
		Env:     []string{"TYPESAFE_API_KEY"},
		HostEnv: []string{"TYPESAFE_BASE_URL"},
	}
}

// PydanticAIGateway returns the Pydantic AI Gateway preset: the proxy routes
// under /proxy on the US and EU hosts, with the key as a bearer token.
// pydantic-ai's gateway provider adds `Authorization: Bearer {key}` to the
// requests of every route (providers/gateway.py _GatewayRequestHook), and its
// Anthropic route passes the key as auth_token, also a bearer token. The base
// URL comes from PYDANTIC_AI_GATEWAY_BASE_URL, then PAIG_BASE_URL, else from
// the region in the key (`pylf_v1_us_…` → https://gateway-us.pydantic.dev/proxy,
// _infer_base_url); HostEnv lets the .env import put that URL's host in place
// of these two. Keys are made in Logfire's Gateway settings and the docs name
// no gateway route that manages one, so it denies nothing. Each call returns
// fresh slices.
// https://pydantic.dev/docs/ai/overview/gateway/
func PydanticAIGateway() Preset {
	return Preset{
		Name:  "pydantic-ai-gateway",
		Title: "Pydantic AI Gateway",
		Allow: []allowlist.Rule{
			rule(gatewayUS, anyMethod, "/proxy/**"),
			rule(gatewayEU, anyMethod, "/proxy/**"),
		},
		Deny: []allowlist.Rule{},
		Inject: []store.Injection{
			{Host: gatewayUS, Scheme: store.SchemeBearer},
			{Host: gatewayEU, Scheme: store.SchemeBearer},
		},
		// providers/gateway.py: os.getenv('PYDANTIC_AI_GATEWAY_API_KEY',
		// os.getenv('PAIG_API_KEY')).
		Env: []string{"PYDANTIC_AI_GATEWAY_API_KEY"},
		// With no base URL set, gateway_provider infers one from the key's
		// region and raises for a key without one; this placeholder routes to
		// the US host, so an EU key needs PYDANTIC_AI_GATEWAY_BASE_URL.
		Placeholder: "pylf_v1_us_scro",
		HostEnv:     []string{"PYDANTIC_AI_GATEWAY_BASE_URL", "PAIG_BASE_URL"},
	}
}

// Refuseless returns the Refuseless preset: the API under /v1 on
// api.refuseless.com, which serves OpenAI-compatible routes (/v1/chat/completions,
// /v1/responses, /v1/completions, /v1/embeddings, /v1/models), the
// Anthropic-compatible Messages API (/v1/messages, /v1/messages/count_tokens),
// and the read-only credit balance (/v1/credits), with the key as a bearer token.
// POST /v1/messages accepts either x-api-key or Authorization: Bearer; the proxy
// strips x-api-key and attaches Bearer, so both OpenAI and Anthropic SDKs work.
// Crypto billing top-ups (/v1/top-ups/**) are denied. Keys, members and account
// settings live only in the console and the OpenAPI spec names no route for
// them. Each call returns fresh slices.
// https://docs.refuseless.com/openapi.json
// https://docs.refuseless.com/authentication.md
// https://docs.refuseless.com/api/messages.md
// https://docs.refuseless.com/api/top-ups.md
func Refuseless() Preset {
	return Preset{
		Name:  "refuseless",
		Title: "Refuseless",
		Allow: []allowlist.Rule{rule(refuselessAPI, anyMethod, "/v1/**")},
		Deny: []allowlist.Rule{
			// Crypto top-ups: POST /v1/top-ups opens a payment invoice against
			// the account's 20 unpaid top-ups per 24-hour cap (billing).
			// https://docs.refuseless.com/api/top-ups.md
			rule(refuselessAPI, anyMethod, "/v1/top-ups/**"),
		},
		Inject: []store.Injection{{Host: refuselessAPI, Scheme: store.SchemeBearer}},
		// Refuseless's docs, LiteLLM, models.dev (OpenCode), Mastra and oh-my-pi
		// read REFUSELESS_API_KEY.
		Env: []string{"REFUSELESS_API_KEY"},
	}
}

// OrcaRouter returns the OrcaRouter preset: the data-plane API under /v1
// (OpenAI-compatible chat, responses, embeddings, images, audio, video, models,
// Anthropic-compatible /v1/messages, /v1/systemone, /v1/generation, /v1/asset,
// and /v1/tools) and Gemini native routes under /v1beta on api.orcarouter.ai,
// with the key as a bearer token. Authorization: Bearer works on every endpoint,
// including /v1/messages and /v1beta/models/*, so OpenAI, Anthropic and
// google-genai SDKs work through the proxy. Control-plane routes (/api/**,
// including PKCE POST /api/v1/auth/keys, keys, BYOK, policies and logs) and
// workspace Prometheus metrics (/metrics/workspace) are outside /v1 and /v1beta
// and require a console session or Admin/Owner role, so it denies nothing.
// ORCAROUTER_BASE_URL is the base URL env var read by OrcaRouter's MCP server
// and self-hosted setups. Each call returns fresh slices.
// https://docs.orcarouter.ai/openapi.yaml
// https://docs.orcarouter.ai/getting-started/get-api-key.md
// https://docs.orcarouter.ai/privacy/control-plane-data-plane.md
func OrcaRouter() Preset {
	return Preset{
		Name:  "orcarouter",
		Title: "OrcaRouter",
		Allow: []allowlist.Rule{
			rule(orcarouterAPI, anyMethod, "/v1/**"),
			rule(orcarouterAPI, anyMethod, "/v1beta/**"),
		},
		Deny:   []allowlist.Rule{},
		Inject: []store.Injection{{Host: orcarouterAPI, Scheme: store.SchemeBearer}},
		// orcarouter-ai-sdk-provider, @orcarouter/mcp, models.dev (OpenCode) and
		// Mastra read ORCAROUTER_API_KEY.
		Env:     []string{"ORCAROUTER_API_KEY"},
		HostEnv: []string{"ORCAROUTER_BASE_URL"},
	}
}

// Meta returns the Meta Model API (Muse models) preset on api.meta.ai with
// Bearer auth (META_API_KEY). Allows POST /v1/responses, POST
// /v1/chat/completions, GET /v1/models, and GET /muse-code/models; denies
// POST /muse-code/key (and any method under /muse-code/key/**) key-minting by
// default with a deny note. For Muse Code subscriptions, paste the minted
// Model API key into the vault so clients send the placeholder. Each call
// returns fresh slices.
// https://dev.meta.ai/docs/models
func Meta() Preset {
	denyRule := rule(metaAPI, anyMethod, "/muse-code/key/**")
	denyNotes := []DenyNote{
		{denyRule, "it mints a new Meta Model API key usable without scro", "paste the minted Muse Code key into the vault so clients send the placeholder"},
	}
	return Preset{
		Name:  "meta",
		Title: "Meta",
		Allow: []allowlist.Rule{
			rule(metaAPI, post, "/v1/responses"),
			rule(metaAPI, post, "/v1/chat/completions"),
			rule(metaAPI, get, "/v1/models"),
			rule(metaAPI, get, "/muse-code/models"),
		},
		Deny:       []allowlist.Rule{denyRule},
		DenyNotes:  denyNotes,
		Inject:     []store.Injection{{Host: metaAPI, Scheme: store.SchemeBearer}},
		Env:        []string{"META_API_KEY"},
		SecretPage: "https://dev.meta.ai/docs/models",
	}
}
