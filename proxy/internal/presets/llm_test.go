package presets

import (
	"testing"

	"github.com/dsfaccini/scro/proxy/internal/store"
)

type call struct{ method, host, path string }

func checkCalls(t *testing.T, p Preset, allowed bool, calls []call) {
	t.Helper()
	for _, c := range calls {
		if d := match(p, c.method, c.host, c.path); d.Allowed != allowed {
			t.Errorf("%s: %s %s%s allowed=%v: %s", p.Name, c.method, c.host, c.path, d.Allowed, d.Reason)
		}
	}
}

func TestLLMInjections(t *testing.T) {
	bearer := func(host string) store.Injection { return store.Injection{Host: host, Scheme: store.SchemeBearer} }
	// The logfire SDK sends a token as the whole Authorization value.
	logfire := func(host string) store.Injection {
		return store.Injection{Host: host, Scheme: store.SchemeHeader, Name: "Authorization"}
	}
	want := map[string][]store.Injection{
		"openai":      {bearer("api.openai.com")},
		"anthropic":   {{Host: "api.anthropic.com", Scheme: store.SchemeHeader, Name: "x-api-key"}},
		"claude-code": {bearer("api.anthropic.com")},
		"gemini":      {{Host: "generativelanguage.googleapis.com", Scheme: store.SchemeHeader, Name: "x-goog-api-key"}},
		"groq":        {bearer("api.groq.com")},
		"mistral":     {bearer("api.mistral.ai"), bearer("console.mistral.ai"), bearer("chat.mistral.ai")},
		"cohere":      {bearer("api.cohere.com")},
		"openrouter":  {bearer("openrouter.ai")},
		"huggingface": {bearer("router.huggingface.co"), bearer("huggingface.co")},
		"deepseek":    {bearer("api.deepseek.com")},
		"cerebras":    {bearer("api.cerebras.ai")},
		"fireworks":   {bearer("api.fireworks.ai")},
		"together":    {bearer("api.together.xyz"), bearer("api.together.ai")},
		"deepinfra":   {bearer("api.deepinfra.com")},
		"moonshotai":  {bearer("api.moonshot.ai")},
		"xai":         {bearer("api.x.ai"), bearer("us.api.x.ai")},
		"zai":         {bearer("api.z.ai")},
		"elevenlabs":  {{Host: "api.elevenlabs.io", Scheme: store.SchemeHeader, Name: "xi-api-key"}},
		"cloudflare":  {bearer("api.cloudflare.com")},
		"tailscale":   {bearer("api.tailscale.com")},
		"minimax":     {bearer("api.minimax.io")},
		"typesafe":    {bearer("api.typesafe.ai")},
		"logfire":     {logfire("logfire-us.pydantic.dev"), logfire("logfire-eu.pydantic.dev")},
		"tavily":      {bearer("api.tavily.com")},
		"tinify":      {{Host: "api.tinify.com", Scheme: store.SchemeBasic, Name: "api"}},
		"pinecone":    {{Host: "api.pinecone.io", Scheme: store.SchemeHeader, Name: "Api-Key"}},

		"pydantic-ai-gateway": {bearer("gateway-us.pydantic.dev"), bearer("gateway-eu.pydantic.dev")},
		"refuseless":          {bearer("api.refuseless.com")},
		"orcarouter":          {bearer("api.orcarouter.ai")},
		"logfire-read":        {logfire("logfire-us.pydantic.dev"), logfire("logfire-eu.pydantic.dev")},
		"zai-coding-plan":     {bearer("api.z.ai")},
		"hetzner-cloud":       {bearer("api.hetzner.cloud")},
		"railway":             {bearer("backboard.railway.com")},
		"railway-project":     {{Host: "backboard.railway.com", Scheme: store.SchemeHeader, Name: "project-access-token"}},
		"fly": {{Host: "api.fly.io", Scheme: store.SchemeFlyV1}, {Host: "api.machines.dev", Scheme: store.SchemeFlyV1},
			{Host: "registry.fly.io", Scheme: store.SchemeBasic, Name: "x"}, {Host: "fly.io", Scheme: store.SchemeFlyV1}},
		"slack":         {bearer("slack.com"), bearer("files.slack.com")},
		"slack-user":    {bearer("slack.com"), bearer("files.slack.com")},
		"vultr":         {bearer("api.vultr.com")},
		"e2b":           {{Host: "api.e2b.app", Scheme: store.SchemeHeader, Name: "X-API-Key"}},
		"polar":         {bearer("api.polar.sh")},
		"polar-sandbox": {bearer("sandbox-api.polar.sh")},
		"fal": {
			{Host: "fal.run", Scheme: store.SchemeKey},
			{Host: "queue.fal.run", Scheme: store.SchemeKey},
			{Host: "rest.alpha.fal.ai", Scheme: store.SchemeKey},
			{Host: "api.fal.ai", Scheme: store.SchemeKey},
		},
		"vercel":         {bearer("api.vercel.com")},
		"planetscale":    {{Host: "api.planetscale.com", Scheme: store.SchemeHeader, Name: "Authorization"}},
		"scrapecreators": {{Host: "api.scrapecreators.com", Scheme: store.SchemeHeader, Name: "x-api-key"}},
		"agent37": {
			bearer("api.agent37.com"),
			{Host: "sandbox.agent37.app", Scheme: store.SchemeHeader, Name: "X-Agent37-Key"},
		},
		"fishaudio": {bearer("api.fish.audio")},
		"scaleway":  {{Host: "api.scaleway.com", Scheme: store.SchemeHeader, Name: "X-Auth-Token"}},
		"meta":      {bearer("api.meta.ai")},
		"google-search-console": {
			{Host: "searchconsole.googleapis.com", Scheme: store.SchemeGoogleOAuth},
			{Host: "oauth2.googleapis.com", Scheme: store.SchemeGoogleOAuth},
		},
		"npm":       {bearer("registry.npmjs.org")},
		"pypi":      {{Host: "upload.pypi.org", Scheme: store.SchemeBasic, Name: "__token__"}},
		"testpypi":  {{Host: "test.pypi.org", Scheme: store.SchemeBasic, Name: "__token__"}},
		"crates-io": {{Host: "crates.io", Scheme: store.SchemeHeader, Name: "Authorization"}},
		"mcp":       {},
	}
	for _, p := range All() {
		if p.Gate != "" {
			continue
		}
		w := want[p.Name]
		if len(p.Inject) != len(w) {
			t.Errorf("%s injections %+v, want %+v", p.Name, p.Inject, w)
			continue
		}
		for i := range w {
			if p.Inject[i].Host != w[i].Host || !store.SameInjection(p.Inject[i], w[i]) {
				t.Errorf("%s injections %+v, want %+v", p.Name, p.Inject, w)
			}
		}
	}
	if len(All()) != len(want)+7 {
		t.Errorf("%d presets, want GitHub, AWS, Google Cloud, Google Workspace, Azure, Cloudflare R2, ss-broker and %d others", len(All()), len(want))
	}
}

// Paths the groq, mistralai, cohere and huggingface_hub SDKs, and the openai
// SDK pointed at OpenRouter and DeepSeek, call, plus routes from each API
// reference, which the presets must allow.
func TestLLMAllowsPhase2Calls(t *testing.T) {
	const gr, m, c, or, hr, hh, d = groqAPI, mistralAPI, cohereAPI, openrouterAPI, hfRouter, hfHub, deepseekAPI
	checkCalls(t, Groq(), true, []call{
		{"POST", gr, "/openai/v1/chat/completions"},
		{"POST", gr, "/openai/v1/responses"},
		{"GET", gr, "/openai/v1/models"},
		{"POST", gr, "/openai/v1/audio/transcriptions"},
		{"POST", gr, "/openai/v1/batches/batch_1/cancel"},
		{"GET", gr, "/openai/v1/files/file_1/content"},
		{"POST", gr, "/v1/fine_tunings"},
		{"GET", gr, "/v1/fine_tunings/ft_1"},
	})
	checkCalls(t, Mistral(), true, []call{
		{"POST", m, "/v1/chat/completions"},
		{"POST", m, "/v1/fim/completions"},
		{"POST", m, "/v1/embeddings"},
		{"GET", m, "/v1/models"},
		{"POST", m, "/v1/files"},
		{"GET", m, "/v1/files/f_1/url"},
		{"POST", m, "/v1/conversations"},
		{"POST", m, "/v1/agents/completions"},
		{"POST", m, "/v1/ocr"},
		{"GET", m, "/v1/users/me"},
		{"GET", m, "/v1/libraries/l_1/documents"},
		{"POST", m, "/v1/connectors/c_1/tools/t/call"},
		{"GET", m, "/v2/prompts"},
		// Mistral Vibe 3.2.0's routes on the console and Le Chat hosts.
		{"GET", mistralConsole, "/api/vibe/whoami"},
		{"GET", mistralChat, "/api/v1/code/managed-config"},
		{"GET", mistralChat, "/api/v1/code/plugins"},
		{"GET", mistralChat, "/api/v1/code/plugins/p-1/versions/3/content?purpose=preview"},
		{"PUT", mistralChat, "/api/v1/code/plugins/p-1/enabled"},
	})
	checkCalls(t, Cohere(), true, []call{
		{"POST", c, "/v2/chat"},
		{"POST", c, "/v2/embed"},
		{"POST", c, "/v2/rerank"},
		{"POST", c, "/v2/batches/b_1:cancel"},
		{"POST", c, "/v2/audio/transcriptions"},
		{"POST", c, "/v1/chat"},
		{"POST", c, "/v1/check-api-key"},
		{"GET", c, "/v1/models"},
		{"GET", c, "/v1/finetuning/finetuned-models"},
	})
	checkCalls(t, OpenRouter(), true, []call{
		{"POST", or, "/api/v1/chat/completions"},
		{"POST", or, "/api/v1/responses"},
		{"POST", or, "/api/v1/messages"},
		{"POST", or, "/api/v1/embeddings"},
		{"GET", or, "/api/v1/models"},
		{"GET", or, "/api/v1/key"},
		{"GET", or, "/api/v1/generation?id=gen_1"},
		{"POST", or, "/api/v1/files"},
		{"GET", or, "/api/v1/activity"},
	})
	checkCalls(t, HuggingFace(), true, []call{
		{"POST", hr, "/v1/chat/completions"},
		{"GET", hr, "/v1/models"},
		{"POST", hr, "/together/v1/chat/completions"},
		{"POST", hr, "/hf-inference/models/org/model/pipeline/feature-extraction"},
		{"GET", hh, "/api/models/org/model?expand=inferenceProviderMapping"},
		{"GET", hh, "/api/models/org/model/revision/main"},
		{"GET", hh, "/api/models/org/model/tree/main/sub"},
		{"GET", hh, "/api/whoami-v2"},
		{"HEAD", hh, "/org/model/resolve/main/model.safetensors"},
		{"GET", hh, "/org/model/resolve/main/sub/dir/weights.bin"},
		{"GET", hh, "/gpt2/resolve/main/config.json"},
		{"GET", hh, "/datasets/org/data/resolve/main/README.md"},
		{"GET", hh, "/spaces/org/space/resolve/main/app.py"},
		{"GET", hh, "/api/resolve-cache/models/org/model/abc123/config.json?etag=x"},
	})
	checkCalls(t, DeepSeek(), true, []call{
		{"POST", d, "/chat/completions"},
		{"POST", d, "/v1/chat/completions"},
		{"POST", d, "/responses"},
		{"POST", d, "/beta/completions"},
		{"POST", d, "/anthropic/v1/messages"},
		{"GET", d, "/models"},
		{"GET", d, "/user/balance"},
		{"POST", d, "/files"},
		{"POST", d, "/v1/tools/search"},
	})
}

func TestLLMDeniesPhase2CredentialRoutes(t *testing.T) {
	const gr, m, c, or, hh = groqAPI, mistralAPI, cohereAPI, openrouterAPI, hfHub
	checkCalls(t, Groq(), false, []call{
		// Not an allowed prefix.
		{"POST", gr, "/v1/chat/completions"},
		{"GET", gr, "/openai/v2/models"},
	})
	checkCalls(t, Mistral(), false, []call{
		{"GET", m, "/v1/admin/users"},
		{"POST", m, "/v1/admin/users-invite"},
		{"PUT", m, "/v1/admin/spend-limit"},
		{"POST", m, "/v1/admin/workspaces"},
		{"PUT", m, "/v1/service_accounts/sa_1/roles"},
		{"GET", m, "/v1/service_accounts/assignable_roles"},
		{"PUT", m, "/v1/libraries/l_1/share"},
		{"DELETE", m, "/v1/libraries/l_1/share"},
		{"PUT", m, "/v1/connectors/c_1/share"},
		// Only Vibe's exact routes on the console and Le Chat hosts: no
		// account-context, which takes an OIDC token, no sign-in, whose
		// exchange answers a new key, and no other method.
		{"GET", mistralConsole, "/api/vibe/account-context"},
		{"POST", mistralConsole, "/api/vibe/sign-in"},
		{"POST", mistralConsole, "/api/vibe/sign-in/s_1/exchange"},
		{"POST", mistralConsole, "/api/vibe/whoami"},
		{"GET", mistralConsole, "/api/keys"},
		{"PUT", mistralChat, "/api/v1/code/managed-config"},
		{"POST", mistralChat, "/api/v1/code/plugins"},
		{"GET", mistralChat, "/api/v1/code/plugins/p-1"},
		{"GET", mistralChat, "/api/v1/code/plugins/p-1/enabled"},
		{"DELETE", mistralChat, "/api/v1/code/plugins/p-1/versions/3/content"},
		{"GET", mistralChat, "/v1/chat/completions"},
		{"GET", mistralConsole, "/v1/models"},
		// Bypass attempts.
		{"GET", m, "/V1/Admin/users"},
		{"GET", m, "/v1/admin.json/users"},
		{"GET", m, "//v1//admin/users/"},
	})
	checkCalls(t, Cohere(), false, []call{
		{"POST", c, "/v3/chat"},
	})
	checkCalls(t, OpenRouter(), false, []call{
		{"POST", or, "/api/v1/keys"},
		{"GET", or, "/api/v1/keys"},
		{"PATCH", or, "/api/v1/keys/hash_1"},
		{"POST", or, "/api/v1/auth/keys"},
		{"POST", or, "/api/v1/auth/keys/code"},
		{"POST", or, "/api/v1/oauth/token"},
		{"POST", or, "/api/v1/byok"},
		{"PATCH", or, "/api/v1/byok/b_1"},
		{"PUT", or, "/api/v1/vault/secrets/NAME"},
		{"PUT", or, "/api/v1/vault/interns/i_1/secrets/NAME"},
		{"POST", or, "/api/v1/guardrails/g_1/assignments/keys/remove"},
		{"PATCH", or, "/api/v1/organization/settings"},
		{"POST", or, "/api/v1/workspaces/w_1/members/add"},
		{"PUT", or, "/api/v1/workspaces/w_1/budgets/monthly"},
		{"POST", or, "/api/v1/scim/sync-jobs"},
		{"POST", or, "/api/v1/external-users"},
		{"POST", or, "/api/v1/private-endpoints"},
		{"GET", or, "/api/v1/credits"},
		{"POST", or, "/api/v1/credits/coinbase"},
		{"POST", or, "/api/v1/observability/destinations"},
		// Bypass attempts.
		{"POST", or, "/API/V1/Keys"},
		{"POST", or, "/api/v1/keys.json"},
		{"POST", or, "/api/v1/x/../keys"},
		// Not an allowed prefix.
		{"GET", or, "/settings/keys"},
	})
	checkCalls(t, HuggingFace(), false, []call{
		{"GET", hh, "/api/models/org/model/xet-read-token/main"},
		{"GET", hh, "/api/datasets/org/data/xet-read-token/abc123"},
		{"GET", hh, "/api/spaces/org/space/xet-write-token/main"},
		{"GET", hh, "/api/buckets/org/bucket/xet-read-token"},
		{"GET", hh, "/api/models/org/model/jwt"},
		{"GET", hh, "/api/spaces/org/space/jwt?write=true"},
		{"GET", hh, "/api/registry/token"},
		{"POST", hh, "/oauth/token"},
		{"GET", hh, "/oauth/userinfo"},
		// Hub writes (D137).
		{"POST", hh, "/api/repos/create"},
		{"POST", hh, "/api/models/org/model/commit/main"},
		{"POST", hh, "/api/models/org/model/preupload/main"},
		{"DELETE", hh, "/api/repos/delete"},
		{"POST", hh, "/api/settings/webhooks"},
		{"POST", hh, "/api/spaces/org/space/secrets"},
		{"POST", hh, "/api/jobs/org"},
		{"PUT", hh, "/org/model/resolve/main/x"},
		// Not an allowed path.
		{"GET", hh, "/org/model/blob/main/x"},
		// Bypass attempts.
		{"GET", hh, "/api/models/org/model/XET-READ-TOKEN/main"},
		{"GET", hh, "/api/models/org/model/xet-read-token.json/main"},
		{"GET", hh, "/api/models/org/model/jwt:x"},
	})
}

// Paths the openai, anthropic and google-genai SDKs call (their resources/
// modules), which the presets must allow.
func TestLLMAllowsSDKCalls(t *testing.T) {
	const o, a, g = openaiAPI, anthropicAPI, geminiAPI
	checkCalls(t, OpenAI(), true, []call{
		{"POST", o, "/v1/chat/completions"},
		{"POST", o, "/v1/responses"},
		{"GET", o, "/v1/responses/resp_1?stream=true"},
		{"GET", o, "/v1/models"},
		{"POST", o, "/v1/embeddings"},
		{"POST", o, "/v1/files"},
		{"POST", o, "/v1/uploads/upload_1/parts"},
		{"POST", o, "/v1/audio/transcriptions"},
		{"POST", o, "/v1/batches"},
		{"POST", o, "/v1/fine_tuning/jobs"},
		{"GET", o, "/v1/fine_tuning/jobs/ftjob-1/checkpoints"},
		{"POST", o, "/v1/assistants"},
		{"POST", o, "/v1/vector_stores/vs_1/files"},
		{"GET", o, "/v1/webhook_event_types"},
		// Under the lifetime cap (docs/design/websocket.md §8.1).
		{"POST", o, "/v1/realtime/client_secrets"},
		{"POST", o, "/v1/realtime/translations/client_secrets"},
		// WebRTC calls: create and hangup, which the mint notes warn of.
		// GPT-Live's create passes the rules; internal/sipcall refuses a SIP
		// transport.
		{"POST", o, "/v1/realtime/calls"},
		{"POST", o, "/v1/realtime/calls/rtc_1/hangup"},
		{"POST", o, "/v1/live/sessions"},
		{"POST", o, "/v1/live/sessions/s_1/hangup"},
		{"GET", o, "/v1/live/sessions/s_1/content"},
	})
	checkCalls(t, Anthropic(), true, []call{
		{"POST", a, "/v1/messages"},
		{"POST", a, "/v1/messages?beta=true"},
		{"POST", a, "/v1/messages/count_tokens"},
		{"POST", a, "/v1/messages/batches"},
		{"GET", a, "/v1/models"},
		{"POST", a, "/v1/files"},
		{"POST", a, "/v1/skills?beta=true"},
		{"GET", a, "/v1/environments/env_1?beta=true"},
	})
	checkCalls(t, Gemini(), true, []call{
		{"POST", g, "/v1beta/models/gemini-2.5-flash:generateContent"},
		{"POST", g, "/v1beta/models/gemini-2.5-flash:streamGenerateContent?alt=sse"},
		{"POST", g, "/v1/models/gemini-embedding-001:embedContent"},
		{"POST", g, "/v1alpha/models/gemini-2.5-flash:countTokens"},
		{"GET", g, "/v1beta/models"},
		{"POST", g, "/upload/v1beta/files"},
		{"POST", g, "/upload/v1beta/files?upload_id=abc&upload_protocol=resumable"},
		{"GET", g, "/v1beta/files/abc"},
		{"GET", g, "/v1beta/files/abc:download?alt=media"},
		{"POST", g, "/v1beta/cachedContents"},
		{"POST", g, "/v1beta/batches/b1:cancel"},
		{"GET", g, "/v1beta/tunedModels/t1"},
	})
}

// TestClaudeCodeRoutes: the claude-code preset allows the model routes
// Claude Code 2.1.336 sends its setup token to, and refuses its account and
// settings routes, which a run through a recording proxy showed it also
// sends the token to (docs/login-migration.md §3.1).
func TestClaudeCodeRoutes(t *testing.T) {
	const a = anthropicAPI
	checkCalls(t, ClaudeCode(), true, []call{
		{"POST", a, "/v1/messages?beta=true"},
		{"POST", a, "/v1/messages/count_tokens?beta=true"},
	})
	checkCalls(t, ClaudeCode(), false, []call{
		{"GET", a, "/v1/messages"},
		{"POST", a, "/v1/messages/batches"},
		{"GET", a, "/v1/models"},
		{"GET", a, "/v1/mcp_servers?limit=1000"},
		{"GET", a, "/api/claude_code/settings"},
		{"GET", a, "/api/claude_cli/bootstrap"},
		{"GET", a, "/api/oauth/profile"},
		{"POST", a, "/api/oauth/claude_cli/create_api_key"},
		{"POST", a, "/v1/oauth/token"},
		{"POST", a, "/v1/organizations/invites"},
		{"POST", a, "/v1/vaults"},
		{"GET", a, "/v1/vaults"},
		{"POST", a, "/v1/vaults/vlt_1/credentials"},
		{"GET", a, "/v1/vaults/vlt_1/credentials/vcrd_1"},
		{"DELETE", a, "/v1/vaults/vlt_1/credentials/vcrd_1"},
		{"POST", a, "/v1/sessions"},
		{"GET", a, "/v1/sessions/ses_1"},
		{"GET", a, "/v1/sessions/ses_1/events/stream"},
	})
}

func TestLLMDeniesCredentialRoutes(t *testing.T) {
	const o, a, g = openaiAPI, anthropicAPI, geminiAPI
	checkCalls(t, OpenAI(), false, []call{
		{"POST", o, "/v1/organization/admin_api_keys"},
		{"GET", o, "/v1/organization/projects/proj_1/api_keys"},
		{"POST", o, "/v1/organization/projects/proj_1/service_accounts/sa_1/api_keys"},
		{"POST", o, "/v1/organization/invites"},
		{"POST", o, "/v1/organization/spend_limit"},
		{"POST", o, "/v1/projects/proj_1/roles"},
		{"POST", o, "/v1/projects/proj_1/users/u_1/roles"},
		{"POST", o, "/v1/realtime/sessions"},
		{"POST", o, "/v1/realtime/transcription_sessions"},
		{"POST", o, "/v1/realtime/calls/rtc_1/accept"},
		{"POST", o, "/v1/realtime/calls/rtc_1/reject"},
		{"POST", o, "/v1/realtime/calls/rtc_1/refer"},
		{"POST", o, "/v1/realtime/calls/rtc_1/refer.json"},
		{"POST", o, "/v1/realtime/calls/rtc_1/accept:x"},
		{"POST", o, "/v1/realtime/calls/rtc_1/Refer/x"},
		{"POST", o, "/v1/realtime/calls/rtc_1/%72efer"},
		{"GET", o, "/v1/realtime/calls/rtc_1"},
		{"DELETE", o, "/v1/realtime/calls/rtc_1"},
		{"POST", o, "/v1/realtime/calls/rtc_1"},
		{"GET", o, "/v1/realtime/calls/rtc_1/hangup"},
		{"POST", o, "/v1/realtime/calls/rtc_1/hangup/x"},
		{"POST", o, "/v1/live/sessions/s_1/accept"},
		{"POST", o, "/v1/live/sessions/s_1/reject"},
		{"POST", o, "/v1/live/sessions/s_1/refer"},
		{"POST", o, "/v1/chatkit/sessions"},
		{"POST", o, "/v1/chatkit/sessions/cksess_1/cancel"},
		{"POST", o, "/v1/webhook_endpoints"},
		{"POST", o, "/v1/webhook_endpoints/we_1/rotate_secret"},
		{"POST", o, "/v1/fine_tuning/checkpoints/ft:gpt-4o-mini:org::ckpt-1/permissions"},
		{"DELETE", o, "/v1/fine_tuning/checkpoints/ft:gpt-4o-mini:org::ckpt-1/permissions/cp_1"},
		// Bypass attempts.
		{"POST", o, "//v1//organization/admin_api_keys/"},
		{"POST", o, "/V1/Organization/admin_api_keys"},
		{"POST", o, "/v1/realtime.json/sessions"},
		{"POST", o, "/v1/realtime/sessions.json"},
		{"POST", o, "/v1/%72ealtime/transcription_sessions"},
		{"POST", o, "/v1/x/../realtime/sessions"},
		{"POST", "api.openai.com:443", "/v1/realtime/sessions"},
	})
	checkCalls(t, Anthropic(), false, []call{
		{"GET", a, "/v1/organizations/me"},
		{"GET", a, "/v1/organizations/api_keys"},
		{"POST", a, "/v1/organizations/invites"},
		{"POST", a, "/v1/organizations/workspaces/w_1/members"},
		{"POST", a, "/v1/organizations/tunnels/t_1/rotate_token"},
		{"POST", a, "/v1/tunnels/t_1/rotate_token?beta=true"},
		{"POST", a, "/v1/tunnels/t_1/reveal_token?beta=true"},
		{"GET", a, "/v1/environments/env_1/work/poll?beta=true"},
		{"POST", a, "/v1/environments/env_1/work/w_1/ack?beta=true"},
		{"POST", a, "/v1/oauth/token"},
		{"POST", a, "/v1/vaults"},
		{"GET", a, "/v1/vaults"},
		{"POST", a, "/v1/vaults/vlt_1/credentials"},
		{"GET", a, "/v1/vaults/vlt_1/credentials/vcrd_1"},
		{"DELETE", a, "/v1/vaults/vlt_1/credentials/vcrd_1"},
		{"POST", a, "/v1/sessions"},
		{"GET", a, "/v1/sessions/ses_1"},
		{"GET", a, "/v1/sessions/ses_1/events/stream"},
	})
	checkCalls(t, Gemini(), false, []call{
		{"POST", g, "/v1beta/auth_tokens"},
		{"POST", g, "/v1alpha/auth_tokens"},
		{"POST", g, "/v1/auth_tokens"},
		{"POST", g, "/v1beta/AUTH_TOKENS/"},
		// Google custom-method syntax (D146).
		{"POST", g, "/v1alpha/auth_tokens:create"},
		{"POST", g, "/v1beta/tunedModels/t1/permissions:batchCreate"},
		{"POST", g, "/v1beta/tunedModels/t1/permissions"},
		{"PATCH", g, "/v1beta/tunedModels/t1/permissions/p1"},
		{"POST", g, "/v1beta/corpora/c1/permissions"},
		// Not an allowed prefix.
		{"GET", g, "/v2/models"},
	})
}

// Paths pydantic-ai's providers (the openai SDK), the anthropic SDK and the
// fireworks and together SDKs call, plus routes from each API reference, which
// the presets must allow.
func TestLLMAllowsPhase3Calls(t *testing.T) {
	const cb, fw, tx, ta, ms, x, xu, z, mm, gu, ge = cerebrasAPI, fireworksAPI, togetherXYZ, togetherAI, moonshotAPI, xaiAPI, xaiUS, zaiAPI, minimaxAPI, gatewayUS, gatewayEU
	checkCalls(t, Cerebras(), true, []call{
		{"POST", cb, "/v1/chat/completions"},
		{"POST", cb, "/v1/completions"},
		{"GET", cb, "/v1/models"},
		{"POST", cb, "/v1/batches"},
		{"DELETE", cb, "/v1/batches/b_1"},
		{"GET", cb, "/v1/files/f_1/content"},
	})
	checkCalls(t, Fireworks(), true, []call{
		{"POST", fw, "/inference/v1/chat/completions"},
		{"POST", fw, "/inference/v1/messages"},
		{"POST", fw, "/inference/v1/responses"},
		{"POST", fw, "/inference/v1/embeddings"},
		{"GET", fw, "/inference/v1/models"},
		{"GET", fw, "/v1/accounts/acct"},
		{"POST", fw, "/v1/accounts/acct/datasets"},
		{"POST", fw, "/v1/accounts/acct/deployments"},
		{"POST", fw, "/v1/accounts/acct/supervisedFineTuningJobs"},
		{"POST", fw, "/v1/accounts/acct/batchInferenceJobs"},
		{"GET", fw, "/v1/accounts/acct/models/m:getDownloadEndpoint"},
	})
	checkCalls(t, DeepInfra(), true, []call{
		{"POST", deepinfraAPI, "/v1/openai/chat/completions"},
		{"POST", deepinfraAPI, "/v1/openai/embeddings"},
		{"GET", deepinfraAPI, "/v1/openai/models"},
		{"POST", deepinfraAPI, "/v1/inference/meta-llama/Llama-3.3-70B-Instruct"},
		{"POST", deepinfraAPI, "/v1/chat/completions"},
		{"POST", deepinfraAPI, "/v1/batches"},
		{"POST", deepinfraAPI, "/v1/text-to-speech/v_1"},
		{"POST", deepinfraAPI, "/v1/lora/create"},
		{"POST", deepinfraAPI, "/v1/sandboxes/s_1/exec"},
		{"POST", deepinfraAPI, "/anthropic/v1/messages"},
	})
	checkCalls(t, Together(), true, []call{
		{"POST", tx, "/v1/chat/completions"},
		{"POST", tx, "/v1/embeddings"},
		{"GET", tx, "/v1/models"},
		{"POST", tx, "/v1/fine-tunes"},
		{"POST", ta, "/v1/chat/completions"},
		{"POST", ta, "/v2/videos"},
		{"GET", ta, "/v2/organizations/o_1/models"},
		{"GET", ta, "/v3/whoami"},
	})
	checkCalls(t, MoonshotAI(), true, []call{
		{"POST", ms, "/v1/chat/completions"},
		{"POST", ms, "/v1/responses"},
		{"GET", ms, "/v1/models"},
		{"POST", ms, "/v1/files"},
		{"POST", ms, "/v1/batches/b_1/cancel"},
		{"POST", ms, "/anthropic/v1/messages"},
	})
	checkCalls(t, XAI(), true, []call{
		{"POST", x, "/v1/chat/completions"},
		{"POST", x, "/v1/responses"},
		{"POST", x, "/v1/messages"},
		{"GET", x, "/v1/api-key"},
		{"POST", x, "/v1/files:initialize"},
		{"POST", x, "/v1/batches/b_1:cancel"},
		{"POST", x, "/v1/images/generations"},
		{"POST", xu, "/v1/chat/completions"},
		// Under the lifetime cap (docs/design/websocket.md §8.1).
		{"POST", x, "/v1/realtime/client_secrets"},
		{"POST", xu, "/v1/realtime/client_secrets"},
	})
	checkCalls(t, ZAI(), true, []call{
		{"POST", z, "/api/paas/v4/chat/completions"},
		{"POST", z, "/api/paas/v4/web_search"},
		{"POST", z, "/api/v1/responses"},
	})
	// The Coding Plan's routes, and /api/paas/v4, where the Vision MCP sends
	// a plan key (@z_ai/mcp-server environment.js).
	checkCalls(t, ZAICodingPlan(), true, []call{
		{"POST", z, "/api/coding/paas/v4/chat/completions"},
		{"GET", z, "/api/coding/paas/v4/models"},
		{"POST", z, "/api/anthropic/v1/messages"},
		{"POST", z, "/api/mcp/web_search_prime/mcp"},
		{"POST", z, "/api/paas/v4/chat/completions"},
	})
	checkCalls(t, MiniMax(), true, []call{
		{"POST", mm, "/v1/chat/completions"},
		{"POST", mm, "/v1/text/chatcompletion_v2"},
		{"POST", mm, "/v1/t2a_v2"},
		{"POST", mm, "/v1/files/upload"},
		{"POST", mm, "/v2/video_generation"},
		{"POST", mm, "/anthropic/v1/messages"},
	})
	checkCalls(t, TypeSafe(), true, []call{
		{"POST", typesafeAPI, "/v1/systemone"},
		{"GET", typesafeAPI, "/v1/models"},
	})
	checkCalls(t, PydanticAIGateway(), true, []call{
		{"POST", gu, "/proxy/openai/chat/completions"},
		{"POST", gu, "/proxy/openai/responses"},
		{"POST", gu, "/proxy/anthropic/v1/messages"},
		{"POST", gu, "/proxy/groq/openai/v1/chat/completions"},
		{"POST", gu, "/proxy/bedrock/model/m/converse"},
		{"POST", ge, "/proxy/google-vertex/v1beta1/projects/p/locations/l/publishers/google/models/m:generateContent"},
	})
	checkCalls(t, Refuseless(), true, []call{
		{"POST", refuselessAPI, "/v1/chat/completions"},
		{"POST", refuselessAPI, "/v1/responses"},
		{"POST", refuselessAPI, "/v1/completions"},
		{"POST", refuselessAPI, "/v1/embeddings"},
		{"POST", refuselessAPI, "/v1/messages"},
		{"POST", refuselessAPI, "/v1/messages/count_tokens"},
		{"GET", refuselessAPI, "/v1/models"},
		{"GET", refuselessAPI, "/v1/models/glm-5.3-abliterated"},
		{"GET", refuselessAPI, "/v1/credits"},
	})
	checkCalls(t, OrcaRouter(), true, []call{
		{"POST", orcarouterAPI, "/v1/chat/completions"},
		{"POST", orcarouterAPI, "/v1/responses"},
		{"POST", orcarouterAPI, "/v1/messages"},
		{"GET", orcarouterAPI, "/v1/models"},
		{"GET", orcarouterAPI, "/v1/models/openai/gpt-4o-mini"},
		{"POST", orcarouterAPI, "/v1/images/generations"},
		{"POST", orcarouterAPI, "/v1/audio/speech"},
		{"POST", orcarouterAPI, "/v1/systemone"},
		{"POST", orcarouterAPI, "/v1/video/generations"},
		{"GET", orcarouterAPI, "/v1/generation"},
		{"POST", orcarouterAPI, "/v1/tools/discover"},
		{"GET", orcarouterAPI, "/v1/tools/balance"},
		{"POST", orcarouterAPI, "/v1beta/models/google/gemini-2.5-flash:generateContent"},
	})
}

func TestLLMDeniesPhase3CredentialRoutes(t *testing.T) {
	const cb, fw, tx, ta, x, xu, z, gu = cerebrasAPI, fireworksAPI, togetherXYZ, togetherAI, xaiAPI, xaiUS, zaiAPI, gatewayUS
	checkCalls(t, Cerebras(), false, []call{
		{"POST", cb, "/management/v1/models"},
		{"GET", cb, "/public/v1/models"},
	})
	checkCalls(t, Fireworks(), false, []call{
		{"POST", fw, "/v1/accounts/acct/users/u_1/apiKeys"},
		{"GET", fw, "/v1/accounts/acct/users"},
		{"POST", fw, "/v1/accounts/acct/secrets"},
		{"POST", fw, "/v1/accounts/acct/mcpServers"},
		{"PATCH", fw, "/v1/accounts/acct/trails/t_1"},
		{"POST", fw, "/v1/accounts/acct/identityProviders"},
		{"POST", fw, "/v1/accounts/acct/awsIamRoleBindings"},
		{"PATCH", fw, "/v1/accounts/acct/quotas/q_1"},
		{"PATCH", fw, "/v1/accounts/acct/usageLimits/l_1"},
		{"POST", fw, "/v1/accounts/acct/usageLimitIncreaseRequests/r_1:approve"},
		{"GET", fw, "/v1/accounts/acct/billing/summary"},
		{"POST", fw, "/v1/accounts/acct/usageCosts:query"},
		{"POST", fw, "/v1/creditCodes:redeem"},
		{"GET", fw, "/v1/accounts/acct/auditLogs"},
		{"POST", fw, "/v1/auth/refresh"},
		// Bypass attempts.
		{"POST", fw, "/V1/Accounts/acct/Users/u_1/apiKeys"},
		{"POST", fw, "/v1/accounts/acct/users.json"},
	})
	// The routes that mint or answer a credential, the account's, and
	// everything outside /v1 and /anthropic.
	checkCalls(t, DeepInfra(), false, []call{
		{"POST", deepinfraAPI, "/v1/api-tokens"},
		{"PATCH", deepinfraAPI, "/v1/api-tokens/id/t_1"},
		{"POST", deepinfraAPI, "/v1/api-tokens/vercel_export"},
		{"POST", deepinfraAPI, "/v1/scoped-jwt"},
		{"POST", deepinfraAPI, "/v1/realtime/token"},
		{"POST", deepinfraAPI, "/v1/realtime/token.json"},
		{"POST", deepinfraAPI, "/v1/agents"},
		{"POST", deepinfraAPI, "/v1/agents/a_1/launch_token"},
		{"POST", deepinfraAPI, "/v1/ssh_keys"},
		{"DELETE", deepinfraAPI, "/v1/me"},
		{"POST", deepinfraAPI, "/v1/me/rate_limit/request"},
		{"GET", deepinfraAPI, "/deploy/d_1"},
		{"GET", deepinfraAPI, "/deploy/list"},
		{"POST", deepinfraAPI, "/models/u/m/publicity"},
		{"GET", deepinfraAPI, "/payment/usage"},
		{"GET", deepinfraAPI, "/github/login"},
		{"POST", deepinfraAPI, "/V1/API-tokens"},
		{"POST", "deepinfra.com", "/v1/openai/chat/completions"},
	})
	checkCalls(t, Together(), false, []call{
		{"POST", tx, "/v1/deployments/secrets"},
		{"PATCH", ta, "/v1/deployments/secrets/s_1"},
		{"GET", ta, "/v1/billing/usage"},
		{"POST", ta, "/oauth/token"},
		// The console shares the host; only the API prefixes are allowed.
		{"GET", ta, "/settings/api-keys"},
	})
	checkCalls(t, XAI(), false, []call{
		{"POST", x, "/v1/files/f_1/public-url"},
		{"DELETE", x, "/v1/files/f_1/public-url/revoke"},
		{"POST", x, "/v1/realtime/calls"},
		{"POST", xu, "/v1/realtime/calls/c_1/hangup"},
		{"POST", x, "/v2/phone-numbers"},
		{"POST", "management-api.x.ai", "/auth/teams/t_1/api-keys"},
	})
	checkCalls(t, ZAI(), false, []call{
		{"GET", z, "/api/monitor/usage/quota/limit"},
		{"POST", z, "/v1/chat/completions"},
		// The Coding Plan's routes take a plan key, a zai-coding-plan credential.
		{"POST", z, "/api/coding/paas/v4/chat/completions"},
		{"POST", z, "/api/anthropic/v1/messages"},
		{"POST", z, "/api/mcp/web_search_prime/mcp"},
	})
	checkCalls(t, ZAICodingPlan(), false, []call{
		{"GET", z, "/api/monitor/usage/quota/limit"},
		{"POST", z, "/api/v1/responses"},
		{"GET", z, "/api/biz/v1/keys"},
	})
	// Only the two routes, each with its method; the docs, the spec and the
	// health check on the same host are not allowed.
	checkCalls(t, TypeSafe(), false, []call{
		{"GET", typesafeAPI, "/v1/systemone"},
		{"POST", typesafeAPI, "/v1/models"},
		{"GET", typesafeAPI, "/v1/keys"},
		{"GET", typesafeAPI, "/openapi.json"},
		{"GET", typesafeAPI, "/health"},
		{"POST", "console.typesafe.ai", "/v1/systemone"},
	})
	checkCalls(t, PydanticAIGateway(), false, []call{
		{"GET", gu, "/"},
		{"POST", "gateway.pydantic.info", "/proxy/openai/chat/completions"},
	})
	checkCalls(t, Refuseless(), false, []call{
		{"POST", refuselessAPI, "/v1/top-ups"},
		{"GET", refuselessAPI, "/v1/top-ups/methods"},
		{"GET", refuselessAPI, "/v1/top-ups/tu_1"},
		{"POST", refuselessAPI, "/V1/Top-Ups"},
		{"GET", refuselessAPI, "/openapi.json"},
		{"POST", "refuseless.com", "/v1/chat/completions"},
	})
	checkCalls(t, OrcaRouter(), false, []call{
		{"POST", orcarouterAPI, "/api/v1/auth/keys"},
		{"GET", orcarouterAPI, "/api/v1/models"},
		{"GET", orcarouterAPI, "/metrics/workspace"},
		{"GET", orcarouterAPI, "/.well-known/openid-configuration"},
		{"POST", "www.orcarouter.ai", "/v1/chat/completions"},
	})
}

func TestMetaPreset(t *testing.T) {
	p := Meta()
	checkCalls(t, p, true, []call{
		{"POST", metaAPI, "/v1/responses"},
		{"POST", metaAPI, "/v1/chat/completions"},
		{"GET", metaAPI, "/v1/models"},
		{"GET", metaAPI, "/muse-code/models"},
	})
	for _, tc := range []struct {
		method, path string
		wantDeny     bool
	}{
		{"POST", "/muse-code/key", true},
		{"GET", "/muse-code/key", true},
		{"POST", "/muse-code/key/rotate", true},
		{"POST", "/muse-code/key.json", true},
		{"GET", "/v1/responses", false},
		{"DELETE", "/v1/models", false},
		{"POST", "/v1/other", false},
	} {
		d := match(p, tc.method, metaAPI, tc.path)
		if d.Allowed || d.DenyRule != tc.wantDeny {
			t.Errorf("meta %s %s = (allowed=%v, deny=%v), want (false, %v): %s", tc.method, tc.path, d.Allowed, d.DenyRule, tc.wantDeny, d.Reason)
		}
	}
	if len(p.DenyNotes) != len(p.Deny) {
		t.Errorf("meta: %d deny notes for %d deny rules", len(p.DenyNotes), len(p.Deny))
	}
}
