package presets

import (
	"slices"
	"testing"

	"github.com/dsfaccini/scro/proxy/internal/allowlist"
	"github.com/dsfaccini/scro/proxy/internal/store"
)

// Paths the logfire SDK, logfire-mcp, tavily-python, tinify-python, the
// pinecone SDK, elevenlabs-python, wrangler and hcloud call, and routes of
// the Tailscale API reference, which the presets must allow.
func TestServicesAllowSDKCalls(t *testing.T) {
	const lu, le, tv, tn, pc = logfireUS, logfireEU, tavilyAPI, tinifyAPI, pineconeAPI
	checkCalls(t, Logfire(), true, []call{
		{"POST", lu, "/v1/traces"},
		{"POST", lu, "/v1/metrics"},
		{"POST", lu, "/v1/logs"},
		{"GET", lu, "/v1/info"},
		{"POST", le, "/v1/traces"},
	})
	checkCalls(t, LogfireRead(), true, []call{
		{"POST", lu, "/v2/query"},
		{"GET", lu, "/v1/read-token-info"},
		{"GET", lu, "/v1/schemas"},
		{"POST", le, "/v2/query"},
	})
	checkCalls(t, Tavily(), true, []call{
		{"POST", tv, "/search"},
		{"POST", tv, "/extract"},
		{"POST", tv, "/crawl"},
		{"POST", tv, "/map"},
		{"POST", tv, "/research"},
		{"GET", tv, "/research/req_1"},
		{"GET", tv, "/usage"},
	})
	checkCalls(t, Tinify(), true, []call{
		{"POST", tn, "/shrink"},
		{"GET", tn, "/output/2xnsp7jn34e5"},
		{"POST", tn, "/output/2xnsp7jn34e5"},
	})
	checkCalls(t, Pinecone(), true, []call{
		{"GET", pc, "/indexes"},
		{"POST", pc, "/indexes"},
		{"GET", pc, "/indexes/movies"},
		{"POST", pc, "/indexes/create-for-model"},
		{"POST", pc, "/embed"},
		{"POST", pc, "/rerank"},
		{"GET", pc, "/collections"},
		{"GET", pc, "/assistant/assistants"},
	})
	const el, cf = elevenAPI, cfAPI
	checkCalls(t, ElevenLabs(), true, []call{
		{"POST", el, "/v1/text-to-speech/voice_1"},
		{"POST", el, "/v1/text-to-speech/voice_1/stream"},
		{"POST", el, "/v1/speech-to-text"},
		{"GET", el, "/v2/voices"},
		{"GET", el, "/v1/models"},
		{"GET", el, "/v1/user"},
		{"GET", el, "/v1/workspace/resources/r_1"},
		{"GET", el, "/v1/convai/agents/a_1"},
		// Under the lifetime cap, and short fixed lifetimes
		// (docs/design/websocket.md §8.1, §8.2).
		{"POST", el, "/v1/convai/realtime/client_secrets"},
		{"GET", el, "/v1/convai/conversation/get-signed-url?agent_id=a_1"},
		{"GET", el, "/v1/convai/conversation/get_signed_url"},
		{"POST", el, "/v1/single-use-token/realtime_scribe"},
	})
	checkCalls(t, Cloudflare(), true, []call{
		// wrangler whoami checks the token here.
		{"GET", cf, "/client/v4/user/tokens/verify"},
		// The gate decides reads, removals, and the upload token, registry
		// credentials and signed playback token a deploy or an app needs
		// (docs/design/cloudflare.md §7.2).
		{"GET", cf, "/client/v4/accounts/a_1/members"},
		{"DELETE", cf, "/client/v4/accounts/a_1/members/m_1"},
		{"GET", cf, "/client/v4/accounts/a_1/roles"},
		{"GET", cf, "/client/v4/accounts/a_1/billing/profile"},
		{"GET", cf, "/client/v4/user/billing/history"},
		{"GET", cf, "/client/v4/accounts/a_1/access/service_tokens"},
		{"DELETE", cf, "/client/v4/user/tokens/t_1"},
		{"DELETE", cf, "/client/v4/accounts/a_1/tokens/t_1"},
		{"DELETE", cf, "/client/v4/accounts/a_1/access/service_tokens/s_1"},
		{"DELETE", cf, "/client/v4/zones/z_1/access/service_tokens/s_1"},
		{"DELETE", cf, "/client/v4/accounts/a_1/builds/workers/w/deploy_hooks/h_1"},
		{"GET", cf, "/client/v4/accounts/a_1/pages/projects/p/upload-token"},
		{"POST", cf, "/client/v4/accounts/a_1/containers/registries/r/credentials"},
		{"POST", cf, "/client/v4/accounts/a_1/stream/v_1/token"},
		{"GET", cf, "/client/v4/user/tokens"},
		{"GET", cf, "/client/v4/accounts/a_1/tokens/verify"},
		{"GET", cf, "/client/v4/user"},
		{"GET", cf, "/client/v4/accounts"},
		// Wrangler reads both to pick an account.
		{"GET", cf, "/client/v4/memberships"},
		{"GET", cf, "/client/v4/memberships/m_1"},
		{"GET", cf, "/client/v4/accounts/a_1/stream/keys"},
		{"GET", cf, "/client/v4/accounts/a_1/oauth_clients"},
		{"GET", cf, "/client/v4/zones/z_1/subscription"},
		{"POST", cf, "/client/v4/accounts/a_1/ai-gateway/billing/spending-limit"},
		{"PUT", cf, "/client/v4/accounts/a_1/workers/scripts/w"},
		{"GET", cf, "/client/v4/zones"},
		{"POST", cf, "/client/v4/accounts/a_1/d1/database/d_1/query"},
		{"PUT", cf, "/client/v4/accounts/a_1/storage/kv/namespaces/n_1/values/k"},
	})
	const hz, ts = hetznerAPI, tsAPI
	checkCalls(t, HetznerCloud(), true, []call{
		{"GET", hz, "/v1/servers?name=box"},
		{"POST", hz, "/v1/servers"},
		{"DELETE", hz, "/v1/servers/42"},
		{"POST", hz, "/v1/servers/42/actions/poweroff"},
		{"POST", hz, "/v1/servers/42/actions/disable_rescue"},
		{"GET", hz, "/v1/firewalls"},
		{"POST", hz, "/v1/firewalls"},
		{"POST", hz, "/v1/firewalls/7/actions/set_rules"},
		{"POST", hz, "/v1/firewalls/7/actions/apply_to_resources"},
		{"POST", hz, "/v1/ssh_keys"},
		{"GET", hz, "/v1/actions/9"},
	})
	checkCalls(t, Tailscale(), true, []call{
		{"GET", ts, "/api/v2/tailnet/-/acl"},
		{"POST", ts, "/api/v2/tailnet/-/acl/validate"},
		{"POST", ts, "/api/v2/tailnet/-/acl/preview"},
		{"GET", ts, "/api/v2/tailnet/-/devices"},
		{"GET", ts, "/api/v2/device/d_1"},
		{"POST", ts, "/api/v2/device/d_1/routes"},
		{"GET", ts, "/api/v2/tailnet/-/keys"},
		{"GET", ts, "/api/v2/tailnet/-/keys/k_1"},
		{"GET", ts, "/api/v2/tailnet/-/settings"},
		{"GET", ts, "/api/v2/users/u_1"},
		{"GET", ts, "/api/v2/tailnet/-/contacts"},
		{"POST", ts, "/api/v2/tailnet/-/dns/nameservers"},
		{"GET", ts, "/api/v2/tailnet/-/logging/network"},
		{"GET", ts, "/api/v2/tailnet/-/logging/network/stream/status"},
	})
	checkCalls(t, Vultr(), true, []call{
		{"GET", vultrAPI, "/v2/account"},
		{"GET", vultrAPI, "/v2/instances"},
		{"POST", vultrAPI, "/v2/instances"},
		{"PATCH", vultrAPI, "/v2/instances/i1"},
		{"POST", vultrAPI, "/v2/instances/i1/reboot"},
		{"POST", vultrAPI, "/v2/ssh-keys"},
		{"GET", vultrAPI, "/v2/firewalls"},
		{"DELETE", vultrAPI, "/v2/firewalls/fg1/rules/1"},
		{"DELETE", vultrAPI, "/v2/domains/example.com/records/r1"},
		{"GET", vultrAPI, "/v2/regions"},
		{"GET", vultrAPI, "/v2/plans"},
	})
	checkCalls(t, E2B(), true, []call{
		{"GET", e2bAPI, "/sandboxes"},
		{"POST", e2bAPI, "/sandboxes"},
		{"GET", e2bAPI, "/v2/sandboxes"},
		{"POST", e2bAPI, "/v2/sandboxes"},
		{"GET", e2bAPI, "/sandboxes/metrics"},
		{"GET", e2bAPI, "/sandboxes/sbx_1"},
		{"GET", e2bAPI, "/sandboxes/sbx_1/logs"},
		{"GET", e2bAPI, "/v2/sandboxes/sbx_1/logs"},
		{"GET", e2bAPI, "/sandboxes/sbx_1/metrics"},
		{"POST", e2bAPI, "/sandboxes/sbx_1/pause"},
		{"POST", e2bAPI, "/sandboxes/sbx_1/resume"},
		{"POST", e2bAPI, "/sandboxes/sbx_1/fork"},
		{"POST", e2bAPI, "/sandboxes/sbx_1/connect"},
		{"POST", e2bAPI, "/v2/sandboxes/sbx_1/connect"},
		{"POST", e2bAPI, "/sandboxes/sbx_1/timeout"},
		{"PUT", e2bAPI, "/sandboxes/sbx_1/paused-retention"},
		{"POST", e2bAPI, "/sandboxes/sbx_1/refreshes"},
		{"POST", e2bAPI, "/sandboxes/sbx_1/snapshots"},
		{"GET", e2bAPI, "/snapshots"},
		{"GET", e2bAPI, "/templates"},
		{"GET", e2bAPI, "/default-templates"},
		{"GET", e2bAPI, "/v2/templates"},
		{"GET", e2bAPI, "/templates/tpl_1"},
		{"GET", e2bAPI, "/v2/templates/tpl_1"},
		{"POST", e2bAPI, "/v3/templates"},
		{"GET", e2bAPI, "/templates/tpl_1/builds"},
		{"POST", e2bAPI, "/v2/templates/tpl_1/builds/bld_1"},
		{"GET", e2bAPI, "/templates/tpl_1/builds/bld_1/status"},
		{"GET", e2bAPI, "/templates/tpl_1/builds/bld_1/logs"},
		{"GET", e2bAPI, "/templates/tpl_1/files/sha256abc"},
		{"GET", e2bAPI, "/templates/aliases/base"},
		{"POST", e2bAPI, "/templates/tags"},
		{"GET", e2bAPI, "/templates/tpl_1/tags"},
		{"GET", e2bAPI, "/templates/tpl_1/tags/groups"},
		{"GET", e2bAPI, "/templates/tpl_1/tags/count"},
		{"GET", e2bAPI, "/templates/tpl_1/tags/exists"},
		{"GET", e2bAPI, "/templates/tpl_1/tags/latest/assignments"},
		{"GET", e2bAPI, "/volumes"},
		{"POST", e2bAPI, "/volumes"},
		{"GET", e2bAPI, "/volumes/vol_1"},
		{"GET", e2bAPI, "/events/sandboxes"},
		{"GET", e2bAPI, "/events/sandboxes/sbx_1"},
		{"GET", e2bAPI, "/teams/team_1/metrics"},
		{"GET", e2bAPI, "/teams/team_1/metrics/max"},
		{"GET", e2bAPI, "/unstable/templates/search"},
		{"GET", e2bAPI, "/unstable/builds"},
		{"GET", e2bAPI, "/unstable/builds/statuses"},
		{"GET", e2bAPI, "/unstable/builds/bld_1"},
	})
}

func TestServicesDenyCredentialRoutes(t *testing.T) {
	const lu, tv, tn, pc = logfireUS, tavilyAPI, tinifyAPI, pineconeAPI
	checkCalls(t, Logfire(), false, []call{
		// A write token reaches only export and its check; queries take a
		// read token, a separate credential.
		{"POST", lu, "/v2/query"},
		{"GET", lu, "/v1/read-token-info"},
		{"GET", lu, "/v1/traces"},
		{"GET", lu, "/api/organizations"},
	})
	checkCalls(t, LogfireRead(), false, []call{
		{"POST", lu, "/v1/traces"},
		{"GET", lu, "/v1/info"},
		{"DELETE", lu, "/v2/query"},
	})
	checkCalls(t, Tavily(), false, []call{
		{"POST", tv, "/org-usage"},
		{"POST", tv, "/logs"},
		{"POST", tv, "/Logs/"},
		{"POST", tv, "/logs.json"},
	})
	checkCalls(t, Tinify(), false, []call{
		{"GET", tn, "/shrink"},
		{"DELETE", tn, "/output/x"},
		{"GET", tn, "/output/x/y"},
		{"GET", tn, "/keys"},
	})
	checkCalls(t, Pinecone(), false, []call{
		{"POST", pc, "/admin/projects/p_1/api-keys"},
		{"GET", pc, "/admin/api-keys/k_1"},
		{"POST", pc, "/admin/service-accounts/s_1/rotate-secret"},
		{"POST", pc, "/admin/invites"},
		{"GET", pc, "/Admin/projects"},
		// A data-plane host is not in the preset (no wildcard hosts).
		{"POST", "movies-abc1234.svc.aped-4627-b74a.pinecone.io", "/query"},
	})
	const el, cf = elevenAPI, cfAPI
	checkCalls(t, ElevenLabs(), false, []call{
		{"POST", el, "/v1/service-accounts/u_1/api-keys"},
		{"POST", el, "/v1/workspaces/api-keys"},
		{"GET", el, "/v1/convai/conversation/token"},
		{"GET", el, "/v1/convai/conversation/token.json"},
		{"GET", el, "/v1/convai/agents/a_1/link"},
		{"POST", el, "/v1/workspace/invites/add"},
		{"POST", el, "/v1/workspace/members"},
		{"POST", el, "/v1/workspace/resources/r_1/share"},
		{"POST", el, "/v1/workspace/webhooks"},
		{"POST", el, "/v1/convai/secrets"},
		{"GET", el, "/v1/user/subscription"},
		// Residency hosts belong to other accounts.
		{"POST", "api.eu.residency.elevenlabs.io", "/v1/text-to-speech/voice_1"},
		{"POST", "api.us.elevenlabs.io", "/v1/text-to-speech/voice_1"},
	})
	checkCalls(t, Cloudflare(), false, []call{
		{"POST", cf, "/client/v4/user/tokens"},
		{"PUT", cf, "/client/v4/user/tokens/t_1"},
		{"PUT", cf, "/client/v4/user/tokens/t_1/value"},
		{"POST", cf, "/client/v4/accounts/a_1/tokens"},
		{"PUT", cf, "/client/v4/accounts/a_1/tokens/t_1/value"},
		{"POST", cf, "/client/v4/accounts/a_1/members"},
		{"PUT", cf, "/client/v4/accounts/a_1/members/m_1"},
		{"POST", cf, "/client/v4/accounts/a_1/iam/user_groups"},
		{"PATCH", cf, "/client/v4/user"},
		{"PUT", cf, "/client/v4/accounts/a_1/billing/profile"},
		{"POST", cf, "/client/v4/accounts/a_1/subscriptions"},
		{"PUT", cf, "/client/v4/accounts/a_1/builds/workers/w/deploy_hooks/h_1"},
		{"DELETE", cf, "/client/v4/accounts/a_1/images/v1/keys/k"},
		{"POST", cf, "/client/v4/accounts/a_1/r2/temp-access-credentials"},
		{"GET", cf, "/client/v4/accounts/a_1/cfd_tunnel/t_1/token"},
		{"POST", cf, "/client/v4/accounts/a_1/access/service_tokens/s_1/rotate"},
		{"PUT", cf, "/client/v4/memberships/m_1"},
		{"DELETE", cf, "/client/v4/memberships/m_1"},
		{"POST", cf, "/client/v4/accounts/a_1/client-secret"},
		{"POST", cf, "/client/v4/accounts/a_1/pay-invoice"},
		{"POST", cf, "/client/v4/accounts/a_1/bulk/subscriptions"},
		{"PUT", cf, "/client/v4/zones/z_1/subscription"},
		{"POST", cf, "/client/v4/zones/z_1/subscriptions"},
		{"POST", cf, "/client/v4/user/subscriptions"},
		{"DELETE", cf, "/client/v4/user/subscriptions/s_1"},
		{"POST", cf, "/client/v4/accounts/a_1/ai-gateway/billing/topup"},
		{"DELETE", cf, "/client/v4/accounts/a_1/ai-gateway/billing/spending-limit"},
		{"POST", cf, "/client/v4/zones/z_1/access/service_tokens"},
		{"POST", cf, "/client/v4/zones/z_1/access/service_tokens/s_1/rotate"},
		{"POST", cf, "/client/v4/accounts/a_1/oauth_clients"},
		{"POST", cf, "/client/v4/accounts/a_1/oauth_clients/o_1/rotate_secret"},
		{"POST", cf, "/client/v4/accounts/a_1/stream/keys"},
		{"GET", cf, "/client/v4/accounts/a_1/images/v1/keys"},
		{"PUT", cf, "/client/v4/accounts/a_1/images/v1/keys/k"},
		{"POST", cf, "/client/v4/accounts/a_1/artifacts/namespaces/n/tokens"},
		{"POST", cf, "/client/v4/accounts/a_1/devices/override_codes"},
		{"GET", cf, "/client/v4/accounts/a_1/devices/d_1/override_codes"},
		{"GET", cf, "/client/v4/accounts/a_1/devices/registrations/r_1/override_codes"},
		{"GET", cf, "/client/v4/accounts/a_1/builds/workers/w/deploy_hooks"},
		{"POST", cf, "/client/v4/accounts/a_1/builds/workers/w/deploy_hooks"},
		{"POST", cf, "/client/v4/accounts/a_1/cfd_tunnel/t_1/management"},
		{"GET", cf, "/client/v4/accounts/a_1/warp_connector/t_1/token"},
		{"POST", cf, "/client/v4/accounts/a_1/magic/ipsec_tunnels/psk"},
		{"POST", cf, "/client/v4/accounts/a_1/magic/ipsec_tunnels/i_1/psk_generate"},
		{"POST", cf, "/client/v4/accounts/a_1/mnm/vpc-flows/token"},
		{"POST", cf, "/client/v4/zones/z_1/client_certificates"},
		{"POST", cf, "/client/v4/zones/z_1/logpush/edge/jobs"},
		{"GET", cf, "/client/v4/zones/z_1/logpush/edge/jobs"},
		{"POST", cf, "/client/v4/User/Tokens/"},
		// Outside the v4 API.
		{"GET", cf, "/"},
		{"GET", cf, "/client/v3/zones"},
	})
	const hz, ts = hetznerAPI, tsAPI
	checkCalls(t, HetznerCloud(), false, []call{
		{"POST", hz, "/v1/servers/42/actions/reset_password"},
		{"POST", hz, "/v1/servers/42/actions/request_console"},
		{"POST", hz, "/v1/servers/42/actions/enable_rescue"},
		{"POST", hz, "/v1/servers/42/actions/rebuild"},
		{"POST", hz, "/v1/servers/42/actions/create_image"},
		{"POST", hz, "/v1/servers/42/actions/enable_backup"},
		{"POST", hz, "/v1/Servers/42/Actions/Reset_Password/"},
		{"POST", hz, "/v1/servers/42/actions/rebuild.json"},
		// Outside the v1 API, and the Storage Box host.
		{"GET", hz, "/"},
		{"GET", "api.hetzner.com", "/v1/storage_boxes"},
	})
	checkCalls(t, Tailscale(), false, []call{
		{"POST", ts, "/api/v2/device/d_1/authorized"},
		{"POST", ts, "/api/v2/device/d_1/tags"},
		{"POST", ts, "/api/v2/device/d_1/key"},
		{"POST", ts, "/api/v2/device/d_1/attributes/custom:x"},
		{"PATCH", ts, "/api/v2/tailnet/-/device-attributes"},
		{"POST", ts, "/api/v2/tailnet/-/keys"},
		{"PUT", ts, "/api/v2/tailnet/-/keys/k_1"},
		{"DELETE", ts, "/api/v2/tailnet/-/keys/k_1"},
		{"POST", ts, "/api/v2/oauth/token"},
		{"POST", ts, "/api/v2/tailnet/-/acl"},
		{"PATCH", ts, "/api/v2/tailnet/-/settings"},
		{"POST", ts, "/api/v2/users/u_1/role"},
		{"POST", ts, "/api/v2/users/u_1/delete"},
		{"POST", ts, "/api/v2/tailnet/-/posture/integrations"},
		{"PATCH", ts, "/api/v2/posture/integrations/p_1"},
		{"GET", ts, "/api/v2/tailnet/-/user-invites"},
		{"POST", ts, "/api/v2/tailnet/-/user-invites"},
		{"GET", ts, "/api/v2/user-invites/i_1"},
		{"GET", ts, "/api/v2/device/d_1/device-invites"},
		{"POST", ts, "/api/v2/device-invites/-/accept"},
		{"POST", ts, "/api/v2/tailnet/-/oauth-apps"},
		{"GET", ts, "/api/v2/tailnet/-/oauth-apps/a_1"},
		{"DELETE", ts, "/api/v2/tailnet/-"},
		{"POST", ts, "/api/v2/organizations/o_1/tailnets"},
		{"PATCH", ts, "/api/v2/tailnet/-/contacts/security"},
		{"POST", ts, "/api/v2/tailnet/-/webhooks"},
		{"POST", ts, "/api/v2/webhooks/w_1/rotate"},
		{"PUT", ts, "/api/v2/tailnet/-/logging/network/stream"},
		{"POST", ts, "/api/v2/tailnet/-/aws-external-id"},
		{"POST", ts, "/api/v2/Tailnet/-/Keys/"},
		// Outside the v2 API.
		{"GET", ts, "/"},
		{"GET", ts, "/api/v1/tailnet/-/devices"},
	})
	checkCalls(t, Vultr(), false, []call{
		{"GET", vultrAPI, "/v2/users"},
		{"POST", vultrAPI, "/v2/users"},
		{"PATCH", vultrAPI, "/v2/users/u1"},
		{"DELETE", vultrAPI, "/v2/users/u1"},
		{"GET", vultrAPI, "/v2/apikeys"},
		{"POST", vultrAPI, "/v2/apikeys"},
		{"DELETE", vultrAPI, "/v2/apikeys/k1"},
		{"POST", vultrAPI, "/v2/organizations"},
		{"POST", vultrAPI, "/v2/invitation"},
		{"POST", vultrAPI, "/v2/groups"},
		{"POST", vultrAPI, "/v2/roles"},
		{"POST", vultrAPI, "/v2/policies"},
		{"POST", vultrAPI, "/v2/role-trusts"},
		{"POST", vultrAPI, "/v2/assumed-roles/assume"},
		{"POST", vultrAPI, "/v2/oidc/provider"},
		{"POST", vultrAPI, "/v2/oidc/issuer/token"},
		{"POST", vultrAPI, "/v2/subaccounts"},
		{"POST", vultrAPI, "/v2/object-storage/o1/regenerate-keys"},
		{"OPTIONS", vultrAPI, "/v2/registry/r1/docker-credentials"},
		{"GET", vultrAPI, "/v2/registry/r1/robots"},
		{"GET", vultrAPI, "/v2/registry/r1/robot/bot1"},
		{"GET", vultrAPI, "/v2/kubernetes/clusters/k1/config"},
		{"GET", vultrAPI, "/v2/databases/d1/users"},
		{"POST", vultrAPI, "/v2/databases/d1/users"},
		{"PUT", vultrAPI, "/v2/databases/d1/users/u1/access-control"},
		{"GET", vultrAPI, "/v2/inference"},
		{"POST", vultrAPI, "/v2/inference"},
		{"GET", vultrAPI, "/v2/vpns/v1/endpoints/e1/config"},
		{"GET", vultrAPI, "/v2/bare-metals/bm1/vnc"},
		{"POST", vultrAPI, "/v2/instances/i1/reinstall"},
		{"POST", vultrAPI, "/v2/bare-metals/bm1/reinstall"},
		// Outside the v2 API.
		{"GET", vultrAPI, "/"},
		{"GET", vultrAPI, "/v1/server/list"},
	})
	checkCalls(t, E2B(), false, []call{
		// Team API keys.
		{"GET", e2bAPI, "/api-keys"},
		{"POST", e2bAPI, "/api-keys"},
		{"PATCH", e2bAPI, "/api-keys/k1"},
		{"DELETE", e2bAPI, "/api-keys/k1"},
		// Project secrets and placeholders.
		{"GET", e2bAPI, "/secrets"},
		{"POST", e2bAPI, "/secrets"},
		{"GET", e2bAPI, "/secrets/sec_1"},
		{"POST", e2bAPI, "/secrets/sec_1"},
		{"DELETE", e2bAPI, "/secrets/sec_1"},
		// Event webhooks.
		{"GET", e2bAPI, "/events/webhooks"},
		{"POST", e2bAPI, "/events/webhooks"},
		{"GET", e2bAPI, "/events/webhooks/wh_1"},
		{"PATCH", e2bAPI, "/events/webhooks/wh_1"},
		{"DELETE", e2bAPI, "/events/webhooks/wh_1"},
		{"GET", e2bAPI, "/events/webhooks/wh_1/deliveries"},
		{"GET", e2bAPI, "/events/webhooks/wh_1/stats"},
		// Template visibility publishing (public: true/false).
		{"PATCH", e2bAPI, "/templates/tpl_1"},
		{"PATCH", e2bAPI, "/v2/templates/tpl_1"},
		// Existing-sandbox network replacement (egress firewall, SOCKS5 proxy, transform rules).
		{"PUT", e2bAPI, "/sandboxes/sbx_1/network"},
		// Admin, cluster, node and platform management routes.
		{"GET", e2bAPI, "/admin/teams/t1/api-keys"},
		{"POST", e2bAPI, "/admin/teams/t1/api-keys"},
		{"DELETE", e2bAPI, "/admin/teams/t1/api-keys/k1"},
		{"POST", e2bAPI, "/admin/teams/t1/sandboxes/kill"},
		{"GET", e2bAPI, "/nodes"},
		{"POST", e2bAPI, "/nodes/n1"},
		{"GET", e2bAPI, "/clusters/c1/rigs"},
		{"PUT", e2bAPI, "/clusters/c1/rigs/r1/capacity"},
		{"POST", e2bAPI, "/unstable/admin/teams/bans"},
		{"PUT", e2bAPI, "/unstable/management/projects/p1"},
		// Non-ApiKeyAuth routes and volume content (volume content uses passroute, never X-API-Key).
		{"GET", e2bAPI, "/"},
		{"GET", e2bAPI, "/health"},
		{"GET", e2bAPI, "/volumecontent/vol_1/file"},
		{"PUT", e2bAPI, "/volumecontent/vol_1/file"},
		{"GET", e2bAPI, "/unstable/teams/t1/status"},
		{"GET", e2bAPI, "/unstable/teams/t1/limits"},
		{"GET", e2bAPI, "/unstable/sandboxes/sbx_1/record"},
		// Non-management hosts (envd, workspace-api, override host).
		{"GET", "sandbox.e2b.app", "/files"},
		{"GET", "49983-sbx1.e2b.app", "/envs"},
		{"GET", "workspace-api.e2b.dev", "/v1/me"},
		{"GET", "api.e2b.dev", "/v2/sandboxes"},
		{"GET", "evil.example", "/v2/sandboxes"},
	})
}

// TestRailway: both Railway presets allow the CLI's GraphQL POST and railway
// up's upload, and nothing else on the host: the WebSocket subscriptions,
// /graphql/internal and the login flow are refused before the gate
// (docs/design/railway.md §6, §7.1). A workspace token goes as a bearer
// token, a project token in project-access-token.
func TestRailway(t *testing.T) {
	const rw = "backboard.railway.com"
	for _, p := range []Preset{Railway(), RailwayProject()} {
		checkCalls(t, p, true, []call{
			{"POST", rw, "/graphql/v2"},
			{"POST", rw, "/project/0b1e6f0c-1d4a-4c2b-9a7e-3f5d2c1b0a99/environment/7c2d1e0f-8a9b-4c3d-b2e1-0f9e8d7c6b5a/up?serviceId=&message=m"},
		})
		checkCalls(t, p, false, []call{
			{"GET", rw, "/graphql/v2"},
			{"POST", rw, "/graphql/internal"},
			{"POST", rw, "/graphql"},
			{"POST", rw, "/graphql/v2/x"},
			{"GET", rw, "/oauth/auth"},
			{"POST", rw, "/oauth/token"},
			{"GET", rw, "/project/p/environment/e/up"},
			{"POST", rw, "/project/p/environment/e/up/x"},
			{"POST", rw, "/project/p/up"},
		})
	}
	if in := Railway().Inject; len(in) != 1 || in[0] != (store.Injection{Host: rw, Scheme: store.SchemeBearer}) {
		t.Errorf("railway inject %+v", in)
	}
	if in := RailwayProject().Inject; len(in) != 1 || in[0] != (store.Injection{Host: rw, Scheme: store.SchemeHeader, Name: "project-access-token"}) {
		t.Errorf("railway-project inject %+v", in)
	}
}

// TestFly: the preset fly allows GraphQL's POST, flyctl's REST routes, the
// Machines API and the registry, and its floor refuses the routes that answer
// a credential, while the Depot builder route reaches the gate, which denies
// it with its reason (docs/design/fly.md §5.1, §5.2). The token goes as FlyV1
// on the API hosts and as basic auth with the user x on the registry.
func TestFly(t *testing.T) {
	const api, machines, registry, web = "api.fly.io", "api.machines.dev", "registry.fly.io", "fly.io"
	p := Fly()
	checkCalls(t, p, true, []call{
		{"POST", api, "/graphql"},
		{"GET", api, "/api/v1/apps/shop/logs?next_token="},
		{"POST", api, "/api/v1/builds"},
		{"POST", api, "/api/v1/builds/depot_builder"},
		{"GET", api, "/api/v1/organizations/personal"},
		{"GET", machines, "/v1/apps?org_slug=personal"},
		{"POST", machines, "/v1/apps/shop/machines/148e/exec"},
		{"GET", machines, "/v1/apps/shop/secrets?show_secrets=true"},
		{"GET", registry, "/v2/"},
		{"HEAD", registry, "/v2/shop/blobs/sha256:00"},
		{"PATCH", registry, "/v2/shop/blobs/uploads/0b1e"},
		{"PUT", registry, "/v2/shop/manifests/deployment-01"},
		{"GET", web, "/api/v1/organizations/personal/billing"},
		{"GET", web, "/api/v1/organizations/personal/billing/usage?group_by=service"},
		{"GET", web, "/api/v1/organizations/personal/billing/spend_alert"},
	})
	checkCalls(t, p, false, []call{
		{"GET", api, "/graphql"},
		{"GET", api, "/app/flyctl_version"},
		{"POST", api, "/api/v1/sessions"},
		{"POST", api, "/api/v1/cli_sessions"},
		{"GET", api, "/api/v1/cli_sessions/sess1"},
		{"GET", api, "/api/v1/postgres/c1/users/app/credentials"},
		{"GET", api, "/api/v1/postgresv2/c1/users/app/credentials"},
		{"POST", api, "/api/v1/postgresv2/c1/users/app/rotate_password"},
		{"POST", machines, "/v1/apps/shop/deploy_token"},
		{"POST", machines, "/v1/tokens/oidc"},
		{"POST", machines, "/v1/tokens/kms"},
		{"GET", machines, "/v1/postgres/c1/users/app/credentials"},
		{"POST", machines, "/v1/postgres/c1/users/app/rotate_password"},
		{"GET", machines, "/v2/apps"},
		{"GET", registry, "/token"},
		{"PUT", web, "/api/v1/organizations/personal/billing/spend_alert"},
		{"DELETE", web, "/api/v1/organizations/personal/billing/spend_alert"},
		{"POST", web, "/api/v1/organizations/personal/billing/credit_checkouts"},
		{"GET", web, "/api/v1/organizations/personal/billing/credit_checkouts/chk_1"},
		{"GET", web, "/tokens"},
	})
	want := []store.Injection{
		{Host: api, Scheme: store.SchemeFlyV1},
		{Host: machines, Scheme: store.SchemeFlyV1},
		{Host: registry, Scheme: store.SchemeBasic, Name: "x"},
		{Host: web, Scheme: store.SchemeFlyV1},
	}
	if !slices.Equal(p.Inject, want) {
		t.Errorf("fly inject %+v", p.Inject)
	}
}

// TestServicesAskRoutes verifies that destroy/stop routes on Tailscale match as
// ask rules (Q4), while read routes pass directly,
// and Hetzner Cloud carries the hetzner gate instead of ask rules.
func TestServicesAskRoutes(t *testing.T) {
	askCases := []struct {
		preset Preset
		call   call
		ask    bool
	}{
		{Tailscale(), call{"DELETE", tsAPI, "/api/v2/device/d_1"}, true},
		{Tailscale(), call{"POST", tsAPI, "/api/v2/device/d_1/expire"}, true},
		{Tailscale(), call{"GET", tsAPI, "/api/v2/device/d_1"}, false},
		{Vultr(), call{"DELETE", vultrAPI, "/v2/instances/i1"}, true},
		{Vultr(), call{"POST", vultrAPI, "/v2/instances/i1/halt"}, true},
		{Vultr(), call{"POST", vultrAPI, "/v2/instances/halt"}, true},
		{Vultr(), call{"POST", vultrAPI, "/v2/instances/i1/restore"}, true},
		{Vultr(), call{"DELETE", vultrAPI, "/v2/bare-metals/bm1"}, true},
		{Vultr(), call{"POST", vultrAPI, "/v2/bare-metals/bm1/halt"}, true},
		{Vultr(), call{"DELETE", vultrAPI, "/v2/blocks/b1"}, true},
		{Vultr(), call{"DELETE", vultrAPI, "/v2/databases/d1"}, true},
		{Vultr(), call{"DELETE", vultrAPI, "/v2/databases/d1/dbs/app"}, true},
		{Vultr(), call{"POST", vultrAPI, "/v2/databases/d1/restore"}, true},
		{Vultr(), call{"DELETE", vultrAPI, "/v2/kubernetes/clusters/k1"}, true},
		{Vultr(), call{"DELETE", vultrAPI, "/v2/kubernetes/clusters/k1/delete-with-linked-resources"}, true},
		{Vultr(), call{"DELETE", vultrAPI, "/v2/object-storage/o1"}, true},
		{Vultr(), call{"DELETE", vultrAPI, "/v2/object-storage/o1/bucket/b1"}, true},
		{Vultr(), call{"DELETE", vultrAPI, "/v2/registry/r1"}, true},
		{Vultr(), call{"DELETE", vultrAPI, "/v2/snapshots/s1"}, true},
		{Vultr(), call{"DELETE", vultrAPI, "/v2/blocks/snapshots/s1"}, true},
		{Vultr(), call{"DELETE", vultrAPI, "/v2/vfs/v1"}, true},
		{Vultr(), call{"DELETE", vultrAPI, "/v2/domains/example.com"}, true},
		{Vultr(), call{"DELETE", vultrAPI, "/v2/load-balancers/lb1"}, true},
		{Vultr(), call{"DELETE", vultrAPI, "/v2/firewalls/fg1"}, true},
		{Vultr(), call{"DELETE", vultrAPI, "/v2/vpcs/vpc1"}, true},
		{Vultr(), call{"DELETE", vultrAPI, "/v2/vpns/vpn1"}, true},
		{Vultr(), call{"DELETE", vultrAPI, "/v2/reserved-ips/ip1"}, true},
		{Vultr(), call{"GET", vultrAPI, "/v2/instances/i1"}, false},
		{Vultr(), call{"DELETE", vultrAPI, "/v2/domains/example.com/records/r1"}, false},
		{Vultr(), call{"DELETE", vultrAPI, "/v2/firewalls/fg1/rules/1"}, false},
		{E2B(), call{"DELETE", e2bAPI, "/sandboxes/sbx_1"}, true},
		{E2B(), call{"DELETE", e2bAPI, "/templates/tpl_1"}, true},
		{E2B(), call{"DELETE", e2bAPI, "/templates/tags"}, true},
		{E2B(), call{"DELETE", e2bAPI, "/volumes/vol_1"}, true},
		{E2B(), call{"GET", e2bAPI, "/sandboxes/sbx_1"}, false},
		{E2B(), call{"POST", e2bAPI, "/sandboxes/sbx_1/pause"}, false},
		{E2B(), call{"GET", e2bAPI, "/v2/templates/tpl_1"}, false},
		{E2B(), call{"GET", e2bAPI, "/volumes/vol_1"}, false},
	}
	for _, tc := range askCases {
		d := allowlist.MatchWithAsk(allowlist.Request{Method: tc.call.method, Host: tc.call.host, Path: tc.call.path}, tc.preset.Allow, tc.preset.Ask, tc.preset.Deny)
		if !d.Allowed || d.AskRule != tc.ask {
			t.Errorf("%s %s %s%s: allowed=%v ask=%v, want allowed=true ask=%v (%s)",
				tc.preset.Name, tc.call.method, tc.call.host, tc.call.path, d.Allowed, d.AskRule, tc.ask, d.Reason)
		}
	}
	if hz := HetznerCloud(); hz.Gate != "hetzner" || len(hz.Ask) != 0 {
		t.Errorf("HetznerCloud gate=%q ask=%v, want gate=\"hetzner\" ask=[]", hz.Gate, hz.Ask)
	}
}

// TestPolarPolicy walks the production policy of issue 105: what runs alone,
// what asks and what is denied, and that a route neither names is refused.
func TestPolarPolicy(t *testing.T) {
	const alone, ask, deny, refused = "alone", "ask", "deny", "refused"
	p := Polar()
	for _, tc := range []struct{ method, path, want string }{
		{"GET", "/v1/orders/", alone}, {"GET", "/v1/customers/c1/state", alone}, {"GET", "/v1/webhooks/deliveries", alone},
		{"GET", "/v1/config/", alone}, {"GET", "/v1/cli/listen/org1", alone}, {"GET", "/v1/refunds/", alone},
		{"GET", "/v1/organization-access-tokens/", deny}, {"POST", "/v1/organization-access-tokens/", deny},
		{"GET", "/v1/personal_access_tokens/", deny}, {"POST", "/v1/oauth2/token", deny}, {"GET", "/v1/oauth2/userinfo", deny},
		{"POST", "/v1/cli/identity-token", deny},
		{"POST", "/v1/payouts/", deny}, {"PATCH", "/v1/payout-accounts/a1", deny}, {"GET", "/v1/payouts/", alone},
		{"PATCH", "/v1/organizations/o1", ask}, {"PATCH", "/v1/organizations/external/x", ask},
		{"POST", "/v1/organizations/o1/domains/", ask}, {"DELETE", "/v1/organizations/o1/embed-hosts", ask},
		{"POST", "/v1/merchant-migrations/", ask}, {"POST", "/v1/merchant-migrations/m1/cutover", ask},
		{"POST", "/v1/organizations/", refused},
		{"POST", "/v1/products/", alone}, {"POST", "/v1/benefits/", alone}, {"POST", "/v1/meters/", alone},
		{"POST", "/v1/custom-fields/", alone}, {"PATCH", "/v1/custom-fields/f1", alone},
		{"PATCH", "/v1/products/p1", ask}, {"DELETE", "/v1/products/p1", ask}, {"POST", "/v1/products/p1/benefits", ask},
		{"PATCH", "/v1/benefits/b1", ask}, {"DELETE", "/v1/benefits/b1", ask}, {"PATCH", "/v1/meters/m1", ask}, {"DELETE", "/v1/custom-fields/f1", ask},
		{"POST", "/v1/discounts/", ask}, {"PATCH", "/v1/discounts/d1", ask}, {"DELETE", "/v1/discounts/d1", ask},
		{"POST", "/v1/checkouts/", alone}, {"POST", "/v1/checkout-links/", alone}, {"PATCH", "/v1/checkouts/c1", alone},
		{"PATCH", "/v1/checkout-links/l1", ask}, {"DELETE", "/v1/checkout-links/l1", ask},
		{"POST", "/v1/checkouts/client/s1/confirm", refused},
		{"POST", "/v1/orders/", alone}, {"PATCH", "/v1/orders/o1", alone}, {"POST", "/v1/orders/o1/invoice", alone},
		{"POST", "/v1/orders/o1/finalize", ask},
		{"POST", "/v1/refunds/", deny}, {"POST", "/v1/refunds", deny},
		{"POST", "/v1/disputes/d1/accept", ask},
		{"DELETE", "/v1/subscriptions/s1", ask}, {"POST", "/v1/subscriptions/", ask}, {"PATCH", "/v1/subscriptions/s1", deny},
		{"POST", "/v1/customers/", alone},
		{"PATCH", "/v1/customers/c1", ask}, {"DELETE", "/v1/customers/c1", ask},
		{"PATCH", "/v1/customers/external/x", ask}, {"DELETE", "/v1/customers/external/x", ask},
		{"POST", "/v1/customers/c1/members", ask}, {"DELETE", "/v1/customers/c1/members/m1", ask},
		{"POST", "/v1/customers/external/x/members", ask}, {"PATCH", "/v1/customers/external/x/members/m1", ask},
		{"POST", "/v1/customer-sessions/", deny}, {"POST", "/v1/organizations/o1/customer-session", deny},
		{"POST", "/v1/customer-seats", alone}, {"POST", "/v1/customer-seats/s1/resend", alone},
		{"DELETE", "/v1/customer-seats/s1", ask}, {"POST", "/v1/customer-seats/claim", refused},
		{"POST", "/v1/license-keys/validate", alone}, {"POST", "/v1/license-keys/activate", alone}, {"POST", "/v1/license-keys/deactivate", alone},
		{"PATCH", "/v1/license-keys/k1", ask}, {"POST", "/v1/license-keys/k1/rotate", ask},
		{"POST", "/v1/benefit-grants/", ask}, {"PATCH", "/v1/benefit-grants/g1", ask}, {"DELETE", "/v1/benefit-grants/g1", ask},
		{"POST", "/v1/customer-meters/credits", ask}, {"POST", "/v1/customer-meters/credits/c1/reverse", ask},
		{"POST", "/v1/events/ingest", alone}, {"PATCH", "/v1/event-types/e1", alone},
		{"POST", "/v1/files/", alone}, {"POST", "/v1/files/f1/uploaded", alone}, {"PATCH", "/v1/files/f1", alone}, {"DELETE", "/v1/files/f1", ask},
		{"POST", "/v1/webhooks/events/e1/redeliver", alone},
		{"GET", "/v1/webhooks/endpoints", deny}, {"POST", "/v1/webhooks/endpoints", deny},
		{"PATCH", "/v1/webhooks/endpoints/w1/secret", deny}, {"GET", "/v1/platforms/webhooks/endpoints", deny},
		{"POST", "/v1/config/validate", alone}, {"POST", "/v1/config/draft", alone}, {"POST", "/v1/config/prune", alone},
		{"POST", "/v1/config/init", ask}, {"POST", "/v1/config/disable", ask},
		{"POST", "/v1/catalogs/c1/publish", ask}, {"POST", "/v1/catalogs/migrations/", ask},
		{"POST", "/v1/something-new", refused}, {"DELETE", "/v1/orders/o1", refused},
	} {
		d := allowlist.MatchWithAsk(allowlist.Request{Method: tc.method, Host: polarAPI, Path: tc.path}, p.Allow, p.Ask, p.Deny)
		got := refused
		switch {
		case d.DenyRule:
			got = deny
		case d.AskRule:
			got = ask
		case d.Allowed:
			got = alone
		}
		if got != tc.want {
			t.Errorf("%s %s = %s, want %s (%s)", tc.method, tc.path, got, tc.want, d.Reason)
		}
	}
}

// TestPolarSandboxPolicy: every /v1 route of the sandbox runs, those that
// production denies too.
func TestPolarSandboxPolicy(t *testing.T) {
	p := PolarSandbox()
	checkCalls(t, p, true, []call{
		{"POST", polarSandAPI, "/v1/refunds/"},
		{"PATCH", polarSandAPI, "/v1/subscriptions/s1"},
		{"POST", polarSandAPI, "/v1/customer-sessions/"},
		{"GET", polarSandAPI, "/v1/webhooks/endpoints"},
	})
	checkCalls(t, p, false, []call{{"POST", polarAPI, "/v1/refunds/"}})
	if p.Gate != "" || len(p.Ask)+len(p.Deny) != 0 {
		t.Errorf("polar-sandbox gate=%q ask=%v deny=%v, want none", p.Gate, p.Ask, p.Deny)
	}
}

// TestSlackPresets: both Slack presets send every Web API method and verb to
// the gate slack but the floor's, each deny rule with a note, and attach the
// token on the two hosts alone.
func TestSlackPresets(t *testing.T) {
	for _, p := range []Preset{Slack(), SlackUser()} {
		checkCalls(t, p, true, []call{
			{"POST", "slack.com", "/api/chat.postMessage"},
			{"GET", "slack.com", "/api/chat.postMessage?channel=C0EXAMPLE1"},
			{"PUT", "slack.com", "/api/chat.postMessage"},
			{"GET", "slack.com", "/api/apps.permissions.info"},
			{"GET", "files.slack.com", "/files-pri/T1-F1/download/a.png"},
		})
		checkCalls(t, p, false, []call{
			{"GET", "slack.com", "/signin"},
			{"POST", "slack.com", "/api/chat.postMessage/x"},
			{"POST", "files.slack.com", "/files-pri/T1-F1/a.png"},
			{"POST", "files.slack.com", "/upload/v1/abc"},
			{"POST", "www.slack.com", "/api/auth.test"},
			{"POST", "api.slack.com", "/api/auth.test"},
			{"POST", "example.slack.com", "/api/auth.test"},
			{"POST", "hooks.slack.com", "/services/T1/B1/x"},
		})
		for _, method := range []string{"admin.users.list", "oauth.v2.access", "openid.connect.token", "tooling.tokens.rotate",
			"apps.manifest.create", "apps.auth.external.get", "apps.connections.open", "rtm.connect"} {
			if d := match(p, "GET", "slack.com", "/api/"+method); !d.DenyRule {
				t.Errorf("%s: %s is not on the floor: %s", p.Name, method, d.Reason)
			}
		}
		if len(p.DenyNotes) != len(p.Deny) {
			t.Errorf("%s: %d deny notes for %d deny rules", p.Name, len(p.DenyNotes), len(p.Deny))
		}
	}
}
