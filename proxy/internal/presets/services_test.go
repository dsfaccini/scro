package presets

import (
	"reflect"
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
	if in := Railway().Inject; len(in) != 1 || !reflect.DeepEqual(in[0], store.Injection{Host: rw, Scheme: store.SchemeBearer}) {
		t.Errorf("railway inject %+v", in)
	}
	if in := RailwayProject().Inject; len(in) != 1 || !reflect.DeepEqual(in[0], store.Injection{Host: rw, Scheme: store.SchemeHeader, Name: "project-access-token"}) {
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
	if !reflect.DeepEqual(p.Inject, want) {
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

// TestPolarPolicy walks the production policy of issue 105: what reaches the
// gate polar, what is denied before it, and that a route neither names is
// refused. The preset carries no ask rule: the gate decides what asks.
func TestPolarPolicy(t *testing.T) {
	const gated, deny, refused = "gated", "deny", "refused"
	p := Polar()
	if p.Gate != "polar" || len(p.Ask) != 0 {
		t.Errorf("Polar gate=%q ask=%v, want gate=\"polar\" ask=[]", p.Gate, p.Ask)
	}
	for _, tc := range []struct{ method, path, want string }{
		{"GET", "/v1/orders/", gated}, {"GET", "/v1/customers/c1/state", gated}, {"GET", "/v1/webhooks/deliveries", gated},
		{"GET", "/v1/config/", gated}, {"GET", "/v1/cli/listen/org1", gated}, {"GET", "/v1/refunds/", gated},
		{"GET", "/v1/organization-access-tokens/", deny}, {"POST", "/v1/organization-access-tokens/", deny},
		{"GET", "/v1/personal_access_tokens/", deny}, {"POST", "/v1/oauth2/token", deny}, {"GET", "/v1/oauth2/userinfo", deny},
		{"POST", "/v1/cli/identity-token", deny},
		{"POST", "/v1/payouts/", deny}, {"PATCH", "/v1/payout-accounts/a1", deny}, {"GET", "/v1/payouts/", gated},
		{"PATCH", "/v1/organizations/o1", gated}, {"PATCH", "/v1/organizations/external/x", gated},
		{"POST", "/v1/organizations/o1/domains/", gated}, {"DELETE", "/v1/organizations/o1/embed-hosts", gated},
		{"POST", "/v1/merchant-migrations/", gated}, {"POST", "/v1/merchant-migrations/m1/cutover", gated},
		{"POST", "/v1/organizations/", refused},
		{"POST", "/v1/products/", gated}, {"POST", "/v1/benefits/", gated}, {"POST", "/v1/meters/", gated},
		{"POST", "/v1/custom-fields/", gated}, {"PATCH", "/v1/custom-fields/f1", gated},
		{"PATCH", "/v1/products/p1", gated}, {"DELETE", "/v1/products/p1", gated}, {"POST", "/v1/products/p1/benefits", gated},
		{"PATCH", "/v1/benefits/b1", gated}, {"DELETE", "/v1/benefits/b1", gated}, {"PATCH", "/v1/meters/m1", gated}, {"DELETE", "/v1/custom-fields/f1", gated},
		{"POST", "/v1/discounts/", gated}, {"PATCH", "/v1/discounts/d1", gated}, {"DELETE", "/v1/discounts/d1", gated},
		{"POST", "/v1/checkouts/", gated}, {"POST", "/v1/checkout-links/", gated}, {"PATCH", "/v1/checkouts/c1", gated},
		{"PATCH", "/v1/checkout-links/l1", gated}, {"DELETE", "/v1/checkout-links/l1", gated},
		{"POST", "/v1/checkouts/client/s1/confirm", refused},
		{"POST", "/v1/orders/", gated}, {"PATCH", "/v1/orders/o1", gated}, {"POST", "/v1/orders/o1/invoice", gated},
		{"POST", "/v1/orders/o1/finalize", gated},
		{"POST", "/v1/refunds/", gated}, {"POST", "/v1/refunds", gated},
		{"POST", "/v1/disputes/d1/accept", gated},
		{"DELETE", "/v1/subscriptions/s1", gated}, {"POST", "/v1/subscriptions/", gated}, {"PATCH", "/v1/subscriptions/s1", gated},
		{"POST", "/v1/customers/", gated},
		{"PATCH", "/v1/customers/c1", gated}, {"DELETE", "/v1/customers/c1", gated},
		{"PATCH", "/v1/customers/external/x", gated}, {"DELETE", "/v1/customers/external/x", gated},
		{"POST", "/v1/customers/c1/members", gated}, {"DELETE", "/v1/customers/c1/members/m1", gated},
		{"POST", "/v1/customers/external/x/members", gated}, {"PATCH", "/v1/customers/external/x/members/m1", gated},
		{"POST", "/v1/customer-sessions/", deny}, {"POST", "/v1/organizations/o1/customer-session", deny},
		{"POST", "/v1/customer-seats", gated}, {"POST", "/v1/customer-seats/s1/resend", gated},
		{"DELETE", "/v1/customer-seats/s1", gated}, {"POST", "/v1/customer-seats/claim", refused},
		{"POST", "/v1/license-keys/validate", gated}, {"POST", "/v1/license-keys/activate", gated}, {"POST", "/v1/license-keys/deactivate", gated},
		{"PATCH", "/v1/license-keys/k1", gated}, {"POST", "/v1/license-keys/k1/rotate", gated},
		{"POST", "/v1/benefit-grants/", gated}, {"PATCH", "/v1/benefit-grants/g1", gated}, {"DELETE", "/v1/benefit-grants/g1", gated},
		{"POST", "/v1/customer-meters/credits", gated}, {"POST", "/v1/customer-meters/credits/c1/reverse", gated},
		{"POST", "/v1/events/ingest", gated}, {"PATCH", "/v1/event-types/e1", gated},
		{"POST", "/v1/files/", gated}, {"POST", "/v1/files/f1/uploaded", gated}, {"PATCH", "/v1/files/f1", gated}, {"DELETE", "/v1/files/f1", gated},
		{"POST", "/v1/webhooks/events/e1/redeliver", gated},
		{"GET", "/v1/webhooks/endpoints", gated}, {"GET", "/v1/webhooks/endpoints/w1", gated}, {"POST", "/v1/webhooks/endpoints", deny},
		{"PATCH", "/v1/webhooks/endpoints/w1/secret", deny}, {"GET", "/v1/platforms/webhooks/endpoints", gated}, {"PATCH", "/v1/platforms/webhooks/endpoints/w1/secret", deny},
		{"POST", "/v1/config/validate", gated}, {"POST", "/v1/config/draft", gated}, {"POST", "/v1/config/prune", gated},
		{"POST", "/v1/config/init", gated}, {"POST", "/v1/config/disable", gated},
		{"POST", "/v1/catalogs/c1/publish", gated}, {"POST", "/v1/catalogs/migrations/", gated},
		{"POST", "/v1/something-new", refused}, {"DELETE", "/v1/orders/o1", refused},
	} {
		d := allowlist.MatchWithAsk(allowlist.Request{Method: tc.method, Host: polarAPI, Path: tc.path}, p.Allow, p.Ask, p.Deny)
		got := refused
		switch {
		case d.DenyRule:
			got = deny
		case d.Allowed:
			got = gated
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

func TestFalPreset(t *testing.T) {
	p := Fal()
	checkCalls(t, p, true, []call{
		{"POST", falRun, "/fal-ai/flux/dev"},
		{"POST", falQueue, "/fal-ai/flux/dev"},
		{"GET", falQueue, "/fal-ai/flux/dev/requests/req_1/status"},
		{"GET", falQueue, "/fal-ai/flux/dev/requests/req_1"},
		{"PUT", falQueue, "/fal-ai/flux/dev/requests/req_1/cancel"},
		{"POST", falStorage, "/storage/upload/initiate?storage_type=fal-cdn-v3"},
		{"POST", falStorage, "/storage/upload/initiate-multipart"},
		{"GET", falAPI, "/v1/models"},
		{"GET", falAPI, "/v1/models/pricing"},
		{"GET", falAPI, "/v1/openapi.json"},
		{"GET", falAPI, "/v1/meta"},
	})
	for _, tc := range []struct {
		method, host, path string
		wantDeny           bool
	}{
		{"POST", falAPI, "/v1/keys", true},
		{"GET", falAPI, "/v1/keys", true},
		{"DELETE", falAPI, "/v1/keys/k1", true},
		{"POST", falAPI, "/v1/auth/tokens", true},
		{"POST", falAPI, "/v1/secrets", true},
		{"GET", falAPI, "/v1/admin/users", true},
		{"PATCH", falAPI, "/v1/account/settings", true},
		{"POST", falAPI, "/v1/billing/topup", true},
		// Unlisted routes on storage and api are refused by default.
		{"PUT", falStorage, "/storage/files/acl", false},
		{"POST", falStorage, "/storage/auth/token", false},
		{"POST", falAPI, "/v1/models", false},
		{"POST", falAPI, "/v1/serverless/apps", false},
	} {
		d := match(p, tc.method, tc.host, tc.path)
		if d.Allowed || d.DenyRule != tc.wantDeny {
			t.Errorf("fal %s %s%s: allowed=%v deny=%v, want allowed=false deny=%v (%s)",
				tc.method, tc.host, tc.path, d.Allowed, d.DenyRule, tc.wantDeny, d.Reason)
		}
	}
	if len(p.DenyNotes) != len(p.Deny) {
		t.Errorf("fal: %d deny notes for %d deny rules", len(p.DenyNotes), len(p.Deny))
	}
}

func TestVercelPreset(t *testing.T) {
	const alone, ask, deny, refused = "alone", "ask", "deny", "refused"
	p := Vercel()
	for _, tc := range []struct{ method, path, want string }{
		{"GET", "/v2/user", alone},
		{"GET", "/v2/teams", alone},
		{"GET", "/v2/teams/team_1", alone},
		{"GET", "/v9/projects", alone},
		{"GET", "/v9/projects/prj_1/env", alone},
		{"GET", "/v10/projects", alone},
		{"GET", "/v10/projects/prj_1/env", alone},
		{"GET", "/v7/deployments", alone},
		{"GET", "/v13/deployments/dpl_1", alone},
		{"GET", "/v4/aliases", alone},
		{"GET", "/v5/domains/example.com/records", alone},
		{"GET", "/v1/webhooks", alone},
		// Legacy env list versions (where ?decrypt=true worked) are refused.
		{"GET", "/v8/projects/prj_1/env?decrypt=true", refused},
		// Decrypted single env var reads are denied across all versions.
		{"GET", "/v1/projects/prj_1/env/env_1", deny},
		{"GET", "/v10/projects/prj_1/env/env_1", deny},
		{"GET", "/v1/env/env_shared_1", deny},
		// Token minting/revocation and OAuth are denied.
		{"POST", "/v3/user/tokens", deny},
		{"DELETE", "/v3/user/tokens/tok_1", deny},
		{"POST", "/v2/oauth/access_token", deny},
		// Team access grants and destructive routes are denied.
		{"POST", "/v2/teams/team_1/members", deny},
		{"PATCH", "/v1/teams/team_1/members/u1", deny},
		{"POST", "/v1/teams/team_1/invites", deny},
		{"POST", "/v1/access-groups", deny},
		{"DELETE", "/v1/teams/team_1", deny},
		{"POST", "/v1/registrar/domains/example.com/buy", deny},
		{"POST", "/v1/registrar/domains/example.com/transfer", deny},
		{"GET", "/v1/registrar/domains/example.com/auth-code", deny},
		{"DELETE", "/v9/projects/prj_1", deny},
		{"DELETE", "/v6/domains/example.com", deny},
		// Mutations ask through the generic gate.
		{"POST", "/v10/projects/prj_1/promote/dpl_1", ask},
		{"POST", "/v2/deployments/dpl_1/aliases", ask},
		{"DELETE", "/v2/aliases/al_1", ask},
		{"POST", "/v10/projects/prj_1/env", ask},
		{"PATCH", "/v10/projects/prj_1/env/env_1", ask},
		{"DELETE", "/v10/projects/prj_1/env/env_1", ask},
		{"POST", "/v2/domains/example.com/records", ask},
		{"PATCH", "/v1/domains/records/rec_1", ask},
		{"DELETE", "/v2/domains/example.com/records/rec_1", ask},
		{"POST", "/v1/webhooks", ask},
		{"DELETE", "/v1/webhooks/wh_1", ask},
		{"POST", "/v13/deployments", ask},
		{"PATCH", "/v12/deployments/dpl_1/cancel", ask},
		{"DELETE", "/v13/deployments/dpl_1", ask},
		// Unlisted routes are refused.
		{"POST", "/v11/projects", refused},
	} {
		d := allowlist.MatchWithAsk(allowlist.Request{Method: tc.method, Host: vercelAPI, Path: tc.path}, p.Allow, p.Ask, p.Deny)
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
			t.Errorf("vercel %s %s = %s, want %s (%s)", tc.method, tc.path, got, tc.want, d.Reason)
		}
	}
	if len(p.DenyNotes) != len(p.Deny) {
		t.Errorf("vercel: %d deny notes for %d deny rules", len(p.DenyNotes), len(p.Deny))
	}
}

func TestPlanetScalePreset(t *testing.T) {
	const alone, ask, deny, refused = "alone", "ask", "deny", "refused"
	p := PlanetScale()
	for _, tc := range []struct{ method, path, want string }{
		{"GET", "/v1/organizations", alone},
		{"GET", "/v1/organizations/acme/databases", alone},
		{"GET", "/v1/organizations/acme/databases/app/branches", alone},
		{"GET", "/v1/organizations/acme/databases/app/branches/main/schema", alone},
		{"GET", "/v1/user", alone},
		{"DELETE", "/v1/organizations/acme/databases/app/branches/dev", ask},
		{"DELETE", "/v1/organizations/acme/databases/app/branches/main/backups/bk_1", ask},
		{"POST", "/v1/organizations/acme/databases/app/branches/main/passwords", deny},
		{"POST", "/v1/organizations/acme/databases/app/branches/main/passwords/pw_1", deny},
		{"POST", "/v1/organizations/acme/databases/app/branches/main/roles", deny},
		{"POST", "/v1/organizations/acme/databases/app/branches/main/roles/r1/reset", deny},
		{"GET", "/v1/organizations/acme/service-tokens", deny},
		{"POST", "/v1/organizations/acme/service-tokens", deny},
		{"GET", "/v1/organizations/acme/oauth-applications", deny},
		{"POST", "/v1/oauth/token", deny},
		{"POST", "/v1/organizations/acme/members/u1", deny},
		{"POST", "/v1/organizations/acme/invitations", deny},
		{"PATCH", "/v1/organizations/acme/teams/t1", deny},
		{"POST", "/v1/organizations/acme/databases/app/webhooks", deny},
		{"DELETE", "/v1/organizations/acme/databases/app", deny},
		// Unlisted writes are refused by default.
		{"POST", "/v1/organizations/acme/databases", refused},
	} {
		d := allowlist.MatchWithAsk(allowlist.Request{Method: tc.method, Host: planetscaleAPI, Path: tc.path}, p.Allow, p.Ask, p.Deny)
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
			t.Errorf("planetscale %s %s = %s, want %s (%s)", tc.method, tc.path, got, tc.want, d.Reason)
		}
	}
	if len(p.DenyNotes) != len(p.Deny) {
		t.Errorf("planetscale: %d deny notes for %d deny rules", len(p.DenyNotes), len(p.Deny))
	}
}

func TestScrapeCreatorsPreset(t *testing.T) {
	p := ScrapeCreators()
	checkCalls(t, p, true, []call{
		{"GET", scrapecreators, "/v1/account/credit-balance"},
		{"GET", scrapecreators, "/v1/tiktok/profile?handle=example"},
		{"POST", scrapecreators, "/v1/facebook/adLibrary/search/ads"},
		{"GET", scrapecreators, "/v1/google/adLibrary/ads"},
	})
	checkCalls(t, p, false, []call{
		{"DELETE", scrapecreators, "/v1/account"},
		{"PUT", scrapecreators, "/v1/account"},
		{"PATCH", scrapecreators, "/v1/account"},
	})
}

func TestAgent37Preset(t *testing.T) {
	const alone, ask, deny, refused = "alone", "ask", "deny", "refused"
	p := Agent37()
	for _, tc := range []struct{ method, host, path, want string }{
		{"GET", agent37API, "/v1/instances", alone},
		{"POST", agent37API, "/v1/instances", alone},
		{"GET", agent37API, "/v1/instances/ins_1", alone},
		{"POST", agent37API, "/v1/instances/ins_1/start", alone},
		{"POST", agent37API, "/v1/instances/ins_1/stop", alone},
		{"POST", agent37API, "/v1/instances/ins_1/sleep", alone},
		{"POST", agent37API, "/v1/instances/ins_1/wake", alone},
		{"POST", agent37API, "/v1/instances/ins_1/update", alone},
		{"POST", agent37API, "/v1/instances/ins_1/fork", alone},
		{"GET", agent37API, "/v1/instances/ins_1/logs", alone},
		{"GET", agent37API, "/v1/instances/ins_1/status", alone},
		{"GET", agent37API, "/v1/templates", alone},
		{"GET", agent37API, "/v1/templates/agent37-base", alone},
		{"POST", agent37Sandbox, "/v1/instances/ins_1/exec", alone},
		{"DELETE", agent37API, "/v1/instances/ins_1", ask},
		{"POST", agent37API, "/v1/keys", deny},
		{"GET", agent37API, "/v1/api-keys", deny},
		{"PATCH", agent37API, "/v1/workspace/settings", deny},
		{"GET", agent37API, "/v1/billing/usage", deny},
		{"POST", agent37API, "/v1/instances/ins_1/public-ports", deny},
		{"POST", agent37API, "/v1/instances/ins_1/signed-urls", deny},
		{"GET", agent37Sandbox, "/v1/instances/ins_1/exec", refused},
		{"DELETE", agent37Sandbox, "/v1/instances/ins_1", refused},
		{"POST", agent37API, "/v1/templates", refused},
	} {
		d := allowlist.MatchWithAsk(allowlist.Request{Method: tc.method, Host: tc.host, Path: tc.path}, p.Allow, p.Ask, p.Deny)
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
			t.Errorf("agent37 %s %s%s = %s, want %s (%s)", tc.method, tc.host, tc.path, got, tc.want, d.Reason)
		}
	}
	if len(p.DenyNotes) != len(p.Deny) {
		t.Errorf("agent37: %d deny notes for %d deny rules", len(p.DenyNotes), len(p.Deny))
	}
}

func TestFishAudioPreset(t *testing.T) {
	const alone, deny, refused = "alone", "deny", "refused"
	p := FishAudio()
	for _, tc := range []struct{ method, path, want string }{
		{"GET", "/v1/agent", alone},
		{"GET", "/v1/agent/ag_1", alone},
		{"POST", "/v1/agent", alone},
		{"PATCH", "/v1/agent/ag_1", alone},
		{"DELETE", "/v1/agent/ag_1", alone},
		{"POST", "/v1/tts", alone},
		{"POST", "/v1/tts/stream", alone},
		{"POST", "/v1/asr", alone},
		{"POST", "/v1/audio/duplex", alone},
		{"POST", "/v1/voice-design", alone},
		{"GET", "/model", alone},
		{"POST", "/model", alone},
		{"GET", "/model/m_1", alone},
		{"PATCH", "/model/m_1", alone},
		{"DELETE", "/model/m_1", alone},
		{"GET", "/apikey/self", alone},
		{"POST", "/v1/auth/tokens", deny},
		{"POST", "/v1/auth/tokens/ephemeral", deny},
		{"POST", "/v1/api-keys/revoke", deny},
		{"POST", "/v1/api-keys", deny},
		{"GET", "/wallet/self/api-credit", deny},
		{"POST", "/wallet/topup", deny},
		{"GET", "/v1/audit-logs", deny},
		{"GET", "/v1/audit-logs/1", deny},
		// Unlisted routes and disallowed methods are refused.
		{"GET", "/v1/tts", refused},
		{"DELETE", "/apikey/self", refused},
		{"GET", "/v1/unknown", refused},
	} {
		d := allowlist.MatchWithAsk(allowlist.Request{Method: tc.method, Host: fishAudioAPI, Path: tc.path}, p.Allow, p.Ask, p.Deny)
		got := refused
		switch {
		case d.DenyRule:
			got = deny
		case d.Allowed:
			got = alone
		}
		if got != tc.want {
			t.Errorf("fishaudio %s %s = %s, want %s (%s)", tc.method, tc.path, got, tc.want, d.Reason)
		}
	}
	if len(p.DenyNotes) != len(p.Deny) {
		t.Errorf("fishaudio: %d deny notes for %d deny rules", len(p.DenyNotes), len(p.Deny))
	}
}

func TestScalewayPreset(t *testing.T) {
	const alone, ask, deny, refused = "alone", "ask", "deny", "refused"
	p := Scaleway()
	for _, tc := range []struct{ method, path, want string }{
		{"GET", "/instance/v1/zones/fr-par-1/servers", alone},
		{"HEAD", "/domain/v2beta1/dns-zones", alone},
		{"GET", "/tem/v1alpha1/regions/fr-par/domains", alone},
		{"GET", "/iam/v1alpha1/api-keys", alone},
		{"POST", "/tem/v1alpha1/regions/fr-par/emails", ask},
		{"POST", "/instance/v1/zones/fr-par-1/servers", ask},
		{"PATCH", "/domain/v2beta1/dns-zones/example.com/records", ask},
		{"PUT", "/domain/v2beta1/dns-zones/example.com/records", ask},
		{"DELETE", "/instance/v1/zones/fr-par-1/servers/srv_1", ask},
		{"POST", "/iam/v1alpha1/api-keys", deny},
		{"DELETE", "/iam/v1alpha1/api-keys/SCWACCESSKEY", deny},
		{"POST", "/iam/v1alpha1/jwts", deny},
		{"POST", "/iam/v1alpha1/policies", deny},
		{"PUT", "/iam/v1alpha1/rules/r1", deny},
		{"PATCH", "/iam/v1alpha1/groups/g1", deny},
		{"DELETE", "/iam/v1alpha1/users/u1", deny},
		{"POST", "/iam/v1alpha1/ssh-keys", deny},
		{"GET", "/secret-manager/v1beta1/regions/fr-par/secrets/sec_1/versions/latest/access", deny},
		{"POST", "/secret-manager/v1beta1/regions/fr-par/secrets", deny},
		{"GET", "/k8s/v1/regions/fr-par/clusters/cls_1/kubeconfig", deny},
		{"GET", "/k8s/v1/regions/fr-par/clusters/cls_1/kubeconfig.json", deny},
		{"OPTIONS", "/instance/v1/zones/fr-par-1/servers", refused},
	} {
		d := allowlist.MatchWithAsk(allowlist.Request{Method: tc.method, Host: scalewayAPI, Path: tc.path}, p.Allow, p.Ask, p.Deny)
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
			t.Errorf("scaleway %s %s = %s, want %s (%s)", tc.method, tc.path, got, tc.want, d.Reason)
		}
	}
	if len(p.DenyNotes) != len(p.Deny) {
		t.Errorf("scaleway: %d deny notes for %d deny rules", len(p.DenyNotes), len(p.Deny))
	}
}

func TestGoogleSearchConsolePreset(t *testing.T) {
	const alone, ask, refused = "alone", "ask", "refused"
	p := GoogleSearchConsole()
	const sc = "searchconsole.googleapis.com"
	site := "https%3A%2F%2Fexample.com%2F"
	sitemap := "https%3A%2F%2Fexample.com%2Fsitemap.xml"
	for _, tc := range []struct{ method, host, path, want string }{
		{"GET", sc, "/webmasters/v3/sites", alone},
		{"GET", sc, "/webmasters/v3/sites/sc-domain%3Aexample.com", alone},
		{"GET", sc, "/webmasters/v3/sites/" + site + "/sitemaps", alone},
		{"GET", sc, "/webmasters/v3/sites/" + site + "/sitemaps/" + sitemap, alone},
		{"POST", sc, "/webmasters/v3/sites/sc-domain%3Aexample.com/searchAnalytics/query", alone},
		{"POST", sc, "/webmasters/v3/sites/" + site + "/searchAnalytics/query", alone},
		{"POST", sc, "/v1/urlInspection/index:inspect", alone},
		{"POST", "oauth2.googleapis.com", "/token", alone},
		{"PUT", sc, "/webmasters/v3/sites/" + site, ask},
		{"DELETE", sc, "/webmasters/v3/sites/" + site, ask},
		{"PUT", sc, "/webmasters/v3/sites/" + site + "/sitemaps/" + sitemap, ask},
		{"DELETE", sc, "/webmasters/v3/sites/" + site + "/sitemaps/" + sitemap, ask},
		// Unlisted routes and other GCP hosts are refused.
		{"POST", sc, "/webmasters/v3/sites", refused},
		{"GET", sc, "/v1/urlInspection/index:inspect", refused},
		{"GET", "storage.googleapis.com", "/storage/v1/b", refused},
	} {
		d := allowlist.MatchWithAsk(allowlist.Request{
			Method:            tc.method,
			Host:              tc.host,
			Path:              tc.path,
			EncodedSlash:      tc.host == sc,
			EncodedURLSegment: tc.host == sc,
		}, p.Allow, p.Ask, p.Deny)
		got := refused
		switch {
		case d.AskRule:
			got = ask
		case d.Allowed:
			got = alone
		}
		if got != tc.want {
			t.Errorf("google-search-console %s %s%s = %s, want %s (%s)", tc.method, tc.host, tc.path, got, tc.want, d.Reason)
		}
	}
}
