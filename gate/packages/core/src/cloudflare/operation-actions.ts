/**
 * Which action each Cloudflare operation lands in (`docs/design/cloudflare.md`
 * §8.5): an ordered list of rules over the method and the path template,
 * first match wins; then a `GET` no rule names is `read`, and any other
 * operation `write.other`. `decisions.test.ts` checks the result against the
 * secret sweep, the upload-token routes and the locked prefixes.
 *
 * A rule may name a `split`: the classifier reads the request to move the
 * operation to another action (§8.3), such as a purge of everything or a
 * delete with `force=true`. The base action here is the one a request takes
 * when the split does not fire.
 */
import type { CloudflareActionName } from "./actions"
import type { CloudflareOperation } from "./model"

/** What the classifier reads to move a request off its base action (§8.3). */
export type CloudflareSplit =
  /** `purge_everything`, `hosts` or `prefixes` → `cache.purge_broad`. */
  | "purge"
  /** `tunnel_secret` in the body → `credential.mint`. */
  | "tunnel-secret"
  /** `force=true`, or a Worker that implements Durable Objects → `store.destroy`. */
  | "force-delete"
  /** `migrations.deleted_classes` → `store.destroy`. */
  | "deleted-classes"
  /** Each setting id picks `security.write` or `zone.settings_write`. */
  | "zone-settings"
  /** Each batch item: posts, patches and puts `dns.record_write`, deletes `dns.record_delete`. */
  | "dns-batch"
  /** `accepts` → `dns.record_write`, `rejects` → `dns.record_delete`. */
  | "dns-scan-review"
  /** A SaaS app (`type: saas`) → `credential.mint`. */
  | "access-saas"
  /** `smart_routing` or `cache_reserve` in the body → `spend.commit`. */
  | "smart-shield"
  /** A `plan` in the body adds `spend.commit`. */
  | "zone-plan"
  /** A GraphQL `mutation` or `subscription` → `Unclassified`. */
  | "graphql"

type Methods = "GET" | "write" | "*" | ReadonlyArray<CloudflareOperation["method"]>

interface Rule {
  readonly action: CloudflareActionName
  readonly methods: Methods
  readonly path: RegExp
  readonly split?: CloudflareSplit
}

const r = (action: CloudflareActionName, methods: Methods, path: RegExp, split?: CloudflareSplit): Rule =>
  split === undefined ? { action, methods, path } : { action, methods, path, split }

const A = "^/accounts/\\{[a-z_]+\\}"
const Z = "^/zones/\\{[a-z_]+\\}"
const P = "\\{[^}]+\\}"
const re = (source: string): RegExp => new RegExp(source)

/**
 * The rules, most specific first. Each group follows a row of §8.5; within
 * a group, the credential and destroy rows come before the writes they
 * narrow.
 */
export const operationRules: ReadonlyArray<Rule> = [
  // ------------------------------------------------ credentials (§8.5 credential.mint, credential.revoke)
  r("credential.mint", ["POST", "PUT", "PATCH"], re(`^/user/tokens(/${P}(/value)?)?$`)),
  r("credential.revoke", ["DELETE"], re(`^/user/tokens/${P}$`)),
  r("credential.mint", ["POST", "PUT", "PATCH"], re(`${A}/tokens(/${P}(/value)?)?$`)),
  r("credential.revoke", ["DELETE"], re(`${A}/tokens/${P}$`)),
  r("credential.mint", ["POST", "PUT", "PATCH"], re(`(${A}|${Z})/access/service_tokens(/${P}(/rotate|/refresh)?)?$`)),
  r("credential.revoke", ["DELETE"], re(`(${A}|${Z})/access/service_tokens/${P}$`)),
  r("credential.mint", ["POST"], re(`${A}/oauth_clients(/${P}/rotate_secret)?$`)),
  r("credential.revoke", ["DELETE"], re(`${A}/oauth_clients/${P}(/rotate_secret)?$`)),
  r("credential.mint", "*", re(`${A}/(cfd_tunnel|warp_connector)/${P}/(token|management)$`)),
  r("credential.mint", ["POST"], re(`${A}/magic/ipsec_tunnels/(psk|${P}/psk_generate)$`)),
  r("credential.mint", "*", re(`${A}/r2/temp-access-credentials$`)),
  r("credential.mint", ["POST"], re(`${A}/(stream|media)/keys$`)),
  r("credential.revoke", ["DELETE"], re(`${A}/(stream|media)/keys/${P}$`)),
  // A delete answers the keys left, values included, so every method mints.
  r("credential.mint", "*", re(`${A}/images/v1/keys(/${P})?$`)),
  r("credential.mint", ["POST"], re(`${A}/artifacts/namespaces/${P}/tokens$`)),
  r("credential.revoke", ["DELETE"], re(`${A}/artifacts/namespaces/${P}/tokens/${P}$`)),
  r("credential.mint", "*", re(`${A}/devices/(override_codes|${P}/override_codes|registrations/${P}/override_codes)$`)),
  r("credential.mint", ["GET", "POST", "PUT"], re(`${A}/builds/workers/${P}/deploy_hooks(/${P})?$`)),
  r("credential.revoke", ["DELETE"], re(`${A}/builds/workers/${P}/deploy_hooks/${P}$`)),
  // Short-lived push and pull credentials a Worker with containers needs to deploy (§7.2).
  r("worker.deploy", ["POST"], re(`${A}/containers/registries/${P}/credentials$`)),
  r("credential.mint", ["POST"], re(`${A}/mnm/vpc-flows/token$`)),
  r("credential.revoke", ["DELETE"], re(`${A}/moq/relays/${P}/tokens/${P}$`)),
  r("credential.mint", ["POST"], re(`${Z}/client_certificates$`)),
  // Each answers a Git token for the repository.
  r("credential.mint", ["POST"], re(`${A}/artifacts/namespaces/${P}/repos(/${P}/(fork|import))?$`)),
  r("credential.mint", ["POST"], re(`${A}/managed-defense/vulnerability-discovery/repos(/${P}/token)?$`)),
  r("credential.mint", "*", re(`${Z}/logpush/edge/jobs$`)),
  // ------------------------------------------------ trust (§8.5 access.grant, access.revoke)
  r("access.revoke", ["DELETE"], re(`${A}/members/${P}$`)),
  r("access.grant", "write", re(`${A}/(members|roles|iam)(/|$)`)),
  r("access.grant", "write", re(`^/(user/invites|organizations|memberships)(/|$)`)),
  r("access.revoke", "write", re(`(${A}|${Z})/access/(apps/${P}/revoke_tokens|organizations/revoke_user|seats|users/${P}/(active_sessions|failed_logins|last_seen_identity))`)),
  r("access.revoke", ["DELETE"], re(`(${A}|${Z})/access/(idp_federation_grants|user_populations/${P}/users|users)/${P}(/(mfa_authenticators|passkeys)/${P})?$`)),
  r("read", ["POST"], re(`${A}/access/policy-tests$`)),
  r(
    "access.grant",
    "write",
    re(`(${A}|${Z})/access/(identity_providers|groups|organizations|certificates|gateway_ca|apps/${P}/ca|apps/ca|keys|idp_federation_grants|saml_certificates|user_populations|users)(/|$)`),
  ),
  r("access.app_write", "write", re(`${A}/access/ai-controls(/|$)`)),
  r("access.grant", "write", re(`${A}/scim(/|$)`)),
  r("access.app_delete", ["DELETE"], re(`(${A}|${Z})/access/apps/${P}$`)),
  r("access.app_write", "write", re(`(${A}|${Z})/access/(apps|policies|bookmarks|tags|custom_pages)(/|$)`), "access-saas"),
  // ------------------------------------------------ spend and the floor (§8.5 billing.write, user.write, spend.commit)
  r("user.write", ["PATCH"], re(`^/user$`)),
  r("billing.write", "write", re(`(${A}/(billing|subscriptions|bulk/subscriptions|pay-invoice|client-secret|ai-gateway/billing/topup)|${Z}/subscriptions?|^/user/(billing|subscriptions))(/|$)`)),
  r("billing.write", ["DELETE"], re(`${A}/ai-gateway/billing/spending-limit$`)),
  r("spend.commit", "write", re(`${A}/registrar/(registrations|domain-transfer)(/|$)`)),
  r("spend.commit", ["POST"], re(`${Z}/ssl/certificate_packs/order$`)),
  r("spend.commit", ["PATCH"], re(`${Z}/argo/smart_routing$`)),
  r("spend.commit", ["PATCH"], re(`${Z}/cache/cache_reserve$`)),
  // ------------------------------------------------ whole stores (§8.5 store.destroy)
  r("store.destroy", ["DELETE"], re(`^/zones/${P}$`)),
  r("store.destroy", ["DELETE"], re(`^/accounts/${P}$`)),
  r("store.destroy", ["DELETE"], re(`${A}/storage/kv/namespaces/${P}$`)),
  r("store.destroy", ["DELETE"], re(`${A}/vectorize/(v2/)?indexes/${P}$`)),
  r("store.destroy", ["DELETE"], re(`${A}/(ai-search|autorag)/(namespaces/${P}/)?(instances|rags)/${P}$`)),
  r("store.destroy", ["DELETE"], re(`${A}/artifacts/namespaces/${P}/repos/${P}$`)),
  r("store.destroy", ["DELETE"], re(`${A}/workers/durable_objects/namespaces/${P}$`)),
  r("secret.write", ["DELETE"], re(`${A}/secrets_store/stores/${P}$`), "force-delete"),
  // ------------------------------------------------ Workers (§8.5 worker.*, assets.upload)
  r("assets.upload", ["POST"], re(`/assets-upload-session$`)),
  r("assets.upload", ["GET"], re(`${A}/pages/projects/${P}/upload-token$`)),
  r("worker.preview", "*", re(`/edge-preview$`)),
  r("worker.tail", ["POST"], re(`/(tails|live-tail)$`)),
  // Closing a tail session, under the approval that opened it.
  r("worker.tail", ["DELETE"], re(`/tails/${P}$`)),
  r("worker.settings_write", "write", re(`/workers/(dispatch/namespaces/${P}/)?scripts/${P}/(tags(/${P})?|usage-model)$`)),
  r("secret.write", "write", re(`/workers/(dispatch/namespaces/${P}/)?scripts/${P}/(secrets|secrets-bulk)(/|$)`)),
  r("secret.write", "write", re(`${A}/secrets_store/stores/${P}/secrets(/|$)`)),
  // Each stores a credential the request carries, for AI Search, Workers Builds or the vulnerability scanner to use.
  r("secret.write", "write", re(`${A}/(ai-search/tokens|builds/tokens|vuln_scanner/credential_sets/${P}/credentials)(/|$)`)),
  r("read", ["POST"], re(`${A}/workers/observability/telemetry/keys$`)),
  r("worker.settings_write", "write", re(`/workers/(dispatch/namespaces/${P}/)?(scripts|services/${P}/environments)/${P}/(settings|script-settings|subdomain|schedules)$`)),
  r("worker.route_write", "write", re(`(${Z}/workers/routes|${A}/workers/domains|${A}/workers/scripts/${P}/(routes|domains))(/|$)`)),
  r("worker.delete", ["DELETE"], re(`${A}/workers/((dispatch/namespaces/${P}/)?scripts|services)/${P}$`), "force-delete"),
  r("worker.delete", ["DELETE"], re(`${A}/workers/workers/${P}$`), "force-delete"),
  // A Workers v2 version's or preview deployment's read, whose only sweep hit is assets.jwt (reviewedSecretAnswers).
  r("read", ["GET"], re(`${A}/workers/workers/${P}/(versions|previews/${P}/deployments)(/latest|/${P})?$`)),
  r(
    "worker.deploy",
    "write",
    re(`${A}/workers/(dispatch/namespaces/${P}/)?(scripts/${P}(/content|/deployments|/versions)?|workers(/${P}(/versions|/deployments|/previews/.*)?)?|services/${P}/environments/${P}/content)(/|$)`),
    "deleted-classes",
  ),
  r("worker.deploy", ["PUT"], re(`${A}/(workflows/${P}|triggers/${P})$`)),
  r("worker.deploy", ["POST", "PATCH"], re(`${A}/containers/(applications|images)(/|$)`)),
  // ------------------------------------------------ Pages and builds
  r("pages.deploy", ["POST"], re(`${A}/pages/projects/${P}/deployments(/${P}/(retry|rollback))?$`)),
  r("pages.delete", ["DELETE"], re(`${A}/pages/projects/${P}(/deployments/${P})?$`)),
  r("pages.write", "write", re(`${A}/pages/projects(/|$)`)),
  r("build.trigger", ["POST"], re(`^/(pages/webhooks|workers/builds)/deploy_hooks/${P}$`)),
  r("build.trigger", ["POST"], re(`${A}/builds/(triggers/${P}/builds|builds)(/|$)`)),
  // ------------------------------------------------ stores and data (§8.5 data.read, kv.*, r2.*, d1.*, queue.write)
  r("data.read", ["GET"], re(`${A}/storage/kv/namespaces/${P}/(values|metadata)/${P}$`)),
  r("data.read", ["POST"], re(`${A}/storage/kv/namespaces/${P}/bulk/get$`)),
  r("kv.delete", "write", re(`${A}/storage/kv/namespaces/${P}/(bulk/delete)$`)),
  r("kv.delete", ["DELETE"], re(`${A}/storage/kv/namespaces/${P}/(values/${P}|bulk)$`)),
  r("kv.write", "write", re(`${A}/storage/kv/namespaces(/|$)`)),
  r("data.read", ["GET"], re(`${A}/r2/buckets/${P}/objects(/|$)`)),
  r("r2.object_delete", ["DELETE"], re(`${A}/r2/buckets/${P}/objects(/|$)`)),
  r("r2.object_write", "write", re(`${A}/r2/buckets/${P}/objects(/|$)`)),
  r("r2.public_write", "write", re(`${A}/r2/buckets/${P}/(domains|custom_domains)(/|$)`)),
  r("r2.lifecycle_write", "write", re(`${A}/r2/buckets/${P}/lifecycle$`)),
  r("r2.bucket_delete", ["DELETE"], re(`${A}/r2/buckets/${P}$`)),
  r("r2.bucket_write", "write", re(`${A}/(r2|event_notifications/r2)(/|$)`)),
  r("data.read", ["POST"], re(`${A}/d1/database/${P}/export$`)),
  r("d1.query", ["POST"], re(`${A}/d1/database/${P}/(query|raw)$`)),
  r("d1.delete", ["DELETE"], re(`${A}/d1/database/${P}$`)),
  r("d1.write", "write", re(`${A}/d1/database(/|$)`)),
  r("data.read", ["POST"], re(`${A}/queues/${P}/messages/(pull|peek|preview)$`)),
  r("queue.write", "write", re(`${A}/queues(/|$)`)),
  r("data.read", ["POST"], re(`${A}/vectorize/(v2/)?indexes/${P}/(query|get_by_ids)$`)),
  r("data.read", ["POST"], re(`${A}/(ai-search|autorag)/.*/(search|ai-search)$`)),
  r("data.read", ["POST"], re(`${A}/workers/observability/telemetry/query$`)),
  r("data.read", ["GET"], re(`${Z}/logs/(received|rayids/${P})$`)),
  r("data.read", ["GET"], re(`${A}/ai-gateway/gateways/${P}/logs/${P}/(request|response)$`)),
  r("data.read", ["GET"], re(`${A}/email-security/investigate/${P}/(raw|preview)$`)),
  r("data.read", ["GET"], re(`${A}/pcaps/${P}/download$`)),
  r("data.read", ["GET"], re(`${A}/images/v1/${P}/blob$`)),
  r("data.read", ["GET"], re(`${A}/workflows/${P}/instances/${P}$`)),
  // ------------------------------------------------ inference and analytics
  r("ai.invoke", ["POST"], re(`${A}/ai/(run|v1)(/|$)`)),
  r("ai.invoke", ["POST"], re(`${A}/browser-(rendering|run)/`)),
  r("analytics.query", ["POST"], re(`^/graphql$`), "graphql"),
  r("analytics.query", "*", re(`${A}/(analytics_engine/sql|analytics/sql)$`)),
  r("cache.purge", ["POST", "DELETE"], re(`${Z}/(environments/${P}/)?purge_cache$`), "purge"),
  // ------------------------------------------------ zones and DNS (§8.5 dns.*, zone.*, security.write)
  r("dns.record_write", ["POST"], re(`${Z}/dns_records/batch$`), "dns-batch"),
  r("dns.record_write", ["POST"], re(`${Z}/dns_records/scan/review$`), "dns-scan-review"),
  r("dns.record_delete", ["DELETE"], re(`${Z}/dns_records/${P}$`)),
  r("dns.record_write", "write", re(`${Z}/dns_records(/|$)`)),
  r("dns.settings_write", "write", re(`(${Z}/(dnssec|dns_settings|secondary_dns|custom_ns)|${A}/(dns_settings|secondary_dns|custom_ns))(/|$)`)),
  r("zone.write", ["PATCH"], re(`^/zones/${P}$`), "zone-plan"),
  r("zone.write", "write", re(`^/zones(/${P}(/activation_check|/hold)?)?$`)),
  r("zone.code_write", "write", re(`${Z}/(snippets|settings/zaraz|custom_pages)(/|$)`)),
  r("zone.code_write", "write", re(`${A}/custom_pages(/|$)`)),
  r("zone.settings_write", "write", re(`${Z}/settings(/|$)`), "zone-settings"),
  r("security.write", ["PATCH"], re(`${Z}/smart_shield$`), "smart-shield"),
  r("security.write", "write", re(`(${Z}|${A})/(rulesets|firewall|waf|rate_limits|bot_management|page_shield|api_gateway|schema_validation|token_validation|session_identifier|leaked-credential-checks|content-upload-scan|security-center|managed_headers|smart_shield)(/|$)`)),
  r("ssl.write", "write", re(`(${Z}/(ssl|custom_certificates|custom_hostnames|origin_tls_client_auth|keyless_certificates|acm|hostnames|certificate_authorities|client_certificates)|${A}/mtls_certificates|^/certificates)(/|$)`)),
  r("traffic.write", "write", re(`(${Z}/(load_balancers|spectrum|pagerules|origin_post_quantum|waiting_rooms)|${A}/(load_balancers|rules/lists))(/|$)`)),
  r("email.routing_write", "write", re(`(${Z}/email/routing|${A}/email/routing)(/|$)`)),
  r("logs.export_write", "write", re(`(${Z}|${A})/logpush(/|$)`)),
  r("secret.read", ["GET"], re(`(${Z}|${A})/logpush/(jobs|datasets)(/|$)`)),
  // ------------------------------------------------ tunnels, Zero Trust and networks
  r("tunnel.write", "write", re(`${A}/(cfd_tunnel|warp_connector|warp|tunnels|teamnet|zerotrust/routes|zerotrust/subnets|zerotrust/networks)(/|$)`), "tunnel-secret"),
  r("zerotrust.write", "write", re(`${Z}/devices(/|$)`)),
  r("zerotrust.write", "write", re(`${A}/(gateway|devices|dlp|casb|dex|email-security|zt_risk_scoring|zerotrust|one|cws|browser-extension|data-security)(/|$)`)),
  r("network.write", "write", re(`${A}/(magic|addressing|cni|mnm|dns_firewall|pcaps|infrastructure)(/|$)`)),
  // ------------------------------------------------ app secrets (§8.5 app.secret_mint)
  r("app.secret_mint", ["POST", "PUT"], re(`${A}/challenges/widgets(/${P}(/rotate_secret)?)?$`)),
  r("app.secret_mint", ["POST"], re(`${A}/(calls/(apps(/${P}/secrets/rotate)?|turn_keys)|realtime/(sfu_apps(/${P}/secrets/rotate)?|turn_keys))$`)),
  r("app.secret_mint", "write", re(`${A}/realtime/kit/${P}/meetings/${P}/participants(/|$)`)),
  r("app.secret_mint", ["POST"], re(`${A}/(stream|media)/${P}/token$`)),
  r("app.secret_mint", ["POST", "PUT"], re(`${A}/(stream|media)/live_inputs(/|$)`)),
  r("app.secret_mint", ["PUT"], re(`${A}/(stream|media)/webhook$`)),
  r("app.secret_mint", ["POST"], re(`${A}/moq/relays$`)),
  r("app.secret_mint", ["POST"], re(`${A}/realtime/kit/${P}/meetings/${P}/livestreams$`)),
  r("app.secret_mint", ["POST"], re(`${A}/networkquality/token$`)),
  r("app.secret_mint", ["GET", "POST"], re(`${A}/moq/relays/${P}/tokens$`)),
  r("app.secret_mint", ["GET"], re(`${A}/workflows/${P}/instances/${P}/subscribe/token$`)),
  // ------------------------------------------------ the POSTs that only read, and the GET that writes (§8.2 step 3)
  r("analytics.query", ["POST"], re(`(${A}/analytics/query/|^/analytics/sql$)`)),
  r("data.read", ["POST"], re(`(${A}|${Z})/logs/explorer/query/sql$`)),
  r("data.read", ["POST"], re(`${A}/(vectorize/indexes/${P}/get-by-ids|workers/durable_objects/namespaces/${P}/query/v2|agent-memory/namespaces/${P}/profiles/${P}/summary)$`)),
  r("data.read", ["POST"], re(`${A}/ai-search/(namespaces/${P}/)?(instances/${P}/)?chat/completions$`)),
  r("ai.invoke", ["POST"], re(`${A}/ai/websearch$`)),
  r(
    "read",
    ["POST"],
    re(
      `(${A}/(billable/usage|cloudforce-one/(requests(/priority|/${P}/(asset|message))?|rules(/structured)?/validate|v2/brand-protection/logo/search|v2/search)|monetization|registrar(-sandbox)?/(domain-check|domain-transfer-check)|resource-library/applications/lookup)|${Z}/(monetization|ai-audit/robots/bulk|email/sending/subdomains/preview)|^/billing/address-validation)$`,
    ),
  ),
  // It links PagerDuty to the account.
  r("account.write", ["GET"], re(`${A}/alerting/v3/destinations/pagerduty/connect/${P}$`)),
  // ------------------------------------------------ account
  r("account.write", "write", re(`(^/accounts$|^/accounts/${P}$|${A}/(alerting|audit_logs|logs/control|logs/audit))(/|$)`)),
]

const methodMatches = (methods: Methods, method: CloudflareOperation["method"]): boolean =>
  methods === "*" ? true : methods === "GET" ? method === "GET" : methods === "write" ? method !== "GET" : methods.includes(method)

/** The base action of one operation, and the split its rule names. */
export interface OperationAction {
  readonly action: CloudflareActionName
  readonly split?: CloudflareSplit
}

/**
 * Where `op` lands (§8.5): the first rule that matches; else `secret.read`
 * for a `GET` the secret sweep flags (§8.6), `read` for any other `GET`, and
 * `write.other` for any other method.
 */
export const operationAction = (op: Pick<CloudflareOperation, "method" | "template" | "secretMembers">): OperationAction => {
  for (const rule of operationRules) {
    if (!methodMatches(rule.methods, op.method) || !rule.path.test(op.template)) continue
    return rule.split === undefined ? { action: rule.action } : { action: rule.action, split: rule.split }
  }
  if (op.method !== "GET") return { action: "write.other" }
  return { action: (op.secretMembers?.length ?? 0) > 0 ? "secret.read" : "read" }
}

/**
 * The operations whose answer the secret sweep flags but that hand out no
 * new secret (§8.6), each with its reason. `decisions.test.ts` fails on a
 * sweep hit that no row places and no entry here names.
 */
export const reviewedSecretAnswers: ReadonlyArray<{ readonly methods: Methods; readonly path: RegExp; readonly reason: string }> = [
  {
    methods: "write",
    path: re(`(${Z}|${A})/(logpush/jobs|pcaps)(/|$)`),
    reason: "echoes the destination_conf the request sets, keys and all: the agent already holds it",
  },
  { methods: "write", path: re(`${A}/workers/observability/destinations(/|$)`), reason: "echoes the headers the request sets" },
  { methods: "write", path: re(`${A}/pipelines/v1/sinks$`), reason: "echoes the R2 token the request sets" },
  { methods: "write", path: re(`${A}/secondary_dns/tsigs(/|$)`), reason: "echoes the TSIG secret the request sets" },
  { methods: "write", path: re(`${Z}/leaked-credential-checks/detections(/|$)`), reason: "a detection's password is the expression the request sets" },
  {
    methods: "write",
    path: re(`${A}/realtime/kit/${P}/(meetings(/${P})?|recordings(/${P})?)$`),
    reason: "echoes the storage and SIP credentials the request sets (inference: Cloudflare generates neither)",
  },
  { methods: "write", path: re(`${A}/dlp/datasets(/|$)`), reason: "the Exact Data Match secret salts hashes the person computes; it reaches no resource" },
  {
    methods: "*",
    path: re(`${A}/workers/workers/${P}/(versions|previews/${P}/deployments)(/latest|/${P})?$`),
    reason:
      "assets.jwt is the finished upload's completion token, which reaches nothing live (inference); a version's read answers none, only assets.config (verified in the dogfood)",
  },
  {
    methods: ["DELETE"],
    path: re(`(${A}/challenges/widgets/${P}|${A}/builds/workers/${P}/deploy_hooks/${P}|${A}/(stream|media)/keys/${P})$`),
    reason: "answers the deleted secret, which no longer works",
  },
  {
    methods: "write",
    path: re(`(${A}/abuse-reports/${P}|${A}/slurper/jobs(/.*)?|${A}/(stream|media)/.*|${A}/urlscanner/v2/scan|${A}/builds/workers/${P}|${Z}/dnssec)$`),
    reason: "a bare-string result that is a status or an id, not a credential (inference from each operation's description)",
  },
  { methods: ["POST"], path: re(`${A}/browser-(rendering|run)/(batch|content|crawl|markdown)$`), reason: "a bare-string result that is the rendered page or batch/crawl job id" },
  {
    methods: ["POST"],
    path: re(`${A}/containers/registries/${P}/credentials$`),
    reason: "short-lived push and pull credentials a Worker with containers needs to deploy, which worker.deploy asks for (§8.5)",
  },
  {
    methods: ["POST", "PUT"],
    path: re(`${Z}/origin_tls_client_auth(/hostnames)?$`),
    reason: "echoes the private key the request uploads",
  },
  { methods: ["DELETE"], path: re(`${Z}/origin_tls_client_auth/${P}$`), reason: "answers the deleted certificate's key, which no longer authenticates to the origin" },
  {
    methods: ["POST"],
    path: re(`${Z}/secondary_dns/(force_axfr|outgoing/(disable|enable|force_notify))$`),
    reason: "a bare-string result that is a status (inference from each operation's description)",
  },
  { methods: "write", path: re(`${Z}/settings/(zaraz/(publish|workflow)|ohttp-gateway)$`), reason: "a bare-string result that is a status or a public key configuration (inference)" },
]

/** The reason `reviewedSecretAnswers` gives for `op`, if any. */
export const reviewedSecretAnswer = (op: Pick<CloudflareOperation, "method" | "template">): string | undefined =>
  reviewedSecretAnswers.find((r) => methodMatches(r.methods, op.method) && r.path.test(op.template))?.reason
