/**
 * The Cloudflare gate's action table (`docs/design/cloudflare.md` §8.5,
 * §8.6): each action's default mode, grant cap, loophole warning and whether
 * it is locked. Which operations land in which action is
 * `operation-actions.ts`.
 */
import type { GrantCap, GrantLimit } from "../grant"
import type { Mode } from "../mode"
import type { ActionMeta } from "../policy"

export type CloudflareActionName =
  | "read"
  | "ai.invoke"
  | "assets.upload"
  | "cache.purge"
  | "cache.purge_broad"
  | "analytics.query"
  | "secret.read"
  | "data.read"
  | "d1.query"
  | "d1.write"
  | "d1.delete"
  | "kv.write"
  | "kv.delete"
  | "r2.object_write"
  | "r2.object_delete"
  | "r2.bucket_write"
  | "r2.bucket_delete"
  | "r2.lifecycle_write"
  | "r2.public_write"
  | "queue.write"
  | "worker.deploy"
  | "worker.preview"
  | "worker.settings_write"
  | "secret.write"
  | "worker.route_write"
  | "worker.delete"
  | "worker.tail"
  | "pages.deploy"
  | "pages.write"
  | "pages.delete"
  | "build.trigger"
  | "zone.code_write"
  | "dns.record_write"
  | "dns.record_delete"
  | "dns.settings_write"
  | "zone.write"
  | "zone.settings_write"
  | "security.write"
  | "ssl.write"
  | "traffic.write"
  | "email.routing_write"
  | "logs.export_write"
  | "tunnel.write"
  | "access.app_write"
  | "access.app_delete"
  | "access.revoke"
  | "access.grant"
  | "zerotrust.write"
  | "network.write"
  | "account.write"
  | "credential.mint"
  | "credential.revoke"
  | "app.secret_mint"
  | "store.destroy"
  | "spend.commit"
  | "billing.write"
  | "user.write"
  | "write.other"

/** The target kinds a rule condition can name (§8.4). */
export const cloudflareConditionKeys = ["recordType", "secretBindings"] as const
export type CloudflareConditionKey = (typeof cloudflareConditionKeys)[number]

export type CloudflareActionMeta = ActionMeta<CloudflareConditionKey>

const limit = (minutes: number, uses: number): GrantLimit => ({ minutes, uses })
const quarter5 = limit(15, 5)
const hour5 = limit(60, 5)
const hour20 = limit(60, 20)
const hour100 = limit(60, 100)

const meta = (description: string, defaultMode: Mode, grantCap: GrantCap = "none", conditions: ReadonlyArray<CloudflareConditionKey> = []): CloudflareActionMeta => ({
  description,
  defaultMode,
  grantCap,
  locked: false,
  conditions,
})
const allow = (description: string): CloudflareActionMeta => meta(description, "allow")
const ask = (description: string, grantCap: GrantCap = "none", conditions: ReadonlyArray<CloudflareConditionKey> = []): CloudflareActionMeta =>
  meta(description, "ask", grantCap, conditions)
const deny = (description: string): CloudflareActionMeta => meta(description, "deny")
const locked = (description: string): CloudflareActionMeta => ({ ...meta(description, "deny"), locked: true })
const loophole = (m: CloudflareActionMeta, risk: string, narrower?: string): CloudflareActionMeta => ({
  ...m,
  loophole: narrower === undefined ? { risk } : { risk, narrower },
})

const codeRisk = "The code can read every secret binding and every bound store, and its answers leave Cloudflare without scro."
const codeNarrower = "Scope the rule to one Worker by name, or to deploys whose code can read no secret: when secretBindings is false."
const dnsRisk = "A record change can send a domain's traffic or mail elsewhere, such as its password resets."
const dnsNarrower = "Scope the rule to one zone, one record name or a name prefix such as record/dev-*, or a record type."

/** The action table (§8.5), with the grant caps and the loophole warnings (§8.6). */
export const cloudflareActions: Readonly<Record<CloudflareActionName, CloudflareActionMeta>> = {
  read: allow("List or get configuration: every GET no other row names, and the POSTs that only read"),
  "ai.invoke": allow("Run Workers AI inference or Browser Rendering"),
  "assets.upload": allow("Start an asset upload session, which answers an upload token for content-addressed assets"),
  "cache.purge": allow("Purge cached files or tags"),
  "cache.purge_broad": ask("Purge everything, or whole hosts or prefixes, from a zone's cache", hour20),
  "analytics.query": loophole(
    ask("Query analytics: GraphQL, Analytics Engine or SQL analytics", limit(480, 200)),
    "Answers can hold visitor addresses, request paths and user agents.",
    "Scope the rule to one zone.",
  ),
  "secret.read": loophole(
    ask("Read configuration whose answer holds a secret", quarter5),
    "The secret in the answer works without scro.",
    "Scope the rule to named resources that hold no credential.",
  ),
  "data.read": ask("Read stored data or logs: KV values, R2 objects, D1 exports, queue messages, request logs", hour100),
  "d1.query": ask("Run SQL on a D1 database, which may read or write", hour100),
  "d1.write": ask("Create, change, import into or restore a D1 database", hour20),
  "d1.delete": ask("Delete a D1 database, which undelete can bring back", hour5),
  "kv.write": ask("Write KV values, or create or rename a namespace", hour100),
  "kv.delete": ask("Delete KV values", hour20),
  "r2.object_write": ask("Put an R2 object, which replaces any object at its key", hour100),
  "r2.object_delete": ask("Delete R2 objects", hour20),
  "r2.bucket_write": ask("Create or change an R2 bucket's settings, CORS, lock, notifications or migrations", hour20),
  "r2.bucket_delete": ask("Delete an empty R2 bucket", hour5),
  "r2.lifecycle_write": ask("Put an R2 bucket's lifecycle rules, which can delete its objects", hour5),
  "r2.public_write": loophole(
    ask("Make an R2 bucket public through its r2.dev URL or a custom domain"),
    "Anyone can read the bucket, and those reads never pass scro.",
    "Serve the objects through a Worker that checks each request.",
  ),
  "queue.write": ask("Create, change or delete a queue or its consumers, or send, acknowledge or purge messages", hour100),
  "worker.deploy": loophole(ask("Deploy Worker code: a script, version, deployment, trigger or Workflow", quarter5, ["secretBindings"]), codeRisk, codeNarrower),
  "worker.preview": ask("Upload a wrangler dev --remote preview, which runs with the Worker's bindings", limit(60, 200)),
  "worker.settings_write": loophole(
    ask("Change a Worker's settings: bindings, tail consumers, Logpush, schedules, workers.dev", quarter5, ["secretBindings"]),
    codeRisk,
    codeNarrower,
  ),
  "secret.write": ask("Put or delete a stored secret: Worker secrets, Secrets Store, AI Search tokens, scanner credentials", hour20),
  "worker.route_write": ask("Send a zone's traffic to a Worker: routes and custom domains", quarter5),
  "worker.delete": ask("Delete a Worker that implements no Durable Object", hour5),
  "worker.tail": ask("Open a live log stream of a Worker or Pages deployment, which works without scro", hour20),
  "pages.deploy": ask("Deploy, retry or roll back a Pages deployment", quarter5),
  "pages.write": ask("Create or change a Pages project, its environment variables or domains", hour20),
  "pages.delete": ask("Delete a Pages project or deployment", hour5),
  "build.trigger": ask("Trigger a Workers Builds or Pages build", hour20),
  "zone.code_write": loophole(
    ask("Change code or HTML on every page of a zone: Snippets, Zaraz, custom pages", quarter5),
    "The code runs in every visitor's browser or on every request, and can read what they send.",
    "Scope the rule to one zone.",
  ),
  "dns.record_write": loophole(ask("Create or change DNS records", hour20, ["recordType"]), dnsRisk, dnsNarrower),
  "dns.record_delete": loophole(ask("Delete DNS records", hour20, ["recordType"]), dnsRisk, dnsNarrower),
  "dns.settings_write": ask("Change who answers for a zone: DNSSEC, DNS settings, secondary DNS, nameservers", quarter5),
  "zone.write": ask("Add a zone, or pause it, change its plan or its vanity nameservers", quarter5),
  "zone.settings_write": ask("Change a zone's caching, performance or other settings", hour20),
  "security.write": loophole(
    ask("Change a protection: rulesets, firewall, WAF, rate limits, bots, SSL mode and the other security settings", quarter5),
    "A change can turn a protection off for every visitor.",
    "Scope the rule to one zone.",
  ),
  "ssl.write": ask("Change certificates: custom, packs, keyless, custom hostnames, mTLS, Origin CA", hour20),
  "traffic.write": ask("Send a zone's traffic elsewhere: load balancers, Spectrum, page rules, redirects, origin rules", quarter5),
  "email.routing_write": loophole(
    ask("Change a zone's email routing or its destination addresses", quarter5),
    "A forward receives the domain's mail, its password resets among it.",
    "Scope the rule to one zone.",
  ),
  "logs.export_write": loophole(
    ask("Create or change a Logpush job", quarter5),
    "Request logs, with visitor addresses and headers, go to a destination outside Cloudflare.",
    "Scope the rule to one zone.",
  ),
  "tunnel.write": loophole(
    ask("Create, change or delete a tunnel, its ingress, routes or connectors", quarter5),
    "An ingress rule can expose an internal service on a public hostname.",
    "Scope the rule to one tunnel.",
  ),
  "access.app_write": loophole(
    ask("Create or change a self-hosted Access app or its policies", quarter5),
    "A policy decides who reaches a private app; an include of everyone, an email domain or an IP range lets many in.",
    "Scope the rule to one app.",
  ),
  "access.app_delete": loophole(
    deny("Delete an Access app"),
    "The hostname the app protected opens to anyone.",
    "Remove the hostname's DNS record or Worker route first.",
  ),
  "access.revoke": ask("Take access away: revoke Access tokens, users or seats, remove members or roles", hour20),
  "access.grant": locked("Decide whom the account trusts: identity providers, SCIM, Access groups, CAs, mTLS roots, members, roles, invites, IAM"),
  "zerotrust.write": ask("Change Zero Trust filtering or devices: Gateway, device settings and posture, DLP, CASB, DEX, email security", quarter5),
  "network.write": ask("Change the routing of the person's networks: Magic Transit and WAN, BYOIP, CNI, DNS firewall", quarter5),
  "account.write": ask("Change account settings, alerting or audit logs", hour5),
  "credential.mint": locked("Mint or read a credential that works without scro: API and service tokens, OAuth clients, tunnel tokens, signing keys"),
  // The deletes of `credential.mint`, which hand out nothing (C34).
  "credential.revoke": ask("Delete a token, service token, OAuth client, signing key or deploy hook", hour20),
  "app.secret_mint": ask("Mint a secret for one app's end users: Turnstile, Calls, RealtimeKit, Stream playback, MoQ, Workflows", hour20),
  "store.destroy": locked("Destroy a whole store irreversibly: a zone, KV namespace, account, Vectorize index, AI Search instance, Artifacts repo, Durable Objects"),
  "spend.commit": ask("Commit spend: register, renew or transfer a domain, order certificates, turn Argo on"),
  "billing.write": deny("Change billing or subscriptions"),
  "user.write": deny("Change the user's own profile"),
  "write.other": ask("Any other operation the OpenAPI names, keyed by its operation id", hour20),
}

/** Every action the Cloudflare classifier can emit, in table order. */
export const cloudflareActionNames: ReadonlyArray<CloudflareActionName> = Object.keys(cloudflareActions).filter(
  (name): name is CloudflareActionName => Object.hasOwn(cloudflareActions, name),
)

/** Actions an agent's proposal cannot make `allow` (§8.5, H). Every `deny` row counts too (`isCloudflareHighImpact`). */
export const cloudflareHighImpactActions: ReadonlyArray<CloudflareActionName> = [
  "secret.read",
  "r2.public_write",
  "worker.deploy",
  "worker.settings_write",
  "worker.route_write",
  "pages.deploy",
  "zone.code_write",
  "dns.record_write",
  "dns.record_delete",
  "dns.settings_write",
  "zone.write",
  "security.write",
  "traffic.write",
  "email.routing_write",
  "logs.export_write",
  "tunnel.write",
  "access.app_write",
  "zerotrust.write",
  "network.write",
  "spend.commit",
]

/** Whether an agent's proposal may not make `action` `allow`: a high-impact action, a `deny` row or a locked one. */
export const isCloudflareHighImpact = (action: CloudflareActionName): boolean =>
  cloudflareActions[action].defaultMode === "deny" || cloudflareHighImpactActions.includes(action)
