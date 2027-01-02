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
  | "r2.object_create"
  | "r2.upload_start"
  | "r2.upload_part"
  | "r2.upload_abort"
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
const quarter10 = limit(15, 10)
const quarter20 = limit(15, 20)
const quarter25 = limit(15, 25)
const hour5 = limit(60, 5)
const hour20 = limit(60, 20)
const hour100 = limit(60, 100)
const hour1k = limit(60, 1_000)
const hours4_10k = limit(240, 10_000)
const hours8_50k = limit(480, 50_000)

/**
 * Explicit per-width grant caps for `ai.invoke` (Q5 analogy: `modelFamily`
 * matches Bedrock `baseModel` narrow tier `480m / 50,000`; `anyModel` matches
 * Bedrock single-axis widened tier `240m / 10,000`).
 */
export const aiInvokeWidthCaps = {
  exact: hours8_50k,
  anyOperation: hours8_50k,
  anyResource: "none",
  modelFamily: hours8_50k,
  anyModel: hours4_10k,
  teardown: "none",
} as const satisfies Readonly<Record<string, GrantCap>>

/**
 * Explicit per-width grant caps for the four v1 data-plane actions that offer
 * kind- and jurisdiction-pinned `anyResource` grants. Only `anyResource` is
 * listed so owner-raised policy `grantCaps` overrides continue to apply to
 * `exact` and `anyOperation` without being clamped back to the default cap.
 */
export const cloudflareAnyResourceWidthCaps = {
  "d1.query": { anyResource: quarter25 },
  "d1.write": { anyResource: quarter10 },
  "kv.write": { anyResource: quarter25 },
  "r2.object_write": { anyResource: quarter25 },
} as const satisfies Partial<Readonly<Record<CloudflareActionName, Readonly<Record<string, GrantLimit>>>>>

/**
 * Explicit caps for `anyInZone` on the zone's settings: an override may
 * tighten one and never raises it past this.
 */
export const cloudflareZoneWideWidthCaps = {
  "dns.settings_write": { anyInZone: quarter5 },
  "security.write": { anyInZone: quarter5 },
  "zone.settings_write": { anyInZone: quarter20 },
} as const satisfies Partial<Readonly<Record<CloudflareActionName, Readonly<Record<string, GrantLimit>>>>>

/** An `r2.upload_part` grant covers one upload id: no width reaches past it (§7.8). */
export const r2UploadPartWidthCaps = {
  exact: hour1k,
  anyOperation: "none",
  anyResource: "none",
  modelFamily: "none",
  anyModel: "none",
  teardown: "none",
} as const satisfies Readonly<Record<string, GrantCap>>

const meta = (description: string, defaultMode: Mode, grantCap: GrantCap = "none", conditions: ReadonlyArray<CloudflareConditionKey> = []): CloudflareActionMeta => ({
  description,
  defaultMode,
  grantCap,
  locked: false,
  conditions,
})
const allow = (description: string, grantCap: GrantCap, capReason?: string): CloudflareActionMeta => ({
  ...meta(description, "allow", grantCap),
  ...(capReason === undefined ? {} : { capReason }),
})
const ask = (
  description: string,
  grantCap: GrantCap = "none",
  conditions: ReadonlyArray<CloudflareConditionKey> = [],
  capReason?: string,
): CloudflareActionMeta => ({
  ...meta(description, "ask", grantCap, conditions),
  ...(capReason === undefined ? {} : { capReason }),
})
const withCapReason = (m: CloudflareActionMeta, reason: string): CloudflareActionMeta => ({ ...m, capReason: reason })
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
  read: allow(
    "List or get configuration: every GET no other row names, and the POSTs that only read",
    hour100,
    "Configuration reads do not change state, so grants stay capped at 1 h and 100 uses.",
  ),
  "ai.invoke": {
    ...allow(
      "Run Workers AI inference or Browser Rendering",
      hours8_50k,
      "Workers AI and Browser Rendering calls run per request without modifying resources, so grants stay capped at 8 h and 50,000 uses (4 h and 10,000 uses across any model).",
    ),
    widthCaps: aiInvokeWidthCaps,
  },
  "assets.upload": allow(
    "Start an asset upload session, which answers an upload token for content-addressed assets",
    quarter5,
    "Asset upload sessions return a short-lived upload token for content-addressed assets, so grants stay capped at 15 min and 5 uses.",
  ),
  "cache.purge": allow(
    "Purge cached files or tags",
    hour100,
    "Targeted cache purges affect only named files or tags, so grants stay capped at 1 h and 100 uses.",
  ),
  "cache.purge_broad": withCapReason(ask("Purge everything, or whole hosts or prefixes, from a zone's cache", hour20), "Broad cache purges can increase origin load and latency, so grants stay capped at 1 h and 20 uses."),
  "analytics.query": withCapReason(loophole(
    ask("Query analytics: GraphQL, Analytics Engine or SQL analytics", limit(480, 200)),
    "Answers can hold visitor addresses, request paths and user agents.",
    "Scope the rule to one zone.",
  ), "Analytics queries are read-only but may include visitor metadata, capped at 8 h and 200 uses."),
  "secret.read": withCapReason(loophole(
    ask("Read configuration whose answer holds a secret", quarter5),
    "The secret in the answer works without scro.",
    "Scope the rule to named resources that hold no credential.",
  ), "Secret values work outside scro, so grants stay capped at 15 min and 5 uses."),
  "data.read": withCapReason(ask("Read stored data or logs: KV values, R2 objects, D1 exports, queue messages, request logs", hour100), "Reading stored data or logs can expose private records, so grants stay capped at 1 h and 100 uses."),
  "d1.query": {
    ...withCapReason(ask("Run SQL on a D1 database, which may read or write", hour100), "D1 queries can read or modify database rows, so grants stay capped at 1 h and 100 uses (15 min and 25 uses across any database)."),
    widthCaps: cloudflareAnyResourceWidthCaps["d1.query"],
  },
  "d1.write": {
    ...withCapReason(ask("Create, change, import into or restore a D1 database", hour20), "Schema and database mutations can disrupt data integrity, so grants stay capped at 1 h and 20 uses (15 min and 10 uses across any database)."),
    widthCaps: cloudflareAnyResourceWidthCaps["d1.write"],
  },
  "d1.delete": withCapReason(ask("Delete a D1 database, which undelete can bring back", hour5), "Deleting a D1 database interrupts traffic until restored, so grants stay capped at 1 h and 5 uses."),
  "kv.write": {
    ...withCapReason(ask("Write KV values, or create or rename a namespace", hour100), "KV writes overwrite live values across the edge, so grants stay capped at 1 h and 100 uses (15 min and 25 uses across any namespace)."),
    widthCaps: cloudflareAnyResourceWidthCaps["kv.write"],
  },
  "kv.delete": withCapReason(ask("Delete KV values", hour20), "Deleting KV keys removes live state immediately, so grants stay capped at 1 h and 20 uses."),
  "r2.object_write": {
    ...withCapReason(ask("Put an R2 object, which replaces any object at its key", hour100), "R2 writes overwrite stored objects, so grants stay capped at 1 h and 100 uses (15 min and 25 uses across any bucket in the jurisdiction)."),
    widthCaps: cloudflareAnyResourceWidthCaps["r2.object_write"],
  },
  "r2.object_delete": withCapReason(ask("Delete R2 objects", hour20), "Deleting R2 objects can permanently remove data, so grants stay capped at 1 h and 20 uses."),
  // The requests of an R2 S3 host (§7.8): each approval adds one object or acts on one upload.
  "r2.object_create": ask("Create one R2 object at a key that holds none"),
  "r2.upload_start": ask("Start a multipart upload of one R2 object, which stores nothing until it completes"),
  "r2.upload_part": {
    ...withCapReason(ask("Upload a part of one started R2 upload", hour1k), "Parts store nothing until the upload completes with its own approval, so grants cover one upload, capped at 1 h and 1,000 uses."),
    widthCaps: r2UploadPartWidthCaps,
  },
  "r2.upload_abort": ask("Abort one started R2 upload, which drops its parts"),
  "r2.bucket_write": withCapReason(ask("Create or change an R2 bucket's settings, CORS, lock, notifications or migrations", hour20), "Bucket setting changes affect access and retention across objects, so grants stay capped at 1 h and 20 uses."),
  "r2.bucket_delete": withCapReason(ask("Delete an empty R2 bucket", hour5), "Deleting a bucket removes its namespace and configuration, so grants stay capped at 1 h and 5 uses."),
  "r2.lifecycle_write": withCapReason(ask("Put an R2 bucket's lifecycle rules, which can delete its objects", hour5), "Lifecycle rules can expire objects automatically, so grants stay capped at 1 h and 5 uses."),
  "r2.public_write": loophole(
    ask("Make an R2 bucket public through its r2.dev URL or a custom domain"),
    "Anyone can read the bucket, and those reads never pass scro.",
    "Serve the objects through a Worker that checks each request.",
  ),
  "queue.write": withCapReason(ask("Create, change or delete a queue or its consumers, or send, acknowledge or purge messages", hour100), "Queue writes can drop or trigger processing of messages, so grants stay capped at 1 h and 100 uses."),
  "worker.deploy": withCapReason(loophole(ask("Deploy Worker code: a script, version, deployment, trigger or Workflow", quarter20, ["secretBindings"]), codeRisk, codeNarrower), "Deployed Worker code runs with every bound secret outside scro, so grants stay capped at 15 min and 20 uses."),
  "worker.preview": withCapReason(ask("Upload a wrangler dev --remote preview, which runs with the Worker's bindings", limit(60, 200)), "Remote previews run with Worker bindings for active iteration, capped at 1 h and 200 uses."),
  "worker.settings_write": withCapReason(loophole(
    ask("Change a Worker's settings: bindings, tail consumers, Logpush, schedules, workers.dev", quarter5, ["secretBindings"]),
    codeRisk,
    codeNarrower,
  ), "Changing Worker settings can expose secret bindings or logs, so grants stay capped at 15 min and 5 uses."),
  "secret.write": withCapReason(ask("Put or delete a stored secret: Worker secrets, Secrets Store, AI Search tokens, scanner credentials", hour20), "Secret changes affect live runtime credentials, so grants stay capped at 1 h and 20 uses."),
  "worker.route_write": withCapReason(ask("Send a zone's traffic to a Worker: routes and custom domains", quarter5), "Route changes redirect live domain traffic immediately, so grants stay capped at 15 min and 5 uses."),
  "worker.delete": withCapReason(ask("Delete a Worker that implements no Durable Object", hour5), "Deleting a Worker interrupts every route serving it, so grants stay capped at 1 h and 5 uses."),
  "worker.tail": withCapReason(ask("Open a live log stream of a Worker or Pages deployment, which works without scro", hour20), "Live log streams continue outside scro and may print sensitive data, so grants stay capped at 1 h and 20 uses."),
  "pages.deploy": withCapReason(ask("Deploy, retry or roll back a Pages deployment", quarter5), "Pages deploys publish new live code immediately, so grants stay capped at 15 min and 5 uses."),
  "pages.write": withCapReason(ask("Create or change a Pages project, its environment variables or domains", hour20), "Pages project changes affect builds, domains, and env vars, so grants stay capped at 1 h and 20 uses."),
  "pages.delete": withCapReason(ask("Delete a Pages project or deployment", hour5), "Deleting a Pages project or deployment takes content offline, so grants stay capped at 1 h and 5 uses."),
  "build.trigger": withCapReason(ask("Trigger a Workers Builds or Pages build", hour20), "Triggered builds consume build minutes and may deploy code, so grants stay capped at 1 h and 20 uses."),
  "zone.code_write": withCapReason(loophole(
    ask("Change code or HTML on every page of a zone: Snippets, Zaraz, custom pages", quarter5),
    "The code runs in every visitor's browser or on every request, and can read what they send.",
    "Scope the rule to one zone.",
  ), "Zone code executes on every visitor request, so grants stay capped at 15 min and 5 uses."),
  "dns.record_write": withCapReason(loophole(ask("Create or change DNS records", hour20, ["recordType"]), dnsRisk, dnsNarrower), "DNS writes can redirect domain traffic or mail, so grants stay capped at 1 h and 20 uses."),
  "dns.record_delete": withCapReason(loophole(ask("Delete DNS records", hour20, ["recordType"]), dnsRisk, dnsNarrower), "Deleting DNS records can break routing or verification, so grants stay capped at 1 h and 20 uses."),
  "dns.settings_write": {
    ...withCapReason(ask("Change who answers for a zone: DNSSEC, DNS settings, secondary DNS, nameservers", quarter5), "Zone DNS setting changes alter authority for the whole domain, so grants stay capped at 15 min and 5 uses."),
    widthCaps: cloudflareZoneWideWidthCaps["dns.settings_write"],
  },
  "zone.write": withCapReason(ask("Add a zone, or pause it, change its type or its vanity nameservers", quarter5), "Zone-level changes affect routing or availability, so grants stay capped at 15 min and 5 uses."),
  "zone.settings_write": {
    ...withCapReason(ask("Change a zone's caching, performance or other settings", hour20), "Zone settings affect caching and delivery across the domain, so grants stay capped at 1 h and 20 uses (15 min and 20 uses across any setting of the zone)."),
    widthCaps: cloudflareZoneWideWidthCaps["zone.settings_write"],
  },
  "security.write": {
    ...withCapReason(loophole(
      ask("Change a protection: rulesets, firewall, WAF, rate limits, bots, SSL mode and the other security settings", quarter5),
      "A change can turn a protection off for every visitor.",
      "Scope the rule to one zone.",
    ), "Security setting changes can disable protections for every visitor, so grants stay capped at 15 min and 5 uses."),
    widthCaps: cloudflareZoneWideWidthCaps["security.write"],
  },
  "ssl.write": withCapReason(ask("Change certificates: custom, packs, keyless, custom hostnames, mTLS, Origin CA", hour20), "Certificate changes affect TLS trust and uptime, so grants stay capped at 1 h and 20 uses."),
  "traffic.write": withCapReason(ask("Send a zone's traffic elsewhere: load balancers, Spectrum, page rules, redirects, origin rules", quarter5), "Traffic routing changes redirect live requests immediately, so grants stay capped at 15 min and 5 uses."),
  "email.routing_write": withCapReason(loophole(
    ask("Change a zone's email routing or its destination addresses", quarter5),
    "A forward receives the domain's mail, its password resets among it.",
    "Scope the rule to one zone.",
  ), "Email routing changes can forward sensitive mail outside the domain, so grants stay capped at 15 min and 5 uses."),
  "logs.export_write": withCapReason(loophole(
    ask("Create or change a Logpush job", quarter5),
    "Request logs, with visitor addresses and headers, go to a destination outside Cloudflare.",
    "Scope the rule to one zone.",
  ), "Logpush sends request metadata to an external destination, so grants stay capped at 15 min and 5 uses."),
  "tunnel.write": withCapReason(loophole(
    ask("Create, change or delete a tunnel, its ingress, routes or connectors", quarter5),
    "An ingress rule can expose an internal service on a public hostname.",
    "Scope the rule to one tunnel.",
  ), "Tunnel changes can expose internal services publicly, so grants stay capped at 15 min and 5 uses."),
  "access.app_write": withCapReason(loophole(
    ask("Create or change a self-hosted Access app or its policies", quarter5),
    "A policy decides who reaches a private app; an include of everyone, an email domain or an IP range lets many in.",
    "Scope the rule to one app.",
  ), "Access policy changes control who reaches private apps, so grants stay capped at 15 min and 5 uses."),
  "access.app_delete": loophole(
    deny("Delete an Access app"),
    "The hostname the app protected opens to anyone.",
    "Remove the hostname's DNS record or Worker route first.",
  ),
  "access.revoke": withCapReason(ask("Take access away: revoke Access tokens, users or seats, remove members or roles", hour20), "Revoking access can lock out users or services, so grants stay capped at 1 h and 20 uses."),
  "access.grant": locked("Decide whom the account trusts: identity providers, SCIM, Access groups, CAs, mTLS roots, members, roles, invites, IAM"),
  "zerotrust.write": withCapReason(ask("Change Zero Trust filtering or devices: Gateway, device settings and posture, DLP, CASB, DEX, email security", quarter5), "Zero Trust policy changes affect network filtering and device posture, so grants stay capped at 15 min and 5 uses."),
  "network.write": withCapReason(ask("Change the routing of the person's networks: Magic Transit and WAN, BYOIP, CNI, DNS firewall", quarter5), "Network routing changes affect private connectivity immediately, so grants stay capped at 15 min and 5 uses."),
  "account.write": withCapReason(ask("Change account settings, alerting or audit logs", hour5), "Account setting changes affect alerting and audit visibility, so grants stay capped at 1 h and 5 uses."),
  "credential.mint": locked("Mint or read a credential that works without scro: API and service tokens, OAuth clients, tunnel tokens, signing keys"),
  // The deletes of `credential.mint`, which hand out nothing (C34).
  "credential.revoke": withCapReason(ask("Delete a token, service token, OAuth client, signing key or deploy hook", hour20), "Revoking credentials can break services relying on them, so grants stay capped at 1 h and 20 uses."),
  "app.secret_mint": withCapReason(ask("Mint a secret for one app's end users: Turnstile, Calls, RealtimeKit, Stream playback, MoQ, Workflows", hour20), "Minted app secrets work outside scro, so grants stay capped at 1 h and 20 uses."),
  "store.destroy": locked("Destroy a whole store irreversibly: a zone, KV namespace, account, Vectorize index, AI Search instance, Artifacts repo, Durable Objects"),
  "spend.commit": loophole(
    ask("Commit spend: register, renew or transfer a domain, order certificates, change a zone's plan, turn Argo or Cache Reserve on"),
    "It can start a charge on the account: a domain, a certificate, a zone's plan, Argo or Cache Reserve.",
    "Scope the rule to one zone, which leaves domain registrations out.",
  ),
  "billing.write": deny("Change billing or subscriptions"),
  "user.write": deny("Change the user's own profile"),
  "write.other": withCapReason(ask("Any other operation the OpenAPI names, keyed by its operation id", hour20), "Unclassified operations have unknown impact, so grants stay capped at 1 h and 20 uses."),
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
