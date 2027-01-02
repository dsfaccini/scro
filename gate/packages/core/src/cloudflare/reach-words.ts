/**
 * What a grant or a rule that covers any request of an action lets the agent
 * do, in words that go before its target: `deploy any code to` the Worker api.
 * Write each from every operation the action takes, deletes included, and not from
 * the action's description: the words must never say less than the yes allows.
 * A pair adds the words for a yes with no one target. An action with none reads `run any <action> operation on`.
 */
import { severalValues } from "../observed"
import type { ReachChip, ReachPhrase } from "../sentence"
import type { CloudflareActionName } from "./actions"

export const cloudflareReachWords: Partial<Readonly<Record<CloudflareActionName, ReachPhrase>>> = {
  read: "read any configuration of",
  "ai.invoke": "send any AI or browser request to",
  "cache.purge": "purge any cached file or tag of",
  "cache.purge_broad": "purge any or all of the cache of",
  "analytics.query": "query any analytics of",
  "secret.read": "read any configuration that holds a secret of",
  "data.read": "read or pull any stored data, message or log, or ask any AI search, of",
  "d1.query": ["run any SQL (reads and writes) on", "run any SQL (reads and writes) on any D1 database"],
  "d1.write": ["change, import into, restore or undelete", "create, change, import into or restore any D1 database"],
  "d1.delete": ["delete", "delete any D1 database"],
  "kv.write": ["write any value to or rename", "write any KV value, or create or rename any namespace,"],
  "kv.delete": ["delete any value from", "delete any KV value"],
  "r2.object_write": ["put or replace any object in", "put or replace any R2 object"],
  "r2.object_delete": ["delete any object from", "delete any R2 object"],
  "r2.object_create": "create any one object in",
  "r2.upload_start": "start any upload to",
  "r2.upload_part": "upload any part to",
  "r2.upload_abort": "abort any upload to",
  "r2.bucket_write": ["create, start any storage job on, or change or remove any setting, lock or migration of,", "create any R2 bucket, start any storage job, or change or remove any bucket's settings, locks and migrations,"],
  "r2.bucket_delete": ["delete", "delete any empty R2 bucket"],
  "r2.lifecycle_write": ["change any lifecycle rule (which can delete objects) of", "change any R2 lifecycle rule (which can delete objects)"],
  "queue.write": ["change or delete, change any consumer of, or send, acknowledge or purge any message of,", "create, change or delete any queue or consumer, or send, acknowledge or purge any message,"],
  "worker.deploy": ["deploy any code, change any setting or trigger, or delete any version, deployment or preview of", "deploy or delete any code, or change any setting or trigger, of any Worker, Workflow or container, or get container registry credentials,"],
  "worker.preview": ["upload any preview (which runs with its bindings) of", "upload any preview (which runs with its bindings) of any Worker"],
  "worker.settings_write": ["change any setting or binding of", "change any setting or binding of any Worker"],
  "secret.write": ["put or delete any secret of", "put or delete any secret, or delete any secrets store,"],
  "worker.route_write": ["make any change to the routes and domains of", "make any change to the routes and domains of any Worker"],
  "worker.delete": ["delete", "delete any Worker with no Durable Object"],
  "worker.tail": ["open or close any live log stream of", "open or close any live log stream"],
  "pages.deploy": ["deploy, retry or roll back anything on", "deploy, retry or roll back any Pages project"],
  "pages.write": ["make any change to the settings, variables, domains, build cache and code source of", "create or make any change to any Pages project, its variables, domains, build cache or code source"],
  "pages.delete": ["delete, or delete any deployment of,", "delete any Pages project or deployment"],
  "build.trigger": "trigger any build (which may deploy) of",
  "zone.code_write": "change any code or HTML on every page, or mint any preview token, of",
  "dns.record_write": ["create or change any DNS record at", "create or change any DNS record"],
  "dns.record_delete": ["delete any DNS record at", "delete any DNS record"],
  "dns.settings_write": "change or delete any DNS setting (nameservers included) of",
  "zone.write": "add, pause, hold, release, or change the type or nameservers of",
  "zone.settings_write": ["change", "change any zone setting"],
  "security.write": ["create, change or delete", "create, change or delete any protection, ruleset, firewall rule or Smart Shield health check, or change or clear any Smart Shield cache"],
  "ssl.write": "create, change or delete any certificate, custom hostname or TLS setting of",
  "traffic.write": "create, change or delete any redirect, load balancer, IP list or other traffic rule of",
  "email.routing_write": "change or delete any email routing of",
  "logs.export_write": "create, change or delete any log export of",
  "tunnel.write": ["make any change to, or delete,", "create, change or delete any tunnel, private route, virtual network or subnet"],
  "access.app_write": ["make any change to the settings and policies of", "create or change any Access app, or create, change or delete any Access policy, portal, MCP server, bookmark, tag or custom page"],
  "access.revoke": "take away any access, or delete any user, MFA device or passkey, of",
  "zerotrust.write": ["change or delete any Zero Trust setting or device, move, release or preview any email, export or fix any finding, or run any device command, of", "change or delete any Zero Trust setting or device, move, release or preview any email, export or fix any security finding, or run any device command,"],
  "network.write": "create, change, delete or restart any route, tunnel, IP prefix, interconnect, connector, site, target, protection, monitoring rule, DNS firewall or capture of",
  "account.write": ["change any setting, or create, change or delete any alert, of", "create any account, change any account setting, or create, change or delete any alert,"],
  "credential.revoke": "delete any credential of",
  "app.secret_mint": ["mint or rotate any end-user secret for, or create, change, start or delete any widget, call app, live stream, relay, participant or webhook of,", "mint or rotate any end-user secret, or create, change, start or delete any Turnstile widget, call app, live stream, relay, meeting participant or stream webhook,"],
  "assets.upload": "start any asset upload and get its token for",
  "access.app_delete": ["delete", "delete any Access app"],
  "spend.commit": ["buy, transfer or change the registration of, order any certificate for, change the plan of, or turn Argo or Cache Reserve on or off for,", "buy, transfer or change any domain registration, order any certificate, change any zone's plan, or turn Argo or Cache Reserve on or off,"],
  "billing.write": "start, change, cancel, delete, pay or top up any billing or subscription of",
}

/** Short inline chips (`<= 3` words, `<= 36` chars) with full `scopeDetail` subtitles and `joins` for wide Cloudflare reach phrases. */
export const cloudflareReachChips: Partial<Readonly<Record<CloudflareActionName, ReachChip>>> = {
  "ai.invoke": {
    chip: "run AI",
    joins: " on",
    scopeDetail: "Covers sending any AI or browser request.",
  },
  "cache.purge": {
    chip: "purge cache",
    joins: " of",
    scopeDetail: "Covers purging any cached file or tag.",
  },
  "cache.purge_broad": {
    chip: "purge all cache",
    joins: " of",
    scopeDetail: "Covers purging any or all of the cache.",
  },
  "secret.read": {
    chip: "read secrets",
    joins: " of",
    scopeDetail: "Covers reading any configuration that holds a secret.",
  },
  "data.read": {
    chip: "read data",
    joins: " of",
    scopeDetail: "Covers reading or pulling any stored data, message or log, or asking any AI search.",
  },
  "d1.query": {
    chip: "query",
    joins: "",
    scopeDetail: "Covers running any SQL (reads and writes) on the database.",
    anywhere: {
      chip: "query D1",
      joins: "",
      scopeDetail: "Covers running any SQL (reads and writes) on any D1 database.",
    },
  },
  "d1.write": {
    chip: "manage",
    joins: "",
    scopeDetail: "Covers changing, importing into, restoring or undeleting the D1 database.",
    anywhere: {
      chip: "manage D1",
      joins: "",
      scopeDetail: "Covers creating, changing, importing into or restoring any D1 database.",
    },
  },
  "d1.delete": {
    chip: "delete",
    joins: "",
    anywhere: {
      chip: "delete D1",
      joins: "",
      scopeDetail: "Covers deleting any D1 database.",
    },
  },
  "kv.write": {
    chip: "write or rename",
    joins: "",
    scopeDetail: "Covers writing any value to or renaming the KV namespace.",
    anywhere: {
      chip: "manage KV",
      joins: "",
      scopeDetail: "Covers writing any KV value, or creating or renaming any namespace.",
    },
  },
  "kv.delete": {
    chip: "delete values",
    joins: " from",
    scopeDetail: "Covers deleting any value from the KV namespace.",
    anywhere: {
      chip: "delete KV values",
      joins: "",
      scopeDetail: "Covers deleting any KV value.",
    },
  },
  "r2.object_write": {
    chip: "write objects",
    joins: " in",
    scopeDetail: "Covers putting or replacing any object in the bucket.",
    anywhere: {
      chip: "write R2 objects",
      joins: "",
      scopeDetail: "Covers putting or replacing any R2 object.",
    },
  },
  "r2.object_delete": {
    chip: "delete objects",
    joins: " from",
    scopeDetail: "Covers deleting any object from the bucket.",
    anywhere: {
      chip: "delete R2 objects",
      joins: "",
      scopeDetail: "Covers deleting any R2 object.",
    },
  },
  "r2.object_create": { chip: "create objects", joins: " in", scopeDetail: "Covers creating any object at a key that holds none." },
  "r2.upload_start": { chip: "start uploads", joins: " to", scopeDetail: "Covers starting any multipart upload." },
  "r2.upload_part": { chip: "upload parts", joins: " to", scopeDetail: "Covers every part of this one upload, whatever its bytes." },
  "r2.upload_abort": { chip: "abort uploads", joins: " to", scopeDetail: "Covers aborting any started upload." },
  "r2.bucket_write": {
    chip: "manage",
    joins: "",
    scopeDetail: "Covers creating, starting any storage job on, or changing or removing any setting, lock or migration.",
    anywhere: {
      chip: "manage R2 buckets",
      joins: "",
      scopeDetail: "Covers creating any R2 bucket, starting any storage job, or changing or removing any bucket's settings, locks and migrations.",
    },
  },
  "r2.bucket_delete": {
    chip: "delete",
    joins: "",
    anywhere: {
      chip: "delete R2 buckets",
      joins: "",
      scopeDetail: "Covers deleting any empty R2 bucket.",
    },
  },
  "r2.lifecycle_write": {
    chip: "change lifecycle",
    joins: " of",
    scopeDetail: "Covers changing any lifecycle rule (which can delete objects).",
    anywhere: {
      chip: "change R2 lifecycle",
      joins: "",
      scopeDetail: "Covers changing any R2 lifecycle rule (which can delete objects).",
    },
  },
  "queue.write": {
    chip: "manage",
    joins: "",
    scopeDetail: "Covers changing or deleting, changing any consumer, or sending, acknowledging or purging any message.",
    anywhere: {
      chip: "manage queues",
      joins: "",
      scopeDetail: "Covers creating, changing or deleting any queue or consumer, or sending, acknowledging or purging any message.",
    },
  },
  "worker.deploy": {
    chip: "deploy and manage",
    joins: "",
    scopeDetail: "Covers code, settings, triggers, and deleting versions, deployments and previews.",
    anywhere: {
      chip: "deploy and manage",
      joins: "",
      scopeDetail: "Covers deploying or deleting any code, or changing any setting or trigger, of any Worker, Workflow or container, or getting container registry credentials.",
    },
  },
  "worker.preview": {
    chip: "upload preview",
    joins: " of",
    scopeDetail: "Covers uploading any preview (which runs with the Worker's bindings).",
    anywhere: {
      chip: "upload previews",
      joins: "",
      scopeDetail: "Covers uploading any preview (which runs with its bindings) of any Worker.",
    },
  },
  "worker.settings_write": {
    chip: "change settings",
    joins: " of",
    scopeDetail: "Covers changing any setting or binding.",
    anywhere: {
      chip: "change Worker settings",
      joins: "",
      scopeDetail: "Covers changing any setting or binding of any Worker.",
    },
  },
  "secret.write": {
    chip: "manage secrets",
    joins: " of",
    scopeDetail: "Covers putting or deleting any secret.",
    anywhere: {
      chip: "manage secrets",
      joins: "",
      scopeDetail: "Covers putting or deleting any secret, or deleting any secrets store.",
    },
  },
  "worker.route_write": {
    chip: "manage routes",
    joins: " of",
    scopeDetail: "Covers making any change to routes and domains.",
    anywhere: {
      chip: "manage Worker routes",
      joins: "",
      scopeDetail: "Covers making any change to the routes and domains of any Worker.",
    },
  },
  "worker.delete": {
    chip: "delete",
    joins: "",
    anywhere: {
      chip: "delete Workers",
      joins: "",
      scopeDetail: "Covers deleting any Worker with no Durable Object.",
    },
  },
  "worker.tail": {
    chip: "tail logs",
    joins: " of",
    scopeDetail: "Covers opening or closing any live log stream.",
    anywhere: {
      chip: "tail logs",
      joins: "",
      scopeDetail: "Covers opening or closing any live log stream.",
    },
  },
  "pages.deploy": {
    chip: "deploy",
    joins: "",
    scopeDetail: "Covers deploying, retrying or rolling back anything on the Pages project.",
    anywhere: {
      chip: "deploy Pages",
      joins: "",
      scopeDetail: "Covers deploying, retrying or rolling back any Pages project.",
    },
  },
  "pages.write": {
    chip: "manage",
    joins: "",
    scopeDetail: "Covers changing settings, variables, domains, build cache and code source.",
    anywhere: {
      chip: "manage Pages",
      joins: "",
      scopeDetail: "Covers creating or making any change to any Pages project, its variables, domains, build cache or code source.",
    },
  },
  "pages.delete": {
    chip: "delete",
    joins: "",
    scopeDetail: "Covers deleting the Pages project or any of its deployments.",
    anywhere: {
      chip: "delete Pages",
      joins: "",
      scopeDetail: "Covers deleting any Pages project or deployment.",
    },
  },
  "build.trigger": {
    chip: "trigger build",
    joins: " of",
    scopeDetail: "Covers triggering any build (which may deploy).",
  },
  "zone.code_write": {
    chip: "change zone code",
    joins: " of",
    scopeDetail: "Covers changing any code or HTML on every page, or minting any preview token.",
  },
  "dns.record_write": {
    chip: "write DNS",
    joins: " at",
    scopeDetail: "Covers creating or changing any DNS record.",
    anywhere: {
      chip: "write DNS",
      joins: "",
      scopeDetail: "Covers creating or changing any DNS record.",
    },
  },
  "dns.record_delete": {
    chip: "delete DNS",
    joins: " at",
    scopeDetail: "Covers deleting any DNS record.",
    anywhere: {
      chip: "delete DNS",
      joins: "",
      scopeDetail: "Covers deleting any DNS record.",
    },
  },
  "dns.settings_write": {
    chip: "change DNS settings",
    joins: " of",
    scopeDetail: "Covers changing or deleting any DNS setting (nameservers included).",
  },
  "zone.write": {
    chip: "manage",
    joins: "",
    scopeDetail: "Covers adding, pausing, holding, releasing, or changing the type or nameservers.",
  },
  "zone.settings_write": {
    chip: "change",
    joins: "",
    anywhere: {
      chip: "change zone settings",
      joins: "",
      scopeDetail: "Covers changing any zone setting.",
    },
  },
  "security.write": {
    chip: "manage security",
    joins: " on",
    scopeDetail: "Covers creating, changing or deleting protections, rulesets, firewall rules or Smart Shield health checks.",
    anywhere: {
      chip: "manage security",
      joins: "",
      scopeDetail: "Covers creating, changing or deleting any protection, ruleset, firewall rule or Smart Shield health check, or changing or clearing any Smart Shield cache.",
    },
  },
  "ssl.write": {
    chip: "manage TLS",
    joins: " of",
    scopeDetail: "Covers creating, changing or deleting any certificate, custom hostname or TLS setting.",
  },
  "traffic.write": {
    chip: "manage traffic",
    joins: " of",
    scopeDetail: "Covers creating, changing or deleting any redirect, load balancer, IP list or other traffic rule.",
  },
  "email.routing_write": {
    chip: "manage email routing",
    joins: " of",
    scopeDetail: "Covers changing or deleting any email routing rule.",
  },
  "logs.export_write": {
    chip: "manage log exports",
    joins: " of",
    scopeDetail: "Covers creating, changing or deleting any log export.",
  },
  "tunnel.write": {
    chip: "manage",
    joins: "",
    scopeDetail: "Covers making any change to, or deleting, the tunnel.",
    anywhere: {
      chip: "manage tunnels",
      joins: "",
      scopeDetail: "Covers creating, changing or deleting any tunnel, private route, virtual network or subnet.",
    },
  },
  "access.app_write": {
    chip: "manage",
    joins: "",
    scopeDetail: "Covers making any change to the settings and policies of the Access app.",
    anywhere: {
      chip: "manage Access",
      joins: "",
      scopeDetail: "Covers creating or changing any Access app, or creating, changing or deleting any Access policy, portal, MCP server, bookmark, tag or custom page.",
    },
  },
  "access.revoke": {
    chip: "revoke access",
    joins: " of",
    scopeDetail: "Covers taking away any access, or deleting any user, MFA device or passkey.",
  },
  "zerotrust.write": {
    chip: "manage Zero Trust",
    joins: " in",
    scopeDetail: "Covers changing or deleting any Zero Trust setting or device, moving, releasing or previewing any email, exporting or fixing any finding, or running any device command.",
    anywhere: {
      chip: "manage Zero Trust",
      joins: "",
      scopeDetail: "Covers changing or deleting any Zero Trust setting or device, moving, releasing or previewing any email, exporting or fixing any security finding, or running any device command.",
    },
  },
  "network.write": {
    chip: "manage network",
    joins: " of",
    scopeDetail: "Covers creating, changing, deleting or restarting any route, tunnel, IP prefix, interconnect, connector, site, target, protection, monitoring rule, DNS firewall or capture.",
  },
  "account.write": {
    chip: "manage",
    joins: "",
    scopeDetail: "Covers changing any setting, or creating, changing or deleting any alert.",
    anywhere: {
      chip: "manage accounts",
      joins: "",
      scopeDetail: "Covers creating any account, changing any account setting, or creating, changing or deleting any alert.",
    },
  },
  "app.secret_mint": {
    chip: "mint app secrets",
    joins: " for",
    scopeDetail: "Covers minting or rotating any end-user secret, or creating, changing, starting or deleting any widget, call app, live stream, relay, participant or webhook.",
    anywhere: {
      chip: "mint app secrets",
      joins: "",
      scopeDetail: "Covers minting or rotating any end-user secret, or creating, changing, starting or deleting any Turnstile widget, call app, live stream, relay, meeting participant or stream webhook.",
    },
  },
  "assets.upload": {
    chip: "upload assets",
    joins: " for",
    scopeDetail: "Covers starting any asset upload and getting its token.",
  },
  "access.app_delete": {
    chip: "delete",
    joins: "",
    anywhere: {
      chip: "delete Access apps",
      joins: "",
      scopeDetail: "Covers deleting any Access app.",
    },
  },
  "spend.commit": {
    chip: "commit spend",
    joins: " for",
    scopeDetail: "Covers buying, transferring or changing domain registration, ordering certificates, changing plan, or toggling Argo or Cache Reserve.",
    anywhere: {
      chip: "commit spend",
      joins: "",
      scopeDetail: "Covers buying, transferring or changing any domain registration, ordering any certificate, changing any zone's plan, or turning Argo or Cache Reserve on or off.",
    },
  },
  "billing.write": {
    chip: "manage billing",
    joins: " of",
    scopeDetail: "Covers starting, changing, canceling, deleting, paying or topping up any billing or subscription.",
  },
}

/** Several Workers as a target, in words: `the Workers api and web`. */
export const severalWorkersTarget = (workers: ReadonlyArray<string>): string => `the Workers ${severalValues(workers.map((w) => w.replace(/^worker\//, "")))}`

/** The kinds of resource a target names, in words. */
export const cloudflareTargetNames: Readonly<Record<string, string>> = {
  record: "the name",
  registry: "the container registry",
  setting: "the setting",
  app: "the Access app",
  access: "the Access app named",
  "access-policy": "the Access policy",
  "access-bookmark": "the Access bookmark",
  "access-tag": "the Access tag",
  "access-page": "the Access custom page",
  "service-token": "the service token",
  bucket: "the R2 bucket",
  d1: "the D1 database",
  kv: "the KV namespace",
  project: "the Pages project",
  queue: "the queue",
  tunnel: "the tunnel",
  worker: "the Worker",
  route: "the Worker route",
  domain: "the Worker domain",
  "ruleset-phase": "the ruleset phase",
  "ruleset-rule": "the ruleset rule",
  "ruleset-version": "the ruleset version",
  ruleset: "the ruleset",
  snippet: "the snippet",
  logpush: "the Logpush job",
  "logpush-transformer": "the Logpush transformer",
  "logpush-dataset": "the Logpush dataset",
  "custom-hostname": "the custom hostname",
  "gateway-rule": "the Gateway rule",
  "gateway-list": "the Gateway list",
  "gateway-location": "the Gateway location",
  "firewall-rule": "the firewall rule",
  "waf-override": "the WAF override",
  "waf-group": "the WAF group",
  "waf-rule": "the WAF rule",
  "waf-package": "the WAF package",
  "rate-limit": "the rate limit",
  pagerule: "the page rule",
  "lb-pool": "the load balancer pool",
  "lb-monitor": "the load balancer monitor",
  "lb-monitor-group": "the load balancer monitor group",
  "load-balancer": "the load balancer",
  "waiting-room": "the waiting room",
  list: "the list",
  "spectrum-app": "the Spectrum app",
  "email-rule": "the email routing rule",
  "email-address": "the email routing address",
  "custom-page-asset": "the custom page asset",
  "custom-page": "the custom page",
  certificate: "the certificate",
  token: "the token",
  widget: "the Turnstile widget",
  "build-trigger": "the build trigger",
  workflow: "the Workflow",
  vectorize: "the Vectorize index",
}

/**
 * The words of `action` on `resource`. The deploy action also hands out a
 * container registry's credentials, and a secrets store can itself be deleted:
 * no word about a Worker's code or secrets would say so. An Access app named
 * by its name is one a request creates: an update names it by its id.
 */
export const cloudflareReachPhrase = (action: CloudflareActionName, resource: string | undefined): ReachPhrase | undefined =>
  action === "worker.deploy" && resource?.startsWith("registry/") === true
    ? "get push and pull credentials for"
    : action === "secret.write" && resource?.startsWith("store/") === true
      ? "put or delete any secret of, or delete,"
      : action === "access.app_write" && resource?.startsWith("access/") === true
        ? "create"
        : cloudflareReachWords[action]

/**
 * The short inline chip and scope subtitle for `action` on `resource`,
 * mirroring `cloudflareReachPhrase`: container registry credentials and
 * secrets store deletion say so directly.
 */
export const cloudflareReachChip = (action: CloudflareActionName, resource: string | undefined): ReachChip | undefined =>
  action === "worker.deploy" && resource?.startsWith("registry/") === true
    ? {
        chip: "get credentials",
        joins: " for",
        scopeDetail: "Covers getting push and pull credentials for the container registry.",
      }
    : action === "secret.write" && resource?.startsWith("store/") === true
      ? {
          chip: "manage secrets store",
          joins: "",
          scopeDetail: "Covers putting or deleting any secret of, or deleting, the secrets store.",
        }
      : action === "access.app_write" && resource?.startsWith("access/") === true
        ? { chip: "create", joins: "", scopeDetail: "Covers creating Access apps with this name, on any domain, and no later change to them." }
        : cloudflareReachChips[action]

/** The words of a grant at a zone width, before `zoneWidthTarget`. */
export const cloudflareZoneReachPhrase = (action: CloudflareActionName, wildcard: string | undefined): ReachPhrase =>
  action === "dns.record_write"
    ? "create or change"
    : action === "dns.record_delete"
      ? "delete"
      : action === "dns.settings_write"
        ? "create, change or delete"
        : action === "zone.settings_write" || wildcard === "setting/*"
          ? "change"
          : "create, change or delete"

/** The short chip and scope subtitle paired with `cloudflareZoneReachPhrase`. */
export const cloudflareZoneReachChip = (action: CloudflareActionName, wildcard: string | undefined): ReachChip =>
  action === "dns.record_write"
    ? { chip: "write", joins: "", scopeDetail: "Covers creating or changing DNS records, but not renaming one or changing its type." }
    : action === "dns.record_delete"
      ? { chip: "delete", joins: "" }
      : action === "dns.settings_write"
        ? { chip: "change", joins: "", scopeDetail: "Covers creating, changing or deleting DNSSEC, DNS settings, secondary DNS and the zone's nameservers." }
        : action === "zone.settings_write"
          ? { chip: "change", joins: "", scopeDetail: "Covers caching, performance and the zone's other settings that are not security settings." }
          : wildcard === "*"
            ? { chip: "manage", joins: "", scopeDetail: "Covers SSL mode, minimum TLS version, security level and the zone's other protection settings, and creating, changing or deleting any ruleset, phase or rule." }
            : wildcard === "setting/*"
              ? { chip: "change", joins: "", scopeDetail: "Covers SSL mode, minimum TLS version, security level and the zone's other protection settings." }
              : { chip: "manage", joins: "", scopeDetail: "Covers creating, changing or deleting any ruleset, phase or rule." }
