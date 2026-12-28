/**
 * What a grant or a rule that covers any request of an action lets the agent
 * do, in words that go before its target: `deploy any code to` the Worker api.
 * Write each from every operation the action takes, deletes included, and not from
 * the action's description: the words must never say less than the yes allows.
 * A pair adds the words for a yes with no one target. An action with none reads `run any <action> operation on`.
 */
import { severalValues } from "../observed"
import type { ReachPhrase } from "../sentence"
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

/** Several Workers as a target, in words: `the Workers api and web`. */
export const severalWorkersTarget = (workers: ReadonlyArray<string>): string => `the Workers ${severalValues(workers.map((w) => w.replace(/^worker\//, "")))}`

/** The kinds of resource a target names, in words. */
export const cloudflareTargetNames: Readonly<Record<string, string>> = {
  record: "the name",
  registry: "the container registry",
  setting: "the setting",
  app: "the Access app",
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
 * no word about a Worker's code or secrets would say so.
 */
export const cloudflareReachPhrase = (action: CloudflareActionName, resource: string | undefined): ReachPhrase | undefined =>
  action === "worker.deploy" && resource?.startsWith("registry/") === true
    ? "get push and pull credentials for"
    : action === "secret.write" && resource?.startsWith("store/") === true
      ? "put or delete any secret of, or delete,"
      : cloudflareReachWords[action]
