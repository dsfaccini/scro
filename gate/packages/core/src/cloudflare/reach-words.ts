/**
 * What a grant or a rule that covers any request of an action lets the agent
 * do, in words that go before its target: `deploy any code to` the Worker api.
 * Each covers the whole action (`actions.ts`), so it never says less than the
 * yes does. A pair adds the words for a
 * yes with no one target. An action with none reads `run any <action> operation on`.
 */
import type { ReachPhrase } from "../sentence"
import type { CloudflareActionName } from "./actions"

export const cloudflareReachWords: Partial<Readonly<Record<CloudflareActionName, ReachPhrase>>> = {
  read: "read any configuration of",
  "ai.invoke": "send any AI or browser request to",
  "cache.purge": "purge any cached file or tag of",
  "cache.purge_broad": "purge any or all of the cache of",
  "analytics.query": "query any analytics of",
  "secret.read": "read any configuration that holds a secret of",
  "data.read": "read any stored data or log of",
  "d1.query": ["run any SQL, reads and writes, on", "run any SQL, reads and writes, on any D1 database"],
  "d1.write": ["create, change, import into or restore", "create, change, import into or restore any D1 database"],
  "d1.delete": ["delete", "delete any D1 database"],
  "kv.write": ["write any value to, create or rename", "write any KV value, or create or rename any namespace,"],
  "kv.delete": ["delete any value from", "delete any KV value"],
  "r2.object_write": ["put or replace any object in", "put or replace any R2 object"],
  "r2.object_delete": ["delete any object from", "delete any R2 object"],
  "r2.bucket_write": ["create or change any setting of", "create or change any R2 bucket's settings"],
  "r2.bucket_delete": ["delete", "delete any empty R2 bucket"],
  "r2.lifecycle_write": ["change any lifecycle rule, which can delete objects, of", "change any R2 lifecycle rule, which can delete objects,"],
  "queue.write": ["send, purge, change or delete anything in", "send, purge, change or delete anything in any queue"],
  "worker.deploy": ["deploy any code to", "deploy any code to any Worker"],
  "worker.preview": ["upload any preview, which runs with its bindings, of", "upload any preview, which runs with its bindings, of any Worker"],
  "worker.settings_write": ["change any setting or binding of", "change any setting or binding of any Worker"],
  "secret.write": "put or delete any secret of",
  "worker.route_write": ["send any traffic to", "send any traffic to any Worker"],
  "worker.delete": ["delete", "delete any Worker with no Durable Object"],
  "worker.tail": ["open or close any live log stream of", "open or close any live log stream"],
  "pages.deploy": ["deploy, retry or roll back anything on", "deploy, retry or roll back any Pages project"],
  "pages.write": ["create or change any setting, variable or domain of", "create or change any Pages project, its variables or domains"],
  "pages.delete": ["delete, or delete any deployment of,", "delete any Pages project or deployment"],
  "build.trigger": "trigger any build of",
  "zone.code_write": "change any code or HTML on every page of",
  "dns.record_write": ["create or change any DNS record at", "create or change any DNS record"],
  "dns.record_delete": ["delete any DNS record at", "delete any DNS record"],
  "dns.settings_write": "change any DNS setting, nameservers included, of",
  "zone.write": "add, pause or change the plan or nameservers of",
  "zone.settings_write": ["change", "change any zone setting"],
  "security.write": ["change", "change any protection"],
  "ssl.write": "change any certificate of",
  "traffic.write": "send any traffic elsewhere from",
  "email.routing_write": "change any email routing of",
  "logs.export_write": "create or change any log export of",
  "tunnel.write": ["create, change or delete", "create, change or delete any tunnel"],
  "access.app_write": "create or change any Access app or policy of",
  "access.revoke": "take away any access to",
  "zerotrust.write": "change any Zero Trust setting of",
  "network.write": "change any network routing of",
  "account.write": "change any account setting of",
  "credential.revoke": "delete any credential of",
  "app.secret_mint": "mint any end-user secret for",
  "assets.upload": "start any asset upload for",
  "access.app_delete": ["delete", "delete any Access app"],
  "billing.write": "change any billing or subscription of",
}

/** The kinds of resource a target names, in words. */
export const cloudflareTargetNames: Readonly<Record<string, string>> = {
  record: "the name",
  setting: "the setting",
  app: "the Access app",
  bucket: "the R2 bucket",
  d1: "the D1 database",
  kv: "the KV namespace",
  project: "the Pages project",
  queue: "the queue",
  tunnel: "the tunnel",
  worker: "the Worker",
}
