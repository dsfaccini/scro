/**
 * Cloudflare requests as `cf`, Wrangler or the API docs send them, for the
 * classifier's and the policy's tests: one real request per action of the
 * table, and the helpers that build authorize calls from them.
 */
import { Effect } from "effect"
import { Base64Url } from "effect/encoding"
import type { AuthorizeRequest } from "../authorize-request"
import { utf8 } from "../digest"
import type { CloudflareActionName } from "./actions"
import { type CloudflareLookupAnswer, CloudflareLookupFailed, CloudflareResolver, makeCloudflareZoneCache } from "./lookup"

export const api = "https://api.cloudflare.com/client/v4"
export const account = "023e105f4ecef8ad9ca31a8372d0c353"
export const zone = "3f2a1b0c9d8e7f6a5b4c3d2e1f0a9b8c"
export const A = `${api}/accounts/${account}`
export const Z = `${api}/zones/${zone}`
/** The account's R2 S3 host, an upload's id there and a body's digest (§7.8). */
export const R2 = `https://${account}.r2.cloudflarestorage.com`
export const uploadId = "AKLmxOUhPyz0123456789_-example.upload~id"
export const digest = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"

export interface Sent {
  readonly method: string
  readonly url: string
  /** An object is sent as JSON with `Content-Type: application/json`. */
  readonly body?: string | object
  readonly headers?: Readonly<Record<string, string>>
  readonly truncated?: boolean
  /** A stream route's call, which carries no body. */
  readonly streamed?: boolean
}

export const call = (sent: Sent) => {
  const text = sent.body === undefined ? "" : typeof sent.body === "string" ? sent.body : JSON.stringify(sent.body)
  const json = sent.body !== undefined && typeof sent.body !== "string" ? { "content-type": "application/json" } : {}
  return {
    method: sent.method,
    url: sent.url,
    headers: { ...json, ...sent.headers },
    body_b64: Base64Url.encode(utf8(text)),
    body_truncated: sent.streamed ?? sent.truncated ?? false,
    ...(sent.streamed === true ? { body_streamed: true } : {}),
  }
}

/** A multipart form as undici writes it: each part's name, optional filename and type, and content. */
export const boundary = "----formdata-undici-0485731269"
export const form = (parts: ReadonlyArray<{ readonly name: string; readonly filename?: string; readonly type?: string; readonly content: string }>): string =>
  [
    ...parts.map(
      (p) =>
        `--${boundary}\r\nContent-Disposition: form-data; name="${p.name}"${p.filename === undefined ? "" : `; filename="${p.filename}"`}\r\n${p.type === undefined ? "" : `Content-Type: ${p.type}\r\n`}\r\n${p.content}\r\n`,
    ),
    `--${boundary}--\r\n`,
  ].join("")
export const formHeaders = { "content-type": `multipart/form-data; boundary=${boundary}` }
export const module = { name: "index.js", filename: "index.js", type: "application/javascript+module", content: "export default { fetch() { return new Response('ok') } }" }
export const metadata = (value: object) => ({ name: "metadata", content: JSON.stringify(value) })

/** One real request per action of the table, as `cf`, Wrangler or the API docs send it. */
export const realRequests: ReadonlyArray<readonly [CloudflareActionName, Sent]> = [
  ["read", { method: "GET", url: `${Z}/dns_records?type=A&type=AAAA&per_page=100&page=1` }],
  ["ai.invoke", { method: "POST", url: `${A}/ai/run/@cf/meta/llama-3.1-8b-instruct`, body: { prompt: "Where did the phrase Hello World come from" } }],
  ["assets.upload", { method: "POST", url: `${A}/workers/scripts/api/assets-upload-session`, body: { manifest: { "/index.html": { hash: "a".repeat(32), size: 12 } } } }],
  ["cache.purge", { method: "POST", url: `${Z}/purge_cache`, body: { files: ["https://example.com/app.js"] } }],
  ["cache.purge_broad", { method: "POST", url: `${Z}/purge_cache`, body: { purge_everything: true } }],
  ["analytics.query", { method: "POST", url: `${api}/graphql`, body: { query: "query ($zoneTag: string) { viewer { zones(filter: {zoneTag: $zoneTag}) { httpRequests1dGroups(limit: 7) { sum { requests } } } } }", variables: { zoneTag: zone } } }],
  ["secret.read", { method: "GET", url: `${A}/challenges/widgets/0x4AAF00AAAABn0R22HWm-YUc` }],
  ["data.read", { method: "GET", url: `${A}/storage/kv/namespaces/0f2ac74b498b48028cb68387c421e279/values/config%2Fprod` }],
  ["d1.query", { method: "POST", url: `${A}/d1/database/xxxx-db/query`, body: { sql: "SELECT * FROM users LIMIT 10" } }],
  ["d1.write", { method: "POST", url: `${A}/d1/database`, body: { name: "app-db" } }],
  ["d1.delete", { method: "DELETE", url: `${A}/d1/database/xxxx-db` }],
  ["kv.write", { method: "PUT", url: `${A}/storage/kv/namespaces/0f2ac74b498b48028cb68387c421e279/values/greeting`, body: "hello", headers: { "content-type": "application/octet-stream" } }],
  ["kv.delete", { method: "DELETE", url: `${A}/storage/kv/namespaces/0f2ac74b498b48028cb68387c421e279/values/greeting` }],
  ["r2.object_write", { method: "PUT", url: `${A}/r2/buckets/assets/objects/img/logo.png`, body: "\u0089PNG", headers: { "content-type": "image/png", "cf-r2-jurisdiction": "eu", "cf-r2-data-catalog-check": "true" } }],
  ["r2.object_delete", { method: "DELETE", url: `${A}/r2/buckets/assets/objects/img/logo.png`, headers: { "cf-r2-data-catalog-check": "true" } }],
  ["r2.object_create", { method: "POST", url: `${R2}/assets/big/image.iso?uploadId=${uploadId}`, body: "<CompleteMultipartUpload><Part><ETag>e1</ETag><PartNumber>1</PartNumber></Part></CompleteMultipartUpload>", headers: { "if-none-match": "*" } }],
  ["r2.upload_start", { method: "POST", url: `${R2}/assets/big/image.iso?uploads`, headers: { "content-type": "application/octet-stream", "x-amz-meta-origin": "ci" } }],
  ["r2.upload_part", { method: "PUT", url: `${R2}/assets/big/image.iso?partNumber=2&uploadId=${uploadId}`, streamed: true, headers: { "x-amz-content-sha256": digest } }],
  ["r2.upload_abort", { method: "DELETE", url: `${R2}/assets/big/image.iso?uploadId=${uploadId}` }],
  ["r2.bucket_write", { method: "POST", url: `${A}/r2/buckets`, body: { name: "assets", locationHint: "weur" }, headers: { "cf-r2-jurisdiction": "eu" } }],
  ["r2.bucket_delete", { method: "DELETE", url: `${A}/r2/buckets/assets`, headers: { "cf-r2-jurisdiction": "eu" } }],
  ["r2.lifecycle_write", { method: "PUT", url: `${A}/r2/buckets/assets/lifecycle`, body: { rules: [{ id: "expire-tmp", enabled: true, conditions: { prefix: "tmp/" }, deleteObjectsTransition: { condition: { type: "Age", maxAge: 86400 } } }] } }],
  ["r2.public_write", { method: "PUT", url: `${A}/r2/buckets/assets/domains/managed`, body: { enabled: true } }],
  ["queue.write", { method: "POST", url: `${A}/queues/q1/messages`, body: { body: { job: 1 } } }],
  ["worker.deploy", { method: "PUT", url: `${A}/workers/scripts/api`, body: form([metadata({ main_module: "index.js", compatibility_date: "2026-11-01", bindings: [] }), module]), headers: formHeaders }],
  ["worker.preview", { method: "GET", url: `${A}/workers/scripts/api/subdomain/edge-preview` }],
  ["worker.settings_write", { method: "PUT", url: `${A}/workers/scripts/api/schedules`, body: [{ cron: "*/30 * * * *" }] }],
  ["secret.write", { method: "PUT", url: `${A}/workers/scripts/api/secrets`, body: { name: "API_KEY", text: "s3cr3t", type: "secret_text" } }],
  ["worker.route_write", { method: "POST", url: `${Z}/workers/routes`, body: { pattern: "api.example.com/*", script: "api" } }],
  ["worker.delete", { method: "DELETE", url: `${A}/workers/scripts/api` }],
  ["worker.tail", { method: "POST", url: `${A}/workers/scripts/api/tails`, body: { filters: [] } }],
  ["pages.deploy", { method: "POST", url: `${A}/pages/projects/site/deployments/d1/retry` }],
  ["pages.write", { method: "PATCH", url: `${A}/pages/projects/site`, body: { production_branch: "main" } }],
  ["pages.delete", { method: "DELETE", url: `${A}/pages/projects/site/deployments/d1?force=true` }],
  ["build.trigger", { method: "POST", url: `${A}/builds/triggers/9f3c/builds`, body: { branch: "main" } }],
  ["zone.code_write", { method: "PUT", url: `${Z}/snippets/rewrite`, body: form([{ name: "metadata", content: JSON.stringify({ main_module: "rewrite.js" }) }]), headers: formHeaders }],
  ["dns.record_write", { method: "POST", url: `${Z}/dns_records`, body: { name: "api.example.com", type: "A", content: "198.51.100.4", proxied: true, ttl: 1 } }],
  ["dns.record_delete", { method: "DELETE", url: `${Z}/dns_records/372e67954025e0ba6aaa6d586b9e0b59` }],
  ["dns.settings_write", { method: "PATCH", url: `${Z}/dnssec`, body: { status: "disabled" } }],
  ["zone.write", { method: "POST", url: `${api}/zones`, body: { name: "Example.com", account: { id: account }, type: "full" } }],
  ["zone.settings_write", { method: "PATCH", url: `${Z}/settings/brotli`, body: { value: "on" } }],
  ["security.write", { method: "PATCH", url: `${Z}/settings/ssl`, body: { value: "flexible" } }],
  ["ssl.write", { method: "POST", url: `${Z}/custom_hostnames`, body: { hostname: "app.customer.com", ssl: { method: "http", type: "dv" } } }],
  ["traffic.write", { method: "POST", url: `${Z}/pagerules`, body: { targets: [{ target: "url", constraint: { operator: "matches", value: "example.com/*" } }], actions: [{ id: "forwarding_url", value: { url: "https://elsewhere.example", status_code: 301 } }] } }],
  ["email.routing_write", { method: "POST", url: `${Z}/email/routing/rules`, body: { actions: [{ type: "forward", value: ["me@elsewhere.example"] }], matchers: [{ type: "literal", field: "to", value: "admin@example.com" }], enabled: true } }],
  ["logs.export_write", { method: "POST", url: `${Z}/logpush/jobs`, body: { dataset: "http_requests", destination_conf: "s3://logs-bucket/cf?region=us-east-1&access-key-id=AKIA&secret-access-key=SECRET", enabled: true } }],
  ["tunnel.write", { method: "PUT", url: `${A}/cfd_tunnel/c1a2/configurations`, body: { config: { ingress: [{ hostname: "admin.example.com", service: "http://localhost:8080" }, { service: "http_status:404" }] } } }],
  ["access.app_write", { method: "POST", url: `${A}/access/apps`, body: { name: "admin", domain: "admin.example.com", type: "self_hosted", policies: [{ name: "all", decision: "allow", include: [{ everyone: {} }] }] } }],
  ["access.app_delete", { method: "DELETE", url: `${A}/access/apps/f174e90a-fafe-4643-bbbc-4a0ed4fc8415` }],
  ["access.revoke", { method: "POST", url: `${A}/access/apps/f174e90a-fafe-4643-bbbc-4a0ed4fc8415/revoke_tokens` }],
  ["access.grant", { method: "POST", url: `${A}/access/identity_providers`, body: { name: "okta", type: "okta", config: {} } }],
  ["zerotrust.write", { method: "POST", url: `${A}/gateway/rules`, body: { name: "allow all", action: "allow", filters: ["dns"], traffic: "any(dns.domains[*] == \"example.com\")" } }],
  ["network.write", { method: "POST", url: `${A}/magic/routes`, body: { prefix: "192.0.2.0/24", nexthop: "203.0.113.1", priority: 100 } }],
  ["account.write", { method: "PUT", url: A, body: { name: "Ops", settings: { enforce_twofactor: false } } }],
  ["credential.mint", { method: "POST", url: `${A}/tokens`, body: { name: "ci", policies: [] } }],
  ["credential.revoke", { method: "DELETE", url: `${A}/tokens/ed17574386854bf78a67040be0a770b0` }],
  ["app.secret_mint", { method: "POST", url: `${A}/challenges/widgets`, body: { name: "login", domains: ["example.com"], mode: "managed" } }],
  ["store.destroy", { method: "DELETE", url: `${A}/storage/kv/namespaces/0f2ac74b498b48028cb68387c421e279` }],
  ["spend.commit", { method: "POST", url: `${A}/registrar/registrations`, body: { domain_name: "example.dev" } }],
  ["billing.write", { method: "POST", url: `${A}/ai-gateway/billing/topup`, body: { amount: 100 } }],
  ["user.write", { method: "PATCH", url: `${api}/user`, body: { first_name: "Ada" } }],
  ["write.other", { method: "POST", url: `${A}/diagnostics/traceroute`, body: { targets: ["203.0.113.1"] } }],
]

/** The test's one Cloudflare credential and its stamp. */
export const credential = "cloudflare-main"
export const stamp = "c1".repeat(16)

/** The proxy process's authorize call for `sent`, from agent `laptop`, with `candidates`. */
export const authorize = (sent: Sent, candidates: readonly [string, ...Array<string>] = [credential]): AuthorizeRequest => ({
  ...call(sent),
  request_id: "req_cloudflare_0001",
  gate: "cloudflare",
  agent_id: "laptop",
  agent_addr: "192.0.2.10",
  credential_ids: candidates,
  credential_stamps: Object.fromEntries(candidates.map((c) => [c, stamp])),
  body_sha256: sent.streamed === true ? "" : "0".repeat(64),
  signing: null,
})

/** A v4 envelope with `success: true` around `result`. */
export const envelope = (result: object, status = 200): CloudflareLookupAnswer => ({
  status,
  stamp,
  body: utf8(JSON.stringify({ success: status === 200, errors: [], messages: [], result })),
})

/** A v4 error envelope with these codes. */
export const errorEnvelope = (status: number, codes: ReadonlyArray<number>): CloudflareLookupAnswer => ({
  status,
  stamp,
  body: utf8(JSON.stringify({ success: false, errors: codes.map((code) => ({ code, message: "error" })), messages: [], result: null })),
})

/** The zone `Z` names, `example.com` in `account`. */
export const zoneAnswer = envelope({ id: zone, name: "example.com", account: { id: account, name: "Ops" } })

/**
 * A fake Cloudflare behind the lookups: `answer` gives each URL's answer,
 * `undefined` failing it as a proxy process refusal would; `seen` lists each
 * URL fetched. By default the zone of `Z` answers and every other lookup fails.
 */
export const fakeCloudflare = (answer: (url: string) => CloudflareLookupAnswer | undefined = (url) => (url === `${api}/zones/${zone}` ? zoneAnswer : undefined)) => {
  const seen: Array<string> = []
  const resolver = CloudflareResolver.of({
    zones: makeCloudflareZoneCache(),
    fetch: (_credentialId, url) =>
      Effect.suspend(() => {
        seen.push(url)
        const a = answer(url)
        return a === undefined ? Effect.fail(new CloudflareLookupFailed({ detail: `${url}: the fake Cloudflare has no answer` })) : Effect.succeed(a)
      }),
  })
  return { resolver, seen }
}
