/**
 * The fake Cloudflare of the cloudflare e2e (`docs/design/cloudflare.md` §10):
 * one HTTPS listener for `api.cloudflare.com` under `/client/v4`, with the
 * state the joint run's `cf` and Wrangler commands read and write. It takes
 * only the vaulted API token on the API, and on the upload routes only an
 * upload token it minted: the assets session's JWT, the assets completion
 * token it checks in the Worker upload's metadata, and the Pages upload
 * token. So an upload that reached it with the API token, or an API call
 * with the placeholder, fails as Cloudflare would fail it. It records each
 * request before it checks the credential: method, escaped path and query,
 * which credential it carried, the R2 jurisdiction, a Worker upload's part
 * order, and its own answer.
 *
 * A second, plain HTTP listener serves the D1 export's signed URL, as R2's
 * presigned host would outside scro; the agent reaches it direct, since the
 * setup lines' `NO_PROXY` names loopback.
 *
 * The same listener answers the account's R2 S3 host (`fake-r2.ts`).
 */
import { createHmac, randomBytes } from "node:crypto"
import { mkdirSync, readFileSync } from "node:fs"
import { createServer as createHttpServer, type IncomingMessage, type Server as HttpServer, type ServerResponse } from "node:http"
import { createServer, type Server } from "node:https"
import { Option, Schema } from "effect"
import { makeUpstreamCertificates } from "./fake-github/certs"
import { FakeR2 } from "./fake-r2"

export const cloudflareHost = "api.cloudflare.com"

/** The fixed ids of the fake's world; every one is Cloudflare's shape. */
export const cloudflareWorld = {
  account: { id: "e2e0c1a5e2e0c1a5e2e0c1a5e2e0c1a5", name: "scro e2e" },
  secondAccount: { id: "e2e0c1a5e2e0c1a5e2e0c1a5e2e0c1a6", name: "scro e2e secondary" },
  zone: { id: "e2e02a0ee2e02a0ee2e02a0ee2e02a0e", name: "scro-e2e.dev" },
  /** A record the zone starts with, which `cf dns records list` shows. */
  record: { id: "e2e0dd00e2e0dd00e2e0dd00e2e0dd00", name: "www.scro-e2e.dev", type: "A", content: "192.0.2.10" },
  kvNamespace: "e2e0abcde2e0abcde2e0abcde2e0abcd",
  bucket: "scro-e2e-assets",
  database: { uuid: "e2e0d1d1-0000-4000-8000-00000000d1d1", name: "scro-e2e-db" },
  pagesProject: "scro-e2e-site",
  workersSubdomain: "scro-e2e",
  /** A Turnstile widget, whose read answers its secret. */
  widget: { sitekey: "0x4AAAAAAAe2eScroWidget01", secret: "0x4AAAAAAAe2eScroWidgetSecret0123456789" },
  /** The rows the D1 query answers and the export dumps. */
  sql: "CREATE TABLE notes (id INTEGER PRIMARY KEY, text TEXT);\nINSERT INTO notes VALUES (1, 'hello from d1');\n",
} as const

/** The R2 S3 host of the fake's account. */
export const r2Host = `${cloudflareWorld.account.id}.r2.cloudflarestorage.com`

/** Which credential a request carried as its bearer. */
export type CarriedCredential = "api-token" | "r2-key" | "assets-session" | "assets-completion" | "pages-upload" | "other" | "none"

/** One request the fake received. No header value but the R2 jurisdiction, and no body. */
export interface CloudflareRequest {
  readonly method: string
  /** The path as sent, escaped, with its `/client/v4`. */
  readonly path: string
  /** The query as sent, without its `?`. */
  readonly query: string
  readonly credential: CarriedCredential
  readonly jurisdiction: string | undefined
  /** A multipart body's part names, in order. */
  readonly parts: ReadonlyArray<string>
  /** What the fake answered: `dns.create`, `assets.upload`, `unauthorized`, `no-route`, … */
  readonly kind: string
  readonly status: number
}

interface DnsRecord {
  id: string
  name: string
  type: string
  content: string
  proxied: boolean
  ttl: number
}

interface Worker {
  readonly parts: ReadonlyArray<string>
  readonly metadata: unknown
  readonly assetsJwt: string | undefined
  readonly lastDeployedFrom?: "api" | "dash"
  readonly bindings?: ReadonlyArray<Readonly<Record<string, unknown>>>
  readonly schedules?: ReadonlyArray<{ readonly cron: string; readonly created_on?: string; readonly modified_on?: string }>
  readonly secrets?: ReadonlyArray<{ readonly name: string; readonly type: "secret_text" }>
  readonly subdomainEnabled?: boolean
}

export type AccountsMode = "single" | "multi"
export type MembershipsMode = "ok" | "error-9106" | "error-10000" | "error-unrelated"

/** The request bodies the fake reads, as Cloudflare documents them. */
const DnsBody = Schema.Struct({ name: Schema.String, type: Schema.String, content: Schema.String, proxied: Schema.optionalKey(Schema.Boolean), ttl: Schema.optionalKey(Schema.Number) })
const DnsBatch = Schema.Struct({ deletes: Schema.optionalKey(Schema.Array(Schema.Struct({ id: Schema.String }))), posts: Schema.optionalKey(Schema.Array(DnsBody)) })
const Hashes = Schema.Struct({ hashes: Schema.Array(Schema.String) })
const PagesUpload = Schema.Array(Schema.Struct({ key: Schema.String }))
const AssetsManifest = Schema.Struct({ manifest: Schema.Record(Schema.String, Schema.Struct({ hash: Schema.String })) })
const WorkerMetadata = Schema.Struct({ assets: Schema.optionalKey(Schema.Struct({ jwt: Schema.String })) })
const Subdomain = Schema.Struct({ enabled: Schema.Boolean, previews_enabled: Schema.optionalKey(Schema.Boolean) })
const Routes = Schema.Array(Schema.Struct({ pattern: Schema.String }))
const ExportPoll = Schema.Struct({ current_bookmark: Schema.optionalKey(Schema.NullOr(Schema.String)) })
const AccessPolicy = Schema.Record(Schema.String, Schema.Unknown)
const Claims = Schema.Record(Schema.String, Schema.Unknown)

/** The JWTs the fake mints, by what they authorize. */
type JwtKind = "assets-session" | "assets-completion" | "pages-upload"

const envelope = (result: unknown, extra: Readonly<Record<string, unknown>> = {}) =>
  JSON.stringify({ success: true, errors: [], messages: [], result, ...extra })

const failure = (code: number, message: string) => JSON.stringify({ success: false, errors: [{ code, message }], messages: [], result: null })

const hex = (bytes: number) => randomBytes(bytes).toString("hex")

const b64u = (value: string | Buffer) => Buffer.from(value).toString("base64url")

/** The parts of a multipart body, by its boundary: each part's name and content. */
const multipart = (contentType: string, body: Buffer): ReadonlyArray<{ readonly name: string; readonly content: Buffer }> => {
  const boundary = /boundary=(?:"([^"]+)"|([^;]+))/i.exec(contentType)
  const marker = boundary?.[1] ?? boundary?.[2]
  if (marker === undefined) return []
  const text = body.toString("latin1")
  return text
    .split(`--${marker}`)
    .slice(1, -1)
    .flatMap((raw) => {
      const part = raw.replace(/^\r\n/, "").replace(/\r\n$/, "")
      const split = part.indexOf("\r\n\r\n")
      if (split < 0) return []
      const name = /name="([^"]*)"/.exec(part.slice(0, split))?.[1]
      return name === undefined ? [] : [{ name, content: Buffer.from(part.slice(split + 4), "latin1") }]
    })
}

export class FakeCloudflare {
  readonly requests: Array<CloudflareRequest> = []
  readonly records = new Map<string, DnsRecord>()
  readonly kv = new Map<string, string>()
  /** R2 objects by `{jurisdiction}/{bucket}/{key}`. */
  readonly objects = new Map<string, string>()
  readonly workers = new Map<string, Worker>()
  /** Routes by Worker name. */
  readonly routes = new Map<string, ReadonlyArray<string>>()
  /** Asset hashes the fake holds, from the Workers and the Pages uploads. */
  readonly assets = new Set<string>()
  readonly pagesDeployments: Array<{ readonly id: string; readonly manifest: unknown }> = []
  readonly accessPolicies: Array<unknown> = []
  /** Controls `/accounts` response behavior for account-discovery scenarios. */
  accountsMode: AccountsMode = "single"
  /** Controls `/memberships` response behavior for Wrangler fallback error scenarios. */
  membershipsMode: MembershipsMode = "ok"
  /** Each session's hashes still to upload, by session id. */
  readonly #sessions = new Map<string, Set<string>>()
  /** The D1 exports started, by bookmark. */
  readonly #exports = new Set<string>()
  readonly #jwtKey = randomBytes(32)
  /** The account's R2 S3 host, on the same listener. */
  readonly r2 = new FakeR2()
  /** The requests that ended before their last byte, which are not in `requests`. */
  cutShort = 0

  private constructor(
    /** The vaulted API token: the only bearer the API takes. */
    readonly apiToken: string,
    private readonly server: Server,
    private readonly dumps: HttpServer,
    /** `api.cloudflare.com` and the R2 S3 host, each `=127.0.0.1:port`, for `SCRO_PROXY_TEST_UPSTREAM`. */
    readonly testUpstream: string,
    readonly caPem: string,
    /** Where the D1 export's signed URLs point. */
    private readonly dumpBase: string,
  ) {
    const { record } = cloudflareWorld
    this.records.set(record.id, { ...record, proxied: true, ttl: 1 })
  }

  static async start(input: { readonly dir: string }): Promise<FakeCloudflare> {
    mkdirSync(input.dir, { recursive: true, mode: 0o700 })
    const certs = await makeUpstreamCertificates(input.dir, [cloudflareHost, r2Host])
    // Cloudflare's API tokens are 40 characters of [A-Za-z0-9_-].
    const apiToken = randomBytes(30).toString("base64url")
    let fake: FakeCloudflare | undefined
    const server = createServer({ cert: readFileSync(certs.certPem), key: readFileSync(certs.keyPem) }, (request, response) => {
      void fake?.handle(request, response)
    })
    const dumps = createHttpServer((request, response) => fake?.serveDump(request, response))
    await Promise.all([
      new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve)),
      new Promise<void>((resolve) => dumps.listen(0, "127.0.0.1", resolve)),
    ])
    const address = server.address()
    const dumpAddress = dumps.address()
    if (typeof address !== "object" || address === null || typeof dumpAddress !== "object" || dumpAddress === null) {
      throw new Error("the fake Cloudflare has no address")
    }
    fake = new FakeCloudflare(apiToken, server, dumps, [cloudflareHost, r2Host].map((host) => `${host}=127.0.0.1:${address.port}`).join(","), certs.caPem, `http://127.0.0.1:${dumpAddress.port}`)
    return fake
  }

  /** The requests from index `mark` on. */
  since(mark: number): ReadonlyArray<CloudflareRequest> {
    return this.requests.slice(mark)
  }

  /** The requests from `mark` on that the fake answered as `kind`. */
  kinds(kind: string, mark = 0): ReadonlyArray<CloudflareRequest> {
    return this.since(mark).filter((r) => r.kind === kind)
  }

  /** Seeds a Worker service with configurable dashboard-drift metadata, bindings, schedules, secrets, and routes. */
  seedWorker(
    name: string,
    input: {
      readonly lastDeployedFrom?: "api" | "dash"
      readonly bindings?: ReadonlyArray<Readonly<Record<string, unknown>>>
      readonly schedules?: ReadonlyArray<{ readonly cron: string; readonly created_on?: string; readonly modified_on?: string }>
      readonly secrets?: ReadonlyArray<{ readonly name: string; readonly type: "secret_text" }>
      readonly routes?: ReadonlyArray<string>
      readonly subdomainEnabled?: boolean
    } = {},
  ): void {
    this.workers.set(name, {
      parts: [],
      metadata: {},
      assetsJwt: undefined,
      ...(input.lastDeployedFrom === undefined ? {} : { lastDeployedFrom: input.lastDeployedFrom }),
      ...(input.bindings === undefined ? {} : { bindings: input.bindings }),
      ...(input.schedules === undefined ? {} : { schedules: input.schedules }),
      ...(input.secrets === undefined ? {} : { secrets: input.secrets }),
      ...(input.subdomainEnabled === undefined ? {} : { subdomainEnabled: input.subdomainEnabled }),
    })
    if (input.routes !== undefined) {
      this.routes.set(name, input.routes)
    }
  }

  #mint(kind: JwtKind, claims: Readonly<Record<string, unknown>>): string {
    const head = b64u(JSON.stringify({ alg: "HS256", typ: "JWT" }))
    const body = b64u(JSON.stringify({ kind, exp: Math.floor(Date.now() / 1000) + 3600, ...claims }))
    return `${head}.${body}.${createHmac("sha256", this.#jwtKey).update(`${head}.${body}`).digest("base64url")}`
  }

  /** A JWT's claims, when the fake minted it. */
  #claims(token: string): Readonly<Record<string, unknown>> | undefined {
    const [head, body, mac] = token.split(".")
    if (head === undefined || body === undefined || mac === undefined) return undefined
    if (createHmac("sha256", this.#jwtKey).update(`${head}.${body}`).digest("base64url") !== mac) return undefined
    return Schema.decodeUnknownOption(Schema.fromJsonString(Claims))(Buffer.from(body, "base64url").toString("utf8")).pipe(Option.getOrUndefined)
  }

  #carried(request: IncomingMessage): { readonly credential: CarriedCredential; readonly claims: Readonly<Record<string, unknown>> | undefined } {
    const header = request.headers.authorization
    if (header === undefined) return { credential: "none", claims: undefined }
    const bearer = /^Bearer (.+)$/.exec(header)?.[1]
    if (bearer === this.apiToken) return { credential: "api-token", claims: undefined }
    const claims = bearer === undefined ? undefined : this.#claims(bearer)
    const kind = claims?.["kind"]
    if (kind === "assets-session" || kind === "assets-completion" || kind === "pages-upload") return { credential: kind, claims }
    return { credential: "other", claims: undefined }
  }

  private serveDump(request: IncomingMessage, response: ServerResponse) {
    const id = /^\/d1\/exports\/([0-9a-f]+)\.sql$/.exec(request.url ?? "")?.[1]
    if (request.method !== "GET" || id === undefined || !this.#exports.has(id)) {
      response.writeHead(404).end()
      return
    }
    response.writeHead(200, { "content-type": "application/sql" }).end(cloudflareWorld.sql)
  }

  private async handle(request: IncomingMessage, response: ServerResponse) {
    const chunks: Array<Buffer> = []
    try {
      for await (const chunk of request) chunks.push(Buffer.from(chunk))
    } catch {
      // The proxy process ended the request before its last byte.
      this.cutShort += 1
      return
    }
    const body = Buffer.concat(chunks)
    const raw = request.url ?? "/"
    const at = raw.indexOf("?")
    const path = at < 0 ? raw : raw.slice(0, at)
    const query = at < 0 ? "" : raw.slice(at + 1)
    if (request.headers.host === r2Host) {
      const answer = this.r2.answer(request.method ?? "", r2Host, path, query, request.headers, body)
      this.requests.push({
        method: request.method ?? "",
        path,
        query,
        credential: answer.kind === "unauthorized" ? "other" : "r2-key",
        jurisdiction: undefined,
        parts: [],
        kind: answer.kind,
        status: answer.status,
      })
      response.writeHead(answer.status, answer.headers).end(answer.body)
      return
    }
    const contentType = request.headers["content-type"] ?? ""
    const parts = contentType.startsWith("multipart/form-data") ? multipart(contentType, body) : []
    const carried = this.#carried(request)
    const jurisdiction = request.headers["cf-r2-jurisdiction"]
    let answer: { readonly kind: string; readonly status: number; readonly body: string | Buffer; readonly type?: string }
    try {
      answer = this.#answer(request.method ?? "", path, new URLSearchParams(query), body, parts, carried, typeof jurisdiction === "string" ? jurisdiction : undefined)
    } catch {
      // A body Cloudflare's schema would refuse, such as one the fake cannot decode.
      answer = { kind: "bad-request", status: 400, body: failure(10001, "The request body is not what the operation takes") }
    }
    this.requests.push({
      method: request.method ?? "",
      path,
      query,
      credential: carried.credential,
      jurisdiction: typeof jurisdiction === "string" ? jurisdiction : undefined,
      parts: parts.map((p) => p.name),
      kind: answer.kind,
      status: answer.status,
    })
    response.writeHead(answer.status, { "content-type": answer.type ?? "application/json" })
    response.end(answer.body)
  }

  #answer(
    method: string,
    path: string,
    query: URLSearchParams,
    body: Buffer,
    parts: ReadonlyArray<{ readonly name: string; readonly content: Buffer }>,
    carried: { readonly credential: CarriedCredential; readonly claims: Readonly<Record<string, unknown>> | undefined },
    jurisdiction: string | undefined,
  ): { readonly kind: string; readonly status: number; readonly body: string | Buffer; readonly type?: string } {
    const { account, zone, database, pagesProject, widget } = cloudflareWorld
    const ok = (kind: string, result: unknown, extra: Readonly<Record<string, unknown>> = {}, status = 200) => ({ kind, status, body: envelope(result, extra) })
    const fail = (kind: string, status: number, code: number, message: string) => ({ kind, status, body: failure(code, message) })
    const json = <T>(schema: Schema.Decoder<T>): T => Schema.decodeUnknownSync(Schema.fromJsonString(schema))(body.toString("utf8"))
    const list = (kind: string, items: ReadonlyArray<unknown>) =>
      ok(kind, items, { result_info: { page: 1, per_page: Math.max(items.length, 20), count: items.length, total_count: items.length, total_pages: 1 } })
    if (!path.startsWith("/client/v4/")) return fail("no-route", 404, 7003, "Could not route to the path")
    const p = path.slice("/client/v4".length)
    const A = `/accounts/${account.id}`
    const Z = `/zones/${zone.id}`

    // The upload routes take the upload token they belong to, never the API token.
    const upload = (kind: JwtKind) => carried.credential === kind
    if (method === "POST" && (p === `${A}/workers/assets/upload` || p.startsWith(`${A}/workers/assets/upload/`))) {
      if (!upload("assets-session")) return fail("unauthorized", 401, 10000, "Authentication error")
      const session = this.#sessions.get(String(carried.claims?.["session"]))
      if (session === undefined) return fail("assets.unknown-session", 401, 10000, "Authentication error")
      const hashes = p === `${A}/workers/assets/upload` ? parts.map((part) => part.name) : [p.slice(`${A}/workers/assets/upload/`.length)]
      for (const hash of hashes) {
        session.delete(hash)
        this.assets.add(hash)
      }
      const done = session.size === 0
      return done
        ? ok("assets.upload", { jwt: this.#mint("assets-completion", { session: carried.claims?.["session"] }) }, {}, 201)
        : ok("assets.upload", {}, {}, 202)
    }
    if (method === "POST" && (p === "/pages/assets/check-missing" || p === "/pages/assets/upload" || p === "/pages/assets/upsert-hashes")) {
      if (!upload("pages-upload")) return fail("unauthorized", 401, 8000013, "Invalid or expired upload token")
      if (p === "/pages/assets/check-missing") {
        return ok("pages.check-missing", json(Hashes).hashes.filter((h) => !this.assets.has(h)))
      }
      if (p === "/pages/assets/upload") {
        const keys = json(PagesUpload).map((item) => item.key)
        for (const key of keys) this.assets.add(key)
        return ok("pages.upload", { successful_key_count: keys.length, unsuccessful_keys: [] })
      }
      return ok("pages.upsert-hashes", {})
    }
    if (carried.credential !== "api-token") return fail("unauthorized", 401, 10000, "Authentication error")

    // The account, the user and the token.
    if (method === "GET" && p === "/user") return ok("user.read", { id: hex(16), email: "e2e@scro-e2e.dev" })
    if (method === "GET" && p === "/user/tokens/verify") return ok("token.verify", { id: hex(16), status: "active" })
    if (method === "GET" && p === "/accounts") {
      const items =
        this.accountsMode === "multi"
          ? [
              { id: account.id, name: account.name },
              { id: cloudflareWorld.secondAccount.id, name: cloudflareWorld.secondAccount.name },
            ]
          : [{ id: account.id, name: account.name }]
      return list("accounts.list", items)
    }
    if (method === "GET" && p === "/memberships") {
      if (this.membershipsMode === "error-9106") return fail("memberships.error-9106", 403, 9106, "Authentication error")
      if (this.membershipsMode === "error-10000") return fail("memberships.error-10000", 403, 10000, "Authentication error")
      if (this.membershipsMode === "error-unrelated") return fail("memberships.error-unrelated", 500, 99999, "Upstream memberships service error")
      const items =
        this.accountsMode === "multi"
          ? [
              { id: hex(16), account: { id: account.id, name: account.name }, status: "accepted" },
              { id: hex(16), account: { id: cloudflareWorld.secondAccount.id, name: cloudflareWorld.secondAccount.name }, status: "accepted" },
            ]
          : [{ id: hex(16), account: { id: account.id, name: account.name }, status: "accepted" }]
      return list("memberships.list", items)
    }
    if (method === "GET" && p === A) return ok("account.read", { id: account.id, name: account.name })
    if (method === "POST" && (p === "/user/tokens" || p === `${A}/tokens`)) return ok("token.create", { id: hex(16), value: hex(20) })

    // Zones and DNS.
    const zoneBody = { id: zone.id, name: zone.name, status: "active", account: { id: account.id, name: account.name } }
    if (method === "GET" && p === "/zones") return list("zones.list", query.get("name") === null || query.get("name") === zone.name ? [zoneBody] : [])
    if (method === "GET" && p === Z) return ok("zone.read", zoneBody)
    if (p === `${Z}/dns_records`) {
      if (method === "GET") return list("dns.list", [...this.records.values()])
      if (method === "POST") {
        const record = { id: hex(16), proxied: false, ttl: 1, ...json(DnsBody) }
        this.records.set(record.id, record)
        return ok("dns.create", record)
      }
    }
    if (p === `${Z}/dns_records/batch` && method === "POST") {
      const batch = json(DnsBatch)
      const deletes = (batch.deletes ?? []).map((d) => d.id)
      for (const id of deletes) this.records.delete(id)
      const posts = (batch.posts ?? []).map((post) => {
        const record = { id: hex(16), proxied: false, ttl: 1, ...post }
        this.records.set(record.id, record)
        return record
      })
      return ok("dns.batch", { deletes: deletes.map((id) => ({ id })), patches: [], puts: [], posts })
    }
    const recordId = new RegExp(`^${Z}/dns_records/([0-9a-f]{32})$`).exec(p)?.[1]
    if (recordId !== undefined) {
      const record = this.records.get(recordId)
      if (record === undefined) return fail("dns.missing", 404, 81044, "Record does not exist.")
      if (method === "GET") return ok("dns.read", record)
      if (method === "DELETE") {
        this.records.delete(recordId)
        return ok("dns.delete", { id: recordId })
      }
    }

    // Workers: the service, its settings, the assets session, the upload, the subdomain and the routes.
    const script = new RegExp(`^${A}/workers/(?:scripts|services|workers)/([a-z0-9-]+)(/.*)?$`).exec(p)
    const scriptName = script?.[1]
    const rest = script?.[2] ?? ""
    if (scriptName !== undefined) {
      const worker = this.workers.get(scriptName)
      const missing = () => fail("worker.missing", 404, p.includes("/services/") ? 10090 : 10007, "This Worker does not exist on your account.")
      if (method === "GET" && p.startsWith(`${A}/workers/services/`) && rest === "") {
        return worker === undefined
          ? missing()
          : ok("worker.service", {
              id: scriptName,
              default_environment: {
                environment: "production",
                script: {
                  id: scriptName,
                  last_deployed_from: worker.lastDeployedFrom ?? "api",
                  compatibility_date: "2026-11-01",
                },
              },
            })
      }
      if (method === "GET" && p.startsWith(`${A}/workers/services/`) && /^\/environments\/[^/]+$/.test(rest)) {
        return worker === undefined
          ? missing()
          : ok("worker.env-read", {
              environment: rest.slice("/environments/".length),
              script: {
                id: scriptName,
                last_deployed_from: worker.lastDeployedFrom ?? "api",
                handlers: ["fetch"],
                compatibility_date: "2026-11-01",
              },
            })
      }
      if (method === "GET" && p.startsWith(`${A}/workers/services/`) && /^\/environments\/[^/]+\/bindings$/.test(rest)) {
        return worker === undefined ? missing() : ok("worker.env-bindings", worker.bindings ?? [])
      }
      if (method === "GET" && p.startsWith(`${A}/workers/services/`) && /^\/environments\/[^/]+\/subdomain$/.test(rest)) {
        return worker === undefined
          ? missing()
          : ok("worker.env-subdomain", { enabled: worker.subdomainEnabled ?? false, previews_enabled: false })
      }
      if (method === "GET" && p.startsWith(`${A}/workers/workers/`) && rest === "") {
        return worker === undefined ? missing() : ok("worker.read", { id: scriptName, name: scriptName, subdomain: { enabled: false, previews_enabled: false } })
      }
      if (method === "GET" && rest === "/settings") return worker === undefined ? missing() : ok("worker.settings", { bindings: worker.bindings ?? [] })
      if (method === "GET" && rest === "/secrets") return worker === undefined ? missing() : ok("worker.secrets", worker.secrets ?? [])
      if (method === "GET" && rest === "/schedules") return worker === undefined ? missing() : ok("worker.schedules", { schedules: worker.schedules ?? [] })
      if (method === "POST" && rest === "/assets-upload-session") {
        const hashes = Object.values(json(AssetsManifest).manifest).map((entry) => entry.hash)
        const todo = hashes.filter((h) => !this.assets.has(h))
        const session = hex(8)
        if (todo.length === 0) return ok("assets.session", { jwt: this.#mint("assets-completion", { session }), buckets: [] })
        this.#sessions.set(session, new Set(todo))
        return ok("assets.session", { jwt: this.#mint("assets-session", { session }), buckets: [todo] })
      }
      if (method === "PUT" && rest === "") {
        const metadataPart = parts.find((part) => part.name === "metadata")
        if (metadataPart === undefined) return fail("worker.no-metadata", 400, 10021, "The upload has no metadata part")
        const metadata = Schema.decodeUnknownSync(Schema.fromJsonString(WorkerMetadata))(metadataPart.content.toString("utf8"))
        const jwt = metadata.assets?.jwt
        if (jwt !== undefined && this.#claims(jwt)?.["kind"] !== "assets-completion") return fail("worker.bad-assets-jwt", 400, 10021, "Invalid assets completion token")
        this.workers.set(scriptName, { ...worker, parts: parts.map((part) => part.name), metadata, assetsJwt: jwt })
        return ok("worker.upload", { id: scriptName, etag: hex(16), handlers: ["fetch"], deployment_id: hex(16), has_assets: jwt !== undefined, has_modules: true })
      }
      if (method === "POST" && rest === "/versions") {
        const metadataPart = parts.find((part) => part.name === "metadata")
        if (metadataPart === undefined) return fail("worker.no-metadata", 400, 10021, "The upload has no metadata part")
        const metadata = Schema.decodeUnknownSync(Schema.fromJsonString(WorkerMetadata))(metadataPart.content.toString("utf8"))
        const jwt = metadata.assets?.jwt
        if (jwt !== undefined && this.#claims(jwt)?.["kind"] !== "assets-completion") return fail("worker.bad-assets-jwt", 400, 10021, "Invalid assets completion token")
        this.workers.set(scriptName, { ...worker, parts: parts.map((part) => part.name), metadata, assetsJwt: jwt })
        return ok("worker.upload", {
          id: hex(16),
          number: 1,
          startup_time_ms: 1,
          metadata: { hasPreview: false },
          resources: { script: { etag: hex(16), handlers: ["fetch"], last_deployed_from: "wrangler" }, bindings: [] },
        })
      }
      if (method === "POST" && rest === "/deployments") {
        return ok("worker.deployment-create", { id: hex(16), source: "api", strategy: "percentage", versions: [] })
      }
      if (rest === "/subdomain") {
        if (method === "GET") return worker === undefined ? missing() : ok("worker.subdomain", { enabled: false, previews_enabled: false })
        if (method === "POST") return ok("worker.subdomain-write", { previews_enabled: false, ...json(Subdomain) })
      }
      if (method === "PUT" && rest === "/routes") {
        const patterns = json(Routes).map((route) => route.pattern)
        this.routes.set(scriptName, patterns)
        return ok("worker.routes", patterns.map((pattern) => ({ id: hex(16), pattern, script: scriptName })))
      }
      if (method === "GET" && rest === "/environments/production/routes") {
        const showZoneName = query.get("show_zonename") === "true"
        return ok(
          "worker.env-routes",
          (this.routes.get(scriptName) ?? []).map((pattern) => ({
            id: hex(16),
            pattern,
            ...(showZoneName ? { zone_name: zone.name } : {}),
          })),
        )
      }
      if (method === "GET" && rest === "/deployments") return ok("worker.deployments", { deployments: [] })
    }
    if (method === "GET" && p === `${A}/workers/subdomain`) return ok("workers.subdomain", { subdomain: cloudflareWorld.workersSubdomain })
    if (method === "GET" && p === `${Z}/workers/routes`) {
      return ok("zone.routes", [...this.routes].flatMap(([name, patterns]) => patterns.map((pattern) => ({ id: hex(16), pattern, script: name }))))
    }

    // KV keys list: enforces Cloudflare's limit >= 10 validation (10028) and cursor pagination.
    if (method === "GET" && p === `${A}/storage/kv/namespaces/${cloudflareWorld.kvNamespace}/keys`) {
      const rawLimit = query.get("limit")
      const limit = rawLimit === null ? 1000 : Number(rawLimit)
      if (!Number.isInteger(limit) || limit < 10) {
        return fail("kv.keys-bad-limit", 400, 10028, "limit must be at least 10")
      }
      const allKeys = [...this.kv.keys()].toSorted()
      const rawCursor = query.get("cursor")
      const offset = rawCursor !== null && /^\d+$/.test(rawCursor) ? Number(rawCursor) : 0
      const page = allKeys.slice(offset, offset + limit)
      const nextCursor = offset + page.length < allKeys.length ? String(offset + page.length) : ""
      return ok("kv.keys-list", page.map((name) => ({ name })), { result_info: { count: page.length, cursor: nextCursor } })
    }

    // KV, with the key escaped in one segment.
    const kvKey = new RegExp(`^${A}/storage/kv/namespaces/${cloudflareWorld.kvNamespace}/values/([^/]+)$`).exec(p)?.[1]
    if (kvKey !== undefined) {
      const key = decodeURIComponent(kvKey)
      if (method === "PUT") {
        const value = parts.find((part) => part.name === "value")?.content ?? body
        this.kv.set(key, value.toString("utf8"))
        return ok("kv.put", {})
      }
      if (method === "GET") {
        const value = this.kv.get(key)
        return value === undefined ? fail("kv.missing", 404, 10009, "get: 'key not found'") : { kind: "kv.get", status: 200, body: value, type: "application/octet-stream" }
      }
    }

    // R2 objects, with a nested key and the jurisdiction header.
    const object = new RegExp(`^${A}/r2/buckets/([a-z0-9-]+)/objects/(.+)$`).exec(p)
    if (object?.[1] !== undefined && object[2] !== undefined && method === "PUT") {
      const key = decodeURIComponent(object[2])
      this.objects.set(`${jurisdiction ?? "default"}/${object[1]}/${key}`, body.toString("utf8"))
      return ok("r2.put", { key, size: body.length, uploaded: new Date().toISOString() })
    }

    // D1: the database, a query and an export with its polls.
    const D = `${A}/d1/database/${database.uuid}`
    const databaseBody = { uuid: database.uuid, name: database.name, version: "production", num_tables: 1, file_size: 12288, created_at: "2026-11-01T00:00:00.000Z" }
    if (method === "GET" && p === `${A}/d1/database`) return list("d1.list", [databaseBody])
    if (method === "GET" && p === D) return ok("d1.read", databaseBody)
    if (method === "POST" && (p === `${D}/query` || p === `${D}/raw`)) {
      return ok("d1.query", [{ results: [{ id: 1, text: "hello from d1" }], success: true, meta: { changed_db: false, changes: 0, duration: 0.1, last_row_id: 0, rows_read: 1, rows_written: 0, size_after: 12288 } }])
    }
    if (method === "POST" && p === `${D}/export`) {
      const bookmark = json(ExportPoll).current_bookmark
      if (bookmark === undefined || bookmark === null) {
        const id = hex(8)
        this.#exports.add(id)
        return ok("d1.export-start", { success: true, type: "export", at_bookmark: id, status: "active", messages: ["Generating export"] })
      }
      if (!this.#exports.has(bookmark)) return fail("d1.export-missing", 404, 7500, "No export for this bookmark")
      return ok("d1.export-poll", {
        success: true,
        type: "export",
        at_bookmark: bookmark,
        status: "complete",
        messages: ["Uploaded part 1"],
        result: { filename: `${database.name}.sql`, signed_url: `${this.dumpBase}/d1/exports/${bookmark}.sql` },
      })
    }

    // Pages: the project, its upload token and a deployment.
    const P = `${A}/pages/projects/${pagesProject}`
    if (method === "GET" && p === P) return ok("pages.project", { name: pagesProject, production_branch: "main", subdomain: `${pagesProject}.pages.dev`, deployment_configs: { preview: {}, production: {} } })
    if (method === "GET" && p === `${P}/upload-token`) return ok("pages.upload-token", { jwt: this.#mint("pages-upload", { project: pagesProject }) })
    const deployment = new RegExp(`^${P}/deployments/([0-9a-f-]{36})$`).exec(p)?.[1]
    if (method === "GET" && deployment !== undefined && this.pagesDeployments.some((d) => d.id === deployment)) {
      return ok("pages.deployment", { id: deployment, environment: "production", latest_stage: { name: "deploy", status: "success" }, url: `https://${deployment.slice(0, 8)}.${pagesProject}.pages.dev` })
    }
    if (method === "POST" && p === `${P}/deployments`) {
      const manifestPart = parts.find((part) => part.name === "manifest")
      const manifest = manifestPart === undefined ? undefined : Schema.decodeUnknownSync(Schema.fromJsonString(Schema.Unknown))(manifestPart.content.toString("utf8"))
      const id = randomBytes(16).toString("hex").replace(/^(.{8})(.{4})(.{4})(.{4})(.{12})$/, "$1-$2-$3-$4-$5")
      this.pagesDeployments.push({ id, manifest })
      return ok("pages.deploy", { id, url: `https://${id.slice(0, 8)}.${pagesProject}.pages.dev`, environment: "production", latest_stage: { name: "deploy", status: "success" } })
    }

    // GraphQL, the Access policy create and the Turnstile widget read.
    if (method === "POST" && p === "/graphql") {
      return { kind: "graphql", status: 200, body: JSON.stringify({ data: { viewer: { accounts: [{ d1QueriesAdaptiveGroups: [] }] } }, errors: null }) }
    }
    if (method === "POST" && p === `${A}/access/policies`) {
      const policy = { id: randomBytes(16).toString("hex"), ...json(AccessPolicy) }
      this.accessPolicies.push(policy)
      return ok("access.policy-create", policy)
    }
    if (method === "GET" && p === `${A}/challenges/widgets/${widget.sitekey}`) {
      return ok("turnstile.read", { sitekey: widget.sitekey, secret: widget.secret, name: "scro e2e", domains: [zone.name], mode: "managed" })
    }
    return fail("no-route", 404, 7003, `No route for that URI: ${method} ${p}`)
  }

  close(): Promise<void> {
    return Promise.all([
      new Promise<void>((resolve) => this.server.close(() => resolve())),
      new Promise<void>((resolve) => this.dumps.close(() => resolve())),
    ]).then(() => undefined)
  }
}
