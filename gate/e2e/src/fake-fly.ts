/**
 * The fake Fly.io of the fly e2e (`docs/design/fly.md` §9): one HTTPS
 * listener for the gate's three hosts, each request placed by its host.
 *
 * - `api.fly.io`: `POST /graphql` executes Fly's schema, the copy the gate
 *   vendors (`@scro/core/fly` `flySchema`), with graphql-js over the world
 *   below, so a document Fly would refuse fails validation here too. A field
 *   resolves from its fixture when there is one; otherwise a nullable field
 *   is `null` and a non-null one its type's zero. `/api/v1/**` serves the
 *   REST routes flyctl's `uiex` client calls: an org, the logs poll,
 *   releases and builds, and the Depot builder.
 * - `api.machines.dev`: the Machines API's apps, Machines with their leases,
 *   waits and exec, volumes, secrets and IP assignments, in the shapes
 *   `fly-go`'s `flaps` reads.
 * - `registry.fly.io`: the registry API's blob uploads, blobs and
 *   manifests, with basic auth user `x`. A blob upload streams its body to a
 *   SHA-256 without keeping it, so a blob past the proxy's 64 MiB cap
 *   passes through the stream route.
 *
 * It takes only the vaulted token: `FlyV1 {token}` or `Bearer {token}` on
 * the API hosts, as Fly does, and the password of user `x` on the
 * registry. A request with anything else, the placeholder included, gets
 * Fly's `401`. It records each request before it checks the credential:
 * host, method, path, which credential it carried, the GraphQL operation's
 * root fields, and its own answer. No header value and no body.
 */
import { createHash, randomBytes } from "node:crypto"
import { mkdirSync, readFileSync } from "node:fs"
import type { IncomingMessage, ServerResponse } from "node:http"
import { createServer, type Server } from "node:https"
import { flySchema } from "@scro/core/fly"
import { Option, Schema } from "effect"
import { type GraphQLFieldResolver, type GraphQLOutputType, type GraphQLTypeResolver, graphql, isEnumType, isListType, isNonNullType, isScalarType, Kind, parse } from "graphql"
import { makeUpstreamCertificates } from "./fake-github/certs"

export const flyApiHost = "api.fly.io"
export const flyMachinesHost = "api.machines.dev"
export const flyRegistryHost = "registry.fly.io"
export const flyHosts: ReadonlyArray<string> = [flyApiHost, flyMachinesHost, flyRegistryHost]

/** The fixed names of the fake's world. */
export const flyWorld = {
  org: { id: "org-e2e0a11a", slug: "personal", name: "scro e2e", internalNumericId: 4242 },
  user: { id: "user-e2e0a11a", internalNumericId: 4243, name: "e2e person", email: "e2e@scro-e2e.dev" },
  /** The region every Machine and volume lands in. */
  region: "iad",
  /** The lines the app's Machines logged. */
  logs: ["listening on :8080", "GET /healthz 200"],
  /** What `machine exec` runs and prints. */
  exec: { stdout: "scro-e2e exec ok\n" },
}

/** Which credential a request carried. */
export type CarriedFlyCredential = "flyv1" | "bearer" | "basic" | "placeholder" | "other" | "none"

/** One request the fake received. No header value and no body. */
export interface FlyRequest {
  readonly host: string
  readonly method: string
  readonly path: string
  /** The query as sent, without its `?`. */
  readonly query: string
  readonly credential: CarriedFlyCredential
  /** On `/graphql`: the operation's name and type and its root fields. */
  readonly operationName: string | null
  readonly operation: "query" | "mutation" | "subscription" | "unreadable" | null
  readonly fields: ReadonlyArray<string>
  /** The GraphQL errors the fake answered with. */
  readonly errors: ReadonlyArray<string>
  /** The body's size in bytes. */
  readonly bytes: number
  /** What the fake answered: `graphql`, `machines.create`, `registry.blob-patch`, `unauthorized`, `no-route`, … */
  readonly kind: string
  readonly status: number
}

interface MachineState {
  readonly id: string
  readonly app: string
  name: string
  state: string
  config: Record<string, unknown>
  instanceId: string
  readonly createdAt: string
  updatedAt: string
  lease: { readonly nonce: string; readonly expiresAt: number } | null
}

interface VolumeState {
  readonly id: string
  readonly app: string
  readonly name: string
  readonly sizeGb: number
  readonly createdAt: string
  attachedMachine: string | null
}

interface AppState {
  readonly id: string
  readonly name: string
  readonly createdAt: string
  status: string
  readonly secrets: Map<string, { readonly digest: string; readonly updatedAt: string }>
  readonly ips: Array<{ readonly id: string; readonly address: string; readonly type: string; readonly region: string; readonly createdAt: string }>
  readonly releases: Array<{ readonly id: string; readonly version: number; status: string; readonly image: string; readonly createdAt: string }>
}

type Args = Readonly<Record<string, unknown>>

type FixtureValue = string | number | boolean | null | undefined | Fixture | ReadonlyArray<FixtureValue> | ((args: Args) => FixtureValue)

interface Fixture {
  readonly [field: string]: FixtureValue
}

const isFixture = (value: unknown): value is Fixture => typeof value === "object" && value !== null && !Array.isArray(value)

const scalarFillers: Readonly<Record<string, string | number | boolean>> = {
  Int: 0,
  Float: 0,
  Boolean: false,
  ISO8601DateTime: "2026-11-01T00:00:00Z",
  BigInt: "0",
}

/** A plain value for a field the fixtures leave out: `null` when allowed, else the type's zero. */
const filler = (type: GraphQLOutputType): unknown => {
  if (!isNonNullType(type)) return null
  const inner = type.ofType
  if (isListType(inner)) return []
  if (isEnumType(inner)) return inner.getValues()[0]?.value
  if (isScalarType(inner)) return scalarFillers[inner.name] ?? (inner.name === "JSON" ? {} : "")
  return {}
}

/** Fly's answer to a request it cannot place, as its GraphQL server writes it. */
class FlyError extends Error {}

const fieldResolver: GraphQLFieldResolver<unknown, unknown> = (source, args, _context, info) => {
  const value = isFixture(source) ? source[info.fieldName] : undefined
  if (typeof value === "function") return value(args)
  if (value !== undefined) return value
  return filler(info.returnType)
}

const typeResolver: GraphQLTypeResolver<unknown, unknown> = (value, _context, info, abstractType) =>
  isFixture(value) && typeof value["__typename"] === "string" ? value["__typename"] : info.schema.getPossibleTypes(abstractType)[0]?.name

const GraphqlBody = Schema.Struct({
  query: Schema.String,
  variables: Schema.optionalKey(Schema.NullOr(Schema.Record(Schema.String, Schema.Unknown))),
  operationName: Schema.optionalKey(Schema.NullOr(Schema.String)),
})
const decodeGraphql = Schema.decodeUnknownOption(Schema.fromJsonString(GraphqlBody))
const JsonObject = Schema.Record(Schema.String, Schema.Unknown)
const decodeObject = Schema.decodeUnknownOption(Schema.fromJsonString(JsonObject))

const str = (value: unknown): string => (typeof value === "string" ? value : "")
const obj = (value: unknown): Readonly<Record<string, unknown>> => (isFixture(value) ? value : {})

const hex = (bytes: number) => randomBytes(bytes).toString("hex")
const now = () => new Date().toISOString()

const connection = (nodes: ReadonlyArray<Fixture>): Fixture => ({
  nodes,
  edges: nodes.map((node, i) => ({ cursor: String(i), node })),
  totalCount: nodes.length,
  pageInfo: { hasNextPage: false, hasPreviousPage: false, startCursor: null, endCursor: null },
})

/** An answer: its kind for the record, status, body and headers. */
interface Answer {
  readonly kind: string
  readonly status: number
  readonly body: string
  readonly headers?: Readonly<Record<string, string>>
}

const json = (kind: string, status: number, value: unknown, headers?: Readonly<Record<string, string>>): Answer => ({
  kind,
  status,
  body: JSON.stringify(value),
  ...(headers === undefined ? {} : { headers }),
})

/** flaps' error shape (`flaps/flaps_error.go`). */
const flapsError = (kind: string, status: number, error: string): Answer => json(kind, status, { error })

/** The registry API's error envelope. */
const registryError = (kind: string, status: number, code: string, message: string): Answer => json(kind, status, { errors: [{ code, message }] })

/**
 * An upload session's `Location` as `registry.fly.io` answers it: absolute, on
 * the same host, with the upload state in `_state` (`docs/design/fly.md` §9),
 * which every later call of the session sends back.
 */
const uploadLocation = (repo: string, id: string, offset: number): string =>
  `https://${flyRegistryHost}/v2/${repo}/blobs/uploads/${id}?_state=${Buffer.from(JSON.stringify({ Name: repo, UUID: id, Offset: offset })).toString("base64url")}`

export class FakeFly {
  readonly requests: Array<FlyRequest> = []
  readonly apps = new Map<string, AppState>()
  readonly machines = new Map<string, MachineState>()
  readonly volumes = new Map<string, VolumeState>()
  /** Blob upload sessions: their running SHA-256 and size. */
  readonly #uploads = new Map<string, { readonly hash: ReturnType<typeof createHash>; size: number }>()
  /** The blobs pushed, by digest, with their size. */
  readonly blobs = new Map<string, number>()
  /** The manifests pushed, by `{app}:{reference}`. */
  readonly manifests = new Map<string, string>()
  /** The commands `machine exec` ran, by Machine. */
  readonly execs: Array<{ readonly machine: string; readonly command: ReadonlyArray<string> }> = []

  private constructor(
    /** The vaulted token, macaroons without the scheme word: the only one the hosts take. */
    readonly token: string,
    private readonly server: Server,
    /** `api.fly.io=127.0.0.1:port,…`, for `SCRO_PROXY_TEST_UPSTREAM`. */
    readonly testUpstream: string,
    readonly caPem: string,
    readonly port: number,
  ) {}

  /**
   * Starts the fake on loopback. `token` defaults to a fresh macaroon-shaped
   * token; `names` adds certificate names, such as `localhost` for a client
   * pointed at the fake directly.
   */
  static async start(input: { readonly dir: string; readonly token?: string; readonly names?: ReadonlyArray<string> }): Promise<FakeFly> {
    mkdirSync(input.dir, { recursive: true, mode: 0o700 })
    const certs = await makeUpstreamCertificates(input.dir, [...flyHosts, ...(input.names ?? [])])
    // A Fly token: a macaroon and its discharge, comma-separated (`fly tokens create` prints them after `FlyV1 `).
    const token = input.token ?? `fm2_lJPE${randomBytes(48).toString("base64url")},fm2_lJPF${randomBytes(32).toString("base64url")}`
    let fake: FakeFly | undefined
    const server = createServer({ cert: readFileSync(certs.certPem), key: readFileSync(certs.keyPem) }, (request, response) => {
      void fake?.handle(request, response)
    })
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve))
    const address = server.address()
    if (typeof address !== "object" || address === null) throw new Error("the fake Fly.io has no address")
    fake = new FakeFly(token, server, flyHosts.map((h) => `${h}=127.0.0.1:${address.port}`).join(","), certs.caPem, address.port)
    return fake
  }

  /** The requests from index `mark` on. */
  since(mark: number): ReadonlyArray<FlyRequest> {
    return this.requests.slice(mark)
  }

  /** The GraphQL requests from `mark` on whose operation selects `field` at its root. */
  calls(field: string, mark = 0): ReadonlyArray<FlyRequest> {
    return this.since(mark).filter((r) => r.fields.includes(field))
  }

  /** The requests from `mark` on that the fake answered as `kind`. */
  kinds(kind: string, mark = 0): ReadonlyArray<FlyRequest> {
    return this.since(mark).filter((r) => r.kind === kind)
  }

  /** The app named `name`, which the test reads. */
  app(name: string): AppState | undefined {
    return this.apps.get(name)
  }

  /** Creates an app outside flyctl, as an app the person made before. */
  seedApp(name: string): AppState {
    const app: AppState = { id: `app-${hex(4)}`, name, createdAt: now(), status: "pending", secrets: new Map(), ips: [], releases: [] }
    this.apps.set(name, app)
    return app
  }

  #carried(request: IncomingMessage, host: string): CarriedFlyCredential {
    const header = request.headers.authorization
    if (header === undefined) return "none"
    const [scheme = "", ...rest] = header.split(" ")
    const value = rest.join(" ").trim()
    if (host === flyRegistryHost) {
      if (scheme.toLowerCase() !== "basic") return "other"
      const pair = Buffer.from(value, "base64").toString("utf8")
      const at = pair.indexOf(":")
      const [user, password] = at < 0 ? [pair, ""] : [pair.slice(0, at), pair.slice(at + 1)]
      if (user === "x" && password === this.token) return "basic"
      return password === "scro" || password.startsWith("scro") ? "placeholder" : "other"
    }
    if (value === this.token) return scheme === "FlyV1" ? "flyv1" : scheme.toLowerCase() === "bearer" ? "bearer" : "other"
    return value === "scro" || value.startsWith("scro") ? "placeholder" : "other"
  }

  private async handle(request: IncomingMessage, response: ServerResponse) {
    const host = (request.headers.host ?? "").replace(/:\d+$/, "")
    const raw = request.url ?? "/"
    const at = raw.indexOf("?")
    const path = at < 0 ? raw : raw.slice(0, at)
    const query = at < 0 ? "" : raw.slice(at + 1)
    const method = request.method ?? ""
    const credential = this.#carried(request, host)
    const authorized = credential === "flyv1" || credential === "bearer" || credential === "basic"
    const blobPatch = host === flyRegistryHost && /^\/v2\/[^/]+\/blobs\/uploads\/[^/]+$/.test(path) && (method === "PATCH" || method === "PUT")
    let bytes = 0
    let body = Buffer.alloc(0)
    if (blobPatch && authorized) {
      // A blob is hashed as it arrives, never held: it may be far past the proxy's 64 MiB cap.
      const session = this.#uploads.get(path.slice(path.lastIndexOf("/") + 1))
      for await (const chunk of request) {
        const b = Buffer.from(chunk)
        bytes += b.length
        session?.hash.update(b)
        if (session !== undefined) session.size += b.length
      }
    } else {
      const chunks: Array<Buffer> = []
      for await (const chunk of request) chunks.push(Buffer.from(chunk))
      body = Buffer.concat(chunks)
      bytes = body.length
    }
    let described: Pick<FlyRequest, "operationName" | "operation" | "fields"> = { operationName: null, operation: null, fields: [] }
    let errors: ReadonlyArray<string> = []
    let answer: Answer
    if (!authorized) {
      answer =
        host === flyRegistryHost
          ? { ...registryError("unauthorized", 401, "UNAUTHORIZED", "authentication required"), headers: { "www-authenticate": 'Basic realm="flyio-registry.fly.dev"' } }
          : host === flyMachinesHost
            ? flapsError("unauthorized", 401, "unauthorized")
            : path === "/graphql"
              ? json("unauthorized", 200, { data: null, errors: [{ message: "You must be authenticated to view this.", extensions: { code: "UNAUTHORIZED" } }] })
              : json("unauthorized", 401, { error: "unauthorized" })
      if (path === "/graphql") described = describe(body.toString("utf8"))
    } else if (host === flyApiHost && path === "/graphql" && method === "POST") {
      described = describe(body.toString("utf8"))
      const result = await this.#graphql(body.toString("utf8"))
      errors = result.errors?.map((e) => e.message) ?? []
      answer = json("graphql", 200, result)
    } else if (host === flyApiHost) {
      answer = this.#rest(method, path, new URLSearchParams(query), body)
    } else if (host === flyMachinesHost) {
      answer = this.#machines(method, path, new URLSearchParams(query), body)
    } else if (host === flyRegistryHost) {
      answer = this.#registry(method, path, new URLSearchParams(query), body)
    } else {
      answer = json("no-host", 404, { error: `no host ${host}` })
    }
    this.requests.push({ host, method, path, query, credential, ...described, errors, bytes, kind: answer.kind, status: answer.status })
    response.writeHead(answer.status, { "content-type": "application/json", ...answer.headers })
    response.end(method === "HEAD" ? undefined : answer.body)
  }

  // ---------------------------------------------------------------- Machines API

  #appJson(app: AppState): Record<string, unknown> {
    const o = flyWorld.org
    return {
      id: app.id,
      name: app.name,
      internal_numeric_id: 1001,
      network: "default",
      network_cidr: "fdaa:0:e2e::/48",
      status: app.status,
      machine_count: [...this.machines.values()].filter((m) => m.app === app.name).length,
      volume_count: [...this.volumes.values()].filter((v) => v.app === app.name).length,
      organization: { id: o.id, name: o.name, slug: o.slug, internal_numeric_id: o.internalNumericId, paid_plan: true },
      cname_target: `${app.name}.fly.dev`,
      app_role: "",
    }
  }

  #machineJson(m: MachineState): Record<string, unknown> {
    const image = str(m.config["image"])
    const [repository = "", tag = "latest"] = image.replace(/^registry\.fly\.io\//, "").split(":")
    return {
      id: m.id,
      name: m.name,
      state: m.state,
      region: flyWorld.region,
      instance_id: m.instanceId,
      version: m.instanceId,
      private_ip: "fdaa:0:e2e:a7b:1::2",
      created_at: m.createdAt,
      updated_at: m.updatedAt,
      config: m.config,
      image_ref: { registry: "registry.fly.io", repository, tag, digest: "sha256:" + "e2".repeat(32), labels: {} },
      events: [{ type: "start", status: "started", source: "flyd", timestamp: Date.now() }],
      checks: [],
      host_status: "ok",
      cordoned: false,
    }
  }

  #volumeJson(v: VolumeState): Record<string, unknown> {
    return {
      id: v.id,
      name: v.name,
      state: "created",
      size_gb: v.sizeGb,
      region: flyWorld.region,
      zone: "e2e0",
      encrypted: true,
      attached_machine_id: v.attachedMachine,
      attached_alloc_id: null,
      created_at: v.createdAt,
      host_dedication_id: "",
      snapshot_retention: 5,
      auto_backup_enabled: true,
      host_status: "ok",
    }
  }

  #machines(method: string, path: string, query: URLSearchParams, body: Buffer): Answer {
    const parts = path.split("/").slice(1).map(decodeURIComponent)
    const input = obj(Option.getOrUndefined(decodeObject(body.toString("utf8") || "{}")))
    if (parts[0] !== "v1") return flapsError("no-route", 404, "not found")
    if (parts[1] === "tokens" && parts[2] === "current" && parts.length === 3 && method === "GET") {
      return json("machines.token-current", 200, { tokens: [{ org_slug: flyWorld.org.slug, token_id: "e2e-token", user: flyWorld.user.email }] })
    }
    if (parts[1] === "platform" && parts[2] === "regions" && method === "GET") {
      const r = flyWorld.region
      return json("machines.regions", 200, { Regions: [{ code: r, name: "Ashburn, Virginia (US)", latitude: 39, longitude: -77, gateway_available: true, requires_paid_plan: false, deprecated: false, geo_region: "us", mpg_available: true }], Nearest: r })
    }
    if (parts[1] === "platform" && parts[2] === "placements" && method === "POST") {
      return json("machines.placements", 200, { Regions: [{ Region: flyWorld.region, Count: 10, Concurrency: 10 }] })
    }
    // /v1/apps
    if (parts[1] === "apps" && parts.length === 2) {
      if (method === "GET") {
        const apps = [...this.apps.values()].map((a) => this.#appJson(a))
        return json("machines.apps-list", 200, { total_apps: apps.length, apps })
      }
      if (method === "POST") {
        const name = str(input["app_name"]) || str(input["name"])
        if (name === "") return flapsError("machines.app-create", 400, "app_name is required")
        if (this.apps.has(name)) return flapsError("machines.app-create", 422, "Name has already been taken")
        return json("machines.app-create", 201, this.#appJson(this.seedApp(name)))
      }
    }
    if (parts[1] !== "apps" || parts[2] === undefined) return flapsError("no-route", 404, "not found")
    const app = this.apps.get(parts[2])
    if (app === undefined) return flapsError("machines.no-app", 404, "app not found")
    const rest = parts.slice(3)
    const [section, id, verb] = rest
    if (section === undefined) {
      if (method === "GET") return json("machines.app-get", 200, this.#appJson(app))
      if (method === "DELETE") {
        this.apps.delete(app.name)
        return json("machines.app-delete", 202, {})
      }
    }
    if (section === "machines") {
      if (id === undefined) {
        if (method === "GET") {
          const list = [...this.machines.values()].filter((m) => m.app === app.name && (query.get("include_deleted") === "true" || m.state !== "destroyed"))
          return json("machines.list", 200, list.map((m) => this.#machineJson(m)))
        }
        if (method === "POST") {
          const created: MachineState = {
            id: hex(7),
            app: app.name,
            name: str(input["name"]) || `e2e-${hex(3)}`,
            state: input["skip_launch"] === true ? "stopped" : "started",
            config: { ...obj(input["config"]) },
            instanceId: `01E2E${hex(10).toUpperCase()}`,
            createdAt: now(),
            updatedAt: now(),
            lease: null,
          }
          this.machines.set(created.id, created)
          app.status = "deployed"
          this.#attachVolumes(created)
          return json("machines.create", 200, this.#machineJson(created))
        }
      }
      const machine = id === undefined ? undefined : this.machines.get(id)
      if (machine === undefined || machine.app !== app.name) return flapsError("machines.no-machine", 404, "machine not found")
      if (verb === undefined) {
        if (method === "GET") return json("machines.get", 200, this.#machineJson(machine))
        if (method === "POST") {
          machine.config = { ...obj(input["config"]) }
          machine.instanceId = `01E2E${hex(10).toUpperCase()}`
          machine.updatedAt = now()
          machine.state = input["skip_launch"] === true ? "stopped" : "started"
          this.#attachVolumes(machine)
          return json("machines.update", 200, this.#machineJson(machine))
        }
        if (method === "DELETE") {
          machine.state = "destroyed"
          return json("machines.destroy", 200, { ok: true })
        }
      }
      if (verb === "lease") {
        if (method === "POST") {
          machine.lease = { nonce: hex(8), expiresAt: Math.floor(Date.now() / 1000) + Number(query.get("ttl") ?? input["ttl"] ?? 60) }
          return json("machines.lease", 200, { status: "success", data: { nonce: machine.lease.nonce, expires_at: machine.lease.expiresAt, owner: flyWorld.user.email, description: "", version: "1" } })
        }
        if (method === "DELETE") {
          machine.lease = null
          return json("machines.lease-release", 200, { status: "success" })
        }
        if (method === "GET") {
          return machine.lease === null
            ? flapsError("machines.lease-get", 404, "lease not found")
            : json("machines.lease-get", 200, { status: "success", data: { nonce: machine.lease.nonce, expires_at: machine.lease.expiresAt, owner: flyWorld.user.email, description: "", version: "1" } })
        }
      }
      if (verb === "wait" && method === "GET") return json("machines.wait", 200, { ok: true, state: query.get("state") ?? "started" })
      if ((verb === "start" || verb === "stop" || verb === "restart" || verb === "suspend") && method === "POST") {
        machine.state = verb === "stop" ? "stopped" : verb === "suspend" ? "suspended" : "started"
        return json(`machines.${verb}`, 200, { ok: true })
      }
      if (verb === "exec" && method === "POST") {
        const command = Array.isArray(input["command"]) ? input["command"].map(str) : str(input["cmd"]).split(" ")
        this.execs.push({ machine: machine.id, command })
        return json("machines.exec", 200, { stdout: flyWorld.exec.stdout, stderr: "", exit_code: 0, exit_signal: 0 })
      }
      if (verb === "events" && method === "GET") return json("machines.events", 200, [])
      if (verb === "ps" && method === "GET") return json("machines.ps", 200, [])
      if (verb === "metadata" && method === "GET") return json("machines.metadata", 200, {})
      if (verb === "metadata" && method === "POST") return json("machines.metadata-set", 204, {})
    }
    if (section === "volumes") {
      if (id === undefined) {
        if (method === "GET") return json("machines.volumes-list", 200, [...this.volumes.values()].filter((v) => v.app === app.name).map((v) => this.#volumeJson(v)))
        if (method === "POST") {
          const volume: VolumeState = { id: `vol_${hex(8)}`, app: app.name, name: str(input["name"]) || "data", sizeGb: Number(input["size_gb"] ?? 1), createdAt: now(), attachedMachine: null }
          this.volumes.set(volume.id, volume)
          return json("machines.volume-create", 200, this.#volumeJson(volume))
        }
      }
      const volume = id === undefined ? undefined : this.volumes.get(id)
      if (volume === undefined || volume.app !== app.name) return flapsError("machines.no-volume", 404, "volume not found")
      if (verb === undefined && method === "GET") return json("machines.volume-get", 200, this.#volumeJson(volume))
      if (verb === undefined && method === "DELETE") {
        this.volumes.delete(volume.id)
        return json("machines.volume-delete", 200, this.#volumeJson(volume))
      }
    }
    if (section === "secrets") {
      const list = () => ({
        secrets: [...app.secrets].map(([name, s]) => ({ name, digest: s.digest, updated_at: s.updatedAt })),
        version: app.secrets.size,
      })
      if (id === undefined && method === "GET") return json("machines.secrets-list", 200, list())
      if (id === undefined && method === "POST") {
        const values = obj(input["values"])
        for (const [name, value] of Object.entries(values)) {
          if (value === null) app.secrets.delete(name)
          else app.secrets.set(name, { digest: createHash("sha256").update(str(value)).digest("hex").slice(0, 16), updatedAt: now() })
        }
        return json("machines.secrets-update", 200, list())
      }
      if (id !== undefined && method === "DELETE") {
        app.secrets.delete(id)
        return json("machines.secret-delete", 200, list())
      }
    }
    if (section === "ip_assignments") {
      const listed = () => ({ ips: app.ips.map((ip) => ({ ip: ip.address, region: ip.region, created_at: ip.createdAt, service_name: "", shared: false })) })
      if (id === undefined && method === "GET") return json("machines.ips-list", 200, listed())
      if (id === undefined && method === "POST") {
        const type = str(input["type"]) || "v6"
        const ip = { id: `ip_${hex(6)}`, address: type === "v6" ? `2a09:8280:1::${hex(2)}` : "137.66.0.42", type, region: "global", createdAt: now() }
        app.ips.push(ip)
        return json("machines.ip-assign", 200, { ip: ip.address, region: ip.region, created_at: ip.createdAt, service_name: "", shared: false })
      }
    }
    if (section === "deploy_token") return flapsError("machines.deploy-token", 403, "the fake never mints a token")
    return flapsError("no-route", 404, "not found")
  }

  #attachVolumes(machine: MachineState) {
    const mounts = Array.isArray(machine.config["mounts"]) ? machine.config["mounts"] : []
    for (const mount of mounts) {
      const volume = this.volumes.get(str(obj(mount)["volume"]))
      if (volume !== undefined) volume.attachedMachine = machine.id
    }
  }

  // ---------------------------------------------------------------- api.fly.io REST

  #rest(method: string, path: string, query: URLSearchParams, body: Buffer): Answer {
    const parts = path.split("/").slice(1).map(decodeURIComponent)
    const input = obj(Option.getOrUndefined(decodeObject(body.toString("utf8") || "{}")))
    if (parts[0] !== "api" || parts[1] !== "v1") return json("no-route", 404, { error: "not found" })
    const [, , section, name, sub] = parts
    const o = flyWorld.org
    const orgJson = { id: o.id, internal_numeric_id: o.internalNumericId, slug: o.slug, raw_slug: "scro-e2e", paid_plan: true, personal: true, billing_status: "CURRENT", name: o.name, billable: true, remote_builder_image: "" }
    if (section === "organizations" && name === undefined && method === "GET") return json("rest.organizations", 200, { organizations: [orgJson] })
    if (section === "organizations" && name === o.slug && sub === "launch-checks" && method === "GET") {
      return json("rest.launch-checks", 200, { data: { can_launch: true, checks: { machine_quota: { passed: true, current: this.machines.size, limit: null } } } })
    }
    if (section === "organizations" && name !== undefined && sub === undefined && method === "GET") {
      return name === o.slug ? json("rest.organization", 200, orgJson) : json("rest.no-org", 404, { error: "not found" })
    }
    if (section === "apps" && name !== undefined) {
      const app = this.apps.get(name)
      if (app === undefined) return json("rest.no-app", 404, { error: "app not found" })
      if (sub === "logs" && method === "GET") {
        const machine = [...this.machines.values()].find((m) => m.app === app.name)
        const data = query.get("next_token") === "" || query.get("next_token") === null
          ? flyWorld.logs.map((message, i) => ({
              id: `log-${i}`,
              type: "logs",
              attributes: {
                timestamp: `2026-12-01T10:00:0${i}.000000000Z`,
                message,
                level: "info",
                instance: machine?.id ?? "e2e0machine",
                region: flyWorld.region,
                meta: { event: { provider: "app" }, http: null, error: null },
              },
            }))
          : []
        return json("rest.logs", 200, { data, meta: { next_token: "e2e-next" } })
      }
      const releaseJson = (r: AppState["releases"][number]) => ({ id: r.id, version: r.version, stable: r.status === "complete", in_progress: r.status === "pending", status: r.status, strategy: "ROLLING", user: flyWorld.user.email, created_at: r.createdAt, image_ref: r.image })
      if (sub === "releases" && parts[5] === undefined && method === "GET") return json("rest.releases", 200, { releases: app.releases.toReversed().map(releaseJson) })
      if (sub === "releases" && parts[5] === "current" && method === "GET") {
        const current = app.releases.at(-1)
        return current === undefined ? json("rest.release-current", 404, { error: "not found" }) : json("rest.release-current", 200, releaseJson(current))
      }
    }
    if (section === "releases" && name === undefined && method === "POST") {
      const app = this.apps.get(str(input["app_name"]))
      if (app === undefined) return json("rest.no-app", 404, { error: "app not found" })
      const release = { id: `rel_${hex(6)}`, version: app.releases.length + 1, status: "pending", image: str(input["image"]), createdAt: now() }
      app.releases.push(release)
      return json("rest.release-create", 201, { release: { id: release.id, version: release.version, stable: false, in_progress: true, status: release.status, strategy: "ROLLING", user: flyWorld.user.email, created_at: release.createdAt, image_ref: release.image } })
    }
    if (section === "releases" && name !== undefined && method === "PATCH") {
      const release = [...this.apps.values()].flatMap((x) => x.releases).find((r) => r.id === name)
      if (release === undefined) return json("rest.no-release", 404, { error: "release not found" })
      release.status = str(input["status"]) || release.status
      return json("rest.release-update", 200, { id: release.id, version: release.version, status: release.status, image_ref: release.image, created_at: release.createdAt })
    }
    if (section === "builds" && name === "depot_builder") return json("rest.depot-builder", 403, { error: "the fake runs no builder" })
    if (section === "builds" && name === undefined && method === "POST") return json("rest.build-create", 200, { id: 1000 + this.requests.length, status: "started", wallclock_time_ms: 0 })
    if (section === "builds" && name === "finish" && method === "POST") return json("rest.build-finish", 200, { id: Number(input["build_id"] ?? 0), status: str(input["status"]), wallclock_time_ms: 0 })
    return json("no-route", 404, { error: "not found" })
  }

  // ---------------------------------------------------------------- registry

  #registry(method: string, path: string, query: URLSearchParams, _body: Buffer): Answer {
    if (path === "/v2/" || path === "/v2") return json("registry.base", 200, {})
    const upload = /^\/v2\/([^/]+)\/blobs\/uploads\/?([^/]*)$/.exec(path)
    if (upload !== null) {
      const [, repo = "", session = ""] = upload
      if (method === "POST" && session === "") {
        const id = `${hex(8)}-${hex(4)}-${hex(4)}-${hex(4)}-${hex(12)}`
        this.#uploads.set(id, { hash: createHash("sha256"), size: 0 })
        return json("registry.upload-start", 202, {}, { location: uploadLocation(repo, id, 0), "docker-upload-uuid": id, range: "0-0" })
      }
      const state = this.#uploads.get(session)
      if (state === undefined) return registryError("registry.no-upload", 404, "BLOB_UPLOAD_UNKNOWN", "blob upload unknown to registry")
      if (method === "PATCH") return json("registry.blob-patch", 202, {}, { location: uploadLocation(repo, session, state.size), range: `0-${Math.max(0, state.size - 1)}` })
      if (method === "PUT") {
        const digest = `sha256:${state.hash.digest("hex")}`
        this.#uploads.delete(session)
        if (query.get("digest") !== digest) return registryError("registry.blob-digest", 400, "DIGEST_INVALID", "provided digest did not match uploaded content")
        this.blobs.set(digest, state.size)
        return json("registry.blob-put", 201, {}, { location: `/v2/${repo}/blobs/${digest}`, "docker-content-digest": digest })
      }
    }
    const blob = /^\/v2\/([^/]+)\/blobs\/(sha256:[0-9a-f]{64})$/.exec(path)
    if (blob !== null && (method === "HEAD" || method === "GET")) {
      const size = this.blobs.get(blob[2] ?? "")
      return size === undefined
        ? registryError("registry.no-blob", 404, "BLOB_UNKNOWN", "blob unknown to registry")
        : json("registry.blob", 200, {}, { "docker-content-digest": blob[2] ?? "", "content-length": String(size) })
    }
    const manifest = /^\/v2\/([^/]+)\/manifests\/([^/]+)$/.exec(path)
    if (manifest !== null) {
      const key = `${manifest[1] ?? ""}:${manifest[2] ?? ""}`
      if (method === "PUT") {
        const digest = `sha256:${createHash("sha256").update(_body).digest("hex")}`
        this.manifests.set(key, _body.toString("utf8"))
        return json("registry.manifest-put", 201, {}, { location: `/v2/${manifest[1] ?? ""}/manifests/${digest}`, "docker-content-digest": digest })
      }
      if (method === "GET" || method === "HEAD") {
        const stored = this.manifests.get(key)
        return stored === undefined ? registryError("registry.no-manifest", 404, "MANIFEST_UNKNOWN", "manifest unknown") : { kind: "registry.manifest", status: 200, body: stored }
      }
    }
    return registryError("no-route", 404, "NOT_FOUND", "not found")
  }

  // ---------------------------------------------------------------- GraphQL

  async #graphql(text: string): Promise<{ readonly data?: unknown; readonly errors?: ReadonlyArray<{ readonly message: string }> }> {
    const decoded = decodeGraphql(text)
    if (Option.isNone(decoded)) return { data: null, errors: [{ message: "Invalid JSON body" }] }
    const { query, variables, operationName } = decoded.value
    const result = await graphql({
      schema: flySchema,
      source: query,
      rootValue: this.#root(),
      variableValues: variables ?? {},
      operationName: operationName ?? undefined,
      fieldResolver,
      typeResolver,
    })
    return result.errors !== undefined && result.errors.length > 0 ? { data: result.data ?? null, errors: result.errors.map((e) => ({ message: e.message })) } : result
  }

  #root(): Fixture {
    const w = flyWorld
    const organization = (): Fixture => ({
      __typename: "Organization",
      id: w.org.id,
      internalNumericId: String(w.org.internalNumericId),
      slug: w.org.slug,
      rawSlug: "scro-e2e",
      name: w.org.name,
      type: "PERSONAL",
      paidPlan: true,
      billable: true,
      viewerRole: "admin",
      apps: () => connection([...this.apps.values()].map(appFixture)),
    })
    const appFixture = (app: AppState): Fixture => ({
      __typename: "App",
      id: app.name,
      internalNumericId: 1001,
      name: app.name,
      status: app.status,
      deployed: app.status === "deployed",
      hostname: `${app.name}.fly.dev`,
      appUrl: `https://${app.name}.fly.dev`,
      platformVersion: "machines",
      organization: organization(),
      network: "default",
      ipAddresses: () =>
        connection(
          app.ips.map((ip) => ({ __typename: "IPAddress", id: ip.id, address: ip.address, type: ip.type === "v6" ? "v6" : "v4", region: ip.region, createdAt: ip.createdAt, network: null, serviceName: null })),
        ),
      sharedIpAddress: null,
      secrets: () => [...app.secrets].map(([name, s]) => ({ __typename: "Secret", id: name, name, digest: s.digest, createdAt: s.updatedAt })),
      releases: () => connection([]),
      currentRelease: null,
      machines: () => connection([]),
      config: { definition: {}, valid: true, errors: [] },
      imageDetails: null,
      image: (args) => {
        const ref = str(args["ref"]).replace(/^registry\.fly\.io\//, "")
        const [repo = "", tag = "latest"] = ref.split(":")
        const manifest = this.manifests.get(`${repo}:${tag}`)
        if (manifest === undefined) return null
        const digest = `sha256:${createHash("sha256").update(manifest).digest("hex")}`
        return { __typename: "Image", id: digest, digest, ref: `registry.fly.io/${repo}:${tag}`, compressedSizeFull: "1024", manifest: {} }
      },
      certificates: () => connection([]),
      role: null,
    })
    const appNamed = (name: unknown): AppState => {
      const app = this.apps.get(str(name))
      if (app === undefined) throw new FlyError(`Could not find App "${str(name)}"`)
      return app
    }
    const input = (args: Args): Args => obj(args["input"])
    return {
      // Queries.
      viewer: () => ({ __typename: "User", id: w.user.id, internalNumericId: w.user.internalNumericId, email: w.user.email, name: w.user.name, organizations: () => connection([organization()]) }),
      currentUser: () => ({ __typename: "User", id: w.user.id, internalNumericId: w.user.internalNumericId, email: w.user.email, name: w.user.name }),
      organizations: () => connection([organization()]),
      organization: (args) => {
        if (args["slug"] !== undefined && args["slug"] !== w.org.slug && args["id"] !== w.org.id) throw new FlyError("Could not find Organization")
        return organization()
      },
      personalOrganization: organization,
      app: (args) => appFixture(appNamed(args["name"] ?? args["id"])),
      apps: () => connection([...this.apps.values()].map(appFixture)),
      platform: () => ({
        __typename: "FlyPlatform",
        regions: [{ __typename: "Region", code: w.region, name: "Ashburn, Virginia (US)", gatewayAvailable: true, requiresPaidPlan: false, latitude: 39, longitude: -77 }],
        requestRegion: w.region,
        vmSizes: [],
      }),
      nearestRegion: () => ({ __typename: "Region", code: w.region, name: "Ashburn, Virginia (US)", gatewayAvailable: true, requiresPaidPlan: false }),

      // Mutations.
      allocateIpAddress: (args) => {
        const i = input(args)
        const app = appNamed(i["appId"])
        const type = str(i["type"]).toLowerCase()
        const ip = { id: `ip_${hex(6)}`, address: type === "v6" ? `2a09:8280:1::${hex(2)}` : "137.66.0.42", type: type === "v6" ? "v6" : "v4", region: str(i["region"]) || "global", createdAt: now() }
        app.ips.push(ip)
        return {
          __typename: "AllocateIPAddressPayload",
          app: appFixture(app),
          ipAddress: { __typename: "IPAddress", id: ip.id, address: ip.address, type: ip.type, region: ip.region, createdAt: ip.createdAt, network: null, serviceName: null },
        }
      },
      setSecrets: (args) => {
        const i = input(args)
        const app = appNamed(i["appId"])
        for (const s of Array.isArray(i["secrets"]) ? i["secrets"] : []) {
          const entry = obj(s)
          app.secrets.set(str(entry["key"]), { digest: createHash("sha256").update(str(entry["value"])).digest("hex").slice(0, 16), updatedAt: now() })
        }
        return { __typename: "SetSecretsPayload", app: appFixture(app), release: null }
      },
      createApp: (args) => {
        const i = input(args)
        const name = str(i["name"])
        if (this.apps.has(name)) throw new FlyError("Name has already been taken")
        return { __typename: "CreateAppPayload", app: appFixture(this.seedApp(name)) }
      },
    }
  }

  close(): Promise<void> {
    return new Promise<void>((resolve) => this.server.close(() => resolve()))
  }
}

/** What a GraphQL request asked for: the operation's name and type and its root fields. */
const describe = (text: string): Pick<FlyRequest, "operationName" | "operation" | "fields"> => {
  const unreadable: Pick<FlyRequest, "operationName" | "operation" | "fields"> = { operationName: null, operation: "unreadable", fields: [] }
  const decoded = decodeGraphql(text)
  if (Option.isNone(decoded)) return unreadable
  const { query, operationName } = decoded.value
  try {
    const operations = parse(query).definitions.filter((d) => d.kind === Kind.OPERATION_DEFINITION)
    const operation = operationName == null ? operations[0] : operations.find((d) => d.name?.value === operationName)
    if (operation === undefined) return unreadable
    return {
      operationName: operation.name?.value ?? null,
      operation: operation.operation,
      fields: operation.selectionSet.selections.flatMap((s) => (s.kind === Kind.FIELD ? [s.name.value] : [])),
    }
  } catch {
    return unreadable
  }
}
