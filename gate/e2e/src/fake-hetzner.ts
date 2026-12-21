/**
 * The fake Hetzner Cloud API (`api.hetzner.cloud`) for autonomous rehearsal
 * and cross-process tests: one HTTPS listener that accepts only the vaulted
 * Bearer token, serves `/v1/servers` (list, create) and `/v1/servers/{id}`
 * (get, rename, delete), and records each request without storing header values
 * or raw bodies.
 */
import { randomBytes } from "node:crypto"
import { mkdirSync, readFileSync } from "node:fs"
import type { IncomingMessage, ServerResponse } from "node:http"
import { createServer, type Server } from "node:https"
import { Option, Schema } from "effect"
import { makeUpstreamCertificates } from "./fake-github/certs"

export const hetznerHost = "api.hetzner.cloud"

export type CarriedHetznerCredential = "bearer" | "other" | "none"

export interface HetznerRequest {
  readonly method: string
  readonly path: string
  readonly query: string
  readonly credential: CarriedHetznerCredential
  readonly kind: string
  readonly status: number
}

export interface HetznerServerRecord {
  readonly id: number
  name: string
  status: string
  readonly serverType: string
  readonly location: string
  readonly ipv4: string
}

const CreateServerBody = Schema.Struct({
  name: Schema.String,
  server_type: Schema.optionalKey(Schema.String),
  image: Schema.optionalKey(Schema.String),
  location: Schema.optionalKey(Schema.String),
})

const UpdateServerBody = Schema.Struct({
  name: Schema.optionalKey(Schema.String),
})

const decodeCreate = Schema.decodeUnknownOption(Schema.fromJsonString(CreateServerBody))
const decodeUpdate = Schema.decodeUnknownOption(Schema.fromJsonString(UpdateServerBody))

interface Answer {
  readonly kind: string
  readonly status: number
  readonly body: string
}

const json = (kind: string, status: number, value: unknown): Answer => ({
  kind,
  status,
  body: JSON.stringify(value),
})

const hetznerError = (kind: string, status: number, code: string, message: string): Answer =>
  json(kind, status, { error: { code, message } })

export class FakeHetzner {
  readonly requests: Array<HetznerRequest> = []
  readonly servers = new Map<number, HetznerServerRecord>()
  #nextId = 1001

  private constructor(
    /** The vaulted Bearer token; the only token the fake accepts. */
    readonly token: string,
    private readonly server: Server,
    /** `api.hetzner.cloud=127.0.0.1:port`, for `SCRO_PROXY_TEST_UPSTREAM`. */
    readonly testUpstream: string,
    readonly caPem: string,
    readonly port: number,
  ) {}

  static async start(input: { readonly dir: string; readonly token?: string }): Promise<FakeHetzner> {
    mkdirSync(input.dir, { recursive: true, mode: 0o700 })
    const certs = await makeUpstreamCertificates(input.dir, [hetznerHost])
    // Hetzner Cloud API tokens are 64 alphanumeric characters.
    const token = input.token ?? randomBytes(32).toString("hex")
    let fake: FakeHetzner | undefined
    const server = createServer({ cert: readFileSync(certs.certPem), key: readFileSync(certs.keyPem) }, (request, response) => {
      void fake?.handle(request, response)
    })
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve))
    const address = server.address()
    if (typeof address !== "object" || address === null) throw new Error("the fake Hetzner has no address")
    fake = new FakeHetzner(token, server, `${hetznerHost}=127.0.0.1:${address.port}`, certs.caPem, address.port)
    return fake
  }

  /** Seeds a server record into the fake's world. */
  seedServer(input: {
    readonly id?: number
    readonly name: string
    readonly serverType?: string
    readonly location?: string
    readonly ipv4?: string
  }): HetznerServerRecord {
    const id = input.id ?? this.#nextId++
    if (id >= this.#nextId) this.#nextId = id + 1
    const rec: HetznerServerRecord = {
      id,
      name: input.name,
      status: "running",
      serverType: input.serverType ?? "cx22",
      location: input.location ?? "fsn1",
      ipv4: input.ipv4 ?? `198.51.100.${(id % 200) + 10}`,
    }
    this.servers.set(id, rec)
    return rec
  }

  since(mark: number): ReadonlyArray<HetznerRequest> {
    return this.requests.slice(mark)
  }

  kinds(kind: string, mark = 0): ReadonlyArray<HetznerRequest> {
    return this.since(mark).filter((r) => r.kind === kind)
  }

  #serverJson(rec: HetznerServerRecord) {
    return {
      id: rec.id,
      name: rec.name,
      status: rec.status,
      server_type: { name: rec.serverType, description: rec.serverType },
      datacenter: {
        name: `${rec.location}-dc14`,
        location: { name: rec.location, city: "Falkenstein", country: "DE" },
      },
      public_net: {
        ipv4: { ip: rec.ipv4 },
        ipv6: null,
      },
    }
  }

  #carried(request: IncomingMessage): CarriedHetznerCredential {
    const auth = request.headers.authorization
    if (auth === undefined) return "none"
    const match = /^Bearer (.+)$/.exec(auth)
    if (match?.[1] === this.token) return "bearer"
    return "other"
  }

  private async handle(request: IncomingMessage, response: ServerResponse) {
    const chunks: Array<Buffer> = []
    for await (const chunk of request) chunks.push(Buffer.from(chunk))
    const body = Buffer.concat(chunks)
    const raw = request.url ?? "/"
    const qAt = raw.indexOf("?")
    const path = qAt < 0 ? raw : raw.slice(0, qAt)
    const query = qAt < 0 ? "" : raw.slice(qAt + 1)
    const method = request.method ?? ""
    const credential = this.#carried(request)
    const answer =
      credential !== "bearer"
        ? hetznerError("unauthorized", 401, "unauthorized", "unable to authenticate")
        : this.#answer(method, path, body.toString("utf8"))
    this.requests.push({ method, path, query, credential, kind: answer.kind, status: answer.status })
    response.writeHead(answer.status, { "content-type": "application/json" })
    response.end(answer.body)
  }

  #answer(method: string, path: string, body: string): Answer {
    if (path === "/v1/servers") {
      if (method === "GET") {
        return json("servers.list", 200, { servers: [...this.servers.values()].map((s) => this.#serverJson(s)) })
      }
      if (method === "POST") {
        const parsed = decodeCreate(body)
        if (Option.isNone(parsed)) return hetznerError("servers.bad-request", 400, "invalid_input", "invalid server body")
        const { name, server_type, location } = parsed.value
        if ([...this.servers.values()].some((s) => s.name === name)) {
          return hetznerError("servers.uniqueness", 409, "uniqueness_error", "server name is already used")
        }
        const created = this.seedServer({
          name,
          ...(server_type === undefined ? {} : { serverType: server_type }),
          ...(location === undefined ? {} : { location }),
        })
        return json("servers.create", 201, { server: this.#serverJson(created), action: { id: 1, status: "running" } })
      }
    }

    const match = /^\/v1\/servers\/(\d+)$/.exec(path)
    if (match?.[1] !== undefined) {
      const id = Number(match[1])
      const existing = this.servers.get(id)
      if (existing === undefined) return hetznerError("servers.not-found", 404, "not_found", "server not found")
      if (method === "GET") return json("servers.get", 200, { server: this.#serverJson(existing) })
      if (method === "PUT") {
        const parsed = decodeUpdate(body)
        if (Option.isNone(parsed)) return hetznerError("servers.bad-request", 400, "invalid_input", "invalid update body")
        if (parsed.value.name !== undefined) existing.name = parsed.value.name
        return json("servers.update", 200, { server: this.#serverJson(existing) })
      }
      if (method === "DELETE") {
        this.servers.delete(id)
        return json("servers.delete", 200, { action: { id: 2, status: "running" } })
      }
    }

    return hetznerError("no-route", 404, "not_found", `no route for ${method} ${path}`)
  }

  close(): Promise<void> {
    return new Promise((resolve) => this.server.close(() => resolve()))
  }
}
