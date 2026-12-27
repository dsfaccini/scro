/**
 * The Hetzner Cloud classifier and server-name lookup.
 *
 * `POST /v1/servers` reads the server name and parameters from the JSON body
 * and classifies as `server.create` (failing closed on truncated, malformed, or
 * nameless bodies). `DELETE /v1/servers/{id}` and `PUT /v1/servers/{id}` name
 * only an integer server id. On a delete, or on a `PUT` whose JSON body carries
 * a `name`, the gate reads `GET /v1/servers/{id}` through the proxy process to
 * resolve the server's current name, details and public IP addresses (for the
 * self-address danger check). A `PUT` without a `name`, or whose `name` matches
 * the server's current name, is not a rename and classifies as `api.call`.
 *
 * The path is read as the proxy process's allowlist reads it (`readPath`).
 * Every call outside the three above is allowed by default, so a path whose
 * resource, or whose server route, is not spelled as Hetzner Cloud documents
 * it is refused, never `api.call`.
 */
import { Context, Effect, Result, Schema } from "effect"
import { type AuthorizeRequest, authorizeRequestBody } from "../authorize-request"
import { plainPath, readPath } from "../aws/read/url"
import { type CanonicalJsonError, canonicalJson } from "../intent"
import type { HetznerActionName } from "./actions"

export const hetznerGateId = "hetzner"
export const hetznerHost = "api.hetzner.cloud"
export const hetznerHosts: ReadonlyArray<string> = [hetznerHost]
export const hetznerTargetKinds = ["server"] as const
export type HetznerTargetKind = (typeof hetznerTargetKinds)[number]

export interface HetznerFetched {
  readonly status: number
  readonly body: Uint8Array
}

export class HetznerLookupFailed extends Schema.TaggedError<HetznerLookupFailed>()("HetznerLookupFailed", {
  detail: Schema.String,
}) {}

export class HetznerResolver extends Context.Service<
  HetznerResolver,
  {
    readonly fetch: (credentialId: string, url: string) => Effect.Effect<HetznerFetched, HetznerLookupFailed>
    readonly selfAddresses: Effect.Effect<ReadonlyArray<string>>
    /**
     * Keyed HMAC-SHA256 over the SHA-256 of the canonical `POST /v1/servers`
     * JSON body with only the top-level `name` key excluded. Absent in tests
     * that do not wire a seam secret; `namePrefix` grants fail closed when absent.
     */
    readonly hmacBodyWithoutName?: (canonicalWithoutName: string) => Effect.Effect<string>
  }
>()("@scro/core/hetzner/HetznerResolver") {}

export const unavailableHetznerResolver: HetznerResolver["Service"] = HetznerResolver.of({
  fetch: () => Effect.fail(new HetznerLookupFailed({ detail: "read-through fetch is not configured" })),
  selfAddresses: Effect.succeed([]),
})

export interface HetznerServerInfo {
  readonly id: string
  readonly name: string
  readonly status?: string
  readonly serverType?: string
  readonly location?: string
  readonly datacenter?: string
  /** Unix milliseconds parsed from Hetzner's `server.created` ISO timestamp when present. */
  readonly createdAt?: number
  readonly addresses: ReadonlyArray<string>
  readonly isSelf: boolean
}

export interface HetznerServerCreateInfo {
  readonly name: string
  readonly serverType?: string
  readonly image?: string
  readonly location?: string
  readonly locationKind?: "location" | "datacenter"
  readonly sshKeys: ReadonlyArray<string>
  /** Keyed HMAC of the canonical create body with only top-level `name` excluded. */
  readonly bodyNoNameHmac?: string
  /** The body members whose values the fields above hold. */
  readonly shown: ReadonlyArray<string>
}

export interface HetznerCallAction {
  readonly action: HetznerActionName
  readonly targets: Readonly<Partial<Record<HetznerTargetKind, string>>>
  readonly unresolved: ReadonlyArray<HetznerTargetKind>
  /** Server name from the create body or resolved from `GET /v1/servers/{id}`; `undefined` when not applicable or lookup failed. */
  readonly server?: string
  /** Numeric server id from the path on `server.delete` and `server.rename`. */
  readonly serverId?: string
  /** Proposed new server name from `PUT /v1/servers/{id}` body on `server.rename`. */
  readonly newName?: string
  /** Details read from `GET /v1/servers/{id}` when the lookup succeeded. */
  readonly serverInfo?: HetznerServerInfo
  /** Details read from `POST /v1/servers` body on `server.create`. */
  readonly createInfo?: HetznerServerCreateInfo
  /** Non-empty when the server lookup failed: blocks grants, stop-asking and makes the ask unreviewable. */
  readonly lookupFailed?: string
}

export interface HetznerUnclassified {
  readonly code: "bad_url" | "wrong_host" | "bad_path" | "bad_body" | "several_credentials"
  readonly message: string
}

const parseHttpsUrl = (raw: string): { readonly host: string; readonly hostname: string; readonly port: string; readonly pathname: string } | undefined => {
  const m = /^https:\/\/([^/?#]+)(\/[^?#]*)?(?:[?#].*)?$/.exec(raw)
  if (m === null || m[1] === undefined) return undefined
  const host = m[1]
  const colon = host.lastIndexOf(":")
  const hasPort = colon >= 0 && !host.endsWith("]")
  const hostname = (hasPort ? host.slice(0, colon) : host).toLowerCase()
  const port = hasPort ? host.slice(colon + 1) : ""
  const pathname = m[2] ?? "/"
  return { host, hostname, port, pathname }
}

const normalizeIp = (raw: string): string => {
  const trimmed = raw.trim().toLowerCase()
  const noZone = trimmed.includes("%") ? (trimmed.split("%")[0] ?? trimmed) : trimmed
  return noZone.startsWith("::ffff:") ? noZone.slice(7) : noZone
}

const matchesSelf = (addresses: ReadonlyArray<string>, self: ReadonlyArray<string>): boolean => {
  if (addresses.length === 0 || self.length === 0) return false
  const selfSet = new Set(self.map(normalizeIp))
  return addresses.some((a) => selfSet.has(normalizeIp(a)))
}

declare const TextDecoder: new () => { decode(input: Uint8Array): string }
const decoder = new TextDecoder()

// Hetzner Cloud GET /v1/servers/{id} response shape (docs.hetzner.cloud/cloud.spec.json).
const HetznerServerResponse = Schema.Struct({
  server: Schema.Struct({
    id: Schema.Number,
    name: Schema.String,
    status: Schema.optionalKey(Schema.String),
    created: Schema.optionalKey(Schema.String),
    public_net: Schema.optionalKey(
      Schema.Struct({
        ipv4: Schema.optionalKey(Schema.NullOr(Schema.Struct({ ip: Schema.String }))),
        ipv6: Schema.optionalKey(Schema.NullOr(Schema.Struct({ ip: Schema.String }))),
      }),
    ),
    server_type: Schema.optionalKey(Schema.Struct({ name: Schema.String })),
    location: Schema.optionalKey(Schema.Struct({ name: Schema.String })),
    datacenter: Schema.optionalKey(
      Schema.Struct({
        name: Schema.String,
        location: Schema.optionalKey(Schema.Struct({ name: Schema.String })),
      }),
    ),
  }),
})

/**
 * Checks whether a valid JSON text contains any duplicate object key at any
 * nesting depth. Rejects parser-differential payloads such as duplicate
 * `name` or `server_type` keys before computing body pins.
 */
export const hasDuplicateJsonKeys = (text: string): boolean => {
  let i = 0
  const n = text.length
  const skipWs = () => {
    while (i < n) {
      const c = text.charCodeAt(i)
      if (c === 0x20 || c === 0x09 || c === 0x0a || c === 0x0d) i++
      else break
    }
  }
  const readString = (): string | undefined => {
    if (text.charCodeAt(i) !== 0x22) return undefined
    const start = i
    i++
    while (i < n) {
      const c = text.charCodeAt(i)
      if (c === 0x5c) {
        i += 2
        continue
      }
      if (c === 0x22) {
        i++
        try {
          const parsed: unknown = JSON.parse(text.slice(start, i))
          return typeof parsed === "string" ? parsed : undefined
        } catch {
          return undefined
        }
      }
      i++
    }
    return undefined
  }
  const scanValue = (): boolean => {
    skipWs()
    if (i >= n) return false
    const c = text.charCodeAt(i)
    if (c === 0x7b) {
      i++
      skipWs()
      if (i < n && text.charCodeAt(i) === 0x7d) {
        i++
        return false
      }
      const seen = new Set<string>()
      while (i < n) {
        skipWs()
        const key = readString()
        if (key === undefined) return true
        if (seen.has(key)) return true
        seen.add(key)
        skipWs()
        if (text.charCodeAt(i) !== 0x3a) return true
        i++
        if (scanValue()) return true
        skipWs()
        if (text.charCodeAt(i) === 0x2c) {
          i++
          continue
        }
        if (text.charCodeAt(i) === 0x7d) {
          i++
          return false
        }
        return true
      }
      return true
    }
    if (c === 0x5b) {
      i++
      skipWs()
      if (i < n && text.charCodeAt(i) === 0x5d) {
        i++
        return false
      }
      while (i < n) {
        if (scanValue()) return true
        skipWs()
        if (text.charCodeAt(i) === 0x2c) {
          i++
          continue
        }
        if (text.charCodeAt(i) === 0x5d) {
          i++
          return false
        }
        return true
      }
      return true
    }
    if (c === 0x22) return readString() === undefined
    while (i < n) {
      const ch = text.charCodeAt(i)
      if (ch === 0x2c || ch === 0x7d || ch === 0x5d || ch === 0x20 || ch === 0x09 || ch === 0x0a || ch === 0x0d) break
      i++
    }
    return false
  }
  return scanValue()
}

/**
 * Canonical RFC 8785 form of a `POST /v1/servers` JSON object with only the
 * top-level `name` member excluded. Nested `name` fields are preserved.
 */
export const canonicalBodyWithoutName = (body: Readonly<Record<string, unknown>>): Result.Result<string, CanonicalJsonError> => {
  const rest: Record<string, unknown> = {}
  for (const [key, value] of Object.entries(body)) {
    if (key === "name") continue
    rest[key] = value
  }
  return canonicalJson(rest)
}

// PUT /v1/servers/{id} accepts {"name"?: string, "labels"?: object}.
const ServerUpdateBody = Schema.Record(Schema.String, Schema.Unknown)

const parseCreatedAt = (raw: string | undefined): number | undefined => {
  if (raw === undefined || raw === "") return undefined
  const ms = Date.parse(raw)
  return Number.isSafeInteger(ms) && ms > 0 ? ms : undefined
}

const lookupServer = (credentialId: string, serverId: string) =>
  Effect.gen(function* () {
    const resolver = yield* HetznerResolver
    const lookupUrl = `https://${hetznerHost}/v1/servers/${serverId}`
    const fetched = yield* Effect.result(resolver.fetch(credentialId, lookupUrl))
    if (Result.isFailure(fetched)) {
      return Result.fail(`scro: cannot look up Hetzner server ${serverId}: ${fetched.failure.detail}`)
    }
    if (fetched.success.status !== 200) {
      return Result.fail(`scro: cannot look up Hetzner server ${serverId}: Hetzner Cloud answered ${fetched.success.status}`)
    }
    const decoded = Schema.decodeUnknownResult(Schema.fromJsonString(HetznerServerResponse))(decoder.decode(fetched.success.body))
    if (Result.isFailure(decoded)) {
      return Result.fail(`scro: cannot read Hetzner server ${serverId}: unexpected response shape`)
    }
    const srv = decoded.success.server
    const addresses = [srv.public_net?.ipv4?.ip, srv.public_net?.ipv6?.ip].filter((ip): ip is string => typeof ip === "string" && ip !== "")
    const self = yield* resolver.selfAddresses
    const location = srv.location?.name ?? srv.datacenter?.location?.name ?? srv.datacenter?.name
    const datacenter = srv.datacenter?.name
    const createdAt = parseCreatedAt(srv.created)
    const info: HetznerServerInfo = {
      id: String(srv.id),
      name: srv.name,
      ...(srv.status === undefined ? {} : { status: srv.status }),
      ...(srv.server_type === undefined ? {} : { serverType: srv.server_type.name }),
      ...(location === undefined ? {} : { location }),
      ...(datacenter === undefined ? {} : { datacenter }),
      ...(createdAt === undefined ? {} : { createdAt }),
      addresses,
      isSelf: matchesSelf(addresses, self),
    }
    return Result.succeed(info)
  })

/** A resource name, an action or a server id, as Hetzner Cloud's paths spell them. */
const plainSegment = /^[a-z0-9_-]+$/

interface HetznerRoute {
  readonly url: string
  readonly method: string
  /** The path is `/v1/servers`. */
  readonly isServersCollection: boolean
  /** The id of a path `/v1/servers/{id}`. */
  readonly serverId?: string
}

const parseServerRoute = (call: AuthorizeRequest): Result.Result<HetznerRoute, HetznerUnclassified> => {
  const parsed = parseHttpsUrl(call.url)
  if (parsed === undefined) {
    return Result.fail({ code: "bad_url", message: "request URL is not a valid https URL" })
  }
  if (parsed.hostname !== hetznerHost || (parsed.port !== "" && parsed.port !== "443")) {
    return Result.fail({ code: "wrong_host", message: `the hetzner gate serves only ${hetznerHost}` })
  }
  const read = readPath(parsed.pathname, false)
  if (Result.isFailure(read)) return Result.fail({ code: "bad_path", message: read.failure.message })
  const [version, resource, ...rest] = read.success
  if (version !== "v1" || resource === undefined) {
    return Result.fail({ code: "wrong_host", message: `the hetzner gate serves only /v1/ routes on ${hetznerHost}` })
  }
  if (!plainSegment.test(resource)) {
    return Result.fail({ code: "bad_path", message: "cannot tell which Hetzner Cloud resource the path names. Send the request again with the resource as Hetzner Cloud spells it, in lower case, such as /v1/servers" })
  }
  const method = call.method.toUpperCase()
  const url = `https://${hetznerHost}${plainPath(read.success)}`
  if (resource !== "servers") return Result.succeed({ url, method, isServersCollection: false })
  const [serverId] = rest
  const oneServer = rest.length === 1 && serverId !== undefined
  if (!rest.every((s) => plainSegment.test(s)) || (oneServer && (method === "DELETE" || method === "PUT") && !/^\d+$/.test(serverId))) {
    return Result.fail({ code: "bad_path", message: "cannot tell which Hetzner server route the path names. Send the request again as Hetzner Cloud spells it, with the server's numeric id, as in /v1/servers/42; GET /v1/servers lists the ids" })
  }
  return Result.succeed({ url, method, isServersCollection: rest.length === 0, ...(oneServer ? { serverId } : {}) })
}

/**
 * Classifies a Hetzner Cloud API call and resolves server names on deletes and
 * potential renames via `HetznerResolver`.
 */
export const classifyHetznerWithLookups = (
  call: AuthorizeRequest,
): Effect.Effect<{ readonly url: string; readonly actions: ReadonlyArray<HetznerCallAction> }, HetznerUnclassified, HetznerResolver> =>
  Effect.gen(function* () {
    const parsed = parseServerRoute(call)
    if (Result.isFailure(parsed)) return yield* Effect.fail(parsed.failure)
    const { url, method, isServersCollection, serverId: id } = parsed.success
    const requireOneCredential = (): Result.Result<string, HetznerUnclassified> => {
      const [only] = call.credential_ids
      if (only === undefined || call.credential_ids.length !== 1) {
        return Result.fail({
          code: "several_credentials",
          message: `denied a call with several Hetzner Cloud credentials (${call.credential_ids.join(", ")}): scro looks up the server with the one credential it goes out with\nSend the placeholder of one credential as the token.`,
        })
      }
      return Result.succeed(only)
    }

    if (method === "POST" && isServersCollection) {
      if (call.body_truncated) {
        return yield* Effect.fail<HetznerUnclassified>({
          code: "bad_body",
          message: "POST /v1/servers body was truncated; cannot read the server name",
        })
      }
      const raw = decoder.decode(authorizeRequestBody(call))
      const decoded = Schema.decodeUnknownResult(Schema.fromJsonString(ServerUpdateBody))(raw)
      if (Result.isFailure(decoded)) {
        return yield* Effect.fail<HetznerUnclassified>({
          code: "bad_body",
          message: "POST /v1/servers body must be a JSON object",
        })
      }
      if (hasDuplicateJsonKeys(raw)) {
        return yield* Effect.fail<HetznerUnclassified>({
          code: "bad_body",
          message: "POST /v1/servers body must not contain duplicate JSON keys",
        })
      }
      const body = decoded.success
      const name = body["name"]
      if (typeof name !== "string" || name.trim() === "") {
        return yield* Effect.fail<HetznerUnclassified>({
          code: "bad_body",
          message: "POST /v1/servers name must be a non-empty string",
        })
      }
      const serverType = typeof body["server_type"] === "string" && body["server_type"] !== "" ? body["server_type"] : undefined
      const rawImage = body["image"]
      const image =
        typeof rawImage === "string" && rawImage !== ""
          ? rawImage
          : typeof rawImage === "number" && Number.isFinite(rawImage)
            ? String(rawImage)
            : undefined
      const rawLocation = body["location"]
      const rawDatacenter = body["datacenter"]
      const locationShown = typeof rawLocation === "string" && rawLocation !== ""
      const datacenterShown = !locationShown && typeof rawDatacenter === "string" && rawDatacenter !== ""
      const location = locationShown ? rawLocation : datacenterShown ? rawDatacenter : undefined
      const locationKind: "location" | "datacenter" | undefined = locationShown ? "location" : datacenterShown ? "datacenter" : undefined
      const rawSshKeys = body["ssh_keys"]
      const sshKeys = Array.isArray(rawSshKeys)
        ? rawSshKeys.flatMap((k) =>
            typeof k === "string" && k !== "" ? [k] : typeof k === "number" && Number.isFinite(k) ? [String(k)] : [],
          )
        : []
      const resolver = yield* HetznerResolver
      const withoutName = canonicalBodyWithoutName(body)
      const bodyNoNameHmac =
        Result.isSuccess(withoutName) && resolver.hmacBodyWithoutName !== undefined
          ? yield* resolver.hmacBodyWithoutName(withoutName.success)
          : undefined
      return {
        url,
        actions: [
          {
            action: "server.create",
            targets: { server: name },
            unresolved: [],
            server: name,
            createInfo: {
              name,
              ...(serverType === undefined ? {} : { serverType }),
              ...(image === undefined ? {} : { image }),
              ...(location === undefined ? {} : { location }),
              ...(locationKind === undefined ? {} : { locationKind }),
              ...(bodyNoNameHmac === undefined ? {} : { bodyNoNameHmac }),
              sshKeys,
              shown: [
                "name",
                ...(serverType === undefined ? [] : ["server_type"]),
                ...(image === undefined ? [] : ["image"]),
                ...(locationShown ? ["location"] : datacenterShown ? ["datacenter"] : []),
                ...(Array.isArray(rawSshKeys) && sshKeys.length === rawSshKeys.length ? ["ssh_keys"] : []),
              ],
            },
          },
        ],
      }
    }

    if (method === "DELETE" && id !== undefined) {
      const credentialId = yield* Effect.fromResult(requireOneCredential())
      const info = yield* lookupServer(credentialId, id)
      if (Result.isFailure(info)) {
        return {
          url,
          actions: [
            {
              action: "server.delete",
              targets: {},
              unresolved: [],
              serverId: id,
              lookupFailed: info.failure,
            },
          ],
        }
      }
      return {
        url,
        actions: [
          {
            action: "server.delete",
            targets: { server: info.success.name },
            unresolved: [],
            server: info.success.name,
            serverId: id,
            serverInfo: info.success,
          },
        ],
      }
    }

    if (method === "PUT" && id !== undefined) {
      if (call.body_truncated) {
        return yield* Effect.fail<HetznerUnclassified>({
          code: "bad_body",
          message: "PUT /v1/servers/{id} body was truncated; cannot verify whether it renames the server",
        })
      }
      const raw = decoder.decode(authorizeRequestBody(call))
      const decoded = Schema.decodeUnknownResult(Schema.fromJsonString(ServerUpdateBody))(raw)
      if (Result.isFailure(decoded)) {
        return yield* Effect.fail<HetznerUnclassified>({
          code: "bad_body",
          message: "PUT /v1/servers/{id} body must be a JSON object",
        })
      }
      const proposed = decoded.success["name"]
      if (proposed === undefined || proposed === null) {
        return { url, actions: [{ action: "api.call", targets: {}, unresolved: [] }] }
      }
      if (typeof proposed !== "string" || proposed === "") {
        return yield* Effect.fail<HetznerUnclassified>({
          code: "bad_body",
          message: "PUT /v1/servers/{id} name must be a non-empty string",
        })
      }
      const credentialId = yield* Effect.fromResult(requireOneCredential())
      const info = yield* lookupServer(credentialId, id)
      if (Result.isFailure(info)) {
        return {
          url,
          actions: [
            {
              action: "server.rename",
              targets: {},
              unresolved: [],
              serverId: id,
              newName: proposed,
              lookupFailed: info.failure,
            },
          ],
        }
      }
      if (info.success.name === proposed) {
        return { url, actions: [{ action: "api.call", targets: {}, unresolved: [] }] }
      }
      return {
        url,
        actions: [
          {
            action: "server.rename",
            targets: { server: info.success.name },
            unresolved: [],
            server: info.success.name,
            serverId: id,
            newName: proposed,
            serverInfo: info.success,
          },
        ],
      }
    }

    return { url, actions: [{ action: "api.call", targets: {}, unresolved: [] }] }
  })
