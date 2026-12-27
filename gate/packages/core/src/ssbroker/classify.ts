/**
 * The classifier of the admin API of session-syncer's message broker.
 *
 * A broker runs on a host its owner picks, so the gate takes any DNS name and
 * reads the path. It classifies the routes the `ss-broker` preset allows and
 * refuses every other one. A body that is truncated, is not UTF-8 JSON, holds
 * a key twice or holds a value of an unexpected type is refused, so the person
 * never approves what the broker would read another way. A member the approval
 * does not show is named in `unshown`.
 */
import { Effect, Result, Schema } from "effect"
import { hasDuplicateJsonKeys } from "../action-v1"
import { type AuthorizeRequest, authorizeRequestBody } from "../authorize-request"
import { plainPath, readPath } from "../aws/read/url"
import { sha384, utf8 } from "../digest"
import type { Json, JsonObject } from "../render-model"
import { type Unshown, unshownMembers, unshownOfBody } from "../unshown"
import type { SsbrokerActionName } from "./actions"

export const ssbrokerGateId = "ssbroker"
/** None by name: the credential's own host decides, which the proxy process checks. */
export const ssbrokerHosts: ReadonlyArray<string> = []
export const ssbrokerTargetKinds = ["broker", "host", "tier"] as const
export type SsbrokerTargetKind = (typeof ssbrokerTargetKinds)[number]

export const ssbrokerTiers = ["controller", "worker_box", "vault", "ephemeral"] as const
export const SsbrokerTier = Schema.Literals(ssbrokerTiers)
export type SsbrokerTier = typeof SsbrokerTier.Type

export interface SsbrokerEnrollment {
  readonly tier: SsbrokerTier
  /** Epoch milliseconds; absent when the enrollment never expires. */
  readonly expiresAtMs?: number
  /** Absent when the machine may message about every project. */
  readonly projects?: ReadonlyArray<string>
  /** The fingerprint of the machine's public keys, as session-syncer prints it. */
  readonly keyId: string
  /** The start of the SHA-384 of the machine's token. */
  readonly tokenHash: string
}

export interface SsbrokerDirectoryHost {
  readonly host: string
  readonly tier: SsbrokerTier
  /** When the machine is cut off, which may be in the future; absent when it is not revoked. */
  readonly revokedAtMs?: number
  /** The fingerprint of the machine's public keys, as session-syncer prints it. */
  readonly keyId: string
  readonly expiresAtMs?: number
  /** Absent when the machine may message about every project. */
  readonly projects?: ReadonlyArray<string>
}

export interface SsbrokerDirectory {
  readonly version: number
  readonly issuer: string
  readonly issuedAtMs: number
  readonly expiresAtMs: number
  readonly rootKeyId: string
  readonly hosts: ReadonlyArray<SsbrokerDirectoryHost>
}

export interface SsbrokerCallAction {
  readonly action: SsbrokerActionName
  readonly targets: Readonly<Partial<Record<SsbrokerTargetKind, string>>>
  /** Always empty: a request states every value the policy needs. */
  readonly unresolved: readonly []
  /** The targets the request reaches without naming one: an `allow` that names such a target does not match, and an `ask` or `deny` does. */
  readonly unnamed: ReadonlyArray<SsbrokerTargetKind>
  /** The broker's admin host. */
  readonly broker: string
  /** The machine an enroll or a revoke names, by its host id. */
  readonly host?: string
  readonly enrollment?: SsbrokerEnrollment
  /** The tier a revoke states. The broker ignores it, so no rule reads it. */
  readonly statedTier?: SsbrokerTier
  readonly directory?: SsbrokerDirectory
  /** The pending device's id. */
  readonly device?: string
  /** What the request sends that its approval does not show. */
  readonly unshown: Unshown
}

/** The targets a call of `action` reaches without naming one: a revoke never proves the tier, and a directory holds every machine. */
export const ssbrokerUnnamedTargets = (action: SsbrokerActionName): ReadonlyArray<SsbrokerTargetKind> =>
  action === "broker.directory.publish" ? ["host", "tier"] : action === "broker.machine.revoke" ? ["tier"] : []

export interface SsbrokerUnclassified {
  readonly code: "bad_url" | "wrong_host" | "bad_path" | "bad_body"
  readonly message: string
}

type Read<T> = Result.Result<T, SsbrokerUnclassified>

const badBody = (message: string): Result.Result<never, SsbrokerUnclassified> => Result.fail({ code: "bad_body", message })

/** A broker's admin host: a lowercase DNS name of two labels or more, never an IP address. The proxy process checks the same shape. */
export const ssbrokerHostPattern = /^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.){1,8}[a-z]([a-z0-9-]{0,61}[a-z0-9])$/
export const ssbrokerMaxHostLength = 253
export const isSsbrokerHost = (host: string): boolean => host.length <= ssbrokerMaxHostLength && ssbrokerHostPattern.test(host)
/** Maximum number of machines a directory publish may list, keeping approvals within `renderBounds`. */
export const ssbrokerMaxDirectoryHosts = 200

const hostId = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/
const deviceId = /^dev-[0-9a-f]{8}$/
const base64Url = /^[A-Za-z0-9_-]{16,8192}$/
const publicKeyNames = ["mldsa65_pub_b64u", "p384_sign_pub_b64u", "mlkem1024_pub_b64u", "p384_kem_pub_b64u"] as const

declare const TextDecoder: new (
  label: "utf-8",
  options: { readonly fatal: true; readonly ignoreBOM?: true },
) => { decode(input: Uint8Array): string }

const isObject = (value: Json | undefined): value is JsonObject => typeof value === "object" && value !== null && !Array.isArray(value)

const isTier = Schema.is(SsbrokerTier)

const readBody = (call: AuthorizeRequest, route: string): Read<JsonObject> => {
  if (call.body_truncated || call.body_streamed === true) {
    return badBody(`the ${route} body is too large to show for approval. Send a smaller ${route} body`)
  }
  let text: string
  try {
    text = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(authorizeRequestBody(call))
  } catch {
    return badBody(`the ${route} body is not UTF-8`)
  }
  const parsed = Schema.decodeUnknownResult(Schema.fromJsonString(Schema.Json))(text)
  if (Result.isFailure(parsed) || !isObject(parsed.success)) return badBody(`the ${route} body must be a JSON object`)
  if (hasDuplicateJsonKeys(text)) return badBody(`the ${route} body holds a key twice or nests too deep. Send each key once`)
  return Result.succeed(parsed.success)
}

const readHostId = (value: Json | undefined, name: string): Read<string> =>
  typeof value === "string" && hostId.test(value)
    ? Result.succeed(value)
    : badBody(`${name} must be 1 to 128 letters, digits, dots, hyphens or underscores, and start with a letter or digit`)

const readTier = (value: Json | undefined, name: string): Read<SsbrokerTier> =>
  isTier(value) ? Result.succeed(value) : badBody(`${name} must be one of ${ssbrokerTiers.join(", ")}`)

/** The latest time a JavaScript date holds. */
const maxTime = 8_640_000_000_000_000

const readTime = (value: Json | undefined, name: string): Read<number> =>
  typeof value === "number" && Number.isSafeInteger(value) && value > 0 && value <= maxTime
    ? Result.succeed(value)
    : badBody(`${name} must be a time in whole milliseconds`)

const readOptionalTime = (value: Json | undefined, name: string): Read<number | undefined> =>
  value === undefined || value === null ? Result.succeed(undefined) : readTime(value, name)

const readProjects = (value: Json | undefined, name: string): Read<ReadonlyArray<string> | undefined> => {
  if (value === undefined || value === null) return Result.succeed(undefined)
  const problem = `${name} must be null or a list of at most 100 project names`
  if (!Array.isArray(value) || value.length > 100) return badBody(problem)
  const projects: Array<string> = []
  for (const item of value) {
    if (typeof item !== "string" || !/^[\w./@:-]{1,200}$/.test(item)) return badBody(problem)
    projects.push(item)
  }
  return Result.succeed([...new Set(projects)].sort())
}

/** The text session-syncer hashes into a machine's key id: canonical JSON of the host id and its four public keys. */
const readKeys = (host: string, body: JsonObject, name: string): Read<string> => {
  const keys: Record<string, string> = { host_id: host }
  for (const key of publicKeyNames) {
    const value = body[key]
    if (typeof value !== "string" || !base64Url.test(value)) return badBody(`${name}${key} must be a base64url public key`)
    keys[key] = value
  }
  return Result.succeed(`{${Object.keys(keys).sort().map((k) => `${JSON.stringify(k)}:${JSON.stringify(keys[k])}`).join(",")}}`)
}

const hex = (bytes: Uint8Array): string => [...bytes].map((b) => b.toString(16).padStart(2, "0")).join("")

const keyIdOf = (keyText: string) => Effect.map(sha384(utf8(keyText)), (digest) => hex(digest).slice(0, 16))

interface EnrollBody {
  readonly host: string
  readonly keyText: string
  readonly enrollment: Omit<SsbrokerEnrollment, "keyId">
  readonly unshown: ReadonlyArray<string>
}

const enrollMembers = ["host_id", "tier", "token_sha384", "expires_at_ms", "allowed_projects", ...publicKeyNames]

const readEnroll = (body: JsonObject): Read<EnrollBody> =>
  Result.gen(function* () {
    const host = yield* readHostId(body["host_id"], "host_id")
    const tier = yield* readTier(body["tier"], "tier")
    const expiresAtMs = yield* readOptionalTime(body["expires_at_ms"], "expires_at_ms")
    if (tier === "ephemeral" && expiresAtMs === undefined) return yield* badBody("an ephemeral machine needs expires_at_ms")
    const projects = yield* readProjects(body["allowed_projects"], "allowed_projects")
    const token = body["token_sha384"]
    if (typeof token !== "string" || !/^[0-9a-f]{96}$/.test(token)) return yield* badBody("token_sha384 must be 96 lowercase hex characters")
    const keyText = yield* readKeys(host, body, "")
    return {
      host,
      keyText,
      enrollment: {
        tier,
        ...(expiresAtMs === undefined ? {} : { expiresAtMs }),
        ...(projects === undefined ? {} : { projects }),
        tokenHash: token.slice(0, 16),
      },
      unshown: unshownMembers(body, enrollMembers),
    }
  })

const directoryMembers = ["format", "version", "issuer_host", "issued_at_ms", "expires_at_ms", "hosts"]
const hostMembers = ["host_id", "tier", "public_keys", "enrolled_at_ms", "expires_at_ms", "revoked_at_ms", "allowed_projects"]

/** A directory's machine whose key text is not hashed yet. */
type ReadHost = Omit<SsbrokerDirectoryHost, "keyId"> & { readonly keyText: string }

const readDirectoryHost = (key: string, value: Json): Read<{ readonly entry: ReadHost; readonly unshown: ReadonlyArray<string> }> =>
  Result.gen(function* () {
    const at = `directory.hosts.${yield* readHostId(key, "each name in directory.hosts")}`
    if (!isObject(value)) return yield* badBody(`${at} must be an object`)
    if (value["host_id"] !== key) return yield* badBody(`${at}.host_id must be ${key}`)
    const tier = yield* readTier(value["tier"], `${at}.tier`)
    const keys = value["public_keys"]
    if (!isObject(keys) || keys["host_id"] !== key) return yield* badBody(`${at}.public_keys must be the keys of ${key}`)
    const keyText = yield* readKeys(key, keys, `${at}.public_keys.`)
    yield* readTime(value["enrolled_at_ms"], `${at}.enrolled_at_ms`)
    const expiresAtMs = yield* readOptionalTime(value["expires_at_ms"], `${at}.expires_at_ms`)
    const revokedAtMs = yield* readOptionalTime(value["revoked_at_ms"], `${at}.revoked_at_ms`)
    const projects = yield* readProjects(value["allowed_projects"], `${at}.allowed_projects`)
    return {
      entry: {
        host: key,
        tier,
        keyText,
        ...(revokedAtMs === undefined ? {} : { revokedAtMs }),
        ...(expiresAtMs === undefined ? {} : { expiresAtMs }),
        ...(projects === undefined ? {} : { projects }),
      },
      unshown: [
        ...unshownMembers(value, hostMembers).map((name) => `${at}.${name}`),
        ...unshownMembers(keys, ["host_id", ...publicKeyNames]).map((name) => `${at}.public_keys.${name}`),
      ],
    }
  })

type ReadDirectory = Omit<SsbrokerDirectory, "hosts"> & { readonly hosts: ReadonlyArray<ReadHost> }

const readDirectory = (body: JsonObject): Read<{ readonly directory: ReadDirectory; readonly unshown: ReadonlyArray<string> }> =>
  Result.gen(function* () {
    const directory = body["directory"]
    if (!isObject(directory)) return yield* badBody("directory must be an object")
    if (directory["format"] !== "ss-broker-directory-v1") return yield* badBody("directory.format must be ss-broker-directory-v1")
    const version = directory["version"]
    if (typeof version !== "number" || !Number.isSafeInteger(version) || version < 1) {
      return yield* badBody("directory.version must be a whole number from 1")
    }
    const issuer = yield* readHostId(directory["issuer_host"], "directory.issuer_host")
    const issuedAtMs = yield* readTime(directory["issued_at_ms"], "directory.issued_at_ms")
    const expiresAtMs = yield* readTime(directory["expires_at_ms"], "directory.expires_at_ms")
    const rootKeyId = body["root_key_id"]
    if (typeof rootKeyId !== "string" || !/^[0-9a-f]{16}$/.test(rootKeyId)) {
      return yield* badBody("root_key_id must be 16 lowercase hex characters")
    }
    const signature = body["signature"]
    if (
      !isObject(signature) ||
      typeof signature["mldsa65_b64u"] !== "string" ||
      !base64Url.test(signature["mldsa65_b64u"]) ||
      typeof signature["p384_b64u"] !== "string" ||
      !base64Url.test(signature["p384_b64u"])
    ) {
      return yield* badBody("signature must hold mldsa65_b64u and p384_b64u")
    }
    const rawHosts = directory["hosts"]
    if (!isObject(rawHosts)) return yield* badBody("directory.hosts must be an object")
    const hostKeys = Object.keys(rawHosts).sort()
    if (hostKeys.length > ssbrokerMaxDirectoryHosts) {
      return yield* badBody(
        `the directory holds too many machines to show for approval (at most ${ssbrokerMaxDirectoryHosts}). Split or trim the directory and try again`,
      )
    }
    const hosts: Array<ReadHost> = []
    const unshown = [
      ...unshownMembers(body, ["directory", "root_key_id", "signature"]),
      ...unshownMembers(signature, ["mldsa65_b64u", "p384_b64u"]).map((name) => `signature.${name}`),
      ...unshownMembers(directory, directoryMembers).map((name) => `directory.${name}`),
    ]
    for (const key of hostKeys) {
      const read = yield* readDirectoryHost(key, rawHosts[key] ?? null)
      hosts.push(read.entry)
      unshown.push(...read.unshown)
    }
    return { directory: { version, issuer, issuedAtMs, expiresAtMs, rootKeyId, hosts }, unshown }
  })

interface SsbrokerRoute {
  readonly url: string
  readonly broker: string
  readonly method: string
  readonly resource: string
  readonly id: string | undefined
}

const readRoute = (call: AuthorizeRequest): Read<SsbrokerRoute> => {
  const m = /^https:\/\/([^/?#]+)(\/[^?#]*)?(\?[^#]*)?(#.*)?$/.exec(call.url)
  if (m === null || m[1] === undefined) return Result.fail({ code: "bad_url", message: "the request URL is not a valid https URL" })
  if (m[4] !== undefined) return Result.fail({ code: "bad_url", message: "the request URL must not carry a #fragment" })
  const broker = m[1].toLowerCase().replace(/:443$/, "")
  if (!isSsbrokerHost(broker)) return Result.fail({ code: "wrong_host", message: "the ssbroker gate takes a broker's admin host by its DNS name, with no port" })
  const read = readPath(m[2] ?? "/", false)
  if (Result.isFailure(read)) return Result.fail({ code: "bad_path", message: read.failure.message })
  const [version, admin, resource, id, ...rest] = read.success
  if (version !== "v1" || admin !== "admin" || resource === undefined || rest.length > 0) {
    return Result.fail({ code: "bad_path", message: "the ssbroker gate serves only the broker's /v1/admin/ routes" })
  }
  const method = call.method.toUpperCase()
  if (method !== "GET" && m[3] !== undefined) {
    return Result.fail({ code: "bad_url", message: "write calls to the ssbroker gate take no query string" })
  }
  return Result.succeed({ url: `https://${broker}${plainPath(read.success)}`, broker, method, resource, id })
}

const readable = (route: SsbrokerRoute): boolean =>
  route.id === undefined
    ? ["machines", "audit", "directory", "pending-devices"].includes(route.resource)
    : ["machines", "pending-devices"].includes(route.resource)

/** Classifies one call to a broker's admin API. */
export const classifySsbroker = (
  call: AuthorizeRequest,
): Effect.Effect<{ readonly url: string; readonly actions: ReadonlyArray<SsbrokerCallAction> }, SsbrokerUnclassified> =>
  Effect.gen(function* () {
    const route = yield* Effect.fromResult(readRoute(call))
    const { broker, method, resource, id, url } = route
    const one = (action: Omit<SsbrokerCallAction, "broker" | "unresolved">) => ({ url, actions: [{ ...action, unresolved: [], broker }] as const })

    if (method === "GET" && readable(route)) {
      return one({ action: "broker.read", targets: { broker }, unnamed: [], unshown: [] })
    }
    if (method === "POST" && id === undefined && resource === "enroll") {
      const body = yield* Effect.fromResult(Result.flatMap(readBody(call, "enroll"), readEnroll))
      const keyId = yield* keyIdOf(body.keyText)
      const enrollment = { ...body.enrollment, keyId }
      return one({
        action: "broker.machine.enroll",
        targets: { broker, host: body.host, tier: enrollment.tier },
        unnamed: [],
        host: body.host,
        enrollment,
        unshown: body.unshown,
      })
    }
    if (method === "POST" && id === undefined && resource === "revoke") {
      const body = yield* Effect.fromResult(readBody(call, "revoke"))
      const host = yield* Effect.fromResult(readHostId(body["host_id"], "host_id"))
      const statedTier = body["tier"] === undefined || body["tier"] === null ? undefined : yield* Effect.fromResult(readTier(body["tier"], "tier"))
      return one({
        action: "broker.machine.revoke",
        targets: { broker, host },
        unnamed: ssbrokerUnnamedTargets("broker.machine.revoke"),
        host,
        ...(statedTier === undefined ? {} : { statedTier }),
        unshown: unshownMembers(body, ["host_id", "tier"]),
      })
    }
    if (method === "POST" && id === undefined && resource === "directory") {
      const { directory: read, unshown } = yield* Effect.fromResult(Result.flatMap(readBody(call, "directory"), readDirectory))
      const hosts = yield* Effect.forEach(read.hosts, ({ keyText, ...host }) => Effect.map(keyIdOf(keyText), (keyId) => ({ ...host, keyId })))
      const directory = { ...read, hosts }
      return one({ action: "broker.directory.publish", targets: { broker }, unnamed: ssbrokerUnnamedTargets("broker.directory.publish"), directory, unshown })
    }
    if (method === "DELETE" && id !== undefined && resource === "pending-devices") {
      if (!deviceId.test(id)) {
        return yield* Effect.fail<SsbrokerUnclassified>({
          code: "bad_path",
          message: "a pending device's id is dev- and 8 lowercase hex characters; GET /v1/admin/pending-devices lists them",
        })
      }
      return one({ action: "broker.pending_device.delete", targets: { broker }, unnamed: [], device: id, unshown: unshownOfBody(call, []) })
    }
    return yield* Effect.fail<SsbrokerUnclassified>({
      code: "bad_path",
      message: `the ssbroker gate does not know ${method} ${plainPath(["v1", "admin", resource, ...(id === undefined ? [] : [id])])}. It takes GET of machines, audit, directory and pending-devices, POST of enroll, revoke and directory, and DELETE of one pending device`,
    })
  })
