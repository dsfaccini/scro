/**
 * The Cloudflare gate's lookups (`docs/design/cloudflare.md` §8.4): what the
 * gate reads on Cloudflare through the read-through fetch
 * (`proxy/docs/seam.md` §2) before a rule can match, with the one credential
 * the call would use, so a lookup never reaches a zone the call's own token
 * cannot.
 *
 * - **What each reads.** A zone's name and account (`GET /zones/{zone_id}`),
 *   cached for the process's lifetime per credential and credential stamp,
 *   since a zone id names one zone for life; a DNS record before a write by
 *   id; a Workers v2 Worker's name; a Worker's settings, for the bindings a
 *   deploy keeps and whether a deleted Worker implements Durable Objects.
 *   Each is one `GET` of `cloudflareFetchPaths`, built from path values
 *   checked to need no escaping.
 * - **What each fills.** The zone qualifies a relative record name (`@` is
 *   the apex) and names the account of a zone route; the record before the
 *   write is the second name and type a rule must match; the kept bindings
 *   decide `secretBindings`; a deleted Worker that implements a Durable
 *   Object is `store.destroy`.
 * - **Fail closed.** A lookup that fails, whatever the reason, leaves what
 *   it would fill unknown, which a rule reads as doubt (§8.4), and a message
 *   on the action: the approval cannot show it, so an ask is denied. A
 *   delete whose settings could not be read is `store.destroy`, since it may
 *   destroy a Durable Object. An answer signed with another credential stamp
 *   than the call's fails. A settings `404` whose every error is Cloudflare's
 *   `10007` or `10222` reads as no live Worker: a first deploy keeps no
 *   binding.
 * - **One candidate.** A call that needs a lookup and offers several
 *   candidates is unclassified: the gate cannot tell which credential the
 *   lookup may read with.
 */
import { Context, Effect, Result, Schema } from "effect"
import type { AuthorizeRequest } from "../authorize-request"
import type { ClassifiedCall, Unclassified } from "../gate-module"
import { decodeUtf8, isJsonObject, type JsonValue, parseStrictJsonText } from "../github/classify/json"
import {
  type CloudflareAction,
  type CloudflareBinding,
  type CloudflareLookup,
  type CloudflareRecord,
  type CloudflareTargetKind,
  classifyCloudflareCall,
  cloudflareSecretBindingTypes,
  cloudflareStoreBindingTypes,
  cloudflarePlainBindingTypes,
  hostInZone,
} from "./classify"
import { unclassified } from "./match"
import { cloudflareHost } from "./read"

const api = `https://${cloudflareHost}/client/v4`

/** A lookup URL's path, for a message. */
const pathOf = (url: string): string => (url.startsWith(`https://${cloudflareHost}`) ? url.slice(`https://${cloudflareHost}`.length) : url)

// ---------------------------------------------------------------- the resolver

/** Cloudflare's answer, as the proxy process relays it inside its envelope. */
export interface CloudflareLookupAnswer {
  readonly status: number
  readonly body: Uint8Array
  /** The credential stamp of the token the proxy process attached (`credential_stamp`, seam §2). */
  readonly stamp?: string
}

/** Why a lookup gave no answer. `detail` names the lookup and a status or a Cloudflare error code, never a body or a secret. */
export class CloudflareLookupFailed extends Schema.TaggedError<CloudflareLookupFailed>()("CloudflareLookupFailed", { detail: Schema.String }) {}

/** A zone as its lookup names it. */
export interface CloudflareZone {
  /** Lower case, no trailing dot. */
  readonly name: string
  readonly account: string
}

/** The zones the gate has read, by credential, credential stamp and zone id. */
export interface CloudflareZoneCache {
  readonly get: (key: string) => CloudflareZone | undefined
  readonly set: (key: string, zone: CloudflareZone) => void
}

/** A zone cache of at most `max` zones; past it, the oldest read leaves first. */
export const makeCloudflareZoneCache = (max = 10_000): CloudflareZoneCache => {
  const zones = new Map<string, CloudflareZone>()
  return {
    get: (key) => zones.get(key),
    set: (key, zone) => {
      zones.delete(key)
      zones.set(key, zone)
      for (const oldest of zones.keys()) {
        if (zones.size <= max) break
        zones.delete(oldest)
      }
    },
  }
}

/** Default TTL (5 minutes) and max entries (1,000) for the advisory D1 database name cache. */
const defaultD1NameCacheTtlMs = 5 * 60_000
const defaultD1NameCacheMax = 1_000

/** A bounded short-TTL cache of advisory D1 database names, keyed by credential, stamp, account and database id. */
export interface CloudflareD1NameCache {
  readonly get: (key: string, now?: number) => string | undefined
  readonly set: (key: string, name: string, now?: number) => void
}

/** Creates a bounded short-TTL D1 database name cache; evicts oldest entries past `max`. */
export const makeCloudflareD1NameCache = (
  max = defaultD1NameCacheMax,
  ttlMs = defaultD1NameCacheTtlMs,
): CloudflareD1NameCache => {
  const entries = new Map<string, { readonly name: string; readonly expiresAt: number }>()
  return {
    get: (key, now = Date.now()) => {
      const entry = entries.get(key)
      if (entry === undefined) return undefined
      if (now >= entry.expiresAt) {
        entries.delete(key)
        return undefined
      }
      return entry.name
    },
    set: (key, name, now = Date.now()) => {
      if (max <= 0 || ttlMs <= 0) return
      entries.delete(key)
      entries.set(key, { name, expiresAt: now + ttlMs })
      for (const oldest of entries.keys()) {
        if (entries.size <= max) break
        entries.delete(oldest)
      }
    },
  }
}

/**
 * The Cloudflare gate's resolver: one read-through fetch `GET` with a
 * credential, and the zones read so far. The live one sends the envelope to
 * the proxy process's fetch listener
 * (`apps/web/src/server/cloudflare/read-through.ts`); tests answer from a fake.
 */
export class CloudflareResolver extends Context.Service<
  CloudflareResolver,
  {
    readonly fetch: (credentialId: string, url: string) => Effect.Effect<CloudflareLookupAnswer, CloudflareLookupFailed>
    readonly zones: CloudflareZoneCache
    /** Optional bounded short-TTL cache for ask-only advisory D1 database name lookups. */
    readonly d1Names?: CloudflareD1NameCache
  }
>()("@scro/core/cloudflare/CloudflareResolver") {}

/** A resolver that fails every lookup: no proxy process to read through. */
export const unavailableCloudflareResolver: CloudflareResolver["Service"] = CloudflareResolver.of({
  fetch: (_credentialId, url) => Effect.fail(new CloudflareLookupFailed({ detail: `${pathOf(url)}: scro reads nothing through the proxy process` })),
  zones: makeCloudflareZoneCache(0),
})

// ---------------------------------------------------------------- what the proxy process must allow

/**
 * The paths the gate `GET`s, for `SCRO_PROXY_GATE_CLOUDFLARE_FETCH_PATHS`:
 * a zone, a DNS record by id, a Workers v2 Worker, and a Worker's, a
 * dispatch script's or a legacy service environment's settings; and the
 * accounts a token reaches, which the store choice reads (`store-choice.ts`)
 * and no call does. The settings answer holds the values of plain-text and
 * JSON bindings, never a secret's: the gate reads only each binding's type
 * and name. The list joins `deploy/proxy-gate.env.example` with the preset's
 * gate: the proxy process refuses the setting of a gate no preset names.
 */
export const cloudflareFetchPaths: ReadonlyArray<string> = [
  "/client/v4/zones/*",
  "/client/v4/zones/*/dns_records/*",
  "/client/v4/accounts/*/workers/workers/*",
  "/client/v4/accounts/*/workers/scripts/*/settings",
  "/client/v4/accounts/*/workers/dispatch/namespaces/*/scripts/*/settings",
  "/client/v4/accounts/*/workers/services/*/environments/*/settings",
  "/client/v4/accounts/*/d1/database/*",
  "/client/v4/accounts",
]

/** A path value the gate sends as it is: nothing to escape, never `.` or `..`. */
const plainSegment = /^[A-Za-z0-9_-]{1,255}$/

/** The URL of a lookup, or why scro cannot send it. */
const lookupUrl = (segments: ReadonlyArray<string>): Result.Result<string, string> =>
  segments.every((s, i) => i % 2 === 0 || plainSegment.test(s))
    ? Result.succeed(`${api}/${segments.join("/")}`)
    : Result.fail("a name scro cannot send to Cloudflare")

/** The settings URL of a Worker by name: `api`, a dispatch script `{namespace}/{script}`, or a service environment. */
const settingsUrl = (account: string, worker: string, environment: string | undefined): Result.Result<string, string> => {
  const parts = worker.split("/")
  const [namespace, script] = parts
  if (environment !== undefined) return lookupUrl(["accounts", account, "workers/services", worker, "environments", environment, "settings"])
  if (parts.length === 2 && namespace !== undefined && script !== undefined) {
    return lookupUrl(["accounts", account, "workers/dispatch/namespaces", namespace, "scripts", script, "settings"])
  }
  return lookupUrl(["accounts", account, "workers/scripts", worker, "settings"])
}

// ---------------------------------------------------------------- answers

type Looked<A> = { readonly _tag: "Found"; readonly value: A } | { readonly _tag: "None" } | { readonly _tag: "Failed"; readonly detail: string }

const found = <A>(value: A): Looked<A> => ({ _tag: "Found", value })
const failed = (detail: string): Looked<never> => ({ _tag: "Failed", detail })

/**
 * Cloudflare's codes for no live Worker, as its settings `404` answers them
 * (verified in the dogfood, `docs/design/cloudflare.md` §10): `10007`, "This
 * Worker does not exist on your account.", and `10222`, "This Worker has no
 * versions, which means this Worker has no content or versioned settings.",
 * for the Worker the assets upload session of a first deploy creates.
 */
const noLiveWorker: ReadonlySet<number> = new Set([10007, 10222])

/** The error codes of a v4 envelope, or `undefined` when it names none or is not one. */
const errorCodes = (body: JsonValue): ReadonlyArray<number> | undefined => {
  if (!isJsonObject(body) || !Array.isArray(body.errors) || body.errors.length === 0) return undefined
  const codes = body.errors.map((e) => (isJsonObject(e) && typeof e.code === "number" ? e.code : undefined))
  return codes.every((c) => c !== undefined) ? codes.flatMap((c) => (c === undefined ? [] : [c])) : undefined
}

/** A short error code to show, or nothing. */
const codeText = (body: JsonValue): string => {
  const codes = errorCodes(body)
  return codes === undefined ? "" : ` (code ${codes.slice(0, 3).join(", ")})`
}

/**
 * Sends one lookup and returns the `result` of a `200` v4 envelope with
 * `success: true`, or "none" for a `404` whose every error code is one of
 * `noneCodes`. Every other answer fails.
 */
const send = (what: string, credentialId: string, url: Result.Result<string, string>, noneCodes: ReadonlySet<number> = new Set()) =>
  Effect.gen(function* () {
    if (Result.isFailure(url)) return failed(`${what}: ${url.failure}`)
    const answer = yield* Effect.result((yield* CloudflareResolver).fetch(credentialId, url.success))
    if (Result.isFailure(answer)) return failed(answer.failure.detail)
    const text = decodeUtf8(answer.success.body)
    const parsed = text === undefined ? undefined : parseStrictJsonText(text)
    const body = parsed !== undefined && Result.isSuccess(parsed) ? parsed.success : undefined
    const { status } = answer.success
    if (status === 200 && isJsonObject(body) && body.success === true && isJsonObject(body.result)) return found(body.result)
    if (status === 404 && body !== undefined && errorCodes(body)?.every((c) => noneCodes.has(c)) === true) return { _tag: "None" } satisfies Looked<never>
    return failed(`Cloudflare answered ${what} with ${status}${body === undefined ? "" : codeText(body)}`)
  })

const stringOf = (value: JsonValue | undefined): string | undefined => (typeof value === "string" && value !== "" ? value : undefined)

/** A DNS name as the gate compares names (`classify.ts` `dnsName`): printable ASCII, lower case, no trailing dot. */
const dnsName = (value: JsonValue | undefined): string | undefined => {
  const name = stringOf(value)
  return name !== undefined && /^[\x21-\x7e]+$/.test(name) ? name.toLowerCase().replace(/\.$/, "") : undefined
}

const zoneOf = (result: Record<string, JsonValue>, zoneId: string): Looked<CloudflareZone> => {
  const name = dnsName(result.name)
  const account = isJsonObject(result.account) ? stringOf(result.account.id) : undefined
  if (result.id !== zoneId || name === undefined || account === undefined) return failed("Cloudflare's zone answer does not read")
  return found({ name, account })
}

const recordOf = (result: Record<string, JsonValue>, recordId: string): Looked<CloudflareRecord> => {
  const name = dnsName(result.name)
  const type = stringOf(result.type)
  const content = result.content
  const proxied = result.proxied
  if (result.id !== recordId || name === undefined || type === undefined || !/^[A-Za-z0-9]{1,16}$/.test(type)) return failed("Cloudflare's DNS record answer does not read")
  return found({
    id: recordId,
    name,
    type: type.toUpperCase(),
    ...(typeof content === "string" ? { content } : {}),
    ...(typeof proxied === "boolean" ? { proxied } : {}),
  })
}

/** A live Worker's bindings: each one's type and name, and the script a Durable Object binding names. */
interface LiveBinding extends CloudflareBinding {
  readonly scriptName?: string
}

const bindingsOf = (result: Record<string, JsonValue>): Looked<ReadonlyArray<LiveBinding>> => {
  const list = result.bindings ?? []
  if (!Array.isArray(list)) return failed("Cloudflare's settings answer does not read")
  const out: Array<LiveBinding> = []
  for (const b of list) {
    const type = isJsonObject(b) ? stringOf(b.type) : undefined
    if (!isJsonObject(b) || type === undefined) return failed("Cloudflare's settings answer names a binding without a type")
    const scriptName = stringOf(b.script_name)
    out.push({ type, name: typeof b.name === "string" ? b.name : "", ...(scriptName === undefined ? {} : { scriptName }) })
  }
  return found(out)
}

// ---------------------------------------------------------------- the lookups of one call

/** What the lookups of one call read, by lookup. */
interface Read {
  readonly zones: ReadonlyMap<string, Looked<CloudflareZone>>
  readonly records: ReadonlyMap<string, Looked<CloudflareRecord>>
  readonly workers: ReadonlyMap<string, Looked<string>>
  /** `None`: no live Worker. */
  readonly settings: ReadonlyMap<string, Looked<ReadonlyArray<LiveBinding>>>
}

const settingsKey = (lookup: Extract<CloudflareLookup, { readonly kind: "worker-settings" }>): string => JSON.stringify(lookup)

const lookUpZone = (credentialId: string, stamp: string, zoneId: string) =>
  Effect.gen(function* () {
    const { zones } = yield* CloudflareResolver
    const key = `${credentialId}\u0000${stamp}\u0000${zoneId}`
    const cached = zones.get(key)
    if (cached !== undefined) return found(cached)
    const answer = yield* send("the zone lookup", credentialId, lookupUrl(["zones", zoneId]))
    const zone = answer._tag === "Found" ? zoneOf(answer.value, zoneId) : answer._tag === "None" ? failed("no zone") : answer
    if (zone._tag === "Found") zones.set(key, zone.value)
    return zone
  })

const lookUpRecord = (credentialId: string, zoneId: string, recordId: string) =>
  Effect.map(send("the DNS record lookup", credentialId, lookupUrl(["zones", zoneId, "dns_records", recordId])), (answer) =>
    answer._tag === "Found" ? recordOf(answer.value, recordId) : answer._tag === "None" ? failed("no record") : answer,
  )

const lookUpWorker = (credentialId: string, account: string, workerId: string) =>
  Effect.map(send("the Worker lookup", credentialId, lookupUrl(["accounts", account, "workers/workers", workerId])), (answer): Looked<string> => {
    if (answer._tag !== "Found") return answer._tag === "None" ? failed("no Worker") : answer
    const name = stringOf(answer.value.name)
    return name !== undefined && plainSegment.test(name) ? found(name) : failed("Cloudflare's Worker answer names no name scro can send")
  })

const lookUpSettings = (credentialId: string, account: string, worker: string, environment: string | undefined) =>
  Effect.map(send("the Worker settings lookup", credentialId, settingsUrl(account, worker, environment), noLiveWorker), (answer) =>
    answer._tag === "Found" ? bindingsOf(answer.value) : answer,
  )

/** Runs every lookup of the call once, the Workers v2 names before the settings that need them. */
const readAll = (credentialId: string, stamp: string, lookups: ReadonlyArray<CloudflareLookup>) =>
  Effect.gen(function* () {
    const zones = new Map<string, Looked<CloudflareZone>>()
    const records = new Map<string, Looked<CloudflareRecord>>()
    const workers = new Map<string, Looked<string>>()
    const settings = new Map<string, Looked<ReadonlyArray<LiveBinding>>>()
    yield* Effect.forEach(
      lookups,
      (l) => {
        switch (l.kind) {
          case "zone":
            return Effect.map(lookUpZone(credentialId, stamp, l.zoneId), (z) => void zones.set(l.zoneId, z))
          case "dns-record":
            return Effect.map(lookUpRecord(credentialId, l.zoneId, l.recordId), (r) => void records.set(`${l.zoneId}/${l.recordId}`, r))
          case "worker":
            return Effect.map(lookUpWorker(credentialId, l.account, l.workerId), (w) => void workers.set(`${l.account}/${l.workerId}`, w))
          case "worker-settings":
            return Effect.void
        }
      },
      { concurrency: 8, discard: true },
    )
    yield* Effect.forEach(
      lookups,
      (l) => {
        if (l.kind !== "worker-settings") return Effect.void
        if ("worker" in l) return Effect.map(lookUpSettings(credentialId, l.account, l.worker, l.environment), (s) => void settings.set(settingsKey(l), s))
        const name = workers.get(`${l.account}/${l.workerId}`) ?? failed("the Worker lookup did not run")
        if (name._tag !== "Found") return Effect.sync(() => void settings.set(settingsKey(l), failed("scro could not read the Worker's name")))
        return Effect.map(lookUpSettings(credentialId, l.account, name.value, undefined), (s) => void settings.set(settingsKey(l), s))
      },
      { concurrency: 8, discard: true },
    )
    return { zones, records, workers, settings } satisfies Read
  })

// ---------------------------------------------------------------- what the lookups fill

/** One action of a call with what its lookups read. */
export interface CloudflareCallAction extends CloudflareAction {
  /** A DNS write or delete by id: the record as Cloudflare has it now. */
  readonly before?: CloudflareRecord
  /** A Worker upload that keeps live bindings: the live Worker's bindings it keeps. */
  readonly kept?: ReadonlyArray<CloudflareBinding>
  /** Why a lookup the action needed failed, as its deny says it; what it would fill is unknown. */
  readonly lookupFailed?: string
}

/** The Cloudflare token permission each lookup needs, for the deny message. */
const permissions: Readonly<Record<CloudflareLookup["kind"], string>> = {
  zone: "Zone Read",
  "dns-record": "DNS Read",
  worker: "Workers Scripts Read",
  "worker-settings": "Workers Scripts Read",
}

const lookupWords: Readonly<Record<CloudflareLookup["kind"], string>> = {
  zone: "the zone's name",
  "dns-record": "the DNS record as it is now",
  worker: "the Worker's name",
  "worker-settings": "the Worker's live bindings",
}

/** The deny message of an action whose lookup failed: what scro could not read, why, and the token permission it needs. */
const notShown = (action: CloudflareAction, kind: CloudflareLookup["kind"], detail: string): string =>
  [
    `scro: denied ${action.action} (${action.operationId}): scro could not read ${lookupWords[kind]} on Cloudflare, so the approval cannot show what the request changes (${detail})`,
    `If it exists, Cloudflare or the proxy process did not answer: send the same request again in a minute, and tell the person if it fails again. The token scro holds needs ${permissions[kind]}.`,
  ].join("\n")

/** A record name as Cloudflare stores it in `zone`: `@` is the apex, and a name outside the zone is relative to it. */
export const qualifiedName = (name: string, zone: string): string =>
  name === "@" ? zone : name === zone || name.endsWith(`.${zone}`) ? name : `${name}.${zone}`

const isKnownBinding = (type: string) => cloudflareSecretBindingTypes.has(type) || cloudflareStoreBindingTypes.has(type) || cloudflarePlainBindingTypes.has(type)

/** Whether a live Worker implements a Durable Object: a namespace binding that names no other script. */
const implementsDurableObjects = (bindings: ReadonlyArray<LiveBinding>, worker: string): boolean =>
  bindings.some((b) => b.type === "durable_object_namespace" && (b.scriptName === undefined || b.scriptName === worker.split("/").at(-1)))

/** Why an action's claimed `zone_name` or route host conflicts with the authoritative zone returned by Cloudflare, or `undefined` when consistent. */
const zoneConflictMessage = (action: CloudflareAction, resolvedZoneName: string): string | undefined => {
  if ((action.routeZoneNames ?? []).some((claimed) => claimed !== resolvedZoneName)) {
    return `scro: denied ${action.action} (${action.operationId}): the request's zone_name does not match the zone Cloudflare returned for zone_id`
  }
  if ((action.routeHosts ?? []).some((host) => !hostInZone(host, resolvedZoneName))) {
    return `scro: denied ${action.action} (${action.operationId}): the request's hostname or pattern does not belong to the zone Cloudflare returned for zone_id`
  }
  return undefined
}

const resolveAction = (action: CloudflareAction, read: Read): Result.Result<CloudflareCallAction, Unclassified> => {
  const unresolved = new Set<CloudflareTargetKind>(action.unresolved)
  const unknown = new Set<CloudflareTargetKind>(action.unknown)
  const failures: Array<string> = []
  const fail = (kind: CloudflareLookup["kind"], detail: string, ...targets: ReadonlyArray<CloudflareTargetKind>) => {
    failures.push(notShown(action, kind, detail))
    for (const t of targets) unknown.add(t)
  }
  let { account, zone, resource } = action
  let name: CloudflareAction["action"] = action.action
  let before: CloudflareRecord | undefined
  let kept: ReadonlyArray<CloudflareBinding> | undefined
  let worker = action.worker

  if (action.zoneId !== undefined && unresolved.delete("zone")) {
    const z = read.zones.get(action.zoneId) ?? failed("the zone lookup did not run")
    if (z._tag === "Found") {
      if (account !== undefined && z.value.account !== account) {
        fail("zone", "the zone belongs to another account", "zone")
      } else {
        const conflict = zoneConflictMessage(action, z.value.name)
        if (conflict !== undefined) return Result.fail(unclassified("bad-value", conflict))
        zone = z.value.name
        account ??= z.value.account
      }
    } else {
      const targets: Array<CloudflareTargetKind> = account === undefined ? ["zone", "account"] : ["zone"]
      fail("zone", z._tag === "Failed" ? z.detail : "no zone", ...targets)
    }
  }
  for (const l of action.lookups) {
    if (l.kind !== "worker" || !unresolved.delete("resource")) continue
    const w = read.workers.get(`${l.account}/${l.workerId}`) ?? failed("the Worker lookup did not run")
    if (w._tag === "Found") resource = `worker/${w.value}`
    else fail("worker", w._tag === "Failed" ? w.detail : "no Worker", "resource")
  }
  if (unresolved.delete("record")) {
    const byId = action.lookups.find((l) => l.kind === "dns-record")
    const looked = byId?.kind === "dns-record" ? (read.records.get(`${byId.zoneId}/${byId.recordId}`) ?? failed("the DNS record lookup did not run")) : undefined
    if (looked?._tag === "Found") before = looked.value
    else if (looked !== undefined) fail("dns-record", looked._tag === "Failed" ? looked.detail : "no record", "record")
    const after = action.record?.name
    const named = after !== undefined && zone !== undefined && !unknown.has("zone") ? qualifiedName(after, zone) : undefined
    if (after !== undefined && named === undefined) unknown.add("record")
    const recordName = named ?? before?.name
    resource = unknown.has("record") || recordName === undefined ? undefined : `record/${recordName}`
    if (resource === undefined) unknown.add("record")
  }
  const settingsLookup = action.lookups.find((l) => l.kind === "worker-settings")
  const settings = settingsLookup?.kind === "worker-settings" ? (read.settings.get(settingsKey(settingsLookup)) ?? failed("the settings lookup did not run")) : undefined
  const liveName = resource?.startsWith("worker/") === true ? resource.slice("worker/".length) : ""
  if (unresolved.delete("secretBindings") && worker !== undefined) {
    if (settings?._tag === "Failed" || settings === undefined) {
      fail("worker-settings", settings?._tag === "Failed" ? settings.detail : "no lookup", "secretBindings")
      worker = { ...worker, secretBindings: undefined }
    } else {
      const live = settings._tag === "Found" ? settings.value : []
      const { keeps } = worker
      const inherited = new Set(worker.bindings.filter((b) => b.type === "inherit").map((b) => b.name))
      const keptNow = live.filter((b) => keeps === "all" || keeps.includes(b.type) || inherited.has(b.name))
      kept = keptNow.map(({ type, name: n }) => ({ type, name: n }))
      const secret = worker.secretBindings === true || keptNow.some((b) => cloudflareSecretBindingTypes.has(b.type))
      const doubt = keptNow.some((b) => !isKnownBinding(b.type))
      worker = { ...worker, secretBindings: secret ? true : doubt ? undefined : false }
      if (worker.secretBindings === undefined) unknown.add("secretBindings")
    }
  }
  if (unresolved.delete("durableObjects")) {
    if (settings?._tag === "Failed" || settings === undefined) {
      fail("worker-settings", settings?._tag === "Failed" ? settings.detail : "no lookup")
      name = "store.destroy"
    } else if (settings._tag === "Found" && implementsDurableObjects(settings.value, liveName)) name = "store.destroy"
  }
  const out: CloudflareCallAction = {
    ...action,
    action: name,
    account,
    zone,
    resource,
    ...(worker === undefined ? {} : { worker }),
    unknown: [...unknown],
    unresolved: [...unresolved],
    ...(before === undefined ? {} : { before }),
    ...(kept === undefined ? {} : { kept }),
    ...(failures.length === 0 ? {} : { lookupFailed: failures.join("\n") }),
  }
  return Result.succeed(out)
}

/**
 * The resolver as one call's lookups see it: an answer with another
 * credential stamp than the call's, or with none, fails the lookup, so a
 * token sealed again between the authorize call and a lookup never feeds a
 * rule another token's zone.
 */
/** Account id format for D1 metadata lookup URLs. */
const hexAccountPattern = /^[0-9a-f]{32}$/

/** Control, Unicode format (invisible/bidi), or line/paragraph separator characters refused in untrusted D1 display names. */
const unsafeDisplayNameChar = /[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/u

/** Maximum length for an advisory D1 database display name. */
const maxD1DisplayNameLength = 128

/**
 * Validates and sanitizes an advisory D1 database metadata response.
 * Requires `result.uuid === databaseId`, non-empty string `name`, no control
 * or invisible format characters, and length <= 128. Never fails closed.
 */
const d1NameOf = (result: Record<string, JsonValue>, databaseId: string): string | undefined => {
  if (result.uuid !== databaseId) return undefined
  const raw = stringOf(result.name)
  if (raw === undefined || unsafeDisplayNameChar.test(raw)) return undefined
  const trimmed = raw.trim()
  if (trimmed === "" || trimmed.length > maxD1DisplayNameLength) return undefined
  return trimmed
}

/**
 * Ask-only advisory D1 database name lookup (`GET /accounts/{account}/d1/database/{databaseId}`).
 * Uses `stampedResolver` and a bounded short-TTL cache. Soft-fails to `undefined` on any error,
 * status, UUID/stamp mismatch, invalid JSON, or deceptive name character. Never sets `lookupFailed`
 * or alters `action.resource`.
 */
export const resolveCloudflareD1Name = (
  call: AuthorizeRequest,
  account: string | undefined,
  databaseId: string | undefined,
): Effect.Effect<string | undefined, never, CloudflareResolver> =>
  Effect.gen(function* () {
    if (account === undefined || !hexAccountPattern.test(account)) return undefined
    if (databaseId === undefined || !plainSegment.test(databaseId)) return undefined
    const [credentialId] = call.credential_ids
    if (credentialId === undefined || call.credential_ids.length !== 1) return undefined
    const stamp = call.credential_stamps[credentialId]
    if (stamp === undefined || stamp === "") return undefined
    const baseResolver = yield* CloudflareResolver
    const cacheKey = `${credentialId}\u0000${stamp}\u0000${account}\u0000${databaseId}`
    const cached = baseResolver.d1Names?.get(cacheKey)
    if (cached !== undefined) return cached
    const url = lookupUrl(["accounts", account, "d1/database", databaseId])
    const resolver = stampedResolver(baseResolver, stamp)
    const answer = yield* Effect.provideService(send("the D1 database name lookup", credentialId, url), CloudflareResolver, resolver)
    if (answer._tag !== "Found") return undefined
    const name = d1NameOf(answer.value, databaseId)
    if (name !== undefined) baseResolver.d1Names?.set(cacheKey, name)
    return name
  })

const stampedResolver = (resolver: CloudflareResolver["Service"], stamp: string | undefined): CloudflareResolver["Service"] =>
  CloudflareResolver.of({
    zones: resolver.zones,
    ...(resolver.d1Names === undefined ? {} : { d1Names: resolver.d1Names }),
    fetch: (credentialId, url) =>
      Effect.flatMap(resolver.fetch(credentialId, url), (answer) =>
        stamp !== undefined && answer.stamp === stamp
          ? Effect.succeed(answer)
          : Effect.fail(new CloudflareLookupFailed({ detail: `the answer to ${pathOf(url)} was signed with another credential stamp than the call's` })),
      ),
  })

/** The message of a call that needs a lookup and offers several candidates. */
export const severalCredentialsMessage = (candidates: ReadonlyArray<string>): string =>
  `scro: denied a call with several Cloudflare credentials (${candidates.join(", ")}): scro looks up what the request names with the one credential it goes out with\nSend the placeholder of one credential as the bearer token, and tell the person if this persists.`

/**
 * The Cloudflare gate's classifier with its lookups: classifies the call,
 * runs each lookup it needs once with the call's one candidate, each answer
 * checked against the call's credential stamp, and fills each action from
 * what they read.
 */
export const classifyCloudflareWithLookups = (call: AuthorizeRequest): Effect.Effect<ClassifiedCall<CloudflareCallAction>, Unclassified, CloudflareResolver> =>
  Effect.gen(function* () {
    const classified = yield* Effect.fromResult(classifyCloudflareCall(call))
    if (classified.lookups.length === 0) return { url: classified.url, actions: classified.actions }
    const [credentialId] = call.credential_ids
    if (credentialId === undefined || call.credential_ids.length !== 1) return yield* Effect.fail(unclassified("several-credentials", severalCredentialsMessage(call.credential_ids)))
    const stamp = call.credential_stamps[credentialId] ?? ""
    const resolver = stampedResolver(yield* CloudflareResolver, call.credential_stamps[credentialId])
    const read = yield* Effect.provideService(readAll(credentialId, stamp, classified.lookups), CloudflareResolver, resolver)
    const actions = yield* Effect.forEach(classified.actions, (a) => Effect.fromResult(resolveAction(a, read)))
    return { url: classified.url, actions }
  })
