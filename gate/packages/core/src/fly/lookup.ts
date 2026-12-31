/**
 * The Fly gate's lookups (`docs/design/fly.md` §6.3): what the gate reads on
 * the Machines API through the read-through fetch (`proxy/docs/seam.md` §2)
 * before a rule can match, with the one credential the call would use.
 *
 * - **What each reads.** An app's org (`GET /v1/apps/{app_name}`,
 *   `organization.slug`), cached per credential and credential stamp for
 *   five minutes, since an app moves between orgs outside scro; a
 *   volume's snapshots (`GET /v1/apps/{app_name}/volumes/{volume_id}`,
 *   `auto_backup_enabled`), not cached; and whether an app holds a volume
 *   (`GET /v1/apps/{app_name}/volumes`), not cached.
 * - **Fail closed.** A lookup that fails leaves what it would fill unknown,
 *   which a rule reads as doubt, and a message on the action: the approval
 *   cannot show it, so an ask is denied. A volume destroy whose snapshots
 *   scro could not read, or whose snapshots are off, is `store.destroy`.
 *   So is an app delete, unless every lookup answers and the app holds no
 *   volume: Fly.io deletes an app's volumes and their snapshots with it.
 *   An answer signed with another credential stamp than the call's fails.
 * - **One candidate.** A call that needs a lookup and offers several
 *   candidates is unclassified.
 */
import { Context, Effect, Result, Schema } from "effect"
import type { AuthorizeRequest } from "../authorize-request"
import type { ClassifiedCall, Unclassified } from "../gate-module"
import { decodeUtf8, isJsonObject, type JsonValue, parseStrictJsonText } from "../github/classify/json"
import { type FlyAction, type FlyFinding, type FlyLookup, type FlyTargetKind, classifyFlyCall } from "./classify"
import { flyMachinesHost, unclassified } from "./read"

const api = `https://${flyMachinesHost}`

const pathOf = (url: string): string => (url.startsWith(api) ? url.slice(api.length) : url)

/** The Machines API's answer, as the proxy process relays it. */
export interface FlyLookupAnswer {
  readonly status: number
  readonly body: Uint8Array
  /** The credential stamp of the token the proxy process attached (seam §2). */
  readonly stamp?: string
}

/** Why a lookup gave no answer: the lookup and a status, never a body or a secret. */
export class FlyLookupFailed extends Schema.TaggedError<FlyLookupFailed>()("FlyLookupFailed", { detail: Schema.String }) {}

/** The orgs the gate has read, by credential, credential stamp and app, each with when it was read. */
export interface FlyAppCache {
  readonly get: (key: string, now: number) => string | undefined
  readonly set: (key: string, org: string, now: number) => void
}

/** How long an app's org stands in the cache. */
export const flyAppCacheMillis = 5 * 60 * 1000

/** An app cache of at most `max` apps; past it, the oldest read leaves first. */
export const makeFlyAppCache = (max = 10_000): FlyAppCache => {
  const apps = new Map<string, { readonly org: string; readonly at: number }>()
  return {
    get: (key, now) => {
      const hit = apps.get(key)
      return hit !== undefined && now - hit.at < flyAppCacheMillis ? hit.org : undefined
    },
    set: (key, org, now) => {
      apps.delete(key)
      apps.set(key, { org, at: now })
      for (const oldest of apps.keys()) {
        if (apps.size <= max) break
        apps.delete(oldest)
      }
    },
  }
}

/**
 * The Fly gate's resolver: one read-through fetch `GET` with a credential,
 * and the apps read so far. The live one sends the envelope to the proxy
 * process's fetch listener (`apps/web/src/server/fly/read-through.ts`).
 */
export class FlyResolver extends Context.Service<
  FlyResolver,
  {
    readonly fetch: (credentialId: string, url: string) => Effect.Effect<FlyLookupAnswer, FlyLookupFailed>
    readonly apps: FlyAppCache
    readonly now: () => number
  }
>()("@scro/core/fly/FlyResolver") {}

/** A resolver that fails every lookup: no proxy process to read through. */
export const unavailableFlyResolver: FlyResolver["Service"] = FlyResolver.of({
  fetch: (_credentialId, url) => Effect.fail(new FlyLookupFailed({ detail: `${pathOf(url)}: scro reads nothing through the proxy process` })),
  apps: makeFlyAppCache(0),
  now: () => Date.now(),
})

/** The paths the gate `GET`s on `api.machines.dev`, for `SCRO_PROXY_GATE_FLY_FETCH_PATHS`. */
export const flyFetchPaths: ReadonlyArray<string> = ["/v1/apps/*", "/v1/apps/*/volumes", "/v1/apps/*/volumes/*", "/v1/tokens/current"]

/** A path value the gate sends as it is: nothing to escape, never `.` or `..`. */
const plainSegment = /^[A-Za-z0-9_-]{1,255}$/

type Looked<A> = { readonly _tag: "Found"; readonly value: A } | { readonly _tag: "Failed"; readonly detail: string }
const found = <A>(value: A): Looked<A> => ({ _tag: "Found", value })
const failed = (detail: string): Looked<never> => ({ _tag: "Failed", detail })

const lookupUrl = (segments: ReadonlyArray<string>): Result.Result<string, string> =>
  segments.every((s) => plainSegment.test(s)) ? Result.succeed(`${api}/v1/${segments.join("/")}`) : Result.fail("a name scro cannot send as it is")

/** Sends one lookup and returns the JSON of a `200` that `accepts` takes. Every other answer fails. */
const sendFor = <A extends JsonValue>(accepts: (body: JsonValue | undefined) => body is A, what: string, credentialId: string, url: Result.Result<string, string>) =>
  Effect.gen(function* () {
    if (Result.isFailure(url)) return failed(`${what}: ${url.failure}`)
    const answer = yield* Effect.result((yield* FlyResolver).fetch(credentialId, url.success))
    if (Result.isFailure(answer)) return failed(answer.failure.detail)
    const text = decodeUtf8(answer.success.body)
    const parsed = text === undefined ? undefined : parseStrictJsonText(text)
    const body: JsonValue | undefined = parsed !== undefined && Result.isSuccess(parsed) ? parsed.success : undefined
    if (answer.success.status === 200 && accepts(body)) return found(body)
    return failed(`Fly.io answered ${what} with ${answer.success.status}`)
  })

/** Sends one lookup and returns the JSON object of a `200`. */
const send = (what: string, credentialId: string, url: Result.Result<string, string>) => sendFor(isJsonObject, what, credentialId, url)

const lookUpApp = (credentialId: string, stamp: string, app: string) =>
  Effect.gen(function* () {
    if (!plainSegment.test(app)) return failed("the app lookup: a name scro cannot send as it is")
    const { apps, now } = yield* FlyResolver
    const key = `${credentialId}\u0000${stamp}\u0000app\u0000${app}`
    const cached = apps.get(key, now())
    if (cached !== undefined) return found(cached)
    const answer = yield* send("the app lookup", credentialId, lookupUrl(["apps", app]))
    if (answer._tag === "Failed") return answer
    const org = answer.value["organization"]
    const slug = isJsonObject(org) && typeof org["slug"] === "string" && plainSegment.test(org["slug"]) ? org["slug"] : undefined
    if (slug === undefined) return failed("Fly.io's app answer names no org slug")
    apps.set(key, slug, now())
    return found(slug)
  })

const lookUpVolume = (credentialId: string, app: string, volumeId: string) =>
  Effect.map(send("the volume lookup", credentialId, lookupUrl(["apps", app, "volumes", volumeId])), (answer): Looked<boolean> => {
    if (answer._tag === "Failed") return answer
    const on = answer.value["auto_backup_enabled"]
    return typeof on === "boolean" ? found(on) : failed("Fly.io's volume answer says nothing of its snapshots")
  })

const isJsonArray = (body: JsonValue | undefined): body is ReadonlyArray<JsonValue> => Array.isArray(body)

/**
 * Whether the app holds a volume. With no `limit` Fly.io answers every volume
 * at once. A volume in `pending_destroy` counts: Fly.io can still
 * recover it for 24 hours after its delete, or for a week after a move to
 * another host, and the app's delete ends that.
 */
const lookUpAppVolumes = (credentialId: string, app: string) =>
  Effect.map(sendFor(isJsonArray, "the volume list lookup", credentialId, lookupUrl(["apps", app, "volumes"])), (answer): Looked<boolean> => {
    if (answer._tag === "Failed") return answer
    const states = answer.value.map((volume) => (isJsonObject(volume) ? volume["state"] : undefined))
    return states.every((state) => typeof state === "string") ? found(states.some((state) => state !== "destroyed")) : failed("Fly.io's volume list holds a volume without a state")
  })

const lookUpPersonalOrg = (credentialId: string, stamp: string) =>
  Effect.gen(function* () {
    const { apps, now } = yield* FlyResolver
    const key = `${credentialId}\u0000${stamp}\u0000personal-org`
    const cached = apps.get(key, now())
    if (cached !== undefined) return found(cached)
    const answer = yield* send("the token org lookup", credentialId, Result.succeed(`${api}/v1/tokens/current`))
    if (answer._tag === "Failed") return answer
    const tokens = answer.value["tokens"]
    if (!Array.isArray(tokens) || tokens.length === 0) return failed("Fly.io's token answer names no tokens")
    const slugs = new Set<string>()
    for (const token of tokens) {
      if (!isJsonObject(token)) return failed("Fly.io's token answer holds a non-object token entry")
      const slug = token["org_slug"]
      if (typeof slug !== "string" || slug === "personal" || !plainSegment.test(slug)) {
        return failed("Fly.io's token answer holds a token without a single org slug")
      }
      slugs.add(slug)
    }
    const [only] = slugs
    if (slugs.size !== 1 || only === undefined) return failed("Fly.io's token answer names no single org slug")
    apps.set(key, only, now())
    return found(only)
  })

interface Read {
  readonly apps: ReadonlyMap<string, Looked<string>>
  readonly volumes: ReadonlyMap<string, Looked<boolean>>
  readonly appVolumes: ReadonlyMap<string, Looked<boolean>>
  readonly personalOrg: Looked<string> | undefined
}

const readAll = (credentialId: string, stamp: string, lookups: ReadonlyArray<FlyLookup>) =>
  Effect.gen(function* () {
    const apps = new Map<string, Looked<string>>()
    const volumes = new Map<string, Looked<boolean>>()
    const appVolumes = new Map<string, Looked<boolean>>()
    let personalOrg: Looked<string> | undefined
    yield* Effect.forEach(
      lookups,
      (l) =>
        l.kind === "app"
          ? Effect.map(lookUpApp(credentialId, stamp, l.app), (o) => void apps.set(l.app, o))
          : l.kind === "volume"
            ? Effect.map(lookUpVolume(credentialId, l.app, l.volumeId), (v) => void volumes.set(`${l.app}/${l.volumeId}`, v))
            : l.kind === "app-volumes"
              ? Effect.map(lookUpAppVolumes(credentialId, l.app), (v) => void appVolumes.set(l.app, v))
              : Effect.map(lookUpPersonalOrg(credentialId, stamp), (o) => {
                  personalOrg = o
                }),
      { concurrency: 4, discard: true },
    )
    return { apps, volumes, appVolumes, personalOrg } satisfies Read
  })

/** One action of a call with what its lookups read. */
export interface FlyCallAction extends FlyAction {
  /** Why a lookup the action needed failed, as its deny says it; what it would fill is unknown. */
  readonly lookupFailed?: string
  /** Set on an app delete whose volume list shows a volume. */
  readonly holdsVolume?: true
}

const lookupWords: Readonly<Record<FlyLookup["kind"], string>> = {
  app: "the app's org",
  volume: "whether the volume's snapshots can restore it",
  "app-volumes": "whether the app holds a volume",
  "personal-org": "the personal org's slug",
}

const notShown = (action: FlyAction, kind: FlyLookup["kind"], detail: string): string =>
  [
    `scro: denied ${action.action} (${action.operationId}): scro could not read ${lookupWords[kind]} on Fly.io, so the approval cannot show what the request changes (${detail})`,
    "If the app exists, Fly.io or the proxy process did not answer: send the same request again in a minute, and tell the person if it fails again.",
  ].join("\n")

const resolveAction = (action: FlyAction, read: Read): { readonly action: FlyCallAction; readonly findings: ReadonlyArray<FlyFinding> } => {
  const unresolved = new Set<FlyTargetKind>(action.unresolved)
  const unknown = new Set<FlyTargetKind>(action.unknown)
  const failures: Array<string> = []
  const findings: Array<FlyFinding> = []
  let { org, orgAlias } = action
  let name = action.action
  let holdsVolume = false
  for (const l of action.lookups) {
    if (l.kind === "app" && unresolved.delete("org")) {
      const o = read.apps.get(l.app) ?? failed("the app lookup did not run")
      if (o._tag === "Found") org = o.value
      else {
        failures.push(notShown(action, "app", o.detail))
        unknown.add("org")
        if (action.action === "app.delete") name = "store.destroy"
      }
    }
    if (l.kind === "personal-org" && unresolved.delete("org")) {
      const o = read.personalOrg
      if (o !== undefined && o._tag === "Found") {
        org = o.value
        orgAlias = undefined
      } else {
        // Leave `lookupFailed` unset so an unresolved `"personal"` alias still asks (fail-closed doubt, no grant).
        unknown.add("org")
      }
    }
    if (l.kind === "volume" && unresolved.delete("snapshots")) {
      const v = read.volumes.get(`${l.app}/${l.volumeId}`) ?? failed("the volume lookup did not run")
      if (v._tag === "Failed") {
        failures.push(notShown(action, "volume", v.detail))
        name = "store.destroy"
      } else if (!v.value) {
        findings.push({ kind: "no-snapshots" })
        name = "store.destroy"
      }
    }
    if (l.kind === "app-volumes" && unresolved.delete("volumes")) {
      const v = read.appVolumes.get(l.app) ?? failed("the volume list lookup did not run")
      if (v._tag === "Failed") failures.push(notShown(action, "app-volumes", v.detail))
      else holdsVolume = v.value
      if (v._tag === "Failed" || holdsVolume) name = "store.destroy"
    }
  }
  const { orgAlias: _dropAlias, ...rest } = action
  return {
    action: {
      ...rest,
      action: name,
      org,
      ...(orgAlias === undefined ? {} : { orgAlias }),
      unknown: [...unknown],
      unresolved: [...unresolved],
      ...(failures.length === 0 ? {} : { lookupFailed: failures.join("\n") }),
      ...(holdsVolume ? { holdsVolume } : {}),
    },
    findings,
  }
}

const stampedResolver = (resolver: FlyResolver["Service"], stamp: string | undefined): FlyResolver["Service"] =>
  FlyResolver.of({
    apps: resolver.apps,
    now: resolver.now,
    fetch: (credentialId, url) =>
      Effect.flatMap(resolver.fetch(credentialId, url), (answer) =>
        stamp !== undefined && answer.stamp === stamp
          ? Effect.succeed(answer)
          : Effect.fail(new FlyLookupFailed({ detail: `the answer to ${pathOf(url)} was signed with another credential stamp than the call's` })),
      ),
  })

/** The message of a call that needs a lookup and offers several candidates. */
export const severalFlyCredentialsMessage = (candidates: ReadonlyArray<string>): string =>
  `scro: denied a call with several Fly.io credentials (${candidates.join(", ")}): scro looks up what the request names with the one credential it goes out with\nSend the placeholder of one credential as the token, and tell the person if this persists.`

/** A call's actions with what its lookups read, and the findings they add. */
export interface FlyResolvedCall extends ClassifiedCall<FlyCallAction> {
  readonly findings: ReadonlyArray<FlyFinding>
}

/** The Fly classifier with its lookups: each lookup once, with the call's one candidate, each answer checked against the call's credential stamp. */
export const classifyFlyWithLookups = (call: AuthorizeRequest & { readonly body_streamed?: boolean }): Effect.Effect<FlyResolvedCall, Unclassified, FlyResolver> =>
  Effect.gen(function* () {
    const classified = yield* Effect.fromResult(classifyFlyCall(call))
    if (classified.lookups.length === 0) return { url: classified.url, actions: classified.actions, findings: classified.findings }
    const [credentialId] = call.credential_ids
    if (credentialId === undefined || call.credential_ids.length !== 1) return yield* Effect.fail(unclassified("several-credentials", severalFlyCredentialsMessage(call.credential_ids)))
    const stamp = call.credential_stamps[credentialId] ?? ""
    const resolver = stampedResolver(yield* FlyResolver, call.credential_stamps[credentialId])
    const read = yield* Effect.provideService(readAll(credentialId, stamp, classified.lookups), FlyResolver, resolver)
    const resolved = classified.actions.map((a) => resolveAction(a, read))
    return { url: classified.url, actions: resolved.map((r) => r.action), findings: [...classified.findings, ...resolved.flatMap((r) => r.findings)] }
  })
