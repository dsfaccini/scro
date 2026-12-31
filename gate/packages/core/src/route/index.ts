/**
 * The generic gate (`"route"`,
 * `docs/design/credential-prompts.md` §6): handles requests that match a
 * credential's ask rules when the credential carries no service gate.
 *
 * It classifies nothing into a policy and offers only "This request only"
 * (no grant, no Stop asking). For known destructive routes, and the Polar
 * items of a credential stored before the gate `polar` (`polar.ts`), it looks up the
 * target resource through the read-through fetch with the same credential,
 * flagging a `danger` line when an address matches the scro VM's own; a failed
 * lookup makes the ask unreviewable, so the gate denies it.
 *
 * The path is read as the proxy process's allowlist reads it (`readPath`),
 * and known routes match it as an ask rule does, so every request a rule
 * holds shows its target, and a path that does not decode is refused.
 */
import { Context, Effect, Result, Schema } from "effect"
import { type AuthorizeRequest, authorizeRequestBody, type DenyShape } from "../authorize-request"
import { plainPath, readPath } from "../aws/read/url"
import type { CredentialChoiceOf, DeniedRequest, GateModule, GatePresenter, GateTypes, GatheredIntent, Unclassified } from "../gate-module"
import type { GrantOf } from "../grant"
import { agentIdLabel, GrantCap, GrantLimit } from "../grant"
import { type IntentFact, intentActionSchema, intentSchemas, intentVersion, parseIntentWith } from "../intent-schema"
import { Mode } from "../mode"
import { type ActionMeta, type DecisionOf, grantCapsIssue, noMatch, type PolicyRules } from "../policy"
import { type ContextLine, contextLine, type ViewItem, type ViewSection } from "../render-model"
import { unshownContext, unshownFact, wholeBody } from "../unshown"
import { matchesLiteral, resourceIn } from "./match"
import { gatherPolar, type PolarCall, polarCall, polarHost } from "./polar"

export const routeGateId = "route"

export const routeTargetKeys = ["host", "method", "path", "resource"] as const
export type RouteTargetKey = (typeof routeTargetKeys)[number]

export const RouteActionName = Schema.Literal("route.call")
export type RouteActionName = typeof RouteActionName.Type

export const RouteTargets = Schema.Struct({
  host: Schema.optionalKey(Schema.String),
  method: Schema.optionalKey(Schema.String),
  path: Schema.optionalKey(Schema.String),
  resource: Schema.optionalKey(Schema.String),
})
export type RouteTargets = typeof RouteTargets.Type

export const RouteClassifiedAction = Schema.Struct({
  action: RouteActionName,
  targets: RouteTargets,
  unresolved: Schema.Array(Schema.Literals(routeTargetKeys)),
})
export type RouteClassifiedAction = typeof RouteClassifiedAction.Type

export const RouteIntentAction = intentActionSchema(RouteActionName, RouteTargets)
export type RouteIntentAction = typeof RouteIntentAction.Type

export const RouteCredential = Schema.Struct({ id: Schema.NonEmptyString })
export type RouteCredential = typeof RouteCredential.Type

const schemas = intentSchemas(RouteIntentAction, RouteCredential)
export const RouteIntent = schemas.Intent
export type RouteIntent = typeof RouteIntent.Type
export const RouteIntentV3 = schemas.IntentV3
export type RouteIntentV3 = typeof RouteIntentV3.Type

export const RouteRule = Schema.Struct({
  mode: Mode,
  action: RouteActionName,
})
export type RouteRule = typeof RouteRule.Type

export const RoutePolicy = Schema.Struct({
  rules: Schema.Array(RouteRule),
  grantCaps: Schema.Array(Schema.Struct({ action: RouteActionName, cap: GrantCap })),
}).check(Schema.makeFilter((policy) => grantCapsIssue(() => routeActionMeta, policy.grantCaps)))
export type RoutePolicy = typeof RoutePolicy.Type

export const routeDefaultPolicy: RoutePolicy = { rules: [], grantCaps: [] }

export const RouteGrantScope = Schema.Struct({
  agentId: Schema.NonEmptyString,
  groupId: Schema.optionalKey(Schema.NonEmptyString),
  action: RouteActionName,
  width: Schema.Literal("none"),
  limit: GrantLimit,
})
export type RouteGrantScope = typeof RouteGrantScope.Type
export type RouteGrant = GrantOf<RouteGrantScope>

export const RouteEdit = Schema.Struct({ op: Schema.Literal("none") })
export type RouteEdit = typeof RouteEdit.Type

// --- Lookups -----------------------------------------------------------------

export interface RouteFetched {
  readonly status: number
  readonly body: Uint8Array
}

export class RouteLookupFailed extends Schema.TaggedError<RouteLookupFailed>()("RouteLookupFailed", {
  detail: Schema.String,
}) {}

export class RouteResolver extends Context.Service<
  RouteResolver,
  {
    readonly fetch: (credentialId: string, url: string) => Effect.Effect<RouteFetched, RouteLookupFailed>
    readonly selfAddresses: Effect.Effect<ReadonlyArray<string>>
  }
>()("@scro/core/route/RouteResolver") {}

export const unavailableRouteResolver: RouteResolver["Service"] = RouteResolver.of({
  fetch: () => Effect.fail(new RouteLookupFailed({ detail: "read-through fetch is not configured" })),
  selfAddresses: Effect.succeed([]),
})

export interface RouteGateTypes extends GateTypes {
  readonly targetKey: RouteTargetKey
  readonly classified: RouteClassifiedAction
  readonly signed: RouteIntentAction
  readonly rule: RouteRule
  readonly policy: RoutePolicy
  readonly credential: RouteCredential
  readonly intent: RouteIntent
  readonly grantScope: RouteGrantScope
  readonly grant: RouteGrant
  readonly lookups: RouteResolver
  readonly edit: RouteEdit
}

const routeActionMeta: ActionMeta<RouteTargetKey> = {
  description: "Call an ask-ruled route on a service without a gate",
  defaultMode: "ask",
  grantCap: "none",
  locked: false,
  conditions: [],
}

export const routePolicyRules: PolicyRules<RouteClassifiedAction, RouteRule, RoutePolicy, RouteTargetKey> = {
  actionNames: ["route.call"],
  meta: () => routeActionMeta,
  otherAction: "route.call",
  scopeRank: () => 0,
  conditionRanks: () => [],
  matchRule: () => noMatch,
}

// --- URL and route matching --------------------------------------------------

interface ParsedRoute {
  readonly host: string
  readonly method: string
  readonly path: string
  readonly url: string
  readonly kind:
    | "tailscale.device.delete"
    | "tailscale.device.expire"
    | "hetzner.server.delete"
    | "npm.trust.add"
    | "npm.trust.remove"
    | "polar"
    | "generic"
  readonly resourceId?: string
  readonly packageName?: string
  readonly polar?: PolarCall
}

const parseHttpsUrl = (raw: string): { readonly host: string; readonly hostname: string; readonly pathname: string } | undefined => {
  const m = /^https:\/\/([^/?#]+)(\/[^?#]*)?(?:[?#].*)?$/.exec(raw)
  if (m === null || m[1] === undefined) return undefined
  const host = m[1]
  const colon = host.lastIndexOf(":")
  const hostname = (colon >= 0 && !host.endsWith("]") ? host.slice(0, colon) : host).toLowerCase()
  const pathname = m[2] ?? "/"
  return { host, hostname, pathname }
}

const routeTitles: Readonly<Record<Exclude<ParsedRoute["kind"], "polar">, string>> = {
  "tailscale.device.delete": "Delete a Tailscale device",
  "tailscale.device.expire": "Expire a Tailscale device's key",
  "hetzner.server.delete": "Delete a Hetzner server",
  "npm.trust.add": "Add an npm trusted publisher",
  "npm.trust.remove": "Remove an npm trusted publisher",
  generic: "API request",
}

const npmTrustCall = (
  method: string,
  segments: ReadonlyArray<string>,
): { readonly kind: "npm.trust.add"; readonly packageName: string } | { readonly kind: "npm.trust.remove"; readonly packageName: string; readonly resourceId: string } | undefined => {
  if (segments.length < 4 || !matchesLiteral("-", segments[0] ?? "") || !matchesLiteral("package", segments[1] ?? "")) return undefined
  if (method === "POST") {
    if (segments.length === 4 && matchesLiteral("trust", segments[3] ?? "")) {
      return { kind: "npm.trust.add", packageName: segments[2] ?? "" }
    }
    if (segments.length === 5 && matchesLiteral("trust", segments[4] ?? "")) {
      return { kind: "npm.trust.add", packageName: `${segments[2] ?? ""}/${segments[3] ?? ""}` }
    }
  }
  if (method === "DELETE") {
    if (segments.length === 5 && matchesLiteral("trust", segments[3] ?? "")) {
      return { kind: "npm.trust.remove", packageName: segments[2] ?? "", resourceId: segments[4] ?? "" }
    }
    if (segments.length === 6 && matchesLiteral("trust", segments[4] ?? "")) {
      return { kind: "npm.trust.remove", packageName: `${segments[2] ?? ""}/${segments[3] ?? ""}`, resourceId: segments[5] ?? "" }
    }
  }
  return undefined
}

const parseRouteCall = (call: Pick<AuthorizeRequest, "method" | "url">): Result.Result<ParsedRoute, Unclassified> => {
  const parsed = parseHttpsUrl(call.url)
  if (parsed === undefined) return Result.fail({ code: "bad_url", message: "request URL is not a valid https URL" })
  // The proxy process refuses an encoded `/` on every host that does not take one, before it asks.
  const read = readPath(parsed.pathname, true)
  if (Result.isFailure(read)) return Result.fail(read.failure)
  const segments = read.success
  const host = parsed.hostname
  const method = call.method.toUpperCase()
  const routeAt = (at: ReadonlyArray<string>, kind: ParsedRoute["kind"], resourceId?: string): Result.Result<ParsedRoute, Unclassified> => {
    const path = plainPath(at)
    return Result.succeed({ host, method, path, url: `https://${parsed.host}${path}`, kind, ...(resourceId === undefined ? {} : { resourceId }) })
  }
  if (host === "api.tailscale.com") {
    const deleted = method === "DELETE" ? resourceIn("api/v2/device/*", segments) : undefined
    if (deleted !== undefined) return routeAt(["api", "v2", "device", deleted], "tailscale.device.delete", deleted)
    const expired = resourceIn("api/v2/device/*/expire", segments)
    if (expired !== undefined) return routeAt(["api", "v2", "device", expired, "expire"], "tailscale.device.expire", expired)
  }
  if (host === "api.hetzner.cloud") {
    const deleted = method === "DELETE" ? resourceIn("v1/servers/*", segments) : undefined
    if (deleted !== undefined) return routeAt(["v1", "servers", deleted], "hetzner.server.delete", deleted)
  }
  if (host === "registry.npmjs.org") {
    const trust = npmTrustCall(method, segments)
    if (trust !== undefined) {
      return Result.map(routeAt(segments, trust.kind, "resourceId" in trust ? trust.resourceId : undefined), (route) => ({
        ...route,
        packageName: trust.packageName,
      }))
    }
  }
  if (host === polarHost) {
    const asked = polarCall(method, segments)
    if (asked !== undefined) return Result.map(routeAt(asked.segments, "polar"), (parsed) => ({ ...parsed, polar: asked }))
  }
  return routeAt(segments, "generic")
}

const routeTitle = (parsed: ParsedRoute | undefined): string =>
  parsed?.polar?.route.title ?? routeTitles[parsed === undefined || parsed.kind === "polar" ? "generic" : parsed.kind]

export const classifyRoute = (call: AuthorizeRequest) => {
  const read = parseRouteCall(call)
  if (Result.isFailure(read)) return Effect.fail(read.failure)
  const parsed = read.success
  const resource =
    parsed.kind === "tailscale.device.delete" || parsed.kind === "tailscale.device.expire"
      ? `device/${parsed.resourceId}`
      : parsed.kind === "hetzner.server.delete"
        ? `server/${parsed.resourceId}`
        : undefined
  const targets: RouteTargets = {
    host: parsed.host,
    method: parsed.method,
    path: parsed.path,
    ...(resource === undefined ? {} : { resource }),
  }
  return Effect.succeed({
    url: parsed.url,
    actions: [{ action: "route.call" as const, targets, unresolved: [] }],
  })
}

// --- Address comparison & date formatting ------------------------------------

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

const formatUtcMinute = (iso: string | undefined): string => {
  if (iso === undefined || iso === "") return "unknown"
  const ms = Date.parse(iso)
  if (Number.isNaN(ms)) return iso
  const d = new Date(ms)
  const pad = (n: number) => String(n).padStart(2, "0")
  return `${d.getUTCFullYear()}-${pad(d.getUTCMonth() + 1)}-${pad(d.getUTCDate())} ${pad(d.getUTCHours())}:${pad(d.getUTCMinutes())} UTC`
}

declare const TextDecoder: new () => { decode(input: Uint8Array): string }
const decoder = new TextDecoder()
const decodeUtf8 = (bytes: Uint8Array): string => decoder.decode(bytes)

// Tailscale GET /api/v2/device/{id} response fields verified against Tailscale API v2 schema.
const TailscaleDevice = Schema.Struct({
  id: Schema.optionalKey(Schema.String),
  nodeId: Schema.optionalKey(Schema.String),
  name: Schema.optionalKey(Schema.String),
  hostname: Schema.optionalKey(Schema.String),
  addresses: Schema.optionalKey(Schema.Array(Schema.String)),
  lastSeen: Schema.optionalKey(Schema.NullOr(Schema.String)),
})

// Hetzner Cloud GET /v1/servers/{id} response fields verified against Hetzner Cloud API v1 schema.
const HetznerServerResponse = Schema.Struct({
  server: Schema.Struct({
    id: Schema.Number,
    name: Schema.String,
    status: Schema.optionalKey(Schema.String),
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

const fact = (key: string, label: string, value: string, code = false): IntentFact => ({ key, label, value, code })

const askRuleFacts = (call: AuthorizeRequest): ReadonlyArray<IntentFact> =>
  call.ask_rule !== undefined && call.ask_rule !== "" ? [fact("route:ask_rule", "Ask rule", call.ask_rule, true)] : []

/**
 * Looks up the target of known destructive routes (Tailscale device, Hetzner
 * server) through the read-through fetch with the same credential. A failed
 * lookup returns `unreviewable`, so the gate denies the request rather than
 * asking blind (`docs/design/credential-prompts.md` §6.2.4).
 */
const gatherTarget = (call: AuthorizeRequest): Effect.Effect<Pick<GatheredIntent, "facts" | "unreviewable">, never, RouteResolver> =>
  Effect.gen(function* () {
    const read = parseRouteCall(call)
    const credentialId = call.credential_ids[0] ?? ""
    if (Result.isFailure(read)) return { facts: [], unreviewable: [read.failure.message] }
    const parsed = read.success
    const resolver = yield* RouteResolver
    if (parsed.kind === "tailscale.device.delete" || parsed.kind === "tailscale.device.expire") {
      const id = parsed.resourceId ?? ""
      const lookupUrl = `https://api.tailscale.com${plainPath(["api", "v2", "device", id])}`
      const fetched = yield* Effect.result(resolver.fetch(credentialId, lookupUrl))
      if (Result.isFailure(fetched)) {
        return { facts: [], unreviewable: [`cannot look up Tailscale device ${id}: ${fetched.failure.detail}`] }
      }
      if (fetched.success.status !== 200) {
        return {
          facts: [],
          unreviewable: [`cannot look up Tailscale device ${id}: Tailscale answered ${fetched.success.status}`],
        }
      }
      const decoded = Schema.decodeUnknownResult(Schema.fromJsonString(TailscaleDevice))(decodeUtf8(fetched.success.body))
      if (Result.isFailure(decoded)) {
        return { facts: [], unreviewable: [`cannot read Tailscale device ${id}: unexpected response shape`] }
      }
      const dev = decoded.success
      const deviceName = dev.hostname || (dev.name ? dev.name.split(".")[0] : "") || id
      const addresses = dev.addresses ?? []
      const self = yield* resolver.selfAddresses
      const isSelf = matchesSelf(addresses, self)
      const isDelete = parsed.kind === "tailscale.device.delete"
      return {
        facts: [
          fact("route:title", "Action", routeTitle(parsed)),
          fact("route:summary", "Summary", isDelete ? `delete Tailscale device ${deviceName}` : `expire Tailscale device ${deviceName}'s key`),
          fact("tailscale:device:name", "Device", deviceName),
          fact("tailscale:device:id", "Device id", dev.nodeId || id, true),
          fact("tailscale:device:addresses", "Tailnet addresses", addresses.length > 0 ? addresses.join(", ") : "none", true),
          fact("tailscale:device:last_seen", "Last seen", formatUtcMinute(dev.lastSeen ?? undefined)),
          fact("tailscale:device:self", "The scro VM's node", isSelf ? "yes" : "no"),
          ...askRuleFacts(call),
        ],
        unreviewable: [],
      }
    }
    if (parsed.kind === "hetzner.server.delete") {
      const id = parsed.resourceId ?? ""
      const lookupUrl = `https://api.hetzner.cloud${plainPath(["v1", "servers", id])}`
      const fetched = yield* Effect.result(resolver.fetch(credentialId, lookupUrl))
      if (Result.isFailure(fetched)) {
        return { facts: [], unreviewable: [`cannot look up Hetzner server ${id}: ${fetched.failure.detail}`] }
      }
      if (fetched.success.status !== 200) {
        return {
          facts: [],
          unreviewable: [`cannot look up Hetzner server ${id}: Hetzner Cloud answered ${fetched.success.status}`],
        }
      }
      const decoded = Schema.decodeUnknownResult(Schema.fromJsonString(HetznerServerResponse))(decodeUtf8(fetched.success.body))
      if (Result.isFailure(decoded)) {
        return { facts: [], unreviewable: [`cannot read Hetzner server ${id}: unexpected response shape`] }
      }
      const srv = decoded.success.server
      const ips = [srv.public_net?.ipv4?.ip, srv.public_net?.ipv6?.ip].filter((ip): ip is string => typeof ip === "string" && ip !== "")
      const self = yield* resolver.selfAddresses
      const isSelf = matchesSelf(ips, self)
      const loc = srv.location?.name ?? srv.datacenter?.location?.name ?? srv.datacenter?.name
      return {
        facts: [
          fact("route:title", "Action", routeTitle(parsed)),
          fact("route:summary", "Summary", `delete Hetzner server ${srv.name}`),
          fact("hetzner:server:name", "Server", srv.name),
          fact("hetzner:server:id", "Server id", String(srv.id), true),
          ...(srv.status !== undefined ? [fact("hetzner:server:status", "Status", srv.status)] : []),
          ...(srv.server_type !== undefined ? [fact("hetzner:server:type", "Type", srv.server_type.name, true)] : []),
          ...(loc !== undefined ? [fact("hetzner:server:location", "Location", loc)] : []),
          fact("hetzner:server:addresses", "Public addresses", ips.length > 0 ? ips.join(", ") : "none", true),
          fact("hetzner:server:self", "The scro VM's server", isSelf ? "yes" : "no"),
          ...askRuleFacts(call),
        ],
        unreviewable: [],
      }
    }
    if (parsed.kind === "npm.trust.add") {
      const pkg = parsed.packageName ?? ""
      return {
        facts: [
          fact("route:title", "Action", routeTitle(parsed)),
          fact("route:summary", "Summary", `add an npm trusted publisher for ${pkg}`),
          fact("npm:package", "Package", pkg, true),
          fact("npm:trusted_publisher", "Bypasses scro", "yes"),
          fact("route:host", "Host", parsed.host, true),
          fact("route:path", "Path", parsed.path, true),
          ...askRuleFacts(call),
        ],
        unreviewable: [],
      }
    }
    if (parsed.kind === "npm.trust.remove") {
      const pkg = parsed.packageName ?? ""
      const id = parsed.resourceId ?? ""
      return {
        facts: [
          fact("route:title", "Action", routeTitle(parsed)),
          fact("route:summary", "Summary", `remove an npm trusted publisher for ${pkg}`),
          fact("npm:package", "Package", pkg, true),
          fact("npm:trust_id", "Trusted publisher id", id, true),
          fact("route:host", "Host", parsed.host, true),
          fact("route:path", "Path", parsed.path, true),
          ...askRuleFacts(call),
        ],
        unreviewable: [],
      }
    }
    if (parsed.polar !== undefined) {
      const get = (url: string) =>
        resolver.fetch(credentialId, url).pipe(
          Effect.mapError((failed) => failed.detail),
          Effect.flatMap((fetched) =>
            fetched.status === 200 ? Effect.succeed(decodeUtf8(fetched.body)) : Effect.fail(`Polar answered ${fetched.status}`),
          ),
        )
      const gathered = yield* Effect.result(gatherPolar(parsed.polar, get))
      if (Result.isFailure(gathered)) return { facts: [], unreviewable: [gathered.failure] }
      return {
        facts: [
          fact("route:title", "Action", routeTitle(parsed)),
          fact("route:summary", "Summary", gathered.success.summary),
          ...gathered.success.facts,
          ...askRuleFacts(call),
        ],
        unreviewable: [],
      }
    }
    return {
      facts: [
        fact("route:title", "Action", routeTitle(parsed)),
        fact("route:summary", "Summary", `${parsed.method} ${parsed.host}${parsed.path}`),
        fact("route:host", "Host", parsed.host, true),
        fact("route:path", "Path", parsed.path, true),
        ...askRuleFacts(call),
      ],
      unreviewable: [],
    }
  })

/**
 * What the approval shows: the target, looked up where the gate knows the
 * route, and whether the request has a body. The intent keeps no body text:
 * the gate's database and audit log hold the intent (C86).
 */
export const gatherRouteIntent = (
  call: AuthorizeRequest,
  _decision: DecisionOf<RouteClassifiedAction, RouteTargetKey>,
): Effect.Effect<GatheredIntent, never, RouteResolver> =>
  Effect.map(gatherTarget(call), ({ facts, unreviewable }) => ({
    facts: [...facts, ...unshownFact(authorizeRequestBody(call).length > 0 || call.body_truncated || call.body_streamed === true ? wholeBody : [])],
    agentText: [],
    unreviewable,
  }))

export const buildRouteIntent = (input: {
  readonly call: AuthorizeRequest
  readonly url: string
  readonly decision: DecisionOf<RouteClassifiedAction, RouteTargetKey>
  readonly gathered: GatheredIntent
  readonly credential: RouteCredential
  readonly bodyHmac: string
}): RouteIntentV3 => ({
  version: intentVersion,
  agentId: input.call.agent_id,
  ...(input.call.instance_id === undefined ? {} : { instanceId: input.call.instance_id }),
  request: {
    method: input.call.method,
    url: input.url,
    sentUrl: input.call.url,
    bodyHmac: input.bodyHmac,
    bodyTruncated: input.call.body_truncated,
  },
  actions: input.decision.actions.map((a) => ({ action: a.action.action, mode: a.mode, targets: a.action.targets })),
  facts: input.gathered.facts,
  agentText: input.gathered.agentText,
  credential: input.credential,
})

export const parseRouteIntent = parseIntentWith(RouteIntent)

const factValue = (intent: RouteIntent, key: string): string | undefined => intent.facts.find((f) => f.key === key)?.value

export const routeIntentSummary = (intent: RouteIntent): string =>
  factValue(intent, "route:summary") ?? `${intent.request.method} ${intent.request.url}`

export const routeIntentSubject = (intent: RouteIntent): string => {
  const first = intent.actions[0]
  if (first === undefined) return `${intent.agentId}:${intent.request.method}:${intent.request.url}`
  return `${intent.agentId}:${first.targets.method ?? intent.request.method}:${first.targets.host ?? ""}${first.targets.path ?? ""}`
}

export const routeStandingDenyKey = (agentId: string, actions: ReadonlyArray<RouteClassifiedAction>): string => {
  const first = actions[0]
  if (first === undefined) return `${agentId}:route`
  return `${agentId}:${first.targets.method ?? ""}:${first.targets.host ?? ""}${first.targets.path ?? ""}`
}

export const routeIntentMatchesCredential = (intent: RouteIntent, credential: RouteCredential): boolean =>
  "credential" in intent && intent.credential.id === credential.id

export const routeIntentSignedActions = (intent: RouteIntent): ReadonlyArray<RouteIntentAction> => intent.actions

export const routeRecheck = (
  before: ReadonlyArray<RouteIntentAction | RouteClassifiedAction>,
  fresh: ReadonlyArray<RouteClassifiedAction>,
): string | undefined => {
  const a = before[0]
  const b = fresh[0]
  if (a === undefined || b === undefined) return "the request changed"
  if (a.targets.host !== b.targets.host || a.targets.method !== b.targets.method || a.targets.path !== b.targets.path) {
    return "the request route changed"
  }
  return undefined
}

export const routeCredentialChoice = (ids: ReadonlyArray<string>): CredentialChoiceOf<RouteCredential> => {
  const id = ids[0]
  if (id === undefined || ids.length !== 1) return { _tag: "Refused", message: "ask rules require exactly one candidate credential" }
  return { _tag: "Chosen", credential: { id } }
}

export const routeDenyAnswer = (
  _request: DeniedRequest,
  deny: { readonly status: number; readonly message: string; readonly documentationUrl: string; readonly pendingApproval: boolean },
): DenyShape => ({
  decision: "deny",
  status: deny.status,
  content_type: "application/json",
  body: JSON.stringify({ message: deny.message, documentation_url: deny.documentationUrl }),
})

// --- Presenter ---------------------------------------------------------------

export const routePresenter: GatePresenter<RouteGateTypes> = {
  approval: (intent): ReadonlyArray<ViewSection> => {
    const title = routeTitle(Result.getOrUndefined(parseRouteCall(intent.request)))
    const heroItems: Array<ViewItem> = []
    intent.facts.forEach((f, i) => {
      if (f.key === "route:title" || f.key === "route:summary") return
      const provider = f.key.startsWith("polar:") && !f.code ? "Polar" : undefined
      const source = f.key === "tailscale:device:name" ? "Tailscale" : f.key === "hetzner:server:name" ? "Hetzner Cloud" : provider
      heroItems.push({
        label: source === undefined ? f.label : `${f.label} from ${source}`,
        ref: `/facts/${i}/value`,
        style: f.code ? "code" : "plain",
      })
    })
    // The first section shows the address as sent when it carries a query.
    const url: ViewItem = intent.version === 3 ? { label: "URL as sent", ref: "/request/sentUrl", style: "code" } : { label: "URL", ref: "/request/url", style: "code" }
    const query = intent.version === 3 && intent.request.sentUrl.includes("?")
    if (query) heroItems.push(url)
    const sections: Array<ViewSection> = [
      { title, items: heroItems },
      {
        title: "Request",
        items: [
          { label: agentIdLabel(intent), ref: "/agentId", style: "code" },
          ...("credential" in intent ? [{ label: "Credential", ref: "/credential/id", style: "code" as const }] : []),
          { label: "Method", ref: "/request/method", style: "code" },
          ...(query ? [] : [url]),
        ],
      },
    ]
    return sections
  },
  grant: () => ({ label: "This request only", tone: "info", items: [] }),
  policyChange: () => ({
    summary: { loosens: false, too_large: false, loosening: [], loosening_omitted: 0, tightening_count: 0 },
    loopholes: [],
    ruleWarnings: [],
  }),
  changes: {},
}

/**
 * The generic `"route"` gate's unsigned context lines for an approval: a
 * danger line when the target matches one of the scro VM's own addresses, and
 * the unshown fields' warning when the request has a body.
 */
export const routeApprovalContext = (intent: RouteIntent): ReadonlyArray<ContextLine> => [
  ...intent.facts.flatMap((f) => {
    if (f.key.endsWith(":self") && f.value === "yes") {
      return [contextLine(f.label, "This target matches one of the scro VM's own addresses.", "danger")]
    }
    if (f.key === "npm:trusted_publisher" && f.value === "yes") {
      return [
        contextLine(
          "Trusted publisher bypasses scro",
          "Approving this lets a CI workflow publish this package with its own OIDC token, with no approval in scro.",
          "danger",
        ),
      ]
    }
    return []
  }),
  ...unshownContext(intent.facts),
]

export const routeModule: GateModule<RouteGateTypes> = {
  id: routeGateId,
  hosts: [],
  targetKeys: routeTargetKeys,
  rules: routePolicyRules,
  defaultPolicy: routeDefaultPolicy,
  holdMillis: 90_000,
  retryRequest: () => undefined,
  classify: (call) => classifyRoute(call),
  unclassified: (_call, failure) => ({ status: 403, message: `scro: ${failure.message}` }),
  policyDenied: () => Effect.succeed("scro: denied by ask rule"),
  describe: (a) => `${a.targets.method ?? ""} ${a.targets.host ?? ""}${a.targets.path ?? ""}`.trim(),
  denyAnswer: routeDenyAnswer,
  chooseCredential: (call) => routeCredentialChoice(call.credential_ids),
  coveringGrants: () => undefined,
  gatherIntent: gatherRouteIntent,
  buildIntent: buildRouteIntent,
  intentSubject: routeIntentSubject,
  intentSummary: routeIntentSummary,
  intentMatchesCredential: routeIntentMatchesCredential,
  signedActions: routeIntentSignedActions,
  recheck: routeRecheck,
  standingDenyKey: routeStandingDenyKey,
  present: routePresenter,
}
