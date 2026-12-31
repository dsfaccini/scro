/**
 * Grants of the generic gate, over the generic bounds and spending of
 * `../grant.ts` (C-route-grants).
 *
 * The gate does not know the service, so a grant keeps everything it can see
 * of the request, and only the path may vary: the machine, the credential,
 * the ask rule that held it, the method, the host, the query, the headers
 * that may change what it does, and the body, by its body HMAC.
 *
 * Widths:
 * - `exact`: the same request again;
 * - `rulePattern`: the same request on any path the pattern matches that
 *   `routePattern` derives from the ask rule.
 *
 * A route whose target the gate reads for each request (`kind`) gets none, nor
 * does a request on `askEachTime`.
 */
import { Result, Schema } from "effect"
import type { AuthorizeRequest } from "../authorize-request"
import { utf8 } from "../digest"
import { coveringGrantsWith, fitsCap, type GrantCap, GrantError, grantGroupContains, grantGroupMatches, GrantLimit, grantSchema, grantStatus, type GrantUse, groupOf } from "../grant"
import { canonicalJson } from "../intent"
import { grantCapForWith } from "../policy"
import { renderBounds } from "../render-model"
import { routeActionMeta, RouteActionName, type RouteClassifiedAction, type RouteDecision, type RoutePolicy, type RouteTargets } from "./action"
import { pathMatchesPattern, routePattern } from "./pattern"
import { polarHost } from "./polar"

export const routeGrantWidths = ["exact", "rulePattern"] as const
export const RouteGrantWidth = Schema.Literals(routeGrantWidths)
export type RouteGrantWidth = typeof RouteGrantWidth.Type

export const RouteGrantScope = Schema.Struct({
  agentId: Schema.NonEmptyString,
  groupId: Schema.optionalKey(Schema.NonEmptyString),
  action: RouteActionName,
  width: RouteGrantWidth,
  credential: Schema.NonEmptyString,
  rule: Schema.NonEmptyString,
  method: Schema.NonEmptyString,
  host: Schema.NonEmptyString,
  /** The one path, or under `rulePattern` the path pattern. */
  path: Schema.NonEmptyString,
  query: Schema.optionalKey(Schema.String),
  headers: Schema.optionalKey(Schema.NonEmptyString),
  /** The body HMAC of the one body it covers; absent, it covers only requests without a body. */
  bodyHmac: Schema.optionalKey(Schema.NonEmptyString),
  limit: GrantLimit,
})
export type RouteGrantScope = typeof RouteGrantScope.Type

export const RouteGrant = grantSchema(RouteGrantScope)
export type RouteGrant = typeof RouteGrant.Type

/** Forwarded headers that change how an answer reads and not what the request does. */
const unpinnedHeaders: ReadonlySet<string> = new Set(["accept", "user-agent", "if-modified-since", "range"])
/**
 * Declared or standard headers that carry a secret or session credential:
 * their values never enter an intent or grant scope (gate/AGENTS.md,
 * `proxy/internal/gate/gate.go` `recordHeaders`), and a request carrying one
 * gets no timed grant.
 */
const secretHeaders: ReadonlySet<string> = new Set([
  "npm-otp",
  "cf-preview-upload-config-token",
  "mcp-session-id",
  "authorization",
  "proxy-authorization",
  "cookie",
])
const maxPinnedHeaders = 1024
/** Stands for headers too long to keep. A kept one always holds a `: `, so it never reads as this. */
export const headersTooLong = "(too long)"
/** Stands for headers that carry a credential or line break and cannot be kept. */
export const headersUnpinnable = "(unpinnable)"

/** The headers a grant keeps, one `name: value` a line, sorted by name; `undefined` without any. */
export const pinnedHeaders = (headers: AuthorizeRequest["headers"]): string | undefined => {
  const entries: Array<string> = []
  for (const [rawName, value] of Object.entries(headers)) {
    const name = rawName.toLowerCase()
    if (secretHeaders.has(name) || /[\r\n]/.test(name) || /[\r\n]/.test(value)) return headersUnpinnable
    if (!unpinnedHeaders.has(name)) entries.push(`${name}: ${value}`)
  }
  const kept = entries.toSorted().join("\n")
  return kept === "" ? undefined : kept.length > maxPinnedHeaders ? headersTooLong : kept
}

export const routeGrantCap = (policy: Pick<RoutePolicy, "grantCaps">): GrantCap => grantCapForWith(() => routeActionMeta, policy, "route.call")

/**
 * Hosts where the person approves each request: Polar's API moves money, and
 * its own gate caps a grant's amount; a package registry's release or removal
 * reaches everyone who installs the package (C-package-registry-presets).
 */
const askEachTime: ReadonlySet<string> = new Set([polarHost, "registry.npmjs.org", "upload.pypi.org", "crates.io"])

const hostnameOf = (host: string): string => {
  const colon = host.lastIndexOf(":")
  return (colon >= 0 && !host.endsWith("]") ? host.slice(0, colon) : host).toLowerCase()
}

/** Why a request gets no grant, without its final period, or `undefined` when it can. The cap is checked apart. */
export const routeGrantIssue = ({ kind, credential, rule, method, host, path, headers, body }: RouteTargets): string | undefined => {
  if ((kind !== undefined && kind !== "generic") || (host !== undefined && askEachTime.has(hostnameOf(host)))) return "Each request to this route needs its own approval"
  return kind === undefined || credential === undefined || rule === undefined || method === undefined || host === undefined || path === undefined || body === undefined || headers === headersTooLong || headers === headersUnpinnable || path.includes("*")
    ? "scro cannot tell which later requests are like this one"
    : undefined
}

export interface RouteGrantOptions {
  readonly agentId: string
  readonly groupId?: string | undefined
  readonly action: Pick<RouteClassifiedAction, "action" | "targets">
  /** The body HMAC of the request, which a grant for one with a body keeps. */
  readonly bodyHmac: string | undefined
  readonly width: RouteGrantWidth
  readonly limit: GrantLimit
}

/** The scope `width` gives a request; `undefined` when it is not offered it. */
export const routeGrantScopeOf = ({ agentId, groupId, action, bodyHmac, width, limit }: RouteGrantOptions): RouteGrantScope | undefined => {
  const { targets } = action
  const { credential, rule, method, host, query, headers, body } = targets
  const path = width === "exact" ? targets.path : routePattern(targets)
  if (routeGrantIssue(targets) !== undefined || credential === undefined || rule === undefined || method === undefined || host === undefined || path === undefined) return undefined
  if (body === true && bodyHmac === undefined) return undefined
  const scope: RouteGrantScope = {
    agentId,
    ...(groupId === undefined ? {} : { groupId }),
    action: action.action,
    width,
    credential,
    rule,
    method,
    host,
    path,
    ...(query === undefined ? {} : { query }),
    ...(headers === undefined ? {} : { headers }),
    ...(body === true && bodyHmac !== undefined ? { bodyHmac } : {}),
    limit,
  }
  // A longer scope would make the vault page refuse the whole approval, this request only included.
  const text = Result.getOrUndefined(canonicalJson(scope))
  return text !== undefined && utf8(text).length <= renderBounds.grantScope ? scope : undefined
}

export const checkedRouteGrant = (
  policy: Pick<RoutePolicy, "grantCaps">,
  request: Pick<RouteGrantOptions, "agentId" | "action" | "bodyHmac"> & { readonly instanceId?: string | undefined },
  scope: RouteGrantScope,
  signedText: string,
): Result.Result<RouteGrantScope, GrantError> => {
  const fail = (reason: string, message: string) => Result.fail(new GrantError({ reason, message }))
  const groupId = groupOf(request.instanceId)
  if (scope.groupId !== undefined && scope.groupId !== groupId) return fail("scope-mismatch", "the grant names another session or group")
  const issue = routeGrantIssue(request.action.targets)
  if (issue !== undefined) return fail("not-grantable", issue)
  const cap = routeGrantCap(policy)
  if (cap === "none") return fail("not-grantable", "route.call cannot be granted")
  if (!fitsCap(scope.limit, cap)) return fail("cap-exceeded", `route.call grants are capped at ${cap.minutes} min and ${cap.uses} uses`)
  // Ensure the request would have been offered at the cap (including the session's group id when present).
  if (routeGrantScopeOf({ ...request, groupId, width: scope.width, limit: cap }) === undefined) {
    return fail("scope-mismatch", "the grant is not one offered for this approval")
  }
  const expected = routeGrantScopeOf({ ...request, groupId: scope.groupId, width: scope.width, limit: scope.limit })
  return expected !== undefined && Result.getOrUndefined(canonicalJson(expected)) === signedText
    ? Result.succeed(expected)
    : fail("scope-mismatch", "the grant is not one offered for this approval")
}

const pinned = ["credential", "rule", "method", "host", "query", "headers"] as const

export const routeGrantCovers = (
  policy: Pick<RoutePolicy, "grantCaps">,
  grant: RouteGrant,
  request: {
    readonly agentId: string
    readonly instanceId?: string | undefined
    readonly action: Pick<RouteClassifiedAction, "action" | "targets">
    readonly bodyHmac?: string | undefined
    readonly now: number
  },
): boolean => {
  const { scope } = grant
  const { targets } = request.action
  return (
    grantStatus(grant, request.now) === "active" &&
    fitsCap(scope.limit, routeGrantCap(policy)) &&
    scope.agentId.toLowerCase() === request.agentId.toLowerCase() &&
    grantGroupMatches(scope.groupId, request.instanceId) &&
    scope.action === request.action.action &&
    routeGrantIssue(targets) === undefined &&
    pinned.every((key) => scope[key] === targets[key]) &&
    targets.path !== undefined &&
    (scope.width === "exact" ? scope.path === targets.path : pathMatchesPattern(scope.path, targets.path)) &&
    (scope.bodyHmac === undefined ? targets.body === false : targets.body === true && scope.bodyHmac === request.bodyHmac)
  )
}

/** Whether `a` covers every request `b` covers. */
export const routeGrantContains = (a: RouteGrantScope, b: RouteGrantScope): boolean =>
  a.agentId.toLowerCase() === b.agentId.toLowerCase() &&
  grantGroupContains(a.groupId, b.groupId) &&
  a.action === b.action &&
  pinned.every((key) => a[key] === b[key]) &&
  a.bodyHmac === b.bodyHmac &&
  (a.width === b.width ? a.path === b.path : a.width === "rulePattern" && pathMatchesPattern(a.path, b.path))

export const coveringRouteGrants = (
  policy: Pick<RoutePolicy, "grantCaps">,
  decision: RouteDecision,
  grants: ReadonlyArray<RouteGrant>,
  request: { readonly agentId: string; readonly instanceId?: string | undefined; readonly now: number; readonly bodyHmac?: string | undefined },
): ReadonlyArray<GrantUse> | undefined =>
  coveringGrantsWith((grant: RouteGrant, action: RouteClassifiedAction) => routeGrantCovers(policy, grant, { ...request, action }), decision, grants)
