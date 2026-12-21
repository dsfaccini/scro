/**
 * Hetzner Cloud grants, over the generic bounds and spending of `../grant.ts`.
 *
 * A grant's scope is the agent, the action (`server.create` or `server.delete`),
 * the width (`server`), the server name and the limit. Because server names are
 * unique per project and reusable after a delete, a delete grant by name
 * covers a re-created server with a new integer id. A failed lookup gets no grant.
 *
 * A create grant also pins the approved request's body by its body HMAC, so
 * it covers only creates that repeat the approved body byte for byte
 * (C-hetzner-grant-pins-body). A create grant without one covers nothing.
 */
import { Result, Schema } from "effect"
import { Sha256Hex } from "../authorize-request"
import { sameDigest } from "../digest"
import { coveringGrantsWith, fitsCap, GrantError, grantGroupContains, grantGroupMatches, GrantLimit, grantSchema, grantStatus, type GrantUse, groupOf } from "../grant"
import { canonicalJson } from "../intent"
import type { HetznerCallAction } from "./classify"
import { HetznerActionNameSchema, type HetznerDecision, hetznerGrantCapFor, type HetznerPolicy } from "./policy"

export const hetznerGrantWidths = ["server"] as const
export const HetznerGrantWidth = Schema.Literals(hetznerGrantWidths)
export type HetznerGrantWidth = typeof HetznerGrantWidth.Type

export const HetznerGrantScope = Schema.Struct({
  agentId: Schema.NonEmptyString,
  groupId: Schema.optionalKey(Schema.NonEmptyString),
  action: HetznerActionNameSchema,
  width: HetznerGrantWidth,
  /** Server name from the create body or resolved via GET /v1/servers/{id}. */
  server: Schema.NonEmptyString,
  /** For `server.create`: the body HMAC of the approved request, which a covered create repeats. */
  bodyHmac: Schema.optionalKey(Sha256Hex),
  limit: GrantLimit,
})
export type HetznerGrantScope = typeof HetznerGrantScope.Type

export const HetznerGrant = grantSchema(HetznerGrantScope)
export type HetznerGrant = typeof HetznerGrant.Type

const bodyMatches = (scope: HetznerGrantScope, hmac: string | undefined): boolean =>
  scope.action !== "server.create" || (scope.bodyHmac !== undefined && hmac !== undefined && sameDigest(scope.bodyHmac, hmac))

export const hetznerGrantContains = (a: HetznerGrantScope, b: HetznerGrantScope): boolean =>
  a.agentId.toLowerCase() === b.agentId.toLowerCase() &&
  grantGroupContains(a.groupId, b.groupId) &&
  a.action === b.action &&
  a.server === b.server &&
  bodyMatches(a, b.bodyHmac)

/** Why `action` gets no grant, or `undefined` when it can. The cap is checked apart. */
export const hetznerGrantIssue = (action: HetznerCallAction): string | undefined =>
  action.lookupFailed !== undefined
    ? `${action.action} needs a lookup that failed, so it gets no grant`
    : action.server === undefined || action.server === "" || action.unresolved.length > 0
      ? `${action.action} names no resolved server name, so it gets no grant`
      : undefined

export const hetznerGrantWidthsFor = (action: HetznerCallAction): ReadonlyArray<HetznerGrantWidth> =>
  hetznerGrantIssue(action) !== undefined ? [] : ["server"]

export const hetznerGrantScopeOf = (options: {
  readonly agentId: string
  readonly groupId?: string | undefined
  readonly action: HetznerCallAction
  readonly width: HetznerGrantWidth
  readonly limit: GrantLimit
  /** The approved request's body HMAC, which a create grant pins; none gets a create no grant. */
  readonly bodyHmac: string | undefined
}): HetznerGrantScope | undefined => {
  const { agentId, groupId, action, width, limit, bodyHmac } = options
  if (!hetznerGrantWidthsFor(action).includes(width) || action.server === undefined || action.server === "") return undefined
  const groupPart = groupId === undefined ? {} : { groupId }
  if (action.action !== "server.create") return { agentId, ...groupPart, action: action.action, width, server: action.server, limit }
  return bodyHmac === undefined ? undefined : { agentId, ...groupPart, action: action.action, width, server: action.server, bodyHmac, limit }
}

export const hetznerGrantScopeFor = (
  policy: Pick<HetznerPolicy, "grantCaps">,
  options: {
    readonly agentId: string
    readonly groupId?: string | undefined
    readonly action: HetznerCallAction
    readonly width: HetznerGrantWidth
    readonly limit: GrantLimit
    readonly bodyHmac: string | undefined
  },
): Result.Result<HetznerGrantScope, GrantError> => {
  const { action, limit } = options
  const cap = hetznerGrantCapFor(policy, action.action)
  if (cap === "none") return Result.fail(new GrantError({ reason: "not-grantable", message: `${action.action} cannot be granted` }))
  const issue = hetznerGrantIssue(action)
  if (issue !== undefined) return Result.fail(new GrantError({ reason: "not-grantable", message: issue }))
  if (!fitsCap(limit, cap)) {
    return Result.fail(
      new GrantError({ reason: "cap-exceeded", message: `${action.action} grants are capped at ${cap.minutes} min and ${cap.uses} uses` }),
    )
  }
  const scope = hetznerGrantScopeOf(options)
  return scope === undefined
    ? Result.fail(new GrantError({ reason: "not-grantable", message: `${action.action} cannot be granted at ${options.width}` }))
    : Result.succeed(scope)
}

export const checkedHetznerGrant = (
  policy: Pick<HetznerPolicy, "grantCaps">,
  options: { readonly agentId: string; readonly instanceId?: string | undefined; readonly action: HetznerCallAction; readonly bodyHmac: string | undefined },
  scope: HetznerGrantScope,
  signedText: string,
): Result.Result<HetznerGrantScope, GrantError> => {
  if (scope.groupId !== undefined && scope.groupId !== groupOf(options.instanceId)) {
    return Result.fail(new GrantError({ reason: "scope-mismatch", message: "the grant names another session or group" }))
  }
  return Result.flatMap(hetznerGrantScopeFor(policy, { ...options, groupId: scope.groupId, width: scope.width, limit: scope.limit }), (expected) =>
    bodyMatches(expected, scope.bodyHmac) && Result.getOrUndefined(canonicalJson(expected)) === signedText
      ? Result.succeed(expected)
      : Result.fail(new GrantError({ reason: "scope-mismatch", message: "the grant is not one the policy in force offers for this approval" })),
  )
}

export const hetznerGrantCovers = (
  policy: Pick<HetznerPolicy, "grantCaps">,
  grant: HetznerGrant,
  request: { readonly agentId: string; readonly instanceId?: string | undefined; readonly action: HetznerCallAction; readonly now: number; readonly bodyHmac?: string | undefined },
): boolean => {
  const { scope } = grant
  const { action } = request
  return (
    grantStatus(grant, request.now) === "active" &&
    fitsCap(scope.limit, hetznerGrantCapFor(policy, scope.action)) &&
    scope.agentId.toLowerCase() === request.agentId.toLowerCase() &&
    grantGroupMatches(scope.groupId, request.instanceId) &&
    scope.action === action.action &&
    hetznerGrantWidthsFor(action).includes(scope.width) &&
    scope.server === action.server &&
    bodyMatches(scope, request.bodyHmac)
  )
}

export const coveringHetznerGrants = (
  policy: Pick<HetznerPolicy, "grantCaps">,
  decision: HetznerDecision,
  grants: ReadonlyArray<HetznerGrant>,
  request: { readonly agentId: string; readonly instanceId?: string | undefined; readonly now: number; readonly bodyHmac?: string | undefined },
): ReadonlyArray<GrantUse> | undefined =>
  coveringGrantsWith((grant: HetznerGrant, action: HetznerCallAction) => hetznerGrantCovers(policy, grant, { ...request, action }), decision, grants)
