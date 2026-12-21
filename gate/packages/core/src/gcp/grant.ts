/**
 * Google Cloud grants, over the generic bounds and spending of `../grant.ts`.
 *
 * A grant's scope is the agent, the action, the method, the targets and the
 * resource of the action the person approved, width `exact` only: it covers
 * the same method on the same targets and resource. An action whose
 * resource or a target is unknown, or names a set (an output prefix, a
 * wildcard URI), gets no grant: each such request needs its own approval.
 */
import { Result, Schema } from "effect"
import { coveringGrantsWith, fitsCap, GrantError, grantGroupContains, grantGroupMatches, GrantLimit, grantSchema, grantStatus, type GrantUse, groupOf } from "../grant"
import { canonicalJson } from "../intent"
import type { GcpAction, GcpTargets } from "./classify"
import { gcpTargetKinds } from "./classify"
import { GcpActionNameSchema, type GcpDecision, gcpGrantCapFor, type GcpPolicy } from "./policy"

export const GcpGrantWidth = Schema.Literals(["exact"])
export type GcpGrantWidth = typeof GcpGrantWidth.Type

const target = Schema.optionalKey(Schema.NonEmptyString)

export const GcpTargetsSchema = Schema.Struct({
  project: target,
  location: target,
  model: target,
  endpoint: target,
  bucket: target,
  object: target,
  serviceAccount: target,
})

export const GcpGrantScope = Schema.Struct({
  agentId: Schema.NonEmptyString,
  groupId: Schema.optionalKey(Schema.NonEmptyString),
  action: GcpActionNameSchema,
  /** The discovery method id. */
  method: Schema.NonEmptyString,
  width: GcpGrantWidth,
  targets: GcpTargetsSchema,
  resource: Schema.String,
  limit: GrantLimit,
})
export type GcpGrantScope = typeof GcpGrantScope.Type

export const GcpGrant = grantSchema(GcpGrantScope)
export type GcpGrant = typeof GcpGrant.Type

/** Why `action` gets no grant, or `undefined` when it can. The cap is checked apart. */
export const gcpGrantIssue = (action: GcpAction): string | undefined => {
  if (action.resource === undefined || action.unknown.length > 0) return `${action.action} names a target scro cannot read, so it gets no grant`
  if (action.resourceSet === true) return `${action.action} names every object under ${action.resource}, so it gets no grant`
  return undefined
}

const sameTargets = (a: GcpTargets, b: GcpTargets): boolean => gcpTargetKinds.every((k) => a[k] === b[k])

const keptTargets = (targets: GcpTargets): GcpTargets => {
  const out: Partial<Record<(typeof gcpTargetKinds)[number], string>> = {}
  for (const k of gcpTargetKinds) {
    const v = targets[k]
    if (v !== undefined && v !== "") out[k] = v
  }
  return out
}

/** The scope the approval page offers, with no policy check; `undefined` when the action gets no grant. */
export const gcpGrantScopeOf = (options: { readonly agentId: string; readonly groupId?: string | undefined; readonly action: GcpAction; readonly limit: GrantLimit }): GcpGrantScope | undefined => {
  const { agentId, groupId, action, limit } = options
  if (gcpGrantIssue(action) !== undefined || action.resource === undefined) return undefined
  return { agentId, ...(groupId === undefined ? {} : { groupId }), action: action.action, method: action.method, width: "exact", targets: keptTargets(action.targets), resource: action.resource, limit }
}

/** A grant scope for an approved action, checked against the policy: a cap, a limit under it, and an action that gets a grant. */
export const gcpGrantScopeFor = (
  policy: Pick<GcpPolicy, "grantCaps">,
  options: { readonly agentId: string; readonly groupId?: string | undefined; readonly action: GcpAction; readonly limit: GrantLimit },
): Result.Result<GcpGrantScope, GrantError> => {
  const { action, limit } = options
  const cap = gcpGrantCapFor(policy, action.action)
  if (cap === "none") return Result.fail(new GrantError({ reason: "not-grantable", message: `${action.action} cannot be granted` }))
  const issue = gcpGrantIssue(action)
  if (issue !== undefined) return Result.fail(new GrantError({ reason: "not-grantable", message: issue }))
  if (!fitsCap(limit, cap)) {
    return Result.fail(new GrantError({ reason: "cap-exceeded", message: `${action.action} grants are capped at ${cap.minutes} min and ${cap.uses} uses` }))
  }
  const scope = gcpGrantScopeOf(options)
  return scope === undefined ? Result.fail(new GrantError({ reason: "not-grantable", message: `${action.action} cannot be granted` })) : Result.succeed(scope)
}

/** The grant the person signed: a scope whose canonical text equals what `gcpGrantScopeFor` builds for its limit. */
export const checkedGcpGrant = (
  policy: Pick<GcpPolicy, "grantCaps">,
  options: { readonly agentId: string; readonly instanceId?: string | undefined; readonly action: GcpAction },
  scope: GcpGrantScope,
  signedText: string,
): Result.Result<GcpGrantScope, GrantError> => {
  if (scope.groupId !== undefined && scope.groupId !== groupOf(options.instanceId)) {
    return Result.fail(new GrantError({ reason: "scope-mismatch", message: "the grant names another session or group" }))
  }
  return Result.flatMap(gcpGrantScopeFor(policy, { ...options, groupId: scope.groupId, limit: scope.limit }), (expected) =>
    Result.getOrUndefined(canonicalJson(expected)) === signedText
      ? Result.succeed(expected)
      : Result.fail(new GrantError({ reason: "scope-mismatch", message: "the grant is not one the policy in force offers for this approval" })),
  )
}

/** Whether an active grant covers one action: same agent, action, method, targets and resource, within the policy's cap. */
export const gcpGrantCovers = (
  policy: Pick<GcpPolicy, "grantCaps">,
  grant: GcpGrant,
  request: { readonly agentId: string; readonly instanceId?: string | undefined; readonly action: GcpAction; readonly now: number },
): boolean => {
  const { scope } = grant
  const { action } = request
  return (
    grantStatus(grant, request.now) === "active" &&
    fitsCap(scope.limit, gcpGrantCapFor(policy, scope.action)) &&
    scope.agentId.toLowerCase() === request.agentId.toLowerCase() &&
    grantGroupMatches(scope.groupId, request.instanceId) &&
    scope.action === action.action &&
    scope.method === action.method &&
    gcpGrantIssue(action) === undefined &&
    scope.resource === action.resource &&
    sameTargets(scope.targets, keptTargets(action.targets))
  )
}

export const coveringGcpGrants = (
  policy: Pick<GcpPolicy, "grantCaps">,
  decision: GcpDecision,
  grants: ReadonlyArray<GcpGrant>,
  request: { readonly agentId: string; readonly instanceId?: string | undefined; readonly now: number },
): ReadonlyArray<GrantUse> | undefined =>
  coveringGrantsWith((grant: GcpGrant, action: GcpAction) => gcpGrantCovers(policy, grant, { ...request, action }), decision, grants)

export const gcpGrantContains = (outer: GcpGrantScope, inner: GcpGrantScope): boolean =>
  outer.agentId.toLowerCase() === inner.agentId.toLowerCase() &&
  grantGroupContains(outer.groupId, inner.groupId) &&
  outer.action === inner.action &&
  outer.method === inner.method &&
  outer.resource === inner.resource &&
  sameTargets(outer.targets, inner.targets)
