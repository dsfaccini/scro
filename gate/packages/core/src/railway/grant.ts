/**
 * Railway grants, over the generic bounds and spending of `../grant.ts`
 * (`docs/design/railway.md` §8.7, CF§8.4).
 *
 * A grant's scope is the agent, the action, its width and the targets of
 * the action the person approved:
 *
 * - `exact`: the same field (`Mutation.variableCollectionUpsert`, or `up`
 *   for the upload) on the same targets, every target the re-check
 *   compares (`railwaySignedKeys`): the patch member and the variable
 *   reference too;
 * - `anyOperation`: any field of the same action on the same workspace,
 *   project, environment, service and resource, such as every variable
 *   write on one service. Offered only for an action on one service or one
 *   resource, every target named.
 * - `teardown`: only the delete of the one service or environment the approved create makes.
 *   This module never covers a request with it: the gate process does, by the
 *   id it tracked (`../teardown.ts`).
 *
 * An action whose lookup failed gets no grant. One that shows a target by
 * id alone (`railwayUnshownTargets`) gets `exact` only, on the targets as
 * the approval showed them.
 */
import { Result, Schema } from "effect"
import { coveringGrantsWith, fitsCap, type GrantCap, GrantError, grantGroupContains, grantGroupMatches, GrantLimit, grantSchema, grantStatus, type GrantUse, groupOf } from "../grant"
import { canonicalJson } from "../intent"
import type { Mode } from "../mode"
import { teardownCap, type TeardownCreate, teardownScopeIssue, type TeardownTarget, teardownUnmadeId, teardownWidth } from "../teardown"
import type { RailwayCallAction } from "./lookup"
import { RailwayActionNameSchema, type RailwayDecision, evaluateRailway, railwayGrantCapFor, type RailwayPolicy } from "./policy"
import { type RailwaySignedKey, railwaySignedAction, railwaySignedKeys } from "./recheck"

export const railwayGrantWidths = ["exact", "anyOperation", teardownWidth] as const
export const RailwayGrantWidth = Schema.Literals(railwayGrantWidths)
export type RailwayGrantWidth = typeof RailwayGrantWidth.Type

const target = Schema.optionalKey(Schema.NonEmptyString)

export const RailwayTargetsSchema = Schema.Struct({
  workspace: target,
  project: target,
  environment: target,
  service: target,
  resource: target,
  member: target,
  reference: target,
})
export type RailwayTargets = typeof RailwayTargetsSchema.Type

export const RailwayGrantScope = Schema.Struct({
  agentId: Schema.NonEmptyString,
  groupId: Schema.optionalKey(Schema.NonEmptyString),
  action: RailwayActionNameSchema,
  width: RailwayGrantWidth,
  /** The schema coordinate, or `up`, for `exact`. */
  field: Schema.optionalKey(Schema.NonEmptyString),
  /** For `teardown`: the action that deletes what the approved create made. */
  deletes: Schema.optionalKey(RailwayActionNameSchema),
  targets: RailwayTargetsSchema,
  limit: GrantLimit,
}).check(Schema.makeFilter(teardownScopeIssue))
export type RailwayGrantScope = typeof RailwayGrantScope.Type

export const RailwayGrant = grantSchema(RailwayGrantScope)
export type RailwayGrant = typeof RailwayGrant.Type

/** The targets `anyOperation` keeps. */
const anyOperationKeys: ReadonlyArray<RailwaySignedKey> = ["workspace", "project", "environment", "service", "resource"]

const named = (v: string | undefined): boolean => v !== undefined && v !== "" && v !== "*"

/** Why `action` gets no grant, or `undefined` when it can. The cap is checked apart. */
export const railwayGrantIssue = (action: RailwayCallAction): string | undefined =>
  action.lookupFailed !== undefined || action.unresolved.length > 0 ? `${action.action} needs a lookup that failed, so it gets no grant` : undefined

const teardownCreates = {
  "Mutation.serviceCreate": { action: "service.create", kind: "service", noun: "service", deletes: "service.delete", idPath: ["data", "serviceCreate", "id"] },
  "Mutation.environmentCreate": { action: "environment.write", kind: "environment", noun: "environment", deletes: "environment.delete", idPath: ["data", "environmentCreate", "id"] },
} as const

/**
 * A service or environment create, whose one new resource a teardown grant
 * may delete; `undefined` for any other request, and for one whose answer
 * may name another resource's id as the created one (`answersCreatedId`).
 */
export const railwayTeardownCreate = (action: RailwayCallAction): TeardownCreate<"service.delete" | "environment.delete"> | undefined => {
  const row = action.field === "Mutation.serviceCreate" || action.field === "Mutation.environmentCreate" ? teardownCreates[action.field] : undefined
  const { project } = action
  if (row === undefined || action.action !== row.action || action.answersCreatedId !== true) return undefined
  if (railwayGrantIssue(action) !== undefined || project === undefined || !named(project)) return undefined
  return { kind: row.kind, noun: row.noun, deletes: row.deletes, partition: project, idPath: row.idPath }
}

/** The one service or environment a delete names; `undefined` for any other request. */
export const railwayTeardownTarget = (action: RailwayCallAction): TeardownTarget | undefined => {
  const { project } = action
  if (railwayGrantIssue(action) !== undefined || project === undefined || !named(project)) return undefined
  const [kind, id] =
    action.action === "service.delete" && action.field === "Mutation.serviceDelete"
      ? ["service", action.service]
      : action.action === "environment.delete" && action.field === "Mutation.environmentDelete"
        ? ["environment", action.environment]
        : ["", undefined]
  return id === undefined || !named(id) ? undefined : { kind, partition: project, id }
}

/** What the policy decides on the delete of what the create in `action` will make; `deny` for any other request. */
export const railwayTeardownMode = (policy: RailwayPolicy, agentId: string, action: RailwayCallAction): Mode => {
  const create = railwayTeardownCreate(action)
  if (create === undefined) return "deny"
  const { newService: _newService, answersCreatedId: _answersCreatedId, ...rest } = action
  const made: RailwayCallAction =
    create.deletes === "service.delete"
      ? { ...rest, action: create.deletes, field: "Mutation.serviceDelete", service: teardownUnmadeId, environment: "*" }
      : { ...rest, action: create.deletes, field: "Mutation.environmentDelete", environment: teardownUnmadeId }
  return evaluateRailway(policy, { agentId, actions: [made] }).mode
}

/** The cap in force for a grant of `action` at `width`: a teardown grant takes the delete's. */
export const railwayWidthCapFor = (policy: Pick<RailwayPolicy, "grantCaps">, action: RailwayCallAction, width: RailwayGrantWidth): GrantCap => {
  if (width !== teardownWidth) return railwayGrantCapFor(policy, action.action)
  if (railwayGrantCapFor(policy, action.action) === "none") return "none"
  const create = railwayTeardownCreate(action)
  return create === undefined ? "none" : teardownCap(railwayGrantCapFor(policy, create.deletes))
}

/** The widths offered for `action`: `exact`, and `anyOperation` for an action on one service or resource whose every target is named. */
export const railwayGrantWidthsFor = (action: RailwayCallAction): ReadonlyArray<RailwayGrantWidth> => {
  if (railwayGrantIssue(action) !== undefined) return []
  const one = action.newService !== true && (named(action.service) || named(action.resource))
  const teardown: ReadonlyArray<RailwayGrantWidth> = railwayTeardownCreate(action) === undefined ? [] : [teardownWidth]
  return action.unknown.length === 0 && one ? ["exact", "anyOperation", ...teardown] : ["exact", ...teardown]
}

const targetsAt = (action: RailwayCallAction, width: RailwayGrantWidth): RailwayTargets => {
  const signed = railwaySignedAction(action).targets
  const out: Partial<Record<RailwaySignedKey, string>> = {}
  for (const k of width === "anyOperation" ? anyOperationKeys : railwaySignedKeys) {
    const v = signed[k]
    if (v !== undefined && v !== "") out[k] = v
  }
  return out
}

/** The scope the approval page offers at `width`, with no policy check; `undefined` when the action gets no grant there. */
export const railwayGrantScopeOf = (options: {
  readonly agentId: string
  readonly groupId?: string | undefined
  readonly action: RailwayCallAction
  readonly width: RailwayGrantWidth
  readonly limit: GrantLimit
}): RailwayGrantScope | undefined => {
  const { agentId, groupId, action, width, limit } = options
  if (!railwayGrantWidthsFor(action).includes(width)) return undefined
  const deletes = width === teardownWidth ? railwayTeardownCreate(action)?.deletes : undefined
  return {
    agentId,
    ...(groupId === undefined ? {} : { groupId }),
    action: action.action,
    width,
    ...(width === "exact" ? { field: action.field } : {}),
    ...(deletes === undefined ? {} : { deletes }),
    targets: targetsAt(action, width),
    limit,
  }
}

/** A grant scope for an approved action at `width`, checked against the policy: a cap, a limit under it, and an action that gets a grant there. */
export const railwayGrantScopeFor = (
  policy: Pick<RailwayPolicy, "grantCaps">,
  options: { readonly agentId: string; readonly groupId?: string | undefined; readonly action: RailwayCallAction; readonly width: RailwayGrantWidth; readonly limit: GrantLimit },
): Result.Result<RailwayGrantScope, GrantError> => {
  const { action, limit } = options
  const cap = railwayWidthCapFor(policy, action, options.width)
  if (cap === "none") return Result.fail(new GrantError({ reason: "not-grantable", message: `${action.action} cannot be granted` }))
  const issue = railwayGrantIssue(action)
  if (issue !== undefined) return Result.fail(new GrantError({ reason: "not-grantable", message: issue }))
  if (!fitsCap(limit, cap)) {
    return Result.fail(new GrantError({ reason: "cap-exceeded", message: `${action.action} grants are capped at ${cap.minutes} min and ${cap.uses} uses` }))
  }
  const scope = railwayGrantScopeOf(options)
  return scope === undefined
    ? Result.fail(new GrantError({ reason: "not-grantable", message: `${action.action} cannot be granted at ${options.width}` }))
    : Result.succeed(scope)
}

/** The grant the person signed: a scope whose canonical text equals what `railwayGrantScopeFor` builds for its width and limit. */
export const checkedRailwayGrant = (
  policy: Pick<RailwayPolicy, "grantCaps">,
  options: { readonly agentId: string; readonly instanceId?: string | undefined; readonly action: RailwayCallAction },
  scope: RailwayGrantScope,
  signedText: string,
): Result.Result<RailwayGrantScope, GrantError> => {
  if (scope.groupId !== undefined && scope.groupId !== groupOf(options.instanceId)) {
    return Result.fail(new GrantError({ reason: "scope-mismatch", message: "the grant names another session or group" }))
  }
  return Result.flatMap(railwayGrantScopeFor(policy, { ...options, groupId: scope.groupId, width: scope.width, limit: scope.limit }), (expected) =>
    Result.getOrUndefined(canonicalJson(expected)) === signedText
      ? Result.succeed(expected)
      : Result.fail(new GrantError({ reason: "scope-mismatch", message: "the grant is not one the policy in force offers for this approval" })),
  )
}

const sameTargets = (a: RailwayTargets, b: RailwayTargets, keys: ReadonlyArray<RailwaySignedKey>): boolean => keys.every((k) => a[k] === b[k])

/** Whether an active grant covers one action: same agent and action, the field and targets its width keeps, within the policy's cap. */
export const railwayGrantCovers = (
  policy: Pick<RailwayPolicy, "grantCaps">,
  grant: RailwayGrant,
  request: { readonly agentId: string; readonly instanceId?: string | undefined; readonly action: RailwayCallAction; readonly now: number },
): boolean => {
  const { scope } = grant
  const { action } = request
  if (scope.width === teardownWidth) return false
  return (
    grantStatus(grant, request.now) === "active" &&
    fitsCap(scope.limit, railwayGrantCapFor(policy, scope.action)) &&
    scope.agentId.toLowerCase() === request.agentId.toLowerCase() &&
    grantGroupMatches(scope.groupId, request.instanceId) &&
    scope.action === action.action &&
    railwayGrantWidthsFor(action).includes(scope.width) &&
    (scope.width === "anyOperation" || scope.field === action.field) &&
    sameTargets(scope.targets, targetsAt(action, scope.width), railwaySignedKeys)
  )
}

export const coveringRailwayGrants = (
  policy: Pick<RailwayPolicy, "grantCaps">,
  decision: RailwayDecision,
  grants: ReadonlyArray<RailwayGrant>,
  request: { readonly agentId: string; readonly instanceId?: string | undefined; readonly now: number },
): ReadonlyArray<GrantUse> | undefined =>
  coveringGrantsWith((grant: RailwayGrant, action: RailwayCallAction) => railwayGrantCovers(policy, grant, { ...request, action }), decision, grants)

/** Whether `outer` covers every request `inner` covers, for the same agent: the same action, and `anyOperation` over the same targets it keeps. */
export const railwayGrantContains = (outer: RailwayGrantScope, inner: RailwayGrantScope): boolean =>
  outer.agentId.toLowerCase() === inner.agentId.toLowerCase() &&
  grantGroupContains(outer.groupId, inner.groupId) &&
  outer.action === inner.action &&
  outer.width !== teardownWidth &&
  inner.width !== teardownWidth &&
  (outer.width === "anyOperation"
    ? sameTargets(outer.targets, inner.targets, anyOperationKeys)
    : inner.width === "exact" && outer.field === inner.field && sameTargets(outer.targets, inner.targets, railwaySignedKeys))
