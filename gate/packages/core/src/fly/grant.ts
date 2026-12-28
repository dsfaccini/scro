/**
 * Fly grants, over the generic bounds and spending of `../grant.ts`
 * (`docs/design/fly.md` §6.3, §6.5).
 *
 * A grant's scope is the agent, the action, its width and the targets of
 * the action the person approved:
 *
 * - `exact`: the same operation on the same org, app and resource;
 * - `anyOperation`: any operation of the same action on the same org, app
 *   and resource, offered where the action names a resource;
 * - `wholeApp`: any operation of the same action on any resource of the same
 *   app, such as every Machine update, release and image push of one
 *   `fly deploy`. Offered where the action names an app.
 * - `teardown`: only the delete of the one Machine the approved create makes.
 *   This module never covers a request with it: the gate process does, by the
 *   id it tracked (`../teardown.ts`).
 *
 * An action whose org, app or resource is unknown gets no grant: each such
 * request needs its own approval.
 */
import { Result, Schema } from "effect"
import { coveringGrantsWith, fitsCap, type GrantCap, GrantError, grantGroupContains, grantGroupMatches, GrantLimit, grantSchema, grantStatus, type GrantUse, groupOf } from "../grant"
import { canonicalJson } from "../intent"
import type { Mode } from "../mode"
import { teardownCap, type TeardownCreate, teardownScopeIssue, type TeardownTarget, teardownUnmadeId, teardownWidth } from "../teardown"
import type { FlyCallAction } from "./lookup"
import { FlyActionNameSchema, type FlyDecision, evaluateFly, flyGrantCapFor, type FlyPolicy } from "./policy"
import { type FlySignedKey, flySignedAction, flySignedKeys } from "./recheck"

export const flyGrantWidths = ["exact", "anyOperation", "wholeApp", teardownWidth] as const
export const FlyGrantWidth = Schema.Literals(flyGrantWidths)
export type FlyGrantWidth = typeof FlyGrantWidth.Type

const target = Schema.optionalKey(Schema.NonEmptyString)

export const FlyTargetsSchema = Schema.Struct({ org: target, app: target, resource: target })
export type FlyTargets = typeof FlyTargetsSchema.Type

export const FlyGrantScope = Schema.Struct({
  agentId: Schema.NonEmptyString,
  groupId: Schema.optionalKey(Schema.NonEmptyString),
  action: FlyActionNameSchema,
  width: FlyGrantWidth,
  /** The operation id, for `exact`. */
  operationId: Schema.optionalKey(Schema.NonEmptyString),
  /** For `teardown`: the action that deletes what the approved create made. */
  deletes: Schema.optionalKey(FlyActionNameSchema),
  targets: FlyTargetsSchema,
  limit: GrantLimit,
}).check(Schema.makeFilter(teardownScopeIssue))
export type FlyGrantScope = typeof FlyGrantScope.Type

export const FlyGrant = grantSchema(FlyGrantScope)
export type FlyGrant = typeof FlyGrant.Type

/** The targets each width keeps. */
const widthKeys: Readonly<Record<FlyGrantWidth, ReadonlyArray<FlySignedKey>>> = {
  exact: flySignedKeys,
  anyOperation: flySignedKeys,
  wholeApp: ["org", "app"],
  teardown: flySignedKeys,
}

const appCreateOperations: ReadonlySet<string> = new Set(["Apps_create", "graphql:createApp"])

/** Whether `wholeApp` would cover no more than `exact`: the app does not exist yet, or the request deletes it whole. */
const wholeAppIsExact = (action: FlyCallAction): boolean => appCreateOperations.has(action.operationId) || action.action === "app.delete"

/** Why `action` gets no grant, or `undefined` when it can. The cap is checked apart. */
export const flyGrantIssue = (action: FlyCallAction): string | undefined => {
  if (action.lookupFailed !== undefined) return `${action.action} needs a lookup that failed, so it gets no grant`
  if (
    action.orgAlias === "personal" &&
    action.org === undefined &&
    action.app !== undefined &&
    action.resource !== undefined &&
    action.unknown.every((k) => k === "org")
  ) {
    return `${action.action} uses Fly.io's "personal" org alias instead of the org's slug, so it gets no grant`
  }
  return action.org === undefined || action.app === undefined || action.resource === undefined || action.unknown.length > 0
    ? `${action.action} names a target scro cannot read, so it gets no grant`
    : undefined
}

const known = (v: string | undefined): v is string => v !== undefined && v !== ""

const machinePlace = (action: FlyCallAction): string | undefined =>
  action.lookupFailed === undefined && action.unknown.length === 0 && known(action.org) && known(action.app) ? `${action.org}/${action.app}` : undefined

/** A Machine create, whose one new Machine a teardown grant may delete; `undefined` for any other request. */
export const flyTeardownCreate = (action: FlyCallAction): TeardownCreate<"machine.write"> | undefined => {
  const partition = machinePlace(action)
  return action.action !== "machine.write" || action.operationId !== "Machines_create" || partition === undefined
    ? undefined
    : { kind: "machine", noun: "Machine", deletes: "machine.write", partition, idPath: ["id"] }
}

/** The one Machine a delete names; `undefined` for any other request. */
export const flyTeardownTarget = (action: FlyCallAction): TeardownTarget | undefined => {
  const partition = machinePlace(action)
  if (action.action !== "machine.write" || action.operationId !== "Machines_delete" || partition === undefined) return undefined
  const id = /^machine\/([^/]+)$/.exec(action.resource ?? "")?.[1]
  return id === undefined ? undefined : { kind: "machine", partition, id }
}

/** What the policy decides on the delete of what the create in `action` will make; `deny` for any other request. */
export const flyTeardownMode = (policy: FlyPolicy, agentId: string, action: FlyCallAction): Mode => {
  const create = flyTeardownCreate(action)
  return create === undefined
    ? "deny"
    : evaluateFly(policy, { agentId, actions: [{ ...action, action: create.deletes, operationId: "Machines_delete", resource: `machine/${teardownUnmadeId}` }] }).mode
}

/** The cap in force for a grant of `action` at `width`: a teardown grant takes the delete's. */
export const flyWidthCapFor = (policy: Pick<FlyPolicy, "grantCaps">, action: FlyCallAction, width: FlyGrantWidth): GrantCap => {
  if (width !== teardownWidth) return flyGrantCapFor(policy, action.action)
  const create = flyTeardownCreate(action)
  return create === undefined ? "none" : teardownCap(flyGrantCapFor(policy, create.deletes))
}

/** The widths offered for `action`: `exact` always, `anyOperation` when it names a resource, `wholeApp` when it names an app that exists and stays. */
export const flyGrantWidthsFor = (action: FlyCallAction): ReadonlyArray<FlyGrantWidth> => {
  if (flyGrantIssue(action) !== undefined) return []
  return [
    "exact",
    ...(action.resource === "" ? [] : (["anyOperation"] satisfies ReadonlyArray<FlyGrantWidth>)),
    ...(action.app === "" || wholeAppIsExact(action) ? [] : (["wholeApp"] satisfies ReadonlyArray<FlyGrantWidth>)),
    ...(flyTeardownCreate(action) === undefined ? [] : ([teardownWidth] satisfies ReadonlyArray<FlyGrantWidth>)),
  ]
}

const targetsAt = (action: FlyCallAction, width: FlyGrantWidth): FlyTargets => {
  const signed = flySignedAction(action).targets
  const out: Partial<Record<FlySignedKey, string>> = {}
  for (const k of widthKeys[width]) {
    const v = signed[k]
    if (v !== undefined && v !== "") out[k] = v
  }
  return out
}

/** The scope the approval page offers at `width`, with no policy check; `undefined` when the action gets no grant there. */
export const flyGrantScopeOf = (options: {
  readonly agentId: string
  readonly groupId?: string | undefined
  readonly action: FlyCallAction
  readonly width: FlyGrantWidth
  readonly limit: GrantLimit
}): FlyGrantScope | undefined => {
  const { agentId, groupId, action, width, limit } = options
  if (!flyGrantWidthsFor(action).includes(width)) return undefined
  const deletes = width === teardownWidth ? flyTeardownCreate(action)?.deletes : undefined
  return {
    agentId,
    ...(groupId === undefined ? {} : { groupId }),
    action: action.action,
    width,
    ...(width === "exact" ? { operationId: action.operationId } : {}),
    ...(deletes === undefined ? {} : { deletes }),
    targets: targetsAt(action, width),
    limit,
  }
}

/** A grant scope for an approved action at `width`, checked against the policy. */
export const flyGrantScopeFor = (
  policy: Pick<FlyPolicy, "grantCaps">,
  options: { readonly agentId: string; readonly groupId?: string | undefined; readonly action: FlyCallAction; readonly width: FlyGrantWidth; readonly limit: GrantLimit },
): Result.Result<FlyGrantScope, GrantError> => {
  const { action, limit } = options
  const cap = flyWidthCapFor(policy, action, options.width)
  if (cap === "none") return Result.fail(new GrantError({ reason: "not-grantable", message: `${action.action} cannot be granted` }))
  const issue = flyGrantIssue(action)
  if (issue !== undefined) return Result.fail(new GrantError({ reason: "not-grantable", message: issue }))
  if (!fitsCap(limit, cap)) {
    return Result.fail(new GrantError({ reason: "cap-exceeded", message: `${action.action} grants are capped at ${cap.minutes} min and ${cap.uses} uses` }))
  }
  const scope = flyGrantScopeOf(options)
  return scope === undefined
    ? Result.fail(new GrantError({ reason: "not-grantable", message: `${action.action} cannot be granted at ${options.width}` }))
    : Result.succeed(scope)
}

/** The grant the person signed: a scope whose canonical text equals what `flyGrantScopeFor` builds for its width and limit. */
export const checkedFlyGrant = (
  policy: Pick<FlyPolicy, "grantCaps">,
  options: { readonly agentId: string; readonly instanceId?: string | undefined; readonly action: FlyCallAction },
  scope: FlyGrantScope,
  signedText: string,
): Result.Result<FlyGrantScope, GrantError> => {
  if (scope.groupId !== undefined && scope.groupId !== groupOf(options.instanceId)) {
    return Result.fail(new GrantError({ reason: "scope-mismatch", message: "the grant names another session or group" }))
  }
  return Result.flatMap(flyGrantScopeFor(policy, { ...options, groupId: scope.groupId, width: scope.width, limit: scope.limit }), (expected) =>
    Result.getOrUndefined(canonicalJson(expected)) === signedText
      ? Result.succeed(expected)
      : Result.fail(new GrantError({ reason: "scope-mismatch", message: "the grant is not one the policy in force offers for this approval" })),
  )
}

const sameTargets = (a: FlyTargets, b: FlyTargets, keys: ReadonlyArray<FlySignedKey>): boolean => keys.every((k) => a[k] === b[k])

/** Whether an active grant covers one action: same agent and action, the operation and targets its width keeps, within the policy's cap. */
export const flyGrantCovers = (
  policy: Pick<FlyPolicy, "grantCaps">,
  grant: FlyGrant,
  request: { readonly agentId: string; readonly instanceId?: string | undefined; readonly action: FlyCallAction; readonly now: number },
): boolean => {
  const { scope } = grant
  const { action } = request
  if (scope.width === teardownWidth) return false
  return (
    grantStatus(grant, request.now) === "active" &&
    fitsCap(scope.limit, flyGrantCapFor(policy, scope.action)) &&
    scope.agentId.toLowerCase() === request.agentId.toLowerCase() &&
    grantGroupMatches(scope.groupId, request.instanceId) &&
    scope.action === action.action &&
    flyGrantWidthsFor(action).includes(scope.width) &&
    (scope.width !== "exact" || scope.operationId === action.operationId) &&
    sameTargets(scope.targets, targetsAt(action, scope.width), widthKeys[scope.width])
  )
}

export const coveringFlyGrants = (
  policy: Pick<FlyPolicy, "grantCaps">,
  decision: FlyDecision,
  grants: ReadonlyArray<FlyGrant>,
  request: { readonly agentId: string; readonly instanceId?: string | undefined; readonly now: number },
): ReadonlyArray<GrantUse> | undefined => coveringGrantsWith((grant: FlyGrant, action: FlyCallAction) => flyGrantCovers(policy, grant, { ...request, action }), decision, grants)

/** Whether `outer` covers every request `inner` covers, for the same agent and action. */
export const flyGrantContains = (outer: FlyGrantScope, inner: FlyGrantScope): boolean => {
  if (
    outer.agentId.toLowerCase() !== inner.agentId.toLowerCase() ||
    !grantGroupContains(outer.groupId, inner.groupId) ||
    outer.action !== inner.action ||
    outer.width === teardownWidth ||
    inner.width === teardownWidth
  ) {
    return false
  }
  if (outer.width === "wholeApp") return sameTargets(outer.targets, inner.targets, widthKeys.wholeApp)
  if (outer.width === "anyOperation") return inner.width !== "wholeApp" && sameTargets(outer.targets, inner.targets, flySignedKeys)
  return inner.width === "exact" && outer.operationId === inner.operationId && sameTargets(outer.targets, inner.targets, flySignedKeys)
}
