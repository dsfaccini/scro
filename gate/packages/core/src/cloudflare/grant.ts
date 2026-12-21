/**
 * Cloudflare grants, over the generic bounds and spending of `../grant.ts`
 * (`docs/design/cloudflare.md` §8.4, §8.7).
 *
 * A grant's scope is the agent, the action, its width and the targets of
 * the action the person approved:
 *
 * - `exact`: the same operation on the same targets, every target the
 *   re-check compares (`cloudflareSignedKeys`);
 * - `anyOperation`: any operation of the same action on the same account,
 *   zone and resource, such as every step of one `wrangler deploy` that
 *   deploys the Worker: the script upload, the triggers and the Workflows
 *   `PUT`. Offered only for an action that names a resource.
 *
 * An action whose account, zone, resource or record is unknown gets no
 * grant: each such request needs its own approval. Doubt about the secret
 * bindings does not bar one, since no scope names them: the approval shows
 * the bindings scro could not read.
 */
import { Result, Schema } from "effect"
import { coveringGrantsWith, fitsCap, GrantError, grantGroupContains, grantGroupMatches, GrantLimit, grantSchema, grantStatus, type GrantUse, groupOf } from "../grant"
import { canonicalJson } from "../intent"
import type { CloudflareCallAction } from "./lookup"
import { CloudflareActionNameSchema, type CloudflareDecision, cloudflareGrantCapFor, type CloudflarePolicy } from "./policy"
import { type CloudflareSignedKey, cloudflareSignedAction, cloudflareSignedKeys } from "./recheck"

export const cloudflareGrantWidths = ["exact", "anyOperation"] as const
export const CloudflareGrantWidth = Schema.Literals(cloudflareGrantWidths)
export type CloudflareGrantWidth = typeof CloudflareGrantWidth.Type

const target = Schema.optionalKey(Schema.NonEmptyString)

export const CloudflareTargetsSchema = Schema.Struct({
  account: target,
  zoneId: target,
  zone: target,
  resource: target,
  object: target,
  key: target,
  recordType: target,
  before: target,
  beforeType: target,
  secretBindings: target,
})
export type CloudflareTargets = typeof CloudflareTargetsSchema.Type

export const CloudflareGrantScope = Schema.Struct({
  agentId: Schema.NonEmptyString,
  groupId: Schema.optionalKey(Schema.NonEmptyString),
  action: CloudflareActionNameSchema,
  width: CloudflareGrantWidth,
  /** The operation id, for `exact`. */
  operationId: Schema.optionalKey(Schema.NonEmptyString),
  targets: CloudflareTargetsSchema,
  limit: GrantLimit,
})
export type CloudflareGrantScope = typeof CloudflareGrantScope.Type

export const CloudflareGrant = grantSchema(CloudflareGrantScope)
export type CloudflareGrant = typeof CloudflareGrant.Type

/** The targets `anyOperation` keeps. */
const anyOperationKeys: ReadonlyArray<CloudflareSignedKey> = ["account", "zoneId", "zone", "resource"]

/** Account-level Worker routes and custom domains (`PUT …/routes`, `POST …/domains/changeset`, `PUT …/domains/records`) name the Worker on an account path with no zone in the URL, so a grant scoped to `{account, resource}` is still valid. */
const isAccountWorkerRoute = (action: CloudflareCallAction): boolean =>
  action.action === "worker.route_write" &&
  action.zoneId === undefined &&
  action.account !== undefined &&
  action.resource !== undefined &&
  action.resource !== ""

/** Why `action` gets no grant, or `undefined` when it can. The cap is checked apart. */
export const cloudflareGrantIssue = (action: CloudflareCallAction): string | undefined =>
  action.resource === undefined ||
  action.unknown.some((k) => k !== "secretBindings" && !(k === "zone" && isAccountWorkerRoute(action)))
    ? `${action.action} names a target scro cannot read, so it gets no grant`
    : action.lookupFailed !== undefined
      ? `${action.action} needs a lookup that failed, so it gets no grant`
      : undefined

/** The widths offered for `action`: `exact` always, `anyOperation` when it names a resource. */
export const cloudflareGrantWidthsFor = (action: CloudflareCallAction): ReadonlyArray<CloudflareGrantWidth> =>
  cloudflareGrantIssue(action) !== undefined ? [] : action.resource === "" ? ["exact"] : ["exact", "anyOperation"]

const targetsAt = (action: CloudflareCallAction, width: CloudflareGrantWidth): CloudflareTargets => {
  const signed = cloudflareSignedAction(action).targets
  const out: Partial<Record<CloudflareSignedKey, string>> = {}
  for (const k of width === "exact" ? cloudflareSignedKeys : anyOperationKeys) {
    const v = signed[k]
    if (v !== undefined && v !== "") out[k] = v
  }
  return out
}

/** The scope the approval page offers at `width`, with no policy check; `undefined` when the action gets no grant there. */
export const cloudflareGrantScopeOf = (options: {
  readonly agentId: string
  readonly groupId?: string | undefined
  readonly action: CloudflareCallAction
  readonly width: CloudflareGrantWidth
  readonly limit: GrantLimit
}): CloudflareGrantScope | undefined => {
  const { agentId, groupId, action, width, limit } = options
  if (!cloudflareGrantWidthsFor(action).includes(width)) return undefined
  return {
    agentId,
    ...(groupId === undefined ? {} : { groupId }),
    action: action.action,
    width,
    ...(width === "exact" ? { operationId: action.operationId } : {}),
    targets: targetsAt(action, width),
    limit,
  }
}

/** A grant scope for an approved action at `width`, checked against the policy: a cap, a limit under it, and an action that gets a grant there. */
export const cloudflareGrantScopeFor = (
  policy: Pick<CloudflarePolicy, "grantCaps">,
  options: { readonly agentId: string; readonly groupId?: string | undefined; readonly action: CloudflareCallAction; readonly width: CloudflareGrantWidth; readonly limit: GrantLimit },
): Result.Result<CloudflareGrantScope, GrantError> => {
  const { action, limit } = options
  const cap = cloudflareGrantCapFor(policy, action.action)
  if (cap === "none") return Result.fail(new GrantError({ reason: "not-grantable", message: `${action.action} cannot be granted` }))
  const issue = cloudflareGrantIssue(action)
  if (issue !== undefined) return Result.fail(new GrantError({ reason: "not-grantable", message: issue }))
  if (!fitsCap(limit, cap)) {
    return Result.fail(new GrantError({ reason: "cap-exceeded", message: `${action.action} grants are capped at ${cap.minutes} min and ${cap.uses} uses` }))
  }
  const scope = cloudflareGrantScopeOf(options)
  return scope === undefined
    ? Result.fail(new GrantError({ reason: "not-grantable", message: `${action.action} cannot be granted at ${options.width}` }))
    : Result.succeed(scope)
}

/** The grant the person signed: a scope whose canonical text equals what `cloudflareGrantScopeFor` builds for its width and limit. */
export const checkedCloudflareGrant = (
  policy: Pick<CloudflarePolicy, "grantCaps">,
  options: { readonly agentId: string; readonly instanceId?: string | undefined; readonly action: CloudflareCallAction },
  scope: CloudflareGrantScope,
  signedText: string,
): Result.Result<CloudflareGrantScope, GrantError> => {
  if (scope.groupId !== undefined && scope.groupId !== groupOf(options.instanceId)) {
    return Result.fail(new GrantError({ reason: "scope-mismatch", message: "the grant names another session or group" }))
  }
  return Result.flatMap(cloudflareGrantScopeFor(policy, { ...options, groupId: scope.groupId, width: scope.width, limit: scope.limit }), (expected) =>
    Result.getOrUndefined(canonicalJson(expected)) === signedText
      ? Result.succeed(expected)
      : Result.fail(new GrantError({ reason: "scope-mismatch", message: "the grant is not one the policy in force offers for this approval" })),
  )
}

const sameTargets = (a: CloudflareTargets, b: CloudflareTargets): boolean => cloudflareSignedKeys.every((k) => a[k] === b[k])

/** Whether an active grant covers one action: same agent and action, the operation and targets its width keeps, within the policy's cap. */
export const cloudflareGrantCovers = (
  policy: Pick<CloudflarePolicy, "grantCaps">,
  grant: CloudflareGrant,
  request: { readonly agentId: string; readonly instanceId?: string | undefined; readonly action: CloudflareCallAction; readonly now: number },
): boolean => {
  const { scope } = grant
  const { action } = request
  return (
    grantStatus(grant, request.now) === "active" &&
    fitsCap(scope.limit, cloudflareGrantCapFor(policy, scope.action)) &&
    scope.agentId.toLowerCase() === request.agentId.toLowerCase() &&
    grantGroupMatches(scope.groupId, request.instanceId) &&
    scope.action === action.action &&
    cloudflareGrantWidthsFor(action).includes(scope.width) &&
    (scope.width === "anyOperation" || scope.operationId === action.operationId) &&
    sameTargets(scope.targets, targetsAt(action, scope.width))
  )
}

export const coveringCloudflareGrants = (
  policy: Pick<CloudflarePolicy, "grantCaps">,
  decision: CloudflareDecision,
  grants: ReadonlyArray<CloudflareGrant>,
  request: { readonly agentId: string; readonly instanceId?: string | undefined; readonly now: number },
): ReadonlyArray<GrantUse> | undefined =>
  coveringGrantsWith((grant: CloudflareGrant, action: CloudflareCallAction) => cloudflareGrantCovers(policy, grant, { ...request, action }), decision, grants)

/** Whether `outer` covers every request `inner` covers, for the same agent: the same action, and `anyOperation` over the same targets it keeps. */
export const cloudflareGrantContains = (outer: CloudflareGrantScope, inner: CloudflareGrantScope): boolean =>
  outer.agentId.toLowerCase() === inner.agentId.toLowerCase() &&
  grantGroupContains(outer.groupId, inner.groupId) &&
  outer.action === inner.action &&
  (outer.width === "anyOperation"
    ? anyOperationKeys.every((k) => outer.targets[k] === inner.targets[k])
    : inner.width === "exact" && outer.operationId === inner.operationId && sameTargets(outer.targets, inner.targets))
