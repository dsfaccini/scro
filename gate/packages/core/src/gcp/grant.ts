/**
 * Google Cloud grants, over the generic bounds and spending of `../grant.ts`.
 *
 * Non-inference actions keep width `exact` only: the same method on the same
 * targets and resource. `vertex.invoke` adds composable multi-axis widths
 * (`exact`, `exactAnyOp`, `exactAnyLocation`, `anyModel`,
 * `anyModelAnyLocation`) within `RenderModel` v1's `<= 8` choice bound:
 *
 * - Project is always pinned for `vertex.invoke` composable grants.
 * - Absent optional matchers (`modelMatch`, `locationMatch`, `operationMatch`)
 *   default fail-closed to `"exact"` (extensible to `"set"` for `#76`).
 * - Widening model or location auto-widens operation to any `vertex.invoke`
 *   method (`operationMatch: "anyAction"`), matching AWS Bedrock's Option A.
 * - Widened scopes omit the widened target slot and clear `resource` to `""`.
 * - Endpoint-only `vertex.invoke` calls (`targets.model === undefined`) omit
 *   `anyModel` and `anyLocation` widths and never match them (numeric Vertex
 *   endpoint IDs are regional).
 * - Destructive actions (`object.delete`, `bucket.write`, `iam.*`,
 *   `project.*`, `vertex.spend_commit`, etc.) emit `exact` only (C5).
 */
import { Result, Schema } from "effect"
import { coveringGrantsWith, fitsCap, GrantError, grantGroupContains, grantGroupMatches, GrantLimit, grantSchema, grantStatus, type GrantUse, groupOf } from "../grant"
import { canonicalJson } from "../intent"
import type { GcpAction, GcpTargets } from "./classify"
import { gcpTargetKinds } from "./classify"
import { GcpActionNameSchema, type GcpDecision, gcpGrantCapFor, type GcpPolicy } from "./policy"

export const GcpGrantWidth = Schema.Literals([
  "exact",
  "exactAnyOp",
  "exactAnyLocation",
  "anyModel",
  "anyModelAnyLocation",
])
export type GcpGrantWidth = typeof GcpGrantWidth.Type

export const GcpModelMatch = Schema.Literals(["exact", "any"])
export type GcpModelMatch = typeof GcpModelMatch.Type

export const GcpLocationMatch = Schema.Literals(["exact", "any"])
export type GcpLocationMatch = typeof GcpLocationMatch.Type

export const GcpOperationMatch = Schema.Literals(["exact", "anyAction"])
export type GcpOperationMatch = typeof GcpOperationMatch.Type

/** Canonical matcher triple implied by each GCP grant width. */
export const gcpWidthMatchers = (
  width: GcpGrantWidth,
): { readonly modelMatch: GcpModelMatch; readonly locationMatch: GcpLocationMatch; readonly operationMatch: GcpOperationMatch } => {
  switch (width) {
    case "exact":
      return { modelMatch: "exact", locationMatch: "exact", operationMatch: "exact" }
    case "exactAnyOp":
      return { modelMatch: "exact", locationMatch: "exact", operationMatch: "anyAction" }
    case "exactAnyLocation":
      return { modelMatch: "exact", locationMatch: "any", operationMatch: "anyAction" }
    case "anyModel":
      return { modelMatch: "any", locationMatch: "exact", operationMatch: "anyAction" }
    case "anyModelAnyLocation":
      return { modelMatch: "any", locationMatch: "any", operationMatch: "anyAction" }
  }
}

/** Fail-closed effective matchers: every absent optional matcher defaults to `"exact"` (C1). */
export const effectiveGcpMatchers = (
  scope: Pick<GcpGrantScope, "modelMatch" | "locationMatch" | "operationMatch">,
): { readonly modelMatch: GcpModelMatch; readonly locationMatch: GcpLocationMatch; readonly operationMatch: GcpOperationMatch } => ({
  modelMatch: scope.modelMatch ?? "exact",
  locationMatch: scope.locationMatch ?? "exact",
  operationMatch: scope.operationMatch ?? "exact",
})

export const isVertexComposableAction = (action: string): boolean => action === "vertex.invoke"

const vertexInvokeWidths: ReadonlyArray<GcpGrantWidth> = [
  "exact",
  "exactAnyOp",
  "exactAnyLocation",
  "anyModel",
  "anyModelAnyLocation",
]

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
  /** The discovery method id that opened the approval. */
  method: Schema.NonEmptyString,
  width: GcpGrantWidth,
  /** Optional additive matchers (absent defaults fail-closed to `"exact"`). */
  modelMatch: Schema.optionalKey(GcpModelMatch),
  locationMatch: Schema.optionalKey(GcpLocationMatch),
  operationMatch: Schema.optionalKey(GcpOperationMatch),
  targets: GcpTargetsSchema,
  resource: Schema.String,
  limit: GrantLimit,
}).check(
  Schema.makeFilter((scope) => {
    const want = gcpWidthMatchers(scope.width)
    const got = effectiveGcpMatchers(scope)
    if (got.modelMatch !== want.modelMatch || got.locationMatch !== want.locationMatch || got.operationMatch !== want.operationMatch) {
      return `grant matchers do not match width ${scope.width}`
    }
    if (scope.width !== "exact" && !isVertexComposableAction(scope.action)) {
      return `${scope.action} gets an exact grant only`
    }
    if (scope.width !== "exact" && scope.targets.project === undefined) {
      return "a widened vertex.invoke grant must pin targets.project"
    }
    if (got.modelMatch === "any" && scope.targets.model !== undefined) {
      return "an anyModel grant must omit targets.model"
    }
    if (got.locationMatch === "any" && scope.targets.location !== undefined) {
      return "an anyLocation grant must omit targets.location"
    }
    if (got.locationMatch === "any" && scope.targets.endpoint !== undefined) {
      return "an anyLocation grant does not apply to regional endpoints"
    }
    if ((got.modelMatch === "any" || got.locationMatch === "any") && scope.resource !== "") {
      return "a widened model or location grant must clear resource"
    }
    return undefined
  }),
)
export type GcpGrantScope = typeof GcpGrantScope.Type

export const GcpGrant = grantSchema(GcpGrantScope)
export type GcpGrant = typeof GcpGrant.Type

/** Why `action` gets no grant, or `undefined` when it can. The cap is checked apart. */
export const gcpGrantIssue = (action: GcpAction): string | undefined => {
  if (action.resource === undefined || action.unknown.length > 0) return `${action.action} names a target scro cannot read, so it gets no grant`
  if (action.resourceSet === true) return `${action.action} names every object under ${action.resource}, so it gets no grant`
  return undefined
}

/** Why `action` can get no grant of `width`, or `undefined` when it can. */
export const gcpGrantWidthIssue = (action: GcpAction, width: GcpGrantWidth): string | undefined => {
  const base = gcpGrantIssue(action)
  if (base !== undefined) return base
  if (width === "exact") return undefined
  if (!isVertexComposableAction(action.action)) return `${action.action} gets an exact grant only`
  if (action.targets.project === undefined || action.targets.project === "") {
    return "a widened vertex.invoke grant needs a pinned project target"
  }
  const m = gcpWidthMatchers(width)
  if (m.modelMatch === "any" && action.targets.model === undefined) {
    return "an anyModel grant requires a model target and never applies to endpoint-only calls"
  }
  if (m.locationMatch === "any" && action.targets.model === undefined) {
    return "an anyLocation grant requires a model target because Vertex endpoint IDs are regional"
  }
  if (m.locationMatch === "any" && action.targets.location === undefined) {
    return "an anyLocation grant requires a location target on the approved call"
  }
  return undefined
}

const sameTargets = (a: GcpTargets, b: GcpTargets): boolean => gcpTargetKinds.every((k) => a[k] === b[k])

const keptTargets = (targets: GcpTargets, width: GcpGrantWidth = "exact"): GcpTargets => {
  const m = gcpWidthMatchers(width)
  const out: Partial<Record<(typeof gcpTargetKinds)[number], string>> = {}
  for (const k of gcpTargetKinds) {
    if (m.modelMatch === "any" && k === "model") continue
    if (m.locationMatch === "any" && k === "location") continue
    const v = targets[k]
    if (v !== undefined && v !== "") out[k] = v
  }
  return out
}

const keptResource = (action: GcpAction, width: GcpGrantWidth): string => {
  const m = gcpWidthMatchers(width)
  if (m.modelMatch === "any" || m.locationMatch === "any") return ""
  return action.resource ?? ""
}

/** The widths the approval page offers, narrowest first: each the action fits, under a cap other than `none`. */
export const offeredGcpGrantWidths = (policy: Pick<GcpPolicy, "grantCaps">, action: GcpAction): ReadonlyArray<GcpGrantWidth> => {
  const candidates: ReadonlyArray<GcpGrantWidth> = isVertexComposableAction(action.action) ? vertexInvokeWidths : ["exact"]
  return candidates.filter((w) => gcpGrantCapFor(policy, action.action, w) !== "none" && gcpGrantWidthIssue(action, w) === undefined)
}

/** The scope the approval page offers, with no policy check; `undefined` when the action or width gets no grant. */
export const gcpGrantScopeOf = (options: {
  readonly agentId: string
  readonly groupId?: string | undefined
  readonly action: GcpAction
  readonly limit: GrantLimit
  readonly width?: GcpGrantWidth
}): GcpGrantScope | undefined => {
  const { agentId, groupId, action, limit, width = "exact" } = options
  if (gcpGrantWidthIssue(action, width) !== undefined || action.resource === undefined) return undefined
  const m = gcpWidthMatchers(width)
  return {
    agentId,
    ...(groupId === undefined ? {} : { groupId }),
    action: action.action,
    method: action.method,
    width,
    ...(m.modelMatch === "exact" ? {} : { modelMatch: m.modelMatch }),
    ...(m.locationMatch === "exact" ? {} : { locationMatch: m.locationMatch }),
    ...(m.operationMatch === "exact" ? {} : { operationMatch: m.operationMatch }),
    targets: keptTargets(action.targets, width),
    resource: keptResource(action, width),
    limit,
  }
}

/** A grant scope for an approved action, checked against the policy: a cap, a limit under it, and an action/width that gets a grant. */
export const gcpGrantScopeFor = (
  policy: Pick<GcpPolicy, "grantCaps">,
  options: {
    readonly agentId: string
    readonly groupId?: string | undefined
    readonly action: GcpAction
    readonly limit: GrantLimit
    readonly width?: GcpGrantWidth
  },
): Result.Result<GcpGrantScope, GrantError> => {
  const { action, limit, width = "exact" } = options
  const cap = gcpGrantCapFor(policy, action.action, width)
  if (cap === "none") return Result.fail(new GrantError({ reason: "not-grantable", message: `${action.action} cannot be granted` }))
  const issue = gcpGrantWidthIssue(action, width)
  if (issue !== undefined) return Result.fail(new GrantError({ reason: "not-grantable", message: issue }))
  if (!fitsCap(limit, cap)) {
    return Result.fail(
      new GrantError({ reason: "cap-exceeded", message: `${action.action} grants at width ${width} are capped at ${cap.minutes} min and ${cap.uses} uses` }),
    )
  }
  const scope = gcpGrantScopeOf({ ...options, width })
  return scope === undefined ? Result.fail(new GrantError({ reason: "not-grantable", message: `${action.action} cannot be granted` })) : Result.succeed(scope)
}

/** The grant the person signed: a scope whose canonical text equals what `gcpGrantScopeFor` builds for its width and limit. */
export const checkedGcpGrant = (
  policy: Pick<GcpPolicy, "grantCaps">,
  options: { readonly agentId: string; readonly instanceId?: string | undefined; readonly action: GcpAction },
  scope: GcpGrantScope,
  signedText: string,
): Result.Result<GcpGrantScope, GrantError> => {
  if (scope.groupId !== undefined && scope.groupId !== groupOf(options.instanceId)) {
    return Result.fail(new GrantError({ reason: "scope-mismatch", message: "the grant names another session or group" }))
  }
  return Result.flatMap(gcpGrantScopeFor(policy, { ...options, groupId: scope.groupId, limit: scope.limit, width: scope.width }), (expected) =>
    Result.getOrUndefined(canonicalJson(expected)) === signedText
      ? Result.succeed(expected)
      : Result.fail(new GrantError({ reason: "scope-mismatch", message: "the grant is not one the policy in force offers for this approval" })),
  )
}

/** Whether an active grant covers one action: same agent, action, method (unless `anyAction`), retained targets and resource, within the policy's per-width cap. */
export const gcpGrantCovers = (
  policy: Pick<GcpPolicy, "grantCaps">,
  grant: GcpGrant,
  request: { readonly agentId: string; readonly instanceId?: string | undefined; readonly action: GcpAction; readonly now: number },
): boolean => {
  const { scope } = grant
  const { action } = request
  const m = effectiveGcpMatchers(scope)
  if (
    grantStatus(grant, request.now) !== "active" ||
    !fitsCap(scope.limit, gcpGrantCapFor(policy, scope.action, scope.width)) ||
    scope.agentId.toLowerCase() !== request.agentId.toLowerCase() ||
    !grantGroupMatches(scope.groupId, request.instanceId) ||
    scope.action !== action.action ||
    (m.operationMatch === "exact" && scope.method !== action.method) ||
    gcpGrantWidthIssue(action, scope.width) !== undefined
  ) {
    return false
  }
  if (m.modelMatch === "any" && action.targets.model === undefined) return false
  if (scope.resource !== keptResource(action, scope.width)) return false
  return sameTargets(scope.targets, keptTargets(action.targets, scope.width))
}

export const coveringGcpGrants = (
  policy: Pick<GcpPolicy, "grantCaps">,
  decision: GcpDecision,
  grants: ReadonlyArray<GcpGrant>,
  request: { readonly agentId: string; readonly instanceId?: string | undefined; readonly now: number },
): ReadonlyArray<GrantUse> | undefined =>
  coveringGrantsWith((grant: GcpGrant, action: GcpAction) => gcpGrantCovers(policy, grant, { ...request, action }), decision, grants)

export const gcpGrantContains = (outer: GcpGrantScope, inner: GcpGrantScope): boolean => {
  const om = effectiveGcpMatchers(outer)
  const im = effectiveGcpMatchers(inner)
  if (
    outer.agentId.toLowerCase() !== inner.agentId.toLowerCase() ||
    !grantGroupContains(outer.groupId, inner.groupId) ||
    outer.action !== inner.action
  ) {
    return false
  }
  if (om.operationMatch === "exact" && (im.operationMatch !== "exact" || outer.method !== inner.method)) return false
  if (om.locationMatch === "exact" && im.locationMatch !== "exact") return false
  if (om.modelMatch === "exact" && im.modelMatch !== "exact") return false
  if (om.modelMatch === "any" && im.modelMatch === "exact" && inner.targets.model === undefined) return false
  if (om.modelMatch === "exact" && om.locationMatch === "exact" && outer.resource !== inner.resource) return false
  for (const k of gcpTargetKinds) {
    if (om.modelMatch === "any" && k === "model") continue
    if (om.locationMatch === "any" && k === "location") continue
    if (outer.targets[k] !== inner.targets[k]) return false
  }
  return true
}
