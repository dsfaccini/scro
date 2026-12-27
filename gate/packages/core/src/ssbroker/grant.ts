/**
 * The broker gate's grants. One width, `host`: one machine on one broker. An
 * enroll grant exists only for an ephemeral machine and holds the projects and
 * the latest expiry the person read; the machine's keys may change.
 */
import { Result, Schema } from "effect"
import { utf8 } from "../digest"
import { coveringGrantsWith, fitsCap, GrantError, grantGroupContains, grantGroupMatches, GrantLimit, grantSchema, grantStatus, type GrantUse } from "../grant"
import { canonicalJson } from "../intent"
import { renderBounds } from "../render-model"
import type { SsbrokerCallAction } from "./classify"
import { type SsbrokerDecision, ssbrokerGrantCapFor, type SsbrokerPolicy } from "./policy"

export const ssbrokerGrantWidths = ["host"] as const
export const SsbrokerGrantWidth = Schema.Literals(ssbrokerGrantWidths)
export type SsbrokerGrantWidth = typeof SsbrokerGrantWidth.Type

const common = {
  agentId: Schema.NonEmptyString,
  groupId: Schema.optionalKey(Schema.NonEmptyString),
  width: SsbrokerGrantWidth,
  broker: Schema.NonEmptyString,
  host: Schema.NonEmptyString,
  limit: GrantLimit,
}

export const SsbrokerGrantProjects = Schema.Union([
  Schema.Literal("all projects"),
  Schema.Literal("no project"),
  Schema.Array(Schema.NonEmptyString).check(Schema.isMinLength(1)),
])
export type SsbrokerGrantProjects = typeof SsbrokerGrantProjects.Type

export const SsbrokerGrantScope = Schema.Union([
  Schema.Struct({
    ...common,
    action: Schema.Literal("broker.machine.enroll"),
    tier: Schema.Literal("ephemeral"),
    /** The projects the machine may message about: `"all projects"`, `"no project"`, or the sorted names. */
    projects: SsbrokerGrantProjects,
    /** The latest expiry an enrollment under the grant may set, in epoch milliseconds. */
    expiresAtMs: Schema.Int,
  }),
  Schema.Struct({ ...common, action: Schema.Literal("broker.machine.revoke") }),
])
export type SsbrokerGrantScope = typeof SsbrokerGrantScope.Type

export const SsbrokerGrant = grantSchema(SsbrokerGrantScope)
export type SsbrokerGrant = typeof SsbrokerGrant.Type

const grantProjectsOf = (projects: ReadonlyArray<string> | undefined): SsbrokerGrantProjects =>
  projects === undefined ? "all projects" : projects.length === 0 ? "no project" : projects

const sameProjects = (a: SsbrokerGrantProjects, b: SsbrokerGrantProjects): boolean =>
  typeof a === "string" || typeof b === "string" ? a === b : a.length === b.length && a.every((p, i) => p === b[i])

/**
 * Non-project rows in `grantView` for `broker.machine.enroll` (Action, Broker
 * machine, Tier, Latest expiry, Broker, Machine name, Width, Minutes, Uses),
 * so an enroll grant never exceeds `renderBounds.choiceItems`.
 */
const fixedEnrollGrantViewItems = 9
export const maxSsbrokerGrantProjects = renderBounds.choiceItems - fixedEnrollGrantViewItems
export const ssbrokerGrantTooLargeMessage = "the enrollment names too many projects to fit a grant"

const grantScopeFitsBounds = (scope: SsbrokerGrantScope): boolean => {
  if (scope.action === "broker.machine.enroll" && Array.isArray(scope.projects) && scope.projects.length > maxSsbrokerGrantProjects) return false
  const bounded = canonicalJson({
    ...scope,
    limit: { minutes: Math.max(scope.limit.minutes, 999_999), uses: Math.max(scope.limit.uses, 999_999) },
  })
  return Result.isSuccess(bounded) && utf8(bounded.success).length <= renderBounds.grantScope
}

/** Why `action` gets no grant, or `undefined` when it can. The cap and render bounds are checked apart. */
export const ssbrokerGrantIssue = (action: SsbrokerCallAction): string | undefined => {
  if (action.action !== "broker.machine.enroll" && action.action !== "broker.machine.revoke") {
    return `${action.action} gets no grant: each request needs its own approval`
  }
  if (action.unshown.length > 0) return "the request sends fields this page does not show, so it gets no grant"
  if (action.action === "broker.machine.enroll" && action.enrollment?.tier !== "ephemeral") {
    return "only an ephemeral machine's enrollment gets a grant"
  }
  return undefined
}

/** The grant's scope for `action`; none where it gets no grant. */
export const ssbrokerGrantScopeOf = (options: {
  readonly agentId: string
  readonly groupId?: string | undefined
  readonly action: SsbrokerCallAction
  readonly limit: GrantLimit
}): SsbrokerGrantScope | undefined => {
  const { action, agentId, groupId, limit } = options
  if (action.host === undefined || ssbrokerGrantIssue(action) !== undefined) return undefined
  const scope = { agentId, ...(groupId === undefined ? {} : { groupId }), width: "host" as const, broker: action.broker, host: action.host, limit }
  if (action.action === "broker.machine.revoke") {
    const revokeScope: SsbrokerGrantScope = { ...scope, action: action.action }
    return grantScopeFitsBounds(revokeScope) ? revokeScope : undefined
  }
  const enrollment = action.enrollment
  if (action.action !== "broker.machine.enroll" || enrollment?.tier !== "ephemeral" || enrollment.expiresAtMs === undefined) return undefined
  const enrollScope: SsbrokerGrantScope = {
    ...scope,
    action: action.action,
    tier: enrollment.tier,
    projects: grantProjectsOf(enrollment.projects),
    expiresAtMs: enrollment.expiresAtMs,
  }
  return grantScopeFitsBounds(enrollScope) ? enrollScope : undefined
}

export const ssbrokerGrantContains = (a: SsbrokerGrantScope, b: SsbrokerGrantScope): boolean => {
  if (a.agentId.toLowerCase() !== b.agentId.toLowerCase() || !grantGroupContains(a.groupId, b.groupId)) return false
  if (a.broker !== b.broker || a.host !== b.host) return false
  if (a.action === "broker.machine.revoke" || b.action === "broker.machine.revoke") return a.action === b.action
  return sameProjects(a.projects, b.projects) && b.expiresAtMs <= a.expiresAtMs
}

/** The grant the policy in force offers for `action` at `limit`, or why it offers none. */
export const ssbrokerGrantScopeFor = (
  policy: Pick<SsbrokerPolicy, "grantCaps">,
  options: { readonly agentId: string; readonly groupId?: string | undefined; readonly action: SsbrokerCallAction; readonly limit: GrantLimit },
): Result.Result<SsbrokerGrantScope, GrantError> => {
  const { action, limit } = options
  const refuse = (message: string) => Result.fail(new GrantError({ reason: "not-grantable", message }))
  const cap = ssbrokerGrantCapFor(policy, action.action)
  if (cap === "none") return refuse(`${action.action} cannot be granted`)
  const issue = ssbrokerGrantIssue(action)
  if (issue !== undefined) return refuse(issue)
  if (!fitsCap(limit, cap)) {
    return Result.fail(new GrantError({ reason: "cap-exceeded", message: `${action.action} grants are capped at ${cap.minutes} min and ${cap.uses} uses` }))
  }
  const scope = ssbrokerGrantScopeOf(options)
  if (scope !== undefined) return Result.succeed(scope)
  return refuse(action.action === "broker.machine.enroll" ? ssbrokerGrantTooLargeMessage : `${action.action} cannot be granted`)
}

export const ssbrokerGrantCovers = (
  policy: Pick<SsbrokerPolicy, "grantCaps">,
  grant: SsbrokerGrant,
  request: { readonly agentId: string; readonly instanceId?: string | undefined; readonly action: SsbrokerCallAction; readonly now: number },
): boolean => {
  const { scope } = grant
  if (grantStatus(grant, request.now) !== "active") return false
  if (!fitsCap(scope.limit, ssbrokerGrantCapFor(policy, scope.action))) return false
  if (!grantGroupMatches(scope.groupId, request.instanceId)) return false
  const asked = ssbrokerGrantScopeOf({ agentId: request.agentId, groupId: scope.groupId, action: request.action, limit: scope.limit })
  return asked !== undefined && ssbrokerGrantContains(scope, asked)
}

export const coveringSsbrokerGrants = (
  policy: Pick<SsbrokerPolicy, "grantCaps">,
  decision: SsbrokerDecision,
  grants: ReadonlyArray<SsbrokerGrant>,
  request: { readonly agentId: string; readonly instanceId?: string | undefined; readonly now: number },
): ReadonlyArray<GrantUse> | undefined =>
  coveringGrantsWith((grant: SsbrokerGrant, action: SsbrokerCallAction) => ssbrokerGrantCovers(policy, grant, { ...request, action }), decision, grants)
