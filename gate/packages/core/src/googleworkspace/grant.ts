/**
 * Google Workspace grants, over the generic bounds and spending of
 * `../grant.ts`.
 *
 * Three actions reach someone, and their grants name whom, not the call:
 *
 * - `mail.send`: this address, or any address at its domain when the policy
 *   lists the domain as internal; without attachments, or with any.
 * - `file.share`: this file and grantee; in this role, or in any.
 * - `event.invite`: this calendar and guest.
 *
 * Every other action keeps width `exact`: the same method on the same path
 * and targets. A grant never covers one of a crowd of recipients, nor an
 * action with a target scro cannot tell, other than the folder a file is in.
 */
import { Result, Schema } from "effect"
import { coveringGrantsWith, fitsCap, GrantError, grantGroupContains, grantGroupMatches, GrantLimit, grantSchema, grantStatus, type GrantUse, groupOf } from "../grant"
import { canonicalJson } from "../intent"
import type { WorkspaceActionName } from "./actions"
import { type WorkspaceAction, workspaceCrowdLimit, type WorkspaceTargetKind, workspaceTargetKinds, type WorkspaceTargets } from "./classify"
import { WorkspaceActionNameSchema, type WorkspaceDecision, workspaceGrantCapFor, type WorkspacePolicy } from "./policy"

/** `exact` keeps every target; each other width drops what its name widens. */
export const WorkspaceGrantWidth = Schema.Literals(["exact", "anyAttachments", "internalDomain", "internalDomainAnyAttachments", "anyRole"])
export type WorkspaceGrantWidth = typeof WorkspaceGrantWidth.Type

type GrantPolicy = Pick<WorkspacePolicy, "grantCaps" | "internalDomains">

const target = Schema.optionalKey(Schema.NonEmptyString)

export const WorkspaceTargetsSchema = Schema.Struct({
  recipient: target,
  recipientDomain: target,
  attachments: target,
  file: target,
  folder: target,
  calendar: target,
  event: target,
  extent: target,
  destination: target,
  audience: target,
  role: target,
})

/** The targets a grant of each width keeps, for the actions whose grants name whom they reach. */
const reachWidths: Readonly<Partial<Record<WorkspaceActionName, ReadonlyArray<readonly [WorkspaceGrantWidth, ReadonlyArray<WorkspaceTargetKind>]>>>> = {
  "mail.send": [
    ["exact", ["recipient", "attachments"]],
    ["anyAttachments", ["recipient"]],
    ["internalDomain", ["recipientDomain", "attachments"]],
    ["internalDomainAnyAttachments", ["recipientDomain"]],
  ],
  "file.share": [
    ["exact", ["file", "recipient", "role"]],
    ["anyRole", ["file", "recipient"]],
  ],
  "event.invite": [["exact", ["calendar", "recipient"]]],
}

const widthsOf = (action: WorkspaceActionName): ReadonlyArray<WorkspaceGrantWidth> => reachWidths[action]?.map(([width]) => width) ?? ["exact"]

/** What a grant of `width` keeps of `action`: its targets, and its method and path when the grant is for the call. */
const kept = (action: WorkspaceAction, width: WorkspaceGrantWidth) => {
  const keys = reachWidths[action.action]?.find(([w]) => w === width)?.[1]
  const targets: Partial<Record<WorkspaceTargetKind, string>> = {}
  for (const key of keys ?? workspaceTargetKinds) {
    const value = action.targets[key]
    if (value !== undefined && value !== "") targets[key] = value
  }
  return { ...(keys === undefined ? { method: action.method, resource: action.resource } : {}), targets }
}

export const WorkspaceGrantScope = Schema.Struct({
  agentId: Schema.NonEmptyString,
  groupId: Schema.optionalKey(Schema.NonEmptyString),
  action: WorkspaceActionNameSchema,
  /** The discovery method id; absent on a grant that names whom it reaches. */
  method: Schema.optionalKey(Schema.NonEmptyString),
  /** The path after the API's version; absent as `method` is. */
  resource: Schema.optionalKey(Schema.NonEmptyString),
  width: WorkspaceGrantWidth,
  targets: WorkspaceTargetsSchema,
  limit: GrantLimit,
}).check(
  Schema.makeFilter((scope) => {
    if (!widthsOf(scope.action).includes(scope.width)) return `${scope.action} gets no grant of width ${scope.width}`
    const keys = reachWidths[scope.action]?.find(([w]) => w === scope.width)?.[1]
    if (keys === undefined) return scope.method === undefined || scope.resource === undefined ? `a grant of ${scope.action} names its method and path` : undefined
    if (scope.method !== undefined || scope.resource !== undefined) return `a grant of ${scope.action} names no method or path`
    return workspaceTargetKinds.every((key) => (scope.targets[key] !== undefined) === keys.includes(key))
      ? undefined
      : `a grant of ${scope.action} at width ${scope.width} names exactly ${keys.join(", ")}`
  }),
)
export type WorkspaceGrantScope = typeof WorkspaceGrantScope.Type

export const WorkspaceGrant = grantSchema(WorkspaceGrantScope)
export type WorkspaceGrant = typeof WorkspaceGrant.Type

/** Why `action` gets no grant, or `undefined` when it can. The cap is checked apart. */
export const workspaceGrantIssue = (action: WorkspaceAction): string | undefined => {
  if (action.crowd === true) return `a request that reaches more than ${workspaceCrowdLimit} people gets no grant`
  if (action.unknown.some((key) => key !== "folder")) return `${action.action} reaches someone scro cannot name, so it gets no grant`
  return undefined
}

/** Why `action` gets no grant of `width`, or `undefined` when it can. */
export const workspaceGrantWidthIssue = (policy: Pick<WorkspacePolicy, "internalDomains">, action: WorkspaceAction, width: WorkspaceGrantWidth): string | undefined => {
  const base = workspaceGrantIssue(action)
  if (base !== undefined) return base
  if (!widthsOf(action.action).includes(width)) return `${action.action} gets no grant of width ${width}`
  if (action.action === "mail.send" && (width === "exact" || width === "internalDomain") && action.targets.attachments !== "none") {
    return "the message has attachments, which only a grant for any attachments covers"
  }
  if (width !== "internalDomain" && width !== "internalDomainAnyAttachments") return undefined
  const domain = action.targets.recipientDomain
  return domain !== undefined && policy.internalDomains.includes(domain) ? undefined : `${domain ?? "the domain"} is not one of the internal domains`
}

/** The widths the approval page offers, narrowest first. */
export const offeredWorkspaceGrantWidths = (policy: GrantPolicy, action: WorkspaceAction): ReadonlyArray<WorkspaceGrantWidth> =>
  workspaceGrantCapFor(policy, action.action) === "none" ? [] : widthsOf(action.action).filter((width) => workspaceGrantWidthIssue(policy, action, width) === undefined)

interface ScopeOptions {
  readonly agentId: string
  readonly groupId?: string | undefined
  readonly action: WorkspaceAction
  readonly limit: GrantLimit
  readonly width?: WorkspaceGrantWidth
}

/** The scope the approval page offers, with no cap check; `undefined` when the action or width gets no grant. */
export const workspaceGrantScopeOf = (policy: Pick<WorkspacePolicy, "internalDomains">, options: ScopeOptions): WorkspaceGrantScope | undefined => {
  const { agentId, groupId, action, limit, width = "exact" } = options
  if (workspaceGrantWidthIssue(policy, action, width) !== undefined) return undefined
  const scope = { agentId, ...(groupId === undefined ? {} : { groupId }), action: action.action, width, ...kept(action, width), limit }
  return Result.getOrUndefined(Schema.decodeUnknownResult(WorkspaceGrantScope)(scope))
}

/** A grant scope for an approved action, checked against the policy: a cap, a limit under it, and a width the action gets. */
export const workspaceGrantScopeFor = (policy: GrantPolicy, options: ScopeOptions): Result.Result<WorkspaceGrantScope, GrantError> => {
  const { action, limit, width = "exact" } = options
  const cap = workspaceGrantCapFor(policy, action.action)
  if (cap === "none") return Result.fail(new GrantError({ reason: "not-grantable", message: `${action.action} cannot be granted` }))
  const issue = workspaceGrantWidthIssue(policy, action, width)
  if (issue !== undefined) return Result.fail(new GrantError({ reason: "not-grantable", message: issue }))
  if (!fitsCap(limit, cap)) {
    return Result.fail(new GrantError({ reason: "cap-exceeded", message: `${action.action} grants are capped at ${cap.minutes} min and ${cap.uses} uses` }))
  }
  const scope = workspaceGrantScopeOf(policy, options)
  return scope === undefined ? Result.fail(new GrantError({ reason: "not-grantable", message: `${action.action} cannot be granted` })) : Result.succeed(scope)
}

/** The grant the person signed: a scope whose canonical text equals what `workspaceGrantScopeFor` builds for its width and limit. */
export const checkedWorkspaceGrant = (
  policy: GrantPolicy,
  options: { readonly agentId: string; readonly instanceId?: string | undefined; readonly action: WorkspaceAction },
  scope: WorkspaceGrantScope,
  signedText: string,
): Result.Result<WorkspaceGrantScope, GrantError> => {
  if (scope.groupId !== undefined && scope.groupId !== groupOf(options.instanceId)) {
    return Result.fail(new GrantError({ reason: "scope-mismatch", message: "the grant names another session or group" }))
  }
  return Result.flatMap(workspaceGrantScopeFor(policy, { ...options, groupId: scope.groupId, limit: scope.limit, width: scope.width }), (expected) =>
    Result.getOrUndefined(canonicalJson(expected)) === signedText
      ? Result.succeed(expected)
      : Result.fail(new GrantError({ reason: "scope-mismatch", message: "the grant is not one the policy in force offers for this approval" })),
  )
}

/** Whether an active grant covers one action: same agent and action, every target it keeps, within the policy's cap and internal domains. */
export const workspaceGrantCovers = (
  policy: GrantPolicy,
  grant: WorkspaceGrant,
  request: { readonly agentId: string; readonly instanceId?: string | undefined; readonly action: WorkspaceAction; readonly now: number },
): boolean => {
  const { scope } = grant
  const { action } = request
  if (
    grantStatus(grant, request.now) !== "active" ||
    !fitsCap(scope.limit, workspaceGrantCapFor(policy, scope.action)) ||
    scope.agentId.toLowerCase() !== request.agentId.toLowerCase() ||
    !grantGroupMatches(scope.groupId, request.instanceId) ||
    scope.action !== action.action ||
    workspaceGrantWidthIssue(policy, action, scope.width) !== undefined
  ) {
    return false
  }
  const want = kept(action, scope.width)
  return scope.method === want.method && scope.resource === want.resource && workspaceTargetKinds.every((key) => scope.targets[key] === want.targets[key])
}

export const coveringWorkspaceGrants = (
  policy: GrantPolicy,
  decision: WorkspaceDecision,
  grants: ReadonlyArray<WorkspaceGrant>,
  request: { readonly agentId: string; readonly instanceId?: string | undefined; readonly now: number },
): ReadonlyArray<GrantUse> | undefined =>
  coveringGrantsWith((grant: WorkspaceGrant, action: WorkspaceAction) => workspaceGrantCovers(policy, grant, { ...request, action }), decision, grants)

const domainIn = (targets: WorkspaceTargets): string | undefined => targets.recipientDomain ?? targets.recipient?.slice(targets.recipient.lastIndexOf("@") + 1)

/** Whether `outer` covers every request `inner` does, but for their limits. */
export const workspaceGrantContains = (outer: WorkspaceGrantScope, inner: WorkspaceGrantScope): boolean =>
  outer.agentId.toLowerCase() === inner.agentId.toLowerCase() &&
  grantGroupContains(outer.groupId, inner.groupId) &&
  outer.action === inner.action &&
  outer.method === inner.method &&
  outer.resource === inner.resource &&
  (reachWidths[outer.action] === undefined
    ? workspaceTargetKinds.every((key) => outer.targets[key] === inner.targets[key])
    : workspaceTargetKinds.every((key) => outer.targets[key] === undefined || outer.targets[key] === (key === "recipientDomain" ? domainIn(inner.targets) : inner.targets[key])))
