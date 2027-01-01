/**
 * The SSH gate's grants: more logins as one user to one SSH target with one
 * SSH key. The proxy process reads the signed scope itself and refuses any
 * member it does not know, so the scope holds exactly these.
 */
import { Result, Schema } from "effect"
import {
  coveringGrantsWith,
  fitsCap,
  formatInstanceScope,
  type GrantCap,
  GrantError,
  grantGroupContains,
  grantGroupMatches,
  GrantLimit,
  grantSchema,
  grantStatus,
  type GrantUse,
  groupOf,
} from "../grant"
import { grantCapForWith } from "../policy"
import { type SshActionName, sshActions } from "./actions"
import type { SshCallAction } from "./classify"
import type { SshDecision, SshPolicy } from "./policy"

/** The one width; the scope itself does not name it. */
export const sshGrantWidth = "login"

export const SshGrantScope = Schema.Struct({
  agentId: Schema.NonEmptyString,
  groupId: Schema.optionalKey(Schema.NonEmptyString),
  action: Schema.Literal("ssh.connect"),
  targetId: Schema.NonEmptyString,
  remoteUser: Schema.NonEmptyString,
  credentialId: Schema.NonEmptyString,
  limit: GrantLimit,
})
export type SshGrantScope = typeof SshGrantScope.Type

export const SshGrant = grantSchema(SshGrantScope)
export type SshGrant = typeof SshGrant.Type

/** What a grant reads of a login. */
export type SshGrantable = Pick<SshCallAction, "action" | "targetId" | "remoteUser" | "credentialId">

export const sshGrantCapFor = (policy: Pick<SshPolicy, "grantCaps">, action: SshActionName): GrantCap =>
  grantCapForWith((a: SshActionName) => sshActions[a], policy, action)

export const sshGrantReach = (scope: SshGrantScope): string => {
  const base = `log in to ${scope.targetId} as ${scope.remoteUser} with ${scope.credentialId}`
  if (scope.groupId === undefined) return base
  const audience = formatInstanceScope(scope.groupId)
  return `${base} in ${audience.kind} ${audience.short}`
}

export const sshGrantText = (scope: SshGrantScope): string => `SSH logins to ${scope.targetId} as ${scope.remoteUser}`

export const sshGrantContains = (outer: SshGrantScope, inner: SshGrantScope): boolean =>
  outer.agentId.toLowerCase() === inner.agentId.toLowerCase() &&
  grantGroupContains(outer.groupId, inner.groupId) &&
  outer.targetId === inner.targetId &&
  outer.remoteUser === inner.remoteUser &&
  outer.credentialId === inner.credentialId

/** The grant the policy offers for `action` at `limit`, or why it offers none. */
export const sshGrantScopeFor = (
  policy: Pick<SshPolicy, "grantCaps">,
  options: {
    readonly agentId: string
    readonly instanceId?: string | undefined
    readonly groupId?: string | undefined
    readonly action: SshGrantable
    readonly limit: GrantLimit
  },
): Result.Result<SshGrantScope, GrantError> => {
  const { action, agentId, groupId, limit } = options
  const cap = sshGrantCapFor(policy, action.action)
  if (action.action !== "ssh.connect" || cap === "none") {
    return Result.fail(new GrantError({ reason: "not-grantable", message: `${action.action} gets no grant: each login needs its own approval` }))
  }
  if (groupId !== undefined && groupId !== groupOf(options.instanceId)) {
    return Result.fail(new GrantError({ reason: "scope-mismatch", message: "The grant names another session or group." }))
  }
  if (!fitsCap(limit, cap)) {
    return Result.fail(new GrantError({ reason: "cap-exceeded", message: `ssh.connect grants are capped at ${cap.minutes} min and ${cap.uses} uses` }))
  }
  return Result.succeed({
    agentId,
    ...(groupId === undefined ? {} : { groupId }),
    action: action.action,
    targetId: action.targetId,
    remoteUser: action.remoteUser,
    credentialId: action.credentialId,
    limit,
  })
}

const sshGrantCovers = (
  policy: Pick<SshPolicy, "grantCaps">,
  grant: SshGrant,
  request: { readonly agentId: string; readonly instanceId?: string | undefined; readonly now: number },
  action: SshGrantable,
): boolean =>
  action.action === "ssh.connect" &&
  grantStatus(grant, request.now) === "active" &&
  fitsCap(grant.scope.limit, sshGrantCapFor(policy, "ssh.connect")) &&
  grant.scope.agentId.toLowerCase() === request.agentId.toLowerCase() &&
  grantGroupMatches(grant.scope.groupId, request.instanceId) &&
  grant.scope.targetId === action.targetId &&
  grant.scope.remoteUser === action.remoteUser &&
  grant.scope.credentialId === action.credentialId

export const coveringSshGrants = (
  policy: Pick<SshPolicy, "grantCaps">,
  decision: SshDecision,
  grants: ReadonlyArray<SshGrant>,
  request: { readonly agentId: string; readonly instanceId?: string | undefined; readonly now: number },
): ReadonlyArray<GrantUse> | undefined =>
  coveringGrantsWith((grant: SshGrant, action: SshCallAction) => sshGrantCovers(policy, grant, request, action), decision, grants)
