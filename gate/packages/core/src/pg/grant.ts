/**
 * Timed grants for pinned `pg.read` operations.
 *
 * `pg.mutation` always has `grantCap: "none"` (fresh passkey tap required
 * every time). A pinned `pg.read` operation configured to `ask` can issue a
 * bounded grant scoped to `(agentId, groupId?, targetId, operationId)` under
 * `pgActions["pg.read"].grantCap` (or a tighter `grantCaps` override).
 */
import { Result, Schema } from "effect"
import {
  coveringGrantsWith,
  fitsCap,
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
import { canonicalJson } from "../intent"
import type { DecisionOf } from "../policy"
import { grantCapForWith } from "../policy"
import { type PgActionName, pgActions } from "./actions"
import type { PgCallAction, PgTargetKind } from "./classify"
import type { PgPolicy } from "./policy"

export const pgGrantWidths = ["operation"] as const
export const PgGrantWidth = Schema.Literals(pgGrantWidths)
export type PgGrantWidth = typeof PgGrantWidth.Type

export const PgGrantScope = Schema.Struct({
  agentId: Schema.NonEmptyString,
  groupId: Schema.optionalKey(Schema.NonEmptyString),
  action: Schema.Literal("pg.read"),
  targetId: Schema.NonEmptyString,
  operationId: Schema.NonEmptyString,
  limit: GrantLimit,
})
export type PgGrantScope = typeof PgGrantScope.Type

export const PgGrant = grantSchema(PgGrantScope)
export type PgGrant = typeof PgGrant.Type

export const pgGrantCapFor = (policy: Pick<PgPolicy, "grantCaps">, action: PgActionName): GrantCap =>
  grantCapForWith((a) => pgActions[a], policy, action)

export const pgGrantText = (scope: PgGrantScope): string =>
  `${scope.action} on ${scope.targetId}/${scope.operationId}`

export const pgGrantReach = (scope: PgGrantScope): string =>
  `run ${scope.operationId} on ${scope.targetId}`

export const pgGrantContains = (outer: PgGrantScope, inner: PgGrantScope): boolean =>
  outer.agentId.toLowerCase() === inner.agentId.toLowerCase() &&
  grantGroupContains(outer.groupId, inner.groupId) &&
  outer.action === inner.action &&
  outer.targetId === inner.targetId &&
  outer.operationId === inner.operationId

export const pgGrantScopeOf = (options: {
  readonly agentId: string
  readonly groupId?: string | undefined
  readonly action: Pick<PgCallAction, "action" | "targetId" | "operationId">
  readonly limit: GrantLimit
}): PgGrantScope | undefined => {
  if (options.action.action !== "pg.read") return undefined
  if (options.action.targetId === "" || options.action.operationId === "") return undefined
  return {
    agentId: options.agentId,
    ...(options.groupId === undefined ? {} : { groupId: options.groupId }),
    action: "pg.read",
    targetId: options.action.targetId,
    operationId: options.action.operationId,
    limit: options.limit,
  }
}

export const pgGrantScopeFor = (
  policy: Pick<PgPolicy, "grantCaps">,
  options: {
    readonly agentId: string
    readonly groupId?: string | undefined
    readonly action: Pick<PgCallAction, "action" | "targetId" | "operationId">
    readonly limit: GrantLimit
  },
): Result.Result<PgGrantScope, GrantError> => {
  if (options.action.action === "pg.mutation") {
    return Result.fail(
      new GrantError({
        reason: "not-grantable",
        message: "PostgreSQL mutations are single-use only and cannot create grants.",
      }),
    )
  }
  const cap = pgGrantCapFor(policy, options.action.action)
  if (cap === "none") {
    return Result.fail(new GrantError({ reason: "not-grantable", message: `${options.action.action} cannot be granted` }))
  }
  if (!fitsCap(options.limit, cap)) {
    return Result.fail(
      new GrantError({
        reason: "cap-exceeded",
        message: `${options.action.action} grants are capped at ${cap.minutes} min and ${cap.uses} uses`,
      }),
    )
  }
  const scope = pgGrantScopeOf(options)
  return scope === undefined
    ? Result.fail(new GrantError({ reason: "not-grantable", message: `${options.action.action} cannot be granted` }))
    : Result.succeed(scope)
}

export const checkedPgGrant = (
  policy: Pick<PgPolicy, "grantCaps">,
  options: {
    readonly agentId: string
    readonly instanceId?: string | undefined
    readonly action: Pick<PgCallAction, "action" | "targetId" | "operationId">
  },
  scope: PgGrantScope,
  signedText: string,
): Result.Result<PgGrantScope, GrantError> => {
  if (scope.groupId !== undefined && scope.groupId !== groupOf(options.instanceId)) {
    return Result.fail(new GrantError({ reason: "scope-mismatch", message: "the grant names another session or group" }))
  }
  return Result.flatMap(
    pgGrantScopeFor(policy, { ...options, groupId: scope.groupId, limit: scope.limit }),
    (expected) =>
      Result.getOrUndefined(canonicalJson(expected)) === signedText
        ? Result.succeed(expected)
        : Result.fail(
            new GrantError({
              reason: "scope-mismatch",
              message: "the grant is not one the policy in force offers for this approval",
            }),
          ),
  )
}

export const pgGrantCovers = (
  policy: Pick<PgPolicy, "grantCaps">,
  grant: PgGrant,
  request: {
    readonly agentId: string
    readonly instanceId?: string | undefined
    readonly action: PgCallAction
    readonly now: number
  },
): boolean => {
  const { scope } = grant
  const { action } = request
  return (
    action.action === "pg.read" &&
    action.kind === "read" &&
    grantStatus(grant, request.now) === "active" &&
    fitsCap(scope.limit, pgGrantCapFor(policy, "pg.read")) &&
    scope.agentId.toLowerCase() === request.agentId.toLowerCase() &&
    grantGroupMatches(scope.groupId, request.instanceId) &&
    scope.action === "pg.read" &&
    scope.targetId === action.targetId &&
    scope.operationId === action.operationId
  )
}

export const coveringPgGrants = (
  policy: Pick<PgPolicy, "grantCaps">,
  decision: DecisionOf<PgCallAction, PgTargetKind>,
  grants: ReadonlyArray<PgGrant>,
  request: { readonly agentId: string; readonly instanceId?: string | undefined; readonly now: number },
): ReadonlyArray<GrantUse> | undefined =>
  coveringGrantsWith(
    (grant: PgGrant, action: PgCallAction) => pgGrantCovers(policy, grant, { ...request, action }),
    decision,
    grants,
  )
