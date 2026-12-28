/**
 * Grants (D26), generic over a gate module's scope: a signed approval that
 * also covers future matching requests, bounded by time and uses.
 *
 * A grant ends at `minutes` or `uses`, whichever comes first, and both must
 * fit under the action's grant cap in the policy. A cap of `none` means the
 * action cannot be granted at all. Grants only turn an `ask` into an `allow`:
 * the gate evaluates the policy first, and a `deny` stays a `deny` whatever
 * grants exist.
 *
 * A gate module owns its grant scope: which targets a grant keeps, its widths,
 * and when a grant covers a classified action. This module owns the bounds,
 * the lifecycle of a grant's uses, and spending grants on an `ask` decision.
 */
import { Result, Schema } from "effect"
import type { DecisionOf } from "./policy"

/** Grant bounds. A grant ends at `minutes` or `uses`, whichever comes first (D26). */
export const GrantLimit = Schema.Struct({
  minutes: Schema.Int.check(Schema.isGreaterThanOrEqualTo(1)),
  uses: Schema.Int.check(Schema.isGreaterThanOrEqualTo(1)),
})
export type GrantLimit = typeof GrantLimit.Type

export const GrantCap = Schema.Union([Schema.Literal("none"), GrantLimit])
export type GrantCap = typeof GrantCap.Type

/** The tighter of two caps. */
export const tighterCap = (a: GrantCap, b: GrantCap): GrantCap =>
  a === "none" || b === "none"
    ? "none"
    : { minutes: Math.min(a.minutes, b.minutes), uses: Math.min(a.uses, b.uses) }

/** Whether a limit fits under a cap. */
export const fitsCap = (limit: GrantLimit, cap: GrantCap): boolean =>
  cap !== "none" && limit.minutes <= cap.minutes && limit.uses <= cap.uses

/** Whether `cap` allows nothing that `bound` does not. */
export const capWithin = (cap: GrantCap, bound: GrantCap): boolean => cap === "none" || fitsCap(cap, bound)

/**
 * A grant could not be made or spent. `reason` is `expired` or `used-up` for
 * a spent grant, or a gate module's reason for a scope it refuses
 * (`not-grantable`, `cap-exceeded`, …).
 */
export class GrantError extends Schema.TaggedError<GrantError>()("GrantError", {
  reason: Schema.NonEmptyString,
  message: Schema.String,
}) {}

/**
 * Namespace-aware group extractor for verified caller `instance_id` values.
 * Only canonical forwarder caller instance IDs (`fw:<tok>:g_<group>[/m_<member>]`)
 * are split on `/`; explicit group block selectors (`fw:<tok>:g_<group>/*`) are
 * NOT caller instance IDs (use `groupBlockTarget` for block selectors).
 * Cloud-job `jwt:...` instance IDs (which may contain `/` in repo subjects such
 * as `jwt:ci:repo:octo/hello:pull_request`) are returned whole.
 */
const forwarderInstancePattern = /^fw:[A-Za-z0-9_-]{11}:g_[A-Za-z0-9_-]{4,32}(?:\/m_[A-Za-z0-9_-]{1,32})?$/
const forwarderGroupBlockPattern = /^fw:[A-Za-z0-9_-]{11}:g_[A-Za-z0-9_-]{4,32}\/\*$/

export const groupOf = (instanceId: string | undefined): string | undefined => {
  if (instanceId === undefined || instanceId === "") return undefined
  if (forwarderInstancePattern.test(instanceId)) {
    const slash = instanceId.indexOf("/")
    return slash === -1 ? instanceId : instanceId.slice(0, slash)
  }
  return instanceId
}

/** Whether `instanceId` is an explicit forwarder group block selector (`fw:<tok>:g_<group>/*`). */
export const isGroupBlockSelector = (instanceId: string | null | undefined): boolean =>
  typeof instanceId === "string" && forwarderGroupBlockPattern.test(instanceId)

/** Returns the target group id of a group block selector (`fw:<tok>:g_<group>/*` -> `fw:<tok>:g_<group>`). */
export const groupBlockTarget = (instanceId: string | null | undefined): string | undefined =>
  isGroupBlockSelector(instanceId) && typeof instanceId === "string" ? instanceId.slice(0, -2) : undefined

/**
 * Whether a grant's optional `groupId` covers a request with `requestInstanceId`:
 * - Machine grant (`scopeGroupId === undefined`): covers every caller of `agentId`.
 * - Group grant (`scopeGroupId !== undefined`): covers only callers with `groupOf(requestInstanceId) === scopeGroupId`.
 */
export const grantGroupMatches = (scopeGroupId: string | undefined, requestInstanceId: string | undefined): boolean =>
  scopeGroupId === undefined || groupOf(requestInstanceId) === scopeGroupId

/**
 * Whether an outer grant's `groupId` contains an inner grant's `groupId`:
 * - Machine grant (`outerGroupId === undefined`): contains both machine and group grants of `agentId`.
 * - Group grant (`outerGroupId !== undefined`): contains only same-group grants (`innerGroupId === outerGroupId`).
 */
export const grantGroupContains = (outerGroupId: string | undefined, innerGroupId: string | undefined): boolean =>
  outerGroupId === undefined || innerGroupId === outerGroupId

/** Audience choice for a grant when the approval carries a verified `instanceId`. */
export const GrantAudience = Schema.Literals(["group", "machine"])
export type GrantAudience = typeof GrantAudience.Type

const cloudJobInstancePattern = /^jwt:[a-z0-9][a-z0-9._-]{0,63}:./

/** Whether the proxy process verified `instanceId` as a run of a cloud job (`jwt:<trust_id>:<key>`). */
export const isCloudJobInstance = (instanceId: unknown): boolean => typeof instanceId === "string" && cloudJobInstancePattern.test(instanceId)

/** What the approval calls the intent's `agentId`: a cloud job's name or a machine's (C-cloud-job-label). */
export const agentIdLabel = (intent: object): "Cloud job" | "Machine name" =>
  "instanceId" in intent && isCloudJobInstance(intent.instanceId) ? "Cloud job" : "Machine name"

/** Human-readable label for a group-scoped grant chip, derived from `instanceId`. */
export const grantAudienceLabel = (instanceId: string): string => {
  if (instanceId.startsWith("jwt:")) return "This run"
  if (forwarderInstancePattern.test(instanceId)) return "This session group"
  return "This session"
}

/** Non-deictic glossary kind and short identifier for an instance id or group block selector. */
export const formatInstanceScope = (
  instanceId: string,
): { readonly kind: "session group" | "session" | "run"; readonly short: string } => {
  const target = groupBlockTarget(instanceId)
  if (target !== undefined) {
    const colon = target.lastIndexOf(":")
    return { kind: "session group", short: colon === -1 ? target : target.slice(colon + 1) }
  }
  if (forwarderInstancePattern.test(instanceId)) {
    const colon = instanceId.lastIndexOf(":")
    const suffix = colon === -1 ? instanceId : instanceId.slice(colon + 1)
    return { kind: suffix.includes("/") ? "session" : "session group", short: suffix }
  }
  return { kind: "run", short: instanceId }
}

/** Optional `GrantOffer.group` payload derived from an intent's `instanceId`. */
export const grantOfferGroup = (instanceId: string | undefined): { readonly id: string; readonly label: string } | undefined => {
  if (instanceId === undefined || isGroupBlockSelector(instanceId)) return undefined
  const id = groupOf(instanceId)
  if (id === undefined) return undefined
  return { id, label: grantAudienceLabel(instanceId) }
}

/** What every gate module's grant scope carries: the agent, optional group, the action and the bounds. */
export interface GrantScopeShape {
  readonly agentId: string
  readonly groupId?: string
  readonly action: string
  readonly limit: GrantLimit
}

/** A grant: its scope, when it was made, and the uses it spent. */
export interface GrantOf<S extends GrantScopeShape> {
  readonly id: string
  readonly scope: S
  /** Epoch milliseconds. */
  readonly createdAt: number
  /** Uses consumed so far. */
  readonly used: number
}

/** The grant schema for a gate module's scope schema. */
export const grantSchema = <S extends Schema.Top>(scope: S) =>
  Schema.Struct({
    id: Schema.NonEmptyString,
    scope,
    /** Epoch milliseconds. */
    createdAt: Schema.Int,
    /** Uses consumed so far. */
    used: Schema.Int.check(Schema.isGreaterThanOrEqualTo(0)),
  })

export const grantExpiresAt = (grant: GrantOf<GrantScopeShape>): number =>
  grant.createdAt + grant.scope.limit.minutes * 60_000

export type GrantStatus = "active" | "expired" | "used-up"

export const grantStatus = (grant: GrantOf<GrantScopeShape>, now: number): GrantStatus => {
  if (now >= grantExpiresAt(grant)) return "expired"
  if (grant.used >= grant.scope.limit.uses) return "used-up"
  return "active"
}

/** Uses one request spends of one grant. */
export interface GrantUse {
  readonly id: string
  readonly count: number
}

/**
 * Turns an `ask` decision into the grants that cover it: each covering grant
 * once, with the uses it spends, one per `ask` action it covers. A grant may
 * cover several actions if it has the uses left. Returns `undefined` unless the
 * decision is `ask` and every `ask` action is covered. The store spends all the
 * uses in one transaction, or none (D27). `covers` is the gate module's check
 * of one grant against one action.
 */
export const coveringGrantsWith = <C, K, G extends GrantOf<GrantScopeShape>>(
  covers: (grant: G, action: C) => boolean,
  decision: DecisionOf<C, K>,
  grants: ReadonlyArray<G>,
): ReadonlyArray<GrantUse> | undefined => {
  if (decision.mode !== "ask") return undefined
  const spent = new Map<string, number>()
  for (const { action, mode } of decision.actions) {
    if (mode !== "ask") continue
    const grant = grants.find((g) => {
      const left = g.scope.limit.uses - g.used - (spent.get(g.id) ?? 0)
      return left > 0 && covers(g, action)
    })
    if (grant === undefined) return undefined
    spent.set(grant.id, (spent.get(grant.id) ?? 0) + 1)
  }
  return [...spent].map(([id, count]) => ({ id, count }))
}

/** Records `count` uses. The store must apply it atomically with the check (D27). */
export const useGrant = <G extends GrantOf<GrantScopeShape>>(
  grant: G,
  count: number,
  now: number,
): Result.Result<G, GrantError> => {
  const status = grantStatus(grant, now)
  if (status !== "active") {
    return Result.fail(new GrantError({ reason: status, message: `grant ${grant.id} is ${status}` }))
  }
  return grant.used + count > grant.scope.limit.uses
    ? Result.fail(new GrantError({ reason: "used-up", message: `grant ${grant.id} has fewer than ${count} uses left` }))
    : Result.succeed({ ...grant, used: grant.used + count })
}
