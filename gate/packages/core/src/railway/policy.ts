/**
 * The Railway gate's policy (`docs/design/railway.md` §8.3), run by the
 * generic evaluator (`../policy.ts`).
 *
 * A rule is `{action, workspace, project, environment, service, resource,
 * when, mode}`: each target a glob over ids, `resource` over `{kind}/{id}`
 * (`volume/…`, `domain/…`), and `when` the condition `agent`. Names are not
 * rule keys: an agent can rename an environment or a service. It reads one
 * action as `RailwayRuleFacts`.
 *
 * - **Doubt fails closed:** a target the request and the lookups cannot
 *   name matches only `*` in an `allow` rule, and matches in an `ask` or
 *   `deny` rule.
 * - **Every** (R§8): an action on every environment or every service, `*`,
 *   matches the same way: only `*` in an `allow` rule, since one
 *   environment of it may be one the rule does not name; any rule in an
 *   `ask` or `deny`.
 * - **None**: a target the action does not act within, such as the
 *   project of a workspace setting or the service a request creates,
 *   matches only `*`.
 */
import { Schema } from "effect"
import { CredentialId } from "../credential"
import { GrantCap } from "../grant"
import { GrantDurations } from "../grant-durations"
import { Mode } from "../mode"
import { Glob, globMatches, globRank } from "../pattern"
import {
  type ActionDecisionOf,
  actionPatternSchema,
  type DecisionOf,
  evaluateWith,
  grantCapForWith,
  grantCapsIssue,
  lockedRuleIssue,
  match,
  noMatch,
  type PolicyRules,
  type RuleMatchOf,
  specificityWith,
} from "../policy"
import { type RailwayActionName, railwayActionNames, railwayActions } from "./actions"
import type { RailwayTargetKind } from "./classified"
import type { RailwayCallAction } from "./lookup"

/** The Railway gate's catch-all action: a mutation keyed by its field. */
export const railwayOtherAction = "write.other"

export const RailwayActionNameSchema = Schema.Literals(railwayActionNames)

/** `*`, a dotted action name with `*` for any segment, or `write.other:{field}`. */
export const RailwayActionPattern = actionPatternSchema(railwayActionNames, railwayOtherAction)

export const RailwayConditions = Schema.Struct({ agent: Schema.optionalKey(Glob) })
export type RailwayConditions = typeof RailwayConditions.Type

const meta = (action: RailwayActionName) => railwayActions[action]

export const RailwayRule = Schema.Struct({
  action: RailwayActionPattern,
  /** The action's workspace id; absent: any. */
  workspace: Schema.optionalKey(Glob),
  /** The action's project id; absent: any. */
  project: Schema.optionalKey(Glob),
  /** The action's environment id; absent: any. */
  environment: Schema.optionalKey(Glob),
  /** The action's service id; absent: any. */
  service: Schema.optionalKey(Glob),
  /** The action's resource, `{kind}/{id}`; absent: any. */
  resource: Schema.optionalKey(Glob),
  when: Schema.optionalKey(RailwayConditions),
  mode: Mode,
}).check(Schema.makeFilter((rule) => lockedRuleIssue(railwayActionNames, meta, rule)))
export type RailwayRule = typeof RailwayRule.Type

export const RailwayGrantCapOverride = Schema.Struct({ action: RailwayActionNameSchema, cap: GrantCap })

export const RailwayPolicy = Schema.Struct({
  rules: Schema.Array(RailwayRule),
  /** Per-action grant caps. An override can only tighten the cap in `railwayActions`. */
  grantCaps: Schema.Array(RailwayGrantCapOverride),
  /** The minutes the approval page offers for a grant. Absent: `defaultGrantDurations`. Owner-only. */
  grantDurations: Schema.optionalKey(GrantDurations),
}).check(Schema.makeFilter((policy) => grantCapsIssue(meta, policy.grantCaps)))
export type RailwayPolicy = typeof RailwayPolicy.Type

/** The credential an intent names. */
export const RailwayCredential = Schema.Struct({ id: CredentialId })
export type RailwayCredential = typeof RailwayCredential.Type

export type RailwayCredentialChoice =
  | { readonly _tag: "Chosen"; readonly credential: RailwayCredential }
  | { readonly _tag: "Refused"; readonly message: string }

/** The candidate an `allow` names: the only one, since the proxy process sends the one whose placeholder the request carries (§7.1). */
export const railwayCredentialChoice = (candidates: ReadonlyArray<string>): RailwayCredentialChoice => {
  const [only] = candidates
  return candidates.length === 1 && only !== undefined
    ? { _tag: "Chosen", credential: { id: only } }
    : {
        _tag: "Refused",
        message: `scro: denied a call with several Railway credentials (${candidates.join(", ")}): the proxy process sends the gate the one whose placeholder the request carries\nTell the person the message: the proxy process is set up wrong.`,
      }
}

export type RailwayTargetKey = RailwayTargetKind

/** The targets a rule names. */
export const railwayFactKeys = ["workspace", "project", "environment", "service", "resource"] as const
export type RailwayFactKey = (typeof railwayFactKeys)[number]

/**
 * What a rule reads of one action: each target an id, `*` for every one,
 * `""` for none, and `undefined` for one neither the request nor the
 * lookups can name.
 */
export type RailwayRuleFacts = Readonly<Record<RailwayFactKey, string | undefined>>

export const ruleFacts = (action: Pick<RailwayCallAction, RailwayFactKey | "unknown">): RailwayRuleFacts => {
  const of = (key: RailwayFactKey) => (action.unknown.includes(key) ? undefined : action[key])
  return { workspace: of("workspace"), project: of("project"), environment: of("environment"), service: of("service"), resource: of("resource") }
}

/** A glob against one target: doubt and every match only `*` in `allow` and always otherwise; none matches only `*`. */
const globMatch = (pattern: string | undefined, value: string | undefined, mode: Mode): boolean => {
  if (pattern === undefined || pattern === "*") return true
  if (value === undefined || value === "*") return mode !== "allow"
  if (value === "") return false
  return globMatches(pattern, value)
}

export const matchFacts = (rule: RailwayRule, facts: RailwayRuleFacts): RuleMatchOf<never> =>
  railwayFactKeys.every((key) => globMatch(rule[key], facts[key], rule.mode)) ? match : noMatch

const rank = (p: string | undefined) => (p === undefined ? -1 : globRank(p))

/** The Railway vocabulary for the evaluator: the workspace as the rule scope, then project, environment, service and resource. */
export const railwayPolicyRules: PolicyRules<RailwayCallAction, RailwayRule, RailwayPolicy, RailwayTargetKey> = {
  actionNames: railwayActionNames,
  meta,
  otherAction: railwayOtherAction,
  scopeRank: (rule) => rank(rule.workspace),
  conditionRanks: (rule) => [rank(rule.project), rank(rule.environment), rank(rule.service), rank(rule.resource)],
  matchRule: (_policy, rule, action) => matchFacts(rule, ruleFacts(action)),
}

/** An action as the effective diff samples it: its facts, with no request behind them. */
export interface RailwayFactsAction {
  readonly action: RailwayActionName
  readonly operation?: string
  readonly unresolved: ReadonlyArray<RailwayTargetKey>
  readonly facts: RailwayRuleFacts
}

/** The Railway vocabulary over sampled facts, for the effective diff: the same match as `railwayPolicyRules`. */
export const railwayFactsRules: PolicyRules<RailwayFactsAction, RailwayRule, RailwayPolicy, RailwayTargetKey> = {
  ...railwayPolicyRules,
  matchRule: (_policy, rule, action) => matchFacts(rule, action.facts),
}

export const railwaySpecificity = (rule: RailwayRule): ReadonlyArray<number> => specificityWith(railwayPolicyRules, rule)

export type RailwayActionDecision = ActionDecisionOf<RailwayCallAction, RailwayTargetKey>
export type RailwayDecision = DecisionOf<RailwayCallAction, RailwayTargetKey>

export const evaluateRailway = (
  policy: RailwayPolicy,
  request: { readonly agentId: string; readonly actions: ReadonlyArray<RailwayCallAction> },
): RailwayDecision => evaluateWith(railwayPolicyRules, policy, request)

export const railwayGrantCapFor = (policy: Pick<RailwayPolicy, "grantCaps">, action: RailwayActionName) => grantCapForWith(meta, policy, action)

/** The policy before the first signed version: each unlocked action's default mode, on any target (§8.5). */
export const railwayDefaultPolicy: RailwayPolicy = {
  rules: railwayActionNames.filter((name) => !railwayActions[name].locked).map((name): RailwayRule => ({ action: name, mode: railwayActions[name].defaultMode })),
  grantCaps: [],
}
