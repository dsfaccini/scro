/**
 * The Fly gate's policy (`docs/design/fly.md` §6.3), run by the generic
 * evaluator (`../policy.ts`).
 *
 * A rule is `{action, org, app, resource, when, mode}`: `org` an org slug
 * glob, `app` an app name glob, `resource` a `{kind}/{id}` glob
 * (`machine/e784…`, `volume/vol_…`, `secret/NAME`), and `when` the
 * condition `agent`. It reads one action as `FlyRuleFacts`.
 *
 * - **Doubt fails closed:** an org, app or resource the request and the
 *   lookups cannot tell matches only `*` in an `allow` rule, and matches in
 *   an `ask` or `deny` rule.
 * - **None:** a target the operation does not name, such as the app of an
 *   org route, matches only `*`.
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
import { type FlyActionName, flyActionNames, flyActions } from "./actions"
import type { FlyTargetKind } from "./classify"
import type { FlyCallAction } from "./lookup"

/** The Fly gate's catch-all action: an operation no row names, keyed by its name. */
export const flyOtherAction = "write.other"

export const FlyActionNameSchema = Schema.Literals(flyActionNames)

/** `*`, a dotted action name with `*` for any segment, or `write.other:{operation}`. */
export const FlyActionPattern = actionPatternSchema(flyActionNames, flyOtherAction)

export const FlyConditions = Schema.Struct({ agent: Schema.optionalKey(Glob) })
export type FlyConditions = typeof FlyConditions.Type

const meta = (action: FlyActionName) => flyActions[action]

export const FlyRule = Schema.Struct({
  action: FlyActionPattern,
  /** The action's org slug; absent: any. */
  org: Schema.optionalKey(Glob),
  /** The action's app name; absent: any. */
  app: Schema.optionalKey(Glob),
  /** The action's resource, `{kind}/{id}`; absent: any. */
  resource: Schema.optionalKey(Glob),
  when: Schema.optionalKey(FlyConditions),
  mode: Mode,
}).check(Schema.makeFilter((rule) => lockedRuleIssue(flyActionNames, meta, rule)))
export type FlyRule = typeof FlyRule.Type

export const FlyGrantCapOverride = Schema.Struct({ action: FlyActionNameSchema, cap: GrantCap })

export const FlyPolicy = Schema.Struct({
  rules: Schema.Array(FlyRule),
  /** Per-action grant caps. An override can only tighten the cap in `flyActions`. */
  grantCaps: Schema.Array(FlyGrantCapOverride),
  /** The minutes the approval page offers for a grant. Absent: `defaultGrantDurations`. Owner-only. */
  grantDurations: Schema.optionalKey(GrantDurations),
}).check(Schema.makeFilter((policy) => grantCapsIssue(meta, policy.grantCaps)))
export type FlyPolicy = typeof FlyPolicy.Type

/** The credential an intent names. */
export const FlyCredential = Schema.Struct({ id: CredentialId })
export type FlyCredential = typeof FlyCredential.Type

export type FlyCredentialChoice = { readonly _tag: "Chosen"; readonly credential: FlyCredential } | { readonly _tag: "Refused"; readonly message: string }

/**
 * The candidate an `allow` names: the only one. The authorize call never
 * carries `Authorization`, so the gate cannot read which placeholder the
 * request carries: the proxy process picks by placeholder and offers one.
 */
export const flyCredentialChoice = (candidates: ReadonlyArray<string>): FlyCredentialChoice => {
  const [only] = candidates
  return candidates.length === 1 && only !== undefined
    ? { _tag: "Chosen", credential: { id: only } }
    : {
        _tag: "Refused",
        message: `scro: denied a call with several Fly.io credentials (${candidates.join(", ")}): the proxy process chooses one by its placeholder\nSend the placeholder of one credential as the token.`,
      }
}

export type FlyTargetKey = FlyTargetKind

/** What a rule's doubt covers. */
export type FlyFactKey = "org" | "app" | "resource"

/** What a rule reads of one action. A value empty and its key not in `unknown` is a target the operation does not name. */
export interface FlyRuleFacts {
  readonly org: ReadonlyArray<string>
  readonly app: ReadonlyArray<string>
  readonly resource: ReadonlyArray<string>
  readonly unknown: ReadonlyArray<FlyFactKey>
}

const known = (value: string | undefined): ReadonlyArray<string> => (value === undefined || value === "" ? [] : [value])

export const ruleFacts = (action: Pick<FlyCallAction, "org" | "app" | "resource" | "unknown">): FlyRuleFacts => {
  const unknown = new Set<FlyFactKey>()
  for (const k of action.unknown) if (k === "org" || k === "app" || k === "resource") unknown.add(k)
  if (action.org === undefined) unknown.add("org")
  if (action.app === undefined) unknown.add("app")
  if (action.resource === undefined) unknown.add("resource")
  return { org: known(action.org), app: known(action.app), resource: known(action.resource), unknown: [...unknown] }
}

/** A glob against what the facts give: doubt matches only `*` in `allow` and always otherwise; none matches only `*`. */
const globsMatch = (pattern: string | undefined, values: ReadonlyArray<string>, doubt: boolean, mode: Mode): boolean => {
  if (pattern === undefined || pattern === "*") return true
  if (doubt) return mode !== "allow"
  if (values.length === 0) return false
  return values.every((v) => globMatches(pattern, v))
}

export const matchFacts = (rule: FlyRule, facts: FlyRuleFacts): RuleMatchOf<never> => {
  const doubt = (key: FlyFactKey) => facts.unknown.includes(key)
  if (!globsMatch(rule.org, facts.org, doubt("org"), rule.mode)) return noMatch
  if (!globsMatch(rule.app, facts.app, doubt("app"), rule.mode)) return noMatch
  if (!globsMatch(rule.resource, facts.resource, doubt("resource"), rule.mode)) return noMatch
  return match
}

const rank = (p: string | undefined) => (p === undefined ? -1 : globRank(p))

/** The Fly vocabulary for the evaluator: the org as the rule scope, then app and resource. */
export const flyPolicyRules: PolicyRules<FlyCallAction, FlyRule, FlyPolicy, FlyTargetKey> = {
  actionNames: flyActionNames,
  meta,
  otherAction: flyOtherAction,
  scopeRank: (rule) => rank(rule.org),
  conditionRanks: (rule) => [rank(rule.app), rank(rule.resource)],
  matchRule: (_policy, rule, action) => matchFacts(rule, ruleFacts(action)),
}

/** An action as the effective diff samples it: its facts, with no request behind them. */
export interface FlyFactsAction {
  readonly action: FlyActionName
  readonly operation?: string
  readonly unresolved: ReadonlyArray<FlyTargetKey>
  readonly facts: FlyRuleFacts
}

/** The Fly vocabulary over sampled facts, for the effective diff: the same match as `flyPolicyRules`. */
export const flyFactsRules: PolicyRules<FlyFactsAction, FlyRule, FlyPolicy, FlyTargetKey> = {
  ...flyPolicyRules,
  matchRule: (_policy, rule, action) => matchFacts(rule, action.facts),
}

export const flySpecificity = (rule: FlyRule): ReadonlyArray<number> => specificityWith(flyPolicyRules, rule)

export type FlyActionDecision = ActionDecisionOf<FlyCallAction, FlyTargetKey>
export type FlyDecision = DecisionOf<FlyCallAction, FlyTargetKey>

export const evaluateFly = (policy: FlyPolicy, request: { readonly agentId: string; readonly actions: ReadonlyArray<FlyCallAction> }): FlyDecision =>
  evaluateWith(flyPolicyRules, policy, request)

export const flyGrantCapFor = (policy: Pick<FlyPolicy, "grantCaps">, action: FlyActionName) => grantCapForWith(meta, policy, action)

/** The policy before the first signed version: each unlocked action's default mode, on any scope. */
export const flyDefaultPolicy: FlyPolicy = {
  rules: flyActionNames.filter((name) => !flyActions[name].locked).map((name): FlyRule => ({ action: name, mode: flyActions[name].defaultMode })),
  grantCaps: [],
}
