/**
 * The Google Cloud gate's policy (`docs/design/google-cloud.md` §4.3), run
 * by the generic evaluator (`../policy.ts`).
 *
 * A rule is `(action pattern, project, location, resource, conditions) →
 * mode`. It reads one action as `GcpRuleFacts`: the action's project and
 * location targets, its resource, and the names `model`, `endpoint`,
 * `bucket` and `serviceAccount`.
 *
 * Doubt fails closed, as on AWS: a project, location or resource the facts
 * cannot tell, or a name the request may hold but the gate cannot read,
 * matches only `*` in an `allow` rule, and matches in an `ask` or `deny`
 * rule. A condition on a kind the action does not name never matches an
 * `allow` rule (even with `*`), and matches `*` in an `ask` or `deny` rule. A
 * resource that names a set, an output prefix or a wildcard URI, matches an
 * `allow` rule only when the pattern covers the whole set, and an `ask` or
 * `deny` rule when the two overlap.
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
  composableGrantCapForWith,
  type DecisionOf,
  evaluateWith,
  grantCapsIssue,
  lockedRuleIssue,
  match,
  noMatch,
  type PolicyRules,
  type RuleMatchOf,
  specificityWith,
} from "../policy"
import {
  type CanonicalPayloadVisibility,
  defaultGcpPayloadVisibility,
  normalizePayloadVisibility,
  PayloadVisibility,
} from "../llm-payload"
import { type GcpActionName, gcpActionNames, gcpActions, type GcpConditionKey, gcpConditionKeys } from "./actions"
import type { GcpAction, GcpTargetKind } from "./classify"

/** The Google Cloud gate's catch-all action: a write no row names, keyed by its method id. */
export const gcpOtherAction = "write.other"

export const GcpActionNameSchema = Schema.Literals(gcpActionNames)

/** `*`, a dotted action name with `*` for any segment, or `write.other:{method id}`. */
export const GcpActionPattern = actionPatternSchema(gcpActionNames, gcpOtherAction)

export const GcpConditions = Schema.Struct({
  agent: Schema.optionalKey(Glob),
  model: Schema.optionalKey(Glob),
  endpoint: Schema.optionalKey(Glob),
  bucket: Schema.optionalKey(Glob),
  serviceAccount: Schema.optionalKey(Glob),
})
export type GcpConditions = typeof GcpConditions.Type

const meta = (action: GcpActionName) => gcpActions[action]

export const GcpRule = Schema.Struct({
  action: GcpActionPattern,
  /** The action's project; absent: any. */
  project: Schema.optionalKey(Glob),
  /** The action's location; absent: any. */
  location: Schema.optionalKey(Glob),
  /** The action's resource: a resource name such as `projects/p/locations/l/endpoints/e`, or `gs://bucket/object`; absent: any. */
  resource: Schema.optionalKey(Glob),
  when: Schema.optionalKey(GcpConditions),
  mode: Mode,
}).check(Schema.makeFilter((rule) => lockedRuleIssue(gcpActionNames, meta, rule)))
export type GcpRule = typeof GcpRule.Type

export const GcpGrantCapOverride = Schema.Struct({ action: GcpActionNameSchema, cap: GrantCap })

export const GcpPolicy = Schema.Struct({
  rules: Schema.Array(GcpRule),
  /** Per-action grant caps. An override can only tighten the cap in `gcpActions`. */
  grantCaps: Schema.Array(GcpGrantCapOverride),
  /** The minutes the approval page offers for a grant. Absent: `defaultGrantDurations`. Owner-only. */
  grantDurations: Schema.optionalKey(GrantDurations),
  /** How much LLM request payload text appears on approvals and in History. Absent: `"redacted"`. */
  payloadVisibility: Schema.optionalKey(PayloadVisibility),
}).check(Schema.makeFilter((policy) => grantCapsIssue(meta, policy.grantCaps)))
export type GcpPolicy = typeof GcpPolicy.Type

/** The credential an intent names. The proxy process sends one candidate: the one whose placeholder the request carries (§3). */
export const GcpCredential = Schema.Struct({ id: CredentialId })
export type GcpCredential = typeof GcpCredential.Type

export type GcpCredentialChoice =
  | { readonly _tag: "Chosen"; readonly credential: GcpCredential }
  | { readonly _tag: "Refused"; readonly message: string }

/** The candidate an `allow` names: the only one. A call with several is refused. */
export const gcpCredentialChoice = (candidates: ReadonlyArray<string>): GcpCredentialChoice => {
  const [only] = candidates
  return candidates.length === 1 && only !== undefined
    ? { _tag: "Chosen", credential: { id: only } }
    : {
        _tag: "Refused",
        message: `scro: denied a call with several Google credentials (${candidates.join(", ")}): the proxy process chooses one by its placeholder\nSend the placeholder of one credential as the bearer token.`,
      }
}

/** The target keys the evaluator reports unresolved; the classifier leaves none. */
export type GcpTargetKey = GcpTargetKind

/** What a rule reads of one action; `undefined` is what the facts cannot tell. */
export interface GcpRuleFacts {
  readonly project: string | undefined
  readonly location: string | undefined
  readonly resource: string | undefined
  readonly resourceSet: boolean
  readonly names: Readonly<Partial<Record<GcpConditionKey, string>>>
  /** Kinds the request may name but the gate cannot read. */
  readonly unknownNames: ReadonlyArray<GcpConditionKey>
}

export const ruleFacts = (action: GcpAction): GcpRuleFacts => {
  const names: Partial<Record<GcpConditionKey, string>> = {}
  for (const key of gcpConditionKeys) {
    const value = action.targets[key]
    if (value !== undefined) names[key] = value
  }
  return {
    project: action.targets.project,
    location: action.targets.location,
    resource: action.resource,
    resourceSet: action.resourceSet === true,
    names,
    unknownNames: gcpConditionKeys.filter((k) => action.unknown.includes(k)),
  }
}

/** A scope pattern against a value the facts may not tell: doubt matches only `*` in `allow`, and always otherwise. */
const scopeMatches = (pattern: string | undefined, value: string | undefined, mode: Mode): boolean => {
  if (pattern === undefined || pattern === "*") return true
  if (value === undefined) return mode !== "allow"
  return globMatches(pattern, value)
}

/** A resource pattern against the action's resource, which may name every name under it. */
const resourceMatches = (pattern: string | undefined, facts: GcpRuleFacts, mode: Mode): boolean => {
  const { resource } = facts
  if (pattern === undefined || pattern === "*" || resource === undefined || !facts.resourceSet) return scopeMatches(pattern, resource, mode)
  const prefix = pattern.endsWith("*") ? pattern.slice(0, -1) : pattern
  if (mode === "allow") return pattern.endsWith("*") && resource.startsWith(prefix)
  return prefix.startsWith(resource) || (pattern.endsWith("*") && resource.startsWith(prefix))
}

/** A condition on `key`: an `allow` with `*` still requires a named (or unknown) target of `key`, so `when: { model: "*" }` never matches endpoint-only calls. */
export const conditionMatches = (key: GcpConditionKey, pattern: string, facts: GcpRuleFacts, mode: Mode): boolean => {
  if (facts.unknownNames.includes(key)) return pattern === "*" || mode !== "allow"
  const name = facts.names[key]
  if (name === undefined) return pattern === "*" && mode !== "allow"
  return pattern === "*" || globMatches(pattern, name)
}

export const matchFacts = (rule: GcpRule, facts: GcpRuleFacts): RuleMatchOf<never> => {
  if (!scopeMatches(rule.project, facts.project, rule.mode)) return noMatch
  if (!scopeMatches(rule.location, facts.location, rule.mode)) return noMatch
  if (!resourceMatches(rule.resource, facts, rule.mode)) return noMatch
  const when: GcpConditions = rule.when ?? {}
  for (const key of gcpConditionKeys) {
    const pattern = when[key]
    if (pattern !== undefined && !conditionMatches(key, pattern, facts, rule.mode)) return noMatch
  }
  return match
}

const rank = (p: string | undefined) => (p === undefined ? -1 : globRank(p))

/** The ranks of the rule's location, resource and conditions, after the project's. */
const conditionRanks = (rule: GcpRule): ReadonlyArray<number> => {
  const when: GcpConditions = rule.when ?? {}
  return [rank(rule.location), rank(rule.resource), ...gcpConditionKeys.map((key) => rank(when[key]))]
}

/** The Google Cloud vocabulary for the evaluator: the project as the rule scope, then location, resource and conditions. */
export const gcpPolicyRules: PolicyRules<GcpAction, GcpRule, GcpPolicy, GcpTargetKey> = {
  actionNames: gcpActionNames,
  meta,
  otherAction: gcpOtherAction,
  scopeRank: (rule) => rank(rule.project),
  conditionRanks,
  matchRule: (_policy, rule, action) => matchFacts(rule, ruleFacts(action)),
}

/** An action as the effective diff samples it: its facts, with no request behind them. */
export interface GcpFactsAction {
  readonly action: GcpActionName
  readonly operation?: string
  readonly unresolved: ReadonlyArray<GcpTargetKind>
  readonly facts: GcpRuleFacts
}

/** The Google Cloud vocabulary over sampled facts, for the effective diff: the same match as `gcpPolicyRules`. */
export const gcpFactsRules: PolicyRules<GcpFactsAction, GcpRule, GcpPolicy, GcpTargetKey> = {
  ...gcpPolicyRules,
  matchRule: (_policy, rule, action) => matchFacts(rule, action.facts),
}

export const gcpSpecificity = (rule: GcpRule): ReadonlyArray<number> => specificityWith(gcpPolicyRules, rule)

export type GcpActionDecision = ActionDecisionOf<GcpAction, GcpTargetKey>
export type GcpDecision = DecisionOf<GcpAction, GcpTargetKey>

export const evaluateGcp = (policy: GcpPolicy, request: { readonly agentId: string; readonly actions: ReadonlyArray<GcpAction> }): GcpDecision =>
  evaluateWith(gcpPolicyRules, policy, request)

/**
 * The grant cap in force for an action (and optional width): explicit
 * `widthCaps` stay strictly honored (including `none-wins`), and policy
 * overrides can tighten any width further.
 */
export const gcpGrantCapFor = (
  policy: Pick<GcpPolicy, "grantCaps">,
  action: GcpActionName,
  width?: string,
) => composableGrantCapForWith(meta, policy, action, width)

/** The effective payload visibility for a GCP policy: absent defaults to `"redacted"`. */
export const gcpPayloadVisibilityOf = (policy: Pick<GcpPolicy, "payloadVisibility">): PayloadVisibility =>
  policy.payloadVisibility ?? defaultGcpPayloadVisibility

export const gcpCanonicalPayloadVisibilityOf = (policy: Pick<GcpPolicy, "payloadVisibility">): CanonicalPayloadVisibility =>
  normalizePayloadVisibility(gcpPayloadVisibilityOf(policy), "gcp")

/** The policy before the first signed version: each unlocked action's default mode, on any scope. */
export const gcpDefaultPolicy: GcpPolicy = {
  rules: gcpActionNames.filter((name) => !gcpActions[name].locked).map((name): GcpRule => ({ action: name, mode: gcpActions[name].defaultMode })),
  grantCaps: [],
}
