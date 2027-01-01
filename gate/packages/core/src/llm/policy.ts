/**
 * The direct LLM gate's policy (`decisions/llm-gate.md`), run by the generic
 * evaluator (`../policy.ts`).
 *
 * Security Q1 invariant:
 * - On `llm.invoke`, `defaultMode` is `allow` for DEFINITE known models ONLY.
 * - Whenever `action.unknown` includes `"model"` on `llm.invoke`, evaluation
 *   forces `ask` and never inherits the `allow` default or matches any
 *   model-pattern `allow` rule (explicit `deny` still wins!).
 *
 * `payloadVisibility` is person-only with absent default `"redacted"`
 * (strictly count-only: zero prompt text, tool names, MIME, or file URIs).
 */
import { Schema } from "effect"
import { CredentialId } from "../credential"
import { GrantCap } from "../grant"
import { GrantDurations } from "../grant-durations"
import { revealInvisible } from "../intent-schema"
import {
  type CanonicalPayloadVisibility,
  defaultLlmPayloadVisibility,
  normalizePayloadVisibility,
  PayloadVisibility,
} from "../llm-payload"
import { Mode } from "../mode"
import { agentDimension, makeShadowChecker } from "../shadow"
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
  matchAtLeast,
  noMatch,
  type PolicyRules,
  type RuleMatchOf,
  specificityWith,
} from "../policy"
import { type LlmActionName, llmActionNames, llmActions } from "./actions"
import type { LlmCallAction, LlmTargetKind } from "./classify"
import { LlmProvider } from "./model"

/** The direct LLM gate's catch-all action. */
export const llmOtherAction = "llm.other"

export const LlmActionNameSchema = Schema.Literals(llmActionNames)
export const LlmActionPattern = actionPatternSchema(llmActionNames, llmOtherAction)

export const LlmConditions = Schema.Struct({
  agent: Schema.optionalKey(Glob),
})
export type LlmConditions = typeof LlmConditions.Type

const meta = (action: LlmActionName) => llmActions[action]

export const LlmRule = Schema.Struct({
  action: LlmActionPattern,
  provider: Schema.optionalKey(Schema.Union([LlmProvider, Schema.Literal("*")])),
  model: Schema.optionalKey(Glob),
  when: Schema.optionalKey(LlmConditions),
  mode: Mode,
}).check(Schema.makeFilter((rule) => lockedRuleIssue(llmActionNames, meta, rule)))
export type LlmRule = typeof LlmRule.Type

export const LlmGrantCapOverride = Schema.Struct({ action: LlmActionNameSchema, cap: GrantCap })

export const LlmPolicy = Schema.Struct({
  rules: Schema.Array(LlmRule),
  /** Per-action grant caps. An override can only tighten the cap in `llmActions`. */
  grantCaps: Schema.Array(LlmGrantCapOverride),
  /** The minutes the approval page offers for a grant. Absent: `defaultGrantDurations`. Owner-only. */
  grantDurations: Schema.optionalKey(GrantDurations),
  /** Person-only approval payload visibility. Absent defaults to `"redacted"` (count-only). */
  payloadVisibility: Schema.optionalKey(PayloadVisibility),
}).check(Schema.makeFilter((policy) => grantCapsIssue(meta, policy.grantCaps)))
export type LlmPolicy = typeof LlmPolicy.Type

export const llmPayloadVisibilityOf = (policy: Pick<LlmPolicy, "payloadVisibility">): PayloadVisibility =>
  policy.payloadVisibility ?? defaultLlmPayloadVisibility

export const llmCanonicalPayloadVisibilityOf = (policy: Pick<LlmPolicy, "payloadVisibility">): CanonicalPayloadVisibility =>
  normalizePayloadVisibility(llmPayloadVisibilityOf(policy), "llm")

export const LlmCredential = Schema.Struct({ id: CredentialId })
export type LlmCredential = typeof LlmCredential.Type

export type LlmCredentialChoice =
  | { readonly _tag: "Chosen"; readonly credential: LlmCredential }
  | { readonly _tag: "Refused"; readonly message: string }

export const llmCredentialChoice = (candidates: ReadonlyArray<string>): LlmCredentialChoice => {
  const [only] = candidates
  return candidates.length === 1 && only !== undefined
    ? { _tag: "Chosen", credential: { id: only } }
    : {
        _tag: "Refused",
        message: `scro: denied a call with several direct LLM credentials (${candidates.join(", ")}): the proxy process chooses one by its placeholder\nSend the placeholder of one credential.`,
      }
}

export interface LlmRuleFacts {
  readonly provider: LlmProvider
  readonly model: string | undefined
  readonly unknownModel: boolean
}

export const llmRuleFacts = (action: Pick<LlmCallAction, "action" | "provider" | "model" | "unknown">): LlmRuleFacts => ({
  provider: action.provider,
  model: action.model,
  unknownModel: action.unknown.includes("model") || (action.action === "llm.invoke" && action.model === undefined),
})

export const matchLlmFacts = (
  actionName: LlmActionName,
  rule: LlmRule,
  facts: LlmRuleFacts,
): RuleMatchOf<never> => {
  if (rule.provider !== undefined && rule.provider !== "*" && rule.provider !== facts.provider) return noMatch
  const modelPattern = rule.model
  const hasModelPattern = modelPattern !== undefined && modelPattern !== "*"

  // Security Q1: unknown model on llm.invoke never inherits allow or matches a model-pattern allow rule.
  // Explicit deny rules still win cleanly.
  if (actionName === "llm.invoke" && facts.unknownModel) {
    if (hasModelPattern) return rule.mode === "allow" ? noMatch : match
    return rule.mode === "allow" ? matchAtLeast("ask") : match
  }

  if (hasModelPattern) {
    if (facts.model === undefined) return rule.mode === "allow" ? noMatch : match
    return globMatches(modelPattern, facts.model) ? match : noMatch
  }
  return match
}

const providerRank = (p: LlmRule["provider"]): number => (p === undefined ? -1 : p === "*" ? 0 : Number.POSITIVE_INFINITY)
const modelRank = (m: string | undefined): number => (m === undefined ? -1 : globRank(m))

export const llmPolicyRules: PolicyRules<LlmCallAction, LlmRule, LlmPolicy, LlmTargetKind> = {
  actionNames: llmActionNames,
  meta,
  otherAction: llmOtherAction,
  scopeRank: (rule) => providerRank(rule.provider),
  conditionRanks: (rule) => [modelRank(rule.model)],
  matchRule: (_policy, rule, action) => matchLlmFacts(action.action, rule, llmRuleFacts(action)),
}

export interface LlmFactsAction {
  readonly action: LlmActionName
  readonly operation?: string
  readonly unresolved: ReadonlyArray<LlmTargetKind>
  readonly facts: LlmRuleFacts
}

export const llmFactsRules: PolicyRules<LlmFactsAction, LlmRule, LlmPolicy, LlmTargetKind> = {
  ...llmPolicyRules,
  matchRule: (_policy, rule, action) => matchLlmFacts(action.action, rule, action.facts),
}

export const llmSpecificity = (rule: LlmRule): ReadonlyArray<number> => specificityWith(llmPolicyRules, rule)

export type LlmActionDecision = ActionDecisionOf<LlmCallAction, LlmTargetKind>
export type LlmDecision = DecisionOf<LlmCallAction, LlmTargetKind>

export const evaluateLlm = (
  policy: LlmPolicy,
  request: { readonly agentId: string; readonly actions: ReadonlyArray<LlmCallAction> },
): LlmDecision => evaluateWith(llmPolicyRules, policy, request)

export const llmGrantCapFor = (
  policy: Pick<LlmPolicy, "grantCaps">,
  action: LlmActionName,
  width?: string,
) => composableGrantCapForWith(meta, policy, action, width)

export const llmRuleText = (rule: LlmRule): string => {
  const scope = [
    ...(rule.provider === undefined || rule.provider === "*" ? [] : [`provider ${rule.provider}`]),
    ...(rule.model === undefined || rule.model === "*" ? [] : [`model ${rule.model}`]),
    ...(rule.when?.agent === undefined ? [] : [`agent ${rule.when.agent}`]),
  ].join(", ")
  return `${rule.mode} ${revealInvisible(rule.action)}${scope === "" ? "" : ` (${revealInvisible(scope)})`}`
}

export const llmDefaultPolicy: LlmPolicy = {
  rules: llmActionNames
    .filter((name) => !llmActions[name].locked)
    .map((name): LlmRule => ({ action: name, mode: llmActions[name].defaultMode })),
  grantCaps: [],
}

const llmShadowRuleText = (rule: LlmRule): string => {
  const scope = [
    ...(rule.provider === undefined ? [] : [`provider ${rule.provider}`]),
    ...(rule.model === undefined ? [] : [`model ${rule.model}`]),
    ...(rule.when?.agent === undefined ? [] : [`agent ${rule.when.agent}`]),
  ].join(", ")
  return `${rule.mode} ${revealInvisible(rule.action)}${scope === "" ? "" : ` (${revealInvisible(scope)})`}`
}

const llmShadows = makeShadowChecker(
  llmPolicyRules,
  [
    { field: "provider", read: (r) => r.provider, rankIndex: 1 },
    agentDimension<LlmRule>(),
    { field: "model", read: (r) => r.model, rankIndex: 3 },
  ],
  llmShadowRuleText,
)

export const llmShadowWarnings = llmShadows.shadowWarnings
export const llmShadowedAddedRules = llmShadows.shadowedAddedRules
