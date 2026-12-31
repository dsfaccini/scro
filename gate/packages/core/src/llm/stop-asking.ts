/**
 * "From now on" drafts and settlement/tightening checks for the shared direct
 * LLM gate (`decisions/llm-gate.md`).
 *
 * Stop-asking drafts stay pinned to `provider` (and `model`, OpenRouter
 * `vendor/*`, or `anyModel` where applicable), never using `"whole account"`
 * or `"whole provider"` mislabels on model calls.
 */
import { Schema } from "effect"
import { revealInvisible } from "../intent-schema"
import {
  letsThroughWith,
  policyEndsWith,
  type RuleDraft,
  type RuleDraftCandidate,
  ruleDraftsWith,
  type StopAskingMachineReach,
} from "../stop-asking"
import { coveringLlmGrants, isLlmModelAction, type LlmGrant } from "./grant"
import { type LlmIntent, llmIntentAction } from "./intent"
import { llmModelFamily } from "./model"
import { evaluateLlm, llmOtherAction, LlmPolicy, llmPolicyRules, type LlmRule } from "./policy"
import { llmAskedAction } from "./present"

export type LlmStopAskingReach = "exact" | "modelFamily" | "anyModel" | "provider"

export type LlmStopAskingDraft = RuleDraft<LlmPolicy, LlmRule, LlmStopAskingReach>

const isPolicy = Schema.is(LlmPolicy)

export const llmStopAskingDrafts = (
  policy: LlmPolicy,
  intent: LlmIntent,
  machine?: StopAskingMachineReach,
): ReadonlyArray<LlmStopAskingDraft> => {
  const action = llmAskedAction(intent)
  if (action === undefined || action.unknown.includes("model")) return []
  const pattern = action.action === llmOtherAction ? `${llmOtherAction}:${action.operation ?? ""}` : action.action
  if (action.action === "llm.invoke" && isLlmModelAction(action) && action.model !== undefined && !action.model.includes("*")) {
    const family = llmModelFamily(action.provider, action.model)
    const candidates: ReadonlyArray<RuleDraftCandidate<LlmRule, LlmStopAskingReach>> = [
      { reach: "exact", rule: { action: pattern, provider: action.provider, model: action.model, mode: "allow" }, anyOf: [] },
      ...(family === undefined
        ? []
        : [{ reach: "modelFamily" as const, rule: { action: pattern, provider: action.provider, model: family, mode: "allow" as const }, anyOf: [] }]),
      { reach: "anyModel", rule: { action: pattern, provider: action.provider, mode: "allow" }, anyOf: [] },
    ]
    return ruleDraftsWith(llmPolicyRules, { policy, agentId: intent.agentId, action, candidates, isPolicy, machine })
  }
  if (action.action === "llm.tool_invoke" && isLlmModelAction(action) && action.model !== undefined && !action.model.includes("*")) {
    // Align with timed grants (`llmGrantWidthsFor`): `llm.tool_invoke` stays pinned to the reviewed model.
    const candidates: ReadonlyArray<RuleDraftCandidate<LlmRule, LlmStopAskingReach>> = [
      { reach: "exact", rule: { action: pattern, provider: action.provider, model: action.model, mode: "allow" }, anyOf: [] },
    ]
    return ruleDraftsWith(llmPolicyRules, { policy, agentId: intent.agentId, action, candidates, isPolicy, machine })
  }
  if (action.action === "llm.invoke" || action.action === "llm.tool_invoke") return []
  const candidates: ReadonlyArray<RuleDraftCandidate<LlmRule, LlmStopAskingReach>> = [
    { reach: "provider", rule: { action: pattern, provider: action.provider, mode: "allow" }, anyOf: [] },
  ]
  return ruleDraftsWith(llmPolicyRules, { policy, agentId: intent.agentId, action, candidates, isPolicy, machine })
}

export const llmRuleReach = (rule: LlmRule): string => {
  const provider = rule.provider ?? "any provider"
  if (rule.action === "llm.invoke" || rule.action === "llm.tool_invoke") {
    const target = rule.model === undefined || rule.model === "*" ? `any known model via ${provider}` : `${rule.model} via ${provider}`
    return revealInvisible(`do ${rule.action} on ${target}`)
  }
  return revealInvisible(`do ${rule.action} via ${provider}`)
}

const storedDecision = (policy: LlmPolicy, intent: LlmIntent) =>
  evaluateLlm(policy, {
    agentId: intent.agentId,
    actions: intent.actions.flatMap((_, i) => {
      const a = llmIntentAction(intent, i)
      return a === undefined ? [] : [a]
    }),
  })

export const llmLetsThrough = (policy: LlmPolicy, intent: LlmIntent, grants: ReadonlyArray<LlmGrant>, now: number): boolean => {
  const decision = storedDecision(policy, intent)
  return letsThroughWith(
    decision.mode,
    () => coveringLlmGrants(policy, decision, grants, { agentId: intent.agentId, instanceId: intent.instanceId, now }) !== undefined,
  )
}

export const llmPolicyEnds = (
  policy: LlmPolicy,
  intent: LlmIntent,
  grant: LlmGrant | null,
  now: number,
): "policy" | "forbidden" | null => {
  const decision = storedDecision(policy, intent)
  return policyEndsWith(
    decision.mode,
    grant === null ? null : () => coveringLlmGrants(policy, decision, [grant], { agentId: intent.agentId, instanceId: intent.instanceId, now }) !== undefined,
  )
}
