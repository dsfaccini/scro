/**
 * Stores and page hooks for the opt-in shared direct LLM gate (`llm`).
 */
import { approvalSchemas, choice, entityChipsFromAxes, fact, type GrantError, lowerRuleAndGrantCapPolicy, modelSentence, reachChipOf, resolveScopeAxis, type ScopeAxis, type Sentence, sentence, titleWords } from "@scro/core"
import {
  applyLlmEdits,
  checkedLlmGrant,
  isLlmHighImpact,
  isLlmModelAction,
  llmActions,
  llmAgentProposalIssue,
  llmApprovalContext,
  llmAskedAction,
  type LlmCallAction,
  llmChangeLines,
  llmDefaultPolicy,
  llmDiffLoosens,
  llmEditGuide,
  llmEditsWithoutEffect,
  llmEditText,
  llmShadowedAddedRules,
  llmShadowWarnings,
  type LlmGateTypes,
  llmGrantCapFor,
  llmGrantContains,
  llmGrantOffer,
  LlmGrantScope,
  llmGrantScopeOf,
  LlmGrantWidth,
  type LlmIntent,
  llmIntentSummary,
  llmLetsThrough,
  llmModelAxis,
  llmModelFamily,
  llmNoGrantReason,
  llmOperationAxis,
  LlmPolicy,
  llmPolicyDiff,
  llmPolicyEnds,
  LlmProposalChange,
  llmProviderAxis,
  llmRuleReach,
  llmScopeAxes,
  llmStopAskingDrafts,
  parseLlmIntent,
  llmPolicyRules,
  llmPresenter,
  llmReachChips,
  llmReachWords,
} from "@scro/core/llm"
import { Effect, Result, Schema } from "effect"
import { ruleLoopholesWith } from "../../lib/policy-view"
import { gateApprovalOptions } from "../approvals/gate-options"
import { makeGrantStore } from "../approvals/grant-store"
import { makeApprovalStore } from "../approvals/store"
import type { ApprovalPages, PolicyPages } from "../authorize/served-gate"
import type { GateServices } from "../gate-registry"
import { makeProposalStore } from "../policy/proposal-store"
import { makePolicyStore } from "../policy/store"
import { checkedGrantWith } from "../vault/grant-offer"

export const llmGateId = "llm"

const stateJson = Schema.fromJsonString(approvalSchemas(LlmGrantScope).ApprovalState)
const policyJson = Schema.fromJsonString(LlmPolicy)
const editsJson = Schema.fromJsonString(LlmProposalChange)

export const llmStores = {
  approvals: makeApprovalStore(llmGateId, { intent: parseLlmIntent, state: stateJson }),
  grants: makeGrantStore(llmGateId, Schema.fromJsonString(LlmGrantScope)),
  policies: makePolicyStore(llmGateId, policyJson, llmDefaultPolicy),
  proposals: makeProposalStore(llmGateId, { policy: policyJson, edits: editsJson }),
}

export const llmGrantText = (scope: LlmGrantScope): string => {
  const { provider, model } = scope.targets
  const how =
    scope.width === "exact"
      ? (scope.operationId ?? "this operation")
      : `any ${scope.action} op`
  const target = scope.width === "anyModel" ? "any model" : model
  return target === undefined
    ? `${scope.action} (${how}) via ${provider}`
    : `${scope.action} (${how}) on ${target} via ${provider}`
}

const isWidth = Schema.is(LlmGrantWidth)

/** The approval sentence of a request, a grant or a rule: the operation, the model and its provider. */
const llmSentence = ({ operation, joins = " on" }: { readonly operation: string; readonly joins?: string }, model: string | undefined, provider: string): Sentence =>
  model === undefined
    ? sentence`${choice("operation", operation)} via ${fact(provider)}`
    : modelSentence({ operation, joins, model, rest: ` via ${provider}` })

const operationWordsOf = (intent: LlmIntent): string => titleWords(llmPresenter.approval(intent)[0]?.title ?? "")

const requestSentence = (intent: LlmIntent): Sentence | undefined => {
  const action = llmAskedAction(intent)
  return action === undefined ? undefined : llmSentence({ operation: operationWordsOf(intent) }, isLlmModelAction(action) ? action.model : undefined, action.provider)
}

const widthWords = (policy: LlmPolicy, intent: LlmIntent, action: LlmCallAction, width: string) => {
  if (!isWidth(width)) return undefined
  const scope = llmGrantScopeOf({ agentId: intent.agentId, action, width, limit: { minutes: 1, uses: 1 } })
  if (scope === undefined) return undefined
  const cap = llmGrantCapFor(policy, action.action, width)
  const chip =
    width === "modelFamily"
      ? (scope.targets.model ?? "Model family")
      : width === "anyModel"
        ? "Any model"
        : width === "anyOperation"
          ? `Any ${action.action} op`
          : "This operation"
  const wideChip = width === "exact" ? undefined : reachChipOf(action.action, llmReachWords[action.action], llmReachChips[action.action])
  return {
    chip,
    reach: `do ${llmGrantText(scope)}`,
    ...(wideChip?.scopeDetail === undefined ? {} : { scopeDetail: wideChip.scopeDetail }),
    parts: llmSentence(
      wideChip === undefined ? { operation: operationWordsOf(intent) } : { operation: wideChip.chip, joins: wideChip.joins },
      width === "anyModel" ? "any model" : scope.targets.model,
      scope.targets.provider,
    ),
    ...(cap === "none" ? {} : { cap }),
    ...(width === "modelFamily" || width === "anyModel" ? { tone: "warning" as const } : {}),
  }
}

const stopAskingChip = (reach: string, model: string | undefined, provider: string): string => {
  if (reach === "anyModel") return "Any model"
  if (reach === "modelFamily") return model ?? "Model family"
  if (reach === "exact") return model ?? "This model"
  return provider
}

const llmRuntimeAxes = (policy: LlmPolicy, intent: LlmIntent): ReadonlyArray<ScopeAxis> => {
  const action = llmAskedAction(intent)
  if (action === undefined) return []
  const offer = llmGrantOffer(policy, intent)
  const offered = new Set(offer?.choices.map((c) => c.width) ?? [])
  if (action.action === "llm.invoke" && isLlmModelAction(action) && action.model !== undefined) {
    const family = llmModelFamily(action.provider, action.model)
    return [
      resolveScopeAxis(llmModelAxis, {
        options: [
          { id: "exact", label: action.model, active: true },
          ...(family === undefined ? [] : [{ id: "modelFamily", label: family, active: false }]),
          { id: "any", label: "Any model", active: false },
        ],
      }),
      llmProviderAxis,
      ...(offered.has("anyOperation")
        ? [
            resolveScopeAxis(llmOperationAxis, {
              options: [
                { id: "exact", label: action.operationId, active: true, widthKey: "exact" },
                { id: "any", label: "Any llm.invoke op", active: false, widthKey: "anyOperation" },
              ],
            }),
          ]
        : []),
    ]
  }
  if (action.action === "llm.tool_invoke" && isLlmModelAction(action) && action.model !== undefined) {
    return [
      resolveScopeAxis(llmModelAxis, {
        options: [{ id: "exact", label: action.model, active: true }],
      }),
      llmProviderAxis,
      ...(offered.has("anyOperation")
        ? [
            resolveScopeAxis(llmOperationAxis, {
              options: [
                { id: "exact", label: action.operationId, active: true, widthKey: "exact" },
                { id: "any", label: "Any llm.tool_invoke op", active: false, widthKey: "anyOperation" },
              ],
            }),
          ]
        : []),
    ]
  }
  return [
    ...(isLlmModelAction(action) && action.model !== undefined ? [llmModelAxis] : []),
    llmProviderAxis,
    ...(action.operationId !== "" ? [llmOperationAxis] : []),
  ]
}

const llmOptions = (policy: LlmPolicy, intent: LlmIntent) => {
  const action = llmAskedAction(intent)
  if (action === undefined) return null
  return gateApprovalOptions({
    agentId: intent.agentId,
    action: action.action,
    phrase: llmReachWords[action.action],
    offer: llmGrantOffer(policy, intent),
    grantDurations: policy.grantDurations,
    capReason: llmActions[action.action].capReason,
    width: (width) => widthWords(policy, intent, action, width),
    preselected: undefined,
    scopeAxes: llmRuntimeAxes(policy, intent),
    drafts: llmStopAskingDrafts(policy, intent).map((draft) => {
      const draftChip = reachChipOf(action.action, llmReachWords[action.action], llmReachChips[action.action])
      return {
        reach: draft.reach,
        chip: stopAskingChip(draft.reach, draft.rule.model, draft.rule.provider ?? action.provider),
        may: llmRuleReach(draft.rule),
        ...(draftChip.scopeDetail === undefined ? {} : { scopeDetail: draftChip.scopeDetail }),
        parts: llmSentence(
          { operation: draftChip.chip, joins: draftChip.joins },
          draft.rule.model === "*" || (draft.rule.model === undefined && isLlmModelAction(action)) ? "any known model" : draft.rule.model,
          draft.rule.provider ?? "any provider",
        ),
        anyOf: draft.anyOf,
        highImpact: llmAgentProposalIssue(policy, draft.policy)?._tag === "HighImpact",
      }
    }),
  })
}

/** Scro-verified structured target chips for direct LLM approvals (D29). */
export const llmTargetChips = (intent: LlmIntent) => {
  const action = llmAskedAction(intent) ?? (intent.actions[0] !== undefined ? {
    action: intent.actions[0].action,
    operationId: intent.actions[0].operationId,
    provider: intent.actions[0].provider,
    model: intent.actions[0].model,
    unknown: intent.actions[0].unknown,
  } : undefined)
  if (action === undefined) return []
  return entityChipsFromAxes(llmScopeAxes, {
    ...(action.model !== undefined && !action.unknown.includes("model") ? { model: action.model } : {}),
    provider: action.provider,
    operation: action.operationId,
  })
}

export const llmApprovalPages: ApprovalPages<LlmGateTypes, GateServices> = {
  targetChips: llmTargetChips,
  parseIntent: parseLlmIntent,
  stateJson,
  grantScopeJson: Schema.fromJsonString(LlmGrantScope),
  intentTitle: () => null,
  intentChanges: () => [],
  grantOffer: llmGrantOffer,
  checkedGrant: (policy, intent, text) => {
    const action = llmAskedAction(intent)
    if (action === undefined) return Result.fail("This approval cannot create a grant.")
    return checkedGrantWith({
      text,
      scope: LlmGrantScope,
      widthsOf: (scope) => [scope],
      expected: (scope) =>
        Result.mapError(
          checkedLlmGrant(policy, { agentId: intent.agentId, instanceId: intent.instanceId, action }, scope, text),
          (error: GrantError) => error.message,
        ),
    })
  },
  approvalContext: llmApprovalContext,
  noGrantReason: (policy, intent) => llmNoGrantReason(policy, intent) ?? null,
  credentialMoved: () => Effect.succeed(false),
  firstTargets: () => Effect.succeed([]),
  grantText: llmGrantText,
  grantContains: llmGrantContains,
  grantReach: (scope) => `do ${llmGrantText(scope)}`,
  requestSentence,
  requestReach: (intent) => `do ${llmIntentSummary(intent)}`,
  letsThrough: llmLetsThrough,
  policyEnds: llmPolicyEnds,
  notCoveredBy: () => null,
  options: llmOptions,
  stopAsking: (policy, intent, reach, machine) =>
    llmStopAskingDrafts(policy, intent, machine).find((d) => d.reach === reach)?.policy,
}

export const llmPolicyPages: PolicyPages<LlmGateTypes> = {
  policySchema: LlmPolicy,
  agentGuide: { highImpact: isLlmHighImpact, edits: llmEditGuide },
  policyJson,
  editsSchema: LlmProposalChange,
  editsJson,
  applyEdits: applyLlmEdits,
  lowerDesiredPolicy: (base, desired) =>
    lowerRuleAndGrantCapPolicy(base, desired, [
      {
        name: "payloadVisibility",
        base: base.payloadVisibility ?? null,
        desired: desired.payloadVisibility ?? null,
        message: "payloadVisibility changes cannot be represented by policy proposal edits.",
      },
    ]),
  editText: llmEditText,
  ruleLoopholes: (rule) => ruleLoopholesWith(llmPolicyRules, rule),
  shadowWarnings: llmShadowWarnings,
  shadowedAddedRules: llmShadowedAddedRules,
  changeNamesGate: true,
  firstBaseline: () => llmDefaultPolicy,
  comparer: () => ({
    review: (baseline, next) => {
      const diff = llmPolicyDiff(baseline, next)
      const loosens = llmDiffLoosens(diff)
      return { loosens, json: { loosens, tooLarge: diff.tooLargeToCompare, lines: llmChangeLines(diff), ruleWarnings: [] } }
    },
    agentIssue: (inForce, next) => llmAgentProposalIssue(inForce, next),
    noEffect: (inForce, next, edits) => llmEditsWithoutEffect(inForce, next, edits),
  }),
}
