/**
 * The opt-in shared direct LLM gate module entry point, `@scro/core/llm`
 * (`decisions/llm-gate.md`).
 */
export { isLlmHighImpact, llmActionNames, llmActions, type LlmActionName, type LlmConditionKey } from "./actions"
export {
  classifyLlmCall,
  isPromptBearingLlmOperation,
  type LlmCallAction,
  type LlmClassification,
  type LlmFinding,
  type LlmTargetKind,
  llmTargetKinds,
} from "./classify"
export {
  checkedLlmGrant,
  coveringLlmGrants,
  isLlmModelAction,
  LlmGrant,
  llmGrantContains,
  llmGrantCovers,
  llmGrantIssue,
  LlmGrantScope,
  llmGrantScopeFor,
  llmGrantScopeOf,
  LlmGrantWidth,
  llmGrantWidths,
  llmGrantWidthsFor,
  LlmTargetsSchema,
  type LlmTargets,
} from "./grant"
export {
  buildLlmIntent,
  findingText,
  gatherLlmIntent,
  llmActionWhere,
  llmFacts,
  LlmIntent,
  LlmIntentAction,
  llmIntentAction,
  llmIntentMatchesCredential,
  LlmIntentRequest,
  llmIntentSignedActions,
  llmIntentSubject,
  llmIntentSummary,
  llmRetryRequest,
  parseLlmIntent,
} from "./intent"
export {
  isValidLlmModel,
  llmHosts,
  llmModelFamily,
  llmModelMaxLength,
  llmModelPatternSource,
  LlmProvider,
  llmProviderOfHost,
  llmProviders,
} from "./model"
export {
  evaluateLlm,
  type LlmActionDecision,
  LlmActionNameSchema,
  LlmActionPattern,
  LlmConditions,
  LlmCredential,
  llmCredentialChoice,
  type LlmCredentialChoice,
  type LlmDecision,
  type LlmFactsAction,
  llmFactsRules,
  llmGrantCapFor,
  LlmGrantCapOverride,
  llmOtherAction,
  llmCanonicalPayloadVisibilityOf,
  llmPayloadVisibilityOf,
  LlmPolicy,
  llmPolicyRules,
  LlmRule,
  type LlmRuleFacts,
  llmRuleFacts,
  llmRuleText,
  llmShadowedAddedRules,
  llmShadowWarnings,
  llmSpecificity,
  llmDefaultPolicy,
  matchLlmFacts,
} from "./policy"
export {
  diffLlmGrantCaps,
  diffLlmModes,
  diffLlmVisibility,
  type LlmAgentProposalIssue,
  llmAgentProposalIssue,
  llmChangeLines,
  llmDiffLoosens,
  type LlmDiffDimension,
  type LlmGrantCapChange,
  type LlmModeChange,
  llmModeChangeText,
  llmPolicyChange,
  llmPolicyDiff,
  type LlmPolicyDiff,
  type LlmVisibilityChange,
  maxLlmDiffWork,
} from "./policy-diff"
export {
  llmApprovalContext,
  llmAskedAction,
  type LlmGateTypes,
  llmGrantOffer,
  llmNoGrantReason,
  llmOperationWords,
  llmPresenter,
} from "./present"
export {
  applyLlmEdits,
  llmEditGuide,
  llmEditsWithoutEffect,
  llmEditText,
  LlmPolicyEdit,
  LlmProposalChange,
} from "./proposal"
export {
  llmRecheckDifference,
  type LlmSignedAction,
  llmSignedAction,
  llmStandingDenyKey,
} from "./recheck"
export { llmModelAxis, llmOperationAxis, llmProviderAxis, llmScopeAxes } from "./scope-axes"
export {
  llmLetsThrough,
  llmPolicyEnds,
  llmRuleReach,
  type LlmStopAskingDraft,
  llmStopAskingDrafts,
  type LlmStopAskingReach,
} from "./stop-asking"
export { llmReachChips, llmReachWords } from "./reach-words"
