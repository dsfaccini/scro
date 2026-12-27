/**
 * The Cloudflare gate module's entry point, `@scro/core/cloudflare`
 * (`docs/design/cloudflare.md` §8).
 */
export {
  aiInvokeWidthCaps,
  type CloudflareActionMeta,
  type CloudflareActionName,
  cloudflareActionNames,
  cloudflareActions,
  type CloudflareConditionKey,
  cloudflareConditionKeys,
  cloudflareHighImpactActions,
  isCloudflareHighImpact,
} from "./actions"
export {
  cloudflareModelFamily,
  cloudflareModelMaxLength,
  cloudflareModelPatternSource,
  isValidCloudflareModel,
  stripCloudflareModelPrefix,
} from "./ai-model"
export {
  type CloudflareAction,
  type CloudflareBinding,
  type CloudflareClassification,
  classifyCloudflareCall,
  type CloudflareFinding,
  type CloudflareLookup,
  type CloudflareRecord,
  type CloudflareTargetKind,
  cloudflareTargetKinds,
  type CloudflareWorkerCode,
} from "./classify"
export {
  checkedCloudflareGrant,
  CloudflareGrant,
  cloudflareGrantContains,
  cloudflareGrantCovers,
  cloudflareGrantIssue,
  CloudflareGrantScope,
  cloudflareGrantScopeFor,
  cloudflareGrantScopeOf,
  CloudflareGrantWidth,
  cloudflareGrantWidths,
  cloudflareGrantWidthsFor,
  CloudflareTargetsSchema,
  coveringCloudflareGrants,
  isCloudflareModelAction,
} from "./grant"
export { type HandRow, handRows } from "./hand-rows"
export {
  buildCloudflareIntent,
  cloudflareActionWhere,
  cloudflareFacts,
  CloudflareIntent,
  CloudflareIntentAction,
  cloudflareIntentAction,
  cloudflareIntentActionOf,
  cloudflareIntentActions,
  cloudflareIntentMatchesCredential,
  CloudflareIntentRequest,
  cloudflareIntentSignedActions,
  cloudflareIntentSubject,
  cloudflareIntentSummary,
  cloudflareRetryRequest,
  findingText,
  gatherCloudflareIntent,
  parseCloudflareIntent,
  triggeredLoopholes,
} from "./intent"
export {
  type CloudflareCallAction,
  cloudflareFetchPaths,
  type CloudflareLookupAnswer,
  CloudflareLookupFailed,
  CloudflareResolver,
  type CloudflareZone,
  type CloudflareZoneCache,
  classifyCloudflareWithLookups,
  makeCloudflareZoneCache,
  qualifiedName,
  severalCredentialsMessage,
  unavailableCloudflareResolver,
} from "./lookup"
export { type CloudflareModel, type CloudflareOperation } from "./model"
export { cloudflareModel } from "./models.gen"
export { operationAction, operationRules, reviewedSecretAnswers } from "./operation-actions"
export {
  CloudflareActionNameSchema,
  CloudflareActionPattern,
  type CloudflareActionDecision,
  CloudflareConditions,
  CloudflareCredential,
  type CloudflareCredentialChoice,
  cloudflareCredentialChoice,
  type CloudflareDecision,
  cloudflareDefaultPolicy,
  type CloudflareFactsAction,
  cloudflareFactsRules,
  CloudflareGrantCapOverride,
  cloudflareGrantCapFor,
  cloudflareOtherAction,
  CloudflarePolicy,
  cloudflarePolicyRules,
  CloudflareRule,
  type CloudflareRuleFacts,
  cloudflareSpecificity,
  type CloudflareTargetKey,
  evaluateCloudflare,
  matchFacts,
  ruleFacts,
} from "./policy"
export {
  type CloudflareAgentProposalIssue,
  cloudflareAgentProposalIssue,
  cloudflareChangeLines,
  cloudflareDiffLoosens,
  type CloudflareModeChange,
  cloudflareModeChangeText,
  cloudflarePolicyChange,
  type CloudflarePolicyDiff,
  cloudflarePolicyDiff,
  diffCloudflareGrantCaps,
  diffCloudflareModes,
  maxCloudflareDiffWork,
} from "./policy-diff"
export {
  cloudflareApprovalContext,
  cloudflareAskedAction,
  type CloudflareGateTypes,
  cloudflareGrantOffer,
  cloudflareNoGrantReason,
  cloudflarePreselectedWidth,
  cloudflarePresenter,
} from "./present"
export {
  applyCloudflareEdits,
  cloudflareEditGuide,
  cloudflareEditsWithoutEffect,
  cloudflareEditText,
  CloudflarePolicyEdit,
  CloudflareProposalChange,
  cloudflareRuleText,
  cloudflareShadowedAddedRules,
  cloudflareShadowWarnings,
} from "./proposal"
export { cloudflareDeclaredHeaders, cloudflareHost } from "./read"
export {
  cloudflareAiModelScopeAxes,
  cloudflareModelAxis,
  cloudflareNonModelScopeAxes,
  cloudflareOperationAxis,
  cloudflareResourceAxis,
  cloudflareScopeAxes,
  cloudflareScopeAxesForAction,
  cloudflareZoneAxis,
} from "./scope-axes"
export {
  cloudflareLetsThrough,
  cloudflarePolicyEnds,
  cloudflareRuleReach,
  type CloudflareStopAskingDraft,
  cloudflareStopAskingDrafts,
  type CloudflareStopAskingReach,
} from "./stop-asking"
export {
  type CloudflareAccount,
  cloudflareAccountId,
  cloudflareAccountsPath,
  cloudflareStoreChoiceActions,
  cloudflareStoreChoiceAllowed,
  cloudflareStoreChoiceDenied,
  cloudflareStoreChoiceRules,
  readCloudflareAccounts,
  withCloudflareStoreChoice,
} from "./store-choice"
export {
  cloudflareRecheckDifference,
  cloudflareRecheckRules,
  cloudflareResourceText,
  type CloudflareSignedAction,
  cloudflareSignedAction,
  type CloudflareSignedKey,
  cloudflareSignedKeys,
  cloudflareStandingDenyKey,
} from "./recheck"
export { cloudflareReachPhrase, cloudflareReachWords, cloudflareTargetNames } from "./reach-words"
