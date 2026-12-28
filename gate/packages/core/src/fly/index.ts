/**
 * The Fly gate module's entry point, `@scro/core/fly` (`docs/design/fly.md` §6).
 */
export { type FlyActionMeta, type FlyActionName, flyActionNames, flyActions, type FlyConditionKey, flyConditionKeys, flyHighImpactActions, isFlyHighImpact } from "./actions"
export { classifyFlyCall, type FlyAction, type FlyCall, type FlyClassification, type FlyFinding, type FlyLookup, type FlyTargetKind, flyTargetKinds } from "./classify"
export {
  checkedFlyGrant,
  coveringFlyGrants,
  FlyGrant,
  flyGrantContains,
  flyGrantCovers,
  flyGrantIssue,
  FlyGrantScope,
  flyGrantScopeFor,
  flyGrantScopeOf,
  FlyGrantWidth,
  flyGrantWidths,
  flyGrantWidthsFor,
  flyTeardownCreate,
  flyTeardownMode,
  flyTeardownTarget,
  flyWidthCapFor,
  FlyTargetsSchema,
} from "./grant"
export { flyMaxMutationFields, flyMutationType, flyQueryType, flySchema, readFlyGraphql } from "./graphql"
export { findingText } from "./findings"
export {
  buildFlyIntent,
  flyActionWhere,
  flyFacts,
  FlyIntent,
  FlyIntentAction,
  flyIntentAction,
  flyIntentActionOf,
  flyIntentActions,
  flyIntentMatchesCredential,
  FlyIntentRequest,
  flyIntentSignedActions,
  flyIntentSubject,
  flyIntentSummary,
  flyRetryRequest,
  gatherFlyIntent,
  parseFlyIntent,
  triggeredLoopholes,
} from "./intent"
export {
  classifyFlyWithLookups,
  type FlyAppCache,
  flyAppCacheMillis,
  type FlyCallAction,
  flyFetchPaths,
  type FlyLookupAnswer,
  FlyLookupFailed,
  type FlyResolvedCall,
  FlyResolver,
  makeFlyAppCache,
  severalFlyCredentialsMessage,
  unavailableFlyResolver,
} from "./lookup"
export { type FlyModel, type FlyOperation, type FlyPin } from "./model"
export { flyModel } from "./models.gen"
export { type FlyRow, type FlySplit, type HandRow, machinesRows, mutationRows, registryRows, restRows, reviewedFields, reviewedSecretAnswers, secretFields } from "./operation-actions"
export {
  evaluateFly,
  FlyActionNameSchema,
  FlyActionPattern,
  type FlyActionDecision,
  FlyConditions,
  FlyCredential,
  type FlyCredentialChoice,
  flyCredentialChoice,
  type FlyDecision,
  flyDefaultPolicy,
  type FlyFactKey,
  type FlyFactsAction,
  flyFactsRules,
  FlyGrantCapOverride,
  flyGrantCapFor,
  flyOtherAction,
  FlyPolicy,
  flyPolicyRules,
  FlyRule,
  type FlyRuleFacts,
  flySpecificity,
  type FlyTargetKey,
  matchFacts,
  ruleFacts,
} from "./policy"
export {
  flyAgentProposalIssue,
  type FlyAgentProposalIssue,
  flyChangeLines,
  flyDiffLoosens,
  type FlyModeChange,
  flyModeChangeText,
  flyPolicyChange,
  type FlyPolicyDiff,
  flyPolicyDiff,
  diffFlyGrantCaps,
  diffFlyModes,
  maxFlyDiffWork,
} from "./policy-diff"
export { flyApprovalContext, flyAskedAction, type FlyGateTypes, flyGrantOffer, flyNoGrantReason, flyOperationWords, flyPreselectedWidth, flyPresenter } from "./present"
export {
  applyFlyEdits,
  flyEditGuide,
  flyEditsWithoutEffect,
  flyEditText,
  FlyPolicyEdit,
  FlyProposalChange,
  flyRuleText,
  flyShadowedAddedRules,
  flyShadowWarnings,
} from "./proposal"
export { flyApiHost, flyDeclaredHeaders, flyHosts, flyMachinesHost, flyRegistryHost, flyWebHost } from "./read"
export { flyAppAxis, flyOperationAxis, flyResourceAxis, flyScopeAxes } from "./scope-axes"
export { flyLetsThrough, flyPolicyEnds, flyRuleReach, type FlyStopAskingDraft, flyStopAskingDrafts, type FlyStopAskingReach } from "./stop-asking"
export {
  flyRecheckDifference,
  flyRecheckRules,
  type FlySignedAction,
  flySignedAction,
  type FlySignedKey,
  flySignedKeys,
  flyStandingDenyKey,
  flyTargetText,
} from "./recheck"
export { flyReachChips, flyReachWords, flyTargetNames } from "./reach-words"
