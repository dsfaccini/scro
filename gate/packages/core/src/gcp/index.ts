/**
 * The Google Cloud gate module's entry point, `@scro/core/gcp`
 * (`docs/design/google-cloud.md` §4).
 */
export { type GcpActionMeta, type GcpActionName, gcpActionNames, gcpActions, type GcpConditionKey, gcpConditionKeys, vertexInvokeWidthCaps } from "./actions"
export {
  type GcpAction,
  type GcpCall,
  type GcpClassification,
  classifyGcpCall,
  type GcpFinding,
  type GcpTargetKind,
  gcpTargetKinds,
  type GcpTargets,
} from "./classify"
export {
  checkedGcpGrant,
  coveringGcpGrants,
  effectiveGcpMatchers,
  GcpGrant,
  gcpGrantContains,
  gcpGrantCovers,
  gcpGrantIssue,
  GcpGrantScope,
  gcpGrantScopeFor,
  gcpGrantScopeOf,
  GcpGrantWidth,
  gcpGrantWidthIssue,
  GcpLocationMatch,
  GcpModelMatch,
  GcpOperationMatch,
  GcpTargetsSchema,
  gcpWidthMatchers,
  isVertexComposableAction,
  offeredGcpGrantWidths,
} from "./grant"
export {
  buildGcpIntent,
  findingText,
  gatherGcpIntent,
  gcpActionWhere,
  gcpFacts,
  GcpIntent,
  GcpIntentAction,
  gcpIntentAction,
  gcpIntentMatchesCredential,
  GcpIntentRequest,
  gcpIntentSignedActions,
  gcpIntentSubject,
  gcpIntentSummary,
  gcpRetryRequest,
  parseGcpIntent,
  triggeredLoopholes,
} from "./intent"
export { methodAction, methodRows, readVerbs, rowsOf, verbOf, writeVerbs } from "./method-actions"
export { type GcpApi, type GcpDocument, type GcpDocumentName, gcpDocumentNames, type GcpMethod, responseMarkers, serviceAccountMembers } from "./model"
export { gcpDocuments } from "./models.gen"
export {
  conditionMatches,
  evaluateGcp,
  GcpActionNameSchema,
  GcpActionPattern,
  type GcpActionDecision,
  GcpConditions,
  GcpCredential,
  type GcpCredentialChoice,
  gcpCredentialChoice,
  type GcpDecision,
  gcpDefaultPolicy,
  type GcpFactsAction,
  gcpFactsRules,
  GcpGrantCapOverride,
  gcpGrantCapFor,
  gcpOtherAction,
  gcpCanonicalPayloadVisibilityOf,
  gcpPayloadVisibilityOf,
  GcpPolicy,
  gcpPolicyRules,
  GcpRule,
  type GcpRuleFacts,
  gcpSpecificity,
  type GcpTargetKey,
  matchFacts,
  ruleFacts,
} from "./policy"
export {
  type GcpAgentProposalIssue,
  gcpAgentProposalIssue,
  gcpChangeLines,
  gcpDiffLoosens,
  gcpHighImpactActions,
  type GcpModeChange,
  gcpModeChangeText,
  type GcpPayloadVisibilityChange,
  gcpPolicyChange,
  gcpPolicyDiff,
  type GcpPolicyDiff,
  diffGcpGrantCaps,
  diffGcpModes,
  diffGcpPayloadVisibility,
  maxGcpDiffWork,
} from "./policy-diff"
export { gcpApprovalContext, gcpAskedAction, type GcpGateTypes, gcpGrantOffer, gcpNoGrantReason, gcpPresenter, gcpTargetLabels, vertexInvokeGrantSentence, vertexMethodShort } from "./present"
export {
  gcpBucketAxis,
  gcpEndpointAxis,
  gcpLocationAxis,
  gcpModelAxis,
  gcpOperationAxis,
  gcpScopeAxes,
  gcpScopeAxesForAction,
  gcpStorageScopeAxes,
  gcpVertexEndpointScopeAxes,
  gcpVertexScopeAxes,
} from "./scope-axes"
export {
  applyGcpEdits,
  gcpEditGuide,
  gcpEditsWithoutEffect,
  gcpEditText,
  GcpPolicyEdit,
  GcpProposalChange,
  gcpRuleText,
  gcpShadowedAddedRules,
  gcpShadowWarnings,
} from "./proposal"
export { type GcpHost, gcpHost, gcpHosts, gcpLocationPattern, readRequestLine, templateProblems } from "./read"
export {
  gcpRecheckDifference,
  gcpRecheckRules,
  gcpResourceText,
  type GcpSignedAction,
  gcpSignedAction,
  type GcpSignedKey,
  gcpSignedKeys,
  gcpStandingDenyKey,
} from "./recheck"
export {
  gcpLetsThrough,
  gcpPolicyEnds,
  gcpRuleChip,
  gcpRuleReach,
  type GcpStopAskingDraft,
  gcpStopAskingDrafts,
  type GcpStopAskingReach,
} from "./stop-asking"
export { gcpReachChips, gcpReachWords } from "./reach-words"
