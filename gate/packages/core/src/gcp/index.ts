/**
 * The Google Cloud gate module's entry point, `@scro/core/gcp`
 * (`docs/design/google-cloud.md` §4).
 */
export { type GcpActionMeta, type GcpActionName, gcpActionNames, gcpActions, type GcpConditionKey, gcpConditionKeys } from "./actions"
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
  GcpGrant,
  gcpGrantContains,
  gcpGrantCovers,
  gcpGrantIssue,
  GcpGrantScope,
  gcpGrantScopeFor,
  gcpGrantScopeOf,
  GcpGrantWidth,
  GcpTargetsSchema,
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
  gcpPolicyChange,
  gcpPolicyDiff,
  type GcpPolicyDiff,
  diffGcpGrantCaps,
  diffGcpModes,
  maxGcpDiffWork,
} from "./policy-diff"
export { gcpApprovalContext, gcpAskedAction, type GcpGateTypes, gcpGrantOffer, gcpNoGrantReason, gcpPresenter, gcpTargetLabels } from "./present"
export { applyGcpEdits, gcpEditsWithoutEffect, gcpEditGuide, gcpEditText, GcpPolicyEdit, GcpProposalChange, gcpRuleText } from "./proposal"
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
