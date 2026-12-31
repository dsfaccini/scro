/**
 * The Railway gate module's entry point, `@scro/core/railway`
 * (`docs/design/railway.md` §8): the models and classifier, and the gate's
 * rules, lookups, grants, intent and presenter.
 */
export {
  isRailwayHighImpact,
  type RailwayActionMeta,
  type RailwayActionName,
  railwayActionNames,
  railwayActions,
  railwayHighImpactActions,
} from "./actions"
export {
  type RailwayAction,
  type RailwayCode,
  type RailwayFinding,
  type RailwayLevel,
  type RailwayLookup,
  type RailwayReference,
  type RailwayTargetKind,
  railwayTargetKinds,
} from "./classified"
export { classifyRailwayCall, type RailwayCall, type RailwayClassification } from "./classify"
export { classifyRailwayGraphql, railwayMaxMutationFields, railwayMaxSelections, railwayMaxTokens } from "./graphql"
export { type RailwayModel, type RailwayPin, railwayEnvironmentSchemaUrl, railwaySchemaUrl } from "./model"
export { railwayModel } from "./models.gen"
export { idOnlyFields, type MutationRow, mutationRows } from "./mutation-actions"
export { type PatchAction, type PatchReading, railwayChangeSetActions, railwayPatchActions, railwayTemplateActions, referencesIn } from "./patch"
export { railwayGraphqlPath, railwayHost } from "./read"
export { railwaySchema } from "./schema"
export { reviewedOutputs, secretCoordinates, secretHops } from "./secrets"
export {
  checkedRailwayGrant,
  coveringRailwayGrants,
  RailwayGrant,
  railwayGrantContains,
  railwayGrantCovers,
  railwayGrantIssue,
  RailwayGrantScope,
  railwayGrantScopeFor,
  railwayGrantScopeOf,
  RailwayGrantWidth,
  railwayGrantWidths,
  railwayGrantWidthsFor,
  railwayTeardownCreate,
  railwayTeardownMode,
  railwayTeardownTarget,
  railwayWidthCapFor,
  RailwayTargetsSchema,
} from "./grant"
export {
  buildRailwayIntent,
  gatherRailwayIntent,
  parseRailwayIntent,
  railwayActionWhere,
  railwayFacts,
  railwayFindingText,
  RailwayIntent,
  RailwayIntentAction,
  railwayIntentAction,
  railwayIntentActionOf,
  railwayIntentActions,
  railwayIntentMatchesCredential,
  RailwayIntentRequest,
  railwayIntentSignedActions,
  railwayIntentSubject,
  railwayIntentSummary,
  railwayRetryRequest,
  railwayTriggeredLoopholes,
  railwayUnreviewable,
} from "./intent"
export {
  classifyRailwayWithLookups,
  makeRailwayLookupCache,
  type RailwayCallAction,
  railwayIdShownFields,
  type RailwayLookupAnswer,
  type RailwayLookupCache,
  RailwayLookupFailed,
  railwayLookupHashes,
  type RailwayLookupQuery,
  railwayLookupQueries,
  RailwayResolver,
  railwayUnshownTargets,
  severalRailwayCredentialsMessage,
  unavailableRailwayResolver,
} from "./lookup"
export {
  evaluateRailway,
  matchFacts,
  type RailwayActionDecision,
  RailwayActionNameSchema,
  RailwayActionPattern,
  RailwayConditions,
  RailwayCredential,
  type RailwayCredentialChoice,
  railwayCredentialChoice,
  type RailwayDecision,
  railwayDefaultPolicy,
  type RailwayFactKey,
  railwayFactKeys,
  type RailwayFactsAction,
  railwayFactsRules,
  RailwayGrantCapOverride,
  railwayGrantCapFor,
  railwayOtherAction,
  RailwayPolicy,
  railwayPolicyRules,
  RailwayRule,
  type RailwayRuleFacts,
  railwaySpecificity,
  type RailwayTargetKey,
  ruleFacts,
} from "./policy"
export {
  diffRailwayGrantCaps,
  diffRailwayModes,
  maxRailwayDiffWork,
  type RailwayAgentProposalIssue,
  railwayAgentProposalIssue,
  railwayChangeLines,
  railwayDiffLoosens,
  type RailwayModeChange,
  railwayModeChangeText,
  railwayPolicyChange,
  type RailwayPolicyDiff,
  railwayPolicyDiff,
} from "./policy-diff"
export {
  railwayApprovalContext,
  railwayAskedAction,
  type RailwayGateTypes,
  railwayGrantOffer,
  railwayNoGrantReason,
  railwayOperationWords,
  railwayPreselectedWidth,
  railwayPresenter,
} from "./present"
export {
  applyRailwayEdits,
  railwayEditGuide,
  railwayEditsWithoutEffect,
  railwayEditText,
  RailwayPolicyEdit,
  RailwayProposalChange,
  railwayRuleText,
  railwayShadowedAddedRules,
  railwayShadowWarnings,
} from "./proposal"
export {
  railwayRecheckDifference,
  railwayRecheckRules,
  type RailwaySignedAction,
  railwaySignedAction,
  type RailwaySignedKey,
  railwaySignedKeys,
  railwayStandingDenyKey,
  railwayTargetText,
} from "./recheck"
export { railwayEnvironmentAxis, railwayOperationAxis, railwayScopeAxes, railwayServiceAxis } from "./scope-axes"
export {
  railwayLetsThrough,
  railwayPolicyEnds,
  railwayRuleReach,
  type RailwayStopAskingDraft,
  railwayStopAskingDrafts,
  type RailwayStopAskingReach,
} from "./stop-asking"
export { railwayReachChips, railwayReachWords, railwayTargetNames } from "./reach-words"
