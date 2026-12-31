/** The broker gate's stores and page hooks for approvals, grants, policy and proposals. */
import {
  approvalSchemas,
  choice,
  type EntityChip,
  entityChipsFromAxes,
  fact,
  type GrantError,
  groupOf,
  lowerRuleAndGrantCapPolicy,
  type Sentence,
  sentence,
  shownName,
  titleWords,
} from "@scro/core"
import {
  applySsbrokerEdits,
  isSsbrokerHighImpact,
  parseSsbrokerIntent,
  ssbrokerActions,
  ssbrokerAgentProposalIssue,
  ssbrokerApprovalContext,
  ssbrokerAskedAction,
  ssbrokerChangeLines,
  ssbrokerDefaultPolicy,
  ssbrokerDiffLoosens,
  ssbrokerEditGuide,
  ssbrokerEditsWithoutEffect,
  ssbrokerEditText,
  ssbrokerGateId,
  type SsbrokerGateTypes,
  ssbrokerGrantContains,
  ssbrokerGrantOffer,
  type SsbrokerGrantProjects,
  SsbrokerGrantScope,
  ssbrokerGrantScopeFor,
  type SsbrokerIntent,
  ssbrokerIntentSummary,
  ssbrokerLetsThrough,
  ssbrokerNoGrantReason,
  SsbrokerPolicy,
  ssbrokerPolicyDiff,
  ssbrokerPolicyEnds,
  ssbrokerPolicyRules,
  SsbrokerProposalChange,
  ssbrokerRuleReach,
  type SsbrokerRule,
  ssbrokerRuleWarnings,
  ssbrokerScopeAxes,
  ssbrokerShadowedAddedRules,
  ssbrokerShadowWarnings,
  ssbrokerStopAskingDrafts,
  ssbrokerTimeText,
} from "@scro/core/ssbroker"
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

const stateJson = Schema.fromJsonString(approvalSchemas(SsbrokerGrantScope).ApprovalState)
const grantJson = Schema.fromJsonString(SsbrokerGrantScope)
const policyJson = Schema.fromJsonString(SsbrokerPolicy)
const editsJson = Schema.fromJsonString(SsbrokerProposalChange)

export const ssbrokerStores = {
  approvals: makeApprovalStore(ssbrokerGateId, { intent: parseSsbrokerIntent, state: stateJson }),
  grants: makeGrantStore(ssbrokerGateId, grantJson),
  policies: makePolicyStore(ssbrokerGateId, policyJson, ssbrokerDefaultPolicy),
  proposals: makeProposalStore(ssbrokerGateId, { policy: policyJson, edits: editsJson }),
}

const projectWords = (projects: SsbrokerGrantProjects): string =>
  typeof projects === "string" ? `for ${projects}` : `for ${projects.join(", ")}`

const grantReach = (scope: SsbrokerGrantScope): string =>
  scope.action === "broker.machine.enroll"
    ? `enroll ${scope.host} as ephemeral on ${scope.broker} again, with any keys, ${projectWords(scope.projects)}, until ${ssbrokerTimeText(scope.expiresAtMs)} at the latest`
    : `revoke ${scope.host} on ${scope.broker} again`

export const ssbrokerGrantText = (scope: SsbrokerGrantScope): string =>
  scope.action === "broker.machine.enroll" ? `enrollments of ${scope.host} as ephemeral` : `revokes of ${scope.host}`

const enrollSentence = (host: string, tier: string): Sentence => sentence`enroll ${choice("host", shownName(host))} as ${fact(tier)}`
const revokeSentence = (host: string): Sentence => sentence`revoke ${choice("host", shownName(host))} from the message broker`

const grantSentence = (scope: SsbrokerGrantScope): Sentence =>
  scope.action === "broker.machine.enroll"
    ? sentence`enroll ${choice("host", shownName(scope.host))} as ${fact(scope.tier)}, with any keys`
    : revokeSentence(scope.host)

const ruleSentence = (rule: SsbrokerRule): Sentence | undefined => {
  if (rule.host === undefined) return undefined
  if (rule.action === "broker.machine.enroll" && rule.tier !== undefined) {
    return sentence`enroll ${choice("host", shownName(rule.host))} as ${fact(rule.tier)}, with any keys, projects and expiry`
  }
  return rule.action === "broker.machine.revoke" ? revokeSentence(rule.host) : undefined
}

const requestSentence = (intent: SsbrokerIntent): Sentence => {
  const action = ssbrokerAskedAction(intent)
  if (action?.host !== undefined && action.enrollment !== undefined) return enrollSentence(action.host, action.enrollment.tier)
  if (action?.action === "broker.machine.revoke" && action.host !== undefined) return revokeSentence(action.host)
  if (action?.action === "broker.directory.publish") return sentence`replace the machine directory of ${fact(action.broker)}`
  if (action?.device !== undefined) return sentence`delete pending device ${fact(action.device)}`
  return [fact(titleWords(ssbrokerIntentSummary(intent)))]
}

const ssbrokerOptions = (policy: SsbrokerPolicy, intent: SsbrokerIntent) => {
  const action = ssbrokerAskedAction(intent)
  if (action === undefined) return null
  return gateApprovalOptions({
    agentId: intent.agentId,
    action: action.action,
    offer: ssbrokerGrantOffer(policy, intent),
    grantDurations: policy.grantDurations,
    capReason: ssbrokerActions[action.action].capReason,
    width: () => {
      const granted = ssbrokerGrantScopeFor(policy, { agentId: intent.agentId, action, limit: { minutes: 1, uses: 1 } })
      return Result.isFailure(granted)
        ? undefined
        : { chip: granted.success.host, reach: grantReach(granted.success), parts: grantSentence(granted.success) }
    },
    preselected: undefined,
    scopeAxes: ssbrokerScopeAxes,
    drafts: ssbrokerStopAskingDrafts(policy, intent).map((draft) => {
      const parts = ruleSentence(draft.rule)
      return {
        reach: draft.reach,
        chip: draft.rule.host ?? "this machine",
        may: ssbrokerRuleReach(draft.rule),
        ...(parts === undefined ? {} : { parts }),
        anyOf: draft.anyOf,
        highImpact: ssbrokerAgentProposalIssue(policy, draft.policy)?._tag === "HighImpact",
      }
    }),
  })
}

/** Target chips from what the classifier validated. */
export const ssbrokerTargetChips = (intent: SsbrokerIntent): ReadonlyArray<EntityChip> => {
  const action = ssbrokerAskedAction(intent)
  if (action === undefined) return []
  return entityChipsFromAxes(ssbrokerScopeAxes, { host: action.host, tier: action.enrollment?.tier, broker: action.broker })
}

export const ssbrokerApprovalPages: ApprovalPages<SsbrokerGateTypes, GateServices> = {
  targetChips: ssbrokerTargetChips,
  parseIntent: parseSsbrokerIntent,
  stateJson,
  grantScopeJson: grantJson,
  intentTitle: () => null,
  intentChanges: () => [],
  grantOffer: ssbrokerGrantOffer,
  checkedGrant: (policy, intent, text) => {
    const action = ssbrokerAskedAction(intent)
    if (action === undefined) return Result.fail("This approval cannot create a grant.")
    const instanceId = "instanceId" in intent ? intent.instanceId : undefined
    return checkedGrantWith({
      text,
      scope: SsbrokerGrantScope,
      widthsOf: (scope) => [scope],
      expected: (scope, limit) =>
        scope.groupId !== undefined && scope.groupId !== groupOf(instanceId)
          ? Result.fail("The grant names another session or group.")
          : Result.mapError(
              ssbrokerGrantScopeFor(policy, { agentId: intent.agentId, groupId: scope.groupId, action, limit }),
              (error: GrantError) => error.message,
            ),
    })
  },
  approvalContext: ssbrokerApprovalContext,
  noGrantReason: (policy, intent) => ssbrokerNoGrantReason(policy, intent) ?? null,
  credentialMoved: () => Effect.succeed(false),
  firstTargets: () => Effect.succeed([]),
  grantText: ssbrokerGrantText,
  grantContains: ssbrokerGrantContains,
  grantReach,
  requestSentence,
  requestReach: (intent) => ssbrokerIntentSummary(intent),
  letsThrough: ssbrokerLetsThrough,
  policyEnds: ssbrokerPolicyEnds,
  notCoveredBy: () => null,
  options: ssbrokerOptions,
  stopAsking: (policy, intent, reach, machine) => ssbrokerStopAskingDrafts(policy, intent, machine).find((d) => d.reach === reach)?.policy,
}

export const ssbrokerPolicyPages: PolicyPages<SsbrokerGateTypes> = {
  policySchema: SsbrokerPolicy,
  agentGuide: { highImpact: isSsbrokerHighImpact, edits: ssbrokerEditGuide },
  policyJson,
  editsSchema: SsbrokerProposalChange,
  editsJson,
  applyEdits: applySsbrokerEdits,
  lowerDesiredPolicy: (base, desired) => lowerRuleAndGrantCapPolicy(base, desired),
  editText: ssbrokerEditText,
  ruleLoopholes: (rule) => ruleLoopholesWith(ssbrokerPolicyRules, rule),
  shadowWarnings: ssbrokerShadowWarnings,
  shadowedAddedRules: ssbrokerShadowedAddedRules,
  changeNamesGate: true,
  firstBaseline: () => ssbrokerDefaultPolicy,
  comparer: () => ({
    review: (baseline, next) => {
      const diff = ssbrokerPolicyDiff(baseline, next)
      const loosens = ssbrokerDiffLoosens(diff)
      return {
        loosens,
        json: { loosens, tooLarge: diff.tooLargeToCompare, lines: ssbrokerChangeLines(diff), ruleWarnings: ssbrokerRuleWarnings(baseline, next, diff) },
      }
    },
    agentIssue: ssbrokerAgentProposalIssue,
    noEffect: (baseline, _next, edits) => ssbrokerEditsWithoutEffect(baseline, edits),
  }),
}
