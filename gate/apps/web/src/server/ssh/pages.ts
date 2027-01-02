/** The SSH gate's stores and page hooks for approvals, grants, policy and proposals. */
import { approvalSchemas, choice, fact, type GrantError, type Sentence, sentence, shownName } from "@scro/core"
import {
  applySshEdits,
  isSshHighImpact,
  lowerSshDesiredPolicy,
  parseSshIntent,
  shownPeerHint,
  sshActions,
  sshAgentProposalIssue,
  sshApprovalContext,
  sshApproverIssue,
  sshDefaultPolicy,
  sshDiffLoosens,
  sshEditGuide,
  sshEditsWithoutEffect,
  sshEditText,
  sshGateId,
  type SshGateTypes,
  sshGrantContains,
  sshGrantOffer,
  sshGrantReach,
  SshGrantScope,
  sshGrantScopeFor,
  sshGrantText,
  sshIntentApprover,
  sshIntentCallAction,
  sshIntentSummary,
  sshLetsThrough,
  sshNoGrantReason,
  sshPeerHintLine,
  SshPolicy,
  sshPolicyDiff,
  sshPolicyEnds,
  SshProposalChange,
  sshShadowedAddedRules,
  sshShadowWarnings,
} from "@scro/core/ssh"
import { Effect, Result, Schema } from "effect"
import { gateApprovalOptions } from "../approvals/gate-options"
import { makeGrantStore } from "../approvals/grant-store"
import { makeApprovalStore } from "../approvals/store"
import type { ApprovalPages, PolicyPages } from "../authorize/served-gate"
import type { GateServices } from "../gate-registry"
import { makeProposalStore } from "../policy/proposal-store"
import { makePolicyStore } from "../policy/store"
import { checkedGrantWith } from "../vault/grant-offer"

const stateJson = Schema.fromJsonString(approvalSchemas(SshGrantScope).ApprovalState)
const grantJson = Schema.fromJsonString(SshGrantScope)
const policyJson = Schema.fromJsonString(SshPolicy)
const editsJson = Schema.fromJsonString(SshProposalChange)

export const sshStores = {
  approvals: makeApprovalStore(sshGateId, { intent: parseSshIntent, state: stateJson }),
  grants: makeGrantStore(sshGateId, grantJson),
  policies: makePolicyStore(sshGateId, policyJson, sshDefaultPolicy),
  proposals: makeProposalStore(sshGateId, { policy: policyJson, edits: editsJson }),
}

const loginSentence = (target: string, user: string): Sentence =>
  sentence`log in to ${choice("target", shownName(target))} as ${fact(shownName(user))}`

export const sshApprovalPages: ApprovalPages<SshGateTypes, GateServices> = {
  targetChips: (intent) => {
    const a = intent.actions[0]
    return [
      { label: "Target", text: a.targetLabel, tone: "a" },
      { label: "Remote user", text: a.remoteUser, tone: "b" },
      ...(a.targetId === "unknown" ? [] : [{ label: "Environment", text: a.environment, tone: "c" as const }]),
    ]
  },
  parseIntent: parseSshIntent,
  stateJson,
  grantScopeJson: grantJson,
  intentTitle: () => null,
  intentChanges: () => [],
  grantOffer: sshGrantOffer,
  checkedGrant: (policy, intent, text) =>
    checkedGrantWith({
      text,
      scope: SshGrantScope,
      widthsOf: (scope) => [scope],
      expected: (scope, limit) =>
        Result.mapError(
          sshGrantScopeFor(policy, {
            agentId: intent.agentId,
            instanceId: intent.instanceId,
            groupId: scope.groupId,
            action: sshIntentCallAction(intent),
            limit,
          }),
          (error: GrantError) => error.message,
        ),
    }),
  approvalContext: sshApprovalContext,
  callerNonce: {
    approverIssue: (policy, intent, signer) => sshApproverIssue(sshIntentApprover(policy, intent), signer),
    hintContext: (policy, hint) => {
      const shown = shownPeerHint(policy.peerHintVisibility, hint)
      return shown === undefined ? [] : [sshPeerHintLine(shown)]
    },
  },
  noGrantReason: (policy, intent) => sshNoGrantReason(policy, intent) ?? null,
  credentialMoved: () => Effect.succeed(false),
  firstTargets: () => Effect.succeed([]),
  grantText: sshGrantText,
  grantContains: sshGrantContains,
  grantReach: sshGrantReach,
  requestSentence: (intent) => {
    const a = intent.actions[0]
    return loginSentence(a.targetLabel, a.remoteUser)
  },
  requestReach: sshIntentSummary,
  letsThrough: sshLetsThrough,
  policyEnds: sshPolicyEnds,
  notCoveredBy: () => null,
  options: (policy, intent) => {
    const a = intent.actions[0]
    return gateApprovalOptions({
      agentId: intent.agentId,
      action: a.action,
      offer: sshGrantOffer(policy, intent),
      grantDurations: policy.grantDurations,
      capReason: sshActions[a.action].capReason,
      width: () => ({
        chip: a.targetLabel,
        reach: `log in to ${a.targetId} as ${a.remoteUser} with ${intent.credential.id}`,
        parts: loginSentence(a.targetLabel, a.remoteUser),
      }),
      preselected: undefined,
      drafts: [],
    })
  },
  stopAsking: () => undefined,
}

export const sshPolicyPages: PolicyPages<SshGateTypes> = {
  policySchema: SshPolicy,
  agentGuide: { highImpact: isSshHighImpact, edits: sshEditGuide },
  policyJson,
  editsSchema: SshProposalChange,
  editsJson,
  applyEdits: applySshEdits,
  lowerDesiredPolicy: lowerSshDesiredPolicy,
  editText: sshEditText,
  ruleLoopholes: () => [],
  shadowWarnings: sshShadowWarnings,
  shadowedAddedRules: sshShadowedAddedRules,
  changeNamesGate: true,
  firstBaseline: () => sshDefaultPolicy,
  comparer: () => ({
    review: (baseline, next) => {
      const diff = sshPolicyDiff(baseline, next)
      const loosens = sshDiffLoosens(diff)
      return {
        loosens,
        json: {
          loosens,
          tooLarge: diff.tooLargeToCompare,
          lines: diff.lines.map((line) => ({ text: line.text, loosens: line.loosens, loopholes: [] })),
          ruleWarnings: [],
        },
      }
    },
    agentIssue: sshAgentProposalIssue,
    noEffect: (baseline, _next, edits) => sshEditsWithoutEffect(baseline, edits),
  }),
}
