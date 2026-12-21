/**
 * The AWS gate's stores and page hooks (5b step 7, C74): what its
 * `ServedGate` carries besides the module and the flow's edge, so the
 * queue, the approval page, the vault page, the policy page, the proposals
 * pages and the agent API serve AWS records beside GitHub's. Step 10's
 * `aws/gate.ts` spreads `awsStores` and these hooks into its `ServedGate`.
 */
import { approvalSchemas, type GrantError } from "@scro/core"
import {
  awsActions,
  applyAwsEdits,
  awsAgentProposalIssue,
  awsApprovalContext,
  awsAskedAction,
  type AwsCallAction,
  awsChangeLines,
  awsDefaultPolicy,
  awsDiffLoosens,
  awsEditGuide,
  awsEditsWithoutEffect,
  awsEditText,
  type AwsGateTypes,
  awsGrantContains,
  awsGrantOffer,
  AwsGrantScope,
  awsGrantScopeOf,
  AwsGrantWidth,
  type AwsIntent,
  awsIntentTargetText,
  awsLetsThrough,
  awsNoGrantReason,
  AwsPolicy,
  awsPolicyDiff,
  awsPolicyEnds,
  AwsProposalChange,
  awsRuleChip,
  awsRuleReach,
  awsRuleWarnings,
  awsStopAskingDrafts,
  checkedAwsGrant,
  isAwsHighImpact,
  parseAwsIntent,
} from "@scro/core/aws"
import { Effect, Result, Schema } from "effect"
import { gateApprovalOptions } from "../approvals/gate-options"
import { makeGrantStore } from "../approvals/grant-store"
import { makeApprovalStore } from "../approvals/store"
import { awsRuleLoopholes } from "../../lib/policy-view"
import type { ApprovalPages, PolicyPages } from "../authorize/served-gate"
import type { GateServices } from "../gate-registry"
import { makeProposalStore } from "../policy/proposal-store"
import { makePolicyStore } from "../policy/store"
import { checkedGrantWith } from "../vault/grant-offer"
import { awsCheckDraft, awsCredentialMoved } from "./account-checks"
import { withAwsLookups } from "./read-through"

/** The AWS gate's id (C4), as presets name it. */
export const awsGateId = "aws"

const stateJson = Schema.fromJsonString(approvalSchemas(AwsGrantScope).ApprovalState)
const policyJson = Schema.fromJsonString(AwsPolicy)
const editsJson = Schema.fromJsonString(AwsProposalChange)

/** The AWS gate's records, each store keyed by the gate. */
export const awsStores = {
  approvals: makeApprovalStore(awsGateId, { intent: parseAwsIntent, state: stateJson }),
  grants: makeGrantStore(awsGateId, Schema.fromJsonString(AwsGrantScope)),
  policies: makePolicyStore(awsGateId, policyJson, awsDefaultPolicy),
  proposals: makeProposalStore(awsGateId, { policy: policyJson, edits: editsJson }),
}

/** What an AWS grant covers in one line: `object.put (PutObject) in 111122223333: bucket … under logs/`. */
export const awsGrantText = (scope: AwsGrantScope): string => {
  const targets = Object.entries(scope.targets).flatMap(([kind, target]) =>
    target === undefined ? [] : [`${kind} ${awsIntentTargetText(target)}`],
  )
  const under = scope.keyPrefix === undefined ? "" : `, any key under ${scope.keyPrefix}`
  return `${scope.action} (${scope.operation}) in ${scope.account}: ${targets.length === 0 ? "no target" : targets.join(", ")}${under}`
}

const isWidth = Schema.is(AwsGrantWidth)

/** A width's chip and what its grant lets the agent do, after "may". */
const widthWords = (agentId: string, action: AwsCallAction, width: string) => {
  if (!isWidth(width)) return undefined
  const scope = awsGrantScopeOf({ agentId, action, width, limit: { minutes: 1, uses: 1 } })
  return scope === undefined ? undefined : { chip: width === "keyPrefix" ? "Same key prefix" : "This target", reach: `do ${awsGrantText(scope)}` }
}

/** The approval page's options: this request, until a time on the vault page's offer, or from now on (`gate-parity.md` G1, G2). */
const awsOptions = (policy: AwsPolicy, intent: AwsIntent) => {
  const action = awsAskedAction(intent)
  if (action === undefined) return null
  return gateApprovalOptions({
    agentId: intent.agentId,
    offer: awsGrantOffer(policy, intent),
    capReason: awsActions[action.action].capReason,
    width: (width) => widthWords(intent.agentId, action, width),
    preselected: undefined,
    drafts: awsStopAskingDrafts(policy, intent).map((draft) => ({
      reach: draft.reach,
      chip: draft.reach === "account" ? "whole account" : awsRuleChip(draft.rule),
      may: awsRuleReach(draft.rule),
      anyOf: draft.anyOf,
      highImpact: awsAgentProposalIssue(policy, draft.policy)?._tag === "HighImpact",
    })),
  })
}

export const awsApprovalPages: ApprovalPages<AwsGateTypes, GateServices> = {
  parseIntent: parseAwsIntent,
  stateJson,
  grantScopeJson: Schema.fromJsonString(AwsGrantScope),
  intentTitle: () => null,
  // No line of an AWS intent is compared with the last approval's yet; the vault page shows the whole intent.
  intentChanges: () => [],
  grantOffer: awsGrantOffer,
  checkedGrant: (policy, intent, text) => {
    const action = awsAskedAction(intent)
    if (action === undefined) return Result.fail("This approval cannot create a grant.")
    return checkedGrantWith({
      text,
      scope: AwsGrantScope,
      widthsOf: (scope) => [scope],
      expected: (scope) =>
        Result.mapError(
          checkedAwsGrant(policy, { agentId: intent.agentId, instanceId: intent.instanceId, action }, scope, text),
          (error: GrantError) => error.message,
        ),
    })
  },
  approvalContext: awsApprovalContext,
  noGrantReason: (policy, intent) => awsNoGrantReason(policy, intent) ?? null,
  credentialMoved: awsCredentialMoved,
  // The "First time" lines name GitHub repos; AWS targets get none yet.
  firstTargets: () => Effect.succeed([]),
  grantText: awsGrantText,
  grantContains: awsGrantContains,
  grantReach: (scope) => `do ${awsGrantText(scope)}`,
  requestReach: () => null,
  letsThrough: awsLetsThrough,
  policyEnds: awsPolicyEnds,
  // An AWS grant keeps nothing out but what its width and facts leave: no exclusion names why it does not cover.
  notCoveredBy: () => null,
  options: awsOptions,
  stopAsking: (policy, intent, reach, machine) => awsStopAskingDrafts(policy, intent, machine).find((d) => d.reach === reach)?.policy,
}

export const awsPolicyPages: PolicyPages<AwsGateTypes> = {
  policySchema: AwsPolicy,
  agentGuide: { highImpact: isAwsHighImpact, edits: awsEditGuide },
  policyJson,
  editsSchema: AwsProposalChange,
  editsJson,
  applyEdits: applyAwsEdits,
  editText: awsEditText,
  ruleLoopholes: awsRuleLoopholes,
  changeNamesGate: true,
  checkDraft: (inForce, next, regions) => withAwsLookups(awsCheckDraft(inForce, next, regions)),
  // An AWS policy lists no owners whose defaults a first version adopts: it is reviewed against the defaults.
  firstBaseline: () => awsDefaultPolicy,
  comparer: () => ({
    review: (baseline, next) => {
      const diff = awsPolicyDiff(baseline, next)
      const loosens = awsDiffLoosens(diff)
      return {
        loosens,
        json: { loosens, tooLarge: diff.tooLargeToCompare, lines: awsChangeLines(diff), ruleWarnings: awsRuleWarnings(baseline, next) },
      }
    },
    agentIssue: (inForce, next) => awsAgentProposalIssue(inForce, next),
    noEffect: (inForce, next, edits) => awsEditsWithoutEffect(inForce, next, edits),
  }),
}
