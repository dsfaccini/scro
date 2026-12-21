/**
 * The Hetzner Cloud gate's stores and page hooks for approvals, grants,
 * policy and proposals.
 */
import { approvalSchemas, type GrantError, intentRequestBodyHmac } from "@scro/core"
import {
  hetznerActions,
  applyHetznerEdits,
  checkedHetznerGrant,
  hetznerAgentProposalIssue,
  hetznerApprovalContext,
  hetznerAskedAction,
  type HetznerCallAction,
  hetznerChangeLines,
  hetznerDefaultPolicy,
  hetznerDiffLoosens,
  hetznerEditGuide,
  hetznerEditsWithoutEffect,
  hetznerEditText,
  hetznerGateId,
  type HetznerGateTypes,
  hetznerGrantContains,
  hetznerGrantOffer,
  HetznerGrantScope,
  hetznerGrantScopeOf,
  HetznerGrantWidth,
  type HetznerIntent,
  hetznerIntentSummary,
  hetznerLetsThrough,
  hetznerNoGrantReason,
  HetznerPolicy,
  hetznerPolicyDiff,
  hetznerPolicyEnds,
  HetznerProposalChange,
  hetznerRuleReach,
  hetznerRuleWarnings,
  hetznerStopAskingDrafts,
  isHetznerHighImpact,
  parseHetznerIntent,
} from "@scro/core/hetzner"
import { Effect, Result, Schema } from "effect"
import { hetznerRuleLoopholes } from "../../lib/policy-view"
import { gateApprovalOptions } from "../approvals/gate-options"
import { makeGrantStore } from "../approvals/grant-store"
import { makeApprovalStore } from "../approvals/store"
import type { ApprovalPages, PolicyPages } from "../authorize/served-gate"
import type { GateServices } from "../gate-registry"
import { makeProposalStore } from "../policy/proposal-store"
import { makePolicyStore } from "../policy/store"
import { checkedGrantWith } from "../vault/grant-offer"

const stateJson = Schema.fromJsonString(approvalSchemas(HetznerGrantScope).ApprovalState)
// Stored approvals keep their original scope for signature verification.
const grantJson = Schema.fromJsonString(HetznerGrantScope.check(
  Schema.makeFilter((scope) => scope.action === "server.create" && scope.bodyHmac === undefined ? "create grant needs a body HMAC" : undefined),
))
const policyJson = Schema.fromJsonString(HetznerPolicy)
const editsJson = Schema.fromJsonString(HetznerProposalChange)

export const hetznerStores = {
  approvals: makeApprovalStore(hetznerGateId, { intent: parseHetznerIntent, state: stateJson }),
  grants: makeGrantStore(hetznerGateId, grantJson),
  policies: makePolicyStore(hetznerGateId, policyJson, hetznerDefaultPolicy),
  proposals: makeProposalStore(hetznerGateId, { policy: policyJson, edits: editsJson }),
}

export const hetznerGrantText = (scope: HetznerGrantScope): string => {
  if (scope.action !== "server.create") return `deletes of ${scope.server}`
  return scope.bodyHmac === undefined ? `creates of ${scope.server}` : `this exact create of ${scope.server}`
}

const grantReach = (scope: HetznerGrantScope): string => {
  if (scope.action !== "server.create") return `delete Hetzner server ${scope.server}`
  return `send this exact create of Hetzner server ${scope.server} again`
}

const isWidth = Schema.is(HetznerGrantWidth)

const widthWords = (agentId: string, action: HetznerCallAction, width: string, bodyHmac: string | undefined) => {
  if (!isWidth(width)) return undefined
  const scope = hetznerGrantScopeOf({ agentId, action, width, limit: { minutes: 1, uses: 1 }, bodyHmac })
  if (scope === undefined) return undefined
  const chip = scope.action === "server.create" ? `This exact create of ${scope.server}` : `Deletes of ${scope.server}`
  return { chip, reach: grantReach(scope) }
}

const hetznerOptions = (policy: HetznerPolicy, intent: HetznerIntent) => {
  const action = hetznerAskedAction(intent)
  if (action === undefined) return null
  return gateApprovalOptions({
    agentId: intent.agentId,
    offer: hetznerGrantOffer(policy, intent),
    capReason: hetznerActions[action.action].capReason,
    ...(action.action === "server.create" ? { grantLabel: "This exact create" } : {}),
    width: (width) => widthWords(intent.agentId, action, width, intentRequestBodyHmac(intent)),
    preselected: undefined,
    drafts: hetznerStopAskingDrafts(policy, intent).map((draft) => ({
      reach: draft.reach,
      chip: draft.rule.server ?? "this server",
      may: hetznerRuleReach(draft.rule),
      anyOf: draft.anyOf,
      highImpact: hetznerAgentProposalIssue(policy, draft.policy)?._tag === "HighImpact",
    })),
  })
}

export const hetznerApprovalPages: ApprovalPages<HetznerGateTypes, GateServices> = {
  parseIntent: parseHetznerIntent,
  stateJson,
  grantScopeJson: Schema.fromJsonString(HetznerGrantScope),
  intentTitle: () => null,
  intentChanges: () => [],
  grantOffer: hetznerGrantOffer,
  checkedGrant: (policy, intent, text) => {
    const action = hetznerAskedAction(intent)
    if (action === undefined) return Result.fail("This approval cannot create a grant.")
    return checkedGrantWith({
      text,
      scope: HetznerGrantScope,
      widthsOf: (scope) => [scope],
      expected: (scope) =>
        Result.mapError(
          checkedHetznerGrant(
            policy,
            {
              agentId: intent.agentId,
              instanceId: "instanceId" in intent ? intent.instanceId : undefined,
              action,
              bodyHmac: intentRequestBodyHmac(intent),
            },
            scope,
            text,
          ),
          (error: GrantError) => error.message,
        ),
    })
  },
  approvalContext: hetznerApprovalContext,
  noGrantReason: (policy, intent) => hetznerNoGrantReason(policy, intent) ?? null,
  credentialMoved: () => Effect.succeed(false),
  firstTargets: () => Effect.succeed([]),
  grantText: hetznerGrantText,
  grantContains: hetznerGrantContains,
  grantReach,
  requestReach: (intent) => hetznerIntentSummary(intent),
  letsThrough: hetznerLetsThrough,
  policyEnds: hetznerPolicyEnds,
  notCoveredBy: () => null,
  options: hetznerOptions,
  stopAsking: (policy, intent, reach, machine) => hetznerStopAskingDrafts(policy, intent, machine).find((d) => d.reach === reach)?.policy,
}

export const hetznerPolicyPages: PolicyPages<HetznerGateTypes> = {
  policySchema: HetznerPolicy,
  agentGuide: { highImpact: isHetznerHighImpact, edits: hetznerEditGuide },
  policyJson,
  editsSchema: HetznerProposalChange,
  editsJson,
  applyEdits: applyHetznerEdits,
  editText: hetznerEditText,
  ruleLoopholes: hetznerRuleLoopholes,
  changeNamesGate: true,
  firstBaseline: () => hetznerDefaultPolicy,
  comparer: () => ({
    review: (baseline, next) => {
      const diff = hetznerPolicyDiff(baseline, next)
      const loosens = hetznerDiffLoosens(diff)
      return { loosens, json: { loosens, tooLarge: false, lines: hetznerChangeLines(diff), ruleWarnings: hetznerRuleWarnings(baseline, next, diff) } }
    },
    agentIssue: (baseline, next) => hetznerAgentProposalIssue(baseline, next),
    noEffect: (baseline, _next, edits) => hetznerEditsWithoutEffect(baseline, edits),
  }),
}
