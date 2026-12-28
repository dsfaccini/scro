/** The Polar gate's stores and page hooks for approvals, grants, policy and proposals. */
import { approvalSchemas, boundText, choice, type EntityChip, entityChipsFromAxes, fact, type GrantError, lowerRuleAndGrantCapPolicy, type Sentence, sentence } from "@scro/core"
import {
  applyPolarEdits,
  checkedPolarGrant,
  isPolarHighImpact,
  movesMoney,
  parsePolarIntent,
  polarActions,
  polarAgentProposalIssue,
  polarAgentSummary,
  polarApprovalContext,
  polarAskedAction,
  type PolarCallAction,
  polarChangeLines,
  polarDefaultPolicy,
  polarDiffLoosens,
  polarEditGuide,
  polarEditsWithoutEffect,
  polarEditText,
  polarGateId,
  type PolarGateTypes,
  polarGrantCapFor,
  polarGrantContains,
  polarGrantOffer,
  polarGrantParts,
  polarGrantReach,
  PolarGrantScope,
  polarGrantScopeOf,
  polarGrantTotal,
  PolarGrantWidth,
  type PolarIntent,
  polarIntentNames,
  polarLetsThrough,
  polarNoGrantReason,
  PolarPolicy,
  polarPolicyDiff,
  polarPolicyEnds,
  polarPresenter,
  PolarProposalChange,
  polarRuleLoopholes,
  polarRuleReach,
  polarRuleWarnings,
  polarScopeAxes,
  polarShadowedAddedRules,
  polarShadowWarnings,
  polarStopAskingDrafts,
} from "@scro/core/polar"
import { Effect, Result, Schema } from "effect"
import type { ApprovalOptions } from "../../lib/approval-api"
import { gateApprovalOptions } from "../approvals/gate-options"
import { makeGrantStore } from "../approvals/grant-store"
import { makeApprovalStore } from "../approvals/store"
import type { ApprovalPages, PolicyPages } from "../authorize/served-gate"
import type { GateServices } from "../gate-registry"
import { makeProposalStore } from "../policy/proposal-store"
import { makePolicyStore } from "../policy/store"
import { checkedGrantWith } from "../vault/grant-offer"

const stateJson = Schema.fromJsonString(approvalSchemas(PolarGrantScope).ApprovalState)
const grantScopeJson = Schema.fromJsonString(PolarGrantScope)
const policyJson = Schema.fromJsonString(PolarPolicy)
const editsJson = Schema.fromJsonString(PolarProposalChange)

export const polarStores = {
  approvals: makeApprovalStore(polarGateId, { intent: parsePolarIntent, state: stateJson }),
  grants: makeGrantStore(polarGateId, grantScopeJson),
  policies: makePolicyStore(polarGateId, policyJson, polarDefaultPolicy),
  proposals: makeProposalStore(polarGateId, { policy: policyJson, edits: editsJson }),
}

const isWidth = Schema.is(PolarGrantWidth)
const chipLength = 40

type Names = ReturnType<typeof polarIntentNames>

const chipOf = (scope: PolarGrantScope, names: Names): string => {
  switch (scope.width) {
    case "customer":
      return boundText(names.customer ?? "This customer", chipLength)
    case "anyCustomer":
      return "Any customer"
    case "product":
      return boundText(names.product ?? "This product", chipLength)
    case "benefit":
      return boundText(names.benefit ?? "This benefit", chipLength)
    case "item":
      return "This item"
    case "action":
      return "Every such request"
  }
}

const prepositionOf = (scope: PolarGrantScope): string => (scope.action === "refund.create" ? "to" : scope.action === "order.charge" ? "from" : scope.width === "product" ? "on" : "for")

/** The approval sentence of a grant: what it does, for whom, and the most it can move. */
const grantSentence = (scope: PolarGrantScope, names: Names): Sentence => {
  const { does } = polarGrantParts(scope, names)
  const total = polarGrantTotal(scope)
  if (scope.width === "action") return [choice("does", does)]
  if (scope.width === "item") return sentence`${choice("does", does)} ${choice("place", "this item")}`
  const place = scope.width === "anyCustomer" ? "any customer" : chipOf(scope, names)
  return sentence`${choice("does", does)}${{ kind: "word", text: ` ${prepositionOf(scope)} ` }}${choice("place", place)}${total === undefined ? [] : [fact(`, ${total}`)]}`
}

const widthWords = (policy: PolarPolicy, intent: PolarIntent, action: PolarCallAction, width: string) => {
  if (!isWidth(width)) return undefined
  const cap = polarGrantCapFor(policy, action.action)
  const scope = cap === "none" ? undefined : polarGrantScopeOf({ agentId: intent.agentId, action, width, limit: cap })
  if (cap === "none" || scope === undefined) return undefined
  const names = polarIntentNames(intent)
  return { chip: chipOf(scope, names), reach: polarGrantReach(scope, names), parts: grantSentence(scope, names), cap }
}

const options = (policy: PolarPolicy, intent: PolarIntent): ApprovalOptions | null => {
  const action = polarAskedAction(intent)
  if (action === undefined) return null
  const names = polarIntentNames(intent)
  return gateApprovalOptions({
    agentId: intent.agentId,
    action: action.action,
    offer: polarGrantOffer(policy, intent),
    grantDurations: policy.grantDurations,
    capReason: polarActions[action.action].capReason,
    width: (width) => widthWords(policy, intent, action, width),
    // Every Polar approval opens with this request only.
    preselected: undefined,
    scopeAxes: polarScopeAxes,
    drafts: polarStopAskingDrafts(policy, intent).map((draft) => ({
      reach: draft.reach,
      chip: draft.reach === "action" ? "Every such request" : boundText(names[draft.reach] ?? `This ${draft.reach}`, chipLength),
      may: polarRuleReach(draft.rule, names),
      parts:
        draft.reach === "action"
          ? [choice("does", polarRuleReach(draft.rule))]
          : sentence`${choice("does", polarRuleReach({ action: draft.rule.action, mode: "allow" }))} for ${choice("place", boundText(names[draft.reach] ?? `this ${draft.reach}`, chipLength))}`,
      anyOf: draft.anyOf,
      highImpact: polarAgentProposalIssue(policy, draft.policy) !== undefined,
    })),
  })
}

const targetChips = (intent: PolarIntent): ReadonlyArray<EntityChip> => {
  const asked = polarAskedAction(intent)
  // A list shows chips in place of the summary, which holds the amount that a refund, a charge or a dispute is about.
  if (asked === undefined || movesMoney(asked.action) || asked.action === "dispute.accept") return []
  const targets = asked.targets
  const names = polarIntentNames(intent)
  const chip = (key: "customer" | "product" | "benefit") => (targets[key] === undefined ? undefined : boundText(names[key] ?? targets[key], chipLength))
  return entityChipsFromAxes(polarScopeAxes, { customer: chip("customer"), product: chip("product"), benefit: chip("benefit") })
}

/** The approval sentence of the request: its title, `refund 12.50 USD to Ada`. Every title opens with a verb (`classifyPolar`). */
const requestSentence = (intent: PolarIntent): Sentence | undefined => {
  const title = polarPresenter.approval(intent)[0]?.title
  return title === undefined || polarAskedAction(intent) === undefined ? undefined : [choice("does", `${title.charAt(0).toLowerCase()}${title.slice(1)}`)]
}

export const polarApprovalPages: ApprovalPages<PolarGateTypes, GateServices> = {
  targetChips,
  parseIntent: parsePolarIntent,
  stateJson,
  grantScopeJson,
  intentTitle: () => null,
  intentChanges: () => [],
  grantOffer: polarGrantOffer,
  checkedGrant: (policy, intent, text) => {
    const action = polarAskedAction(intent)
    if (action === undefined) return Result.fail("This approval cannot create a grant.")
    return checkedGrantWith({
      text,
      scope: PolarGrantScope,
      widthsOf: (scope) => [scope],
      expected: (scope) =>
        Result.mapError(
          checkedPolarGrant(policy, { agentId: intent.agentId, instanceId: "instanceId" in intent ? intent.instanceId : undefined, action }, scope, text),
          (error: GrantError) => error.message,
        ),
    })
  },
  approvalContext: polarApprovalContext,
  noGrantReason: (policy, intent) => polarNoGrantReason(policy, intent) ?? null,
  credentialMoved: () => Effect.succeed(false),
  firstTargets: () => Effect.succeed([]),
  grantText: (scope) => polarGrantReach(scope),
  grantContains: polarGrantContains,
  grantReach: (scope) => polarGrantReach(scope),
  requestSentence,
  requestReach: polarAgentSummary,
  letsThrough: polarLetsThrough,
  policyEnds: polarPolicyEnds,
  notCoveredBy: () => null,
  options,
  stopAsking: (policy, intent, reach, machine) => polarStopAskingDrafts(policy, intent, machine).find((draft) => draft.reach === reach)?.policy,
}

export const polarPolicyPages: PolicyPages<PolarGateTypes> = {
  policySchema: PolarPolicy,
  agentGuide: { highImpact: isPolarHighImpact, edits: polarEditGuide },
  policyJson,
  editsSchema: PolarProposalChange,
  editsJson,
  applyEdits: applyPolarEdits,
  lowerDesiredPolicy: (base, desired) => lowerRuleAndGrantCapPolicy(base, desired),
  editText: polarEditText,
  ruleLoopholes: polarRuleLoopholes,
  shadowWarnings: polarShadowWarnings,
  shadowedAddedRules: polarShadowedAddedRules,
  changeNamesGate: true,
  firstBaseline: () => polarDefaultPolicy,
  comparer: () => ({
    review: (baseline, next) => {
      const diff = polarPolicyDiff(baseline, next)
      const loosens = polarDiffLoosens(diff)
      return { loosens, json: { loosens, tooLarge: diff.tooLarge, lines: polarChangeLines(diff), ruleWarnings: polarRuleWarnings(baseline, next, diff) } }
    },
    agentIssue: polarAgentProposalIssue,
    noEffect: (baseline, _next, edits) => polarEditsWithoutEffect(baseline, edits),
  }),
}
