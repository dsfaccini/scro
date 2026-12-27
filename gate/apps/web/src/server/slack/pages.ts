/** The Slack gate's stores and page hooks for approvals, grants, policy and proposals. */
import { approvalSchemas, boundText, choice, fact, type EntityChip, entityChipsFromAxes, type GrantError, lowerRuleAndGrantCapPolicy, type Sentence, sentence, titleWords } from "@scro/core"
import {
  applySlackEdits,
  checkedSlackGrant,
  isSlackHighImpact,
  parseSlackIntent,
  slackActions,
  slackAgentProposalIssue,
  slackApprovalContext,
  slackAskedAction,
  slackAudienceWords,
  type SlackCallAction,
  slackChangeLines,
  slackDefaultPolicy,
  slackDiffLoosens,
  slackEditGuide,
  slackEditsWithoutEffect,
  slackEditText,
  slackShadowedAddedRules,
  slackShadowWarnings,
  slackFact,
  slackGateId,
  type SlackGateTypes,
  slackGrantContains,
  slackGrantOffer,
  slackGrantReach,
  SlackGrantScope,
  slackGrantScopeOf,
  SlackGrantWidth,
  type SlackIntent,
  slackIntentPlace,
  slackIntentSummary,
  slackLetsThrough,
  slackNoGrantReason,
  SlackPolicy,
  slackPolicyDiff,
  slackPolicyEnds,
  SlackProposalChange,
  slackRuleLoopholes,
  slackRuleReach,
  slackRuleWarnings,
  slackScopeAxes,
  slackStopAskingDrafts,
  type SlackStopAskingReach,
  slackWidthCapFor,
  slackPresenter,
  slackActionReach,
} from "@scro/core/slack"
import { Effect, Result, Schema } from "effect"
import type { ApprovalOptions } from "../../lib/approval-api"
import { durationsUnder, gateApprovalOptions } from "../approvals/gate-options"
import { makeGrantStore } from "../approvals/grant-store"
import { makeApprovalStore } from "../approvals/store"
import type { ApprovalPages, PolicyPages } from "../authorize/served-gate"
import type { GateServices } from "../gate-registry"
import { makeProposalStore } from "../policy/proposal-store"
import { makePolicyStore } from "../policy/store"
import { checkedGrantWith } from "../vault/grant-offer"

const stateJson = Schema.fromJsonString(approvalSchemas(SlackGrantScope).ApprovalState)
const grantScopeJson = Schema.fromJsonString(SlackGrantScope)
const policyJson = Schema.fromJsonString(SlackPolicy)
const editsJson = Schema.fromJsonString(SlackProposalChange)

export const slackStores = {
  approvals: makeApprovalStore(slackGateId, { intent: parseSlackIntent, state: stateJson }),
  grants: makeGrantStore(slackGateId, grantScopeJson),
  policies: makePolicyStore(slackGateId, policyJson, slackDefaultPolicy),
  proposals: makeProposalStore(slackGateId, { policy: policyJson, edits: editsJson }),
}

const isWidth = Schema.is(SlackGrantWidth)

/** The conversation in a few words, for a chip. */
const chipPlace = (intent: SlackIntent): string => boundText(slackIntentPlace(intent) ?? "This conversation", 40)

const chipOf = (scope: SlackGrantScope, place: string): string => {
  switch (scope.width) {
    case "thread":
      return "This thread"
    case "anyPublic":
    case "anyPublicPostEdit":
      return "Any public channel"
    case "conversation":
    case "conversationPostEdit":
    case "conversationBroadcast":
    case "conversationPostEditBroadcast":
      return place
    case "method":
      return boundText(`Any ${scope.method ?? scope.action}`, 40)
  }
}

const anyPublicPlace = " in any public channel"

const threadPlace = (place: string): string => `this thread of ${place}`

/** The approval sentence of a grant: what it does, then where. */
const grantSentence = (scope: SlackGrantScope, place: string): Sentence => {
  const does = scope.postAndEdit === true ? "post and edit messages" : slackActionReach[scope.action]
  switch (scope.width) {
    case "thread":
      return sentence`${choice("does", "reply")} in ${choice("place", threadPlace(place))}`
    case "method":
      return [choice("does", slackGrantReach(scope, place))]
    case "anyPublic":
    case "anyPublicPostEdit":
      return sentence`${choice("does", does)} in ${choice("place", "any public channel")}`
    case "conversation":
    case "conversationPostEdit":
    case "conversationBroadcast":
    case "conversationPostEditBroadcast":
      return sentence`${choice("does", scope.broadcast === true ? `${does}, group notifications included,` : does)} in ${choice("place", place)}`
  }
}

/** The approval sentence of the request: its title, with the conversation of a message on its own. */
const requestSentence = (intent: SlackIntent): Sentence | undefined => {
  const action = slackAskedAction(intent)
  const title = slackPresenter.approval(intent)[0]?.title
  if (action === undefined || title === undefined) return undefined
  return action.action === "message.post" && slackIntentPlace(intent) !== undefined
    ? sentence`${choice("does", "post this message")} in ${choice("place", action.targets.thread === undefined ? chipPlace(intent) : threadPlace(chipPlace(intent)))}`
    : [choice("does", titleWords(title))]
}

/** The approval sentence of a rule: what it does and where, with what the place must stay. */
const ruleParts = (may: string, place: string): Sentence => {
  const at = may.indexOf(` in ${place}`)
  if (at === -1) return may.endsWith(anyPublicPlace) ? sentence`${choice("does", may.slice(0, -anyPublicPlace.length))} in ${choice("place", "any public channel")}` : [choice("does", may)]
  const rest = may.slice(at + 4 + place.length)
  return sentence`${choice("does", may.slice(0, at))} in ${choice("place", place)}${rest === "" ? [] : [fact(rest)]}`
}

const widthWords = (policy: SlackPolicy, intent: SlackIntent, action: SlackCallAction, width: string) => {
  if (!isWidth(width)) return undefined
  const cap = slackWidthCapFor(policy, action.action, width)
  const scope = cap === "none" ? undefined : slackGrantScopeOf({ agentId: intent.agentId, action, width, limit: cap })
  return cap === "none" || scope === undefined
    ? undefined
    : { chip: chipOf(scope, chipPlace(intent)), reach: slackGrantReach(scope, slackIntentPlace(intent)), parts: grantSentence(scope, chipPlace(intent)), cap }
}

const reachChips: Readonly<Record<Exclude<SlackStopAskingReach, "conversation">, string>> = {
  conversationBroadcast: "Here, group notifications too",
  anyPublic: "Any public channel",
  workspace: "Every conversation",
}

const sendsMessages = (action: SlackCallAction): boolean => action.action === "message.post" || action.action === "message.edit"

const options = (policy: SlackPolicy, intent: SlackIntent): ApprovalOptions | null => {
  const action = slackAskedAction(intent)
  if (action === undefined) return null
  const place = slackIntentPlace(intent)
  const base = gateApprovalOptions({
    agentId: intent.agentId,
    action: action.action,
    offer: slackGrantOffer(policy, intent),
    capReason: slackActions[action.action].capReason,
    width: (width) => widthWords(policy, intent, action, width),
    preselected: undefined,
    scopeAxes: slackScopeAxes,
    drafts: slackStopAskingDrafts(policy, intent).map((draft) => ({
      reach: draft.reach,
      chip: draft.reach === "conversation" ? chipPlace(intent) : reachChips[draft.reach],
      may: slackRuleReach(draft.rule, place),
      parts: ruleParts(slackRuleReach(draft.rule, place), chipPlace(intent)),
      anyOf: draft.anyOf,
      highImpact: slackAgentProposalIssue(policy, draft.policy) !== undefined,
    })),
  })
  if (base === null || base.forAWhile === null) return base
  const asksAnyway = sendsMessages(action) && action.targets.broadcast !== true ? ["messages that notify a group"] : []
  return {
    ...base,
    forAWhile: {
      ...base.forAWhile,
      ...(sendsMessages(action) ? { usesNoun: "messages" } : {}),
      widths: base.forAWhile.widths.map((width) => ({
        ...width,
        ...(width.cap === undefined ? {} : { durations: durationsUnder(width.cap.minutes), uses: width.cap.uses }),
        stillAsks: asksAnyway,
      })),
    },
  }
}

const placeChips = (intent: SlackIntent): ReadonlyArray<EntityChip> => {
  const targets = slackAskedAction(intent)?.targets
  // A channel's name is Slack users' text; the summary holds it only when it reads as a name.
  const named = /#[\p{L}\p{N}_-]+$/u.exec(slackIntentSummary(intent))?.[0]
  return targets === undefined ? [] : entityChipsFromAxes(slackScopeAxes, { conversation: named ?? targets.conversation })
}

/** Who sees it and whether it notifies a group, in the first card: both change what the tap does. */
const audienceChips = (intent: SlackIntent): ReadonlyArray<EntityChip> => {
  const asked = intent.actions.filter((action) => action.mode === "ask")
  const audiences = [...new Set(asked.flatMap(({ targets }) => targets.audience ?? []))]
  return [
    ...audiences.map((audience): EntityChip => ({
      tone: audience === "external" || audience === "everyone" || audience === "unknown" ? "warning" : "plain",
      label: "Who sees it",
      text: slackFact(intent, "audience") ?? slackAudienceWords[audience],
    })),
    ...(asked.some(({ targets }) => targets.broadcast === true) ? [{ tone: "warning" as const, label: "Notifies", text: "Notifies a group" }] : []),
  ]
}

export const slackApprovalPages: ApprovalPages<SlackGateTypes, GateServices> = {
  targetChips: (intent) => [...placeChips(intent), ...audienceChips(intent)],
  parseIntent: parseSlackIntent,
  stateJson,
  grantScopeJson,
  intentTitle: () => null,
  intentChanges: () => [],
  grantOffer: (policy, intent) => slackGrantOffer(policy, intent),
  checkedGrant: (policy, intent, text) => {
    const action = slackAskedAction(intent)
    if (action === undefined) return Result.fail("This approval cannot create a grant.")
    return checkedGrantWith({
      text,
      scope: SlackGrantScope,
      widthsOf: (scope) => [scope],
      expected: (scope) =>
        Result.mapError(
          checkedSlackGrant(policy, { agentId: intent.agentId, instanceId: "instanceId" in intent ? intent.instanceId : undefined, action }, scope, text),
          (error: GrantError) => error.message,
        ),
    })
  },
  approvalContext: slackApprovalContext,
  noGrantReason: (policy, intent) => slackNoGrantReason(policy, intent) ?? null,
  credentialMoved: () => Effect.succeed(false),
  firstTargets: () => Effect.succeed([]),
  grantText: (scope) => slackGrantReach(scope, undefined),
  grantContains: slackGrantContains,
  grantReach: (scope) => slackGrantReach(scope, undefined),
  requestSentence,
  requestReach: (intent) => slackFact(intent, "summary") ?? null,
  letsThrough: slackLetsThrough,
  policyEnds: slackPolicyEnds,
  notCoveredBy: () => null,
  options,
  stopAsking: (policy, intent, reach, machine) => slackStopAskingDrafts(policy, intent, machine).find((draft) => draft.reach === reach)?.policy,
}

export const slackPolicyPages: PolicyPages<SlackGateTypes> = {
  policySchema: SlackPolicy,
  agentGuide: { highImpact: isSlackHighImpact, edits: slackEditGuide },
  policyJson,
  editsSchema: SlackProposalChange,
  editsJson,
  applyEdits: applySlackEdits,
  lowerDesiredPolicy: (base, desired) => lowerRuleAndGrantCapPolicy(base, desired),
  editText: slackEditText,
  ruleLoopholes: slackRuleLoopholes,
  shadowWarnings: slackShadowWarnings,
  shadowedAddedRules: slackShadowedAddedRules,
  changeNamesGate: true,
  firstBaseline: () => slackDefaultPolicy,
  comparer: () => ({
    review: (baseline, next) => {
      const diff = slackPolicyDiff(baseline, next)
      const loosens = slackDiffLoosens(diff)
      return { loosens, json: { loosens, tooLarge: diff.tooLarge, lines: slackChangeLines(diff), ruleWarnings: slackRuleWarnings(baseline, next, diff) } }
    },
    agentIssue: slackAgentProposalIssue,
    noEffect: (baseline, _next, edits) => slackEditsWithoutEffect(baseline, edits),
  }),
}
