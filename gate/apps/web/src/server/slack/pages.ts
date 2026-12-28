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

const isDmScope = (scope: SlackGrantScope): boolean =>
  scope.audience === "dm" ||
  (scope.conversation !== undefined &&
    (scope.conversation.startsWith("D") || scope.conversation.startsWith("U") || scope.conversation.startsWith("W")))

const isDmIntent = (intent: SlackIntent): boolean => {
  const action = slackAskedAction(intent)
  return (
    action?.targets.audience === "dm" ||
    action?.targets.person !== undefined ||
    slackFact(intent, "text:person") !== undefined
  )
}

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
    case "method": {
      const target = scope.method ?? scope.action
      if (scope.conversation !== undefined) {
        const prep = isDmScope(scope) ? "with" : "in"
        return boundText(`${target} ${prep} ${place}`, 40)
      }
      const item = scope.file ?? scope.resource
      if (item !== undefined) return boundText(`${target} on ${item}`, 40)
      return boundText(`Any ${target}`, 40)
    }
  }
}

const anyPublicPlace = " in any public channel"

const threadPlace = (place: string, dm = false): string => (dm ? `this thread with ${place}` : `this thread of ${place}`)

/** The approval sentence of a grant: what it does, then where. */
const grantSentence = (scope: SlackGrantScope, place: string): Sentence => {
  const does = scope.postAndEdit === true ? "post and edit messages" : slackActionReach[scope.action]
  const dm = isDmScope(scope)
  const prep = dm ? (scope.action === "message.post" ? "to" : "with") : "in"
  switch (scope.width) {
    case "thread":
      return sentence`${choice("does", "reply")} in ${choice("place", threadPlace(place, dm))}`
    case "method":
      return [choice("does", slackGrantReach(scope, place))]
    case "anyPublic":
    case "anyPublicPostEdit":
      return sentence`${choice("does", does)} in ${choice("place", "any public channel")}`
    case "conversation":
    case "conversationPostEdit":
    case "conversationBroadcast":
    case "conversationPostEditBroadcast":
      return sentence`${choice("does", scope.broadcast === true ? `${does}, group notifications included,` : does)}${{ kind: "word", text: ` ${prep} ` }}${choice("place", place)}`
  }
}

const postVerbOf = (method: string, dm: boolean): { readonly verb: string; readonly prep: string } => {
  switch (method) {
    case "files.completeUploadExternal":
    case "files.remote.share":
      return { verb: "share this file", prep: dm ? "to" : "in" }
    case "chat.scheduleMessage":
      return { verb: "schedule this message", prep: "to" }
    case "chat.postEphemeral":
      return dm
        ? { verb: "show an ephemeral message", prep: "to" }
        : { verb: "show a message to one person", prep: "in" }
    case "chat.startStream":
      return { verb: "start a live message", prep: dm ? "to" : "in" }
    case "chat.appendStream":
      return { verb: "add to a live message", prep: dm ? "to" : "in" }
    case "chat.stopStream":
      return { verb: "finish a live message", prep: dm ? "to" : "in" }
    default:
      return { verb: "post this message", prep: dm ? "to" : "in" }
  }
}

const messageActionVerbOf = (action: SlackCallAction): string => {
  switch (action.targets.method) {
    case "chat.update":
      return "edit this message"
    case "chat.unfurl":
      return "add link previews"
    case "chat.delete":
      return "delete this message"
    case "chat.deleteScheduledMessage":
      return "cancel this scheduled message"
    case "files.delete":
      return "delete this file"
    case "files.comments.delete":
      return "delete this file comment"
    case "conversations.history":
      return "read messages"
    case "conversations.replies":
      return "read this thread"
    case "conversations.info":
      return "read details and latest message"
    case "reactions.get":
      return "read this message and its reactions"
    case "files.info":
      return "read this file"
    case "download":
      return "download this file"
    case "canvases.getContent":
      return "read this canvas"
    default:
      return slackActionReach[action.action]
  }
}

/** The approval sentence of the request: its title, with the conversation of a message on its own. */
const requestSentence = (intent: SlackIntent): Sentence | undefined => {
  const action = slackAskedAction(intent)
  const title = slackPresenter.approval(intent)[0]?.title
  if (action === undefined || title === undefined) return undefined
  const hasPlace = slackIntentPlace(intent) !== undefined
  const dm = isDmIntent(intent)
  if (action.action === "message.post" && hasPlace) {
    const place = chipPlace(intent)
    if (action.targets.method === "chat.postMessage" && action.targets.thread !== undefined) {
      return sentence`${choice("does", "post this message")} in ${choice("place", threadPlace(place, dm))}`
    }
    const { verb, prep } = postVerbOf(action.targets.method, dm)
    return sentence`${choice("does", verb)}${{ kind: "word", text: ` ${prep} ` }}${choice("place", place)}`
  }
  if ((action.action === "message.edit" || action.action === "message.delete" || action.action === "message.read") && hasPlace) {
    const place = chipPlace(intent)
    const prep = dm ? "with" : "in"
    return sentence`${choice("does", messageActionVerbOf(action))}${{ kind: "word", text: ` ${prep} ` }}${choice("place", place)}`
  }
  return [choice("does", titleWords(title))]
}

/** The approval sentence of a rule: what it does and where, with what the place must stay. */
const ruleParts = (may: string, place: string): Sentence => {
  for (const prep of [" in ", " to ", " with "] as const) {
    const token = `${prep}${place}`
    const at = may.indexOf(token)
    if (at !== -1) {
      const rest = may.slice(at + token.length)
      return sentence`${choice("does", may.slice(0, at))}${{ kind: "word", text: prep }}${choice("place", place)}${rest === "" ? [] : [fact(rest)]}`
    }
  }
  return may.endsWith(anyPublicPlace)
    ? sentence`${choice("does", may.slice(0, -anyPublicPlace.length))} in ${choice("place", "any public channel")}`
    : [choice("does", may)]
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
    grantDurations: policy.grantDurations,
    capReason: slackActions[action.action].capReason,
    width: (width) => widthWords(policy, intent, action, width),
    preselected: undefined,
    scopeAxes: slackScopeAxes,
    drafts: slackStopAskingDrafts(policy, intent).map((draft) => ({
      reach: draft.reach,
      chip:
        draft.reach === "conversation"
          ? chipPlace(intent)
          : draft.reach === "workspace" && action.action === "message.search"
            ? "This workspace"
            : reachChips[draft.reach],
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
        ...(width.cap === undefined ? {} : { durations: durationsUnder(width.cap.minutes, policy.grantDurations), uses: width.cap.uses }),
        stillAsks: asksAnyway,
      })),
    },
  }
}

const placeChips = (intent: SlackIntent): ReadonlyArray<EntityChip> => {
  const targets = slackAskedAction(intent)?.targets
  if (targets === undefined) return []
  const personName = slackFact(intent, "text:person")
  // A channel's name is Slack users' text; the summary holds it only when it reads as a name.
  const named = /#[\p{L}\p{N}_-]+$/u.exec(slackIntentSummary(intent))?.[0]
  const conversation = personName !== undefined ? boundText(personName, 40) : (named ?? targets.conversation)
  return entityChipsFromAxes(slackScopeAxes, { conversation })
}

/** Who sees it and whether it notifies a group, in the first card: both change what the tap does. */
const audienceChips = (intent: SlackIntent): ReadonlyArray<EntityChip> => {
  const asked = intent.actions.filter((action) => action.mode === "ask")
  const audiences = [...new Set(asked.flatMap(({ targets }) => targets.audience ?? []))]
  return [
    ...audiences.map((audience): EntityChip => ({
      tone: audience === "external" || audience === "everyone" || audience === "unknown" ? "warning" : "plain",
      label: "Who sees it",
      text: audience === "unknown" ? "Audience unread" : (slackFact(intent, "audience") ?? slackAudienceWords[audience]),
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
