/** The Slack gate's presentation, grant offer and "From now on" drafts. */
import { Result, Schema } from "effect"
import type { GatePresenter, GrantPresentation } from "../gate-module"
import { agentIdLabel, grantOfferGroup } from "../grant"
import { canonicalJson } from "../intent"
import { revealInvisible } from "../intent-schema"
import { boundText, type ContextLine, contextLine, type GrantOffer, offerWithChoiceCaps, renderBounds, type ViewItem, type ViewSection } from "../render-model"
import { letsThroughWith, policyEndsWith, type RuleDraft, type RuleDraftCandidate, ruleDraftsWith } from "../stop-asking"
import { unshownContext } from "../unshown"
import {
  coveringSlackGrants,
  type SlackGrant,
  slackGrantIssue,
  type SlackGrantScope,
  slackGrantScopeOf,
  slackGrantWidthsFor,
  slackPlaceOf,
  slackWidthCapFor,
} from "./grant"
import type { SlackGateTypes } from "./index"
import { slackAskedAction, slackFact, type SlackIntent, slackIntentActions, slackIntentPlace, slackIntentSummary } from "./intent"
import { evaluateSlack, slackActionReach, slackAudienceWords, slackGrantCapFor, SlackPolicy, slackPolicyChangePresentation, slackPolicyRules, type SlackRule } from "./policy"

// ---------------------------------------------------------------- approval

const hidden: ReadonlySet<string> = new Set(["slack:title", "slack:summary"])
/** Facts that say where and with what, which the person opens only when they need them. */
const isDetail = (key: string): boolean => /^slack:(?:does|text:topic|text:workspace|conversation)(?::|$)/.test(key)
/** What the message says comes right after who sees it. */
const isMessage = (key: string): boolean => /^slack:text:(?:message|attachments|previews|notification)$/.test(key)

const approvalSections = (intent: SlackIntent): ReadonlyArray<ViewSection> => {
  const problemSuffixes = new Set(
    intent.facts.flatMap((f) => {
      const m = /^slack:problem(:\d+)?$/.exec(f.key)
      return m === null ? [] : [m[1] ?? ""]
    }),
  )
  const isRedundantUnknownAudience = (key: string, value: string): boolean => {
    const m = /^slack:audience(:\d+)?$/.exec(key)
    return m !== null && value === slackAudienceWords.unknown && problemSuffixes.has(m[1] ?? "")
  }
  const items = intent.facts.flatMap((f, i): ReadonlyArray<ViewItem & { readonly key: string; readonly detail: boolean }> =>
    hidden.has(f.key)
      ? []
      : [
          {
            key: f.key,
            label: f.label,
            ref: `/facts/${i}/value`,
            style: f.key.startsWith("slack:text:") ? "agent" : f.code ? "code" : "plain",
            detail: isDetail(f.key) || isRedundantUnknownAudience(f.key, f.value),
          },
        ],
  )
  const pick = (wanted: (item: { readonly key: string; readonly detail: boolean }) => boolean): ReadonlyArray<ViewItem> =>
    items.filter(wanted).map(({ label, ref, style }) => ({ label, ref, style }))
  const isAudience = (key: string) => /^slack:(?:audience|notifies|replaces)(?::|$)/.test(key)
  const hero = [
    ...pick((x) => !x.detail && isAudience(x.key)),
    ...pick((x) => !x.detail && isMessage(x.key)),
    ...pick((x) => !x.detail && !isAudience(x.key) && !isMessage(x.key)),
  ]
  const url: ViewItem = "sentUrl" in intent.request ? { label: "URL as sent", ref: "/request/sentUrl", style: "code" } : { label: "URL", ref: "/request/url", style: "code" }
  const details: ReadonlyArray<ViewItem> = [
    ...pick((x) => x.detail),
    { label: agentIdLabel(intent), ref: "/agentId", style: "code" },
    { label: "Credential", ref: "/credential/id", style: "code" },
    { label: "Method", ref: "/request/method", style: "code" },
    url,
  ]
  const title = slackFact(intent, "title") ?? boundText(slackIntentSummary(intent), renderBounds.title)
  return hero.length === 0 ? [{ title, items: details }] : [{ title, items: hero }, { title: "Request", items: details }]
}

// ---------------------------------------------------------------- grants

const isDmScope = (scope: SlackGrantScope): boolean =>
  scope.audience === "dm" ||
  (scope.conversation !== undefined &&
    (scope.conversation.startsWith("D") || scope.conversation.startsWith("U") || scope.conversation.startsWith("W")))

/** What a grant lets its agent do, after "may". `place` names its conversation as the person knows it. */
export const slackGrantReach = (scope: SlackGrantScope, place: string | undefined): string => {
  const where = place ?? scope.conversation ?? "the conversation"
  const does = scope.postAndEdit === true ? "post and edit messages" : slackActionReach[scope.action]
  const also = scope.broadcast === true ? ", group notifications included" : ""
  const dm = isDmScope(scope)
  const prep = dm ? (scope.action === "message.post" ? "to" : "with") : "in"
  switch (slackPlaceOf(scope.width)) {
    case "thread":
      return revealInvisible(dm ? `reply in this thread with ${where}` : `reply in this thread of ${where}`)
    case "anyPublic":
      return revealInvisible(`${does} in any public channel`)
    case "conversation":
      return revealInvisible(`${does} ${prep} ${where}${also}`)
    case "method": {
      const item = scope.file ?? scope.resource
      return revealInvisible(`call ${scope.method ?? scope.action}${scope.conversation === undefined ? "" : ` ${prep} ${where}`}${item === undefined ? "" : ` on ${item}`}`)
    }
  }
}

const item = (label: string, ref: string, style: ViewItem["style"] = "code"): ViewItem => ({ label, ref, style })

const grantView = (intent: object, scope: SlackGrantScope, place: string | undefined): GrantPresentation => {
  const reach = slackGrantReach(scope, place)
  return {
    label: boundText(`${reach.charAt(0).toUpperCase()}${reach.slice(1)}`, renderBounds.label),
    tone: "warning",
    items: [
      item("Action", "/action"),
      ...(scope.postAndEdit === undefined ? [] : [item("Posts and edits", "/postAndEdit", "plain")]),
      ...(scope.method === undefined ? [] : [item("Method", "/method")]),
      item("Workspace", "/workspace"),
      ...(scope.conversation === undefined ? [] : [item("Conversation", "/conversation")]),
      ...(scope.audience === undefined ? [] : [item("Only while its audience is", "/audience")]),
      ...(scope.thread === undefined ? [] : [item("Thread", "/thread")]),
      ...(scope.file === undefined ? [] : [item("File", "/file")]),
      ...(scope.resource === undefined ? [] : [item("Item", "/resource")]),
      ...(scope.broadcast === undefined ? [] : [item("May notify a group", "/broadcast", "plain")]),
      item(agentIdLabel(intent), "/agentId"),
      item("Width", "/width"),
      item("Minutes", "/limit/minutes", "plain"),
      item("Uses", "/limit/uses", "plain"),
    ],
  }
}

export const slackPresenter: GatePresenter<SlackGateTypes> = {
  approval: approvalSections,
  grant: (intent, _width, scope) => grantView(intent, scope, slackIntentPlace(intent)),
  policyChange: slackPolicyChangePresentation,
  changes: {},
}

export const slackGrantOffer = (policy: SlackPolicy, intent: SlackIntent): GrantOffer | null => {
  const action = slackAskedAction(intent)
  if (action === undefined) return null
  if (slackGrantCapFor(policy, action.action) === "none") return null
  const place = slackIntentPlace(intent)
  const choices = slackGrantWidthsFor(action).flatMap((width) => {
    const limit = slackWidthCapFor(policy, action.action, width)
    if (limit === "none") return []
    const scope = slackGrantScopeOf({ agentId: intent.agentId, action, width, limit })
    if (scope === undefined) return []
    const { limit: _limit, ...withoutLimit } = scope
    const text = canonicalJson(withoutLimit)
    if (Result.isFailure(text)) return []
    const shown = grantView(intent, scope, place)
    return [{ choice: { width, label: shown.label, tone: shown.tone, scope: text.success, view: shown.items }, cap: limit }]
  })
  return offerWithChoiceCaps({
    action: action.action,
    choices,
    group: grantOfferGroup("instanceId" in intent ? intent.instanceId : undefined),
  })
}

export const slackNoGrantReason = (policy: SlackPolicy, intent: SlackIntent): string | undefined => {
  const asked = intent.actions.filter((a) => a.mode === "ask")
  if (asked.length > 1) return `the request needs approval for ${asked.length} actions, and a grant covers one`
  const action = slackAskedAction(intent)
  if (action === undefined) return undefined
  if (slackGrantCapFor(policy, action.action) === "none") return `${action.action} gets no grant: each request needs its own approval`
  const problem = slackFact(intent, "problem")
  return slackGrantIssue(problem === undefined ? action : { ...action, conversationInfo: { id: action.targets.conversation ?? "", audience: "unknown", problem } })
}

export const slackApprovalContext = (policy: SlackPolicy, intent: SlackIntent, offer: GrantOffer | null): ReadonlyArray<ContextLine> => {
  const asked = intent.actions.filter((action) => action.mode === "ask")
  const has = (test: (targets: (typeof asked)[number]["targets"]) => boolean) => asked.some(({ targets }) => test(targets))
  const method = asked[0]?.targets.method ?? ""
  const line = (when: boolean, label: string, text: string, tone: ContextLine["tone"] = "warning") => (when ? [contextLine(label, text, tone)] : [])
  const sendsAt = slackFact(intent, "sends_at")
  const shownAs = slackFact(intent, "text:shown_as")
  const reason = offer === null ? slackNoGrantReason(policy, intent) : undefined
  const unread = has((t) => t.audience === "unknown")
  const problem = slackFact(intent, "problem")
  const scopeHint = problem !== undefined && problem.includes("lacks the scope") ? " Add it to the app at api.slack.com/apps." : ""
  // One line when the unread audience is also why there is no grant.
  const unreadReason = unread && reason?.startsWith("scro could not read who sees this") === true ? reason : undefined
  const unreadText =
    unreadReason !== undefined
      ? `${unreadReason}.`
      : problem !== undefined
        ? `${slackAudienceWords.unknown}: ${problem}.${scopeHint}`
        : `${slackAudienceWords.unknown}.`
  return [
    ...line(has((t) => t.audience === "external"), "Outside your company", `${slackAudienceWords.external}.`),
    ...line(has((t) => t.audience === "everyone"), "Everyone", "Everyone in the workspace sees it."),
    ...line(unread, "Not read", unreadText),
    ...line(has((t) => t.broadcast === true), "Notifies a group", "Notifies everyone in the channel or in a user group."),
    ...line(has((t) => t.replyBroadcast === true), "In the channel", "Also shows this thread reply in the channel."),
    ...line(sendsAt !== undefined, "Later", `Sends at ${sendsAt ?? ""}.`),
    ...line(shownAs !== undefined, "Shown as", `Shown as ${JSON.stringify(shownAs ?? "")}, not as the app.`),
    ...line(has((t) => t.token === "user"), "Your account", "Slack shows it as done by the person the token belongs to.", "info"),
    ...line(method === "files.completeUploadExternal", "File", "scro did not see the file's contents, which went straight to Slack.", "info"),
    ...line(method === "chat.startStream", "Live message", "This covers the first text only. Allow it for a while to let the rest through.", "info"),
    ...unshownContext(intent.facts),
    ...line(reason !== undefined && unreadReason === undefined, "No grant", `${reason ?? ""}.`, "info"),
  ].slice(0, renderBounds.context)
}

// ---------------------------------------------------------------- from now on

export type SlackStopAskingReach = "conversation" | "conversationBroadcast" | "anyPublic" | "workspace"
export type SlackStopAskingDraft = RuleDraft<SlackPolicy, SlackRule, SlackStopAskingReach>

const isPolicy = Schema.is(SlackPolicy)

/**
 * The rules "From now on" offers: this conversation while its audience stays
 * the same, or any public channel. A rule for messages leaves broadcasts out
 * unless the message is one. A call that names no conversation gets one only
 * where a rule can name its method. None where scro could not read who sees
 * it, or the file.
 */
export const slackStopAskingDrafts = (policy: SlackPolicy, intent: SlackIntent, machine?: "thisMachine" | "everyMachine"): ReadonlyArray<SlackStopAskingDraft> => {
  const action = slackAskedAction(intent)
  if (action === undefined || slackGrantIssue(action) !== undefined) return []
  const { workspace, conversation, audience, broadcast } = action.targets
  if (workspace === undefined || audience === "unknown" || slackFact(intent, "problem") !== undefined) return []
  if (conversation === undefined && action.operation === undefined && action.action !== "message.search") return []
  const pattern = action.operation === undefined ? action.action : `${action.action}:${action.operation}`
  const facts = { ...(audience === undefined ? {} : { audience }), ...(broadcast === undefined ? {} : { broadcast }) }
  const when = Object.keys(facts).length === 0 ? {} : { when: facts }
  const candidates: ReadonlyArray<RuleDraftCandidate<SlackRule, SlackStopAskingReach>> =
    conversation === undefined
      ? [{ reach: "workspace", rule: { action: pattern, workspace, mode: "allow" }, anyOf: [] }]
      : [
          { reach: broadcast === true ? "conversationBroadcast" : "conversation", rule: { action: pattern, workspace, conversation, ...when, mode: "allow" }, anyOf: [] },
          ...(audience === "public" && broadcast !== true && (broadcast === false || action.action === "message.read")
            ? [{ reach: "anyPublic" as const, rule: { action: pattern, workspace, ...when, mode: "allow" as const }, anyOf: [] }]
            : []),
        ]
  return ruleDraftsWith(slackPolicyRules, { policy, agentId: intent.agentId, action, candidates, isPolicy, machine })
}

const storedDecision = (policy: SlackPolicy, intent: SlackIntent) => evaluateSlack(policy, { agentId: intent.agentId, actions: slackIntentActions(intent) })

const covers = (policy: SlackPolicy, intent: SlackIntent, grants: ReadonlyArray<SlackGrant>, now: number): boolean =>
  coveringSlackGrants(policy, storedDecision(policy, intent), grants, { agentId: intent.agentId, instanceId: "instanceId" in intent ? intent.instanceId : undefined, now }) !== undefined

export const slackLetsThrough = (policy: SlackPolicy, intent: SlackIntent, grants: ReadonlyArray<SlackGrant>, now: number): boolean =>
  letsThroughWith(storedDecision(policy, intent).mode, () => covers(policy, intent, grants, now))

export const slackPolicyEnds = (policy: SlackPolicy, intent: SlackIntent, grant: SlackGrant | null, now: number): "policy" | "forbidden" | null =>
  policyEndsWith(storedDecision(policy, intent).mode, grant === null ? null : () => covers(policy, intent, [grant], now))
