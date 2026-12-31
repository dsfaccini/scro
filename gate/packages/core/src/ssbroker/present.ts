/** The broker gate's presentation, grant offer and stop-asking drafts. */
import { Result, Schema } from "effect"
import { utf8 } from "../digest"
import type { GatePresenter } from "../gate-module"
import { agentIdLabel, grantOfferGroup } from "../grant"
import { canonicalJson } from "../intent"
import { boundText, type ContextLine, contextLine, type GrantOffer, offerWithChoiceCaps, renderBounds, type ViewItem } from "../render-model"
import { letsThroughWith, policyEndsWith, type RuleDraft, ruleDraftsWith } from "../stop-asking"
import { unshownContext } from "../unshown"
import { coveringSsbrokerGrants, type SsbrokerGrant, ssbrokerGrantIssue, type SsbrokerGrantScope, ssbrokerGrantScopeOf, ssbrokerGrantTooLargeMessage } from "./grant"
import type { SsbrokerGateTypes } from "./index"
import { isSsbrokerFinding, ssbrokerAskedAction, ssbrokerFactValue, type SsbrokerIntent, ssbrokerIntentActions, ssbrokerRequestFactKeys, ssbrokerTimeText } from "./intent"
import { evaluateSsbroker, ssbrokerGrantCapFor, SsbrokerPolicy, ssbrokerPolicyChangePresentation, ssbrokerPolicyRules, type SsbrokerRule } from "./policy"

const grantView = (intent: object, scope: SsbrokerGrantScope): { readonly label: string; readonly tone: "warning"; readonly items: ReadonlyArray<ViewItem> } => {
  const enroll = scope.action === "broker.machine.enroll"
  return {
    label: boundText(
      enroll ? `Enroll ${scope.host} as ephemeral again, with any keys, until ${ssbrokerTimeText(scope.expiresAtMs)}` : `Revoke ${scope.host} again`,
      renderBounds.label,
    ),
    tone: "warning",
    items: [
      { label: "Action", ref: "/action", style: "code" },
      { label: "Broker machine", ref: "/host", style: "code" },
      ...(enroll
        ? [
            { label: "Tier", ref: "/tier", style: "code" } satisfies ViewItem,
            ...(typeof scope.projects === "string"
              ? [{ label: "Projects", ref: "/projects", style: "plain" } satisfies ViewItem]
              : scope.projects.map((_, i): ViewItem => ({ label: "Project", ref: `/projects/${i}`, style: "code" }))),
            { label: "Latest expiry", ref: "/expiresAtMs", style: "time" } satisfies ViewItem,
          ]
        : []),
      { label: "Broker", ref: "/broker", style: "code" },
      { label: agentIdLabel(intent), ref: "/agentId", style: "code" },
      { label: "Width", ref: "/width", style: "code" },
      { label: "Minutes", ref: "/limit/minutes", style: "plain" },
      { label: "Uses", ref: "/limit/uses", style: "plain" },
    ],
  }
}

export const ssbrokerPresenter: GatePresenter<SsbrokerGateTypes> = {
  approval: (intent) => {
    const factItems = (keep: (key: string) => boolean): ReadonlyArray<ViewItem> =>
      intent.facts.flatMap((f, i): ReadonlyArray<ViewItem> => (keep(f.key) ? [{ label: f.label, ref: `/facts/${i}/value`, style: f.code ? "code" : "plain" }] : []))
    const items = factItems((key) => key !== "ssbroker:title" && key !== "ssbroker:summary" && !isSsbrokerFinding(key) && !ssbrokerRequestFactKeys.has(key))
    const findings = factItems(isSsbrokerFinding)
    // An address with a query sits in the first section, which the vault page shows before the tap.
    const sent = "sentUrl" in intent.request ? intent.request.sentUrl : undefined
    const url: ViewItem = sent === undefined ? { label: "URL", ref: "/request/url", style: "code" } : { label: "URL as sent", ref: "/request/sentUrl", style: "code" }
    const query = sent?.includes("?") === true
    return [
      { title: ssbrokerFactValue(intent, "title") ?? `${intent.request.method} ${intent.request.url}`, items: query ? [...items, url] : items },
      ...(findings.length === 0 ? [] : [{ title: "What scro found in the request", items: findings }]),
      {
        title: "Request",
        items: [
          { label: agentIdLabel(intent), ref: "/agentId", style: "code" },
          { label: "Credential", ref: "/credential/id", style: "code" },
          { label: "Method", ref: "/request/method", style: "code" },
          ...(query ? [] : [url]),
          ...factItems((key) => ssbrokerRequestFactKeys.has(key)),
        ],
      },
    ]
  },
  grant: (intent, _width, scope) => grantView(intent, scope),
  policyChange: ssbrokerPolicyChangePresentation,
  changes: {},
}

export const ssbrokerGrantOffer = (policy: SsbrokerPolicy, intent: SsbrokerIntent): GrantOffer | null => {
  const action = ssbrokerAskedAction(intent)
  if (action === undefined) return null
  const cap = ssbrokerGrantCapFor(policy, action.action)
  if (cap === "none") return null
  const scope = ssbrokerGrantScopeOf({ agentId: intent.agentId, action, limit: cap })
  if (scope === undefined) return null
  const { limit: _limit, ...withoutLimit } = scope
  const text = canonicalJson(withoutLimit)
  if (Result.isFailure(text) || utf8(text.success).length > renderBounds.grantScope) return null
  const shown = grantView(intent, scope)
  if (shown.items.length > renderBounds.choiceItems) return null
  return offerWithChoiceCaps({
    action: action.action,
    choices: [{ choice: { width: scope.width, label: shown.label, tone: shown.tone, scope: text.success, view: shown.items }, cap }],
    group: grantOfferGroup("instanceId" in intent ? intent.instanceId : undefined),
  })
}

export const ssbrokerNoGrantReason = (policy: SsbrokerPolicy, intent: SsbrokerIntent): string | undefined => {
  const action = ssbrokerAskedAction(intent)
  if (action === undefined) return undefined
  const cap = ssbrokerGrantCapFor(policy, action.action)
  if (cap === "none") return `${action.action} gets no grant: each request needs its own approval`
  const issue = ssbrokerGrantIssue(action)
  if (issue !== undefined) return issue
  return ssbrokerGrantScopeOf({ agentId: intent.agentId, action, limit: cap }) === undefined
    ? action.action === "broker.machine.enroll"
      ? ssbrokerGrantTooLargeMessage
      : `${action.action} cannot be granted`
    : undefined
}

/** The unsigned lines. A red finding repeats here word for word, which gives its signed row its color on the vault page. */
export const ssbrokerApprovalContext = (policy: SsbrokerPolicy, intent: SsbrokerIntent, offer: GrantOffer | null): ReadonlyArray<ContextLine> => {
  const reason = offer === null ? ssbrokerNoGrantReason(policy, intent) : undefined
  return [
    ...intent.facts.flatMap((f) => (isSsbrokerFinding(f.key) && f.key.endsWith(":danger") ? [contextLine(f.label, f.value, "danger")] : [])),
    ...unshownContext(intent.facts),
    ...(reason === undefined ? [] : [contextLine("No grant", reason, "info")]),
  ].slice(0, renderBounds.context)
}

// --- Stop asking -------------------------------------------------------------

export type SsbrokerStopAskingReach = "resource"
export type SsbrokerStopAskingDraft = RuleDraft<SsbrokerPolicy, SsbrokerRule, SsbrokerStopAskingReach>

const isPolicy = Schema.is(SsbrokerPolicy)

/** Offers "from now on" where a grant is offered: one machine on one broker, an enroll only as `ephemeral`. */
export const ssbrokerStopAskingDrafts = (
  policy: SsbrokerPolicy,
  intent: SsbrokerIntent,
  machine?: "thisMachine" | "everyMachine",
): ReadonlyArray<SsbrokerStopAskingDraft> => {
  const action = ssbrokerAskedAction(intent)
  if (action?.host === undefined || ssbrokerGrantIssue(action) !== undefined) return []
  const tier = action.enrollment?.tier
  const rule: SsbrokerRule = { action: action.action, broker: action.broker, host: action.host, ...(tier === undefined ? {} : { tier }), mode: "allow" }
  return ruleDraftsWith(ssbrokerPolicyRules, {
    policy,
    agentId: intent.agentId,
    action,
    candidates: [{ reach: "resource", rule, anyOf: [] }],
    isPolicy,
    machine,
  })
}

const storedDecision = (policy: SsbrokerPolicy, intent: SsbrokerIntent) =>
  evaluateSsbroker(policy, { agentId: intent.agentId, actions: ssbrokerIntentActions(intent) })

const covers = (policy: SsbrokerPolicy, intent: SsbrokerIntent, grants: ReadonlyArray<SsbrokerGrant>, now: number): boolean =>
  coveringSsbrokerGrants(policy, storedDecision(policy, intent), grants, {
    agentId: intent.agentId,
    instanceId: "instanceId" in intent ? intent.instanceId : undefined,
    now,
  }) !== undefined

export const ssbrokerLetsThrough = (policy: SsbrokerPolicy, intent: SsbrokerIntent, grants: ReadonlyArray<SsbrokerGrant>, now: number): boolean =>
  letsThroughWith(storedDecision(policy, intent).mode, () => covers(policy, intent, grants, now))

export const ssbrokerPolicyEnds = (
  policy: SsbrokerPolicy,
  intent: SsbrokerIntent,
  grant: SsbrokerGrant | null,
  now: number,
): "policy" | "forbidden" | null =>
  policyEndsWith(storedDecision(policy, intent).mode, grant === null ? null : () => covers(policy, intent, [grant], now))
