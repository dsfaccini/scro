/** The Polar gate's presentation, grant offer and "From now on" drafts. */
import { Result, Schema } from "effect"
import type { GatePresenter, GrantPresentation } from "../gate-module"
import { agentIdLabel, grantOfferGroup } from "../grant"
import { canonicalJson } from "../intent"
import { revealInvisible } from "../intent-schema"
import { boundText, type ContextLine, contextLine, type GrantOffer, offerWithChoiceCaps, renderBounds, type ViewItem, type ViewSection } from "../render-model"
import { polarAmount } from "../route/polar"
import { letsThroughWith, policyEndsWith, type RuleDraft, type RuleDraftCandidate, ruleDraftsWith } from "../stop-asking"
import { unshownContext } from "../unshown"
import { type PolarScopeKey } from "./actions"
import { coveringPolarGrants, movesMoney, type PolarGrant, polarGrantIssue, type PolarGrantScope, polarGrantScopeOf, polarGrantWidthsFor } from "./grant"
import type { PolarGateTypes } from "./index"
import { polarAskedAction, polarFact, type PolarIntent, polarIntentActions, polarIntentNames, polarIntentTitle } from "./intent"
import { evaluatePolar, polarActionReach, polarGrantCapFor, PolarPolicy, polarPolicyChangePresentation, polarPolicyRules, type PolarRule } from "./policy"

// ---------------------------------------------------------------- approval

const hidden: ReadonlySet<string> = new Set(["polar:title", "polar:summary"])

const approvalSections = (intent: PolarIntent): ReadonlyArray<ViewSection> => {
  const items = intent.facts.flatMap((f, i) =>
    hidden.has(f.key)
      ? []
      : [{ detail: f.key.startsWith("polar:detail:"), item: { label: f.label, ref: `/facts/${i}/value`, style: f.key.startsWith("polar:text:") ? "agent" : f.code ? "code" : "plain" } satisfies ViewItem }],
  )
  const url: ViewItem = "sentUrl" in intent.request ? { label: "URL as sent", ref: "/request/sentUrl", style: "code" } : { label: "URL", ref: "/request/url", style: "code" }
  const details: ReadonlyArray<ViewItem> = [
    ...items.filter((x) => x.detail).map((x) => x.item),
    { label: agentIdLabel(intent), ref: "/agentId", style: "code" },
    { label: "Credential", ref: "/credential/id", style: "code" },
    { label: "Method", ref: "/request/method", style: "code" },
    url,
  ]
  const hero = items.filter((x) => !x.detail).map((x) => x.item)
  const title = boundText(polarIntentTitle(intent), renderBounds.title)
  return hero.length === 0 ? [{ title, items: details }] : [{ title, items: hero }, { title: "Request", items: details }]
}

// ---------------------------------------------------------------- grants

type Names = ReturnType<typeof polarIntentNames>

/** `at most 125.00 USD in total`: what a grant for refunds or charges can move. */
export const polarGrantTotal = (scope: PolarGrantScope): string | undefined =>
  scope.maxAmount === undefined || scope.currency === undefined ? undefined : `at most ${polarAmount(scope.maxAmount * scope.limit.uses, scope.currency)} in total`

const subscriptionDoes: Partial<Record<PolarGrantScope["action"], string>> = {
  "subscription.change": "make this same change to subscriptions",
  "subscription.cancel": "make this same change to subscriptions",
  "subscription.pause": "make this same change to subscriptions",
}

/** What a grant lets its agent do, and on what, after "may". `names` are the targets as the person knows them. */
export const polarGrantParts = (scope: PolarGrantScope, names: Names = {}): { readonly does: string; readonly on: string | undefined } => {
  const each = scope.maxAmount === undefined || scope.currency === undefined ? "" : ` up to ${polarAmount(scope.maxAmount, scope.currency)} each`
  const does =
    scope.action === "refund.create" ? `refund${each}` : scope.action === "order.charge" ? `charge${each}` : (subscriptionDoes[scope.action] ?? polarActionReach[scope.action])
  switch (scope.width) {
    case "customer":
      return { does, on: names.customer ?? `customer ${scope.customer ?? ""}` }
    case "anyCustomer":
      return { does, on: "any customer" }
    case "product":
      return { does, on: names.product ?? `product ${scope.product ?? ""}` }
    case "benefit":
      return { does, on: names.benefit ?? `benefit ${scope.benefit ?? ""}` }
    case "item":
      return { does: "change or delete", on: `the item ${scope.item ?? ""}` }
    case "action":
      return { does, on: undefined }
  }
}

export const polarGrantReach = (scope: PolarGrantScope, names: Names = {}): string => {
  const { does, on } = polarGrantParts(scope, names)
  const total = polarGrantTotal(scope)
  const prep = scope.action === "refund.create" ? "to" : scope.action === "order.charge" ? "from" : scope.width === "item" ? "" : scope.width === "product" ? "on" : "for"
  return revealInvisible(`${does}${on === undefined ? "" : `${prep === "" ? "" : ` ${prep}`} ${on}`}${total === undefined ? "" : `, ${total}`}`)
}

const item = (label: string, ref: string, style: ViewItem["style"] = "code"): ViewItem => ({ label, ref, style })

const grantView = (intent: object, scope: PolarGrantScope, names: Names): GrantPresentation => {
  const reach = polarGrantReach(scope, names)
  return {
    label: boundText(`${reach.charAt(0).toUpperCase()}${reach.slice(1)}`, renderBounds.label),
    tone: movesMoney(scope.action) ? "danger" : "warning",
    items: [
      item("Action", "/action"),
      ...(scope.maxAmount === undefined ? [] : [item("At most each, in the smallest unit", "/maxAmount", "plain")]),
      ...(scope.currency === undefined ? [] : [item("Currency", "/currency", "plain")]),
      ...(scope.customer === undefined ? [] : [item("Customer ID", "/customer")]),
      ...(scope.product === undefined ? [] : [item("Product ID", "/product")]),
      ...(scope.benefit === undefined ? [] : [item("Benefit ID", "/benefit")]),
      ...(scope.item === undefined ? [] : [item("Item ID", "/item")]),
      ...(scope.change === undefined ? [] : [item("Only this change", "/change")]),
      ...(scope.revokeBenefits === undefined ? [] : [item("Revoke benefits", "/revokeBenefits", "plain")]),
      ...(scope.paymentMethodId === undefined ? [] : [item("Payment method ID", "/paymentMethodId")]),
      item("Credential", "/credential"),
      item(agentIdLabel(intent), "/agentId"),
      item("Width", "/width"),
      item("Minutes", "/limit/minutes", "plain"),
      item("Uses", "/limit/uses", "plain"),
    ],
  }
}

export const polarPresenter: GatePresenter<PolarGateTypes> = {
  approval: approvalSections,
  grant: (intent, _width, scope) => grantView(intent, scope, polarIntentNames(intent)),
  policyChange: polarPolicyChangePresentation,
  changes: {},
}

export const polarGrantOffer = (policy: PolarPolicy, intent: PolarIntent): GrantOffer | null => {
  const action = polarAskedAction(intent)
  if (action === undefined) return null
  const limit = polarGrantCapFor(policy, action.action)
  if (limit === "none") return null
  const names = polarIntentNames(intent)
  const choices = polarGrantWidthsFor(action).flatMap((width) => {
    const scope = polarGrantScopeOf({ agentId: intent.agentId, action, width, limit })
    if (scope === undefined) return []
    const { limit: _limit, ...withoutLimit } = scope
    const text = canonicalJson(withoutLimit)
    if (Result.isFailure(text)) return []
    const shown = grantView(intent, scope, names)
    return [{ choice: { width, label: shown.label, tone: shown.tone, scope: text.success, view: shown.items }, cap: limit }]
  })
  return offerWithChoiceCaps({ action: action.action, choices, group: grantOfferGroup("instanceId" in intent ? intent.instanceId : undefined) })
}

export const polarNoGrantReason = (policy: PolarPolicy, intent: PolarIntent): string | undefined => {
  const asked = intent.actions.filter((a) => a.mode === "ask")
  if (asked.length > 1) return `the request needs approval for ${asked.length} actions, and a grant covers one`
  const action = polarAskedAction(intent)
  if (action === undefined) return undefined
  if (polarGrantCapFor(policy, action.action) === "none") return `${action.action} gets no grant: each request needs its own approval`
  return polarGrantIssue(action) ?? (polarGrantWidthsFor(action).length === 0 ? "scro cannot tell which later requests are like this one" : undefined)
}

/** What a tap does that the person may not expect, one line each. */
const warnings: Partial<Record<PolarGateTypes["classified"]["action"], readonly [label: string, text: string]>> = {
  "refund.create": ["Tax", "Polar also refunds the matching tax."],
  "order.charge": ["Charges now", "Polar charges the customer's saved payment method."],
  "dispute.accept": ["For good", "Polar gives the money back, and it cannot be undone."],
  "subscription.revoke": ["Ends now", "The customer loses access at once."],
  "customer.delete": ["For good", "Every active subscription ends, and it cannot be undone."],
}

export const polarApprovalContext = (policy: PolarPolicy, intent: PolarIntent, offer: GrantOffer | null): ReadonlyArray<ContextLine> => {
  const asked = intent.actions.filter((action) => action.mode === "ask")
  const reason = offer === null ? polarNoGrantReason(policy, intent) : undefined
  const charges = polarFact(intent, "proration")
  return [
    ...asked.flatMap(({ action, targets }) => {
      const warning = targets.resumes === true ? (["Charges now", "Resuming charges the customer."] as const) : warnings[action]
      return warning === undefined ? [] : [contextLine(warning[0], warning[1], "warning")]
    }),
    ...(charges?.includes("cannot read the amount") === true ? [contextLine("Amount unknown", "It can charge the customer now. scro cannot read how much.", "warning")] : []),
    ...unshownContext(intent.facts),
    ...(reason === undefined ? [] : [contextLine("No grant", `${reason.startsWith("scro ") ? reason : `${reason.charAt(0).toUpperCase()}${reason.slice(1)}`}.`, "info")]),
  ].slice(0, renderBounds.context)
}

// ---------------------------------------------------------------- from now on

export type PolarStopAskingReach = PolarScopeKey | "action"
export type PolarStopAskingDraft = RuleDraft<PolarPolicy, PolarRule, PolarStopAskingReach>

const isPolicy = Schema.is(PolarPolicy)

/**
 * The rules "From now on" offers: the action on this customer, product or
 * benefit, or every request of an action that moves no money. None for a
 * refund, a charge or a subscription change, which can move any amount: a
 * rule for those needs a policy change of its own.
 */
export const polarStopAskingDrafts = (policy: PolarPolicy, intent: PolarIntent, machine?: "thisMachine" | "everyMachine"): ReadonlyArray<PolarStopAskingDraft> => {
  const action = polarAskedAction(intent)
  if (action === undefined || polarGrantIssue(action) !== undefined || movesMoney(action.action) || action.action === "subscription.change") return []
  const candidates = polarGrantWidthsFor(action).flatMap((width): ReadonlyArray<RuleDraftCandidate<PolarRule, PolarStopAskingReach>> => {
    if (width === "action") return [{ reach: "action", rule: { action: action.action, mode: "allow" }, anyOf: [] }]
    const key = width === "item" ? (action.targets.product === undefined ? "benefit" : "product") : width
    if (key === "anyCustomer") return []
    const id = action.targets[key]
    return id === undefined ? [] : [{ reach: key, rule: { action: action.action, [key]: id, mode: "allow" }, anyOf: [] }]
  })
  return ruleDraftsWith(polarPolicyRules, { policy, agentId: intent.agentId, action, candidates, isPolicy, machine })
}

const storedDecision = (policy: PolarPolicy, intent: PolarIntent) => evaluatePolar(policy, { agentId: intent.agentId, actions: polarIntentActions(intent) })

const covers = (policy: PolarPolicy, intent: PolarIntent, grants: ReadonlyArray<PolarGrant>, now: number): boolean =>
  coveringPolarGrants(policy, storedDecision(policy, intent), grants, { agentId: intent.agentId, instanceId: "instanceId" in intent ? intent.instanceId : undefined, now }) !== undefined

export const polarLetsThrough = (policy: PolarPolicy, intent: PolarIntent, grants: ReadonlyArray<PolarGrant>, now: number): boolean =>
  letsThroughWith(storedDecision(policy, intent).mode, () => covers(policy, intent, grants, now))

export const polarPolicyEnds = (policy: PolarPolicy, intent: PolarIntent, grant: PolarGrant | null, now: number): "policy" | "forbidden" | null =>
  policyEndsWith(storedDecision(policy, intent).mode, grant === null ? null : () => covers(policy, intent, [grant], now))
