/** What the generic gate offers and shows of a grant, and what one does to a stored approval. */
import { Result } from "effect"
import type { GrantPresentation } from "../gate-module"
import { agentIdLabel, grantOfferGroup } from "../grant"
import { canonicalJson } from "../intent"
import { revealInvisible } from "../intent-schema"
import { evaluateWith } from "../policy"
import { boundText, type GrantOffer, offerWithChoiceCaps, renderBounds, type ViewItem } from "../render-model"
import { letsThroughWith, policyEndsWith } from "../stop-asking"
import { type RouteClassifiedAction, type RouteDecision, type RoutePolicy, routePolicyRules } from "./action"
import { coveringRouteGrants, type RouteGrant, routeGrantCap, routeGrantIssue, type RouteGrantScope, routeGrantScopeOf, type RouteGrantWidth, routeGrantWidths } from "./grant"
import type { RouteIntent } from "./index"

/** The intent's one asked action as the classifier gave it; `undefined` for several or none. */
export const routeAskedAction = (intent: RouteIntent): RouteClassifiedAction | undefined => {
  const asked = intent.actions.filter((a) => a.mode === "ask")
  const [first] = asked
  return first === undefined || asked.length > 1 ? undefined : { action: first.action, targets: first.targets, unresolved: [] }
}

/** The body HMAC the intent signed; an intent from before C86 has none. */
export const routeIntentBodyHmac = (intent: RouteIntent): string | undefined => ("bodyHmac" in intent.request ? intent.request.bodyHmac : undefined)

const instanceOf = (intent: RouteIntent): string | undefined => ("instanceId" in intent ? intent.instanceId : undefined)

/** `api.example.com/v2/instances/*?force=true`: where a grant's requests go. */
export const routeGrantPlace = (scope: Pick<RouteGrantScope, "host" | "path" | "query">): string =>
  revealInvisible(`${scope.host}${scope.path}${scope.query === undefined ? "" : `?${scope.query}`}`)

/** What a grant lets its agent do, after "may": `send DELETE api.example.com/v2/instances/*`. */
export const routeGrantReach = (scope: RouteGrantScope): string =>
  `send ${scope.method} ${routeGrantPlace(scope)}${scope.bodyHmac === undefined ? "" : " with this same body"}`

const item = (label: string, ref: string, style: ViewItem["style"] = "code"): ViewItem => ({ label, ref, style })

export const routeGrantView = (intent: object, scope: RouteGrantScope): GrantPresentation => {
  const reach = routeGrantReach(scope)
  return {
    label: boundText(`${reach.charAt(0).toUpperCase()}${reach.slice(1)}`, renderBounds.label),
    tone: "warning",
    items: [
      item("Method", "/method"),
      item("Host", "/host"),
      item(scope.width === "exact" ? "Path" : "Any path matching", "/path"),
      ...(scope.query === undefined ? [] : [item("Same query", "/query")]),
      ...(scope.headers === undefined ? [] : [item("Same headers", "/headers")]),
      ...(scope.bodyHmac === undefined ? [] : [item("Same body, by its HMAC", "/bodyHmac")]),
      item("Credential", "/credential"),
      item("Ask rule", "/rule"),
      item(agentIdLabel(intent), "/agentId"),
      item("Action", "/action"),
      item("Width", "/width"),
      item("Minutes", "/limit/minutes", "plain"),
      item("Uses", "/limit/uses", "plain"),
    ],
  }
}

/** The grant `width` offers for the intent, at the cap in force; `undefined` when it offers none. */
export const routeOfferedScope = (policy: RoutePolicy, intent: RouteIntent, width: RouteGrantWidth): RouteGrantScope | undefined => {
  const action = routeAskedAction(intent)
  const cap = routeGrantCap(policy)
  if (action === undefined || cap === "none") return undefined
  const bodyHmac = routeIntentBodyHmac(intent)
  const scope = routeGrantScopeOf({ agentId: intent.agentId, action, bodyHmac, width, limit: cap })
  if (scope === undefined) return undefined
  const group = grantOfferGroup(instanceOf(intent))
  if (group !== undefined && routeGrantScopeOf({ agentId: intent.agentId, groupId: group.id, action, bodyHmac, width, limit: cap }) === undefined) {
    return undefined
  }
  return scope
}

export const routeGrantOffer = (policy: RoutePolicy, intent: RouteIntent): GrantOffer | null => {
  const choices = routeGrantWidths.flatMap((width) => {
    const scope = routeOfferedScope(policy, intent, width)
    if (scope === undefined) return []
    const { limit: cap, ...withoutLimit } = scope
    const text = canonicalJson(withoutLimit)
    if (Result.isFailure(text)) return []
    const shown = routeGrantView(intent, scope)
    return [{ choice: { width, label: shown.label, tone: shown.tone, scope: text.success, view: shown.items }, cap }]
  })
  return offerWithChoiceCaps({ action: "route.call", choices, group: grantOfferGroup(instanceOf(intent)) })
}

export const routeNoGrantReason = (policy: RoutePolicy, intent: RouteIntent): string | undefined => {
  const action = routeAskedAction(intent)
  if (action === undefined) return undefined
  return routeGrantIssue(action.targets) ?? (routeGrantOffer(policy, intent) === null ? "This request is too long for a grant" : undefined)
}

const storedDecision = (policy: RoutePolicy, intent: RouteIntent): RouteDecision =>
  evaluateWith(routePolicyRules, policy, { agentId: intent.agentId, actions: intent.actions.map((a) => ({ action: a.action, targets: a.targets, unresolved: [] })) })

const covers = (policy: RoutePolicy, intent: RouteIntent, grants: ReadonlyArray<RouteGrant>, now: number): boolean =>
  coveringRouteGrants(policy, storedDecision(policy, intent), grants, {
    agentId: intent.agentId,
    instanceId: instanceOf(intent),
    now,
    bodyHmac: routeIntentBodyHmac(intent),
  }) !== undefined

export const routeLetsThrough = (policy: RoutePolicy, intent: RouteIntent, grants: ReadonlyArray<RouteGrant>, now: number): boolean =>
  letsThroughWith(storedDecision(policy, intent).mode, () => covers(policy, intent, grants, now))

export const routePolicyEnds = (policy: RoutePolicy, intent: RouteIntent, grant: RouteGrant | null, now: number): "policy" | "forbidden" | null =>
  policyEndsWith(storedDecision(policy, intent).mode, grant === null ? null : () => covers(policy, intent, [grant], now))
