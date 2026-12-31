/** The generic `"route"` gate's one action, what a request's grant turns on, and its policy type. */
import { Schema } from "effect"
import { GrantCap } from "../grant"
import { Mode } from "../mode"
import { type ActionMeta, type DecisionOf, grantCapsIssue, noMatch, type PolicyRules } from "../policy"

export const routeTargetKeys = ["host", "method", "path", "resource", "credential", "rule", "kind", "query", "headers", "body"] as const
export type RouteTargetKey = (typeof routeTargetKeys)[number]

export const RouteActionName = Schema.Literal("route.call")
export type RouteActionName = typeof RouteActionName.Type

export const RouteTargets = Schema.Struct({
  /** Lower case, with its port unless that is 443. */
  host: Schema.optionalKey(Schema.String),
  method: Schema.optionalKey(Schema.String),
  /** The path in `plainPath`'s one spelling. */
  path: Schema.optionalKey(Schema.String),
  resource: Schema.optionalKey(Schema.String),
  /** The one candidate credential. */
  credential: Schema.optionalKey(Schema.String),
  /** The ask rule the proxy process matched, `METHODS host/path`. */
  rule: Schema.optionalKey(Schema.String),
  /** `generic`, or the known route whose target the gate reads for each request. */
  kind: Schema.optionalKey(Schema.String),
  /** The raw query as sent; absent without one. */
  query: Schema.optionalKey(Schema.String),
  /** The headers that may change what the request does (`pinnedHeaders`); absent without any. */
  headers: Schema.optionalKey(Schema.String),
  /** Whether the request has a body. */
  body: Schema.optionalKey(Schema.Boolean),
})
export type RouteTargets = typeof RouteTargets.Type

export const RouteClassifiedAction = Schema.Struct({
  action: RouteActionName,
  targets: RouteTargets,
  unresolved: Schema.Array(Schema.Literals(routeTargetKeys)),
})
export type RouteClassifiedAction = typeof RouteClassifiedAction.Type
export type RouteDecision = DecisionOf<RouteClassifiedAction, RouteTargetKey>

export const routeActionMeta: ActionMeta<RouteTargetKey> = {
  description: "Call an ask-ruled route on a service without a gate",
  defaultMode: "ask",
  grantCap: { minutes: 60, uses: 10 },
  capReason: "scro does not know what this service's routes do, so a grant lasts up to 1 h and 10 uses.",
  fixedCap: true,
  locked: false,
  conditions: [],
}

export const RouteRule = Schema.Struct({
  mode: Mode,
  action: RouteActionName,
})
export type RouteRule = typeof RouteRule.Type

export const RoutePolicy = Schema.Struct({
  rules: Schema.Array(RouteRule),
  grantCaps: Schema.Array(Schema.Struct({ action: RouteActionName, cap: GrantCap })),
}).check(Schema.makeFilter((policy) => grantCapsIssue(() => routeActionMeta, policy.grantCaps)))
export type RoutePolicy = typeof RoutePolicy.Type

export const routePolicyRules: PolicyRules<RouteClassifiedAction, RouteRule, RoutePolicy, RouteTargetKey> = {
  actionNames: ["route.call"],
  meta: () => routeActionMeta,
  otherAction: "route.call",
  scopeRank: () => 0,
  conditionRanks: () => [],
  matchRule: () => noMatch,
}
