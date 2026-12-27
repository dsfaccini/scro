/**
 * The approval options of the gate `railway` beyond a grant
 * (`docs/design/railway.md` §8.3, `docs/design/gate-parity.md` G2, G3):
 * "from now on", a rule on this service in this environment, then on this
 * environment, then on this project; and what settles a waiting approval or
 * ends a yes.
 *
 * A rule names ids, never names: an agent can rename an environment or a
 * service. A reach is offered only where the request names each id it
 * keeps: a service the request creates, every environment (`*`) or a target
 * scro could not read gives no draft at the reaches that would name it, so
 * no rule ever reaches further than the person sees.
 */
import { Schema } from "effect"
import { revealInvisible } from "../intent-schema"
import {
  letsThroughWith,
  policyEndsWith,
  type RuleDraft,
  type RuleDraftCandidate,
  ruleDraftsWith,
  type StopAskingMachineReach,
} from "../stop-asking"
import { teardownEnds } from "../teardown"
import { coveringRailwayGrants, type RailwayGrant, railwayTeardownMode } from "./grant"
import { type RailwayIntent, railwayIntentActions } from "./intent"
import { evaluateRailway, railwayGrantCapFor, railwayOtherAction, RailwayPolicy, railwayPolicyRules, type RailwayRule, ruleFacts } from "./policy"
import { railwayAskedAction } from "./present"

/** Where a Railway "from now on" rule reaches: the request's service in its environment, its environment, or its project. */
export type RailwayStopAskingReach = "service" | "environment" | "project"

export type RailwayStopAskingDraft = RuleDraft<RailwayPolicy, RailwayRule, RailwayStopAskingReach>

const isPolicy = Schema.is(RailwayPolicy)

/** An id a rule can name exactly. */
const id = (value: string | undefined): string | undefined => (value !== undefined && value !== "" && value !== "*" && !value.includes("*") ? value : undefined)

/** The "from now on" drafts for the intent's one asked action, narrowest first. */
export const railwayStopAskingDrafts = (
  policy: RailwayPolicy,
  intent: RailwayIntent,
  machine?: StopAskingMachineReach,
): ReadonlyArray<RailwayStopAskingDraft> => {
  const action = railwayAskedAction(intent)
  if (action === undefined) return []
  const facts = ruleFacts(action)
  const project = id(facts.project)
  if (project === undefined) return []
  const environment = id(facts.environment)
  const service = action.newService === true ? undefined : id(facts.service)
  const pattern = action.action === railwayOtherAction ? `${railwayOtherAction}:${action.operation ?? ""}` : action.action
  const draft = (reach: RailwayStopAskingReach, scope: Omit<RailwayRule, "action" | "mode">): RuleDraftCandidate<RailwayRule, RailwayStopAskingReach> => ({
    reach,
    rule: { action: pattern, ...scope, mode: "allow" },
    anyOf: [],
  })
  const candidates = [
    ...(environment === undefined || service === undefined ? [] : [draft("service", { project, environment, service })]),
    ...(environment === undefined ? [] : [draft("environment", { project, environment })]),
    draft("project", { project }),
  ]
  return ruleDraftsWith(railwayPolicyRules, { policy, agentId: intent.agentId, action, candidates, isPolicy, machine })
}

const namedOrId = (idValue: string, name: string | undefined): string =>
  name === undefined ? idValue : JSON.stringify(revealInvisible(name))

/** What a draft's rule lets every agent do, after "may": `do service.deploy on service 0b1c… in environment 0b1c… of project 0b1c…`, or with quoted human names when `named` is supplied. */
export const railwayRuleReach = (
  rule: RailwayRule,
  named?: { readonly project?: string; readonly environment?: string; readonly service?: string },
): string => {
  const where = [
    ...(rule.service === undefined ? [] : [`on service ${namedOrId(rule.service, named?.service)}`]),
    ...(rule.environment === undefined ? [] : [`in environment ${namedOrId(rule.environment, named?.environment)}`]),
    ...(rule.project === undefined
      ? []
      : [`${rule.environment === undefined && rule.service === undefined ? "in" : "of"} project ${namedOrId(rule.project, named?.project)}`]),
  ]
  return revealInvisible(`do ${rule.action}${where.length === 0 ? " anywhere" : ` ${where.join(" ")}`}`)
}

const storedDecision = (policy: RailwayPolicy, intent: RailwayIntent) => evaluateRailway(policy, { agentId: intent.agentId, actions: railwayIntentActions(intent) })

/** Whether `policy` with `grants` lets the stored request through without asking: what settles its approval (C191). */
export const railwayLetsThrough = (policy: RailwayPolicy, intent: RailwayIntent, grants: ReadonlyArray<RailwayGrant>, now: number): boolean => {
  const decision = storedDecision(policy, intent)
  return letsThroughWith(decision.mode, () => coveringRailwayGrants(policy, decision, grants, { agentId: intent.agentId, instanceId: intent.instanceId, now }) !== undefined)
}

/** What `policy` does to a yes made for the stored request (C246): `grant` is `null` for an approved request. */
export const railwayPolicyEnds = (policy: RailwayPolicy, intent: RailwayIntent, grant: RailwayGrant | null, now: number): "policy" | "forbidden" | null => {
  const decision = storedDecision(policy, intent)
  if (grant !== null && grant.scope.deletes !== undefined) {
    const [create] = railwayIntentActions(intent)
    const deleteMode = create === undefined ? "deny" : railwayTeardownMode(policy, intent.agentId, create)
    return teardownEnds(decision.mode, deleteMode, grant.scope.limit, railwayGrantCapFor(policy, grant.scope.deletes))
  }
  return policyEndsWith(decision.mode, grant === null ? null : () => coveringRailwayGrants(policy, decision, [grant], { agentId: intent.agentId, instanceId: intent.instanceId, now }) !== undefined)
}
