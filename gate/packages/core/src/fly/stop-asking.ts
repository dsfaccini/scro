/**
 * The approval options of the gate `fly` beyond a grant (approval-options
 * §7, `docs/design/gate-parity.md` G2, G3): "from now on", a rule on this
 * resource, on this app or on the whole org, and what settles a waiting
 * approval or ends a yes.
 *
 * The rule names the request's org, app and resource for the resource
 * reach, and its org and app for the app reach. A target scro could not
 * read stays out of the rule, so the rule reaches any. An org scro could not
 * read gets no draft: the rule would reach every org.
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
import { coveringFlyGrants, type FlyGrant, flyTeardownMode } from "./grant"
import { type FlyIntent, flyIntentActions } from "./intent"
import { evaluateFly, type FlyFactKey, flyGrantCapFor, flyOtherAction, FlyPolicy, flyPolicyRules, type FlyRule, ruleFacts } from "./policy"
import { flyAskedAction } from "./present"

/** Where a Fly "from now on" rule reaches: the request's resource, its app, or every app of its org. */
export type FlyStopAskingReach = "resource" | "app" | "org"

export type FlyStopAskingDraft = RuleDraft<FlyPolicy, FlyRule, FlyStopAskingReach>

const isPolicy = Schema.is(FlyPolicy)

/** The one value a rule can name exactly: none for several, or for a value a glob would read as a pattern. */
const one = (values: ReadonlyArray<string>): string | undefined => {
  const [only] = values
  return values.length === 1 && only !== undefined && !only.includes("*") ? only : undefined
}

/** The "from now on" drafts for the intent's one asked action, the resource first, then the app, then the org. */
export const flyStopAskingDrafts = (
  policy: FlyPolicy,
  intent: FlyIntent,
  machine?: StopAskingMachineReach,
): ReadonlyArray<FlyStopAskingDraft> => {
  const action = flyAskedAction(intent)
  if (action === undefined) return []
  const facts = ruleFacts(action)
  const doubt = (key: FlyFactKey) => facts.unknown.includes(key)
  const org = doubt("org") ? undefined : one(facts.org)
  if (org === undefined) return []
  const app = doubt("app") ? undefined : one(facts.app)
  const resource = doubt("resource") ? undefined : one(facts.resource)
  const pattern = action.action === flyOtherAction ? `${flyOtherAction}:${action.operation ?? ""}` : action.action
  // An image tag (`image/deployment-<ULID>`) is one-off per deploy, so drop the narrow resource reach;
  // a Machine id is replaced on deploy, so offer the app reach before the individual Machine.
  const keepResource = resource !== undefined && !resource.startsWith("image/")
  const resourceDraft: ReadonlyArray<RuleDraftCandidate<FlyRule, FlyStopAskingReach>> =
    !keepResource ? [] : [{ reach: "resource", rule: { action: pattern, org, ...(app === undefined ? {} : { app }), resource, mode: "allow" }, anyOf: doubt("app") ? ["app"] : [] }]
  const appDraft: ReadonlyArray<RuleDraftCandidate<FlyRule, FlyStopAskingReach>> = app === undefined ? [] : [{ reach: "app", rule: { action: pattern, org, app, mode: "allow" }, anyOf: [] }]
  const ordered = resource?.startsWith("machine/") === true ? [...appDraft, ...resourceDraft] : [...resourceDraft, ...appDraft]
  const candidates: ReadonlyArray<RuleDraftCandidate<FlyRule, FlyStopAskingReach>> = [
    ...ordered,
    { reach: "org", rule: { action: pattern, org, mode: "allow" }, anyOf: [] },
  ]
  return ruleDraftsWith(flyPolicyRules, { policy, agentId: intent.agentId, action, candidates, isPolicy, machine })
}

/** What a draft's rule lets every agent do, after "may": `do machine.write on app you-proxy in org personal`. */
export const flyRuleReach = (rule: FlyRule): string => {
  const org = rule.org ?? "*"
  const where =
    rule.resource !== undefined
      ? `${rule.resource}${rule.app === undefined ? "" : ` (${rule.app})`} in org ${org}`
      : rule.app !== undefined
        ? `app ${rule.app} in org ${org}`
        : `anything in org ${org}`
  return revealInvisible(`do ${rule.action} on ${where}`)
}

const storedDecision = (policy: FlyPolicy, intent: FlyIntent) =>
  evaluateFly(policy, { agentId: intent.agentId, actions: flyIntentActions(intent) })

/** Whether `policy` with `grants` lets the stored request through without asking: what settles its approval (C191). */
export const flyLetsThrough = (policy: FlyPolicy, intent: FlyIntent, grants: ReadonlyArray<FlyGrant>, now: number): boolean => {
  const decision = storedDecision(policy, intent)
  return letsThroughWith(decision.mode, () => coveringFlyGrants(policy, decision, grants, { agentId: intent.agentId, instanceId: intent.instanceId, now }) !== undefined)
}

/** What `policy` does to a yes made for the stored request (C246): `grant` is `null` for an approved request. */
export const flyPolicyEnds = (
  policy: FlyPolicy,
  intent: FlyIntent,
  grant: FlyGrant | null,
  now: number,
): "policy" | "forbidden" | null => {
  const decision = storedDecision(policy, intent)
  if (grant !== null && grant.scope.deletes !== undefined) {
    const [create] = flyIntentActions(intent)
    const deleteMode = create === undefined ? "deny" : flyTeardownMode(policy, intent.agentId, create)
    return teardownEnds(decision.mode, deleteMode, grant.scope.limit, flyGrantCapFor(policy, grant.scope.deletes))
  }
  return policyEndsWith(
    decision.mode,
    grant === null ? null : () => coveringFlyGrants(policy, decision, [grant], { agentId: intent.agentId, instanceId: intent.instanceId, now }) !== undefined,
  )
}
