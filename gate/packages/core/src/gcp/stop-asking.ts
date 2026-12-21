/**
 * The approval options of the gate `gcp` beyond a grant (approval-options
 * §7, `docs/design/gate-parity.md` G2, G3): "from now on", a rule on this
 * resource or on the whole project, and what settles a waiting approval or
 * ends a yes.
 *
 * The resource reach names the request's project, location, resource and
 * target names; for a Storage object, its bucket, since a rule for one
 * object would stop asking for that object alone. Storage names no project,
 * as a bucket's name is global, so its rules name none and get no project
 * reach. A target scro could not read stays out of the rule, so the rule
 * reaches any. A resource that names a set, such as an output prefix, gets
 * the project reach only.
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
import { gcpConditionKeys } from "./actions"
import type { GcpAction } from "./classify"
import { coveringGcpGrants, type GcpGrant } from "./grant"
import { type GcpIntent, gcpIntentAction } from "./intent"
import { evaluateGcp, type GcpConditions, gcpOtherAction, GcpPolicy, gcpPolicyRules, type GcpRule, ruleFacts } from "./policy"
import { gcpAskedAction } from "./present"

/** Where a Google Cloud "from now on" rule reaches: the request's resource, or every resource of its project. */
export type GcpStopAskingReach = "resource" | "project"

export type GcpStopAskingDraft = RuleDraft<GcpPolicy, GcpRule, GcpStopAskingReach>

const isPolicy = Schema.is(GcpPolicy)

/** The "from now on" drafts for the intent's one asked action, the resource first, then the project. */
export const gcpStopAskingDrafts = (
  policy: GcpPolicy,
  intent: GcpIntent,
  machine?: StopAskingMachineReach,
): ReadonlyArray<GcpStopAskingDraft> => {
  const action = gcpAskedAction(intent)
  if (action === undefined) return []
  const facts = ruleFacts(action)
  const project = facts.project === undefined || facts.project.includes("*") ? undefined : facts.project
  const pattern = action.action === gcpOtherAction ? `${gcpOtherAction}:${action.operation ?? ""}` : action.action
  const bucket = facts.names.bucket
  const object = bucket !== undefined && action.targets.object !== undefined && facts.resource?.startsWith("gs://") === true
  const named = gcpConditionKeys.flatMap((k) => {
    const name = facts.names[k]
    return name === undefined || facts.unknownNames.includes(k) ? [] : [[k, name] as const]
  })
  const when: GcpConditions = Object.fromEntries(named)
  // Cached contents expire and each create gets a fresh id, so drop the one-off narrow reach.
  const ephemeralCache = action.action === "vertex.cache_write" && facts.resource?.includes("/cachedContents/") === true
  const resource = facts.resourceSet || facts.resource === "" || ephemeralCache ? undefined : object ? `gs://${bucket}/*` : facts.resource
  const candidates: ReadonlyArray<RuleDraftCandidate<GcpRule, GcpStopAskingReach>> = [
    ...(resource === undefined
      ? []
      : [
          {
            reach: "resource" as const,
            rule: {
              action: pattern,
              ...(project === undefined ? {} : { project }),
              ...(facts.location === undefined ? {} : { location: facts.location }),
              resource,
              ...(named.length === 0 ? {} : { when }),
              mode: "allow" as const,
            },
            anyOf: [...(action.unknown.includes("project") ? ["project"] : []), ...facts.unknownNames],
          },
        ]),
    ...(project === undefined ? [] : [{ reach: "project" as const, rule: { action: pattern, project, mode: "allow" as const }, anyOf: [] }]),
  ]
  return ruleDraftsWith(gcpPolicyRules, { policy, agentId: intent.agentId, action, candidates, isPolicy, machine })
}

/** What a draft's rule lets every agent do, after "may": `do object.read on any object in bucket logs`. */
export const gcpRuleReach = (rule: GcpRule): string => {
  const inProject = rule.project === undefined ? "" : ` in project ${rule.project}`
  const bucket = rule.when?.bucket
  const where =
    rule.resource === undefined
      ? `anything${inProject}`
      : bucket !== undefined && rule.resource === `gs://${bucket}/*`
        ? `any object in bucket ${bucket}`
        : `${rule.resource}${inProject}`
  return revealInvisible(`do ${rule.action} on ${where}`)
}

/** A rule's resource in two or three words, for its chip: `bucket logs`, `endpoints/e`. */
export const gcpRuleChip = (rule: GcpRule): string => {
  const bucket = rule.when?.bucket
  if (bucket !== undefined && rule.resource === `gs://${bucket}/*`) return revealInvisible(`bucket ${bucket}`)
  return revealInvisible(rule.resource?.split("/").slice(-2).join("/") ?? "")
}

/** The stored request's actions as the policy reads them; `undefined` when one names an API the gate does not read. */
const storedActions = (intent: GcpIntent): ReadonlyArray<GcpAction> | undefined => {
  const actions = intent.actions.map((_, i) => gcpIntentAction(intent, i))
  return actions.every((a) => a !== undefined) ? actions.filter((a) => a !== undefined) : undefined
}

/** Whether `policy` with `grants` lets the stored request through without asking: what settles its approval (C191). */
export const gcpLetsThrough = (policy: GcpPolicy, intent: GcpIntent, grants: ReadonlyArray<GcpGrant>, now: number): boolean => {
  const actions = storedActions(intent)
  if (actions === undefined) return false
  const decision = evaluateGcp(policy, { agentId: intent.agentId, actions })
  return letsThroughWith(decision.mode, () => coveringGcpGrants(policy, decision, grants, { agentId: intent.agentId, instanceId: intent.instanceId, now }) !== undefined)
}

/** What `policy` does to a yes made for the stored request (C246): `grant` is `null` for an approved request; an unreadable one stays. */
export const gcpPolicyEnds = (policy: GcpPolicy, intent: GcpIntent, grant: GcpGrant | null, now: number): "policy" | "forbidden" | null => {
  const actions = storedActions(intent)
  if (actions === undefined) return null
  const decision = evaluateGcp(policy, { agentId: intent.agentId, actions })
  return policyEndsWith(decision.mode, grant === null ? null : () => coveringGcpGrants(policy, decision, [grant], { agentId: intent.agentId, instanceId: intent.instanceId, now }) !== undefined)
}
