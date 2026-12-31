/**
 * The approval options of the gate `gcp` beyond a grant (approval-options
 * §7, `docs/design/gate-parity.md` G2, G3): "from now on", and what settles a
 * waiting approval or ends a yes.
 *
 * For `vertex.invoke` with a model target and pinned project, offers composable
 * `(model × location)` reaches (`exact`, `exactAnyLocation`, `anyModel`,
 * `anyModelAnyLocation`), combined with `machine` for all 8 honest Stop-asking
 * drafts — never mislabeling them `"whole project"` or `"whole account"`.
 *
 * Other actions (and endpoint-only `vertex.invoke`) keep `resource` and
 * `project`. Storage names no project, as a bucket's name is global, so its
 * rules name none and get no project reach.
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
import { coveringGcpGrants, type GcpGrant, isVertexComposableAction } from "./grant"
import { type GcpIntent, gcpIntentAction } from "./intent"
import { evaluateGcp, type GcpConditions, gcpOtherAction, GcpPolicy, gcpPolicyRules, type GcpRule, ruleFacts } from "./policy"
import { gcpAskedAction } from "./present"

/** Where a Google Cloud "from now on" rule reaches. */
export type GcpStopAskingReach =
  | "resource"
  | "project"
  | "exact"
  | "exactAnyLocation"
  | "anyModel"
  | "anyModelAnyLocation"

export type GcpStopAskingDraft = RuleDraft<GcpPolicy, GcpRule, GcpStopAskingReach>

const isPolicy = Schema.is(GcpPolicy)

const vertexDraftCandidates = (
  action: GcpAction,
  project: string,
  location: string | undefined,
): ReadonlyArray<RuleDraftCandidate<GcpRule, GcpStopAskingReach>> => {
  const model = action.targets.model
  const hasLocation = location !== undefined && location !== ""
  const ruleFor = (includeModel: boolean, includeLocation: boolean): GcpRule => ({
    action: action.action,
    project,
    ...(includeLocation && hasLocation ? { location } : {}),
    when: { model: includeModel && model !== undefined ? model : "*" },
    mode: "allow",
  })
  const exactModel = model !== undefined && !model.includes("*")
  return [
    ...(exactModel
      ? [
          { reach: "exact" as const, rule: ruleFor(true, true), anyOf: [] },
          ...(hasLocation ? [{ reach: "exactAnyLocation" as const, rule: ruleFor(true, false), anyOf: [] }] : []),
        ]
      : []),
    { reach: "anyModel" as const, rule: ruleFor(false, true), anyOf: [] },
    ...(hasLocation ? [{ reach: "anyModelAnyLocation" as const, rule: ruleFor(false, false), anyOf: [] }] : []),
  ]
}

/** The "from now on" drafts for the intent's one asked action, narrowest first. */
export const gcpStopAskingDrafts = (
  policy: GcpPolicy,
  intent: GcpIntent,
  machine?: StopAskingMachineReach,
): ReadonlyArray<GcpStopAskingDraft> => {
  const action = gcpAskedAction(intent)
  if (action === undefined) return []
  const facts = ruleFacts(action)
  const project = facts.project === undefined || facts.project.includes("*") ? undefined : facts.project
  if (isVertexComposableAction(action.action) && action.targets.model !== undefined && project !== undefined) {
    const candidates = vertexDraftCandidates(action, project, facts.location)
    return ruleDraftsWith(gcpPolicyRules, { policy, agentId: intent.agentId, action, candidates, isPolicy, machine })
  }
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

/** What a draft's rule lets agents do, after "may". */
export const gcpRuleReach = (rule: GcpRule): string => {
  if (isVertexComposableAction(rule.action) && rule.resource === undefined && rule.when?.endpoint === undefined) {
    const project = rule.project ?? "*"
    const modelText =
      rule.when?.model === undefined
        ? "any model or endpoint"
        : rule.when.model === "*"
          ? "any model"
          : rule.when.model
    const locationText = rule.location !== undefined ? `in ${rule.location}` : "in any location"
    return revealInvisible(`do ${rule.action} on ${modelText} ${locationText} of project ${project}`)
  }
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

/** A rule's scope in a short chip, naming widened axes honestly (no `"whole project"` mislabel on `vertex.invoke`). */
export const gcpRuleChip = (rule: GcpRule): string => {
  if (isVertexComposableAction(rule.action) && rule.resource === undefined && rule.when?.endpoint === undefined) {
    const locationSuffix = rule.location !== undefined ? ` in ${rule.location}` : ", any location"
    if (rule.when?.model === undefined) return revealInvisible(`any model or endpoint${locationSuffix}`)
    return rule.when.model === "*"
      ? revealInvisible(`any model${locationSuffix}`)
      : revealInvisible(`model ${rule.when.model}${locationSuffix}`)
  }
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
