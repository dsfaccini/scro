/**
 * The Railway gate's proposals (D8): the edits an agent may propose to a
 * Railway policy, on the generic proposal lifecycle of `../proposal.ts`.
 */
import { Result, Schema } from "effect"
import { type GateEditGuideOf, ruleEditGuide } from "../gate-agent-api"
import { canonicalJson } from "../intent"
import { revealInvisible } from "../intent-schema"
import { EditConflict } from "../proposal"
import { agentDimension, makeShadowChecker } from "../shadow"
import { RailwayActionNameSchema, RailwayGrantCapOverride, RailwayPolicy, railwayPolicyRules, RailwayRule } from "./policy"
import { diffRailwayGrantCaps, diffRailwayModes, maxRailwayDiffWork } from "./policy-diff"

export const RailwayPolicyEdit = Schema.Union([
  Schema.TaggedStruct("AddRule", { rule: RailwayRule }),
  Schema.TaggedStruct("RemoveRule", { rule: RailwayRule }),
  /** Sets or replaces the grant cap override for an action. */
  Schema.TaggedStruct("SetGrantCap", { override: RailwayGrantCapOverride }),
  Schema.TaggedStruct("RemoveGrantCap", { action: RailwayActionNameSchema }),
])
export type RailwayPolicyEdit = typeof RailwayPolicyEdit.Type

/** One example of each edit kind, for `GET /v1/agent/actions?gate=railway`; a test checks that each one decodes. */
export const railwayEditGuide: ReadonlyArray<GateEditGuideOf<RailwayPolicyEdit>> = ruleEditGuide<RailwayPolicyEdit>({
  gate: "railway",
  scope: "workspace, project, environment and service (each an id) and resource ({kind}/{id}) each take an exact value, prefix* or *",
  addRule: { _tag: "AddRule", rule: { action: "service.deploy", service: "3f0c9a1e-52d4-4b7a-9c1e-8d2f6a4b0c71", mode: "allow" } },
  removeRule: { _tag: "RemoveRule", rule: { action: "service.delete", project: "*", mode: "ask" } },
  setGrantCap: { _tag: "SetGrantCap", override: { action: "service.deploy", cap: { minutes: 15, uses: 1 } } },
  removeGrantCap: { _tag: "RemoveGrantCap", action: "service.deploy" },
})

/** A proposal's edits: 1 to 50. */
export const RailwayProposalChange = Schema.Array(RailwayPolicyEdit).check(Schema.isMinLength(1), Schema.isMaxLength(50))

const sameJson = (a: object, b: object): boolean => {
  const x = canonicalJson(a)
  return Result.isSuccess(x) && Result.getOrUndefined(canonicalJson(b)) === x.success
}

interface Draft {
  rules: Array<RailwayRule>
  grantCaps: Array<typeof RailwayGrantCapOverride.Type>
}

const applyEdit = (draft: Draft, edit: RailwayPolicyEdit): string | undefined => {
  switch (edit._tag) {
    case "AddRule":
      if (draft.rules.some((r) => sameJson(r, edit.rule))) return "the rule is already in the policy"
      draft.rules.push(edit.rule)
      return undefined
    case "RemoveRule": {
      const index = draft.rules.findIndex((r) => sameJson(r, edit.rule))
      if (index < 0) return "the rule is not in the policy"
      draft.rules.splice(index, 1)
      return undefined
    }
    case "SetGrantCap":
      draft.grantCaps = [...draft.grantCaps.filter((o) => o.action !== edit.override.action), edit.override]
      return undefined
    case "RemoveGrantCap": {
      const index = draft.grantCaps.findIndex((o) => o.action === edit.action)
      if (index < 0) return `the grant cap override for ${edit.action} is not in the policy`
      draft.grantCaps.splice(index, 1)
      return undefined
    }
  }
}

/** The policy `edits` make of `policy`, or the conflict: an edit that does not apply, or an invalid result. */
export const applyRailwayEdits = (policy: RailwayPolicy, edits: ReadonlyArray<RailwayPolicyEdit>): Result.Result<RailwayPolicy, EditConflict> => {
  const draft = { ...policy, rules: [...policy.rules], grantCaps: [...policy.grantCaps] }
  for (const [index, edit] of edits.entries()) {
    const message = applyEdit(draft, edit)
    if (message !== undefined) return Result.fail(new EditConflict({ edit: index, message }))
  }
  return Result.mapError(Schema.decodeUnknownResult(RailwayPolicy)(draft), (error) => new EditConflict({ edit: null, message: error.message }))
}

const scopeText = (rule: RailwayRule): string => {
  const parts = [
    rule.workspace === undefined ? [] : [`workspace ${rule.workspace}`],
    rule.project === undefined ? [] : [`project ${rule.project}`],
    rule.environment === undefined ? [] : [`environment ${rule.environment}`],
    rule.service === undefined ? [] : [`service ${rule.service}`],
    rule.resource === undefined ? [] : [`resource ${rule.resource}`],
    Object.entries(rule.when ?? {}).map(([key, value]) => `${key} ${value}`),
  ].flat()
  return parts.length === 0 ? "any target" : revealInvisible(parts.join(", "))
}

/** One rule in one line: `allow service.deploy on project 0b1c…, environment 0b1c…`. */
export const railwayRuleText = (rule: RailwayRule): string => `${rule.mode} ${revealInvisible(rule.action)} on ${scopeText(rule)}`

export const railwayEditText = (edit: RailwayPolicyEdit): string => {
  switch (edit._tag) {
    case "AddRule":
    case "RemoveRule":
      return `${edit._tag} ${railwayRuleText(edit.rule)}`
    case "SetGrantCap": {
      const { cap } = edit.override
      return `SetGrantCap ${edit.override.action} ${cap === "none" ? "no grant" : `${cap.minutes} min, ${cap.uses} uses`}`
    }
    case "RemoveGrantCap":
      return `RemoveGrantCap ${edit.action}`
  }
}

/** The edits without which `policy`, the proposal applied to `inForce`, decides every request the same. */
export const railwayEditsWithoutEffect = (
  inForce: RailwayPolicy,
  policy: RailwayPolicy,
  edits: ReadonlyArray<RailwayPolicyEdit>,
  work: number = maxRailwayDiffWork,
): ReadonlyArray<number> => {
  const each = Math.floor(work / Math.max(1, edits.length))
  return edits.flatMap((_, index) => {
    const without = applyRailwayEdits(
      inForce,
      edits.filter((__, i) => i !== index),
    )
    if (Result.isFailure(without) || diffRailwayGrantCaps(without.success, policy).length > 0) return []
    const modes = diffRailwayModes(without.success, policy, each)
    return modes !== undefined && modes.length === 0 ? [index] : []
  })
}

const railwayShadows = makeShadowChecker(
  railwayPolicyRules,
  [
    { field: "workspace", read: (r) => r.workspace, rankIndex: 1 },
    agentDimension<RailwayRule>(),
    { field: "project", read: (r) => r.project, rankIndex: 3 },
    { field: "environment", read: (r) => r.environment, rankIndex: 4 },
    { field: "service", read: (r) => r.service, rankIndex: 5 },
    { field: "resource", read: (r) => r.resource, rankIndex: 6 },
  ],
  railwayRuleText,
)

export const railwayShadowWarnings = railwayShadows.shadowWarnings
export const railwayShadowedAddedRules = railwayShadows.shadowedAddedRules
