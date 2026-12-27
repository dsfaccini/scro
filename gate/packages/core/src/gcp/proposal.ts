/**
 * The Google Cloud gate's proposals (D8): the edits an agent may propose to
 * a Google Cloud policy, on the generic proposal lifecycle of `../proposal.ts`.
 */
import { Result, Schema } from "effect"
import { type GateEditGuideOf, ruleEditGuide } from "../gate-agent-api"
import { canonicalJson } from "../intent"
import { revealInvisible } from "../intent-schema"
import { EditConflict } from "../proposal"
import { agentDimension, makeShadowChecker, type RuleDimension } from "../shadow"
import { gcpConditionKeys } from "./actions"
import { diffGcpGrantCaps, diffGcpModes, maxGcpDiffWork } from "./policy-diff"
import { GcpActionNameSchema, GcpGrantCapOverride, GcpPolicy, gcpPolicyRules, GcpRule } from "./policy"

export const GcpPolicyEdit = Schema.Union([
  Schema.TaggedStruct("AddRule", { rule: GcpRule }),
  Schema.TaggedStruct("RemoveRule", { rule: GcpRule }),
  /** Sets or replaces the grant cap override for an action. */
  Schema.TaggedStruct("SetGrantCap", { override: GcpGrantCapOverride }),
  Schema.TaggedStruct("RemoveGrantCap", { action: GcpActionNameSchema }),
])
export type GcpPolicyEdit = typeof GcpPolicyEdit.Type

/** One example of each edit kind, for `GET /v1/agent/actions?gate=gcp`; a test checks that each one decodes. */
export const gcpEditGuide: ReadonlyArray<GateEditGuideOf<GcpPolicyEdit>> = ruleEditGuide<GcpPolicyEdit>({
  gate: "gcp",
  scope: "project, location and resource (a resource name such as projects/p/locations/l/endpoints/e, or gs://bucket/object) each take an exact value, prefix* or *",
  addRule: { _tag: "AddRule", rule: { action: "object.write", resource: "gs://web-assets/*", mode: "allow" } },
  removeRule: { _tag: "RemoveRule", rule: { action: "object.read", project: "web-prod", mode: "ask" } },
  setGrantCap: { _tag: "SetGrantCap", override: { action: "object.write", cap: { minutes: 15, uses: 5 } } },
  removeGrantCap: { _tag: "RemoveGrantCap", action: "object.write" },
})

/** A proposal's edits: 1 to 50. */
export const GcpProposalChange = Schema.Array(GcpPolicyEdit).check(Schema.isMinLength(1), Schema.isMaxLength(50))

const sameJson = (a: object, b: object): boolean => {
  const x = canonicalJson(a)
  return Result.isSuccess(x) && Result.getOrUndefined(canonicalJson(b)) === x.success
}

interface Draft {
  rules: Array<GcpRule>
  grantCaps: Array<typeof GcpGrantCapOverride.Type>
}

const applyEdit = (draft: Draft, edit: GcpPolicyEdit): string | undefined => {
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
export const applyGcpEdits = (policy: GcpPolicy, edits: ReadonlyArray<GcpPolicyEdit>): Result.Result<GcpPolicy, EditConflict> => {
  const draft: Draft = { rules: [...policy.rules], grantCaps: [...policy.grantCaps] }
  for (const [index, edit] of edits.entries()) {
    const message = applyEdit(draft, edit)
    if (message !== undefined) return Result.fail(new EditConflict({ edit: index, message }))
  }
  return Result.mapError(
    Schema.decodeUnknownResult(GcpPolicy)({
      ...draft,
      ...(policy.payloadVisibility === undefined ? {} : { payloadVisibility: policy.payloadVisibility }),
    }),
    (error) => new EditConflict({ edit: null, message: error.message }),
  )
}

const scopeText = (rule: GcpRule): string => {
  const parts = [
    rule.project === undefined ? [] : [`project ${rule.project}`],
    rule.location === undefined ? [] : [`location ${rule.location}`],
    rule.resource === undefined ? [] : [`resource ${rule.resource}`],
    Object.entries(rule.when ?? {}).map(([key, value]) => `${key} ${value}`),
  ].flat()
  return parts.length === 0 ? "any target" : revealInvisible(parts.join(", "))
}

/** One rule in one line: `allow object.read on resource gs://bkt/*`. */
export const gcpRuleText = (rule: GcpRule): string => `${rule.mode} ${revealInvisible(rule.action)} on ${scopeText(rule)}`

export const gcpEditText = (edit: GcpPolicyEdit): string => {
  switch (edit._tag) {
    case "AddRule":
    case "RemoveRule":
      return `${edit._tag} ${gcpRuleText(edit.rule)}`
    case "SetGrantCap": {
      const { cap } = edit.override
      return `SetGrantCap ${edit.override.action} ${cap === "none" ? "no grant" : `${cap.minutes} min, ${cap.uses} uses`}`
    }
    case "RemoveGrantCap":
      return `RemoveGrantCap ${edit.action}`
  }
}

/** The edits without which `policy`, the proposal applied to `inForce`, decides every request the same. */
export const gcpEditsWithoutEffect = (
  inForce: GcpPolicy,
  policy: GcpPolicy,
  edits: ReadonlyArray<GcpPolicyEdit>,
  work: number = maxGcpDiffWork,
): ReadonlyArray<number> => {
  const each = Math.floor(work / Math.max(1, edits.length))
  return edits.flatMap((_, index) => {
    const without = applyGcpEdits(
      inForce,
      edits.filter((__, i) => i !== index),
    )
    if (Result.isFailure(without) || diffGcpGrantCaps(without.success, policy).length > 0) return []
    const modes = diffGcpModes(without.success, policy, each)
    return modes !== undefined && modes.length === 0 ? [index] : []
  })
}

const gcpShadows = makeShadowChecker(
  gcpPolicyRules,
  [
    { field: "project", read: (r) => r.project, rankIndex: 1 },
    agentDimension<GcpRule>(),
    { field: "location", read: (r) => r.location, rankIndex: 3 },
    { field: "resource", read: (r) => r.resource, rankIndex: 4 },
    ...gcpConditionKeys.map(
      (key, idx): RuleDimension<GcpRule> => ({
        field: `when.${key}`,
        read: (r) => r.when?.[key],
        rankIndex: 5 + idx,
      }),
    ),
  ],
  gcpRuleText,
)

export const gcpShadowWarnings = gcpShadows.shadowWarnings
export const gcpShadowedAddedRules = gcpShadows.shadowedAddedRules
