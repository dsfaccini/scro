/**
 * The Fly gate's proposals (D8): the edits an agent may propose to
 * a Fly policy, on the generic proposal lifecycle of `../proposal.ts`.
 */
import { Result, Schema } from "effect"
import { type GateEditGuideOf, ruleEditGuide } from "../gate-agent-api"
import { canonicalJson } from "../intent"
import { revealInvisible } from "../intent-schema"
import { EditConflict } from "../proposal"
import { agentDimension, makeShadowChecker } from "../shadow"
import { diffFlyGrantCaps, diffFlyModes, maxFlyDiffWork } from "./policy-diff"
import { FlyActionNameSchema, FlyGrantCapOverride, FlyPolicy, flyPolicyRules, FlyRule } from "./policy"

export const FlyPolicyEdit = Schema.Union([
  Schema.TaggedStruct("AddRule", { rule: FlyRule }),
  Schema.TaggedStruct("RemoveRule", { rule: FlyRule }),
  /** Sets or replaces the grant cap override for an action. */
  Schema.TaggedStruct("SetGrantCap", { override: FlyGrantCapOverride }),
  Schema.TaggedStruct("RemoveGrantCap", { action: FlyActionNameSchema }),
])
export type FlyPolicyEdit = typeof FlyPolicyEdit.Type

/** One example of each edit kind, for `GET /v1/agent/actions?gate=fly`; a test checks that each one decodes. */
export const flyEditGuide: ReadonlyArray<GateEditGuideOf<FlyPolicyEdit>> = ruleEditGuide<FlyPolicyEdit>({
  gate: "fly",
  scope: "org (the org slug), app (the app name) and resource ({kind}/{id}, such as machine/<id>) each take an exact value, prefix* or *",
  addRule: { _tag: "AddRule", rule: { action: "secret.write", app: "web-staging", mode: "allow" } },
  removeRule: { _tag: "RemoveRule", rule: { action: "volume.delete", app: "web-*", mode: "ask" } },
  setGrantCap: { _tag: "SetGrantCap", override: { action: "volume.delete", cap: { minutes: 15, uses: 1 } } },
  removeGrantCap: { _tag: "RemoveGrantCap", action: "volume.delete" },
})

/** A proposal's edits: 1 to 50. */
export const FlyProposalChange = Schema.Array(FlyPolicyEdit).check(Schema.isMinLength(1), Schema.isMaxLength(50))

const sameJson = (a: object, b: object): boolean => {
  const x = canonicalJson(a)
  return Result.isSuccess(x) && Result.getOrUndefined(canonicalJson(b)) === x.success
}

interface Draft {
  rules: Array<FlyRule>
  grantCaps: Array<typeof FlyGrantCapOverride.Type>
}

const applyEdit = (draft: Draft, edit: FlyPolicyEdit): string | undefined => {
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
export const applyFlyEdits = (policy: FlyPolicy, edits: ReadonlyArray<FlyPolicyEdit>): Result.Result<FlyPolicy, EditConflict> => {
  const draft = { ...policy, rules: [...policy.rules], grantCaps: [...policy.grantCaps] }
  for (const [index, edit] of edits.entries()) {
    const message = applyEdit(draft, edit)
    if (message !== undefined) return Result.fail(new EditConflict({ edit: index, message }))
  }
  return Result.mapError(Schema.decodeUnknownResult(FlyPolicy)(draft), (error) => new EditConflict({ edit: null, message: error.message }))
}

const scopeText = (rule: FlyRule): string => {
  const parts = [
    rule.org === undefined ? [] : [`org ${rule.org}`],
    rule.app === undefined ? [] : [`app ${rule.app}`],
    rule.resource === undefined ? [] : [`resource ${rule.resource}`],
    Object.entries(rule.when ?? {}).map(([key, value]) => `${key} ${value}`),
  ].flat()
  return parts.length === 0 ? "any target" : revealInvisible(parts.join(", "))
}

/** One rule in one line: `allow machine.write on org personal, app staging-*`. */
export const flyRuleText = (rule: FlyRule): string => `${rule.mode} ${revealInvisible(rule.action)} on ${scopeText(rule)}`

export const flyEditText = (edit: FlyPolicyEdit): string => {
  switch (edit._tag) {
    case "AddRule":
    case "RemoveRule":
      return `${edit._tag} ${flyRuleText(edit.rule)}`
    case "SetGrantCap": {
      const { cap } = edit.override
      return `SetGrantCap ${edit.override.action} ${cap === "none" ? "no grant" : `${cap.minutes} min, ${cap.uses} uses`}`
    }
    case "RemoveGrantCap":
      return `RemoveGrantCap ${edit.action}`
  }
}

/** The edits without which `policy`, the proposal applied to `inForce`, decides every request the same. */
export const flyEditsWithoutEffect = (
  inForce: FlyPolicy,
  policy: FlyPolicy,
  edits: ReadonlyArray<FlyPolicyEdit>,
  work: number = maxFlyDiffWork,
): ReadonlyArray<number> => {
  const each = Math.floor(work / Math.max(1, edits.length))
  return edits.flatMap((_, index) => {
    const without = applyFlyEdits(
      inForce,
      edits.filter((__, i) => i !== index),
    )
    if (Result.isFailure(without) || diffFlyGrantCaps(without.success, policy).length > 0) return []
    const modes = diffFlyModes(without.success, policy, each)
    return modes !== undefined && modes.length === 0 ? [index] : []
  })
}

const flyShadows = makeShadowChecker(
  flyPolicyRules,
  [
    { field: "org", read: (r) => r.org, rankIndex: 1 },
    agentDimension<FlyRule>(),
    { field: "app", read: (r) => r.app, rankIndex: 3 },
    { field: "resource", read: (r) => r.resource, rankIndex: 4 },
  ],
  flyRuleText,
)

export const flyShadowWarnings = flyShadows.shadowWarnings
export const flyShadowedAddedRules = flyShadows.shadowedAddedRules
