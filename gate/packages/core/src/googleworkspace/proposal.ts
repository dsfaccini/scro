/**
 * The Google Workspace gate's proposals: the edits an agent may propose to a
 * policy, on the generic proposal lifecycle of `../proposal.ts`. No edit
 * changes the internal domains: only the person sets them.
 */
import { Result, Schema } from "effect"
import { type GateEditGuideOf, ruleEditGuide } from "../gate-agent-api"
import { canonicalJson } from "../intent"
import { revealInvisible } from "../intent-schema"
import { EditConflict } from "../proposal"
import { agentDimension, makeShadowChecker, type RuleDimension } from "../shadow"
import { workspaceConditionKeys } from "./actions"
import { WorkspaceActionNameSchema, WorkspaceGrantCapOverride, WorkspacePolicy, workspacePolicyRules, WorkspaceRule } from "./policy"
import { diffWorkspaceGrantCaps, diffWorkspaceModes, maxWorkspaceDiffWork, workspaceCapText } from "./policy-diff"

export const WorkspacePolicyEdit = Schema.Union([
  Schema.TaggedStruct("AddRule", { rule: WorkspaceRule }),
  Schema.TaggedStruct("RemoveRule", { rule: WorkspaceRule }),
  /** Sets or replaces the grant cap override for an action. */
  Schema.TaggedStruct("SetGrantCap", { override: WorkspaceGrantCapOverride }),
  Schema.TaggedStruct("RemoveGrantCap", { action: WorkspaceActionNameSchema }),
])
export type WorkspacePolicyEdit = typeof WorkspacePolicyEdit.Type

/** One example of each edit kind, for `GET /v1/agent/actions?gate=googleworkspace`; a test checks that each one decodes. */
export const workspaceEditGuide: ReadonlyArray<GateEditGuideOf<WorkspacePolicyEdit>> = ruleEditGuide<WorkspacePolicyEdit>({
  gate: "googleworkspace",
  scope:
    "when names exact values only: recipient (one address in lower case), recipientDomain (an allow rule takes one of the policy's internal domains), attachments (none or some), file, folder and calendar (ids; an allow rule covers moving a file into a folder only when it names the folder; primary is the account's own calendar)",
  addRule: { _tag: "AddRule", rule: { action: "mail.send", when: { recipient: "ana@example.com", attachments: "none" }, mode: "allow" } },
  removeRule: { _tag: "RemoveRule", rule: { action: "file.write", when: { folder: "0AExampleFolder" }, mode: "allow" } },
  setGrantCap: { _tag: "SetGrantCap", override: { action: "mail.send", cap: { minutes: 15, uses: 5 } } },
  removeGrantCap: { _tag: "RemoveGrantCap", action: "mail.send" },
})

/** A proposal's edits: 1 to 50. */
export const WorkspaceProposalChange = Schema.Array(WorkspacePolicyEdit).check(Schema.isMinLength(1), Schema.isMaxLength(50))

const sameJson = (a: object, b: object): boolean => {
  const x = canonicalJson(a)
  return Result.isSuccess(x) && Result.getOrUndefined(canonicalJson(b)) === x.success
}

const applyEdit = (policy: WorkspacePolicy, edit: WorkspacePolicyEdit): Result.Result<WorkspacePolicy, string> => {
  switch (edit._tag) {
    case "AddRule":
      return policy.rules.some((r) => sameJson(r, edit.rule))
        ? Result.fail("the rule is already in the policy")
        : Result.succeed({ ...policy, rules: [...policy.rules, edit.rule] })
    case "RemoveRule": {
      const index = policy.rules.findIndex((r) => sameJson(r, edit.rule))
      return index < 0 ? Result.fail("the rule is not in the policy") : Result.succeed({ ...policy, rules: policy.rules.filter((_, i) => i !== index) })
    }
    case "SetGrantCap":
      return Result.succeed({ ...policy, grantCaps: [...policy.grantCaps.filter((o) => o.action !== edit.override.action), edit.override] })
    case "RemoveGrantCap":
      return policy.grantCaps.some((o) => o.action === edit.action)
        ? Result.succeed({ ...policy, grantCaps: policy.grantCaps.filter((o) => o.action !== edit.action) })
        : Result.fail(`the grant cap override for ${edit.action} is not in the policy`)
  }
}

/** The policy `edits` make of `policy`, or the conflict: an edit that does not apply, or an invalid result. */
export const applyWorkspaceEdits = (policy: WorkspacePolicy, edits: ReadonlyArray<WorkspacePolicyEdit>): Result.Result<WorkspacePolicy, EditConflict> => {
  let next = policy
  for (const [index, edit] of edits.entries()) {
    const applied = applyEdit(next, edit)
    if (Result.isFailure(applied)) return Result.fail(new EditConflict({ edit: index, message: applied.failure }))
    next = applied.success
  }
  return Result.mapError(Schema.decodeUnknownResult(WorkspacePolicy)(next), (error) => new EditConflict({ edit: null, message: error.message }))
}

/** One rule in one line: `allow mail.send on recipient ana@example.com, attachments none`. */
export const workspaceRuleText = (rule: WorkspaceRule): string => {
  const when = Object.entries(rule.when ?? {}).map(([key, value]) => `${key} ${value}`)
  return `${rule.mode} ${revealInvisible(rule.action)} on ${when.length === 0 ? "any target" : revealInvisible(when.join(", "))}`
}

export const workspaceEditText = (edit: WorkspacePolicyEdit): string => {
  switch (edit._tag) {
    case "AddRule":
    case "RemoveRule":
      return `${edit._tag} ${workspaceRuleText(edit.rule)}`
    case "SetGrantCap":
      return `SetGrantCap ${edit.override.action} ${workspaceCapText(edit.override.cap)}`
    case "RemoveGrantCap":
      return `RemoveGrantCap ${edit.action}`
  }
}

/** The edits without which `policy`, the proposal applied to `inForce`, decides every request the same. */
export const workspaceEditsWithoutEffect = (
  inForce: WorkspacePolicy,
  policy: WorkspacePolicy,
  edits: ReadonlyArray<WorkspacePolicyEdit>,
  work: number = maxWorkspaceDiffWork,
): ReadonlyArray<number> => {
  const each = Math.floor(work / Math.max(1, edits.length))
  return edits.flatMap((_, index) => {
    const without = applyWorkspaceEdits(
      inForce,
      edits.filter((__, i) => i !== index),
    )
    if (Result.isFailure(without) || diffWorkspaceGrantCaps(without.success, policy).length > 0) return []
    const modes = diffWorkspaceModes(without.success, policy, each)
    return modes !== undefined && modes.length === 0 ? [index] : []
  })
}

const workspaceShadows = makeShadowChecker(
  workspacePolicyRules,
  [
    agentDimension<WorkspaceRule>(),
    ...workspaceConditionKeys.map(
      (key, idx): RuleDimension<WorkspaceRule> => ({
        field: `when.${key}`,
        read: (r) => r.when?.[key],
        rankIndex: 3 + idx,
        starCoversUndefined: false,
      }),
    ),
  ],
  workspaceRuleText,
)

export const workspaceShadowWarnings = workspaceShadows.shadowWarnings
export const workspaceShadowedAddedRules = workspaceShadows.shadowedAddedRules
