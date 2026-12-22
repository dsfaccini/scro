/**
 * Agent policy proposals for the shared direct LLM gate (`decisions/llm-gate.md`).
 *
 * `payloadVisibility` is strictly person-only: excluded from `LlmPolicyEdit`
 * and preserved verbatim by `applyLlmEdits`.
 */
import { Result, Schema } from "effect"
import { type GateEditGuideOf, ruleEditGuide } from "../gate-agent-api"
import { canonicalJson } from "../intent"
import { revealInvisible } from "../intent-schema"
import { EditConflict } from "../proposal"
import { LlmActionNameSchema, LlmGrantCapOverride, LlmPolicy, llmRuleText, LlmRule } from "./policy"
import { diffLlmGrantCaps, diffLlmModes, maxLlmDiffWork } from "./policy-diff"

export const LlmPolicyEdit = Schema.Union([
  Schema.TaggedStruct("AddRule", { rule: LlmRule }),
  Schema.TaggedStruct("RemoveRule", { rule: LlmRule }),
  Schema.TaggedStruct("SetGrantCap", { override: LlmGrantCapOverride }),
  Schema.TaggedStruct("RemoveGrantCap", { action: LlmActionNameSchema }),
])
export type LlmPolicyEdit = typeof LlmPolicyEdit.Type

/** A proposal's edits: 1 to 50. */
export const LlmProposalChange = Schema.Array(LlmPolicyEdit).check(Schema.isMinLength(1), Schema.isMaxLength(50))

/** One example of each edit kind for `GET /v1/agent/actions?gate=llm`. */
export const llmEditGuide: ReadonlyArray<GateEditGuideOf<LlmPolicyEdit>> = ruleEditGuide<LlmPolicyEdit>({
  gate: "llm",
  scope: "provider (openai, anthropic, gemini, or openrouter) and model (exact identifier, prefix*, or *); payloadVisibility is person-only",
  addRule: { _tag: "AddRule", rule: { action: "llm.invoke", provider: "openai", mode: "ask" } },
  removeRule: { _tag: "RemoveRule", rule: { action: "llm.file_write", mode: "ask" } },
  setGrantCap: { _tag: "SetGrantCap", override: { action: "llm.invoke", cap: { minutes: 60, uses: 100 } } },
  removeGrantCap: { _tag: "RemoveGrantCap", action: "llm.invoke" },
})

const sameJson = (a: object, b: object): boolean => {
  const x = canonicalJson(a)
  return Result.isSuccess(x) && Result.getOrUndefined(canonicalJson(b)) === x.success
}

interface Draft {
  rules: Array<LlmRule>
  grantCaps: Array<typeof LlmGrantCapOverride.Type>
  payloadVisibility?: LlmPolicy["payloadVisibility"]
}

const applyEdit = (draft: Draft, edit: LlmPolicyEdit): string | undefined => {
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

export const applyLlmEdits = (policy: LlmPolicy, edits: ReadonlyArray<LlmPolicyEdit>): Result.Result<LlmPolicy, EditConflict> => {
  const draft: Draft = {
    rules: [...policy.rules],
    grantCaps: [...policy.grantCaps],
    ...(policy.payloadVisibility === undefined ? {} : { payloadVisibility: policy.payloadVisibility }),
  }
  for (const [index, edit] of edits.entries()) {
    const message = applyEdit(draft, edit)
    if (message !== undefined) return Result.fail(new EditConflict({ edit: index, message }))
  }
  return Result.mapError(Schema.decodeUnknownResult(LlmPolicy)(draft), (error) => new EditConflict({ edit: null, message: error.message }))
}

export const llmEditText = (edit: LlmPolicyEdit): string => {
  switch (edit._tag) {
    case "AddRule":
    case "RemoveRule":
      return `${edit._tag} ${revealInvisible(llmRuleText(edit.rule))}`
    case "SetGrantCap": {
      const { cap } = edit.override
      return `SetGrantCap ${edit.override.action} ${cap === "none" ? "no grant" : `${cap.minutes} min, ${cap.uses} uses`}`
    }
    case "RemoveGrantCap":
      return `RemoveGrantCap ${edit.action}`
  }
}

/** The edits without which `policy`, the proposal applied to `inForce`, decides every request the same. */
export const llmEditsWithoutEffect = (
  inForce: LlmPolicy,
  policy: LlmPolicy,
  edits: ReadonlyArray<LlmPolicyEdit>,
  work: number = maxLlmDiffWork,
): ReadonlyArray<number> => {
  const each = Math.floor(work / Math.max(1, edits.length))
  return edits.flatMap((_, index) => {
    const without = applyLlmEdits(
      inForce,
      edits.filter((__, i) => i !== index),
    )
    if (Result.isFailure(without) || diffLlmGrantCaps(without.success, policy).length > 0) return []
    const modes = diffLlmModes(without.success, policy, each)
    return modes !== undefined && modes.length === 0 ? [index] : []
  })
}
