/**
 * The Azure gate's proposals (D8): the edits an agent may propose to
 * an Azure policy, on the generic proposal lifecycle of `../proposal.ts`.
 */
import { Result, Schema } from "effect"
import { type GateEditGuideOf, ruleEditGuide } from "../gate-agent-api"
import { canonicalJson } from "../intent"
import { revealInvisible } from "../intent-schema"
import { EditConflict } from "../proposal"
import { agentDimension, makeShadowChecker } from "../shadow"
import { diffAzureGrantCaps, diffAzureModes, maxAzureDiffWork } from "./policy-diff"
import { AzureActionNameSchema, AzureGrantCapOverride, AzurePolicy, azurePolicyRules, AzureRule } from "./policy"

export const AzurePolicyEdit = Schema.Union([
  Schema.TaggedStruct("AddRule", { rule: AzureRule }),
  Schema.TaggedStruct("RemoveRule", { rule: AzureRule }),
  /** Sets or replaces the grant cap override for an action. */
  Schema.TaggedStruct("SetGrantCap", { override: AzureGrantCapOverride }),
  Schema.TaggedStruct("RemoveGrantCap", { action: AzureActionNameSchema }),
])
export type AzurePolicyEdit = typeof AzurePolicyEdit.Type

/** One example of each edit kind, for `GET /v1/agent/actions?gate=azure`; a test checks that each one decodes. */
export const azureEditGuide: ReadonlyArray<GateEditGuideOf<AzurePolicyEdit>> = ruleEditGuide<AzurePolicyEdit>({
  gate: "azure",
  scope: "subscription (an id), resourceGroup, vault and resource (such as Microsoft.Storage/storageAccounts/logs, or secrets/db in a vault) each take an exact value, prefix* or *, in any case",
  addRule: { _tag: "AddRule", rule: { action: "resource.write", resourceGroup: "web-dev", mode: "allow" } },
  removeRule: { _tag: "RemoveRule", rule: { action: "secret.read", vault: "web-dev", mode: "ask" } },
  setGrantCap: { _tag: "SetGrantCap", override: { action: "resource.write", cap: { minutes: 15, uses: 5 } } },
  removeGrantCap: { _tag: "RemoveGrantCap", action: "resource.write" },
})

/** A proposal's edits: 1 to 50. */
export const AzureProposalChange = Schema.Array(AzurePolicyEdit).check(Schema.isMinLength(1), Schema.isMaxLength(50))

const sameJson = (a: object, b: object): boolean => {
  const x = canonicalJson(a)
  return Result.isSuccess(x) && Result.getOrUndefined(canonicalJson(b)) === x.success
}

interface Draft {
  rules: Array<AzureRule>
  grantCaps: Array<typeof AzureGrantCapOverride.Type>
}

const applyEdit = (draft: Draft, edit: AzurePolicyEdit): string | undefined => {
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
export const applyAzureEdits = (policy: AzurePolicy, edits: ReadonlyArray<AzurePolicyEdit>): Result.Result<AzurePolicy, EditConflict> => {
  const draft = { ...policy, rules: [...policy.rules], grantCaps: [...policy.grantCaps] }
  for (const [index, edit] of edits.entries()) {
    const message = applyEdit(draft, edit)
    if (message !== undefined) return Result.fail(new EditConflict({ edit: index, message }))
  }
  return Result.mapError(
    Schema.decodeUnknownResult(AzurePolicy)(draft),
    (error) => new EditConflict({ edit: null, message: error.message }),
  )
}

const scopeText = (rule: AzureRule): string => {
  const parts = [
    rule.subscription === undefined ? [] : [`subscription ${rule.subscription}`],
    rule.resourceGroup === undefined ? [] : [`resource group ${rule.resourceGroup}`],
    rule.vault === undefined ? [] : [`vault ${rule.vault}`],
    rule.resource === undefined ? [] : [`resource ${rule.resource}`],
    rule.when?.agent === undefined ? [] : [`agent ${rule.when.agent}`],
  ].flat()
  return parts.length === 0 ? "any target" : revealInvisible(parts.join(", "))
}

/** One rule in one line: `allow resource.write on resource group web`. */
export const azureRuleText = (rule: AzureRule): string => `${rule.mode} ${revealInvisible(rule.action)} on ${scopeText(rule)}`

export const azureEditText = (edit: AzurePolicyEdit): string => {
  switch (edit._tag) {
    case "AddRule":
    case "RemoveRule":
      return `${edit._tag} ${azureRuleText(edit.rule)}`
    case "SetGrantCap": {
      const { cap } = edit.override
      return `SetGrantCap ${edit.override.action} ${cap === "none" ? "no grant" : `${cap.minutes} min, ${cap.uses} uses`}`
    }
    case "RemoveGrantCap":
      return `RemoveGrantCap ${edit.action}`
  }
}

/** The edits without which `policy`, the proposal applied to `inForce`, decides every request the same. */
export const azureEditsWithoutEffect = (
  inForce: AzurePolicy,
  policy: AzurePolicy,
  edits: ReadonlyArray<AzurePolicyEdit>,
  work: number = maxAzureDiffWork,
): ReadonlyArray<number> => {
  const each = Math.floor(work / Math.max(1, edits.length))
  return edits.flatMap((_, index) => {
    const without = applyAzureEdits(
      inForce,
      edits.filter((__, i) => i !== index),
    )
    if (Result.isFailure(without) || diffAzureGrantCaps(without.success, policy).length > 0) return []
    const modes = diffAzureModes(without.success, policy, each)
    return modes !== undefined && modes.length === 0 ? [index] : []
  })
}

const azureShadows = makeShadowChecker(
  azurePolicyRules,
  [
    { field: "subscription", read: (r) => r.subscription, rankIndex: 1, caseInsensitive: true },
    agentDimension<AzureRule>(),
    { field: "resourceGroup", read: (r) => r.resourceGroup, rankIndex: 3, caseInsensitive: true },
    { field: "vault", read: (r) => r.vault, rankIndex: 4, caseInsensitive: true, starCoversUndefined: false },
    { field: "resource", read: (r) => r.resource, rankIndex: 5, caseInsensitive: true },
  ],
  azureRuleText,
)

export const azureShadowWarnings = azureShadows.shadowWarnings
export const azureShadowedAddedRules = azureShadows.shadowedAddedRules
