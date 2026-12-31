/**
 * The Cloudflare gate's proposals (D8): the edits an agent may propose to
 * a Cloudflare policy, on the generic proposal lifecycle of `../proposal.ts`.
 */
import { Result, Schema } from "effect"
import { type GateEditGuideOf, ruleEditGuide } from "../gate-agent-api"
import { canonicalJson } from "../intent"
import { revealInvisible } from "../intent-schema"
import { EditConflict } from "../proposal"
import { agentDimension, makeShadowChecker } from "../shadow"
import { diffCloudflareGrantCaps, diffCloudflareModes, maxCloudflareDiffWork } from "./policy-diff"
import { CloudflareActionNameSchema, CloudflareGrantCapOverride, CloudflarePolicy, cloudflarePolicyRules, CloudflareRule } from "./policy"

export const CloudflarePolicyEdit = Schema.Union([
  Schema.TaggedStruct("AddRule", { rule: CloudflareRule }),
  Schema.TaggedStruct("RemoveRule", { rule: CloudflareRule }),
  /** Sets or replaces the grant cap override for an action. */
  Schema.TaggedStruct("SetGrantCap", { override: CloudflareGrantCapOverride }),
  Schema.TaggedStruct("RemoveGrantCap", { action: CloudflareActionNameSchema }),
])
export type CloudflarePolicyEdit = typeof CloudflarePolicyEdit.Type

/** One example of each edit kind, for `GET /v1/agent/actions?gate=cloudflare`; a test checks that each one decodes. */
export const cloudflareEditGuide: ReadonlyArray<GateEditGuideOf<CloudflarePolicyEdit>> = ruleEditGuide<CloudflarePolicyEdit>({
  gate: "cloudflare",
  scope: "account (the account id), zone (the zone name) and resource ({kind}/{name}, such as worker/api or d1/<database>) each take an exact value, prefix* or *",
  addRule: { _tag: "AddRule", rule: { action: "worker.deploy", resource: "worker/web-staging", when: { secretBindings: false }, mode: "allow" } },
  removeRule: { _tag: "RemoveRule", rule: { action: "kv.delete", mode: "ask" } },
  setGrantCap: { _tag: "SetGrantCap", override: { action: "worker.deploy", cap: { minutes: 15, uses: 1 } } },
  removeGrantCap: { _tag: "RemoveGrantCap", action: "worker.deploy" },
})

/** A proposal's edits: 1 to 50. */
export const CloudflareProposalChange = Schema.Array(CloudflarePolicyEdit).check(Schema.isMinLength(1), Schema.isMaxLength(50))

const sameJson = (a: object, b: object): boolean => {
  const x = canonicalJson(a)
  return Result.isSuccess(x) && Result.getOrUndefined(canonicalJson(b)) === x.success
}

interface Draft {
  rules: Array<CloudflareRule>
  grantCaps: Array<typeof CloudflareGrantCapOverride.Type>
}

const applyEdit = (draft: Draft, edit: CloudflarePolicyEdit): string | undefined => {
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
export const applyCloudflareEdits = (policy: CloudflarePolicy, edits: ReadonlyArray<CloudflarePolicyEdit>): Result.Result<CloudflarePolicy, EditConflict> => {
  const draft = { ...policy, rules: [...policy.rules], grantCaps: [...policy.grantCaps] }
  for (const [index, edit] of edits.entries()) {
    const message = applyEdit(draft, edit)
    if (message !== undefined) return Result.fail(new EditConflict({ edit: index, message }))
  }
  return Result.mapError(Schema.decodeUnknownResult(CloudflarePolicy)(draft), (error) => new EditConflict({ edit: null, message: error.message }))
}

const scopeText = (rule: CloudflareRule): string => {
  const parts = [
    rule.account === undefined ? [] : [`account ${rule.account}`],
    rule.zone === undefined ? [] : [`zone ${rule.zone}`],
    rule.resource === undefined ? [] : [`resource ${rule.resource}`],
    Object.entries(rule.when ?? {}).map(([key, value]) => `${key} ${value}`),
  ].flat()
  return parts.length === 0 ? "any target" : revealInvisible(parts.join(", "))
}

/** One rule in one line: `allow dns.record_write on zone example.com, resource record/*.dev.example.com`. */
export const cloudflareRuleText = (rule: CloudflareRule): string => `${rule.mode} ${revealInvisible(rule.action)} on ${scopeText(rule)}`

export const cloudflareEditText = (edit: CloudflarePolicyEdit): string => {
  switch (edit._tag) {
    case "AddRule":
    case "RemoveRule":
      return `${edit._tag} ${cloudflareRuleText(edit.rule)}`
    case "SetGrantCap": {
      const { cap } = edit.override
      return `SetGrantCap ${edit.override.action} ${cap === "none" ? "no grant" : `${cap.minutes} min, ${cap.uses} uses`}`
    }
    case "RemoveGrantCap":
      return `RemoveGrantCap ${edit.action}`
  }
}

/** The edits without which `policy`, the proposal applied to `inForce`, decides every request the same. */
export const cloudflareEditsWithoutEffect = (
  inForce: CloudflarePolicy,
  policy: CloudflarePolicy,
  edits: ReadonlyArray<CloudflarePolicyEdit>,
  work: number = maxCloudflareDiffWork,
): ReadonlyArray<number> => {
  const each = Math.floor(work / Math.max(1, edits.length))
  return edits.flatMap((_, index) => {
    const without = applyCloudflareEdits(
      inForce,
      edits.filter((__, i) => i !== index),
    )
    if (Result.isFailure(without) || diffCloudflareGrantCaps(without.success, policy).length > 0) return []
    const modes = diffCloudflareModes(without.success, policy, each)
    return modes !== undefined && modes.length === 0 ? [index] : []
  })
}

const cloudflareShadows = makeShadowChecker(
  cloudflarePolicyRules,
  [
    { field: "account", read: (r) => r.account, rankIndex: 1 },
    agentDimension<CloudflareRule>(),
    { field: "zone", read: (r) => r.zone, rankIndex: 3 },
    { field: "resource", read: (r) => r.resource, rankIndex: 4 },
    { field: "when.recordType", read: (r) => r.when?.recordType, rankIndex: 5 },
    { field: "when.secretBindings", read: (r) => r.when?.secretBindings, rankIndex: 6, starCoversUndefined: false },
  ],
  cloudflareRuleText,
)

export const cloudflareShadowWarnings = cloudflareShadows.shadowWarnings
export const cloudflareShadowedAddedRules = cloudflareShadows.shadowedAddedRules
