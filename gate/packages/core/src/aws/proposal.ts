/**
 * The AWS gate's proposals (D8): the edits an agent may propose to an AWS
 * policy, on the generic proposal lifecycle of `../proposal.ts`. One edit
 * touches the credential map: `MapCredential` gives one unmapped credential
 * its first account, alone in its proposal
 * (`decisions/aws-initial-map-proposal.md`). Only the person changes or
 * removes an entry, in the policy editor.
 */
import { Result, Schema } from "effect"
import { type GateEditGuideOf, ruleEditGuide } from "../gate-agent-api"
import { CredentialId } from "../credential"
import { canonicalJson } from "../intent"
import { revealInvisible } from "../intent-schema"
import { EditConflict } from "../proposal"
import { agentDimension, makeShadowChecker, type RuleDimension } from "../shadow"
import { awsConditionKeys } from "./actions"
import { AccountId, AwsActionNameSchema, AwsGrantCapOverride, AwsPolicy, awsPolicyRules, AwsRule, type CredentialAccount } from "./policy"
import { diffAwsCredentials, diffAwsGrantCaps, diffAwsModes, maxAwsDiffWork } from "./policy-diff"

export const AwsPolicyEdit = Schema.Union([
  Schema.TaggedStruct("AddRule", { rule: AwsRule }),
  Schema.TaggedStruct("RemoveRule", { rule: AwsRule }),
  /** Sets or replaces the grant cap override for an action. */
  Schema.TaggedStruct("SetGrantCap", { override: AwsGrantCapOverride }),
  Schema.TaggedStruct("RemoveGrantCap", { action: AwsActionNameSchema }),
  /** Gives one unmapped credential its account; never changes an entry. */
  Schema.TaggedStruct("MapCredential", { credential: CredentialId, account: AccountId }),
])
export type AwsPolicyEdit = typeof AwsPolicyEdit.Type

/** One example of each edit kind, for `GET /v1/agent/actions?gate=aws`; a test checks that each one decodes. */
export const awsEditGuide: ReadonlyArray<GateEditGuideOf<AwsPolicyEdit>> = [
  ...ruleEditGuide<AwsPolicyEdit>({
    gate: "aws",
    scope: "account is a twelve-digit account id, aws or *; region takes an exact value, prefix* or *; resource is an ARN, optionally ending in *, or *; when.baseModel is an exact Bedrock base model id without a CRIS prefix or wildcard",
    addRule: { _tag: "AddRule", rule: { action: "object.read", resource: "arn:aws:s3:::web-assets/*", mode: "allow" } },
    removeRule: { _tag: "RemoveRule", rule: { action: "secret.read", account: "123456789012", mode: "ask" } },
    setGrantCap: { _tag: "SetGrantCap", override: { action: "object.read", cap: { minutes: 15, uses: 5 } } },
    removeGrantCap: { _tag: "RemoveGrantCap", action: "object.read" },
  }),
  {
    kind: "MapCredential",
    summary:
      "give one AWS credential this machine holds, and the policy does not map yet, its account; it must be the proposal's only edit, and scro checks the account with AWS STS. Only the person changes or removes a mapping",
    example: { _tag: "MapCredential", credential: "aws-main", account: "123456789012" },
  },
]

/** A proposal's edits: 1 to 50. */
export const AwsProposalChange = Schema.Array(AwsPolicyEdit).check(Schema.isMinLength(1), Schema.isMaxLength(50))

const sameJson = (a: object, b: object): boolean => {
  const x = canonicalJson(a)
  return Result.isSuccess(x) && Result.getOrUndefined(canonicalJson(b)) === x.success
}

interface Draft {
  rules: Array<AwsRule>
  grantCaps: Array<typeof AwsGrantCapOverride.Type>
  credentials: ReadonlyArray<CredentialAccount> | undefined
}

const applyEdit = (draft: Draft, edit: AwsPolicyEdit): string | undefined => {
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
    case "MapCredential": {
      const entry = draft.credentials?.find((c) => c.credential === edit.credential)
      if (entry !== undefined) {
        return `the policy already maps ${edit.credential} to account ${entry.account}. Only the person changes or removes a mapping, on the policy page`
      }
      draft.credentials = [...(draft.credentials ?? []), { credential: edit.credential, account: edit.account }]
      return undefined
    }
  }
}

/**
 * The policy `edits` make of `policy`. Fails when an edit does not apply or
 * the result is not a valid policy, such as a rule that loosens a locked
 * action. A `MapCredential` applies only as the one edit.
 */
export const applyAwsEdits = (policy: AwsPolicy, edits: ReadonlyArray<AwsPolicyEdit>): Result.Result<AwsPolicy, EditConflict> => {
  const mapping = edits.length > 1 ? edits.findIndex((edit) => edit._tag === "MapCredential") : -1
  if (mapping >= 0) {
    return Result.fail(new EditConflict({ edit: mapping, message: "a credential mapping must be the proposal's only edit; propose it on its own" }))
  }
  const draft: Draft = { rules: [...policy.rules], grantCaps: [...policy.grantCaps], credentials: policy.credentials }
  for (const [index, edit] of edits.entries()) {
    const message = applyEdit(draft, edit)
    if (message !== undefined) return Result.fail(new EditConflict({ edit: index, message }))
  }
  return Result.mapError(
    Schema.decodeUnknownResult(AwsPolicy)({
      rules: draft.rules,
      grantCaps: draft.grantCaps,
      ...(draft.credentials === undefined ? {} : { credentials: draft.credentials }),
      ...(policy.payloadVisibility === undefined ? {} : { payloadVisibility: policy.payloadVisibility }),
    }),
    (error) => new EditConflict({ edit: null, message: error.message }),
  )
}

const scopeText = (rule: AwsRule): string => {
  const parts = [
    rule.account === undefined ? [] : [`account ${rule.account}`],
    rule.region === undefined ? [] : [`region ${rule.region}`],
    rule.resource === undefined ? [] : [`resource ${rule.resource}`],
    Object.entries(rule.when ?? {}).map(([key, value]) => `${key} ${value}`),
  ].flat()
  return parts.length === 0 ? "any target" : revealInvisible(parts.join(", "))
}

/** One AWS rule in one line: `allow ssm.run on document MyDoc, instance i-1`. */
export const awsRuleText = (rule: AwsRule): string => `${rule.mode} ${revealInvisible(rule.action)} on ${scopeText(rule)}`

/** One edit in one line, for the agent and the proposal page. */
export const awsEditText = (edit: AwsPolicyEdit): string => {
  switch (edit._tag) {
    case "AddRule":
    case "RemoveRule":
      return `${edit._tag} ${awsRuleText(edit.rule)}`
    case "SetGrantCap": {
      const { cap } = edit.override
      return `SetGrantCap ${edit.override.action} ${cap === "none" ? "no grant" : `${cap.minutes} min, ${cap.uses} uses`}`
    }
    case "RemoveGrantCap":
      return `RemoveGrantCap ${edit.action}`
    case "MapCredential":
      return `MapCredential ${edit.credential} to account ${edit.account}`
  }
}

/**
 * The edits of a proposal that change nothing about what `policy`, the
 * proposal applied to `inForce`, decides: without the edit every mode, grant
 * cap and credential stays as it is. The comparisons share `work`, one
 * request's budget (spar-06 §1); an edit the budget leaves no room to check
 * is not listed.
 */
export const awsEditsWithoutEffect = (
  inForce: AwsPolicy,
  policy: AwsPolicy,
  edits: ReadonlyArray<AwsPolicyEdit>,
  work: number = maxAwsDiffWork,
): ReadonlyArray<number> => {
  const each = Math.floor(work / Math.max(1, edits.length))
  return edits.flatMap((_, index) => {
    const without = applyAwsEdits(
      inForce,
      edits.filter((__, i) => i !== index),
    )
    if (Result.isFailure(without)) return []
    if (diffAwsGrantCaps(without.success, policy).length > 0 || diffAwsCredentials(without.success, policy).length > 0) return []
    const modes = diffAwsModes(without.success, policy, each)
    return modes !== undefined && modes.length === 0 ? [index] : []
  })
}

const awsFoldedConditions: ReadonlySet<string> = new Set(["role", "user", "group", "policy"])

const awsShadows = makeShadowChecker(
  awsPolicyRules,
  [
    { field: "account", read: (r) => r.account, rankIndex: 1 },
    agentDimension<AwsRule>(),
    { field: "region", read: (r) => r.region, rankIndex: 3 },
    { field: "resource", read: (r) => r.resource, rankIndex: 4 },
    ...awsConditionKeys.map(
      (key, idx): RuleDimension<AwsRule> => ({
        field: `when.${key}`,
        read: (r) => r.when?.[key],
        rankIndex: 5 + idx,
        caseInsensitive: awsFoldedConditions.has(key),
      }),
    ),
    { field: "when.baseModel", read: (r) => r.when?.baseModel, rankIndex: 5 + awsConditionKeys.length, starCoversUndefined: false },
  ],
  awsRuleText,
)

export const awsShadowWarnings = awsShadows.shadowWarnings
export const awsShadowedAddedRules = awsShadows.shadowedAddedRules
