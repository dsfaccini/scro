/**
 * AWS grants (`gate/docs/design/aws-gate.md` §6, "Grants"; C31), over the
 * generic bounds and spending of `../grant.ts`.
 *
 * A grant's scope is the agent, the action, the SDK operation, the account
 * the credential map gives the credential, the targets, each with its name,
 * ARN, account and region, and the classifier's facts of the action the
 * person approved (`awsFactsCovered`). Its width says how many targets it
 * keeps:
 *
 * - `exact`: the same operation on the same targets, account and owner.
 * - `keyPrefix`: the same, but any key under the approved key's parent, the
 *   key through its last `/`. Only `object.put`, `object.read` and
 *   `bedrock.async_invoke` (its output URI) get it, and only for a key with a
 *   `/`, so no width reaches a whole bucket. Deletes get no `keyPrefix`.
 *
 * An `object.put` grant from one of the calls that upload an object
 * (`uploadOperations`) says so in its scope (`operationMatch: "upload"`) and
 * covers the others too, since one file is many calls
 * (C-aws-s3-upload-grants).
 *
 * An EC2 grant keeps every setting of the request, not only its targets
 * (`AwsActionFacts.settings`; C-aws-ec2-grant-settings).
 *
 * Fail closed: an action needs a grant cap; a delete that bypasses
 * governance retention gets none (C69); a grant needs the credential's
 * account, so a credential the map names no account for gets none; an S3
 * action needs its bucket and key, and the bucket's owner, which the request
 * names or a lookup just confirmed on S3, must be the credential's account
 * (the S3 owner rule); a target named `*`, a
 * filtered `BatchGetSecretValue`, gets none, and so does an action whose
 * targets a selector picks.
 */
import { Result, Schema } from "effect"
import { utf8 } from "../digest"
import {
  coveringGrantsWith,
  fitsCap,
  GrantError,
  grantGroupContains,
  grantGroupMatches,
  GrantLimit,
  grantSchema,
  grantStatus,
  type GrantUse,
  groupOf,
} from "../grant"
import { canonicalJson } from "../intent"
import { renderBounds } from "../render-model"
import { type AwsActionName, ec2GrantActions } from "./actions"
import { bedrockTargetBaseModel, isBedrockComposableAction } from "./bedrock"
import { type AwsTargetKind } from "./classify"
import {
  AccountId,
  AwsActionNameSchema,
  type AwsCallAction,
  type AwsDecision,
  AwsCredentialKey,
  awsGrantCapFor,
  awsTargetKinds,
  type AwsPolicy,
  targetAccount,
  verifiedBucketOwner,
} from "./policy"

/**
 * Grant widths offered on AWS approvals.
 * - `exact` / `keyPrefix`: existing widths across AWS grantable actions.
 * - `exactAnyOp`, `exactAnyRegion`, `baseModel`, `baseModelAnyRegion`,
 *   `anyModel`, `anyModelAnyRegion`: composable AWS Bedrock widths (strictly
 *   <= 7 choices per approval, within iOS v1.0 `renderBounds.choices = 8`).
 */
export const AwsGrantWidth = Schema.Literals([
  "exact",
  "keyPrefix",
  "exactAnyOp",
  "exactAnyRegion",
  "baseModel",
  "baseModelAnyRegion",
  "anyModel",
  "anyModelAnyRegion",
])
export type AwsGrantWidth = typeof AwsGrantWidth.Type

export const AwsModelMatch = Schema.Literals(["exact", "baseModel", "any"])
export type AwsModelMatch = typeof AwsModelMatch.Type

export const AwsRegionMatch = Schema.Literals(["exact", "any"])
export type AwsRegionMatch = typeof AwsRegionMatch.Type

/** `upload`: any of `uploadOperations`, on an `object.put` grant only. */
export const AwsOperationMatch = Schema.Literals(["exact", "upload", "anyAction"])
export type AwsOperationMatch = typeof AwsOperationMatch.Type

/** The calls that put one object by itself or in parts, which an upload grant covers together. No copy: its source is another object. */
export const uploadOperations: ReadonlyArray<string> = [
  "PutObject",
  "CreateMultipartUpload",
  "UploadPart",
  "CompleteMultipartUpload",
  "AbortMultipartUpload",
]

const isUpload = (action: AwsActionName, operation: string): boolean => action === "object.put" && uploadOperations.includes(operation)

/** Canonical matcher triple implied by each grant width; an upload's `exact` or `keyPrefix` scope matches operations by `upload` instead. */
export const widthMatchers = (
  width: AwsGrantWidth,
): { readonly modelMatch: AwsModelMatch; readonly regionMatch: AwsRegionMatch; readonly operationMatch: AwsOperationMatch } => {
  switch (width) {
    case "exact":
    case "keyPrefix":
      return { modelMatch: "exact", regionMatch: "exact", operationMatch: "exact" }
    case "exactAnyOp":
      return { modelMatch: "exact", regionMatch: "exact", operationMatch: "anyAction" }
    case "exactAnyRegion":
      return { modelMatch: "exact", regionMatch: "any", operationMatch: "anyAction" }
    case "baseModel":
      return { modelMatch: "baseModel", regionMatch: "exact", operationMatch: "anyAction" }
    case "baseModelAnyRegion":
      return { modelMatch: "baseModel", regionMatch: "any", operationMatch: "anyAction" }
    case "anyModel":
      return { modelMatch: "any", regionMatch: "exact", operationMatch: "anyAction" }
    case "anyModelAnyRegion":
      return { modelMatch: "any", regionMatch: "any", operationMatch: "anyAction" }
  }
}

/** Fail-closed effective matchers: every absent optional matcher defaults to `"exact"` (C1). */
export const effectiveMatchers = (
  scope: Pick<AwsGrantScope, "modelMatch" | "regionMatch" | "operationMatch">,
): { readonly modelMatch: AwsModelMatch; readonly regionMatch: AwsRegionMatch; readonly operationMatch: AwsOperationMatch } => ({
  modelMatch: scope.modelMatch ?? "exact",
  regionMatch: scope.regionMatch ?? "exact",
  operationMatch: scope.operationMatch ?? "exact",
})

/** A target as an intent (and exact grant) keeps it: both `name` and `region` required. */
export const AwsGrantTarget = Schema.Struct({
  name: Schema.String,
  arn: Schema.optionalKey(Schema.String),
  /** Absent: the account is unknown, as for a foundation model's ARN. */
  account: Schema.optionalKey(AccountId),
  region: Schema.String,
})
export type AwsGrantTarget = typeof AwsGrantTarget.Type

/**
 * A target inside a composable grant scope: `name`, `arn` and `region` may be
 * omitted strictly according to the target-retention invariant (e.g. omitting
 * `targets.model.name` when `modelMatch` is `baseModel`/`any`, omitting
 * `region` when `regionMatch` is `any`).
 */
export const AwsGrantScopeTarget = Schema.Struct({
  name: Schema.optionalKey(Schema.String),
  arn: Schema.optionalKey(Schema.String),
  account: Schema.optionalKey(AccountId),
  region: Schema.optionalKey(Schema.String),
})
export type AwsGrantScopeTarget = typeof AwsGrantScopeTarget.Type

const grantTarget = Schema.optionalKey(AwsGrantTarget)
const grantScopeTarget = Schema.optionalKey(AwsGrantScopeTarget)

/** What the classifier says of one action beyond its targets (`AwsActionFacts`), as an intent signs it and a grant keeps it. */
export const AwsActionFactsSchema = Schema.Struct({
  createsOnly: Schema.optionalKey(Schema.Boolean),
  unplacedRole: Schema.optionalKey(Schema.String),
  bypassesGovernance: Schema.optionalKey(Schema.Literal(true)),
  decrypts: Schema.optionalKey(Schema.Literal(true)),
  versionId: Schema.optionalKey(Schema.String),
  versionStage: Schema.optionalKey(Schema.String),
  recursive: Schema.optionalKey(Schema.Literal(true)),
  parameterFilters: Schema.optionalKey(Schema.Array(Schema.String)),
  parameterVersion: Schema.optionalKey(Schema.String),
  selectorKinds: Schema.optionalKey(Schema.Array(Schema.Literals(awsTargetKinds))),
  dryRun: Schema.optionalKey(Schema.Literal(true)),
  settings: Schema.optionalKey(Schema.Array(Schema.String)),
})
export type AwsActionFactsSchema = typeof AwsActionFactsSchema.Type

export const AwsGrantTargets = Schema.Struct({
  bucket: grantTarget,
  command: grantTarget,
  destination: grantTarget,
  document: grantTarget,
  group: grantTarget,
  guardrail: grantTarget,
  image: grantTarget,
  instance: grantTarget,
  job: grantTarget,
  key: grantTarget,
  keyPair: grantTarget,
  logGroup: grantTarget,
  model: grantTarget,
  parameter: grantTarget,
  policy: grantTarget,
  provider: grantTarget,
  resource: grantTarget,
  role: grantTarget,
  secret: grantTarget,
  securityGroup: grantTarget,
  setting: grantTarget,
  snapshot: grantTarget,
  subnet: grantTarget,
  user: grantTarget,
  volume: grantTarget,
  vpc: grantTarget,
  window: grantTarget,
})
export type AwsGrantTargets = typeof AwsGrantTargets.Type

export const AwsGrantScopeTargets = Schema.Struct({
  bucket: grantScopeTarget,
  command: grantTarget,
  destination: grantTarget,
  document: grantTarget,
  group: grantTarget,
  guardrail: grantScopeTarget,
  image: grantTarget,
  instance: grantTarget,
  job: grantTarget,
  key: grantScopeTarget,
  keyPair: grantTarget,
  logGroup: grantTarget,
  model: grantScopeTarget,
  parameter: grantTarget,
  policy: grantTarget,
  provider: grantTarget,
  resource: grantTarget,
  role: grantTarget,
  secret: grantTarget,
  securityGroup: grantTarget,
  setting: grantTarget,
  snapshot: grantTarget,
  subnet: grantTarget,
  user: grantTarget,
  volume: grantTarget,
  vpc: grantTarget,
  window: grantTarget,
})
export type AwsGrantScopeTargets = typeof AwsGrantScopeTargets.Type

export const AwsGrantScope = Schema.Struct({
  agentId: Schema.NonEmptyString,
  groupId: Schema.optionalKey(Schema.NonEmptyString),
  action: AwsActionNameSchema,
  /** The SDK operation that opened the approval. */
  operation: Schema.NonEmptyString,
  /** The account the credential map gives the credential, which every S3 owner must equal. */
  account: AccountId,
  /** The key pair the approved request went out with. Absent on a grant from before grants kept it, which covers nothing. */
  credential: Schema.optionalKey(AwsCredentialKey),
  width: AwsGrantWidth,
  /** Optional additive matchers (absent defaults fail-closed to `"exact"`). */
  modelMatch: Schema.optionalKey(AwsModelMatch),
  /** Required iff `modelMatch === "baseModel"`. */
  baseModel: Schema.optionalKey(Schema.NonEmptyString),
  regionMatch: Schema.optionalKey(AwsRegionMatch),
  operationMatch: Schema.optionalKey(AwsOperationMatch),
  /** Retained targets per width and matcher target-retention invariants. */
  targets: AwsGrantScopeTargets,
  /** For `keyPrefix`: the approved key through its last `/`. */
  keyPrefix: Schema.optionalKey(Schema.NonEmptyString),
  /** The approved action's facts, which each covered call's must stay within (`awsFactsCovered`). */
  facts: AwsActionFactsSchema,
  limit: GrantLimit,
}).check(
  Schema.makeFilter((scope) => {
    if ((scope.width === "keyPrefix") !== (scope.keyPrefix !== undefined) || (scope.width === "keyPrefix" && scope.targets.key !== undefined)) {
      return "a keyPrefix grant names a key prefix and no key; an exact one names no prefix"
    }
    const want = widthMatchers(scope.width)
    const got = effectiveMatchers(scope)
    const upload = got.operationMatch === "upload" && want.operationMatch === "exact" && isUpload(scope.action, scope.operation)
    if (got.modelMatch !== want.modelMatch || got.regionMatch !== want.regionMatch || (got.operationMatch !== want.operationMatch && !upload)) {
      return `grant matchers do not match width ${scope.width}`
    }
    if ((got.modelMatch === "baseModel") !== (scope.baseModel !== undefined)) {
      return "a baseModel grant names baseModel and no other width does"
    }
    if ((got.modelMatch === "baseModel" || got.modelMatch === "any") && (scope.targets.model?.name !== undefined || scope.targets.model?.arn !== undefined)) {
      return "a baseModel or any model grant must omit targets.model.name and targets.model.arn"
    }
    if ((got.modelMatch === "baseModel" || got.modelMatch === "any") && got.regionMatch === "any" && scope.targets.model !== undefined) {
      return "a widened model grant with any region must omit targets.model"
    }
    if (got.regionMatch === "any" && (scope.targets.model?.region !== undefined || scope.targets.model?.arn !== undefined)) {
      return "an any region grant must omit targets.model.region and targets.model.arn"
    }
    if (got.regionMatch === "any" && (scope.targets.guardrail?.region !== undefined || scope.targets.bucket?.region !== undefined || scope.targets.key?.region !== undefined)) {
      return "an any region grant must omit region on guardrail, bucket and key targets"
    }
    if (got.modelMatch === "exact" && scope.targets.model !== undefined && scope.targets.model.name === undefined) {
      return "an exact model grant with targets.model must keep targets.model.name"
    }
    if (got.regionMatch === "exact" && scope.targets.model !== undefined && scope.targets.model.region === undefined) {
      return "an exact region grant with targets.model must keep targets.model.region"
    }
    if (ec2GrantActions.includes(scope.action) && (scope.facts.settings === undefined || scope.facts.settings.length === 0)) {
      return "an EC2 grant must pin the request's settings"
    }
    return undefined
  }),
)
export type AwsGrantScope = typeof AwsGrantScope.Type

export const AwsGrant = grantSchema(AwsGrantScope)
export type AwsGrant = typeof AwsGrant.Type

/** The actions on S3 objects: their grants need a bucket and a key, under the S3 owner rule. */
const objectActions: ReadonlyArray<AwsActionName> = ["object.put", "object.read", "object.delete", "bedrock.async_invoke"]

/** The actions a `keyPrefix` grant may cover (C31): never a delete. */
const keyPrefixActions: ReadonlyArray<AwsActionName> = ["object.put", "object.read", "bedrock.async_invoke"]

/** The Bedrock widths offered per action (both strictly <= 7 choices, within iOS v1.0 `renderBounds.choices = 8`). */
const bedrockInvokeWidths: ReadonlyArray<AwsGrantWidth> = [
  "exact",
  "exactAnyOp",
  "exactAnyRegion",
  "baseModel",
  "baseModelAnyRegion",
  "anyModel",
  "anyModelAnyRegion",
]
const bedrockAsyncInvokeWidths: ReadonlyArray<AwsGrantWidth> = [
  "exact",
  "keyPrefix",
  "exactAnyRegion",
  "baseModel",
  "baseModelAnyRegion",
  "anyModel",
  "anyModelAnyRegion",
]

/** The key through its last `/`, or `undefined` for a key with none. */
export const keyParent = (key: string): string | undefined => {
  const slash = key.lastIndexOf("/")
  return slash < 0 ? undefined : key.slice(0, slash + 1)
}

/** The account that owns an object action's bucket: the one the request names, else the one a lookup confirmed. */
const bucketOwner = (action: AwsCallAction): string | undefined =>
  action.targets.bucket === undefined ? undefined : (targetAccount(action.targets.bucket, action.call) ?? verifiedBucketOwner(action))

const indefinite = (word: string): string => (/^[aeiou]/i.test(word) ? `an ${word}` : `a ${word}`)

/** Budget for the action-owned fields of a grant scope, reserving headroom for agent, group, credential and limit within `renderBounds.grantScope`. */
const maxActionScopeBytes = renderBounds.grantScope - 512

const scopeSizeIssue = (action: AwsCallAction, width: AwsGrantWidth): string | undefined => {
  const prefix = width === "keyPrefix" ? keyParent(action.targets.key?.name ?? "") : undefined
  const payload = canonicalJson({
    action: action.action,
    operation: action.call.operation,
    targets: keptTargets(action, width),
    ...(prefix === undefined ? {} : { keyPrefix: prefix }),
    facts: action.facts,
  })
  return Result.isFailure(payload) || utf8(payload.success).length > maxActionScopeBytes
    ? "this request's grant scope is too long to sign"
    : undefined
}

/** Why `action` can get no grant of this width, or `undefined` when it can. The cap is checked apart. */
export const awsGrantWidthIssue = (action: AwsCallAction, width: AwsGrantWidth): string | undefined => {
  const { call, targets } = action
  if (call.credentialAccount === undefined) {
    return "the policy maps no account to this call's credential, and a grant keeps the account; map it on the policy page"
  }
  if (action.unresolved.length > 0) return `a grant needs every target of ${action.action}`
  if (action.facts.bypassesGovernance === true) return "a delete that bypasses governance retention gets no grant: each needs its own approval"
  if (Object.values(targets).some((t) => t?.name === "*")) return `${action.action} names no single target, so it gets no grant`
  if ((action.facts.selectorKinds ?? []).length > 0) return `${action.action} picks targets by a selector the request does not name, so it gets no grant`
  if (objectActions.includes(action.action)) {
    if (targets.bucket === undefined || targets.key === undefined) return `${indefinite(action.action)} grant needs the bucket and key, and this request names no object`
    const owner = bucketOwner(action)
    if (owner !== call.credentialAccount) {
      const checked = owner === undefined && call.serviceModel === "s3" ? "scro could not confirm it with s3:GetBucketAcl, so " : ""
      return `${indefinite(action.action)} grant needs the bucket's expected owner to be the credential's account ${call.credentialAccount}; ${checked}send the request with x-amz-expected-bucket-owner`
    }
  }
  if (ec2GrantActions.includes(action.action) && action.facts.settings === undefined) {
    return `${indefinite(action.action)} grant repeats one request with the same settings, and scro cannot pin this one: it opens a port to the internet, carries a secret such as user data, launches from a launch template or an SSM parameter, names an S3 bucket or a URL, names several targets, or is too long`
  }
  if (call.credentialKey === undefined) {
    return "this approval does not say which key pair sent the request, and a grant keeps the key pair; send the request again"
  }
  if (width === "exact") return scopeSizeIssue(action, width)
  if (width === "keyPrefix") {
    if (!keyPrefixActions.includes(action.action)) return `${action.action} gets an exact grant only`
    return keyParent(targets.key?.name ?? "") === undefined
      ? "the key has no /, so a key prefix would cover the whole bucket"
      : scopeSizeIssue(action, width)
  }
  // Composable Bedrock widths are strictly limited to non-destructive Bedrock inference actions (C5).
  if (!isBedrockComposableAction(action.action)) return `${action.action} gets no composable Bedrock width`
  if (action.action === "bedrock.async_invoke" && width === "exactAnyOp") {
    return "bedrock.async_invoke has a single operation and does not offer exactAnyOp"
  }
  const m = widthMatchers(width)
  if (m.modelMatch === "baseModel" || m.modelMatch === "any") {
    if (targets.model === undefined) {
      return "a model-widened grant requires a model target and never applies to guardrail-only calls"
    }
    if (m.modelMatch === "baseModel" && bedrockTargetBaseModel(targets.model) === undefined) {
      return "this model identifier does not map to a verified Bedrock base model"
    }
  }
  return scopeSizeIssue(action, width)
}

const keptTarget = (action: AwsCallAction, kind: AwsTargetKind, width: AwsGrantWidth): AwsGrantScopeTarget | undefined => {
  const target = action.targets[kind]
  if (target === undefined) return undefined
  const m = widthMatchers(width)
  const account = (kind === "bucket" || kind === "key") && objectActions.includes(action.action) ? bucketOwner(action) : targetAccount(target, action.call)
  if (kind === "model") {
    if (m.modelMatch === "any" && m.regionMatch === "any") return undefined
    if (m.modelMatch === "baseModel" && m.regionMatch === "any") return undefined
    if (m.modelMatch === "any") {
      return { region: target.region }
    }
    if (m.modelMatch === "baseModel") {
      return {
        ...(account === undefined ? {} : { account }),
        region: target.region,
      }
    }
    if (m.regionMatch === "any") {
      return {
        name: target.name,
        ...(account === undefined ? {} : { account }),
      }
    }
    return {
      name: target.name,
      ...(target.arn === undefined ? {} : { arn: target.arn }),
      ...(account === undefined ? {} : { account }),
      region: target.region,
    }
  }
  if ((kind === "guardrail" || kind === "bucket" || kind === "key") && m.regionMatch === "any") {
    return {
      name: target.name,
      ...(account === undefined ? {} : { account }),
    }
  }
  return {
    name: target.name,
    ...(target.arn === undefined ? {} : { arn: target.arn }),
    ...(account === undefined ? {} : { account }),
    region: target.region,
  }
}

const kinds = (targets: object): ReadonlyArray<AwsTargetKind> => awsTargetKinds.filter((k) => Object.hasOwn(targets, k))

/** The targets a grant of `width` keeps. */
const keptTargets = (action: AwsCallAction, width: AwsGrantWidth): AwsGrantScopeTargets => {
  const out: Record<string, AwsGrantScopeTarget | undefined> = {}
  for (const kind of kinds(action.targets)) {
    if (width === "keyPrefix" && kind === "key") continue
    const kept = keptTarget(action, kind, width)
    if (kept !== undefined) out[kind] = kept
  }
  return out
}

/**
 * The scope the approval page offers at `width`, with no policy check;
 * `undefined` when the width does not fit the action.
 */
export const awsGrantScopeOf = (options: {
  readonly agentId: string
  readonly groupId?: string | undefined
  readonly action: AwsCallAction
  readonly limit: GrantLimit
  readonly width: AwsGrantWidth
}): AwsGrantScope | undefined => {
  const { agentId, groupId, action, limit, width } = options
  const { credentialAccount: account, credentialKey: credential } = action.call
  if (account === undefined || credential === undefined || awsGrantWidthIssue(action, width) !== undefined) return undefined
  const prefix = width === "keyPrefix" ? keyParent(action.targets.key?.name ?? "") : undefined
  const m = widthMatchers(width)
  const baseModel = m.modelMatch === "baseModel" ? bedrockTargetBaseModel(action.targets.model) : undefined
  if (m.modelMatch === "baseModel" && baseModel === undefined) return undefined
  const operationMatch = isUpload(action.action, action.call.operation) ? "upload" : m.operationMatch
  const scope: AwsGrantScope = {
    agentId,
    ...(groupId === undefined ? {} : { groupId }),
    action: action.action,
    operation: action.call.operation,
    account,
    credential,
    width,
    ...(m.modelMatch === "exact" ? {} : { modelMatch: m.modelMatch }),
    ...(baseModel === undefined ? {} : { baseModel }),
    ...(m.regionMatch === "exact" ? {} : { regionMatch: m.regionMatch }),
    ...(operationMatch === "exact" ? {} : { operationMatch }),
    targets: keptTargets(action, width),
    ...(prefix === undefined ? {} : { keyPrefix: prefix }),
    facts: action.facts,
    limit,
  }
  const text = canonicalJson(scope)
  return Result.isFailure(text) || utf8(text.success).length > renderBounds.grantScope ? undefined : scope
}

/** The widths the approval page offers, narrowest first: each the action fits, under a cap other than `none`. */
export const offeredAwsGrantWidths = (policy: Pick<AwsPolicy, "grantCaps">, action: AwsCallAction): ReadonlyArray<AwsGrantWidth> => {
  const candidates: ReadonlyArray<AwsGrantWidth> =
    action.action === "bedrock.invoke"
      ? bedrockInvokeWidths
      : action.action === "bedrock.async_invoke"
        ? bedrockAsyncInvokeWidths
        : ["exact", "keyPrefix"]
  return candidates.filter((w) => awsGrantCapFor(policy, action.action, w) !== "none" && awsGrantWidthIssue(action, w) === undefined)
}

/** A grant scope for an approved action, checked against the policy: a cap, a limit under it, and a width the action fits. */
export const awsGrantScopeFor = (
  policy: Pick<AwsPolicy, "grantCaps">,
  options: { readonly agentId: string; readonly groupId?: string | undefined; readonly action: AwsCallAction; readonly limit: GrantLimit; readonly width: AwsGrantWidth },
): Result.Result<AwsGrantScope, GrantError> => {
  const { action, limit, width } = options
  const cap = awsGrantCapFor(policy, action.action, width)
  if (cap === "none") return Result.fail(new GrantError({ reason: "not-grantable", message: `${action.action} cannot be granted` }))
  const issue = awsGrantWidthIssue(action, width)
  if (issue !== undefined) return Result.fail(new GrantError({ reason: "not-grantable", message: issue }))
  if (!fitsCap(limit, cap)) {
    return Result.fail(
      new GrantError({ reason: "cap-exceeded", message: `${action.action} grants at width ${width} are capped at ${cap.minutes} min and ${cap.uses} uses` }),
    )
  }
  const scope = awsGrantScopeOf(options)
  return scope === undefined ? Result.fail(new GrantError({ reason: "not-grantable", message: `${action.action} cannot be granted` })) : Result.succeed(scope)
}

/**
 * The grant the person signed, checked against the policy in force: a
 * scope whose canonical text equals what `awsGrantScopeFor` builds for its
 * width and limit, as `checkedGrant` does for GitHub. Anything else fails.
 */
export const checkedAwsGrant = (
  policy: Pick<AwsPolicy, "grantCaps">,
  options: { readonly agentId: string; readonly instanceId?: string | undefined; readonly action: AwsCallAction },
  scope: AwsGrantScope,
  signedText: string,
): Result.Result<AwsGrantScope, GrantError> => {
  if (scope.groupId !== undefined && scope.groupId !== groupOf(options.instanceId)) {
    return Result.fail(new GrantError({ reason: "scope-mismatch", message: "the grant names another session or group" }))
  }
  return Result.flatMap(awsGrantScopeFor(policy, { ...options, groupId: scope.groupId, limit: scope.limit, width: scope.width }), (expected) =>
    Result.getOrUndefined(canonicalJson(expected)) === signedText
      ? Result.succeed(expected)
      : Result.fail(new GrantError({ reason: "scope-mismatch", message: "the grant is not one the policy in force offers for this approval" })),
  )
}

/** Whether both name one sealed key pair. A side without one matches nothing, so a grant from before grants kept the key covers no call. */
const sameKey = (a: AwsCredentialKey | undefined, b: AwsCredentialKey | undefined): boolean =>
  a !== undefined && b !== undefined && a.id === b.id && a.stamp === b.stamp

const sameTarget = (a: AwsGrantScopeTarget | undefined, b: AwsGrantScopeTarget | undefined): boolean =>
  a === undefined || b === undefined
    ? a === b
    : a.name === b.name && a.arn === b.arn && a.account === b.account && a.region === b.region

/**
 * Whether a call's facts stay within those the grant kept (spar-13 §1.1,
 * spar-14 §2.2). Three facts may only narrow: a grant from a put that
 * creates only covers only such puts, while one from a put that may replace
 * also covers a create; one from a read that does not decrypt covers only
 * such reads; one from a path read of one level covers only such reads.
 * Every other fact, a version and a path read's filters among them, must be
 * equal, so a fact added later fails closed.
 */
export const awsFactsCovered = (granted: AwsActionFactsSchema, call: AwsActionFactsSchema): boolean => {
  const { createsOnly: grantedCreates, decrypts: grantedDecrypts, recursive: grantedRecursive, ...grantedRest } = granted
  const { createsOnly: callCreates, decrypts: callDecrypts, recursive: callRecursive, ...callRest } = call
  if (grantedCreates === true && callCreates !== true) return false
  if (grantedDecrypts !== true && callDecrypts === true) return false
  if (grantedRecursive !== true && callRecursive === true) return false
  const rest = (facts: object) => Result.getOrUndefined(canonicalJson(facts))
  const text = rest(grantedRest)
  return text !== undefined && text === rest(callRest)
}

/**
 * Whether an active grant covers one action: same agent, action, credential
 * account, key pair (credential id and stamp), operation (any upload call when `operationMatch === "upload"`,
 * any when `"anyAction"`), a width the
 * action still fits (including S3 owner rule and model requirement), the
 * grant within the policy's current per-width cap, matching retained targets,
 * `baseModel` when `modelMatch === "baseModel"`, a `keyPrefix` grant's key
 * under its prefix, and facts within the grant's.
 */
export const awsGrantCovers = (
  policy: Pick<AwsPolicy, "grantCaps">,
  grant: AwsGrant,
  request: { readonly agentId: string; readonly instanceId?: string | undefined; readonly action: AwsCallAction; readonly now: number },
): boolean => {
  const { scope } = grant
  const { action } = request
  const m = effectiveMatchers(scope)
  if (
    grantStatus(grant, request.now) !== "active" ||
    !fitsCap(scope.limit, awsGrantCapFor(policy, scope.action, scope.width)) ||
    scope.agentId.toLowerCase() !== request.agentId.toLowerCase() ||
    !grantGroupMatches(scope.groupId, request.instanceId) ||
    scope.action !== action.action ||
    (m.operationMatch === "exact" && scope.operation !== action.call.operation) ||
    (m.operationMatch === "upload" && !isUpload(action.action, action.call.operation)) ||
    scope.account !== action.call.credentialAccount ||
    !sameKey(scope.credential, action.call.credentialKey) ||
    awsGrantWidthIssue(action, scope.width) !== undefined ||
    !awsFactsCovered(scope.facts, action.facts)
  ) {
    return false
  }
  if (m.modelMatch === "baseModel") {
    if (scope.baseModel === undefined || bedrockTargetBaseModel(action.targets.model) !== scope.baseModel) {
      return false
    }
  } else if (m.modelMatch === "any" && action.targets.model === undefined) {
    return false
  }
  const kept = keptTargets(action, scope.width)
  const all = new Set([...kinds(kept), ...kinds(scope.targets)])
  if (![...all].every((kind) => sameTarget(kept[kind], scope.targets[kind]))) return false
  return scope.keyPrefix === undefined || (action.targets.key?.name.startsWith(scope.keyPrefix) ?? false)
}

/** The grant uses that turn an `ask` decision into an `allow`, or `undefined` (`coveringGrantsWith`). */
export const coveringAwsGrants = (
  policy: Pick<AwsPolicy, "grantCaps">,
  decision: AwsDecision,
  grants: ReadonlyArray<AwsGrant>,
  request: { readonly agentId: string; readonly instanceId?: string | undefined; readonly now: number },
): ReadonlyArray<GrantUse> | undefined =>
  coveringGrantsWith((grant: AwsGrant, action: AwsCallAction) => awsGrantCovers(policy, grant, { ...request, action }), decision, grants)

const targetCoveredBy = (
  outer: AwsGrantScopeTarget | undefined,
  inner: AwsGrantScopeTarget | undefined,
  regionMatch: AwsRegionMatch,
): boolean => {
  if (outer === undefined || inner === undefined) return outer === inner
  if (outer.name !== inner.name || outer.account !== inner.account) return false
  if (regionMatch === "any") return true
  return outer.region === inner.region && outer.arn === inner.arn
}

/** Whether `outer` covers every request `inner` covers for AWS grants. */
export const awsGrantContains = (outer: AwsGrantScope, inner: AwsGrantScope): boolean => {
  const om = effectiveMatchers(outer)
  const im = effectiveMatchers(inner)
  if (
    outer.agentId.toLowerCase() !== inner.agentId.toLowerCase() ||
    !grantGroupContains(outer.groupId, inner.groupId) ||
    outer.action !== inner.action ||
    outer.account !== inner.account ||
    !sameKey(outer.credential, inner.credential) ||
    !awsFactsCovered(outer.facts, inner.facts)
  ) {
    return false
  }
  if (om.operationMatch === "exact" && (im.operationMatch !== "exact" || outer.operation !== inner.operation)) {
    return false
  }
  if (om.operationMatch === "upload" && im.operationMatch !== "upload" && !(im.operationMatch === "exact" && isUpload(inner.action, inner.operation))) {
    return false
  }
  if (om.regionMatch === "exact" && im.regionMatch !== "exact") {
    return false
  }
  // Check model axis containment.
  if (om.modelMatch === "any") {
    // An `anyModel` grant only covers inner grants that also require a model target.
    if (im.modelMatch === "exact" && inner.targets.model === undefined) return false
    if (om.regionMatch === "exact" && outer.targets.model?.region !== inner.targets.model?.region) return false
  } else if (om.modelMatch === "baseModel") {
    if (im.modelMatch === "any") return false
    if (im.modelMatch === "baseModel") {
      if (outer.baseModel !== inner.baseModel) return false
    } else {
      const innerBase = inner.targets.model === undefined ? undefined : bedrockTargetBaseModel({ name: inner.targets.model.name ?? "", ...(inner.targets.model.arn === undefined ? {} : { arn: inner.targets.model.arn }) })
      if (outer.baseModel === undefined || innerBase !== outer.baseModel) return false
    }
    if (om.regionMatch === "exact" && (outer.targets.model?.region !== inner.targets.model?.region || outer.targets.model?.account !== inner.targets.model?.account)) {
      return false
    }
  } else {
    if (im.modelMatch !== "exact") return false
    if (!targetCoveredBy(outer.targets.model, inner.targets.model, om.regionMatch)) return false
  }
  const all = new Set([...kinds(outer.targets), ...kinds(inner.targets)])
  if (outer.width === "keyPrefix" || inner.width === "keyPrefix") all.add("key")
  for (const kind of all) {
    if (kind === "model") continue
    if (kind === "key" && outer.width === "keyPrefix") {
      if (inner.width === "keyPrefix") {
        if (!(outer.keyPrefix !== undefined && inner.keyPrefix !== undefined && inner.keyPrefix.startsWith(outer.keyPrefix))) return false
      } else {
        if (!(outer.keyPrefix !== undefined && (inner.targets.key?.name?.startsWith(outer.keyPrefix) ?? false))) return false
      }
      continue
    }
    if (kind === "key" && inner.width === "keyPrefix") return false
    if (kind === "guardrail" || kind === "bucket" || kind === "key") {
      if (!targetCoveredBy(outer.targets[kind], inner.targets[kind], om.regionMatch)) return false
      continue
    }
    if (!sameTarget(outer.targets[kind], inner.targets[kind])) return false
  }
  return true
}
