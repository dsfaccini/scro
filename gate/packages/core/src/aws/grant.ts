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
 * Fail closed: an action needs a grant cap; a delete that bypasses
 * governance retention gets none (C69); a grant needs the credential's
 * account, so a credential the map names no account for gets none; an S3
 * action needs its bucket and key, and the bucket's expected owner must be
 * the credential's account (the S3 owner rule); a target named `*`, a
 * filtered `BatchGetSecretValue`, gets none, and so does an action whose
 * targets a selector picks.
 */
import { Result, Schema } from "effect"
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
import type { AwsActionName } from "./actions"
import { type AwsTargetKind } from "./classify"
import {
  AccountId,
  AwsActionNameSchema,
  type AwsCallAction,
  type AwsDecision,
  awsGrantCapFor,
  awsTargetKinds,
  type AwsPolicy,
  targetAccount,
} from "./policy"

export const AwsGrantWidth = Schema.Literals(["exact", "keyPrefix"])
export type AwsGrantWidth = typeof AwsGrantWidth.Type

/** A target as a grant keeps it. */
export const AwsGrantTarget = Schema.Struct({
  name: Schema.String,
  arn: Schema.optionalKey(Schema.String),
  /** Absent: the account is unknown, as for a foundation model's ARN. */
  account: Schema.optionalKey(AccountId),
  region: Schema.String,
})
export type AwsGrantTarget = typeof AwsGrantTarget.Type

const grantTarget = Schema.optionalKey(AwsGrantTarget)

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
})
export type AwsActionFactsSchema = typeof AwsActionFactsSchema.Type

export const AwsGrantTargets = Schema.Struct({
  bucket: grantTarget,
  command: grantTarget,
  destination: grantTarget,
  document: grantTarget,
  group: grantTarget,
  guardrail: grantTarget,
  instance: grantTarget,
  job: grantTarget,
  key: grantTarget,
  logGroup: grantTarget,
  model: grantTarget,
  parameter: grantTarget,
  policy: grantTarget,
  provider: grantTarget,
  role: grantTarget,
  secret: grantTarget,
  setting: grantTarget,
  user: grantTarget,
  window: grantTarget,
})
export type AwsGrantTargets = typeof AwsGrantTargets.Type

export const AwsGrantScope = Schema.Struct({
  agentId: Schema.NonEmptyString,
  groupId: Schema.optionalKey(Schema.NonEmptyString),
  action: AwsActionNameSchema,
  /** The SDK operation. */
  operation: Schema.NonEmptyString,
  /** The account the credential map gives the credential, which every S3 owner must equal. */
  account: AccountId,
  width: AwsGrantWidth,
  /** For `exact` every target; for `keyPrefix` all but the key. */
  targets: AwsGrantTargets,
  /** For `keyPrefix`: the approved key through its last `/`. */
  keyPrefix: Schema.optionalKey(Schema.NonEmptyString),
  /** The approved action's facts, which each covered call's must stay within (`awsFactsCovered`). */
  facts: AwsActionFactsSchema,
  limit: GrantLimit,
}).check(
  Schema.makeFilter((scope) =>
    (scope.width === "keyPrefix") === (scope.keyPrefix !== undefined) && !(scope.width === "keyPrefix" && scope.targets.key !== undefined)
      ? undefined
      : "a keyPrefix grant names a key prefix and no key; an exact one names no prefix",
  ),
)
export type AwsGrantScope = typeof AwsGrantScope.Type

export const AwsGrant = grantSchema(AwsGrantScope)
export type AwsGrant = typeof AwsGrant.Type

/** The actions on S3 objects: their grants need a bucket and a key, under the S3 owner rule. */
const objectActions: ReadonlyArray<AwsActionName> = ["object.put", "object.read", "object.delete", "bedrock.async_invoke"]

/** The actions a `keyPrefix` grant may cover (C31): never a delete. */
const keyPrefixActions: ReadonlyArray<AwsActionName> = ["object.put", "object.read", "bedrock.async_invoke"]

/** The key through its last `/`, or `undefined` for a key with none. */
export const keyParent = (key: string): string | undefined => {
  const slash = key.lastIndexOf("/")
  return slash < 0 ? undefined : key.slice(0, slash + 1)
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
    if (targets.bucket === undefined || targets.key === undefined) return `a ${action.action} grant needs the bucket and key, and this request names no object`
    if (targetAccount(targets.bucket, call) !== call.credentialAccount) {
      return `a ${action.action} grant needs the bucket's expected owner to be the credential's account ${call.credentialAccount}; send the request with x-amz-expected-bucket-owner`
    }
  }
  if (width === "exact") return undefined
  if (!keyPrefixActions.includes(action.action)) return `${action.action} gets an exact grant only`
  return keyParent(targets.key?.name ?? "") === undefined ? "the key has no /, so a key prefix would cover the whole bucket" : undefined
}

const keptTarget = (action: AwsCallAction, kind: AwsTargetKind): AwsGrantTarget | undefined => {
  const target = action.targets[kind]
  if (target === undefined) return undefined
  const account = targetAccount(target, action.call)
  return {
    name: target.name,
    ...(target.arn === undefined ? {} : { arn: target.arn }),
    ...(account === undefined ? {} : { account }),
    region: target.region,
  }
}

const kinds = (targets: object): ReadonlyArray<AwsTargetKind> => awsTargetKinds.filter((k) => Object.hasOwn(targets, k))

/** The targets a grant of `width` keeps. */
const keptTargets = (action: AwsCallAction, width: AwsGrantWidth): AwsGrantTargets => {
  const out: { -readonly [K in keyof AwsGrantTargets]: AwsGrantTargets[K] } = {}
  for (const kind of kinds(action.targets)) {
    if (width === "keyPrefix" && kind === "key") continue
    const kept = keptTarget(action, kind)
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
  const account = action.call.credentialAccount
  if (account === undefined || awsGrantWidthIssue(action, width) !== undefined) return undefined
  const prefix = width === "keyPrefix" ? keyParent(action.targets.key?.name ?? "") : undefined
  return {
    agentId,
    ...(groupId === undefined ? {} : { groupId }),
    action: action.action,
    operation: action.call.operation,
    account,
    width,
    targets: keptTargets(action, width),
    ...(prefix === undefined ? {} : { keyPrefix: prefix }),
    facts: action.facts,
    limit,
  }
}

/** The widths the approval page offers, `exact` first: each the action fits, under a cap other than `none`. */
export const offeredAwsGrantWidths = (policy: Pick<AwsPolicy, "grantCaps">, action: AwsCallAction): ReadonlyArray<AwsGrantWidth> =>
  awsGrantCapFor(policy, action.action) === "none" ? [] : AwsGrantWidth.literals.filter((w) => awsGrantWidthIssue(action, w) === undefined)

/** A grant scope for an approved action, checked against the policy: a cap, a limit under it, and a width the action fits. */
export const awsGrantScopeFor = (
  policy: Pick<AwsPolicy, "grantCaps">,
  options: { readonly agentId: string; readonly groupId?: string | undefined; readonly action: AwsCallAction; readonly limit: GrantLimit; readonly width: AwsGrantWidth },
): Result.Result<AwsGrantScope, GrantError> => {
  const { action, limit, width } = options
  const cap = awsGrantCapFor(policy, action.action)
  if (cap === "none") return Result.fail(new GrantError({ reason: "not-grantable", message: `${action.action} cannot be granted` }))
  const issue = awsGrantWidthIssue(action, width)
  if (issue !== undefined) return Result.fail(new GrantError({ reason: "not-grantable", message: issue }))
  if (!fitsCap(limit, cap)) {
    return Result.fail(
      new GrantError({ reason: "cap-exceeded", message: `${action.action} grants are capped at ${cap.minutes} min and ${cap.uses} uses` }),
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

const sameTarget = (a: AwsGrantTarget | undefined, b: AwsGrantTarget | undefined): boolean =>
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
 * Whether an active grant covers one action: same agent, action, operation
 * and credential account, a width the action still fits (the S3 owner rule
 * among it), the grant within the policy's current cap, the same targets,
 * a `keyPrefix` grant's key under its prefix, and facts within the grant's.
 */
export const awsGrantCovers = (
  policy: Pick<AwsPolicy, "grantCaps">,
  grant: AwsGrant,
  request: { readonly agentId: string; readonly instanceId?: string | undefined; readonly action: AwsCallAction; readonly now: number },
): boolean => {
  const { scope } = grant
  const { action } = request
  if (
    grantStatus(grant, request.now) !== "active" ||
    !fitsCap(scope.limit, awsGrantCapFor(policy, scope.action)) ||
    scope.agentId.toLowerCase() !== request.agentId.toLowerCase() ||
    !grantGroupMatches(scope.groupId, request.instanceId) ||
    scope.action !== action.action ||
    scope.operation !== action.call.operation ||
    scope.account !== action.call.credentialAccount ||
    awsGrantWidthIssue(action, scope.width) !== undefined ||
    !awsFactsCovered(scope.facts, action.facts)
  ) {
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

/** Whether `outer` covers every request `inner` covers for AWS grants. */
export const awsGrantContains = (outer: AwsGrantScope, inner: AwsGrantScope): boolean => {
  if (
    outer.agentId.toLowerCase() !== inner.agentId.toLowerCase() ||
    !grantGroupContains(outer.groupId, inner.groupId) ||
    outer.action !== inner.action ||
    outer.operation !== inner.operation ||
    outer.account !== inner.account ||
    !awsFactsCovered(outer.facts, inner.facts)
  ) {
    return false
  }
  const all = new Set([...kinds(outer.targets), ...kinds(inner.targets)])
  if (outer.width === "keyPrefix") {
    for (const kind of all) {
      if (kind === "key") continue
      if (!sameTarget(outer.targets[kind], inner.targets[kind])) return false
    }
    if (inner.width === "keyPrefix") {
      return outer.keyPrefix !== undefined && inner.keyPrefix !== undefined && inner.keyPrefix.startsWith(outer.keyPrefix)
    }
    return outer.keyPrefix !== undefined && (inner.targets.key?.name.startsWith(outer.keyPrefix) ?? false)
  }
  return inner.width === "exact" && [...all].every((kind) => sameTarget(outer.targets[kind], inner.targets[kind]))
}
