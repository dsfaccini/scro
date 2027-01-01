/**
 * The AWS gate's policy (`gate/docs/design/aws-gate.md` §6), run by the
 * generic evaluator (`../policy.ts`).
 *
 * A rule is `(action pattern, account, region, resource ARN pattern,
 * conditions) → mode`. It reads one action of one call as `AwsRuleFacts`:
 *
 * - **account**: the targets' account (§3, "Targets, ARNs and accounts"),
 *   not the credential's, so a rule for the person's account never matches
 *   another account's secret named by ARN. A target named by name is in the
 *   account the credential map gives the call's credential. An action with
 *   no target is in that account. Targets in two accounts, or in an unknown
 *   one, leave the account unknown.
 * - **region**: the targets' region, the call's for an action with no target;
 *   unknown when the targets disagree.
 * - **resource**: the action's ARN: an S3 object's `arn:aws:s3:::{bucket}/{key}`,
 *   a bucket's `arn:aws:s3:::{bucket}`, or the one target's ARN as the request
 *   named it. The gate builds no other ARN, since an IAM ARN holds a path the
 *   request may not show, so an action whose ARN it cannot tell, two targets
 *   but an S3 object's included, has none. An IAM ARN's name matches ignoring
 *   case; its path only in an `ask` or `deny` (`resourceMatches`).
 * - **conditions** match target names by glob. IAM names (role, user, group,
 *   policy) match ignoring case, as IAM compares them. A name that stands for
 *   a set, `*` for a filtered `BatchGetSecretValue` or `{Path}/*` for
 *   `GetParametersByPath`, matches an `allow` rule only when the pattern
 *   covers the whole set, and an `ask` or `deny` rule when the two overlap.
 *   A condition on a kind the operation never names matches only `*`; on a
 *   kind it names but the request leaves unknown (instances picked by tag, a
 *   session resumed by id, an object a Bedrock body may name), it is in doubt,
 *   even beside a target of that kind the request names, as instances by ID
 *   beside a selector.
 *
 * Doubt fails closed: an account, region, resource or name the facts cannot
 * tell matches only `*` in an `allow` rule, and matches in an `ask` or `deny`
 * rule.
 *
 * A secret's suffix (spar-16 §3): a secret named by an ARN whose name ends in
 * `-` and six characters may be named by its full ARN, whose suffix AWS adds,
 * or by a partial one. An `ask` or `deny` rule matches it with the name and
 * ARN as written or without the suffix (`secretWithoutSuffix`); an `allow`
 * rule only as written. A secret named by name keeps its name.
 *
 * The S3 owner rule: an `allow` rule that names a bucket (a `bucket` or `key`
 * condition or a resource other than `*`) decides at most `ask` for an action
 * whose bucket's expected owner, or whose destination's account, is not the
 * credential's account (`bucketOwnerOf`). The classifier's finding says why.
 *
 * Governance bypass: an `allow` rule decides at most `ask` for an
 * `object.delete` that bypasses governance retention (C69), since no rule
 * can name the bypass. The finding `bypasses-governance` says why.
 *
 * A revoke: an `allow` rule decides at most `ask` for `iam.policy_revoke`,
 * since whether it is locked depends on the removed document, which only an
 * `ask`'s lookup reads (§8; 5b step 9).
 */
import { Schema } from "effect"
import { type AuthorizeRequest, CredentialStamp } from "../authorize-request"
import { CredentialId } from "../credential"
import { fold } from "../fold"
import { GrantCap } from "../grant"
import { GrantDurations } from "../grant-durations"
import { Mode } from "../mode"
import { Glob, globMatches, globMatchesFolded, globRank } from "../pattern"
import {
  type ActionDecisionOf,
  actionPatternSchema,
  composableGrantCapForWith,
  type DecisionOf,
  evaluateWith,
  grantCapsIssue,
  lockedRuleIssue,
  type Loophole,
  match,
  matchAtLeast,
  noMatch,
  type PolicyRules,
  type RuleMatchOf,
  specificityWith,
} from "../policy"
import { type IntentDocument, revealInvisible } from "../intent-schema"
import {
  type CanonicalPayloadVisibility,
  defaultAwsPayloadVisibility,
  normalizePayloadVisibility,
  PayloadVisibility,
} from "../llm-payload"
import { type AwsActionName, awsActionNames, awsActions, type AwsConditionKey, awsConditionKeys } from "./actions"
import { bedrockBaseModel, bedrockCrisPrefixes, bedrockTargetBaseModel } from "./bedrock"
import { type AwsClassification, type AwsClassifiedAction, type AwsTarget, type AwsTargetKind, bucketOwnerMatches } from "./classify"
import { isAccountId, parseArn } from "./classify/arn"
import { targetMembers } from "./classify/targets"
import type { ServiceModelName } from "./model"
import { awsModels } from "./models.gen"

/** AWS's catch-all action: a write no row names, keyed by its SDK operation. */
export const awsOtherAction = "write.other"

export const AwsActionNameSchema = Schema.Literals(awsActionNames)

/** `*`, a dotted action name with `*` for any segment, or `write.other:{Operation}`. */
export const AwsActionPattern = actionPatternSchema(awsActionNames, awsOtherAction)

/** A twelve-digit AWS account id. */
export const AccountId = Schema.String.check(Schema.makeFilter((s: string) => (isAccountId(s) ? undefined : "expected a twelve-digit account id")))

/** `*`, a twelve-digit account id, or `aws` for AWS's own resources, such as a managed policy. */
export const AccountPattern = Schema.String.check(
  Schema.isPattern(/^(?:\*|aws|[0-9]{12})$/, { message: "expected `*`, `aws` or a twelve-digit account id" }),
)

/** `*`, `arn:…` or `arn:…*`: matched against the action's ARN. */
export const ArnPattern = Glob.check(
  Schema.isPattern(/^(?:\*|arn:.*)$/s, { message: "expected `*` or an ARN, optionally ending in `*`" }),
)

/** An exact Bedrock base foundation model id: no CRIS prefix, no ARN, no wildcard. */
export const ExactBaseModel = Schema.String.check(
  Schema.makeFilter((s: string) =>
    bedrockBaseModel(s) === s && !bedrockCrisPrefixes.some((p) => s.startsWith(p))
      ? undefined
      : "expected an exact Bedrock base model id without a region prefix or wildcard",
  ),
)

export const AwsConditions = Schema.Struct({
  agent: Schema.optionalKey(Glob),
  role: Schema.optionalKey(Glob),
  user: Schema.optionalKey(Glob),
  group: Schema.optionalKey(Glob),
  policy: Schema.optionalKey(Glob),
  bucket: Schema.optionalKey(Glob),
  key: Schema.optionalKey(Glob),
  secret: Schema.optionalKey(Glob),
  parameter: Schema.optionalKey(Glob),
  model: Schema.optionalKey(Glob),
  /** Exact match on verified `bedrockBaseModel(call.model)`; no wildcards. */
  baseModel: Schema.optionalKey(ExactBaseModel),
  job: Schema.optionalKey(Glob),
  guardrail: Schema.optionalKey(Glob),
  document: Schema.optionalKey(Glob),
  instance: Schema.optionalKey(Glob),
})
export type AwsConditions = typeof AwsConditions.Type

const meta = (action: AwsActionName) => awsActions[action]

export const AwsRule = Schema.Struct({
  action: AwsActionPattern,
  /** The targets' account; absent: any. */
  account: Schema.optionalKey(AccountPattern),
  /** The targets' region; absent: any. */
  region: Schema.optionalKey(Glob),
  /** The action's ARN; absent: any. */
  resource: Schema.optionalKey(ArnPattern),
  when: Schema.optionalKey(AwsConditions),
  mode: Mode,
}).check(Schema.makeFilter((rule) => lockedRuleIssue(awsActionNames, meta, rule)))
export type AwsRule = typeof AwsRule.Type

/** One entry of the credential map (§6): the account a credential's key pair is in, signed with the policy. */
export const CredentialAccount = Schema.Struct({ credential: CredentialId, account: AccountId })
export type CredentialAccount = typeof CredentialAccount.Type

/**
 * One sealed key pair: the credential id and its credential stamp. A grant
 * keeps it, so it covers no other key of the same account, and none the
 * credential holds after a rotation.
 */
export const AwsCredentialKey = Schema.Struct({ id: CredentialId, stamp: CredentialStamp })
export type AwsCredentialKey = typeof AwsCredentialKey.Type

export const AwsGrantCapOverride = Schema.Struct({ action: AwsActionNameSchema, cap: GrantCap })

export const AwsPolicy = Schema.Struct({
  rules: Schema.Array(AwsRule),
  /** Per-action grant caps. An override can only tighten the cap in `awsActions`. */
  grantCaps: Schema.Array(AwsGrantCapOverride),
  /** The minutes the approval page offers for a grant. Absent: `defaultGrantDurations`. Owner-only. */
  grantDurations: Schema.optionalKey(GrantDurations),
  /** The account of each credential. Absent: the policy maps none. */
  credentials: Schema.optionalKey(Schema.Array(CredentialAccount)),
  /** How much LLM request payload text appears on approvals and in History. Absent: `"summary"`. */
  payloadVisibility: Schema.optionalKey(PayloadVisibility),
}).check(
  Schema.makeFilter((policy) => {
    const caps = grantCapsIssue(meta, policy.grantCaps)
    if (caps !== undefined) return caps
    const seen = new Set<string>()
    for (const { credential } of policy.credentials ?? []) {
      if (seen.has(credential)) return `credential ${credential} is mapped twice`
      seen.add(credential)
    }
    return undefined
  }),
)
export type AwsPolicy = typeof AwsPolicy.Type

/**
 * The account the credential map gives the call's one candidate. `undefined`
 * when the map names none for it, or the call offers several: one AWS
 * candidate per call (§6, spar §3 G11), which `awsCredentialChoice` refuses.
 */
export const callAccount = (policy: Pick<AwsPolicy, "credentials">, candidates: ReadonlyArray<string>): string | undefined => {
  const [only] = candidates
  return candidates.length === 1 ? policy.credentials?.find((c) => c.credential === only)?.account : undefined
}

/**
 * The key pair a call goes out with, once the credential map gives its
 * credential an account; `undefined` for an unmapped call or a missing stamp.
 */
export const callCredentialKey = (
  policy: Pick<AwsPolicy, "credentials">,
  call: Pick<AuthorizeRequest, "credential_ids" | "credential_stamps">,
): AwsCredentialKey | undefined => {
  const [id] = call.credential_ids
  if (id === undefined || callAccount(policy, call.credential_ids) === undefined) return undefined
  const stamp = call.credential_stamps[id]
  return stamp === undefined ? undefined : { id, stamp }
}

export type AwsCredentialChoice =
  | { readonly _tag: "Chosen"; readonly credential: { readonly id: string; readonly account?: string; readonly stamp?: string } }
  | { readonly _tag: "Refused"; readonly message: string }

/** The candidate an `allow` names: the only one. A call with several is refused. */
export const awsCredentialChoice = (
  policy: Pick<AwsPolicy, "credentials">,
  candidates: ReadonlyArray<string>,
  stamps: AuthorizeRequest["credential_stamps"] = {},
): AwsCredentialChoice => {
  const [only] = candidates
  if (candidates.length !== 1 || only === undefined) {
    return {
      _tag: "Refused",
      message: `scro: denied a call with several AWS credentials (${candidates.join(", ")}): the proxy process chooses one by its access key ID placeholder\nSign the request with one credential's placeholder access key ID.`,
    }
  }
  const account = callAccount(policy, candidates)
  const stamp = stamps[only]
  return { _tag: "Chosen", credential: account === undefined ? { id: only } : { id: only, account, ...(stamp === undefined ? {} : { stamp }) } }
}

/** What the rules read of the call around an action. */
export interface AwsCallContext {
  readonly serviceModel: ServiceModelName
  /** The SDK operation, which a grant keeps (§6, "Grants"). */
  readonly operation: string
  /** The call's region: the region of an action with no target, and of a target by name. */
  readonly region: string
  /** The account the credential map gives the call's credential (`callAccount`); absent when it gives none. */
  readonly credentialAccount?: string
  /** The key pair the call goes out with (`callCredentialKey`), which a grant keeps; absent for an unmapped call. */
  readonly credentialKey?: AwsCredentialKey
}

/**
 * What the section 8 lookups of one `ask` action read on AWS (5b step 9):
 * the documents the approval shows and the re-check compares, keyed within
 * the action, or why a lookup failed, a deny message for the agent.
 */
export type AwsLookedUp =
  | { readonly _tag: "Found"; readonly documents: ReadonlyArray<IntentDocument> }
  | { readonly _tag: "Failed"; readonly message: string }

/** The key of the lookup document that names a bucket's owner, which only a checked bucket gets (`verifiedBucketOwner`). */
export const bucketOwnerKey = "bucket-owner"

/** One classified action with its call: what the AWS policy and grants evaluate. */
export interface AwsCallAction extends AwsClassifiedAction {
  readonly call: AwsCallContext
  /** What its lookups read; absent when none ran (`classifyAwsWithLookups`). */
  readonly lookup?: AwsLookedUp
}

/** The actions of a classification, each with its call. */
export const awsCallActions = (
  classification: AwsClassification,
  credentialAccount: string | undefined,
  credentialKey?: AwsCredentialKey,
): ReadonlyArray<AwsCallAction> => {
  const call: AwsCallContext = {
    serviceModel: classification.serviceModel,
    operation: classification.operation,
    region: classification.region,
    ...(credentialAccount === undefined ? {} : { credentialAccount }),
    ...(credentialKey === undefined ? {} : { credentialKey }),
  }
  return classification.actions.map((action) => ({ ...action, call }))
}

const targetKindSet: Readonly<Record<AwsTargetKind, true>> = {
  bucket: true,
  command: true,
  destination: true,
  document: true,
  group: true,
  guardrail: true,
  image: true,
  instance: true,
  job: true,
  key: true,
  keyPair: true,
  logGroup: true,
  model: true,
  parameter: true,
  policy: true,
  provider: true,
  resource: true,
  role: true,
  secret: true,
  securityGroup: true,
  setting: true,
  snapshot: true,
  subnet: true,
  user: true,
  volume: true,
  vpc: true,
  window: true,
}

/** Every target kind the classifier fills in. */
export const awsTargetKinds: ReadonlyArray<AwsTargetKind> = Object.keys(targetKindSet).filter((k): k is AwsTargetKind =>
  Object.hasOwn(targetKindSet, k),
)

/** The account a target is in, as the call resolves it; `undefined` when unknown. */
export const targetAccount = (target: AwsTarget, call: AwsCallContext): string | undefined =>
  target.account._tag === "Named" ? target.account.id : target.account._tag === "Credential" ? call.credentialAccount : undefined

/**
 * The account that owns the action's bucket, as a lookup just confirmed on S3
 * (C-aws-s3-upload-grants); `undefined` when none did. Only grants read it:
 * for a rule, a bucket with no expected owner stays unknown.
 */
export const verifiedBucketOwner = (action: AwsCallAction): string | undefined => {
  const document = action.lookup?._tag === "Found" ? action.lookup.documents.find((d) => d.key === bucketOwnerKey)?.document : undefined
  return typeof document === "string" ? document : undefined
}

/** What the bucket owner rule says of an action: no bucket, the credential's account, or another or unknown one. */
export type BucketOwner = "none" | "matches" | "differs"

/** What a rule reads of one action (see the module doc); `undefined` is what the facts cannot tell. */
export interface AwsRuleFacts {
  readonly account: string | undefined
  readonly region: string | undefined
  readonly resource: string | undefined
  readonly names: Readonly<Partial<Record<AwsConditionKey, string>>>
  /** Verified Bedrock base model id extracted from `targets.model` (absent for guardrail-only calls or opaque ARNs). */
  readonly baseModel?: string
  /** Kinds the operation names that this action leaves unknown. */
  readonly unknownNames: ReadonlyArray<AwsConditionKey>
  readonly bucketOwner: BucketOwner
  /** An `object.delete` with `x-amz-bypass-governance-retention: true`. */
  readonly bypassesGovernance?: true
  /** A secret named by an ARN whose name may end in AWS's suffix: its name and the resource without it, which an `ask` or `deny` also matches. */
  readonly secretWithoutSuffix?: { readonly name: string; readonly resource: string | undefined }
}

/** The `-` and six characters AWS appends to a secret's name in its full ARN; any six but `-` match. */
const secretSuffix = /^(.+)-[^-]{6}$/s

/** A secret name without the suffix it may end in, or `undefined` when it ends in none. */
export const withoutSecretSuffix = (name: string): string | undefined => secretSuffix.exec(name)?.[1]

/** The secret name a Secrets Manager secret ARN, or ARN pattern, ends in; `undefined` for any other text. */
export const secretArnName = (arn: string): string | undefined => {
  const parsed = parseArn(arn)
  return parsed?.service === "secretsmanager" && parsed.resource.startsWith("secret:") ? parsed.resource.slice("secret:".length) : undefined
}

/**
 * The loophole warning of an `ask` or `deny` rule whose secret condition, or
 * secret resource ARN, ends in `-` and six characters. A rule written with
 * the suffix matches no call that names the secret without it, and a rule
 * cannot tell AWS's suffix from the end of a name, so the warning asks for
 * the bare name instead of the policy guessing (spar-16 §3).
 */
export const secretSuffixWarning = (rule: AwsRule): Loophole | undefined => {
  if (rule.mode === "allow") return undefined
  const arnName = rule.resource === undefined ? undefined : secretArnName(rule.resource)
  const [written, name] = rule.when?.secret !== undefined && withoutSecretSuffix(rule.when.secret) !== undefined
    ? [rule.when.secret, rule.when.secret]
    : [rule.resource, arnName]
  const bare = name === undefined ? undefined : withoutSecretSuffix(name)
  if (written === undefined || name === undefined || bare === undefined) return undefined
  const without = written.slice(0, bare.length - name.length)
  return {
    risk: `If the last six characters of ${revealInvisible(written)} are the suffix AWS adds to a secret's name in its full ARN, this ${rule.mode} misses calls that name the secret without them.`,
    narrower: `Write the bare name, ${revealInvisible(without)}, to catch both.`,
  }
}

/** The second reading of an action's secret named by ARN, when its name may end in AWS's suffix. */
const secretWithoutSuffixOf = (secret: AwsTarget | undefined, resource: string | undefined): AwsRuleFacts["secretWithoutSuffix"] => {
  if (secret?.arn === undefined) return undefined
  const name = withoutSecretSuffix(secret.name)
  if (name === undefined) return undefined
  // The ARN ends in the name, so the suffix is its last characters.
  return { name, resource: resource === secret.arn ? secret.arn.slice(0, name.length - secret.name.length) : resource }
}

const one = <A>(values: ReadonlyArray<A | undefined>): A | undefined => {
  const [first] = values
  return values.every((v) => v !== undefined && v === first) ? first : undefined
}

/** Rows the classifier adds beside the primary with targets of their own (§3, "What the classifier returns"). */
const besideKinds: Readonly<Partial<Record<AwsActionName, ReadonlyArray<AwsConditionKey>>>> = {
  "iam.pass_role": ["role"],
  "object.read": ["bucket", "key"],
  "object.delete": ["bucket", "key"],
  "bucket.acl_write": ["bucket", "key"],
}

const kindsByOperation = new Map<string, ReadonlySet<AwsConditionKey>>()

/**
 * The condition kinds an action of this operation can name: the target
 * members its input shape has, or for a row beside the primary its own.
 * SSM's `/aws/reference/secretsmanager/` read names a secret.
 */
const operationKinds = (action: AwsCallAction): ReadonlySet<AwsConditionKey> => {
  const { serviceModel, operation } = action.call
  const fixed = besideKinds[action.action] ?? (action.action === "secret.read" && serviceModel === "ssm" ? ["secret"] : undefined)
  if (fixed !== undefined) return new Set(fixed)
  const cacheKey = `${serviceModel} ${operation}`
  const known = kindsByOperation.get(cacheKey)
  if (known !== undefined) return known
  const model = awsModels.find((m) => m.serviceModel === serviceModel)
  const input = model?.operations.find((o) => o.name === operation)?.input?.shape
  const members = input === undefined ? {} : (model?.shapes[input]?.members ?? {})
  const kinds = new Set(
    targetMembers(serviceModel, operation).flatMap((m) => {
      const head = m.path.split(/[.[]/, 1)[0] ?? ""
      return Object.hasOwn(members, head) ? awsConditionKeys.filter((k) => k === m.kind) : []
    }),
  )
  kindsByOperation.set(cacheKey, kinds)
  return kinds
}

/**
 * The S3 owner rule's reading of an action: its bucket's expected owner, and
 * each destination's account (a replication's, an export's or a log's
 * bucket, or a notification's topic), must be the credential's account.
 * A destination in another or an unknown account differs (spar-13 §1.3).
 */
const bucketOwnerOf = (action: AwsCallAction): BucketOwner => {
  const { call, targets } = action
  const { bucket, destination } = targets
  if (bucket === undefined && destination === undefined) return "none"
  const account = call.credentialAccount
  if (account === undefined || !bucketOwnerMatches(action, account)) return "differs"
  return destination === undefined || targetAccount(destination, call) === account ? "matches" : "differs"
}

/** The action's facts, as the module doc defines them. */
export const ruleFacts = (action: AwsCallAction): AwsRuleFacts => {
  const { call, targets } = action
  const present = Object.values(targets).filter((t): t is AwsTarget => t !== undefined)
  const names: Partial<Record<AwsConditionKey, string>> = {}
  const named = operationKinds(action)
  const unknownNames: Array<AwsConditionKey> = []
  const selected: ReadonlyArray<AwsTargetKind> = action.facts.selectorKinds ?? []
  for (const key of awsConditionKeys) {
    const target = targets[key]
    if (target !== undefined) names[key] = target.name
    if ((target === undefined && named.has(key)) || selected.includes(key)) unknownNames.push(key)
  }
  const { bucket, key } = targets
  const resource =
    bucket !== undefined && key !== undefined && present.length === 2
      ? `arn:aws:s3:::${bucket.name}/${key.name}`
      : bucket !== undefined && present.length === 1
        ? `arn:aws:s3:::${bucket.name}`
        : present.length === 1
          ? present[0]?.arn
          : undefined
  const secretWithoutSuffix = secretWithoutSuffixOf(targets.secret, resource)
  const baseModel = bedrockTargetBaseModel(targets.model)
  return {
    account: present.length === 0 ? call.credentialAccount : one(present.map((t) => targetAccount(t, call))),
    region: present.length === 0 ? call.region : one(present.map((t) => t.region)),
    resource,
    names,
    ...(baseModel === undefined ? {} : { baseModel }),
    unknownNames,
    bucketOwner: bucketOwnerOf(action),
    ...(action.facts.bypassesGovernance === true ? { bypassesGovernance: true } : {}),
    ...(secretWithoutSuffix === undefined ? {} : { secretWithoutSuffix }),
  }
}

/** IAM compares these names ignoring case. */
const foldedKeys: ReadonlySet<AwsConditionKey> = new Set(["role", "user", "group", "policy"])

/** The kinds whose names the classifier writes as a set, ending in `*`. */
const setKeys: ReadonlySet<AwsConditionKey> = new Set(["secret", "parameter"])

/**
 * Whether a condition `pattern` on `key` matches what the facts say of the
 * target: its name, a set of names, unknown (doubt), or a kind the
 * operation never names, which only `*` matches.
 */
export const conditionMatches = (key: AwsConditionKey, pattern: string, facts: Pick<AwsRuleFacts, "names" | "unknownNames">, mode: Mode): boolean => {
  if (pattern === "*") return true
  // Unknown, even beside a name: a selector may pick others (spar-13 §1.2).
  if (facts.unknownNames.includes(key)) return mode !== "allow"
  const name = facts.names[key]
  if (name === undefined) return false
  const f = (t: string) => (foldedKeys.has(key) ? fold(t) : t)
  if (!(setKeys.has(key) && name.endsWith("*"))) return foldedKeys.has(key) ? globMatchesFolded(pattern, name) : globMatches(pattern, name)
  const set = f(name.slice(0, -1))
  const p = f(pattern.endsWith("*") ? pattern.slice(0, -1) : pattern)
  if (mode === "allow") return pattern.endsWith("*") && set.startsWith(p)
  return p.startsWith(set) || (pattern.endsWith("*") && set.startsWith(p))
}

/** A scope pattern against a value the facts may not tell: doubt matches only `*` in `allow`, and always otherwise. */
const scopeMatches = (pattern: string | undefined, value: string | undefined, mode: Mode): boolean => {
  if (pattern === undefined || pattern === "*") return true
  if (value === undefined) return mode !== "allow"
  return globMatches(pattern, value)
}

/** The IAM resource types whose name IAM compares ignoring case, as the `role`, `user`, `group` and `policy` conditions. */
const iamNamedTypes: ReadonlySet<string> = new Set(["role", "user", "group", "policy", "instance-profile"])

/** Where the name starts in an IAM principal or policy ARN, after its type and path; `undefined` for any other ARN. */
const iamNameStart = (arn: string): number | undefined => {
  const parsed = parseArn(arn)
  if (parsed === undefined || parsed.service !== "iam") return undefined
  const type = parsed.resource.split("/", 1)[0] ?? ""
  return iamNamedTypes.has(type) && parsed.resource.includes("/") ? arn.lastIndexOf("/") + 1 : undefined
}

/**
 * A resource pattern against the action's ARN (spar-13 §1.4). An IAM ARN's
 * name matches ignoring case, as IAM compares it and as a condition does; an
 * `ask` or `deny` also matches the rest in any case, so doubt about the path
 * fails closed, while an `allow` matches the rest exactly.
 */
const resourceMatches = (pattern: string | undefined, value: string | undefined, mode: Mode): boolean => {
  if (pattern === undefined || pattern === "*" || value === undefined) return scopeMatches(pattern, value, mode)
  const start = iamNameStart(value)
  if (start === undefined) return globMatches(pattern, value)
  if (mode !== "allow") return globMatchesFolded(pattern, value)
  const literal = pattern.endsWith("*") ? pattern.slice(0, -1) : pattern
  const head = Math.min(literal.length, start)
  if (literal.slice(0, head) !== value.slice(0, head)) return false
  if (literal.length <= start) return pattern.endsWith("*") || literal === value
  return globMatchesFolded(pattern.slice(start), value.slice(start))
}

/** Whether a rule names a bucket, so the S3 owner rule applies to it. */
export const namesBucket = (rule: AwsRule): boolean =>
  (rule.when?.bucket ?? "*") !== "*" || (rule.when?.key ?? "*") !== "*" || (rule.resource ?? "*") !== "*"

/**
 * The rule's scope and conditions against an action's facts; the evaluator
 * checked the action and agent. An `ask` or `deny` that misses a secret
 * named by ARN tries its name and resource without AWS's suffix.
 */
export const matchFacts = (rule: AwsRule, facts: AwsRuleFacts): RuleMatchOf<never> => {
  const m = matchReading(rule, facts)
  const bare = facts.secretWithoutSuffix
  if (rule.mode === "allow" || bare === undefined || m._tag !== "NoMatch") return m
  return matchReading(rule, { ...facts, resource: bare.resource, names: { ...facts.names, secret: bare.name } })
}

const matchReading = (rule: AwsRule, facts: AwsRuleFacts): RuleMatchOf<never> => {
  if (!scopeMatches(rule.account, facts.account, rule.mode)) return noMatch
  if (!scopeMatches(rule.region, facts.region, rule.mode)) return noMatch
  if (!resourceMatches(rule.resource, facts.resource, rule.mode)) return noMatch
  const when: AwsConditions = rule.when ?? {}
  for (const key of awsConditionKeys) {
    const pattern = when[key]
    if (pattern !== undefined && !conditionMatches(key, pattern, facts, rule.mode)) return noMatch
  }
  if (when.baseModel !== undefined) {
    if (facts.unknownNames.includes("model")) {
      if (rule.mode === "allow") return noMatch
    } else if (facts.names.model === undefined) {
      return noMatch
    } else if (facts.baseModel === undefined) {
      if (rule.mode === "allow") return noMatch
    } else if (facts.baseModel !== when.baseModel) {
      return noMatch
    }
  }
  if (rule.mode === "allow" && facts.bypassesGovernance === true) return matchAtLeast("ask")
  return rule.mode === "allow" && facts.bucketOwner === "differs" && namesBucket(rule) ? matchAtLeast("ask") : match
}

/** The ranks of the rule's region, resource and conditions, after the account's. */
const conditionRanks = (rule: AwsRule): ReadonlyArray<number> => {
  const rank = (p: string | undefined) => (p === undefined ? -1 : globRank(p))
  const when: AwsConditions = rule.when ?? {}
  return [
    rank(rule.region),
    rank(rule.resource),
    ...awsConditionKeys.map((key) => rank(when[key])),
    when.baseModel === undefined ? -1 : Number.POSITIVE_INFINITY,
  ]
}

const scopeRank = (rule: AwsRule): number => (rule.account === undefined ? -1 : globRank(rule.account))

/** The target keys the evaluator reports unresolved; the classifier leaves none (§3). */
export type AwsTargetKey = AwsTargetKind

/** The action whose `allow` decides at most `ask`: its lock waits on a lookup only an `ask` runs. */
const revokeFloor = (rule: AwsRule, action: AwsActionName, m: RuleMatchOf<never>): RuleMatchOf<never> =>
  m._tag === "Match" && rule.mode === "allow" && action === "iam.policy_revoke" ? matchAtLeast("ask") : m

/** The AWS vocabulary for the evaluator: the account as the rule scope, then region, resource and conditions. */
export const awsPolicyRules: PolicyRules<AwsCallAction, AwsRule, AwsPolicy, AwsTargetKey> = {
  actionNames: awsActionNames,
  meta,
  otherAction: awsOtherAction,
  scopeRank,
  conditionRanks,
  matchRule: (_policy, rule, action) => revokeFloor(rule, action.action, matchFacts(rule, ruleFacts(action))),
}

/** An action as the effective diff samples it: its facts, with no request behind them. */
export interface AwsFactsAction {
  readonly action: AwsActionName
  readonly operation?: string
  readonly unresolved: ReadonlyArray<AwsTargetKind>
  readonly facts: AwsRuleFacts
}

/** The AWS vocabulary over sampled facts, for the effective diff: the same match as `awsPolicyRules`. */
export const awsFactsRules: PolicyRules<AwsFactsAction, AwsRule, AwsPolicy, AwsTargetKey> = {
  ...awsPolicyRules,
  matchRule: (_policy, rule, action) => revokeFloor(rule, action.action, matchFacts(rule, action.facts)),
}

/** The rule's rank in each dimension. */
export const awsSpecificity = (rule: AwsRule): ReadonlyArray<number> => specificityWith(awsPolicyRules, rule)

export type AwsActionDecision = ActionDecisionOf<AwsCallAction, AwsTargetKey>
export type AwsDecision = DecisionOf<AwsCallAction, AwsTargetKey>

/** The decision for one call: the strictest mode over its actions. */
export const evaluateAws = (
  policy: AwsPolicy,
  request: { readonly agentId: string; readonly actions: ReadonlyArray<AwsCallAction> },
): AwsDecision => evaluateWith(awsPolicyRules, policy, request)

/**
 * The grant cap in force for an action (and optional width): explicit
 * `widthCaps` stay strictly honored (including `none-wins`), and policy
 * overrides can tighten any width further.
 */
export const awsGrantCapFor = (
  policy: Pick<AwsPolicy, "grantCaps">,
  action: AwsActionName,
  width?: string,
): GrantCap => composableGrantCapForWith(meta, policy, action, width)

/** The effective payload visibility for an AWS policy: absent defaults to `"summary"`. */
export const awsPayloadVisibilityOf = (policy: Pick<AwsPolicy, "payloadVisibility">): PayloadVisibility =>
  policy.payloadVisibility ?? defaultAwsPayloadVisibility

export const awsCanonicalPayloadVisibilityOf = (policy: Pick<AwsPolicy, "payloadVisibility">): CanonicalPayloadVisibility =>
  normalizePayloadVisibility(awsPayloadVisibilityOf(policy), "aws")

/** The policy before the first signed version: each unlocked action's default mode, on any scope (§6). */
export const awsDefaultPolicy: AwsPolicy = {
  rules: awsActionNames.filter((name) => !awsActions[name].locked).map((name): AwsRule => ({ action: name, mode: awsActions[name].defaultMode })),
  grantCaps: [],
}
