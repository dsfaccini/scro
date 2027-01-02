/**
 * The AWS gate's classifier (`gate/docs/design/aws-gate.md` §2 and §3; 5b
 * step 4). Pure: a call the protocol readers read, in; the action table's
 * actions out, each with its targets and facts, and the findings the
 * approval signs. Or `Unclassified` with the rule that fired.
 *
 * - The operation's row is `operation-actions.ts`; the classifier adds what
 *   the request names beside it: a copy's or rename's source, ACL headers,
 *   Object Lock headers on a write, tags on a principal created, a runtime
 *   `s3Location` or an inference body or document that may name an S3
 *   object, an SSM `/aws/reference/secretsmanager/` name in any case, and a
 *   passed role per `passed-roles.ts`.
 * - One action per target: a call naming two instances or two keys gives two
 *   actions, so a rule or grant matches each on its own.
 * - Targets by ARN keep the ARN's account and region, by name the
 *   credential's account and the call's region; an S3 bucket's account is its
 *   expected owner, or unknown (§3, "Targets, ARNs and accounts").
 * - No secret member's value reaches a target, a fact or a finding: the call
 *   keeps their byte lengths only (`secret-members.ts`).
 */
import { Result } from "effect"
import { Base64 } from "effect/encoding"
import { utf8 } from "../../digest"
import { canonicalJson } from "../../intent"
import type { ClassifiedCall, Unclassified } from "../../gate-module"
import { fold } from "../../fold"
import { decodeUtf8, isJsonObject, type JsonObject, type JsonValue, parseStrictJson, parseStrictJsonText } from "../../github/classify/json"
import { type AwsActionName, ec2GrantActions } from "../actions"
import type { AwsServiceModel, ServiceModelName } from "../model"
import { awsModels } from "../models.gen"
import { operationActions } from "../operation-actions"
import { passedRoles } from "../passed-roles"
import { AwsDocument, type AwsList, type AwsReadCall, type AwsStruct, type AwsValue, type ReadableCall, readAwsCall } from "../read"
import { reservedBucketSuffixes } from "../read/s3"
import { secretMembers } from "../secret-members"
import { isAccountId, isOrganizationId, parseArn } from "./arn"
import { ClassifyRefusal } from "./refusal"
import { type AwsTarget, type AwsTargetKind, type TargetAccount, type TargetMember, parseS3Uri, targetMembers, toTarget } from "./targets"

export type { ClassifyCode } from "./refusal"
export type { AwsTarget, AwsTargetKind, TargetAccount } from "./targets"

export type AwsTargets = { readonly [K in AwsTargetKind]?: AwsTarget }

/** What the classifier says of one action beyond its targets. */
export interface AwsActionFacts {
  /**
   * An `object.put` that can replace an object: `true` when `If-None-Match: *`
   * makes S3 refuse the write over an existing key ("creates only"), else
   * `false` with the finding `may-replace-object` (§2, "S3 overwrites").
   */
  readonly createsOnly?: boolean
  /** An `iam.pass_role` whose role sits where the gate cannot read it: where. The role is unknown. */
  readonly unplacedRole?: string
  /**
   * An `object.delete` with `x-amz-bypass-governance-retention: true`, which
   * also deletes, or shortens the retention of, a version under governance
   * retention; with the finding `bypasses-governance`.
   */
  readonly bypassesGovernance?: true
  /** An SSM parameter read with `WithDecryption: true`: a `SecureString` comes back decrypted. */
  readonly decrypts?: true
  /**
   * The version the request names of its object or secret: an S3 `versionId`,
   * whose delete is permanent, or a Secrets Manager `VersionId`.
   */
  readonly versionId?: string
  /** The Secrets Manager `VersionStage` a read names, such as `AWSPREVIOUS`. */
  readonly versionStage?: string
  /** A `GetParametersByPath` with `Recursive: true`: every level under the path, not only the first. */
  readonly recursive?: true
  /** A `GetParametersByPath`'s `ParameterFilters`, each as canonical JSON, sorted. */
  readonly parameterFilters?: ReadonlyArray<string>
  /** The version or label an SSM parameter name carries after its `:`, as `/app/db:3` or `/app/db:prod`. */
  readonly parameterVersion?: string
  /**
   * The kinds a selector picks targets of (`TargetMember.selector`), such as
   * SSM's `Targets` beside `InstanceIds`: the policy reads them as unknown even
   * when the request also names one (spar-13 §1.2), and they get no grant.
   */
  readonly selectorKinds?: ReadonlyArray<AwsTargetKind>
  /** An EC2 call with `DryRun=true`: AWS checks permissions only and mutates nothing. */
  readonly dryRun?: true
  /**
   * Every setting of an EC2 request a grant may cover (`ec2Settings`), which
   * the grant keeps. Absent when the request gets no grant.
   */
  readonly settings?: ReadonlyArray<string>
}

export interface AwsClassifiedAction {
  readonly action: AwsActionName
  /** Set exactly on `write.other`: the SDK operation it names. */
  readonly operation?: string
  readonly targets: AwsTargets
  readonly facts: AwsActionFacts
  /** Target keys a lookup must still fill; the classifier leaves none. */
  readonly unresolved: ReadonlyArray<AwsTargetKind>
}

/**
 * A fact the gate computes about the request and the approval signs (§4,
 * "Findings"). `where` is the input member, with list indices.
 */
export type AwsFinding =
  /** An account other than the credential's: an ARN, an owner, a KMS key, a destination, a principal. */
  | { readonly kind: "other-account"; readonly account: string; readonly where: string }
  /** A resource policy whose principal is `*`, or a `NotPrincipal` that allows. */
  | { readonly kind: "any-principal"; readonly where: string }
  /** A policy document the gate could not read as JSON, or whose element names differ from IAM's only in case. */
  | { readonly kind: "unread-document"; readonly where: string }
  /** An S3 bucket the request names, or a destination bucket, with no expected owner. */
  | { readonly kind: "no-bucket-owner"; readonly bucket: string; readonly where: string }
  /** An S3 grant or a bucket policy principal that names a canonical user id or an email address, which the gate cannot map to an account. */
  | { readonly kind: "named-grantee"; readonly grantee: string; readonly where: string }
  /** A grant to every user, or every AWS user. */
  | { readonly kind: "public-grant"; readonly grantee: "AllUsers" | "AuthenticatedUsers"; readonly where: string }
  /** `All` in `ModifyDocumentPermission`: the document goes public. */
  | { readonly kind: "public-document"; readonly where: string }
  /** Public access block flags turned off. */
  | { readonly kind: "public-access-block-off"; readonly flags: ReadonlyArray<string>; readonly where: string }
  /** An opaque runtime body, or a document the model reads, whose JSON names `s3Location` or `s3://`. */
  | { readonly kind: "body-may-name-s3-object"; readonly where: string }
  /** A runtime body cut at 64 KiB: an `s3Location` past the cut is unseen. */
  | { readonly kind: "body-not-read"; readonly where: string }
  /** An opaque runtime body that is not strict JSON, so the gate cannot see whether it names an S3 object. */
  | { readonly kind: "body-not-json"; readonly where: string }
  /** A delete or retention change that bypasses governance retention. */
  | { readonly kind: "bypasses-governance"; readonly where: string }
  /** An object write without `If-None-Match: *`, which replaces any object at the key. */
  | { readonly kind: "may-replace-object"; readonly bucket: string; readonly key: string; readonly where: string }
  /** An LLM inference request declaring high-risk built-in or remote tools; categories only, never raw names or URLs. */
  | { readonly kind: "llm-high-risk-tool"; readonly categories: ReadonlyArray<string>; readonly where: string }
  /** An EC2 security group ingress (or rule update) naming `0.0.0.0/0` or `::/0`. */
  | {
      readonly kind: "public-ingress"
      readonly cidr: "0.0.0.0/0" | "::/0"
      readonly protocol?: string
      readonly fromPort?: number
      readonly toPort?: number
      readonly where: string
    }
  /** An EC2 request carrying `UserData` (byte length only, never contents). */
  | { readonly kind: "user-data-present"; readonly where: string; readonly bytes: number }
  /** An EC2 block device mapping or network interface explicitly setting `DeleteOnTermination`. */
  | { readonly kind: "delete-on-termination"; readonly enabled: boolean; readonly where: string }
  /** An EC2 instance or launch template allowing IMDSv1 (`HttpTokens: optional`). */
  | { readonly kind: "imds-v1-allowed"; readonly where: string }
  /** An EC2 change that grants public AMI/snapshot access or disables public access block. */
  | { readonly kind: "public-ami-or-snapshot"; readonly where: string }

/** A secret member the request carries: where, and its byte length, never its value. */
export interface SecretMemberLength {
  readonly where: string
  readonly bytes: number
}

export interface AwsClassification extends ClassifiedCall<AwsClassifiedAction> {
  readonly serviceModel: ServiceModelName
  readonly operation: string
  /** The service reference's IAM actions for the operation. */
  readonly iamActions: ReadonlyArray<string>
  readonly region: string
  readonly findings: ReadonlyArray<AwsFinding>
  readonly secretMembers: ReadonlyArray<SecretMemberLength>
}

export interface ClassifyOptions {
  /**
   * The account the credential map gives the credential (§6). Without it,
   * every account the request names is another account's.
   */
  readonly credentialAccount?: string
}

/** The most actions one call lists, past which it is `Unclassified`: `DeleteObjects` takes 1000 keys. */
export const maxActions = 1000

const isList = (v: AwsValue): v is AwsList => Array.isArray(v)

/**
 * An SSM parameter name, or its ARN, and the version or label after its
 * `:`, as `GetParameter` takes `name:3` and `name:prod`. A parameter name
 * holds no `:`, so the first one after an ARN's resource type starts it. A
 * `/aws/reference/secretsmanager/` name may name its secret by ARN, whose
 * six `:` belong to the name (spar-15 §2.1).
 */
export const splitParameterVersion = (value: string): readonly [string, string | undefined] => {
  let start = 0
  const skip = (colons: number): boolean => {
    for (let i = 0; i < colons; i++) {
      const at = value.indexOf(":", start)
      if (at < 0) return false
      start = at + 1
    }
    return true
  }
  const byArn = value.startsWith("arn:")
  if (byArn && !skip(5)) return [value, undefined]
  const secret = afterPrefix(byArn ? value.slice(start + "parameter".length) : value, secretReferencePrefix)
  if (secret !== undefined && fold(secret).startsWith("arn:")) {
    start = value.length - secret.length
    if (!skip(6)) return [value, undefined]
  }
  const at = value.indexOf(":", start)
  return at < 0 ? [value, undefined] : [value.slice(0, at), value.slice(at + 1)]
}

/** One `ParameterFilters` entry as canonical JSON, so two calls that list the same filters in another order compare equal. */
const filterText = (filter: AwsValue): string => {
  const text = canonicalJson(filter)
  if (Result.isFailure(text)) throw new ClassifyRefusal("bad-filter", "ParameterFilters: a filter scro cannot compare")
  return text.success
}
const isStruct = (v: AwsValue): v is AwsStruct =>
  typeof v === "object" && !Array.isArray(v) && !(v instanceof Uint8Array) && !(v instanceof AwsDocument)

type At = readonly [AwsValue, string]

/** Each value at `path` (`.` between members, `[]` for a list member), with its path and indices; a list at the end is expanded. */
export const valuesAt = (members: AwsStruct, path: string): ReadonlyArray<At> => {
  const items = (v: AwsValue, at: string): ReadonlyArray<At> => (isList(v) ? v.map((item, j): At => [item, `${at}[${j}]`]) : [])
  let current: ReadonlyArray<At> = [[members, ""]]
  for (const token of path.split(".")) {
    const name = token.replace(/(\[\])+$/, "")
    const depth = (token.length - name.length) / 2
    current = current.flatMap(([v, at]): ReadonlyArray<At> => {
      const child = isStruct(v) ? v[name] : undefined
      if (child === undefined) return []
      let level: ReadonlyArray<At> = [[child, at === "" ? name : `${at}.${name}`]]
      for (let i = 0; i < depth; i++) level = level.flatMap(([x, p]) => items(x, p))
      return level
    })
  }
  return current.flatMap(([v, at]): ReadonlyArray<At> => (isList(v) ? items(v, at) : [[v, at]]))
}

const stringsAt = (members: AwsStruct, path: string): ReadonlyArray<readonly [string, string]> =>
  valuesAt(members, path).flatMap(([v, at]) => (typeof v === "string" ? [[v, at] as const] : []))

const stringMember = (members: AwsStruct, name: string): string | undefined => {
  const v = members[name]
  return typeof v === "string" ? v : undefined
}

/** Each string at a target member's path, with where it sits and its `owner` sibling's value. */
const ownedStringsAt = (
  members: AwsStruct,
  member: TargetMember,
): ReadonlyArray<readonly [value: string, where: string, owner: string | undefined]> => {
  const { owner } = member
  if (owner === undefined) return stringsAt(members, member.path).map(([v, at]) => [v, at, undefined] as const)
  const dot = member.path.lastIndexOf(".")
  const last = member.path.slice(dot + 1)
  const parents: ReadonlyArray<At> = dot < 0 ? [[members, ""]] : valuesAt(members, member.path.slice(0, dot))
  return parents.flatMap(([parent, at]) => {
    const v = isStruct(parent) ? parent[last] : undefined
    const o = isStruct(parent) ? parent[owner] : undefined
    return typeof v === "string" ? [[v, at === "" ? last : `${at}.${last}`, typeof o === "string" ? o : undefined] as const] : []
  })
}

/** A secret-member path covers itself and every member under it. */
export const covers = (paths: ReadonlyArray<string>, path: string): boolean =>
  paths.some((p) => path === p || path.startsWith(`${p}.`) || path.startsWith(`${p}[]`) || path.startsWith(`${p}{`))

interface Node {
  readonly value: AwsValue
  /** The member path without indices, as `secret-members.ts` writes it. */
  readonly path: string
  /** With list indices and map keys. */
  readonly where: string
  /** The structure member this value sits under. */
  readonly member: string
  readonly shape: string
}

/** Every value under the input, by shape, depth first; `skip` prunes a subtree. */
const walk = (model: AwsServiceModel, shape: string, members: AwsStruct, skip: (node: Node) => boolean): ReadonlyArray<Node> => {
  const out: Array<Node> = []
  const visit = (value: AwsValue, shapeName: string, path: string, where: string, member: string): void => {
    const node = { value, path, where, member, shape: shapeName }
    if (skip(node)) return
    out.push(node)
    const s = model.shapes[shapeName]
    if (s === undefined) return
    if (s.type === "structure" && isStruct(value)) {
      for (const [k, child] of Object.entries(value)) {
        const ref = s.members?.[k]
        if (ref !== undefined) visit(child, ref.shape, path === "" ? k : `${path}.${k}`, where === "" ? k : `${where}.${k}`, k)
      }
    } else if (s.type === "list" && isList(value) && s.member !== undefined) {
      const item = s.member.shape
      value.forEach((child, i) => visit(child, item, `${path}[]`, `${where}[${i}]`, member))
    } else if (s.type === "map" && isStruct(value) && s.value !== undefined) {
      const item = s.value.shape
      for (const [k, child] of Object.entries(value)) visit(child, item, `${path}{}`, `${where}{${k}}`, member)
    }
  }
  const root = model.shapes[shape]
  for (const [k, child] of Object.entries(members)) {
    const ref = root?.members?.[k]
    if (ref !== undefined) visit(child, ref.shape, k, k, k)
  }
  return out
}

const leafBytes = (v: AwsValue): number => {
  if (typeof v === "string") return utf8(v).length
  if (v instanceof Uint8Array) return v.length
  if (v instanceof AwsDocument) return utf8(JSON.stringify(v.value)).length
  if (typeof v === "number" || typeof v === "boolean") return String(v).length
  return isList(v) ? v.reduce((n: number, x) => n + leafBytes(x), 0) : Object.values(v).reduce((n: number, x) => n + leafBytes(x), 0)
}

/**
 * Whether JSON the model reads may name an S3 object (§3, "Bedrock inference
 * and S3"): a key that folds to hold `s3location`, or a key or string that
 * folds to hold `s3://`. The parser has undone every escape.
 */
const namesS3Object = (value: JsonValue): boolean => {
  if (typeof value === "string") return fold(value).includes("s3://")
  if (Array.isArray(value)) return value.some(namesS3Object)
  if (!isJsonObject(value)) return false
  return Object.entries(value).some(([k, v]) => fold(k).includes("s3location") || fold(k).includes("s3://") || namesS3Object(v))
}

/** The runtime documents a model reads as its own input, where an `s3Location` may sit (spar-12 §1.1). */
const modelDocuments = new Set(["additionalModelRequestFields", "modelInput"])

/** A copy or rename source, `{bucket}/{key}[?versionId=…]` URL-encoded, with an optional leading `/`. */
const parseCopySource = (raw: string, where: string): { readonly bucket: string; readonly key: string; readonly versionId?: string } => {
  const refused = (why: string): never => {
    throw new ClassifyRefusal("bad-copy-source", `${where}: ${why}`)
  }
  const text = raw.startsWith("/") ? raw.slice(1) : raw
  const q = text.indexOf("?")
  const path = q < 0 ? text : text.slice(0, q)
  if (q >= 0 && !/^versionId=[^&=]*$/.test(text.slice(q + 1))) refused("a query other than versionId")
  const bytes: Array<number> = []
  for (let i = 0; i < path.length; i++) {
    const c = path.charCodeAt(i)
    if (c === 0x25) {
      const hex = path.slice(i + 1, i + 3)
      if (!/^[0-9A-Fa-f]{2}$/.test(hex)) refused("a % not followed by two hex digits")
      bytes.push(Number.parseInt(hex, 16))
      i += 2
    } else if (c > 0x20 && c < 0x7f && c !== 0x2b) bytes.push(c)
    else refused("a raw byte outside printable ASCII, or a raw +")
  }
  const decodedText = decodeUtf8(Uint8Array.from(bytes)) ?? refused("not UTF-8 once decoded")
  const slash = decodedText.indexOf("/")
  const bucket = slash < 0 ? "" : decodedText.slice(0, slash)
  const key = slash < 0 ? "" : decodedText.slice(slash + 1)
  if (bucket === "" || key === "") refused("not {bucket}/{key}")
  if (decodedText.startsWith("arn:") || bucket.includes(":")) refused("an access point ARN, outside the gate's hosts")
  if (reservedBucketSuffixes.some((s) => bucket.toLowerCase().endsWith(s))) refused("a bucket name S3 reserves for access points")
  return q < 0 ? { bucket, key } : { bucket, key, versionId: text.slice(q + 1 + "versionId=".length) }
}

const named = (id: string | undefined): TargetAccount =>
  id === undefined || id === "" ? { _tag: "Unknown" } : { _tag: "Named", id }

/** The cartesian product of each kind's targets: one target set per action. */
const fanOut = (byKind: ReadonlyMap<AwsTargetKind, ReadonlyArray<AwsTarget>>): ReadonlyArray<AwsTargets> => {
  let sets: ReadonlyArray<AwsTargets> = [{}]
  for (const [kind, targets] of byKind) {
    if (targets.length === 0) continue
    if (sets.length * targets.length > maxActions) {
      throw new ClassifyRefusal("too-many-targets", `more than ${maxActions} actions for one call`)
    }
    sets = sets.flatMap((s) => targets.map((t) => ({ ...s, [kind]: t })))
  }
  return sets
}

const referencePrefix = "/aws/reference/"
const secretReferencePrefix = "/aws/reference/secretsmanager/"

/** The rest of `name` after `prefix`, matched in any case, or `undefined`. */
const afterPrefix = (name: string, prefix: string): string | undefined => {
  if (!fold(name).startsWith(prefix)) return undefined
  for (let i = 0; i <= name.length; i++) if (fold(name.slice(0, i)) === prefix) return name.slice(i)
  return undefined
}

/**
 * The secret `/aws/reference/secretsmanager/{id}` names: by ARN, read as
 * `SecretId`'s ARN is, with its account and region, or by name, in the
 * parameter's account and region. An `id` that is empty, or holds a `:`
 * without being a secret ARN, names no secret the gate can read: refused,
 * never guessed at (spar-15 §2.1). So is a `version` or label after it that
 * holds a `:`, as `a:b:c` (spar-16 §2.2).
 */
const referencedSecret = (id: string, parameter: AwsTarget, version: string | undefined): AwsTarget => {
  const target = id.startsWith("arn:") ? toTarget({ path: "Name", kind: "secret" }, id, parameter.where, parameter.region) : undefined
  if (version?.includes(":") === true) {
    throw new ClassifyRefusal("bad-secret-reference", `${parameter.where}: a ${secretReferencePrefix} version or label that holds a :`)
  }
  if (target !== undefined) return target
  if (id === "" || id.includes(":")) {
    throw new ClassifyRefusal("bad-secret-reference", `${parameter.where}: a ${secretReferencePrefix} name that is neither a secret name nor a secret ARN`)
  }
  return { ...parameter, name: id }
}

/** Members whose value is an account id, or a list of them. */
const accountMembers = new Set([
  "Account",
  "AccountId",
  "AccountIdsToAdd",
  "Accounts",
  "BucketAccountId",
  "ExpectedBucketOwner",
  "ExpectedSourceBucketOwner",
  "OwnerAccountId",
  "TargetPrincipal",
  "bucketOwner",
  "s3BucketOwner",
])

/** Top-level members that hold an IAM policy document. */
export const policyDocumentMembers: ReadonlySet<string> = new Set([
  "AssumeRolePolicyDocument",
  "AttestationPolicy",
  "Policy",
  "PolicyDocument",
  "ResourcePolicy",
  "resourcePolicy",
])

/** S3 grant headers, `x-amz-grant-*`: `uri=`, `id=` or `emailAddress=` items, comma-separated. */
const grantMembers = ["GrantFullControl", "GrantRead", "GrantReadACP", "GrantWrite", "GrantWriteACP"]

/** S3 ACL members, the `x-amz-acl` and `x-amz-grant-*` headers. */
const aclMembers = ["ACL", ...grantMembers]

/** The grantees of a grant header other than its group URIs; an item the gate cannot read is a grantee as written. */
const namedGrantees = (header: string): ReadonlyArray<string> =>
  header.split(",").flatMap((item) => {
    const text = item.trim()
    if (text === "") return []
    const eq = text.indexOf("=")
    if (eq < 0) return [text]
    if (fold(text.slice(0, eq).trim()) === "uri") return []
    return [text.slice(eq + 1).trim().replace(/^"(.*)"$/s, "$1")]
  })

const publicGroups = [
  ["AllUsers", "acs.amazonaws.com/groups/global/AllUsers"],
  ["AuthenticatedUsers", "acs.amazonaws.com/groups/global/AuthenticatedUsers"],
] as const

const cannedPublic: Readonly<Record<string, "AllUsers" | "AuthenticatedUsers">> = {
  "public-read": "AllUsers",
  "public-read-write": "AllUsers",
  "authenticated-read": "AuthenticatedUsers",
}

const publicAccessBlockFlags = ["BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets"]

/** Writes that put a whole object at a key, and the member that makes them create only. */
const objectWrites: Readonly<Record<string, string>> = {
  PutObject: "IfNoneMatch",
  CopyObject: "IfNoneMatch",
  CompleteMultipartUpload: "IfNoneMatch",
  RenameObject: "DestinationIfNoneMatch",
}

/** Whether a key of `o` folds to one of `names` without being it. */
const caseVariant = (o: JsonObject, names: ReadonlyArray<string>): boolean =>
  Object.keys(o).some((k) => names.some((n) => k !== n && fold(k) === fold(n)))

interface DocumentPrincipals {
  readonly any: boolean
  readonly accounts: ReadonlyArray<string>
  /** `CanonicalUser` principals. */
  readonly canonical: ReadonlyArray<string>
  /** An element name the gate reads differs from IAM's only in case. */
  readonly unread: boolean
}

/** The principals of a policy document: `*`, the accounts and the canonical users it names. */
const documentPrincipals = (doc: JsonValue): DocumentPrincipals => {
  let any = false
  let unread = false
  const accounts: Array<string> = []
  const canonical: Array<string> = []
  const principal = (p: JsonValue): void => {
    if (typeof p === "string") {
      if (p === "*") any = true
      else if (isAccountId(p)) accounts.push(p)
      else {
        const arn = parseArn(p)
        if (arn !== undefined && isAccountId(arn.account)) accounts.push(arn.account)
      }
    } else if (Array.isArray(p)) p.forEach(principal)
    else if (isJsonObject(p)) {
      if (caseVariant(p, ["AWS", "CanonicalUser"])) unread = true
      const aws = p["AWS"]
      if (aws !== undefined) principal(aws)
      const users = p["CanonicalUser"]
      for (const u of Array.isArray(users) ? users : [users]) if (typeof u === "string") canonical.push(u)
      if (Object.values(p).some((v) => v === "*")) any = true
    }
  }
  if (isJsonObject(doc) && caseVariant(doc, ["Statement"])) unread = true
  const statements = isJsonObject(doc) ? doc["Statement"] : undefined
  const list = Array.isArray(statements) ? statements : statements === undefined ? [] : [statements]
  for (const s of list) {
    if (!isJsonObject(s)) continue
    if (caseVariant(s, ["Effect", "Principal", "NotPrincipal"])) unread = true
    const p = s["Principal"]
    if (p !== undefined) principal(p)
    const np = s["NotPrincipal"]
    if (np !== undefined) {
      if (s["Effect"] !== "Deny") any = true
      principal(np)
    }
  }
  return { any, accounts, canonical, unread }
}

/** The longest settings a grant keeps, as its scope escapes them: its scope must fit `renderBounds.grantScope`. */
const maxSettingsText = 2048

/** An EC2 member that names an object, a bucket or a page outside EC2: its content or owner can change after the approval, and no lookup checks it. */
const outsideReference = /^S3|Bucket|^ImageLocation$|Ur[li]$/

/** The most settings a grant keeps: its choice must fit `renderBounds.choiceItems` beside the targets. */
const maxSettings = 32

/** Members that change nothing about what the request does: the dry run flag, `false` here, and the page of an answer. */
const unpinnedMembers: ReadonlySet<string> = new Set(["DryRun", "MaxResults", "NextToken"])

/** A shape by which a request launches from a launch template, whose user data and role scro does not see. */
const launchTemplateReference = /LaunchTemplateSpecification(?:Request)?$/

/**
 * Every setting of an EC2 request as `{Member}={canonical JSON}`, with its
 * region, less its idempotency tokens. The target tables name only some of
 * the ids an EC2 request carries, so a grant keeps all of it
 * (C-aws-ec2-grant-settings). `undefined`, so no grant, for a request that
 * opens a port to the internet, carries a secret member, names something
 * outside the request that can change after the approval, or is too long to
 * sign.
 */
const ec2Settings = (
  model: AwsServiceModel,
  inputShape: string,
  members: AwsStruct,
  region: string,
  nodes: ReadonlyArray<Node>,
  secrets: ReadonlyArray<SecretMemberLength>,
  findings: ReadonlyArray<AwsFinding>,
): ReadonlyArray<string> | undefined => {
  if (secrets.length > 0 || findings.some((f) => f.kind === "public-ingress")) return undefined
  if (
    nodes.some(
      (n) =>
        launchTemplateReference.test(n.shape) ||
        outsideReference.test(n.member) ||
        n.value instanceof Uint8Array ||
        // `resolve:ssm:{parameter}`: an image id EC2 reads at launch. An S3 ARN: a flow log's bucket.
        (typeof n.value === "string" &&
          (n.value.trim().toLowerCase().startsWith("resolve:") || /^arn:[^:]*:s3/i.test(n.value.trim()))),
    )
  ) {
    return undefined
  }
  const refs = model.shapes[inputShape]?.members ?? {}
  const settings: Array<string> = [`region=${region}`]
  for (const name of Object.keys(members).sort()) {
    if (unpinnedMembers.has(name) || refs[name]?.idempotencyToken === true) continue
    const text = canonicalJson(members[name])
    if (Result.isFailure(text)) return undefined
    settings.push(`${name}=${text.success}`)
  }
  return settings.length > maxSettings || utf8(JSON.stringify(settings)).length > maxSettingsText ? undefined : settings
}

/** Classifies one call the readers read; see the module doc. Throws `ClassifyRefusal`. */
const classify = (
  read: AwsReadCall,
  call: { readonly url: string; readonly region: string },
  options: ClassifyOptions,
  models: ReadonlyArray<AwsServiceModel>,
): AwsClassification => {
  const service = read.serviceModel
  const op = read.operation
  const model = models.find((x) => x.serviceModel === service)
  const decision = operationActions[service][op.name]
  if (model === undefined || decision === undefined) {
    throw new ClassifyRefusal("undecided-operation", `${service} ${op.name} is in no row of the action table`)
  }
  const [primary] = decision
  const members = read.members
  const region = call.region
  const inputShape = op.input?.shape ?? ""
  const findings: Array<AwsFinding> = []
  const actions: Array<AwsClassifiedAction> = []
  const add = (action: AwsActionName, targets: AwsTargets, facts: AwsActionFacts = {}): void => {
    actions.push({ action, ...(action === "write.other" ? { operation: op.name } : {}), targets, facts, unresolved: [] })
  }

  // Every value under the input but its secret members, which keep only their byte lengths.
  const secretPaths = secretMembers[service][op.name]?.input ?? []
  const lengths: Array<SecretMemberLength> = []
  const nodes = walk(model, inputShape, members, (node) => {
    if (!covers(secretPaths, node.path)) return false
    lengths.push({ where: node.where, bytes: leafBytes(node.value) })
    return true
  })

  // Targets, by kind, from the members the target tables name; a target named twice is listed once.
  // A selector names none, but its kind stays unknown beside any target the request names.
  const byKind = new Map<AwsTargetKind, Array<AwsTarget>>()
  // The version or label each SSM parameter name carries after its `:`, by the target's `where`.
  const parameterVersions = new Map<string, string>()
  const addTarget = (kind: AwsTargetKind, target: AwsTarget, version: string | undefined): void => {
    const list = byKind.get(kind) ?? []
    const same = (t: AwsTarget): boolean =>
      JSON.stringify({ ...t, where: "" }) === JSON.stringify({ ...target, where: "" }) && parameterVersions.get(t.where) === version
    if (!list.some(same)) {
      list.push(target)
      if (version !== undefined) parameterVersions.set(target.where, version)
    }
    byKind.set(kind, list)
  }
  const selectorKinds = new Set<AwsTargetKind>()
  for (const member of targetMembers(service, op.name)) {
    if (member.selector === true) {
      if (valuesAt(members, member.path).length > 0) selectorKinds.add(member.kind)
      continue
    }
    for (const [value, where, owner] of ownedStringsAt(members, member)) {
      const [name, version] = service === "ssm" && member.kind === "parameter" ? splitParameterVersion(value) : [value, undefined]
      const target = toTarget(member, name, where, region)
      if (target === undefined) continue
      addTarget(member.kind, owner !== undefined && target.account._tag === "Unknown" ? { ...target, account: named(owner) } : target, version)
    }
  }
  if (service === "s3") {
    // A bucket's account is its expected owner, and its keys sit in that account (§3, "S3 owner").
    const owner = named(stringMember(members, "ExpectedBucketOwner"))
    for (const kind of ["bucket", "key"] as const) {
      const list = byKind.get(kind)
      if (list !== undefined) byKind.set(kind, list.map((t) => ({ ...t, account: owner })))
    }
  }
  if (service === "bedrock-runtime" && op.name === "StartAsyncInvoke") {
    // The output URI's key as well, in its bucket's account, which an exact grant keeps and a `keyPrefix` one widens (§6, "Grants").
    const [bucket] = byKind.get("bucket") ?? []
    const [uri] = stringsAt(members, "outputDataConfig.s3OutputDataConfig.s3Uri")
    if (bucket !== undefined && uri !== undefined && uri[0].startsWith("s3://")) {
      byKind.set("key", [{ name: parseS3Uri(uri[0], uri[1]).key, account: bucket.account, region, where: uri[1] }])
    }
  }

  // The primary row, with the request's exceptions to it.
  if (service === "ssm" && (op.name === "GetParametersByPath" || op.name === "GetParameterHistory")) {
    for (const { name } of byKind.get("parameter") ?? []) {
      if (fold(name) === referencePrefix.slice(0, -1) || afterPrefix(name, referencePrefix) !== undefined) {
        throw new ClassifyRefusal("reference-path", `${op.name} under ${referencePrefix}: the gate does not guess what AWS serves there`)
      }
    }
  }
  if (service === "ssm" && op.name === "GetParametersByPath") {
    // A path read returns every parameter under it: a rule must name the whole path to match.
    const list = byKind.get("parameter")
    if (list !== undefined) byKind.set("parameter", list.map((t) => ({ ...t, name: t.name.endsWith("/") ? `${t.name}*` : `${t.name}/*` })))
  }
  if (service === "secretsmanager" && op.name === "BatchGetSecretValue" && members["Filters"] !== undefined) {
    // A filtered read names no secret: only a rule whose secret condition is `*` matches it (§3).
    byKind.set("secret", [{ name: "*", account: { _tag: "Credential" }, region, where: "Filters" }])
  }
  const ec2DryRun = service === "ec2" && members["DryRun"] === true
  const effectivePrimary: AwsActionName = ec2DryRun ? "read" : primary
  if (service === "ssm" && (op.name === "GetParameter" || op.name === "GetParameters")) {
    // `/aws/reference/secretsmanager/{secret}`, in any case, returns the Secrets Manager secret (§3).
    const parameters = byKind.get("parameter") ?? []
    if (parameters.length === 0) add(effectivePrimary, {})
    for (const target of parameters) {
      const secret = afterPrefix(target.name, secretReferencePrefix)
      if (secret !== undefined) {
        add("secret.read", { secret: referencedSecret(secret, target, parameterVersions.get(target.where)) })
      } else {
        add(effectivePrimary, { parameter: target })
      }
    }
  } else {
    for (const targets of fanOut(byKind)) add(effectivePrimary, targets, ec2DryRun ? { dryRun: true } : {})
  }
  if (selectorKinds.size > 0) {
    actions.forEach((a, i) => {
      actions[i] = { ...a, facts: { ...a.facts, selectorKinds: [...selectorKinds] } }
    })
  }
  if (parameterVersions.size > 0) {
    // A parameter read by version or label is that parameter: rules match its name, and a grant keeps the version (spar-14 §2.3).
    actions.forEach((a, i) => {
      const target = a.targets.parameter ?? a.targets.secret
      const version = target === undefined ? undefined : parameterVersions.get(target.where)
      if (version !== undefined) actions[i] = { ...a, facts: { ...a.facts, parameterVersion: version } }
    })
  }
  const [first] = actions
  const primaryTargets = first?.targets ?? {}

  // Rows beside the primary.
  if (service === "iam" && (op.name === "CreateUser" || op.name === "CreateRole")) {
    const tags = members["Tags"]
    // Principal tags are ABAC grants at creation, as by `TagUser` (§2).
    if (tags !== undefined && isList(tags) && tags.length > 0) add("iam.policy_grant", primaryTargets)
  }
  // A cross-account replica gets a resource policy that lets the primary's account write it (`CreateSecret` documentation).
  if (service === "secretsmanager" && op.name === "CreateSecret" && members["CrossAccountPrimaryARN"] !== undefined) {
    add("secret.policy_write", primaryTargets)
  }
  // A project's data retention mode decides who keeps its prompts and responses, `provider_data_share` the model provider.
  if (service === "bedrock" && (op.name === "CreateProject" || op.name === "UpdateProject") && members["dataRetention"] !== undefined) {
    add("bedrock.logging_write", {})
  }
  if (service === "s3") {
    const bucketTarget = primaryTargets.bucket
    for (const [source, ownerMember, row] of [
      ["CopySource", "ExpectedSourceBucketOwner", "object.read"],
      ["RenameSource", "ExpectedBucketOwner", "object.delete"],
    ] as const) {
      const raw = stringMember(members, source)
      if (raw === undefined) continue
      const { bucket, key, versionId } = parseCopySource(raw, source)
      if (row === "object.delete" && bucket !== bucketTarget?.name) {
        throw new ClassifyRefusal("bad-copy-source", `${source}: a rename source in another bucket`)
      }
      const account = named(stringMember(members, ownerMember))
      add(
        row,
        {
          bucket: { name: bucket, account, region, where: source },
          key: { name: key, account, region, where: source },
        },
        versionId === undefined ? {} : { versionId },
      )
    }
    const { bucket, key } = primaryTargets
    const object = { ...(bucket === undefined ? {} : { bucket }), ...(key === undefined ? {} : { key }) }
    if (primary !== "bucket.acl_write" && aclMembers.some((name) => members[name] !== undefined)) add("bucket.acl_write", object)
    // Object Lock set at write decides when the object can be deleted, as PutObjectRetention does (§2).
    if (primary === "object.put" && Object.keys(members).some((name) => name.startsWith("ObjectLock"))) add("object.delete", object)
    if (members["BypassGovernanceRetention"] === true) {
      actions.forEach((a, i) => {
        if (a.action === "object.delete") actions[i] = { ...a, facts: { ...a.facts, bypassesGovernance: true } }
      })
      findings.push({ kind: "bypasses-governance", where: "BypassGovernanceRetention" })
    }
    const createsOnlyMember = objectWrites[op.name]
    if (createsOnlyMember !== undefined) {
      const createsOnly = members[createsOnlyMember] === "*"
      actions.forEach((a, i) => {
        if (a.action === "object.put") actions[i] = { ...a, facts: { ...a.facts, createsOnly } }
      })
      if (!createsOnly) {
        findings.push({
          kind: "may-replace-object",
          bucket: primaryTargets.bucket?.name ?? "",
          key: primaryTargets.key?.name ?? "",
          where: "Key",
        })
      }
    }
  }
  if (service === "bedrock-runtime") {
    // Each `s3Location`, found by shape, is a read of that object with the caller's permissions (§3).
    for (const node of nodes) {
      if (node.shape !== "S3Location" || !isStruct(node.value)) continue
      const uri = node.value["uri"]
      const { bucket, key } = parseS3Uri(typeof uri === "string" ? uri : "", `${node.where}.uri`)
      if (key === "") throw new ClassifyRefusal("bad-s3-uri", `${node.where}.uri: names no object`)
      const owner = node.value["bucketOwner"]
      const account = named(typeof owner === "string" ? owner : undefined)
      add("object.read", {
        bucket: { name: bucket, account, region, where: node.where },
        key: { name: key, account, region, where: node.where },
      })
    }
    // An inference body or model document whose JSON may name an object, one that is not strict
    // JSON, or one the gate did not read to its end: an object.read with the object unknown, which
    // asks (§3). The readers let a cut body through only for the calls of bedrock.invoke (§3 step 4).
    let unknownRead = false
    const unknownObject = (finding: AwsFinding): void => {
      findings.push(finding)
      if (!unknownRead) add("object.read", {})
      unknownRead = true
    }
    if (primary === "bedrock.invoke" && read.bodyTruncated) unknownObject({ kind: "body-not-read", where: "body" })
    if (primary === "bedrock.invoke" && !read.bodyTruncated) {
      const body = members["body"]
      const countBody = stringsAt(members, "input.invokeModel.body")[0]
      const opaque =
        body instanceof Uint8Array
          ? ([body, "body"] as const)
          : countBody === undefined
            ? undefined
            : ([Result.getOrElse(Base64.decode(countBody[0]), () => utf8(countBody[0])), countBody[1]] as const)
      if (opaque !== undefined) {
        const parsed = parseStrictJson(opaque[0])
        if (Result.isFailure(parsed)) unknownObject({ kind: "body-not-json", where: opaque[1] })
        else if (namesS3Object(parsed.success)) unknownObject({ kind: "body-may-name-s3-object", where: opaque[1] })
      }
    }
    for (const node of nodes) {
      if (node.value instanceof AwsDocument && modelDocuments.has(node.member) && namesS3Object(node.value.value)) {
        unknownObject({ kind: "body-may-name-s3-object", where: node.where })
      }
    }
  }

  // The version each object action names, beside its key: `VersionId` beside `Key`, at the top
  // level or in a `DeleteObjects` entry. A grant keeps it (spar-13 §1.1).
  if (service === "s3") {
    const strings = new Map(nodes.flatMap((n) => (typeof n.value === "string" ? [[n.where, n.value] as const] : [])))
    actions.forEach((a, i) => {
      const where = a.targets.key?.where
      const version = where !== undefined && where.endsWith("Key") ? strings.get(`${where.slice(0, -"Key".length)}VersionId`) : undefined
      if (version !== undefined) actions[i] = { ...a, facts: { ...a.facts, versionId: version } }
    })
  }
  if (service === "secretsmanager") {
    const versionId = stringMember(members, "VersionId")
    const versionStage = stringMember(members, "VersionStage")
    actions.forEach((a, i) => {
      actions[i] = {
        ...a,
        facts: { ...a.facts, ...(versionId === undefined ? {} : { versionId }), ...(versionStage === undefined ? {} : { versionStage }) },
      }
    })
  }
  if (service === "ssm" && op.name === "GetParametersByPath") {
    // What narrows a path read beside its path, which a grant keeps (spar-14 §2.2).
    const recursive = members["Recursive"] === true
    const filters = members["ParameterFilters"]
    const parameterFilters = filters !== undefined && isList(filters) ? filters.map(filterText).sort() : []
    actions.forEach((a, i) => {
      actions[i] = {
        ...a,
        facts: { ...a.facts, ...(recursive ? { recursive: true } : {}), ...(parameterFilters.length === 0 ? {} : { parameterFilters }) },
      }
    })
  }
  if (service === "ssm" && members["WithDecryption"] === true) {
    actions.forEach((a, i) => {
      actions[i] = { ...a, facts: { ...a.facts, decrypts: true } }
    })
  }

  // Passed roles (`passed-roles.ts`).
  const passed = ec2DryRun ? undefined : passedRoles[service][op.name]
  for (const path of passed?.roles ?? []) {
    for (const [value, where] of stringsAt(members, path)) {
      const role = toTarget({ path, kind: "role" }, value, where, region)
      if (role !== undefined) add("iam.pass_role", { role })
    }
  }
  if (
    passed?.unplaced !== undefined &&
    (passed.whenPresent === undefined || valuesAt(members, passed.whenPresent).length > 0)
  ) {
    add("iam.pass_role", {}, { unplacedRole: passed.unplaced })
  }

  // Findings: accounts, principals and grants anywhere in the request but its secret members.
  const other = (id: string): boolean => id !== "aws" && id !== options.credentialAccount
  for (const action of actions) {
    for (const target of Object.values(action.targets)) {
      if (target !== undefined && target.account._tag === "Named" && other(target.account.id)) {
        findings.push({ kind: "other-account", account: target.account.id, where: target.where })
      }
    }
    // Bucket names are global, so a destination with no owner may be anyone's bucket.
    for (const bucket of [action.targets.bucket, action.targets.destination]) {
      if (bucket !== undefined && bucket.account._tag === "Unknown") {
        findings.push({ kind: "no-bucket-owner", bucket: bucket.name, where: bucket.where })
      }
    }
  }
  for (const node of nodes) {
    const v = node.value
    if (typeof v !== "string") continue
    if (accountMembers.has(node.member) && isAccountId(v) && other(v)) {
      findings.push({ kind: "other-account", account: v, where: node.where })
    }
    const arn = parseArn(v)
    if (arn !== undefined && ((isAccountId(arn.account) && other(arn.account)) || isOrganizationId(arn.account))) {
      findings.push({ kind: "other-account", account: arn.account, where: node.where })
    }
    for (const [grantee, uri] of publicGroups) {
      if (v.includes(uri)) findings.push({ kind: "public-grant", grantee, where: node.where })
    }
    if (node.member === "ACL" && node.path === "ACL") {
      const grantee = cannedPublic[v]
      if (grantee !== undefined) findings.push({ kind: "public-grant", grantee, where: node.where })
    }
    if (service === "s3" && grantMembers.includes(node.path)) {
      for (const grantee of namedGrantees(v)) findings.push({ kind: "named-grantee", grantee, where: node.where })
    }
    if (service === "s3" && (node.path.endsWith(".Grantee.ID") || node.path.endsWith(".Grantee.EmailAddress"))) {
      findings.push({ kind: "named-grantee", grantee: v, where: node.where })
    }
    if (node.member === "AccountIdsToAdd" && v === "All") findings.push({ kind: "public-document", where: node.where })
    if (primary !== "read" && policyDocumentMembers.has(node.path)) {
      const doc = parseStrictJsonText(v)
      if (Result.isFailure(doc)) {
        findings.push({ kind: "unread-document", where: node.where })
      } else {
        const principals = documentPrincipals(doc.success)
        if (principals.unread) findings.push({ kind: "unread-document", where: node.where })
        if (principals.any) findings.push({ kind: "any-principal", where: node.where })
        for (const grantee of principals.canonical) findings.push({ kind: "named-grantee", grantee, where: node.where })
        for (const id of principals.accounts) {
          if (other(id)) findings.push({ kind: "other-account", account: id, where: node.where })
        }
      }
    }
  }
  if (service === "s3" && (op.name === "PutPublicAccessBlock" || op.name === "DeletePublicAccessBlock")) {
    const config = members["PublicAccessBlockConfiguration"]
    const flags = publicAccessBlockFlags.filter((f) => !(config !== undefined && isStruct(config) && config[f] === true))
    if (flags.length > 0) findings.push({ kind: "public-access-block-off", flags, where: "PublicAccessBlockConfiguration" })
  }
  if (service === "ec2") {
    const pushPublicIngress = (cidr: string, where: string, rule: AwsStruct): void => {
      // EC2 clears the address bits past the prefix, so any address with prefix length 0 is every address.
      const trimmed = cidr.trim()
      if (!/\/0+$/.test(trimmed)) return
      const protocol = typeof rule["IpProtocol"] === "string" ? rule["IpProtocol"] : undefined
      const fromPort = typeof rule["FromPort"] === "number" ? rule["FromPort"] : undefined
      const toPort = typeof rule["ToPort"] === "number" ? rule["ToPort"] : undefined
      findings.push({
        kind: "public-ingress",
        cidr: trimmed.includes(":") ? "::/0" : "0.0.0.0/0",
        ...(protocol === undefined ? {} : { protocol }),
        ...(fromPort === undefined ? {} : { fromPort }),
        ...(toPort === undefined ? {} : { toPort }),
        where,
      })
    }
    if (op.name === "AuthorizeSecurityGroupIngress") {
      if (typeof members["CidrIp"] === "string") pushPublicIngress(members["CidrIp"], "CidrIp", members)
      const perms = members["IpPermissions"]
      if (perms !== undefined && isList(perms)) {
        perms.forEach((perm, i) => {
          if (!isStruct(perm)) return
          const ipRanges = perm["IpRanges"]
          if (ipRanges !== undefined && isList(ipRanges)) {
            ipRanges.forEach((r, j) => {
              if (isStruct(r) && typeof r["CidrIp"] === "string") {
                pushPublicIngress(r["CidrIp"], `IpPermissions[${i}].IpRanges[${j}].CidrIp`, perm)
              }
            })
          }
          const ipv6Ranges = perm["Ipv6Ranges"]
          if (ipv6Ranges !== undefined && isList(ipv6Ranges)) {
            ipv6Ranges.forEach((r, j) => {
              if (isStruct(r) && typeof r["CidrIpv6"] === "string") {
                pushPublicIngress(r["CidrIpv6"], `IpPermissions[${i}].Ipv6Ranges[${j}].CidrIpv6`, perm)
              }
            })
          }
        })
      }
    }
    if (op.name === "ModifySecurityGroupRules") {
      const updates = members["SecurityGroupRules"]
      if (updates !== undefined && isList(updates)) {
        updates.forEach((u, i) => {
          const inner = isStruct(u) ? u["SecurityGroupRule"] : undefined
          const rule = inner !== undefined && isStruct(inner) ? inner : undefined
          if (rule === undefined) return
          if (typeof rule["CidrIpv4"] === "string") {
            pushPublicIngress(rule["CidrIpv4"], `SecurityGroupRules[${i}].SecurityGroupRule.CidrIpv4`, rule)
          }
          if (typeof rule["CidrIpv6"] === "string") {
            pushPublicIngress(rule["CidrIpv6"], `SecurityGroupRules[${i}].SecurityGroupRule.CidrIpv6`, rule)
          }
        })
      }
    }
    for (const s of lengths) {
      if (s.where.includes("UserData")) findings.push({ kind: "user-data-present", where: s.where, bytes: s.bytes })
    }
    for (const node of nodes) {
      if (node.member === "DeleteOnTermination" && typeof node.value === "boolean") {
        findings.push({ kind: "delete-on-termination", enabled: node.value, where: node.where })
      }
      if (node.member === "HttpTokens" && node.value === "optional") {
        findings.push({ kind: "imds-v1-allowed", where: node.where })
      }
      if (
        (op.name === "ModifyImageAttribute" || op.name === "ModifySnapshotAttribute") &&
        ((node.member === "Group" && node.value === "all") || (node.path === "UserGroups[]" && node.value === "all"))
      ) {
        findings.push({ kind: "public-ami-or-snapshot", where: node.where })
      }
    }
    if (op.name === "DisableImageBlockPublicAccess" || op.name === "DisableSnapshotBlockPublicAccess") {
      findings.push({ kind: "public-ami-or-snapshot", where: op.name })
    }
    // A grant covers one asked action, so a request on several targets pins nothing.
    const at = actions.findIndex((a) => a.action === effectivePrimary)
    const only = actions[at]
    if (only !== undefined && ec2GrantActions.includes(effectivePrimary) && actions.every((a, i) => i === at || a.action !== effectivePrimary)) {
      const settings = ec2Settings(model, inputShape, members, region, nodes, lengths, findings)
      if (settings !== undefined) actions[at] = { ...only, facts: { ...only.facts, settings } }
    }
  }

  const seen = new Set<string>()
  const unique = findings.filter((f) => {
    const key = JSON.stringify(f)
    if (seen.has(key)) return false
    seen.add(key)
    return true
  })
  if (actions.length > maxActions) throw new ClassifyRefusal("too-many-targets", `more than ${maxActions} actions for one call`)
  return {
    url: call.url,
    actions,
    serviceModel: service,
    operation: op.name,
    iamActions: op.iamActions,
    region,
    findings: unique,
    secretMembers: lengths,
  }
}

const caught = <A>(f: () => A): Result.Result<A, Unclassified> => {
  try {
    return Result.succeed(f())
  } catch (error) {
    if (error instanceof ClassifyRefusal) return Result.fail({ code: error.code, message: error.message })
    throw error
  }
}

/** Classifies a call the protocol readers already read. */
export const classifyAwsRead = (
  read: AwsReadCall,
  call: { readonly url: string; readonly region: string },
  options: ClassifyOptions = {},
  models: ReadonlyArray<AwsServiceModel> = awsModels,
): Result.Result<AwsClassification, Unclassified> => caught(() => classify(read, call, options, models))

/** Reads and classifies one authorize call of the AWS gate: `readAwsCall`, then the classifier. */
export const classifyAwsCall = (
  call: ReadableCall,
  options: ClassifyOptions = {},
  models: ReadonlyArray<AwsServiceModel> = awsModels,
): Result.Result<AwsClassification, Unclassified> =>
  Result.flatMap(readAwsCall(call, models), (read) =>
    classifyAwsRead(read, { url: call.url, region: call.signing?.region ?? "" }, options, models),
  )

/**
 * The S3 owner rule (§6): a rule or grant that names a bucket matches the
 * action only when every bucket it names has an expected owner equal to the
 * credential's account. Otherwise the call asks with the finding, never
 * allows.
 */
export const bucketOwnerMatches = (action: AwsClassifiedAction, credentialAccount: string): boolean => {
  const bucket = action.targets.bucket
  return bucket === undefined || (bucket.account._tag === "Named" && bucket.account.id === credentialAccount)
}
