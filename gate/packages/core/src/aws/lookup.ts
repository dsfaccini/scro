/**
 * The AWS gate's lookups (`gate/docs/design/aws-gate.md` §8; 5b step 9):
 * what the gate reads on AWS through the read-through fetch
 * (`proxy/docs/seam.md` §2) with the credential the call would use.
 *
 * - **Only on an `ask`.** `classifyAwsWithLookups` classifies the call,
 *   evaluates it, and looks up only for the actions the policy asks about
 *   in a call it asks about: never for an `allow` or a `deny`, never a data
 *   read, a locked operation or a write. Each lookup is a `Get`, `List` or
 *   `Describe` read the fetch lists name (`awsFetchOperations`,
 *   `awsFetchPaths`, `awsFetchSubresources`).
 * - **What each feeds.** The removed document decides `iam.policy_revoke`'s
 *   lock: a `Deny` in it, or a document scro could not read, makes the
 *   action `iam.policy_grant`, the locked row for granting a principal more
 *   permissions (§3, "What is locked"). Every other lookup gives the
 *   approval its documents and the re-check what it compares
 *   (`AwsCallAction.lookup`). The account check (`awsCallerAccount`) runs
 *   from the policy page, and from an authorize call whose credential stamp
 *   it has not read (`account-check.ts`).
 * - **Fail closed.** A lookup that fails, whatever the reason, leaves a deny
 *   message on the action: the approval cannot show it, so the gate denies.
 *   The bucket owner check alone only decides whether a grant is offered or
 *   covers the call, so a failed one leaves the ask without a grant.
 *   A `404` reads as "none" only when its error code is the row's.
 * - **Encoding the proxy process takes.** A form value escapes every byte but
 *   `A-Z a-z 0-9 - . _ ~` as `%XX`; an S3 key is escaped segment by segment
 *   and joined with raw `/`, and a key the proxy refuses on every path (a
 *   `.` or `..` segment, an empty segment, any `%` or `\`) is a failed
 *   lookup, never sent.
 * - **Answers** in XML go through the module's strict reader (`read/xml.ts`),
 *   in JSON through the strict JSON reader; anything else fails the lookup.
 */
import { Context, Effect, Result, Schema } from "effect"
import type { AuthorizeRequest } from "../authorize-request"
import { utf8 } from "../digest"
import type { ClassifiedCall, Unclassified } from "../gate-module"
import { decodeUtf8, isJsonObject, type JsonValue, parseStrictJsonText } from "../github/classify/json"
import type { IntentDocument } from "../intent-schema"
import { boundText, renderBounds } from "../render-model"
import type { CallerAccount } from "./account-check"
import type { AwsActionName } from "./actions"
import { classifyAwsRead } from "./classify"
import { isAccountId } from "./classify/arn"
import { canonicalSafe, documentDepth } from "./intent"
import {
  type AwsCallAction,
  type AwsLookedUp,
  type AwsPolicy,
  awsCallActions,
  awsGrantCapFor,
  bucketOwnerKey,
  callAccount,
  callCredentialKey,
  evaluateAws,
  targetAccount,
} from "./policy"
import { type AwsReadCall, readAwsCall } from "./read"
import { Refusal } from "./read/refusal"
import { parseXml, type XmlElement } from "./read/xml"

// ---------------------------------------------------------------- the resolver

/** One read-through fetch of a lookup: what the envelope carries but the credential. */
export interface AwsLookupRequest {
  /** `{service model}:{Operation}`, as the fetch lists name it; for the log and the deny message. */
  readonly operation: string
  readonly method: "GET" | "POST"
  readonly url: string
  readonly body?: string
  /** `{target prefix}.{Operation}` for a json protocol host. */
  readonly xAmzTarget?: string
  /** For an S3 subresource read: the account the bucket must belong to, sent signed as `x-amz-expected-bucket-owner`. */
  readonly expectedBucketOwner?: string
}

/** AWS's answer, as the proxy process relays it inside its envelope. */
export interface AwsLookupAnswer {
  readonly status: number
  readonly body: Uint8Array
  /** The credential stamp of the key pair the proxy process signed with (`credential_stamp`, seam §2); the account check needs it. */
  readonly stamp?: string
}

/** Why a lookup gave no answer. `detail` names the operation and a status or an AWS error code, never a body or a secret. */
export class AwsLookupFailed extends Schema.TaggedError<AwsLookupFailed>()("AwsLookupFailed", { detail: Schema.String }) {}

/**
 * The AWS gate's resolver: one read-through fetch with a credential. The
 * live one sends the envelope to the proxy process's fetch listener
 * (`apps/web/src/server/aws/read-through.ts`); tests answer from a fake.
 */
export class AwsResolver extends Context.Service<
  AwsResolver,
  {
    readonly fetch: (credentialId: string, request: AwsLookupRequest) => Effect.Effect<AwsLookupAnswer, AwsLookupFailed>
  }
>()("@scro/core/aws/AwsResolver") {}

/** A resolver that fails every lookup: no proxy process to read through. */
export const unavailableAwsResolver: AwsResolver["Service"] = AwsResolver.of({
  fetch: (_credentialId, request) => Effect.fail(new AwsLookupFailed({ detail: `${request.operation}: scro reads nothing through the proxy process` })),
})

// ---------------------------------------------------------------- what the proxy process must allow

/** The operation fetches, for `SCRO_PROXY_GATE_AWS_FETCH_OPERATIONS`: exactly the §8 rows' query and json reads. */
export const awsFetchOperations: ReadonlyArray<string> = [
  "iam:GetGroupPolicy",
  "iam:GetPolicy",
  "iam:GetPolicyVersion",
  "iam:GetRole",
  "iam:GetRolePolicy",
  "iam:GetUserPolicy",
  "iam:ListAttachedRolePolicies",
  "iam:ListRolePolicies",
  "secretsmanager:GetResourcePolicy",
  "sts:GetCallerIdentity",
]

/** The rest-json `GET` paths, `{service model}:{glob}`, for `SCRO_PROXY_GATE_AWS_FETCH_PATHS`. */
export const awsFetchPaths: ReadonlyArray<string> = ["bedrock:/logging/modelinvocations"]

/** The S3 subresources, for `SCRO_PROXY_GATE_AWS_FETCH_SUBRESOURCES`. */
export const awsFetchSubresources: ReadonlyArray<string> = ["acl", "ownershipControls", "policy", "publicAccessBlock"]

// ---------------------------------------------------------------- encoding

const unreservedByte = (b: number) =>
  (b >= 0x41 && b <= 0x5a) || (b >= 0x61 && b <= 0x7a) || (b >= 0x30 && b <= 0x39) || b === 0x2d || b === 0x2e || b === 0x5f || b === 0x7e

/**
 * Escapes every UTF-8 byte but `A-Z a-z 0-9 - . _ ~` as `%XX`, upper case:
 * the one form the proxy process takes in a form value and an S3 key
 * segment. Unlike `encodeURIComponent`, it escapes `!'()*`.
 */
export const awsEscape = (value: string): string => {
  let out = ""
  for (const b of utf8(value)) out += unreservedByte(b) ? String.fromCharCode(b) : `%${b.toString(16).toUpperCase().padStart(2, "0")}`
  return out
}

/** One form parameter: its name, raw unreserved characters only, and its value. */
type Parameter = readonly [string, string]

/** A Query protocol form body: `Action`, `Version`, then the parameters, each value escaped. */
export const queryForm = (action: string, version: string, parameters: ReadonlyArray<Parameter>): string => {
  const all: ReadonlyArray<Parameter> = [["Action", action], ["Version", version], ...parameters]
  return all.map(([name, value]) => `${name}=${awsEscape(value)}`).join("&")
}

/**
 * An S3 key as a path: each segment escaped, joined with raw `/`. `undefined`
 * for a key the proxy process refuses on every path: a `.` or `..` segment,
 * an empty segment (a leading, doubled or trailing `/`), any `%` or `\`.
 */
export const s3KeyPath = (key: string): string | undefined => {
  if (key.includes("%") || key.includes("\\")) return undefined
  const segments = key.split("/")
  if (segments.some((s) => s === "" || s === "." || s === "..")) return undefined
  return segments.map(awsEscape).join("/")
}

/** The `aws` partition's regions, as the sigv4 host table's `{r}`. */
const regionPattern = /^(us|eu|ap|sa|ca|me|af|il|mx)-[a-z]+-[0-9]+$/

/** An S3 bucket name, path style: no character that needs escaping. */
const bucketPattern = /^[A-Za-z0-9._-]{1,255}$/

/**
 * The path-style URL of an S3 subresource read (C71):
 * `https://s3.{region}.amazonaws.com/{bucket}[/{key}]?{subresource}`.
 * `undefined` when the region, bucket or key cannot be sent.
 */
export const s3LookupUrl = (region: string, bucket: string, key: string | undefined, subresource: string): string | undefined => {
  if (!regionPattern.test(region) || !bucketPattern.test(bucket) || bucket === "." || bucket === "..") return undefined
  const keyPath = key === undefined ? "" : s3KeyPath(key)
  if (keyPath === undefined) return undefined
  return `https://s3.${region}.amazonaws.com/${bucket}${keyPath === "" ? "" : `/${keyPath}`}?${subresource}`
}

const iamUrl = "https://iam.amazonaws.com/"
const iamVersion = "2010-05-08"
const stsVersion = "2011-06-15"

const iamRead = (operation: string, parameters: ReadonlyArray<Parameter>): AwsLookupRequest => ({
  operation: `iam:${operation}`,
  method: "POST",
  url: iamUrl,
  body: queryForm(operation, iamVersion, parameters),
})

/** `GetCallerIdentity` at the regional STS host the preset `aws` names. */
export const callerIdentityRequest = (region: string): AwsLookupRequest | undefined =>
  regionPattern.test(region)
    ? { operation: "sts:GetCallerIdentity", method: "POST", url: `https://sts.${region}.amazonaws.com/`, body: queryForm("GetCallerIdentity", stsVersion, []) }
    : undefined

// ---------------------------------------------------------------- answers

const fail = (detail: string) => Effect.fail(new AwsLookupFailed({ detail }))

/** A short AWS error code, shown in a deny; anything else is left out. */
const safeCode = (code: string | undefined) => (code !== undefined && /^[A-Za-z0-9.]{1,64}$/.test(code) ? code : undefined)

const xmlOf = (body: Uint8Array): XmlElement | undefined => {
  try {
    return parseXml(body)
  } catch (error) {
    if (error instanceof Refusal) return undefined
    throw error
  }
}

/** The one child named `name`; `undefined` when there is none or more than one. */
const only = (element: XmlElement | undefined, name: string): XmlElement | undefined => {
  const found = element?.children.filter((c) => c.name === name) ?? []
  return found.length === 1 ? found[0] : undefined
}

const at = (element: XmlElement | undefined, ...names: ReadonlyArray<string>): XmlElement | undefined =>
  names.reduce<XmlElement | undefined>((e, name) => only(e, name), element)

/** The error code of an XML error body: S3's `<Error><Code>`, or the query protocol's `<ErrorResponse><Error><Code>`. */
export const awsErrorCode = (body: Uint8Array): string | undefined => {
  const root = xmlOf(body)
  const error = root?.name === "Error" ? root : root?.name === "ErrorResponse" ? only(root, "Error") : undefined
  return only(error, "Code")?.text
}

type Body = { readonly _tag: "Body"; readonly body: Uint8Array; readonly stamp?: string } | { readonly _tag: "None" }

/**
 * Sends one lookup and returns the body of a `200`, or "none" for a `404`
 * whose error code is `noneCode`. Every other answer fails, `NoSuchBucket`
 * included (C71).
 */
const send = (credentialId: string, request: AwsLookupRequest, noneCode?: string) =>
  Effect.gen(function* () {
    const resolver = yield* AwsResolver
    const answer = yield* resolver.fetch(credentialId, request)
    if (answer.status === 200) return { _tag: "Body", body: answer.body, ...(answer.stamp === undefined ? {} : { stamp: answer.stamp }) } satisfies Body
    const code = safeCode(awsErrorCode(answer.body))
    if (answer.status === 404 && noneCode !== undefined && code === noneCode) return { _tag: "None" } satisfies Body
    return yield* fail(`AWS answered ${request.operation} with ${answer.status}${code === undefined ? "" : ` ${code}`}`)
  })

/** The body of a `200`; any other answer fails. */
const sendFor = (credentialId: string, request: AwsLookupRequest) =>
  Effect.gen(function* () {
    const answer = yield* send(credentialId, request)
    return answer._tag === "Body" ? answer.body : yield* fail(`AWS answered ${request.operation} with no body`)
  })

/** The query protocol's `<{Op}Response><{Op}Result>`. */
const queryResult = (operation: string, body: Uint8Array) => {
  const root = xmlOf(body)
  return root?.name === `${operation}Response` ? only(root, `${operation}Result`) : undefined
}

/** A document as the intent can show it: strict JSON, within the render model's bounds. */
const documentOf = (text: string, what: string) => {
  const parsed = parseStrictJsonText(text)
  if (Result.isFailure(parsed)) return fail(`${what} is not strict JSON`)
  return canonicalSafe(parsed.success, documentDepth) ? Effect.succeed(parsed.success) : fail(`${what} holds a value the vault page cannot show`)
}

/** An IAM policy document, which IAM returns URL-encoded. */
const iamDocument = (element: XmlElement | undefined, what: string) => {
  if (element === undefined) return fail(`${what} is missing from IAM's answer`)
  const text = Result.try({ try: () => decodeURIComponent(element.text), catch: () => undefined })
  return Result.isFailure(text) ? fail(`${what} is not URL-encoded`) : documentOf(text.success, what)
}

const jsonAnswer = (body: Uint8Array, what: string) => {
  const text = decodeUtf8(body)
  const parsed = text === undefined ? undefined : parseStrictJsonText(text)
  return parsed !== undefined && Result.isSuccess(parsed) && isJsonObject(parsed.success)
    ? Effect.succeed(parsed.success)
    : fail(`${what} is not a strict JSON object`)
}

// ---------------------------------------------------------------- the lookups

/** Whether a policy document may remove a deny: anything but statements whose `Effect` is exactly `Allow`, under an exact `Statement`. */
export const mayHoldDeny = (document: JsonValue): boolean => {
  if (!isJsonObject(document)) return true
  if (Object.keys(document).some((k) => k !== "Statement" && k.toLowerCase() === "statement")) return true
  const statements = document.Statement
  const list = Array.isArray(statements) ? statements : statements === undefined ? [] : [statements]
  return list.some(
    (s) => !isJsonObject(s) || Object.keys(s).some((k) => k !== "Effect" && k.toLowerCase() === "effect") || s.Effect !== "Allow",
  )
}

const text = (read: AwsReadCall, member: string): string | undefined => {
  const value = read.members[member]
  return typeof value === "string" && value !== "" ? value : undefined
}

const required = (read: AwsReadCall, member: string) => {
  const value = text(read, member)
  return value === undefined ? fail(`the request names no ${member}`) : Effect.succeed(value)
}

const policyVersionDocument = (credentialId: string, arn: string, versionId: string) =>
  Effect.gen(function* () {
    const body = yield* sendFor(credentialId, iamRead("GetPolicyVersion", [["PolicyArn", arn], ["VersionId", versionId]]))
    return yield* iamDocument(at(queryResult("GetPolicyVersion", body), "PolicyVersion", "Document"), "the policy version's document")
  })

/** The document a revoke removes: a managed policy's default version, the version named, or the inline policy. */
const removedDocument = (credentialId: string, read: AwsReadCall) =>
  Effect.gen(function* () {
    const operation = read.operation.name
    switch (operation) {
      case "DetachRolePolicy":
      case "DetachUserPolicy":
      case "DetachGroupPolicy":
      case "DeletePolicy": {
        const arn = yield* required(read, "PolicyArn")
        const body = yield* sendFor(credentialId, iamRead("GetPolicy", [["PolicyArn", arn]]))
        const version = at(queryResult("GetPolicy", body), "Policy", "DefaultVersionId")?.text
        if (version === undefined || version === "") return yield* fail("IAM's GetPolicy answer names no default version")
        return yield* policyVersionDocument(credentialId, arn, version)
      }
      case "DeletePolicyVersion":
        return yield* policyVersionDocument(credentialId, yield* required(read, "PolicyArn"), yield* required(read, "VersionId"))
      case "DeleteRolePolicy":
      case "DeleteUserPolicy":
      case "DeleteGroupPolicy": {
        const principal = operation === "DeleteRolePolicy" ? "Role" : operation === "DeleteUserPolicy" ? "User" : "Group"
        const get = `Get${principal}Policy`
        const parameters: ReadonlyArray<Parameter> = [
          [`${principal}Name`, yield* required(read, `${principal}Name`)],
          ["PolicyName", yield* required(read, "PolicyName")],
        ]
        const body = yield* sendFor(credentialId, iamRead(get, parameters))
        return yield* iamDocument(at(queryResult(get, body), "PolicyDocument"), "the inline policy's document")
      }
      default:
        return yield* fail(`scro reads no removed document for ${operation}`)
    }
  })

/** The most a role's policy lists may hold: one page, so the person sees all of them. */
const maxListItems = "1000"

const notTruncated = (result: XmlElement | undefined, what: string) =>
  only(result, "IsTruncated")?.text === "false" ? Effect.void : fail(`${what} is longer than one page`)

/** A passed role's trust policy and the names of its attached and inline policies. */
const passedRole = (credentialId: string, roleName: string) =>
  Effect.gen(function* () {
    const role = yield* sendFor(credentialId, iamRead("GetRole", [["RoleName", roleName]]))
    const trust = yield* iamDocument(at(queryResult("GetRole", role), "Role", "AssumeRolePolicyDocument"), "the role's trust policy")
    const attachedBody = yield* sendFor(credentialId, iamRead("ListAttachedRolePolicies", [["RoleName", roleName], ["MaxItems", maxListItems]]))
    const attachedResult = queryResult("ListAttachedRolePolicies", attachedBody)
    yield* notTruncated(attachedResult, "the role's attached policies")
    const attachedList = only(attachedResult, "AttachedPolicies")
    if (attachedList === undefined) return yield* fail("IAM's ListAttachedRolePolicies answer does not read")
    const attached: Array<JsonValue> = []
    for (const member of attachedList.children) {
      const name = only(member, "PolicyName")?.text
      const arn = only(member, "PolicyArn")?.text
      if (member.name !== "member" || name === undefined || arn === undefined) return yield* fail("IAM's ListAttachedRolePolicies answer does not read")
      attached.push({ name, arn })
    }
    const inlineBody = yield* sendFor(credentialId, iamRead("ListRolePolicies", [["RoleName", roleName], ["MaxItems", maxListItems]]))
    const inlineResult = queryResult("ListRolePolicies", inlineBody)
    yield* notTruncated(inlineResult, "the role's inline policies")
    const inlineList = only(inlineResult, "PolicyNames")
    if (inlineList === undefined || inlineList.children.some((m) => m.name !== "member")) return yield* fail("IAM's ListRolePolicies answer does not read")
    const inline: ReadonlyArray<JsonValue> = inlineList.children.map((m) => m.text)
    return { trust, policies: { attached, inline } }
  })

/**
 * The account an S3 read names as the bucket's expected owner (spar-13 §3.2):
 * the one the request names, else the credential's. S3 refuses the read of a
 * bucket another account owns. The lookup also fails when the request and
 * credential map supply no expected owner.
 */
const expectedOwner = (action: AwsCallAction) => {
  const bucket = action.targets.bucket
  const owner = bucket?.account._tag === "Named" ? bucket.account.id : action.call.credentialAccount
  if (owner === undefined) return fail("the credential map names no account for the credential, so scro cannot name the bucket's owner")
  return isAccountId(owner) ? Effect.succeed(owner) : fail("the bucket's expected owner is not an account id")
}

/** One S3 subresource read on the bucket, or the object for `acl`, of the bucket `action` names, with its expected owner. */
const s3Read = (
  action: AwsCallAction,
  credentialId: string,
  region: string,
  bucket: string,
  key: string | undefined,
  subresource: string,
  operation: string,
  noneCode?: string,
) =>
  Effect.gen(function* () {
    const url = s3LookupUrl(region, bucket, key, subresource)
    if (url === undefined) return yield* fail(`the ${key === undefined ? "bucket" : "key"} or region is one scro cannot send to S3`)
    const expectedBucketOwner = yield* expectedOwner(action)
    return yield* send(credentialId, { operation: `s3:${operation}`, method: "GET", url, expectedBucketOwner }, noneCode)
  })

const none = "none: AWS has none"

const bool = (element: XmlElement) => (element.text === "true" ? true : element.text === "false" ? false : undefined)

/** `GetBucketAcl` or `GetObjectAcl`: the owner and each grant. */
const aclDocument = (body: Uint8Array) => {
  const root = xmlOf(body)
  const owner = at(root, "Owner", "ID")?.text
  const list = only(root, "AccessControlList")
  if (root?.name !== "AccessControlPolicy" || owner === undefined || list === undefined) return fail("S3's ACL answer does not read")
  const grants: Array<JsonValue> = []
  for (const grant of list.children) {
    const grantee = only(grant, "Grantee")
    const permission = only(grant, "Permission")?.text
    const type = grantee?.attributes.find(([name]) => name === "xsi:type")?.[1]
    if (grant.name !== "Grant" || grantee === undefined || permission === undefined || type === undefined) return fail("S3's ACL answer does not read")
    const who: Record<string, JsonValue> = { type }
    for (const name of ["ID", "URI", "EmailAddress"]) {
      const value = only(grantee, name)?.text
      if (value !== undefined) who[name] = value
    }
    grants.push({ grantee: who, permission })
  }
  return Effect.succeed({ owner, grants })
}

const ownershipDocument = (body: Uint8Array) => {
  const root = xmlOf(body)
  if (root?.name !== "OwnershipControls") return fail("S3's ownership controls answer does not read")
  const rules: Array<JsonValue> = []
  for (const rule of root.children) {
    const ownership = only(rule, "ObjectOwnership")?.text
    if (rule.name !== "Rule" || ownership === undefined) return fail("S3's ownership controls answer does not read")
    rules.push(ownership)
  }
  return Effect.succeed({ ObjectOwnership: rules })
}

const publicAccessFlags = ["BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets"]

const publicAccessDocument = (body: Uint8Array) => {
  const root = xmlOf(body)
  if (root?.name !== "PublicAccessBlockConfiguration") return fail("S3's public access block answer does not read")
  const flags: Record<string, JsonValue> = {}
  for (const flag of root.children) {
    const value = bool(flag)
    if (!publicAccessFlags.includes(flag.name) || value === undefined || flags[flag.name] !== undefined) return fail("S3's public access block answer does not read")
    flags[flag.name] = value
  }
  return Effect.succeed(flags)
}

const utf8Text = (body: Uint8Array, what: string) => {
  const t = decodeUtf8(body)
  return t === undefined ? fail(`${what} is not UTF-8`) : Effect.succeed(t)
}

// ---------------------------------------------------------------- per action

/** What one lookup shows: a document under its key within the action. */
const doc = (key: string, label: string, document: JsonValue): IntentDocument => ({ key, label: boundText(label, renderBounds.label), document })

/** The IAM, S3, Secrets Manager or Bedrock permission each lookup needs, for the deny message (§8, "The key needs the read permissions"). */
const permissionsOf: Readonly<Record<string, string>> = {
  "iam.pass_role": "iam:GetRole, iam:ListAttachedRolePolicies and iam:ListRolePolicies",
  "bucket.policy_write": "s3:GetBucketPolicy",
  "bucket.public_access_write": "s3:GetBucketPublicAccessBlock",
  "secret.policy_write": "secretsmanager:GetResourcePolicy",
  "bedrock.logging_write": "bedrock:GetModelInvocationLoggingConfiguration",
}

const aclPermissions: Readonly<Record<string, string>> = {
  PutBucketAcl: "s3:GetBucketAcl",
  PutObjectAcl: "s3:GetObjectAcl",
  PutBucketOwnershipControls: "s3:GetBucketOwnershipControls",
  DeleteBucketOwnershipControls: "s3:GetBucketOwnershipControls",
}

/** The documents an `ask` action's lookups show, or `undefined` when the action needs none. */
const lookupsOf = (
  action: AwsCallAction,
  read: AwsReadCall,
  credentialId: string,
  region: string,
): Effect.Effect<ReadonlyArray<IntentDocument>, AwsLookupFailed, AwsResolver> | undefined => {
  const operation = read.operation.name
  switch (action.action) {
    case "iam.pass_role": {
      const role = action.targets.role
      return Effect.gen(function* () {
        if (role === undefined) return yield* fail("the request passes a role scro cannot place")
        // GetRole takes a name and reads the credential's account: a role ARN in another account
        // would read a same-named role there, not the role passed (spar-13 §3.1).
        const roleAccount = targetAccount(role, action.call)
        if (role.account._tag !== "Credential" && (roleAccount === undefined || roleAccount !== action.call.credentialAccount)) {
          return yield* fail(`the role is in account ${roleAccount ?? "unknown"}, and scro reads a role only in the credential's account`)
        }
        const passed = yield* passedRole(credentialId, role.name)
        return [
          doc("role-trust", `Trust policy of role ${role.name}, as IAM has it now`, passed.trust),
          doc("role-policies", `Policies of role ${role.name}, as IAM has it now`, passed.policies),
        ]
      })
    }
    case "bucket.policy_write":
      return Effect.gen(function* () {
        const bucket = yield* required(read, "Bucket")
        const answer = yield* s3Read(action, credentialId, region, bucket, undefined, "policy", "GetBucketPolicy", "NoSuchBucketPolicy")
        const document = answer._tag === "None" ? none : yield* documentOf(yield* utf8Text(answer.body, "the bucket policy"), "the bucket policy")
        return [doc("bucket-policy", `Bucket policy of ${bucket}, as S3 has it now`, document)]
      })
    case "bucket.acl_write": {
      // Beside an object write or CreateBucket, the ACL is the new object's or bucket's: there is none to compare.
      if (aclPermissions[operation] === undefined) return undefined
      return Effect.gen(function* () {
        const bucket = yield* required(read, "Bucket")
        if (operation === "PutBucketOwnershipControls" || operation === "DeleteBucketOwnershipControls") {
          const answer = yield* s3Read(action, credentialId, region, bucket, undefined, "ownershipControls", "GetBucketOwnershipControls", "OwnershipControlsNotFoundError")
          const document = answer._tag === "None" ? none : yield* ownershipDocument(answer.body)
          return [doc("ownership-controls", `Ownership controls of ${bucket}, as S3 has them now`, document)]
        }
        const key = operation === "PutObjectAcl" ? yield* required(read, "Key") : undefined
        // The fetch takes no versionId, so the ACL read would be another version's.
        if (text(read, "VersionId") !== undefined) return yield* fail("scro reads only the current version's ACL")
        const answer = yield* s3Read(action, credentialId, region, bucket, key, "acl", key === undefined ? "GetBucketAcl" : "GetObjectAcl")
        if (answer._tag === "None") return yield* fail("S3 answered no ACL")
        const where = key === undefined ? bucket : `s3://${bucket}/${key}`
        return [doc("acl", `ACL of ${where}, as S3 has it now`, yield* aclDocument(answer.body))]
      })
    }
    case "bucket.public_access_write":
      return Effect.gen(function* () {
        const bucket = yield* required(read, "Bucket")
        const answer = yield* s3Read(action, credentialId, region, bucket, undefined, "publicAccessBlock", "GetPublicAccessBlock", "NoSuchPublicAccessBlockConfiguration")
        const document = answer._tag === "None" ? none : yield* publicAccessDocument(answer.body)
        return [doc("public-access-block", `Public access block of ${bucket}, as S3 has it now`, document)]
      })
    case "secret.policy_write":
      // A secret `CreateSecret` makes has no policy yet.
      if (operation === "CreateSecret") return undefined
      return Effect.gen(function* () {
        const secret = yield* required(read, "SecretId")
        if (!regionPattern.test(region)) return yield* fail("the call's region is not one scro can send to")
        const body = yield* sendFor(credentialId, {
          operation: "secretsmanager:GetResourcePolicy",
          method: "POST",
          url: `https://secretsmanager.${region}.amazonaws.com/`,
          body: JSON.stringify({ SecretId: secret }),
          xAmzTarget: "secretsmanager.GetResourcePolicy",
        })
        const answer = yield* jsonAnswer(body, "Secrets Manager's GetResourcePolicy answer")
        const policy = answer.ResourcePolicy
        if (policy !== undefined && typeof policy !== "string") return yield* fail("Secrets Manager's ResourcePolicy is not a string")
        const document = policy === undefined ? none : yield* documentOf(policy, "the secret's resource policy")
        return [doc("secret-policy", `Resource policy of secret ${secret}, as Secrets Manager has it now`, document)]
      })
    case "bedrock.logging_write":
      // It reads invocation logging, which only these two operations change.
      if (operation !== "PutModelInvocationLoggingConfiguration" && operation !== "DeleteModelInvocationLoggingConfiguration") return undefined
      return Effect.gen(function* () {
        if (!regionPattern.test(region)) return yield* fail("the call's region is not one scro can send to")
        const body = yield* sendFor(credentialId, {
          operation: "bedrock:GetModelInvocationLoggingConfiguration",
          method: "GET",
          url: `https://bedrock.${region}.amazonaws.com/logging/modelinvocations`,
        })
        const answer = yield* jsonAnswer(body, "Bedrock's logging configuration answer")
        const config = answer.loggingConfig
        const document = config === undefined || config === null ? none : canonicalSafe(config, documentDepth) ? config : yield* fail("the logging configuration holds a value the vault page cannot show")
        return [doc("invocation-logging", `Model invocation logging in ${region}, as Bedrock has it now`, document)]
      })
    default:
      return undefined
  }
}

const targetsText = (action: AwsCallAction) => {
  const names = Object.entries(action.targets).flatMap(([kind, t]) => (t === undefined ? [] : [`${kind} ${t.name}`]))
  return names.length === 0 ? "" : ` on ${names.join(", ")}`
}

/** The deny message for an `ask` action whose lookup failed. */
const notShown = (action: AwsCallAction, operation: string, detail: string) => {
  const permission = permissionsOf[action.action] ?? aclPermissions[operation]
  return [
    `scro: denied ${action.action}${targetsText(action)}: it could not read on AWS what the action changes, so the approval cannot show it (${detail})`,
    `If it exists, AWS or the proxy process did not answer: send the same request again in a minute, and tell the person if it fails again.${
      permission === undefined ? "" : ` The key scro holds needs ${permission}.`
    }`,
  ].join("\n")
}

const found = (documents: ReadonlyArray<IntentDocument>): AwsLookedUp => ({ _tag: "Found", documents })

/** The S3 object actions, whose grants need the bucket's owner. */
const ownedObjectActions: ReadonlyArray<AwsActionName> = ["object.put", "object.read", "object.delete"]

/**
 * The bucket owner check (C-aws-s3-upload-grants): for an S3 object request
 * that names no expected owner, reads the bucket's ACL with the credential's
 * account as the expected owner, which S3 refuses for a bucket another
 * account owns. `undefined` when the request needs no check, or the check
 * did not confirm the owner.
 */
const ownedBucket = (action: AwsCallAction, credentialId: string, region: string) =>
  Effect.gen(function* () {
    const { bucket, key } = action.targets
    const { credentialAccount: owner, serviceModel } = action.call
    if (serviceModel !== "s3" || !ownedObjectActions.includes(action.action) || owner === undefined) return undefined
    if (bucket === undefined || key === undefined || bucket.account._tag !== "Unknown") return undefined
    const checked = yield* Effect.result(
      Effect.gen(function* () {
        const answer = yield* s3Read(action, credentialId, region, bucket.name, undefined, "acl", "GetBucketAcl")
        return answer._tag === "None" ? yield* fail("S3 answered no ACL") : yield* aclDocument(answer.body)
      }),
    )
    return Result.isSuccess(checked) ? doc(bucketOwnerKey, `Owner of bucket ${bucket.name}, checked on S3`, owner) : undefined
  })

/**
 * One `ask` action with what its lookups read. `grantable` says a grant may
 * cover the call, so its bucket's owner is worth checking. A revoke whose removed
 * document holds a `Deny`, or could not be read, becomes `iam.policy_grant`,
 * which is locked (§2, §8).
 */
const lookUp = (action: AwsCallAction, read: AwsReadCall, credentialId: string, region: string, grantable: boolean) =>
  Effect.gen(function* () {
    if (action.action === "iam.policy_revoke") {
      const removed = yield* Effect.result(removedDocument(credentialId, read))
      if (Result.isFailure(removed)) {
        return { ...action, action: "iam.policy_grant", lookup: { _tag: "Failed", message: notShown(action, read.operation.name, removed.failure.detail) } } satisfies AwsCallAction
      }
      const lookup = found([doc("removed-policy", "The policy document the request removes, as IAM has it now", removed.success)])
      return { ...action, ...(mayHoldDeny(removed.success) ? { action: "iam.policy_grant" } : {}), lookup } satisfies AwsCallAction
    }
    const lookups = lookupsOf(action, read, credentialId, region)
    if (lookups === undefined) {
      const owner = grantable ? yield* ownedBucket(action, credentialId, region) : undefined
      return owner === undefined ? action : ({ ...action, lookup: found([owner]) } satisfies AwsCallAction)
    }
    const documents = yield* Effect.result(lookups)
    const lookup: AwsLookedUp = Result.isSuccess(documents)
      ? found(documents.success)
      : { _tag: "Failed", message: notShown(action, read.operation.name, documents.failure.detail) }
    return { ...action, lookup } satisfies AwsCallAction
  })

/**
 * The resolver as one call's lookups see it: an answer signed with another
 * credential stamp than the call's, or with none, fails the lookup, so a key
 * pair sealed again between the authorize call and a lookup never feeds the
 * approval or the re-check another account's documents (spar-14 §3.3).
 */
const stampedResolver = (resolver: AwsResolver["Service"], stamp: string | undefined): AwsResolver["Service"] =>
  AwsResolver.of({
    fetch: (credentialId, request) =>
      Effect.flatMap(resolver.fetch(credentialId, request), (answer) =>
        stamp !== undefined && answer.stamp === stamp
          ? Effect.succeed(answer)
          : fail(`the answer to ${request.operation} was signed with another credential stamp than the call's`),
      ),
  })

/**
 * The AWS gate's classifier with its lookups: reads and classifies the call,
 * gives each action its call, and when the policy asks about the call, runs
 * the section 8 lookups of each action it asks about with the call's one
 * candidate credential, each answer checked against the call's credential
 * stamp. A call with several candidates is refused by the credential
 * choice, so it looks nothing up.
 */
export const classifyAwsWithLookups = (
  call: AuthorizeRequest,
  policy: AwsPolicy,
): Effect.Effect<ClassifiedCall<AwsCallAction>, Unclassified, AwsResolver> =>
  Effect.gen(function* () {
    const read = yield* Effect.fromResult(readAwsCall(call))
    const region = call.signing?.region ?? ""
    const account = callAccount(policy, call.credential_ids)
    const classified = yield* Effect.fromResult(classifyAwsRead(read, { url: call.url, region }, account === undefined ? {} : { credentialAccount: account }))
    const actions = awsCallActions(classified, account, callCredentialKey(policy, call))
    const [credentialId] = call.credential_ids
    const decision = evaluateAws(policy, { agentId: call.agent_id, actions })
    if (decision.mode !== "ask" || credentialId === undefined || call.credential_ids.length !== 1) return { url: classified.url, actions }
    const resolver = stampedResolver(yield* AwsResolver, call.credential_stamps[credentialId])
    // A grant is offered for a call's one asked action, so a call that asks for more, such as a DeleteObjects of many keys, checks no owner.
    const oneAsks = decision.actions.filter(({ mode }) => mode === "ask").length === 1
    const looked = yield* Effect.forEach(decision.actions, ({ action, mode }) =>
      mode === "ask"
        ? Effect.provideService(
            lookUp(action, read, credentialId, region, oneAsks && awsGrantCapFor(policy, action.action) !== "none"),
            AwsResolver,
            resolver,
          )
        : Effect.succeed(action),
    )
    return { url: classified.url, actions: looked }
  })

// ---------------------------------------------------------------- the account check

/**
 * The account the credential's key pair is in, by `GetCallerIdentity` in
 * `region`, and the credential stamp of the key pair the answer was signed
 * with. An answer without a stamp fails.
 */
export const awsCallerAccount = (credentialId: string, region: string): Effect.Effect<CallerAccount, AwsLookupFailed, AwsResolver> =>
  Effect.gen(function* () {
    const request = callerIdentityRequest(region)
    if (request === undefined) return yield* fail(`${region} is not an AWS region`)
    const answer = yield* send(credentialId, request)
    if (answer._tag === "None") return yield* fail(`AWS answered ${request.operation} with no body`)
    const account = at(queryResult("GetCallerIdentity", answer.body), "Account")?.text
    if (account === undefined || !/^[0-9]{12}$/.test(account)) return yield* fail("STS's GetCallerIdentity answer names no account")
    if (answer.stamp === undefined) return yield* fail("the proxy process's answer names no credential stamp")
    return { account, stamp: answer.stamp }
  })

/** One account check the policy page ran that read an account. */
export interface AccountRead extends CallerAccount {
  readonly credential: string
  readonly region: string
}

/** The policy page's account check of a draft: why it refuses the draft, if it does, and every account it read. */
export interface CredentialMapCheck {
  readonly issue: string | undefined
  readonly read: ReadonlyArray<AccountRead>
}

/**
 * The policy page's account check (§6, "Credential map"; §8, "account"):
 * each entry of `next` the policy in force does not hold must name the
 * account `GetCallerIdentity` gives its key pair, checked in the region the
 * person names for it. Entries in force were checked when they were signed;
 * an authorize call checks one again once its key pair is sealed again
 * (`account-check.ts`). Every account read is returned, a refused draft's
 * too, for the gate to record.
 */
export const awsCredentialMapIssue = (
  inForce: Pick<AwsPolicy, "credentials">,
  next: Pick<AwsPolicy, "credentials">,
  regions: Readonly<Record<string, string>>,
): Effect.Effect<CredentialMapCheck, never, AwsResolver> =>
  Effect.gen(function* () {
    const held = inForce.credentials ?? []
    const read: Array<AccountRead> = []
    const refuse = (issue: string): CredentialMapCheck => ({ issue, read })
    for (const entry of next.credentials ?? []) {
      if (held.some((h) => h.credential === entry.credential && h.account === entry.account)) continue
      const region = regions[entry.credential]
      if (region === undefined || region === "") return refuse(`Name the region to check ${entry.credential} in: scro asks AWS which account its key pair is in.`)
      const caller = yield* Effect.result(awsCallerAccount(entry.credential, region))
      if (Result.isFailure(caller)) {
        return refuse(
          `scro could not check which account ${entry.credential} is in (${caller.failure.detail}). The vault must be open, and the credential must name sts.${region}.amazonaws.com.`,
        )
      }
      read.push({ credential: entry.credential, region, ...caller.success })
      if (caller.success.account !== entry.account) return refuse(`${entry.credential}'s key pair is in account ${caller.success.account}, not ${entry.account}.`)
    }
    return { issue: undefined, read }
  })
