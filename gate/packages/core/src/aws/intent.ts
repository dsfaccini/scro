/**
 * The AWS gate's intent (`gate/docs/design/aws-gate.md` §4, "The intent";
 * 5b step 8): intent version 3 over the AWS actions and targets, plus
 *
 * - `credential.account`: the account the credential map gives the
 *   credential (§6);
 * - `request.operation`: the SDK operation, which a grant keeps;
 * - `request.signing`: the call's sigv4 row, all three members, which the
 *   vault page checks against the request record;
 * - `request.userAgent`: the client's `user-agent`, a hint the agent sets;
 * - `documents`: each policy document the request carries, as parsed JSON,
 *   and what each `ask` action's section 8 lookups read (5b step 9), keyed
 *   `lookup:{action index}:{key}`;
 * - `facts`: the IAM action names, the findings, the loophole warnings a
 *   finding triggers, the members the request carries, and each secret
 *   member's byte length. The retry digest (§7) is keyed with the gate's retry
 *   key and stays in the fingerprint, out of the intent (spar-13 §4).
 *
 * No secret member's value reaches the intent: the member facts leave out
 * every path on `secret-members.ts`, and the call keeps only their byte
 * lengths (§3, "Secret members"). Nor does a body digest
 * (`bodyDigestShapes`): the member facts leave each out.
 *
 * Also the AWS `retryRequest` (§7; spar-12 §6.3): the call less its
 * idempotency tokens, taken out at their model location from the members the
 * reader parsed, the rest serialized from those members.
 */
import { Effect, Result, Schema } from "effect"
import { Base64 } from "effect/encoding"
import {
  type AuthorizeRequest,
  bodyPreviewLimitOf,
  CredentialStamp,
  effectiveBodyPreviewLimit,
  formatBodyPreviewLimit,
  Signing,
} from "../authorize-request"
import { utf8 } from "../digest"
import type { GatheredIntent, RetryRequest } from "../gate-module"
import { isJsonObject, type JsonValue, parseStrictJson, parseStrictJsonText } from "../github/classify/json"
import { canonicalJson } from "../intent"
import {
  extractLlmPayload,
  isLlmBedrockOperation,
  type PayloadVisibility,
  payloadVisibilityMaxChars,
} from "../llm-payload"
import {
  actionLabel,
  AgentText,
  IntentDocument,
  IntentFact,
  IntentRequestV3,
  IntentRequestV3BodySha256,
  intentVersion,
  parseIntentWith,
  quoteSuppliedText,
  revealInvisible,
} from "../intent-schema"
import { Mode } from "../mode"
import { boundText, renderBounds } from "../render-model"
import { type Unshown, truncatedAndUnshownFacts, wholeBody } from "../unshown"
import { type AwsActionName, awsActions } from "./actions"
import {
  type AwsClassification,
  type AwsFinding,
  type AwsTarget,
  type AwsTargetKind,
  classifyAwsRead,
  covers,
  policyDocumentMembers,
} from "./classify"
import { AwsActionFactsSchema, AwsGrantTarget, AwsGrantTargets } from "./grant"
import { type AwsMemberRef, type AwsServiceModel, type ServiceModelName, serviceModelNames } from "./model"
import { awsModels } from "./models.gen"
import {
  AccountId,
  AwsActionNameSchema,
  type AwsCallAction,
  type AwsDecision,
  awsPayloadVisibilityOf,
  type AwsPolicy,
  awsTargetKinds,
  bucketOwnerKey,
  callAccount,
  targetAccount,
  verifiedBucketOwner,
} from "./policy"
import { AwsDocument, type AwsReadCall, type AwsValue, type ReadableCall, readAwsCall } from "./read"
import { type AwsSignedAction, lookedUpText } from "./recheck"
import { secretMembers } from "./secret-members"

/** What the classifier says of one action beyond its targets (`AwsActionFacts`), as signed. */
export const AwsIntentActionFacts = AwsActionFactsSchema

/** An action as the person signs it: each target with its name, ARN, account and region, as a grant keeps it. */
export const AwsIntentAction = Schema.Struct({
  action: AwsActionNameSchema,
  /** Set exactly on `write.other`: the SDK operation it names. */
  operation: Schema.optionalKey(Schema.NonEmptyString),
  mode: Mode,
  targets: AwsGrantTargets,
  facts: AwsIntentActionFacts,
})
export type AwsIntentAction = typeof AwsIntentAction.Type

/**
 * The credential the request goes out with, the account the credential map
 * gives it, absent when it gives none, and the credential stamp of its key
 * pair, absent on an intent from before grants kept the key.
 */
export const AwsIntentCredential = Schema.Struct({
  id: Schema.NonEmptyString,
  account: Schema.optionalKey(AccountId),
  stamp: Schema.optionalKey(CredentialStamp),
})
export type AwsIntentCredential = typeof AwsIntentCredential.Type

const awsRequestFields = {
  /** The SDK operation the readers matched. */
  operation: Schema.NonEmptyString,
  /** The call's sigv4 row, which the vault page compares with the request record's. */
  signing: Schema.NullOr(Signing),
  /** The client's `user-agent`: the agent sets it, so it is a hint only. */
  userAgent: Schema.optionalKey(Schema.String),
}

export const AwsIntentRequest = Schema.Struct({ ...IntentRequestV3.fields, ...awsRequestFields })
export type AwsIntentRequest = typeof AwsIntentRequest.Type

/** The request summary of an AWS intent from before the body HMAC (C86), which only stored approvals carry. */
export const AwsIntentRequestBodySha256 = Schema.Struct({ ...IntentRequestV3BodySha256.fields, ...awsRequestFields })

/** The AWS intent, version 3. There is no earlier AWS intent to decode. */
export const AwsIntent = Schema.Struct({
  version: Schema.Literal(intentVersion),
  agentId: Schema.NonEmptyString,
  instanceId: Schema.optionalKey(Schema.NonEmptyString),
  credential: AwsIntentCredential,
  request: Schema.Union([AwsIntentRequest, AwsIntentRequestBodySha256]),
  actions: Schema.Array(AwsIntentAction),
  facts: Schema.Array(IntentFact),
  agentText: Schema.Array(AgentText),
  documents: Schema.Array(IntentDocument),
})
export type AwsIntent = typeof AwsIntent.Type

/** Parses canonical AWS intent JSON. Fails on non-canonical text or another shape. */
export const parseAwsIntent = parseIntentWith(AwsIntent)

/** The longest member value a fact shows; past it the value is cut, and the body digest still covers the whole. */
export const maxMemberText = 4096

/** The longest `user-agent` the intent keeps. */
const maxUserAgent = 1024

/** The models' member reference for each top-level input member of the operation. */
const inputMemberRefs = (model: AwsServiceModel | undefined, read: AwsReadCall): ReadonlyArray<readonly [string, AwsMemberRef]> => {
  const shape = read.operation.input === undefined ? undefined : model?.shapes[read.operation.input.shape]
  return Object.entries(shape?.members ?? {})
}

const modelOf = (name: ServiceModelName): AwsServiceModel | undefined => awsModels.find((m) => m.serviceModel === name)

// ---------------------------------------------------------------- the retry request

/** A member value as JSON for the retry body: a blob as base64, a document as its JSON. */
const retryJson = (value: AwsValue): JsonValue => {
  if (typeof value === "string" || typeof value === "number" || typeof value === "boolean") return value
  if (value instanceof Uint8Array) return Base64.encode(value)
  if (value instanceof AwsDocument) return value.value
  if (Array.isArray(value)) return value.map(retryJson)
  return Object.fromEntries(Object.entries(value).map(([key, member]) => [key, retryJson(member)]))
}

/**
 * The AWS `retryRequest` (§7; spar-12 §6.3): the members the operation's
 * model marks `idempotencyToken` that the reader parsed, each taken out at
 * its location. A header token leaves the headers by its `locationName`; a
 * body token leaves the members, and the body is the canonical JSON of the
 * members that remain, every member the reader parsed but the tokens. No
 * name outside the operation's model is matched, and no second parser runs.
 * `user-agent` leaves the headers too: botocore lists the SDK features a
 * call used, `m/…`, in the order of a Python set, which differs from one
 * process to the next, so two runs of one `aws` command differ there.
 *
 * The body stays `undefined`, so `body_sha256` stands, when no token sits in
 * the body or the body was cut. `undefined` for a call the readers refuse,
 * which the classifier denies.
 */
export const awsRetryRequest = (call: ReadableCall): RetryRequest | undefined => {
  const read = readAwsCall(call)
  if (Result.isFailure(read)) return undefined
  const { members } = read.success
  const tokens = inputMemberRefs(modelOf(read.success.serviceModel), read.success).filter(
    ([name, ref]) => ref.idempotencyToken === true && members[name] !== undefined,
  )
  const tokenHeaders = new Set(tokens.flatMap(([name, ref]) => (ref.location === "header" ? [(ref.locationName ?? name).toLowerCase()] : [])))
  const headers = Object.fromEntries(Object.entries(call.headers).filter(([name]) => name !== "user-agent" && !tokenHeaders.has(name)))
  const inBody = tokens.some(([, ref]) => ref.location === undefined)
  if (!inBody || read.success.bodyTruncated || call.body_truncated) return { headers, body: undefined }
  const rest: Record<string, JsonValue> = {}
  for (const [name, value] of Object.entries(members)) if (!tokens.some(([token]) => token === name)) rest[name] = retryJson(value)
  const text = canonicalJson(rest)
  return { headers, body: Result.isSuccess(text) ? utf8(text.success) : undefined }
}

// ---------------------------------------------------------------- findings and loophole warnings

const capitalize = (text: string): string => (text === "" ? "" : `${text.charAt(0).toUpperCase()}${text.slice(1)}`)

/** A finding as the approval shows it. */
export const findingText = (
  finding: AwsFinding,
  previewLimit: number = bodyPreviewLimitOf("aws"),
): { readonly label: string; readonly text: string } => {
  switch (finding.kind) {
    case "other-account":
      return { label: "Another account", text: capitalize(`${finding.where} names account ${finding.account}, not the credential's`) }
    case "any-principal":
      return { label: "Any principal", text: capitalize(`${finding.where} allows any principal (*), or every principal but those it names`) }
    case "unread-document":
      return { label: "Unread policy document", text: `The policy document in ${finding.where} could not be read by scro, so it may name anyone` }
    case "no-bucket-owner":
      return { label: "No bucket owner", text: `Bucket ${quoteSuppliedText(finding.bucket)} (${finding.where}) has no expected owner, so it may be any account's` }
    case "named-grantee":
      return { label: "Named grantee", text: capitalize(`${finding.where} grants to ${quoteSuppliedText(finding.grantee)}, which scro cannot map to an account`) }
    case "public-grant":
      return { label: "Public grant", text: capitalize(`${finding.where} grants to ${quoteSuppliedText(finding.grantee)}`) }
    case "public-document":
      return { label: "Public document", text: capitalize(`${finding.where} shares the document with All accounts`) }
    case "public-access-block-off":
      return { label: "Public access block off", text: `The request turns off ${finding.flags.join(", ")}` }
    case "body-may-name-s3-object":
      return { label: "Body may name an S3 object", text: capitalize(`${finding.where} may name an S3 object, which the model reads with this credential`) }
    case "body-not-read": {
      const cap = formatBodyPreviewLimit(previewLimit)
      return { label: "Body not read", text: `The body is longer than the ${cap} scro reads, so an S3 object it names past the cut is unseen` }
    }
    case "body-not-json":
      return { label: "Body not JSON", text: capitalize(`${finding.where} is not strict JSON, so scro cannot see whether it names an S3 object`) }
    case "bypasses-governance":
      return {
        label: "Bypasses governance retention",
        text: "The request also deletes, or shortens the retention of, an object version under governance retention",
      }
    case "may-replace-object":
      return { label: "May replace an object", text: `The put has no If-None-Match: *, so it replaces any object at ${quoteSuppliedText(`s3://${finding.bucket}/${finding.key}`)}` }
    case "llm-high-risk-tool":
      return {
        label: "High-risk model tools",
        text: `Request declares high-risk model tools: ${finding.categories.join(", ")}`,
      }
    case "public-ingress": {
      const proto = finding.protocol === undefined ? "" : finding.protocol === "-1" ? " all protocols" : ` ${finding.protocol}`
      const ports =
        finding.fromPort === undefined
          ? ""
          : finding.toPort !== undefined && finding.toPort !== finding.fromPort
            ? ` ports ${finding.fromPort}-${finding.toPort}`
            : ` port ${finding.fromPort}`
      return {
        label: "Public ingress",
        text: capitalize(`${finding.where} allows ${finding.cidr}${proto}${ports}`),
      }
    }
    case "user-data-present":
      return {
        label: "UserData present",
        text: capitalize(`${finding.where} carries ${finding.bytes} bytes of UserData (not shown)`),
      }
    case "delete-on-termination":
      return {
        label: "DeleteOnTermination",
        text: capitalize(`${finding.where} sets DeleteOnTermination=${finding.enabled}`),
      }
    case "imds-v1-allowed":
      return {
        label: "IMDSv1 allowed",
        text: capitalize(`${finding.where} sets HttpTokens=optional, allowing IMDSv1`),
      }
    case "public-ami-or-snapshot":
      return {
        label: "Public AMI or snapshot",
        text: capitalize(`${finding.where} grants public AMI or snapshot access, or disables public access block`),
      }
  }
}

const resourcePolicyFindings: ReadonlyArray<AwsFinding["kind"]> = ["any-principal", "other-account", "named-grantee", "unread-document", "public-document"]
const bucketAccessFindings: ReadonlyArray<AwsFinding["kind"]> = ["public-grant", "other-account", "named-grantee", "public-access-block-off"]

/**
 * The findings that trigger an action's loophole warning (§6, "The AWS
 * warnings", column "When"). An action with a warning and no entry here
 * carries it always, so every approval that names it signs it.
 */
export const loopholeFindings: Readonly<Partial<Record<AwsActionName, ReadonlyArray<AwsFinding["kind"]>>>> = {
  "bucket.policy_write": resourcePolicyFindings,
  "secret.policy_write": resourcePolicyFindings,
  "ssm.policy_write": resourcePolicyFindings,
  "bucket.acl_write": bucketAccessFindings,
  "bucket.public_access_write": bucketAccessFindings,
  "ec2.network_write": ["public-ingress"],
}

/** The actions of the call whose loophole warning applies: always, or because a finding triggers it. */
export const triggeredLoopholes = (actions: ReadonlyArray<AwsActionName>, findings: ReadonlyArray<AwsFinding>): ReadonlyArray<AwsActionName> =>
  [...new Set(actions)].filter((action) => {
    if (awsActions[action].loophole === undefined) return false
    const when = loopholeFindings[action]
    return when === undefined || findings.some((f) => when.includes(f.kind))
  })

// ---------------------------------------------------------------- the members a request carries

/**
 * The S3 input shapes that hold a digest of a body (spar-14 §4.1): this
 * request's (`Content-MD5`, `x-amz-checksum-*`), a part's in
 * `CompleteMultipartUpload`, or a stored object's ETag in a condition. Each
 * is an unkeyed hash a reader could test guesses at the body against, so the
 * intent leaves them out (C86). They are not secret members: the proxy
 * process must still forward them to S3.
 */
export const bodyDigestShapes: ReadonlySet<string> = new Set([
  "ChecksumCRC32",
  "ChecksumCRC32C",
  "ChecksumCRC64NVME",
  "ChecksumMD5",
  "ChecksumSHA1",
  "ChecksumSHA256",
  "ChecksumSHA512",
  "ChecksumXXHASH128",
  "ChecksumXXHASH3",
  "ChecksumXXHASH64",
  "ContentMD5",
  "CopySourceIfMatch",
  "CopySourceIfNoneMatch",
  "ETag",
  "IfMatch",
  "IfNoneMatch",
  "ObjectIfMatch",
  "RenameSourceIfMatch",
  "RenameSourceIfNoneMatch",
])

const isBodyDigest = (model: AwsServiceModel, shape: string): boolean => model.serviceModel === "s3" && bodyDigestShapes.has(shape)

/**
 * A member value as JSON for a fact, without the secret members and body
 * digests under it: a blob shows its byte length only, a document its JSON.
 */
const shownJson = (model: AwsServiceModel, shape: string, value: AwsValue, path: string, secret: ReadonlyArray<string>): JsonValue | undefined => {
  if (covers(secret, path) || isBodyDigest(model, shape)) return undefined
  if (typeof value === "string" || typeof value === "number" || typeof value === "boolean") return value
  if (value instanceof Uint8Array) return `${value.length} bytes`
  if (value instanceof AwsDocument) return value.value
  const s = model.shapes[shape]
  if (Array.isArray(value)) {
    const item = s?.member?.shape ?? ""
    return value.flatMap((v) => {
      const j = shownJson(model, item, v, `${path}[]`, secret)
      return j === undefined ? [] : [j]
    })
  }
  const out: Record<string, JsonValue> = Object.create(null)
  for (const [k, v] of Object.entries(value)) {
    const mapValue = s?.type === "map" ? s.value?.shape : undefined
    const ref = s?.members?.[k]
    const j =
      mapValue !== undefined
        ? shownJson(model, mapValue, v, `${path}{}`, secret)
        : ref === undefined
          ? undefined
          : shownJson(model, ref.shape, v, `${path}.${k}`, secret)
    if (j !== undefined) out[k] = j
  }
  return out
}

/** Compare the rendered shape to the parsed member, including every own map key. */
const showsMember = (value: AwsValue, shown: JsonValue | undefined): boolean => {
  if (typeof value !== "object") return shown === value
  if (value instanceof Uint8Array) return false
  if (value instanceof AwsDocument) return shown === value.value
  if (Array.isArray(value)) return Array.isArray(shown) && value.length === shown.length && value.every((member, i) => showsMember(member, shown[i]))
  return shown !== undefined && isJsonObject(shown) &&
    Object.entries(value).every(([key, member]) => Object.hasOwn(shown, key) && showsMember(member, shown[key]))
}

/** Whether a parsed document can sit in the intent as JSON: safe integers, strings and nesting within the render model's bounds. */
export const canonicalSafe = (value: JsonValue, depth: number): boolean => {
  if (depth > renderBounds.depth) return false
  if (typeof value === "number") return Number.isSafeInteger(value)
  if (typeof value === "string") return value.length <= renderBounds.leafString
  if (Array.isArray(value)) return value.every((v) => canonicalSafe(v, depth + 1))
  if (value === null || typeof value === "boolean") return true
  return Object.values(value).every((v) => canonicalSafe(v, depth + 1))
}

/** A document sits at `/documents/{i}/document`, three levels under the root. */
export const documentDepth = 3

/** The intent key of a document action `index`'s lookups read: `lookup:{index}:{key}`. */
const lookupKeyPrefix = (index: number) => `lookup:${index}:`

interface Carried {
  readonly facts: ReadonlyArray<IntentFact>
  readonly documents: ReadonlyArray<IntentDocument>
  readonly unshown: Unshown
  readonly truncated: ReadonlyArray<string>
  readonly policyRedacted: ReadonlyArray<string>
  readonly llmFindings: ReadonlyArray<AwsFinding>
  readonly truncatedBound: number
}

const awsValueToJson = (value: AwsValue): JsonValue => {
  if (typeof value === "string" || typeof value === "number" || typeof value === "boolean") return value
  if (value instanceof Uint8Array) return Base64.encode(value)
  if (value instanceof AwsDocument) return value.value
  if (Array.isArray(value)) return value.map(awsValueToJson)
  const out: Record<string, JsonValue> = Object.create(null)
  for (const [k, v] of Object.entries(value)) out[k] = awsValueToJson(v)
  return out
}

const carriedLlm = (
  read: AwsReadCall,
  classification: AwsClassification,
  visibility: PayloadVisibility,
): Carried | undefined => {
  if (!isLlmBedrockOperation(read.serviceModel, read.operation.name)) return undefined
  const model = modelOf(read.serviceModel)
  if (model === undefined) return undefined
  const secret = secretMembers[read.serviceModel][read.operation.name]?.input ?? []
  const targetMembers = new Set(classification.actions.flatMap((a) => Object.values(a.targets).flatMap((t) => (t === undefined ? [] : [t.where]))))
  const isInvoke = read.operation.name === "InvokeModel" || read.operation.name === "InvokeModelWithResponseStream"
  const maxChars = visibility === "full" ? maxMemberText : payloadVisibilityMaxChars.summary

  if (isInvoke) {
    if (read.bodyTruncated) return undefined
    const body = read.members["body"]
    if (!(body instanceof Uint8Array)) return undefined
    const parsed = parseStrictJson(body)
    if (Result.isFailure(parsed) || !isJsonObject(parsed.success)) return undefined
    const extracted = extractLlmPayload(parsed.success, visibility, { where: "body", maxFullChars: maxMemberText })
    const facts = [...extracted.facts]
    const unshown = [...extracted.unshown]
    const truncated = [...extracted.truncated]
    const policyRedacted = [...extracted.policyRedacted]
    for (const [name, ref] of inputMemberRefs(model, read)) {
      const value = read.members[name]
      if (name === "body" || value === undefined || ref.idempotencyToken === true || targetMembers.has(name)) continue
      if (covers(secret, name)) {
        unshown.push(name)
        continue
      }
      if (visibility === "redacted" || visibility === "counts_only" || visibility === "tool_names") {
        policyRedacted.push(name)
        continue
      }
      const shown = shownJson(model, ref.shape, value, name, secret)
      const text = typeof shown === "string" ? shown : shown === undefined ? undefined : Result.getOrUndefined(canonicalJson(shown))
      const bounded = text === undefined ? undefined : boundText(text, maxChars)
      if (bounded !== undefined) facts.push({ key: `member:${name}`, label: name, value: bounded, code: false })
      if (text === undefined || !showsMember(value, shown)) unshown.push(name)
      else if (text.length > maxChars) truncated.push(name)
    }
    return {
      facts,
      documents: [],
      unshown: [...new Set(unshown)].sort(),
      truncated: [...new Set(truncated)].sort(),
      policyRedacted: [...new Set(policyRedacted)].sort(),
      llmFindings: extracted.findings,
      truncatedBound: maxChars,
    }
  }

  // Converse / ConverseStream structured input members
  const source: Record<string, JsonValue> = Object.create(null)
  const extraUnshown: Array<string> = []
  for (const [name, ref] of inputMemberRefs(model, read)) {
    const value = read.members[name]
    if (value === undefined || ref.idempotencyToken === true || targetMembers.has(name)) continue
    if (covers(secret, name)) {
      extraUnshown.push(name)
      continue
    }
    source[name] = awsValueToJson(value)
  }
  const extracted = extractLlmPayload(source, visibility, { where: "body", maxFullChars: maxMemberText })
  return {
    facts: extracted.facts,
    documents: [],
    unshown: read.bodyTruncated ? wholeBody : [...new Set([...extraUnshown, ...extracted.unshown])].sort(),
    truncated: read.bodyTruncated ? [] : extracted.truncated,
    policyRedacted: extracted.policyRedacted,
    llmFindings: extracted.findings,
    truncatedBound: maxChars,
  }
}

/**
 * What the request carries, outside its targets: each policy document as a
 * document, or a text fact when it is not canonical-safe; every other
 * top-level member as a fact, less its idempotency tokens, secret members
 * and body digests.
 */
const carried = (read: AwsReadCall, classification: AwsClassification, visibility: PayloadVisibility): Carried => {
  const llm = carriedLlm(read, classification, visibility)
  if (llm !== undefined) return llm
  const model = modelOf(read.serviceModel)
  if (model === undefined) {
    return { facts: [], documents: [], unshown: wholeBody, truncated: [], policyRedacted: [], llmFindings: [], truncatedBound: maxMemberText }
  }
  const secret = secretMembers[read.serviceModel][read.operation.name]?.input ?? []
  const targetMembers = new Set(classification.actions.flatMap((a) => Object.values(a.targets).flatMap((t) => (t === undefined ? [] : [t.where]))))
  const facts: Array<IntentFact> = []
  const documents: Array<IntentDocument> = []
  const unshown: Array<string> = []
  const truncated: Array<string> = []
  for (const [name, ref] of inputMemberRefs(model, read)) {
    const value = read.members[name]
    if (value === undefined || ref.idempotencyToken === true || targetMembers.has(name)) continue
    if (covers(secret, name)) {
      unshown.push(name)
      continue
    }
    if (policyDocumentMembers.has(name) && typeof value === "string") {
      const parsed = parseStrictJsonText(value)
      if (Result.isSuccess(parsed) && canonicalSafe(parsed.success, documentDepth)) {
        documents.push({ key: `document:${name}`, label: `${name}, as the request carries it`, document: parsed.success })
      } else {
        facts.push({ key: `document:${name}`, label: `${name}, as text`, value: boundText(value, maxMemberText), code: true })
        if (value.length > maxMemberText) truncated.push(name)
      }
      continue
    }
    const shown = shownJson(model, ref.shape, value, name, secret)
    const text = typeof shown === "string" ? shown : shown === undefined ? undefined : Result.getOrUndefined(canonicalJson(shown))
    const bounded = text === undefined ? undefined : boundText(text, maxMemberText)
    if (bounded !== undefined) facts.push({ key: `member:${name}`, label: name, value: bounded, code: true })
    if (text === undefined || !showsMember(value, shown)) unshown.push(name)
    else if (text.length > maxMemberText) truncated.push(name)
  }
  return read.bodyTruncated
    ? { facts, documents, unshown: wholeBody, truncated: [], policyRedacted: [], llmFindings: [], truncatedBound: maxMemberText }
    : { facts, documents, unshown: unshown.sort(), truncated: truncated.sort(), policyRedacted: [], llmFindings: [], truncatedBound: maxMemberText }
}

// ---------------------------------------------------------------- gather and build

const unreviewable = (message: string): GatheredIntent => ({ facts: [], agentText: [], unreviewable: [message] })

/**
 * The facts and documents an AWS approval signs (§4). It reads and
 * classifies the call again, as the module's classifier did, so it sees the
 * findings and members the decision does not carry. The documents a section
 * 8 lookup read, such as a bucket's current policy, come with the decision's
 * actions (`AwsCallAction.lookup`); a lookup that failed makes the call
 * unreviewable, so the gate denies.
 */
export const gatherAwsIntent = (call: AuthorizeRequest, decision: AwsDecision, policy: AwsPolicy): Effect.Effect<GatheredIntent> =>
  Effect.sync((): GatheredIntent => {
    const failed = decision.actions.flatMap(({ action }) => (action.lookup?._tag === "Failed" ? [action.lookup.message] : []))
    if (failed.length > 0) return { facts: [], agentText: [], unreviewable: failed }
    const lookedUp = decision.actions.flatMap(({ action }, i): ReadonlyArray<IntentDocument> =>
      action.lookup?._tag === "Found" ? action.lookup.documents.map((d) => ({ ...d, key: `${lookupKeyPrefix(i)}${d.key}` })) : [],
    )
    const read = readAwsCall(call)
    if (Result.isFailure(read)) return unreviewable(`scro: could not read the request again: ${read.failure.message}`)
    const account = callAccount(policy, call.credential_ids)
    const classified = classifyAwsRead(read.success, { url: call.url, region: call.signing?.region ?? "" }, account === undefined ? {} : { credentialAccount: account })
    if (Result.isFailure(classified)) return unreviewable(`scro: could not classify the request again: ${classified.failure.message}`)
    const classification = classified.success
    const visibility = awsPayloadVisibilityOf(policy)
    const { facts: members, documents, unshown, truncated, policyRedacted, llmFindings, truncatedBound } = carried(read.success, classification, visibility)
    const hidesBody = call.body_streamed === true || read.success.opaqueBody === true
    const ownerChecked = new Set(decision.actions.flatMap(({ action }) => (verifiedBucketOwner(action) === undefined ? [] : [action.targets.bucket?.where])))
    const allFindings = [...classification.findings.filter((f) => f.kind !== "no-bucket-owner" || !ownerChecked.has(f.where)), ...llmFindings]
    const omitted = hidesBody && unshown !== wholeBody ? (unshown.length === 0 ? wholeBody : ["Body", ...unshown]) : unshown
    const facts: ReadonlyArray<IntentFact> = [
      {
        key: "aws:iam-actions",
        label: "IAM actions",
        value: classification.iamActions.length === 0 ? "none listed" : classification.iamActions.join(", "),
        code: true,
      },
      ...allFindings.map((finding, i): IntentFact => {
        const { label, text } = findingText(finding, effectiveBodyPreviewLimit(call))
        return { key: `finding:${i}:${finding.kind}`, label: `Finding: ${label}`, value: text, code: false }
      }),
      ...members,
      ...truncatedAndUnshownFacts(omitted, truncated, truncatedBound, policyRedacted, visibility),
      ...classification.secretMembers.map(
        (s): IntentFact => ({ key: `secret:${s.where}`, label: `Secret member ${s.where}`, value: `${s.bytes} bytes, not shown`, code: false }),
      ),
    ]
    return { facts, agentText: [], unreviewable: [], documents: [...documents, ...lookedUp] }
  })

const intentTargets = (action: AwsCallAction): AwsGrantTargets => {
  const out: { -readonly [K in keyof AwsGrantTargets]: AwsGrantTargets[K] } = {}
  for (const kind of awsTargetKinds) {
    const target: AwsTarget | undefined = action.targets[kind]
    if (target === undefined) continue
    const account = targetAccount(target, action.call)
    out[kind] = {
      name: target.name,
      ...(target.arn === undefined ? {} : { arn: target.arn }),
      ...(account === undefined ? {} : { account }),
      region: target.region,
    }
  }
  return out
}

/** The AWS intent for a decision the module asks about. */
export const buildAwsIntent = (input: {
  readonly call: AuthorizeRequest
  readonly url: string
  readonly decision: AwsDecision
  readonly gathered: GatheredIntent
  readonly credential: AwsIntentCredential
  readonly bodyHmac: string
}): AwsIntent => {
  const { call, decision, gathered } = input
  const userAgent = call.headers["user-agent"]
  return {
    version: intentVersion,
    agentId: call.agent_id,
    ...(call.instance_id === undefined ? {} : { instanceId: call.instance_id }),
    credential: input.credential,
    request: {
      method: call.method.toUpperCase(),
      url: input.url,
      sentUrl: call.url,
      bodyHmac: input.bodyHmac,
      bodyTruncated: call.body_truncated,
      operation: decision.actions[0]?.action.call.operation ?? "unclassified",
      signing: call.signing,
      ...(userAgent === undefined ? {} : { userAgent: boundText(userAgent, maxUserAgent) }),
    },
    actions: decision.actions.map(({ action, mode }) => ({
      action: action.action,
      ...(action.operation === undefined ? {} : { operation: action.operation }),
      mode,
      targets: intentTargets(action),
      facts: action.facts,
    })),
    facts: gathered.facts,
    agentText: gathered.agentText,
    documents: gathered.documents ?? [],
  }
}

// ---------------------------------------------------------------- reading an intent back

/** A target in one text, as `awsTargetText` writes it, so the re-check compares the signed and the fresh action. */
export const awsIntentTargetText = (target: AwsGrantTarget): string =>
  `${target.arn ?? target.name} (account ${target.account ?? "unknown"}, region ${target.region === "" ? "none" : target.region})`

const presentKinds = (targets: AwsGrantTargets): ReadonlyArray<AwsTargetKind> => awsTargetKinds.filter((k) => targets[k] !== undefined)

/** The documents the lookups of the action at `index` read, by their key within the action. */
const lookedUpOf = (intent: AwsIntent, index: number): ReadonlyArray<IntentDocument> => {
  const prefix = lookupKeyPrefix(index)
  return intent.documents.flatMap((d) => (d.key.startsWith(prefix) ? [{ ...d, key: d.key.slice(prefix.length) }] : []))
}

/** The action's targets as the approval names them: a bucket owner a lookup confirmed counts as the account of the bucket and its key. */
export const awsShownTargets = (intent: AwsIntent, index: number): AwsGrantTargets => {
  const targets = intent.actions[index]?.targets ?? {}
  const owner = lookedUpOf(intent, index).find((d) => d.key === bucketOwnerKey)?.document
  if (typeof owner !== "string") return targets
  const { bucket, key } = targets
  return {
    ...targets,
    ...(bucket === undefined ? {} : { bucket: { ...bucket, account: owner } }),
    ...(key === undefined ? {} : { key: { ...key, account: owner } }),
  }
}

/** The actions as the person signed them, with what their lookups read: what the re-check and the standing deny compare. */
export const awsIntentSignedActions = (intent: AwsIntent): ReadonlyArray<AwsSignedAction> =>
  intent.actions.map((a, i) => {
    const targets: Partial<Record<AwsTargetKind, string>> = {}
    for (const kind of presentKinds(a.targets)) {
      const target = a.targets[kind]
      if (target !== undefined) targets[kind] = awsIntentTargetText(target)
    }
    const current = lookedUpText(lookedUpOf(intent, i))
    return {
      action: a.action,
      ...(a.operation === undefined ? {} : { operation: a.operation }),
      targets,
      ...(current === undefined ? {} : { current }),
    }
  })

/** What the intent asks about: the agent, and each action on its targets. */
export const awsIntentSubject = (intent: AwsIntent): string =>
  Result.getOrElse(
    canonicalJson({ agentId: intent.agentId, actions: awsIntentSignedActions(intent).map((a) => ({ action: actionLabel(a), targets: a.targets })) }),
    () => "",
  )

/** The intent in one line, for the agent, the queue and notifications: the actions that need approval and their targets. */
export const awsIntentSummary = (intent: AwsIntent): string => {
  const asked = intent.actions.filter((a) => a.mode === "ask")
  const [first, ...rest] = asked.length > 0 ? asked : intent.actions
  if (first === undefined) return `${intent.request.operation} ${intent.request.url}`
  const targets = presentKinds(first.targets).map((kind) => `${kind} ${revealInvisible(first.targets[kind]?.name ?? "")}`)
  const line = [actionLabel(first), ...targets].join(" ")
  return rest.length === 0 ? line : `${line} (+${rest.length} more)`
}

/**
 * Whether an approval of `intent` may let a request with `credential`
 * through (spar-14 §2.1): the same credential, mapped to the account the
 * intent signed. A credential the call sees unmapped, or an intent that
 * signed none, never matches, so an approval never reaches an account the
 * person did not approve it for.
 */
export const awsIntentMatchesCredential = (intent: AwsIntent, credential: AwsIntentCredential): boolean =>
  intent.credential.id === credential.id && intent.credential.account !== undefined && intent.credential.account === credential.account

/**
 * Why no approval can let a request with `credential` through: the call sees
 * it unmapped (`awsIntentMatchesCredential`). `mapped` is the account the
 * policy in force maps it to, if any. A verified account mismatch is already
 * refused before this check.
 */
export const awsUnapprovable = (credential: AwsIntentCredential, mapped: string | undefined): string | undefined => {
  const { id } = credential
  if (credential.account !== undefined) return undefined
  if (mapped === undefined) return `the policy maps ${id} to no account, so no approval can let it through\nPropose its account: a MapCredential edit with scro policy propose --gate aws. The person can also map it on the policy page.`
  return `scro has not confirmed that ${id} is in account ${mapped}, so no approval can let it through\nIts account check failed or has not run for this key pair; scro checks again on a later call.`
}

const isServiceModel = (name: string): name is ServiceModelName => serviceModelNames.some((n) => n === name)

/**
 * The intent's action at `index` as the policy and grants read it, rebuilt
 * from the signed bytes: the grant offer and `approval.finish`'s grant check
 * (`checkedAwsGrant`) run on it. `undefined` when the intent names no
 * service model the gate vendors.
 */
export const awsIntentCallAction = (intent: AwsIntent, index: number): AwsCallAction | undefined => {
  const action = intent.actions[index]
  const signing = intent.request.signing
  if (action === undefined || signing === null || !isServiceModel(signing.service_model)) return undefined
  const targets: { -readonly [K in AwsTargetKind]?: AwsTarget } = {}
  for (const kind of presentKinds(action.targets)) {
    const t = action.targets[kind]
    if (t === undefined) continue
    targets[kind] = {
      name: t.name,
      ...(t.arn === undefined ? {} : { arn: t.arn }),
      account: t.account === undefined ? { _tag: "Unknown" } : { _tag: "Named", id: t.account },
      region: t.region,
      where: "",
    }
  }
  const { account, id, stamp } = intent.credential
  const documents = lookedUpOf(intent, index)
  return {
    ...(documents.length === 0 ? {} : { lookup: { _tag: "Found" as const, documents } }),
    action: action.action,
    ...(action.operation === undefined ? {} : { operation: action.operation }),
    targets,
    facts: action.facts,
    unresolved: [],
    call: {
      serviceModel: signing.service_model,
      operation: intent.request.operation,
      region: signing.region,
      ...(account === undefined ? {} : { credentialAccount: account }),
      ...(account === undefined || stamp === undefined ? {} : { credentialKey: { id, stamp } }),
    },
  }
}
