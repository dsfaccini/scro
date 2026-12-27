/**
 * The Cloudflare gate's intent: intent version 3 over the Cloudflare
 * actions and targets (`docs/design/cloudflare.md` §8.7), plus
 *
 * - `request.operationId`, the OpenAPI operation or hand row, and
 *   `request.userAgent`, the client's `user-agent`, a hint the agent sets;
 * - each action's account, zone, resource, the DNS record after (the body)
 *   and before (the lookup), the Worker code's bindings and what it keeps
 *   of the live Worker, the KV keys, and the kinds it leaves unknown;
 * - `facts`: the operation, each finding of §8.6 and each loophole warning
 *   of an action the request carries.
 *
 * No secret reaches the intent: the classifier reads names, types, record
 * contents and destinations' hosts, never a secret's value, and the body
 * stays its HMAC.
 *
 * Also the Cloudflare `retryRequest` (§8.7): a readable multipart body, as
 * canonical JSON of its parts in order, each its name, filename, type and
 * bytes, so the random form boundary of each run drops out; and a Worker
 * upload less `assets.jwt`, the asset upload's completion token, fresh on
 * every run. A body past 64 KiB keeps `body_sha256`.
 */
import { Effect, Result, Schema } from "effect"
import { Base64Url } from "effect/encoding"
import {
  type AuthorizeRequest,
  bodyPreviewLimitOf,
  effectiveBodyPreviewLimit,
  formatBodyPreviewLimit,
} from "../authorize-request"
import { utf8 } from "../digest"
import type { GatheredIntent, RetryRequest } from "../gate-module"
import { isJsonObject, type JsonValue, parseStrictJson } from "../github/classify/json"
import { canonicalJson } from "../intent"
import { actionLabel, AgentText, IntentFact, IntentRequestV3, intentVersion, parseIntentWith, quoteSuppliedText, revealInvisible } from "../intent-schema"
import { Mode } from "../mode"
import { boundText, loopholeText } from "../render-model"
import { type Unshown, unshownFact, unshownMembers, wholeBody } from "../unshown"
import { type CloudflareActionName, cloudflareActions } from "./actions"
import {
  type CloudflareBinding,
  type CloudflareClassification,
  type CloudflareFinding,
  type CloudflareRecord,
  classifyCloudflareCall,
  cloudflareSecretBindingTypes,
  cloudflareStoreBindingTypes,
  cloudflareTargetKinds,
} from "./classify"
import type { CloudflareCallAction } from "./lookup"
import { CloudflareActionNameSchema, CloudflareCredential, type CloudflareDecision } from "./policy"
import { caught, readForm, readRequest } from "./read"
import { cloudflareResourceText, type CloudflareSignedAction, cloudflareSignedAction } from "./recheck"

const RecordSchema = Schema.Struct({
  id: Schema.optionalKey(Schema.String),
  name: Schema.optionalKey(Schema.String),
  type: Schema.optionalKey(Schema.String),
  content: Schema.optionalKey(Schema.String),
  proxied: Schema.optionalKey(Schema.Boolean),
})

const BindingSchema = Schema.Struct({ type: Schema.String, name: Schema.String })

const WorkerSchema = Schema.Struct({
  metadata: Schema.Literals(["read", "partial", "unread"]),
  bindings: Schema.Array(BindingSchema),
  keeps: Schema.Union([Schema.Literal("all"), Schema.Array(Schema.String)]),
  deletedClasses: Schema.Array(Schema.String),
  /** Absent: neither the body nor the lookup can tell. */
  secretBindings: Schema.optionalKey(Schema.Boolean),
})

export const CloudflareIntentAction = Schema.Struct({
  action: CloudflareActionNameSchema,
  /** Set exactly on `write.other`: the operation id it names. */
  operation: Schema.optionalKey(Schema.NonEmptyString),
  mode: Mode,
  operationId: Schema.NonEmptyString,
  account: Schema.optionalKey(Schema.String),
  zoneId: Schema.optionalKey(Schema.String),
  /** The zone's name, from the body or the zone lookup. */
  zone: Schema.optionalKey(Schema.String),
  /** `{kind}/{name}`; absent: unknown; `""`: the operation names none. */
  resource: Schema.optionalKey(Schema.String),
  object: Schema.optionalKey(Schema.String),
  key: Schema.optionalKey(Schema.String),
  keys: Schema.optionalKey(Schema.Struct({ count: Schema.Int, first: Schema.Array(Schema.String) })),
  /** A DNS record as the body sets it. */
  record: Schema.optionalKey(RecordSchema),
  /** A DNS record as Cloudflare has it before a write by id. */
  before: Schema.optionalKey(RecordSchema),
  worker: Schema.optionalKey(WorkerSchema),
  /** The live Worker's bindings the upload keeps. */
  kept: Schema.optionalKey(Schema.Array(BindingSchema)),
  /** The kinds the request may name but scro cannot read. */
  unknown: Schema.Array(Schema.Literals(cloudflareTargetKinds)),
})
export type CloudflareIntentAction = typeof CloudflareIntentAction.Type

export const CloudflareIntentRequest = Schema.Struct({
  ...IntentRequestV3.fields,
  /** The OpenAPI operation id, or the hand row's `scro:` id. */
  operationId: Schema.NonEmptyString,
  /** The client's `user-agent`: the agent sets it, so it is a hint only. */
  userAgent: Schema.optionalKey(Schema.String),
})
export type CloudflareIntentRequest = typeof CloudflareIntentRequest.Type

/** The Cloudflare intent, version 3. */
export const CloudflareIntent = Schema.Struct({
  version: Schema.Literal(intentVersion),
  agentId: Schema.NonEmptyString,
  instanceId: Schema.optionalKey(Schema.NonEmptyString),
  credential: CloudflareCredential,
  request: CloudflareIntentRequest,
  actions: Schema.Array(CloudflareIntentAction),
  facts: Schema.Array(IntentFact),
  agentText: Schema.Array(AgentText),
})
export type CloudflareIntent = typeof CloudflareIntent.Type

export const parseCloudflareIntent = parseIntentWith(CloudflareIntent)

const maxUserAgent = 1024

// ---------------------------------------------------------------- the retry request

/** The metadata of a Worker upload without `assets.jwt`, or the value as it is. */
const withoutJwt = (value: JsonValue): JsonValue => {
  if (!isJsonObject(value) || !isJsonObject(value.assets) || !Object.hasOwn(value.assets, "jwt")) return value
  const { jwt: _jwt, ...assets } = value.assets
  return { ...value, assets }
}

const canonicalBytes = (value: JsonValue): Uint8Array | undefined => {
  const text = canonicalJson(value)
  return Result.isSuccess(text) ? utf8(text.success) : undefined
}

/** The Cloudflare `retryRequest`. */
export const cloudflareRetryRequest = (call: AuthorizeRequest): RetryRequest | undefined => {
  if (call.body_truncated) return undefined
  const read = caught(() => readRequest(call))
  if (Result.isFailure(read)) return undefined
  const { body } = read.success
  if (body._tag === "Json") {
    const value = withoutJwt(body.value)
    const bytes = value === body.value ? undefined : canonicalBytes(value)
    return bytes === undefined ? undefined : { headers: call.headers, body: bytes }
  }
  if (body._tag !== "Form") return undefined
  const form = caught(() => readForm(body))
  if (Result.isFailure(form) || form.success.cut) return undefined
  const parts: Array<JsonValue> = []
  for (const p of form.success.parts) {
    const metadata = p.name === "metadata" ? parseStrictJson(p.bytes) : undefined
    if (metadata !== undefined && Result.isFailure(metadata)) return undefined
    const bytes = metadata === undefined ? p.bytes : canonicalBytes(withoutJwt(metadata.success))
    if (bytes === undefined) return undefined
    parts.push({
      name: p.name,
      ...(p.filename === undefined ? {} : { filename: p.filename }),
      ...(p.contentType === undefined ? {} : { contentType: p.contentType }),
      bytes: Base64Url.encode(bytes),
    })
  }
  const digest = canonicalBytes({ form: parts })
  // The boundary is the one header value each run draws afresh.
  return digest === undefined ? undefined : { headers: { ...call.headers, "content-type": "multipart/form-data" }, body: digest }
}

// ---------------------------------------------------------------- findings and loophole warnings

const named = (name: string | undefined) => (name === undefined ? "" : ` ${quoteSuppliedText(name)}`)

export const findingText = (
  finding: CloudflareFinding,
  previewLimit: number = bodyPreviewLimitOf("cloudflare"),
): { readonly label: string; readonly text: string } => {
  switch (finding.kind) {
    case "body-not-read": {
      const cap = formatBodyPreviewLimit(previewLimit)
      return { label: `Body not read past ${cap}`, text: `the body is longer than the ${cap} scro reads, so what it names past the cut is unseen` }
    }
    case "bindings-not-read":
      return { label: "Bindings not read", text: "scro could not read the Worker's metadata whole, so the code may read secrets and stores scro does not list" }
    case "secret-binding":
      return { label: "Secret binding", text: `the code can read the ${quoteSuppliedText(finding.type)} ${quoteSuppliedText(finding.name)}` }
    case "store-binding":
      return { label: "Store binding", text: `the code can reach the ${quoteSuppliedText(finding.type)} ${quoteSuppliedText(finding.name)}` }
    case "dns-record-type":
      return {
        label: `${finding.type} record`,
        text:
          finding.type === "NS"
            ? `hands${named(finding.name)} to other nameservers`
            : finding.type === "MX"
              ? `receives the mail of${named(finding.name) || " the domain"}`
              : `decides who may issue certificates for${named(finding.name) || " the domain"}`,
      }
    case "dns-apex":
      return { label: "Zone apex", text: "the record is the zone's own name" }
    case "dns-wildcard":
      return { label: "Wildcard record", text: `${quoteSuppliedText(finding.name)} answers for every name under it` }
    case "dns-unproxied":
      return { label: "Not proxied", text: `${finding.name === undefined ? "the record" : quoteSuppliedText(finding.name)} shows the origin's address` }
    case "dns-traffic":
      return { label: "Traffic", text: `traffic for ${finding.name === undefined ? "the record" : quoteSuppliedText(finding.name)} goes to ${quoteSuppliedText(finding.content)}` }
    case "r2-lifecycle-delete":
      return { label: "Lifecycle deletes objects", text: `the lifecycle rule${named(finding.rule)} deletes objects` }
    case "r2-public":
      return { label: "Public bucket", text: "anyone can read the bucket" }
    case "d1-restore":
      return { label: "Restore overwrites", text: "the restore overwrites the database" }
    case "access-include":
      return { label: "Broad Access include", text: `a policy includes ${quoteSuppliedText(finding.include)}, which lets many in` }
    case "twofactor-off":
      return { label: "Two-factor off", text: "the account stops requiring two-factor authentication" }
    case "logpush-destination":
      return { label: "Logpush destination", text: `request logs go to ${quoteSuppliedText(`${finding.scheme}://${finding.host}`)}` }
    case "email-forward":
      return { label: "Email forward", text: `mail goes to ${quoteSuppliedText(finding.address)}` }
    case "tunnel-ingress":
      return { label: "Tunnel ingress", text: `${finding.hostname === undefined ? "a hostname" : quoteSuppliedText(finding.hostname)} reaches ${quoteSuppliedText(finding.service)}` }
    case "route-whole-zone":
      return { label: "Route takes the zone", text: `the pattern ${quoteSuppliedText(finding.pattern)} takes the whole zone` }
  }
}

/** The kept live bindings a Worker upload's code can read a secret or a store through. */
const keptFindings = (kept: ReadonlyArray<CloudflareBinding>): ReadonlyArray<{ readonly label: string; readonly text: string }> =>
  kept.flatMap((b) =>
    cloudflareSecretBindingTypes.has(b.type)
      ? [{ label: "Kept secret binding", text: `the code keeps the live Worker's ${quoteSuppliedText(b.type)} ${quoteSuppliedText(b.name)}` }]
      : cloudflareStoreBindingTypes.has(b.type)
        ? [{ label: "Kept store binding", text: `the code keeps the live Worker's ${quoteSuppliedText(b.type)} ${quoteSuppliedText(b.name)}` }]
        : [],
  )

/** The actions whose loophole warning the approval shows: each one the request carries. */
export const triggeredLoopholes = (actions: ReadonlyArray<CloudflareActionName>): ReadonlyArray<CloudflareActionName> =>
  [...new Set(actions)].filter((action) => cloudflareActions[action].loophole !== undefined)

// ---------------------------------------------------------------- gather and build

/** The facts a Cloudflare approval signs, from the call classified again and what the lookups read. */
export const cloudflareFacts = (
  classification: CloudflareClassification,
  actions: ReadonlyArray<CloudflareCallAction>,
  previewLimit: number = bodyPreviewLimitOf("cloudflare"),
): ReadonlyArray<IntentFact> => [
  { key: "cloudflare:operation", label: "Cloudflare operation", value: classification.operationId, code: true },
  ...[...classification.findings.map((finding) => findingText(finding, previewLimit)), ...actions.flatMap((a) => keptFindings(a.kept ?? []))].map(
    ({ label, text }, i): IntentFact => ({ key: `finding:${i}:${label}`, label: `Finding: ${label}`, value: boundText(text, 4096), code: false }),
  ),
  ...triggeredLoopholes(actions.map((a) => a.action)).flatMap((action): ReadonlyArray<IntentFact> => {
    const loophole = cloudflareActions[action].loophole
    return loophole === undefined ? [] : [{ key: `loophole:${action}`, label: `Loophole warning: ${action}`, value: loopholeText(loophole), code: false }]
  }),
]

const recordFields = ["name", "type", "content", "proxied"]

const unshownBody = (call: AuthorizeRequest, classification: CloudflareClassification): Unshown => {
  const read = caught(() => readRequest(call))
  if (Result.isFailure(read)) return wholeBody
  const { body, match } = read.success
  if (body._tag === "None") return call.body_streamed === true ? wholeBody : []
  if (body._tag === "Form") {
    const form = caught(() => readForm(body))
    return Result.isFailure(form) || form.success.cut ? wholeBody : [...new Set(form.success.parts.map((part) => part.name))].sort()
  }
  if (body._tag !== "Json" || !isJsonObject(body.value)) return wholeBody
  const value = body.value
  const dns = match.operation.template.startsWith("/zones/{zone_id}/dns_records")
  if (!dns) {
    const target = classification.actions[0]
    if (match.operation.template === "/zones" && target?.zone !== undefined) {
      const account = value["account"]
      return [
        ...unshownMembers(value, isJsonObject(account) && target.account !== undefined ? ["name", "account"] : ["name"]),
        ...(isJsonObject(account) && target.account !== undefined ? unshownMembers(account, ["id"]).map((name) => `account.${name}`) : []),
      ]
    }
    const resource = target?.resource
    if (resource?.startsWith("bucket/") && typeof value["name"] === "string" && resource.endsWith(`/${value["name"]}`) && match.operation.method === "POST" && match.operation.template.endsWith("/r2/buckets")) {
      return unshownMembers(value, ["name"])
    }
    if (match.operation.template === "/accounts/{account_id}/workflows/{workflow_name}" && typeof value["script_name"] === "string" && resource === `worker/${value["script_name"]}`) {
      return unshownMembers(value, ["script_name"])
    }
    return unshownMembers(value, [])
  }
  if (match.operation.template.endsWith("/batch") || match.operation.template.endsWith("/scan/review")) {
    return Object.entries(value).flatMap(([name, list]) => {
      if (!Array.isArray(list) || !["posts", "patches", "puts", "deletes", "accepts", "rejects"].includes(name)) return [name]
      const shown = name === "deletes" || name === "rejects" ? ["id"] : [...recordFields, ...(name === "patches" || name === "puts" ? ["id"] : [])]
      return list.flatMap((item, index) =>
        isJsonObject(item) ? unshownMembers(item, shown).map((field) => `${name}[${index + 1}].${field}`) : [`${name}[${index + 1}]`],
      )
    })
  }
  const record = classification.actions.find((a) => a.action === "dns.record_write")?.record
  return unshownMembers(value, record === undefined ? [] : recordFields.filter((field) => Object.hasOwn(record, field)))
}

export const gatherCloudflareIntent = (call: AuthorizeRequest, decision: CloudflareDecision): Effect.Effect<GatheredIntent> =>
  Effect.sync((): GatheredIntent => {
    const classified = classifyCloudflareCall(call)
    if (Result.isFailure(classified)) {
      return { facts: [], agentText: [], unreviewable: [`scro: could not classify the request again: ${classified.failure.message}`] }
    }
    const asked = decision.actions.filter((d) => d.mode === "ask")
    return {
      facts: [
        ...cloudflareFacts(classified.success, decision.actions.map((d) => d.action), effectiveBodyPreviewLimit(call)),
        ...unshownFact(unshownBody(call, classified.success)),
      ],
      agentText: [],
      // A lookup that failed leaves the approval without what the request changes (§8.4).
      unreviewable: asked.flatMap((d) => (d.action.lookupFailed === undefined ? [] : [d.action.lookupFailed])),
    }
  })

/** A record without its absent members, as the intent keeps it. */
const recordShown = (r: CloudflareRecord): CloudflareRecord => ({
  ...(r.id === undefined ? {} : { id: r.id }),
  ...(r.name === undefined ? {} : { name: r.name }),
  ...(r.type === undefined ? {} : { type: r.type }),
  ...(r.content === undefined ? {} : { content: r.content }),
  ...(r.proxied === undefined ? {} : { proxied: r.proxied }),
})

/** An action as the intent keeps it: every absent member left out. */
export const cloudflareIntentActionOf = (action: CloudflareCallAction, mode: Mode): CloudflareIntentAction => {
  const { worker } = action
  return {
    action: action.action,
    ...(action.operation === undefined ? {} : { operation: action.operation }),
    mode,
    operationId: action.operationId,
    ...(action.account === undefined ? {} : { account: action.account }),
    ...(action.zoneId === undefined ? {} : { zoneId: action.zoneId }),
    ...(action.zone === undefined ? {} : { zone: action.zone }),
    ...(action.resource === undefined ? {} : { resource: action.resource }),
    ...(action.object === undefined ? {} : { object: action.object }),
    ...(action.key === undefined ? {} : { key: action.key }),
    ...(action.keys === undefined ? {} : { keys: action.keys }),
    ...(action.record === undefined ? {} : { record: recordShown(action.record) }),
    ...(action.before === undefined ? {} : { before: recordShown(action.before) }),
    ...(worker === undefined
      ? {}
      : {
          worker: {
            metadata: worker.metadata,
            bindings: worker.bindings,
            keeps: worker.keeps,
            deletedClasses: worker.deletedClasses,
            ...(worker.secretBindings === undefined ? {} : { secretBindings: worker.secretBindings }),
          },
        }),
    ...(action.kept === undefined ? {} : { kept: action.kept }),
    unknown: action.unknown,
  }
}

export const buildCloudflareIntent = (input: {
  readonly call: AuthorizeRequest
  readonly url: string
  readonly decision: CloudflareDecision
  readonly gathered: GatheredIntent
  readonly credential: CloudflareCredential
  readonly bodyHmac: string
}): CloudflareIntent => {
  const { call, decision, gathered } = input
  const userAgent = call.headers["user-agent"]
  const [first] = decision.actions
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
      operationId: first?.action.operationId ?? "unclassified",
      ...(userAgent === undefined ? {} : { userAgent: boundText(userAgent, maxUserAgent) }),
    },
    actions: decision.actions.map(({ action, mode }) => cloudflareIntentActionOf(action, mode)),
    facts: gathered.facts,
    agentText: gathered.agentText,
  }
}

// ---------------------------------------------------------------- reading an intent back

/** The intent's action at `index` as the policy and grants read it, rebuilt from the signed bytes. */
export const cloudflareIntentAction = (intent: CloudflareIntent, index: number): CloudflareCallAction | undefined => {
  const a = intent.actions[index]
  if (a === undefined) return undefined
  const { worker } = a
  return {
    action: a.action,
    ...(a.operation === undefined ? {} : { operation: a.operation }),
    operationId: a.operationId,
    account: a.account,
    zoneId: a.zoneId,
    zone: a.zone,
    resource: a.resource,
    ...(a.object === undefined ? {} : { object: a.object }),
    ...(a.key === undefined ? {} : { key: a.key }),
    ...(a.keys === undefined ? {} : { keys: a.keys }),
    ...(a.record === undefined ? {} : { record: a.record }),
    ...(a.before === undefined ? {} : { before: a.before }),
    ...(worker === undefined ? {} : { worker: { ...worker, secretBindings: worker.secretBindings } }),
    ...(a.kept === undefined ? {} : { kept: a.kept }),
    unknown: a.unknown,
    unresolved: [],
    lookups: [],
  }
}

/** The intent's actions as the policy and grants read them. */
export const cloudflareIntentActions = (intent: CloudflareIntent): ReadonlyArray<CloudflareCallAction> =>
  intent.actions.flatMap((_, i) => {
    const action = cloudflareIntentAction(intent, i)
    return action === undefined ? [] : [action]
  })

/** The actions as the person signed them: what the re-check and the standing deny compare. */
export const cloudflareIntentSignedActions = (intent: CloudflareIntent): ReadonlyArray<CloudflareSignedAction> =>
  cloudflareIntentActions(intent).map(cloudflareSignedAction)

export const cloudflareIntentSubject = (intent: CloudflareIntent): string =>
  Result.getOrElse(
    canonicalJson({ agentId: intent.agentId, actions: cloudflareIntentSignedActions(intent).map((a) => ({ action: actionLabel(a), targets: a.targets })) }),
    () => "",
  )

/** An action and where it acts, in a few words: `dns.record_delete on record/api.example.com (example.com)`. */
export const cloudflareActionWhere = (action: {
  readonly action: string
  readonly operation?: string
  readonly account?: string | undefined
  readonly zone?: string | undefined
  readonly resource?: string | undefined
  readonly unknown?: ReadonlyArray<string> | undefined
}): string => {
  const resource = action.resource === undefined || action.resource === "" ? undefined : cloudflareResourceText(action.resource)
  const unverifiedZone = action.zone !== undefined && action.unknown?.includes("zone") === true
  const where =
    resource !== undefined
      ? action.zone === undefined
        ? resource
        : `${resource} (${unverifiedZone ? `${action.zone}, unverified` : action.zone})`
      : action.zone !== undefined
        ? unverifiedZone
          ? `unverified zone ${action.zone}`
          : `zone ${action.zone}`
        : action.account !== undefined
          ? `account ${action.account}`
          : ""
  return where === "" ? actionLabel(action) : `${actionLabel(action)} on ${revealInvisible(where)}`
}

export const cloudflareIntentSummary = (intent: CloudflareIntent): string => {
  const asked = intent.actions.filter((a) => a.mode === "ask")
  const [first, ...rest] = asked.length > 0 ? asked : intent.actions
  if (first === undefined) return `${intent.request.operationId} ${intent.request.url}`
  const line = cloudflareActionWhere(first)
  return rest.length === 0 ? line : `${line} (+${rest.length} more)`
}

export const cloudflareIntentMatchesCredential = (intent: CloudflareIntent, credential: CloudflareCredential): boolean => intent.credential.id === credential.id
