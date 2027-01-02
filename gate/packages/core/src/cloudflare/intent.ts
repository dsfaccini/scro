/**
 * The Cloudflare gate's intent: intent version 3 over the Cloudflare
 * actions and targets (`docs/design/cloudflare.md` §8.7), plus
 *
 * - `request.operationId`, the OpenAPI operation or hand row, and
 *   `request.userAgent`, the client's `user-agent`, a hint the agent sets;
 * - each action's account, zone, resource, the DNS record after (the body)
 *   and before (the lookup), the Worker code's bindings and what it keeps
 *   of the live Worker, the KV keys, and the kinds it leaves unknown;
 * - `facts`: the operation and each finding of §8.6.
 *
 * No secret reaches the intent: the classifier reads names, types, record
 * contents and destinations' hosts, never a secret's value, and the body
 * stays its HMAC.
 *
 * Also the Cloudflare `retryRequest` (§8.7): the headers less the ones that
 * only name the client's run; a readable JSON body as canonical JSON; a
 * readable multipart body as canonical JSON of its parts in order, each its
 * name, filename, type and bytes, so the random form boundary of each run
 * drops out; and a Worker upload less `assets.jwt`, the asset upload's
 * completion token, fresh on every run. Any other body, such as one past the
 * preview cap or one that is not strict JSON, keeps `body_sha256`.
 */
import { Effect, Option, Result, Schema } from "effect"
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
import { boundText } from "../render-model"
import { shownName } from "../sentence"
import { type Unshown, truncatedAndUnshownFacts, unshownMembers, unshownNameLength, wholeBody } from "../unshown"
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
import { type CloudflareCallAction, CloudflareResolver, resolveCloudflareD1Name } from "./lookup"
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
  /** An R2 multipart upload's id. */
  upload: Schema.optionalKey(Schema.String),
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

/** Headers that name the client or its run and change nothing Cloudflare does; every other header stays in the retry digest. */
const ephemeralHeaders: ReadonlySet<string> = new Set(["user-agent", "wrangler-session-id"])

const retryHeaders = (headers: AuthorizeRequest["headers"]): AuthorizeRequest["headers"] =>
  Object.fromEntries(Object.entries(headers).filter(([name]) => !ephemeralHeaders.has(name.toLowerCase())))

/** The Cloudflare `retryRequest`: a body scro cannot read whole stays `undefined`, so its `body_sha256` stands. */
export const cloudflareRetryRequest = (call: AuthorizeRequest): RetryRequest => {
  const headers = retryHeaders(call.headers)
  const asSent: RetryRequest = { headers, body: undefined }
  if (call.body_truncated) return asSent
  const read = caught(() => readRequest(call))
  if (Result.isFailure(read)) return asSent
  const { body } = read.success
  if (body._tag === "Json") return { headers, body: canonicalBytes(withoutJwt(body.value)) }
  if (body._tag !== "Form") return asSent
  const form = caught(() => readForm(body))
  if (Result.isFailure(form) || form.success.cut) return asSent
  const parts: Array<JsonValue> = []
  for (const p of form.success.parts) {
    const metadata = p.name === "metadata" ? parseStrictJson(p.bytes) : undefined
    if (metadata !== undefined && Result.isFailure(metadata)) return asSent
    const bytes = metadata === undefined ? p.bytes : canonicalBytes(withoutJwt(metadata.success))
    if (bytes === undefined) return asSent
    parts.push({
      name: p.name,
      ...(p.filename === undefined ? {} : { filename: p.filename }),
      ...(p.contentType === undefined ? {} : { contentType: p.contentType }),
      bytes: Base64Url.encode(bytes),
    })
  }
  const digest = canonicalBytes({ form: parts })
  // The boundary is the one part of the content type each run draws afresh.
  return digest === undefined ? asSent : { headers: Object.fromEntries(Object.entries(headers).map(([name, value]) => [name, name.toLowerCase() === "content-type" ? "multipart/form-data" : value])), body: digest }
}

// ---------------------------------------------------------------- findings and loophole warnings

const named = (name: string | undefined) => (name === undefined ? "" : ` ${quoteSuppliedText(name)}`)

/** Human-readable labels for known Cloudflare binding types. Unknown types show quoted as sent. */
export const cloudflareBindingTypeLabels: Readonly<Record<string, string>> = {
  kv_namespace: "KV",
  durable_object_namespace: "Durable Object",
  r2_bucket: "R2",
  d1: "D1",
  queue: "Queue",
  agent_memory: "Agent Memory",
  ai_search: "AI Search",
  ai_search_namespace: "AI Search namespace",
  analytics: "Analytics",
  analytics_engine: "Analytics Engine",
  artifacts: "Artifacts",
  hyperdrive: "Hyperdrive",
  images: "Images",
  k2: "K2",
  media: "Media",
  pipelines: "Pipelines",
  stream: "Stream",
  vectorize: "Vectorize",
  workflow: "Workflow",
  secret_text: "secret",
  secret_key: "secret key",
  secrets_store_secret: "Secrets Store secret",
  mtls_certificate: "mTLS certificate",
  oidc_token: "OIDC token",
}

/** Human label for a binding type, or the supplied type quoted with invisible characters revealed when unknown. */
export const cloudflareBindingTypeLabel = (type: string): string => {
  const mapped = Object.hasOwn(cloudflareBindingTypeLabels, type) ? cloudflareBindingTypeLabels[type] : undefined
  return mapped ?? quoteSuppliedText(type)
}

export const findingText = (
  finding: CloudflareFinding,
  previewLimit: number = bodyPreviewLimitOf("cloudflare"),
): { readonly label: string; readonly text: string } => {
  switch (finding.kind) {
    case "body-not-read": {
      const cap = formatBodyPreviewLimit(previewLimit)
      return { label: `Body not read past ${cap}`, text: `The body is longer than the ${cap} scro reads, so what it names past the cut is unseen` }
    }
    case "bindings-not-read":
      return { label: "Bindings not read", text: "The Worker's metadata could not be read whole, so the code may read secrets and stores scro does not list" }
    case "secret-binding":
      return { label: "Secret binding", text: `The code can read the ${cloudflareBindingTypeLabel(finding.type)} ${quoteSuppliedText(finding.name)}` }
    case "store-binding":
      return { label: "Store binding", text: `The code can reach the ${cloudflareBindingTypeLabel(finding.type)} ${quoteSuppliedText(finding.name)}` }
    case "dns-record-type":
      return {
        label: `${finding.type} record`,
        text:
          finding.type === "NS"
            ? `Hands${named(finding.name)} to other nameservers`
            : finding.type === "MX"
              ? `Receives the mail of${named(finding.name) || " the domain"}`
              : `Decides who may issue certificates for${named(finding.name) || " the domain"}`,
      }
    case "dns-apex":
      return { label: "Zone apex", text: "The record is the zone's own name" }
    case "dns-wildcard":
      return { label: "Wildcard record", text: `${quoteSuppliedText(finding.name)} answers for every name under it` }
    case "dns-unproxied":
      return { label: "Not proxied", text: `${finding.name === undefined ? "The record" : quoteSuppliedText(finding.name)} shows the origin's address` }
    case "dns-traffic":
      return { label: "Traffic", text: `Traffic for ${finding.name === undefined ? "the record" : quoteSuppliedText(finding.name)} goes to ${quoteSuppliedText(finding.content)}` }
    case "r2-lifecycle-delete":
      return { label: "Lifecycle deletes objects", text: `The lifecycle rule${named(finding.rule)} deletes objects` }
    case "r2-public":
      return { label: "Public bucket", text: "Anyone can read the bucket" }
    case "d1-restore":
      return { label: "Restore overwrites", text: "The restore overwrites the database" }
    case "access-include":
      return { label: "Broad Access include", text: `A policy includes ${quoteSuppliedText(finding.include)}, which lets many in` }
    case "twofactor-off":
      return { label: "Two-factor off", text: "The account stops requiring two-factor authentication" }
    case "logpush-destination":
      return { label: "Logpush destination", text: `Request logs go to ${quoteSuppliedText(`${finding.scheme}://${finding.host}`)}` }
    case "email-forward":
      return { label: "Email forward", text: `Mail goes to ${quoteSuppliedText(finding.address)}` }
    case "tunnel-ingress":
      return { label: "Tunnel ingress", text: `${finding.hostname === undefined ? "A hostname" : quoteSuppliedText(finding.hostname)} reaches ${quoteSuppliedText(finding.service)}` }
    case "route-whole-zone":
      return { label: "Route takes the zone", text: `The pattern ${quoteSuppliedText(finding.pattern)} takes the whole zone` }
  }
}

/** The kept live bindings a Worker upload's code can read a secret or a store through. */
const keptFindings = (kept: ReadonlyArray<CloudflareBinding>): ReadonlyArray<{ readonly label: string; readonly text: string }> =>
  kept.flatMap((b) =>
    cloudflareSecretBindingTypes.has(b.type)
      ? [{ label: "Kept secret binding", text: `The code keeps the live Worker's ${cloudflareBindingTypeLabel(b.type)} ${quoteSuppliedText(b.name)}` }]
      : cloudflareStoreBindingTypes.has(b.type)
        ? [{ label: "Kept store binding", text: `The code keeps the live Worker's ${cloudflareBindingTypeLabel(b.type)} ${quoteSuppliedText(b.name)}` }]
        : [],
  )

/** The actions whose loophole warning the approval shows: each one the request carries. */
export const triggeredLoopholes = (actions: ReadonlyArray<CloudflareActionName>): ReadonlyArray<CloudflareActionName> =>
  [...new Set(actions)].filter((action) => cloudflareActions[action].loophole !== undefined)

// ---------------------------------------------------------------- gather and build

/** Maximum characters shown for one untrusted body preview fact. */
export const maxCloudflarePreviewText = 4096
const maxPreviewItems = 10

interface BodyPreview {
  readonly facts: ReadonlyArray<IntentFact>
  readonly shown: ReadonlyArray<string>
  readonly extraUnshown: ReadonlyArray<string>
  readonly truncated: ReadonlyArray<string>
}

const emptyPreview: BodyPreview = { facts: [], shown: [], extraUnshown: [], truncated: [] }

const d1QueryTemplate = /^\/accounts\/\{account_id\}\/d1\/database\/\{database_id\}\/(query|raw)$/
const rulesetTemplate = /^\/(?:accounts\/\{account_id\}|zones\/\{zone_id\})\/rulesets(?:\/phases\/\{ruleset_phase\}\/entrypoint|\/\{ruleset_id\})?$/
const rulesetRuleTemplate = /^\/(?:accounts\/\{account_id\}|zones\/\{zone_id\})\/rulesets\/\{ruleset_id\}\/rules(?:\/\{rule_id\})?$/
const gatewayRuleTemplate = /^\/accounts\/\{account_id\}\/gateway\/rules(?:\/\{rule_id\})?$/
const accessAppTemplate = /^\/(?:accounts\/\{account_id\}|zones\/\{zone_id\})\/access\/apps(?:\/\{app_id\})?$/
const kvBulkTemplate = /^\/accounts\/\{account_id\}\/storage\/kv\/namespaces\/\{namespace_id\}\/bulk(\/get|\/delete)?$/

const rulesetRulePreviewFields: ReadonlySet<string> = new Set(["action", "expression", "description", "enabled", "ref", "ratelimit", "action_parameters"])

/** What a previewed JSON value may hold: a scalar, a list, a map from any name, or the named fields. Anything else stays unshown. */
type PreviewShape =
  | "string"
  | "number"
  | "boolean"
  | { readonly list: PreviewShape }
  | { readonly map: PreviewShape }
  | { readonly fields: Readonly<Record<string, PreviewShape>> }

const strings: PreviewShape = { list: "string" }

/** `rules[].ratelimit` of a rate limiting rule. */
const ratelimitShape: PreviewShape = {
  fields: {
    characteristics: strings,
    period: "number",
    requests_per_period: "number",
    score_per_period: "number",
    score_response_header_name: "string",
    mitigation_timeout: "number",
    counting_expression: "string",
    requests_to_origin: "boolean",
  },
}

const overrideFields = { action: "string", enabled: "boolean", sensitivity_level: "string" } as const satisfies Readonly<Record<string, PreviewShape>>

/** `rules[].action_parameters` of the WAF's and rate limiting's actions: `execute`, `skip`, `block` and `score`. */
const actionParametersShape: PreviewShape = {
  fields: {
    id: "string",
    version: "string",
    ruleset: "string",
    rulesets: strings,
    rules: { map: strings },
    phases: strings,
    products: strings,
    increment: "number",
    response: { fields: { status_code: "number", content_type: "string", content: "string" } },
    overrides: {
      fields: {
        ...overrideFields,
        categories: { list: { fields: { category: "string", ...overrideFields } } },
        rules: { list: { fields: { id: "string", ...overrideFields, score_threshold: "number" } } },
      },
    },
    matched_data: { fields: { public_key: "string" } },
  },
}

/** A supplied string inside structured text: bare when it holds only name characters, else quoted with invisible characters revealed, so it cannot read as structure. */
const structuredString = (value: string): string => (/^[\w./:-]+$/.test(value) ? value : quoteSuppliedText(value))

interface ShapedPreview {
  /** The value in one line; absent when nothing of it fits its shape. */
  readonly text?: string
  /** The path of each part the text leaves out. */
  readonly unshown: ReadonlyArray<string>
}

const shapedPreview = (value: JsonValue, shape: PreviewShape, path: string): ShapedPreview => {
  if (typeof shape === "string") {
    if (typeof value !== shape) return { unshown: [path] }
    return { text: typeof value === "string" ? structuredString(value) : String(value), unshown: [] }
  }
  if ("list" in shape) {
    if (!Array.isArray(value)) return { unshown: [path] }
    const items = value.map((item, i) => shapedPreview(item, shape.list, `${path}[${i + 1}]`))
    return { text: `[${items.map((item) => item.text ?? "(not shown)").join(", ")}]`, unshown: items.flatMap((item) => item.unshown) }
  }
  if (!isJsonObject(value)) return { unshown: [path] }
  const members = Object.entries(value).map(([name, member]) => {
    const memberShape = "map" in shape ? shape.map : Object.hasOwn(shape.fields, name) ? shape.fields[name] : undefined
    const memberPath = `${path}.${name}`
    return { name, ...(memberShape === undefined ? { unshown: [memberPath] } : shapedPreview(member, memberShape, memberPath)) }
  })
  const unshown = members.flatMap((m) => m.unshown)
  const texts = members.flatMap((m) => (m.text === undefined ? [] : [`${structuredString(m.name)}: ${m.text}`]))
  return texts.length === 0 && unshown.length > 0 ? { unshown } : { text: `{${texts.join(", ")}}`, unshown }
}

/**
 * `shapedPreview` of one member of a rule. It names the one part left out,
 * or the whole member when it leaves out several or one whose path is too
 * long to name: the gate denies a request with more names than a page holds.
 */
const memberPreview = (value: JsonValue, shape: PreviewShape, path: string): ShapedPreview => {
  const preview = shapedPreview(value, shape, path)
  const [first, ...rest] = preview.unshown
  return first === undefined || (rest.length === 0 && [...first].length <= unshownNameLength) ? preview : { ...preview, unshown: [path] }
}

const previewShaped = (
  value: Readonly<Record<string, JsonValue>>,
  field: string,
  key: string,
  label: string,
  shape: PreviewShape,
  out: { facts: Array<IntentFact>; shown: Array<string>; extraUnshown: Array<string>; truncated: Array<string> },
): void => {
  const raw = value[field]
  if (raw === undefined) return
  const { text, unshown } = memberPreview(raw, shape, field)
  out.shown.push(field)
  out.extraUnshown.push(...unshown)
  if (text === undefined) return
  if (text.length > maxCloudflarePreviewText) out.truncated.push(field)
  out.facts.push({ key, label, value: boundText(text, maxCloudflarePreviewText), code: true })
}

const previewString = (
  value: Readonly<Record<string, JsonValue>>,
  field: string,
  key: string,
  label: string,
  options: { readonly code: boolean; readonly nonEmpty?: boolean },
  out: { facts: Array<IntentFact>; shown: Array<string>; truncated: Array<string> },
): void => {
  const raw = value[field]
  if (typeof raw !== "string") return
  if (options.nonEmpty === true && raw === "") return
  out.shown.push(field)
  if (raw.length > maxCloudflarePreviewText) out.truncated.push(field)
  out.facts.push({ key, label, value: boundText(raw, maxCloudflarePreviewText), code: options.code })
}

const previewBoolean = (
  value: Readonly<Record<string, JsonValue>>,
  field: string,
  key: string,
  label: string,
  out: { facts: Array<IntentFact>; shown: Array<string> },
): void => {
  const raw = value[field]
  if (typeof raw !== "boolean") return
  out.shown.push(field)
  out.facts.push({ key, label, value: String(raw), code: false })
}

const previewStringList = (
  value: Readonly<Record<string, JsonValue>>,
  field: string,
  key: string,
  label: string,
  out: { facts: Array<IntentFact>; shown: Array<string>; truncated: Array<string> },
): void => {
  const raw = value[field]
  if (!Array.isArray(raw) || !raw.every((item): item is string => typeof item === "string")) return
  out.shown.push(field)
  const text = raw.length === 0 ? "(none)" : raw.join(", ")
  if (text.length > maxCloudflarePreviewText) out.truncated.push(field)
  out.facts.push({ key, label, value: boundText(text, maxCloudflarePreviewText), code: false })
}

const formatRulesetRule = (item: JsonValue, index: number): { readonly line: string; readonly unshown: ReadonlyArray<string> } => {
  if (!isJsonObject(item)) return { line: `${index + 1}. (non-object rule)`, unshown: [`rules[${index + 1}]`] }
  const extra: Array<string> = []
  const details: Array<string> = []
  for (const field of Object.keys(item).sort()) {
    if (!rulesetRulePreviewFields.has(field)) {
      extra.push(`rules[${index + 1}].${field}`)
      continue
    }
    const v = item[field]
    if (v === undefined) continue
    if (field === "ref" || field === "ratelimit" || field === "action_parameters") {
      const shape = field === "ref" ? "string" : field === "ratelimit" ? ratelimitShape : actionParametersShape
      const { text, unshown } = memberPreview(v, shape, `rules[${index + 1}].${field}`)
      extra.push(...unshown)
      if (text !== undefined) details.push(`\n   ${field}: ${text}`)
      continue
    }
    const valid = field === "enabled" ? typeof v === "boolean" : typeof v === "string"
    if (!valid) extra.push(`rules[${index + 1}].${field}`)
  }
  const action = typeof item["action"] === "string" && item["action"] !== "" ? item["action"] : "(no action)"
  const disabled = item["enabled"] === false ? " [disabled]" : ""
  const desc = typeof item["description"] === "string" && item["description"] !== "" ? ` — ${item["description"]}` : ""
  const expr = typeof item["expression"] === "string" && item["expression"] !== "" ? `: ${item["expression"]}` : ""
  return { line: `${index + 1}. ${action}${disabled}${desc}${expr}${details.join("")}`, unshown: extra }
}

const previewBody = (call: AuthorizeRequest): BodyPreview => {
  const read = caught(() => readRequest(call))
  if (Result.isFailure(read)) return emptyPreview
  const { body, match } = read.success
  if (body._tag !== "Json" || !isJsonObject(body.value)) return emptyPreview
  const value = body.value
  const { method, template } = match.operation
  if (method === "GET" || method === "DELETE") return emptyPreview
  const facts: Array<IntentFact> = []
  const shown: Array<string> = []
  const extraUnshown: Array<string> = []
  const truncated: Array<string> = []
  const out = { facts, shown, extraUnshown, truncated }

  if (d1QueryTemplate.test(template)) {
    previewString(value, "sql", "cloudflare:preview:sql", "SQL", { code: true }, out)
    const batch = value["batch"]
    if (Array.isArray(batch)) {
      const lines: Array<string> = []
      let allSimple = true
      for (const [i, item] of batch.entries()) {
        if (!isJsonObject(item) || typeof item["sql"] !== "string" || Object.keys(item).some((k) => k !== "sql")) {
          allSimple = false
        }
        if (i < maxPreviewItems && isJsonObject(item) && typeof item["sql"] === "string") {
          lines.push(`${i + 1}. ${item["sql"]}`)
        }
      }
      if (batch.length > maxPreviewItems) lines.push(`(+${batch.length - maxPreviewItems} more)`)
      if (lines.length > 0) {
        const text = lines.join("\n")
        if (allSimple) out.shown.push("batch")
        if (batch.length > maxPreviewItems || text.length > maxCloudflarePreviewText) out.truncated.push("batch")
        out.facts.push({ key: "cloudflare:preview:batch", label: "SQL batch", value: boundText(text, maxCloudflarePreviewText), code: true })
      }
    }
    return out
  }

  if (rulesetTemplate.test(template)) {
    previewString(value, "name", "cloudflare:preview:name", "Ruleset name", { code: false, nonEmpty: true }, out)
    previewString(value, "kind", "cloudflare:preview:kind", "Ruleset kind", { code: true, nonEmpty: true }, out)
    previewString(value, "phase", "cloudflare:preview:phase", "Ruleset phase", { code: true, nonEmpty: true }, out)
    previewString(value, "description", "cloudflare:preview:description", "Description", { code: false, nonEmpty: true }, out)
    const rules = value["rules"]
    if (Array.isArray(rules)) {
      out.shown.push("rules")
      if (rules.length === 0) {
        out.facts.push({ key: "cloudflare:preview:rules", label: "Rules", value: "None (0 rules)", code: false })
      } else {
        const lines: Array<string> = []
        for (const [i, item] of rules.entries()) {
          const formatted = formatRulesetRule(item, i)
          out.extraUnshown.push(...formatted.unshown)
          if (i < maxPreviewItems) lines.push(formatted.line)
        }
        if (rules.length > maxPreviewItems) lines.push(`(+${rules.length - maxPreviewItems} more)`)
        const text = lines.join("\n")
        if (rules.length > maxPreviewItems || text.length > maxCloudflarePreviewText) out.truncated.push("rules")
        out.facts.push({ key: "cloudflare:preview:rules", label: "Rules", value: boundText(text, maxCloudflarePreviewText), code: true })
      }
    }
    return out
  }

  if (rulesetRuleTemplate.test(template)) {
    previewString(value, "action", "cloudflare:preview:action", "Rule action", { code: true }, out)
    previewBoolean(value, "enabled", "cloudflare:preview:enabled", "Enabled", out)
    previewString(value, "description", "cloudflare:preview:description", "Description", { code: false, nonEmpty: true }, out)
    previewString(value, "expression", "cloudflare:preview:expression", "Expression", { code: true }, out)
    previewString(value, "ref", "cloudflare:preview:ref", "Rule reference", { code: true, nonEmpty: true }, out)
    previewShaped(value, "ratelimit", "cloudflare:preview:ratelimit", "Rate limit", ratelimitShape, out)
    previewShaped(value, "action_parameters", "cloudflare:preview:action-parameters", "Action parameters", actionParametersShape, out)
    return out
  }

  if (gatewayRuleTemplate.test(template)) {
    previewString(value, "name", "cloudflare:preview:name", "Rule name", { code: false }, out)
    previewString(value, "action", "cloudflare:preview:action", "Rule action", { code: true }, out)
    previewBoolean(value, "enabled", "cloudflare:preview:enabled", "Enabled", out)
    previewStringList(value, "filters", "cloudflare:preview:filters", "Filters", out)
    previewString(value, "traffic", "cloudflare:preview:traffic", "Traffic expression", { code: true }, out)
    previewString(value, "identity", "cloudflare:preview:identity", "Identity expression", { code: true, nonEmpty: true }, out)
    previewString(value, "device_posture", "cloudflare:preview:device-posture", "Device posture expression", { code: true, nonEmpty: true }, out)
    previewString(value, "description", "cloudflare:preview:description", "Description", { code: false, nonEmpty: true }, out)
    return out
  }

  if (accessAppTemplate.test(template)) {
    previewString(value, "name", "cloudflare:preview:name", "App name", { code: false }, out)
    previewString(value, "domain", "cloudflare:preview:domain", "App domain", { code: true }, out)
    previewString(value, "type", "cloudflare:preview:type", "App type", { code: true }, out)
    return out
  }

  return emptyPreview
}

/**
 * The part and the SHA-256 of a call on an R2 S3 host. The digest stands for
 * a streamed body, which the gate never reads: the body HMAC covers none.
 */
const uploadFacts = ({ upload }: CloudflareClassification): ReadonlyArray<IntentFact> => [
  ...(upload?.part === undefined ? [] : [{ key: "cloudflare:preview:part", label: "Part", value: upload.part, code: false }]),
  ...(upload?.sha256 === undefined ? [] : [{ key: "cloudflare:preview:sha256", label: "SHA-256", value: upload.sha256, code: true }]),
]

/** The facts a Cloudflare approval signs, from the call classified again and what the lookups read. */
export const cloudflareFacts = (
  classification: CloudflareClassification,
  actions: ReadonlyArray<CloudflareCallAction>,
  call?: AuthorizeRequest,
): ReadonlyArray<IntentFact> => {
  const previewLimit = call === undefined ? bodyPreviewLimitOf("cloudflare") : effectiveBodyPreviewLimit(call)
  return [
    { key: "cloudflare:operation", label: "Cloudflare operation", value: classification.operationId, code: true },
    ...uploadFacts(classification),
    ...(call === undefined ? [] : previewBody(call).facts),
    ...[...classification.findings.map((finding) => findingText(finding, previewLimit)), ...actions.flatMap((a) => keptFindings(a.kept ?? []))].map(
      ({ label, text }, i): IntentFact => ({ key: `finding:${i}:${label}`, label: `Finding: ${label}`, value: boundText(text, 4096), code: false }),
    ),
  ]
}

const recordFields = ["name", "type", "content", "proxied"]

const unshownBody = (call: AuthorizeRequest, classification: CloudflareClassification, preview: BodyPreview): Unshown => {
  if (classification.upload !== undefined) return classification.upload.body === "none" ? [] : wholeBody
  const read = caught(() => readRequest(call))
  if (Result.isFailure(read)) return wholeBody
  const { body, match } = read.success
  if (body._tag === "None") return call.body_streamed === true ? wholeBody : []
  if (body._tag === "Form") {
    const form = caught(() => readForm(body))
    return Result.isFailure(form) || form.success.cut ? wholeBody : [...new Set(form.success.parts.map((part) => part.name))].sort()
  }
  if (body._tag !== "Json") return wholeBody
  if (kvBulkTemplate.test(match.operation.template)) {
    if (match.operation.template.endsWith("/bulk/get")) {
      if (!isJsonObject(body.value)) return wholeBody
      const keys = body.value["keys"]
      const overflow = Array.isArray(keys) && keys.length > 10 ? [`keys[11..${keys.length}]`] : []
      return [...overflow, ...unshownMembers(body.value, Array.isArray(keys) ? ["keys"] : [])].sort()
    }
    if (!Array.isArray(body.value)) return wholeBody
    const overflow = body.value.length > 10 ? [`keys[11..${body.value.length}]`] : []
    if (match.operation.method === "PUT") {
      const fields = new Set<string>()
      for (const item of body.value) {
        if (!isJsonObject(item)) return wholeBody
        for (const k of Object.keys(item)) if (k !== "key") fields.add(k)
      }
      return [...overflow, ...fields].sort()
    }
    if (!body.value.every((item) => typeof item === "string")) return wholeBody
    return overflow
  }
  if (!isJsonObject(body.value)) return wholeBody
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
    return [...unshownMembers(value, preview.shown), ...preview.extraUnshown].sort()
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

/** Signed advisory fact key holding the D1 database display name from Cloudflare. */
export const cloudflareD1NameFactKey = "cloudflare:d1-name"

/** Advisory D1 display name stored on `intent.facts`, if present and safe. */
export const cloudflareD1NameOf = (intent: Pick<CloudflareIntent, "facts">): string | undefined => {
  const value = intent.facts.find((f) => f.key === cloudflareD1NameFactKey)?.value
  return value !== undefined && value !== "" ? value : undefined
}

const isD1Action = (action: CloudflareActionName): boolean =>
  action === "d1.query" || action === "d1.write" || action === "d1.delete"

export const gatherCloudflareIntent = (call: AuthorizeRequest, decision: CloudflareDecision): Effect.Effect<GatheredIntent> =>
  Effect.gen(function* () {
    const classified = classifyCloudflareCall(call)
    if (Result.isFailure(classified)) {
      return { facts: [], agentText: [], unreviewable: [`scro: could not classify the request again: ${classified.failure.message}`] }
    }
    const asked = decision.actions.filter((d) => d.mode === "ask")
    const preview = previewBody(call)
    let d1NameFact: ReadonlyArray<IntentFact> = []
    if (decision.mode === "ask" && asked.length === 1 && call.credential_ids.length === 1) {
      const only = asked[0]?.action
      if (only !== undefined && isD1Action(only.action) && only.resource?.startsWith("d1/") === true) {
        const databaseId = only.resource.slice("d1/".length)
        const resolverOpt = yield* Effect.serviceOption(CloudflareResolver)
        if (Option.isSome(resolverOpt)) {
          const name = yield* Effect.provideService(resolveCloudflareD1Name(call, only.account, databaseId), CloudflareResolver, resolverOpt.value)
          if (name !== undefined) {
            d1NameFact = [{ key: cloudflareD1NameFactKey, label: "Name from Cloudflare", value: boundText(name, 128), code: true }]
          }
        }
      }
    }
    return {
      facts: [
        ...cloudflareFacts(classified.success, decision.actions.map((d) => d.action), call),
        ...d1NameFact,
        ...truncatedAndUnshownFacts(unshownBody(call, classified.success, preview), preview.truncated, maxCloudflarePreviewText),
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
    ...(action.upload === undefined ? {} : { upload: action.upload }),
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
    ...(a.upload === undefined ? {} : { upload: a.upload }),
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
  readonly resourceName?: string | undefined
  readonly object?: string | undefined
  readonly key?: string | undefined
  readonly unknown?: ReadonlyArray<string> | undefined
}): string => {
  const displayResource =
    action.resource !== undefined &&
    action.resource.startsWith("d1/") &&
    action.resourceName !== undefined &&
    action.resourceName !== ""
      ? `d1/${action.resourceName}`
      : action.resource
  const resource = displayResource === undefined || displayResource === "" ? undefined : cloudflareResourceText(displayResource)
  const unverifiedZone = action.zone !== undefined && action.unknown?.includes("zone") === true
  const item =
    action.object !== undefined && action.object !== ""
      ? `object ${shownName(action.object)}`
      : action.key !== undefined && action.key !== ""
        ? `key ${shownName(action.key)}`
        : undefined
  const qualifiers = [
    ...(item === undefined ? [] : [item]),
    ...(action.zone === undefined ? [] : [unverifiedZone ? `${action.zone}, unverified` : action.zone]),
  ]
  const where =
    resource !== undefined
      ? qualifiers.length === 0
        ? resource
        : `${resource} (${qualifiers.join(", ")})`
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
  const d1Name = asked.length === 1 && first.resource?.startsWith("d1/") === true ? cloudflareD1NameOf(intent) : undefined
  const line = cloudflareActionWhere(d1Name === undefined ? first : { ...first, resourceName: d1Name })
  return rest.length === 0 ? line : `${line} (+${rest.length} more)`
}

export const cloudflareIntentMatchesCredential = (intent: CloudflareIntent, credential: CloudflareCredential): boolean => intent.credential.id === credential.id
