/**
 * The render model, version 1 (`proxy/docs/vault-relay.md` §5): the JSON a
 * gate ceremony's begin call gives the vault page. It carries the canonical
 * change and its nonce, a view of JSON Pointers into the change, and unsigned
 * context. The page renders only signed values from it, and shows every leaf
 * the view leaves out under "Also signed".
 *
 * `RenderModel` is the gate's validator: the gate checks every model with it
 * before it sends one, and it gives every vector in
 * `proxy/docs/testdata/render-model.json` its verdict. The generic core owns
 * the view of the change it owns, `ui.session`, and of the `policy.version`
 * envelope; a gate module supplies the rest through its
 * presenter (`gate-module.ts` `GatePresenter`).
 */
import { Result, Schema } from "effect"
import { auditExportIdPattern, auditExportKinds } from "./audit-export"
import {
  approvalIdPattern,
  bundleActivationIdPattern,
  bundleAgentIdPattern,
  bundleNamePattern,
  bundleProposalIdPattern,
  BundleRemovalReason,
  bundleRemovalIdPattern,
  maxBundleAllowedAgents,
  maxBundleDescriptionLength,
  maxBundleLoopholeLength,
  maxBundleMembers,
  maxBundleReplacesApprovals,
} from "./grant-bundle"
import { gateIdPattern } from "./gate-module"
import { GrantAudience, groupOf, isCloudJobInstance } from "./grant"
import { GrantDurations } from "./grant-durations"
import { utf8 } from "./digest"
import { parseCanonicalJson } from "./intent"
import type { Loophole } from "./policy"

export const renderModelVersion = 1

export const ceremonies = [
  "approval",
  "policy.version",
  "branch.unfreeze",
  "ui.session",
  "notice.recover",
  "audit.export",
  "bundle.template",
  "bundle.activate",
  "bundle.remove",
] as const
export type Ceremony = (typeof ceremonies)[number]

export const viewStyles = ["plain", "code", "agent", "time", "document"] as const
export type ViewStyle = (typeof viewStyles)[number]

export const tones = ["info", "warning", "danger"] as const
export type Tone = (typeof tones)[number]

/** The bounds of section 5.2, in UTF-16 code units for text and UTF-8 bytes for sizes. */
export const renderBounds = {
  model: 256 * 1024,
  change: {
    approval: 192 * 1024,
    "policy.version": 64 * 1024,
    "branch.unfreeze": 4096,
    "ui.session": 4096,
    "notice.recover": 4096,
    "audit.export": 8192,
    "bundle.template": 64 * 1024,
    "bundle.activate": 64 * 1024,
    "bundle.remove": 4096,
  },
  grantScope: 4096,
  baseChange: 64 * 1024,
  assertion: 16 * 1024,
  title: 80,
  label: 200,
  text: 500,
  ref: 1024,
  leafString: 65_536,
  depth: 32,
  sections: 16,
  items: 1024,
  context: 32,
  loosening: 200,
  choices: 8,
  choiceItems: 64,
} as const

/** The largest time a `time` item may name: `new Date(n)` is valid up to it. */
export const maxTime = 8_640_000_000_000_000

const auditExportKindSet: ReadonlySet<string> = new Set(auditExportKinds)

const reservedTitles: ReadonlyArray<string> = ["also signed", "from the gate, not signed"]

// ---------------------------------------------------------------- JSON values

export type Json = null | boolean | number | string | ReadonlyArray<Json> | JsonObject
export interface JsonObject {
  readonly [key: string]: Json
}

const isArray = (v: Json): v is ReadonlyArray<Json> => Array.isArray(v)
const isObject = (v: Json): v is JsonObject => typeof v === "object" && v !== null && !Array.isArray(v)

/** `u` as a JSON value, or `undefined` when it holds something JSON cannot. */
export const asJson = (u: unknown): Json | undefined => {
  if (u === null || typeof u === "boolean" || typeof u === "string") return u
  if (typeof u === "number") return Number.isFinite(u) ? u : undefined
  if (Array.isArray(u)) {
    const out: Array<Json> = []
    for (const x of u) {
      const j = asJson(x)
      if (j === undefined) return undefined
      out.push(j)
    }
    return out
  }
  if (typeof u === "object") {
    const out: Record<string, Json> = {}
    for (const key of Object.keys(u)) {
      const j = asJson(Reflect.get(u, key))
      if (j === undefined) return undefined
      out[key] = j
    }
    return out
  }
  return undefined
}

const isLeaf = (v: Json): boolean => (isArray(v) ? v.length === 0 : isObject(v) ? Object.keys(v).length === 0 : true)

/** An RFC 6901 token for `key`. */
export const pointerToken = (key: string): string => key.replaceAll("~", "~0").replaceAll("/", "~1")

/** RFC 6901 resolution; `undefined` when the pointer is malformed or names nothing. */
export const resolvePointer = (doc: Json, ref: string): Json | undefined => {
  if (!ref.startsWith("/")) return undefined
  let node: Json = doc
  for (const raw of ref.slice(1).split("/")) {
    if (/~(?![01])/.test(raw)) return undefined
    const token = raw.replaceAll("~1", "/").replaceAll("~0", "~")
    if (isArray(node)) {
      if (!/^(0|[1-9][0-9]*)$/.test(token)) return undefined
      const next: Json | undefined = node[Number(token)]
      if (next === undefined) return undefined
      node = next
    } else if (isObject(node)) {
      if (!Object.hasOwn(node, token)) return undefined
      const next: Json | undefined = node[token]
      if (next === undefined) return undefined
      node = next
    } else {
      return undefined
    }
  }
  return node
}

const utf8Size = (text: string): number => utf8(text).length

/**
 * A signed text (section 5.1): canonical RFC 8785 JSON whose root is an
 * object, numbers only safe integers, nested at most 32 deep, strings at most
 * 65 536 long, within `maxBytes`. The parsed object, or why not.
 */
export const parseSignedText = (text: string, maxBytes: number): Result.Result<JsonObject, string> => {
  if (utf8Size(text) > maxBytes) return Result.fail(`over ${maxBytes} bytes`)
  const parsed = parseCanonicalJson(text)
  if (Result.isFailure(parsed)) return Result.fail(parsed.failure.message)
  const doc = asJson(parsed.success)
  if (doc === undefined) return Result.fail("not JSON")
  const problem = (v: Json, depth: number): string | undefined => {
    if (depth > renderBounds.depth) return `nested deeper than ${renderBounds.depth}`
    if (typeof v === "number" && !Number.isSafeInteger(v)) return "holds a number that is not a safe integer"
    if (typeof v === "string" && v.length > renderBounds.leafString) return "holds a string that is too long"
    if (isArray(v)) {
      for (const x of v) {
        const p = problem(x, depth + 1)
        if (p !== undefined) return p
      }
    }
    if (isObject(v)) {
      for (const key of Object.keys(v)) {
        const p = problem(v[key] ?? null, depth + 1)
        if (p !== undefined) return p
      }
    }
    return undefined
  }
  const found = problem(doc, 0)
  if (found !== undefined) return Result.fail(found)
  return isObject(doc) ? Result.succeed(doc) : Result.fail("the root is not an object")
}

// ---------------------------------------------------------------- the model's shape

const text = (max: number) => Schema.String.check(Schema.isMinLength(1), Schema.isMaxLength(max))
const SafeInt = (min: number) => Schema.Int.check(Schema.isGreaterThanOrEqualTo(min))
const Tone = Schema.Literals(tones)

export const ViewItem = Schema.Struct({
  ref: text(renderBounds.ref),
  label: text(renderBounds.label),
  style: Schema.Literals(viewStyles),
})
export type ViewItem = typeof ViewItem.Type

/** The view item of an intent's body: its body HMAC, or its plain SHA-256 in an intent from before C86. */
export const requestBodyItem = (request: object): ViewItem =>
  "bodyHmac" in request
    ? { ref: "/request/bodyHmac", label: "Body HMAC", style: "code" }
    : { ref: "/request/bodySha256", label: "Body SHA-256", style: "code" }

export const ViewSection = Schema.Struct({
  title: text(renderBounds.title),
  items: Schema.Array(ViewItem).check(Schema.isMinLength(1), Schema.isMaxLength(renderBounds.items)),
})
export type ViewSection = typeof ViewSection.Type

export const ContextLine = Schema.Struct({ label: text(renderBounds.label), text: text(renderBounds.text), tone: Tone })
export type ContextLine = typeof ContextLine.Type

const ChoiceKey = Schema.String.check(Schema.isPattern(/^[A-Za-z][A-Za-z0-9]{0,31}$/))
const GrantCapShape = Schema.Struct({ minutes: SafeInt(1), uses: SafeInt(1) })

export const GrantChoice = Schema.Struct({
  width: ChoiceKey,
  label: text(renderBounds.label),
  tone: Tone,
  scope: Schema.String,
  view: Schema.Array(ViewItem).check(Schema.isMinLength(1), Schema.isMaxLength(renderBounds.choiceItems)),
  cap: Schema.optionalKey(GrantCapShape),
})
export type GrantChoice = typeof GrantChoice.Type

export const GrantOffer = Schema.Struct({
  action: text(renderBounds.label),
  cap: GrantCapShape,
  choices: Schema.Array(GrantChoice).check(Schema.isMinLength(1), Schema.isMaxLength(renderBounds.choices)),
  /**
   * Optional session/group/run scope available when the intent carries a
   * verified `instanceId`. Orthogonal to `choices` so widths are never
   * duplicated past `renderBounds.choices`.
   */
  group: Schema.optionalKey(Schema.Struct({ id: text(renderBounds.label), label: text(renderBounds.label) })),
  /**
   * The `grantDurations` the signed policy sets, whole: the page offers those
   * under the active choice's cap, and the cap. Absent when the policy sets
   * none, or when the client did not send `grant_durations_v1`.
   */
  durations: Schema.optionalKey(GrantDurations),
  /**
   * The choice the person picked on the approval page and its minutes (and
   * optional uses), which the vault page preselects when the offer holds it
   * and the limits fit the choice's cap (approval-options §6.9); `null` for
   * approve once. Gate text, as the offer is.
   */
  chosen: Schema.NullOr(
    Schema.Struct({
      width: ChoiceKey,
      minutes: SafeInt(1),
      uses: Schema.optionalKey(SafeInt(1)),
      audience: Schema.optionalKey(GrantAudience),
    }),
  ),
})
export type GrantOffer = typeof GrantOffer.Type

/** Effective cap for one grant choice: its per-width cap when present, else the offer's cap. */
export const choiceCapOf = (
  offer: Pick<GrantOffer, "cap">,
  choice: Pick<GrantChoice, "cap">,
): { readonly minutes: number; readonly uses: number } => choice.cap ?? offer.cap

/**
 * Builds a `GrantOffer` from `(choice, cap)` pairs: aggregates `offer.cap` as
 * the elementwise maximum across choices and attaches `choice.cap` on any
 * choice whose cap differs from `offer.cap`. Returns `null` when empty.
 */
export const offerWithChoiceCaps = (input: {
  readonly action: string
  readonly choices: ReadonlyArray<{ readonly choice: Omit<GrantChoice, "cap">; readonly cap: { readonly minutes: number; readonly uses: number } }>
  readonly group?: { readonly id: string; readonly label: string } | undefined
}): GrantOffer | null => {
  if (input.choices.length === 0) return null
  const cap = input.choices
    .map((c) => c.cap)
    .reduce((acc, c) => ({ minutes: Math.max(acc.minutes, c.minutes), uses: Math.max(acc.uses, c.uses) }))
  const choices: ReadonlyArray<GrantChoice> = input.choices.map(({ choice, cap: widthCap }) =>
    widthCap.minutes === cap.minutes && widthCap.uses === cap.uses ? choice : { ...choice, cap: widthCap },
  )
  return {
    action: input.action,
    cap,
    choices,
    chosen: null,
    ...(input.group === undefined ? {} : { group: input.group }),
  }
}

export const PolicySummary = Schema.Struct({
  loosens: Schema.Boolean,
  too_large: Schema.Boolean,
  baseline: Schema.Literals(["in_force", "adopted_defaults"]),
  loosening: Schema.Array(text(renderBounds.text)).check(Schema.isMaxLength(renderBounds.loosening)),
  loosening_omitted: SafeInt(0),
  tightening_count: SafeInt(0),
})
export type PolicySummary = typeof PolicySummary.Type

export const PolicyBase = Schema.Struct({
  version: SafeInt(1),
  change: Schema.String,
  assertion: Schema.NullOr(Schema.Record(Schema.String, Schema.Unknown)),
})
export type PolicyBase = typeof PolicyBase.Type

const Signed = Schema.Struct({ change: Schema.String, nonce: Schema.String })
const nonce16 = /^[A-Za-z0-9_-]{21}[AQgw]$/
const nonce32 = /^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$/

const common = {
  v: Schema.Literal(renderModelVersion),
  signed: Signed,
  view: Schema.Array(ViewSection).check(Schema.isMinLength(1), Schema.isMaxLength(renderBounds.sections)),
  context: Schema.Array(ContextLine).check(Schema.isMaxLength(renderBounds.context)),
}
const GateId = Schema.String.check(Schema.isPattern(gateIdPattern))

const ApprovalShape = Schema.Struct({
  ...common,
  gate: GateId,
  ceremony: Schema.Literal("approval"),
  request_id: Schema.String.check(Schema.isPattern(/^req_[A-Za-z0-9_-]{22}$/)),
  grant: Schema.NullOr(GrantOffer),
})
const PolicyShape = Schema.Struct({
  ...common,
  gate: GateId,
  ceremony: Schema.Literal("policy.version"),
  summary: PolicySummary,
  base: Schema.NullOr(PolicyBase),
})
const UnfreezeShape = Schema.Struct({ ...common, gate: GateId, ceremony: Schema.Literal("branch.unfreeze") })
const SignInShape = Schema.Struct({ ...common, gate: Schema.Null, ceremony: Schema.Literal("ui.session") })
const NoticeRecoverShape = Schema.Struct({ ...common, gate: Schema.Null, ceremony: Schema.Literal("notice.recover") })
export const BundleTemplateSummary = Schema.Struct({
  loosens: Schema.Boolean,
  high_impact: Schema.Boolean,
  added_count: SafeInt(0),
  removed_count: SafeInt(0),
  changed_count: SafeInt(0),
  requires_escalation_confirm: Schema.optionalKey(Schema.Boolean),
})
export type BundleTemplateSummary = typeof BundleTemplateSummary.Type

const BundleTemplateShape = Schema.Struct({
  ...common,
  gate: Schema.Null,
  ceremony: Schema.Literal("bundle.template"),
  summary: BundleTemplateSummary,
  base: Schema.NullOr(PolicyBase),
})
const BundleActivateShape = Schema.Struct({
  ...common,
  gate: Schema.Null,
  ceremony: Schema.Literal("bundle.activate"),
  high_impact: Schema.Boolean,
  requires_escalation_confirm: Schema.optionalKey(Schema.Boolean),
})

const BundleRemoveShape = Schema.Struct({ ...common, gate: Schema.Null, ceremony: Schema.Literal("bundle.remove") })

const AuditExportShape = Schema.Struct({ ...common, gate: Schema.Null, ceremony: Schema.Literal("audit.export") })

export type ApprovalModel = typeof ApprovalShape.Type
export type PolicyModel = typeof PolicyShape.Type
export type UnfreezeModel = typeof UnfreezeShape.Type
export type SignInModel = typeof SignInShape.Type
export type NoticeRecoverModel = typeof NoticeRecoverShape.Type
export type AuditExportModel = typeof AuditExportShape.Type
export type BundleTemplateModel = typeof BundleTemplateShape.Type
export type BundleActivateModel = typeof BundleActivateShape.Type
export type BundleRemoveModel = typeof BundleRemoveShape.Type
export type AnyRenderModel =
  | ApprovalModel
  | PolicyModel
  | UnfreezeModel
  | SignInModel
  | NoticeRecoverModel
  | AuditExportModel
  | BundleTemplateModel
  | BundleActivateModel
  | BundleRemoveModel

// ---------------------------------------------------------------- the rules of section 5.4

const wellFormed = (v: Json): boolean => {
  if (typeof v === "string") return v.isWellFormed()
  if (isArray(v)) return v.every(wellFormed)
  if (isObject(v)) return Object.keys(v).every((k) => k.isWellFormed() && wellFormed(v[k] ?? null))
  return true
}

const refProblem = (doc: Json, item: ViewItem): string | undefined => {
  const node = resolvePointer(doc, item.ref)
  if (node === undefined) return `${item.ref} names nothing in the signed text`
  if (item.style === "document") return undefined
  if (!isLeaf(node)) return `${item.ref} is not a leaf`
  if (item.style === "agent" && typeof node !== "string") return `${item.ref}: an agent item names no string`
  if (item.style === "time" && (typeof node !== "number" || node < 0 || node > maxTime)) return `${item.ref}: a time item names no time`
  return undefined
}

const firstProblem = (checks: ReadonlyArray<() => string | undefined>): string | undefined => {
  for (const check of checks) {
    const p = check()
    if (p !== undefined) return p
  }
  return undefined
}

const changeOf = (model: AnyRenderModel): Result.Result<JsonObject, string> =>
  parseSignedText(model.signed.change, renderBounds.change[model.ceremony])

const approvalProblem = (model: ApprovalModel, change: JsonObject): string | undefined => {
  if (!nonce32.test(model.signed.nonce)) return "signed.nonce is not 32 bytes of base64url"
  if (resolvePointer(change, "/version") !== 3) return "the intent is not version 3"
  const agentId = resolvePointer(change, "/agentId")
  if (typeof agentId !== "string") return "the intent has no agentId"
  const instanceId = Object.hasOwn(change, "instanceId") ? resolvePointer(change, "/instanceId") : undefined
  if (instanceId !== undefined && (typeof instanceId !== "string" || instanceId === "")) {
    return "the intent has an invalid instanceId"
  }
  if (typeof resolvePointer(change, "/request/sentUrl") !== "string") return "the intent has no request.sentUrl"
  const actions = resolvePointer(change, "/actions")
  if (actions === undefined || !isArray(actions)) return "the intent has no actions"
  const offer = model.grant
  if (offer === null) return undefined
  if (offer.group !== undefined) {
    if (typeof instanceId !== "string" || offer.group.id !== groupOf(instanceId)) {
      return "grant.group.id does not match the intent's session or run"
    }
  }
  const asked = actions.filter((a) => isObject(a) && a.mode === "ask")
  const only = asked[0]
  if (asked.length !== 1 || only === undefined || !isObject(only) || only.action !== offer.action) {
    return "grant.action is not the intent's one ask action"
  }
  const widthCaps = new Map<string, { readonly minutes: number; readonly uses: number }>()
  for (const choice of offer.choices) {
    if (widthCaps.has(choice.width)) return `grant width ${choice.width} repeats`
    if (choice.cap !== undefined && (choice.cap.minutes > offer.cap.minutes || choice.cap.uses > offer.cap.uses)) {
      return "a grant choice cap exceeds the offer cap"
    }
    widthCaps.set(choice.width, choiceCapOf(offer, choice))
    if (reservedTitles.includes(choice.label.trim().toLowerCase())) return "a grant choice uses a title the page owns"
    const scope = parseSignedText(choice.scope, renderBounds.grantScope)
    if (Result.isFailure(scope)) return `a grant scope ${scope.failure}`
    if (Object.hasOwn(scope.success, "limit")) return "a grant scope already has a limit"
    if (scope.success.agentId !== agentId) return "a grant scope names another machine"
    if (scope.success.action !== offer.action) return "a grant scope names another action"
    if (Object.hasOwn(scope.success, "groupId")) {
      const gid = scope.success.groupId
      if (typeof gid !== "string" || typeof instanceId !== "string" || gid !== groupOf(instanceId)) {
        return "a grant scope names another session or group"
      }
    }
    const withLimit: JsonObject = { ...scope.success, limit: { minutes: 1, uses: 1 } }
    for (const item of choice.view) {
      const p = refProblem(withLimit, item)
      if (p !== undefined) return p
    }
  }
  const { chosen } = offer
  if (chosen !== null) {
    const activeCap = widthCaps.get(chosen.width)
    if (activeCap === undefined || chosen.minutes > activeCap.minutes) {
      return "grant.chosen is not one of the offer's choices within its cap"
    }
    if (chosen.uses !== undefined && chosen.uses > activeCap.uses) {
      return "grant.chosen.uses is over the cap"
    }
    if (chosen.audience === "group" && offer.group === undefined) {
      return "grant.chosen.audience is group without grant.group"
    }
  }
  return undefined
}

/** The one gate whose policy change names no gate: its form is gate D75's, from before C74. */
const gateNamedByAbsence = "github"

/** Why a policy change's `gate` member does not name `gate`: equal to it, or absent for GitHub's. */
const changeGateProblem = (gate: string, change: JsonObject, what: string): string | undefined => {
  const named = resolvePointer(change, "/gate")
  if (named === undefined) return gate === gateNamedByAbsence ? undefined : `${what} names no gate, and only ${gateNamedByAbsence}'s may`
  return named === gate && gate !== gateNamedByAbsence ? undefined : `${what} names another gate than ${gate}`
}

const policyProblem = (model: PolicyModel, change: JsonObject): string | undefined => {
  const gate = changeGateProblem(model.gate, change, "the change")
  if (gate !== undefined) return gate
  const signedBase = resolvePointer(change, "/base")
  if (model.base === null) return signedBase === null ? undefined : "base is null but the change names a base"
  const { version } = model.base
  if (signedBase !== version) return "the change's base is not base.version"
  const baseChange = parseSignedText(model.base.change, renderBounds.baseChange)
  if (Result.isFailure(baseChange)) return `base.change ${baseChange.failure}`
  if (resolvePointer(baseChange.success, "/kind") !== "policy.version") return "base.change is not a policy.version change"
  // Each gate numbers its versions from 1: a base of another gate's would compare against its policy (spar-13 §2).
  const baseGate = changeGateProblem(model.gate, baseChange.success, "base.change")
  if (baseGate !== undefined) return baseGate
  const before = resolvePointer(baseChange.success, "/base")
  if (!(before === null ? version === 1 : typeof before === "number" && before + 1 === version)) {
    return "base.change does not make base.version"
  }
  if (model.base.assertion !== null && utf8Size(JSON.stringify(model.base.assertion)) > renderBounds.assertion) {
    return "base.assertion is over 16 KiB"
  }
  return undefined
}

const isSafePositiveInt = (v: Json | undefined): v is number => typeof v === "number" && Number.isSafeInteger(v) && v >= 1

const isBundleLimit = (v: Json | undefined): v is { readonly minutes: number; readonly uses: number } =>
  v !== undefined &&
  isObject(v) &&
  Object.keys(v).length === 2 &&
  isSafePositiveInt(v.minutes) &&
  isSafePositiveInt(v.uses)

const bundleLoopholeProblem = (v: Json | undefined, where: string): string | undefined => {
  if (v === undefined) return undefined
  if (!isObject(v)) return `${where} loophole must be an object`
  if (typeof v.risk !== "string" || v.risk.length === 0 || v.risk.length > maxBundleLoopholeLength) {
    return `${where} loophole.risk invalid`
  }
  if (Object.hasOwn(v, "narrower") && (typeof v.narrower !== "string" || v.narrower.length === 0 || v.narrower.length > maxBundleLoopholeLength)) {
    return `${where} loophole.narrower invalid`
  }
  for (const key of Object.keys(v)) {
    if (key !== "risk" && key !== "narrower") return `${where} loophole has unknown key ${key}`
  }
  return undefined
}

const replacesApprovalIdsProblem = (value: Json | undefined, label: string): string | undefined => {
  if (value === undefined) return undefined
  if (!isArray(value) || value.length === 0 || value.length > maxBundleReplacesApprovals) {
    return `${label} replacesApprovalIds must be a non-empty array of at most ${maxBundleReplacesApprovals} ids`
  }
  for (let i = 0; i < value.length; i++) {
    const id = value[i]
    if (typeof id !== "string" || !approvalIdPattern.test(id)) {
      return `${label} replacesApprovalIds entry invalid`
    }
    if (i > 0) {
      const prev = value[i - 1]
      if (typeof prev === "string" && id <= prev) {
        return `${label} replacesApprovalIds must be sorted and unique`
      }
    }
  }
  return undefined
}

const bundleTemplateProblem = (model: BundleTemplateModel, change: JsonObject): string | undefined => {
  if (typeof change.name !== "string" || !bundleNamePattern.test(change.name)) return "bundle.template name invalid"
  if (!isSafePositiveInt(change.version)) return "bundle.template version invalid"
  if (typeof change.proposalId !== "string" || !bundleProposalIdPattern.test(change.proposalId)) {
    return "bundle.template proposalId invalid"
  }
  if (
    change.description !== null &&
    (typeof change.description !== "string" ||
      change.description.length === 0 ||
      change.description.length > maxBundleDescriptionLength ||
      reservedTitles.includes(change.description.trim().toLowerCase()))
  ) {
    return "bundle.template description invalid"
  }
  if (
    change.allowedAgents === undefined ||
    !isArray(change.allowedAgents) ||
    change.allowedAgents.length === 0 ||
    change.allowedAgents.length > maxBundleAllowedAgents
  ) {
    return "bundle.template allowedAgents invalid"
  }
  for (let i = 0; i < change.allowedAgents.length; i++) {
    const a = change.allowedAgents[i]
    if (typeof a !== "string" || !bundleAgentIdPattern.test(a) || a === "all" || a === "any") {
      return "bundle.template allowedAgents entry invalid"
    }
    if (i > 0) {
      const prev = change.allowedAgents[i - 1]
      if (typeof prev === "string" && a <= prev) return "bundle.template allowedAgents must be sorted and unique"
    }
  }
  if (model.base === null) {
    if (change.baseVersion !== null || change.version !== 1) return "bundle.template baseVersion mismatch"
  } else {
    if (change.baseVersion !== model.base.version || change.version !== model.base.version + 1) {
      return "bundle.template baseVersion mismatch"
    }
    const baseChange = parseSignedText(model.base.change, renderBounds.baseChange)
    if (Result.isFailure(baseChange)) return `base.change ${baseChange.failure}`
    if (baseChange.success.kind !== "bundle.template") return "base.change is not a bundle.template change"
    if (baseChange.success.name !== change.name || baseChange.success.version !== model.base.version) {
      return "base.change does not match bundle name or base version"
    }
    if (model.base.assertion !== null && utf8Size(JSON.stringify(model.base.assertion)) > renderBounds.assertion) {
      return "base.assertion is over 16 KiB"
    }
  }
  if (typeof change.highImpact !== "boolean") return "bundle.template highImpact must be boolean"
  if (
    change.members === undefined ||
    !isArray(change.members) ||
    change.members.length === 0 ||
    change.members.length > maxBundleMembers
  ) {
    return "bundle.template members invalid"
  }
  let anyHighImpact = false
  for (let i = 0; i < change.members.length; i++) {
    const m = change.members[i]
    if (m === undefined || !isObject(m)) return `bundle.template member ${i} must be an object`
    if (m.memberKey !== `m${i}`) return `bundle.template member ${i} memberKey invalid`
    if (typeof m.gate !== "string" || !gateIdPattern.test(m.gate)) return `bundle.template member ${i} gate invalid`
    if (typeof m.action !== "string" || m.action.length === 0) return `bundle.template member ${i} action invalid`
    if (m.scope === undefined || !isObject(m.scope)) return `bundle.template member ${i} scope must be an object`
    if (!isBundleLimit(m.defaultLimit) || !isBundleLimit(m.maxLimit)) {
      return `bundle.template member ${i} limits invalid`
    }
    if (m.defaultLimit.minutes > m.maxLimit.minutes || m.defaultLimit.uses > m.maxLimit.uses) {
      return `bundle.template member ${i} defaultLimit exceeds maxLimit`
    }
    if (typeof m.highImpact !== "boolean") return `bundle.template member ${i} highImpact must be boolean`
    if (m.highImpact) anyHighImpact = true
    const loopErr = bundleLoopholeProblem(m.loophole, `bundle.template member ${i}`)
    if (loopErr !== undefined) return loopErr
  }
  if (change.highImpact !== anyHighImpact) return "bundle.template highImpact does not match members"
  if (model.summary.high_impact !== anyHighImpact) return "bundle.template summary.high_impact mismatch"
  const replacesErr = replacesApprovalIdsProblem(change.replacesApprovalIds, "bundle.template")
  if (replacesErr !== undefined) return replacesErr
  return undefined
}

const isRemovalReason = Schema.is(BundleRemovalReason)

const bundleRemoveProblem = (change: JsonObject): string | undefined => {
  if (change.version !== 1) return "bundle.remove version must be 1"
  if (typeof change.removalId !== "string" || !bundleRemovalIdPattern.test(change.removalId)) return "bundle.remove removalId invalid"
  if (typeof change.templateName !== "string" || !bundleNamePattern.test(change.templateName)) return "bundle.remove templateName invalid"
  if (!isSafePositiveInt(change.templateVersion)) return "bundle.remove templateVersion invalid"
  if (typeof change.templateDigest !== "string" || !/^[0-9a-f]{64}$/.test(change.templateDigest)) return "bundle.remove templateDigest invalid"
  if (typeof change.agentId !== "string" || !bundleAgentIdPattern.test(change.agentId)) return "bundle.remove agentId invalid"
  if (!isRemovalReason(change.reason)) return "bundle.remove reason invalid"
  return undefined
}

const bundleActivateProblem = (model: BundleActivateModel, change: JsonObject): string | undefined => {
  if (change.version !== 1) return "bundle.activate version must be 1"
  if (typeof change.activationId !== "string" || !bundleActivationIdPattern.test(change.activationId)) {
    return "bundle.activate activationId invalid"
  }
  if (typeof change.templateName !== "string" || !bundleNamePattern.test(change.templateName)) {
    return "bundle.activate templateName invalid"
  }
  if (!isSafePositiveInt(change.templateVersion)) return "bundle.activate templateVersion invalid"
  if (typeof change.templateDigest !== "string" || !/^[0-9a-f]{64}$/.test(change.templateDigest)) {
    return "bundle.activate templateDigest invalid"
  }
  if (typeof change.agentId !== "string" || !bundleAgentIdPattern.test(change.agentId)) {
    return "bundle.activate agentId invalid"
  }
  if (
    change.groupId !== null &&
    (typeof change.groupId !== "string" || change.groupId.length === 0 || change.groupId.length > renderBounds.label)
  ) {
    return "bundle.activate groupId invalid"
  }
  if (
    change.description !== null &&
    (typeof change.description !== "string" ||
      change.description.length === 0 ||
      change.description.length > maxBundleDescriptionLength ||
      reservedTitles.includes(change.description.trim().toLowerCase()))
  ) {
    return "bundle.activate description invalid"
  }
  if (typeof change.highImpact !== "boolean") return "bundle.activate highImpact must be boolean"
  if (
    change.members === undefined ||
    !isArray(change.members) ||
    change.members.length === 0 ||
    change.members.length > maxBundleMembers
  ) {
    return "bundle.activate members invalid"
  }
  let anyHighImpact = false
  for (let i = 0; i < change.members.length; i++) {
    const m = change.members[i]
    if (m === undefined || !isObject(m)) return `bundle.activate member ${i} must be an object`
    if (m.memberKey !== `m${i}`) return `bundle.activate member ${i} memberKey invalid`
    if (typeof m.gate !== "string" || !gateIdPattern.test(m.gate)) return `bundle.activate member ${i} gate invalid`
    if (typeof m.action !== "string" || m.action.length === 0) return `bundle.activate member ${i} action invalid`
    if (m.disposition !== "mint" && m.disposition !== "already_allowed") {
      return `bundle.activate member ${i} disposition invalid`
    }
    if (m.disposition === "mint") {
      if (m.scope === undefined || !isObject(m.scope)) return `bundle.activate member ${i} scope must be an object`
    } else if (m.scope !== null) {
      return `bundle.activate member ${i} scope must be null when already_allowed`
    }
    if (!isBundleLimit(m.limit)) return `bundle.activate member ${i} limit invalid`
    if (typeof m.highImpact !== "boolean") return `bundle.activate member ${i} highImpact must be boolean`
    if (m.highImpact) anyHighImpact = true
    const loopErr = bundleLoopholeProblem(m.loophole, `bundle.activate member ${i}`)
    if (loopErr !== undefined) return loopErr
  }
  if (change.highImpact !== anyHighImpact || model.high_impact !== anyHighImpact) {
    return "bundle.activate highImpact does not match members"
  }
  const replacesErr = replacesApprovalIdsProblem(change.replacesApprovalIds, "bundle.activate")
  if (replacesErr !== undefined) return replacesErr
  return undefined
}

/** Why `model` breaks a rule of section 5.4 beyond its shape, or `undefined`. */
const ruleProblem = (model: AnyRenderModel): string | undefined => {
  const json = asJson(model)
  if (json === undefined) return "not JSON"
  return firstProblem([
    () => (wellFormed(json) ? undefined : "a string holds a lone surrogate"),
    () => (utf8Size(JSON.stringify(json)) > renderBounds.model ? "the model is over 256 KiB" : undefined),
    () =>
      model.view.reduce((n, s) => n + s.items.length, 0) > renderBounds.items
        ? `the view has over ${renderBounds.items} items`
        : undefined,
    () =>
      model.view.some((s) => reservedTitles.includes(s.title.trim().toLowerCase()))
        ? "a section uses a title the page owns"
        : undefined,
    () => {
      const parsed = changeOf(model)
      if (Result.isFailure(parsed)) return `signed.change ${parsed.failure}`
      const change = parsed.success
      const bound =
        model.ceremony === "approval"
          ? approvalProblem(model, change)
          : firstProblem([
              () => (nonce16.test(model.signed.nonce) ? undefined : "signed.nonce is not 16 bytes of base64url"),
              () => (change.kind === model.ceremony ? undefined : `kind is not ${model.ceremony}`),
              () => (change.nonce === model.signed.nonce ? undefined : "nonce differs from signed.nonce"),
              () =>
                model.ceremony === "ui.session" && typeof change.origin !== "string"
                  ? "the ui.session change has no origin"
                  : undefined,
              () => (model.ceremony === "policy.version" ? policyProblem(model, change) : undefined),
              () => {
                if (model.ceremony !== "notice.recover") return undefined
                if (typeof change.recovery_id !== "string" || !nonce16.test(change.recovery_id)) {
                  return "notice.recover recovery_id is invalid"
                }
                if (typeof change.pairing_id !== "string" || !nonce16.test(change.pairing_id)) {
                  return "notice.recover pairing_id is invalid"
                }
                if (typeof change.launch_generation !== "string" || !nonce16.test(change.launch_generation)) {
                  return "notice.recover launch_generation is invalid"
                }
                const succ = change.successor
                if (succ === undefined || !isObject(succ)) return "notice.recover successor is missing"
                if (typeof succ.epoch !== "string" || !/^[1-9][0-9]*$/.test(succ.epoch)) {
                  return "notice.recover successor epoch is invalid"
                }
                if (typeof succ.key_id !== "string" || !/^[A-Za-z0-9_-]{43}$/.test(succ.key_id)) {
                  return "notice.recover successor key_id is invalid"
                }
                if (typeof succ.public_key !== "string" || !/^[A-Za-z0-9_-]{130}$/.test(succ.public_key)) {
                  return "notice.recover successor public_key is invalid"
                }
                return undefined
              },
              () => {
                if (model.ceremony !== "audit.export") return undefined
                if (change.version !== 1) return "audit.export version must be 1"
                if (typeof change.exportId !== "string" || !auditExportIdPattern.test(change.exportId)) {
                  return "audit.export exportId is invalid"
                }
                if (typeof change.requestingAgentId !== "string" || change.requestingAgentId.length === 0) {
                  return "audit.export requestingAgentId is invalid"
                }
                if (
                  change.requestingInstanceId !== null &&
                  (typeof change.requestingInstanceId !== "string" || change.requestingInstanceId.length === 0)
                ) {
                  return "audit.export requestingInstanceId is invalid"
                }
                if (
                  change.agents !== "all" &&
                  (change.agents === undefined ||
                    !isArray(change.agents) ||
                    change.agents.length === 0 ||
                    !change.agents.every((a) => typeof a === "string" && a.length > 0))
                ) {
                  return "audit.export agents is invalid"
                }
                if (
                  change.gates !== "all" &&
                  (change.gates === undefined ||
                    !isArray(change.gates) ||
                    change.gates.length === 0 ||
                    !change.gates.every((g) => typeof g === "string" && g.length > 0))
                ) {
                  return "audit.export gates is invalid"
                }
                if (
                  change.kinds === undefined ||
                  !isArray(change.kinds) ||
                  change.kinds.length === 0 ||
                  !change.kinds.every((k) => typeof k === "string" && auditExportKindSet.has(k))
                ) {
                  return "audit.export kinds contains an invalid or excluded kind"
                }
                if (change.since !== null && (typeof change.since !== "number" || !Number.isSafeInteger(change.since) || change.since < 0)) {
                  return "audit.export since is invalid"
                }
                if (typeof change.until !== "number" || !Number.isSafeInteger(change.until) || change.until < 0) {
                  return "audit.export until is invalid"
                }
                if (typeof change.includeDenyReasons !== "boolean") {
                  return "audit.export includeDenyReasons must be boolean"
                }
                if (typeof change.snapshotAuditId !== "number" || !Number.isSafeInteger(change.snapshotAuditId) || change.snapshotAuditId < 0) {
                  return "audit.export snapshotAuditId is invalid"
                }
                return undefined
              },
              () => (model.ceremony === "bundle.template" ? bundleTemplateProblem(model, change) : undefined),
              () => (model.ceremony === "bundle.activate" ? bundleActivateProblem(model, change) : undefined),
              () => (model.ceremony === "bundle.remove" ? bundleRemoveProblem(change) : undefined),
            ])
      if (bound !== undefined) return bound
      for (const section of model.view) {
        for (const item of section.items) {
          const p = refProblem(change, item)
          if (p !== undefined) return p
        }
      }
      return undefined
    },
  ])
}

/**
 * A render model, version 1. Decode it with `onExcessProperty: "error"`
 * (`decodeRenderModel`): a model has exactly the members of its ceremony.
 */
export const RenderModel = Schema.Union([
  ApprovalShape,
  PolicyShape,
  UnfreezeShape,
  SignInShape,
  NoticeRecoverShape,
  AuditExportShape,
  BundleTemplateShape,
  BundleActivateShape,
  BundleRemoveShape,
]).check(
  Schema.makeFilter(ruleProblem),
)

/** Decodes a render model strictly: an unknown member anywhere refuses it. */
export const decodeRenderModel = (u: unknown): Result.Result<AnyRenderModel, string> =>
  Result.mapError(Schema.decodeUnknownResult(RenderModel, { onExcessProperty: "error" })(u), (e) => e.message)

// ---------------------------------------------------------------- views the core owns

/** The view of a `ui.session` change, which the core owns. */
export const signInView: ReadonlyArray<ViewSection> = [
  {
    title: "Sign in",
    items: [
      { ref: "/kind", label: "Change", style: "code" },
      { ref: "/origin", label: "Sign in to scro at", style: "code" },
    ],
  },
]

/** The view of a `bundle.template` change: header section + one section per member (full loophole inline). */
export const bundleTemplateView = (change: {
  readonly replacesApprovalIds?: ReadonlyArray<string>
  readonly members: ReadonlyArray<{
    readonly gate: string
    readonly action: string
    readonly loophole?: { readonly risk: string; readonly narrower?: string }
  }>
}): ReadonlyArray<ViewSection> => [
  {
    title: "Bundle template",
    items: [
      { ref: "/kind", label: "Change", style: "code" },
      { ref: "/name", label: "Bundle name", style: "code" },
      { ref: "/version", label: "Version", style: "plain" },
      { ref: "/baseVersion", label: "Replaces version", style: "plain" },
      { ref: "/proposalId", label: "Proposal ID", style: "code" },
      { ref: "/description", label: "Description", style: "plain" },
      { ref: "/allowedAgents", label: "Allowed machines", style: "document" },
      { ref: "/highImpact", label: "High impact", style: "plain" },
      ...(change.replacesApprovalIds === undefined || change.replacesApprovalIds.length === 0
        ? []
        : [{ ref: "/replacesApprovalIds", label: "Replaces approvals", style: "document" } satisfies ViewItem]),
    ],
  },
  ...change.members.map(
    (m, i): ViewSection => ({
      title: boundText(`Member ${i + 1}: ${m.gate} ${m.action}`, renderBounds.title),
      items: [
        { ref: `/members/${i}/memberKey`, label: "Key", style: "code" },
        { ref: `/members/${i}/gate`, label: "Gate", style: "code" },
        { ref: `/members/${i}/action`, label: "Action", style: "code" },
        { ref: `/members/${i}/scope`, label: "Scope", style: "document" },
        { ref: `/members/${i}/defaultLimit`, label: "Default limit", style: "document" },
        { ref: `/members/${i}/maxLimit`, label: "Max limit", style: "document" },
        { ref: `/members/${i}/highImpact`, label: "High impact", style: "plain" },
        ...(m.loophole === undefined
          ? []
          : [
              { ref: `/members/${i}/loophole/risk`, label: "Loophole risk", style: "plain" } satisfies ViewItem,
              ...(m.loophole.narrower === undefined
                ? []
                : [{ ref: `/members/${i}/loophole/narrower`, label: "Narrower alternative", style: "plain" } satisfies ViewItem]),
            ]),
      ],
    }),
  ),
]

/** The view of a `bundle.remove` change. */
export const bundleRemoveView = (): ReadonlyArray<ViewSection> => [
  {
    title: "Remove bundle template",
    items: [
      { ref: "/kind", label: "Change", style: "code" },
      { ref: "/templateName", label: "Bundle name", style: "code" },
      { ref: "/templateVersion", label: "Template version", style: "plain" },
      { ref: "/agentId", label: "Asked by", style: "code" },
      { ref: "/reason", label: "Reason (untrusted)", style: "plain" },
      { ref: "/templateDigest", label: "Template digest", style: "code" },
      { ref: "/removalId", label: "Request ID", style: "code" },
    ],
  },
]

/** The view of a `bundle.activate` change: header section + one section per member (concise risk inline; narrower in Also signed). */
export const bundleActivateView = (change: {
  readonly groupId: string | null
  readonly replacesApprovalIds?: ReadonlyArray<string>
  readonly members: ReadonlyArray<{
    readonly gate: string
    readonly action: string
    readonly loophole?: { readonly risk: string; readonly narrower?: string }
  }>
}): ReadonlyArray<ViewSection> => [
  {
    title: "Activate bundle",
    items: [
      { ref: "/kind", label: "Change", style: "code" },
      { ref: "/templateName", label: "Bundle name", style: "code" },
      { ref: "/templateVersion", label: "Template version", style: "plain" },
      { ref: "/templateDigest", label: "Template digest", style: "code" },
      { ref: "/activationId", label: "Activation ID", style: "code" },
      { ref: "/agentId", label: isCloudJobInstance(change.groupId) ? "Cloud job" : "Machine", style: "code" },
      ...(change.groupId === null ? [] : [{ ref: "/groupId", label: isCloudJobInstance(change.groupId) ? "Run" : "Session group", style: "code" } satisfies ViewItem]),
      { ref: "/description", label: "Description", style: "plain" },
      { ref: "/highImpact", label: "High impact", style: "plain" },
      ...(change.replacesApprovalIds === undefined || change.replacesApprovalIds.length === 0
        ? []
        : [{ ref: "/replacesApprovalIds", label: "Replaces approvals", style: "document" } satisfies ViewItem]),
    ],
  },
  ...change.members.map(
    (m, i): ViewSection => ({
      title: boundText(`Member ${i + 1}: ${m.gate} ${m.action}`, renderBounds.title),
      items: [
        { ref: `/members/${i}/memberKey`, label: "Key", style: "code" },
        { ref: `/members/${i}/gate`, label: "Gate", style: "code" },
        { ref: `/members/${i}/action`, label: "Action", style: "code" },
        { ref: `/members/${i}/disposition`, label: "Disposition", style: "plain" },
        { ref: `/members/${i}/scope`, label: "Scope", style: "document" },
        { ref: `/members/${i}/limit`, label: "Limit", style: "document" },
        { ref: `/members/${i}/highImpact`, label: "High impact", style: "plain" },
        ...(m.loophole === undefined
          ? []
          : [{ ref: `/members/${i}/loophole/risk`, label: "Loophole risk", style: "plain" } satisfies ViewItem]),
      ],
    }),
  ),
]

/**
 * The view of a `policy.version` change; the module's policy shows whole, as
 * a document, and so does the `evidence` a proposal's gate verified, if any.
 */
export const policyVersionView = (proposal: boolean, gated = false, evidence = false): ReadonlyArray<ViewSection> => {
  const applies: ReadonlyArray<ViewItem> = proposal
    ? [
        { ref: "/proposal", label: "Applies the agent's proposal", style: "code" },
        { ref: "/edits", label: "Accepted edits", style: "document" },
        ...(evidence ? [{ ref: "/evidence", label: "What scro verified", style: "document" } satisfies ViewItem] : []),
      ]
    : [{ ref: "/proposal", label: "Proposal", style: "plain" }]
  return [
    {
      title: "Sign a policy version",
      items: [
        { ref: "/kind", label: "Change", style: "code" },
        ...(gated ? [{ ref: "/gate", label: "Gate", style: "code" } satisfies ViewItem] : []),
        { ref: "/base", label: "Replaces version", style: "plain" },
        ...applies,
      ],
    },
    { title: "The whole signed policy", items: [{ ref: "/policy", label: "Policy", style: "document" }] },
  ]
}

/** `text` cut to at most `max` UTF-16 code units without splitting a surrogate pair, never empty. */
export const boundText = (value: string, max: number): string => {
  const trimmed = value.length === 0 ? "—" : value
  if (trimmed.length <= max) return trimmed
  const cut = trimmed.slice(0, max - 1)
  const last = cut.charCodeAt(cut.length - 1)
  return `${last >= 0xd800 && last <= 0xdbff ? cut.slice(0, -1) : cut}…`
}

/** Words operation words keep in capitals. */
const acronyms: ReadonlySet<string> = new Set(["acl", "ai", "api", "arn", "ca", "cdn", "cve", "d1", "dns", "gpg", "iam", "id", "ip", "kms", "kv", "mfa", "oidc", "r2", "s3", "saml", "sql", "ssh", "ssl", "ssm", "sts", "tls", "url"])

/**
 * An operation's name as operation words (GLOSSARY): `DeleteSecret`,
 * `delete-repo-secret` and `deleteLabel` read "Delete secret", "Delete repo
 * secret" and "Delete label". It splits at `-`, `_`, `.`, `/` and case
 * changes, keeps acronyms such as IAM in capitals, and starts with a capital.
 */
export const operationWords = (name: string): string => {
  const words = name
    .replace(/([a-z0-9])([A-Z])/g, "$1 $2")
    .replace(/([A-Z]+)([A-Z][a-z])/g, "$1 $2")
    .split(/[\s\-_./]+/)
    .filter((w) => w !== "")
    .map((w) => (acronyms.has(w.toLowerCase()) || (w.length > 1 && w === w.toUpperCase()) ? w.toUpperCase() : w.toLowerCase()))
  const sentence = words.join(" ")
  return `${sentence.charAt(0).toUpperCase()}${sentence.slice(1)}`
}

/**
 * The title of an approval's first section: what the request does, in the
 * operation words of the operation the gate signs, such as "Delete repo
 * secret"; the asked action's description when the gate names no operation,
 * as for a git push.
 */
export const approvalTitle = (words: string | undefined, description: string): string =>
  boundText(words === undefined || words === "" ? description : words, renderBounds.title)

/** A context line within its bounds. */
export const contextLine = (label: string, value: string, tone: Tone): ContextLine => ({
  label: boundText(label, renderBounds.label),
  text: boundText(value, renderBounds.text),
  tone,
})

/** A loophole warning's risk and narrower alternative, if any, as one line of text. */
export const loopholeText = (loophole: Loophole): string =>
  loophole.narrower === undefined ? loophole.risk : `${loophole.risk} Narrower: ${loophole.narrower}`

type ChangeWarning = { readonly change: string; readonly loophole: Loophole }

/** One `tone` context line per warning, at most `room`; when more remain, the last line counts them instead (`more`). */
const warningContext = (warnings: ReadonlyArray<ChangeWarning>, room: number, tone: Tone, more: (rest: number) => string): ReadonlyArray<ContextLine> => {
  if (room <= 0) return []
  const fits = warnings.length <= room
  const shown = fits ? warnings : warnings.slice(0, room - 1)
  const lines = shown.map(({ change, loophole }) => contextLine(`Loophole warning: ${change}`, loopholeText(loophole), tone))
  if (fits) return lines
  const rest = warnings.length - shown.length
  return [...lines, contextLine("Loophole warnings", `${more(rest)} The review on the policy page shows each one.`, tone)]
}

/**
 * The policy ceremony's loophole warnings: one unsigned `danger` context line
 * per loosening that allows an action with a loophole warning, at most
 * `room` lines; when more remain, the last line counts them instead.
 */
export const loopholeContext = (loosenings: ReadonlyArray<ChangeWarning>, room: number): ReadonlyArray<ContextLine> =>
  warningContext(loosenings, room, "danger", (rest) =>
    `${rest} more ${rest === 1 ? "change allows an action" : "changes allow actions"} with a loophole warning.`,
  )

/**
 * The policy ceremony's warnings on rules the version adds that widen
 * nothing (`PolicyChangePresentation.ruleWarnings`): one unsigned `warning`
 * context line each, at most `room` lines, counted as `loopholeContext` counts.
 */
export const ruleWarningContext = (warnings: ReadonlyArray<ChangeWarning>, room: number): ReadonlyArray<ContextLine> =>
  warningContext(warnings, room, "warning", (rest) => `${rest} more ${rest === 1 ? "rule has" : "rules have"} a loophole warning.`)

/**
 * The policy ceremony's warnings in `room` lines: the `loopholeContext`
 * lines, then the `ruleWarningContext` lines. When there are rule warnings
 * and room for two lines, the loopholes leave them one, so a rule warning
 * that does not fit is still counted.
 */
export const policyWarningContext = (loopholes: ReadonlyArray<ChangeWarning>, ruleWarnings: ReadonlyArray<ChangeWarning>, room: number): ReadonlyArray<ContextLine> => {
  const loopholeLines = loopholeContext(loopholes, ruleWarnings.length > 0 && room > 1 ? room - 1 : room)
  return [...loopholeLines, ...ruleWarningContext(ruleWarnings, room - loopholeLines.length)]
}

/**
 * The approval ceremony's line for a grant offer whose action carries a
 * loophole warning (`gate/docs/design/aws-gate.md` §6): one unsigned
 * `danger` context line, since every choice of the offer allows that action.
 */
export const grantLoopholeContext = (action: string, loophole: Loophole | undefined): ReadonlyArray<ContextLine> =>
  loophole === undefined ? [] : [contextLine(`Loophole warning: a grant of ${action}`, loopholeText(loophole), "danger")]
