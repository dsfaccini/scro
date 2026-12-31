// Writes proxy/docs/testdata/render-model.json, the render-model vectors of
// proxy/docs/vault-relay.md, from the gate's own canonical forms. Run after a
// canonical form, the render model or a bound changes:
//   bun apps/web/scripts/render-model-vectors.ts
//
// The views, grant offers and policy summaries come from the GitHub and AWS
// gates' presenters and the core's own views, so the vectors are what the gate
// sends. The AWS intents come from the AWS gate module's path: classify,
// evaluate, gather and build, over requests as botocore sends them.
// It also holds a reference validator and renderer that follow the spec, and
// stops when a valid case fails or an invalid case passes for another reason.
// Imported, it writes nothing and exports the text it would write.
import { createHash, createHmac } from "node:crypto"
import { writeFileSync } from "node:fs"
import {
  AuthorizeRequest,
  bundleActivateView,
  bundleRemoveView,
  bundleTemplateView,
  evaluateWith,
  groupOf,
} from "@scro/core"
import {
  type AwsIntent,
  type AwsPolicy,
  awsApprovalContext,
  awsCallActions,
  awsCredentialChoice,
  awsDefaultPolicy,
  awsGrantOffer,
  awsMappingReach,
  awsPresenter,
  awsReachLines,
  buildAwsIntent,
  callAccount,
  callCredentialKey,
  classifyAwsCall,
  evaluateAws,
  gatherAwsIntent,
} from "@scro/core/aws"
import {
  buildIntent,
  canonicalJson,
  challengeDigest,
  defaultPolicy,
  evaluate,
  grantCapFor,
  IntentV2,
  IntentV3,
  parseCanonicalJson,
  type Policy,
  policyVersionView,
  revealInvisible,
  signInView,
  type Targets,
} from "@scro/core/github"
import {
  buildRouteIntent,
  classifyRoute,
  gatherRouteIntent,
  routeApprovalContext,
  routeDefaultPolicy,
  routeGrantOffer,
  RouteResolver,
  routePolicyRules,
  routePresenter,
  unavailableRouteResolver,
} from "@scro/core/route"
import { Effect, Result, Schema } from "effect"
import { Base64Url } from "effect/encoding"
import { awsGate } from "../src/server/aws/gate"
import { bodyKey, sha256Base64Url } from "../src/server/crypto"
import { githubGate } from "../src/server/github/gate"
import { approvalContext, grantOffer } from "../src/server/github/grant-offer"
import { githubPresenter } from "../src/server/github/present"
import { type PolicyChange, policySummary } from "../src/server/policy/sign"
import { canonicalChange } from "../src/server/signed-change"

const target = new URL("../../../../proxy/docs/testdata/render-model.json", import.meta.url)

// ---------------------------------------------------------------- JSON values

type Json = null | boolean | number | string | ReadonlyArray<Json> | JsonObject
interface JsonObject {
  readonly [key: string]: Json
}

const isObject = (v: Json): v is JsonObject => typeof v === "object" && v !== null && !Array.isArray(v)
const isArray = (v: Json): v is ReadonlyArray<Json> => Array.isArray(v)

const toJson = (u: unknown): Json => {
  if (u === null || typeof u === "boolean" || typeof u === "number" || typeof u === "string") return u
  if (Array.isArray(u)) return u.map(toJson)
  if (typeof u === "object") {
    const out: Record<string, Json> = {}
    for (const key of Object.keys(u)) out[key] = toJson(Reflect.get(u, key))
    return out
  }
  throw new Error(`not JSON: ${typeof u}`)
}

const canonical = (value: unknown): string => Result.getOrThrow(canonicalJson(value))

const utf8Length = (text: string): number => new TextEncoder().encode(text).length

// ---------------------------------------------------------------- the spec's bounds

const bounds = {
  model: 262_144,
  change: {
    approval: 196_608,
    "policy.version": 65_536,
    "branch.unfreeze": 4096,
    "ui.session": 4096,
    "notice.recover": 4096,
    "audit.export": 8192,
    "bundle.template": 65_536,
    "bundle.activate": 65_536,
    "bundle.remove": 4096,
  },
  grantScope: 4096,
  baseChange: 65_536,
  assertion: 16_384,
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
  durations: 8,
  durationMinutes: 1440,
} as const

const ceremonies = [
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
const auditExportKinds = new Set(["decisions", "approvals", "grants", "blocks", "policy"])
const auditExportIdRe = /^exp_[A-Za-z0-9_-]{22}$/
const bundleNameRe = /^[a-z0-9][a-z0-9_-]{0,47}$/
const bundleProposalIdRe = /^bdp_[A-Za-z0-9_-]{22}$/
const bundleActivationIdRe = /^bda_[A-Za-z0-9_-]{22}$/
const bundleRemovalIdRe = /^bdr_[A-Za-z0-9_-]{22}$/
const bundleRemovalReasonRe = /^[^\s\p{Cc}](?:[^\p{Cc}\u2028\u2029]*[^\s\p{Cc}])?$/u
const bundleAgentIdRe = /^[a-z0-9][a-z0-9._-]{0,63}$/
const gateIdRe = /^[a-z][a-z0-9]{0,31}$/
type Ceremony = (typeof ceremonies)[number]
const styles = ["plain", "code", "agent", "time", "document"] as const
const tones = ["info", "warning", "danger"] as const
const reservedTitles = ["also signed", "from the gate, not signed"]
const maxTime = 8_640_000_000_000_000

// ---------------------------------------------------------------- pointers, leaves, rendering

const isLeaf = (v: Json): boolean =>
  !(isArray(v) || isObject(v)) || (isArray(v) ? v.length === 0 : Object.keys(v).length === 0)

const escapeToken = (token: string): string => token.replaceAll("~", "~0").replaceAll("/", "~1")

/** Every leaf with its pointer, in document order: object keys sorted as RFC 8785 sorts them. */
const leaves = (v: Json, at = ""): ReadonlyArray<{ readonly ref: string; readonly value: Json }> => {
  if (isLeaf(v)) return [{ ref: at, value: v }]
  if (isArray(v)) return v.flatMap((x, i) => leaves(x, `${at}/${i}`))
  if (isObject(v)) return Object.keys(v).sort().flatMap((k) => leaves(v[k] ?? null, `${at}/${escapeToken(k)}`))
  return []
}

/** RFC 6901 resolution; `undefined` when the pointer is malformed or names nothing. */
const resolve = (doc: Json, ref: string): Json | undefined => {
  if (!ref.startsWith("/")) return undefined
  let node: Json = doc
  for (const raw of ref.slice(1).split("/")) {
    if (/~(?![01])/.test(raw)) return undefined
    const token = raw.replaceAll("~1", "/").replaceAll("~0", "~")
    if (isArray(node)) {
      if (!/^(0|[1-9][0-9]*)$/.test(token)) return undefined
      const next = node[Number(token)]
      if (next === undefined) return undefined
      node = next
    } else if (isObject(node)) {
      if (!Object.hasOwn(node, token)) return undefined
      const next = node[token]
      if (next === undefined) return undefined
      node = next
    } else {
      return undefined
    }
  }
  return node
}

/** The indented canonical form a `document` item shows. */
const pretty = (v: Json, indent = ""): string => {
  if (isLeaf(v)) return canonical(v)
  const inner = `${indent}  `
  if (isArray(v)) return `[\n${v.map((x) => inner + pretty(x, inner)).join(",\n")}\n${indent}]`
  if (isObject(v)) {
    const keys = Object.keys(v).sort()
    return `{\n${keys.map((k) => `${inner}${canonical(k)}: ${pretty(v[k] ?? null, inner)}`).join(",\n")}\n${indent}}`
  }
  return ""
}

const shown = (v: Json, style: string): string => {
  if (style === "time" && typeof v === "number") return new Date(v).toISOString()
  if (style === "document") return revealInvisible(pretty(v))
  return revealInvisible(typeof v === "string" ? v : canonical(v))
}

interface Row {
  readonly doc: "change" | "grant"
  readonly section: string
  readonly label: string
  readonly ref: string
  readonly style: string
  readonly value: string
}

interface ItemShape {
  readonly ref: string
  readonly label: string
  readonly style: string
}

const coveredBy = (doc: Json, items: ReadonlyArray<ItemShape>): Set<string> => {
  const covered = new Set<string>()
  for (const item of items) {
    const node = resolve(doc, item.ref)
    if (node === undefined) continue
    for (const leaf of leaves(node, item.ref)) covered.add(leaf.ref)
  }
  return covered
}

const rowsOf = (
  doc: Json,
  which: "change" | "grant",
  sections: ReadonlyArray<{ readonly title: string; readonly items: ReadonlyArray<ItemShape> }>,
): ReadonlyArray<Row> => {
  const rows: Array<Row> = []
  for (const section of sections) {
    for (const item of section.items) {
      const node = resolve(doc, item.ref)
      if (node === undefined) throw new Error(`unresolved ${item.ref}`)
      rows.push({ doc: which, section: section.title, label: item.label, ref: item.ref, style: item.style, value: shown(node, item.style) })
    }
  }
  const covered = coveredBy(doc, sections.flatMap((s) => s.items))
  for (const leaf of leaves(doc)) {
    if (covered.has(leaf.ref)) continue
    rows.push({ doc: which, section: "Also signed", label: leaf.ref, ref: leaf.ref, style: "code", value: shown(leaf.value, "code") })
  }
  return rows
}

// ---------------------------------------------------------------- reference validator

class Invalid extends Error {
  constructor(
    readonly reason: string,
    message: string,
  ) {
    super(message)
  }
}

const fail = (reason: string, message: string): never => {
  throw new Invalid(reason, message)
}

const obj = (v: Json | undefined, where: string, keys: ReadonlyArray<string>): JsonObject => {
  if (v === undefined || !isObject(v)) return fail("shape", `${where} is not an object`)
  const want = new Set(keys)
  for (const key of Object.keys(v)) if (!want.has(key)) fail("shape", `${where} has the unknown key ${key}`)
  for (const key of keys) if (!Object.hasOwn(v, key)) fail("shape", `${where} lacks ${key}`)
  return v
}

const str = (v: Json | undefined, where: string): string => (typeof v === "string" ? v : fail("shape", `${where} is not a string`))

const text = (v: Json | undefined, where: string, max: number): string => {
  const s = str(v, where)
  if (s.length < 1 || s.length > max) fail("bound", `${where} has ${s.length} chars, not 1 to ${max}`)
  return s
}

const int = (v: Json | undefined, where: string, min: number): number => {
  if (typeof v !== "number" || !Number.isSafeInteger(v)) return fail("shape", `${where} is not a safe integer`)
  if (v < min) fail("bound", `${where} is below ${min}`)
  return v
}

const bool = (v: Json | undefined, where: string): boolean => (typeof v === "boolean" ? v : fail("shape", `${where} is not a boolean`))

const oneOf = <T extends string>(v: Json | undefined, where: string, values: ReadonlyArray<T>): T => {
  const found = values.find((x) => x === v)
  return found === undefined ? fail("shape", `${where} is not one of ${values.join(", ")}`) : found
}

const arr = (v: Json | undefined, where: string, min: number, max: number): ReadonlyArray<Json> => {
  if (v === undefined || !isArray(v)) return fail("shape", `${where} is not an array`)
  if (v.length < min || v.length > max) fail("bound", `${where} has ${v.length} elements, not ${min} to ${max}`)
  return v
}

const wellFormed = (v: Json, where: string): void => {
  if (typeof v === "string" && !v.isWellFormed()) fail("shape", `${where} holds a lone surrogate`)
  if (isArray(v)) v.forEach((x, i) => wellFormed(x, `${where}/${i}`))
  if (isObject(v)) for (const k of Object.keys(v)) {
    if (!k.isWellFormed()) fail("shape", `${where} has a key with a lone surrogate`)
    wellFormed(v[k] ?? null, `${where}/${k}`)
  }
}

const notReserved = (title: string, where: string): void => {
  if (reservedTitles.includes(title.trim().toLowerCase())) fail("reserved", `${where} uses the page's own title ${title}`)
}

/** A signed text: canonical RFC 8785, integers only, nested at most 32 deep, strings at most 64 Ki chars. */
const signedDoc = (textValue: string, where: string, maxBytes: number): Json => {
  if (utf8Length(textValue) > maxBytes) fail("bound", `${where} is over ${maxBytes} bytes`)
  const parsed = parseCanonicalJson(textValue)
  if (Result.isFailure(parsed)) return fail("canonical", `${where}: ${parsed.failure.message}`)
  const doc = toJson(parsed.success)
  const walk = (v: Json, depth: number): void => {
    if (depth > bounds.depth) fail("canonical", `${where} nests deeper than ${bounds.depth}`)
    if (typeof v === "number" && !Number.isSafeInteger(v)) fail("canonical", `${where} holds a number that is not a safe integer`)
    if (typeof v === "string" && v.length > bounds.leafString) fail("bound", `${where} holds a string over ${bounds.leafString} chars`)
    if (isArray(v)) for (const x of v) walk(x, depth + 1)
    if (isObject(v)) for (const k of Object.keys(v)) walk(v[k] ?? null, depth + 1)
  }
  walk(doc, 0)
  if (!isObject(doc)) fail("binding", `${where} is not an object`)
  return doc
}

const items = (v: Json | undefined, where: string, min: number, max: number): ReadonlyArray<ItemShape> =>
  arr(v, where, min, max).map((raw, i) => {
    const o = obj(raw, `${where}/${i}`, ["ref", "label", "style"])
    const ref = text(o.ref, `${where}/${i}/ref`, bounds.ref)
    return { ref, label: text(o.label, `${where}/${i}/label`, bounds.label), style: oneOf(o.style, `${where}/${i}/style`, styles) }
  })

const checkRefs = (doc: Json, list: ReadonlyArray<ItemShape>, where: string): void => {
  list.forEach((item, i) => {
    const node = resolve(doc, item.ref)
    if (node === undefined) return fail("pointer", `${where}/${i}: ${item.ref} names nothing in the signed text`)
    if (item.style === "document") return
    if (!isLeaf(node)) fail("pointer", `${where}/${i}: ${item.ref} is not a leaf`)
    if (item.style === "agent" && typeof node !== "string") fail("pointer", `${where}/${i}: an agent item names no string`)
    if (item.style === "time" && (typeof node !== "number" || node < 0 || node > maxTime)) {
      fail("pointer", `${where}/${i}: a time item names no time`)
    }
  })
}

const nonceRe = { approval: /^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$/, other: /^[A-Za-z0-9_-]{21}[AQgw]$/ }

/** Validates a render model as the spec does; returns its parsed change and sections. */
const validate = (raw: Json, options: { readonly skipSize?: boolean } = {}) => {
  if (options.skipSize !== true && utf8Length(JSON.stringify(raw)) > bounds.model) fail("size", "the model is over 256 KiB")
  if (!isObject(raw)) return fail("shape", "the model is not an object")
  if (raw.v !== 1) fail("version", "unknown render-model version")
  wellFormed(raw, "")
  const ceremony = oneOf(raw.ceremony, "/ceremony", ceremonies)
  const extra: Record<Ceremony, ReadonlyArray<string>> = {
    approval: ["request_id", "grant"],
    "policy.version": ["summary", "base"],
    "branch.unfreeze": [],
    "ui.session": [],
    "notice.recover": [],
    "audit.export": [],
    "bundle.template": ["summary", "base"],
    "bundle.activate": ["high_impact"],
    "bundle.remove": [],
  }
  const m = obj(raw, "", ["v", "gate", "ceremony", "signed", "view", "context", ...extra[ceremony]])
  if (
    ceremony === "ui.session" ||
    ceremony === "notice.recover" ||
    ceremony === "audit.export" ||
    ceremony === "bundle.template" ||
    ceremony === "bundle.activate" ||
    ceremony === "bundle.remove"
  ) {
    if (m.gate !== null) fail("shape", `/gate is not null for ${ceremony}`)
  } else if (!/^[a-z][a-z0-9]{0,31}$/.test(str(m.gate, "/gate"))) fail("shape", "/gate is not a gate id")
  const signed = obj(m.signed, "/signed", ["change", "nonce"])
  const nonce = str(signed.nonce, "/signed/nonce")
  if (!(ceremony === "approval" ? nonceRe.approval : nonceRe.other).test(nonce)) fail("shape", "/signed/nonce has the wrong form")
  const sections = arr(m.view, "/view", 1, bounds.sections).map((s, i) => {
    const o = obj(s, `/view/${i}`, ["title", "items"])
    const title = text(o.title, `/view/${i}/title`, bounds.title)
    notReserved(title, `/view/${i}/title`)
    return { title, items: items(o.items, `/view/${i}/items`, 1, bounds.items) }
  })
  if (sections.reduce((n, s) => n + s.items.length, 0) > bounds.items) fail("bound", `the view has over ${bounds.items} items`)
  arr(m.context, "/context", 0, bounds.context).forEach((c, i) => {
    const o = obj(c, `/context/${i}`, ["label", "text", "tone"])
    text(o.label, `/context/${i}/label`, bounds.label)
    text(o.text, `/context/${i}/text`, bounds.text)
    oneOf(o.tone, `/context/${i}/tone`, tones)
  })
  const change = signedDoc(str(signed.change, "/signed/change"), "/signed/change", bounds.change[ceremony])

  if (ceremony === "approval") {
    if (!/^req_[A-Za-z0-9_-]{22}$/.test(str(m.request_id, "/request_id"))) fail("shape", "/request_id has the wrong form")
    if (resolve(change, "/version") !== 3) fail("binding", "the intent is not version 3")
    const agentId = resolve(change, "/agentId")
    if (typeof agentId !== "string") return fail("binding", "the intent has no agentId")
    const instanceId = isObject(change) && Object.hasOwn(change, "instanceId") ? resolve(change, "/instanceId") : undefined
    if (instanceId !== undefined && (typeof instanceId !== "string" || instanceId === "")) {
      fail("binding", "the intent has an invalid instanceId")
    }
    if (typeof resolve(change, "/request/sentUrl") !== "string") fail("binding", "the intent has no request.sentUrl")
    const actions = resolve(change, "/actions")
    if (actions === undefined || !isArray(actions)) return fail("binding", "the intent has no actions")
    if (m.grant !== null) {
      if (m.grant === undefined || !isObject(m.grant)) return fail("shape", "/grant is not an object")
      const grantKeys = ["action", "cap", "choices", "chosen", ...(Object.hasOwn(m.grant, "group") ? ["group"] : []), ...(Object.hasOwn(m.grant, "durations") ? ["durations"] : [])]
      const g = obj(m.grant, "/grant", grantKeys)
      let grantGroup: { readonly id: string; readonly label: string } | undefined
      if (Object.hasOwn(g, "group")) {
        const go = obj(g.group, "/grant/group", ["id", "label"])
        const gid = text(go.id, "/grant/group/id", bounds.label)
        const glabel = text(go.label, "/grant/group/label", bounds.label)
        if (typeof instanceId !== "string" || gid !== groupOf(instanceId)) {
          fail("grant", "/grant/group/id does not match the intent's session or run")
        }
        grantGroup = { id: gid, label: glabel }
      }
      const action = text(g.action, "/grant/action", bounds.label)
      const cap = obj(g.cap, "/grant/cap", ["minutes", "uses"])
      int(cap.minutes, "/grant/cap/minutes", 1)
      int(cap.uses, "/grant/cap/uses", 1)
      if (Object.hasOwn(g, "durations")) {
        let last = 0
        arr(g.durations, "/grant/durations", 1, bounds.durations).forEach((d, i) => {
          const minutes = int(d, `/grant/durations/${i}`, 1)
          if (minutes > bounds.durationMinutes) fail("bound", `/grant/durations/${i} is over 24 h`)
          if (minutes <= last) fail("grant", "/grant/durations is not in ascending order, each once")
          last = minutes
        })
      }
      const asked = actions.filter((a) => isObject(a) && a.mode === "ask")
      const only = asked[0]
      if (asked.length !== 1 || only === undefined || !isObject(only) || only.action !== action) {
        fail("grant", "/grant/action is not the intent's one ask action")
      }
      const widthCaps = new Map<string, { readonly minutes: number; readonly uses: number }>()
      arr(g.choices, "/grant/choices", 1, bounds.choices).forEach((c, i) => {
        const where = `/grant/choices/${i}`
        const choiceKeys = ["width", "label", "tone", "scope", "view", ...(isObject(c) && Object.hasOwn(c, "cap") ? ["cap"] : [])]
        const o = obj(c, where, choiceKeys)
        const width = str(o.width, `${where}/width`)
        if (!/^[A-Za-z][A-Za-z0-9]{0,31}$/.test(width)) fail("shape", `${where}/width is not a width key`)
        if (widthCaps.has(width)) fail("grant", `${where}/width repeats ${width}`)
        let perChoiceCap: { readonly minutes: number; readonly uses: number } | undefined
        if (Object.hasOwn(o, "cap")) {
          const cc = obj(o.cap, `${where}/cap`, ["minutes", "uses"])
          const cMin = int(cc.minutes, `${where}/cap/minutes`, 1)
          const cUses = int(cc.uses, `${where}/cap/uses`, 1)
          if (cMin > int(cap.minutes, "/grant/cap/minutes", 1) || cUses > int(cap.uses, "/grant/cap/uses", 1)) {
            fail("grant", `${where}/cap exceeds /grant/cap`)
          }
          perChoiceCap = { minutes: cMin, uses: cUses }
        }
        widthCaps.set(width, perChoiceCap ?? { minutes: int(cap.minutes, "/grant/cap/minutes", 1), uses: int(cap.uses, "/grant/cap/uses", 1) })
        notReserved(text(o.label, `${where}/label`, bounds.label), `${where}/label`)
        oneOf(o.tone, `${where}/tone`, tones)
        const scope = signedDoc(str(o.scope, `${where}/scope`), `${where}/scope`, bounds.grantScope)
        if (!isObject(scope)) return fail("grant", `${where}/scope is not an object`)
        if (Object.hasOwn(scope, "limit")) fail("grant", `${where}/scope already has a limit`)
        if (scope.agentId !== agentId) fail("grant", `${where}/scope names another agent`)
        if (scope.action !== action) fail("grant", `${where}/scope names another action`)
        if (Object.hasOwn(scope, "groupId")) {
          if (typeof scope.groupId !== "string" || typeof instanceId !== "string" || scope.groupId !== groupOf(instanceId)) {
            fail("grant", `${where}/scope names another session or group`)
          }
        }
        checkRefs({ ...scope, limit: { minutes: 1, uses: 1 } }, items(o.view, `${where}/view`, 1, bounds.choiceItems), `${where}/view`)
      })
      if (g.chosen !== null) {
        if (g.chosen === undefined || !isObject(g.chosen)) return fail("shape", "/grant/chosen is not an object")
        const chosenKeys = [
          "width",
          "minutes",
          ...(Object.hasOwn(g.chosen, "uses") ? ["uses"] : []),
          ...(Object.hasOwn(g.chosen, "audience") ? ["audience"] : []),
        ]
        const o = obj(g.chosen, "/grant/chosen", chosenKeys)
        const activeCap = widthCaps.get(str(o.width, "/grant/chosen/width"))
        if (activeCap === undefined) return fail("grant", "/grant/chosen/width is not one of the choices")
        if (int(o.minutes, "/grant/chosen/minutes", 1) > activeCap.minutes) fail("grant", "/grant/chosen/minutes is over the cap")
        if (Object.hasOwn(o, "uses") && int(o.uses, "/grant/chosen/uses", 1) > activeCap.uses) fail("grant", "/grant/chosen/uses is over the cap")
        if (Object.hasOwn(o, "audience")) {
          const aud = oneOf(o.audience, "/grant/chosen/audience", ["group", "machine"])
          if (aud === "group" && grantGroup === undefined) fail("grant", "/grant/chosen/audience is group without /grant/group")
        }
      }
    }
  } else {
    if (resolve(change, "/kind") !== ceremony) fail("binding", `/kind is not ${ceremony}`)
    if (resolve(change, "/nonce") !== nonce) fail("binding", "/nonce differs from /signed/nonce")
    if (ceremony === "ui.session" && typeof resolve(change, "/origin") !== "string") fail("binding", "the ui.session change has no origin")
    if (ceremony === "notice.recover") {
      if (!nonceRe.other.test(str(resolve(change, "/recovery_id"), "/recovery_id"))) fail("binding", "notice.recover recovery_id invalid")
      if (!nonceRe.other.test(str(resolve(change, "/pairing_id"), "/pairing_id"))) fail("binding", "notice.recover pairing_id invalid")
      if (!nonceRe.other.test(str(resolve(change, "/launch_generation"), "/launch_generation"))) fail("binding", "notice.recover launch_generation invalid")
      const succ = obj(resolve(change, "/successor"), "/successor", ["epoch", "key_id", "public_key"])
      if (!/^[1-9][0-9]*$/.test(str(succ.epoch, "/successor/epoch"))) fail("binding", "notice.recover successor epoch invalid")
      if (!/^[A-Za-z0-9_-]{43}$/.test(str(succ.key_id, "/successor/key_id"))) fail("binding", "notice.recover successor key_id invalid")
      if (!/^[A-Za-z0-9_-]{130}$/.test(str(succ.public_key, "/successor/public_key"))) fail("binding", "notice.recover successor public_key invalid")
    }
    if (ceremony === "audit.export") {
      if (resolve(change, "/version") !== 1) fail("binding", "audit.export version must be 1")
      if (!auditExportIdRe.test(str(resolve(change, "/exportId"), "/exportId"))) fail("binding", "audit.export exportId invalid")
      if (str(resolve(change, "/requestingAgentId"), "/requestingAgentId").length === 0) fail("binding", "audit.export requestingAgentId invalid")
      const reqInst = resolve(change, "/requestingInstanceId")
      if (reqInst !== null && (typeof reqInst !== "string" || reqInst.length === 0)) fail("binding", "audit.export requestingInstanceId invalid")
      const agents = resolve(change, "/agents")
      if (agents !== "all" && (agents === undefined || !isArray(agents) || agents.length === 0 || !agents.every((a) => typeof a === "string" && a.length > 0))) {
        fail("binding", "audit.export agents invalid")
      }
      const gates = resolve(change, "/gates")
      if (gates !== "all" && (gates === undefined || !isArray(gates) || gates.length === 0 || !gates.every((g) => typeof g === "string" && g.length > 0))) {
        fail("binding", "audit.export gates invalid")
      }
      const kinds = resolve(change, "/kinds")
      if (kinds === undefined || !isArray(kinds) || kinds.length === 0 || !kinds.every((k) => typeof k === "string" && auditExportKinds.has(k))) {
        fail("binding", "audit.export kinds invalid or excluded")
      }
      const since = resolve(change, "/since")
      if (since !== null && (typeof since !== "number" || !Number.isSafeInteger(since) || since < 0)) fail("binding", "audit.export since invalid")
      const until = resolve(change, "/until")
      if (typeof until !== "number" || !Number.isSafeInteger(until) || until < 0) fail("binding", "audit.export until invalid")
      if (typeof resolve(change, "/includeDenyReasons") !== "boolean") fail("binding", "audit.export includeDenyReasons must be boolean")
      const snap = resolve(change, "/snapshotAuditId")
      if (typeof snap !== "number" || !Number.isSafeInteger(snap) || snap < 0) fail("binding", "audit.export snapshotAuditId invalid")
    }
    if (ceremony === "bundle.template") {
      if (!bundleNameRe.test(str(resolve(change, "/name"), "/name"))) fail("binding", "bundle.template name invalid")
      const ver = resolve(change, "/version")
      if (typeof ver !== "number" || !Number.isSafeInteger(ver) || ver < 1) fail("binding", "bundle.template version invalid")
      if (!bundleProposalIdRe.test(str(resolve(change, "/proposalId"), "/proposalId"))) fail("binding", "bundle.template proposalId invalid")
      const desc = resolve(change, "/description")
      if (desc !== null && (typeof desc !== "string" || desc.length === 0 || desc.length > 200 || reservedTitles.includes(desc.trim().toLowerCase()))) {
        fail("binding", "bundle.template description invalid")
      }
      const agents = resolve(change, "/allowedAgents")
      if (agents === undefined || !isArray(agents) || agents.length === 0 || agents.length > 32) {
        return fail("binding", "bundle.template allowedAgents invalid")
      }
      for (let i = 0; i < agents.length; i++) {
        const a = agents[i]
        if (typeof a !== "string" || !bundleAgentIdRe.test(a) || a === "all" || a === "any") {
          return fail("binding", "bundle.template allowedAgents entry invalid")
        }
        const prev = agents[i - 1]
        if (i > 0 && typeof prev === "string" && a <= prev) {
          fail("binding", "bundle.template allowedAgents must be sorted and unique")
        }
      }
      const members = resolve(change, "/members")
      if (members === undefined || !isArray(members) || members.length === 0 || members.length > 12) {
        return fail("binding", "bundle.template members invalid")
      }
      let anyHi = false
      for (let i = 0; i < members.length; i++) {
        const mem = members[i]
        if (mem === undefined || !isObject(mem)) return fail("binding", `bundle.template member ${i} must be an object`)
        if (mem.memberKey !== `m${i}`) fail("binding", `bundle.template member ${i} memberKey invalid`)
        if (typeof mem.gate !== "string" || !gateIdRe.test(mem.gate)) fail("binding", `bundle.template member ${i} gate invalid`)
        if (typeof mem.action !== "string" || mem.action.length === 0) fail("binding", `bundle.template member ${i} action invalid`)
        if (mem.scope === undefined || !isObject(mem.scope)) fail("binding", `bundle.template member ${i} scope must be an object`)
        const dl = obj(mem.defaultLimit, `/members/${i}/defaultLimit`, ["minutes", "uses"])
        const ml = obj(mem.maxLimit, `/members/${i}/maxLimit`, ["minutes", "uses"])
        if (int(dl.minutes, `/members/${i}/defaultLimit/minutes`, 1) > int(ml.minutes, `/members/${i}/maxLimit/minutes`, 1)) {
          fail("binding", `bundle.template member ${i} defaultLimit.minutes exceeds maxLimit.minutes`)
        }
        if (int(dl.uses, `/members/${i}/defaultLimit/uses`, 1) > int(ml.uses, `/members/${i}/maxLimit/uses`, 1)) {
          fail("binding", `bundle.template member ${i} defaultLimit.uses exceeds maxLimit.uses`)
        }
        if (typeof mem.highImpact !== "boolean") fail("binding", `bundle.template member ${i} highImpact must be boolean`)
        if (mem.highImpact) anyHi = true
      }
      if (resolve(change, "/highImpact") !== anyHi) fail("binding", "bundle.template highImpact mismatch")
      const s = obj(m.summary, "/summary", ["loosens", "high_impact", "added_count", "removed_count", "changed_count"])
      bool(s.loosens, "/summary/loosens")
      bool(s.high_impact, "/summary/high_impact")
      int(s.added_count, "/summary/added_count", 0)
      int(s.removed_count, "/summary/removed_count", 0)
      int(s.changed_count, "/summary/changed_count", 0)
      if (s.high_impact !== anyHi) fail("binding", "bundle.template summary.high_impact mismatch")
    }
    if (ceremony === "bundle.remove") {
      if (resolve(change, "/version") !== 1) fail("binding", "bundle.remove version must be 1")
      if (!bundleRemovalIdRe.test(str(resolve(change, "/removalId"), "/removalId"))) fail("binding", "bundle.remove removalId invalid")
      if (!bundleNameRe.test(str(resolve(change, "/templateName"), "/templateName"))) fail("binding", "bundle.remove templateName invalid")
      const rver = resolve(change, "/templateVersion")
      if (typeof rver !== "number" || !Number.isSafeInteger(rver) || rver < 1) fail("binding", "bundle.remove templateVersion invalid")
      if (!/^[0-9a-f]{64}$/.test(str(resolve(change, "/templateDigest"), "/templateDigest"))) fail("binding", "bundle.remove templateDigest invalid")
      if (!bundleAgentIdRe.test(str(resolve(change, "/agentId"), "/agentId"))) fail("binding", "bundle.remove agentId invalid")
      const reason = str(resolve(change, "/reason"), "/reason")
      if ([...reason].length > 200 || !bundleRemovalReasonRe.test(reason)) fail("binding", "bundle.remove reason invalid")
    }
    if (ceremony === "bundle.activate") {
      if (resolve(change, "/version") !== 1) fail("binding", "bundle.activate version must be 1")
      if (!bundleActivationIdRe.test(str(resolve(change, "/activationId"), "/activationId"))) fail("binding", "bundle.activate activationId invalid")
      if (!bundleNameRe.test(str(resolve(change, "/templateName"), "/templateName"))) fail("binding", "bundle.activate templateName invalid")
      const tver = resolve(change, "/templateVersion")
      if (typeof tver !== "number" || !Number.isSafeInteger(tver) || tver < 1) fail("binding", "bundle.activate templateVersion invalid")
      if (!/^[0-9a-f]{64}$/.test(str(resolve(change, "/templateDigest"), "/templateDigest"))) fail("binding", "bundle.activate templateDigest invalid")
      if (!bundleAgentIdRe.test(str(resolve(change, "/agentId"), "/agentId"))) fail("binding", "bundle.activate agentId invalid")
      const gid = resolve(change, "/groupId")
      if (gid !== null && (typeof gid !== "string" || gid.length === 0 || gid.length > bounds.label)) fail("binding", "bundle.activate groupId invalid")
      const desc = resolve(change, "/description")
      if (desc !== null && (typeof desc !== "string" || desc.length === 0 || desc.length > 200 || reservedTitles.includes(desc.trim().toLowerCase()))) {
        fail("binding", "bundle.activate description invalid")
      }
      const members = resolve(change, "/members")
      if (members === undefined || !isArray(members) || members.length === 0 || members.length > 12) {
        return fail("binding", "bundle.activate members invalid")
      }
      let anyHi = false
      for (let i = 0; i < members.length; i++) {
        const mem = members[i]
        if (mem === undefined || !isObject(mem)) return fail("binding", `bundle.activate member ${i} must be an object`)
        if (mem.memberKey !== `m${i}`) fail("binding", `bundle.activate member ${i} memberKey invalid`)
        if (typeof mem.gate !== "string" || !gateIdRe.test(mem.gate)) fail("binding", `bundle.activate member ${i} gate invalid`)
        if (typeof mem.action !== "string" || mem.action.length === 0) fail("binding", `bundle.activate member ${i} action invalid`)
        if (mem.disposition !== "mint" && mem.disposition !== "already_allowed") fail("binding", `bundle.activate member ${i} disposition invalid`)
        if (mem.disposition === "mint" && (mem.scope === undefined || !isObject(mem.scope))) {
          fail("binding", `bundle.activate member ${i} scope must be an object`)
        }
        if (mem.disposition === "already_allowed" && mem.scope !== null) {
          fail("binding", `bundle.activate member ${i} scope must be null when already_allowed`)
        }
        const lim = obj(mem.limit, `/members/${i}/limit`, ["minutes", "uses"])
        int(lim.minutes, `/members/${i}/limit/minutes`, 1)
        int(lim.uses, `/members/${i}/limit/uses`, 1)
        if (typeof mem.highImpact !== "boolean") fail("binding", `bundle.activate member ${i} highImpact must be boolean`)
        if (mem.highImpact) anyHi = true
      }
      if (resolve(change, "/highImpact") !== anyHi || m.high_impact !== anyHi) {
        fail("binding", "bundle.activate highImpact mismatch")
      }
    }
  }

  if (ceremony === "bundle.template") {
    const signedBase = resolve(change, "/baseVersion")
    const ver = resolve(change, "/version")
    if (m.base === null) {
      if (signedBase !== null || ver !== 1) fail("binding", "bundle.template baseVersion mismatch")
    } else {
      const b = obj(m.base, "/base", ["version", "change", "assertion"])
      const version = int(b.version, "/base/version", 1)
      if (signedBase !== version || ver !== version + 1) fail("binding", "bundle.template baseVersion mismatch")
      const baseChange = signedDoc(str(b.change, "/base/change"), "/base/change", bounds.baseChange)
      if (resolve(baseChange, "/kind") !== "bundle.template") fail("binding", "/base/change is not a bundle.template change")
      if (resolve(baseChange, "/name") !== resolve(change, "/name") || resolve(baseChange, "/version") !== version) {
        fail("binding", "/base/change does not match bundle name or base version")
      }
      if (b.assertion !== null) {
        if (b.assertion === undefined || !isObject(b.assertion)) fail("shape", "/base/assertion is not an object or null")
        if (utf8Length(JSON.stringify(b.assertion)) > bounds.assertion) fail("bound", "/base/assertion is over 16 KiB")
      }
    }
  }

  if (ceremony === "policy.version") {
    const s = obj(m.summary, "/summary", ["loosens", "too_large", "baseline", "loosening", "loosening_omitted", "tightening_count"])
    bool(s.loosens, "/summary/loosens")
    bool(s.too_large, "/summary/too_large")
    oneOf(s.baseline, "/summary/baseline", ["in_force", "adopted_defaults"])
    arr(s.loosening, "/summary/loosening", 0, bounds.loosening).forEach((l, i) => text(l, `/summary/loosening/${i}`, bounds.text))
    int(s.loosening_omitted, "/summary/loosening_omitted", 0)
    int(s.tightening_count, "/summary/tightening_count", 0)
    // A change names its gate, but GitHub's names none (gate D75); so does its base (spar-13 §2).
    const gateOf = (doc: Json, what: string) => {
      const named = resolve(doc, "/gate")
      if (named === undefined ? m.gate !== "github" : named !== m.gate || m.gate === "github") fail("binding", `${what} does not name the model's gate`)
    }
    gateOf(change, "the change")
    const signedBase = resolve(change, "/base")
    if (m.base === null) {
      if (signedBase !== null) fail("binding", "/base is null but the change names a base")
    } else {
      const b = obj(m.base, "/base", ["version", "change", "assertion"])
      const version = int(b.version, "/base/version", 1)
      if (signedBase !== version) fail("binding", "the change's base is not /base/version")
      const baseChange = signedDoc(str(b.change, "/base/change"), "/base/change", bounds.baseChange)
      if (resolve(baseChange, "/kind") !== "policy.version") fail("binding", "/base/change is not a policy.version change")
      gateOf(baseChange, "/base/change")
      const before = resolve(baseChange, "/base")
      if (!(before === null ? version === 1 : typeof before === "number" && before + 1 === version)) {
        fail("binding", "/base/change does not make /base/version")
      }
      if (b.assertion !== null) {
        if (b.assertion === undefined || !isObject(b.assertion)) fail("shape", "/base/assertion is not an object or null")
        if (utf8Length(JSON.stringify(b.assertion)) > bounds.assertion) fail("bound", "/base/assertion is over 16 KiB")
      }
    }
  }

  checkRefs(change, sections.flatMap((s) => s.items), "/view")
  return { change, sections }
}

// ---------------------------------------------------------------- fixtures

const nonceOf = (length: number, seed: number) => Base64Url.encode(Uint8Array.from({ length }, (_, i) => (seed * 31 + i * 7) & 255))
const sha = "4f5c2e1a9b7d3c6e8f0a1b2c3d4e5f60718293a4"
const head = "9e8d7c6b5a4f3e2d1c0b9a8f7e6d5c4b3a291807"
const bodySha = "ff573d200c5a7552d6fac84162e129ea9aabab975f9a5325362725a6c428d026"
/** The body HMAC of `sha` under the body key of `proxy/docs/testdata/body_hmac.json`'s test seam secret. */
const bodyHmacOf = (sha: string) => createHmac("sha256", bodyKey("cram-test-seam-secret-0123456789abcdef")).update(sha).digest("hex")
const at = (h: number, min = 0) => Date.UTC(2026, 10, 1, h, min)

const policy0 = defaultPolicy(["octo"])

/** A version 3 intent: version 2 plus `request.sentUrl`, the URL exactly as the proxy process sent it. */
const intentV3 = (input: {
  readonly action: "pr.merge" | "review.approve" | "git.push" | "workflow.rerun"
  readonly targets: Targets
  readonly method: string
  readonly url: string
  readonly sentUrl: string
  readonly facts: ReadonlyArray<{ readonly key: string; readonly label: string; readonly value: string; readonly code: boolean }>
  readonly agentText: ReadonlyArray<{ readonly key: string; readonly label: string; readonly text: string }>
}) => {
  const intent = buildIntent({
    agentId: "laptop-claude",
    request: { method: input.method, url: input.url, sentUrl: input.sentUrl, bodyHmac: bodyHmacOf(bodySha), bodyTruncated: false },
    decision: evaluate(policy0, { agentId: "laptop-claude", actions: [{ action: input.action, targets: input.targets, unresolved: [] }] }),
    facts: input.facts,
    agentText: input.agentText,
    credential: { id: "github-octo", owner: "octo" },
  })
  return Schema.decodeUnknownSync(IntentV3)(intent)
}

// Approve once: a merge pins its head, so no grant is offered.
const mergeTargets: Targets = { repo: "octo/hello", pr: 12, base: "main", headSha: head, headRepo: "octo/hello", sensitive: false }
const mergeFacts = [
  { key: "pr:octo/hello#12:base", label: "PR #12 base branch", value: "main", code: true },
  { key: "pr:octo/hello#12:head", label: "PR #12 head commit", value: head, code: true },
  { key: "pr:octo/hello#12:files", label: "Files changed", value: "3 files, +41 −7", code: false },
  { key: "pr:octo/hello#12:sensitive-paths", label: "Sensitive paths", value: "none", code: false },
]
const mergeIntent = intentV3({
  action: "pr.merge",
  targets: mergeTargets,
  method: "PUT",
  url: "https://api.github.com/repos/octo/hello/pulls/12/merge",
  sentUrl: "https://api.github.com/repos/Octo/Hello/pulls/12/merge",
  facts: mergeFacts,
  agentText: [{ key: "pr:octo/hello#12:title", label: "PR #12 title", text: "Fix a typo in the guide\nand reword its intro" }],
})
const mergeView = githubPresenter.approval(mergeIntent)
// The same merge of a PR that changes a workflow file: a grant would keep it out, so none is offered (C-grants-cover-their-request).
const sensitiveMergeIntent = intentV3({
  action: "pr.merge",
  targets: { ...mergeTargets, sensitive: true },
  method: "PUT",
  url: mergeIntent.request.url,
  sentUrl: "https://api.github.com/repos/Octo/Hello/pulls/12/merge",
  facts: mergeFacts.map((fact) => (fact.key.endsWith(":sensitive-paths") ? { ...fact, value: ".github/workflows/ci.yml", code: true } : fact)),
  agentText: mergeIntent.agentText.map((item) => ({ ...item, text: "Fix the release workflow\nand bump actions/checkout" })),
})
if (grantOffer(policy0, sensitiveMergeIntent) !== null) throw new Error("a merge that changes a sensitive path offers a grant")
// A merge offers a grant for any PR into its base, never one from a fork or one that changes a sensitive path.
const mergeOffer = grantOffer(policy0, mergeIntent)
if (mergeOffer === null) throw new Error("pr.merge offers no grant")

// Approve with a grant: an approving review, which the policy lets the person grant.
const reviewTargets: Targets = { repo: "octo/hello", pr: 12 }
const reviewFacts = [{ key: "pr:octo/hello#12:head", label: "PR #12 head commit", value: head, code: true }]
const reviewIntent = intentV3({
  action: "review.approve",
  targets: reviewTargets,
  method: "POST",
  url: "https://api.github.com/repos/octo/hello/pulls/12/reviews",
  sentUrl: "https://api.github.com/repos/octo/hello/pulls/12/reviews",
  facts: reviewFacts,
  agentText: [{ key: "pr:octo/hello#12:title", label: "PR #12 title", text: "Fix the release workflow" }],
})
const reviewCap = grantCapFor(policy0, "review.approve")
if (reviewCap === "none") throw new Error("review.approve has no grant cap")
const reviewOffer = grantOffer(policy0, reviewIntent)
if (reviewOffer === null) throw new Error("review.approve offers no grant")
const reviewChoices = reviewOffer.choices
const reviewView = githubPresenter.approval(reviewIntent)

// A push to a contributor fork's branch, outside the listed owners: its branch or any branch but the fork's
// default, never a force push (C214).
const pushIntent = intentV3({
  action: "git.push",
  targets: { repo: "ada/hello", branch: "fix-typo", defaultBranch: "main", sha, forced: false, sensitive: false },
  method: "POST",
  url: "https://github.com/ada/hello.git/git-receive-pack",
  sentUrl: "https://github.com/ada/hello.git/git-receive-pack",
  facts: [],
  agentText: [],
})
const pushCap = grantCapFor(policy0, "git.push")
if (pushCap === "none") throw new Error("git.push has no grant cap")
const pushOffer = grantOffer(policy0, pushIntent)
if (pushOffer === null) throw new Error("git.push offers no grant")

// Policy versions.
const policyN = (n: number): Policy => ({ ...policy0, owners: n > 3 ? ["octo", "acme"] : ["octo"] })
const loosened: Policy = { ...policyN(4), rules: [...policyN(4).rules, { action: "review.approve", repo: "octo/hello", mode: "allow" }] }

const policyChange = (base: number | null, policy: Policy, nonce: string, proposal?: { readonly id: string; readonly edits: ReadonlyArray<number> }) => {
  const change: PolicyChange =
    proposal === undefined
      ? { kind: "policy.version", base, policy, proposal: null, nonce }
      : { kind: "policy.version", base, policy, proposal: proposal.id, edits: proposal.edits, nonce }
  return Effect.runSync(canonicalChange(change))
}

const fakeAssertion = {
  id: "Ab3x9QvKc2LmN0pR7sT1uW",
  rawId: "Ab3x9QvKc2LmN0pR7sT1uW",
  response: {
    clientDataJSON: Base64Url.encode(new TextEncoder().encode('{"type":"webauthn.get","challenge":"shape-only","origin":"https://vault.example"}')),
    authenticatorData: Base64Url.encode(new Uint8Array(37)),
    signature: Base64Url.encode(new Uint8Array(70)),
  },
  clientExtensionResults: {},
  type: "public-key",
}

const policyModel = (input: {
  readonly base: number | null
  readonly inForce: Policy
  readonly next: Policy
  readonly nonce: string
  readonly baseAssertion: Json
  readonly proposal?: { readonly id: string; readonly edits: ReadonlyArray<number> }
}) => {
  const change = policyChange(input.base, input.next, input.nonce, input.proposal)
  const baseChange =
    input.base === null ? null : policyChange(input.base === 1 ? null : input.base - 1, input.inForce, nonceOf(16, 90 + input.base))
  return {
    v: 1,
    gate: "github",
    ceremony: "policy.version",
    signed: { change, nonce: input.nonce },
    view: policyVersionView(input.proposal !== undefined),
    context:
      input.base !== null && input.baseAssertion === null
        ? [{ label: "Re-sign", text: `Version ${input.base} was signed before the vault page held your passkeys. Read the whole policy and sign it again.`, tone: "warning" }]
        : [],
    summary: policySummary(githubGate, { version: input.base, policy: input.inForce }, input.next, input.proposal !== undefined),
    base: input.base === null || baseChange === null ? null : { version: input.base, change: baseChange, assertion: input.baseAssertion },
  }
}

// A lift.
const unfreezeNonce = nonceOf(16, 8)
const unfreezeChange = Effect.runSync(
  canonicalChange({ kind: "branch.unfreeze", prRepo: "octo/hello", pr: 12, repo: "octo/hello", branch: "fix/release", frozenAt: at(11, 42), nonce: unfreezeNonce }),
)

// Sign-in: the UI origin the session will be set on, from the gate's SCRO_GATE_ORIGIN.
const signinNonce = nonceOf(16, 12)
const signinChange = Effect.runSync(canonicalChange({ kind: "ui.session", nonce: signinNonce, origin: "https://scro.example" }))

const routeApproval = async (method: string, requestId: string, nonce: string, ruled?: { readonly path: string; readonly askRule: string }) => {
  const body = new TextEncoder().encode(ruled === undefined ? "opaque fixture body" : "")
  const call = Schema.decodeUnknownSync(AuthorizeRequest)({
    request_id: requestId,
    gate: "route",
    agent_id: "laptop-claude",
    agent_addr: "192.0.2.10",
    credential_ids: ["example-key"],
    credential_stamps: { "example-key": "aa".repeat(16) },
    method,
    url: `https://api.example.test${ruled?.path ?? "/v1/widgets/fixture?mode=preview"}`,
    headers: ruled === undefined ? { "content-type": "text/plain" } : {},
    body_b64: Base64Url.encode(body),
    body_truncated: false,
    body_sha256: createHash("sha256").update(body).digest("hex"),
    signing: null,
    ...(ruled === undefined ? {} : { ask_rule: ruled.askRule }),
  })
  const classified = await Effect.runPromise(classifyRoute(call))
  const decision = evaluateWith(routePolicyRules, routeDefaultPolicy, { agentId: call.agent_id, actions: classified.actions })
  const gathered = await Effect.runPromise(gatherRouteIntent(call, decision).pipe(Effect.provideService(RouteResolver, unavailableRouteResolver)))
  const intent = buildRouteIntent({ call, url: classified.url, decision, gathered, credential: { id: "example-key" }, bodyHmac: bodyHmacOf(call.body_sha256) })
  return {
    v: 1,
    gate: "route",
    ceremony: "approval",
    request_id: requestId,
    signed: { change: canonical(intent), nonce },
    view: routePresenter.approval(intent),
    context: routeApprovalContext(intent),
    grant: routeGrantOffer(routeDefaultPolicy, intent),
  }
}

const routeGrantModel = await routeApproval("DELETE", `req_${"G".repeat(22)}`, nonceOf(32, 28), { path: "/v2/instances/i-1", askRule: "DELETE api.example.test/v2/instances/*" })

// AWS approvals: the AWS gate module's intent over a request botocore sends, under the
// default policy with the credential map naming the credential's account.
const awsVectorAccount = "111122223333"
const awsPolicy: AwsPolicy = { ...awsDefaultPolicy, credentials: [{ credential: "aws-main", account: awsVectorAccount }] }

const awsIntentFor = async (input: {
  readonly requestId: string
  readonly method: string
  readonly url: string
  readonly headers: Readonly<Record<string, string>>
  readonly body: string
  readonly signing: { readonly service: string; readonly region: string; readonly service_model: string }
}): Promise<AwsIntent> => {
  const bytes = new TextEncoder().encode(input.body)
  const call = Schema.decodeUnknownSync(AuthorizeRequest)({
    request_id: input.requestId,
    gate: "aws",
    agent_id: "laptop-claude",
    agent_addr: "192.0.2.10",
    credential_ids: ["aws-main"],
    credential_stamps: { "aws-main": "5a".repeat(16) },
    method: input.method,
    url: input.url,
    headers: { "user-agent": "Botocore/1.43.123 ua/2.1 os/linux", ...input.headers },
    body_b64: Base64Url.encode(bytes),
    body_truncated: false,
    body_sha256: createHash("sha256").update(bytes).digest("hex"),
    signing: input.signing,
  })
  const credentialAccount = callAccount(awsPolicy, call.credential_ids)
  const classified = Result.getOrThrow(classifyAwsCall(call, credentialAccount === undefined ? {} : { credentialAccount }))
  const decision = evaluateAws(awsPolicy, { agentId: call.agent_id, actions: awsCallActions(classified, credentialAccount, callCredentialKey(awsPolicy, call)) })
  if (decision.mode !== "ask") throw new Error(`${input.url}: ${decision.mode}, not ask`)
  const gathered = await Effect.runPromise(gatherAwsIntent(call, decision, awsPolicy))
  const choice = awsCredentialChoice(awsPolicy, call.credential_ids, call.credential_stamps)
  if (choice._tag === "Refused") throw new Error(choice.message)
  return buildAwsIntent({ call, url: classified.url, decision, gathered, credential: choice.credential, bodyHmac: bodyHmacOf(call.body_sha256) })
}

const awsApproval = async (input: Parameters<typeof awsIntentFor>[0], nonce: string) => {
  const intent = await awsIntentFor(input)
  const offer = awsGrantOffer(awsPolicy, intent)
  return {
    v: 1,
    gate: "aws",
    ceremony: "approval",
    request_id: input.requestId,
    signed: { change: canonical(intent), nonce },
    view: awsPresenter.approval(intent),
    context: awsApprovalContext(awsPolicy, intent, offer),
    grant: offer,
  }
}

const s3 = { service: "s3", region: "us-east-1", service_model: "s3" } as const
const otherAccountPolicy = JSON.stringify({
  Version: "2012-10-17",
  Statement: [{ Effect: "Allow", Principal: { AWS: "arn:aws:iam::210987654321:root" }, Action: "s3:GetObject", Resource: "arn:aws:s3:::team-reports/*" }],
})
// A bucket policy that shares the bucket with another account: the document and its findings.
const awsPolicyModel = await awsApproval(
  {
    requestId: "req_P0licyDoc2mT5vX0bN7cKA",
    method: "PUT",
    url: "https://team-reports.s3.amazonaws.com/?policy",
    headers: { "x-amz-checksum-crc32": "EprbxQ==", "x-amz-sdk-checksum-algorithm": "CRC32" },
    body: otherAccountPolicy,
    signing: s3,
  },
  nonceOf(32, 21),
)
// A put under a prefix with the bucket's expected owner: the offer's exact and keyPrefix choices.
const awsPutModel = await awsApproval(
  {
    requestId: "req_KeyPrefix8sQ0eR5tY2uIA",
    method: "PUT",
    url: "https://team-reports.s3.amazonaws.com/reports/2026/q3.csv",
    headers: { "content-type": "text/csv", "x-amz-expected-bucket-owner": awsVectorAccount, "if-none-match": "*" },
    body: "region,total\neu,41\n",
    signing: s3,
  },
  nonceOf(32, 22),
)
const awsMediaModel = await awsApproval(
  {
    requestId: "req_MediaDoc94sQ0eR5tY2uIA",
    method: "PUT",
    url: "https://team-reports.s3.amazonaws.com/reports/fixture.txt",
    headers: { "content-type": "text/plain", "x-amz-expected-bucket-owner": awsVectorAccount, "x-amz-meta-__proto__": "fixture marker", "x-amz-meta-format": "text" },
    body: "inert upload bytes\n",
    signing: s3,
  },
  nonceOf(32, 25),
)
// A delete that bypasses governance retention: a danger finding, and no grant.
const awsBypassModel = await awsApproval(
  {
    requestId: "req_Bypass3nP8sQ0eR5tY2uAg",
    method: "DELETE",
    url: "https://team-reports.s3.amazonaws.com/reports/2026/q2.csv",
    headers: { "x-amz-bypass-governance-retention": "true", "x-amz-expected-bucket-owner": awsVectorAccount },
    body: "",
    signing: s3,
  },
  nonceOf(32, 23),
)
// A secret write: the secret member by its byte length only, and the retry digest without the idempotency token.
const awsSecretModel = await awsApproval(
  {
    requestId: "req_SecretW2uI7oA9gLw3nPAg",
    method: "POST",
    url: "https://secretsmanager.us-east-1.amazonaws.com/",
    headers: { "content-type": "application/x-amz-json-1.1", "x-amz-target": "secretsmanager.PutSecretValue" },
    body: '{"SecretId": "prod/db", "SecretString": "not-in-the-intent", "ClientRequestToken": "f9adeaf4-d07a-4782-81d9-0b12701e068e"}',
    signing: { service: "secretsmanager", region: "us-east-1", service_model: "secretsmanager" },
  },
  nonceOf(32, 24),
)
if (JSON.stringify(awsSecretModel).includes("not-in-the-intent")) throw new Error("a secret member's value reached the AWS model")

// ---------------------------------------------------------------- cases

const approvalNonce = nonceOf(32, 1)
const grantNonce = nonceOf(32, 2)
const mergeModel = {
  v: 1,
  gate: "github",
  ceremony: "approval",
  request_id: "req_q8Zr2mT5vX0bN7cK1dF4gA",
  signed: { change: canonical(mergeIntent), nonce: approvalNonce },
  view: mergeView,
  context: [{ label: "First time", text: "laptop-claude has not merged in octo/hello before.", tone: "warning" }],
  grant: mergeOffer,
}
const sensitiveMergeModel = {
  ...mergeModel,
  signed: { ...mergeModel.signed, change: canonical(sensitiveMergeIntent) },
  view: githubPresenter.approval(sensitiveMergeIntent),
  context: [...mergeModel.context, ...approvalContext(policy0, sensitiveMergeIntent, null)],
  grant: null,
}
// The person chose the any-PR grant for 4 h on the approval page; the page preselects it.
const mergeChosenModel = { ...mergeModel, grant: { ...mergeOffer, chosen: { width: "anyPr", minutes: 240 } } }
/** The merge's offer under a policy that sets `grantDurations`. */
const mergeDurationsModel = { ...mergeModel, grant: { ...mergeOffer, durations: [30, 120, 600], chosen: { width: "anyPr", minutes: 120 } } }
const mixedTextIntent = {
  ...mergeIntent,
  agentText: [
    ...mergeIntent.agentText,
    { key: "issue:octo/hello#19:title", label: "Issue #19 title", text: "Fetched fixture title" },
    { key: "deployment:2:description", label: "Mutation 2: Deployment description", text: "Supplied fixture description" },
  ],
}
const mixedTextModel = { ...mergeModel, signed: { ...mergeModel.signed, change: canonical(mixedTextIntent) }, view: githubPresenter.approval(mixedTextIntent) }
const reviewModel = {
  v: 1,
  gate: "github",
  ceremony: "approval",
  request_id: "req_Lw3nP8sQ0eR5tY2uI7oA9g",
  signed: { change: canonical(reviewIntent), nonce: grantNonce },
  view: reviewView,
  context: [],
  grant: reviewOffer,
}
const pushModel = {
  v: 1,
  gate: "github",
  ceremony: "approval",
  request_id: "req_Hn4kT7wQ2zX9cV5bM1sD8f",
  signed: { change: canonical(pushIntent), nonce: nonceOf(32, 3) },
  view: githubPresenter.approval(pushIntent),
  context: [],
  grant: pushOffer,
}
const unfreezeModel = {
  v: 1,
  gate: "github",
  ceremony: "branch.unfreeze",
  signed: { change: unfreezeChange, nonce: unfreezeNonce },
  view: githubPresenter.changes["branch.unfreeze"] ?? [],
  context: [
    { label: "Head commit", text: sha, tone: "info" },
    { label: "Cause", text: "Auto-merge is on: GitHub may merge the PR after a push.", tone: "danger" },
  ],
}

const signinModel = {
  v: 1,
  gate: null,
  ceremony: "ui.session",
  signed: { change: signinChange, nonce: signinNonce },
  view: signInView,
  context: [{ label: "Session", text: "The session reads and narrows access. Every approval still takes its own tap.", tone: "info" }],
}

const noticeRecoverNonce = nonceOf(16, 15)
const noticeRecoverChange = canonical({
  kind: "notice.recover",
  nonce: noticeRecoverNonce,
  recovery_id: nonceOf(16, 16),
  namespace: nonceOf(32, 17),
  registration_id: "reg_synthetic_00000001",
  pairing_id: nonceOf(16, 18),
  recipient_fingerprint: nonceOf(32, 19),
  registration_revision: "1",
  launch_generation: nonceOf(16, 20),
  pinned_key_id: nonceOf(32, 21),
  retained_epoch_floor: "1",
  expected_gate_epoch: "1",
  successor: {
    epoch: "2",
    key_id: "ZqSS5Aio57xVPF0mmJLQhaSUBcEI46PjUjXTuw4gv6w",
    public_key: "BAd6QdRgb_oUZHk8fl_cfZjLnTkQIC3NBr6k8kDTVm2mtAi7rlAmWA0C1-XHBQDIMcmV98oLDEKDfQu-lgKp_JmFILQchRFapfdoTA7cER6swkq9a-S10pi2XyhgCi8d8Q",
  },
})
const noticeRecoverModel = {
  v: 1,
  gate: null,
  ceremony: "notice.recover",
  signed: { change: noticeRecoverChange, nonce: noticeRecoverNonce },
  view: [
    {
      title: "Replace signing key for entire gate namespace",
      items: [
        { ref: "/pinned_key_id", label: "Previous key ID", style: "code" },
        { ref: "/successor/key_id", label: "New key ID", style: "code" },
        { ref: "/successor/epoch", label: "New epoch", style: "plain" },
        { ref: "/recipient_fingerprint", label: "Recipient fingerprint", style: "code" },
      ],
    },
  ],
  context: [
    {
      label: "Gate-wide impact",
      text: "Confirming replaces the signing key for the entire gate namespace, affecting every signed notice registration at this gate.",
      tone: "warning",
    },
  ],
}

const auditExportNonce = nonceOf(16, 22)
const auditExportChange = canonical({
  kind: "audit.export",
  version: 1,
  exportId: `exp_${nonceOf(16, 23)}`,
  requestingAgentId: "laptop-claude",
  requestingInstanceId: null,
  agents: ["laptop-claude"],
  gates: "all",
  kinds: ["approvals", "decisions", "grants"],
  since: null,
  until: 1_793_533_320_000,
  includeDenyReasons: false,
  snapshotAuditId: 42,
  nonce: auditExportNonce,
})
const auditExportModel = {
  v: 1,
  gate: null,
  ceremony: "audit.export",
  signed: { change: auditExportChange, nonce: auditExportNonce },
  view: [
    {
      title: "Audit export scope",
      items: [
        { ref: "/exportId", label: "Export ID", style: "code" },
        { ref: "/requestingAgentId", label: "Requesting machine", style: "code" },
        { ref: "/agents", label: "Machines included", style: "document" },
        { ref: "/gates", label: "Gates included", style: "document" },
        { ref: "/kinds", label: "Record kinds", style: "document" },
        { ref: "/until", label: "Through", style: "time" },
        { ref: "/includeDenyReasons", label: "Include deny notes", style: "plain" },
        { ref: "/snapshotAuditId", label: "Snapshot upper bound (audit id)", style: "plain" },
      ],
    },
  ],
  context: [
    {
      label: "One-off collection",
      text: "Collectible once within 15 minutes of approval; permanently excludes session, push, recovery, and passkey logs.",
      tone: "info",
    },
  ],
}

const bundleProposalId = `bdp_${"B".repeat(22)}`
const bundleActivationId = `bda_${"A".repeat(22)}`
const bundleTemplateV1Nonce = nonceOf(16, 41)
const bundleTemplateV1Members = [
  {
    memberKey: "m0",
    gate: "github",
    action: "review.approve",
    scope: { action: "review.approve", repo: "octo/hello", targets: { repo: "octo/hello", forced: false, sensitive: false } },
    defaultLimit: { minutes: 60, uses: 10 },
    maxLimit: { minutes: 120, uses: 20 },
    highImpact: false,
  },
  {
    memberKey: "m1",
    gate: "github",
    action: "pr.merge",
    scope: { action: "pr.merge", repo: "octo/hello", targets: { base: "main", fork: false, sensitive: false } },
    defaultLimit: { minutes: 60, uses: 5 },
    maxLimit: { minutes: 120, uses: 10 },
    highImpact: true,
    loophole: { risk: "Allows merging PRs targeting main.", narrower: "Approve each merge once instead." },
  },
] as const
const bundleTemplateV1Change = canonical({
  kind: "bundle.template",
  name: "release-prep",
  version: 1,
  baseVersion: null,
  proposalId: bundleProposalId,
  description: "Review and merge release PRs",
  allowedAgents: ["laptop-claude"],
  members: bundleTemplateV1Members,
  highImpact: true,
  nonce: bundleTemplateV1Nonce,
})
const bundleTemplateV1Digest = createHash("sha256").update(bundleTemplateV1Change).digest("hex")
const bundleTemplateV1Model: Model = {
  v: 1,
  gate: null,
  ceremony: "bundle.template",
  signed: { change: bundleTemplateV1Change, nonce: bundleTemplateV1Nonce },
  view: bundleTemplateView({ members: bundleTemplateV1Members }),
  context: [
    { label: "New template", text: "Signs 2 member action(s) for laptop-claude.", tone: "info" },
    { label: "High impact", text: "Contains high-impact actions. Confirm before signing.", tone: "danger" },
  ],
  summary: { loosens: true, high_impact: true, added_count: 2, removed_count: 0, changed_count: 0 },
  base: null,
}

const bundleTemplateV2Nonce = nonceOf(16, 42)
const bundleTemplateV2Members = [
  bundleTemplateV1Members[0],
  {
    ...bundleTemplateV1Members[1],
    maxLimit: { minutes: 180, uses: 15 },
  },
] as const
const bundleTemplateV2Change = canonical({
  kind: "bundle.template",
  name: "release-prep",
  version: 2,
  baseVersion: 1,
  proposalId: `bdp_${"C".repeat(22)}`,
  description: "Review and merge release PRs",
  allowedAgents: ["laptop-claude"],
  members: bundleTemplateV2Members,
  highImpact: true,
  nonce: bundleTemplateV2Nonce,
})
const bundleTemplateV2Model: Model = {
  v: 1,
  gate: null,
  ceremony: "bundle.template",
  signed: { change: bundleTemplateV2Change, nonce: bundleTemplateV2Nonce },
  view: bundleTemplateView({ members: bundleTemplateV2Members }),
  context: [
    { label: "Updates template", text: "v1 → v2: 0 added, 0 removed, 1 changed.", tone: "warning" },
    { label: "High impact", text: "Contains high-impact actions. Confirm before signing.", tone: "danger" },
  ],
  summary: { loosens: true, high_impact: true, added_count: 0, removed_count: 0, changed_count: 1 },
  base: { version: 1, change: bundleTemplateV1Change, assertion: fakeAssertion },
}

const bundleActivateNonce = nonceOf(16, 43)
const bundleActivateMembers = [
  {
    memberKey: "m0",
    gate: "github",
    action: "review.approve",
    disposition: "already_allowed" as const,
    scope: null,
    limit: { minutes: 60, uses: 10 },
    highImpact: false,
  },
  {
    memberKey: "m1",
    gate: "github",
    action: "pr.merge",
    disposition: "mint" as const,
    scope: {
      action: "pr.merge",
      agentId: "laptop-claude",
      groupId: "fw:AAECAwQFBgc:g_sess01",
      limit: { minutes: 60, uses: 5 },
      repo: "octo/hello",
      targets: { base: "main", fork: false, sensitive: false },
    },
    limit: { minutes: 60, uses: 5 },
    highImpact: true,
    loophole: { risk: "Allows merging PRs targeting main.", narrower: "Approve each merge once instead." },
  },
] as const
const bundleActivateChange = canonical({
  kind: "bundle.activate",
  version: 1,
  activationId: bundleActivationId,
  templateName: "release-prep",
  templateVersion: 1,
  templateDigest: bundleTemplateV1Digest,
  agentId: "laptop-claude",
  groupId: "fw:AAECAwQFBgc:g_sess01",
  description: "Review and merge release PRs",
  members: bundleActivateMembers,
  highImpact: true,
  nonce: bundleActivateNonce,
})
const bundleActivateModel: Model = {
  v: 1,
  gate: null,
  ceremony: "bundle.activate",
  signed: { change: bundleActivateChange, nonce: bundleActivateNonce },
  view: bundleActivateView({ groupId: "fw:AAECAwQFBgc:g_sess01", members: bundleActivateMembers }),
  context: [],
  high_impact: true,
}

const bundleRemoveNonce = nonceOf(16, 46)
const bundleRemoveChange = {
  kind: "bundle.remove",
  version: 1,
  removalId: `bdr_${"C".repeat(22)}`,
  templateName: "release-prep",
  templateVersion: 1,
  templateDigest: bundleTemplateV1Digest,
  agentId: "laptop-claude",
  reason: "The release is out and nothing uses this bundle any more",
}
const bundleRemoveModel: Model = {
  v: 1,
  gate: null,
  ceremony: "bundle.remove",
  signed: { change: canonical({ ...bundleRemoveChange, nonce: bundleRemoveNonce }), nonce: bundleRemoveNonce },
  view: bundleRemoveView(),
  context: [
    { label: "Ends now", text: "1 active bundle, with every grant left in it.", tone: "danger" },
    { label: "Machines that lose it", text: "ci-runner, laptop-claude", tone: "warning" },
    { label: "Template", text: "2 member actions", tone: "info" },
  ],
}

const proposalId = "Qm9yZ2V0LW1lLW5vdC1wcm9w"
const policyFirst = policyModel({ base: null, inForce: policy0, next: policy0, nonce: nonceOf(16, 3), baseAssertion: null })
const policyResign = policyModel({ base: 3, inForce: policyN(3), next: policyN(3), nonce: nonceOf(16, 4), baseAssertion: null })
const policyNormal = policyModel({ base: 4, inForce: policyN(4), next: loosened, nonce: nonceOf(16, 5), baseAssertion: fakeAssertion })
// "Stop asking for pushes outside your owners" from a push to a fork's branch (approval-options §6.4, C192): the
// version lists the waiting push it lets through before the tap (§6.7, C191).
const outsideOwners: Policy = {
  ...policyN(4),
  rules: [...policyN(4).rules, { action: "git.push", repo: "*", when: { ownerListed: false, forced: false }, mode: "allow" }],
}
const policyStopAsking = {
  ...policyModel({ base: 4, inForce: policyN(4), next: outsideOwners, nonce: nonceOf(16, 7), baseAssertion: fakeAssertion }),
  context: [{ label: "Also lets through, waiting now", text: "laptop-claude, git.push ada/hello branch fix-typo", tone: "warning" }],
}
// An agent's proposal of a credential's first account (C-aws-initial-map-proposal): the evidence is signed with the
// policy, and each change of reach is a danger line.
const awsMapped = (credentials: ReadonlyArray<{ readonly credential: string; readonly account: string }>): AwsPolicy => ({ ...awsDefaultPolicy, credentials })
const awsMapFrom = awsMapped([{ credential: "aws-main", account: "123456789012" }])
const awsMapTo = awsMapped([...(awsMapFrom.credentials ?? []), { credential: "aws-ops", account: "210987654321" }])
const awsMapReach = Result.getOrThrow(awsMappingReach(awsMapFrom, "210987654321", ["ci", "laptop-claude"]))
const awsMapNonce = nonceOf(16, 9)
const policyAwsFirstAccount = {
  v: 1,
  gate: "aws",
  ceremony: "policy.version",
  signed: {
    change: Effect.runSync(
      canonicalChange({
        gate: "aws",
        kind: "policy.version",
        base: 1,
        policy: awsMapTo,
        proposal: proposalId,
        edits: [0],
        evidence: { credential: "aws-ops", stamp: "6b".repeat(16), account: "210987654321", region: "eu-west-1", agents: ["ci", "laptop-claude"], reach: awsMapReach },
        nonce: awsMapNonce,
      }),
    ),
    nonce: awsMapNonce,
  },
  view: policyVersionView(true, true, true),
  context: awsReachLines(awsMapReach).map((text) => ({ label: "What this changes", text, tone: "danger" })),
  summary: policySummary(awsGate, { version: 1, policy: awsMapFrom }, awsMapTo, true),
  base: {
    version: 1,
    change: Effect.runSync(canonicalChange({ gate: "aws", kind: "policy.version", base: null, policy: awsMapFrom, proposal: null, nonce: nonceOf(16, 91) })),
    assertion: fakeAssertion,
  },
}
const policyProposal = policyModel({
  base: 5,
  inForce: loosened,
  next: { ...loosened, gateLabels: [...loosened.gateLabels, "ship-it"] },
  nonce: nonceOf(16, 6),
  baseAssertion: fakeAssertion,
  proposal: { id: proposalId, edits: [0, 2] },
})

const hero = mergeView[0] ?? { title: "Hero", items: [] }

// A view that names only the hero: every other leaf must show under "Also signed".
const sparseModel = { ...mergeModel, view: [hero], context: [] }
// Labels and context are text: markup in them is shown as text, not refused.
const markupModel = {
  ...unfreezeModel,
  view: [{ title: "Lift <b>now</b>", items: [{ ref: "/branch", label: "<img src=x onerror=alert(1)>", style: "code" }] }],
  context: [{ label: "<script>", text: "</script><p>not markup</p>", tone: "info" }],
}

type Model = Record<string, unknown>
type GrantChoice = {
  readonly width: string
  readonly limit: { readonly minutes: number; readonly uses: number }
  readonly audience?: "group" | "machine"
}

const digestOf = async (model: Model, grant: string | null): Promise<string> => {
  const m = toJson(model)
  if (!isObject(m)) throw new Error("model")
  const signed = m.signed
  if (signed === undefined || !isObject(signed) || typeof signed.change !== "string" || typeof signed.nonce !== "string") throw new Error("signed")
  if (m.ceremony !== "approval") return sha256Base64Url(signed.change)
  const intent = Result.getOrThrow(parseCanonicalJson(signed.change))
  const grantScope = grant === null ? null : Result.getOrThrow(parseCanonicalJson(grant))
  const nonce = Result.getOrThrow(Base64Url.decode(signed.nonce))
  return Base64Url.encode(await Effect.runPromise(challengeDigest({ intent, grantScope, nonce })))
}

const valid = async (name: string, note: string, model: Model, choice: GrantChoice | null = null) => {
  const json = toJson(model)
  const { change, sections } = validate(json)
  let grant: string | null = null
  const rows = [...rowsOf(change, "change", sections)]
  if (choice !== null) {
    const offer = isObject(json) ? json.grant : undefined
    const choices = offer !== undefined && offer !== null && isObject(offer) ? offer.choices : undefined
    const picked = choices !== undefined && isArray(choices) ? choices.find((c) => isObject(c) && c.width === choice.width) : undefined
    if (picked === undefined || !isObject(picked) || typeof picked.scope !== "string" || typeof picked.label !== "string") throw new Error("choice")
    const scope = toJson(Result.getOrThrow(parseCanonicalJson(picked.scope)))
    if (!isObject(scope)) throw new Error("scope")
    const rawGroup = offer !== undefined && offer !== null && isObject(offer) ? offer.group : undefined
    const groupObj = rawGroup !== undefined && isObject(rawGroup) ? rawGroup : undefined
    const groupId = choice.audience === "group" && groupObj !== undefined && typeof groupObj.id === "string" ? groupObj.id : undefined
    const built = { ...scope, ...(groupId === undefined ? {} : { groupId }), limit: choice.limit }
    grant = canonical(built)
    const view = picked.view
    if (view === undefined || !isArray(view)) throw new Error("view")
    const list = view.flatMap((i): ReadonlyArray<ItemShape> =>
      isObject(i) && typeof i.ref === "string" && typeof i.label === "string" && typeof i.style === "string" ? [{ ref: i.ref, label: i.label, style: i.style }] : [],
    )
    rows.push(...rowsOf(toJson(built), "grant", [{ title: picked.label, items: list }]))
  }
  return { name, note, verdict: "valid", model, grant_choice: choice, grant, challenge: await digestOf(model, grant), rows }
}

const invalid = (name: string, reason: string, note: string, model: Model, checked: Json = toJson(model)) => {
  try {
    validate(checked)
  } catch (error) {
    if (error instanceof Invalid && error.reason === reason) return { name, note, verdict: "invalid", reason, model }
    throw new Error(`${name}: expected ${reason}, got ${error instanceof Invalid ? `${error.reason}: ${error.message}` : String(error)}`)
  }
  throw new Error(`${name}: expected ${reason}, but the model is valid`)
}

const withView = (model: Model, view: unknown): Model => ({ ...model, view })
const withSigned = (model: Model, change: string, nonce: string): Model => ({ ...model, signed: { change, nonce } })

/** `policy-normal` under `gate`, its change and base change with the given `/gate` members; `undefined` leaves one out. */
const policyNormalUnder = (gate: string, changeGate: string | undefined, baseGate: string | undefined): Model => {
  const named = (text: string, g: string | undefined): string => {
    const doc = toJson(Result.getOrThrow(parseCanonicalJson(text)))
    if (!isObject(doc)) throw new Error("a policy change is not an object")
    const { gate: _, ...rest } = doc
    return canonical(g === undefined ? rest : { ...rest, gate: g })
  }
  if (policyNormal.base === null) throw new Error("policy-normal has no base")
  return {
    ...policyNormal,
    gate,
    signed: { ...policyNormal.signed, change: named(policyNormal.signed.change, changeGate) },
    base: { ...policyNormal.base, change: named(policyNormal.base.change, baseGate) },
  }
}

// A model whose every field is in bounds but whose whole is over 256 KiB, stored
// small: the suites append `copies` deep copies of `element` to the array at
// `at` (an RFC 6901 pointer into the model), in list order, before validating.
type Pad = { readonly at: string; readonly copies: number; readonly element: Json }
const oversizePad: ReadonlyArray<Pad> = [
  { at: "/view/0/items", copies: 1018, element: { ref: "/branch", label: "Padding label ".repeat(15).slice(0, 200), style: "code" } },
  { at: "/context", copies: 30, element: { label: "Padding label ".repeat(15).slice(0, 200), text: "Padding text ".repeat(40).slice(0, 500), tone: "info" } },
]
const expand = (model: Model, pads: ReadonlyArray<Pad>): Json => {
  const out = toJson(JSON.parse(JSON.stringify(model)))
  for (const pad of pads) {
    const node = resolve(out, pad.at)
    if (node === undefined || !Array.isArray(node)) throw new Error(`pad ${pad.at} names no array`)
    const list: Array<Json> = node
    for (let i = 0; i < pad.copies; i++) list.push(toJson(JSON.parse(JSON.stringify(pad.element))))
  }
  return out
}
const oversize = (name: string, note: string, model: Model, pad: ReadonlyArray<Pad>) => {
  const expanded = expand(model, pad)
  validate(expanded, { skipSize: true })
  const result = invalid(name, "size", note, model, expanded)
  return { ...result, pad, expanded_bytes: utf8Length(JSON.stringify(expanded)) }
}

const sessionInstanceId = "fw:AAECAwQFBgc:g_sess01/m_worker1"
if (!("bodyHmac" in mergeIntent.request)) throw new Error("mergeIntent.request lacks bodyHmac")
const sessionMergeIntent = buildIntent({
  agentId: "laptop-claude",
  instanceId: sessionInstanceId,
  request: mergeIntent.request,
  decision: evaluate(policy0, { agentId: "laptop-claude", actions: mergeIntent.actions.map(({ mode: _m, ...a }) => ({ ...a, unresolved: [] })) }),
  facts: mergeIntent.facts,
  agentText: mergeIntent.agentText,
  credential: mergeIntent.credential,
})
const sessionMergeOffer = grantOffer(policy0, sessionMergeIntent)
if (sessionMergeOffer === null) throw new Error("sessionMergeOffer")
const sessionMergeModel = {
  ...mergeModel,
  signed: { change: canonical(sessionMergeIntent), nonce: approvalNonce },
  grant: { ...sessionMergeOffer, chosen: { width: "anyPr", minutes: 240, audience: "group" as const } },
}

// Workflow rerun on an open PR: `anyWorkflow` caps at 24 h / 20 uses while `exact`, `anyRef`, `wholeRepo` cap at 1 h / 20 uses.
const rerunPrIntent = intentV3({
  action: "workflow.rerun",
  targets: { repo: "octo/hello", runId: 42, workflow: "ci.yml", event: "pull_request_target", ref: "feat/x", pr: 12, tagRun: false },
  method: "POST",
  url: "https://api.github.com/repos/octo/hello/actions/runs/42/rerun",
  sentUrl: "https://api.github.com/repos/octo/hello/actions/runs/42/rerun",
  facts: [],
  agentText: [],
})
const rerunPrOffer = grantOffer(policy0, rerunPrIntent)
if (rerunPrOffer === null) throw new Error("rerunPrOffer")
const rerunPrModel = {
  v: 1,
  gate: "github",
  ceremony: "approval",
  request_id: "req_r8Zr2mT5vX0bN7cK1dF4gA",
  signed: { change: canonical(rerunPrIntent), nonce: nonceOf(32, 31) },
  view: githubPresenter.approval(rerunPrIntent),
  context: [],
  grant: { ...rerunPrOffer, chosen: { width: "exact", minutes: 60, uses: 5 } },
}

const cases = [
  await valid("approval-once", "Approve once: a merge of a PR that changes a sensitive path offers no grant and says why, so the page signs null as the grant.", sensitiveMergeModel),
  await valid("approval-text-sources", "A review separates request-authored text from GitHub lookup text.", mixedTextModel),
  await valid("approval-grant-merge-any-pr", "The merge with the any-PR width the person chose on the approval page, preselected: 4 h at the cap's 100 uses. The scope keeps the base and names fork and sensitive as false, so a PR from a fork or one changing a sensitive path still asks.", mergeChosenModel, {
    width: "anyPr",
    limit: { minutes: 240, uses: 100 },
  }),
  await valid("approval-grant-group-scoped", "A forwarder group member's merge with group-scoped audience: the page injects groupId derived from the intent's instanceId into the signed grant scope.", sessionMergeModel, {
    width: "anyPr",
    limit: { minutes: 240, uses: 100 },
    audience: "group",
  }),
  await valid("approval-grant-machine-scoped-override", "The same forwarder group member's merge overridden to machine-wide audience: groupId is omitted from the signed grant scope.", sessionMergeModel, {
    width: "anyPr",
    limit: { minutes: 240, uses: 100 },
    audience: "machine",
  }),
  await valid("approval-grant", "Approve with a grant: the page picks the exact width for the one duration under the 1 h cap, at the cap's uses, adds the limit to the choice's scope and signs the result.", reviewModel, {
    width: "exact",
    limit: reviewCap,
  }),
  await valid("approval-grant-whole-repo", "The same model with the whole-repo width at the cap.", reviewModel, { width: "wholeRepo", limit: reviewCap }),
  await valid("approval-grant-push-any-branch", "A push to a contributor fork's branch with the Any branch width for 4 h at the cap's uses: a whole-repo scope whose targets hold only forced as false, so a force push still asks.", pushModel, {
    width: "wholeRepo",
    limit: { minutes: 240, uses: pushCap.uses },
  }),
  await valid("approval-grant-width-cap", "A PR workflow rerun whose offer holds per-width caps (1 h on exact, 24 h on anyWorkflow) and a chosen custom use limit (5 uses).", rerunPrModel, {
    width: "exact",
    limit: { minutes: 60, uses: 5 },
  }),
  await valid("approval-grant-policy-durations", "A merge under a policy that sets its own grant durations, for a page that sent grant_durations_v1: the page offers those under the cap, and the cap.", mergeDurationsModel, {
    width: "anyPr",
    limit: { minutes: 120, uses: 100 },
  }),
  await valid("approval-grant-declined", "A model that offers a grant; the person approves once, so the page signs null.", reviewModel),
  await valid("approval-sparse-view", "The view names only the hero; every other leaf of the intent shows under Also signed.", sparseModel),
  await valid("policy-first", "The first policy version: no base, so the page shows the whole policy open and requires the confirm.", policyFirst),
  await valid("policy-resign", "The one re-sign after migration: the policy in force again, over a base whose assertion is null because a gate passkey signed it.", policyResign),
  await valid("policy-normal", "A draft over a base the proxy process can verify; the summary loosens.", policyNormal),
  await valid("policy-stop-asking", "Stop asking for pushes outside the listed owners, drafted from a push to a fork's branch: the summary loosens pushes to other owners' repos but their default branch, and a context line names the waiting push the version lets through.", policyStopAsking),
  await valid("policy-proposal", "A proposal with edits 0 and 2 accepted.", policyProposal),
  await valid("policy-aws-first-account", "An agent's proposal of an AWS credential's first account: the evidence the gate gathered is signed, and each change of reach is a danger context line.", policyAwsFirstAccount),
  await valid("branch-unfreeze", "A frozen-branch lift; the freeze shows as a time and the head commit and cause are unsigned context.", unfreezeModel),
  await valid("signin", "A UI sign-in: the signed change names the UI origin the session is set on, which the page checks against its own.", signinModel),
  await valid("notice-recover", "Signed iOS notice signing-key recovery: replaces the gate namespace signing key (gate: null) with the proposed P-384 successor.", noticeRecoverModel),
  await valid("audit-export", "Passkey-approved one-off frozen-snapshot audit export (gate: null) with closed kinds allowlist and opt-in deny notes.", auditExportModel),
  await valid("bundle-template-v1", "New signed grant bundle template (gate: null) with high-impact member and loophole warning.", bundleTemplateV1Model),
  await valid("bundle-template-v2", "Updated grant bundle template (v1 → v2) over a verifiable base assertion.", bundleTemplateV2Model),
  await valid("bundle-activate", "Group-scoped grant bundle activation with one already_allowed member and one high-impact mint member.", bundleActivateModel),
  await valid("bundle-remove", "An agent's request to remove one bundle template version (gate: null), with what the removal ends.", bundleRemoveModel),
  await valid("markup-is-text", "Markup in labels, titles and context is valid and renders as literal text.", markupModel),
  await valid("aws-approval-policy-document", "An AWS bucket policy shared with another account: the policy as a document and its findings, signed; each finding also a danger context line. No grant.", awsPolicyModel),
  await valid("aws-approval-media", "An AWS upload shows its request metadata and the warning about the omitted body.", awsMediaModel),
  await valid("route-approval-post", "POST to a generic route with an opaque body.", await routeApproval("POST", `req_${"P".repeat(22)}`, nonceOf(32, 26))),
  await valid("route-approval-delete", "DELETE to the same generic route with an opaque body.", await routeApproval("DELETE", `req_${"D".repeat(22)}`, nonceOf(32, 27))),
  await valid("route-approval-grant-pattern", "DELETE held by an ask rule: the page picks the rulePattern width, whose label names the method, the host and the rule's path pattern, tone warning.", routeGrantModel, {
    width: "rulePattern",
    limit: { minutes: 30, uses: 5 },
  }),
  await valid("route-approval-grant-exact", "The same DELETE with the exact width.", routeGrantModel, { width: "exact", limit: { minutes: 30, uses: 5 } }),
  await valid("aws-approval-grant-key-prefix", "An AWS put under a key prefix: the page picks the keyPrefix width, whose label names the bucket, the prefix and the owner account, tone warning.", awsPutModel, {
    width: "keyPrefix",
    limit: { minutes: 30, uses: 5 },
  }),
  await valid("aws-approval-grant-exact", "The same AWS put with the exact width.", awsPutModel, { width: "exact", limit: { minutes: 30, uses: 5 } }),
  await valid("aws-approval-bypasses-governance", "An AWS delete that bypasses governance retention: the finding signed as a fact and shown as a danger line; no grant.", awsBypassModel),
  await valid("aws-approval-secret-member", "An AWS secret write: the secret member by its byte length only, no retry digest, and the user agent as agent text.", awsSecretModel),

  invalid("pointer-outside", "pointer", "A view item names a fact the intent does not have.", withView(mergeModel, [
    { ...hero, items: [...hero.items, { ref: "/facts/9/value", label: "Ghost fact", style: "code" }] },
  ])),
  invalid("pointer-interior", "pointer", "A plain item names an object, not a leaf.", withView(mergeModel, [{ ...hero, items: [{ ref: "/request", label: "Request", style: "plain" }] }])),
  invalid("pointer-bad-escape", "pointer", "A pointer with ~2, which RFC 6901 does not define.", withView(unfreezeModel, [{ title: "Lift", items: [{ ref: "/bra~2nch", label: "Branch", style: "code" }] }])),
  invalid("pointer-time-not-number", "pointer", "A time item names a string.", withView(unfreezeModel, [{ title: "Lift", items: [{ ref: "/branch", label: "Branch", style: "time" }] }])),
  invalid("label-over-bound", "bound", "An item label of 201 chars.", withView(unfreezeModel, [{ title: "Lift", items: [{ ref: "/branch", label: "a".repeat(201), style: "code" }] }])),
  invalid("title-over-bound", "bound", "A section title of 81 chars.", withView(unfreezeModel, [{ title: "t".repeat(81), items: [{ ref: "/branch", label: "Branch", style: "code" }] }])),
  invalid("context-over-bound", "bound", "33 context lines.", { ...unfreezeModel, context: Array.from({ length: 33 }, () => ({ label: "Note", text: "x", tone: "info" })) }),
  invalid("change-over-bound", "bound", "A branch.unfreeze change over 4 KiB.", (() => {
    const n = nonceOf(16, 9)
    return withSigned(unfreezeModel, Effect.runSync(canonicalChange({ kind: "branch.unfreeze", prRepo: "octo/hello", pr: 12, repo: "octo/hello", branch: "a".repeat(4096), frozenAt: at(11, 42), nonce: n })), n)
  })()),
  invalid("unknown-version", "version", "A render-model version this page does not know.", { ...unfreezeModel, v: 2 }),
  invalid("unknown-ceremony", "shape", "A ceremony outside the closed list.", { ...unfreezeModel, ceremony: "passkey.add" }),
  invalid("unknown-style", "shape", "A style outside the closed list.", withView(unfreezeModel, [{ title: "Lift", items: [{ ref: "/branch", label: "Branch", style: "html" }] }])),
  invalid("unknown-key", "shape", "A member the schema does not list.", { ...unfreezeModel, html: "<p>hi</p>" }),
  invalid("reserved-title", "reserved", "A section titled Also signed, which could pass gate text off as the page's coverage list.", withView(unfreezeModel, [{ title: "Also signed", items: [{ ref: "/branch", label: "Branch", style: "code" }] }])),
  invalid("not-canonical", "canonical", "The change with a space after a colon.", withSigned(unfreezeModel, unfreezeChange.replace('"kind":', '"kind": '), unfreezeNonce)),
  invalid("not-integer", "canonical", "A change holding 1.5, which is canonical JSON but not an integer.", (() => {
    const n = nonceOf(16, 10)
    return withSigned(unfreezeModel, Effect.runSync(canonicalChange({ kind: "branch.unfreeze", prRepo: "octo/hello", pr: 12, repo: "octo/hello", branch: "fix/release", frozenAt: 1.5, nonce: n })), n)
  })()),
  invalid("nonce-mismatch", "binding", "signed.nonce differs from the change's nonce.", withSigned(unfreezeModel, unfreezeChange, nonceOf(16, 11))),
  invalid("kind-mismatch", "binding", "A branch.unfreeze change in a ui.session model.", withSigned(signinModel, unfreezeChange, unfreezeNonce)),
  invalid("intent-v2", "binding", "An approval over a version 2 intent, which has no request.sentUrl.", withSigned(
    mergeModel,
    canonical(Schema.decodeUnknownSync(IntentV2)({ ...mergeIntent, version: 2, request: { method: mergeIntent.request.method, url: mergeIntent.request.url, bodySha256: bodySha, bodyTruncated: false } })),
    approvalNonce,
  )),
  invalid("policy-base-mismatch", "binding", "The change replaces version 4 but the model's base is version 3.", { ...policyNormal, base: policyResign.base }),
  invalid("policy-base-other-gate", "binding", "An AWS version whose base is GitHub's version 4, which names no gate: each gate numbers its versions from 1.", policyNormalUnder("aws", "aws", undefined)),
  invalid("policy-change-other-gate", "binding", "A change that names no gate, as GitHub's does, under the AWS gate.", policyNormalUnder("aws", undefined, "aws")),
  invalid("policy-github-names-gate", "binding", "A GitHub change that names a gate; GitHub's names none.", policyNormalUnder("github", "github", undefined)),
  invalid("grant-other-agent", "grant", "A grant choice whose scope names another agent.", {
    ...reviewModel,
    grant: { ...reviewModel.grant, choices: reviewChoices.map((c) => ({ ...c, scope: c.scope.replace('"agentId":"laptop-claude"', '"agentId":"other-agent"') })) },
  }),
  invalid("grant-with-limit", "grant", "A grant choice whose scope already carries a limit, which the page must pick.", {
    ...reviewModel,
    grant: { ...reviewModel.grant, choices: reviewChoices.map((c) => ({ ...c, scope: canonical({ ...Schema.decodeUnknownSync(Schema.Record(Schema.String, Schema.Unknown))(Result.getOrThrow(parseCanonicalJson(c.scope))), limit: reviewCap }) })) },
  }),
  invalid("grant-chosen-not-offered", "grant", "The chosen grant is not one of the offer's choices.", { ...mergeModel, grant: { ...mergeOffer, chosen: { width: "wholeRepo", minutes: 60 } } }),
  invalid("grant-chosen-over-cap", "grant", "The chosen minutes are over the offer's cap.", { ...mergeModel, grant: { ...mergeOffer, chosen: { width: "anyPr", minutes: 1441 } } }),
  invalid("grant-choice-cap-over-offer", "grant", "A grant choice carries a per-width cap wider than the offer's cap.", {
    ...rerunPrModel,
    grant: {
      ...rerunPrOffer,
      choices: rerunPrOffer.choices.map((c) => (c.width === "exact" ? { ...c, cap: { minutes: 1441, uses: 20 } } : c)),
      chosen: null,
    },
  }),
  invalid("grant-chosen-over-choice-cap", "grant", "The chosen minutes fit the offer's cap (24 h) but exceed the chosen width's per-width cap (1 h).", {
    ...rerunPrModel,
    grant: { ...rerunPrOffer, chosen: { width: "exact", minutes: 240 } },
  }),
  invalid("grant-chosen-uses-over-cap", "grant", "The chosen uses exceed the chosen width's cap.", {
    ...rerunPrModel,
    grant: { ...rerunPrOffer, chosen: { width: "exact", minutes: 60, uses: 21 } },
  }),
  invalid("grant-durations-empty", "bound", "An offer with an empty list of grant durations.", { ...mergeModel, grant: { ...mergeOffer, durations: [] } }),
  invalid("grant-durations-over-day", "bound", "An offered grant duration of over 24 h.", { ...mergeModel, grant: { ...mergeOffer, durations: [30, 1441] } }),
  invalid("grant-durations-unsorted", "grant", "The offered grant durations are not in ascending order.", { ...mergeModel, grant: { ...mergeOffer, durations: [120, 30] } }),
  invalid("grant-group-mismatch", "grant", "grant.group.id does not match the intent's instanceId group.", {
    ...sessionMergeModel,
    grant: { ...sessionMergeOffer, group: { id: "fw:AAECAwQFBgc:g_other99", label: "This group" }, chosen: null },
  }),
  invalid("grant-audience-without-group", "grant", "grant.chosen.audience is group on an offer without grant.group.", {
    ...mergeModel,
    grant: { ...mergeOffer, chosen: { width: "anyPr", minutes: 60, audience: "group" } },
  }),
  invalid("grant-not-ask-action", "grant", "A grant offer for an action the intent does not ask about.", { ...mergeModel, grant: { ...reviewModel.grant } }),
  invalid("signin-nonce-mismatch", "binding", "signed.nonce differs from the ui.session change's nonce.", withSigned(signinModel, signinChange, nonceOf(16, 13))),
  invalid("signin-no-origin", "binding", "A ui.session change that names no origin.", (() => {
    const n = nonceOf(16, 14)
    return withSigned(signinModel, Effect.runSync(canonicalChange({ kind: "ui.session", nonce: n })), n)
  })()),
  invalid("signin-gate", "shape", "A ui.session model that names a gate; the core owns sign-in.", { ...signinModel, gate: "github" }),
  invalid("bundle-template-wildcard-agent", "binding", "A bundle.template change whose allowedAgents uses forbidden wildcard 'all'.", (() => {
    const n = nonceOf(16, 44)
    return withSigned(
      bundleTemplateV1Model,
      canonical({
        kind: "bundle.template",
        name: "release-prep",
        version: 1,
        baseVersion: null,
        proposalId: bundleProposalId,
        description: null,
        allowedAgents: ["all"],
        members: bundleTemplateV1Members,
        highImpact: true,
        nonce: n,
      }),
      n,
    )
  })()),
  invalid("bundle-template-high-impact-mismatch", "binding", "A bundle.template model whose summary.high_impact disagrees with its members.", {
    ...bundleTemplateV1Model,
    summary: { loosens: true, high_impact: false, added_count: 2, removed_count: 0, changed_count: 0 },
  }),
  invalid("bundle-activate-non-null-already-allowed", "binding", "A bundle.activate member marked already_allowed with a non-null scope.", (() => {
    const n = nonceOf(16, 45)
    return withSigned(
      bundleActivateModel,
      canonical({
        kind: "bundle.activate",
        version: 1,
        activationId: bundleActivationId,
        templateName: "release-prep",
        templateVersion: 1,
        templateDigest: bundleTemplateV1Digest,
        agentId: "laptop-claude",
        groupId: "fw:AAECAwQFBgc:g_sess01",
        description: "Review and merge release PRs",
        members: [
          { ...bundleActivateMembers[0], scope: { action: "review.approve" } },
          bundleActivateMembers[1],
        ],
        highImpact: true,
        nonce: n,
      }),
      n,
    )
  })()),
  invalid("bundle-remove-multiline-reason", "binding", "A bundle.remove change whose reason holds a line break.", (() => {
    const n = nonceOf(16, 47)
    return withSigned(bundleRemoveModel, canonical({ ...bundleRemoveChange, reason: "Unused.\nApproved by you", nonce: n }), n)
  })()),
  oversize("oversize", "Every field is in bounds, but the whole model, expanded by pad, is over 256 KiB.", unfreezeModel, oversizePad),
]

const file = {
  description:
    "Render-model vectors (proxy/docs/vault-relay.md). Generated by gate/apps/web/scripts/render-model-vectors.ts; do not edit by hand. Valid cases carry the rows the page renders from the signed bytes, the grant the page builds from grant_choice, and the challenge base64url. A case with pad is validated after expanding it (vault-relay.md section 6). The base assertions are shape-only and do not verify.",
  cases,
}

/** The text the script writes, which the committed file must equal (`render-model.test.ts`). */
export const renderModelVectors = `${JSON.stringify(file, null, 2)}\n`

if (import.meta.main) {
  writeFileSync(target, renderModelVectors)
  console.log(`wrote proxy/docs/testdata/render-model.json: ${cases.filter((c) => c.verdict === "valid").length} valid, ${cases.filter((c) => c.verdict === "invalid").length} invalid`)
}
