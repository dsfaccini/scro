/**
 * Unshown fields: what a request sends that changes what it does and that
 * its approval does not show. A gate that covers its bodies names them in
 * one signed fact, which its presenter puts in the approval's first section,
 * and one warning line, so the person reads them before the tap, worded the
 * same on every such gate (`docs/design/credential-prompts.md` §6.3).
 */
import { Result, Schema } from "effect"
import { type AuthorizeRequest, authorizeRequestBody } from "./authorize-request"
import { type IntentFact, quoteSuppliedText } from "./intent-schema"
import { type ContextLine, contextLine, type Json, type JsonObject, type ViewItem } from "./render-model"

declare const TextDecoder: new (label: "utf-8", options: { readonly fatal: true }) => { decode(input: Uint8Array): string }

export const unshownKey = "request:unshown"
/**
 * Fields that are shown in the approval's facts up to a per-gate character
 * bound and truncated past it; approving sends the full value unseen past
 * that cut. Its `label` carries the exact bound applied by the gate.
 */
export const truncatedKey = "request:truncated"
/**
 * Fields intentionally withheld by the policy's `payloadVisibility` mode
 * (such as earlier conversation turns omitted in `summary` mode, or prompt
 * text omitted in `redacted` mode). Shares `unshownLimit` / `unshownNameLength`
 * with `request:unshown` and `request:truncated`.
 */
export const policyRedactedKey = "request:policy-redacted"
/**
 * The fact that stands in for the list when the vault page cannot name every
 * unshown or truncated member; its value says why. The gate denies such a
 * request (`unshownProblem`), so no approval holds it.
 */
const unshownOverflowKey = "request:unshown-overflow"
const label = "Not shown here"

const formatCount = (n: number): string => String(n).replace(/\B(?=(\d{3})+(?!\d))/g, ",")

/** Label for a `request:truncated` fact carrying the exact per-gate bound applied. */
export const truncatedLabel = (maxChars: number): string => `Truncated (first ${formatCount(maxChars)} chars shown)`

/** Pattern matching `messages (N earlier turn[s])` or `messages (N other turn[s]: ...)` emitted in `summary` mode. */
export const omittedTurnsPattern =
  /^messages \((\d+) (?:earlier|other) turns?(?:: \d+ earlier(?:, \d+ after)?|: \d+ after)?\)$/u

/** Pattern matching only `messages (N earlier turn[s])` (when the selected user turn is the final turn). */
const earlierTurnsOnlyPattern = /^messages \((\d+) earlier turns?\)$/u

const formatMemberNames = (names: ReadonlyArray<string>): string =>
  names
    .map((name) =>
      /^(?:\d+\. )?[\w.[\]-]+$/u.test(name) || omittedTurnsPattern.test(name) ? name : quoteSuppliedText(name),
    )
    .join(", ")
/**
 * The most unshown members an approval names. On a 390 px phone the vault
 * page fits about 43 characters on a line of a long code row, so 16 names of
 * up to `unshownNameLength` characters take about 25 lines, half the screen.
 */
export const unshownLimit = 16
/** The longest member name an approval names. */
export const unshownNameLength = 64
/** The whole body, named when the gate cannot name its members. */
export const wholeBody = "the body"

/** What an approval leaves unseen: the members it names, or the whole body. */
export type Unshown = ReadonlyArray<string> | typeof wholeBody

const isObject = (value: Json): value is { readonly [key: string]: Json } => typeof value === "object" && value !== null && !Array.isArray(value)

/** The members of `body` outside `shown`, sorted; none without a body. */
export const unshownMembers = (body: object | undefined, shown: ReadonlyArray<string>): ReadonlyArray<string> =>
  body === undefined
    ? []
    : Object.keys(body)
        .filter((k) => !shown.includes(k))
        .sort()

/** The body as JSON; `undefined` when it is not UTF-8 JSON. */
const jsonText = (bytes: Uint8Array): Json | undefined => {
  try {
    return Result.getOrUndefined(Schema.decodeUnknownResult(Schema.fromJsonString(Schema.Json))(new TextDecoder("utf-8", { fatal: true }).decode(bytes)))
  } catch {
    return undefined
  }
}

/**
 * What of a call's body an approval that shows the members `shown` leaves
 * unseen: the other members of a JSON object body, or the whole body when it
 * is not one, or when the proxy process sent only its start.
 */
export const unshownOfBody = (call: Pick<AuthorizeRequest, "body_b64" | "body_truncated" | "body_streamed">, shown: ReadonlyArray<string>): Unshown => {
  if (call.body_streamed === true) return wholeBody
  const bytes = authorizeRequestBody(call)
  if (bytes.length === 0 && !call.body_truncated) return []
  if (call.body_truncated) return wholeBody
  const parsed = jsonText(bytes)
  return parsed !== undefined && isObject(parsed) ? unshownMembers(parsed, shown) : wholeBody
}

/** Keep argument paths with their mutation, including when a field is called twice. */
export const unshownOfMutations = (mutations: ReadonlyArray<{ readonly field: string; readonly unshown: ReadonlyArray<string> }>): ReadonlyArray<string> =>
  mutations.length === 1
    ? mutations[0]?.unshown ?? []
    : mutations.flatMap(({ field, unshown }, index) => unshown.map((name) => `${index + 1}. ${field}.${name}`))

/** Inputs the approval omits, at the root or one level under GraphQL's `input` argument. */
export const unshownArguments = (args: JsonObject, shown: (path: string, name: string, value: Json) => boolean): ReadonlyArray<string> =>
  Object.entries(args).flatMap(([name, value]) =>
    name === "input" && isObject(value)
      ? Object.entries(value).flatMap(([key, item]) => shown(`input.${key}`, key, item) ? [] : [`input.${key}`])
      : shown(name, name, value) ? [] : [name],
  ).sort()

const overflowProblem = (names: ReadonlyArray<string>, totalLabel: string): string | undefined =>
  names.length > unshownLimit
    ? `it sends ${names.length} ${totalLabel}, more than the ${unshownLimit} the page names`
    : names.some((name) => [...name].length > unshownNameLength)
      ? `it sends a field the approval does not show whose name is longer than ${unshownNameLength} characters`
      : undefined

/**
 * The fact naming what `unshown` holds: every member, in code style, since
 * the agent chose the names; or the whole body. None when it holds nothing.
 * More than `unshownLimit` members, or a name longer than
 * `unshownNameLength`, gets the fact that makes the gate deny the request.
 */
export const unshownFact = (unshown: Unshown): ReadonlyArray<IntentFact> => {
  if (unshown === wholeBody) return [{ key: unshownKey, label, value: wholeBody, code: false }]
  if (unshown.length === 0) return []
  const problem = overflowProblem(unshown, "fields the approval does not show")
  return problem === undefined
    ? [{ key: unshownKey, label, value: formatMemberNames(unshown), code: true }]
    : [{ key: unshownOverflowKey, label, value: problem, code: false }]
}

/**
 * The fact naming fields that are rendered up to `maxChars` and truncated
 * past it. Carries the exact per-gate bound in its `label`.
 */
export const truncatedFact = (truncated: ReadonlyArray<string>, maxChars: number): ReadonlyArray<IntentFact> => {
  if (truncated.length === 0) return []
  const problem = overflowProblem(truncated, "fields the approval does not show in full")
  return problem === undefined
    ? [{ key: truncatedKey, label: truncatedLabel(maxChars), value: formatMemberNames(truncated), code: true }]
    : [{ key: unshownOverflowKey, label, value: problem, code: false }]
}

/** Label for a `request:policy-redacted` fact reflecting the visibility mode. */
export const policyRedactedLabel = (mode: "summary" | "redacted", hasEarlierTurns: boolean): string =>
  mode === "redacted"
    ? "Withheld by policy (redacted)"
    : hasEarlierTurns
      ? "Earlier turns withheld (summary)"
      : "Withheld by policy (summary)"

/**
 * The fact naming fields withheld by `payloadVisibility`. Uses warning tone
 * context in default `summary` mode and calm Gate context in explicit
 * `redacted` mode.
 */
export const policyRedactedFact = (
  policyRedacted: ReadonlyArray<string>,
  mode: "summary" | "redacted" = "summary",
): ReadonlyArray<IntentFact> => {
  if (policyRedacted.length === 0) return []
  const problem = overflowProblem(policyRedacted, "fields the approval does not show in full")
  if (problem !== undefined) return [{ key: unshownOverflowKey, label, value: problem, code: false }]
  const hasEarlierTurns = policyRedacted.some((entry) => earlierTurnsOnlyPattern.test(entry))
  return [
    {
      key: policyRedactedKey,
      label: policyRedactedLabel(mode, hasEarlierTurns),
      value: formatMemberNames(policyRedacted),
      code: true,
    },
  ]
}

/**
 * Combined facts for omitted (`unshown`), partially shown (`truncated`), and
 * policy-withheld (`policyRedacted`) fields, enforcing the shared
 * `unshownLimit` and `unshownNameLength` bounds across all three lists together.
 */
export const truncatedAndUnshownFacts = (
  unshown: Unshown,
  truncated: ReadonlyArray<string>,
  maxChars: number,
  policyRedacted: ReadonlyArray<string> = [],
  visibility: "summary" | "redacted" | "counts_only" | "tool_names" | "redacted_text" | "full" = "summary",
): ReadonlyArray<IntentFact> => {
  if (truncated.length === 0 && policyRedacted.length === 0) return unshownFact(unshown)
  const unshownNames = unshown === wholeBody ? [] : unshown
  const combined = [...unshownNames, ...truncated, ...policyRedacted]
  const problem = overflowProblem(combined, "fields the approval does not show in full")
  if (problem !== undefined) return [{ key: unshownOverflowKey, label, value: problem, code: false }]
  const mode: "summary" | "redacted" =
    visibility === "redacted" || visibility === "counts_only" || visibility === "tool_names" ? "redacted" : "summary"
  return [
    ...unshownFact(unshown),
    ...policyRedactedFact(policyRedacted, mode),
    ...truncatedFact(truncated, maxChars),
  ]
}

/** Why the vault page cannot show an approval of `facts`: it cannot name every unshown, truncated or policy-redacted member. None when it can. */
export const unshownProblem = (facts: ReadonlyArray<IntentFact>): string | undefined =>
  facts.find((f) => f.key === unshownOverflowKey)?.value

/** The first section's item for the unshown fact, if `facts` holds it. */
export const unshownItem = (facts: ReadonlyArray<IntentFact>): ReadonlyArray<ViewItem> => {
  const i = facts.findIndex((f) => f.key === unshownKey)
  const fact = facts[i]
  return fact === undefined ? [] : [{ label, ref: `/facts/${i}/value`, style: fact.code ? "code" : "plain" }]
}

/** The item for the policy-redacted fact, if `facts` holds it. */
export const policyRedactedItem = (facts: ReadonlyArray<IntentFact>): ReadonlyArray<ViewItem> => {
  const i = facts.findIndex((f) => f.key === policyRedactedKey)
  const fact = facts[i]
  return fact === undefined ? [] : [{ label: fact.label, ref: `/facts/${i}/value`, style: fact.code ? "code" : "plain" }]
}

/** The first section's item for the truncated fact, if `facts` holds it. */
export const truncatedItem = (facts: ReadonlyArray<IntentFact>): ReadonlyArray<ViewItem> => {
  const i = facts.findIndex((f) => f.key === truncatedKey)
  const fact = facts[i]
  return fact === undefined ? [] : [{ label: fact.label, ref: `/facts/${i}/value`, style: fact.code ? "code" : "plain" }]
}

/** The warning line for the unshown fact, if `facts` holds it. The names stay in the fact's row, in code style. */
export const unshownContext = (facts: ReadonlyArray<IntentFact>): ReadonlyArray<ContextLine> => {
  const fact = facts.find((f) => f.key === unshownKey)
  if (fact === undefined) return []
  return [contextLine(label, fact.code ? "Approving sends these fields unseen." : `Approving sends ${fact.value} unseen.`, "warning")]
}

/**
 * The context line for the policy-redacted fact, if `facts` holds it.
 * Default `summary` mode carries warning tone; explicit `redacted` mode
 * carries info tone (still surfaced above the passkey tap on Vault).
 */
export const policyRedactedContext = (facts: ReadonlyArray<IntentFact>): ReadonlyArray<ContextLine> => {
  const fact = facts.find((f) => f.key === policyRedactedKey)
  if (fact === undefined) return []
  const isRedactedMode = fact.label.includes("(redacted)")
  const text = isRedactedMode
    ? `${fact.value} not shown by policy — review before signing.`
    : `${fact.value} not shown — review before signing.`
  return [contextLine(fact.label, text.slice(0, 500), isRedactedMode ? "info" : "warning")]
}

/** The warning line for the truncated fact, if `facts` holds it, carrying the bound from the fact's own label. */
export const truncatedContext = (facts: ReadonlyArray<IntentFact>): ReadonlyArray<ContextLine> => {
  const fact = facts.find((f) => f.key === truncatedKey)
  if (fact === undefined) return []
  const shown = /\(first ([\d,]+) chars shown\)$/.exec(fact.label)?.[1]
  const text =
    shown !== undefined
      ? `Only the first ${shown} characters of these fields are shown below. Approving sends the rest unseen.`
      : "Only the start of these fields is shown below. Approving sends the rest unseen."
  return [contextLine(fact.label, text, "warning")]
}
