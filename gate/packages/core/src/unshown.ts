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
 * The fact that stands in for the list when the vault page cannot name every
 * unshown member; its value says why. The gate denies such a request
 * (`unshownProblem`), so no approval holds it.
 */
const unshownOverflowKey = "request:unshown-overflow"
const label = "Not shown here"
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

/**
 * The fact naming what `unshown` holds: every member, in code style, since
 * the agent chose the names; or the whole body. None when it holds nothing.
 * More than `unshownLimit` members, or a name longer than
 * `unshownNameLength`, gets the fact that makes the gate deny the request.
 */
export const unshownFact = (unshown: Unshown): ReadonlyArray<IntentFact> => {
  if (unshown === wholeBody) return [{ key: unshownKey, label, value: wholeBody, code: false }]
  if (unshown.length === 0) return []
  const problem =
    unshown.length > unshownLimit
      ? `it sends ${unshown.length} fields the approval does not show, more than the ${unshownLimit} the page names`
      : unshown.some((name) => [...name].length > unshownNameLength)
        ? `it sends a field the approval does not show whose name is longer than ${unshownNameLength} characters`
        : undefined
  return problem === undefined
    ? [{ key: unshownKey, label, value: unshown.map((name) => /^(?:\d+\. )?[\w.[\]-]+$/u.test(name) ? name : quoteSuppliedText(name)).join(", "), code: true }]
    : [{ key: unshownOverflowKey, label, value: problem, code: false }]
}

/** Why the vault page cannot show an approval of `facts`: it cannot name every unshown member. None when it can. */
export const unshownProblem = (facts: ReadonlyArray<IntentFact>): string | undefined =>
  facts.find((f) => f.key === unshownOverflowKey)?.value

/** The first section's item for the fact, if `facts` holds it. */
export const unshownItem = (facts: ReadonlyArray<IntentFact>): ReadonlyArray<ViewItem> => {
  const i = facts.findIndex((f) => f.key === unshownKey)
  const fact = facts[i]
  return fact === undefined ? [] : [{ label, ref: `/facts/${i}/value`, style: fact.code ? "code" : "plain" }]
}

/** The warning line for the fact, if `facts` holds it. The names stay in the fact's row, in code style. */
export const unshownContext = (facts: ReadonlyArray<IntentFact>): ReadonlyArray<ContextLine> => {
  const fact = facts.find((f) => f.key === unshownKey)
  if (fact === undefined) return []
  return [contextLine(label, fact.code ? "Approving sends these fields unseen." : `Approving sends ${fact.value} unseen.`, "warning")]
}
