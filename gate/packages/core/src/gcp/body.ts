/**
 * How a Google gate reads a call's body: strict JSON with every member name
 * in its JSON form, and the metadata part of a `multipart/related` upload.
 */
import { Result } from "effect"
import type { AuthorizeRequest } from "../authorize-request"
import { utf8 } from "../digest"
import { fold } from "../fold"
import { decodeUtf8, isJsonObject, type JsonValue, parseStrictJson } from "../github/classify/json"

/** What the body reader reads of an authorize call. */
export type BodyCall = Pick<AuthorizeRequest, "headers" | "body_truncated">

/** Why a body was not read: longer than the gate reads, or not strict JSON. */
export interface UnreadBody {
  readonly kind: "body-not-read" | "body-not-json"
}

export type GoogleBody =
  | { readonly _tag: "None" }
  | { readonly _tag: "Json"; readonly value: JsonValue }
  | { readonly _tag: "Unread"; readonly finding: UnreadBody }

/**
 * A member name as Google's JSON parser reads it. It takes a proto field
 * name, `service_account`, for its JSON name, `serviceAccount`, so the
 * classifier reads every name in this form.
 */
const jsonName = (name: string): string => name.replace(/_+([a-z]?)/g, (_, next: string) => next.toUpperCase())

/**
 * The body with every member name at every depth in its JSON name;
 * `undefined` when one object holds two names that read alike, such as
 * `service_account` and `serviceAccount`, a duplicate key to Google.
 */
const jsonNames = (value: JsonValue): JsonValue | undefined => {
  if (Array.isArray(value)) {
    const items: Array<JsonValue> = []
    for (const v of value) {
      const item = jsonNames(v)
      if (item === undefined) return undefined
      items.push(item)
    }
    return items
  }
  if (!isJsonObject(value)) return value
  const entries: Array<[string, JsonValue]> = []
  const seen = new Set<string>()
  for (const [k, v] of Object.entries(value)) {
    const name = jsonName(k)
    const item = jsonNames(v)
    if (item === undefined || seen.has(fold(name))) return undefined
    seen.add(fold(name))
    entries.push([name, item])
  }
  return Object.fromEntries(entries)
}

export const readJson = (bytes: Uint8Array, truncated: boolean): GoogleBody => {
  if (truncated) return { _tag: "Unread", finding: { kind: "body-not-read" } }
  if (bytes.length === 0) return { _tag: "None" }
  const parsed = parseStrictJson(bytes)
  const value = Result.isSuccess(parsed) ? jsonNames(parsed.success) : undefined
  return value === undefined ? { _tag: "Unread", finding: { kind: "body-not-json" } } : { _tag: "Json", value }
}

const indexOf = (haystack: Uint8Array, needle: Uint8Array, from: number): number => {
  outer: for (let i = from; i + needle.length <= haystack.length; i++) {
    for (let j = 0; j < needle.length; j++) if (haystack[i + j] !== needle[j]) continue outer
    return i
  }
  return -1
}

/** The call's Content-Type values, under any case of the name. */
export const contentTypes = (call: BodyCall): ReadonlyArray<string> =>
  Object.entries(call.headers).flatMap(([name, value]) => (name.toLowerCase() === "content-type" ? [value] : []))

export const multipartType = /^\s*multipart\//i

/**
 * The JSON metadata part of a `multipart/related` upload: its first part,
 * which a cut body still holds whole. The boundary comes from the one
 * Content-Type, one value with no comma, so no reader finds another. The
 * metadata part carries one Content-Type, `application/json`, and ends at a
 * delimiter a data part follows. A whole body must end there too: the data
 * part, then the close delimiter, with no third part. Any other body is not
 * read. With `lf`, a body whose first line ends in a bare LF is read with LF
 * line ends throughout, as google-api-python-client writes it.
 */
export const multipartMetadata = (call: BodyCall, bytes: Uint8Array, lf = false): GoogleBody => {
  const unread: GoogleBody = { _tag: "Unread", finding: { kind: "body-not-json" } }
  const types = contentTypes(call)
  const [contentType] = types
  if (types.length !== 1 || contentType === undefined || contentType.includes(",")) return unread
  const boundary = /^multipart\/related;\s*boundary=(?:"([^"]+)"|([^;\s]+))\s*$/i.exec(contentType)
  const b = boundary?.[1] ?? boundary?.[2]
  if (b === undefined) return unread
  const eol = lf && indexOf(bytes, utf8(`--${b}\n`), 0) === 0 ? "\n" : "\r\n"
  const open = utf8(`--${b}${eol}`)
  const delimiter = utf8(`${eol}--${b}`)
  const next = utf8(`${eol}--${b}${eol}`)
  if (indexOf(bytes, open, 0) !== 0) return unread
  const headersEnd = indexOf(bytes, utf8(`${eol}${eol}`), open.length)
  const end = headersEnd < 0 ? -1 : indexOf(bytes, delimiter, headersEnd + 2 * eol.length)
  if (end < 0 || indexOf(bytes, next, end) !== end) return unread
  const partHeaders = decodeUtf8(bytes.slice(open.length, headersEnd)) ?? ""
  if (eol === "\n" && partHeaders.includes("\r")) return unread
  const partTypes = partHeaders.split(eol).filter((line) => /^content-type\s*:/i.test(line))
  const [partType] = partTypes
  if (partTypes.length !== 1 || partType === undefined || !/^content-type:\s*application\/json\s*(?:;|$)/i.test(partType)) return unread
  if (!call.body_truncated) {
    const close = utf8(`${eol}--${b}--`)
    const lastLine = bytes.length - eol.length
    const closeAt = bytes.length - close.length - (indexOf(bytes, utf8(eol), lastLine) === lastLine ? eol.length : 0)
    if (closeAt < end + next.length || indexOf(bytes, close, closeAt) !== closeAt || indexOf(bytes, delimiter, end + next.length) !== closeAt) return unread
  }
  return readJson(bytes.slice(headersEnd + 2 * eol.length, end), false)
}

export const member = (value: JsonValue | undefined, name: string): JsonValue | undefined =>
  isJsonObject(value) && Object.hasOwn(value, name) ? value[name] : undefined

export const stringMember = (value: JsonValue | undefined, name: string): string | undefined => {
  const v = member(value, name)
  return typeof v === "string" ? v : undefined
}
