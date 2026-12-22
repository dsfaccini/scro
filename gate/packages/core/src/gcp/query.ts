/**
 * How a Google gate reads a call's query (`read.ts` "Query"), for every
 * gate whose upstream is a Google REST API.
 */
import { Result } from "effect"
import { utf8 } from "../digest"
import type { Unclassified } from "../gate-module"
import { decodeUtf8 } from "../github/classify/json"

/** The query's raw values by decoded name. */
export type CallQuery = ReadonlyMap<string, ReadonlyArray<string>>

export const unclassified = (code: string, message: string): Unclassified => ({ code, message })

/** The query parameters that carry a credential or an upload session; the proxy refuses each before the gate. */
const queryAuthentication: ReadonlySet<string> = new Set(["access_token", "key", "oauth_token", "upload_id"])

/**
 * A query component's bytes as Go's `url.QueryUnescape` reads them: `+` is a
 * space and `%XX` a byte. `undefined` for a `%` not followed by two hex digits.
 */
const unescapeQuery = (raw: string): Uint8Array | undefined => {
  const source = utf8(raw)
  const bytes: Array<number> = []
  for (let i = 0; i < source.length; i++) {
    const c = source[i]
    if (c === 0x25) {
      const hex = String.fromCharCode(...source.subarray(i + 1, i + 3))
      if (!/^[0-9A-Fa-f]{2}$/.test(hex)) return undefined
      bytes.push(Number.parseInt(hex, 16))
      i += 2
    } else if (c !== undefined) bytes.push(c === 0x2b ? 0x20 : c)
  }
  return Uint8Array.from(bytes)
}

/**
 * The query's raw values by decoded name, split as Go's `url.ParseQuery`
 * splits it; `undefined` for a query `ParseQuery` refuses (a raw `;`, a bad
 * escape) or a name that is not UTF-8.
 */
const queryPairs = (query: string | undefined): Map<string, Array<string>> | undefined => {
  const pairs = new Map<string, Array<string>>()
  if (query === undefined || query === "") return pairs
  for (const raw of query.split("&")) {
    if (raw === "") continue
    if (raw.includes(";")) return undefined
    const eq = raw.indexOf("=")
    const value = eq < 0 ? "" : raw.slice(eq + 1)
    const nameBytes = unescapeQuery(eq < 0 ? raw : raw.slice(0, eq))
    const name = nameBytes === undefined ? undefined : decodeUtf8(nameBytes)
    if (name === undefined || unescapeQuery(value) === undefined) return undefined
    const values = pairs.get(name) ?? []
    values.push(value)
    pairs.set(name, values)
  }
  return pairs
}

/**
 * The system parameter Google reads as `alt`, which GAPIC REST clients send
 * (https://docs.cloud.google.com/apis/docs/system-parameters). Every other
 * name that starts with `$` is a system parameter the classifier would read
 * apart from Google.
 */
const systemAlt = "$alt"

/** The query with `$alt` read as `alt`, or why the gate cannot read it as Google does. */
const systemParameters = (pairs: Map<string, Array<string>>): Result.Result<Map<string, Array<string>>, Unclassified> => {
  for (const name of pairs.keys()) {
    if (name.startsWith("$") && name !== systemAlt) return Result.fail(unclassified("system-parameter", `the query carries the system parameter ${name}`))
  }
  const alt = [...(pairs.get("alt") ?? []), ...(pairs.get(systemAlt) ?? [])]
  if (alt.length > 1) return Result.fail(unclassified("repeated-name", "the query gives alt twice, as alt or $alt"))
  const read = new Map(pairs)
  read.delete(systemAlt)
  if (alt.length === 1) read.set("alt", alt)
  return Result.succeed(read)
}

/** A query value the classifier reads: once, decoded as `url.QueryUnescape` does, UTF-8 text. `undefined` when absent. */
export const queryValue = (line: { readonly query: CallQuery }, name: string): Result.Result<string | undefined, Unclassified> => {
  const values = line.query.get(name) ?? []
  const [raw] = values
  if (raw === undefined) return Result.succeed(undefined)
  if (values.length > 1) return Result.fail(unclassified("repeated-name", `the query names ${name} twice`))
  if (/[^\x21-\x7e]/.test(raw)) return Result.fail(unclassified("bad-encoding", `a raw byte outside printable ASCII in ${name}`))
  const bytes = unescapeQuery(raw)
  const text = bytes === undefined ? undefined : decodeUtf8(bytes)
  if (text === undefined || /\p{Cc}/u.test(text)) return Result.fail(unclassified("bad-encoding", `${name} is not UTF-8 text once decoded`))
  return Result.succeed(text)
}

/** A call's query by name, `$alt` read as `alt`, or why the gate cannot read it as Google does. */
export const readCallQuery = (query: string | undefined): Result.Result<CallQuery, Unclassified> => {
  const parsed = queryPairs(query)
  if (parsed === undefined) return Result.fail(unclassified("bad-encoding", "a query url.ParseQuery refuses, or a name that is not UTF-8"))
  const read = systemParameters(parsed)
  if (Result.isFailure(read)) return Result.fail(read.failure)
  for (const name of read.success.keys()) {
    if (queryAuthentication.has(name.toLowerCase())) return Result.fail(unclassified("query-authentication", `the query carries ${name}`))
  }
  return read
}
