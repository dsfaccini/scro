/**
 * The authorize call's URL as the REST readers read it: host, path segments
 * and query pairs, each percent-decoded once.
 *
 * Path segments follow the proxy process's allowlist exactly
 * (`proxy/internal/allowlist` `pathSegments` and `decodeSegment`, C40) and
 * its signer's refusal of an empty or dot segment (`proxy/internal/sigv4`
 * `canonicalURI`), so the gate reads a label from the same path the proxy
 * matched: an encoded `/` only inside one segment and only on the rest-json
 * rows, never at a segment's edge, twice in a row or beside a `.` or `..`
 * part; never an encoded `\`, `.` or `%`, a control character, a raw `\`,
 * `;`, `#`, space or non-ASCII byte.
 */
import { Result } from "effect"
import { fold } from "../../fold"
import type { Unclassified } from "../../gate-module"
import { decodeUtf8 } from "../../github/classify/json"
import { Refusal, refuse } from "./refusal"

export interface CallUrl {
  /** Lower case, without `:443`. */
  readonly host: string
  /** The escaped path, from its leading `/`. */
  readonly path: string
  /** The raw query after `?`, or `undefined` without one. */
  readonly query: string | undefined
}

/** `https://{host}{path}[?{query}]`, with no userinfo, port but 443, or fragment. */
export const parseCallUrl = (url: string): CallUrl => {
  if (!url.startsWith("https://")) return refuse("bad-url", "the URL is not https")
  const rest = url.slice("https://".length)
  const slash = rest.indexOf("/")
  if (slash <= 0) return refuse("bad-url", "the URL has no path")
  const host = rest.slice(0, slash).replace(/:443$/, "")
  if (!/^[a-z0-9.-]+$/.test(host)) return refuse("bad-url", "the URL's host is not a lower-case DNS name")
  const target = rest.slice(slash)
  if (target.includes("#")) return refuse("bad-url", "the URL has a fragment")
  const q = target.indexOf("?")
  return q < 0 ? { host, path: target, query: undefined } : { host, path: target.slice(0, q), query: target.slice(q + 1) }
}

const hexValue = (c: number): number =>
  c >= 0x30 && c <= 0x39 ? c - 0x30 : c >= 0x41 && c <= 0x46 ? c - 0x37 : c >= 0x61 && c <= 0x66 ? c - 0x57 : -1

const utf8 = (bytes: ReadonlyArray<number>, what: string): string => {
  const text = decodeUtf8(Uint8Array.from(bytes))
  return text === undefined ? refuse("bad-encoding", `${what} is not UTF-8 once decoded`) : text
}

/** One path segment, decoded as the allowlist's `decodeSegment` does. */
const decodeSegment = (raw: string, encodedSlash: boolean): string => {
  const bytes: Array<number> = []
  for (let i = 0; i < raw.length; i++) {
    const c = raw.charCodeAt(i)
    if (c !== 0x25) {
      if (c <= 0x20 || c >= 0x7f) return refuse("bad-encoding", "a control character, space or raw non-ASCII byte in the path")
      if (c === 0x5c || c === 0x3b || c === 0x23) return refuse("bad-encoding", "a raw \\, ; or # in the path")
      bytes.push(c)
      continue
    }
    const hi = hexValue(raw.charCodeAt(i + 1))
    const lo = hexValue(raw.charCodeAt(i + 2))
    if (hi < 0 || lo < 0) return refuse("bad-encoding", "a % not followed by two hex digits in the path")
    const v = hi * 16 + lo
    if (v === 0x2f && !encodedSlash) return refuse("bad-encoding", "an encoded / in the path")
    if (v === 0x5c || v === 0x2e) return refuse("bad-encoding", "an encoded \\ or . in the path")
    if (v === 0x25) return refuse("bad-encoding", "double percent-encoding in the path")
    if (v < 0x20 || v === 0x7f) return refuse("bad-encoding", "an encoded control character in the path")
    bytes.push(v)
    i += 2
  }
  return utf8(bytes, "a path segment")
}

/**
 * The path's segments, each decoded once. `/` has none. With `encodedSlash`,
 * the rest-json rows' permission, a `%2F` stays inside its segment between
 * parts that are neither empty nor dot parts.
 */
export const pathSegments = (path: string, encodedSlash: boolean): ReadonlyArray<string> => {
  if (!path.startsWith("/")) return refuse("bad-url", "the path does not start with /")
  if (path === "/") return []
  return path
    .slice(1)
    .split("/")
    .map((raw) => {
      if (raw === "") return refuse("bad-encoding", "an empty path segment")
      const d = decodeSegment(raw, encodedSlash)
      if (d === "." || d === "..") return refuse("bad-encoding", "a dot segment")
      if (d.split("/").some((part) => part === "" || part === "." || part === "..")) {
        return refuse("bad-encoding", "an encoded / at a segment's edge, twice in a row or beside a dot part")
      }
      return d
    })
}

/**
 * `pathSegments` for a gate that also lets through calls it knows nothing
 * of: one trailing `/` is read away, as the allowlist reads it, and a path
 * that does not decode is a refusal that says how to send it.
 */
export const readPath = (path: string, encodedSlash: boolean): Result.Result<ReadonlyArray<string>, Unclassified> => {
  try {
    return Result.succeed(pathSegments(path.length > 1 && path.endsWith("/") ? path.slice(0, -1) : path, encodedSlash))
  } catch (error) {
    if (!(error instanceof Refusal)) throw error
    return Result.fail({
      code: error.code,
      message: `cannot read the request's path: ${error.message}. Send the request again with single slashes in its path and percent-encoding only where a URL needs it`,
    })
  }
}

/** The one spelling of the path these decoded segments make. */
export const plainPath = (segments: ReadonlyArray<string>): string =>
  `/${segments.map((s) => encodeURIComponent(s).replace(/%(?:3A|40|24|2C|2B|3D|26)/g, decodeURIComponent)).join("/")}`

export interface QueryPair {
  readonly name: string
  readonly value: string
  /** `?acl`, with no `=`. */
  readonly bare: boolean
}

/**
 * One half of a query pair, decoded once. A raw `+` is refused, as the
 * proxy's signer does: it cannot tell space from plus. So is a raw `;`, which
 * a server might split a pair on; botocore percent-encodes it. Parameter names
 * also refuse decoded CTLs and space; values refuse NUL while keeping `%0A`,
 * `%0D` and `%09`.
 */
const decodeQueryComponent = (raw: string, isName = false): string => {
  const bytes: Array<number> = []
  for (let i = 0; i < raw.length; i++) {
    const c = raw.charCodeAt(i)
    if (c === 0x2b) return refuse("bad-encoding", "a raw + in the query")
    if (c === 0x25) {
      const hi = hexValue(raw.charCodeAt(i + 1))
      const lo = hexValue(raw.charCodeAt(i + 2))
      if (hi < 0 || lo < 0) return refuse("bad-encoding", "a % not followed by two hex digits in the query")
      const b = hi * 16 + lo
      if (isName && (b <= 0x20 || b === 0x7f)) return refuse("bad-encoding", "a control byte or space in a query parameter name")
      if (!isName && b === 0x00) return refuse("bad-encoding", "a NUL byte in a query parameter value")
      bytes.push(b)
      i += 2
    } else if (c > 0x20 && c < 0x7f && c !== 0x3b) bytes.push(c)
    else return refuse("bad-encoding", "a raw byte outside printable ASCII, or a raw ;, in the query")
  }
  return utf8(bytes, "a query component")
}

const queryAuthentication = [
  "x-amz-algorithm",
  "x-amz-credential",
  "x-amz-signature",
  "x-amz-date",
  "x-amz-signedheaders",
  "x-amz-expires",
  "x-amz-security-token",
  "awsaccesskeyid",
  "signature",
  "signaturemethod",
  "signatureversion",
  "securitytoken",
  "expires",
]

/**
 * Whether a query names a query authentication parameter in any case,
 * percent-encoded or not, as the proxy's `queryAuth` checks first. A name
 * that does not decode is left to `parseQuery`.
 */
export const hasQueryAuthentication = (query: string | undefined): boolean =>
  query !== undefined &&
  query.split("&").some((raw) => {
    const name = raw.split("=", 1)[0] ?? ""
    try {
      return queryAuthentication.includes(decodeURIComponent(name).toLowerCase())
    } catch {
      return false
    }
  })

/** The query's pairs, each name once in its exact case and never in two cases. */
export const parseQuery = (query: string | undefined): ReadonlyArray<QueryPair> => {
  if (query === undefined) return []
  if (hasQueryAuthentication(query)) return refuse("query-authentication", "the URL carries query authentication")
  if (query === "") return refuse("bad-url", "an empty query after ?")
  const seen = new Set<string>()
  const foldedSeen = new Set<string>()
  return query.split("&").map((raw) => {
    const eq = raw.indexOf("=")
    const name = decodeQueryComponent(eq < 0 ? raw : raw.slice(0, eq), true)
    if (name === "") return refuse("bad-encoding", "a query pair with no name")
    if (seen.has(name)) return refuse("repeated-name", "a query key appears twice")
    const folded = fold(name)
    if (foldedSeen.has(folded)) return refuse("case-variant", "a query key appears in two cases")
    seen.add(name)
    foldedSeen.add(folded)
    return { name, value: eq < 0 ? "" : decodeQueryComponent(raw.slice(eq + 1), false), bare: eq < 0 }
  })
}
