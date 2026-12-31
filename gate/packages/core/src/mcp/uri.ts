/**
 * URIs of `mcp.resource_read` against `scheme://*` patterns. A scheme ignores
 * case (RFC 3986 §3.1); everything after `://` stays as sent.
 */
import { globMatches } from "../pattern"

const schemePattern = /^[a-z][a-z0-9+.-]*:\/\//i
/** A pattern that ends inside the scheme, such as `file*`. */
const partSchemePattern = /^[a-z][a-z0-9+.-]*(?::\/?)?\*$/i

/** The scheme of `pattern` as written, `://` included, or the part of one it ends in. */
const schemeOf = (pattern: string): string => schemePattern.exec(pattern)?.[0] ?? (partSchemePattern.test(pattern) ? pattern.slice(0, -1) : "")

const withLowerCaseScheme = (uri: string): string => uri.replace(schemePattern, (scheme) => scheme.toLowerCase())

/** `globMatches` with the scheme of both sides in lower case, only when `uri` carries a `scheme://`. */
export const uriMatches = (pattern: string, uri: string): boolean =>
  globMatches(partSchemePattern.test(pattern) && schemePattern.test(uri) ? pattern.toLowerCase() : withLowerCaseScheme(pattern), withLowerCaseScheme(uri))

/**
 * `patterns`, and each of them again in every spelling another one gives its
 * scheme. A `deny` of `file://secret/*` also decides `FILE://secret/x`, so a
 * policy diff that samples beside an `allow` of `FILE://*` needs that cell.
 */
export const uriSpellings = (patterns: ReadonlyArray<string>): ReadonlyArray<string> => {
  const own = [...new Set(patterns)]
  // A pattern that ends inside a scheme also stands for the whole scheme that ends there.
  const whole = own.flatMap((p) => (partSchemePattern.test(p) ? [p, `${p.slice(0, -1).replace(/:\/?$/, "")}://*`] : [p]))
  const spellings = [...new Set(own.map(schemeOf))].filter((s) => s !== "")
  if (spellings.every((s) => s === s.toLowerCase())) return own
  const respelled = whole.flatMap((p) => {
    const scheme = schemeOf(p).toLowerCase()
    return spellings.filter((s) => scheme.startsWith(s.toLowerCase())).map((s) => s + p.slice(s.length))
  })
  return [...new Set([...own, ...respelled])]
}
