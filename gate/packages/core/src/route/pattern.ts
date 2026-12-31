/**
 * The path pattern a grant of the generic gate covers, derived from the ask
 * rule that held the request and never wider than it.
 *
 * It reads a path more strictly than an ask rule does (`match.ts`): a literal
 * matches in its exact case and without a `.` or `:` suffix, and a `*` matches
 * no segment that holds an encoded `/` or a `*`. An ask rule may match too
 * much, since it only asks; a grant allows.
 */
import { plainPath } from "../aws/read/url"
import type { RouteTargets } from "./action"

interface ParsedRule {
  readonly methods: ReadonlyArray<string>
  readonly host: string
  readonly segments: ReadonlyArray<string>
}

/** An ask rule as the proxy process writes one (`allowlist.FormatRule`, validated as `allowlist.Validate`); `undefined` for anything else. */
const parseRule = (rule: string): ParsedRule | undefined => {
  const [, methods, host, path] = /^(\*|[A-Z]+(?:,[A-Z]+)*) ([a-z0-9.-]+(?::\d+)?)\/([!$&'()*+,\-./0-9:<=>@A-Z[\]^_`a-z{|}~]*)$/.exec(rule) ?? []
  if (methods === undefined || host === undefined || path === undefined) return undefined
  const segments = path === "" ? [] : path.split("/")
  for (let i = 0; i < segments.length; i++) {
    const s = segments[i] ?? ""
    if (s === "" || s === "." || s === "..") return undefined
    if (s.includes("**") && !(s === "**" && i === segments.length - 1)) return undefined
  }
  return { methods: methods.split(","), host: host.replace(/:443$/, ""), segments }
}

/** As the proxy process's `methodMatches` for a request that is no WebSocket upgrade. */
const methodMatches = (methods: ReadonlyArray<string>, method: string): boolean =>
  methods.some((m) => m !== "WEBSOCKET" && (m === "*" || m === method || (m === "GET" && method === "HEAD")))

const segmentsOf = (path: string): ReadonlyArray<string> => (path === "/" ? [] : path.slice(1).split("/"))

/** A rule's segment in `plainPath`'s spelling, its `*` kept. */
const plainSegment = (segment: string): string =>
  segment
    .split("*")
    .map((literal) => plainPath([literal]).slice(1))
    .join("*")

/** Whether `pattern`, each `*` of which matches zero or more characters, matches all of `text`, as the proxy process's `globMatches`. */
const globMatches = (pattern: string, text: string): boolean => {
  const parts = pattern.split("*")
  const first = parts[0] ?? ""
  const last = parts[parts.length - 1] ?? ""
  if (text.length < first.length + last.length || !text.startsWith(first) || !text.endsWith(last)) return false
  let rest = text.slice(first.length, text.length - last.length)
  for (const part of parts.slice(1, -1)) {
    const at = rest.indexOf(part)
    if (at < 0) return false
    rest = rest.slice(at + part.length)
  }
  return true
}

const decoded = (segment: string): string | undefined => {
  try {
    return decodeURIComponent(segment)
  } catch {
    return undefined
  }
}

/** Whether `segment` of a request matches `pattern`'s segment. Both decode, so a `*` never splits a percent-encoding. */
const segmentMatches = (pattern: string, segment: string): boolean => {
  if (!pattern.includes("*")) return pattern === segment
  const glob = decoded(pattern)
  const text = decoded(segment)
  return glob !== undefined && text !== undefined && text !== "" && !/[/*]/.test(text) && globMatches(glob, text)
}

/** Whether `pattern`, as `routePattern` writes one, matches the whole of `path`, a request's in `plainPath`'s spelling. */
export const pathMatchesPattern = (pattern: string, path: string): boolean => {
  const parts = segmentsOf(pattern)
  const segments = segmentsOf(path)
  return parts.length === segments.length && parts.every((part, i) => segmentMatches(part, segments[i] ?? ""))
}

/**
 * The pattern of the ask rule that matched a request, as a grant covers it;
 * `undefined` when the rule names one path, does not name this request's
 * method and host, or matched only as an ask rule matches more loosely.
 *
 * A rule that ends in `**` gives the request's own path with its last segment
 * as `*`: `/v2/**` gives `/v2/instances/*` for `/v2/instances/i-1`.
 */
export const routePattern = (targets: RouteTargets): string | undefined => {
  const { rule, method, host, path } = targets
  if (rule === undefined || method === undefined || host === undefined || path === undefined || path.includes("*")) return undefined
  const parsed = parseRule(rule)
  if (parsed === undefined || parsed.host !== host || !methodMatches(parsed.methods, method)) return undefined
  const deep = parsed.segments[parsed.segments.length - 1] === "**"
  const prefix = (deep ? parsed.segments.slice(0, -1) : parsed.segments).map(plainSegment)
  const beyond = deep ? segmentsOf(path).slice(prefix.length) : []
  const parts = beyond.length === 0 ? prefix : [...prefix, ...beyond.slice(0, -1), "*"]
  const pattern = `/${parts.join("/")}`
  return pattern.includes("*") && pathMatchesPattern(pattern, path) ? pattern : undefined
}
