/**
 * How the Google Cloud gate reads an authorize call's URL
 * (`docs/design/google-cloud.md` §1, §4.2): the Google host table, the path
 * as the proxy process's allowlist decodes it, and the one method whose
 * template matches.
 *
 * - Hosts: the host table of `proxy/internal/gcp/table.go` and the
 *   multi-region Vertex AI hosts. A regional Vertex AI host names a location
 *   `gcpLocationPattern` matches.
 * - Path: each segment percent-decoded once by the AWS reader's
 *   `pathSegments`, which follows the proxy's `allowlist` `decodeSegment`:
 *   no empty or dot segment, no encoded `\`, `.` or `%`, no control
 *   character, raw space or non-ASCII byte. An encoded `/` only inside a
 *   Storage object name, `{object}`, `{sourceObject}` or `{destinationObject}`,
 *   in any position of the template, as the proxy passes it on
 *   `storage.googleapis.com`; never at the name's edge or twice in a row. On
 *   every API but Storage an encoded `:` is refused too, since Google could
 *   read it as the verb.
 * - Templates (`GcpMethod.template`, from `flatPath`): the `:verb` is split
 *   off the last segment first, and must equal the method's; `{name}` is one
 *   segment, which holds no `:` on an API with verbs; a literal matches
 *   exactly. Where two methods match, a literal beats a variable at the
 *   first segment they differ in; no other pair can match one request
 *   (`decisions.test.ts`).
 * - Query: split and decoded as Go's `url.ParseQuery` does, `+` as a space;
 *   a query it refuses is refused. `$alt` reads as `alt`, and `alt` given
 *   twice in either form is refused, as is every other `$` system
 *   parameter. A credential or upload session in the query is refused; a
 *   value the classifier reads must appear once.
 */
import { Result } from "effect"
import type { Unclassified } from "../gate-module"
import { parseCallUrl, pathSegments } from "../aws/read/url"
import { Refusal } from "../aws/read/refusal"
import { utf8 } from "../digest"
import { decodeUtf8 } from "../github/classify/json"
import type { GcpApi, GcpDocument, GcpMediaPath, GcpMethod } from "./model"
import { gcpDocuments } from "./models.gen"

/** A Vertex AI location as a regional host names it: a region, or the multi-region `us` or `eu`. */
export const gcpLocationPattern = /^(?:[a-z]+-[a-z]+[0-9]+|us|eu)$/

/** The hosts the gate serves by name; each regional Vertex AI host `{l}-aiplatform.googleapis.com` too. */
export const gcpHosts: ReadonlyArray<string> = [
  "aiplatform.googleapis.com",
  "aiplatform.us.rep.googleapis.com",
  "aiplatform.eu.rep.googleapis.com",
  "storage.googleapis.com",
  "iam.googleapis.com",
  "cloudresourcemanager.googleapis.com",
]

/** A row of the Google host table: the API, and the location a regional host names. */
export interface GcpHost {
  readonly api: GcpApi
  readonly location?: string
}

/** The row of the host table for `host`, lower case without a port; `undefined` for a host outside it. */
export const gcpHost = (host: string): GcpHost | undefined => {
  switch (host) {
    case "aiplatform.googleapis.com":
      return { api: "aiplatform" }
    case "aiplatform.us.rep.googleapis.com":
      return { api: "aiplatform", location: "us" }
    case "aiplatform.eu.rep.googleapis.com":
      return { api: "aiplatform", location: "eu" }
    case "storage.googleapis.com":
      return { api: "storage" }
    case "iam.googleapis.com":
      return { api: "iam" }
    case "cloudresourcemanager.googleapis.com":
      return { api: "cloudresourcemanager" }
  }
  const regional = /^([a-z0-9-]+)-aiplatform\.googleapis\.com$/.exec(host)?.[1]
  return regional !== undefined && gcpLocationPattern.test(regional) ? { api: "aiplatform", location: regional } : undefined
}

export const unclassified = (code: string, message: string): Unclassified => ({ code, message })

/** One segment of a template: a literal, or the variable `{name}`. */
type Segment = { readonly literal: string } | { readonly variable: string }

interface Compiled {
  readonly document: GcpDocument
  readonly method: GcpMethod
  /** `api` for the method's template, else the media path it matched. */
  readonly kind: "api" | GcpMediaPath["kind"]
  readonly segments: ReadonlyArray<Segment>
  readonly verb: string | undefined
}

/** Storage's object names, whose values may hold an encoded `/`. */
const objectNames: ReadonlySet<string> = new Set(["object", "sourceObject", "destinationObject"])

/** Splits `/a/b:verb` into its segments and verb. */
const splitVerb = (segments: ReadonlyArray<string>): { readonly segments: ReadonlyArray<string>; readonly verb: string | undefined } => {
  const last = segments.at(-1)
  const colon = last === undefined ? -1 : last.indexOf(":")
  if (last === undefined || colon < 0) return { segments, verb: undefined }
  return { segments: [...segments.slice(0, -1), last.slice(0, colon)], verb: last.slice(colon + 1) }
}

const compile = (document: GcpDocument, method: GcpMethod, kind: Compiled["kind"], template: string): Compiled => {
  const { segments, verb } = splitVerb(template.slice(1).split("/"))
  return {
    document,
    method,
    kind,
    verb,
    segments: segments.map((s): Segment => {
      const variable = /^\{([A-Za-z0-9_]+)\}$/.exec(s)?.[1]
      return variable === undefined ? { literal: s } : { variable }
    }),
  }
}

/** Every template of the vendored documents, by API, HTTP method and segment count. */
const index = new Map<string, Array<Compiled>>()
for (const document of gcpDocuments) {
  for (const method of document.methods) {
    for (const c of [
      compile(document, method, "api", method.template),
      ...(method.media ?? []).map((m) => compile(document, method, m.kind, m.template)),
    ]) {
      const key = `${document.api} ${method.httpMethod} ${c.segments.length}`
      const list = index.get(key) ?? []
      list.push(c)
      index.set(key, list)
    }
  }
}

/** Whether every template segment is a literal or a `{name}`, as the matcher reads it; `decisions.test.ts` checks the pin. */
export const templateProblems = (): ReadonlyArray<string> =>
  [...index.values()].flat().flatMap((c) =>
    c.segments.flatMap((s) => ("literal" in s && /[{}:]/.test(s.literal) ? [`${c.method.id}: ${s.literal}`] : [])),
  )

/** Storage has no `:verb`; every other API does. */
const hasVerbs = (api: GcpApi): boolean => api !== "storage"

/** What a matched request reads: the method, which of its paths it matched, and each variable's decoded value. */
export interface GcpMatch {
  readonly document: GcpDocument
  readonly method: GcpMethod
  readonly kind: Compiled["kind"]
  /** The template's segments with the request's values, in order. */
  readonly segments: ReadonlyArray<{ readonly literal: string } | { readonly variable: string; readonly value: string }>
  /** The decoded path after the version segment, without the verb. */
  readonly resourcePath: string
}

const matchOne = (c: Compiled, segments: ReadonlyArray<string>, verb: string | undefined, api: GcpApi): GcpMatch["segments"] | undefined => {
  if (c.verb !== verb) return undefined
  const out: Array<{ readonly literal: string } | { readonly variable: string; readonly value: string }> = []
  for (const [i, s] of c.segments.entries()) {
    const value = segments[i]
    if (value === undefined) return undefined
    if ("literal" in s) {
      if (s.literal !== value) return undefined
      out.push(s)
    } else {
      if (value === "" || (hasVerbs(api) && value.includes(":"))) return undefined
      if (value.includes("/") && !(api === "storage" && objectNames.has(s.variable))) return undefined
      out.push({ variable: s.variable, value })
    }
  }
  return out
}

/** Literal beats variable at the first segment where two matches differ: positive when `a` wins. */
const literalOrder = (a: GcpMatch["segments"], b: GcpMatch["segments"]): number => {
  for (const [i, x] of a.entries()) {
    const y = b[i]
    const xl = "literal" in x
    const yl = y !== undefined && "literal" in y
    if (xl !== yl) return xl ? 1 : -1
  }
  return 0
}

const caught = <A>(f: () => A): Result.Result<A, Unclassified> => {
  try {
    return Result.succeed(f())
  } catch (error) {
    if (error instanceof Refusal) return Result.fail(unclassified(error.code, error.message))
    throw error
  }
}

/** The request line as the gate reads it: host row, query and the one method it names. */
export interface GcpRequestLine {
  readonly host: string
  readonly row: GcpHost
  readonly query: ReadonlyMap<string, ReadonlyArray<string>>
  readonly match: GcpMatch
}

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
export const queryValue = (line: GcpRequestLine, name: string): Result.Result<string | undefined, Unclassified> => {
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

/** The host, query and method of a call, or why the gate cannot place it. */
export const readRequestLine = (call: { readonly method: string; readonly url: string }): Result.Result<GcpRequestLine, Unclassified> =>
  Result.flatMap(
    caught(() => parseCallUrl(call.url)),
    ({ host, path, query }): Result.Result<GcpRequestLine, Unclassified> => {
      const row = gcpHost(host)
      if (row === undefined) return Result.fail(unclassified("host", `${host} is not on the Google host table`))
      const parsed = queryPairs(query)
      if (parsed === undefined) return Result.fail(unclassified("bad-encoding", "a query url.ParseQuery refuses, or a name that is not UTF-8"))
      const read = systemParameters(parsed)
      if (Result.isFailure(read)) return Result.fail(read.failure)
      const pairs = read.success
      for (const name of pairs.keys()) {
        if (queryAuthentication.has(name.toLowerCase())) return Result.fail(unclassified("query-authentication", `the query carries ${name}`))
      }
      if (hasVerbs(row.api) && /%3a/i.test(path)) return Result.fail(unclassified("bad-encoding", "an encoded : in the path"))
      return Result.flatMap(
        // The proxy passes an encoded `/` inside one segment on Storage only; the matcher keeps it to object names.
        caught(() => pathSegments(path, row.api === "storage")),
        (decoded): Result.Result<GcpRequestLine, Unclassified> => {
          const { segments, verb } = hasVerbs(row.api) ? splitVerb(decoded) : { segments: decoded, verb: undefined }
          const method = call.method.toUpperCase()
          const matches = (index.get(`${row.api} ${method} ${segments.length}`) ?? []).flatMap((c): ReadonlyArray<GcpMatch> => {
            const m = matchOne(c, segments, verb, row.api)
            return m === undefined
              ? []
              : [{ document: c.document, method: c.method, kind: c.kind, segments: m, resourcePath: resourcePathOf(c, segments) }]
          })
          const best = matches.find((m) => matches.every((o) => o === m || literalOrder(m.segments, o.segments) > 0))
          if (best === undefined && segments.some((s) => s.includes("/"))) {
            return Result.fail(unclassified("bad-encoding", "an encoded / outside a Storage object name"))
          }
          if (best === undefined) {
            const [a, b] = matches
            return Result.fail(
              a === undefined || b === undefined
                ? unclassified("no-method", `no ${row.api} method of the vendored documents matches ${method} ${path}`)
                : unclassified("ambiguous", `${a.method.id} and ${b.method.id} both match ${method} ${path}`),
            )
          }
          return Result.succeed({ host, row, query: pairs, match: best })
        },
      )
    },
  )

/** The path after the version segment and any prefix before it (`upload`, `storage/v1`), without the verb. */
const resourcePathOf = (c: Compiled, segments: ReadonlyArray<string>): string => {
  const version = c.segments.findIndex((s) => "literal" in s && s.literal === c.document.version)
  return segments.slice(version + 1).join("/")
}

/** Each variable's value by name. */
export const variables = (match: GcpMatch): ReadonlyMap<string, string> =>
  new Map(match.segments.flatMap((s): ReadonlyArray<readonly [string, string]> => ("variable" in s ? [[s.variable, s.value]] : [])))
