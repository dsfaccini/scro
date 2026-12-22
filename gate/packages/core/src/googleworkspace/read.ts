/**
 * How the Google Workspace gate reads an authorize call's URL: the API the
 * host and path name, the path as the proxy process's allowlist decodes it,
 * and the one method whose template matches.
 *
 * - Hosts: `gmail.googleapis.com`, and `www.googleapis.com` where the path
 *   starts with a Drive or Calendar template's literals.
 * - Path: each segment percent-decoded once by the AWS reader's
 *   `pathSegments`: no empty or dot segment, no encoded `/`, `\`, `.` or
 *   `%`, no control character, raw space or non-ASCII byte. An encoded `:`
 *   is refused on Gmail and Drive, whose methods end in `:verb`. Calendar
 *   has no verbs, and its sharing rule ids hold a `:`.
 * - Templates: the `:verb` is split off the last segment first, and must
 *   equal the method's; `{name}` is one segment; a literal matches exactly.
 *   Where two methods match, a literal beats a variable at the first segment
 *   they differ in.
 * - Query: as `../gcp/query.ts` reads it.
 */
import { Result } from "effect"
import { Refusal } from "../aws/read/refusal"
import { parseCallUrl, pathSegments } from "../aws/read/url"
import type { Unclassified } from "../gate-module"
import { type CallQuery, readCallQuery, unclassified } from "../gcp/query"
import { type WorkspaceDocument, type WorkspaceDocumentName, type WorkspaceMethod, type WorkspaceUploadPath } from "./model"
import { workspaceDocuments } from "./models.gen"

export const workspaceGmailHost = "gmail.googleapis.com"
export const workspaceApisHost = "www.googleapis.com"

/** The hosts whose requests the gate classifies. `www.googleapis.com` serves other APIs too, which no method matches. */
export const workspaceHosts: ReadonlyArray<string> = [workspaceGmailHost, workspaceApisHost]

type Segment = { readonly literal: string } | { readonly variable: string }

interface Compiled {
  readonly document: WorkspaceDocument
  readonly method: WorkspaceMethod
  /** `api` for the method's template, else the upload path it matched. */
  readonly kind: "api" | WorkspaceUploadPath["kind"]
  readonly segments: ReadonlyArray<Segment>
  readonly verb: string | undefined
}

/** Splits `/a/b:verb` into its segments and verb. */
const splitVerb = (segments: ReadonlyArray<string>): { readonly segments: ReadonlyArray<string>; readonly verb: string | undefined } => {
  const last = segments.at(-1)
  const colon = last === undefined ? -1 : last.indexOf(":")
  if (last === undefined || colon < 0) return { segments, verb: undefined }
  return { segments: [...segments.slice(0, -1), last.slice(0, colon)], verb: last.slice(colon + 1) }
}

const compile = (document: WorkspaceDocument, method: WorkspaceMethod, kind: Compiled["kind"], template: string): Compiled => {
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

const hasVerbs = (document: WorkspaceDocumentName): boolean => document !== "calendar.v3"

/** Every template of the pinned documents, by host, HTTP method and segment count. */
const index = new Map<string, Array<Compiled>>()
for (const document of workspaceDocuments) {
  for (const method of document.methods) {
    for (const c of [compile(document, method, "api", method.template), ...(method.uploads ?? []).map((u) => compile(document, method, u.kind, u.template))]) {
      const key = `${document.host} ${method.httpMethod} ${c.segments.length}`
      index.set(key, [...(index.get(key) ?? []), c])
    }
  }
}

/** Each template segment the matcher cannot read: neither a plain literal nor `{name}`. */
export const workspaceTemplateProblems = (): ReadonlyArray<string> =>
  [...index.values()].flat().flatMap((c) => c.segments.flatMap((s) => ("literal" in s && /[{}:]/.test(s.literal) ? [`${c.method.id}: ${s.literal}`] : [])))

/** The one method a request names, and its path values. */
export interface WorkspaceRequestLine {
  readonly document: WorkspaceDocumentName
  readonly method: WorkspaceMethod
  readonly kind: Compiled["kind"]
  readonly query: CallQuery
  /** Each path variable's decoded value by name. */
  readonly variables: ReadonlyMap<string, string>
  /** What the path names after the API's version, such as `files/f1/permissions`. */
  readonly resource: string
}

const caught = <A>(f: () => A): Result.Result<A, Unclassified> => {
  try {
    return Result.succeed(f())
  } catch (error) {
    if (error instanceof Refusal) return Result.fail(unclassified(error.code, error.message))
    throw error
  }
}

interface Matched {
  readonly compiled: Compiled
  readonly values: ReadonlyArray<string>
}

const matchOne = (c: Compiled, decoded: ReadonlyArray<string>): Matched | undefined => {
  const { segments: values, verb } = hasVerbs(c.document.name) ? splitVerb(decoded) : { segments: decoded, verb: undefined }
  if (c.verb !== verb) return undefined
  const fits = c.segments.every((s, i) => {
    const value = values[i]
    if (value === undefined || value === "") return false
    return "literal" in s ? s.literal === value : !(hasVerbs(c.document.name) && value.includes(":"))
  })
  return fits ? { compiled: c, values } : undefined
}

/** Whether `a` beats `b`: a literal at the first segment where one has a literal and the other a variable. */
const beats = (a: Compiled, b: Compiled): boolean => {
  const first = a.segments.findIndex((s, i) => {
    const other = b.segments[i]
    return other !== undefined && "literal" in s !== "literal" in other
  })
  const at = a.segments[first]
  return at !== undefined && "literal" in at
}

const versionLiteral = /^v[0-9]+$/

/** The method a call names, or why the gate cannot place it. */
export const readWorkspaceLine = (call: { readonly method: string; readonly url: string }): Result.Result<WorkspaceRequestLine, Unclassified> =>
  Result.gen(function* () {
    const { host, path, query } = yield* caught(() => parseCallUrl(call.url))
    if (!workspaceHosts.includes(host)) return yield* Result.fail(unclassified("host", `${host} is not a host of the Google Workspace gate`))
    const read = yield* readCallQuery(query)
    const decoded = yield* caught(() => pathSegments(path, false))
    const method = call.method.toUpperCase()
    const matches = (index.get(`${host} ${method} ${decoded.length}`) ?? []).flatMap((c) => matchOne(c, decoded) ?? [])
    const best = matches.find((m) => matches.every((o) => o === m || beats(m.compiled, o.compiled)))
    if (best === undefined) {
      return yield* Result.fail(unclassified("no-method", `no method of the Gmail, Drive or Calendar API that scro reads matches ${method} ${path}\nCheck the path. If it is right, hand the step to the person.`))
    }
    const { compiled, values } = best
    if (hasVerbs(compiled.document.name) && /%3a/i.test(path)) return yield* Result.fail(unclassified("bad-encoding", "an encoded : in the path\nSend the : as it is."))
    const version = compiled.segments.findIndex((s) => "literal" in s && versionLiteral.test(s.literal))
    return {
      document: compiled.document.name,
      method: compiled.method,
      kind: compiled.kind,
      query: read,
      variables: new Map(
        compiled.segments.flatMap((s, i): ReadonlyArray<readonly [string, string]> => {
          const value = values[i]
          return "variable" in s && value !== undefined ? [[s.variable, value]] : []
        }),
      ),
      resource: `${values.slice(version + 1).join("/")}${compiled.verb === undefined ? "" : `:${compiled.verb}`}`,
    }
  })
