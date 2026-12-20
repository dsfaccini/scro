/**
 * Matches a request path against the REST route table.
 *
 * - A template segment is a literal, a parameter (one segment), or a greedy
 *   parameter that spans one or more segments: branch names, refs and file
 *   paths contain slashes (`git/refs/heads/feature/x`).
 * - A parameter whose schema is an integer only matches digits, so
 *   `releases/latest` never matches `releases/{release_id}`.
 * - A segment that held `%2F` (a `/` after decoding) only binds a greedy
 *   parameter, or a one-segment parameter that names a label or an environment:
 *   both names may hold a `/`, and `gh` percent-encodes it. Anywhere else GitHub
 *   may split it where scro does not.
 * - When several templates match, the one with a literal earliest wins, as in
 *   GitHub's router (`/orgs/{org}/actions/variables` beats
 *   `/orgs/{org}/{security_product}/{enablement}`). Templates that rank equal
 *   all count: the classifier emits the actions of each, so the strictest
 *   reading decides.
 */
import type { Method } from "./canonical"
import { integerPathParams, type RestOperation, restOperations } from "./rest-routes.gen"
import { unpublishedOperations } from "./rest-routes-unpublished"

/** Every route the classifier knows: GitHub's published ones and the few it serves unpublished. */
export const routeOperations: ReadonlyArray<RestOperation> = [...restOperations, ...unpublishedOperations]

/** Parameters that may span several path segments. */
const greedyParams = new Set(["path", "ref", "branch", "basehead", "dir", "tag"])
const integerParams = new Set(integerPathParams)

type TemplateSegment =
  | { readonly kind: "literal"; readonly value: string }
  | { readonly kind: "param"; readonly name: string; readonly integer: boolean; readonly slash: boolean }
  | { readonly kind: "greedy"; readonly name: string }

interface CompiledOperation {
  readonly operation: RestOperation
  readonly segments: ReadonlyArray<TemplateSegment>
}

export interface RouteMatch {
  readonly operation: RestOperation
  /** Percent-decoded parameter values; a greedy value joins its segments with `/`. */
  readonly params: ReadonlyMap<string, string>
}

/** A one-segment parameter whose value may hold an encoded `/`: a label name or an environment name. */
const takesSlash = (param: string, previous: string | undefined): boolean =>
  param === "environment_name" || (param === "name" && previous === "labels")

const compile = (path: string): ReadonlyArray<TemplateSegment> => {
  const segments = path.split("/").filter((s) => s !== "")
  return segments.map((segment, index): TemplateSegment => {
    const param = /^\{(\w+)\}$/.exec(segment)?.[1]
    if (param === undefined) return { kind: "literal", value: segment }
    if (greedyParams.has(param)) return { kind: "greedy", name: param }
    return { kind: "param", name: param, integer: integerParams.has(param), slash: takesSlash(param, segments[index - 1]) }
  })
}

const byMethod = new Map<string, Array<CompiledOperation>>()
for (const operation of routeOperations) {
  const key = `${operation.host ?? "api.github.com"} ${operation.method}`
  const list = byMethod.get(key) ?? []
  list.push({ operation, segments: compile(operation.path) })
  byMethod.set(key, list)
}

const matchFrom = (
  template: ReadonlyArray<TemplateSegment>,
  ti: number,
  path: ReadonlyArray<string>,
  pi: number,
  params: Map<string, string>,
): boolean => {
  const segment = template[ti]
  if (segment === undefined) return pi === path.length
  const value = path[pi]
  if (value === undefined) return false
  switch (segment.kind) {
    case "literal":
      return value === segment.value && matchFrom(template, ti + 1, path, pi + 1, params)
    case "param":
      if (value.includes("/") && !segment.slash) return false
      if (segment.integer && !/^[0-9]{1,15}$/.test(value)) return false
      params.set(segment.name, value)
      return matchFrom(template, ti + 1, path, pi + 1, params)
    case "greedy":
      for (let end = pi + 1; end <= path.length; end++) {
        params.set(segment.name, path.slice(pi, end).join("/"))
        if (matchFrom(template, ti + 1, path, end, params)) return true
      }
      return false
  }
}

const weight = { literal: 2, param: 1, greedy: 0 } as const

/** Negative when `a` outranks `b`. */
const compareRank = (a: ReadonlyArray<TemplateSegment>, b: ReadonlyArray<TemplateSegment>): number => {
  for (let i = 0; i < Math.max(a.length, b.length); i++) {
    const x = a[i]
    const y = b[i]
    if (x === undefined) return 1
    if (y === undefined) return -1
    const d = weight[y.kind] - weight[x.kind]
    if (d !== 0) return d
  }
  return 0
}

/** The best-ranked operations whose template matches; `HEAD` matches `GET` routes. */
export const matchRoute = (
  host: string,
  method: Method,
  segments: ReadonlyArray<string>,
): ReadonlyArray<RouteMatch> => {
  const candidates: Array<{ readonly compiled: CompiledOperation; readonly params: Map<string, string> }> = []
  for (const compiled of byMethod.get(`${host} ${method === "HEAD" ? "GET" : method}`) ?? []) {
    const params = new Map<string, string>()
    if (matchFrom(compiled.segments, 0, segments, 0, params)) candidates.push({ compiled, params })
  }
  const best = candidates.reduce<ReadonlyArray<TemplateSegment> | undefined>(
    (top, c) =>
      top === undefined || compareRank(c.compiled.segments, top) < 0 ? c.compiled.segments : top,
    undefined,
  )
  return candidates
    .filter((c) => best !== undefined && compareRank(c.compiled.segments, best) === 0)
    .map((c) => ({ operation: c.compiled.operation, params: c.params }))
}
