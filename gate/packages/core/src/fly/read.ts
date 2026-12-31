/**
 * How the Fly gate reads an authorize call (`docs/design/fly.md` §5.4, §6.2):
 * its host, its path against the Machines API's templates and the hand rows,
 * its query and its headers.
 *
 * - **URL:** `https://{host}{path}` (`parseCallUrl`); the path decodes once,
 *   as the proxy's allowlist decodes it (`pathSegments`). An encoded `/`
 *   stays only inside a Machine's metadata key or a Postgres name, which
 *   `fly-go` escapes with `url.PathEscape`. On `registry.fly.io` one trailing
 *   `/` is read away, since the registry API ends `/v2/` and
 *   `/blobs/uploads/` with one.
 * - **Match:** a template's `{name}` takes one decoded segment and a literal
 *   must equal it; at each depth a literal wins over a parameter.
 * - **Query:** each pair decoded once, a raw `+` read as a space, as Go's
 *   `url.Values` writes it. Each name must be a query parameter of the
 *   Machines operation or one `fly-go`'s flaps sends there that the OpenAPI
 *   lacks (`flapsQuery`); the hand rows take only the names they list.
 * - **Headers:** the declared headers (`flyDeclaredHeaders`) only on the
 *   routes that take them; no `content-encoding`.
 *
 * Every refusal names the rule and the member, never a value.
 */
import { Result } from "effect"
import type { AuthorizeRequest } from "../authorize-request"
import { Refusal } from "../aws/read/refusal"
import { parseCallUrl, parseQuery, pathSegments } from "../aws/read/url"
import type { Unclassified } from "../gate-module"
import type { FlyOperation } from "./model"
import { flyModel } from "./models.gen"
import { type HandRow, registryRows, restRows, webRows } from "./operation-actions"

export const flyApiHost = "api.fly.io"
export const flyMachinesHost = "api.machines.dev"
export const flyRegistryHost = "registry.fly.io"
export const flyWebHost = "fly.io"

/** The hosts the gate serves (§4). */
export const flyHosts: ReadonlyArray<string> = [flyApiHost, flyMachinesHost, flyRegistryHost, flyWebHost]

/**
 * The gate's declared headers (§5.4), the names of
 * `proxy/docs/testdata/fly_headers.json`: the proxy forwards them, sends them
 * on the authorize call and covers them in the request hash (C5).
 */
export const flyDeclaredHeaders: ReadonlyArray<string> = ["content-range", "fly-force-instance-id", "fly-machine-lease-nonce"]

export const unclassified = (code: string, message: string): Unclassified => ({ code, message })

export class FlyRefusal {
  readonly _tag = "FlyRefusal"
  constructor(
    readonly code: string,
    readonly message: string,
  ) {}
}

/** Throws the refusal; `classifyFlyCall` returns it as `Unclassified`. */
export const refuse = (code: string, message: string): never => {
  throw new FlyRefusal(code, message)
}

/** Runs `f`, turning either reader's refusal into `Unclassified`. */
export const caught = <A>(f: () => A): Result.Result<A, Unclassified> => {
  try {
    return Result.succeed(f())
  } catch (error) {
    if (error instanceof FlyRefusal || error instanceof Refusal) return Result.fail(unclassified(error.code, error.message))
    throw error
  }
}

/** What the classifier reads of an authorize call. `body_streamed` is set on a stream route's call (§7). */
export type FlyCall = Pick<
  AuthorizeRequest,
  "method" | "url" | "headers" | "body_b64" | "body_truncated" | "body_preview_limit"
> & { readonly body_streamed?: boolean }

// ---------------------------------------------------------------- templates

type Segment = { readonly literal: string } | { readonly param: string }

const parseTemplate = (template: string): ReadonlyArray<Segment> =>
  template
    .slice(1)
    .split("/")
    .map((s) => {
      const p = /^\{([A-Za-z0-9_-]+)\}$/.exec(s)?.[1]
      return p === undefined ? { literal: s } : { param: p }
    })

interface Route<R> {
  readonly route: R
  readonly segments: ReadonlyArray<Segment>
}

/** The routes whose template matches, a literal winning over a parameter at the first segment where two differ. */
const matchRoutes = <R>(routes: ReadonlyArray<Route<R>>, segments: ReadonlyArray<string>): { readonly route: R; readonly params: Readonly<Record<string, string>> } | undefined => {
  const walk = (candidates: ReadonlyArray<Route<R>>, depth: number, params: Record<string, string>): { readonly route: R; readonly params: Readonly<Record<string, string>> } | undefined => {
    if (depth === segments.length) {
      const done = candidates.find((c) => c.segments.length === depth)
      return done === undefined ? undefined : { route: done.route, params }
    }
    const value = segments[depth] ?? ""
    const live = candidates.filter((c) => c.segments.length > depth)
    const literal = live.filter((c) => {
      const s = c.segments[depth]
      return s !== undefined && "literal" in s && s.literal === value
    })
    if (literal.length > 0) {
      const found = walk(literal, depth + 1, params)
      if (found !== undefined) return found
    }
    const param = live.filter((c) => {
      const s = c.segments[depth]
      return s !== undefined && "param" in s
    })
    if (param.length === 0) return undefined
    const byName = new Map<string, Array<Route<R>>>()
    for (const c of param) {
      const s = c.segments[depth]
      const name = s !== undefined && "param" in s ? s.param : ""
      byName.set(name, [...(byName.get(name) ?? []), c])
    }
    for (const [name, group] of byName) {
      const found = walk(group, depth + 1, { ...params, [name]: value })
      if (found !== undefined) return found
    }
    return undefined
  }
  return walk(routes, 0, {})
}

/** One method's routes, by host, built once. */
const routeTable = <R>(rows: ReadonlyArray<R>, methodsOf: (r: R) => ReadonlyArray<string>, templateOf: (r: R) => string): ReadonlyMap<string, ReadonlyArray<Route<R>>> => {
  const out = new Map<string, Array<Route<R>>>()
  for (const r of rows) for (const m of methodsOf(r)) out.set(m, [...(out.get(m) ?? []), { route: r, segments: parseTemplate(templateOf(r)) }])
  return out
}

const machinesByMethod = routeTable(
  flyModel.operations,
  (o) => [o.method],
  (o) => o.template,
)
const restByMethod = routeTable(
  restRows,
  (r) => r.methods,
  (r) => r.template,
)
const webByMethod = routeTable(
  webRows,
  (r) => r.methods,
  (r) => r.template,
)
const registryByMethod = routeTable(
  registryRows,
  (r) => r.methods,
  (r) => r.template,
)

/** The path parameters whose value may hold an encoded `/`. */
const encodedSlashParams: ReadonlySet<string> = new Set(["key", "database_name", "username", "extension_name", "database", "user", "extension"])

// ---------------------------------------------------------------- the call

export type FlyMatch =
  | { readonly kind: "machines"; readonly operation: FlyOperation; readonly params: Readonly<Record<string, string>> }
  | { readonly kind: "rest"; readonly row: HandRow; readonly params: Readonly<Record<string, string>> }
  | { readonly kind: "registry"; readonly row: HandRow; readonly params: Readonly<Record<string, string>> }
  | { readonly kind: "graphql" }

export interface FlyRequest {
  readonly host: string
  readonly method: string
  readonly match: FlyMatch
  readonly query: ReadonlyMap<string, string>
  readonly headers: ReadonlyMap<string, string>
  /** The canonical URL the intent shows: the call's own. */
  readonly url: string
}

const readQuery = (raw: string | undefined, takes: (name: string) => boolean): ReadonlyMap<string, string> => {
  const out = new Map<string, string>()
  if (raw === undefined || raw === "") return out
  for (const { name, value } of parseQuery(raw.replaceAll("+", "%20"))) {
    if (!takes(name)) refuse("unknown-member", `the route takes no query parameter ${name}`)
    out.set(name, value)
  }
  return out
}

/**
 * The registry's query parameters: a blob upload's `digest`, a mount's
 * `mount` and `from`, a tag list's paging, and on an upload session the
 * `_state` that `registry.fly.io` puts in each `Location` it answers, opaque
 * upload state the registry signs.
 */
const registryQuery: Readonly<Record<string, ReadonlyArray<string>>> = {
  "scro:registry-upload-start": ["digest", "from", "mount"],
  "scro:registry-upload-status": ["_state"],
  "scro:registry-upload": ["_state", "digest"],
  "scro:registry-upload-cancel": ["_state"],
  "scro:registry-tags": ["last", "n"],
  "scro:registry-catalog": ["last", "n"],
}

/**
 * Query parameters `fly-go`'s flaps client sends that the Machines OpenAPI
 * does not list, read in `fly-go` at the commit flyctl v0.5.21 pins:
 * `CreateApp` sends `?wait=true` (`flaps_apps.go`), `Destroy` `kill`,
 * `Restart` `force_stop` (`flaps_machines.go`), and the secrets and secret
 * key calls the `version` they need at least (`flaps_secrets.go`,
 * `flaps_secretkeys.go`), where the OpenAPI names `min_version`.
 */
const flapsQuery: Readonly<Record<string, ReadonlyArray<string>>> = {
  Apps_create: ["wait"],
  Machines_delete: ["kill"],
  Machines_restart: ["force_stop"],
  Secrets_list: ["version"],
  Secret_get: ["version"],
  Secretkeys_list: ["version"],
  Secretkey_get: ["version"],
  Secretkey_encrypt: ["version"],
  Secretkey_decrypt: ["version"],
  Secretkey_sign: ["version"],
  Secretkey_verify: ["version"],
}

/** The REST rows' query parameters (`fly-go` `resource_logs.go`, `uiex` `organizations.go`, `releases.go` and `billing.go`). */
const restQuery: Readonly<Record<string, ReadonlyArray<string>>> = {
  "scro:logs": ["instance", "next_token", "region"],
  "scro:organizations": ["admin"],
  "scro:app-releases": ["limit"],
  "scro:releases-current": ["org"],
  "scro:org-billing-usage": ["group_by", "start_date", "end_date", "service", "app", "sprite"],
}

const declaredOn = (m: FlyMatch, name: string): boolean => {
  if (name === "content-range") return m.kind === "registry" && m.row.streamed === true
  return m.kind === "machines"
}

const readHeaders = (headers: Readonly<Record<string, string>>, m: FlyMatch): ReadonlyMap<string, string> => {
  const out = new Map<string, string>()
  for (const [raw, value] of Object.entries(headers)) {
    const name = raw.toLowerCase()
    if (out.has(name)) refuse("repeated-name", `the header ${name} appears twice`)
    out.set(name, value)
    if (name === "content-encoding") refuse("content-encoding", "a Content-Encoding on a Fly.io host")
    if (flyDeclaredHeaders.includes(name) && !declaredOn(m, name)) refuse("header", `the route takes no header ${name}`)
  }
  return out
}

const matchPath = (host: string, method: string, path: string): FlyMatch => {
  if (host === flyApiHost && path === "/graphql") {
    if (method !== "POST") return refuse("no-operation", `${method} /graphql: Fly's GraphQL takes POST`)
    return { kind: "graphql" }
  }
  const trimmed = host === flyRegistryHost && path.length > 1 && path.endsWith("/") ? path.slice(0, -1) : path
  const segments = pathSegments(trimmed, true)
  if (host === flyMachinesHost) {
    const found = matchRoutes(machinesByMethod.get(method) ?? [], segments)
    if (found !== undefined) {
      checkSlashes(found.params)
      return { kind: "machines", operation: found.route, params: found.params }
    }
  } else if (host === flyWebHost) {
    const found = matchRoutes(webByMethod.get(method) ?? [], segments)
    if (found !== undefined) {
      checkSlashes(found.params)
      return { kind: "rest", row: found.route, params: found.params }
    }
  } else {
    const found = matchRoutes((host === flyApiHost ? restByMethod : registryByMethod).get(method) ?? [], segments)
    if (found !== undefined) {
      checkSlashes(found.params)
      return host === flyApiHost ? { kind: "rest", row: found.route, params: found.params } : { kind: "registry", row: found.route, params: found.params }
    }
  }
  return refuse("no-operation", `no Fly.io route is ${method} ${trimmed}`)
}

const checkSlashes = (params: Readonly<Record<string, string>>): void => {
  for (const [name, value] of Object.entries(params)) {
    if (value.includes("/") && !encodedSlashParams.has(name)) refuse("bad-encoding", `an encoded / in ${name}`)
  }
}

/** The call's host, route, query and headers (§6.2). */
export const readFlyRequest = (call: FlyCall): FlyRequest => {
  const { host, path, query } = parseCallUrl(call.url)
  if (!flyHosts.includes(host)) return refuse("host", `the gate fly serves no host ${host}`)
  const method = call.method
  const match = matchPath(host, method, path)
  const takes =
    match.kind === "machines"
      ? (n: string) => (match.operation.query ?? []).includes(n) || (flapsQuery[match.operation.id] ?? []).includes(n)
      : match.kind === "rest"
        ? (n: string) => (restQuery[match.row.id] ?? []).includes(n)
        : match.kind === "registry"
          ? (n: string) => (registryQuery[match.row.id] ?? []).includes(n)
          : () => false
  return { host, method, match, query: readQuery(query, takes), headers: readHeaders(call.headers, match), url: call.url }
}
