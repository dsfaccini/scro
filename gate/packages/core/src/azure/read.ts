/**
 * How the Azure gate reads an authorize call's request line: the host, the
 * path as the proxy process's allowlist decodes it, the query, and on
 * Resource Manager the RBAC operation the path and method name.
 *
 * - Azure reads paths in any case, so subscription, resource group, vault
 *   and resource are lower case here, and every table is matched in lower
 *   case. The operation keeps the request's spelling, for display.
 * - The last `/providers/` segment decides the operation: what stands before
 *   it is the scope the resource extends.
 * - A path outside `/subscriptions`, `/providers` and `/tenants` names no
 *   resource, such as `/batch`, whose body carries other requests: refused.
 */
import { Result } from "effect"
import type { AuthorizeRequest } from "../authorize-request"
import { Refusal } from "../aws/read/refusal"
import { parseCallUrl, plainPath, readPath } from "../aws/read/url"
import type { Unclassified } from "../gate-module"

export const azureArmHost = "management.azure.com"

const vaultHost = /^([a-z][a-z0-9-]{1,22}[a-z0-9])\.vault\.azure\.net$/

export const guidPattern = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/
/** A resource group's name, in lower case: 1 to 90 letters, digits, `-`, `_`, `.` and parentheses. */
export const resourceGroupPattern = /^[-\p{L}\p{N}_.()]{1,90}$/u
const namespacePattern = /^[a-z0-9-]+(?:\.[a-z0-9-]+)+$/

export const unclassified = (code: string, message: string): Unclassified => ({ code, message })
const refuse = (code: string, message: string): Result.Result<never, Unclassified> => Result.fail(unclassified(code, message))

/** Parameters that carry a token or a shared access signature, as the proxy process's `queryAuth`. */
const queryCredentials: ReadonlySet<string> = new Set(["access_token", "sig", "skoid", "sktid", "skt", "ske", "sks", "skv"])
const methodOverrides: ReadonlySet<string> = new Set(["x-http-method-override", "x-http-method", "x-method-override"])

export interface AzureRequestLine {
  /** Upper case. */
  readonly method: string
  /** The vault a Key Vault host names; absent on Resource Manager. */
  readonly vault?: string
  readonly segments: ReadonlyArray<string>
  /** Each parameter once, its name in lower case. */
  readonly query: ReadonlyMap<string, string>
  readonly url: string
}

const readQuery = (raw: string | undefined): Result.Result<ReadonlyMap<string, string>, Unclassified> => {
  const query = new Map<string, string>()
  if (raw === undefined || raw === "") return Result.succeed(query)
  for (const pair of raw.split("&")) {
    const eq = pair.indexOf("=")
    let name: string
    let value: string
    try {
      name = decodeURIComponent((eq < 0 ? pair : pair.slice(0, eq)).replaceAll("+", " ")).toLowerCase()
      value = eq < 0 ? "" : decodeURIComponent(pair.slice(eq + 1).replaceAll("+", " "))
    } catch {
      return refuse("bad-query", "scro cannot decode its query\nSend the query percent-encoded.")
    }
    if (queryCredentials.has(name)) {
      return refuse("query-credential", `its query carries a credential (${name})\nSend it without one; scro attaches the credential.`)
    }
    if (query.has(name)) return refuse("repeated-query", "its query names a parameter twice\nSend each parameter once.")
    query.set(name, value)
  }
  return Result.succeed(query)
}

export const readAzureRequestLine = (call: Pick<AuthorizeRequest, "method" | "url" | "headers">): Result.Result<AzureRequestLine, Unclassified> => {
  for (const name of Object.keys(call.headers).map((n) => n.toLowerCase())) {
    if (name.startsWith("x-ms-authorization")) {
      return refuse("auxiliary-token", `it carries the header ${name}, which holds more tokens\nSend it without that header.`)
    }
    if (methodOverrides.has(name)) return refuse("method-override", `it carries the header ${name}, which changes its method\nSend it with the method it means.`)
    if (name === "content-encoding") return refuse("content-encoding", "its body is compressed\nSend it uncompressed.")
  }
  let parsed: ReturnType<typeof parseCallUrl>
  try {
    parsed = parseCallUrl(call.url)
  } catch (error) {
    if (error instanceof Refusal) return refuse(error.code, error.message)
    throw error
  }
  const { host, path, query: rawQuery } = parsed
  const vault = vaultHost.exec(host)?.[1]
  if (host !== azureArmHost && vault === undefined) {
    return refuse("unknown-host", `scro serves ${azureArmHost} and {vault}.vault.azure.net here\nUse one of them.`)
  }
  const segments = readPath(path, false)
  if (Result.isFailure(segments)) return Result.fail(segments.failure)
  const query = readQuery(rawQuery)
  if (Result.isFailure(query)) return Result.fail(query.failure)
  return Result.succeed({
    method: call.method.toUpperCase(),
    ...(vault === undefined ? {} : { vault }),
    segments: segments.success,
    query: query.success,
    url: `https://${host}${plainPath(segments.success)}${rawQuery === undefined ? "" : `?${rawQuery}`}`,
  })
}

/** Where a resource lives, in lower case; absent: the path names none. */
export interface AzureScope {
  readonly subscription?: string
  readonly resourceGroup?: string
}

/** A Resource Manager path: its scope and the resource below it. */
export interface ArmPath {
  readonly scope: AzureScope
  /** The resource below the resource group or subscription, in lower case, such as `microsoft.storage/storageaccounts/logs`; empty for the scope itself. */
  readonly resource: string
  /** The resource type as written, such as `Microsoft.Storage/storageAccounts`. */
  readonly type: string
  /** A last segment with no name after it: a collection on a read, the operation on a `POST`. */
  readonly tail: string | undefined
}

/** The path below its subscription and resource group, without a leading `providers`. */
const below = (segments: ReadonlyArray<string>, from: number): string => {
  const rest = segments.slice(from)
  return (rest[0]?.toLowerCase() === "providers" ? rest.slice(1) : rest).join("/").toLowerCase()
}

const sent = "\nSend the resource's full id, such as /subscriptions/{id}/resourceGroups/{name}/providers/{type}/{name}."

/** Reads a resource id's segments; a resource id in a body is read by the same rules. */
export const readArmPath = (segments: ReadonlyArray<string>): Result.Result<ArmPath, Unclassified> => {
  const low = segments.map((s) => s.toLowerCase())
  const [root] = low
  if (root !== "subscriptions" && root !== "providers" && root !== "tenants") {
    return refuse("no-resource", "its path names no Azure resource, and scro does not read requests that carry other requests\nSend each request on its own.")
  }
  const scope: { subscription?: string; resourceGroup?: string } = {}
  let from = 0
  if (root === "subscriptions" && low[1] !== undefined) {
    if (!guidPattern.test(low[1])) return refuse("bad-subscription", `its path names no subscription id${sent}`)
    scope.subscription = low[1]
    from = 2
    if (low[2] === "resourcegroups" && low[3] !== undefined) {
      if (!resourceGroupPattern.test(low[3])) return refuse("bad-resource-group", `its path names no resource group scro can read${sent}`)
      scope.resourceGroup = low[3]
      from = 4
    }
  }
  const last = low.lastIndexOf("providers")
  const namespace = last < 0 ? undefined : segments[last + 1]
  if (last >= 0 && namespace === undefined) {
    return Result.succeed({ scope, resource: "", type: "Microsoft.Resources", tail: "providers" })
  }
  if (namespace !== undefined && !namespacePattern.test(namespace.toLowerCase())) {
    return refuse("bad-provider", `its path names no resource provider after /providers/${sent}`)
  }
  const rest = namespace === undefined ? segments : segments.slice(last + 2)
  const paired = rest.length - (rest.length % 2)
  const type = [namespace ?? "Microsoft.Resources", ...rest.slice(0, paired).filter((_, i) => i % 2 === 0)].join("/")
  const tail = rest.length % 2 === 1 ? rest.at(-1) : undefined
  const named = tail === undefined ? segments : segments.slice(0, -1)
  return Result.succeed({
    scope,
    resource: below(named, from),
    type,
    tail,
  })
}
