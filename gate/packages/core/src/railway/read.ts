/**
 * How the Railway gate reads an authorize call (`docs/design/railway.md`
 * §8.2 steps 1, 2 and 11, R§7): its route, headers, query and body.
 *
 * - **Route:** `POST https://backboard.railway.com/graphql/v2`, or `POST
 *   …/project/{projectId}/environment/{environmentId}/up`, the upload of
 *   `railway up`. Anything else is refused.
 * - **GraphQL:** `Content-Type: application/json`, with `charset=utf-8` at
 *   most; no `Content-Encoding`; no query string; a strict JSON object (no
 *   key twice, `parseStrictJson`) with `query`, and optionally `variables`
 *   (an object or null) and `operationName` (a string or null), and no
 *   other member: `extensions` could carry a persisted-query hash in place
 *   of a document. A JSON array, a batch, is refused. A body cut at 64 KiB
 *   is refused: the document and its variables are read whole.
 * - **Upload:** `Content-Type: application/gzip`; no `Content-Encoding`; the
 *   query keys `serviceId` and `message`, each at most once, nothing else.
 *   The body is never read.
 *
 * Every refusal names the rule and the member, never a value.
 */
import { Result } from "effect"
import {
  type AuthorizeRequest,
  authorizeRequestBody,
  bodyPreviewLimitOf,
  formatBodyPreviewLimit,
} from "../authorize-request"
import { parseCallUrl, parseQuery, pathSegments } from "../aws/read/url"
import { isJsonObject, parseStrictJson } from "../github/classify/json"
import { checkedId, refuse } from "./classified"
import type { RailwayGraphqlPayload } from "./graphql"

/** The one host the gate serves (§6). */
export const railwayHost = "backboard.railway.com"

/** The GraphQL route's path. */
export const railwayGraphqlPath = "/graphql/v2"

/** What the classifier reads of an authorize call. */
export type RailwayCall = Pick<
  AuthorizeRequest,
  "method" | "url" | "headers" | "body_b64" | "body_truncated" | "body_preview_limit"
>

export type RailwayRoute =
  | { readonly _tag: "Graphql"; readonly payload: RailwayGraphqlPayload }
  /** `serviceId` empty: Railway creates the service (§8.2 step 10). */
  | { readonly _tag: "Up"; readonly projectId: string; readonly environmentId: string; readonly serviceId: string }

const mediaType = (value: string | undefined): { readonly type: string; readonly params: ReadonlyArray<string> } | undefined => {
  if (value === undefined) return undefined
  const [type = "", ...params] = value.split(";").map((p) => p.trim().toLowerCase())
  return { type, params: params.filter((p) => p !== "") }
}

const header = (call: RailwayCall, name: string): string | undefined => {
  const found = Object.entries(call.headers).filter(([k]) => k.toLowerCase() === name)
  if (found.length > 1) refuse("content-type", `the header ${name} appears twice`)
  return found[0]?.[1]
}

const graphqlPayload = (call: RailwayCall, query: string | undefined): RailwayGraphqlPayload => {
  if (query !== undefined) refuse("query-string", "a GraphQL request carries no query string")
  const type = mediaType(header(call, "content-type"))
  if (type === undefined || type.type !== "application/json" || !type.params.every((p) => p === "charset=utf-8")) {
    refuse("content-type", "a GraphQL body must be application/json")
  }
  if (call.body_truncated) {
    refuse(
      "body-truncated",
      `the GraphQL body runs past the ${formatBodyPreviewLimit(call.body_preview_limit ?? bodyPreviewLimitOf("railway"))} scro reads; its document and variables are read whole`,
    )
  }
  const parsed = parseStrictJson(authorizeRequestBody(call))
  if (Result.isFailure(parsed)) return refuse("bad-json", `the body is not strict JSON: ${parsed.failure.reason}`)
  const body = parsed.success
  if (Array.isArray(body)) return refuse("graphql-batch", "a GraphQL batch: send one operation a request")
  if (!isJsonObject(body)) return refuse("graphql-body", "a GraphQL body is a JSON object")
  for (const k of Object.keys(body)) if (k !== "query" && k !== "variables" && k !== "operationName") refuse("graphql-body", `a GraphQL body takes no member ${k}`)
  const { query: document, variables, operationName } = body
  if (typeof document !== "string") return refuse("graphql-body", "query must be a string")
  if (variables !== undefined && variables !== null && !isJsonObject(variables)) return refuse("graphql-body", "variables must be an object")
  if (operationName !== undefined && operationName !== null && typeof operationName !== "string") return refuse("graphql-body", "operationName must be a string")
  return {
    query: document,
    ...(variables === undefined ? {} : { variables }),
    ...(operationName === undefined ? {} : { operationName }),
  }
}

const upRoute = (call: RailwayCall, segments: ReadonlyArray<string>, query: string | undefined): RailwayRoute => {
  const type = mediaType(header(call, "content-type"))
  if (type === undefined || type.type !== "application/gzip" || type.params.length > 0) refuse("content-type", "an upload's body must be application/gzip")
  // `url::form_urlencoded` writes a space in a message as `+`.
  const pairs = parseQuery(query === undefined ? undefined : query.replaceAll("+", "%20"))
  for (const p of pairs) if (p.name !== "serviceId" && p.name !== "message") refuse("query-string", `the upload takes no query key ${p.name}`)
  const service = pairs.find((p) => p.name === "serviceId")?.value ?? ""
  return {
    _tag: "Up",
    projectId: checkedId(segments[1] ?? "", "the upload's project"),
    environmentId: checkedId(segments[3] ?? "", "the upload's environment"),
    serviceId: service === "" ? "" : checkedId(service, "the upload's serviceId"),
  }
}

/** Reads the call's route; throws a refusal. */
export const readRailwayCall = (call: RailwayCall): RailwayRoute => {
  const { host, path, query } = parseCallUrl(call.url)
  if (host !== railwayHost) refuse("host", `${host} is not ${railwayHost}`)
  if (call.method !== "POST") refuse("no-route", `scro takes only POST on ${railwayHost}`)
  if (header(call, "content-encoding") !== undefined) refuse("content-encoding", `a Content-Encoding on ${railwayHost}`)
  const segments = pathSegments(path, false)
  if (path === railwayGraphqlPath) return { _tag: "Graphql", payload: graphqlPayload(call, query) }
  if (segments.length === 5 && segments[0] === "project" && segments[2] === "environment" && segments[4] === "up") return upRoute(call, segments, query)
  return refuse("no-route", `no Railway route scro gates is POST ${path}`)
}
