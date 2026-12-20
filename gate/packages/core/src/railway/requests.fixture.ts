/**
 * Railway requests for the classifier's tests: authorize calls built from a
 * GraphQL document or an upload, the vendored CLI documents, and variables
 * synthesised from a document's variable definitions.
 */
import { Base64Url } from "effect/encoding"
import { getNamedType, type GraphQLInputType, isEnumType, isInputObjectType, isInputType, isListType, isNonNullType, isScalarType, Kind, parse, typeFromAST } from "graphql"
import { utf8 } from "../digest"
import type { JsonObject, JsonValue } from "../github/classify/json"
import cliDocuments from "../../vendor/railway/cli-documents.json"
import { railwaySchema } from "./schema"

export const graphqlUrl = "https://backboard.railway.com/graphql/v2"

export const ids = {
  workspace: "0b1c2d3e-0000-4000-8000-00000000a001",
  project: "0b1c2d3e-0000-4000-8000-00000000b001",
  otherProject: "0b1c2d3e-0000-4000-8000-00000000b002",
  environment: "0b1c2d3e-0000-4000-8000-00000000c001",
  production: "0b1c2d3e-0000-4000-8000-00000000c002",
  service: "0b1c2d3e-0000-4000-8000-00000000d001",
  database: "0b1c2d3e-0000-4000-8000-00000000d002",
  deployment: "0b1c2d3e-0000-4000-8000-00000000e001",
  volume: "0b1c2d3e-0000-4000-8000-00000000f001",
  volumeInstance: "0b1c2d3e-0000-4000-8000-00000000f002",
  domain: "0b1c2d3e-0000-4000-8000-00000000f003",
  bucket: "0b1c2d3e-0000-4000-8000-00000000f004",
} as const

export interface Sent {
  readonly method?: string
  readonly url?: string
  readonly headers?: Readonly<Record<string, string>>
  /** A string is sent as is; anything else as JSON. */
  readonly body?: string | JsonValue
  readonly truncated?: boolean
}

export const call = (sent: Sent) => {
  const text = sent.body === undefined ? "" : typeof sent.body === "string" ? sent.body : JSON.stringify(sent.body)
  return {
    method: sent.method ?? "POST",
    url: sent.url ?? graphqlUrl,
    headers: sent.headers ?? { "content-type": "application/json" },
    body_b64: Base64Url.encode(utf8(text)),
    body_truncated: sent.truncated ?? false,
  }
}

/** A GraphQL request as the CLI sends it. */
export const gql = (query: string, variables?: JsonObject, operationName?: string): Sent => ({
  body: { query, ...(variables === undefined ? {} : { variables }), ...(operationName === undefined ? {} : { operationName }) },
})

/** The upload of `railway up`. */
export const up = (serviceId: string, message?: string): Sent => ({
  url: `https://backboard.railway.com/project/${ids.project}/environment/${ids.environment}/up?serviceId=${serviceId}${message === undefined ? "" : `&message=${message}`}`,
  headers: { "content-type": "application/gzip" },
  body: "\u001f\u008b",
  truncated: true,
})

/** The documents the pinned CLI sends to `/graphql/v2`, by path. */
export const cliDocumentsByPath: Readonly<Record<string, string>> = cliDocuments.documents

export const cliRelease: string = cliDocuments.release

/** A value of `type` that coerces: ids as UUIDs, the first enum value, every required input field. */
const sample = (type: GraphQLInputType, depth: number): JsonValue => {
  if (isNonNullType(type)) return sample(type.ofType, depth)
  if (isListType(type)) return [sample(type.ofType, depth)]
  const named = getNamedType(type)
  if (isEnumType(named)) return named.getValues()[0]?.name ?? null
  if (isInputObjectType(named)) {
    const out: Record<string, JsonValue> = {}
    if (depth > 6) return out
    for (const [k, f] of Object.entries(named.getFields())) if (isNonNullType(f.type) && f.defaultValue === undefined) out[k] = sample(f.type, depth + 1)
    return out
  }
  if (isScalarType(named)) {
    switch (named.name) {
      case "Int":
      case "Float":
        return 1
      case "Boolean":
        return false
      case "DateTime":
        return "2026-12-01T00:00:00Z"
      case "JSON":
      case "EnvironmentConfig":
      case "EnvironmentVariables":
      case "SerializedTemplateConfig":
        return {}
      default:
        return ids.service
    }
  }
  return null
}

/** Variables for every required variable of a document's operations: what a CLI command would send, in shape. */
export const sampleVariables = (document: string): JsonObject => {
  const out: Record<string, JsonValue> = {}
  for (const d of parse(document).definitions) {
    if (d.kind !== Kind.OPERATION_DEFINITION) continue
    for (const v of d.variableDefinitions ?? []) {
      const type = typeFromAST(railwaySchema, v.type)
      if (type === undefined || v.defaultValue !== undefined || v.type.kind !== Kind.NON_NULL_TYPE || !isInputType(type)) continue
      out[v.variable.name.value] = sample(type, 0)
    }
  }
  return out
}
