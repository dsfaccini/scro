/**
 * Signed intent, bounded argument previews, schema-drift findings, and re-check
 * for the MCP gate (`mcp`).
 */
import { Effect, Schema } from "effect"
import { Hex } from "effect/encoding"
import { type AuthorizeRequest, McpTrimmedFields, Sha256Hex } from "../authorize-request"
import { sha256, utf8 } from "../digest"
import type { GatheredIntent } from "../gate-module"
import { type IntentFact, intentActionSchema, intentSchemas, intentVersion, parseIntentWith } from "../intent-schema"
import type { Mode } from "../mode"
import { renderBounds } from "../render-model"
import { mcpSchemaDriftFinding, mcpTruncatedWarning } from "./actions"
import { formatTrimmedBytes, formatTrimmedPath, type McpCallAction } from "./classify"
import { hasMcpSchemaDrift, McpActionNameSchema, McpCredential, type McpDecision, type McpPolicy } from "./policy"

export const McpTargets = Schema.Struct({
  credential: Schema.optionalKey(Schema.String),
  serverOrigin: Schema.optionalKey(Schema.String),
  tool: Schema.optionalKey(Schema.String),
  uri: Schema.optionalKey(Schema.String),
  prompt: Schema.optionalKey(Schema.String),
  schemaSha256: Schema.optionalKey(Sha256Hex),
  bodyTruncated: Schema.optionalKey(Schema.Boolean),
  trimmedFields: Schema.optionalKey(McpTrimmedFields),
})
export type McpTargets = typeof McpTargets.Type

export const McpIntentAction = intentActionSchema(McpActionNameSchema, McpTargets)
export type McpIntentAction = typeof McpIntentAction.Type

const schemas = intentSchemas(McpIntentAction, McpCredential)
export const McpIntent = schemas.Intent
export type McpIntent = typeof McpIntent.Type
export const McpIntentV3 = schemas.IntentV3
export type McpIntentV3 = typeof McpIntentV3.Type

export const parseMcpIntent = parseIntentWith(McpIntent)

const fact = (key: string, label: string, value: string, code = false): IntentFact => ({ key, label, value, code })

const maxIntentFactsBytes = Math.min(renderBounds.change.approval - 32 * 1024, 128 * 1024)

export const gatherMcpIntent = (
  call: AuthorizeRequest,
  decision: McpDecision,
  policy: McpPolicy,
): Effect.Effect<GatheredIntent> =>
  Effect.gen(function* () {
    const first = decision.actions.find((d) => d.mode === "ask")?.action ?? decision.actions[0]?.action
    if (first === undefined) return { facts: [], agentText: [], unreviewable: [] }

    const titleLabel =
      first.action === "mcp.tool_call"
        ? "Call an MCP tool"
        : first.action === "mcp.resource_read"
          ? "Read an MCP resource"
          : first.action === "mcp.prompt_get"
            ? "Get an MCP prompt"
            : first.method

    const summaryLabel =
      first.action === "mcp.tool_call"
        ? `call tool ${first.tool ?? "unknown"} on ${first.credential}`
        : first.action === "mcp.resource_read"
          ? `read resource ${first.uri ?? "unknown"} on ${first.credential}`
          : first.action === "mcp.prompt_get"
            ? `get prompt ${first.prompt ?? "unknown"} on ${first.credential}`
            : `${first.method} on ${first.credential}`

    const facts: Array<IntentFact> = [
      fact("mcp:title", "Action", titleLabel),
      fact("mcp:summary", "Summary", summaryLabel),
      fact("mcp:server", "Server", first.serverOrigin, true),
    ]
    if (first.tool !== undefined) facts.push(fact("mcp:tool", "Tool", first.tool, true))
    if (first.uri !== undefined) facts.push(fact("mcp:uri", "URI", first.uri, true))
    if (first.prompt !== undefined) facts.push(fact("mcp:prompt", "Prompt", first.prompt, true))
    if (first.schemaSha256 !== undefined) facts.push(fact("mcp:schema", "Schema SHA-256", first.schemaSha256, true))

    const drift = hasMcpSchemaDrift(policy, call.agent_id, first)
    if (drift) {
      facts.push(fact("finding:schema_drift", "Finding", mcpSchemaDriftFinding))
    }

    const trimmedFields = first.trimmedFields ?? call.mcp_trimmed_fields ?? []
    const isTrimmed = first.bodyTruncated || call.body_truncated || trimmedFields.length > 0
    if (isTrimmed) {
      facts.push(fact("unshown:truncated", "Unshown", mcpTruncatedWarning))
      trimmedFields.forEach((tf, i) => {
        facts.push(fact(`unshown:trimmed:${i}`, "Unshown", `${formatTrimmedPath(tf.path)}: ${formatTrimmedBytes(tf.bytes)} unseen`))
      })
    }

    if (first.unexpectedMetaKeys !== undefined && first.unexpectedMetaKeys.length > 0) {
      facts.push(fact("unshown:meta", "Unshown", `Additional _meta fields: ${first.unexpectedMetaKeys.join(", ")}`))
    }

    for (const arg of first.scalarArgs) {
      const value = arg.truncated ? `${arg.value}…` : arg.value
      facts.push(fact(`mcp:arg:${arg.name}`, arg.name, value, true))
    }

    let argsPreviewTruncated = first.rawArgsTruncated === true
    let argsJsonFact: IntentFact | undefined
    if (first.rawArgsPreview !== undefined) {
      const currentSize = JSON.stringify(facts).length
      const budget = Math.max(0, maxIntentFactsBytes - currentSize)
      if (budget > 64) {
        const chars = [...first.rawArgsPreview]
        const sliced = chars.length > budget ? chars.slice(0, budget).join("") : first.rawArgsPreview
        if (chars.length > budget) argsPreviewTruncated = true
        argsJsonFact = fact("mcp:args_json", "Arguments (folded)", sliced, true)
      } else {
        argsPreviewTruncated = true
      }
    }

    if (first.omittedArgs.length > 0) {
      const trimmedTopLevelKeys = new Set(
        trimmedFields
          .filter((tf) => tf.path.startsWith("/params/arguments/"))
          .map((tf) => tf.path.slice("/params/arguments/".length))
          .filter((rest) => !rest.includes("/"))
          .map((seg) => seg.replaceAll("~1", "/").replaceAll("~0", "~")),
      )
      const trimmedNestedParents = new Set(
        trimmedFields
          .filter((tf) => tf.path.startsWith("/params/arguments/"))
          .map((tf) => tf.path.slice("/params/arguments/".length))
          .filter((rest) => rest.includes("/"))
          .map((rest) => (rest.split("/")[0] ?? "").replaceAll("~1", "/").replaceAll("~0", "~")),
      )
      const fullArgsInFoldedJson = argsJsonFact !== undefined && !argsPreviewTruncated
      const genuinelyUnshown = fullArgsInFoldedJson
        ? first.omittedArgs.filter((k) => !trimmedTopLevelKeys.has(k) && trimmedNestedParents.has(k))
        : first.omittedArgs.filter((k) => !trimmedTopLevelKeys.has(k))
      if (genuinelyUnshown.length > 0) {
        facts.push(fact("unshown:fields", "Unshown", `Omitted or truncated fields: ${genuinelyUnshown.join(", ")}`))
      }
    }

    if (argsJsonFact !== undefined) {
      facts.push(argsJsonFact)
    }

    if (argsPreviewTruncated && first.rawArgsCanonical !== undefined) {
      const digest = Hex.encode(yield* sha256(utf8(first.rawArgsCanonical)))
      facts.push(fact("unshown:args_truncated", "Unshown", "Arguments preview exceeds 32 KiB; review full SHA-256 in Details"))
      facts.push(fact("mcp:args_sha256", "Arguments SHA-256", digest, true))
    }

    if (first.untrustedAnnotations !== undefined) {
      for (const ann of first.untrustedAnnotations) {
        facts.push(fact(`mcp:annotation:${ann.key}`, `Call-supplied ${ann.key} (untrusted)`, ann.value))
      }
    }

    return { facts, agentText: [], unreviewable: [] }
  })

const toIntentAction = (action: McpCallAction, mode: Mode): McpIntentAction => ({
  action: action.action,
  mode,
  targets: {
    credential: action.credential,
    serverOrigin: action.serverOrigin,
    ...(action.tool === undefined ? {} : { tool: action.tool }),
    ...(action.uri === undefined ? {} : { uri: action.uri }),
    ...(action.prompt === undefined ? {} : { prompt: action.prompt }),
    ...(action.schemaSha256 === undefined ? {} : { schemaSha256: action.schemaSha256 }),
    ...(action.bodyTruncated ? { bodyTruncated: true } : {}),
    ...(action.trimmedFields === undefined || action.trimmedFields.length === 0 ? {} : { trimmedFields: action.trimmedFields }),
  },
})

export const buildMcpIntent = (input: {
  readonly call: AuthorizeRequest
  readonly url: string
  readonly decision: McpDecision
  readonly gathered: GatheredIntent
  readonly credential: McpCredential
  readonly bodyHmac: string
}): McpIntentV3 => ({
  version: intentVersion,
  agentId: input.call.agent_id,
  ...(input.call.instance_id === undefined ? {} : { instanceId: input.call.instance_id }),
  request: {
    method: input.call.method.toUpperCase(),
    url: input.url,
    sentUrl: input.call.url,
    bodyHmac: input.bodyHmac,
    bodyTruncated: input.call.body_truncated,
  },
  actions: input.decision.actions.map((d) => toIntentAction(d.action, d.mode)),
  facts: input.gathered.facts,
  agentText: input.gathered.agentText,
  credential: input.credential,
})

const factValue = (intent: McpIntent, key: string): string | undefined => intent.facts.find((f) => f.key === key)?.value

export const mcpIntentSummary = (intent: McpIntent): string =>
  factValue(intent, "mcp:summary") ?? `${intent.request.method} ${intent.request.url}`

export const mcpIntentSubject = (intent: McpIntent): string => {
  const first = intent.actions[0]
  if (first === undefined) return `${intent.agentId}:mcp:${intent.request.url}`
  const target = first.targets.tool ?? first.targets.uri ?? first.targets.prompt ?? first.targets.credential ?? intent.request.url
  return `${intent.agentId}:${first.action}:${target}`
}

export const mcpStandingDenyKey = (agentId: string, actions: ReadonlyArray<McpCallAction>): string => {
  const first = actions[0]
  if (first === undefined) return `${agentId}:mcp`
  const target = first.tool ?? first.uri ?? first.prompt ?? ""
  return `${agentId}:${first.action}:${first.credential}:${target}`
}

export const mcpIntentMatchesCredential = (intent: McpIntent, credential: McpCredential): boolean =>
  "credential" in intent && intent.credential.id === credential.id

export const mcpIntentSignedActions = (intent: McpIntent): ReadonlyArray<McpIntentAction> => intent.actions

const toCallAction = (a: McpIntentAction): McpCallAction => ({
  action: a.action,
  targets: {
    ...(a.targets.credential === undefined ? {} : { credential: a.targets.credential }),
    ...(a.targets.tool === undefined ? {} : { tool: a.targets.tool }),
    ...(a.targets.uri === undefined ? {} : { uri: a.targets.uri }),
    ...(a.targets.prompt === undefined ? {} : { prompt: a.targets.prompt }),
  },
  unresolved: [],
  credential: a.targets.credential ?? "",
  serverOrigin: a.targets.serverOrigin ?? "",
  method: a.action,
  ...(a.targets.tool === undefined ? {} : { tool: a.targets.tool }),
  ...(a.targets.uri === undefined ? {} : { uri: a.targets.uri }),
  ...(a.targets.prompt === undefined ? {} : { prompt: a.targets.prompt }),
  ...(a.targets.schemaSha256 === undefined ? {} : { schemaSha256: a.targets.schemaSha256 }),
  bodyTruncated: a.targets.bodyTruncated === true,
  ...(a.targets.trimmedFields === undefined || a.targets.trimmedFields.length === 0 ? {} : { trimmedFields: a.targets.trimmedFields }),
  scalarArgs: [],
  omittedArgs: [],
})

export const mcpIntentActions = (intent: McpIntent): ReadonlyArray<McpCallAction> => intent.actions.map(toCallAction)

export const mcpAskedAction = (intent: McpIntent): McpCallAction | undefined => {
  const asked = intent.actions.filter((a) => a.mode === "ask")
  if (asked.length !== 1) return undefined
  const [only] = asked
  return only === undefined ? undefined : toCallAction(only)
}

export const mcpRecheckDifference = (
  before: ReadonlyArray<McpIntentAction | McpCallAction>,
  fresh: ReadonlyArray<McpCallAction>,
): string | undefined => {
  const a = before[0]
  const b = fresh[0]
  if (a === undefined || b === undefined) return "the MCP request changed"
  if (a.action !== b.action) return `the action changed from ${a.action} to ${b.action}`
  const aCred = "mode" in a ? a.targets.credential : a.credential
  if (aCred !== b.credential) return `the credential changed from ${aCred ?? "unknown"} to ${b.credential}`
  const aTool = "mode" in a ? a.targets.tool : a.tool
  if (aTool !== b.tool) return `the tool changed from ${aTool ?? "none"} to ${b.tool ?? "none"}`
  const aUri = "mode" in a ? a.targets.uri : a.uri
  if (aUri !== b.uri) return `the resource URI changed from ${aUri ?? "none"} to ${b.uri ?? "none"}`
  const aPrompt = "mode" in a ? a.targets.prompt : a.prompt
  if (aPrompt !== b.prompt) return `the prompt changed from ${aPrompt ?? "none"} to ${b.prompt ?? "none"}`
  const aSchema = "mode" in a ? a.targets.schemaSha256 : a.schemaSha256
  if (aSchema !== undefined && aSchema !== b.schemaSha256) return mcpSchemaDriftFinding
  const aTrimmed = ("mode" in a ? a.targets.trimmedFields : a.trimmedFields) ?? []
  const bTrimmed = b.trimmedFields ?? []
  if (
    aTrimmed.length !== bTrimmed.length ||
    aTrimmed.some((f, i) => {
      const other = bTrimmed[i]
      return other === undefined || f.path !== other.path || f.bytes !== other.bytes || f.sha256 !== other.sha256
    })
  ) {
    return "a trimmed MCP field changed"
  }
  return undefined
}
