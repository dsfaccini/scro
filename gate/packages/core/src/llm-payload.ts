/**
 * Pure structural LLM payload extractor and shared `payloadVisibility` policy
 * schema (`decisions/llm-payload-visibility.md`). Zero model catalogs: it
 * inspects only standard request JSON shapes (Bedrock Converse / ConverseStream
 * and JSON-object InvokeModel / InvokeModelWithResponseStream bodies).
 */
import { Result, Schema } from "effect"
import { canonicalJson } from "./intent"
import type { IntentFact } from "./intent-schema"
import { boundText, type Json, type JsonObject } from "./render-model"

const isJsonObject = (value: Json | undefined): value is JsonObject =>
  typeof value === "object" && value !== null && !Array.isArray(value)

/** Canonical 4-level monotonic payload visibility lattice. */
export const CanonicalPayloadVisibility = Schema.Literals([
  "counts_only",
  "tool_names",
  "redacted_text",
  "full",
])
export type CanonicalPayloadVisibility = typeof CanonicalPayloadVisibility.Type

/** Which gate's legacy `"redacted"` mapping applies when decoding legacy policy JSON. */
export type PayloadVisibilityGate = "aws" | "gcp" | "llm"

/**
 * Policy field schema accepting both canonical 4-level lattice values and
 * legacy 3-level values (`"summary"`, `"redacted"`, `"full"`) so existing
 * signed policy JSON decodes unchanged.
 */
export const PayloadVisibility = Schema.Literals([
  "summary",
  "redacted",
  "counts_only",
  "tool_names",
  "redacted_text",
  "full",
])
export type PayloadVisibility = typeof PayloadVisibility.Type

/** AWS absent default preserves exposure strictly below today's 4,096-char member display. */
export const defaultAwsPayloadVisibility: PayloadVisibility = "summary"

/** GCP absent default preserves zero-prompt-persistence behavior until a person explicitly signs a change. */
export const defaultGcpPayloadVisibility: PayloadVisibility = "redacted"

/** Direct LLM absent default preserves zero-prompt-persistence behavior until a person explicitly signs a change. */
export const defaultLlmPayloadVisibility: PayloadVisibility = "redacted"

const canonicalVisibilityOrder: ReadonlyArray<CanonicalPayloadVisibility> = [
  "counts_only",
  "tool_names",
  "redacted_text",
  "full",
]

const canonicalVisibilityRank: Readonly<Record<CanonicalPayloadVisibility, number>> = {
  counts_only: 0,
  tool_names: 1,
  redacted_text: 2,
  full: 3,
}

/**
 * Normalizes a canonical or legacy `PayloadVisibility` value onto the unified
 * 4-level lattice. Legacy mapping preserves each gate's exact historical
 * behavior: AWS `"redacted"` -> `"tool_names"`, GCP/LLM `"redacted"` ->
 * `"counts_only"`, `"summary"` -> `"redacted_text"`, `"full"` -> `"full"`.
 */
export const normalizePayloadVisibility = (
  raw: PayloadVisibility,
  gate: PayloadVisibilityGate = "llm",
): CanonicalPayloadVisibility => {
  switch (raw) {
    case "counts_only":
    case "tool_names":
    case "redacted_text":
    case "full":
      return raw
    case "summary":
      return "redacted_text"
    case "redacted":
      return gate === "aws" ? "tool_names" : "counts_only"
  }
}

/** Monotonic exposure rank: `counts_only` (0) < `tool_names` (1) < `redacted_text` (2) < `full` (3). */
export const payloadVisibilityRank = (
  level: PayloadVisibility,
  gate: PayloadVisibilityGate = "llm",
): number => canonicalVisibilityRank[normalizePayloadVisibility(level, gate)]

/**
 * Clamps `requested` into `[floor, ceiling]` on the 4-level lattice. If
 * `floor` exceeds `ceiling`, privacy ceiling wins (`ceiling`).
 */
export const meetPayloadVisibility = (
  floor: PayloadVisibility,
  ceiling: PayloadVisibility,
  requested: PayloadVisibility,
  gate: PayloadVisibilityGate = "llm",
): CanonicalPayloadVisibility => {
  const f = canonicalVisibilityRank[normalizePayloadVisibility(floor, gate)]
  const c = canonicalVisibilityRank[normalizePayloadVisibility(ceiling, gate)]
  const r = canonicalVisibilityRank[normalizePayloadVisibility(requested, gate)]
  if (f > c) return canonicalVisibilityOrder[c] ?? "counts_only"
  const clamped = Math.min(Math.max(r, f), c)
  return canonicalVisibilityOrder[clamped] ?? "counts_only"
}

/** Exposure order: reducing visibility (`full -> redacted_text/summary -> tool_names -> counts_only`) loosens because approvers inspect less. */
export const payloadVisibilityLoosens = (
  before: PayloadVisibility,
  after: PayloadVisibility,
  gate: PayloadVisibilityGate = "llm",
): boolean => payloadVisibilityRank(after, gate) < payloadVisibilityRank(before, gate)

export const payloadVisibilityMaxChars = {
  summary: 1024,
  redacted_text: 1024,
  full: 4096,
} as const

/** Case-insensitive substring matcher for credential-bearing keys inside tool/connector declarations. */
export const credentialKeyPattern = /(authorization|api[-_]?key|apikey|token|secret|password|credential|headers)/i

/** Allowlisted role vocabulary for `llm:turns` role flows; unknown roles render as `role`. */
const allowedRoles: ReadonlySet<string> = new Set(["user", "assistant", "system", "tool", "function"])
const allowedVertexRoles: ReadonlySet<string> = new Set(["user", "assistant", "system", "tool"])

/** Allowlisted numeric/boolean inference parameter keys (`llm:params`). String-valued params are never rendered. */
const numericParamKeys: ReadonlyArray<readonly [string, string]> = [
  ["maxTokens", "maxTokens"],
  ["max_tokens", "maxTokens"],
  ["maxOutputTokens", "maxOutputTokens"],
  ["max_output_tokens", "maxOutputTokens"],
  ["max_tokens_to_sample", "maxTokens"],
  ["temperature", "temperature"],
  ["topP", "topP"],
  ["top_p", "topP"],
  ["topK", "topK"],
  ["top_k", "topK"],
]

const vertexNumericParamKeys: ReadonlyArray<readonly [string, string]> = [
  ...numericParamKeys,
  ["candidateCount", "candidateCount"],
  ["candidate_count", "candidateCount"],
]

const booleanParamKeys: ReadonlyArray<readonly [string, string]> = [["stream", "stream"]]

const maxDisplayedToolNames = 16
const maxDisplayedTurnRoles = 24
const maxTurnsFactChars = 512
const maxToolsSummaryChars = 1024
const maxAttachmentsFactChars = 512

const formatCount = (n: number): string => String(n).replace(/\B(?=(\d{3})+(?!\d))/g, ",")

const formatBytes = (bytes: number): string => {
  if (bytes >= 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(1)} MB`
  if (bytes >= 1024) return `${Math.round(bytes / 1024)} KB`
  return `${bytes} B`
}

export const isLlmBedrockOperation = (serviceModel: string, operation: string): boolean =>
  serviceModel === "bedrock-runtime" &&
  (operation === "Converse" ||
    operation === "ConverseStream" ||
    operation === "InvokeModel" ||
    operation === "InvokeModelWithResponseStream")

/** Strict discovery method matcher for Vertex AI inference calls whose JSON bodies carry prompts and tools. */
export const llmVertexMethodPattern =
  /^aiplatform\.(projects\.locations\.)?(publishers\.models|endpoints)\.(generateContent|streamGenerateContent|rawPredict|streamRawPredict|countTokens)$/

export const isLlmVertexMethod = (methodId: string): boolean => llmVertexMethodPattern.test(methodId)

/** Gate-computed capability finding for high-risk built-in or remote tools. Never echoes raw tool names or URLs. */
export interface LlmHighRiskToolFinding {
  readonly kind: "llm-high-risk-tool"
  readonly categories: ReadonlyArray<string>
  readonly where: string
}

export interface LlmExtractedPayload {
  readonly facts: ReadonlyArray<IntentFact>
  readonly findings: ReadonlyArray<LlmHighRiskToolFinding>
  readonly truncated: ReadonlyArray<string>
  readonly unshown: ReadonlyArray<string>
  readonly policyRedacted: ReadonlyArray<string>
  readonly earlierTurnsOmitted: number
}

const safeRole = (raw: unknown): string => {
  if (typeof raw !== "string") return "role"
  const lower = raw.trim().toLowerCase()
  return allowedRoles.has(lower) ? lower : "role"
}

/** Vertex role allowlist: maps Gemini `model` -> `assistant` and `function` -> `tool`; anything else -> `role`. */
const safeVertexRole = (raw: unknown): string => {
  if (typeof raw !== "string") return "role"
  const lower = raw.trim().toLowerCase()
  if (lower === "model") return "assistant"
  if (lower === "function") return "tool"
  return allowedVertexRoles.has(lower) ? lower : "role"
}

/** Formats omitted-turn position accurately when the selected user turn is not the final turn. */
const formatOmittedTurnsEntry = (chosenIdx: number, totalTurns: number): string | undefined => {
  if (totalTurns <= 1) return undefined
  const earlier = chosenIdx
  const after = totalTurns - chosenIdx - 1
  if (after === 0) return `messages (${earlier} earlier ${earlier === 1 ? "turn" : "turns"})`
  const parts: Array<string> = []
  if (earlier > 0) parts.push(`${earlier} earlier`)
  parts.push(`${after} after`)
  const total = earlier + after
  return `messages (${total} other ${total === 1 ? "turn" : "turns"}: ${parts.join(", ")})`
}

/** Builds a bounded `llm:turns` summary string (at most 24 roles and 512 chars), reporting truncation. */
const formatTurnsFact = (
  roles: ReadonlyArray<string>,
  totalTurnChars: number,
  options: {
    readonly systemChars?: number
    readonly functionCalls?: number
    readonly functionResponses?: number
  } = {},
): { readonly value: string; readonly truncated: boolean } => {
  const shownRoles = roles.slice(0, maxDisplayedTurnRoles)
  const overflowRoles = roles.length - shownRoles.length
  const flow = overflowRoles > 0 ? `${shownRoles.join(" → ")} … (+${overflowRoles} more)` : shownRoles.join(" → ")
  const parts: Array<string> = []
  if (roles.length > 0) parts.push(`${roles.length} ${roles.length === 1 ? "turn" : "turns"} (${flow})`)
  if (totalTurnChars > 0) parts.push(`${formatCount(totalTurnChars)} chars`)
  if (options.functionCalls !== undefined && options.functionCalls > 0) {
    parts.push(`${options.functionCalls} ${options.functionCalls === 1 ? "functionCall" : "functionCalls"}`)
  }
  if (options.functionResponses !== undefined && options.functionResponses > 0) {
    parts.push(`${options.functionResponses} ${options.functionResponses === 1 ? "functionResponse" : "functionResponses"}`)
  }
  if (options.systemChars !== undefined && options.systemChars > 0) {
    parts.push(`system: ${formatCount(options.systemChars)} chars`)
  }
  const raw = parts.join(" · ")
  const bounded = boundText(raw, maxTurnsFactChars)
  return { value: bounded, truncated: overflowRoles > 0 || raw.length > maxTurnsFactChars }
}

/** Extracts readable text from a string, block object, or content block array. */
const extractTextBlocks = (value: Json | undefined): string => {
  if (value === undefined || value === null) return ""
  if (typeof value === "string") return value
  if (Array.isArray(value)) {
    return value
      .flatMap((item) => {
        if (typeof item === "string") return [item]
        if (isJsonObject(item) && typeof item["text"] === "string") return [item["text"]]
        if (isJsonObject(item) && item["type"] === "text" && typeof item["text"] === "string") return [item["text"]]
        return []
      })
      .join("\n\n")
  }
  if (isJsonObject(value) && typeof value["text"] === "string") return value["text"]
  return ""
}

const base64Bytes = (value: string): number => {
  const trimmed = value.replace(/\s+/g, "")
  const pad = trimmed.endsWith("==") ? 2 : trimmed.endsWith("=") ? 1 : 0
  return Math.max(0, Math.floor((trimmed.length * 3) / 4) - pad)
}

interface AttachmentSummary {
  images: number
  imageBytes: number
  imageFormats: Set<string>
  documents: number
  documentBytes: number
  mediaOther: number
  s3Refs: number
  gsRefs: number
}

const newAttachmentSummary = (): AttachmentSummary => ({
  images: 0,
  imageBytes: 0,
  imageFormats: new Set<string>(),
  documents: 0,
  documentBytes: 0,
  mediaOther: 0,
  s3Refs: 0,
  gsRefs: 0,
})

const scanAttachments = (value: Json, out: AttachmentSummary): void => {
  if (typeof value === "string") {
    if (/^s3:\/\//i.test(value)) out.s3Refs++
    else if (/^gs:\/\//i.test(value)) out.gsRefs++
    return
  }
  if (Array.isArray(value)) {
    for (const item of value) scanAttachments(item, out)
    return
  }
  if (!isJsonObject(value)) return

  // Bedrock Converse image block: { image: { format, source: { bytes | s3Location } } }
  const img = value["image"]
  if (isJsonObject(img)) {
    out.images++
    if (typeof img["format"] === "string") out.imageFormats.add(img["format"].toLowerCase())
    const src = img["source"]
    if (isJsonObject(src)) {
      if (typeof src["bytes"] === "string") out.imageBytes += base64Bytes(src["bytes"])
      if (isJsonObject(src["s3Location"]) && typeof src["s3Location"]["uri"] === "string") out.s3Refs++
    }
  }
  // Anthropic Messages image block: { type: "image", source: { media_type, data | url } }
  if (value["type"] === "image" && isJsonObject(value["source"])) {
    out.images++
    const src = value["source"]
    if (typeof src["media_type"] === "string") out.imageFormats.add(src["media_type"].toLowerCase())
    if (typeof src["data"] === "string") out.imageBytes += base64Bytes(src["data"])
    if (typeof src["url"] === "string") scanAttachments(src["url"], out)
  }
  // Bedrock Converse / Anthropic document block
  const doc = value["document"]
  if (isJsonObject(doc)) {
    out.documents++
    const src = doc["source"]
    if (isJsonObject(src)) {
      if (typeof src["bytes"] === "string") out.documentBytes += base64Bytes(src["bytes"])
      if (isJsonObject(src["s3Location"]) && typeof src["s3Location"]["uri"] === "string") out.s3Refs++
    }
  }
  if (value["type"] === "document" && isJsonObject(value["source"])) {
    out.documents++
    const src = value["source"]
    if (typeof src["data"] === "string") out.documentBytes += base64Bytes(src["data"])
    if (typeof src["url"] === "string") scanAttachments(src["url"], out)
  }
  if (isJsonObject(value["video"]) || isJsonObject(value["audio"]) || value["type"] === "input_audio") {
    out.mediaOther++
  }

  for (const [k, v] of Object.entries(value)) {
    if (k === "image" || k === "document" || k === "video" || k === "audio") continue
    if (value["type"] === "image" && k === "source") continue
    if (value["type"] === "document" && k === "source") continue
    scanAttachments(v, out)
  }
}

const formatAttachments = (a: AttachmentSummary, allowlistedOnly: boolean): string | undefined => {
  const parts: Array<string> = []
  if (a.images > 0) {
    if (allowlistedOnly) {
      parts.push(`${a.images} ${a.images === 1 ? "image" : "images"}${a.imageBytes > 0 ? ` (${formatBytes(a.imageBytes)})` : ""}`)
    } else {
      const fmt = a.imageFormats.size === 1 ? [...a.imageFormats][0] : "image"
      const label = fmt !== undefined && fmt.includes("/") ? fmt : `image/${fmt ?? "bin"}`
      parts.push(`${a.images} ${label}${a.imageBytes > 0 ? ` (${formatBytes(a.imageBytes)})` : ""}`)
    }
  }
  if (a.documents > 0) {
    parts.push(`${a.documents} ${a.documents === 1 ? "document" : "documents"}${a.documentBytes > 0 ? ` (${formatBytes(a.documentBytes)})` : ""}`)
  }
  if (a.mediaOther > 0) {
    parts.push(`${a.mediaOther} media ${a.mediaOther === 1 ? "block" : "blocks"}`)
  }
  if (a.s3Refs > 0) parts.push(`${a.s3Refs} s3:// ${a.s3Refs === 1 ? "ref" : "refs"}`)
  if (a.gsRefs > 0) parts.push(`${a.gsRefs} gs:// ${a.gsRefs === 1 ? "ref" : "refs"}`)
  return parts.length === 0 ? undefined : parts.join(" · ")
}

/** Recursively strips keys matching `credentialKeyPattern`, recording stripped field paths. */
export const scrubCredentials = (value: Json, path: string, scrubbed: Set<string>): Json => {
  if (Array.isArray(value)) return value.map((item) => scrubCredentials(item, path, scrubbed))
  if (!isJsonObject(value)) return value
  const out: Record<string, Json> = Object.create(null)
  for (const [k, v] of Object.entries(value)) {
    const childPath = path === "" ? k : `${path}.${k}`
    if (credentialKeyPattern.test(k)) {
      scrubbed.add(childPath)
      continue
    }
    out[k] = scrubCredentials(v, childPath, scrubbed)
  }
  return out
}

const highRiskCategoryOf = (toolType: string | undefined, toolName: string | undefined): string | undefined => {
  const t = (toolType ?? "").toLowerCase()
  const n = (toolName ?? "").toLowerCase()
  if (t === "mcp") return "remote MCP server (mcp)"
  if (t === "code_interpreter") return "code_interpreter"
  if (/^computer(?:$|[_-])/.test(t) || /^computer(?:$|[_-])/.test(n)) return "computer_use"
  if (/^(?:bash|shell)(?:$|[_-])/.test(t) || /^(?:bash|shell)(?:$|[_-])/.test(n)) return "bash"
  if (/text_editor/.test(t) || /text_editor/.test(n)) return "text_editor"
  if (/code_execution/.test(t) || /code_execution/.test(n)) return "code_execution"
  return undefined
}

interface ParsedTool {
  readonly name: string
  readonly riskCategory?: string
  readonly scrubbedSpec?: Json
}

const extractTools = (
  source: JsonObject,
  scrubbed: Set<string>,
): { readonly tools: ReadonlyArray<ParsedTool>; readonly riskCategories: ReadonlyArray<string> } => {
  const tools: Array<ParsedTool> = []
  const risks = new Set<string>()

  const pushTool = (rawName: string | undefined, rawType: string | undefined, spec: Json, basePath: string): void => {
    const risk = highRiskCategoryOf(rawType, rawName)
    if (risk !== undefined) risks.add(risk)
    const displayName = rawName !== undefined && rawName.trim() !== "" ? rawName.trim() : risk ?? "tool"
    const scrubbedSpec = scrubCredentials(spec, basePath, scrubbed)
    tools.push({ name: displayName, ...(risk === undefined ? {} : { riskCategory: risk }), scrubbedSpec })
  }

  // Bedrock Converse toolConfig.tools
  const toolConfig = source["toolConfig"]
  if (isJsonObject(toolConfig) && Array.isArray(toolConfig["tools"])) {
    for (const item of toolConfig["tools"]) {
      if (!isJsonObject(item)) continue
      const spec = item["toolSpec"]
      if (isJsonObject(spec)) {
        pushTool(typeof spec["name"] === "string" ? spec["name"] : undefined, undefined, item, "toolConfig.tools")
      } else {
        pushTool(typeof item["name"] === "string" ? item["name"] : undefined, typeof item["type"] === "string" ? item["type"] : undefined, item, "toolConfig.tools")
      }
    }
  }

  // Anthropic Messages / OpenAI Chat tools
  if (Array.isArray(source["tools"])) {
    for (const item of source["tools"]) {
      if (!isJsonObject(item)) continue
      const fn = item["function"]
      if (isJsonObject(fn)) {
        pushTool(typeof fn["name"] === "string" ? fn["name"] : undefined, typeof item["type"] === "string" ? item["type"] : undefined, item, "tools")
      } else {
        pushTool(typeof item["name"] === "string" ? item["name"] : undefined, typeof item["type"] === "string" ? item["type"] : undefined, item, "tools")
      }
    }
  }

  // Anthropic remote MCP servers
  if (Array.isArray(source["mcp_servers"]) && source["mcp_servers"].length > 0) {
    risks.add("remote MCP server (mcp_servers)")
    for (const server of source["mcp_servers"]) {
      if (!isJsonObject(server)) continue
      const scrubbedSpec = scrubCredentials(server, "mcp_servers", scrubbed)
      const name = typeof server["name"] === "string" && server["name"].trim() !== "" ? server["name"].trim() : "mcp_server"
      tools.push({ name, riskCategory: "remote MCP server (mcp_servers)", scrubbedSpec })
    }
  }

  return { tools, riskCategories: [...risks] }
}

interface ParsedTurn {
  readonly role: string
  readonly text: string
}

const parseMessages = (raw: Json | undefined): ReadonlyArray<ParsedTurn> => {
  if (!Array.isArray(raw)) return []
  return raw.flatMap((item): ReadonlyArray<ParsedTurn> => {
    if (!isJsonObject(item)) return []
    return [{ role: safeRole(item["role"]), text: extractTextBlocks(item["content"]) }]
  })
}

const knownStructuredKeys = new Set([
  "system",
  "messages",
  "prompt",
  "inputText",
  "toolConfig",
  "tools",
  "mcp_servers",
  "inferenceConfig",
  "maxTokens",
  "max_tokens",
  "maxOutputTokens",
  "max_tokens_to_sample",
  "temperature",
  "topP",
  "top_p",
  "topK",
  "top_k",
  "thinking",
  "stream",
  "anthropic_version",
  "stopSequences",
  "stop_sequences",
  "stop",
  "reasoning_effort",
  "metadata",
  "serviceTier",
  "guardrailConfig",
  "additionalModelRequestFields",
])

/**
 * Extracts structured, D29-safe `llm:*` facts, high-risk tool findings, and
 * honesty caveats (`truncated`, `unshown`, `policyRedacted`) for a Bedrock
 * Converse or JSON-object InvokeModel request body.
 */
export const extractLlmPayload = (
  source: JsonObject,
  visibility: PayloadVisibility,
  options: { readonly where?: string; readonly maxFullChars?: number } = {},
): LlmExtractedPayload => {
  const mode = normalizePayloadVisibility(visibility, "aws")
  const hideText = mode === "counts_only" || mode === "tool_names"
  const where = options.where ?? "body"
  const maxChars = mode === "full" ? (options.maxFullChars ?? payloadVisibilityMaxChars.full) : payloadVisibilityMaxChars.redacted_text
  const facts: Array<IntentFact> = []
  const findings: Array<LlmHighRiskToolFinding> = []
  const truncated: Array<string> = []
  const unshown = new Set<string>()
  const policyRedacted = new Set<string>()
  let earlierTurnsOmitted = 0

  // 1. Inference settings (allowlisted numeric/boolean params only; string-valued params omitted).
  const paramParts: Array<string> = []
  const seenParams = new Set<string>()
  const scanParams = (obj: JsonObject, prefix: string): void => {
    const handled = new Set<string>()
    for (const [rawKey, outKey] of numericParamKeys) {
      const v = obj[rawKey]
      if (v === undefined) continue
      handled.add(rawKey)
      if (seenParams.has(outKey)) continue
      if (typeof v === "number" && Number.isFinite(v)) {
        paramParts.push(`${outKey}: ${v}`)
        seenParams.add(outKey)
      } else if (typeof v === "string") {
        if (mode === "full") unshown.add(prefix === "" ? rawKey : `${prefix}.${rawKey}`)
        else policyRedacted.add(prefix === "" ? rawKey : `${prefix}.${rawKey}`)
      }
    }
    for (const [rawKey, outKey] of booleanParamKeys) {
      const v = obj[rawKey]
      if (v === undefined) continue
      handled.add(rawKey)
      if (seenParams.has(outKey)) continue
      if (typeof v === "boolean") {
        paramParts.push(`${outKey}: ${String(v)}`)
        seenParams.add(outKey)
      } else if (typeof v === "string") {
        if (mode === "full") unshown.add(prefix === "" ? rawKey : `${prefix}.${rawKey}`)
        else policyRedacted.add(prefix === "" ? rawKey : `${prefix}.${rawKey}`)
      }
    }
    const thinking = obj["thinking"]
    if (thinking !== undefined) {
      handled.add("thinking")
      if (isJsonObject(thinking) && typeof thinking["budget_tokens"] === "number" && Number.isFinite(thinking["budget_tokens"])) {
        paramParts.push(`thinking: ${thinking["budget_tokens"]}`)
      } else if (mode === "full") {
        unshown.add(prefix === "" ? "thinking" : `${prefix}.thinking`)
      } else {
        policyRedacted.add(prefix === "" ? "thinking" : `${prefix}.thinking`)
      }
    }
    for (const stringParam of ["reasoning_effort", "stopSequences", "stop_sequences", "stop"] as const) {
      if (obj[stringParam] !== undefined) {
        handled.add(stringParam)
        const name = prefix === "" ? stringParam : `${prefix}.${stringParam}`
        if (mode === "full") unshown.add(name)
        else policyRedacted.add(name)
      }
    }
    if (prefix !== "") {
      for (const key of Object.keys(obj)) {
        if (handled.has(key) || obj[key] === undefined) continue
        const name = `${prefix}.${key}`
        if (credentialKeyPattern.test(key) || mode === "full") unshown.add(name)
        else policyRedacted.add(name)
      }
    }
  }
  if (isJsonObject(source["inferenceConfig"])) scanParams(source["inferenceConfig"], "inferenceConfig")
  scanParams(source, "")
  if (isJsonObject(source["additionalModelRequestFields"])) {
    scanParams(source["additionalModelRequestFields"], "additionalModelRequestFields")
  }
  if (paramParts.length > 0) {
    facts.push({ key: "llm:params", label: "Inference settings", value: paramParts.join(" · "), code: false })
  }

  // 2. Parse system prompt + conversation turns / legacy prompt.
  const systemText = extractTextBlocks(source["system"])
  const turns: ReadonlyArray<ParsedTurn> =
    source["messages"] !== undefined
      ? parseMessages(source["messages"])
      : typeof source["prompt"] === "string"
        ? [{ role: "user", text: source["prompt"] }]
        : typeof source["inputText"] === "string"
          ? [{ role: "user", text: source["inputText"] }]
          : []
  const totalTurnChars = turns.reduce((sum, t) => sum + t.text.length, 0)
  if (turns.length > 0 || (hideText && systemText.length > 0)) {
    const formatted = formatTurnsFact(
      turns.map((t) => t.role),
      totalTurnChars,
      hideText ? { systemChars: systemText.length } : {},
    )
    facts.push({ key: "llm:turns", label: "Conversation", value: formatted.value, code: false })
    if (formatted.truncated) truncated.push("turns")
  }

  // 3. Attachments & URIs (omit row completely when none present).
  const attachments = newAttachmentSummary()
  scanAttachments(source, attachments)
  const rawAttachmentText = formatAttachments(attachments, mode === "counts_only")
  if (rawAttachmentText !== undefined) {
    const bounded = boundText(rawAttachmentText, maxAttachmentsFactChars)
    facts.push({ key: "llm:attachments", label: "Attachments & URIs", value: bounded, code: false })
    if (rawAttachmentText.length > maxAttachmentsFactChars) truncated.push("attachments")
  }

  // 4. Tools & high-risk tool findings (omit row completely when none present; scrub credential keys recursively).
  const { tools, riskCategories } = extractTools(source, unshown)
  if (riskCategories.length > 0) {
    findings.push({ kind: "llm-high-risk-tool", categories: riskCategories, where })
  }
  if (tools.length > 0) {
    if (mode === "counts_only") {
      const countText = `${tools.length} ${tools.length === 1 ? "tool" : "tools"}`
      const riskText = riskCategories.length > 0 ? ` (${riskCategories.length} high risk)` : ""
      facts.push({ key: "llm:tools", label: "Declared tools", value: `${countText}${riskText}`, code: false })
      policyRedacted.add("tools")
    } else if (mode === "full") {
      const specs = tools.slice(0, maxDisplayedToolNames).map((t) => ({
        name: t.name,
        ...(t.riskCategory === undefined ? {} : { risk: t.riskCategory }),
        spec: t.scrubbedSpec ?? {},
      }))
      const extra = tools.length > maxDisplayedToolNames ? { omitted: tools.length - maxDisplayedToolNames } : {}
      const rawJson = Result.getOrElse(canonicalJson({ tools: specs, ...extra }), () => "")
      const bounded = boundText(rawJson, maxChars)
      facts.push({ key: "llm:tools", label: "Declared tools", value: bounded, code: false })
      if (rawJson.length > maxChars || tools.length > maxDisplayedToolNames) truncated.push("tools")
    } else {
      const shown = tools.slice(0, maxDisplayedToolNames).map((t) => (t.riskCategory !== undefined ? `${t.name} [high risk]` : t.name))
      const overflow = tools.length - shown.length
      const rawValue = overflow > 0 ? `${shown.join(", ")} (+${overflow} more)` : shown.join(", ")
      const bounded = boundText(rawValue, maxToolsSummaryChars)
      facts.push({ key: "llm:tools", label: "Declared tools", value: bounded, code: false })
      if (overflow > 0 || rawValue.length > maxToolsSummaryChars) truncated.push("tools")
    }
  }

  // 5. Latest user prompt BEFORE System prompt.
  if (hideText) {
    if (turns.length > 0) policyRedacted.add("messages")
    if (systemText.length > 0) policyRedacted.add("system")
  } else if (mode === "redacted_text") {
    if (turns.length > 0) {
      let lastUserIdx = -1
      for (let i = turns.length - 1; i >= 0; i--) {
        if (turns[i]?.role === "user") {
          lastUserIdx = i
          break
        }
      }
      const chosenIdx = lastUserIdx >= 0 ? lastUserIdx : turns.length - 1
      const chosen = turns[chosenIdx]
      earlierTurnsOmitted = turns.length - 1
      const omittedEntry = formatOmittedTurnsEntry(chosenIdx, turns.length)
      if (omittedEntry !== undefined) policyRedacted.add(omittedEntry)
      if (chosen !== undefined && chosen.text.length > 0) {
        const label = chosen.role === "user" ? "Latest user prompt" : `Latest turn (${chosen.role})`
        facts.push({ key: "llm:latest-user", label, value: boundText(chosen.text, maxChars), code: false })
        if (chosen.text.length > maxChars) truncated.push("messages")
      }
    }
    if (systemText.length > 0) {
      facts.push({ key: "llm:system", label: "System prompt", value: boundText(systemText, maxChars), code: false })
      if (systemText.length > maxChars) truncated.push("system")
    }
  } else {
    // full mode
    if (turns.length > 0) {
      const rendered = turns.map((t) => `[${t.role}] ${t.text}`).join("\n\n")
      const label = turns.length === 1 && turns[0]?.role === "user" ? "Latest user prompt" : "Conversation messages"
      facts.push({ key: "llm:latest-user", label, value: boundText(rendered, maxChars), code: false })
      if (rendered.length > maxChars) truncated.push("messages")
    }
    if (systemText.length > 0) {
      facts.push({ key: "llm:system", label: "System prompt", value: boundText(systemText, maxChars), code: false })
      if (systemText.length > maxChars) truncated.push("system")
    }
  }

  // 6. Unrecognized top-level body keys: fail closed (never silently dropped).
  for (const [k, v] of Object.entries(source)) {
    if (knownStructuredKeys.has(k) || v === undefined) continue
    if (credentialKeyPattern.test(k)) {
      unshown.add(k)
      continue
    }
    if (hideText) {
      policyRedacted.add(k)
      continue
    }
    const scrubbed = scrubCredentials(v, k, unshown)
    const rawText = typeof scrubbed === "string" ? scrubbed : Result.getOrUndefined(canonicalJson(scrubbed))
    if (rawText === undefined) {
      unshown.add(k)
      continue
    }
    facts.push({ key: `member:${k}`, label: k, value: boundText(rawText, maxChars), code: false })
    if (rawText.length > maxChars) truncated.push(k)
  }

  return {
    facts,
    findings,
    truncated: [...new Set(truncated)].sort(),
    unshown: [...unshown].sort(),
    policyRedacted: [...policyRedacted].sort(),
    earlierTurnsOmitted,
  }
}

// ---------------------------------------------------------------- Vertex AI structured extractor

interface VertexAttachmentSummary {
  images: number
  imageBytes: number
  documents: number
  documentBytes: number
  audio: number
  audioBytes: number
  video: number
  videoBytes: number
  mediaOther: number
  mediaOtherBytes: number
  gsRefs: number
  fileRefs: number
}

const newVertexAttachmentSummary = (): VertexAttachmentSummary => ({
  images: 0,
  imageBytes: 0,
  documents: 0,
  documentBytes: 0,
  audio: 0,
  audioBytes: 0,
  video: 0,
  videoBytes: 0,
  mediaOther: 0,
  mediaOtherBytes: 0,
  gsRefs: 0,
  fileRefs: 0,
})

type AllowlistedMediaClass = "image" | "document" | "audio" | "video" | "media"

/** Maps any agent-supplied MIME type onto a closed allowlisted media class (never echoes the raw string). */
const allowlistedMediaClass = (mime: unknown): AllowlistedMediaClass => {
  if (typeof mime !== "string") return "media"
  const m = mime.trim().toLowerCase()
  if (m.startsWith("image/")) return "image"
  if (m === "application/pdf" || m.startsWith("text/")) return "document"
  if (m.startsWith("audio/")) return "audio"
  if (m.startsWith("video/")) return "video"
  return "media"
}

const recordVertexMedia = (out: VertexAttachmentSummary, kind: AllowlistedMediaClass, bytes: number): void => {
  switch (kind) {
    case "image":
      out.images++
      out.imageBytes += bytes
      break
    case "document":
      out.documents++
      out.documentBytes += bytes
      break
    case "audio":
      out.audio++
      out.audioBytes += bytes
      break
    case "video":
      out.video++
      out.videoBytes += bytes
      break
    case "media":
      out.mediaOther++
      out.mediaOtherBytes += bytes
      break
  }
}

const formatVertexAttachments = (a: VertexAttachmentSummary): string | undefined => {
  const parts: Array<string> = []
  const push = (count: number, bytes: number, singular: string, plural: string): void => {
    if (count > 0) parts.push(`${count} ${count === 1 ? singular : plural}${bytes > 0 ? ` (${formatBytes(bytes)})` : ""}`)
  }
  push(a.images, a.imageBytes, "image", "images")
  push(a.documents, a.documentBytes, "document", "documents")
  push(a.audio, a.audioBytes, "audio clip", "audio clips")
  push(a.video, a.videoBytes, "video", "videos")
  push(a.mediaOther, a.mediaOtherBytes, "media block", "media blocks")
  if (a.gsRefs > 0) parts.push(`${a.gsRefs} gs:// ${a.gsRefs === 1 ? "ref" : "refs"}`)
  if (a.fileRefs > 0) parts.push(`${a.fileRefs} file ${a.fileRefs === 1 ? "ref" : "refs"}`)
  return parts.length === 0 ? undefined : parts.join(" · ")
}

const scanAnthropicVertexAttachments = (value: Json, out: VertexAttachmentSummary): void => {
  if (Array.isArray(value)) {
    for (const item of value) scanAnthropicVertexAttachments(item, out)
    return
  }
  if (!isJsonObject(value)) return
  if (value["type"] === "image" && isJsonObject(value["source"])) {
    const src = value["source"]
    const bytes = typeof src["data"] === "string" ? base64Bytes(src["data"]) : 0
    recordVertexMedia(out, "image", bytes)
    if (typeof src["url"] === "string") {
      if (/^gs:\/\//i.test(src["url"].trim())) out.gsRefs++
      else if (src["url"].trim() !== "") out.fileRefs++
    }
    return
  }
  if (value["type"] === "document" && isJsonObject(value["source"])) {
    const src = value["source"]
    const bytes = typeof src["data"] === "string" ? base64Bytes(src["data"]) : 0
    recordVertexMedia(out, "document", bytes)
    if (typeof src["url"] === "string") {
      if (/^gs:\/\//i.test(src["url"].trim())) out.gsRefs++
      else if (src["url"].trim() !== "") out.fileRefs++
    }
    return
  }
  for (const v of Object.values(value)) scanAnthropicVertexAttachments(v, out)
}

interface VertexParsedTurn {
  readonly role: string
  readonly text: string
  readonly fullText: string
}

const parseVertexPart = (
  part: Json,
  attachments: VertexAttachmentSummary,
  counts: { functionCalls: number; functionResponses: number },
  scrubbed: Set<string>,
  basePath: string,
): { readonly plainText: string; readonly fullText: string } => {
  if (typeof part === "string") return { plainText: part, fullText: part }
  if (!isJsonObject(part)) return { plainText: "", fullText: "" }
  if (typeof part["text"] === "string") return { plainText: part["text"], fullText: part["text"] }
  const inlineData = part["inlineData"] ?? part["inline_data"]
  if (isJsonObject(inlineData)) {
    const mime = inlineData["mimeType"] ?? inlineData["mime_type"]
    const bytes = typeof inlineData["data"] === "string" ? base64Bytes(inlineData["data"]) : 0
    recordVertexMedia(attachments, allowlistedMediaClass(mime), bytes)
    return { plainText: "", fullText: "" }
  }
  const fileData = part["fileData"] ?? part["file_data"]
  if (isJsonObject(fileData)) {
    const mime = fileData["mimeType"] ?? fileData["mime_type"]
    recordVertexMedia(attachments, allowlistedMediaClass(mime), 0)
    const uri = fileData["fileUri"] ?? fileData["file_uri"]
    if (typeof uri === "string" && uri.trim() !== "") {
      if (/^gs:\/\//i.test(uri.trim())) attachments.gsRefs++
      else attachments.fileRefs++
    }
    return { plainText: "", fullText: "" }
  }
  const fnCall = part["functionCall"] ?? part["function_call"]
  if (isJsonObject(fnCall)) {
    counts.functionCalls++
    const scrubbedCall = scrubCredentials(fnCall, `${basePath}.functionCall`, scrubbed)
    const name = typeof fnCall["name"] === "string" && fnCall["name"].trim() !== "" ? fnCall["name"].trim() : "function"
    const argsText = isJsonObject(scrubbedCall) && scrubbedCall["args"] !== undefined ? Result.getOrElse(canonicalJson(scrubbedCall["args"]), () => "") : ""
    return { plainText: "", fullText: argsText === "" ? `[functionCall: ${name}]` : `[functionCall: ${name} ${argsText}]` }
  }
  const fnResp = part["functionResponse"] ?? part["function_response"]
  if (isJsonObject(fnResp)) {
    counts.functionResponses++
    const scrubbedResp = scrubCredentials(fnResp, `${basePath}.functionResponse`, scrubbed)
    const name = typeof fnResp["name"] === "string" && fnResp["name"].trim() !== "" ? fnResp["name"].trim() : "function"
    const respText =
      isJsonObject(scrubbedResp) && scrubbedResp["response"] !== undefined ? Result.getOrElse(canonicalJson(scrubbedResp["response"]), () => "") : ""
    return { plainText: "", fullText: respText === "" ? `[functionResponse: ${name}]` : `[functionResponse: ${name} ${respText}]` }
  }
  return { plainText: "", fullText: "" }
}

const extractVertexSystemText = (
  source: JsonObject,
  attachments: VertexAttachmentSummary,
  counts: { functionCalls: number; functionResponses: number },
  scrubbed: Set<string>,
): string => {
  const sysInst = source["systemInstruction"] ?? source["system_instruction"]
  if (sysInst !== undefined) {
    if (typeof sysInst === "string") return sysInst
    if (isJsonObject(sysInst) && Array.isArray(sysInst["parts"])) {
      return sysInst["parts"]
        .map((p) => parseVertexPart(p, attachments, counts, scrubbed, "systemInstruction").plainText)
        .filter((t) => t.length > 0)
        .join("\n\n")
    }
    return extractTextBlocks(sysInst)
  }
  if (source["system"] !== undefined) return extractTextBlocks(source["system"])
  return ""
}

const parseVertexTurns = (
  source: JsonObject,
  attachments: VertexAttachmentSummary,
  counts: { functionCalls: number; functionResponses: number },
  scrubbed: Set<string>,
): { readonly turns: ReadonlyArray<VertexParsedTurn>; readonly invalidBodyShape: boolean } => {
  if (source["contents"] !== undefined) {
    const rawContents = source["contents"]
    if (!Array.isArray(rawContents)) return { turns: [], invalidBodyShape: true }
    const turns = rawContents.flatMap((entry): ReadonlyArray<VertexParsedTurn> => {
      if (typeof entry === "string") return [{ role: "user", text: entry, fullText: entry }]
      if (!isJsonObject(entry)) return []
      const role = safeVertexRole(entry["role"])
      const rawParts = entry["parts"]
      if (!Array.isArray(rawParts)) {
        const text = extractTextBlocks(entry["content"])
        return [{ role, text, fullText: text }]
      }
      const parsedParts = rawParts.map((p) => parseVertexPart(p, attachments, counts, scrubbed, "contents.parts"))
      return [
        {
          role,
          text: parsedParts
            .map((p) => p.plainText)
            .filter((t) => t.length > 0)
            .join("\n\n"),
          fullText: parsedParts
            .map((p) => p.fullText)
            .filter((t) => t.length > 0)
            .join("\n\n"),
        },
      ]
    })
    return { turns, invalidBodyShape: false }
  }
  if (source["messages"] !== undefined) {
    if (!Array.isArray(source["messages"])) return { turns: [], invalidBodyShape: true }
    scanAnthropicVertexAttachments(source["messages"], attachments)
    const turns = source["messages"].flatMap((item): ReadonlyArray<VertexParsedTurn> => {
      if (!isJsonObject(item)) return []
      const role = safeVertexRole(item["role"])
      const text = extractTextBlocks(item["content"])
      return [{ role, text, fullText: text }]
    })
    return { turns, invalidBodyShape: false }
  }
  return { turns: [], invalidBodyShape: false }
}

const extractVertexTools = (
  source: JsonObject,
  scrubbed: Set<string>,
): { readonly tools: ReadonlyArray<ParsedTool>; readonly riskCategories: ReadonlyArray<string> } => {
  const tools: Array<ParsedTool> = []
  const risks = new Set<string>()

  const pushTool = (rawName: string | undefined, rawType: string | undefined, spec: Json, basePath: string, forcedRisk?: string): void => {
    const risk = forcedRisk ?? highRiskCategoryOf(rawType, rawName)
    if (risk !== undefined) risks.add(risk)
    const displayName = rawName !== undefined && rawName.trim() !== "" ? rawName.trim() : risk ?? "tool"
    const scrubbedSpec = scrubCredentials(spec, basePath, scrubbed)
    tools.push({ name: displayName, ...(risk === undefined ? {} : { riskCategory: risk }), scrubbedSpec })
  }

  if (Array.isArray(source["tools"])) {
    for (const item of source["tools"]) {
      if (!isJsonObject(item)) continue
      const fnDecls = item["functionDeclarations"] ?? item["function_declarations"]
      const hasGeminiShape =
        fnDecls !== undefined ||
        item["codeExecution"] !== undefined ||
        item["code_execution"] !== undefined ||
        item["computerUse"] !== undefined ||
        item["computer_use"] !== undefined ||
        item["retrieval"] !== undefined ||
        item["googleSearch"] !== undefined ||
        item["google_search"] !== undefined ||
        item["googleSearchRetrieval"] !== undefined ||
        item["google_search_retrieval"] !== undefined ||
        item["urlContext"] !== undefined ||
        item["url_context"] !== undefined ||
        item["googleMaps"] !== undefined ||
        item["google_maps"] !== undefined

      if (hasGeminiShape) {
        if (Array.isArray(fnDecls)) {
          for (const decl of fnDecls) {
            if (!isJsonObject(decl)) continue
            pushTool(typeof decl["name"] === "string" ? decl["name"] : undefined, undefined, decl, "tools.functionDeclarations")
          }
        }
        if (item["codeExecution"] !== undefined || item["code_execution"] !== undefined) {
          pushTool("code_execution", "code_execution", item["codeExecution"] ?? item["code_execution"] ?? {}, "tools.codeExecution", "code_execution")
        }
        if (item["computerUse"] !== undefined || item["computer_use"] !== undefined) {
          pushTool("computer_use", "computer_use", item["computerUse"] ?? item["computer_use"] ?? {}, "tools.computerUse", "computer_use")
        }
        // Retrieval (`vertexRagStore`/`vertexAiSearch`) is already classified as `vertex.data_read`: no duplicate high-risk finding.
        if (item["retrieval"] !== undefined) {
          const scrubbedSpec = scrubCredentials(item["retrieval"], "tools.retrieval", scrubbed)
          tools.push({ name: "retrieval", scrubbedSpec })
        }
        for (const [keyA, keyB, label] of [
          ["googleSearch", "google_search", "google_search"],
          ["googleSearchRetrieval", "google_search_retrieval", "google_search_retrieval"],
          ["urlContext", "url_context", "url_context"],
          ["googleMaps", "google_maps", "google_maps"],
        ] as const) {
          const v = item[keyA] ?? item[keyB]
          if (v !== undefined) {
            tools.push({ name: label, scrubbedSpec: scrubCredentials(v, `tools.${keyA}`, scrubbed) })
          }
        }
      } else {
        // Anthropic-on-Vertex tool entry
        const fn = item["function"]
        if (isJsonObject(fn)) {
          pushTool(typeof fn["name"] === "string" ? fn["name"] : undefined, typeof item["type"] === "string" ? item["type"] : undefined, item, "tools")
        } else {
          pushTool(typeof item["name"] === "string" ? item["name"] : undefined, typeof item["type"] === "string" ? item["type"] : undefined, item, "tools")
        }
      }
    }
  }

  // Anthropic-on-Vertex remote MCP servers
  if (Array.isArray(source["mcp_servers"]) && source["mcp_servers"].length > 0) {
    risks.add("remote MCP server (mcp_servers)")
    for (const server of source["mcp_servers"]) {
      if (!isJsonObject(server)) continue
      const scrubbedSpec = scrubCredentials(server, "mcp_servers", scrubbed)
      const name = typeof server["name"] === "string" && server["name"].trim() !== "" ? server["name"].trim() : "mcp_server"
      tools.push({ name, riskCategory: "remote MCP server (mcp_servers)", scrubbedSpec })
    }
  }

  return { tools, riskCategories: [...risks] }
}

const knownVertexKeys = new Set([
  "systemInstruction",
  "system_instruction",
  "system",
  "contents",
  "messages",
  "tools",
  "toolConfig",
  "tool_config",
  "mcp_servers",
  "generationConfig",
  "generation_config",
  "anthropic_version",
  "anthropicVersion",
  "maxTokens",
  "max_tokens",
  "maxOutputTokens",
  "max_output_tokens",
  "temperature",
  "topP",
  "top_p",
  "topK",
  "top_k",
  "candidateCount",
  "candidate_count",
  "thinking",
  "stream",
  "stopSequences",
  "stop_sequences",
  "stop",
])

/**
 * Extracts structured, D29-safe `llm:*` facts, high-risk tool findings, and
 * honesty caveats for Vertex AI inference calls (`generateContent`,
 * `streamGenerateContent`, `rawPredict`, `streamRawPredict`, `countTokens`).
 *
 * In `redacted` mode (the GCP absent default), emits gate-computed counts and
 * numbers ONLY: zero prompt text, zero tool/function names, zero raw MIME
 * strings, and zero `fileUri` strings.
 */
export const extractVertexLlmPayload = (
  source: JsonObject,
  visibility: PayloadVisibility,
  options: { readonly where?: string; readonly maxFullChars?: number } = {},
): LlmExtractedPayload => {
  const mode = normalizePayloadVisibility(visibility, "gcp")
  const hideText = mode === "counts_only" || mode === "tool_names"
  const where = options.where ?? "body"
  const maxChars = mode === "full" ? (options.maxFullChars ?? payloadVisibilityMaxChars.full) : payloadVisibilityMaxChars.redacted_text
  const facts: Array<IntentFact> = []
  const findings: Array<LlmHighRiskToolFinding> = []
  const truncated: Array<string> = []
  const unshown = new Set<string>()
  const policyRedacted = new Set<string>()
  let earlierTurnsOmitted = 0

  // 1. Inference settings (allowlisted numeric/boolean params only; unknown generationConfig keys scrubbed/flagged).
  const paramParts: Array<string> = []
  const seenParams = new Set<string>()
  const scanParams = (obj: JsonObject, prefix: string): void => {
    const handled = new Set<string>()
    for (const [rawKey, outKey] of vertexNumericParamKeys) {
      const v = obj[rawKey]
      if (v === undefined) continue
      handled.add(rawKey)
      if (seenParams.has(outKey)) continue
      if (typeof v === "number" && Number.isFinite(v)) {
        paramParts.push(`${outKey}: ${v}`)
        seenParams.add(outKey)
      } else if (typeof v === "string") {
        const name = prefix === "" ? rawKey : `${prefix}.${rawKey}`
        if (mode === "full") unshown.add(name)
        else policyRedacted.add(name)
      }
    }
    for (const [rawKey, outKey] of booleanParamKeys) {
      const v = obj[rawKey]
      if (v === undefined) continue
      handled.add(rawKey)
      if (seenParams.has(outKey)) continue
      if (typeof v === "boolean") {
        paramParts.push(`${outKey}: ${String(v)}`)
        seenParams.add(outKey)
      } else if (typeof v === "string") {
        const name = prefix === "" ? rawKey : `${prefix}.${rawKey}`
        if (mode === "full") unshown.add(name)
        else policyRedacted.add(name)
      }
    }
    for (const tcKey of ["thinkingConfig", "thinking_config"] as const) {
      const tc = obj[tcKey]
      if (tc === undefined) continue
      handled.add(tcKey)
      const budget = isJsonObject(tc) ? (tc["thinkingBudget"] ?? tc["thinking_budget"]) : undefined
      if (typeof budget === "number" && Number.isFinite(budget)) {
        paramParts.push(`thinking: ${budget}`)
      } else if (mode === "full") {
        unshown.add(prefix === "" ? tcKey : `${prefix}.${tcKey}`)
      } else {
        policyRedacted.add(prefix === "" ? tcKey : `${prefix}.${tcKey}`)
      }
      if (isJsonObject(tc)) {
        for (const key of Object.keys(tc)) {
          if (key === "thinkingBudget" || key === "thinking_budget" || tc[key] === undefined) continue
          const path = prefix === "" ? `${tcKey}.${key}` : `${prefix}.${tcKey}.${key}`
          if (credentialKeyPattern.test(key) || mode === "full") unshown.add(path)
          else policyRedacted.add(path)
        }
      }
    }
    const thinking = obj["thinking"]
    if (thinking !== undefined) {
      handled.add("thinking")
      if (isJsonObject(thinking) && typeof thinking["budget_tokens"] === "number" && Number.isFinite(thinking["budget_tokens"])) {
        paramParts.push(`thinking: ${thinking["budget_tokens"]}`)
      } else if (mode === "full") {
        unshown.add(prefix === "" ? "thinking" : `${prefix}.thinking`)
      } else {
        policyRedacted.add(prefix === "" ? "thinking" : `${prefix}.thinking`)
      }
    }
    for (const stringParam of ["stopSequences", "stop_sequences", "stop"] as const) {
      if (obj[stringParam] !== undefined) {
        handled.add(stringParam)
        const name = prefix === "" ? stringParam : `${prefix}.${stringParam}`
        if (mode === "full") unshown.add(name)
        else policyRedacted.add(name)
      }
    }
    if (prefix !== "") {
      for (const key of Object.keys(obj)) {
        if (handled.has(key) || obj[key] === undefined) continue
        const name = `${prefix}.${key}`
        if (credentialKeyPattern.test(key) || mode === "full") unshown.add(name)
        else policyRedacted.add(name)
      }
    }
  }
  const genConfig = source["generationConfig"] ?? source["generation_config"]
  const genConfigKey = source["generationConfig"] !== undefined ? "generationConfig" : "generation_config"
  if (genConfig !== undefined) {
    if (isJsonObject(genConfig)) scanParams(genConfig, genConfigKey)
    else if (mode === "full") unshown.add(genConfigKey)
    else policyRedacted.add(genConfigKey)
  }
  scanParams(source, "")
  if (paramParts.length > 0) {
    facts.push({ key: "llm:params", label: "Inference settings", value: paramParts.join(" · "), code: false })
  }

  // 2. Parse system prompt, contents/messages, attachments, and functionCall/functionResponse counts.
  const attachments = newVertexAttachmentSummary()
  const fnCounts = { functionCalls: 0, functionResponses: 0 }
  const scrubbedInTurns = new Set<string>()
  const systemText = extractVertexSystemText(source, attachments, fnCounts, scrubbedInTurns)
  const { turns, invalidBodyShape } = parseVertexTurns(source, attachments, fnCounts, scrubbedInTurns)
  if (!hideText) {
    for (const s of scrubbedInTurns) unshown.add(s)
  } else {
    for (const s of scrubbedInTurns) {
      if (credentialKeyPattern.test(s)) unshown.add(s)
    }
  }
  if (invalidBodyShape) {
    const key = source["contents"] !== undefined ? "contents" : "messages"
    if (hideText) policyRedacted.add(key)
    else unshown.add(key)
  }
  const totalTurnChars = turns.reduce((sum, t) => sum + t.text.length, 0)
  if (turns.length > 0 || fnCounts.functionCalls > 0 || fnCounts.functionResponses > 0 || (hideText && systemText.length > 0)) {
    const formatted = formatTurnsFact(
      turns.map((t) => t.role),
      totalTurnChars,
      {
        ...(hideText ? { systemChars: systemText.length } : {}),
        functionCalls: fnCounts.functionCalls,
        functionResponses: fnCounts.functionResponses,
      },
    )
    facts.push({ key: "llm:turns", label: "Conversation", value: formatted.value, code: false })
    if (formatted.truncated) truncated.push("turns")
  }

  // 3. Attachments (allowlisted media classes ONLY; zero raw MIME strings or fileUri strings).
  const rawAttachmentText = formatVertexAttachments(attachments)
  if (rawAttachmentText !== undefined) {
    const bounded = boundText(rawAttachmentText, maxAttachmentsFactChars)
    facts.push({ key: "llm:attachments", label: "Attachments & URIs", value: bounded, code: false })
    if (rawAttachmentText.length > maxAttachmentsFactChars) truncated.push("attachments")
  }

  // 4. Tools & high-risk tool findings.
  // In `counts_only` mode (GCP legacy `redacted`), emit gate-computed count ONLY.
  const { tools, riskCategories } = extractVertexTools(source, unshown)
  if (riskCategories.length > 0) {
    findings.push({ kind: "llm-high-risk-tool", categories: riskCategories, where })
  }
  if (tools.length > 0) {
    if (mode === "counts_only") {
      const countText = `${tools.length} ${tools.length === 1 ? "tool" : "tools"}`
      const riskText = riskCategories.length > 0 ? ` (${riskCategories.length} high risk)` : ""
      facts.push({ key: "llm:tools", label: "Declared tools", value: `${countText}${riskText}`, code: false })
      policyRedacted.add("tools")
    } else if (mode === "full") {
      const specs = tools.slice(0, maxDisplayedToolNames).map((t) => ({
        name: t.name,
        ...(t.riskCategory === undefined ? {} : { risk: t.riskCategory }),
        spec: t.scrubbedSpec ?? {},
      }))
      const extra = tools.length > maxDisplayedToolNames ? { omitted: tools.length - maxDisplayedToolNames } : {}
      const rawJson = Result.getOrElse(canonicalJson({ tools: specs, ...extra }), () => "")
      const bounded = boundText(rawJson, maxChars)
      facts.push({ key: "llm:tools", label: "Declared tools", value: bounded, code: false })
      if (rawJson.length > maxChars || tools.length > maxDisplayedToolNames) truncated.push("tools")
    } else {
      const shown = tools.slice(0, maxDisplayedToolNames).map((t) => (t.riskCategory !== undefined ? `${t.name} [high risk]` : t.name))
      const overflow = tools.length - shown.length
      const rawValue = overflow > 0 ? `${shown.join(", ")} (+${overflow} more)` : shown.join(", ")
      const bounded = boundText(rawValue, maxToolsSummaryChars)
      facts.push({ key: "llm:tools", label: "Declared tools", value: bounded, code: false })
      if (overflow > 0 || rawValue.length > maxToolsSummaryChars) truncated.push("tools")
    }
  }

  // toolConfig / tool_config: fail closed rather than silently dropping.
  for (const tcKey of ["toolConfig", "tool_config"] as const) {
    const tc = source[tcKey]
    if (tc === undefined) continue
    if (hideText) {
      scrubCredentials(tc, tcKey, unshown)
      policyRedacted.add(tcKey)
    } else {
      const scrubbed = scrubCredentials(tc, tcKey, unshown)
      const rawText = Result.getOrUndefined(canonicalJson(scrubbed))
      if (rawText === undefined) unshown.add(tcKey)
      else {
        facts.push({ key: `member:${tcKey}`, label: tcKey, value: boundText(rawText, maxChars), code: false })
        if (rawText.length > maxChars) truncated.push(tcKey)
      }
    }
  }

  // 5. Latest user prompt BEFORE System prompt.
  if (hideText) {
    if (turns.length > 0) policyRedacted.add(source["contents"] !== undefined ? "contents" : "messages")
    if (systemText.length > 0) {
      policyRedacted.add(
        source["systemInstruction"] !== undefined
          ? "systemInstruction"
          : source["system_instruction"] !== undefined
            ? "system_instruction"
            : "system",
      )
    }
  } else if (mode === "redacted_text") {
    if (turns.length > 0) {
      let lastUserIdx = -1
      for (let i = turns.length - 1; i >= 0; i--) {
        if (turns[i]?.role === "user") {
          lastUserIdx = i
          break
        }
      }
      const chosenIdx = lastUserIdx >= 0 ? lastUserIdx : turns.length - 1
      const chosen = turns[chosenIdx]
      earlierTurnsOmitted = turns.length - 1
      const omittedEntry = formatOmittedTurnsEntry(chosenIdx, turns.length)
      if (omittedEntry !== undefined) policyRedacted.add(omittedEntry)
      if (chosen !== undefined && chosen.text.length > 0) {
        const label = chosen.role === "user" ? "Latest user prompt" : `Latest turn (${chosen.role})`
        facts.push({ key: "llm:latest-user", label, value: boundText(chosen.text, maxChars), code: false })
        if (chosen.text.length > maxChars) truncated.push("messages")
      }
    }
    if (systemText.length > 0) {
      facts.push({ key: "llm:system", label: "System prompt", value: boundText(systemText, maxChars), code: false })
      if (systemText.length > maxChars) truncated.push("system")
    }
  } else {
    // full mode
    if (turns.length > 0) {
      const rendered = turns.map((t) => `[${t.role}] ${t.fullText}`).join("\n\n")
      const label = turns.length === 1 && turns[0]?.role === "user" ? "Latest user prompt" : "Conversation messages"
      facts.push({ key: "llm:latest-user", label, value: boundText(rendered, maxChars), code: false })
      if (rendered.length > maxChars) truncated.push("messages")
    }
    if (systemText.length > 0) {
      facts.push({ key: "llm:system", label: "System prompt", value: boundText(systemText, maxChars), code: false })
      if (systemText.length > maxChars) truncated.push("system")
    }
  }

  // 6. Unrecognized top-level body keys: fail closed (never silently dropped).
  for (const [k, v] of Object.entries(source)) {
    if (knownVertexKeys.has(k) || v === undefined) continue
    if (credentialKeyPattern.test(k)) {
      unshown.add(k)
      continue
    }
    if (hideText) {
      policyRedacted.add(k)
      continue
    }
    const scrubbed = scrubCredentials(v, k, unshown)
    const rawText = typeof scrubbed === "string" ? scrubbed : Result.getOrUndefined(canonicalJson(scrubbed))
    if (rawText === undefined) {
      unshown.add(k)
      continue
    }
    facts.push({ key: `member:${k}`, label: k, value: boundText(rawText, maxChars), code: false })
    if (rawText.length > maxChars) truncated.push(k)
  }

  return {
    facts,
    findings,
    truncated: [...new Set(truncated)].sort(),
    unshown: [...unshown].sort(),
    policyRedacted: [...policyRedacted].sort(),
    earlierTurnsOmitted,
  }
}

// ---------------------------------------------------------------- Direct LLM structured extractor

const directLlmNumericParamKeys: ReadonlyArray<readonly [string, string]> = [
  ...vertexNumericParamKeys,
  ["max_completion_tokens", "maxTokens"],
]

const knownDirectLlmKeys = new Set([
  ...knownVertexKeys,
  ...knownStructuredKeys,
  "model",
  "input",
  "instructions",
  "provider",
  "max_completion_tokens",
  "max_output_tokens",
  "response_format",
  "tool_choice",
  "parallel_tool_calls",
  "reasoning",
  "store",
  "user",
])

/**
 * Extracts structured, D29-safe `llm:*` facts, high-risk tool findings, and
 * honesty caveats for Tier-1 direct LLM request bodies (OpenAI Chat /
 * Responses / Completions, Anthropic Messages / `count_tokens`, Gemini
 * `generateContent` / `countTokens`, and OpenRouter).
 *
 * In `redacted` mode (the direct LLM absent default), emits gate-computed
 * counts and numbers ONLY: zero prompt text, zero tool/function names, zero
 * raw MIME strings, zero file URIs, and zero credentials.
 */
export const extractDirectLlmPayload = (
  source: JsonObject,
  visibility: PayloadVisibility,
  options: { readonly where?: string; readonly maxFullChars?: number } = {},
): LlmExtractedPayload => {
  const mode = normalizePayloadVisibility(visibility, "llm")
  const hideText = mode === "counts_only" || mode === "tool_names"
  const where = options.where ?? "body"
  const maxChars = mode === "full" ? (options.maxFullChars ?? payloadVisibilityMaxChars.full) : payloadVisibilityMaxChars.redacted_text
  const facts: Array<IntentFact> = []
  const findings: Array<LlmHighRiskToolFinding> = []
  const truncated: Array<string> = []
  const unshown = new Set<string>()
  const policyRedacted = new Set<string>()
  let earlierTurnsOmitted = 0

  // 1. Inference settings (allowlisted numeric/boolean params only).
  const paramParts: Array<string> = []
  const seenParams = new Set<string>()
  const scanParams = (obj: JsonObject, prefix: string): void => {
    const handled = new Set<string>()
    for (const [rawKey, outKey] of directLlmNumericParamKeys) {
      const v = obj[rawKey]
      if (v === undefined) continue
      handled.add(rawKey)
      if (seenParams.has(outKey)) continue
      if (typeof v === "number" && Number.isFinite(v)) {
        paramParts.push(`${outKey}: ${v}`)
        seenParams.add(outKey)
      } else if (typeof v === "string") {
        const name = prefix === "" ? rawKey : `${prefix}.${rawKey}`
        if (mode === "full") unshown.add(name)
        else policyRedacted.add(name)
      }
    }
    for (const [rawKey, outKey] of booleanParamKeys) {
      const v = obj[rawKey]
      if (v === undefined) continue
      handled.add(rawKey)
      if (seenParams.has(outKey)) continue
      if (typeof v === "boolean") {
        paramParts.push(`${outKey}: ${String(v)}`)
        seenParams.add(outKey)
      } else if (typeof v === "string") {
        const name = prefix === "" ? rawKey : `${prefix}.${rawKey}`
        if (mode === "full") unshown.add(name)
        else policyRedacted.add(name)
      }
    }
    for (const tcKey of ["thinkingConfig", "thinking_config"] as const) {
      const tc = obj[tcKey]
      if (tc === undefined) continue
      handled.add(tcKey)
      const budget = isJsonObject(tc) ? (tc["thinkingBudget"] ?? tc["thinking_budget"]) : undefined
      if (typeof budget === "number" && Number.isFinite(budget)) {
        paramParts.push(`thinking: ${budget}`)
      } else if (mode === "full") {
        unshown.add(prefix === "" ? tcKey : `${prefix}.${tcKey}`)
      } else {
        policyRedacted.add(prefix === "" ? tcKey : `${prefix}.${tcKey}`)
      }
    }
    const thinking = obj["thinking"]
    if (thinking !== undefined) {
      handled.add("thinking")
      if (isJsonObject(thinking) && typeof thinking["budget_tokens"] === "number" && Number.isFinite(thinking["budget_tokens"])) {
        paramParts.push(`thinking: ${thinking["budget_tokens"]}`)
      } else if (mode === "full") {
        unshown.add(prefix === "" ? "thinking" : `${prefix}.thinking`)
      } else {
        policyRedacted.add(prefix === "" ? "thinking" : `${prefix}.thinking`)
      }
    }
    for (const stringParam of ["reasoning_effort", "stopSequences", "stop_sequences", "stop"] as const) {
      if (obj[stringParam] !== undefined) {
        handled.add(stringParam)
        const name = prefix === "" ? stringParam : `${prefix}.${stringParam}`
        if (mode === "full") unshown.add(name)
        else policyRedacted.add(name)
      }
    }
    if (prefix !== "") {
      for (const key of Object.keys(obj)) {
        if (handled.has(key) || obj[key] === undefined) continue
        const name = `${prefix}.${key}`
        if (credentialKeyPattern.test(key) || mode === "full") unshown.add(name)
        else policyRedacted.add(name)
      }
    }
  }
  const genConfig = source["generationConfig"] ?? source["generation_config"]
  const genConfigKey = source["generationConfig"] !== undefined ? "generationConfig" : "generation_config"
  if (genConfig !== undefined) {
    if (isJsonObject(genConfig)) scanParams(genConfig, genConfigKey)
    else if (mode === "full") unshown.add(genConfigKey)
    else policyRedacted.add(genConfigKey)
  }
  scanParams(source, "")
  if (paramParts.length > 0) {
    facts.push({ key: "llm:params", label: "Inference settings", value: paramParts.join(" · "), code: false })
  }

  // 2. Parse system / instructions, turns (Gemini contents, Anthropic/OpenAI messages, Responses input, legacy prompt), attachments, and function call counts.
  const attachments = newVertexAttachmentSummary()
  const fnCounts = { functionCalls: 0, functionResponses: 0 }
  const scrubbedInTurns = new Set<string>()
  const systemText =
    source["instructions"] !== undefined
      ? extractTextBlocks(source["instructions"])
      : extractVertexSystemText(source, attachments, fnCounts, scrubbedInTurns)

  let turns: ReadonlyArray<VertexParsedTurn> = []
  let invalidBodyShape = false
  let turnField = "messages"

  if (source["contents"] !== undefined) {
    turnField = "contents"
    const parsed = parseVertexTurns(source, attachments, fnCounts, scrubbedInTurns)
    turns = parsed.turns
    invalidBodyShape = parsed.invalidBodyShape
  } else if (source["messages"] !== undefined) {
    turnField = "messages"
    const parsed = parseVertexTurns(source, attachments, fnCounts, scrubbedInTurns)
    turns = parsed.turns
    invalidBodyShape = parsed.invalidBodyShape
    // Also capture OpenAI data/image_url/input_audio/file attachments cleanly into allowlisted classes only.
    if (Array.isArray(source["messages"])) {
      for (const msg of source["messages"]) {
        if (!isJsonObject(msg) || !Array.isArray(msg["content"])) continue
        for (const block of msg["content"]) {
          if (!isJsonObject(block)) continue
          if (block["type"] === "image_url") {
            recordVertexMedia(attachments, "image", 0)
            const imgUrl = block["image_url"]
            const url = isJsonObject(imgUrl) ? imgUrl["url"] : undefined
            if (typeof url === "string" && url.trim() !== "" && !url.startsWith("data:")) attachments.fileRefs++
          } else if (block["type"] === "input_audio") {
            recordVertexMedia(attachments, "audio", 0)
          } else if (block["type"] === "file" || block["type"] === "input_file") {
            recordVertexMedia(attachments, "document", 0)
          }
        }
      }
    }
  } else if (source["input"] !== undefined) {
    turnField = "input"
    const rawInput = source["input"]
    if (typeof rawInput === "string") {
      turns = [{ role: "user", text: rawInput, fullText: rawInput }]
    } else if (Array.isArray(rawInput)) {
      turns = rawInput.flatMap((entry): ReadonlyArray<VertexParsedTurn> => {
        if (typeof entry === "string") return [{ role: "user", text: entry, fullText: entry }]
        if (!isJsonObject(entry)) return []
        const role = safeVertexRole(entry["role"] ?? "user")
        const text = extractTextBlocks(entry["content"] ?? entry["text"])
        return [{ role, text, fullText: text }]
      })
    } else {
      invalidBodyShape = true
    }
  } else if (typeof source["prompt"] === "string") {
    turnField = "prompt"
    turns = [{ role: "user", text: source["prompt"], fullText: source["prompt"] }]
  }

  for (const s of scrubbedInTurns) {
    if (!hideText || credentialKeyPattern.test(s)) unshown.add(s)
  }
  if (invalidBodyShape) {
    if (hideText) policyRedacted.add(turnField)
    else unshown.add(turnField)
  }

  const totalTurnChars = turns.reduce((sum, t) => sum + t.text.length, 0)
  if (turns.length > 0 || fnCounts.functionCalls > 0 || fnCounts.functionResponses > 0 || (hideText && systemText.length > 0)) {
    const formatted = formatTurnsFact(
      turns.map((t) => t.role),
      totalTurnChars,
      {
        ...(hideText ? { systemChars: systemText.length } : {}),
        functionCalls: fnCounts.functionCalls,
        functionResponses: fnCounts.functionResponses,
      },
    )
    facts.push({ key: "llm:turns", label: "Conversation", value: formatted.value, code: false })
    if (formatted.truncated) truncated.push("turns")
  }

  // 3. Attachments (allowlisted media classes ONLY; zero raw MIME strings or file URIs).
  const rawAttachmentText = formatVertexAttachments(attachments)
  if (rawAttachmentText !== undefined) {
    const bounded = boundText(rawAttachmentText, maxAttachmentsFactChars)
    facts.push({ key: "llm:attachments", label: "Attachments & URIs", value: bounded, code: false })
    if (rawAttachmentText.length > maxAttachmentsFactChars) truncated.push("attachments")
  }

  // 4. Tools & high-risk tool findings.
  // In `counts_only` mode (direct LLM legacy `redacted`), emit gate-computed count ONLY.
  const { tools, riskCategories } = extractVertexTools(source, unshown)
  if (riskCategories.length > 0) {
    findings.push({ kind: "llm-high-risk-tool", categories: riskCategories, where })
  }
  if (tools.length > 0) {
    if (mode === "counts_only") {
      const countText = `${tools.length} ${tools.length === 1 ? "tool" : "tools"}`
      const riskText = riskCategories.length > 0 ? ` (${riskCategories.length} high risk)` : ""
      facts.push({ key: "llm:tools", label: "Declared tools", value: `${countText}${riskText}`, code: false })
      policyRedacted.add("tools")
    } else if (mode === "full") {
      const specs = tools.slice(0, maxDisplayedToolNames).map((t) => ({
        name: t.name,
        ...(t.riskCategory === undefined ? {} : { risk: t.riskCategory }),
        spec: t.scrubbedSpec ?? {},
      }))
      const extra = tools.length > maxDisplayedToolNames ? { omitted: tools.length - maxDisplayedToolNames } : {}
      const rawJson = Result.getOrElse(canonicalJson({ tools: specs, ...extra }), () => "")
      const bounded = boundText(rawJson, maxChars)
      facts.push({ key: "llm:tools", label: "Declared tools", value: bounded, code: false })
      if (rawJson.length > maxChars || tools.length > maxDisplayedToolNames) truncated.push("tools")
    } else {
      const shown = tools.slice(0, maxDisplayedToolNames).map((t) => (t.riskCategory !== undefined ? `${t.name} [high risk]` : t.name))
      const overflow = tools.length - shown.length
      const rawValue = overflow > 0 ? `${shown.join(", ")} (+${overflow} more)` : shown.join(", ")
      const bounded = boundText(rawValue, maxToolsSummaryChars)
      facts.push({ key: "llm:tools", label: "Declared tools", value: bounded, code: false })
      if (overflow > 0 || rawValue.length > maxToolsSummaryChars) truncated.push("tools")
    }
  }

  for (const tcKey of ["toolConfig", "tool_config"] as const) {
    const tc = source[tcKey]
    if (tc === undefined) continue
    if (hideText) {
      scrubCredentials(tc, tcKey, unshown)
      policyRedacted.add(tcKey)
    } else {
      const scrubbed = scrubCredentials(tc, tcKey, unshown)
      const rawText = Result.getOrUndefined(canonicalJson(scrubbed))
      if (rawText === undefined) unshown.add(tcKey)
      else {
        facts.push({ key: `member:${tcKey}`, label: tcKey, value: boundText(rawText, maxChars), code: false })
        if (rawText.length > maxChars) truncated.push(tcKey)
      }
    }
  }

  // 5. Latest user prompt BEFORE System prompt.
  const systemField =
    source["instructions"] !== undefined
      ? "instructions"
      : source["systemInstruction"] !== undefined
        ? "systemInstruction"
        : source["system_instruction"] !== undefined
          ? "system_instruction"
          : "system"
  if (hideText) {
    if (turns.length > 0) policyRedacted.add(turnField)
    if (systemText.length > 0) policyRedacted.add(systemField)
  } else if (mode === "redacted_text") {
    if (turns.length > 0) {
      let lastUserIdx = -1
      for (let i = turns.length - 1; i >= 0; i--) {
        if (turns[i]?.role === "user") {
          lastUserIdx = i
          break
        }
      }
      const chosenIdx = lastUserIdx >= 0 ? lastUserIdx : turns.length - 1
      const chosen = turns[chosenIdx]
      earlierTurnsOmitted = turns.length - 1
      const omittedEntry = formatOmittedTurnsEntry(chosenIdx, turns.length)
      if (omittedEntry !== undefined) policyRedacted.add(omittedEntry)
      if (chosen !== undefined && chosen.text.length > 0) {
        const label = chosen.role === "user" ? "Latest user prompt" : `Latest turn (${chosen.role})`
        facts.push({ key: "llm:latest-user", label, value: boundText(chosen.text, maxChars), code: false })
        if (chosen.text.length > maxChars) truncated.push(turnField)
      }
    }
    if (systemText.length > 0) {
      facts.push({ key: "llm:system", label: "System prompt", value: boundText(systemText, maxChars), code: false })
      if (systemText.length > maxChars) truncated.push(systemField)
    }
  } else {
    if (turns.length > 0) {
      const rendered = turns.map((t) => `[${t.role}] ${t.fullText}`).join("\n\n")
      const label = turns.length === 1 && turns[0]?.role === "user" ? "Latest user prompt" : "Conversation messages"
      facts.push({ key: "llm:latest-user", label, value: boundText(rendered, maxChars), code: false })
      if (rendered.length > maxChars) truncated.push(turnField)
    }
    if (systemText.length > 0) {
      facts.push({ key: "llm:system", label: "System prompt", value: boundText(systemText, maxChars), code: false })
      if (systemText.length > maxChars) truncated.push(systemField)
    }
  }

  // 6. Unrecognized top-level body keys: fail closed.
  for (const [k, v] of Object.entries(source)) {
    if (knownDirectLlmKeys.has(k) || v === undefined) continue
    if (credentialKeyPattern.test(k)) {
      unshown.add(k)
      continue
    }
    if (hideText) {
      policyRedacted.add(k)
      continue
    }
    const scrubbed = scrubCredentials(v, k, unshown)
    const rawText = typeof scrubbed === "string" ? scrubbed : Result.getOrUndefined(canonicalJson(scrubbed))
    if (rawText === undefined) {
      unshown.add(k)
      continue
    }
    facts.push({ key: `member:${k}`, label: k, value: boundText(rawText, maxChars), code: false })
    if (rawText.length > maxChars) truncated.push(k)
  }

  return {
    facts,
    findings,
    truncated: [...new Set(truncated)].sort(),
    unshown: [...unshown].sort(),
    policyRedacted: [...policyRedacted].sort(),
    earlierTurnsOmitted,
  }
}
