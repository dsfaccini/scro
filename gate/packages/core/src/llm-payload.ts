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

export const PayloadVisibility = Schema.Literals(["summary", "redacted", "full"])
export type PayloadVisibility = typeof PayloadVisibility.Type

/** AWS absent default preserves exposure strictly below today's 4,096-char member display. */
export const defaultAwsPayloadVisibility: PayloadVisibility = "summary"

/** GCP absent default preserves zero-prompt-persistence behavior until a person explicitly signs a change. */
export const defaultGcpPayloadVisibility: PayloadVisibility = "redacted"

/** Exposure order: reducing visibility (`full -> summary -> redacted`) loosens because approvers inspect less. */
const visibilityRank: Readonly<Record<PayloadVisibility, number>> = {
  redacted: 0,
  summary: 1,
  full: 2,
}

export const payloadVisibilityLoosens = (before: PayloadVisibility, after: PayloadVisibility): boolean =>
  visibilityRank[after] < visibilityRank[before]

export const payloadVisibilityMaxChars = {
  summary: 1024,
  full: 4096,
} as const

/** Case-insensitive substring matcher for credential-bearing keys inside tool/connector declarations. */
export const credentialKeyPattern = /(authorization|api[-_]?key|apikey|token|secret|password|credential|headers)/i

/** Allowlisted role vocabulary for `llm:turns` role flows; unknown roles render as `role`. */
const allowedRoles: ReadonlySet<string> = new Set(["user", "assistant", "system", "tool", "function"])

/** Allowlisted numeric/boolean inference parameter keys (`llm:params`). String-valued params are never rendered. */
const numericParamKeys: ReadonlyArray<readonly [string, string]> = [
  ["maxTokens", "maxTokens"],
  ["max_tokens", "maxTokens"],
  ["maxOutputTokens", "maxOutputTokens"],
  ["max_tokens_to_sample", "maxTokens"],
  ["temperature", "temperature"],
  ["topP", "topP"],
  ["top_p", "topP"],
  ["topK", "topK"],
  ["top_k", "topK"],
]

const booleanParamKeys: ReadonlyArray<readonly [string, string]> = [["stream", "stream"]]

const maxDisplayedToolNames = 16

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

const formatAttachments = (a: AttachmentSummary): string | undefined => {
  const parts: Array<string> = []
  if (a.images > 0) {
    const fmt = a.imageFormats.size === 1 ? [...a.imageFormats][0] : "image"
    const label = fmt !== undefined && fmt.includes("/") ? fmt : `image/${fmt ?? "bin"}`
    parts.push(`${a.images} ${label}${a.imageBytes > 0 ? ` (${formatBytes(a.imageBytes)})` : ""}`)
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
  const where = options.where ?? "body"
  const maxChars = visibility === "full" ? (options.maxFullChars ?? payloadVisibilityMaxChars.full) : payloadVisibilityMaxChars.summary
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
        if (visibility === "full") unshown.add(prefix === "" ? rawKey : `${prefix}.${rawKey}`)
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
        if (visibility === "full") unshown.add(prefix === "" ? rawKey : `${prefix}.${rawKey}`)
        else policyRedacted.add(prefix === "" ? rawKey : `${prefix}.${rawKey}`)
      }
    }
    const thinking = obj["thinking"]
    if (thinking !== undefined) {
      handled.add("thinking")
      if (isJsonObject(thinking) && typeof thinking["budget_tokens"] === "number" && Number.isFinite(thinking["budget_tokens"])) {
        paramParts.push(`thinking: ${thinking["budget_tokens"]}`)
      } else if (visibility === "full") {
        unshown.add(prefix === "" ? "thinking" : `${prefix}.thinking`)
      } else {
        policyRedacted.add(prefix === "" ? "thinking" : `${prefix}.thinking`)
      }
    }
    for (const stringParam of ["reasoning_effort", "stopSequences", "stop_sequences", "stop"] as const) {
      if (obj[stringParam] !== undefined) {
        handled.add(stringParam)
        const name = prefix === "" ? stringParam : `${prefix}.${stringParam}`
        if (visibility === "full") unshown.add(name)
        else policyRedacted.add(name)
      }
    }
    if (prefix !== "") {
      for (const key of Object.keys(obj)) {
        if (handled.has(key) || obj[key] === undefined) continue
        const name = `${prefix}.${key}`
        if (credentialKeyPattern.test(key) || visibility === "full") unshown.add(name)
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
  if (turns.length > 0 || (visibility === "redacted" && systemText.length > 0)) {
    const flow = turns.map((t) => t.role).join(" → ")
    const parts: Array<string> = []
    if (turns.length > 0) parts.push(`${turns.length} ${turns.length === 1 ? "turn" : "turns"} (${flow})`)
    if (totalTurnChars > 0) parts.push(`${formatCount(totalTurnChars)} chars`)
    if (visibility === "redacted" && systemText.length > 0) parts.push(`system: ${formatCount(systemText.length)} chars`)
    facts.push({ key: "llm:turns", label: "Conversation", value: parts.join(" · "), code: false })
  }

  // 3. Attachments & URIs (omit row completely when none present).
  const attachments = newAttachmentSummary()
  scanAttachments(source, attachments)
  const attachmentText = formatAttachments(attachments)
  if (attachmentText !== undefined) {
    facts.push({ key: "llm:attachments", label: "Attachments & URIs", value: attachmentText, code: false })
  }

  // 4. Tools & high-risk tool findings (omit row completely when none present; scrub credential keys recursively).
  const { tools, riskCategories } = extractTools(source, unshown)
  if (riskCategories.length > 0) {
    findings.push({ kind: "llm-high-risk-tool", categories: riskCategories, where })
  }
  if (tools.length > 0) {
    if (visibility === "full") {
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
      const value = overflow > 0 ? `${shown.join(", ")} (+${overflow} more)` : shown.join(", ")
      facts.push({ key: "llm:tools", label: "Declared tools", value, code: false })
      if (visibility === "redacted") {
        // Zero descriptions/schemas persisted in redacted mode.
      }
    }
  }

  // 5. Latest user prompt BEFORE System prompt.
  if (visibility === "redacted") {
    if (turns.length > 0) policyRedacted.add("messages")
    if (systemText.length > 0) policyRedacted.add("system")
  } else if (visibility === "summary") {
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
      if (earlierTurnsOmitted > 0) {
        policyRedacted.add(`messages (${earlierTurnsOmitted} earlier ${earlierTurnsOmitted === 1 ? "turn" : "turns"})`)
      }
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
    if (visibility === "redacted") {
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
