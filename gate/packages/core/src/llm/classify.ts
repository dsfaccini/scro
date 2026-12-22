/**
 * Pure closed-route classifier for the opt-in shared direct LLM gate (`llm`)
 * covering Tier-1 providers: `openai`, `anthropic`, `gemini`, `openrouter`.
 *
 * Fail-closed invariants (`decisions/llm-gate.md`):
 * - Any host outside the pinned Tier-1 host set is `Unclassified`.
 * - Unlisted routes on ALL methods (including unlisted GETs and content
 *   downloads such as `GET /v1/files/{id}/content`) map to `llm.other` (`ask`).
 * - OpenRouter inference bodies containing `"models"` (alongside or instead of
 *   scalar `model`, even single-element or equal-valued) fail closed to
 *   `model: undefined, unknown: ["model"]`.
 * - Cut (`body_truncated`), streamed, empty, non-object JSON, duplicate-key
 *   JSON, missing/non-string `model`, or invalid model syntax on inference
 *   routes fail closed to `model: undefined, unknown: ["model"]`, emit a
 *   `body-not-read` / `body-not-json` finding, and add additive `llm.tool_invoke`.
 * - High-risk server-side/remote tool declarations emit additive `llm.tool_invoke`.
 */
import { Result } from "effect"
import { type AuthorizeRequest, authorizeRequestBody } from "../authorize-request"
import type { Unclassified } from "../gate-module"
import { isJsonObject, parseStrictJson } from "../github/classify/json"
import { extractDirectLlmPayload } from "../llm-payload"
import type { JsonObject } from "../render-model"
import type { LlmActionName } from "./actions"
import { isValidLlmModel, type LlmProvider, llmProviderOfHost } from "./model"

export const llmTargetKinds = ["provider", "model"] as const
export type LlmTargetKind = (typeof llmTargetKinds)[number]

export type LlmFinding =
  | { readonly kind: "body-not-read" }
  | { readonly kind: "body-not-json" }
  | { readonly kind: "openrouter-models-array" }
  | { readonly kind: "invalid-model" }
  | { readonly kind: "llm-high-risk-tool"; readonly categories: ReadonlyArray<string>; readonly where: string }

export interface LlmCallAction {
  readonly action: LlmActionName
  readonly operationId: string
  /** Set on `llm.other` so rules can optionally match `llm.other:{operationId}`. */
  readonly operation?: string
  readonly provider: LlmProvider
  readonly model?: string
  readonly targets: Readonly<Partial<Record<LlmTargetKind, string>>>
  readonly unknown: ReadonlyArray<LlmTargetKind>
  readonly unresolved: ReadonlyArray<LlmTargetKind>
}

export interface LlmClassification {
  readonly url: string
  readonly provider: LlmProvider
  readonly operationId: string
  readonly promptBearing: boolean
  readonly actions: ReadonlyArray<LlmCallAction>
  readonly findings: ReadonlyArray<LlmFinding>
}

const isWriteMethod = (method: string): boolean => method === "POST" || method === "PUT" || method === "PATCH" || method === "DELETE"

const isSingleSegment = (value: string): boolean => value.length > 0 && !value.includes("/") && value !== "." && value !== ".."

const promptBearingOps: ReadonlySet<string> = new Set([
  "openai:chat.completions.create",
  "openai:responses.create",
  "openai:completions.create",
  "openai:embeddings.create",
  "openai:moderations.create",
  "openai:audio.create",
  "openai:images.create",
  "anthropic:messages.create",
  "anthropic:messages.count_tokens",
  "gemini:models.generateContent",
  "gemini:models.streamGenerateContent",
  "gemini:models.embedContent",
  "gemini:models.batchEmbedContents",
  "gemini:models.countTokens",
  "gemini:models.batchGenerateContent",
  "openrouter:chat.completions.create",
  "openrouter:completions.create",
  "openrouter:embeddings.create",
  "openrouter:responses.create",
])

/** Whether an operation carries prompt/message bodies that must pass through `payloadVisibility`. */
export const isPromptBearingLlmOperation = (operationId: string): boolean => promptBearingOps.has(operationId)

interface MatchedRoute {
  readonly action: LlmActionName
  readonly operationId: string
  readonly pathModel?: string
  readonly isOther?: boolean
}

const parseGeminiModelVerb = (path: string): { readonly version: string; readonly model: string; readonly verb: string } | undefined => {
  const m = /^\/(v1(?:beta|alpha)?)\/models\/([^/:]+):([A-Za-z][A-Za-z0-9]*)$/.exec(path)
  if (m?.[1] === undefined || m[2] === undefined || m[3] === undefined) return undefined
  let decoded: string
  try {
    decoded = decodeURIComponent(m[2])
  } catch {
    return undefined
  }
  return { version: m[1], model: decoded, verb: m[3] }
}

const matchOpenAiRoute = (method: string, path: string): MatchedRoute => {
  if (method === "GET") {
    if (path === "/v1/models") return { action: "llm.read", operationId: "openai:models.list" }
    const modelId = /^\/v1\/models\/([^/]+)$/.exec(path)?.[1]
    if (modelId !== undefined && isSingleSegment(modelId)) return { action: "llm.read", operationId: "openai:models.get" }
    if (path === "/v1/batches") return { action: "llm.read", operationId: "openai:batches.list" }
    const batchId = /^\/v1\/batches\/([^/]+)$/.exec(path)?.[1]
    if (batchId !== undefined && isSingleSegment(batchId)) return { action: "llm.read", operationId: "openai:batches.get" }
    if (path === "/v1/files") return { action: "llm.read", operationId: "openai:files.list" }
    const fileId = /^\/v1\/files\/([^/]+)$/.exec(path)?.[1]
    if (fileId !== undefined && isSingleSegment(fileId)) return { action: "llm.read", operationId: "openai:files.get" }
    return { action: "llm.other", operationId: `openai:other.${method.toLowerCase()}`, isOther: true }
  }
  if (method === "POST") {
    if (path === "/v1/chat/completions") return { action: "llm.invoke", operationId: "openai:chat.completions.create" }
    if (path === "/v1/responses") return { action: "llm.invoke", operationId: "openai:responses.create" }
    if (path === "/v1/completions") return { action: "llm.invoke", operationId: "openai:completions.create" }
    if (path === "/v1/embeddings") return { action: "llm.invoke", operationId: "openai:embeddings.create" }
    if (path === "/v1/moderations") return { action: "llm.invoke", operationId: "openai:moderations.create" }
    if (/^\/v1\/audio\/[^/]+$/.test(path)) return { action: "llm.invoke", operationId: "openai:audio.create" }
    if (/^\/v1\/images\/[^/]+$/.test(path)) return { action: "llm.invoke", operationId: "openai:images.create" }
    if (path === "/v1/realtime/client_secrets" || path === "/v1/realtime/translations/client_secrets") {
      return { action: "llm.token_mint", operationId: "openai:realtime.client_secrets.create" }
    }
    if (path === "/v1/batches") return { action: "llm.job_create", operationId: "openai:batches.create" }
    if (path === "/v1/fine_tuning/jobs") return { action: "llm.job_create", operationId: "openai:fine_tuning.jobs.create" }
    if (path === "/v1/evals") return { action: "llm.job_create", operationId: "openai:evals.create" }
    if (path === "/v1/files" || path.startsWith("/v1/files/")) return { action: "llm.file_write", operationId: "openai:files.write" }
  }
  if (method === "DELETE" && path.startsWith("/v1/files/")) {
    return { action: "llm.file_write", operationId: "openai:files.delete" }
  }
  if (isWriteMethod(method)) {
    if (path === "/v1/vector_stores" || path.startsWith("/v1/vector_stores/")) {
      return { action: "llm.file_write", operationId: "openai:vector_stores.write" }
    }
    if (path === "/v1/containers" || path.startsWith("/v1/containers/")) {
      return { action: "llm.file_write", operationId: "openai:containers.write" }
    }
  }
  return { action: "llm.other", operationId: `openai:other.${method.toLowerCase()}`, isOther: true }
}

const matchAnthropicRoute = (method: string, path: string): MatchedRoute => {
  if (method === "GET") {
    if (path === "/v1/models") return { action: "llm.read", operationId: "anthropic:models.list" }
    const modelId = /^\/v1\/models\/([^/]+)$/.exec(path)?.[1]
    if (modelId !== undefined && isSingleSegment(modelId)) return { action: "llm.read", operationId: "anthropic:models.get" }
    if (path === "/v1/files") return { action: "llm.read", operationId: "anthropic:files.list" }
    const fileId = /^\/v1\/files\/([^/]+)$/.exec(path)?.[1]
    if (fileId !== undefined && isSingleSegment(fileId)) return { action: "llm.read", operationId: "anthropic:files.get" }
    if (path === "/v1/messages/batches") return { action: "llm.read", operationId: "anthropic:messages.batches.list" }
    const batchId = /^\/v1\/messages\/batches\/([^/]+)$/.exec(path)?.[1]
    if (batchId !== undefined && isSingleSegment(batchId)) return { action: "llm.read", operationId: "anthropic:messages.batches.get" }
    return { action: "llm.other", operationId: `anthropic:other.${method.toLowerCase()}`, isOther: true }
  }
  if (method === "POST") {
    if (path === "/v1/messages") return { action: "llm.invoke", operationId: "anthropic:messages.create" }
    if (path === "/v1/messages/count_tokens") return { action: "llm.read", operationId: "anthropic:messages.count_tokens" }
    if (path === "/v1/messages/batches") return { action: "llm.job_create", operationId: "anthropic:messages.batches.create" }
    if (path === "/v1/files" || path.startsWith("/v1/files/")) return { action: "llm.file_write", operationId: "anthropic:files.write" }
  }
  if (method === "DELETE" && path.startsWith("/v1/files/")) {
    return { action: "llm.file_write", operationId: "anthropic:files.delete" }
  }
  return { action: "llm.other", operationId: `anthropic:other.${method.toLowerCase()}`, isOther: true }
}

const matchGeminiRoute = (method: string, path: string): MatchedRoute => {
  if (path === "/upload" || path.startsWith("/upload/")) {
    return { action: "llm.file_write", operationId: "gemini:files.upload" }
  }
  const verbMatch = parseGeminiModelVerb(path)
  if (method === "POST" && verbMatch !== undefined) {
    switch (verbMatch.verb) {
      case "countTokens":
        return { action: "llm.read", operationId: "gemini:models.countTokens", pathModel: verbMatch.model }
      case "generateContent":
      case "streamGenerateContent":
      case "embedContent":
      case "batchEmbedContents":
        return { action: "llm.invoke", operationId: `gemini:models.${verbMatch.verb}`, pathModel: verbMatch.model }
      case "batchGenerateContent":
        return { action: "llm.job_create", operationId: "gemini:models.batchGenerateContent", pathModel: verbMatch.model }
    }
  }
  if (method === "GET") {
    if (/^\/v1(?:beta|alpha)?\/models$/.test(path)) return { action: "llm.read", operationId: "gemini:models.list" }
    const modelId = /^\/v1(?:beta|alpha)?\/models\/([^/:]+)$/.exec(path)?.[1]
    if (modelId !== undefined && isSingleSegment(modelId)) return { action: "llm.read", operationId: "gemini:models.get" }
    if (/^\/v1(?:beta|alpha)?\/files$/.test(path)) return { action: "llm.read", operationId: "gemini:files.list" }
    const fileId = /^\/v1(?:beta|alpha)?\/files\/([^/:]+)$/.exec(path)?.[1]
    if (fileId !== undefined && isSingleSegment(fileId)) return { action: "llm.read", operationId: "gemini:files.get" }
    if (/^\/v1(?:beta|alpha)?\/batches$/.test(path)) return { action: "llm.read", operationId: "gemini:batches.list" }
    const batchId = /^\/v1(?:beta|alpha)?\/batches\/([^/:]+)$/.exec(path)?.[1]
    if (batchId !== undefined && isSingleSegment(batchId)) return { action: "llm.read", operationId: "gemini:batches.get" }
    return { action: "llm.other", operationId: `gemini:other.${method.toLowerCase()}`, isOther: true }
  }
  if (isWriteMethod(method)) {
    if (/^\/v1(?:beta|alpha)?\/(?:files|cachedContents|fileSearchStores)(?:\/|$)/.test(path)) {
      return { action: "llm.file_write", operationId: "gemini:storage.write" }
    }
    if (/^\/v1(?:beta|alpha)?\/tunedModels(?:\/|$)/.test(path)) {
      return { action: "llm.job_create", operationId: "gemini:tunedModels.write" }
    }
  }
  return { action: "llm.other", operationId: `gemini:other.${method.toLowerCase()}`, isOther: true }
}

const matchOpenRouterRoute = (method: string, path: string): MatchedRoute => {
  if (method === "GET") {
    if (path === "/api/v1/models") return { action: "llm.read", operationId: "openrouter:models.list" }
    if (path === "/api/v1/key") return { action: "llm.read", operationId: "openrouter:key.get" }
    return { action: "llm.other", operationId: `openrouter:other.${method.toLowerCase()}`, isOther: true }
  }
  if (method === "POST") {
    if (path === "/api/v1/chat/completions") return { action: "llm.invoke", operationId: "openrouter:chat.completions.create" }
    if (path === "/api/v1/completions") return { action: "llm.invoke", operationId: "openrouter:completions.create" }
    if (path === "/api/v1/embeddings") return { action: "llm.invoke", operationId: "openrouter:embeddings.create" }
    if (path === "/api/v1/responses") return { action: "llm.invoke", operationId: "openrouter:responses.create" }
  }
  return { action: "llm.other", operationId: `openrouter:other.${method.toLowerCase()}`, isOther: true }
}

const matchRoute = (provider: LlmProvider, method: string, path: string): MatchedRoute => {
  switch (provider) {
    case "openai":
      return matchOpenAiRoute(method, path)
    case "anthropic":
      return matchAnthropicRoute(method, path)
    case "gemini":
      return matchGeminiRoute(method, path)
    case "openrouter":
      return matchOpenRouterRoute(method, path)
  }
}

const hasOwn = (obj: JsonObject, key: string): boolean => Object.prototype.hasOwnProperty.call(obj, key)

const extractHighRiskFindings = (body: JsonObject): ReadonlyArray<LlmFinding> =>
  extractDirectLlmPayload(body, "redacted", { where: "body" }).findings

const parseHttpsUrl = (
  raw: string,
): { readonly hostname: string; readonly port: string; readonly pathname: string; readonly search: string } | undefined => {
  const m = /^https:\/\/([A-Za-z0-9.-]+)(?::([0-9]+))?(\/[^?#]*)?(\?[^#]*)?$/.exec(raw)
  if (m?.[1] === undefined) return undefined
  return {
    hostname: m[1],
    port: m[2] ?? "",
    pathname: m[3] ?? "/",
    search: m[4] ?? "",
  }
}

export const classifyLlmCall = (call: AuthorizeRequest): Result.Result<LlmClassification, Unclassified> => {
  const parsedUrl = parseHttpsUrl(call.url)
  if (parsedUrl === undefined) {
    return Result.fail({ code: "bad-url", message: "request URL must be a valid HTTPS URL" })
  }
  if (parsedUrl.port !== "" && parsedUrl.port !== "443") {
    return Result.fail({ code: "unsupported-port", message: `direct LLM gate does not accept port ${parsedUrl.port}` })
  }
  const provider = llmProviderOfHost(parsedUrl.hostname)
  if (provider === undefined) {
    return Result.fail({ code: "unsupported-host", message: `host ${parsedUrl.hostname} is not a Tier-1 direct LLM host` })
  }
  if (parsedUrl.pathname.includes("..") || parsedUrl.pathname.includes("//")) {
    return Result.fail({ code: "ambiguous-path", message: "request path contains traversal or empty segments" })
  }

  const method = call.method.toUpperCase()
  const path = parsedUrl.pathname
  const matched = matchRoute(provider, method, path)
  const canonicalUrl = `https://${parsedUrl.hostname.toLowerCase()}${path}${parsedUrl.search}`
  const promptBearing = isPromptBearingLlmOperation(matched.operationId)
  const findings: Array<LlmFinding> = []

  if (matched.action !== "llm.invoke") {
    const validPathModel = matched.pathModel !== undefined && isValidLlmModel(matched.pathModel) ? matched.pathModel : undefined
    const action: LlmCallAction = {
      action: matched.action,
      operationId: matched.operationId,
      ...(matched.isOther === true ? { operation: matched.operationId } : {}),
      provider,
      ...(validPathModel === undefined ? {} : { model: validPathModel }),
      targets: { provider, ...(validPathModel === undefined ? {} : { model: validPathModel }) },
      unknown: [],
      unresolved: [],
    }
    return Result.succeed({ url: canonicalUrl, provider, operationId: matched.operationId, promptBearing, actions: [action], findings })
  }

  // Inference route: inspect body strictly (fail closed on cut/streamed/non-JSON/duplicate-key/missing or invalid model).
  const bytes = authorizeRequestBody(call)
  let bodyUnreadable = false
  let modelInvalid = false
  let model: string | undefined = undefined
  const unknown: Array<LlmTargetKind> = []
  let highRiskTools = false

  if (call.body_streamed === true || call.body_truncated) {
    bodyUnreadable = true
    findings.push({ kind: "body-not-read" })
    unknown.push("model")
  } else if (bytes.length === 0) {
    bodyUnreadable = true
    findings.push({ kind: "body-not-json" })
    unknown.push("model")
  } else {
    const parsed = parseStrictJson(bytes)
    if (Result.isFailure(parsed) || !isJsonObject(parsed.success)) {
      bodyUnreadable = true
      findings.push({ kind: "body-not-json" })
      unknown.push("model")
    } else {
      const body = parsed.success
      const toolFindings = extractHighRiskFindings(body)
      if (toolFindings.length > 0) {
        highRiskTools = true
        findings.push(...toolFindings)
      }
      if (provider === "gemini") {
        if (matched.pathModel !== undefined && isValidLlmModel(matched.pathModel)) {
          model = matched.pathModel
        } else {
          modelInvalid = true
          findings.push({ kind: "invalid-model" })
          unknown.push("model")
        }
      } else if (provider === "openrouter" && hasOwn(body, "models")) {
        // Security Q3: whenever "models" is present on OpenRouter (even alongside scalar model), fail closed.
        findings.push({ kind: "openrouter-models-array" })
        unknown.push("model")
      } else {
        const rawModel = body["model"]
        if (typeof rawModel === "string" && isValidLlmModel(rawModel)) {
          model = rawModel
        } else {
          modelInvalid = true
          findings.push({ kind: "invalid-model" })
          unknown.push("model")
        }
      }
    }
  }

  const uniqueUnknown = [...new Set(unknown)]
  const invokeAction: LlmCallAction = {
    action: "llm.invoke",
    operationId: matched.operationId,
    provider,
    ...(model === undefined ? {} : { model }),
    targets: { provider, ...(model === undefined ? {} : { model }) },
    unknown: uniqueUnknown,
    unresolved: [],
  }
  const actions: Array<LlmCallAction> = [invokeAction]
  if (highRiskTools || bodyUnreadable || modelInvalid) {
    actions.push({
      action: "llm.tool_invoke",
      operationId: matched.operationId,
      provider,
      ...(model === undefined ? {} : { model }),
      targets: { provider, ...(model === undefined ? {} : { model }) },
      unknown: uniqueUnknown,
      unresolved: [],
    })
  }
  return Result.succeed({ url: canonicalUrl, provider, operationId: matched.operationId, promptBearing, actions, findings })
}
