/**
 * Tier-1 direct LLM provider mapping and catalog-free model grammar
 * (`decisions/llm-gate.md`). Zero static model catalogs (Principle #11).
 */
import { Schema } from "effect"

export const llmProviders = ["openai", "anthropic", "gemini", "openrouter"] as const
export const LlmProvider = Schema.Literals(llmProviders)
export type LlmProvider = typeof LlmProvider.Type

/** Canonical bare hostnames of the pinned Tier-1 direct LLM providers. */
export const llmHosts: ReadonlyArray<string> = [
  "api.openai.com",
  "api.anthropic.com",
  "generativelanguage.googleapis.com",
  "openrouter.ai",
]

const hostToProvider: Readonly<Record<string, LlmProvider>> = {
  "api.openai.com": "openai",
  "api.anthropic.com": "anthropic",
  "generativelanguage.googleapis.com": "gemini",
  "openrouter.ai": "openrouter",
}

/** Resolves a canonical lowercase hostname (without port) to its Tier-1 provider, or `undefined`. */
export const llmProviderOfHost = (hostname: string): LlmProvider | undefined => hostToProvider[hostname.toLowerCase()]

export const llmModelMaxLength = 200

/**
 * Single pinned anchored grammar for direct LLM model identifiers:
 * lowercase/uppercase alphanumeric segments separated by `/`, allowing
 * `.`, `_`, `:`, `-` inside segments. Rejects `*`, whitespace, control chars,
 * `..`, and empty segments.
 */
export const llmModelPatternSource =
  "^[A-Za-z0-9][A-Za-z0-9._:-]*(?:\\/[A-Za-z0-9][A-Za-z0-9._:-]*)*$"

const llmModelPattern = new RegExp(llmModelPatternSource)

/** OpenRouter structural `vendor/<model>` family regex (zero static catalogs). */
const openRouterFamilyPattern = /^([a-z0-9][a-z0-9._-]*)\/[^/]+$/

/**
 * Validates a direct LLM model identifier (`body.model` or Gemini path model).
 * Fails closed on empty strings, values over 200 chars, untrimmed input,
 * glob characters (`*`), control characters, `..`, empty path segments
 * (`//`, leading or trailing `/`), and anything outside the pinned grammar.
 */
export const isValidLlmModel = (raw: string): boolean => {
  if (raw.length === 0 || raw.length > llmModelMaxLength) return false
  if (raw !== raw.trim()) return false
  if (raw.includes("*") || raw.includes("..")) return false
  if (raw.startsWith("/") || raw.endsWith("/") || raw.includes("//")) return false
  for (let i = 0; i < raw.length; i++) {
    const code = raw.charCodeAt(i)
    if (code <= 0x1f || code === 0x7f) return false
  }
  return llmModelPattern.test(raw)
}

/**
 * Deterministic structural `vendor/*` family shortcut for OpenRouter ONLY.
 * Returns `undefined` for OpenAI, Anthropic, and Gemini (zero static catalogs).
 */
export const llmModelFamily = (provider: LlmProvider, model: string | undefined): string | undefined => {
  if (provider !== "openrouter" || model === undefined) return undefined
  if (model.includes("..") || model.includes("*")) return undefined
  const m = openRouterFamilyPattern.exec(model)
  const vendor = m?.[1]
  return vendor === undefined ? undefined : `${vendor}/*`
}
