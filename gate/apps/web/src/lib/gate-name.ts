import { revealInvisible } from "@scro/core"

const names: ReadonlyMap<string, string> = new Map([
  ["github", "GitHub"],
  ["aws", "AWS"],
  ["gcp", "Google Cloud"],
  ["googleworkspace", "Google Workspace"],
  ["azure", "Azure"],
  ["cloudflare", "Cloudflare"],
  ["railway", "Railway"],
  ["fly", "Fly.io"],
  ["hetzner", "Hetzner Cloud"],
  ["slack", "Slack"],
  ["ssbroker", "Session Syncer broker"],
  ["polar", "Polar"],
  ["llm", "Direct LLM"],
  ["mcp", "MCP"],
  ["pg", "PostgreSQL"],
  ["ssh", "SSH"],
  ["route", "API key"],
])

/** Branded service gates whose logos self-identify without extra text on touch devices. */
const brandedServiceGates: ReadonlySet<string> = new Set([
  "github",
  "aws",
  "gcp",
  "googleworkspace",
  "azure",
  "cloudflare",
  "railway",
  "fly",
  "hetzner",
  "slack",
  "polar",
])

const llmProviders: ReadonlyMap<string, string> = new Map([
  ["openai", "OpenAI"],
  ["anthropic", "Anthropic"],
  ["google", "Google"],
  ["gemini", "Google"],
  ["openrouter", "OpenRouter"],
  ["deepseek", "DeepSeek"],
  ["xai", "xAI"],
  ["mistral", "Mistral"],
])

/** A gate's name as the app shows it, and its id (invisible chars revealed) when the app knows no name for it. */
export const gateName = (id: string): string => names.get(id) ?? revealInvisible(id)

/** Proxy-verified structural caller channel: service gate, API key, or MCP. */
export type CallerSurfaceKind = "service" | "api-key" | "mcp"

export interface CallerSurface {
  readonly kind: CallerSurfaceKind
  readonly label: string
  readonly badge?: "KEY" | "MCP"
  readonly tooltip: string
  readonly touchLabel: boolean
}

export type ProviderHint = ReadonlyArray<{ readonly label: string; readonly text: string }> | string | undefined

/** Display name for a verified LLM provider id. */
export const llmProviderName = (raw: string): string => {
  const trimmed = raw.trim()
  if (trimmed === "") return ""
  const known = llmProviders.get(trimmed.toLowerCase())
  if (known !== undefined) return known
  return revealInvisible(`${trimmed.charAt(0).toUpperCase()}${trimmed.slice(1)}`)
}

const providerHintOf = (hint: ProviderHint): string => {
  if (typeof hint === "string") return llmProviderName(hint)
  if (hint === undefined) return ""
  const chip = hint.find((item) => item.label.toLowerCase() === "provider")
  return chip === undefined ? "" : llmProviderName(chip.text)
}

/** Map a proxy-verified `gate` (and optional LLM provider chip/string) to its caller surface display metadata. */
export const callerSurfaceOf = (gate: string, providerHint?: ProviderHint): CallerSurface => {
  if (gate === "route") {
    return { kind: "api-key", label: "API key", badge: "KEY", tooltip: "API key", touchLabel: false }
  }
  if (gate === "llm") {
    const provider = providerHintOf(providerHint)
    const label = provider === "" ? "Direct LLM · API key" : `${provider} · API key`
    return { kind: "api-key", label, badge: "KEY", tooltip: label, touchLabel: false }
  }
  if (gate === "mcp") {
    return { kind: "mcp", label: "MCP", badge: "MCP", tooltip: "MCP server", touchLabel: false }
  }
  if (gate === "pg") {
    return { kind: "mcp", label: "PostgreSQL · MCP", tooltip: "PostgreSQL · MCP", touchLabel: true }
  }
  const label = gateName(gate)
  return {
    kind: "service",
    label,
    tooltip: label,
    touchLabel: !brandedServiceGates.has(gate),
  }
}
