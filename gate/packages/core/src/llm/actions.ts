/**
 * The shared direct LLM gate's closed action taxonomy (`decisions/llm-gate.md`).
 *
 * - `llm.read`: explicit closed metadata-only list (default `allow`, cap `none`).
 * - `llm.invoke`: synchronous inference (default `allow` for definite known
 *   models only; unknown models always force `ask` in `policy.ts`).
 * - `llm.tool_invoke`: additive high-risk server-side/remote tool capability or
 *   unreadable/cut inference body (default `ask`, cap 60 m / 20).
 * - `llm.file_write`: file, vector store, container, cache, or search store
 *   writes (default `ask`, cap 60 m / 20).
 * - `llm.job_create`: batch, fine-tuning, eval, or tuned model jobs
 *   (default `ask`, cap 60 m / 20).
 * - `llm.token_mint`: OpenAI Realtime ephemeral client secret minting
 *   (default `ask`, cap `none`, loophole warning).
 * - `llm.other`: catch-all for every unlisted route/method (including unlisted
 *   GETs and file/container/batch output content downloads; default `ask`, cap `none`).
 */
import type { ActionMeta } from "../policy"

export const llmActionNames = [
  "llm.read",
  "llm.invoke",
  "llm.tool_invoke",
  "llm.file_write",
  "llm.job_create",
  "llm.token_mint",
  "llm.other",
] as const

export type LlmActionName = (typeof llmActionNames)[number]

export type LlmConditionKey = "provider" | "model"

export const llmActions: Readonly<Record<LlmActionName, ActionMeta<LlmConditionKey>>> = {
  "llm.read": {
    description: "Read provider metadata (models, key status, batch/file metadata, token counts)",
    defaultMode: "allow",
    grantCap: "none",
    locked: false,
    conditions: ["provider"],
  },
  "llm.invoke": {
    description: "Call a model for synchronous inference",
    defaultMode: "allow",
    grantCap: { minutes: 480, uses: 50_000 },
    widthCaps: {
      anyOperation: { minutes: 480, uses: 50_000 },
      modelFamily: { minutes: 480, uses: 50_000 },
      anyModel: { minutes: 240, uses: 10_000 },
    },
    capReason: "Inference grants cap at 8 hours and 50,000 uses for a model or vendor family, and 4 hours and 10,000 uses across any model.",
    locked: false,
    conditions: ["provider", "model"],
  },
  "llm.tool_invoke": {
    description: "Invoke a model with high-risk built-in or remote server-side tools, or an unreadable inference body",
    defaultMode: "ask",
    grantCap: { minutes: 60, uses: 20 },
    capReason: "High-risk tool grants cap at 1 hour and 20 uses because remote MCP, computer use, or code execution act outside plain text completion.",
    locked: false,
    conditions: ["provider", "model"],
  },
  "llm.file_write": {
    description: "Upload, modify, or delete provider files, vector stores, containers, caches, or search stores",
    defaultMode: "ask",
    grantCap: { minutes: 60, uses: 20 },
    capReason: "File and store writes cap at 1 hour and 20 uses.",
    locked: false,
    conditions: ["provider"],
  },
  "llm.job_create": {
    description: "Create asynchronous batch, fine-tuning, evaluation, or model-tuning jobs",
    defaultMode: "ask",
    grantCap: { minutes: 60, uses: 20 },
    capReason: "Background job creation caps at 1 hour and 20 uses because jobs incur larger asynchronous spend.",
    locked: false,
    conditions: ["provider"],
  },
  "llm.token_mint": {
    description: "Mint an ephemeral client secret for Realtime sessions",
    defaultMode: "ask",
    grantCap: "none",
    locked: false,
    conditions: ["provider"],
    loophole: {
      risk: "Minted client secrets authenticate directly to the provider outside scro for up to the proxy lifetime cap.",
      narrower: "Keep llm.token_mint asking so each ephemeral session secret is approved individually.",
    },
  },
  "llm.other": {
    description: "Call an unlisted direct LLM route or download file/output content",
    defaultMode: "ask",
    grantCap: "none",
    locked: false,
    conditions: ["provider"],
  },
}

/** Actions an agent proposal must not turn into `allow` without the person making the change directly. */
const highImpactActions: ReadonlySet<LlmActionName> = new Set([
  "llm.tool_invoke",
  "llm.file_write",
  "llm.job_create",
  "llm.token_mint",
  "llm.other",
])

export const isLlmHighImpact = (action: LlmActionName): boolean => highImpactActions.has(action)
