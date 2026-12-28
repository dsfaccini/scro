/**
 * What a grant or a rule that covers any request of an action lets the agent
 * do, in words that go before its target: `deploy any code to` the Worker api.
 * Write each from every operation the action takes, deletes included, and not from
 * the action's description: the words must never say less than the yes allows.
 * A pair adds the words for a yes with no one target. An action with none reads `run any <action> operation on`.
 */
import type { ReachChip, ReachPhrase } from "../sentence"
import type { LlmActionName } from "./actions"

export const llmReachWords: Partial<Readonly<Record<LlmActionName, ReachPhrase>>> = {
  "llm.invoke": "send any request to",
  "llm.tool_invoke": "send any request with server-side tools (or that scro could not read) to",
  "llm.file_write": "upload, change or delete any file, store or container on",
  "llm.job_create": "create any batch, tuning or evaluation job, or change or delete any tuned model, on",
}

/** Short inline chips (`<= 3` words, `<= 36` chars) with full `scopeDetail` subtitles and `joins` for wide LLM reach phrases. */
export const llmReachChips: Partial<Readonly<Record<LlmActionName, ReachChip>>> = {
  "llm.tool_invoke": {
    chip: "run with tools",
    joins: " on",
    scopeDetail: "Covers sending any request with server-side tools (or that scro could not read).",
  },
  "llm.file_write": {
    chip: "manage files",
    joins: " on",
    scopeDetail: "Covers uploading, changing or deleting any file, store or container.",
  },
  "llm.job_create": {
    chip: "manage jobs",
    joins: " on",
    scopeDetail: "Covers creating any batch, tuning or evaluation job, or changing or deleting any tuned model.",
  },
}
