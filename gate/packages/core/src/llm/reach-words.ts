/**
 * What a grant or a rule that covers any request of an action lets the agent
 * do, in words that go before its target: `deploy any code to` the Worker api.
 * Write each from every operation the action takes, deletes included, and not from
 * the action's description: the words must never say less than the yes allows.
 * A pair adds the words for a yes with no one target. An action with none reads `run any <action> operation on`.
 */
import type { ReachPhrase } from "../sentence"
import type { LlmActionName } from "./actions"

export const llmReachWords: Partial<Readonly<Record<LlmActionName, ReachPhrase>>> = {
  "llm.invoke": "send any request to",
  "llm.tool_invoke": "send any request with server-side tools, or that scro could not read, to",
  "llm.file_write": "upload, change or delete any file, store or container on",
  "llm.job_create": "create any batch, tuning or evaluation job, or change or delete any tuned model, on",
}
