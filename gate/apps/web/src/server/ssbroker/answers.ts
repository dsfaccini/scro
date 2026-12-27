/**
 * The broker gate's deny answers, in the broker's own error shape
 * `{"error": code, "message": text}`, which session-syncer's admin client prints.
 */
import type { DeniedRequest, DenyShape } from "@scro/core"
import { type SsbrokerCallAction, type SsbrokerDecision, ssbrokerActionSummary } from "@scro/core/ssbroker"

export const ssbrokerActionText = (action: SsbrokerCallAction): string => ssbrokerActionSummary(action)

export const ssbrokerPolicyDenyMessage = (decision: SsbrokerDecision): string => {
  const denied = decision.actions.filter((d) => d.mode === "deny").map((d) => `${d.action.action} (${ssbrokerActionSummary(d.action)})`)
  return `scro: denied ${denied.length === 0 ? "the broker request" : denied.join(" and ")} by policy\nAsk the person to do it, or propose a narrower rule with scro policy propose --gate ssbroker.`
}

const maxMessageLength = 4096
const fallbackMessage = "scro: denied the request"

const ssbrokerMessage = (message: string): string => {
  const kept = message
    .toWellFormed()
    .replace(/\p{Cc}/gu, (ch) => (ch === "\n" ? "\n" : ""))
    .trim()
  const prefixed = kept.startsWith("scro: ") ? kept : kept === "" ? fallbackMessage : `scro: ${kept}`
  return [...prefixed].slice(0, maxMessageLength).join("")
}

/** A status the admin client reports rather than retries. */
const ssbrokerStatus = (status: number): number => (status >= 400 && status <= 499 && status !== 429 ? status : 403)

export const ssbrokerDenyAnswer = (
  _request: DeniedRequest,
  deny: { readonly status: number; readonly message: string; readonly pendingApproval: boolean },
): DenyShape => ({
  decision: "deny",
  status: ssbrokerStatus(deny.status),
  content_type: "application/json",
  body: JSON.stringify({ error: deny.pendingApproval ? "scro_approval_pending" : "scro_denied", message: ssbrokerMessage(deny.message) }),
})
