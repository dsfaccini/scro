/**
 * Deny and refusal text helpers for the shared direct LLM gate (`llm`).
 */
import type { AuthorizeRequest, DeniedRequest, DenyShape, Unclassified } from "@scro/core"
import { llmActionWhere, type LlmCallAction, type LlmDecision } from "@scro/core/llm"

export const llmActionText = (action: LlmCallAction): string => llmActionWhere(action)

export const llmUnclassifiedMessage = (_call: AuthorizeRequest, failure: Unclassified): string =>
  `scro: denied direct LLM request: ${failure.message}`

export const llmPolicyDenyMessage = (decision: LlmDecision): string => {
  const denied = decision.actions.filter((d) => d.mode === "deny").map((d) => llmActionText(d.action))
  const what = denied.length === 0 ? "direct LLM request" : denied.join(" and ")
  return `scro: denied ${what}: the policy denies it`
}

export const llmDenyAnswer = (
  _request: DeniedRequest,
  deny: { readonly status: number; readonly message: string; readonly pendingApproval: boolean },
): DenyShape => {
  const status = deny.status >= 400 && deny.status <= 599 ? deny.status : 403
  return {
    decision: "deny",
    status,
    content_type: "application/json",
    body: JSON.stringify({
      error: {
        message: deny.message,
        type: deny.pendingApproval ? "scro_approval_pending" : "scro_policy_denied",
        code: deny.pendingApproval ? "SCRO_APPROVAL_PENDING" : "SCRO_POLICY_DENIED",
      },
    }),
  }
}
