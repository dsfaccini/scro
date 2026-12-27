/**
 * The Polar gate's deny answers, in the shape of Polar's own errors:
 * `{"error": "<Name>", "detail": "<text>"}`, which its CLI and SDKs print.
 */
import type { DeniedRequest, DenyShape, Unclassified } from "@scro/core"
import { describePolar, type PolarActionName, type PolarDecision } from "@scro/core/polar"

export const polarUnclassifiedMessage = (failure: Unclassified): string => `scro: ${failure.message}`

/** What to do instead of an action no policy allows. */
const locked: Partial<Record<PolarActionName, string>> = {
  "webhook.write": "scro: changing webhook endpoints is not allowed through scro: Polar answers with a signing secret. Ask the person to do it in the Polar dashboard, or use the sandbox.",
  "customer_session.create": "scro: creating a customer session is not allowed through scro: its token signs in as the customer. Read the customer with GET /v1/customers/{id}/state.",
  "token.mint": "scro: access tokens are not allowed through scro. Ask the person to create the token in the Polar dashboard and add it to scro.",
  "payout.write": "scro: payouts are not allowed through scro. Ask the person to do it in the Polar dashboard.",
}

export const polarPolicyDenyMessage = (decision: PolarDecision): string => {
  const actions = decision.actions.filter((d) => d.mode === "deny").map((d) => d.action)
  const known = actions.map(({ action }) => locked[action]).find((message) => message !== undefined)
  return known ?? `scro: denied: ${actions.map(describePolar).join(" and ") || "the Polar request"}. The policy denies it. Ask the person to change the policy.`
}

const maxMessageLength = 4096
const fallback = "scro: denied the request"

const messageOf = (message: string): string => {
  const kept = message
    .toWellFormed()
    .replace(/\p{Cc}/gu, (ch) => (ch === "\n" ? "\n" : ""))
    .trim()
  const prefixed = kept.startsWith("scro: ") ? kept : kept === "" ? fallback : `scro: ${kept}`
  return [...prefixed].slice(0, maxMessageLength).join("")
}

/** Never a `429`: an SDK would send the request again by itself. */
const statusOf = (status: number): number => (status >= 400 && status <= 499 && status !== 429 ? status : 403)

export const polarDenyAnswer = (_request: DeniedRequest, deny: { readonly status: number; readonly message: string; readonly pendingApproval: boolean }): DenyShape => ({
  decision: "deny",
  status: statusOf(deny.status),
  content_type: "application/json",
  body: JSON.stringify({ error: deny.pendingApproval ? "ScroApprovalPending" : "ScroDenied", detail: messageOf(deny.message) }),
})
