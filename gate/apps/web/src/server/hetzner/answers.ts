/**
 * The Hetzner Cloud gate's deny answers,
 * formatted in Hetzner Cloud API v1's error envelope so `hcloud` and SDKs print
 * the `scro:` message cleanly.
 */
import type { AuthorizeRequest, DeniedRequest, DenyShape, Unclassified } from "@scro/core"
import type { HetznerCallAction, HetznerDecision } from "@scro/core/hetzner"

export const hetznerActionText = (action: HetznerCallAction): string => {
  if (action.action === "server.create") {
    return action.server !== undefined ? `create Hetzner server ${action.server}` : "create Hetzner server"
  }
  if (action.action === "server.delete") {
    return action.server !== undefined
      ? `delete Hetzner server ${action.server}`
      : action.serverId !== undefined
        ? `delete Hetzner server ${action.serverId}`
        : "delete Hetzner server"
  }
  if (action.action === "server.rename") {
    const from = action.server ?? action.serverId ?? "server"
    return action.newName !== undefined ? `rename Hetzner server ${from} to ${action.newName}` : `rename Hetzner server ${from}`
  }
  return action.action
}

export const hetznerUnclassifiedMessage = (_call: AuthorizeRequest, failure: Unclassified): string => `scro: ${failure.message}`

export const hetznerPolicyDenyMessage = (decision: HetznerDecision): string => {
  const denied = decision.actions.filter((d) => d.mode === "deny").map((d) => hetznerActionText(d.action))
  const what = denied.length === 0 ? "Hetzner Cloud request" : denied.join(" and ")
  return `scro: denied ${what} by policy`
}

const maxMessageLength = 4096
const fallbackMessage = "scro: denied the request"

const hetznerStatus = (status: number): number => (status >= 400 && status <= 499 && status !== 429 ? status : 403)

const hetznerMessage = (message: string): string => {
  const kept = message
    .toWellFormed()
    .replace(/\p{Cc}/gu, (ch) => (ch === "\n" ? "\n" : ""))
    .trim()
  const prefixed = kept.startsWith("scro: ") ? kept : kept === "" ? fallbackMessage : `scro: ${kept}`
  return [...prefixed].slice(0, maxMessageLength).join("")
}

export const hetznerDenyAnswer = (
  _request: DeniedRequest,
  deny: { readonly status: number; readonly message: string; readonly pendingApproval: boolean },
): DenyShape => ({
  decision: "deny",
  status: hetznerStatus(deny.status),
  content_type: "application/json",
  body: JSON.stringify({
    error: {
      code: deny.pendingApproval ? "scro_approval_pending" : "scro_denied",
      message: hetznerMessage(deny.message),
    },
  }),
})
