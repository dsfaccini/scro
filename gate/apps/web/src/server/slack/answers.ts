/**
 * The Slack gate's deny answers, in the shape Slack's own errors have: HTTP
 * 200 with `ok: false`, since the Node SDK drops the body of any other
 * status. A download from `files.slack.com` gets a 403, or its client would
 * save the answer as the file.
 */
import type { DeniedRequest, DenyShape, Unclassified } from "@scro/core"
import { describeSlackToAgent, type SlackActionName, type SlackDecision, slackFilesHost } from "@scro/core/slack"

export const slackUnclassifiedMessage = (failure: Unclassified): string => `scro: ${failure.message}`

/** The next step for an action the policy denies until the person changes it. */
const denied: Partial<Record<SlackActionName, string>> = {
  "connect.write": "scro: inviting another company is denied by policy. Ask the person to send the invite in Slack, or to change the policy.",
  "app.write": "scro: changing Slack apps is denied by policy. Ask the person to do it at api.slack.com/apps, or to change the policy.",
  "credential.mint": "scro: creating a Slack token is not allowed through scro. Ask the person to add the token to scro.",
  "socket.open": "scro: Socket Mode is not supported yet. Read messages with conversations.history.",
}

export const slackPolicyDenyMessage = (decision: SlackDecision): string => {
  const actions = decision.actions.filter((d) => d.mode === "deny").map((d) => d.action)
  const known = actions.map(({ action }) => denied[action]).find((message) => message !== undefined)
  return known ?? `scro: denied ${actions.map(describeSlackToAgent).join(" and ") || "the Slack request"} by policy. Ask the person to change the policy.`
}

/** Why an action asks that a rule or a grant would allow, had scro read who sees it. */
export const slackAskNotes = (decision: SlackDecision): ReadonlyArray<string> => [
  ...new Set(
    decision.actions.flatMap(({ action, mode }) => {
      const problem = action.conversationInfo?.problem ?? action.fileInfo?.problem ?? action.identity?.problem
      return mode === "ask" && problem !== undefined ? [`scro could not read who sees this: ${problem}.${problem.includes("lacks the scope") ? " Ask the person to add it to the app at api.slack.com/apps." : ""}`] : []
    }),
  ),
]

const maxMessageLength = 4096
const fallback = "scro: denied the request"

/** Names the command that waits, which an agent runs in place of polling Slack. */
const withWait = (message: string): string =>
  message.replace(/\nApprove it at (\S+) \(approval ([^)\s]+)\), then retry the same command within 15 minutes\./, "\nApprove it at $1 (approval $2). Run scro approval wait $2, then send the same request again within 15 minutes.")

const messageOf = (message: string, pending: boolean): string => {
  const kept = (pending ? withWait(message) : message)
    .toWellFormed()
    .replace(/\p{Cc}/gu, (ch) => (ch === "\n" ? "\n" : ""))
    .trim()
  const prefixed = kept.startsWith("scro: ") ? kept : kept === "" ? fallback : `scro: ${kept}`
  return [...prefixed].slice(0, maxMessageLength).join("")
}

export const slackDenyAnswer = (request: DeniedRequest, deny: { readonly message: string; readonly pendingApproval: boolean }): DenyShape => ({
  decision: "deny",
  status: request.url.startsWith(`https://${slackFilesHost}/`) ? 403 : 200,
  content_type: "application/json",
  body: JSON.stringify({
    ok: false,
    error: deny.pendingApproval ? "scro_approval_pending" : "scro_denied",
    response_metadata: { messages: [`[ERROR] ${messageOf(deny.message, deny.pendingApproval)}`] },
  }),
})
