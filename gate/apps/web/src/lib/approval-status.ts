import type { ApprovalDetail } from "./approval-api"

/**
 * Whether a request ends once a grant or a policy version the person signed
 * for another one covers it. An SSH login does: its signature needs a nonce of
 * its own, so the agent runs it again. Another gate's held request goes on.
 */
export const endsWhenCovered = (gate: string | null | undefined): boolean => gate === "ssh"

export type StatusTone = "ask" | "allow" | "deny" | "neutral"

/**
 * An approval's state as its page shows it: a badge for the header, and once
 * it is decided the line under it that says what the badge does not, `null`
 * when the badge says it all (in-force-now §3.4, C506). An approval the agent
 * stopped waiting for is `approved`, not `consumed`, after the person
 * approves it: the page then says the agent may still send it, not that the
 * command went through.
 */
export const approvalStatus = (
  detail: Pick<ApprovalDetail, "gate" | "status" | "deniedUntil" | "expiredBy">,
): { readonly badge: string; readonly tone: StatusTone; readonly text: string | null } => {
  switch (detail.status) {
    case "pending":
      return { badge: "waiting for you", tone: "ask", text: null }
    case "approved":
      return {
        badge: "approved",
        tone: "allow",
        text: "Approved. The agent has 15 minutes to send it; Now lists it until then, with End.",
      }
    case "consumed":
      return { badge: "approved and sent", tone: "allow", text: null }
    case "denied":
      return {
        badge: "denied",
        tone: "deny",
        text:
          detail.deniedUntil === null
            ? null
            : "Denied. The agent's next tries are denied without asking for an hour; Now lists it, with Ask me again.",
      }
    case "expired":
      if (detail.expiredBy === "restart") {
        return {
          badge: "ended",
          tone: "neutral",
          text: "Ended: scro restarted before you decided, so it no longer has the request. The agent's next try asks again.",
        }
      }
      if (detail.expiredBy === "start-over") {
        return {
          badge: "ended",
          tone: "neutral",
          text: "Ended: the vault started over before you decided. The agent's next try asks again.",
        }
      }
      if (detail.expiredBy === "upgrade") {
        return {
          badge: "ended",
          tone: "neutral",
          text: "Ended: scro was upgraded before you decided. The agent's next try asks again, with this version's review.",
        }
      }
      return { badge: "expired", tone: "neutral", text: "Expired. The agent's next try asks you again." }
    case "settled":
      if (endsWhenCovered(detail.gate)) {
        return { badge: "now allowed", tone: "allow", text: "This login ended: what you allowed for another one, or your policy, covers it now. The agent has to run it again." }
      }
      return { badge: "went through", tone: "allow", text: "Went through, by what you allowed for another request or by your policy." }
    case "withdrawn":
      return { badge: "withdrawn", tone: "neutral", text: "Withdrawn by the agent." }
  }
}

/**
 * The verb of the one line that says what the person just decided (C217):
 * `null` while the approval is pending. A grant's reach and a deny's reason
 * stay on the approval's own page, which the line links.
 */
export const decidedVerb = (detail: Pick<ApprovalDetail, "gate" | "status">): string | null => {
  switch (detail.status) {
    case "pending":
      return null
    case "approved":
    case "consumed":
      return "Approved"
    case "denied":
      return "Denied"
    case "expired":
      return "Expired"
    case "settled":
      return endsWhenCovered(detail.gate) ? "Now allowed" : "Went through"
    case "withdrawn":
      return "Withdrawn"
  }
}
