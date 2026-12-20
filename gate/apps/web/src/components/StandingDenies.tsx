import { revealInvisible } from "@scro/core/github"
import { Link } from "@tanstack/react-router"
import type { StandingDeny } from "../lib/api"
import { clockTime } from "../lib/time"
import { Icon } from "./icons"
import { EndingRow } from "./Now"

/**
 * The person's denies that stand for an hour and that the reviewed version
 * would let through (C273). A deny wins over a policy change, so the
 * version cannot be signed while one holds. Each row is the Now page's, with
 * Ask me again, which ends that deny with the session; `onLifted` names the deny
 * it ended.
 */
export function StandingDenies({
  denies,
  onLifted,
}: {
  readonly denies: ReadonlyArray<StandingDeny>
  readonly onLifted: (approvalId: string) => void
}) {
  if (denies.length === 0) return null
  return (
    <div className="diff diff-held stack stack-sm">
      <h3 className="diff-title">
        <Icon name="lock" />
        Held by your denies
      </h3>
      <p className="muted small">This version would let these through. Ask me again on each to sign.</p>
      <ul className="list">
        {denies.map((d) => (
          <EndingRow
            key={d.approvalId}
            sentence={
              <>
                <code>{revealInvisible(d.agentId)}</code>: {d.reach} is denied without asking
              </>
            }
            details={
              <p>
                <Link to="/approvals/$id" params={{ id: d.approvalId }}>
                  The request you denied
                </Link>
              </p>
            }
            meta={`until ${clockTime(d.until)}`}
            label="Ask me again"
            name={`Ask me again: ${revealInvisible(d.agentId)}: ${d.reach}`}
            path="/api/approvals/ask-again"
            body={{ approvalId: d.approvalId }}
            endedWords={
              <>
                Ended. <code>{revealInvisible(d.agentId)}</code>'s next try asks you.
              </>
            }
            onEnded={() => onLifted(d.approvalId)}
          />
        ))}
      </ul>
    </div>
  )
}
