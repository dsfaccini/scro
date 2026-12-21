import { revealInvisible } from "@scro/core"
import { useQuery } from "@tanstack/react-query"
import { Link } from "@tanstack/react-router"
import type { ApprovalDetail } from "../lib/approval-api"
import { decidedVerb } from "../lib/approval-status"
import { reads } from "../lib/reads"
import { clockTime } from "../lib/time"

/** What the person decided, as one sentence. */
export function DecidedText({ detail }: { readonly detail: ApprovalDetail }) {
  const verb = decidedVerb(detail.status)
  if (verb === null) return null
  return (
    <>
      {verb} <code>{revealInvisible(detail.summary)}</code>.
    </>
  )
}

/**
 * The line the page the person lands on after a decision starts with
 * (`?after=<approval id>`, C217): "Last approved:" and the request, which
 * links to its page, where its grant can end (C506). When the approval created
 * a timed grant, includes its expiry and reach so skipping the vault page's
 * confirmation screen keeps the full receipt visible. Read from the server, or
 * at once from the read cache. Empty while the first read runs, when it fails,
 * and when the approval is still pending, so a link an agent writes can claim
 * nothing.
 */
export function DecidedLine({ id }: { readonly id: string }) {
  const { data } = useQuery(reads.approval(id))
  const verb = data === undefined ? null : decidedVerb(data.status)
  return (
    <p role="status" className="decided-line">
      {data !== undefined && verb !== null && (
        <>
          {verb === "Approved" || verb === "Denied" ? `Last ${verb.toLowerCase()}` : verb}:{" "}
          <Link to="/approvals/$id" params={{ id: data.id }}>
            <code>{revealInvisible(data.summary)}</code>
          </Link>
          {data.grant !== null && (
            <>
              {" · "}allowed until {clockTime(data.grant.expiresAt)} ({revealInvisible(data.grant.reach)})
            </>
          )}
        </>
      )}
    </p>
  )
}
