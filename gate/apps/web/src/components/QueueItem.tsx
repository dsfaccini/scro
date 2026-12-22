import { quoteSuppliedText, revealInvisible } from "@scro/core"
import { Link } from "@tanstack/react-router"
import type { ApprovalSummary } from "../lib/approval-api"
import { gateName } from "../lib/gate-name"
import { DisplayHint } from "./AgentBlock"
import { Icon } from "./icons"
import { Ago } from "./ui"

/**
 * A PR title from GitHub in a list: quoted, on one line, and labeled, since a
 * contributor or the agent may have written it (D214). It tells the person
 * which PR this is; the action and target above it are what scro checked.
 */
export function ListTitle({ title }: { readonly title: string | null }) {
  if (title === null || title.trim() === "") return null
  return (
    <span className="list-quote">
      <span className="visually-hidden">Title from GitHub: </span>{quoteSuppliedText(title)}
    </span>
  )
}

const sep = "\u00a0· "

/**
 * One request that waits for the person: its action in bold, then the
 * target, the PR's title when it has one, and whether the agent waits on it
 * now. `agentId` names the agent where no heading above names it. A no-break
 * space ties each separator to the part before it, so none starts a line.
 */
export function QueueItem({ approval, agentId }: { readonly approval: ApprovalSummary; readonly agentId?: string | undefined }) {
  const [action, ...target] = approval.summary.split(" ")
  const primaryChips = approval.targetChips?.filter((c) => c.tone !== "c" && c.tone !== "plain") ?? []
  // A warning chip names no target, so the target stays in the line above it.
  const namesTarget = primaryChips.some((c) => c.tone !== "warning")
  return (
    <Link to="/approvals/$id" params={{ id: approval.id }} className="list-row">
      <span className="list-main">
        <span className="list-title">
          {agentId !== undefined && (
            <>
              <code>{revealInvisible(agentId)}</code>
              {sep}
            </>
          )}
          <code>
            <strong>{action}</strong>
            {!namesTarget && target.length > 0 ? ` ${target.join(" ")}` : ""}
          </code>
        </span>
        <ListTitle title={approval.title} />
        {primaryChips.length > 0 && (
          <span className="entity-chips entity-chips-compact" aria-label="Verified targets">
            {primaryChips.map((chip, i) => (
              <span key={`${i}:${chip.tone}:${chip.label}`} className={`entity-chip ent ent-${chip.tone}`} translate="no">
                {chip.tone === "warning" && <Icon name="alert" />}
                <span className="visually-hidden">{chip.label}: </span>
                {revealInvisible(chip.text)}
              </span>
            ))}
          </span>
        )}
        <span className="list-meta">
          {approval.gate !== "github" && (
            <>
              {gateName(approval.gate)}
              {sep}
            </>
          )}
          {approval.instanceId != null && (
            <>
              <code translate="no">{revealInvisible(approval.instanceId)}</code>
              {sep}
            </>
          )}
          {approval.displayHint != null && (
            <>
              <DisplayHint hint={approval.displayHint} />
              {sep}
            </>
          )}
          asked <Ago millis={approval.createdAt} />
          {sep}
          {approval.waiting ? <span className="hold-live">waiting now</span> : "the agent stopped waiting"}
        </span>
      </span>
      <span className="chevron">
        <Icon name="chevron" />
      </span>
    </Link>
  )
}
