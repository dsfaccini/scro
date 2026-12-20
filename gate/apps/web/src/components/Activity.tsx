import { quoteSuppliedText, revealInvisible } from "@scro/core"
import { Link } from "@tanstack/react-router"
import type { ApprovalOutcome, AuditFilter, AuditItem, EndedYes, HistoryItem } from "../lib/activity-api"
import { clockTime, formatTime } from "../lib/time"
import { DisplayHint } from "./AgentBlock"
import { Icon } from "./icons"
import { ListTitle } from "./QueueItem"
import { Ago, Badge, Button, Card, EmptyState } from "./ui"

type Tone = "ask" | "allow" | "deny" | "neutral"

/** An approval's outcome as a badge and one line (in-force-now §3.4). */
export const outcomeWords = (
  outcome: ApprovalOutcome,
): { readonly badge: string; readonly tone: Tone; readonly line: string } => {
  switch (outcome) {
    case "waiting":
      return { badge: "waiting for you", tone: "ask", line: "the agent waits now" }
    case "stopped-waiting":
      return { badge: "waiting for you", tone: "ask", line: "the agent stopped waiting" }
    case "approved-unused":
      return { badge: "approved", tone: "allow", line: "not sent yet" }
    case "approved-used":
      return { badge: "approved", tone: "allow", line: "went through" }
    case "approved-never-retried":
      return { badge: "expired", tone: "neutral", line: "approved; the agent did not send it within 15 min" }
    case "approved-ended":
      return { badge: "ended", tone: "neutral", line: "approved, then ended before the agent sent it" }
    case "denied":
      return { badge: "denied", tone: "deny", line: "you denied it" }
    case "denied-by-block":
      return { badge: "denied", tone: "deny", line: "denied when you blocked the agent" }
    case "expired":
      return { badge: "expired", tone: "neutral", line: "nobody decided within the hour" }
    case "expired-by-restart":
      return { badge: "ended", tone: "neutral", line: "scro restarted before you decided" }
    case "expired-by-start-over":
      return { badge: "ended", tone: "neutral", line: "ended when the vault started over" }
    case "expired-by-upgrade":
      return { badge: "ended", tone: "neutral", line: "ended when scro was upgraded" }
    case "settled-by-grant":
      return { badge: "went through", tone: "allow", line: "what you allowed for now covers it" }
    case "settled-by-policy":
      return { badge: "went through", tone: "allow", line: "your policy now allows it" }
    case "withdrawn":
      return { badge: "withdrawn", tone: "neutral", line: "withdrawn by the agent" }
  }
}

/** Why a yes for a while ended, in words (in-force-now §3.4). */
export const endedWords = (yes: EndedYes): string => {
  switch (yes.ended) {
    case "ran-out":
      return `Ran out at ${clockTime(yes.endedAt)}`
    case "used-up":
      return `${yes.uses} used`
    case "person":
      return "Ended by you"
    case "block":
      return "Ended when you blocked the agent"
    case "instance-block":
      return "Ended when you blocked the agent instance"
    case "replaced":
      return "Replaced"
    case "policy":
      return "The policy now decides it"
    case "forbidden":
      return "The policy no longer permits it"
    case "start-over":
      return "Ended when the vault started over"
    case "upgrade":
      return "Ended when scro was upgraded"
  }
}

/** The yeses for a while that ended, the most recently ended first, and why. */
export function EndedList({ ended }: { readonly ended: ReadonlyArray<EndedYes> }) {
  return (
    <div className="stack">
      {ended.length === 0 ? (
        <Card>
          <EmptyState icon="history" title="Nothing ended yet" />
        </Card>
      ) : (
        <ul className="list card-list">
          {ended.map((yes) => (
            <li key={yes.id} className="list-row">
              <span className="list-main">
                <span className="list-title">
                  <code translate="no">{revealInvisible(yes.agentId)}</code> may {yes.reach}
                </span>
                <span className="list-meta">
                  {endedWords(yes)} ·{" "}
                  <Link to="/approvals/$id" params={{ id: yes.approvalId }}>
                    approval
                  </Link>
                </span>
              </span>
            </li>
          ))}
        </ul>
      )}
      <details className="about-end">
        <summary>About ended</summary>
        <p>What you allowed until a time, and how it ended.</p>
      </details>
    </div>
  )
}

/** The newest approvals: what was asked, the PR's title, and how each ended. */
export function HistoryList({ history }: { readonly history: ReadonlyArray<HistoryItem> }) {
  return (
    <div className="stack">
      {history.length === 0 ? (
        <Card>
          <EmptyState icon="inbox" title="No agent has asked yet" />
        </Card>
      ) : (
        <ul className="list card-list">
          {history.map((item) => {
            const [action, ...target] = item.summary.split(" ")
            const words = outcomeWords(item.outcome)
            return (
              <li key={item.id}>
                <Link to="/approvals/$id" params={{ id: item.id }} className="list-row">
                  <span className="list-main">
                    <span className="list-title">
                      <code>
                        <strong>{revealInvisible(action ?? "")}</strong> {target.length > 0 && quoteSuppliedText(target.join(" "))}
                      </code>
                    </span>
                    <ListTitle title={item.title} />
                    <span className="list-meta history-meta">
                      <Badge tone={words.tone}>{words.badge}</Badge> {words.line}
                      {item.granted && ", and more like it until a time"} · <code>{revealInvisible(item.agentId)}</code>
                      {item.instanceId != null && (
                        <>
                          {" "}
                          · <code translate="no">{revealInvisible(item.instanceId)}</code>
                        </>
                      )}
                      {item.displayHint != null && (
                        <>
                          {" "}
                          <DisplayHint hint={item.displayHint} />
                        </>
                      )}{" "}
                      · asked <Ago millis={item.createdAt} />
                    </span>
                  </span>
                  <span className="chevron">
                    <Icon name="chevron" />
                  </span>
                </Link>
              </li>
            )
          })}
        </ul>
      )}
      <details className="about-end">
        <summary>About requests</summary>
        <p>Every request an agent asked you about, newest first, and how it ended.</p>
      </details>
    </div>
  )
}

export const auditFilters: ReadonlyArray<{ readonly value: AuditFilter; readonly label: string }> = [
  { value: "all", label: "Everything" },
  { value: "denied", label: "Requests scro denied" },
  { value: "allowed", label: "Requests scro allowed" },
  { value: "approvals", label: "Approvals" },
  { value: "grants", label: "Allowed until a time" },
  { value: "blocks", label: "Blocked agents and frozen branches" },
  { value: "sessions", label: "Sign-outs, stopped notifications and recovery" },
]

/** The audit log, newest first, with a filter by kind and by agent and a button for older records. */
export function AuditLog({
  entries,
  agents,
  show,
  agent,
  more,
  busy,
  onFilter,
  onMore,
}: {
  readonly entries: ReadonlyArray<AuditItem>
  readonly agents: ReadonlyArray<string>
  readonly show: AuditFilter
  readonly agent: string
  readonly more: boolean
  readonly busy: boolean
  readonly onFilter: (show: AuditFilter, agent: string) => void
  readonly onMore: () => void
}) {
  return (
    <div className="stack">
      <Card>
        <div className="stack">
          <div className="filters">
            <label className="field">
              <span className="field-label">Show</span>
              <select
                value={show}
                onChange={(event) => {
                  const picked = auditFilters.find((f) => f.value === event.target.value)
                  if (picked !== undefined) onFilter(picked.value, agent)
                }}
              >
                {auditFilters.map((f) => (
                  <option key={f.value} value={f.value}>
                    {f.label}
                  </option>
                ))}
              </select>
            </label>
            <label className="field">
              <span className="field-label">Machine</span>
              <select value={agent} onChange={(event) => onFilter(show, event.target.value)}>
                <option value="">Every machine</option>
                {agents.map((a) => (
                  <option key={a} value={a}>
                    {revealInvisible(a)}
                  </option>
                ))}
              </select>
            </label>
          </div>
          {entries.length === 0 ? (
            <p className="muted">Nothing recorded for this filter.</p>
          ) : (
            <ul className="list audit">
              {entries.map((entry) => (
                <li key={entry.id} className="audit-row">
                  <span className="list-meta audit-meta">
                    <time dateTime={new Date(entry.at).toISOString()}>{formatTime(entry.at)}</time>
                    {entry.agentId !== null && (
                      <span className="audit-meta-item">
                        <code>{revealInvisible(entry.agentId)}</code>
                      </span>
                    )}
                    {entry.displayHint !== undefined && <DisplayHint hint={entry.displayHint} />}
                    {entry.approvalId !== null && (
                      <span className="audit-meta-item">
                        <Link to="/approvals/$id" params={{ id: entry.approvalId }}>
                          approval
                        </Link>
                      </span>
                    )}
                  </span>
                  <span className="audit-text">{revealInvisible(entry.text)}</span>
                </li>
              ))}
            </ul>
          )}
          {more && (
            <Button size="sm" disabled={busy} onClick={onMore}>
              Show older
            </Button>
          )}
        </div>
      </Card>
      <details className="about-end">
        <summary>About the audit log</summary>
        <p>Everything scro decided and every change you made, newest first. It never stores a request body.</p>
      </details>
    </div>
  )
}
