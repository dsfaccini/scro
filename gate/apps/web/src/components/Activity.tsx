import { formatInstanceScope, quoteSuppliedText, revealInvisible } from "@scro/core"
import { Link } from "@tanstack/react-router"
import { useEffect, useId, useRef, useState } from "react"
import type {
  ApprovalOutcome,
  AuditChainReply,
  AuditFilter,
  AuditItem,
  EndedReasonFilter,
  EndedYes,
  HistoryItem,
  HistoryOutcomeFilter,
} from "../lib/activity-api"
import { gateName } from "../lib/gate-name"
import type { HistoryRangePreset } from "../lib/reads"
import { clockTime, formatTime } from "../lib/time"
import { DisplayHint } from "./AgentBlock"
import { Icon } from "./icons"
import { ProviderLabel } from "./ProviderIcon"
import { endsWhenCovered } from "../lib/approval-status"
import { ListTitle } from "./QueueItem"
import { Ago, Badge, Button, Card, EmptyState } from "./ui"

type Tone = "ask" | "allow" | "deny" | "neutral"

/** An approval's outcome as a badge and one line (in-force-now §3.4). */
export const outcomeWords = (
  outcome: ApprovalOutcome,
  gate: string,
): { readonly badge: string; readonly tone: Tone; readonly line: string } => {
  switch (outcome) {
    case "waiting":
      return { badge: "waiting for you", tone: "ask", line: "the agent waits now" }
    case "stopped-waiting":
      return { badge: "waiting for you", tone: "ask", line: "the agent stopped waiting" }
    case "approved-unused":
      return { badge: "approved", tone: "allow", line: "not sent yet" }
    case "approved-used":
      return { badge: "approved", tone: "allow", line: endsWhenCovered(gate) ? "passed on to be signed" : "went through" }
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
      if (endsWhenCovered(gate)) return { badge: "now allowed", tone: "allow", line: "what you allowed for now covers it, once the agent runs it again" }
      return { badge: "went through", tone: "allow", line: "what you allowed for now covers it" }
    case "settled-by-policy":
      if (endsWhenCovered(gate)) return { badge: "now allowed", tone: "allow", line: "your policy now covers it, once the agent runs it again" }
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
    case "agent":
      return "Ended by agent"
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

export const historyRangeOptions: ReadonlyArray<{ readonly value: HistoryRangePreset; readonly label: string; readonly short: string }> = [
  { value: "all", label: "All time", short: "All time" },
  { value: "1h", label: "Last hour", short: "1h" },
  { value: "24h", label: "24 hours", short: "24h" },
  { value: "7d", label: "7 days", short: "7d" },
  { value: "30d", label: "30 days", short: "30d" },
  { value: "custom", label: "Custom…", short: "Custom" },
]

export const historyOutcomeOptions: ReadonlyArray<{ readonly value: HistoryOutcomeFilter; readonly label: string }> = [
  { value: "all", label: "All outcomes" },
  { value: "waiting", label: "Waiting" },
  { value: "approved", label: "Approved" },
  { value: "denied", label: "Denied" },
  { value: "expired", label: "Expired" },
  { value: "settled", label: "Went through" },
  { value: "withdrawn", label: "Withdrawn" },
]

export const endedReasonOptions: ReadonlyArray<{ readonly value: EndedReasonFilter; readonly label: string }> = [
  { value: "all", label: "Any reason" },
  { value: "ran-out", label: "Ran out" },
  { value: "used-up", label: "Used up" },
  { value: "person", label: "Ended by you" },
  { value: "block", label: "Machine block" },
  { value: "instance-block", label: "Instance block" },
  { value: "replaced", label: "Replaced" },
  { value: "policy", label: "Policy decides" },
  { value: "forbidden", label: "No longer permitted" },
  { value: "start-over", label: "Vault started over" },
  { value: "upgrade", label: "Upgrade" },
]

const pad2 = (n: number): string => String(n).padStart(2, "0")

const millisToLocalInput = (millis: number | undefined): string => {
  if (millis === undefined) return ""
  const d = new Date(millis)
  if (Number.isNaN(d.getTime())) return ""
  return `${d.getFullYear()}-${pad2(d.getMonth() + 1)}-${pad2(d.getDate())}T${pad2(d.getHours())}:${pad2(d.getMinutes())}`
}

const localInputToMillis = (raw: string, endOfMinute: boolean): number | undefined => {
  if (raw === "") return undefined
  const parsed = Date.parse(raw)
  if (Number.isNaN(parsed) || parsed < 0) return undefined
  return endOfMinute ? parsed + 59_999 : parsed
}

export interface HistoryFilterBarProps {
  readonly q: string
  readonly range: HistoryRangePreset
  readonly since: number | undefined
  readonly until: number | undefined
  readonly agent: string
  readonly gate: string
  readonly agents: ReadonlyArray<string>
  readonly gates: ReadonlyArray<string>
  readonly tabControl: {
    readonly label: string
    readonly value: string
    readonly options: ReadonlyArray<{ readonly value: string; readonly label: string }>
    readonly defaultValue: string
    readonly onChange: (value: string) => void
  }
  readonly onSearch: (q: string) => void
  readonly onRange: (range: HistoryRangePreset, since?: number, until?: number) => void
  readonly onAgent: (agent: string) => void
  readonly onGate: (gate: string) => void
}

/**
 * Compact, phone-first filter bar shared across Requests, Ended, and Audit log:
 * Row 1 keeps search, time window, and a collapsible Filters toggle on one row;
 * Row 2 opens by default on desktop (>= 48rem) or when any secondary filter is active.
 */
export function HistoryFilterBar({
  q,
  range,
  since,
  until,
  agent,
  gate,
  agents,
  gates,
  tabControl,
  onSearch,
  onRange,
  onAgent,
  onGate,
}: HistoryFilterBarProps) {
  const drawerId = useId()
  const [draftQ, setDraftQ] = useState(q)
  const secondaryCount = (agent !== "" ? 1 : 0) + (gate !== "" ? 1 : 0) + (tabControl.value !== tabControl.defaultValue ? 1 : 0)
  const [open, setOpen] = useState(secondaryCount > 0)

  useEffect(() => {
    setDraftQ(q)
  }, [q])

  useEffect(() => {
    if (draftQ === q) return
    const timer = window.setTimeout(() => onSearch(draftQ), 250)
    return () => window.clearTimeout(timer)
  }, [draftQ, q, onSearch])

  const selectedRange = historyRangeOptions.find((option) => option.value === range) ?? historyRangeOptions[0]
  const agentOptions = agent !== "" && !agents.includes(agent) ? [agent, ...agents] : agents
  const gateOptions = gate !== "" && !gates.includes(gate) ? [gate, ...gates] : gates

  return (
    <div className="history-controls">
      <div className="history-bar">
        <label className="history-search">
          <span className="visually-hidden">Search history</span>
          <input
            type="search"
            value={draftQ}
            maxLength={128}
            placeholder="Search id, repo, path…"
            autoComplete="off"
            autoCapitalize="none"
            spellCheck={false}
            onChange={(event) => setDraftQ(event.target.value)}
            onKeyDown={(event) => {
              if (event.key === "Escape" && draftQ !== "") {
                setDraftQ("")
                onSearch("")
              }
            }}
          />
        </label>
        <label className="small-select history-range-pick">
          <span>{selectedRange?.short ?? "All time"}</span>
          <select
            aria-label="Time window"
            value={range}
            onChange={(event) => {
              const next = historyRangeOptions.find((option) => option.value === event.target.value)?.value
              if (next === undefined) return
              if (next === "custom") onRange("custom", since, until)
              else onRange(next, undefined, undefined)
            }}
          >
            {historyRangeOptions.map((option) => (
              <option key={option.value} value={option.value}>
                {option.label}
              </option>
            ))}
          </select>
        </label>
        <button
          type="button"
          className="history-filters-toggle"
          aria-expanded={open}
          aria-controls={drawerId}
          onClick={() => setOpen((current) => !current)}
        >
          {secondaryCount > 0 ? `Filters · ${secondaryCount}` : "Filters"}
        </button>
      </div>
      {range === "custom" && (
        <div className="history-custom-range">
          <label className="field">
            <span className="field-label">From</span>
            <input
              type="datetime-local"
              value={millisToLocalInput(since)}
              onChange={(event) => onRange("custom", localInputToMillis(event.target.value, false), until)}
            />
          </label>
          <label className="field">
            <span className="field-label">To</span>
            <input
              type="datetime-local"
              value={millisToLocalInput(until)}
              onChange={(event) => onRange("custom", since, localInputToMillis(event.target.value, true))}
            />
          </label>
        </div>
      )}
      <div id={drawerId} className="history-filters-drawer" data-open={open}>
        <label className="field">
          <span className="field-label">Machine or cloud job</span>
          <select value={agent} onChange={(event) => onAgent(event.target.value)}>
            <option value="">Every machine and cloud job</option>
            {agentOptions.map((a) => (
              <option key={a} value={a}>
                {revealInvisible(a)}
              </option>
            ))}
          </select>
        </label>
        <label className="field">
          <span className="field-label">Gate</span>
          <select value={gate} onChange={(event) => onGate(event.target.value)}>
            <option value="">Every gate</option>
            {gateOptions.map((g) => (
              <option key={g} value={g}>
                {revealInvisible(gateName(g))}
              </option>
            ))}
          </select>
        </label>
        <label className="field">
          <span className="field-label">{tabControl.label}</span>
          <select value={tabControl.value} onChange={(event) => tabControl.onChange(event.target.value)}>
            {tabControl.options.map((option) => (
              <option key={option.value} value={option.value}>
                {option.label}
              </option>
            ))}
          </select>
        </label>
      </div>
    </div>
  )
}

function HistoryFooter({
  count,
  oldestAt,
  more,
  busy,
  onMore,
}: {
  readonly count: number
  readonly oldestAt: number | undefined
  readonly more: boolean
  readonly busy: boolean
  readonly onMore: (() => void) | undefined
}) {
  if (count === 0) return null
  return (
    <div className="history-footer">
      <p className="history-status muted" role="status" aria-live="polite">
        Showing {count}
        {oldestAt !== undefined && <> · oldest {formatTime(oldestAt)}</>}
        {!more && <> · End of history</>}
      </p>
      {more && onMore !== undefined && (
        <Button size="sm" disabled={busy} onClick={onMore}>
          Show older
        </Button>
      )}
    </div>
  )
}

/** The yeses for a while that ended, the most recently ended first, and why. */
export function EndedList({
  ended,
  filtered = false,
  more = false,
  busy = false,
  onMore,
  onClearFilters,
}: {
  readonly ended: ReadonlyArray<EndedYes>
  readonly filtered?: boolean
  readonly more?: boolean
  readonly busy?: boolean
  readonly onMore?: () => void
  readonly onClearFilters?: () => void
}) {
  const oldestAt = ended.at(-1)?.endedAt
  return (
    <div className="stack" aria-busy={busy}>
      {ended.length === 0 ? (
        <Card>
          <EmptyState icon="history" title={filtered ? "Nothing matches these filters." : "Nothing ended yet"}>
            {filtered && onClearFilters !== undefined && (
              <Button size="sm" onClick={onClearFilters}>
                Clear filters
              </Button>
            )}
          </EmptyState>
        </Card>
      ) : (
        <ul className="list card-list">
          {ended.map((yes) => {
            const scope = yes.groupId == null ? undefined : formatInstanceScope(yes.groupId)
            return (
              <li key={yes.id} className="list-row">
                <span className="list-main">
                  <span className="list-title">
                    <code translate="no">{revealInvisible(yes.agentId)}</code> may {yes.reach}
                  </span>
                  <span className="list-meta history-meta">
                    <ProviderLabel gate={yes.gate} compact /> {endedWords(yes)} ·{" "}
                    {scope === undefined ? (
                      "machine-wide"
                    ) : (
                      <>
                        {scope.kind} <code translate="no">{revealInvisible(scope.short)}</code>
                      </>
                    )}{" "}
                    ·{" "}
                    {yes.approvalId !== null ? (
                      <Link to="/approvals/$id" params={{ id: yes.approvalId }}>
                        approval
                      </Link>
                    ) : (
                      "bundle"
                    )}
                  </span>
                </span>
              </li>
            )
          })}
        </ul>
      )}
      <HistoryFooter count={ended.length} oldestAt={oldestAt} more={more} busy={busy} onMore={onMore} />
      <details className="about-end">
        <summary>About ended</summary>
        <p>What you allowed until a time, and how it ended.</p>
      </details>
    </div>
  )
}

/** The newest approvals: what was asked, the PR's title, and how each ended. */
export function HistoryList({
  history,
  filtered = false,
  more = false,
  busy = false,
  onMore,
  onClearFilters,
}: {
  readonly history: ReadonlyArray<HistoryItem>
  readonly filtered?: boolean
  readonly more?: boolean
  readonly busy?: boolean
  readonly onMore?: () => void
  readonly onClearFilters?: () => void
}) {
  const oldestAt = history.at(-1)?.createdAt
  return (
    <div className="stack" aria-busy={busy}>
      {history.length === 0 ? (
        <Card>
          <EmptyState icon="inbox" title={filtered ? "Nothing matches these filters." : "No agent has asked yet"}>
            {filtered && onClearFilters !== undefined && (
              <Button size="sm" onClick={onClearFilters}>
                Clear filters
              </Button>
            )}
          </EmptyState>
        </Card>
      ) : (
        <ul className="list card-list">
          {history.map((item) => {
            const [action, ...target] = item.summary.split(" ")
            const words = outcomeWords(item.outcome, item.gate)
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
                      <Badge tone={words.tone}>{words.badge}</Badge>
                      <ProviderLabel gate={item.gate} compact /> {words.line}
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
      <HistoryFooter count={history.length} oldestAt={oldestAt} more={more} busy={busy} onMore={onMore} />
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

const hasNonDefaultAttribution = (chain: AuditChainReply): boolean =>
  chain.recent.some(
    (entry) =>
      (entry.principalId !== undefined && entry.principalId !== "owner") ||
      (entry.workspaceId !== undefined && entry.workspaceId !== "default"),
  )

/** Tamper-evident audit chain verification banner and recent hash-link inspector. */
export function AuditChainStatus({ chain }: { readonly chain: AuditChainReply }) {
  const showAttribution = hasNonDefaultAttribution(chain)
  const [copied, setCopied] = useState(false)
  const copyTimerRef = useRef<number | null>(null)
  const hostCmd = "SCRO_PROXY_DATA_DIR=/var/lib/scro scro-proxy audit verify"

  useEffect(() => {
    return () => {
      if (copyTimerRef.current !== null) window.clearTimeout(copyTimerRef.current)
    }
  }, [])

  const copyCommand = () => {
    void navigator.clipboard
      ?.writeText(hostCmd)
      .then(() => {
        setCopied(true)
        if (copyTimerRef.current !== null) window.clearTimeout(copyTimerRef.current)
        copyTimerRef.current = window.setTimeout(() => {
          setCopied(false)
          copyTimerRef.current = null
        }, 1800)
      })
      .catch(() => {})
  }

  return (
    <Card className={chain.ok ? "audit-chain-card" : "audit-chain-card audit-chain-card-broken"}>
      <div className="card-head-row">
        <div className="row">
          {chain.ok ? (
            <Badge tone="allow" icon="check">
              Verified · {chain.checkedCount} intact
            </Badge>
          ) : (
            <Badge tone="deny" icon="alert">
              {chain.brokenSeq !== undefined && chain.brokenSeq !== null
                ? `Tamper detected at #${chain.brokenSeq}`
                : "Tamper detected in audit log"}
            </Badge>
          )}
          {chain.ok && chain.latestSeq !== null && (
            <span className="small muted mono" translate="no">
              #{chain.latestSeq}
              {chain.tipHash != null ? ` · ${chain.tipHash}` : ""}
            </span>
          )}
        </div>
      </div>

      {!chain.ok && chain.reason !== undefined && (
        <div className="banner banner-danger" role="alert">
          <Icon name="alert" />
          <div className="banner-body">
            <p className="banner-title">Audit hash-chain verification failed</p>
            <p>{revealInvisible(chain.reason)}</p>
          </div>
        </div>
      )}

      {chain.recent.length > 0 && (
        <details className="audit-chain-fold">
          <summary>Recent hash-chain links ({chain.recent.length})</summary>
          <ul className="chain-list" aria-label="Recent audit hash-chain entries">
            {chain.recent.map((entry) => {
              const isBroken = !chain.ok && chain.brokenSeq !== undefined && chain.brokenSeq !== null && entry.seq >= chain.brokenSeq
              const isTampered = !chain.ok && chain.brokenSeq !== undefined && chain.brokenSeq !== null && entry.seq === chain.brokenSeq
              const rowClass = isTampered ? "chain-block chain-block-tampered" : isBroken ? "chain-block chain-block-broken" : "chain-block chain-block-ok"
              return (
                <li key={entry.id} className={rowClass}>
                  <div className="chain-top">
                    <div className="chain-title">
                      <Badge tone={isTampered ? "deny" : isBroken ? "ask" : "allow"}>#{entry.seq}</Badge>
                      <span translate="no">{revealInvisible(entry.kind)}</span>
                      {entry.gate !== null && <Badge tone="neutral">{revealInvisible(entry.gate)}</Badge>}
                    </div>
                    {showAttribution && (
                      <div className="row">
                        {entry.principalId !== undefined && entry.principalId !== "owner" && (
                          <span className="badge badge-principal" translate="no">
                            {revealInvisible(entry.principalId)}
                          </span>
                        )}
                        {entry.workspaceId !== undefined && entry.workspaceId !== "default" && (
                          <span className="badge badge-ws" translate="no">
                            {revealInvisible(entry.workspaceId)}
                          </span>
                        )}
                      </div>
                    )}
                  </div>
                  <div className="chain-hashes" translate="no">
                    <span>
                      prev_hash <code>{entry.prevHash}</code>
                    </span>
                    <span>
                      entry_hash <code>{entry.entryHash}</code>
                    </span>
                  </div>
                </li>
              )
            })}
          </ul>
        </details>
      )}

      <details className="audit-chain-fold" open={!chain.ok}>
        <summary>Verify rotated proxy checkpoints on host</summary>
        <p className="muted small">
          Rotated proxy audit segments link through HMAC-authenticated <code>audit.checkpoint</code> headers (no passkey tap required for unattended rotation).
        </p>
        <div className="cmd-row">
          <code className="cmd-code" translate="no">
            {hostCmd}
          </code>
          <Button size="sm" onClick={copyCommand}>
            {copied ? "Copied" : "Copy"}
          </Button>
        </div>
      </details>
    </Card>
  )
}

/** The audit log, newest first, rendered below the shared filter bar. */
export function AuditLog({
  entries,
  filtered = false,
  more,
  busy,
  onMore,
  onClearFilters,
}: {
  readonly entries: ReadonlyArray<AuditItem>
  readonly filtered?: boolean
  readonly more: boolean
  readonly busy: boolean
  readonly onMore: () => void
  readonly onClearFilters?: () => void
}) {
  const oldestAt = entries.at(-1)?.at
  return (
    <div className="stack" aria-busy={busy}>
      <Card>
        {entries.length === 0 ? (
          <EmptyState icon="history" title={filtered ? "Nothing matches these filters." : "Nothing recorded yet."}>
            {filtered && onClearFilters !== undefined && (
              <Button size="sm" onClick={onClearFilters}>
                Clear filters
              </Button>
            )}
          </EmptyState>
        ) : (
          <ul className="list audit">
            {entries.map((entry) => (
              <li key={entry.id} className="audit-row">
                <span className="list-meta audit-meta">
                  <time dateTime={new Date(entry.at).toISOString()}>{formatTime(entry.at)}</time>
                  {entry.gate != null && (
                    <span className="audit-meta-item">
                      <Badge tone="neutral">{revealInvisible(entry.gate)}</Badge>
                    </span>
                  )}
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
      </Card>
      <HistoryFooter count={entries.length} oldestAt={oldestAt} more={more} busy={busy} onMore={onMore} />
      <details className="about-end">
        <summary>About the audit log</summary>
        <p>Everything scro decided and every change you made, newest first. It never stores a request body.</p>
      </details>
    </div>
  )
}
