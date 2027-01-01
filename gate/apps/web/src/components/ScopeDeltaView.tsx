import { revealInvisible, type ScopeDelta, type ScopeDeltaEntry } from "@scro/core"
import { useId } from "react"
import { Badge } from "./ui"

const BucketList = ({
  title,
  tone,
  entries,
  testId,
}: {
  readonly title: string
  readonly tone: "danger" | "warn" | "info" | "ok"
  readonly entries: ReadonlyArray<ScopeDeltaEntry>
  readonly testId: string
}) => {
  if (entries.length === 0) return null
  const badgeTone = tone === "danger" ? "deny" : tone === "warn" ? "ask" : tone === "ok" ? "allow" : "accent"
  return (
    <div className={`scope-delta-bucket is-${tone}`} data-testid={testId}>
      <div className="scope-delta-head">
        <Badge tone={badgeTone}>{title}</Badge>
        <span className="small muted">{entries.length}</span>
      </div>
      <ul className="scope-delta-list">
        {entries.map((entry, idx) => (
          <li key={`${entry.bucket}-${entry.approvalId ?? ""}-${entry.memberKey ?? ""}-${idx}`} className="scope-delta-item">
            <code className="scope-delta-summary">{revealInvisible(entry.summary)}</code>
            {entry.reasons.length > 0 && (
              <span className="scope-delta-reasons">{entry.reasons.map(revealInvisible).join(" · ")}</span>
            )}
          </li>
        ))}
      </ul>
    </div>
  )
}

/**
 * Deterministic 4-bucket ScopeDelta review block for replacement grant bundles.
 * Strips `"Replaces N requests"` framing whenever `widenedScope` or
 * `addedAction` is non-empty and requires explicit confirmation before handoff.
 */
export function ScopeDeltaView({
  delta,
  confirmed,
  onConfirmedChange,
  disabled = false,
}: {
  readonly delta: ScopeDelta
  readonly confirmed?: boolean
  readonly onConfirmedChange?: (next: boolean) => void
  readonly disabled?: boolean
}) {
  const checkId = useId()
  const hasEscalation = delta.requiresEscalationConfirm
  return (
    <div className={hasEscalation ? "scope-delta is-escalation" : "scope-delta"} data-testid="scope-delta">
      {delta.showReplacesFraming ? (
        <p className="scope-delta-banner is-exact">
          Replaces {delta.replacedCount} pending {delta.replacedCount === 1 ? "request" : "requests"} with exact coverage.
        </p>
      ) : hasEscalation ? (
        <p className="scope-delta-banner is-alert" role="alert">
          Scope expands beyond the original {delta.replacedCount === 1 ? "request" : "requests"}. Review each widened or added action.
        </p>
      ) : (
        <p className="scope-delta-banner is-partial">
          Covers part of {delta.replacedCount} pending {delta.replacedCount === 1 ? "request" : "requests"}. Uncovered requests stay pending.
        </p>
      )}
      <BucketList title="Widened scope" tone="danger" entries={delta.widenedScope} testId="bucket-widened" />
      <BucketList title="Added action" tone="danger" entries={delta.addedAction} testId="bucket-added" />
      <BucketList title="Uncovered original" tone="warn" entries={delta.uncoveredOriginal} testId="bucket-uncovered" />
      <BucketList title="Covered exact" tone="ok" entries={delta.coveredExact} testId="bucket-exact" />
      {hasEscalation && onConfirmedChange !== undefined && (
        <label className="scope-delta-confirm" htmlFor={checkId}>
          <input
            id={checkId}
            type="checkbox"
            checked={confirmed === true}
            disabled={disabled}
            onChange={(event) => onConfirmedChange(event.target.checked)}
          />
          <span>I reviewed the widened or added actions above.</span>
        </label>
      )}
    </div>
  )
}
