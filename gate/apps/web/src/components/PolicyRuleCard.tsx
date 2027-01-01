import type { GrantCap, Loophole, Mode } from "@scro/core"
import { revealInvisible } from "@scro/core"
import { Icon } from "./icons"
import { ModeBadge } from "./ui"

/**
 * Rigid 2-row policy rule card:
 * - Row 1: Mode badge + action `<code>` on left; Edit (pencil) + Remove (trash) icon actions on right
 * - Row 2: Alternating entity target chips (or `Any target`) + timed grant cap chip when set
 * - Collapsible `Scope note` when an `allow` rule carries a loophole warning
 */
export function PolicyRuleCard({
  mode,
  action,
  targets,
  capText,
  loopholes,
  onEdit,
  onRemove,
  editLabel,
  removeLabel,
}: {
  readonly mode: Mode
  readonly action: string
  readonly targets: ReadonlyArray<{ readonly key: string; readonly label: string; readonly value: string }>
  readonly capText?: string | undefined
  readonly loopholes?: ReadonlyArray<{ readonly action: string; readonly loophole: Loophole }> | undefined
  readonly onEdit?: (() => void) | undefined
  readonly onRemove?: (() => void) | undefined
  readonly editLabel?: string | undefined
  readonly removeLabel?: string | undefined
}) {
  const allLoopholes = loopholes ?? []
  return (
    <li className="rule-card">
      <div className="rule-card-row1">
        <div className="rule-card-identity">
          <ModeBadge mode={mode} />
          <code className="rule-action-code" translate="no">
            {revealInvisible(action)}
          </code>
        </div>
        {(onEdit !== undefined || onRemove !== undefined) && (
          <div className="rule-card-actions">
            {onEdit !== undefined && (
              <button
                type="button"
                className="rule-ico-act"
                aria-label={editLabel ?? `Edit ${revealInvisible(action)}`}
                title="Edit rule"
                onClick={onEdit}
              >
                <Icon name="pencil" />
              </button>
            )}
            {onRemove !== undefined && (
              <button
                type="button"
                className="rule-ico-act danger"
                aria-label={removeLabel ?? `Remove ${revealInvisible(action)}`}
                title="Remove rule"
                onClick={onRemove}
              >
                <Icon name="trash" />
              </button>
            )}
          </div>
        )}
      </div>
      <div className="rule-card-row2">
        {targets.length === 0 ? (
          <span className="rule-any-target">Any target</span>
        ) : (
          targets.map((t, idx) => (
            <span key={`${t.key}:${t.value}`} className={idx % 2 === 0 ? "rule-chip ent-a" : "rule-chip ent-b"}>
              {revealInvisible(t.value)}
            </span>
          ))
        )}
        {capText !== undefined && capText !== "" && (
          <span className="rule-chip cap">
            <Icon name="clock" />
            <span>{capText}</span>
          </span>
        )}
      </div>
      {mode === "allow" && allLoopholes.length > 0 && (
        <details className="loophole-fold">
          <summary>
            <Icon name="alert" />
            <span>Scope note{allLoopholes.length > 1 ? ` (${allLoopholes.length})` : ""}</span>
          </summary>
          {allLoopholes.map((entry, idx) => (
            <p key={`${entry.action}:${idx}`}>
              {allLoopholes.length > 1 && <code translate="no">{revealInvisible(entry.action)}: </code>}
              {entry.loophole.risk}
              {entry.loophole.narrower !== undefined ? ` ${entry.loophole.narrower}` : ""}
            </p>
          ))}
        </details>
      )}
    </li>
  )
}

export const formatOptionalCapChip = (cap: GrantCap | undefined): string | undefined => {
  if (cap === undefined) return undefined
  if (cap === "none") return "Once only"
  const dur = cap.minutes >= 60 && cap.minutes % 60 === 0 ? `${cap.minutes / 60}h` : `${cap.minutes}m`
  return `${dur} · ${cap.uses} ${cap.uses === 1 ? "use" : "uses"}`
}
