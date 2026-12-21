import type { PayloadVisibility } from "@scro/core"
import { Card, Hint } from "./ui"

export interface PayloadVisibilityOption {
  readonly value: PayloadVisibility
  readonly label: string
  readonly description: string
}

/**
 * Shared person-only 3-way segmented control (`Summary | Redacted | Full`)
 * used by the AWS and Google Cloud policy editors. Clicking a different mode
 * opens the policy review diff; nothing changes until signed with a passkey.
 */
export function PayloadVisibilityCard({
  active,
  options,
  busy,
  onSelect,
}: {
  readonly active: PayloadVisibility
  readonly options: ReadonlyArray<PayloadVisibilityOption>
  readonly busy: boolean
  readonly onSelect: (value: PayloadVisibility) => void
}) {
  const activeMeta = options.find((o) => o.value === active) ?? options[0]
  return (
    <Card className="visibility-card">
      <div className="card-head-row">
        <div className="card-title">
          <h2>Approval payload visibility</h2>
          <Hint label="About approval payload visibility">
            Controls how much LLM request payload text appears on approvals and in History. Reducing visibility requires confirming that approvers see less before signing.
          </Hint>
        </div>
        <span className="muted small">Person-only</span>
      </div>
      <div className="seg-group" role="group" aria-label="Approval payload visibility">
        {options.map((option) => (
          <button
            key={option.value}
            type="button"
            className="seg-btn visibility-seg-btn"
            aria-pressed={active === option.value}
            disabled={busy}
            onClick={() => {
              if (option.value === active) return
              onSelect(option.value)
            }}
          >
            {option.label}
          </button>
        ))}
      </div>
      {activeMeta !== undefined && <p className="muted small">{activeMeta.description}</p>}
    </Card>
  )
}
