import { Icon } from "./icons"
import { ProviderIcon } from "./ProviderIcon"

/**
 * Single non-wrapping compact Policy toolbar matching the locked layout:
 * - Left: service/gate `<select>` with provider icon, gate name, version & rule count
 * - Right: Structured / Advanced JSON icon segmented toggle + `+` Add rule button
 */
export function PolicyToolbar({
  gate,
  gates,
  gateLabel,
  optionLabel,
  viewMode,
  onSelectGate,
  onViewMode,
  onAddRule,
  showAdd = true,
  addLabel = "Add rule",
}: {
  readonly gate: string
  readonly gates: ReadonlyArray<string>
  readonly gateLabel: string
  readonly optionLabel: (id: string) => string
  readonly viewMode: "builder" | "json"
  readonly onSelectGate?: ((id: string) => void) | undefined
  readonly onViewMode: (mode: "builder" | "json") => void
  readonly onAddRule?: (() => void) | undefined
  readonly showAdd?: boolean
  readonly addLabel?: string
}) {
  return (
    <div className="policy-toolbar">
      <div className="gate-picker">
        <span className="gate-picker-ico" aria-hidden="true">
          <ProviderIcon gate={gate} />
        </span>
        {gates.length > 1 && onSelectGate !== undefined ? (
          <>
            <span className="gate-display-label" aria-hidden="true">
              {gateLabel}
            </span>
            <select
              className="gate-select gate-select-overlay"
              aria-label="Gate"
              value={gate}
              onChange={(event) => onSelectGate(event.currentTarget.value)}
            >
              {gates.map((id) => (
                <option key={id} value={id}>
                  {optionLabel(id)}
                </option>
              ))}
            </select>
            <span className="gate-chevron" aria-hidden="true">
              <Icon name="chevron" />
            </span>
          </>
        ) : (
          <span className="gate-static-label">{gateLabel}</span>
        )}
      </div>
      <div className="policy-toolbar-right">
        <div className="icon-seg" role="group" aria-label="View mode">
          <button
            type="button"
            aria-pressed={viewMode === "builder"}
            aria-label="Structured rules"
            title="Structured rules"
            onClick={() => onViewMode("builder")}
          >
            <Icon name="list" />
          </button>
          <button
            type="button"
            aria-pressed={viewMode === "json"}
            aria-label="Advanced JSON"
            title="Advanced JSON"
            onClick={() => onViewMode("json")}
          >
            <Icon name="code" />
          </button>
        </div>
        {viewMode === "builder" && showAdd && onAddRule !== undefined && (
          <button
            type="button"
            className="add-rule-fab"
            aria-label={addLabel}
            title={addLabel}
            onClick={onAddRule}
          >
            <Icon name="plus" />
          </button>
        )}
      </div>
    </div>
  )
}
