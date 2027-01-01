import { useId, useRef, useState } from "react"
import { Ok } from "../lib/api"
import { errorMessage, postJson } from "../lib/client"
import { Badge, Button, Hint } from "./ui"

const builtInShortcuts: ReadonlyArray<number> = [5, 15, 60, 240, 480]
const defaultShortcuts: ReadonlyArray<number> = [5, 15, 60, 240]
const maxShortcuts = 12
const maxMinutes = 1440

const formatShortcut = (minutes: number): string => (minutes % 60 === 0 && minutes >= 60 ? `${minutes / 60}h` : `${minutes}m`)

const normalizeShortcuts = (values: ReadonlyArray<number>): ReadonlyArray<number> =>
  [...new Set(values.filter((v) => Number.isInteger(v) && v >= 1 && v <= maxMinutes))].sort((a, b) => a - b).slice(0, maxShortcuts)

/**
 * Unsigned per-principal approval duration shortcuts (`person_settings.grant_durations_json`).
 * Zero passkey taps required; approval screens strictly clamp shortcuts to each action's signed cap.
 */
export function GrantDurationShortcutsCard({
  value,
  onChange,
}: {
  readonly value: ReadonlyArray<number>
  readonly onChange: (next: ReadonlyArray<number>) => void
}) {
  const inputId = useId()
  const [customRaw, setCustomRaw] = useState("30")
  const [unit, setUnit] = useState<"m" | "h">("m")
  const [status, setStatus] = useState<"idle" | "saving" | "saved">("idle")
  const [error, setError] = useState<string | null>(null)
  const committed = useRef<ReadonlyArray<number>>(normalizeShortcuts(value))
  const seq = useRef(0)

  const current = normalizeShortcuts(value)
  const allOptions = normalizeShortcuts([...builtInShortcuts, ...current])

  const persist = (next: ReadonlyArray<number>, wireValue: ReadonlyArray<number> | null) => {
    const id = ++seq.current
    setError(null)
    setStatus("saving")
    onChange(next)
    postJson("/api/settings", { grantDurations: wireValue }, Ok).then(
      () => {
        if (seq.current !== id) return
        committed.current = next
        setStatus("saved")
      },
      (cause: unknown) => {
        if (seq.current !== id) return
        onChange(committed.current)
        setStatus("idle")
        setError(errorMessage(cause))
      },
    )
  }

  const toggle = (minutes: number) => {
    const active = current.includes(minutes)
    if (active) {
      if (current.length <= 1) {
        setError("Keep at least one duration shortcut enabled.")
        return
      }
      const next = current.filter((m) => m !== minutes)
      persist(next, next)
      return
    }
    if (current.length >= maxShortcuts) {
      setError(`You can keep up to ${maxShortcuts} duration shortcuts.`)
      return
    }
    const next = normalizeShortcuts([...current, minutes])
    persist(next, next)
  }

  const addCustom = () => {
    const digits = customRaw.replace(/[^0-9]/g, "")
    const amount = Number.parseInt(digits, 10)
    if (!Number.isInteger(amount) || amount < 1) {
      setError("Enter a whole number of minutes or hours (1 to 1440 min).")
      return
    }
    const minutes = unit === "h" ? amount * 60 : amount
    if (minutes > maxMinutes) {
      setError("Shortcuts must be 24h (1440m) or less.")
      return
    }
    if (current.includes(minutes)) {
      setError(`${formatShortcut(minutes)} is already in your shortcuts.`)
      return
    }
    if (current.length >= maxShortcuts) {
      setError(`You can keep up to ${maxShortcuts} duration shortcuts.`)
      return
    }
    const next = normalizeShortcuts([...current, minutes])
    persist(next, next)
  }

  return (
    <div className="stack stack-sm">
      <div className="card-head-row">
        <div className="card-title">
          <h2>Approval duration shortcuts</h2>
          <Hint label="About approval duration shortcuts">
            Personal shortcuts for the time picker on approval screens. Saving needs no passkey tap, and shortcuts longer than an action&rsquo;s signed policy cap are hidden automatically.
          </Hint>
        </div>
        <Badge tone="allow">Unsigned · Instant save</Badge>
      </div>

      <div className="dur-chip-row" role="group" aria-label="Approval duration shortcuts">
        {allOptions.map((minutes) => {
          const active = current.includes(minutes)
          return (
            <button
              key={minutes}
              type="button"
              className="dur-shortcut-chip"
              aria-pressed={active}
              disabled={status === "saving"}
              onClick={() => toggle(minutes)}
            >
              {active ? "✓ " : "+ "}
              {formatShortcut(minutes)}
            </button>
          )
        })}
      </div>

      <div className="add-shortcut-wrap">
        <label htmlFor={inputId} className="small muted shortcut-label">
          Add custom shortcut
        </label>
        <div className="add-shortcut-row">
          <input
            id={inputId}
            className="shortcut-input"
            type="text"
            inputMode="numeric"
            pattern="[0-9]*"
            maxLength={4}
            autoComplete="off"
            value={customRaw}
            aria-label="Custom duration amount"
            onChange={(event) => {
              setCustomRaw(event.currentTarget.value.replace(/[^0-9]/g, ""))
              if (error !== null) setError(null)
            }}
            onKeyDown={(event) => {
              if (event.key === "Enter") {
                event.preventDefault()
                addCustom()
              }
            }}
          />
          <div className="unit-seg" role="group" aria-label="Duration unit">
            <button type="button" aria-pressed={unit === "m"} disabled={status === "saving"} onClick={() => setUnit("m")}>
              m
            </button>
            <button type="button" aria-pressed={unit === "h"} disabled={status === "saving"} onClick={() => setUnit("h")}>
              h
            </button>
          </div>
          <Button disabled={status === "saving"} onClick={addCustom}>
            + Add
          </Button>
          <Button
            variant="ghost"
            disabled={status === "saving"}
            onClick={() => persist(defaultShortcuts, null)}
          >
            Reset
          </Button>
        </div>
      </div>

      {error !== null && (
        <p className="field-error" role="alert">
          <span>{error}</span>
        </p>
      )}
      <p className="field-hint">
        {status === "idle" ? (
          "Clamped to each action’s signed grant cap."
        ) : (
          <span role="status" aria-live="polite">
            {status === "saving" ? "Saving…" : "Saved"}
          </span>
        )}
      </p>
    </div>
  )
}
