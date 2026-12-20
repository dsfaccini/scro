import { Schema } from "effect"
import { useRef, useState } from "react"
import { Ok } from "../lib/api"
import { AfterDecision } from "../lib/approval-api"
import { errorMessage, postJson } from "../lib/client"
import { Field } from "./ui"

const decode = Schema.decodeUnknownOption(AfterDecision)

/**
 * The person's setting for where the app goes once they decide a request
 * (C217), on the Settings page (C506). A pick shows at once and saves
 * for every device; a failed save puts the old pick back and says why.
 */
export function AfterDecisionSetting({
  value,
  onChange,
}: {
  readonly value: AfterDecision
  readonly onChange: (value: AfterDecision) => void
}) {
  const [error, setError] = useState<string | null>(null)
  const [status, setStatus] = useState<"idle" | "saving" | "saved">("idle")
  const committed = useRef<AfterDecision>(value)
  const seq = useRef(0)

  const pick = (raw: string) => {
    const picked = decode(raw)
    if (picked._tag === "None") return
    const next = picked.value
    const id = ++seq.current
    setError(null)
    setStatus("saving")
    onChange(next)
    postJson("/api/settings", { afterDecision: next }, Ok).then(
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

  return (
    <div className="stack stack-sm">
      <Field
        label="After a decision"
        error={error ?? undefined}
        hint={
          status === "idle" ? (
            "Saved for every device"
          ) : (
            <span role="status" aria-live="polite">
              {status === "saving" ? "Saving…" : "Saved"}
            </span>
          )
        }
      >
        {(control) => (
          <select
            {...control}
            value={value}
            disabled={status === "saving"}
            aria-busy={status === "saving" || undefined}
            onChange={(event) => pick(event.currentTarget.value)}
          >
            <option value="next">Open the next request</option>
            <option value="list">Show the list</option>
          </select>
        )}
      </Field>
    </div>
  )
}
