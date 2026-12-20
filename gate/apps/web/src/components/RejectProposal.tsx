import { maxRejectReasonLength } from "@scro/core"
import { useRef, useState } from "react"
import { Button, Field } from "./ui"

/**
 * Reject a proposal behind one step that asks what to tell the agent. The
 * reason is optional; the agent reads it with `scro proposals`.
 */
export function RejectProposal({
  busy,
  onReject,
  open: startOpen = false,
}: {
  readonly busy: boolean
  readonly onReject: (reason: string) => void
  /** Start with the reason field shown. */
  readonly open?: boolean
}) {
  const [open, setOpen] = useState(startOpen)
  const [reason, setReason] = useState("")
  const [error, setError] = useState<string | null>(null)
  const textareaRef = useRef<HTMLTextAreaElement>(null)
  if (!open) {
    return (
      <Button disabled={busy} onClick={() => setOpen(true)}>
        Reject
      </Button>
    )
  }
  const submit = () => {
    if (reason.length > maxRejectReasonLength) {
      setError(`Keep the note under ${maxRejectReasonLength} characters.`)
      textareaRef.current?.focus()
      textareaRef.current?.scrollIntoView({ block: "center" })
      return
    }
    setError(null)
    onReject(reason)
  }
  return (
    <div className="stack stack-sm reject-proposal">
      <Field
        label="Tell the agent why (optional)"
        hint="The agent reads this with scro policy proposals. Say what you would sign instead."
        error={error ?? undefined}
      >
        {(control) => (
          <textarea
            {...control}
            ref={textareaRef}
            rows={3}
            maxLength={maxRejectReasonLength}
            value={reason}
            onChange={(event) => {
              setReason(event.target.value)
              if (error !== null) setError(null)
            }}
          />
        )}
      </Field>
      <div className="row">
        <Button variant="deny" disabled={busy} onClick={submit}>
          Reject
        </Button>
        <Button variant="ghost" disabled={busy} onClick={() => setOpen(false)}>
          Cancel
        </Button>
      </div>
    </div>
  )
}
