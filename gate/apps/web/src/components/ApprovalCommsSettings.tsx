import { useState } from "react"
import { Ok } from "../lib/api"
import { errorMessage, postJson } from "../lib/client"
import { Button, ErrorBanner, Fact, FactList, Field } from "./ui"

function parseIntInRange(raw: string, min: number, max: number): number | null {
  if (!/^\d+$/.test(raw.trim())) return null
  const n = Number(raw.trim())
  if (!Number.isSafeInteger(n) || n < min || n > max) return null
  return n
}

/**
 * The text a field shows after the server's value moves from `previous` to
 * `next`: the new value, unless the person has typed a different number.
 */
export const syncedDraft = (draft: string, previous: number, next: number): string =>
  draft.trim() !== "" && Number(draft) === previous ? String(next) : draft

/**
 * Settings card for creation-time `Agent note` limit and `Ask agent` reply
 * timeouts. Uses `type="text" inputMode="numeric"` (zero `<input type="number">`).
 * The limits hold for the whole vault, so anyone but its owner reads them only.
 */
export function ApprovalCommsSettings({
  isOwner,
  agentNoteMaxChars,
  defaultReplyTimeoutSeconds,
  orgMaxReplyTimeoutSeconds,
  onSaved,
}: {
  readonly isOwner: boolean
  readonly agentNoteMaxChars: number
  readonly defaultReplyTimeoutSeconds: number
  readonly orgMaxReplyTimeoutSeconds: number
  readonly onSaved: (next: {
    readonly agentNoteMaxChars: number
    readonly defaultReplyTimeoutSeconds: number
    readonly orgMaxReplyTimeoutSeconds: number
  }) => void
}) {
  const [noteMax, setNoteMax] = useState(String(agentNoteMaxChars))
  const [replyDef, setReplyDef] = useState(String(defaultReplyTimeoutSeconds))
  const [replyMax, setReplyMax] = useState(String(orgMaxReplyTimeoutSeconds))
  const [server, setServer] = useState({ agentNoteMaxChars, defaultReplyTimeoutSeconds, orgMaxReplyTimeoutSeconds })
  const [saving, setSaving] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [saved, setSaved] = useState(false)

  if (
    server.agentNoteMaxChars !== agentNoteMaxChars ||
    server.defaultReplyTimeoutSeconds !== defaultReplyTimeoutSeconds ||
    server.orgMaxReplyTimeoutSeconds !== orgMaxReplyTimeoutSeconds
  ) {
    setServer({ agentNoteMaxChars, defaultReplyTimeoutSeconds, orgMaxReplyTimeoutSeconds })
    setNoteMax(syncedDraft(noteMax, server.agentNoteMaxChars, agentNoteMaxChars))
    setReplyDef(syncedDraft(replyDef, server.defaultReplyTimeoutSeconds, defaultReplyTimeoutSeconds))
    setReplyMax(syncedDraft(replyMax, server.orgMaxReplyTimeoutSeconds, orgMaxReplyTimeoutSeconds))
  }

  if (!isOwner) {
    return (
      <FactList>
        <Fact label="Agent note max characters">{agentNoteMaxChars}</Fact>
        <Fact label="Default reply timeout">{defaultReplyTimeoutSeconds} seconds</Fact>
        <Fact label="Max reply timeout">{orgMaxReplyTimeoutSeconds} seconds</Fact>
        <Fact label="Changed by">Vault owner</Fact>
      </FactList>
    )
  }

  const parsedNoteMax = parseIntInRange(noteMax, 0, 2000)
  const parsedReplyMax = parseIntInRange(replyMax, 0, 900)
  const parsedReplyDef = parseIntInRange(replyDef, 0, parsedReplyMax ?? 900)
  const invalid = parsedNoteMax === null || parsedReplyDef === null || parsedReplyMax === null

  const save = async () => {
    if (parsedNoteMax === null || parsedReplyDef === null || parsedReplyMax === null) return
    setSaving(true)
    setError(null)
    setSaved(false)
    try {
      await postJson(
        "/api/settings",
        {
          agentNoteMaxChars: parsedNoteMax,
          defaultReplyTimeoutSeconds: parsedReplyDef,
          orgMaxReplyTimeoutSeconds: parsedReplyMax,
        },
        Ok,
      )
      onSaved({
        agentNoteMaxChars: parsedNoteMax,
        defaultReplyTimeoutSeconds: parsedReplyDef,
        orgMaxReplyTimeoutSeconds: parsedReplyMax,
      })
      setSaved(true)
    } catch (cause) {
      setError(errorMessage(cause))
    } finally {
      setSaving(false)
    }
  }

  return (
    <div className="stack">
      <Field
        label="Agent note max characters"
        hint="0 turns creation-time agent notes off (0 to 2000)."
        error={parsedNoteMax === null ? "Enter a whole number from 0 to 2000." : undefined}
      >
        {(control) => (
          <input
            {...control}
            type="text"
            inputMode="numeric"
            pattern="[0-9]*"
            autoComplete="off"
            value={noteMax}
            onChange={(event) => {
              setSaved(false)
              setNoteMax(event.target.value)
            }}
          />
        )}
      </Field>
      <Field
        label="Default reply timeout (seconds)"
        hint="0 marks new requests non-interactive (0 to max)."
        error={parsedReplyDef === null ? `Enter a whole number from 0 to ${parsedReplyMax ?? 900}.` : undefined}
      >
        {(control) => (
          <input
            {...control}
            type="text"
            inputMode="numeric"
            pattern="[0-9]*"
            autoComplete="off"
            value={replyDef}
            onChange={(event) => {
              setSaved(false)
              setReplyDef(event.target.value)
            }}
          />
        )}
      </Field>
      <Field
        label="Max reply timeout (seconds)"
        hint="Upper limit for Ask agent waits and ACKs (0 to 900)."
        error={parsedReplyMax === null ? "Enter a whole number from 0 to 900." : undefined}
      >
        {(control) => (
          <input
            {...control}
            type="text"
            inputMode="numeric"
            pattern="[0-9]*"
            autoComplete="off"
            value={replyMax}
            onChange={(event) => {
              setSaved(false)
              setReplyMax(event.target.value)
            }}
          />
        )}
      </Field>
      {error !== null && <ErrorBanner>{error}</ErrorBanner>}
      <div className="row">
        <Button variant="primary" disabled={saving || invalid} onClick={save}>
          {saving ? "Saving…" : "Save"}
        </Button>
        {saved && <span className="muted small" role="status">Saved.</span>}
      </div>
    </div>
  )
}
