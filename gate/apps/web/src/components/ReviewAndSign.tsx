import { type ReactNode, useState } from "react"
import type { PolicyReview, StandingDeny } from "../lib/api"
import { type ActionLoophole, type ChangeLine, changeLines } from "../lib/policy-view"
import { Icon } from "./icons"
import { LoopholeWarnings } from "./LoopholeWarnings"
import { StandingDenies } from "./StandingDenies"
import { Button, ErrorBanner } from "./ui"

/**
 * The effective diff, loosening changes first in a red box, each change
 * that makes an action with a loophole warning `allow` with its warning, and the button
 * that hands the draft off to the vault page, which shows the signed change
 * and asks for the loosening confirm before the passkey signs; the gate
 * checks that flag at finish (D76, C15). `secondary` holds the other ways
 * out, such as going back to the draft. A standing deny the version would
 * override holds the sign button until it is lifted (C273), and `inRed`,
 * what only the person may allow, until they confirm it (C284).
 */
export function ReviewAndSign({ review, ...rest }: { readonly review: PolicyReview; readonly inRed?: ReadonlyArray<string> } & SignProps) {
  return <ChangesAndSign lines={changeLines(review.diff)} loosens={review.loosens} standingDenies={review.standingDenies} {...rest} />
}

/** A review's hand-off: its state, its read, its error and its Close (docs/design/ui-states.md §4.5). */
export type HandOffProps = Pick<SignProps, "onClose" | "closeLabel" | "handedOff" | "onCheck" | "error" | "opening">

interface SignProps {
  readonly busy: boolean
  /**
   * The sign tap set off for the vault page and the page has not come back:
   * every button disabled and nothing else changes, so the pressed button
   * stays where it is with its words (C218).
   */
  readonly opening?: boolean
  readonly signLabel: string
  readonly onSign: () => void
  readonly secondary?: ReactNode
  /** What to say when nothing changes. */
  readonly empty?: ReactNode
  /**
   * Closes a review that changes nothing in effect, with no tap (F13): it is
   * then the primary action, and signing waits under a fold for the person
   * who wants the edit recorded.
   */
  readonly onClose?: () => void
  /** What Close does, such as "Close: no change in effect". */
  readonly closeLabel?: string
  /** The vault page was opened to sign: the page waits for the version (docs/design/ui-states.md §4.5). */
  readonly handedOff?: boolean
  /** Reads again, while handed off. */
  readonly onCheck?: () => void
  /** A failed hand-off, shown at the sign button. */
  readonly error?: string | null
}

/**
 * `ReviewAndSign` over a gate's change lines: any gate's effective diff, as
 * its review gives it, and the warnings of rules it adds that widen nothing.
 */
export function ChangesAndSign({
  lines,
  loosens,
  ruleWarnings = [],
  standingDenies = [],
  inRed = [],
  busy,
  opening = false,
  signLabel,
  onSign,
  secondary,
  empty = "No change in effect: every request gets the same answer as before.",
  onClose,
  closeLabel = "Close: no change in effect",
  handedOff = false,
  onCheck,
  error = null,
}: {
  readonly lines: ReadonlyArray<ChangeLine>
  readonly loosens: boolean
  readonly ruleWarnings?: ReadonlyArray<ActionLoophole>
  readonly standingDenies?: ReadonlyArray<StandingDeny>
  /**
   * High-impact allows a proposal introduces: shown in red under "Only you can
   * make this change", and the sign button waits for the person's confirmation.
   */
  readonly inRed?: ReadonlyArray<string>
} & SignProps) {
  const loosening = lines.filter((line) => line.loosens)
  const other = lines.filter((line) => !line.loosens)
  const [lifted, setLifted] = useState<ReadonlySet<string>>(new Set())
  const [reviewedInRed, setReviewedInRed] = useState(false)
  const held = standingDenies.some((d) => !lifted.has(d.approvalId)) || (inRed.length > 0 && !reviewedInRed)
  const signButton = (
    <Button variant="primary" disabled={busy || opening || held} aria-busy={opening || undefined} onClick={onSign}>
      {handedOff ? "Open the vault page again" : signLabel}
    </Button>
  )
  const confirm = loosens && (
    <p className="confirm-loosening">The vault page asks you to confirm that the changes in red give agents more access.</p>
  )
  return (
    <div className="stack">
      {lines.length === 0 && <p>{empty}</p>}
      {loosening.length > 0 && (
        <div className="diff diff-loosening">
          <h3 className="diff-title">
            <Icon name="alert" />
            Gives agents more access
          </h3>
          <ul>
            {loosening.map((line) => (
              <li key={line.key}>
                {line.text}
                <LoopholeWarnings loopholes={line.loopholes} />
              </li>
            ))}
          </ul>
          {confirm}
        </div>
      )}
      {other.length > 0 && (
        <div className="diff diff-tightening">
          <h3 className="diff-title">
            <Icon name="lock" />
            Gives agents less access
          </h3>
          <ul>
            {other.map((line) => (
              <li key={line.key}>{line.text}</li>
            ))}
          </ul>
        </div>
      )}
      {loosening.length === 0 && confirm}
      {inRed.length > 0 && (
        <div className="diff diff-loosening stack stack-sm">
          <h3 className="diff-title">
            <Icon name="alert" />
            Only you can make this change
          </h3>
          <ul>
            {inRed.map((line) => (
              <li key={line}>
                <code>{line}</code>
              </li>
            ))}
          </ul>
          <label className="check">
            <input type="checkbox" checked={reviewedInRed} disabled={busy || opening} onChange={(event) => setReviewedInRed(event.target.checked)} />
            <span>I reviewed the changes in red and want them</span>
          </label>
        </div>
      )}
      <LoopholeWarnings loopholes={ruleWarnings} />
      <StandingDenies denies={standingDenies} onLifted={(id) => setLifted((before) => new Set([...before, id]))} />
      {handedOff && (
        <p className="handed-off" role="status">
          Sign on the vault page, then close it. This page updates itself.{" "}
          {onCheck !== undefined && (
            <Button variant="ghost" size="sm" disabled={opening} onClick={onCheck}>
              Check again
            </Button>
          )}
        </p>
      )}
      {lines.length === 0 && onClose !== undefined && !handedOff ? (
        <>
          <div className="actions">
            <Button variant="primary" disabled={busy || opening} onClick={onClose}>
              {closeLabel}
            </Button>
            {secondary}
          </div>
          <details className="fold">
            <summary>Sign it anyway</summary>
            <div className="stack stack-sm">
              <p className="muted small">Signing records the edits in a new version; every request still gets the same answer.</p>
              <div className="actions">{signButton}</div>
            </div>
          </details>
        </>
      ) : (
        <div className="actions">
          {signButton}
          {secondary}
        </div>
      )}
      {error !== null && <ErrorBanner>{error}</ErrorBanner>}
    </div>
  )
}

/**
 * The passkey that signed a policy version: its name on the proxy process's
 * list, else the first characters of its credential id, which the passkeys
 * page names too while the list cannot be read.
 */
export function SignerName({ signedBy, name }: { readonly signedBy: string | null; readonly name: string | null }) {
  if (signedBy === null) return <>a passkey</>
  return name === null ? (
    <>
      passkey <code>{signedBy.slice(0, 12)}…</code>
    </>
  ) : (
    <>
      the passkey <strong>{name}</strong>
    </>
  )
}
