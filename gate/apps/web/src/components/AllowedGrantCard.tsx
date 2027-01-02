import { revealInvisible } from "@scro/core"
import { Link } from "@tanstack/react-router"
import { useEffect, useRef, useState } from "react"
import { Ok } from "../lib/api"
import { errorMessage, postJson, vaultHref } from "../lib/client"
import { BundleProposalFromGrantsReply, type NowYes } from "../lib/now-api"
import { suggestBundleName } from "../lib/rule-builder-schema"
import { clockTime } from "../lib/time"
import { endFlow, endStart } from "../ui-flows/end"
import { useUiFlow } from "../ui-flows/flow"
import { Icon } from "./icons"
import { ProviderIcon } from "./ProviderIcon"
import { Button, ErrorBanner } from "./ui"

const bundleNamePattern = /^[a-z0-9][a-z0-9_-]{0,47}$/

const remainingTimeLabel = (until: number, used: number | null, uses: number | null, onHold: string | null): string => {
  if (onHold !== null) return revealInvisible(onHold)
  const mins = Math.max(1, Math.ceil((until - Date.now()) / 60_000))
  const span = mins < 120 ? `${mins}m` : mins < 48 * 60 ? `${Math.round(mins / 60)}h` : `${Math.round(mins / (60 * 24))}d`
  if (used !== null && uses !== null) {
    return `${span} · ${Math.max(0, uses - used)}/${uses} left`
  }
  return `until ${clockTime(until)}`
}

/**
 * Rigid 2-row active grant card for the Allowed view:
 * - Row 1: multi-select checkbox + provider icon + `<code>action</code>` left;
 *   one-tap Promote to policy rule link + End button right.
 * - Row 2: machine pill + alternating target chips + remaining time/uses chip.
 * - Zero loophole warnings (C-loophole-warnings-policy-only).
 */
export function AllowedGrantCard({
  yes,
  selected,
  onToggle,
  onEnded,
}: {
  readonly yes: NowYes
  readonly selected: boolean
  readonly onToggle: () => void
  readonly onEnded: (yes: NowYes) => void
}) {
  const { state, send, root } = useUiFlow(endFlow, endStart)
  const ended = state._tag === "Ended"
  const end = () => {
    send({ _tag: "End" })
    postJson("/api/grants/revoke", { grantId: yes.id }, Ok).then(
      () => {
        send({ _tag: "Done" })
        onEnded(yes)
      },
      (cause: unknown) => send({ _tag: "Failed", message: errorMessage(cause) }),
    )
  }

  const targetEntries = Object.entries(yes.targets ?? {})
  const displayedTargets = targetEntries.filter(([k]) => k !== "agent")
  const formatTargetChip = (k: string, v: string): string =>
    v === "true" || v === "false" ? `${revealInvisible(k)}=${v}` : revealInvisible(v)
  const promoteSearch = {
    ...(yes.gate === "github" ? {} : { gate: yes.gate }),
    promote: "1",
    action: yes.action,
    ...(targetEntries.length > 0 ? { targets: JSON.stringify(yes.targets) } : {}),
  }

  return (
    <li {...root} className="allowed-grant-card">
      <div className="allowed-grant-row1">
        {!ended ? (
          <label className="allowed-grant-check-wrap">
            <input
              type="checkbox"
              className="allowed-grant-check"
              checked={selected}
              aria-label={`Select ${revealInvisible(yes.action)} grant`}
              onChange={onToggle}
            />
          </label>
        ) : (
          <span className="allowed-grant-check-spacer" aria-hidden="true" />
        )}
        <div className="rule-card-identity">
          <span className="gate-picker-ico" aria-hidden="true">
            <ProviderIcon gate={yes.gate} />
          </span>
          <code className="rule-action-code" translate="no">
            {revealInvisible(yes.action || yes.reach)}
          </code>
        </div>
        <div className="rule-card-actions">
          {yes.gate !== "route" && (
            <Link
              to="/policy"
              search={promoteSearch}
              className="promote-rule-btn"
              aria-label={`Promote ${revealInvisible(yes.action)} to policy rule`}
              title="Promote to policy rule"
            >
              <Icon name="promote" />
              <span>Policy</span>
            </Link>
          )}
          {!ended && (
            <Button
              size="sm"
              disabled={state._tag === "Ending"}
              aria-label={`End: ${revealInvisible(yes.agentId)} may ${revealInvisible(yes.reach)}`}
              onClick={end}
            >
              End
            </Button>
          )}
        </div>
      </div>

      <div className="rule-card-row2">
        <code className="machine-chip" translate="no">
          {revealInvisible(yes.agentId)}
        </code>
        {displayedTargets.map(([k, v], idx) => (
          <span key={`${k}:${v}`} className={idx % 2 === 0 ? "rule-chip ent-a" : "rule-chip ent-b"}>
            {formatTargetChip(k, v)}
          </span>
        ))}
        {displayedTargets.length === 0 && (
          <span className="muted small">{revealInvisible(yes.reach)}</span>
        )}
        {!ended && (
          <span className="rule-chip cap">
            <Icon name="clock" />
            <span>{remainingTimeLabel(yes.until, yes.used, yes.uses, yes.onHold)}</span>
          </span>
        )}
      </div>

      {ended && (
        <div className="allowed-grant-meta">
          <span className="now-ended" role="status">
            Ended. <code>{revealInvisible(yes.agentId)}</code>&apos;s next request like this asks you.
          </span>
        </div>
      )}

      {state._tag === "Failed" && <ErrorBanner>{revealInvisible(state.message)}</ErrorBanner>}

      {yes.stillAsks.length > 0 && (
        <details className="now-details allowed-grant-details">
          <summary className="small muted">Details</summary>
          <div className="now-more small">
            <p>Still asks: {yes.stillAsks.map(revealInvisible).join(", ")}.</p>
            <p>
              <code>{revealInvisible(yes.action)}</code> ·{" "}
              <Link to="/approvals/$id" params={{ id: yes.approvalId }}>
                the approval it came from
              </Link>
            </p>
          </div>
        </details>
      )}
    </li>
  )
}

/**
 * Modal dialog turning selected active grants into a real grant bundle
 * template proposal via `POST /api/bundles/proposals`. Incompatible grants
 * are refused honestly with per-grant violation details.
 */
export function BundleDraftModal({
  open,
  grants,
  onClose,
  onCreated,
}: {
  readonly open: boolean
  readonly grants: ReadonlyArray<NowYes>
  readonly onClose: () => void
  readonly onCreated: () => void
}) {
  const dialogRef = useRef<HTMLDialogElement>(null)
  const wasOpenRef = useRef(false)
  const [pickedGrants, setPickedGrants] = useState<ReadonlyArray<NowYes>>([])
  const [name, setName] = useState("")
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [created, setCreated] = useState<{ readonly proposalId: string; readonly vaultUrl: string | null; readonly name: string } | null>(null)

  useEffect(() => {
    const dialog = dialogRef.current
    if (dialog === null) return
    if (open && !wasOpenRef.current) {
      wasOpenRef.current = true
      setPickedGrants(grants)
      setName(suggestBundleName(grants))
      setError(null)
      setCreated(null)
      if (!dialog.open) dialog.showModal()
    } else if (!open) {
      wasOpenRef.current = false
      if (dialog.open) dialog.close()
    }
  }, [open, grants])

  if (!open) return <dialog ref={dialogRef} className="rule-sheet-dialog" onClose={onClose} />

  const shownGrants = pickedGrants.length > 0 ? pickedGrants : grants
  const distinctAgents = [...new Set(shownGrants.map((g) => g.agentId.toLowerCase()))].toSorted()
  const mixedMachines = distinctAgents.length > 1
  const trimmedName = name.trim().toLowerCase()
  const nameValid = bundleNamePattern.test(trimmedName)

  const submit = async () => {
    if (mixedMachines) {
      setError(`Select grants from one machine at a time (got ${distinctAgents.join(", ")}).`)
      return
    }
    if (!nameValid) {
      setError("Use 1–48 lowercase letters, digits, hyphens, or underscores (starting with a letter or digit).")
      return
    }
    setBusy(true)
    setError(null)
    try {
      const reply = await postJson(
        "/api/bundles/proposals",
        { name: trimmedName, grantIds: shownGrants.map((g) => g.id) },
        BundleProposalFromGrantsReply,
      )
      setCreated({ proposalId: reply.proposalId, vaultUrl: reply.vaultUrl, name: reply.name })
      onCreated()
    } catch (cause) {
      setError(errorMessage(cause))
    } finally {
      setBusy(false)
    }
  }

  return (
    <dialog
      ref={dialogRef}
      className="rule-sheet-dialog"
      aria-label="Save grants as bundle"
      onCancel={(event) => {
        event.preventDefault()
        onClose()
      }}
      onClick={(event) => {
        if (event.target === event.currentTarget) onClose()
      }}
    >
      <div className="step-sheet">
        <div className="step-head">
          <h2 className="bundle-modal-title">Save {shownGrants.length} {shownGrants.length === 1 ? "grant" : "grants"} as bundle</h2>
          <button type="button" className="rule-ico-act" aria-label="Close" onClick={onClose}>
            <Icon name="x" />
          </button>
        </div>

        {created !== null ? (
          <div className="stack stack-sm">
            <div className="bundle-ok-box" role="status">
              Bundle template proposal <code>{revealInvisible(created.name)}</code> created (<code>{revealInvisible(created.proposalId)}</code>).
            </div>
            {created.vaultUrl === null && (
              <p className="muted small">Set SCRO_GATE_VAULT_URL to sign this bundle template on the Vault page.</p>
            )}
            <div className="step-foot">
              <Button onClick={onClose}>Done</Button>
              {created.vaultUrl !== null && (
                <a
                  className="btn btn-primary"
                  href={vaultHref(created.vaultUrl, `bundle-template=${created.proposalId}&return=/approvals`)}
                >
                  Open on Vault page →
                </a>
              )}
            </div>
          </div>
        ) : (
          <>
            <div className="scope-group">
              <label className="scope-label" htmlFor="bundle-name-in">
                Bundle name
              </label>
              <input
                id="bundle-name-in"
                type="text"
                className="rule-input-box"
                value={name}
                autoCapitalize="none"
                autoCorrect="off"
                autoComplete="off"
                spellCheck={false}
                placeholder="e.g. cf-staging-deploy"
                onChange={(event) => {
                  setName(event.currentTarget.value)
                  if (error !== null) setError(null)
                }}
              />
            </div>

            {mixedMachines && (
              <ErrorBanner>
                Selected grants span multiple machines ({distinctAgents.map(revealInvisible).join(", ")}). Pick grants from one machine to save a bundle.
              </ErrorBanner>
            )}

            <ul className="bundle-preview-list">
              {shownGrants.map((g) => (
                <li key={g.id} className="bundle-preview-item">
                  <span className="gate-picker-ico" aria-hidden="true">
                    <ProviderIcon gate={g.gate} />
                  </span>
                  <code className="rule-action-code" translate="no">
                    {revealInvisible(g.action)}
                  </code>
                  <code className="machine-chip" translate="no">
                    {revealInvisible(g.agentId)}
                  </code>
                  <span className="muted small bundle-preview-target">
                    {Object.entries(g.targets ?? {})
                      .filter(([k]) => k !== "agent")
                      .map(([k, v]) => (v === "true" || v === "false" ? `${revealInvisible(k)}=${v}` : revealInvisible(v)))
                      .join(" · ") || revealInvisible(g.reach)}
                  </span>
                </li>
              ))}
            </ul>

            {error !== null && <ErrorBanner>{revealInvisible(error)}</ErrorBanner>}

            <div className="step-foot">
              <Button disabled={busy} onClick={onClose}>
                Cancel
              </Button>
              <Button variant="primary" disabled={busy || shownGrants.length === 0 || mixedMachines} onClick={() => void submit()}>
                {busy ? "Checking…" : "Review & save on Vault →"}
              </Button>
            </div>
          </>
        )}
      </div>
    </dialog>
  )
}
