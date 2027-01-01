import { useQueryClient } from "@tanstack/react-query"
import { useNavigate } from "@tanstack/react-router"
import { useState } from "react"
import { Ok } from "../lib/api"
import { clearSessionBinding, errorMessage, postJson } from "../lib/client"
import { Button, ErrorBanner } from "./ui"

/**
 * Shared session sign-out controls for `/settings` and `/passkeys`.
 * Routine sign-out (`POST /api/logout-everywhere`) is scoped to the calling
 * principal so teammates stay signed in; emergency vault-wide sign-out
 * (`POST /api/logout-everywhere/vault`) is tucked behind an explicit inline
 * confirmation and owner-gated on the server.
 */
export function SessionSignOutControls({
  principalId,
  canVaultSignOut,
  showThisBrowser = false,
  onBusyChange,
}: {
  /** Signed-in principal id when non-default; omitted in solo owner mode. */
  readonly principalId?: string | undefined
  /** Explicit server-backed authority flag; waits for passkeys load before showing emergency vault-wide sign-out. */
  readonly canVaultSignOut?: boolean | undefined
  /** Whether to include the single-browser `Sign out` button alongside device sign-out. */
  readonly showThisBrowser?: boolean
  readonly onBusyChange?: (busy: boolean) => void
}) {
  const navigate = useNavigate()
  const queries = useQueryClient()
  const [busy, setBusy] = useState(false)
  const [confirmingVault, setConfirmingVault] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const isOwner = principalId === undefined || principalId === "owner"
  const allowVaultSignOut = isOwner && canVaultSignOut === true

  const run = async (action: () => Promise<unknown>) => {
    setBusy(true)
    onBusyChange?.(true)
    setError(null)
    try {
      await action()
    } catch (cause) {
      setError(errorMessage(cause))
    } finally {
      setBusy(false)
      onBusyChange?.(false)
    }
  }

  const signOutThisBrowser = () =>
    run(async () => {
      await postJson("/api/logout", {}, Ok)
      clearSessionBinding()
      await navigate({ to: "/login" })
      queries.clear()
    })

  const signOutOwnDevices = () =>
    run(async () => {
      await postJson("/api/logout-everywhere", {}, Ok)
      clearSessionBinding()
      await navigate({ to: "/login" })
      queries.clear()
    })

  const signOutVaultWide = () =>
    run(async () => {
      await postJson("/api/logout-everywhere/vault", {}, Ok)
      clearSessionBinding()
      await navigate({ to: "/login" })
      queries.clear()
    })

  return (
    <div className="stack stack-sm">
      <div className="row signout-actions">
        <Button variant="primary" disabled={busy} onClick={signOutOwnDevices}>
          Sign out your devices
        </Button>
        {showThisBrowser && (
          <Button disabled={busy} onClick={signOutThisBrowser}>
            Sign out
          </Button>
        )}
        {allowVaultSignOut && !confirmingVault && (
          <Button variant="ghost" disabled={busy} onClick={() => setConfirmingVault(true)}>
            Emergency vault-wide sign-out
          </Button>
        )}
      </div>
      {!allowVaultSignOut && !isOwner && (
        <p className="muted small">
          Signing out your devices keeps other people signed in. Vault-wide sign-out requires owner authority.
        </p>
      )}
      {allowVaultSignOut && confirmingVault && (
        <div className="confirm stack stack-sm vault-signout-confirm" role="group" aria-label="Emergency vault-wide sign-out">
          <p>
            <strong>Emergency vault-wide sign-out?</strong> Ends active browser sessions for every person on this vault.
            Notifications keep reaching enrolled devices.
          </p>
          <div className="row">
            <Button
              variant="danger"
              disabled={busy}
              onClick={() => {
                setConfirmingVault(false)
                void signOutVaultWide()
              }}
            >
              Confirm vault-wide sign-out
            </Button>
            <Button variant="ghost" disabled={busy} onClick={() => setConfirmingVault(false)}>
              Cancel
            </Button>
          </div>
        </div>
      )}
      {error !== null && <ErrorBanner>{error}</ErrorBanner>}
    </div>
  )
}
