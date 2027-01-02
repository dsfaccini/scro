import { useQuery, useQueryClient } from "@tanstack/react-query"
import { Link } from "@tanstack/react-router"
import { useId, useState } from "react"
import { errorMessage, postJson } from "../lib/client"
import { reads } from "../lib/reads"
import { timeAgo } from "../lib/time"
import { UpdateStatusResponse } from "../lib/update-check-api"
import { useIsVaultOwner } from "../lib/vault-owner"
import { onReturn, useReads } from "../ui-flows/flow"
import { Loading } from "./Loader"
import { Button, Card, ErrorBanner } from "./ui"

/**
 * Settings card wrapper that hides self-hosted update controls when
 * `SCRO_UPDATE_CHECK=off` (`lockedByEnv === true`).
 */
export function UpdateSettingsCard() {
  const statusQuery = useQuery(reads.update)
  useReads(onReturn, () => statusQuery.refetch())
  const data = statusQuery.data
  if (data === undefined) {
    if (statusQuery.error === null) return null
    return (
      <Card title="Updates for this vault">
        <ErrorBanner>{errorMessage(statusQuery.error)}</ErrorBanner>
      </Card>
    )
  }
  if (data.lockedByEnv) return null
  return (
    <Card title="Updates for this vault">
      <UpdateSettings />
    </Card>
  )
}

/**
 * Server-side update check controls for Settings (`Updates for this vault`),
 * synced across devices. Only the vault owner changes them. Locked off when `SCRO_UPDATE_CHECK=off`.
 */
export function UpdateSettings() {
  const queries = useQueryClient()
  const statusQuery = useQuery(reads.update)
  const isOwner = useIsVaultOwner()
  useReads(onReturn, () => statusQuery.refetch())
  const switchId = useId()
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)

  const data = statusQuery.data
  if (data === undefined) {
    return statusQuery.error === null ? <Loading /> : <ErrorBanner>{errorMessage(statusQuery.error)}</ErrorBanner>
  }

  const applyResponse = (next: UpdateStatusResponse) => {
    queries.setQueryData(reads.update.queryKey, next)
    void queries.invalidateQueries({ queryKey: reads.waiting.queryKey })
  }

  const toggleAutoCheck = (enabled: boolean) => {
    setBusy(true)
    setError(null)
    postJson("/api/update/settings", { autoCheck: enabled }, UpdateStatusResponse)
      .then(applyResponse, (cause: unknown) => setError(errorMessage(cause)))
      .finally(() => setBusy(false))
  }

  const checkNow = () => {
    setBusy(true)
    setError(null)
    postJson("/api/update/check", {}, UpdateStatusResponse)
      .then(applyResponse, (cause: unknown) => setError(errorMessage(cause)))
      .finally(() => setBusy(false))
  }

  if (data.lockedByEnv) return null

  const lastCheckedText = !data.autoCheck
    ? "Paused · zero outbound checks"
    : data.checkedAt === null
      ? "Not checked yet"
      : `Checked ${timeAgo(data.checkedAt)}${data.lastError !== null ? ` · ${data.lastError}` : ""}`

  return (
    <div className="stack stack-sm">
      {error !== null && <ErrorBanner>{error}</ErrorBanner>}
      <div className="field">
        <label className="switch-setting" htmlFor={switchId}>
          <input
            id={switchId}
            type="checkbox"
            role="switch"
            checked={data.autoCheck}
            disabled={busy || isOwner !== true}
            aria-busy={busy || undefined}
            onChange={(event) => toggleAutoCheck(event.currentTarget.checked)}
          />
          <span>Check for updates automatically</span>
        </label>
        <p className="field-hint">
          {isOwner === false
            ? "Only the vault owner can change this."
            : "Checks scro.dev/releases/latest.json once a day with no vault ID, cookies, or usage data."}
        </p>
      </div>

      <div className="update-status-row">
        <span className="muted update-checked-meta">
          Version <code translate="no">{data.runningVersion}</code> · {lastCheckedText}
        </span>
        <div className="row">
          {isOwner !== false && (
            <Button size="sm" disabled={!data.autoCheck || busy || isOwner !== true} onClick={checkNow}>
              Check now
            </Button>
          )}
          <Link to="/update" className="btn btn-secondary btn-sm">
            {data.updateAvailable && data.latest !== null ? `View v${data.latest.version}` : "Details"}
          </Link>
        </div>
      </div>
    </div>
  )
}
