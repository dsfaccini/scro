import { useQuery, useQueryClient } from "@tanstack/react-query"
import { createFileRoute, Link, useNavigate } from "@tanstack/react-router"
import { useEffect, useRef, useState } from "react"
import { Icon } from "../components/icons"
import { Loading } from "../components/Loader"
import { Page } from "../components/Page"
import { Banner, Button, Card, ErrorBanner, Fact, FactList } from "../components/ui"
import { errorMessage, postJson } from "../lib/client"
import { reads } from "../lib/reads"
import { changelogUrlRe, rollbackCommandFor, UpdateStatusResponse, upgradeCommandFor } from "../lib/update-check-api"
import { useIsVaultOwner } from "../lib/vault-owner"
import { onReturn, useReads } from "../ui-flows/flow"

export const Route = createFileRoute("/update")({
  head: () => ({ meta: [{ title: "Update · scro" }] }),
  component: UpdatePage,
})

function CopySnippetButton({ text, label }: { readonly text: string; readonly label: string }) {
  const [state, setState] = useState<"idle" | "copied" | "failed">("idle")
  const timerRef = useRef<ReturnType<typeof setTimeout> | null>(null)
  const mountedRef = useRef(true)

  useEffect(() => {
    mountedRef.current = true
    return () => {
      mountedRef.current = false
      if (timerRef.current !== null) clearTimeout(timerRef.current)
    }
  }, [])

  const copy = () => {
    const finish = (next: "copied" | "failed") => {
      if (!mountedRef.current) return
      if (timerRef.current !== null) clearTimeout(timerRef.current)
      setState(next)
      timerRef.current = setTimeout(() => {
        timerRef.current = null
        if (mountedRef.current) setState("idle")
      }, 2000)
    }
    if (typeof navigator === "undefined" || navigator.clipboard === undefined) {
      finish("failed")
      return
    }
    navigator.clipboard.writeText(text).then(
      () => finish("copied"),
      () => finish("failed"),
    )
  }

  return (
    <>
      <Button size="sm" icon={state === "copied" ? "check" : "copy"} onClick={copy}>
        {state === "copied" ? "Copied" : state === "failed" ? "Copy failed" : label}
      </Button>
      <span className="visually-hidden" role="status" aria-live="polite">
        {state === "copied" ? "Copied command." : state === "failed" ? "Could not copy command." : ""}
      </span>
    </>
  )
}

/** Dedicated `/update` drill-down keeping `Now` calm. */
function UpdatePage() {
  const navigate = useNavigate()
  const queries = useQueryClient()
  const statusQuery = useQuery(reads.update)
  const isOwner = useIsVaultOwner()
  useReads(onReturn, () => statusQuery.refetch())
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)

  const data = statusQuery.data

  const applyResponse = (next: UpdateStatusResponse) => {
    queries.setQueryData(reads.update.queryKey, next)
    void queries.invalidateQueries({ queryKey: reads.waiting.queryKey })
  }

  const checkNow = () => {
    setBusy(true)
    setError(null)
    postJson("/api/update/check", {}, UpdateStatusResponse)
      .then(applyResponse, (cause: unknown) => setError(errorMessage(cause)))
      .finally(() => setBusy(false))
  }

  const remindLater = (version: string) => {
    setBusy(true)
    setError(null)
    postJson("/api/update/dismiss", { version }, UpdateStatusResponse)
      .then(
        (next) => {
          applyResponse(next)
          queries.setQueryData(reads.waiting.queryKey, (current) => {
            if (current === undefined) return current
            return { ...current, updateNotice: null }
          })
          void navigate({ to: "/approvals" })
        },
        (cause: unknown) => setError(errorMessage(cause)),
      )
      .finally(() => setBusy(false))
  }

  if (data === undefined) {
    return (
      <Page tabs={false}>
        <div className="stack update-page">
          <Link to="/approvals" className="back-link">
            Back to Now
          </Link>
          <h1 className="update-title">Updates</h1>
          {statusQuery.error === null ? <Loading page /> : <ErrorBanner>{errorMessage(statusQuery.error)}</ErrorBanner>}
        </div>
      </Page>
    )
  }

  const latest = data.latest
  const hasUpdate = data.updateAvailable && latest !== null
  const safeChangelogHref =
    latest !== null && changelogUrlRe.test(latest.changelogUrl) ? latest.changelogUrl : null
  const canDismiss = latest !== null && !latest.security && data.dismissedVersion !== latest.version

  return (
    <Page tabs={false}>
      <div className="stack update-page">
        <Link to="/approvals" className="back-link">
          Back to Now
        </Link>

        {error !== null && <ErrorBanner>{error}</ErrorBanner>}

        {data.lockedByEnv ? (
          <>
            <h1 className="update-title">Updates</h1>
            <Card>
              <div className="stack stack-sm">
                <p>Update checks are disabled for this vault.</p>
                <FactList>
                  <Fact label="Running version">
                    <code translate="no">{data.runningVersion}</code>
                  </Fact>
                </FactList>
              </div>
            </Card>
          </>
        ) : !hasUpdate ? (
          <>
            <h1 className="update-title">{data.autoCheck ? "You are up to date" : "Updates are paused"}</h1>
            <Card>
              <div className="stack stack-sm">
                {!data.autoCheck && <p className="muted">Paused · zero outbound checks</p>}
                <FactList>
                  <Fact label="Running version">
                    <code translate="no">{data.runningVersion}</code>
                  </Fact>
                  {latest !== null && (
                    <Fact label="Latest stable">
                      <code translate="no">v{latest.version}</code>
                    </Fact>
                  )}
                </FactList>
                <div className="row">
                  {isOwner !== false && (
                    <Button size="sm" disabled={!data.autoCheck || busy || isOwner !== true} onClick={checkNow}>
                      Check now
                    </Button>
                  )}
                  <Link to="/settings" className="btn btn-secondary btn-sm">
                    Update settings
                  </Link>
                </div>
              </div>
            </Card>
          </>
        ) : (
          <div className="stack">
            {latest.security ? (
              <>
                <h1 className="update-title">Security update v{latest.version} is available</h1>
                <Banner tone="warning" title="Upgrade promptly">
                  <p>Security updates stay visible until installed.</p>
                </Banner>
              </>
            ) : (
              <h1 className="update-title">scro v{latest.version} is available</h1>
            )}

            <Card>
              <FactList>
                <Fact label="Running version">
                  <code translate="no">{data.runningVersion}</code>
                </Fact>
                <Fact label="Target version">
                  <code translate="no">v{latest.version}</code>
                </Fact>
                <Fact label="Estimated time">
                  {latest.estimatedDuration} est. · 1 passkey tap
                </Fact>
                <Fact label="Agents">
                  Pause while the proxy restarts, then resume via <code>scro vault wait</code>.
                </Fact>
                <Fact label="Rollback">
                  {latest.noRollback
                    ? "Not supported for this release — fix forward with a newer upgrade."
                    : data.deployment === "laptop"
                      ? "Supported via sudo scro setup laptop --upgrade against the previous staged bundle."
                      : "Supported via scro-host upgrade --rollback."}
                </Fact>
                <Fact label="What's new">
                  {latest.summary}
                  {safeChangelogHref !== null && (
                    <>
                      {" "}
                      <a href={safeChangelogHref} target="_blank" rel="noreferrer" className="update-changelog-link">
                        Changelog <Icon name="external" />
                      </a>
                    </>
                  )}
                </Fact>
              </FactList>
            </Card>

            <details className="card update-command-fold">
              <summary>Upgrade command</summary>
              <div className="stack stack-sm update-command-body">
                <pre className="update-command-code">
                  <code>{upgradeCommandFor(latest.version, data.deployment)}</code>
                </pre>
                <div className="row">
                  <CopySnippetButton text={upgradeCommandFor(latest.version, data.deployment)} label="Copy" />
                </div>
                {!latest.noRollback && (
                  <p className="muted update-rollback-note">
                    Rollback: <code>{rollbackCommandFor(data.deployment)}</code>
                  </p>
                )}
              </div>
            </details>

            <div className="row update-actions">
              {canDismiss && isOwner !== false && (
                <Button disabled={busy || isOwner !== true} onClick={() => remindLater(latest.version)}>
                  Remind me later
                </Button>
              )}
              <Link to="/settings" className="btn btn-ghost">
                Update settings
              </Link>
            </div>
          </div>
        )}
      </div>
    </Page>
  )
}
