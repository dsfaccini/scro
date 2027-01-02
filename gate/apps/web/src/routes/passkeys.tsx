import { useQuery } from "@tanstack/react-query"
import { createFileRoute } from "@tanstack/react-router"
import { useCallback, useEffect, useRef, useState } from "react"
import { Icon } from "../components/icons"
import { openNotifications, useNotifications } from "../components/Notifications"
import { Page } from "../components/Page"
import { Loading } from "../components/Loader"
import { SessionSignOutControls } from "../components/SessionSignOutCard"
import { Badge, Button, Card, ErrorBanner, Hint } from "../components/ui"
import { VaultLockBanner } from "../components/VaultLock"
import { Ok } from "../lib/api"
import type { PushDevice } from "../lib/approval-api"
import { errorMessage, postJson, vaultHref } from "../lib/client"
import { reads } from "../lib/reads"
import { formatTime } from "../lib/time"
import { onReturn, useReads } from "../ui-flows/flow"

export const Route = createFileRoute("/passkeys")({
  head: () => ({ meta: [{ title: "Passkeys · scro" }] }),
  component: Passkeys,
})

/** Where a failure shows: next to the control that caused it. */
type Failure = { readonly where: "list" | "devices"; readonly message: string }

function Passkeys() {
  const list = useQuery(reads.passkeys)
  const session = useQuery(reads.session)
  const deviceList = useQuery(reads.pushDevices)
  const passkeys = list.data?.passkeys ?? null
  const listed = list.data?.available ?? true
  const sessionPrincipalId = list.data?.principalId
  const currentPasskey = passkeys?.find((p) => p.current)
  const canVaultSignOut =
    list.data !== undefined &&
    listed &&
    (sessionPrincipalId === undefined || sessionPrincipalId === "owner") &&
    currentPasskey?.kind === "unlocks" &&
    (currentPasskey.roles === undefined ||
      currentPasskey.roles.length === 0 ||
      currentPasskey.roles.includes("owner") ||
      currentPasskey.roles.includes("org_admin"))
  const vaultUrl = session.data?.vaultUrl ?? null
  const devices = deviceList.data?.devices ?? null
  // The first visit waits for all three, so no card moves once the page shows.
  const ready = list.data !== undefined && session.data !== undefined && deviceList.data !== undefined
  const [busy, setBusy] = useState(false)
  const [failed, setError] = useState<Failure | null>(null)
  const readFailed = [list, session, deviceList].find((read) => read.data === undefined && read.error !== null)
  const error: Failure | null = failed ?? (readFailed === undefined ? null : { where: "list", message: errorMessage(readFailed.error) })

  const load = useCallback(
    () => Promise.all([list.refetch(), session.refetch(), deviceList.refetch()]),
    [list, session, deviceList],
  )
  // R4: the passkey list as it is when the page comes back into view, such as after adding one on the vault page.
  useReads(onReturn, load)

  // The devices again once the bell's dialog turned this one on or off.
  const { push } = useNotifications()
  const pushBefore = useRef(push)
  useEffect(() => {
    const before = pushBefore.current
    pushBefore.current = push
    if (before === "unknown" || before === push) return
    deviceList.refetch().catch((cause: unknown) => setError({ where: "devices", message: errorMessage(cause) }))
  }, [push, deviceList])

  const run = async (where: Failure["where"], action: () => Promise<unknown>) => {
    setBusy(true)
    setError(null)
    try {
      await action()
    } catch (cause) {
      setError({ where, message: errorMessage(cause) })
    } finally {
      setBusy(false)
    }
  }

  const stop = (device: PushDevice) =>
    run("devices", async () => {
      await postJson("/api/push/devices/stop", { id: device.id }, Ok)
      await deviceList.refetch()
    })

  const failure = (where: Failure["where"]) =>
    error?.where === where ? <ErrorBanner>{error.message}</ErrorBanner> : null

  const manage =
    vaultUrl === null ? (
      <p className="muted small">Set SCRO_GATE_VAULT_URL so scro can link to the vault page.</p>
    ) : (
      <div className="row">
        <a className="btn btn-secondary" href={vaultHref(vaultUrl, "passkeys")}>
          Manage passkeys on vault
        </a>
        <a className="btn btn-secondary" href={vaultHref(vaultUrl, "devices")}>
          Manage known devices on vault
        </a>
      </div>
    )

  return (
    <Page
      title="Passkeys"
      about="The vault keeps one passkey list. Every passkey on it can approve requests; one that unlocks also opens the vault, signs the policy and lifts blocks and freezes."
    >
      <div className="stack">
        <VaultLockBanner onUnlocked={() => load().catch((cause: unknown) => setError({ where: "list", message: errorMessage(cause) }))} />
        {!ready ? (
          error ? (
            failure("list")
          ) : (
            <Loading />
          )
        ) : (
          <>
            <section className="stack stack-sm" aria-labelledby="passkeys-heading">
              <div className="card-title">
                <h2 id="passkeys-heading">The vault's passkeys</h2>
                <Hint label="About The vault's passkeys">You add and remove them on the vault page, with a passkey that unlocks.</Hint>
              </div>
              {passkeys === null ? (
                error ? null : <Loading />
              ) : !listed ? (
                <Card>
                  <p className="muted">
                    scro cannot read the passkey list until the vault is unlocked once after the proxy process starts.
                  </p>
                </Card>
              ) : (
                <div className="stack">
                  {isMultiPrincipalPasskeyList(passkeys, sessionPrincipalId) ? (
                    <div className="stack stack-sm">
                      {groupPasskeysByPrincipal(passkeys).map((group) => (
                        <section key={group.principalId} className="principal-block" aria-label={`Passkeys for ${group.principalId}`}>
                          <div className="principal-hdr">
                            <div className="principal-id-wrap">
                              <span className="principal-avatar" aria-hidden="true">
                                {initialsOf(group.principalId)}
                              </span>
                              <div>
                                <div className="principal-name" translate="no">
                                  {group.principalId}
                                </div>
                                {group.roles.length > 0 && (
                                  <div className="principal-meta" translate="no">
                                    role: {group.roles.join(", ")}
                                  </div>
                                )}
                              </div>
                            </div>
                            <Badge>{group.passkeys.length} {group.passkeys.length === 1 ? "passkey" : "passkeys"}</Badge>
                          </div>
                          <ul className="list principal-device-list">
                            {group.passkeys.map((passkey) => (
                              <li key={passkey.id} className="list-row">
                                <span className="overview-icon">
                                  <Icon name="key" />
                                </span>
                                <span className="list-main">
                                  <span className="row">
                                    <strong className="list-title">{passkey.name}</strong>
                                    <Badge>{passkey.kind}</Badge>
                                    {passkey.current && <Badge tone="accent">signed in with this one</Badge>}
                                  </span>
                                  <span className="list-meta">Added {formatTime(Date.parse(passkey.createdAt))}</span>
                                </span>
                              </li>
                            ))}
                          </ul>
                        </section>
                      ))}
                    </div>
                  ) : (
                    <ul className="list card-list">
                      {passkeys.map((passkey) => (
                        <li key={passkey.id} className="list-row">
                          <span className="overview-icon">
                            <Icon name="key" />
                          </span>
                          <span className="list-main">
                            <span className="row">
                              <strong className="list-title">{passkey.name}</strong>
                              <Badge>{passkey.kind}</Badge>
                              {passkey.current && <Badge tone="accent">signed in with this one</Badge>}
                            </span>
                            <span className="list-meta">Added {formatTime(Date.parse(passkey.createdAt))}</span>
                          </span>
                        </li>
                      ))}
                    </ul>
                  )}
                  {passkeys.filter((p) => p.kind === "unlocks").length < 2 && (
                    <p className="muted small">
                      Only one passkey unlocks the vault. Add a second.
                      <Hint label="Why a second passkey">
                        The vault has no recovery: losing every passkey means setting scro up again. Keep the second on
                        another device or a security key.
                      </Hint>
                    </p>
                  )}
                </div>
              )}
              {manage}
              {failure("list")}
            </section>

            <section className="stack stack-sm" aria-labelledby="devices-heading">
              <div className="card-title">
                <h2 id="devices-heading">Notification devices</h2>
                <Hint label="About Notification devices">
                  Each gets a notification naming the action and repo of every request that asks. It cannot approve or
                  read more. Only a device stops its own: no other session can silence it, so a stolen phone cannot hide
                  what happens from your laptop. To end another device's, remove its passkey on the vault page; it still
                  gets lock alerts for a day. A device stops getting them 30 days after its last visit, with a notice a
                  week before.
                </Hint>
              </div>
              {devices === null ? (
                error ? null : <Loading />
              ) : devices.length === 0 ? (
                <Card>
                  <div className="row row-between">
                    <p className="muted">No device gets notifications.</p>
                    {push === "off" && (
                      <Button size="sm" variant="primary" icon="bell" onClick={openNotifications}>
                        Turn on here
                      </Button>
                    )}
                  </div>
                </Card>
              ) : (
                <ul className="list card-list">
                  {devices.map((device) => (
                    <li key={device.id} className="list-row">
                      <span className="overview-icon">
                        <Icon name="bell" />
                      </span>
                      <span className="list-main">
                        <span className="row">
                          <strong className="list-title">{device.name}</strong>
                          {device.thisBrowser && <Badge tone="accent">this browser</Badge>}
                          {!device.signedIn && <Badge>signed out</Badge>}
                          {device.lockAlertsUntil !== null && <Badge>passkey removed</Badge>}
                        </span>
                        <span className="list-meta">
                          Turned on {formatTime(device.registeredAt)}, signed in with passkey <code>{device.passkey.slice(0, 12)}…</code>. Last visit{" "}
                          {formatTime(device.seenAt)}.
                          {device.lockAlertsUntil !== null && <> Lock alerts only, until {formatTime(device.lockAlertsUntil)}.</>}
                        </span>
                      </span>
                      {device.thisBrowser && (
                        <Button
                          variant="danger"
                          size="sm"
                          aria-label={`Stop notifications to ${device.name}`}
                          disabled={busy}
                          onClick={() => stop(device)}
                        >
                          Stop
                        </Button>
                      )}
                    </li>
                  ))}
                </ul>
              )}
              {failure("devices")}
            </section>

        <Card
          title="Sessions"
          about={
            <>
              A session is a browser signed in with a passkey. It can read and deny, never approve or sign. Sign out ends
              this session and this device&apos;s notifications until you sign in again. Sign out your devices ends your
              active browser sessions while preserving teammates&apos; sessions; emergency vault-wide sign-out ends every
              session on the vault.
            </>
          }
        >
          <SessionSignOutControls principalId={sessionPrincipalId} canVaultSignOut={canVaultSignOut} showThisBrowser />
        </Card>
          </>
        )}
      </div>
    </Page>
  )
}

interface PasskeyLike {
  readonly id: string
  readonly name: string
  readonly kind: "unlocks" | "approves only"
  readonly createdAt: string
  readonly current: boolean
  readonly principalId?: string
  readonly roles?: ReadonlyArray<string>
}

const isMultiPrincipalPasskeyList = (passkeys: ReadonlyArray<PasskeyLike>, sessionPrincipalId?: string): boolean => {
  if (sessionPrincipalId !== undefined && sessionPrincipalId !== "owner") return true
  const principals = new Set<string>()
  for (const p of passkeys) {
    const pid = p.principalId ?? "owner"
    principals.add(pid)
    if (pid !== "owner") return true
    if (p.roles !== undefined && p.roles.length > 0 && !(p.roles.length === 1 && p.roles[0] === "owner")) {
      return true
    }
  }
  return principals.size > 1
}

const groupPasskeysByPrincipal = (passkeys: ReadonlyArray<PasskeyLike>) => {
  const groups = new Map<string, { readonly principalId: string; readonly roles: Set<string>; readonly passkeys: Array<PasskeyLike> }>()
  for (const p of passkeys) {
    const pid = p.principalId ?? "owner"
    const existing = groups.get(pid) ?? { principalId: pid, roles: new Set<string>(), passkeys: [] }
    for (const r of p.roles ?? []) existing.roles.add(r)
    existing.passkeys.push(p)
    groups.set(pid, existing)
  }
  return [...groups.values()].map((g) => ({
    principalId: g.principalId,
    roles: [...g.roles],
    passkeys: g.passkeys,
  }))
}

const initialsOf = (id: string): string => {
  const clean = id.replace(/^pri_/, "").replace(/[^A-Za-z0-9]/g, "")
  return (clean.slice(0, 2) || "ID").toUpperCase()
}
