import { useEffect, useSyncExternalStore } from "react"
import { type NoticeKind, noticeKinds } from "../lib/approval-api"
import { errorMessage } from "../lib/client"
import { muteHere, pushSupported, subscribedHere, subscribeHere, unsubscribeHere } from "../lib/push"
import { Icon } from "./icons"
import { Loading } from "./Loader"
import { Button, ErrorBanner, Modal } from "./ui"

/** Whether this device gets notifications; `unknown` until the browser's subscription is read. */
type Push = "unknown" | "on" | "off" | "unsupported"

interface NotificationsState {
  readonly push: Push
  /** The kinds this device mutes, while `push` is `on`. */
  readonly muted: ReadonlyArray<NoticeKind>
  readonly busy: boolean
  readonly error: string | null
  /** Whether the notifications dialog shows. */
  readonly open: boolean
}

// One store for the page: the header's bell and any page that offers to turn
// notifications on read and change the same state.
const initial: NotificationsState = { push: "unknown", muted: [], busy: false, error: null, open: false }
let state = initial
let read = false
const listeners = new Set<() => void>()

const update = (next: Partial<NotificationsState>) => {
  state = { ...state, ...next }
  for (const listener of listeners) listener()
}

const subscribe = (listener: () => void) => {
  listeners.add(listener)
  return () => {
    listeners.delete(listener)
  }
}

/** Reads this device's subscription once per page load, which also registers it with this session again. */
const readOnce = () => {
  if (read) return
  read = true
  if (!pushSupported()) return update({ push: "unsupported" })
  subscribedHere().then(
    (muted) => update(muted === null ? { push: "off" } : { push: "on", muted }),
    () => update({ push: "off" }),
  )
}

const run = (action: () => Promise<Partial<NotificationsState>>) => {
  update({ busy: true, error: null })
  action()
    .then(
      (next) => update(next),
      (cause: unknown) => update({ error: errorMessage(cause) }),
    )
    .finally(() => update({ busy: false }))
}

const turn = (on: boolean) =>
  run(async () => (on ? { push: "on", muted: await subscribeHere() } : (await unsubscribeHere(), { push: "off", muted: [] })))

const mute = (kind: NoticeKind, wanted: boolean) =>
  run(async () => ({
    muted: await muteHere(wanted ? state.muted.filter((k) => k !== kind) : [...state.muted, kind]),
  }))

/** Opens the notifications dialog, from the bell or from a page. */
export const openNotifications = () => update({ open: true, error: null })

/** This device's notifications, read once per page load. */
export function useNotifications() {
  const current = useSyncExternalStore(subscribe, () => state, () => initial)
  useEffect(readOnce, [])
  return current
}

const bellLabels: Record<Push, string> = {
  unknown: "Notifications",
  on: "Notifications: on for this device",
  off: "Notifications: off for this device",
  unsupported: "Notifications: this browser cannot get them",
}

/**
 * The header's bell: its icon says whether this device gets notifications,
 * and a tap opens the dialog that turns them on or off.
 */
/** What each kind of notification is about, in the dialog. */
const kindWords: Record<NoticeKind, { readonly name: string; readonly when: string }> = {
  approval: { name: "Approvals", when: "an agent asks, at most once a minute per machine" },
  proposal: { name: "Proposals", when: "an agent proposes a policy change" },
  lock: { name: "Lock alerts", when: "the vault locks, or soon will" },
  token: { name: "Expiry alerts", when: "a machine token expires soon" },
  key: {
    name: "Keys",
    when: "a key sent with scro key add waits on the vault page, an agent asks for one, or a GitHub policy token is not in the vault",
  },
  passkey_offer: { name: "Passkey offers", when: "a passkey is offered on the vault page, on a test vault" },
  unfreeze: { name: "Unfreeze requests", when: "an agent asks you to unfreeze a branch" },
  scan: { name: "Workflow scan", when: "the weekly scan first finds a workflow job that hands secrets to a push to any branch" },
}

/**
 * The kinds of notification: a switch for each while this device gets them,
 * else what turning them on brings.
 */
export function NotificationKinds({
  on,
  muted,
  busy,
  onChange,
}: {
  readonly on: boolean
  readonly muted: ReadonlyArray<NoticeKind>
  readonly busy: boolean
  readonly onChange: (kind: NoticeKind, wanted: boolean) => void
}) {
  if (!on) {
    return (
      <ul className="notice-kinds">
        {noticeKinds.map((kind) => (
          <li key={kind}>
            <strong>{kindWords[kind].name}</strong>: {kindWords[kind].when}
          </li>
        ))}
      </ul>
    )
  }
  return (
    <fieldset className="notice-switches">
      <legend className="visually-hidden">Notify this device of</legend>
      {noticeKinds.map((kind) => (
        <label key={kind} className="check">
          <input
            type="checkbox"
            checked={!muted.includes(kind)}
            disabled={busy}
            onChange={(event) => onChange(kind, event.target.checked)}
          />
          <span>
            <strong>{kindWords[kind].name}</strong>: {kindWords[kind].when}
          </span>
        </label>
      ))}
    </fieldset>
  )
}

export function NotificationBell() {
  const { push, muted, busy, error, open } = useNotifications()
  return (
    <>
      <button
        type="button"
        className={`bell bell-${push}`}
        aria-label={bellLabels[push]}
        aria-haspopup="dialog"
        title={bellLabels[push]}
        onClick={openNotifications}
      >
        <Icon name={push === "on" || push === "unknown" ? "bell" : "bell-off"} />
      </button>
      <Modal open={open} title="Notifications" onClose={() => update({ open: false })}>
        <div className="stack">
          {push === "unknown" ? (
            <Loading />
          ) : push === "unsupported" ? (
            <p>
              This browser cannot get them. On an iPhone or iPad, add scro to the Home Screen (Share → Add to Home
              Screen) and open it from there.
            </p>
          ) : (
            <div className="row row-between">
              <p>
                <strong>{push === "on" ? "On" : "Off"}</strong> for this device.
              </p>
              {push === "on" ? (
                <Button disabled={busy} onClick={() => turn(false)}>
                  Turn off
                </Button>
              ) : (
                <Button variant="primary" disabled={busy} onClick={() => turn(true)}>
                  Turn on
                </Button>
              )}
            </div>
          )}
          {error && <ErrorBanner>{error}</ErrorBanner>}
          <NotificationKinds on={push === "on"} muted={muted} busy={busy} onChange={mute} />
        </div>
      </Modal>
    </>
  )
}
