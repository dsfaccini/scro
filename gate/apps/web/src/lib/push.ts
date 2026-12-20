import { Result } from "effect"
import { Base64Url } from "effect/encoding"
import { Ok } from "./api"
import { type NoticeKind, PushKey, PushSettings } from "./approval-api"
import { getJson, postJson } from "./client"

// Web Push on the approver device. The service worker (`public/sw.js`) shows
// each notification and opens its approval page on a tap; nothing in a
// notification can approve.

export const pushSupported = (): boolean =>
  typeof navigator !== "undefined" && "serviceWorker" in navigator && typeof PushManager !== "undefined"

/**
 * The notice kinds this device mutes, or `null` when it gets no
 * notifications. The subscription the browser holds is registered with this
 * session again, which renews it and brings it back after a sign-out; it
 * fails when scro refuses it.
 */
export const subscribedHere = async (): Promise<ReadonlyArray<NoticeKind> | null> => {
  if (!pushSupported()) return null
  const registration = await navigator.serviceWorker.getRegistration("/")
  const subscription = await registration?.pushManager.getSubscription()
  if (subscription == null) return null
  return (await postJson("/api/push/subscribe", subscription.toJSON(), PushSettings)).muted
}

/** Sets the notice kinds this device mutes. */
export const muteHere = async (muted: ReadonlyArray<NoticeKind>): Promise<ReadonlyArray<NoticeKind>> => {
  const registration = await navigator.serviceWorker.getRegistration("/")
  const subscription = await registration?.pushManager.getSubscription()
  if (subscription == null) throw new Error("This device gets no notifications. Turn them on first.")
  return (await postJson("/api/push/muted", { endpoint: subscription.endpoint, muted }, PushSettings)).muted
}

const blocked = "Notifications are blocked for this site. Allow them in the browser's site settings, then turn them on again."

/**
 * A refused notification permission as a notification error. Browsers report
 * it as `NotAllowedError`, the name WebAuthn uses for a closed passkey
 * prompt, so it gets a name of its own before `errorMessage` sees it.
 */
export const notificationError = (cause: unknown): unknown =>
  cause instanceof Error && (cause.name === "NotAllowedError" || cause.name === "AbortError")
    ? Object.assign(new Error(blocked), { name: "NotificationError" })
    : cause

/** Asks for notification permission, subscribes and registers the subscription with scro; the kinds it mutes. */
export const subscribeHere = async (): Promise<ReadonlyArray<NoticeKind>> => {
  if (!pushSupported()) throw new Error("This browser cannot receive push notifications.")
  try {
    if ((await Notification.requestPermission()) !== "granted") throw new Error(blocked)
    const registration = await navigator.serviceWorker.register("/sw.js", { scope: "/" })
    await navigator.serviceWorker.ready
    const { publicKey } = await getJson("/api/push/key", PushKey)
    const key = Result.getOrThrow(Base64Url.decode(publicKey))
    const subscription = await registration.pushManager.subscribe({
      userVisibleOnly: true,
      applicationServerKey: new Uint8Array(key),
    })
    return (await postJson("/api/push/subscribe", subscription.toJSON(), PushSettings)).muted
  } catch (cause) {
    throw notificationError(cause)
  }
}

/**
 * Runs `heard` at each push the service worker shows while this page is open,
 * which it says with a `waiting` message; the cleanup stops listening.
 */
export const onWaitingPush = (heard: () => void): (() => void) => {
  if (!pushSupported()) return () => undefined
  const listen = (event: MessageEvent) => {
    if (event.data === "waiting") heard()
  }
  navigator.serviceWorker.addEventListener("message", listen)
  return () => navigator.serviceWorker.removeEventListener("message", listen)
}

/**
 * Asks the service worker for a sweep: the app's badge set to the number of
 * items that wait, and the notifications that are no longer true closed.
 * The root asks when a page opens, comes back into view and leaves it, so a
 * decision made in the app is swept before the person is back on the home
 * screen. A device without notifications has no service worker to ask.
 */
export const sweepNotifications = (): void => {
  if (!pushSupported()) return
  navigator.serviceWorker
    .getRegistration("/")
    .then((registration) => registration?.active?.postMessage("sweep"))
    .catch(() => undefined)
}

/**
 * Sets the app's icon badge to `count`, cleared at zero, from the page: a
 * home-screen app takes it from an open page as from its worker's push
 * (C193). Only where notifications are allowed, which iOS asks before it
 * shows a badge; the headless shell's Badging API is not called (`agent_docs/browser.md`).
 */
export const badgeHere = (count: number): void => {
  if (typeof navigator === "undefined" || !("setAppBadge" in navigator)) return
  if (typeof Notification === "undefined" || Notification.permission !== "granted") return
  const set = count === 0 ? navigator.clearAppBadge() : navigator.setAppBadge(count)
  set.catch(() => undefined)
}

/** Stops notifications on this device. */
export const unsubscribeHere = async (): Promise<void> => {
  const registration = await navigator.serviceWorker.getRegistration("/")
  const subscription = await registration?.pushManager.getSubscription()
  if (subscription == null) return
  await postJson("/api/push/unsubscribe", { endpoint: subscription.endpoint }, Ok)
  await subscription.unsubscribe()
}
