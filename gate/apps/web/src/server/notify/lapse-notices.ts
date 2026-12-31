/**
 * Lapse notices (C272). A push subscription or an APNs device ends
 * `pushSubscriptionIdleMillis` after its device's last signed-in visit, and a
 * laptop kept only for alerts would go quiet with no word.
 * `lapseNoticeMillis` before that, the device gets one notice, and a visit puts
 * the end out again. A device whose passkey left the list gets none: it is
 * ending anyway.
 *
 * Legacy (`notice_version = 0`) devices use `notifier.notifyDevice`; signed
 * iOS v1 (`notice_version = 1`) registrations strictly use the signed P-384
 * HPKE v1 alert path (`notifier.sendSignedAlert`) with `purpose: "alert"` and
 * `waits: []`, never unsigned v0 delivery. Signed v1 registrations treat the
 * two deadlines separately: 7 days before inactivity lapse (gated once per
 * `seen_at` when staged, or once for the fixed `created_at +
 * pushSubscriptionIdleMillis` deadline when enforced) and 24 hours before
 * `relay_expires_at` (gated once per `relay_expires_at` value regardless of
 * `seen_at`).
 */
import { Clock, Duration, Effect, Layer, Option, Schedule, Schema } from "effect"
import { SqlClient, SqlSchema } from "effect/sql"
import { WebConfig } from "../config"
import { utc } from "./lock-alerts"
import { Notifier } from "./notifier"
import { DeviceColumns, deviceOf, pushSubscriptionIdleMillis } from "./push-subscriptions"
import { NoticeFence, SignedNoticeStore } from "./signed-notice-store"

/** How long before its inactivity lapse a subscription gets its lapse notice. */
export const lapseNoticeMillis = 7 * 24 * 60 * 60 * 1000

/** How long before `relay_expires_at` a signed v1 iOS registration gets its relay-expiry lapse notice. */
export const relayLapseNoticeMillis = 24 * 60 * 60 * 1000

/** How often the gate looks for subscriptions that are due one. */
export const lapseNoticeEvery = Duration.hours(1)

/** Wire-compatible alert copy for signed v1 iOS lapse notices. */
export const signedV1LapseTitle = "Notifications will stop soon"
export const signedV1LapseBody = "Open scro to keep getting approval requests on this iPhone."
export const signedV1EnforcedInactivityLapseBody =
  "Sign in again on this iPhone to keep getting approval requests."

const Due = Schema.Struct({ ...DeviceColumns.fields, seen_at: Schema.Number })

/** Sends each subscription due a lapse notice its one notice since its last visit. */
export const lapseNotices = Effect.gen(function* () {
  const sql = yield* SqlClient.SqlClient
  const notifier = yield* Notifier
  const { origin } = yield* WebConfig
  const now = yield* Clock.currentTimeMillis
  const due = yield* SqlSchema.findAll({
    Request: Schema.Void,
    Result: Due,
    execute: () =>
      sql`SELECT endpoint, p256dh, auth, device_key, relay_token, relay_expires_at, seen_at FROM push_subscriptions
          WHERE seen_at <= ${now - pushSubscriptionIdleMillis + lapseNoticeMillis} AND seen_at > ${now - pushSubscriptionIdleMillis}
            AND passkey_gone_at IS NULL AND notice_version = 0
            AND (lapse_noticed_at IS NULL OR lapse_noticed_at < seen_at)`,
  })().pipe(Effect.orDie)
  for (const row of due) {
    const marked = yield* sql`UPDATE push_subscriptions SET lapse_noticed_at = ${now}
        WHERE endpoint IS ${row.endpoint} AND device_key IS ${row.device_key} AND relay_token IS ${row.relay_token}
          AND seen_at = ${row.seen_at} AND passkey_gone_at IS NULL AND notice_version = 0
          AND (lapse_noticed_at IS NULL OR lapse_noticed_at < seen_at)
        RETURNING 1`.pipe(Effect.orDie)
    if (marked.length === 0) continue
    for (const device of deviceOf(row)) {
      yield* notifier.notifyDevice(device, {
        title: "scro notifications on this device end soon",
        body: `They end ${utc(row.seen_at + pushSubscriptionIdleMillis)}. Open scro on this device before then to keep them.`,
        url: `${origin}/passkeys`,
      })
    }
  }

  // Signed iOS notices v1: strictly over signed P-384 HPKE v1 alert path, never v0 notifyDevice.
  if (notifier.sendSignedAlert === undefined) return
  const storeOpt = yield* Effect.serviceOption(SignedNoticeStore)
  const fenceOpt = yield* Effect.serviceOption(NoticeFence)
  if (Option.isNone(storeOpt) || Option.isNone(fenceOpt)) return
  const store = storeOpt.value
  const fenceState = yield* fenceOpt.value.current
  if (fenceState._tag !== "Ready") return
  const activeOpt = yield* store.loadActiveKey
  if (
    Option.isNone(activeOpt) ||
    activeOpt.value.namespace !== fenceState.namespace ||
    activeOpt.value.launchGeneration !== fenceState.launchGeneration
  ) {
    return
  }
  const dueV1 = yield* store.listV1LapseRecipients(
    activeOpt.value.namespace,
    now,
    lapseNoticeMillis,
    relayLapseNoticeMillis,
  )
  for (const recipient of dueV1) {
    const body =
      recipient.enforcementGeneration >= 1 &&
      (recipient.lapseReason === "inactivity" || recipient.lapseReason === "both")
        ? signedV1EnforcedInactivityLapseBody
        : signedV1LapseBody
    const outcome = yield* notifier.sendSignedAlert(recipient, {
      title: signedV1LapseTitle,
      body,
      url: `${origin}/passkeys`,
      waits: [],
    })
    if (outcome === "sent") {
      yield* store.markV1LapseNoticed({
        registrationId: recipient.registrationId,
        sessionHash: recipient.sessionHash,
        seenAt: recipient.seenAt,
        relayExpiresAtS: recipient.relayExpiresAtS,
        reason: recipient.lapseReason,
        nowMs: now,
      })
    }
  }
})

/** Production only: `runtime.ts` starts it. */
export const lapseNoticePoller = Layer.effectDiscard(
  Effect.forkScoped(lapseNotices.pipe(Effect.repeat(Schedule.spaced(lapseNoticeEvery)))),
)
