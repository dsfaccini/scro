/**
 * Lapse notices (C272). A push subscription or an APNs device ends
 * `pushSubscriptionIdleMillis` after its device's last signed-in visit, and a
 * laptop kept only for alerts would go quiet with no word.
 * `lapseNoticeMillis` before that, the device gets one notice that says
 * when, and a visit puts the end out again. A device whose passkey left the
 * list gets none: it is ending anyway.
 */
import { Clock, Duration, Effect, Layer, Schedule, Schema } from "effect"
import { SqlClient, SqlSchema } from "effect/sql"
import { WebConfig } from "../config"
import { utc } from "./lock-alerts"
import { Notifier } from "./notifier"
import { DeviceColumns, deviceOf, pushSubscriptionIdleMillis } from "./push-subscriptions"

/** How long before its end a subscription gets its lapse notice. */
export const lapseNoticeMillis = 7 * 24 * 60 * 60 * 1000

/** How often the gate looks for subscriptions that are due one. */
export const lapseNoticeEvery = Duration.hours(1)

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
})

/** Production only: `runtime.ts` starts it. */
export const lapseNoticePoller = Layer.effectDiscard(
  Effect.forkScoped(lapseNotices.pipe(Effect.repeat(Schedule.spaced(lapseNoticeEvery)))),
)
