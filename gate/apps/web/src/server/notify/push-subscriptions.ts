import { createPublicKey } from "node:crypto"
import { Clock, Context, Effect, Layer, Option, Schema } from "effect"
import { SqlClient, SqlSchema } from "effect/sql"
import { NoticeKind } from "../../lib/approval-api"
import { randomBase64Url, sha256Base64Url } from "../crypto"
import { apnsDestinationSha256, webPushDestinationSha256 } from "../device-proof"
import type { Session } from "../sessions"

export { apnsDestinationSha256, webPushDestinationSha256 }

/** Whether `key` is the canonical base64url of an uncompressed P-256 point on the curve. */
const isP256Point = (key: string): boolean => {
  if (!/^[A-Za-z0-9_-]{87}$/.test(key)) return false
  const point = Buffer.from(key, "base64url")
  if (point[0] !== 4 || point.toString("base64url") !== key) return false
  try {
    const [x, y] = [point.subarray(1, 33).toString("base64url"), point.subarray(33).toString("base64url")]
    createPublicKey({ key: { kty: "EC", crv: "P-256", x, y }, format: "jwk" })
    return true
  } catch {
    return false
  }
}

/** A browser's `PushSubscription.toJSON()`, the part Web Push needs. */
export const PushSubscriptionJson = Schema.Struct({
  endpoint: Schema.String.check(
    Schema.makeFilter((endpoint: string) =>
      URL.parse(endpoint)?.protocol === "https:" ? undefined : "expected an https push endpoint",
    ),
    Schema.isMaxLength(2048),
  ),
  keys: Schema.Struct({
    p256dh: Schema.String.check(
      Schema.makeFilter((key: string) =>
        isP256Point(key) ? undefined : "expected the base64url of an uncompressed P-256 public key",
      ),
    ),
    auth: Schema.String.check(Schema.isPattern(/^[A-Za-z0-9_-]{16,32}$/)),
  }),
})
export type PushSubscriptionJson = typeof PushSubscriptionJson.Type

/** The scro app's device key: base64url of the 65-byte uncompressed P-256 point it receives sealed notices to. */
export const DeviceKey = Schema.String.check(
  Schema.makeFilter((key: string) => (isP256Point(key) ? undefined : "expected the base64url of an uncompressed P-256 public key")),
)

/**
 * The relay token the push relay gave the app, opaque to the gate:
 * base64url, at least 100 characters, below the shortest token
 * `push-relay.md` §1 can make, and at most 1,024, which keeps a `/v1/send`
 * body with the longest sealed notice under the relay's 8 KiB.
 */
const RelayToken = Schema.String.check(Schema.isPattern(/^[A-Za-z0-9_-]{100,1024}$/))

/** `POST /api/push/apns`: the scro app registers its APNs device (`push-relay.md` §6). */
export const ApnsRegistration = Schema.Struct({
  relay_token: RelayToken,
  /** When the relay token expires, Unix seconds. */
  relay_expires_at: Schema.Int.check(Schema.isGreaterThanOrEqualTo(1)),
  device_key: DeviceKey,
})
export type ApnsRegistration = typeof ApnsRegistration.Type

/** `POST /api/push/apns/unregister`. */
export const ApnsUnregistration = Schema.Struct({ device_key: DeviceKey })

/** `POST /api/push/apns/muted`: the notice kinds this APNs device, under this session, does not want. */
export const ApnsMuteRequest = Schema.Struct({ device_key: DeviceKey, muted: Schema.Array(NoticeKind) })

/** An APNs device as the notifier sends to it through the push relay. */
export interface ApnsDevice {
  readonly deviceKey: string
  readonly relayToken: string
  /** Unix seconds. */
  readonly relayExpiresAt: number
}

/** A device a notice goes to: a browser's Web Push subscription, or the scro app's APNs device. */
export type NotificationDevice =
  | { readonly _tag: "WebPush"; readonly subscription: PushSubscriptionJson }
  | { readonly _tag: "Apns"; readonly device: ApnsDevice }

/**
 * Shared canonical `destination_sha256` helper across staging, activation,
 * `Class2PublishAllow`, `OrdinaryDispatchAllow`, and provider handoff (`§5.2`).
 * Never logs raw endpoint, keys, or relay token.
 */
export const destinationSha256Of = (device: NotificationDevice): string =>
  device._tag === "WebPush"
    ? webPushDestinationSha256({
        auth: device.subscription.keys.auth,
        endpoint: device.subscription.endpoint,
        p256dh: device.subscription.keys.p256dh,
      })
    : apnsDestinationSha256({
        deviceKey: device.device.deviceKey,
        relayToken: device.device.relayToken,
      })

/** What names one device's row: its Web Push endpoint or its device key. */
export type DeviceRef = { readonly endpoint: string } | { readonly deviceKey: string }

/**
 * A device its push service or the push relay reported gone: its Web Push
 * endpoint (optionally guarded by `(sessionHash, subscriptionRevision, destinationSha256)`
 * per `V8-N1` so a stale 410 Gone never deletes a newer same-endpoint key-rotated row),
 * or its device key with the relay token the relay refused.
 */
export type GoneDevice =
  | {
      readonly endpoint: string
      readonly sessionHash?: string
      readonly subscriptionRevision?: number
      readonly destinationSha256?: string
    }
  | {
      readonly deviceKey: string
      readonly relayToken: string
      readonly sessionHash?: string
      readonly subscriptionRevision?: number
      readonly destinationSha256?: string
    }

export const DeviceColumns = Schema.Struct({
  endpoint: Schema.NullOr(Schema.String),
  p256dh: Schema.NullOr(Schema.String),
  auth: Schema.NullOr(Schema.String),
  device_key: Schema.NullOr(Schema.String),
  relay_token: Schema.NullOr(Schema.String),
  relay_expires_at: Schema.NullOr(Schema.Number),
})

/** The device a row holds, as constrained by `0041_apns_devices.ts` / `0042_known_devices.ts`. */
export const deviceOf = (r: typeof DeviceColumns.Type): ReadonlyArray<NotificationDevice> =>
  r.endpoint !== null && r.p256dh !== null && r.auth !== null
    ? [{ _tag: "WebPush", subscription: { endpoint: r.endpoint, keys: { p256dh: r.p256dh, auth: r.auth } } }]
    : r.device_key !== null && r.relay_token !== null && r.relay_expires_at !== null
      ? [{ _tag: "Apns", device: { deviceKey: r.device_key, relayToken: r.relay_token, relayExpiresAt: r.relay_expires_at } }]
      : []

const Row = Schema.Struct({ ...DeviceColumns.fields, muted: Schema.String, passkey_gone_at: Schema.NullOr(Schema.Number) })

const OrdinaryEligibleRow = Schema.Struct({
  ...DeviceColumns.fields,
  subscription_id: Schema.String,
  subscription_revision: Schema.Number,
  destination_sha256: Schema.String,
  device_id: Schema.String,
  passkey_id: Schema.String,
  session_binding_id: Schema.String,
  session_hash: Schema.String,
  device_revocation_version: Schema.Number,
  global_signout_epoch: Schema.Number,
  muted: Schema.String,
  passkey_gone_at: Schema.NullOr(Schema.Number),
})

const decodeMuted = Schema.decodeUnknownOption(Schema.fromJsonString(Schema.Array(NoticeKind)))
/** The kinds a row mutes; none when the column does not decode, so a device misses nothing. */
const mutedOf = (text: string): ReadonlyArray<NoticeKind> => Option.getOrElse(decodeMuted(text), () => [])

/** A subscription ends this long after the device's last signed-in visit. Each visit renews it. */
export const pushSubscriptionIdleMillis = 30 * 24 * 60 * 60 * 1000

/**
 * A subscription whose passkey left the proxy process's list gets lock alerts
 * this long, then ends: whoever removed the passkey cannot hide a lock from
 * its devices at once (docs/design/recovery.md §6.5, C272).
 */
export const passkeyGoneAlertsMillis = 24 * 60 * 60 * 1000

/** The most of a browser's User-Agent scro keeps to name the device. */
const userAgentLength = 512

/**
 * A device as the passkeys page lists it (spar-10 §3): an id that is neither
 * the endpoint nor the device key, which the page has no use for, and what
 * tells the devices apart.
 */
export interface PushDevice {
  /** SHA-256 of the endpoint, or of an APNs device's device key, base64url. */
  readonly id: string
  readonly kind: NotificationDevice["_tag"]
  /** The browser's or the app's User-Agent when it registered or renewed; `null` from before scro kept it. */
  readonly userAgent: string | null
  readonly createdAt: number
  /** The last signed-in visit of the session that registered or renewed it. */
  readonly seenAt: number
  /** The credential id of the passkey whose session registered it. */
  readonly passkeyId: string
  /** That session is still signed in. */
  readonly sessionLive: boolean
  /** That session is the one asking. */
  readonly thisSession: boolean
  /** When its passkey left the list: it gets lock alerts only, until `passkeyGoneAlertsMillis` after. */
  readonly passkeyGoneAt: number | null
  /** Signed v1 binding, populated ONLY for the owning session of an active signed row. */
  readonly noticeRegistration?: {
    readonly namespace: string
    readonly pairing_id: string
    readonly recipient_fingerprint: string
  }
}

/**
 * Typed boundary-3 ordinary-delivery recipient snapshot consumed by `notifier.ts`
 * (`wire-contract.md` §5.2, §8 Row 3 -> Row 4b; matches `BoundOrdinaryRecipient`).
 */
export interface OrdinaryEligibleRecipient {
  readonly subscriptionId: string
  readonly subscriptionRevision: string
  readonly destinationSha256: string
  readonly deviceId: string
  readonly passkeyId: string
  readonly sessionBindingId: string
  readonly sessionHash: string
  readonly deviceRevocationVersion: string
  readonly globalSignoutEpoch: string
  readonly device: NotificationDevice
}

/**
 * Retained security-notice recipient snapshot captured atomically from one `push_subscriptions`
 * row at dispatch selection so versioned Web Push `410 Gone` cleanup always carries the exact
 * `(destinationSha256, sessionHash, subscriptionRevision)` tuple (`V8-N1`).
 */
export interface SecurityNoticeRecipient {
  readonly device: NotificationDevice
  readonly destinationSha256: string
  readonly sessionHash: string
  readonly subscriptionRevision: string
}

export interface StagedPushPlan {
  readonly subscriptionId: string
  readonly subscriptionRevision: number
  readonly destinationSha256: string
  readonly muted: ReadonlyArray<NoticeKind>
  /** Non-null when an active matching live row already holds this exact `(session, destination)` (lost-reply retry). */
  readonly matchingActiveRevision?: number
  /** Non-null when a matching unpublished staged row already exists (interrupted transient-503 retry). */
  readonly existingStagedRowId?: string
}

/** What `stop` did. Only the session that registered a device stops it (C272). */
export type StopResult =
  | { readonly _tag: "Stopped"; readonly kind: NotificationDevice["_tag"]; readonly userAgent: string | null }
  | { readonly _tag: "NotFound" }
  | { readonly _tag: "NotOwn" }
  | { readonly _tag: "SignedV1" }

const ListedRow = Schema.Struct({
  endpoint: Schema.NullOr(Schema.String),
  device_key: Schema.NullOr(Schema.String),
  user_agent: Schema.NullOr(Schema.String),
  created_at: Schema.Number,
  seen_at: Schema.Number,
  session_hash: Schema.String,
  passkey_id: Schema.String,
  session_live: Schema.Number,
  passkey_gone_at: Schema.NullOr(Schema.Number),
})

/** The row's id on the passkeys page. */
const deviceId = (r: { readonly endpoint: string | null; readonly device_key: string | null }) =>
  sha256Base64Url(r.endpoint ?? r.device_key ?? "")

const kindOf = (r: { readonly endpoint: string | null }): NotificationDevice["_tag"] => (r.endpoint === null ? "Apns" : "WebPush")

export class PushSubscriptions extends Context.Service<
  PushSubscriptions,
  {
    /** Staged-mode (gen 0) Web Push add/renew. */
    add(
      subscription: PushSubscriptionJson,
      session: Pick<Session, "tokenHash" | "passkeyId">,
      userAgent: string | null,
    ): Effect.Effect<boolean>
    /** Staged-mode (gen 0) APNs add/renew. */
    addApns(
      registration: ApnsRegistration,
      session: Pick<Session, "tokenHash" | "passkeyId">,
      userAgent: string | null,
    ): Effect.Effect<Option.Option<ReadonlyArray<NoticeKind>>>
    /** Computes next `(subscriptionId, subscriptionRevision, destinationSha256)` for Web Push Class 2 staging, enforcing exact-owner rules (`None` -> 409). */
    planWebPushStage(
      subscription: PushSubscriptionJson,
      session: Pick<Session, "tokenHash" | "passkeyId">,
    ): Effect.Effect<Option.Option<StagedPushPlan>>
    /** Inserts a `status = 'staged', ordinary_eligible = 0` Web Push row without overwriting any existing active row (`V8-N1`). */
    stageWebPush(input: {
      readonly stagedRowId: string
      readonly plan: StagedPushPlan
      readonly subscription: PushSubscriptionJson
      readonly session: Session
      readonly userAgent: string | null
    }): Effect.Effect<void>
    /** Computes next `(subscriptionId, subscriptionRevision, destinationSha256)` for APNs Class 2 staging, enforcing exact-owner rules (`None` -> 409). */
    planApnsStage(
      registration: ApnsRegistration,
      session: Pick<Session, "tokenHash" | "passkeyId">,
    ): Effect.Effect<Option.Option<StagedPushPlan>>
    /** Inserts a `status = 'staged', ordinary_eligible = 0` APNs row without overwriting any existing active row. */
    stageApns(input: {
      readonly stagedRowId: string
      readonly plan: StagedPushPlan
      readonly registration: ApnsRegistration
      readonly session: Session
      readonly userAgent: string | null
    }): Effect.Effect<void>
    /**
     * Class 2 Tx #3a atomic activation: verifies no newer live revision already exists for the
     * same endpoint/device_key, removes only a strictly older live row (`subscription_revision < revision`),
     * and flips `stagedRowId` at `subscriptionRevision` to `status = 'active', ordinary_eligible = 1`
     * with a guaranteed non-null `subscription_id`. Returns `true` iff `changes === 1`.
     */
    activateStaged(stagedRowId: string, subscriptionRevision: number, subscriptionId?: string): Effect.Effect<boolean>
    /** Class 2 Tx #3b: deletes ONLY the staged row (`status = 'staged'`), leaving any prior live row untouched. */
    deleteStaged(stagedRowId: string): Effect.Effect<void>
    /**
     * Forgets a device its push service or the push relay reports gone.
     * Guards Web Push removal on `(sessionHash, subscriptionRevision, destinationSha256)` when supplied (`V8-N1`).
     */
    remove(device: GoneDevice): Effect.Effect<void>
    /** Forgets a device this session holds. */
    removeOwn(device: DeviceRef, sessionHash: string): Effect.Effect<void>
    /** The live non-staged devices that have not ended (used by security notices independent of `ordinary_eligible`). Deletes expired ones. */
    readonly list: Effect.Effect<ReadonlyArray<NotificationDevice>>
    /**
     * Boundary-3 seam for `security-events.ts` (`§6.1`, `V8-N1`): reads every retained non-staged
     * security-notice recipient atomically with its `(destinationSha256, sessionHash, subscriptionRevision)`
     * tuple from the same `push_subscriptions` row so `410 Gone` cleanup never deletes a newer renewal.
     */
    readonly listSecurityNoticeRecipients: Effect.Effect<ReadonlyArray<SecurityNoticeRecipient>>
    /** Same as `listSecurityNoticeRecipients`, pruning and reading at an explicit `nowMs`. */
    listSecurityNoticeRecipientsAt(nowMs: number): Effect.Effect<ReadonlyArray<SecurityNoticeRecipient>>
    /** Staged-mode ordinary list filtered by mutes and `passkey_gone_at`. */
    listFor(kind: NoticeKind): Effect.Effect<ReadonlyArray<NotificationDevice>>
    /**
     * Boundary-3 seam for `notifier.ts` (`§5.2`): fresh local SQLite join across
     * `push_subscriptions` + `sessions` + `revoked_devices` returning ONLY
     * `ordinary_eligible = 1`, `status = 'active'`, `sessions.published = 1`, non-revoked,
     * non-legacy recipients for `kind`.
     */
    listOrdinaryEligibleFor(kind: NoticeKind, nowMs?: number): Effect.Effect<ReadonlyArray<OrdinaryEligibleRecipient>>
    /**
     * Boundary-3 seam for `notifier.ts` (`§5.2`, matching `OrdinaryNotifyLocalSeam`):
     * looks up one specific notification device (for `notifyDevice` / C272 lapse notices)
     * under the same bound ordinary-eligibility join.
     */
    findOrdinaryEligibleByDevice(
      device: NotificationDevice,
      nowMs?: number,
    ): Effect.Effect<Option.Option<OrdinaryEligibleRecipient>>
    /**
     * Boundary-3 seam for `notifier.ts` (`§5.2`, `V8-N1`): guarded retained Web Push `410 Gone` cleanup
     * REQUIRING the exact captured `(subscription, destinationSha256, sessionHash, subscriptionRevision)`
     * tuple — zero partial fallback deletion.
     */
    removeGoneSecurityWebPush(target: {
      readonly subscription: PushSubscriptionJson
      readonly destinationSha256: string
      readonly sessionHash?: string | undefined
      readonly subscriptionRevision?: string | number | undefined
    }): Effect.Effect<void>
    /**
     * Boundary-3 seam for `notifier.ts` (`§5.2`, `V8-N1`): guarded retained APNs `unregistered` cleanup
     * REQUIRING the exact captured `(deviceKey, relayToken, destinationSha256, sessionHash, subscriptionRevision)`
     * tuple — zero partial fallback deletion.
     */
    removeGoneSecurityApns(target: {
      readonly deviceKey: string
      readonly relayToken: string
      readonly destinationSha256: string
      readonly sessionHash?: string | undefined
      readonly subscriptionRevision?: string | number | undefined
    }): Effect.Effect<void>
    /**
     * Boundary-3 seam for `notifier.ts` (`§5.2`): final pre-transmit local SQLite reread
     * immediately before opening the single outbound provider HTTP POST socket.
     */
    verifyOrdinaryRecipientLive(input: {
      readonly subscriptionId: string
      readonly subscriptionRevision: number
      readonly destinationSha256: string
      readonly sessionHash: string
      readonly kind?: NoticeKind
    }): Effect.Effect<boolean>
    /**
     * Boundary-3 seam for `notifier.ts` (`§5.2`, matching `OrdinaryNotifyLocalSeam`):
     * final pre-transmit local SQLite reread immediately before opening the
     * single outbound provider HTTP POST socket.
     */
    recheckOrdinaryBeforeTransmit(
      recipient: {
        readonly subscriptionId: string
        readonly subscriptionRevision: string | number
        readonly destinationSha256: string
        readonly sessionHash: string
        readonly kind?: NoticeKind
      },
      nowMs?: number,
      kind?: NoticeKind,
    ): Effect.Effect<"ok" | "subscription_revision_stale" | "subscription_destination_mismatch">
    /**
     * Boundary-3 seam for `notifier.ts` (`§5.2`): guarded stale deactivation leaving any
     * newer `subscription_revision` or replacement session completely untouched.
     */
    deactivateStaleOrdinary(input: {
      readonly subscriptionId: string
      readonly sessionHash: string
      readonly subscriptionRevision: number | string
    }): Effect.Effect<void>
    /** The kinds this session's device mutes; none when it holds no such device. */
    muted(device: DeviceRef, sessionHash: string): Effect.Effect<Option.Option<ReadonlyArray<NoticeKind>>>
    /** Sets the kinds this session's device mutes; false when it holds none. */
    setMuted(device: DeviceRef, sessionHash: string, muted: ReadonlyArray<NoticeKind>): Effect.Effect<boolean>
    /** Every device that has not ended, oldest first, as the passkeys page lists it; `sessionHash` asks. */
    devices(sessionHash: string): Effect.Effect<ReadonlyArray<PushDevice>>
    /** Ends the device with this id when `sessionHash` registered it. */
    stop(id: string, sessionHash: string): Effect.Effect<StopResult>
  }
>()("@scro/web/server/notify/push-subscriptions/PushSubscriptions") {
  static readonly layer = Layer.effect(
    PushSubscriptions,
    Effect.gen(function* () {
      const sql = yield* SqlClient.SqlClient
      const where = (device: DeviceRef) =>
        "endpoint" in device ? sql`endpoint = ${device.endpoint}` : sql`device_key = ${device.deviceKey}`
      const live = SqlSchema.findAll({
        Request: Schema.Number,
        Result: Row,
        execute: (now) =>
          sql`DELETE FROM push_subscriptions
              WHERE status != 'staged'
                AND notice_version = 0
                AND (seen_at <= ${now - pushSubscriptionIdleMillis} OR passkey_gone_at <= ${now - passkeyGoneAlertsMillis})`.pipe(
            Effect.andThen(
              sql`SELECT endpoint, p256dh, auth, device_key, relay_token, relay_expires_at, muted, passkey_gone_at
                  FROM push_subscriptions
                  WHERE status != 'staged' AND notice_version = 0
                  ORDER BY created_at`,
            ),
          ),
      })
      const ordinaryEligible = SqlSchema.findAll({
        Request: Schema.Number,
        Result: OrdinaryEligibleRow,
        execute: (now) =>
          sql`SELECT p.endpoint, p.p256dh, p.auth, p.device_key, p.relay_token, p.relay_expires_at,
                     p.subscription_id, p.subscription_revision, p.destination_sha256,
                     p.device_id, p.passkey_id, p.session_binding_id, p.session_hash,
                     p.device_revocation_version, p.global_signout_epoch, p.muted, p.passkey_gone_at
              FROM push_subscriptions p
              JOIN sessions s ON s.token_hash = p.session_hash
              JOIN gate_meta m ON m.id = 1
              WHERE m.enforcement_mode = 'enforced'
                AND m.enforcement_generation >= 1
                AND p.enforcement_generation = m.enforcement_generation
                AND s.enforcement_generation = m.enforcement_generation
                AND p.global_signout_epoch = m.global_signout_epoch
                AND s.global_signout_epoch = m.global_signout_epoch
                AND p.status = 'active'
                AND p.notice_version = 0
                AND p.ordinary_eligible = 1
                AND p.subscription_id IS NOT NULL
                AND p.device_id IS NOT NULL
                AND p.session_binding_id IS NOT NULL
                AND p.destination_sha256 IS NOT NULL
                AND s.published = 1
                AND s.expires_at > ${now}
                AND p.seen_at > ${now - pushSubscriptionIdleMillis}
                AND (p.relay_expires_at IS NULL OR p.relay_expires_at * 1000 > ${now})
                AND (p.passkey_gone_at IS NULL OR p.passkey_gone_at > ${now - passkeyGoneAlertsMillis})
                AND p.device_id NOT IN (SELECT device_id FROM revoked_devices)
              ORDER BY p.created_at`,
      })
      const owners = SqlSchema.findAll({
        Request: Schema.Void,
        Result: Schema.Struct({
          endpoint: Schema.NullOr(Schema.String),
          device_key: Schema.NullOr(Schema.String),
          registration_id: Schema.NullOr(Schema.String),
          notice_version: Schema.Number,
          user_agent: Schema.NullOr(Schema.String),
          session_hash: Schema.String,
        }),
        execute: () =>
          sql`SELECT endpoint, device_key, registration_id, notice_version, user_agent, session_hash
              FROM push_subscriptions WHERE status != 'staged'`,
      })
      const liveSecurityRows = (now: number) =>
        Effect.gen(function* () {
          yield* sql`DELETE FROM push_subscriptions
            WHERE status != 'staged'
              AND notice_version = 0
              AND (seen_at <= ${now - pushSubscriptionIdleMillis}
               OR (passkey_gone_at IS NOT NULL AND passkey_gone_at <= ${now - passkeyGoneAlertsMillis})
               OR (relay_expires_at IS NOT NULL AND relay_expires_at * 1000 <= ${now}))`
          return yield* SqlSchema.findAll({
            Request: Schema.Void,
            Result: Schema.Struct({
              ...DeviceColumns.fields,
              session_hash: Schema.String,
              subscription_revision: Schema.Number,
              destination_sha256: Schema.NullOr(Schema.String),
            }),
            execute: () =>
              sql`SELECT endpoint, p256dh, auth, device_key, relay_token, relay_expires_at,
                         session_hash, subscription_revision, destination_sha256
                  FROM push_subscriptions
                  WHERE status != 'staged'
                    AND notice_version = 0
                  ORDER BY created_at`,
          })()
        })
      const existingStagedWebPush = SqlSchema.findOneOption({
        Request: Schema.Struct({ endpoint: Schema.String, sessionHash: Schema.String, destinationSha256: Schema.String }),
        Result: Schema.Struct({
          staged_row_id: Schema.NullOr(Schema.String),
          subscription_id: Schema.NullOr(Schema.String),
          subscription_revision: Schema.Number,
          muted: Schema.String,
        }),
        execute: ({ endpoint, sessionHash, destinationSha256 }) =>
          sql`SELECT staged_row_id, subscription_id, subscription_revision, muted
              FROM push_subscriptions
              WHERE endpoint = ${endpoint}
                AND session_hash = ${sessionHash}
                AND destination_sha256 = ${destinationSha256}
                AND status = 'staged'
              ORDER BY created_at DESC
              LIMIT 1`,
      })
      const existingStagedApns = SqlSchema.findOneOption({
        Request: Schema.Struct({ deviceKey: Schema.String, sessionHash: Schema.String, destinationSha256: Schema.String }),
        Result: Schema.Struct({
          staged_row_id: Schema.NullOr(Schema.String),
          subscription_id: Schema.NullOr(Schema.String),
          subscription_revision: Schema.Number,
          muted: Schema.String,
        }),
        execute: ({ deviceKey, sessionHash, destinationSha256 }) =>
          sql`SELECT staged_row_id, subscription_id, subscription_revision, muted
              FROM push_subscriptions
              WHERE device_key = ${deviceKey}
                AND session_hash = ${sessionHash}
                AND destination_sha256 = ${destinationSha256}
                AND status = 'staged'
              ORDER BY created_at DESC
              LIMIT 1`,
      })
      const existingWebPush = SqlSchema.findOneOption({
        Request: Schema.String,
        Result: Schema.Struct({
          subscription_id: Schema.NullOr(Schema.String),
          subscription_revision: Schema.Number,
          session_hash: Schema.String,
          p256dh: Schema.NullOr(Schema.String),
          auth: Schema.NullOr(Schema.String),
          destination_sha256: Schema.NullOr(Schema.String),
          ordinary_eligible: Schema.Number,
          status: Schema.String,
          muted: Schema.String,
        }),
        execute: (endpoint) =>
          sql`SELECT subscription_id, subscription_revision, session_hash, p256dh, auth, destination_sha256, ordinary_eligible, status, muted
              FROM push_subscriptions
              WHERE endpoint = ${endpoint} AND status != 'staged'`,
      })
      const existingApns = SqlSchema.findOneOption({
        Request: Schema.String,
        Result: Schema.Struct({
          subscription_id: Schema.NullOr(Schema.String),
          subscription_revision: Schema.Number,
          session_hash: Schema.String,
          passkey_id: Schema.String,
          destination_sha256: Schema.NullOr(Schema.String),
          ordinary_eligible: Schema.Number,
          status: Schema.String,
          muted: Schema.String,
        }),
        execute: (deviceKey) =>
          sql`SELECT subscription_id, subscription_revision, session_hash, passkey_id, destination_sha256, ordinary_eligible, status, muted
              FROM push_subscriptions
              WHERE device_key = ${deviceKey} AND status != 'staged'`,
      })
      const stagedLookup = SqlSchema.findOneOption({
        Request: Schema.Struct({ stagedRowId: Schema.String, revision: Schema.Number }),
        Result: Schema.Struct({
          endpoint: Schema.NullOr(Schema.String),
          device_key: Schema.NullOr(Schema.String),
          subscription_id: Schema.NullOr(Schema.String),
        }),
        execute: ({ stagedRowId, revision }) =>
          sql`SELECT endpoint, device_key, subscription_id
              FROM push_subscriptions
              WHERE staged_row_id = ${stagedRowId}
                AND subscription_revision = ${revision}
                AND status = 'staged'
                AND ordinary_eligible = 0`,
      })
      const devicesFor = (kind: NoticeKind | null) =>
        Clock.currentTimeMillis.pipe(
          Effect.flatMap((now) => live(now)),
          Effect.map((rows) =>
            rows
              .filter((r) => kind === null || (!mutedOf(r.muted).includes(kind) && (r.passkey_gone_at === null || kind === "lock")))
              .flatMap(deviceOf),
          ),
          Effect.orDie,
        )
      const ownMuted = (device: DeviceRef, sessionHash: string) =>
        SqlSchema.findAll({
          Request: Schema.Void,
          Result: Schema.Struct({ muted: Schema.String }),
          execute: () =>
            sql`SELECT muted FROM push_subscriptions WHERE ${where(device)} AND session_hash = ${sessionHash} AND status != 'staged'`,
        })()
      const userAgentOf = (userAgent: string | null) => (userAgent === null ? null : userAgent.slice(0, userAgentLength))

      return PushSubscriptions.of({
        add: (subscription, session, userAgent) =>
          Effect.gen(function* () {
            const now = yield* Clock.currentTimeMillis
            const existing = yield* existingWebPush(subscription.endpoint)
            if (Option.isSome(existing)) {
              const sameOwner = existing.value.session_hash === session.tokenHash
              const sameKeys =
                existing.value.p256dh === subscription.keys.p256dh && existing.value.auth === subscription.keys.auth
              if (!sameOwner && !sameKeys) return false
              const updated = yield* sql`
                UPDATE push_subscriptions
                SET p256dh = ${subscription.keys.p256dh}, auth = ${subscription.keys.auth},
                    session_hash = ${session.tokenHash}, passkey_id = ${session.passkeyId},
                    seen_at = ${now}, user_agent = ${userAgentOf(userAgent)}, passkey_gone_at = NULL,
                    status = 'active'
                WHERE endpoint = ${subscription.endpoint} AND status != 'staged'
                RETURNING endpoint
              `
              return updated.length > 0
            }
            const row = {
              endpoint: subscription.endpoint,
              p256dh: subscription.keys.p256dh,
              auth: subscription.keys.auth,
              session_hash: session.tokenHash,
              passkey_id: session.passkeyId,
              created_at: now,
              seen_at: now,
              user_agent: userAgentOf(userAgent),
              status: "active",
            }
            const stored = yield* sql`INSERT INTO push_subscriptions ${sql.insert(row)} RETURNING endpoint`
            return stored.length > 0
          }).pipe(Effect.orDie),

        addApns: (registration, session, userAgent) =>
          Effect.gen(function* () {
            const now = yield* Clock.currentTimeMillis
            const liveSess = yield* sql`
              SELECT 1 FROM sessions
              WHERE token_hash = ${session.tokenHash}
                AND passkey_id = ${session.passkeyId}
                AND (published = 1 OR enforcement_generation = 0)
                AND expires_at > ${now}
              LIMIT 1
            `
            if (liveSess.length !== 1) return Option.none<ReadonlyArray<NoticeKind>>()
            const existing = yield* existingApns(registration.device_key)
            // Cross-session migrated/v1-retired legacy-key reservation check (inside tx).
            const reserved = yield* sql`
              SELECT 1 FROM notice_legacy_key_reservations
              WHERE legacy_device_key_digest = ${sha256Base64Url(registration.device_key)}
              LIMIT 1
            `
            if (reserved.length > 0) return Option.none<ReadonlyArray<NoticeKind>>()
            if (Option.isSome(existing)) {
              if (existing.value.session_hash !== session.tokenHash || existing.value.passkey_id !== session.passkeyId) {
                return Option.none<ReadonlyArray<NoticeKind>>()
              }
              const updated = yield* sql`
                UPDATE push_subscriptions
                SET relay_token = ${registration.relay_token}, relay_expires_at = ${registration.relay_expires_at},
                    seen_at = ${now}, user_agent = ${userAgentOf(userAgent)}, status = 'active'
                WHERE device_key = ${registration.device_key} AND status != 'staged' AND notice_version = 0
                RETURNING device_key
              `
              if (updated.length !== 1) return Option.none<ReadonlyArray<NoticeKind>>()
              return Option.some(mutedOf(existing.value.muted))
            }
            yield* sql`
              INSERT INTO push_subscriptions
                (device_key, relay_token, relay_expires_at, session_hash, passkey_id, created_at, seen_at, user_agent, status)
              VALUES
                (${registration.device_key}, ${registration.relay_token}, ${registration.relay_expires_at},
                 ${session.tokenHash}, ${session.passkeyId}, ${now}, ${now}, ${userAgentOf(userAgent)}, 'active')
            `
            return Option.some<ReadonlyArray<NoticeKind>>([])
          }).pipe(sql.withTransaction, Effect.orDie),

        planWebPushStage: (subscription, session) =>
          Effect.gen(function* () {
            const destinationSha256 = webPushDestinationSha256({
              auth: subscription.keys.auth,
              endpoint: subscription.endpoint,
              p256dh: subscription.keys.p256dh,
            })
            const existing = yield* existingWebPush(subscription.endpoint)
            if (Option.isSome(existing)) {
              const sameOwner = existing.value.session_hash === session.tokenHash
              const sameKeys =
                existing.value.p256dh === subscription.keys.p256dh && existing.value.auth === subscription.keys.auth
              if (!sameOwner && !sameKeys) return Option.none<StagedPushPlan>()
            }
            const staged = yield* existingStagedWebPush({
              endpoint: subscription.endpoint,
              sessionHash: session.tokenHash,
              destinationSha256,
            })
            if (Option.isSome(staged) && staged.value.staged_row_id !== null) {
              const subId =
                staged.value.subscription_id ??
                (Option.isSome(existing) && existing.value.subscription_id !== null
                  ? existing.value.subscription_id
                  : yield* randomBase64Url(16))
              return Option.some<StagedPushPlan>({
                subscriptionId: subId,
                subscriptionRevision: staged.value.subscription_revision,
                destinationSha256,
                muted: mutedOf(staged.value.muted),
                existingStagedRowId: staged.value.staged_row_id,
              })
            }
            const subscriptionId =
              Option.isSome(existing) && existing.value.subscription_id !== null
                ? existing.value.subscription_id
                : yield* randomBase64Url(16)
            const subscriptionRevision = Option.isSome(existing) ? existing.value.subscription_revision + 1 : 1
            const muted = Option.isSome(existing) ? mutedOf(existing.value.muted) : []
            const matchingActiveRevision =
              Option.isSome(existing) &&
              existing.value.status === "active" &&
              existing.value.ordinary_eligible === 1 &&
              existing.value.session_hash === session.tokenHash &&
              existing.value.destination_sha256 === destinationSha256
                ? existing.value.subscription_revision
                : undefined
            return Option.some<StagedPushPlan>({
              subscriptionId,
              subscriptionRevision,
              destinationSha256,
              muted,
              ...(matchingActiveRevision === undefined ? {} : { matchingActiveRevision }),
            })
          }).pipe(Effect.orDie),

        stageWebPush: ({ stagedRowId, plan, subscription, session, userAgent }) =>
          Effect.gen(function* () {
            const now = yield* Clock.currentTimeMillis
            // Always persist `plan.subscriptionId` on the staged row (`push_subscriptions_subscription_id_live`
            // scopes uniqueness to non-staged rows) so removing a prior live row before Tx #3a or retry
            // NEVER loses the planned subscription_id!
            yield* sql`
              INSERT INTO push_subscriptions (
                subscription_id, endpoint, p256dh, auth, session_hash, passkey_id,
                created_at, seen_at, user_agent, muted,
                device_id, session_binding_id, enforcement_generation, device_revocation_version, global_signout_epoch,
                ordinary_eligible, subscription_revision, destination_sha256, staged_row_id, status
              )
              VALUES (
                ${plan.subscriptionId}, ${subscription.endpoint}, ${subscription.keys.p256dh}, ${subscription.keys.auth},
                ${session.tokenHash}, ${session.passkeyId},
                ${now}, ${now}, ${userAgentOf(userAgent)}, ${JSON.stringify(plan.muted)},
                ${session.deviceId ?? null}, ${session.bindingId ?? null},
                ${session.enforcementGeneration ?? 1}, ${session.deviceRevocationVersion ?? 1}, ${session.globalSignoutEpoch ?? 1},
                0, ${plan.subscriptionRevision}, ${plan.destinationSha256}, ${stagedRowId}, 'staged'
              )
            `
          }).pipe(Effect.asVoid, Effect.orDie),

        planApnsStage: (registration, session) =>
          Effect.gen(function* () {
            const destinationSha256 = apnsDestinationSha256({
              deviceKey: registration.device_key,
              relayToken: registration.relay_token,
            })
            // Cross-session migrated/v1-retired legacy-key reservation check.
            const reserved = yield* sql`
              SELECT 1 FROM notice_legacy_key_reservations
              WHERE legacy_device_key_digest = ${sha256Base64Url(registration.device_key)}
              LIMIT 1
            `
            if (reserved.length > 0) return Option.none<StagedPushPlan>()
            const existing = yield* existingApns(registration.device_key)
            if (Option.isSome(existing)) {
              if (existing.value.session_hash !== session.tokenHash || existing.value.passkey_id !== session.passkeyId) {
                return Option.none<StagedPushPlan>()
              }
              const v1Rows = yield* sql`
                SELECT 1 FROM push_subscriptions
                WHERE device_key = ${registration.device_key} AND status != 'staged' AND notice_version = 1
                LIMIT 1
              `
              if (v1Rows.length > 0) return Option.none<StagedPushPlan>()
            }
            const staged = yield* existingStagedApns({
              deviceKey: registration.device_key,
              sessionHash: session.tokenHash,
              destinationSha256,
            })
            if (Option.isSome(staged) && staged.value.staged_row_id !== null) {
              const subId =
                staged.value.subscription_id ??
                (Option.isSome(existing) && existing.value.subscription_id !== null
                  ? existing.value.subscription_id
                  : yield* randomBase64Url(16))
              return Option.some<StagedPushPlan>({
                subscriptionId: subId,
                subscriptionRevision: staged.value.subscription_revision,
                destinationSha256,
                muted: mutedOf(staged.value.muted),
                existingStagedRowId: staged.value.staged_row_id,
              })
            }
            const subscriptionId =
              Option.isSome(existing) && existing.value.subscription_id !== null
                ? existing.value.subscription_id
                : yield* randomBase64Url(16)
            const subscriptionRevision = Option.isSome(existing) ? existing.value.subscription_revision + 1 : 1
            const muted = Option.isSome(existing) ? mutedOf(existing.value.muted) : []
            const matchingActiveRevision =
              Option.isSome(existing) &&
              existing.value.status === "active" &&
              existing.value.ordinary_eligible === 1 &&
              existing.value.session_hash === session.tokenHash &&
              existing.value.destination_sha256 === destinationSha256
                ? existing.value.subscription_revision
                : undefined
            return Option.some<StagedPushPlan>({
              subscriptionId,
              subscriptionRevision,
              destinationSha256,
              muted,
              ...(matchingActiveRevision === undefined ? {} : { matchingActiveRevision }),
            })
          }).pipe(Effect.orDie),

        stageApns: ({ stagedRowId, plan, registration, session, userAgent }) =>
          Effect.gen(function* () {
            const now = yield* Clock.currentTimeMillis
            yield* sql`
              INSERT INTO push_subscriptions (
                subscription_id, device_key, relay_token, relay_expires_at, session_hash, passkey_id,
                created_at, seen_at, user_agent, muted,
                device_id, session_binding_id, enforcement_generation, device_revocation_version, global_signout_epoch,
                ordinary_eligible, subscription_revision, destination_sha256, staged_row_id, status
              )
              VALUES (
                ${plan.subscriptionId}, ${registration.device_key}, ${registration.relay_token}, ${registration.relay_expires_at},
                ${session.tokenHash}, ${session.passkeyId},
                ${now}, ${now}, ${userAgentOf(userAgent)}, ${JSON.stringify(plan.muted)},
                ${session.deviceId ?? null}, ${session.bindingId ?? null},
                ${session.enforcementGeneration ?? 1}, ${session.deviceRevocationVersion ?? 1}, ${session.globalSignoutEpoch ?? 1},
                0, ${plan.subscriptionRevision}, ${plan.destinationSha256}, ${stagedRowId}, 'staged'
              )
            `
          }).pipe(Effect.asVoid, Effect.orDie),

        activateStaged: (stagedRowId, subscriptionRevision, subscriptionId) =>
          Effect.gen(function* () {
            const staged = yield* stagedLookup({ stagedRowId, revision: subscriptionRevision })
            if (Option.isNone(staged)) return false
            if (
              subscriptionId !== undefined &&
              staged.value.subscription_id !== null &&
              staged.value.subscription_id !== subscriptionId
            ) {
              return false
            }
            let resolvedSubId = staged.value.subscription_id ?? subscriptionId ?? null
            if (staged.value.endpoint !== null) {
              const prior = yield* existingWebPush(staged.value.endpoint)
              if (Option.isSome(prior)) {
                if (prior.value.subscription_revision >= subscriptionRevision) return false
                if (resolvedSubId === null) resolvedSubId = prior.value.subscription_id
                yield* sql`
                  DELETE FROM push_subscriptions
                  WHERE endpoint = ${staged.value.endpoint}
                    AND status != 'staged'
                    AND subscription_revision < ${subscriptionRevision}
                `
              }
            } else if (staged.value.device_key !== null) {
              const prior = yield* existingApns(staged.value.device_key)
              if (Option.isSome(prior)) {
                if (prior.value.subscription_revision >= subscriptionRevision) return false
                if (resolvedSubId === null) resolvedSubId = prior.value.subscription_id
                yield* sql`
                  DELETE FROM push_subscriptions
                  WHERE device_key = ${staged.value.device_key}
                    AND status != 'staged'
                    AND notice_version = 0
                    AND subscription_revision < ${subscriptionRevision}
                `
              }
            }
            // Never activate an enforced row with subscription_id = NULL, and refuse if another live row holds it!
            if (resolvedSubId === null) return false
            const liveSubConflict = yield* sql`
              SELECT 1 FROM push_subscriptions
              WHERE subscription_id = ${resolvedSubId} AND status != 'staged'
              LIMIT 1
            `
            if (liveSubConflict.length > 0) return false
            const updated = yield* sql`
              UPDATE push_subscriptions
              SET status = 'active',
                  ordinary_eligible = 1,
                  subscription_id = ${resolvedSubId}
              WHERE staged_row_id = ${stagedRowId}
                AND subscription_revision = ${subscriptionRevision}
                AND status = 'staged'
                AND ordinary_eligible = 0
              RETURNING staged_row_id
            `
            return updated.length === 1
          }).pipe(Effect.orDie),

        deleteStaged: (stagedRowId) =>
          sql`DELETE FROM push_subscriptions WHERE staged_row_id = ${stagedRowId} AND status = 'staged'`.pipe(
            Effect.asVoid,
            Effect.orDie,
          ),

        remove: (device) => {
          if ("endpoint" in device) {
            if (
              device.sessionHash !== undefined &&
              device.subscriptionRevision !== undefined &&
              device.destinationSha256 !== undefined
            ) {
              return sql`
                DELETE FROM push_subscriptions
                WHERE endpoint = ${device.endpoint}
                  AND session_hash = ${device.sessionHash}
                  AND subscription_revision = ${device.subscriptionRevision}
                  AND destination_sha256 = ${device.destinationSha256}
                  AND status != 'staged'
                  AND notice_version = 0
              `.pipe(Effect.asVoid, Effect.orDie)
            }
            // Partial Web Push Gone cleanup may ONLY delete legacy unversioned staged rows (gen 0);
            // versioned/enforced rows REQUIRE the exact captured (sessionHash, subscriptionRevision, destinationSha256) tuple!
            return sql`
              DELETE FROM push_subscriptions
              WHERE endpoint = ${device.endpoint}
                AND status != 'staged'
                AND notice_version = 0
                AND enforcement_generation = 0
                AND device_id IS NULL
                AND destination_sha256 IS NULL
            `.pipe(Effect.asVoid, Effect.orDie)
          }
          if (
            device.sessionHash !== undefined &&
            device.subscriptionRevision !== undefined &&
            device.destinationSha256 !== undefined
          ) {
            return sql`
              DELETE FROM push_subscriptions
              WHERE device_key = ${device.deviceKey}
                AND relay_token = ${device.relayToken}
                AND session_hash = ${device.sessionHash}
                AND subscription_revision = ${device.subscriptionRevision}
                AND destination_sha256 = ${device.destinationSha256}
                AND status != 'staged'
                AND notice_version = 0
            `.pipe(Effect.asVoid, Effect.orDie)
          }
          // Partial APNs Gone cleanup may ONLY delete legacy unversioned staged rows (gen 0);
          // versioned/enforced rows REQUIRE the exact captured (sessionHash, subscriptionRevision, destinationSha256) tuple!
          return sql`
            DELETE FROM push_subscriptions
            WHERE device_key = ${device.deviceKey}
              AND relay_token = ${device.relayToken}
              AND status != 'staged'
              AND notice_version = 0
              AND enforcement_generation = 0
              AND device_id IS NULL
              AND destination_sha256 IS NULL
          `.pipe(Effect.asVoid, Effect.orDie)
        },

        removeOwn: (device, sessionHash) =>
          Effect.gen(function* () {
            const now = yield* Clock.currentTimeMillis
            if ("deviceKey" in device) {
              const removed = yield* sql`
                DELETE FROM push_subscriptions
                WHERE device_key = ${device.deviceKey}
                  AND session_hash = ${sessionHash}
                  AND status != 'staged'
                  AND notice_version = 0
                RETURNING device_key
              `
              if (removed.length > 0) {
                const sessRows = yield* SqlSchema.findAll({
                  Request: Schema.Void,
                  Result: Schema.Struct({ created_at: Schema.Number }),
                  execute: () => sql`SELECT created_at FROM sessions WHERE token_hash = ${sessionHash} LIMIT 1`,
                })()
                const expMs = (sessRows[0]?.created_at ?? now) + 7 * 24 * 60 * 60 * 1000
                yield* sql`
                  INSERT INTO notice_legacy_incarnation_barriers (
                    owner_session_hash, legacy_device_key_digest, removed_at_ms, expires_at_ms
                  ) VALUES (
                    ${sessionHash}, ${sha256Base64Url(device.deviceKey)}, ${now}, ${expMs}
                  )
                  ON CONFLICT (owner_session_hash, legacy_device_key_digest)
                  DO UPDATE SET removed_at_ms = ${now}, expires_at_ms = max(expires_at_ms, ${expMs})
                `
              }
              return
            }
            yield* sql`DELETE FROM push_subscriptions WHERE ${where(device)} AND session_hash = ${sessionHash} AND status != 'staged' AND notice_version = 0`
          }).pipe(sql.withTransaction, Effect.asVoid, Effect.orDie),

        list: devicesFor(null),
        listSecurityNoticeRecipients: Clock.currentTimeMillis.pipe(
          Effect.flatMap((now) => liveSecurityRows(now)),
          Effect.map((rows) => {
            const out: Array<SecurityNoticeRecipient> = []
            for (const r of rows) {
              const dev = deviceOf(r)[0]
              if (dev === undefined) continue
              const destinationSha256 = r.destination_sha256 ?? destinationSha256Of(dev)
              out.push({
                device: dev,
                destinationSha256,
                sessionHash: r.session_hash,
                subscriptionRevision: String(r.subscription_revision),
              })
            }
            return out
          }),
          Effect.orDie,
        ),
        listSecurityNoticeRecipientsAt: (now) =>
          liveSecurityRows(now).pipe(
            Effect.map((rows) => {
              const out: Array<SecurityNoticeRecipient> = []
              for (const r of rows) {
                const dev = deviceOf(r)[0]
                if (dev === undefined) continue
                const destinationSha256 = r.destination_sha256 ?? destinationSha256Of(dev)
                out.push({
                  device: dev,
                  destinationSha256,
                  sessionHash: r.session_hash,
                  subscriptionRevision: String(r.subscription_revision),
                })
              }
              return out
            }),
            Effect.orDie,
          ),
        listFor: (kind) => devicesFor(kind),

        listOrdinaryEligibleFor: (kind, nowMs) =>
          Effect.gen(function* () {
            const now = nowMs ?? (yield* Clock.currentTimeMillis)
            const rows = yield* ordinaryEligible(now)
            const out: Array<OrdinaryEligibleRecipient> = []
            for (const r of rows) {
              if (mutedOf(r.muted).includes(kind)) continue
              if (r.passkey_gone_at !== null && kind !== "lock") continue
              const devs = deviceOf(r)
              const dev = devs[0]
              if (dev === undefined) continue
              out.push({
                subscriptionId: r.subscription_id,
                subscriptionRevision: String(r.subscription_revision),
                destinationSha256: r.destination_sha256,
                deviceId: r.device_id,
                passkeyId: r.passkey_id,
                sessionBindingId: r.session_binding_id,
                sessionHash: r.session_hash,
                deviceRevocationVersion: String(r.device_revocation_version),
                globalSignoutEpoch: String(r.global_signout_epoch),
                device: dev,
              })
            }
            return out
          }).pipe(Effect.orDie),

        findOrdinaryEligibleByDevice: (device, nowMs) =>
          Effect.gen(function* () {
            const now = nowMs ?? (yield* Clock.currentTimeMillis)
            const destSha = destinationSha256Of(device)
            const rows = yield* ordinaryEligible(now)
            for (const r of rows) {
              if (r.destination_sha256 !== destSha) continue
              const dev = deviceOf(r)[0]
              if (dev === undefined) continue
              return Option.some<OrdinaryEligibleRecipient>({
                subscriptionId: r.subscription_id,
                subscriptionRevision: String(r.subscription_revision),
                destinationSha256: r.destination_sha256,
                deviceId: r.device_id,
                passkeyId: r.passkey_id,
                sessionBindingId: r.session_binding_id,
                sessionHash: r.session_hash,
                deviceRevocationVersion: String(r.device_revocation_version),
                globalSignoutEpoch: String(r.global_signout_epoch),
                device: dev,
              })
            }
            return Option.none<OrdinaryEligibleRecipient>()
          }).pipe(Effect.orDie),

        removeGoneSecurityWebPush: ({ subscription, destinationSha256, sessionHash, subscriptionRevision }) => {
          // Strict V8-N1 versioned cleanup: REQUIRE the exact captured (endpoint, destinationSha256,
          // sessionHash, subscriptionRevision) tuple — NEVER fall back to a partial delete that could
          // clobber a same-session, same-keys renewed row!
          if (sessionHash === undefined || sessionHash.length === 0 || subscriptionRevision === undefined) {
            return Effect.void
          }
          const rev = Number(subscriptionRevision)
          if (!Number.isSafeInteger(rev) || rev < 1) {
            return Effect.void
          }
          const expectedDest = webPushDestinationSha256({
            auth: subscription.keys.auth,
            endpoint: subscription.endpoint,
            p256dh: subscription.keys.p256dh,
          })
          if (destinationSha256 !== expectedDest) {
            return Effect.void
          }
          return sql`
            DELETE FROM push_subscriptions
            WHERE endpoint = ${subscription.endpoint}
              AND p256dh = ${subscription.keys.p256dh}
              AND auth = ${subscription.keys.auth}
              AND session_hash = ${sessionHash}
              AND subscription_revision = ${rev}
              AND (destination_sha256 = ${destinationSha256} OR (destination_sha256 IS NULL AND enforcement_generation = 0))
              AND status != 'staged'
          `.pipe(Effect.asVoid, Effect.orDie)
        },

        removeGoneSecurityApns: ({ deviceKey, relayToken, destinationSha256, sessionHash, subscriptionRevision }) => {
          if (sessionHash === undefined || sessionHash.length === 0 || subscriptionRevision === undefined) {
            return Effect.void
          }
          const rev = Number(subscriptionRevision)
          if (!Number.isSafeInteger(rev) || rev < 1) {
            return Effect.void
          }
          const expectedDest = apnsDestinationSha256({ deviceKey, relayToken })
          if (destinationSha256 !== expectedDest) {
            return Effect.void
          }
          return sql`
            DELETE FROM push_subscriptions
            WHERE device_key = ${deviceKey}
              AND relay_token = ${relayToken}
              AND session_hash = ${sessionHash}
              AND subscription_revision = ${rev}
              AND destination_sha256 = ${destinationSha256}
              AND status != 'staged'
              AND notice_version = 0
          `.pipe(Effect.asVoid, Effect.orDie)
        },

        verifyOrdinaryRecipientLive: ({ subscriptionId, subscriptionRevision, destinationSha256, sessionHash, kind }) =>
          Effect.gen(function* () {
            const now = yield* Clock.currentTimeMillis
            const allowLockGone = kind === "lock" ? 1 : 0
            const rows = yield* sql`
              SELECT 1
              FROM push_subscriptions p
              JOIN sessions s ON s.token_hash = p.session_hash
              JOIN gate_meta m ON m.id = 1
              WHERE m.enforcement_mode = 'enforced'
                AND m.enforcement_generation >= 1
                AND p.enforcement_generation = m.enforcement_generation
                AND s.enforcement_generation = m.enforcement_generation
                AND p.global_signout_epoch = m.global_signout_epoch
                AND s.global_signout_epoch = m.global_signout_epoch
                AND p.subscription_id = ${subscriptionId}
                AND p.subscription_revision = ${subscriptionRevision}
                AND p.destination_sha256 = ${destinationSha256}
                AND p.session_hash = ${sessionHash}
                AND p.status = 'active'
                AND p.notice_version = 0
                AND p.ordinary_eligible = 1
                AND s.published = 1
                AND s.expires_at > ${now}
                AND p.seen_at > ${now - pushSubscriptionIdleMillis}
                AND (p.relay_expires_at IS NULL OR p.relay_expires_at * 1000 > ${now})
                AND (p.passkey_gone_at IS NULL OR (${allowLockGone} = 1 AND p.passkey_gone_at > ${now - passkeyGoneAlertsMillis}))
                AND p.device_id NOT IN (SELECT device_id FROM revoked_devices)
              LIMIT 1
            `
            return rows.length === 1
          }).pipe(Effect.orDie),

        recheckOrdinaryBeforeTransmit: (recipient, nowMs, kindArg) =>
          Effect.gen(function* () {
            const now = nowMs ?? (yield* Clock.currentTimeMillis)
            const revision = Number(recipient.subscriptionRevision)
            const effectiveKind = recipient.kind ?? kindArg
            const allowLockGone = effectiveKind === "lock" ? 1 : 0
            const rows = yield* Schema.decodeUnknownEffect(
              Schema.Array(Schema.Struct({ destination_sha256: Schema.NullOr(Schema.String) })),
            )(
              yield* sql`
                SELECT p.destination_sha256
                FROM push_subscriptions p
                JOIN sessions s ON s.token_hash = p.session_hash
                JOIN gate_meta m ON m.id = 1
                WHERE m.enforcement_mode = 'enforced'
                  AND m.enforcement_generation >= 1
                  AND p.enforcement_generation = m.enforcement_generation
                  AND s.enforcement_generation = m.enforcement_generation
                  AND p.global_signout_epoch = m.global_signout_epoch
                  AND s.global_signout_epoch = m.global_signout_epoch
                  AND p.subscription_id = ${recipient.subscriptionId}
                  AND p.subscription_revision = ${revision}
                  AND p.session_hash = ${recipient.sessionHash}
                  AND p.status = 'active'
                  AND p.notice_version = 0
                  AND p.ordinary_eligible = 1
                  AND s.published = 1
                  AND s.expires_at > ${now}
                  AND p.seen_at > ${now - pushSubscriptionIdleMillis}
                  AND (p.relay_expires_at IS NULL OR p.relay_expires_at * 1000 > ${now})
                  AND (p.passkey_gone_at IS NULL OR (${allowLockGone} = 1 AND p.passkey_gone_at > ${now - passkeyGoneAlertsMillis}))
                  AND p.device_id NOT IN (SELECT device_id FROM revoked_devices)
                LIMIT 1
              `,
            )
            const row = rows[0]
            if (row === undefined) return "subscription_revision_stale" as const
            return row.destination_sha256 === recipient.destinationSha256
              ? ("ok" as const)
              : ("subscription_destination_mismatch" as const)
          }).pipe(Effect.orDie),

        deactivateStaleOrdinary: ({ subscriptionId, sessionHash, subscriptionRevision }) =>
          sql`
            UPDATE push_subscriptions
            SET ordinary_eligible = 0
            WHERE subscription_id = ${subscriptionId}
              AND session_hash = ${sessionHash}
              AND subscription_revision = ${Number(subscriptionRevision)}
          `.pipe(Effect.asVoid, Effect.orDie),

        muted: (device, sessionHash) =>
          ownMuted(device, sessionHash).pipe(
            Effect.map((rows) => Option.map(Option.fromNullishOr(rows[0]), (row) => mutedOf(row.muted))),
            Effect.orDie,
          ),

        setMuted: (device, sessionHash, muted) =>
          sql`UPDATE push_subscriptions SET muted = ${JSON.stringify([...new Set(muted)])}
              WHERE ${where(device)} AND session_hash = ${sessionHash} AND status != 'staged' AND notice_version = 0 RETURNING muted`.pipe(
            Effect.map((rows) => rows.length > 0),
            Effect.orDie,
          ),

        devices: (sessionHash) =>
          Effect.gen(function* () {
            const now = yield* Clock.currentTimeMillis
            const rows = yield* SqlSchema.findAll({
              Request: Schema.Number,
              Result: Schema.Struct({
                ...ListedRow.fields,
                registration_id: Schema.NullOr(Schema.String),
                notice_version: Schema.Number,
                notice_namespace: Schema.NullOr(Schema.String),
                pairing_id: Schema.NullOr(Schema.String),
                recipient_fingerprint: Schema.NullOr(Schema.String),
                status: Schema.String,
              }),
              execute: (t) =>
                sql`SELECT p.endpoint, p.device_key, p.user_agent, p.created_at, p.seen_at, p.session_hash, p.passkey_id, p.passkey_gone_at,
                           p.registration_id, p.notice_version, p.notice_namespace, p.pairing_id, p.recipient_fingerprint, p.status,
                           EXISTS (SELECT 1 FROM sessions s WHERE s.token_hash = p.session_hash AND s.published = 1 AND s.expires_at > ${t}) AS session_live
                    FROM push_subscriptions p
                    WHERE p.status != 'staged'
                      AND p.status != 'ended'
                      AND p.seen_at > ${t - pushSubscriptionIdleMillis}
                      AND (p.passkey_gone_at IS NULL OR p.passkey_gone_at > ${t - passkeyGoneAlertsMillis})
                    ORDER BY p.created_at`,
            })(now)
            return rows.map((r): PushDevice => {
              const isOwnV1 =
                r.notice_version === 1 &&
                r.session_hash === sessionHash &&
                r.status === "active" &&
                r.notice_namespace !== null &&
                r.pairing_id !== null &&
                r.recipient_fingerprint !== null
              return {
                id: r.registration_id ?? deviceId(r),
                kind: kindOf(r),
                userAgent: r.user_agent,
                createdAt: r.created_at,
                seenAt: r.seen_at,
                passkeyId: r.passkey_id,
                sessionLive: r.session_live === 1,
                thisSession: r.session_hash === sessionHash,
                passkeyGoneAt: r.passkey_gone_at,
                ...(isOwnV1 && r.notice_namespace !== null && r.pairing_id !== null && r.recipient_fingerprint !== null
                  ? {
                      noticeRegistration: {
                        namespace: r.notice_namespace,
                        pairing_id: r.pairing_id,
                        recipient_fingerprint: r.recipient_fingerprint,
                      },
                    }
                  : {}),
              }
            })
          }).pipe(Effect.orDie),

        stop: (id, sessionHash) =>
          Effect.gen(function* () {
            const now = yield* Clock.currentTimeMillis
            const row = (yield* owners()).find((r) => (r.registration_id ?? deviceId(r)) === id)
            if (row === undefined) return { _tag: "NotFound" } satisfies StopResult
            if (row.session_hash !== sessionHash) return { _tag: "NotOwn" } satisfies StopResult
            if (row.notice_version === 1) return { _tag: "SignedV1" } satisfies StopResult
            const removed = yield* sql`DELETE FROM push_subscriptions
              WHERE endpoint IS ${row.endpoint} AND device_key IS ${row.device_key}
                AND session_hash = ${sessionHash} AND status != 'staged' AND notice_version = 0
              RETURNING 1`
            if (removed.length === 0) return { _tag: "NotFound" } satisfies StopResult
            if (row.device_key !== null) {
              const sessRows = yield* SqlSchema.findAll({
                Request: Schema.Void,
                Result: Schema.Struct({ created_at: Schema.Number }),
                execute: () => sql`SELECT created_at FROM sessions WHERE token_hash = ${sessionHash} LIMIT 1`,
              })()
              const expMs = (sessRows[0]?.created_at ?? now) + 7 * 24 * 60 * 60 * 1000
              yield* sql`
                INSERT INTO notice_legacy_incarnation_barriers (
                  owner_session_hash, legacy_device_key_digest, removed_at_ms, expires_at_ms
                ) VALUES (
                  ${sessionHash}, ${sha256Base64Url(row.device_key)}, ${now}, ${expMs}
                )
                ON CONFLICT (owner_session_hash, legacy_device_key_digest)
                DO UPDATE SET removed_at_ms = ${now}, expires_at_ms = max(expires_at_ms, ${expMs})
              `
            }
            return { _tag: "Stopped", kind: kindOf(row), userAgent: row.user_agent } satisfies StopResult
          }).pipe(sql.withTransaction, Effect.orDie),
      })
    }),
  )
}
