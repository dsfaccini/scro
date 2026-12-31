import { createHash, createHmac, timingSafeEqual } from "node:crypto"
import { canonicalJson } from "@scro/core"
import { Clock, Context, Effect, Layer, Option, Redacted, Result, Schema, type SchemaAST } from "effect"
import { SqlClient, SqlSchema } from "effect/sql"
import { generateRequestDetails } from "web-push"
import type { NoticeKind } from "../../lib/approval-api"
import { WebConfig } from "../config"
import { randomBase64Url } from "../crypto"
import { fetchListenerTarget, fetchProxySeam } from "../fetch-listener"
import { FrozenBranches } from "../github/frozen-branches"
import { ProxyDevices } from "../proxy-devices"
import { ProxyReads } from "../proxy-reads"
import { readLocalMeta } from "../sessions"
import { waitingSummary } from "../waiting"
import {
  noticeJson,
  noticeTtlSeconds,
  type PushPayload,
  type RelayLevel,
  relayLevel,
  relayOutcome,
  type RelayOutcome,
  sealNotice,
  type SecurityPushPayload,
  sendRequest,
} from "./push-relay"
import {
  type ApnsDevice,
  type NotificationDevice,
  passkeyGoneAlertsMillis,
  type PushSubscriptionJson,
  pushSubscriptionIdleMillis,
  PushSubscriptions,
} from "./push-subscriptions"
import {
  apnsV1DestinationSha256,
  buildAlertPlaintextJson,
  defaultNoticeLifetimeS,
  maxNoticeLifetimeS,
  sealSignedAlertFrame,
} from "./signed-notice"
import { type AlertRecipient, NoticeFence, SignedNoticeStore } from "./signed-notice-store"
import { VapidKeys } from "./vapid"
import { countUsage } from "../telemetry/usage"

/**
 * One notification. Approval text names an action and quotes the request
 * summary. A notification links to a page for the decision (spar 3.1).
 */
export interface Notice {
  /** What it is about; a device that mutes this kind gets no push of it. */
  readonly kind: NoticeKind
  readonly title: string
  readonly body: string
  /** The page the notification opens. */
  readonly url: string
  /**
   * The waiting ids it announces (C255), such as `approval:apr_…` or
   * `vault:locked@…`: a device closes it once the waiting list names none
   * of them. A notice of nothing that waits, a scan's, names none and stays.
   */
  readonly waits?: ReadonlyArray<string>
  /**
   * What the ntfy topic gets in place of the title and body, for a notice
   * whose text names what a reader of the topic must not learn (C289).
   */
  readonly ntfy?: Pick<Notice, "title" | "body">
  /** Every device, whatever it mutes: a security notice must reach one the thief does not hold (C289). */
  readonly everyDevice?: true
}

/** Per-recipient delivery outcome for an immediate security notice. */
export type SecurityDeliveryOutcome = "acked" | "retryable_error" | "gone"

/** One channel destination for a security notice. */
export type SecurityNoticeRecipient =
  | {
      readonly _tag: "WebPush"
      readonly subscription: PushSubscriptionJson
      readonly destinationSha256?: string | undefined
      readonly sessionHash?: string | undefined
      readonly subscriptionRevision?: string | undefined
    }
  | { readonly _tag: "Apns"; readonly device: ApnsDevice }
  | { readonly _tag: "Ntfy"; readonly url: string }

/** Versioned Web Push recipient captured atomically from one `push_subscriptions` row. */
export interface VersionedSecurityWebPushRecipient {
  readonly _tag: "WebPush"
  readonly subscription: PushSubscriptionJson
  readonly destinationSha256: string
  readonly sessionHash: string
  readonly subscriptionRevision: string
}

/** Device-backed retained security recipient returned by `OrdinaryNotifyLocalSeam.listSecurityRecipients`. */
export type SecurityNoticeDeviceRecipient =
  | VersionedSecurityWebPushRecipient
  | { readonly _tag: "Apns"; readonly device: ApnsDevice }

/** Minimal security notice input; omits `waiting` and carries a stable `tag`. */
export interface SecurityNoticePayload extends SecurityPushPayload {
  readonly ntfy?: Pick<Notice, "title" | "body"> | undefined
}

const Hex64 = Schema.String.check(Schema.isPattern(/^[0-9a-f]{64}$/))
const B16 = Schema.String.check(
  Schema.isPattern(/^[A-Za-z0-9_-]{22}$/),
  Schema.makeFilter((value: string) => {
    const raw = Buffer.from(value, "base64url")
    return raw.length === 16 && raw.toString("base64url") === value ? undefined : "expected canonical B16"
  }),
)
const B32 = Schema.String.check(
  Schema.isPattern(/^[A-Za-z0-9_-]{43}$/),
  Schema.makeFilter((value: string) => {
    const raw = Buffer.from(value, "base64url")
    return raw.length === 32 && raw.toString("base64url") === value ? undefined : "expected canonical B32"
  }),
)
const DZero = Schema.String.check(Schema.isPattern(/^(0|[1-9][0-9]*)$/))
const DPositive = Schema.String.check(Schema.isPattern(/^[1-9][0-9]*$/))
const strictParse: SchemaAST.ParseOptions = { onExcessProperty: "error" }

/**
 * Canonical `destination_sha256` for a Web Push or APNs notification device.
 * Binds all three Web Push fields (`auth`, `endpoint`, `p256dh`) or the APNs
 * `(device_key, relay_token)` pair without ever logging raw destination inputs.
 */
export const destinationSha256 = (device: NotificationDevice): string => {
  if (device._tag === "WebPush") {
    const canonical = canonicalJson({
      auth: device.subscription.keys.auth,
      endpoint: device.subscription.endpoint,
      p256dh: device.subscription.keys.p256dh,
    })
    if (Result.isFailure(canonical)) throw new Error("failed to canonicalize Web Push destination")
    return createHash("sha256")
      .update(Buffer.concat([Buffer.from("scro/v1/webpush-dest\0", "utf8"), Buffer.from(canonical.success, "utf8")]))
      .digest("hex")
  }
  return createHash("sha256")
    .update(
      Buffer.concat([
        Buffer.from("scro/v1/apns-dest\0", "utf8"),
        Buffer.from(device.device.deviceKey, "utf8"),
        Buffer.from("\0", "utf8"),
        Buffer.from(device.device.relayToken, "utf8"),
      ]),
    )
    .digest("hex")
}

/** One bound ordinary notification recipient read from local SQLite (`push_subscriptions` + `sessions`). */
export interface BoundOrdinaryRecipient {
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

export interface OrdinaryNotifyRecipientWire {
  readonly subscription_id: string
  readonly subscription_revision: string
  readonly destination_sha256: string
  readonly device_id: string
  readonly passkey_id: string
  readonly session_binding_id: string
  readonly session_hash: string
  readonly device_revocation_version: string
  readonly global_signout_epoch: string
}

export interface OrdinaryNotifyCheckRequest {
  readonly vault_id: string
  readonly dispatch_batch_id: string
  readonly enforcement_generation: string
  readonly notification_id: string
  readonly payload_sha256: string
  readonly recipients: ReadonlyArray<OrdinaryNotifyRecipientWire>
}

export const AuthorizedOrdinaryRecipient = Schema.Struct({
  destination_sha256: Hex64,
  device_id: B32,
  device_revocation_version: DPositive,
  passkey_id: Schema.String.check(Schema.isMinLength(1)),
  session_binding_id: Schema.Union([B16, B32]),
  session_hash: B32,
  subscription_id: Schema.String.check(Schema.isMinLength(1)),
  subscription_revision: DPositive,
})
export type AuthorizedOrdinaryRecipient = typeof AuthorizedOrdinaryRecipient.Type

export const RejectedOrdinaryRecipient = Schema.Struct({
  reason: Schema.String.check(Schema.isMinLength(1)),
  subscription_id: Schema.String.check(Schema.isMinLength(1)),
})
export type RejectedOrdinaryRecipient = typeof RejectedOrdinaryRecipient.Type

export const OrdinaryDispatchAllowPayload = Schema.Struct({
  authorized_recipients: Schema.Array(AuthorizedOrdinaryRecipient),
  dispatch_batch_id: B16,
  enforcement_generation: DPositive,
  expires_at_s: DPositive,
  fence_seq: DZero,
  global_signout_epoch: DPositive,
  issued_at_s: DPositive,
  notification_id: Schema.String.check(Schema.isMinLength(1)),
  payload_sha256: Hex64,
  purpose: Schema.Literal("ordinary.notify.dispatch"),
  rejected_recipients: Schema.Array(RejectedOrdinaryRecipient),
  v: Schema.Literal(1),
  vault_id: Hex64,
})
export type OrdinaryDispatchAllowPayload = typeof OrdinaryDispatchAllowPayload.Type

export const SignedOrdinaryDispatchAllow = Schema.Struct({
  ...OrdinaryDispatchAllowPayload.fields,
  mac: B32,
})
export type SignedOrdinaryDispatchAllow = typeof SignedOrdinaryDispatchAllow.Type

const decodeSignedOrdinaryDispatchAllow = Schema.decodeUnknownOption(
  Schema.fromJsonString(SignedOrdinaryDispatchAllow),
  strictParse,
)

/** Maximum lifetime in seconds of an `OrdinaryDispatchAllow` permit. */
export const ordinaryDispatchAllowMaxTtlSeconds = 15

/** Computes the exact `OrdinaryDispatchAllow` MAC under `seamSecret`. */
export const signOrdinaryDispatchAllow = (
  payload: OrdinaryDispatchAllowPayload,
  seamSecret: string,
): string => {
  const canonical = canonicalJson(payload)
  if (Result.isFailure(canonical)) throw new Error("failed to canonicalize OrdinaryDispatchAllow")
  const decisionKey = createHmac("sha256", Buffer.from(seamSecret, "utf8"))
    .update("scro/v1/device-decision-key")
    .digest()
  return createHmac("sha256", decisionKey)
    .update(
      Buffer.concat([
        Buffer.from("scro/v1/ordinary-notify-dispatch\0", "utf8"),
        Buffer.from(canonical.success, "utf8"),
      ]),
    )
    .digest("base64url")
}

export type OrdinaryDispatchVerifyResult =
  | { readonly ok: true }
  | {
      readonly ok: false
      readonly reason: "invalid_mac" | "binding_mismatch" | "dispatch_allow_expired"
    }

/**
 * Verifies `OrdinaryDispatchAllow` authenticity, exact request bindings, and
 * its bounded 15-second validity window.
 */
export const verifyOrdinaryDispatchAllow = (
  signed: SignedOrdinaryDispatchAllow,
  expected: {
    readonly vaultId: string
    readonly enforcementGeneration: string
    readonly dispatchBatchId: string
    readonly notificationId: string
    readonly payloadSha256: string
  },
  seamSecret: string,
  nowMs: number,
): OrdinaryDispatchVerifyResult => {
  const { mac, ...payload } = signed
  const expectedMac = signOrdinaryDispatchAllow(payload, seamSecret)
  const actualBytes = Buffer.from(mac, "base64url")
  const expectedBytes = Buffer.from(expectedMac, "base64url")
  if (actualBytes.length !== expectedBytes.length || !timingSafeEqual(actualBytes, expectedBytes)) {
    return { ok: false, reason: "invalid_mac" }
  }
  if (
    payload.v !== 1 ||
    payload.purpose !== "ordinary.notify.dispatch" ||
    payload.vault_id !== expected.vaultId ||
    payload.enforcement_generation !== expected.enforcementGeneration ||
    payload.dispatch_batch_id !== expected.dispatchBatchId ||
    payload.notification_id !== expected.notificationId ||
    payload.payload_sha256 !== expected.payloadSha256
  ) {
    return { ok: false, reason: "binding_mismatch" }
  }
  const issuedAtS = BigInt(payload.issued_at_s)
  const expiresAtS = BigInt(payload.expires_at_s)
  const nowS = BigInt(Math.floor(nowMs / 1000))
  if (
    expiresAtS < issuedAtS ||
    expiresAtS - issuedAtS > BigInt(ordinaryDispatchAllowMaxTtlSeconds) ||
    nowS >= expiresAtS
  ) {
    return { ok: false, reason: "dispatch_allow_expired" }
  }
  return { ok: true }
}

/** Explicit authority state for ordinary notification dispatch: never collapses `Fenced` into `Staged`. */
export type OrdinaryNotifyAuthorityMode =
  | { readonly _tag: "Staged" }
  | { readonly _tag: "Enforced"; readonly vaultId: string; readonly enforcementGeneration: string }
  | { readonly _tag: "Fenced"; readonly reason: "fenced" | "reset_pending" | "authority_unavailable" }

export interface GuardedWebPushGoneTarget {
  readonly subscription: PushSubscriptionJson
  readonly destinationSha256: string
  readonly sessionHash: string
  readonly subscriptionRevision: string
}

export interface OrdinaryNotifyLocalSeamShape {
  /**
   * Current authority state for ordinary dispatch. Returns `Staged` only in
   * staged `gen="0"` mode; returns `Fenced` when fenced, `reset_pending`, or
   * authority cannot be established so `Notifier` fails closed.
   */
  readonly authorityMode: Effect.Effect<OrdinaryNotifyAuthorityMode>
  /**
   * Mandatory pre-authorization local SQLite join (`push_subscriptions` +
   * `sessions` + `revoked_devices`) returning only currently bound, eligible
   * ordinary recipients for `kind`.
   */
  listEligibleOrdinary(kind: NoticeKind, nowMs: number): Effect.Effect<ReadonlyArray<BoundOrdinaryRecipient>>
  /**
   * Looks up one specific notification device (used by `notifyDevice`, e.g.
   * C272 lapse notices) under the same bound ordinary-eligibility join.
   */
  findEligibleOrdinaryByDevice(
    device: NotificationDevice,
    nowMs: number,
  ): Effect.Effect<Option.Option<BoundOrdinaryRecipient>>
  /**
   * Final pre-transmit local SQLite reread immediately before opening the
   * single outbound provider HTTP POST socket (after all crypto/sealing finishes).
   * Carries `kind` (e.g. `"lock"`) so C272 24h lock alerts preserve passkey-gone eligibility.
   */
  recheckBeforeTransmit(
    recipient: BoundOrdinaryRecipient,
    nowMs: number,
    kind?: NoticeKind,
  ): Effect.Effect<"ok" | "subscription_revision_stale" | "subscription_destination_mismatch">
  /**
   * Guarded deactivation (`WHERE subscription_id = ? AND session_hash = ?
   * AND subscription_revision = ?`) so a stale batch refusal never clobbers
   * a newer revision or replacement session.
   */
  deactivateStaleOrdinary(target: {
    readonly subscriptionId: string
    readonly sessionHash: string
    readonly subscriptionRevision: string
  }): Effect.Effect<void>
  /** Guarded Web Push `410 Gone` / APNs `unregistered` cleanup keyed on `(session_hash, subscription_revision, destination_sha256)`. */
  removeGoneGuarded(recipient: BoundOrdinaryRecipient): Effect.Effect<void>
  /**
   * Lists every retained security-notice device recipient (`WebPush` + `Apns`)
   * from `push_subscriptions`, pruning expired rows per C272 lifecycle and
   * reading destination, `sessionHash`, and `subscriptionRevision` from the
   * exact same row.
   */
  listSecurityRecipients(nowMs: number): Effect.Effect<ReadonlyArray<SecurityNoticeDeviceRecipient>>
  /**
   * Guarded Web Push `410 Gone` cleanup for retained security-notice sends,
   * deleting only the exact attempted `(session_hash, subscription_revision, destination_sha256)`
   * so an in-flight gone response never removes a newer same-session or
   * key-rotated replacement.
   */
  removeGoneSecurityWebPush(target: GuardedWebPushGoneTarget): Effect.Effect<void>
}

/**
 * Local SQLite seam for ordinary-notification dispatch guards (`push_subscriptions` /
 * `sessions`), providing dispatch-time rereads and guarded stale deactivation.
 */
export class OrdinaryNotifyLocalSeam extends Context.Service<
  OrdinaryNotifyLocalSeam,
  OrdinaryNotifyLocalSeamShape
>()("@scro/web/server/notify/notifier/OrdinaryNotifyLocalSeam") {
  /** Live production seam backed by `gate_meta` and `PushSubscriptions`. */
  static readonly layer = Layer.effect(
    OrdinaryNotifyLocalSeam,
    Effect.gen(function* () {
      const sql = yield* SqlClient.SqlClient
      const subscriptions = yield* PushSubscriptions
      return OrdinaryNotifyLocalSeam.of({
        authorityMode: readLocalMeta.pipe(
          Effect.provideService(SqlClient.SqlClient, sql),
          Effect.map((meta): OrdinaryNotifyAuthorityMode => {
            if (meta.enforcementMode === "staged" && meta.enforcementGeneration === 0) {
              return { _tag: "Staged" }
            }
            if (meta.enforcementMode === "enforced" && meta.enforcementGeneration >= 1 && meta.vaultId !== null) {
              return {
                _tag: "Enforced",
                vaultId: meta.vaultId,
                enforcementGeneration: String(meta.enforcementGeneration),
              }
            }
            if (meta.enforcementMode === "reset_pending") {
              return { _tag: "Fenced", reason: "reset_pending" }
            }
            if (meta.enforcementMode === "fenced") {
              return { _tag: "Fenced", reason: "fenced" }
            }
            return { _tag: "Fenced", reason: "authority_unavailable" }
          }),
          Effect.catchCause(() =>
            Effect.succeed<OrdinaryNotifyAuthorityMode>({ _tag: "Fenced", reason: "authority_unavailable" }),
          ),
        ),
        listEligibleOrdinary: (kind, nowMs) => subscriptions.listOrdinaryEligibleFor(kind, nowMs),
        findEligibleOrdinaryByDevice: (device, nowMs) => subscriptions.findOrdinaryEligibleByDevice(device, nowMs),
        recheckBeforeTransmit: (recipient, nowMs, kind) =>
          subscriptions.recheckOrdinaryBeforeTransmit(recipient, nowMs, kind),
        deactivateStaleOrdinary: (target) => subscriptions.deactivateStaleOrdinary(target),
        removeGoneGuarded: (recipient) => {
          const rev = Number(recipient.subscriptionRevision)
          if (!Number.isSafeInteger(rev) || rev < 1) return Effect.void
          if (recipient.device._tag === "WebPush") {
            return subscriptions.remove({
              endpoint: recipient.device.subscription.endpoint,
              sessionHash: recipient.sessionHash,
              subscriptionRevision: rev,
              destinationSha256: recipient.destinationSha256,
            })
          }
          return subscriptions.remove({
            deviceKey: recipient.device.device.deviceKey,
            relayToken: recipient.device.device.relayToken,
            sessionHash: recipient.sessionHash,
            subscriptionRevision: rev,
            destinationSha256: recipient.destinationSha256,
          })
        },
        listSecurityRecipients: (nowMs) =>
          subscriptions.listSecurityNoticeRecipientsAt(nowMs).pipe(
            Effect.map((rows): ReadonlyArray<SecurityNoticeDeviceRecipient> =>
              rows.map((row): SecurityNoticeDeviceRecipient =>
                row.device._tag === "WebPush"
                  ? {
                      _tag: "WebPush",
                      subscription: row.device.subscription,
                      destinationSha256: row.destinationSha256,
                      sessionHash: row.sessionHash,
                      subscriptionRevision: row.subscriptionRevision,
                    }
                  : { _tag: "Apns", device: row.device.device },
              ),
            ),
          ),
        removeGoneSecurityWebPush: (target) => subscriptions.removeGoneSecurityWebPush(target),
      })
    }),
  )
}

/**
 * Optional fail-closed policy service for integrated production wiring: when
 * `requireAuthority` is `true`, missing `OrdinaryNotifyLocalSeam` fails closed
 * (`authority_unavailable`) instead of falling back to the legacy sender.
 */
export class OrdinaryNotifyPolicy extends Context.Service<
  OrdinaryNotifyPolicy,
  { readonly requireAuthority: boolean }
>()("@scro/web/server/notify/notifier/OrdinaryNotifyPolicy") {
  static readonly failClosed = Layer.succeed(OrdinaryNotifyPolicy, OrdinaryNotifyPolicy.of({ requireAuthority: true }))
}

/**
 * Optional HPKE notice sealer seam; defaults to `sealNotice` from `push-relay.ts`.
 * Tests may provide a held sealer to verify expiry and local session checks run
 * after sealing, immediately before transport handoff.
 */
export class NoticeSealer extends Context.Service<
  NoticeSealer,
  { seal(deviceKey: string, json: string): Effect.Effect<string, unknown> }
>()("@scro/web/server/notify/notifier/NoticeSealer") {}

/**
 * Proxy seam for `POST {fetch_listener}/v1/devices/check-ordinary-notify`.
 */
export class OrdinaryNotifyProxySeam extends Context.Service<
  OrdinaryNotifyProxySeam,
  {
    checkOrdinaryNotify(
      request: OrdinaryNotifyCheckRequest,
    ): Effect.Effect<Option.Option<SignedOrdinaryDispatchAllow>>
  }
>()("@scro/web/server/notify/notifier/OrdinaryNotifyProxySeam") {
  static readonly layer = Layer.effect(
    OrdinaryNotifyProxySeam,
    Effect.gen(function* () {
      const config = yield* WebConfig
      const outbound = yield* OutboundFetch
      if (config.brokerFetch === undefined || config.seamSecret === undefined) {
        return OrdinaryNotifyProxySeam.of({
          checkOrdinaryNotify: () => Effect.succeed(Option.none()),
        })
      }
      const target = yield* fetchListenerTarget(config.brokerFetch, "/v1/devices/check-ordinary-notify").pipe(Effect.orDie)
      const secret = config.seamSecret
      return OrdinaryNotifyProxySeam.of({
        checkOrdinaryNotify: (request) =>
          Effect.tryPromise({
            try: async (signal) => {
              const init: RequestInit = {
                method: "POST",
                headers: {
                  authorization: `Bearer ${Redacted.value(secret)}`,
                  "content-type": "application/json",
                },
                body: JSON.stringify(request),
                redirect: "manual",
                signal,
              }
              const response = target._tag === "Tcp" ? await outbound.fetch(target.url.toString(), init) : await fetchProxySeam(target, init)
              if (!response.ok) return Option.none<SignedOrdinaryDispatchAllow>()
              const text = await response.text()
              return decodeSignedOrdinaryDispatchAllow(text)
            },
            catch: () => Option.none<SignedOrdinaryDispatchAllow>(),
          }).pipe(
            Effect.timeout(sendTimeoutMillis),
            Effect.catchCause(() => Effect.succeed(Option.none<SignedOrdinaryDispatchAllow>())),
          ),
      })
    }),
  )

  /** Typed seam adapter delegating `check-ordinary-notify` through `ProxyDevices`. */
  static readonly fromProxyDevices = Layer.effect(
    OrdinaryNotifyProxySeam,
    Effect.gen(function* () {
      const proxy = yield* ProxyDevices
      return OrdinaryNotifyProxySeam.of({
        checkOrdinaryNotify: (request) =>
          proxy.checkOrdinaryNotify(request).pipe(
            Effect.map((allow) => Option.some<SignedOrdinaryDispatchAllow>(allow)),
            Effect.catchCause(() => Effect.succeed(Option.none<SignedOrdinaryDispatchAllow>())),
          ),
      })
    }),
  )
}

/**
 * Records that a notice named the approvals and proposals among `waits`
 * (`notified_at`), so a start announces only those no notice named
 * (`start-notices.ts`, C264).
 */
export const markNotified = (waits: ReadonlyArray<string>) =>
  Effect.gen(function* () {
    const sql = yield* SqlClient.SqlClient
    const now = yield* Clock.currentTimeMillis
    const named = (prefix: string) => waits.flatMap((id) => (id.startsWith(prefix) ? [id.slice(prefix.length)] : []))
    yield* Effect.forEach(named("approval:"), (id) => sql`UPDATE approvals SET notified_at = ${now} WHERE id = ${id} AND notified_at IS NULL`, {
      discard: true,
    })
    yield* Effect.forEach(named("proposal:"), (id) => sql`UPDATE proposals SET notified_at = ${now} WHERE id = ${id} AND notified_at IS NULL`, {
      discard: true,
    })
  }).pipe(Effect.orDie)

/** The HTTP client notifications go out through. Tests swap it. */
export class OutboundFetch extends Context.Service<
  OutboundFetch,
  { fetch(url: string, init: RequestInit): Promise<Response> }
>()("@scro/web/server/notify/notifier/OutboundFetch") {
  static readonly layer = Layer.succeed(OutboundFetch, OutboundFetch.of({ fetch: (url, init) => globalThis.fetch(url, init) }))
}

const sendTimeoutMillis = 5000

/**
 * A notice title as an ntfy `Title` header. A header value holds bytes, so a
 * title with a character outside printable ASCII, such as the typographic
 * apostrophe of a token label typed on a phone, goes as an RFC 2047 encoded
 * word, which ntfy decodes; a plain one goes as it is.
 */
export const ntfyTitle = (title: string) =>
  /^[\x20-\x7e]*$/.test(title) ? title : `=?UTF-8?B?${Buffer.from(title, "utf8").toString("base64")}?=`

const TableInfoRow = Schema.Struct({ name: Schema.String })

const pushSubscriptionColumns = (sql: SqlClient.SqlClient) =>
  SqlSchema.findAll({
    Request: Schema.Void,
    Result: TableInfoRow,
    execute: () => sql`PRAGMA table_info(push_subscriptions)`,
  })().pipe(
    Effect.map((rows) => new Set(rows.map((r) => r.name))),
    Effect.orDie,
  )

const SecurityDeviceRowBase = Schema.Struct({
  endpoint: Schema.NullOr(Schema.String),
  p256dh: Schema.NullOr(Schema.String),
  auth: Schema.NullOr(Schema.String),
  device_key: Schema.NullOr(Schema.String),
  relay_token: Schema.NullOr(Schema.String),
  relay_expires_at: Schema.NullOr(Schema.Number),
  session_hash: Schema.String,
})

const SecurityDeviceRowVersioned = Schema.Struct({
  ...SecurityDeviceRowBase.fields,
  subscription_revision: Schema.NullOr(Schema.String),
})

const securityRecipientFromRow = (
  row: typeof SecurityDeviceRowVersioned.Type,
): ReadonlyArray<SecurityNoticeRecipient> => {
  if (row.endpoint !== null && row.p256dh !== null && row.auth !== null) {
    const subscription: PushSubscriptionJson = {
      endpoint: row.endpoint,
      keys: { p256dh: row.p256dh, auth: row.auth },
    }
    return [
      {
        _tag: "WebPush",
        subscription,
        destinationSha256: destinationSha256({ _tag: "WebPush", subscription }),
        sessionHash: row.session_hash,
        subscriptionRevision: row.subscription_revision ?? undefined,
      },
    ]
  }
  if (row.device_key !== null && row.relay_token !== null && row.relay_expires_at !== null) {
    return [
      {
        _tag: "Apns",
        device: {
          deviceKey: row.device_key,
          relayToken: row.relay_token,
          relayExpiresAt: row.relay_expires_at,
        },
      },
    ]
  }
  return []
}

const nonStagedSql = (sql: SqlClient.SqlClient, cols: ReadonlySet<string>) =>
  cols.has("status")
    ? sql`status != 'staged'`
    : cols.has("staged_row_id")
      ? sql`staged_row_id IS NULL`
      : sql`1 = 1`

const legacyNoticeSql = (sql: SqlClient.SqlClient, cols: ReadonlySet<string>) =>
  cols.has("notice_version") ? sql`notice_version = 0` : sql`1 = 1`

/**
 * Reads retained security-notice device recipients (`WebPush` + `Apns`) from
 * `OrdinaryNotifyLocalSeam` when provided, or atomically from the same
 * `push_subscriptions` SQLite row (pruning C272-expired non-staged legacy rows
 * first, excluding staged Class 2 and signed v1 rows on migrated tables, and
 * capturing `session_hash` + `subscription_revision` whenever the column exists).
 */
export const readSecurityNoticeDevices = (
  sql: SqlClient.SqlClient,
  nowMs: number,
  localOrdinarySeam: Option.Option<OrdinaryNotifyLocalSeamShape>,
): Effect.Effect<ReadonlyArray<SecurityNoticeRecipient>> => {
  if (Option.isSome(localOrdinarySeam)) {
    return localOrdinarySeam.value.listSecurityRecipients(nowMs)
  }
  return Effect.gen(function* () {
    const cols = yield* pushSubscriptionColumns(sql)
    const nonStaged = nonStagedSql(sql, cols)
    const legacyNotice = legacyNoticeSql(sql, cols)
    yield* sql`DELETE FROM push_subscriptions
               WHERE ${nonStaged}
                 AND ${legacyNotice}
                 AND (seen_at <= ${nowMs - pushSubscriptionIdleMillis}
                      OR passkey_gone_at <= ${nowMs - passkeyGoneAlertsMillis})`
    if (cols.has("subscription_revision")) {
      const rows = yield* SqlSchema.findAll({
        Request: Schema.Void,
        Result: SecurityDeviceRowVersioned,
        execute: () =>
          sql`SELECT endpoint, p256dh, auth, device_key, relay_token, relay_expires_at,
                     session_hash, CAST(subscription_revision AS TEXT) AS subscription_revision
              FROM push_subscriptions
              WHERE ${nonStaged}
                AND ${legacyNotice}
              ORDER BY created_at`,
      })()
      return rows.flatMap(securityRecipientFromRow)
    }
    const rows = yield* SqlSchema.findAll({
      Request: Schema.Void,
      Result: SecurityDeviceRowBase,
      execute: () =>
        sql`SELECT endpoint, p256dh, auth, device_key, relay_token, relay_expires_at,
                   session_hash
            FROM push_subscriptions
            WHERE ${nonStaged}
              AND ${legacyNotice}
            ORDER BY created_at`,
    })()
    return rows.flatMap((row) => securityRecipientFromRow({ ...row, subscription_revision: null }))
  }).pipe(sql.withTransaction, Effect.orDie)
}

/** Prepared channel plaintext + hash for one ordinary recipient prior to authorization. */
interface PreparedOrdinaryRecipient {
  readonly candidate: BoundOrdinaryRecipient
  readonly plaintextJson: string
  readonly payloadSha256: string
}

/** Prepared outbound HTTP request ready to hand to transport right after the final local read. */
type PreparedWireRequest =
  | { readonly kind: "WebPush"; readonly url: string; readonly init: RequestInit }
  | { readonly kind: "Apns"; readonly url: string; readonly init: RequestInit; readonly device: ApnsDevice }

/**
 * Notifies the approver devices. Ordinary notices never fail: a lost
 * notification costs no request, since the waiting list shows what waits
 * without it (C253). Immediate security notices use `sendSecurityNotice`, which
 * returns exact per-recipient delivery outcomes without attaching `waiting`.
 */
export class Notifier extends Context.Service<
  Notifier,
  {
    notify(notice: Notice): Effect.Effect<void>
    /** This one device, whatever it mutes, and not the ntfy topic: a notice about the device itself. */
    notifyDevice(device: NotificationDevice, notice: Pick<Notice, "title" | "body" | "url">): Effect.Effect<void>
    /**
     * Sends one signed P-384 HPKE v1 alert (`purpose: "alert"`, omitting
     * `waiting`) to a single v1 registration without filtering by mutes.
     * Returns the relay outcome, or `undefined` if refused before transport.
     */
    readonly sendSignedAlert?: (
      recipient: AlertRecipient,
      notice: Pick<Notice, "title" | "body" | "url"> & { readonly waits?: ReadonlyArray<string> },
    ) => Effect.Effect<RelayOutcome | undefined>
    /**
     * Sends one minimal security notice to one recipient without `waiting`,
     * returning `"acked"` only on HTTP 2xx, `"gone"` on permanent unregistration,
     * and `"retryable_error"` otherwise.
     */
    readonly sendSecurityNotice?: (
      recipient: SecurityNoticeRecipient,
      payload: SecurityNoticePayload,
    ) => Effect.Effect<SecurityDeliveryOutcome>
  }
>()(
  "@scro/web/server/notify/notifier/Notifier",
) {
  /**
   * Web Push to every subscribed browser, the push relay to every APNs device
   * when `SCRO_GATE_PUSH_RELAY_URL` is set, and the ntfy topic when
   * `SCRO_GATE_NTFY_URL` is set.
   */
  static readonly layer = Layer.effect(
    Notifier,
    Effect.gen(function* () {
      const config = yield* WebConfig
      const vapid = yield* VapidKeys
      const subscriptions = yield* PushSubscriptions
      const outbound = yield* OutboundFetch
      const sql = yield* SqlClient.SqlClient
      const reads = yield* ProxyReads
      const frozen = yield* FrozenBranches
      const localOrdinarySeam = yield* Effect.serviceOption(OrdinaryNotifyLocalSeam)
      const proxyOrdinarySeam = yield* Effect.serviceOption(OrdinaryNotifyProxySeam)
      const ordinaryPolicy = yield* Effect.serviceOption(OrdinaryNotifyPolicy)
      const noticeSealer = yield* Effect.serviceOption(NoticeSealer)
      const signedNoticeStore = yield* Effect.serviceOption(SignedNoticeStore)
      const noticeFence = yield* Effect.serviceOption(NoticeFence)
      const subject = config.origin.startsWith("https:") ? config.origin : "mailto:scro@localhost"

      const sealForApns = (deviceKey: string, json: string) =>
        Option.isSome(noticeSealer)
          ? noticeSealer.value.seal(deviceKey, json)
          : Effect.tryPromise({ try: () => sealNotice(deviceKey, json), catch: (cause) => cause })

      const post = (url: string, init: RequestInit) =>
        Effect.tryPromise({
          try: (signal) => outbound.fetch(url, { ...init, signal }),
          catch: (cause) => cause,
        }).pipe(Effect.timeout(sendTimeoutMillis))

      const buildWebPushRequest = (subscription: PushSubscriptionJson, payloadJson: string) => {
        const details = generateRequestDetails(subscription, payloadJson, {
          vapidDetails: { subject, publicKey: vapid.publicKey, privateKey: Redacted.value(vapid.privateKey) },
          TTL: noticeTtlSeconds,
          contentEncoding: "aes128gcm",
          urgency: "high",
        })
        return {
          url: details.endpoint,
          init: {
            method: details.method,
            headers: details.headers,
            body: new Uint8Array(details.body),
          } satisfies RequestInit,
        }
      }

      const sendPreparedWebPush = (
        request: { readonly url: string; readonly init: RequestInit },
        onGone: () => Effect.Effect<void>,
      ): Effect.Effect<SecurityDeliveryOutcome> =>
        Effect.gen(function* () {
          const response = yield* post(request.url, request.init)
          if (response.status === 404 || response.status === 410) {
            yield* onGone()
            return "gone" satisfies SecurityDeliveryOutcome
          }
          if (response.ok) return "acked" satisfies SecurityDeliveryOutcome
          yield* Effect.logWarning(`Web Push answered ${response.status}`)
          return "retryable_error" satisfies SecurityDeliveryOutcome
        }).pipe(
          Effect.catchCause(() =>
            Effect.logWarning("Web Push delivery failed").pipe(Effect.as<SecurityDeliveryOutcome>("retryable_error")),
          ),
        )

      const pushWithOutcome = (
        subscription: PushSubscriptionJson,
        payload: string,
        onGone: () => Effect.Effect<void>,
      ): Effect.Effect<SecurityDeliveryOutcome> =>
        Effect.try({
          try: () => buildWebPushRequest(subscription, payload),
          catch: (cause) => cause,
        }).pipe(
          Effect.flatMap((request) => sendPreparedWebPush(request, onGone)),
          Effect.catchCause(() =>
            Effect.logWarning("Web Push delivery failed").pipe(Effect.as<SecurityDeliveryOutcome>("retryable_error")),
          ),
        )

      const removeGuardedWebPushInSql = (
        subscription: PushSubscriptionJson,
        sessionHash: string | undefined,
        subscriptionRevision: string | undefined,
      ) =>
        Effect.gen(function* () {
          const cols = yield* pushSubscriptionColumns(sql)
          const nonStaged = nonStagedSql(sql, cols)
          if (cols.has("subscription_revision")) {
            if (sessionHash === undefined || subscriptionRevision === undefined) {
              yield* Effect.logWarning(
                "Web Push 410 cleanup skipped: versioned push_subscriptions requires session_hash and subscription_revision",
              )
              return
            }
            const destMatch = cols.has("destination_sha256")
              ? sql`(destination_sha256 IS NULL OR destination_sha256 = ${destinationSha256({ _tag: "WebPush", subscription })})`
              : sql`1 = 1`
            yield* sql`DELETE FROM push_subscriptions
                       WHERE ${nonStaged}
                         AND endpoint = ${subscription.endpoint}
                         AND p256dh = ${subscription.keys.p256dh}
                         AND auth = ${subscription.keys.auth}
                         AND session_hash = ${sessionHash}
                         AND CAST(subscription_revision AS TEXT) = ${subscriptionRevision}
                         AND ${destMatch}`
            return
          }
          if (sessionHash === undefined) {
            yield* sql`DELETE FROM push_subscriptions
                       WHERE ${nonStaged}
                         AND endpoint = ${subscription.endpoint}
                         AND p256dh = ${subscription.keys.p256dh}
                         AND auth = ${subscription.keys.auth}`
            return
          }
          yield* sql`DELETE FROM push_subscriptions
                     WHERE ${nonStaged}
                       AND endpoint = ${subscription.endpoint}
                       AND p256dh = ${subscription.keys.p256dh}
                       AND auth = ${subscription.keys.auth}
                       AND session_hash = ${sessionHash}`
        }).pipe(Effect.asVoid, Effect.orDie)

      const removeGuardedApnsInSql = (device: ApnsDevice) =>
        Effect.gen(function* () {
          const cols = yield* pushSubscriptionColumns(sql)
          if (cols.has("status") || cols.has("staged_row_id")) {
            const nonStaged = nonStagedSql(sql, cols)
            const legacyNotice = legacyNoticeSql(sql, cols)
            yield* sql`DELETE FROM push_subscriptions
                       WHERE ${nonStaged}
                         AND ${legacyNotice}
                         AND device_key = ${device.deviceKey}
                         AND relay_token = ${device.relayToken}`
            return
          }
          yield* subscriptions.remove({ deviceKey: device.deviceKey, relayToken: device.relayToken })
        }).pipe(Effect.asVoid, Effect.orDie)

      const push = (subscription: PushSubscriptionJson, payload: string) =>
        pushWithOutcome(subscription, payload, () => subscriptions.remove({ endpoint: subscription.endpoint })).pipe(
          Effect.asVoid,
        )

      const sendPreparedApns = (
        relayUrl: string,
        request: { readonly url: string; readonly init: RequestInit },
        onUnregistered: () => Effect.Effect<void>,
      ): Effect.Effect<RelayOutcome> =>
        Effect.gen(function* () {
          const response = yield* post(request.url, request.init).pipe(
            Effect.catchCause((cause) =>
              Effect.logWarning(`the push relay ${relayUrl} did not answer, so this notice did not reach the scro app`, cause).pipe(
                Effect.as(undefined),
              ),
            ),
          )
          if (response === undefined) return "unreachable" satisfies RelayOutcome
          const outcome = yield* relayOutcome(response).pipe(Effect.timeout(sendTimeoutMillis))
          if (outcome === "unregistered") yield* onUnregistered()
          return outcome
        }).pipe(Effect.catchCause((cause) => Effect.logWarning("notification failed", cause).pipe(Effect.as<RelayOutcome>("other"))))

      const countRelayFailure = (outcome: RelayOutcome | undefined) =>
        outcome === undefined || outcome === "sent" ? Effect.void : countUsage("push_relay_failures", outcome)

      // The relay token's expiry, or the relay's 403, makes it `expired`: the app registers a new one when it next opens.
      const relay = (relayUrl: string, device: ApnsDevice, payload: PushPayload, level: RelayLevel) =>
        Effect.gen(function* () {
          if (device.relayExpiresAt * 1000 <= (yield* Clock.currentTimeMillis)) return "expired" satisfies RelayOutcome
          const json = noticeJson(payload)
          if (json === undefined) {
            yield* Effect.logWarning("a notice is too long to seal for the scro app")
            return "other" satisfies RelayOutcome
          }
          const notice = yield* sealForApns(device.deviceKey, json)
          const request = sendRequest(relayUrl, device, notice, level)
          // APNs forgot this device; so do we, unless the app registered a new relay token since this send began
          // (never deleting staged Class 2 registrations on migrated tables).
          return yield* sendPreparedApns(relayUrl, request, () => removeGuardedApnsInSql(device))
        }).pipe(
          Effect.catchCause((cause) => Effect.logWarning("notification failed", cause).pipe(Effect.as<RelayOutcome>("other"))),
          Effect.tap(countRelayFailure),
        )

      /** Sends to each device at once; counts the APNs devices whose relay token expired, never naming one. */
      const sendAll = (devices: ReadonlyArray<NotificationDevice>, payload: PushPayload, level: RelayLevel) =>
        Effect.forEach(
          devices,
          (device): Effect.Effect<RelayOutcome | undefined> =>
            device._tag === "WebPush"
              ? quietly(push(device.subscription, JSON.stringify(payload))).pipe(Effect.as(undefined))
              : config.pushRelayUrl === undefined
                ? Effect.succeed(undefined)
                : relay(config.pushRelayUrl, device.device, payload, level),
          { concurrency: "unbounded" },
        ).pipe(
          Effect.flatMap((outcomes) => {
            const expired = outcomes.filter((outcome) => outcome === "expired").length
            return expired === 0
              ? Effect.void
              : Effect.logWarning(`push relay: ${expired} APNs device(s) hold an expired relay token; each gets a new one when the scro app opens`)
          }),
        )

      const ntfyAuth = config.ntfyToken === undefined ? {} : { Authorization: `Bearer ${Redacted.value(config.ntfyToken)}` }
      const ntfyWithOutcome = (url: string, title: string, body: string, click: string): Effect.Effect<SecurityDeliveryOutcome> =>
        post(url, {
          method: "POST",
          headers: { Title: ntfyTitle(title), Click: click, Tags: "lock", ...ntfyAuth },
          body,
        }).pipe(
          Effect.flatMap((response) => {
            if (response.ok) return Effect.succeed<SecurityDeliveryOutcome>("acked")
            return Effect.logWarning(`ntfy answered ${response.status}`).pipe(
              Effect.as<SecurityDeliveryOutcome>("retryable_error"),
            )
          }),
          Effect.catchCause(() =>
            Effect.logWarning("ntfy delivery failed").pipe(Effect.as<SecurityDeliveryOutcome>("retryable_error")),
          ),
        )

      const ntfy = (url: string, notice: Notice) =>
        ntfyWithOutcome(url, (notice.ntfy ?? notice).title, (notice.ntfy ?? notice).body, notice.url).pipe(Effect.asVoid)

      const quietly = <E, R>(effect: Effect.Effect<void, E, R>) =>
        effect.pipe(Effect.catchCause((cause) => Effect.logWarning("notification failed", cause)))

      // Every ordinary push carries the waiting list's count and ids, for the badge and the sweep (C263).
      const payloadOf = (notice: Pick<Notice, "title" | "body" | "url" | "waits">) =>
        waitingSummary.pipe(
          Effect.provideService(SqlClient.SqlClient, sql),
          Effect.provideService(ProxyReads, reads),
          Effect.provideService(FrozenBranches, frozen),
          Effect.catchCause(() => Effect.succeed(undefined)),
          // The device needs only what it shows and sweeps.
          Effect.map((waiting): PushPayload => ({ title: notice.title, body: notice.body, url: notice.url, waits: notice.waits, waiting })),
        )

      const resolveAuthorityMode = (): Effect.Effect<OrdinaryNotifyAuthorityMode> => {
        if (Option.isSome(localOrdinarySeam)) {
          return localOrdinarySeam.value.authorityMode.pipe(
            Effect.catchCause(() =>
              Effect.succeed<OrdinaryNotifyAuthorityMode>({ _tag: "Fenced", reason: "authority_unavailable" }),
            ),
          )
        }
        const failClosed = Option.isSome(ordinaryPolicy) && ordinaryPolicy.value.requireAuthority
        return Effect.succeed<OrdinaryNotifyAuthorityMode>(
          failClosed ? { _tag: "Fenced", reason: "authority_unavailable" } : { _tag: "Staged" },
        )
      }

      /**
       * Enforced ordinary-notification dispatch guard:
       * 1. Prepares the exact final plaintext bytes per channel (`JSON.stringify`
       *    for Web Push; `noticeJson` for APNs so trimmed/partial APNs payloads
       *    authorize the exact sealed plaintext digest, and over-budget APNs skip).
       * 2. Groups authorization by exact `payload_sha256` and calls
       *    `POST /v1/devices/check-ordinary-notify` -> verifies `OrdinaryDispatchAllow`
       *    (`15 s` TTL) and applies guarded `ordinary_eligible = 0` deactivation.
       * 3. Completes ALL crypto/sealing (`generateRequestDetails` / `sealNotice`)
       *    and builds the exact wire request BEFORE the final local SQLite reread
       *    and `expires_at_s` check immediately preceding the provider POST socket.
       */
      const dispatchEnforcedCandidates = (
        candidates: ReadonlyArray<BoundOrdinaryRecipient>,
        payload: PushPayload,
        level: RelayLevel,
        localSeam: OrdinaryNotifyLocalSeamShape,
        enforced: { readonly vaultId: string; readonly enforcementGeneration: string },
        kind?: NoticeKind,
      ): Effect.Effect<{ readonly handedToTransport: number; readonly allResolved: boolean }> =>
        Effect.gen(function* () {
          if (candidates.length === 0) return { handedToTransport: 0, allResolved: true }
          if (Option.isNone(proxyOrdinarySeam) || config.seamSecret === undefined) {
            yield* Effect.logWarning("ordinary notification refused: proxy ordinary-notify seam unavailable")
            return { handedToTransport: 0, allResolved: false }
          }

          const prepareNow = yield* Clock.currentTimeMillis
          const wpPlaintext = JSON.stringify(payload)
          const wpDigest = createHash("sha256").update(wpPlaintext, "utf8").digest("hex")
          const apnsPlaintext = noticeJson(payload)
          const apnsDigest =
            apnsPlaintext === undefined ? undefined : createHash("sha256").update(apnsPlaintext, "utf8").digest("hex")

          let expiredCount = 0
          let tooLongLogged = false
          const groups = new Map<string, Array<PreparedOrdinaryRecipient>>()

          for (const candidate of candidates) {
            if (candidate.device._tag === "WebPush") {
              const bucket = groups.get(wpDigest) ?? []
              bucket.push({ candidate, plaintextJson: wpPlaintext, payloadSha256: wpDigest })
              groups.set(wpDigest, bucket)
              continue
            }
            if (config.pushRelayUrl === undefined) continue
            if (candidate.device.device.relayExpiresAt * 1000 <= prepareNow) {
              expiredCount += 1
              continue
            }
            if (apnsPlaintext === undefined || apnsDigest === undefined) {
              if (!tooLongLogged) {
                tooLongLogged = true
                yield* Effect.logWarning("a notice is too long to seal for the scro app")
              }
              continue
            }
            const bucket = groups.get(apnsDigest) ?? []
            bucket.push({ candidate, plaintextJson: apnsPlaintext, payloadSha256: apnsDigest })
            groups.set(apnsDigest, bucket)
          }

          if (groups.size === 0) {
            if (expiredCount > 0) {
              yield* Effect.logWarning(`push relay: ${expiredCount} APNs device(s) hold an expired relay token; each gets a new one when the scro app opens`)
            }
            return { handedToTransport: 0, allResolved: true }
          }

          const seamSecret = Redacted.value(config.seamSecret)
          let verifiedBatches = 0
          let authorizedTotal = 0
          let handedToTransport = 0

          for (const [payloadSha256, preparedGroup] of groups) {
            const dispatchBatchId = yield* randomBase64Url(16)
            const notificationId = `ntf_${yield* randomBase64Url(12)}`
            const request: OrdinaryNotifyCheckRequest = {
              vault_id: enforced.vaultId,
              dispatch_batch_id: dispatchBatchId,
              enforcement_generation: enforced.enforcementGeneration,
              notification_id: notificationId,
              payload_sha256: payloadSha256,
              recipients: preparedGroup.map(({ candidate }) => ({
                subscription_id: candidate.subscriptionId,
                subscription_revision: candidate.subscriptionRevision,
                destination_sha256: candidate.destinationSha256,
                device_id: candidate.deviceId,
                passkey_id: candidate.passkeyId,
                session_binding_id: candidate.sessionBindingId,
                session_hash: candidate.sessionHash,
                device_revocation_version: candidate.deviceRevocationVersion,
                global_signout_epoch: candidate.globalSignoutEpoch,
              })),
            }

            const checked = yield* proxyOrdinarySeam.value.checkOrdinaryNotify(request)
            if (Option.isNone(checked)) {
              yield* Effect.logWarning("ordinary notification refused: check-ordinary-notify returned no permit")
              continue
            }

            const allow = checked.value
            const verifyNow = yield* Clock.currentTimeMillis
            const verified = verifyOrdinaryDispatchAllow(
              allow,
              {
                vaultId: enforced.vaultId,
                enforcementGeneration: enforced.enforcementGeneration,
                dispatchBatchId,
                notificationId,
                payloadSha256,
              },
              seamSecret,
              verifyNow,
            )
            if (!verified.ok) {
              yield* Effect.logWarning(`ordinary notification refused: ${verified.reason}`)
              continue
            }
            verifiedBatches += 1
            authorizedTotal += allow.authorized_recipients.length

            const bySubId = new Map(preparedGroup.map((entry) => [entry.candidate.subscriptionId, entry]))
            // Guarded stale deactivation: only deactivates the exact rejected `(subscription_id, session_hash, subscription_revision)`.
            yield* Effect.forEach(
              allow.rejected_recipients,
              (rejected) => {
                const entry = bySubId.get(rejected.subscription_id)
                if (entry === undefined) return Effect.void
                return localSeam.deactivateStaleOrdinary({
                  subscriptionId: entry.candidate.subscriptionId,
                  sessionHash: entry.candidate.sessionHash,
                  subscriptionRevision: entry.candidate.subscriptionRevision,
                })
              },
              { discard: true },
            )

            const expiresAtS = BigInt(allow.expires_at_s)
            const outcomes = yield* Effect.forEach(
              allow.authorized_recipients,
              (authorized): Effect.Effect<RelayOutcome | undefined> =>
                Effect.gen(function* () {
                  const entry = bySubId.get(authorized.subscription_id)
                  if (entry === undefined) return undefined
                  const { candidate, plaintextJson } = entry
                  if (
                    candidate.subscriptionRevision !== authorized.subscription_revision ||
                    candidate.destinationSha256 !== authorized.destination_sha256 ||
                    candidate.deviceId !== authorized.device_id ||
                    candidate.passkeyId !== authorized.passkey_id ||
                    candidate.sessionBindingId !== authorized.session_binding_id ||
                    candidate.sessionHash !== authorized.session_hash ||
                    candidate.deviceRevocationVersion !== authorized.device_revocation_version ||
                    candidate.globalSignoutEpoch !== allow.global_signout_epoch ||
                    destinationSha256(candidate.device) !== authorized.destination_sha256
                  ) {
                    return undefined
                  }

                  // Complete ALL crypto/sealing and wire-request construction BEFORE the final local read and expiry check.
                  let wireRequest: PreparedWireRequest | undefined
                  if (candidate.device._tag === "WebPush") {
                    const sub = candidate.device.subscription
                    wireRequest = yield* Effect.try({
                      try: (): PreparedWireRequest => ({ kind: "WebPush", ...buildWebPushRequest(sub, plaintextJson) }),
                      catch: (cause) => cause,
                    }).pipe(Effect.catchCause(() => Effect.succeed(undefined)))
                  } else if (config.pushRelayUrl !== undefined) {
                    const relayUrl = config.pushRelayUrl
                    const apnsDevice = candidate.device.device
                    wireRequest = yield* sealForApns(apnsDevice.deviceKey, plaintextJson).pipe(
                      Effect.map((sealed): PreparedWireRequest => ({
                        kind: "Apns",
                        ...sendRequest(relayUrl, apnsDevice, sealed, level),
                        device: apnsDevice,
                      })),
                      Effect.catchCause(() => Effect.succeed(undefined)),
                    )
                  }

                  if (wireRequest === undefined) return undefined

                  // Final pre-transmit boundary: local SQLite reread + 15 s permit expiry + APNs relay-token expiry immediately before provider POST.
                  const preTransmitNow = yield* Clock.currentTimeMillis
                  if (BigInt(Math.floor(preTransmitNow / 1000)) >= expiresAtS) {
                    yield* Effect.logWarning("ordinary notification skipped: dispatch_allow_expired before transmit")
                    return undefined
                  }
                  const localRecheck = yield* localSeam.recheckBeforeTransmit(candidate, preTransmitNow, kind)
                  if (localRecheck !== "ok") {
                    yield* Effect.logWarning(`ordinary notification skipped before transmit: ${localRecheck}`)
                    return undefined
                  }
                  const handoffNow = yield* Clock.currentTimeMillis
                  if (BigInt(Math.floor(handoffNow / 1000)) >= expiresAtS) {
                    yield* Effect.logWarning("ordinary notification skipped: dispatch_allow_expired at transport handoff")
                    return undefined
                  }

                  if (wireRequest.kind === "WebPush") {
                    handedToTransport += 1
                    yield* sendPreparedWebPush(wireRequest, () => localSeam.removeGoneGuarded(candidate))
                    return undefined
                  }
                  if (wireRequest.device.relayExpiresAt * 1000 <= handoffNow) {
                    return "expired" satisfies RelayOutcome
                  }
                  if (config.pushRelayUrl === undefined) return undefined
                  handedToTransport += 1
                  return yield* sendPreparedApns(config.pushRelayUrl, wireRequest, () =>
                    localSeam.removeGoneGuarded(candidate),
                  )
                }).pipe(Effect.tap(countRelayFailure)),
              { concurrency: "unbounded" },
            )
            expiredCount += outcomes.filter((outcome) => outcome === "expired").length
          }

          if (expiredCount > 0) {
            yield* Effect.logWarning(`push relay: ${expiredCount} APNs device(s) hold an expired relay token; each gets a new one when the scro app opens`)
          }
          // Preserve startNotices catch-up when no send reached transport and either any digest batch
          // remained unresolved/invalid or every authorized send was refused before transport.
          // Treat zero authorized recipients as terminal only once every applicable batch resolved cleanly.
          return {
            handedToTransport,
            allResolved: verifiedBatches === groups.size && authorizedTotal === 0,
          }
        })

      const loadReadySignedAlertContext = (
        store: typeof SignedNoticeStore.Service,
        fence: typeof NoticeFence.Service,
      ) =>
        Effect.gen(function* () {
          const fenceState = yield* fence.current
          if (fenceState._tag !== "Ready") {
            const hasV1 = yield* store.hasActiveV1AlertRecipients
            if (hasV1) {
              yield* Effect.logWarning(`signed alert refused: notice fence ${fenceState._tag}`)
            }
            return { ready: false as const, allResolved: !hasV1 }
          }
          const activeOpt = yield* store.loadActiveKey
          if (
            Option.isNone(activeOpt) ||
            activeOpt.value.launchGeneration !== fenceState.launchGeneration ||
            activeOpt.value.namespace !== fenceState.namespace
          ) {
            const hasV1 = yield* store.hasActiveV1AlertRecipients
            if (hasV1) {
              yield* Effect.logWarning("signed alert refused: active P-384 signing key unavailable or mismatched")
            }
            return { ready: false as const, allResolved: !hasV1 }
          }
          return { ready: true as const, active: activeOpt.value }
        })

      const sendSignedAlertTargets = (input: {
        readonly recipients: ReadonlyArray<AlertRecipient>
        readonly plaintextJson: string
        readonly frameRevision: bigint
        readonly level: RelayLevel
        readonly mode: OrdinaryNotifyAuthorityMode
        readonly active: {
          readonly namespace: string
          readonly epoch: bigint
          readonly keyId: string
          readonly privateKey: Parameters<typeof sealSignedAlertFrame>[0]["signingPrivateKey"]
          readonly launchGeneration: string
        }
        readonly store: typeof SignedNoticeStore.Service
        readonly fence: typeof NoticeFence.Service
        readonly relayUrl: string
      }): Effect.Effect<{
        readonly handedToTransport: number
        readonly allResolved: boolean
        readonly outcomes: ReadonlyArray<{ readonly recipient: AlertRecipient; readonly outcome: RelayOutcome | undefined }>
      }> =>
        Effect.gen(function* () {
          const { recipients, plaintextJson, frameRevision, level, mode, active, store, fence, relayUrl } = input
          let targets: Array<{ readonly recipient: AlertRecipient; readonly dispatchExpiresAtS?: bigint }>
          if (mode._tag === "Enforced") {
            if (
              Option.isNone(proxyOrdinarySeam) ||
              Option.isNone(localOrdinarySeam) ||
              config.seamSecret === undefined
            ) {
              yield* Effect.logWarning("signed alert refused: proxy ordinary-notify seam unavailable")
              return { handedToTransport: 0, allResolved: false, outcomes: [] }
            }
            const validCandidates: Array<AlertRecipient> = []
            for (const recipient of recipients) {
              if (recipient.deviceId === null || recipient.sessionBindingId === null) continue
              let expectedDestSha: string
              try {
                expectedDestSha = apnsV1DestinationSha256({
                  recipientPublicKey: recipient.recipientPublicKey,
                  relayToken: recipient.relayToken,
                  pairingId: recipient.pairingId,
                  namespace: recipient.namespace,
                })
              } catch {
                continue
              }
              if (expectedDestSha !== recipient.destinationSha256) continue
              validCandidates.push(recipient)
            }
            if (validCandidates.length === 0) return { handedToTransport: 0, allResolved: true, outcomes: [] }

            const payloadSha256 = createHash("sha256").update(plaintextJson, "utf8").digest("hex")
            const dispatchBatchId = yield* randomBase64Url(16)
            const notificationId = `ntf_${yield* randomBase64Url(12)}`
            const checked = yield* proxyOrdinarySeam.value.checkOrdinaryNotify({
              vault_id: mode.vaultId,
              dispatch_batch_id: dispatchBatchId,
              enforcement_generation: mode.enforcementGeneration,
              notification_id: notificationId,
              payload_sha256: payloadSha256,
              recipients: validCandidates.map((r) => ({
                subscription_id: r.subscriptionId,
                subscription_revision: r.subscriptionRevision,
                destination_sha256: r.destinationSha256,
                device_id: r.deviceId ?? "",
                passkey_id: r.passkeyId,
                session_binding_id: r.sessionBindingId ?? "",
                session_hash: r.sessionHash,
                device_revocation_version: r.deviceRevocationVersion,
                global_signout_epoch: r.globalSignoutEpoch,
              })),
            })
            if (Option.isNone(checked)) {
              yield* Effect.logWarning("signed alert refused: check-ordinary-notify returned no permit")
              return { handedToTransport: 0, allResolved: false, outcomes: [] }
            }
            const allow = checked.value
            const verifyNow = yield* Clock.currentTimeMillis
            const verified = verifyOrdinaryDispatchAllow(
              allow,
              {
                vaultId: mode.vaultId,
                enforcementGeneration: mode.enforcementGeneration,
                dispatchBatchId,
                notificationId,
                payloadSha256,
              },
              Redacted.value(config.seamSecret),
              verifyNow,
            )
            if (!verified.ok) {
              yield* Effect.logWarning(`signed alert refused: ${verified.reason}`)
              return { handedToTransport: 0, allResolved: false, outcomes: [] }
            }

            const bySubId = new Map(validCandidates.map((r) => [r.subscriptionId, r]))
            yield* Effect.forEach(
              allow.rejected_recipients,
              (rejected) => {
                const candidate = bySubId.get(rejected.subscription_id)
                if (candidate === undefined) return Effect.void
                return localOrdinarySeam.value.deactivateStaleOrdinary({
                  subscriptionId: candidate.subscriptionId,
                  sessionHash: candidate.sessionHash,
                  subscriptionRevision: candidate.subscriptionRevision,
                })
              },
              { discard: true },
            )
            const dispatchExpiresAtS = BigInt(allow.expires_at_s)
            targets = []
            for (const authorized of allow.authorized_recipients) {
              const candidate = bySubId.get(authorized.subscription_id)
              if (candidate === undefined) continue
              if (
                candidate.subscriptionRevision !== authorized.subscription_revision ||
                candidate.destinationSha256 !== authorized.destination_sha256 ||
                candidate.deviceId !== authorized.device_id ||
                candidate.passkeyId !== authorized.passkey_id ||
                candidate.sessionBindingId !== authorized.session_binding_id ||
                candidate.sessionHash !== authorized.session_hash ||
                candidate.deviceRevocationVersion !== authorized.device_revocation_version ||
                candidate.globalSignoutEpoch !== allow.global_signout_epoch
              ) {
                continue
              }
              targets.push({ recipient: candidate, dispatchExpiresAtS })
            }
            if (targets.length === 0) return { handedToTransport: 0, allResolved: true, outcomes: [] }
          } else {
            targets = recipients.map((recipient) => ({ recipient }))
          }

          type SignedAlertSendResult = {
            readonly recipient: AlertRecipient
            readonly outcome: RelayOutcome | undefined
          }
          let handedToTransport = 0
          const outcomes = yield* Effect.forEach(
            targets,
            ({ recipient, dispatchExpiresAtS }): Effect.Effect<SignedAlertSendResult> => {
              const skipped = (outcome?: RelayOutcome): SignedAlertSendResult => ({ recipient, outcome })
              return Effect.gen(function* () {
                const seqOpt = yield* store.allocateSendSequence(recipient.registrationId, recipient.sessionHash)
                if (Option.isNone(seqOpt)) return skipped()
                const sealNowMs = yield* Clock.currentTimeMillis
                const issuedAtS = BigInt(Math.floor(sealNowMs / 1000))
                const expiresAtS = issuedAtS + defaultNoticeLifetimeS
                const sealed = yield* Effect.tryPromise({
                  try: () =>
                    sealSignedAlertFrame({
                      signingPrivateKey: active.privateKey,
                      namespace: active.namespace,
                      keyId: active.keyId,
                      recipientPublicKeyB97: recipient.recipientPublicKey,
                      epoch: active.epoch,
                      sequence: seqOpt.value,
                      revision: frameRevision,
                      issuedAtS,
                      expiresAtS,
                      plaintextJson,
                    }),
                  catch: () => new Error("signed alert sealing failed"),
                }).pipe(Effect.option)
                if (Option.isNone(sealed)) return skipped()

                // Final pre-transmit recheck: TTL in (0, 300], enforced permit unexpired,
                // live NoticeFence generation/namespace, live P-384 key, and recipient binding.
                const preTransmitMs = yield* Clock.currentTimeMillis
                const preTransmitS = BigInt(Math.floor(preTransmitMs / 1000))
                const remainingTtlS = expiresAtS - preTransmitS
                if (
                  remainingTtlS <= 0n ||
                  remainingTtlS > maxNoticeLifetimeS ||
                  (dispatchExpiresAtS !== undefined && preTransmitS >= dispatchExpiresAtS)
                ) {
                  return skipped()
                }
                const liveFence = yield* fence.current
                if (
                  liveFence._tag !== "Ready" ||
                  liveFence.launchGeneration !== active.launchGeneration ||
                  liveFence.namespace !== active.namespace
                ) {
                  return skipped()
                }
                const liveKey = yield* store.loadActiveKey
                if (
                  Option.isNone(liveKey) ||
                  liveKey.value.epoch !== active.epoch ||
                  liveKey.value.keyId !== active.keyId ||
                  liveKey.value.launchGeneration !== active.launchGeneration
                ) {
                  return skipped()
                }
                const localCheck = yield* store.recheckAlertRecipientBeforeTransmit(recipient, preTransmitMs)
                if (localCheck !== "ok") {
                  return skipped(localCheck === "token_expired" ? "expired" : undefined)
                }
                const request = sendRequest(
                  relayUrl,
                  {
                    deviceKey: recipient.recipientPublicKey,
                    relayToken: recipient.relayToken,
                    relayExpiresAt: recipient.relayExpiresAtS,
                  },
                  sealed.value,
                  level,
                )
                handedToTransport += 1
                const outcome = yield* sendPreparedApns(relayUrl, request, () =>
                  store.deactivateRegistration(recipient.registrationId, recipient.sessionHash),
                )
                return skipped(outcome)
              }).pipe(
                Effect.catchCause((cause) =>
                  Effect.logWarning("signed alert failed", cause).pipe(
                    Effect.as<SignedAlertSendResult>(skipped("other")),
                  ),
                ),
                Effect.tap(({ outcome }) => countRelayFailure(outcome)),
              )
            },
            { concurrency: "unbounded" },
          )

          const expiredCount = outcomes.filter((entry) => entry.outcome === "expired").length
          if (expiredCount > 0) {
            yield* Effect.logWarning(
              `push relay: ${expiredCount} APNs device(s) hold an expired relay token; each gets a new one when the scro app opens`,
            )
          }
          return { handedToTransport, allResolved: handedToTransport > 0, outcomes }
        })

      /**
       * Dispatches signed iOS notices v1 (`notice_version = 1`) via P-384
       * `sealSignedAlertFrame` → `POST <relay>/v1/send` (`level: "active"`).
       * Fails closed (zero v1 sends, never falling back to legacy plain push)
       * when `NoticeFence` is not `Ready`, no active P-384 signing key matches
       * the live fence generation/namespace, or enforced R21 authorization fails.
       */
      const dispatchSignedAlerts = (
        kind: NoticeKind,
        payload: PushPayload,
        mode: OrdinaryNotifyAuthorityMode,
      ): Effect.Effect<{ readonly handedToTransport: number; readonly allResolved: boolean }> =>
        Effect.gen(function* () {
          if (config.pushRelayUrl === undefined) return { handedToTransport: 0, allResolved: true }
          if (Option.isNone(signedNoticeStore) || Option.isNone(noticeFence)) {
            return { handedToTransport: 0, allResolved: true }
          }
          const relayUrl = config.pushRelayUrl
          const store = signedNoticeStore.value
          const fence = noticeFence.value

          const ctx = yield* loadReadySignedAlertContext(store, fence)
          if (!ctx.ready) return { handedToTransport: 0, allResolved: ctx.allResolved }
          const active = ctx.active
          const nowMs = yield* Clock.currentTimeMillis
          const recipients = yield* store.listAlertRecipients(active.namespace, nowMs)
          const unmuted = recipients.filter((r) => !r.muted.includes(kind))
          if (unmuted.length === 0) return { handedToTransport: 0, allResolved: true }

          const plaintextJson = buildAlertPlaintextJson({
            purpose: "alert",
            title: payload.title,
            body: payload.body,
            url: payload.url,
            waits: payload.waits ?? [],
            ...(payload.waiting === undefined ? {} : { waiting: payload.waiting }),
          })
          if (plaintextJson === undefined) {
            yield* Effect.logWarning("a notice is too long to seal for the scro app")
            return { handedToTransport: 0, allResolved: true }
          }

          const latestCap = yield* store.latestWaitingCapture
          const frameRevision = Option.isSome(latestCap) && BigInt(latestCap.value.revision) >= 1n
            ? BigInt(latestCap.value.revision)
            : 1n
          const level = relayLevel({ kind })
          const res = yield* sendSignedAlertTargets({
            recipients: unmuted,
            plaintextJson,
            frameRevision,
            level,
            mode,
            active,
            store,
            fence,
            relayUrl,
          })
          return { handedToTransport: res.handedToTransport, allResolved: res.allResolved }
        })

      const sendSignedAlert = (
        recipient: AlertRecipient,
        notice: Pick<Notice, "title" | "body" | "url"> & { readonly waits?: ReadonlyArray<string> },
      ): Effect.Effect<RelayOutcome | undefined> =>
        Effect.gen(function* () {
          if (config.pushRelayUrl === undefined) return undefined
          if (Option.isNone(signedNoticeStore) || Option.isNone(noticeFence)) return undefined
          const mode = yield* resolveAuthorityMode()
          if (mode._tag === "Fenced") {
            yield* Effect.logWarning(`signed alert refused: ${mode.reason}`)
            return undefined
          }
          const store = signedNoticeStore.value
          const fence = noticeFence.value
          const ctx = yield* loadReadySignedAlertContext(store, fence)
          if (!ctx.ready) return undefined
          if (recipient.namespace !== ctx.active.namespace) return undefined
          const plaintextJson = buildAlertPlaintextJson({
            purpose: "alert",
            title: notice.title,
            body: notice.body,
            url: notice.url,
            waits: notice.waits ?? [],
          })
          if (plaintextJson === undefined) {
            yield* Effect.logWarning("a notice is too long to seal for the scro app")
            return undefined
          }
          const latestCap = yield* store.latestWaitingCapture
          const frameRevision = Option.isSome(latestCap) && BigInt(latestCap.value.revision) >= 1n
            ? BigInt(latestCap.value.revision)
            : 1n
          const res = yield* sendSignedAlertTargets({
            recipients: [recipient],
            plaintextJson,
            frameRevision,
            level: relayLevel(undefined),
            mode,
            active: ctx.active,
            store,
            fence,
            relayUrl: config.pushRelayUrl,
          })
          return res.outcomes[0]?.outcome
        })

      const sendRetainedWebPush = (
        recipient: Extract<SecurityNoticeRecipient, { readonly _tag: "WebPush" }>,
        payloadJson: string,
      ): Effect.Effect<SecurityDeliveryOutcome> => {
        const destHash = destinationSha256({ _tag: "WebPush", subscription: recipient.subscription })
        const onGone = Option.isSome(localOrdinarySeam)
          ? () => {
              if (
                recipient.sessionHash === undefined ||
                recipient.subscriptionRevision === undefined ||
                (recipient.destinationSha256 !== undefined && recipient.destinationSha256 !== destHash)
              ) {
                return Effect.logWarning(
                  "Web Push 410 cleanup skipped: incomplete or mismatched security recipient tuple",
                )
              }
              return localOrdinarySeam.value.removeGoneSecurityWebPush({
                subscription: recipient.subscription,
                destinationSha256: destHash,
                sessionHash: recipient.sessionHash,
                subscriptionRevision: recipient.subscriptionRevision,
              })
            }
          : () => {
              if (recipient.destinationSha256 !== undefined && recipient.destinationSha256 !== destHash) {
                return Effect.logWarning("Web Push 410 cleanup skipped: mismatched destination_sha256")
              }
              return removeGuardedWebPushInSql(
                recipient.subscription,
                recipient.sessionHash,
                recipient.subscriptionRevision,
              )
            }
        return pushWithOutcome(recipient.subscription, payloadJson, onGone)
      }

      const sendSecurityNotice = (
        recipient: SecurityNoticeRecipient,
        payload: SecurityNoticePayload,
      ): Effect.Effect<SecurityDeliveryOutcome> => {
        // Minimal payload strictly omits `waiting` so forgotten/removed-passkey devices learn zero ordinary state.
        const minimal: SecurityPushPayload = {
          title: payload.title,
          body: payload.body,
          url: payload.url,
          tag: payload.tag,
          waits: [],
        }
        if (config.vault !== undefined && URL.parse(minimal.url)?.origin !== config.vault.origin) {
          return Effect.logWarning("refusing security notice: URL origin does not match pinned vault origin").pipe(
            Effect.as<SecurityDeliveryOutcome>("gone"),
          )
        }
        switch (recipient._tag) {
          case "WebPush":
            return sendRetainedWebPush(recipient, JSON.stringify(minimal))
          case "Apns":
            if (config.pushRelayUrl === undefined) return Effect.succeed("retryable_error")
            return relay(config.pushRelayUrl, recipient.device, minimal, "active").pipe(
              Effect.map((outcome): SecurityDeliveryOutcome =>
                outcome === "sent" ? "acked" : outcome === "unregistered" ? "gone" : "retryable_error",
              ),
            )
          case "Ntfy":
            return ntfyWithOutcome(
              recipient.url,
              (payload.ntfy ?? minimal).title,
              (payload.ntfy ?? minimal).body,
              minimal.url,
            )
        }
      }

      return Notifier.of({
        notifyDevice: (device, notice) =>
          Effect.gen(function* () {
            const mode = yield* resolveAuthorityMode()
            if (mode._tag === "Fenced") {
              yield* Effect.logWarning(`device notification refused: ${mode.reason}`)
              return
            }
            const payload = yield* payloadOf(notice)
            if (mode._tag === "Enforced") {
              if (Option.isNone(localOrdinarySeam)) return
              const now = yield* Clock.currentTimeMillis
              const candidate = yield* localOrdinarySeam.value.findEligibleOrdinaryByDevice(device, now)
              if (Option.isNone(candidate)) return
              yield* dispatchEnforcedCandidates([candidate.value], payload, relayLevel(undefined), localOrdinarySeam.value, mode)
              return
            }
            yield* sendAll([device], payload, relayLevel(undefined))
          }),
        notify: (notice) =>
          Effect.gen(function* () {
            // Retained security/lock alerts (`everyDevice: true`, e.g. C289 passkey changes) bypass ordinary
            // authority and mutes while preserving C272 lifecycle, and MUST omit `waiting` and sweep state.
            if (notice.everyDevice === true) {
              const retainedPayload: PushPayload = {
                title: notice.title,
                body: notice.body,
                url: notice.url,
                waits: [],
              }
              const now = yield* Clock.currentTimeMillis
              const recipients = yield* readSecurityNoticeDevices(sql, now, localOrdinarySeam)
              const sendRetained = Effect.forEach(
                recipients,
                (recipient): Effect.Effect<RelayOutcome | undefined> =>
                  recipient._tag === "WebPush"
                    ? quietly(sendRetainedWebPush(recipient, JSON.stringify(retainedPayload)).pipe(Effect.asVoid)).pipe(
                        Effect.as(undefined),
                      )
                    : recipient._tag === "Apns" && config.pushRelayUrl !== undefined
                      ? relay(config.pushRelayUrl, recipient.device, retainedPayload, relayLevel(notice))
                      : Effect.succeed(undefined),
                { concurrency: "unbounded" },
              ).pipe(
                Effect.flatMap((outcomes) => {
                  const expired = outcomes.filter((outcome) => outcome === "expired").length
                  return expired === 0
                    ? Effect.void
                    : Effect.logWarning(
                        `push relay: ${expired} APNs device(s) hold an expired relay token; each gets a new one when the scro app opens`,
                      )
                }),
              )
              yield* Effect.all(
                [sendRetained, config.ntfyUrl === undefined ? Effect.void : quietly(ntfy(config.ntfyUrl, notice))],
                { concurrency: "unbounded", discard: true },
              )
              return
            }
            const mode = yield* resolveAuthorityMode()
            if (mode._tag === "Fenced") {
              yield* Effect.logWarning(`ordinary notification refused: ${mode.reason}`)
              return
            }
            if (mode._tag === "Enforced") {
              if (Option.isNone(localOrdinarySeam)) {
                yield* Effect.logWarning("ordinary notification refused: local ordinary-notify seam unavailable")
                return
              }
              const preAuthNow = yield* Clock.currentTimeMillis
              const candidates = yield* localOrdinarySeam.value.listEligibleOrdinary(notice.kind, preAuthNow)
              if (candidates.length > 0 && (Option.isNone(proxyOrdinarySeam) || config.seamSecret === undefined)) {
                yield* Effect.logWarning("ordinary notification refused: proxy ordinary-notify seam unavailable")
                return
              }
              const payload = yield* payloadOf(notice)
              const [legacyRes, signedRes] = yield* Effect.all(
                [
                  dispatchEnforcedCandidates(
                    candidates,
                    payload,
                    relayLevel(notice),
                    localOrdinarySeam.value,
                    mode,
                    notice.kind,
                  ),
                  dispatchSignedAlerts(notice.kind, payload, mode),
                ],
                { concurrency: "unbounded" },
              )
              const dispatched =
                legacyRes.handedToTransport + signedRes.handedToTransport > 0 ||
                (legacyRes.allResolved && signedRes.allResolved)
              if (!dispatched) return
              yield* markNotified(notice.waits ?? []).pipe(
                Effect.provideService(SqlClient.SqlClient, sql),
                Effect.catchCause(() => Effect.void),
              )
              if (config.ntfyUrl !== undefined) yield* quietly(ntfy(config.ntfyUrl, notice))
              return
            }
            yield* markNotified(notice.waits ?? []).pipe(Effect.provideService(SqlClient.SqlClient, sql), Effect.catchCause(() => Effect.void))
            const payload = yield* payloadOf(notice)
            const sendDevices = Effect.flatMap(subscriptions.listFor(notice.kind), (devices) =>
              sendAll(devices, payload, relayLevel(notice)),
            )
            const sendSignedAlerts = dispatchSignedAlerts(notice.kind, payload, mode).pipe(Effect.asVoid)
            yield* Effect.all(
              [sendDevices, sendSignedAlerts, config.ntfyUrl === undefined ? Effect.void : quietly(ntfy(config.ntfyUrl, notice))],
              { concurrency: "unbounded", discard: true },
            )
          }),
        sendSignedAlert,
        sendSecurityNotice,
      })
    }),
  )

  /**
   * Production fail-closed layer: requires `OrdinaryNotifyLocalSeam` and fails
   * closed on missing, fenced, or `reset_pending` authority with zero legacy fallback.
   */
  static readonly enforcedLayer = Notifier.layer.pipe(Layer.provide(OrdinaryNotifyPolicy.failClosed))
}
