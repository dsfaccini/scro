/**
 * Immediate security notices outbox consumer (`docs/design/devices-and-notifications.md`):
 * reads `GET {fetch_listener}/v1/security-events`, persists durable cursor and
 * per-recipient delivery ledger rows (`security_notice_cursor`,
 * `security_notice_deliveries`), and dispatches minimal payloads (omitting
 * `waiting`) immediately across Web Push, APNs (`level: "active"`), and ntfy.
 *
 * Also handles best-effort zero-authority wake pokes on
 * `POST /v1/internal/security-events/wake`.
 */
import { Clock, Context, Deferred, Duration, Effect, Layer, Option, Redacted, Schema, type SchemaAST } from "effect"
import { SqlClient, SqlSchema } from "effect/sql"
import { bearerMatches } from "../authorize/authorize"
import { WebConfig } from "../config"
import { sha256Base64Url } from "../crypto"
import { fetchListenerTarget, fetchProxySeam, withSeamQuery } from "../fetch-listener"
import { readTextAtMost } from "../http"
import { UtcSeconds } from "../proxy-vault-state"
import { createNonce, withSecurityHeaders } from "../security-headers"
import { backgroundIngestPaused } from "./ingest-pause"
import { utc } from "./lock-alerts"
import {
  Notifier,
  OrdinaryNotifyLocalSeam,
  OutboundFetch,
  readSecurityNoticeDevices,
  type SecurityDeliveryOutcome,
  type SecurityNoticePayload,
  type SecurityNoticeRecipient,
} from "./notifier"

const maxInt64 = 9_223_372_036_854_775_807n

const B16 = Schema.String.check(
  Schema.isPattern(/^[A-Za-z0-9_-]{22}$/),
  Schema.makeFilter((value: string) => {
    const raw = Buffer.from(value, "base64url")
    return raw.length === 16 && raw.toString("base64url") === value ? undefined : "expected canonical B16"
  }),
)
const Hex64 = Schema.String.check(Schema.isPattern(/^[0-9a-f]{64}$/))
const DZero = Schema.String.check(
  Schema.isPattern(/^(0|[1-9][0-9]*)$/),
  Schema.makeFilter((value: string) => (BigInt(value) <= maxInt64 ? undefined : "exceeds int64")),
)
const DPositive = Schema.String.check(
  Schema.isPattern(/^[1-9][0-9]*$/),
  Schema.makeFilter((value: string) => (BigInt(value) <= maxInt64 ? undefined : "exceeds int64")),
)

/** All 10 recipient-facing security notice event kinds. */
export const SecurityEventKind = Schema.Literals([
  "device.enrollment.opened",
  "device.enrollment.recovery_ready",
  "device.enrollment.finished",
  "device.enrollment.cancelled",
  "device.enrollment.match_exhausted",
  "device.enrollment.blocked",
  "device.enrollment.expired",
  "device.forgotten",
  "device.revoked_passkey_removed",
  "session.end_all",
])
export type SecurityEventKind = typeof SecurityEventKind.Type

/**
 * One event from `GET /v1/security-events`: carries zero `device_id`,
 * `match_number`, browser/app `label`, or passkey names.
 */
export const SecurityEvent = Schema.Struct({
  event_seq: DPositive,
  event_id: B16,
  vault_id: Hex64,
  enforcement_generation: DZero,
  kind: SecurityEventKind,
  attempt_id: Schema.NullOr(B16),
  occurred_at: UtcSeconds,
  recovery_eligible_at: Schema.NullOr(UtcSeconds),
  expires_at: Schema.NullOr(UtcSeconds),
})
export type SecurityEvent = typeof SecurityEvent.Type

/** Strict response shape of `GET /v1/security-events?after_seq=<D0>&limit=<1..100>`. */
export const SecurityEventsPage = Schema.Struct({
  vault_id: Hex64,
  enforcement_generation: DZero,
  events: Schema.Array(SecurityEvent),
})
export type SecurityEventsPage = typeof SecurityEventsPage.Type

const strictParse: SchemaAST.ParseOptions = { onExcessProperty: "error" }
const decodeSecurityEventsPage = Schema.decodeUnknownOption(Schema.fromJsonString(SecurityEventsPage), strictParse)

export const SecurityDeliveryChannel = Schema.Literals(["webpush", "apns", "ntfy"])
export type SecurityDeliveryChannel = typeof SecurityDeliveryChannel.Type

export const SecurityDeliveryState = Schema.Literals([
  "pending",
  "delivering",
  "acked",
  "retry_wait",
  "permanent_gone",
  "exhausted",
])
export type SecurityDeliveryState = typeof SecurityDeliveryState.Type

/**
 * SQLite schema for `security_notice_cursor` and `security_notice_deliveries`.
 * Persists the event cursor and per-recipient delivery state across restarts.
 */
export const securityNoticesDdl: ReadonlyArray<string> = [
  `CREATE TABLE IF NOT EXISTS security_notice_cursor (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    vault_id TEXT NOT NULL,
    enforcement_generation TEXT NOT NULL,
    last_event_seq TEXT NOT NULL
  ) STRICT`,
  `CREATE TABLE IF NOT EXISTS security_notice_deliveries (
    event_id TEXT NOT NULL,
    recipient_key TEXT NOT NULL,
    channel TEXT NOT NULL CHECK (channel IN ('webpush', 'apns', 'ntfy')),
    state TEXT NOT NULL CHECK (state IN ('pending', 'delivering', 'acked', 'retry_wait', 'permanent_gone', 'exhausted')),
    attempts INTEGER NOT NULL DEFAULT 0,
    next_retry_at_ms INTEGER,
    last_error_code TEXT,
    acked_at_ms INTEGER,
    created_at_ms INTEGER NOT NULL,
    payload_json TEXT NOT NULL,
    PRIMARY KEY (event_id, recipient_key)
  ) STRICT`,
  `CREATE INDEX IF NOT EXISTS idx_security_notice_deliveries_due
    ON security_notice_deliveries (state, next_retry_at_ms)`,
]

/** Creates the security-notice ledger tables if absent (used by standalone tests before 0042 lands). */
export const ensureSecurityNoticeTables = Effect.gen(function* () {
  const sql = yield* SqlClient.SqlClient
  yield* sql`
    CREATE TABLE IF NOT EXISTS security_notice_cursor (
      id INTEGER PRIMARY KEY CHECK (id = 1),
      vault_id TEXT NOT NULL,
      enforcement_generation TEXT NOT NULL,
      last_event_seq TEXT NOT NULL
    ) STRICT
  `
  yield* sql`
    CREATE TABLE IF NOT EXISTS security_notice_deliveries (
      event_id TEXT NOT NULL,
      recipient_key TEXT NOT NULL,
      channel TEXT NOT NULL CHECK (channel IN ('webpush', 'apns', 'ntfy')),
      state TEXT NOT NULL CHECK (state IN ('pending', 'delivering', 'acked', 'retry_wait', 'permanent_gone', 'exhausted')),
      attempts INTEGER NOT NULL DEFAULT 0,
      next_retry_at_ms INTEGER,
      last_error_code TEXT,
      acked_at_ms INTEGER,
      created_at_ms INTEGER NOT NULL,
      payload_json TEXT NOT NULL,
      PRIMARY KEY (event_id, recipient_key)
    ) STRICT
  `
  yield* sql`
    CREATE INDEX IF NOT EXISTS idx_security_notice_deliveries_due
      ON security_notice_deliveries (state, next_retry_at_ms)
  `
}).pipe(Effect.asVoid, Effect.orDie)

/** Poll interval on startup and steady state. */
export const securityEventsPollEvery = Duration.seconds(5)
/** Maximum events requested per fetch page (`1..100`). */
export const securityEventsPageLimit = 100
/** Maximum delivery attempts per `(event_id, recipient_key)` before `exhausted`. */
export const securityNoticeMaxAttempts = 5
/** Retry backoff delays (ms) after attempts 1..4 (~15 min total backoff across 5 attempts). */
export const securityNoticeRetryBackoffMillis: ReadonlyArray<number> = [15_000, 60_000, 240_000, 600_000]
const feedReadTimeoutMillis = 5_000

/**
 * Stable recipient key across APNs relay-token renewals:
 * `"webpush:" || B32(SHA-256(endpoint))`, `"apns:" || B32(SHA-256(device_key))`, `"ntfy:default"`.
 */
export const securityRecipientKey = (recipient: SecurityNoticeRecipient): string => {
  switch (recipient._tag) {
    case "WebPush":
      return `webpush:${sha256Base64Url(recipient.subscription.endpoint)}`
    case "Apns":
      return `apns:${sha256Base64Url(recipient.device.deviceKey)}`
    case "Ntfy":
      return "ntfy:default"
  }
}

export const securityRecipientChannel = (recipient: SecurityNoticeRecipient): SecurityDeliveryChannel => {
  switch (recipient._tag) {
    case "WebPush":
      return "webpush"
    case "Apns":
      return "apns"
    case "Ntfy":
      return "ntfy"
  }
}

/** Builds the pinned review-only Vault URL for a security event (zero authority). */
export const securityEventReviewUrl = (vaultOrigin: string, attemptId: string | null): string => {
  const origin = new URL(vaultOrigin).origin
  return attemptId === null ? `${origin}/#devices` : `${origin}/#device-review=${attemptId}`
}

/** Validates that a persisted review URL still points strictly to the current pinned Vault origin's review-only routes. */
export const isPinnedSecurityReviewUrl = (url: string, pinnedVaultOrigin: string): boolean => {
  const pinned = URL.parse(pinnedVaultOrigin)
  const parsed = URL.parse(url)
  if (pinned === null || parsed === null) return false
  if (parsed.origin !== pinned.origin) return false
  if (parsed.pathname !== "/" || parsed.search !== "") return false
  if (parsed.hash === "#devices") return true
  if (parsed.hash.startsWith("#device-review=")) {
    const attemptId = parsed.hash.slice("#device-review=".length)
    return Option.isSome(Schema.decodeUnknownOption(B16)(attemptId))
  }
  return false
}

/**
 * Renders the minimal security notice payload for one event:
 * carries event, UTC timestamp, `tag: "scro-sec:<event_id>"`, review-only URL,
 * and `waits: []`. Omits `waiting`, matching numbers, labels, device IDs, and passkey names.
 */
export const renderSecurityEventPayload = (
  event: SecurityEvent,
  vaultOrigin: string,
): SecurityNoticePayload => {
  const occurred = utc(Date.parse(event.occurred_at))
  const url = securityEventReviewUrl(vaultOrigin, event.attempt_id)
  const tag = `scro-sec:${event.event_id}`
  const copy = ((): { readonly title: string; readonly body: string } => {
    switch (event.kind) {
      case "device.enrollment.opened": {
        const recovery =
          event.recovery_eligible_at === null
            ? ""
            : ` Recovery eligible ${utc(Date.parse(event.recovery_eligible_at))}.`
        return {
          title: "New device sign-in waiting",
          body: `Started ${occurred}.${recovery} Open scro to review or stop it.`,
        }
      }
      case "device.enrollment.recovery_ready": {
        const expiry = event.expires_at === null ? "" : ` Expires ${utc(Date.parse(event.expires_at))}.`
        return {
          title: "New-device recovery wait ended",
          body: `Recovery eligible since ${occurred}.${expiry} Not you? Open scro to stop it.`,
        }
      }
      case "device.enrollment.match_exhausted": {
        const recovery =
          event.recovery_eligible_at === null
            ? " Number matching is closed."
            : ` Recovery wait unchanged (${utc(Date.parse(event.recovery_eligible_at))}).`
        return {
          title: "New-device number matching ended",
          body: `Ended at ${occurred} after five wrong entries.${recovery} Not you? Open scro to stop it.`,
        }
      }
      case "device.enrollment.finished":
        return {
          title: "New device enrolled",
          body: `Finished at ${occurred}. Not you? Open scro to review devices or lock the vault.`,
        }
      case "device.enrollment.cancelled":
        return {
          title: "New-device sign-in cancelled",
          body: `Cancelled at ${occurred}. Open scro to review devices.`,
        }
      case "device.enrollment.blocked":
        return {
          title: "New-device sign-in blocked",
          body: `Stopped at ${occurred}. That device is blocked from enrolling. Open scro to review or lock the vault.`,
        }
      case "device.enrollment.expired":
        return {
          title: "New-device sign-in expired",
          body: `Expired at ${occurred} without finishing. Open scro to review devices.`,
        }
      case "device.forgotten":
        return {
          title: "A known device was forgotten",
          body: `Forgotten at ${occurred}. Its sessions ended. Not you? Open scro to review devices.`,
        }
      case "device.revoked_passkey_removed":
        return {
          title: "Known devices revoked after passkey removal",
          body: `Revoked at ${occurred} when a passkey was removed. Not you? Open scro to check passkeys and devices.`,
        }
      case "session.end_all":
        return {
          title: "Signed out everywhere",
          body: `All sessions ended at ${occurred}. Not you? Open scro to check your vault.`,
        }
    }
  })()
  return {
    title: copy.title,
    body: copy.body,
    url,
    tag,
    waits: [],
  }
}

/** Read-only client for Proxy's `GET /v1/security-events` outbox. */
export class SecurityEventsFeed extends Context.Service<
  SecurityEventsFeed,
  {
    read(afterSeq: string, limit: number): Effect.Effect<Option.Option<SecurityEventsPage>>
  }
>()("@scro/web/server/notify/security-events/SecurityEventsFeed") {
  static readonly layer = Layer.effect(
    SecurityEventsFeed,
    Effect.gen(function* () {
      const config = yield* WebConfig
      const outbound = yield* OutboundFetch
      if (config.brokerFetch === undefined || config.seamSecret === undefined) {
        return SecurityEventsFeed.of({
          read: () => Effect.succeed(Option.none()),
        })
      }
      const base = yield* fetchListenerTarget(config.brokerFetch, "/v1/security-events").pipe(Effect.orDie)
      const secret = config.seamSecret
      return SecurityEventsFeed.of({
        read: (afterSeq, limit) => {
          const boundedLimit = Math.max(1, Math.min(securityEventsPageLimit, Math.trunc(limit)))
          const target = withSeamQuery(base, new URLSearchParams({ after_seq: afterSeq, limit: String(boundedLimit) }))
          return Effect.tryPromise({
            try: async (signal) => {
              const init: RequestInit = {
                method: "GET",
                headers: { authorization: `Bearer ${Redacted.value(secret)}` },
                redirect: "manual",
                signal,
              }
              const response = target._tag === "Tcp" ? await outbound.fetch(target.url.toString(), init) : await fetchProxySeam(target, init)
              if (!response.ok) return Option.none<SecurityEventsPage>()
              const text = await response.text()
              return decodeSecurityEventsPage(text)
            },
            catch: () => Option.none<SecurityEventsPage>(),
          }).pipe(
            Effect.timeout(feedReadTimeoutMillis),
            Effect.catchCause(() => Effect.succeed(Option.none<SecurityEventsPage>())),
          )
        },
      })
    }),
  )
}

/**
 * Wake signal seam for `POST /v1/internal/security-events/wake`.
 * `securityEventsPoller` registers its live signaler; tests may also provide
 * `SecurityEventWaker` explicitly.
 */
export class SecurityEventWaker extends Context.Service<
  SecurityEventWaker,
  {
    readonly wake: Effect.Effect<void>
  }
>()("@scro/web/server/notify/security-events/SecurityEventWaker") {}

let activeWakeHook: (() => void) | undefined

const CursorRow = Schema.Struct({
  vault_id: Schema.String,
  enforcement_generation: Schema.String,
  last_event_seq: Schema.String,
})

const DeliveryRow = Schema.Struct({
  event_id: Schema.String,
  recipient_key: Schema.String,
  channel: SecurityDeliveryChannel,
  state: SecurityDeliveryState,
  attempts: Schema.Number,
  next_retry_at_ms: Schema.NullOr(Schema.Number),
  last_error_code: Schema.NullOr(Schema.String),
  acked_at_ms: Schema.NullOr(Schema.Number),
  created_at_ms: Schema.Number,
  payload_json: Schema.String,
})

const StoredPayloadSchema = Schema.fromJsonString(
  Schema.Struct({
    title: Schema.String,
    body: Schema.String,
    url: Schema.String,
    tag: Schema.String,
    waits: Schema.Tuple([]),
  }),
)
const decodeStoredPayload = Schema.decodeUnknownOption(StoredPayloadSchema)

const currentRecipients = Effect.gen(function* () {
  const config = yield* WebConfig
  const sql = yield* SqlClient.SqlClient
  const localOrdinarySeam = yield* Effect.serviceOption(OrdinaryNotifyLocalSeam)
  const nowMs = yield* Clock.currentTimeMillis
  const devices = yield* readSecurityNoticeDevices(sql, nowMs, localOrdinarySeam)
  const list: Array<SecurityNoticeRecipient> = [...devices]
  if (config.ntfyUrl !== undefined) list.push({ _tag: "Ntfy", url: config.ntfyUrl })
  return list
})

/** Bounded retry delays (ms) for retrying a failed in-process delivery-outcome write. */
export const securityOutcomePersistBackoffMillis: ReadonlyArray<number> = [5_000, 15_000, 60_000]

interface PendingOutcomeWrite {
  readonly row: typeof DeliveryRow.Type
  readonly outcome: SecurityDeliveryOutcome
  readonly settleNow: number
  readonly persistAttempts: number
  readonly nextPersistAtMs: number
}

const pendingOutcomeWritesBySql = new WeakMap<SqlClient.SqlClient, Map<string, PendingOutcomeWrite>>()

const pendingOutcomeMap = (sql: SqlClient.SqlClient): Map<string, PendingOutcomeWrite> => {
  const existing = pendingOutcomeWritesBySql.get(sql)
  if (existing !== undefined) return existing
  const created = new Map<string, PendingOutcomeWrite>()
  pendingOutcomeWritesBySql.set(sql, created)
  return created
}

const pendingOutcomeKey = (row: Pick<typeof DeliveryRow.Type, "event_id" | "recipient_key">) =>
  `${row.event_id}\0${row.recipient_key}`

/**
 * Recovers rows stuck in `delivering` on startup/restart while honoring the
 * durable v12 5-attempt budget charged before handoff: rows at or past
 * `securityNoticeMaxAttempts` settle terminally to `exhausted`, and rows with
 * remaining budget reset to `pending` for at-least-once retry.
 */
export const recoverStuckSecurityDeliveries = Effect.gen(function* () {
  const sql = yield* SqlClient.SqlClient
  pendingOutcomeWritesBySql.delete(sql)
  yield* Effect.gen(function* () {
    yield* sql`UPDATE security_notice_deliveries
               SET state = 'exhausted', next_retry_at_ms = NULL, last_error_code = 'retryable_error'
               WHERE state = 'delivering' AND attempts >= ${securityNoticeMaxAttempts}`
    yield* sql`UPDATE security_notice_deliveries
               SET state = 'pending', next_retry_at_ms = NULL
               WHERE state = 'delivering' AND attempts < ${securityNoticeMaxAttempts}`
  }).pipe(sql.withTransaction)
}).pipe(Effect.asVoid, Effect.orDie)

const readCursor = Effect.gen(function* () {
  const sql = yield* SqlClient.SqlClient
  const find = SqlSchema.findOneOption({
    Request: Schema.Void,
    Result: CursorRow,
    execute: () => sql`SELECT vault_id, enforcement_generation, last_event_seq FROM security_notice_cursor WHERE id = 1`,
  })
  return yield* find().pipe(Effect.orDie)
})

const ingestOnePage = (page: SecurityEventsPage, recipients: ReadonlyArray<SecurityNoticeRecipient>, vaultOrigin: string) =>
  Effect.gen(function* () {
    const sql = yield* SqlClient.SqlClient
    const nowMs = yield* Clock.currentTimeMillis
    const cursor = yield* readCursor

    // Reset cursor to 0 on vault_id change or enforcement_generation restore reset.
    if (
      Option.isSome(cursor) &&
      (cursor.value.vault_id !== page.vault_id || cursor.value.enforcement_generation !== page.enforcement_generation)
    ) {
      yield* sql`UPDATE security_notice_cursor
                 SET vault_id = ${page.vault_id}, enforcement_generation = ${page.enforcement_generation}, last_event_seq = '0'
                 WHERE id = 1`
      return { reset: true, ingested: 0 }
    }

    const lastSeq = Option.isSome(cursor) ? BigInt(cursor.value.last_event_seq) : 0n
    const sorted = [...page.events]
      .filter((event) => event.vault_id === page.vault_id && BigInt(event.event_seq) > lastSeq)
      .sort((a, b) => (BigInt(a.event_seq) < BigInt(b.event_seq) ? -1 : BigInt(a.event_seq) > BigInt(b.event_seq) ? 1 : 0))

    let maxSeq = lastSeq
    for (const event of sorted) {
      const payload = renderSecurityEventPayload(event, vaultOrigin)
      const payloadJson = JSON.stringify(payload)
      for (const recipient of recipients) {
        const key = securityRecipientKey(recipient)
        const channel = securityRecipientChannel(recipient)
        yield* sql`INSERT OR IGNORE INTO security_notice_deliveries
                   (event_id, recipient_key, channel, state, attempts, next_retry_at_ms, last_error_code, acked_at_ms, created_at_ms, payload_json)
                   VALUES (${event.event_id}, ${key}, ${channel}, 'pending', 0, NULL, NULL, NULL, ${nowMs}, ${payloadJson})`
      }
      const seq = BigInt(event.event_seq)
      if (seq > maxSeq) maxSeq = seq
    }

    const nextSeqText = maxSeq.toString()
    yield* sql`INSERT INTO security_notice_cursor (id, vault_id, enforcement_generation, last_event_seq)
               VALUES (1, ${page.vault_id}, ${page.enforcement_generation}, ${nextSeqText})
               ON CONFLICT (id) DO UPDATE SET
                 vault_id = excluded.vault_id,
                 enforcement_generation = excluded.enforcement_generation,
                 last_event_seq = excluded.last_event_seq`
    return { reset: false, ingested: sorted.length }
  }).pipe(Effect.orDie)

const claimDueDeliveries = Effect.gen(function* () {
  const sql = yield* SqlClient.SqlClient
  const nowMs = yield* Clock.currentTimeMillis
  const findDue = SqlSchema.findAll({
    Request: Schema.Number,
    Result: DeliveryRow,
    execute: (now) =>
      sql`SELECT event_id, recipient_key, channel, state, attempts, next_retry_at_ms, last_error_code, acked_at_ms, created_at_ms, payload_json
          FROM security_notice_deliveries
          WHERE (state = 'pending' OR (state = 'retry_wait' AND next_retry_at_ms <= ${now}))
            AND attempts < ${securityNoticeMaxAttempts}
          ORDER BY created_at_ms, event_id, recipient_key`,
  })
  return yield* Effect.gen(function* () {
    yield* sql`UPDATE security_notice_deliveries
               SET state = 'exhausted', next_retry_at_ms = NULL, last_error_code = 'retryable_error'
               WHERE state IN ('pending', 'retry_wait') AND attempts >= ${securityNoticeMaxAttempts}`
    const due = yield* findDue(nowMs)
    const claimed: Array<typeof DeliveryRow.Type> = []
    for (const row of due) {
      const chargedAttempts = row.attempts + 1
      // Durably charge the provider handoff attempt BEFORE releasing the transaction so a
      // crash/restart between handoff and settlement can never exceed the v12 5-attempt budget.
      yield* sql`UPDATE security_notice_deliveries
                 SET state = 'delivering', attempts = ${chargedAttempts}, next_retry_at_ms = NULL
                 WHERE event_id = ${row.event_id} AND recipient_key = ${row.recipient_key}
                   AND state IN ('pending', 'retry_wait')
                   AND attempts < ${securityNoticeMaxAttempts}`
      claimed.push({ ...row, state: "delivering", attempts: chargedAttempts, next_retry_at_ms: null })
    }
    return claimed
  }).pipe(sql.withTransaction, Effect.orDie)
})

const recordDeliveryOutcome = (
  row: typeof DeliveryRow.Type,
  outcome: SecurityDeliveryOutcome,
  nowMs: number,
) =>
  Effect.gen(function* () {
    const sql = yield* SqlClient.SqlClient
    const attempts = row.attempts
    if (outcome === "acked") {
      yield* sql`UPDATE security_notice_deliveries
                 SET state = 'acked', attempts = ${attempts}, next_retry_at_ms = NULL,
                     last_error_code = NULL, acked_at_ms = ${nowMs}
                 WHERE event_id = ${row.event_id} AND recipient_key = ${row.recipient_key} AND state = 'delivering'`
      return
    }
    if (outcome === "gone") {
      yield* sql`UPDATE security_notice_deliveries
                 SET state = 'permanent_gone', attempts = ${attempts}, next_retry_at_ms = NULL,
                     last_error_code = 'gone'
                 WHERE event_id = ${row.event_id} AND recipient_key = ${row.recipient_key} AND state = 'delivering'`
      return
    }
    if (attempts >= securityNoticeMaxAttempts) {
      yield* sql`UPDATE security_notice_deliveries
                 SET state = 'exhausted', attempts = ${attempts}, next_retry_at_ms = NULL,
                     last_error_code = 'retryable_error'
                 WHERE event_id = ${row.event_id} AND recipient_key = ${row.recipient_key} AND state = 'delivering'`
      return
    }
    const backoff = securityNoticeRetryBackoffMillis[attempts - 1] ?? 600_000
    yield* sql`UPDATE security_notice_deliveries
               SET state = 'retry_wait', attempts = ${attempts}, next_retry_at_ms = ${nowMs + backoff},
                   last_error_code = 'retryable_error'
               WHERE event_id = ${row.event_id} AND recipient_key = ${row.recipient_key} AND state = 'delivering'`
  }).pipe(Effect.asVoid, Effect.orDie)

const flushPendingOutcomeWrites = Effect.gen(function* () {
  const sql = yield* SqlClient.SqlClient
  const pending = pendingOutcomeWritesBySql.get(sql)
  if (pending === undefined || pending.size === 0) return
  const nowMs = yield* Clock.currentTimeMillis
  for (const [key, entry] of Array.from(pending.entries())) {
    if (nowMs < entry.nextPersistAtMs) continue
    const persisted = yield* recordDeliveryOutcome(entry.row, entry.outcome, entry.settleNow).pipe(
      Effect.as(true),
      Effect.catchCause(() => Effect.succeed(false)),
    )
    if (persisted) {
      pending.delete(key)
      continue
    }
    // Retain the remembered provider outcome with bounded retry cadence; NEVER reset to `pending`,
    // which would drop the attempt charge or replay an already-acknowledged delivery while Gate stays up.
    const nextAttempts = entry.persistAttempts + 1
    const backoff =
      securityOutcomePersistBackoffMillis[
        Math.min(nextAttempts - 2, securityOutcomePersistBackoffMillis.length - 1)
      ] ?? 60_000
    pending.set(key, { ...entry, persistAttempts: nextAttempts, nextPersistAtMs: nowMs + backoff })
  }
})

/**
 * Runs one full outbox poll + durable enqueue + concurrent per-recipient flush cycle.
 * Zero network I/O runs inside any SQLite transaction.
 */
export const runSecurityEventsOnce = Effect.gen(function* () {
  const sql = yield* SqlClient.SqlClient
  const feed = yield* SecurityEventsFeed
  const notifier = yield* Notifier
  const config = yield* WebConfig
  const vaultOrigin = config.vault?.origin
  if (vaultOrigin === undefined) {
    yield* Effect.logWarning("security events skipped: pinned vault origin is unconfigured")
    return
  }

  // Recover any prior delivery outcomes whose SQLite write transiently failed without restarting Gate.
  yield* flushPendingOutcomeWrites

  // Poll up to 4 pages (or once more after a vault_id/generation cursor reset).
  for (let pageIndex = 0; pageIndex < 4; pageIndex++) {
    const cursor = yield* readCursor
    const afterSeq = Option.isSome(cursor) ? cursor.value.last_event_seq : "0"
    const fetched = yield* feed.read(afterSeq, securityEventsPageLimit)
    if (Option.isNone(fetched)) break
    const recipients = yield* currentRecipients
    const ingested = yield* ingestOnePage(fetched.value, recipients, vaultOrigin).pipe(sql.withTransaction, Effect.orDie)
    if (ingested.reset) continue
    if (fetched.value.events.length < securityEventsPageLimit) break
  }

  const claimed = yield* claimDueDeliveries
  if (claimed.length === 0) return

  // Resolve recipients live so renewed APNs relay tokens and Web Push revisions are captured from the exact attempted row.
  const recipients = yield* currentRecipients
  const recipientByKey = new Map(recipients.map((recipient) => [securityRecipientKey(recipient), recipient]))

  yield* Effect.forEach(
    claimed,
    (row): Effect.Effect<void, never, SqlClient.SqlClient> =>
      Effect.gen(function* () {
        const recipient = recipientByKey.get(row.recipient_key)
        const outcome: SecurityDeliveryOutcome =
          recipient === undefined
            ? "gone"
            : yield* Effect.gen(function* () {
                const decoded = decodeStoredPayload(row.payload_json)
                if (Option.isNone(decoded)) return "gone" satisfies SecurityDeliveryOutcome
                if (!isPinnedSecurityReviewUrl(decoded.value.url, vaultOrigin)) {
                  yield* Effect.logWarning(
                    `refusing queued security notice ${row.event_id}: stored review URL does not match pinned vault origin`,
                  )
                  return "gone" satisfies SecurityDeliveryOutcome
                }
                const send = notifier.sendSecurityNotice
                if (send === undefined) return "retryable_error" satisfies SecurityDeliveryOutcome
                return yield* send(recipient, decoded.value).pipe(
                  Effect.catchCause(() => Effect.succeed<SecurityDeliveryOutcome>("retryable_error")),
                )
              })
        const settleNow = yield* Clock.currentTimeMillis
        const key = pendingOutcomeKey(row)
        // Persist each recipient outcome in its own short write as soon as it finishes so an acked
        // recipient is durable even if another recipient is still pending or a restart hits.
        // On transient write failure, queue bounded in-process recovery for the next poller cycle.
        const persisted = yield* recordDeliveryOutcome(row, outcome, settleNow).pipe(
          Effect.as(true),
          Effect.catchCause((cause) =>
            Effect.logWarning(`failed to persist security delivery outcome for ${row.event_id}`, cause).pipe(
              Effect.as(false),
            ),
          ),
        )
        if (persisted) {
          pendingOutcomeWritesBySql.get(sql)?.delete(key)
        } else {
          pendingOutcomeMap(sql).set(key, {
            row,
            outcome,
            settleNow,
            persistAttempts: 1,
            nextPersistAtMs: settleNow,
          })
        }
      }),
    { concurrency: "unbounded", discard: true },
  )
})

/**
 * Production poller layer: recovers stuck `delivering` rows on startup, runs an
 * initial cycle, polls every 5 s, and wakes immediately on
 * `POST /v1/internal/security-events/wake`.
 */
export const securityEventsPoller = Layer.effectDiscard(
  Effect.gen(function* () {
    yield* recoverStuckSecurityDeliveries
    let pendingWake = false
    let wakeDeferred = Deferred.makeUnsafe<void>()
    const wake = () => {
      pendingWake = true
      const current = wakeDeferred
      wakeDeferred = Deferred.makeUnsafe<void>()
      Deferred.doneUnsafe(current, Effect.void)
    }
    yield* Effect.acquireRelease(
      Effect.sync(() => {
        activeWakeHook = wake
      }),
      () =>
        Effect.sync(() => {
          if (activeWakeHook === wake) activeWakeHook = undefined
        }),
    )

    // Quiesced during initial paired-setup adoption: the cycle is skipped whole and the
    // cursor replays from the Vault afterward, so no event is lost (start-over adoption).
    const cycle = Effect.suspend(() => (backgroundIngestPaused() ? Effect.void : runSecurityEventsOnce)).pipe(
      Effect.catchCause((cause) => Effect.logWarning("security events cycle failed", cause)),
    )

    yield* Effect.forkScoped(
      Effect.forever(
        Effect.gen(function* () {
          pendingWake = false
          yield* cycle
          if (pendingWake) return
          const waiter = wakeDeferred
          yield* Deferred.await(waiter).pipe(Effect.timeoutOption(securityEventsPollEvery))
        }),
      ),
    )
  }),
)

export const isStrictEmptyJsonObject = (text: string): boolean => {
  try {
    const parsed: unknown = JSON.parse(text)
    return typeof parsed === "object" && parsed !== null && !Array.isArray(parsed) && Object.keys(parsed).length === 0
  } catch {
    return false
  }
}

export const wakeJson = (status: number, body: Record<string, unknown>) =>
  withSecurityHeaders(
    new Response(JSON.stringify(body), {
      status,
      headers: {
        "content-type": "application/json; charset=utf-8",
        "cache-control": "no-store",
        pragma: "no-cache",
      },
    }),
    createNonce(),
  )

/**
 * `POST /v1/internal/security-events/wake` (§6.1):
 * Best-effort zero-authority wake poke authenticated with Bearer `seam_secret`
 * and strict empty JSON object `{}`. Triggers an immediate poll without
 * accepting any event data or authority from the request body.
 */
export const wakeSecurityEvents = (request: Request) =>
  Effect.gen(function* () {
    const config = yield* WebConfig
    if (config.seamSecret === undefined) {
      return wakeJson(503, { error: "seam_unconfigured" })
    }
    if (!bearerMatches(request.headers.get("authorization"), config.seamSecret)) {
      return wakeJson(401, { error: "unauthorized" })
    }
    const text = Option.flatMap(
      yield* Effect.tryPromise(() => readTextAtMost(request, 256)).pipe(Effect.option),
      Option.fromNullishOr,
    )
    if (Option.isNone(text)) {
      return wakeJson(400, { error: "bad_request" })
    }
    if (!isStrictEmptyJsonObject(text.value)) {
      return wakeJson(400, { error: "bad_request" })
    }
    const injectedWaker = yield* Effect.serviceOption(SecurityEventWaker)
    if (Option.isSome(injectedWaker)) {
      yield* injectedWaker.value.wake
    } else if (activeWakeHook !== undefined) {
      activeWakeHook()
    }
    return wakeJson(200, { ok: true })
  })

/**
 * `GET /v1/internal/security-events/destinations`:
 * Seam-secret-authenticated check returning only whether at least one security
 * notice destination (Web Push, APNs, or ntfy) is currently configured.
 */
export const securityEventsDestinations = (request: Request) =>
  Effect.gen(function* () {
    const config = yield* WebConfig
    if (config.seamSecret === undefined) {
      return wakeJson(503, { error: "seam_unconfigured" })
    }
    if (!bearerMatches(request.headers.get("authorization"), config.seamSecret)) {
      return wakeJson(401, { error: "unauthorized" })
    }
    const recipients = yield* currentRecipients
    const hasDeliverable = recipients.some((r) => r._tag !== "Apns" || config.pushRelayUrl !== undefined)
    return wakeJson(200, { has_security_destination: hasDeliverable })
  })
