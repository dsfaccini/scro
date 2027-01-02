/**
 * Isolated coalesced breach-canary alert queue consumer:
 * reads `GET {fetch_listener}/v1/canary-events`, persists durable cursor and
 * per-(incident_id, window_seq, recipient_key) delivery rows, and dispatches
 * minimal redacted alerts via Web Push, active APNs, and ntfy under a
 * dedicated token-bucket rate budget (max 6 sends per 60 s across vault,
 * max 2 per 10 min per machine).
 */
import { Clock, Context, Deferred, Duration, Effect, Layer, Option, Redacted, Schema, type SchemaAST } from "effect"
import { SqlClient, SqlSchema } from "effect/sql"
import { bearerMatches } from "../authorize/authorize"
import { WebConfig } from "../config"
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
import { securityRecipientChannel, securityRecipientKey } from "./security-events"

const maxInt64 = 9_223_372_036_854_775_807n

const DPositive = Schema.String.check(
  Schema.isPattern(/^[1-9][0-9]*$/),
  Schema.makeFilter((value: string) => (BigInt(value) <= maxInt64 ? undefined : "exceeds int64")),
)

export const CanaryEventKind = Schema.Literals([
  "anomaly.key_proof",
  "anomaly.source_cidr",
  "canary.forwarder_token",
  "canary.proxy_token",
  "canary.placeholder",
])
export type CanaryEventKind = typeof CanaryEventKind.Type

export const CanaryEvent = Schema.Struct({
  event_seq: DPositive,
  event_id: Schema.String.check(Schema.isPattern(/^evt_[0-9a-f]{32}$/)),
  incident_id: Schema.String.check(Schema.isPattern(/^inc_[0-9a-f]{32}$/)),
  window_seq: DPositive,
  kind: CanaryEventKind,
  surface: Schema.Literals(["proxy_connect", "proxy_http_header", "local_forwarder"]),
  agent_id: Schema.String.check(Schema.isMinLength(1)),
  token_id: Schema.optional(Schema.String),
  first_occurred_at: UtcSeconds,
  last_occurred_at: UtcSeconds,
  hit_count: Schema.Int.check(Schema.isGreaterThanOrEqualTo(1)),
  disposition: Schema.String.check(Schema.isMinLength(1)),
  occurred_at: UtcSeconds,
})
export type CanaryEvent = typeof CanaryEvent.Type

export const CanaryEventsPage = Schema.Struct({
  events: Schema.Array(CanaryEvent),
})
export type CanaryEventsPage = typeof CanaryEventsPage.Type

const strictParse: SchemaAST.ParseOptions = { onExcessProperty: "error" }
const decodeCanaryEventsPage = Schema.decodeUnknownOption(Schema.fromJsonString(CanaryEventsPage), strictParse)

const StoredPayloadSchema = Schema.Struct({
  title: Schema.String,
  body: Schema.String,
  url: Schema.String,
  tag: Schema.String,
  waits: Schema.Tuple([]),
  ntfy: Schema.optional(Schema.Struct({ title: Schema.String, body: Schema.String })),
})
const decodeStoredPayload = Schema.decodeUnknownOption(Schema.fromJsonString(StoredPayloadSchema), strictParse)

/** Poll interval on steady state. */
export const canaryEventsPollEvery = Duration.seconds(5)
/** Maximum events requested per fetch page (`1..100`). */
export const canaryEventsPageLimit = 100
/** Maximum delivery attempts per `(incident_id, window_seq, recipient_key)`. */
export const canaryAlertMaxAttempts = 5
/** Retry backoff delays (ms) after attempts 1..4. */
export const canaryAlertRetryBackoffMillis: ReadonlyArray<number> = [15_000, 60_000, 240_000, 600_000]
/** Concurrency cap for the isolated canary alert worker. */
export const canaryAlertConcurrency = 2

/** Dedicated push rate budget leaving >= 20 of 30 push-relay burst tokens free. */
export const canaryVaultMaxPerMinute = 6
export const canaryVaultWindowMillis = 60_000
export const canaryMachineMaxPerWindow = 2
export const canaryMachineWindowMillis = 10 * 60_000

const feedReadTimeoutMillis = 5_000

/**
 * Token-bucket rate limiter dedicated strictly to canary alerts:
 * max 6 notification batches per 60 s vault-wide and max 2 per 10 min per
 * machine, counted per `(incident_id, window_seq)` batch and hydrated from
 * SQLite (`canary_alert_budget_sends`) so Gate restarts never reset budgets.
 */
export class CanaryRateBudget {
  private readonly vaultSends: Array<number> = []
  private readonly machineSends = new Map<string, Array<number>>()

  /** Replaces active in-memory budget windows from persisted SQLite sends. */
  hydrate(entries: ReadonlyArray<{ readonly agent_id: string; readonly sent_at_ms: number }>, nowMs: number): void {
    this.vaultSends.length = 0
    this.machineSends.clear()
    const vaultCutoff = nowMs - canaryVaultWindowMillis
    const machineCutoff = nowMs - canaryMachineWindowMillis
    const sorted = [...entries].sort((a, b) => a.sent_at_ms - b.sent_at_ms)
    for (const entry of sorted) {
      if (entry.sent_at_ms > vaultCutoff) {
        this.vaultSends.push(entry.sent_at_ms)
      }
      if (entry.sent_at_ms > machineCutoff) {
        const key = entry.agent_id.toLowerCase()
        const arr = this.machineSends.get(key) ?? []
        arr.push(entry.sent_at_ms)
        this.machineSends.set(key, arr)
      }
    }
  }

  /**
   * Returns `undefined` if `agentId` has budget room right now, or the exact
   * epoch millisecond timestamp when the blocking budget slot expires.
   */
  retryAtIfBlocked(agentId: string, nowMs: number): number | undefined {
    const vaultCutoff = nowMs - canaryVaultWindowMillis
    while (this.vaultSends.length > 0 && (this.vaultSends[0] ?? 0) <= vaultCutoff) {
      this.vaultSends.shift()
    }
    const vaultRetryAt =
      this.vaultSends.length >= canaryVaultMaxPerMinute
        ? (this.vaultSends[0] ?? nowMs) + canaryVaultWindowMillis
        : undefined

    const key = agentId.toLowerCase()
    const machineCutoff = nowMs - canaryMachineWindowMillis
    const arr = this.machineSends.get(key) ?? []
    while (arr.length > 0 && (arr[0] ?? 0) <= machineCutoff) {
      arr.shift()
    }
    this.machineSends.set(key, arr)
    const machineRetryAt =
      arr.length >= canaryMachineMaxPerWindow
        ? (arr[0] ?? nowMs) + canaryMachineWindowMillis
        : undefined

    if (vaultRetryAt === undefined && machineRetryAt === undefined) return undefined
    if (vaultRetryAt !== undefined && machineRetryAt !== undefined) {
      return Math.max(vaultRetryAt, machineRetryAt)
    }
    return vaultRetryAt ?? machineRetryAt
  }

  recordBatch(agentId: string, nowMs: number): void {
    this.vaultSends.push(nowMs)
    const key = agentId.toLowerCase()
    const arr = this.machineSends.get(key) ?? []
    arr.push(nowMs)
    this.machineSends.set(key, arr)
  }

  tryAcquire(agentId: string, nowMs: number): boolean {
    if (this.retryAtIfBlocked(agentId, nowMs) !== undefined) {
      return false
    }
    this.recordBatch(agentId, nowMs)
    return true
  }

  vaultCount(nowMs: number): number {
    const vaultCutoff = nowMs - canaryVaultWindowMillis
    while (this.vaultSends.length > 0 && (this.vaultSends[0] ?? 0) <= vaultCutoff) {
      this.vaultSends.shift()
    }
    return this.vaultSends.length
  }
}

export class CanaryEventsFeed extends Context.Service<
  CanaryEventsFeed,
  {
    readonly read: (afterSeq: string, limit: number) => Effect.Effect<Option.Option<CanaryEventsPage>>
  }
>()("CanaryEventsFeed") {
  static readonly layer = Layer.effect(
    CanaryEventsFeed,
    Effect.gen(function* () {
      const config = yield* WebConfig
      const fetchFn = yield* OutboundFetch
      if (config.brokerFetch === undefined || config.seamSecret === undefined) {
        return CanaryEventsFeed.of({
          read: () => Effect.succeed(Option.none()),
        })
      }
      const base = yield* fetchListenerTarget(config.brokerFetch, "/v1/canary-events").pipe(Effect.orDie)
      const secret = config.seamSecret
      return CanaryEventsFeed.of({
        read: (afterSeq, limit) =>
          Effect.gen(function* () {
            const clamped = Math.max(1, Math.min(canaryEventsPageLimit, Math.trunc(limit)))
            const target = withSeamQuery(base, new URLSearchParams({ after_seq: afterSeq, limit: String(clamped) }))
            const response = yield* Effect.tryPromise({
              try: () => {
                const init: RequestInit = {
                  method: "GET",
                  headers: {
                    authorization: `Bearer ${Redacted.value(secret)}`,
                    accept: "application/json",
                  },
                  signal: AbortSignal.timeout(feedReadTimeoutMillis),
                }
                return target._tag === "Tcp" ? fetchFn.fetch(target.url.toString(), init) : fetchProxySeam(target, init)
              },
              catch: () => new Error("canary events feed unreachable"),
            }).pipe(Effect.option)
            if (Option.isNone(response) || response.value.status !== 200) return Option.none()
            const text = yield* Effect.tryPromise({
              try: async () => {
                const body = await response.value.text()
                return body.length <= 256 * 1024 ? body : null
              },
              catch: () => new Error("canary events body read failed"),
            }).pipe(Effect.option)
            if (Option.isNone(text) || text.value === null) return Option.none()
            return decodeCanaryEventsPage(text.value)
          }),
      })
    }),
  )
}

export class CanaryEventWaker extends Context.Service<
  CanaryEventWaker,
  {
    readonly wake: Effect.Effect<void>
  }
>()("CanaryEventWaker") {}

let activeWakeHook: (() => void) | undefined

export const canaryEventReviewUrl = (vaultOrigin: string): string => {
  const origin = new URL(vaultOrigin).origin
  return `${origin}/#tokens`
}

export const isPinnedCanaryReviewUrl = (url: string, pinnedVaultOrigin: string): boolean => {
  const pinned = URL.parse(pinnedVaultOrigin)
  const parsed = URL.parse(url)
  if (pinned === null || parsed === null) return false
  return parsed.origin === pinned.origin && parsed.pathname === "/" && parsed.search === "" && parsed.hash === "#tokens"
}

const eventLabel = (kind: CanaryEventKind): string => {
  switch (kind) {
    case "anomaly.key_proof":
      return "Machine key proof mismatch"
    case "anomaly.source_cidr":
      return "Source address mismatch"
    case "canary.forwarder_token":
      return "Forwarder breach canary used"
    case "canary.proxy_token":
      return "Proxy breach canary used"
    case "canary.placeholder":
      return "Placeholder breach canary used"
  }
}

export const renderCanaryEventPayload = (event: CanaryEvent, vaultOrigin: string): SecurityNoticePayload => {
  const occurred = utc(Date.parse(event.last_occurred_at))
  const url = canaryEventReviewUrl(vaultOrigin)
  const tag = `scro-canary:${event.incident_id}`
  const title = eventLabel(event.kind)
  const hitsText = event.hit_count > 1 ? ` (${event.hit_count} hits)` : ""
  const actionNote =
    event.disposition === "block_machine"
      ? " Machine blocked for 1 h."
      : event.disposition === "block_session"
        ? " Session group blocked for 1 h."
        : event.disposition === "lock_vault"
          ? " Vault locked."
          : ""
  const body = `${event.agent_id}: detected ${occurred}${hitsText}.${actionNote} Open scro to review.`
  return {
    title,
    body,
    url,
    tag,
    waits: [],
    ntfy: {
      title: "Security alert",
      body: `Security incident detected ${occurred}. Open scro to review.`,
    },
  }
}

export const ensureCanaryAlertTables = Effect.gen(function* () {
  const sql = yield* SqlClient.SqlClient
  yield* sql`
    CREATE TABLE IF NOT EXISTS canary_alert_cursor (
      id INTEGER PRIMARY KEY CHECK (id = 1),
      last_event_seq TEXT NOT NULL
    ) STRICT
  `
  yield* sql`
    CREATE TABLE IF NOT EXISTS canary_alert_deliveries (
      incident_id TEXT NOT NULL,
      window_seq TEXT NOT NULL,
      recipient_key TEXT NOT NULL,
      agent_id TEXT NOT NULL,
      channel TEXT NOT NULL CHECK (channel IN ('webpush', 'apns', 'ntfy')),
      state TEXT NOT NULL CHECK (state IN ('pending', 'delivering', 'acked', 'retry_wait', 'permanent_gone', 'exhausted')),
      attempts INTEGER NOT NULL DEFAULT 0,
      next_retry_at_ms INTEGER,
      last_error_code TEXT,
      acked_at_ms INTEGER,
      created_at_ms INTEGER NOT NULL,
      payload_json TEXT NOT NULL,
      PRIMARY KEY (incident_id, window_seq, recipient_key)
    ) STRICT
  `
  yield* sql`
    CREATE INDEX IF NOT EXISTS idx_canary_alert_deliveries_due
      ON canary_alert_deliveries (state, next_retry_at_ms)
  `
  yield* sql`
    CREATE TABLE IF NOT EXISTS canary_alert_budget_sends (
      incident_id TEXT NOT NULL,
      window_seq TEXT NOT NULL,
      agent_id TEXT NOT NULL,
      sent_at_ms INTEGER NOT NULL,
      PRIMARY KEY (incident_id, window_seq)
    ) STRICT
  `
  yield* sql`
    CREATE INDEX IF NOT EXISTS idx_canary_alert_budget_sends_time
      ON canary_alert_budget_sends (sent_at_ms)
  `
}).pipe(Effect.asVoid, Effect.orDie)

const CursorRow = Schema.Struct({ last_event_seq: Schema.String })
const DeliveryRow = Schema.Struct({
  incident_id: Schema.String,
  window_seq: Schema.String,
  recipient_key: Schema.String,
  agent_id: Schema.String,
  channel: Schema.Literals(["webpush", "apns", "ntfy"]),
  state: Schema.Literals(["pending", "delivering", "acked", "retry_wait", "permanent_gone", "exhausted"]),
  attempts: Schema.Number,
  payload_json: Schema.String,
})
type DeliveryRow = typeof DeliveryRow.Type

const currentRecipients = Effect.gen(function* () {
  const sql = yield* SqlClient.SqlClient
  const nowMs = yield* Clock.currentTimeMillis
  const localOrdinarySeam = yield* Effect.serviceOption(OrdinaryNotifyLocalSeam)
  const config = yield* WebConfig
  const list: Array<SecurityNoticeRecipient> = []
  const devices = yield* readSecurityNoticeDevices(sql, nowMs, localOrdinarySeam)
  for (const device of devices) {
    list.push(device)
  }
  if (config.ntfyUrl !== undefined) {
    list.push({ _tag: "Ntfy", url: config.ntfyUrl })
  }
  return list
})

const readCursor = Effect.gen(function* () {
  const sql = yield* SqlClient.SqlClient
  const rows = yield* SqlSchema.findAll({
    Request: Schema.Void,
    Result: CursorRow,
    execute: () => sql`SELECT last_event_seq FROM canary_alert_cursor WHERE id = 1`,
  })(undefined).pipe(Effect.orDie)
  return rows[0] === undefined ? "0" : rows[0].last_event_seq
})

const writeCursor = (lastEventSeq: string) =>
  Effect.gen(function* () {
    const sql = yield* SqlClient.SqlClient
    yield* sql`
      INSERT INTO canary_alert_cursor (id, last_event_seq) VALUES (1, ${lastEventSeq})
      ON CONFLICT (id) DO UPDATE SET last_event_seq = excluded.last_event_seq
    `
  }).pipe(Effect.asVoid, Effect.orDie)

export const recoverStuckCanaryDeliveries = Effect.gen(function* () {
  const sql = yield* SqlClient.SqlClient
  yield* Effect.gen(function* () {
    yield* sql`
      UPDATE canary_alert_deliveries
      SET state = 'exhausted', next_retry_at_ms = NULL, last_error_code = 'retryable_error'
      WHERE state = 'delivering' AND attempts >= ${canaryAlertMaxAttempts}
    `
    yield* sql`
      UPDATE canary_alert_deliveries
      SET state = 'pending', next_retry_at_ms = NULL, last_error_code = 'interrupted'
      WHERE state = 'delivering' AND attempts < ${canaryAlertMaxAttempts}
    `
  }).pipe(sql.withTransaction)
}).pipe(Effect.asVoid, Effect.orDie)

const ingestOnePage = (
  page: CanaryEventsPage,
  recipients: ReadonlyArray<SecurityNoticeRecipient>,
  vaultOrigin: string,
) =>
  Effect.gen(function* () {
    const sql = yield* SqlClient.SqlClient
    const nowMs = yield* Clock.currentTimeMillis
    let latestSeq = yield* readCursor
    for (const event of page.events) {
      if (BigInt(event.event_seq) <= BigInt(latestSeq)) continue
      const payloadJson = JSON.stringify(renderCanaryEventPayload(event, vaultOrigin))
      for (const recipient of recipients) {
        const recipientKey = securityRecipientKey(recipient)
        const channel = securityRecipientChannel(recipient)
        yield* sql`
          INSERT OR IGNORE INTO canary_alert_deliveries
            (incident_id, window_seq, recipient_key, agent_id, channel, state, attempts, next_retry_at_ms, last_error_code, acked_at_ms, created_at_ms, payload_json)
          VALUES
            (${event.incident_id}, ${event.window_seq}, ${recipientKey}, ${event.agent_id}, ${channel}, 'pending', 0, ${nowMs}, NULL, NULL, ${nowMs}, ${payloadJson})
        `
      }
      latestSeq = event.event_seq
    }
    yield* writeCursor(latestSeq)
  })

const readDueDeliveries = Effect.gen(function* () {
  const sql = yield* SqlClient.SqlClient
  const nowMs = yield* Clock.currentTimeMillis
  return yield* SqlSchema.findAll({
    Request: Schema.Void,
    Result: DeliveryRow,
    execute: () => sql`
      SELECT incident_id, window_seq, recipient_key, agent_id, channel, state, attempts, payload_json
      FROM canary_alert_deliveries
      WHERE state IN ('pending', 'retry_wait') AND COALESCE(next_retry_at_ms, 0) <= ${nowMs}
      ORDER BY created_at_ms ASC, incident_id ASC
      LIMIT 64
    `,
  })(undefined).pipe(Effect.orDie)
})

const claimDelivery = (row: DeliveryRow) =>
  Effect.gen(function* () {
    const sql = yield* SqlClient.SqlClient
    yield* sql`
      UPDATE canary_alert_deliveries
      SET state = 'delivering', attempts = attempts + 1
      WHERE incident_id = ${row.incident_id}
        AND window_seq = ${row.window_seq}
        AND recipient_key = ${row.recipient_key}
        AND state IN ('pending', 'retry_wait')
    `
  }).pipe(Effect.asVoid, Effect.orDie)

const recordOutcome = (row: DeliveryRow, outcome: SecurityDeliveryOutcome, nowMs: number) =>
  Effect.gen(function* () {
    const sql = yield* SqlClient.SqlClient
    const nextAttemptCount = row.attempts + 1
    if (outcome === "acked") {
      yield* sql`
        UPDATE canary_alert_deliveries
        SET state = 'acked', acked_at_ms = ${nowMs}, next_retry_at_ms = NULL, last_error_code = NULL
        WHERE incident_id = ${row.incident_id} AND window_seq = ${row.window_seq} AND recipient_key = ${row.recipient_key}
      `
      return
    }
    if (outcome === "gone") {
      yield* sql`
        UPDATE canary_alert_deliveries
        SET state = 'permanent_gone', next_retry_at_ms = NULL, last_error_code = 'gone'
        WHERE incident_id = ${row.incident_id} AND window_seq = ${row.window_seq} AND recipient_key = ${row.recipient_key}
      `
      return
    }
    if (nextAttemptCount >= canaryAlertMaxAttempts) {
      yield* sql`
        UPDATE canary_alert_deliveries
        SET state = 'exhausted', next_retry_at_ms = NULL, last_error_code = 'retryable_error'
        WHERE incident_id = ${row.incident_id} AND window_seq = ${row.window_seq} AND recipient_key = ${row.recipient_key}
      `
      return
    }
    const delay =
      canaryAlertRetryBackoffMillis[Math.min(nextAttemptCount - 1, canaryAlertRetryBackoffMillis.length - 1)] ?? 600_000
    yield* sql`
      UPDATE canary_alert_deliveries
      SET state = 'retry_wait', next_retry_at_ms = ${nowMs + delay}, last_error_code = 'retryable_error'
      WHERE incident_id = ${row.incident_id} AND window_seq = ${row.window_seq} AND recipient_key = ${row.recipient_key}
    `
  }).pipe(Effect.asVoid, Effect.orDie)

const deferForBudget = (row: DeliveryRow, retryAtMs: number) =>
  Effect.gen(function* () {
    const sql = yield* SqlClient.SqlClient
    yield* sql`
      UPDATE canary_alert_deliveries
      SET state = 'retry_wait', next_retry_at_ms = ${retryAtMs}, last_error_code = 'rate_limited'
      WHERE incident_id = ${row.incident_id} AND window_seq = ${row.window_seq} AND recipient_key = ${row.recipient_key}
    `
  }).pipe(Effect.asVoid, Effect.orDie)

const BudgetSendRow = Schema.Struct({
  incident_id: Schema.String,
  window_seq: Schema.String,
  agent_id: Schema.String,
  sent_at_ms: Schema.Number,
})

const loadBudgetSends = (nowMs: number) =>
  Effect.gen(function* () {
    const sql = yield* SqlClient.SqlClient
    const cutoff = nowMs - canaryMachineWindowMillis
    yield* sql`DELETE FROM canary_alert_budget_sends WHERE sent_at_ms <= ${cutoff}`.pipe(Effect.orDie)
    return yield* SqlSchema.findAll({
      Request: Schema.Void,
      Result: BudgetSendRow,
      execute: () => sql`
        SELECT incident_id, window_seq, agent_id, sent_at_ms
        FROM canary_alert_budget_sends
        WHERE sent_at_ms > ${cutoff}
        ORDER BY sent_at_ms ASC
      `,
    })(undefined).pipe(Effect.orDie)
  })

const recordBudgetBatchSend = (incidentId: string, windowSeq: string, agentId: string, nowMs: number) =>
  Effect.gen(function* () {
    const sql = yield* SqlClient.SqlClient
    yield* sql`
      INSERT OR IGNORE INTO canary_alert_budget_sends (incident_id, window_seq, agent_id, sent_at_ms)
      VALUES (${incidentId}, ${windowSeq}, ${agentId}, ${nowMs})
    `
  }).pipe(Effect.asVoid, Effect.orDie)

const defaultBudget = new CanaryRateBudget()

/**
 * Runs one isolated canary alert poll + bounded-concurrency dispatch cycle.
 * Enforces the durable SQLite-backed token bucket (`<= 6/60s` vault,
 * `<= 2/10m` per machine) counted per `(incident_id, window_seq)` batch so
 * multi-device owners receive every device's push for one incident and Gate
 * restarts never reset active budgets.
 */
export const runCanaryAlertsOnce = (budget: CanaryRateBudget = defaultBudget) =>
  Effect.gen(function* () {
    const sql = yield* SqlClient.SqlClient
    const feed = yield* CanaryEventsFeed
    const notifier = yield* Notifier
    const config = yield* WebConfig
    const vaultOrigin = config.vault?.origin
    if (vaultOrigin === undefined) {
      return
    }

    for (let pageIndex = 0; pageIndex < 4; pageIndex++) {
      const afterSeq = yield* readCursor
      const fetched = yield* feed.read(afterSeq, canaryEventsPageLimit)
      if (Option.isNone(fetched)) break
      const recipients = yield* currentRecipients
      yield* ingestOnePage(fetched.value, recipients, vaultOrigin).pipe(sql.withTransaction, Effect.orDie)
      if (fetched.value.events.length < canaryEventsPageLimit) break
    }

    const due = yield* readDueDeliveries
    if (due.length === 0) return

    const recipients = yield* currentRecipients
    const recipientByKey = new Map(recipients.map((recipient) => [securityRecipientKey(recipient), recipient]))
    const nowMs = yield* Clock.currentTimeMillis
    const persistedSends = yield* loadBudgetSends(nowMs)
    budget.hydrate(persistedSends, nowMs)
    const sentBatches = new Set(persistedSends.map((s) => `${s.incident_id}\0${s.window_seq}`))

    const batches = new Map<string, Array<DeliveryRow>>()
    for (const row of due) {
      const key = `${row.incident_id}\0${row.window_seq}`
      const arr = batches.get(key)
      if (arr !== undefined) {
        arr.push(row)
      } else {
        batches.set(key, [row])
      }
    }

    const toSend: Array<DeliveryRow> = []
    for (const [batchKey, rows] of batches) {
      const first = rows[0]
      if (first === undefined) continue
      if (sentBatches.has(batchKey)) {
        // Remaining recipients/retries for an already-budgeted batch send together.
        for (const r of rows) toSend.push(r)
        continue
      }
      const retryAtMs = budget.retryAtIfBlocked(first.agent_id, nowMs)
      if (retryAtMs === undefined) {
        yield* recordBudgetBatchSend(first.incident_id, first.window_seq, first.agent_id, nowMs)
        budget.recordBatch(first.agent_id, nowMs)
        sentBatches.add(batchKey)
        for (const r of rows) toSend.push(r)
      } else {
        for (const r of rows) {
          yield* deferForBudget(r, retryAtMs)
        }
      }
    }
    if (toSend.length === 0) return

    yield* Effect.forEach(
      toSend,
      (row) =>
        Effect.gen(function* () {
          yield* claimDelivery(row)
          const recipient = recipientByKey.get(row.recipient_key)
          const outcome: SecurityDeliveryOutcome =
            recipient === undefined
              ? "gone"
              : yield* Effect.gen(function* () {
                  const decoded = decodeStoredPayload(row.payload_json)
                  if (Option.isNone(decoded)) return "gone" satisfies SecurityDeliveryOutcome
                  if (!isPinnedCanaryReviewUrl(decoded.value.url, vaultOrigin)) {
                    return "gone" satisfies SecurityDeliveryOutcome
                  }
                  const send = notifier.sendSecurityNotice
                  if (send === undefined) return "retryable_error" satisfies SecurityDeliveryOutcome
                  return yield* send(recipient, decoded.value).pipe(
                    Effect.catchCause(() => Effect.succeed<SecurityDeliveryOutcome>("retryable_error")),
                  )
                })
          const settleNow = yield* Clock.currentTimeMillis
          yield* recordOutcome(row, outcome, settleNow)
        }),
      { concurrency: canaryAlertConcurrency, discard: true },
    )
  })

/** Production isolated canary alerts poller layer. */
export const canaryAlertsPoller = Layer.effectDiscard(
  Effect.gen(function* () {
    yield* recoverStuckCanaryDeliveries
    const budget = new CanaryRateBudget()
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

    const cycle = Effect.suspend(() => (backgroundIngestPaused() ? Effect.void : runCanaryAlertsOnce(budget))).pipe(
      Effect.catchCause((cause) => Effect.logWarning("canary alerts cycle failed", cause)),
    )

    yield* Effect.forkScoped(
      Effect.forever(
        Effect.gen(function* () {
          pendingWake = false
          yield* cycle
          if (pendingWake) return
          const waiter = wakeDeferred
          yield* Deferred.await(waiter).pipe(Effect.timeoutOption(canaryEventsPollEvery))
        }),
      ),
    )
  }),
)

const isStrictEmptyJsonObject = (text: string): boolean => {
  try {
    const parsed: unknown = JSON.parse(text)
    return typeof parsed === "object" && parsed !== null && !Array.isArray(parsed) && Object.keys(parsed).length === 0
  } catch {
    return false
  }
}

const wakeJson = (status: number, body: Record<string, unknown>) =>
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
 * `POST /v1/internal/canary-events/wake`:
 * Best-effort zero-authority wake poke authenticated with Bearer `seam_secret`
 * and strict empty JSON object `{}`.
 */
export const wakeCanaryEvents = (request: Request) =>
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
    if (Option.isNone(text) || !isStrictEmptyJsonObject(text.value)) {
      return wakeJson(400, { error: "bad_request" })
    }
    const injectedWaker = yield* Effect.serviceOption(CanaryEventWaker)
    if (Option.isSome(injectedWaker)) {
      yield* injectedWaker.value.wake
    } else if (activeWakeHook !== undefined) {
      activeWakeHook()
    }
    return wakeJson(200, { ok: true })
  })
