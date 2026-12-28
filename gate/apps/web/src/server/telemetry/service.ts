/**
 * Telemetry (`docs/design/telemetry.md` §4): the install's place and answer,
 * the hourly step that adds up a week's counts, and the weekly report, which
 * goes to the telemetry log before anything is sent.
 *
 * Nothing sends: `TelemetryEndpoint` is empty in every build, and no setting
 * fills it (C-telemetry-dark-default).
 */
import { randomBytes, randomInt } from "node:crypto"
import { encodeReport, type ProxyCounterRead, ProxyLiveCounts } from "@scro/core/telemetry"
import { Clock, Context, Duration, Effect, Layer, Option, Result, Schedule, Schema } from "effect"
import { SqlClient } from "effect/sql"
import type { TelemetryView } from "../../lib/telemetry-api"
import { scroVersion } from "../../lib/version"
import { WebConfig } from "../config"
import { OutboundFetch } from "../notify/notifier"
import { ProxyReads } from "../proxy-reads"
import { assembleReport, emptyWeek, WeekCounts, WeekCountsOnly } from "./assemble"
import { gatherActivity, gatherInventory } from "./gather"
import { type LogLine, readLog, telemetryLogPath, writeLog } from "./log"
import { type Answer, type Consent, type Mode, modeOf, type Place, placedBy, wantsPlace } from "./mode"
import { ProxyCounters } from "./proxy-counters"
import { addTallies, type Tallies, UsageCounts } from "./usage"
import { type Week, weekBefore, weekMillis, weekOf } from "./week"

/**
 * Where a report goes. `None` in `layer`, the only one the app wires: telemetry
 * then writes its log and makes no request. Not a setting, so no variable on
 * an install can start a send; a test provides one with its own `OutboundFetch`.
 */
export class TelemetryEndpoint extends Context.Service<TelemetryEndpoint, { readonly url: Option.Option<string> }>()(
  "@scro/web/server/telemetry/service/TelemetryEndpoint",
) {
  static readonly layer = Layer.succeed(TelemetryEndpoint, TelemetryEndpoint.of({ url: Option.none() }))
}

export const tickEvery = Duration.minutes(1)
const rollUpEveryMillis = 60 * 60_000
const sendTimeoutMillis = 5000
/** How long after each failed try the next one waits; after the last the week is dropped. */
export const retryAfter = [Duration.hours(1), Duration.hours(6), Duration.hours(24)] as const

/** The proxy process's counts since its start, as the last read gave them. */
const LastRead = Schema.Struct({ started_at: Schema.String, live: ProxyLiveCounts })
type LastRead = typeof LastRead.Type
/** The last read as stored. One another release wrote, with other members, counts as none. */
const lastReadOf = (stored: string | null): LastRead | null => Option.getOrNull(Schema.decodeUnknownOption(Schema.fromJsonString(LastRead))(stored))

const StateRow = Schema.Struct({
  install_id: Schema.NullOr(Schema.String),
  slot_ms: Schema.NullOr(Schema.Int),
  started_at: Schema.NullOr(Schema.Int),
  place: Schema.NullOr(Schema.Literals(["eu", "outside"])),
  answer: Schema.NullOr(Schema.Literals(["send", "dont_send"])),
  answered_under: Schema.NullOr(Schema.String),
  answered_dark: Schema.NullOr(Schema.Literals([0, 1])),
  last_read: Schema.NullOr(Schema.String),
  last_lock: Schema.NullOr(Schema.String),
})
type StateRow = typeof StateRow.Type
const WeekRow = Schema.Struct({ counts: Schema.String })
/** A week's row as stored. Of one another release wrote, the counts, and the next roll-up takes new snapshots. */
const weekCountsOf = (stored: string): WeekCounts | undefined =>
  Option.getOrUndefined(
    Option.orElse(Schema.decodeUnknownOption(Schema.fromJsonString(WeekCounts))(stored), () =>
      Schema.decodeUnknownOption(Schema.fromJsonString(WeekCountsOnly))(stored),
    ),
  )

const liveOf = ({ started_at, inventory: _i, machines_with_canaries: _m, settings: _s, vault_changes: _v, unlock_windows: _u, security_incidents_total: _t, ...live }: ProxyCounterRead): LastRead => ({
  started_at,
  live,
})

/** The counts `read` adds to those `last` held. A restart of the proxy process starts them over; the first read only sets where to count from. */
export const newCounts = (last: LastRead | null, read: LastRead): { readonly tallies: Tallies; readonly totals: Readonly<Record<string, number>> } => {
  const tallies: Record<string, Record<string, number>> = {}
  const totals: Record<string, number> = {}
  if (last === null) return { tallies, totals }
  const before: Readonly<Record<string, number | Readonly<Record<string, number | undefined>>>> = last.started_at === read.started_at ? last.live : {}
  for (const [name, value] of Object.entries(read.live)) {
    const member = name === "refusals" ? "proxy_refusals" : name
    const old = before[name]
    if (typeof value === "number") totals[member] = Math.max(0, value - (typeof old === "number" ? old : 0))
    else {
      const oldKeys = typeof old === "object" ? old : {}
      tallies[member] = Object.fromEntries(Object.entries(value).map(([key, n]) => [key, Math.max(0, (n ?? 0) - (oldKeys[key] ?? 0))]))
    }
  }
  return { tallies, totals }
}

/** `read`'s counts over the week it was asked for. */
const rangedOf = ({ vault_changes, unlock_windows, security_incidents_total }: ProxyCounterRead): Tallies =>
  Object.fromEntries(
    Object.entries({ vault_changes, unlock_windows, security_incidents_total }).map(([member, counts]) => [
      member,
      Object.fromEntries(Object.entries(counts).flatMap(([key, n]) => (n === undefined ? [] : [[key, n] as const]))),
    ]),
  )

export class Telemetry extends Context.Service<
  Telemetry,
  {
    readonly mode: Effect.Effect<Mode>
    readonly view: Effect.Effect<TelemetryView>
    /** Records where a signed-in browser is. */
    place(report: Place | "unplaced"): Effect.Effect<void>
    /** Records a person's tap on the telemetry question; ignored while the question is not open. */
    answer(value: Answer): Effect.Effect<void>
    /** One step of the poller: applies the mode, adds up counts once an hour, and makes the report that is due. */
    readonly tick: Effect.Effect<void>
    /** Adds the counts in memory to the week's row, at stop. */
    readonly flush: Effect.Effect<void>
  }
>()("@scro/web/server/telemetry/service/Telemetry") {
  static readonly layer = Layer.effect(
    Telemetry,
    Effect.gen(function* () {
      const config = yield* WebConfig
      const sql = yield* SqlClient.SqlClient
      const usage = yield* UsageCounts
      const proxy = yield* ProxyCounters
      const reads = yield* ProxyReads
      const outbound = yield* OutboundFetch
      const endpoint = yield* TelemetryEndpoint
      const scope = yield* Effect.scope
      const setting = config.telemetry ?? "off"
      const logPath = telemetryLogPath(config.databasePath)
      const dark = Option.isNone(endpoint.url)
      /** A **Send** tapped while no build could send allows no sending: a build that can send asks again. */
      const consentOf = (row: StateRow): Consent => ({
        place: row.place,
        answer:
          row.answer === null || row.answered_under === null || (row.answer === "send" && row.answered_dark === 1 && !dark)
            ? null
            : { value: row.answer, under: row.answered_under },
      })
      const withSql = Effect.provideService(SqlClient.SqlClient, sql)

      let lastRollUp: { readonly at: number; readonly week: Week } | null = null
      let started = false

      const state = sql`SELECT install_id, slot_ms, started_at, place, answer, answered_under, answered_dark, last_read, last_lock FROM telemetry_state WHERE id = 1`.pipe(
        Effect.flatMap(Schema.decodeUnknownEffect(Schema.Tuple([StateRow]))),
        Effect.map(([row]) => row),
        Effect.orDie,
      )
      const weekCounts = (week: string) =>
        sql`SELECT counts FROM telemetry_weeks WHERE week = ${week}`.pipe(
          Effect.flatMap(Schema.decodeUnknownEffect(Schema.Array(WeekRow))),
          Effect.map((rows) => (rows[0] === undefined ? undefined : weekCountsOf(rows[0].counts))),
          Effect.orDie,
        )
      const saveWeek = (week: string, counts: WeekCounts) =>
        sql`INSERT INTO telemetry_weeks (week, counts) VALUES (${week}, ${JSON.stringify(counts)})
            ON CONFLICT (week) DO UPDATE SET counts = excluded.counts`.pipe(Effect.asVoid, Effect.orDie)

      /**
       * Makes the install id when telemetry goes on, and drops it with every
       * count when it goes off, so a later on starts as a new install.
       */
      const applyMode = Effect.gen(function* () {
        const row = yield* state
        const mode = modeOf(setting, consentOf(row))
        const on = mode._tag === "On"
        if (on && row.install_id === null) {
          yield* sql`UPDATE telemetry_state SET install_id = ${randomBytes(16).toString("hex")}, slot_ms = ${randomInt(weekMillis)},
                     started_at = ${yield* Clock.currentTimeMillis} WHERE id = 1`
        }
        if (!on && row.install_id !== null) {
          yield* sql`UPDATE telemetry_state SET install_id = NULL, slot_ms = NULL, started_at = NULL, last_read = NULL, last_lock = NULL WHERE id = 1`
          yield* sql`DELETE FROM telemetry_weeks`
        }
        yield* usage.collect(on)
        if (!on) lastRollUp = null
        return mode
      }).pipe(sql.withTransaction, Effect.orDie)

      /** Counts a lock the lock alerts' minute read saw, once. */
      const countLock = Effect.gen(function* () {
        const latest = Option.flatMap(yield* reads.vaultState.latest, (answer) => Result.getSuccess(answer.result))
        if (Option.isNone(latest) || latest.value.vault !== "locked") return
        const { since, locked_by } = latest.value
        const lock = `${since} ${locked_by}`
        const { last_lock } = yield* state
        if (last_lock === lock) return
        yield* sql`UPDATE telemetry_state SET last_lock = ${lock} WHERE id = 1`.pipe(Effect.orDie)
        yield* usage.count("locks", locked_by)
      })

      /** Adds what came since the last roll-up to `week`'s row, with the latest state. */
      const rollUp = (week: Week, now: number) =>
        Effect.gen(function* () {
          const before = yield* state
          const read = yield* Effect.option(proxy.read(week.start, week.end))
          const taken = yield* usage.take
          yield* Effect.gen(function* () {
            const row = yield* state
            // A person turned telemetry off, or off and on, while the read ran: these counts belong to no install.
            if (row.install_id === null || row.install_id !== before.install_id) return
            const old = (yield* weekCounts(week.name)) ?? emptyWeek
            const live = Option.map(read, liveOf)
            const more = Option.match(live, { onNone: () => ({ tallies: {}, totals: {} }), onSome: (l) => newCounts(lastReadOf(row.last_read), l) })
            const { totals } = addTallies({ totals: old.totals }, { totals: more.totals })
            yield* saveWeek(week.name, {
              ...old,
              tallies: addTallies(addTallies(old.tallies, taken), more.tallies),
              totals: Option.isSome(read) ? { ...Object.fromEntries(Object.keys(more.totals).map((name) => [name, 0])), ...totals } : old.totals,
              gate: yield* gatherInventory(now).pipe(withSql),
              ...Option.match(read, {
                onNone: () => ({}),
                onSome: (r) => ({
                  settings: r.settings,
                  machinesWithCanaries: r.machines_with_canaries,
                  ranged: rangedOf(r),
                  ...(r.inventory === null ? {} : { proxy: r.inventory }),
                }),
              }),
            })
            if (Option.isSome(live)) yield* sql`UPDATE telemetry_state SET last_read = ${JSON.stringify(live.value)} WHERE id = 1`
          }).pipe(sql.withTransaction, Effect.orDie)
        })

      /** After a restart: reads the ended week's audited counts once more, whose last hours no step saw. */
      const closeWeek = (week: Week) =>
        Effect.gen(function* () {
          if ((yield* weekCounts(week.name)) === undefined) return
          const read = yield* Effect.option(proxy.read(week.start, week.end))
          if (Option.isNone(read)) return
          yield* Effect.gen(function* () {
            const counts = yield* weekCounts(week.name)
            if (counts !== undefined) yield* saveWeek(week.name, { ...counts, ranged: rangedOf(read.value) })
          }).pipe(sql.withTransaction, Effect.orDie)
        })

      const mayStillSend = Effect.map(state, (row) => {
        const mode = modeOf(setting, consentOf(row))
        return row.install_id !== null && mode._tag === "On" && mode.send ? row.install_id : null
      })

      /** One try. The status is all it reads: the endpoint has no channel back into scro. */
      const post = (url: string, body: string) =>
        Effect.tryPromise(async (signal) => {
          const response = await outbound.fetch(url, {
            method: "POST",
            headers: { "content-type": "application/json" },
            body,
            redirect: "manual",
            signal,
          })
          await response.body?.cancel()
          return response.status
        }).pipe(Effect.timeout(sendTimeoutMillis), Effect.option, Effect.map(Option.getOrNull))

      /** Sends a logged report, at most four times, while telemetry stays on under the same install id. */
      const send = (path: string, url: string, week: string, body: string, installId: string) =>
        Effect.gen(function* () {
          let status: number | null = null
          for (const wait of [Duration.zero, ...retryAfter]) {
            yield* Effect.sleep(wait)
            if ((yield* mayStillSend) !== installId) break
            status = yield* post(url, body)
            if (status === 204) return yield* writeLog(path, { week, outcome: "sent", status, body })
            if (status === 400 || status === 413) break
          }
          yield* Effect.logWarning(`telemetry report not sent: ${status === null ? "no answer" : `the endpoint answered ${status}`}`)
          yield* writeLog(path, { week, outcome: "failed", status, body })
        }).pipe(Effect.catchCause(() => Effect.logWarning("telemetry report not sent: the telemetry log cannot be written")))

      /** Makes the report of the week before `now`'s once this week's slot has passed. */
      const reportIfDue = (now: number, sends: boolean) =>
        Effect.gen(function* () {
          const row = yield* state
          const thisWeek = weekOf(now)
          if (logPath === undefined || row.install_id === null || row.slot_ms === null || row.started_at === null) return
          // An install reports first in its second week, and never for a week it did not count.
          if (now < thisWeek.start + row.slot_ms || row.started_at >= thisWeek.start) return
          const week = weekBefore(thisWeek)
          const counts = yield* weekCounts(week.name)
          if (counts === undefined || (yield* readLog(logPath)).some((line) => line.week === week.name)) return
          const report = assembleReport({
            installId: row.install_id,
            week: week.name,
            described: scroVersion,
            arch: process.arch,
            config,
            counts,
            activity: yield* gatherActivity(week).pipe(withSql),
          })
          const encoded = encodeReport(report)
          const url = sends && config.secureCookies ? endpoint.url : Option.none<string>()
          const line: LogLine = Result.isFailure(encoded)
            ? { week: week.name, outcome: "refused", status: null, body: null }
            : { week: week.name, outcome: Option.isSome(url) ? "pending" : "local", status: null, body: encoded.success }
          if (Result.isFailure(encoded)) yield* Effect.logWarning(`telemetry report refused: it failed its closed schema (${encoded.failure.why})`)
          yield* writeLog(logPath, line)
          yield* sql`DELETE FROM telemetry_weeks WHERE week <= ${week.name}`.pipe(Effect.orDie)
          if (line.body !== null && Option.isSome(url)) {
            yield* Effect.forkIn(send(logPath, url.value, week.name, line.body, row.install_id), scope)
          }
        })

      /** A stop abandons a send: its week counts as failed. */
      const closeAbandoned = Effect.gen(function* () {
        if (logPath === undefined) return
        for (const line of (yield* readLog(logPath)).filter((l) => l.outcome === "pending")) yield* writeLog(logPath, { ...line, outcome: "failed" })
      })

      const tick = Effect.gen(function* () {
        if (!started) {
          started = true
          yield* closeAbandoned
        }
        const mode = yield* applyMode
        if (mode._tag !== "On") return
        yield* countLock
        const now = yield* Clock.currentTimeMillis
        const week = weekOf(now)
        const last = lastRollUp
        if (last === null) yield* closeWeek(weekBefore(week))
        else if (last.week.name !== week.name) {
          // The counts since the last step belong to the week that just ended.
          yield* rollUp(last.week, now)
          yield* usage.newWeek
        }
        if (last === null || last.week.name !== week.name || now - last.at >= rollUpEveryMillis) {
          yield* rollUp(week, now)
          lastRollUp = { at: now, week }
        }
        yield* reportIfDue(now, mode.send)
      }).pipe(Effect.catchTag("LogFailed", () => Effect.logWarning("no telemetry report: the telemetry log cannot be read or written")))

      const flush = Effect.gen(function* () {
        const taken = yield* usage.take
        if (Object.keys(taken).length === 0) return
        yield* Effect.gen(function* () {
          const row = yield* state
          if (row.install_id === null) return
          const week = weekOf(yield* Clock.currentTimeMillis).name
          const old = (yield* weekCounts(week)) ?? emptyWeek
          yield* saveWeek(week, { ...old, tallies: addTallies(old.tallies, taken) })
        }).pipe(sql.withTransaction, Effect.orDie)
      })

      return Telemetry.of({
        mode: Effect.map(state, (row) => modeOf(setting, consentOf(row))),
        view: Effect.map(state, (row) => {
          const consent = consentOf(row)
          return { wantsPlace: wantsPlace(setting, consent), question: modeOf(setting, consent)._tag === "Asking" }
        }),
        place: (report) =>
          Effect.gen(function* () {
            const row = yield* state
            if (wantsPlace(setting, consentOf(row))) yield* sql`UPDATE telemetry_state SET place = ${placedBy(row.place, report)} WHERE id = 1`
          }).pipe(sql.withTransaction, Effect.orDie, Effect.andThen(applyMode), Effect.asVoid),
        answer: (value) =>
          Effect.gen(function* () {
            const row = yield* state
            if (modeOf(setting, consentOf(row))._tag !== "Asking") return
            yield* sql`UPDATE telemetry_state SET answer = ${value}, answered_under = ${setting}, answered_dark = ${dark ? 1 : 0} WHERE id = 1`
          }).pipe(sql.withTransaction, Effect.orDie, Effect.andThen(applyMode), Effect.asVoid),
        tick,
        flush,
      })
    }),
  )
}

/** Production only: one step a minute, in its own fiber, and the counts in memory saved at stop. */
export const telemetryPoller = Layer.effectDiscard(
  Effect.gen(function* () {
    const telemetry = yield* Telemetry
    yield* Effect.addFinalizer(() => telemetry.flush)
    yield* telemetry.tick.pipe(
      Effect.catchCause((cause) => Effect.logWarning("telemetry step failed", cause)),
      Effect.repeat(Schedule.spaced(tickEvery)),
      Effect.forkScoped,
    )
  }),
)
