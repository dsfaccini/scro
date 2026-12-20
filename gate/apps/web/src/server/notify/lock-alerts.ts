/**
 * Lock alerts (`docs/design/github-actions.md` §7): the gate process polls the
 * vault state read every minute and notifies every device when the window
 * nears its end, when the vault locks, and when it cannot reach the proxy
 * process. `nextAlerts` decides from one poll with no I/O; `lockAlertPoller`
 * polls and sends. A notice holds the state, the reason and the time only:
 * ntfy topics are readable by anyone who knows the name.
 *
 * The poller is also the rollback witness (C281): it keeps the last
 * `state_seq` and audit record count in SQLite and alerts once when either
 * goes down, which the approver device's own check misses on a new phone
 * (proxy D82) and the audit log's hash chain misses for a cut tail (proxy
 * D52). Root, who can restore both processes' data together, is not caught.
 * Each poll also copies the blocks in force (`approvals/vault-blocks.ts`).
 */
import { Clock, Duration, Effect, Layer, Option, Ref, Result, Schedule } from "effect"
import { SqlClient } from "effect/sql"
import { withDurableAuthorityWrite } from "../durable-authority-epoch"
import { waitingId } from "../../lib/waiting-api"
import { ApprovalSignals } from "../approvals/signals"
import {
  applyVaultBlocksInTx,
  checkAndAdvancePollWatermarkInTx,
  emptyStartOverEnded,
  endForStartOverInTx,
  finishStartOverEffects,
  readVaultWitness,
  shouldEndForStartOver,
  syncAdoptedPauseHealth,
  syncAdoptedStagedHealth,
} from "../approvals/start-over"
import { readLocalMeta } from "../sessions"
import { syncVaultBlocks } from "../approvals/vault-blocks"
import { WebConfig } from "../config"
import { ProxyReads } from "../proxy-reads"
import type { LockedBy, SecurityChange, VaultState } from "../proxy-vault-state"
import { type Notice, Notifier } from "./notifier"

export const pollEvery = Duration.minutes(1)
/** The window-ending notice goes out once the window has this long left. */
export const windowWarningMillis = 60 * 60_000
/** A lock that holds, or a proxy process that stays unreachable, is announced again after this long. */
export const repeatMillis = 6 * 60 * 60_000
/** Failed polls in a row before the proxy process counts as unreachable. */
export const unreachableAfter = 3
/** A pending passkey change gets a notice this long before it can finish. */
export const securitySoonMillis = 12 * 60 * 60_000

/** How far a pending passkey change's notices went: its start, 12 h before it can finish, and when it can. */
export type SecurityStage = "started" | "soon" | "due"

/** Whether the polls reach the proxy process, and since when they fail. */
export type Reach =
  | { readonly _tag: "Reachable" }
  | { readonly _tag: "Failing"; readonly failures: number; readonly since: number }
  | { readonly _tag: "Unreachable"; readonly since: number; readonly sentAt: number }

/** What the alerts remember between polls, in this process only. */
export interface AlertMemory {
  readonly reach: Reach
  /** The `window_ends_at` already warned about. An extend sets a new one, which warns again. */
  readonly warnedWindowEnd: string | null
  /** The lock already announced, and when its notice last went out. */
  readonly announcedLock: { readonly since: string; readonly lockedBy: LockedBy; readonly sentAt: number } | null
  /** Each pending passkey change announced, and how far its notices went (C289). */
  readonly securityChanges: ReadonlyArray<{ readonly change: SecurityChange; readonly stage: SecurityStage }>
}

export const initialMemory: AlertMemory = { reach: { _tag: "Reachable" }, warnedWindowEnd: null, announcedLock: null, securityChanges: [] }

/** A notice before the poller adds the page it opens, with the waiting id of the state it holds in. */
export type Alert = Pick<Notice, "title" | "body" | "ntfy" | "everyDevice"> & Required<Pick<Notice, "waits">>

export interface AlertStep {
  readonly alerts: ReadonlyArray<Alert>
  readonly memory: AlertMemory
}

/** `2026-11-24 21:30 UTC`. */
export const utc = (millis: number) => `${new Date(millis).toISOString().slice(0, 16).replace("T", " ")} UTC`

/** Each lock reason's notice, and whether it repeats while the lock holds. A setup lock announces nothing. */
const lockNotices: Record<
  LockedBy,
  { readonly title: (version?: string) => string; readonly body: (at: string, version?: string) => string; readonly repeats: boolean } | null
> = {
  window: {
    title: () => "The vault locked: its window ended",
    body: (at) => `Locked since ${at}. Unlock it on the vault page.`,
    repeats: true,
  },
  upgrade: {
    title: (version) => (version === undefined ? "The vault locked: upgrade" : `The vault locked: upgrade to ${version}`),
    body: (at, version) =>
      `Locked by the upgrade${version === undefined ? "" : ` to ${version}`} at ${at}. Unlock it on the vault page.`,
    repeats: true,
  },
  start: {
    title: () => "The vault locked: the proxy process restarted",
    body: (at) => `The proxy process restarted at ${at}, and no upgrade announced it. Find out why before you unlock.`,
    repeats: true,
  },
  error: {
    title: () => "The vault locked after a failed write",
    body: (at) => `The proxy process locked it at ${at} when it could not write its audit log or state. Check its log, then unlock on the vault page.`,
    repeats: true,
  },
  passkey: { title: () => "The vault was locked with a passkey", body: (at) => `Locked at ${at}.`, repeats: false },
  local: { title: () => "The vault was locked on the proxy VM", body: (at) => `Locked at ${at}.`, repeats: false },
  setup: null,
}

const unreachable = (since: number): Alert => ({
  waits: [waitingId.unreachable(since)],
  title: "scro cannot reach the proxy process",
  body: `No answer to the vault state read since ${utc(since)}. Check the proxy process on its VM.`,
})

const afterFailure = (memory: AlertMemory, now: number): AlertStep => {
  const reach = memory.reach
  if (reach._tag === "Unreachable") {
    return now - reach.sentAt < repeatMillis
      ? { alerts: [], memory }
      : { alerts: [unreachable(reach.since)], memory: { ...memory, reach: { ...reach, sentAt: now } } }
  }
  const failures = reach._tag === "Failing" ? reach.failures + 1 : 1
  const since = reach._tag === "Failing" ? reach.since : now
  return failures < unreachableAfter
    ? { alerts: [], memory: { ...memory, reach: { _tag: "Failing", failures, since } } }
    : { alerts: [unreachable(since)], memory: { ...memory, reach: { _tag: "Unreachable", since, sentAt: now } } }
}

const afterRead = (memory: AlertMemory, state: VaultState, now: number): AlertStep => {
  const reached: AlertMemory = { ...memory, reach: { _tag: "Reachable" } }
  switch (state.vault) {
    case "uninitialized":
      return { alerts: [], memory: { ...reached, announcedLock: null } }
    case "unlocked": {
      const unlocked: AlertMemory = { ...reached, announcedLock: null }
      if (state.enforcement_mode === "fenced" || state.enforcement_mode === "reset_pending") {
        return { alerts: [], memory: unlocked }
      }
      const end = Date.parse(state.window_ends_at)
      if (end - now > windowWarningMillis || state.window_ends_at === memory.warnedWindowEnd) return { alerts: [], memory: unlocked }
      const minutes = Math.max(1, Math.ceil((end - now) / 60_000))
      return {
        alerts: [
          {
            waits: [waitingId.window(state.window_ends_at)],
            title: `The vault locks in ${minutes} min`,
            body: `Its window ends at ${utc(end)}. Extend it on the vault page.`,
          },
        ],
        memory: { ...unlocked, warnedWindowEnd: state.window_ends_at },
      }
    }
    case "locked": {
      const notice = lockNotices[state.locked_by]
      if (notice === null) return { alerts: [], memory: { ...reached, announcedLock: null } }
      const last = memory.announcedLock
      const seen = last !== null && last.since === state.since && last.lockedBy === state.locked_by
      if (seen && (!notice.repeats || now - last.sentAt < repeatMillis)) return { alerts: [], memory: reached }
      return {
        alerts: [
          {
            waits: [waitingId.locked(state.since)],
            title: notice.title(state.upgrade_version),
            body: notice.body(utc(Date.parse(state.since)), state.upgrade_version),
          },
        ],
        memory: { ...reached, announcedLock: { since: state.since, lockedBy: state.locked_by, sentAt: now } },
      }
    }
  }
}

/** What the rollback witness keeps: the last `state_seq` and audit record count read. */
export interface Witness {
  readonly stateSeq: number
  readonly auditRecords: number
}

/**
 * The alert a read sends when its `state_seq` or audit record count is below
 * the one kept, else none. No alert for the first read, with nothing kept.
 */
export const rollbackAlert = (kept: Witness | undefined, read: Witness, now: number): Alert | undefined =>
  kept === undefined || (read.stateSeq >= kept.stateSeq && read.auditRecords >= kept.auditRecords)
    ? undefined
    : {
        waits: [],
        title: "The vault's files went back",
        body:
          `state_seq went from ${kept.stateSeq} to ${read.stateSeq} and the audit log from ${kept.auditRecords} to ${read.auditRecords} records, seen ${utc(now)}. ` +
          "Someone restored or cut the proxy process's files. Not you? Lock the vault and check its passkeys.",
      }

/**
 * Checks a read against the witness kept, ends old grants/approvals on a start-over,
 * keeps the read, and returns the alert it sends, if any. Rechecks durable Gate
 * posture and pinned Vault continuity inside the single SQLite write transaction.
 */
export const witnessRead = (
  state: VaultState,
  now: number,
  options?: { readonly beforeWrite?: () => Effect.Effect<void> },
) =>
  Effect.gen(function* () {
    if (options?.beforeWrite !== undefined) {
      yield* options.beforeWrite()
    }
    const sql = yield* SqlClient.SqlClient
    const outcome = yield* Effect.gen(function* () {
      const emptyAlerts: ReadonlyArray<Alert> = []
      const emptyDenied: Array<string> = []
      const localMeta = yield* readLocalMeta
      const wm = yield* checkAndAdvancePollWatermarkInTx(localMeta, state, "witness")
      if (wm.status === "stale" || wm.status === "ambiguous_transition") {
        return {
          ended: emptyStartOverEnded(),
          denied: emptyDenied,
          alerts: emptyAlerts,
          adoptedPauseMeta: undefined,
          adoptedStagedMeta: undefined,
        }
      }
      const kept = yield* readVaultWitness
      if (wm.status === "fresh_regressed") {
        // A genuinely fresh enforced read reported counters below the durable high-water
        // watermark: classify and describe the alert against the durable high-water values
        // (even if only the block or start-over channel observed the higher counts), keep the
        // high-water witness/watermark intact, and keep the lowest notified rollback bounds
        // unchanged on partial recovery so returning to an already-notified low never re-alerts.
        if (state.state_seq === undefined || state.audit_records === undefined) {
          return {
            ended: emptyStartOverEnded(),
            denied: emptyDenied,
            alerts: emptyAlerts,
            adoptedPauseMeta: undefined,
            adoptedStagedMeta: undefined,
          }
        }
        const highWater: Witness = {
          stateSeq: Math.max(kept?.stateSeq ?? 0, wm.highWater.stateSeq),
          auditRecords: Math.max(kept?.auditRecords ?? 0, wm.highWater.auditRecords),
        }
        const alert = rollbackAlert(highWater, { stateSeq: state.state_seq, auditRecords: state.audit_records }, now)
        if (alert === undefined) {
          return {
            ended: emptyStartOverEnded(),
            denied: emptyDenied,
            alerts: emptyAlerts,
            adoptedPauseMeta: undefined,
            adoptedStagedMeta: undefined,
          }
        }
        const incidentVaultId = state.vault_id ?? localMeta.vaultId ?? null
        const prev = wm.rollbackNotified
        const sameIncidentVault = prev.vaultId === incidentVaultId
        const alreadyNotified =
          sameIncidentVault &&
          prev.stateSeq !== null &&
          prev.auditRecords !== null &&
          state.state_seq >= prev.stateSeq &&
          state.audit_records >= prev.auditRecords
        if (alreadyNotified) {
          return {
            ended: emptyStartOverEnded(),
            denied: emptyDenied,
            alerts: emptyAlerts,
            adoptedPauseMeta: undefined,
            adoptedStagedMeta: undefined,
          }
        }
        const nextNotifiedStateSeq =
          sameIncidentVault && prev.stateSeq !== null ? Math.min(prev.stateSeq, state.state_seq) : state.state_seq
        const nextNotifiedAuditRecords =
          sameIncidentVault && prev.auditRecords !== null
            ? Math.min(prev.auditRecords, state.audit_records)
            : state.audit_records
        yield* sql`
          UPDATE poll_watermark
          SET rollback_notified_vault_id = ${incidentVaultId},
              rollback_notified_state_seq = ${nextNotifiedStateSeq},
              rollback_notified_audit_records = ${nextNotifiedAuditRecords}
          WHERE id = 1
        `.pipe(Effect.orDie)
        return {
          ended: emptyStartOverEnded(),
          denied: emptyDenied,
          alerts: [alert],
          adoptedPauseMeta: undefined,
          adoptedStagedMeta: undefined,
        }
      }
      const ended = shouldEndForStartOver(localMeta, kept, state)
        ? yield* endForStartOverInTx(localMeta, now)
        : emptyStartOverEnded()
      const denied: Array<string> = wm.consumedStagedTransition
        ? yield* applyVaultBlocksInTx(state, { enforced: wm.enforced, advanced: true }, now)
        : emptyDenied
      if (wm.adoptedStagedMeta !== undefined) {
        yield* sql`INSERT INTO vault_witness (id, state_seq, audit_records, vault_id)
                   VALUES (1, ${wm.adoptedStagedMeta.stateSeq}, ${wm.adoptedStagedMeta.auditRecords}, ${wm.adoptedStagedMeta.vaultId})
                   ON CONFLICT (id) DO UPDATE SET
                     state_seq = excluded.state_seq,
                     audit_records = excluded.audit_records,
                     vault_id = excluded.vault_id`
        return {
          ended,
          denied,
          alerts: emptyAlerts,
          adoptedPauseMeta: wm.adoptedPauseMeta,
          adoptedStagedMeta: wm.adoptedStagedMeta,
        }
      }
      if (state.state_seq === undefined || state.audit_records === undefined) {
        if (state.vault_id !== undefined) {
          if (kept === undefined) {
            yield* sql`INSERT INTO vault_witness (id, state_seq, audit_records, vault_id) VALUES (1, 0, 0, ${state.vault_id})
                       ON CONFLICT (id) DO UPDATE SET vault_id = excluded.vault_id`
          } else if (state.vault_id !== kept.vaultId) {
            yield* sql`UPDATE vault_witness SET vault_id = ${state.vault_id} WHERE id = 1`
          }
        }
        return {
          ended,
          denied,
          alerts: emptyAlerts,
          adoptedPauseMeta: wm.adoptedPauseMeta,
          adoptedStagedMeta: wm.adoptedStagedMeta,
        }
      }
      const nextVaultId = state.vault_id === undefined ? (kept?.vaultId ?? null) : state.vault_id
      yield* sql`INSERT INTO vault_witness (id, state_seq, audit_records, vault_id) VALUES (1, ${state.state_seq}, ${state.audit_records}, ${nextVaultId})
                 ON CONFLICT (id) DO UPDATE SET state_seq = excluded.state_seq, audit_records = excluded.audit_records, vault_id = excluded.vault_id`
      if (
        wm.enforced &&
        wm.canClearRollbackIncident &&
        (kept === undefined || (state.state_seq >= kept.stateSeq && state.audit_records >= kept.auditRecords))
      ) {
        yield* sql`
          UPDATE poll_watermark
          SET rollback_notified_vault_id = NULL,
              rollback_notified_state_seq = NULL,
              rollback_notified_audit_records = NULL
          WHERE id = 1
        `.pipe(Effect.orDie)
      }
      const alert = wm.consumedStagedTransition
        ? undefined
        : rollbackAlert(kept, { stateSeq: state.state_seq, auditRecords: state.audit_records }, now)
      const alerts: ReadonlyArray<Alert> = alert === undefined ? [] : [alert]
      return {
        ended,
        denied,
        alerts,
        adoptedPauseMeta: wm.adoptedPauseMeta,
        adoptedStagedMeta: wm.adoptedStagedMeta,
      }
    }).pipe(sql.withTransaction, (tx) => withDurableAuthorityWrite(sql, tx), Effect.catchTag("SqlError", Effect.die))

    if (outcome.adoptedPauseMeta !== undefined) {
      syncAdoptedPauseHealth(outcome.adoptedPauseMeta)
    } else if (outcome.adoptedStagedMeta !== undefined) {
      syncAdoptedStagedHealth(outcome.adoptedStagedMeta)
    }
    const signals = yield* ApprovalSignals
    yield* Effect.forEach(outcome.denied, signals.wake, { discard: true })
    yield* finishStartOverEffects(outcome.ended)
    return outcome.alerts
  }).pipe(Effect.catchCause((cause) => Effect.as(Effect.logWarning("rollback witness failed", cause), [])))

const stageAt = (change: SecurityChange, now: number): SecurityStage => {
  const earliest = Date.parse(change.earliest_finish_at)
  return now >= earliest ? "due" : now >= earliest - securitySoonMillis ? "soon" : "started"
}
const stageOrder: Record<SecurityStage, number> = { started: 0, soon: 1, due: 2 }

/** Where the ntfy topic is told to look: its text names no passkey, and anyone who knows the topic can post to it. */
const lookAtVault = "Check the vault page itself: anyone who knows this topic can post to it."

/**
 * The notice of a pending passkey change at stage, or at its outcome: Web
 * Push names the passkey that started it and the one it removes, never the
 * one it adds, whose name whoever started it or opened its passkey offer
 * wrote; the ntfy topic gets the stage and the time only.
 */
export const securityNotice = (change: SecurityChange, stage: SecurityStage | "ended"): Alert => {
  const doing = {
    "passkey.add": "adding a passkey",
    "passkey.remove": `removing passkey ${change.target_name}`,
    "passkey.recovery_enable": `turning on the recovery role for ${change.target_name}`,
    "passkey.recovery_disable": `turning off the recovery role for ${change.target_name}`,
  }[change.kind]
  const what = `${change.signer_name} ${doing}`
  const after = `It can finish after ${utc(Date.parse(change.earliest_finish_at))}.`
  const cancel = "Not you? Cancel it on the vault page."
  switch (stage) {
    case "started":
      return {
        waits: [],
        everyDevice: true,
        title: `${change.signer_name} started ${doing}`,
        body: `${after} ${cancel}`,
        ntfy: { title: "A security change is waiting on your vault", body: `${after} ${lookAtVault}` },
      }
    case "soon":
      return {
        waits: [],
        everyDevice: true,
        title: `12 h left to cancel: ${what}`,
        body: `${after} ${cancel}`,
        ntfy: { title: "A security change on your vault can finish in 12 h", body: `${after} ${lookAtVault}` },
      }
    case "due":
      return {
        waits: [],
        everyDevice: true,
        title: `A passkey change can finish now: ${what}`,
        body: cancel,
        ntfy: { title: "A security change on your vault can finish now", body: lookAtVault },
      }
    case "ended":
      return {
        waits: [],
        everyDevice: true,
        title: `A passkey change ended: ${what}`,
        body: "It was finished, cancelled or lapsed. Check the passkeys on the vault page.",
        ntfy: { title: "A security change on your vault ended", body: lookAtVault },
      }
  }
}

/**
 * The notices of the pending passkey changes one read lists (C289): one
 * at the start, one 12 h before it can finish, one when it can, and one when
 * it leaves the list. A change first seen late gets its start notice only.
 */
export const securityAlerts = (memory: AlertMemory, changes: ReadonlyArray<SecurityChange>, now: number): AlertStep => {
  const alerts: Array<Alert> = []
  const kept: Array<{ readonly change: SecurityChange; readonly stage: SecurityStage }> = []
  for (const change of changes) {
    const stage = stageAt(change, now)
    const known = memory.securityChanges.find((c) => c.change.id === change.id)
    if (known === undefined) alerts.push(securityNotice(change, "started"))
    else if (stageOrder[stage] > stageOrder[known.stage]) alerts.push(securityNotice(change, stage))
    kept.push({ change, stage })
  }
  for (const gone of memory.securityChanges) {
    if (!changes.some((c) => c.id === gone.change.id)) alerts.push(securityNotice(gone.change, "ended"))
  }
  return { alerts, memory: { ...memory, securityChanges: kept } }
}

/**
 * The alerts one poll sends, and the memory after it. `poll` is the decoded
 * vault state, or `None` for a failed poll; `now` is in milliseconds.
 */
export const nextAlerts = (memory: AlertMemory, poll: Option.Option<VaultState>, now: number): AlertStep =>
  Option.match(poll, {
    onNone: () => afterFailure(memory, now),
    onSome: (state) => {
      const lock = afterRead(memory, state, now)
      if (state.security_changes === undefined) return lock
      const security = securityAlerts(lock.memory, state.security_changes, now)
      return { alerts: [...lock.alerts, ...security.alerts], memory: security.memory }
    },
  })

/**
 * Production only: polls the vault state every minute, from the gate's start,
 * through `ProxyReads`, which also learns from it whether the proxy process is
 * out of reach, and sends each alert to every device. A notice opens the
 * vault page, or the UI origin when no vault page is set. The memory lives in this process, so a
 * restart may repeat one notice.
 */
export const lockAlertPoller = Layer.effectDiscard(
  Effect.gen(function* () {
    const reads = yield* ProxyReads
    const notifier = yield* Notifier
    const config = yield* WebConfig
    const url = config.vault?.origin ?? config.origin
    const memory = yield* Ref.make(initialMemory)
    const poll = Effect.gen(function* () {
      let rolledBack: ReadonlyArray<Alert> = []
      let readAt: number | undefined
      const read = Result.getSuccess(
        yield* reads.pollVaultState((state) =>
          Effect.gen(function* () {
            const at = yield* Clock.currentTimeMillis
            readAt = at
            yield* syncVaultBlocks(state)
            rolledBack = yield* witnessRead(state, at)
          }),
        ),
      )
      const now = readAt ?? (yield* Clock.currentTimeMillis)
      const step = nextAlerts(yield* Ref.get(memory), read, now)
      yield* Ref.set(memory, step.memory)
      yield* reads.setUnreachableSince(step.memory.reach._tag === "Unreachable" ? Option.some(step.memory.reach.since) : Option.none())
      yield* Effect.forEach([...step.alerts, ...rolledBack], (alert) => notifier.notify({ ...alert, kind: "lock", url }), { discard: true })
    })
    yield* Effect.forkScoped(poll.pipe(Effect.repeat(Schedule.spaced(pollEvery))))
  }),
)
