/**
 * Process-local monotonic epoch and consumer-bound pre-write authority snapshot
 * ledger for durable Gate authority / posture mutations (`gate_meta`,
 * `poll_watermark`, `staged_start_over_authorizations`), scoped per `SqlClient`
 * database handle.
 *
 * Shared across every durable authority writer — background `ProxyReads.pollVaultState`,
 * foreground `syncStartOverForAuthorize`, `syncVaultStartOver`, `syncVaultBlocks`,
 * `witnessRead`, `GateFence`, and `revocation-poller` — so:
 * 1. Cached `VaultState` publication checks (`latest` and `fresh`) cannot serve an
 *    older validated open answer after any competing writer commits an authority
 *    or floor transition outside `ProxyReads.pollVaultState`.
 * 2. Cold provisional state-absent fence revalidation (`validateVaultStateRetirementForSnapshot`)
 *    retains the earliest/lowest overlapping pre-write durable authority floor per
 *    authority class (`vaultId`, `enforcement_mode`, `enforcement_generation`) directly
 *    on each active read / unresolved restriction tracker until that restriction resolves
 *    or unwinds — zero count-based eviction and O(1) bounded memory per consumer regardless
 *    of how many subsequent writers commit.
 * 3. Pre-write snapshots stay active in `inFlightPreWrites` across the entire enclosing
 *    `withDurableAuthorityWrite` SQLite transaction (stamping `completedAtSeq` only AFTER
 *    commit/rollback/interruption), and prior-Vault snapshot clearing runs only AFTER an
 *    adoption transaction actually commits.
 */
import { Context, Effect } from "effect"
import type { SqlClient } from "effect/sql"
import { allocateVaultStateReadSeq, parseUint64Decimal } from "./proxy-vault-state"

export interface DurableAuthoritySnapshot {
  readonly meta_vault_id: string | null
  readonly meta_enforcement_mode: string | null
  readonly meta_enforcement_generation: number | null
  readonly meta_global_signout_epoch: number | null
  readonly meta_last_fence_seq: number | null
  readonly meta_pending_reconcile_vault_id: string | null
  readonly meta_pending_reconcile_generation: number | null
  readonly wm_vault_id: string | null
  readonly wm_enforcement_generation: number | null
  readonly wm_legacy_authority_observed: number | null
  readonly wm_fence_seq: number | null
  readonly wm_global_signout_epoch: number | null
  readonly wm_blocks_applied_fence_seq: number | null
  readonly wm_blocks_applied_global_signout_epoch: number | null
  readonly wm_blocks_applied_rev: string | null
  readonly wm_blocks_observed_rev: string | null
  readonly vw_vault_id: string | null
}

export interface DurablePreWriteTracker {
  readonly setWindow: (startSeq: number, endSeq: number) => void
  readonly snapshots: () => ReadonlyArray<DurableAuthoritySnapshot>
  readonly version: () => number
  readonly close: () => void
}

interface InternalPreWriteTracker {
  startSeq: number
  endSeq: number | undefined
  readonly byAuthority: Map<string, DurableAuthoritySnapshot>
  version: number
  closed: boolean
}

interface InFlightPreWriteRecord {
  readonly startSeq: number
  readonly snap: DurableAuthoritySnapshot
}

interface ActiveWriteScope {
  readonly sql: SqlClient.SqlClient
  readonly records: Array<InFlightPreWriteRecord>
  pendingAdoptionClear: boolean
}

const CurrentDurableWriteScope = Context.Reference<ActiveWriteScope | undefined>(
  "@scro/web/server/durable-authority-epoch/CurrentDurableWriteScope",
  { defaultValue: () => undefined },
)

interface AuthorityEpochState {
  inFlight: number
  gen: number
  readonly activeTrackers: Set<InternalPreWriteTracker>
  readonly inFlightPreWrites: Set<InFlightPreWriteRecord>
}

// Keyed by `sql.withTransaction` so thin `new Proxy(sql, { apply })` test wrappers
// share the exact same epoch and pre-write snapshot tracker set as the underlying `SqlClient`.
const epochByTx = new WeakMap<SqlClient.SqlClient["withTransaction"], AuthorityEpochState>()

const getEpochState = (sql: SqlClient.SqlClient): AuthorityEpochState => {
  let state = epochByTx.get(sql.withTransaction)
  if (state === undefined) {
    state = { inFlight: 0, gen: 0, activeTrackers: new Set(), inFlightPreWrites: new Set() }
    epochByTx.set(sql.withTransaction, state)
  }
  return state
}

export const durableSnapshotAuthorityKey = (snap: DurableAuthoritySnapshot): string =>
  `${snap.meta_vault_id ?? ""}|${snap.meta_enforcement_mode ?? ""}|${snap.meta_enforcement_generation ?? -1}|${snap.wm_vault_id ?? ""}|${snap.wm_enforcement_generation ?? -1}|${snap.vw_vault_id ?? ""}`

const minNullNum = (a: number | null, b: number | null): number | null => {
  if (a === null || b === null) return null
  return a <= b ? a : b
}

const minNullDecimalUint64 = (a: string | null, b: string | null): string | null => {
  if (a === null || b === null) return null
  const pa = parseUint64Decimal(a)
  const pb = parseUint64Decimal(b)
  if (pa === undefined || pb === undefined) return a
  return pa <= pb ? a : b
}

/**
 * Combines two snapshots of the same durable authority class (`durableSnapshotAuthorityKey`),
 * keeping the component-wise minimum floor across every monotonic counter/revision column.
 * Commutative and idempotent, so coalescing node-local poll snapshots with live tracker
 * snapshots always retains the lower viable floor in O(1) space regardless of order.
 */
export const mergeLowerDurableAuthoritySnapshot = (
  a: DurableAuthoritySnapshot,
  b: DurableAuthoritySnapshot,
): DurableAuthoritySnapshot => ({
  meta_vault_id: a.meta_vault_id,
  meta_enforcement_mode: a.meta_enforcement_mode,
  meta_enforcement_generation: a.meta_enforcement_generation,
  meta_global_signout_epoch: minNullNum(a.meta_global_signout_epoch, b.meta_global_signout_epoch),
  meta_last_fence_seq: minNullNum(a.meta_last_fence_seq, b.meta_last_fence_seq),
  meta_pending_reconcile_vault_id: a.meta_pending_reconcile_vault_id,
  meta_pending_reconcile_generation: a.meta_pending_reconcile_generation,
  wm_vault_id: a.wm_vault_id,
  wm_enforcement_generation: a.wm_enforcement_generation,
  wm_legacy_authority_observed: a.wm_legacy_authority_observed,
  wm_fence_seq: minNullNum(a.wm_fence_seq, b.wm_fence_seq),
  wm_global_signout_epoch: minNullNum(a.wm_global_signout_epoch, b.wm_global_signout_epoch),
  wm_blocks_applied_fence_seq: minNullNum(a.wm_blocks_applied_fence_seq, b.wm_blocks_applied_fence_seq),
  wm_blocks_applied_global_signout_epoch: minNullNum(
    a.wm_blocks_applied_global_signout_epoch,
    b.wm_blocks_applied_global_signout_epoch,
  ),
  wm_blocks_applied_rev: minNullDecimalUint64(a.wm_blocks_applied_rev, b.wm_blocks_applied_rev),
  wm_blocks_observed_rev: minNullDecimalUint64(a.wm_blocks_observed_rev, b.wm_blocks_observed_rev),
  vw_vault_id: a.vw_vault_id,
})

const snapshotsEqualFloors = (a: DurableAuthoritySnapshot, b: DurableAuthoritySnapshot): boolean =>
  a.meta_global_signout_epoch === b.meta_global_signout_epoch &&
  a.meta_last_fence_seq === b.meta_last_fence_seq &&
  a.wm_fence_seq === b.wm_fence_seq &&
  a.wm_global_signout_epoch === b.wm_global_signout_epoch &&
  a.wm_blocks_applied_fence_seq === b.wm_blocks_applied_fence_seq &&
  a.wm_blocks_applied_global_signout_epoch === b.wm_blocks_applied_global_signout_epoch &&
  a.wm_blocks_applied_rev === b.wm_blocks_applied_rev &&
  a.wm_blocks_observed_rev === b.wm_blocks_observed_rev

const deliverPreWriteToTrackers = (
  s: AuthorityEpochState,
  startSeq: number,
  completedAtSeq: number | undefined,
  snap: DurableAuthoritySnapshot,
): void => {
  if (s.activeTrackers.size === 0) return
  const key = durableSnapshotAuthorityKey(snap)
  for (const tracker of s.activeTrackers) {
    if (tracker.closed) continue
    // When `completedAtSeq === undefined`, the enclosing SQLite transaction has not yet exited,
    // so `tracker.startSeq <= +∞` holds; when `tracker.endSeq === undefined`, the read is still
    // in flight, so `startSeq <= +∞` holds.
    const startOverlapsEnd = tracker.endSeq === undefined || startSeq <= tracker.endSeq
    const readStartsBeforeCommit = completedAtSeq === undefined || tracker.startSeq <= completedAtSeq
    if (!startOverlapsEnd || !readStartsBeforeCommit) continue
    const existing = tracker.byAuthority.get(key)
    if (existing === undefined) {
      tracker.byAuthority.set(key, snap)
      tracker.version += 1
    } else {
      const merged = mergeLowerDurableAuthoritySnapshot(existing, snap)
      if (!snapshotsEqualFloors(existing, merged)) {
        tracker.byAuthority.set(key, merged)
        tracker.version += 1
      }
    }
  }
}

export const readDurableAuthorityEpoch = (
  sql: SqlClient.SqlClient,
): { readonly inFlight: number; readonly gen: number } => {
  const s = getEpochState(sql)
  return { inFlight: s.inFlight, gen: s.gen }
}

export const bumpDurableAuthorityGen = (sql: SqlClient.SqlClient): void => {
  getEpochState(sql).gen += 1
}

/**
 * Registers a consumer-bound pre-write tracker for an in-flight `VaultState` read
 * (and, if promoted, its unresolved indeterminate retirement node). Immediately seeds
 * any currently in-flight transaction pre-write snapshots (which have not yet committed
 * and therefore overlap this read), and retains at most one earliest/lowest overlapping
 * pre-write snapshot per durable authority key until `close()` is called.
 */
export const openDurablePreWriteTracker = (
  sql: SqlClient.SqlClient,
  startSeq: number,
): DurablePreWriteTracker => {
  const s = getEpochState(sql)
  const internal: InternalPreWriteTracker = {
    startSeq,
    endSeq: undefined,
    byAuthority: new Map(),
    version: 0,
    closed: false,
  }
  for (const rec of s.inFlightPreWrites) {
    const key = durableSnapshotAuthorityKey(rec.snap)
    const existing = internal.byAuthority.get(key)
    if (existing === undefined) {
      internal.byAuthority.set(key, rec.snap)
      internal.version += 1
    } else {
      const merged = mergeLowerDurableAuthoritySnapshot(existing, rec.snap)
      if (!snapshotsEqualFloors(existing, merged)) {
        internal.byAuthority.set(key, merged)
        internal.version += 1
      }
    }
  }
  s.activeTrackers.add(internal)
  return {
    setWindow: (nextStartSeq, nextEndSeq) => {
      if (internal.closed) return
      internal.startSeq = nextStartSeq
      internal.endSeq = nextEndSeq
    },
    snapshots: () => (internal.byAuthority.size === 0 ? [] : [...internal.byAuthority.values()]),
    version: () => internal.version,
    close: () => {
      if (internal.closed) return
      internal.closed = true
      s.activeTrackers.delete(internal)
    },
  }
}

/**
 * Registers a pre-write durable authority snapshot inside an active `withDurableAuthorityWrite`
 * transaction. Remains eligible in `inFlightPreWrites` until the enclosing transaction actually
 * commits, rolls back, or is interrupted — so any fence read sampled between snapshot capture
 * and transaction commit receives this pre-write floor.
 */
export const recordDurablePreWriteSnapshotInTx = (
  sql: SqlClient.SqlClient,
  startSeq: number,
  snap: DurableAuthoritySnapshot,
): Effect.Effect<void> =>
  Effect.gen(function* () {
    const s = getEpochState(sql)
    const scope = yield* CurrentDurableWriteScope
    if (scope !== undefined && scope.sql.withTransaction === sql.withTransaction) {
      const rec: InFlightPreWriteRecord = { startSeq, snap }
      scope.records.push(rec)
      s.inFlightPreWrites.add(rec)
      deliverPreWriteToTrackers(s, startSeq, undefined, snap)
    } else {
      deliverPreWriteToTrackers(s, startSeq, allocateVaultStateReadSeq(), snap)
    }
  })

/**
 * Marks the enclosing `withDurableAuthorityWrite` adoption transaction so prior-Vault
 * pre-write snapshots are cleared ONLY if and after the SQLite transaction commits.
 * If the transaction rolls back, prior-Vault evidence stays intact.
 */
export const markDurableAdoptionClearInTx = (sql: SqlClient.SqlClient): Effect.Effect<void> =>
  Effect.gen(function* () {
    const scope = yield* CurrentDurableWriteScope
    if (scope !== undefined && scope.sql.withTransaction === sql.withTransaction) {
      scope.pendingAdoptionClear = true
    }
  })

export const clearDurablePreWriteSnapshots = (sql: SqlClient.SqlClient): void => {
  const s = getEpochState(sql)
  for (const tracker of s.activeTrackers) {
    if (tracker.byAuthority.size > 0) {
      tracker.byAuthority.clear()
      tracker.version += 1
    }
  }
}

export const readDurablePreWriteTrackerStats = (
  sql: SqlClient.SqlClient,
): {
  readonly activeTrackers: number
  readonly totalBufferedSnapshots: number
  readonly inFlightPreWrites: number
} => {
  const s = getEpochState(sql)
  let totalBufferedSnapshots = 0
  for (const tracker of s.activeTrackers) {
    totalBufferedSnapshots += tracker.byAuthority.size
  }
  return {
    activeTrackers: s.activeTrackers.size,
    totalBufferedSnapshots,
    inFlightPreWrites: s.inFlightPreWrites.size,
  }
}

export const withDurableAuthorityWrite = <A, E, R>(
  sql: SqlClient.SqlClient,
  effect: Effect.Effect<A, E, R>,
): Effect.Effect<A, E, R> =>
  Effect.suspend(() => {
    const s = getEpochState(sql)
    const scope: ActiveWriteScope = { sql, records: [], pendingAdoptionClear: false }
    s.inFlight += 1
    s.gen += 1
    return effect.pipe(
      Effect.provideService(CurrentDurableWriteScope, scope),
      Effect.tap(() =>
        Effect.sync(() => {
          if (scope.pendingAdoptionClear) {
            clearDurablePreWriteSnapshots(sql)
          }
        }),
      ),
      Effect.ensuring(
        Effect.sync(() => {
          if (scope.records.length > 0) {
            const completedAtSeq = allocateVaultStateReadSeq()
            for (const rec of scope.records) {
              deliverPreWriteToTrackers(s, rec.startSeq, completedAtSeq, rec.snap)
              s.inFlightPreWrites.delete(rec)
            }
          }
          s.inFlight -= 1
          s.gen += 1
        }),
      ),
    )
  })
