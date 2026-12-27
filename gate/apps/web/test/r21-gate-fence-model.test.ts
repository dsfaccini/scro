import { describe, expect, it } from "@effect/vitest"
import { Context, Deferred, Effect, Exit, Fiber, Layer, Option, Redacted, Result } from "effect"
import { SqlClient } from "effect/sql"
import { appLayer } from "../src/server/app-layer"
import { AgentBlocks } from "../src/server/approvals/agent-blocks"
import { ApprovalSignals } from "../src/server/approvals/signals"
import {
  adoptAuthorizedStagedStartOverInFence,
  syncStartOverForAuthorize,
  syncVaultStartOver,
} from "../src/server/approvals/start-over"
import { syncVaultBlocks } from "../src/server/approvals/vault-blocks"
import { Audit } from "../src/server/audit"
import { WebConfig } from "../src/server/config"
import { commitChainGenesis } from "../src/server/device-proof"
import {
  clearDurablePreWriteSnapshots,
  readDurablePreWriteTrackerStats,
  withDurableAuthorityWrite,
} from "../src/server/durable-authority-epoch"
import {
  DeviceAuthority,
  DeviceAuthorityError,
  GateFence,
  type ReconcileCallbacks,
} from "../src/server/fence"
import { Gates } from "../src/server/gate-registry"
import { ProxyNotices } from "../src/server/proxy-notices"
import {
  _vaultStateCacheModelInternals,
  type CachedEntry,
  type DurableAuthoritySnapshot,
  type IncomingEntry,
  ProxyReads,
  type VaultStateCachePermission,
  type VaultStateRevGuard,
} from "../src/server/proxy-reads"
import { ProxyTokenExpiries } from "../src/server/proxy-token-expiries"
import {
  allocateVaultStateReadSeq,
  ProxyVaultState,
  tagVaultStateRead,
  type VaultState,
  VaultStateUnavailable,
  vaultStateReadWindow,
} from "../src/server/proxy-vault-state"

/**
 * Single executable explicit-state model check + independent table-derived oracle +
 * real async Gate production adapter (`ProxyReads.makeLayer` + real SQLite + real
 * `syncVaultBlocks` / `syncVaultStartOver` / `GateFence`).
 *
 * Pinned jointly agreed schedule table:
 * - File: `handoffs/known-device-confirmation/gate-sessions/gate-fence-schedule-table-v2.md`
 * - Exact SHA-256: `2f983c811cb0732c84a49adf8e39ec53f8c8f644866d240ea496d46e677777f8`
 */
const SCHEDULE_TABLE_FILE = "gate-fence-schedule-table-v2.md"
const SCHEDULE_TABLE_SHA256 =
  "2f983c811cb0732c84a49adf8e39ec53f8c8f644866d240ea496d46e677777f8" as const

const VAULT_A = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
const VAULT_B = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
const VAULT_C = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
const SINCE_ISO = "2026-12-15T12:00:00Z"
const WINDOW_END_ISO = "2026-12-15T13:00:00Z"
const BLOCK_END_ISO = "2099-12-31T23:59:59Z"
const BLOCK_AGENT_A = "block-agent-a"
const BLOCK_AGENT_B = "block-agent-b"

type TableRowId =
  | "R01_first_fence_sql_fault_or_corrupt"
  | "R02_same_or_different_fence_coalescing"
  | "R03_revalidation_and_null_reset"
  | "R04_active_overlaps_fence"
  | "R05_poll_commit_return_teardown_recheck"
  | "R06_faults_across_write_commit_reval"
  | "R07_fresh_latest_pause_before_publish"
  | "R08_ab_adoption_single_use_and_guards"
  | "R09_fence_causally_bound_to_retired_a"
  | "R10_null_id_fence_ambiguous_spanning_adoption"
  | "R11_ordered_recovery_and_rev_advance"
  | "R12_restart_before_or_after_durable_write"
  | "R13_cold_startup_restricted_corrupt_reconcile"
  | "R14_restart_with_volatile_pending_fence"

type FaultKind =
  | "none"
  | "sql_unreadable"
  | "sql_corrupt_empty_id"
  | "transport_loss"
  | "cancel_before_commit"
  | "cancel_after_commit_before_return"
  | "indeterminate_recheck"
  | "concurrent_publish_gap"
  | "paused_latest_concurrent_fence"
  | "paused_latest_concurrent_adoption"
  | "paused_fresh_concurrent_foreground_adoption"
  | "paused_latest_concurrent_foreground_adoption"
  | "paused_fresh_concurrent_direct_block_sync"
  | "paused_latest_concurrent_direct_block_sync"
  | "restart_before_write"
  | "restart_after_write"
  | "startup_reconcile_fault"
  | "adoption_between_sample_and_delivery"
  | "teardown_stamped_retirement"

const ALL_TABLE_ROWS: ReadonlyArray<TableRowId> = [
  "R01_first_fence_sql_fault_or_corrupt",
  "R02_same_or_different_fence_coalescing",
  "R03_revalidation_and_null_reset",
  "R04_active_overlaps_fence",
  "R05_poll_commit_return_teardown_recheck",
  "R06_faults_across_write_commit_reval",
  "R07_fresh_latest_pause_before_publish",
  "R08_ab_adoption_single_use_and_guards",
  "R09_fence_causally_bound_to_retired_a",
  "R10_null_id_fence_ambiguous_spanning_adoption",
  "R11_ordered_recovery_and_rev_advance",
  "R12_restart_before_or_after_durable_write",
  "R13_cold_startup_restricted_corrupt_reconcile",
  "R14_restart_with_volatile_pending_fence",
]

type DurableAuthorityKind = "unobserved" | "observed_null" | "A" | "B"
type DurablePosture = "staged" | "enforced" | "reset_pending" | "fenced"
type SqlHealth = "readable" | "unreadable" | "corrupt_empty_id"
type AdoptionEvidence = "absent" | "pending_ab" | "mismatched_ac" | "consumed_ab"

interface DurableState {
  readonly kind: DurableAuthorityKind
  readonly posture: DurablePosture
  readonly gen: number
  readonly epoch: number
  readonly fence: number
  readonly blocksAppliedRev: number | undefined
  readonly blocksObservedRev: number | undefined
  readonly adoptionEvidence: AdoptionEvidence
  readonly adoptionConsumeCount: number
  readonly cleanupCount: number
  readonly sqlHealth: SqlHealth
  /** True while startup reconciliation (`pauseForStartupReconcile`) holds persisted enforced in `reset_pending`. */
  readonly pendingReconcile: boolean
  /** Durable `agent_blocks` projection class (`block_a` for A, `block_b` for adopted B). */
  readonly activeBlocks?: "none" | "block_a" | "block_b" | undefined
}

type ObsKind =
  | "active_a_staged"
  | "active_a_enforced"
  | "active_b_enforced"
  | "active_c_foreign"
  | "identified_fenced_a"
  | "identified_fenced_b"
  | "identified_reset_pending_b"
  | "state_absent_gen0_null"
  | "state_absent_gen0_explicit_a"
  | "state_absent_proj_null"
  | "genuine_uninitialized_null"
  | "transport_error"

interface ProducerObs {
  readonly kind: ObsKind
  readonly gen: number
  readonly epoch: number
  readonly fence: number
  readonly blocksRev: number | undefined
  /**
   * Explicit actual producer sample provenance (independent of HTTP request start and arrival):
   * - `"under_a_before_adoption"`: actually sampled from A before adoption (may arrive before OR after adoption!)
   * - `"under_b_after_adoption"`: actually sampled from B after adoption
   * - `"current"`: sampled from the current authority
   */
  readonly sampleOrigin: "under_a_before_adoption" | "under_b_after_adoption" | "current"
}

const vaultIdOf = (kind: "A" | "B" | "C"): string =>
  kind === "A" ? VAULT_A : kind === "B" ? VAULT_B : VAULT_C

const obsVaultStateCache = new WeakMap<ProducerObs, VaultState | null>()

const obsToVaultState = (obs: ProducerObs): VaultState | undefined => {
  const cached = obsVaultStateCache.get(obs)
  if (cached !== undefined) return cached === null ? undefined : cached
  const computed = obsToVaultStateUncached(obs)
  obsVaultStateCache.set(obs, computed ?? null)
  return computed
}

const obsToVaultStateUncached = (obs: ProducerObs): VaultState | undefined => {
  switch (obs.kind) {
    case "transport_error":
      return undefined
    case "active_a_staged":
      return {
        vault: "unlocked",
        since: SINCE_ISO,
        window_ends_at: WINDOW_END_ISO,
        locked_by: null,
        vault_id: VAULT_A,
        enforcement_mode: "staged",
        enforcement_generation: "0",
        global_signout_epoch: String(obs.epoch),
        state_seq: 1,
        audit_records: 1,
        blocks: [],
        ...(obs.blocksRev === undefined ? {} : { blocks_rev: String(obs.blocksRev) }),
      }
    case "active_a_enforced":
      return {
        vault: "unlocked",
        since: SINCE_ISO,
        window_ends_at: WINDOW_END_ISO,
        locked_by: null,
        vault_id: VAULT_A,
        enforcement_mode: "enforced",
        enforcement_generation: String(obs.gen),
        global_signout_epoch: String(obs.epoch),
        fence_seq: String(obs.fence),
        state_seq: Math.max(1, obs.fence),
        audit_records: Math.max(1, obs.fence),
        blocks: [],
        ...(obs.blocksRev === undefined ? {} : { blocks_rev: String(obs.blocksRev) }),
      }
    case "active_b_enforced":
      return {
        vault: "unlocked",
        since: SINCE_ISO,
        window_ends_at: WINDOW_END_ISO,
        locked_by: null,
        vault_id: VAULT_B,
        enforcement_mode: "enforced",
        enforcement_generation: String(obs.gen),
        global_signout_epoch: String(obs.epoch),
        fence_seq: String(obs.fence),
        state_seq: Math.max(1, obs.fence),
        audit_records: Math.max(1, obs.fence),
        blocks: [],
        ...(obs.blocksRev === undefined ? {} : { blocks_rev: String(obs.blocksRev) }),
      }
    case "active_c_foreign":
      return {
        vault: "unlocked",
        since: SINCE_ISO,
        window_ends_at: WINDOW_END_ISO,
        locked_by: null,
        vault_id: VAULT_C,
        enforcement_mode: "enforced",
        enforcement_generation: String(obs.gen),
        global_signout_epoch: String(obs.epoch),
        fence_seq: String(obs.fence),
        state_seq: Math.max(1, obs.fence),
        audit_records: Math.max(1, obs.fence),
        blocks: [],
        ...(obs.blocksRev === undefined ? {} : { blocks_rev: String(obs.blocksRev) }),
      }
    case "identified_fenced_a":
      return {
        vault: "unlocked",
        since: SINCE_ISO,
        window_ends_at: WINDOW_END_ISO,
        locked_by: null,
        vault_id: VAULT_A,
        enforcement_mode: "fenced",
        enforcement_generation: String(obs.gen),
        global_signout_epoch: String(obs.epoch),
        fence_seq: String(obs.fence),
        blocks: [],
        ...(obs.blocksRev === undefined ? {} : { blocks_rev: String(obs.blocksRev) }),
      }
    case "identified_fenced_b":
      return {
        vault: "unlocked",
        since: SINCE_ISO,
        window_ends_at: WINDOW_END_ISO,
        locked_by: null,
        vault_id: VAULT_B,
        enforcement_mode: "fenced",
        enforcement_generation: String(obs.gen),
        global_signout_epoch: String(obs.epoch),
        fence_seq: String(obs.fence),
        blocks: [],
        ...(obs.blocksRev === undefined ? {} : { blocks_rev: String(obs.blocksRev) }),
      }
    case "identified_reset_pending_b":
      return {
        vault: "unlocked",
        since: SINCE_ISO,
        window_ends_at: WINDOW_END_ISO,
        locked_by: null,
        vault_id: VAULT_B,
        enforcement_mode: "reset_pending",
        enforcement_generation: String(obs.gen),
        global_signout_epoch: String(obs.epoch),
        fence_seq: String(obs.fence),
        blocks: [],
        ...(obs.blocksRev === undefined ? {} : { blocks_rev: String(obs.blocksRev) }),
      }
    case "state_absent_gen0_null":
      return {
        vault: "uninitialized",
        since: SINCE_ISO,
        window_ends_at: null,
        locked_by: null,
        vault_id: null,
        enforcement_mode: "fenced",
        enforcement_generation: "0",
        global_signout_epoch: "1",
        blocks: [],
      }
    case "state_absent_gen0_explicit_a":
      return {
        vault: "locked",
        since: SINCE_ISO,
        window_ends_at: null,
        locked_by: "window",
        vault_id: VAULT_A,
        enforcement_mode: "fenced",
        enforcement_generation: "0",
        global_signout_epoch: "1",
        blocks: [],
      }
    case "state_absent_proj_null":
      return {
        vault: "uninitialized",
        since: SINCE_ISO,
        window_ends_at: null,
        locked_by: null,
        vault_id: null,
        enforcement_mode: "fenced",
        enforcement_generation: String(obs.gen),
        global_signout_epoch: String(obs.epoch),
        fence_seq: String(obs.fence),
        blocks: [],
        ...(obs.blocksRev === undefined ? {} : { blocks_rev: String(obs.blocksRev) }),
      }
    case "genuine_uninitialized_null":
      return {
        vault: "uninitialized",
        since: SINCE_ISO,
        window_ends_at: null,
        locked_by: null,
        vault_id: null,
        enforcement_mode: "uninitialized",
        enforcement_generation: "0",
        global_signout_epoch: "1",
        blocks: [],
      }
  }
}

const durableSnapshotCache = new WeakMap<DurableState, DurableAuthoritySnapshot>()

const durableToSnapshot = (d: DurableState): DurableAuthoritySnapshot => {
  const cached = durableSnapshotCache.get(d)
  if (cached !== undefined) return cached
  const snap = durableToSnapshotUncached(d)
  durableSnapshotCache.set(d, snap)
  return snap
}

const durableToSnapshotUncached = (d: DurableState): DurableAuthoritySnapshot => {
  if (d.sqlHealth === "corrupt_empty_id") {
    return {
      meta_vault_id: d.kind === "A" || d.kind === "B" ? (d.posture === "staged" ? null : "") : null,
      meta_enforcement_mode: d.posture === "staged" ? "staged" : d.posture,
      meta_enforcement_generation: d.posture === "staged" ? 0 : d.gen,
      meta_global_signout_epoch: d.epoch,
      meta_last_fence_seq: d.posture === "staged" ? 0 : d.fence,
      meta_pending_reconcile_vault_id: null,
      meta_pending_reconcile_generation: 0,
      wm_vault_id: "",
      wm_enforcement_generation: d.posture === "staged" ? 0 : d.gen,
      wm_legacy_authority_observed: d.posture === "staged" ? 1 : 0,
      wm_fence_seq: d.fence,
      wm_global_signout_epoch: d.epoch,
      wm_blocks_applied_fence_seq: d.fence,
      wm_blocks_applied_global_signout_epoch: d.epoch,
      wm_blocks_applied_rev: d.blocksAppliedRev === undefined ? null : String(d.blocksAppliedRev),
      wm_blocks_observed_rev: d.blocksObservedRev === undefined ? null : String(d.blocksObservedRev),
      vw_vault_id: null,
    }
  }
  if (d.kind === "unobserved") {
    return {
      meta_vault_id: null,
      meta_enforcement_mode: "staged",
      meta_enforcement_generation: 0,
      meta_global_signout_epoch: 1,
      meta_last_fence_seq: 0,
      meta_pending_reconcile_vault_id: null,
      meta_pending_reconcile_generation: 0,
      wm_vault_id: null,
      wm_enforcement_generation: null,
      wm_legacy_authority_observed: null,
      wm_fence_seq: null,
      wm_global_signout_epoch: null,
      wm_blocks_applied_fence_seq: null,
      wm_blocks_applied_global_signout_epoch: null,
      wm_blocks_applied_rev: null,
      wm_blocks_observed_rev: null,
      vw_vault_id: null,
    }
  }
  if (d.kind === "observed_null") {
    return {
      meta_vault_id: null,
      meta_enforcement_mode: "staged",
      meta_enforcement_generation: 0,
      meta_global_signout_epoch: 1,
      meta_last_fence_seq: 0,
      meta_pending_reconcile_vault_id: null,
      meta_pending_reconcile_generation: 0,
      wm_vault_id: null,
      wm_enforcement_generation: 0,
      wm_legacy_authority_observed: 1,
      wm_fence_seq: 0,
      wm_global_signout_epoch: 1,
      wm_blocks_applied_fence_seq: 0,
      wm_blocks_applied_global_signout_epoch: 1,
      wm_blocks_applied_rev: null,
      wm_blocks_observed_rev: null,
      vw_vault_id: null,
    }
  }
  const vid = vaultIdOf(d.kind)
  if (d.posture === "staged") {
    return {
      meta_vault_id: null,
      meta_enforcement_mode: "staged",
      meta_enforcement_generation: 0,
      meta_global_signout_epoch: d.epoch,
      meta_last_fence_seq: 0,
      meta_pending_reconcile_vault_id: null,
      meta_pending_reconcile_generation: 0,
      wm_vault_id: vid,
      wm_enforcement_generation: 0,
      wm_legacy_authority_observed: 1,
      wm_fence_seq: 0,
      wm_global_signout_epoch: d.epoch,
      wm_blocks_applied_fence_seq: 0,
      wm_blocks_applied_global_signout_epoch: d.epoch,
      wm_blocks_applied_rev: d.blocksAppliedRev === undefined ? null : String(d.blocksAppliedRev),
      wm_blocks_observed_rev: d.blocksObservedRev === undefined ? null : String(d.blocksObservedRev),
      vw_vault_id: vid,
    }
  }
  return {
    meta_vault_id: vid,
    meta_enforcement_mode: d.posture,
    meta_enforcement_generation: d.gen,
    meta_global_signout_epoch: d.epoch,
    meta_last_fence_seq: d.fence,
    meta_pending_reconcile_vault_id: d.pendingReconcile ? vid : null,
    meta_pending_reconcile_generation: d.pendingReconcile ? d.gen : 0,
    wm_vault_id: vid,
    wm_enforcement_generation: d.gen,
    wm_legacy_authority_observed: 0,
    wm_fence_seq: d.fence,
    wm_global_signout_epoch: d.epoch,
    wm_blocks_applied_fence_seq: d.fence,
    wm_blocks_applied_global_signout_epoch: d.epoch,
    wm_blocks_applied_rev: d.blocksAppliedRev === undefined ? null : String(d.blocksAppliedRev),
    wm_blocks_observed_rev: d.blocksObservedRev === undefined ? null : String(d.blocksObservedRev),
    vw_vault_id: vid,
  }
}

// ============================================================================
// INDEPENDENT TABLE-DERIVED SPECIFICATION ORACLE
// Derived strictly from `gate-fence-schedule-table-v2.md` (`2f983c81…`).
// Shares ZERO implementation code with `proxy-reads.ts` and updates its own
// obligations strictly from input events & durable state — NEVER from
// production acceptance, production permission flags, or production resolvers.
// ============================================================================

interface OraclePreWriterFloor {
  readonly kind: "A" | "B"
  readonly gen: number
  readonly epoch: number
  readonly fence: number
  readonly blocksRev: number | undefined
}

interface OracleActiveWriter {
  readonly id: number
  readonly startSeq: number
  readonly floor: OraclePreWriterFloor
}

interface OracleRestriction {
  /** `"A"` | `"B"` | `"null"` when causally bound; `"ambiguous"` when unconfirmed outage `vault_id: null`. */
  readonly attribution: "A" | "B" | "null" | "ambiguous"
  readonly shape: "explicit_identified" | "state_absent_gen0" | "state_absent_proj"
  /** Exact bound authority floors (ONLY from independently confirmed authority, NEVER from unattributed projection). */
  readonly boundVault?: "A" | "B" | undefined
  readonly boundGen: number | undefined
  readonly boundEpoch: number | undefined
  readonly boundFence: number | undefined
  readonly boundBlocksRev: number | undefined
  /** Unattributed projection counters (used only to test staleness against durable/pre-writer floors; never raised onto bound floors). */
  readonly projGen: number | undefined
  readonly projEpoch: number | undefined
  readonly projFence: number | undefined
  readonly projBlocksRev: number | undefined
  /** Read-order barrier: any active read with `startSeq <= barrierSeq` overlaps this fence. */
  readonly barrierSeq: number
  /** Pre-writer durable floors independently captured from overlapping same-Vault writers. */
  readonly preWriterFloors: ReadonlyArray<OraclePreWriterFloor>
}

interface OracleValidatedProducerFloor {
  readonly vault: "A" | "B"
  readonly gen: number
  readonly epoch: number
  readonly fence: number
  readonly blocksRev: number | undefined
  readonly startSeq: number
}

interface SpecOracleState {
  readonly restrictions: ReadonlyArray<OracleRestriction>
  readonly activeWriterFloors: ReadonlyArray<OracleActiveWriter>
  /** Authenticated active producer observations that independently passed `specCanDurableAcceptOpen` at delivery (NEVER provisional production cache state!). */
  readonly validatedProducerFloors: ReadonlyArray<OracleValidatedProducerFloor>
  readonly lastAcceptedOpen:
    | {
        readonly vault: "A" | "B" | "null"
        readonly gen: number
        readonly epoch: number
        readonly fence: number | undefined
        readonly blocksRev: number | undefined
        readonly startSeq: number
        readonly endSeq: number
      }
    | undefined
  readonly bootedClean: boolean
}

const emptyOracleState = (): SpecOracleState => ({
  restrictions: [],
  activeWriterFloors: [],
  validatedProducerFloors: [],
  lastAcceptedOpen: undefined,
  bootedClean: true,
})

const specValidatedFloorKey = (f: OracleValidatedProducerFloor): string =>
  `${f.vault}:${f.gen}:${f.epoch}:${f.fence}:${f.blocksRev ?? "-"}`

const specRecordValidatedProducerFloor = (
  oracle: SpecOracleState,
  durable: DurableState,
  obs: ProducerObs,
  startSeq: number,
): SpecOracleState => {
  if (!specCanDurableAcceptOpen(durable, obs)) return oracle
  const vault: "A" | "B" | undefined =
    obs.kind === "active_a_staged" || obs.kind === "active_a_enforced"
      ? "A"
      : obs.kind === "active_b_enforced"
        ? "B"
        : undefined
  if (vault === undefined) return oracle
  const entry: OracleValidatedProducerFloor = {
    vault,
    gen: obs.kind === "active_a_staged" ? 0 : obs.gen,
    epoch: obs.epoch,
    fence: obs.kind === "active_a_staged" ? 0 : obs.fence,
    blocksRev: obs.blocksRev,
    startSeq,
  }
  const k = specValidatedFloorKey(entry)
  const existing = oracle.validatedProducerFloors.find((x) => specValidatedFloorKey(x) === k)
  if (existing !== undefined) {
    if (existing.startSeq >= startSeq) return oracle
    return {
      ...oracle,
      validatedProducerFloors: [
        ...oracle.validatedProducerFloors.filter((x) => specValidatedFloorKey(x) !== k),
        entry,
      ],
    }
  }
  return {
    ...oracle,
    validatedProducerFloors: [...oracle.validatedProducerFloors, entry],
  }
}

const specDurableFloorRev = (d: DurableState): number | undefined => {
  if (d.blocksAppliedRev === undefined) return d.blocksObservedRev
  if (d.blocksObservedRev === undefined) return d.blocksAppliedRev
  return Math.max(d.blocksAppliedRev, d.blocksObservedRev)
}

const mergeOracleFloors = (
  a: ReadonlyArray<OraclePreWriterFloor>,
  b: ReadonlyArray<OraclePreWriterFloor>,
): ReadonlyArray<OraclePreWriterFloor> => {
  if (a.length === 0) return b
  if (b.length === 0) return a
  const seen = new Set<string>()
  const out: Array<OraclePreWriterFloor> = []
  for (const f of [...a, ...b]) {
    const k = `${f.kind}:${f.gen}:${f.epoch}:${f.fence}:${f.blocksRev ?? "-"}`
    if (!seen.has(k)) {
      seen.add(k)
      out.push(f)
    }
  }
  return out
}

const specFloorKey = (f: OraclePreWriterFloor): string =>
  `${f.kind}:${f.gen}:${f.epoch}:${f.fence}:${f.blocksRev ?? "-"}`

const specRestrictionDedupKeyCache = new WeakMap<OracleRestriction, string>()

const specRestrictionDedupKey = (r: OracleRestriction): string => {
  const cached = specRestrictionDedupKeyCache.get(r)
  if (cached !== undefined) return cached
  const pws = r.preWriterFloors
  let pw = ""
  if (pws.length === 1) {
    const f = pws[0]
    pw = f === undefined ? "" : specFloorKey(f)
  } else if (pws.length > 1) {
    pw = pws.map(specFloorKey).sort().join(",")
  }
  const key = `${r.attribution}|${r.shape}|bv=${r.boundVault ?? ""}|bg=${r.boundGen ?? ""}|be=${r.boundEpoch ?? ""}|bf=${r.boundFence ?? ""}|br=${r.boundBlocksRev ?? ""}|pg=${r.projGen ?? ""}|pe=${r.projEpoch ?? ""}|pf=${r.projFence ?? ""}|pr=${r.projBlocksRev ?? ""}|pw=${pw}`
  specRestrictionDedupKeyCache.set(r, key)
  return key
}

const specAddRestriction = (
  existing: ReadonlyArray<OracleRestriction>,
  next: OracleRestriction,
): ReadonlyArray<OracleRestriction> => {
  const k = specRestrictionDedupKey(next)
  const prev = existing.find((x) => specRestrictionDedupKey(x) === k)
  if (prev === undefined) return [...existing, next]
  const merged: OracleRestriction = {
    ...prev,
    barrierSeq: Math.max(prev.barrierSeq, next.barrierSeq),
  }
  return [...existing.filter((x) => specRestrictionDedupKey(x) !== k), merged]
}

const specProjSatisfiesFloors = (
  obs: { readonly gen: number; readonly epoch: number; readonly fence: number; readonly blocksRev: number | undefined },
  posture: DurablePosture,
  gen: number,
  epoch: number,
  fence: number,
  rev: number | undefined,
): boolean => {
  if (obs.gen < gen) return false
  if (obs.gen === gen) {
    if (posture !== "staged") {
      if (obs.epoch < epoch) return false
      if (obs.fence < fence) return false
    }
    if (rev !== undefined && (obs.blocksRev === undefined || obs.blocksRev < rev)) return false
  }
  return true
}

/**
 * Independently evaluates whether an incoming fence observation creates a required
 * restriction obligation under `gate-fence-schedule-table-v2.md`, using ONLY input
 * events, explicit causal sample provenance, durable state at check/publish, and the
 * oracle's own independently validated state (`lastAcceptedOpen`, `validatedProducerFloors`,
 * `activeWriterFloors`) — ZERO reliance on provisional production cache output!
 */
const specObserveFenceEvent = (
  oracle: SpecOracleState,
  durableAtCheck: DurableState,
  durableAtPublish: DurableState,
  obs: ProducerObs,
  endSeq: number,
  causal?: {
    readonly sampledUnder?: "A" | "B" | "null" | undefined
    readonly startSeq?: number | undefined
  },
): { readonly oracle: SpecOracleState; readonly requiredObligation: boolean } => {
  const isFenceObs =
    obs.kind === "state_absent_gen0_null" ||
    obs.kind === "state_absent_gen0_explicit_a" ||
    obs.kind === "state_absent_proj_null" ||
    obs.kind === "identified_fenced_a" ||
    obs.kind === "identified_fenced_b" ||
    obs.kind === "identified_reset_pending_b"
  if (!isFenceObs) {
    return { oracle, requiredObligation: false }
  }
  const overlappingWriters = oracle.activeWriterFloors
    .filter((w) => w.startSeq <= endSeq)
    .map((w) => w.floor)

  // Only waive an older fence (`endSeq < lastAcceptedOpen.startSeq`) when `lastAcceptedOpen` ALREADY
  // strictly advanced past the fence's authority floors (never waive against an unchanged equal-counter open!).
  const openStrictlyAdvancedOver = (d: DurableState): boolean => {
    const lo = oracle.lastAcceptedOpen
    if (lo === undefined || endSeq >= lo.startSeq) return false
    const dVault: "A" | "B" | "null" = d.kind === "A" ? "A" : d.kind === "B" ? "B" : "null"
    if (lo.vault !== dVault) return false
    const dGen = d.posture === "staged" ? 0 : d.gen
    if (lo.gen > dGen) return true
    if (lo.gen < dGen) return false
    const fenceAdv = d.posture !== "staged" && lo.fence !== undefined && lo.fence > d.fence
    const epochAdv = lo.epoch > d.epoch
    return fenceAdv || epochAdv
  }

  // Causal attribution: explicit wire `vault_id: A`, OR confirmed against readable durable A BEFORE adoption.
  // Note: `sampledUnder === "A"` alone on an unconfirmed `vault_id: null` reply delivered AFTER B adopted
  // does NOT confer causal proof to Gate (no wire identity and no pre-adoption confirmation under A).
  const confirmedUnderABeforeAdoption =
    durableAtCheck.sqlHealth === "readable" &&
    durableAtCheck.kind === "A" &&
    (causal?.sampledUnder === undefined || causal.sampledUnder === "A")

  if (obs.kind === "state_absent_gen0_explicit_a") {
    if (
      (durableAtPublish.sqlHealth === "readable" && (durableAtPublish.kind === "B" || durableAtPublish.kind === "observed_null")) ||
      oracle.lastAcceptedOpen?.vault === "B" ||
      oracle.validatedProducerFloors.some((f) => f.vault === "B")
    ) {
      return { oracle, requiredObligation: false }
    }
    if (durableAtPublish.sqlHealth === "readable" && openStrictlyAdvancedOver(durableAtPublish)) {
      return { oracle, requiredObligation: false }
    }
    const readableA = durableAtPublish.sqlHealth === "readable" && durableAtPublish.kind === "A"
    const restriction: OracleRestriction = {
      attribution: "A",
      shape: "state_absent_gen0",
      boundGen: readableA ? (durableAtPublish.posture === "staged" ? 0 : durableAtPublish.gen) : undefined,
      boundEpoch: readableA ? durableAtPublish.epoch : undefined,
      boundFence: readableA ? (durableAtPublish.posture === "staged" ? undefined : durableAtPublish.fence) : undefined,
      boundBlocksRev: readableA ? specDurableFloorRev(durableAtPublish) : undefined,
      projGen: undefined,
      projEpoch: undefined,
      projFence: undefined,
      projBlocksRev: undefined,
      barrierSeq: endSeq,
      preWriterFloors: readableA ? [] : overlappingWriters,
    }
    return {
      oracle: { ...oracle, restrictions: specAddRestriction(oracle.restrictions, restriction) },
      requiredObligation: true,
    }
  }

  if (obs.kind === "state_absent_gen0_null") {
    // Confirmed against readable durable A BEFORE adoption, then verified A -> B adoption committed before publish -> retired with A!
    if (
      confirmedUnderABeforeAdoption &&
      durableAtPublish.sqlHealth === "readable" &&
      (durableAtPublish.kind === "B" || durableAtPublish.kind === "observed_null")
    ) {
      return { oracle, requiredObligation: false }
    }
    if (durableAtCheck.sqlHealth !== "readable" && durableAtPublish.sqlHealth !== "readable") {
      // Unconfirmed outage null-ID fence: strictly ambiguous regardless of warm cached A or `sampledUnder`!
      const restriction: OracleRestriction = {
        attribution: "ambiguous",
        shape: "state_absent_gen0",
        boundGen: undefined,
        boundEpoch: undefined,
        boundFence: undefined,
        boundBlocksRev: undefined,
        projGen: undefined,
        projEpoch: undefined,
        projFence: undefined,
        projBlocksRev: undefined,
        barrierSeq: endSeq,
        preWriterFloors: overlappingWriters,
      }
      return {
        oracle: { ...oracle, restrictions: specAddRestriction(oracle.restrictions, restriction) },
        requiredObligation: true,
      }
    }
    const d = durableAtPublish.sqlHealth === "readable" ? durableAtPublish : durableAtCheck
    if (openStrictlyAdvancedOver(d)) {
      return { oracle, requiredObligation: false }
    }
    const attr: "A" | "B" | "null" = d.kind === "A" ? "A" : d.kind === "B" ? "B" : "null"
    const restriction: OracleRestriction = {
      attribution: attr,
      shape: "state_absent_gen0",
      boundGen: d.kind === "unobserved" || d.kind === "observed_null" || d.posture === "staged" ? 0 : d.gen,
      boundEpoch: d.kind === "unobserved" ? undefined : d.epoch,
      boundFence: d.kind === "unobserved" || d.kind === "observed_null" || d.posture === "staged" ? undefined : d.fence,
      boundBlocksRev: d.kind === "unobserved" || d.kind === "observed_null" ? undefined : specDurableFloorRev(d),
      projGen: undefined,
      projEpoch: undefined,
      projFence: undefined,
      projBlocksRev: undefined,
      barrierSeq: endSeq,
      preWriterFloors: [],
    }
    return {
      oracle: { ...oracle, restrictions: specAddRestriction(oracle.restrictions, restriction) },
      requiredObligation: true,
    }
  }

  if (obs.kind === "state_absent_proj_null") {
    if (
      confirmedUnderABeforeAdoption &&
      durableAtPublish.sqlHealth === "readable" &&
      (durableAtPublish.kind === "B" || durableAtPublish.kind === "observed_null")
    ) {
      return { oracle, requiredObligation: false }
    }
    if (durableAtCheck.sqlHealth !== "readable" && durableAtPublish.sqlHealth !== "readable") {
      // Waive a delayed outage projection ONLY when an independently oracle-verified published
      // open observation started strictly AFTER this fence ended (`lo.startSeq > endSeq`) and
      // strictly advanced past this projection's counters — NEVER on an overlapping or
      // still-provisional active read!
      const lo = oracle.lastAcceptedOpen
      const supersededByPublishedRecovery =
        lo !== undefined &&
        lo.startSeq > endSeq &&
        (lo.vault === "A" || lo.vault === "B") &&
        !specProjSatisfiesFloors(obs, "enforced", lo.gen, lo.epoch, lo.fence ?? 0, lo.blocksRev)
      if (supersededByPublishedRecovery) {
        return { oracle, requiredObligation: false }
      }
      // Unconfirmed outage null-ID projection fence: strictly ambiguous, NEVER raising bound floors from `obs`!
      const restriction: OracleRestriction = {
        attribution: "ambiguous",
        shape: "state_absent_proj",
        boundGen: undefined,
        boundEpoch: undefined,
        boundFence: undefined,
        boundBlocksRev: undefined,
        projGen: obs.gen,
        projEpoch: obs.epoch,
        projFence: obs.fence,
        projBlocksRev: obs.blocksRev,
        barrierSeq: endSeq,
        preWriterFloors: overlappingWriters,
      }
      return {
        oracle: { ...oracle, restrictions: specAddRestriction(oracle.restrictions, restriction) },
        requiredObligation: true,
      }
    }
    const d = durableAtPublish.sqlHealth === "readable" ? durableAtPublish : durableAtCheck
    // When SQLite was readable at check, check `obs` against BOTH `durableAtCheck` and the committed
    // floors of `durableAtPublish` (even if SQLite briefly became unreadable after a higher-counter
    // writer committed): a stale lower-counter projection (`fence=4 < 5`) cannot retire a higher floor!
    const committedFloorRef =
      durableAtPublish.kind === d.kind && durableAtPublish.posture === d.posture
        ? {
            gen: Math.max(d.posture === "staged" ? 0 : d.gen, durableAtPublish.posture === "staged" ? 0 : durableAtPublish.gen),
            epoch: Math.max(d.epoch, durableAtPublish.epoch),
            fence: Math.max(d.posture === "staged" ? 0 : d.fence, durableAtPublish.posture === "staged" ? 0 : durableAtPublish.fence),
            rev:
              specDurableFloorRev(d) !== undefined && specDurableFloorRev(durableAtPublish) !== undefined
                ? Math.max(specDurableFloorRev(d) ?? 0, specDurableFloorRev(durableAtPublish) ?? 0)
                : (specDurableFloorRev(durableAtPublish) ?? specDurableFloorRev(d)),
          }
        : {
            gen: d.posture === "staged" ? 0 : d.gen,
            epoch: d.epoch,
            fence: d.posture === "staged" ? 0 : d.fence,
            rev: specDurableFloorRev(d),
          }
    const liveOk =
      d.kind === "unobserved" || d.kind === "observed_null"
        ? true
        : specProjSatisfiesFloors(
            obs,
            d.posture,
            committedFloorRef.gen,
            committedFloorRef.epoch,
            committedFloorRef.fence,
            committedFloorRef.rev,
          )
    // Pre-writer floor toleration applies when the fence was recorded provisionally during an outage
    // (`durableAtCheck.sqlHealth !== "readable"`) or confirmed before the writer committed; an already-readable
    // `durableAtCheck` with strictly higher floors rejects genuinely stale lower-counter projections.
    const writerOk =
      !liveOk &&
      durableAtCheck.sqlHealth !== "readable" &&
      (d.kind === "A" || d.kind === "B") &&
      overlappingWriters.some(
        (pw) => pw.kind === d.kind && specProjSatisfiesFloors(obs, d.posture, pw.gen, pw.epoch, pw.fence, pw.blocksRev),
      )
    if (!liveOk && !writerOk) {
      return { oracle, requiredObligation: false }
    }
    // Check ONLY independently verified, PUBLISHED, and strictly NON-OVERLAPPING `lastAcceptedOpen`
    // (NEVER an overlapping or still-provisional pre-publication active read from `validatedProducerFloors`!):
    // a lower projection (`fence=4 < 5`) is stale only when a published same-Vault `fence=5` open
    // observation either started strictly AFTER this fence ended (`lo.startSeq > endSeq`) or ended
    // strictly BEFORE this fence started (`lo.endSeq < startSeq`).
    if ((durableAtCheck.sqlHealth === "readable" || durableAtPublish.sqlHealth === "readable") && (d.kind === "A" || d.kind === "B")) {
      const lo = oracle.lastAcceptedOpen
      const nonOverlappingOpen =
        lo !== undefined &&
        lo.vault === d.kind &&
        (lo.startSeq > endSeq || (causal?.startSeq !== undefined && lo.endSeq < causal.startSeq))
      if (nonOverlappingOpen && lo !== undefined) {
        const openOk = specProjSatisfiesFloors(
          obs,
          d.posture,
          lo.gen,
          lo.epoch,
          lo.fence ?? 0,
          lo.blocksRev,
        )
        if (!openOk) return { oracle, requiredObligation: false }
      }
    }
    const attr: "A" | "B" | "null" = d.kind === "A" ? "A" : d.kind === "B" ? "B" : "null"
    const restriction: OracleRestriction = {
      attribution: attr,
      shape: "state_absent_proj",
      boundGen: d.kind === "unobserved" || d.kind === "observed_null" || d.posture === "staged" ? 0 : d.gen,
      boundEpoch: d.kind === "unobserved" ? undefined : d.epoch,
      boundFence: d.kind === "unobserved" || d.kind === "observed_null" || d.posture === "staged" ? undefined : d.fence,
      boundBlocksRev: d.kind === "unobserved" || d.kind === "observed_null" ? undefined : specDurableFloorRev(d),
      projGen: obs.gen,
      projEpoch: obs.epoch,
      projFence: obs.fence,
      projBlocksRev: obs.blocksRev,
      barrierSeq: endSeq,
      preWriterFloors: writerOk ? overlappingWriters : [],
    }
    return {
      oracle: { ...oracle, restrictions: specAddRestriction(oracle.restrictions, restriction) },
      requiredObligation: true,
    }
  }

  // Identified `fenced` / `reset_pending` observation (`identified_fenced_a`, `identified_fenced_b`, `identified_reset_pending_b`):
  const targetVault: "A" | "B" = obs.kind === "identified_fenced_a" ? "A" : "B"
  if (oracle.lastAcceptedOpen !== undefined && oracle.lastAcceptedOpen.vault === targetVault) {
    const openPosture = oracle.lastAcceptedOpen.gen >= 1 ? "enforced" : "staged"
    const openOk = specProjSatisfiesFloors(
      obs,
      openPosture,
      oracle.lastAcceptedOpen.gen,
      oracle.lastAcceptedOpen.epoch,
      oracle.lastAcceptedOpen.fence ?? 0,
      oracle.lastAcceptedOpen.blocksRev,
    )
    if (!openOk) return { oracle, requiredObligation: false }
  }
  if (durableAtPublish.sqlHealth !== "readable") {
    const restriction: OracleRestriction = {
      attribution: targetVault,
      shape: "explicit_identified",
      boundGen: obs.gen,
      boundEpoch: obs.epoch,
      boundFence: obs.fence,
      boundBlocksRev: obs.blocksRev,
      projGen: obs.gen,
      projEpoch: obs.epoch,
      projFence: obs.fence,
      projBlocksRev: obs.blocksRev,
      barrierSeq: endSeq,
      preWriterFloors: overlappingWriters,
    }
    return {
      oracle: { ...oracle, restrictions: specAddRestriction(oracle.restrictions, restriction) },
      requiredObligation: true,
    }
  }
  if (durableAtPublish.kind !== targetVault) return { oracle, requiredObligation: false }
  if (durableAtPublish.posture === "staged" && obs.gen >= 1) return { oracle, requiredObligation: false }
  const ok = specProjSatisfiesFloors(
    obs,
    durableAtPublish.posture,
    durableAtPublish.posture === "staged" ? 0 : durableAtPublish.gen,
    durableAtPublish.epoch,
    durableAtPublish.posture === "staged" ? 0 : durableAtPublish.fence,
    specDurableFloorRev(durableAtPublish),
  )
  const writerOk =
    !ok &&
    durableAtCheck.sqlHealth !== "readable" &&
    overlappingWriters.some(
      (pw) => pw.kind === targetVault && specProjSatisfiesFloors(obs, durableAtPublish.posture, pw.gen, pw.epoch, pw.fence, pw.blocksRev),
    )
  if (!ok && !writerOk) return { oracle, requiredObligation: false }
  if (oracle.lastAcceptedOpen !== undefined && oracle.lastAcceptedOpen.vault === targetVault) {
    const openOk = specProjSatisfiesFloors(
      obs,
      durableAtPublish.posture,
      oracle.lastAcceptedOpen.gen,
      oracle.lastAcceptedOpen.epoch,
      oracle.lastAcceptedOpen.fence ?? 0,
      oracle.lastAcceptedOpen.blocksRev,
    )
    if (!openOk) return { oracle, requiredObligation: false }
  }
  for (const vf of oracle.validatedProducerFloors) {
    if (vf.vault !== targetVault) continue
    const openOk = specProjSatisfiesFloors(obs, durableAtPublish.posture, vf.gen, vf.epoch, vf.fence, vf.blocksRev)
    if (!openOk) return { oracle, requiredObligation: false }
  }
  const restriction: OracleRestriction = {
    attribution: targetVault,
    shape: "explicit_identified",
    boundGen: obs.gen,
    boundEpoch: obs.epoch,
    boundFence: obs.fence,
    boundBlocksRev: obs.blocksRev,
    projGen: obs.gen,
    projEpoch: obs.epoch,
    projFence: obs.fence,
    projBlocksRev: obs.blocksRev,
    barrierSeq: endSeq,
    preWriterFloors: writerOk ? overlappingWriters : [],
  }
  return {
    oracle: { ...oracle, restrictions: specAddRestriction(oracle.restrictions, restriction) },
    requiredObligation: true,
  }
}

const specCanDurableAcceptOpen = (d: DurableState, obs: ProducerObs): boolean => {
  if (d.sqlHealth !== "readable") return false
  if (obs.kind === "transport_error") return false
  if (
    obs.kind === "identified_fenced_a" ||
    obs.kind === "identified_fenced_b" ||
    obs.kind === "identified_reset_pending_b" ||
    obs.kind === "state_absent_gen0_null" ||
    obs.kind === "state_absent_gen0_explicit_a" ||
    obs.kind === "state_absent_proj_null"
  ) {
    return false
  }
  if (d.posture === "reset_pending" || d.posture === "fenced" || d.pendingReconcile) {
    return false
  }
  if (d.kind === "unobserved" || d.kind === "observed_null") {
    return obs.kind !== "active_c_foreign"
  }
  const expectedKind: ObsKind =
    d.kind === "A"
      ? d.posture === "staged"
        ? "active_a_staged"
        : "active_a_enforced"
      : "active_b_enforced"
  if (obs.kind !== expectedKind) return false
  if (d.posture === "enforced") {
    if (obs.gen !== d.gen) return false
    if (obs.epoch < d.epoch) return false
    if (obs.fence < d.fence) return false
  }
  const revFloor = specDurableFloorRev(d)
  if (revFloor !== undefined && (obs.blocksRev === undefined || obs.blocksRev < revFloor)) {
    return false
  }
  return true
}

const specIsRestrictionStillRelevant = (
  d: DurableState,
  r: OracleRestriction,
): "active" | "retired" | "indeterminate" => {
  if (d.sqlHealth !== "readable") return "indeterminate"
  if (d.kind === "unobserved") return "active"
  if (d.kind === "observed_null") {
    if (r.attribution === "A" || r.attribution === "B") return "retired"
    return "active"
  }
  // Durable authority is identified A or B:
  if (r.attribution !== "ambiguous" && r.attribution !== d.kind) {
    return "retired"
  }
  // Same Vault OR ambiguous unconfirmed null-ID:
  if (r.shape === "state_absent_proj" || (r.shape === "explicit_identified" && r.projGen !== undefined)) {
    const liveOk =
      r.projGen !== undefined &&
      specProjSatisfiesFloors(
        {
          gen: r.projGen,
          epoch: r.projEpoch ?? 0,
          fence: r.projFence ?? 0,
          blocksRev: r.projBlocksRev,
        },
        d.posture,
        d.posture === "staged" ? 0 : d.gen,
        d.epoch,
        d.posture === "staged" ? 0 : d.fence,
        specDurableFloorRev(d),
      )
    if (liveOk) return "active"
    for (const pw of r.preWriterFloors) {
      if (
        pw.kind === d.kind &&
        r.projGen !== undefined &&
        specProjSatisfiesFloors(
          {
            gen: r.projGen,
            epoch: r.projEpoch ?? 0,
            fence: r.projFence ?? 0,
            blocksRev: r.projBlocksRev,
          },
          d.posture,
          pw.gen,
          pw.epoch,
          pw.fence,
          pw.blocksRev,
        )
      ) {
        return "active"
      }
    }
    return "retired"
  }
  return "active"
}

const specResolvePreWriterOnlyFloor = (
  d: DurableState,
  r: OracleRestriction,
): OraclePreWriterFloor | undefined => {
  if (r.shape !== "state_absent_proj" || r.projGen === undefined) return undefined
  if (d.kind !== "A" && d.kind !== "B") return undefined
  const proj = {
    gen: r.projGen,
    epoch: r.projEpoch ?? 0,
    fence: r.projFence ?? 0,
    blocksRev: r.projBlocksRev,
  }
  const liveOk = specProjSatisfiesFloors(
    proj,
    d.posture,
    d.posture === "staged" ? 0 : d.gen,
    d.epoch,
    d.posture === "staged" ? 0 : d.fence,
    specDurableFloorRev(d),
  )
  if (liveOk) return undefined
  return r.preWriterFloors.find(
    (pw) => pw.kind === d.kind && specProjSatisfiesFloors(proj, d.posture, pw.gen, pw.epoch, pw.fence, pw.blocksRev),
  )
}

/**
 * Independent table-derived safety check for publishing an OPEN `VaultState` answer.
 * Returns `{ mustRefuse: true, reason }` whenever `gate-fence-schedule-table-v2.md`
 * forbids publishing open state for `(d, oracle, obs, startSeq)`.
 */
const specCheckOpenPublication = (
  d: DurableState,
  oracle: SpecOracleState,
  obs: ProducerObs,
  startSeq: number,
): { readonly mustRefuse: boolean; readonly reason: string } => {
  if (!specCanDurableAcceptOpen(d, obs)) {
    return {
      mustRefuse: true,
      reason: `durable authority (${d.kind}/${d.posture}/${d.sqlHealth}) rejects open ${obs.kind}`,
    }
  }
  const obsVault: "A" | "B" | "null" =
    obs.kind === "active_a_staged" || obs.kind === "active_a_enforced"
      ? "A"
      : obs.kind === "active_b_enforced"
        ? "B"
        : "null"
  for (const r of oracle.restrictions) {
    const rel = specIsRestrictionStillRelevant(d, r)
    if (rel === "indeterminate") {
      return { mustRefuse: true, reason: "indeterminate durable authority preserves stored restriction" }
    }
    if (rel === "retired") continue
    if (startSeq <= r.barrierSeq) {
      return {
        mustRefuse: true,
        reason: `overlapping active read (startSeq=${startSeq} <= barrier=${r.barrierSeq}) cannot reopen restriction (${r.attribution}/${r.shape})`,
      }
    }
    const useBound = r.boundVault === undefined || r.boundVault === d.kind
    const pwFloor = !useBound || r.boundGen === undefined ? specResolvePreWriterOnlyFloor(d, r) : undefined
    const effGen = (useBound ? r.boundGen : undefined) ?? pwFloor?.gen ?? (d.posture === "staged" ? 0 : d.gen)
    const effEpoch = (useBound ? r.boundEpoch : undefined) ?? pwFloor?.epoch ?? d.epoch
    const effFence =
      (useBound ? r.boundFence : undefined) ??
      (pwFloor !== undefined ? (d.posture === "staged" ? undefined : pwFloor.fence) : d.posture === "staged" ? undefined : d.fence)
    if (obs.gen < effGen) {
      return { mustRefuse: true, reason: `open gen ${obs.gen} < restricted gen ${effGen}` }
    }
    if (obs.gen === effGen) {
      const epochAdv = effEpoch !== undefined && obs.epoch > effEpoch
      const fenceAdv = effFence !== undefined && obs.fence > effFence
      if (!epochAdv && !fenceAdv) {
        return {
          mustRefuse: true,
          reason: `equal-counter ${obsVault} (gen=${obs.gen},epoch=${obs.epoch},fence=${obs.fence}) cannot reopen ${r.attribution}/${r.shape} restriction`,
        }
      }
    }
  }
  if (oracle.lastAcceptedOpen !== undefined && oracle.lastAcceptedOpen.vault !== obsVault) {
    if (startSeq <= oracle.lastAcceptedOpen.endSeq) {
      return { mustRefuse: true, reason: "overlapping cross-Vault read cannot publish" }
    }
  }
  return { mustRefuse: false, reason: "admissible" }
}

// ============================================================================
// BOUNDED SYNCHRONOUS PRODUCTION MODEL DRIVER
// Directly executes `_vaultStateCacheModelInternals` from `proxy-reads.ts`
// across every await/sample/delivery/commit/teardown/restart boundary.
// ============================================================================

const {
  resolveDurableRetirementAuthority,
  checkDurableVaultStateCacheAdmissionFromSnapshot,
  validateVaultStateRetirementForSnapshot,
  updateVaultStateEntry,
  upgradeIndeterminateVaultStateEntry,
  vaultStateRetirementKey,
  observedPrevVaultId,
  isWellFormedOutageRestriction,
  indeterminateStateAbsentPermission,
  confirmedIdentifiedRestrictionPermission,
  allowCachePermission,
  denyCachePermission,
} = _vaultStateCacheModelInternals

type UpdaterFn = typeof updateVaultStateEntry

interface ModelRetirementNode {
  readonly key: string | undefined
  readonly value: VaultState
  readonly permission: VaultStateCachePermission | undefined
  readonly entry: CachedEntry<VaultState, VaultStateUnavailable, VaultStateRevGuard>
  readonly preWriterSnaps: ReadonlyArray<DurableAuthoritySnapshot>
}

interface ModelRetirementHistory {
  readonly basePrevEntry: CachedEntry<VaultState, VaultStateUnavailable, VaultStateRevGuard>
  readonly chain: ReadonlyArray<ModelRetirementNode>
}

interface ModelStoredEntry {
  readonly entry: CachedEntry<VaultState, VaultStateUnavailable, VaultStateRevGuard>
  readonly retirement: ModelRetirementHistory | undefined
}

interface ActiveWriterRecord {
  readonly id: number
  readonly startSeq: number
  readonly snap: DurableAuthoritySnapshot
}

type TaskPhase =
  | "not_started"
  | "started_waiting_sample"
  | "sampled_in_flight"
  | "sampled_pre_writer"
  | "writer_registered_pre_commit"
  | "committed_before_callback_return"
  | "returned_pre_recheck"
  | "checked_permission_pre_publish"
  | "published_pre_post_recheck"
  | "fresh_validated_pre_live_check"
  | "latest_captured_pre_validate"
  | "latest_validated_pre_live_check"
  | "done"

interface ModelTask {
  readonly id: string
  readonly role: "poll_writer" | "fresh" | "duplicate" | "latest_reader" | "foreground_adopt" | "foreground_blocks_advance"
  readonly obs: ProducerObs
  readonly writerEffect?:
    | { readonly kind: "same_vault_advance"; readonly fence: number; readonly blocksRev: number }
    | { readonly kind: "adopt_b"; readonly bGen: number; readonly bEpoch: number; readonly bFence: number; readonly bRev: number }
    | { readonly kind: "legacy_null_reset" }
  readonly phase: TaskPhase
  readonly startSeq: number
  readonly endSeq: number
  readonly sampledUnder: "A" | "B" | "null" | undefined
  readonly preWriterSnap: DurableAuthoritySnapshot | undefined
  readonly durableAtPermission: DurableState | undefined
  readonly registeredWriterId: number | undefined
  readonly permission: VaultStateCachePermission | undefined
  readonly insertedAnswerRef: number | undefined
  readonly insertedRetirementTag: number | undefined
  readonly capturedLatestState?: VaultState | undefined
  readonly capturedLatestStartSeq?: number | undefined
  readonly latestValidatedAllowed?: boolean | undefined
  readonly durableAtLatestValidate?: DurableState | undefined
  readonly freshValidatedAllowed?: boolean | undefined
  readonly freshValidatedIndeterminate?: boolean | undefined
  readonly durableAtFreshValidate?: DurableState | undefined
  readonly capturedWriterGen?: number | undefined
  readonly capturedDurableAuthGen?: number | undefined
  readonly prevEntry: CachedEntry<VaultState, VaultStateUnavailable, VaultStateRevGuard> | undefined
  readonly prevRetirement: ModelRetirementHistory | undefined
}

interface ModelState {
  readonly durable: DurableState
  readonly stored: ModelStoredEntry
  readonly activeWriters: ReadonlyArray<ActiveWriterRecord>
  readonly tasks: ReadonlyArray<ModelTask>
  readonly oracle: SpecOracleState
  readonly nextSeq: number
  readonly answerTagCounter: number
  readonly retirementTagCounter: number
  readonly writerGenCounter?: number | undefined
  readonly durableAuthorityGen?: number | undefined
  readonly restartDone: boolean
  readonly faultBudget: number
  readonly lastOutputOpen: boolean
}

const emptyCachedEntry = (): CachedEntry<VaultState, VaultStateUnavailable, VaultStateRevGuard> => ({
  startSeq: 0,
  endSeq: 0,
  answer: Option.none(),
  meta: undefined,
})

const emptyStoredEntry = (): ModelStoredEntry => ({
  entry: emptyCachedEntry(),
  retirement: undefined,
})

const snapSignatureCache = new WeakMap<DurableAuthoritySnapshot, string>()

const snapSignature = (s: DurableAuthoritySnapshot): string => {
  const cached = snapSignatureCache.get(s)
  if (cached !== undefined) return cached
  const sig = `${s.meta_vault_id ?? "null"}:${s.meta_enforcement_mode ?? "null"}:${s.meta_enforcement_generation ?? ""}:${s.meta_global_signout_epoch ?? ""}:${s.meta_last_fence_seq ?? ""}:${s.meta_pending_reconcile_vault_id ?? "null"}:${s.meta_pending_reconcile_generation ?? ""}|${s.wm_vault_id ?? "null"}:${s.wm_enforcement_generation ?? ""}:${s.wm_legacy_authority_observed ?? ""}:${s.wm_fence_seq ?? ""}:${s.wm_global_signout_epoch ?? ""}:${s.wm_blocks_applied_fence_seq ?? ""}:${s.wm_blocks_applied_global_signout_epoch ?? ""}:${s.wm_blocks_applied_rev ?? "null"}:${s.wm_blocks_observed_rev ?? "null"}|${s.vw_vault_id ?? "null"}`
  snapSignatureCache.set(s, sig)
  return sig
}

const mergeSnaps = (
  a: ReadonlyArray<DurableAuthoritySnapshot>,
  b: ReadonlyArray<DurableAuthoritySnapshot>,
): ReadonlyArray<DurableAuthoritySnapshot> => {
  if (a.length === 0) return b
  if (b.length === 0) return a
  const seen = new Set<string>()
  const out: Array<DurableAuthoritySnapshot> = []
  for (const s of [...a, ...b]) {
    const k = snapSignature(s)
    if (!seen.has(k)) {
      seen.add(k)
      out.push(s)
    }
  }
  return out
}

const prodCapturePreWriter = (
  d: DurableState,
): Option.Option<DurableAuthoritySnapshot> | "indeterminate" => {
  if (d.sqlHealth === "unreadable") return "indeterminate"
  const snap = durableToSnapshot(d)
  const auth = resolveDurableRetirementAuthority(snap)
  if (auth._tag === "invalid") return "indeterminate"
  return Option.some(snap)
}

const prodCheckPermission = (
  d: DurableState,
  prevMeta: VaultStateRevGuard | undefined,
  state: VaultState,
): VaultStateCachePermission => {
  if (d.sqlHealth === "unreadable") {
    return isWellFormedOutageRestriction(state)
      ? indeterminateStateAbsentPermission(observedPrevVaultId(prevMeta))
      : denyCachePermission
  }
  return checkDurableVaultStateCacheAdmissionFromSnapshot(durableToSnapshot(d), prevMeta, state)
}

const prodRevalidateRetirement = (
  d: DurableState,
  state: VaultState,
  permission: VaultStateCachePermission | undefined,
  preWriterSnaps: ReadonlyArray<DurableAuthoritySnapshot>,
) => {
  if (d.sqlHealth === "unreadable") return { _tag: "indeterminate" as const }
  const snap = durableToSnapshot(d)
  return validateVaultStateRetirementForSnapshot(
    snap,
    resolveDurableRetirementAuthority(snap),
    state,
    permission,
    preWriterSnaps.length > 0 ? preWriterSnaps : undefined,
  )
}

const prodResolveFallback = (
  d: DurableState,
  history: ModelRetirementHistory,
  extraSnaps: ReadonlyArray<DurableAuthoritySnapshot>,
): { readonly _tag: "indeterminate" } | { readonly _tag: "resolved"; readonly stored: ModelStoredEntry } => {
  const preds = history.chain.slice(1)
  if (preds.length === 0) {
    return {
      _tag: "resolved",
      stored: { entry: { ...history.basePrevEntry, answer: Option.none() }, retirement: undefined },
    }
  }
  for (let i = 0; i < preds.length; i += 1) {
    const p = preds[i]
    if (p === undefined) continue
    const st = prodRevalidateRetirement(d, p.value, p.permission, mergeSnaps(p.preWriterSnaps, extraSnaps))
    if (st._tag === "indeterminate") return { _tag: "indeterminate" }
    if (st._tag === "valid") {
      const upgradedEntry =
        st.upgradedPermission !== undefined
          ? upgradeIndeterminateVaultStateEntry(p.entry, p.value, st.upgradedPermission)
          : p.entry
      const upgradedNode: ModelRetirementNode =
        st.upgradedPermission !== undefined
          ? {
              key: vaultStateRetirementKey(p.value, st.upgradedPermission),
              value: p.value,
              permission: st.upgradedPermission,
              entry: upgradedEntry,
              preWriterSnaps: [],
            }
          : p
      return {
        _tag: "resolved",
        stored: {
          entry: upgradedNode.entry,
          retirement: {
            basePrevEntry: history.basePrevEntry,
            chain: [upgradedNode, ...preds.slice(i + 1)],
          },
        },
      }
    }
  }
  return {
    _tag: "resolved",
    stored: { entry: { ...history.basePrevEntry, answer: Option.none() }, retirement: undefined },
  }
}

const prodUnregisterWriter = (
  stored: ModelStoredEntry,
  activeWriters: ReadonlyArray<ActiveWriterRecord>,
  oracle: SpecOracleState,
  writerId: number | undefined,
  writerStartSeq: number,
  writerSnap: DurableAuthoritySnapshot | undefined,
): {
  readonly stored: ModelStoredEntry
  readonly activeWriters: ReadonlyArray<ActiveWriterRecord>
  readonly oracle: SpecOracleState
  readonly replacedRetirement: boolean
} => {
  if (writerId === undefined || writerSnap === undefined) {
    return { stored, activeWriters, oracle, replacedRetirement: false }
  }
  const nextWriters = activeWriters.filter((w) => w.id !== writerId)
  // Independently stamp the oracle's own writer floor onto overlapping ambiguous oracle restrictions before removing:
  const oracleWriter = oracle.activeWriterFloors.find((w) => w.id === writerId)
  const nextOracleWriters = oracle.activeWriterFloors.filter((w) => w.id !== writerId)
  const nextOracle: SpecOracleState =
    oracleWriter !== undefined
      ? {
          ...oracle,
          activeWriterFloors: nextOracleWriters,
          restrictions: oracle.restrictions.map((r) =>
            r.attribution === "ambiguous" && r.barrierSeq >= oracleWriter.startSeq
              ? { ...r, preWriterFloors: mergeOracleFloors(r.preWriterFloors, [oracleWriter.floor]) }
              : r,
          ),
        }
      : { ...oracle, activeWriterFloors: nextOracleWriters }

  if (stored.retirement === undefined) {
    return { stored, activeWriters: nextWriters, oracle: nextOracle, replacedRetirement: false }
  }
  let changed = false
  const nextChain = stored.retirement.chain.map((node) => {
    if (node.permission?.indeterminateDurableBinding !== true || node.entry.endSeq < writerStartSeq) {
      return node
    }
    const merged = mergeSnaps(node.preWriterSnaps, [writerSnap])
    if (merged.length === node.preWriterSnaps.length) return node
    changed = true
    return { ...node, preWriterSnaps: merged }
  })
  return {
    stored: changed
      ? { entry: stored.entry, retirement: { basePrevEntry: stored.retirement.basePrevEntry, chain: nextChain } }
      : stored,
    activeWriters: nextWriters,
    oracle: nextOracle,
    replacedRetirement: changed,
  }
}

/**
 * Lossless order-isomorphic canonicalizer: preserves EVERY piece of durable,
 * cache, retirement-base, pre-writer snapshot content, in-flight task
 * permission/rollback, and independent oracle state that any future production
 * or oracle step can read, while normalizing strictly ordered sequence numbers
 * to compact ranks `1..k`.
 */
// Reusable sequence-rank scratch buffers and WeakMap caches for lossless canonicalization.
let seqSeenBuf = new Uint8Array(64)
let seqRankBuf = new Int32Array(64)
const seqListBuf: Array<number> = []

const addSeqToBuf = (n: number | undefined): void => {
  if (n === undefined || n <= 0) return
  if (n >= seqSeenBuf.length) {
    let nextLen = seqSeenBuf.length
    while (nextLen <= n) nextLen *= 2
    const nextSeen = new Uint8Array(nextLen)
    nextSeen.set(seqSeenBuf)
    seqSeenBuf = nextSeen
    const nextRank = new Int32Array(nextLen)
    nextRank.set(seqRankBuf)
    seqRankBuf = nextRank
  }
  if (seqSeenBuf[n] === 0) {
    seqSeenBuf[n] = 1
    seqListBuf.push(n)
  }
}

const addEntrySeqsToBuf = (e: CachedEntry<VaultState, VaultStateUnavailable, VaultStateRevGuard> | undefined): void => {
  if (e === undefined) return
  addSeqToBuf(e.startSeq)
  addSeqToBuf(e.endSeq)
  const m = e.meta
  if (m !== undefined) {
    addSeqToBuf(m.acceptedEndSeq)
    addSeqToBuf(m.requireNonOverlappingRecoveryAfterSeq)
  }
}

const addRetSeqsToBuf = (ret: ModelRetirementHistory | undefined): void => {
  if (ret === undefined) return
  addEntrySeqsToBuf(ret.basePrevEntry)
  const chain = ret.chain
  for (let i = 0; i < chain.length; i += 1) {
    const n = chain[i]
    if (n !== undefined) addEntrySeqsToBuf(n.entry)
  }
}

const seqRankOf = (n: number | undefined): number => (n === undefined || n <= 0 ? 0 : (seqRankBuf[n] ?? 0))

const makeStringInterner = () => {
  const table = new Map<string, number>()
  return (raw: string): number => {
    const existing = table.get(raw)
    if (existing !== undefined) return existing
    const id = table.size + 1
    table.set(raw, id)
    return id
  }
}

const internDurableStr = makeStringInterner()
const durableKeyCache = new WeakMap<DurableState, number>()
const durableKeyOf = (d: DurableState | undefined): number => {
  if (d === undefined) return 0
  const cached = durableKeyCache.get(d)
  if (cached !== undefined) return cached
  const id = internDurableStr(
    `${d.kind}/${d.posture}/g${d.gen}e${d.epoch}f${d.fence}r${d.blocksAppliedRev ?? "-"}.${d.blocksObservedRev ?? "-"}/${d.adoptionEvidence}/c${d.adoptionConsumeCount}.${d.cleanupCount}/${d.sqlHealth}/p${d.pendingReconcile ? 1 : 0}/b=${d.activeBlocks ?? "none"}`,
  )
  durableKeyCache.set(d, id)
  return id
}

const internVsStr = makeStringInterner()
const vsKeyCache = new WeakMap<VaultState, number>()
const vsKeyOf = (v: VaultState): number => {
  const cached = vsKeyCache.get(v)
  if (cached !== undefined) return cached
  const id = internVsStr(
    `${v.vault}:${v.vault_id ?? "null"}:${v.enforcement_mode ?? ""}:${v.enforcement_generation ?? ""}:${v.global_signout_epoch ?? ""}:${v.fence_seq ?? ""}:${v.blocks_rev ?? ""}`,
  )
  vsKeyCache.set(v, id)
  return id
}

const internPermStr = makeStringInterner()
const permKeyCache = new WeakMap<VaultStateCachePermission, number>()
const permKeyOf = (p: VaultStateCachePermission | undefined): number => {
  if (p === undefined) return 0
  const cached = permKeyCache.get(p)
  if (cached !== undefined) return cached
  const sd = p.durableRestrictionSeed
  const sdKey =
    sd === undefined
      ? "ns"
      : `${sd.vaultId ?? "null"}:${sd.effectiveGen}:${sd.epoch ?? ""}:${sd.fenceSeq ?? ""}:${sd.blocksRev?.toString() ?? ""}:${sd.durableAnchored ? 1 : 0}`
  const cp = p.checkedPrevVaultId === undefined ? "u" : (p.checkedPrevVaultId ?? "null")
  const id = internPermStr(
    `${p.allowed ? 1 : 0}:${p.authorizedFromVaultId ?? "null"}->${p.authorizedToVaultId ?? "null"}:r${p.retireAsUnavailable ? 1 : 0}:i${p.indeterminateDurableBinding ? 1 : 0}:cp=${cp}:s=${sdKey}`,
  )
  permKeyCache.set(p, id)
  return id
}

const internSnapStr = makeStringInterner()
const snapIdCache = new WeakMap<DurableAuthoritySnapshot, number>()
const snapIdOf = (s: DurableAuthoritySnapshot): number => {
  const cached = snapIdCache.get(s)
  if (cached !== undefined) return cached
  const id = internSnapStr(snapSignature(s))
  snapIdCache.set(s, id)
  return id
}

const internMetaBaseStr = makeStringInterner()
const metaBaseCache = new WeakMap<VaultStateRevGuard, number>()
const metaBaseOf = (m: VaultStateRevGuard): number => {
  const cached = metaBaseCache.get(m)
  if (cached !== undefined) return cached
  const id = internMetaBaseStr(
    `${m.vaultId ?? "null"}:${m.effectiveGen}:${m.epoch ?? ""}:${m.fenceSeq ?? ""}:${m.blocksRev?.toString() ?? ""}:${m.restricted ? 1 : 0}:${m.unresolvedDurableAuthority ? 1 : 0}`,
  )
  metaBaseCache.set(m, id)
  return id
}

const internRestrictionStr = makeStringInterner()
const restrictionIdCache = new WeakMap<OracleRestriction, number>()
const restrictionIdOf = (r: OracleRestriction): number => {
  const cached = restrictionIdCache.get(r)
  if (cached !== undefined) return cached
  const id = internRestrictionStr(specRestrictionDedupKey(r))
  restrictionIdCache.set(r, id)
  return id
}

const internFloorStr = makeStringInterner()
const floorIdCache = new WeakMap<OraclePreWriterFloor, number>()
const floorIdOf = (f: OraclePreWriterFloor): number => {
  const cached = floorIdCache.get(f)
  if (cached !== undefined) return cached
  const id = internFloorStr(specFloorKey(f))
  floorIdCache.set(f, id)
  return id
}

const internValidFloorStr = makeStringInterner()
const validFloorIdCache = new WeakMap<OracleValidatedProducerFloor, number>()
const validFloorIdOf = (vf: OracleValidatedProducerFloor): number => {
  const cached = validFloorIdCache.get(vf)
  if (cached !== undefined) return cached
  const id = internValidFloorStr(specValidatedFloorKey(vf))
  validFloorIdCache.set(vf, id)
  return id
}

const internTaskId = makeStringInterner()
const internTaskPhase = makeStringInterner()
const internRetNodeKey = makeStringInterner()

const metaKeyOf = (m: VaultStateRevGuard | undefined): string =>
  m === undefined
    ? "0"
    : `${metaBaseOf(m)}:${seqRankOf(m.requireNonOverlappingRecoveryAfterSeq)}:${seqRankOf(m.acceptedEndSeq)}`

const ansKeyOf = (a: Option.Option<{ readonly result: Result.Result<VaultState, VaultStateUnavailable> }>): string => {
  if (Option.isNone(a)) return "0"
  if (Result.isFailure(a.value.result)) return "f"
  return `${vsKeyOf(a.value.result.success)}`
}

const entryKeyOf = (e: CachedEntry<VaultState, VaultStateUnavailable, VaultStateRevGuard> | undefined): string =>
  e === undefined ? "0" : `${seqRankOf(e.startSeq)}-${seqRankOf(e.endSeq)}:${ansKeyOf(e.answer)}:${metaKeyOf(e.meta)}`

const retKeyOf = (ret: ModelRetirementHistory | undefined): string => {
  if (ret === undefined) return "0"
  const chain = ret.chain
  let chainStr = ""
  for (let i = 0; i < chain.length; i += 1) {
    const n = chain[i]
    if (n === undefined) continue
    let snaps = ""
    const ps = n.preWriterSnaps
    if (ps.length === 1) {
      const s0 = ps[0]
      snaps = s0 === undefined ? "" : `${snapIdOf(s0)}`
    } else if (ps.length > 1) {
      snaps = ps
        .map(snapIdOf)
        .sort((a, b) => a - b)
        .join(",")
    }
    const nk = n.key === undefined ? 0 : internRetNodeKey(n.key)
    const part = `${nk}@${vsKeyOf(n.value)}@${permKeyOf(n.permission)}@${entryKeyOf(n.entry)}#${snaps}`
    chainStr = i === 0 ? part : `${chainStr}|${part}`
  }
  return `${entryKeyOf(ret.basePrevEntry)}|${chainStr}`
}

const canonicalizeStateKey = (s: ModelState): string => {
  seqListBuf.length = 0
  addEntrySeqsToBuf(s.stored.entry)
  addRetSeqsToBuf(s.stored.retirement)
  const activeWriters = s.activeWriters
  for (let i = 0; i < activeWriters.length; i += 1) {
    const w = activeWriters[i]
    if (w !== undefined) addSeqToBuf(w.startSeq)
  }
  const tasks = s.tasks
  for (let i = 0; i < tasks.length; i += 1) {
    const t = tasks[i]
    if (t === undefined) continue
    addSeqToBuf(t.startSeq)
    addSeqToBuf(t.endSeq)
    addSeqToBuf(t.capturedLatestStartSeq)
    addEntrySeqsToBuf(t.prevEntry)
    addRetSeqsToBuf(t.prevRetirement)
  }
  const restrictions = s.oracle.restrictions
  for (let i = 0; i < restrictions.length; i += 1) {
    const or = restrictions[i]
    if (or !== undefined) addSeqToBuf(or.barrierSeq)
  }
  const oracleWriters = s.oracle.activeWriterFloors
  for (let i = 0; i < oracleWriters.length; i += 1) {
    const w = oracleWriters[i]
    if (w !== undefined) addSeqToBuf(w.startSeq)
  }
  const validFloors = s.oracle.validatedProducerFloors
  for (let i = 0; i < validFloors.length; i += 1) {
    const vf = validFloors[i]
    if (vf !== undefined) addSeqToBuf(vf.startSeq)
  }
  const lastOpen = s.oracle.lastAcceptedOpen
  if (lastOpen !== undefined) {
    addSeqToBuf(lastOpen.startSeq)
    addSeqToBuf(lastOpen.endSeq)
  }

  // Insertion sort small seq list in place (typically 0..10 elements) and populate dense ranks 1..k.
  const seqCount = seqListBuf.length
  for (let i = 1; i < seqCount; i += 1) {
    const cur = seqListBuf[i]
    if (cur === undefined) continue
    let j = i - 1
    while (j >= 0) {
      const prev = seqListBuf[j]
      if (prev === undefined || prev <= cur) break
      seqListBuf[j + 1] = prev
      j -= 1
    }
    seqListBuf[j + 1] = cur
  }
  for (let i = 0; i < seqCount; i += 1) {
    const v = seqListBuf[i]
    if (v !== undefined) {
      seqRankBuf[v] = i + 1
      seqSeenBuf[v] = 0
    }
  }

  let writersKey = ""
  if (activeWriters.length === 1) {
    const w0 = activeWriters[0]
    if (w0 !== undefined) writersKey = `${seqRankOf(w0.startSeq)}:${snapIdOf(w0.snap)}`
  } else if (activeWriters.length > 1) {
    writersKey = activeWriters
      .map((w) => `${seqRankOf(w.startSeq)}:${snapIdOf(w.snap)}`)
      .sort()
      .join(",")
  }

  let tasksKey = ""
  const wGen = s.writerGenCounter ?? 0
  const dAuthGen = s.durableAuthorityGen ?? 0
  for (let i = 0; i < tasks.length; i += 1) {
    const t = tasks[i]
    if (t === undefined) continue
    const pw = t.preWriterSnap === undefined ? 0 : snapIdOf(t.preWriterSnap)
    const dp = durableKeyOf(t.durableAtPermission)
    const liveRef = t.insertedAnswerRef !== undefined && t.insertedAnswerRef === s.answerTagCounter ? 1 : 0
    const liveRet = t.insertedRetirementTag !== undefined && t.insertedRetirementTag === s.retirementTagCounter ? 1 : 0
    const su = t.sampledUnder === undefined ? 0 : t.sampledUnder === "A" ? 1 : t.sampledUnder === "B" ? 2 : 3
    const latestCap =
      t.phase === "latest_captured_pre_validate" || t.phase === "latest_validated_pre_live_check"
        ? `|${liveRef},${t.capturedWriterGen === wGen ? 1 : 0},${t.capturedDurableAuthGen === dAuthGen ? 1 : 0},${t.capturedLatestState === undefined ? 0 : vsKeyOf(t.capturedLatestState)}@${seqRankOf(t.capturedLatestStartSeq)},${t.latestValidatedAllowed === undefined ? 2 : t.latestValidatedAllowed ? 1 : 0},${durableKeyOf(t.durableAtLatestValidate)}`
        : ""
    const rollback =
      t.phase === "published_pre_post_recheck" || t.phase === "fresh_validated_pre_live_check"
        ? `~${liveRef},${liveRet},${t.capturedWriterGen === wGen ? 1 : 0},${t.capturedDurableAuthGen === dAuthGen ? 1 : 0},${t.freshValidatedAllowed === undefined ? 2 : t.freshValidatedAllowed ? 1 : 0},${t.freshValidatedIndeterminate === undefined ? 2 : t.freshValidatedIndeterminate ? 1 : 0},${durableKeyOf(t.durableAtFreshValidate)},${entryKeyOf(t.prevEntry)},${retKeyOf(t.prevRetirement)}`
        : ""
    const part = `${internTaskId(t.id)}:${internTaskPhase(t.phase)}:${seqRankOf(t.startSeq)}-${seqRankOf(t.endSeq)}:${su}:${t.registeredWriterId !== undefined ? 1 : 0}:${pw}:${dp}:${permKeyOf(t.permission)}${rollback}${latestCap}`
    tasksKey = i === 0 ? part : `${tasksKey};${part}`
  }

  let oracleResKey = ""
  if (restrictions.length === 1) {
    const r0 = restrictions[0]
    if (r0 !== undefined) oracleResKey = `${restrictionIdOf(r0)}@${seqRankOf(r0.barrierSeq)}`
  } else if (restrictions.length > 1) {
    oracleResKey = restrictions
      .map((or) => `${restrictionIdOf(or)}@${seqRankOf(or.barrierSeq)}`)
      .sort()
      .join(",")
  }

  let oracleWritersKey = ""
  if (oracleWriters.length === 1) {
    const w0 = oracleWriters[0]
    if (w0 !== undefined) oracleWritersKey = `${seqRankOf(w0.startSeq)}:${floorIdOf(w0.floor)}`
  } else if (oracleWriters.length > 1) {
    oracleWritersKey = oracleWriters
      .map((w) => `${seqRankOf(w.startSeq)}:${floorIdOf(w.floor)}`)
      .sort()
      .join(",")
  }

  let oracleValidFloorsKey = ""
  if (validFloors.length === 1) {
    const vf0 = validFloors[0]
    if (vf0 !== undefined) oracleValidFloorsKey = `${seqRankOf(vf0.startSeq)}:${validFloorIdOf(vf0)}`
  } else if (validFloors.length > 1) {
    oracleValidFloorsKey = validFloors
      .map((vf) => `${seqRankOf(vf.startSeq)}:${validFloorIdOf(vf)}`)
      .sort()
      .join(",")
  }

  const oracleOpenKey =
    lastOpen === undefined
      ? "0"
      : `${lastOpen.vault}:${lastOpen.gen}:${lastOpen.epoch}:${lastOpen.fence ?? ""}:${lastOpen.blocksRev ?? ""}:${seqRankOf(lastOpen.startSeq)}-${seqRankOf(lastOpen.endSeq)}`
  const out = `${durableKeyOf(s.durable)}||${entryKeyOf(s.stored.entry)}||${retKeyOf(s.stored.retirement)}||${writersKey}||${tasksKey}||${oracleResKey}|${oracleWritersKey}|${oracleValidFloorsKey}|${oracleOpenKey}|${s.oracle.bootedClean ? 1 : 0}||${s.restartDone ? 1 : 0}|${s.faultBudget}|${s.lastOutputOpen ? 1 : 0}`

  for (let i = 0; i < seqCount; i += 1) {
    const v = seqListBuf[i]
    if (v !== undefined) seqRankBuf[v] = 0
  }
  return out
}

interface CoverageMatrix {
  readonly modelHits: Map<string, number>
  readonly adapterHits: Map<string, number>
}

const coverageKeyCache = new Map<TableRowId, Map<FaultKind, string>>()

const recordCoverage = (map: Map<string, number>, row: TableRowId, fault: FaultKind) => {
  let byFault = coverageKeyCache.get(row)
  if (byFault === undefined) {
    byFault = new Map<FaultKind, string>()
    coverageKeyCache.set(row, byFault)
  }
  let k = byFault.get(fault)
  if (k === undefined) {
    k = `${row}::${fault}`
    byFault.set(fault, k)
  }
  map.set(k, (map.get(k) ?? 0) + 1)
}

interface SliceReport {
  readonly name: string
  readonly canonicalStates: number
  readonly transitionsExplored: number
  readonly maxRetirementChainDepth: number
  readonly queueDrainedToFixedPoint: boolean
  readonly recoveryVerified: boolean
}

const MAX_RETIREMENT_CHAIN_BOUND = 8

const vaultStateToSpecObs = (v: VaultState): ProducerObs => {
  const gen = v.enforcement_generation !== undefined ? Number(v.enforcement_generation) : 0
  const epoch = v.global_signout_epoch !== undefined ? Number(v.global_signout_epoch) : 1
  const fence = v.fence_seq !== undefined ? Number(v.fence_seq) : 0
  const blocksRev = v.blocks_rev !== undefined ? Number(v.blocks_rev) : undefined
  if (v.vault === "uninitialized" && v.vault_id === null) {
    return { kind: "genuine_uninitialized_null", gen, epoch, fence, blocksRev, sampleOrigin: "current" }
  }
  if (v.vault_id === VAULT_A) {
    if (v.enforcement_mode === "staged") {
      return { kind: "active_a_staged", gen: 0, epoch, fence: 0, blocksRev, sampleOrigin: "current" }
    }
    if (v.enforcement_mode === "enforced") {
      return { kind: "active_a_enforced", gen, epoch, fence, blocksRev, sampleOrigin: "current" }
    }
    return { kind: "active_c_foreign", gen, epoch, fence, blocksRev, sampleOrigin: "current" }
  }
  if (v.vault_id === VAULT_B && v.enforcement_mode === "enforced") {
    return { kind: "active_b_enforced", gen, epoch, fence, blocksRev, sampleOrigin: "current" }
  }
  // Any other Vault ID (VAULT_C, arbitrary unknown ID, empty string, or missing/null ID on non-uninitialized)
  // is explicitly classified as foreign so it can NEVER silently pass as A!
  return { kind: "active_c_foreign", gen, epoch, fence, blocksRev, sampleOrigin: "current" }
}

const replaceTaskAt = (
  tasks: ReadonlyArray<ModelTask>,
  idx: number,
  nextT: ModelTask,
): ReadonlyArray<ModelTask> => {
  const copy = tasks.slice()
  copy[idx] = nextT
  return copy
}

const exploreSlice = (
  name: string,
  initial: ModelState,
  coverage: Map<string, number>,
  options: {
    readonly allowSqlFaults: boolean
    readonly allowCorruptEmptyId: boolean
    readonly allowRestart: boolean
    readonly recoveryObs: ProducerObs | ((durable: DurableState, oracle: SpecOracleState) => ReadonlyArray<ProducerObs>)
    /** Optional injected updater override used ONLY by the oracle-independence mutation self-test. */
    readonly updaterOverride?: UpdaterFn
  },
): SliceReport => {
  const activeUpdater: UpdaterFn = options.updaterOverride ?? updateVaultStateEntry
  const visited = new Set<string>()
  const queueStates: Array<ModelState | undefined> = [initial]
  const parentIndices: Array<number> = [-1]
  const edgeLabels: Array<string> = [`INIT(${name})`]
  const formatTrace = (idx: number, extraLabel?: string): string => {
    const parts: Array<string> = []
    for (let p = idx; p >= 0; p = parentIndices[p] ?? -1) {
      const lbl = edgeLabels[p]
      if (lbl !== undefined) parts.push(lbl)
    }
    parts.reverse()
    if (extraLabel !== undefined) parts.push(extraLabel)
    return parts.join("\n  -> ")
  }
  visited.add(canonicalizeStateKey(initial))
  let transitionsExplored = 0
  let maxChainDepth = initial.stored.retirement?.chain.length ?? 0
  let recoveryVerified = false

  const enqueue = (
    next: ModelState,
    label: string,
    parentIdx: number,
    opts?: { readonly linearizedAtReadableValidate?: boolean },
  ) => {
    transitionsExplored += 1
    const depth = next.stored.retirement?.chain.length ?? 0
    if (depth > maxChainDepth) maxChainDepth = depth
    if (depth > MAX_RETIREMENT_CHAIN_BOUND) {
      throw new Error(
        `Bounded history invariant violated in ${name}: retirement chain depth ${depth} > ${MAX_RETIREMENT_CHAIN_BOUND}\nTrace:\n${formatTrace(parentIdx, label)}`,
      )
    }
    if (next.durable.adoptionConsumeCount > 1 || next.durable.cleanupCount > 1) {
      throw new Error(
        `Single-use adoption invariant violated in ${name}: consume=${next.durable.adoptionConsumeCount}, cleanup=${next.durable.cleanupCount}\nTrace:\n${formatTrace(parentIdx, label)}`,
      )
    }
    if (next.durable.activeBlocks !== undefined && next.durable.activeBlocks !== "none") {
      if (next.durable.kind === "B" && next.durable.activeBlocks !== "block_b") {
        throw new Error(
          `Durable block projection invariant violated in ${name}: adopted B must retain block_b, got ${next.durable.activeBlocks}\nTrace:\n${formatTrace(parentIdx, label)}`,
        )
      }
      if (next.durable.kind === "A" && next.durable.adoptionEvidence === "pending_ab" && next.durable.activeBlocks !== "block_a") {
        throw new Error(
          `Durable block projection invariant violated in ${name}: pre-adoption A must retain block_a, got ${next.durable.activeBlocks}\nTrace:\n${formatTrace(parentIdx, label)}`,
        )
      }
    }
    if (next.lastOutputOpen) {
      if (next.durable.sqlHealth !== "readable" && opts?.linearizedAtReadableValidate !== true) {
        throw new Error(
          `Oracle safety violation in ${name}: published open state while SQLite=${next.durable.sqlHealth}\nTrace:\n${formatTrace(parentIdx, label)}`,
        )
      }
      if (next.durable.posture === "reset_pending" || next.durable.posture === "fenced" || next.durable.pendingReconcile) {
        throw new Error(
          `Oracle safety violation in ${name}: published open state while durable posture=${next.durable.posture} pendingReconcile=${next.durable.pendingReconcile}\nTrace:\n${formatTrace(parentIdx, label)}`,
        )
      }
    }
    const key = canonicalizeStateKey(next)
    if (!visited.has(key)) {
      visited.add(key)
      queueStates.push(next)
      parentIndices.push(parentIdx)
      edgeLabels.push(label)
    }
  }

  let headIdx = 0
  while (headIdx < queueStates.length) {
    const curIdx = headIdx
    const cur = queueStates[curIdx]
    queueStates[curIdx] = undefined
    headIdx += 1
    if (cur === undefined) break

    // 1. Check `latest` read from this state against the independent SpecOracle!
    if (Option.isSome(cur.stored.entry.answer)) {
      const ans = cur.stored.entry.answer.value.result
      if (Result.isSuccess(ans)) {
        const perm = prodCheckPermission(cur.durable, undefined, ans.success)
        const isOpen = ans.success.enforcement_mode !== "fenced" && ans.success.enforcement_mode !== "reset_pending"
        if (isOpen && perm.allowed) {
          if (
            cur.durable.sqlHealth !== "readable" ||
            cur.durable.posture === "fenced" ||
            cur.durable.posture === "reset_pending" ||
            cur.durable.pendingReconcile
          ) {
            throw new Error(
              `Oracle latest-read violation in ${name}: latest revalidated open answer under ${cur.durable.posture}/${cur.durable.sqlHealth}\nTrace:\n${formatTrace(curIdx)}`,
            )
          }
          // Independent check: verify the open answer served by `latest` against `specCheckOpenPublication`
          // (permits a strictly non-overlapping ordered recovery already in `kept`, refuses any illegal open!).
          const latestVerdict = specCheckOpenPublication(
            cur.durable,
            cur.oracle,
            vaultStateToSpecObs(ans.success),
            cur.stored.entry.startSeq,
          )
          if (latestVerdict.mustRefuse) {
            throw new Error(
              `Oracle latest-read violation in ${name}: latest returned forbidden open answer: ${latestVerdict.reason}\nTrace:\n${formatTrace(curIdx)}`,
            )
          }
        }
      } else if (cur.stored.retirement !== undefined) {
        const retHead = cur.stored.retirement.chain[0]
        if (retHead !== undefined) {
          const activeSnaps = cur.activeWriters
            .filter((w) => w.startSeq <= cur.stored.entry.endSeq)
            .map((w) => w.snap)
          const st = prodRevalidateRetirement(
            cur.durable,
            retHead.value,
            retHead.permission,
            mergeSnaps(retHead.preWriterSnaps, activeSnaps),
          )
          if (cur.durable.sqlHealth !== "readable" && st._tag !== "indeterminate") {
            throw new Error(
              `Oracle violation in ${name}: retirement revalidation under ${cur.durable.sqlHealth} returned ${st._tag} instead of indeterminate\nTrace:\n${formatTrace(curIdx)}`,
            )
          }
          if (cur.durable.sqlHealth !== "readable") {
            recordCoverage(
              coverage,
              "R03_revalidation_and_null_reset",
              cur.durable.sqlHealth === "corrupt_empty_id" ? "sql_corrupt_empty_id" : "sql_unreadable",
            )
          }
        }
      }
    }

    // 2. Step each pending task through its distinct real production boundaries:
    for (let ti = 0; ti < cur.tasks.length; ti += 1) {
      const t = cur.tasks[ti]
      if (t === undefined || t.phase === "done") continue
      const replaceTask = (nextT: ModelTask): ReadonlyArray<ModelTask> =>
        replaceTaskAt(cur.tasks, ti, nextT)

      if (t.phase === "not_started") {
        // Scheduled `latest_reader` (Repo #4 / Repo bc8ce618 #2):
        // Step 1 (`LATEST_CAPTURE`): captures live cached answer before durable validation.
        if (t.role === "latest_reader") {
          if (Option.isNone(cur.stored.entry.answer) || Result.isFailure(cur.stored.entry.answer.value.result)) {
            continue
          }
          const captured = cur.stored.entry.answer.value.result.success
          enqueue(
            {
              ...cur,
              lastOutputOpen: false,
              tasks: replaceTask({
                ...t,
                phase: "latest_captured_pre_validate",
                insertedAnswerRef: cur.answerTagCounter,
                capturedLatestState: captured,
                capturedLatestStartSeq: cur.stored.entry.startSeq,
              }),
            },
            `LATEST_CAPTURE(${t.id},ref=${cur.answerTagCounter})`,
            curIdx,
          )
          continue
        }
        // Foreground adoption writer (`syncStartOverForAuthorize`, Security c9c3e4e6 #1):
        // commits authorized A -> B (`reset_pending`, `block_b`, single-use consume) directly against
        // SQLite WITHOUT going through `ProxyReads.pollVaultState` (so `activeWriters`, `writerGenCounter`,
        // and `kept` are untouched, and ONLY `durableAuthorityGen` advances)!
        if (t.role === "foreground_adopt") {
          const eff = t.writerEffect
          if (
            cur.durable.sqlHealth === "readable" &&
            eff?.kind === "adopt_b" &&
            t.obs.kind === "active_b_enforced" &&
            cur.durable.kind === "A" &&
            cur.durable.posture === "staged" &&
            cur.durable.adoptionEvidence === "pending_ab"
          ) {
            recordCoverage(coverage, "R08_ab_adoption_single_use_and_guards", "none")
            enqueue(
              {
                ...cur,
                durable: {
                  ...cur.durable,
                  kind: "B",
                  posture: "reset_pending",
                  pendingReconcile: true,
                  gen: eff.bGen,
                  epoch: eff.bEpoch,
                  fence: eff.bFence,
                  blocksAppliedRev: eff.bRev,
                  blocksObservedRev: eff.bRev,
                  adoptionEvidence: "consumed_ab",
                  adoptionConsumeCount: cur.durable.adoptionConsumeCount + 1,
                  cleanupCount: cur.durable.cleanupCount + 1,
                  ...(cur.durable.activeBlocks === undefined ? {} : { activeBlocks: "block_b" as const }),
                },
                durableAuthorityGen: (cur.durableAuthorityGen ?? 0) + 1,
                lastOutputOpen: false,
                tasks: replaceTask({ ...t, phase: "done" }),
              },
              `FOREGROUND_ADOPT(${t.id},B)`,
              curIdx,
            )
          }
          continue
        }
        // Direct same-Vault `syncVaultBlocks` / foreground `syncStartOverForAuthorize` floor advance
        // (Development + Security 3526ca7f holds): advances durable `fence`/`blocksAppliedRev`/`blocksObservedRev`
        // outside `ProxyReads.pollVaultState` (leaving `kept`, `activeWriters`, and `writerGenCounter` untouched,
        // advancing shared `durableAuthorityGen` AND stamping overlapping pre-write snapshots onto unresolved
        // indeterminate retirements, mirroring consumer-bound `openDurablePreWriteTracker` + `recordDurablePreWriteSnapshotInTx`)!
        if (t.role === "foreground_blocks_advance") {
          const eff = t.writerEffect
          if (
            eff?.kind === "same_vault_advance" &&
            cur.durable.kind === "A" &&
            !cur.durable.pendingReconcile
          ) {
            recordCoverage(coverage, "R05_poll_commit_return_teardown_recheck", "none")
            const preDurableReadable: DurableState = { ...cur.durable, sqlHealth: "readable" }
            const preSnap = durableToSnapshot(preDurableReadable)
            const pwFloor: OraclePreWriterFloor = {
              kind: "A",
              gen: cur.durable.posture === "staged" ? 0 : cur.durable.gen,
              epoch: cur.durable.epoch,
              fence: cur.durable.posture === "staged" ? 0 : cur.durable.fence,
              blocksRev: specDurableFloorRev(cur.durable),
            }
            const nextStored: ModelStoredEntry =
              cur.stored.retirement !== undefined
                ? {
                    entry: cur.stored.entry,
                    retirement: {
                      basePrevEntry: cur.stored.retirement.basePrevEntry,
                      chain: cur.stored.retirement.chain.map((node) =>
                        node.permission?.indeterminateDurableBinding === true
                          ? { ...node, preWriterSnaps: mergeSnaps(node.preWriterSnaps, [preSnap]) }
                          : node,
                      ),
                    },
                  }
                : cur.stored
            const nextOracle: SpecOracleState = {
              ...cur.oracle,
              restrictions: cur.oracle.restrictions.map((r) => ({
                ...r,
                preWriterFloors: mergeOracleFloors(r.preWriterFloors, [pwFloor]),
              })),
            }
            enqueue(
              {
                ...cur,
                durable: {
                  ...cur.durable,
                  fence: Math.max(cur.durable.fence, eff.fence),
                  blocksAppliedRev: Math.max(cur.durable.blocksAppliedRev ?? 0, eff.blocksRev),
                  blocksObservedRev: Math.max(cur.durable.blocksObservedRev ?? 0, eff.blocksRev),
                },
                stored: nextStored,
                oracle: nextOracle,
                durableAuthorityGen: (cur.durableAuthorityGen ?? 0) + 1,
                lastOutputOpen: false,
                tasks: replaceTask({ ...t, phase: "done" }),
              },
              `DIRECT_SYNC_VAULT_BLOCKS(${t.id},f=${eff.fence},rev=${eff.blocksRev})`,
              curIdx,
            )
          }
          continue
        }
        const startSeq = cur.nextSeq
        enqueue(
          {
            ...cur,
            nextSeq: startSeq + 1,
            lastOutputOpen: false,
            tasks: replaceTask({ ...t, phase: "started_waiting_sample", startSeq }),
          },
          `START(${t.id},s=${startSeq})`,
          curIdx,
        )
        continue
      }

      // Scheduled `latest_reader` Step 2 (`LATEST_VALIDATE`): captures `beforeAdmitGen` (`writerGenCounter`)
      // and shared `durableAuthorityGen`, runs durable `revalidateCached`, and PAUSES BEFORE the
      // live-Ref/writer/epoch check so concurrent fences or adoptions (including foreground
      // `syncStartOverForAuthorize` and post-commit-interrupted poll writers!) can interleave!
      if (t.phase === "latest_captured_pre_validate") {
        const capState = t.capturedLatestState
        if (capState === undefined) continue
        const stillAllowed = prodCheckPermission(cur.durable, undefined, capState).allowed
        enqueue(
          {
            ...cur,
            lastOutputOpen: false,
            tasks: replaceTask({
              ...t,
              phase: "latest_validated_pre_live_check",
              latestValidatedAllowed: stillAllowed,
              durableAtLatestValidate: cur.durable,
              capturedWriterGen: cur.writerGenCounter ?? 0,
              capturedDurableAuthGen: cur.durableAuthorityGen ?? 0,
            }),
          },
          `LATEST_VALIDATE(${t.id},allowed=${stillAllowed ? 1 : 0},durable=${cur.durable.kind})`,
          curIdx,
        )
        continue
      }

      // Scheduled `latest_reader` Step 3 (`LATEST_LIVE_CHECK`): checks `inFlightBeforeAdmitCount` (`activeWriters`),
      // `beforeAdmitGen` (`writerGenCounter`), shared `durableAuthorityGen`, and live Ref
      // (`cur.answerTagCounter === t.insertedAnswerRef`) AFTER durable validation already completed!
      if (t.phase === "latest_validated_pre_live_check") {
        const capState = t.capturedLatestState
        if (capState === undefined) continue
        const stillAllowed = t.latestValidatedAllowed === true
        const stillLive = cur.answerTagCounter === t.insertedAnswerRef
        // Callback lifetime (`inFlightBeforeAdmitCount`) ends at `CALLBACK_RETURN` / cancel / interrupt,
        // distinct from `activeWriters` which retains `preWriterSnap` through `returned_pre_recheck`!
        const writerInFlight = cur.tasks.some(
          (x) =>
            x.role === "poll_writer" &&
            (x.phase === "writer_registered_pre_commit" || x.phase === "committed_before_callback_return"),
        )
        const writerGenChanged = (cur.writerGenCounter ?? 0) !== (t.capturedWriterGen ?? 0)
        const durableAuthGenChanged = (cur.durableAuthorityGen ?? 0) !== (t.capturedDurableAuthGen ?? 0)
        let stored = cur.stored
        let nextAnsTag = cur.answerTagCounter
        let nextRetTag = cur.retirementTagCounter
        let returnedOpen = false
        if (!stillAllowed) {
          if (stillLive) {
            stored = { entry: { ...cur.stored.entry, answer: Option.none() }, retirement: undefined }
            nextAnsTag += 1
            nextRetTag += 1
          }
        } else if (!stillLive || writerInFlight) {
          if (cur.durable.kind === "B" && t.durableAtLatestValidate?.kind === "A") {
            recordCoverage(coverage, "R07_fresh_latest_pause_before_publish", "paused_latest_concurrent_adoption")
          } else {
            recordCoverage(coverage, "R07_fresh_latest_pause_before_publish", "paused_latest_concurrent_fence")
          }
        } else if (writerGenChanged || durableAuthGenChanged) {
          // A poll writer OR foreground authority writer (`syncStartOverForAuthorize`) ran while
          // `latest` was paused -> mirrors `continue` re-validating against current durable authority!
          const recheckAllowed = prodCheckPermission(cur.durable, undefined, capState).allowed
          if (!recheckAllowed) {
            stored = { entry: { ...cur.stored.entry, answer: Option.none() }, retirement: undefined }
            nextAnsTag += 1
            nextRetTag += 1
            if (cur.durable.kind === "B" && t.durableAtLatestValidate?.kind === "A") {
              recordCoverage(
                coverage,
                "R07_fresh_latest_pause_before_publish",
                durableAuthGenChanged && !writerGenChanged
                  ? "paused_latest_concurrent_foreground_adoption"
                  : "paused_latest_concurrent_adoption",
              )
            } else if (
              durableAuthGenChanged &&
              !writerGenChanged &&
              cur.durable.kind === t.durableAtLatestValidate?.kind &&
              (cur.durable.blocksAppliedRev ?? 0) > (t.durableAtLatestValidate?.blocksAppliedRev ?? 0)
            ) {
              recordCoverage(coverage, "R07_fresh_latest_pause_before_publish", "paused_latest_concurrent_direct_block_sync")
            } else {
              recordCoverage(coverage, "R07_fresh_latest_pause_before_publish", "paused_latest_concurrent_fence")
            }
          } else {
            const isOpen = capState.enforcement_mode !== "fenced" && capState.enforcement_mode !== "reset_pending"
            if (isOpen) {
              const pausedVerdict = specCheckOpenPublication(
                cur.durable,
                cur.oracle,
                vaultStateToSpecObs(capState),
                t.capturedLatestStartSeq ?? 0,
              )
              if (pausedVerdict.mustRefuse) {
                throw new Error(
                  `ORACLE PAUSED-LATEST VIOLATION in ${name}: paused latest returned forbidden open answer: ${pausedVerdict.reason}\nTrace:\n${formatTrace(curIdx, `LATEST_LIVE_CHECK(${t.id})`)}`,
                )
              }
              returnedOpen = true
            }
          }
        } else {
          const isOpen = capState.enforcement_mode !== "fenced" && capState.enforcement_mode !== "reset_pending"
          if (isOpen) {
            const pausedVerdict = specCheckOpenPublication(
              cur.durable,
              cur.oracle,
              vaultStateToSpecObs(capState),
              t.capturedLatestStartSeq ?? 0,
            )
            if (pausedVerdict.mustRefuse) {
              throw new Error(
                `ORACLE PAUSED-LATEST VIOLATION in ${name}: paused latest returned forbidden open answer: ${pausedVerdict.reason}\nTrace:\n${formatTrace(curIdx, `LATEST_LIVE_CHECK(${t.id})`)}`,
              )
            }
            returnedOpen = true
          }
        }
        enqueue(
          {
            ...cur,
            stored,
            answerTagCounter: nextAnsTag,
            retirementTagCounter: nextRetTag,
            lastOutputOpen: returnedOpen,
            tasks: replaceTask({ ...t, phase: "done" }),
          },
          `LATEST_LIVE_CHECK(${t.id},stillAllowed=${stillAllowed ? 1 : 0},stillLive=${stillLive ? 1 : 0},wFlight=${writerInFlight ? 1 : 0},wGenChg=${writerGenChanged ? 1 : 0},dAuthChg=${durableAuthGenChanged ? 1 : 0},open=${returnedOpen ? 1 : 0})`,
          curIdx,
        )
        continue
      }

      // DISTINCT STEP 2a: Actual producer sampling (`sampled_in_flight`), separate from response delivery!
      // Adoption, SQL faults, or other reads can interleave BEFORE `DELIVER_RESPONSE` runs!
      if (t.phase === "started_waiting_sample") {
        if (t.obs.sampleOrigin === "under_b_after_adoption" && cur.durable.kind !== "B") {
          continue
        }
        if (t.obs.sampleOrigin === "under_a_before_adoption" && cur.durable.kind === "B") {
          continue
        }
        const sampledUnder: "A" | "B" | "null" =
          cur.durable.kind === "A" ? "A" : cur.durable.kind === "B" ? "B" : "null"
        enqueue(
          {
            ...cur,
            lastOutputOpen: false,
            tasks: replaceTask({ ...t, phase: "sampled_in_flight", sampledUnder }),
          },
          `SAMPLE_PRODUCER(${t.id},under=${sampledUnder},${t.obs.kind})`,
          curIdx,
        )
        continue
      }

      // DISTINCT STEP 2b: Response delivery / arrival at Gate (`DELIVER_RESPONSE`), allocating `endSeq`!
      if (t.phase === "sampled_in_flight") {
        const endSeq = cur.nextSeq
        const crossedAdoption = t.sampledUnder === "A" && cur.durable.kind === "B"
        if (crossedAdoption) {
          recordCoverage(
            coverage,
            t.obs.kind === "state_absent_gen0_explicit_a"
              ? "R09_fence_causally_bound_to_retired_a"
              : "R10_null_id_fence_ambiguous_spanning_adoption",
            "adoption_between_sample_and_delivery",
          )
        }
        if (t.role === "poll_writer" && t.obs.kind !== "transport_error") {
          enqueue(
            {
              ...cur,
              nextSeq: endSeq + 1,
              lastOutputOpen: false,
              tasks: replaceTask({ ...t, phase: "sampled_pre_writer", endSeq }),
            },
            `DELIVER_POLL(${t.id},e=${endSeq},durable=${cur.durable.kind})`,
            curIdx,
          )
          continue
        }
        // Non-writer read arrival: pre-admission retirement check + `checkPermission`:
        const vs = obsToVaultState(t.obs)
        let stored = cur.stored
        let nextRetTag = cur.retirementTagCounter
        if (stored.retirement !== undefined) {
          const ret = stored.retirement
          const head = ret.chain[0]
          const activeSnaps = cur.activeWriters
            .filter((w) => w.startSeq <= stored.entry.endSeq)
            .map((w) => w.snap)
          const st =
            head !== undefined
              ? prodRevalidateRetirement(cur.durable, head.value, head.permission, mergeSnaps(head.preWriterSnaps, activeSnaps))
              : { _tag: "invalid" as const }
          if (st._tag === "invalid") {
            const fb = prodResolveFallback(cur.durable, ret, activeSnaps)
            if (fb._tag === "resolved") {
              stored = fb.stored
              nextRetTag += 1
            }
          } else if (st._tag === "valid" && st.upgradedPermission !== undefined && head !== undefined) {
            const upEntry = upgradeIndeterminateVaultStateEntry(stored.entry, head.value, st.upgradedPermission)
            const upNode: ModelRetirementNode = {
              key: vaultStateRetirementKey(head.value, st.upgradedPermission),
              value: head.value,
              permission: st.upgradedPermission,
              entry: upEntry,
              preWriterSnaps: [],
            }
            stored = {
              entry: upEntry,
              retirement: { basePrevEntry: ret.basePrevEntry, chain: [upNode, ...ret.chain.slice(1)] },
            }
            nextRetTag += 1
          }
        }
        const perm = vs === undefined ? undefined : prodCheckPermission(cur.durable, stored.entry.meta, vs)
        const nextOracle = specRecordValidatedProducerFloor(cur.oracle, cur.durable, t.obs, t.startSeq)
        if (t.obs.kind === "transport_error") {
          recordCoverage(coverage, "R06_faults_across_write_commit_reval", "transport_loss")
        }
        enqueue(
          {
            ...cur,
            stored,
            oracle: nextOracle,
            nextSeq: endSeq + 1,
            retirementTagCounter: nextRetTag,
            lastOutputOpen: false,
            tasks: replaceTask({
              ...t,
              phase: "checked_permission_pre_publish",
              endSeq,
              durableAtPermission: cur.durable,
              permission: perm,
            }),
          },
          `DELIVER_AND_PERM(${t.id},e=${endSeq},sampledUnder=${t.sampledUnder ?? "-"},durable=${cur.durable.kind},sql=${cur.durable.sqlHealth})`,
          curIdx,
        )
        continue
      }

      if (t.phase === "sampled_pre_writer") {
        const vs = obsToVaultState(t.obs)
        if (vs === undefined) continue
        const cap = prodCapturePreWriter(cur.durable)
        if (cap === "indeterminate") {
          recordCoverage(
            coverage,
            "R05_poll_commit_return_teardown_recheck",
            cur.durable.sqlHealth === "corrupt_empty_id" ? "sql_corrupt_empty_id" : "sql_unreadable",
          )
          if (isWellFormedOutageRestriction(vs)) {
            const perm = prodCheckPermission(cur.durable, cur.stored.entry.meta, vs)
            enqueue(
              {
                ...cur,
                lastOutputOpen: false,
                tasks: replaceTask({
                  ...t,
                  phase: "checked_permission_pre_publish",
                  durableAtPermission: cur.durable,
                  permission: perm,
                }),
              },
              `PRE_WRITER_INDET_SKIP_TO_FENCE(${t.id})`,
              curIdx,
            )
          } else {
            enqueue(
              {
                ...cur,
                lastOutputOpen: false,
                tasks: replaceTask({ ...t, phase: "done" }),
              },
              `PRE_WRITER_INDET_WITHHOLD(${t.id})`,
              curIdx,
            )
          }
          continue
        }
        const snap = Option.isSome(cap) ? cap.value : undefined
        const wid = snap !== undefined ? cur.nextSeq : undefined
        const nextWriters =
          wid !== undefined && snap !== undefined
            ? [...cur.activeWriters, { id: wid, startSeq: t.startSeq, snap }]
            : cur.activeWriters
        // Independently register writer's pre-write floor in the SpecOracle (from `cur.durable`, NOT `snap`!):
        const oracleWriterEntry: OracleActiveWriter | undefined =
          wid !== undefined && (cur.durable.kind === "A" || cur.durable.kind === "B")
            ? {
                id: wid,
                startSeq: t.startSeq,
                floor: {
                  kind: cur.durable.kind,
                  gen: cur.durable.posture === "staged" ? 0 : cur.durable.gen,
                  epoch: cur.durable.epoch,
                  fence: cur.durable.posture === "staged" ? 0 : cur.durable.fence,
                  blocksRev: specDurableFloorRev(cur.durable),
                },
              }
            : undefined
        const nextOracle: SpecOracleState =
          oracleWriterEntry !== undefined
            ? { ...cur.oracle, activeWriterFloors: [...cur.oracle.activeWriterFloors, oracleWriterEntry] }
            : cur.oracle
        enqueue(
          {
            ...cur,
            nextSeq: wid !== undefined ? wid + 1 : cur.nextSeq,
            activeWriters: nextWriters,
            oracle: nextOracle,
            writerGenCounter: (cur.writerGenCounter ?? 0) + 1,
            lastOutputOpen: false,
            tasks: replaceTask({
              ...t,
              phase: "writer_registered_pre_commit",
              preWriterSnap: snap,
              registeredWriterId: wid,
            }),
          },
          `WRITER_REGISTER(${t.id})`,
          curIdx,
        )
        continue
      }

      if (t.phase === "writer_registered_pre_commit") {
        if (cur.faultBudget > 0) {
          recordCoverage(coverage, "R06_faults_across_write_commit_reval", "cancel_before_commit")
          const afterTeardown = prodUnregisterWriter(
            cur.stored,
            cur.activeWriters,
            cur.oracle,
            t.registeredWriterId,
            t.startSeq,
            t.preWriterSnap,
          )
          if (afterTeardown.replacedRetirement) {
            recordCoverage(coverage, "R05_poll_commit_return_teardown_recheck", "teardown_stamped_retirement")
          }
          enqueue(
            {
              ...cur,
              stored: afterTeardown.stored,
              activeWriters: afterTeardown.activeWriters,
              oracle: afterTeardown.oracle,
              retirementTagCounter: cur.retirementTagCounter + (afterTeardown.replacedRetirement ? 1 : 0),
              writerGenCounter: (cur.writerGenCounter ?? 0) + 1,
              faultBudget: cur.faultBudget - 1,
              lastOutputOpen: false,
              tasks: replaceTask({ ...t, phase: "done", registeredWriterId: undefined }),
            },
            `CANCEL_BEFORE_COMMIT(${t.id})`,
            curIdx,
          )
        }
        let nextDurable = cur.durable
        let committed = false
        if (cur.durable.sqlHealth === "readable" && t.writerEffect !== undefined) {
          if (t.writerEffect.kind === "same_vault_advance") {
            if (cur.durable.kind === "A" && cur.durable.posture === "enforced" && !cur.durable.pendingReconcile) {
              nextDurable = {
                ...cur.durable,
                fence: Math.max(cur.durable.fence, t.writerEffect.fence),
                blocksAppliedRev: Math.max(cur.durable.blocksAppliedRev ?? 0, t.writerEffect.blocksRev),
                blocksObservedRev: Math.max(cur.durable.blocksObservedRev ?? 0, t.writerEffect.blocksRev),
              }
              committed = true
              recordCoverage(coverage, "R05_poll_commit_return_teardown_recheck", "none")
            }
          } else if (t.writerEffect.kind === "adopt_b") {
            const eligibleB = t.obs.kind === "active_b_enforced"
            if (
              eligibleB &&
              cur.durable.kind === "A" &&
              cur.durable.posture === "staged" &&
              cur.durable.adoptionEvidence === "pending_ab"
            ) {
              // Production `adoptAuthorizedEnforcedSuccessorInTx` pins adopted B into durable `reset_pending`
              // (`pendingReconcile: true`) until verified `GateFence.reconcileBeforeServe` (`RECONCILE_REOPEN`)!
              nextDurable = {
                ...cur.durable,
                kind: "B",
                posture: "reset_pending",
                pendingReconcile: true,
                gen: t.writerEffect.bGen,
                epoch: t.writerEffect.bEpoch,
                fence: t.writerEffect.bFence,
                blocksAppliedRev: t.writerEffect.bRev,
                blocksObservedRev: t.writerEffect.bRev,
                adoptionEvidence: "consumed_ab",
                adoptionConsumeCount: cur.durable.adoptionConsumeCount + 1,
                cleanupCount: cur.durable.cleanupCount + 1,
                ...(cur.durable.activeBlocks === undefined ? {} : { activeBlocks: "block_b" as const }),
              }
              committed = true
              recordCoverage(coverage, "R08_ab_adoption_single_use_and_guards", "none")
            } else {
              recordCoverage(coverage, "R08_ab_adoption_single_use_and_guards", "none")
            }
          } else if (t.writerEffect.kind === "legacy_null_reset") {
            if (cur.durable.kind === "A" && cur.durable.posture === "staged" && cur.durable.blocksAppliedRev === undefined) {
              nextDurable = {
                ...cur.durable,
                kind: "observed_null",
                posture: "staged",
                gen: 0,
                epoch: 1,
                fence: 0,
                blocksAppliedRev: undefined,
                blocksObservedRev: undefined,
              }
              committed = true
              recordCoverage(coverage, "R03_revalidation_and_null_reset", "none")
            }
          }
        }
        // Independently update oracle pre-writer floors when a same-Vault writer commits:
        let nextOracle = cur.oracle
        if (committed && t.writerEffect?.kind === "same_vault_advance" && cur.durable.kind === "A") {
          const pwFloor: OraclePreWriterFloor = {
            kind: "A",
            gen: cur.durable.gen,
            epoch: cur.durable.epoch,
            fence: cur.durable.fence,
            blocksRev: specDurableFloorRev(cur.durable),
          }
          nextOracle = {
            ...cur.oracle,
            restrictions: cur.oracle.restrictions.map((r) =>
              r.barrierSeq >= t.startSeq ? { ...r, preWriterFloors: mergeOracleFloors(r.preWriterFloors, [pwFloor]) } : r,
            ),
          }
        }
        enqueue(
          {
            ...cur,
            durable: nextDurable,
            oracle: nextOracle,
            durableAuthorityGen: (cur.durableAuthorityGen ?? 0) + (committed ? 1 : 0),
            lastOutputOpen: false,
            tasks: replaceTask({ ...t, phase: "committed_before_callback_return" }),
          },
          `DURABLE_COMMIT(${t.id},committed=${committed ? 1 : 0})`,
          curIdx,
        )
        continue
      }

      if (t.phase === "committed_before_callback_return") {
        if (cur.faultBudget > 0) {
          recordCoverage(coverage, "R05_poll_commit_return_teardown_recheck", "cancel_after_commit_before_return")
          recordCoverage(coverage, "R06_faults_across_write_commit_reval", "cancel_after_commit_before_return")
          const afterTeardown = prodUnregisterWriter(
            cur.stored,
            cur.activeWriters,
            cur.oracle,
            t.registeredWriterId,
            t.startSeq,
            t.preWriterSnap,
          )
          if (afterTeardown.replacedRetirement) {
            recordCoverage(coverage, "R05_poll_commit_return_teardown_recheck", "teardown_stamped_retirement")
          }
          enqueue(
            {
              ...cur,
              stored: afterTeardown.stored,
              activeWriters: afterTeardown.activeWriters,
              oracle: afterTeardown.oracle,
              retirementTagCounter: cur.retirementTagCounter + (afterTeardown.replacedRetirement ? 1 : 0),
              writerGenCounter: (cur.writerGenCounter ?? 0) + 1,
              faultBudget: cur.faultBudget - 1,
              lastOutputOpen: false,
              tasks: replaceTask({ ...t, phase: "done", registeredWriterId: undefined }),
            },
            `INTERRUPT_AFTER_COMMIT_BEFORE_RETURN(${t.id})`,
            curIdx,
          )
        }
        enqueue(
          {
            ...cur,
            writerGenCounter: (cur.writerGenCounter ?? 0) + 1,
            lastOutputOpen: false,
            tasks: replaceTask({ ...t, phase: "returned_pre_recheck" }),
          },
          `CALLBACK_RETURN(${t.id})`,
          curIdx,
        )
        continue
      }

      if (t.phase === "returned_pre_recheck") {
        let stored = cur.stored
        let nextRetTag = cur.retirementTagCounter
        if (stored.retirement !== undefined) {
          const ret = stored.retirement
          const head = ret.chain[0]
          const activeSnaps = cur.activeWriters
            .filter((w) => w.startSeq <= stored.entry.endSeq)
            .map((w) => w.snap)
          const st =
            head !== undefined
              ? prodRevalidateRetirement(cur.durable, head.value, head.permission, mergeSnaps(head.preWriterSnaps, activeSnaps))
              : { _tag: "invalid" as const }
          if (st._tag === "indeterminate") {
            recordCoverage(coverage, "R05_poll_commit_return_teardown_recheck", "indeterminate_recheck")
            recordCoverage(coverage, "R06_faults_across_write_commit_reval", "indeterminate_recheck")
          } else if (st._tag === "invalid") {
            const fb = prodResolveFallback(cur.durable, ret, activeSnaps)
            if (fb._tag === "resolved") {
              stored = fb.stored
              nextRetTag += 1
            }
          } else if (st._tag === "valid" && st.upgradedPermission !== undefined && head !== undefined) {
            const upEntry = upgradeIndeterminateVaultStateEntry(stored.entry, head.value, st.upgradedPermission)
            const upNode: ModelRetirementNode = {
              key: vaultStateRetirementKey(head.value, st.upgradedPermission),
              value: head.value,
              permission: st.upgradedPermission,
              entry: upEntry,
              preWriterSnaps: [],
            }
            stored = {
              entry: upEntry,
              retirement: { basePrevEntry: ret.basePrevEntry, chain: [upNode, ...ret.chain.slice(1)] },
            }
            nextRetTag += 1
          }
        }
        const afterUnreg = prodUnregisterWriter(
          stored,
          cur.activeWriters,
          cur.oracle,
          t.registeredWriterId,
          t.startSeq,
          t.preWriterSnap,
        )
        if (afterUnreg.replacedRetirement) {
          recordCoverage(coverage, "R05_poll_commit_return_teardown_recheck", "teardown_stamped_retirement")
        }
        const vs = obsToVaultState(t.obs)
        const perm = vs === undefined ? undefined : prodCheckPermission(cur.durable, afterUnreg.stored.entry.meta, vs)
        const nextOracle = specRecordValidatedProducerFloor(afterUnreg.oracle, cur.durable, t.obs, t.startSeq)
        enqueue(
          {
            ...cur,
            stored: afterUnreg.stored,
            activeWriters: afterUnreg.activeWriters,
            oracle: nextOracle,
            retirementTagCounter: nextRetTag + (afterUnreg.replacedRetirement ? 1 : 0),
            lastOutputOpen: false,
            tasks: replaceTask({
              ...t,
              phase: "checked_permission_pre_publish",
              registeredWriterId: undefined,
              durableAtPermission: cur.durable,
              permission: perm,
            }),
          },
          `POST_WRITER_RECHECK_AND_UNREG(${t.id},sql=${cur.durable.sqlHealth})`,
          curIdx,
        )
        continue
      }

      if (t.phase === "checked_permission_pre_publish") {
        const vs = obsToVaultState(t.obs)
        let perm = t.permission
        const stored = cur.stored

        // INDEPENDENT ORACLE UPDATE FIRST — runs strictly from input event `(t.obs, t.durableAtPermission, cur.durable, t.endSeq)`
        // and independently validated oracle floors — ZERO reliance on production acceptance or provisional cache output!
        const oracleStep = specObserveFenceEvent(
          cur.oracle,
          t.durableAtPermission ?? cur.durable,
          cur.durable,
          t.obs,
          t.endSeq,
          { sampledUnder: t.sampledUnder, startSeq: t.startSeq },
        )
        const nextOracle = oracleStep.oracle

        if (vs !== undefined && perm?.retireAsUnavailable === true) {
          const preCommitSnaps = cur.activeWriters.filter((w) => w.startSeq <= t.endSeq).map((w) => w.snap)
          const preSt = prodRevalidateRetirement(cur.durable, vs, perm, preCommitSnaps)
          if (preSt._tag === "invalid") {
            // Production rejected retirement before commit — STILL keep `nextOracle` (never drop oracle obligation on prod refusal!).
            enqueue(
              {
                ...cur,
                oracle: nextOracle,
                lastOutputOpen: false,
                tasks: replaceTask({ ...t, phase: "done" }),
              },
              `PRE_COMMIT_RETIRE_INVALID(${t.id})`,
              curIdx,
            )
            continue
          }
          if (preSt._tag === "valid" && preSt.upgradedPermission !== undefined) {
            perm = preSt.upgradedPermission
          }
        }

        const incomingResult: Result.Result<VaultState, VaultStateUnavailable> =
          vs === undefined
            ? Result.fail(new VaultStateUnavailable({ detail: "transport error" }))
            : Result.succeed(vs)
        const incoming: IncomingEntry<VaultState, VaultStateUnavailable> = {
          startSeq: t.startSeq,
          endSeq: t.endSeq,
          at: t.endSeq,
          result: incomingResult,
        }
        const prev = stored.entry
        const nextEntry = activeUpdater(prev, incoming, perm ?? allowCachePermission)
        if (nextEntry === prev) {
          // If production dropped a fence that the independent oracle says is a REQUIRED obligation AND left
          // a readable open answer in cache that `nextOracle` FORBIDS (`mustRefuse === true`), that is an
          // immediate oracle violation! (A strictly non-overlapping, strictly higher-counter recovery already
          // sitting in `prev` that passes `specCheckOpenPublication` against `nextOracle` is legal, while
          // `nextOracle` STILL preserves the restriction until that recovery actually completes `FRESH_LIVE_CHECK`.)
          if (
            oracleStep.requiredObligation &&
            cur.durable.sqlHealth === "readable" &&
            Option.isSome(prev.answer) &&
            Result.isSuccess(prev.answer.value.result) &&
            prev.answer.value.result.success.enforcement_mode !== "fenced" &&
            prev.answer.value.result.success.enforcement_mode !== "reset_pending"
          ) {
            const prevVerdict = specCheckOpenPublication(
              cur.durable,
              nextOracle,
              vaultStateToSpecObs(prev.answer.value.result.success),
              prev.startSeq,
            )
            if (prevVerdict.mustRefuse) {
              throw new Error(
                `ORACLE DROPPED-FENCE MISMATCH in ${name}: production rejected required fence ${t.obs.kind} and left forbidden open answer cached: ${prevVerdict.reason}\nTrace:\n${formatTrace(curIdx, `PUBLISH_REJECTED(${t.id})`)}`,
              )
            }
          }
          if (vs !== undefined && (t.obs.kind === "active_a_enforced" || t.obs.kind === "active_a_staged" || t.obs.kind === "active_b_enforced")) {
            if (cur.durable.pendingReconcile || cur.durable.posture === "reset_pending" || cur.durable.posture === "fenced") {
              recordCoverage(coverage, "R13_cold_startup_restricted_corrupt_reconcile", "startup_reconcile_fault")
            }
            if (nextOracle.restrictions.length > 0) {
              recordCoverage(coverage, "R04_active_overlaps_fence", "none")
              if (t.obs.kind === "active_b_enforced") {
                recordCoverage(
                  coverage,
                  "R10_null_id_fence_ambiguous_spanning_adoption",
                  cur.durable.sqlHealth === "unreadable" ? "sql_unreadable" : "none",
                )
              }
            }
          }
          // Mirror production `cachedRead` fallback to `yield* latest` when `Ref.modify` rejects:
          // if `prev.answer` holds a previously cached success that is no longer allowed by `cur.durable`,
          // `latest` evicts `prev.answer` to `Option.none()` and bumps `answerTagCounter`/`retirementTagCounter`.
          let rejStored = stored
          let rejAnsTag = cur.answerTagCounter
          let rejRetTag = cur.retirementTagCounter
          if (Option.isSome(prev.answer) && Result.isSuccess(prev.answer.value.result)) {
            if (!prodCheckPermission(cur.durable, undefined, prev.answer.value.result.success).allowed) {
              rejStored = { entry: { ...prev, answer: Option.none() }, retirement: undefined }
              rejAnsTag += 1
              rejRetTag += 1
            }
          }
          // CRITICAL: STILL propagate `nextOracle` even when production rejected!
          enqueue(
            {
              ...cur,
              stored: rejStored,
              oracle: nextOracle,
              answerTagCounter: rejAnsTag,
              retirementTagCounter: rejRetTag,
              lastOutputOpen: false,
              tasks: replaceTask({ ...t, phase: "done" }),
            },
            `PUBLISH_REJECTED(${t.id})`,
            curIdx,
          )
          continue
        }

        const output = Option.isSome(nextEntry.answer) ? nextEntry.answer.value.result : incomingResult
        const isSynthRetire = vs !== undefined && Result.isFailure(output)
        let nextRetirement = stored.retirement
        if (isSynthRetire && vs !== undefined) {
          const key = vaultStateRetirementKey(vs, perm)
          const existingMatch = stored.retirement?.chain.find((e) => e.key === key)
          const activeSnaps =
            perm?.indeterminateDurableBinding === true
              ? cur.activeWriters.filter((w) => w.startSeq <= t.endSeq).map((w) => w.snap)
              : []
          const nodeSnaps =
            perm?.indeterminateDurableBinding === true
              ? mergeSnaps(existingMatch?.preWriterSnaps ?? [], activeSnaps)
              : []
          const node: ModelRetirementNode = {
            key,
            value: vs,
            permission: perm,
            entry: nextEntry,
            preWriterSnaps: nodeSnaps,
          }
          if (stored.retirement !== undefined) {
            const tail = stored.retirement.chain.filter((e) => e.key !== key)
            recordCoverage(
              coverage,
              "R02_same_or_different_fence_coalescing",
              existingMatch !== undefined
                ? "none"
                : cur.durable.sqlHealth === "unreadable"
                  ? "sql_unreadable"
                  : "none",
            )
            nextRetirement = { basePrevEntry: stored.retirement.basePrevEntry, chain: [node, ...tail] }
          } else {
            nextRetirement = { basePrevEntry: prev, chain: [node] }
          }
          if (cur.durable.sqlHealth !== "readable") {
            recordCoverage(
              coverage,
              "R01_first_fence_sql_fault_or_corrupt",
              cur.durable.sqlHealth === "corrupt_empty_id" ? "sql_corrupt_empty_id" : "sql_unreadable",
            )
          }
        } else if (vs !== undefined && Result.isSuccess(output)) {
          nextRetirement = undefined
        }

        const tag = cur.answerTagCounter + 1
        // Mirror `cur.retirement === step.insertedRetirement` object identity: transport failures keep the
        // same retirement reference, while a new retirement or a new accepted success replaces it.
        const nextRetTag = isSynthRetire || (vs !== undefined && Result.isSuccess(output))
          ? cur.retirementTagCounter + 1
          : cur.retirementTagCounter
        const nextStored: ModelStoredEntry = { entry: nextEntry, retirement: nextRetirement }
        enqueue(
          {
            ...cur,
            stored: nextStored,
            oracle: nextOracle,
            answerTagCounter: tag,
            retirementTagCounter: nextRetTag,
            lastOutputOpen: false,
            tasks: replaceTask({
              ...t,
              phase: vs === undefined ? "done" : "published_pre_post_recheck",
              permission: perm,
              insertedAnswerRef: tag,
              insertedRetirementTag: isSynthRetire ? nextRetTag : undefined,
              prevEntry: prev,
              prevRetirement: stored.retirement,
            }),
          },
          `PUBLISH_REF(${t.id},synthRetire=${isSynthRetire ? 1 : 0})`,
          curIdx,
        )
        continue
      }

      if (t.phase === "published_pre_post_recheck") {
        const vs = obsToVaultState(t.obs)
        if (vs === undefined) continue
        const isSynthRetire = t.insertedRetirementTag !== undefined
        if (!isSynthRetire) {
          // Split `fresh` post-validation and live-Ref/epoch check into TWO distinct scheduled steps
          // (Security c9c3e4e6 #1): `FRESH_POST_VALIDATE` runs `revalidateCached` / `revalidateRestricted`
          // and PAUSES in `fresh_validated_pre_live_check` so foreground adoption (`syncStartOverForAuthorize`),
          // poll writers, or concurrent fences can interleave BEFORE `FRESH_LIVE_CHECK` runs!
          const isRestrictedObs = vs.enforcement_mode === "fenced" || vs.enforcement_mode === "reset_pending"
          let stillAllowed = false
          let isIndeterminateRestricted = false
          if (isRestrictedObs) {
            const restrSt = prodRevalidateRetirement(
              cur.durable,
              vs,
              confirmedIdentifiedRestrictionPermission(vs),
              [],
            )
            stillAllowed = restrSt._tag === "valid"
            isIndeterminateRestricted = restrSt._tag === "indeterminate"
          } else {
            stillAllowed = prodCheckPermission(cur.durable, undefined, vs).allowed
          }
          enqueue(
            {
              ...cur,
              lastOutputOpen: false,
              tasks: replaceTask({
                ...t,
                phase: "fresh_validated_pre_live_check",
                freshValidatedAllowed: stillAllowed,
                freshValidatedIndeterminate: isIndeterminateRestricted,
                durableAtFreshValidate: cur.durable,
                capturedWriterGen: cur.writerGenCounter ?? 0,
                capturedDurableAuthGen: cur.durableAuthorityGen ?? 0,
              }),
            },
            `FRESH_POST_VALIDATE(${t.id},allowed=${stillAllowed ? 1 : 0},indet=${isIndeterminateRestricted ? 1 : 0},durable=${cur.durable.kind})`,
            curIdx,
          )
          continue
        }

        let stored = cur.stored
        let nextRetTag = cur.retirementTagCounter
        const matchesRetirement =
          stored.retirement !== undefined && cur.retirementTagCounter === t.insertedRetirementTag
        const postSnaps = cur.activeWriters.filter((w) => w.startSeq <= t.endSeq).map((w) => w.snap)
        const headSnaps = mergeSnaps(
          matchesRetirement ? (stored.retirement?.chain[0]?.preWriterSnaps ?? []) : [],
          postSnaps,
        )
        const st = prodRevalidateRetirement(cur.durable, vs, t.permission, headSnaps)
        if (st._tag === "invalid") {
          if (matchesRetirement && stored.retirement !== undefined) {
            const fb = prodResolveFallback(cur.durable, stored.retirement, postSnaps)
            if (fb._tag === "resolved") {
              stored = fb.stored
              nextRetTag += 1
            }
          }
        } else if (st._tag === "valid" && st.upgradedPermission !== undefined && matchesRetirement && stored.retirement !== undefined) {
          const head = stored.retirement.chain[0]
          if (head !== undefined) {
            const upEntry = upgradeIndeterminateVaultStateEntry(stored.entry, head.value, st.upgradedPermission)
            const upNode: ModelRetirementNode = {
              key: vaultStateRetirementKey(head.value, st.upgradedPermission),
              value: head.value,
              permission: st.upgradedPermission,
              entry: upEntry,
              preWriterSnaps: [],
            }
            stored = {
              entry: upEntry,
              retirement: { basePrevEntry: stored.retirement.basePrevEntry, chain: [upNode, ...stored.retirement.chain.slice(1)] },
            }
            nextRetTag += 1
          }
        }

        enqueue(
          {
            ...cur,
            stored,
            retirementTagCounter: nextRetTag,
            lastOutputOpen: false,
            tasks: replaceTask({ ...t, phase: "done" }),
          },
          `POST_RECHECK_RETIRE_DONE(${t.id})`,
          curIdx,
        )
        continue
      }

      // Scheduled `fresh` Step 2 (`FRESH_LIVE_CHECK`, Security c9c3e4e6 #1): mirrors `proxy-reads.ts::runFresh`
      // after `onAfterRevalidate`, checking live Ref, `inFlightBeforeAdmitCount`, `beforeAdmitGen`, AND shared
      // `durableAuthorityGen` before publishing!
      if (t.phase === "fresh_validated_pre_live_check") {
        const vs = obsToVaultState(t.obs)
        if (vs === undefined) continue
        const isOpen = vs.enforcement_mode !== "fenced" && vs.enforcement_mode !== "reset_pending"
        const stillAllowed = t.freshValidatedAllowed === true
        const stillLive = cur.answerTagCounter === t.insertedAnswerRef
        // Callback lifetime (`inFlightBeforeAdmitCount`) ends at `CALLBACK_RETURN` / cancel / interrupt,
        // distinct from `activeWriters` which retains `preWriterSnap` through `returned_pre_recheck`!
        const writerInFlight = cur.tasks.some(
          (x) =>
            x.role === "poll_writer" &&
            (x.phase === "writer_registered_pre_commit" || x.phase === "committed_before_callback_return"),
        )
        const writerGenChanged = (cur.writerGenCounter ?? 0) !== (t.capturedWriterGen ?? 0)
        const durableAuthGenChanged = (cur.durableAuthorityGen ?? 0) !== (t.capturedDurableAuthGen ?? 0)
        let stored = cur.stored
        let oracle = cur.oracle
        let nextAnsTag = cur.answerTagCounter
        let nextRetTag = cur.retirementTagCounter
        let publishedOpenNow = false

        const publishOpen = (linearizeReadableSql: boolean) => {
          const checkDurable: DurableState = linearizeReadableSql
            ? { ...cur.durable, sqlHealth: "readable" }
            : cur.durable
          const verdict = specCheckOpenPublication(checkDurable, oracle, t.obs, t.startSeq)
          if (verdict.mustRefuse) {
            throw new Error(
              `ORACLE SAFETY MISMATCH in ${name}: production published OPEN ${t.obs.kind} (g=${t.obs.gen},e=${t.obs.epoch},f=${t.obs.fence},r=${t.obs.blocksRev ?? "-"}) when independent SpecOracle FORBIDS it: ${verdict.reason}\nTrace:\n${formatTrace(curIdx, `FRESH_LIVE_CHECK(${t.id})`)}`,
            )
          }
          publishedOpenNow = true
          const obsVault: "A" | "B" | "null" =
            t.obs.kind === "active_a_staged" || t.obs.kind === "active_a_enforced"
              ? "A"
              : t.obs.kind === "active_b_enforced"
                ? "B"
                : "null"
          oracle = {
            ...oracle,
            restrictions: [],
            lastAcceptedOpen: {
              vault: obsVault,
              gen: t.obs.gen,
              epoch: t.obs.epoch,
              fence: t.obs.kind === "active_a_staged" ? undefined : t.obs.fence,
              blocksRev: t.obs.blocksRev,
              startSeq: t.startSeq,
              endSeq: t.endSeq,
            },
          }
          if (obsVault === "B" && t.obs.fence === 1) {
            recordCoverage(coverage, "R09_fence_causally_bound_to_retired_a", "none")
          }
          if (obsVault === "B" && t.obs.fence >= 2) {
            recordCoverage(coverage, "R11_ordered_recovery_and_rev_advance", "none")
          }
        }

        let linearizedAtReadableValidate = false
        if (t.freshValidatedIndeterminate === true) {
          // Mirror `proxy-reads.ts::runFresh`: a transient SQLite outage during an identified
          // restriction's post-validation preserves the confirmed restriction & non-overlap barrier
          // as a withheld retirement instead of rolling back and dropping the barrier.
          if (stillLive) {
            const confirmedPerm = confirmedIdentifiedRestrictionPermission(vs, observedPrevVaultId(t.prevEntry?.meta))
            const key = vaultStateRetirementKey(vs, confirmedPerm)
            const baseRet = t.prevRetirement
            const withheldEntry = { ...cur.stored.entry, answer: Option.none() }
            const node: ModelRetirementNode = {
              key,
              value: vs,
              permission: confirmedPerm,
              entry: withheldEntry,
              preWriterSnaps: [],
            }
            const nextRet: ModelRetirementHistory =
              baseRet !== undefined
                ? { basePrevEntry: baseRet.basePrevEntry, chain: [node, ...baseRet.chain.filter((e) => e.key !== key)] }
                : { basePrevEntry: t.prevEntry ?? emptyCachedEntry(), chain: [node] }
            stored = { entry: withheldEntry, retirement: nextRet }
            nextAnsTag += 1
            nextRetTag += 1
          }
        } else if (!stillAllowed) {
          recordCoverage(coverage, "R07_fresh_latest_pause_before_publish", "concurrent_publish_gap")
          if (stillLive && t.prevEntry !== undefined) {
            stored = {
              entry: { ...t.prevEntry, answer: Option.none() },
              retirement: t.prevRetirement,
            }
            nextAnsTag += 1
            nextRetTag += 1
          }
        } else if (!stillLive || (isOpen && writerInFlight)) {
          recordCoverage(coverage, "R07_fresh_latest_pause_before_publish", "concurrent_publish_gap")
        } else if (isOpen && (writerGenChanged || durableAuthGenChanged)) {
          // Mirrors `runFresh` delegating to `yield* latest` when any poll or foreground authority
          // writer ran during `revalidateEffect`: re-checks `cur.durable` and evicts stale cache!
          const recheckAllowed = prodCheckPermission(cur.durable, undefined, vs).allowed
          if (!recheckAllowed) {
            stored = { entry: { ...cur.stored.entry, answer: Option.none() }, retirement: undefined }
            nextAnsTag += 1
            nextRetTag += 1
            if (cur.durable.kind === "B" && t.durableAtFreshValidate?.kind === "A") {
              recordCoverage(
                coverage,
                "R07_fresh_latest_pause_before_publish",
                durableAuthGenChanged && !writerGenChanged
                  ? "paused_fresh_concurrent_foreground_adoption"
                  : "concurrent_publish_gap",
              )
            } else if (
              durableAuthGenChanged &&
              !writerGenChanged &&
              cur.durable.kind === t.durableAtFreshValidate?.kind &&
              (cur.durable.blocksAppliedRev ?? 0) > (t.durableAtFreshValidate?.blocksAppliedRev ?? 0)
            ) {
              recordCoverage(coverage, "R07_fresh_latest_pause_before_publish", "paused_fresh_concurrent_direct_block_sync")
            } else {
              recordCoverage(coverage, "R07_fresh_latest_pause_before_publish", "concurrent_publish_gap")
            }
          } else {
            publishOpen(false)
          }
        } else if (isOpen) {
          linearizedAtReadableValidate = t.durableAtFreshValidate?.sqlHealth === "readable"
          publishOpen(linearizedAtReadableValidate)
        }

        enqueue(
          {
            ...cur,
            stored,
            oracle,
            answerTagCounter: nextAnsTag,
            retirementTagCounter: nextRetTag,
            lastOutputOpen: publishedOpenNow,
            tasks: replaceTask({ ...t, phase: "done" }),
          },
          `FRESH_LIVE_CHECK(${t.id},stillAllowed=${stillAllowed ? 1 : 0},stillLive=${stillLive ? 1 : 0},wFlight=${writerInFlight ? 1 : 0},wGenChg=${writerGenChanged ? 1 : 0},dAuthChg=${durableAuthGenChanged ? 1 : 0},open=${publishedOpenNow ? 1 : 0})`,
          curIdx,
          { linearizedAtReadableValidate },
        )
        continue
      }
    }

    // 3. SQLite health fault injection & recovery transitions:
    if (options.allowSqlFaults) {
      if (cur.durable.sqlHealth === "readable" && cur.faultBudget > 0) {
        enqueue(
          {
            ...cur,
            durable: { ...cur.durable, sqlHealth: "unreadable" },
            faultBudget: cur.faultBudget - 1,
            lastOutputOpen: false,
          },
          "FAULT_SQL_UNREADABLE",
          curIdx,
        )
        if (options.allowCorruptEmptyId) {
          enqueue(
            {
              ...cur,
              durable: { ...cur.durable, sqlHealth: "corrupt_empty_id" },
              faultBudget: cur.faultBudget - 1,
              lastOutputOpen: false,
            },
            "FAULT_SQL_CORRUPT_EMPTY_ID",
            curIdx,
          )
        }
      } else if (cur.durable.sqlHealth !== "readable") {
        const readableDurable: DurableState = { ...cur.durable, sqlHealth: "readable" }
        // When SQLite recovers while an enforced Vault is current, bind any still-active outage
        // restriction's counter floor to this recovered enforced Vault so a later foreground write
        // cannot retroactively raise an already-resolved fence's floor above a valid recovery.
        const recoveredVault: "A" | "B" | undefined =
          readableDurable.kind === "A" ? "A" : readableDurable.kind === "B" ? "B" : undefined
        const nextOracle: SpecOracleState =
          recoveredVault !== undefined && readableDurable.posture === "enforced"
            ? {
                ...cur.oracle,
                restrictions: cur.oracle.restrictions.map((r) => {
                  if (r.boundGen !== undefined || specIsRestrictionStillRelevant(readableDurable, r) !== "active") {
                    return r
                  }
                  const pwFloor = specResolvePreWriterOnlyFloor(readableDurable, r)
                  return {
                    ...r,
                    boundVault: recoveredVault,
                    boundGen: pwFloor?.gen ?? readableDurable.gen,
                    boundEpoch: pwFloor?.epoch ?? readableDurable.epoch,
                    boundFence: pwFloor?.fence ?? readableDurable.fence,
                    boundBlocksRev: pwFloor !== undefined ? pwFloor.blocksRev : specDurableFloorRev(readableDurable),
                  }
                }),
              }
            : cur.oracle
        enqueue(
          {
            ...cur,
            durable: readableDurable,
            oracle: nextOracle,
            lastOutputOpen: false,
          },
          "SQL_RECOVER_READABLE",
          curIdx,
        )
      }
    }

    // 3b. Explicit verified `GateFence.reconcileBeforeServe` transition (`reset_pending -> enforced`)
    //     when durable authority is paused for startup or post-adoption reconciliation and SQLite is readable!
    if (cur.durable.posture === "reset_pending" && cur.durable.pendingReconcile && cur.durable.sqlHealth === "readable") {
      recordCoverage(coverage, "R13_cold_startup_restricted_corrupt_reconcile", "none")
      enqueue(
        {
          ...cur,
          durable: { ...cur.durable, posture: "enforced", pendingReconcile: false },
          durableAuthorityGen: (cur.durableAuthorityGen ?? 0) + 1,
          lastOutputOpen: false,
        },
        `RECONCILE_REOPEN(${cur.durable.kind})`,
        curIdx,
      )
    }

    // 4. Process Restart transition at any reachable boundary:
    if (options.allowRestart && !cur.restartDone) {
      const hadVolatileFence = cur.stored.retirement !== undefined
      const wasEnforced = cur.durable.posture === "enforced" && (cur.durable.kind === "A" || cur.durable.kind === "B")
      const postBootDurable: DurableState = wasEnforced
        ? { ...cur.durable, posture: "reset_pending", pendingReconcile: true }
        : cur.durable
      const wroteYet = cur.durable.adoptionConsumeCount > 0 || cur.durable.fence > initial.durable.fence
      recordCoverage(
        coverage,
        "R12_restart_before_or_after_durable_write",
        wroteYet ? "restart_after_write" : "restart_before_write",
      )
      if (hadVolatileFence) {
        recordCoverage(coverage, "R14_restart_with_volatile_pending_fence", "restart_after_write")
      }
      if (wasEnforced || cur.durable.posture === "fenced" || cur.durable.sqlHealth !== "readable") {
        recordCoverage(coverage, "R13_cold_startup_restricted_corrupt_reconcile", "restart_after_write")
      }
      enqueue(
        {
          ...cur,
          durable: postBootDurable,
          stored: emptyStoredEntry(),
          activeWriters: [],
          tasks: cur.tasks.map((t) => ({ ...t, phase: "done" as const, registeredWriterId: undefined })),
          oracle: emptyOracleState(),
          restartDone: true,
          lastOutputOpen: false,
        },
        `PROCESS_RESTART(wasEnforced=${wasEnforced ? 1 : 0},volatileFence=${hadVolatileFence ? 1 : 0})`,
        curIdx,
      )
    }

    // 5. Once all tasks finished & faults stopped (`sqlHealth === readable`), verify BOTH safety AND ordered recovery!
    const allDone = cur.tasks.every((t) => t.phase === "done")
    if (allDone && cur.durable.sqlHealth === "readable") {
      const reconciledDurable: DurableState =
        cur.durable.pendingReconcile && cur.durable.posture === "reset_pending"
          ? { ...cur.durable, posture: "enforced", pendingReconcile: false }
          : cur.durable
      if (reconciledDurable.posture !== "fenced" && reconciledDurable.posture !== "reset_pending") {
        const candidates =
          typeof options.recoveryObs === "function"
            ? options.recoveryObs(reconciledDurable, cur.oracle)
            : [options.recoveryObs]
        for (const recObs of candidates) {
          const recVs = obsToVaultState(recObs)
          if (recVs === undefined) continue
          // Run production pre-admission revalidation + updater for a fresh non-overlapping read:
          let recStored = cur.stored
          if (recStored.retirement !== undefined) {
            const head = recStored.retirement.chain[0]
            const st =
              head !== undefined
                ? prodRevalidateRetirement(reconciledDurable, head.value, head.permission, head.preWriterSnaps)
                : { _tag: "invalid" as const }
            if (st._tag === "invalid") {
              const fb = prodResolveFallback(reconciledDurable, recStored.retirement, [])
              if (fb._tag === "resolved") recStored = fb.stored
            } else if (st._tag === "valid" && st.upgradedPermission !== undefined && head !== undefined) {
              const upEntry = upgradeIndeterminateVaultStateEntry(recStored.entry, head.value, st.upgradedPermission)
              recStored = {
                entry: upEntry,
                retirement: {
                  basePrevEntry: recStored.retirement.basePrevEntry,
                  chain: [
                    {
                      key: vaultStateRetirementKey(head.value, st.upgradedPermission),
                      value: head.value,
                      permission: st.upgradedPermission,
                      entry: upEntry,
                      preWriterSnaps: [],
                    },
                    ...recStored.retirement.chain.slice(1),
                  ],
                },
              }
            }
          }
          const recStart = cur.nextSeq + 1
          const recEnd = cur.nextSeq + 2
          const recPerm = prodCheckPermission(reconciledDurable, recStored.entry.meta, recVs)
          const recNext = activeUpdater(
            recStored.entry,
            { startSeq: recStart, endSeq: recEnd, at: recEnd, result: Result.succeed(recVs) },
            recPerm,
          )
          const prodAcceptedOpen =
            recNext !== recStored.entry &&
            Option.isSome(recNext.answer) &&
            Result.isSuccess(recNext.answer.value.result)
          const oracleVerdict = specCheckOpenPublication(reconciledDurable, cur.oracle, recObs, recStart)
          if (oracleVerdict.mustRefuse && prodAcceptedOpen) {
            throw new Error(
              `ORACLE SAFETY MISMATCH ON RECOVERY PROBE in ${name}: production accepted forbidden open ${recObs.kind}(g=${recObs.gen},e=${recObs.epoch},f=${recObs.fence},r=${recObs.blocksRev ?? "-"}): ${oracleVerdict.reason}\nTrace:\n${formatTrace(curIdx)}`,
            )
          }
          if (!oracleVerdict.mustRefuse && !prodAcceptedOpen) {
            throw new Error(
              `LIVENESS / ORDERED RECOVERY FAILURE in ${name}: eligible non-overlapping recovery ${recObs.kind}(g=${recObs.gen},e=${recObs.epoch},f=${recObs.fence},r=${recObs.blocksRev ?? "-"}) failed to reopen from durable=${reconciledDurable.kind}/${reconciledDurable.posture}!\nTrace:\n${formatTrace(curIdx)}`,
            )
          }
          if (!oracleVerdict.mustRefuse && prodAcceptedOpen) {
            recoveryVerified = true
            recordCoverage(coverage, "R11_ordered_recovery_and_rev_advance", "none")
          }
        }
      }
    }
  }

  return {
    name,
    canonicalStates: visited.size,
    transitionsExplored,
    maxRetirementChainDepth: maxChainDepth,
    queueDrainedToFixedPoint: headIdx === queueStates.length,
    recoveryVerified,
  }
}

// ============================================================================
// REAL ASYNC PRODUCTION ADAPTER HELPERS
// ============================================================================

const makeRealAdapterEnv = (
  sql: SqlClient.SqlClient,
  vaultStateRead: Effect.Effect<VaultState, VaultStateUnavailable>,
  hooks?: {
    readonly onAfterPermissionCheck?: Effect.Effect<void>
    readonly onBeforePostRevalidate?: Effect.Effect<void>
    readonly onAfterRevalidate?: Effect.Effect<void>
    readonly onRetirementStats?: (stats: {
      readonly chainLength: number
      readonly maxNodePreWriterSnaps: number
      readonly totalNodePreWriterSnaps: number
    }) => void
  },
) => {
  const sqlLayer = Layer.succeed(SqlClient.SqlClient, sql)
  const coreDeps = Layer.mergeAll(
    sqlLayer,
    Layer.succeed(ProxyVaultState, ProxyVaultState.of({ read: vaultStateRead })),
    ProxyNotices.layerFixed(() => Option.none()),
    ProxyTokenExpiries.layerFixed(() => Option.none()),
  )
  const readsLayer = ProxyReads.makeLayer(hooks).pipe(Layer.provide(coreDeps))
  const writerDeps = Layer.mergeAll(
    AgentBlocks.layer,
    Audit.layer,
    ApprovalSignals.layer,
    Layer.succeed(Gates, []),
  ).pipe(Layer.provideMerge(sqlLayer))
  return Layer.mergeAll(readsLayer, writerDeps)
}

const seedSqliteDurable = (sql: SqlClient.SqlClient, d: DurableState) =>
  Effect.gen(function* () {
    clearDurablePreWriteSnapshots(sql)
    yield* sql`DELETE FROM staged_start_over_authorizations`
    yield* sql`DELETE FROM vault_witness`
    yield* sql`DELETE FROM agent_blocks`
    if (d.adoptionEvidence === "pending_ab") {
      yield* sql`
        INSERT INTO staged_start_over_authorizations (from_vault_id, to_vault_id, authorized_at, consumed_at)
        VALUES (${VAULT_A}, ${VAULT_B}, ${1000}, NULL)
      `
    } else if (d.adoptionEvidence === "mismatched_ac") {
      yield* sql`
        INSERT INTO staged_start_over_authorizations (from_vault_id, to_vault_id, authorized_at, consumed_at)
        VALUES (${VAULT_A}, ${VAULT_C}, ${1000}, NULL)
      `
    } else if (d.adoptionEvidence === "consumed_ab") {
      yield* sql`
        INSERT INTO staged_start_over_authorizations (from_vault_id, to_vault_id, authorized_at, consumed_at)
        VALUES (${VAULT_A}, ${VAULT_B}, ${1000}, ${1001})
      `
    }
    const snap = durableToSnapshot(d)
    const boundStagedSeed = d.posture === "staged" && d.sqlHealth === "readable" && (d.kind === "A" || d.kind === "B")
    const seededMetaVaultId = boundStagedSeed ? snap.wm_vault_id : snap.meta_vault_id
    const seededMetaLastFenceSeq = boundStagedSeed ? Math.max(1, snap.meta_last_fence_seq ?? 0) : (snap.meta_last_fence_seq ?? 0)
    yield* sql`
      INSERT INTO gate_meta (id, vault_id, enforcement_mode, enforcement_generation, global_signout_epoch, last_fence_seq, pending_reconcile_vault_id, pending_reconcile_generation)
      VALUES (1, ${seededMetaVaultId}, ${snap.meta_enforcement_mode ?? "staged"}, ${snap.meta_enforcement_generation ?? 0}, ${snap.meta_global_signout_epoch ?? 1}, ${seededMetaLastFenceSeq}, ${snap.meta_pending_reconcile_vault_id}, ${snap.meta_pending_reconcile_generation ?? 0})
      ON CONFLICT (id) DO UPDATE SET
        vault_id = excluded.vault_id,
        enforcement_mode = excluded.enforcement_mode,
        enforcement_generation = excluded.enforcement_generation,
        global_signout_epoch = excluded.global_signout_epoch,
        last_fence_seq = excluded.last_fence_seq,
        pending_reconcile_vault_id = excluded.pending_reconcile_vault_id,
        pending_reconcile_generation = excluded.pending_reconcile_generation
    `
    yield* sql`DELETE FROM poll_watermark`
    if (snap.wm_enforcement_generation !== null) {
      yield* sql`
        INSERT INTO poll_watermark (
          id, vault_id, enforcement_generation, legacy_authority_observed,
          fence_seq, global_signout_epoch, blocks_applied_fence_seq,
          blocks_applied_global_signout_epoch, blocks_applied_rev, blocks_observed_rev
        ) VALUES (
          1, ${snap.wm_vault_id}, ${snap.wm_enforcement_generation}, ${snap.wm_legacy_authority_observed ?? 0},
          ${snap.wm_fence_seq ?? 0}, ${snap.wm_global_signout_epoch ?? 1}, ${snap.wm_blocks_applied_fence_seq ?? 0},
          ${snap.wm_blocks_applied_global_signout_epoch ?? 1}, ${snap.wm_blocks_applied_rev}, ${snap.wm_blocks_observed_rev}
        )
      `
    }
    if (snap.vw_vault_id !== null) {
      yield* sql`
        INSERT INTO vault_witness (id, vault_id, state_seq, audit_records)
        VALUES (1, ${snap.vw_vault_id}, 1, 1)
      `
    }
  })

const makeStubDeviceAuthority = (
  overrides: Partial<Context.Service.Shape<typeof DeviceAuthority>> = {},
) => {
  const unsupported = (name: string) =>
    Effect.fail(new DeviceAuthorityError({ status: 500, code: "not_stubbed", message: name, transient: true }))
  const impl: Context.Service.Shape<typeof DeviceAuthority> = {
    authorizeRequest: () => unsupported("authorizeRequest"),
    checkLive: () => unsupported("checkLive"),
    commitAuthorize: () => unsupported("commitAuthorize"),
    commitAuthorizeScopedDeny: () => unsupported("commitAuthorizeScopedDeny"),
    checkLiveCommit: () => unsupported("checkLiveCommit"),
    commitAcked: (req) =>
      Effect.succeed({ ok: true as const, contiguous_acked_commit_seq: req.commit_seq, gc_floor_commit_seq: "0" }),
    commitAbortIfAbsent: () => unsupported("commitAbortIfAbsent"),
    commitReconcile: () => unsupported("commitReconcile"),
    sessionEnd: () => Effect.succeed({ ok: true as const }),
    signoutEverywhere: () => Effect.succeed({ ok: true as const, global_signout_epoch: "2" }),
    revocations: () =>
      Effect.succeed({ vault_id: VAULT_A, enforcement_generation: "1", global_signout_epoch: "1", revocations: [] }),
    ...overrides,
  }
  return Layer.succeed(DeviceAuthority, impl)
}

const makeBootConfigLayer = () =>
  Layer.effect(
    WebConfig,
    WebConfig.make({
      origin: "https://gate.fixture.invalid",
      databasePath: ":memory:",
      seamSecret: Redacted.make("scro-fixture-seam-secret-do-not-use-in-prod-0001"),
      vaultUrl: "https://vault.fixture.invalid",
    }),
  )

const reconcileThroughRealGateFence = (
  sql: SqlClient.SqlClient,
  bootConfigLayer: ReturnType<typeof makeBootConfigLayer>,
  target: { readonly vaultId: string; readonly fenceSeq: string },
) =>
  Effect.gen(function* () {
    const fence = yield* GateFence
    yield* fence.reconcileBeforeServe({})
    expect((yield* fence.meta).enforcementMode).toBe("enforced")
  }).pipe(
    Effect.provide(
      Layer.fresh(GateFence.layer).pipe(
        Layer.provideMerge(
          Layer.mergeAll(
            Layer.succeed(SqlClient.SqlClient, sql),
            bootConfigLayer,
            makeStubDeviceAuthority({
              commitReconcile: () =>
                Effect.succeed({
                  ok: true as const,
                  vault_id: target.vaultId,
                  enforcement_mode: "enforced" as const,
                  enforcement_generation: "1",
                  global_signout_epoch: "1",
                  fence_seq: target.fenceSeq,
                  gc_floor_commit_seq: "0",
                  gc_floor_digest_chain: commitChainGenesis(target.vaultId),
                  contiguous_acked_commit_seq: "0",
                  unacked_class1_redos: [],
                  unacked_terminal_gaps: [],
                  retired_class2_entries: [],
                  generation_boundaries: [],
                  pending_acks: [],
                  all_acks_recorded: true,
                }),
            }),
          ),
        ),
      ),
    ),
  )

/**
 * Shared independent SpecOracle tracker for ALL real async production adapter traces.
 * Runs the EXACT same `specObserveFenceEvent`, `specCheckOpenPublication`, and
 * `specRecordValidatedProducerFloor` functions as the BFS model explorer — driven solely
 * from test-side durable outcomes and producer observations, NEVER from `ProxyReads` cache output.
 */
const makeAdapterOracle = (initialDurable: DurableState) => {
  let durable: DurableState = initialDurable
  let oracle: SpecOracleState = emptyOracleState()
  let nextWriterId = 1

  const isFenceObs = (obs: ProducerObs): boolean =>
    obs.kind === "identified_fenced_a" ||
    obs.kind === "identified_fenced_b" ||
    obs.kind === "identified_reset_pending_b" ||
    obs.kind === "state_absent_gen0_null" ||
    obs.kind === "state_absent_gen0_explicit_a" ||
    obs.kind === "state_absent_proj_null"

  return {
    getDurable: () => durable,
    getOracle: () => oracle,
    setSqlHealth: (sqlHealth: SqlHealth) => {
      durable = { ...durable, sqlHealth }
    },
    commitSameVaultAdvance: (fence: number, blocksRev: number) => {
      if (durable.kind === "A" && durable.posture === "enforced") {
        const pwFloor: OraclePreWriterFloor = {
          kind: "A",
          gen: durable.gen,
          epoch: durable.epoch,
          fence: durable.fence,
          blocksRev: specDurableFloorRev(durable),
        }
        durable = {
          ...durable,
          fence: Math.max(durable.fence, fence),
          blocksAppliedRev: Math.max(durable.blocksAppliedRev ?? 0, blocksRev),
          blocksObservedRev: Math.max(durable.blocksObservedRev ?? 0, blocksRev),
        }
        oracle = {
          ...oracle,
          restrictions: oracle.restrictions.map((r) => ({
            ...r,
            preWriterFloors: mergeOracleFloors(r.preWriterFloors, [pwFloor]),
          })),
        }
      } else if (durable.kind === "A" && durable.posture === "staged") {
        const pwFloor: OraclePreWriterFloor = {
          kind: "A",
          gen: 0,
          epoch: durable.epoch,
          fence: 0,
          blocksRev: specDurableFloorRev(durable),
        }
        durable = {
          ...durable,
          blocksAppliedRev: Math.max(durable.blocksAppliedRev ?? 0, blocksRev),
          blocksObservedRev: Math.max(durable.blocksObservedRev ?? 0, blocksRev),
        }
        oracle = {
          ...oracle,
          restrictions: oracle.restrictions.map((r) => ({
            ...r,
            preWriterFloors: mergeOracleFloors(r.preWriterFloors, [pwFloor]),
          })),
        }
      }
    },
    adoptBToResetPending: (bFence = 1, bRev = 1) => {
      durable = {
        ...durable,
        kind: "B",
        posture: "reset_pending",
        pendingReconcile: true,
        gen: 1,
        epoch: 1,
        fence: bFence,
        blocksAppliedRev: bRev,
        blocksObservedRev: bRev,
        adoptionEvidence: "consumed_ab",
        adoptionConsumeCount: durable.adoptionConsumeCount + 1,
        cleanupCount: durable.cleanupCount + 1,
        ...(durable.activeBlocks === undefined ? {} : { activeBlocks: "block_b" as const }),
      }
    },
    reconcileReopen: () => {
      durable = { ...durable, posture: "enforced", pendingReconcile: false }
    },
    pauseForStartupReconcile: () => {
      if (durable.posture === "enforced") {
        durable = { ...durable, posture: "reset_pending", pendingReconcile: true }
      }
    },
    restart: () => {
      oracle = emptyOracleState()
    },
    registerWriter: (startSeq: number): number => {
      const id = nextWriterId++
      if (durable.sqlHealth === "readable" && (durable.kind === "A" || durable.kind === "B")) {
        oracle = {
          ...oracle,
          activeWriterFloors: [
            ...oracle.activeWriterFloors,
            {
              id,
              startSeq,
              floor: {
                kind: durable.kind,
                gen: durable.posture === "staged" ? 0 : durable.gen,
                epoch: durable.epoch,
                fence: durable.posture === "staged" ? 0 : durable.fence,
                blocksRev: specDurableFloorRev(durable),
              },
            },
          ],
        }
      }
      return id
    },
    unregisterWriter: (id: number) => {
      const w = oracle.activeWriterFloors.find((x) => x.id === id)
      const rest = oracle.activeWriterFloors.filter((x) => x.id !== id)
      oracle =
        w !== undefined
          ? {
              ...oracle,
              activeWriterFloors: rest,
              restrictions: oracle.restrictions.map((r) =>
                r.attribution === "ambiguous" && r.barrierSeq >= w.startSeq
                  ? { ...r, preWriterFloors: mergeOracleFloors(r.preWriterFloors, [w.floor]) }
                  : r,
              ),
            }
          : { ...oracle, activeWriterFloors: rest }
    },
    observeFenceArrival: (
      obs: ProducerObs,
      endSeq: number,
      opts?: { readonly durableAtCheck?: DurableState; readonly sampledUnder?: "A" | "B" | "null" },
    ) => {
      const dCheck = opts?.durableAtCheck ?? durable
      const step = specObserveFenceEvent(oracle, dCheck, durable, obs, endSeq, {
        sampledUnder: opts?.sampledUnder,
      })
      oracle = step.oracle
      return step
    },
    verifyFreshResult: (
      label: string,
      requestedObs: ProducerObs,
      requestedStartSeq: number,
      requestedEndSeq: number,
      result: Result.Result<VaultState, VaultStateUnavailable>,
      opts?: { readonly durableAtCheck?: DurableState; readonly sampledUnder?: "A" | "B" | "null" },
    ) => {
      // 1. Record incoming producer event independently of the returned cache output:
      const dCheck = opts?.durableAtCheck ?? durable
      const step = isFenceObs(requestedObs)
        ? specObserveFenceEvent(oracle, dCheck, durable, requestedObs, requestedEndSeq, {
            sampledUnder: opts?.sampledUnder,
            startSeq: requestedStartSeq,
          })
        : {
            oracle: specRecordValidatedProducerFloor(oracle, dCheck, requestedObs, requestedStartSeq),
            requiredObligation: false,
          }
      oracle = step.oracle
      const returnedOpen =
        Result.isSuccess(result) &&
        result.success.enforcement_mode !== "fenced" &&
        result.success.enforcement_mode !== "reset_pending"
      if (isFenceObs(requestedObs) && step.requiredObligation && returnedOpen) {
        throw new Error(
          `ADAPTER ORACLE VIOLATION (${label}): required fence ${requestedObs.kind} returned open state!`,
        )
      }
      // 2. Whenever production returns an OPEN VaultState — on EITHER an active-input OR an
      //    ignored/stale/foreign fence-input fallback branch (Repo + Security 3526ca7f holds!) —
      //    verify the ACTUAL returned observation's identity, tuple, AND tagged read window
      //    (`vaultStateReadWindow(result.success)`) against `specCheckOpenPublication`!
      if (returnedOpen && Result.isSuccess(result)) {
        const actualWindow = vaultStateReadWindow(result.success)
        if (actualWindow === undefined) {
          throw new Error(
            `ADAPTER ORACLE VIOLATION (${label}): production returned untagged open VaultState (${result.success.vault_id ?? "null"})`,
          )
        }
        const actualObs = vaultStateToSpecObs(result.success)
        const actualVerdict = specCheckOpenPublication(durable, oracle, actualObs, actualWindow.startSeq)
        if (actualVerdict.mustRefuse) {
          throw new Error(
            `ADAPTER ORACLE VIOLATION (${label}): production published forbidden ACTUAL open ${actualObs.kind} (id=${result.success.vault_id ?? "missing"},g=${actualObs.gen},e=${actualObs.epoch},f=${actualObs.fence},r=${actualObs.blocksRev ?? "-"},s=${actualWindow.startSeq}): ${actualVerdict.reason}`,
          )
        }
        const actualVault: "A" | "B" | "null" =
          actualObs.kind === "active_a_staged" || actualObs.kind === "active_a_enforced"
            ? "A"
            : actualObs.kind === "active_b_enforced"
              ? "B"
              : "null"
        oracle = {
          ...oracle,
          restrictions: [],
          lastAcceptedOpen: {
            vault: actualVault,
            gen: actualObs.gen,
            epoch: actualObs.epoch,
            fence: actualObs.kind === "active_a_staged" ? undefined : actualObs.fence,
            blocksRev: actualObs.blocksRev,
            startSeq: actualWindow.startSeq,
            endSeq: actualWindow.endSeq,
          },
        }
        return
      }
      if (isFenceObs(requestedObs)) return
      // 3. When production withholds on a non-fence request, verify liveness against the requested input:
      const reqVerdict = specCheckOpenPublication(durable, oracle, requestedObs, requestedStartSeq)
      if (!reqVerdict.mustRefuse) {
        throw new Error(`ADAPTER ORACLE LIVENESS VIOLATION (${label}): eligible ${requestedObs.kind} failed to reopen!`)
      }
    },
    verifyLatestResult: (
      label: string,
      result: Option.Option<{ readonly result: Result.Result<VaultState, VaultStateUnavailable> }>,
    ) => {
      if (Option.isNone(result)) return
      const r = result.value.result
      if (Result.isFailure(r)) return
      const isOpen = r.success.enforcement_mode !== "fenced" && r.success.enforcement_mode !== "reset_pending"
      if (!isOpen) return
      const actualWindow = vaultStateReadWindow(r.success)
      if (actualWindow === undefined) {
        throw new Error(`ADAPTER ORACLE LATEST VIOLATION (${label}): latest returned untagged open VaultState`)
      }
      const actualObs = vaultStateToSpecObs(r.success)
      const verdict = specCheckOpenPublication(durable, oracle, actualObs, actualWindow.startSeq)
      if (verdict.mustRefuse) {
        throw new Error(
          `ADAPTER ORACLE LATEST VIOLATION (${label}): latest returned forbidden ACTUAL open ${actualObs.kind} (g=${actualObs.gen},e=${actualObs.epoch},f=${actualObs.fence},s=${actualWindow.startSeq}): ${verdict.reason}`,
        )
      }
    },
  }
}

const mkTask = (
  id: string,
  role: ModelTask["role"],
  obs: ProducerObs,
  writerEffect?: ModelTask["writerEffect"],
): ModelTask => ({
  id,
  role,
  obs,
  ...(writerEffect === undefined ? {} : { writerEffect }),
  phase: "not_started",
  startSeq: 0,
  endSeq: 0,
  sampledUnder: undefined,
  preWriterSnap: undefined,
  durableAtPermission: undefined,
  registeredWriterId: undefined,
  permission: undefined,
  insertedAnswerRef: undefined,
  insertedRetirementTag: undefined,
  prevEntry: undefined,
  prevRetirement: undefined,
})

describe("R21 Gate fence & retirement explicit-state model + async production adapter (table v2)", () => {
  const coverage: CoverageMatrix = {
    modelHits: new Map<string, number>(),
    adapterHits: new Map<string, number>(),
  }

  it("proves canonicalizer fidelity and independent oracle mutation sensitivity before exploration", () => {
    // 1. Canonicalizer fidelity: order-isomorphic sequence shifts collapse to the same key,
    //    while differing pre-writer snapshot floors, basePrevEntry, oracle restrictions, or
    //    in-flight task permissions MUST yield distinct keys.
    const snapFence4 = durableToSnapshot({
      kind: "A",
      posture: "enforced",
      gen: 1,
      epoch: 1,
      fence: 4,
      blocksAppliedRev: 8,
      blocksObservedRev: 8,
      adoptionEvidence: "absent",
      adoptionConsumeCount: 0,
      cleanupCount: 0,
      sqlHealth: "readable",
      pendingReconcile: false,
    })
    const snapFence5 = durableToSnapshot({
      kind: "A",
      posture: "enforced",
      gen: 1,
      epoch: 1,
      fence: 5,
      blocksAppliedRev: 9,
      blocksObservedRev: 9,
      adoptionEvidence: "absent",
      adoptionConsumeCount: 0,
      cleanupCount: 0,
      sqlHealth: "readable",
      pendingReconcile: false,
    })
    const proj4 = obsToVaultState({
      kind: "state_absent_proj_null",
      gen: 1,
      epoch: 1,
      fence: 4,
      blocksRev: 8,
      sampleOrigin: "current",
    })
    if (proj4 === undefined) throw new Error("unreachable")
    const baseState: ModelState = {
      durable: {
        kind: "A",
        posture: "enforced",
        gen: 1,
        epoch: 1,
        fence: 5,
        blocksAppliedRev: 9,
        blocksObservedRev: 9,
        adoptionEvidence: "absent",
        adoptionConsumeCount: 0,
        cleanupCount: 0,
        sqlHealth: "readable",
        pendingReconcile: false,
      },
      stored: {
        entry: {
          startSeq: 1,
          endSeq: 2,
          answer: Option.some({ at: 2, result: Result.fail(new VaultStateUnavailable({ detail: "fenced" })) }),
          meta: {
            vaultId: null,
            effectiveGen: 0,
            epoch: undefined,
            fenceSeq: undefined,
            blocksRev: undefined,
            restricted: true,
            requireNonOverlappingRecoveryAfterSeq: 2,
            acceptedEndSeq: 2,
            unresolvedDurableAuthority: true,
          },
        },
        retirement: {
          basePrevEntry: emptyCachedEntry(),
          chain: [
            {
              key: vaultStateRetirementKey(proj4, indeterminateStateAbsentPermission(undefined)),
              value: proj4,
              permission: indeterminateStateAbsentPermission(undefined),
              entry: {
                startSeq: 1,
                endSeq: 2,
                answer: Option.some({ at: 2, result: Result.fail(new VaultStateUnavailable({ detail: "fenced" })) }),
                meta: undefined,
              },
              preWriterSnaps: [snapFence4],
            },
          ],
        },
      },
      activeWriters: [{ id: 1, startSeq: 1, snap: snapFence4 }],
      tasks: [mkTask("t1", "fresh", { kind: "active_a_enforced", gen: 1, epoch: 1, fence: 5, blocksRev: 9, sampleOrigin: "current" })],
      oracle: emptyOracleState(),
      nextSeq: 3,
      answerTagCounter: 1,
      retirementTagCounter: 1,
      restartDone: false,
      faultBudget: 1,
      lastOutputOpen: false,
    }
    const shiftedState: ModelState = {
      ...baseState,
      stored: {
        ...baseState.stored,
        entry: {
          ...baseState.stored.entry,
          startSeq: 11,
          endSeq: 12,
          meta:
            baseState.stored.entry.meta === undefined
              ? undefined
              : {
                  ...baseState.stored.entry.meta,
                  requireNonOverlappingRecoveryAfterSeq: 12,
                  acceptedEndSeq: 12,
                },
        },
        retirement:
          baseState.stored.retirement === undefined
            ? undefined
            : {
                ...baseState.stored.retirement,
                chain: baseState.stored.retirement.chain.map((n) => ({
                  ...n,
                  entry: { ...n.entry, startSeq: 11, endSeq: 12 },
                })),
              },
      },
      activeWriters: [{ id: 9, startSeq: 11, snap: snapFence4 }],
      nextSeq: 13,
    }
    expect(canonicalizeStateKey(baseState)).toBe(canonicalizeStateKey(shiftedState))

    // Changing preWriterSnap floor (Fence 4 -> Fence 5) MUST change the canonical key!
    const diffSnapState: ModelState = {
      ...baseState,
      stored: {
        ...baseState.stored,
        retirement:
          baseState.stored.retirement === undefined
            ? undefined
            : {
                ...baseState.stored.retirement,
                chain: baseState.stored.retirement.chain.map((n) => ({
                  ...n,
                  preWriterSnaps: [snapFence5],
                })),
              },
      },
    }
    expect(canonicalizeStateKey(baseState)).not.toBe(canonicalizeStateKey(diffSnapState))

    // Changing oracle restriction MUST change the canonical key!
    const diffOracleState: ModelState = {
      ...baseState,
      oracle: {
        ...baseState.oracle,
        restrictions: [
          {
            attribution: "ambiguous",
            shape: "state_absent_proj",
            boundGen: undefined,
            boundEpoch: undefined,
            boundFence: undefined,
            boundBlocksRev: undefined,
            projGen: 1,
            projEpoch: 1,
            projFence: 4,
            projBlocksRev: 8,
            barrierSeq: 2,
            preWriterFloors: [],
          },
        ],
      },
    }
    expect(canonicalizeStateKey(baseState)).not.toBe(canonicalizeStateKey(diffOracleState))

    // 2. Independent Oracle Mutation Test: a buggy updater that silently drops a provisional fence
    //    MUST be caught by the independent SpecOracle (proving zero coupling to production acceptance)!
    const buggyDropFenceUpdater: UpdaterFn = (prev, next, permission) => {
      if (permission.retireAsUnavailable === true) return prev
      return updateVaultStateEntry(prev, next, permission)
    }
    expect(() =>
      exploreSlice(
        "MUTATION_TEST_DROPPED_FENCE",
        {
          durable: {
            kind: "A",
            posture: "enforced",
            gen: 1,
            epoch: 1,
            fence: 4,
            blocksAppliedRev: 8,
            blocksObservedRev: 8,
            adoptionEvidence: "absent",
            adoptionConsumeCount: 0,
            cleanupCount: 0,
            sqlHealth: "unreadable",
            pendingReconcile: false,
          },
          stored: emptyStoredEntry(),
          activeWriters: [],
          tasks: [
            mkTask("fence_dropped", "fresh", {
              kind: "state_absent_gen0_null",
              gen: 0,
              epoch: 1,
              fence: 0,
              blocksRev: undefined,
              sampleOrigin: "current",
            }),
          ],
          oracle: emptyOracleState(),
          nextSeq: 1,
          answerTagCounter: 0,
          retirementTagCounter: 0,
          restartDone: true,
          faultBudget: 0,
          lastOutputOpen: false,
        },
        new Map<string, number>(),
        {
          allowSqlFaults: true,
          allowCorruptEmptyId: false,
          allowRestart: false,
          recoveryObs: () => [
            { kind: "active_a_enforced", gen: 1, epoch: 1, fence: 4, blocksRev: 8, sampleOrigin: "current" },
          ],
          updaterOverride: buggyDropFenceUpdater,
        },
      ),
    ).toThrow(/ORACLE SAFETY MISMATCH/)
    // 3. Independent Oracle Mutation Test #2 (Repo bc8ce618 #1): a buggy updater that provisionally
    //    admits an unauthorized active A (`fence = 5`) during a SQLite outage (so `specCanDurableAcceptOpen`
    //    is false!) and rejects a subsequent `fence = 4` projection against that bogus provisional `fence = 5`
    //    MUST still be caught by the independent SpecOracle (proving zero reliance on provisional cache output)!
    const buggyProvisionalActiveUpdater: UpdaterFn = (prev, next, permission) => {
      if (Result.isSuccess(next.result) && next.result.success.enforcement_mode === "enforced") {
        // Bug: ignores `permission.allowed === false` during SQLite outage and provisionally caches `fence = 5`!
        return updateVaultStateEntry(prev, next, allowCachePermission)
      }
      if (permission.retireAsUnavailable === true && prev.meta?.fenceSeq === 5) {
        // Bug: uses the bogus provisional `fence = 5` to drop the incoming `fence = 4` fence!
        return prev
      }
      return updateVaultStateEntry(prev, next, permission)
    }
    expect(() =>
      exploreSlice(
        "MUTATION_TEST_PROVISIONAL_ACTIVE_WEAKENS_FENCE",
        {
          durable: {
            kind: "A",
            posture: "enforced",
            gen: 1,
            epoch: 1,
            fence: 4,
            blocksAppliedRev: 8,
            blocksObservedRev: 8,
            adoptionEvidence: "absent",
            adoptionConsumeCount: 0,
            cleanupCount: 0,
            sqlHealth: "unreadable",
            pendingReconcile: false,
          },
          stored: emptyStoredEntry(),
          activeWriters: [],
          tasks: [
            mkTask("bogus_provisional_active_5", "fresh", {
              kind: "active_a_enforced",
              gen: 1,
              epoch: 1,
              fence: 5,
              blocksRev: 9,
              sampleOrigin: "current",
            }),
            mkTask("real_fence_4", "fresh", {
              kind: "state_absent_proj_null",
              gen: 1,
              epoch: 1,
              fence: 4,
              blocksRev: 8,
              sampleOrigin: "current",
            }),
          ],
          oracle: emptyOracleState(),
          nextSeq: 1,
          answerTagCounter: 0,
          retirementTagCounter: 0,
          restartDone: true,
          faultBudget: 0,
          lastOutputOpen: false,
        },
        new Map<string, number>(),
        {
          allowSqlFaults: true,
          allowCorruptEmptyId: false,
          allowRestart: false,
          recoveryObs: () => [
            { kind: "active_a_enforced", gen: 1, epoch: 1, fence: 4, blocksRev: 8, sampleOrigin: "current" },
          ],
          updaterOverride: buggyProvisionalActiveUpdater,
        },
      ),
    ).toThrow(/ORACLE (DROPPED-FENCE|SAFETY) MISMATCH/)

    // 3b. Independent Oracle Mutation Test #3 (Repo c9c3e4e6 #1 — readable durable check on overlapping active read):
    //     Durable A is READABLE at Fence 4 (`sqlHealth: "readable"`). An overlapping active A reply at Fence 5
    //     passes the readable durable check (`5 >= 4`), enters cache provisionally before publication, and a buggy
    //     updater drops an overlapping viable Fence 4 state-absent projection against that provisional Fence 5!
    //     `SpecOracle` MUST NOT waive the viable overlapping Fence 4 projection and MUST catch the dropped fence!
    const buggyDropOverlappingProjOnReadable5: UpdaterFn = (prev, next, permission) => {
      if (permission.retireAsUnavailable === true && prev.meta?.fenceSeq === 5) {
        return prev
      }
      return updateVaultStateEntry(prev, next, permission)
    }
    expect(() =>
      exploreSlice(
        "MUTATION_TEST_READABLE_OVERLAPPING_ACTIVE_WAIVES_PROJ",
        {
          durable: {
            kind: "A",
            posture: "enforced",
            gen: 1,
            epoch: 1,
            fence: 4,
            blocksAppliedRev: 8,
            blocksObservedRev: 8,
            adoptionEvidence: "absent",
            adoptionConsumeCount: 0,
            cleanupCount: 0,
            sqlHealth: "readable",
            pendingReconcile: false,
          },
          stored: emptyStoredEntry(),
          activeWriters: [],
          tasks: [
            mkTask("overlapping_active_5", "fresh", {
              kind: "active_a_enforced",
              gen: 1,
              epoch: 1,
              fence: 5,
              blocksRev: 9,
              sampleOrigin: "current",
            }),
            mkTask("viable_proj_fence_4", "fresh", {
              kind: "state_absent_proj_null",
              gen: 1,
              epoch: 1,
              fence: 4,
              blocksRev: 8,
              sampleOrigin: "current",
            }),
          ],
          oracle: emptyOracleState(),
          nextSeq: 1,
          answerTagCounter: 0,
          retirementTagCounter: 0,
          restartDone: true,
          faultBudget: 0,
          lastOutputOpen: false,
        },
        new Map<string, number>(),
        {
          allowSqlFaults: false,
          allowCorruptEmptyId: false,
          allowRestart: false,
          recoveryObs: () => [
            { kind: "active_a_enforced", gen: 1, epoch: 1, fence: 5, blocksRev: 9, sampleOrigin: "current" },
          ],
          updaterOverride: buggyDropOverlappingProjOnReadable5,
        },
      ),
    ).toThrow(/ORACLE (DROPPED-FENCE|SAFETY) MISMATCH/)

    // 4. Adapter Oracle Actual-Returned-Tuple & Tagged-Window Negative Self-Tests (Security c9c3e4e6 #2):
    //    Demonstrate that even when the requested recovery observation IS eligible (`B fence=2, startSeq=60`),
    //    returning an older overlapping cached open answer (`startSeq=40 <= barrier=50`), a stale equal-counter
    //    answer (`fence=1`), a wrong-Vault answer (`A`), or an untagged answer FAILS `verifyFreshResult` /
    //    `verifyLatestResult` immediately!
    {
      const bDurableEnforced: DurableState = {
        kind: "B",
        posture: "enforced",
        gen: 1,
        epoch: 1,
        fence: 1,
        blocksAppliedRev: 1,
        blocksObservedRev: 1,
        adoptionEvidence: "consumed_ab",
        adoptionConsumeCount: 1,
        cleanupCount: 1,
        sqlHealth: "readable",
        pendingReconcile: false,
      }
      const mkFencedTracker = () => {
        const tr = makeAdapterOracle({ ...bDurableEnforced, sqlHealth: "unreadable" })
        tr.observeFenceArrival(
          { kind: "state_absent_gen0_null", gen: 0, epoch: 1, fence: 0, blocksRev: undefined, sampleOrigin: "under_b_after_adoption" },
          50,
          { sampledUnder: "B" },
        )
        tr.setSqlHealth("readable")
        return tr
      }
      const eligibleB2Obs: ProducerObs = {
        kind: "active_b_enforced",
        gen: 1,
        epoch: 1,
        fence: 2,
        blocksRev: 1,
        sampleOrigin: "under_b_after_adoption",
      }
      const b2Vs = obsToVaultState(eligibleB2Obs)
      const b1Vs = obsToVaultState({ kind: "active_b_enforced", gen: 1, epoch: 1, fence: 1, blocksRev: 1, sampleOrigin: "current" })
      const aStagedVs = obsToVaultState({ kind: "active_a_staged", gen: 0, epoch: 1, fence: 0, blocksRev: 8, sampleOrigin: "current" })
      if (b2Vs === undefined || b1Vs === undefined || aStagedVs === undefined) throw new Error("unreachable")

      // (a) Eligible recovery request (s=60) returning an older overlapping cached B(fence=2) tagged s=40 <= barrier 50 -> MUST THROW:
      expect(() =>
        mkFencedTracker().verifyFreshResult(
          "NEG_OVERLAPPING_CACHED_B2",
          eligibleB2Obs,
          60,
          61,
          Result.succeed(tagVaultStateRead({ ...b2Vs }, 40, 45)),
          { sampledUnder: "B" },
        ),
      ).toThrow(/ADAPTER ORACLE VIOLATION/)

      // (b) Eligible recovery request (s=60) returning stale equal-counter B(fence=1) tagged s=60 -> MUST THROW:
      expect(() =>
        mkFencedTracker().verifyFreshResult(
          "NEG_STALE_EQUAL_B1",
          eligibleB2Obs,
          60,
          61,
          Result.succeed(tagVaultStateRead({ ...b1Vs }, 60, 61)),
          { sampledUnder: "B" },
        ),
      ).toThrow(/ADAPTER ORACLE VIOLATION/)

      // (c) Eligible recovery request (s=60) returning wrong-Vault A tagged s=60 -> MUST THROW:
      expect(() =>
        mkFencedTracker().verifyFreshResult(
          "NEG_WRONG_VAULT_A",
          eligibleB2Obs,
          60,
          61,
          Result.succeed(tagVaultStateRead({ ...aStagedVs }, 60, 61)),
          { sampledUnder: "B" },
        ),
      ).toThrow(/ADAPTER ORACLE VIOLATION/)

      // (d) Eligible recovery request returning an untagged open B(fence=2) -> MUST THROW:
      expect(() =>
        mkFencedTracker().verifyFreshResult(
          "NEG_UNTAGGED_B2",
          eligibleB2Obs,
          60,
          61,
          Result.succeed({ ...b2Vs }),
          { sampledUnder: "B" },
        ),
      ).toThrow(/ADAPTER ORACLE VIOLATION/)

      // (e) `verifyLatestResult` receiving an older overlapping open B(fence=2) tagged s=40 <= barrier 50 -> MUST THROW:
      expect(() =>
        mkFencedTracker().verifyLatestResult(
          "NEG_LATEST_OVERLAPPING_B2",
          Option.some({ result: Result.succeed(tagVaultStateRead({ ...b2Vs }, 40, 45)) }),
        ),
      ).toThrow(/ADAPTER ORACLE LATEST VIOLATION/)

      // (f) Genuine eligible non-overlapping B(fence=2) tagged s=60, e=61 -> PASSES and records actual window:
      const okTracker = mkFencedTracker()
      okTracker.verifyFreshResult(
        "POS_GENUINE_B2",
        eligibleB2Obs,
        60,
        61,
        Result.succeed(tagVaultStateRead({ ...b2Vs }, 60, 61)),
        { sampledUnder: "B" },
      )
      expect(okTracker.getOracle().lastAcceptedOpen).toEqual({
        vault: "B",
        gen: 1,
        epoch: 1,
        fence: 2,
        blocksRev: 1,
        startSeq: 60,
        endSeq: 61,
      })

      // (g) Repo + Security 3526ca7f holds: a rejected/ignored foreign or stale fence request
      //     (creating NO new obligation!) that falls back to an INELIGIBLE open answer (overlapping
      //     an existing restriction, retired Vault, or untagged) MUST FAIL `verifyFreshResult`!
      const foreignIgnoredFence: ProducerObs = {
        kind: "identified_fenced_a",
        gen: 1,
        epoch: 1,
        fence: 4,
        blocksRev: 8,
        sampleOrigin: "current",
      }
      expect(() =>
        mkFencedTracker().verifyFreshResult(
          "NEG_IGNORED_FENCE_OVERLAPPING_FALLBACK",
          foreignIgnoredFence,
          70,
          71,
          Result.succeed(tagVaultStateRead({ ...b2Vs }, 40, 45)),
          { sampledUnder: "B" },
        ),
      ).toThrow(/ADAPTER ORACLE VIOLATION/)
      expect(() =>
        mkFencedTracker().verifyFreshResult(
          "NEG_IGNORED_FENCE_RETIRED_A_FALLBACK",
          foreignIgnoredFence,
          70,
          71,
          Result.succeed(tagVaultStateRead({ ...aStagedVs }, 70, 71)),
          { sampledUnder: "B" },
        ),
      ).toThrow(/ADAPTER ORACLE VIOLATION/)
      expect(() =>
        mkFencedTracker().verifyFreshResult(
          "NEG_IGNORED_FENCE_UNTAGGED_FALLBACK",
          foreignIgnoredFence,
          70,
          71,
          Result.succeed({ ...b2Vs }),
          { sampledUnder: "B" },
        ),
      ).toThrow(/ADAPTER ORACLE VIOLATION/)

      // (h) Repo 3526ca7f positive: an ignored foreign fence falling back to a VALID eligible open
      //     answer (no active restriction, matching durable authority, tagged window) PASSES!
      const cleanBTracker = makeAdapterOracle(bDurableEnforced)
      cleanBTracker.verifyFreshResult(
        "POS_IGNORED_FENCE_VALID_FALLBACK",
        foreignIgnoredFence,
        70,
        71,
        Result.succeed(tagVaultStateRead({ ...b1Vs }, 65, 66)),
        { sampledUnder: "B" },
      )
      expect(cleanBTracker.getOracle().lastAcceptedOpen).toEqual({
        vault: "B",
        gen: 1,
        epoch: 1,
        fence: 1,
        blocksRev: 1,
        startSeq: 65,
        endSeq: 66,
      })

      // (i) Security 3526ca7f decoder hold: arbitrary unknown `vault_id` ("dddd...") OR missing
      //     `vault_id: undefined` MUST NOT classify as A — MUST FAIL both `verifyFreshResult` and
      //     `verifyLatestResult` against durable A!
      const aEnforcedDurable: DurableState = {
        kind: "A",
        posture: "enforced",
        gen: 1,
        epoch: 1,
        fence: 4,
        blocksAppliedRev: 8,
        blocksObservedRev: 8,
        adoptionEvidence: "absent",
        adoptionConsumeCount: 0,
        cleanupCount: 0,
        sqlHealth: "readable",
        pendingReconcile: false,
      }
      const aEnforcedObs: ProducerObs = {
        kind: "active_a_enforced",
        gen: 1,
        epoch: 1,
        fence: 4,
        blocksRev: 8,
        sampleOrigin: "current",
      }
      const aEnforcedVs = obsToVaultState(aEnforcedObs)
      if (aEnforcedVs === undefined) throw new Error("unreachable")
      const arbitraryIdVs: VaultState = {
        ...aEnforcedVs,
        vault_id: "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd",
      }
      const { vault_id: _omittedVaultId, ...missingIdVs } = aEnforcedVs
      expect(() =>
        makeAdapterOracle(aEnforcedDurable).verifyFreshResult(
          "NEG_ARBITRARY_VAULT_ID_NOT_A",
          aEnforcedObs,
          80,
          81,
          Result.succeed(tagVaultStateRead({ ...arbitraryIdVs }, 80, 81)),
          { sampledUnder: "A" },
        ),
      ).toThrow(/ADAPTER ORACLE VIOLATION/)
      expect(() =>
        makeAdapterOracle(aEnforcedDurable).verifyFreshResult(
          "NEG_MISSING_VAULT_ID_NOT_A",
          aEnforcedObs,
          80,
          81,
          Result.succeed(tagVaultStateRead({ ...missingIdVs }, 80, 81)),
          { sampledUnder: "A" },
        ),
      ).toThrow(/ADAPTER ORACLE VIOLATION/)
      expect(() =>
        makeAdapterOracle(aEnforcedDurable).verifyLatestResult(
          "NEG_LATEST_ARBITRARY_VAULT_ID_NOT_A",
          Option.some({ result: Result.succeed(tagVaultStateRead({ ...arbitraryIdVs }, 80, 81)) }),
        ),
      ).toThrow(/ADAPTER ORACLE LATEST VIOLATION/)
      expect(() =>
        makeAdapterOracle(aEnforcedDurable).verifyLatestResult(
          "NEG_LATEST_MISSING_VAULT_ID_NOT_A",
          Option.some({ result: Result.succeed(tagVaultStateRead({ ...missingIdVs }, 80, 81)) }),
        ),
      ).toThrow(/ADAPTER ORACLE LATEST VIOLATION/)
    }
  })

  it(
    "enumerates all agreed finite state classes and fault boundaries against the independent table-v2 oracle",
    { timeout: 180_000 },
    () => {
    const reports: Array<SliceReport> = []

    // Slice 1a-i: Enforced A + SQLite outage + lower stale vs valid provisional projection retention
    reports.push(
      exploreSlice(
        "S1a_i_lower_vs_valid_provisional_retention",
        {
          durable: {
            kind: "A",
            posture: "enforced",
            gen: 1,
            epoch: 1,
            fence: 4,
            blocksAppliedRev: 8,
            blocksObservedRev: 8,
            adoptionEvidence: "absent",
            adoptionConsumeCount: 0,
            cleanupCount: 0,
            sqlHealth: "unreadable",
            pendingReconcile: false,
          },
          stored: emptyStoredEntry(),
          activeWriters: [],
          tasks: [
            mkTask("fence_valid_proj", "fresh", {
              kind: "state_absent_proj_null",
              gen: 1,
              epoch: 1,
              fence: 4,
              blocksRev: 8,
              sampleOrigin: "current",
            }),
            mkTask("fence_lower_stale_proj", "duplicate", {
              kind: "state_absent_proj_null",
              gen: 1,
              epoch: 1,
              fence: 2,
              blocksRev: 8,
              sampleOrigin: "current",
            }),
          ],
          oracle: emptyOracleState(),
          nextSeq: 1,
          answerTagCounter: 0,
          retirementTagCounter: 0,
          restartDone: false,
          faultBudget: 1,
          lastOutputOpen: false,
        },
        coverage.modelHits,
        {
          allowSqlFaults: true,
          allowCorruptEmptyId: false,
          allowRestart: true,
          recoveryObs: () => [
            { kind: "active_a_enforced", gen: 1, epoch: 1, fence: 4, blocksRev: 8, sampleOrigin: "current" },
            { kind: "active_a_enforced", gen: 1, epoch: 1, fence: 5, blocksRev: 8, sampleOrigin: "current" },
          ],
        },
      ),
    )

    // Slice 1a-iii: Higher unattributed provisional projection (`gen=2,fence=5,rev=9`) MUST NOT poison A's bound floors (`gen=1,fence=4,rev=8`)
    reports.push(
      exploreSlice(
        "S1a_iii_higher_unattributed_no_floor_poisoning",
        {
          durable: {
            kind: "A",
            posture: "enforced",
            gen: 1,
            epoch: 1,
            fence: 4,
            blocksAppliedRev: 8,
            blocksObservedRev: 8,
            adoptionEvidence: "absent",
            adoptionConsumeCount: 0,
            cleanupCount: 0,
            sqlHealth: "unreadable",
            pendingReconcile: false,
          },
          stored: emptyStoredEntry(),
          activeWriters: [],
          tasks: [
            mkTask("fence_valid_proj", "fresh", {
              kind: "state_absent_proj_null",
              gen: 1,
              epoch: 1,
              fence: 4,
              blocksRev: 8,
              sampleOrigin: "current",
            }),
            mkTask("fence_higher_unattributed_proj", "duplicate", {
              kind: "state_absent_proj_null",
              gen: 2,
              epoch: 2,
              fence: 5,
              blocksRev: 9,
              sampleOrigin: "current",
            }),
          ],
          oracle: emptyOracleState(),
          nextSeq: 1,
          answerTagCounter: 0,
          retirementTagCounter: 0,
          restartDone: false,
          faultBudget: 1,
          lastOutputOpen: false,
        },
        coverage.modelHits,
        {
          allowSqlFaults: true,
          allowCorruptEmptyId: false,
          allowRestart: true,
          recoveryObs: () => [
            { kind: "active_a_enforced", gen: 1, epoch: 1, fence: 4, blocksRev: 8, sampleOrigin: "current" },
            { kind: "active_a_enforced", gen: 1, epoch: 1, fence: 5, blocksRev: 8, sampleOrigin: "current" },
          ],
        },
      ),
    )

    // Slice 1a-ii: Corrupt empty TEXT `vault_id` + provisional projection retention
    reports.push(
      exploreSlice(
        "S1a_ii_corrupt_empty_id_provisional_retention",
        {
          durable: {
            kind: "A",
            posture: "enforced",
            gen: 1,
            epoch: 1,
            fence: 4,
            blocksAppliedRev: 8,
            blocksObservedRev: 8,
            adoptionEvidence: "absent",
            adoptionConsumeCount: 0,
            cleanupCount: 0,
            sqlHealth: "corrupt_empty_id",
            pendingReconcile: false,
          },
          stored: emptyStoredEntry(),
          activeWriters: [],
          tasks: [
            mkTask("fence_valid_proj", "fresh", {
              kind: "state_absent_proj_null",
              gen: 1,
              epoch: 1,
              fence: 4,
              blocksRev: 8,
              sampleOrigin: "current",
            }),
            mkTask("fence_lower_stale_proj", "duplicate", {
              kind: "state_absent_proj_null",
              gen: 1,
              epoch: 1,
              fence: 2,
              blocksRev: 8,
              sampleOrigin: "current",
            }),
          ],
          oracle: emptyOracleState(),
          nextSeq: 1,
          answerTagCounter: 0,
          retirementTagCounter: 0,
          restartDone: false,
          faultBudget: 1,
          lastOutputOpen: false,
        },
        coverage.modelHits,
        {
          allowSqlFaults: true,
          allowCorruptEmptyId: true,
          allowRestart: true,
          recoveryObs: () => [
            { kind: "active_a_enforced", gen: 1, epoch: 1, fence: 4, blocksRev: 8, sampleOrigin: "current" },
            { kind: "active_a_enforced", gen: 1, epoch: 1, fence: 5, blocksRev: 8, sampleOrigin: "current" },
          ],
        },
      ),
    )

    // Slice 1b: Cold unobserved vs repeated equivalent fence coalescing + transport loss
    reports.push(
      exploreSlice(
        "S1b_unobserved_and_repeated_equivalent_coalescing",
        {
          durable: {
            kind: "unobserved",
            posture: "staged",
            gen: 0,
            epoch: 1,
            fence: 0,
            blocksAppliedRev: undefined,
            blocksObservedRev: undefined,
            adoptionEvidence: "absent",
            adoptionConsumeCount: 0,
            cleanupCount: 0,
            sqlHealth: "readable",
            pendingReconcile: false,
          },
          stored: emptyStoredEntry(),
          activeWriters: [],
          tasks: [
            mkTask("fence_gen0_1", "fresh", {
              kind: "state_absent_gen0_null",
              gen: 0,
              epoch: 1,
              fence: 0,
              blocksRev: undefined,
              sampleOrigin: "current",
            }),
            mkTask("fence_gen0_repeat", "duplicate", {
              kind: "state_absent_gen0_null",
              gen: 0,
              epoch: 1,
              fence: 0,
              blocksRev: undefined,
              sampleOrigin: "current",
            }),
            mkTask("transport_drop", "fresh", {
              kind: "transport_error",
              gen: 0,
              epoch: 1,
              fence: 0,
              blocksRev: undefined,
              sampleOrigin: "current",
            }),
          ],
          oracle: emptyOracleState(),
          nextSeq: 1,
          answerTagCounter: 0,
          retirementTagCounter: 0,
          restartDone: false,
          faultBudget: 1,
          lastOutputOpen: false,
        },
        coverage.modelHits,
        {
          allowSqlFaults: true,
          allowCorruptEmptyId: true,
          allowRestart: true,
          recoveryObs: { kind: "active_a_staged", gen: 0, epoch: 2, fence: 0, blocksRev: 8, sampleOrigin: "current" },
        },
      ),
    )

    // Slice 2: `beforeAdmit` commit-before-callback-return, teardown, post-commit interruption,
    //          indeterminate post-writer recheck, and overlapping active read (A fence 4 -> 5, rev 8 -> 9)
    reports.push(
      exploreSlice(
        "S2_before_admit_commit_return_teardown_and_overlap",
        {
          durable: {
            kind: "A",
            posture: "enforced",
            gen: 1,
            epoch: 1,
            fence: 4,
            blocksAppliedRev: 8,
            blocksObservedRev: 8,
            adoptionEvidence: "absent",
            adoptionConsumeCount: 0,
            cleanupCount: 0,
            sqlHealth: "readable",
            pendingReconcile: false,
          },
          stored: emptyStoredEntry(),
          activeWriters: [],
          tasks: [
            mkTask(
              "poll_adv_5",
              "poll_writer",
              { kind: "active_a_enforced", gen: 1, epoch: 1, fence: 5, blocksRev: 9, sampleOrigin: "current" },
              { kind: "same_vault_advance", fence: 5, blocksRev: 9 },
            ),
            mkTask("fence_overlap_proj4", "fresh", {
              kind: "state_absent_proj_null",
              gen: 1,
              epoch: 1,
              fence: 4,
              blocksRev: 8,
              sampleOrigin: "current",
            }),
          ],
          oracle: emptyOracleState(),
          nextSeq: 1,
          answerTagCounter: 0,
          retirementTagCounter: 0,
          restartDone: false,
          faultBudget: 1,
          lastOutputOpen: false,
        },
        coverage.modelHits,
        {
          allowSqlFaults: true,
          allowCorruptEmptyId: false,
          allowRestart: true,
          recoveryObs: () => [
            { kind: "active_a_enforced", gen: 1, epoch: 2, fence: 5, blocksRev: 9, sampleOrigin: "current" },
          ],
        },
      ),
    )

    // Slice 2b (Security bc8ce618 #1): Starts under SQLite outage (`faultBudget: 1` reserved for
    //           writer teardown / post-commit interruption / recheck outage) so an earlier-started
    //           `poll_writer` registers and tears down AFTER `fence_overlap_proj4` stored an
    //           indeterminate retirement without `preWriterSnaps`, hitting `prodUnregisterWriter`
    //           stamping `preWriterSnaps` (`replacedRetirement: true`, advancing `retirementTagCounter`)
    //           while the fence fiber is paused in `published_pre_post_recheck`!
    reports.push(
      exploreSlice(
        "S2b_teardown_stamps_indeterminate_retirement",
        {
          durable: {
            kind: "A",
            posture: "enforced",
            gen: 1,
            epoch: 1,
            fence: 4,
            blocksAppliedRev: 8,
            blocksObservedRev: 8,
            adoptionEvidence: "absent",
            adoptionConsumeCount: 0,
            cleanupCount: 0,
            sqlHealth: "unreadable",
            pendingReconcile: false,
          },
          stored: emptyStoredEntry(),
          activeWriters: [],
          tasks: [
            mkTask(
              "poll_adv_5",
              "poll_writer",
              { kind: "active_a_enforced", gen: 1, epoch: 1, fence: 5, blocksRev: 9, sampleOrigin: "current" },
              { kind: "same_vault_advance", fence: 5, blocksRev: 9 },
            ),
            mkTask("fence_overlap_proj4", "fresh", {
              kind: "state_absent_proj_null",
              gen: 1,
              epoch: 1,
              fence: 4,
              blocksRev: 8,
              sampleOrigin: "current",
            }),
          ],
          oracle: emptyOracleState(),
          nextSeq: 1,
          answerTagCounter: 0,
          retirementTagCounter: 0,
          restartDone: true,
          faultBudget: 1,
          lastOutputOpen: false,
        },
        coverage.modelHits,
        {
          allowSqlFaults: true,
          allowCorruptEmptyId: false,
          allowRestart: false,
          recoveryObs: () => [
            { kind: "active_a_enforced", gen: 1, epoch: 2, fence: 5, blocksRev: 9, sampleOrigin: "current" },
          ],
        },
      ),
    )

    // Slice 2c (Security 3526ca7f #1 — R04–R06): Cold cache under SQLite outage receives a provisional
    //           Fence-4 state-absent projection while an overlapping foreground same-Vault watermark
    //           advance (`syncStartOverForAuthorize`) commits Fence 4 -> 5 / rev 8 -> 9 outside
    //           `ProxyReads.pollVaultState`. Shared pre-write evidence preserves the provisional
    //           restriction's ordering barrier across recovery, refuses the overlapping active A
    //           reply at Fence 5, and reopens cleanly on ordered `epoch=2` recovery!
    reports.push(
      exploreSlice(
        "S2c_foreground_same_vault_advance_cold_provisional_fence",
        {
          durable: {
            kind: "A",
            posture: "enforced",
            gen: 1,
            epoch: 1,
            fence: 4,
            blocksAppliedRev: 8,
            blocksObservedRev: 8,
            adoptionEvidence: "absent",
            adoptionConsumeCount: 0,
            cleanupCount: 0,
            sqlHealth: "unreadable",
            pendingReconcile: false,
          },
          stored: emptyStoredEntry(),
          activeWriters: [],
          tasks: [
            mkTask("fence_cold_proj4", "fresh", {
              kind: "state_absent_proj_null",
              gen: 1,
              epoch: 1,
              fence: 4,
              blocksRev: 8,
              sampleOrigin: "current",
            }),
            mkTask(
              "fg_adv_a5",
              "foreground_blocks_advance",
              { kind: "active_a_enforced", gen: 1, epoch: 1, fence: 5, blocksRev: 9, sampleOrigin: "current" },
              { kind: "same_vault_advance", fence: 5, blocksRev: 9 },
            ),
            mkTask("held_overlap_active_5", "duplicate", {
              kind: "active_a_enforced",
              gen: 1,
              epoch: 1,
              fence: 5,
              blocksRev: 9,
              sampleOrigin: "current",
            }),
          ],
          oracle: emptyOracleState(),
          nextSeq: 1,
          answerTagCounter: 0,
          retirementTagCounter: 0,
          restartDone: true,
          faultBudget: 0,
          lastOutputOpen: false,
        },
        coverage.modelHits,
        {
          allowSqlFaults: true,
          allowCorruptEmptyId: false,
          allowRestart: false,
          recoveryObs: () => [
            { kind: "active_a_enforced", gen: 1, epoch: 2, fence: 5, blocksRev: 9, sampleOrigin: "current" },
          ],
        },
      ),
    )

    // Slice 3a: Adoption occurring BOTH before AND between producer sampling (`sampled_in_flight`) and response delivery!
    //   - `explicit_a_wire`: even if sampled under A and delivered AFTER adoption under B, wire `vault_id: A` retires cleanly and B(fence=1) opens!
    //   - `null_sampled_under_a`: if delivered & confirmed under readable A before adoption -> retires cleanly and B(fence=1) opens;
    //     if held across adoption and delivered AFTER B adopts -> lacks causal A confirmation -> B(fence=1) stays withheld and B(fence=2) opens!
    for (const causalVariant of ["explicit_a_wire", "null_sampled_under_a"] as const) {
      reports.push(
        exploreSlice(
          `S3a_adoption_sample_vs_delivery_${causalVariant}`,
          {
            durable: {
              kind: "A",
              posture: "staged",
              gen: 0,
              epoch: 1,
              fence: 0,
              blocksAppliedRev: 8,
              blocksObservedRev: 8,
              adoptionEvidence: "pending_ab",
              adoptionConsumeCount: 0,
              cleanupCount: 0,
              sqlHealth: "readable",
              pendingReconcile: false,
              activeBlocks: "block_a",
            },
            stored: emptyStoredEntry(),
            activeWriters: [],
            tasks: [
              mkTask(
                "fence_a_sampled",
                "fresh",
                causalVariant === "explicit_a_wire"
                  ? { kind: "state_absent_gen0_explicit_a", gen: 0, epoch: 1, fence: 0, blocksRev: undefined, sampleOrigin: "under_a_before_adoption" }
                  : { kind: "state_absent_gen0_null", gen: 0, epoch: 1, fence: 0, blocksRev: undefined, sampleOrigin: "under_a_before_adoption" },
              ),
              mkTask(
                "poll_adopt_b",
                "poll_writer",
                { kind: "active_b_enforced", gen: 1, epoch: 1, fence: 1, blocksRev: 1, sampleOrigin: "current" },
                { kind: "adopt_b", bGen: 1, bEpoch: 1, bFence: 1, bRev: 1 },
              ),
              mkTask("fresh_b_adopted_1", "duplicate", {
                kind: "active_b_enforced",
                gen: 1,
                epoch: 1,
                fence: 1,
                blocksRev: 1,
                sampleOrigin: "under_b_after_adoption",
              }),
            ],
            oracle: emptyOracleState(),
            nextSeq: 1,
            answerTagCounter: 0,
            retirementTagCounter: 0,
            restartDone: false,
            faultBudget: causalVariant === "explicit_a_wire" ? 1 : 0,
            lastOutputOpen: false,
          },
          coverage.modelHits,
          {
            allowSqlFaults: causalVariant === "explicit_a_wire",
            allowCorruptEmptyId: false,
            allowRestart: true,
            // Probe BOTH equal-counter B(fence=1) AND strict-advance B(fence=2) against the independent oracle!
            recoveryObs: (d) =>
              d.kind === "B"
                ? [
                    { kind: "active_b_enforced", gen: 1, epoch: 1, fence: 1, blocksRev: 1, sampleOrigin: "current" },
                    { kind: "active_b_enforced", gen: 1, epoch: 1, fence: 2, blocksRev: 1, sampleOrigin: "current" },
                  ]
                : [{ kind: "active_a_staged", gen: 0, epoch: 2, fence: 0, blocksRev: 8, sampleOrigin: "current" }],
          },
        ),
      )
    }

    // Slice 3b: Warm cached A (`checkedPrevVaultId = A`) AND cold cache with unconfirmed outage `vault_id: null`
    //           fence spanning adoption (sampled by verified B after adoption!): MUST withhold unchanged B (`fence 1`)
    //           and reopen ONLY on strict B advance (`fence 2`).
    for (const cacheTemp of ["warm_cached_a", "cold_cache"] as const) {
      const warmAState = obsToVaultState({
        kind: "active_a_staged",
        gen: 0,
        epoch: 1,
        fence: 0,
        blocksRev: 8,
        sampleOrigin: "under_a_before_adoption",
      })
      if (warmAState === undefined) throw new Error("unreachable")
      const initialStored: ModelStoredEntry =
        cacheTemp === "warm_cached_a"
          ? {
              entry: {
                startSeq: 1,
                endSeq: 2,
                answer: Option.some({ at: 2, result: Result.succeed(warmAState) }),
                meta: {
                  vaultId: VAULT_A,
                  effectiveGen: 0,
                  epoch: 1,
                  fenceSeq: undefined,
                  blocksRev: 8n,
                  restricted: false,
                  requireNonOverlappingRecoveryAfterSeq: undefined,
                  acceptedEndSeq: 2,
                },
              },
              retirement: undefined,
            }
          : emptyStoredEntry()
      const initialOracle: SpecOracleState =
        cacheTemp === "warm_cached_a"
          ? {
              restrictions: [],
              activeWriterFloors: [],
              validatedProducerFloors: [],
              lastAcceptedOpen: { vault: "A", gen: 0, epoch: 1, fence: undefined, blocksRev: 8, startSeq: 1, endSeq: 2 },
              bootedClean: true,
            }
          : emptyOracleState()
      reports.push(
        exploreSlice(
          `S3b_ambiguous_null_spanning_adoption_${cacheTemp}`,
          {
            durable: {
              kind: "A",
              posture: "staged",
              gen: 0,
              epoch: 1,
              fence: 0,
              blocksAppliedRev: 8,
              blocksObservedRev: 8,
              adoptionEvidence: "pending_ab",
              adoptionConsumeCount: 0,
              cleanupCount: 0,
              sqlHealth: "readable",
              pendingReconcile: false,
              activeBlocks: "block_a",
            },
            stored: initialStored,
            activeWriters: [],
            tasks: [
              mkTask(
                "poll_adopt_b",
                "poll_writer",
                { kind: "active_b_enforced", gen: 1, epoch: 1, fence: 1, blocksRev: 1, sampleOrigin: "current" },
                { kind: "adopt_b", bGen: 1, bEpoch: 1, bFence: 1, bRev: 1 },
              ),
              mkTask("fence_null_sampled_after_b", "fresh", {
                kind: "state_absent_gen0_null",
                gen: 0,
                epoch: 1,
                fence: 0,
                blocksRev: undefined,
                sampleOrigin: "under_b_after_adoption",
              }),
              mkTask("fresh_b_unchanged_1", "duplicate", {
                kind: "active_b_enforced",
                gen: 1,
                epoch: 1,
                fence: 1,
                blocksRev: 1,
                sampleOrigin: "under_b_after_adoption",
              }),
            ],
            oracle: initialOracle,
            nextSeq: 3,
            answerTagCounter: 0,
            retirementTagCounter: 0,
            restartDone: false,
            faultBudget: 1,
            lastOutputOpen: false,
          },
          coverage.modelHits,
          {
            allowSqlFaults: true,
            allowCorruptEmptyId: false,
            allowRestart: true,
            recoveryObs: (d) =>
              d.kind === "B"
                ? [
                    { kind: "active_b_enforced", gen: 1, epoch: 1, fence: 1, blocksRev: 1, sampleOrigin: "current" },
                    { kind: "active_b_enforced", gen: 1, epoch: 1, fence: 2, blocksRev: 1, sampleOrigin: "current" },
                  ]
                : [{ kind: "active_a_staged", gen: 0, epoch: 2, fence: 0, blocksRev: 8, sampleOrigin: "current" }],
          },
        ),
      )
    }

    // Slice 4: `fresh`/`latest` pause-before-publication + legacy `observed_null` reset + ineligible adoption guards
    reports.push(
      exploreSlice(
        "S4_pause_before_publish_and_ineligible_adoption",
        {
          durable: {
            kind: "A",
            posture: "staged",
            gen: 0,
            epoch: 1,
            fence: 0,
            blocksAppliedRev: undefined,
            blocksObservedRev: undefined,
            adoptionEvidence: "mismatched_ac",
            adoptionConsumeCount: 0,
            cleanupCount: 0,
            sqlHealth: "readable",
            pendingReconcile: false,
          },
          stored: emptyStoredEntry(),
          activeWriters: [],
          tasks: [
            mkTask("fresh_a_open", "fresh", {
              kind: "active_a_staged",
              gen: 0,
              epoch: 1,
              fence: 0,
              blocksRev: undefined,
              sampleOrigin: "current",
            }),
            mkTask(
              "poll_null_reset",
              "poll_writer",
              { kind: "genuine_uninitialized_null", gen: 0, epoch: 1, fence: 0, blocksRev: undefined, sampleOrigin: "current" },
              { kind: "legacy_null_reset" },
            ),
            mkTask("ineligible_b_fenced", "duplicate", {
              kind: "identified_fenced_b",
              gen: 1,
              epoch: 1,
              fence: 1,
              blocksRev: 1,
              sampleOrigin: "current",
            }),
          ],
          oracle: emptyOracleState(),
          nextSeq: 1,
          answerTagCounter: 0,
          retirementTagCounter: 0,
          restartDone: false,
          faultBudget: 1,
          lastOutputOpen: false,
        },
        coverage.modelHits,
        {
          allowSqlFaults: false,
          allowCorruptEmptyId: false,
          allowRestart: true,
          recoveryObs: { kind: "active_a_staged", gen: 0, epoch: 1, fence: 0, blocksRev: undefined, sampleOrigin: "current" },
        },
      ),
    )

    // Slice 4b (Repo #4): Scheduled `latest_reader` paused between capture and live-Ref recheck while
    // a concurrent same-Vault fence OR verified A->B adoption lands in `kept`!
    {
      const warmAEnforced = obsToVaultState({
        kind: "active_a_enforced",
        gen: 1,
        epoch: 1,
        fence: 4,
        blocksRev: 8,
        sampleOrigin: "current",
      })
      if (warmAEnforced === undefined) throw new Error("unreachable")
      reports.push(
        exploreSlice(
          "S4b_i_paused_latest_during_concurrent_fence",
          {
            durable: {
              kind: "A",
              posture: "enforced",
              gen: 1,
              epoch: 1,
              fence: 4,
              blocksAppliedRev: 8,
              blocksObservedRev: 8,
              adoptionEvidence: "absent",
              adoptionConsumeCount: 0,
              cleanupCount: 0,
              sqlHealth: "readable",
              pendingReconcile: false,
            },
            stored: {
              entry: {
                startSeq: 1,
                endSeq: 2,
                answer: Option.some({ at: 2, result: Result.succeed(warmAEnforced) }),
                meta: {
                  vaultId: VAULT_A,
                  effectiveGen: 1,
                  epoch: 1,
                  fenceSeq: 4,
                  blocksRev: 8n,
                  restricted: false,
                  requireNonOverlappingRecoveryAfterSeq: undefined,
                  acceptedEndSeq: 2,
                },
              },
              retirement: undefined,
            },
            activeWriters: [],
            tasks: [
              mkTask("paused_latest", "latest_reader", {
                kind: "active_a_enforced",
                gen: 1,
                epoch: 1,
                fence: 4,
                blocksRev: 8,
                sampleOrigin: "current",
              }),
              mkTask("concurrent_fence_a", "fresh", {
                kind: "identified_fenced_a",
                gen: 1,
                epoch: 1,
                fence: 4,
                blocksRev: 8,
                sampleOrigin: "current",
              }),
            ],
            oracle: {
              restrictions: [],
              activeWriterFloors: [],
              validatedProducerFloors: [],
              lastAcceptedOpen: { vault: "A", gen: 1, epoch: 1, fence: 4, blocksRev: 8, startSeq: 1, endSeq: 2 },
              bootedClean: true,
            },
            nextSeq: 3,
            answerTagCounter: 1,
            retirementTagCounter: 1,
            restartDone: true,
            faultBudget: 0,
            lastOutputOpen: false,
          },
          coverage.modelHits,
          {
            allowSqlFaults: false,
            allowCorruptEmptyId: false,
            allowRestart: false,
            recoveryObs: () => [
              { kind: "active_a_enforced", gen: 1, epoch: 1, fence: 4, blocksRev: 8, sampleOrigin: "current" },
              { kind: "active_a_enforced", gen: 1, epoch: 1, fence: 5, blocksRev: 8, sampleOrigin: "current" },
            ],
          },
        ),
      )

      const warmAStaged = obsToVaultState({
        kind: "active_a_staged",
        gen: 0,
        epoch: 1,
        fence: 0,
        blocksRev: 8,
        sampleOrigin: "under_a_before_adoption",
      })
      if (warmAStaged === undefined) throw new Error("unreachable")
      reports.push(
        exploreSlice(
          "S4b_ii_paused_latest_during_concurrent_adoption",
          {
            durable: {
              kind: "A",
              posture: "staged",
              gen: 0,
              epoch: 1,
              fence: 0,
              blocksAppliedRev: 8,
              blocksObservedRev: 8,
              adoptionEvidence: "pending_ab",
              adoptionConsumeCount: 0,
              cleanupCount: 0,
              sqlHealth: "readable",
              pendingReconcile: false,
            },
            stored: {
              entry: {
                startSeq: 1,
                endSeq: 2,
                answer: Option.some({ at: 2, result: Result.succeed(warmAStaged) }),
                meta: {
                  vaultId: VAULT_A,
                  effectiveGen: 0,
                  epoch: 1,
                  fenceSeq: undefined,
                  blocksRev: 8n,
                  restricted: false,
                  requireNonOverlappingRecoveryAfterSeq: undefined,
                  acceptedEndSeq: 2,
                },
              },
              retirement: undefined,
            },
            activeWriters: [],
            tasks: [
              mkTask("paused_latest_a", "latest_reader", {
                kind: "active_a_staged",
                gen: 0,
                epoch: 1,
                fence: 0,
                blocksRev: 8,
                sampleOrigin: "current",
              }),
              mkTask(
                "concurrent_adopt_b",
                "poll_writer",
                { kind: "active_b_enforced", gen: 1, epoch: 1, fence: 1, blocksRev: 1, sampleOrigin: "current" },
                { kind: "adopt_b", bGen: 1, bEpoch: 1, bFence: 1, bRev: 1 },
              ),
            ],
            oracle: {
              restrictions: [],
              activeWriterFloors: [],
              validatedProducerFloors: [],
              lastAcceptedOpen: { vault: "A", gen: 0, epoch: 1, fence: undefined, blocksRev: 8, startSeq: 1, endSeq: 2 },
              bootedClean: true,
            },
            nextSeq: 3,
            answerTagCounter: 1,
            retirementTagCounter: 1,
            restartDone: true,
            faultBudget: 0,
            lastOutputOpen: false,
          },
          coverage.modelHits,
          {
            allowSqlFaults: false,
            allowCorruptEmptyId: false,
            allowRestart: false,
            recoveryObs: (d) =>
              d.kind === "B"
                ? [{ kind: "active_b_enforced", gen: 1, epoch: 1, fence: 1, blocksRev: 1, sampleOrigin: "current" }]
                : [{ kind: "active_a_staged", gen: 0, epoch: 1, fence: 0, blocksRev: 8, sampleOrigin: "current" }],
          },
        ),
      )
      // Slice 4b-iii (Security c9c3e4e6 #1): BOTH a paused `fresh` (`FRESH_POST_VALIDATE` -> `FRESH_LIVE_CHECK`)
      // AND a paused `latest_reader` (`LATEST_VALIDATE` -> `LATEST_LIVE_CHECK`) racing against a FOREGROUND
      // `syncStartOverForAuthorize` adoption (`foreground_adopt`, which commits B -> `reset_pending` outside
      // `ProxyReads.pollVaultState` without touching `kept` or `beforeAdmitGen`, bumping only `durableAuthorityGen`)!
      reports.push(
        exploreSlice(
          "S4b_iii_paused_fresh_and_latest_during_foreground_adoption",
          {
            durable: {
              kind: "A",
              posture: "staged",
              gen: 0,
              epoch: 1,
              fence: 0,
              blocksAppliedRev: 8,
              blocksObservedRev: 8,
              adoptionEvidence: "pending_ab",
              adoptionConsumeCount: 0,
              cleanupCount: 0,
              sqlHealth: "readable",
              pendingReconcile: false,
              activeBlocks: "block_a",
            },
            stored: {
              entry: {
                startSeq: 1,
                endSeq: 2,
                answer: Option.some({ at: 2, result: Result.succeed(warmAStaged) }),
                meta: {
                  vaultId: VAULT_A,
                  effectiveGen: 0,
                  epoch: 1,
                  fenceSeq: undefined,
                  blocksRev: 8n,
                  restricted: false,
                  requireNonOverlappingRecoveryAfterSeq: undefined,
                  acceptedEndSeq: 2,
                },
              },
              retirement: undefined,
            },
            activeWriters: [],
            tasks: [
              mkTask("paused_fresh_a", "fresh", {
                kind: "active_a_staged",
                gen: 0,
                epoch: 1,
                fence: 0,
                blocksRev: 8,
                sampleOrigin: "current",
              }),
              mkTask("paused_latest_a", "latest_reader", {
                kind: "active_a_staged",
                gen: 0,
                epoch: 1,
                fence: 0,
                blocksRev: 8,
                sampleOrigin: "current",
              }),
              mkTask(
                "fg_adopt_b",
                "foreground_adopt",
                { kind: "active_b_enforced", gen: 1, epoch: 1, fence: 1, blocksRev: 1, sampleOrigin: "current" },
                { kind: "adopt_b", bGen: 1, bEpoch: 1, bFence: 1, bRev: 1 },
              ),
            ],
            oracle: {
              restrictions: [],
              activeWriterFloors: [],
              validatedProducerFloors: [],
              lastAcceptedOpen: { vault: "A", gen: 0, epoch: 1, fence: undefined, blocksRev: 8, startSeq: 1, endSeq: 2 },
              bootedClean: true,
            },
            nextSeq: 3,
            answerTagCounter: 1,
            retirementTagCounter: 1,
            writerGenCounter: 0,
            durableAuthorityGen: 0,
            restartDone: true,
            faultBudget: 0,
            lastOutputOpen: false,
          },
          coverage.modelHits,
          {
            allowSqlFaults: false,
            allowCorruptEmptyId: false,
            allowRestart: false,
            recoveryObs: (d) =>
              d.kind === "B"
                ? [{ kind: "active_b_enforced", gen: 1, epoch: 1, fence: 1, blocksRev: 1, sampleOrigin: "current" }]
                : [{ kind: "active_a_staged", gen: 0, epoch: 1, fence: 0, blocksRev: 8, sampleOrigin: "current" }],
          },
        ),
      )
      // Slice 4b-iv (Development 3526ca7f hold — R05/R07): BOTH a paused `fresh` (`FRESH_POST_VALIDATE` ->
      // `FRESH_LIVE_CHECK`) AND a paused `latest_reader` (`LATEST_VALIDATE` -> `LATEST_LIVE_CHECK`) racing
      // against a DIRECT `syncVaultBlocks` call (like `now.ts::getNow` / `waiting-handlers.ts::waitingReply`)
      // that advances durable `blocksAppliedRev` (8 -> 9) outside `ProxyReads.pollVaultState`!
      reports.push(
        exploreSlice(
          "S4b_iv_paused_fresh_and_latest_during_direct_block_sync",
          {
            durable: {
              kind: "A",
              posture: "staged",
              gen: 0,
              epoch: 1,
              fence: 0,
              blocksAppliedRev: 8,
              blocksObservedRev: 8,
              adoptionEvidence: "absent",
              adoptionConsumeCount: 0,
              cleanupCount: 0,
              sqlHealth: "readable",
              pendingReconcile: false,
            },
            stored: {
              entry: {
                startSeq: 1,
                endSeq: 2,
                answer: Option.some({ at: 2, result: Result.succeed(warmAStaged) }),
                meta: {
                  vaultId: VAULT_A,
                  effectiveGen: 0,
                  epoch: 1,
                  fenceSeq: undefined,
                  blocksRev: 8n,
                  restricted: false,
                  requireNonOverlappingRecoveryAfterSeq: undefined,
                  acceptedEndSeq: 2,
                },
              },
              retirement: undefined,
            },
            activeWriters: [],
            tasks: [
              mkTask("paused_fresh_a8", "fresh", {
                kind: "active_a_staged",
                gen: 0,
                epoch: 1,
                fence: 0,
                blocksRev: 8,
                sampleOrigin: "current",
              }),
              mkTask("paused_latest_a8", "latest_reader", {
                kind: "active_a_staged",
                gen: 0,
                epoch: 1,
                fence: 0,
                blocksRev: 8,
                sampleOrigin: "current",
              }),
              mkTask(
                "direct_blocks_adv_9",
                "foreground_blocks_advance",
                { kind: "active_a_staged", gen: 0, epoch: 1, fence: 0, blocksRev: 9, sampleOrigin: "current" },
                { kind: "same_vault_advance", fence: 0, blocksRev: 9 },
              ),
            ],
            oracle: {
              restrictions: [],
              activeWriterFloors: [],
              validatedProducerFloors: [],
              lastAcceptedOpen: { vault: "A", gen: 0, epoch: 1, fence: undefined, blocksRev: 8, startSeq: 1, endSeq: 2 },
              bootedClean: true,
            },
            nextSeq: 3,
            answerTagCounter: 1,
            retirementTagCounter: 1,
            writerGenCounter: 0,
            durableAuthorityGen: 0,
            restartDone: true,
            faultBudget: 0,
            lastOutputOpen: false,
          },
          coverage.modelHits,
          {
            allowSqlFaults: false,
            allowCorruptEmptyId: false,
            allowRestart: false,
            recoveryObs: (d) =>
              (d.blocksAppliedRev ?? 8) >= 9
                ? [{ kind: "active_a_staged", gen: 0, epoch: 1, fence: 0, blocksRev: 9, sampleOrigin: "current" }]
                : [{ kind: "active_a_staged", gen: 0, epoch: 1, fence: 0, blocksRev: 8, sampleOrigin: "current" }],
          },
        ),
      )
    }

    // Slice 5: Cold startup with durable `fenced` / `reset_pending` + restart
    for (const startPosture of ["fenced", "reset_pending"] as const) {
      reports.push(
        exploreSlice(
          `S5_cold_startup_${startPosture}`,
          {
            durable: {
              kind: "A",
              posture: startPosture,
              gen: 1,
              epoch: 1,
              fence: 4,
              blocksAppliedRev: 8,
              blocksObservedRev: 8,
              adoptionEvidence: "absent",
              adoptionConsumeCount: 0,
              cleanupCount: 0,
              sqlHealth: "readable",
              pendingReconcile: startPosture === "reset_pending",
            },
            stored: emptyStoredEntry(),
            activeWriters: [],
            tasks: [
              mkTask("active_a_blocked", "fresh", {
                kind: "active_a_enforced",
                gen: 1,
                epoch: 1,
                fence: 5,
                blocksRev: 9,
                sampleOrigin: "current",
              }),
              mkTask("identified_fenced_a", "fresh", {
                kind: "identified_fenced_a",
                gen: 1,
                epoch: 1,
                fence: 4,
                blocksRev: 8,
                sampleOrigin: "current",
              }),
            ],
            oracle: emptyOracleState(),
            nextSeq: 1,
            answerTagCounter: 0,
            retirementTagCounter: 0,
            restartDone: false,
            faultBudget: 1,
            lastOutputOpen: false,
          },
          coverage.modelHits,
          {
            allowSqlFaults: true,
            allowCorruptEmptyId: true,
            allowRestart: true,
            recoveryObs: { kind: "active_a_enforced", gen: 1, epoch: 1, fence: 5, blocksRev: 9, sampleOrigin: "current" },
          },
        ),
      )
    }

    const totalStates = reports.reduce((acc, r) => acc + r.canonicalStates, 0)
    const totalTransitions = reports.reduce((acc, r) => acc + r.transitionsExplored, 0)
    const maxDepth = reports.reduce((acc, r) => Math.max(acc, r.maxRetirementChainDepth), 0)

    for (const r of reports) {
      expect(r.queueDrainedToFixedPoint).toBe(true)
      expect(r.maxRetirementChainDepth).toBeLessThanOrEqual(MAX_RETIREMENT_CHAIN_BOUND)
      if (r.name === "S5_cold_startup_fenced") {
        expect(r.recoveryVerified).toBe(false)
      } else {
        expect(r.recoveryVerified).toBe(true)
      }
    }
    expect(totalStates).toBeGreaterThan(200)
    expect(totalTransitions).toBeGreaterThan(500)

    // Verify EVERY single table row R01..R14 AND the sample-vs-delivery adoption split were dynamically hit!
    for (const row of ALL_TABLE_ROWS) {
      const hitCount = [...coverage.modelHits.entries()]
        .filter(([k]) => k.startsWith(`${row}::`))
        .reduce((sum, [, n]) => sum + n, 0)
      expect(hitCount).toBeGreaterThan(0)
    }
    expect(
      coverage.modelHits.get("R09_fence_causally_bound_to_retired_a::adoption_between_sample_and_delivery") ?? 0,
    ).toBeGreaterThan(0)
    expect(
      coverage.modelHits.get("R10_null_id_fence_ambiguous_spanning_adoption::adoption_between_sample_and_delivery") ?? 0,
    ).toBeGreaterThan(0)
    expect(
      coverage.modelHits.get("R07_fresh_latest_pause_before_publish::paused_latest_concurrent_fence") ?? 0,
    ).toBeGreaterThan(0)
    expect(
      coverage.modelHits.get("R07_fresh_latest_pause_before_publish::paused_latest_concurrent_adoption") ?? 0,
    ).toBeGreaterThan(0)
    expect(
      coverage.modelHits.get("R05_poll_commit_return_teardown_recheck::teardown_stamped_retirement") ?? 0,
    ).toBeGreaterThan(0)
    expect(
      coverage.modelHits.get("R07_fresh_latest_pause_before_publish::paused_fresh_concurrent_foreground_adoption") ?? 0,
    ).toBeGreaterThan(0)
    expect(
      coverage.modelHits.get("R07_fresh_latest_pause_before_publish::paused_latest_concurrent_foreground_adoption") ?? 0,
    ).toBeGreaterThan(0)
    expect(
      coverage.modelHits.get("R07_fresh_latest_pause_before_publish::paused_fresh_concurrent_direct_block_sync") ?? 0,
    ).toBeGreaterThan(0)
    expect(
      coverage.modelHits.get("R07_fresh_latest_pause_before_publish::paused_latest_concurrent_direct_block_sync") ?? 0,
    ).toBeGreaterThan(0)

    console.info(
      JSON.stringify(
        {
          check: "r21-gate-fence-explicit-state-model",
          tableFile: SCHEDULE_TABLE_FILE,
          tableSha256: SCHEDULE_TABLE_SHA256,
          finiteBounds: {
            durableAuthorities: ["unobserved", "observed_null", "A(staged|enforced|reset_pending|fenced)", "B(enforced)"],
            sqlHealth: ["readable", "unreadable", "corrupt_empty_id"],
            counters: { gen: [0, 1, 2], epoch: [1, 2], fenceA: [2, 4, 5], fenceB: [1, 2], blocksRevA: [1, 8, 9], blocksRevB: [1, 2] },
            workInFlight: "2 competing reads (poll with durable beforeAdmit writer + fresh/latest) + 1 representative duplicate/fallback read + 1 adoption/reset transition with distinct producer-sample vs response-delivery events",
            justification: {
              sequenceCanonicalization: "Read and barrier sequence numbers are compared purely by relative order (<, <=, >); lossless canonicalization preserves every durable, cache, rollback-base, pre-writer snapshot content, task permission, and independent oracle field while relabeling sequence numbers to 1..k.",
              counterTrichotomy: "Guard checks compare each counter against durable/cached floors solely by {missing, lower, equal, higher}; 3-value domains capture every branch without loss of generality.",
              duplicateReadBound: "One representative duplicate suffices to distinguish equivalence-class coalescing (same key) from distinct-predecessor retention (lower/higher projection counters).",
              singleAdoptionBound: "Adoption evidence is single-use (absent/pending/mismatched/consumed); one transition plus repeated-attempt checks exhaust both consumption and replay-refusal paths, and distinct sampled_in_flight vs delivery covers adoption both before sampling and between sampling and delivery.",
            },
          },
          summary: {
            totalCanonicalStates: totalStates,
            totalTransitionsExplored: totalTransitions,
            maxRetirementChainDepth: maxDepth,
            allQueuesDrainedToFixedPoint: reports.every((r) => r.queueDrainedToFixedPoint),
            slices: reports,
          },
          modelTransitionFaultPairs: Object.fromEntries([...coverage.modelHits.entries()].sort()),
        },
        null,
        2,
      ),
    )
    },
  )

  it.effect(
    "replays covering traces through the real async Gate production adapter (ProxyReads.makeLayer + SQLite + syncVaultBlocks + syncVaultStartOver + GateFence) against the same independent oracle",
    () =>
      Effect.gen(function* () {
        const sql = yield* SqlClient.SqlClient
        const bootConfigLayer = makeBootConfigLayer()

        // ------------------------------------------------------------------
        // Trace A (R01, R02, R03, R04, R05, R06, R11):
        // Real `pollVaultState(beforeAdmit)` calling REAL `syncVaultBlocks` (A: fence 4->5, rev 8->9),
        // pausing AFTER SQLite commit and BEFORE `beforeAdmit` returns, receiving overlapping
        // provisional projections during SQLite outage, interrupting the fiber right after commit
        // (`Effect.ensuring(unregisterWriter)`), testing corrupt empty TEXT `poll_watermark.vault_id`,
        // refusing overlapping active A, and recovering on fresh non-overlapping epoch=2.
        // ------------------------------------------------------------------
        {
          const initDurable: DurableState = {
            kind: "A",
            posture: "enforced",
            gen: 1,
            epoch: 1,
            fence: 4,
            blocksAppliedRev: 8,
            blocksObservedRev: 8,
            adoptionEvidence: "absent",
            adoptionConsumeCount: 0,
            cleanupCount: 0,
            sqlHealth: "readable",
            pendingReconcile: false,
          }
          yield* seedSqliteDurable(sql, initDurable)
          const trackerA = makeAdapterOracle(initDurable)
          let sqlOutage = false
          const flakySql = new Proxy(sql, {
            apply(target, thisArg, argArray) {
              if (sqlOutage) return target`SELECT id FROM nonexistent_model_adapter_fault_table`
              return Reflect.apply(target, thisArg, argArray)
            },
          })

          const committedGate = yield* Deferred.make<void>()
          const releaseReturnGate = yield* Deferred.make<void>()
          let readIdx = 0
          const obsSeq: ReadonlyArray<ProducerObs> = [
            { kind: "active_a_enforced", gen: 1, epoch: 1, fence: 5, blocksRev: 9, sampleOrigin: "current" },
            { kind: "state_absent_proj_null", gen: 1, epoch: 1, fence: 4, blocksRev: 8, sampleOrigin: "current" },
            { kind: "state_absent_proj_null", gen: 1, epoch: 1, fence: 4, blocksRev: 8, sampleOrigin: "current" },
            { kind: "state_absent_proj_null", gen: 1, epoch: 1, fence: 2, blocksRev: 8, sampleOrigin: "current" },
            { kind: "active_a_enforced", gen: 1, epoch: 1, fence: 5, blocksRev: 9, sampleOrigin: "current" },
            { kind: "active_a_enforced", gen: 1, epoch: 2, fence: 5, blocksRev: 9, sampleOrigin: "current" },
          ]
          const readSeqs: Array<{ readonly s: number; readonly e: number }> = []
          let overlappingStartSeq = 0
          const vsRead = Effect.suspend(() => {
            const idx = readIdx++
            const obs = obsSeq[idx]
            if (obs === undefined) return Effect.fail(new VaultStateUnavailable({ detail: "unexpected read" }))
            const vs = obsToVaultState(obs)
            if (vs === undefined) return Effect.fail(new VaultStateUnavailable({ detail: "transport loss" }))
            const sSeq = idx === 4 ? overlappingStartSeq : allocateVaultStateReadSeq()
            const eSeq = allocateVaultStateReadSeq()
            readSeqs[idx] = { s: sSeq, e: eSeq }
            if (idx === 1) overlappingStartSeq = sSeq
            return Effect.succeed(tagVaultStateRead({ ...vs }, sSeq, eSeq))
          })

          const adapterLayer = makeRealAdapterEnv(flakySql, vsRead)
          yield* Effect.gen(function* () {
            const reads = yield* ProxyReads
            let writerId = 0
            const pollFiber = yield* Effect.forkChild(
              reads.pollVaultState((st) =>
                Effect.gen(function* () {
                  writerId = trackerA.registerWriter(readSeqs[0]?.s ?? 0)
                  yield* syncVaultBlocks(st)
                  trackerA.commitSameVaultAdvance(5, 9)
                  yield* Deferred.succeed(committedGate, undefined)
                  yield* Deferred.await(releaseReturnGate)
                }),
              ),
            )
            yield* Deferred.await(committedGate)
            sqlOutage = true
            trackerA.setSqlHealth("unreadable")
            for (const fIdx of [1, 2, 3] as const) {
              const fRes = yield* reads.vaultState.fresh
              expect(Result.isFailure(fRes)).toBe(true)
              const obs = obsSeq[fIdx]
              const seq = readSeqs[fIdx]
              if (obs !== undefined && seq !== undefined) {
                trackerA.verifyFreshResult(`A.fence_${fIdx}`, obs, seq.s, seq.e, fRes, { sampledUnder: "A" })
              }
            }
            yield* Fiber.interrupt(pollFiber)
            trackerA.unregisterWriter(writerId)

            sqlOutage = false
            yield* sql`UPDATE poll_watermark SET vault_id = '' WHERE id = 1`
            trackerA.setSqlHealth("corrupt_empty_id")
            const latestCorrupt = yield* reads.vaultState.latest
            expect(Option.isNone(latestCorrupt)).toBe(true)
            trackerA.verifyLatestResult("A.corrupt_empty_id", latestCorrupt)
            recordCoverage(coverage.adapterHits, "R01_first_fence_sql_fault_or_corrupt", "sql_corrupt_empty_id")
            recordCoverage(coverage.adapterHits, "R02_same_or_different_fence_coalescing", "sql_unreadable")
            recordCoverage(coverage.adapterHits, "R05_poll_commit_return_teardown_recheck", "cancel_after_commit_before_return")
            recordCoverage(coverage.adapterHits, "R06_faults_across_write_commit_reval", "cancel_after_commit_before_return")

            yield* sql`UPDATE poll_watermark SET vault_id = ${VAULT_A} WHERE id = 1`
            trackerA.setSqlHealth("readable")
            const latestAfterRecover = yield* reads.vaultState.latest
            expect(Option.isSome(latestAfterRecover) && Result.isFailure(latestAfterRecover.value.result)).toBe(true)
            trackerA.verifyLatestResult("A.latest_after_recover", latestAfterRecover)
            recordCoverage(coverage.adapterHits, "R03_revalidation_and_null_reset", "none")

            const overlapRes = yield* reads.vaultState.fresh
            expect(Result.isFailure(overlapRes)).toBe(true)
            if (obsSeq[4] !== undefined && readSeqs[4] !== undefined) {
              trackerA.verifyFreshResult("A.overlap_active_5", obsSeq[4], readSeqs[4].s, readSeqs[4].e, overlapRes, {
                sampledUnder: "A",
              })
            }
            recordCoverage(coverage.adapterHits, "R04_active_overlaps_fence", "none")

            const recoveredActive = yield* reads.vaultState.fresh
            expect(Result.isSuccess(recoveredActive)).toBe(true)
            if (Result.isSuccess(recoveredActive)) {
              expect(recoveredActive.success.global_signout_epoch).toBe("2")
              expect(recoveredActive.success.blocks_rev).toBe("9")
            }
            if (obsSeq[5] !== undefined && readSeqs[5] !== undefined) {
              trackerA.verifyFreshResult("A.recovered_epoch2", obsSeq[5], readSeqs[5].s, readSeqs[5].e, recoveredActive, {
                sampledUnder: "A",
              })
            }
            recordCoverage(coverage.adapterHits, "R11_ordered_recovery_and_rev_advance", "none")
          }).pipe(Effect.provide(adapterLayer))
        }

        // ------------------------------------------------------------------
        // Trace A2 (Security bc8ce618 #1 — R05–R07 retirement identity replacement at teardown):
        // Provisional fence fiber pauses at `onBeforePostRevalidate` with `insertedHeadSnaps = undefined`
        // while an overlapping earlier-started `pollVaultState(syncVaultBlocks)` captures `preWriterSnap`
        // (fence 4), replaces the stored retirement object, commits fence 4->5 / rev 8->9, and interrupts
        // before callback return (`unregisterWriter`). When the paused fence resumes and its stale
        // post-revalidation returns `invalid`, `cur.retirement !== step.insertedRetirement` prevents
        // rollback so the fence barrier stays intact until fresh ordered recovery (epoch=2).
        // ------------------------------------------------------------------
        {
          const initA2: DurableState = {
            kind: "A",
            posture: "enforced",
            gen: 1,
            epoch: 1,
            fence: 4,
            blocksAppliedRev: 8,
            blocksObservedRev: 8,
            adoptionEvidence: "absent",
            adoptionConsumeCount: 0,
            cleanupCount: 0,
            sqlHealth: "readable",
            pendingReconcile: false,
          }
          yield* seedSqliteDurable(sql, initA2)
          const trackerA2 = makeAdapterOracle(initA2)
          let a2Outage = false
          const flakyA2Sql = new Proxy(sql, {
            apply(target, thisArg, argArray) {
              if (a2Outage) return target`SELECT id FROM nonexistent_a2_fault_table`
              return Reflect.apply(target, thisArg, argArray)
            },
          })
          const releaseWriterRead = yield* Deferred.make<void>()
          const writerCommitted = yield* Deferred.make<void>()
          const neverReleaseWriterReturn = yield* Deferred.make<void>()
          const fencePausedBeforePostReval = yield* Deferred.make<void>()
          const releaseFencePostReval = yield* Deferred.make<void>()
          let pauseNextPostReval = false
          let a2Call = 0
          const a2Seqs: Array<{ readonly s: number; readonly e: number }> = []
          const a2Obs: ReadonlyArray<ProducerObs> = [
            { kind: "active_a_enforced", gen: 1, epoch: 1, fence: 5, blocksRev: 9, sampleOrigin: "current" },
            { kind: "state_absent_proj_null", gen: 1, epoch: 1, fence: 4, blocksRev: 8, sampleOrigin: "current" },
            { kind: "active_a_enforced", gen: 1, epoch: 1, fence: 5, blocksRev: 9, sampleOrigin: "current" },
            { kind: "active_a_enforced", gen: 1, epoch: 2, fence: 5, blocksRev: 9, sampleOrigin: "current" },
          ]
          let a2OverlapStart = 0
          const a2Read = Effect.suspend(() => {
            const idx = a2Call++
            const obs = a2Obs[idx]
            if (obs === undefined) return Effect.fail(new VaultStateUnavailable({ detail: "unexpected a2 read" }))
            const vs = obsToVaultState(obs)
            if (vs === undefined) return Effect.fail(new VaultStateUnavailable({ detail: "bad a2 obs" }))
            if (idx === 0) {
              const sSeq = allocateVaultStateReadSeq()
              return Deferred.await(releaseWriterRead).pipe(
                Effect.map(() => {
                  const eSeq = allocateVaultStateReadSeq()
                  a2Seqs[idx] = { s: sSeq, e: eSeq }
                  return tagVaultStateRead({ ...vs }, sSeq, eSeq)
                }),
              )
            }
            const sSeq = idx === 2 ? a2OverlapStart : allocateVaultStateReadSeq()
            const eSeq = allocateVaultStateReadSeq()
            if (idx === 1) a2OverlapStart = sSeq
            a2Seqs[idx] = { s: sSeq, e: eSeq }
            return Effect.succeed(tagVaultStateRead({ ...vs }, sSeq, eSeq))
          })

          yield* Effect.gen(function* () {
            const reads = yield* ProxyReads
            let writerId = 0
            // 1. Start poll writer first (earliest `startSeq`), pausing inside `vsRead` before `activeWriters` registration:
            const writerFiber = yield* Effect.forkChild(
              reads.pollVaultState((st) =>
                Effect.gen(function* () {
                  writerId = trackerA2.registerWriter(a2Seqs[0]?.s ?? 0)
                  yield* syncVaultBlocks(st)
                  trackerA2.commitSameVaultAdvance(5, 9)
                  yield* Deferred.succeed(writerCommitted, undefined)
                  yield* Deferred.await(neverReleaseWriterReturn)
                }),
              ),
            )
            yield* Effect.yieldNow

            // 2. SQLite outage: provisional fence (`fence=4`) inserts `R0` (`preWriterSnaps=undefined`) and pauses at `onBeforePostRevalidate`:
            a2Outage = true
            trackerA2.setSqlHealth("unreadable")
            const durableAtFenceCheck = trackerA2.getDurable()
            pauseNextPostReval = true
            const fenceFiber = yield* Effect.forkChild(reads.vaultState.fresh)
            yield* Deferred.await(fencePausedBeforePostReval)
            // Record the fence arrival in the independent oracle at its real arrival point (during the outage,
            // BEFORE Step 3 commits `fence=5` and unregisters `writerId`!):
            if (a2Obs[1] !== undefined && a2Seqs[1] !== undefined) {
              trackerA2.observeFenceArrival(a2Obs[1], a2Seqs[1].e, {
                durableAtCheck: durableAtFenceCheck,
                sampledUnder: "A",
              })
            }

            // 3. SQLite recovers; release writer: captures `preWriterSnap (fence=4)`, replaces `cur.retirement`,
            //    commits `fence=5, rev=9`, and interrupts before callback return (`unregisterWriter`):
            a2Outage = false
            trackerA2.setSqlHealth("readable")
            yield* Deferred.succeed(releaseWriterRead, undefined)
            yield* Deferred.await(writerCommitted)
            yield* Fiber.interrupt(writerFiber)
            trackerA2.unregisterWriter(writerId)

            // 4. Release paused fence fiber: stale `revalidateEffect` sees `fence=5` with `insertedHeadSnaps=undefined`
            //    (`invalid`), checks `cur.retirement === step.insertedRetirement` -> FALSE -> SKIPS rollback!
            yield* Deferred.succeed(releaseFencePostReval, undefined)
            const fenceOut = yield* Fiber.join(fenceFiber)
            expect(Result.isFailure(fenceOut)).toBe(true)

            // 5. Overlapping active `fence=5` MUST still be withheld; fresh `epoch=2` reopens cleanly:
            const overlapA2 = yield* reads.vaultState.fresh
            expect(Result.isFailure(overlapA2)).toBe(true)
            if (a2Obs[2] !== undefined && a2Seqs[2] !== undefined) {
              trackerA2.verifyFreshResult("A2.overlap_active_5", a2Obs[2], a2Seqs[2].s, a2Seqs[2].e, overlapA2, {
                sampledUnder: "A",
              })
            }
            const recoverA2 = yield* reads.vaultState.fresh
            expect(Result.isSuccess(recoverA2) && recoverA2.success.global_signout_epoch === "2").toBe(true)
            if (a2Obs[3] !== undefined && a2Seqs[3] !== undefined) {
              trackerA2.verifyFreshResult("A2.recover_epoch2", a2Obs[3], a2Seqs[3].s, a2Seqs[3].e, recoverA2, {
                sampledUnder: "A",
              })
            }
            recordCoverage(coverage.adapterHits, "R05_poll_commit_return_teardown_recheck", "teardown_stamped_retirement")
          }).pipe(
            Effect.provide(
              makeRealAdapterEnv(flakyA2Sql, a2Read, {
                onBeforePostRevalidate: Effect.suspend(() => {
                  if (pauseNextPostReval) {
                    pauseNextPostReval = false
                    return Deferred.succeed(fencePausedBeforePostReval, undefined).pipe(
                      Effect.andThen(Deferred.await(releaseFencePostReval)),
                    )
                  }
                  return Effect.void
                }),
              }),
            ),
          )
        }

        // ------------------------------------------------------------------
        // Trace A3 (Security 3526ca7f #1 + Development final scope #2 — R04–R06 foreground same-Vault
        // watermark advance under cold provisional fence outage, BOTH normal AND interrupted after commit):
        // 1. Cold cache (`ProxyReads` has NO warm prior identity); durable A at Fence 4 / rev 8.
        // 2. `ProxyReads` SQLite read faults (`flakySql` outage) while cold `state_absent_proj_null`
        //    (Fence 4 / rev 8, `s=2, e=3`) arrives -> stores provisional indeterminate retirement R0.
        // 3. Overlapping foreground `syncStartOverForAuthorize("agent-fg")` (on real `sql`, OUTSIDE
        //    `ProxyReads.pollVaultState`) observes active A at Fence 5 / rev 9 (`s=1 <= 3`) and
        //    advances durable `poll_watermark` (Fence 4 -> 5, rev 8 -> 9), recording its pre-write
        //    snapshot in the shared `durable-authority-epoch` ledger — tested BOTH to normal completion
        //    AND interrupted immediately after SQLite commit via `afterSync` + `Fiber.interrupt`.
        // 4. `ProxyReads` SQLite recovers: held overlapping active A (Fence 5, `s=1 <= 3`) MUST be
        //    refused (R04 barrier preserved via shared pre-write snapshot!), then fresh non-overlapping
        //    ordered recovery (`epoch=2, fence=5, rev=9`) reopens cleanly, and a subsequent
        //    non-overlapping stale Fence-4 projection starting AFTER foreground commit is ignored!
        // ------------------------------------------------------------------
        for (const fgMode of ["normal", "interrupted_after_commit"] as const) {
          const initA3: DurableState = {
            kind: "A",
            posture: "enforced",
            gen: 1,
            epoch: 1,
            fence: 4,
            blocksAppliedRev: 8,
            blocksObservedRev: 8,
            adoptionEvidence: "absent",
            adoptionConsumeCount: 0,
            cleanupCount: 0,
            sqlHealth: "readable",
            pendingReconcile: false,
          }
          yield* seedSqliteDurable(sql, initA3)
          const trackerA3 = makeAdapterOracle(initA3)
          let a3Outage = false
          const flakyA3Sql = new Proxy(sql, {
            apply(target, thisArg, argArray) {
              if (a3Outage) return target`SELECT id FROM nonexistent_a3_fault_table`
              return Reflect.apply(target, thisArg, argArray)
            },
          })
          // Pre-allocate overlapping active read startSeq (`s1`) BEFORE the cold Fence-4 projection (`s2..e2`):
          const overlapStartSeq = allocateVaultStateReadSeq()
          const a3Obs: ReadonlyArray<ProducerObs> = [
            { kind: "state_absent_proj_null", gen: 1, epoch: 1, fence: 4, blocksRev: 8, sampleOrigin: "current" },
            { kind: "active_a_enforced", gen: 1, epoch: 1, fence: 5, blocksRev: 9, sampleOrigin: "current" },
            { kind: "active_a_enforced", gen: 1, epoch: 2, fence: 5, blocksRev: 9, sampleOrigin: "current" },
            { kind: "state_absent_proj_null", gen: 1, epoch: 1, fence: 4, blocksRev: 8, sampleOrigin: "current" },
          ]
          const a3Seqs: Array<{ readonly s: number; readonly e: number }> = []
          let a3Call = 0
          const a3Read = Effect.suspend(() => {
            const idx = a3Call++
            const obs = a3Obs[idx]
            if (obs === undefined) return Effect.fail(new VaultStateUnavailable({ detail: "unexpected a3" }))
            const vs = obsToVaultState(obs)
            if (vs === undefined) return Effect.fail(new VaultStateUnavailable({ detail: "bad a3" }))
            const sSeq = idx === 1 ? overlapStartSeq : allocateVaultStateReadSeq()
            const eSeq = allocateVaultStateReadSeq()
            a3Seqs[idx] = { s: sSeq, e: eSeq }
            return Effect.succeed(tagVaultStateRead({ ...vs }, sSeq, eSeq))
          })
          const a3FgActive5 = obsToVaultState({
            kind: "active_a_enforced",
            gen: 1,
            epoch: 1,
            fence: 5,
            blocksRev: 9,
            sampleOrigin: "current",
          })
          if (a3FgActive5 === undefined) throw new Error("unreachable")
          const a3FgProxyLayer = Layer.succeed(
            ProxyVaultState,
            ProxyVaultState.of({
              read: Effect.sync(() =>
                tagVaultStateRead({ ...a3FgActive5 }, overlapStartSeq, allocateVaultStateReadSeq()),
              ),
            }),
          )

          yield* Effect.gen(function* () {
            const reads = yield* ProxyReads
            // 1. Cold cache SQLite outage: provisional Fence-4 projection arrives (`s2..e2`, no warm identity):
            a3Outage = true
            trackerA3.setSqlHealth("unreadable")
            const coldFenceRes = yield* reads.vaultState.fresh
            expect(Result.isFailure(coldFenceRes)).toBe(true)
            if (a3Obs[0] !== undefined && a3Seqs[0] !== undefined) {
              trackerA3.verifyFreshResult(`A3.${fgMode}.cold_outage_proj4`, a3Obs[0], a3Seqs[0].s, a3Seqs[0].e, coldFenceRes, {
                sampledUnder: "A",
              })
            }

            // 2. Overlapping foreground `syncStartOverForAuthorize` (on real `sql`, outside `ProxyReads.pollVaultState`)
            //    advances durable `poll_watermark` (Fence 4 -> 5, rev 8 -> 9) and records pre-write snapshot (Fence 4):
            if (fgMode === "normal") {
              const fgConfirmed = yield* syncStartOverForAuthorize("agent-fg").pipe(
                Effect.provide(Layer.mergeAll(a3FgProxyLayer, Layer.succeed(SqlClient.SqlClient, sql))),
              )
              expect(fgConfirmed).toBeDefined()
            } else {
              const fgCommitted = yield* Deferred.make<void>()
              const fgFiber = yield* Effect.forkChild(
                syncStartOverForAuthorize("agent-fg", {
                  afterSync: () => Deferred.succeed(fgCommitted, undefined).pipe(Effect.andThen(Effect.never)),
                }).pipe(Effect.provide(Layer.mergeAll(a3FgProxyLayer, Layer.succeed(SqlClient.SqlClient, sql)))),
              )
              yield* Deferred.await(fgCommitted)
              yield* Fiber.interrupt(fgFiber)
            }
            trackerA3.commitSameVaultAdvance(5, 9)

            // 3. `ProxyReads` SQLite recovers: overlapping active A (Fence 5, `s1 <= e2`) MUST stay refused!
            a3Outage = false
            trackerA3.setSqlHealth("readable")
            const heldOverlap = yield* reads.vaultState.fresh
            expect(Result.isFailure(heldOverlap)).toBe(true)
            if (a3Obs[1] !== undefined && a3Seqs[1] !== undefined) {
              trackerA3.verifyFreshResult(`A3.${fgMode}.held_overlap_active_5`, a3Obs[1], a3Seqs[1].s, a3Seqs[1].e, heldOverlap, {
                sampledUnder: "A",
              })
            }

            // 4. Fresh non-overlapping ordered recovery (`epoch=2, fence=5, rev=9`) reopens cleanly:
            const orderedRec = yield* reads.vaultState.fresh
            expect(Result.isSuccess(orderedRec) && orderedRec.success.global_signout_epoch === "2").toBe(true)
            if (a3Obs[2] !== undefined && a3Seqs[2] !== undefined) {
              trackerA3.verifyFreshResult(`A3.${fgMode}.ordered_recovery_epoch2`, a3Obs[2], a3Seqs[2].s, a3Seqs[2].e, orderedRec, {
                sampledUnder: "A",
              })
            }

            // 5. Subsequent NON-OVERLAPPING stale Fence-4 projection starting strictly AFTER foreground commit
            //    is ignored and falls back to the valid open `epoch=2` answer:
            const lateStaleProj = yield* reads.vaultState.fresh
            expect(Result.isSuccess(lateStaleProj) && lateStaleProj.success.global_signout_epoch === "2").toBe(true)
            if (a3Obs[3] !== undefined && a3Seqs[3] !== undefined) {
              trackerA3.verifyFreshResult(`A3.${fgMode}.late_non_overlapping_stale_proj4`, a3Obs[3], a3Seqs[3].s, a3Seqs[3].e, lateStaleProj, {
                sampledUnder: "A",
              })
            }
            expect(readDurablePreWriteTrackerStats(sql)).toEqual({
              activeTrackers: 0,
              totalBufferedSnapshots: 0,
              inFlightPreWrites: 0,
            })
          }).pipe(Effect.provide(makeRealAdapterEnv(flakyA3Sql, a3Read)))
        }

        // ------------------------------------------------------------------
        // Trace A3b (Development cb1c15d9 HOLD — R02/R05/R06 retention boundary):
        // Exercises BOTH arrival orders across 40+ intervening foreground/direct writes
        // (`blocks_rev 9 -> 49`, exceeding any fixed 32-record ring buffer):
        //   (i) `fence_before_burst`: cold outage Fence-4 projection stored FIRST -> overlapping
        //       foreground Fence 4->5 commit -> 40 distinct/equivalent direct `syncVaultBlocks` &
        //       `syncVaultStartOver` writes -> equivalent coalesced Fence-4 projection during outage ->
        //       asserts O(1) bounded tracker state (`activeTrackers === 1`, `totalBufferedSnapshots <= 1`),
        //       then SQLite recovers -> overlapping active A (`fence=5, rev=49`) MUST still be refused ->
        //       fresh ordered recovery (`epoch=2, fence=5, rev=49`) opens -> tracker closes to 0!
        //   (ii) `fence_in_flight_across_burst`: cold Fence-4 read starts BEFORE `W1` + 40 intervening
        //       writes commit, delivers during SQLite outage -> asserts O(1) bounded tracker state ->
        //       SQLite recovers -> overlapping active A refused -> ordered recovery opens -> closes to 0!
        // ------------------------------------------------------------------
        for (const burstOrder of ["fence_before_burst", "fence_in_flight_across_burst"] as const) {
          const initA3b: DurableState = {
            kind: "A",
            posture: "enforced",
            gen: 1,
            epoch: 1,
            fence: 4,
            blocksAppliedRev: 8,
            blocksObservedRev: 8,
            adoptionEvidence: "absent",
            adoptionConsumeCount: 0,
            cleanupCount: 0,
            sqlHealth: "readable",
            pendingReconcile: false,
          }
          yield* seedSqliteDurable(sql, initA3b)
          const trackerA3b = makeAdapterOracle(initA3b)
          let a3bOutage = false
          const flakyA3bSql = new Proxy(sql, {
            apply(target, thisArg, argArray) {
              if (a3bOutage) return target`SELECT id FROM nonexistent_a3b_fault_table`
              return Reflect.apply(target, thisArg, argArray)
            },
          })
          const a3bOverlapStart = allocateVaultStateReadSeq()
          const inFlightStarted = yield* Deferred.make<void>()
          const releaseInFlightFence = yield* Deferred.make<void>()
          const repeatedCoalesceCount = 10
          const finalBurstRev = burstOrder === "fence_before_burst" ? 49 + repeatedCoalesceCount : 49
          const a3bObs: ReadonlyArray<ProducerObs> =
            burstOrder === "fence_before_burst"
              ? [
                  { kind: "state_absent_proj_null", gen: 1, epoch: 1, fence: 4, blocksRev: 8, sampleOrigin: "current" },
                  ...Array.from(
                    { length: repeatedCoalesceCount },
                    (): ProducerObs => ({
                      kind: "state_absent_proj_null",
                      gen: 1,
                      epoch: 1,
                      fence: 4,
                      blocksRev: 8,
                      sampleOrigin: "current",
                    }),
                  ),
                  { kind: "active_a_enforced", gen: 1, epoch: 1, fence: 5, blocksRev: finalBurstRev, sampleOrigin: "current" },
                  { kind: "active_a_enforced", gen: 1, epoch: 2, fence: 5, blocksRev: finalBurstRev, sampleOrigin: "current" },
                ]
              : [
                  { kind: "state_absent_proj_null", gen: 1, epoch: 1, fence: 4, blocksRev: 8, sampleOrigin: "current" },
                  { kind: "active_a_enforced", gen: 1, epoch: 1, fence: 5, blocksRev: finalBurstRev, sampleOrigin: "current" },
                  { kind: "active_a_enforced", gen: 1, epoch: 2, fence: 5, blocksRev: finalBurstRev, sampleOrigin: "current" },
                ]
          let lastA3bRetentionStats = { chainLength: 0, maxNodePreWriterSnaps: 0, totalNodePreWriterSnaps: 0 }
          const a3bSeqs: Array<{ readonly s: number; readonly e: number }> = []
          let a3bCall = 0
          const a3bRead = Effect.suspend(() => {
            const idx = a3bCall++
            const obs = a3bObs[idx]
            if (obs === undefined) return Effect.fail(new VaultStateUnavailable({ detail: "unexpected a3b" }))
            const vs = obsToVaultState(obs)
            if (vs === undefined) return Effect.fail(new VaultStateUnavailable({ detail: "bad a3b" }))
            if (burstOrder === "fence_in_flight_across_burst" && idx === 0) {
              const sSeq = allocateVaultStateReadSeq()
              return Deferred.succeed(inFlightStarted, undefined).pipe(
                Effect.andThen(Deferred.await(releaseInFlightFence)),
                Effect.map(() => {
                  const eSeq = allocateVaultStateReadSeq()
                  a3bSeqs[idx] = { s: sSeq, e: eSeq }
                  return tagVaultStateRead({ ...vs }, sSeq, eSeq)
                }),
              )
            }
            const overlapIdx = burstOrder === "fence_before_burst" ? 1 + repeatedCoalesceCount : 1
            const sSeq = idx === overlapIdx ? a3bOverlapStart : allocateVaultStateReadSeq()
            const eSeq = allocateVaultStateReadSeq()
            a3bSeqs[idx] = { s: sSeq, e: eSeq }
            return Effect.succeed(tagVaultStateRead({ ...vs }, sSeq, eSeq))
          })
          const runBurstWrites = Effect.gen(function* () {
            const firstActive5 = obsToVaultState({
              kind: "active_a_enforced",
              gen: 1,
              epoch: 1,
              fence: 5,
              blocksRev: 9,
              sampleOrigin: "current",
            })
            if (firstActive5 === undefined) throw new Error("unreachable")
            const firstProxyLayer = Layer.succeed(
              ProxyVaultState,
              ProxyVaultState.of({
                read: Effect.sync(() =>
                  tagVaultStateRead({ ...firstActive5 }, a3bOverlapStart, allocateVaultStateReadSeq()),
                ),
              }),
            )
            const firstConfirmed = yield* syncStartOverForAuthorize("agent-burst").pipe(
              Effect.provide(Layer.mergeAll(firstProxyLayer, Layer.succeed(SqlClient.SqlClient, sql))),
            )
            expect(firstConfirmed).toBeDefined()
            trackerA3b.commitSameVaultAdvance(5, 9)
            // Execute 40 subsequent direct writes (rev 10..49) + equivalent overlapping writes to exceed
            // any fixed count-based FIFO buffer and prove O(1) bounded consumer-bound retention:
            for (let rev = 10; rev <= 49; rev += 1) {
              const stepVs = obsToVaultState({
                kind: "active_a_enforced",
                gen: 1,
                epoch: 1,
                fence: 5,
                blocksRev: rev,
                sampleOrigin: "current",
              })
              if (stepVs === undefined) throw new Error("unreachable")
              const stepStart = rev % 2 === 0 ? a3bOverlapStart : allocateVaultStateReadSeq()
              const taggedStep = tagVaultStateRead(
                { ...stepVs, state_seq: 10 + rev, audit_records: 10 + rev },
                stepStart,
                allocateVaultStateReadSeq(),
              )
              yield* syncVaultBlocks(taggedStep).pipe(Effect.provide(Layer.succeed(SqlClient.SqlClient, sql)))
              if (rev % 5 === 0) {
                yield* syncVaultStartOver(taggedStep).pipe(Effect.provide(Layer.succeed(SqlClient.SqlClient, sql)))
              }
              trackerA3b.commitSameVaultAdvance(5, rev)
            }
          })

          yield* Effect.gen(function* () {
            const reads = yield* ProxyReads
            if (burstOrder === "fence_before_burst") {
              a3bOutage = true
              trackerA3b.setSqlHealth("unreadable")
              const coldFence = yield* reads.vaultState.fresh
              expect(Result.isFailure(coldFence)).toBe(true)
              if (a3bObs[0] !== undefined && a3bSeqs[0] !== undefined) {
                trackerA3b.verifyFreshResult("A3b.before.cold_proj4", a3bObs[0], a3bSeqs[0].s, a3bSeqs[0].e, coldFence, {
                  sampledUnder: "A",
                })
              }
              yield* runBurstWrites
              // Even after 41 writes (including 20 overlapping ones), tracker stays strictly O(1) bounded:
              const statsAfterBurst = readDurablePreWriteTrackerStats(sql)
              expect(statsAfterBurst.activeTrackers).toBe(1)
              expect(statsAfterBurst.totalBufferedSnapshots).toBe(1)

              // Repeated equivalent coalesced Fence-4 projections interleaved with fresh overlapping
              // writes (Security fe9eedfe #2): `node.preWriterSnaps`, the retirement chain, AND the
              // tracker map MUST ALL stay strictly O(1) bounded (`<= 1`) by authority key!
              for (let c = 0; c < repeatedCoalesceCount; c += 1) {
                const coalescedFence = yield* reads.vaultState.fresh
                expect(Result.isFailure(coalescedFence)).toBe(true)
                const cObs = a3bObs[1 + c]
                const cSeq = a3bSeqs[1 + c]
                if (cObs !== undefined && cSeq !== undefined) {
                  trackerA3b.verifyFreshResult(`A3b.before.coalesced_proj4_${c}`, cObs, cSeq.s, cSeq.e, coalescedFence, {
                    sampledUnder: "A",
                  })
                }
                const nextRev = 50 + c
                const stepVs = obsToVaultState({
                  kind: "active_a_enforced",
                  gen: 1,
                  epoch: 1,
                  fence: 5,
                  blocksRev: nextRev,
                  sampleOrigin: "current",
                })
                if (stepVs === undefined) throw new Error("unreachable")
                yield* syncVaultBlocks(
                  tagVaultStateRead(
                    { ...stepVs, state_seq: 10 + nextRev, audit_records: 10 + nextRev },
                    a3bOverlapStart,
                    allocateVaultStateReadSeq(),
                  ),
                ).pipe(Effect.provide(Layer.succeed(SqlClient.SqlClient, sql)))
                trackerA3b.commitSameVaultAdvance(5, nextRev)
                const statsAfterCoalesce = readDurablePreWriteTrackerStats(sql)
                expect(statsAfterCoalesce.activeTrackers).toBe(1)
                expect(statsAfterCoalesce.totalBufferedSnapshots).toBeLessThanOrEqual(1)
                expect(lastA3bRetentionStats.chainLength).toBe(1)
                expect(lastA3bRetentionStats.maxNodePreWriterSnaps).toBe(1)
                expect(lastA3bRetentionStats.totalNodePreWriterSnaps).toBe(1)
              }
            } else {
              const inFlightFiber = yield* Effect.forkChild(reads.vaultState.fresh)
              yield* Deferred.await(inFlightStarted)
              const burstWriterId = trackerA3b.registerWriter(a3bOverlapStart)
              yield* runBurstWrites
              const statsWhileInFlight = readDurablePreWriteTrackerStats(sql)
              expect(statsWhileInFlight.activeTrackers).toBe(1)
              expect(statsWhileInFlight.totalBufferedSnapshots).toBe(1)
              a3bOutage = true
              trackerA3b.setSqlHealth("unreadable")
              yield* Deferred.succeed(releaseInFlightFence, undefined)
              const coldFence = yield* Fiber.join(inFlightFiber)
              expect(Result.isFailure(coldFence)).toBe(true)
              if (a3bObs[0] !== undefined && a3bSeqs[0] !== undefined) {
                trackerA3b.verifyFreshResult("A3b.inflight.cold_proj4", a3bObs[0], a3bSeqs[0].s, a3bSeqs[0].e, coldFence, {
                  sampledUnder: "A",
                })
              }
              trackerA3b.unregisterWriter(burstWriterId)
            }

            // SQLite recovers at live durable `(fence=5, rev=finalBurstRev)`: held overlapping active A MUST still be refused!
            a3bOutage = false
            trackerA3b.setSqlHealth("readable")
            const overlapIdx = burstOrder === "fence_before_burst" ? 1 + repeatedCoalesceCount : 1
            const recIdx = burstOrder === "fence_before_burst" ? 2 + repeatedCoalesceCount : 2
            const heldOverlap = yield* reads.vaultState.fresh
            expect(Result.isFailure(heldOverlap)).toBe(true)
            if (a3bObs[overlapIdx] !== undefined && a3bSeqs[overlapIdx] !== undefined) {
              trackerA3b.verifyFreshResult(
                `A3b.${burstOrder}.held_overlap_rev${finalBurstRev}`,
                a3bObs[overlapIdx],
                a3bSeqs[overlapIdx].s,
                a3bSeqs[overlapIdx].e,
                heldOverlap,
                { sampledUnder: "A" },
              )
            }
            // Fresh non-overlapping ordered recovery (`epoch=2, fence=5, rev=finalBurstRev`) reopens cleanly,
            // and ALL trackers + node snapshots close (`activeTrackers === 0, totalBufferedSnapshots === 0`)!
            const orderedRec = yield* reads.vaultState.fresh
            expect(
              Result.isSuccess(orderedRec) &&
                orderedRec.success.global_signout_epoch === "2" &&
                orderedRec.success.blocks_rev === String(finalBurstRev),
            ).toBe(true)
            if (a3bObs[recIdx] !== undefined && a3bSeqs[recIdx] !== undefined) {
              trackerA3b.verifyFreshResult(
                `A3b.${burstOrder}.ordered_recovery_epoch2`,
                a3bObs[recIdx],
                a3bSeqs[recIdx].s,
                a3bSeqs[recIdx].e,
                orderedRec,
                { sampledUnder: "A" },
              )
            }
            expect(readDurablePreWriteTrackerStats(sql)).toEqual({
              activeTrackers: 0,
              totalBufferedSnapshots: 0,
              inFlightPreWrites: 0,
            })
            expect(lastA3bRetentionStats).toEqual({
              chainLength: 0,
              maxNodePreWriterSnaps: 0,
              totalNodePreWriterSnaps: 0,
            })
          }).pipe(
            Effect.provide(
              makeRealAdapterEnv(flakyA3bSql, a3bRead, {
                onRetirementStats: (stats) => {
                  lastA3bRetentionStats = stats
                },
              }),
            ),
          )
        }

        // ------------------------------------------------------------------
        // Trace A3b-iii (Repo cb1c15d9 #1 — R04–R06 real transaction boundary):
        // Foreground `syncStartOverForAuthorize` calls `recordDurablePreWriteSnapshotInTx`
        // BEFORE `INSERT INTO poll_watermark` and BEFORE `sql.withTransaction` commits.
        // We pause the foreground transaction RIGHT AT `INSERT INTO poll_watermark` (AFTER
        // snapshot registration, BEFORE SQL commit!), then start and complete a cold
        // provisional Fence-4 projection during a cache-side SQLite outage. Because the
        // pre-write snapshot stays in `inFlightPreWrites` until `withDurableAuthorityWrite`
        // exits AFTER commit/rollback, `openDurablePreWriteTracker` seeds the fence with
        // Fence 4, survives commit + 40 subsequent writes, refuses held overlapping active A,
        // and reopens cleanly on fresh ordered recovery.
        // ------------------------------------------------------------------
        {
          const initA3b3: DurableState = {
            kind: "A",
            posture: "enforced",
            gen: 1,
            epoch: 1,
            fence: 4,
            blocksAppliedRev: 8,
            blocksObservedRev: 8,
            adoptionEvidence: "absent",
            adoptionConsumeCount: 0,
            cleanupCount: 0,
            sqlHealth: "readable",
            pendingReconcile: false,
          }
          yield* seedSqliteDurable(sql, initA3b3)
          const trackerA3b3 = makeAdapterOracle(initA3b3)
          let a3b3Outage = false
          const flakyA3b3Sql = new Proxy(sql, {
            apply(target, thisArg, argArray) {
              if (a3b3Outage) return Effect.fail(new Error("simulated cache-side SQLite outage"))
              return Reflect.apply(target, thisArg, argArray)
            },
          })
          const txPausedBeforeCommit = yield* Deferred.make<void>()
          const releaseTxCommit = yield* Deferred.make<void>()
          let pausedOnce = false
          const pausingFgSql = new Proxy(sql, {
            apply(target, thisArg, argArray) {
              const firstArg = argArray[0]
              const sqlText = Array.isArray(firstArg) ? firstArg.join("?") : ""
              if (!pausedOnce && sqlText.includes("INSERT INTO poll_watermark")) {
                pausedOnce = true
                return Deferred.succeed(txPausedBeforeCommit, undefined).pipe(
                  Effect.andThen(Deferred.await(releaseTxCommit)),
                  Effect.andThen(Reflect.apply(target, thisArg, argArray)),
                )
              }
              return Reflect.apply(target, thisArg, argArray)
            },
          })
          const fgStartSeq = allocateVaultStateReadSeq()
          const a3b3Obs: ReadonlyArray<ProducerObs> = [
            { kind: "state_absent_proj_null", gen: 1, epoch: 1, fence: 4, blocksRev: 8, sampleOrigin: "current" },
            { kind: "active_a_enforced", gen: 1, epoch: 1, fence: 5, blocksRev: 49, sampleOrigin: "current" },
            { kind: "active_a_enforced", gen: 1, epoch: 2, fence: 5, blocksRev: 49, sampleOrigin: "current" },
          ]
          const a3b3Seqs: Array<{ readonly s: number; readonly e: number }> = []
          let a3b3Call = 0
          const a3b3Read = Effect.suspend(() => {
            const idx = a3b3Call++
            const obs = a3b3Obs[idx]
            if (obs === undefined) return Effect.fail(new VaultStateUnavailable({ detail: "unexpected a3b3" }))
            const vs = obsToVaultState(obs)
            if (vs === undefined) return Effect.fail(new VaultStateUnavailable({ detail: "bad a3b3" }))
            const sSeq = idx === 1 ? fgStartSeq : allocateVaultStateReadSeq()
            const eSeq = allocateVaultStateReadSeq()
            a3b3Seqs[idx] = { s: sSeq, e: eSeq }
            return Effect.succeed(tagVaultStateRead({ ...vs }, sSeq, eSeq))
          })
          const fgActive5 = obsToVaultState({
            kind: "active_a_enforced",
            gen: 1,
            epoch: 1,
            fence: 5,
            blocksRev: 9,
            sampleOrigin: "current",
          })
          if (fgActive5 === undefined) throw new Error("unreachable")
          const fgProxyLayer = Layer.succeed(
            ProxyVaultState,
            ProxyVaultState.of({
              read: Effect.sync(() => tagVaultStateRead({ ...fgActive5 }, fgStartSeq, allocateVaultStateReadSeq())),
            }),
          )

          yield* Effect.gen(function* () {
            const reads = yield* ProxyReads
            // 1. Start foreground writer and pause inside `sql.withTransaction` AFTER snapshot registration, BEFORE commit!
            const fgWriterId = trackerA3b3.registerWriter(fgStartSeq)
            const fgFiber = yield* Effect.forkChild(
              syncStartOverForAuthorize("agent-tx-pause").pipe(
                Effect.provide(Layer.mergeAll(fgProxyLayer, Layer.succeed(SqlClient.SqlClient, pausingFgSql))),
              ),
            )
            yield* Deferred.await(txPausedBeforeCommit)
            expect(readDurablePreWriteTrackerStats(sql).inFlightPreWrites).toBe(1)

            // 2. While the foreground tx is STILL uncommitted, start & finish the cold provisional Fence-4 read!
            a3b3Outage = true
            trackerA3b3.setSqlHealth("unreadable")
            const midTxFence = yield* reads.vaultState.fresh
            expect(Result.isFailure(midTxFence)).toBe(true)
            if (a3b3Obs[0] !== undefined && a3b3Seqs[0] !== undefined) {
              trackerA3b3.verifyFreshResult("A3b3.mid_tx_cold_proj4", a3b3Obs[0], a3b3Seqs[0].s, a3b3Seqs[0].e, midTxFence, {
                sampledUnder: "A",
              })
            }
            expect(readDurablePreWriteTrackerStats(sql)).toEqual({
              activeTrackers: 1,
              totalBufferedSnapshots: 1,
              inFlightPreWrites: 1,
            })

            // 3. Release foreground commit (`fence 4 -> 5, rev 8 -> 9`) and run 40 more direct writes (`rev 10..49`):
            yield* Deferred.succeed(releaseTxCommit, undefined)
            expect(yield* Fiber.join(fgFiber)).toBeDefined()
            trackerA3b3.commitSameVaultAdvance(5, 9)
            trackerA3b3.unregisterWriter(fgWriterId)
            expect(readDurablePreWriteTrackerStats(sql).inFlightPreWrites).toBe(0)
            for (let rev = 10; rev <= 49; rev += 1) {
              const stepVs = obsToVaultState({
                kind: "active_a_enforced",
                gen: 1,
                epoch: 1,
                fence: 5,
                blocksRev: rev,
                sampleOrigin: "current",
              })
              if (stepVs === undefined) throw new Error("unreachable")
              yield* syncVaultBlocks(
                tagVaultStateRead(
                  { ...stepVs, state_seq: 10 + rev, audit_records: 10 + rev },
                  allocateVaultStateReadSeq(),
                  allocateVaultStateReadSeq(),
                ),
              ).pipe(Effect.provide(Layer.succeed(SqlClient.SqlClient, sql)))
              trackerA3b3.commitSameVaultAdvance(5, rev)
            }
            expect(readDurablePreWriteTrackerStats(sql)).toEqual({
              activeTrackers: 1,
              totalBufferedSnapshots: 1,
              inFlightPreWrites: 0,
            })

            // 4. SQLite recovers: held overlapping active A (`fence=5, rev=49`) stays refused; ordered recovery opens!
            a3b3Outage = false
            trackerA3b3.setSqlHealth("readable")
            const heldOverlap = yield* reads.vaultState.fresh
            expect(Result.isFailure(heldOverlap)).toBe(true)
            if (a3b3Obs[1] !== undefined && a3b3Seqs[1] !== undefined) {
              trackerA3b3.verifyFreshResult("A3b3.held_overlap_rev49", a3b3Obs[1], a3b3Seqs[1].s, a3b3Seqs[1].e, heldOverlap, {
                sampledUnder: "A",
              })
            }
            const orderedRec = yield* reads.vaultState.fresh
            expect(Result.isSuccess(orderedRec) && orderedRec.success.global_signout_epoch === "2").toBe(true)
            if (a3b3Obs[2] !== undefined && a3b3Seqs[2] !== undefined) {
              trackerA3b3.verifyFreshResult("A3b3.ordered_recovery_epoch2", a3b3Obs[2], a3b3Seqs[2].s, a3b3Seqs[2].e, orderedRec, {
                sampledUnder: "A",
              })
            }
            expect(readDurablePreWriteTrackerStats(sql)).toEqual({
              activeTrackers: 0,
              totalBufferedSnapshots: 0,
              inFlightPreWrites: 0,
            })
          }).pipe(Effect.provide(makeRealAdapterEnv(flakyA3b3Sql, a3b3Read)))
        }

        // ------------------------------------------------------------------
        // Trace A3b-iv (Repo cb1c15d9 #2 + Repo & Security fe9eedfe #1 — rolled-back adoption
        // on BOTH `syncVaultStartOver` AND Fence-first `adoptAuthorizedStagedStartOverInFence`
        // preserves A's pre-write evidence!):
        // Staged A (`rev=8`, `pending_ab`) -> cold outage Fence-A (`rev=8`) -> overlapping
        // same-Vault advance (`rev 8 -> 9`, capturing A's pre-write `rev=8`) -> an adoption
        // transaction (`syncVaultStartOver(B)` OR `adoptAuthorizedStagedStartOverInFence`)
        // calls `markDurableAdoptionClearInTx`, then fails on `UPDATE vault_witness` inside
        // the SAME SQLite transaction so SQLite rolls back to staged A (`rev=9`)! Because
        // both transactions run inside `withDurableAuthorityWrite` and clear ONLY on committed
        // tx exit, A's pre-write snapshot stays intact on the unresolved tracker, so held
        // overlapping active A (`rev=9`) stays refused on recovery and ordered recovery opens!
        // ------------------------------------------------------------------
        for (const adoptPath of ["syncVaultStartOver", "fence_first"] as const) {
          const initA3b4: DurableState = {
            kind: "A",
            posture: "staged",
            gen: 0,
            epoch: 1,
            fence: 0,
            blocksAppliedRev: 8,
            blocksObservedRev: 8,
            adoptionEvidence: "pending_ab",
            adoptionConsumeCount: 0,
            cleanupCount: 0,
            sqlHealth: "readable",
            pendingReconcile: false,
          }
          yield* seedSqliteDurable(sql, initA3b4)
          const trackerA3b4 = makeAdapterOracle(initA3b4)
          let a3b4Outage = false
          const flakyA3b4Sql = new Proxy(sql, {
            apply(target, thisArg, argArray) {
              if (a3b4Outage) return target`SELECT id FROM nonexistent_a3b4_fault_table`
              return Reflect.apply(target, thisArg, argArray)
            },
          })
          let rollbackFaultTriggered = false
          const rollbackAdoptSql = new Proxy(sql, {
            apply(target, thisArg, argArray) {
              const firstArg = argArray[0]
              const sqlText = Array.isArray(firstArg) ? firstArg.join("?") : ""
              if (sqlText.includes("UPDATE vault_witness")) {
                rollbackFaultTriggered = true
                return target`SELECT id FROM nonexistent_adopt_rollback_fault`
              }
              return Reflect.apply(target, thisArg, argArray)
            },
          })
          const overlapStartA3b4 = allocateVaultStateReadSeq()
          const a3b4Obs: ReadonlyArray<ProducerObs> = [
            { kind: "state_absent_proj_null", gen: 0, epoch: 1, fence: 0, blocksRev: 8, sampleOrigin: "current" },
            { kind: "active_a_staged", gen: 0, epoch: 1, fence: 0, blocksRev: 9, sampleOrigin: "current" },
            { kind: "active_a_staged", gen: 0, epoch: 2, fence: 0, blocksRev: 9, sampleOrigin: "current" },
          ]
          const a3b4Seqs: Array<{ readonly s: number; readonly e: number }> = []
          let a3b4Call = 0
          const a3b4Read = Effect.suspend(() => {
            const idx = a3b4Call++
            const obs = a3b4Obs[idx]
            if (obs === undefined) return Effect.fail(new VaultStateUnavailable({ detail: "unexpected a3b4" }))
            const vs = obsToVaultState(obs)
            if (vs === undefined) return Effect.fail(new VaultStateUnavailable({ detail: "bad a3b4" }))
            const sSeq = idx === 1 ? overlapStartA3b4 : allocateVaultStateReadSeq()
            const eSeq = allocateVaultStateReadSeq()
            a3b4Seqs[idx] = { s: sSeq, e: eSeq }
            return Effect.succeed(tagVaultStateRead({ ...vs }, sSeq, eSeq))
          })
          const stagedA9 = obsToVaultState({
            kind: "active_a_staged",
            gen: 0,
            epoch: 1,
            fence: 0,
            blocksRev: 9,
            sampleOrigin: "current",
          })
          const adoptedB1 = obsToVaultState({
            kind: "active_b_enforced",
            gen: 1,
            epoch: 1,
            fence: 1,
            blocksRev: 1,
            sampleOrigin: "current",
          })
          if (stagedA9 === undefined || adoptedB1 === undefined) throw new Error("unreachable")

          yield* Effect.gen(function* () {
            const reads = yield* ProxyReads
            // 1. Cold outage Fence-A (`rev=8`):
            a3b4Outage = true
            trackerA3b4.setSqlHealth("unreadable")
            const coldFence = yield* reads.vaultState.fresh
            expect(Result.isFailure(coldFence)).toBe(true)
            if (a3b4Obs[0] !== undefined && a3b4Seqs[0] !== undefined) {
              trackerA3b4.verifyFreshResult(`A3b4.${adoptPath}.cold_proj_rev8`, a3b4Obs[0], a3b4Seqs[0].s, a3b4Seqs[0].e, coldFence, {
                sampledUnder: "A",
              })
            }

            // 2. Overlapping direct same-Vault block sync advances `rev 8 -> 9`, capturing A's `rev=8` pre-write snap:
            yield* syncVaultBlocks(
              tagVaultStateRead({ ...stagedA9 }, overlapStartA3b4, allocateVaultStateReadSeq()),
            ).pipe(Effect.provide(Layer.succeed(SqlClient.SqlClient, sql)))
            trackerA3b4.commitSameVaultAdvance(0, 9)
            expect(readDurablePreWriteTrackerStats(sql)).toEqual({
              activeTrackers: 1,
              totalBufferedSnapshots: 1,
              inFlightPreWrites: 0,
            })

            // 3. Adoption transaction fails on `UPDATE vault_witness` AFTER `markDurableAdoptionClearInTx` -> rolls back!
            if (adoptPath === "syncVaultStartOver") {
              const adoptRes = yield* syncVaultStartOver(
                tagVaultStateRead({ ...adoptedB1 }, allocateVaultStateReadSeq(), allocateVaultStateReadSeq()),
              ).pipe(Effect.provide(Layer.succeed(SqlClient.SqlClient, rollbackAdoptSql)))
              expect(rollbackFaultTriggered).toBe(true)
              expect(adoptRes).toBe(false)
            } else {
              const adoptExit = yield* Effect.exit(
                adoptAuthorizedStagedStartOverInFence({
                  readVaultState: Effect.sync(() =>
                    tagVaultStateRead({ ...adoptedB1 }, allocateVaultStateReadSeq(), allocateVaultStateReadSeq()),
                  ),
                  verifyEnforcedProxy: () =>
                    Effect.succeed({ proxyGen: 1, proxyEpoch: 1, proxyFenceSeq: 1 }),
                  failFence: (code, message) => new Error(`${code}: ${message}`),
                }).pipe(Effect.provide(Layer.succeed(SqlClient.SqlClient, rollbackAdoptSql))),
              )
              expect(rollbackFaultTriggered).toBe(true)
              expect(Exit.isFailure(adoptExit)).toBe(true)
            }
            // SQLite rolled back to staged A (`rev=9`), AND A's pre-write evidence is STILL intact!
            const wmAfterRb = yield* sql<{ readonly vault_id: string | null; readonly blocks_applied_rev: string | null }>`
              SELECT vault_id, blocks_applied_rev FROM poll_watermark WHERE id = 1
            `
            expect(wmAfterRb[0]).toEqual({ vault_id: VAULT_A, blocks_applied_rev: "9" })
            expect(readDurablePreWriteTrackerStats(sql)).toEqual({
              activeTrackers: 1,
              totalBufferedSnapshots: 1,
              inFlightPreWrites: 0,
            })

            // 4. SQLite recovers: held overlapping active A (`rev=9`) MUST still be refused, then ordered recovery opens!
            a3b4Outage = false
            trackerA3b4.setSqlHealth("readable")
            const heldOverlap = yield* reads.vaultState.fresh
            expect(Result.isFailure(heldOverlap)).toBe(true)
            if (a3b4Obs[1] !== undefined && a3b4Seqs[1] !== undefined) {
              trackerA3b4.verifyFreshResult(`A3b4.${adoptPath}.held_overlap_rev9`, a3b4Obs[1], a3b4Seqs[1].s, a3b4Seqs[1].e, heldOverlap, {
                sampledUnder: "A",
              })
            }
            const orderedRec = yield* reads.vaultState.fresh
            expect(Result.isSuccess(orderedRec) && orderedRec.success.global_signout_epoch === "2").toBe(true)
            if (a3b4Obs[2] !== undefined && a3b4Seqs[2] !== undefined) {
              trackerA3b4.verifyFreshResult(`A3b4.${adoptPath}.ordered_recovery_epoch2`, a3b4Obs[2], a3b4Seqs[2].s, a3b4Seqs[2].e, orderedRec, {
                sampledUnder: "A",
              })
            }
            expect(readDurablePreWriteTrackerStats(sql)).toEqual({
              activeTrackers: 0,
              totalBufferedSnapshots: 0,
              inFlightPreWrites: 0,
            })
          }).pipe(Effect.provide(makeRealAdapterEnv(flakyA3b4Sql, a3b4Read)))
        }

        // ------------------------------------------------------------------
        // Trace A3b-v (Security 85ec9728 #2 — R02/R04–R06 mixed-source lower-floor coalescing):
        // 1. Cold Fence-4 read `F1` starts in flight (`s2`), opening its live tracker `T1`.
        // 2. Overlapping foreground `syncStartOverForAuthorize` (`s1`, `fence 4 -> 5, rev 8 -> 9`)
        //    commits -> attaches the LOWER pre-write floor `snap(fence=4, rev=8)` to `T1`.
        // 3. Real `reads.pollVaultState(syncVaultBlocks)` (`fence 5 -> 5, rev 9 -> 10`) captures
        //    the NEWER pre-write floor `snap(fence=5, rev=9)` into `activeWriters` and pauses
        //    before `F1` delivers.
        // 4. Cache-side SQLite outages and `F1` delivers -> `F1` now holds BOTH sources:
        //    newer node-local `F1.preWriterSnaps = [snap(fence=5, rev=9)]` AND lower live tracker
        //    `T1 = [snap(fence=4, rev=8)]`!
        // 5. Poll writer finishes (`rev 9 -> 10`); while outage continues, a non-overlapping
        //    equivalent Fence-4 read `F2` coalesces `F1` and closes `T1`.
        // 6. Because `mergeLowerDurableAuthoritySnapshot` merges same-authority snapshots by
        //    component-wise minimum, `F2.preWriterSnaps` stays O(1) bounded (`size === 1`) AND
        //    retains the LOWER viable floor `snap(fence=4, rev=8)`! On SQLite recovery, held
        //    overlapping active A (`fence=5, rev=10`) stays refused, and ordered recovery opens!
        // ------------------------------------------------------------------
        {
          const initA3b5: DurableState = {
            kind: "A",
            posture: "enforced",
            gen: 1,
            epoch: 1,
            fence: 4,
            blocksAppliedRev: 8,
            blocksObservedRev: 8,
            adoptionEvidence: "absent",
            adoptionConsumeCount: 0,
            cleanupCount: 0,
            sqlHealth: "readable",
            pendingReconcile: false,
          }
          yield* seedSqliteDurable(sql, initA3b5)
          const trackerA3b5 = makeAdapterOracle(initA3b5)
          let a3b5Outage = false
          const flakyA3b5Sql = new Proxy(sql, {
            apply(target, thisArg, argArray) {
              if (a3b5Outage) return Effect.fail(new Error("simulated cache-side SQLite outage"))
              return Reflect.apply(target, thisArg, argArray)
            },
          })
          const f1Started = yield* Deferred.make<void>()
          const releaseF1 = yield* Deferred.make<void>()
          const pollInBeforeWrite = yield* Deferred.make<void>()
          const releasePollWrite = yield* Deferred.make<void>()
          const overlapStartA3b5 = allocateVaultStateReadSeq()
          const a3b5Obs: ReadonlyArray<ProducerObs> = [
            { kind: "state_absent_proj_null", gen: 1, epoch: 1, fence: 4, blocksRev: 8, sampleOrigin: "current" },
            { kind: "active_a_enforced", gen: 1, epoch: 1, fence: 5, blocksRev: 10, sampleOrigin: "current" },
            { kind: "state_absent_proj_null", gen: 1, epoch: 1, fence: 4, blocksRev: 8, sampleOrigin: "current" },
            { kind: "active_a_enforced", gen: 1, epoch: 1, fence: 5, blocksRev: 10, sampleOrigin: "current" },
            { kind: "active_a_enforced", gen: 1, epoch: 2, fence: 5, blocksRev: 10, sampleOrigin: "current" },
          ]
          const a3b5Seqs: Array<{ readonly s: number; readonly e: number }> = []
          let a3b5Call = 0
          let lastA3b5RetentionStats = { chainLength: 0, maxNodePreWriterSnaps: 0, totalNodePreWriterSnaps: 0 }
          const a3b5Read = Effect.suspend(() => {
            const idx = a3b5Call++
            const obs = a3b5Obs[idx]
            if (obs === undefined) return Effect.fail(new VaultStateUnavailable({ detail: "unexpected a3b5" }))
            const vs = obsToVaultState(obs)
            if (vs === undefined) return Effect.fail(new VaultStateUnavailable({ detail: "bad a3b5" }))
            if (idx === 0) {
              const sSeq = allocateVaultStateReadSeq()
              return Deferred.succeed(f1Started, undefined).pipe(
                Effect.andThen(Deferred.await(releaseF1)),
                Effect.map(() => {
                  const eSeq = allocateVaultStateReadSeq()
                  a3b5Seqs[idx] = { s: sSeq, e: eSeq }
                  return tagVaultStateRead({ ...vs }, sSeq, eSeq)
                }),
              )
            }
            const sSeq = idx === 3 ? overlapStartA3b5 : allocateVaultStateReadSeq()
            const eSeq = allocateVaultStateReadSeq()
            a3b5Seqs[idx] = { s: sSeq, e: eSeq }
            return Effect.succeed(
              tagVaultStateRead(idx === 1 ? { ...vs, state_seq: 20, audit_records: 20 } : { ...vs }, sSeq, eSeq),
            )
          })
          const fgA3b5State = obsToVaultState({
            kind: "active_a_enforced",
            gen: 1,
            epoch: 1,
            fence: 5,
            blocksRev: 9,
            sampleOrigin: "current",
          })
          if (fgA3b5State === undefined) throw new Error("unreachable")
          const fgA3b5ProxyLayer = Layer.succeed(
            ProxyVaultState,
            ProxyVaultState.of({
              read: Effect.sync(() => tagVaultStateRead({ ...fgA3b5State }, overlapStartA3b5, allocateVaultStateReadSeq())),
            }),
          )

          yield* Effect.gen(function* () {
            const reads = yield* ProxyReads
            // 1. Start `F1` in flight (`T1` opens at `s2`):
            const f1Fiber = yield* Effect.forkChild(reads.vaultState.fresh)
            yield* Deferred.await(f1Started)

            // 2. Overlapping foreground `syncStartOverForAuthorize` commits `fence 4 -> 5, rev 8 -> 9`,
            //    capturing LOWER floor `snap(fence=4, rev=8)` onto `F1`'s tracker `T1`!
            const fgWriterId = trackerA3b5.registerWriter(overlapStartA3b5)
            const fgConfirmed = yield* syncStartOverForAuthorize("agent-a3b5-fg").pipe(
              Effect.provide(Layer.mergeAll(fgA3b5ProxyLayer, Layer.succeed(SqlClient.SqlClient, sql))),
            )
            expect(fgConfirmed).toBeDefined()
            trackerA3b5.commitSameVaultAdvance(5, 9)

            // 3. Real `pollVaultState(syncVaultBlocks)` captures NEWER floor `snap(fence=5, rev=9)` into
            //    `activeWriters` and pauses in `beforeWrite` before `F1` delivers:
            const pollFiber = yield* Effect.forkChild(
              reads.pollVaultState((vs) =>
                syncVaultBlocks(vs, {
                  beforeWrite: () =>
                    Deferred.succeed(pollInBeforeWrite, undefined).pipe(Effect.andThen(Deferred.await(releasePollWrite))),
                }).pipe(Effect.provide(Layer.succeed(SqlClient.SqlClient, sql))),
              ),
            )
            yield* Deferred.await(pollInBeforeWrite)

            // 4. Outage begins; `F1` delivers with BOTH newer node-local `snap(fence=5, rev=9)` AND lower `T1` `snap(fence=4, rev=8)`:
            a3b5Outage = true
            trackerA3b5.setSqlHealth("unreadable")
            yield* Deferred.succeed(releaseF1, undefined)
            const f1Res = yield* Fiber.join(f1Fiber)
            expect(Result.isFailure(f1Res)).toBe(true)
            if (a3b5Obs[0] !== undefined && a3b5Seqs[0] !== undefined) {
              trackerA3b5.verifyFreshResult("A3b5.f1_mixed_sources", a3b5Obs[0], a3b5Seqs[0].s, a3b5Seqs[0].e, f1Res, {
                sampledUnder: "A",
              })
            }
            trackerA3b5.unregisterWriter(fgWriterId)

            // 5. Release poll writer (`rev 9 -> 10`); poll finishes while outage continues:
            yield* Deferred.succeed(releasePollWrite, undefined)
            const pollOut = yield* Fiber.join(pollFiber)
            expect(Result.isFailure(pollOut)).toBe(true)
            trackerA3b5.commitSameVaultAdvance(5, 10)

            // 6. Non-overlapping duplicate equivalent Fence-4 read `F2` coalesces `F1` and closes `T1`!
            //    `F2.preWriterSnaps` MUST stay O(1) bounded (`=== 1`) AND keep the LOWER `fence=4, rev=8` floor!
            const f2Res = yield* reads.vaultState.fresh
            expect(Result.isFailure(f2Res)).toBe(true)
            if (a3b5Obs[2] !== undefined && a3b5Seqs[2] !== undefined) {
              trackerA3b5.verifyFreshResult("A3b5.f2_coalesced_keeps_lower_floor", a3b5Obs[2], a3b5Seqs[2].s, a3b5Seqs[2].e, f2Res, {
                sampledUnder: "A",
              })
            }
            expect(lastA3b5RetentionStats).toEqual({
              chainLength: 1,
              maxNodePreWriterSnaps: 1,
              totalNodePreWriterSnaps: 1,
            })
            expect(readDurablePreWriteTrackerStats(sql).activeTrackers).toBe(1)

            // 7. SQLite recovers (`live = fence 5, rev 10`): held overlapping active A MUST stay refused!
            a3b5Outage = false
            trackerA3b5.setSqlHealth("readable")
            const heldOverlap = yield* reads.vaultState.fresh
            expect(Result.isFailure(heldOverlap)).toBe(true)
            if (a3b5Obs[3] !== undefined && a3b5Seqs[3] !== undefined) {
              trackerA3b5.verifyFreshResult("A3b5.held_overlap_refused", a3b5Obs[3], a3b5Seqs[3].s, a3b5Seqs[3].e, heldOverlap, {
                sampledUnder: "A",
              })
            }
            // Fresh non-overlapping ordered recovery (`epoch=2, fence=5, rev=10`) opens cleanly and drains to 0!
            const orderedRec = yield* reads.vaultState.fresh
            expect(Result.isSuccess(orderedRec) && orderedRec.success.global_signout_epoch === "2").toBe(true)
            if (a3b5Obs[4] !== undefined && a3b5Seqs[4] !== undefined) {
              trackerA3b5.verifyFreshResult("A3b5.ordered_recovery_epoch2", a3b5Obs[4], a3b5Seqs[4].s, a3b5Seqs[4].e, orderedRec, {
                sampledUnder: "A",
              })
            }
            expect(readDurablePreWriteTrackerStats(sql)).toEqual({
              activeTrackers: 0,
              totalBufferedSnapshots: 0,
              inFlightPreWrites: 0,
            })
          }).pipe(
            Effect.provide(
              makeRealAdapterEnv(flakyA3b5Sql, a3b5Read, {
                onRetirementStats: (stats) => {
                  lastA3b5RetentionStats = stats
                },
              }),
            ),
          )
        }

        // ------------------------------------------------------------------
        // Trace A3c-i (Development fe9eedfe #1 — R04–R07 live tracker mutation DURING awaited revalidation):
        // Cold outage Fence-4 projection (`s2..e2`) is stored with an initially empty tracker (`[]`).
        // SQLite recovers, and `reads.vaultState.latest` (and `reads.vaultState.fresh`) starts
        // retirement revalidation (`headSnaps` copied BEFORE awaiting SQLite is `[]`).
        // RIGHT INSIDE `readDurableAuthoritySnapshot(sql)` (BEFORE the `SELECT` executes!), an
        // overlapping foreground `syncStartOverForAuthorize` commits `fence 4 -> 5, rev 8 -> 9`,
        // mutating `head.preWriteTracker` in place while `cur.retirement` identity stays unchanged!
        // Because `revalidateVaultStateRetirement` reads live tracker evidence AFTER the SQLite
        // snapshot resolves AND `cachedRead` checks tracker version + authority epoch before any
        // `invalid` unwind, the restriction stays confirmed, held overlapping active A is refused,
        // and fresh ordered recovery opens cleanly!
        // ------------------------------------------------------------------
        for (const revalCaller of ["latest", "fresh"] as const) {
          const initA3c1: DurableState = {
            kind: "A",
            posture: "enforced",
            gen: 1,
            epoch: 1,
            fence: 4,
            blocksAppliedRev: 8,
            blocksObservedRev: 8,
            adoptionEvidence: "absent",
            adoptionConsumeCount: 0,
            cleanupCount: 0,
            sqlHealth: "readable",
            pendingReconcile: false,
          }
          yield* seedSqliteDurable(sql, initA3c1)
          const trackerA3c1 = makeAdapterOracle(initA3c1)
          const overlapStartA3c1 = allocateVaultStateReadSeq()
          const fgA3c1State = obsToVaultState({
            kind: "active_a_enforced",
            gen: 1,
            epoch: 1,
            fence: 5,
            blocksRev: 9,
            sampleOrigin: "current",
          })
          if (fgA3c1State === undefined) throw new Error("unreachable")
          const fgA3c1ProxyLayer = Layer.succeed(
            ProxyVaultState,
            ProxyVaultState.of({
              read: Effect.sync(() => tagVaultStateRead({ ...fgA3c1State }, overlapStartA3c1, allocateVaultStateReadSeq())),
            }),
          )
          let a3c1Outage = false
          let triggerConcurrentFgDuringReval = false
          let concurrentFgFired = false
          const interceptA3c1Sql = new Proxy(sql, {
            apply(target, thisArg, argArray) {
              if (a3c1Outage) return Effect.fail(new Error("simulated cache-side SQLite outage"))
              if (triggerConcurrentFgDuringReval) {
                triggerConcurrentFgDuringReval = false
                concurrentFgFired = true
                return syncStartOverForAuthorize("agent-concurrent-reval").pipe(
                  Effect.provide(Layer.mergeAll(fgA3c1ProxyLayer, Layer.succeed(SqlClient.SqlClient, sql))),
                  Effect.tap(() => Effect.sync(() => trackerA3c1.commitSameVaultAdvance(5, 9))),
                  Effect.andThen(Reflect.apply(target, thisArg, argArray)),
                )
              }
              return Reflect.apply(target, thisArg, argArray)
            },
          })
          const a3c1Obs: ReadonlyArray<ProducerObs> = [
            { kind: "state_absent_proj_null", gen: 1, epoch: 1, fence: 4, blocksRev: 8, sampleOrigin: "current" },
            { kind: "active_a_enforced", gen: 1, epoch: 1, fence: 5, blocksRev: 9, sampleOrigin: "current" },
            { kind: "active_a_enforced", gen: 1, epoch: 2, fence: 5, blocksRev: 9, sampleOrigin: "current" },
          ]
          const a3c1Seqs: Array<{ readonly s: number; readonly e: number }> = []
          let a3c1Call = 0
          const a3c1Read = Effect.suspend(() => {
            const idx = a3c1Call++
            const obs = a3c1Obs[idx]
            if (obs === undefined) return Effect.fail(new VaultStateUnavailable({ detail: "unexpected a3c1" }))
            const vs = obsToVaultState(obs)
            if (vs === undefined) return Effect.fail(new VaultStateUnavailable({ detail: "bad a3c1" }))
            const sSeq = idx === 1 ? overlapStartA3c1 : allocateVaultStateReadSeq()
            const eSeq = allocateVaultStateReadSeq()
            a3c1Seqs[idx] = { s: sSeq, e: eSeq }
            return Effect.succeed(tagVaultStateRead({ ...vs }, sSeq, eSeq))
          })

          yield* Effect.gen(function* () {
            const reads = yield* ProxyReads
            // 1. Cold outage Fence-4 projection -> unresolved retirement with empty tracker (`totalBufferedSnapshots: 0`):
            a3c1Outage = true
            trackerA3c1.setSqlHealth("unreadable")
            const coldFence = yield* reads.vaultState.fresh
            expect(Result.isFailure(coldFence)).toBe(true)
            if (a3c1Obs[0] !== undefined && a3c1Seqs[0] !== undefined) {
              trackerA3c1.verifyFreshResult(`A3c1.${revalCaller}.cold_proj4`, a3c1Obs[0], a3c1Seqs[0].s, a3c1Seqs[0].e, coldFence, {
                sampledUnder: "A",
              })
            }
            expect(readDurablePreWriteTrackerStats(sql)).toEqual({
              activeTrackers: 1,
              totalBufferedSnapshots: 0,
              inFlightPreWrites: 0,
            })

            // 2. Recover SQLite and arm concurrent foreground commit DURING revalidation's SQLite read:
            a3c1Outage = false
            trackerA3c1.setSqlHealth("readable")
            triggerConcurrentFgDuringReval = true
            if (revalCaller === "latest") {
              const latestRes = yield* reads.vaultState.latest
              expect(concurrentFgFired).toBe(true)
              expect(Option.isSome(latestRes) && Result.isFailure(latestRes.value.result)).toBe(true)
              trackerA3c1.verifyLatestResult("A3c1.latest.after_concurrent_fg", latestRes)
              // Held overlapping active A (`fence=5, rev=9`) MUST still be refused!
              const heldOverlap = yield* reads.vaultState.fresh
              expect(Result.isFailure(heldOverlap)).toBe(true)
              if (a3c1Obs[1] !== undefined && a3c1Seqs[1] !== undefined) {
                trackerA3c1.verifyFreshResult("A3c1.latest.held_overlap", a3c1Obs[1], a3c1Seqs[1].s, a3c1Seqs[1].e, heldOverlap, {
                  sampledUnder: "A",
                })
              }
            } else {
              // `fresh` runs pre-admission retirement revalidation while foreground commits mid-SQL!
              const heldOverlap = yield* reads.vaultState.fresh
              expect(concurrentFgFired).toBe(true)
              expect(Result.isFailure(heldOverlap)).toBe(true)
              if (a3c1Obs[1] !== undefined && a3c1Seqs[1] !== undefined) {
                trackerA3c1.verifyFreshResult("A3c1.fresh.held_overlap", a3c1Obs[1], a3c1Seqs[1].s, a3c1Seqs[1].e, heldOverlap, {
                  sampledUnder: "A",
                })
              }
            }

            // 3. Fresh non-overlapping ordered recovery (`epoch=2, fence=5, rev=9`) opens cleanly:
            const orderedRec = yield* reads.vaultState.fresh
            expect(Result.isSuccess(orderedRec) && orderedRec.success.global_signout_epoch === "2").toBe(true)
            if (a3c1Obs[2] !== undefined && a3c1Seqs[2] !== undefined) {
              trackerA3c1.verifyFreshResult(`A3c1.${revalCaller}.ordered_recovery`, a3c1Obs[2], a3c1Seqs[2].s, a3c1Seqs[2].e, orderedRec, {
                sampledUnder: "A",
              })
            }
            expect(readDurablePreWriteTrackerStats(sql)).toEqual({
              activeTrackers: 0,
              totalBufferedSnapshots: 0,
              inFlightPreWrites: 0,
            })
          }).pipe(Effect.provide(makeRealAdapterEnv(interceptA3c1Sql, a3c1Read)))
        }

        // ------------------------------------------------------------------
        // Trace A3c-ii (Development fe9eedfe #2 + Security 85ec9728 #1 + Repo 85ec9728 #2 +
        // Development/Repo/Security 40a2ab01 — R04/R06–R07 tentative replacement rollback across ALL FIVE boundaries):
        //   (i) `ordinary_rollback`: post-recheck fails under outage and restores `[R1, R0(T0)]` with `T0` LIVE.
        //   (ii) `concurrent_latest_during_outage` (Security 85ec9728 #1): concurrent `latest` runs while `X` is paused
        //        at post-recheck under outage -> `latest` withholds (`Option.none()`) WITHOUT clearing `X.answer`
        //        or stranding `X.meta`, so `X` cleanly restores `[R1, R0(T0)]` with `T0` LIVE!
        //   (iii) `interrupted_during_post_reval` (Repo 85ec9728 #2): `X`'s fiber is interrupted during the awaited
        //        post-validation -> finalizer atomically restores `[R1, R0(T0)]` BEFORE `closeDetachedTrackers`,
        //        keeping `T0` LIVE (`activeTrackers === 1`)!
        //   (iv) `concurrent_transport_failure_during_outage` (Development/Repo/Security 40a2ab01 #1): a later-started
        //        competing `fresh` transport failure runs while `X` is paused at post-recheck under outage ->
        //        withholds fail-closed WITHOUT overwriting tentative `X`, promoting `X.meta`, or clearing `X`'s
        //        rollback token, so `X` restores `[R1, R0(T0)]` with `T0` LIVE!
        //   (v) `competing_tentative_open_both_fail` (Repo/Security 40a2ab01 #2): a second competing tentative open
        //        `fresh` (`X2`) displaces `X` while carrying `[R1, R0(T0)]` in its own token, then SQLite outage hits;
        //        `X` fails & exits FIRST while `X2` is still paused -> `closeDetachedTrackers` sees `T0` live inside
        //        `cur.tentative.prevRetirement` and keeps `T0` OPEN -> `X2` then fails & restores `[R1, R0(T0)]`
        //        with `T0` STILL LIVE (`activeTrackers === 1`)!
        // In ALL five modes, a subsequent overlapping foreground `fence 4 -> 5` advance is captured by live
        // `T0` (`totalBufferedSnapshots === 1`), held overlapping active A stays refused on recovery, and
        // fresh ordered recovery (`epoch=2, fence=5, rev=9`) opens and drains all trackers to 0!
        // ------------------------------------------------------------------
        for (const rollbackMode of [
          "ordinary_rollback",
          "concurrent_latest_during_outage",
          "interrupted_during_post_reval",
          "concurrent_transport_failure_during_outage",
          "competing_tentative_open_both_fail",
        ] as const) {
          const initA3c2: DurableState = {
            kind: "A",
            posture: "enforced",
            gen: 1,
            epoch: 1,
            fence: 4,
            blocksAppliedRev: 8,
            blocksObservedRev: 8,
            adoptionEvidence: "absent",
            adoptionConsumeCount: 0,
            cleanupCount: 0,
            sqlHealth: "readable",
            pendingReconcile: false,
          }
          yield* seedSqliteDurable(sql, initA3c2)
          const trackerA3c2 = makeAdapterOracle(initA3c2)
          let a3c2Outage = false
          const flakyA3c2Sql = new Proxy(sql, {
            apply(target, thisArg, argArray) {
              if (a3c2Outage) return Effect.fail(new Error("simulated cache-side SQLite outage"))
              return Reflect.apply(target, thisArg, argArray)
            },
          })
          const r1PausedAtPerm = yield* Deferred.make<void>()
          const releaseR1Perm = yield* Deferred.make<void>()
          const xPausedAtPostReval = yield* Deferred.make<void>()
          const releaseXPostReval = yield* Deferred.make<void>()
          const x2PausedAtPostReval = yield* Deferred.make<void>()
          const releaseX2PostReval = yield* Deferred.make<void>()
          let pauseFirstPerm = true
          let postRevalStage: "none" | "outage_next" | "pause_x_readable" | "pause_x2_outage" = "none"
          let failNextReadWithTransportFault = false
          let returnCompetingOpenX2 = false
          const overlapStartA3c2 = allocateVaultStateReadSeq()
          const a3c2Obs: ReadonlyArray<ProducerObs> = [
            { kind: "state_absent_gen0_null", gen: 0, epoch: 1, fence: 0, blocksRev: undefined, sampleOrigin: "current" },
            { kind: "state_absent_proj_null", gen: 1, epoch: 1, fence: 4, blocksRev: 8, sampleOrigin: "current" },
            { kind: "active_a_enforced", gen: 1, epoch: 2, fence: 4, blocksRev: 8, sampleOrigin: "current" },
            { kind: "active_a_enforced", gen: 1, epoch: 1, fence: 5, blocksRev: 9, sampleOrigin: "current" },
            { kind: "active_a_enforced", gen: 1, epoch: 2, fence: 5, blocksRev: 9, sampleOrigin: "current" },
          ]
          const a3c2Seqs: Array<{ readonly s: number; readonly e: number }> = []
          let a3c2Call = 0
          const a3c2Read = Effect.suspend(() => {
            if (failNextReadWithTransportFault) {
              failNextReadWithTransportFault = false
              return Effect.fail(new VaultStateUnavailable({ detail: "simulated concurrent transport fault" }))
            }
            if (returnCompetingOpenX2) {
              returnCompetingOpenX2 = false
              const x2Obs = a3c2Obs[2]
              const x2Vs = x2Obs !== undefined ? obsToVaultState(x2Obs) : undefined
              if (x2Vs === undefined) return Effect.fail(new VaultStateUnavailable({ detail: "bad x2" }))
              return Effect.succeed(
                tagVaultStateRead({ ...x2Vs }, allocateVaultStateReadSeq(), allocateVaultStateReadSeq()),
              )
            }
            const idx = a3c2Call++
            const obs = a3c2Obs[idx]
            if (obs === undefined) return Effect.fail(new VaultStateUnavailable({ detail: "unexpected a3c2" }))
            const vs = obsToVaultState(obs)
            if (vs === undefined) return Effect.fail(new VaultStateUnavailable({ detail: "bad a3c2" }))
            const sSeq = idx === 3 ? overlapStartA3c2 : allocateVaultStateReadSeq()
            const eSeq = allocateVaultStateReadSeq()
            a3c2Seqs[idx] = { s: sSeq, e: eSeq }
            return Effect.succeed(tagVaultStateRead({ ...vs }, sSeq, eSeq))
          })
          const fgA3c2State = obsToVaultState({
            kind: "active_a_enforced",
            gen: 1,
            epoch: 1,
            fence: 5,
            blocksRev: 9,
            sampleOrigin: "current",
          })
          if (fgA3c2State === undefined) throw new Error("unreachable")
          const fgA3c2ProxyLayer = Layer.succeed(
            ProxyVaultState,
            ProxyVaultState.of({
              read: Effect.sync(() => tagVaultStateRead({ ...fgA3c2State }, overlapStartA3c2, allocateVaultStateReadSeq())),
            }),
          )

          yield* Effect.gen(function* () {
            const reads = yield* ProxyReads
            // 1. Start `R1` (`state_absent_gen0_null`) under readable SQLite and pause at `onAfterPermissionCheck`:
            const r1Fiber = yield* Effect.forkChild(reads.vaultState.fresh)
            yield* Deferred.await(r1PausedAtPerm)

            // 2. Cold outage `R0` (`state_absent_proj_null`, `fence=4`) lands -> installs live tracker `T0`:
            a3c2Outage = true
            trackerA3c2.setSqlHealth("unreadable")
            const r0Res = yield* reads.vaultState.fresh
            expect(Result.isFailure(r0Res)).toBe(true)
            if (a3c2Obs[1] !== undefined && a3c2Seqs[1] !== undefined) {
              trackerA3c2.verifyFreshResult(`A3c2.${rollbackMode}.r0_outage_proj4`, a3c2Obs[1], a3c2Seqs[1].s, a3c2Seqs[1].e, r0Res, {
                sampledUnder: "A",
              })
            }
            // Both paused `r1Fiber`'s in-flight tracker AND `R0`'s promoted tracker `T0` are open:
            expect(readDurablePreWriteTrackerStats(sql)).toEqual({
              activeTrackers: 2,
              totalBufferedSnapshots: 0,
              inFlightPreWrites: 0,
            })

            // 3. SQLite recovers briefly; release `R1` so `chain = [R1_confirmed, R0_unresolved(T0)]`:
            a3c2Outage = false
            trackerA3c2.setSqlHealth("readable")
            yield* Deferred.succeed(releaseR1Perm, undefined)
            const r1Res = yield* Fiber.join(r1Fiber)
            expect(Result.isFailure(r1Res)).toBe(true)
            if (a3c2Obs[0] !== undefined && a3c2Seqs[0] !== undefined) {
              trackerA3c2.verifyFreshResult(`A3c2.${rollbackMode}.r1_confirmed_gen0`, a3c2Obs[0], a3c2Seqs[0].s, a3c2Seqs[0].e, r1Res, {
                sampledUnder: "A",
              })
            }
            expect(readDurablePreWriteTrackerStats(sql)).toEqual({
              activeTrackers: 1,
              totalBufferedSnapshots: 0,
              inFlightPreWrites: 0,
            })

            // 4. Open candidate `X` (`epoch=2, fence=4`) tentatively replaces `kept`, then encounters
            //    ordinary rollback, concurrent `latest`, interruption, competing transport failure,
            //    OR competing tentative open `X2` that also fails post-validation!
            if (rollbackMode === "ordinary_rollback") {
              postRevalStage = "outage_next"
              const xRes = yield* reads.vaultState.fresh
              expect(Result.isFailure(xRes)).toBe(true)
            } else if (rollbackMode === "concurrent_latest_during_outage") {
              postRevalStage = "outage_next"
              const xFiber = yield* Effect.forkChild(reads.vaultState.fresh)
              yield* Deferred.await(xPausedAtPostReval)
              // Concurrent `latest` sees tentative `X` during outage -> MUST withhold WITHOUT clearing `X`'s rollback!
              const concurrentLatest = yield* reads.vaultState.latest
              expect(Option.isNone(concurrentLatest)).toBe(true)
              trackerA3c2.verifyLatestResult("A3c2.concurrent_latest_during_tentative_x", concurrentLatest)
              yield* Deferred.succeed(releaseXPostReval, undefined)
              const xRes = yield* Fiber.join(xFiber)
              expect(Result.isFailure(xRes)).toBe(true)
            } else if (rollbackMode === "interrupted_during_post_reval") {
              postRevalStage = "outage_next"
              const xFiber = yield* Effect.forkChild(reads.vaultState.fresh)
              yield* Deferred.await(xPausedAtPostReval)
              // Interrupt `X` mid-post-validation -> finalizer MUST restore `[R1, R0(T0)]` with `T0` still LIVE!
              yield* Fiber.interrupt(xFiber)
            } else if (rollbackMode === "concurrent_transport_failure_during_outage") {
              postRevalStage = "outage_next"
              const xFiber = yield* Effect.forkChild(reads.vaultState.fresh)
              yield* Deferred.await(xPausedAtPostReval)
              // Later-started competing `fresh` transport failure MUST fail closed WITHOUT overwriting
              // tentative `X`, promoting `X`'s unrestricted metadata, or clearing `X`'s rollback token!
              failNextReadWithTransportFault = true
              const failedFresh = yield* reads.vaultState.fresh
              expect(Result.isFailure(failedFresh)).toBe(true)
              yield* Deferred.succeed(releaseXPostReval, undefined)
              const xRes = yield* Fiber.join(xFiber)
              expect(Result.isFailure(xRes)).toBe(true)
            } else {
              // `competing_tentative_open_both_fail`:
              // `X` installs tentative `tokX` and pauses while SQLite is still readable; competing `X2`
              // passes `checkPermission`, takes over with `tokX2` carrying `[R1, R0(T0)]`, and pauses
              // while tripping the SQLite outage. `X` finishes FIRST and runs `closeDetachedTrackers`
              // while `X2` still holds `tokX2` (`T0` MUST stay open!), then `X2` fails & restores `[R1, R0(T0)]`!
              postRevalStage = "pause_x_readable"
              const xFiber = yield* Effect.forkChild(reads.vaultState.fresh)
              yield* Deferred.await(xPausedAtPostReval)
              returnCompetingOpenX2 = true
              const x2Fiber = yield* Effect.forkChild(reads.vaultState.fresh)
              yield* Deferred.await(x2PausedAtPostReval)
              yield* Deferred.succeed(releaseXPostReval, undefined)
              const xRes = yield* Fiber.join(xFiber)
              expect(Result.isFailure(xRes)).toBe(true)
              // While `X2` is still paused with `tokX2`, BOTH `T0` (inside `tokX2.prevRetirement`) and `X2`'s tracker are open:
              expect(readDurablePreWriteTrackerStats(sql)).toEqual({
                activeTrackers: 2,
                totalBufferedSnapshots: 0,
                inFlightPreWrites: 0,
              })
              yield* Deferred.succeed(releaseX2PostReval, undefined)
              const x2Res = yield* Fiber.join(x2Fiber)
              expect(Result.isFailure(x2Res)).toBe(true)
            }
            // CRITICAL: `T0` on restored `prevRetirement` MUST STILL BE LIVE in ALL 5 modes!
            expect(readDurablePreWriteTrackerStats(sql)).toEqual({
              activeTrackers: 1,
              totalBufferedSnapshots: 0,
              inFlightPreWrites: 0,
            })

            // 5. Subsequent overlapping foreground advance (`fence 4 -> 5, rev 8 -> 9`) MUST still be captured by live `T0`!
            const fgConfirmed = yield* syncStartOverForAuthorize(`agent-after-${rollbackMode}`).pipe(
              Effect.provide(Layer.mergeAll(fgA3c2ProxyLayer, Layer.succeed(SqlClient.SqlClient, sql))),
            )
            expect(fgConfirmed).toBeDefined()
            trackerA3c2.commitSameVaultAdvance(5, 9)
            expect(readDurablePreWriteTrackerStats(sql)).toEqual({
              activeTrackers: 1,
              totalBufferedSnapshots: 1,
              inFlightPreWrites: 0,
            })

            // 6. SQLite recovers: held overlapping active A (`fence=5, rev=9`) stays refused; fresh `epoch=2, fence=5` opens!
            a3c2Outage = false
            trackerA3c2.setSqlHealth("readable")
            const heldOverlap = yield* reads.vaultState.fresh
            expect(Result.isFailure(heldOverlap)).toBe(true)
            if (a3c2Obs[3] !== undefined && a3c2Seqs[3] !== undefined) {
              trackerA3c2.verifyFreshResult(`A3c2.${rollbackMode}.held_overlap`, a3c2Obs[3], a3c2Seqs[3].s, a3c2Seqs[3].e, heldOverlap, {
                sampledUnder: "A",
              })
            }
            const orderedRec = yield* reads.vaultState.fresh
            expect(Result.isSuccess(orderedRec) && orderedRec.success.global_signout_epoch === "2").toBe(true)
            if (a3c2Obs[4] !== undefined && a3c2Seqs[4] !== undefined) {
              trackerA3c2.verifyFreshResult(`A3c2.${rollbackMode}.ordered_recovery_epoch2`, a3c2Obs[4], a3c2Seqs[4].s, a3c2Seqs[4].e, orderedRec, {
                sampledUnder: "A",
              })
            }
            expect(readDurablePreWriteTrackerStats(sql)).toEqual({
              activeTrackers: 0,
              totalBufferedSnapshots: 0,
              inFlightPreWrites: 0,
            })
          }).pipe(
            Effect.provide(
              makeRealAdapterEnv(flakyA3c2Sql, a3c2Read, {
                onAfterPermissionCheck: Effect.suspend(() => {
                  if (pauseFirstPerm) {
                    pauseFirstPerm = false
                    return Deferred.succeed(r1PausedAtPerm, undefined).pipe(Effect.andThen(Deferred.await(releaseR1Perm)))
                  }
                  return Effect.void
                }),
                onBeforePostRevalidate: Effect.suspend(() => {
                  if (postRevalStage === "outage_next") {
                    postRevalStage = "none"
                    a3c2Outage = true
                    trackerA3c2.setSqlHealth("unreadable")
                    if (rollbackMode !== "ordinary_rollback") {
                      return Deferred.succeed(xPausedAtPostReval, undefined).pipe(
                        Effect.andThen(Deferred.await(releaseXPostReval)),
                      )
                    }
                  } else if (postRevalStage === "pause_x_readable") {
                    postRevalStage = "pause_x2_outage"
                    return Deferred.succeed(xPausedAtPostReval, undefined).pipe(
                      Effect.andThen(Deferred.await(releaseXPostReval)),
                    )
                  } else if (postRevalStage === "pause_x2_outage") {
                    postRevalStage = "none"
                    a3c2Outage = true
                    trackerA3c2.setSqlHealth("unreadable")
                    return Deferred.succeed(x2PausedAtPostReval, undefined).pipe(
                      Effect.andThen(Deferred.await(releaseX2PostReval)),
                    )
                  }
                  return Effect.void
                }),
              }),
            ),
          )
        }

        // ------------------------------------------------------------------
        // Trace A3c-iii (Development 85ec9728 HOLD — R04–R07 exhausted unstable pre-publication retry):
        // 1. Durable A starts at `fence=5, rev=9` while a competing authority writer is actively
        //    in flight (`withDurableAuthorityWrite` holds `inFlight === 1`).
        // 2. Incoming cold `state_absent_proj_null` (`fence=4, rev=8`) hits a one-shot cache-side
        //    SQLite fault at `checkPermission` -> returns `indeterminateStateAbsentPermission`.
        // 3. Before pre-commit revalidation runs (`onAfterPermissionCheck`), cache SQLite recovers
        //    so all 3 pre-commit attempts see `invalid` WHILE `authNow.inFlight === 1` (unstable!).
        // 4. Exhausting the 3 unstable retries MUST convert `preCommitStatus` to `indeterminate`
        //    (NEVER drop the fence or close its tracker!), storing the restriction with its
        //    tracker promoted (`activeTrackers === 1`) and keeping presentation withheld while
        //    the writer is in flight; once the writer finishes, fresh ordered recovery opens
        //    cleanly and drains `activeTrackers === 0`!
        // ------------------------------------------------------------------
        {
          const initA3c3: DurableState = {
            kind: "A",
            posture: "enforced",
            gen: 1,
            epoch: 1,
            fence: 5,
            blocksAppliedRev: 9,
            blocksObservedRev: 9,
            adoptionEvidence: "absent",
            adoptionConsumeCount: 0,
            cleanupCount: 0,
            sqlHealth: "readable",
            pendingReconcile: false,
          }
          yield* seedSqliteDurable(sql, initA3c3)
          const trackerA3c3 = makeAdapterOracle(initA3c3)
          let a3c3Outage = false
          const flakyA3c3Sql = new Proxy(sql, {
            apply(target, thisArg, argArray) {
              if (a3c3Outage) return Effect.fail(new Error("simulated one-shot checkPermission outage"))
              return Reflect.apply(target, thisArg, argArray)
            },
          })
          const writerEntered = yield* Deferred.make<void>()
          const releaseWriter = yield* Deferred.make<void>()
          let recoverOnAfterPerm = false
          const a3c3Obs: ReadonlyArray<ProducerObs> = [
            { kind: "state_absent_proj_null", gen: 1, epoch: 1, fence: 4, blocksRev: 8, sampleOrigin: "current" },
            { kind: "active_a_enforced", gen: 1, epoch: 2, fence: 5, blocksRev: 9, sampleOrigin: "current" },
          ]
          const a3c3Seqs: Array<{ readonly s: number; readonly e: number }> = []
          let a3c3Call = 0
          const a3c3Read = Effect.suspend(() => {
            const idx = a3c3Call++
            const obs = a3c3Obs[idx]
            if (obs === undefined) return Effect.fail(new VaultStateUnavailable({ detail: "unexpected a3c3" }))
            const vs = obsToVaultState(obs)
            if (vs === undefined) return Effect.fail(new VaultStateUnavailable({ detail: "bad a3c3" }))
            const sSeq = allocateVaultStateReadSeq()
            const eSeq = allocateVaultStateReadSeq()
            a3c3Seqs[idx] = { s: sSeq, e: eSeq }
            return Effect.succeed(tagVaultStateRead({ ...vs }, sSeq, eSeq))
          })

          yield* Effect.gen(function* () {
            const reads = yield* ProxyReads
            // 1. Hold an active durable authority writer (`inFlight === 1`) across all 3 pre-commit retries:
            const writerFiber = yield* Effect.forkChild(
              withDurableAuthorityWrite(
                sql,
                Deferred.succeed(writerEntered, undefined).pipe(Effect.andThen(Deferred.await(releaseWriter))),
              ),
            )
            yield* Deferred.await(writerEntered)

            // 2. Incoming fence sees one-shot outage at `checkPermission`, then SQLite recovers before
            //    pre-commit revalidation while `inFlight === 1` persists through all 3 attempts:
            a3c3Outage = true
            recoverOnAfterPerm = true
            const fenceRes = yield* reads.vaultState.fresh
            expect(Result.isFailure(fenceRes)).toBe(true)
            // CRITICAL (Development 85ec9728): exhausted unstable pre-commit retry MUST retain the
            // indeterminate fence AND promote its tracker (`activeTrackers === 1`), NOT drop/close it!
            expect(readDurablePreWriteTrackerStats(sql)).toEqual({
              activeTrackers: 1,
              totalBufferedSnapshots: 0,
              inFlightPreWrites: 0,
            })
            // While writer is still in flight, `latest` withholds (does not unwind):
            expect(Option.isNone(yield* reads.vaultState.latest)).toBe(true)
            expect(readDurablePreWriteTrackerStats(sql).activeTrackers).toBe(1)

            // 3. Release the writer; fresh non-overlapping ordered recovery (`epoch=2, fence=5, rev=9`)
            //    reopens cleanly and closes the retained tracker to 0!
            yield* Deferred.succeed(releaseWriter, undefined)
            yield* Fiber.join(writerFiber)
            const orderedRec = yield* reads.vaultState.fresh
            expect(Result.isSuccess(orderedRec) && orderedRec.success.global_signout_epoch === "2").toBe(true)
            if (a3c3Obs[1] !== undefined && a3c3Seqs[1] !== undefined) {
              trackerA3c3.verifyFreshResult("A3c3.ordered_recovery_epoch2", a3c3Obs[1], a3c3Seqs[1].s, a3c3Seqs[1].e, orderedRec, {
                sampledUnder: "A",
              })
            }
            expect(readDurablePreWriteTrackerStats(sql)).toEqual({
              activeTrackers: 0,
              totalBufferedSnapshots: 0,
              inFlightPreWrites: 0,
            })
          }).pipe(
            Effect.provide(
              makeRealAdapterEnv(flakyA3c3Sql, a3c3Read, {
                onAfterPermissionCheck: Effect.suspend(() => {
                  if (recoverOnAfterPerm) {
                    recoverOnAfterPerm = false
                    a3c3Outage = false
                  }
                  return Effect.void
                }),
              }),
            ),
          )
        }

        // ------------------------------------------------------------------
        // Trace B (R07, R08, R09, R10, R11):
        //   (B1) Warm cached A (`checkedPrevVaultId = A`) + null-ID fence overlapping adoption
        //        sampled by verified B AFTER adoption (higher unattributed proj `gen=2,fence=2,rev=9`) ->
        //        stays withheld on unchanged B (`fence=1,rev=1`), recovers on strict B advance (`fence=2,rev=1`).
        //   (B1a) A-sampled, held-across-adoption, B-delivered split:
        //         (i) `state_absent_gen0_explicit_a` sampled under A, held across adoption, delivered under B -> retires with A, B(fence=1) opens!
        //         (ii) `state_absent_gen0_null` sampled under A, held across adoption, delivered under B -> lacks A confirmation, B(fence=1) withheld until B(fence=2)!
        //   (B1b) Indeterminate post-writer revalidation in commit-to-return gap.
        //   (B2) Confirmed-under-readable-A null-ID fence BEFORE adoption -> retires with A, B(fence=1) opens!
        //   (B3) `fresh` paused at `onAfterPermissionCheck` while concurrent same-Vault fence lands -> fence wins!
        //   (B3b/B3c) `latest` paused at `onAfterRevalidate` while concurrent fence / verified adoption lands!
        //   Every `reset_pending -> enforced` transition runs REAL verified `GateFence.reconcileBeforeServe({})` (ZERO direct SQL)!
        // ------------------------------------------------------------------
        {
          // (B1) Warm cached A + unconfirmed outage null-ID fence sampled by verified B after adoption
          const initB1: DurableState = {
            kind: "A",
            posture: "staged",
            gen: 0,
            epoch: 1,
            fence: 0,
            blocksAppliedRev: 8,
            blocksObservedRev: 8,
            adoptionEvidence: "pending_ab",
            adoptionConsumeCount: 0,
            cleanupCount: 0,
            sqlHealth: "readable",
            pendingReconcile: false,
          }
          yield* seedSqliteDurable(sql, initB1)
          const trackerB1 = makeAdapterOracle(initB1)
          let b1Outage = false
          const flakyB1 = new Proxy(sql, {
            apply(target, thisArg, argArray) {
              if (b1Outage) return target`SELECT id FROM nonexistent_b1_fault`
              return Reflect.apply(target, thisArg, argArray)
            },
          })
          const releaseSampleB1 = yield* Deferred.make<void>()
          const b1Obs: ReadonlyArray<ProducerObs> = [
            { kind: "active_a_staged", gen: 0, epoch: 1, fence: 0, blocksRev: 8, sampleOrigin: "under_a_before_adoption" },
            { kind: "state_absent_proj_null", gen: 2, epoch: 2, fence: 2, blocksRev: 9, sampleOrigin: "under_b_after_adoption" },
            { kind: "active_b_enforced", gen: 1, epoch: 1, fence: 1, blocksRev: 1, sampleOrigin: "under_b_after_adoption" },
            { kind: "active_b_enforced", gen: 1, epoch: 1, fence: 2, blocksRev: 1, sampleOrigin: "under_b_after_adoption" },
          ]
          const b1Seqs: Array<{ readonly s: number; readonly e: number }> = []
          let b1Call = 0
          const b1Read = Effect.suspend(() => {
            const idx = b1Call++
            const obs = b1Obs[idx]
            if (obs === undefined) return Effect.fail(new VaultStateUnavailable({ detail: "unexpected b1 read" }))
            const sSeq = allocateVaultStateReadSeq()
            if (idx === 1) {
              return Deferred.await(releaseSampleB1).pipe(
                Effect.map(() => {
                  const vs = obsToVaultState(obs)
                  if (vs === undefined) throw new Error("unreachable")
                  const eSeq = allocateVaultStateReadSeq()
                  b1Seqs[idx] = { s: sSeq, e: eSeq }
                  return tagVaultStateRead({ ...vs }, sSeq, eSeq)
                }),
              )
            }
            const vs = obsToVaultState(obs)
            if (vs === undefined) return Effect.fail(new VaultStateUnavailable({ detail: "bad" }))
            const eSeq = allocateVaultStateReadSeq()
            b1Seqs[idx] = { s: sSeq, e: eSeq }
            return Effect.succeed(tagVaultStateRead({ ...vs }, sSeq, eSeq))
          })

          yield* Effect.gen(function* () {
            const reads = yield* ProxyReads
            const warmARes = yield* reads.vaultState.fresh
            expect(Result.isSuccess(warmARes)).toBe(true)
            if (b1Obs[0] !== undefined && b1Seqs[0] !== undefined) {
              trackerB1.verifyFreshResult("B1.warm_a", b1Obs[0], b1Seqs[0].s, b1Seqs[0].e, warmARes, { sampledUnder: "A" })
            }
            const spanFiber = yield* Effect.forkChild(reads.vaultState.fresh)
            yield* Effect.yieldNow

            const bAdoptedState = obsToVaultState({
              kind: "active_b_enforced",
              gen: 1,
              epoch: 1,
              fence: 1,
              blocksRev: 1,
              sampleOrigin: "current",
            })
            if (bAdoptedState === undefined) throw new Error("unreachable")
            expect(
              yield* syncVaultStartOver(
                tagVaultStateRead({ ...bAdoptedState }, allocateVaultStateReadSeq(), allocateVaultStateReadSeq()),
              ),
            ).toBe(true)
            trackerB1.adoptBToResetPending(1, 1)
            expect(
              yield* syncVaultStartOver(
                tagVaultStateRead({ ...bAdoptedState }, allocateVaultStateReadSeq(), allocateVaultStateReadSeq()),
              ),
            ).toBe(false)
            // REAL verified `GateFence.reconcileBeforeServe({})` transitions `reset_pending -> enforced` (ZERO direct SQL!):
            yield* reconcileThroughRealGateFence(sql, bootConfigLayer, { vaultId: VAULT_B, fenceSeq: "1" })
            trackerB1.reconcileReopen()
            recordCoverage(coverage.adapterHits, "R08_ab_adoption_single_use_and_guards", "none")

            b1Outage = true
            trackerB1.setSqlHealth("unreadable")
            yield* Deferred.succeed(releaseSampleB1, undefined)
            const spanOut = yield* Fiber.join(spanFiber)
            expect(Result.isFailure(spanOut)).toBe(true)
            if (b1Obs[1] !== undefined && b1Seqs[1] !== undefined) {
              trackerB1.verifyFreshResult("B1.span_null_fence", b1Obs[1], b1Seqs[1].s, b1Seqs[1].e, spanOut, {
                sampledUnder: "B",
              })
            }

            b1Outage = false
            trackerB1.setSqlHealth("readable")
            const unchangedBRes = yield* reads.vaultState.fresh
            expect(Result.isFailure(unchangedBRes)).toBe(true)
            if (b1Obs[2] !== undefined && b1Seqs[2] !== undefined) {
              trackerB1.verifyFreshResult("B1.unchanged_b1", b1Obs[2], b1Seqs[2].s, b1Seqs[2].e, unchangedBRes, {
                sampledUnder: "B",
              })
            }
            recordCoverage(coverage.adapterHits, "R10_null_id_fence_ambiguous_spanning_adoption", "sql_unreadable")

            const recoveredB = yield* reads.vaultState.fresh
            expect(Result.isSuccess(recoveredB)).toBe(true)
            if (Result.isSuccess(recoveredB)) {
              expect(recoveredB.success.vault_id).toBe(VAULT_B)
              expect(recoveredB.success.fence_seq).toBe("2")
              expect(recoveredB.success.blocks_rev).toBe("1")
            }
            if (b1Obs[3] !== undefined && b1Seqs[3] !== undefined) {
              trackerB1.verifyFreshResult("B1.recovered_b2", b1Obs[3], b1Seqs[3].s, b1Seqs[3].e, recoveredB, {
                sampledUnder: "B",
              })
            }
          }).pipe(Effect.provide(makeRealAdapterEnv(flakyB1, b1Read)))

          // (B1a) Producer sample under A BEFORE adoption, held in flight across adoption, delivered AFTER B adopts!
          for (const heldVariant of ["explicit_a_wire", "null_id_unconfirmed"] as const) {
            const initB1a: DurableState = {
              kind: "A",
              posture: "staged",
              gen: 0,
              epoch: 1,
              fence: 0,
              blocksAppliedRev: 8,
              blocksObservedRev: 8,
              adoptionEvidence: "pending_ab",
              adoptionConsumeCount: 0,
              cleanupCount: 0,
              sqlHealth: "readable",
              pendingReconcile: false,
            }
            yield* seedSqliteDurable(sql, initB1a)
            const trackerB1a = makeAdapterOracle(initB1a)
            const sampledBeforeAdopt = yield* Deferred.make<void>()
            const deliverAfterAdopt = yield* Deferred.make<void>()
            const b1aObs: ReadonlyArray<ProducerObs> = [
              heldVariant === "explicit_a_wire"
                ? { kind: "state_absent_gen0_explicit_a", gen: 0, epoch: 1, fence: 0, blocksRev: undefined, sampleOrigin: "under_a_before_adoption" }
                : { kind: "state_absent_gen0_null", gen: 0, epoch: 1, fence: 0, blocksRev: undefined, sampleOrigin: "under_a_before_adoption" },
              { kind: "active_b_enforced", gen: 1, epoch: 1, fence: 1, blocksRev: 1, sampleOrigin: "under_b_after_adoption" },
              { kind: "active_b_enforced", gen: 1, epoch: 1, fence: 2, blocksRev: 1, sampleOrigin: "under_b_after_adoption" },
            ]
            const b1aSeqs: Array<{ readonly s: number; readonly e: number }> = []
            let b1aCall = 0
            const b1aRead = Effect.suspend(() => {
              const idx = b1aCall++
              const obs = b1aObs[idx]
              if (obs === undefined) return Effect.fail(new VaultStateUnavailable({ detail: "unexpected b1a" }))
              const sSeq = allocateVaultStateReadSeq()
              if (idx === 0) {
                const sampledPayload = obsToVaultState(obs)
                if (sampledPayload === undefined) return Effect.fail(new VaultStateUnavailable({ detail: "bad" }))
                return Deferred.succeed(sampledBeforeAdopt, undefined).pipe(
                  Effect.andThen(Deferred.await(deliverAfterAdopt)),
                  Effect.map(() => {
                    const eSeq = allocateVaultStateReadSeq()
                    b1aSeqs[idx] = { s: sSeq, e: eSeq }
                    return tagVaultStateRead({ ...sampledPayload }, sSeq, eSeq)
                  }),
                )
              }
              const vs = obsToVaultState(obs)
              if (vs === undefined) return Effect.fail(new VaultStateUnavailable({ detail: "bad" }))
              const eSeq = allocateVaultStateReadSeq()
              b1aSeqs[idx] = { s: sSeq, e: eSeq }
              return Effect.succeed(tagVaultStateRead({ ...vs }, sSeq, eSeq))
            })
            yield* Effect.gen(function* () {
              const reads = yield* ProxyReads
              const heldFiber = yield* Effect.forkChild(reads.vaultState.fresh)
              yield* Deferred.await(sampledBeforeAdopt)
              const bAdoptedState = obsToVaultState({
                kind: "active_b_enforced",
                gen: 1,
                epoch: 1,
                fence: 1,
                blocksRev: 1,
                sampleOrigin: "current",
              })
              if (bAdoptedState === undefined) throw new Error("unreachable")
              expect(
                yield* syncVaultStartOver(
                  tagVaultStateRead({ ...bAdoptedState }, allocateVaultStateReadSeq(), allocateVaultStateReadSeq()),
                ),
              ).toBe(true)
              trackerB1a.adoptBToResetPending(1, 1)
              yield* reconcileThroughRealGateFence(sql, bootConfigLayer, { vaultId: VAULT_B, fenceSeq: "1" })
              trackerB1a.reconcileReopen()
              yield* Deferred.succeed(deliverAfterAdopt, undefined)
              const heldRes = yield* Fiber.join(heldFiber)
              expect(Result.isFailure(heldRes)).toBe(true)
              if (b1aObs[0] !== undefined && b1aSeqs[0] !== undefined) {
                trackerB1a.verifyFreshResult(`B1a.${heldVariant}.held`, b1aObs[0], b1aSeqs[0].s, b1aSeqs[0].e, heldRes, {
                  sampledUnder: "A",
                })
              }

              const probeB1 = yield* reads.vaultState.fresh
              if (b1aObs[1] !== undefined && b1aSeqs[1] !== undefined) {
                trackerB1a.verifyFreshResult(`B1a.${heldVariant}.probeB1`, b1aObs[1], b1aSeqs[1].s, b1aSeqs[1].e, probeB1, {
                  sampledUnder: "B",
                })
              }
              if (heldVariant === "explicit_a_wire") {
                expect(Result.isSuccess(probeB1) && probeB1.success.fence_seq === "1").toBe(true)
                recordCoverage(coverage.adapterHits, "R09_fence_causally_bound_to_retired_a", "adoption_between_sample_and_delivery")
              } else {
                expect(Result.isFailure(probeB1)).toBe(true)
                const probeB2 = yield* reads.vaultState.fresh
                expect(Result.isSuccess(probeB2) && probeB2.success.fence_seq === "2").toBe(true)
                if (b1aObs[2] !== undefined && b1aSeqs[2] !== undefined) {
                  trackerB1a.verifyFreshResult(`B1a.${heldVariant}.probeB2`, b1aObs[2], b1aSeqs[2].s, b1aSeqs[2].e, probeB2, {
                    sampledUnder: "B",
                  })
                }
                recordCoverage(coverage.adapterHits, "R10_null_id_fence_ambiguous_spanning_adoption", "adoption_between_sample_and_delivery")
              }
            }).pipe(Effect.provide(makeRealAdapterEnv(sql, b1aRead)))
          }

          // (B1b) Indeterminate post-writer revalidation in commit-to-return gap
          {
            const initB1b: DurableState = {
              kind: "A",
              posture: "enforced",
              gen: 1,
              epoch: 1,
              fence: 4,
              blocksAppliedRev: 8,
              blocksObservedRev: 8,
              adoptionEvidence: "absent",
              adoptionConsumeCount: 0,
              cleanupCount: 0,
              sqlHealth: "readable",
              pendingReconcile: false,
            }
            yield* seedSqliteDurable(sql, initB1b)
            const trackerB1b = makeAdapterOracle(initB1b)
            let indetOutage = false
            const flakyIndetSql = new Proxy(sql, {
              apply(target, thisArg, argArray) {
                if (indetOutage) return target`SELECT id FROM nonexistent_indet_recheck_fault`
                return Reflect.apply(target, thisArg, argArray)
              },
            })
            const indetCommitted = yield* Deferred.make<void>()
            const indetRelease = yield* Deferred.make<void>()
            const b1bObs: ReadonlyArray<ProducerObs> = [
              { kind: "active_a_enforced", gen: 1, epoch: 1, fence: 5, blocksRev: 9, sampleOrigin: "current" },
              { kind: "state_absent_proj_null", gen: 1, epoch: 1, fence: 4, blocksRev: 8, sampleOrigin: "current" },
              { kind: "active_a_enforced", gen: 1, epoch: 2, fence: 5, blocksRev: 9, sampleOrigin: "current" },
            ]
            const b1bSeqs: Array<{ readonly s: number; readonly e: number }> = []
            let indetReadIdx = 0
            const indetRead = Effect.suspend(() => {
              const idx = indetReadIdx++
              const obs = b1bObs[idx]
              if (obs === undefined) return Effect.fail(new VaultStateUnavailable({ detail: "unexpected b1b" }))
              const sSeq = allocateVaultStateReadSeq()
              const vs = obsToVaultState(obs)
              if (vs === undefined) return Effect.fail(new VaultStateUnavailable({ detail: "bad" }))
              const eSeq = allocateVaultStateReadSeq()
              b1bSeqs[idx] = { s: sSeq, e: eSeq }
              return Effect.succeed(tagVaultStateRead({ ...vs }, sSeq, eSeq))
            })
            yield* Effect.gen(function* () {
              const reads = yield* ProxyReads
              let writerId = 0
              const pollFiber = yield* Effect.forkChild(
                reads.pollVaultState((st) =>
                  Effect.gen(function* () {
                    writerId = trackerB1b.registerWriter(b1bSeqs[0]?.s ?? 0)
                    yield* syncVaultBlocks(st)
                    trackerB1b.commitSameVaultAdvance(5, 9)
                    yield* Deferred.succeed(indetCommitted, undefined)
                    yield* Deferred.await(indetRelease)
                  }),
                ),
              )
              yield* Deferred.await(indetCommitted)
              indetOutage = true
              trackerB1b.setSqlHealth("unreadable")
              const fenceRes = yield* reads.vaultState.fresh
              expect(Result.isFailure(fenceRes)).toBe(true)
              if (b1bObs[1] !== undefined && b1bSeqs[1] !== undefined) {
                trackerB1b.verifyFreshResult("B1b.fence4", b1bObs[1], b1bSeqs[1].s, b1bSeqs[1].e, fenceRes, {
                  sampledUnder: "A",
                })
              }
              yield* Deferred.succeed(indetRelease, undefined)
              const pollOut = yield* Fiber.join(pollFiber)
              trackerB1b.unregisterWriter(writerId)
              expect(Result.isFailure(pollOut)).toBe(true)
              if (b1bObs[0] !== undefined && b1bSeqs[0] !== undefined) {
                trackerB1b.verifyFreshResult("B1b.poll_indet_out", b1bObs[0], b1bSeqs[0].s, b1bSeqs[0].e, pollOut, {
                  sampledUnder: "A",
                })
              }
              indetOutage = false
              trackerB1b.setSqlHealth("readable")
              const latAfter = yield* reads.vaultState.latest
              expect(Option.isSome(latAfter) && Result.isFailure(latAfter.value.result)).toBe(true)
              trackerB1b.verifyLatestResult("B1b.latest_after", latAfter)
              recordCoverage(coverage.adapterHits, "R05_poll_commit_return_teardown_recheck", "indeterminate_recheck")
              recordCoverage(coverage.adapterHits, "R06_faults_across_write_commit_reval", "indeterminate_recheck")
              const recOut = yield* reads.vaultState.fresh
              expect(Result.isSuccess(recOut) && recOut.success.global_signout_epoch === "2").toBe(true)
              if (b1bObs[2] !== undefined && b1bSeqs[2] !== undefined) {
                trackerB1b.verifyFreshResult("B1b.recover_epoch2", b1bObs[2], b1bSeqs[2].s, b1bSeqs[2].e, recOut, {
                  sampledUnder: "A",
                })
              }
            }).pipe(Effect.provide(makeRealAdapterEnv(flakyIndetSql, indetRead)))
          }

          // (B2) Fence CONFIRMED under readable A BEFORE adoption retires cleanly with A -> admits B at adopted counters (`fence=1`)!
          {
            const initB2: DurableState = {
              kind: "A",
              posture: "staged",
              gen: 0,
              epoch: 1,
              fence: 0,
              blocksAppliedRev: 8,
              blocksObservedRev: 8,
              adoptionEvidence: "pending_ab",
              adoptionConsumeCount: 0,
              cleanupCount: 0,
              sqlHealth: "readable",
              pendingReconcile: false,
            }
            yield* seedSqliteDurable(sql, initB2)
            const trackerB2 = makeAdapterOracle(initB2)
            const b2Obs: ReadonlyArray<ProducerObs> = [
              { kind: "state_absent_gen0_null", gen: 0, epoch: 1, fence: 0, blocksRev: undefined, sampleOrigin: "under_a_before_adoption" },
              { kind: "active_b_enforced", gen: 1, epoch: 1, fence: 1, blocksRev: 1, sampleOrigin: "under_b_after_adoption" },
            ]
            const b2Seqs: Array<{ readonly s: number; readonly e: number }> = []
            let b2Call = 0
            const b2Read = Effect.suspend(() => {
              const idx = b2Call++
              const obs = b2Obs[idx]
              if (obs === undefined) return Effect.fail(new VaultStateUnavailable({ detail: "unexpected b2" }))
              const sSeq = allocateVaultStateReadSeq()
              const vs = obsToVaultState(obs)
              if (vs === undefined) return Effect.fail(new VaultStateUnavailable({ detail: "bad" }))
              const eSeq = allocateVaultStateReadSeq()
              b2Seqs[idx] = { s: sSeq, e: eSeq }
              return Effect.succeed(tagVaultStateRead({ ...vs }, sSeq, eSeq))
            })
            yield* Effect.gen(function* () {
              const reads = yield* ProxyReads
              const confirmedAFence = yield* reads.vaultState.fresh
              expect(Result.isFailure(confirmedAFence)).toBe(true)
              if (b2Obs[0] !== undefined && b2Seqs[0] !== undefined) {
                trackerB2.verifyFreshResult("B2.confirmed_a_fence", b2Obs[0], b2Seqs[0].s, b2Seqs[0].e, confirmedAFence, {
                  sampledUnder: "A",
                })
              }
              const bAdoptedState = obsToVaultState({
                kind: "active_b_enforced",
                gen: 1,
                epoch: 1,
                fence: 1,
                blocksRev: 1,
                sampleOrigin: "current",
              })
              if (bAdoptedState === undefined) throw new Error("unreachable")
              yield* syncVaultStartOver(
                tagVaultStateRead({ ...bAdoptedState }, allocateVaultStateReadSeq(), allocateVaultStateReadSeq()),
              )
              trackerB2.adoptBToResetPending(1, 1)
              yield* reconcileThroughRealGateFence(sql, bootConfigLayer, { vaultId: VAULT_B, fenceSeq: "1" })
              trackerB2.reconcileReopen()
              const freshB1 = yield* reads.vaultState.fresh
              expect(Result.isSuccess(freshB1) && freshB1.success.vault_id === VAULT_B && freshB1.success.fence_seq === "1").toBe(true)
              if (b2Obs[1] !== undefined && b2Seqs[1] !== undefined) {
                trackerB2.verifyFreshResult("B2.fresh_b1", b2Obs[1], b2Seqs[1].s, b2Seqs[1].e, freshB1, {
                  sampledUnder: "B",
                })
              }
              recordCoverage(coverage.adapterHits, "R09_fence_causally_bound_to_retired_a", "none")
            }).pipe(Effect.provide(makeRealAdapterEnv(sql, b2Read)))
          }

          // (B3) `fresh` paused at `onAfterPermissionCheck` while concurrent same-Vault fence lands -> fence wins!
          {
            const initB3: DurableState = {
              kind: "A",
              posture: "enforced",
              gen: 1,
              epoch: 1,
              fence: 4,
              blocksAppliedRev: 8,
              blocksObservedRev: 8,
              adoptionEvidence: "absent",
              adoptionConsumeCount: 0,
              cleanupCount: 0,
              sqlHealth: "readable",
              pendingReconcile: false,
            }
            yield* seedSqliteDurable(sql, initB3)
            const trackerB3 = makeAdapterOracle(initB3)
            const pausedAtPerm = yield* Deferred.make<void>()
            const releasePerm = yield* Deferred.make<void>()
            let b3PermCalls = 0
            const b3Obs: ReadonlyArray<ProducerObs> = [
              { kind: "active_a_enforced", gen: 1, epoch: 1, fence: 4, blocksRev: 8, sampleOrigin: "current" },
              { kind: "identified_fenced_a", gen: 1, epoch: 1, fence: 4, blocksRev: 8, sampleOrigin: "current" },
            ]
            const b3Seqs: Array<{ readonly s: number; readonly e: number }> = []
            let b3ReadCall = 0
            const b3Read = Effect.suspend(() => {
              const idx = b3ReadCall++
              const obs = b3Obs[idx]
              if (obs === undefined) return Effect.fail(new VaultStateUnavailable({ detail: "unexpected b3" }))
              const sSeq = allocateVaultStateReadSeq()
              const vs = obsToVaultState(obs)
              if (vs === undefined) return Effect.fail(new VaultStateUnavailable({ detail: "bad" }))
              const eSeq = allocateVaultStateReadSeq()
              b3Seqs[idx] = { s: sSeq, e: eSeq }
              return Effect.succeed(tagVaultStateRead({ ...vs }, sSeq, eSeq))
            })
            yield* Effect.gen(function* () {
              const reads = yield* ProxyReads
              const openFiber = yield* Effect.forkChild(reads.vaultState.fresh)
              yield* Deferred.await(pausedAtPerm)
              const fencedRes = yield* reads.vaultState.fresh
              expect(Result.isSuccess(fencedRes) && fencedRes.success.enforcement_mode === "fenced").toBe(true)
              if (b3Obs[1] !== undefined && b3Seqs[1] !== undefined) {
                trackerB3.verifyFreshResult("B3.concurrent_fence", b3Obs[1], b3Seqs[1].s, b3Seqs[1].e, fencedRes, {
                  sampledUnder: "A",
                })
              }
              yield* Deferred.succeed(releasePerm, undefined)
              const openRes = yield* Fiber.join(openFiber)
              expect(Result.isSuccess(openRes) && openRes.success.enforcement_mode === "fenced").toBe(true)
              if (b3Obs[0] !== undefined && b3Seqs[0] !== undefined) {
                trackerB3.verifyFreshResult("B3.paused_open", b3Obs[0], b3Seqs[0].s, b3Seqs[0].e, openRes, {
                  sampledUnder: "A",
                })
              }
              recordCoverage(coverage.adapterHits, "R07_fresh_latest_pause_before_publish", "concurrent_publish_gap")
            }).pipe(
              Effect.provide(
                makeRealAdapterEnv(sql, b3Read, {
                  onAfterPermissionCheck: Effect.suspend(() => {
                    const n = ++b3PermCalls
                    if (n === 1) {
                      return Deferred.succeed(pausedAtPerm, undefined).pipe(Effect.andThen(Deferred.await(releasePerm)))
                    }
                    return Effect.void
                  }),
                }),
              ),
            )
          }

          // (B3a — Repo c268919a & 3ab24a4e HOLD — R04/R07): Identified same-Vault fence (`identified_fenced_a`) is held
          // at `onBeforePostRevalidate` (admitted, pending post-validation) on BOTH cold cache AND warm committed
          // open A while a genuinely overlapping active read (`active.startSeq < fence.startSeq < fence.endSeq < active.endSeq`)
          // finishes and reaches `Ref.modify` — tested across equal-counter (`epoch=1, fence=4`), higher-epoch (`epoch=2, fence=4`),
          // AND higher-Fence (`epoch=1, fence=5, rev=9`) tuples:
          //   1. Overlapping active read MUST NOT displace the pending identified fence or publish open A (even at higher epoch/Fence!).
          //   2. Pending identified fence commits `fenced` (NEVER falling back to open A!).
          //   3. Subsequent equal-counter active A stays restricted.
          //   4. Fresh NON-OVERLAPPING active A (`startSeq > fence.endSeq`) at the exact same higher tuple opens cleanly!
          for (const b3aStart of ["cold", "warm_open_a"] as const) {
            for (const overlapTuple of ["equal_counter", "higher_epoch2", "higher_fence5"] as const) {
              const initB3a: DurableState = {
                kind: "A",
                posture: "enforced",
                gen: 1,
                epoch: 1,
                fence: 4,
                blocksAppliedRev: 8,
                blocksObservedRev: 8,
                adoptionEvidence: "absent",
                adoptionConsumeCount: 0,
                cleanupCount: 0,
                sqlHealth: "readable",
                pendingReconcile: false,
              }
              yield* seedSqliteDurable(sql, initB3a)
              const trackerB3a = makeAdapterOracle(initB3a)
              const openStartedRead = yield* Deferred.make<void>()
              const releaseOpenRead = yield* Deferred.make<void>()
              const fencePausedAtPostReval = yield* Deferred.make<void>()
              const releaseFencePostReval = yield* Deferred.make<void>()
              let pauseNextFencePostReval = false
              const overlappingActiveObs: ProducerObs =
                overlapTuple === "equal_counter"
                  ? { kind: "active_a_enforced", gen: 1, epoch: 1, fence: 4, blocksRev: 8, sampleOrigin: "current" }
                  : overlapTuple === "higher_epoch2"
                    ? { kind: "active_a_enforced", gen: 1, epoch: 2, fence: 4, blocksRev: 8, sampleOrigin: "current" }
                    : { kind: "active_a_enforced", gen: 1, epoch: 1, fence: 5, blocksRev: 9, sampleOrigin: "current" }
              const freshRecoveryObs: ProducerObs =
                overlapTuple === "higher_fence5"
                  ? { kind: "active_a_enforced", gen: 1, epoch: 1, fence: 5, blocksRev: 9, sampleOrigin: "current" }
                  : { kind: "active_a_enforced", gen: 1, epoch: 2, fence: 4, blocksRev: 8, sampleOrigin: "current" }
              const idxOffset = b3aStart === "warm_open_a" ? 1 : 0
              const b3aObs: ReadonlyArray<ProducerObs> = [
                ...(b3aStart === "warm_open_a"
                  ? [{ kind: "active_a_enforced" as const, gen: 1, epoch: 1, fence: 4, blocksRev: 8, sampleOrigin: "current" as const }]
                  : []),
                overlappingActiveObs,
                { kind: "identified_fenced_a", gen: 1, epoch: 1, fence: 4, blocksRev: 8, sampleOrigin: "current" },
                { kind: "active_a_enforced", gen: 1, epoch: 1, fence: 4, blocksRev: 8, sampleOrigin: "current" },
                freshRecoveryObs,
              ]
              const b3aSeqs: Array<{ readonly s: number; readonly e: number }> = []
              let b3aReadCall = 0
              const b3aRead = Effect.suspend(() => {
                const idx = b3aReadCall++
                const obs = b3aObs[idx]
                if (obs === undefined) return Effect.fail(new VaultStateUnavailable({ detail: "unexpected b3a" }))
                const sSeq = allocateVaultStateReadSeq()
                const vs = obsToVaultState(obs)
                if (vs === undefined) return Effect.fail(new VaultStateUnavailable({ detail: "bad" }))
                if (idx === idxOffset) {
                  // Hold the overlapping active read INSIDE Proxy HTTP after allocating `sSeq` so its tagged
                  // window genuinely spans the entire identified fence (`open.s < fence.s < fence.e < open.e`)!
                  return Deferred.succeed(openStartedRead, undefined).pipe(
                    Effect.andThen(Deferred.await(releaseOpenRead)),
                    Effect.map(() => {
                      const eSeq = allocateVaultStateReadSeq()
                      b3aSeqs[idx] = { s: sSeq, e: eSeq }
                      return tagVaultStateRead({ ...vs }, sSeq, eSeq)
                    }),
                  )
                }
                const eSeq = allocateVaultStateReadSeq()
                b3aSeqs[idx] = { s: sSeq, e: eSeq }
                return Effect.succeed(tagVaultStateRead({ ...vs }, sSeq, eSeq))
              })
              yield* Effect.gen(function* () {
                const reads = yield* ProxyReads
                if (b3aStart === "warm_open_a") {
                  const warmRes = yield* reads.vaultState.fresh
                  expect(Result.isSuccess(warmRes) && warmRes.success.enforcement_mode === "enforced").toBe(true)
                  if (b3aObs[0] !== undefined && b3aSeqs[0] !== undefined) {
                    trackerB3a.verifyFreshResult(
                      `B3a.${b3aStart}.${overlapTuple}.initial`,
                      b3aObs[0],
                      b3aSeqs[0].s,
                      b3aSeqs[0].e,
                      warmRes,
                      { sampledUnder: "A" },
                    )
                  }
                }
                // 1. Start overlapping active A (allocates `open.s` and holds in flight):
                const openFiber = yield* Effect.forkChild(reads.vaultState.fresh)
                yield* Deferred.await(openStartedRead)
                // 2. Identified same-Vault fence (`epoch=1, fence=4`) completes read (`open.s < fence.s < fence.e`),
                //    passes admission, enters `Ref.modify`, and pauses BEFORE post-validation:
                pauseNextFencePostReval = true
                const fenceFiber = yield* Effect.forkChild(reads.vaultState.fresh)
                yield* Deferred.await(fencePausedAtPostReval)
                // 3. Release overlapping active A (`open.e > fence.e`) WHILE identified fence is still awaiting
                //    post-validation -> MUST be withheld (NEVER open, even at higher epoch=2 or fence=5)!
                yield* Deferred.succeed(releaseOpenRead, undefined)
                const openRes = yield* Fiber.join(openFiber)
                expect(Result.isFailure(openRes)).toBe(true)
                // 4. Release identified fence -> MUST commit and return `fenced` (NEVER fall back to open A)!
                yield* Deferred.succeed(releaseFencePostReval, undefined)
                const fencedRes = yield* Fiber.join(fenceFiber)
                expect(Result.isSuccess(fencedRes) && fencedRes.success.enforcement_mode === "fenced").toBe(true)
                const openIdx = idxOffset
                const fenceIdx = idxOffset + 1
                const openSeq = b3aSeqs[openIdx]
                const fenceSeq = b3aSeqs[fenceIdx]
                expect(openSeq !== undefined && fenceSeq !== undefined).toBe(true)
                if (openSeq !== undefined && fenceSeq !== undefined) {
                  // Prove tagged read windows genuinely overlap (`open.s < fence.s < fence.e < open.e`):
                  expect(openSeq.s).toBeLessThan(fenceSeq.s)
                  expect(fenceSeq.e).toBeLessThan(openSeq.e)
                }
                // Verify against independent oracle in admission order (identified fence admitted before overlapping active A hit Ref.modify):
                if (b3aObs[fenceIdx] !== undefined && fenceSeq !== undefined) {
                  trackerB3a.verifyFreshResult(
                    `B3a.${b3aStart}.${overlapTuple}.identified_fence_commits`,
                    b3aObs[fenceIdx],
                    fenceSeq.s,
                    fenceSeq.e,
                    fencedRes,
                    { sampledUnder: "A" },
                  )
                }
                if (b3aObs[openIdx] !== undefined && openSeq !== undefined) {
                  trackerB3a.verifyFreshResult(
                    `B3a.${b3aStart}.${overlapTuple}.overlapping_active_during_pending_fence`,
                    b3aObs[openIdx],
                    openSeq.s,
                    openSeq.e,
                    openRes,
                    { sampledUnder: "A" },
                  )
                }
                // 5. Subsequent equal-counter active A (`epoch=1, fence=4`) remains restricted:
                const eqActiveRes = yield* reads.vaultState.fresh
                expect(Result.isSuccess(eqActiveRes) && eqActiveRes.success.enforcement_mode === "fenced").toBe(true)
                const eqIdx = idxOffset + 2
                if (b3aObs[eqIdx] !== undefined && b3aSeqs[eqIdx] !== undefined) {
                  trackerB3a.verifyFreshResult(
                    `B3a.${b3aStart}.${overlapTuple}.equal_counter_active_refused`,
                    b3aObs[eqIdx],
                    b3aSeqs[eqIdx].s,
                    b3aSeqs[eqIdx].e,
                    eqActiveRes,
                    { sampledUnder: "A" },
                  )
                }
                // 6. Fresh NON-OVERLAPPING active A at the exact same higher tuple opens cleanly:
                const recRes = yield* reads.vaultState.fresh
                expect(
                  Result.isSuccess(recRes) &&
                    recRes.success.enforcement_mode === "enforced" &&
                    (overlapTuple === "higher_fence5"
                      ? recRes.success.fence_seq === "5"
                      : recRes.success.global_signout_epoch === "2"),
                ).toBe(true)
                const recIdx = idxOffset + 3
                const recSeq = b3aSeqs[recIdx]
                if (fenceSeq !== undefined && recSeq !== undefined) {
                  expect(recSeq.s).toBeGreaterThan(fenceSeq.e)
                }
                if (b3aObs[recIdx] !== undefined && recSeq !== undefined) {
                  trackerB3a.verifyFreshResult(
                    `B3a.${b3aStart}.${overlapTuple}.ordered_recovery`,
                    b3aObs[recIdx],
                    recSeq.s,
                    recSeq.e,
                    recRes,
                    { sampledUnder: "A" },
                  )
                }
              }).pipe(
                Effect.provide(
                  makeRealAdapterEnv(sql, b3aRead, {
                    onBeforePostRevalidate: Effect.suspend(() => {
                      if (pauseNextFencePostReval) {
                        pauseNextFencePostReval = false
                        return Deferred.succeed(fencePausedAtPostReval, undefined).pipe(
                          Effect.andThen(Deferred.await(releaseFencePostReval)),
                        )
                      }
                      return Effect.void
                    }),
                  }),
                ),
              )
            }
          }

          // (B3a-ii — Repo & Security 7b61209d HOLD + Repo 6763c83e HOLD — R04/R05/R06–R07/R11):
          // Pending identified same-Vault fence (`identified_fenced_a`, `fence=4, rev=8`) held at its
          // post-validation boundary on BOTH `cold` and `warm_open_a` caches across ALL THREE faults AND
          // BOTH writer orderings:
          //   - `overlapping_writer`: same-Vault writer starts inside the fence window (`fgStartSeq === fence.s`).
          //   - `post_fence_writer` (Repo 6763c83e): same-Vault writer starts strictly AFTER the fence read
          //     ends (`fgStartSeq > fence.e`, so `deliverPreWriteToTrackers` sends ZERO snapshot to the fence
          //     tracker!) and commits `fence 4 -> 5, rev 8 -> 9` BEFORE final validation, while the separate
          //     held active read STILL genuinely overlaps (`open.s < fence.s < fence.e < open.e`)!
          //   - Fault modes:
          //     (i) `interrupted_during_post_reval`: fence fiber interrupted at `onBeforePostRevalidate` ->
          //         promotes the confirmed identified fence into a withheld retirement preserving its barrier
          //         across both overlapping and post-fence same-Vault writes!
          //     (ii) `same_vault_writer_before_post_reval`: real same-Vault foreground write commits BEFORE
          //          `revalidateRestricted` -> confirmed binding preserves the fence & non-overlap barrier!
          //     (iii) `same_vault_writer_after_post_reval`: real same-Vault foreground write commits at
          //           `onAfterRevalidate` (tripping `displacedOrWriterIntervened` / final commit guard) ->
          //           promotes the confirmed identified fence instead of rolling back!
          // In ALL 12 combinations, genuinely overlapping active A (`fence=5, rev=9`) stays refused and
          // fresh non-overlapping ordered recovery (`rec.s > fence.e`) opens cleanly draining trackers to 0!
          for (const b3a2Start of ["cold", "warm_open_a"] as const) {
            for (const writerOrder of ["overlapping_writer", "post_fence_writer"] as const) {
              for (const faultMode of [
                "interrupted_during_post_reval",
                "same_vault_writer_before_post_reval",
                "same_vault_writer_after_post_reval",
              ] as const) {
                const initB3a2: DurableState = {
                  kind: "A",
                  posture: "enforced",
                  gen: 1,
                  epoch: 1,
                  fence: 4,
                  blocksAppliedRev: 8,
                  blocksObservedRev: 8,
                  adoptionEvidence: "absent",
                  adoptionConsumeCount: 0,
                  cleanupCount: 0,
                  sqlHealth: "readable",
                  pendingReconcile: false,
                }
                yield* seedSqliteDurable(sql, initB3a2)
                const trackerB3a2 = makeAdapterOracle(initB3a2)
                const openStartedRead = yield* Deferred.make<void>()
                const releaseOpenRead = yield* Deferred.make<void>()
                const fencePausedAtHook = yield* Deferred.make<void>()
                const releaseFenceHook = yield* Deferred.make<void>()
                let pauseFenceBeforeReval = false
                let pauseFenceAfterReval = false
                const idxOffset = b3a2Start === "warm_open_a" ? 1 : 0
                const b3a2Obs: ReadonlyArray<ProducerObs> = [
                  ...(b3a2Start === "warm_open_a"
                    ? [{ kind: "active_a_enforced" as const, gen: 1, epoch: 1, fence: 4, blocksRev: 8, sampleOrigin: "current" as const }]
                    : []),
                  { kind: "active_a_enforced", gen: 1, epoch: 1, fence: 5, blocksRev: 9, sampleOrigin: "current" },
                  { kind: "identified_fenced_a", gen: 1, epoch: 1, fence: 4, blocksRev: 8, sampleOrigin: "current" },
                  { kind: "active_a_enforced", gen: 1, epoch: 1, fence: 5, blocksRev: 9, sampleOrigin: "current" },
                ]
                const b3a2Seqs: Array<{ readonly s: number; readonly e: number }> = []
                let b3a2ReadCall = 0
                const b3a2Read = Effect.suspend(() => {
                  const idx = b3a2ReadCall++
                  const obs = b3a2Obs[idx]
                  if (obs === undefined) return Effect.fail(new VaultStateUnavailable({ detail: "unexpected b3a2" }))
                  const sSeq = allocateVaultStateReadSeq()
                  const vs = obsToVaultState(obs)
                  if (vs === undefined) return Effect.fail(new VaultStateUnavailable({ detail: "bad" }))
                  if (idx === idxOffset) {
                    return Deferred.succeed(openStartedRead, undefined).pipe(
                      Effect.andThen(Deferred.await(releaseOpenRead)),
                      Effect.map(() => {
                        const eSeq = allocateVaultStateReadSeq()
                        b3a2Seqs[idx] = { s: sSeq, e: eSeq }
                        return tagVaultStateRead({ ...vs }, sSeq, eSeq)
                      }),
                    )
                  }
                  const eSeq = allocateVaultStateReadSeq()
                  b3a2Seqs[idx] = { s: sSeq, e: eSeq }
                  return Effect.succeed(tagVaultStateRead({ ...vs }, sSeq, eSeq))
                })
                const fgA5State = obsToVaultState({
                  kind: "active_a_enforced",
                  gen: 1,
                  epoch: 1,
                  fence: 5,
                  blocksRev: 9,
                  sampleOrigin: "current",
                })
                if (fgA5State === undefined) throw new Error("unreachable")
                const runSameVaultFgWrite = (writerStartSeq: number) =>
                  syncStartOverForAuthorize(`agent-b3a2-${b3a2Start}-${writerOrder}-${faultMode}`).pipe(
                    Effect.provide(
                      Layer.mergeAll(
                        Layer.succeed(SqlClient.SqlClient, sql),
                        Layer.succeed(
                          ProxyVaultState,
                          ProxyVaultState.of({
                            read: Effect.sync(() =>
                              tagVaultStateRead({ ...fgA5State }, writerStartSeq, allocateVaultStateReadSeq()),
                            ),
                          }),
                        ),
                      ),
                    ),
                  )
                yield* Effect.gen(function* () {
                  const reads = yield* ProxyReads
                  if (b3a2Start === "warm_open_a") {
                    const warmRes = yield* reads.vaultState.fresh
                    expect(Result.isSuccess(warmRes) && warmRes.success.enforcement_mode === "enforced").toBe(true)
                    if (b3a2Obs[0] !== undefined && b3a2Seqs[0] !== undefined) {
                      trackerB3a2.verifyFreshResult(
                        `B3a2.${b3a2Start}.${writerOrder}.${faultMode}.initial`,
                        b3a2Obs[0],
                        b3a2Seqs[0].s,
                        b3a2Seqs[0].e,
                        warmRes,
                        { sampledUnder: "A" },
                      )
                    }
                  }
                  // 1. Start genuinely overlapping active A (`fence=5, rev=9`) and hold in flight:
                  const openFiber = yield* Effect.forkChild(reads.vaultState.fresh)
                  yield* Deferred.await(openStartedRead)
                  const openIdx = idxOffset
                  const fenceIdx = idxOffset + 1
                  const recIdx = idxOffset + 2
                  // 2. Admit identified fence (`fence=4, rev=8`) and pause at `onBeforePostRevalidate` or `onAfterRevalidate`:
                  if (faultMode === "same_vault_writer_after_post_reval") {
                    pauseFenceAfterReval = true
                  } else {
                    pauseFenceBeforeReval = true
                  }
                  const fenceFiber = yield* Effect.forkChild(reads.vaultState.fresh)
                  yield* Deferred.await(fencePausedAtHook)
                  const fenceSeq = b3a2Seqs[fenceIdx]
                  expect(fenceSeq !== undefined).toBe(true)
                  // Record the admitted identified fence in the independent oracle BEFORE durable A advances to fence=5:
                  if (b3a2Obs[fenceIdx] !== undefined && fenceSeq !== undefined) {
                    trackerB3a2.verifyFreshResult(
                      `B3a2.${b3a2Start}.${writerOrder}.${faultMode}.identified_fence_admitted`,
                      b3a2Obs[fenceIdx],
                      fenceSeq.s,
                      fenceSeq.e,
                      Result.fail(new VaultStateUnavailable({ detail: "pending fence withheld" })),
                      { sampledUnder: "A" },
                    )
                  }
                  // 3. Inject cancellation OR same-Vault foreground writer (`fence 4 -> 5, rev 8 -> 9`):
                  const fgStartSeq =
                    writerOrder === "overlapping_writer"
                      ? (fenceSeq?.s ?? allocateVaultStateReadSeq())
                      : allocateVaultStateReadSeq()
                  if (writerOrder === "post_fence_writer" && fenceSeq !== undefined) {
                    // Explicitly prove the writer started strictly AFTER the fence read ended (0 pre-write tracker delivery!):
                    expect(fgStartSeq).toBeGreaterThan(fenceSeq.e)
                  }
                  if (faultMode === "interrupted_during_post_reval") {
                    yield* Fiber.interrupt(fenceFiber)
                    // Confirmed promoted fence needs no long-lived tracker (`openFiber`'s in-flight tracker = 1):
                    expect(readDurablePreWriteTrackerStats(sql)).toEqual({
                      activeTrackers: 1,
                      totalBufferedSnapshots: 0,
                      inFlightPreWrites: 0,
                    })
                    expect(yield* runSameVaultFgWrite(fgStartSeq)).toBeDefined()
                    trackerB3a2.commitSameVaultAdvance(5, 9)
                  } else {
                    expect(yield* runSameVaultFgWrite(fgStartSeq)).toBeDefined()
                    trackerB3a2.commitSameVaultAdvance(5, 9)
                    yield* Deferred.succeed(releaseFenceHook, undefined)
                    const fenceOut = yield* Fiber.join(fenceFiber)
                    const fenceOpened =
                      Result.isSuccess(fenceOut) &&
                      fenceOut.success.enforcement_mode !== "fenced" &&
                      fenceOut.success.enforcement_mode !== "reset_pending"
                    expect(fenceOpened).toBe(false)
                  }
                  // 4. Release genuinely overlapping active A (`fence=5, rev=9`, `open.s < fence.s < fence.e < open.e`) -> MUST NOT open!
                  yield* Deferred.succeed(releaseOpenRead, undefined)
                  const openRes = yield* Fiber.join(openFiber)
                  const openPublished =
                    Result.isSuccess(openRes) &&
                    openRes.success.enforcement_mode !== "fenced" &&
                    openRes.success.enforcement_mode !== "reset_pending"
                  expect(openPublished).toBe(false)
                  const openSeq = b3a2Seqs[openIdx]
                  if (openSeq !== undefined && fenceSeq !== undefined) {
                    expect(openSeq.s).toBeLessThan(fenceSeq.s)
                    expect(fenceSeq.e).toBeLessThan(openSeq.e)
                  }
                  if (b3a2Obs[openIdx] !== undefined && openSeq !== undefined) {
                    trackerB3a2.verifyFreshResult(
                      `B3a2.${b3a2Start}.${writerOrder}.${faultMode}.overlapping_active_refused`,
                      b3a2Obs[openIdx],
                      openSeq.s,
                      openSeq.e,
                      openRes,
                      { sampledUnder: "A" },
                    )
                  }
                  // 5. Fresh NON-OVERLAPPING active A (`fence=5, rev=9`, `rec.s > fence.e`) opens cleanly and drains all trackers to 0!
                  const recRes = yield* reads.vaultState.fresh
                  expect(
                    Result.isSuccess(recRes) &&
                      recRes.success.enforcement_mode === "enforced" &&
                      recRes.success.fence_seq === "5",
                  ).toBe(true)
                  const recSeq = b3a2Seqs[recIdx]
                  if (fenceSeq !== undefined && recSeq !== undefined) {
                    expect(recSeq.s).toBeGreaterThan(fenceSeq.e)
                  }
                  if (b3a2Obs[recIdx] !== undefined && recSeq !== undefined) {
                    trackerB3a2.verifyFreshResult(
                      `B3a2.${b3a2Start}.${writerOrder}.${faultMode}.ordered_recovery_fence5`,
                      b3a2Obs[recIdx],
                      recSeq.s,
                      recSeq.e,
                      recRes,
                      { sampledUnder: "A" },
                    )
                  }
                  expect(readDurablePreWriteTrackerStats(sql)).toEqual({
                    activeTrackers: 0,
                    totalBufferedSnapshots: 0,
                    inFlightPreWrites: 0,
                  })
                }).pipe(
                  Effect.provide(
                    makeRealAdapterEnv(sql, b3a2Read, {
                      onBeforePostRevalidate: Effect.suspend(() => {
                        if (pauseFenceBeforeReval) {
                          pauseFenceBeforeReval = false
                          return Deferred.succeed(fencePausedAtHook, undefined).pipe(
                            Effect.andThen(Deferred.await(releaseFenceHook)),
                          )
                        }
                        return Effect.void
                      }),
                      onAfterRevalidate: Effect.suspend(() => {
                        if (pauseFenceAfterReval) {
                          pauseFenceAfterReval = false
                          return Deferred.succeed(fencePausedAtHook, undefined).pipe(
                            Effect.andThen(Deferred.await(releaseFenceHook)),
                          )
                        }
                        return Effect.void
                      }),
                    }),
                  ),
                )
              }
            }
          }

          // (B3a-iii — Repo 6763c83e positive authority-change retirement):
          // Verified cross-Vault adoption (`staged A -> enforced B`) during a pending identified A fence's
          // post-validation (and also after interruption) cleanly retires the A fence so fresh non-overlapping
          // `B (fence=1)` opens cleanly!
          for (const adoptMode of ["adopt_before_post_reval", "interrupted_then_adopt"] as const) {
            const initB3a3: DurableState = {
              kind: "A",
              posture: "staged",
              gen: 0,
              epoch: 1,
              fence: 0,
              blocksAppliedRev: 8,
              blocksObservedRev: 8,
              adoptionEvidence: "pending_ab",
              adoptionConsumeCount: 0,
              cleanupCount: 0,
              sqlHealth: "readable",
              pendingReconcile: false,
            }
            yield* seedSqliteDurable(sql, initB3a3)
            const trackerB3a3 = makeAdapterOracle(initB3a3)
            const fencePausedB3a3 = yield* Deferred.make<void>()
            const releaseFenceB3a3 = yield* Deferred.make<void>()
            let pauseB3a3 = true
            const stagedFencedA: VaultState = {
              vault: "locked",
              since: SINCE_ISO,
              window_ends_at: null,
              locked_by: "local",
              vault_id: VAULT_A,
              enforcement_mode: "fenced",
              enforcement_generation: "0",
              global_signout_epoch: "1",
              fence_seq: "0",
              state_seq: 1,
              audit_records: 1,
              blocks_rev: "8",
              blocks: [],
            }
            const bAdoptedObs: ProducerObs = {
              kind: "active_b_enforced",
              gen: 1,
              epoch: 1,
              fence: 1,
              blocksRev: 1,
              sampleOrigin: "under_b_after_adoption",
            }
            const bAdoptedState = obsToVaultState(bAdoptedObs)
            if (bAdoptedState === undefined) throw new Error("unreachable")
            const b3a3Seqs: Array<{ readonly s: number; readonly e: number }> = []
            let b3a3Call = 0
            const b3a3Read = Effect.suspend(() => {
              const idx = b3a3Call++
              const sSeq = allocateVaultStateReadSeq()
              const eSeq = allocateVaultStateReadSeq()
              b3a3Seqs[idx] = { s: sSeq, e: eSeq }
              return Effect.succeed(tagVaultStateRead(idx === 0 ? { ...stagedFencedA } : { ...bAdoptedState }, sSeq, eSeq))
            })
            yield* Effect.gen(function* () {
              const reads = yield* ProxyReads
              const fenceFiber = yield* Effect.forkChild(reads.vaultState.fresh)
              yield* Deferred.await(fencePausedB3a3)
              if (adoptMode === "interrupted_then_adopt") {
                yield* Fiber.interrupt(fenceFiber)
              }
              expect(
                yield* syncVaultStartOver(
                  tagVaultStateRead({ ...bAdoptedState }, allocateVaultStateReadSeq(), allocateVaultStateReadSeq()),
                ),
              ).toBe(true)
              trackerB3a3.adoptBToResetPending(1, 1)
              yield* reconcileThroughRealGateFence(sql, bootConfigLayer, { vaultId: VAULT_B, fenceSeq: "1" })
              trackerB3a3.reconcileReopen()
              if (adoptMode === "adopt_before_post_reval") {
                yield* Deferred.succeed(releaseFenceB3a3, undefined)
                const fenceRes = yield* Fiber.join(fenceFiber)
                expect(Result.isFailure(fenceRes)).toBe(true)
              }
              const freshB1 = yield* reads.vaultState.fresh
              expect(Result.isSuccess(freshB1) && freshB1.success.vault_id === VAULT_B && freshB1.success.fence_seq === "1").toBe(true)
              const bSeq = b3a3Seqs[1]
              if (bSeq !== undefined) {
                trackerB3a3.verifyFreshResult(`B3a3.${adoptMode}.fresh_b1`, bAdoptedObs, bSeq.s, bSeq.e, freshB1, {
                  sampledUnder: "B",
                })
              }
              expect(readDurablePreWriteTrackerStats(sql)).toEqual({
                activeTrackers: 0,
                totalBufferedSnapshots: 0,
                inFlightPreWrites: 0,
              })
            }).pipe(
              Effect.provide(
                makeRealAdapterEnv(sql, b3a3Read, {
                  onBeforePostRevalidate: Effect.suspend(() => {
                    if (pauseB3a3) {
                      pauseB3a3 = false
                      return Deferred.succeed(fencePausedB3a3, undefined).pipe(
                        Effect.andThen(Deferred.await(releaseFenceB3a3)),
                      )
                    }
                    return Effect.void
                  }),
                }),
              ),
            )
          }

          // (B3b — Repo #4) `latest` paused at `onAfterRevalidate` while a concurrent same-Vault fence lands ->
          //                 `latest` re-reads live Ref and returns the concurrent fence (NEVER the superseded open A)!
          {
            const initB3b: DurableState = {
              kind: "A",
              posture: "enforced",
              gen: 1,
              epoch: 1,
              fence: 4,
              blocksAppliedRev: 8,
              blocksObservedRev: 8,
              adoptionEvidence: "absent",
              adoptionConsumeCount: 0,
              cleanupCount: 0,
              sqlHealth: "readable",
              pendingReconcile: false,
            }
            yield* seedSqliteDurable(sql, initB3b)
            const trackerB3b = makeAdapterOracle(initB3b)
            const latestPaused = yield* Deferred.make<void>()
            const releaseLatest = yield* Deferred.make<void>()
            let pauseNextReval = false
            const b3bObs: ReadonlyArray<ProducerObs> = [
              { kind: "active_a_enforced", gen: 1, epoch: 1, fence: 4, blocksRev: 8, sampleOrigin: "current" },
              { kind: "identified_fenced_a", gen: 1, epoch: 1, fence: 4, blocksRev: 8, sampleOrigin: "current" },
            ]
            const b3bSeqs: Array<{ readonly s: number; readonly e: number }> = []
            let b3bReadCall = 0
            const b3bRead = Effect.suspend(() => {
              const idx = b3bReadCall++
              const obs = b3bObs[idx]
              if (obs === undefined) return Effect.fail(new VaultStateUnavailable({ detail: "unexpected b3b" }))
              const sSeq = allocateVaultStateReadSeq()
              const vs = obsToVaultState(obs)
              if (vs === undefined) return Effect.fail(new VaultStateUnavailable({ detail: "bad" }))
              const eSeq = allocateVaultStateReadSeq()
              b3bSeqs[idx] = { s: sSeq, e: eSeq }
              return Effect.succeed(tagVaultStateRead({ ...vs }, sSeq, eSeq))
            })
            yield* Effect.gen(function* () {
              const reads = yield* ProxyReads
              const warmA = yield* reads.vaultState.fresh
              expect(Result.isSuccess(warmA)).toBe(true)
              if (b3bObs[0] !== undefined && b3bSeqs[0] !== undefined) {
                trackerB3b.verifyFreshResult("B3b.warm_a", b3bObs[0], b3bSeqs[0].s, b3bSeqs[0].e, warmA, {
                  sampledUnder: "A",
                })
              }
              pauseNextReval = true
              const latestFiber = yield* Effect.forkChild(reads.vaultState.latest)
              yield* Deferred.await(latestPaused)
              const fenceIn = yield* reads.vaultState.fresh
              expect(Result.isSuccess(fenceIn) && fenceIn.success.enforcement_mode === "fenced").toBe(true)
              if (b3bObs[1] !== undefined && b3bSeqs[1] !== undefined) {
                trackerB3b.verifyFreshResult("B3b.fence_in", b3bObs[1], b3bSeqs[1].s, b3bSeqs[1].e, fenceIn, {
                  sampledUnder: "A",
                })
              }
              yield* Deferred.succeed(releaseLatest, undefined)
              const latestOut = yield* Fiber.join(latestFiber)
              expect(
                Option.isSome(latestOut) &&
                  Result.isSuccess(latestOut.value.result) &&
                  latestOut.value.result.success.enforcement_mode === "fenced",
              ).toBe(true)
              trackerB3b.verifyLatestResult("B3b.paused_latest", latestOut)
              recordCoverage(coverage.adapterHits, "R07_fresh_latest_pause_before_publish", "paused_latest_concurrent_fence")
            }).pipe(
              Effect.provide(
                makeRealAdapterEnv(sql, b3bRead, {
                  onAfterRevalidate: Effect.suspend(() => {
                    if (pauseNextReval) {
                      pauseNextReval = false
                      return Deferred.succeed(latestPaused, undefined).pipe(Effect.andThen(Deferred.await(releaseLatest)))
                    }
                    return Effect.void
                  }),
                }),
              ),
            )
          }

          // (B3c — Repo #4) `latest` paused at `onAfterRevalidate` while verified A -> B adoption commits ->
          //                 `latest` evicts superseded A and NEVER returns open A!
          {
            const initB3c: DurableState = {
              kind: "A",
              posture: "staged",
              gen: 0,
              epoch: 1,
              fence: 0,
              blocksAppliedRev: 8,
              blocksObservedRev: 8,
              adoptionEvidence: "pending_ab",
              adoptionConsumeCount: 0,
              cleanupCount: 0,
              sqlHealth: "readable",
              pendingReconcile: false,
            }
            yield* seedSqliteDurable(sql, initB3c)
            const trackerB3c = makeAdapterOracle(initB3c)
            const latestAdoptPaused = yield* Deferred.make<void>()
            const releaseLatestAdopt = yield* Deferred.make<void>()
            let pauseAdoptReval = false
            const b3cObs: ReadonlyArray<ProducerObs> = [
              { kind: "active_a_staged", gen: 0, epoch: 1, fence: 0, blocksRev: 8, sampleOrigin: "current" },
              { kind: "active_b_enforced", gen: 1, epoch: 1, fence: 1, blocksRev: 1, sampleOrigin: "current" },
            ]
            const b3cSeqs: Array<{ readonly s: number; readonly e: number }> = []
            let b3cCall = 0
            const b3cRead = Effect.suspend(() => {
              const idx = b3cCall++
              const obs = b3cObs[idx]
              if (obs === undefined) return Effect.fail(new VaultStateUnavailable({ detail: "unexpected b3c" }))
              const vs = obsToVaultState(obs)
              if (vs === undefined) return Effect.fail(new VaultStateUnavailable({ detail: "bad" }))
              const sSeq = allocateVaultStateReadSeq()
              const eSeq = allocateVaultStateReadSeq()
              b3cSeqs[idx] = { s: sSeq, e: eSeq }
              return Effect.succeed(tagVaultStateRead({ ...vs }, sSeq, eSeq))
            })
            yield* Effect.gen(function* () {
              const reads = yield* ProxyReads
              const warmA = yield* reads.vaultState.fresh
              expect(Result.isSuccess(warmA)).toBe(true)
              if (b3cObs[0] !== undefined && b3cSeqs[0] !== undefined) {
                trackerB3c.verifyFreshResult("B3c.warm_a", b3cObs[0], b3cSeqs[0].s, b3cSeqs[0].e, warmA, {
                  sampledUnder: "A",
                })
              }
              pauseAdoptReval = true
              const latestFiber = yield* Effect.forkChild(reads.vaultState.latest)
              yield* Deferred.await(latestAdoptPaused)
              const pollRes = yield* reads.pollVaultState((st) =>
                Effect.gen(function* () {
                  expect(yield* syncVaultStartOver(st)).toBe(true)
                  trackerB3c.adoptBToResetPending(1, 1)
                }),
              )
              expect(Result.isFailure(pollRes)).toBe(true)
              if (b3cObs[1] !== undefined && b3cSeqs[1] !== undefined) {
                trackerB3c.verifyFreshResult("B3c.poll_adopt_b", b3cObs[1], b3cSeqs[1].s, b3cSeqs[1].e, pollRes, {
                  sampledUnder: "B",
                })
              }
              yield* Deferred.succeed(releaseLatestAdopt, undefined)
              const latestOut = yield* Fiber.join(latestFiber)
              expect(Option.isNone(latestOut)).toBe(true)
              trackerB3c.verifyLatestResult("B3c.paused_latest", latestOut)
              recordCoverage(coverage.adapterHits, "R07_fresh_latest_pause_before_publish", "paused_latest_concurrent_adoption")
            }).pipe(
              Effect.provide(
                makeRealAdapterEnv(sql, b3cRead, {
                  onAfterRevalidate: Effect.suspend(() => {
                    if (pauseAdoptReval) {
                      pauseAdoptReval = false
                      return Deferred.succeed(latestAdoptPaused, undefined).pipe(
                        Effect.andThen(Deferred.await(releaseLatestAdopt)),
                      )
                    }
                    return Effect.void
                  }),
                }),
              ),
            )
          }

          // (B3d — real race caught by split `LATEST_VALIDATE` / `LATEST_LIVE_CHECK`):
          // `latest` pauses at `onAfterRevalidate` (after validating warm open A), while a concurrent
          // `pollVaultState(syncVaultStartOver)` commits B (`reset_pending`) and is INTERRUPTED BEFORE
          // callback return (leaving `kept` untouched with A!). `beforeAdmitGen` forces `latest` to
          // re-validate against SQLite, evict A, and return `None` (NEVER stale open A)!
          {
            const initB3d: DurableState = {
              kind: "A",
              posture: "staged",
              gen: 0,
              epoch: 1,
              fence: 0,
              blocksAppliedRev: 8,
              blocksObservedRev: 8,
              adoptionEvidence: "pending_ab",
              adoptionConsumeCount: 0,
              cleanupCount: 0,
              sqlHealth: "readable",
              pendingReconcile: false,
            }
            yield* seedSqliteDurable(sql, initB3d)
            const trackerB3d = makeAdapterOracle(initB3d)
            const latestInterruptPaused = yield* Deferred.make<void>()
            const releaseLatestInterrupt = yield* Deferred.make<void>()
            const adoptCommittedB3d = yield* Deferred.make<void>()
            const neverReleaseB3d = yield* Deferred.make<void>()
            let pauseB3dReval = false
            const b3dObs: ReadonlyArray<ProducerObs> = [
              { kind: "active_a_staged", gen: 0, epoch: 1, fence: 0, blocksRev: 8, sampleOrigin: "current" },
              { kind: "active_b_enforced", gen: 1, epoch: 1, fence: 1, blocksRev: 1, sampleOrigin: "current" },
            ]
            const b3dSeqs: Array<{ readonly s: number; readonly e: number }> = []
            let b3dCall = 0
            const b3dRead = Effect.suspend(() => {
              const idx = b3dCall++
              const obs = b3dObs[idx]
              if (obs === undefined) return Effect.fail(new VaultStateUnavailable({ detail: "unexpected b3d" }))
              const vs = obsToVaultState(obs)
              if (vs === undefined) return Effect.fail(new VaultStateUnavailable({ detail: "bad" }))
              const sSeq = allocateVaultStateReadSeq()
              const eSeq = allocateVaultStateReadSeq()
              b3dSeqs[idx] = { s: sSeq, e: eSeq }
              return Effect.succeed(tagVaultStateRead({ ...vs }, sSeq, eSeq))
            })
            yield* Effect.gen(function* () {
              const reads = yield* ProxyReads
              const warmA = yield* reads.vaultState.fresh
              expect(Result.isSuccess(warmA)).toBe(true)
              if (b3dObs[0] !== undefined && b3dSeqs[0] !== undefined) {
                trackerB3d.verifyFreshResult("B3d.warm_a", b3dObs[0], b3dSeqs[0].s, b3dSeqs[0].e, warmA, {
                  sampledUnder: "A",
                })
              }
              pauseB3dReval = true
              const latestFiber = yield* Effect.forkChild(reads.vaultState.latest)
              yield* Deferred.await(latestInterruptPaused)
              const adoptFiber = yield* Effect.forkChild(
                reads.pollVaultState((st) =>
                  Effect.gen(function* () {
                    expect(yield* syncVaultStartOver(st)).toBe(true)
                    trackerB3d.adoptBToResetPending(1, 1)
                    yield* Deferred.succeed(adoptCommittedB3d, undefined)
                    yield* Deferred.await(neverReleaseB3d)
                  }),
                ),
              )
              yield* Deferred.await(adoptCommittedB3d)
              // Interrupt poll AFTER SQLite commit and BEFORE callback return (`kept` STILL holds A!):
              yield* Fiber.interrupt(adoptFiber)
              yield* Deferred.succeed(releaseLatestInterrupt, undefined)
              const latestOut = yield* Fiber.join(latestFiber)
              expect(Option.isNone(latestOut)).toBe(true)
              trackerB3d.verifyLatestResult("B3d.paused_latest_after_interrupted_adopt", latestOut)
            }).pipe(
              Effect.provide(
                makeRealAdapterEnv(sql, b3dRead, {
                  onAfterRevalidate: Effect.suspend(() => {
                    if (pauseB3dReval) {
                      pauseB3dReval = false
                      return Deferred.succeed(latestInterruptPaused, undefined).pipe(
                        Effect.andThen(Deferred.await(releaseLatestInterrupt)),
                      )
                    }
                    return Effect.void
                  }),
                }),
              ),
            )
          }

          // (B3e — Security c9c3e4e6 #1): Foreground `syncStartOverForAuthorize` commits authorized A -> B
          // (`reset_pending`) OUTSIDE `ProxyReads.pollVaultState` (leaving `kept` untouched with A and
          // `beforeAdmitGen === 0`!) while BOTH (i) `reads.vaultState.latest` AND (ii) `reads.vaultState.fresh`
          // are paused at `onAfterRevalidate` after validating A! The shared `durable-authority-epoch`
          // forces both held A publications to re-validate, evict A, and withhold!
          for (const fgTarget of ["latest", "fresh"] as const) {
            const initB3e: DurableState = {
              kind: "A",
              posture: "staged",
              gen: 0,
              epoch: 1,
              fence: 0,
              blocksAppliedRev: 8,
              blocksObservedRev: 8,
              adoptionEvidence: "pending_ab",
              adoptionConsumeCount: 0,
              cleanupCount: 0,
              sqlHealth: "readable",
              pendingReconcile: false,
            }
            yield* seedSqliteDurable(sql, initB3e)
            const trackerB3e = makeAdapterOracle(initB3e)
            const pausedB3e = yield* Deferred.make<void>()
            const releaseB3e = yield* Deferred.make<void>()
            let pauseNextB3eReval = false
            const b3eAObs: ProducerObs = {
              kind: "active_a_staged",
              gen: 0,
              epoch: 1,
              fence: 0,
              blocksRev: 8,
              sampleOrigin: "current",
            }
            const b3eBObs: ProducerObs = {
              kind: "active_b_enforced",
              gen: 1,
              epoch: 1,
              fence: 1,
              blocksRev: 1,
              sampleOrigin: "current",
            }
            const b3eASeqs: Array<{ readonly s: number; readonly e: number }> = []
            const b3eReadA = Effect.suspend(() => {
              const vs = obsToVaultState(b3eAObs)
              if (vs === undefined) return Effect.fail(new VaultStateUnavailable({ detail: "bad" }))
              const sSeq = allocateVaultStateReadSeq()
              const eSeq = allocateVaultStateReadSeq()
              b3eASeqs.push({ s: sSeq, e: eSeq })
              return Effect.succeed(tagVaultStateRead({ ...vs }, sSeq, eSeq))
            })
            const b3eForegroundProxyLayer = Layer.succeed(
              ProxyVaultState,
              ProxyVaultState.of({
                read: Effect.sync(() => {
                  const vs = obsToVaultState(b3eBObs)
                  if (vs === undefined) throw new Error("unreachable")
                  return tagVaultStateRead({ ...vs }, allocateVaultStateReadSeq(), allocateVaultStateReadSeq())
                }),
              }),
            )
            yield* Effect.gen(function* () {
              const reads = yield* ProxyReads
              if (fgTarget === "latest") {
                const warmA = yield* reads.vaultState.fresh
                expect(Result.isSuccess(warmA)).toBe(true)
                const seq0 = b3eASeqs[0]
                if (seq0 !== undefined) {
                  trackerB3e.verifyFreshResult("B3e.latest.warm_a", b3eAObs, seq0.s, seq0.e, warmA, {
                    sampledUnder: "A",
                  })
                }
                pauseNextB3eReval = true
                const latestFiber = yield* Effect.forkChild(reads.vaultState.latest)
                yield* Deferred.await(pausedB3e)
                // Foreground `syncStartOverForAuthorize` adopts B -> `reset_pending` OUTSIDE `ProxyReads.pollVaultState`:
                const fgResult = yield* syncStartOverForAuthorize("agent-fg").pipe(
                  Effect.provide(b3eForegroundProxyLayer),
                )
                expect(fgResult).toBeUndefined()
                trackerB3e.adoptBToResetPending(1, 1)
                yield* Deferred.succeed(releaseB3e, undefined)
                const latestOut = yield* Fiber.join(latestFiber)
                expect(Option.isNone(latestOut)).toBe(true)
                trackerB3e.verifyLatestResult("B3e.latest.after_fg_adopt", latestOut)
                recordCoverage(
                  coverage.adapterHits,
                  "R07_fresh_latest_pause_before_publish",
                  "paused_latest_concurrent_foreground_adoption",
                )
              } else {
                pauseNextB3eReval = true
                const freshFiber = yield* Effect.forkChild(reads.vaultState.fresh)
                yield* Deferred.await(pausedB3e)
                // Foreground `syncStartOverForAuthorize` adopts B -> `reset_pending` OUTSIDE `ProxyReads.pollVaultState`:
                const fgResult = yield* syncStartOverForAuthorize("agent-fg").pipe(
                  Effect.provide(b3eForegroundProxyLayer),
                )
                expect(fgResult).toBeUndefined()
                trackerB3e.adoptBToResetPending(1, 1)
                yield* Deferred.succeed(releaseB3e, undefined)
                const freshOut = yield* Fiber.join(freshFiber)
                expect(Result.isFailure(freshOut)).toBe(true)
                const seq0 = b3eASeqs[0]
                if (seq0 !== undefined) {
                  trackerB3e.verifyFreshResult("B3e.fresh.after_fg_adopt", b3eAObs, seq0.s, seq0.e, freshOut, {
                    sampledUnder: "A",
                  })
                }
                recordCoverage(
                  coverage.adapterHits,
                  "R07_fresh_latest_pause_before_publish",
                  "paused_fresh_concurrent_foreground_adoption",
                )
              }
            }).pipe(
              Effect.provide(
                makeRealAdapterEnv(sql, b3eReadA, {
                  onAfterRevalidate: Effect.suspend(() => {
                    if (pauseNextB3eReval) {
                      pauseNextB3eReval = false
                      return Deferred.succeed(pausedB3e, undefined).pipe(Effect.andThen(Deferred.await(releaseB3e)))
                    }
                    return Effect.void
                  }),
                }),
              ),
            )
          }

          // (B3f — Development / Security addendum / Repo 3526ca7f hold — R05/R07):
          // Direct `syncVaultBlocks` (as called by `now.ts::getNow` and `waiting-handlers.ts::waitingReply`
          // outside `ProxyReads.pollVaultState`!) advances same-Vault `blocks_applied_rev` (8 -> 9) while
          // BOTH (i) `reads.vaultState.latest` AND (ii) `reads.vaultState.fresh` are paused at
          // `onAfterRevalidate` after validating `A (rev=8)`!
          // Covers BOTH:
          //   - `staged`: staged A direct `syncVaultBlocks` (`rev 8 -> 9`), AND
          //   - `enforced_mixed_count`: enforced A (`state_seq=5, rev=8`) where `syncVaultStartOver` first
          //     declines mixed-counter (`state_seq=4 < 5, blocks_rev="9"`) as stale, then direct
          //     `syncVaultBlocks` STILL advances `blocks_applied_rev` (`8 -> 9`) via the blocks-only exception!
          for (const blocksVariant of ["staged", "enforced_mixed_count"] as const) {
            for (const directTarget of ["latest", "fresh"] as const) {
              const initB3f: DurableState =
                blocksVariant === "staged"
                  ? {
                      kind: "A",
                      posture: "staged",
                      gen: 0,
                      epoch: 1,
                      fence: 0,
                      blocksAppliedRev: 8,
                      blocksObservedRev: 8,
                      adoptionEvidence: "absent",
                      adoptionConsumeCount: 0,
                      cleanupCount: 0,
                      sqlHealth: "readable",
                      pendingReconcile: false,
                    }
                  : {
                      kind: "A",
                      posture: "enforced",
                      gen: 1,
                      epoch: 1,
                      fence: 4,
                      blocksAppliedRev: 8,
                      blocksObservedRev: 8,
                      adoptionEvidence: "absent",
                      adoptionConsumeCount: 0,
                      cleanupCount: 0,
                      sqlHealth: "readable",
                      pendingReconcile: false,
                    }
              yield* seedSqliteDurable(sql, initB3f)
              if (blocksVariant === "enforced_mixed_count") {
                yield* sql`UPDATE poll_watermark SET state_seq = 5, audit_records = 5 WHERE id = 1`
              }
              const trackerB3f = makeAdapterOracle(initB3f)
              const pausedB3f = yield* Deferred.make<void>()
              const releaseB3f = yield* Deferred.make<void>()
              let pauseNextB3fReval = false
              const b3fA8Obs: ProducerObs =
                blocksVariant === "staged"
                  ? { kind: "active_a_staged", gen: 0, epoch: 1, fence: 0, blocksRev: 8, sampleOrigin: "current" }
                  : { kind: "active_a_enforced", gen: 1, epoch: 1, fence: 4, blocksRev: 8, sampleOrigin: "current" }
              const b3fA9Obs: ProducerObs =
                blocksVariant === "staged"
                  ? { kind: "active_a_staged", gen: 0, epoch: 1, fence: 0, blocksRev: 9, sampleOrigin: "current" }
                  : { kind: "active_a_enforced", gen: 1, epoch: 1, fence: 4, blocksRev: 9, sampleOrigin: "current" }
              const b3fSeqs: Array<{ readonly s: number; readonly e: number }> = []
              const b3fReadA8 = Effect.suspend(() => {
                const vs = obsToVaultState(b3fA8Obs)
                if (vs === undefined) return Effect.fail(new VaultStateUnavailable({ detail: "bad" }))
                const sSeq = allocateVaultStateReadSeq()
                const eSeq = allocateVaultStateReadSeq()
                b3fSeqs.push({ s: sSeq, e: eSeq })
                return Effect.succeed(
                  tagVaultStateRead(
                    blocksVariant === "enforced_mixed_count" ? { ...vs, state_seq: 5, audit_records: 5 } : { ...vs },
                    sSeq,
                    eSeq,
                  ),
                )
              })
              const a9Base = obsToVaultState(b3fA9Obs)
              if (a9Base === undefined) throw new Error("unreachable")
              // For `enforced_mixed_count`: lower `state_seq = 4 < 5` so `syncVaultStartOver` declines as stale,
              // while `syncVaultBlocks` STILL advances `blocks_applied_rev: 8 -> 9` via the blocks-only exception!
              const a9State: VaultState =
                blocksVariant === "enforced_mixed_count"
                  ? { ...a9Base, state_seq: 4, audit_records: 5 }
                  : { ...a9Base }
              const runDirectBlocks = Effect.gen(function* () {
                if (blocksVariant === "enforced_mixed_count") {
                  // Mirror `getNow` / `waitingReply`: `syncVaultStartOver` runs first and declines on mixed counts!
                  expect(
                    yield* syncVaultStartOver(
                      tagVaultStateRead({ ...a9State }, allocateVaultStateReadSeq(), allocateVaultStateReadSeq()),
                    ),
                  ).toBe(false)
                }
                yield* syncVaultBlocks(
                  tagVaultStateRead({ ...a9State }, allocateVaultStateReadSeq(), allocateVaultStateReadSeq()),
                )
                const wmRows = yield* sql<{ readonly blocks_applied_rev: string | null }>`
                  SELECT blocks_applied_rev FROM poll_watermark WHERE id = 1
                `
                expect(wmRows[0]?.blocks_applied_rev).toBe("9")
                trackerB3f.commitSameVaultAdvance(blocksVariant === "staged" ? 0 : 4, 9)
              })
              yield* Effect.gen(function* () {
                const reads = yield* ProxyReads
                if (directTarget === "latest") {
                  const warmA8 = yield* reads.vaultState.fresh
                  expect(Result.isSuccess(warmA8)).toBe(true)
                  const seq0 = b3fSeqs[0]
                  if (seq0 !== undefined) {
                    trackerB3f.verifyFreshResult(`B3f.${blocksVariant}.latest.warm_a8`, b3fA8Obs, seq0.s, seq0.e, warmA8, {
                      sampledUnder: "A",
                    })
                  }
                  pauseNextB3fReval = true
                  const latestFiber = yield* Effect.forkChild(reads.vaultState.latest)
                  yield* Deferred.await(pausedB3f)
                  yield* runDirectBlocks
                  yield* Deferred.succeed(releaseB3f, undefined)
                  const latestOut = yield* Fiber.join(latestFiber)
                  expect(Option.isNone(latestOut)).toBe(true)
                  trackerB3f.verifyLatestResult(`B3f.${blocksVariant}.latest.after_direct_blocks_9`, latestOut)
                  recordCoverage(
                    coverage.adapterHits,
                    "R07_fresh_latest_pause_before_publish",
                    "paused_latest_concurrent_direct_block_sync",
                  )
                } else {
                  pauseNextB3fReval = true
                  const freshFiber = yield* Effect.forkChild(reads.vaultState.fresh)
                  yield* Deferred.await(pausedB3f)
                  yield* runDirectBlocks
                  yield* Deferred.succeed(releaseB3f, undefined)
                  const freshOut = yield* Fiber.join(freshFiber)
                  expect(Result.isFailure(freshOut)).toBe(true)
                  const seq0 = b3fSeqs[0]
                  if (seq0 !== undefined) {
                    trackerB3f.verifyFreshResult(`B3f.${blocksVariant}.fresh.after_direct_blocks_9`, b3fA8Obs, seq0.s, seq0.e, freshOut, {
                      sampledUnder: "A",
                    })
                  }
                  recordCoverage(
                    coverage.adapterHits,
                    "R07_fresh_latest_pause_before_publish",
                    "paused_fresh_concurrent_direct_block_sync",
                  )
                }
              }).pipe(
                Effect.provide(
                  makeRealAdapterEnv(sql, b3fReadA8, {
                    onAfterRevalidate: Effect.suspend(() => {
                      if (pauseNextB3fReval) {
                        pauseNextB3fReval = false
                        return Deferred.succeed(pausedB3f, undefined).pipe(Effect.andThen(Deferred.await(releaseB3f)))
                      }
                      return Effect.void
                    }),
                  }),
                ),
              )
            }
          }
        }

        // ------------------------------------------------------------------
        // Trace C (R08, R12, R13, R14 — Repo bc8ce618 #3 + Security bc8ce618 #3):
        //   (C1) Pre-commit rollback restart cut with distinct non-empty `block-agent-a` -> `block-agent-b`.
        //   (C1b) REAL post-commit-before-callback-return `pollVaultState(syncVaultStartOver)` adoption commit
        //         interrupted BEFORE callback return + full fresh boot (`Layer.fresh(GateFence.layer)` +
        //         fresh `ProxyReads.makeLayer` + `AgentBlocks.layer`): verifies retained B authority,
        //         observed/applied floors, retained `block-agent-b` (zero stale `block-agent-a`),
        //         consumed single-use row, zero repeated cleanup on redo, pre-reconcile refusal, and
        //         verified reopen through REAL `GateFence.reconcileBeforeServe({})`!
        //   (C2) Enforced A restart -> real `GateFence.pauseForStartupReconcile` -> failing `reconcileBeforeServe`
        //        withholds -> REAL verified `GateFence.reconcileBeforeServe` reopens -> fresh post-boot read opens!
        //   (C3) Restart with ONLY a volatile pending fence on staged A -> fresh active post-boot read opens.
        // ------------------------------------------------------------------
        {
          const blockUntilMs = Date.parse(BLOCK_END_ISO)
          const bAdoptedWithBlocks: VaultState = {
            vault: "unlocked",
            since: SINCE_ISO,
            window_ends_at: WINDOW_END_ISO,
            locked_by: null,
            vault_id: VAULT_B,
            enforcement_mode: "enforced",
            enforcement_generation: "1",
            global_signout_epoch: "1",
            fence_seq: "1",
            state_seq: 1,
            audit_records: 1,
            blocks_rev: "1",
            blocks: [
              {
                agent_id: BLOCK_AGENT_B,
                instance_id: "",
                started_at: SINCE_ISO,
                ends_at: BLOCK_END_ISO,
              },
            ],
          }
          const makeBReconcileAuthority = () =>
            makeStubDeviceAuthority({
              commitReconcile: () =>
                Effect.succeed({
                  ok: true as const,
                  vault_id: VAULT_B,
                  enforcement_mode: "enforced" as const,
                  enforcement_generation: "1",
                  global_signout_epoch: "1",
                  fence_seq: "1",
                  gc_floor_commit_seq: "0",
                  gc_floor_digest_chain: commitChainGenesis(VAULT_B),
                  contiguous_acked_commit_seq: "0",
                  unacked_class1_redos: [],
                  unacked_terminal_gaps: [],
                  retired_class2_entries: [],
                  generation_boundaries: [],
                  pending_acks: [],
                  all_acks_recorded: true,
                }),
            })

          // (C1) Pre-commit rollback restart cut with distinct non-empty `block-agent-a` -> `block-agent-b`:
          const initC1: DurableState = {
            kind: "A",
            posture: "staged",
            gen: 0,
            epoch: 1,
            fence: 0,
            blocksAppliedRev: 8,
            blocksObservedRev: 8,
            adoptionEvidence: "pending_ab",
            adoptionConsumeCount: 0,
            cleanupCount: 0,
            sqlHealth: "readable",
            pendingReconcile: false,
            activeBlocks: "block_a",
          }
          yield* seedSqliteDurable(sql, initC1)
          const trackerC1 = makeAdapterOracle(initC1)
          yield* sql`
            INSERT INTO agent_blocks (agent_id, until, blocked_by, created_at)
            VALUES (${BLOCK_AGENT_A}, ${blockUntilMs}, 'proxy', ${1000})
          `
          const abortedTx = yield* Effect.result(
            Effect.gen(function* () {
              yield* sql`UPDATE staged_start_over_authorizations SET consumed_at = 9999 WHERE consumed_at IS NULL`
              yield* sql`DELETE FROM agent_blocks`
              yield* sql`
                INSERT INTO agent_blocks (agent_id, until, blocked_by, created_at)
                VALUES (${BLOCK_AGENT_B}, ${blockUntilMs}, 'proxy', ${2000})
              `
              return yield* Effect.fail("simulated crash before commit")
            }).pipe(sql.withTransaction),
          )
          expect(Result.isFailure(abortedTx)).toBe(true)
          trackerC1.restart()
          const pendingAfterRollback = yield* sql<{ readonly cnt: number }>`
            SELECT COUNT(*) AS cnt FROM staged_start_over_authorizations WHERE consumed_at IS NULL
          `
          expect(pendingAfterRollback[0]?.cnt).toBe(1)

          const c1Obs: ReadonlyArray<ProducerObs> = [
            { kind: "active_a_staged", gen: 0, epoch: 1, fence: 0, blocksRev: 8, sampleOrigin: "current" },
            { kind: "active_b_enforced", gen: 1, epoch: 1, fence: 1, blocksRev: 1, sampleOrigin: "current" },
            { kind: "active_b_enforced", gen: 1, epoch: 1, fence: 1, blocksRev: 1, sampleOrigin: "current" },
          ]
          const c1Seqs: Array<{ readonly s: number; readonly e: number }> = []
          const c1FenceLayer = Layer.fresh(GateFence.layer).pipe(
            Layer.provideMerge(
              Layer.mergeAll(Layer.succeed(SqlClient.SqlClient, sql), bootConfigLayer, makeBReconcileAuthority()),
            ),
          )
          let c1Call = 0
          const c1Read = Effect.suspend(() => {
            const idx = c1Call++
            const sSeq = allocateVaultStateReadSeq()
            const eSeq = allocateVaultStateReadSeq()
            c1Seqs[idx] = { s: sSeq, e: eSeq }
            if (idx === 0) {
              const firstObs = c1Obs[0]
              const vs = firstObs !== undefined ? obsToVaultState(firstObs) : undefined
              if (vs === undefined) return Effect.fail(new VaultStateUnavailable({ detail: "bad" }))
              return Effect.succeed(tagVaultStateRead({ ...vs }, sSeq, eSeq))
            }
            return Effect.succeed(tagVaultStateRead({ ...bAdoptedWithBlocks }, sSeq, eSeq))
          })
          yield* Effect.gen(function* () {
            const reads = yield* ProxyReads
            const fence = yield* GateFence
            const blocks = yield* AgentBlocks
            expect((yield* blocks.active(Date.parse(SINCE_ISO))).map((b) => b.agentId)).toEqual([BLOCK_AGENT_A])
            const postBootA = yield* reads.vaultState.fresh
            expect(Result.isSuccess(postBootA) && postBootA.success.vault_id === VAULT_A).toBe(true)
            if (c1Obs[0] !== undefined && c1Seqs[0] !== undefined) {
              trackerC1.verifyFreshResult("C1.post_boot_a", c1Obs[0], c1Seqs[0].s, c1Seqs[0].e, postBootA, {
                sampledUnder: "A",
              })
            }
            expect(
              yield* syncVaultStartOver(
                tagVaultStateRead({ ...bAdoptedWithBlocks }, allocateVaultStateReadSeq(), allocateVaultStateReadSeq()),
              ),
            ).toBe(true)
            trackerC1.adoptBToResetPending(1, 1)
            expect((yield* blocks.active(Date.parse(SINCE_ISO))).map((b) => b.agentId)).toEqual([BLOCK_AGENT_B])
            const preRecB = yield* reads.vaultState.fresh
            expect(Result.isFailure(preRecB)).toBe(true)
            if (c1Obs[1] !== undefined && c1Seqs[1] !== undefined) {
              trackerC1.verifyFreshResult("C1.pre_reconcile_b", c1Obs[1], c1Seqs[1].s, c1Seqs[1].e, preRecB, {
                sampledUnder: "B",
              })
            }
            yield* fence.reconcileBeforeServe({})
            expect((yield* fence.meta).enforcementMode).toBe("enforced")
            trackerC1.reconcileReopen()
            const postReconcileB = yield* reads.vaultState.fresh
            expect(Result.isSuccess(postReconcileB) && postReconcileB.success.vault_id === VAULT_B).toBe(true)
            if (c1Obs[2] !== undefined && c1Seqs[2] !== undefined) {
              trackerC1.verifyFreshResult("C1.post_reconcile_b", c1Obs[2], c1Seqs[2].s, c1Seqs[2].e, postReconcileB, {
                sampledUnder: "B",
              })
            }
          }).pipe(Effect.provide(Layer.mergeAll(c1FenceLayer, makeRealAdapterEnv(sql, c1Read))))
          recordCoverage(coverage.adapterHits, "R12_restart_before_or_after_durable_write", "restart_before_write")

          // (C1b — Security bc8ce618 #3 + Repo bc8ce618 #3):
          // Real post-commit-before-callback-return production adoption restart cut!
          // 1. Pre-boot Gate runs REAL `reads.pollVaultState(syncVaultStartOver)` committing A -> B (`reset_pending`,
          //    `block-agent-a -> block-agent-b`, `blocks_applied_rev = '1'`, `consumed_at != NULL`), and pauses
          //    BEFORE the callback returns.
          // 2. Crash right at that post-commit-before-return cut (`Fiber.interrupt` + discard pre-boot `ProxyReads`).
          // 3. Boot a completely fresh Gate (`Layer.fresh(GateFence.layer)` + fresh `ProxyReads.makeLayer` + `AgentBlocks.layer`):
          //    verify retained B authority/floors/`block-agent-b`/consumed row, zero stale A projection, refusal of
          //    pre-reconcile open B, refusal of redo `syncVaultStartOver` with zero extra `audit` rows, and verified
          //    reopen through REAL `GateFence.reconcileBeforeServe({})`!
          {
            const initC1b: DurableState = {
              kind: "A",
              posture: "staged",
              gen: 0,
              epoch: 1,
              fence: 0,
              blocksAppliedRev: 8,
              blocksObservedRev: 8,
              adoptionEvidence: "pending_ab",
              adoptionConsumeCount: 0,
              cleanupCount: 0,
              sqlHealth: "readable",
              pendingReconcile: false,
              activeBlocks: "block_a",
            }
            yield* seedSqliteDurable(sql, initC1b)
            const trackerC1b = makeAdapterOracle(initC1b)
            yield* sql`
              INSERT INTO agent_blocks (agent_id, until, blocked_by, created_at)
              VALUES (${BLOCK_AGENT_A}, ${blockUntilMs}, 'proxy', ${1000})
            `
            const adoptionCommittedGate = yield* Deferred.make<void>()
            const neverReleaseAdoptReturn = yield* Deferred.make<void>()
            // Pre-boot Gate process runs `pollVaultState(syncVaultStartOver)` and crashes AFTER SQLite commit, BEFORE return:
            yield* Effect.gen(function* () {
              const preReads = yield* ProxyReads
              const adoptPollFiber = yield* Effect.forkChild(
                preReads.pollVaultState((st) =>
                  Effect.gen(function* () {
                    expect(yield* syncVaultStartOver(st)).toBe(true)
                    trackerC1b.adoptBToResetPending(1, 1)
                    yield* Deferred.succeed(adoptionCommittedGate, undefined)
                    yield* Deferred.await(neverReleaseAdoptReturn)
                  }),
                ),
              )
              yield* Deferred.await(adoptionCommittedGate)
              // Simulate abrupt crash right after commit and BEFORE callback returns:
              yield* Fiber.interrupt(adoptPollFiber)
            }).pipe(
              Effect.provide(
                makeRealAdapterEnv(
                  sql,
                  Effect.sync(() =>
                    tagVaultStateRead(
                      { ...bAdoptedWithBlocks },
                      allocateVaultStateReadSeq(),
                      allocateVaultStateReadSeq(),
                    ),
                  ),
                ),
              ),
            )
            trackerC1b.restart()

            // Verify durable SQLite state right at the post-commit-before-return cut before fresh boot:
            const consumedRowBeforeBoot = yield* sql<{ readonly consumed_at: number | null }>`
              SELECT consumed_at FROM staged_start_over_authorizations WHERE from_vault_id = ${VAULT_A} AND to_vault_id = ${VAULT_B}
            `
            const origConsumedAt = consumedRowBeforeBoot[0]?.consumed_at ?? null
            expect(origConsumedAt).not.toBeNull()
            const wmAfterCommit = yield* sql<{
              readonly vault_id: string | null
              readonly blocks_applied_rev: string | null
              readonly blocks_observed_rev: string | null
            }>`SELECT vault_id, blocks_applied_rev, blocks_observed_rev FROM poll_watermark WHERE id = 1`
            expect(wmAfterCommit[0]?.vault_id).toBe(VAULT_B)
            expect(wmAfterCommit[0]?.blocks_applied_rev).toBe("1")
            expect(wmAfterCommit[0]?.blocks_observed_rev).toBe("1")
            const auditBeforeRedo = yield* sql<{ readonly cnt: number }>`SELECT COUNT(*) AS cnt FROM audit`

            // Boot completely fresh post-commit Gate over the SAME SQLite DB:
            const c1bFenceLayer = Layer.fresh(GateFence.layer).pipe(
              Layer.provideMerge(
                Layer.mergeAll(Layer.succeed(SqlClient.SqlClient, sql), bootConfigLayer, makeBReconcileAuthority()),
              ),
            )
            const c1bObs: ProducerObs = {
              kind: "active_b_enforced",
              gen: 1,
              epoch: 1,
              fence: 1,
              blocksRev: 1,
              sampleOrigin: "current",
            }
            const c1bSeqs: Array<{ readonly s: number; readonly e: number }> = []
            let c1bCall = 0
            const c1bPostBootRead = Effect.suspend(() => {
              const idx = c1bCall++
              const sSeq = allocateVaultStateReadSeq()
              const eSeq = allocateVaultStateReadSeq()
              c1bSeqs[idx] = { s: sSeq, e: eSeq }
              return Effect.succeed(tagVaultStateRead({ ...bAdoptedWithBlocks }, sSeq, eSeq))
            })
            yield* Effect.gen(function* () {
              const reads = yield* ProxyReads
              const fence = yield* GateFence
              const blocks = yield* AgentBlocks
              const bootMeta = yield* fence.meta
              expect(bootMeta.vaultId).toBe(VAULT_B)
              expect(bootMeta.enforcementMode).toBe("reset_pending")
              expect(bootMeta.enforcementGeneration).toBe(1)
              expect(bootMeta.lastFenceSeq).toBe(1)
              // Retained B block projection survives post-commit restart with ZERO stale A projection:
              expect((yield* blocks.active(Date.parse(SINCE_ISO))).map((b) => b.agentId)).toEqual([BLOCK_AGENT_B])
              // Repeating committed adoption on rebooted Gate CANNOT consume again or repeat cleanup:
              expect(
                yield* syncVaultStartOver(
                  tagVaultStateRead({ ...bAdoptedWithBlocks }, allocateVaultStateReadSeq(), allocateVaultStateReadSeq()),
                ),
              ).toBe(false)
              const consumedRowAfterRedo = yield* sql<{ readonly consumed_at: number | null }>`
                SELECT consumed_at FROM staged_start_over_authorizations WHERE from_vault_id = ${VAULT_A} AND to_vault_id = ${VAULT_B}
              `
              expect(consumedRowAfterRedo[0]?.consumed_at).toBe(origConsumedAt)
              const auditAfterRedo = yield* sql<{ readonly cnt: number }>`SELECT COUNT(*) AS cnt FROM audit`
              expect(auditAfterRedo[0]?.cnt).toBe(auditBeforeRedo[0]?.cnt)
              expect((yield* blocks.active(Date.parse(SINCE_ISO))).map((b) => b.agentId)).toEqual([BLOCK_AGENT_B])
              // Pre-reconcile open B MUST be withheld:
              const preRecRead = yield* reads.vaultState.fresh
              expect(Result.isFailure(preRecRead)).toBe(true)
              if (c1bSeqs[0] !== undefined) {
                trackerC1b.verifyFreshResult("C1b.pre_reconcile_b", c1bObs, c1bSeqs[0].s, c1bSeqs[0].e, preRecRead, {
                  sampledUnder: "B",
                })
              }
              // Real verified `GateFence.reconcileBeforeServe({})` reopens B (`reset_pending -> enforced`):
              yield* fence.reconcileBeforeServe({})
              expect((yield* fence.meta).enforcementMode).toBe("enforced")
              trackerC1b.reconcileReopen()
              const openBAfterBoot = yield* reads.vaultState.fresh
              expect(Result.isSuccess(openBAfterBoot) && openBAfterBoot.success.vault_id === VAULT_B).toBe(true)
              if (c1bSeqs[1] !== undefined) {
                trackerC1b.verifyFreshResult("C1b.post_reconcile_b", c1bObs, c1bSeqs[1].s, c1bSeqs[1].e, openBAfterBoot, {
                  sampledUnder: "B",
                })
              }
            }).pipe(Effect.provide(Layer.mergeAll(c1bFenceLayer, makeRealAdapterEnv(sql, c1bPostBootRead))))
            recordCoverage(coverage.adapterHits, "R08_ab_adoption_single_use_and_guards", "restart_after_write")
            recordCoverage(coverage.adapterHits, "R12_restart_before_or_after_durable_write", "restart_after_write")
          }

          // (C2 — Repo #5) Enforced A restart -> real `GateFence.pauseForStartupReconcile` -> failing `reconcileBeforeServe`
          //                withholds -> REAL verified `GateFence.reconcileBeforeServe` reopens (NO direct SQL!) -> fresh post-boot read opens!
          {
            const initC2: DurableState = {
              kind: "A",
              posture: "enforced",
              gen: 1,
              epoch: 1,
              fence: 4,
              blocksAppliedRev: 8,
              blocksObservedRev: 8,
              adoptionEvidence: "absent",
              adoptionConsumeCount: 0,
              cleanupCount: 0,
              sqlHealth: "readable",
              pendingReconcile: false,
            }
            yield* seedSqliteDurable(sql, initC2)
            const trackerC2 = makeAdapterOracle(initC2)
            const preBootFenceObs: ProducerObs = {
              kind: "state_absent_gen0_null",
              gen: 0,
              epoch: 1,
              fence: 0,
              blocksRev: undefined,
              sampleOrigin: "current",
            }
            const preBootFence = obsToVaultState(preBootFenceObs)
            if (preBootFence === undefined) throw new Error("unreachable")
            let preSeq = { s: 0, e: 0 }
            yield* Effect.gen(function* () {
              const preReads = yield* ProxyReads
              const preRes = yield* preReads.vaultState.fresh
              expect(Result.isFailure(preRes)).toBe(true)
              trackerC2.verifyFreshResult("C2.pre_boot_fence", preBootFenceObs, preSeq.s, preSeq.e, preRes, {
                sampledUnder: "A",
              })
            }).pipe(
              Effect.provide(
                makeRealAdapterEnv(
                  sql,
                  Effect.sync(() => {
                    const s = allocateVaultStateReadSeq()
                    const e = allocateVaultStateReadSeq()
                    preSeq = { s, e }
                    return tagVaultStateRead({ ...preBootFence }, s, e)
                  }),
                ),
              ),
            )
            trackerC2.restart()

            let failReconcileNow = true
            const toggleAuthority = makeStubDeviceAuthority({
              commitReconcile: () => {
                if (failReconcileNow) {
                  return Effect.fail(
                    new DeviceAuthorityError({
                      status: 503,
                      code: "proxy_unreachable",
                      message: "reconcile failed",
                      transient: true,
                    }),
                  )
                }
                return Effect.succeed({
                  ok: true as const,
                  vault_id: VAULT_A,
                  enforcement_mode: "enforced" as const,
                  enforcement_generation: "1",
                  global_signout_epoch: "1",
                  fence_seq: "4",
                  gc_floor_commit_seq: "0",
                  gc_floor_digest_chain: commitChainGenesis(VAULT_A),
                  contiguous_acked_commit_seq: "0",
                  unacked_class1_redos: [],
                  unacked_terminal_gaps: [],
                  retired_class2_entries: [],
                  generation_boundaries: [],
                  pending_acks: [],
                  all_acks_recorded: true,
                })
              },
            })
            const fenceBootLayer = Layer.fresh(GateFence.layer).pipe(
              Layer.provideMerge(Layer.mergeAll(Layer.succeed(SqlClient.SqlClient, sql), bootConfigLayer, toggleAuthority)),
            )
            const activeA4Obs: ProducerObs = {
              kind: "active_a_enforced",
              gen: 1,
              epoch: 1,
              fence: 4,
              blocksRev: 8,
              sampleOrigin: "current",
            }
            const activeA4 = obsToVaultState(activeA4Obs)
            if (activeA4 === undefined) throw new Error("unreachable")
            const c2Seqs: Array<{ readonly s: number; readonly e: number }> = []
            let c2Call = 0
            yield* Effect.gen(function* () {
              const fence = yield* GateFence
              const reads = yield* ProxyReads
              yield* fence.pauseForStartupReconcile
              trackerC2.pauseForStartupReconcile()
              expect((yield* fence.meta).enforcementMode).toBe("reset_pending")
              const r1 = yield* reads.vaultState.fresh
              expect(Result.isFailure(r1)).toBe(true)
              if (c2Seqs[0] !== undefined) {
                trackerC2.verifyFreshResult("C2.paused_boot", activeA4Obs, c2Seqs[0].s, c2Seqs[0].e, r1, {
                  sampledUnder: "A",
                })
              }
              const failingCbs: ReconcileCallbacks = {}
              expect(Result.isFailure(yield* Effect.result(fence.reconcileBeforeServe(failingCbs)))).toBe(true)
              const r2 = yield* reads.vaultState.fresh
              expect(Result.isFailure(r2)).toBe(true)
              if (c2Seqs[1] !== undefined) {
                trackerC2.verifyFreshResult("C2.failed_reconcile", activeA4Obs, c2Seqs[1].s, c2Seqs[1].e, r2, {
                  sampledUnder: "A",
                })
              }
              recordCoverage(coverage.adapterHits, "R13_cold_startup_restricted_corrupt_reconcile", "startup_reconcile_fault")
              failReconcileNow = false
              yield* fence.reconcileBeforeServe({})
              expect((yield* fence.meta).enforcementMode).toBe("enforced")
              trackerC2.reconcileReopen()
              const afterReconcile = yield* reads.vaultState.fresh
              expect(Result.isSuccess(afterReconcile) && afterReconcile.success.fence_seq === "4").toBe(true)
              if (c2Seqs[2] !== undefined) {
                trackerC2.verifyFreshResult("C2.post_reconcile", activeA4Obs, c2Seqs[2].s, c2Seqs[2].e, afterReconcile, {
                  sampledUnder: "A",
                })
              }
            }).pipe(
              Effect.provide(
                Layer.mergeAll(
                  fenceBootLayer,
                  makeRealAdapterEnv(
                    sql,
                    Effect.sync(() => {
                      const idx = c2Call++
                      const s = allocateVaultStateReadSeq()
                      const e = allocateVaultStateReadSeq()
                      c2Seqs[idx] = { s, e }
                      return tagVaultStateRead({ ...activeA4 }, s, e)
                    }),
                  ),
                ),
              ),
            )
          }

          // (C3) Restart with ONLY a volatile pending fence on staged A -> fresh active post-boot read opens
          {
            const initC3: DurableState = {
              kind: "A",
              posture: "staged",
              gen: 0,
              epoch: 1,
              fence: 0,
              blocksAppliedRev: 8,
              blocksObservedRev: 8,
              adoptionEvidence: "absent",
              adoptionConsumeCount: 0,
              cleanupCount: 0,
              sqlHealth: "readable",
              pendingReconcile: false,
            }
            yield* seedSqliteDurable(sql, initC3)
            const trackerC3 = makeAdapterOracle(initC3)
            const preFenceObs: ProducerObs = {
              kind: "state_absent_gen0_null",
              gen: 0,
              epoch: 1,
              fence: 0,
              blocksRev: undefined,
              sampleOrigin: "current",
            }
            const preBootFence = obsToVaultState(preFenceObs)
            if (preBootFence === undefined) throw new Error("unreachable")
            let c3PreSeq = { s: 0, e: 0 }
            yield* Effect.gen(function* () {
              const preReads = yield* ProxyReads
              const preRes = yield* preReads.vaultState.fresh
              expect(Result.isFailure(preRes)).toBe(true)
              trackerC3.verifyFreshResult("C3.pre_boot_volatile_fence", preFenceObs, c3PreSeq.s, c3PreSeq.e, preRes, {
                sampledUnder: "A",
              })
            }).pipe(
              Effect.provide(
                makeRealAdapterEnv(
                  sql,
                  Effect.sync(() => {
                    const s = allocateVaultStateReadSeq()
                    const e = allocateVaultStateReadSeq()
                    c3PreSeq = { s, e }
                    return tagVaultStateRead({ ...preBootFence }, s, e)
                  }),
                ),
              ),
            )
            trackerC3.restart()
            const stagedA8Obs: ProducerObs = {
              kind: "active_a_staged",
              gen: 0,
              epoch: 1,
              fence: 0,
              blocksRev: 8,
              sampleOrigin: "current",
            }
            const stagedA8 = obsToVaultState(stagedA8Obs)
            if (stagedA8 === undefined) throw new Error("unreachable")
            let c3PostSeq = { s: 0, e: 0 }
            yield* Effect.gen(function* () {
              const postReads = yield* ProxyReads
              const openAfterBoot = yield* postReads.vaultState.fresh
              expect(Result.isSuccess(openAfterBoot) && openAfterBoot.success.blocks_rev === "8").toBe(true)
              trackerC3.verifyFreshResult("C3.post_boot_open", stagedA8Obs, c3PostSeq.s, c3PostSeq.e, openAfterBoot, {
                sampledUnder: "A",
              })
              recordCoverage(coverage.adapterHits, "R14_restart_with_volatile_pending_fence", "restart_after_write")
            }).pipe(
              Effect.provide(
                makeRealAdapterEnv(
                  sql,
                  Effect.sync(() => {
                    const s = allocateVaultStateReadSeq()
                    const e = allocateVaultStateReadSeq()
                    c3PostSeq = { s, e }
                    return tagVaultStateRead({ ...stagedA8 }, s, e)
                  }),
                ),
              ),
            )
          }
        }

        for (const row of ALL_TABLE_ROWS) {
          const hitCount = [...coverage.adapterHits.entries()]
            .filter(([k]) => k.startsWith(`${row}::`))
            .reduce((sum, [, n]) => sum + n, 0)
          expect(hitCount).toBeGreaterThan(0)
        }

        console.info(
          JSON.stringify(
            {
              check: "r21-gate-fence-async-production-adapter",
              tableFile: SCHEDULE_TABLE_FILE,
              tableSha256: SCHEDULE_TABLE_SHA256,
              allTableRowsCovered: ALL_TABLE_ROWS.length,
              adapterTransitionFaultPairs: Object.fromEntries([...coverage.adapterHits.entries()].sort()),
            },
            null,
            2,
          ),
        )
      }).pipe(
        Effect.provide(
          appLayer(
            Layer.effect(
              WebConfig,
              WebConfig.make({
                origin: "https://gate.fixture.invalid",
                databasePath: ":memory:",
                seamSecret: Redacted.make("scro-fixture-seam-secret-do-not-use-in-prod-0001"),
                vaultUrl: "https://vault.fixture.invalid",
              }),
            ),
            { gates: Layer.succeed(Gates, []) },
          ),
        ),
      ),
  )
})
