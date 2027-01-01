/**
 * Start-over cleanup: when the vault starts over
 * (every passkey lost and `state.json` rebuilt), the gate process ends every
 * live grant, every pending approval and every unused approved approval from
 * the old vault so nothing signed by the lost passkeys stays in force.
 *
 * Detection runs on the vault state read (`proxy/docs/seam.md` §7):
 * - `vault === "uninitialized"` (the vault was wiped and waits for setup);
 * - `vault_id` (SHA-256 hex of `vault_check`) changed from the last recorded
 *   vault; or
 * - fallback for an older proxy without `vault_id`: `locked_by === "setup"`
 *   after a vault whose `state_seq` or `audit_records` was already past 1.
 */
import { groupBlockTarget, groupOf } from "@scro/core"
import { Clock, Context, Effect, Option, Result, Schema } from "effect"
import { SqlClient, SqlSchema } from "effect/sql"
import { Audit } from "../audit"
import { GrantBundles } from "../bundles/store"
import { readAdmissionKeyFile, WebConfig } from "../config"
import { commitChainGenesis, isD0, isDPlus, isHex64 } from "../device-proof"
import {
  bumpDurableAuthorityGen,
  type DurableAuthoritySnapshot,
  markDurableAdoptionClearInTx,
  readDurableAuthorityEpoch,
  recordDurablePreWriteSnapshotInTx,
  withDurableAuthorityWrite,
} from "../durable-authority-epoch"
import { type DeviceAuthorityError, type FenceError, GateFence, type RetainedStagedFenceHelpers } from "../fence"
import { pauseBackgroundIngest, resumeBackgroundIngest } from "../notify/ingest-pause"
import { everyGate } from "../gate-registry"
import { setGateHealthState } from "../health"
import type { CommitReconcileResponse } from "../proxy-devices"
import {
  allocateVaultStateReadSeq,
  isValidEstablishedVersionedState,
  parseUint64Decimal,
  ProxyVaultState,
  tagVaultStateRead,
  type VaultState,
  type VaultStateUnavailable,
  vaultStateReadWindow,
} from "../proxy-vault-state"
import { readLocalMeta } from "../sessions"
import { AgentBlocks, type Block } from "./agent-blocks"
import { endApproved, hasActiveApprovalReservation } from "./approvals"
import { ApprovalSignals } from "./signals"

/** The last vault identity and counts kept in `vault_witness`. */
export interface VaultWitness {
  readonly stateSeq: number
  readonly auditRecords: number
  readonly vaultId: string | null
}

/** Whether `state` shows that the vault started over since `kept`. Pure. */
export const isStartOver = (kept: VaultWitness | undefined, state: VaultState): boolean => {
  if (state.vault === "uninitialized") return true
  if (state.vault_id !== undefined && state.vault_id !== null && kept?.vaultId !== undefined && kept.vaultId !== null) {
    return state.vault_id !== kept.vaultId
  }
  return state.vault === "locked" && state.locked_by === "setup" && kept !== undefined && (kept.stateSeq > 1 || kept.auditRecords > 1)
}

/**
 * Whether an accepted `state` requires start-over cleanup against `kept` and `localMeta`.
 * When `localMeta` is already pinned to enforced `vaultId = B`, suppresses false cleanup on
 * the same Vault (`kept.vaultId === B` or `kept === undefined`), while STILL cleaning up when
 * `vault_witness` still holds a different prior Vault (`kept.vaultId === A !== B`, e.g. when
 * `GateFence` adopted enforced fresh-setup Vault B before `VaultState` polls observed it).
 */
export const shouldEndForStartOver = (
  localMeta: { readonly vaultId: string | null; readonly enforcementGeneration: number },
  kept: VaultWitness | undefined,
  state: VaultState,
): boolean => {
  const samePinnedVault =
    localMeta.vaultId !== null && localMeta.enforcementGeneration >= 1 && state.vault_id === localMeta.vaultId
  const witnessDiffersFromPinned =
    kept !== undefined &&
    kept.vaultId !== null &&
    state.vault_id !== undefined &&
    state.vault_id !== null &&
    kept.vaultId !== state.vault_id
  return samePinnedVault && !witnessDiffersFromPinned ? false : isStartOver(kept, state)
}

const WitnessRow = Schema.Struct({
  state_seq: Schema.Number,
  audit_records: Schema.Number,
  vault_id: Schema.NullOr(Schema.String),
})

/** Reads the single `vault_witness` row, if present. */
export const readVaultWitness = Effect.gen(function* () {
  const sql = yield* SqlClient.SqlClient
  const rows = yield* SqlSchema.findAll({
    Request: Schema.Void,
    Result: WitnessRow,
    execute: () => sql`SELECT state_seq, audit_records, vault_id FROM vault_witness WHERE id = 1`,
  })()
  return rows[0] === undefined
    ? undefined
    : ({ stateSeq: rows[0].state_seq, auditRecords: rows[0].audit_records, vaultId: rows[0].vault_id } satisfies VaultWitness)
})

/**
 * Whether `state` from `/v1/vault-state` conflicts with Gate's durable R21
 * posture, generation, sign-out epoch, Fence sequence, or pinned enforced
 * Vault identity (`gate_meta.vault_id` at `enforcement_generation >= 1`).
 *
 * Requires a complete enforced local tuple whenever `enforcementMode` is
 * `"enforced"`, `vaultId` is set, or `enforcementGeneration >= 1` — never
 * falling back to the legacy path on incomplete or malformed durable state.
 */
export const conflictsWithPinnedEnforcedVault = (
  meta: {
    readonly vaultId: string | null
    readonly enforcementGeneration: number
    readonly enforcementMode?: string
    readonly globalSignoutEpoch?: number
    readonly lastFenceSeq?: number
    readonly pendingReconcileVaultId?: string | null
    readonly pendingReconcileGeneration?: number
  },
  state: VaultState,
): boolean => {
  if (
    meta.enforcementMode === "reset_pending" ||
    meta.enforcementMode === "fenced" ||
    (meta.pendingReconcileVaultId !== undefined && meta.pendingReconcileVaultId !== null) ||
    (meta.pendingReconcileGeneration !== undefined &&
      (!Number.isSafeInteger(meta.pendingReconcileGeneration) || meta.pendingReconcileGeneration !== 0)) ||
    !Number.isSafeInteger(meta.enforcementGeneration) ||
    meta.enforcementGeneration < 0 ||
    (meta.lastFenceSeq !== undefined && (!Number.isSafeInteger(meta.lastFenceSeq) || meta.lastFenceSeq < 0)) ||
    (meta.globalSignoutEpoch !== undefined && (!Number.isSafeInteger(meta.globalSignoutEpoch) || meta.globalSignoutEpoch < 0))
  ) {
    return true
  }
  const isBoundStaged =
    meta.vaultId !== null &&
    VaultIdHex.test(meta.vaultId) &&
    meta.enforcementMode === "staged" &&
    meta.enforcementGeneration === 0 &&
    (meta.globalSignoutEpoch === undefined || (Number.isSafeInteger(meta.globalSignoutEpoch) && meta.globalSignoutEpoch >= 1)) &&
    (meta.lastFenceSeq === undefined || (Number.isSafeInteger(meta.lastFenceSeq) && meta.lastFenceSeq >= 1))
  if (isBoundStaged) {
    if (state.enforcement_mode === "reset_pending" || state.enforcement_mode === "fenced") {
      return true
    }
    if (state.vault_id === meta.vaultId) {
      if (state.enforcement_mode !== "staged" || state.enforcement_generation !== "0") {
        return true
      }
      if (state.global_signout_epoch !== undefined && meta.globalSignoutEpoch !== undefined) {
        const replyEpoch = Number(state.global_signout_epoch)
        if (!Number.isSafeInteger(replyEpoch) || replyEpoch < meta.globalSignoutEpoch) return true
      }
      if (state.fence_seq !== undefined && meta.lastFenceSeq !== undefined) {
        const replyFenceSeq = Number(state.fence_seq)
        if (!Number.isSafeInteger(replyFenceSeq) || replyFenceSeq < meta.lastFenceSeq) return true
      }
    }
    return false
  }
  const hasEnforcedState =
    meta.enforcementMode === "enforced" || meta.vaultId !== null || meta.enforcementGeneration >= 1
  if (!hasEnforcedState) {
    return state.enforcement_mode === "reset_pending" || state.enforcement_mode === "fenced"
  }
  // Incomplete enforced tuple (e.g. `enforcement_mode = 'enforced'` with null vault_id, gen < 1, or epoch < 1) fails closed.
  if (
    meta.enforcementMode !== "enforced" ||
    meta.vaultId === null ||
    meta.vaultId.length === 0 ||
    meta.enforcementGeneration < 1 ||
    meta.globalSignoutEpoch === undefined ||
    !Number.isSafeInteger(meta.globalSignoutEpoch) ||
    meta.globalSignoutEpoch < 1
  ) {
    return true
  }
  if (state.vault === "uninitialized") return true
  if (state.vault_id !== meta.vaultId) return true
  if (state.enforcement_mode !== "enforced") return true
  if (state.enforcement_generation !== String(meta.enforcementGeneration)) return true
  if (state.global_signout_epoch === undefined) return true
  const replyEpoch = Number(state.global_signout_epoch)
  if (!Number.isSafeInteger(replyEpoch) || replyEpoch < 1 || replyEpoch < meta.globalSignoutEpoch) return true
  if (state.fence_seq === undefined) return true
  const replyFenceSeq = Number(state.fence_seq)
  if (!Number.isSafeInteger(replyFenceSeq) || replyFenceSeq < 0) return true
  if (meta.lastFenceSeq !== undefined && replyFenceSeq < meta.lastFenceSeq) return true
  return false
}

const PollWatermarkRow = Schema.Struct({
  vault_id: Schema.NullOr(Schema.String),
  enforcement_generation: Schema.Number,
  legacy_authority_observed: Schema.Number,
  fence_seq: Schema.Number,
  global_signout_epoch: Schema.Number,
  state_seq: Schema.Number,
  audit_records: Schema.Number,
  blocks_applied_fence_seq: Schema.Number,
  blocks_applied_global_signout_epoch: Schema.Number,
  blocks_applied_state_seq: Schema.Number,
  blocks_applied_audit_records: Schema.Number,
  blocks_applied_rev: Schema.NullOr(Schema.String),
  blocks_observed_rev: Schema.NullOr(Schema.String),
  rollback_notified_vault_id: Schema.NullOr(Schema.String),
  rollback_notified_state_seq: Schema.NullOr(Schema.Number),
  rollback_notified_audit_records: Schema.NullOr(Schema.Number),
})

const maxBigInt = (a: bigint | undefined, b: bigint | undefined): bigint | undefined => {
  if (a === undefined) return b
  if (b === undefined) return a
  return a >= b ? a : b
}

type PollChannel = "blocks" | "witness" | "startOver"

type ConcurrentStaleReason = "concurrent_start_seq" | "concurrent_overlap"

const isConfirmableSameVaultState = (state: VaultState): boolean =>
  state.vault === "unlocked" &&
  state.vault_id !== undefined &&
  state.vault_id !== null &&
  state.enforcement_mode !== "fenced" &&
  state.enforcement_mode !== "reset_pending" &&
  state.enforcement_mode !== "uninitialized"

const freezeVaultStateSnapshot = (state: VaultState): VaultState => {
  const copy = structuredClone(state)
  if (copy.blocks !== undefined) {
    for (const b of copy.blocks) Object.freeze(b)
    Object.freeze(copy.blocks)
  }
  if (copy.recent_blocks !== undefined) {
    for (const b of copy.recent_blocks) Object.freeze(b)
    Object.freeze(copy.recent_blocks)
  }
  if (copy.security_changes !== undefined) {
    for (const c of copy.security_changes) Object.freeze(c)
    Object.freeze(copy.security_changes)
  }
  return Object.freeze(copy)
}

const blocksCoveredBy = (
  aBlocks: NonNullable<VaultState["blocks"]>,
  bBlocks: NonNullable<VaultState["blocks"]>,
): boolean => {
  const maxEndsByKey = new Map<string, number>()
  for (const blk of bBlocks) {
    const endsAt = Date.parse(blk.ends_at)
    if (!Number.isFinite(endsAt)) return false
    const key = `${blk.agent_id.toLowerCase()}\0${blk.instance_id}`
    const prev = maxEndsByKey.get(key)
    if (prev === undefined || endsAt > prev) maxEndsByKey.set(key, endsAt)
  }
  for (const blk of aBlocks) {
    const endsAt = Date.parse(blk.ends_at)
    if (!Number.isFinite(endsAt)) return false
    const key = `${blk.agent_id.toLowerCase()}\0${blk.instance_id}`
    const coveredUntil = maxEndsByKey.get(key)
    if (coveredUntil === undefined || coveredUntil < endsAt) return false
  }
  return true
}

export const sameAuthorityForConcurrentWitness = (a: VaultState, b: VaultState): boolean => {
  if (
    !isConfirmableSameVaultState(a) ||
    !isConfirmableSameVaultState(b) ||
    a.vault_id !== b.vault_id ||
    a.enforcement_mode !== b.enforcement_mode ||
    a.enforcement_generation !== b.enforcement_generation ||
    a.global_signout_epoch !== b.global_signout_epoch ||
    a.fence_seq !== b.fence_seq
  ) {
    return false
  }
  if (a.state_seq !== undefined && b.state_seq !== undefined && b.state_seq < a.state_seq) return false
  if (a.audit_records !== undefined && b.audit_records !== undefined && b.audit_records < a.audit_records) return false
  if ((a.blocks_rev === undefined) !== (b.blocks_rev === undefined)) return false
  if (a.blocks_rev !== undefined && b.blocks_rev !== undefined) {
    const revA = parseUint64Decimal(a.blocks_rev)
    const revB = parseUint64Decimal(b.blocks_rev)
    if (revA === undefined || revB === undefined || revB < revA) return false
  } else {
    if ((a.blocks === undefined) !== (b.blocks === undefined)) return false
    if (a.blocks !== undefined && b.blocks !== undefined && !blocksCoveredBy(a.blocks, b.blocks)) return false
  }
  return true
}

const pollTrackerBySql = new WeakMap<
  SqlClient.SqlClient,
  {
    highWaterEndSeq: number
    rollbackObservedEndSeq: number
    /** `undefined` = untouched tracker; `{ vaultId }` = accepted legacy authority (`null` is distinct from untouched). */
    legacyAuthority: { readonly vaultId: string | null } | undefined
    /** Highest completion sequence (`endSeq`) of an accepted legacy authority observation (shared across blocks, witness, and startOver). */
    legacyAuthorityEndSeq: number
    legacyStartSeq: { blocks: number; witnessOrStartOver: number }
    /**
     * Last live `startOver` read that committed `status: "ok"` with no start-over or
     * authority adoption. Written ONLY after `sql.withTransaction` commits, and cleared on
     * any authority transition, adoption, lock, block advance, rollback, or sticky fence.
     */
    lastAcceptedStartOver:
      | {
          readonly startSeq: number
          readonly endSeq: number
          readonly state: VaultState
        }
      | undefined
    /** Monotonic clear generation incremented on every `clearAcceptedStartOver(tracker)` call. */
    witnessClearGen: number
  }
>()

const getReadWindowTracker = (sql: SqlClient.SqlClient) => {
  let tracker = pollTrackerBySql.get(sql)
  if (tracker === undefined) {
    tracker = {
      highWaterEndSeq: 0,
      rollbackObservedEndSeq: 0,
      legacyAuthority: undefined,
      legacyAuthorityEndSeq: 0,
      legacyStartSeq: { blocks: 0, witnessOrStartOver: 0 },
      lastAcceptedStartOver: undefined,
      witnessClearGen: 0,
    }
    pollTrackerBySql.set(sql, tracker)
  }
  return tracker
}

const clearAcceptedStartOver = (tracker: ReturnType<typeof getReadWindowTracker>): void => {
  tracker.lastAcceptedStartOver = undefined
  tracker.witnessClearGen += 1
}

export interface RollbackNotifiedRecord {
  readonly vaultId: string | null
  readonly stateSeq: number | null
  readonly auditRecords: number | null
}

export interface AdoptedPauseMeta {
  readonly vaultId: string
  readonly enforcementMode: "reset_pending"
  readonly enforcementGeneration: number
  readonly pendingReconcileGeneration: number
  readonly verifiedIdentityTransition?: boolean
}

export interface AdoptedStagedMeta {
  readonly vaultId: string
  readonly epoch: number
  readonly fenceSeq: number
  readonly stateSeq: number
  readonly auditRecords: number
  readonly verifiedIdentityTransition?: boolean
}

/** Publishes the paused `reset_pending` health snapshot after an authorized staged-to-enforced adoption commits. */
export const syncAdoptedPauseHealth = (adopted: AdoptedPauseMeta): void => {
  try {
    setGateHealthState(
      {
        vaultId: adopted.vaultId,
        mode: adopted.enforcementMode,
        enforcementGeneration: String(Math.max(adopted.enforcementGeneration, adopted.pendingReconcileGeneration)),
      },
      adopted.verifiedIdentityTransition === true ? { verifiedIdentityTransition: true } : undefined,
    )
  } catch {
    // Keep live monotonic health watermarks intact; sticky `fenced` and stale revisions fail closed.
  }
}

/** Publishes staged health for an adopted successor B without `fenceWitnessHash` until B's fresh live witness is verified. */
export const syncAdoptedStagedHealth = (adopted: AdoptedStagedMeta): void => {
  try {
    setGateHealthState(
      {
        vaultId: adopted.vaultId,
        mode: "staged",
        enforcementGeneration: "0",
      },
      adopted.verifiedIdentityTransition === true ? { verifiedIdentityTransition: true } : undefined,
    )
  } catch {
    // Keep live monotonic health watermarks intact; sticky `fenced` and stale revisions fail closed.
  }
}

export type PollWatermarkDecision =
  | { readonly status: "stale"; readonly enforced: boolean; readonly staleReason?: ConcurrentStaleReason }
  | { readonly status: "ambiguous_transition"; readonly enforced: false }
  | {
      readonly status: "fresh_regressed"
      readonly enforced: true
      readonly highWater: { readonly stateSeq: number; readonly auditRecords: number }
      readonly rollbackNotified: RollbackNotifiedRecord
    }
  | {
      readonly status: "ok"
      readonly enforced: boolean
      readonly advanced: boolean
      readonly canClearRollbackIncident: boolean
      /** True when this tx consumed a single-use `staged_start_over_authorizations` row (`A -> B`); callers MUST apply `state.blocks` atomically in the same tx. */
      readonly consumedStagedTransition?: boolean
      readonly adoptedPauseMeta?: AdoptedPauseMeta
      readonly adoptedStagedMeta?: AdoptedStagedMeta
    }

const VaultIdHex = /^[0-9a-f]{64}$/

/** Error returned by `authorizeStagedStartOver` when Gate state or arguments do not permit authorization. */
export class StagedStartOverError extends Schema.TaggedError<StagedStartOverError>()("StagedStartOverError", {
  code: Schema.Literals([
    "invalid_vault_id",
    "same_vault_id",
    "not_staged_versioned_vault",
    "vault_id_mismatch",
    "already_consumed",
  ]),
  message: Schema.String,
}) {}

const ExistingAuthRow = Schema.Struct({
  id: Schema.Number,
  consumed_at: Schema.NullOr(Schema.Number),
})

/**
 * Records durable, single-use operator authorization in `gate.db` binding the
 * currently accepted versioned staged Vault (`fromVaultId`) to an authorized
 * successor Vault (`toVaultId`), outside the wiped Proxy volume (`proxy/docs/deploy.md` §5).
 *
 * Refuses if Gate is enforced/fenced/reset_pending, if `poll_watermark` does not
 * currently hold versioned staged `fromVaultId`, or if `(fromVaultId, toVaultId)`
 * was already consumed. Replaces any other unconsumed pending authorization for
 * `fromVaultId` so at most one successor is pending at a time.
 */
export const authorizeStagedStartOver = (input: {
  readonly fromVaultId: string
  readonly toVaultId: string
}) =>
  Effect.gen(function* () {
    const fromVaultId = input.fromVaultId.trim().toLowerCase()
    const toVaultId = input.toVaultId.trim().toLowerCase()
    if (!VaultIdHex.test(fromVaultId) || !VaultIdHex.test(toVaultId)) {
      return yield* new StagedStartOverError({
        code: "invalid_vault_id",
        message: "Both fromVaultId and toVaultId must be 64-character lowercase hex SHA-256 vault IDs.",
      })
    }
    if (fromVaultId === toVaultId) {
      return yield* new StagedStartOverError({
        code: "same_vault_id",
        message: "fromVaultId and toVaultId must be distinct.",
      })
    }
    const sql = yield* SqlClient.SqlClient
    const audit = yield* Audit
    const now = yield* Clock.currentTimeMillis
    return yield* Effect.gen(function* () {
      const metaRowsRes = yield* Effect.result(
        sql`
          SELECT vault_id, enforcement_mode, enforcement_generation, global_signout_epoch,
                 last_fence_seq, last_rev_seq, pending_reconcile_vault_id, pending_reconcile_generation,
                 pending_initial_setup_genesis, initial_genesis_fence_witness
          FROM gate_meta WHERE id = 1
        `,
      )
      const metaRowsOpt = Result.isSuccess(metaRowsRes)
        ? Schema.decodeUnknownOption(Schema.Array(DirectGateMetaRow))(metaRowsRes.success)
        : Option.none()
      const gm = Option.isSome(metaRowsOpt) && metaRowsOpt.value.length === 1 ? metaRowsOpt.value[0] : undefined
      if (
        gm === undefined ||
        (gm.enforcement_mode !== "staged" && gm.enforcement_mode !== "uninitialized") ||
        gm.enforcement_generation !== 0 ||
        gm.pending_reconcile_vault_id !== null ||
        gm.pending_reconcile_generation !== 0 ||
        gm.pending_initial_setup_genesis !== 0 ||
        gm.initial_genesis_fence_witness !== null
      ) {
        return yield* new StagedStartOverError({
          code: "not_staged_versioned_vault",
          message: `Gate is not in pre-enforcement staged mode (current mode: ${gm?.enforcement_mode ?? "missing"}, gen: ${gm?.enforcement_generation ?? -1}).`,
        })
      }
      if (gm.vault_id !== null && gm.vault_id !== fromVaultId) {
        return yield* new StagedStartOverError({
          code: "vault_id_mismatch",
          message: `Bound staged Vault ID (${gm.vault_id}) does not match --from (${fromVaultId}).`,
        })
      }
      const wmRows = yield* Schema.decodeUnknownEffect(Schema.Array(PollWatermarkRow))(
        yield* sql`
          SELECT vault_id, enforcement_generation, legacy_authority_observed,
                 fence_seq, global_signout_epoch, state_seq, audit_records,
                 blocks_applied_fence_seq, blocks_applied_global_signout_epoch,
                 blocks_applied_state_seq, blocks_applied_audit_records,
                 blocks_applied_rev, blocks_observed_rev,
                 rollback_notified_vault_id, rollback_notified_state_seq, rollback_notified_audit_records
          FROM poll_watermark WHERE id = 1
        `.pipe(Effect.orDie),
      ).pipe(Effect.orDie)
      const wm = wmRows[0]
      if (
        wm === undefined ||
        wm.enforcement_generation !== 0 ||
        wm.legacy_authority_observed !== 1 ||
        wm.vault_id === null ||
        (wm.blocks_applied_rev === null && wm.blocks_observed_rev === null)
      ) {
        return yield* new StagedStartOverError({
          code: "not_staged_versioned_vault",
          message: "Gate does not currently hold a blocks_rev-versioned staged Vault.",
        })
      }
      if (wm.vault_id !== fromVaultId) {
        return yield* new StagedStartOverError({
          code: "vault_id_mismatch",
          message: `Accepted staged Vault ID (${wm.vault_id}) does not match --from (${fromVaultId}).`,
        })
      }
      const existing = yield* Schema.decodeUnknownEffect(Schema.Array(ExistingAuthRow))(
        yield* sql`
          SELECT id, consumed_at
          FROM staged_start_over_authorizations
          WHERE from_vault_id = ${fromVaultId} AND to_vault_id = ${toVaultId}
        `.pipe(Effect.orDie),
      ).pipe(Effect.orDie)
      if (existing[0] !== undefined) {
        if (existing[0].consumed_at !== null) {
          return yield* new StagedStartOverError({
            code: "already_consumed",
            message: `Staged start-over authorization ${fromVaultId} -> ${toVaultId} was already consumed.`,
          })
        }
        yield* sql`
          UPDATE staged_start_over_authorizations
          SET authorized_at = ${now}
          WHERE id = ${existing[0].id} AND consumed_at IS NULL
        `.pipe(Effect.orDie)
      } else {
        yield* sql`
          DELETE FROM staged_start_over_authorizations
          WHERE from_vault_id = ${fromVaultId} AND consumed_at IS NULL
        `.pipe(Effect.orDie)
        yield* sql`
          INSERT INTO staged_start_over_authorizations (from_vault_id, to_vault_id, authorized_at, consumed_at)
          VALUES (${fromVaultId}, ${toVaultId}, ${now}, NULL)
        `.pipe(Effect.orDie)
      }
      bumpDurableAuthorityGen(sql)
      clearAcceptedStartOver(getReadWindowTracker(sql))
      yield* audit.record({
        kind: "vault.start_over_authorize",
        data: { fromVaultId, toVaultId },
      })
      return { fromVaultId, toVaultId, authorizedAt: now }
    }).pipe(sql.withTransaction, (tx) => withDurableAuthorityWrite(sql, tx), Effect.catchTag("SqlError", Effect.die))
  })

const parseSafeCounter = (raw: string | undefined, allowZero: boolean): number | undefined => {
  if (raw === undefined) return undefined
  if (allowZero ? !isD0(raw) : !isDPlus(raw)) return undefined
  const big = BigInt(raw)
  if (big > BigInt(Number.MAX_SAFE_INTEGER)) return undefined
  return Number(big)
}

const parseStagedAdoptionFields = (state: VaultState) => {
  if (state.enforcement_mode !== "staged") return undefined
  if (state.enforcement_generation !== "0") return undefined
  if (
    state.blocks === undefined ||
    state.blocks_rev === undefined ||
    parseUint64Decimal(state.blocks_rev) === undefined ||
    state.state_seq === undefined ||
    state.audit_records === undefined
  ) {
    return undefined
  }
  const epoch = parseSafeCounter(state.global_signout_epoch, false)
  const fenceSeq = parseSafeCounter(state.fence_seq, false)
  if (epoch === undefined || fenceSeq === undefined) {
    return undefined
  }
  const stateSeq = state.state_seq
  const auditRecords = state.audit_records
  if (!Number.isSafeInteger(stateSeq) || stateSeq < 0 || !Number.isSafeInteger(auditRecords) || auditRecords < 0) {
    return undefined
  }
  return { epoch, fenceSeq, stateSeq, auditRecords }
}

const parseEnforcedAdoptionFields = (state: VaultState) => {
  if (state.enforcement_mode !== "enforced") return undefined
  if (
    state.enforcement_generation === undefined ||
    state.global_signout_epoch === undefined ||
    state.fence_seq === undefined ||
    state.state_seq === undefined ||
    state.audit_records === undefined
  ) {
    return undefined
  }
  const gen = Number(state.enforcement_generation)
  const epoch = Number(state.global_signout_epoch)
  const fenceSeq = Number(state.fence_seq)
  const stateSeq = state.state_seq
  const auditRecords = state.audit_records
  if (
    !Number.isSafeInteger(gen) ||
    gen < 1 ||
    !Number.isSafeInteger(epoch) ||
    epoch < 1 ||
    !Number.isSafeInteger(fenceSeq) ||
    fenceSeq < 1 ||
    !Number.isSafeInteger(stateSeq) ||
    stateSeq < 0 ||
    !Number.isSafeInteger(auditRecords) ||
    auditRecords < 0
  ) {
    return undefined
  }
  return { gen, epoch, fenceSeq, stateSeq, auditRecords }
}

const recordDeferredBlockNarrowing = (
  sql: SqlClient.SqlClient,
  approvalId: string,
  reason: "block" | "instance-block",
  now: number,
) =>
  sql`
    INSERT INTO deferred_block_narrowings (approval_id, reason, recorded_at)
    VALUES (${approvalId}, ${reason}, ${now})
    ON CONFLICT (approval_id) DO UPDATE SET
      reason = CASE
        WHEN deferred_block_narrowings.reason = 'block' OR excluded.reason = 'block' THEN 'block'
        ELSE 'instance-block'
      END,
      recorded_at = excluded.recorded_at
  `.pipe(Effect.asVoid, Effect.orDie)

const recordDeferredBlocksInTx = (blocks: ReadonlyArray<Block>, now: number) =>
  Effect.gen(function* () {
    if (blocks.length === 0) return
    const sql = yield* SqlClient.SqlClient
    yield* everyGate((gate) =>
      Effect.gen(function* () {
        const store = yield* gate.approvals
        const pending = yield* store.listPending
        for (const record of pending) {
          let effectiveReason: "block" | "instance-block" | null = null
          for (const block of blocks) {
            if (block.until <= now) continue
            if (record.agentId.toLowerCase() !== block.agentId.toLowerCase()) continue
            if (block.instanceId === null) {
              effectiveReason = "block"
              break
            }
            if (record.instanceId === block.instanceId) {
              effectiveReason = "instance-block"
            }
          }
          if (effectiveReason !== null && (yield* hasActiveApprovalReservation(sql, record.id))) {
            yield* recordDeferredBlockNarrowing(sql, record.id, effectiveReason, now)
          }
        }
      }),
    )
  })

const blockEpisodeRetentionMs = 4 * 60 * 60 * 1000

const endBlockedInTx = (block: Block, now: number, createdBefore?: number) =>
  Effect.gen(function* () {
    const sql = yield* SqlClient.SqlClient
    const { agentId, instanceId, until } = block
    const targetGroup = groupBlockTarget(instanceId)
    const covers = (record: { readonly agentId: string; readonly instanceId: string | null; readonly createdAt?: number }) =>
      record.agentId.toLowerCase() === agentId &&
      (createdBefore === undefined || record.createdAt === undefined || record.createdAt <= createdBefore) &&
      (instanceId === null ||
        (targetGroup !== undefined
          ? record.instanceId !== null && groupOf(record.instanceId) === targetGroup
          : record.instanceId === instanceId))
    const reason = instanceId === null ? "block" : "instance-block"
    const perGate = yield* everyGate((gate) =>
      Effect.gen(function* () {
        const store = yield* gate.approvals
        const denied: Array<string> = []
        for (const record of (yield* store.listPending).filter(covers)) {
          if (yield* hasActiveApprovalReservation(sql, record.id)) {
            yield* recordDeferredBlockNarrowing(sql, record.id, reason, now)
            continue
          }
          const result = yield* Effect.option(store.apply(record.id, { _tag: "Deny", at: now }))
          if (Option.isSome(result)) denied.push(record.id)
        }
        const ended: Array<string> = []
        for (const record of (yield* store.listApproved(now)).filter(covers)) {
          if (yield* endApproved(gate, record, reason, null)) ended.push(record.id)
        }
        const revoked =
          instanceId === null
            ? yield* (yield* gate.grants).revokeAgent(agentId, now, "block", createdBefore)
            : targetGroup !== undefined
              ? yield* (yield* gate.grants).revokeGroup(agentId, targetGroup, now, "instance-block", createdBefore)
              : []
        return { denied, ended, revoked }
      }),
    )
    const denied = perGate.flatMap((g) => g.denied)
    const ended = perGate.flatMap((g) => g.ended)
    const revoked = perGate.flatMap((g) => g.revoked)
    const bundles = yield* Effect.serviceOption(GrantBundles)
    if (Option.isSome(bundles)) {
      yield* bundles.value.revokeForBlockInTx({
        agentId,
        instanceId,
        groupId: targetGroup ?? null,
        now,
      })
    }
    yield* (yield* Audit).record(
      instanceId === null
        ? { kind: "agent.block", agentId, data: { until, denied, ended, revoked } }
        : { kind: "instance.block", agentId, data: { instanceId, until, denied, ended, ...(revoked.length === 0 ? {} : { revoked }) } },
    )
    return denied
  })

/**
 * Applies `state.blocks` into `agent_blocks` inside the caller's active SQLite
 * write transaction (filtering expired entries, auditing lifted blocks, applying
 * C226 narrowing for newly started blocks, and persisting deferred narrowings
 * for reserved pending approvals). Used by `syncVaultBlocks` AND by every
 * authorized `A -> B` start-over writer (`syncVaultStartOver`, `witnessRead`,
 * and `adoptAuthorizedStagedStartOverInFence`) so B's retained blocks apply
 * atomically with consuming the operator authorization.
 */
export const applyVaultBlocksInTx = (
  state: VaultState,
  wm: { readonly enforced: boolean; readonly advanced: boolean },
  now: number,
) =>
  Effect.gen(function* () {
    const emptyDenied: Array<string> = []
    if (state.blocks === undefined) return emptyDenied
    const listed = state.blocks.map(
      (b): Block => ({
        agentId: b.agent_id,
        instanceId: b.instance_id === "" ? null : b.instance_id,
        until: Date.parse(b.ends_at),
      }),
    )
    const activeListed = listed.filter((b) => b.until > now)
    const blocksSvc = yield* AgentBlocks
    let effectiveListed: ReadonlyArray<Block> = activeListed
    if (wm.enforced && !wm.advanced) {
      const merged = new Map<string, Block>()
      const keyOf = (b: Block) => `${b.agentId.toLowerCase()}\0${b.instanceId ?? ""}`
      for (const existing of yield* blocksSvc.active(now)) {
        const b: Block = { agentId: existing.agentId.toLowerCase(), instanceId: null, until: existing.until }
        merged.set(keyOf(b), b)
      }
      for (const existing of yield* blocksSvc.activeInstances(now)) {
        const b: Block = {
          agentId: existing.agentId.toLowerCase(),
          instanceId: existing.instanceId,
          until: existing.until,
        }
        merged.set(keyOf(b), b)
      }
      for (const incoming of activeListed) {
        const norm: Block = { ...incoming, agentId: incoming.agentId.toLowerCase() }
        const k = keyOf(norm)
        const prev = merged.get(k)
        if (prev === undefined || norm.until >= prev.until) {
          merged.set(k, norm)
        }
      }
      effectiveListed = [...merged.values()]
    }
    const { started, lifted } = yield* blocksSvc.replace(effectiveListed, now)
    const audit = yield* Audit
    for (const { agentId, instanceId } of lifted) {
      yield* audit.record(
        instanceId === null
          ? { kind: "agent.unblock", agentId, data: {} }
          : { kind: "instance.unblock", agentId, data: { instanceId } },
      )
    }
    const startedByKey = new Map<string, number>()
    for (const b of state.blocks) {
      startedByKey.set(`${b.agent_id.toLowerCase()}\0${b.instance_id}`, Date.parse(b.started_at))
    }
    const sql = yield* SqlClient.SqlClient
    const recordEpisode = (agentId: string, instanceId: string, startedAt: number) =>
      sql`INSERT OR IGNORE INTO block_episodes (agent_id, instance_id, started_at, processed_at)
          VALUES (${agentId}, ${instanceId}, ${startedAt}, ${now})
          RETURNING started_at`.pipe(Effect.orDie)
    const newlyDenied: Array<string> = []
    for (const block of started) {
      const instKey = block.instanceId ?? ""
      const startedAt = startedByKey.get(`${block.agentId}\0${instKey}`) ?? now
      yield* recordEpisode(block.agentId, instKey, startedAt)
      if (block.instanceId === null) {
        yield* sql`DELETE FROM remembered_picks WHERE agent_id = ${block.agentId.toLowerCase()}`.pipe(Effect.orDie)
      }
      newlyDenied.push(...(yield* endBlockedInTx(block, now)))
    }
    // Process any recent block episodes from the proxy that started and were
    // lifted between /v1/vault-state polls so pre-block grants are still revoked.
    // started_at is truncated to whole seconds on /v1/vault-state, so include
    // the full second (+999 ms) to never miss a grant created earlier in that second.
    for (const recent of state.recent_blocks ?? []) {
      const agentId = recent.agent_id.toLowerCase()
      const instKey = recent.instance_id
      const startedAt = Date.parse(recent.started_at)
      const inserted = yield* recordEpisode(agentId, instKey, startedAt)
      if (inserted.length === 0) continue
      const block: Block = { agentId, instanceId: instKey === "" ? null : instKey, until: Date.parse(recent.ends_at) }
      if (block.instanceId === null) {
        yield* sql`DELETE FROM remembered_picks WHERE agent_id = ${agentId}`.pipe(Effect.orDie)
      }
      newlyDenied.push(...(yield* endBlockedInTx(block, now, startedAt + 999)))
    }
    yield* sql`DELETE FROM block_episodes WHERE processed_at < ${now - blockEpisodeRetentionMs}`.pipe(Effect.orDie)
    yield* recordDeferredBlocksInTx(effectiveListed, now)
    return newlyDenied
  })

const retireGen0AccessInTx = (sql: SqlClient.SqlClient) =>
  Effect.gen(function* () {
    yield* sql`DELETE FROM sessions WHERE enforcement_generation = 0`.pipe(Effect.orDie)
    yield* sql`DELETE FROM signins WHERE enforcement_generation = 0`.pipe(Effect.orDie)
    yield* sql`UPDATE push_subscriptions SET ordinary_eligible = 0 WHERE enforcement_generation = 0 AND status != 'staged'`.pipe(
      Effect.orDie,
    )
    yield* sql`DELETE FROM push_subscriptions WHERE status = 'staged' AND enforcement_generation = 0`.pipe(Effect.orDie)
  })

const adoptAuthorizedStagedSuccessorInTx = (
  sql: SqlClient.SqlClient,
  tracker: ReturnType<typeof getReadWindowTracker>,
  state: VaultState,
  incomingVaultId: string,
  stagedFields: {
    readonly epoch: number
    readonly fenceSeq: number
    readonly stateSeq: number
    readonly auditRecords: number
  },
  readWin: ReturnType<typeof vaultStateReadWindow>,
  fromVaultId: string,
): Effect.Effect<AdoptedStagedMeta | undefined> =>
  Effect.gen(function* () {
    const updated = yield* sql`
      UPDATE gate_meta
      SET vault_id = ${incomingVaultId},
          enforcement_mode = 'staged',
          enforcement_generation = 0,
          global_signout_epoch = ${stagedFields.epoch},
          last_fence_seq = ${stagedFields.fenceSeq},
          last_rev_seq = 0,
          pending_reconcile_vault_id = NULL,
          pending_reconcile_generation = 0,
          pending_initial_setup_genesis = 0,
          initial_genesis_fence_witness = NULL
      WHERE id = 1
        AND (vault_id IS NULL OR vault_id = ${fromVaultId})
        AND enforcement_mode IN ('uninitialized', 'staged')
        AND enforcement_generation = 0
        AND pending_reconcile_vault_id IS NULL
        AND pending_reconcile_generation = 0
        AND pending_initial_setup_genesis = 0
        AND initial_genesis_fence_witness IS NULL
      RETURNING vault_id
    `.pipe(Effect.orDie)
    if (updated.length !== 1) return undefined
    const fenceOpt = yield* Effect.serviceOption(GateFence)
    if (Option.isSome(fenceOpt)) {
      yield* fenceOpt.value.setVerifiedStagedWitness(null)
    }
    yield* retireGen0AccessInTx(sql)
    const rev = state.blocks_rev ?? null
    yield* sql`
      INSERT INTO poll_watermark (
        id, vault_id, enforcement_generation, legacy_authority_observed,
        fence_seq, global_signout_epoch, state_seq, audit_records,
        blocks_applied_fence_seq, blocks_applied_global_signout_epoch,
        blocks_applied_state_seq, blocks_applied_audit_records,
        blocks_applied_rev, blocks_observed_rev,
        rollback_notified_vault_id, rollback_notified_state_seq, rollback_notified_audit_records
      )
      VALUES (
        1, ${incomingVaultId}, 0, 1,
        ${stagedFields.fenceSeq}, ${stagedFields.epoch}, ${stagedFields.stateSeq}, ${stagedFields.auditRecords},
        ${stagedFields.fenceSeq}, ${stagedFields.epoch}, ${stagedFields.stateSeq}, ${stagedFields.auditRecords},
        ${rev}, ${rev},
        NULL, NULL, NULL
      )
      ON CONFLICT (id) DO UPDATE SET
        vault_id = excluded.vault_id,
        enforcement_generation = excluded.enforcement_generation,
        legacy_authority_observed = excluded.legacy_authority_observed,
        fence_seq = excluded.fence_seq,
        global_signout_epoch = excluded.global_signout_epoch,
        state_seq = excluded.state_seq,
        audit_records = excluded.audit_records,
        blocks_applied_fence_seq = excluded.blocks_applied_fence_seq,
        blocks_applied_global_signout_epoch = excluded.blocks_applied_global_signout_epoch,
        blocks_applied_state_seq = excluded.blocks_applied_state_seq,
        blocks_applied_audit_records = excluded.blocks_applied_audit_records,
        blocks_applied_rev = excluded.blocks_applied_rev,
        blocks_observed_rev = excluded.blocks_observed_rev,
        rollback_notified_vault_id = NULL,
        rollback_notified_state_seq = NULL,
        rollback_notified_audit_records = NULL
    `.pipe(Effect.orDie)
    tracker.legacyAuthority = { vaultId: incomingVaultId }
    clearAcceptedStartOver(tracker)
    if (readWin !== undefined) {
      if (readWin.startSeq > tracker.legacyStartSeq.blocks) {
        tracker.legacyStartSeq.blocks = readWin.startSeq
      }
      if (readWin.startSeq > tracker.legacyStartSeq.witnessOrStartOver) {
        tracker.legacyStartSeq.witnessOrStartOver = readWin.startSeq
      }
      if (readWin.endSeq > tracker.legacyAuthorityEndSeq) {
        tracker.legacyAuthorityEndSeq = readWin.endSeq
      }
      if (readWin.endSeq > tracker.highWaterEndSeq) {
        tracker.highWaterEndSeq = readWin.endSeq
      }
    }
    bumpDurableAuthorityGen(sql)
    return {
      vaultId: incomingVaultId,
      epoch: stagedFields.epoch,
      fenceSeq: stagedFields.fenceSeq,
      stateSeq: stagedFields.stateSeq,
      auditRecords: stagedFields.auditRecords,
      ...(fromVaultId !== incomingVaultId ? { verifiedIdentityTransition: true } : {}),
    } satisfies AdoptedStagedMeta
  })

const adoptAuthorizedEnforcedSuccessorInTx = (
  sql: SqlClient.SqlClient,
  tracker: ReturnType<typeof getReadWindowTracker>,
  state: VaultState,
  incomingVaultId: string,
  enforcedFields: {
    readonly gen: number
    readonly epoch: number
    readonly fenceSeq: number
    readonly stateSeq: number
    readonly auditRecords: number
  },
  readWin: ReturnType<typeof vaultStateReadWindow>,
  options?: { readonly initialFirstSetup?: boolean; readonly fromVaultId?: string },
): Effect.Effect<AdoptedPauseMeta | undefined> =>
  Effect.gen(function* () {
    const initialSetupFlag = options?.initialFirstSetup === true ? 1 : 0
    const fromVaultId = options?.fromVaultId
    // Pin `gate_meta` to `reset_pending` (durably closed) until real `GateFence.reconcileBeforeServe`
    // verifies Proxy B's `/v1/devices/commit-reconcile` and conditionally reopens `'reset_pending' -> 'enforced'`.
    const pinned = yield* (fromVaultId !== undefined
      ? sql`
          UPDATE gate_meta
          SET vault_id = ${incomingVaultId},
              enforcement_mode = 'reset_pending',
              enforcement_generation = ${enforcedFields.gen},
              global_signout_epoch = ${enforcedFields.epoch},
              last_fence_seq = ${enforcedFields.fenceSeq},
              pending_reconcile_vault_id = ${incomingVaultId},
              pending_reconcile_generation = ${enforcedFields.gen},
              pending_initial_setup_genesis = ${initialSetupFlag},
              initial_genesis_fence_witness = NULL
          WHERE id = 1
            AND (vault_id IS NULL OR vault_id = ${fromVaultId})
            AND enforcement_mode IN ('uninitialized', 'staged')
            AND enforcement_generation = 0
            AND pending_reconcile_vault_id IS NULL
            AND pending_reconcile_generation = 0
            AND pending_initial_setup_genesis = 0
            AND initial_genesis_fence_witness IS NULL
          RETURNING vault_id
        `
      : sql`
          UPDATE gate_meta
          SET vault_id = ${incomingVaultId},
              enforcement_mode = 'reset_pending',
              enforcement_generation = ${enforcedFields.gen},
              global_signout_epoch = ${enforcedFields.epoch},
              last_fence_seq = ${enforcedFields.fenceSeq},
              pending_reconcile_vault_id = ${incomingVaultId},
              pending_reconcile_generation = ${enforcedFields.gen},
              pending_initial_setup_genesis = ${initialSetupFlag},
              initial_genesis_fence_witness = NULL
          WHERE id = 1
            AND vault_id IS NULL
            AND enforcement_mode IN ('uninitialized', 'staged')
            AND enforcement_generation = 0
            AND pending_reconcile_vault_id IS NULL
            AND pending_reconcile_generation = 0
            AND pending_initial_setup_genesis = 0
            AND initial_genesis_fence_witness IS NULL
          RETURNING vault_id
        `
    ).pipe(Effect.orDie)
    if (pinned.length !== 1) return undefined
    const fenceOpt = yield* Effect.serviceOption(GateFence)
    if (Option.isSome(fenceOpt)) {
      yield* fenceOpt.value.setVerifiedStagedWitness(null)
    }
    // Retire stale gen-0 staged sessions, sign-ins, and ordinary push eligibility from the replaced Vault A.
    yield* retireGen0AccessInTx(sql)
    // Every writer that consumes `(A -> B)` atomically applies `state.blocks` in the same tx,
    // so BOTH `blocks_applied_rev` AND `blocks_observed_rev` record `state.blocks_rev` immediately.
    const rev = state.blocks_rev ?? null
    yield* sql`
      INSERT INTO poll_watermark (
        id, vault_id, enforcement_generation, legacy_authority_observed,
        fence_seq, global_signout_epoch, state_seq, audit_records,
        blocks_applied_fence_seq, blocks_applied_global_signout_epoch,
        blocks_applied_state_seq, blocks_applied_audit_records,
        blocks_applied_rev, blocks_observed_rev,
        rollback_notified_vault_id, rollback_notified_state_seq, rollback_notified_audit_records
      )
      VALUES (
        1, ${incomingVaultId}, ${enforcedFields.gen}, 0,
        ${enforcedFields.fenceSeq}, ${enforcedFields.epoch}, ${enforcedFields.stateSeq}, ${enforcedFields.auditRecords},
        ${enforcedFields.fenceSeq}, ${enforcedFields.epoch}, ${enforcedFields.stateSeq}, ${enforcedFields.auditRecords},
        ${rev}, ${rev},
        NULL, NULL, NULL
      )
      ON CONFLICT (id) DO UPDATE SET
        vault_id = excluded.vault_id,
        enforcement_generation = excluded.enforcement_generation,
        legacy_authority_observed = excluded.legacy_authority_observed,
        fence_seq = excluded.fence_seq,
        global_signout_epoch = excluded.global_signout_epoch,
        state_seq = excluded.state_seq,
        audit_records = excluded.audit_records,
        blocks_applied_fence_seq = excluded.blocks_applied_fence_seq,
        blocks_applied_global_signout_epoch = excluded.blocks_applied_global_signout_epoch,
        blocks_applied_state_seq = excluded.blocks_applied_state_seq,
        blocks_applied_audit_records = excluded.blocks_applied_audit_records,
        blocks_applied_rev = excluded.blocks_applied_rev,
        blocks_observed_rev = excluded.blocks_observed_rev,
        rollback_notified_vault_id = NULL,
        rollback_notified_state_seq = NULL,
        rollback_notified_audit_records = NULL
    `.pipe(Effect.orDie)
    tracker.legacyAuthority = undefined
    clearAcceptedStartOver(tracker)
    if (readWin !== undefined && readWin.endSeq > tracker.highWaterEndSeq) {
      tracker.highWaterEndSeq = readWin.endSeq
    }
    yield* markDurableAdoptionClearInTx(sql)
    bumpDurableAuthorityGen(sql)
    return {
      vaultId: incomingVaultId,
      enforcementMode: "reset_pending" as const,
      enforcementGeneration: enforcedFields.gen,
      pendingReconcileGeneration: enforcedFields.gen,
      ...(fromVaultId !== undefined && fromVaultId !== incomingVaultId ? { verifiedIdentityTransition: true } : {}),
    }
  })

/**
 * Validates incoming poll authority and orders same-generation poll writes
 * atomically inside the caller's SQLite transaction using the durable
 * `poll_watermark` table (`vault_id`, `enforcement_generation`, `fence_seq`,
 * `global_signout_epoch`, `state_seq`, `audit_records`, plus block-channel
 * watermarks) first, using process-local request windows strictly as overlap
 * evidence for rollback detection rather than discarding newer or equal-counter
 * producer observations whose HTTP request started earlier.
 */
export const checkAndAdvancePollWatermarkInTx = (
  localMeta: {
    readonly vaultId: string | null
    readonly enforcementGeneration: number
    readonly enforcementMode: string
    readonly globalSignoutEpoch: number
    readonly lastFenceSeq: number
    readonly pendingReconcileVaultId: string | null
    readonly pendingReconcileGeneration: number
  },
  state: VaultState,
  channel: PollChannel,
): Effect.Effect<PollWatermarkDecision, never, SqlClient.SqlClient> =>
  Effect.gen(function* () {
    const sql = yield* SqlClient.SqlClient
    const tracker = getReadWindowTracker(sql)
    const clearAcceptedWitnessOnAdverseState =
      state.vault !== "unlocked" ||
      state.enforcement_mode === "fenced" ||
      state.enforcement_mode === "reset_pending" ||
      state.enforcement_mode === "uninitialized"
    if (clearAcceptedWitnessOnAdverseState) {
      clearAcceptedStartOver(tracker)
    }
    const fenceOpt = yield* Effect.serviceOption(GateFence)
    const posture = Option.isSome(fenceOpt) || state.enforcement_mode !== undefined
      ? yield* classifyLegacyPollWriterPostureInTx(sql, state)
      : undefined
    if (posture === "forbidden_frozen") {
      clearAcceptedStartOver(tracker)
      return { status: "stale" as const, enforced: false }
    }
    const enforced = localMeta.enforcementMode === "enforced" || localMeta.enforcementGeneration >= 1
    if (conflictsWithPinnedEnforcedVault(localMeta, state)) {
      clearAcceptedStartOver(tracker)
      return { status: "stale" as const, enforced }
    }
    const buildPreWriteSnapshot = (
      wmRow: typeof PollWatermarkRow.Type | undefined,
    ): DurableAuthoritySnapshot => ({
      meta_vault_id: localMeta.vaultId,
      meta_enforcement_mode: localMeta.enforcementMode,
      meta_enforcement_generation: localMeta.enforcementGeneration,
      meta_global_signout_epoch: localMeta.globalSignoutEpoch,
      meta_last_fence_seq: localMeta.lastFenceSeq,
      meta_pending_reconcile_vault_id: localMeta.pendingReconcileVaultId,
      meta_pending_reconcile_generation: localMeta.pendingReconcileGeneration,
      wm_vault_id: wmRow?.vault_id ?? null,
      wm_enforcement_generation: wmRow?.enforcement_generation ?? null,
      wm_legacy_authority_observed: wmRow?.legacy_authority_observed ?? null,
      wm_fence_seq: wmRow?.fence_seq ?? null,
      wm_global_signout_epoch: wmRow?.global_signout_epoch ?? null,
      wm_blocks_applied_fence_seq: wmRow?.blocks_applied_fence_seq ?? null,
      wm_blocks_applied_global_signout_epoch: wmRow?.blocks_applied_global_signout_epoch ?? null,
      wm_blocks_applied_rev: wmRow?.blocks_applied_rev ?? null,
      wm_blocks_observed_rev: wmRow?.blocks_observed_rev ?? null,
      vw_vault_id: wmRow?.vault_id ?? localMeta.vaultId,
    })
    const readWin = vaultStateReadWindow(state)
    const replyBlocksRev = state.blocks_rev !== undefined ? parseUint64Decimal(state.blocks_rev) : undefined
    if (state.blocks_rev !== undefined && !isValidEstablishedVersionedState(state)) {
      clearAcceptedStartOver(tracker)
      return { status: "stale" as const, enforced }
    }
    if (!enforced) {
      // On the pre-enforcement path (joint Option B contract):
      // - All three channels (`blocks`, `witness`, `startOver`) share one durable legacy authority
      //   (`poll_watermark.vault_id` at `enforcement_generation = 0` with explicit
      //   `legacy_authority_observed = 1`, keeping accepted `null` distinct from untouched `0`),
      //   distinct `blocks_applied_rev` vs `blocks_observed_rev` floors, and one shared completion
      //   boundary (`legacyAuthorityEndSeq`).
      // - Once Gate has observed a `blocks_rev`-versioned staged Vault (`floorRev !== undefined`),
      //   ALL unversioned, `uninitialized`, `fenced`, `reset_pending`, or incomplete (missing `blocks`
      //   or invalid posture) replies are rejected as `stale`, preserving the Vault's `vault_id` and
      //   `blocks_rev` floor across outages and restarts. ONLY a strictly non-overlapping fresh
      //   versioned established successor Vault B (`isValidEstablishedVersionedState(state)`:
      //   `staged` gen 0 or `enforced` gen >= 1 with `fence_seq`, non-empty `vault_id !== A`, explicit
      //   `blocks` array, canonical `blocks_rev` whether `"0"` or a retained sidecar revision)
      //   advances durable authority and runs start-over cleanup.
      // - Pre-existing unversioned legacy producers (`floorRev === undefined`) retain immediate
      //   cleanup on non-overlapping `uninitialized`, `locked_by === "setup"`, or `vault_id` change.
      // - Same-authority `blocks` observations order by `blocks_rev` against both `blocks_applied_rev`
      //   and `blocks_observed_rev`, rejecting stale/unversioned lists while allowing the first block
      //   application at `>= blocks_observed_rev`.
      const legacyRows = yield* Schema.decodeUnknownEffect(Schema.Array(PollWatermarkRow))(
        yield* sql`
          SELECT vault_id, enforcement_generation, legacy_authority_observed,
                 fence_seq, global_signout_epoch, state_seq, audit_records,
                 blocks_applied_fence_seq, blocks_applied_global_signout_epoch,
                 blocks_applied_state_seq, blocks_applied_audit_records,
                 blocks_applied_rev, blocks_observed_rev,
                 rollback_notified_vault_id, rollback_notified_state_seq, rollback_notified_audit_records
          FROM poll_watermark WHERE id = 1
        `.pipe(Effect.orDie),
      ).pipe(Effect.orDie)
      const rawWm = legacyRows[0]
      const legacyWm =
        rawWm !== undefined && rawWm.enforcement_generation === 0 && rawWm.legacy_authority_observed === 1
          ? rawWm
          : undefined
      const appliedRev =
        legacyWm !== undefined && legacyWm.blocks_applied_rev !== null
          ? parseUint64Decimal(legacyWm.blocks_applied_rev)
          : undefined
      const observedRev =
        legacyWm !== undefined && legacyWm.blocks_observed_rev !== null
          ? parseUint64Decimal(legacyWm.blocks_observed_rev)
          : undefined
      const floorRev = maxBigInt(appliedRev, observedRev)
      const hasObservedLegacy = legacyWm !== undefined || tracker.legacyAuthority !== undefined
      const currentLegacyVaultId: string | null =
        legacyWm !== undefined ? legacyWm.vault_id : (tracker.legacyAuthority?.vaultId ?? null)

      if (channel === "blocks") {
        const incomingVaultId = state.vault_id !== undefined && state.vault_id !== null ? state.vault_id : null
        const sameLegacyAuthority = hasObservedLegacy && incomingVaultId === currentLegacyVaultId

        let consumedStagedTransition = false
        if (sameLegacyAuthority) {
          if (floorRev !== undefined) {
            if (!isValidEstablishedVersionedState(state) || replyBlocksRev === undefined || replyBlocksRev < floorRev) {
              return { status: "stale" as const, enforced: false }
            }
            if (appliedRev !== undefined && replyBlocksRev === appliedRev) {
              if (readWin !== undefined && readWin.startSeq < tracker.legacyStartSeq.blocks) {
                return { status: "stale" as const, enforced: false }
              }
            }
            // Either first block application at `>= observedRev` (`appliedRev === undefined`) or
            // strictly higher `replyBlocksRev > appliedRev` takes precedence over request start order.
          } else {
            // No revision applied or observed yet for THIS same authority: allow the FIRST valid
            // `blocks_rev` for this same authority to win over an earlier-accepted unversioned reply.
            if (
              replyBlocksRev === undefined &&
              readWin !== undefined &&
              readWin.startSeq < tracker.legacyStartSeq.blocks
            ) {
              return { status: "stale" as const, enforced: false }
            }
          }
        } else if (hasObservedLegacy) {
          // Vault identity transition (`A -> B`, `A -> null`, or `null -> A`):
          // (1) Once a versioned staged Vault is accepted or observed (`floorRev !== undefined`),
          //     reject every unversioned, `uninitialized`, `fenced`, `reset_pending`, or incomplete
          //     reply (covering `v0.10.0`/no-Fence, older R21 `7a39bf4c`, and `92ab5b5c` `uninitialized`);
          //     only an established versioned successor Vault B (`isValidEstablishedVersionedState`)
          //     with durable single-use operator authorization in `staged_start_over_authorizations`
          //     may advance durable authority.
          if (floorRev !== undefined && !isValidEstablishedVersionedState(state)) {
            return { status: "stale" as const, enforced: false }
          }
          // (2) Cross-Vault replies have no comparable revision; require a strictly non-overlapping
          //     fresh observation (`startSeq > legacyAuthorityEndSeq`) BEFORE touching authorization rows.
          if (readWin !== undefined && readWin.startSeq <= tracker.legacyAuthorityEndSeq) {
            return { status: "stale" as const, enforced: false }
          }
          // (3) Require and atomically consume durable single-use `A -> B` evidence inside this tx.
          if (floorRev !== undefined) {
            if (currentLegacyVaultId === null || incomingVaultId === null) {
              return { status: "stale" as const, enforced: false }
            }
            const metaEligibleForAdopt =
              (localMeta.vaultId === null || localMeta.vaultId === currentLegacyVaultId) &&
              (localMeta.enforcementMode === "uninitialized" || localMeta.enforcementMode === "staged") &&
              localMeta.enforcementGeneration === 0 &&
              localMeta.pendingReconcileVaultId === null &&
              localMeta.pendingReconcileGeneration === 0
            const enforcedFields =
              state.enforcement_mode === "enforced" ? parseEnforcedAdoptionFields(state) : undefined
            const stagedFields =
              state.enforcement_mode === "staged" ? parseStagedAdoptionFields(state) : undefined
            if (
              !metaEligibleForAdopt ||
              (state.enforcement_mode === "enforced" && enforcedFields === undefined) ||
              (state.enforcement_mode === "staged" && stagedFields === undefined) ||
              (state.enforcement_mode !== "enforced" && state.enforcement_mode !== "staged")
            ) {
              return { status: "stale" as const, enforced: false }
            }
            const now = yield* Clock.currentTimeMillis
            const consumed = yield* sql`
              UPDATE staged_start_over_authorizations
              SET consumed_at = ${now}
              WHERE from_vault_id = ${currentLegacyVaultId}
                AND to_vault_id = ${incomingVaultId}
                AND consumed_at IS NULL
              RETURNING id
            `.pipe(Effect.orDie)
            if (consumed.length !== 1) {
              return { status: "stale" as const, enforced: false }
            }
            consumedStagedTransition = true
            if (enforcedFields !== undefined) {
              const adopted = yield* adoptAuthorizedEnforcedSuccessorInTx(
                sql,
                tracker,
                state,
                incomingVaultId,
                enforcedFields,
                readWin,
                { fromVaultId: currentLegacyVaultId },
              )
              if (adopted === undefined) {
                return yield* Effect.die(new Error("gate_meta changed unexpectedly inside write transaction"))
              }
              return {
                status: "ok" as const,
                enforced: true,
                advanced: true,
                canClearRollbackIncident: false,
                consumedStagedTransition: true,
                adoptedPauseMeta: adopted,
              }
            }
            if (stagedFields !== undefined) {
              const adoptedStaged = yield* adoptAuthorizedStagedSuccessorInTx(
                sql,
                tracker,
                state,
                incomingVaultId,
                stagedFields,
                readWin,
                currentLegacyVaultId,
              )
              if (adoptedStaged === undefined) {
                return yield* Effect.die(new Error("gate_meta changed unexpectedly inside write transaction"))
              }
              return {
                status: "ok" as const,
                enforced: false,
                advanced: true,
                canClearRollbackIncident: false,
                consumedStagedTransition: true,
                adoptedStagedMeta: adoptedStaged,
              }
            }
          }
        }

        if (floorRev === undefined && state.enforcement_mode === "enforced") {
          return { status: "stale" as const, enforced: false }
        }
        const nextAppliedRev = state.blocks_rev ?? null
        const nextObservedRev = sameLegacyAuthority
          ? (maxBigInt(observedRev, replyBlocksRev)?.toString() ?? null)
          : (state.blocks_rev ?? null)
        if (sameLegacyAuthority && (rawWm !== undefined || localMeta.vaultId !== null)) {
          yield* recordDurablePreWriteSnapshotInTx(sql, readWin?.startSeq ?? 0, buildPreWriteSnapshot(rawWm))
        }
        yield* sql`
          INSERT INTO poll_watermark (
            id, vault_id, enforcement_generation, legacy_authority_observed,
            fence_seq, global_signout_epoch, state_seq, audit_records,
            blocks_applied_fence_seq, blocks_applied_global_signout_epoch,
            blocks_applied_state_seq, blocks_applied_audit_records,
            blocks_applied_rev, blocks_observed_rev,
            rollback_notified_vault_id, rollback_notified_state_seq, rollback_notified_audit_records
          )
          VALUES (1, ${incomingVaultId}, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, ${nextAppliedRev}, ${nextObservedRev}, NULL, NULL, NULL)
          ON CONFLICT (id) DO UPDATE SET
            vault_id = excluded.vault_id,
            enforcement_generation = excluded.enforcement_generation,
            legacy_authority_observed = excluded.legacy_authority_observed,
            blocks_applied_rev = excluded.blocks_applied_rev,
            blocks_observed_rev = excluded.blocks_observed_rev
        `.pipe(Effect.orDie)
        if (consumedStagedTransition && incomingVaultId !== null) {
          yield* sql`
            UPDATE gate_meta
            SET vault_id = ${incomingVaultId}
            WHERE id = 1
              AND vault_id IS NOT NULL
              AND enforcement_mode = 'staged'
              AND enforcement_generation = 0
          `.pipe(Effect.orDie)
        }
        bumpDurableAuthorityGen(sql)
        if (!sameLegacyAuthority || (replyBlocksRev !== undefined && (floorRev === undefined || replyBlocksRev > floorRev))) {
          clearAcceptedStartOver(tracker)
        }
        tracker.legacyAuthority = { vaultId: incomingVaultId }
        if (readWin !== undefined) {
          if (readWin.startSeq > tracker.legacyStartSeq.blocks) {
            tracker.legacyStartSeq.blocks = readWin.startSeq
          }
          if (readWin.endSeq > tracker.legacyAuthorityEndSeq) {
            tracker.legacyAuthorityEndSeq = readWin.endSeq
          }
          if (readWin.endSeq > tracker.highWaterEndSeq) {
            tracker.highWaterEndSeq = readWin.endSeq
          }
        }
        if (posture === "bound_legacy") {
          // Block projection can observe higher counters before the witness poll does.
          yield* sql`
            UPDATE poll_watermark
            SET state_seq = max(state_seq, ${state.state_seq ?? 0}), audit_records = max(audit_records, ${state.audit_records ?? 0})
            WHERE id = 1
          `.pipe(Effect.orDie)
        }
        return {
          status: "ok" as const,
          enforced: false,
          advanced: true,
          canClearRollbackIncident: false,
          ...(consumedStagedTransition ? { consumedStagedTransition: true } : {}),
        }
      }

      // Legacy `witness` / `startOver` channel:
      // Classify every identity-writing or start-over-triggering state (explicit `vault_id` string
      // or `null`, `uninitialized`, and identity-less `locked_by === "setup"` fallback).
      const incomingAuthorityId: string | null | undefined =
        state.vault_id !== undefined
          ? state.vault_id
          : state.vault === "uninitialized" || (state.vault === "locked" && state.locked_by === "setup")
            ? null
            : undefined
      const sameLegacyAuthority =
        incomingAuthorityId !== undefined && hasObservedLegacy && incomingAuthorityId === currentLegacyVaultId
      const isAuthorityTransition =
        incomingAuthorityId !== undefined && hasObservedLegacy && incomingAuthorityId !== currentLegacyVaultId
      if (hasObservedLegacy && floorRev !== undefined) {
        if (!isValidEstablishedVersionedState(state) || replyBlocksRev === undefined) {
          clearAcceptedStartOver(tracker)
          return { status: "stale" as const, enforced: false }
        }
        if (sameLegacyAuthority && replyBlocksRev < floorRev) {
          const concurrentOverlap =
            channel === "startOver" &&
            incomingAuthorityId !== null &&
            isConfirmableSameVaultState(state) &&
            readWin !== undefined &&
            readWin.startSeq <= tracker.highWaterEndSeq
          if (!concurrentOverlap) {
            clearAcceptedStartOver(tracker)
          }
          return concurrentOverlap
            ? { status: "stale" as const, enforced: false, staleReason: "concurrent_overlap" as const }
            : { status: "stale" as const, enforced: false }
        }
      }
      if (isAuthorityTransition) {
        clearAcceptedStartOver(tracker)
      }
      if (readWin !== undefined) {
        if (isAuthorityTransition && readWin.startSeq <= tracker.legacyAuthorityEndSeq) {
          return { status: "ambiguous_transition" as const, enforced: false }
        }
        const higherSameAuthorityRev =
          sameLegacyAuthority && floorRev !== undefined && replyBlocksRev !== undefined && replyBlocksRev > floorRev
        if (!higherSameAuthorityRev && readWin.startSeq < tracker.legacyStartSeq.witnessOrStartOver) {
          const concurrentStartSeq =
            channel === "startOver" && sameLegacyAuthority && isConfirmableSameVaultState(state)
          return concurrentStartSeq
            ? { status: "stale" as const, enforced: false, staleReason: "concurrent_start_seq" as const }
            : { status: "stale" as const, enforced: false }
        }
      }
      let consumedStagedTransition = false
      if (incomingAuthorityId !== undefined) {
        if (!hasObservedLegacy || isAuthorityTransition) {
          if (isAuthorityTransition && floorRev !== undefined) {
            if (currentLegacyVaultId === null || incomingAuthorityId === null) {
              return { status: "stale" as const, enforced: false }
            }
            const metaEligibleForAdopt =
              (localMeta.vaultId === null || localMeta.vaultId === currentLegacyVaultId) &&
              (localMeta.enforcementMode === "uninitialized" || localMeta.enforcementMode === "staged") &&
              localMeta.enforcementGeneration === 0 &&
              localMeta.pendingReconcileVaultId === null &&
              localMeta.pendingReconcileGeneration === 0
            const enforcedFields =
              state.enforcement_mode === "enforced" ? parseEnforcedAdoptionFields(state) : undefined
            const stagedFields =
              state.enforcement_mode === "staged" ? parseStagedAdoptionFields(state) : undefined
            if (
              !metaEligibleForAdopt ||
              (state.enforcement_mode === "enforced" && enforcedFields === undefined) ||
              (state.enforcement_mode === "staged" && stagedFields === undefined) ||
              (state.enforcement_mode !== "enforced" && state.enforcement_mode !== "staged")
            ) {
              return { status: "stale" as const, enforced: false }
            }
            const now = yield* Clock.currentTimeMillis
            const consumed = yield* sql`
              UPDATE staged_start_over_authorizations
              SET consumed_at = ${now}
              WHERE from_vault_id = ${currentLegacyVaultId}
                AND to_vault_id = ${incomingAuthorityId}
                AND consumed_at IS NULL
              RETURNING id
            `.pipe(Effect.orDie)
            if (consumed.length !== 1) {
              return { status: "stale" as const, enforced: false }
            }
            consumedStagedTransition = true
            if (enforcedFields !== undefined) {
              const adopted = yield* adoptAuthorizedEnforcedSuccessorInTx(
                sql,
                tracker,
                state,
                incomingAuthorityId,
                enforcedFields,
                readWin,
                { fromVaultId: currentLegacyVaultId },
              )
              if (adopted === undefined) {
                return yield* Effect.die(new Error("gate_meta changed unexpectedly inside write transaction"))
              }
              return {
                status: "ok" as const,
                enforced: true,
                advanced: true,
                canClearRollbackIncident: false,
                consumedStagedTransition: true,
                adoptedPauseMeta: adopted,
              }
            }
            if (stagedFields !== undefined) {
              const adoptedStaged = yield* adoptAuthorizedStagedSuccessorInTx(
                sql,
                tracker,
                state,
                incomingAuthorityId,
                stagedFields,
                readWin,
                currentLegacyVaultId,
              )
              if (adoptedStaged === undefined) {
                return yield* Effect.die(new Error("gate_meta changed unexpectedly inside write transaction"))
              }
              return {
                status: "ok" as const,
                enforced: false,
                advanced: true,
                canClearRollbackIncident: false,
                consumedStagedTransition: true,
                adoptedStagedMeta: adoptedStaged,
              }
            }
          }
          if (floorRev === undefined && state.enforcement_mode === "enforced") {
            return { status: "stale" as const, enforced: false }
          }
          const nextAppliedRev = consumedStagedTransition ? (state.blocks_rev ?? null) : null
          const nextObservedRev = state.blocks_rev ?? null
          yield* sql`
            INSERT INTO poll_watermark (
              id, vault_id, enforcement_generation, legacy_authority_observed,
              fence_seq, global_signout_epoch, state_seq, audit_records,
              blocks_applied_fence_seq, blocks_applied_global_signout_epoch,
              blocks_applied_state_seq, blocks_applied_audit_records,
              blocks_applied_rev, blocks_observed_rev,
              rollback_notified_vault_id, rollback_notified_state_seq, rollback_notified_audit_records
            )
            VALUES (1, ${incomingAuthorityId}, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, ${nextAppliedRev}, ${nextObservedRev}, NULL, NULL, NULL)
            ON CONFLICT (id) DO UPDATE SET
              vault_id = excluded.vault_id,
              enforcement_generation = excluded.enforcement_generation,
              legacy_authority_observed = excluded.legacy_authority_observed,
              blocks_applied_rev = excluded.blocks_applied_rev,
              blocks_observed_rev = excluded.blocks_observed_rev
          `.pipe(Effect.orDie)
          if (consumedStagedTransition && incomingAuthorityId !== null) {
            yield* sql`
              UPDATE gate_meta
              SET vault_id = ${incomingAuthorityId}
              WHERE id = 1
                AND vault_id IS NOT NULL
                AND enforcement_mode = 'staged'
                AND enforcement_generation = 0
            `.pipe(Effect.orDie)
          }
          bumpDurableAuthorityGen(sql)
          tracker.legacyAuthority = { vaultId: incomingAuthorityId }
          clearAcceptedStartOver(tracker)
        } else if (
          sameLegacyAuthority &&
          replyBlocksRev !== undefined &&
          (observedRev === undefined || replyBlocksRev > observedRev)
        ) {
          if (rawWm !== undefined || localMeta.vaultId !== null) {
            yield* recordDurablePreWriteSnapshotInTx(sql, readWin?.startSeq ?? 0, buildPreWriteSnapshot(rawWm))
          }
          yield* sql`
            UPDATE poll_watermark
            SET blocks_observed_rev = ${state.blocks_rev ?? null}
            WHERE id = 1
          `.pipe(Effect.orDie)
          bumpDurableAuthorityGen(sql)
          clearAcceptedStartOver(tracker)
        }
      }
      if (readWin !== undefined) {
        if (readWin.startSeq > tracker.legacyStartSeq.witnessOrStartOver) {
          tracker.legacyStartSeq.witnessOrStartOver = readWin.startSeq
        }
        if (consumedStagedTransition && readWin.startSeq > tracker.legacyStartSeq.blocks) {
          tracker.legacyStartSeq.blocks = readWin.startSeq
        }
        if (incomingAuthorityId !== undefined && readWin.endSeq > tracker.legacyAuthorityEndSeq) {
          tracker.legacyAuthorityEndSeq = readWin.endSeq
        }
        if (readWin.endSeq > tracker.highWaterEndSeq) {
          tracker.highWaterEndSeq = readWin.endSeq
        }
      }
      return {
        status: "ok" as const,
        enforced: false,
        advanced: true,
        canClearRollbackIncident: false,
        ...(consumedStagedTransition ? { consumedStagedTransition: true } : {}),
      }
    }
    if (
      state.fence_seq === undefined ||
      state.global_signout_epoch === undefined ||
      state.state_seq === undefined ||
      state.audit_records === undefined
    ) {
      return { status: "stale" as const, enforced: true }
    }
    const replyFenceSeq = Number(state.fence_seq)
    const replyEpoch = Number(state.global_signout_epoch)
    const replyStateSeq = state.state_seq
    const replyAuditRecords = state.audit_records
    if (
      !Number.isSafeInteger(replyFenceSeq) ||
      replyFenceSeq < 0 ||
      !Number.isSafeInteger(replyEpoch) ||
      replyEpoch < 1 ||
      !Number.isSafeInteger(replyStateSeq) ||
      replyStateSeq < 0 ||
      !Number.isSafeInteger(replyAuditRecords) ||
      replyAuditRecords < 0
    ) {
      return { status: "stale" as const, enforced: true }
    }

    const rows = yield* Schema.decodeUnknownEffect(Schema.Array(PollWatermarkRow))(
      yield* sql`
        SELECT vault_id, enforcement_generation, legacy_authority_observed,
               fence_seq, global_signout_epoch, state_seq, audit_records,
               blocks_applied_fence_seq, blocks_applied_global_signout_epoch,
               blocks_applied_state_seq, blocks_applied_audit_records,
               blocks_applied_rev, blocks_observed_rev,
               rollback_notified_vault_id, rollback_notified_state_seq, rollback_notified_audit_records
        FROM poll_watermark WHERE id = 1
      `.pipe(Effect.orDie),
    ).pipe(Effect.orDie)
    const wm = rows[0]
    const sameAuthority =
      wm !== undefined &&
      wm.vault_id === localMeta.vaultId &&
      wm.enforcement_generation === localMeta.enforcementGeneration
    let advanced = true
    let nextFenceSeq = sameAuthority ? Math.max(wm.fence_seq, replyFenceSeq) : replyFenceSeq
    let nextEpoch = sameAuthority ? Math.max(wm.global_signout_epoch, replyEpoch) : replyEpoch
    let nextStateSeq = sameAuthority ? Math.max(wm.state_seq, replyStateSeq) : replyStateSeq
    let nextAuditRecords = sameAuthority ? Math.max(wm.audit_records, replyAuditRecords) : replyAuditRecords
    let nextBlocksFenceSeq = sameAuthority ? wm.blocks_applied_fence_seq : 0
    let nextBlocksEpoch = sameAuthority ? wm.blocks_applied_global_signout_epoch : 0
    let nextBlocksStateSeq = sameAuthority ? wm.blocks_applied_state_seq : 0
    let nextBlocksAuditRecords = sameAuthority ? wm.blocks_applied_audit_records : 0
    let nextBlocksRev: string | null = sameAuthority ? wm.blocks_applied_rev : null
    const wmAppliedRev =
      sameAuthority && wm.blocks_applied_rev !== null ? parseUint64Decimal(wm.blocks_applied_rev) : undefined
    const wmObservedRev =
      sameAuthority && wm.blocks_observed_rev !== null ? parseUint64Decimal(wm.blocks_observed_rev) : undefined
    const wmFloorRev = maxBigInt(wmAppliedRev, wmObservedRev)
    let nextBlocksObservedRev: string | null =
      maxBigInt(sameAuthority ? wmObservedRev : undefined, replyBlocksRev)?.toString() ?? null
    const nextRollbackVaultId = sameAuthority ? wm.rollback_notified_vault_id : null
    const nextRollbackStateSeq = sameAuthority ? wm.rollback_notified_state_seq : null
    const nextRollbackAuditRecords = sameAuthority ? wm.rollback_notified_audit_records : null
    if (sameAuthority) {
      // Producer ordering takes strict precedence over HTTP initiation order.
      if (replyFenceSeq < wm.fence_seq || replyEpoch < wm.global_signout_epoch) {
        clearAcceptedStartOver(tracker)
        return { status: "stale" as const, enforced: true }
      }
      const blocksHasNewerRev =
        channel === "blocks" &&
        replyBlocksRev !== undefined &&
        (wmFloorRev === undefined || replyBlocksRev >= wmFloorRev) &&
        (wmAppliedRev === undefined || replyBlocksRev > wmAppliedRev)
      if (replyStateSeq < wm.state_seq || replyAuditRecords < wm.audit_records) {
        if (blocksHasNewerRev) {
          // A witness-only advance on state_seq/audit_records must not discard a strictly newer
          // unapplied producer `blocks_rev` under the same valid Fence/epoch authority; apply the
          // block revision while preserving the durable high-water counters via `Math.max` above.
          advanced = true
        } else {
          // Only a read initiated strictly AFTER the high-water read completed proves a genuine rollback.
          if (channel === "witness" && readWin !== undefined && readWin.startSeq > tracker.highWaterEndSeq) {
            if (readWin.endSeq > tracker.rollbackObservedEndSeq) {
              tracker.rollbackObservedEndSeq = readWin.endSeq
            }
            clearAcceptedStartOver(tracker)
            return {
              status: "fresh_regressed" as const,
              enforced: true,
              highWater: { stateSeq: wm.state_seq, auditRecords: wm.audit_records },
              rollbackNotified: {
                vaultId: wm.rollback_notified_vault_id,
                stateSeq: wm.rollback_notified_state_seq,
                auditRecords: wm.rollback_notified_audit_records,
              },
            }
          }
          const concurrentOverlap =
            channel === "startOver" &&
            isConfirmableSameVaultState(state) &&
            readWin !== undefined &&
            readWin.startSeq <= tracker.highWaterEndSeq
          if (!concurrentOverlap) {
            clearAcceptedStartOver(tracker)
          }
          return concurrentOverlap
            ? { status: "stale" as const, enforced: true, staleReason: "concurrent_overlap" as const }
            : { status: "stale" as const, enforced: true }
        }
      } else {
        if (channel === "blocks") {
          const counterAdvanced =
            replyFenceSeq > wm.blocks_applied_fence_seq ||
            replyEpoch > wm.blocks_applied_global_signout_epoch ||
            replyStateSeq > wm.blocks_applied_state_seq ||
            replyAuditRecords > wm.blocks_applied_audit_records
          if (wmFloorRev !== undefined) {
            // A missing `blocks_rev` marks an old producer and must NEVER override a revision Gate
            // already applied or observed for this authority; an older `blocks_rev` is strictly stale.
            if (replyBlocksRev === undefined || replyBlocksRev < wmFloorRev) {
              return { status: "stale" as const, enforced: true }
            }
            advanced = wmAppliedRev === undefined || replyBlocksRev > wmAppliedRev
          } else if (replyBlocksRev !== undefined) {
            const hadPriorOldProducerBlocks =
              wm.blocks_applied_fence_seq > 0 ||
              wm.blocks_applied_global_signout_epoch > 0 ||
              wm.blocks_applied_state_seq > 0 ||
              wm.blocks_applied_audit_records > 0
            advanced = !hadPriorOldProducerBlocks || counterAdvanced
          } else {
            advanced = counterAdvanced
          }
        } else {
          advanced =
            replyFenceSeq > wm.fence_seq ||
            replyEpoch > wm.global_signout_epoch ||
            replyStateSeq > wm.state_seq ||
            replyAuditRecords > wm.audit_records
        }
      }
    }
    if (channel === "blocks") {
      nextBlocksFenceSeq = sameAuthority ? Math.max(wm.blocks_applied_fence_seq, replyFenceSeq) : replyFenceSeq
      nextBlocksEpoch = sameAuthority ? Math.max(wm.blocks_applied_global_signout_epoch, replyEpoch) : replyEpoch
      nextBlocksStateSeq = sameAuthority ? Math.max(wm.blocks_applied_state_seq, replyStateSeq) : replyStateSeq
      nextBlocksAuditRecords = sameAuthority
        ? Math.max(wm.blocks_applied_audit_records, replyAuditRecords)
        : replyAuditRecords
      if (state.blocks_rev !== undefined) {
        nextBlocksRev = state.blocks_rev
      }
    }
    if (localMeta.vaultId !== null && (sameAuthority || wm === undefined)) {
      yield* recordDurablePreWriteSnapshotInTx(sql, readWin?.startSeq ?? 0, buildPreWriteSnapshot(wm))
    }
    yield* sql`
      INSERT INTO poll_watermark (
        id, vault_id, enforcement_generation, legacy_authority_observed,
        fence_seq, global_signout_epoch, state_seq, audit_records,
        blocks_applied_fence_seq, blocks_applied_global_signout_epoch,
        blocks_applied_state_seq, blocks_applied_audit_records,
        blocks_applied_rev, blocks_observed_rev,
        rollback_notified_vault_id, rollback_notified_state_seq, rollback_notified_audit_records
      )
      VALUES (
        1, ${localMeta.vaultId}, ${localMeta.enforcementGeneration}, 0, ${nextFenceSeq}, ${nextEpoch},
        ${nextStateSeq}, ${nextAuditRecords},
        ${nextBlocksFenceSeq}, ${nextBlocksEpoch}, ${nextBlocksStateSeq}, ${nextBlocksAuditRecords},
        ${nextBlocksRev}, ${nextBlocksObservedRev},
        ${nextRollbackVaultId}, ${nextRollbackStateSeq}, ${nextRollbackAuditRecords}
      )
      ON CONFLICT (id) DO UPDATE SET
        vault_id = excluded.vault_id,
        enforcement_generation = excluded.enforcement_generation,
        legacy_authority_observed = excluded.legacy_authority_observed,
        fence_seq = excluded.fence_seq,
        global_signout_epoch = excluded.global_signout_epoch,
        state_seq = excluded.state_seq,
        audit_records = excluded.audit_records,
        blocks_applied_fence_seq = excluded.blocks_applied_fence_seq,
        blocks_applied_global_signout_epoch = excluded.blocks_applied_global_signout_epoch,
        blocks_applied_state_seq = excluded.blocks_applied_state_seq,
        blocks_applied_audit_records = excluded.blocks_applied_audit_records,
        blocks_applied_rev = excluded.blocks_applied_rev,
        blocks_observed_rev = excluded.blocks_observed_rev,
        rollback_notified_vault_id = excluded.rollback_notified_vault_id,
        rollback_notified_state_seq = excluded.rollback_notified_state_seq,
        rollback_notified_audit_records = excluded.rollback_notified_audit_records
    `.pipe(Effect.orDie)
    bumpDurableAuthorityGen(sql)
    if (
      !sameAuthority ||
      nextFenceSeq > wm.fence_seq ||
      nextEpoch > wm.global_signout_epoch ||
      (replyBlocksRev !== undefined && (wmFloorRev === undefined || replyBlocksRev > wmFloorRev))
    ) {
      clearAcceptedStartOver(tracker)
    }
    const persistedHighWaterAdvanced =
      !sameAuthority ||
      nextFenceSeq > wm.fence_seq ||
      nextEpoch > wm.global_signout_epoch ||
      nextStateSeq > wm.state_seq ||
      nextAuditRecords > wm.audit_records
    const hasActiveRollbackIncident =
      sameAuthority && (wm.rollback_notified_state_seq !== null || wm.rollback_notified_audit_records !== null)
    // Only a healthy read initiated strictly AFTER the active rollback incident was observed
    // (or after a fresh process restart where rollbackObservedEndSeq === 0) can clear the incident.
    const canClearRollbackIncident =
      !sameAuthority ||
      (readWin !== undefined && readWin.startSeq > tracker.rollbackObservedEndSeq)
    if (
      readWin !== undefined &&
      (persistedHighWaterAdvanced || (channel === "witness" && hasActiveRollbackIncident && canClearRollbackIncident)) &&
      readWin.endSeq > tracker.highWaterEndSeq
    ) {
      tracker.highWaterEndSeq = readWin.endSeq
    }
    return { status: "ok" as const, enforced: true, advanced, canClearRollbackIncident }
  })

export interface StartOverEnded {
  readonly grants: number
  readonly pending: ReadonlyArray<string>
  readonly approved: number
}

export const emptyStartOverEnded = (): StartOverEnded => {
  const pending: Array<string> = []
  return { grants: 0, pending, approved: 0 }
}

/**
 * Performs start-over cleanup inside the caller's active SQLite write
 * transaction after `localMeta` has already been read and validated in that
 * same transaction. Call `finishStartOverEffects` after the transaction commits.
 */
export const endForStartOverInTx = (
  localMeta: { readonly vaultId: string | null; readonly enforcementGeneration: number; readonly enforcementMode: string },
  now: number,
) =>
  Effect.gen(function* () {
    const sql = yield* SqlClient.SqlClient
    clearAcceptedStartOver(getReadWindowTracker(sql))
    const audit = yield* Audit
    if (localMeta.enforcementMode === "reset_pending" || localMeta.enforcementMode === "fenced") {
      return emptyStartOverEnded()
    }
    const checkReservations = localMeta.enforcementGeneration >= 1 && localMeta.vaultId !== null
    const bundles = yield* Effect.serviceOption(GrantBundles)
    if (Option.isSome(bundles)) {
      yield* bundles.value.expireForStartOverInTx(now)
    }
    const perGate = yield* everyGate((gate) =>
      Effect.gen(function* () {
        const grants = yield* gate.grants
        const approvals = yield* gate.approvals
        const revoked = yield* grants.revokeAll(now, "start-over")
        for (const item of revoked) {
          yield* audit.record({
            kind: "grant.revoke",
            gate: gate.module.id,
            agentId: item.agentId,
            grantId: item.id,
            data: { reason: "start-over" },
          })
        }
        const expiredIds: Array<string> = []
        for (const record of yield* approvals.listPending) {
          if (checkReservations && (yield* hasActiveApprovalReservation(sql, record.id))) continue
          const applied = yield* Effect.option(approvals.apply(record.id, { _tag: "Expire", at: now, reason: "start-over" }))
          if (Option.isNone(applied)) continue
          yield* audit.record({
            kind: "approval.expire",
            gate: gate.module.id,
            agentId: record.agentId,
            approvalId: record.id,
            data: { reason: "start-over", requestId: record.requestId },
          })
          expiredIds.push(record.id)
        }
        let endedApproved = 0
        for (const record of yield* approvals.listApproved(now)) {
          if (checkReservations && (yield* hasActiveApprovalReservation(sql, record.id))) continue
          if (yield* endApproved(gate, record, "start-over", null)) endedApproved += 1
        }
        return { grants: revoked.length, pending: expiredIds, approved: endedApproved }
      }),
    )
    return {
      grants: perGate.reduce((sum, g) => sum + g.grants, 0),
      pending: perGate.flatMap((g) => g.pending),
      approved: perGate.reduce((sum, g) => sum + g.approved, 0),
    } satisfies StartOverEnded
  })

/** Wakes held calls and logs counts after a start-over cleanup transaction commits. */
export const finishStartOverEffects = (ended: StartOverEnded) =>
  Effect.gen(function* () {
    const signals = yield* ApprovalSignals
    yield* Effect.forEach(ended.pending, signals.wake, { discard: true })
    if (ended.grants > 0 || ended.pending.length > 0 || ended.approved > 0) {
      yield* Effect.logInfo(
        `start-over cleanup: ended ${ended.grants} grants, ${ended.pending.length} pending approvals, ${ended.approved} unused approvals`,
      )
    }
  })

/**
 * Ends every live grant, every pending approval and every unused approved
 * approval across every served gate with reason `start-over`, audited in one
 * transaction, then wakes held calls. Returns counts of what ended.
 */
export const endForStartOver = Effect.gen(function* () {
  const sql = yield* SqlClient.SqlClient
  const now = yield* Clock.currentTimeMillis
  const ended = yield* Effect.gen(function* () {
    const localMeta = yield* readLocalMeta
    return yield* endForStartOverInTx(localMeta, now)
  }).pipe(sql.withTransaction, Effect.catchTag("SqlError", Effect.die))

  yield* finishStartOverEffects(ended)
  return ended
})

const syncVaultStartOverWithStatus = (
  state: VaultState,
  options?: { readonly beforeWrite?: () => Effect.Effect<void> },
) =>
  Effect.gen(function* () {
    if (options?.beforeWrite !== undefined) {
      yield* options.beforeWrite()
    }
    const sql = yield* SqlClient.SqlClient
    const now = yield* Clock.currentTimeMillis
    const outcome = yield* Effect.gen(function* () {
      const localMeta = yield* readLocalMeta
      const wm = yield* checkAndAdvancePollWatermarkInTx(localMeta, state, "startOver")
      if (wm.status !== "ok") {
        const emptyDenied: Array<string> = []
        return {
          startedOver: false,
          status: wm.status === "ambiguous_transition" ? ("ambiguous_transition" as const) : ("stale" as const),
          enforced: wm.enforced,
          staleReason: wm.status === "stale" ? wm.staleReason : undefined,
          txEpochGen: 0,
          txWitnessClearGen: 0,
          ended: emptyStartOverEnded(),
          denied: emptyDenied,
          adoptedPauseMeta: undefined,
          adoptedStagedMeta: undefined,
        }
      }
      const kept = yield* readVaultWitness
      const startedOver = shouldEndForStartOver(localMeta, kept, state)
      const ended = startedOver ? yield* endForStartOverInTx(localMeta, now) : emptyStartOverEnded()
      const nextVaultId = state.vault_id === undefined ? (kept?.vaultId ?? null) : state.vault_id
      if (wm.adoptedStagedMeta !== undefined) {
        yield* sql`INSERT INTO vault_witness (id, state_seq, audit_records, vault_id)
                   VALUES (1, ${wm.adoptedStagedMeta.stateSeq}, ${wm.adoptedStagedMeta.auditRecords}, ${wm.adoptedStagedMeta.vaultId})
                   ON CONFLICT (id) DO UPDATE SET
                     state_seq = excluded.state_seq,
                     audit_records = excluded.audit_records,
                     vault_id = excluded.vault_id`
      } else if (kept === undefined) {
        if (state.state_seq !== undefined && state.audit_records !== undefined) {
          yield* sql`INSERT INTO vault_witness (id, state_seq, audit_records, vault_id)
                     VALUES (1, ${state.state_seq}, ${state.audit_records}, ${nextVaultId})
                     ON CONFLICT (id) DO UPDATE SET vault_id = excluded.vault_id`
        } else if (nextVaultId !== null) {
          yield* sql`INSERT INTO vault_witness (id, state_seq, audit_records, vault_id)
                     VALUES (1, 0, 0, ${nextVaultId})
                     ON CONFLICT (id) DO UPDATE SET vault_id = excluded.vault_id`
        }
      } else if (nextVaultId !== kept.vaultId) {
        yield* sql`UPDATE vault_witness SET vault_id = ${nextVaultId} WHERE id = 1`
      }
      // Whenever this tx consumed a single-use `A -> B` start-over authorization, project B's
      // authoritative block list into `agent_blocks` atomically inside this same transaction so
      // retained B blocks take effect with zero gap before any later poll or restart!
      const denied: Array<string> = wm.consumedStagedTransition
        ? yield* applyVaultBlocksInTx(state, { enforced: wm.enforced, advanced: true }, now)
        : []
      return {
        startedOver,
        status: "ok" as const,
        enforced: wm.enforced,
        staleReason: undefined,
        txEpochGen: readDurableAuthorityEpoch(sql).gen,
        txWitnessClearGen: getReadWindowTracker(sql).witnessClearGen,
        ended,
        denied,
        adoptedPauseMeta: wm.adoptedPauseMeta,
        adoptedStagedMeta: wm.adoptedStagedMeta,
      }
    }).pipe(sql.withTransaction, (tx) => withDurableAuthorityWrite(sql, tx), Effect.catchTag("SqlError", Effect.die))

    const tracker = getReadWindowTracker(sql)
    if (outcome.status === "ok") {
      if (outcome.startedOver || outcome.adoptedPauseMeta !== undefined || outcome.adoptedStagedMeta !== undefined) {
        clearAcceptedStartOver(tracker)
      } else {
        const readWin = vaultStateReadWindow(state)
        const noCompetingWriter =
          readDurableAuthorityEpoch(sql).gen === outcome.txEpochGen + 1 &&
          tracker.witnessClearGen === outcome.txWitnessClearGen
        const startSeqStillCurrent =
          readWin !== undefined && (outcome.enforced || readWin.startSeq >= tracker.legacyStartSeq.witnessOrStartOver)
        if (
          noCompetingWriter &&
          startSeqStillCurrent &&
          isConfirmableSameVaultState(state) &&
          (tracker.lastAcceptedStartOver === undefined || readWin.startSeq >= tracker.lastAcceptedStartOver.startSeq)
        ) {
          tracker.lastAcceptedStartOver = Object.freeze({
            startSeq: readWin.startSeq,
            endSeq: readWin.endSeq,
            state: freezeVaultStateSnapshot(state),
          })
        }
      }
    }
    if (outcome.adoptedPauseMeta !== undefined) {
      syncAdoptedPauseHealth(outcome.adoptedPauseMeta)
    } else if (outcome.adoptedStagedMeta !== undefined) {
      syncAdoptedStagedHealth(outcome.adoptedStagedMeta)
    }
    const signals = yield* ApprovalSignals
    yield* Effect.forEach(outcome.denied, signals.wake, { discard: true })
    yield* finishStartOverEffects(outcome.ended)
    return {
      startedOver: outcome.startedOver,
      status: outcome.status,
      enforced: outcome.enforced,
      staleReason: outcome.staleReason,
    }
  })

/**
 * Checks one vault state read for a start-over and updates `vault_id` in
 * `vault_witness` without lowering `state_seq` or `audit_records`, so the
 * rollback witness in `lock-alerts.ts` still alerts once when counts drop.
 * Rechecks durable Gate posture and pinned Vault continuity inside the single
 * SQLite write transaction that performs cleanup and witness updates.
 */
export const syncVaultStartOver = (
  state: VaultState,
  options?: { readonly beforeWrite?: () => Effect.Effect<void> },
) =>
  syncVaultStartOverWithStatus(state, options).pipe(
    Effect.map((res) => res.startedOver),
    Effect.catchCause((cause) => Effect.as(Effect.logWarning("start-over check failed", cause), false)),
  )

const Found = Schema.Tuple([Schema.Struct({ found: Schema.Number })])

const PendingAuthRow = Schema.Struct({
  id: Schema.Number,
  from_vault_id: Schema.String,
  to_vault_id: Schema.String,
})

/**
 * Durable authority snapshot confirmed by `syncStartOverForAuthorize` and
 * rechecked atomically inside `consumeApproved` / `spendGrants` SQLite
 * transactions (and before returning `allow`) so a held foreground request
 * checked under Vault A can never spend, consume, or allow after a competing
 * writer changes durable authority.
 */
export interface ConfirmedAuthorizeAuthority {
  readonly enforcementMode: string
  readonly metaVaultId: string | null
  readonly enforcementGeneration: number
  readonly globalSignoutEpoch: number
  readonly lastFenceSeq: number
  readonly watermarkEpoch: number
  readonly watermarkFenceSeq: number
  readonly witnessVaultId: string | null
  readonly watermarkVaultId: string | null
  readonly pinnedVersionedOrEnforced: boolean
}

/** Optional per-request authority context passed from `authorize.ts` into `flow.ts`. */
export class AuthorizeAuthorityContext extends Context.Service<
  AuthorizeAuthorityContext,
  { readonly confirmed: ConfirmedAuthorizeAuthority }
>()("@scro/web/server/approvals/start-over/AuthorizeAuthorityContext") {}

const readCurrentAuthorizeAuthority = Effect.gen(function* () {
  const sql = yield* SqlClient.SqlClient
  const localMeta = yield* readLocalMeta
  const kept = yield* readVaultWitness.pipe(Effect.orDie)
  const wmRows = yield* Schema.decodeUnknownEffect(Schema.Array(PollWatermarkRow))(
    yield* sql`
      SELECT vault_id, enforcement_generation, legacy_authority_observed,
             fence_seq, global_signout_epoch, state_seq, audit_records,
             blocks_applied_fence_seq, blocks_applied_global_signout_epoch,
             blocks_applied_state_seq, blocks_applied_audit_records,
             blocks_applied_rev, blocks_observed_rev,
             rollback_notified_vault_id, rollback_notified_state_seq, rollback_notified_audit_records
      FROM poll_watermark WHERE id = 1
    `.pipe(Effect.orDie),
  ).pipe(Effect.orDie)
  const wmRow = wmRows[0]
  const pinnedVersionedOrEnforced =
    localMeta.enforcementMode === "enforced" ||
    localMeta.enforcementMode === "reset_pending" ||
    localMeta.enforcementMode === "fenced" ||
    localMeta.vaultId !== null ||
    localMeta.enforcementGeneration >= 1 ||
    (wmRow !== undefined &&
      wmRow.enforcement_generation === 0 &&
      wmRow.legacy_authority_observed === 1 &&
      (wmRow.blocks_applied_rev !== null || wmRow.blocks_observed_rev !== null))
  const watermarkVaultId =
    wmRow !== undefined && (wmRow.enforcement_generation >= 1 || wmRow.legacy_authority_observed === 1)
      ? wmRow.vault_id
      : null
  const watermarkSameEnforced =
    wmRow !== undefined &&
    localMeta.vaultId !== null &&
    wmRow.vault_id === localMeta.vaultId &&
    wmRow.enforcement_generation === localMeta.enforcementGeneration
  return {
    localMeta,
    kept,
    wmRow,
    snapshot: {
      enforcementMode: localMeta.enforcementMode,
      metaVaultId: localMeta.vaultId,
      enforcementGeneration: localMeta.enforcementGeneration,
      globalSignoutEpoch: localMeta.globalSignoutEpoch,
      lastFenceSeq: localMeta.lastFenceSeq,
      watermarkEpoch: watermarkSameEnforced ? wmRow.global_signout_epoch : 0,
      watermarkFenceSeq: watermarkSameEnforced ? wmRow.fence_seq : 0,
      witnessVaultId: kept?.vaultId ?? null,
      watermarkVaultId,
      pinnedVersionedOrEnforced,
    } satisfies ConfirmedAuthorizeAuthority,
  }
})

const hasPendingStagedStartOverFor = (fromVaultId: string | null) =>
  Effect.gen(function* () {
    if (fromVaultId === null) return false
    const sql = yield* SqlClient.SqlClient
    const rows = yield* sql`
      SELECT EXISTS (
        SELECT 1 FROM staged_start_over_authorizations
        WHERE from_vault_id = ${fromVaultId} AND consumed_at IS NULL
      ) AS found
    `.pipe(Effect.flatMap(Schema.decodeUnknownEffect(Found)), Effect.orDie)
    return rows[0].found === 1
  })

const fenceAtLeast = (current: number, expected: number): boolean =>
  Number.isSafeInteger(current) && Number.isSafeInteger(expected) && expected >= 0 && current >= expected

/**
 * Verifies inside the caller's active SQLite transaction that durable Gate
 * authority still matches `expected` (including versioned posture pinning,
 * same-generation epoch and Fence floors, and absence of any unconsumed
 * operator start-over authorization for the current staged Vault), and is not
 * paused (`reset_pending`) or `fenced`.
 */
export const authorizeAuthorityStillValidInTx = (expected: ConfirmedAuthorizeAuthority) =>
  Effect.gen(function* () {
    const sql = yield* SqlClient.SqlClient
    const fenceOpt = yield* Effect.serviceOption(GateFence)
    if (Option.isSome(fenceOpt)) {
      const authPosture = yield* checkDirectAuthorizePostureInTx(sql)
      if (authPosture === "forbidden_frozen") {
        const legacy = yield* readUnfencedAuthorizeBasisInTx(sql)
        if (legacy?.kind !== "confirmed") return false
      }
    }
    const cur = yield* readCurrentAuthorizeAuthority
    if (
      cur.localMeta.enforcementMode === "reset_pending" ||
      cur.localMeta.enforcementMode === "fenced" ||
      cur.localMeta.pendingReconcileVaultId !== null ||
      cur.localMeta.pendingReconcileGeneration !== 0
    ) {
      return false
    }
    if (
      cur.snapshot.pinnedVersionedOrEnforced !== expected.pinnedVersionedOrEnforced ||
      cur.snapshot.enforcementMode !== expected.enforcementMode ||
      cur.snapshot.metaVaultId !== expected.metaVaultId ||
      cur.snapshot.enforcementGeneration !== expected.enforcementGeneration ||
      cur.snapshot.globalSignoutEpoch !== expected.globalSignoutEpoch ||
      !fenceAtLeast(cur.snapshot.lastFenceSeq, expected.lastFenceSeq) ||
      cur.snapshot.watermarkEpoch !== expected.watermarkEpoch ||
      !fenceAtLeast(cur.snapshot.watermarkFenceSeq, expected.watermarkFenceSeq) ||
      cur.snapshot.witnessVaultId !== expected.witnessVaultId ||
      cur.snapshot.watermarkVaultId !== expected.watermarkVaultId
    ) {
      return false
    }
    if (cur.snapshot.enforcementGeneration === 0) {
      const stagedVaultId = cur.snapshot.watermarkVaultId ?? cur.snapshot.witnessVaultId
      if (yield* hasPendingStagedStartOverFor(stagedVaultId)) {
        return false
      }
    }
    return true
  })

/**
 * Shared atomic Fence-first adoption path for `GateFence.reconcileBeforeServe`:
 * when Gate holds a versioned staged Vault A and an unconsumed operator
 * authorization `(A -> B)` in `staged_start_over_authorizations`:
 * 1. Fetches a fresh, complete, authenticated `VaultState` read and verifies it
 *    is an eligible non-overlapping enforced successor B carrying `blocks` + `blocks_rev`.
 * 2. Calls `verifyEnforcedProxy` (real `/v1/devices/commit-reconcile`) to verify
 *    B's cryptographic Fence state and `vault_id` BEFORE consuming `(A -> B)`.
 * 3. Inside ONE atomic SQLite write transaction: consumes `(A -> B)`, runs
 *    `endForStartOverInTx`, updates `vault_witness.vault_id = B`, applies B's
 *    authoritative `blocks` to `agent_blocks` (setting `blocks_applied_rev = blocks_observed_rev`),
 *    and pins `gate_meta` to `reset_pending` so `reconcileBeforeServe` completes
 *    any acks and conditionally reopens `'reset_pending' -> 'enforced'`.
 *
 * Refuses stale, unavailable, fenced, reset_pending, missing-blocks, or mismatched
 * input (and rolls back cleanly on SQLite error) WITHOUT consuming `(A -> B)`.
 */
export const adoptAuthorizedStagedStartOverInFence = <E>(options: {
  readonly readVaultState: Effect.Effect<VaultState, VaultStateUnavailable>
  readonly verifyEnforcedProxy: (input: {
    readonly vaultId: string
    readonly expectedGeneration: number
    readonly minFenceSeq: number
  }) => Effect.Effect<{ readonly proxyGen: number; readonly proxyEpoch: number; readonly proxyFenceSeq: number }, E>
  readonly failFence: (code: string, message: string) => E
}) =>
  Effect.gen(function* () {
    const sql = yield* SqlClient.SqlClient
    const localMeta = yield* readLocalMeta
    if (localMeta.enforcementMode === "fenced") {
      return { adopted: false as const }
    }
    if (localMeta.enforcementGeneration >= 1) {
      return { adopted: false as const }
    }
    const wmRows = yield* Schema.decodeUnknownEffect(Schema.Array(PollWatermarkRow))(
      yield* sql`
        SELECT vault_id, enforcement_generation, legacy_authority_observed,
               fence_seq, global_signout_epoch, state_seq, audit_records,
               blocks_applied_fence_seq, blocks_applied_global_signout_epoch,
               blocks_applied_state_seq, blocks_applied_audit_records,
               blocks_applied_rev, blocks_observed_rev,
               rollback_notified_vault_id, rollback_notified_state_seq, rollback_notified_audit_records
        FROM poll_watermark WHERE id = 1
      `.pipe(Effect.orDie),
    ).pipe(Effect.orDie)
    const wm = wmRows[0]
    if (
      wm === undefined ||
      wm.enforcement_generation !== 0 ||
      wm.legacy_authority_observed !== 1 ||
      wm.vault_id === null ||
      (wm.blocks_applied_rev === null && wm.blocks_observed_rev === null) ||
      (localMeta.vaultId !== null && localMeta.vaultId !== wm.vault_id)
    ) {
      return { adopted: false as const }
    }
    const pendingRows = yield* Schema.decodeUnknownEffect(Schema.Array(PendingAuthRow))(
      yield* sql`
        SELECT id, from_vault_id, to_vault_id
        FROM staged_start_over_authorizations
        WHERE from_vault_id = ${wm.vault_id} AND consumed_at IS NULL
        ORDER BY id DESC LIMIT 1
      `.pipe(Effect.orDie),
    ).pipe(Effect.orDie)
    const pending = pendingRows[0]
    if (pending === undefined) {
      return { adopted: false as const }
    }

    const fallbackStartSeq = allocateVaultStateReadSeq()
    const vsResult = yield* Effect.result(options.readVaultState)
    const fallbackEndSeq = allocateVaultStateReadSeq()
    if (Result.isFailure(vsResult)) {
      return yield* Effect.fail(
        options.failFence(
          "vault_state_unavailable",
          `Fence-first staged start-over adoption requires a fresh complete VaultState read: ${vsResult.failure.detail}`,
        ),
      )
    }
    const vsRaw = vsResult.success
    const tracker = getReadWindowTracker(sql)
    const readWinRaw = vaultStateReadWindow(vsRaw)
    const readWin = readWinRaw ?? { startSeq: fallbackStartSeq, endSeq: fallbackEndSeq }
    const vs = readWinRaw === undefined ? tagVaultStateRead({ ...vsRaw }, fallbackStartSeq, fallbackEndSeq) : vsRaw
    if (
      !isValidEstablishedVersionedState(vs) ||
      vs.vault_id !== pending.to_vault_id ||
      readWin.startSeq <= tracker.legacyAuthorityEndSeq
    ) {
      return yield* Effect.fail(
        options.failFence(
          "fence_mismatch",
          "Fence-first staged start-over adoption refused: VaultState is not a fresh, complete, non-overlapping successor matching the authorized Vault ID.",
        ),
      )
    }

    if (vs.enforcement_mode === "staged") {
      const stagedFields = parseStagedAdoptionFields(vs)
      if (stagedFields === undefined) {
        return yield* Effect.fail(
          options.failFence(
            "fence_mismatch",
            "Fence-first staged start-over adoption refused: staged successor VaultState lacks required counters or blocks metadata.",
          ),
        )
      }
      const now = yield* Clock.currentTimeMillis
      const stagedOutcome = yield* Effect.gen(function* () {
        if (readWin.startSeq <= tracker.legacyAuthorityEndSeq) {
          return undefined
        }
        const singletons = yield* readDirectSingletonsInTx(sql)
        if (singletons === undefined) return undefined
        const { gm, wm: txWm } = singletons
        const validBoundSource = isValidBoundStagedDirectRow(gm) && gm.vault_id === pending.from_vault_id
        const validUnboundSource = isValidUnboundGen0DirectRow(gm)
        const validVersionedPollA =
          txWm.enforcement_generation === 0 &&
          txWm.legacy_authority_observed === 1 &&
          txWm.vault_id === pending.from_vault_id &&
          (txWm.blocks_applied_rev !== null || txWm.blocks_observed_rev !== null)
        if ((!validBoundSource && !validUnboundSource) || !validVersionedPollA) {
          return undefined
        }
        const txMeta = {
          vaultId: gm.vault_id,
          enforcementMode: gm.enforcement_mode,
          enforcementGeneration: gm.enforcement_generation,
        }
        const consumed = yield* sql`
          UPDATE staged_start_over_authorizations
          SET consumed_at = ${now}
          WHERE id = ${pending.id}
            AND from_vault_id = ${pending.from_vault_id}
            AND to_vault_id = ${pending.to_vault_id}
            AND consumed_at IS NULL
          RETURNING id
        `.pipe(Effect.orDie)
        if (consumed.length !== 1) return undefined
        const adoptedStaged = yield* adoptAuthorizedStagedSuccessorInTx(
          sql,
          tracker,
          vs,
          pending.to_vault_id,
          stagedFields,
          readWin,
          pending.from_vault_id,
        )
        if (adoptedStaged === undefined) {
          return yield* Effect.die(new Error("gate_meta changed unexpectedly during Fence-first staged adoption"))
        }
        const kept = yield* readVaultWitness.pipe(Effect.orDie)
        const startedOver = pending.from_vault_id !== pending.to_vault_id || shouldEndForStartOver(txMeta, kept, vs)
        const ended = startedOver ? yield* endForStartOverInTx(txMeta, now) : emptyStartOverEnded()
        yield* sql`INSERT INTO vault_witness (id, state_seq, audit_records, vault_id)
                   VALUES (1, ${stagedFields.stateSeq}, ${stagedFields.auditRecords}, ${pending.to_vault_id})
                   ON CONFLICT (id) DO UPDATE SET
                     state_seq = excluded.state_seq,
                     audit_records = excluded.audit_records,
                     vault_id = excluded.vault_id`
        const denied = yield* applyVaultBlocksInTx(vs, { enforced: false, advanced: true }, now)
        return { adoptedStaged, ended, denied }
      }).pipe(sql.withTransaction, (tx) => withDurableAuthorityWrite(sql, tx), Effect.catchTag("SqlError", Effect.die))

      if (stagedOutcome === undefined) {
        return yield* Effect.fail(
          options.failFence(
            "fence_mismatch",
            "Fence-first staged start-over authorization could not be consumed atomically.",
          ),
        )
      }
      syncAdoptedStagedHealth(stagedOutcome.adoptedStaged)
      const signals = yield* ApprovalSignals
      yield* Effect.forEach(stagedOutcome.denied, signals.wake, { discard: true })
      yield* finishStartOverEffects(stagedOutcome.ended)
      return { adopted: true as const, vaultId: pending.to_vault_id, generation: 0 }
    }

    const enforcedFields = parseEnforcedAdoptionFields(vs)
    if (enforcedFields === undefined) {
      return yield* Effect.fail(
        options.failFence(
          "fence_mismatch",
          "Fence-first staged start-over adoption refused: VaultState is not a fresh, complete, non-overlapping enforced successor matching the authorized Vault ID.",
        ),
      )
    }

    const verified = yield* options.verifyEnforcedProxy({
      vaultId: pending.to_vault_id,
      expectedGeneration: enforcedFields.gen,
      minFenceSeq: enforcedFields.fenceSeq,
    })
    if (
      verified.proxyGen < enforcedFields.gen ||
      verified.proxyFenceSeq < enforcedFields.fenceSeq ||
      verified.proxyEpoch < enforcedFields.epoch
    ) {
      return yield* Effect.fail(
        options.failFence(
          "fence_mismatch",
          "Verified Proxy commit-reconcile authority lags behind the observed successor VaultState.",
        ),
      )
    }

    // Never pair newer verified commit-reconcile authority counters with an earlier VaultState block list:
    // if commit-reconcile observed a newer generation, epoch, or Fence sequence than the initial VaultState,
    // require a fresh complete VaultState at or ahead of the verified authority before consuming `(A -> B)`.
    let finalVs: VaultState = vs
    let finalFields = enforcedFields
    let finalReadWin = readWin
    if (
      verified.proxyGen > enforcedFields.gen ||
      verified.proxyFenceSeq > enforcedFields.fenceSeq ||
      verified.proxyEpoch > enforcedFields.epoch
    ) {
      const fallbackStartSeq2 = allocateVaultStateReadSeq()
      const refreshedResult = yield* Effect.result(options.readVaultState)
      const fallbackEndSeq2 = allocateVaultStateReadSeq()
      if (Result.isFailure(refreshedResult)) {
        return yield* Effect.fail(
          options.failFence(
            "vault_state_unavailable",
            `Fence-first staged start-over adoption requires a fresh VaultState matching advanced verified authority: ${refreshedResult.failure.detail}`,
          ),
        )
      }
      const vs2Raw = refreshedResult.success
      const readWin2Raw = vaultStateReadWindow(vs2Raw)
      const readWin2 = readWin2Raw ?? { startSeq: fallbackStartSeq2, endSeq: fallbackEndSeq2 }
      const vs2 = readWin2Raw === undefined ? tagVaultStateRead({ ...vs2Raw }, fallbackStartSeq2, fallbackEndSeq2) : vs2Raw
      const fields2 = parseEnforcedAdoptionFields(vs2)
      if (
        !isValidEstablishedVersionedState(vs2) ||
        vs2.vault_id !== pending.to_vault_id ||
        fields2 === undefined ||
        readWin2.startSeq <= tracker.legacyAuthorityEndSeq ||
        fields2.gen !== verified.proxyGen ||
        fields2.fenceSeq < verified.proxyFenceSeq ||
        fields2.epoch < verified.proxyEpoch
      ) {
        return yield* Effect.fail(
          options.failFence(
            "fence_mismatch",
            "Refreshed VaultState does not match the advanced verified Proxy authority; refusing adoption without consuming operator evidence.",
          ),
        )
      }
      finalVs = vs2
      finalFields = fields2
      finalReadWin = readWin2
    }

    const now = yield* Clock.currentTimeMillis
    const outcome = yield* Effect.gen(function* () {
      if (finalReadWin !== undefined && finalReadWin.startSeq <= tracker.legacyAuthorityEndSeq) {
        return undefined
      }
      const txMeta = yield* readLocalMeta
      if (
        (txMeta.vaultId !== null && txMeta.vaultId !== pending.from_vault_id) ||
        (txMeta.enforcementMode !== "staged" && txMeta.enforcementMode !== "uninitialized") ||
        txMeta.enforcementGeneration !== 0 ||
        txMeta.pendingReconcileVaultId !== null ||
        txMeta.pendingReconcileGeneration !== 0
      ) {
        return undefined
      }
      const consumed = yield* sql`
        UPDATE staged_start_over_authorizations
        SET consumed_at = ${now}
        WHERE id = ${pending.id}
          AND from_vault_id = ${pending.from_vault_id}
          AND to_vault_id = ${pending.to_vault_id}
          AND consumed_at IS NULL
        RETURNING id
      `.pipe(Effect.orDie)
      if (consumed.length !== 1) return undefined
      const adopted = yield* adoptAuthorizedEnforcedSuccessorInTx(
        sql,
        tracker,
        finalVs,
        pending.to_vault_id,
        finalFields,
        finalReadWin,
        { fromVaultId: pending.from_vault_id },
      )
      if (adopted === undefined) {
        return yield* Effect.die(new Error("gate_meta changed unexpectedly during Fence-first adoption"))
      }
      const kept = yield* readVaultWitness.pipe(Effect.orDie)
      const startedOver = shouldEndForStartOver(txMeta, kept, finalVs)
      const ended = startedOver ? yield* endForStartOverInTx(txMeta, now) : emptyStartOverEnded()
      if (kept === undefined) {
        yield* sql`INSERT INTO vault_witness (id, state_seq, audit_records, vault_id)
                   VALUES (1, ${finalFields.stateSeq}, ${finalFields.auditRecords}, ${pending.to_vault_id})
                   ON CONFLICT (id) DO UPDATE SET vault_id = excluded.vault_id`
      } else if (pending.to_vault_id !== kept.vaultId) {
        yield* sql`UPDATE vault_witness SET vault_id = ${pending.to_vault_id} WHERE id = 1`
      }
      const denied = yield* applyVaultBlocksInTx(finalVs, { enforced: true, advanced: true }, now)
      return { adopted, ended, denied }
    }).pipe(sql.withTransaction, (tx) => withDurableAuthorityWrite(sql, tx), Effect.catchTag("SqlError", Effect.die))

    if (outcome === undefined) {
      return yield* Effect.fail(
        options.failFence(
          "fence_mismatch",
          "Fence-first staged start-over authorization could not be consumed atomically.",
        ),
      )
    }
    syncAdoptedPauseHealth(outcome.adopted)
    const signals = yield* ApprovalSignals
    yield* Effect.forEach(outcome.denied, signals.wake, { discard: true })
    yield* finishStartOverEffects(outcome.ended)
    return { adopted: true as const, vaultId: pending.to_vault_id, generation: finalFields.gen }
  })

const CountRow = Schema.Tuple([Schema.Struct({ n: Schema.Number })])

/**
 * Verifies that the local Gate SQLite database is genuinely pristine for initial
 * paired first-setup adoption (`vault.setup` -> `enforced`, `gen = 1`).
 * A `NULL` `gate_meta.vault_id` alone is never sufficient: any prior Vault identity,
 * non-zero floor/revision, staged start-over authorization, session, sign-in,
 * approval, grant, policy version, or commit ledger history disqualifies initial
 * adoption and keeps staged Start Over / restart / rollback rules in force.
 */
const DirectGateMetaRow = Schema.Struct({
  vault_id: Schema.NullOr(Schema.String),
  enforcement_mode: Schema.Literals(["uninitialized", "staged", "enforced", "reset_pending", "fenced"]),
  enforcement_generation: Schema.Number,
  global_signout_epoch: Schema.Number,
  last_fence_seq: Schema.Number,
  last_rev_seq: Schema.Number,
  pending_reconcile_vault_id: Schema.NullOr(Schema.String),
  pending_reconcile_generation: Schema.Number,
  pending_initial_setup_genesis: Schema.Number,
  initial_genesis_fence_witness: Schema.NullOr(Schema.String),
})

const DirectCommitWatermarkRow = Schema.Struct({
  contiguous_terminal_seq: Schema.Number,
  applied_digest_chain: Schema.NullOr(Schema.String),
  gc_floor_commit_seq: Schema.Number,
})

const DirectRevocationCursorRow = Schema.Struct({
  vault_id: Schema.NullOr(Schema.String),
  enforcement_generation: Schema.Number,
  last_rev_seq: Schema.Number,
})

const isPristineFirstSetupDbInTx = (
  sql: SqlClient.SqlClient,
): Effect.Effect<boolean, never, SqlClient.SqlClient> =>
  Effect.gen(function* () {
    // Query all 4 migration-seeded singletons directly by `WHERE id = 1` (never via `readLocalMeta`,
    // which synthesizes defaults if `gate_meta` is missing) and fail closed on missing rows or missing columns.
    const metaRowsResult = yield* Effect.result(
      sql`
        SELECT vault_id, enforcement_mode, enforcement_generation, global_signout_epoch,
               last_fence_seq, last_rev_seq, pending_reconcile_vault_id, pending_reconcile_generation,
               pending_initial_setup_genesis, initial_genesis_fence_witness
        FROM gate_meta WHERE id = 1
      `,
    )
    if (Result.isFailure(metaRowsResult)) return false
    const metaRowsOpt = Schema.decodeUnknownOption(Schema.Array(DirectGateMetaRow))(metaRowsResult.success)
    if (Option.isNone(metaRowsOpt) || metaRowsOpt.value.length !== 1) return false
    const gm = metaRowsOpt.value[0]
    if (gm === undefined) return false
    if (
      gm.vault_id !== null ||
      (gm.enforcement_mode !== "uninitialized" && gm.enforcement_mode !== "staged") ||
      gm.enforcement_generation !== 0 ||
      gm.global_signout_epoch !== 0 ||
      gm.last_fence_seq !== 0 ||
      gm.last_rev_seq !== 0 ||
      gm.pending_reconcile_vault_id !== null ||
      gm.pending_reconcile_generation !== 0 ||
      gm.pending_initial_setup_genesis !== 0 ||
      gm.initial_genesis_fence_witness !== null
    ) {
      return false
    }

    const commitWmRowsOpt = Schema.decodeUnknownOption(Schema.Array(DirectCommitWatermarkRow))(
      yield* sql`
        SELECT contiguous_terminal_seq, applied_digest_chain, gc_floor_commit_seq
        FROM gate_commit_watermarks WHERE id = 1
      `.pipe(Effect.orDie),
    )
    if (Option.isNone(commitWmRowsOpt) || commitWmRowsOpt.value.length !== 1) return false
    const cwm = commitWmRowsOpt.value[0]
    if (cwm === undefined) return false
    if (cwm.contiguous_terminal_seq !== 0 || cwm.applied_digest_chain !== null || cwm.gc_floor_commit_seq !== 0) {
      return false
    }

    const revCursorRowsOpt = Schema.decodeUnknownOption(Schema.Array(DirectRevocationCursorRow))(
      yield* sql`
        SELECT vault_id, enforcement_generation, last_rev_seq
        FROM revocation_cursor WHERE id = 1
      `.pipe(Effect.orDie),
    )
    if (Option.isNone(revCursorRowsOpt) || revCursorRowsOpt.value.length !== 1) return false
    const rc = revCursorRowsOpt.value[0]
    if (rc === undefined) return false
    if (rc.vault_id !== null || rc.enforcement_generation !== 0 || rc.last_rev_seq !== 0) {
      return false
    }

    const wmRows = yield* Schema.decodeUnknownEffect(Schema.Array(PollWatermarkRow))(
      yield* sql`
        SELECT vault_id, enforcement_generation, legacy_authority_observed,
               fence_seq, global_signout_epoch, state_seq, audit_records,
               blocks_applied_fence_seq, blocks_applied_global_signout_epoch,
               blocks_applied_state_seq, blocks_applied_audit_records,
               blocks_applied_rev, blocks_observed_rev,
               rollback_notified_vault_id, rollback_notified_state_seq, rollback_notified_audit_records
        FROM poll_watermark WHERE id = 1
      `.pipe(Effect.orDie),
    ).pipe(Effect.orDie)
    if (wmRows.length !== 1) return false
    const wm = wmRows[0]
    if (wm === undefined) return false
    if (
      wm.vault_id !== null ||
      wm.enforcement_generation !== 0 ||
      (wm.legacy_authority_observed !== 0 && wm.legacy_authority_observed !== 1) ||
      wm.fence_seq !== 0 ||
      wm.global_signout_epoch !== 0 ||
      wm.state_seq !== 0 ||
      wm.audit_records !== 0 ||
      wm.blocks_applied_fence_seq !== 0 ||
      wm.blocks_applied_global_signout_epoch !== 0 ||
      wm.blocks_applied_state_seq !== 0 ||
      wm.blocks_applied_audit_records !== 0 ||
      wm.blocks_applied_rev !== null ||
      wm.blocks_observed_rev !== null ||
      wm.rollback_notified_vault_id !== null ||
      wm.rollback_notified_state_seq !== null ||
      wm.rollback_notified_audit_records !== null
    ) {
      return false
    }
    const kept = yield* readVaultWitness.pipe(Effect.orDie)
    if (kept !== undefined && (kept.vaultId !== null || kept.stateSeq !== 0 || kept.auditRecords !== 0)) {
      return false
    }
    // security_notice_cursor/deliveries are carved out: the security-events poller writes them
    // pre-binding (vault setup/unlock events), which wedged first-setup adoption forever. The
    // adoption transaction resets those rows at seal (see adoptInitialEnforcedSetupInFence), and
    // ingest is paused for the adoption window, so no pre-binding delivery can send afterward.
    const [priorRows] = yield* Schema.decodeUnknownEffect(CountRow)(
      yield* sql`
        SELECT (
          (SELECT count(*) FROM staged_start_over_authorizations) +
          (SELECT count(*) FROM gate_commit_ledger) +
          (SELECT count(*) FROM pending_commits) +
          (SELECT count(*) FROM revoked_devices) +
          (SELECT count(*) FROM sessions) +
          (SELECT count(*) FROM signins) +
          (SELECT count(*) FROM ceremonies) +
          (SELECT count(*) FROM policy_drafts) +
          (SELECT count(*) FROM sign_counts) +
          (SELECT count(*) FROM passkey_changes) +
          (SELECT count(*) FROM proposals) +
          (SELECT count(*) FROM approvals) +
          (SELECT count(*) FROM grants) +
          (SELECT count(*) FROM consumed_relay_auths) +
          (SELECT count(*) FROM policy_versions) +
          (SELECT count(*) FROM agent_blocks) +
          (SELECT count(*) FROM instance_blocks) +
          (SELECT count(*) FROM push_subscriptions) +
          (SELECT count(*) FROM deferred_block_narrowings) +
          (SELECT count(*) FROM audit) +
          (SELECT count(*) FROM frozen_branches) +
          (SELECT count(*) FROM account_checks) +
          (SELECT count(*) FROM workflow_scans) +
          (SELECT count(*) FROM person_settings) +
          (SELECT count(*) FROM approval_signatures) +
          (SELECT count(*) FROM principal_signout_epochs) +
          (SELECT count(*) FROM waiting_seen)
        ) AS n
      `.pipe(Effect.orDie),
    ).pipe(Effect.orDie)
    return priorRows.n === 0
  })

/**
 * Initial paired first-setup adoption (`vault.setup` on a pristine Gate DB -> `enforced`, `gen = 1`).
 *
 * Strictly limited to an unseeded pristine Gate DB (no prior Vault identity, staged watermark,
 * authorization, session, approval, grant, policy, or commit history) paired with an independently
 * verified Proxy/Fence generation-1 genesis with a zero commit floor (`POST /v1/devices/commit-reconcile`).
 * Persists the binding atomically in `reset_pending` with `pending_initial_setup_genesis = 1` so protected
 * ingress stays closed until `GateFence.reconcileBeforeServe` verifies and reopens `(1, NULL) -> (1, W)`.
 */
export const adoptInitialEnforcedSetupInFence = <E>(options: {
  readonly readVaultState: Effect.Effect<VaultState, VaultStateUnavailable>
  readonly verifyInitialEnforcedGenesis: (input: {
    readonly vaultId: string
    readonly minFenceSeq: number
  }) => Effect.Effect<{ readonly proxyEpoch: number; readonly proxyFenceSeq: number; readonly fenceWitnessHash: string }, E>
  readonly failFence: (code: string, message: string) => E
}) => {
  // Pause background ingest writers for the whole adoption window (quiesced at their cycle
  // boundary, resumed in `ensuring` on success and failure alike; cursors replay from the
  // Vault afterward, so nothing is lost). See the security_notice carve-out in the pristine
  // check: rows written before the pause are reset by the adoption transaction at seal.
  pauseBackgroundIngest()
  const run = Effect.gen(function* () {
    const sql = yield* SqlClient.SqlClient
    if (!(yield* isPristineFirstSetupDbInTx(sql))) {
      return { adopted: false as const }
    }

    // Bounded revalidating retry: each attempt re-reads the VaultState, re-verifies genesis,
    // and re-runs the transaction (pristine recheck included). Deterministic refusals above
    // and below exit immediately; only an undefined transaction outcome (DB state changed
    // under the adoption) retries, and exhaustion keeps the terminal fail-closed refusal.
    let adoptedOutcome: { readonly adopted: AdoptedPauseMeta; readonly denied: Array<string> } | undefined
    let targetVaultId = ""
    for (let attempt = 0; attempt < 3 && adoptedOutcome === undefined; attempt++) {
    const vsResult = yield* Effect.result(options.readVaultState)
    if (Result.isFailure(vsResult)) {
      return { adopted: false as const }
    }
    const vs = vsResult.success
    if (
      vs.vault === "uninitialized" ||
      vs.enforcement_mode === undefined ||
      vs.enforcement_mode === "staged" ||
      vs.enforcement_generation === "0"
    ) {
      return { adopted: false as const }
    }
    if (vs.enforcement_mode !== "enforced") {
      return yield* Effect.fail(
        options.failFence(
          "fence_mismatch",
          `Initial paired setup refused: Proxy VaultState is in non-enforced posture (${vs.enforcement_mode}).`,
        ),
      )
    }

    const tracker = getReadWindowTracker(sql)
    const readWin = vaultStateReadWindow(vs)
    const enforcedFields = parseEnforcedAdoptionFields(vs)
    if (
      !isValidEstablishedVersionedState(vs) ||
      vs.vault_id === undefined ||
      vs.vault_id === null ||
      enforcedFields === undefined ||
      enforcedFields.gen !== 1 ||
      enforcedFields.epoch !== 1 ||
      (readWin !== undefined && readWin.startSeq <= tracker.legacyAuthorityEndSeq)
    ) {
      return yield* Effect.fail(
        options.failFence(
          "fence_mismatch",
          "Initial paired setup refused: Proxy VaultState is not a fresh, versioned generation-1 enforced genesis.",
        ),
      )
    }

    targetVaultId = vs.vault_id
    const verified = yield* options.verifyInitialEnforcedGenesis({
      vaultId: targetVaultId,
      minFenceSeq: enforcedFields.fenceSeq,
    })
    if (verified.proxyFenceSeq < enforcedFields.fenceSeq || verified.proxyEpoch < enforcedFields.epoch) {
      return yield* Effect.fail(
        options.failFence(
          "fence_mismatch",
          "Initial paired setup refused: verified Proxy commit-reconcile genesis lags behind VaultState.",
        ),
      )
    }

    let finalVs: VaultState = vs
    let finalFields = enforcedFields
    let finalReadWin = readWin
    if (verified.proxyFenceSeq > enforcedFields.fenceSeq || verified.proxyEpoch > enforcedFields.epoch) {
      const refreshedResult = yield* Effect.result(options.readVaultState)
      if (Result.isFailure(refreshedResult)) {
        return yield* Effect.fail(
          options.failFence(
            "vault_state_unavailable",
            `Initial paired setup requires a fresh VaultState matching verified genesis authority: ${refreshedResult.failure.detail}`,
          ),
        )
      }
      const vs2 = refreshedResult.success
      const readWin2 = vaultStateReadWindow(vs2)
      const fields2 = parseEnforcedAdoptionFields(vs2)
      if (
        !isValidEstablishedVersionedState(vs2) ||
        vs2.vault_id !== targetVaultId ||
        fields2 === undefined ||
        fields2.gen !== 1 ||
        fields2.epoch !== 1 ||
        (readWin2 !== undefined && readWin2.startSeq <= tracker.legacyAuthorityEndSeq) ||
        fields2.fenceSeq < verified.proxyFenceSeq ||
        fields2.epoch < verified.proxyEpoch
      ) {
        return yield* Effect.fail(
          options.failFence(
            "fence_mismatch",
            "Initial paired setup refused: refreshed VaultState disagrees with verified generation-1 genesis.",
          ),
        )
      }
      finalVs = vs2
      finalFields = fields2
      finalReadWin = readWin2
    }

    const now = yield* Clock.currentTimeMillis
    const commitTx = Effect.gen(function* () {
      if (!(yield* isPristineFirstSetupDbInTx(sql))) {
        return undefined
      }
      const adopted = yield* adoptAuthorizedEnforcedSuccessorInTx(
        sql,
        tracker,
        finalVs,
        targetVaultId,
        finalFields,
        finalReadWin,
        { initialFirstSetup: true },
      )
      if (adopted === undefined) {
        return undefined
      }
      yield* sql`
        INSERT INTO vault_witness (id, state_seq, audit_records, vault_id)
        VALUES (1, ${finalFields.stateSeq}, ${finalFields.auditRecords}, ${targetVaultId})
        ON CONFLICT (id) DO UPDATE SET
          state_seq = excluded.state_seq,
          audit_records = excluded.audit_records,
          vault_id = excluded.vault_id
      `.pipe(Effect.orDie)
      // Reset the carved-out security-notice rows at seal: pre-binding deliveries never send
      // after binding, and the cursor resumes from its preserved sequence under the new
      // vault/generation instead of replaying the pre-binding backlog.
      yield* sql`DELETE FROM security_notice_deliveries`.pipe(Effect.orDie)
      yield* sql`
        INSERT INTO security_notice_cursor (id, vault_id, enforcement_generation, last_event_seq)
        VALUES (1, ${targetVaultId}, '1', COALESCE((SELECT last_event_seq FROM security_notice_cursor WHERE id = 1), '0'))
        ON CONFLICT (id) DO UPDATE SET vault_id = excluded.vault_id, enforcement_generation = '1'
      `.pipe(Effect.orDie)
      const denied = yield* applyVaultBlocksInTx(finalVs, { enforced: true, advanced: true }, now)
      return { adopted, denied }
    }).pipe(sql.withTransaction, (tx) => withDurableAuthorityWrite(sql, tx), Effect.catchTag("SqlError", Effect.die))

    adoptedOutcome = yield* commitTx
    }
    const outcome = adoptedOutcome

    if (outcome === undefined) {
      return yield* Effect.fail(
        options.failFence(
          "fence_mismatch",
          "Initial paired setup could not commit atomically because Gate DB state changed before binding.",
        ),
      )
    }
    syncAdoptedPauseHealth(outcome.adopted)
    const signals = yield* ApprovalSignals
    yield* Effect.forEach(outcome.denied, signals.wake, { discard: true })
    return { adopted: true as const, vaultId: targetVaultId, generation: 1 as const }
  })
  return run.pipe(Effect.ensuring(Effect.sync(() => resumeBackgroundIngest())))
}

const authorityMatchesReadState = (snapshot: ConfirmedAuthorizeAuthority, readState: VaultState): boolean => {
  const readVaultId = readState.vault_id ?? null
  if (snapshot.enforcementGeneration >= 1) {
    if (
      readState.enforcement_mode !== "enforced" ||
      readVaultId === null ||
      snapshot.metaVaultId !== readVaultId ||
      snapshot.witnessVaultId !== readVaultId ||
      readState.enforcement_generation !== String(snapshot.enforcementGeneration) ||
      readState.global_signout_epoch === undefined ||
      readState.fence_seq === undefined
    ) {
      return false
    }
    const readEpoch = Number(readState.global_signout_epoch)
    const readFenceSeq = Number(readState.fence_seq)
    const effectiveEpoch = Math.max(snapshot.globalSignoutEpoch, snapshot.watermarkEpoch)
    const effectiveFenceSeq = Math.max(snapshot.lastFenceSeq, snapshot.watermarkFenceSeq)
    return readEpoch === effectiveEpoch && readFenceSeq === effectiveFenceSeq
  }
  if (snapshot.pinnedVersionedOrEnforced) {
    const expectedVaultId = snapshot.metaVaultId ?? snapshot.watermarkVaultId
    return (
      readState.enforcement_mode === "staged" &&
      readVaultId !== null &&
      expectedVaultId === readVaultId &&
      snapshot.watermarkVaultId === readVaultId &&
      snapshot.witnessVaultId === readVaultId &&
      readState.blocks_rev !== undefined
    )
  }
  return snapshot.enforcementGeneration === 0 && snapshot.witnessVaultId === readVaultId
}

const legacyAuthorizeWitness = (state: VaultState) => {
  if (
    state.vault === "uninitialized" ||
    state.vault_id === undefined || state.vault_id === null || !isHex64(state.vault_id) ||
    state.enforcement_mode !== undefined || state.enforcement_generation !== undefined ||
    state.global_signout_epoch !== undefined || state.fence_seq !== undefined || state.blocks_rev !== undefined ||
    state.state_seq === undefined || state.audit_records === undefined
  ) return undefined
  return { vaultId: state.vault_id, stateSeq: state.state_seq, auditRecords: state.audit_records }
}

const syncUnfencedAuthorize = (sql: SqlClient.SqlClient) =>
  Effect.gen(function* () {
    const before = yield* readUnfencedAuthorizeBasisInTx(sql).pipe(sql.withTransaction)
    if (before === undefined) return undefined
    const read = yield* Effect.result((yield* ProxyVaultState).read)
    if (Result.isFailure(read)) return undefined
    const incoming = legacyAuthorizeWitness(read.success)
    if (incoming === undefined) return undefined

    const tx = Effect.gen(function* () {
      const current = yield* readUnfencedAuthorizeBasisInTx(sql)
      if (current === undefined || (current.kind === "genesis" && before.kind !== "genesis")) return undefined
      if (current.creationVaultId !== null && current.creationVaultId !== incoming.vaultId) return undefined
      const kept = current.witness
      if (kept?.vaultId !== undefined && kept.vaultId !== null && kept.vaultId !== incoming.vaultId) return undefined
      if (incoming.stateSeq < current.stateSeqFloor || incoming.auditRecords < current.auditRecordsFloor) return undefined
      if (current.kind !== "confirmed" || kept === undefined || incoming.stateSeq !== kept.stateSeq || incoming.auditRecords !== kept.auditRecords) {
        yield* sql`
          UPDATE poll_watermark
          SET vault_id = ${incoming.vaultId}, legacy_authority_observed = 1,
              state_seq = ${incoming.stateSeq}, audit_records = ${incoming.auditRecords}
          WHERE id = 1
        `
        yield* sql`
          INSERT INTO vault_witness (id, vault_id, state_seq, audit_records)
          VALUES (1, ${incoming.vaultId}, ${incoming.stateSeq}, ${incoming.auditRecords})
          ON CONFLICT (id) DO UPDATE SET
            vault_id = excluded.vault_id, state_seq = excluded.state_seq, audit_records = excluded.audit_records
        `
        bumpDurableAuthorityGen(sql)
      }
      return (yield* readCurrentAuthorizeAuthority).snapshot
    }).pipe(sql.withTransaction)
    return yield* withDurableAuthorityWrite(sql, tx)
  })

export const syncStartOverForAuthorize = (
  agentId: string,
  options?: { readonly afterSync?: () => Effect.Effect<void> },
) =>
  Effect.gen(function* () {
    const sql = yield* SqlClient.SqlClient
    const now = yield* Clock.currentTimeMillis
    const lower = agentId.toLowerCase()
    const fenceOpt = yield* Effect.serviceOption(GateFence)
    if (Option.isSome(fenceOpt)) {
      const authPosture = yield* checkDirectAuthorizePostureInTx(sql)
      if (authPosture === "forbidden_frozen") {
        return yield* syncUnfencedAuthorize(sql)
      }
    }
    const initialAuth = yield* readCurrentAuthorizeAuthority
    if (
      initialAuth.localMeta.enforcementMode === "reset_pending" ||
      initialAuth.localMeta.enforcementMode === "fenced" ||
      initialAuth.localMeta.pendingReconcileVaultId !== null ||
      initialAuth.localMeta.pendingReconcileGeneration !== 0
    ) {
      return undefined
    }
    const kept = initialAuth.kept
    const pinnedVersionedOrEnforced = initialAuth.snapshot.pinnedVersionedOrEnforced
    const unboundWithWitnessVaultId =
      initialAuth.localMeta.vaultId === null && kept !== undefined && kept.vaultId !== null
    const needsCheck =
      pinnedVersionedOrEnforced ||
      unboundWithWitnessVaultId ||
      kept === undefined ||
      kept.vaultId === null ||
      (yield* sql`SELECT EXISTS (
                    SELECT 1 FROM grants WHERE agent_id = ${lower} AND expires_at > ${now} AND used < uses AND revoked_at IS NULL
                    UNION ALL
                    SELECT 1 FROM approvals WHERE agent_id = ${lower} AND status IN ('pending', 'approved')
                  ) AS found`.pipe(
        Effect.flatMap(Schema.decodeUnknownEffect(Found)),
        Effect.map(([row]) => row.found === 1),
      ))
    if (!needsCheck) {
      if (
        initialAuth.snapshot.enforcementGeneration === 0 &&
        (yield* hasPendingStagedStartOverFor(initialAuth.snapshot.watermarkVaultId ?? initialAuth.snapshot.witnessVaultId))
      ) {
        return undefined
      }
      return initialAuth.snapshot
    }
    const finalizeConfirmed = (readState: VaultState) =>
      Effect.gen(function* () {
        if (options?.afterSync !== undefined) {
          yield* options.afterSync()
        }
        const after = yield* readCurrentAuthorizeAuthority
        if (
          after.localMeta.enforcementMode === "reset_pending" ||
          after.localMeta.enforcementMode === "fenced" ||
          after.localMeta.pendingReconcileVaultId !== null ||
          after.localMeta.pendingReconcileGeneration !== 0
        ) {
          return undefined
        }
        if (
          after.snapshot.enforcementGeneration === 0 &&
          (yield* hasPendingStagedStartOverFor(after.snapshot.watermarkVaultId ?? after.snapshot.witnessVaultId))
        ) {
          return undefined
        }
        if (!authorityMatchesReadState(after.snapshot, readState)) {
          return undefined
        }
        return after.snapshot
      })
    const finalizeLegacyUnavailable = Effect.gen(function* () {
      const after = yield* readCurrentAuthorizeAuthority
      if (
        after.localMeta.enforcementMode === "reset_pending" ||
        after.localMeta.enforcementMode === "fenced" ||
        after.localMeta.pendingReconcileVaultId !== null ||
        after.localMeta.pendingReconcileGeneration !== 0 ||
        after.snapshot.pinnedVersionedOrEnforced ||
        after.snapshot.enforcementGeneration !== 0 ||
        after.snapshot.witnessVaultId !== initialAuth.snapshot.witnessVaultId
      ) {
        return undefined
      }
      return after.snapshot
    })
    const proxyVaultState = yield* ProxyVaultState
    const tracker = getReadWindowTracker(sql)
    const readWithWindow = Effect.gen(function* () {
      const callStartSeq = allocateVaultStateReadSeq()
      const res = yield* Effect.result(proxyVaultState.read)
      const eSeq = allocateVaultStateReadSeq()
      if (Result.isFailure(res)) {
        return { callStartSeq, freshlyStarted: false, result: res } as const
      }
      const existingWin = vaultStateReadWindow(res.success)
      if (existingWin === undefined) {
        return {
          callStartSeq,
          freshlyStarted: true,
          result: Result.succeed(tagVaultStateRead({ ...res.success }, callStartSeq, eSeq)),
        } as const
      }
      return {
        callStartSeq,
        freshlyStarted: existingWin.startSeq >= callStartSeq,
        result: res,
      } as const
    })
    const tryConcurrentWitness = (
      callStartSeq: number,
      freshlyStarted: boolean,
      readState: VaultState,
      staleReason: ConcurrentStaleReason | undefined,
      enforced: boolean,
    ) =>
      Effect.gen(function* () {
        if (!freshlyStarted || staleReason === undefined) return undefined
        // For staged `blocks_rev < floorRev` overlap, always require a fresh re-read to
        // positively confirm the proxy now reports `blocks_rev >= floorRev`.
        if (staleReason === "concurrent_overlap" && !enforced) return undefined
        const accepted = tracker.lastAcceptedStartOver
        if (accepted === undefined || accepted.startSeq < callStartSeq) return undefined
        if (!sameAuthorityForConcurrentWitness(readState, accepted.state)) return undefined
        const live = yield* readCurrentAuthorizeAuthority
        if (
          live.localMeta.enforcementMode === "reset_pending" ||
          live.localMeta.enforcementMode === "fenced" ||
          live.localMeta.pendingReconcileVaultId !== null ||
          live.localMeta.pendingReconcileGeneration !== 0
        ) {
          return undefined
        }
        const wm = live.wmRow
        if (wm === undefined) return undefined
        const acceptedState = accepted.state
        if (conflictsWithPinnedEnforcedVault(live.localMeta, acceptedState)) {
          return undefined
        }
        const acceptedRev =
          acceptedState.blocks_rev !== undefined ? parseUint64Decimal(acceptedState.blocks_rev) : undefined
        const wmAppliedRev = wm.blocks_applied_rev !== null ? parseUint64Decimal(wm.blocks_applied_rev) : undefined
        const wmObservedRev = wm.blocks_observed_rev !== null ? parseUint64Decimal(wm.blocks_observed_rev) : undefined
        const currentFloorRev = maxBigInt(wmAppliedRev, wmObservedRev)
        if (currentFloorRev !== undefined && (acceptedRev === undefined || acceptedRev < currentFloorRev)) {
          return undefined
        }
        if (enforced) {
          if (
            live.localMeta.enforcementMode !== "enforced" ||
            live.localMeta.vaultId === null ||
            live.localMeta.vaultId !== acceptedState.vault_id ||
            wm.vault_id !== acceptedState.vault_id ||
            wm.enforcement_generation !== live.localMeta.enforcementGeneration ||
            acceptedState.enforcement_mode !== "enforced" ||
            acceptedState.enforcement_generation !== String(live.localMeta.enforcementGeneration) ||
            acceptedState.global_signout_epoch === undefined ||
            acceptedState.fence_seq === undefined ||
            acceptedState.state_seq === undefined ||
            acceptedState.audit_records === undefined
          ) {
            return undefined
          }
          const acceptedEpoch = Number(acceptedState.global_signout_epoch)
          const acceptedFenceSeq = Number(acceptedState.fence_seq)
          if (
            acceptedEpoch !== Math.max(live.localMeta.globalSignoutEpoch, wm.global_signout_epoch) ||
            acceptedFenceSeq !== Math.max(live.localMeta.lastFenceSeq, wm.fence_seq) ||
            acceptedState.state_seq < wm.state_seq ||
            acceptedState.audit_records < wm.audit_records
          ) {
            return undefined
          }
          return acceptedState
        }
        if (
          live.localMeta.enforcementGeneration !== 0 ||
          (live.localMeta.vaultId !== null && live.localMeta.vaultId !== acceptedState.vault_id) ||
          wm.enforcement_generation !== 0 ||
          wm.legacy_authority_observed !== 1 ||
          wm.vault_id !== acceptedState.vault_id
        ) {
          return undefined
        }
        const requiredEpoch = Math.max(live.localMeta.globalSignoutEpoch, wm.global_signout_epoch)
        if (requiredEpoch > 0) {
          const acceptedEpoch = parseSafeCounter(acceptedState.global_signout_epoch, false)
          if (acceptedEpoch === undefined || acceptedEpoch < requiredEpoch) return undefined
        }
        const requiredFenceSeq = Math.max(live.localMeta.lastFenceSeq, wm.fence_seq)
        if (requiredFenceSeq > 0) {
          const acceptedFenceSeq = parseSafeCounter(acceptedState.fence_seq, true)
          if (acceptedFenceSeq === undefined || acceptedFenceSeq < requiredFenceSeq) return undefined
        }
        if (wm.state_seq > 0 && (acceptedState.state_seq === undefined || acceptedState.state_seq < wm.state_seq)) {
          return undefined
        }
        if (
          wm.audit_records > 0 &&
          (acceptedState.audit_records === undefined || acceptedState.audit_records < wm.audit_records)
        ) {
          return undefined
        }
        return acceptedState
      })
    const initialRead = yield* readWithWindow
    if (Result.isFailure(initialRead.result)) {
      return Option.isSome(fenceOpt) || pinnedVersionedOrEnforced ? undefined : yield* finalizeLegacyUnavailable
    }
    const isUnsettledStartOver = (state: VaultState, status: "ok" | "stale" | "ambiguous_transition") =>
      status === "ambiguous_transition" ||
      (status === "stale" &&
        (pinnedVersionedOrEnforced ||
          state.enforcement_mode !== undefined ||
          state.vault === "uninitialized" ||
          (state.vault === "locked" && state.locked_by === "setup") ||
          isStartOver(kept, state)))
    const initial = yield* syncVaultStartOverWithStatus(initialRead.result.success)
    if (initial.status === "ok") return yield* finalizeConfirmed(initialRead.result.success)
    if (initial.status === "stale") {
      if (!isUnsettledStartOver(initialRead.result.success, initial.status)) {
        return yield* finalizeConfirmed(initialRead.result.success)
      }
      const witnessState = yield* tryConcurrentWitness(
        initialRead.callStartSeq,
        initialRead.freshlyStarted,
        initialRead.result.success,
        initial.staleReason,
        initial.enforced,
      )
      if (witnessState !== undefined) {
        return yield* finalizeConfirmed(witnessState)
      }
      if (!initialRead.freshlyStarted || initial.staleReason === undefined) {
        return undefined
      }
    }
    for (let attempt = 0; attempt < 2; attempt += 1) {
      const confirmRead = yield* readWithWindow
      if (Result.isFailure(confirmRead.result)) return undefined
      const confirmed = yield* syncVaultStartOverWithStatus(confirmRead.result.success)
      if (confirmed.status === "ok") return yield* finalizeConfirmed(confirmRead.result.success)
      if (confirmed.status === "stale" && isUnsettledStartOver(confirmRead.result.success, confirmed.status)) {
        const witnessState = yield* tryConcurrentWitness(
          confirmRead.callStartSeq,
          confirmRead.freshlyStarted,
          confirmRead.result.success,
          confirmed.staleReason,
          confirmed.enforced,
        )
        if (witnessState !== undefined) {
          return yield* finalizeConfirmed(witnessState)
        }
        if (!confirmRead.freshlyStarted || confirmed.staleReason === undefined) {
          return undefined
        }
      }
    }
    return undefined
  }).pipe(Effect.catchCause((cause) => Effect.as(Effect.logWarning("authorize start-over check failed", cause), undefined)))

// ---------------------------------------------------------------------------
// R21 Retained-State In-Place Upgrade (v12 §2.1a–§2.3):
// Positive writer-posture classification, sandwich `(vs1 -> resp -> vs2)`
// pairing, split local-only CAS vs positive triplet validation, single
// conditional BEGIN IMMEDIATE transactions for negative sticky fencing and
// Phase 2 promotion (`publishPauseFloor` strictly after winning comparison).
// ---------------------------------------------------------------------------

interface DirectSingletons {
  readonly gm: typeof DirectGateMetaRow.Type
  readonly cwm: typeof DirectCommitWatermarkRow.Type
  readonly rc: typeof DirectRevocationCursorRow.Type
  readonly wm: typeof PollWatermarkRow.Type
}

const readDirectSingletonsInTx = (
  sql: SqlClient.SqlClient,
): Effect.Effect<DirectSingletons | undefined> =>
  Effect.gen(function* () {
    const gmRes = yield* Effect.result(
      sql`
        SELECT vault_id, enforcement_mode, enforcement_generation, global_signout_epoch,
               last_fence_seq, last_rev_seq, pending_reconcile_vault_id, pending_reconcile_generation,
               pending_initial_setup_genesis, initial_genesis_fence_witness
        FROM gate_meta WHERE id = 1
      `,
    )
    if (Result.isFailure(gmRes)) return undefined
    const gmOpt = Schema.decodeUnknownOption(Schema.Array(DirectGateMetaRow))(gmRes.success)
    if (Option.isNone(gmOpt) || gmOpt.value.length !== 1) return undefined
    const gm = gmOpt.value[0]
    if (gm === undefined) return undefined

    const cwmRes = yield* Effect.result(
      sql`SELECT contiguous_terminal_seq, applied_digest_chain, gc_floor_commit_seq FROM gate_commit_watermarks WHERE id = 1`,
    )
    if (Result.isFailure(cwmRes)) return undefined
    const cwmOpt = Schema.decodeUnknownOption(Schema.Array(DirectCommitWatermarkRow))(cwmRes.success)
    if (Option.isNone(cwmOpt) || cwmOpt.value.length !== 1) return undefined
    const cwm = cwmOpt.value[0]
    if (cwm === undefined) return undefined

    const rcRes = yield* Effect.result(
      sql`SELECT vault_id, enforcement_generation, last_rev_seq FROM revocation_cursor WHERE id = 1`,
    )
    if (Result.isFailure(rcRes)) return undefined
    const rcOpt = Schema.decodeUnknownOption(Schema.Array(DirectRevocationCursorRow))(rcRes.success)
    if (Option.isNone(rcOpt) || rcOpt.value.length !== 1) return undefined
    const rc = rcOpt.value[0]
    if (rc === undefined) return undefined

    const wmRes = yield* Effect.result(
      sql`
        SELECT vault_id, enforcement_generation, legacy_authority_observed,
               fence_seq, global_signout_epoch, state_seq, audit_records,
               blocks_applied_fence_seq, blocks_applied_global_signout_epoch,
               blocks_applied_state_seq, blocks_applied_audit_records,
               blocks_applied_rev, blocks_observed_rev,
               rollback_notified_vault_id, rollback_notified_state_seq, rollback_notified_audit_records
        FROM poll_watermark WHERE id = 1
      `,
    )
    if (Result.isFailure(wmRes)) return undefined
    const wmOpt = Schema.decodeUnknownOption(Schema.Array(PollWatermarkRow))(wmRes.success)
    if (Option.isNone(wmOpt) || wmOpt.value.length !== 1) return undefined
    const wm = wmOpt.value[0]
    if (wm === undefined) return undefined

    return { gm, cwm, rc, wm }
  })

interface UnfencedAuthorizeBasis {
  readonly kind: "genesis" | "retained" | "confirmed"
  readonly creationVaultId: string | null
  readonly witness: VaultWitness | undefined
  readonly stateSeqFloor: number
  readonly auditRecordsFloor: number
}

const readUnfencedAuthorizeBasisInTx = (
  sql: SqlClient.SqlClient,
  singletons?: DirectSingletons,
): Effect.Effect<UnfencedAuthorizeBasis | undefined, never, SqlClient.SqlClient> =>
  Effect.gen(function* () {
    const configOpt = yield* Effect.serviceOption(WebConfig)
    const admissionKeyFile =
      Option.isSome(configOpt) && configOpt.value.admissionKeyFile !== undefined
        ? configOpt.value.admissionKeyFile
        : readAdmissionKeyFile()
    if (admissionKeyFile !== undefined && admissionKeyFile !== "") return undefined
    const local = singletons ?? (yield* readDirectSingletonsInTx(sql))
    if (local === undefined) return undefined
    const { gm, wm } = local
    if (
      (gm.enforcement_mode !== "staged" && gm.enforcement_mode !== "uninitialized") ||
      gm.enforcement_generation !== 0 || gm.global_signout_epoch !== 0 || gm.last_fence_seq !== 0 ||
      gm.pending_reconcile_vault_id !== null || gm.pending_reconcile_generation !== 0 ||
      gm.initial_genesis_fence_witness !== null ||
      wm.enforcement_generation !== 0 || wm.fence_seq !== 0 || wm.global_signout_epoch !== 0 ||
      wm.blocks_applied_rev !== null || wm.blocks_observed_rev !== null || wm.rollback_notified_vault_id !== null
    ) return undefined
    const transitions = yield* sql`SELECT EXISTS (SELECT 1 FROM staged_start_over_authorizations) AS found`
      .pipe(Effect.flatMap(Schema.decodeUnknownEffect(Found)), Effect.orDie)
    if (transitions[0].found === 1) return undefined

    const witness = yield* readVaultWitness.pipe(Effect.orDie)
    const creationVaultId = gm.vault_id
    const basis = {
      creationVaultId,
      witness,
      stateSeqFloor: Math.max(witness?.stateSeq ?? 0, wm.state_seq),
      auditRecordsFloor: Math.max(witness?.auditRecords ?? 0, wm.audit_records),
    }
    if (witness?.vaultId === undefined || witness.vaultId === null) {
      if (wm.vault_id !== null || (witness !== undefined && (witness.stateSeq !== 0 || witness.auditRecords !== 0))) {
        return undefined
      }
      const history = yield* sql`SELECT EXISTS (SELECT 1 FROM approvals UNION ALL SELECT 1 FROM grants) AS found`
        .pipe(Effect.flatMap(Schema.decodeUnknownEffect(Found)), Effect.orDie)
      if (history[0].found === 1) return undefined
      return { kind: "genesis", ...basis }
    }
    if (creationVaultId !== null && creationVaultId !== witness.vaultId) return undefined
    if (wm.vault_id === witness.vaultId && wm.legacy_authority_observed === 1) {
      return { kind: "confirmed", ...basis }
    }
    // The pre-R21 Gate records the Vault identity and counters before the poll watermark exists.
    if (wm.vault_id === null && (witness.stateSeq > 0 || witness.auditRecords > 0)) {
      return { kind: "retained", ...basis }
    }
    return undefined
  })

const isValidBoundStagedDirectRow = (gm: typeof DirectGateMetaRow.Type): boolean =>
  gm.vault_id !== null &&
  isHex64(gm.vault_id) &&
  gm.enforcement_mode === "staged" &&
  gm.enforcement_generation === 0 &&
  Number.isSafeInteger(gm.global_signout_epoch) &&
  gm.global_signout_epoch >= 1 &&
  Number.isSafeInteger(gm.last_fence_seq) &&
  gm.last_fence_seq >= 1 &&
  gm.pending_reconcile_vault_id === null &&
  gm.pending_reconcile_generation === 0 &&
  gm.pending_initial_setup_genesis === 0 &&
  gm.initial_genesis_fence_witness === null

const isValidEnforcedDirectRow = (gm: typeof DirectGateMetaRow.Type): boolean =>
  gm.vault_id !== null &&
  isHex64(gm.vault_id) &&
  gm.enforcement_mode === "enforced" &&
  Number.isSafeInteger(gm.enforcement_generation) &&
  gm.enforcement_generation >= 1 &&
  Number.isSafeInteger(gm.global_signout_epoch) &&
  gm.global_signout_epoch >= 1 &&
  gm.pending_reconcile_vault_id === null &&
  gm.pending_reconcile_generation === 0 &&
  ((gm.pending_initial_setup_genesis === 0 && gm.initial_genesis_fence_witness === null) ||
    (gm.pending_initial_setup_genesis === 1 &&
      gm.initial_genesis_fence_witness !== null &&
      isHex64(gm.initial_genesis_fence_witness)))

const isValidUnboundGen0DirectRow = (gm: typeof DirectGateMetaRow.Type): boolean =>
  gm.vault_id === null &&
  (gm.enforcement_mode === "staged" || gm.enforcement_mode === "uninitialized") &&
  gm.enforcement_generation === 0 &&
  gm.global_signout_epoch === 0 &&
  gm.last_fence_seq === 0 &&
  gm.last_rev_seq === 0 &&
  gm.pending_reconcile_vault_id === null &&
  gm.pending_reconcile_generation === 0 &&
  gm.pending_initial_setup_genesis === 0 &&
  gm.initial_genesis_fence_witness === null

export type LegacyPollWriterPosture =
  | "pristine_fresh_uninitialized"
  | "bound_staged"
  | "bound_legacy"
  | "enforced"
  | "authorized_staged_start_over"
  | "forbidden_frozen"

/**
 * Positive writer-posture classification (`v12 §2.1a`): queries all four
 * migration-seeded singletons directly by SQL (never via `readLocalMeta`
 * missing-row defaults) and permits ordinary poll writes ONLY for the four
 * positive R21 postures (`pristine_fresh_uninitialized`, `bound_staged`,
 * `enforced`, `authorized_staged_start_over`), classifying missing singletons,
 * malformed gen-0 pending tuples, corrupt hybrids, `fenced`/`reset_pending`,
 * and every unbound non-pristine retained DB (whether `vault_witness` is
 * present, null-identity, or absent) as `forbidden_frozen`.
 */
export const classifyLegacyPollWriterPostureInTx = (
  sql: SqlClient.SqlClient,
  state: VaultState,
): Effect.Effect<LegacyPollWriterPosture, never, SqlClient.SqlClient> =>
  Effect.gen(function* () {
    const singletons = yield* readDirectSingletonsInTx(sql)
    if (singletons === undefined) return "forbidden_frozen"
    const { gm, wm } = singletons

    if (gm.enforcement_mode === "fenced" || gm.enforcement_mode === "reset_pending") {
      return "forbidden_frozen"
    }
    if (isValidEnforcedDirectRow(gm)) {
      return "enforced"
    }
    const incomingLegacy = legacyAuthorizeWitness(state)
    if (incomingLegacy !== undefined) {
      const basis = yield* readUnfencedAuthorizeBasisInTx(sql, singletons)
      if (basis?.kind === "confirmed") {
        return incomingLegacy.vaultId === basis.witness?.vaultId &&
          incomingLegacy.stateSeq >= basis.stateSeqFloor && incomingLegacy.auditRecords >= basis.auditRecordsFloor
          ? "bound_legacy"
          : "forbidden_frozen"
      }
    }
    const boundStaged = isValidBoundStagedDirectRow(gm)
    const unboundGen0 = isValidUnboundGen0DirectRow(gm)
    if (!boundStaged && !unboundGen0) {
      // Malformed gen-0 pending tuple or corrupt hybrid `gate_meta`.
      return "forbidden_frozen"
    }

    // Check authorized cross-Vault `A -> B` staged start-over (valid for both unbound and bound-staged gen-0).
    if (
      state.vault_id !== undefined &&
      state.vault_id !== null &&
      isHex64(state.vault_id) &&
      wm.enforcement_generation === 0 &&
      wm.legacy_authority_observed === 1 &&
      wm.vault_id !== null &&
      wm.vault_id !== state.vault_id &&
      (gm.vault_id === null || gm.vault_id === wm.vault_id)
    ) {
      const authRows = yield* Schema.decodeUnknownEffect(Schema.Array(PendingAuthRow))(
        yield* sql`
          SELECT id, from_vault_id, to_vault_id
          FROM staged_start_over_authorizations
          WHERE from_vault_id = ${wm.vault_id}
            AND to_vault_id = ${state.vault_id}
            AND consumed_at IS NULL
          LIMIT 1
        `.pipe(Effect.orDie),
      ).pipe(Effect.orDie)
      if (authRows.length === 1) {
        return "authorized_staged_start_over"
      }
    }

    if (boundStaged) {
      return state.vault_id === gm.vault_id ? "bound_staged" : "forbidden_frozen"
    }

    // `gm` is valid unbound gen-0 (`vault_id IS NULL`): ONLY pristine fresh uninitialized is permitted.
    if (state.vault === "uninitialized" && (yield* isPristineFirstSetupDbInTx(sql))) {
      return "pristine_fresh_uninitialized"
    }
    return "forbidden_frozen"
  })

const checkDirectAuthorizePostureInTx = (
  sql: SqlClient.SqlClient,
): Effect.Effect<"ok" | "forbidden_frozen", never, SqlClient.SqlClient> =>
  Effect.gen(function* () {
    const singletons = yield* readDirectSingletonsInTx(sql)
    if (singletons === undefined) return "forbidden_frozen"
    const { gm, wm } = singletons
    if (gm.enforcement_mode === "fenced" || gm.enforcement_mode === "reset_pending") {
      return "forbidden_frozen"
    }
    if (isValidEnforcedDirectRow(gm) || isValidBoundStagedDirectRow(gm)) {
      return "ok"
    }
    if (
      isValidUnboundGen0DirectRow(gm) &&
      wm.enforcement_generation === 0 &&
      wm.legacy_authority_observed === 1 &&
      wm.vault_id !== null &&
      (wm.blocks_applied_rev !== null || wm.blocks_observed_rev !== null) &&
      (yield* hasPendingStagedStartOverFor(wm.vault_id))
    ) {
      return "ok"
    }
    return "forbidden_frozen"
  })

interface RetainedLocalBasis {
  readonly kind: "unbound" | "bound_staged"
  readonly vaultId: string
  readonly meta: typeof DirectGateMetaRow.Type
  readonly witness: VaultWitness
  readonly wm: typeof PollWatermarkRow.Type
  readonly legacyAuthorityEndSeq: number
  readonly highWaterEndSeq: number
}

const readRetainedLocalBasisInTx = (
  sql: SqlClient.SqlClient,
  kind: "unbound" | "bound_staged",
): Effect.Effect<RetainedLocalBasis | undefined, never, SqlClient.SqlClient> =>
  Effect.gen(function* () {
    const singletons = yield* readDirectSingletonsInTx(sql)
    if (singletons === undefined) return undefined
    const { gm, cwm, rc, wm } = singletons

    // §2.1b #2: Zero prior R21 commit/revocation state.
    if (
      cwm.contiguous_terminal_seq !== 0 ||
      cwm.applied_digest_chain !== null ||
      cwm.gc_floor_commit_seq !== 0 ||
      rc.vault_id !== null ||
      rc.enforcement_generation !== 0 ||
      rc.last_rev_seq !== 0
    ) {
      return undefined
    }
    const [r21Counts] = yield* Schema.decodeUnknownEffect(CountRow)(
      yield* sql`
        SELECT (
          (SELECT count(*) FROM gate_commit_ledger) +
          (SELECT count(*) FROM pending_commits) +
          (SELECT count(*) FROM revoked_devices) +
          (SELECT count(*) FROM consumed_relay_auths)
        ) AS n
      `.pipe(Effect.orDie),
    ).pipe(Effect.orDie)
    if (r21Counts.n !== 0) return undefined

    // §2.1b #3: `vault_witness (id = 1)` MUST exist with canonical Hex64 `vault_id = V`.
    const kept = yield* readVaultWitness.pipe(Effect.orDie)
    if (kept === undefined || kept.vaultId === null || !isHex64(kept.vaultId)) {
      return undefined
    }
    const vaultId = kept.vaultId

    if (kind === "unbound") {
      if (
        gm.vault_id !== null ||
        gm.enforcement_mode !== "staged" ||
        gm.enforcement_generation !== 0 ||
        gm.global_signout_epoch !== 0 ||
        gm.last_fence_seq !== 0 ||
        gm.last_rev_seq !== 0 ||
        gm.pending_reconcile_vault_id !== null ||
        gm.pending_reconcile_generation !== 0 ||
        gm.pending_initial_setup_genesis !== 0 ||
        gm.initial_genesis_fence_witness !== null
      ) {
        return undefined
      }
    } else {
      if (!isValidBoundStagedDirectRow(gm) || gm.vault_id !== vaultId) {
        return undefined
      }
    }

    if (wm.legacy_authority_observed === 1 && wm.vault_id !== null) {
      if (wm.vault_id !== vaultId || wm.enforcement_generation !== 0) {
        return undefined
      }
    }

    const pendingAuth = yield* hasPendingStagedStartOverFor(vaultId)
    if (pendingAuth) return undefined

    const tracker = getReadWindowTracker(sql)
    return {
      kind,
      vaultId,
      meta: gm,
      witness: kept,
      wm,
      legacyAuthorityEndSeq: tracker.legacyAuthorityEndSeq,
      highWaterEndSeq: tracker.highWaterEndSeq,
    }
  })

const sameDirectGateMeta = (a: typeof DirectGateMetaRow.Type, b: typeof DirectGateMetaRow.Type): boolean =>
  a.vault_id === b.vault_id &&
  a.enforcement_mode === b.enforcement_mode &&
  a.enforcement_generation === b.enforcement_generation &&
  a.global_signout_epoch === b.global_signout_epoch &&
  a.last_fence_seq === b.last_fence_seq &&
  a.last_rev_seq === b.last_rev_seq &&
  a.pending_reconcile_vault_id === b.pending_reconcile_vault_id &&
  a.pending_reconcile_generation === b.pending_reconcile_generation &&
  a.pending_initial_setup_genesis === b.pending_initial_setup_genesis &&
  a.initial_genesis_fence_witness === b.initial_genesis_fence_witness

const samePollWatermark = (a: typeof PollWatermarkRow.Type, b: typeof PollWatermarkRow.Type): boolean =>
  a.vault_id === b.vault_id &&
  a.enforcement_generation === b.enforcement_generation &&
  a.legacy_authority_observed === b.legacy_authority_observed &&
  a.fence_seq === b.fence_seq &&
  a.global_signout_epoch === b.global_signout_epoch &&
  a.state_seq === b.state_seq &&
  a.audit_records === b.audit_records &&
  a.blocks_applied_fence_seq === b.blocks_applied_fence_seq &&
  a.blocks_applied_global_signout_epoch === b.blocks_applied_global_signout_epoch &&
  a.blocks_applied_state_seq === b.blocks_applied_state_seq &&
  a.blocks_applied_audit_records === b.blocks_applied_audit_records &&
  a.blocks_applied_rev === b.blocks_applied_rev &&
  a.blocks_observed_rev === b.blocks_observed_rev &&
  a.rollback_notified_vault_id === b.rollback_notified_vault_id &&
  a.rollback_notified_state_seq === b.rollback_notified_state_seq &&
  a.rollback_notified_audit_records === b.rollback_notified_audit_records

/**
 * Local-only basis CAS (`v12 §2.1c #3(a)`): ZERO dependency on `vs2` or positive
 * response floors. Used by negative `fenceIfBasisStillCurrent` AND as the first
 * gate of `validatePositiveTripletAgainstBasisInTx`.
 */
const isLocalBasisCurrentInTx = (
  sql: SqlClient.SqlClient,
  preBasis: RetainedLocalBasis,
  firstReadStartSeq: number,
): Effect.Effect<boolean, never, SqlClient.SqlClient> =>
  Effect.gen(function* () {
    const cur = yield* readRetainedLocalBasisInTx(sql, preBasis.kind)
    if (cur === undefined) return false
    if (cur.vaultId !== preBasis.vaultId) return false
    if (!sameDirectGateMeta(cur.meta, preBasis.meta)) return false
    if (
      cur.witness.vaultId !== preBasis.witness.vaultId ||
      cur.witness.stateSeq !== preBasis.witness.stateSeq ||
      cur.witness.auditRecords !== preBasis.witness.auditRecords
    ) {
      return false
    }
    if (!samePollWatermark(cur.wm, preBasis.wm)) return false
    const tracker = getReadWindowTracker(sql)
    return (
      tracker.legacyAuthorityEndSeq === preBasis.legacyAuthorityEndSeq &&
      firstReadStartSeq > tracker.legacyAuthorityEndSeq
    )
  })

interface CoherentRetainedTriplet {
  readonly kind: "coherent"
  readonly mode: "staged" | "enforced"
  readonly vs1: VaultState
  readonly resp: CommitReconcileResponse
  readonly vs2: VaultState
  readonly startSeq1: number
  readonly endSeq2: number
  readonly pairedEpoch: number
  readonly pairedFenceSeq: number
  readonly fenceWitnessHash: string
  readonly blocksRev: bigint
  readonly stateSeq: number
  readonly auditRecords: number
}

type RetainedTripletOutcome =
  | CoherentRetainedTriplet
  | {
      readonly kind: "authoritative_negative"
      readonly code: string
      readonly message: string
      readonly firstReadStartSeq: number
    }
  | {
      readonly kind: "retryable"
      readonly detail: string
    }

const wmFloorRev = (wm: typeof PollWatermarkRow.Type): bigint | undefined => {
  const a = wm.blocks_applied_rev !== null ? parseUint64Decimal(wm.blocks_applied_rev) : undefined
  const o = wm.blocks_observed_rev !== null ? parseUint64Decimal(wm.blocks_observed_rev) : undefined
  return maxBigInt(a, o)
}

/**
 * Positive triplet validation (`v12 §2.1c #3(b)`): runs strictly inside the
 * exclusive `BEGIN IMMEDIATE` write transaction for Phase 1 bind, staged
 * continuity refresh, and Phase 2 promotion.
 */
const validatePositiveTripletAgainstBasisInTx = (
  sql: SqlClient.SqlClient,
  preBasis: RetainedLocalBasis,
  triplet: CoherentRetainedTriplet,
  op: "bind" | "staged_continuity" | "promote",
): Effect.Effect<boolean, never, SqlClient.SqlClient> =>
  Effect.gen(function* () {
    if (!(yield* isLocalBasisCurrentInTx(sql, preBasis, triplet.startSeq1))) {
      return false
    }
    const { vs1, resp, vs2 } = triplet
    if (!isValidEstablishedVersionedState(vs1) || !isValidEstablishedVersionedState(vs2)) {
      return false
    }
    const rev1 = parseUint64Decimal(vs1.blocks_rev)
    const rev2 = parseUint64Decimal(vs2.blocks_rev)
    if (rev1 === undefined || rev2 === undefined || rev1 !== rev2) return false
    if (
      vs1.vault_id !== preBasis.vaultId ||
      resp.vault_id !== preBasis.vaultId ||
      vs2.vault_id !== preBasis.vaultId ||
      vs1.enforcement_mode !== resp.enforcement_mode ||
      resp.enforcement_mode !== vs2.enforcement_mode ||
      vs1.enforcement_generation !== resp.enforcement_generation ||
      resp.enforcement_generation !== vs2.enforcement_generation ||
      vs1.global_signout_epoch !== resp.global_signout_epoch ||
      resp.global_signout_epoch !== vs2.global_signout_epoch ||
      vs1.fence_seq !== resp.fence_seq ||
      resp.fence_seq !== vs2.fence_seq ||
      vs1.state_seq === undefined ||
      vs2.state_seq === undefined ||
      vs1.state_seq !== vs2.state_seq ||
      vs1.audit_records === undefined ||
      vs2.audit_records === undefined ||
      vs1.audit_records !== vs2.audit_records
    ) {
      return false
    }
    if (
      vs2.state_seq < Math.max(preBasis.witness.stateSeq, preBasis.wm.state_seq) ||
      vs2.audit_records < Math.max(preBasis.witness.auditRecords, preBasis.wm.audit_records)
    ) {
      return false
    }
    const floorRev = wmFloorRev(preBasis.wm)
    if (floorRev !== undefined && rev2 < floorRev) {
      return false
    }
    const tracker = getReadWindowTracker(sql)
    if (op === "bind" || op === "promote") {
      if (triplet.startSeq1 <= tracker.legacyAuthorityEndSeq) return false
    } else {
      const strictlyHigherRev = floorRev !== undefined && rev2 > floorRev
      if (
        !strictlyHigherRev &&
        (triplet.startSeq1 < tracker.legacyStartSeq.blocks ||
          triplet.startSeq1 < tracker.legacyStartSeq.witnessOrStartOver)
      ) {
        return false
      }
    }
    return true
  })

/**
 * Single conditional atomic negative sticky-fencing transaction (`v12 §2.1c #4`):
 * evaluates local-only `isLocalBasisCurrentInTx` (ZERO `vs2` or positive-floor
 * dependency) under serialized `BEGIN IMMEDIATE` `withDurableAuthorityWrite`;
 * on loss returns `false` with ZERO health, witness, or SQLite mutation.
 */
const fenceIfBasisStillCurrent = (
  sql: SqlClient.SqlClient,
  preBasis: RetainedLocalBasis,
  firstReadStartSeq: number,
  helpers: RetainedStagedFenceHelpers,
  code: string,
  message: string,
): Effect.Effect<boolean, FenceError, SqlClient.SqlClient> =>
  Effect.gen(function* () {
    const fenced = yield* Effect.gen(function* () {
      if (!(yield* isLocalBasisCurrentInTx(sql, preBasis, firstReadStartSeq))) {
        return false
      }
      // Strictly AFTER winning local-only basis comparison and strictly BEFORE SQLite UPDATE + commit:
      yield* helpers.publishFencedHealth({
        vaultId: preBasis.meta.vault_id,
        enforcementGeneration: preBasis.meta.enforcement_generation,
        pendingReconcileGeneration: preBasis.meta.pending_reconcile_generation,
      })
      const updated = yield* sql`
        UPDATE gate_meta
        SET enforcement_mode = 'fenced'
        WHERE id = 1
          AND vault_id = ${preBasis.meta.vault_id}
          AND enforcement_mode = ${preBasis.meta.enforcement_mode}
          AND enforcement_generation = ${preBasis.meta.enforcement_generation}
          AND global_signout_epoch = ${preBasis.meta.global_signout_epoch}
          AND last_fence_seq = ${preBasis.meta.last_fence_seq}
          AND pending_reconcile_vault_id IS NULL
          AND pending_reconcile_generation = 0
          AND pending_initial_setup_genesis = 0
          AND initial_genesis_fence_witness IS NULL
        RETURNING id
      `.pipe(Effect.orDie)
      if (updated.length !== 1) {
        return yield* Effect.die(new Error("gate_meta conditional fence UPDATE matched unexpected row count"))
      }
      bumpDurableAuthorityGen(sql)
      clearAcceptedStartOver(getReadWindowTracker(sql))
      return true
    }).pipe(sql.withTransaction, (tx) => withDurableAuthorityWrite(sql, tx), Effect.catchTag("SqlError", Effect.die))

    if (fenced) {
      yield* helpers.syncHealth
      return yield* Effect.fail(helpers.failFence(code, message))
    }
    return false
  })

const isAuthoritativeReconcileError = (err: DeviceAuthorityError): boolean =>
  (err.status === 503 &&
    (err.code === "gate_db_rollback_detected" || err.code === "proxy_rollback_detected")) ||
  (err.status === 409 && err.code === "vault_id_mismatch") ||
  (err.status === 403 && err.code === "seam_binding_mismatch") ||
  (err.status === 502 && err.code === "seam_mac_invalid")

export interface RetainedTripletHooks {
  readonly afterVs1?: () => Effect.Effect<void>
  readonly afterResp?: () => Effect.Effect<void>
  readonly beforeCommitTx?: () => Effect.Effect<void>
}

interface CrossSampleFloors {
  readonly minGen: number
  readonly minEpoch: number
  readonly minFenceSeq: number
  readonly minBlocksRev: bigint
  readonly minStateSeq: number
  readonly minAuditRecords: number
}

const classifyDecodedVaultState = (
  vs: VaultState,
  preBasis: RetainedLocalBasis,
  firstReadStartSeq: number,
  label: "vs1" | "vs2",
  crossSampleFloors?: CrossSampleFloors,
):
  | {
      readonly kind: "versioned_same_vault"
      readonly mode: "staged" | "enforced"
      readonly gen: number
      readonly epoch: number
      readonly fenceSeq: number
      readonly blocksRev: bigint
      readonly stateSeq: number
      readonly auditRecords: number
    }
  | { readonly kind: "authoritative_negative"; readonly code: string; readonly message: string; readonly firstReadStartSeq: number }
  | { readonly kind: "retryable"; readonly detail: string } => {
  // §2.1c #2(a)(2) precedence 1: explicit `uninitialized` or `fenced`.
  if (vs.vault === "uninitialized" || vs.enforcement_mode === "uninitialized" || vs.enforcement_mode === "fenced") {
    return {
      kind: "authoritative_negative",
      code: "gate_db_rollback_detected",
      message: `Proxy ${label} reported ${vs.enforcement_mode ?? vs.vault} for retained Vault ${preBasis.vaultId}.`,
      firstReadStartSeq,
    }
  }
  // §2.1c #2(a)(2) precedence 2 (disjoint from omitted/null): positively reported different canonical Hex64 Vault ID.
  if (typeof vs.vault_id === "string" && isHex64(vs.vault_id) && vs.vault_id !== preBasis.vaultId) {
    return {
      kind: "authoritative_negative",
      code: "vault_id_mismatch",
      message: `Proxy ${label} reported positively identified wrong Vault ID (${vs.vault_id} !== ${preBasis.vaultId}).`,
      firstReadStartSeq,
    }
  }
  // §2.1c #2(a)(2) precedence 3: versioned same-Vault regression below durable local `preBasis` floors
  // OR below earlier samples (`vs1` / `resp`) in the same triplet, evaluated BEFORE incomplete fallback!
  if (vs.vault_id === preBasis.vaultId) {
    const floorRev = maxBigInt(wmFloorRev(preBasis.wm), crossSampleFloors?.minBlocksRev)
    const floorFenceSeq = Math.max(
      preBasis.meta.last_fence_seq,
      preBasis.wm.fence_seq,
      crossSampleFloors?.minFenceSeq ?? 0,
    )
    const floorEpoch = Math.max(
      preBasis.meta.global_signout_epoch,
      preBasis.wm.global_signout_epoch,
      crossSampleFloors?.minEpoch ?? 0,
    )
    const floorStateSeq = Math.max(
      preBasis.witness.stateSeq,
      preBasis.wm.state_seq,
      crossSampleFloors?.minStateSeq ?? 0,
    )
    const floorAuditRecords = Math.max(
      preBasis.witness.auditRecords,
      preBasis.wm.audit_records,
      crossSampleFloors?.minAuditRecords ?? 0,
    )
    const gen = parseSafeCounter(vs.enforcement_generation, true)
    const epoch = parseSafeCounter(vs.global_signout_epoch, false)
    const fenceSeq = parseSafeCounter(vs.fence_seq, true)
    const rev = parseUint64Decimal(vs.blocks_rev)
    if (
      (gen !== undefined && gen >= 2) ||
      (vs.enforcement_mode === "staged" && gen !== undefined && gen !== 0) ||
      (vs.enforcement_mode === "enforced" && gen !== undefined && gen !== 1)
    ) {
      return {
        kind: "authoritative_negative",
        code: "gate_db_rollback_detected",
        message: `Proxy ${label} reported non-genesis mode/generation (${vs.enforcement_mode}/${vs.enforcement_generation}).`,
        firstReadStartSeq,
      }
    }
    if (
      (crossSampleFloors !== undefined && gen !== undefined && gen < crossSampleFloors.minGen) ||
      (fenceSeq !== undefined && fenceSeq < floorFenceSeq) ||
      (epoch !== undefined && epoch < floorEpoch) ||
      (vs.state_seq !== undefined && vs.state_seq < floorStateSeq) ||
      (vs.audit_records !== undefined && vs.audit_records < floorAuditRecords) ||
      (rev !== undefined && floorRev !== undefined && rev < floorRev)
    ) {
      return {
        kind: "authoritative_negative",
        code: "proxy_rollback_detected",
        message: `Proxy ${label} regressed below durable local or earlier-sample floors for Vault ${preBasis.vaultId}.`,
        firstReadStartSeq,
      }
    }
  }
  // §2.1c #2(b)(2) (mutually disjoint from #2(a)(2)): omitted/null `vault_id` or incomplete/unversioned `locked`/`unlocked`.
  if (
    vs.vault_id === undefined ||
    vs.vault_id === null ||
    vs.enforcement_mode === undefined ||
    vs.enforcement_mode === "reset_pending" ||
    vs.enforcement_generation === undefined ||
    vs.global_signout_epoch === undefined ||
    vs.fence_seq === undefined ||
    vs.blocks_rev === undefined ||
    vs.blocks === undefined ||
    vs.state_seq === undefined ||
    vs.audit_records === undefined ||
    !isValidEstablishedVersionedState(vs)
  ) {
    return {
      kind: "retryable",
      detail: `Proxy ${label} returned an incomplete or unversioned locked/unlocked VaultState without authoritative negative evidence.`,
    }
  }
  const gen = parseSafeCounter(vs.enforcement_generation, true)
  const epoch = parseSafeCounter(vs.global_signout_epoch, false)
  const fenceSeq = parseSafeCounter(vs.fence_seq, false)
  const blocksRev = parseUint64Decimal(vs.blocks_rev)
  if (gen === undefined || epoch === undefined || fenceSeq === undefined || blocksRev === undefined) {
    return {
      kind: "authoritative_negative",
      code: "fence_mismatch",
      message: `Proxy ${label} returned non-canonical versioned counters.`,
      firstReadStartSeq,
    }
  }
  return {
    kind: "versioned_same_vault",
    mode: vs.enforcement_mode,
    gen,
    epoch,
    fenceSeq,
    blocksRev,
    stateSeq: vs.state_seq,
    auditRecords: vs.audit_records,
  }
}

const readCoherentRetainedTriplet = (
  preBasis: RetainedLocalBasis,
  readVaultState: Effect.Effect<VaultState, VaultStateUnavailable>,
  helpers: RetainedStagedFenceHelpers,
  hooks?: RetainedTripletHooks,
): Effect.Effect<RetainedTripletOutcome> =>
  Effect.gen(function* () {
    const genesisDigest = commitChainGenesis(preBasis.vaultId)
    for (let attempt = 0; attempt < 3; attempt += 1) {
      const startSeq1 = allocateVaultStateReadSeq()
      const vs1Res = yield* Effect.result(readVaultState)
      const endSeq1 = allocateVaultStateReadSeq()
      if (Result.isFailure(vs1Res)) {
        return { kind: "retryable", detail: `vs1 unavailable: ${vs1Res.failure.detail}` }
      }
      const vs1Raw = vs1Res.success
      const vs1Win = vaultStateReadWindow(vs1Raw)
      const vs1 = vs1Win === undefined ? tagVaultStateRead({ ...vs1Raw }, startSeq1, endSeq1) : vs1Raw
      const effectiveStartSeq1 = vs1Win?.startSeq ?? startSeq1
      const c1 = classifyDecodedVaultState(vs1, preBasis, effectiveStartSeq1, "vs1")
      if (c1.kind !== "versioned_same_vault") {
        return c1
      }
      if (hooks?.afterVs1 !== undefined) {
        yield* hooks.afterVs1()
      }

      // Evaluate `commit-reconcile` STRICTLY BEFORE awaiting `vs2` so rollback-coded 503,
      // 409 vault_id_mismatch, 403 seam_binding_mismatch, and 502 seam_mac_invalid need no `vs2`.
      const respRes = yield* Effect.result(
        helpers.commitReconcile({
          vaultId: preBasis.vaultId,
          lastRevSeq: preBasis.meta.last_rev_seq,
        }),
      )
      if (Result.isFailure(respRes)) {
        const err = respRes.failure
        if (isAuthoritativeReconcileError(err)) {
          return {
            kind: "authoritative_negative",
            code: err.code,
            message: err.message,
            firstReadStartSeq: effectiveStartSeq1,
          }
        }
        return { kind: "retryable", detail: `commit-reconcile retryable failure (${err.status}/${err.code}): ${err.message}` }
      }
      const resp = respRes.success
      // Evaluate ALL authoritative negative checks on decoded `resp` BEFORE treating omitted optional
      // v7 fields (`next_commit_seq` / `fence_witness_hash`) or `reset_pending` as retryable!
      if (
        resp.vault_id !== preBasis.vaultId ||
        resp.enforcement_mode === "fenced" ||
        resp.enforcement_mode === "uninitialized"
      ) {
        return {
          kind: "authoritative_negative",
          code: resp.vault_id !== preBasis.vaultId ? "vault_id_mismatch" : "gate_db_rollback_detected",
          message: `Proxy commit-reconcile returned authoritative mismatch (${resp.enforcement_mode}, vault ${resp.vault_id}).`,
          firstReadStartSeq: effectiveStartSeq1,
        }
      }
      const respGen = parseSafeCounter(resp.enforcement_generation, true)
      const respEpoch = parseSafeCounter(resp.global_signout_epoch, false)
      const respFenceSeq = parseSafeCounter(resp.fence_seq, false)
      const respGcFloor = parseSafeCounter(resp.gc_floor_commit_seq, true)
      const respContigAcked = parseSafeCounter(resp.contiguous_acked_commit_seq, true)
      const respNextSeq =
        resp.next_commit_seq !== undefined ? parseSafeCounter(resp.next_commit_seq, false) : undefined
      if (
        respGen === undefined ||
        respEpoch === undefined ||
        respFenceSeq === undefined ||
        respGcFloor === undefined ||
        respContigAcked === undefined ||
        respGen >= 2 ||
        (resp.enforcement_mode === "staged" && respGen !== 0) ||
        (resp.enforcement_mode === "enforced" && respGen !== 1) ||
        (resp.next_commit_seq !== undefined && respNextSeq !== 1) ||
        (resp.fence_witness_hash !== undefined && !isHex64(resp.fence_witness_hash)) ||
        respGcFloor !== 0 ||
        respContigAcked !== 0 ||
        resp.gc_floor_digest_chain !== genesisDigest ||
        resp.generation_boundaries.length !== 0 ||
        resp.unacked_class1_redos.length !== 0 ||
        resp.unacked_terminal_gaps.length !== 0 ||
        resp.retired_class2_entries.length !== 0 ||
        resp.pending_acks.length !== 0 ||
        !resp.all_acks_recorded
      ) {
        return {
          kind: "authoritative_negative",
          code: "gate_db_rollback_detected",
          message: `Proxy commit-reconcile failed zero-allocation genesis proof (mode=${resp.enforcement_mode}, gen=${resp.enforcement_generation}, next_commit_seq=${resp.next_commit_seq ?? "omitted"}).`,
          firstReadStartSeq: effectiveStartSeq1,
        }
      }
      if (
        respFenceSeq < Math.max(preBasis.meta.last_fence_seq, preBasis.wm.fence_seq) ||
        respEpoch < Math.max(preBasis.meta.global_signout_epoch, preBasis.wm.global_signout_epoch) ||
        respGen < c1.gen ||
        respFenceSeq < c1.fenceSeq ||
        respEpoch < c1.epoch
      ) {
        return {
          kind: "authoritative_negative",
          code: "proxy_rollback_detected",
          message: `Proxy commit-reconcile regressed relative to local floors or vs1 (gen=${respGen}, epoch=${respEpoch}, fence_seq=${respFenceSeq}).`,
          firstReadStartSeq: effectiveStartSeq1,
        }
      }
      if (resp.enforcement_mode === "reset_pending") {
        return { kind: "retryable", detail: "Proxy commit-reconcile returned reset_pending posture." }
      }
      if (resp.next_commit_seq === undefined || resp.fence_witness_hash === undefined) {
        return { kind: "retryable", detail: "Proxy commit-reconcile lacks required next_commit_seq or fence_witness_hash." }
      }
      if (hooks?.afterResp !== undefined) {
        yield* hooks.afterResp()
      }

      // Read trailing `vs2 = GET /v1/vault-state` strictly AFTER `resp` returns.
      const startSeq2 = allocateVaultStateReadSeq()
      const vs2Res = yield* Effect.result(readVaultState)
      const endSeq2 = allocateVaultStateReadSeq()
      if (Result.isFailure(vs2Res)) {
        return { kind: "retryable", detail: `trailing vs2 unavailable: ${vs2Res.failure.detail}` }
      }
      const vs2Raw = vs2Res.success
      const vs2Win = vaultStateReadWindow(vs2Raw)
      const vs2 = vs2Win === undefined ? tagVaultStateRead({ ...vs2Raw }, startSeq2, endSeq2) : vs2Raw
      const effectiveEndSeq2 = vs2Win?.endSeq ?? endSeq2
      const c2 = classifyDecodedVaultState(vs2, preBasis, effectiveStartSeq1, "vs2", {
        minGen: Math.max(c1.gen, respGen),
        minEpoch: Math.max(c1.epoch, respEpoch),
        minFenceSeq: Math.max(c1.fenceSeq, respFenceSeq),
        minBlocksRev: c1.blocksRev,
        minStateSeq: c1.stateSeq,
        minAuditRecords: c1.auditRecords,
      })
      if (c2.kind !== "versioned_same_vault") {
        return c2
      }

      // Exact coherence across `(vs1, resp, vs2)`!
      if (
        c1.mode === resp.enforcement_mode &&
        resp.enforcement_mode === c2.mode &&
        c1.gen === respGen &&
        respGen === c2.gen &&
        c1.epoch === respEpoch &&
        respEpoch === c2.epoch &&
        c1.fenceSeq === respFenceSeq &&
        respFenceSeq === c2.fenceSeq &&
        c1.blocksRev === c2.blocksRev &&
        c1.stateSeq === c2.stateSeq &&
        c1.auditRecords === c2.auditRecords
      ) {
        return {
          kind: "coherent",
          mode: resp.enforcement_mode,
          vs1,
          resp,
          vs2,
          startSeq1: effectiveStartSeq1,
          endSeq2: effectiveEndSeq2,
          pairedEpoch: respEpoch,
          pairedFenceSeq: respFenceSeq,
          fenceWitnessHash: resp.fence_witness_hash,
          blocksRev: c2.blocksRev,
          stateSeq: c2.stateSeq,
          auditRecords: c2.auditRecords,
        }
      }

      // Strictly non-regressing forward advance (e.g., `startBlock` advancing `blocks_rev` at unchanged
      // `fence_seq`, staged `session.end_all`, or legitimate same-Vault `staged gen 0 -> enforced gen 1`
      // promotion crossing the sampling window with zero-allocation `resp` staged gen 0 or enforced gen 1):
      // discard stale `vs1` and retry the full `(vs1, resp, vs2)` triplet cleanly!
    }
    return { kind: "retryable", detail: "Proxy state continued advancing across 3 sandwich triplet attempts." }
  })

/**
 * Phase 1 retained-state same-Vault staged binding (`v12 §2.2`):
 * binds an unbound migrated retained DB (`gate_meta.vault_id IS NULL`,
 * `vault_witness.vault_id = V`) to `(V, staged, 0)` after coherent
 * `(vs1 -> resp -> vs2)` verification and publishes ephemeral `W_staged`.
 * Never permits a direct `vault_id = NULL -> enforced (gen = 1)` shortcut.
 */
export const bindRetainedStagedVaultInFence = (options: {
  readonly readVaultState: Effect.Effect<VaultState, VaultStateUnavailable>
  readonly helpers: RetainedStagedFenceHelpers
  readonly hooks?: RetainedTripletHooks
}) =>
  Effect.gen(function* () {
    const sql = yield* SqlClient.SqlClient
    const preBasis = yield* readRetainedLocalBasisInTx(sql, "unbound")
    if (preBasis === undefined) {
      return { bound: false as const }
    }
    const triplet = yield* readCoherentRetainedTriplet(preBasis, options.readVaultState, options.helpers, options.hooks)
    if (triplet.kind !== "coherent" || triplet.mode !== "staged") {
      // Phase 1 refusal (including direct `NULL -> enforced` shortcut): leave `gate_meta.vault_id = NULL`,
      // `/api/health = uninitialized`, and §2.1a keeping all retained inputs frozen.
      return { bound: false as const }
    }
    if (options.hooks?.beforeCommitTx !== undefined) {
      yield* options.hooks.beforeCommitTx()
    }
    const now = yield* Clock.currentTimeMillis
    const revStr = triplet.blocksRev.toString()
    const outcome = yield* Effect.gen(function* () {
      if (!(yield* validatePositiveTripletAgainstBasisInTx(sql, preBasis, triplet, "bind"))) {
        return undefined
      }
      const updated = yield* sql`
        UPDATE gate_meta
        SET vault_id = ${preBasis.vaultId},
            enforcement_mode = 'staged',
            enforcement_generation = 0,
            global_signout_epoch = ${triplet.pairedEpoch},
            last_fence_seq = ${triplet.pairedFenceSeq},
            last_rev_seq = 0,
            pending_reconcile_vault_id = NULL,
            pending_reconcile_generation = 0,
            pending_initial_setup_genesis = 0,
            initial_genesis_fence_witness = NULL
        WHERE id = 1
          AND vault_id IS NULL
          AND enforcement_mode = 'staged'
          AND enforcement_generation = 0
          AND global_signout_epoch = 0
          AND last_fence_seq = 0
          AND last_rev_seq = 0
          AND pending_reconcile_vault_id IS NULL
          AND pending_reconcile_generation = 0
          AND pending_initial_setup_genesis = 0
          AND initial_genesis_fence_witness IS NULL
        RETURNING vault_id
      `.pipe(Effect.orDie)
      if (updated.length !== 1) return undefined

      yield* sql`
        UPDATE poll_watermark
        SET vault_id = ${preBasis.vaultId},
            enforcement_generation = 0,
            legacy_authority_observed = 1,
            fence_seq = max(fence_seq, ${triplet.pairedFenceSeq}),
            global_signout_epoch = max(global_signout_epoch, ${triplet.pairedEpoch}),
            state_seq = max(state_seq, ${triplet.stateSeq}),
            audit_records = max(audit_records, ${triplet.auditRecords}),
            blocks_applied_fence_seq = max(blocks_applied_fence_seq, ${triplet.pairedFenceSeq}),
            blocks_applied_global_signout_epoch = max(blocks_applied_global_signout_epoch, ${triplet.pairedEpoch}),
            blocks_applied_state_seq = max(blocks_applied_state_seq, ${triplet.stateSeq}),
            blocks_applied_audit_records = max(blocks_applied_audit_records, ${triplet.auditRecords}),
            blocks_applied_rev = ${revStr},
            blocks_observed_rev = ${revStr}
        WHERE id = 1
      `.pipe(Effect.orDie)

      const denied = yield* applyVaultBlocksInTx(triplet.vs2, { enforced: false, advanced: true }, now)
      yield* sql`
        UPDATE vault_witness
        SET state_seq = max(state_seq, ${triplet.stateSeq}),
            audit_records = max(audit_records, ${triplet.auditRecords}),
            vault_id = ${preBasis.vaultId}
        WHERE id = 1
      `.pipe(Effect.orDie)
      if (triplet.pairedEpoch > 1) {
        yield* retireGen0AccessInTx(sql)
      }
      const tracker = getReadWindowTracker(sql)
      tracker.legacyAuthority = { vaultId: preBasis.vaultId }
      clearAcceptedStartOver(tracker)
      if (triplet.startSeq1 > tracker.legacyStartSeq.blocks) tracker.legacyStartSeq.blocks = triplet.startSeq1
      if (triplet.startSeq1 > tracker.legacyStartSeq.witnessOrStartOver) {
        tracker.legacyStartSeq.witnessOrStartOver = triplet.startSeq1
      }
      if (triplet.endSeq2 > tracker.legacyAuthorityEndSeq) tracker.legacyAuthorityEndSeq = triplet.endSeq2
      if (triplet.endSeq2 > tracker.highWaterEndSeq) tracker.highWaterEndSeq = triplet.endSeq2
      bumpDurableAuthorityGen(sql)
      return { denied }
    }).pipe(sql.withTransaction, (tx) => withDurableAuthorityWrite(sql, tx), Effect.catchTag("SqlError", Effect.die))

    if (outcome === undefined) {
      return { bound: false as const }
    }
    const signals = yield* ApprovalSignals
    yield* Effect.forEach(outcome.denied, signals.wake, { discard: true })
    // ONLY AFTER SQLite commit succeeds: publish ephemeral `W_staged` and sync health!
    yield* options.helpers.setVerifiedStagedWitness({
      vaultId: preBasis.vaultId,
      fenceWitnessHash: triplet.fenceWitnessHash,
      globalSignoutEpoch: triplet.pairedEpoch,
      fenceSeq: triplet.pairedFenceSeq,
    })
    yield* options.helpers.syncHealth
    return { bound: true as const }
  })

/**
 * Staged continuity & Phase 2 same-Vault staged-to-enforced promotion (`v12 §2.2 #4, §2.3`):
 * - On coherent `staged (gen "0")`: monotonically updates `gate_meta`/`poll_watermark`/blocks/`vault_witness`,
 *   retires gen-0 access on epoch advance, and publishes refreshed ephemeral `W_staged` after commit.
 * - On coherent `enforced (gen "1")`: verifies zero-allocation genesis with `minEpoch: cur.globalSignoutEpoch`,
 *   runs `validatePositiveTripletAgainstBasisInTx` FIRST inside ONE serialized `BEGIN IMMEDIATE` tx (zero
 *   `publishPauseFloor` on loss!), then clears `verifiedStagedWitness`, calls `publishPauseFloor(V, 1)`, commits
 *   `(V, reset_pending, 1, 1, NULL)` + gen-0 retirement + block narrowing while preserving same-Vault domain state,
 *   and hands straight off to cleared v7's `(1, NULL) -> (1, W)` first-reopen branch.
 * - On §2.1c #2(a) authoritative negative: calls `fenceIfBasisStillCurrent` (local-only CAS, zero mutation on loss).
 * - On §2.1c #2(b) retryable: leaves `verifiedStagedWitness` and SQLite untouched.
 */
export const reconcileRetainedStagedInFence = (options: {
  readonly readVaultState: Effect.Effect<VaultState, VaultStateUnavailable>
  readonly helpers: RetainedStagedFenceHelpers
  readonly hooks?: RetainedTripletHooks
}) =>
  Effect.gen(function* () {
    const sql = yield* SqlClient.SqlClient
    const preBasis = yield* readRetainedLocalBasisInTx(sql, "bound_staged")
    if (preBasis === undefined) {
      return { outcome: "noop" as const }
    }
    const triplet = yield* readCoherentRetainedTriplet(preBasis, options.readVaultState, options.helpers, options.hooks)
    if (triplet.kind === "retryable") {
      return { outcome: "noop" as const }
    }
    if (triplet.kind === "authoritative_negative") {
      if (options.hooks?.beforeCommitTx !== undefined) {
        yield* options.hooks.beforeCommitTx()
      }
      const didFence = yield* fenceIfBasisStillCurrent(
        sql,
        preBasis,
        triplet.firstReadStartSeq,
        options.helpers,
        triplet.code,
        triplet.message,
      )
      return { outcome: didFence ? ("fenced" as const) : ("noop" as const) }
    }

    const now = yield* Clock.currentTimeMillis
    const revStr = triplet.blocksRev.toString()

    if (triplet.mode === "staged") {
      if (options.hooks?.beforeCommitTx !== undefined) {
        yield* options.hooks.beforeCommitTx()
      }
      const stagedRes = yield* Effect.gen(function* () {
        if (!(yield* validatePositiveTripletAgainstBasisInTx(sql, preBasis, triplet, "staged_continuity"))) {
          return undefined
        }
        const nextEpoch = Math.max(preBasis.meta.global_signout_epoch, triplet.pairedEpoch)
        const nextFenceSeq = Math.max(preBasis.meta.last_fence_seq, triplet.pairedFenceSeq)
        const updated = yield* sql`
          UPDATE gate_meta
          SET global_signout_epoch = ${nextEpoch},
              last_fence_seq = ${nextFenceSeq}
          WHERE id = 1
            AND vault_id = ${preBasis.vaultId}
            AND enforcement_mode = 'staged'
            AND enforcement_generation = 0
            AND global_signout_epoch = ${preBasis.meta.global_signout_epoch}
            AND last_fence_seq = ${preBasis.meta.last_fence_seq}
            AND pending_reconcile_vault_id IS NULL
            AND pending_reconcile_generation = 0
            AND pending_initial_setup_genesis = 0
            AND initial_genesis_fence_witness IS NULL
          RETURNING id
        `.pipe(Effect.orDie)
        if (updated.length !== 1) return undefined

        yield* sql`
          UPDATE poll_watermark
          SET vault_id = ${preBasis.vaultId},
              enforcement_generation = 0,
              legacy_authority_observed = 1,
              fence_seq = max(fence_seq, ${nextFenceSeq}),
              global_signout_epoch = max(global_signout_epoch, ${nextEpoch}),
              state_seq = max(state_seq, ${triplet.stateSeq}),
              audit_records = max(audit_records, ${triplet.auditRecords}),
              blocks_applied_fence_seq = max(blocks_applied_fence_seq, ${nextFenceSeq}),
              blocks_applied_global_signout_epoch = max(blocks_applied_global_signout_epoch, ${nextEpoch}),
              blocks_applied_state_seq = max(blocks_applied_state_seq, ${triplet.stateSeq}),
              blocks_applied_audit_records = max(blocks_applied_audit_records, ${triplet.auditRecords}),
              blocks_applied_rev = ${revStr},
              blocks_observed_rev = ${revStr}
          WHERE id = 1
        `.pipe(Effect.orDie)
        const denied = yield* applyVaultBlocksInTx(triplet.vs2, { enforced: false, advanced: true }, now)
        yield* sql`
          UPDATE vault_witness
          SET state_seq = max(state_seq, ${triplet.stateSeq}),
              audit_records = max(audit_records, ${triplet.auditRecords}),
              vault_id = ${preBasis.vaultId}
          WHERE id = 1
        `.pipe(Effect.orDie)
        if (nextEpoch > preBasis.meta.global_signout_epoch) {
          yield* retireGen0AccessInTx(sql)
        }
        const tracker = getReadWindowTracker(sql)
        tracker.legacyAuthority = { vaultId: preBasis.vaultId }
        clearAcceptedStartOver(tracker)
        if (triplet.startSeq1 > tracker.legacyStartSeq.blocks) tracker.legacyStartSeq.blocks = triplet.startSeq1
        if (triplet.startSeq1 > tracker.legacyStartSeq.witnessOrStartOver) {
          tracker.legacyStartSeq.witnessOrStartOver = triplet.startSeq1
        }
        if (triplet.endSeq2 > tracker.legacyAuthorityEndSeq) tracker.legacyAuthorityEndSeq = triplet.endSeq2
        if (triplet.endSeq2 > tracker.highWaterEndSeq) tracker.highWaterEndSeq = triplet.endSeq2
        bumpDurableAuthorityGen(sql)
        return { denied, nextEpoch, nextFenceSeq }
      }).pipe(sql.withTransaction, (tx) => withDurableAuthorityWrite(sql, tx), Effect.catchTag("SqlError", Effect.die))

      if (stagedRes === undefined) {
        return { outcome: "noop" as const }
      }
      const signals = yield* ApprovalSignals
      yield* Effect.forEach(stagedRes.denied, signals.wake, { discard: true })
      yield* options.helpers.setVerifiedStagedWitness({
        vaultId: preBasis.vaultId,
        fenceWitnessHash: triplet.fenceWitnessHash,
        globalSignoutEpoch: stagedRes.nextEpoch,
        fenceSeq: stagedRes.nextFenceSeq,
      })
      yield* options.helpers.syncHealth
      return { outcome: "staged_refreshed" as const }
    }

    // Phase 2 promotion (`v12 §2.3`): coherent `enforced (gen "1")` on same Vault V.
    const ver = options.helpers.verifyZeroAllocationEnforcedGenesis({
      resp: triplet.resp,
      vaultId: preBasis.vaultId,
      minFenceSeq: preBasis.meta.last_fence_seq,
      minEpoch: preBasis.meta.global_signout_epoch,
    })
    if (!ver.ok) {
      if (ver.stickyFence) {
        if (options.hooks?.beforeCommitTx !== undefined) {
          yield* options.hooks.beforeCommitTx()
        }
        const didFence = yield* fenceIfBasisStillCurrent(
          sql,
          preBasis,
          triplet.startSeq1,
          options.helpers,
          ver.code,
          ver.message,
        )
        return { outcome: didFence ? ("fenced" as const) : ("noop" as const) }
      }
      return { outcome: "noop" as const }
    }

    if (options.hooks?.beforeCommitTx !== undefined) {
      yield* options.hooks.beforeCommitTx()
    }

    const promotedRes = yield* Effect.gen(function* () {
      // Step 1: Compare FIRST under BEGIN IMMEDIATE with ZERO side effects on loss!
      if (!(yield* validatePositiveTripletAgainstBasisInTx(sql, preBasis, triplet, "promote"))) {
        return undefined
      }
      // Step 2: Close admission strictly AFTER winning comparison and strictly BEFORE SQLite UPDATE + commit!
      yield* options.helpers.publishPauseFloor(preBasis.vaultId, 1)

      // Step 3: Winning SQLite mutations in the exact same transaction.
      const nextEpoch = Math.max(preBasis.meta.global_signout_epoch, ver.proxyEpoch)
      const nextFenceSeq = Math.max(preBasis.meta.last_fence_seq, ver.proxyFenceSeq)
      const updated = yield* sql`
        UPDATE gate_meta
        SET enforcement_mode = 'reset_pending',
            enforcement_generation = 1,
            global_signout_epoch = ${nextEpoch},
            last_fence_seq = ${nextFenceSeq},
            pending_reconcile_vault_id = ${preBasis.vaultId},
            pending_reconcile_generation = 1,
            pending_initial_setup_genesis = 1,
            initial_genesis_fence_witness = NULL
        WHERE id = 1
          AND vault_id = ${preBasis.vaultId}
          AND enforcement_mode = 'staged'
          AND enforcement_generation = 0
          AND global_signout_epoch = ${preBasis.meta.global_signout_epoch}
          AND last_fence_seq = ${preBasis.meta.last_fence_seq}
          AND pending_reconcile_vault_id IS NULL
          AND pending_reconcile_generation = 0
          AND pending_initial_setup_genesis = 0
          AND initial_genesis_fence_witness IS NULL
        RETURNING id
      `.pipe(Effect.orDie)
      if (updated.length !== 1) {
        return yield* Effect.die(new Error("gate_meta Phase 2 promotion UPDATE matched unexpected row count"))
      }

      yield* retireGen0AccessInTx(sql)
      const denied = yield* applyVaultBlocksInTx(triplet.vs2, { enforced: true, advanced: true }, now)
      yield* sql`
        UPDATE poll_watermark
        SET vault_id = ${preBasis.vaultId},
            enforcement_generation = 1,
            legacy_authority_observed = 0,
            fence_seq = max(fence_seq, ${nextFenceSeq}),
            global_signout_epoch = max(global_signout_epoch, ${nextEpoch}),
            state_seq = max(state_seq, ${triplet.stateSeq}),
            audit_records = max(audit_records, ${triplet.auditRecords}),
            blocks_applied_fence_seq = max(blocks_applied_fence_seq, ${nextFenceSeq}),
            blocks_applied_global_signout_epoch = max(blocks_applied_global_signout_epoch, ${nextEpoch}),
            blocks_applied_state_seq = max(blocks_applied_state_seq, ${triplet.stateSeq}),
            blocks_applied_audit_records = max(blocks_applied_audit_records, ${triplet.auditRecords}),
            blocks_applied_rev = ${revStr},
            blocks_observed_rev = ${revStr},
            rollback_notified_vault_id = NULL,
            rollback_notified_state_seq = NULL,
            rollback_notified_audit_records = NULL
        WHERE id = 1
      `.pipe(Effect.orDie)
      yield* sql`
        UPDATE vault_witness
        SET state_seq = max(state_seq, ${triplet.stateSeq}),
            audit_records = max(audit_records, ${triplet.auditRecords}),
            vault_id = ${preBasis.vaultId}
        WHERE id = 1
      `.pipe(Effect.orDie)
      const tracker = getReadWindowTracker(sql)
      tracker.legacyAuthority = undefined
      clearAcceptedStartOver(tracker)
      if (triplet.endSeq2 > tracker.legacyAuthorityEndSeq) tracker.legacyAuthorityEndSeq = triplet.endSeq2
      if (triplet.endSeq2 > tracker.highWaterEndSeq) tracker.highWaterEndSeq = triplet.endSeq2
      yield* markDurableAdoptionClearInTx(sql)
      bumpDurableAuthorityGen(sql)
      return { denied }
    }).pipe(sql.withTransaction, (tx) => withDurableAuthorityWrite(sql, tx), Effect.catchTag("SqlError", Effect.die))

    if (promotedRes === undefined) {
      return { outcome: "noop" as const }
    }
    const signals = yield* ApprovalSignals
    yield* Effect.forEach(promotedRes.denied, signals.wake, { discard: true })
    yield* options.helpers.syncHealth
    return { outcome: "promoted" as const }
  })
