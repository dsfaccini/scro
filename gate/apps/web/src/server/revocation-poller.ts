/**
 * Authoritative session reclamation feed poller (`wire-contract.md` §6.2).
 *
 * Polls `GET /v1/devices/revocations?after_seq=<D0>&limit=100` from Proxy's
 * fetch listener and applies each batch in ONE SQLite write transaction after
 * re-checking `gate_meta` and `revocation_cursor` INSIDE the transaction so
 * stale, cross-generation, or concurrently-superseded batches are rejected
 * with zero mutations:
 * - `device_revoked`: upserts `revoked_devices`, deletes that device's
 *   `sessions` and `signins`, and sets `push_subscriptions.ordinary_eligible = 0`
 *   (deleting only `status = 'staged'` rows) while preserving existing live
 *   subscriptions and their original expiry for permitted security notices.
 *   NEVER calls `Sessions.end`.
 * - `global_signout`: raises `gate_meta.global_signout_epoch`, deletes all
 *   `sessions` and `signins`, and sets `ordinary_eligible = 0` on all
 *   `push_subscriptions` while preserving retained subscriptions for security notices.
 */
import { Context, Effect, Layer, Option, Schema } from "effect"
import { SqlClient, SqlSchema } from "effect/sql"
import { isDPlus } from "./device-proof"
import { bumpDurableAuthorityGen } from "./durable-authority-epoch"
import {
  DeviceAuthority,
  type DeviceAuthorityError,
  FenceError,
  GateFence,
  type ReconcileCallbacks,
} from "./fence"

const maxSafeBigInt = BigInt(Number.MAX_SAFE_INTEGER)

const parseSafeDPlus = (raw: string): number | undefined => {
  if (!isDPlus(raw)) return undefined
  const big = BigInt(raw)
  if (big > maxSafeBigInt) return undefined
  return Number(big)
}

const CursorRow = Schema.Struct({
  vault_id: Schema.NullOr(Schema.String),
  enforcement_generation: Schema.Number,
  last_rev_seq: Schema.Number,
})

const MetaRow = Schema.Struct({
  vault_id: Schema.NullOr(Schema.String),
  enforcement_mode: Schema.Literals(["uninitialized", "staged", "enforced", "reset_pending", "fenced"]),
  enforcement_generation: Schema.Number,
  global_signout_epoch: Schema.Number,
  last_fence_seq: Schema.Number,
  last_rev_seq: Schema.Number,
})

export interface RevocationPollResult {
  readonly processed: number
  readonly lastRevSeq: number
  readonly globalSignoutEpoch: number
  readonly rejectedStale: boolean
  /** `true` when Proxy's feed advertised a newer `enforcement_generation` requiring pre-serve reconciliation. */
  readonly needsReconcile: boolean
  /** The newer `enforcement_generation` advertised by Proxy when `needsReconcile` is `true`. */
  readonly advertisedGeneration?: number
}

export class RevocationPoller extends Context.Service<
  RevocationPoller,
  {
    /** Fetches and applies up to `limit` (default 100) revocation events atomically. */
    pollOnce(limit?: number): Effect.Effect<RevocationPollResult, DeviceAuthorityError>
    /**
     * Production revocation loop step: polls revocations, and when Proxy reports an ahead
     * `enforcement_generation` (`needsReconcile: true`), immediately pauses live traffic
     * (`reset_pending`), runs `GateFence.reconcileBeforeServe(callbacks)` to verify
     * `GenerationBoundary` and retire prior-generation authority, and only then polls
     * under the newly reconciled generation.
     */
    pollAndReconcile(
      callbacks?: ReconcileCallbacks,
      limit?: number,
    ): Effect.Effect<RevocationPollResult, DeviceAuthorityError | FenceError>
  }
>()("@scro/web/server/revocation-poller/RevocationPoller") {
  static readonly layer = Layer.effect(
    RevocationPoller,
    Effect.gen(function* () {
      const sql = yield* SqlClient.SqlClient
      const authority = yield* DeviceAuthority
      const fence = yield* GateFence

      const readCursor = SqlSchema.findOneOption({
        Request: Schema.Void,
        Result: CursorRow,
        execute: () => sql`SELECT vault_id, enforcement_generation, last_rev_seq FROM revocation_cursor WHERE id = 1`,
      })

      const readMetaTx = SqlSchema.findOneOption({
        Request: Schema.Void,
        Result: MetaRow,
        execute: () =>
          sql`SELECT vault_id, enforcement_mode, enforcement_generation, global_signout_epoch, last_fence_seq, last_rev_seq FROM gate_meta WHERE id = 1`,
      })

      const pollOnce = (limit = 100) =>
        Effect.gen(function* () {
          const curMeta = yield* fence.meta
          if (curMeta.enforcementMode !== "enforced" || curMeta.vaultId === null || curMeta.enforcementGeneration < 1) {
            return {
              processed: 0,
              lastRevSeq: curMeta.lastRevSeq,
              globalSignoutEpoch: curMeta.globalSignoutEpoch,
              rejectedStale: true,
              needsReconcile: false,
            }
          }
          const cursorOpt = yield* readCursor().pipe(Effect.orDie)
          const sameVaultAndGen =
            Option.isSome(cursorOpt) &&
            cursorOpt.value.vault_id === curMeta.vaultId &&
            cursorOpt.value.enforcement_generation === curMeta.enforcementGeneration
          const afterSeq = sameVaultAndGen ? cursorOpt.value.last_rev_seq : 0

          const feed = yield* authority.revocations(String(afterSeq), Math.max(1, Math.min(100, limit)))

          const feedEpoch = parseSafeDPlus(feed.global_signout_epoch)
          const feedGen = parseSafeDPlus(feed.enforcement_generation)

          return yield* Effect.gen(function* () {
            // Re-read authoritative gate_meta & revocation_cursor INSIDE the write transaction!
            const txMetaOpt = yield* readMetaTx()
            if (Option.isNone(txMetaOpt)) {
              return {
                processed: 0,
                lastRevSeq: afterSeq,
                globalSignoutEpoch: 0,
                rejectedStale: true,
                needsReconcile: false,
              }
            }
            const txMeta = txMetaOpt.value
            const txCursorOpt = yield* readCursor()
            const txCursorMatches =
              Option.isSome(txCursorOpt) &&
              txCursorOpt.value.vault_id === txMeta.vault_id &&
              txCursorOpt.value.enforcement_generation === txMeta.enforcement_generation
            const txCursorSeq = txCursorMatches ? txCursorOpt.value.last_rev_seq : 0

            // If Proxy advertised a newer enforcement_generation for this vault (and our captured
            // Vault/generation/cursor are still current), do NOT mutate cursor or sessions — signal
            // the caller to run pre-serve GenerationBoundary reconciliation!
            if (
              txMeta.enforcement_mode === "enforced" &&
              txMeta.vault_id !== null &&
              txMeta.vault_id === curMeta.vaultId &&
              txMeta.enforcement_generation === curMeta.enforcementGeneration &&
              txCursorSeq === afterSeq &&
              (!sameVaultAndGen || txCursorMatches) &&
              feed.vault_id === txMeta.vault_id &&
              feedGen !== undefined &&
              feedGen > txMeta.enforcement_generation
            ) {
              return {
                processed: 0,
                lastRevSeq: txCursorSeq,
                globalSignoutEpoch: txMeta.global_signout_epoch,
                rejectedStale: true,
                needsReconcile: true,
                advertisedGeneration: feedGen,
              }
            }

            // Reject stale, cross-generation, non-enforced, or concurrently superseded batches with ZERO writes!
            // Require captured Vault, enforcement_generation, and cursor to still be current inside the transaction!
            if (
              txMeta.enforcement_mode !== "enforced" ||
              txMeta.vault_id === null ||
              txMeta.enforcement_generation < 1 ||
              txMeta.vault_id !== curMeta.vaultId ||
              txMeta.enforcement_generation !== curMeta.enforcementGeneration ||
              txCursorSeq !== afterSeq ||
              (sameVaultAndGen && !txCursorMatches) ||
              feed.vault_id !== txMeta.vault_id ||
              feedGen === undefined ||
              feedGen !== txMeta.enforcement_generation ||
              feedEpoch === undefined ||
              feedEpoch < txMeta.global_signout_epoch
            ) {
              return {
                processed: 0,
                lastRevSeq: txCursorSeq,
                globalSignoutEpoch: txMeta.global_signout_epoch,
                rejectedStale: true,
                needsReconcile: false,
              }
            }

            // Validate strict monotonicity & exact safe-integer range of every rev_seq in the batch before mutating anything.
            let prevSeq = txCursorSeq
            const parsedEvents: Array<{
              readonly revSeq: number
              readonly fenceSeq: number
              readonly eventEpoch: number
              readonly kind: "device_revoked" | "global_signout"
              readonly deviceId: string | null
            }> = []
            for (const event of feed.revocations) {
              const revSeq = parseSafeDPlus(event.rev_seq)
              const fenceSeq = parseSafeDPlus(event.fence_seq)
              const eventEpoch = parseSafeDPlus(event.global_signout_epoch)
              if (revSeq === undefined || revSeq <= prevSeq || fenceSeq === undefined || eventEpoch === undefined) {
                return {
                  processed: 0,
                  lastRevSeq: txCursorSeq,
                  globalSignoutEpoch: txMeta.global_signout_epoch,
                  rejectedStale: true,
                  needsReconcile: false,
                }
              }
              prevSeq = revSeq
              parsedEvents.push({
                revSeq,
                fenceSeq,
                eventEpoch,
                kind: event.kind,
                deviceId: event.device_id,
              })
            }

            let maxRevSeq = txCursorSeq
            let maxFenceSeq = txMeta.last_fence_seq
            let maxEpoch = Math.max(txMeta.global_signout_epoch, feedEpoch)

            for (const event of parsedEvents) {
              if (event.revSeq > maxRevSeq) maxRevSeq = event.revSeq
              if (event.fenceSeq > maxFenceSeq) maxFenceSeq = event.fenceSeq
              if (event.eventEpoch > maxEpoch) maxEpoch = event.eventEpoch

              if (event.kind === "device_revoked" && event.deviceId !== null) {
                yield* sql`
                  INSERT INTO revoked_devices (device_id, revoked_at_rev_seq, revoked_at_fence_seq)
                  VALUES (${event.deviceId}, ${event.revSeq}, ${event.fenceSeq})
                  ON CONFLICT (device_id) DO UPDATE SET
                    revoked_at_rev_seq = max(revoked_devices.revoked_at_rev_seq, excluded.revoked_at_rev_seq),
                    revoked_at_fence_seq = max(revoked_devices.revoked_at_fence_seq, excluded.revoked_at_fence_seq)
                `
                yield* sql`DELETE FROM sessions WHERE device_id = ${event.deviceId}`
                yield* sql`DELETE FROM signins WHERE device_id = ${event.deviceId}`
                // Preserve existing push_subscriptions and their expiry for security notices;
                // end ordinary eligibility immediately and drop any unpublished staged row.
                yield* sql`UPDATE push_subscriptions SET ordinary_eligible = 0 WHERE device_id = ${event.deviceId} AND status != 'staged'`
                yield* sql`DELETE FROM push_subscriptions WHERE device_id = ${event.deviceId} AND status = 'staged'`
              } else if (event.kind === "global_signout") {
                // Scope reclamation strictly to prior epochs so a paginated/delayed global_signout event
                // NEVER deletes sessions or subscriptions already established at `event.eventEpoch`!
                yield* sql`DELETE FROM sessions WHERE global_signout_epoch < ${event.eventEpoch}`
                yield* sql`DELETE FROM signins WHERE global_signout_epoch < ${event.eventEpoch}`
                yield* sql`UPDATE push_subscriptions SET ordinary_eligible = 0 WHERE global_signout_epoch < ${event.eventEpoch} AND status != 'staged'`
                yield* sql`DELETE FROM push_subscriptions WHERE global_signout_epoch < ${event.eventEpoch} AND status = 'staged'`
              }
            }

            // If global_signout_epoch advanced even without a separate event entry, reclaim prior-epoch sessions.
            if (maxEpoch > txMeta.global_signout_epoch) {
              yield* sql`DELETE FROM sessions WHERE global_signout_epoch < ${maxEpoch}`
              yield* sql`DELETE FROM signins WHERE global_signout_epoch < ${maxEpoch}`
              yield* sql`UPDATE push_subscriptions SET ordinary_eligible = 0 WHERE global_signout_epoch < ${maxEpoch} AND status != 'staged'`
              yield* sql`DELETE FROM push_subscriptions WHERE global_signout_epoch < ${maxEpoch} AND status = 'staged'`
            }

            yield* sql`
              INSERT INTO revocation_cursor (id, vault_id, enforcement_generation, last_rev_seq)
              VALUES (1, ${txMeta.vault_id}, ${txMeta.enforcement_generation}, ${maxRevSeq})
              ON CONFLICT (id) DO UPDATE SET
                vault_id = excluded.vault_id,
                enforcement_generation = excluded.enforcement_generation,
                last_rev_seq = excluded.last_rev_seq
            `
            yield* sql`
              UPDATE gate_meta
              SET last_rev_seq = max(last_rev_seq, ${maxRevSeq}),
                  last_fence_seq = max(last_fence_seq, ${maxFenceSeq}),
                  global_signout_epoch = max(global_signout_epoch, ${maxEpoch})
              WHERE id = 1
            `
            bumpDurableAuthorityGen(sql)
            return {
              processed: parsedEvents.length,
              lastRevSeq: maxRevSeq,
              globalSignoutEpoch: maxEpoch,
              rejectedStale: false,
              needsReconcile: false,
            }
          }).pipe(sql.withTransaction, Effect.orDie)
        })

      const resumeReconcile = (
        vaultId: string,
        minTargetGen: number,
        callbacks: ReconcileCallbacks,
        limit: number,
      ) =>
        Effect.gen(function* () {
          // `reconcileBeforeServe` reads the durable floor from `gate_meta`, keeps `reset_pending`
          // through ALL required acks, and conditionally reopens + clears the persisted floor ONLY
          // after all required acks succeed, Proxy reaches `minTargetGen`, and no intervening `fenced` mode landed.
          const mergedCallbacks: ReconcileCallbacks = {
            ...callbacks,
            minTargetGeneration:
              callbacks.minTargetGeneration === undefined
                ? minTargetGen
                : Math.max(callbacks.minTargetGeneration, minTargetGen),
          }
          yield* fence.reconcileBeforeServe(mergedCallbacks)
          const postMeta = yield* fence.meta
          if (
            postMeta.enforcementMode !== "enforced" ||
            postMeta.vaultId !== vaultId ||
            postMeta.enforcementGeneration < minTargetGen ||
            postMeta.pendingReconcileGeneration !== 0 ||
            postMeta.pendingReconcileVaultId !== null
          ) {
            return yield* new FenceError({
              status: 503,
              code: "fence_mismatch",
              message: `Online reconciliation did not install advertised generation ${minTargetGen} in enforced mode.`,
            })
          }
          return yield* pollOnce(limit)
        })

      const pollAndReconcile = (callbacks: ReconcileCallbacks = {}, limit = 100) =>
        Effect.gen(function* () {
          const beforeMeta = yield* fence.meta
          if (beforeMeta.enforcementMode === "fenced") {
            yield* fence.syncHealth
            return yield* pollOnce(limit)
          }
          // Resume a paused `reset_pending` reconciliation (including after a restart / layer recreation or
          // transient required-ack failure on an earlier poll step) using the DURABLE `(vault_id, generation)`
          // floor stored in `gate_meta`, preserving the paused authority and never reopening `fenced`!
          if (beforeMeta.enforcementMode === "reset_pending" && beforeMeta.vaultId !== null) {
            yield* fence.syncHealth
            if (
              beforeMeta.pendingReconcileVaultId !== null &&
              beforeMeta.pendingReconcileVaultId !== beforeMeta.vaultId
            ) {
              return yield* new FenceError({
                status: 503,
                code: "fence_mismatch",
                message: "Persisted pending reconcile vault does not match current vault.",
              })
            }
            const minTargetGen = Math.max(
              beforeMeta.enforcementGeneration,
              beforeMeta.pendingReconcileGeneration,
            )
            return yield* resumeReconcile(beforeMeta.vaultId, minTargetGen, callbacks, limit)
          }
          if (
            (beforeMeta.vaultId === null || beforeMeta.enforcementGeneration < 1) &&
            (callbacks?.adoptStagedStartOver !== undefined ||
              callbacks?.adoptInitialEnforcedSetup !== undefined ||
              callbacks?.bindRetainedStagedVault !== undefined ||
              callbacks?.reconcileRetainedStaged !== undefined)
          ) {
            yield* fence.reconcileBeforeServe(callbacks)
            const adoptedMeta = yield* fence.meta
            if (adoptedMeta.enforcementMode === "enforced" && adoptedMeta.vaultId !== null) {
              return yield* pollOnce(limit)
            }
          }
          const first = yield* pollOnce(limit)
          if (!first.needsReconcile) {
            if (
              beforeMeta.enforcementMode === "enforced" &&
              beforeMeta.vaultId !== null &&
              beforeMeta.pendingInitialSetupGenesis &&
              beforeMeta.initialGenesisFenceWitness !== null
            ) {
              yield* fence.refreshInitialGenesisWitness()
            }
            return first
          }
          const targetGen = first.advertisedGeneration
          if (
            beforeMeta.vaultId === null ||
            beforeMeta.enforcementMode !== "enforced" ||
            targetGen === undefined ||
            targetGen <= beforeMeta.enforcementGeneration
          ) {
            return first
          }
          // Close admission BEFORE committing the `reset_pending` pause write so there is zero
          // interval where SQLite is paused (or pausing) while `/api/health` signs `enforced`!
          yield* fence.publishPauseFloor(beforeMeta.vaultId, targetGen)
          // Conditionally pause live traffic AND atomically persist the Vault + advertised generation floor
          // in the exact same SQLite write ONLY if this poller's captured (vault_id, enforced, generation)
          // still owns the transition — NEVER overwrite `fenced` or a concurrent transition!
          const paused = yield* sql`
            UPDATE gate_meta
            SET enforcement_mode = 'reset_pending',
                pending_reconcile_vault_id = ${beforeMeta.vaultId},
                pending_reconcile_generation = max(pending_reconcile_generation, ${targetGen})
            WHERE id = 1
              AND vault_id = ${beforeMeta.vaultId}
              AND enforcement_mode = 'enforced'
              AND enforcement_generation = ${beforeMeta.enforcementGeneration}
            RETURNING enforcement_generation, pending_reconcile_generation
          `.pipe(Effect.orDie)
          bumpDurableAuthorityGen(sql)
          yield* fence.syncHealth
          if (paused.length !== 1) {
            return first
          }
          return yield* resumeReconcile(beforeMeta.vaultId, targetGen, callbacks, limit)
        })

      return RevocationPoller.of({ pollOnce, pollAndReconcile })
    }),
  )
}
