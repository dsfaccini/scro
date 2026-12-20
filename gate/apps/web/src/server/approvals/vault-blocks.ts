/**
 * The blocks the proxy process keeps (`proxy/docs/seam.md` §7), copied from
 * each vault state read. The proxy process refuses a blocked machine's
 * requests itself; the gate process shows its blocks, and ends what a new
 * one's machine has waiting or is allowed for now.
 */
import { Clock, Effect } from "effect"
import { SqlClient } from "effect/sql"
import { withDurableAuthorityWrite } from "../durable-authority-epoch"
import { ProxyReads } from "../proxy-reads"
import type { VaultState } from "../proxy-vault-state"
import { readLocalMeta } from "../sessions"
import { AgentBlocks } from "./agent-blocks"
import { ApprovalSignals } from "./signals"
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
} from "./start-over"

/**
 * Copies the blocks of one vault state read, then ends what each new block's
 * machine has waiting or is allowed for now. Rechecks durable Gate posture and
 * pinned Vault continuity atomically inside the write transaction.
 */
export const syncVaultBlocks = (
  state: VaultState,
  options?: { readonly beforeWrite?: () => Effect.Effect<void> },
) =>
  Effect.gen(function* () {
    if (state.blocks === undefined) return
    if (options?.beforeWrite !== undefined) {
      yield* options.beforeWrite()
    }
    const sql = yield* SqlClient.SqlClient
    const outcome = yield* Effect.gen(function* () {
      const now = yield* Clock.currentTimeMillis
      const localMeta = yield* readLocalMeta
      const wm = yield* checkAndAdvancePollWatermarkInTx(localMeta, state, "blocks")
      if (wm.status !== "ok") {
        const emptyDenied: Array<string> = []
        return {
          denied: emptyDenied,
          ended: emptyStartOverEnded(),
          adoptedPauseMeta: undefined,
          adoptedStagedMeta: undefined,
        }
      }
      // Run start-over cleanup and update `vault_witness.vault_id` (without lowering
      // `state_seq` or `audit_records`, so `witnessRead` still alerts once if counts dropped)
      // in this same SQLite transaction as `poll_watermark` and `agent_blocks`.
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
      const newlyDenied = yield* applyVaultBlocksInTx(state, wm, now)
      return {
        denied: newlyDenied,
        ended,
        adoptedPauseMeta: wm.adoptedPauseMeta,
        adoptedStagedMeta: wm.adoptedStagedMeta,
      }
    }).pipe(sql.withTransaction, (tx) => withDurableAuthorityWrite(sql, tx))
    if (outcome.adoptedPauseMeta !== undefined) {
      syncAdoptedPauseHealth(outcome.adoptedPauseMeta)
    } else if (outcome.adoptedStagedMeta !== undefined) {
      syncAdoptedStagedHealth(outcome.adoptedStagedMeta)
    }
    const signals = yield* ApprovalSignals
    yield* Effect.forEach(outcome.denied, signals.wake, { discard: true })
    yield* finishStartOverEffects(outcome.ended)
  }).pipe(Effect.catchCause((cause) => Effect.logWarning("copying the proxy process's blocks failed", cause)))

/** Reads the vault state again while the copy holds a block, so a page that waits for a lift sees it at once. */
export const syncWhileBlocked = Effect.gen(function* () {
  const blocks = yield* AgentBlocks
  const now = yield* Clock.currentTimeMillis
  if ((yield* blocks.active(now)).length === 0 && (yield* blocks.activeInstances(now)).length === 0) return
  yield* (yield* ProxyReads).pollVaultState(syncVaultBlocks)
})
