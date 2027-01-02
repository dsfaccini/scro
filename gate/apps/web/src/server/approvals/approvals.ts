/**
 * The approval operations the authorizer and the approval pages share, for
 * any served gate. Each one changes state through the gate's approval
 * store's `apply`, records the change in the audit log in the same
 * transaction, and wakes held authorize calls. The queue holds every gate's
 * approvals, so expiring and blocking an agent run over every gate (C74).
 */
import { approvalDeadline, approvedTtlMs, canonicalJson, effectivePrincipalId, type GateTypes, grantExpiresAt, intentBodyHmac, sameButBodyHmac } from "@scro/core"
import { Clock, Effect, Option, Result, Schema } from "effect"
import { SqlClient } from "effect/sql"
import { type Signer, signerRecord } from "../assertion"
import { Audit } from "../audit"
import type { ApprovalRecordOf, ServedGate } from "../authorize/served-gate"
import { everyGate, Gates, type GateServices } from "../gate-registry"
import { ProxyVaultState, type VaultState } from "../proxy-vault-state"
import { readLocalMeta } from "../sessions"
import { AgentBlocks } from "./agent-blocks"
import { rememberedPickMaxAgeMs } from "./remembered-picks"
import { recordEndorsed } from "./observed-values"
import { containedYeses } from "./replace"
import { settleWaiting } from "./settle"
import { ApprovalSignals } from "./signals"
import { SilentSettlementEmitter } from "../notify/silent-settlement"
import type { EndReason } from "../../lib/now-api"
import { ApprovalConflict, ApprovalNotFound, type ApprovalStoreOf } from "./store"

/**
 * Since the person's page read it, the approval moved to another request
 * (its fingerprint), or its intent moved in more than `request.bodyHmac`
 * (C34); or the intent names its body by its plain SHA-256 (C86).
 */
export class IntentMoved extends Schema.TaggedError<IntentMoved>()("IntentMoved", { id: Schema.String }) {}

/**
 * Whether `current` is still for the request the person's page read: the same
 * fingerprint, and an intent equal in all but its body's HMAC, which a retry
 * of that request may move.
 */
export const sameRequest = (
  read: { readonly fingerprint: string; readonly intentText: string },
  current: { readonly fingerprint: string; readonly intentText: string },
): boolean => read.fingerprint === current.fingerprint && sameButBodyHmac(read.intentText, current.intentText)

/**
 * Extends one unused approval approved before a restart lock for 15 min from
 * `unlockedAt`, once (docs/design/upgrade-robustness.md §3.4, Q9). Returns
 * whether it extended the approval.
 */
export const extendApprovedOnce = <I, G>(
  store: ApprovalStoreOf<I, G>,
  record: ApprovalRecordOf<I, G>,
  startedAt: number,
  unlockedAt: number,
  gate?: string,
) =>
  Effect.gen(function* () {
    if (record.state._tag !== "Approved" || record.state.extendedUntil !== undefined) return false
    if (!(record.state.approvedAt < startedAt && record.state.approvedAt + approvedTtlMs > startedAt)) return false
    const sql = yield* SqlClient.SqlClient
    const audit = yield* Audit
    // Recheck Gate posture, active pending_commits reservations, and still-current Approved state
    // atomically inside the write transaction before extending and auditing.
    return yield* Effect.gen(function* () {
      const latestMeta = yield* readLocalMeta
      if (latestMeta.enforcementMode === "reset_pending" || latestMeta.enforcementMode === "fenced") return false
      if (yield* hasActiveApprovalReservation(sql, record.id)) return false
      const current = yield* store.find(record.id)
      if (Option.isNone(current)) return false
      if (current.value.state._tag !== "Approved" || current.value.state.extendedUntil !== undefined) return false
      if (!(current.value.state.approvedAt < startedAt && current.value.state.approvedAt + approvedTtlMs > startedAt)) {
        return false
      }
      const extended = yield* Effect.option(store.apply(record.id, { _tag: "ExtendAfterRestart", at: unlockedAt }))
      if (Option.isNone(extended)) return false
      yield* audit.record({
        kind: "approval.extend",
        ...(gate === undefined ? {} : { gate }),
        agentId: current.value.agentId,
        approvalId: record.id,
        data: { reason: "restart", unlockedAt },
      })
      return true
    }).pipe(sql.withTransaction, Effect.catchTag("SqlError", (error) => Effect.die(error)))
  })

/**
 * Whether `approvalId` currently has an active uncommitted/in-flight historic
 * reservation in `pending_commits` (single approval, scoped deny, or group).
 * Background expiration and restart cleanup MUST NOT expire or end a reserved
 * approval before its recovery transaction resolves.
 */
export const hasActiveApprovalReservation = (sql: SqlClient.SqlClient, approvalId: string): Effect.Effect<boolean> =>
  sql`
    SELECT target_scope, approval_id, op_kind, payload_json
    FROM pending_commits
    WHERE state IN ('prepared', 'staged_unpublished')
      AND (
        approval_id = ${approvalId}
        OR target_scope = ${`approval:${approvalId}`}
        OR target_scope LIKE 'approvals:%'
        OR op_kind IN ('bundle_template.finish', 'bundle_activate.finish')
      )
  `.pipe(
    Effect.flatMap(
      Schema.decodeUnknownEffect(
        Schema.Array(
          Schema.Struct({
            target_scope: Schema.String,
            approval_id: Schema.NullOr(Schema.String),
            op_kind: Schema.String,
            payload_json: Schema.String,
          }),
        ),
      ),
    ),
    Effect.map((rows) =>
      rows.some((r) => {
        if (r.approval_id === approvalId || r.target_scope === `approval:${approvalId}`) return true
        if (r.target_scope.startsWith("approvals:")) {
          if (r.target_scope.slice("approvals:".length).split(",").includes(approvalId)) return true
        }
        if (r.op_kind === "bundle_template.finish" || r.op_kind === "bundle_activate.finish") {
          try {
            const parsed: unknown = JSON.parse(r.payload_json)
            if (typeof parsed === "object" && parsed !== null && "replaces_approval_ids" in parsed) {
              const ids = parsed.replaces_approval_ids
              if (Array.isArray(ids) && ids.includes(approvalId)) return true
            }
          } catch {
            // Fail closed if an active bundle commit payload is malformed.
            return true
          }
        }
        return false
      }),
    ),
    Effect.orDie,
  )

/** Expires every pending or approved approval of one gate's store past its deadline. */
export const expireOverdueIn = <I, G>(
  store: ApprovalStoreOf<I, G>,
  options?: {
    readonly beforeWrite?: (id: string) => Effect.Effect<void>
    readonly beforeExtend?: (id: string) => Effect.Effect<void>
    readonly gate?: string
  },
) =>
  Effect.gen(function* () {
    const meta = yield* readLocalMeta
    // Fast-path skip while Gate is paused or fenced awaiting recovery; rechecked atomically inside each write tx.
    if (meta.enforcementMode === "reset_pending" || meta.enforcementMode === "fenced") return
    const sql = yield* SqlClient.SqlClient
    const audit = yield* Audit
    const now = yield* Clock.currentTimeMillis
    const overdue = yield* store.overdue(now)
    if (overdue.length === 0) return
    let vaultChecked = false
    let vaultState: VaultState | undefined = undefined
    const readVaultState = Effect.gen(function* () {
      if (vaultChecked) return vaultState
      vaultChecked = true
      const svc = yield* Effect.serviceOption(ProxyVaultState)
      if (Option.isSome(svc)) {
        const res = yield* Effect.result(svc.value.read)
        if (Result.isSuccess(res)) vaultState = res.success
      }
      return vaultState
    })
    for (const id of overdue) {
      if (yield* hasActiveApprovalReservation(sql, id)) continue
      const found = yield* store.find(id)
      if (Option.isSome(found) && found.value.state._tag === "Approved" && found.value.state.extendedUntil === undefined) {
        const vs = yield* readVaultState
        if (vs !== undefined && vs.vault === "locked" && (vs.locked_by === "start" || vs.locked_by === "upgrade")) {
          const restartAt = Date.parse(vs.started_at ?? vs.since)
          if (found.value.state.approvedAt < restartAt && found.value.state.approvedAt + approvedTtlMs > restartAt) {
            continue
          }
        }
        if (vs !== undefined && vs.vault === "unlocked" && vs.started_at !== undefined) {
          const startedAt = Date.parse(vs.started_at)
          const unlockedAt = Date.parse(vs.since)
          if (options?.beforeExtend !== undefined) {
            yield* options.beforeExtend(id)
          }
          if (yield* extendApprovedOnce(store, found.value, startedAt, unlockedAt, options?.gate)) {
            if (Math.max(found.value.state.approvedAt + approvedTtlMs, unlockedAt + approvedTtlMs) > now) continue
          }
        }
      }
      if (options?.beforeWrite !== undefined) {
        yield* options.beforeWrite(id)
      }
      // Recheck Gate posture, active pending_commits reservations, and overdue state atomically
      // inside the same SQLite write transaction as the conditional expiry and audit write.
      yield* Effect.gen(function* () {
        const latestMeta = yield* readLocalMeta
        if (latestMeta.enforcementMode === "reset_pending" || latestMeta.enforcementMode === "fenced") return
        if (yield* hasActiveApprovalReservation(sql, id)) return
        const current = yield* store.find(id)
        if (Option.isNone(current)) return
        const currentDeadline = approvalDeadline(current.value.state)
        if (currentDeadline === undefined || currentDeadline > now) return
        const expired = yield* Effect.option(store.apply(id, { _tag: "Expire", at: now }))
        if (Option.isNone(expired)) return
        yield* audit.record({
          kind: "approval.expire",
          ...(options?.gate === undefined ? {} : { gate: options.gate }),
          agentId: expired.value.agentId,
          approvalId: id,
          data: { reason: "deadline" },
        })
      }).pipe(sql.withTransaction, Effect.catchTag("SqlError", (error) => Effect.die(error)))
    }
  })

/** Expires one approval of one gate's store early, e.g. because the PR it approved changed. */
export const expireApprovalIn = <I, G>(
  store: ApprovalStoreOf<I, G>,
  record: { readonly id: string; readonly agentId: string },
  reason: string,
  gate?: string,
) =>
  Effect.gen(function* () {
    const sql = yield* SqlClient.SqlClient
    const audit = yield* Audit
    const now = yield* Clock.currentTimeMillis
    // Serialize with Gate pause/fence and active Class 1 reservations so an in-flight Proxy commit is never stranded.
    yield* Effect.gen(function* () {
      const latestMeta = yield* readLocalMeta
      if (latestMeta.enforcementMode === "reset_pending" || latestMeta.enforcementMode === "fenced") return
      if (yield* hasActiveApprovalReservation(sql, record.id)) return
      const expired = yield* Effect.option(store.apply(record.id, { _tag: "Expire", at: now }))
      if (Option.isNone(expired)) return
      yield* audit.record({
        kind: "approval.expire",
        ...(gate === undefined ? {} : { gate }),
        agentId: record.agentId,
        approvalId: record.id,
        data: { reason },
      })
    }).pipe(sql.withTransaction, Effect.catchTag("SqlError", (error) => Effect.die(error)))
  })

/** Expires every served gate's overdue approvals. */
export const expireOverdue = everyGate((gate) =>
  Effect.flatMap(gate.approvals, (store) => expireOverdueIn(store, { gate: gate.module.id })),
).pipe(Effect.asVoid)

/** The approval with this id on whichever served gate holds it. */
export const findApprovalOn = <A, E, R>(
  id: string,
  f: <T extends GateTypes>(gate: ServedGate<T, GateServices>, record: ApprovalRecordOf<T["intent"], T["grantScope"]>) => Effect.Effect<A, E, R>,
) =>
  Effect.gen(function* () {
    for (const served of yield* Gates) {
      const found = yield* served.use((gate) =>
        Effect.map(
          Effect.flatMap(gate.approvals, (store) => store.find(id)),
          Option.map((record) => f(gate, record)),
        ),
      )
      if (Option.isSome(found)) return Option.some(yield* found.value)
    }
    return Option.none<A>()
  })

/**
 * How long a standing deny lasts: the same request, however it is worded
 * (its fingerprint or its standing deny key), is denied at once, with no new
 * approval and no notification, until it ends.
 */
export const standingDenyMillis = 60 * 60_000

/**
 * The person denied one of `gate`'s approvals from a signed-in session. A
 * deny covers this request only; with `standing`, it stands for
 * `standingDenyMillis`, for an agent that keeps asking (D208).
 */
export const denyApproval = <T extends GateTypes, R>(
  gate: ServedGate<T, R>,
  id: string,
  passkeyId: string,
  options: {
    readonly reason?: string | null
    readonly standing?: boolean
    readonly decidedAt?: number
    readonly deferWakes?: Set<string>
    /** Optional in-transaction callback executed before commit and before waking signals. */
    readonly afterDenyInTx?: Effect.Effect<void, never, SqlClient.SqlClient>
  } = {},
) =>
  Effect.gen(function* () {
    const sql = yield* SqlClient.SqlClient
    const store = yield* gate.approvals
    const audit = yield* Audit
    const at = options.decidedAt ?? (yield* Clock.currentTimeMillis)
    const reason = options.reason ?? null
    const until = options.standing === true ? at + standingDenyMillis : null
    const record = yield* Effect.gen(function* () {
      if (options.decidedAt === undefined) {
        const latestMeta = yield* readLocalMeta
        if (latestMeta.enforcementMode === "reset_pending" || latestMeta.enforcementMode === "fenced") {
          return yield* new ApprovalConflict({ id })
        }
        if (yield* hasActiveApprovalReservation(sql, id)) {
          return yield* new ApprovalConflict({ id })
        }
      }
      const r = yield* store.apply(id, { _tag: "Deny", at })
      yield* store.recordDenial(id, until, reason)
      // Forget any remembered pick of this agent whose width would have covered the denied request (approval-scopes §5.3).
      if (gate.pages.rememberedCovers !== undefined) {
        const policy = yield* gate.policy
        const cutoff = at - rememberedPickMaxAgeMs
        const lower = r.agentId.toLowerCase()
        yield* sql`DELETE FROM remembered_picks WHERE gate = ${gate.module.id} AND agent_id = ${lower} AND signed_at <= ${cutoff}`.pipe(Effect.orDie)
        const rows = yield* Schema.decodeUnknownEffect(
          Schema.Array(Schema.Struct({ principal_id: Schema.String, kind: Schema.String, scope: Schema.String })),
        )(
          yield* sql`SELECT rp.principal_id, rp.kind, g.scope FROM remembered_picks rp JOIN grants g ON g.id = rp.grant_id
                     WHERE rp.gate = ${gate.module.id} AND rp.agent_id = ${lower}`.pipe(Effect.orDie),
        ).pipe(Effect.orDie)
        for (const row of rows) {
          const decoded = yield* Schema.decodeEffect(gate.pages.grantScopeJson)(row.scope).pipe(Effect.option)
          if (Option.isSome(decoded) && gate.pages.rememberedCovers(policy, decoded.value, r.intent, at)) {
            yield* sql`DELETE FROM remembered_picks
                       WHERE principal_id = ${row.principal_id} AND gate = ${gate.module.id} AND agent_id = ${lower} AND kind = ${row.kind}`.pipe(
              Effect.orDie,
            )
          }
        }
      }
      yield* audit.record({
        kind: "approval.deny",
        gate: gate.module.id,
        agentId: r.agentId,
        approvalId: id,
        passkeyId,
        data: { ...(until === null ? {} : { until }), ...(reason === null ? {} : { reason }) },
      })
      if (options.afterDenyInTx !== undefined) {
        yield* options.afterDenyInTx
      }
      return { ...r, deniedUntil: until, denyReason: reason, deniedByPerson: true }
    }).pipe(sql.withTransaction, Effect.catchTag("SqlError", (error) => Effect.die(error)))
    if (options.deferWakes !== undefined) {
      options.deferWakes.add(id)
    } else {
      yield* (yield* ApprovalSignals).wake(id)
      const emitterOpt = yield* Effect.serviceOption(SilentSettlementEmitter)
      if (Option.isSome(emitterOpt)) {
        yield* emitterOpt.value.emitDecisions([
          { approval_id: id, state: "denied", decided_at_ms: String(Math.trunc(at)) },
        ])
      }
    }
    return record
  })

/**
 * The agent withdrew one of its own approvals while it was pending, or
 * approved and not yet sent. Narrowing access
 * needs no passkey. Wakes any held authorize call.
 */
export const withdrawApproval = <T extends GateTypes, R>(
  gate: ServedGate<T, R>,
  id: string,
) =>
  Effect.gen(function* () {
    const sql = yield* SqlClient.SqlClient
    const store = yield* gate.approvals
    const audit = yield* Audit
    const now = yield* Clock.currentTimeMillis
    const record = yield* Effect.gen(function* () {
      // Serialize agent withdrawal atomically against Gate pause/fence and active Class 1 reservations:
      // withdrawal before Tx #1 wins (and Tx #1 refuses before Proxy commit); withdrawal while a Proxy
      // receipt is in flight fails with 409 conflict so the committed receipt can apply and ack cleanly,
      // and narrowing withdrawal remains available on the unconsumed Approved row immediately after.
      const latestMeta = yield* readLocalMeta
      if (latestMeta.enforcementMode === "reset_pending" || latestMeta.enforcementMode === "fenced") {
        return yield* new ApprovalConflict({ id })
      }
      if (yield* hasActiveApprovalReservation(sql, id)) {
        return yield* new ApprovalConflict({ id })
      }
      const r = yield* store.apply(id, { _tag: "Withdraw", at: now })
      yield* audit.record({
        kind: "approval.withdraw",
        gate: gate.module.id,
        agentId: r.agentId,
        approvalId: id,
        data: { was: r.approvedAt === null ? "pending" : "approved" },
      })
      return r
    }).pipe(sql.withTransaction, Effect.catchTag("SqlError", (error) => Effect.die(error)))
    yield* (yield* ApprovalSignals).wake(id)
    return record
  })

/**
 * The person approved one of `gate`'s approvals with a passkey signature
 * over `intentText`, the grant scope and the nonce. `intentText` and
 * `fingerprint` are the approval's as their page read it. A retry of the
 * same request that joined since keeps the fingerprint and may have moved
 * `request.bodyHmac` alone. Another fingerprint or any other difference
 * refuses (C34), as does an intent that names its body by its plain SHA-256
 * (C86): the tap covers only the request the page showed. Stores and
 * audits that text with the signature and creates the grant, if any, in one
 * transaction, while the approval is pending, then wakes the held call. The
 * audit row also names the latest call, its `request_id` and body HMAC,
 * beside the signed text's body HMAC, so a reader sees where a join moved
 * them apart.
 */
export const approveApproval = <T extends GateTypes, R>(
  gate: ServedGate<T, R>,
  input: {
    readonly id: string
    readonly intentText: string
    readonly fingerprint: string
    readonly grantScope: T["grantScope"] | null
    readonly signer: Signer
    readonly nonce: string
    readonly signature: string
    /** The approval group change a group tap signed (C487), which the audit record keeps; absent for an approval of its own. */
    readonly group?: string | undefined
    /** Authenticated original decision timestamp (ms) for historic redo replay; defaults to current clock. */
    readonly decidedAt?: number | undefined
    /** Policy version in force when this approval was authorized (`null` before v1); used to replay intervening policy narrowings in order. */
    readonly policyVersion?: number | null | undefined
    /** When provided by an enclosing recovery transaction, collect approval IDs instead of waking before outer commit. */
    readonly deferWakes?: Set<string> | undefined
    /** Optional in-transaction callback executed inside `sql.withTransaction` before commit/wake. */
    readonly beforeCommitInTx?: Effect.Effect<void, never, SqlClient.SqlClient> | undefined
  },
) =>
  Effect.gen(function* () {
    const sql = yield* SqlClient.SqlClient
    const audit = yield* Audit
    const wallNow = yield* Clock.currentTimeMillis
    const at = input.decidedAt ?? wallNow
    const grantScopeText = yield* Effect.orDie(Effect.fromResult(canonicalJson(input.grantScope)))
    const record = yield* Effect.gen(function* () {
      const store = yield* gate.approvals
      const current = yield* store.find(input.id)
      if (Option.isNone(current)) return yield* new ApprovalNotFound({ id: input.id })
      if (current.value.state._tag !== "Pending") return yield* new ApprovalConflict({ id: input.id })
      if (!sameRequest(input, current.value)) return yield* new IntentMoved({ id: input.id })
      const approved = yield* store.apply(
        input.id,
        { _tag: "Approve", at, grant: input.grantScope },
        {
          signedBy: input.signer.credentialId,
          signerKey: signerRecord(input.signer),
          nonce: input.nonce,
          grantScope: grantScopeText,
          signature: input.signature,
          intentText: input.intentText,
        },
      )
      yield* audit.record({
        kind: "approval.approve",
        gate: gate.module.id,
        agentId: approved.agentId,
        approvalId: approved.id,
        signer: input.signer,
        data: {
          intent: approved.intentText,
          grantScope: grantScopeText,
          nonce: input.nonce,
          signedBodyHmac: intentBodyHmac(approved.intentText) ?? null,
          requestId: current.value.requestId,
          requestBodyHmac: intentBodyHmac(current.value.intentText) ?? null,
          ...(input.group === undefined ? {} : { group: input.group }),
        },
        signature: input.signature,
      })
      if (input.beforeCommitInTx !== undefined) {
        yield* input.beforeCommitInTx
      }
      yield* recordEndorsed(gate, { at, intent: approved.intent, scope: input.grantScope })
      // Caller-nonce gates (SSH) count the approved login itself as use #1 of the grant, matching proxy RAM accounting.
      const initialUsed = gate.pages.callerNonce !== undefined ? 1 : 0
      const grant =
        input.grantScope === null
          ? null
          : yield* (yield* gate.grants).create({ approvalId: approved.id, scope: input.grantScope, now: at, used: initialUsed })
      if (grant !== null) {
        yield* audit.record({
          kind: "grant.create",
          gate: gate.module.id,
          agentId: approved.agentId,
          approvalId: approved.id,
          grantId: grant.id,
          signer: input.signer,
          data: { scope: grantScopeText },
          signature: input.signature,
        })
      }

      // Consume any durable deferred block narrowing recorded while this approval was reserved,
      // and also check currently active whole-machine / per-instance blocks inside the same transaction.
      const deferredRows = yield* Schema.decodeUnknownEffect(
        Schema.Array(Schema.Struct({ reason: Schema.Literals(["block", "instance-block"]) })),
      )(
        yield* sql`SELECT reason FROM deferred_block_narrowings WHERE approval_id = ${approved.id}`.pipe(Effect.orDie),
      ).pipe(Effect.orDie)
      const deferredReason = deferredRows[0]?.reason ?? null
      if (deferredReason !== null) {
        yield* sql`DELETE FROM deferred_block_narrowings WHERE approval_id = ${approved.id}`.pipe(Effect.orDie)
      }
      const blocksOpt = yield* Effect.serviceOption(AgentBlocks)
      let blockReason: "block" | "instance-block" | null = deferredReason
      if (blockReason !== "block" && Option.isSome(blocksOpt)) {
        if (Option.isSome(yield* blocksOpt.value.blockedUntil(approved.agentId, wallNow))) {
          blockReason = "block"
        } else if (
          blockReason === null &&
          approved.instanceId !== null &&
          Option.isSome(yield* blocksOpt.value.instanceBlockedUntil(approved.agentId, approved.instanceId, wallNow))
        ) {
          blockReason = "instance-block"
        }
      }

      let approvalEnded = false
      let grantRevoked = false
      if (blockReason === "block") {
        if (yield* endApproved(gate, approved, "block", null)) approvalEnded = true
        if (grant !== null) {
          const revoked = yield* (yield* gate.grants).revoke(grant.id, wallNow, "block")
          if (Option.isSome(revoked)) {
            yield* audit.record({
              kind: "grant.revoke",
              gate: gate.module.id,
              agentId: approved.agentId,
              grantId: grant.id,
              data: { reason: "block" },
            })
          }
          grantRevoked = true
        }
      } else if (blockReason === "instance-block") {
        // Per-instance block ends the approval while leaving a machine-wide grant intact (vault-blocks.ts, C226).
        if (yield* endApproved(gate, approved, "instance-block", null)) approvalEnded = true
      }

      // Enforce EVERY intervening policy version installed after `input.policyVersion` in ascending
      // version order inside the same write transaction (in-force-now §4.4, C246), so a signed
      // tightening followed by a later loosening before materialization NEVER erases the tightening
      // that would have permanently ended the approval/grant under ordinary delivery. When
      // `input.policyVersion` is known (including explicit `null` for before v1) and no newer
      // policy version landed, replay an empty list rather than re-running `policyEnds` against
      // the unchanged policy (C214). Keep the current-policy fallback only for legacy redos that
      // have no recorded `policyVersion`.
      const currentPolicy = yield* gate.policy
      const policyStore = yield* gate.policies
      const policySteps: ReadonlyArray<{ readonly version: number | null; readonly policy: T["policy"] }> =
        input.policyVersion !== undefined
          ? yield* policyStore.sinceVersion(input.policyVersion)
          : [{ version: (yield* policyStore.current).version, policy: currentPolicy }]
      const approvedDeadline = approvalDeadline(approved.state)
      const endForPolicy = (reason: EndReason, version: number | null) =>
        Effect.gen(function* () {
          if (!approvalEnded && (approvedDeadline === undefined || approvedDeadline > wallNow)) {
            if (yield* endApproved(gate, approved, reason, null)) approvalEnded = true
          }
          if (grant !== null && !grantRevoked && grantExpiresAt(grant) > wallNow) {
            const revoked = yield* (yield* gate.grants).revoke(grant.id, wallNow, reason)
            if (Option.isSome(revoked)) {
              yield* audit.record({
                kind: "grant.revoke",
                gate: gate.module.id,
                agentId: approved.agentId,
                grantId: grant.id,
                data: {
                  reason,
                  ...(version === null ? {} : { version }),
                },
              })
            }
            grantRevoked = true
          }
        })
      for (const step of policySteps) {
        if (approvalEnded && (grant === null || grantRevoked)) break
        const credMoved = yield* gate.pages.credentialMoved(step.policy, approved.intent)
        if (credMoved) {
          yield* endForPolicy("forbidden", step.version)
          continue
        }
        if (!approvalEnded && (approvedDeadline === undefined || approvedDeadline > wallNow)) {
          const approvalPolicyEnd = gate.pages.policyEnds(step.policy, approved.intent, null, wallNow)
          if (approvalPolicyEnd !== null) {
            if (yield* endApproved(gate, approved, approvalPolicyEnd, null)) approvalEnded = true
          }
        }
        if (grant !== null && !grantRevoked && grantExpiresAt(grant) > wallNow) {
          const grantPolicyEnd = gate.pages.policyEnds(step.policy, approved.intent, grant, wallNow)
          if (grantPolicyEnd !== null) {
            const revoked = yield* (yield* gate.grants).revoke(grant.id, wallNow, grantPolicyEnd)
            if (Option.isSome(revoked)) {
              yield* audit.record({
                kind: "grant.revoke",
                gate: gate.module.id,
                agentId: approved.agentId,
                grantId: grant.id,
                data: {
                  reason: grantPolicyEnd,
                  ...(step.version === null ? {} : { version: step.version }),
                },
              })
            }
            grantRevoked = true
          }
        }
      }
      // Credential moves (e.g. AWS account changes in `account_checks`) do not bump `policy_versions`,
      // so check `credentialMoved` against `currentPolicy` even when `policySteps` is empty.
      if (
        !(approvalEnded && (grant === null || grantRevoked)) &&
        (yield* gate.pages.credentialMoved(currentPolicy, approved.intent))
      ) {
        yield* endForPolicy("forbidden", (yield* policyStore.current).version)
      }

      const finalApproved = approvalEnded ? Option.getOrElse(yield* store.find(approved.id), () => approved) : approved

      // Preserve effective expiry & narrowing semantics on late historic recovery: only settle live
      // waiting requests or replace contained yeses when the grant is still live, unrevoked, and has uses left.
      if (grant === null || grantRevoked || grantExpiresAt(grant) <= wallNow || grant.used >= grant.scope.limit.uses) {
        const emptySettled: Array<string> = []
        return { approved: finalApproved, settled: emptySettled }
      }
      // Remember the newest signed grant per kind (approval-scopes §5.2).
      const rememberedKind = gate.pages.rememberedKind?.(grant.scope) ?? null
      if (rememberedKind !== null) {
        const principalId = effectivePrincipalId(input.signer.principalId)
        yield* sql`INSERT INTO remembered_picks (principal_id, gate, agent_id, kind, grant_id, signed_at)
                   VALUES (${principalId}, ${gate.module.id}, ${approved.agentId.toLowerCase()}, ${rememberedKind}, ${grant.id}, ${at})
                   ON CONFLICT (principal_id, gate, agent_id, kind) DO UPDATE SET
                     grant_id = excluded.grant_id,
                     signed_at = excluded.signed_at
                   WHERE excluded.signed_at >= remembered_picks.signed_at`.pipe(Effect.orDie)
      }
      // The agent's other waiting requests the grant covers go through by it (approval-options §6.7).
      const settled = yield* settleWaiting(gate, {
        agentId: approved.agentId,
        policy: currentPolicy,
        grants: [grant],
        by: { _tag: "Grant", grantId: grant.id },
        exceptId: approved.id,
      })
      // The yeses of the agent it contains end (in-force-now §4.2).
      yield* replaceContained(gate, { grant, policy: currentPolicy, approvalId: approved.id, now: wallNow })
      return { approved: finalApproved, settled }
    }).pipe(sql.withTransaction, Effect.catchTag("SqlError", (error) => Effect.die(error)))
    if (input.deferWakes !== undefined) {
      for (const id of [input.id, ...record.settled]) input.deferWakes.add(id)
    } else {
      const signals = yield* ApprovalSignals
      for (const id of [input.id, ...record.settled]) yield* signals.wake(id)
      const emitterOpt = yield* Effect.serviceOption(SilentSettlementEmitter)
      if (Option.isSome(emitterOpt)) {
        const settledAt = String(Math.trunc(wallNow))
        yield* emitterOpt.value.emitDecisions([
          { approval_id: input.id, state: "approved", decided_at_ms: String(Math.trunc(at)) },
          ...record.settled.map((sid) => ({
            approval_id: sid,
            state: "settled_grant" as const,
            decided_at_ms: settledAt,
          })),
        ])
      }
    }
    return record.approved
  })

/**
 * Ends an approved approval of `gate` whose request the agent has not sent
 * yet, for `reason`, so its request asks again (C226). It narrows access, so
 * the caller needs only a session. Whether one was ended: `false` when it was
 * used, expired or not approved.
 */
export const endApproved = <T extends GateTypes, R>(
  gate: ServedGate<T, R>,
  record: { readonly id: string; readonly agentId: string },
  reason: EndReason,
  passkeyId: string | null,
) =>
  Effect.gen(function* () {
    const store = yield* gate.approvals
    const now = yield* Clock.currentTimeMillis
    const ended = yield* Effect.option(store.apply(record.id, { _tag: "Expire", at: now }))
    if (Option.isNone(ended)) return false
    yield* store.markEnded(record.id, reason)
    yield* (yield* Audit).record({
      kind: "approval.end",
      gate: gate.module.id,
      agentId: record.agentId,
      approvalId: record.id,
      ...(passkeyId === null ? {} : { passkeyId }),
      data: { reason },
    })
    return true
  })

/**
 * Ends the yeses `containedYeses` finds for a new grant, each audited with
 * the grant that replaced it, inside the caller's transaction (C243).
 */
export const replaceContained = <T extends GateTypes, R>(
  gate: ServedGate<T, R>,
  input: Parameters<typeof containedYeses<T, R>>[1],
) =>
  Effect.gen(function* () {
    const contained = yield* containedYeses(gate, input)
    const audit = yield* Audit
    const store = yield* gate.grants
    for (const { grant } of contained.grants) {
      if (Option.isNone(yield* store.revoke(grant.id, input.now, "replaced"))) continue
      yield* audit.record({
        kind: "grant.revoke",
        gate: gate.module.id,
        agentId: grant.scope.agentId.toLowerCase(),
        grantId: grant.id,
        data: { reason: "replaced", by: input.grant.id },
      })
    }
    for (const record of contained.once) yield* endApproved(gate, record, "replaced", null)
    return contained
  })

/**
 * "Ask me again": ends the person's deny of one of `gate`'s approvals that
 * stands for an hour, so the agent's next try asks (C226). The request then
 * asks, so nothing goes through without a tap: a session is enough.
 */
export const askAgain = <T extends GateTypes, R>(
  gate: ServedGate<T, R>,
  record: { readonly id: string; readonly agentId: string },
  passkeyId: string,
) =>
  Effect.gen(function* () {
    const store = yield* gate.approvals
    const ended = yield* store.endDenial(record.id, yield* Clock.currentTimeMillis)
    if (ended) yield* (yield* Audit).record({ kind: "approval.ask_again", gate: gate.module.id, agentId: record.agentId, approvalId: record.id, passkeyId, data: {} })
    return ended
  })
