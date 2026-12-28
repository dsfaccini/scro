/**
 * Post-commit silent settlement emitter for signed iOS notices v1.
 *
 * - Enqueues only committed positive decision evidence (`approved`, `denied` by
 *   person, `settled_grant`, `settled_policy`) strictly outside caller SQLite
 *   writer transactions.
 * - Coalesces bursts and budgets per-device sends conservatively so silent
 *   settlements never starve alert sends under `push-relay`'s shared aggregate
 *   per-device rate limit (30 burst, 1 per 2 s).
 * - Rechecks live `launch_generation`, active `(epoch, key_id)`, active
 *   `settlement_capable = 1` binding, `ordinary_eligible = 1` (when enforced),
 *   retirement absence, R21 `OrdinaryDispatchAllow` (when enforced), and
 *   remaining envelope TTL in `(0, 300]` immediately before calling
 *   `POST <relay>/v1/send-background`.
 */
import { createHash } from "node:crypto"
import { Clock, Context, Effect, FiberMap, Layer, Option, Redacted, Schema, Semaphore } from "effect"
import { SqlClient, SqlSchema } from "effect/sql"
import { WebConfig } from "../config"
import { randomBase64Url } from "../crypto"
import {
  type OrdinaryNotifyAuthorityMode,
  OrdinaryNotifyLocalSeam,
  OrdinaryNotifyProxySeam,
  OutboundFetch,
  verifyOrdinaryDispatchAllow,
} from "./notifier"
import { relayOutcome, sendBackgroundRequest } from "./push-relay"
import { countUsage } from "../telemetry/usage"
import {
  apnsV1DestinationSha256,
  buildSettlementPlaintextJson,
  isApprovalId,
  isDPlus,
  maxNoticeLifetimeS,
  sealSignedSettlementFrame,
  type SettlementDecisionFact,
} from "./signed-notice"
import { NoticeFence, type SettlementRecipient, SignedNoticeStore } from "./signed-notice-store"

/** Debounce window to coalesce bursts of committed decisions into one silent frame. */
export const settlementCoalesceMs = 1_500
/** Steady-state minimum interval between silent settlements per device (<= 25% of relay's 1/2s refill). */
export const settlementMinIntervalMs = 8_000
/** Max back-to-back silent settlements per device (leaves 26 of 30 relay burst tokens for alerts). */
export const settlementBurstCap = 4
/** Signed settlement envelope lifetime in seconds (strictly within `(0, 300]`). */
export const settlementEnvelopeLifetimeS = 120n
/** Maximum delivery attempts per queued decision before giving up to foreground refresh. */
export const maxSettlementAttempts = 5

const OutboxRowSchema = Schema.Struct({
  id: Schema.Number,
  namespace: Schema.String,
  registration_id: Schema.String,
  pairing_id: Schema.String,
  recipient_fingerprint: Schema.String,
  launch_generation: Schema.String,
  signing_epoch: Schema.String,
  signing_key_id: Schema.String,
  approval_id: Schema.String,
  decision_state: Schema.Literals(["approved", "denied", "settled_grant", "settled_policy"]),
  decided_at_ms: Schema.String,
  expires_at_s: Schema.String,
  attempts: Schema.Number,
  next_attempt_at_ms: Schema.Number,
})

interface BudgetBucket {
  tokens: number
  lastRefillMs: number
}

export interface SettlementFlushSummary {
  readonly attempted: number
  readonly sent: number
  readonly pruned: number
  readonly throttled: number
  readonly skippedRefused: number
}

export interface SilentSettlementEmitterShape {
  /**
   * Enqueues committed positive decision facts for active `settlement_capable`
   * v1 registrations and schedules a debounced post-commit flush. Never throws
   * and never blocks decision commits on APNs delivery.
   */
  readonly emitDecisions: (facts: ReadonlyArray<SettlementDecisionFact>) => Effect.Effect<void>
  /**
   * Flushes due outbox rows now (used by the debounced scheduler and tests).
   * Pass `ignoreCoalesceWindow: true` in tests to skip waiting `settlementCoalesceMs`
   * while still enforcing per-device burst/interval budgeting.
   */
  readonly flushNow: (options?: {
    readonly ignoreCoalesceWindow?: boolean
  }) => Effect.Effect<SettlementFlushSummary>
}

export class SilentSettlementEmitter extends Context.Service<
  SilentSettlementEmitter,
  SilentSettlementEmitterShape
>()("@scro/web/server/notify/silent-settlement/SilentSettlementEmitter") {
  static readonly layer = Layer.effect(
    SilentSettlementEmitter,
    Effect.gen(function* () {
      const sql = yield* SqlClient.SqlClient
      const config = yield* WebConfig
      const store = yield* SignedNoticeStore
      const fence = yield* NoticeFence
      const outbound = yield* OutboundFetch
      const localOrdinarySeam = yield* Effect.serviceOption(OrdinaryNotifyLocalSeam)
      const proxyOrdinarySeam = yield* Effect.serviceOption(OrdinaryNotifyProxySeam)

      const flushLock = Semaphore.makeUnsafe(1)
      const timers = yield* FiberMap.make<string>()
      const budgets = new Map<string, BudgetBucket>()

      const consumeBudget = (registrationId: string, nowMs: number): boolean => {
        const current = budgets.get(registrationId) ?? { tokens: settlementBurstCap, lastRefillMs: nowMs }
        if (nowMs > current.lastRefillMs) {
          const refilled = (nowMs - current.lastRefillMs) / settlementMinIntervalMs
          current.tokens = Math.min(settlementBurstCap, current.tokens + refilled)
          current.lastRefillMs = nowMs
        }
        if (current.tokens < 1) {
          budgets.set(registrationId, current)
          return false
        }
        current.tokens -= 1
        budgets.set(registrationId, current)
        return true
      }

      const resolveAuthorityMode = (): Effect.Effect<OrdinaryNotifyAuthorityMode> => {
        if (Option.isNone(localOrdinarySeam)) {
          return Effect.succeed<OrdinaryNotifyAuthorityMode>({ _tag: "Staged" })
        }
        return localOrdinarySeam.value.authorityMode.pipe(
          Effect.catchCause(() =>
            Effect.succeed<OrdinaryNotifyAuthorityMode>({ _tag: "Fenced", reason: "authority_unavailable" }),
          ),
        )
      }

      const deleteOutboxIds = (ids: ReadonlyArray<number>) => {
        if (ids.length === 0) return Effect.void
        const json = JSON.stringify(ids)
        return sql`DELETE FROM notice_settlement_outbox WHERE id IN (SELECT value FROM json_each(${json}))`.pipe(
          Effect.asVoid,
          Effect.orDie,
        )
      }

      const flushNow: SilentSettlementEmitterShape["flushNow"] = (options) =>
        flushLock.withPermits(1)(
          Effect.gen(function* () {
            const summary = {
              attempted: 0,
              sent: 0,
              pruned: 0,
              throttled: 0,
              skippedRefused: 0,
            }
            if (config.pushRelayUrl === undefined) return summary
            const relayUrl = config.pushRelayUrl
            const nowMs = yield* Clock.currentTimeMillis
            const nowS = BigInt(Math.floor(nowMs / 1000))

            const fenceState = yield* fence.current
            if (fenceState._tag !== "Ready") {
              summary.skippedRefused += 1
              return summary
            }
            const activeOpt = yield* store.loadActiveKey
            if (Option.isNone(activeOpt)) {
              summary.skippedRefused += 1
              return summary
            }
            const active = activeOpt.value
            if (active.launchGeneration !== fenceState.launchGeneration || active.namespace !== fenceState.namespace) {
              summary.skippedRefused += 1
              return summary
            }

            // Prune expired rows and rows bound to a retired launch_generation or superseded signing key.
            const prunedRows = yield* SqlSchema.findAll({
              Request: Schema.Void,
              Result: Schema.Struct({ id: Schema.Number }),
              execute: () =>
                sql`DELETE FROM notice_settlement_outbox
                    WHERE CAST(expires_at_s AS INTEGER) <= ${Number(nowS)}
                       OR attempts >= ${maxSettlementAttempts}
                       OR namespace != ${active.namespace}
                       OR launch_generation != ${active.launchGeneration}
                       OR signing_epoch != ${String(active.epoch)}
                       OR signing_key_id != ${active.keyId}
                    RETURNING id`,
            })().pipe(Effect.orDie)
            summary.pruned = prunedRows.length

            const authorityMode = yield* resolveAuthorityMode()
            if (authorityMode._tag === "Fenced") {
              summary.skippedRefused += 1
              return summary
            }

            const dueRows = yield* SqlSchema.findAll({
              Request: Schema.Void,
              Result: OutboxRowSchema,
              execute: () =>
                options?.ignoreCoalesceWindow === true
                  ? sql`SELECT id, namespace, registration_id, pairing_id, recipient_fingerprint,
                               launch_generation, signing_epoch, signing_key_id,
                               approval_id, decision_state, decided_at_ms,
                               expires_at_s, attempts, next_attempt_at_ms
                        FROM notice_settlement_outbox
                        WHERE namespace = ${active.namespace}
                          AND launch_generation = ${active.launchGeneration}
                          AND signing_epoch = ${String(active.epoch)}
                          AND signing_key_id = ${active.keyId}
                        ORDER BY id ASC`
                  : sql`SELECT id, namespace, registration_id, pairing_id, recipient_fingerprint,
                               launch_generation, signing_epoch, signing_key_id,
                               approval_id, decision_state, decided_at_ms,
                               expires_at_s, attempts, next_attempt_at_ms
                        FROM notice_settlement_outbox
                        WHERE next_attempt_at_ms <= ${nowMs}
                          AND namespace = ${active.namespace}
                          AND launch_generation = ${active.launchGeneration}
                          AND signing_epoch = ${String(active.epoch)}
                          AND signing_key_id = ${active.keyId}
                        ORDER BY id ASC`,
            })().pipe(Effect.orDie)

            if (dueRows.length === 0) return summary

            const eligible = yield* store.listSettlementRecipients(active.namespace, nowMs)
            const byRegId = new Map<string, SettlementRecipient>(
              eligible.map((r) => [r.registrationId, r]),
            )

            // Group due outbox rows by registration ID.
            const grouped = new Map<string, Array<typeof OutboxRowSchema.Type>>()
            for (const row of dueRows) {
              const list = grouped.get(row.registration_id) ?? []
              list.push(row)
              grouped.set(row.registration_id, list)
            }

            const latestCap = yield* store.latestWaitingCapture
            const frameRevision = Option.isSome(latestCap) ? BigInt(latestCap.value.revision) : 1n

            for (const [regId, rows] of grouped) {
              const recipient = byRegId.get(regId)
              if (recipient === undefined) {
                // Ineligible, ended, retired, legacy, or non-settlement registration: drop queued rows.
                yield* deleteOutboxIds(rows.map((r) => r.id))
                summary.pruned += rows.length
                continue
              }
              const bindingMismatch = rows.some(
                (r) =>
                  r.pairing_id !== recipient.pairingId ||
                  r.recipient_fingerprint !== recipient.recipientFingerprint,
              )
              if (bindingMismatch) {
                yield* deleteOutboxIds(rows.map((r) => r.id))
                summary.pruned += rows.length
                continue
              }

              if (!consumeBudget(regId, nowMs)) {
                summary.throttled += 1
                continue
              }

              const packed = buildSettlementPlaintextJson(
                rows.map((r) => ({
                  approval_id: r.approval_id,
                  state: r.decision_state,
                  decided_at_ms: r.decided_at_ms,
                })),
              )
              if (packed === undefined) {
                yield* deleteOutboxIds(rows.map((r) => r.id))
                summary.pruned += rows.length
                continue
              }
              const includedSet = new Set(packed.includedIds)
              const includedRows = rows.filter((r) => includedSet.has(r.approval_id))
              const includedIds = includedRows.map((r) => r.id)
              const maxExpiryS = includedRows.reduce(
                (min, r) => (BigInt(r.expires_at_s) < min ? BigInt(r.expires_at_s) : min),
                nowS + maxNoticeLifetimeS,
              )
              const envelopeExpiryS =
                maxExpiryS - nowS > maxNoticeLifetimeS ? nowS + maxNoticeLifetimeS : maxExpiryS
              if (envelopeExpiryS <= nowS) {
                yield* deleteOutboxIds(includedIds)
                summary.pruned += includedIds.length
                continue
              }

              let dispatchExpiresAtS: bigint | undefined
              if (authorityMode._tag === "Enforced") {
                if (
                  Option.isNone(proxyOrdinarySeam) ||
                  Option.isNone(localOrdinarySeam) ||
                  config.seamSecret === undefined ||
                  recipient.deviceId === null ||
                  recipient.sessionBindingId === null
                ) {
                  summary.skippedRefused += 1
                  continue
                }
                const payloadSha256 = createHash("sha256").update(packed.json, "utf8").digest("hex")
                const expectedDestSha = apnsV1DestinationSha256({
                  recipientPublicKey: recipient.recipientPublicKey,
                  relayToken: recipient.relayToken,
                  pairingId: recipient.pairingId,
                  namespace: recipient.namespace,
                })
                if (expectedDestSha !== recipient.destinationSha256) {
                  summary.skippedRefused += 1
                  continue
                }
                const dispatchBatchId = yield* randomBase64Url(16)
                const notificationId = `stl_${yield* randomBase64Url(12)}`
                const checked = yield* proxyOrdinarySeam.value.checkOrdinaryNotify({
                  vault_id: authorityMode.vaultId,
                  dispatch_batch_id: dispatchBatchId,
                  enforcement_generation: authorityMode.enforcementGeneration,
                  notification_id: notificationId,
                  payload_sha256: payloadSha256,
                  recipients: [
                    {
                      subscription_id: recipient.subscriptionId,
                      subscription_revision: recipient.subscriptionRevision,
                      destination_sha256: recipient.destinationSha256,
                      device_id: recipient.deviceId,
                      passkey_id: recipient.passkeyId,
                      session_binding_id: recipient.sessionBindingId,
                      session_hash: recipient.sessionHash,
                      device_revocation_version: recipient.deviceRevocationVersion,
                      global_signout_epoch: recipient.globalSignoutEpoch,
                    },
                  ],
                })
                if (Option.isNone(checked)) {
                  summary.skippedRefused += 1
                  continue
                }
                const allow = checked.value
                const verifyNow = yield* Clock.currentTimeMillis
                const verified = verifyOrdinaryDispatchAllow(
                  allow,
                  {
                    vaultId: authorityMode.vaultId,
                    enforcementGeneration: authorityMode.enforcementGeneration,
                    dispatchBatchId,
                    notificationId,
                    payloadSha256,
                  },
                  Redacted.value(config.seamSecret),
                  verifyNow,
                )
                if (!verified.ok) {
                  summary.skippedRefused += 1
                  continue
                }
                if (allow.rejected_recipients.some((r) => r.subscription_id === recipient.subscriptionId)) {
                  yield* localOrdinarySeam.value.deactivateStaleOrdinary({
                    subscriptionId: recipient.subscriptionId,
                    sessionHash: recipient.sessionHash,
                    subscriptionRevision: recipient.subscriptionRevision,
                  })
                  yield* deleteOutboxIds(includedIds)
                  summary.pruned += includedIds.length
                  continue
                }
                const authRec = allow.authorized_recipients.find((r) => r.subscription_id === recipient.subscriptionId)
                if (
                  authRec === undefined ||
                  authRec.subscription_revision !== recipient.subscriptionRevision ||
                  authRec.destination_sha256 !== recipient.destinationSha256 ||
                  authRec.device_id !== recipient.deviceId ||
                  authRec.passkey_id !== recipient.passkeyId ||
                  authRec.session_binding_id !== recipient.sessionBindingId ||
                  authRec.session_hash !== recipient.sessionHash ||
                  authRec.device_revocation_version !== recipient.deviceRevocationVersion ||
                  allow.global_signout_epoch !== recipient.globalSignoutEpoch
                ) {
                  summary.skippedRefused += 1
                  continue
                }
                dispatchExpiresAtS = BigInt(allow.expires_at_s)
              }

              // Allocate monotonic sequence & finish all crypto/signing BEFORE final pre-transmit recheck.
              const seqOpt = yield* store.allocateSendSequence(recipient.registrationId, recipient.sessionHash)
              if (Option.isNone(seqOpt)) {
                yield* deleteOutboxIds(includedIds)
                summary.pruned += includedIds.length
                continue
              }
              const sealed = yield* Effect.tryPromise({
                try: () =>
                  sealSignedSettlementFrame({
                    signingPrivateKey: active.privateKey,
                    namespace: active.namespace,
                    keyId: active.keyId,
                    recipientPublicKeyB97: recipient.recipientPublicKey,
                    epoch: active.epoch,
                    sequence: seqOpt.value,
                    revision: frameRevision < 1n ? 1n : frameRevision,
                    issuedAtS: nowS,
                    expiresAtS: envelopeExpiryS,
                    plaintextJson: packed.json,
                  }),
                catch: () => new Error("settlement sealing failed"),
              }).pipe(Effect.option)
              if (Option.isNone(sealed)) {
                summary.skippedRefused += 1
                continue
              }

              // Final pre-transmit recheck: launch_generation, active (epoch, key_id), recipient binding/eligibility,
              // dispatch permit expiry (if enforced), and remaining envelope TTL strictly in (0, 300].
              const preTransmitMs = yield* Clock.currentTimeMillis
              const preTransmitS = BigInt(Math.floor(preTransmitMs / 1000))
              const remainingTtlS = envelopeExpiryS - preTransmitS
              if (
                remainingTtlS <= 0n ||
                remainingTtlS > maxNoticeLifetimeS ||
                (dispatchExpiresAtS !== undefined && preTransmitS >= dispatchExpiresAtS)
              ) {
                yield* deleteOutboxIds(includedIds)
                summary.pruned += includedIds.length
                continue
              }
              const liveFence = yield* fence.current
              if (
                liveFence._tag !== "Ready" ||
                liveFence.launchGeneration !== active.launchGeneration ||
                liveFence.namespace !== active.namespace
              ) {
                summary.skippedRefused += 1
                continue
              }
              const liveKey = yield* store.loadActiveKey
              if (
                Option.isNone(liveKey) ||
                liveKey.value.epoch !== active.epoch ||
                liveKey.value.keyId !== active.keyId ||
                liveKey.value.launchGeneration !== active.launchGeneration
              ) {
                summary.skippedRefused += 1
                continue
              }
              const localCheck = yield* store.recheckSettlementRecipientBeforeTransmit(recipient, preTransmitMs)
              if (localCheck !== "ok") {
                if (localCheck === "ineligible" || localCheck === "retired" || localCheck === "token_expired") {
                  yield* deleteOutboxIds(includedIds)
                  summary.pruned += includedIds.length
                } else {
                  summary.skippedRefused += 1
                }
                continue
              }

              const request = sendBackgroundRequest(
                relayUrl,
                { relayToken: recipient.relayToken },
                sealed.value,
                Number(remainingTtlS),
              )
              summary.attempted += 1
              const outcome = yield* Effect.tryPromise({
                try: () => outbound.fetch(request.url, request.init),
                catch: () => new Error("relay unreachable"),
              }).pipe(
                Effect.flatMap(relayOutcome),
                Effect.catchCause(() => Effect.succeed("unreachable" as const)),
              )
              if (outcome !== "sent") yield* countUsage("push_relay_failures", outcome)

              if (outcome === "sent") {
                summary.sent += 1
                yield* deleteOutboxIds(includedIds)
              } else if (outcome === "unregistered") {
                yield* store.deactivateRegistration(recipient.registrationId, recipient.sessionHash)
                yield* deleteOutboxIds(includedIds)
                summary.pruned += includedIds.length
              } else if (outcome === "expired") {
                yield* deleteOutboxIds(includedIds)
                summary.pruned += includedIds.length
              } else {
                const retryNowMs = yield* Clock.currentTimeMillis
                const backoffMs = Math.min(30_000, settlementMinIntervalMs * 2 ** Math.min(includedRows[0]?.attempts ?? 0, 3))
                const nextAttempt = retryNowMs + backoffMs
                const idsJson = JSON.stringify(includedIds)
                yield* sql`
                  UPDATE notice_settlement_outbox
                  SET attempts = attempts + 1,
                      next_attempt_at_ms = ${nextAttempt}
                  WHERE id IN (SELECT value FROM json_each(${idsJson}))
                `.pipe(Effect.asVoid, Effect.orDie)
              }
            }

            return summary
          }),
        )

      const emitDecisions: SilentSettlementEmitterShape["emitDecisions"] = (facts) =>
        Effect.gen(function* () {
          if (config.pushRelayUrl === undefined || facts.length === 0) return
          const valid = facts.filter((f) => isApprovalId(f.approval_id) && isDPlus(f.decided_at_ms))
          if (valid.length === 0) return

          const fenceState = yield* fence.current
          if (fenceState._tag !== "Ready") return
          const activeOpt = yield* store.loadActiveKey
          if (Option.isNone(activeOpt)) return
          const active = activeOpt.value
          if (active.launchGeneration !== fenceState.launchGeneration || active.namespace !== fenceState.namespace) return

          const nowMs = yield* Clock.currentTimeMillis
          const nowS = BigInt(Math.floor(nowMs / 1000))
          const expiresAtS = String(nowS + settlementEnvelopeLifetimeS)
          const nextAttemptAtMs = nowMs + settlementCoalesceMs

          const recipients = yield* store.listSettlementRecipients(active.namespace, nowMs)
          if (recipients.length === 0) return

          for (const recipient of recipients) {
            for (const fact of valid) {
              yield* sql`
                INSERT OR IGNORE INTO notice_settlement_outbox (
                  namespace, registration_id, pairing_id, recipient_fingerprint,
                  launch_generation, signing_epoch, signing_key_id,
                  approval_id, decision_state, decided_at_ms,
                  expires_at_s, attempts, next_attempt_at_ms, created_at_ms
                ) VALUES (
                  ${active.namespace}, ${recipient.registrationId}, ${recipient.pairingId}, ${recipient.recipientFingerprint},
                  ${active.launchGeneration}, ${String(active.epoch)}, ${active.keyId},
                  ${fact.approval_id}, ${fact.state}, ${fact.decided_at_ms},
                  ${expiresAtS}, 0, ${nextAttemptAtMs}, ${nowMs}
                )
              `.pipe(Effect.asVoid, Effect.orDie)
            }
          }

          yield* FiberMap.run(timers, "flush", { onlyIfMissing: true })(
            Effect.sleep(settlementCoalesceMs).pipe(
              Effect.andThen(flushNow()),
              Effect.catchCause(() => Effect.void),
            ),
          )
        }).pipe(Effect.catchCause(() => Effect.void))

      return SilentSettlementEmitter.of({
        emitDecisions,
        flushNow,
      })
    }),
  )
}
