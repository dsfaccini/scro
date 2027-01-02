/**
 * `approvals.begin` and `approvals.finish` (`proxy/docs/vault-relay.md` §3,
 * C487, generalized `approval.batch`): one passkey tap approves 2 to
 * `maxGroupSize` pending approvals from the same agent.
 *
 * - Homogeneous same-gate/action/repo approvals without `mode: "batch"` keep
 *   the exact C487 `approval.group` wire contract and challenge for backward
 *   compatibility with iOS 1.0 and 1.0.1.
 * - Heterogeneous approvals (across any gate/action/repo of the same agent) or
 *   explicit `mode: "batch"` use `approval.batch`:
 *   - Pins high-impact members to the top of the batch list.
 *   - Preserves per-member Proxy `RenderModel` checks (`approvalModel`).
 *   - Never includes agent text (`agentNote` or `reply`) in challenges or models.
 *   - Requires `confirm_high_impact: true` (409 `high_impact_unconfirmed`) when
 *     any member is high-impact.
 *   - Commits all members atomically inside one SQLite transaction with
 *     `deferWakes`, waking waiters only after commit (`AtomicBatchCommit`).
 *   - Disables `auto_return` on heterogeneous or high-impact batches.
 */
import {
  approvalBatchChallenge,
  approvalBatchChange,
  approvalBatchKey,
  approvalDeadline,
  approvalGroupChallenge,
  approvalGroupChange,
  approvalGroupKey,
  canonicalJson,
  challengeDigest,
  effectivePrincipalId,
  intentActionNames,
  maxGroupSize,
  parseCanonicalJson,
  sortBatchMembers,
} from "@scro/core"
import { Clock, Effect, Option, Result, Schema } from "effect"
import { Base64Url } from "effect/encoding"
import { SqlClient } from "effect/sql"
import { approveApproval, expireOverdue, findApprovalOn, sameRequest } from "../approvals/approvals"
import { outcomeWaitMillis } from "../approvals/handlers"
import { ApprovalSignals } from "../approvals/signals"
import { Ceremonies } from "../ceremonies"
import { sha256Hex } from "../device-proof"
import { FenceError, linearizeRelayFinish } from "../fence"
import { SilentSettlementEmitter } from "../notify/silent-settlement"
import { PersonSettings } from "../person-settings"
import { awaitUntilWallClock } from "../wall-clock"
import { ceremonyGone, Id128, VaultAssertion, vaultCall, VaultError, vaultError } from "./http"
import {
  approvalModel,
  intentChanged,
  notPending,
  readEffectivePolicy,
  readEffectivePolicyInTx,
  refuseMovedCredential,
} from "./approval"
import { recordApprovalSignature, requireAuthority, verifiedSigner } from "./verify"

const GroupCeremony = Schema.fromJsonString(
  Schema.Struct({
    batchKind: Schema.optionalKey(Schema.Literals(["approval.group", "approval.batch"])),
    heterogeneous: Schema.optionalKey(Schema.Boolean),
    hasHighImpact: Schema.optionalKey(Schema.Boolean),
    members: Schema.Array(
      Schema.Struct({
        approvalId: Schema.String,
        nonce: Schema.String,
        intentText: Schema.String,
        fingerprint: Schema.String,
        highImpact: Schema.optionalKey(Schema.Boolean),
      }),
    ),
  }),
)

const ApprovalId = Schema.String.check(Schema.isPattern(/^apr_[A-Za-z0-9_-]{16}$/))

const notFound = vaultError("not_found", "One of these approvals does not exist.")
const notOneGroup = vaultError(
  "not_one_group",
  "These requests are not all from the same agent, so one tap cannot approve them together. Approve each on its own.",
)

/** The begin answer's bound: under the relay's 1 MiB with room for its envelope. */
const maxAnswerBytes = 960 * 1024

const isIntentRequestHighImpact = (gate: string, intent: unknown): boolean => {
  if (typeof intent !== "object" || intent === null) return false
  if ("request" in intent && typeof intent.request === "object" && intent.request !== null) {
    const req = intent.request
    if ("bodyTruncated" in req && req.bodyTruncated === true) return true
    if (gate === "route" && "method" in req && typeof req.method === "string" && req.method.toUpperCase() === "DELETE") {
      return true
    }
  }
  return false
}

const isModelHighImpact = (model: unknown): boolean => {
  if (typeof model !== "object" || model === null || !("context" in model)) return false
  const ctx = model.context
  if (!Array.isArray(ctx)) return false
  return ctx.some((entry) => typeof entry === "object" && entry !== null && "tone" in entry && entry.tone === "danger")
}

export const approvalsBegin = vaultCall(
  Schema.Struct({
    approval_ids: Schema.Array(ApprovalId).check(
      Schema.makeFilter((ids: ReadonlyArray<string>) =>
        ids.length < 2 || ids.length > maxGroupSize
          ? `2 to ${maxGroupSize} approvals`
          : new Set(ids).size === ids.length
            ? undefined
            : "an approval named twice",
      ),
    ),
    mode: Schema.optionalKey(Schema.Literals(["group", "batch"])),
  }),
  ({ approval_ids, mode }) =>
    Effect.gen(function* () {
      yield* expireOverdue
      const loaded: Array<{
        readonly id: string
        readonly approvalId: string
        readonly gate: string
        readonly groupKey: string | null
        readonly batchKey: string | null
        readonly nonce: string
        readonly intentText: string
        readonly fingerprint: string
        readonly model: unknown
        readonly highImpact: boolean
        readonly createdAt: number
      }> = []
      let expectedAgent: string | null = null
      for (const approvalId of approval_ids) {
        const found = yield* findApprovalOn(approvalId, (gate, record) =>
          Effect.map(approvalModel(gate, record, false), ({ model, nonce }) => {
            const gKey = approvalGroupKey(record.intent)
            const bKey = approvalBatchKey(record.intent)
            const actionHighImpact =
              intentActionNames(record.intent).some((action) => gate.policyPages.agentGuide.highImpact(action)) ||
              isIntentRequestHighImpact(gate.module.id, record.intent)
            return {
              gate: gate.module.id,
              groupKey: gKey === null || gate.pages.callerNonce !== undefined ? null : `${gate.module.id}\n${gKey}`,
              batchKey: gate.pages.callerNonce === undefined ? bKey : null,
              model,
              nonce,
              intentText: record.intentText,
              fingerprint: record.fingerprint,
              highImpact: actionHighImpact || isModelHighImpact(model),
              createdAt: record.state.createdAt,
            }
          }),
        )
        if (Option.isNone(found)) return yield* notFound
        const row = found.value
        if (row.batchKey === null || (expectedAgent !== null && row.batchKey !== expectedAgent)) {
          return yield* notOneGroup
        }
        expectedAgent = row.batchKey
        loaded.push({ id: approvalId, approvalId, ...row })
      }
      const firstGroupKey = loaded[0]?.groupKey ?? null
      const homogeneous = firstGroupKey !== null && loaded.every((m) => m.groupKey === firstGroupKey)
      // Explicit mode="group" must refuse heterogeneous approval sets fail-closed.
      if (mode === "group" && !homogeneous) {
        return yield* vaultError(
          "not_one_group",
          "These requests are not all the same action of the same agent on the same repo, so one group tap cannot approve them. Use batch mode or approve each on its own.",
        )
      }
      const isBatch = mode === "batch" || !homogeneous
      const heterogeneous = !homogeneous
      const ordered = isBatch ? sortBatchMembers(loaded) : loaded
      const hasHighImpact = ordered.some((m) => m.highImpact)
      const autoReturnAllowed = !heterogeneous && !hasHighImpact

      const answer = ordered.map((m) =>
        isBatch
          ? { approval_id: m.approvalId, gate: m.gate, high_impact: m.highImpact, model: m.model }
          : { approval_id: m.approvalId, model: m.model },
      )
      const baseResponse = isBatch
        ? {
            ceremony_id: "A".repeat(22),
            batch_kind: "approval.batch" as const,
            heterogeneous,
            has_high_impact: hasHighImpact,
            auto_return_allowed: autoReturnAllowed,
            members: answer,
          }
        : { ceremony_id: "A".repeat(22), members: answer }
      // Sized with a ceremony id of the real one's 22 characters, so a refused begin stores no ceremony.
      if (new TextEncoder().encode(JSON.stringify(baseResponse)).length > maxAnswerBytes) {
        return yield* vaultError("bad_request", "These requests are too large to show together. Approve each on its own.")
      }
      const ceremonyId = yield* (yield* Ceremonies).begin({
        kind: "approvals",
        schema: GroupCeremony,
        data: {
          hasHighImpact,
          ...(isBatch
            ? { batchKind: "approval.batch" as const, heterogeneous }
            : {}),
          members: ordered.map(({ approvalId, nonce, intentText, fingerprint, highImpact }) => ({
            approvalId,
            nonce,
            intentText,
            fingerprint,
            ...(isBatch ? { highImpact } : {}),
          })),
        },
      })
      return isBatch
        ? {
            ceremony_id: ceremonyId,
            batch_kind: "approval.batch" as const,
            heterogeneous,
            has_high_impact: hasHighImpact,
            auto_return_allowed: autoReturnAllowed,
            members: answer,
          }
        : { ceremony_id: ceremonyId, members: answer }
    }),
)

/** One member's D50 digest: its intent text from begin, no grant, its nonce. */
const memberDigest = (member: { readonly nonce: string; readonly intentText: string }) =>
  Effect.orDie(
    Effect.flatMap(Effect.fromResult(parseCanonicalJson(member.intentText)), (intent) =>
      challengeDigest({ intent, grantScope: null, nonce: Result.getOrThrow(Base64Url.decode(member.nonce)) }),
    ),
  )

export const approvalsFinish = vaultCall(
  Schema.Struct({
    ceremony_id: Id128,
    confirm_high_impact: Schema.optionalKey(Schema.Boolean),
    assertion: VaultAssertion,
  }),
  (body) =>
    Effect.gen(function* () {
      const ceremony = yield* (yield* Ceremonies).take({ id: body.ceremony_id, kind: "approvals", schema: GroupCeremony })
      if (Option.isNone(ceremony)) return yield* ceremonyGone
      const { members } = ceremony.value
      const batchKind = ceremony.value.batchKind ?? "approval.group"
      const isBatch = batchKind === "approval.batch"
      const heterogeneous = ceremony.value.heterogeneous ?? false
      const hasHighImpact = ceremony.value.hasHighImpact ?? false
      if (isBatch && hasHighImpact && body.confirm_high_impact !== true) {
        return yield* vaultError(
          "high_impact_unconfirmed",
          "This batch includes high-impact request(s). Confirm them before signing.",
        )
      }
      yield* expireOverdue
      const decidedAt = yield* Clock.currentTimeMillis
      const memberPolicies = new Map<string, { readonly version: number | null; readonly policySha256: string }>()
      for (const m of members) {
        const pending = yield* findApprovalOn(m.approvalId, (gate, record) =>
          Effect.gen(function* () {
            if (record.state._tag !== "Pending") return false
            const deadline = approvalDeadline(record.state)
            if (deadline !== undefined && decidedAt >= deadline) return false
            const eff = yield* readEffectivePolicy(gate)
            memberPolicies.set(m.approvalId, { version: eff.version, policySha256: eff.policySha256 })
            yield* refuseMovedCredential(gate, record, eff.policy)
            if (!sameRequest(m, record)) return yield* intentChanged
            return true
          }),
        )
        if (Option.isNone(pending) || !pending.value) return yield* notPending
      }
      const digests = yield* Effect.forEach(members, (m) => Effect.map(memberDigest(m), (digest) => ({ id: m.approvalId, digest })))
      const challenge = isBatch ? yield* approvalBatchChallenge(digests) : yield* approvalGroupChallenge(digests)
      const signer = yield* requireAuthority(
        yield* verifiedSigner(body.assertion, challenge),
        "approval.decide",
        undefined,
        "Approving these requests",
      )
      const group = isBatch ? approvalBatchChange(digests) : approvalGroupChange(digests)
      const signals = yield* ApprovalSignals
      const sql = yield* SqlClient.SqlClient
      const signatureText = JSON.stringify(body.assertion)
      const redoPayloadJson = Result.getOrThrow(
        canonicalJson({
          decided_at: decidedAt,
          decision: isBatch ? "approve_batch" : "approve_group",
          group,
          members: members.map((m) => ({
            approval_id: m.approvalId,
            fingerprint: m.fingerprint,
            intent_text: m.intentText,
            nonce: m.nonce,
            policy_version: memberPolicies.get(m.approvalId)?.version ?? null,
          })),
          signature: signatureText,
          signer: {
            alg: signer.alg,
            credential_id: signer.credentialId,
            kind: signer.kind,
            ...(signer.principalId === undefined ? {} : { principal_id: signer.principalId }),
            public_key: signer.publicKey,
            ...(signer.roles === undefined ? {} : { roles: signer.roles }),
          },
        }),
      )
      const mapFenceError = (err: FenceError) =>
        vaultError(
          err.code === "intent_changed"
            ? "intent_changed"
            : err.status === 400
              ? "bad_request"
              : err.status === 401
                ? "unauthorized"
                : err.status === 403
                  ? "assertion_refused"
                  : err.status === 409
                    ? "not_pending"
                    : "passkeys_unavailable",
          `${err.code}: ${err.message}`,
        )
      const held: Array<string> = []
      const deferredWakes = new Set<string>()
      const applyEffect = isBatch
        ? Effect.gen(function* () {
            for (const m of members) {
              if (yield* signals.held(m.approvalId)) held.push(m.approvalId)
              const approved = yield* findApprovalOn(m.approvalId, (gate) =>
                approveApproval(gate, {
                  id: m.approvalId,
                  intentText: m.intentText,
                  fingerprint: m.fingerprint,
                  grantScope: null,
                  signer,
                  nonce: m.nonce,
                  signature: signatureText,
                  group,
                  decidedAt,
                  policyVersion: memberPolicies.get(m.approvalId)?.version ?? null,
                  deferWakes: deferredWakes,
                  beforeCommitInTx: recordApprovalSignature({
                    targetKind: "approval",
                    targetId: m.approvalId,
                    signer,
                    challenge,
                    signatureJson: signatureText,
                    signedAt: decidedAt,
                  }).pipe(Effect.orDie),
                }).pipe(
                  Effect.catchTags({
                    IntentMoved: () => Effect.fail(intentChanged),
                    ApprovalNotFound: () => Effect.fail(notPending),
                    ApprovalConflict: () => Effect.fail(notPending),
                    IllegalTransition: () => Effect.fail(notPending),
                    DeadlinePassed: () => Effect.fail(notPending),
                  }),
                ),
              )
              if (Option.isNone(approved)) return yield* notPending
            }
            return { ok: true as const }
          }).pipe(sql.withTransaction, Effect.catchTag("SqlError", Effect.die))
        : Effect.gen(function* () {
            for (const [done, m] of members.entries()) {
              // Legacy homogeneous approval.group keeps C487 partial-progress refusal semantics.
              const partly = (error: VaultError) =>
                done === 0
                  ? error
                  : new VaultError({
                      code: "not_pending",
                      message: `${done} of ${members.length} approved. The next was decided or changed meanwhile, so it and the rest were not.`,
                    })
              if (yield* signals.held(m.approvalId)) held.push(m.approvalId)
              const approved = yield* findApprovalOn(m.approvalId, (gate) =>
                approveApproval(gate, {
                  id: m.approvalId,
                  intentText: m.intentText,
                  fingerprint: m.fingerprint,
                  grantScope: null,
                  signer,
                  nonce: m.nonce,
                  signature: signatureText,
                  group,
                  decidedAt,
                  policyVersion: memberPolicies.get(m.approvalId)?.version ?? null,
                  beforeCommitInTx: recordApprovalSignature({
                    targetKind: "approval",
                    targetId: m.approvalId,
                    signer,
                    challenge,
                    signatureJson: signatureText,
                    signedAt: decidedAt,
                  }).pipe(Effect.orDie),
                }).pipe(
                  Effect.catchTags({
                    IntentMoved: () => Effect.fail(partly(intentChanged)),
                    ApprovalNotFound: () => Effect.fail(partly(notPending)),
                    ApprovalConflict: () => Effect.fail(partly(notPending)),
                    IllegalTransition: () => Effect.fail(partly(notPending)),
                    DeadlinePassed: () => Effect.fail(partly(notPending)),
                  }),
                ),
              )
              if (Option.isNone(approved)) return yield* partly(notPending)
            }
            return { ok: true as const }
          })
      const validatePrepareInTx = Effect.gen(function* () {
        const nowMs = yield* Clock.currentTimeMillis
        for (const m of members) {
          const boundPolicy = memberPolicies.get(m.approvalId)
          const check = yield* findApprovalOn(m.approvalId, (gate, latest) =>
            Effect.gen(function* () {
              if (latest.state._tag !== "Pending") {
                return yield* new FenceError({
                  status: 409,
                  code: "approval_not_pending",
                  message: `Group approval ${m.approvalId} is no longer pending before commit preparation.`,
                })
              }
              const liveDeadline = approvalDeadline(latest.state)
              if (liveDeadline !== undefined && (decidedAt >= liveDeadline || nowMs >= liveDeadline)) {
                return yield* new FenceError({
                  status: 409,
                  code: "approval_not_pending",
                  message: `Group approval ${m.approvalId} passed its deadline before commit preparation.`,
                })
              }
              if (!sameRequest(m, latest)) {
                return yield* new FenceError({
                  status: 409,
                  code: "intent_changed",
                  message: `Group approval ${m.approvalId} intent moved before commit preparation.`,
                })
              }
              const liveEffective = yield* readEffectivePolicyInTx(gate)
              if (
                boundPolicy !== undefined &&
                (liveEffective.version !== boundPolicy.version ||
                  liveEffective.policySha256 !== boundPolicy.policySha256)
              ) {
                return yield* new FenceError({
                  status: 409,
                  code: "approval_not_pending",
                  message: `Policy changed before group commit preparation for ${m.approvalId}.`,
                })
              }
              if (yield* gate.pages.credentialMoved(liveEffective.policy, latest.intent)) {
                return yield* new FenceError({
                  status: 409,
                  code: "approval_not_pending",
                  message: `Group approval ${m.approvalId} credential moved before commit preparation.`,
                })
              }
              return true
            }),
          )
          if (Option.isNone(check)) {
            return yield* new FenceError({
              status: 409,
              code: "approval_not_pending",
              message: `Group approval ${m.approvalId} vanished before commit preparation.`,
            })
          }
        }
      })
      const res = yield* linearizeRelayFinish({
        relayName: "approvals.finish",
        ceremonyId: body.ceremony_id,
        targetScope: `approvals:${members.map((m) => m.approvalId).join(",")}`,
        signerCredentialId: signer.credentialId,
        payloadJson: redoPayloadJson,
        payloadSha256: sha256Hex(redoPayloadJson),
        reservedApprovalIds: members.map((m) => m.approvalId),
        validatePrepareInTx,
        applyEffect,
        serializeResult: JSON.stringify,
        deserializeResult: (raw) => Schema.decodeUnknownSync(Schema.Struct({ ok: Schema.Literal(true) }))(JSON.parse(raw)),
        mapFenceError,
      })
      // Wake batch waiters and emit silent settlement strictly after the SQLite transaction commits.
      if (deferredWakes.size > 0) {
        yield* Effect.forEach(deferredWakes, signals.wake, { discard: true })
        const emitterOpt = yield* Effect.serviceOption(SilentSettlementEmitter)
        if (Option.isSome(emitterOpt)) {
          const decidedAtMs = String(Math.trunc(decidedAt))
          const approvedIds = new Set(members.map((m) => m.approvalId))
          yield* emitterOpt.value.emitDecisions(
            [...deferredWakes].map((id) => ({
              approval_id: id,
              state: approvedIds.has(id) ? ("approved" as const) : ("settled_grant" as const),
              decided_at_ms: decidedAtMs,
            })),
          )
        }
      }
      yield* Effect.forEach(held, (id) => awaitUntilWallClock(outcomeWaitMillis, signals.released(id)), { concurrency: "unbounded" })
      const skipDone = yield* (yield* PersonSettings).forPrincipal(effectivePrincipalId(signer.principalId)).skipApprovalDone
      if (!skipDone) return res
      return !heterogeneous && !hasHighImpact
        ? { ...res, auto_return: true as const, skip_approval_done: true as const }
        : { ...res, skip_approval_done: true as const }
    }),
)
