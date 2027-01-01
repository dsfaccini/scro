/**
 * `approvals.begin` and `approvals.finish` (`proxy/docs/vault-relay.md` §3,
 * C487): one passkey tap approves an approval group, 2 to `maxGroupSize`
 * pending approvals of one gate with the same agent, asked action and repo
 * (`approvalGroupKey`). Begin answers each member's approval model, as
 * `approval.begin` builds it but with no grant offer, under one ceremony.
 * Finish rebuilds each member's D50 digest over the intent text begin served,
 * no grant and the member's nonce, verifies the one assertion over the
 * approval group challenge, and approves each member once, keeping the
 * approval group change in each approval's audit record. A member decided, withdrawn, moved to another
 * credential or another request, or whose intent moved in more than its body
 * HMAC since begin refuses the whole finish before any approval; one that
 * changes between those checks and its own approval stops the rest, and the
 * refusal, `not_pending`, says how many were approved.
 */
import { approvalDeadline, approvalGroupChallenge, approvalGroupChange, approvalGroupKey, canonicalJson, challengeDigest, effectivePrincipalId, maxGroupSize, parseCanonicalJson } from "@scro/core"
import { Clock, Effect, Option, Result, Schema } from "effect"
import { Base64Url } from "effect/encoding"
import { approveApproval, expireOverdue, findApprovalOn, sameRequest } from "../approvals/approvals"
import { outcomeWaitMillis } from "../approvals/handlers"
import { ApprovalSignals } from "../approvals/signals"
import { Ceremonies } from "../ceremonies"
import { sha256Hex } from "../device-proof"
import { FenceError, linearizeRelayFinish } from "../fence"
import { PersonSettings } from "../person-settings"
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
    members: Schema.Array(Schema.Struct({ approvalId: Schema.String, nonce: Schema.String, intentText: Schema.String, fingerprint: Schema.String })),
  }),
)

const ApprovalId = Schema.String.check(Schema.isPattern(/^apr_[A-Za-z0-9_-]{16}$/))

const notFound = vaultError("not_found", "One of these approvals does not exist.")
const notOneGroup = vaultError(
  "not_one_group",
  "These requests are not all the same action of the same agent on the same repo, so one tap cannot approve them. Approve each on its own.",
)

/** The begin answer's bound: under the relay's 1 MiB with room for its envelope. */
const maxAnswerBytes = 960 * 1024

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
  }),
  ({ approval_ids }) =>
    Effect.gen(function* () {
      yield* expireOverdue
      const members: Array<{ readonly approvalId: string; readonly nonce: string; readonly intentText: string; readonly fingerprint: string; readonly model: unknown }> = []
      let groupKey: string | null = null
      for (const approvalId of approval_ids) {
        const found = yield* findApprovalOn(approvalId, (gate, record) =>
          Effect.map(approvalModel(gate, record, false), ({ model, nonce }) => {
            const key = approvalGroupKey(record.intent)
            return { key: key === null ? null : `${gate.module.id}\n${key}`, model, nonce, intentText: record.intentText, fingerprint: record.fingerprint }
          }),
        )
        if (Option.isNone(found)) return yield* notFound
        const { key, model, nonce, intentText, fingerprint } = found.value
        if (key === null || (groupKey !== null && key !== groupKey)) return yield* notOneGroup
        groupKey = key
        members.push({ approvalId, nonce, intentText, fingerprint, model })
      }
      const answer = members.map((m) => ({ approval_id: m.approvalId, model: m.model }))
      // Sized with a ceremony id of the real one's 22 characters, so a refused begin stores no ceremony.
      if (new TextEncoder().encode(JSON.stringify({ ceremony_id: "A".repeat(22), members: answer })).length > maxAnswerBytes) {
        return yield* vaultError("bad_request", "These requests are too large to show together. Approve each on its own.")
      }
      const ceremonyId = yield* (yield* Ceremonies).begin({
        kind: "approvals",
        schema: GroupCeremony,
        data: { members: members.map(({ approvalId, nonce, intentText, fingerprint }) => ({ approvalId, nonce, intentText, fingerprint })) },
      })
      return { ceremony_id: ceremonyId, members: answer }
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
  Schema.Struct({ ceremony_id: Id128, assertion: VaultAssertion }),
  (body) =>
    Effect.gen(function* () {
      const ceremony = yield* (yield* Ceremonies).take({ id: body.ceremony_id, kind: "approvals", schema: GroupCeremony })
      if (Option.isNone(ceremony)) return yield* ceremonyGone
      const { members } = ceremony.value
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
      const groupChallenge = yield* approvalGroupChallenge(digests)
      const signer = yield* requireAuthority(
        yield* verifiedSigner(body.assertion, groupChallenge),
        "approval.decide",
        undefined,
        "Approving these requests",
      )
      const group = approvalGroupChange(digests)
      const signals = yield* ApprovalSignals
      const signatureText = JSON.stringify(body.assertion)
      const redoPayloadJson = Result.getOrThrow(
        canonicalJson({
          decided_at: decidedAt,
          decision: "approve_group",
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
      const applyEffect = Effect.gen(function* () {
        for (const [done, m] of members.entries()) {
          // A member decided or changed between the checks above and its turn stops the rest; those before it stay approved.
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
                challenge: groupChallenge,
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
      yield* Effect.forEach(held, (id) => signals.released(id).pipe(Effect.timeoutOption(outcomeWaitMillis)), { concurrency: "unbounded" })
      const skipDone = yield* (yield* PersonSettings).forPrincipal(effectivePrincipalId(signer.principalId)).skipApprovalDone
      return skipDone ? { ...res, auto_return: true as const } : res
    }),
)
