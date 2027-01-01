/**
 * Dedicated passkey-only narrowing path for `approval.deny_scoped` (`wire-contract.md` §5.3.7).
 *
 * Reachable from pending and unknown devices with an exact 96-bit `approval_id`
 * and a fresh passkey assertion — ZERO `device_proof` and ZERO known-device check.
 * Returns generic `404` when missing or already settled (revealing zero ordinary
 * approval details) and serializes with concurrent ordinary approve/deny via
 * `pending_commits` (`target_scope = "approval:" + approval_id`) and Proxy
 * `POST /v1/devices/commit-authorize-scoped-deny`.
 */
import { approvalDeadline, canonicalJson } from "@scro/core"
import { Clock, Effect, Option, Result, Schema } from "effect"
import { denyApproval, expireOverdue, findApprovalOn } from "../approvals/approvals"
import { Ceremonies } from "../ceremonies"
import { WebConfig } from "../config"
import { sha256Hex } from "../device-proof"
import { FenceError, GateFence, RelayAuthContext } from "../fence"
import { readLocalMeta } from "../sessions"
import { signableChange } from "../signed-change"
import { ceremonyGone, Id128, VaultAssertion, vaultCall, vaultError } from "./http"
import { changeChallenge, recordApprovalSignature, requireAuthority, verifiedSigner } from "./verify"

const ApprovalId = Schema.String.check(Schema.isPattern(/^apr_[A-Za-z0-9_-]{16}$/))

const ScopedDenyCeremony = Schema.fromJsonString(
  Schema.Struct({
    approvalId: Schema.String,
    change: Schema.String,
    nonce: Schema.String,
  }),
)

const genericNotFound = vaultError("not_found", "No pending approval matches this request.")

/**
 * `POST /v1/vault/approval.deny_scoped.begin`:
 * Verifies `approval_id` is live and `Pending`, returning minimal render model
 * `{ approvalId, kind: "approval.deny_scoped", nonce, origin }` with zero
 * ordinary approval details.
 */
export const approvalDenyScopedBegin = vaultCall(Schema.Struct({ approval_id: ApprovalId }), ({ approval_id }) =>
  Effect.gen(function* () {
    yield* expireOverdue
    const found = yield* findApprovalOn(approval_id, (_gate, record) =>
      Effect.succeed(record.state._tag === "Pending"),
    )
    if (Option.isNone(found) || !found.value) return yield* genericNotFound

    const config = yield* WebConfig
    const { change, nonce } = yield* signableChange((n) => ({
      approvalId: approval_id,
      kind: "approval.deny_scoped",
      nonce: n,
      origin: config.origin,
    }))
    const ceremonyId = yield* (yield* Ceremonies).begin({
      kind: "approval",
      schema: ScopedDenyCeremony,
      data: { approvalId: approval_id, change, nonce },
    })
    return {
      ceremony_id: ceremonyId,
      model: {
        approvalId: approval_id,
        kind: "approval.deny_scoped" as const,
        nonce,
        origin: config.origin,
      },
    }
  }),
)

/**
 * `POST /v1/vault/approval.deny_scoped.finish`:
 * Verifies `X-Scro-Scoped-Deny-Auth` (`device_id: null`, passkey-only), exact
 * `approval_id` match to the one-use ceremony, fresh passkey assertion, and
 * external-witness linearization via `commit-authorize-scoped-deny` before
 * atomically settling `denyApproval`.
 */
export const approvalDenyScopedFinish = vaultCall(
  Schema.Struct({
    approval_id: ApprovalId,
    ceremony_id: Id128,
    assertion: VaultAssertion,
  }),
  (body) =>
    Effect.gen(function* () {
      const ceremony = yield* (yield* Ceremonies).take({
        id: body.ceremony_id,
        kind: "approval",
        schema: ScopedDenyCeremony,
      })
      if (Option.isNone(ceremony)) return yield* ceremonyGone
      const { approvalId, change } = ceremony.value
      if (approvalId !== body.approval_id) return yield* genericNotFound

      const challenge = changeChallenge(change)
      const signer = yield* requireAuthority(
        yield* verifiedSigner(body.assertion, challenge),
        "approval.decide",
        undefined,
        "Denying this request",
      )
      const meta = yield* readLocalMeta

      yield* expireOverdue
      const decidedAt = yield* Clock.currentTimeMillis
      const pending = yield* findApprovalOn(approvalId, (_gate, record) => {
        if (record.state._tag !== "Pending") return Effect.succeed(false)
        const deadline = approvalDeadline(record.state)
        return Effect.succeed(deadline === undefined || decidedAt < deadline)
      })
      if (Option.isNone(pending) || !pending.value) return yield* genericNotFound

      const applyDeny = findApprovalOn(approvalId, (gate) =>
        denyApproval(gate, approvalId, signer.credentialId, {
          standing: false,
          decidedAt,
          afterDenyInTx: recordApprovalSignature({
            targetKind: "approval",
            targetId: approvalId,
            signer,
            challenge,
            signatureJson: JSON.stringify(body.assertion),
            signedAt: decidedAt,
          }).pipe(Effect.orDie),
        }).pipe(
          Effect.as({ ok: true as const }),
          Effect.catchTags({
            ApprovalNotFound: () => Effect.fail(genericNotFound),
            ApprovalConflict: () => Effect.fail(genericNotFound),
            IllegalTransition: () => Effect.fail(genericNotFound),
            DeadlinePassed: () => Effect.fail(genericNotFound),
          }),
        ),
      ).pipe(
        Effect.flatMap((res) => (Option.isSome(res) ? Effect.succeed(res.value) : Effect.fail(genericNotFound))),
      )

      if (meta.enforcementGeneration < 1) {
        return yield* applyDeny
      }

      const fenceOpt = yield* Effect.serviceOption(GateFence)
      const relayOpt = yield* Effect.serviceOption(RelayAuthContext)
      if (Option.isNone(fenceOpt) || Option.isNone(relayOpt) || relayOpt.value.kind !== "scoped_deny_auth") {
        return yield* vaultError("unauthorized", "Scoped deny relay authorization is required.")
      }
      const auth = relayOpt.value.payload
      if (
        auth.approval_id !== approvalId ||
        auth.ceremony_id !== body.ceremony_id ||
        auth.passkey_id !== signer.credentialId ||
        auth.enforcement_generation !== String(meta.enforcementGeneration)
      ) {
        return yield* vaultError("assertion_refused", "Scoped deny relay authorization does not match this approval.")
      }

      const fence = fenceOpt.value
      yield* fence
        .consumeRelayAuth(auth.auth_id, auth.purpose, Number(auth.expires_at_s) * 1000)
        .pipe(Effect.mapError(() => vaultError("not_pending", "Scoped deny relay authorization was already used.")))

      const signatureText = JSON.stringify(body.assertion)
      const redoPayloadJson = Result.getOrThrow(
        canonicalJson({
          approval_id: approvalId,
          change,
          decided_at: decidedAt,
          decision: "deny",
          passkey_id: signer.credentialId,
          scoped: true,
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
      const payloadSha256 = sha256Hex(redoPayloadJson)

      const validatePrepareInTx = Effect.gen(function* () {
        const nowMs = yield* Clock.currentTimeMillis
        const check = yield* findApprovalOn(approvalId, (_gate, latest) => {
          if (latest.state._tag !== "Pending") {
            return Effect.fail(
              new FenceError({
                status: 409,
                code: "approval_not_pending",
                message: "Approval is no longer pending before scoped-deny preparation.",
              }),
            )
          }
          const liveDeadline = approvalDeadline(latest.state)
          if (liveDeadline !== undefined && (decidedAt >= liveDeadline || nowMs >= liveDeadline)) {
            return Effect.fail(
              new FenceError({
                status: 409,
                code: "approval_not_pending",
                message: "Approval passed its deadline before scoped-deny preparation.",
              }),
            )
          }
          return Effect.succeed(true)
        })
        if (Option.isNone(check)) {
          return yield* new FenceError({
            status: 409,
            code: "approval_not_pending",
            message: "Approval not found before scoped-deny preparation.",
          })
        }
      })

      return yield* fence
        .executeClass1Commit({
          commitId: body.ceremony_id,
          targetScope: `approval:${approvalId}`,
          opKind: "approval.deny_scoped",
          purpose: "relay.finish:approval.deny_scoped",
          relayName: "approval.deny_scoped",
          authId: auth.auth_id,
          bodySha256: relayOpt.value.rawBodySha256,
          payloadJson: redoPayloadJson,
          payloadSha256,
          deviceId: null,
          passkeyId: signer.credentialId,
          ceremonyId: body.ceremony_id,
          approvalId,
          scopedDeny: true,
          reservedApprovalIds: [approvalId],
          validatePrepareInTx,
          applyEffect: applyDeny,
          serializeResult: JSON.stringify,
          deserializeResult: (raw) => Schema.decodeUnknownSync(Schema.Struct({ ok: Schema.Literal(true) }))(JSON.parse(raw)),
        })
        .pipe(
          Effect.catchTag("FenceError", (err) =>
            Effect.fail(
              err.code === "approval_not_pending"
                ? genericNotFound
                : vaultError(
                    err.status === 400
                      ? "bad_request"
                      : err.status === 409
                        ? "not_pending"
                        : err.status === 403
                          ? "assertion_refused"
                          : "passkeys_unavailable",
                    `${err.code}: ${err.message}`,
                  ),
            ),
          ),
        )
    }),
)
