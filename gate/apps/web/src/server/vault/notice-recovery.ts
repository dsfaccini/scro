/**
 * C3 vault-origin ceremony for signed iOS notice key recovery
 * (`notice-recovery.begin` and `notice-recovery.finish`).
 *
 * Explicitly discloses before the passkey tap that confirming replaces the
 * signing key for the entire gate namespace, affecting every signed notice
 * registration at that gate.
 */
import { contextLine, type NoticeRecoverModel, renderModelVersion } from "@scro/core"
import { Clock, Effect, Option, Result, Schema } from "effect"
import { Ceremonies } from "../ceremonies"
import { randomBase64Url } from "../crypto"
import { V1NoticeRecoveryBeginSchema } from "../notify/signed-notice"
import { type NoticeStoreError, SignedNoticeStore } from "../notify/signed-notice-store"
import { ceremonyGone, Id128, VaultAssertion, vaultCall, vaultError } from "./http"
import { changeChallenge, checkedModel, recordApprovalSignature, requireAuthority, verifiedSigner } from "./verify"

const NoticeRecoveryCeremony = Schema.fromJsonString(
  Schema.Struct({
    recoveryId: Schema.String,
    change: Schema.String,
  }),
)

const mapNoticeError = (err: NoticeStoreError) => {
  switch (err._tag) {
    case "BadRequest":
      return vaultError("bad_request", err.message)
    case "Unauthorized":
      return vaultError("unauthorized", err.message)
    case "Forbidden":
      return vaultError("assertion_refused", err.message)
    case "NotFound":
      return vaultError("not_found", err.message)
    case "Conflict":
      return vaultError("stale_proposal", err.message)
    case "Gone":
      return vaultError("ceremony_gone", err.message)
    case "Unavailable":
      return vaultError("passkeys_unavailable", err.message)
  }
}

export const noticeRecoveryBegin = vaultCall(V1NoticeRecoveryBeginSchema, ({ recovery_id }) =>
  Effect.gen(function* () {
    const store = yield* SignedNoticeStore
    const nonce = yield* randomBase64Url(16)
    const ceremonyId = yield* randomBase64Url(16)
    const loaded = yield* store.loadRecoveryForVaultBegin(recovery_id, ceremonyId, nonce)
    if (Result.isFailure(loaded)) return yield* mapNoticeError(loaded.failure)
    const p = loaded.success
    const model: NoticeRecoverModel = {
      v: renderModelVersion,
      gate: null,
      ceremony: "notice.recover",
      signed: { change: p.signedChangeJson, nonce },
      view: [
        {
          title: "Replace signing key for entire gate namespace",
          items: [
            { label: "Previous key ID", ref: "/pinned_key_id", style: "code" },
            { label: "New key ID", ref: "/successor/key_id", style: "code" },
            { label: "New epoch", ref: "/successor/epoch", style: "plain" },
            { label: "Recipient fingerprint", ref: "/recipient_fingerprint", style: "code" },
          ],
        },
      ],
      context: [
        contextLine(
          "Gate-wide impact",
          "Confirming replaces the signing key for the entire gate namespace, affecting every signed notice registration at this gate.",
          "warning",
        ),
        contextLine(
          "Other devices",
          "Other registrations keep their identities and must verify a rotation chain, complete their own recovery, or re-pair before installing a replacement pin.",
          "info",
        ),
      ],
    }
    yield* checkedModel(model)
    yield* (yield* Ceremonies).begin({
      id: ceremonyId,
      kind: "notice-recovery",
      schema: NoticeRecoveryCeremony,
      data: { recoveryId: p.recoveryId, change: p.signedChangeJson },
    })
    return { ceremony_id: ceremonyId, model }
  }),
)

export const noticeRecoveryFinish = vaultCall(
  Schema.Struct({ ceremony_id: Id128, assertion: VaultAssertion }),
  (body) =>
    Effect.gen(function* () {
      const ceremony = yield* (yield* Ceremonies).take({
        id: body.ceremony_id,
        kind: "notice-recovery",
        schema: NoticeRecoveryCeremony,
      })
      if (Option.isNone(ceremony)) return yield* ceremonyGone
      const challenge = changeChallenge(ceremony.value.change)
      const signer = yield* requireAuthority(
        yield* verifiedSigner(body.assertion, challenge),
        "vault.admin",
        undefined,
        "Recovering notice signing key",
      )
      const nowMs = yield* Clock.currentTimeMillis
      const nowS = BigInt(Math.floor(nowMs / 1000))
      const store = yield* SignedNoticeStore
      const auth = yield* store.authorizeRecoveryAfterAssertion({
        ceremonyId: body.ceremony_id,
        nowS,
        beforeCommitInTx: recordApprovalSignature({
          targetKind: "notice_recovery",
          targetId: ceremony.value.recoveryId,
          signer,
          challenge,
          signatureJson: JSON.stringify(body.assertion),
          signedAt: nowMs,
        }).pipe(Effect.orDie),
      })
      if (Result.isFailure(auth)) return yield* mapNoticeError(auth.failure)
      return auth.success
    }),
)
