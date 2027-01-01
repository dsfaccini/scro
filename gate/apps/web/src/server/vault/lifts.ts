/**
 * `unfreeze.*` (`proxy/docs/vault-relay.md` §3): lifting a frozen branch
 * early widens access, so it takes an assertion over the canonical lift on
 * the vault page by a passkey that unlocks (C552). Begin names the freeze,
 * builds the change and answers its render model; finish verifies the
 * assertion over `SHA-256(change)` and lifts exactly what it signed.
 */
import { canonicalJson } from "@scro/core"
import { contextLine, renderModelVersion, type UnfreezeModel } from "@scro/core/github"
import { Clock, Effect, Option, Result, Schema } from "effect"
import { SqlClient } from "effect/sql"
import { Audit } from "../audit"
import { Ceremonies } from "../ceremonies"
import { FrozenBranches } from "../github/frozen-branches"
import { githubModule } from "../github/gate"
import { sha256Hex } from "../device-proof"
import { type FenceError, linearizeRelayFinish } from "../fence"
import { signableChange } from "../signed-change"
import { ceremonyGone, Id128, VaultAssertion, vaultCall, vaultError } from "./http"
import { changeChallenge, checkedModel, recordApprovalSignature, requireAuthority, verifiedSigner } from "./verify"

const notFrozen = vaultError("not_frozen", "This freeze already ended or changed. Open the Now page again.")

const UnfreezeCeremony = Schema.fromJsonString(
  Schema.Struct({ prRepo: Schema.String, pr: Schema.Number, frozenAt: Schema.Number, change: Schema.String }),
)

const PrRepo = Schema.String.check(Schema.isPattern(/^[a-z0-9_.-]+\/[a-z0-9_.-]+$/))
const PositiveSafeInt = Schema.Int.check(Schema.isGreaterThanOrEqualTo(1))

/** Why the branch froze, as the vault page shows it beside the signed lift. */
const freezeCause = (freeze: { readonly command?: string; readonly label?: string }) => {
  if (freeze.command !== undefined) return `A bot merges or approves the PR on the command “${freeze.command}”, whatever the branch then holds.`
  if (freeze.label !== undefined) return `A merge bot merges the PR on the label “${freeze.label}”, whatever the branch then holds.`
  return "Auto-merge is on: GitHub may merge the PR after a push."
}

export const unfreezeBegin = vaultCall(
  Schema.Struct({ pr_repo: PrRepo, pr: PositiveSafeInt, frozen_at: PositiveSafeInt }),
  ({ pr_repo, pr, frozen_at }) =>
    Effect.gen(function* () {
      const frozen = yield* (yield* FrozenBranches).ofPullRequest(pr_repo, pr)
      const f = frozen.find((x) => x.frozenAt === frozen_at)
      if (f === undefined) return yield* notFrozen
      const { change, nonce } = yield* signableChange((n) => ({
        kind: "branch.unfreeze",
        prRepo: f.prRepo,
        pr: f.pr,
        repo: f.repo,
        branch: f.branch,
        frozenAt: f.frozenAt,
        nonce: n,
      }))
      const view = githubModule.present.changes["branch.unfreeze"]
      if (view === undefined) return yield* Effect.die("the GitHub module presents no branch.unfreeze")
      const model: UnfreezeModel = {
        v: renderModelVersion,
        gate: githubModule.id,
        ceremony: "branch.unfreeze",
        signed: { change, nonce },
        view,
        context: [
          contextLine("Head commit", f.headSha, "info"),
          contextLine("Cause", freezeCause(f), "danger"),
          contextLine("Machine name", f.agentId, "info"),
          ...(f.unfreezeAsked === undefined ? [] : [contextLine("Asked by", f.unfreezeAsked.by, "info")]),
        ],
      }
      yield* checkedModel(model)
      const ceremonyId = yield* (yield* Ceremonies).begin({
        kind: "unfreeze",
        schema: UnfreezeCeremony,
        data: { prRepo: f.prRepo, pr: f.pr, frozenAt: f.frozenAt, change },
      })
      return { ceremony_id: ceremonyId, model }
    }),
)

export const unfreezeFinish = vaultCall(Schema.Struct({ ceremony_id: Id128, assertion: VaultAssertion }), (body) =>
  Effect.gen(function* () {
    const ceremony = yield* (yield* Ceremonies).take({ id: body.ceremony_id, kind: "unfreeze", schema: UnfreezeCeremony })
    if (Option.isNone(ceremony)) return yield* ceremonyGone
    const { prRepo, pr, frozenAt, change } = ceremony.value
    const challenge = changeChallenge(change)
    const signer = yield* requireAuthority(
      yield* verifiedSigner(body.assertion, challenge),
      "policy.sign",
      { gate: "github" },
      "Unfreezing a branch",
    )
    const sql = yield* SqlClient.SqlClient
    const mapFenceError = (err: FenceError) =>
      vaultError(
        err.status === 400
          ? "bad_request"
          : err.status === 401
            ? "unauthorized"
            : err.status === 403
              ? "assertion_refused"
              : err.status === 409
                ? "not_frozen"
                : "passkeys_unavailable",
        `${err.code}: ${err.message}`,
      )
    const signatureText = JSON.stringify(body.assertion)
    const redoPayloadJson = Result.getOrThrow(
      canonicalJson({
        change,
        frozen_at: frozenAt,
        pr,
        pr_repo: prRepo,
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
    const applyEffect = Effect.gen(function* () {
      const lifted = yield* Effect.gen(function* () {
        const ended = yield* (yield* FrozenBranches).lift(prRepo, pr, frozenAt)
        if (Option.isNone(ended)) return false
        const f = ended.value
        yield* (yield* Audit).record({
          kind: "branch.unfreeze",
          gate: "github",
          agentId: f.agentId,
          signer,
          data: { repo: f.repo, branch: f.branch, prRepo, pr, reason: "lifted", change },
          signature: signatureText,
        })
        yield* recordApprovalSignature({
          targetKind: "branch_unfreeze",
          targetId: `${prRepo}#${pr}:${frozenAt}`,
          signer,
          challenge,
          signatureJson: signatureText,
          signedAt: yield* Clock.currentTimeMillis,
        }).pipe(Effect.orDie)
        return true
      }).pipe(sql.withTransaction, Effect.catchTag("SqlError", Effect.die))
      if (!lifted) return yield* notFrozen
      return { ok: true as const }
    })
    return yield* linearizeRelayFinish({
      relayName: "unfreeze.finish",
      ceremonyId: body.ceremony_id,
      targetScope: `unfreeze:${prRepo}#${pr}:${frozenAt}`,
      signerCredentialId: signer.credentialId,
      payloadJson: redoPayloadJson,
      payloadSha256: sha256Hex(redoPayloadJson),
      applyEffect,
      serializeResult: JSON.stringify,
      deserializeResult: (raw) => Schema.decodeUnknownSync(Schema.Struct({ ok: Schema.Literal(true) }))(JSON.parse(raw)),
      mapFenceError,
    })
  }),
)
