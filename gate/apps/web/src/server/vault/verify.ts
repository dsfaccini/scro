import {
  type AuthorityScope,
  type Capability,
  decodeRenderModel,
  effectivePrincipalId,
  hasAuthority,
} from "@scro/core"
import { Effect, Result } from "effect"
import { SqlClient } from "effect/sql"
import type { AuthenticationResponseJSON } from "../../lib/webauthn-json"
import { type Signer, verifyAssertion } from "../assertion"
import { randomBase64Url, sha256 } from "../crypto"
import { vaultError } from "./http"

export type ApprovalProofTargetKind =
  | "approval"
  | "policy_version"
  | "branch_unfreeze"
  | "audit_export"
  | "bundle_template"
  | "bundle_activate"
  | "bundle_remove"

/**
 * Verifies a finish call's assertion over `challenge` against the proxy
 * process's passkey list. A refused assertion is `403 assertion_refused`; a
 * list the gate cannot read is `503 passkeys_unavailable` (fail closed).
 */
export const verifiedSigner = (assertion: AuthenticationResponseJSON, challenge: Uint8Array) =>
  verifyAssertion(assertion, challenge).pipe(
    Effect.catchTags({
      AssertionRefused: (refused) =>
        Effect.logWarning(`vault assertion refused: ${refused.reason}`).pipe(
          Effect.andThen(Effect.fail(vaultError("assertion_refused", `Your passkey's answer was refused: ${refused.reason}.`))),
        ),
      PasskeysUnavailable: () =>
        Effect.fail(
          vaultError(
            "passkeys_unavailable",
            "scro cannot check your passkey: the gate process cannot read the passkey list from the proxy process. If the proxy process restarted, unlock the vault first; otherwise check that the gate process reaches it. Then try again.",
          ),
        ),
    }),
  )

/**
 * Central fail-closed authority check for vault signing ceremonies.
 *
 * Delegates to `@scro/core` `hasAuthority`: explicit non-empty `roles`
 * govern least-privilege access, while solo/legacy passkeys without `roles`
 * fall back to `kind === "unlocks"` (all capabilities) and
 * `kind === "approves only"` (`approval.decide`, `bundle.activate`,
 * `grant.revoke`, `agent.block`).
 */
export const requireAuthority = (
  signer: Signer,
  capability: Capability,
  scope?: AuthorityScope,
  what = "This action",
) =>
  Effect.gen(function* () {
    if (!hasAuthority({ principalId: signer.principalId, kind: signer.kind, roles: signer.roles }, capability, scope)) {
      const hasExplicitRoles = signer.roles !== undefined && signer.roles.length > 0
      const detail = hasExplicitRoles
        ? `${what} requires authority for ${capability}.`
        : `${what} requires a passkey that unlocks the vault.`
      return yield* vaultError("unlocks_required", detail)
    }
    return signer
  })

/**
 * `verifiedSigner` for a change that widens access: a policy version, or the
 * early lift of a block or a freeze. Only a passkey with `policy.sign`
 * authority (in solo mode, one that unlocks; C552) signs one; others are
 * `403 unlocks_required`. `what` completes "… requires a passkey that unlocks the vault."
 */
export const verifiedUnlocker = (assertion: AuthenticationResponseJSON, challenge: Uint8Array, what: string) =>
  Effect.gen(function* () {
    const signer = yield* verifiedSigner(assertion, challenge)
    return yield* requireAuthority(signer, "policy.sign", undefined, what)
  })

/**
 * Persists a verified WebAuthn assertion into `approval_signatures`
 * (`ApprovalProofSet` seam) alongside legacy single-signer columns.
 */
export const recordApprovalSignature = (input: {
  readonly targetKind: ApprovalProofTargetKind
  readonly targetId: string
  readonly signer: Signer
  readonly challenge: Uint8Array
  readonly signatureJson: string
  readonly signedAt: number
}) =>
  Effect.gen(function* () {
    const sql = yield* SqlClient.SqlClient
    const id = `sig_${yield* randomBase64Url(16)}`
    const principalId = effectivePrincipalId(input.signer.principalId)
    const digest = Buffer.from(input.challenge).toString("hex")
    yield* sql`
      INSERT INTO approval_signatures (
        id, target_kind, target_id, principal_id, passkey_id, challenge_digest, signature_json, signed_at
      ) VALUES (
        ${id}, ${input.targetKind}, ${input.targetId}, ${principalId}, ${input.signer.credentialId},
        ${digest}, ${input.signatureJson}, ${input.signedAt}
      )
      ON CONFLICT (target_kind, target_id, principal_id) DO UPDATE SET
        passkey_id = excluded.passkey_id,
        challenge_digest = excluded.challenge_digest,
        signature_json = excluded.signature_json,
        signed_at = excluded.signed_at
    `.pipe(Effect.asVoid, Effect.orDie)
  })

/** The change digest a lift, a policy version or a sign-in signs: SHA-256 of the canonical change. */
export const changeChallenge = (change: string): Uint8Array => sha256(change)

/** The model, after the gate's own validator passed it; a model it refuses is a defect, answered `500`. */
export const checkedModel = <M>(model: M) =>
  Effect.gen(function* () {
    const checked = decodeRenderModel(model)
    if (Result.isFailure(checked)) return yield* Effect.die(`the gate built a render model it refuses: ${checked.failure}`)
    return model
  })
