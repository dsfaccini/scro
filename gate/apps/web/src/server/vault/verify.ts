import { decodeRenderModel } from "@scro/core"
import { Effect, Result } from "effect"
import type { AuthenticationResponseJSON } from "../../lib/webauthn-json"
import { verifyAssertion } from "../assertion"
import { sha256 } from "../crypto"
import { vaultError } from "./http"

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
 * `verifiedSigner` for a change that widens access: a policy version, or the
 * early lift of a block or a freeze. Only a passkey that unlocks signs one
 * (C552); a passkey that approves only is `403 unlocks_required`. `what`
 * completes "… requires a passkey that unlocks the vault."
 */
export const verifiedUnlocker = (assertion: AuthenticationResponseJSON, challenge: Uint8Array, what: string) =>
  Effect.gen(function* () {
    const signer = yield* verifiedSigner(assertion, challenge)
    if (signer.kind !== "unlocks") return yield* vaultError("unlocks_required", `${what} requires a passkey that unlocks the vault.`)
    return signer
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
