import { canonicalJson } from "@scro/core"
import { Effect } from "effect"
import { randomBase64Url, sha256 } from "./crypto"

/** Canonical JSON (RFC 8785) of a change. */
export const canonicalChange = <C extends { readonly kind: string }>(change: C) =>
  Effect.orDie(Effect.fromResult(canonicalJson(change)))

/**
 * A change that needs a passkey signature, with its WebAuthn challenge: the
 * change digest, SHA-256 of the canonical change. The nonce, 16 random bytes,
 * keeps each challenge unique. Policy versions, lifts and sign-ins are signed
 * this way (D60).
 */
export const signableChange = <C extends { readonly kind: string; readonly nonce: string }>(build: (nonce: string) => C) =>
  Effect.gen(function* () {
    const nonce = yield* randomBase64Url(16)
    const change = yield* canonicalChange(build(nonce))
    return { change, challenge: sha256(change), nonce }
  })
