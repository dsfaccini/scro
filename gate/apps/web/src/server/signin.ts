/**
 * UI sign-in through the vault page (C18, `proxy/docs/vault-relay.md` §3, R21 §5.1):
 *
 * Staged (`enforcement_generation === 0`):
 * 1. `POST /api/signin/start` draws a sign-in nonce bound to `__Host-scro-signin`.
 * 2. `signin.begin` answers the `ui.session` change.
 * 3. `signin.finish` verifies the assertion and answers a single-use 60 s code.
 * 4. `POST /api/signin/finish` trades the code + cookie for a staged session.
 *
 * Enforced R21 (`enforcement_generation >= 1`):
 * 1. `POST /api/signin/start` verifies `Type D (signin_start_v1)` proof over `K_ui`/`K_install`,
 *    stores the ceremony + `ui_bind_nonce_hash` + `ui_device_public_key`, sets HttpOnly
 *    `__Host-scro-signin` (`SameSite=Lax`), and returns `gate_ceremony_mac`.
 * 2. `signin.begin` answers `ui.session` carrying `ceremonyId`, `uiDeviceId`,
 *    `uiBindNonceHash`, and `enforcementGeneration`.
 * 3. `signin.finish` verifies `X-Scro-Device-Auth` (`RelayAuthContext`) and records the
 *    verified `device_id`, `device_revocation_version`, and `global_signout_epoch`.
 * 4. `POST /api/signin/finish` verifies `Type C (http_v1)` `gate.signin_finish` proof with
 *    `handoff_binding_id`, runs §5.3 Class 2 (`staged_unpublished` -> `Class2PublishAllow` ->
 *    atomic Tx #3a `published = 1`), and ONLY AFTER Tx #3a commits sets signed
 *    `__Host-scro-session` v2 and returns `{ ok: true, sessionBinding }`.
 *
 * Only hashes of the nonce, the cookie, `signin_tx_binding_id`, and the code are stored.
 */
import { createHmac } from "node:crypto"
import { canonicalJson, contextLine, defaultPrincipalId, effectivePrincipalId, renderModelVersion, type SignInModel, signInView } from "@scro/core"
import { Clock, Context, Effect, Layer, Option, Redacted, Result, Schema } from "effect"
import { SqlClient, SqlSchema } from "effect/sql"
import { Audit } from "./audit"
import { Ceremonies } from "./ceremonies"
import { WebConfig } from "./config"
import { randomBase64Url, sha256Base64Url } from "./crypto"
import {
  buildMessage2,
  buildMessage3,
  type DeviceKeyAlg,
  deviceIdFromPublicKey,
  handoffBindingId,
  httpRequestDigest,
  isB16,
  isDPlus,
  isTimestampWithinWindow,
  parseHttpV1ProofHeader,
  parseSignInStartV1Body,
  parseStrictJsonObject,
  rawPathAndQuery,
  type SessionBindingView,
  sha256Hex,
  signGateCeremonyMac,
  signinFinishEffectDigest,
  signinFinishResultSha256,
  verifyDeviceSignature,
} from "./device-proof"
import { DeviceAuthority, GateFence, RelayAuthContext } from "./fence"
import { ApiError, readAtMost, respond } from "./http"
import { SIGNIN_HANDOFF_HEADER, signSigninHandoffWitness } from "./proxy-devices"
import {
  readLocalMeta,
  resolveGateSessionKey,
  sessionCookie,
  sessionTokenValueV2,
  Sessions,
} from "./sessions"
import { signableChange } from "./signed-change"
import { ceremonyGone, Id128, VaultAssertion, vaultCall, vaultError } from "./vault/http"
import { changeChallenge, checkedModel, verifiedSigner } from "./vault/verify"

/** A sign-in nonce names a pending sign-in this long. */
export const signInTtlMillis = 5 * 60 * 1000
/** A sign-in code lives this long. */
export const signInCodeTtlMillis = 60 * 1000

/** The lifecycle of one sign-in. A used code is deleted with its row. */
export type SignInState =
  | { readonly _tag: "Pending"; readonly expiresAt: number }
  | { readonly _tag: "Verified"; readonly codeHash: string; readonly passkeyId: string; readonly expiresAt: number }

export type SignInEvent =
  | { readonly _tag: "Verify"; readonly codeHash: string; readonly passkeyId: string; readonly at: number }
  | { readonly _tag: "Redeem"; readonly at: number }

/** The next state, or none when the event is illegal in this state or the state expired. `Redeem` ends the sign-in. */
export const signInTransition = (state: SignInState, event: SignInEvent): Option.Option<SignInState | "redeemed"> => {
  if (event.at >= state.expiresAt) return Option.none()
  switch (event._tag) {
    case "Verify":
      return state._tag === "Pending"
        ? Option.some({ _tag: "Verified", codeHash: event.codeHash, passkeyId: event.passkeyId, expiresAt: event.at + signInCodeTtlMillis })
        : Option.none()
    case "Redeem":
      return state._tag === "Verified" ? Option.some("redeemed") : Option.none()
  }
}

const Row = Schema.Struct({
  nonce_hash: Schema.String,
  cookie_hash: Schema.String,
  code_hash: Schema.NullOr(Schema.String),
  passkey_id: Schema.NullOr(Schema.String),
  principal_id: Schema.String,
  principal_signout_epoch: Schema.NullOr(Schema.Number),
  expires_at: Schema.Number,
  ceremony_id: Schema.NullOr(Schema.String),
  tx_binding_hash: Schema.NullOr(Schema.String),
  ui_bind_nonce_hash: Schema.NullOr(Schema.String),
  device_id: Schema.NullOr(Schema.String),
  ui_device_id: Schema.NullOr(Schema.String),
  ui_device_public_key: Schema.NullOr(Schema.String),
  ui_device_key_alg: Schema.NullOr(Schema.String),
  vault_id: Schema.NullOr(Schema.String),
  enforcement_generation: Schema.Number,
  device_revocation_version: Schema.Number,
  global_signout_epoch: Schema.Number,
  relay_auth_id: Schema.NullOr(Schema.String),
  vault_binding_id: Schema.NullOr(Schema.String),
})
type Row = typeof Row.Type

export interface VerifiedSignInWitness {
  readonly code: string
  readonly ceremonyId: string | null
  readonly txBindingHash: string | null
}

export interface PendingEnforcedSignIn {
  readonly ceremonyId: string
  readonly uiDeviceId: string
  readonly uiBindNonceHash: string
  readonly enforcementGeneration: number
}

export interface RedeemedEnforcedSignIn {
  readonly passkeyId: string
  readonly principalId: string
  /** Snapshotted `principal_signout_epochs` value captured at `verifyWithWitness`. */
  readonly principalSignoutEpoch: number | null
  readonly ceremonyId: string
  readonly deviceId: string
  readonly uiDeviceId: string
  readonly uiDevicePublicKey: string
  readonly uiDeviceKeyAlg: DeviceKeyAlg
  readonly uiBindNonceHash: string
  readonly vaultId: string
  readonly enforcementGeneration: number
  readonly deviceRevocationVersion: number
  readonly globalSignoutEpoch: number
  readonly txBindingHash: string
  readonly relayAuthId: string | null
  readonly vaultBindingId: string | null
}

const stateOf = (row: Row): SignInState =>
  row.code_hash === null || row.passkey_id === null
    ? { _tag: "Pending", expiresAt: row.expires_at }
    : { _tag: "Verified", codeHash: row.code_hash, passkeyId: row.passkey_id, expiresAt: row.expires_at }

export class SignIns extends Context.Service<
  SignIns,
  {
    /** Stores a pending staged-mode sign-in; returns the nonce and the cookie value, in clear, once. */
    readonly start: Effect.Effect<{ readonly nonce: string; readonly cookie: string }>
    /** Stores a pending R21 enforced sign-in bound to `K_ui`/`K_install` and `signin_tx_binding_id`. Returns `None` on duplicate `ceremonyId`. */
    startEnforced(input: {
      readonly ceremonyId: string
      readonly signinTxBindingId: string
      readonly uiBindNonceHash: string
      readonly uiDeviceId: string
      readonly uiDevicePublicKey: string
      readonly uiDeviceKeyAlg: DeviceKeyAlg
      readonly vaultId: string
      readonly enforcementGeneration: number
    }): Effect.Effect<Option.Option<{ readonly nonce: string; readonly cookie: string; readonly expiresAtMs: number }>>
    /** Whether the nonce names a pending sign-in. */
    pending(nonce: string): Effect.Effect<boolean>
    /** Returns the pending R21 enforced sign-in metadata for `nonce`, if present and pending. */
    pendingEnforced(nonce: string): Effect.Effect<Option.Option<PendingEnforcedSignIn>>
    /** Moves the sign-in to verified by `passkeyId` and returns its code; none when it is no longer pending. */
    verify(
      nonceHash: string,
      passkeyId: string,
      enforced?: {
        readonly deviceId: string
        readonly deviceRevocationVersion: number
        readonly globalSignoutEpoch: number
        readonly relayAuthId?: string | null
        readonly vaultBindingId?: string | null
      },
    ): Effect.Effect<Option.Option<string>>
    /**
     * Atomically verifies the pending sign-in row and returns `{ code, ceremonyId, txBindingHash }`
     * directly from the verified stored `signins` transaction row for Step 3 witness signing.
     */
    verifyWithWitness(
      nonceHash: string,
      passkeyId: string,
      enforced?: {
        readonly deviceId: string
        readonly deviceRevocationVersion: number
        readonly globalSignoutEpoch: number
        readonly relayAuthId?: string | null
        readonly vaultBindingId?: string | null
        readonly principalId?: string | undefined
      },
      principalId?: string,
    ): Effect.Effect<Option.Option<VerifiedSignInWitness>>
    /** Ends the staged sign-in the code and cookie both name and returns its passkey; none for anything else. */
    redeem(code: string, cookie: string): Effect.Effect<Option.Option<string>>
    /** Ends the staged sign-in and returns its passkey, bound principal id, and snapshotted principal sign-out epoch. */
    redeemWithPrincipal(
      code: string,
      cookie: string,
    ): Effect.Effect<Option.Option<{ readonly passkeyId: string; readonly principalId: string; readonly principalSignoutEpoch: number | null }>>
    /**
     * Verifies an enforced sign-in row without deleting it so transient Class 2 `503`
     * retries within TTL resume the same durable `pending_commits` row. Any mismatch,
     * wrong cookie, wrong ceremony, or expiry burns the code immediately!
     */
    peekEnforced(input: {
      readonly code: string
      readonly ceremonyId: string
      readonly cookie: string
    }): Effect.Effect<Option.Option<RedeemedEnforcedSignIn>>
    /** Permanently deletes an enforced sign-in row by `code` (on stolen-code refusal or terminal completion/refusal). */
    burnEnforced(code: string): Effect.Effect<void>
    /**
     * Atomically verifies & burns an enforced sign-in row by `code`, `ceremonyId`, and `cookie`.
     * Any mismatch or expiry burns the row so a stolen code cannot be reused.
     */
    redeemEnforced(input: {
      readonly code: string
      readonly ceremonyId: string
      readonly cookie: string
    }): Effect.Effect<Option.Option<RedeemedEnforcedSignIn>>
  }
>()("@scro/web/server/signin/SignIns") {
  static readonly layer = Layer.effect(
    SignIns,
    Effect.gen(function* () {
      const sql = yield* SqlClient.SqlClient
      const byNonce = SqlSchema.findOneOption({
        Request: Schema.String,
        Result: Row,
        execute: (nonceHash) => sql`SELECT * FROM signins WHERE nonce_hash = ${nonceHash}`,
      })
      const byCode = SqlSchema.findOneOption({
        Request: Schema.String,
        Result: Row,
        execute: (codeHash) => sql`SELECT * FROM signins WHERE code_hash = ${codeHash}`,
      })
      return SignIns.of({
        start: Effect.gen(function* () {
          const nonce = yield* randomBase64Url(16)
          const cookie = yield* randomBase64Url(32)
          const now = yield* Clock.currentTimeMillis
          yield* sql`DELETE FROM signins WHERE expires_at <= ${now}`
          yield* sql`INSERT INTO signins ${sql.insert({
            nonce_hash: sha256Base64Url(nonce),
            cookie_hash: sha256Base64Url(cookie),
            expires_at: now + signInTtlMillis,
          })}`
          return { nonce, cookie }
        }).pipe(Effect.orDie),

        startEnforced: (input) =>
          Effect.gen(function* () {
            const nonce = yield* randomBase64Url(16)
            const cookieSecret = yield* randomBase64Url(32)
            // Bind HttpOnly cookie to both the random 32B secret and `signin_tx_binding_id`, storing only hashes in SQLite.
            const cookie = `${cookieSecret}.${input.signinTxBindingId}`
            const now = yield* Clock.currentTimeMillis
            const expiresAtMs = now + signInTtlMillis
            yield* sql`DELETE FROM signins WHERE expires_at <= ${now}`
            const existing = yield* sql`SELECT 1 FROM signins WHERE ceremony_id = ${input.ceremonyId} LIMIT 1`
            if (existing.length > 0) {
              return Option.none<{ readonly nonce: string; readonly cookie: string; readonly expiresAtMs: number }>()
            }
            yield* sql`INSERT INTO signins ${sql.insert({
              nonce_hash: sha256Base64Url(nonce),
              cookie_hash: sha256Base64Url(cookie),
              expires_at: expiresAtMs,
              ceremony_id: input.ceremonyId,
              tx_binding_hash: sha256Base64Url(input.signinTxBindingId),
              ui_bind_nonce_hash: input.uiBindNonceHash,
              ui_device_id: input.uiDeviceId,
              ui_device_public_key: input.uiDevicePublicKey,
              ui_device_key_alg: input.uiDeviceKeyAlg,
              vault_id: input.vaultId,
              enforcement_generation: input.enforcementGeneration,
            })}`
            return Option.some({ nonce, cookie, expiresAtMs })
          }).pipe(
            sql.withTransaction,
            Effect.catchTag("SqlError", () =>
              Effect.succeed(Option.none<{ readonly nonce: string; readonly cookie: string; readonly expiresAtMs: number }>()),
            ),
          ),

        pending: (nonce) =>
          Effect.gen(function* () {
            const now = yield* Clock.currentTimeMillis
            const row = yield* byNonce(sha256Base64Url(nonce))
            return Option.isSome(row) && stateOf(row.value)._tag === "Pending" && row.value.expires_at > now
          }).pipe(Effect.orDie),

        pendingEnforced: (nonce) =>
          Effect.gen(function* () {
            const now = yield* Clock.currentTimeMillis
            const row = yield* byNonce(sha256Base64Url(nonce))
            if (
              Option.isNone(row) ||
              stateOf(row.value)._tag !== "Pending" ||
              row.value.expires_at <= now ||
              row.value.ceremony_id === null ||
              row.value.ui_device_id === null
            ) {
              return Option.none<PendingEnforcedSignIn>()
            }
            return Option.some<PendingEnforcedSignIn>({
              ceremonyId: row.value.ceremony_id,
              uiDeviceId: row.value.ui_device_id,
              uiBindNonceHash: row.value.ui_bind_nonce_hash ?? "",
              enforcementGeneration: row.value.enforcement_generation,
            })
          }).pipe(Effect.orDie),

        verifyWithWitness: (nonceHash, passkeyId, enforced, explicitPrincipalId) =>
          Effect.gen(function* () {
            const now = yield* Clock.currentTimeMillis
            const row = yield* byNonce(nonceHash)
            if (Option.isNone(row)) return Option.none<VerifiedSignInWitness>()
            const code = yield* randomBase64Url(16)
            const codeHash = sha256Base64Url(code)
            const next = signInTransition(stateOf(row.value), { _tag: "Verify", codeHash, passkeyId, at: now })
            if (Option.isNone(next) || next.value === "redeemed" || next.value._tag !== "Verified") {
              return Option.none<VerifiedSignInWitness>()
            }
            const principalId = effectivePrincipalId(explicitPrincipalId ?? enforced?.principalId)
            const updatedRows =
              enforced === undefined
                ? yield* sql`UPDATE signins
                    SET code_hash = ${codeHash},
                        passkey_id = ${passkeyId},
                        principal_id = ${principalId},
                        principal_signout_epoch = COALESCE((SELECT epoch FROM principal_signout_epochs WHERE principal_id = ${principalId}), 0),
                        expires_at = ${next.value.expiresAt}
                    WHERE nonce_hash = ${nonceHash} AND code_hash IS NULL RETURNING ceremony_id, tx_binding_hash`
                : yield* sql`UPDATE signins
                    SET code_hash = ${codeHash},
                        passkey_id = ${passkeyId},
                        principal_id = ${principalId},
                        principal_signout_epoch = COALESCE((SELECT epoch FROM principal_signout_epochs WHERE principal_id = ${principalId}), 0),
                        expires_at = ${next.value.expiresAt},
                        device_id = ${enforced.deviceId},
                        device_revocation_version = ${enforced.deviceRevocationVersion},
                        global_signout_epoch = ${enforced.globalSignoutEpoch},
                        relay_auth_id = ${enforced.relayAuthId ?? null},
                        vault_binding_id = ${enforced.vaultBindingId ?? null}
                    WHERE nonce_hash = ${nonceHash} AND code_hash IS NULL RETURNING ceremony_id, tx_binding_hash`
            const decoded = yield* Schema.decodeUnknownEffect(
              Schema.Array(
                Schema.Struct({
                  ceremony_id: Schema.NullOr(Schema.String),
                  tx_binding_hash: Schema.NullOr(Schema.String),
                }),
              ),
            )(updatedRows)
            const stored = decoded[0]
            return stored === undefined
              ? Option.none<VerifiedSignInWitness>()
              : Option.some<VerifiedSignInWitness>({
                  code,
                  ceremonyId: stored.ceremony_id,
                  txBindingHash: stored.tx_binding_hash,
                })
          }).pipe(Effect.orDie),

        verify: (nonceHash, passkeyId, enforced) =>
          Effect.gen(function* () {
            const now = yield* Clock.currentTimeMillis
            const row = yield* byNonce(nonceHash)
            if (Option.isNone(row)) return Option.none<string>()
            const code = yield* randomBase64Url(16)
            const codeHash = sha256Base64Url(code)
            const next = signInTransition(stateOf(row.value), { _tag: "Verify", codeHash, passkeyId, at: now })
            if (Option.isNone(next) || next.value === "redeemed" || next.value._tag !== "Verified") return Option.none<string>()
            const updated =
              enforced === undefined
                ? yield* sql`UPDATE signins
                    SET code_hash = ${codeHash},
                        passkey_id = ${passkeyId},
                        principal_signout_epoch = COALESCE((SELECT epoch FROM principal_signout_epochs WHERE principal_id = signins.principal_id), 0),
                        expires_at = ${next.value.expiresAt}
                    WHERE nonce_hash = ${nonceHash} AND code_hash IS NULL RETURNING nonce_hash`
                : yield* sql`UPDATE signins
                    SET code_hash = ${codeHash},
                        passkey_id = ${passkeyId},
                        principal_signout_epoch = COALESCE((SELECT epoch FROM principal_signout_epochs WHERE principal_id = signins.principal_id), 0),
                        expires_at = ${next.value.expiresAt},
                        device_id = ${enforced.deviceId},
                        device_revocation_version = ${enforced.deviceRevocationVersion},
                        global_signout_epoch = ${enforced.globalSignoutEpoch},
                        relay_auth_id = ${enforced.relayAuthId ?? null},
                        vault_binding_id = ${enforced.vaultBindingId ?? null}
                    WHERE nonce_hash = ${nonceHash} AND code_hash IS NULL RETURNING nonce_hash`
            return updated.length === 1 ? Option.some(code) : Option.none<string>()
          }).pipe(Effect.orDie),

        redeem: (code, cookie) =>
          Effect.gen(function* () {
            const now = yield* Clock.currentTimeMillis
            const row = yield* byCode(sha256Base64Url(code))
            if (Option.isNone(row)) return Option.none<string>()
            // A wrong cookie burns the code too: a code carried to another browser signs nobody in.
            const deleted = yield* sql`DELETE FROM signins WHERE nonce_hash = ${row.value.nonce_hash} RETURNING nonce_hash`
            if (deleted.length !== 1 || row.value.cookie_hash !== sha256Base64Url(cookie)) return Option.none<string>()
            const state = stateOf(row.value)
            const next = signInTransition(state, { _tag: "Redeem", at: now })
            return Option.isSome(next) && state._tag === "Verified" ? Option.some(state.passkeyId) : Option.none<string>()
          }).pipe(Effect.orDie),

        redeemWithPrincipal: (code, cookie) =>
          Effect.gen(function* () {
            const now = yield* Clock.currentTimeMillis
            const row = yield* byCode(sha256Base64Url(code))
            if (Option.isNone(row)) {
              return Option.none<{ readonly passkeyId: string; readonly principalId: string; readonly principalSignoutEpoch: number | null }>()
            }
            const deleted = yield* sql`DELETE FROM signins WHERE nonce_hash = ${row.value.nonce_hash} RETURNING nonce_hash`
            if (deleted.length !== 1 || row.value.cookie_hash !== sha256Base64Url(cookie)) {
              return Option.none<{ readonly passkeyId: string; readonly principalId: string; readonly principalSignoutEpoch: number | null }>()
            }
            const state = stateOf(row.value)
            const next = signInTransition(state, { _tag: "Redeem", at: now })
            return Option.isSome(next) && state._tag === "Verified"
              ? Option.some({
                  passkeyId: state.passkeyId,
                  principalId: effectivePrincipalId(row.value.principal_id),
                  principalSignoutEpoch: row.value.principal_signout_epoch,
                })
              : Option.none<{ readonly passkeyId: string; readonly principalId: string; readonly principalSignoutEpoch: number | null }>()
          }).pipe(Effect.orDie),

        peekEnforced: ({ code, ceremonyId, cookie }) =>
          Effect.gen(function* () {
            const now = yield* Clock.currentTimeMillis
            const row = yield* byCode(sha256Base64Url(code))
            if (Option.isNone(row)) return Option.none<RedeemedEnforcedSignIn>()
            const r = row.value
            const state = stateOf(r)
            const next = signInTransition(state, { _tag: "Redeem", at: now })
            if (
              r.cookie_hash !== sha256Base64Url(cookie) ||
              r.ceremony_id !== ceremonyId ||
              Option.isNone(next) ||
              state._tag !== "Verified" ||
              r.device_id === null ||
              r.ui_device_id === null ||
              r.ui_device_public_key === null ||
              (r.ui_device_key_alg !== "ES384" && r.ui_device_key_alg !== "ES256") ||
              r.vault_id === null ||
              r.tx_binding_hash === null
            ) {
              // Wrong cookie, wrong ceremony, or expired: burn the code immediately so a stolen code cannot be reused.
              yield* sql`DELETE FROM signins WHERE nonce_hash = ${r.nonce_hash}`
              return Option.none<RedeemedEnforcedSignIn>()
            }
            return Option.some<RedeemedEnforcedSignIn>({
              passkeyId: state.passkeyId,
              principalId: effectivePrincipalId(r.principal_id),
              principalSignoutEpoch: r.principal_signout_epoch,
              ceremonyId,
              deviceId: r.device_id,
              uiDeviceId: r.ui_device_id,
              uiDevicePublicKey: r.ui_device_public_key,
              uiDeviceKeyAlg: r.ui_device_key_alg,
              uiBindNonceHash: r.ui_bind_nonce_hash ?? "",
              vaultId: r.vault_id,
              enforcementGeneration: r.enforcement_generation,
              deviceRevocationVersion: r.device_revocation_version,
              globalSignoutEpoch: r.global_signout_epoch,
              txBindingHash: r.tx_binding_hash,
              relayAuthId: r.relay_auth_id,
              vaultBindingId: r.vault_binding_id,
            })
          }).pipe(Effect.orDie),

        burnEnforced: (code) =>
          sql`DELETE FROM signins WHERE code_hash = ${sha256Base64Url(code)}`.pipe(Effect.asVoid, Effect.orDie),

        redeemEnforced: ({ code, ceremonyId, cookie }) =>
          Effect.gen(function* () {
            const now = yield* Clock.currentTimeMillis
            const row = yield* byCode(sha256Base64Url(code))
            if (Option.isNone(row)) return Option.none<RedeemedEnforcedSignIn>()
            // Always burn the code on any mismatch, wrong cookie, wrong ceremony, or expiry.
            const deleted = yield* sql`DELETE FROM signins WHERE nonce_hash = ${row.value.nonce_hash} RETURNING nonce_hash`
            if (deleted.length !== 1) return Option.none<RedeemedEnforcedSignIn>()
            const r = row.value
            if (r.cookie_hash !== sha256Base64Url(cookie) || r.ceremony_id !== ceremonyId) {
              return Option.none<RedeemedEnforcedSignIn>()
            }
            const state = stateOf(r)
            const next = signInTransition(state, { _tag: "Redeem", at: now })
            if (Option.isNone(next) || state._tag !== "Verified") return Option.none<RedeemedEnforcedSignIn>()
            if (
              r.device_id === null ||
              r.ui_device_id === null ||
              r.ui_device_public_key === null ||
              (r.ui_device_key_alg !== "ES384" && r.ui_device_key_alg !== "ES256") ||
              r.vault_id === null ||
              r.tx_binding_hash === null
            ) {
              return Option.none<RedeemedEnforcedSignIn>()
            }
            return Option.some<RedeemedEnforcedSignIn>({
              passkeyId: state.passkeyId,
              principalId: effectivePrincipalId(r.principal_id),
              principalSignoutEpoch: r.principal_signout_epoch,
              ceremonyId,
              deviceId: r.device_id,
              uiDeviceId: r.ui_device_id,
              uiDevicePublicKey: r.ui_device_public_key,
              uiDeviceKeyAlg: r.ui_device_key_alg,
              uiBindNonceHash: r.ui_bind_nonce_hash ?? "",
              vaultId: r.vault_id,
              enforcementGeneration: r.enforcement_generation,
              deviceRevocationVersion: r.device_revocation_version,
              globalSignoutEpoch: r.global_signout_epoch,
              txBindingHash: r.tx_binding_hash,
              relayAuthId: r.relay_auth_id,
              vaultBindingId: r.vault_binding_id,
            })
          }).pipe(Effect.orDie),
      })
    }),
  )
}

// The __Host- prefix keeps the cookie to this origin, as the session cookie (`sessions.ts`).
// SameSite=Lax so Chromium/Safari send the cookie on the cross-origin top-level navigation
// returning from vault_origin (§5.1 Step 1); CSRF is blocked by POST + Origin + K_ui proof.
const cookieName = (secure: boolean) => (secure ? "__Host-scro-signin" : "scro-signin")

const signInCookie = (secure: boolean, value: string, maxAgeSeconds: number) =>
  [`${cookieName(secure)}=${value}`, "Path=/", "HttpOnly", "SameSite=Lax", `Max-Age=${maxAgeSeconds}`, ...(secure ? ["Secure"] : [])].join(
    "; ",
  )

const cookieValue = (request: Request, secure: boolean): string | undefined => {
  const name = cookieName(secure)
  for (const part of (request.headers.get("cookie") ?? "").split(";")) {
    const trimmed = part.trim()
    const eq = trimmed.indexOf("=")
    if (eq <= 0) continue
    const key = trimmed.slice(0, eq)
    const value = trimmed.slice(eq + 1)
    if (key === name && value) return value
  }
  return undefined
}

const Empty = Schema.Struct({})

const readOriginCheckedRawBody = (request: Request) =>
  Effect.gen(function* () {
    const config = yield* WebConfig
    if (request.headers.get("origin") !== config.origin) {
      return yield* new ApiError({ status: 403, message: "Cross-origin request refused" })
    }
    if (!request.headers.get("content-type")?.startsWith("application/json")) {
      return yield* new ApiError({ status: 415, message: "Send application/json" })
    }
    if (Number(request.headers.get("content-length") ?? 0) > 64 * 1024) {
      return yield* new ApiError({ status: 413, message: "Request body too large" })
    }
    const bytes = yield* Effect.tryPromise({
      try: () => readAtMost(request.body, 64 * 1024),
      catch: () => new ApiError({ status: 400, message: "Unreadable request body" }),
    })
    if (bytes === undefined) {
      return yield* new ApiError({ status: 413, message: "Request body too large" })
    }
    return bytes
  })

/** POST /api/signin/start: staged empty-body sign-in OR enforced R21 Type D (`signin_start_v1`) sign-in (§5.1). */
export const startSignIn = (request: Request) =>
  respond(
    Effect.gen(function* () {
      const rawBytes = yield* readOriginCheckedRawBody(request)
      const rawText = new TextDecoder().decode(rawBytes)
      const config = yield* WebConfig
      if (config.vaultUrl === undefined || config.vault === undefined) {
        return yield* new ApiError({ status: 503, message: "Set SCRO_GATE_VAULT_URL: the vault page signs you in." })
      }
      const meta = yield* readLocalMeta
      if (meta.enforcementMode === "fenced" || meta.enforcementMode === "reset_pending") {
        return yield* new ApiError({ status: 503, message: `Gate is ${meta.enforcementMode}; sign-in is closed.` })
      }
      if (meta.enforcementMode === "uninitialized") {
        return yield* new ApiError({ status: 503, message: "Vault is not set up yet." })
      }

      // Staged mode (gen === 0): cookie-free mode strictly requires R21 enforced mode.
      if (meta.enforcementGeneration < 1) {
        if (config.cookieFreeSession) {
          return yield* new ApiError({
            status: 403,
            message: "cookie_free_requires_enforced: cookie-free sign-in requires R21 enforced mode.",
          })
        }
        const parsed = yield* Effect.try({
          try: (): unknown => JSON.parse(rawText),
          catch: () => new ApiError({ status: 400, message: "Request body is not JSON" }),
        })
        yield* Schema.decodeUnknownEffect(Empty)(parsed).pipe(
          Effect.mapError(() => new ApiError({ status: 400, message: "Invalid request body" })),
        )
        const { nonce, cookie } = yield* (yield* SignIns).start
        return Response.json(
          { nonce, vaultUrl: config.vaultUrl },
          {
            headers: {
              "set-cookie": signInCookie(config.secureCookies, cookie, signInTtlMillis / 1000),
              "cache-control": "no-store",
              pragma: "no-cache",
            },
          },
        )
      }

      // Enforced mode (gen >= 1): require Type D (signin_start_v1) proof over K_ui / K_install!
      const fenceOpt = yield* Effect.serviceOption(GateFence)
      const seamSecretValue = config.seamSecret === undefined ? "" : Redacted.value(config.seamSecret)
      if (Option.isNone(fenceOpt) || meta.vaultId === null || seamSecretValue.length === 0) {
        return yield* new ApiError({ status: 503, message: "Device authority fence is unavailable." })
      }
      const fence = fenceOpt.value
      const body = parseSignInStartV1Body(rawText)
      if (body === undefined) {
        return yield* new ApiError({ status: 400, message: "Invalid signin_start_v1 request body." })
      }
      const nowMs = yield* Clock.currentTimeMillis
      if (!isTimestampWithinWindow(body.timestamp_s, nowMs)) {
        return yield* new ApiError({ status: 401, message: "proof_expired: sign-in start timestamp outside ±60s window." })
      }
      const uiDeviceId = deviceIdFromPublicKey(body.alg, body.ui_device_public_key)
      if (uiDeviceId === undefined) {
        return yield* new ApiError({ status: 400, message: "Invalid UI device public key." })
      }
      if (fence.replayCache.has(uiDeviceId, "gate.signin_start", body.client_nonce, nowMs)) {
        return yield* new ApiError({ status: 401, message: "proof_replayed: client_nonce already used." })
      }
      const msg3 = buildMessage3({
        alg: body.alg,
        uiOrigin: config.origin,
        vaultOrigin: config.vault.origin,
        ceremonyId: body.ceremony_id,
        signinTxBindingId: body.signin_tx_binding_id,
        uiBindNonceHash: body.ui_bind_nonce_hash,
        uiDeviceId,
        timestampS: body.timestamp_s,
        clientNonce: body.client_nonce,
      })
      if (!verifyDeviceSignature(body.alg, body.ui_device_public_key, msg3, body.ui_key_proof)) {
        return yield* new ApiError({ status: 403, message: "device_proof_invalid: invalid ui_key_proof signature." })
      }
      if (!fence.replayCache.consume(uiDeviceId, "gate.signin_start", body.client_nonce, nowMs)) {
        return yield* new ApiError({ status: 401, message: "proof_replayed: client_nonce already used." })
      }

      const startedOpt = yield* (yield* SignIns).startEnforced({
        ceremonyId: body.ceremony_id,
        signinTxBindingId: body.signin_tx_binding_id,
        uiBindNonceHash: body.ui_bind_nonce_hash,
        uiDeviceId,
        uiDevicePublicKey: body.ui_device_public_key,
        uiDeviceKeyAlg: body.alg,
        vaultId: meta.vaultId,
        enforcementGeneration: meta.enforcementGeneration,
      })
      if (Option.isNone(startedOpt)) {
        return yield* new ApiError({ status: 409, message: "ceremony_id_duplicate: sign-in ceremony already exists." })
      }
      const { nonce, cookie, expiresAtMs } = startedOpt.value
      const expiresAtS = String(Math.floor(expiresAtMs / 1000))

      const gateCeremonyMac = signGateCeremonyMac(seamSecretValue, {
        ceremony_id: body.ceremony_id,
        expires_at_s: expiresAtS,
        gate_origin: config.origin,
        ui_bind_nonce_hash: body.ui_bind_nonce_hash,
        ui_device_id: uiDeviceId,
        v: 1,
        vault_origin: config.vault.origin,
      })

      const headers = new Headers({
        "cache-control": "no-store",
        pragma: "no-cache",
      })
      if (!config.cookieFreeSession) {
        headers.set("set-cookie", signInCookie(config.secureCookies, cookie, signInTtlMillis / 1000))
      }
      return Response.json(
        {
          ceremony_id: body.ceremony_id,
          nonce,
          gate_ceremony_mac: gateCeremonyMac,
          expires_at_s: expiresAtS,
          vaultUrl: config.vaultUrl,
          vault_id: meta.vaultId,
          enforcement_generation: String(meta.enforcementGeneration),
          ...(config.cookieFreeSession ? { signinToken: cookie } : {}),
        },
        { headers },
      )
    }),
  )

/** POST /api/signin/finish: trades the sign-in code + cookie (+ Type C proof & Class 2 publication when enforced) for a session. */
export const finishSignIn = (request: Request) =>
  respond(
    Effect.gen(function* () {
      const rawBytes = yield* readOriginCheckedRawBody(request)
      const rawText = new TextDecoder().decode(rawBytes)
      const config = yield* WebConfig
      const meta = yield* readLocalMeta

      if (meta.enforcementMode === "fenced" || meta.enforcementMode === "reset_pending") {
        return yield* new ApiError({ status: 503, message: `Gate is ${meta.enforcementMode}; sign-in is closed.` })
      }
      if (meta.enforcementMode === "uninitialized") {
        return yield* new ApiError({ status: 503, message: "Vault is not set up yet." })
      }

      // Staged mode (gen === 0): cookie-free mode strictly requires R21 enforced mode.
      if (meta.enforcementGeneration < 1) {
        if (config.cookieFreeSession) {
          return yield* new ApiError({
            status: 403,
            message: "cookie_free_requires_enforced: cookie-free sign-in requires R21 enforced mode.",
          })
        }
        const parsed = yield* Effect.try({
          try: (): unknown => JSON.parse(rawText),
          catch: () => new ApiError({ status: 400, message: "Request body is not JSON" }),
        })
        const body = yield* Schema.decodeUnknownEffect(Schema.Struct({ code: Id128 }))(parsed).pipe(
          Effect.mapError(() => new ApiError({ status: 400, message: "Invalid request body" })),
        )
        const cookie = cookieValue(request, config.secureCookies)
        // Without the cookie the code still burns: a code carried to another browser signs nobody in.
        const redeemed = yield* (yield* SignIns).redeemWithPrincipal(body.code, cookie ?? "")
        if (Option.isNone(redeemed)) {
          return yield* new ApiError({ status: 400, message: "This sign-in is used, expired or from another browser. Sign in again." })
        }
        if (redeemed.value.principalSignoutEpoch !== null) {
          const sql = yield* SqlClient.SqlClient
          const epochRows = yield* Schema.decodeUnknownEffect(Schema.Array(Schema.Struct({ epoch: Schema.Number })))(
            yield* sql`SELECT epoch FROM principal_signout_epochs WHERE principal_id = ${redeemed.value.principalId} LIMIT 1`.pipe(Effect.orDie),
          ).pipe(Effect.orDie)
          const liveEpoch = epochRows[0]?.epoch ?? 0
          if (redeemed.value.principalSignoutEpoch < liveEpoch) {
            return yield* new ApiError({ status: 401, message: "signout_epoch_stale: sign-out occurred during sign-in." })
          }
        }
        const token = yield* (yield* Sessions).start(
          redeemed.value.passkeyId,
          redeemed.value.principalId,
          redeemed.value.principalSignoutEpoch ?? undefined,
        )
        const headers = new Headers()
        headers.append("set-cookie", yield* sessionCookie(token))
        headers.append("set-cookie", signInCookie(config.secureCookies, "", 0))
        headers.set("cache-control", "no-store")
        headers.set("pragma", "no-cache")
        return Response.json({ ok: true }, { headers })
      }

      // Enforced R21 (gen >= 1): Type C (gate.signin_finish) + Class 2 publication!
      const fenceOpt = yield* Effect.serviceOption(GateFence)
      const authorityOpt = yield* Effect.serviceOption(DeviceAuthority)
      if (Option.isNone(fenceOpt) || Option.isNone(authorityOpt) || meta.vaultId === null || config.vault === undefined) {
        return yield* new ApiError({ status: 503, message: "Device authority fence is unavailable." })
      }
      const fence = fenceOpt.value

      const obj = parseStrictJsonObject(rawText)
      if (
        obj === undefined ||
        Object.keys(obj).length !== 2 ||
        typeof obj.ceremony_id !== "string" ||
        typeof obj.code !== "string" ||
        !isB16(obj.ceremony_id) ||
        !isB16(obj.code)
      ) {
        return yield* new ApiError({ status: 400, message: "Invalid signin finish body." })
      }
      const ceremonyId = obj.ceremony_id
      const code = obj.code

      const proofHeader = request.headers.get("x-scro-device-proof")
      if (proofHeader === null || proofHeader === "") {
        return yield* new ApiError({ status: 401, message: "device_proof_required: installation proof header is missing." })
      }
      const proof = parseHttpV1ProofHeader(proofHeader)
      if (proof === undefined || proof.purpose !== "gate.signin_finish") {
        return yield* new ApiError({ status: 403, message: "device_proof_invalid: invalid gate.signin_finish proof." })
      }
      const nowMs = yield* Clock.currentTimeMillis
      if (!isTimestampWithinWindow(proof.timestamp_s, nowMs)) {
        return yield* new ApiError({ status: 401, message: "proof_expired: request proof timestamp outside ±60s window." })
      }

      const cookie = config.cookieFreeSession
        ? (request.headers.get("x-scro-signin")?.trim() ?? "")
        : (cookieValue(request, config.secureCookies) ?? "")
      const dotIdx = cookie.indexOf(".")
      const signinTxBindingId = dotIdx > 0 ? cookie.slice(dotIdx + 1) : ""

      const signIns = yield* SignIns
      // Verify code + cookie + ceremony without deleting yet so transient 503 retries resume durably;
      // any mismatch/expiry burns the code immediately inside peekEnforced.
      const redeemedOpt = yield* signIns.peekEnforced({ code, ceremonyId, cookie })
      if (Option.isNone(redeemedOpt)) {
        return yield* new ApiError({ status: 400, message: "This sign-in is used, expired or from another browser. Sign in again." })
      }
      const redeemed = redeemedOpt.value

      if (
        redeemed.vaultId !== meta.vaultId ||
        redeemed.enforcementGeneration !== meta.enforcementGeneration
      ) {
        yield* signIns.burnEnforced(code)
        return yield* new ApiError({ status: 409, message: "enforcement_generation_mismatch" })
      }

      // Verify ALL proof fields & ECDSA signature BEFORE consuming request_nonce or burning the sign-in row (GS-B5):
      // a forged/mismatched proof from a caller without K_ui MUST NOT DoS/burn the legitimate sign-in exchange!
      if (proof.enforcement_generation !== String(meta.enforcementGeneration)) {
        return yield* new ApiError({ status: 409, message: "enforcement_generation_mismatch" })
      }
      if (proof.alg !== redeemed.uiDeviceKeyAlg) {
        return yield* new ApiError({ status: 403, message: "device_proof_invalid: signing algorithm mismatch." })
      }
      if (redeemed.uiDeviceKeyAlg === "ES384") {
        // Frozen v12 browser ES384 gate.signin_finish placeholders are strictly separate from live
        // commit authority counters (`redeemed.deviceRevocationVersion` / `redeemed.globalSignoutEpoch`).
        if (
          proof.device_id !== null ||
          proof.device_revocation_version !== "0" ||
          proof.global_signout_epoch !== "0"
        ) {
          return yield* new ApiError({
            status: 403,
            message: "device_proof_invalid: browser ES384 gate.signin_finish requires device_id null and zero counters.",
          })
        }
      } else {
        // Native ES256 gate.signin_finish requires bound non-null device_id and nonzero live counters;
        // never accept the browser zero-counter placeholder tuple from ES256.
        if (
          proof.device_id === null ||
          proof.device_id !== redeemed.deviceId ||
          redeemed.deviceRevocationVersion < 1 ||
          redeemed.globalSignoutEpoch < 1 ||
          proof.device_revocation_version !== String(redeemed.deviceRevocationVersion) ||
          proof.global_signout_epoch !== String(redeemed.globalSignoutEpoch)
        ) {
          return yield* new ApiError({
            status: 403,
            message: "device_proof_invalid: native ES256 gate.signin_finish requires bound nonzero device_id and counters.",
          })
        }
      }
      if (sha256Base64Url(signinTxBindingId) !== redeemed.txBindingHash) {
        return yield* new ApiError({ status: 403, message: "device_proof_invalid: transaction binding mismatch." })
      }

      const expectedHandoff = handoffBindingId(ceremonyId, sha256Base64Url(code), signinTxBindingId)
      if (proof.session_binding_id !== expectedHandoff || proof.key_id !== redeemed.uiDeviceId) {
        return yield* new ApiError({ status: 403, message: "device_proof_invalid: handoff binding or key_id mismatch." })
      }
      if (fence.replayCache.has(proof.key_id, proof.purpose, proof.request_nonce, nowMs)) {
        return yield* new ApiError({ status: 401, message: "proof_replayed: request nonce already used." })
      }

      const bodySha256 = sha256Hex(rawBytes)
      const requestPathAndQuery = rawPathAndQuery(request.url)
      const requestDigest = httpRequestDigest("POST", requestPathAndQuery, bodySha256)
      const msg2 = buildMessage2({
        alg: proof.alg,
        purpose: "gate.signin_finish",
        origin: config.origin,
        peerOrigin: config.vault.origin,
        vaultId: meta.vaultId,
        enforcementGeneration: proof.enforcement_generation,
        deviceRevocationVersion: proof.device_revocation_version,
        globalSignoutEpoch: proof.global_signout_epoch,
        sessionBindingId: expectedHandoff,
        requestDigest,
        keyId: proof.key_id,
        timestampS: proof.timestamp_s,
        requestNonce: proof.request_nonce,
      })
      if (!verifyDeviceSignature(proof.alg, redeemed.uiDevicePublicKey, msg2, proof.signature)) {
        return yield* new ApiError({ status: 403, message: "device_proof_invalid: signature verification failed." })
      }
      if (!fence.replayCache.consume(proof.key_id, proof.purpose, proof.request_nonce, nowMs)) {
        return yield* new ApiError({ status: 401, message: "proof_replayed: request nonce already used." })
      }

      // Check local revocation and global_signout_epoch before entering Class 2 publication (GS-B5).
      if (yield* fence.isDeviceRevoked(redeemed.deviceId)) {
        yield* signIns.burnEnforced(code)
        return yield* new ApiError({ status: 409, message: "device_revoked: installation was revoked before sign-in completed." })
      }
      if (redeemed.globalSignoutEpoch < meta.globalSignoutEpoch) {
        yield* signIns.burnEnforced(code)
        return yield* new ApiError({ status: 401, message: "signout_epoch_stale: global sign-out occurred during sign-in." })
      }
      if (redeemed.principalSignoutEpoch !== null) {
        const sql = yield* SqlClient.SqlClient
        const epochRows = yield* Schema.decodeUnknownEffect(Schema.Array(Schema.Struct({ epoch: Schema.Number })))(
          yield* sql`SELECT epoch FROM principal_signout_epochs WHERE principal_id = ${redeemed.principalId} LIMIT 1`.pipe(Effect.orDie),
        ).pipe(Effect.orDie)
        const liveEpoch = epochRows[0]?.epoch ?? 0
        if (redeemed.principalSignoutEpoch < liveEpoch) {
          yield* signIns.burnEnforced(code)
          return yield* new ApiError({ status: 401, message: "signout_epoch_stale: principal sign-out occurred during sign-in." })
        }
      }

      // Derive deterministic durable session token & commit ids from the high-entropy ephemeral
      // (code, __Host-scro-signin cookie, ceremonyId) under gateSessionKey so ZERO plaintext token
      // is persisted in SQLite while legitimate transient-503 / lost-reply retries resume the exact
      // pending_commits row and staged session!
      const sessionKey = yield* resolveGateSessionKey
      const derive = (label: string, bytes: number, ...parts: ReadonlyArray<string>): string =>
        createHmac("sha256", sessionKey)
          .update([label, ...parts].join("\0"), "utf8")
          .digest()
          .subarray(0, bytes)
          .toString("base64url")

      const token = derive("scro/v1/signin-session-token", 32, ceremonyId, code, cookie)
      const sessionHash = sha256Base64Url(token)
      const gateBindingId = derive("scro/v1/signin-binding-id", 16, ceremonyId, code, cookie)
      const commitId = derive("scro/v1/signin-commit-id", 16, ceremonyId, code)
      const authId = redeemed.relayAuthId ?? derive("scro/v1/signin-auth-id", 16, ceremonyId, code)
      const sessions = yield* Sessions

      const sessionBinding: SessionBindingView = {
        gate_binding_id: gateBindingId,
        vault_id: meta.vaultId,
        device_id: redeemed.deviceId,
        ui_device_id: redeemed.uiDeviceId,
        enforcement_generation: String(meta.enforcementGeneration),
        device_revocation_version: String(redeemed.deviceRevocationVersion),
        global_signout_epoch: String(redeemed.globalSignoutEpoch),
      }
      const effectDigest = signinFinishEffectDigest({
        device_id: redeemed.deviceId,
        gate_binding_id: gateBindingId,
        passkey_id: redeemed.passkeyId,
        session_hash: sessionHash,
        ui_device_id: redeemed.uiDeviceId,
      })
      const resultSha256 = signinFinishResultSha256(sessionBinding)
      const payloadJson = Result.getOrThrow(
        canonicalJson({
          device_id: redeemed.deviceId,
          device_revocation_version: String(redeemed.deviceRevocationVersion),
          gate_binding_id: gateBindingId,
          global_signout_epoch: String(redeemed.globalSignoutEpoch),
          op_kind: "signin.finish",
          passkey_id: redeemed.passkeyId,
          ...(redeemed.principalId === defaultPrincipalId ? {} : { principal_id: redeemed.principalId }),
          ...(redeemed.principalSignoutEpoch === null
            ? {}
            : { principal_signout_epoch: String(redeemed.principalSignoutEpoch) }),
          session_hash: sessionHash,
          ui_device_id: redeemed.uiDeviceId,
        }),
      )

      const publishedBinding = yield* fence
        .executeClass2Commit({
          commitId,
          targetScope: `signin:${ceremonyId}`,
          opKind: "signin.finish",
          purpose: "gate.signin_finish",
          relayName: null,
          authId,
          bodySha256,
          payloadJson,
          effectDigest,
          resultSha256,
          deviceId: redeemed.deviceId,
          deviceRevocationVersion: String(redeemed.deviceRevocationVersion),
          globalSignoutEpoch: String(redeemed.globalSignoutEpoch),
          passkeyId: redeemed.passkeyId,
          ceremonyId,
          vaultBindingId: redeemed.vaultBindingId,
          sessionBindingId: gateBindingId,
          sessionHash,
          uiDeviceId: redeemed.uiDeviceId,
          uiDevicePublicKey: redeemed.uiDevicePublicKey,
          uiBindNonceHash: redeemed.uiBindNonceHash === "" ? null : redeemed.uiBindNonceHash,
          proofHeader,
          signinTxBindingId,
          handoffBindingId: expectedHandoff,
          requestBody: rawText,
          requestMethod: "POST",
          requestPathAndQuery,
          verifyLocalRowStillActive: sessions.isPublishedActive(sessionHash),
          deactivateLocalRow: Effect.gen(function* () {
            yield* sessions.end(sessionHash)
            yield* signIns.burnEnforced(code)
          }),
          stageRow: (stagedRowId) =>
            sessions.stageEnforced({
              tokenHash: sessionHash,
              passkeyId: redeemed.passkeyId,
              principalId: redeemed.principalId,
              ...(redeemed.principalSignoutEpoch === null
                ? {}
                : { principalSignoutEpoch: redeemed.principalSignoutEpoch }),
              deviceId: redeemed.deviceId,
              uiDeviceId: redeemed.uiDeviceId,
              bindingId: gateBindingId,
              enforcementGeneration: meta.enforcementGeneration,
              deviceRevocationVersion: redeemed.deviceRevocationVersion,
              globalSignoutEpoch: redeemed.globalSignoutEpoch,
              stagedRowId,
            }),
          activateStagedRow: (stagedRowId) => sessions.activateStaged(stagedRowId),
          deleteStagedRow: (stagedRowId) => sessions.deleteStaged(stagedRowId),
          result: sessionBinding,
          serializeResult: (binding) => JSON.stringify({ ok: true, sessionBinding: binding }),
        })
        .pipe(
          Effect.catchTag("FenceError", (err) =>
            Effect.gen(function* () {
              // Burn the code on terminal 4xx refusal, except mismatch/in-flight conflicts where
              // a different retry body must not alter or burn the original prepared sign-in!
              if (
                err.status >= 400 &&
                err.status < 500 &&
                err.code !== "prepared_commit_mismatch" &&
                err.code !== "commit_in_flight"
              ) {
                yield* signIns.burnEnforced(code)
              }
              return yield* new ApiError({ status: err.status, message: `${err.code}: ${err.message}` })
            }),
          ),
        )

      // ONLY AFTER Tx #3a commits: emit signed v2 session token (via JSON in cookie-free mode, else Set-Cookie)!
      const sessionToken = yield* sessionTokenValueV2({
        token,
        deviceId: publishedBinding.device_id,
        enforcementGeneration: publishedBinding.enforcement_generation,
        deviceRevocationVersion: publishedBinding.device_revocation_version,
        globalSignoutEpoch: publishedBinding.global_signout_epoch,
        gateBindingId: publishedBinding.gate_binding_id,
      })
      const headers = new Headers()
      headers.set("cache-control", "no-store")
      headers.set("pragma", "no-cache")
      if (config.cookieFreeSession) {
        return Response.json({ ok: true, sessionBinding: publishedBinding, sessionToken }, { headers })
      }
      headers.append("set-cookie", yield* sessionCookie(sessionToken))
      headers.append("set-cookie", signInCookie(config.secureCookies, "", 0))
      return Response.json({ ok: true, sessionBinding: publishedBinding }, { headers })
    }),
  )

const SignInCeremony = Schema.fromJsonString(
  Schema.Struct({
    nonceHash: Schema.String,
    change: Schema.String,
    enforcedCeremonyId: Schema.optional(Schema.String),
  }),
)

export const signInBegin = vaultCall(Schema.Struct({ nonce: Id128 }), ({ nonce }) =>
  Effect.gen(function* () {
    const signIns = yield* SignIns
    if (!(yield* signIns.pending(nonce))) {
      return yield* vaultError("not_found", "This sign-in is used or older than 5 minutes. Start again from the scro page.")
    }
    const config = yield* WebConfig
    const meta = yield* readLocalMeta
    const enforced = yield* signIns.pendingEnforced(nonce)
    // Never fall back to a legacy 3-field staged ceremony once known-device enforcement is active (GS-B5).
    if (meta.enforcementGeneration >= 1 && Option.isNone(enforced)) {
      return yield* vaultError(
        "not_pending",
        "This sign-in ceremony was started before known-device enforcement. Start again from the scro page.",
      )
    }
    const { change, nonce: challengeNonce } = yield* signableChange((n) =>
      Option.isSome(enforced)
        ? {
            kind: "ui.session",
            ceremonyId: enforced.value.ceremonyId,
            uiDeviceId: enforced.value.uiDeviceId,
            uiBindNonceHash: enforced.value.uiBindNonceHash,
            enforcementGeneration: String(enforced.value.enforcementGeneration),
            nonce: n,
            origin: config.origin,
          }
        : { kind: "ui.session", nonce: n, origin: config.origin },
    )
    const model: SignInModel = {
      v: renderModelVersion,
      gate: null,
      ceremony: "ui.session",
      signed: { change, nonce: challengeNonce },
      view: signInView,
      context: [contextLine("Session", "The session reads and narrows access. Every approval still takes its own tap.", "info")],
    }
    yield* checkedModel(model)
    const ceremonyId = yield* (yield* Ceremonies).begin({
      ...(Option.isSome(enforced) ? { id: enforced.value.ceremonyId } : {}),
      kind: "signin",
      schema: SignInCeremony,
      data: {
        nonceHash: sha256Base64Url(nonce),
        change,
        ...(Option.isSome(enforced) ? { enforcedCeremonyId: enforced.value.ceremonyId } : {}),
      },
    })
    return { ceremony_id: ceremonyId, model }
  }),
)

const CeremonyPeekRow = Schema.Struct({
  data: Schema.String,
  expires_at: Schema.Number,
})

const maxSafeBigInt = BigInt(Number.MAX_SAFE_INTEGER)
const parseSafeDPlus = (raw: string): number | undefined => {
  if (!isDPlus(raw)) return undefined
  const big = BigInt(raw)
  return big <= maxSafeBigInt ? Number(big) : undefined
}

const SignInFinishBody = Schema.Struct({
  ceremony_id: Id128,
  assertion: VaultAssertion,
  expires_at_s: Schema.optionalKey(Schema.String),
  gate_ceremony_mac: Schema.optionalKey(Schema.String),
  ui_bind_nonce_hash: Schema.optionalKey(Schema.String),
  ui_device_id: Schema.optionalKey(Schema.String),
  ui_device_public_key: Schema.optionalKey(Schema.String),
})

export const signInFinish = vaultCall(SignInFinishBody, (body, ctx) =>
  Effect.gen(function* () {
    const config = yield* WebConfig
    const meta = yield* readLocalMeta
    if (meta.enforcementMode === "fenced" || meta.enforcementMode === "reset_pending" || meta.enforcementMode === "uninitialized") {
      return yield* vaultError("unauthorized", `Gate is in ${meta.enforcementMode} mode.`)
    }

    // Verify RelayAuthContext bindings BEFORE reading or consuming the one-use ceremony (GS-B5)!
    let enforcedAuth:
      | {
          readonly fence: typeof GateFence.Service
          readonly authId: string
          readonly purpose: string
          readonly expiresAtMs: number
          readonly passkeyId: string
          readonly deviceId: string
          readonly deviceRevocationVersion: number
          readonly globalSignoutEpoch: number
          readonly vaultBindingId: string | null
          readonly seamSecret: string
          readonly vaultOrigin: string
        }
      | undefined = undefined

    if (meta.enforcementGeneration >= 1) {
      const fenceOpt = yield* Effect.serviceOption(GateFence)
      const relayOpt = yield* Effect.serviceOption(RelayAuthContext)
      const seamSecret = config.seamSecret === undefined ? "" : Redacted.value(config.seamSecret)
      if (
        Option.isNone(fenceOpt) ||
        Option.isNone(relayOpt) ||
        relayOpt.value.kind !== "device_auth" ||
        meta.vaultId === null ||
        config.vault === undefined ||
        seamSecret.length === 0
      ) {
        return yield* vaultError("unauthorized", "Device-authenticated relay header is required in enforced mode.")
      }
      const auth = relayOpt.value.payload
      const drv = parseSafeDPlus(auth.device_revocation_version)
      const epoch = parseSafeDPlus(auth.global_signout_epoch)
      const expS = parseSafeDPlus(auth.expires_at_s)
      if (
        auth.vault_id !== meta.vaultId ||
        auth.ceremony_id !== body.ceremony_id ||
        auth.body_sha256 !== relayOpt.value.rawBodySha256 ||
        auth.relay_name !== "signin.finish" ||
        auth.purpose !== "relay.finish:signin.finish" ||
        auth.enforcement_generation !== String(meta.enforcementGeneration) ||
        drv === undefined ||
        epoch === undefined ||
        expS === undefined ||
        epoch < meta.globalSignoutEpoch
      ) {
        return yield* vaultError("assertion_refused", "Relay device authorization does not match this sign-in.")
      }
      if (yield* fenceOpt.value.isDeviceRevoked(auth.device_id)) {
        return yield* vaultError("assertion_refused", "Device was revoked before sign-in finished.")
      }
      enforcedAuth = {
        fence: fenceOpt.value,
        authId: auth.auth_id,
        purpose: auth.purpose,
        expiresAtMs: expS * 1000,
        passkeyId: auth.passkey_id,
        deviceId: auth.device_id,
        deviceRevocationVersion: drv,
        globalSignoutEpoch: epoch,
        vaultBindingId: auth.vault_binding_id,
        seamSecret,
        vaultOrigin: config.vault.origin,
      }
    }

    // Read-only ceremony peek so a wrong assertion or wrong passkey_id never burns the ceremony (GS-B5)!
    const sql = yield* SqlClient.SqlClient
    const now = yield* Clock.currentTimeMillis
    const peekRows = yield* Schema.decodeUnknownEffect(Schema.Array(CeremonyPeekRow))(
      yield* sql`SELECT data, expires_at FROM ceremonies WHERE id = ${body.ceremony_id} AND kind = 'signin'`.pipe(
        Effect.orDie,
      ),
    ).pipe(Effect.orDie)
    const peekRow = peekRows[0]
    if (peekRow === undefined || peekRow.expires_at <= now) return yield* ceremonyGone
    const peeked = yield* Schema.decodeEffect(SignInCeremony)(peekRow.data).pipe(Effect.option)
    if (Option.isNone(peeked)) return yield* ceremonyGone

    const signer = yield* verifiedSigner(body.assertion, changeChallenge(peeked.value.change))
    if (enforcedAuth !== undefined && enforcedAuth.passkeyId !== signer.credentialId) {
      return yield* vaultError("assertion_refused", "Relay device authorization passkey does not match signer.")
    }

    // All cryptographic and authorization checks passed: atomically consume ceremony + auth_id + verify sign-in!
    const ceremony = yield* (yield* Ceremonies).take({ id: body.ceremony_id, kind: "signin", schema: SignInCeremony })
    if (Option.isNone(ceremony)) return yield* ceremonyGone
    const { nonceHash, change } = ceremony.value

    let enforcedInfo:
      | {
          readonly deviceId: string
          readonly deviceRevocationVersion: number
          readonly globalSignoutEpoch: number
          readonly relayAuthId: string
          readonly vaultBindingId: string | null
        }
      | undefined = undefined

    if (enforcedAuth !== undefined) {
      yield* enforcedAuth.fence
        .consumeRelayAuth(enforcedAuth.authId, enforcedAuth.purpose, enforcedAuth.expiresAtMs)
        .pipe(Effect.mapError(() => vaultError("not_pending", "Relay authorization was already used.")))
      enforcedInfo = {
        deviceId: enforcedAuth.deviceId,
        deviceRevocationVersion: enforcedAuth.deviceRevocationVersion,
        globalSignoutEpoch: enforcedAuth.globalSignoutEpoch,
        relayAuthId: enforcedAuth.authId,
        vaultBindingId: enforcedAuth.vaultBindingId,
      }
    }

    const signerPrincipalId = effectivePrincipalId(signer.principalId)
    const verified = yield* (yield* SignIns).verifyWithWitness(
      nonceHash,
      signer.credentialId,
      enforcedInfo === undefined ? undefined : { ...enforcedInfo, principalId: signerPrincipalId },
      signerPrincipalId,
    )
    if (Option.isNone(verified)) {
      return yield* vaultError("not_found", "This sign-in is used or older than 5 minutes. Start again from the scro page.")
    }
    if (enforcedAuth !== undefined) {
      if (verified.value.ceremonyId !== body.ceremony_id || verified.value.txBindingHash === null) {
        return yield* vaultError("assertion_refused", "Stored sign-in transaction does not match verified ceremony.")
      }
      // Emit Gate-issued Step 3 transaction witness strictly on the internal /v1/vault/signin.finish seam response.
      const witness = signSigninHandoffWitness(enforcedAuth.seamSecret, {
        auth_id: enforcedAuth.authId,
        ceremony_id: verified.value.ceremonyId,
        code_hash_b32: sha256Base64Url(verified.value.code),
        gate_origin: config.origin,
        signin_tx_binding_hash_b32: verified.value.txBindingHash,
        vault_origin: enforcedAuth.vaultOrigin,
      })
      ctx.responseHeaders.set(SIGNIN_HANDOFF_HEADER, witness)
    }
    yield* (yield* Audit).record({ kind: "session.start", signer, data: { change }, signature: JSON.stringify(body.assertion) })
    return { code: verified.value.code }
  }),
)
