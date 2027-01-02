/**
 * Verifies a passkey assertion from the vault page against the proxy
 * process's passkey list (C2, `proxy/docs/seam.md` §4), as the proxy process
 * checks its own (`proxy/internal/webauthn` `VerifyAssertion`): type,
 * challenge, the vault origin, the RP ID hash of the vault host, user presence
 * and verification, the signature over the listed SPKI, and a sign count that
 * did not go down against the gate's own last-seen value.
 */
import { createHash, verify } from "node:crypto"
import type { PrincipalId, PrincipalRole } from "@scro/core"
import { Clock, Context, Effect, Layer, Option, Schema } from "effect"
import { SqlClient, SqlSchema } from "effect/sql"
import type { AuthenticationResponseJSON } from "../lib/webauthn-json"
import { WebConfig } from "./config"
import { type ProxyPasskey, ProxyPasskeys, type PasskeysUnavailable } from "./proxy-passkeys"
import { Sessions } from "./sessions"

/** The passkey that signed: what the gate keeps with each signature, so it verifies again with no list. */
export interface Signer {
  /** WebAuthn credential id, base64url. */
  readonly credentialId: string
  /** SPKI DER, base64url. */
  readonly publicKey: string
  /** COSE algorithm: -7 ES256, -8 Ed25519. */
  readonly alg: -7 | -8
  readonly kind: ProxyPasskey["kind"]
  /** Optional durable human principal id (defaults to `"owner"` when omitted). */
  readonly principalId?: PrincipalId | undefined
  /** Optional enterprise roles assigned to this principal (defaults to `["owner"]` when omitted). */
  readonly roles?: ReadonlyArray<PrincipalRole> | undefined
  /** Whether the person's iPhone signed, and whether the list names any iPhone; absent when replayed from a stored decision. */
  readonly iphone?: { readonly signed: boolean; readonly paired: boolean } | undefined
}

/** Whether a passkey is one of the person's iPhone. */
const onIphone = (passkey: ProxyPasskey): boolean => passkey.app === true || passkey.ios_device_enrolled === true

/** The signer as the stores keep it beside the assertion. */
export const signerRecord = (signer: Signer): string =>
  JSON.stringify({ credential_id: signer.credentialId, public_key: signer.publicKey, alg: signer.alg })

/** Why an assertion fails. `reason` is for the log and the person; it never holds a key or a secret. */
export class AssertionRefused extends Schema.TaggedError<AssertionRefused>()("AssertionRefused", {
  reason: Schema.String,
}) {}

/**
 * The last sign count the gate saw per credential id. Each process keeps its
 * own and refuses a decrease (`proxy/docs/design/ui-merge.md` §1); the
 * proxy process's ceremonies only move the count up, so this never refuses
 * an honest assertion.
 */
export class SignCounts extends Context.Service<
  SignCounts,
  {
    /** Records `count` for `credentialId`, or returns false when it did not go up (0 after 0 aside). */
    advance(credentialId: string, count: number): Effect.Effect<boolean>
  }
>()("@scro/web/server/assertion/SignCounts") {
  static readonly layer = Layer.effect(
    SignCounts,
    Effect.gen(function* () {
      const sql = yield* SqlClient.SqlClient
      const upsert = SqlSchema.findAll({
        Request: Schema.Struct({ credentialId: Schema.String, count: Schema.Number, now: Schema.Number }),
        Result: Schema.Struct({ credential_id: Schema.String }),
        execute: ({ credentialId, count, now }) =>
          sql`INSERT INTO sign_counts (credential_id, sign_count, seen_at) VALUES (${credentialId}, ${count}, ${now})
              ON CONFLICT (credential_id) DO UPDATE SET sign_count = excluded.sign_count, seen_at = excluded.seen_at
              WHERE NOT ((excluded.sign_count != 0 OR sign_counts.sign_count != 0) AND excluded.sign_count <= sign_counts.sign_count)
              RETURNING credential_id`,
      })
      return SignCounts.of({
        advance: (credentialId, count) =>
          Clock.currentTimeMillis.pipe(
            Effect.flatMap((now) => upsert({ credentialId, count, now })),
            Effect.map((rows) => rows.length === 1),
            Effect.orDie,
          ),
      })
    }),
  )
}

const ClientData = Schema.fromJsonString(
  Schema.Struct({
    type: Schema.String,
    challenge: Schema.String,
    origin: Schema.String,
    crossOrigin: Schema.optionalKey(Schema.Boolean),
  }),
)

const sha256 = (data: Uint8Array | string): Buffer => createHash("sha256").update(data).digest()

const flagUserPresent = 0x01
const flagUserVerified = 0x04

const refused = (reason: string) => Effect.fail(new AssertionRefused({ reason }))

/** Checks the signature over `signed` with an SPKI DER key; never throws. */
const signatureVerifies = (passkey: ProxyPasskey, signed: Buffer, signature: Buffer): boolean => {
  try {
    const key: { readonly key: Buffer; readonly format: "der"; readonly type: "spki" } = {
      key: Buffer.from(passkey.public_key, "base64url"),
      format: "der",
      type: "spki",
    }
    return verify(passkey.alg === -7 ? "sha256" : null, signed, key, signature)
  } catch {
    return false
  }
}

/**
 * Verifies `response` over `challenge` with a passkey on the proxy process's
 * list, read now, and ends sessions and push subscriptions of passkeys that
 * left it. Fails with `PasskeysUnavailable` when the list cannot be read.
 */
export const verifyAssertion = (response: AuthenticationResponseJSON, challenge: Uint8Array) =>
  Effect.gen(function* () {
    const config = yield* WebConfig
    if (config.vault === undefined) return yield* refused("SCRO_GATE_VAULT_URL is not set")
    const list: ReadonlyArray<ProxyPasskey> = yield* (yield* ProxyPasskeys).list
    yield* (yield* Sessions).keepPasskeys(list.map((p) => p.credential_id))

    if (response.id !== response.rawId) return yield* refused("the assertion's id and rawId differ")
    const passkey = list.find((p) => p.credential_id === response.id)
    if (passkey === undefined) return yield* refused("the passkey is not on the proxy process's list")

    const clientDataJSON = Buffer.from(response.response.clientDataJSON, "base64url")
    const clientData = Option.getOrUndefined(Schema.decodeUnknownOption(ClientData)(clientDataJSON.toString("utf8")))
    if (clientData === undefined) return yield* refused("clientDataJSON does not decode")
    if (clientData.type !== "webauthn.get") return yield* refused("the assertion is not a webauthn.get")
    if (clientData.challenge !== Buffer.from(challenge).toString("base64url")) return yield* refused("the assertion signs another challenge")
    if (clientData.origin !== config.vault.origin) return yield* refused("the assertion comes from another origin than the vault page")
    if (clientData.crossOrigin === true) return yield* refused("the assertion comes from a cross-origin frame")

    const authenticatorData = Buffer.from(response.response.authenticatorData, "base64url")
    if (authenticatorData.length < 37) return yield* refused("authenticatorData is too short")
    if (!authenticatorData.subarray(0, 32).equals(sha256(config.vault.host))) {
      return yield* refused("the assertion is for another RP ID than the vault host")
    }
    const flags = authenticatorData[32] ?? 0
    if ((flags & flagUserPresent) === 0) return yield* refused("the authenticator saw no user presence")
    if ((flags & flagUserVerified) === 0) return yield* refused("the authenticator did not verify the user")
    const signCount = authenticatorData.readUInt32BE(33)

    const signed = Buffer.concat([authenticatorData, sha256(clientDataJSON)])
    if (!signatureVerifies(passkey, signed, Buffer.from(response.response.signature, "base64url"))) {
      return yield* refused("the signature does not verify")
    }
    if (!(yield* (yield* SignCounts).advance(passkey.credential_id, signCount))) {
      return yield* refused("the sign count did not go up")
    }
    const signer: Signer = {
      credentialId: passkey.credential_id,
      publicKey: passkey.public_key,
      alg: passkey.alg,
      kind: passkey.kind,
      ...(passkey.principal_id === undefined ? {} : { principalId: passkey.principal_id }),
      ...(passkey.roles === undefined ? {} : { roles: passkey.roles }),
      iphone: { signed: onIphone(passkey), paired: list.some(onIphone) },
    }
    return signer
  })

export type VerifyFailure = AssertionRefused | PasskeysUnavailable
