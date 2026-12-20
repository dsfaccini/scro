/**
 * Verification of Proxy-signed R21 relay authentication headers (`X-Scro-Device-Auth`
 * and `X-Scro-Scoped-Deny-Auth`, §1.4 #4, §5.3.2, §5.3.7).
 *
 * MAC authenticity NEVER waives field validation: every caller must also verify
 * purpose, body_sha256, relay_name, passkey_id, ceremony_id, origins, and generation.
 */
import { Effect, Schema, type SchemaAST } from "effect"
import {
  ApprovalIdPattern,
  B16,
  B32,
  B64u,
  D0,
  DPlus,
  Hex64,
  deriveSeamSubkey,
  isCanonicalB64u,
  macDomains,
  parseStrictJson,
  sha256Hex,
  subkeyLabels,
  verifyCanonicalMac,
} from "../proxy-devices"
import { type VaultError, vaultError } from "./http"

const strict: SchemaAST.ParseOptions = { onExcessProperty: "error" }
const maxRelayAuthTtlS = 15n

export const RelayDeviceAuthSchema = Schema.Struct({
  auth_id: B16,
  body_sha256: Hex64,
  ceremony_id: Schema.String,
  challenge_digest: B32,
  device_id: B32,
  device_revocation_version: DPlus,
  enforcement_generation: D0,
  expires_at_s: DPlus,
  global_signout_epoch: DPlus,
  issued_at_s: DPlus,
  passkey_id: B64u,
  purpose: Schema.String,
  relay_name: Schema.String,
  ui_origin: Schema.String,
  v: Schema.Literal(1),
  vault_binding_id: Schema.NullOr(B16),
  vault_id: Hex64,
  vault_origin: Schema.String,
  mac: B32,
})
export type RelayDeviceAuth = typeof RelayDeviceAuthSchema.Type

export const ScopedDenyAuthSchema = Schema.Struct({
  approval_id: ApprovalIdPattern,
  auth_id: B16,
  body_sha256: Hex64,
  ceremony_id: Schema.String,
  challenge_digest: B32,
  device_id: Schema.Null,
  enforcement_generation: D0,
  expires_at_s: DPlus,
  issued_at_s: DPlus,
  passkey_id: B64u,
  purpose: Schema.Literal("relay.finish:approval.deny_scoped"),
  ui_origin: Schema.String,
  v: Schema.Literal(1),
  vault_id: Hex64,
  vault_origin: Schema.String,
  mac: B32,
})
export type ScopedDenyAuth = typeof ScopedDenyAuthSchema.Type

const decodeHeaderEnvelope = <A>(headerValue: string | null, schema: Schema.Decoder<A>): Effect.Effect<A, VaultError> => {
  if (headerValue === null || headerValue === "" || headerValue.length > 4096) {
    return Effect.fail(vaultError("device_proof_required", "Missing or malformed relay device auth header."))
  }
  if (!isCanonicalB64u(headerValue)) {
    return Effect.fail(vaultError("device_proof_invalid", "Relay device auth header must be canonical unpadded base64url."))
  }
  return Effect.gen(function* () {
    const rawBytes = Buffer.from(headerValue, "base64url")
    const rawText = yield* Effect.try({
      try: () => new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(rawBytes),
      catch: () => vaultError("device_proof_invalid", "Relay device auth header is not valid UTF-8."),
    })
    const parsed = yield* Effect.try({
      try: (): unknown => parseStrictJson(rawText),
      catch: () => vaultError("device_proof_invalid", "Relay device auth header is not valid strict JSON."),
    })
    return yield* Schema.decodeUnknownEffect(schema, strict)(parsed).pipe(
      Effect.mapError(() => vaultError("device_proof_invalid", "Malformed relay device auth envelope.")),
    )
  })
}

const checkRelayTtl = (issuedAtS: string, expiresAtS: string, nowSeconds?: number): boolean => {
  const issued = BigInt(issuedAtS)
  const expires = BigInt(expiresAtS)
  const nowS = BigInt(nowSeconds ?? Math.floor(Date.now() / 1000))
  return issued <= expires && expires - issued <= maxRelayAuthTtlS && nowS < expires
}

/**
 * Verifies `X-Scro-Device-Auth` on ordinary `/v1/vault/{name}` finish calls (§1.4 #4, §5.3.2).
 * Requires the exact received request wire bytes (`rawBodyBytes`).
 */
export const verifyRelayDeviceAuthHeader = (input: {
  readonly headerValue: string | null
  readonly seamSecret: string
  readonly expectedRelayName: string
  readonly expectedVaultId: string
  readonly expectedEnforcementGeneration: string
  readonly expectedUiOrigin: string
  readonly expectedVaultOrigin: string
  readonly rawBodyBytes: Uint8Array
  readonly nowSeconds?: number
}): Effect.Effect<RelayDeviceAuth, VaultError> =>
  Effect.gen(function* () {
    if (input.expectedRelayName === "approval.deny_scoped" || input.expectedRelayName === "approval.deny_scoped.finish") {
      return yield* vaultError("device_proof_invalid", "Use verifyScopedDenyAuthHeader for approval.deny_scoped.")
    }
    const decoded = yield* decodeHeaderEnvelope(input.headerValue, RelayDeviceAuthSchema)
    const { mac, ...unsigned } = decoded
    const ok = verifyCanonicalMac(
      deriveSeamSubkey(input.seamSecret, subkeyLabels.relayDeviceAuth),
      macDomains.relayDeviceAuth,
      unsigned,
      mac,
    )
    if (!ok) {
      return yield* vaultError("device_proof_invalid", "X-Scro-Device-Auth MAC invalid.")
    }
    if (!checkRelayTtl(decoded.issued_at_s, decoded.expires_at_s, input.nowSeconds)) {
      return yield* vaultError("unauthorized", "X-Scro-Device-Auth expired or invalid TTL window.")
    }
    const wantBodySha = sha256Hex(input.rawBodyBytes)
    if (
      decoded.vault_id !== input.expectedVaultId ||
      decoded.enforcement_generation !== input.expectedEnforcementGeneration ||
      decoded.relay_name !== input.expectedRelayName ||
      decoded.purpose !== `relay.finish:${input.expectedRelayName}` ||
      decoded.ui_origin !== input.expectedUiOrigin ||
      decoded.vault_origin !== input.expectedVaultOrigin ||
      decoded.body_sha256 !== wantBodySha
    ) {
      return yield* vaultError("device_proof_invalid", "X-Scro-Device-Auth bindings do not match request.")
    }
    return decoded
  })

/**
 * Verifies passkey-only `X-Scro-Scoped-Deny-Auth` on `/v1/vault/approval.deny_scoped.finish` (§1.4 #4, §5.3.7).
 * Requires the exact received request wire bytes (`rawBodyBytes`).
 */
export const verifyScopedDenyAuthHeader = (input: {
  readonly headerValue: string | null
  readonly seamSecret: string
  readonly expectedApprovalId: string
  readonly expectedVaultId: string
  readonly expectedEnforcementGeneration: string
  readonly expectedUiOrigin: string
  readonly expectedVaultOrigin: string
  readonly rawBodyBytes: Uint8Array
  readonly nowSeconds?: number
}): Effect.Effect<ScopedDenyAuth, VaultError> =>
  Effect.gen(function* () {
    const decoded = yield* decodeHeaderEnvelope(input.headerValue, ScopedDenyAuthSchema)
    const { mac, ...unsigned } = decoded
    const ok = verifyCanonicalMac(
      deriveSeamSubkey(input.seamSecret, subkeyLabels.scopedDenyAuth),
      macDomains.scopedDenyAuth,
      unsigned,
      mac,
    )
    if (!ok) {
      return yield* vaultError("device_proof_invalid", "X-Scro-Scoped-Deny-Auth MAC invalid.")
    }
    if (!checkRelayTtl(decoded.issued_at_s, decoded.expires_at_s, input.nowSeconds)) {
      return yield* vaultError("unauthorized", "X-Scro-Scoped-Deny-Auth expired or invalid TTL window.")
    }
    const wantBodySha = sha256Hex(input.rawBodyBytes)
    if (
      decoded.vault_id !== input.expectedVaultId ||
      decoded.enforcement_generation !== input.expectedEnforcementGeneration ||
      decoded.approval_id !== input.expectedApprovalId ||
      decoded.ui_origin !== input.expectedUiOrigin ||
      decoded.vault_origin !== input.expectedVaultOrigin ||
      decoded.body_sha256 !== wantBodySha
    ) {
      return yield* vaultError("device_proof_invalid", "X-Scro-Scoped-Deny-Auth bindings do not match request.")
    }
    return decoded
  })
