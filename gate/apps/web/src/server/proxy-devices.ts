/**
 * R21 Gate-to-Proxy seam client and cryptographic primitives (`proxy/docs/seam.md`).
 *
 * Serves all 14 R21 Proxy fetch-listener endpoints with Bearer `SCRO_GATE_SEAM_SECRET`,
 * strict Effect Schema validation, and constant-time HMAC verification of every signed
 * Proxy decision, permit, receipt, terminal gap, and generation boundary.
 */
import { createHash, createHmac, randomBytes, timingSafeEqual } from "node:crypto"
import { Clock, Context, Duration, Effect, Layer, Redacted, Schema, type SchemaAST } from "effect"
import { WebConfig } from "./config"
import { fetchListenerTarget, fetchProxySeam } from "./fetch-listener"

// ---------------------------------------------------------------- Wire Patterns & Domain Labels

const MAX_I64 = 9223372036854775807n
const MAX_JSON_DEPTH = 32

/** Verifies canonical unpadded base64url (decode + re-encode equality, §1.1). */
export const isCanonicalB64u = (s: string, exactBytes?: number): boolean => {
  if (s.length === 0 || !/^[A-Za-z0-9_-]+$/.test(s)) return false
  const buf = Buffer.from(s, "base64url")
  if (exactBytes !== undefined && buf.length !== exactBytes) return false
  return buf.toString("base64url") === s
}

export const isValidD0 = (s: string): boolean => /^(0|[1-9][0-9]*)$/.test(s) && BigInt(s) <= MAX_I64
export const isValidDPlus = (s: string): boolean => /^[1-9][0-9]*$/.test(s) && BigInt(s) <= MAX_I64

export const B16 = Schema.String.check(
  Schema.makeFilter((s: string) => (s.length === 22 && isCanonicalB64u(s, 16) ? undefined : "invalid canonical B16")),
)
export const B32 = Schema.String.check(
  Schema.makeFilter((s: string) => (s.length === 43 && isCanonicalB64u(s, 32) ? undefined : "invalid canonical B32")),
)
export const B64u = Schema.String.check(
  Schema.makeFilter((s: string) => (isCanonicalB64u(s) ? undefined : "invalid canonical base64url")),
)
export const Hex64 = Schema.String.check(Schema.isPattern(/^[0-9a-f]{64}$/))
export const D0 = Schema.String.check(Schema.makeFilter((s: string) => (isValidD0(s) ? undefined : "invalid D0")))
export const DPlus = Schema.String.check(Schema.makeFilter((s: string) => (isValidDPlus(s) ? undefined : "invalid DPlus")))
export const UtcSeconds = Schema.String.check(Schema.isPattern(/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/))
export const ApprovalIdPattern = Schema.String.check(Schema.isPattern(/^apr_[A-Za-z0-9_-]{16}$/))

const hasLoneSurrogate = (s: string): boolean => {
  for (let i = 0; i < s.length; i++) {
    const code = s.charCodeAt(i)
    if (code >= 0xd800 && code <= 0xdbff) {
      if (i + 1 >= s.length) return true
      const next = s.charCodeAt(i + 1)
      if (next < 0xdc00 || next > 0xdfff) return true
      i++
    } else if (code >= 0xdc00 && code <= 0xdfff) {
      return true
    }
  }
  return false
}

/**
 * Strict RFC 8259 JSON validator enforcing §1.1 rules: rejects duplicate object keys,
 * lone UTF-16 surrogates, and nesting depth > 32 before parsing.
 */
export const parseStrictJson = (raw: string): unknown => {
  if (hasLoneSurrogate(raw)) throw new Error("lone UTF-16 surrogate in JSON")
  let i = 0
  const n = raw.length
  const skipWs = (): void => {
    while (i < n && (raw[i] === " " || raw[i] === "\t" || raw[i] === "\n" || raw[i] === "\r")) i++
  }
  const readString = (): string => {
    if (raw[i] !== "\"") throw new Error("expected string")
    const start = i
    i++
    while (i < n) {
      const ch = raw[i]
      if (ch === "\"") {
        i++
        const decoded: unknown = JSON.parse(raw.slice(start, i))
        if (typeof decoded !== "string" || hasLoneSurrogate(decoded)) throw new Error("invalid JSON string")
        return decoded
      }
      if (ch === "\\") {
        i += 2
        continue
      }
      if (raw.charCodeAt(i) < 0x20) throw new Error("unescaped control character in JSON string")
      i++
    }
    throw new Error("unterminated string")
  }
  const walk = (depth: number): void => {
    if (depth > MAX_JSON_DEPTH) throw new Error("JSON nesting depth exceeds 32")
    skipWs()
    if (i >= n) throw new Error("unexpected end of JSON")
    const ch = raw[i]
    if (ch === "\"") {
      readString()
      return
    }
    if (ch === "{") {
      i++
      skipWs()
      if (raw[i] === "}") {
        i++
        return
      }
      const keys = new Set<string>()
      for (;;) {
        skipWs()
        const key = readString()
        if (keys.has(key)) throw new Error("duplicate JSON key")
        keys.add(key)
        skipWs()
        if (raw[i] !== ":") throw new Error("expected ':'")
        i++
        walk(depth + 1)
        skipWs()
        if (raw[i] === "}") {
          i++
          return
        }
        if (raw[i] !== ",") throw new Error("expected ',' or '}'")
        i++
      }
    }
    if (ch === "[") {
      i++
      skipWs()
      if (raw[i] === "]") {
        i++
        return
      }
      for (;;) {
        walk(depth + 1)
        skipWs()
        if (raw[i] === "]") {
          i++
          return
        }
        if (raw[i] !== ",") throw new Error("expected ',' or ']'")
        i++
      }
    }
    if (raw.startsWith("true", i)) {
      i += 4
      return
    }
    if (raw.startsWith("false", i)) {
      i += 5
      return
    }
    if (raw.startsWith("null", i)) {
      i += 4
      return
    }
    const numMatch = /^-?(0|[1-9][0-9]*)(\.[0-9]+)?([eE][+-]?[0-9]+)?/.exec(raw.slice(i))
    if (numMatch === null) throw new Error("invalid JSON token")
    i += numMatch[0].length
  }
  walk(0)
  skipWs()
  if (i !== n) throw new Error("trailing JSON content")
  return JSON.parse(raw)
}

export const subkeyLabels: {
  readonly relayDeviceAuth: string
  readonly scopedDenyAuth: string
  readonly deviceDecision: string
  readonly commitReceipt: string
  readonly signinCeremony: string
} = {
  relayDeviceAuth: "scro/v1/relay-device-auth-key",
  scopedDenyAuth: "scro/v1/scoped-deny-auth-key",
  deviceDecision: "scro/v1/device-decision-key",
  commitReceipt: "scro/v1/commit-receipt-key",
  signinCeremony: "scro/v1/signin-ceremony-key",
}

export const macDomains: {
  readonly relayDeviceAuth: string
  readonly scopedDenyAuth: string
  readonly deviceDecision: string
  readonly publicationAllow: string
  readonly class2PublishAllow: string
  readonly ordinaryNotifyDispatch: string
  readonly commitReceipt: string
  readonly terminalGap: string
  readonly commitAbortProvenance: string
  readonly generationBoundary: string
  readonly signinCeremony: string
  readonly signinHandoffWitness: string
} = {
  relayDeviceAuth: "scro/v1/relay-device-auth",
  scopedDenyAuth: "scro/v1/scoped-deny-auth",
  deviceDecision: "scro/v1/device-decision",
  publicationAllow: "scro/v1/publication-allow",
  class2PublishAllow: "scro/v1/class2-publish-allow",
  ordinaryNotifyDispatch: "scro/v1/ordinary-notify-dispatch",
  commitReceipt: "scro/v1/commit-receipt",
  terminalGap: "scro/v1/terminal-gap",
  commitAbortProvenance: "scro/v1/commit-abort-provenance",
  generationBoundary: "scro/v1/generation-boundary",
  signinCeremony: "scro/v1/signin-ceremony",
  signinHandoffWitness: "scro/v1/signin-handoff-witness",
}

/** Internal Gate-to-Proxy Step 3 POST /v1/vault/signin.finish response header (stripped by Proxy before replying to clients). */
export const SIGNIN_HANDOFF_HEADER = "X-Scro-Signin-Handoff"

// ---------------------------------------------------------------- Canonical JSON & Crypto Primitives

export type CanonicalValue =
  | null
  | boolean
  | number
  | string
  | ReadonlyArray<CanonicalValue>
  | { readonly [key: string]: CanonicalValue | undefined }

/** RFC 8785 deterministic canonical JSON serialization (keys sorted lexicographically by UTF-16 code units, depth <= 32, safe integers only). */
export const canonicalJson = (value: CanonicalValue, depth = 0): string => {
  if (depth > MAX_JSON_DEPTH) throw new Error("canonical JSON depth exceeds 32")
  if (value === null || typeof value === "boolean") {
    return JSON.stringify(value)
  }
  if (typeof value === "string") {
    if (hasLoneSurrogate(value)) throw new Error("lone UTF-16 surrogate in canonical JSON")
    return JSON.stringify(value)
  }
  if (typeof value === "number") {
    if (!Number.isSafeInteger(value)) throw new Error("non-safe-integer number in canonical JSON")
    return JSON.stringify(Object.is(value, -0) ? 0 : value)
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => canonicalJson(item, depth + 1)).join(",")}]`
  }
  const entries = Object.entries(value)
    .filter((entry): entry is [string, CanonicalValue] => entry[1] !== undefined)
    .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
  return `{${entries.map(([k, v]) => {
    if (hasLoneSurrogate(k)) throw new Error("lone UTF-16 surrogate in canonical JSON key")
    return `${JSON.stringify(k)}:${canonicalJson(v, depth + 1)}`
  }).join(",")}}`
}

export const sha256Hex = (...parts: ReadonlyArray<string | Uint8Array>): string => {
  const h = createHash("sha256")
  for (const part of parts) h.update(part)
  return h.digest("hex")
}

export const sha256B64u = (...parts: ReadonlyArray<string | Uint8Array>): string => {
  const h = createHash("sha256")
  for (const part of parts) h.update(part)
  return h.digest("base64url")
}

export const deriveSeamSubkey = (seamSecret: string, label: string): Buffer =>
  createHmac("sha256", Buffer.from(seamSecret, "utf8")).update(label, "utf8").digest()

export const signCanonicalMac = (subkey: Uint8Array, domain: string, payload: CanonicalValue): string =>
  createHmac("sha256", subkey)
    .update(`${domain}\0`, "utf8")
    .update(canonicalJson(payload), "utf8")
    .digest("base64url")

export const verifyCanonicalMac = (
  subkey: Uint8Array,
  domain: string,
  payload: CanonicalValue,
  macB32: string,
): boolean => {
  if (macB32.length !== 43 || !isCanonicalB64u(macB32, 32)) return false
  const got = Buffer.from(macB32, "base64url")
  const want = createHmac("sha256", subkey)
    .update(`${domain}\0`, "utf8")
    .update(canonicalJson(payload), "utf8")
    .digest()
  return timingSafeEqual(got, want)
}

export const signSigninCeremonyMac = (
  seamSecret: string,
  payload: {
    readonly ceremony_id: string
    readonly expires_at_s: string
    readonly gate_origin: string
    readonly ui_bind_nonce_hash: string
    readonly ui_device_id: string
    readonly v: 1
    readonly vault_origin: string
  },
): string => signCanonicalMac(deriveSeamSubkey(seamSecret, subkeyLabels.signinCeremony), macDomains.signinCeremony, payload)

export const verifySigninCeremonyMac = (
  seamSecret: string,
  payload: {
    readonly ceremony_id: string
    readonly expires_at_s: string
    readonly gate_origin: string
    readonly ui_bind_nonce_hash: string
    readonly ui_device_id: string
    readonly v: 1
    readonly vault_origin: string
  },
  mac: string,
): boolean =>
  verifyCanonicalMac(deriveSeamSubkey(seamSecret, subkeyLabels.signinCeremony), macDomains.signinCeremony, payload, mac)

/** Canonical B32 SHA-256 digest of a raw Step 1 `signin_tx_binding_id` (`B16`). */
export const computeSigninTxBindingHashB32 = (signinTxBindingId: string): string => sha256B64u(signinTxBindingId)

/** Signs and base64url-encodes the internal Step 3 `X-Scro-Signin-Handoff` response header emitted by Gate on `POST /v1/vault/signin.finish`. */
export const signSigninHandoffWitness = (
  seamSecret: string,
  input: {
    readonly auth_id: string
    readonly ceremony_id: string
    readonly code_hash_b32: string
    readonly gate_origin: string
    readonly signin_tx_binding_hash_b32: string
    readonly vault_origin: string
  },
): string => {
  const payload: {
    readonly auth_id: string
    readonly ceremony_id: string
    readonly code_hash_b32: string
    readonly gate_origin: string
    readonly signin_tx_binding_hash_b32: string
    readonly v: 1
    readonly vault_origin: string
  } = {
    auth_id: input.auth_id,
    ceremony_id: input.ceremony_id,
    code_hash_b32: input.code_hash_b32,
    gate_origin: input.gate_origin,
    signin_tx_binding_hash_b32: input.signin_tx_binding_hash_b32,
    v: 1,
    vault_origin: input.vault_origin,
  }
  const mac_b32 = signCanonicalMac(
    deriveSeamSubkey(seamSecret, subkeyLabels.signinCeremony),
    macDomains.signinHandoffWitness,
    payload,
  )
  return Buffer.from(canonicalJson({ ...payload, mac_b32 }), "utf8").toString("base64url")
}

const SigninHandoffWitnessSchema = Schema.Struct({
  auth_id: B16,
  ceremony_id: B16,
  code_hash_b32: B32,
  gate_origin: Schema.String,
  mac_b32: B32,
  signin_tx_binding_hash_b32: B32,
  v: Schema.Literal(1),
  vault_origin: Schema.String,
})

/** Strictly decodes and verifies an internal Step 3 `X-Scro-Signin-Handoff` response header. */
export const verifySigninHandoffWitness = (
  seamSecret: string,
  rawHeader: string,
  expected: {
    readonly auth_id: string
    readonly ceremony_id: string
    readonly code_hash_b32: string
    readonly gate_origin: string
    readonly vault_origin: string
  },
): { readonly signin_tx_binding_hash_b32: string } | null => {
  if (!rawHeader || rawHeader.length > 2048 || !/^[A-Za-z0-9_-]+$/.test(rawHeader)) return null
  const decodedBytes = Buffer.from(rawHeader, "base64url")
  if (decodedBytes.toString("base64url") !== rawHeader) return null
  let parsed: unknown
  try {
    const utf8 = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(decodedBytes)
    if (utf8.charCodeAt(0) === 0xfeff) return null
    parsed = parseStrictJson(utf8)
  } catch {
    return null
  }
  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) return null
  if (Object.keys(parsed).length !== 8) return null
  let witness: typeof SigninHandoffWitnessSchema.Type
  try {
    witness = Schema.decodeUnknownSync(SigninHandoffWitnessSchema)(parsed)
  } catch {
    return null
  }
  if (
    witness.auth_id !== expected.auth_id ||
    witness.ceremony_id !== expected.ceremony_id ||
    witness.code_hash_b32 !== expected.code_hash_b32 ||
    witness.gate_origin !== expected.gate_origin ||
    witness.vault_origin !== expected.vault_origin
  ) {
    return null
  }
  const ok = verifyCanonicalMac(
    deriveSeamSubkey(seamSecret, subkeyLabels.signinCeremony),
    macDomains.signinHandoffWitness,
    {
      auth_id: witness.auth_id,
      ceremony_id: witness.ceremony_id,
      code_hash_b32: witness.code_hash_b32,
      gate_origin: witness.gate_origin,
      signin_tx_binding_hash_b32: witness.signin_tx_binding_hash_b32,
      v: 1,
      vault_origin: witness.vault_origin,
    },
    witness.mac_b32,
  )
  return ok ? { signin_tx_binding_hash_b32: witness.signin_tx_binding_hash_b32 } : null
}

/** Commit-ledger genesis digest (computed ONCE at vault creation under gen "1", §5.3.6). */
export const computeCommitChainGenesis = (vaultId: string): string =>
  sha256Hex("scro/v1/commit-chain-genesis\x00", vaultId, "\x00", "1")

/** Commit-ledger step digest over 1..S (§5.3.6). */
export const computeCommitChainStep = (
  prevDigest: string,
  entry: {
    readonly commit_class: string
    readonly commit_id: string
    readonly commit_seq: string
    readonly enforcement_generation: string
    readonly payload_sha256: string | null
    readonly terminal_kind: string
  },
): string => sha256Hex("scro/v1/commit-chain-step\0", prevDigest, "\0", canonicalJson(entry))

/** Shared canonical Web Push destination_sha256 binding endpoint + p256dh + auth (§5.2). */
export const computeWebPushDestinationSha256 = (endpoint: string, p256dh: string, auth: string): string =>
  sha256Hex("scro/v1/webpush-dest\0", canonicalJson({ auth, endpoint, p256dh }))

/** Shared canonical APNs destination_sha256 binding device_key + relay_token (§5.2). */
export const computeApnsDestinationSha256 = (deviceKeyX963B65: string, relayToken: string): string =>
  sha256Hex(`scro/v1/apns-dest\0${deviceKeyX963B65}\0${relayToken}`)

/** Canonical Class 2 signin.finish effect_digest & result_sha256 (§5.3.5). */
export const computeClass2SigninDigests = (input: {
  readonly deviceId: string
  readonly deviceRevocationVersion: string
  readonly enforcementGeneration: string
  readonly gateBindingId: string
  readonly globalSignoutEpoch: string
  readonly passkeyId: string
  readonly sessionHash: string
  readonly uiDeviceId: string
  readonly vaultId: string
}): { readonly effectDigest: string; readonly resultSha256: string } => ({
  effectDigest: sha256Hex(
    canonicalJson({
      device_id: input.deviceId,
      gate_binding_id: input.gateBindingId,
      op_kind: "signin.finish",
      passkey_id: input.passkeyId,
      session_hash: input.sessionHash,
      ui_device_id: input.uiDeviceId,
    }),
  ),
  resultSha256: sha256Hex(
    canonicalJson({
      ok: true,
      sessionBinding: {
        device_id: input.deviceId,
        device_revocation_version: input.deviceRevocationVersion,
        enforcement_generation: input.enforcementGeneration,
        gate_binding_id: input.gateBindingId,
        global_signout_epoch: input.globalSignoutEpoch,
        ui_device_id: input.uiDeviceId,
        vault_id: input.vaultId,
      },
    }),
  ),
})

/** Canonical Class 2 push.subscribe effect_digest & result_sha256 (§5.3.5). */
export const computeClass2WebPushDigests = (input: {
  readonly destinationSha256: string
  readonly deviceId: string
  readonly passkeyId: string
  readonly sessionBindingId: string
  readonly sessionHash: string
  readonly subscriptionId: string
  readonly subscriptionRevision: string
}): { readonly effectDigest: string; readonly resultSha256: string } => ({
  effectDigest: sha256Hex(
    canonicalJson({
      destination_sha256: input.destinationSha256,
      device_id: input.deviceId,
      op_kind: "push.subscribe",
      passkey_id: input.passkeyId,
      session_binding_id: input.sessionBindingId,
      session_hash: input.sessionHash,
      subscription_id: input.subscriptionId,
      subscription_revision: input.subscriptionRevision,
    }),
  ),
  resultSha256: sha256Hex(
    canonicalJson({
      ok: true,
      subscription_id: input.subscriptionId,
      subscription_revision: input.subscriptionRevision,
    }),
  ),
})

/**
 * Canonical Class 2 push.apns effect_digest & result_sha256 (§5.3.5, V7-N1).
 * Validates integer relayExpiresAt and normalizes to D+ decimal string in effect_digest.
 */
export const computeClass2ApnsDigests = (input: {
  readonly destinationSha256: string
  readonly deviceId: string
  readonly passkeyId: string
  readonly relayExpiresAt: number
  readonly sessionBindingId: string
  readonly sessionHash: string
  readonly subscriptionId: string
  readonly subscriptionRevision: string
}): { readonly effectDigest: string; readonly resultSha256: string } => {
  if (!Number.isSafeInteger(input.relayExpiresAt) || input.relayExpiresAt < 1) {
    throw new Error("relay_expires_at must be a positive safe integer")
  }
  return {
    effectDigest: sha256Hex(
      canonicalJson({
        destination_sha256: input.destinationSha256,
        device_id: input.deviceId,
        op_kind: "push.apns",
        passkey_id: input.passkeyId,
        relay_expires_at: String(input.relayExpiresAt),
        session_binding_id: input.sessionBindingId,
        session_hash: input.sessionHash,
        subscription_id: input.subscriptionId,
        subscription_revision: input.subscriptionRevision,
      }),
    ),
    resultSha256: sha256Hex(
      canonicalJson({
        ok: true,
        subscription_id: input.subscriptionId,
        subscription_revision: input.subscriptionRevision,
      }),
    ),
  }
}

// ---------------------------------------------------------------- Schemas for all 14 Seam Responses

export const VaultDeviceDecisionSchema = Schema.Struct({
  decision: Schema.Literal("allow"),
  decision_id: B16,
  device_id: B32,
  device_revocation_version: DPlus,
  enforcement_generation: D0,
  expires_at_s: DPlus,
  fence_seq: D0,
  global_signout_epoch: DPlus,
  passkey_id: B64u,
  purpose: Schema.String,
  request_digest: Hex64,
  session_binding_id: Schema.String,
  session_hash: B32,
  ui_origin: Schema.String,
  v: Schema.Literal(1),
  vault_id: Hex64,
  vault_origin: Schema.String,
  mac: B32,
})
export type VaultDeviceDecision = typeof VaultDeviceDecisionSchema.Type

export const PublicationAllowSchema = Schema.Struct({
  decision_id: B16,
  device_id: B32,
  device_revocation_version: DPlus,
  enforcement_generation: D0,
  fence_seq: D0,
  global_signout_epoch: DPlus,
  method: Schema.String,
  passkey_id: B64u,
  path_and_query: Schema.String,
  session_binding_id: Schema.String,
  session_hash: B32,
  snapshot_sha256: Hex64,
  status: Schema.Literal("allow_publish"),
  v: Schema.Literal(1),
  vault_id: Hex64,
  mac: B32,
})
export type PublicationAllow = typeof PublicationAllowSchema.Type

export const Class2PublishAllowSchema = Schema.Struct({
  commit_class: Schema.Literal("live_publication"),
  commit_id: Schema.String,
  commit_seq: DPlus,
  device_id: B32,
  device_revocation_version: DPlus,
  effect_digest: Hex64,
  enforcement_generation: D0,
  expires_at_s: DPlus,
  fence_seq: D0,
  global_signout_epoch: DPlus,
  issued_at_s: DPlus,
  op_kind: Schema.Literals(["signin.finish", "push.subscribe", "push.apns", "push.apns_v1"]),
  passkey_id: B64u,
  purpose: Schema.Literal("class2.publish"),
  result_sha256: Hex64,
  session_binding_id: Schema.String,
  session_hash: B32,
  staged_row_id: B16,
  staged_row_version: DPlus,
  status: Schema.Literal("allow_class2_publish"),
  v: Schema.Literal(1),
  vault_id: Hex64,
  mac: B32,
})
export type Class2PublishAllow = typeof Class2PublishAllowSchema.Type

export const OrdinaryAuthorizedRecipientSchema = Schema.Struct({
  destination_sha256: Hex64,
  device_id: B32,
  device_revocation_version: DPlus,
  passkey_id: B64u,
  session_binding_id: Schema.String,
  session_hash: B32,
  subscription_id: Schema.String,
  subscription_revision: DPlus,
})

export const OrdinaryRejectedRecipientSchema = Schema.Struct({
  reason: Schema.String,
  subscription_id: Schema.String,
})

export const OrdinaryDispatchAllowSchema = Schema.Struct({
  authorized_recipients: Schema.Array(OrdinaryAuthorizedRecipientSchema),
  dispatch_batch_id: B16,
  enforcement_generation: D0,
  expires_at_s: DPlus,
  fence_seq: D0,
  global_signout_epoch: DPlus,
  issued_at_s: DPlus,
  notification_id: Schema.String,
  payload_sha256: Hex64,
  purpose: Schema.Literal("ordinary.notify.dispatch"),
  rejected_recipients: Schema.Array(OrdinaryRejectedRecipientSchema),
  v: Schema.Literal(1),
  vault_id: Hex64,
  mac: B32,
})
export type OrdinaryDispatchAllow = typeof OrdinaryDispatchAllowSchema.Type

export const OrdinaryCommitAuthorizeReceiptSchema = Schema.Struct({
  auth_id: Schema.String,
  body_sha256: Hex64,
  ceremony_id: Schema.String,
  commit_class: Schema.Literals(["historic_decision", "live_publication"]),
  commit_id: Schema.String,
  commit_seq: DPlus,
  committed_fence_seq: D0,
  current_witness_hash: Hex64,
  device_id: B32,
  device_revocation_version: DPlus,
  enforcement_generation: D0,
  global_signout_epoch: DPlus,
  passkey_id: B64u,
  payload_sha256: Hex64,
  purpose: Schema.String,
  relay_name: Schema.NullOr(Schema.String),
  status: Schema.Literal("authorized"),
  ui_origin: Schema.String,
  v: Schema.Literal(1),
  vault_binding_id: Schema.optionalKey(B16),
  session_binding_id: Schema.optionalKey(Schema.String),
  session_hash: Schema.optionalKey(B32),
  vault_id: Hex64,
  vault_origin: Schema.String,
  mac: B32,
})
export type OrdinaryCommitAuthorizeReceipt = typeof OrdinaryCommitAuthorizeReceiptSchema.Type

export const ScopedDenyCommitAuthorizeReceiptSchema = Schema.Struct({
  approval_id: ApprovalIdPattern,
  auth_id: Schema.String,
  body_sha256: Hex64,
  ceremony_id: Schema.String,
  commit_class: Schema.Literal("historic_decision"),
  commit_id: Schema.String,
  commit_seq: DPlus,
  committed_fence_seq: D0,
  current_witness_hash: Hex64,
  device_id: Schema.Null,
  enforcement_generation: D0,
  passkey_id: B64u,
  payload_sha256: Hex64,
  purpose: Schema.Literal("relay.finish:approval.deny_scoped"),
  relay_name: Schema.Literal("approval.deny_scoped"),
  status: Schema.Literal("authorized"),
  ui_origin: Schema.String,
  v: Schema.Literal(1),
  vault_id: Hex64,
  vault_origin: Schema.String,
  mac: B32,
})
export type ScopedDenyCommitAuthorizeReceipt = typeof ScopedDenyCommitAuthorizeReceiptSchema.Type

export const CommitAuthorizeReceiptSchema = Schema.Union([
  OrdinaryCommitAuthorizeReceiptSchema,
  ScopedDenyCommitAuthorizeReceiptSchema,
])
export type CommitAuthorizeReceipt = typeof CommitAuthorizeReceiptSchema.Type

export const TerminalGapSchema = Schema.Struct({
  commit_class: Schema.Literals(["historic_decision", "live_publication"]),
  commit_id: Schema.String,
  commit_seq: DPlus,
  committed_fence_seq: D0,
  enforcement_generation: DPlus,
  terminal_kind: Schema.Literals(["terminal_gap_aborted", "terminal_gap_rejected"]),
  v: Schema.Literal(1),
  vault_id: Hex64,
  proxy_gap_mac: B32,
})
export type TerminalGap = typeof TerminalGapSchema.Type

export const GenerationBoundarySchema = Schema.Struct({
  boundary_commit_seq: DPlus,
  committed_fence_seq: D0,
  new_generation: DPlus,
  prev_generation: D0,
  prior_gc_floor_commit_seq: D0,
  prior_gc_floor_digest_chain: Hex64,
  v: Schema.Literal(1),
  vault_id: Hex64,
  generation_boundary_mac: B32,
})
export type GenerationBoundary = typeof GenerationBoundarySchema.Type

export const CommitStatusAbsentResponseSchema = Schema.Struct({
  status: Schema.Literal("absent"),
  current_witness_hash: Hex64,
  fence_seq: D0,
})

export const CommitStatusPresentResponseSchema = Schema.Struct({
  status: Schema.Literals(["authorized", "aborted_by_recovery", "rejected", "generation_reset_boundary"]),
  commit_id: Schema.String,
  commit_seq: DPlus,
  commit_class: Schema.Literals(["historic_decision", "live_publication", "generation_boundary"]),
  committed_fence_seq: D0,
  enforcement_generation: D0,
  authority_retired: Schema.Boolean,
  acked: Schema.Boolean,
  acked_outcome: Schema.NullOr(Schema.String),
  payload_sha256: Schema.NullOr(Hex64),
  current_witness_hash: Hex64,
  fence_seq: D0,
})

export const CommitStatusResponseSchema = Schema.Union([
  CommitStatusAbsentResponseSchema,
  CommitStatusPresentResponseSchema,
])
export type CommitStatusResponse = typeof CommitStatusResponseSchema.Type

export const CommitAbortProvenanceSchema = Schema.Struct({
  already_existed: Schema.Boolean,
  commit_class: Schema.Literals(["historic_decision", "live_publication"]),
  commit_id: Schema.String,
  commit_seq: DPlus,
  current_enforcement_generation: DPlus,
  current_fence_seq: D0,
  current_witness_hash: Hex64,
  gap_enforcement_generation: DPlus,
  request_nonce: B16,
  status: Schema.Literals(["aborted_by_recovery", "rejected"]),
  terminal_gap_mac: B32,
  v: Schema.Literal(1),
  vault_id: Hex64,
  provenance_mac: B32,
})
export type CommitAbortProvenance = typeof CommitAbortProvenanceSchema.Type

export const CommitAbortGapResponseSchema = Schema.Struct({
  status: Schema.Literals(["aborted_by_recovery", "rejected"]),
  already_existed: Schema.Boolean,
  terminal_gap: TerminalGapSchema,
  provenance: CommitAbortProvenanceSchema,
  generation_boundaries: Schema.optionalKey(Schema.Array(GenerationBoundarySchema)),
})

export const CommitAbortExistingResponseSchema = Schema.Struct({
  status: Schema.Literal("authorized"),
  receipt: CommitAuthorizeReceiptSchema,
  redo_payload_json: Schema.optionalKey(Schema.NullOr(Schema.String)),
})
export type CommitAbortExistingResponse = typeof CommitAbortExistingResponseSchema.Type

export const CommitAbortResponseSchema = Schema.Union([
  CommitAbortGapResponseSchema,
  CommitAbortExistingResponseSchema,
])
export type CommitAbortResponse = typeof CommitAbortResponseSchema.Type

export const CommitAckedResponseSchema = Schema.Struct({
  ok: Schema.Literal(true),
  contiguous_acked_commit_seq: D0,
  gc_floor_commit_seq: D0,
})
export type CommitAckedResponse = typeof CommitAckedResponseSchema.Type

export const CommitReconcileResponseSchema = Schema.Struct({
  ok: Schema.Literal(true),
  vault_id: Hex64,
  enforcement_mode: Schema.Literals(["uninitialized", "staged", "enforced", "reset_pending", "fenced"]),
  enforcement_generation: D0,
  global_signout_epoch: DPlus,
  fence_seq: D0,
  fence_witness_hash: Schema.optionalKey(Hex64),
  gc_floor_commit_seq: D0,
  gc_floor_digest_chain: Hex64,
  contiguous_acked_commit_seq: D0,
  next_commit_seq: Schema.optionalKey(DPlus),
  unacked_class1_redos: Schema.Array(
    Schema.Struct({
      commit_id: Schema.String,
      commit_seq: DPlus,
      commit_class: Schema.Literal("historic_decision"),
      committed_fence_seq: D0,
      enforcement_generation: D0,
      op_kind: Schema.String,
      passkey_id: B64u,
      device_id: Schema.NullOr(B32),
      payload_sha256: Schema.NullOr(Hex64),
      redo_payload_json: Schema.NullOr(Schema.String),
    }),
  ),
  unacked_terminal_gaps: Schema.Array(TerminalGapSchema),
  retired_class2_entries: Schema.Array(
    Schema.Struct({
      commit_id: Schema.String,
      commit_seq: DPlus,
      commit_class: Schema.Literal("live_publication"),
      committed_fence_seq: D0,
      enforcement_generation: D0,
      op_kind: Schema.String,
      payload_sha256: Schema.NullOr(Hex64),
      authority_retired: Schema.Literal(true),
    }),
  ),
  generation_boundaries: Schema.Array(GenerationBoundarySchema),
  pending_acks: Schema.Array(
    Schema.Struct({
      commit_id: Schema.String,
      commit_seq: DPlus,
      commit_class: Schema.String,
      enforcement_generation: D0,
      gate_terminal_kind: Schema.String,
      payload_sha256: Schema.NullOr(Hex64),
    }),
  ),
  all_acks_recorded: Schema.Boolean,
})
export type CommitReconcileResponse = typeof CommitReconcileResponseSchema.Type

export const RevocationRecordSchema = Schema.Struct({
  rev_seq: DPlus,
  fence_seq: DPlus,
  kind: Schema.Literals(["device_revoked", "global_signout"]),
  device_id: Schema.NullOr(B32),
  global_signout_epoch: DPlus,
  occurred_at: UtcSeconds,
})
export type RevocationRecord = typeof RevocationRecordSchema.Type

export const RevocationsResponseSchema = Schema.Struct({
  vault_id: Hex64,
  enforcement_generation: D0,
  global_signout_epoch: DPlus,
  revocations: Schema.Array(RevocationRecordSchema),
})
export type RevocationsResponse = typeof RevocationsResponseSchema.Type

export const SecurityEventKindSchema = Schema.Literals([
  "device.enrollment.opened",
  "device.enrollment.recovery_ready",
  "device.enrollment.finished",
  "device.enrollment.cancelled",
  "device.enrollment.match_exhausted",
  "device.enrollment.blocked",
  "device.enrollment.expired",
  "device.forgotten",
  "device.revoked_passkey_removed",
  "session.end_all",
])
export type SecurityEventKind = typeof SecurityEventKindSchema.Type

export const SecurityEventSchema = Schema.Struct({
  event_seq: DPlus,
  event_id: B16,
  vault_id: Hex64,
  enforcement_generation: D0,
  kind: SecurityEventKindSchema,
  attempt_id: Schema.NullOr(B16),
  occurred_at: UtcSeconds,
  recovery_eligible_at: Schema.NullOr(UtcSeconds),
  expires_at: Schema.NullOr(UtcSeconds),
})
export type SecurityEvent = typeof SecurityEventSchema.Type

export const SecurityEventsResponseSchema = Schema.Struct({
  vault_id: Hex64,
  enforcement_generation: D0,
  events: Schema.Array(SecurityEventSchema),
})
export type SecurityEventsResponse = typeof SecurityEventsResponseSchema.Type

export const SignoutEverywhereResponseSchema = Schema.Struct({
  ok: Schema.Literal(true),
  global_signout_epoch: DPlus,
})
export type SignoutEverywhereResponse = typeof SignoutEverywhereResponseSchema.Type

export const OkResponseSchema = Schema.Struct({
  ok: Schema.Literal(true),
})

// ---------------------------------------------------------------- Error Type & MAC Verifiers

export class ProxyDeviceError extends Schema.TaggedError<ProxyDeviceError>()("ProxyDeviceError", {
  status: Schema.Int,
  code: Schema.String,
  detail: Schema.String,
  transient: Schema.Boolean,
}) {}

const ProxyErrorBodySchema = Schema.Struct({
  error: Schema.String,
  message: Schema.optionalKey(Schema.String),
})

export interface ExpectedCommitPurpose {
  readonly relayName: string | null
  readonly purpose: string
  readonly scopedDeny: boolean
}

/**
 * Maps a commit (commit_class, op_kind) to its exact signed receipt relay_name, purpose, and authority mode (§5.1, §5.3).
 * Type C Gate-origin live_publication commits (signin.finish, push.subscribe, push.apns) carry `relay_name: null`.
 */
export const expectedCommitPurposeForOpKind = (
  commitClass: "historic_decision" | "live_publication",
  opKind: string,
): ExpectedCommitPurpose | undefined => {
  if (commitClass === "historic_decision") {
    if (opKind === "approval.deny_scoped") {
      return { relayName: "approval.deny_scoped", purpose: "relay.finish:approval.deny_scoped", scopedDeny: true }
    }
    if (
      opKind === "approval.finish" ||
      opKind === "approvals.finish" ||
      opKind === "policy.finish" ||
      opKind === "unfreeze.finish" ||
      opKind === "audit_export.finish" ||
      opKind === "bundle_template.finish" ||
      opKind === "bundle_activate.finish" ||
      opKind === "bundle_remove.finish"
    ) {
      return { relayName: opKind, purpose: `relay.finish:${opKind}`, scopedDeny: false }
    }
    return undefined
  }
  if (opKind === "signin.finish") {
    return { relayName: null, purpose: "gate.signin_finish", scopedDeny: false }
  }
  if (opKind === "push.subscribe" || opKind === "push.apns" || opKind === "push.apns_v1") {
    return { relayName: null, purpose: "gate.push_write", scopedDeny: false }
  }
  return undefined
}

export interface PreparedPendingCommitRecord {
  readonly vault_id: string
  readonly commit_id: string
  readonly commit_class: "historic_decision" | "live_publication"
  readonly op_kind: string
  readonly enforcement_generation: string
  readonly auth_id: string
  readonly body_sha256: string
  readonly ceremony_id: string
  readonly payload_sha256: string
  readonly device_id: string | null
  readonly passkey_id: string
  readonly approval_id?: string
  readonly local_redo_payload_json?: string | null
}

/**
 * Verifies a signed `CommitAbortExistingResponse` against Gate's prepared pending-commit row
 * (including auth_id, body_sha256, ceremony_id, op_kind/purpose/relay_name, generation, and signer)
 * and resolves the authenticated redo payload bytes (supporting local pending-bytes fallback
 * ONLY when their exact SHA-256 equals both `pending.payload_sha256` and `receipt.payload_sha256`).
 */
export const verifyPreparedRedoAuthority = (
  seamSecret: string,
  expectedUiOrigin: string,
  expectedVaultOrigin: string,
  pending: PreparedPendingCommitRecord,
  recovered: CommitAbortExistingResponse,
): Effect.Effect<{ readonly receipt: CommitAuthorizeReceipt; readonly redoPayloadJson: string | null }, ProxyDeviceError> => {
  const fail = (detail: string) =>
    Effect.fail(new ProxyDeviceError({ status: 403, code: "seam_binding_mismatch", detail, transient: false }))
  const r = recovered.receipt
  if (!verifyCommitReceiptMac(seamSecret, r)) {
    return Effect.fail(new ProxyDeviceError({ status: 502, code: "seam_mac_invalid", detail: "CommitAuthorizeReceipt MAC invalid", transient: false }))
  }
  const wantPurpose = expectedCommitPurposeForOpKind(pending.commit_class, pending.op_kind)
  if (wantPurpose === undefined) {
    return fail(`unsupported commit op_kind ${pending.op_kind} for ${pending.commit_class}`)
  }
  if (
    r.vault_id !== pending.vault_id ||
    r.commit_id !== pending.commit_id ||
    r.commit_class !== pending.commit_class ||
    r.enforcement_generation !== pending.enforcement_generation ||
    r.auth_id !== pending.auth_id ||
    r.body_sha256 !== pending.body_sha256 ||
    r.ceremony_id !== pending.ceremony_id ||
    r.payload_sha256 !== pending.payload_sha256 ||
    r.device_id !== pending.device_id ||
    r.passkey_id !== pending.passkey_id ||
    r.relay_name !== wantPurpose.relayName ||
    r.purpose !== wantPurpose.purpose ||
    r.ui_origin !== expectedUiOrigin ||
    r.vault_origin !== expectedVaultOrigin
  ) {
    return fail("signed recovery receipt does not match prepared pending commit authority")
  }
  if (wantPurpose.scopedDeny) {
    if (r.device_id !== null || r.approval_id !== pending.approval_id) {
      return fail("scoped-deny recovery receipt must bind exact approval_id with null device_id")
    }
  } else if (r.device_id === null) {
    return fail("known-device recovery receipt cannot have null device_id")
  }
  if (pending.commit_class === "live_publication") {
    if (recovered.redo_payload_json !== undefined && recovered.redo_payload_json !== null) {
      return fail("Class 2 recovery must not carry historic redo_payload_json")
    }
    return Effect.succeed({ receipt: r, redoPayloadJson: null })
  }
  const proxyRedo = recovered.redo_payload_json ?? null
  const localRedo = pending.local_redo_payload_json ?? null
  if (proxyRedo !== null && sha256Hex(Buffer.from(proxyRedo, "utf8")) !== r.payload_sha256) {
    return fail("proxy redo_payload_json digest does not match signed receipt payload_sha256")
  }
  if (localRedo !== null && sha256Hex(Buffer.from(localRedo, "utf8")) !== r.payload_sha256) {
    return fail("local pending redo_payload_json digest does not match signed receipt payload_sha256")
  }
  const chosen = proxyRedo ?? localRedo
  if (chosen === null) {
    return fail("Class 1 historic recovery lacks authenticated redo_payload_json")
  }
  return Effect.succeed({ receipt: r, redoPayloadJson: chosen })
}

export const verifyDecisionMac = (seamSecret: string, dec: VaultDeviceDecision): boolean => {
  const { mac, ...unsigned } = dec
  return verifyCanonicalMac(deriveSeamSubkey(seamSecret, subkeyLabels.deviceDecision), macDomains.deviceDecision, unsigned, mac)
}

export const verifyPublicationAllowMac = (seamSecret: string, allow: PublicationAllow): boolean => {
  const { mac, ...unsigned } = allow
  return verifyCanonicalMac(deriveSeamSubkey(seamSecret, subkeyLabels.deviceDecision), macDomains.publicationAllow, unsigned, mac)
}

export const verifyClass2PublishAllowMac = (seamSecret: string, allow: Class2PublishAllow): boolean => {
  const { mac, ...unsigned } = allow
  return verifyCanonicalMac(deriveSeamSubkey(seamSecret, subkeyLabels.deviceDecision), macDomains.class2PublishAllow, unsigned, mac)
}

export const verifyOrdinaryDispatchAllowMac = (seamSecret: string, allow: OrdinaryDispatchAllow): boolean => {
  const { mac, ...unsigned } = allow
  return verifyCanonicalMac(deriveSeamSubkey(seamSecret, subkeyLabels.deviceDecision), macDomains.ordinaryNotifyDispatch, unsigned, mac)
}

export const verifyCommitReceiptMac = (seamSecret: string, receipt: CommitAuthorizeReceipt): boolean => {
  const { mac, ...unsigned } = receipt
  return verifyCanonicalMac(deriveSeamSubkey(seamSecret, subkeyLabels.commitReceipt), macDomains.commitReceipt, unsigned, mac)
}

export const verifyTerminalGapMac = (seamSecret: string, gap: TerminalGap): boolean => {
  const { proxy_gap_mac, ...unsigned } = gap
  return verifyCanonicalMac(deriveSeamSubkey(seamSecret, subkeyLabels.commitReceipt), macDomains.terminalGap, unsigned, proxy_gap_mac)
}

export const verifyCommitAbortProvenanceMac = (seamSecret: string, prov: CommitAbortProvenance): boolean => {
  const { provenance_mac, ...unsigned } = prov
  return verifyCanonicalMac(deriveSeamSubkey(seamSecret, subkeyLabels.commitReceipt), macDomains.commitAbortProvenance, unsigned, provenance_mac)
}

export const verifyGenerationBoundaryMac = (seamSecret: string, boundary: GenerationBoundary): boolean => {
  const { generation_boundary_mac, ...unsigned } = boundary
  return verifyCanonicalMac(
    deriveSeamSubkey(seamSecret, subkeyLabels.commitReceipt),
    macDomains.generationBoundary,
    unsigned,
    generation_boundary_mac,
  )
}

// ---------------------------------------------------------------- Request Shapes

export interface AuthorizeRequestInput {
  readonly vault_id: string
  readonly enforcement_generation: string
  readonly device_id: string
  readonly device_revocation_version: string
  readonly global_signout_epoch: string
  readonly passkey_id: string
  readonly session_hash: string
  readonly session_binding_id: string
  readonly purpose: string
  readonly request_digest: string
  readonly proof_header?: string
}

export interface CheckLiveInput {
  readonly vault_id: string
  readonly enforcement_generation: string
  readonly decision_id: string
  readonly device_id: string
  readonly device_revocation_version: string
  readonly global_signout_epoch: string
  readonly session_hash: string
  readonly session_binding_id: string
  readonly passkey_id: string
  readonly method: string
  readonly path_and_query: string
  readonly snapshot_sha256: string
}

export interface CheckLiveCommitInput {
  readonly vault_id: string
  readonly commit_id: string
  readonly commit_seq: string
  readonly commit_class: "live_publication"
  readonly op_kind: "signin.finish" | "push.subscribe" | "push.apns" | "push.apns_v1"
  readonly staged_row_id: string
  readonly staged_row_version: string
  readonly effect_digest: string
  readonly result_sha256: string
  readonly session_hash: string
  readonly session_binding_id: string
  readonly passkey_id: string
  readonly device_id: string
  readonly device_revocation_version: string
  readonly global_signout_epoch: string
  readonly enforcement_generation: string
}

export interface CheckOrdinaryNotifyInput {
  readonly vault_id: string
  readonly dispatch_batch_id: string
  readonly enforcement_generation: string
  readonly notification_id: string
  readonly payload_sha256: string
  readonly recipients: ReadonlyArray<{
    readonly subscription_id: string
    readonly subscription_revision: string
    readonly destination_sha256: string
    readonly device_id: string
    readonly passkey_id: string
    readonly session_binding_id: string
    readonly session_hash: string
    readonly device_revocation_version: string
    readonly global_signout_epoch: string
  }>
}

export interface CommitAuthorizeInput {
  readonly vault_id: string
  readonly enforcement_generation: string
  readonly commit_id: string
  readonly commit_class: "historic_decision" | "live_publication"
  readonly op_kind: string
  readonly relay_name: string | null
  readonly auth_id: string
  readonly ceremony_id: string
  readonly device_id: string
  readonly device_revocation_version: string
  readonly global_signout_epoch: string
  readonly passkey_id: string
  readonly purpose: string
  readonly body_sha256: string
  readonly payload_sha256: string
  readonly result_sha256?: string
  readonly redo_payload_json?: string
  readonly vault_binding_id?: string
  readonly session_binding_id?: string
  readonly session_hash?: string
  readonly session_expires_at?: string
  readonly ui_device_id?: string
  readonly ui_device_public_key?: string
  readonly ui_bind_nonce_hash?: string
  /** Raw `X-Scro-Device-Proof` (`http_v1`) from `POST /api/signin/finish`, required on Class 2 `gate.signin_finish`. */
  readonly proof_header?: string
  /** Raw `signin_tx_binding_id` (`B16`) from `POST /api/signin/start`, used by Proxy to derive the v12 §1.4 handoff hash. */
  readonly signin_tx_binding_id?: string
  /** Derived v12 §1.4 handoff hash `B32(SHA-256("scro/v1/signin-handoff\0" || ceremony_id || "\0" || code_hash_b32 || "\0" || signin_tx_binding_id))` (distinct from raw `signin_tx_binding_id`). */
  readonly handoff_binding_id?: string
  /** Exact raw `POST /api/signin/finish` JSON body (`{ ceremony_id, code }`), verified against `body_sha256` and the witnessed Step 3 handoff code digest. */
  readonly request_body?: string
  readonly request_method?: string
  readonly request_path_and_query?: string
  readonly expires_at: string
}

export interface CommitAuthorizeScopedDenyInput {
  readonly vault_id: string
  readonly enforcement_generation: string
  readonly commit_id: string
  readonly auth_id: string
  readonly approval_id: string
  readonly ceremony_id: string
  readonly passkey_id: string
  readonly body_sha256: string
  readonly payload_sha256: string
  readonly redo_payload_json?: string
  readonly expires_at: string
}

export interface CommitAckedInput {
  readonly vault_id: string
  readonly enforcement_generation: string
  readonly commit_id: string
  readonly commit_seq: string
  readonly commit_class: "historic_decision" | "live_publication" | "generation_boundary"
  readonly outcome: "applied" | "publication_refused" | "terminal_gap_integrated" | "boundary_integrated"
  readonly payload_sha256: string | null
}

export interface CommitReconcileInput {
  readonly vault_id: string
  readonly gate_enforcement_generation: string
  readonly contiguous_terminal_seq: string
  readonly ledger_digest_at_gc_floor?: string
  readonly ledger_digest_at_contiguous: string
  readonly known_entries_above_gc_floor: ReadonlyArray<{
    readonly commit_seq: string
    readonly commit_id: string
    readonly enforcement_generation: string
    readonly commit_class: string
    readonly terminal_kind: string
    readonly payload_sha256: string | null
    readonly proxy_fence_seq: string
  }>
  readonly last_rev_seq: string
}

// ---------------------------------------------------------------- Service Interface & Live Layer

export interface ProxyDevicesShape {
  readonly authorizeRequest: (input: AuthorizeRequestInput) => Effect.Effect<VaultDeviceDecision, ProxyDeviceError>
  readonly checkLive: (input: CheckLiveInput) => Effect.Effect<PublicationAllow, ProxyDeviceError>
  readonly checkLiveCommit: (input: CheckLiveCommitInput) => Effect.Effect<Class2PublishAllow, ProxyDeviceError>
  readonly checkOrdinaryNotify: (input: CheckOrdinaryNotifyInput) => Effect.Effect<OrdinaryDispatchAllow, ProxyDeviceError>
  readonly commitAuthorize: (input: CommitAuthorizeInput) => Effect.Effect<OrdinaryCommitAuthorizeReceipt, ProxyDeviceError>
  readonly commitAuthorizeScopedDeny: (input: CommitAuthorizeScopedDenyInput) => Effect.Effect<ScopedDenyCommitAuthorizeReceipt, ProxyDeviceError>
  readonly commitStatus: (input: {
    readonly vault_id: string
    readonly commit_id: string
    readonly commit_class?: "historic_decision" | "live_publication" | "generation_boundary"
  }) => Effect.Effect<CommitStatusResponse, ProxyDeviceError>
  readonly commitAbortIfAbsent: (input: {
    readonly vault_id: string
    readonly commit_id: string
    readonly commit_class: "historic_decision" | "live_publication"
    readonly op_kind: string
    readonly expected_receipt_generation: string
    readonly expected_current_generation: string
    readonly min_current_fence_seq?: string
    readonly expected_current_witness_hash?: string
    readonly expected_auth_id?: string
    readonly expected_body_sha256?: string
    readonly expected_ceremony_id?: string
    readonly expected_payload_sha256?: string
    readonly expected_device_id?: string | null
    readonly expected_passkey_id?: string
    readonly expected_approval_id?: string
  }) => Effect.Effect<CommitAbortResponse, ProxyDeviceError>
  readonly commitResolveSeq1: (input: {
    readonly vault_id: string
    readonly commit_id: string
    readonly commit_class: "historic_decision" | "live_publication"
    readonly op_kind: string
    readonly expected_receipt_generation: string
    readonly expected_current_generation: string
    readonly mode: "lookup_only" | "abort_if_absent"
    readonly min_current_fence_seq?: string
    readonly expected_current_witness_hash?: string
    readonly expected_auth_id?: string
    readonly expected_body_sha256?: string
    readonly expected_ceremony_id?: string
    readonly expected_payload_sha256?: string
    readonly expected_device_id?: string | null
    readonly expected_passkey_id?: string
    readonly expected_approval_id?: string
  }) => Effect.Effect<CommitAbortResponse, ProxyDeviceError>
  readonly commitAcked: (input: CommitAckedInput) => Effect.Effect<CommitAckedResponse, ProxyDeviceError>
  readonly commitReconcile: (input: CommitReconcileInput) => Effect.Effect<CommitReconcileResponse, ProxyDeviceError>
  readonly sessionEnd: (input: { readonly vault_id: string; readonly session_hash: string; readonly device_id: string }) => Effect.Effect<{ readonly ok: true }, ProxyDeviceError>
  readonly signoutEverywhere: (input: { readonly vault_id: string }) => Effect.Effect<SignoutEverywhereResponse, ProxyDeviceError>
  readonly revocations: (afterSeq: string, limit?: number) => Effect.Effect<RevocationsResponse, ProxyDeviceError>
  readonly securityEvents: (afterSeq: string, limit?: number) => Effect.Effect<SecurityEventsResponse, ProxyDeviceError>
}

const strict: SchemaAST.ParseOptions = { onExcessProperty: "error" }
const seamTimeout = Duration.seconds(5)

const unconfiguredError = new ProxyDeviceError({
  status: 503,
  code: "proxy_unconfigured",
  detail: "SCRO_GATE_PROXY_FETCH_URL and SCRO_GATE_SEAM_SECRET are required for R21 device seam calls",
  transient: true,
})

const decodeError = (status: number, text: string): ProxyDeviceError => {
  const parsed = Schema.decodeUnknownOption(Schema.fromJsonString(ProxyErrorBodySchema))(text)
  const rawCode = parsed._tag === "Some" ? parsed.value.error : undefined
  const fallbackCode = status >= 500 ? "fence_uncertain" : "seam_refused"
  // `seam_mac_invalid` and `seam_binding_mismatch` are strictly local adapter-synthesized codes
  // emitted after verifying a 200 OK response; never accept them from an untrusted non-200 error body.
  const code =
    rawCode === undefined || rawCode === "seam_mac_invalid" || rawCode === "seam_binding_mismatch"
      ? fallbackCode
      : rawCode
  const detail = parsed._tag === "Some" && parsed.value.message !== undefined ? parsed.value.message : `proxy seam answered ${status}`
  const isRollback = status === 503 && (code === "gate_db_rollback_detected" || code === "proxy_rollback_detected")
  return new ProxyDeviceError({
    status,
    code,
    detail,
    transient: isRollback ? false : status >= 500 || code === "fence_uncertain" || code === "fence_unavailable",
  })
}

export class ProxyDevices extends Context.Service<ProxyDevices, ProxyDevicesShape>()(
  "@scro/web/server/proxy-devices/ProxyDevices",
) {
  static readonly layer = Layer.effect(
    ProxyDevices,
    Effect.gen(function* () {
      const config = yield* WebConfig
      if (config.brokerFetch === undefined || config.seamSecret === undefined) {
        const fail = Effect.fail(unconfiguredError)
        return ProxyDevices.of({
          authorizeRequest: () => fail,
          checkLive: () => fail,
          checkLiveCommit: () => fail,
          checkOrdinaryNotify: () => fail,
          commitAuthorize: () => fail,
          commitAuthorizeScopedDeny: () => fail,
          commitStatus: () => fail,
          commitAbortIfAbsent: () => fail,
          commitResolveSeq1: () => fail,
          commitAcked: () => fail,
          commitReconcile: () => fail,
          sessionEnd: () => fail,
          signoutEverywhere: () => fail,
          revocations: () => fail,
          securityEvents: () => fail,
        })
      }

      const brokerFetch = config.brokerFetch
      const secretStr = Redacted.value(config.seamSecret)
      const expectedUiOrigin = config.origin
      const expectedVaultOrigin = config.vault?.origin
      const maxSeamTokenTtlS = 15n

      const checkBoundedTtl = (issuedAtS: string, expiresAtS: string, nowS: bigint): boolean => {
        const issued = BigInt(issuedAtS)
        const expires = BigInt(expiresAtS)
        return issued <= expires && expires - issued <= maxSeamTokenTtlS && nowS < expires
      }

      const requestJson = <A>(
        method: "GET" | "POST",
        path: string,
        body: unknown,
        schema: Schema.Decoder<A>,
        verifyMac?: (decoded: A) => boolean,
        verifyBinding?: (decoded: A, nowS: bigint) => { readonly code: string; readonly detail: string } | undefined,
      ): Effect.Effect<A, ProxyDeviceError> =>
        Effect.gen(function* () {
          const target = yield* fetchListenerTarget(brokerFetch, path).pipe(
            Effect.mapError((e) => new ProxyDeviceError({ status: 503, code: "proxy_unconfigured", detail: e.message, transient: true })),
          )
          const reply = yield* Effect.tryPromise({
            try: async (signal) => {
              const init: RequestInit = {
                method,
                headers: {
                  authorization: `Bearer ${secretStr}`,
                  ...(method === "POST" ? { "content-type": "application/json" } : {}),
                },
                redirect: "manual",
                signal,
                ...(method === "POST" ? { body: JSON.stringify(body) } : {}),
              }
              const resp = await fetchProxySeam(target, init)
              return { status: resp.status, text: await resp.text() }
            },
            catch: (cause) =>
              new ProxyDeviceError({
                status: 503,
                code: "fence_uncertain",
                detail: `proxy seam unreachable: ${cause instanceof Error ? cause.message : "unknown"}`,
                transient: true,
              }),
          }).pipe(
            Effect.timeoutOrElse({
              duration: seamTimeout,
              orElse: () =>
                Effect.fail(
                  new ProxyDeviceError({
                    status: 503,
                    code: "fence_uncertain",
                    detail: "proxy seam timed out after 5 s",
                    transient: true,
                  }),
                ),
            }),
          )
          if (reply.status !== 200) {
            return yield* decodeError(reply.status, reply.text)
          }
          const parsedRaw = yield* Effect.try({
            try: (): unknown => parseStrictJson(reply.text),
            catch: () =>
              new ProxyDeviceError({
                status: 502,
                code: "seam_invalid_response",
                detail: `proxy seam response for ${path} failed strict JSON validation`,
                transient: true,
              }),
          })
          const decoded = yield* Schema.decodeUnknownEffect(schema, strict)(parsedRaw).pipe(
            Effect.mapError(
              () =>
                new ProxyDeviceError({
                  status: 502,
                  code: "seam_invalid_response",
                  detail: `proxy seam response for ${path} failed schema validation`,
                  transient: true,
                }),
            ),
          )
          if (verifyMac !== undefined && !verifyMac(decoded)) {
            return yield* new ProxyDeviceError({
              status: 502,
              code: "seam_mac_invalid",
              detail: `proxy seam response MAC invalid for ${path}`,
              transient: false,
            })
          }
          if (verifyBinding !== undefined) {
            const nowMs = yield* Clock.currentTimeMillis
            const nowS = BigInt(Math.floor(nowMs / 1000))
            const bindingErr = verifyBinding(decoded, nowS)
            if (bindingErr !== undefined) {
              return yield* new ProxyDeviceError({
                status: 403,
                code: bindingErr.code,
                detail: bindingErr.detail,
                transient: false,
              })
            }
          }
          return decoded
        })

      const missingVaultOriginError = new ProxyDeviceError({
        status: 503,
        code: "proxy_unconfigured",
        detail: "SCRO_GATE_VAULT_URL is required before issuing R21 authority-bearing seam requests",
        transient: false,
      })

      return ProxyDevices.of({
        authorizeRequest: (input) =>
          expectedVaultOrigin === undefined
            ? Effect.fail(missingVaultOriginError)
            : requestJson(
                "POST",
                "/v1/devices/authorize-request",
                input,
                VaultDeviceDecisionSchema,
                (d) => verifyDecisionMac(secretStr, d),
                (d, nowS) => {
                  if (nowS >= BigInt(d.expires_at_s)) {
                    return { code: "seam_expired", detail: "VaultDeviceDecision expired" }
                  }
                  if (
                    d.vault_id !== input.vault_id ||
                    d.enforcement_generation !== input.enforcement_generation ||
                    d.purpose !== input.purpose ||
                    d.request_digest !== input.request_digest ||
                    d.device_id !== input.device_id ||
                    d.device_revocation_version !== input.device_revocation_version ||
                    d.global_signout_epoch !== input.global_signout_epoch ||
                    d.passkey_id !== input.passkey_id ||
                    d.session_hash !== input.session_hash ||
                    d.session_binding_id !== input.session_binding_id ||
                    d.ui_origin !== expectedUiOrigin ||
                    d.vault_origin !== expectedVaultOrigin
                  ) {
                    return { code: "seam_binding_mismatch", detail: "VaultDeviceDecision fields do not match request" }
                  }
                  return undefined
                },
              ),
        checkLive: (input) =>
          requestJson(
            "POST",
            "/v1/devices/check-live",
            input,
            PublicationAllowSchema,
            (a) => verifyPublicationAllowMac(secretStr, a),
            (a) => {
              if (
                a.vault_id !== input.vault_id ||
                a.decision_id !== input.decision_id ||
                a.device_id !== input.device_id ||
                a.device_revocation_version !== input.device_revocation_version ||
                a.enforcement_generation !== input.enforcement_generation ||
                a.global_signout_epoch !== input.global_signout_epoch ||
                a.method !== input.method ||
                a.passkey_id !== input.passkey_id ||
                a.path_and_query !== input.path_and_query ||
                a.session_binding_id !== input.session_binding_id ||
                a.session_hash !== input.session_hash ||
                a.snapshot_sha256 !== input.snapshot_sha256
              ) {
                return { code: "seam_binding_mismatch", detail: "PublicationAllow fields do not match request" }
              }
              return undefined
            },
          ),
        checkLiveCommit: (input) =>
          requestJson(
            "POST",
            "/v1/devices/check-live-commit",
            input,
            Class2PublishAllowSchema,
            (a) => verifyClass2PublishAllowMac(secretStr, a),
            (a, nowS) => {
              if (!checkBoundedTtl(a.issued_at_s, a.expires_at_s, nowS)) {
                return { code: "seam_expired", detail: "Class2PublishAllow expired or exceeds 15s window" }
              }
              if (
                a.vault_id !== input.vault_id ||
                a.commit_id !== input.commit_id ||
                a.commit_seq !== input.commit_seq ||
                a.commit_class !== input.commit_class ||
                a.op_kind !== input.op_kind ||
                a.staged_row_id !== input.staged_row_id ||
                a.staged_row_version !== input.staged_row_version ||
                a.effect_digest !== input.effect_digest ||
                a.result_sha256 !== input.result_sha256 ||
                a.session_hash !== input.session_hash ||
                a.session_binding_id !== input.session_binding_id ||
                a.passkey_id !== input.passkey_id ||
                a.device_id !== input.device_id ||
                a.device_revocation_version !== input.device_revocation_version ||
                a.global_signout_epoch !== input.global_signout_epoch ||
                a.enforcement_generation !== input.enforcement_generation
              ) {
                return { code: "permit_commit_mismatch", detail: "Class2PublishAllow fields do not match staged commit" }
              }
              return undefined
            },
          ),
        checkOrdinaryNotify: (input) =>
          requestJson(
            "POST",
            "/v1/devices/check-ordinary-notify",
            input,
            OrdinaryDispatchAllowSchema,
            (a) => verifyOrdinaryDispatchAllowMac(secretStr, a),
            (a, nowS) => {
              if (!checkBoundedTtl(a.issued_at_s, a.expires_at_s, nowS)) {
                return { code: "seam_expired", detail: "OrdinaryDispatchAllow expired or exceeds 15s window" }
              }
              if (
                a.vault_id !== input.vault_id ||
                a.dispatch_batch_id !== input.dispatch_batch_id ||
                a.enforcement_generation !== input.enforcement_generation ||
                a.notification_id !== input.notification_id ||
                a.payload_sha256 !== input.payload_sha256
              ) {
                return { code: "seam_binding_mismatch", detail: "OrdinaryDispatchAllow header fields do not match request" }
              }
              const bySub = new Map(input.recipients.map((r) => [r.subscription_id, r]))
              const seen = new Set<string>()
              for (const auth of a.authorized_recipients) {
                if (seen.has(auth.subscription_id)) {
                  return { code: "seam_binding_mismatch", detail: "duplicate authorized subscription_id" }
                }
                seen.add(auth.subscription_id)
                const reqRec = bySub.get(auth.subscription_id)
                if (
                  reqRec === undefined ||
                  auth.subscription_revision !== reqRec.subscription_revision ||
                  auth.destination_sha256 !== reqRec.destination_sha256 ||
                  auth.device_id !== reqRec.device_id ||
                  auth.passkey_id !== reqRec.passkey_id ||
                  auth.session_binding_id !== reqRec.session_binding_id ||
                  auth.session_hash !== reqRec.session_hash ||
                  auth.device_revocation_version !== reqRec.device_revocation_version ||
                  a.global_signout_epoch !== reqRec.global_signout_epoch
                ) {
                  return { code: "seam_binding_mismatch", detail: "OrdinaryDispatchAllow authorized recipient does not match request" }
                }
              }
              for (const rej of a.rejected_recipients) {
                if (seen.has(rej.subscription_id) || !bySub.has(rej.subscription_id)) {
                  return { code: "seam_binding_mismatch", detail: "OrdinaryDispatchAllow rejected recipient does not match request" }
                }
                seen.add(rej.subscription_id)
              }
              return undefined
            },
          ),
        commitAuthorize: (input) =>
          expectedVaultOrigin === undefined
            ? Effect.fail(missingVaultOriginError)
            : requestJson(
                "POST",
                "/v1/devices/commit-authorize",
                input,
                OrdinaryCommitAuthorizeReceiptSchema,
                (r) => verifyCommitReceiptMac(secretStr, r),
                (r) => {
                  if (
                    r.device_id !== input.device_id ||
                    r.device_revocation_version !== input.device_revocation_version ||
                    r.global_signout_epoch !== input.global_signout_epoch ||
                    r.purpose !== input.purpose ||
                    r.purpose === "relay.finish:approval.deny_scoped" ||
                    r.relay_name !== input.relay_name ||
                    r.relay_name === "approval.deny_scoped" ||
                    r.vault_id !== input.vault_id ||
                    r.enforcement_generation !== input.enforcement_generation ||
                    r.commit_id !== input.commit_id ||
                    r.commit_class !== input.commit_class ||
                    r.auth_id !== input.auth_id ||
                    r.ceremony_id !== input.ceremony_id ||
                    r.passkey_id !== input.passkey_id ||
                    r.body_sha256 !== input.body_sha256 ||
                    r.payload_sha256 !== input.payload_sha256 ||
                    r.ui_origin !== expectedUiOrigin ||
                    r.vault_origin !== expectedVaultOrigin ||
                    r.vault_binding_id !== input.vault_binding_id ||
                    r.session_binding_id !== input.session_binding_id ||
                    r.session_hash !== input.session_hash
                  ) {
                    return { code: "permit_commit_mismatch", detail: "CommitAuthorizeReceipt does not match ordinary known-device request" }
                  }
                  return undefined
                },
              ),
        commitAuthorizeScopedDeny: (input) =>
          expectedVaultOrigin === undefined
            ? Effect.fail(missingVaultOriginError)
            : requestJson(
                "POST",
                "/v1/devices/commit-authorize-scoped-deny",
                input,
                ScopedDenyCommitAuthorizeReceiptSchema,
                (r) => verifyCommitReceiptMac(secretStr, r),
                (r) => {
                  if (
                    r.approval_id !== input.approval_id ||
                    r.vault_id !== input.vault_id ||
                    r.enforcement_generation !== input.enforcement_generation ||
                    r.commit_id !== input.commit_id ||
                    r.auth_id !== input.auth_id ||
                    r.ceremony_id !== input.ceremony_id ||
                    r.passkey_id !== input.passkey_id ||
                    r.body_sha256 !== input.body_sha256 ||
                    r.payload_sha256 !== input.payload_sha256 ||
                    r.ui_origin !== expectedUiOrigin ||
                    r.vault_origin !== expectedVaultOrigin
                  ) {
                    return { code: "permit_commit_mismatch", detail: "CommitAuthorizeReceipt does not match passkey-only scoped-deny request" }
                  }
                  return undefined
                },
              ),
        commitStatus: (input) =>
          requestJson(
            "POST",
            "/v1/devices/commit-status",
            { vault_id: input.vault_id, commit_id: input.commit_id },
            CommitStatusResponseSchema,
            undefined,
            (res) => {
              if (res.status !== "absent") {
                if (res.commit_id !== input.commit_id) {
                  return { code: "seam_binding_mismatch", detail: "commitStatus commit_id does not match request" }
                }
                if (input.commit_class !== undefined && res.commit_class !== input.commit_class) {
                  return { code: "seam_binding_mismatch", detail: "commitStatus commit_class does not match request" }
                }
              }
              return undefined
            },
          ),
        commitAbortIfAbsent: (input) => {
          if (expectedVaultOrigin === undefined) {
            return Effect.fail(missingVaultOriginError)
          }
          const wantPurpose = expectedCommitPurposeForOpKind(input.commit_class, input.op_kind)
          if (wantPurpose === undefined) {
            return Effect.fail(
              new ProxyDeviceError({
                status: 400,
                code: "seam_binding_mismatch",
                detail: `unsupported commitAbortIfAbsent op_kind ${input.op_kind} for ${input.commit_class}`,
                transient: false,
              }),
            )
          }
          if (!isValidDPlus(input.expected_receipt_generation) || !isValidDPlus(input.expected_current_generation)) {
            return Effect.fail(
              new ProxyDeviceError({
                status: 400,
                code: "seam_binding_mismatch",
                detail: "commitAbortIfAbsent requires valid D+ expected_receipt_generation and expected_current_generation",
                transient: false,
              }),
            )
          }
          if (BigInt(input.expected_current_generation) < BigInt(input.expected_receipt_generation)) {
            return Effect.fail(
              new ProxyDeviceError({
                status: 400,
                code: "seam_binding_mismatch",
                detail: "expected_current_generation cannot predate expected_receipt_generation",
                transient: false,
              }),
            )
          }
          return Effect.suspend(() => {
            const requestNonce = randomBytes(16).toString("base64url")
            return requestJson(
              "POST",
              "/v1/devices/commit-abort-if-absent",
              {
                vault_id: input.vault_id,
                commit_id: input.commit_id,
                commit_class: input.commit_class,
                op_kind: input.op_kind,
                expected_current_generation: input.expected_current_generation,
                request_nonce: requestNonce,
              },
              CommitAbortResponseSchema,
              (res) => {
                if (res.status !== "authorized") {
                  return (
                    verifyTerminalGapMac(secretStr, res.terminal_gap) &&
                    verifyCommitAbortProvenanceMac(secretStr, res.provenance) &&
                    (res.generation_boundaries === undefined ||
                      res.generation_boundaries.every((b) => verifyGenerationBoundaryMac(secretStr, b)))
                  )
                }
                return verifyCommitReceiptMac(secretStr, res.receipt)
              },
              (res) => {
                if (res.status !== "authorized") {
                  const wantKind = res.status === "aborted_by_recovery" ? "terminal_gap_aborted" : "terminal_gap_rejected"
                  const p = res.provenance
                  if (
                    res.terminal_gap.vault_id !== input.vault_id ||
                    res.terminal_gap.commit_id !== input.commit_id ||
                    res.terminal_gap.commit_class !== input.commit_class ||
                    res.terminal_gap.terminal_kind !== wantKind ||
                    p.vault_id !== input.vault_id ||
                    p.commit_id !== input.commit_id ||
                    p.commit_class !== input.commit_class ||
                    p.commit_seq !== res.terminal_gap.commit_seq ||
                    p.status !== res.status ||
                    p.already_existed !== res.already_existed ||
                    p.gap_enforcement_generation !== res.terminal_gap.enforcement_generation ||
                    p.terminal_gap_mac !== res.terminal_gap.proxy_gap_mac ||
                    p.request_nonce !== requestNonce ||
                    p.current_enforcement_generation !== input.expected_current_generation ||
                    BigInt(p.current_fence_seq) < BigInt(res.terminal_gap.committed_fence_seq) ||
                    (input.min_current_fence_seq !== undefined &&
                      BigInt(p.current_fence_seq) < BigInt(input.min_current_fence_seq)) ||
                    (input.expected_current_witness_hash !== undefined &&
                      p.current_witness_hash !== input.expected_current_witness_hash)
                  ) {
                    return { code: "seam_binding_mismatch", detail: "TerminalGap or signed provenance does not match commitAbortIfAbsent request" }
                  }
                  const verifyGapBridged = (): boolean => {
                    const currentGen = p.current_enforcement_generation
                    if (res.terminal_gap.enforcement_generation === currentGen) return true
                    const boundaries = res.generation_boundaries
                    if (boundaries === undefined || boundaries.length === 0) return false
                    let curGen = BigInt(res.terminal_gap.enforcement_generation)
                    let minSeq = BigInt(res.terminal_gap.commit_seq)
                    let minFenceSeq = BigInt(res.terminal_gap.committed_fence_seq)
                    const maxFenceSeq = BigInt(p.current_fence_seq)
                    for (const b of boundaries) {
                      if (b.vault_id !== input.vault_id) return false
                      const prevGen = BigInt(b.prev_generation)
                      const nextGen = BigInt(b.new_generation)
                      if (prevGen !== curGen || nextGen !== curGen + 1n) return false
                      const bSeq = BigInt(b.boundary_commit_seq)
                      const bFenceSeq = BigInt(b.committed_fence_seq)
                      if (bSeq <= minSeq || bFenceSeq <= minFenceSeq || bFenceSeq > maxFenceSeq) return false
                      curGen = nextGen
                      minSeq = bSeq
                      minFenceSeq = bFenceSeq
                    }
                    return curGen === BigInt(currentGen)
                  }
                  if (res.status === "rejected") {
                    if (!p.already_existed) {
                      return { code: "seam_binding_mismatch", detail: "rejected TerminalGap must carry authenticated already_existed:true provenance" }
                    }
                    if (res.terminal_gap.enforcement_generation !== input.expected_receipt_generation) {
                      return { code: "seam_binding_mismatch", detail: "rejected TerminalGap generation must match original pending commit generation" }
                    }
                    if (!verifyGapBridged()) {
                      return { code: "seam_binding_mismatch", detail: "prior-generation rejected TerminalGap lacks authenticated +1 generation boundary bridge within Fence order" }
                    }
                  } else if (p.already_existed) {
                    if (BigInt(res.terminal_gap.enforcement_generation) < BigInt(input.expected_receipt_generation)) {
                      return { code: "seam_binding_mismatch", detail: "retained aborted TerminalGap generation predates pending commit generation" }
                    }
                    if (!verifyGapBridged()) {
                      return { code: "seam_binding_mismatch", detail: "prior-generation retained aborted TerminalGap lacks authenticated +1 generation boundary bridge within Fence order" }
                    }
                  } else {
                    if (res.terminal_gap.enforcement_generation !== p.current_enforcement_generation) {
                      return { code: "seam_binding_mismatch", detail: "fresh aborted TerminalGap generation must match current Fence generation" }
                    }
                    if (BigInt(res.terminal_gap.enforcement_generation) < BigInt(input.expected_receipt_generation)) {
                      return { code: "seam_binding_mismatch", detail: "fresh aborted TerminalGap generation predates pending commit generation" }
                    }
                  }
                  return undefined
                }
                const r = res.receipt
                if (
                  r.vault_id !== input.vault_id ||
                  r.commit_id !== input.commit_id ||
                  r.commit_class !== input.commit_class ||
                  r.relay_name !== wantPurpose.relayName ||
                  r.purpose !== wantPurpose.purpose ||
                  r.ui_origin !== expectedUiOrigin ||
                  r.vault_origin !== expectedVaultOrigin ||
                  r.enforcement_generation !== input.expected_receipt_generation ||
                  (input.expected_auth_id !== undefined && r.auth_id !== input.expected_auth_id) ||
                  (input.expected_body_sha256 !== undefined && r.body_sha256 !== input.expected_body_sha256) ||
                  (input.expected_ceremony_id !== undefined && r.ceremony_id !== input.expected_ceremony_id) ||
                  (input.expected_payload_sha256 !== undefined && r.payload_sha256 !== input.expected_payload_sha256) ||
                  (input.expected_device_id !== undefined && r.device_id !== input.expected_device_id) ||
                  (input.expected_passkey_id !== undefined && r.passkey_id !== input.expected_passkey_id)
                ) {
                  return { code: "seam_binding_mismatch", detail: "existing authorized CommitAuthorizeReceipt does not match request" }
                }
                if (wantPurpose.scopedDeny) {
                  if (r.device_id !== null || (input.expected_approval_id !== undefined && r.approval_id !== input.expected_approval_id)) {
                    return { code: "seam_binding_mismatch", detail: "scoped-deny recovery receipt binding mismatch" }
                  }
                } else if (r.device_id === null) {
                  return { code: "seam_binding_mismatch", detail: "known-device recovery receipt cannot have null device_id" }
                }
                if (input.commit_class === "live_publication") {
                  if (res.redo_payload_json !== undefined && res.redo_payload_json !== null) {
                    return { code: "seam_binding_mismatch", detail: "Class 2 recovery receipt must not carry redo_payload_json" }
                  }
                } else if (res.redo_payload_json !== undefined && res.redo_payload_json !== null) {
                  const redoSha = sha256Hex(Buffer.from(res.redo_payload_json, "utf8"))
                  if (redoSha !== r.payload_sha256) {
                    return { code: "seam_binding_mismatch", detail: "redo_payload_json digest does not match signed receipt payload_sha256" }
                  }
                }
                return undefined
              },
            )
          })
        },
        commitResolveSeq1: (input) => {
          if (expectedVaultOrigin === undefined) {
            return Effect.fail(missingVaultOriginError)
          }
          const wantPurpose = expectedCommitPurposeForOpKind(input.commit_class, input.op_kind)
          if (wantPurpose === undefined) {
            return Effect.fail(
              new ProxyDeviceError({
                status: 400,
                code: "seam_binding_mismatch",
                detail: `unsupported commitResolveSeq1 op_kind ${input.op_kind} for ${input.commit_class}`,
                transient: false,
              }),
            )
          }
          if (!isValidDPlus(input.expected_receipt_generation) || !isValidDPlus(input.expected_current_generation)) {
            return Effect.fail(
              new ProxyDeviceError({
                status: 400,
                code: "seam_binding_mismatch",
                detail: "commitResolveSeq1 requires valid D+ expected_receipt_generation and expected_current_generation",
                transient: false,
              }),
            )
          }
          if (BigInt(input.expected_current_generation) < BigInt(input.expected_receipt_generation)) {
            return Effect.fail(
              new ProxyDeviceError({
                status: 400,
                code: "seam_binding_mismatch",
                detail: "expected_current_generation cannot predate expected_receipt_generation",
                transient: false,
              }),
            )
          }
          return Effect.suspend(() => {
            const requestNonce = randomBytes(16).toString("base64url")
            return requestJson(
              "POST",
              "/v1/devices/commit-resolve-seq1",
              {
                vault_id: input.vault_id,
                commit_id: input.commit_id,
                commit_class: input.commit_class,
                op_kind: input.op_kind,
                expected_current_generation: input.expected_current_generation,
                request_nonce: requestNonce,
                mode: input.mode,
              },
              CommitAbortResponseSchema,
              (res) => {
                if (res.status !== "authorized") {
                  return (
                    verifyTerminalGapMac(secretStr, res.terminal_gap) &&
                    verifyCommitAbortProvenanceMac(secretStr, res.provenance) &&
                    (res.generation_boundaries === undefined ||
                      res.generation_boundaries.every((b) => verifyGenerationBoundaryMac(secretStr, b)))
                  )
                }
                return verifyCommitReceiptMac(secretStr, res.receipt)
              },
              (res) => {
                if (res.status !== "authorized") {
                  const wantKind = res.status === "aborted_by_recovery" ? "terminal_gap_aborted" : "terminal_gap_rejected"
                  const p = res.provenance
                  if (
                    res.terminal_gap.commit_seq !== "1" ||
                    p.commit_seq !== "1" ||
                    (input.mode === "lookup_only" && (!res.already_existed || !p.already_existed)) ||
                    res.terminal_gap.vault_id !== input.vault_id ||
                    res.terminal_gap.commit_id !== input.commit_id ||
                    res.terminal_gap.commit_class !== input.commit_class ||
                    res.terminal_gap.terminal_kind !== wantKind ||
                    p.vault_id !== input.vault_id ||
                    p.commit_id !== input.commit_id ||
                    p.commit_class !== input.commit_class ||
                    p.commit_seq !== res.terminal_gap.commit_seq ||
                    p.status !== res.status ||
                    p.already_existed !== res.already_existed ||
                    p.gap_enforcement_generation !== res.terminal_gap.enforcement_generation ||
                    p.terminal_gap_mac !== res.terminal_gap.proxy_gap_mac ||
                    p.request_nonce !== requestNonce ||
                    p.current_enforcement_generation !== input.expected_current_generation ||
                    BigInt(p.current_fence_seq) < BigInt(res.terminal_gap.committed_fence_seq) ||
                    (input.min_current_fence_seq !== undefined &&
                      BigInt(p.current_fence_seq) < BigInt(input.min_current_fence_seq)) ||
                    (input.expected_current_witness_hash !== undefined &&
                      p.current_witness_hash !== input.expected_current_witness_hash)
                  ) {
                    return { code: "seam_binding_mismatch", detail: "TerminalGap or signed provenance does not match commitResolveSeq1 request" }
                  }
                  const verifyGapBridged = (): boolean => {
                    const currentGen = p.current_enforcement_generation
                    if (res.terminal_gap.enforcement_generation === currentGen) return true
                    const boundaries = res.generation_boundaries
                    if (boundaries === undefined || boundaries.length === 0) return false
                    let curGen = BigInt(res.terminal_gap.enforcement_generation)
                    let minSeq = BigInt(res.terminal_gap.commit_seq)
                    let minFenceSeq = BigInt(res.terminal_gap.committed_fence_seq)
                    const maxFenceSeq = BigInt(p.current_fence_seq)
                    for (const b of boundaries) {
                      if (b.vault_id !== input.vault_id) return false
                      const prevGen = BigInt(b.prev_generation)
                      const nextGen = BigInt(b.new_generation)
                      if (prevGen !== curGen || nextGen !== curGen + 1n) return false
                      const bSeq = BigInt(b.boundary_commit_seq)
                      const bFenceSeq = BigInt(b.committed_fence_seq)
                      if (bSeq <= minSeq || bFenceSeq <= minFenceSeq || bFenceSeq > maxFenceSeq) return false
                      curGen = nextGen
                      minSeq = bSeq
                      minFenceSeq = bFenceSeq
                    }
                    return curGen === BigInt(currentGen)
                  }
                  if (res.status === "rejected") {
                    if (!p.already_existed || res.terminal_gap.enforcement_generation !== input.expected_receipt_generation || !verifyGapBridged()) {
                      return { code: "seam_binding_mismatch", detail: "rejected seq-1 TerminalGap provenance mismatch" }
                    }
                  } else if (p.already_existed) {
                    if (BigInt(res.terminal_gap.enforcement_generation) < BigInt(input.expected_receipt_generation) || !verifyGapBridged()) {
                      return { code: "seam_binding_mismatch", detail: "retained aborted seq-1 TerminalGap provenance mismatch" }
                    }
                  } else {
                    if (
                      res.terminal_gap.enforcement_generation !== p.current_enforcement_generation ||
                      BigInt(res.terminal_gap.enforcement_generation) < BigInt(input.expected_receipt_generation)
                    ) {
                      return { code: "seam_binding_mismatch", detail: "fresh aborted seq-1 TerminalGap generation mismatch" }
                    }
                  }
                  return undefined
                }
                const r = res.receipt
                if (
                  r.commit_seq !== "1" ||
                  r.vault_id !== input.vault_id ||
                  r.commit_id !== input.commit_id ||
                  r.commit_class !== input.commit_class ||
                  r.relay_name !== wantPurpose.relayName ||
                  r.purpose !== wantPurpose.purpose ||
                  r.ui_origin !== expectedUiOrigin ||
                  r.vault_origin !== expectedVaultOrigin ||
                  r.enforcement_generation !== input.expected_receipt_generation ||
                  (input.expected_auth_id !== undefined && r.auth_id !== input.expected_auth_id) ||
                  (input.expected_body_sha256 !== undefined && r.body_sha256 !== input.expected_body_sha256) ||
                  (input.expected_ceremony_id !== undefined && r.ceremony_id !== input.expected_ceremony_id) ||
                  (input.expected_payload_sha256 !== undefined && r.payload_sha256 !== input.expected_payload_sha256) ||
                  (input.expected_device_id !== undefined && r.device_id !== input.expected_device_id) ||
                  (input.expected_passkey_id !== undefined && r.passkey_id !== input.expected_passkey_id)
                ) {
                  return { code: "seam_binding_mismatch", detail: "existing authorized seq-1 CommitAuthorizeReceipt does not match request" }
                }
                if (wantPurpose.scopedDeny) {
                  if (r.device_id !== null || (input.expected_approval_id !== undefined && r.approval_id !== input.expected_approval_id)) {
                    return { code: "seam_binding_mismatch", detail: "scoped-deny seq-1 recovery receipt binding mismatch" }
                  }
                } else if (r.device_id === null) {
                  return { code: "seam_binding_mismatch", detail: "known-device seq-1 recovery receipt cannot have null device_id" }
                }
                if (input.commit_class === "live_publication") {
                  if (res.redo_payload_json !== undefined && res.redo_payload_json !== null) {
                    return { code: "seam_binding_mismatch", detail: "Class 2 seq-1 recovery receipt must not carry redo_payload_json" }
                  }
                } else if (res.redo_payload_json !== undefined && res.redo_payload_json !== null) {
                  const redoSha = sha256Hex(Buffer.from(res.redo_payload_json, "utf8"))
                  if (redoSha !== r.payload_sha256) {
                    return { code: "seam_binding_mismatch", detail: "redo_payload_json digest does not match signed seq-1 receipt payload_sha256" }
                  }
                }
                return undefined
              },
            )
          })
        },
        commitAcked: (input) => requestJson("POST", "/v1/devices/commit-acked", input, CommitAckedResponseSchema),
        commitReconcile: (input) =>
          requestJson(
            "POST",
            "/v1/devices/commit-reconcile",
            input,
            CommitReconcileResponseSchema,
            (res) =>
              res.unacked_terminal_gaps.every((g) => verifyTerminalGapMac(secretStr, g)) &&
              res.generation_boundaries.every((b) => verifyGenerationBoundaryMac(secretStr, b)),
            (res) => {
              if (
                res.vault_id !== input.vault_id ||
                res.unacked_terminal_gaps.some((g) => g.vault_id !== input.vault_id) ||
                res.generation_boundaries.some((b) => b.vault_id !== input.vault_id)
              ) {
                return { code: "seam_binding_mismatch", detail: "commitReconcile response vault_id mismatch" }
              }
              return undefined
            },
          ),
        sessionEnd: (input) => requestJson("POST", "/v1/devices/session-end", input, OkResponseSchema),
        signoutEverywhere: (input) => requestJson("POST", "/v1/devices/signout-everywhere", input, SignoutEverywhereResponseSchema),
        revocations: (afterSeq, limit = 100) =>
          requestJson("GET", `/v1/devices/revocations?after_seq=${encodeURIComponent(afterSeq)}&limit=${limit}`, undefined, RevocationsResponseSchema),
        securityEvents: (afterSeq, limit = 100) =>
          requestJson("GET", `/v1/security-events?after_seq=${encodeURIComponent(afterSeq)}&limit=${limit}`, undefined, SecurityEventsResponseSchema),
      })
    }),
  )
}
