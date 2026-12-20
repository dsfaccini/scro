/**
 * R21 v12 cryptographic primitives, strict wire validators, proof envelopes
 * (Types B/C/D and Messages 1/2/3), Gate session cookie v2 MAC, seam MACs,
 * canonical destination digests, Class 2 preimages, and commit-chain hashing.
 */
import { createHash, createHmac, createPublicKey, timingSafeEqual, verify as verifySignature } from "node:crypto"
import { canonicalJson } from "@scro/core"
import { Result } from "effect"

/** SHA-256 hex of the empty byte string. */
export const emptyBodySha256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

/** Maximum size in decoded bytes of an `X-Scro-Device-Proof` header envelope (2 KiB). */
export const maxProofHeaderBytes = 2048

/** Allowed clock skew around `now` for proof timestamps (`±60 s`). */
export const proofTimestampWindowSeconds = 60

/** Replay-cache retention window for consumed `request_nonce` values (`120 s`). */
export const proofReplayWindowMillis = 120_000

/** Max decimal integer value allowed on the wire (`2^63 - 1`). */
const maxInt64 = 9223372036854775807n

export type DeviceKeyAlg = "ES384" | "ES256"
export type DeviceKind = "browser" | "ios"

export type HttpV1Purpose =
  | "vault.read"
  | "gate.read"
  | "gate.push_write"
  | "gate.push_narrow"
  | "gate.session_action"
  | "gate.signin_finish"

export type CommitClass = "historic_decision" | "live_publication" | "generation_boundary"

export type TerminalKind =
  | "applied"
  | "publication_refused"
  | "terminal_gap_aborted"
  | "terminal_gap_rejected"
  | "generation_reset_boundary"

export type EnforcementMode = "uninitialized" | "staged" | "enforced" | "reset_pending" | "fenced"

const b64uPattern = /^[A-Za-z0-9_-]+$/
const hex64Pattern = /^[0-9a-f]{64}$/
const d0Pattern = /^(0|[1-9][0-9]*)$/
const dPlusPattern = /^[1-9][0-9]*$/
const utcSecondsPattern = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/

/** Decodes canonical unpadded base64url of exact byte length, rejecting padding or non-canonical trailing bits. */
export const decodeCanonicalB64u = (value: string, exactBytes: number): Uint8Array | undefined => {
  if (!b64uPattern.test(value)) return undefined
  const buf = Buffer.from(value, "base64url")
  if (buf.length !== exactBytes || buf.toString("base64url") !== value) return undefined
  return new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength)
}

export const isB16 = (value: string): boolean => decodeCanonicalB64u(value, 16) !== undefined
export const isB32 = (value: string): boolean => decodeCanonicalB64u(value, 32) !== undefined
export const isB64 = (value: string): boolean => decodeCanonicalB64u(value, 64) !== undefined
export const isB65 = (value: string): boolean => decodeCanonicalB64u(value, 65) !== undefined
export const isB96 = (value: string): boolean => decodeCanonicalB64u(value, 96) !== undefined
export const isB97 = (value: string): boolean => decodeCanonicalB64u(value, 97) !== undefined
export const isHex64 = (value: string): boolean => hex64Pattern.test(value)

export const isD0 = (value: string): boolean => {
  if (!d0Pattern.test(value)) return false
  return BigInt(value) <= maxInt64
}

export const isDPlus = (value: string): boolean => {
  if (!dPlusPattern.test(value)) return false
  return BigInt(value) <= maxInt64
}

export const isUtcSeconds = (value: string): boolean => {
  if (!utcSecondsPattern.test(value)) return false
  const ms = Date.parse(value)
  if (!Number.isFinite(ms)) return false
  return new Date(ms).toISOString().replace(".000Z", "Z") === value
}

export const sha256Bytes = (input: string | Uint8Array): Uint8Array =>
  new Uint8Array(createHash("sha256").update(input).digest())

export const sha256Hex = (input: string | Uint8Array): string =>
  createHash("sha256").update(input).digest("hex")

export const sha256B32 = (input: string | Uint8Array): string =>
  createHash("sha256").update(input).digest("base64url")

/** Timing-safe comparison of two UTF-8 strings (e.g. hex digests or base64url MACs). */
export const constantTimeEqualString = (a: string, b: string): boolean => {
  const ab = Buffer.from(a, "utf8")
  const bb = Buffer.from(b, "utf8")
  return ab.length === bb.length && timingSafeEqual(ab, bb)
}

/**
 * Strict RFC 8259 JSON object parser rejecting duplicate keys, trailing bytes,
 * lone UTF-16 surrogates, non-plain-object roots, and depth > 32.
 */
export const parseStrictJsonObject = (text: string): Readonly<Record<string, unknown>> | undefined => {
  if (!text.isWellFormed()) return undefined
  let index = 0
  const len = text.length

  const skipWs = () => {
    while (index < len) {
      const ch = text.charCodeAt(index)
      if (ch === 0x20 || ch === 0x09 || ch === 0x0a || ch === 0x0d) index++
      else break
    }
  }

  const parseString = (): string | undefined => {
    if (text.charCodeAt(index) !== 0x22) return undefined
    const start = index
    index++
    while (index < len) {
      const ch = text.charCodeAt(index)
      if (ch === 0x22) {
        index++
        const raw = text.slice(start, index)
        try {
          const parsed: unknown = JSON.parse(raw)
          if (typeof parsed !== "string" || !parsed.isWellFormed()) return undefined
          return parsed
        } catch {
          return undefined
        }
      }
      if (ch === 0x5c) {
        index += 2
        continue
      }
      if (ch < 0x20) return undefined
      index++
    }
    return undefined
  }

  const parseValue = (depth: number): { readonly ok: true; readonly value: unknown } | { readonly ok: false } => {
    if (depth > 32) return { ok: false }
    skipWs()
    if (index >= len) return { ok: false }
    const ch = text.charCodeAt(index)
    if (ch === 0x7b) return parseObject(depth + 1)
    if (ch === 0x5b) return parseArray(depth + 1)
    if (ch === 0x22) {
      const str = parseString()
      return str === undefined ? { ok: false } : { ok: true, value: str }
    }
    if (text.startsWith("true", index)) {
      index += 4
      return { ok: true, value: true }
    }
    if (text.startsWith("false", index)) {
      index += 5
      return { ok: true, value: false }
    }
    if (text.startsWith("null", index)) {
      index += 4
      return { ok: true, value: null }
    }
    const numMatch = /^-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?/.exec(text.slice(index))
    if (numMatch === null) return { ok: false }
    index += numMatch[0].length
    const num = Number(numMatch[0])
    if (!Number.isFinite(num)) return { ok: false }
    return { ok: true, value: num }
  }

  const parseArray = (depth: number): { readonly ok: true; readonly value: ReadonlyArray<unknown> } | { readonly ok: false } => {
    index++ // '['
    const out: Array<unknown> = []
    skipWs()
    if (index < len && text.charCodeAt(index) === 0x5d) {
      index++
      return { ok: true, value: out }
    }
    for (;;) {
      const item = parseValue(depth)
      if (!item.ok) return { ok: false }
      out.push(item.value)
      skipWs()
      if (index >= len) return { ok: false }
      const sep = text.charCodeAt(index)
      if (sep === 0x5d) {
        index++
        return { ok: true, value: out }
      }
      if (sep !== 0x2c) return { ok: false }
      index++
    }
  }

  const parseObject = (
    depth: number,
  ): { readonly ok: true; readonly value: Readonly<Record<string, unknown>> } | { readonly ok: false } => {
    index++ // '{'
    const out: Record<string, unknown> = {}
    const seen = new Set<string>()
    skipWs()
    if (index < len && text.charCodeAt(index) === 0x7d) {
      index++
      return { ok: true, value: out }
    }
    for (;;) {
      skipWs()
      const key = parseString()
      if (key === undefined || seen.has(key)) return { ok: false }
      seen.add(key)
      skipWs()
      if (index >= len || text.charCodeAt(index) !== 0x3a) return { ok: false }
      index++
      const val = parseValue(depth)
      if (!val.ok) return { ok: false }
      Object.defineProperty(out, key, { value: val.value, enumerable: true, configurable: true, writable: true })
      skipWs()
      if (index >= len) return { ok: false }
      const sep = text.charCodeAt(index)
      if (sep === 0x7d) {
        index++
        return { ok: true, value: out }
      }
      if (sep !== 0x2c) return { ok: false }
      index++
    }
  }

  skipWs()
  if (index >= len || text.charCodeAt(index) !== 0x7b) return undefined
  const root = parseObject(1)
  if (!root.ok) return undefined
  skipWs()
  if (index !== len) return undefined
  return root.value
}

/** Validates an uncompressed X9.63 public key for `alg` and returns a `node:crypto` KeyObject. */
export const importRawEcPublicKey = (alg: DeviceKeyAlg, publicKeyB64u: string) => {
  const expectedLen = alg === "ES384" ? 97 : 65
  const coordLen = alg === "ES384" ? 48 : 32
  const crv = alg === "ES384" ? "P-384" : "P-256"
  const raw = decodeCanonicalB64u(publicKeyB64u, expectedLen)
  if (raw === undefined || raw[0] !== 0x04) return undefined
  const x = Buffer.from(raw.subarray(1, 1 + coordLen)).toString("base64url")
  const y = Buffer.from(raw.subarray(1 + coordLen, 1 + 2 * coordLen)).toString("base64url")
  try {
    return createPublicKey({ key: { kty: "EC", crv, x, y }, format: "jwk" })
  } catch {
    return undefined
  }
}

/** Uniform installation id: `B32(SHA-256(raw_x963_point_bytes))`. */
export const deviceIdFromPublicKey = (alg: DeviceKeyAlg, publicKeyB64u: string): string | undefined => {
  const expectedLen = alg === "ES384" ? 97 : 65
  const raw = decodeCanonicalB64u(publicKeyB64u, expectedLen)
  if (raw === undefined || raw[0] !== 0x04) return undefined
  if (importRawEcPublicKey(alg, publicKeyB64u) === undefined) return undefined
  return sha256B32(raw)
}

/** Verifies an IEEE P1363 ECDSA signature (`ES384` P-384/SHA-384 or `ES256` P-256/SHA-256). */
export const verifyDeviceSignature = (
  alg: DeviceKeyAlg,
  publicKeyB64u: string,
  message: Uint8Array,
  signatureB64u: string,
): boolean => {
  const key = importRawEcPublicKey(alg, publicKeyB64u)
  if (key === undefined) return false
  const sigLen = alg === "ES384" ? 96 : 64
  const sig = decodeCanonicalB64u(signatureB64u, sigLen)
  if (sig === undefined) return false
  const hashAlg = alg === "ES384" ? "sha384" : "sha256"
  try {
    return verifySignature(hashAlg, message, { key, dsaEncoding: "ieee-p1363" }, sig)
  } catch {
    return false
  }
}

/** Checks that `device_kind` and `alg` satisfy §1.2 (`browser -> ES384`, `ios -> ES256`). */
export const algMatchesDeviceKind = (kind: DeviceKind, alg: DeviceKeyAlg): boolean =>
  (kind === "browser" && alg === "ES384") || (kind === "ios" && alg === "ES256")

/**
 * Extracts raw `path_and_query` bytes as transmitted on the wire from a Request URL
 * without re-encoding percent escapes or re-sorting query parameters (§1.4).
 */
export const rawPathAndQuery = (requestUrl: string): string => {
  const hashIdx = requestUrl.indexOf("#")
  const withoutHash = hashIdx === -1 ? requestUrl : requestUrl.slice(0, hashIdx)
  const schemeEnd = withoutHash.indexOf("://")
  if (schemeEnd === -1) return withoutHash.startsWith("/") ? withoutHash : `/${withoutHash}`
  const pathStart = withoutHash.indexOf("/", schemeEnd + 3)
  return pathStart === -1 ? "/" : withoutHash.slice(pathStart)
}

const joinNulUtf8 = (parts: ReadonlyArray<string>): Uint8Array =>
  new Uint8Array(Buffer.from(parts.join("\0"), "utf8"))

/** `request_digest` for Message 2 (`§1.4`). */
export const httpRequestDigest = (method: string, pathAndQuery: string, bodySha256Hex: string): string =>
  sha256Hex(joinNulUtf8(["scro/v1/http-request", method, pathAndQuery, bodySha256Hex]))

/** Message 1 (Ceremony / Action Proof, `§1.4`). */
export const buildMessage1 = (input: {
  readonly alg: DeviceKeyAlg
  readonly purpose: string
  readonly origin: string
  readonly peerOrigin: string
  readonly vaultId: string
  readonly scopeDigestB32: string
  readonly bodySha256Hex: string
  readonly deviceId: string
  readonly timestampS: string
  readonly requestNonce: string
}): Uint8Array =>
  joinNulUtf8([
    "scro/v1/device-proof",
    input.alg,
    input.purpose,
    input.origin,
    input.peerOrigin,
    input.vaultId,
    input.scopeDigestB32,
    input.bodySha256Hex,
    input.deviceId,
    input.timestampS,
    input.requestNonce,
  ])

/** Message 2 (HTTP Request-Bound Proof using Non-Bearer `session_binding_id`, `§1.4`). */
export const buildMessage2 = (input: {
  readonly alg: DeviceKeyAlg
  readonly purpose: string
  readonly origin: string
  readonly peerOrigin: string
  readonly vaultId: string
  readonly enforcementGeneration: string
  readonly deviceRevocationVersion: string
  readonly globalSignoutEpoch: string
  readonly sessionBindingId: string
  readonly requestDigest: string
  readonly keyId: string
  readonly timestampS: string
  readonly requestNonce: string
}): Uint8Array =>
  joinNulUtf8([
    "scro/v1/device-proof",
    input.alg,
    input.purpose,
    input.origin,
    input.peerOrigin,
    input.vaultId,
    input.enforcementGeneration,
    input.deviceRevocationVersion,
    input.globalSignoutEpoch,
    input.sessionBindingId,
    input.requestDigest,
    input.keyId,
    input.timestampS,
    input.requestNonce,
  ])

/** Message 3 (`gate.signin_start`, `§1.4`). */
export const buildMessage3 = (input: {
  readonly alg: DeviceKeyAlg
  readonly uiOrigin: string
  readonly vaultOrigin: string
  readonly ceremonyId: string
  readonly signinTxBindingId: string
  readonly uiBindNonceHash: string
  readonly uiDeviceId: string
  readonly timestampS: string
  readonly clientNonce: string
}): Uint8Array =>
  joinNulUtf8([
    "scro/v1/device-proof",
    input.alg,
    "gate.signin_start",
    input.uiOrigin,
    input.vaultOrigin,
    input.ceremonyId,
    input.signinTxBindingId,
    input.uiBindNonceHash,
    input.uiDeviceId,
    input.timestampS,
    input.clientNonce,
  ])

/** `handoff_binding_id` for `POST /api/signin/finish` (`§1.4`). */
export const handoffBindingId = (ceremonyId: string, codeHashB32: string, signinTxBindingId: string): string =>
  sha256B32(joinNulUtf8(["scro/v1/signin-handoff", ceremonyId, codeHashB32, signinTxBindingId]))

/** Parsed `Type C (http_v1)` `X-Scro-Device-Proof` header envelope. */
export interface HttpV1Proof {
  readonly v: 1
  readonly format: "http_v1"
  readonly alg: DeviceKeyAlg
  readonly purpose: HttpV1Purpose
  readonly device_id: string | null
  readonly key_id: string
  readonly enforcement_generation: string
  readonly device_revocation_version: string
  readonly global_signout_epoch: string
  readonly session_binding_id: string
  readonly timestamp_s: string
  readonly request_nonce: string
  readonly signature: string
}

const httpV1Purposes: ReadonlySet<string> = new Set<HttpV1Purpose>([
  "vault.read",
  "gate.read",
  "gate.push_write",
  "gate.push_narrow",
  "gate.session_action",
  "gate.signin_finish",
])

const isHttpV1Purpose = (value: string): value is HttpV1Purpose => httpV1Purposes.has(value)

const isDeviceKeyAlg = (value: unknown): value is DeviceKeyAlg => value === "ES384" || value === "ES256"

const exactKeys = (obj: Readonly<Record<string, unknown>>, expected: ReadonlyArray<string>): boolean => {
  const keys = Object.keys(obj)
  if (keys.length !== expected.length) return false
  for (const key of expected) {
    if (!Object.hasOwn(obj, key)) return false
  }
  return true
}

const httpV1Keys: ReadonlyArray<string> = [
  "alg",
  "device_id",
  "device_revocation_version",
  "enforcement_generation",
  "format",
  "global_signout_epoch",
  "key_id",
  "purpose",
  "request_nonce",
  "session_binding_id",
  "signature",
  "timestamp_s",
  "v",
]

/** Parses and structurally validates a `Type C (http_v1)` `X-Scro-Device-Proof` header value. */
export const parseHttpV1ProofHeader = (headerValue: string): HttpV1Proof | undefined => {
  if (!b64uPattern.test(headerValue)) return undefined
  const raw = Buffer.from(headerValue, "base64url")
  if (raw.length === 0 || raw.length > maxProofHeaderBytes || raw.toString("base64url") !== headerValue) {
    return undefined
  }
  const obj = parseStrictJsonObject(raw.toString("utf8"))
  if (obj === undefined || !exactKeys(obj, httpV1Keys)) return undefined
  if (obj.v !== 1 || obj.format !== "http_v1" || !isDeviceKeyAlg(obj.alg)) return undefined
  if (typeof obj.purpose !== "string" || !isHttpV1Purpose(obj.purpose)) return undefined
  if (obj.device_id !== null && (typeof obj.device_id !== "string" || !isB32(obj.device_id))) return undefined
  if (typeof obj.key_id !== "string" || !isB32(obj.key_id)) return undefined
  if (typeof obj.enforcement_generation !== "string" || !isD0(obj.enforcement_generation)) return undefined
  if (typeof obj.device_revocation_version !== "string" || !isD0(obj.device_revocation_version)) return undefined
  if (typeof obj.global_signout_epoch !== "string" || !isD0(obj.global_signout_epoch)) return undefined
  if (typeof obj.session_binding_id !== "string" || (!isB16(obj.session_binding_id) && !isB32(obj.session_binding_id))) {
    return undefined
  }
  if (typeof obj.timestamp_s !== "string" || !isDPlus(obj.timestamp_s)) return undefined
  if (typeof obj.request_nonce !== "string" || !isB16(obj.request_nonce)) return undefined
  if (typeof obj.signature !== "string") return undefined
  const sigValid = obj.alg === "ES384" ? isB96(obj.signature) : isB64(obj.signature)
  if (!sigValid) return undefined
  return {
    v: 1,
    format: "http_v1",
    alg: obj.alg,
    purpose: obj.purpose,
    device_id: obj.device_id,
    key_id: obj.key_id,
    enforcement_generation: obj.enforcement_generation,
    device_revocation_version: obj.device_revocation_version,
    global_signout_epoch: obj.global_signout_epoch,
    session_binding_id: obj.session_binding_id,
    timestamp_s: obj.timestamp_s,
    request_nonce: obj.request_nonce,
    signature: obj.signature,
  }
}

/** Parsed `Type D (signin_start_v1)` body for `POST /api/signin/start`. */
export interface SignInStartV1Body {
  readonly alg: DeviceKeyAlg
  readonly ceremony_id: string
  readonly signin_tx_binding_id: string
  readonly ui_bind_nonce_hash: string
  readonly ui_device_public_key: string
  readonly ui_key_proof: string
  readonly timestamp_s: string
  readonly client_nonce: string
}

const signInStartV1Keys: ReadonlyArray<string> = [
  "alg",
  "ceremony_id",
  "client_nonce",
  "signin_tx_binding_id",
  "timestamp_s",
  "ui_bind_nonce_hash",
  "ui_device_public_key",
  "ui_key_proof",
]

/** Parses and structurally validates a `Type D (signin_start_v1)` request body. */
export const parseSignInStartV1Body = (rawText: string): SignInStartV1Body | undefined => {
  const obj = parseStrictJsonObject(rawText)
  if (obj === undefined || !exactKeys(obj, signInStartV1Keys)) return undefined
  if (!isDeviceKeyAlg(obj.alg)) return undefined
  if (typeof obj.ceremony_id !== "string" || !isB16(obj.ceremony_id)) return undefined
  if (typeof obj.signin_tx_binding_id !== "string" || !isB16(obj.signin_tx_binding_id)) return undefined
  if (typeof obj.ui_bind_nonce_hash !== "string" || (obj.ui_bind_nonce_hash !== "" && !isB32(obj.ui_bind_nonce_hash))) {
    return undefined
  }
  if (typeof obj.ui_device_public_key !== "string") return undefined
  const pubValid = obj.alg === "ES384" ? isB97(obj.ui_device_public_key) : isB65(obj.ui_device_public_key)
  if (!pubValid) return undefined
  if (typeof obj.ui_key_proof !== "string") return undefined
  const proofValid = obj.alg === "ES384" ? isB96(obj.ui_key_proof) : isB64(obj.ui_key_proof)
  if (!proofValid) return undefined
  if (typeof obj.timestamp_s !== "string" || !isDPlus(obj.timestamp_s)) return undefined
  if (typeof obj.client_nonce !== "string" || !isB16(obj.client_nonce)) return undefined
  return {
    alg: obj.alg,
    ceremony_id: obj.ceremony_id,
    signin_tx_binding_id: obj.signin_tx_binding_id,
    ui_bind_nonce_hash: obj.ui_bind_nonce_hash,
    ui_device_public_key: obj.ui_device_public_key,
    ui_key_proof: obj.ui_key_proof,
    timestamp_s: obj.timestamp_s,
    client_nonce: obj.client_nonce,
  }
}

/** Checks whether `timestampS` is within `±60 s` of `nowMs`. */
export const isTimestampWithinWindow = (timestampS: string, nowMs: number): boolean => {
  if (!isDPlus(timestampS)) return false
  const nowS = BigInt(Math.floor(nowMs / 1000))
  const ts = BigInt(timestampS)
  const diff = nowS >= ts ? nowS - ts : ts - nowS
  return diff <= BigInt(proofTimestampWindowSeconds)
}

/**
 * Bounded 120-second proof-nonce replay cache (`§1.4`).
 * `has` is read-only (step 3); `consume` runs only after signature and live authority pass (step 6).
 */
export class ProofReplayCache {
  private readonly entries = new Map<string, number>()

  private key(keyId: string, purpose: string, nonce: string): string {
    return `${keyId}\0${purpose}\0${nonce}`
  }

  private prune(nowMs: number): void {
    for (const [k, expiresAt] of this.entries) {
      if (expiresAt <= nowMs) this.entries.delete(k)
    }
  }

  has(keyId: string, purpose: string, nonce: string, nowMs: number): boolean {
    const expiresAt = this.entries.get(this.key(keyId, purpose, nonce))
    return expiresAt !== undefined && expiresAt > nowMs
  }

  consume(keyId: string, purpose: string, nonce: string, nowMs: number): boolean {
    this.prune(nowMs)
    const k = this.key(keyId, purpose, nonce)
    const existing = this.entries.get(k)
    if (existing !== undefined && existing > nowMs) return false
    this.entries.set(k, nowMs + proofReplayWindowMillis)
    return true
  }
}

// ---------------------------------------------------------------------------
// Seam subkeys and MAC signing / verification (§1.4)
// ---------------------------------------------------------------------------

export const seamSubkeyLabels = {
  relayDeviceAuth: "scro/v1/relay-device-auth-key",
  scopedDenyAuth: "scro/v1/scoped-deny-auth-key",
  deviceDecision: "scro/v1/device-decision-key",
  commitReceipt: "scro/v1/commit-receipt-key",
  signinCeremony: "scro/v1/signin-ceremony-key",
  gateSession: "scro/v1/gate-session-key",
} as const

export const macPrefixes = {
  relayDeviceAuth: "scro/v1/relay-device-auth\0",
  scopedDenyAuth: "scro/v1/scoped-deny-auth\0",
  deviceDecision: "scro/v1/device-decision\0",
  publicationAllow: "scro/v1/publication-allow\0",
  class2PublishAllow: "scro/v1/class2-publish-allow\0",
  ordinaryNotifyDispatch: "scro/v1/ordinary-notify-dispatch\0",
  commitReceipt: "scro/v1/commit-receipt\0",
  terminalGap: "scro/v1/terminal-gap\0",
  commitAbortProvenance: "scro/v1/commit-abort-provenance\0",
  generationBoundary: "scro/v1/generation-boundary\0",
  signinCeremony: "scro/v1/signin-ceremony\0",
} as const

/** Derives a 32-byte seam subkey: `HMAC-SHA256(seam_secret_utf8, label)`. */
export const deriveSeamSubkey = (seamSecret: string, label: string): Uint8Array =>
  new Uint8Array(createHmac("sha256", Buffer.from(seamSecret, "utf8")).update(label, "utf8").digest())

/** Signs `prefix || CanonicalJSON(payload)` under `subkey`, returning `B32` MAC or `undefined` if non-canonicalizable. */
export const signCanonicalMac = (subkey: Uint8Array, prefix: string, payload: unknown): string | undefined => {
  const canonical = canonicalJson(payload)
  if (Result.isFailure(canonical)) return undefined
  return createHmac("sha256", subkey).update(prefix, "utf8").update(canonical.success, "utf8").digest("base64url")
}

/** Verifies `macB32` over `prefix || CanonicalJSON(payload)` in constant time. */
export const verifyCanonicalMac = (subkey: Uint8Array, prefix: string, payload: unknown, macB32: string): boolean => {
  if (!isB32(macB32)) return false
  const expected = signCanonicalMac(subkey, prefix, payload)
  return expected !== undefined && constantTimeEqualString(expected, macB32)
}

/** Signs `gate_ceremony_mac` (`§1.4`, `§5.1`). */
export const signGateCeremonyMac = (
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
): string => {
  const subkey = deriveSeamSubkey(seamSecret, seamSubkeyLabels.signinCeremony)
  const mac = signCanonicalMac(subkey, macPrefixes.signinCeremony, payload)
  if (mac === undefined) throw new Error("gate_ceremony_mac payload is not canonical JSON")
  return mac
}

// ---------------------------------------------------------------------------
// Gate session cookie v2 (§1.5)
// ---------------------------------------------------------------------------

export interface GateSessionCookieV2Parts {
  readonly token: string
  readonly deviceId: string
  readonly enforcementGeneration: string
  readonly deviceRevocationVersion: string
  readonly globalSignoutEpoch: string
  readonly gateBindingId: string
}

const u64be = (decimal: string): Uint8Array => {
  const buf = Buffer.alloc(8)
  buf.writeBigUInt64BE(BigInt(decimal))
  return new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength)
}

/** Computes the `mac_b32` for a `__Host-scro-session` v2 cookie (`§1.5`). */
export const gateSessionCookieV2Mac = (
  gateSessionKey: Uint8Array,
  parts: GateSessionCookieV2Parts,
): string | undefined => {
  if (!isB32(parts.token)) return undefined
  const deviceIdRaw = decodeCanonicalB64u(parts.deviceId, 32)
  const gateBindingIdRaw = decodeCanonicalB64u(parts.gateBindingId, 16)
  if (deviceIdRaw === undefined || gateBindingIdRaw === undefined) return undefined
  if (!isDPlus(parts.enforcementGeneration) || !isDPlus(parts.deviceRevocationVersion) || !isDPlus(parts.globalSignoutEpoch)) {
    return undefined
  }
  const tokenHashRaw = sha256Bytes(Buffer.from(parts.token, "utf8"))
  return createHmac("sha256", gateSessionKey)
    .update("scro/v2/session-cookie\0", "utf8")
    .update(u64be(parts.enforcementGeneration))
    .update(u64be(parts.deviceRevocationVersion))
    .update(u64be(parts.globalSignoutEpoch))
    .update(tokenHashRaw)
    .update(deviceIdRaw)
    .update(gateBindingIdRaw)
    .digest("base64url")
}

/** Formats a signed `__Host-scro-session` v2 cookie value. */
export const formatGateSessionCookieV2 = (
  gateSessionKey: Uint8Array,
  parts: GateSessionCookieV2Parts,
): string | undefined => {
  const mac = gateSessionCookieV2Mac(gateSessionKey, parts)
  if (mac === undefined) return undefined
  return [
    "v2",
    parts.token,
    parts.deviceId,
    parts.enforcementGeneration,
    parts.deviceRevocationVersion,
    parts.globalSignoutEpoch,
    parts.gateBindingId,
    mac,
  ].join(".")
}

/** Parses and MAC-verifies a `__Host-scro-session` v2 cookie value. */
export const verifyGateSessionCookieV2 = (
  cookieValue: string,
  gateSessionKey: Uint8Array,
): (GateSessionCookieV2Parts & { readonly tokenHash: string; readonly mac: string }) | undefined => {
  const segments = cookieValue.split(".")
  if (segments.length !== 8 || segments[0] !== "v2") return undefined
  const token = segments[1]
  const deviceId = segments[2]
  const enforcementGeneration = segments[3]
  const deviceRevocationVersion = segments[4]
  const globalSignoutEpoch = segments[5]
  const gateBindingId = segments[6]
  const mac = segments[7]
  if (
    token === undefined ||
    deviceId === undefined ||
    enforcementGeneration === undefined ||
    deviceRevocationVersion === undefined ||
    globalSignoutEpoch === undefined ||
    gateBindingId === undefined ||
    mac === undefined ||
    !isB32(mac)
  ) {
    return undefined
  }
  const parts: GateSessionCookieV2Parts = {
    token,
    deviceId,
    enforcementGeneration,
    deviceRevocationVersion,
    globalSignoutEpoch,
    gateBindingId,
  }
  const expected = gateSessionCookieV2Mac(gateSessionKey, parts)
  if (expected === undefined || !constantTimeEqualString(expected, mac)) return undefined
  return { ...parts, tokenHash: sha256B32(token), mac }
}

// ---------------------------------------------------------------------------
// Canonical destination digests & Class 2 preimages (§5.2, §5.3.5)
// ---------------------------------------------------------------------------

/**
 * Canonical Web Push destination digest (`§5.2`):
 * `Hex64(SHA-256("scro/v1/webpush-dest\0" || CanonicalJSON({ auth, endpoint, p256dh })))`.
 * Never log the raw inputs.
 */
export const webPushDestinationSha256 = (input: {
  readonly auth: string
  readonly endpoint: string
  readonly p256dh: string
}): string => {
  const canonical = canonicalJson({ auth: input.auth, endpoint: input.endpoint, p256dh: input.p256dh })
  if (Result.isFailure(canonical)) throw new Error("webpush destination is not canonical JSON")
  return sha256Hex(`scro/v1/webpush-dest\0${canonical.success}`)
}

/**
 * Canonical APNs destination digest (`§5.2`):
 * `Hex64(SHA-256("scro/v1/apns-dest\0" || device_key_x963_b65 || "\0" || relay_token))`.
 * Never log the raw inputs.
 */
export const apnsDestinationSha256 = (input: {
  readonly deviceKey: string
  readonly relayToken: string
}): string => sha256Hex(joinNulUtf8(["scro/v1/apns-dest", input.deviceKey, input.relayToken]))

const canonicalSha256 = (payload: unknown): string => {
  const canonical = canonicalJson(payload)
  if (Result.isFailure(canonical)) throw new Error("class 2 preimage is not canonical JSON")
  return sha256Hex(canonical.success)
}

export const signinFinishEffectDigest = (input: {
  readonly device_id: string
  readonly gate_binding_id: string
  readonly passkey_id: string
  readonly session_hash: string
  readonly ui_device_id: string
}): string =>
  canonicalSha256({
    device_id: input.device_id,
    gate_binding_id: input.gate_binding_id,
    op_kind: "signin.finish",
    passkey_id: input.passkey_id,
    session_hash: input.session_hash,
    ui_device_id: input.ui_device_id,
  })

export interface SessionBindingView {
  readonly device_id: string
  readonly device_revocation_version: string
  readonly enforcement_generation: string
  readonly gate_binding_id: string
  readonly global_signout_epoch: string
  readonly ui_device_id: string
  readonly vault_id: string
}

export const signinFinishResultSha256 = (sessionBinding: SessionBindingView): string =>
  canonicalSha256({ ok: true, sessionBinding })

export const pushSubscribeEffectDigest = (input: {
  readonly destination_sha256: string
  readonly device_id: string
  readonly passkey_id: string
  readonly session_binding_id: string
  readonly session_hash: string
  readonly subscription_id: string
  readonly subscription_revision: string
}): string =>
  canonicalSha256({
    destination_sha256: input.destination_sha256,
    device_id: input.device_id,
    op_kind: "push.subscribe",
    passkey_id: input.passkey_id,
    session_binding_id: input.session_binding_id,
    session_hash: input.session_hash,
    subscription_id: input.subscription_id,
    subscription_revision: input.subscription_revision,
  })

export const pushApnsEffectDigest = (input: {
  readonly destination_sha256: string
  readonly device_id: string
  readonly passkey_id: string
  readonly relay_expires_at: number | string
  readonly session_binding_id: string
  readonly session_hash: string
  readonly subscription_id: string
  readonly subscription_revision: string
}): string =>
  canonicalSha256({
    destination_sha256: input.destination_sha256,
    device_id: input.device_id,
    op_kind: "push.apns",
    passkey_id: input.passkey_id,
    relay_expires_at: String(input.relay_expires_at),
    session_binding_id: input.session_binding_id,
    session_hash: input.session_hash,
    subscription_id: input.subscription_id,
    subscription_revision: input.subscription_revision,
  })

export { apnsV1DestinationSha256 } from "./notify/signed-notice"

export const apnsV1EffectDigest = (input: {
  readonly destination_sha256: string
  readonly device_id: string
  readonly operation: "create" | "upgrade" | "refresh" | "recover"
  readonly pairing_id: string
  readonly passkey_id: string
  readonly recipient_fingerprint: string
  readonly relay_expires_at?: number | string
  readonly session_binding_id: string
  readonly session_hash: string
  readonly subscription_id: string
  readonly subscription_revision: string
}): string =>
  canonicalSha256({
    destination_sha256: input.destination_sha256,
    device_id: input.device_id,
    op_kind: "push.apns_v1",
    operation: input.operation,
    pairing_id: input.pairing_id,
    passkey_id: input.passkey_id,
    recipient_fingerprint: input.recipient_fingerprint,
    ...(input.relay_expires_at === undefined ? {} : { relay_expires_at: String(input.relay_expires_at) }),
    session_binding_id: input.session_binding_id,
    session_hash: input.session_hash,
    subscription_id: input.subscription_id,
    subscription_revision: input.subscription_revision,
  })

export const pushWriteResultSha256 = (input: {
  readonly subscription_id: string
  readonly subscription_revision: string
}): string =>
  canonicalSha256({
    ok: true,
    subscription_id: input.subscription_id,
    subscription_revision: input.subscription_revision,
  })

// ---------------------------------------------------------------------------
// Commit ledger hash chain (§5.3.6)
// ---------------------------------------------------------------------------

/** Genesis digest computed ONCE at vault creation under `enforcement_generation = "1"`. */
export const commitChainGenesis = (vaultId: string): string =>
  sha256Hex(joinNulUtf8(["scro/v1/commit-chain-genesis", vaultId, "1"]))

/** Shared payload normalization rule across applied, refused, gaps, and generation boundaries. */
export const normalizeChainPayloadSha256 = (
  terminalKind: TerminalKind,
  payloadSha256: string | null,
): string | null => {
  switch (terminalKind) {
    case "applied":
    case "generation_reset_boundary":
      return payloadSha256
    case "publication_refused":
    case "terminal_gap_aborted":
    case "terminal_gap_rejected":
      return null
  }
}

/** Advances the commit-ledger hash chain by one sequence entry using its own immutable `enforcement_generation`. */
export const commitChainStep = (
  prevDigest: string,
  entry: {
    readonly commit_class: CommitClass
    readonly commit_id: string
    readonly commit_seq: string
    readonly enforcement_generation: string
    readonly payload_sha256: string | null
    readonly terminal_kind: TerminalKind
  },
): string => {
  const canonical = canonicalJson({
    commit_class: entry.commit_class,
    commit_id: entry.commit_id,
    commit_seq: entry.commit_seq,
    enforcement_generation: entry.enforcement_generation,
    payload_sha256: normalizeChainPayloadSha256(entry.terminal_kind, entry.payload_sha256),
    terminal_kind: entry.terminal_kind,
  })
  if (Result.isFailure(canonical)) throw new Error("commit chain entry is not canonical JSON")
  return sha256Hex(joinNulUtf8(["scro/v1/commit-chain-step", prevDigest, canonical.success]))
}
