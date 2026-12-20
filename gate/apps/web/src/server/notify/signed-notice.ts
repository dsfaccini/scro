/**
 * Signed iOS notices v1 wire format, validators, P-384 signing/rotation proofs,
 * PKCS#8 key validation, domain-separated destination digest, and allowlisted
 * receipt serialization.
 *
 * Distinct key roles:
 * - R21 installation proof key (`K_ios`) stays P-256 (`ES256`).
 * - Signed notice signing key (Gate) is P-384 (`ES384`, raw r‖s 96 bytes).
 * - Signed notice HPKE recipient key (app) is a separate P-384 key (97-byte X9.63).
 */
import { createHash, createPrivateKey, createPublicKey, generateKeyPairSync, type KeyObject, sign as nodeSign, verify as nodeVerify } from "node:crypto"
import { Schema } from "effect"
import { NoticeKind } from "../../lib/approval-api"
import type { PushWaiting } from "../../lib/waiting-api"
import { sealBaseP384 } from "./hpke-p384"

export const noticeWireMagic = new Uint8Array([0x53, 0x43, 0x4e]) // "SCN"
export const noticeWireVersion = 1
export const noticeFrameMaxBytes = 2_800
export const noticeFrameHeaderBytes = 3 + 1 + 32 + 32 + 32 + 5 * 8 + 2 // 142
export const noticeSignatureBytes = 96
export const noticeFrameOverheadBytes = noticeFrameHeaderBytes + noticeSignatureBytes // 238
export const noticeMaxHpkeBytes = noticeFrameMaxBytes - noticeFrameOverheadBytes // 2,562

export const noticeSignDomain = new TextEncoder().encode("scro apns notice v1\0")
export const noticeRotationDomain = new TextEncoder().encode("scro apns rotation v1\0")
export const noticeHpkeInfo = new TextEncoder().encode("scro notice v1")
export const apnsV1DestinationDomain = "scro-apns-v1-destination"

export const maxNoticeLifetimeS = 300n
export const maxNoticeFutureSkewS = 60n
export const defaultNoticeLifetimeS = 120n
export const maxSignedInt64 = 9223372036854775807n

const b64uPattern = /^[A-Za-z0-9_-]+$/
const d0Pattern = /^(0|[1-9][0-9]*)$/
const dPlusPattern = /^[1-9][0-9]*$/
const approvalIdPattern = /^apr_[A-Za-z0-9_-]{16}$/
const relayTokenPattern = /^[A-Za-z0-9_-]{100,1024}$/
const regIdPattern = /^[A-Za-z0-9_-]{16,64}$/

const utf8 = new TextEncoder()

export const decodeCanonicalB64uExact = (value: string, exactBytes: number): Uint8Array | undefined => {
  if (!b64uPattern.test(value)) return undefined
  const raw = Buffer.from(value, "base64url")
  if (raw.length !== exactBytes || raw.toString("base64url") !== value) return undefined
  return new Uint8Array(raw.buffer, raw.byteOffset, raw.byteLength)
}

export const isB16 = (value: string): boolean => decodeCanonicalB64uExact(value, 16) !== undefined
export const isB32 = (value: string): boolean => decodeCanonicalB64uExact(value, 32) !== undefined
export const isB96 = (value: string): boolean => decodeCanonicalB64uExact(value, 96) !== undefined

export const isD0 = (value: string): boolean => d0Pattern.test(value) && BigInt(value) <= maxSignedInt64
export const isDPlus = (value: string): boolean => dPlusPattern.test(value) && BigInt(value) <= maxSignedInt64
export const isApprovalId = (value: string): boolean => approvalIdPattern.test(value)
export const isRelayToken = (value: string): boolean => relayTokenPattern.test(value)
export const isRegId = (value: string): boolean => regIdPattern.test(value)

export const isCanonicalP256Point = (value: string): boolean => {
  const raw = decodeCanonicalB64uExact(value, 65)
  if (raw === undefined || raw[0] !== 0x04) return false
  try {
    createPublicKey({
      key: {
        kty: "EC",
        crv: "P-256",
        x: Buffer.from(raw.subarray(1, 33)).toString("base64url"),
        y: Buffer.from(raw.subarray(33, 65)).toString("base64url"),
      },
      format: "jwk",
    })
    return true
  } catch {
    return false
  }
}

export const importCanonicalP384PublicKey = (value: string): KeyObject | undefined => {
  const raw = decodeCanonicalB64uExact(value, 97)
  if (raw === undefined || raw[0] !== 0x04) return undefined
  try {
    return createPublicKey({
      key: {
        kty: "EC",
        crv: "P-384",
        x: Buffer.from(raw.subarray(1, 49)).toString("base64url"),
        y: Buffer.from(raw.subarray(49, 97)).toString("base64url"),
      },
      format: "jwk",
    })
  } catch {
    return undefined
  }
}

export const isCanonicalP384Point = (value: string): boolean => importCanonicalP384PublicKey(value) !== undefined

/** SHA-256 of raw uncompressed X9.63 point bytes, encoded as canonical unpadded base64url (B32). */
export const p384PointFingerprintB32 = (publicKeyB97: string): string | undefined => {
  const raw = decodeCanonicalB64uExact(publicKeyB97, 97)
  if (raw === undefined || raw[0] !== 0x04 || importCanonicalP384PublicKey(publicKeyB97) === undefined) return undefined
  return createHash("sha256").update(raw).digest("base64url")
}

/**
 * Legacy APNs registration ID derivation: SHA-256 of the canonical encoded B65 text
 * (preserves existing displayed IDs across upgrade).
 */
export const legacyDeviceIdOf = (deviceKeyB65: string): string =>
  createHash("sha256").update(deviceKeyB65, "utf8").digest("base64url")

/**
 * Domain-separated v1 APNs destination digest shared byte-for-byte with Go
 * (`proxy/internal/devices/crypto.go` `APNsV1DestinationSHA256`).
 */
export const apnsV1DestinationSha256 = (input: {
  readonly recipientPublicKey: string
  readonly relayToken: string
  readonly pairingId: string
  readonly namespace: string
}): string => {
  if (!isCanonicalP384Point(input.recipientPublicKey)) {
    throw new TypeError("recipientPublicKey must be a canonical uncompressed P-384 point")
  }
  if (!isB16(input.pairingId)) {
    throw new TypeError("pairingId must be canonical B16")
  }
  if (!isB32(input.namespace)) {
    throw new TypeError("namespace must be canonical B32")
  }
  if (!isRelayToken(input.relayToken)) {
    throw new TypeError("relayToken is invalid")
  }
  const preimage = [apnsV1DestinationDomain, input.recipientPublicKey, input.relayToken, input.pairingId, input.namespace].join("\0")
  return createHash("sha256").update(preimage, "utf8").digest("hex")
}

const u64Be = (value: bigint): Uint8Array => {
  if (value < 0n || value > maxSignedInt64) {
    throw new RangeError(`u64 out of signed int64 bounds: ${value}`)
  }
  const buf = Buffer.alloc(8)
  buf.writeBigUInt64BE(value, 0)
  return new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength)
}

const u16Be = (value: number): Uint8Array => {
  if (!Number.isInteger(value) || value < 0 || value > 0xffff) {
    throw new RangeError(`u16 out of range: ${value}`)
  }
  const buf = Buffer.alloc(2)
  buf.writeUInt16BE(value, 0)
  return new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength)
}

const readU64Be = (bytes: Uint8Array, offset: number): bigint => {
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength)
  return view.getBigUint64(offset, false)
}

const readU16Be = (bytes: Uint8Array, offset: number): number => {
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength)
  return view.getUint16(offset, false)
}

const concatBytes = (...parts: ReadonlyArray<Uint8Array>): Uint8Array => {
  const total = parts.reduce((sum, part) => sum + part.length, 0)
  const out = new Uint8Array(total)
  let at = 0
  for (const part of parts) {
    out.set(part, at)
    at += part.length
  }
  return out
}

export interface GeneratedP384SigningKey {
  readonly publicKeyB97: string
  readonly keyIdB32: string
  readonly privateKeyPkcs8: Uint8Array
}

/** Generates a fresh P-384 signing keypair stored as DER PKCS#8 bytes. */
export const generateP384SigningKey = (): GeneratedP384SigningKey => {
  const { publicKey, privateKey } = generateKeyPairSync("ec", { namedCurve: "P-384" })
  const jwk = publicKey.export({ format: "jwk" })
  if (jwk.kty !== "EC" || jwk.crv !== "P-384" || typeof jwk.x !== "string" || typeof jwk.y !== "string") {
    throw new Error("generated key is not P-384")
  }
  const x = Buffer.from(jwk.x, "base64url")
  const y = Buffer.from(jwk.y, "base64url")
  if (x.length !== 48 || y.length !== 48) throw new Error("unexpected P-384 coordinate length")
  const rawPub = Buffer.concat([Buffer.from([0x04]), x, y])
  const publicKeyB97 = rawPub.toString("base64url")
  const keyIdB32 = createHash("sha256").update(rawPub).digest("base64url")
  const pkcs8Buf = privateKey.export({ type: "pkcs8", format: "der" })
  return {
    publicKeyB97,
    keyIdB32,
    privateKeyPkcs8: new Uint8Array(pkcs8Buf.buffer, pkcs8Buf.byteOffset, pkcs8Buf.byteLength),
  }
}

/**
 * Parses and strictly validates a stored DER PKCS#8 P-384 private key on load.
 * Optionally checks that its derived public key ID matches `expectedKeyIdB32`.
 * Fails closed (`undefined`) on malformed bytes, wrong curve, or mismatched key ID.
 */
export const loadValidatedP384PrivateKey = (
  pkcs8Bytes: Uint8Array,
  expectedPublicKeyB97?: string,
  expectedKeyIdB32?: string,
): KeyObject | undefined => {
  try {
    const privateKey = createPrivateKey({
      key: Buffer.from(pkcs8Bytes),
      format: "der",
      type: "pkcs8",
    })
    if (privateKey.asymmetricKeyType !== "ec" || privateKey.asymmetricKeyDetails?.namedCurve !== "secp384r1") {
      return undefined
    }
    const pubJwk = createPublicKey(privateKey).export({ format: "jwk" })
    if (pubJwk.kty !== "EC" || pubJwk.crv !== "P-384" || typeof pubJwk.x !== "string" || typeof pubJwk.y !== "string") {
      return undefined
    }
    const x = Buffer.from(pubJwk.x, "base64url")
    const y = Buffer.from(pubJwk.y, "base64url")
    if (x.length !== 48 || y.length !== 48) return undefined
    const rawPub = Buffer.concat([Buffer.from([0x04]), x, y])
    if (expectedPublicKeyB97 !== undefined && rawPub.toString("base64url") !== expectedPublicKeyB97) return undefined
    if (expectedKeyIdB32 !== undefined && createHash("sha256").update(rawPub).digest("base64url") !== expectedKeyIdB32) {
      return undefined
    }
    return privateKey
  } catch {
    return undefined
  }
}

export const signP384Raw = (privateKey: KeyObject, message: Uint8Array): Uint8Array => {
  const sig = nodeSign("sha384", message, { key: privateKey, dsaEncoding: "ieee-p1363" })
  if (sig.length !== noticeSignatureBytes) {
    throw new Error(`unexpected P-384 signature length ${sig.length}`)
  }
  return new Uint8Array(sig.buffer, sig.byteOffset, sig.byteLength)
}

export const verifyP384Raw = (publicKeyB97: string, message: Uint8Array, signature: Uint8Array): boolean => {
  if (signature.length !== noticeSignatureBytes) return false
  const pubKey = importCanonicalP384PublicKey(publicKeyB97)
  if (pubKey === undefined) return false
  try {
    return nodeVerify("sha384", message, { key: pubKey, dsaEncoding: "ieee-p1363" }, signature)
  } catch {
    return false
  }
}

/** Builds and signs a rotation proof (`scro apns rotation v1\0 ...`). */
export const rotationMessageBytes = (input: {
  readonly namespace: string
  readonly predecessorKeyId: string
  readonly predecessorEpoch: bigint
  readonly successorPublicKeyB97: string
  readonly successorKeyId: string
  readonly successorEpoch: bigint
}): Uint8Array => {
  const ns = decodeCanonicalB64uExact(input.namespace, 32)
  const predId = decodeCanonicalB64uExact(input.predecessorKeyId, 32)
  const succPub = decodeCanonicalB64uExact(input.successorPublicKeyB97, 97)
  const succId = decodeCanonicalB64uExact(input.successorKeyId, 32)
  if (ns === undefined || predId === undefined || succPub === undefined || succId === undefined) {
    throw new TypeError("invalid rotation message field encoding")
  }
  if (input.predecessorEpoch < 1n || input.successorEpoch <= input.predecessorEpoch) {
    throw new RangeError("successor epoch must strictly exceed predecessor epoch")
  }
  return concatBytes(
    noticeRotationDomain,
    ns,
    predId,
    u64Be(input.predecessorEpoch),
    succPub,
    succId,
    u64Be(input.successorEpoch),
  )
}

export const signRotation = (
  predecessorPrivateKey: KeyObject,
  input: Parameters<typeof rotationMessageBytes>[0],
): string => Buffer.from(signP384Raw(predecessorPrivateKey, rotationMessageBytes(input))).toString("base64url")

export const verifyRotation = (
  predecessorPublicKeyB97: string,
  input: Parameters<typeof rotationMessageBytes>[0],
  signatureB96: string,
): boolean => {
  const sig = decodeCanonicalB64uExact(signatureB96, noticeSignatureBytes)
  if (sig === undefined) return false
  return verifyP384Raw(predecessorPublicKeyB97, rotationMessageBytes(input), sig)
}

export interface SignedNoticeFrameFields {
  readonly version: 1
  readonly namespace: string
  readonly keyId: string
  readonly recipientFingerprint: string
  readonly epoch: bigint
  readonly sequence: bigint
  readonly revision: bigint
  readonly issuedAtS: bigint
  readonly expiresAtS: bigint
  readonly hpkeBytes: Uint8Array
  readonly signature: Uint8Array
  readonly signedPrefix: Uint8Array
}

/** Encodes and signs a complete v1 notice frame as canonical unpadded base64url. */
export const encodeSignedNoticeFrame = (
  privateKey: KeyObject,
  input: {
    readonly namespace: string
    readonly keyId: string
    readonly recipientFingerprint: string
    readonly epoch: bigint
    readonly sequence: bigint
    readonly revision: bigint
    readonly issuedAtS: bigint
    readonly expiresAtS: bigint
    readonly hpkeBytes: Uint8Array
  },
): string => {
  const ns = decodeCanonicalB64uExact(input.namespace, 32)
  const keyId = decodeCanonicalB64uExact(input.keyId, 32)
  const recipientFp = decodeCanonicalB64uExact(input.recipientFingerprint, 32)
  if (ns === undefined || keyId === undefined || recipientFp === undefined) {
    throw new TypeError("invalid frame identifier encoding")
  }
  if (input.hpkeBytes.length === 0 || input.hpkeBytes.length > noticeMaxHpkeBytes) {
    throw new RangeError(`HPKE payload exceeds budget (${input.hpkeBytes.length} > ${noticeMaxHpkeBytes})`)
  }
  if (input.epoch < 1n || input.sequence < 1n || input.revision < 1n) {
    throw new RangeError("epoch, sequence, and revision must be >= 1")
  }
  const lifetime = input.expiresAtS - input.issuedAtS
  if (lifetime < 1n || lifetime > maxNoticeLifetimeS) {
    throw new RangeError(`notice lifetime out of bounds: ${lifetime}s`)
  }
  const signedPrefix = concatBytes(
    noticeWireMagic,
    new Uint8Array([noticeWireVersion]),
    ns,
    keyId,
    recipientFp,
    u64Be(input.epoch),
    u64Be(input.sequence),
    u64Be(input.revision),
    u64Be(input.issuedAtS),
    u64Be(input.expiresAtS),
    u16Be(input.hpkeBytes.length),
    input.hpkeBytes,
  )
  const signature = signP384Raw(privateKey, concatBytes(noticeSignDomain, signedPrefix))
  const frame = concatBytes(signedPrefix, signature)
  if (frame.length > noticeFrameMaxBytes) {
    throw new RangeError(`signed frame exceeds ${noticeFrameMaxBytes} bytes`)
  }
  return Buffer.from(frame).toString("base64url")
}

/** Parses and structurally validates a v1 signed notice frame (without crypto check). */
export const decodeSignedNoticeFrame = (encoded: string): SignedNoticeFrameFields | undefined => {
  if (!b64uPattern.test(encoded)) return undefined
  const rawBuf = Buffer.from(encoded, "base64url")
  if (rawBuf.toString("base64url") !== encoded) return undefined
  if (rawBuf.length < noticeFrameOverheadBytes || rawBuf.length > noticeFrameMaxBytes) return undefined
  const raw = new Uint8Array(rawBuf.buffer, rawBuf.byteOffset, rawBuf.byteLength)
  if (raw[0] !== 0x53 || raw[1] !== 0x43 || raw[2] !== 0x4e || raw[3] !== noticeWireVersion) return undefined

  const namespace = Buffer.from(raw.subarray(4, 36)).toString("base64url")
  const keyId = Buffer.from(raw.subarray(36, 68)).toString("base64url")
  const recipientFingerprint = Buffer.from(raw.subarray(68, 100)).toString("base64url")
  const epoch = readU64Be(raw, 100)
  const sequence = readU64Be(raw, 108)
  const revision = readU64Be(raw, 116)
  const issuedAtS = readU64Be(raw, 124)
  const expiresAtS = readU64Be(raw, 132)
  if (
    epoch < 1n || epoch > maxSignedInt64 ||
    sequence < 1n || sequence > maxSignedInt64 ||
    revision < 1n || revision > maxSignedInt64 ||
    issuedAtS > maxSignedInt64 ||
    expiresAtS > maxSignedInt64
  ) {
    return undefined
  }
  const hpkeLen = readU16Be(raw, 140)
  const expectedTotal = noticeFrameHeaderBytes + hpkeLen + noticeSignatureBytes
  if (expectedTotal !== raw.length) return undefined
  const hpkeBytes = raw.subarray(noticeFrameHeaderBytes, noticeFrameHeaderBytes + hpkeLen)
  const signedPrefix = raw.subarray(0, noticeFrameHeaderBytes + hpkeLen)
  const signature = raw.subarray(noticeFrameHeaderBytes + hpkeLen)
  return {
    version: 1,
    namespace,
    keyId,
    recipientFingerprint,
    epoch,
    sequence,
    revision,
    issuedAtS,
    expiresAtS,
    hpkeBytes,
    signature,
    signedPrefix,
  }
}

export const verifyNoticeFrameSignature = (publicKeyB97: string, frame: SignedNoticeFrameFields): boolean =>
  verifyP384Raw(publicKeyB97, concatBytes(noticeSignDomain, frame.signedPrefix), frame.signature)

export const checkNoticeFrameFreshness = (frame: SignedNoticeFrameFields, nowS: bigint): boolean => {
  const lifetime = frame.expiresAtS - frame.issuedAtS
  if (lifetime < 1n || lifetime > maxNoticeLifetimeS) return false
  if (frame.expiresAtS <= nowS) return false
  if (frame.issuedAtS > nowS + maxNoticeFutureSkewS) return false
  if (nowS - frame.issuedAtS > maxNoticeLifetimeS) return false
  return true
}

export interface SignedAlertPlaintext {
  readonly purpose: "alert"
  readonly title: string
  readonly body: string
  readonly url: string
  readonly waits: ReadonlyArray<string>
  readonly waiting?: PushWaiting | undefined
}

export const SettlementDecisionState = Schema.Literals(["approved", "denied", "settled_grant", "settled_policy"])
export type SettlementDecisionState = typeof SettlementDecisionState.Type

export interface SettlementDecisionFact {
  readonly approval_id: string
  readonly state: SettlementDecisionState
  readonly decided_at_ms: string
}

export interface SignedSettlementPlaintext {
  readonly purpose: "settlement"
  readonly decisions: ReadonlyArray<SettlementDecisionFact>
}

export const maxSettlementDecisionsPerFrame = 24
export const noticeMaxPlaintextBytes = noticeMaxHpkeBytes - 97 - 16 // 2,449 bytes

const SettlementDecisionFactSchema = Schema.Struct({
  approval_id: Schema.String.check(Schema.isPattern(approvalIdPattern)),
  state: SettlementDecisionState,
  decided_at_ms: Schema.String.check(Schema.makeFilter((v: string) => (isDPlus(v) ? undefined : "expected D+ integer string"))),
})

export const SignedAlertPlaintextSchema = Schema.Struct({
  purpose: Schema.Literal("alert"),
  title: Schema.String,
  body: Schema.String,
  url: Schema.String,
  waits: Schema.Array(Schema.String),
  waiting: Schema.optionalKey(
    Schema.Struct({
      count: Schema.Number,
      ids: Schema.Array(Schema.String),
      unread: Schema.Array(Schema.String),
      partial: Schema.Boolean,
    }),
  ),
})

export const SignedSettlementPlaintextSchema = Schema.Struct({
  purpose: Schema.Literal("settlement"),
  decisions: Schema.Array(SettlementDecisionFactSchema).check(
    Schema.isMinLength(1),
    Schema.isMaxLength(maxSettlementDecisionsPerFrame),
    Schema.makeFilter((list: ReadonlyArray<{ readonly approval_id: string }>) =>
      new Set(list.map((d) => d.approval_id)).size === list.length ? undefined : "duplicate approval_id",
    ),
  ),
})

/** Parses a strict signed-alert plaintext JSON (rejects settlement or unknown purposes). */
export const parseSignedAlertPlaintext = (plaintextJson: string): typeof SignedAlertPlaintextSchema.Type | undefined => {
  try {
    const parsed: unknown = JSON.parse(plaintextJson)
    const result = Schema.decodeUnknownSync(SignedAlertPlaintextSchema, { onExcessProperty: "error" })(parsed)
    return result
  } catch {
    return undefined
  }
}

/** Parses a strict signed-settlement plaintext JSON (rejects alert or unknown purposes, bad IDs, duplicates). */
export const parseSignedSettlementPlaintext = (
  plaintextJson: string,
): SignedSettlementPlaintext | undefined => {
  try {
    const parsed: unknown = JSON.parse(plaintextJson)
    return Schema.decodeUnknownSync(SignedSettlementPlaintextSchema, { onExcessProperty: "error" })(parsed)
  } catch {
    return undefined
  }
}

/**
 * Serializes a canonical signed-alert plaintext JSON within the HPKE byte budget.
 * Accounts for the 238-byte frame overhead + 97-byte P-384 enc + 16-byte tag.
 * Drops waiting IDs and sets `partial: true` when over budget.
 */
export const buildAlertPlaintextJson = (payload: SignedAlertPlaintext): string | undefined => {
  const whole = JSON.stringify(payload)
  if (Buffer.byteLength(whole, "utf8") <= noticeMaxPlaintextBytes) return whole
  if (payload.waiting === undefined) return undefined
  const trimmed = JSON.stringify({
    ...payload,
    waiting: { ...payload.waiting, ids: [], partial: true },
  })
  return Buffer.byteLength(trimmed, "utf8") <= noticeMaxPlaintextBytes ? trimmed : undefined
}

/**
 * Builds canonical, deduplicated, sorted settlement plaintext JSON fitting within
 * the P-384 HPKE byte budget (`noticeMaxPlaintextBytes`) and `maxSettlementDecisionsPerFrame`.
 * Returns the exact serialized JSON plus the subset of approval IDs included so
 * any overflow stays queued for the next flush.
 */
export const buildSettlementPlaintextJson = (
  facts: ReadonlyArray<SettlementDecisionFact>,
): { readonly json: string; readonly includedIds: ReadonlyArray<string> } | undefined => {
  const byId = new Map<string, SettlementDecisionFact>()
  for (const fact of facts) {
    if (!isApprovalId(fact.approval_id) || !isDPlus(fact.decided_at_ms)) continue
    if (!byId.has(fact.approval_id)) byId.set(fact.approval_id, fact)
  }
  const sorted = [...byId.values()].toSorted((a, b) => (a.approval_id < b.approval_id ? -1 : a.approval_id > b.approval_id ? 1 : 0))
  const chosen: Array<SettlementDecisionFact> = []
  let lastValid: string | undefined
  for (const fact of sorted) {
    if (chosen.length >= maxSettlementDecisionsPerFrame) break
    chosen.push(fact)
    const candidate = JSON.stringify({
      decisions: chosen.map((d) => ({
        approval_id: d.approval_id,
        decided_at_ms: d.decided_at_ms,
        state: d.state,
      })),
      purpose: "settlement",
    })
    if (Buffer.byteLength(candidate, "utf8") > noticeMaxPlaintextBytes) {
      chosen.pop()
      break
    }
    lastValid = candidate
  }
  if (lastValid === undefined || chosen.length === 0) return undefined
  return { json: lastValid, includedIds: chosen.map((d) => d.approval_id) }
}

/** Seals and signs a v1 settlement frame (same SCN v1 frame + P-384 HPKE Base, `purpose: "settlement"`). */
export const sealSignedSettlementFrame = (input: Parameters<typeof sealSignedAlertFrame>[0]): Promise<string> => {
  if (parseSignedSettlementPlaintext(input.plaintextJson) === undefined) {
    return Promise.reject(new TypeError("invalid signed settlement plaintext"))
  }
  return sealSignedAlertFrame(input)
}

/** Seals and signs a v1 alert frame to a P-384 recipient public key. */
export const sealSignedAlertFrame = async (input: {
  readonly signingPrivateKey: KeyObject
  readonly namespace: string
  readonly keyId: string
  readonly recipientPublicKeyB97: string
  readonly epoch: bigint
  readonly sequence: bigint
  readonly revision: bigint
  readonly issuedAtS: bigint
  readonly expiresAtS: bigint
  readonly plaintextJson: string
}): Promise<string> => {
  const recipientRaw = decodeCanonicalB64uExact(input.recipientPublicKeyB97, 97)
  const recipientFp = p384PointFingerprintB32(input.recipientPublicKeyB97)
  if (recipientRaw === undefined || recipientFp === undefined) {
    throw new TypeError("invalid P-384 recipient public key")
  }
  const hpkeBytes = await sealBaseP384({
    recipientPublicKey: recipientRaw,
    info: noticeHpkeInfo,
    aad: new Uint8Array(0),
    plaintext: utf8.encode(input.plaintextJson),
  })
  return encodeSignedNoticeFrame(input.signingPrivateKey, {
    namespace: input.namespace,
    keyId: input.keyId,
    recipientFingerprint: recipientFp,
    epoch: input.epoch,
    sequence: input.sequence,
    revision: input.revision,
    issuedAtS: input.issuedAtS,
    expiresAtS: input.expiresAtS,
    hpkeBytes,
  })
}

export interface AllowlistedRegistrationReceipt {
  readonly state: "committed"
  readonly operation_id: string
  readonly registration: {
    readonly registration_id: string
    readonly registration_revision: string
    readonly namespace: string
    readonly pairing_id: string
    readonly recipient_fingerprint: string
    readonly capabilities: { readonly settlement: boolean }
    readonly muted: ReadonlyArray<typeof NoticeKind.Type>
  }
}

/**
 * Constructs a v1 registration/mute receipt from an explicit allowlist of fields.
 * Guarantees `relay_token`, signing keys, and session tokens can never enter `receipt_json`.
 */
export const buildAllowlistedReceipt = (input: {
  readonly operationId: string
  readonly registrationId: string
  readonly registrationRevision: string
  readonly namespace: string
  readonly pairingId: string
  readonly recipientFingerprint: string
  readonly settlementCapable?: boolean
  readonly muted: ReadonlyArray<typeof NoticeKind.Type>
}): AllowlistedRegistrationReceipt => ({
  state: "committed",
  operation_id: input.operationId,
  registration: {
    registration_id: input.registrationId,
    registration_revision: input.registrationRevision,
    namespace: input.namespace,
    pairing_id: input.pairingId,
    recipient_fingerprint: input.recipientFingerprint,
    capabilities: { settlement: input.settlementCapable === true },
    muted: [...input.muted],
  },
})

// ---- Effect Schemas for strict HTTP v1 validation ----

const B16Schema = Schema.String.check(Schema.makeFilter((v: string) => (isB16(v) ? undefined : "expected canonical B16")))
const B32Schema = Schema.String.check(Schema.makeFilter((v: string) => (isB32(v) ? undefined : "expected canonical B32")))
const B65Schema = Schema.String.check(
  Schema.makeFilter((v: string) => (isCanonicalP256Point(v) ? undefined : "expected uncompressed P-256 point")),
)
const B97Schema = Schema.String.check(
  Schema.makeFilter((v: string) => (isCanonicalP384Point(v) ? undefined : "expected uncompressed P-384 point")),
)
const D0Schema = Schema.String.check(Schema.makeFilter((v: string) => (isD0(v) ? undefined : "expected D0 integer string")))
const DPlusSchema = Schema.String.check(
  Schema.makeFilter((v: string) => (isDPlus(v) ? undefined : "expected D+ integer string")),
)
const RegIdSchema = Schema.String.check(Schema.makeFilter((v: string) => (isRegId(v) ? undefined : "expected RegID")))
const RelayTokenSchema = Schema.String.check(Schema.isPattern(relayTokenPattern))
const ApprovalIdSchema = Schema.String.check(Schema.isPattern(approvalIdPattern))

const strict = { onExcessProperty: "error" } as const

export const V1CapabilitiesSchema = Schema.Struct({
  settlement: Schema.Boolean,
})

export const V1CreateRegistrationSchema = Schema.Struct({
  operation: Schema.Literal("create"),
  operation_id: B16Schema,
  namespace: B32Schema,
  pairing_id: B16Schema,
  recipient_public_key: B97Schema,
  relay_token: RelayTokenSchema,
  relay_expires_at_s: DPlusSchema,
  capabilities: V1CapabilitiesSchema,
})

export const V1UpgradeRegistrationSchema = Schema.Struct({
  operation: Schema.Literal("upgrade"),
  operation_id: B16Schema,
  registration_id: RegIdSchema,
  namespace: B32Schema,
  pairing_id: B16Schema,
  previous_device_key: B65Schema,
  expected_registration_revision: D0Schema,
  recipient_public_key: B97Schema,
  relay_token: RelayTokenSchema,
  relay_expires_at_s: DPlusSchema,
  capabilities: V1CapabilitiesSchema,
})

export const V1RefreshRegistrationSchema = Schema.Struct({
  operation: Schema.Literal("refresh"),
  operation_id: B16Schema,
  registration_id: RegIdSchema,
  namespace: B32Schema,
  pairing_id: B16Schema,
  recipient_fingerprint: B32Schema,
  expected_registration_revision: DPlusSchema,
  relay_token: RelayTokenSchema,
  relay_expires_at_s: DPlusSchema,
  capabilities: Schema.optionalKey(V1CapabilitiesSchema),
})

export const V1RegistrationRequestSchema = Schema.Union([
  V1CreateRegistrationSchema,
  V1UpgradeRegistrationSchema,
  V1RefreshRegistrationSchema,
])
export type V1RegistrationRequest = typeof V1RegistrationRequestSchema.Type

export const decodeV1RegistrationRequest = Schema.decodeUnknownOption(V1RegistrationRequestSchema, strict)

export const V1UnregisterTargetSchema = Schema.Union([
  Schema.Struct({
    kind: Schema.Literal("registered"),
    registration_id: RegIdSchema,
    recipient_fingerprint: B32Schema,
  }),
  Schema.Struct({
    kind: Schema.Literal("upgrading"),
    registration_id: RegIdSchema,
    upgrade_operation_id: B16Schema,
    previous_device_key: B65Schema,
    recipient_fingerprint: B32Schema,
  }),
  Schema.Struct({
    kind: Schema.Literal("creating"),
    create_operation_id: B16Schema,
    recipient_fingerprint: B32Schema,
  }),
])

export const V1UnregisterRequestSchema = Schema.Struct({
  operation_id: B16Schema,
  namespace: B32Schema,
  pairing_id: B16Schema,
  target: V1UnregisterTargetSchema,
})
export type V1UnregisterRequest = typeof V1UnregisterRequestSchema.Type

export const V1MuteRequestSchema = Schema.Struct({
  operation_id: B16Schema,
  namespace: B32Schema,
  pairing_id: B16Schema,
  registration_id: RegIdSchema,
  recipient_fingerprint: B32Schema,
  expected_registration_revision: DPlusSchema,
  muted: Schema.Array(NoticeKind).check(
    Schema.makeFilter((list: ReadonlyArray<string>) =>
      new Set(list).size === list.length ? undefined : "duplicate notice kind",
    ),
  ),
})
export type V1MuteRequest = typeof V1MuteRequestSchema.Type

export const V1WaitingRequestSchema = Schema.Struct({
  namespace: B32Schema,
  registration_id: RegIdSchema,
  pairing_id: B16Schema,
  recipient_fingerprint: B32Schema,
  receipt_approval_ids: Schema.Array(ApprovalIdSchema).check(
    Schema.isMaxLength(64),
    Schema.makeFilter((list: ReadonlyArray<string>) =>
      new Set(list).size === list.length ? undefined : "duplicate approval id",
    ),
  ),
  known_epoch: Schema.optionalKey(DPlusSchema),
  known_key_id: Schema.optionalKey(B32Schema),
})
export type V1WaitingRequest = typeof V1WaitingRequestSchema.Type

export const V1RecoveryStartRequestSchema = Schema.Struct({
  namespace: B32Schema,
  registration_id: RegIdSchema,
  pairing_id: B16Schema,
  recipient_fingerprint: B32Schema,
  registration_revision: DPlusSchema,
  pinned_key_id: B32Schema,
  retained_epoch_floor: DPlusSchema,
})
export type V1RecoveryStartRequest = typeof V1RecoveryStartRequestSchema.Type

export const V1RecoveryRedeemRequestSchema = Schema.Struct({
  recovery_id: B16Schema,
  namespace: B32Schema,
  registration_id: RegIdSchema,
  pairing_id: B16Schema,
  recipient_fingerprint: B32Schema,
  registration_revision: DPlusSchema,
  proposed_key_id: B32Schema,
  proposed_epoch: DPlusSchema,
})
export type V1RecoveryRedeemRequest = typeof V1RecoveryRedeemRequestSchema.Type

export const V1NoticeRecoveryBeginSchema = Schema.Struct({
  recovery_id: B16Schema,
})
