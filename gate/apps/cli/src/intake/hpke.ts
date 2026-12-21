/**
 * RFC 9180 HPKE, base mode, single shot, sender side only, from WebCrypto:
 * DHKEM(P-256, HKDF-SHA256) (`0x0010`) and MLKEM768-X25519 (`0x647a`,
 * `draft-ietf-hpke-pq`) with HKDF-SHA256 and AES-GCM. The intake uses P-256
 * with AES-256-GCM (`proxy/docs/intake.md` §2); credential offers prefer
 * MLKEM768-X25519 with AES-256-GCM (`proxy/docs/formats.md`, "Seal key").
 * AES-128-GCM is here so the P-256 seal checks against RFC 9180 Appendix A.3.
 */
import { createHash } from "node:crypto"

type Bytes = Uint8Array<ArrayBuffer>

export const kemId = 0x0010
export const mlkem768X25519KemId = 0x647a
export const kdfId = 0x0001

/** An AEAD this module seals with: its RFC 9180 id and key length. */
export interface Aead {
  readonly id: number
  readonly keyLength: number
}
export const aes128Gcm: Aead = { id: 0x0001, keyLength: 16 }
export const aes256Gcm: Aead = { id: 0x0002, keyLength: 32 }

const nonceLength = 12
const hashLength = 32
/** Npk and Nenc of DHKEM(P-256): an uncompressed point. */
export const publicKeyLength = 65
/** ML-KEM-768 encapsulation key (1184) + X25519 public key (32). */
export const mlkem768PublicKeyLength = 1184
export const mlkem768CiphertextLength = 1088
export const x25519PublicKeyLength = 32
export const mlkem768X25519PublicKeyLength = mlkem768PublicKeyLength + x25519PublicKeyLength
export const mlkem768X25519EncLength = mlkem768CiphertextLength + x25519PublicKeyLength

const encoder = new TextEncoder()

const concat = (...parts: ReadonlyArray<Uint8Array>): Bytes => {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0))
  let at = 0
  for (const p of parts) {
    out.set(p, at)
    at += p.length
  }
  return out
}

/** I2OSP(n, length). */
const i2osp = (n: number, length: number): Bytes => {
  const out = new Uint8Array(length)
  for (let i = length - 1, v = n; i >= 0; i--, v = Math.floor(v / 256)) out[i] = v % 256
  return out
}

const hmac = async (key: Bytes, data: Bytes): Promise<Bytes> => {
  const k = await crypto.subtle.importKey("raw", key, { name: "HMAC", hash: "SHA-256" }, false, ["sign"])
  return new Uint8Array(await crypto.subtle.sign("HMAC", k, data))
}

/** HKDF-Extract. WebCrypto refuses an empty HMAC key, so an empty salt goes in as 32 zero bytes, RFC 5869's default. */
const extract = (salt: Bytes, ikm: Bytes) => hmac(salt.length === 0 ? new Uint8Array(hashLength) : salt, ikm)

const expand = async (prk: Bytes, info: Bytes, length: number): Promise<Bytes> => {
  const out = new Uint8Array(length)
  let block: Bytes = new Uint8Array(0)
  for (let i = 1, at = 0; at < length; i++) {
    block = await hmac(prk, concat(block, info, i2osp(i, 1)))
    out.set(block.subarray(0, Math.min(block.length, length - at)), at)
    at += block.length
  }
  return out
}

const hpkeV1 = encoder.encode("HPKE-v1")

export const labeledExtract = (suiteId: Bytes, salt: Bytes, label: string, ikm: Bytes) =>
  extract(salt, concat(hpkeV1, suiteId, encoder.encode(label), ikm))

export const labeledExpand = (suiteId: Bytes, prk: Bytes, label: string, info: Bytes, length: number) =>
  expand(prk, concat(i2osp(length, 2), hpkeV1, suiteId, encoder.encode(label), info), length)

export const kemSuiteId: Bytes = concat(encoder.encode("KEM"), i2osp(kemId, 2))

const suiteId = (aead: Aead, kem = kemId): Bytes =>
  concat(encoder.encode("HPKE"), i2osp(kem, 2), i2osp(kdfId, 2), i2osp(aead.id, 2))

/** DHKEM's ExtractAndExpand: the shared secret from the DH output and the KEM context. */
export const extractAndExpand = async (dh: Bytes, kemContext: Bytes): Promise<Bytes> =>
  labeledExpand(
    kemSuiteId,
    await labeledExtract(kemSuiteId, new Uint8Array(0), "eae_prk", dh),
    "shared_secret",
    kemContext,
    hashLength,
  )

/** The recipient's public key, an uncompressed P-256 point, as a WebCrypto ECDH key. Throws on a point off the curve. */
export const importPublicKey = (raw: Bytes): Promise<CryptoKey> =>
  crypto.subtle.importKey("raw", raw, { name: "ECDH", namedCurve: "P-256" }, true, [])

/** A fresh ephemeral key pair; its private key cannot be exported. */
export const generateEphemeral = (): Promise<CryptoKeyPair> =>
  crypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, false, ["deriveBits"])

/** DHKEM Encap with a given ephemeral key pair: `enc` and the shared secret. */
export const encapsulate = async (recipient: Bytes, ephemeral: CryptoKeyPair) => {
  const pkR = await importPublicKey(recipient)
  const dh = new Uint8Array(
    await crypto.subtle.deriveBits({ name: "ECDH", public: pkR }, ephemeral.privateKey, hashLength * 8),
  )
  const enc = new Uint8Array(await crypto.subtle.exportKey("raw", ephemeral.publicKey))
  const sharedSecret = await extractAndExpand(dh, concat(enc, recipient))
  dh.fill(0)
  return { enc, sharedSecret }
}

/** KeyScheduleS in base mode (empty psk and psk_id): the AEAD key and base nonce, and the context and secret they come from. The caller zeroes `secret` and `key`. */
export const keySchedule = async (aead: Aead, sharedSecret: Bytes, info: Bytes, kem = kemId) => {
  const id = suiteId(aead, kem)
  const empty = new Uint8Array(0)
  const context = concat(
    i2osp(0, 1),
    await labeledExtract(id, empty, "psk_id_hash", empty),
    await labeledExtract(id, empty, "info_hash", info),
  )
  const secret = await labeledExtract(id, sharedSecret, "secret", empty)
  const key = await labeledExpand(id, secret, "key", context, aead.keyLength)
  const baseNonce = await labeledExpand(id, secret, "base_nonce", context, nonceLength)
  return { key, baseNonce, context, secret }
}

export interface Sealed {
  readonly enc: Bytes
  readonly ciphertext: Bytes
}

/**
 * Single-shot SealBase: encrypts `plaintext` to `recipient` (65 bytes,
 * uncompressed P-256). The first message's nonce is the base nonce itself.
 * `ephemeral` defaults to a fresh key pair; tests pass a derived one.
 */
export const sealBase = async (options: {
  readonly aead: Aead
  readonly recipient: Bytes
  readonly info: Bytes
  readonly aad: Bytes
  readonly plaintext: Bytes
  readonly ephemeral?: CryptoKeyPair
}): Promise<Sealed> => {
  const { enc, sharedSecret } = await encapsulate(options.recipient, options.ephemeral ?? (await generateEphemeral()))
  const { key, baseNonce, secret } = await keySchedule(options.aead, sharedSecret, options.info)
  sharedSecret.fill(0)
  secret.fill(0)
  const aesKey = await crypto.subtle.importKey("raw", key, { name: "AES-GCM" }, false, ["encrypt"])
  key.fill(0)
  const ciphertext = new Uint8Array(
    await crypto.subtle.encrypt({ name: "AES-GCM", iv: baseNonce, additionalData: options.aad }, aesKey, options.plaintext),
  )
  return { enc, ciphertext }
}

/** X-Wing (MLKEM768-X25519) combiner label (`draft-ietf-hpke-pq`). */
export const xwingLabel: Bytes = encoder.encode("\\.//^\\")

/** Fixed ephemeral inputs for deterministic vector tests of MLKEM768-X25519. */
export interface Mlkem768X25519Ephemeral {
  readonly x25519: CryptoKeyPair
  readonly mlkem: { readonly ciphertext: Bytes; readonly sharedKey: Bytes }
}

/** X-Wing combiner: SHA3-256(ss_pq ‖ ss_t ‖ ct_t ‖ ek_t ‖ "\.//^\"). */
export const xwingCombiner = (ssPq: Uint8Array, ssT: Uint8Array, ctT: Uint8Array, ekT: Uint8Array): Bytes => {
  const h = createHash("sha3-256")
  h.update(ssPq)
  h.update(ssT)
  h.update(ctT)
  h.update(ekT)
  h.update(xwingLabel)
  return new Uint8Array(h.digest())
}

/** MLKEM768-X25519 Encap: `enc` (1120 bytes) and the 32-byte shared secret. */
export const encapsulateMlkem768X25519 = async (recipient: Bytes, ephemeral?: Mlkem768X25519Ephemeral) => {
  if (recipient.length !== mlkem768X25519PublicKeyLength) {
    throw new Error("recipient must be a 1216-byte MLKEM768-X25519 public key")
  }
  const ekM = recipient.subarray(0, mlkem768PublicKeyLength)
  const ekX = recipient.subarray(mlkem768PublicKeyLength)
  const pkM = await crypto.subtle.importKey("raw-public", ekM, { name: "ML-KEM-768" }, false, ["encapsulateBits"])
  const pkX = await crypto.subtle.importKey("raw", ekX, { name: "X25519" }, true, [])
  const ephX = ephemeral?.x25519 ?? (await crypto.subtle.generateKey({ name: "X25519" }, false, ["deriveBits"]))
  if (!("privateKey" in ephX) || !("publicKey" in ephX)) {
    throw new Error("expected X25519 key pair")
  }
  const ssX = new Uint8Array(await crypto.subtle.deriveBits({ name: "X25519", public: pkX }, ephX.privateKey, hashLength * 8))
  if (ssX.every((b) => b === 0)) {
    throw new Error("X25519 shared secret is all zero")
  }
  const ctX = new Uint8Array(await crypto.subtle.exportKey("raw", ephX.publicKey))
  let ctM: Bytes
  let ssM: Bytes
  if (ephemeral !== undefined) {
    ctM = new Uint8Array(ephemeral.mlkem.ciphertext)
    ssM = new Uint8Array(ephemeral.mlkem.sharedKey)
  } else {
    const res = await crypto.subtle.encapsulateBits({ name: "ML-KEM-768" }, pkM)
    ctM = new Uint8Array(res.ciphertext)
    ssM = new Uint8Array(res.sharedKey)
  }
  const sharedSecret = xwingCombiner(ssM, ssX, ctX, ekX)
  ssM.fill(0)
  ssX.fill(0)
  return { enc: concat(ctM, ctX), sharedSecret }
}

/**
 * Single-shot SealBase with MLKEM768-X25519 (`0x647a`), HKDF-SHA256, and `aead`.
 * Encrypts `plaintext` to `recipient` (1216 bytes: 1184 ML-KEM-768 ‖ 32 X25519).
 */
export const sealBaseMlkem768X25519 = async (options: {
  readonly aead: Aead
  readonly recipient: Bytes
  readonly info: Bytes
  readonly aad: Bytes
  readonly plaintext: Bytes
  readonly ephemeral?: Mlkem768X25519Ephemeral
}): Promise<Sealed> => {
  const { enc, sharedSecret } = await encapsulateMlkem768X25519(options.recipient, options.ephemeral)
  const { key, baseNonce, secret } = await keySchedule(options.aead, sharedSecret, options.info, mlkem768X25519KemId)
  sharedSecret.fill(0)
  secret.fill(0)
  const aesKey = await crypto.subtle.importKey("raw", key, { name: "AES-GCM" }, false, ["encrypt"])
  key.fill(0)
  const ciphertext = new Uint8Array(
    await crypto.subtle.encrypt({ name: "AES-GCM", iv: baseNonce, additionalData: options.aad }, aesKey, options.plaintext),
  )
  return { enc, ciphertext }
}

/** `info` for one intake: `"cram/v1/intake"` ‖ LF ‖ the intake id's base64url text (`intake.md` §2). */
export const intakeInfo = (intakeId: string): Bytes => encoder.encode(`cram/v1/intake\n${intakeId}`)

/** The intake's seal: AES-256-GCM, `info` naming the intake, empty `aad`. */
export const sealIntake = (options: {
  readonly recipient: Bytes
  readonly intakeId: string
  readonly plaintext: Bytes
  readonly ephemeral?: CryptoKeyPair
}): Promise<Sealed> =>
  sealBase({
    aead: aes256Gcm,
    recipient: options.recipient,
    info: intakeInfo(options.intakeId),
    aad: new Uint8Array(0),
    plaintext: options.plaintext,
    ...(options.ephemeral === undefined ? {} : { ephemeral: options.ephemeral }),
  })
