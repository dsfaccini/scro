/**
 * RFC 9180 HPKE Base mode, single shot, for signed iOS notices v1:
 * DHKEM(P-384, HKDF-SHA384) (`0x0011`), HKDF-SHA384 (`0x0002`),
 * AES-256-GCM (`0x0002`).
 *
 * Distinct from `hpke.ts` (legacy P-256/SHA-256 path) so legacy pairings and
 * signed v1 pairings share no suite state. Uses WebCrypto only.
 */
type Bytes = Uint8Array<ArrayBuffer>

export const p384KemId = 0x0011
export const hkdfSha384KdfId = 0x0002
export const aes256GcmAeadId = 0x0002
export const p384EncLength = 97
export const p384HashLength = 48
export const aes256KeyLength = 32
export const aesGcmNonceLength = 12
export const aesGcmTagLength = 16

const encoder = new TextEncoder()
const hpkeV1 = encoder.encode("HPKE-v1")
const empty: Bytes = new Uint8Array(0)

const concat = (...parts: ReadonlyArray<Uint8Array>): Bytes => {
  const total = parts.reduce((sum, part) => sum + part.length, 0)
  const out = new Uint8Array(total)
  let at = 0
  for (const part of parts) {
    out.set(part, at)
    at += part.length
  }
  return out
}

const i2osp = (value: number, length: number): Bytes => {
  const out = new Uint8Array(length)
  for (let i = length - 1, v = value; i >= 0; i--, v = Math.floor(v / 256)) {
    out[i] = v % 256
  }
  return out
}

const toOwnedBytes = (bytes: Uint8Array): Bytes => {
  const copy = new Uint8Array(bytes.byteLength)
  copy.set(bytes)
  return copy
}

const hmacSha384 = async (key: Bytes, data: Bytes): Promise<Bytes> => {
  const cryptoKey = await crypto.subtle.importKey("raw", key, { name: "HMAC", hash: "SHA-384" }, false, ["sign"])
  return new Uint8Array(await crypto.subtle.sign("HMAC", cryptoKey, data))
}

const hkdfExtract384 = (salt: Bytes, ikm: Bytes): Promise<Bytes> =>
  hmacSha384(salt.length === 0 ? new Uint8Array(p384HashLength) : salt, ikm)

const hkdfExpand384 = async (prk: Bytes, info: Bytes, length: number): Promise<Bytes> => {
  const out = new Uint8Array(length)
  let prev: Bytes = new Uint8Array(0)
  for (let i = 1, at = 0; at < length; i++) {
    prev = await hmacSha384(prk, concat(prev, info, i2osp(i, 1)))
    out.set(prev.subarray(0, Math.min(prev.length, length - at)), at)
    at += prev.length
  }
  return out
}

const labeledExtract = (suiteId: Bytes, salt: Bytes, label: string, ikm: Bytes): Promise<Bytes> =>
  hkdfExtract384(salt, concat(hpkeV1, suiteId, encoder.encode(label), ikm))

const labeledExpand = (suiteId: Bytes, prk: Bytes, label: string, info: Bytes, length: number): Promise<Bytes> =>
  hkdfExpand384(prk, concat(i2osp(length, 2), hpkeV1, suiteId, encoder.encode(label), info), length)

const kemSuiteId = concat(encoder.encode("KEM"), i2osp(p384KemId, 2))
const hpkeSuiteId = concat(
  encoder.encode("HPKE"),
  i2osp(p384KemId, 2),
  i2osp(hkdfSha384KdfId, 2),
  i2osp(aes256GcmAeadId, 2),
)

const extractAndExpand = async (dh: Bytes, kemContext: Bytes): Promise<Bytes> => {
  const prk = await labeledExtract(kemSuiteId, empty, "eae_prk", dh)
  return labeledExpand(kemSuiteId, prk, "shared_secret", kemContext, p384HashLength)
}

const keyScheduleBase = async (sharedSecret: Bytes, info: Bytes) => {
  const pskIdHash = await labeledExtract(hpkeSuiteId, empty, "psk_id_hash", empty)
  const infoHash = await labeledExtract(hpkeSuiteId, empty, "info_hash", info)
  const context = concat(i2osp(0, 1), pskIdHash, infoHash)
  const secret = await labeledExtract(hpkeSuiteId, sharedSecret, "secret", empty)
  const key = await labeledExpand(hpkeSuiteId, secret, "key", context, aes256KeyLength)
  const baseNonce = await labeledExpand(hpkeSuiteId, secret, "base_nonce", context, aesGcmNonceLength)
  return { key, baseNonce }
}

const importP384Public = async (raw: Uint8Array): Promise<CryptoKey> => {
  if (raw.length !== p384EncLength || raw[0] !== 0x04) {
    throw new TypeError("expected uncompressed P-384 X9.63 public key (97 bytes)")
  }
  return crypto.subtle.importKey("raw", toOwnedBytes(raw), { name: "ECDH", namedCurve: "P-384" }, true, [])
}

const importP384PrivateFromScalar = async (scalar: Uint8Array, publicRaw: Uint8Array): Promise<CryptoKey> => {
  if (scalar.length !== 48 || publicRaw.length !== p384EncLength || publicRaw[0] !== 0x04) {
    throw new TypeError("invalid P-384 private scalar or public key")
  }
  const x = Buffer.from(publicRaw.subarray(1, 49)).toString("base64url")
  const y = Buffer.from(publicRaw.subarray(49, 97)).toString("base64url")
  const d = Buffer.from(scalar).toString("base64url")
  return crypto.subtle.importKey("jwk", { kty: "EC", crv: "P-384", x, y, d }, { name: "ECDH", namedCurve: "P-384" }, false, [
    "deriveBits",
  ])
}

/** Single-shot HPKE Base Seal (`enc ‖ ciphertext_and_tag`) for DHKEM(P-384, HKDF-SHA384) / HKDF-SHA384 / AES-256-GCM. */
export const sealBaseP384 = async (input: {
  readonly recipientPublicKey: Uint8Array
  readonly info: Uint8Array
  readonly aad: Uint8Array
  readonly plaintext: Uint8Array
}): Promise<Bytes> => {
  const pkR = await importP384Public(input.recipientPublicKey)
  const ephemeral = await crypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-384" }, true, ["deriveBits"])
  const dh = new Uint8Array(await crypto.subtle.deriveBits({ name: "ECDH", public: pkR }, ephemeral.privateKey, p384HashLength * 8))
  const enc = new Uint8Array(await crypto.subtle.exportKey("raw", ephemeral.publicKey))
  const sharedSecret = await extractAndExpand(dh, concat(enc, input.recipientPublicKey))
  dh.fill(0)
  const { key, baseNonce } = await keyScheduleBase(sharedSecret, toOwnedBytes(input.info))
  sharedSecret.fill(0)
  const aeadKey = await crypto.subtle.importKey("raw", key, { name: "AES-GCM" }, false, ["encrypt"])
  key.fill(0)
  const ciphertext = new Uint8Array(
    await crypto.subtle.encrypt(
      { name: "AES-GCM", iv: baseNonce, additionalData: toOwnedBytes(input.aad), tagLength: aesGcmTagLength * 8 },
      aeadKey,
      toOwnedBytes(input.plaintext),
    ),
  )
  return concat(enc, ciphertext)
}

/** Single-shot HPKE Base Open (used by shared vector & round-trip tests). */
export const openBaseP384 = async (input: {
  readonly recipientPrivateScalar: Uint8Array
  readonly recipientPublicKey: Uint8Array
  readonly info: Uint8Array
  readonly aad: Uint8Array
  readonly hpkeBytes: Uint8Array
}): Promise<Bytes> => {
  if (input.hpkeBytes.length < p384EncLength + aesGcmTagLength) {
    throw new TypeError("HPKE bytes shorter than enc + tag")
  }
  const enc = input.hpkeBytes.subarray(0, p384EncLength)
  const ciphertext = input.hpkeBytes.subarray(p384EncLength)
  const pkE = await importP384Public(enc)
  const skR = await importP384PrivateFromScalar(input.recipientPrivateScalar, input.recipientPublicKey)
  const dh = new Uint8Array(await crypto.subtle.deriveBits({ name: "ECDH", public: pkE }, skR, p384HashLength * 8))
  const sharedSecret = await extractAndExpand(dh, concat(enc, input.recipientPublicKey))
  dh.fill(0)
  const { key, baseNonce } = await keyScheduleBase(sharedSecret, toOwnedBytes(input.info))
  sharedSecret.fill(0)
  const aeadKey = await crypto.subtle.importKey("raw", key, { name: "AES-GCM" }, false, ["decrypt"])
  key.fill(0)
  const plaintext = new Uint8Array(
    await crypto.subtle.decrypt(
      { name: "AES-GCM", iv: baseNonce, additionalData: toOwnedBytes(input.aad), tagLength: aesGcmTagLength * 8 },
      aeadKey,
      toOwnedBytes(ciphertext),
    ),
  )
  return plaintext
}
