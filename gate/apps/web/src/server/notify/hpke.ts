/**
 * RFC 9180 HPKE, mode base, single shot, sender side only, from WebCrypto:
 * DHKEM(P-256, HKDF-SHA256), HKDF-SHA256 and AES-GCM. A notice to the scro
 * app seals with AES-256-GCM (`docs/design/push-relay.md` §3), checked
 * against the CFRG HPKE test vectors; AES-128-GCM is here so the seal also
 * checks against RFC 9180 Appendix A.3.
 */
type Bytes = Uint8Array<ArrayBuffer>

/** An AEAD this module seals with: its RFC 9180 id and key length. */
export interface Aead {
  readonly id: number
  readonly keyLength: number
}
export const aes128Gcm: Aead = { id: 0x0001, keyLength: 16 }
export const aes256Gcm: Aead = { id: 0x0002, keyLength: 32 }

/** DHKEM(P-256, HKDF-SHA256) and HKDF-SHA256. */
const kemId = 0x0010
const kdfId = 0x0001
const hashLength = 32
const nonceLength = 12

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
const empty = new Uint8Array(0)

const labeledExtract = (suiteId: Bytes, salt: Bytes, label: string, ikm: Bytes) =>
  extract(salt, concat(hpkeV1, suiteId, encoder.encode(label), ikm))

const labeledExpand = (suiteId: Bytes, prk: Bytes, label: string, info: Bytes, length: number) =>
  expand(prk, concat(i2osp(length, 2), hpkeV1, suiteId, encoder.encode(label), info), length)

const kemSuiteId = concat(encoder.encode("KEM"), i2osp(kemId, 2))

/** DHKEM's ExtractAndExpand: the shared secret from the DH output and the KEM context, `enc ‖ pkR`. */
export const extractAndExpand = async (dh: Bytes, kemContext: Bytes): Promise<Bytes> =>
  labeledExpand(kemSuiteId, await labeledExtract(kemSuiteId, empty, "eae_prk", dh), "shared_secret", kemContext, hashLength)

/**
 * DHKEM Encap with the given ephemeral key pair: `enc` and the shared
 * secret. Throws unless the recipient key is a 65-byte uncompressed point on
 * the curve: WebCrypto also imports a 33-byte compressed one, and the KEM
 * context would then hold those bytes as pkRm. Production code reaches it
 * only through `sealBase`: `.oxlintrc.json` keeps it, as
 * `sealBaseFromFixedKey`, out of production imports.
 */
export const encapsulate = async (recipient: Bytes, ephemeral: CryptoKeyPair) => {
  if (recipient.length !== 65 || recipient[0] !== 0x04) throw new TypeError("expected an uncompressed P-256 public key, 65 bytes")
  const pkR = await crypto.subtle.importKey("raw", recipient, { name: "ECDH", namedCurve: "P-256" }, true, [])
  const dh = new Uint8Array(await crypto.subtle.deriveBits({ name: "ECDH", public: pkR }, ephemeral.privateKey, hashLength * 8))
  const enc = new Uint8Array(await crypto.subtle.exportKey("raw", ephemeral.publicKey))
  const sharedSecret = await extractAndExpand(dh, concat(enc, recipient))
  dh.fill(0)
  return { enc, sharedSecret }
}

/** KeySchedule in mode base (no PSK): the AEAD key and base nonce, and the context and secret they come from. */
export const keySchedule = async (aead: Aead, sharedSecret: Bytes, info: Bytes) => {
  const suiteId = concat(encoder.encode("HPKE"), i2osp(kemId, 2), i2osp(kdfId, 2), i2osp(aead.id, 2))
  const context = concat(
    i2osp(0, 1),
    await labeledExtract(suiteId, empty, "psk_id_hash", empty),
    await labeledExtract(suiteId, empty, "info_hash", info),
  )
  const secret = await labeledExtract(suiteId, sharedSecret, "secret", empty)
  const key = await labeledExpand(suiteId, secret, "key", context, aead.keyLength)
  const baseNonce = await labeledExpand(suiteId, secret, "base_nonce", context, nonceLength)
  return { context, secret, key, baseNonce }
}

/** What one SealBase takes. */
export interface SealOptions {
  readonly aead: Aead
  readonly recipient: Bytes
  readonly info: Bytes
  readonly aad: Bytes
  readonly plaintext: Bytes
}

/**
 * SealBase, single shot, from the given ephemeral key pair: encrypts
 * `plaintext` to `recipient`, an uncompressed P-256 point, as the first
 * message, whose nonce is the base nonce. For test vectors only: an
 * ephemeral key used twice seals two messages under one AES-GCM key and
 * nonce. `.oxlintrc.json` keeps it out of production imports.
 */
export const sealBaseFromFixedKey = async (
  options: SealOptions,
  ephemeral: CryptoKeyPair,
): Promise<{ readonly enc: Bytes; readonly ciphertext: Bytes }> => {
  const { enc, sharedSecret } = await encapsulate(options.recipient, ephemeral)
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

/** SealBase, single shot, from a fresh ephemeral key pair. */
export const sealBase = async (options: SealOptions) =>
  sealBaseFromFixedKey(options, await crypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, false, ["deriveBits"]))
