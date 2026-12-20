/**
 * Test-only HPKE helpers: RFC 9180 DeriveKeyPair for P-256, so a vector's
 * ikm gives its key pair, and OpenBase, so a test can play the vault page.
 * The CLI never opens a ciphertext.
 */
import { createECDH } from "node:crypto"
import {
  type Aead,
  extractAndExpand,
  kemSuiteId,
  keySchedule,
  labeledExpand,
  labeledExtract,
  mlkem768CiphertextLength,
  mlkem768X25519EncLength,
  mlkem768X25519KemId,
  xwingCombiner,
} from "./hpke"

type Bytes = Uint8Array<ArrayBuffer>

const order = BigInt("0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551")

const b64u = (bytes: Uint8Array) => Buffer.from(bytes).toString("base64url")

export const hex = (text: string): Bytes => new Uint8Array(Buffer.from(text.replace(/\s+/g, ""), "hex"))
export const toHex = (bytes: Uint8Array) => Buffer.from(bytes).toString("hex")

/** DeriveKeyPair(ikm) for DHKEM(P-256): the secret scalar and the uncompressed public key. */
export const deriveKeyPair = async (ikm: Bytes) => {
  const prk = await labeledExtract(kemSuiteId, new Uint8Array(0), "dkp_prk", ikm)
  for (let counter = 0; counter < 256; counter++) {
    const sk = await labeledExpand(kemSuiteId, prk, "candidate", new Uint8Array([counter]), 32)
    const n = BigInt(`0x${toHex(sk)}`)
    if (n === 0n || n >= order) continue
    const ecdh = createECDH("prime256v1")
    ecdh.setPrivateKey(sk)
    return { sk, pk: new Uint8Array(ecdh.getPublicKey()) }
  }
  throw new Error("DeriveKeyPair failed")
}

/** A derived key pair as WebCrypto ECDH keys. */
export const importKeyPair = async (pair: { readonly sk: Bytes; readonly pk: Bytes }): Promise<CryptoKeyPair> => {
  const jwk = { kty: "EC", crv: "P-256", x: b64u(pair.pk.subarray(1, 33)), y: b64u(pair.pk.subarray(33)) }
  const algorithm = { name: "ECDH", namedCurve: "P-256" }
  return {
    privateKey: await crypto.subtle.importKey("jwk", { ...jwk, d: b64u(pair.sk) }, algorithm, false, ["deriveBits"]),
    publicKey: await crypto.subtle.importKey("jwk", jwk, algorithm, true, []),
  }
}

/** Imports an X25519 key pair from raw 32-byte private and public keys. */
export const importX25519KeyPair = async (pair: { readonly sk: Bytes; readonly pk: Bytes }): Promise<CryptoKeyPair> => {
  const jwk = { kty: "OKP", crv: "X25519", x: b64u(pair.pk) }
  const algorithm = { name: "X25519" }
  return {
    privateKey: await crypto.subtle.importKey("jwk", { ...jwk, d: b64u(pair.sk) }, algorithm, false, ["deriveBits"]),
    publicKey: await crypto.subtle.importKey("jwk", jwk, algorithm, true, []),
  }
}

export interface Mlkem768X25519Recipient {
  readonly mlkem: CryptoKeyPair
  readonly x25519: CryptoKeyPair
  readonly pk: Bytes
}

/** Generates a random MLKEM768-X25519 recipient key pair for tests. */
export const generateMlkem768X25519Recipient = async (): Promise<Mlkem768X25519Recipient> => {
  const mlkem = await crypto.subtle.generateKey("ML-KEM-768", true, ["encapsulateBits", "decapsulateBits"])
  const x25519 = await crypto.subtle.generateKey({ name: "X25519" }, true, ["deriveBits"])
  const ekM = new Uint8Array(await crypto.subtle.exportKey("raw-public", mlkem.publicKey))
  const ekX = new Uint8Array(await crypto.subtle.exportKey("raw", x25519.publicKey))
  const pk = new Uint8Array(ekM.length + ekX.length)
  pk.set(ekM, 0)
  pk.set(ekX, ekM.length)
  return { mlkem, x25519, pk }
}

/** Single-shot OpenBase with an MLKEM768-X25519 recipient key pair. */
export const openBaseMlkem768X25519 = async (options: {
  readonly aead: Aead
  readonly recipient: Mlkem768X25519Recipient
  readonly enc: Bytes
  readonly info: Bytes
  readonly aad: Bytes
  readonly ciphertext: Bytes
}): Promise<Bytes> => {
  if (options.enc.length !== mlkem768X25519EncLength) throw new Error("enc must be 1120 bytes")
  const ctM = options.enc.subarray(0, mlkem768CiphertextLength)
  const ctX = options.enc.subarray(mlkem768CiphertextLength)
  const ssM = new Uint8Array(await crypto.subtle.decapsulateBits({ name: "ML-KEM-768" }, options.recipient.mlkem.privateKey, ctM))
  const pkE = await crypto.subtle.importKey("raw", ctX, { name: "X25519" }, true, [])
  const ssX = new Uint8Array(await crypto.subtle.deriveBits({ name: "X25519", public: pkE }, options.recipient.x25519.privateKey, 256))
  const ekX = new Uint8Array(await crypto.subtle.exportKey("raw", options.recipient.x25519.publicKey))
  const sharedSecret = xwingCombiner(ssM, ssX, ctX, ekX)
  const { key, baseNonce } = await keySchedule(options.aead, sharedSecret, options.info, mlkem768X25519KemId)
  const aesKey = await crypto.subtle.importKey("raw", key, { name: "AES-GCM" }, false, ["decrypt"])
  return new Uint8Array(
    await crypto.subtle.decrypt({ name: "AES-GCM", iv: baseNonce, additionalData: options.aad }, aesKey, options.ciphertext),
  )
}

/** Single-shot OpenBase with the recipient's key pair. Rejects when the ciphertext or `info` does not match. */
export const openBase = async (options: {
  readonly aead: Aead
  readonly recipient: CryptoKeyPair
  readonly enc: Bytes
  readonly info: Bytes
  readonly aad: Bytes
  readonly ciphertext: Bytes
}): Promise<Bytes> => {
  const pkE = await crypto.subtle.importKey("raw", options.enc, { name: "ECDH", namedCurve: "P-256" }, true, [])
  const dh = new Uint8Array(await crypto.subtle.deriveBits({ name: "ECDH", public: pkE }, options.recipient.privateKey, 256))
  const pkR = new Uint8Array(await crypto.subtle.exportKey("raw", options.recipient.publicKey))
  const kemContext = new Uint8Array([...options.enc, ...pkR])
  const sharedSecret = await extractAndExpand(dh, kemContext)
  const { key, baseNonce } = await keySchedule(options.aead, sharedSecret, options.info)
  const aesKey = await crypto.subtle.importKey("raw", key, { name: "AES-GCM" }, false, ["decrypt"])
  return new Uint8Array(
    await crypto.subtle.decrypt({ name: "AES-GCM", iv: baseNonce, additionalData: options.aad }, aesKey, options.ciphertext),
  )
}
