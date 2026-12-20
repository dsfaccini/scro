/**
 * Test-only HPKE helpers: a P-256 key pair from its raw private scalar and
 * public key, and OpenBase, so a test can play the scro app that opens a
 * sealed notice. The gate process never opens one.
 */
import { type Aead, aes256Gcm, extractAndExpand, keySchedule } from "../src/server/notify/hpke"
import { noticeInfo } from "../src/server/notify/push-relay"

type Bytes = Uint8Array<ArrayBuffer>

const b64u = (bytes: Uint8Array) => Buffer.from(bytes).toString("base64url")
const ecdh = { name: "ECDH", namedCurve: "P-256" }

/** A key pair as WebCrypto ECDH keys, from its 32-byte scalar and 65-byte uncompressed public key. */
export const importKeyPair = async (sk: Uint8Array, pk: Uint8Array): Promise<CryptoKeyPair> => {
  const jwk = { kty: "EC", crv: "P-256", x: b64u(pk.subarray(1, 33)), y: b64u(pk.subarray(33)) }
  return {
    privateKey: await crypto.subtle.importKey("jwk", { ...jwk, d: b64u(sk) }, ecdh, false, ["deriveBits"]),
    publicKey: await crypto.subtle.importKey("jwk", jwk, ecdh, true, []),
  }
}

/** Single-shot OpenBase with the recipient's key pair. Rejects when the ciphertext, `info` or `aad` does not match. */
export const openBase = async (options: {
  readonly aead: Aead
  readonly recipient: CryptoKeyPair
  readonly enc: Bytes
  readonly info: Bytes
  readonly aad: Bytes
  readonly ciphertext: Bytes
}): Promise<Bytes> => {
  const pkE = await crypto.subtle.importKey("raw", options.enc, ecdh, true, [])
  const dh = new Uint8Array(await crypto.subtle.deriveBits({ name: "ECDH", public: pkE }, options.recipient.privateKey, 256))
  const pkR = new Uint8Array(await crypto.subtle.exportKey("raw", options.recipient.publicKey))
  const sharedSecret = await extractAndExpand(dh, new Uint8Array([...options.enc, ...pkR]))
  const { key, baseNonce } = await keySchedule(options.aead, sharedSecret, options.info)
  const aesKey = await crypto.subtle.importKey("raw", key, { name: "AES-GCM" }, false, ["decrypt"])
  return new Uint8Array(
    await crypto.subtle.decrypt({ name: "AES-GCM", iv: baseNonce, additionalData: options.aad }, aesKey, options.ciphertext),
  )
}

/** A sealed notice, `base64url(enc ‖ ciphertext)`, opened as the scro app's notification service extension does. */
export const openNotice = async (device: CryptoKeyPair, sealed: string): Promise<string> => {
  const bytes = new Uint8Array(Buffer.from(sealed, "base64url"))
  const plaintext = await openBase({
    aead: aes256Gcm,
    recipient: device,
    enc: bytes.slice(0, 65),
    info: noticeInfo,
    aad: new Uint8Array(0),
    ciphertext: bytes.slice(65),
  })
  return new TextDecoder().decode(plaintext)
}

/** A new scro app device: its key pair, and its device key as it registers it. */
export const newDeviceKey = async () => {
  const pair = await crypto.subtle.generateKey(ecdh, true, ["deriveBits"])
  return { pair, deviceKey: b64u(new Uint8Array(await crypto.subtle.exportKey("raw", pair.publicKey))) }
}
