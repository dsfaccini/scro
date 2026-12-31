/**
 * A credential offer's seal (`proxy/docs/formats.md`, "Seal key"): the key
 * sealed to the vault's seal key in RFC 9180 base mode, AES-256-GCM, empty
 * aad, `info` naming the offer and its preset; `sealed_sha256`, the
 * SHA-256 of `enc ‖ ciphertext`; and the offer code the phone shows.
 */
import {
  aes256Gcm,
  type Mlkem768X25519Ephemeral,
  mlkem768X25519PublicKeyLength,
  publicKeyLength,
  type Sealed,
  sealBase,
  sealBaseMlkem768X25519,
} from "../intake/hpke"

type Bytes = Uint8Array<ArrayBuffer>

const encoder = new TextEncoder()

/** `info` of an offer's seal: `"scro/v1/credential-offer"` ‖ LF ‖ the offer id's base64url ‖ LF ‖ the preset. */
export const offerInfo = (offerId: string, preset: string): Bytes => encoder.encode(`scro/v1/credential-offer\n${offerId}\n${preset}`)

export const sealOffer = (options: {
  readonly recipient: Bytes
  readonly offerId: string
  readonly preset: string
  readonly secret: Bytes
  readonly ephemeral?: CryptoKeyPair
  readonly ephemeralPq?: Mlkem768X25519Ephemeral
}): Promise<Sealed> => {
  const info = offerInfo(options.offerId, options.preset)
  if (options.recipient.length === mlkem768X25519PublicKeyLength) {
    return sealBaseMlkem768X25519({
      aead: aes256Gcm,
      recipient: options.recipient,
      info,
      aad: new Uint8Array(0),
      plaintext: options.secret,
      ...(options.ephemeralPq === undefined ? {} : { ephemeral: options.ephemeralPq }),
    })
  }
  if (options.recipient.length === publicKeyLength) {
    return sealBase({
      aead: aes256Gcm,
      recipient: options.recipient,
      info,
      aad: new Uint8Array(0),
      plaintext: options.secret,
      ...(options.ephemeral === undefined ? {} : { ephemeral: options.ephemeral }),
    })
  }
  return Promise.reject(new Error(`unsupported seal key length: ${options.recipient.length}`))
}

const sha256 = async (data: Bytes): Promise<Bytes> => new Uint8Array(await crypto.subtle.digest("SHA-256", data))

const join = (...parts: ReadonlyArray<Uint8Array>): Bytes => {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0))
  let at = 0
  for (const p of parts) {
    out.set(p, at)
    at += p.length
  }
  return out
}

/** SHA-256(enc ‖ ciphertext), what `credential.add` names for the sealed key. */
export const sealedSha256 = (sealed: Sealed): Promise<Bytes> => sha256(join(sealed.enc, sealed.ciphertext))

/** What the seal's `info` names in place of a preset for value `index` of a batch, so a value opens only at its own place. */
export const batchValueUse = (index: number): string => `batch.${index}`

/** A batch's sealed SHA-256, which its offer code covers: SHA-256 over its values' `sealedSha256`, in order. */
export const batchSealedSha256 = (values: ReadonlyArray<Bytes>): Promise<Bytes> => sha256(join(...values))

/**
 * The offer code: the first 4 bytes of
 * SHA-256(`"scro/v1/credential-offer-code"` ‖ 0x00 ‖ offer id ‖ sealed SHA-256)
 * as a big-endian integer, modulo 10^8, in two groups of 4 digits.
 */
export const offerCode = async (offerId: Uint8Array, sealedHash: Uint8Array): Promise<string> => {
  const h = await sha256(join(encoder.encode("scro/v1/credential-offer-code\u0000"), offerId, sealedHash))
  const n = new DataView(h.buffer).getUint32(0) % 100_000_000
  return `${String(Math.floor(n / 10_000)).padStart(4, "0")} ${String(n % 10_000).padStart(4, "0")}`
}
