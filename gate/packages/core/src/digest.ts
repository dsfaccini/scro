/**
 * SHA-256, SHA-384, HMAC-SHA-256, SHA-1 and UTF-8 through the Web platform APIs, so the same code runs in the
 * browser and in Node. Core's tsconfig loads no DOM or Node types, so the two
 * globals are declared here, narrowed to what core calls.
 */
import { Effect } from "effect"

interface HmacKey {
  readonly type: string
}

declare const crypto: {
  readonly subtle: {
    digest(algorithm: "SHA-256" | "SHA-384" | "SHA-1", data: Uint8Array): Promise<ArrayBuffer>
    importKey(
      format: "raw",
      key: Uint8Array,
      algorithm: { readonly name: "HMAC"; readonly hash: "SHA-256" },
      extractable: false,
      usages: ReadonlyArray<"sign">,
    ): Promise<HmacKey>
    sign(algorithm: "HMAC", key: HmacKey, data: Uint8Array): Promise<ArrayBuffer>
  }
}

declare const TextEncoder: new () => { encode(input: string): Uint8Array }

const encoder = new TextEncoder()

export const utf8 = (text: string): Uint8Array => encoder.encode(text)

export const sha256 = (data: Uint8Array): Effect.Effect<Uint8Array> =>
  Effect.promise(() => crypto.subtle.digest("SHA-256", data)).pipe(
    Effect.map((buffer) => new Uint8Array(buffer)),
  )

export const sha384 = (data: Uint8Array): Effect.Effect<Uint8Array> =>
  Effect.promise(() => crypto.subtle.digest("SHA-384", data)).pipe(Effect.map((buffer) => new Uint8Array(buffer)))

/** SHA-1, only to check an object id a service computes with it against the object's content. */
export const sha1 = (data: Uint8Array): Effect.Effect<Uint8Array> =>
  Effect.promise(() => crypto.subtle.digest("SHA-1", data)).pipe(Effect.map((buffer) => new Uint8Array(buffer)))

/** HMAC-SHA-256 of `data` under `key`. WebCrypto refuses an empty key. */
export const hmacSha256 = (key: Uint8Array, data: Uint8Array): Effect.Effect<Uint8Array> =>
  Effect.promise(async () => {
    const k = await crypto.subtle.importKey("raw", key, { name: "HMAC", hash: "SHA-256" }, false, ["sign"])
    return new Uint8Array(await crypto.subtle.sign("HMAC", k, data))
  })

/**
 * Whether two digests of the same length, such as two body HMACs in hex, are
 * equal, in time that depends only on their length.
 */
export const sameDigest = (a: string, b: string): boolean => {
  if (a.length !== b.length) return false
  let diff = 0
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i)
  return diff === 0
}
