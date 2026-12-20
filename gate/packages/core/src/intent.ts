/**
 * Canonical JSON and the WebAuthn challenge (D6, D29).
 *
 * The server and the approval page both compute the challenge from the same
 * canonical intent with this module, so the passkey signature commits to what
 * the page rendered. Everything here runs unchanged in the browser and in Node.
 *
 * Canonical JSON is RFC 8785 (JCS): object keys sorted by UTF-16 code units, no
 * whitespace, numbers in ECMAScript shortest form, strings with only `"`, `\`
 * and U+0000..U+001F escaped. Input that JCS cannot represent fails: non-finite
 * numbers, lone surrogates, `undefined`, and anything that is not a plain
 * object, array, string, finite number, boolean or null.
 */
import { Effect, Result, Schema } from "effect"
import { sha256, utf8 } from "./digest"

export class CanonicalJsonError extends Schema.TaggedError<CanonicalJsonError>()(
  "CanonicalJsonError",
  { path: Schema.String, message: Schema.String },
) {}

export class ChallengeNonceError extends Schema.TaggedError<ChallengeNonceError>()(
  "ChallengeNonceError",
  { length: Schema.Int },
) {}

const isPlainObject = (value: object): boolean => {
  const proto: unknown = Object.getPrototypeOf(value)
  return proto === Object.prototype || proto === null
}

const serializeString = (value: string, path: string): string | CanonicalJsonError =>
  value.isWellFormed()
    ? JSON.stringify(value)
    : new CanonicalJsonError({ path, message: "string contains a lone surrogate" })

const serialize = (value: unknown, path: string): string | CanonicalJsonError => {
  if (value === null) return "null"
  switch (typeof value) {
    case "boolean":
      return value ? "true" : "false"
    case "number":
      // JSON.stringify of a finite number is ECMAScript Number::toString, as JCS requires.
      return Number.isFinite(value)
        ? JSON.stringify(value)
        : new CanonicalJsonError({ path, message: "number is not finite" })
    case "string":
      return serializeString(value, path)
    case "object": {
      if (Array.isArray(value)) {
        const parts: Array<string> = []
        for (let i = 0; i < value.length; i++) {
          const part = serialize(value[i], `${path}[${i}]`)
          if (typeof part !== "string") return part
          parts.push(part)
        }
        return `[${parts.join(",")}]`
      }
      if (!isPlainObject(value)) {
        return new CanonicalJsonError({ path, message: "not a plain object" })
      }
      const parts: Array<string> = []
      for (const key of Object.keys(value).sort()) {
        const keyPart = serializeString(key, path)
        if (typeof keyPart !== "string") return keyPart
        const part = serialize(Reflect.get(value, key), `${path}.${key}`)
        if (typeof part !== "string") return part
        parts.push(`${keyPart}:${part}`)
      }
      return `{${parts.join(",")}}`
    }
    default:
      return new CanonicalJsonError({ path, message: `${typeof value} is not JSON` })
  }
}

/** RFC 8785 canonical JSON text of `value`. */
export const canonicalJson = (value: unknown): Result.Result<string, CanonicalJsonError> => {
  const text = serialize(value, "$")
  return typeof text === "string" ? Result.succeed(text) : Result.fail(text)
}

/**
 * Parses `text` and checks that it is already canonical, so a page that renders
 * from the parsed value renders exactly what the bytes say. Rejects duplicate
 * keys, insignificant whitespace and non-shortest numbers.
 */
export const parseCanonicalJson = (text: string): Result.Result<unknown, CanonicalJsonError> =>
  Result.try({
    try: (): unknown => JSON.parse(text),
    catch: () => new CanonicalJsonError({ path: "$", message: "not valid JSON" }),
  }).pipe(
    Result.flatMap((value) =>
      Result.flatMap(canonicalJson(value), (canonical) =>
        canonical === text
          ? Result.succeed(value)
          : Result.fail(new CanonicalJsonError({ path: "$", message: "JSON is not canonical" })),
      ),
    ),
  )

/** The nonce is exactly this many random bytes. */
export const challengeNonceLength = 32

const u32be = (n: number): Uint8Array =>
  new Uint8Array([(n >>> 24) & 0xff, (n >>> 16) & 0xff, (n >>> 8) & 0xff, n & 0xff])

const concat = (parts: ReadonlyArray<Uint8Array>): Uint8Array => {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0))
  let offset = 0
  for (const part of parts) {
    out.set(part, offset)
    offset += part.length
  }
  return out
}

export interface ChallengeInput {
  /** The intent the approval page renders. */
  readonly intent: unknown
  /** The grant the person creates with this approval, or `null` to approve once. */
  readonly grantScope: unknown
  /** `challengeNonceLength` random bytes from the server. */
  readonly nonce: Uint8Array
}

/**
 * The bytes the challenge digest is taken over:
 *
 * ```
 * u32be(len(I)) ‖ I ‖ u32be(len(G)) ‖ G ‖ N
 * ```
 *
 * - `I`: UTF-8 bytes of the canonical JSON of the intent.
 * - `G`: UTF-8 bytes of the canonical JSON of the grant scope; `null` (4 bytes,
 *   `6e 75 6c 6c`) when the person approves once.
 * - `N`: the nonce, exactly 32 bytes.
 * - `u32be(n)`: `n` as a 4-byte big-endian unsigned integer, the byte length of
 *   the field that follows. The length prefixes make the split between intent
 *   and grant scope unambiguous whatever either contains.
 */
export const challengeMessage = (
  input: ChallengeInput,
): Result.Result<Uint8Array, CanonicalJsonError | ChallengeNonceError> => {
  if (input.nonce.length !== challengeNonceLength) {
    return Result.fail(new ChallengeNonceError({ length: input.nonce.length }))
  }
  return Result.flatMap(canonicalJson(input.intent), (intent) =>
    Result.map(canonicalJson(input.grantScope), (grantScope) => {
      const i = utf8(intent)
      const g = utf8(grantScope)
      return concat([u32be(i.length), i, u32be(g.length), g, input.nonce])
    }),
  )
}

/**
 * The WebAuthn challenge: `SHA-256(challengeMessage(input))`, 32 bytes. See
 * `challengeMessage` for the exact byte layout.
 */
export const challengeDigest = (
  input: ChallengeInput,
): Effect.Effect<Uint8Array, CanonicalJsonError | ChallengeNonceError> =>
  Effect.fromResult(challengeMessage(input)).pipe(Effect.flatMap(sha256))
