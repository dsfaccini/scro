/**
 * What `scro import` sends to and reads from the intake routes on the agent
 * host, and the plaintext it seals (`proxy/docs/intake.md` §2, §3).
 */
import { Schema } from "effect"

export const intakePaths = {
  key: "/v1/intake/key",
  upload: "/v1/intake/upload",
  result: "/v1/intake/result",
} as const

/** Plaintext bounds (`intake.md` §2, C23), in UTF-8 bytes of the decoded string. */
export const intakeBounds = { entries: 64, source: 512, name: 128, value: 8192, plaintext: 65_520 } as const

/** The rules the proxy process applies to a credential id, a placeholder name and a placeholder. */
export const credentialIdPattern = /^[a-z0-9][a-z0-9._-]{0,63}$/
export const envNamePattern = /^[A-Za-z_][A-Za-z0-9_]{0,63}$/
export const placeholderPattern = /^[A-Za-z0-9_.-]{1,256}$/

/**
 * Whether a value is a placeholder by the rule the proxy process applies to
 * every stored placeholder, `ValidatePlaceholder` in
 * `proxy/internal/store/records.go`: 1 to 256 of A-Z, a-z, 0-9, `_`, `.` and
 * `-` that contain `scro`, or `cram` for one written before the scro rename
 * (C106, C147, C-jwt-shaped-placeholders). A real key that contains either passes too.
 */
export const isPlaceholder = (value: string) =>
  placeholderPattern.test(value) && (value.includes("scro") || value.includes("cram"))

const base64Url = (bytes: number) =>
  Schema.String.check(Schema.isPattern(new RegExp(`^[A-Za-z0-9_-]{${Math.ceil((bytes * 4) / 3)}}$`)))

/** `POST /v1/intake/key`. */
export const KeyReply = Schema.Struct({
  intake_id: base64Url(16),
  public_key: base64Url(65),
})
export type KeyReply = typeof KeyReply.Type

export const IntakeState = Schema.Literals(["open", "uploaded", "sealed"])
export type IntakeState = typeof IntakeState.Type

/** One entry the person sealed: the uploaded entry, the credential it became, the placeholder name it answers to and the placeholder. */
export const SealedEntry = Schema.Struct({
  index: Schema.Int.check(Schema.isBetween({ minimum: 0, maximum: intakeBounds.entries - 1 })),
  credential_id: Schema.String.check(Schema.isPattern(credentialIdPattern)),
  env_name: Schema.String.check(Schema.isPattern(envNamePattern)),
  placeholder: Schema.String.check(Schema.isPattern(placeholderPattern)),
})
export type SealedEntry = typeof SealedEntry.Type

/** `POST /v1/intake/result`. */
export const ResultReply = Schema.Struct({
  state: IntakeState,
  entries: Schema.Array(SealedEntry).check(Schema.isMaxLength(intakeBounds.entries)),
  /** Each sealed credential's preset setup lines once, then `export NAME=placeholder` per `env_name`. */
  setup: Schema.Array(Schema.String.check(Schema.isMaxLength(1024))).check(Schema.isMaxLength(512)),
})
export type ResultReply = typeof ResultReply.Type

/** `POST /v1/intake/upload` answers `202 {}`. */
export const UploadReply = Schema.Struct({})

/** One plaintext entry, in the member order `intake.md` §2 shows. */
export interface PlainEntry {
  readonly index: number
  readonly source: string
  readonly name: string
  readonly value: string
}

const utf8 = new TextEncoder()
const byteLength = (text: string) => utf8.encode(text).length

/** A C0 control character or DEL, which `source` and `name` must not hold. */
const hasControl = (text: string) =>
  [...text].some((c) => {
    const code = c.codePointAt(0) ?? 0
    return code < 0x20 || code === 0x7f
  })

/**
 * Why the proxy process's plaintext checks would refuse an entry with these
 * members, or `undefined` when they pass (`intake.md` §2, C23). Never names
 * the value.
 */
export const entryProblem = (entry: Omit<PlainEntry, "index">): string | undefined => {
  if (entry.source.length === 0) return "the path is empty"
  if (byteLength(entry.source) > intakeBounds.source) return `the path is over ${intakeBounds.source} bytes`
  if (hasControl(entry.source)) return "the path holds a control character"
  if (entry.name.length === 0) return "the name is empty"
  if (byteLength(entry.name) > intakeBounds.name) return `the name is over ${intakeBounds.name} bytes`
  if (hasControl(entry.name)) return "the name holds a control character"
  if (entry.value.length === 0) return "empty value"
  if (byteLength(entry.value) > intakeBounds.value) return `the value is over ${intakeBounds.value} bytes`
  if (entry.value.includes("\u0000")) return "the value holds a NUL character"
  return undefined
}

/** The plaintext for `entries`, each `index` its position: strict JSON with exactly the four members. */
export const encodePlaintext = (entries: ReadonlyArray<Omit<PlainEntry, "index">>): Uint8Array<ArrayBuffer> =>
  utf8.encode(
    JSON.stringify({
      entries: entries.map((e, index) => ({ index, source: e.source, name: e.name, value: e.value })),
    }),
  )

/** How many of `entries`, from the first, fit in one plaintext. */
export const entriesThatFit = (entries: ReadonlyArray<Omit<PlainEntry, "index">>): number => {
  let n = Math.min(entries.length, intakeBounds.entries)
  while (n > 0 && encodePlaintext(entries.slice(0, n)).length > intakeBounds.plaintext) n--
  return n
}

/** Crockford base32, the code's alphabet. */
const crockford = /^[0-9ABCDEFGHJKMNPQRSTVWXYZ]{10}$/

/**
 * The intake code as the person typed it, in the canonical form the CLI
 * sends: spaces and hyphens dropped, upper case, and Crockford's look-alikes
 * read as digits (I and L as 1, O as 0). `undefined` when it is not 10
 * characters of the alphabet, so a typo is caught before it counts toward the
 * five wrong codes.
 */
export const normalizeCode = (typed: string): string | undefined => {
  const code = typed
    .replace(/[\s-]/g, "")
    .toUpperCase()
    .replace(/[IL]/g, "1")
    .replace(/O/g, "0")
  return crockford.test(code) ? code : undefined
}
