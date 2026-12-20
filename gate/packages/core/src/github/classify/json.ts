/**
 * Strict JSON for request bodies (D22). scro and GitHub must read the same
 * fields from the same bytes, so anything two parsers could read differently is
 * rejected instead of guessed at:
 *
 * - invalid UTF-8, a byte order mark, or text outside the RFC 8259 grammar;
 * - two keys in one object that are equal through `fold` (`event` and
 *   `Event`, `ſtate` and `state`), so the field a classifier reads is the only
 *   spelling present;
 * - a `\u` escape that leaves a lone surrogate;
 * - an integer outside ±(2^53−1), which JavaScript would round;
 * - nesting deeper than `maxJsonDepth`.
 */
import { Result, type Schema } from "effect"
import { fold } from "../../fold"

export type JsonValue = Schema.Json
export type JsonObject = Schema.JsonObject

export const maxJsonDepth = 64

export class StrictJsonError {
  readonly _tag = "StrictJsonError"
  constructor(
    /** Byte offset into the decoded text. */
    readonly offset: number,
    readonly reason: string,
  ) {}
}

declare const TextDecoder: new (
  label: "utf-8",
  options: { readonly fatal: true; readonly ignoreBOM: true },
) => { decode(input: Uint8Array): string }

const decoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true })

/** Strict UTF-8 decode; `undefined` for invalid UTF-8. A BOM is kept, not stripped. */
export const decodeUtf8 = (bytes: Uint8Array): string | undefined => {
  try {
    return decoder.decode(bytes)
  } catch {
    return undefined
  }
}

class Parser {
  pos = 0
  constructor(readonly text: string) {}

  fail(reason: string): never {
    throw new StrictJsonError(this.pos, reason)
  }

  skipWhitespace(): void {
    for (;;) {
      const c = this.text.charCodeAt(this.pos)
      if (c === 0x20 || c === 0x09 || c === 0x0a || c === 0x0d) this.pos++
      else return
    }
  }

  value(depth: number): JsonValue {
    if (depth > maxJsonDepth) this.fail("nesting too deep")
    this.skipWhitespace()
    const c = this.text[this.pos]
    switch (c) {
      case "{":
        return this.object(depth)
      case "[":
        return this.array(depth)
      case '"':
        return this.string()
      case "t":
        return this.literal("true", true)
      case "f":
        return this.literal("false", false)
      case "n":
        return this.literal("null", null)
      default:
        if (c === "-" || (c !== undefined && c >= "0" && c <= "9")) return this.number()
        return this.fail("unexpected character")
    }
  }

  literal<A extends JsonValue>(word: string, value: A): A {
    if (!this.text.startsWith(word, this.pos)) this.fail("unexpected character")
    this.pos += word.length
    return value
  }

  object(depth: number): JsonObject {
    this.pos++
    const entries: Array<[string, JsonValue]> = []
    const seen = new Set<string>()
    this.skipWhitespace()
    if (this.text[this.pos] === "}") {
      this.pos++
      return Object.fromEntries(entries)
    }
    for (;;) {
      this.skipWhitespace()
      if (this.text[this.pos] !== '"') this.fail("expected a key")
      const key = this.string()
      const folded = fold(key)
      if (seen.has(folded)) this.fail("duplicate key")
      seen.add(folded)
      this.skipWhitespace()
      if (this.text[this.pos] !== ":") this.fail("expected ':'")
      this.pos++
      entries.push([key, this.value(depth + 1)])
      this.skipWhitespace()
      const c = this.text[this.pos]
      this.pos++
      if (c === "}") return Object.fromEntries(entries)
      if (c !== ",") this.fail("expected ',' or '}'")
    }
  }

  array(depth: number): ReadonlyArray<JsonValue> {
    this.pos++
    const items: Array<JsonValue> = []
    this.skipWhitespace()
    if (this.text[this.pos] === "]") {
      this.pos++
      return items
    }
    for (;;) {
      items.push(this.value(depth + 1))
      this.skipWhitespace()
      const c = this.text[this.pos]
      this.pos++
      if (c === "]") return items
      if (c !== ",") this.fail("expected ',' or ']'")
    }
  }

  string(): string {
    this.pos++
    let out = ""
    for (;;) {
      const c = this.text.charCodeAt(this.pos)
      if (Number.isNaN(c)) this.fail("unterminated string")
      if (c === 0x22) {
        this.pos++
        if (!out.isWellFormed()) this.fail("lone surrogate")
        return out
      }
      if (c < 0x20) this.fail("control character in string")
      if (c !== 0x5c) {
        out += this.text[this.pos]
        this.pos++
        continue
      }
      const e = this.text[this.pos + 1]
      this.pos += 2
      switch (e) {
        case '"':
        case "\\":
        case "/":
          out += e
          break
        case "b":
          out += "\b"
          break
        case "f":
          out += "\f"
          break
        case "n":
          out += "\n"
          break
        case "r":
          out += "\r"
          break
        case "t":
          out += "\t"
          break
        case "u": {
          const hex = this.text.slice(this.pos, this.pos + 4)
          if (!/^[0-9a-fA-F]{4}$/.test(hex)) this.fail("bad unicode escape")
          out += String.fromCharCode(Number.parseInt(hex, 16))
          this.pos += 4
          break
        }
        default:
          this.pos -= 2
          this.fail("bad escape")
      }
    }
  }

  number(): number {
    const match = /^-?(?:0|[1-9][0-9]*)(\.[0-9]+)?([eE][+-]?[0-9]+)?/.exec(this.text.slice(this.pos))
    if (match === null) return this.fail("bad number")
    const value = Number(match[0])
    if (!Number.isFinite(value)) this.fail("number out of range")
    if (match[1] === undefined && match[2] === undefined && !Number.isSafeInteger(value)) {
      this.fail("integer out of the safe range")
    }
    this.pos += match[0].length
    return value
  }
}

/** Parses JSON text strictly; see the module doc for what is rejected. */
export const parseStrictJsonText = (text: string): Result.Result<JsonValue, StrictJsonError> => {
  if (text.charCodeAt(0) === 0xfeff) return Result.fail(new StrictJsonError(0, "byte order mark"))
  const parser = new Parser(text)
  try {
    const value = parser.value(0)
    parser.skipWhitespace()
    if (parser.pos !== text.length) parser.fail("trailing data")
    return Result.succeed(value)
  } catch (error) {
    if (error instanceof StrictJsonError) return Result.fail(error)
    throw error
  }
}

/** Decodes UTF-8 strictly, then parses JSON strictly. */
export const parseStrictJson = (bytes: Uint8Array): Result.Result<JsonValue, StrictJsonError> => {
  const text = decodeUtf8(bytes)
  return text === undefined
    ? Result.fail(new StrictJsonError(0, "invalid UTF-8"))
    : parseStrictJsonText(text)
}

export const isJsonObject = (value: JsonValue | undefined): value is JsonObject =>
  typeof value === "object" && value !== null && !Array.isArray(value)
