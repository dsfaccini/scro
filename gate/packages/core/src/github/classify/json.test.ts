import { assert, describe, it } from "@effect/vitest"
import { Result } from "effect"
import { type JsonValue, maxJsonDepth, parseStrictJsonText } from "./json"

const ok = (text: string): JsonValue => Result.getOrThrow(parseStrictJsonText(text))
const reason = (text: string): string | undefined => {
  const result = parseStrictJsonText(text)
  return Result.isFailure(result) ? result.failure.reason : undefined
}

describe("parseStrictJsonText", () => {
  it("parses RFC 8259 JSON", () => {
    assert.deepStrictEqual(ok(' {"a": [1, -2.5e3, true, false, null, "x\\u00e9\\n"], "b": {}} '), {
      a: [1, -2500, true, false, null, "xé\n"],
      b: {},
    })
    assert.deepStrictEqual(ok('"\\ud83d\\ude00"'), "😀")
  })

  it("keeps __proto__ as an ordinary key", () => {
    const value = ok('{"__proto__": {"admin": true}}')
    assert.deepStrictEqual(Object.keys(value ?? {}), ["__proto__"])
    assert.strictEqual(Object.getPrototypeOf(value), Object.prototype)
  })

  it("rejects what two parsers could read differently", () => {
    assert.strictEqual(reason('{"a":1,"a":2}'), "duplicate key")
    assert.strictEqual(reason('{"base":"dev","BASE":"main"}'), "duplicate key")
    assert.strictEqual(reason('\uFEFF{"a":1}'), "byte order mark")
    assert.strictEqual(reason('"\\ud800"'), "lone surrogate")
    assert.strictEqual(reason("9007199254740993"), "integer out of the safe range")
    assert.strictEqual(reason("1e400"), "number out of range")
    assert.strictEqual(reason("[1,]"), "unexpected character")
    assert.strictEqual(reason("{'a':1}"), "expected a key")
    assert.strictEqual(reason('{"a":1} x'), "trailing data")
    assert.strictEqual(reason("01"), "trailing data")
    assert.strictEqual(reason('"a\tb"'), "control character in string")
    assert.strictEqual(reason('"\\x41"'), "bad escape")
    assert.strictEqual(reason("NaN"), "unexpected character")
    assert.strictEqual(reason("[1]\u00a0"), "trailing data")
    assert.strictEqual(reason(`${"[".repeat(maxJsonDepth + 2)}${"]".repeat(maxJsonDepth + 2)}`), "nesting too deep")
  })
})
