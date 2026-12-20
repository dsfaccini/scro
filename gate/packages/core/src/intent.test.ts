import { assert, describe, it } from "@effect/vitest"
import { Effect, Result } from "effect"
import { Hex } from "effect/encoding"
import { sha256, utf8 } from "./digest"
import {
  canonicalJson,
  challengeDigest,
  challengeMessage,
  challengeNonceLength,
  parseCanonicalJson,
} from "./intent"

const canonical = (value: unknown): string => Result.getOrThrow(canonicalJson(value))

describe("canonicalJson", () => {
  it("matches the RFC 8785 section 3.2.2 example", () => {
    const input = {
      numbers: [333333333.3333333, 1e30, 4.5, 2e-3, 0.000000000000000000000000001],
      string: "\u20ac$\u000f\nA'B\"\\\\\"/",
      literals: [null, true, false],
    }
    assert.strictEqual(
      canonical(input),
      '{"literals":[null,true,false],"numbers":[333333333.3333333,1e+30,4.5,0.002,1e-27],' +
        '"string":"\u20ac$\\u000f\\nA\'B\\"\\\\\\\\\\"/"}',
    )
  })

  it("sorts keys by UTF-16 code units (RFC 8785 section 3.2.3)", () => {
    const input = {
      "\u20ac": "Euro Sign",
      "\r": "Carriage Return",
      "\ufb33": "Hebrew Letter Dalet With Dagesh",
      "1": "One",
      "\ud83d\ude00": "Emoji: Grinning Face",
      "\u0080": "Control",
      "\u00f6": "Latin Small Letter O With Diaeresis",
    }
    assert.strictEqual(
      canonical(input),
      '{"\\r":"Carriage Return","1":"One","\u0080":"Control",' +
        '"\u00f6":"Latin Small Letter O With Diaeresis","\u20ac":"Euro Sign",' +
        '"\ud83d\ude00":"Emoji: Grinning Face","\ufb33":"Hebrew Letter Dalet With Dagesh"}',
    )
  })

  it("serializes numbers in ECMAScript shortest form (RFC 8785 appendix B)", () => {
    const cases: ReadonlyArray<readonly [number, string]> = [
      [0, "0"],
      [-0, "0"],
      [5e-324, "5e-324"],
      [1e21, "1e+21"],
      [1e-7, "1e-7"],
      [9007199254740992, "9007199254740992"],
      [295147905179352830000, "295147905179352830000"],
      [-1.5, "-1.5"],
    ]
    for (const [value, text] of cases) assert.strictEqual(canonical(value), text)
  })

  it("nests and escapes control characters", () => {
    assert.strictEqual(
      canonical({ b: [1, { d: "\u001f", c: "\t" }], a: "\u2028" }),
      '{"a":"\u2028","b":[1,{"c":"\\t","d":"\\u001f"}]}',
    )
  })

  it("rejects what JCS cannot represent", () => {
    for (const bad of [
      Number.NaN,
      Number.POSITIVE_INFINITY,
      "\ud800",
      { "\udc00": 1 },
      undefined,
      { a: undefined },
      [1, () => 1],
      new Date(0),
      10n,
    ]) {
      assert.isTrue(Result.isFailure(canonicalJson(bad)), String(bad))
    }
  })

  it("reports the path of the bad value", () => {
    const result = canonicalJson({ a: [0, { b: Number.NaN }] })
    assert.isTrue(Result.isFailure(result))
    if (Result.isFailure(result)) assert.strictEqual(result.failure.path, "$.a[1].b")
  })
})

describe("parseCanonicalJson", () => {
  it("returns the value of canonical text", () => {
    assert.deepStrictEqual(Result.getOrThrow(parseCanonicalJson(`{"a":[1,"x"],"b":null}`)), {
      a: [1, "x"],
      b: null,
    })
  })

  it("rejects text that is not canonical", () => {
    for (const text of [
      `{"b":1,"a":2}`,
      `{"a": 1}`,
      `{"a":1.0}`,
      `{"a":1,"a":2}`,
      `"é"`.replace("é", "\\u00e9"),
      `not json`,
    ]) {
      assert.isTrue(Result.isFailure(parseCanonicalJson(text)), text)
    }
  })
})

describe("challenge", () => {
  const nonce = new Uint8Array(challengeNonceLength).map((_, i) => i)

  it("lays out length-prefixed intent, grant scope and nonce", () => {
    const message = Result.getOrThrow(challengeMessage({ intent: { a: 1 }, grantScope: null, nonce }))
    const expected = [0, 0, 0, 7, ...utf8(`{"a":1}`), 0, 0, 0, 4, ...utf8("null"), ...nonce]
    assert.deepStrictEqual([...message], expected)
  })

  it.effect("is SHA-256 of the message", () =>
    Effect.gen(function* () {
      const input = { intent: { action: "pr.merge", repo: "o/r" }, grantScope: null, nonce }
      const digest = yield* challengeDigest(input)
      const expected = yield* sha256(Result.getOrThrow(challengeMessage(input)))
      assert.strictEqual(Hex.encode(digest), Hex.encode(expected))
      assert.strictEqual(
        Hex.encode(digest),
        "a24057824bf621c14bc9022436e4822bd27d8c78d199e5a93feda78649e81e9b",
      )
    }),
  )

  it.effect("does not depend on key order, and changes with the grant scope", () =>
    Effect.gen(function* () {
      const a = yield* challengeDigest({ intent: { x: 1, y: 2 }, grantScope: null, nonce })
      const b = yield* challengeDigest({ intent: { y: 2, x: 1 }, grantScope: null, nonce })
      const c = yield* challengeDigest({ intent: { x: 1, y: 2 }, grantScope: { uses: 1 }, nonce })
      assert.strictEqual(Hex.encode(a), Hex.encode(b))
      assert.notStrictEqual(Hex.encode(a), Hex.encode(c))
    }),
  )

  it.effect("rejects a nonce of the wrong length", () =>
    Effect.gen(function* () {
      const error = yield* Effect.flip(
        challengeDigest({ intent: {}, grantScope: null, nonce: new Uint8Array(16) }),
      )
      assert.strictEqual(error._tag, "ChallengeNonceError")
    }),
  )
})

describe("sha256", () => {
  it.effect("matches the FIPS 180-2 'abc' vector", () =>
    Effect.gen(function* () {
      assert.strictEqual(
        Hex.encode(yield* sha256(utf8("abc"))),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
      )
    }),
  )
})
