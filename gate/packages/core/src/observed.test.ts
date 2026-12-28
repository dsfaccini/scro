import { assert, describe, it } from "vitest"
import { canonicalValues, isCanonicalSelection, severalValues } from "./observed"

const names = "^[a-z]+$"

describe("a set of observed values", () => {
  it("drops what the pattern refuses, and keeps the rest once and sorted", () => {
    assert.deepStrictEqual(canonicalValues(names, ["web", "api", "web", "A", "x y"]), ["api", "web"])
  })

  it("is signable with 2 to 16 values in that form", () => {
    assert.isTrue(isCanonicalSelection(names, ["api", "web"]))
    assert.isFalse(isCanonicalSelection(names, ["web", "api"]))
    assert.isFalse(isCanonicalSelection(names, ["api"]))
    assert.isFalse(isCanonicalSelection(names, ["api", "api"]))
    assert.isFalse(isCanonicalSelection(names, [..."abcdefghijklmnopq"]))
  })

  it("reads as a list that counts what it does not name", () => {
    assert.deepStrictEqual([["a"], ["a", "b"], ["a", "b", "c"], ["a", "b", "c", "d", "e"]].map(severalValues), ["a", "a and b", "a, b and c", "a, b, c and 2 more"])
  })
})
