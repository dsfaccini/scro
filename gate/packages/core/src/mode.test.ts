import { assert, describe, it } from "@effect/vitest"
import { strictestMode } from "./mode"

describe("strictestMode", () => {
  it("returns the stricter of two modes", () => {
    assert.strictEqual(strictestMode("allow", "ask"), "ask")
    assert.strictEqual(strictestMode("deny", "ask"), "deny")
    assert.strictEqual(strictestMode("allow", "allow"), "allow")
  })
})
