import { assert, describe, it } from "vitest"
import { textSizeOf } from "./text-size-cookie"

describe("text size", () => {
  it("C506: reads the size its cookie names among the others, and the default for none or an unknown one", () => {
    assert.strictEqual(textSizeOf("a=1; scro-text-size=large; b=2"), "large")
    assert.strictEqual(textSizeOf("scro-text-size=small"), "small")
    assert.strictEqual(textSizeOf("scro-text-size=huge"), "default")
    assert.strictEqual(textSizeOf("other-scro-text-size=large"), "default")
    assert.strictEqual(textSizeOf(""), "default")
    assert.strictEqual(textSizeOf(null), "default")
  })
})
