import { assert, describe, it } from "@effect/vitest"
import { fold } from "./fold"

describe("fold", () => {
  it("reads the spellings a looser matcher accepts as one (spar-06 §2)", () => {
    assert.strictEqual(fold("borſ r+"), "bors r+")
    assert.strictEqual(fold("@mergıfyio queue"), "@mergifyio queue")
    assert.strictEqual(fold("safé-to-test"), "safe-to-test")
    assert.strictEqual(fold("safé-to-test"), "safe-to-test")
    assert.strictEqual(fold("ｓafe-to-test"), "safe-to-test")
    assert.strictEqual(fold("SAFE​-TO-TEST"), "safe-to-test")
    assert.strictEqual(fold("ẞtraße"), "sstrasse")
  })

  it("is idempotent and folds each character on its own", () => {
    for (const text of ["ΣΑΣ ΟΔΟΣ", "İstanbul", "ẞ", "ǰ", "ﬁle", "ⅷ", "Å"]) {
      assert.strictEqual(fold(fold(text)), fold(text), text)
      assert.strictEqual(fold(text), [...text].map(fold).join(""), text)
    }
  })
})
