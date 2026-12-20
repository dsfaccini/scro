/**
 * Vitest entry point for the R21 security notices preview fixture.
 * Kept strictly under `gate/apps/web/test/`, outside shipped Gate/Vault entry points.
 */
import { describe, it } from "vitest"
import { previewCheckCases } from "./assertions"

describe("R21 security notices preview (synthetic, fixture-only)", () => {
  for (const check of previewCheckCases) {
    it(check.name, () => {
      check.run()
    })
  }
})
