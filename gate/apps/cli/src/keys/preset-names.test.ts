/** The preset picker's names are every preset's, as the proxy process pins them. */
import { readFileSync } from "node:fs"
import { assert, describe, it } from "@effect/vitest"
import { addKeyPresets, presetNames } from "./preset-names"

describe("preset names", () => {
  it("are proxy/docs/testdata/preset_names.json's, and custom", () => {
    const pinned: { readonly names: ReadonlyArray<string> } = JSON.parse(
      readFileSync(new URL("../../../../../proxy/docs/testdata/preset_names.json", import.meta.url), "utf8"),
    )
    assert.deepStrictEqual([...presetNames], pinned.names)
    assert.deepStrictEqual(addKeyPresets.at(-1), "custom")
  })
})
