// The vault page writes the signing sentence from the signed values, with its
// own copy of the words a title may open with. This test fails when the two differ.
import { assert, describe, it } from "@effect/vitest"
import { sentenceVerbs } from "@scro/core"
import { readFileSync } from "node:fs"

const appJs = readFileSync(new URL("../../../../../proxy/internal/admin/assets/app.js", import.meta.url), "utf8")

describe("the signing sentence of the vault page (C-sentence-approval-form)", () => {
  it("opens a title with the same words as the approval page", () => {
    const list = /const SENTENCE_VERBS = new Set\(\(([\s\S]*?)\)\.split\(" "\)\)/.exec(appJs)?.[1] ?? ""
    const words = [...list.matchAll(/"([^"]*)"/g)].map((m) => m[1]).join("").split(" ")
    assert.deepStrictEqual(words.toSorted(), [...sentenceVerbs].toSorted())
  })
})
