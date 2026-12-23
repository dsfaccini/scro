// The vault page writes the signing sentence from the signed values, with its
// own copy of the words a title may open with. This test fails when the two differ.
import { assert, describe, it } from "@effect/vitest"
import { sentenceVerbs } from "@scro/core"
import { awsReachWords } from "@scro/core/aws"
import { azureReachWords } from "@scro/core/azure"
import { cloudflareReachWords } from "@scro/core/cloudflare"
import { flyReachWords } from "@scro/core/fly"
import { gcpReachWords } from "@scro/core/gcp"
import { llmReachWords } from "@scro/core/llm"
import { railwayReachWords } from "@scro/core/railway"
import { readFileSync } from "node:fs"

const appJs = readFileSync(new URL("../../../../../proxy/internal/admin/assets/app.js", import.meta.url), "utf8")

describe("the signing sentence of the vault page (C-sentence-approval-form)", () => {
  it("opens a title with the same words as the approval page", () => {
    const list = /const SENTENCE_VERBS = new Set\(\(([\s\S]*?)\)\.split\(" "\)\)/.exec(appJs)?.[1] ?? ""
    const words = [...list.matchAll(/"([^"]*)"/g)].map((m) => m[1]).join("").split(" ")
    assert.deepStrictEqual(words.toSorted(), [...sentenceVerbs].toSorted())
  })
})

describe("the words of what a grant or a rule covers", () => {
  it("open with a verb both pages read on from the machine's name", () => {
    const words = { awsReachWords, azureReachWords, cloudflareReachWords, flyReachWords, gcpReachWords, llmReachWords, railwayReachWords }
    for (const [gate, phrases] of Object.entries(words)) {
      for (const [action, phrase] of Object.entries(phrases)) {
        for (const text of typeof phrase === "string" ? [phrase] : (phrase ?? [])) assert.isTrue(sentenceVerbs.has(text.split(/[\s,]/, 1)[0] ?? ""), `${gate} ${action}: ${text}`)
      }
    }
  })
})
