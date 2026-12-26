// The vault page writes the signing sentence from the signed values, with its
// own copy of the words a title may open with. This test fails when the two differ.
import { assert, describe, it } from "@effect/vitest"
import { anyOperation, sentenceVerbs } from "@scro/core"
import { awsReachWords } from "@scro/core/aws"
import { azureReachWords } from "@scro/core/azure"
import { cloudflareReachWords } from "@scro/core/cloudflare"
import { flyReachWords } from "@scro/core/fly"
import { gcpReachWords } from "@scro/core/gcp"
import { llmReachWords } from "@scro/core/llm"
import { railwayReachWords } from "@scro/core/railway"
import { exclusionKeys } from "@scro/core/github"
import { readFileSync } from "node:fs"
import { stillAsksWords } from "./grant-words"

const appJs = readFileSync(new URL("../../../../../proxy/internal/admin/assets/app.js", import.meta.url), "utf8")

describe("the signing sentence of the vault page (C-sentence-approval-form)", () => {
  it("opens a title with the same words as the approval page", () => {
    const list = /const SENTENCE_VERBS = new Set\(\(([\s\S]*?)\)\.split\(" "\)\)/.exec(appJs)?.[1] ?? ""
    const words = [...list.matchAll(/"([^"]*)"/g)].map((m) => m[1]).join("").split(" ")
    assert.deepStrictEqual(words.toSorted(), [...sentenceVerbs].toSorted())
  })

  it("names what a grant leaves asking in the gate's words, by the same keys in the same order", () => {
    const table = /const STILL_ASKS = \{([\s\S]*?)\n\};/.exec(appJs)?.[1] ?? ""
    const rows = table.split("\n").flatMap((line) => /^  (\w+): (.*),$/.exec(line)?.slice(1, 3) ?? [])
    assert.deepStrictEqual(rows.filter((_, i) => i % 2 === 0), [...exclusionKeys])
    for (const [i, key] of exclusionKeys.entries()) {
      const phrases = [...(rows[2 * i + 1] ?? "").matchAll(/[?:>] "([^"]*)"/g)].map((m) => m[1])
      assert.deepStrictEqual(new Set(phrases), new Set(["tag.push", "git.push", "pr.merge"].map((action) => stillAsksWords(action, key))), key)
    }
  })
})

describe("the words of what a grant or a rule covers", () => {
  it("open with a verb both pages read on from the machine's name", () => {
    const words = { awsReachWords, azureReachWords, cloudflareReachWords, flyReachWords, gcpReachWords, llmReachWords, railwayReachWords }
    for (const [gate, phrases] of Object.entries(words)) {
      for (const [action, phrase] of Object.entries(phrases)) {
        const [named = ""] = typeof phrase === "string" ? [phrase] : (phrase ?? [])
        assert.isAtMost(named.length, 160, `${gate} ${action}: a grant's label has room for its target after these words`)
        const { operation, joins } = anyOperation(action, phrase)
        assert.isFalse(operation.endsWith(","), `${gate} ${action}: operation has trailing comma`)
        assert.isFalse(joins.endsWith(","), `${gate} ${action}: joins has trailing comma`)
        for (const text of typeof phrase === "string" ? [phrase] : (phrase ?? [])) assert.isTrue(sentenceVerbs.has(text.split(/[\s,]/, 1)[0] ?? ""), `${gate} ${action}: ${text}`)
      }
    }
  })
})
