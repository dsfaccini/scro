import { readdirSync, readFileSync } from "node:fs"
import { editGuide } from "@scro/core/github"
import { pendingApprovalsCap } from "@scro/web/src/server/authorize/flow"
import { assert, describe, it } from "@effect/vitest"

const skill = readFileSync(new URL("../../../skills/scro/SKILL.md", import.meta.url), "utf8")

/** The text of every non-test TypeScript file under `dir`, a path from the gate's root. */
const sourcesIn = (dir: string): ReadonlyArray<string> => {
  const root = new URL(`../../../${dir}/`, import.meta.url)
  return readdirSync(root, { recursive: true, encoding: "utf8" })
    .filter((file) => /\.tsx?$/.test(file) && !/\.test\.tsx?$/.test(file))
    .map((file) => readFileSync(new URL(file, root), "utf8"))
}

/** Whether `parts` appear in `text` in this order. */
const inOrder = (text: string, parts: ReadonlyArray<string>) => {
  let at = 0
  for (const part of parts) {
    const found = text.indexOf(part, at)
    if (found < 0) return false
    at = found + part.length
  }
  return true
}

describe("the agent skill", () => {
  it("shows the same example of every edit kind as scro propose --help", () => {
    for (const guide of editGuide) {
      assert.include(skill, `| \`${guide.kind}\` | \`${JSON.stringify(guide.example)}\` |`)
    }
  })

  it("quotes in \"Act on every gate message\" only messages the gate sends", () => {
    const section = skill.split("\n## ").find((s) => s.startsWith("Act on every gate message\n")) ?? ""
    const fragments = section
      .split("\n")
      .filter((line) => line.startsWith("| `"))
      .flatMap((line) => [...(line.split("|")[1] ?? "").matchAll(/`([^`]+)`/g)].map((m) => m[1] ?? ""))
    assert.isNotEmpty(fragments)
    const sources = ["apps/web/src", "packages/core/src", "apps/cli/src"].flatMap(sourcesIn)
    // An ellipsis, an approval id and the pending cap stand for values the gate fills in.
    const missing = fragments.filter((fragment) => {
      const parts = fragment
        .replace("apr_…", "…")
        .replace(String(pendingApprovalsCap), "…")
        .split("…")
        .map((part) => part.trim())
        .filter((part) => part !== "")
      return !sources.some((text) => inOrder(text, parts))
    })
    assert.deepStrictEqual(missing, [])
  })
})
