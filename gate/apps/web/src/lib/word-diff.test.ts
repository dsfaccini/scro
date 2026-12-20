import { assert, describe, it } from "@effect/vitest"
import { maxDiffTokens, wordDiff } from "./word-diff"

const join = (runs: ReturnType<typeof wordDiff>, keep: "removed" | "added") =>
  runs.filter((r) => r.kind !== keep).map((r) => r.text).join("")

describe("the inline word diff (C488)", () => {
  it("marks the changed words only, and gives each value back", () => {
    const before = "https://registry.example.com/npm/ v1"
    const after = "https://evil.example.net/npm/ v2"
    const runs = wordDiff(before, after)
    assert.deepStrictEqual(runs, [
      { kind: "same", text: "https://" },
      { kind: "removed", text: "registry" },
      { kind: "added", text: "evil" },
      { kind: "same", text: ".example." },
      { kind: "removed", text: "com" },
      { kind: "added", text: "net" },
      { kind: "same", text: "/npm/ " },
      { kind: "removed", text: "v1" },
      { kind: "added", text: "v2" },
    ])
    assert.strictEqual(join(runs, "added"), before)
    assert.strictEqual(join(runs, "removed"), after)
  })

  it("keeps words both values share in the middle, and handles an empty side", () => {
    assert.deepStrictEqual(wordDiff("a b c", "a x b c y"), [
      { kind: "same", text: "a " },
      { kind: "added", text: "x " },
      { kind: "same", text: "b c" },
      { kind: "added", text: " y" },
    ])
    assert.deepStrictEqual(wordDiff("", "new"), [{ kind: "added", text: "new" }])
    assert.deepStrictEqual(wordDiff("old", ""), [{ kind: "removed", text: "old" }])
    assert.deepStrictEqual(wordDiff("same", "same"), [{ kind: "same", text: "same" }])
  })

  it("past its bound, shows the changed middle removed whole, then added whole", () => {
    const words = (w: string) => Array.from({ length: maxDiffTokens }, (_, i) => `${w}${i}`).join(" ")
    const runs = wordDiff(`start ${words("a")} end`, `start ${words("b")} end`)
    assert.deepStrictEqual(runs.map((r) => r.kind), ["same", "removed", "added", "same"])
  })
})
