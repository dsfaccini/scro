import { readFileSync } from "node:fs"
import { assert, describe, it } from "@effect/vitest"
import { githubModule } from "./gate"

const goUnits: Readonly<Record<string, number>> = { ms: 1, s: 1000, m: 60_000, h: 3_600_000 }

describe("the GitHub gate's hold", () => {
  it("holds an ask 90 s (D5)", () => {
    assert.strictEqual(githubModule.holdMillis, 90_000)
  })

  it("ends before the proxy process's default SCRO_PROXY_GATE_TIMEOUT gives up on the authorize call", () => {
    const config = readFileSync(new URL("../../../../../../proxy/internal/config/config.go", import.meta.url), "utf8")
    const [, amount = "", unit = ""] = /get\("SCRO_PROXY_GATE_TIMEOUT", "(\d+)(ms|s|m|h)"\)/.exec(config) ?? []
    const timeoutMillis = Number(amount) * (goUnits[unit] ?? Number.NaN)
    assert.isBelow(githubModule.holdMillis, timeoutMillis)
  })
})
