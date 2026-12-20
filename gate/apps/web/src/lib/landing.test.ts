import { assert, describe, it } from "@effect/vitest"
import { sameOriginReturn } from "./landing"

const origin = "https://scro.example"

describe("C234: where sign-in returns to", () => {
  it("keeps a path on this origin with its query string, and drops its fragment", () => {
    const bot = "/policy?repo=acme%2Fweb&bot=%40coderabbitai&command=review"
    for (const [next, back] of [
      [bot, bot],
      ["/approvals/apr_0123456789abcdef/next", "/approvals/apr_0123456789abcdef/next"],
      ["/approvals?after=apr_1", "/approvals?after=apr_1"],
      ["/history#scan", "/history"],
      ["/policy?gate=aws", "/policy?gate=aws"],
    ] as const) {
      assert.strictEqual(sameOriginReturn(next, origin), back, next)
    }
  })

  it("refuses another origin, a path that is not one, and the sign-in pages", () => {
    for (const next of [null, "", "policy", "https://evil.example/policy", "//evil.example/policy", "/\\evil.example", "/login?next=/policy", "/signin#code=x"]) {
      assert.isNull(sameOriginReturn(next, origin), String(next))
    }
  })
})
