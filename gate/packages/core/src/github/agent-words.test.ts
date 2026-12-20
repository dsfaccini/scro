import { assert, describe, it } from "@effect/vitest"
import { agentTime, defaultBranchFailure, lookupFailure, rerunRunFailure, retryNextStep, tellPersonNextStep } from "./agent-words"
import { ResolverError } from "./resolver"

describe("agent words", () => {
  const now = Date.UTC(2026, 9, 23, 15, 35, 54)

  it("persona-03 §7: shows a time in UTC to the minute with how far it is from now", () => {
    assert.strictEqual(agentTime(now + 60 * 60_000, now, "up"), "16:36 UTC (in 60 min)")
    assert.strictEqual(agentTime(now - 12 * 60_000, now), "15:23 UTC (12 min ago)")
    assert.strictEqual(agentTime(now, now), "15:35 UTC (just now)")
  })

  it("names the date only when it is another day, and hours past two", () => {
    assert.strictEqual(agentTime(now + 17 * 3_600_000, now, "up"), "2026-10-24 08:36 UTC (in 17 h)")
  })
})

describe("defaultBranchFailure", () => {
  const now = Date.UTC(2026, 10, 26, 15, 25, 0)
  const failure = (fields: Partial<Pick<ResolverError, "reason" | "detail" | "retryAt" | "retryable">>) =>
    new ResolverError({ lookup: "defaultBranch", key: "acme/web", reason: "unavailable", ...fields })
  const limit = "GitHub's rate limit for the vaulted token is spent"

  it("names the limit that refused the lookup, and when it frees up", () => {
    assert.deepStrictEqual(defaultBranchFailure("acme/web", failure({ detail: limit, retryAt: now + 201_000 }), now), {
      why: `${limit} until 15:29 UTC (in 3 min)`,
      next: "Send the same request again after that.",
    })
    assert.deepStrictEqual(defaultBranchFailure("acme/web", failure({ detail: limit, retryAt: now + 6_100 }), now).why, `${limit} for 7 s more`)
  })

  it("says GitHub has no such repo the token reads, or what did not answer, or only the retry", () => {
    assert.deepStrictEqual(defaultBranchFailure("acme/web", failure({ reason: "not-found", detail: "GitHub answered 404 for /repos/acme/web" }), now), {
      why: "GitHub has no repo acme/web that the vaulted token can read",
      next: "Check the repo name. If it is right, tell the person the vaulted token cannot read the repo.",
    })
    assert.deepStrictEqual(defaultBranchFailure("acme/web", failure({ detail: "no proxy process answer within 10s" }), now), {
      why: "no proxy process answer within 10s",
      next: retryNextStep,
    })
    assert.deepStrictEqual(defaultBranchFailure("acme/web", failure({}), now), { next: retryNextStep })
    assert.deepStrictEqual(defaultBranchFailure("acme/web", undefined, now), { next: retryNextStep })
  })

  it("tells the agent to tell the person instead of retrying on a non-retryable refusal", () => {
    const refused = failure({ detail: "proxy process answered 403: forbidden", retryable: false })
    assert.deepStrictEqual(lookupFailure(refused, now), {
      why: "proxy process answered 403: forbidden",
      next: tellPersonNextStep,
    })
    assert.deepStrictEqual(defaultBranchFailure("acme/web", refused, now), {
      why: "proxy process answered 403: forbidden",
      next: tellPersonNextStep,
    })
    assert.deepStrictEqual(rerunRunFailure("acme/web", 42, refused, now), {
      why: "proxy process answered 403: forbidden",
      next: tellPersonNextStep,
    })
  })
})
