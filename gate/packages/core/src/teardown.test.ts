import { assert, describe, it } from "vitest"
import type { GrantCap } from "./grant"
import { teardownCap, teardownEnds, teardownScopeIssue } from "./teardown"

const hour: GrantCap = { minutes: 60, uses: 5 }

describe("a teardown grant", () => {
  it("lasts as long as a grant of the delete may, for one use", () => {
    assert.deepStrictEqual(teardownCap(hour), { minutes: 60, uses: 1 })
    assert.strictEqual(teardownCap("none"), "none")
  })

  it("ends when the policy denies the create or the delete, or lets a grant of the delete last less", () => {
    const limit = { minutes: 60, uses: 1 }
    assert.isNull(teardownEnds("ask", "ask", limit, hour))
    assert.isNull(teardownEnds("allow", "allow", limit, hour))
    assert.strictEqual(teardownEnds("deny", "ask", limit, hour), "forbidden")
    assert.strictEqual(teardownEnds("ask", "ask", limit, { minutes: 15, uses: 5 }), "forbidden")
    assert.strictEqual(teardownEnds("ask", "deny", limit, hour), "forbidden")
    assert.strictEqual(teardownEnds("ask", "ask", limit, "none"), "forbidden")
  })

  it("names the action that deletes, and no other grant does", () => {
    assert.isUndefined(teardownScopeIssue({ width: "teardown", deletes: "server.delete" }))
    assert.isUndefined(teardownScopeIssue({ width: "exact" }))
    assert.isDefined(teardownScopeIssue({ width: "teardown" }))
    assert.isDefined(teardownScopeIssue({ width: "exact", deletes: "server.delete" }))
  })
})
