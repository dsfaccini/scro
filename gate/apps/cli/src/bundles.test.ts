import { assert, describe, it } from "@effect/vitest"
import { collectMembersFromLogs } from "./bundles"

describe("scro bundle CLI helpers", () => {
  it("skips allow-mode actions with grantCap = none (e.g. GitHub account.activity) and refuses ask/deny ones", () => {
    const caps = new Map([
      [
        "github",
        new Map<string, "none" | { readonly minutes: number; readonly uses: number }>([
          ["account.activity", "none"],
          ["label.add", { minutes: 1440, uses: 100 }],
        ]),
      ],
    ])

    const allowResult = collectMembersFromLogs(
      [
        { gate: "github", action: "account.activity", mode: "allow", targets: {} },
        { gate: "github", action: "label.add", mode: "ask", targets: { repo: "octo/hello", label: "bug" } },
        { gate: "github", action: "label.add", mode: "ask", targets: { repo: "octo/hello", label: "bug" } },
      ],
      caps,
    )
    assert.lengthOf(allowResult.violations, 0)
    assert.lengthOf(allowResult.skipped, 1)
    assert.strictEqual(allowResult.skipped[0]?.action, "account.activity")
    assert.lengthOf(allowResult.members, 1)
    assert.strictEqual(allowResult.members[0]?.scope.action, "label.add")

    const askResult = collectMembersFromLogs(
      [{ gate: "github", action: "account.activity", mode: "ask", targets: {} }],
      caps,
    )
    assert.lengthOf(askResult.skipped, 0)
    assert.lengthOf(askResult.violations, 1)
    assert.strictEqual(askResult.violations[0]?.code, "no_grant_cap")
  })
})
