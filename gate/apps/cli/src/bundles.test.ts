import { assert, describe, it } from "@effect/vitest"
import { collectMembersFromLogs } from "./bundles"

describe("scro bundle CLI helpers", () => {
  it("skips allow-mode actions with grantCap = none (e.g. Cloudflare assets.upload) and refuses ask/deny ones", () => {
    const caps = new Map([
      [
        "cloudflare",
        new Map<string, "none" | { readonly minutes: number; readonly uses: number }>([
          ["assets.upload", "none"],
          ["worker.deploy", { minutes: 60, uses: 10 }],
        ]),
      ],
    ])

    const allowResult = collectMembersFromLogs(
      [
        { gate: "cloudflare", action: "assets.upload", mode: "allow", targets: { zone: "example.com" } },
        { gate: "cloudflare", action: "worker.deploy", mode: "ask", targets: { account: "acc1" } },
        { gate: "cloudflare", action: "worker.deploy", mode: "ask", targets: { account: "acc1" } },
      ],
      caps,
    )
    assert.lengthOf(allowResult.violations, 0)
    assert.lengthOf(allowResult.skipped, 1)
    assert.strictEqual(allowResult.skipped[0]?.action, "assets.upload")
    assert.lengthOf(allowResult.members, 1)
    assert.strictEqual(allowResult.members[0]?.scope.action, "worker.deploy")

    const askResult = collectMembersFromLogs(
      [{ gate: "cloudflare", action: "assets.upload", mode: "ask", targets: { zone: "example.com" } }],
      caps,
    )
    assert.lengthOf(askResult.skipped, 0)
    assert.lengthOf(askResult.violations, 1)
    assert.strictEqual(askResult.violations[0]?.code, "no_grant_cap")
  })
})
