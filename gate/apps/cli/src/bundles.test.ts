import { assert, describe, it } from "@effect/vitest"
import { Effect } from "effect"
import { createServer } from "node:http"
import { collectMembersFromLogs } from "./bundles"
import { runCli } from "./run-cli"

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

describe("scro bundle request --wait", () => {
  it.effect("prints the id and the link before it waits, and keeps --json's stdout one document", () =>
    Effect.gen(function* () {
      const id = `bda_${"A".repeat(22)}`
      const activation = { id, status: "pending", url: "https://ui.example/approvals" }
      const server = createServer((_req, res) => {
        res.writeHead(200, { "content-type": "application/json" })
        res.end(JSON.stringify(activation))
      })
      yield* Effect.promise(() => new Promise<void>((done) => server.listen(0, "127.0.0.1", done)))
      yield* Effect.addFinalizer(() => Effect.promise(() => new Promise<void>((done) => server.close(() => done()))))
      const address = server.address()
      if (address === null || typeof address === "string") return assert.fail("the server has no port")
      const url = `http://127.0.0.1:${address.port}`
      const waited = yield* runCli({ url }, "bundle", "request", "demo", "--wait", "--timeout", "0s", "--json")
      assert.strictEqual(waited.code, 2)
      assert.deepStrictEqual(waited.err, [`activation request: ${id}`, "approve on scro: https://ui.example/approvals"])
      assert.deepStrictEqual(JSON.parse(waited.out.join("\n")), activation)
    }).pipe(Effect.scoped),
  )
})
