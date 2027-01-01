import { assert, describe, it } from "@effect/vitest"
import { Effect } from "effect"
import { createServer } from "node:http"
import { collectMembersFromLogs, parseReplacesIds } from "./bundles"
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

  it.effect("parses repeatable and comma-separated --replaces approval ids and rejects invalid or duplicate ids", () =>
    Effect.gen(function* () {
      const a = `apr_${"a".repeat(16)}`
      const b = `apr_${"b".repeat(16)}`
      const c = `apr_${"c".repeat(16)}`
      assert.deepStrictEqual(yield* parseReplacesIds([`${a},${b}`, c]), [a, b, c])
      assert.strictEqual((yield* Effect.flip(parseReplacesIds(["not-an-id"])))._tag, "UsageError")
      assert.strictEqual((yield* Effect.flip(parseReplacesIds([""])))._tag, "UsageError")
      assert.strictEqual((yield* Effect.flip(parseReplacesIds([`${a},`])))._tag, "UsageError")
      assert.strictEqual((yield* Effect.flip(parseReplacesIds([a, a])))._tag, "UsageError")
    }),
  )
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

describe("scro bundle delete", () => {
  const id = `bdr_${"A".repeat(22)}`
  const removal = (status: string) => ({
    id,
    templateName: "demo",
    templateVersion: 2,
    reason: "Nothing uses it",
    status,
    createdAt: 1,
    deadline: 2,
    decidedAt: null,
    url: "https://ui.example/approvals",
  })
  /** A gate process that opens the request with `postStatus`, then reads `status`, and what it was sent. */
  const gate = (status: string, postStatus = "pending") =>
    Effect.gen(function* () {
      const seen: Array<string> = []
      const server = createServer((req, res) => {
        let body = ""
        req.on("data", (chunk) => (body += String(chunk)))
        req.on("end", () => {
          seen.push(`${req.method} ${req.url?.replace(/\?nonce=.*$/, "")} ${body}`.trim())
          res.writeHead(200, { "content-type": "application/json" })
          res.end(JSON.stringify(removal(req.url?.endsWith("/removals") === true ? postStatus : status)))
        })
      })
      yield* Effect.promise(() => new Promise<void>((done) => server.listen(0, "127.0.0.1", done)))
      yield* Effect.addFinalizer(() => Effect.promise(() => new Promise<void>((done) => server.close(() => done()))))
      const address = server.address()
      if (address === null || typeof address === "string") return assert.fail("the server has no port")
      return { url: `http://127.0.0.1:${address.port}`, seen }
    })

  it.effect("sends the reason and prints the link; it needs no wait", () =>
    Effect.gen(function* () {
      const { url, seen } = yield* gate("pending")
      const ran = yield* runCli({ url }, "bundle", "delete", "demo", "--reason", " Nothing uses it ")
      assert.strictEqual(ran.code, 0)
      assert.deepStrictEqual(ran.out, [`removal request: ${id}`, "review on scro: https://ui.example/approvals"])
      assert.deepStrictEqual(seen, ['POST /v1/agent/bundles/demo/removals {"reason":"Nothing uses it"}'])
    }).pipe(Effect.scoped),
  )

  it.effect("reports an already-settled answer directly even without --wait", () =>
    Effect.gen(function* () {
      const kept = yield* gate("rejected", "rejected")
      const ranKept = yield* runCli({ url: kept.url }, "bundle", "delete", "demo", "--reason", "Nothing uses it")
      assert.strictEqual(ranKept.code, 3)
      assert.deepStrictEqual(ranKept.out, ["the person kept demo. Do not ask again unless something changed."])
      assert.deepStrictEqual(kept.seen, ['POST /v1/agent/bundles/demo/removals {"reason":"Nothing uses it"}'])

      const done = yield* gate("removed", "removed")
      const ranDone = yield* runCli({ url: done.url }, "bundle", "delete", "demo", "--reason", "Nothing uses it")
      assert.strictEqual(ranDone.code, 0)
      assert.deepStrictEqual(ranDone.out, ["removed bundle template: demo v2"])
      assert.deepStrictEqual(done.seen, ['POST /v1/agent/bundles/demo/removals {"reason":"Nothing uses it"}'])
    }).pipe(Effect.scoped),
  )

  it.effect("--wait exits 0 once removed, 3 once the person kept it, 2 while it still waits", () =>
    Effect.gen(function* () {
      for (const [status, code, line] of [
        ["removed", 0, "removed bundle template: demo v2"],
        ["rejected", 3, "the person kept demo. Do not ask again unless something changed."],
        ["expired", 3, `removal request ${id} expired`],
        ["pending", 2, `still pending: ${id}`],
      ] as const) {
        const { url } = yield* gate(status)
        const ran = yield* runCli({ url }, "bundle", "delete", "demo", "--reason", "Nothing uses it", "--wait", "--timeout", "0s")
        assert.strictEqual(ran.code, code, status)
        assert.deepStrictEqual(ran.out, [line])
      }
    }).pipe(Effect.scoped),
  )

  it.effect("refuses an empty or multi-line reason before it sends anything", () =>
    Effect.gen(function* () {
      const { url, seen } = yield* gate("pending")
      for (const reason of ["  ", "a\nb", "x".repeat(201)]) {
        assert.strictEqual((yield* runCli({ url }, "bundle", "delete", "demo", "--reason", reason)).code, 1)
      }
      assert.deepStrictEqual(seen, [])
    }).pipe(Effect.scoped),
  )

  it.effect("withdraw takes the request back, and exits 3 when it had already ended", () =>
    Effect.gen(function* () {
      const open = yield* gate("withdrawn")
      const ran = yield* runCli({ url: open.url }, "bundle", "delete", "withdraw", id)
      assert.strictEqual(ran.code, 0)
      assert.deepStrictEqual(open.seen, [`POST /v1/agent/bundles/removals/${id}/withdraw`])
      const ended = yield* gate("removed")
      assert.strictEqual((yield* runCli({ url: ended.url }, "bundle", "delete", "withdraw", id)).code, 3)
    }).pipe(Effect.scoped),
  )
})
