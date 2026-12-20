// persona-02 §2: a held command whose client went away must not run. The
// broker aborts the authorize call when the agent's connection closes
// (proxy D120); these tests abort it in process.
import { assert, describe, it } from "@effect/vitest"
import { Effect, Fiber, Schema } from "effect"
import { SqlClient } from "effect/sql"
import {
  type AgentRequest,
  type Answer,
  approvalDetail,
  approve,
  brokerCall,
  denyReason,
  holding,
  newAuthenticator,
  pendingApprovals,
  runOutHold,
  setUp,
  TestBrowser,
  TestWorld,
  worldLayer,
} from "../../../test/harness"

const shaA = "a".repeat(40)

const merge: AgentRequest = {
  method: "PUT",
  url: "https://api.github.com/repos/octo/hello/pulls/12/merge",
  body: JSON.stringify({ sha: shaA, merge_method: "squash" }),
}

const worldWithPr = () => {
  const world = new TestWorld()
  world.setPullRequest({ repo: "octo/hello", number: 12, base: "main", headSha: shaA, title: "Fix typo", labels: [] })
  return world
}

const signedIn = Effect.gen(function* () {
  const browser = new TestBrowser()
  const phone = newAuthenticator()
  assert.strictEqual((yield* setUp(browser, phone)).status, 200)
  return { browser, phone }
})

const abandonedMessage = "scro: the call ended before scro answered; nothing was sent"

const isAbandoned = (answer: Answer) => assert.strictEqual(denyReason(answer), abandonedMessage)

/** The reasons of the audited decisions, in order. */
const decisionReasons = Effect.gen(function* () {
  const sql = yield* SqlClient.SqlClient
  const rows = yield* sql`SELECT data FROM audit WHERE kind = 'decision' ORDER BY id`
  return Schema.decodeUnknownSync(Schema.Array(Schema.Struct({ data: Schema.String })))(rows).map(
    (row) => Schema.decodeUnknownSync(Schema.fromJsonString(Schema.Struct({ reason: Schema.String })))(row.data).reason,
  )
})

describe("persona-02 §2: a held call the proxy process aborts", () => {
  it.effect("stops holding at once, so approving it lets one retry through instead of the gone command", () =>
    Effect.gen(function* () {
      const { browser, phone } = yield* signedIn
      const client = new AbortController()
      const held = yield* Effect.forkChild(brokerCall(merge, client.signal))
      const [id = ""] = yield* pendingApprovals(browser)
      assert.isTrue((yield* approvalDetail(browser, id)).waiting)

      client.abort()
      isAbandoned(yield* Fiber.join(held))
      const stopped = yield* approvalDetail(browser, id)
      assert.strictEqual(stopped.status, "pending")
      assert.isFalse(stopped.waiting)

      assert.strictEqual((yield* approve(browser, phone, id)).status, 200)
      assert.strictEqual((yield* approvalDetail(browser, id)).status, "approved")

      assert.strictEqual((yield* brokerCall(merge)).decision, "allow")
      assert.strictEqual((yield* approvalDetail(browser, id)).status, "consumed")
      const again = yield* Effect.forkChild(brokerCall(merge))
      const pending = yield* pendingApprovals(browser)
      assert.isFalse(pending.includes(id))
      yield* runOutHold()
      assert.match(denyReason(yield* Fiber.join(again)), /is waiting for approval/)
      assert.deepStrictEqual(yield* decisionReasons, ["abandoned", "approval", "waiting"])
    }).pipe(Effect.provide(worldLayer(worldWithPr()))),
  )

  it.effect("leaves a call joined to the same approval holding, and approving lets that call through", () =>
    Effect.gen(function* () {
      const { browser, phone } = yield* signedIn
      const killed = new AbortController()
      const first = yield* Effect.forkChild(brokerCall(merge, killed.signal))
      const [id = ""] = yield* pendingApprovals(browser)
      const joined = yield* Effect.forkChild(brokerCall(merge))
      yield* holding(2)

      killed.abort()
      isAbandoned(yield* Fiber.join(first))
      assert.isTrue((yield* approvalDetail(browser, id)).waiting)
      assert.strictEqual((yield* approve(browser, phone, id)).status, 200)
      assert.strictEqual((yield* Fiber.join(joined)).decision, "allow")
      assert.strictEqual((yield* approvalDetail(browser, id)).status, "consumed")
      assert.deepStrictEqual(yield* decisionReasons, ["abandoned", "approval"])
    }).pipe(Effect.provide(worldLayer(worldWithPr()))),
  )

  it.effect("never consumes a late approval or spends a grant for a call already aborted", () =>
    Effect.gen(function* () {
      const { browser, phone } = yield* signedIn
      const held = yield* Effect.forkChild(brokerCall(merge))
      const [id = ""] = yield* pendingApprovals(browser)
      yield* runOutHold()
      yield* Fiber.join(held)
      assert.strictEqual((yield* approve(browser, phone, id, { minutes: 10, uses: 1 })).status, 200)

      const gone = new AbortController()
      gone.abort()
      isAbandoned(yield* brokerCall(merge, gone.signal))
      assert.strictEqual((yield* approvalDetail(browser, id)).status, "approved")

      // The late approval, then the grant's one use, each let one live retry through.
      assert.strictEqual((yield* brokerCall(merge)).decision, "allow")
      isAbandoned(yield* brokerCall(merge, gone.signal))
      assert.strictEqual((yield* brokerCall(merge)).decision, "allow")
      const third = yield* Effect.forkChild(brokerCall(merge))
      yield* pendingApprovals(browser)
      yield* runOutHold()
      assert.match(denyReason(yield* Fiber.join(third)), /is waiting for approval/)
    }).pipe(Effect.provide(worldLayer(worldWithPr()))),
  )
})
