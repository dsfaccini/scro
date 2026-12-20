import { assert, describe, it } from "@effect/vitest"
import { Effect, Fiber, Redacted } from "effect"
import {
  type AgentRequest,
  brokerCall,
  holding,
  pendingApprovals,
  runOutHold,
  setUpPhone,
  TestWorld,
  worldLayer,
} from "../../test/harness"
import { scroVersion } from "../lib/version"
import { WebConfig } from "./config"
import { gateStatus } from "./status"

const shaA = "a".repeat(40)
const merge: AgentRequest = {
  method: "PUT",
  url: "https://api.github.com/repos/octo/hello/pulls/12/merge",
  body: JSON.stringify({ sha: shaA, merge_method: "squash" }),
}

const layer = () => {
  const world = new TestWorld()
  world.setPullRequest({ repo: "octo/hello", number: 12, base: "main", headSha: shaA, title: "Fix typo", labels: [] })
  return worldLayer(world)
}

const statusReq = (auth?: string) =>
  new Request("http://gate:3000/v1/status", auth === undefined ? undefined : { headers: { authorization: auth } })

describe("the gate status read (GET /v1/status)", () => {
  it.effect("requires the seam secret and reports version, pending and held counts", () =>
    Effect.gen(function* () {
      const { browser } = yield* setUpPhone
      const { seamSecret } = yield* WebConfig
      const secret = seamSecret === undefined ? "" : Redacted.value(seamSecret)

      assert.strictEqual((yield* gateStatus(statusReq())).status, 401)
      assert.strictEqual((yield* gateStatus(statusReq("Bearer wrong"))).status, 401)

      const empty = yield* gateStatus(statusReq(`Bearer ${secret}`))
      assert.strictEqual(empty.status, 200)
      assert.deepStrictEqual(yield* Effect.promise(() => empty.json()), { version: scroVersion, pending: 0, held: 0 })

      const held = yield* Effect.forkChild(brokerCall(merge))
      yield* pendingApprovals(browser)
      yield* holding(1)

      const whileHeld = yield* gateStatus(statusReq(`Bearer ${secret}`))
      assert.deepStrictEqual(yield* Effect.promise(() => whileHeld.json()), { version: scroVersion, pending: 1, held: 1 })

      yield* runOutHold()
      yield* Fiber.join(held)

      const afterHold = yield* gateStatus(statusReq(`Bearer ${secret}`))
      assert.deepStrictEqual(yield* Effect.promise(() => afterHold.json()), { version: scroVersion, pending: 1, held: 0 })
    }).pipe(Effect.provide(layer())),
  )
})
