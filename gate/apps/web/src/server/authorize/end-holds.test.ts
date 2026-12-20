// A stopping server ends its holds (ApprovalSignals.endHolds, run by
// `stopOnSignal`), so a held call answers deny at once and the server can exit.
import { assert, describe, it } from "@effect/vitest"
import { Effect, Fiber } from "effect"
import {
  type AgentRequest,
  approvalDetail,
  brokerCall,
  denyReason,
  holding,
  pendingApprovals,
  setUpPhone,
  TestWorld,
  worldLayer,
} from "../../../test/harness"
import { ApprovalSignals } from "../approvals/signals"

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

describe("a stopping server ends its holds", () => {
  it.effect("a held call and every later one answer deny at once, and the approval stays pending", () =>
    Effect.gen(function* () {
      const { browser } = yield* setUpPhone
      const held = yield* Effect.forkChild(brokerCall(merge))
      const [id = ""] = yield* pendingApprovals(browser)
      yield* holding(1)

      // No clock adjustment: the hold ends without waiting it out.
      yield* (yield* ApprovalSignals).endHolds
      const answer = yield* Fiber.join(held)
      assert.strictEqual(answer.decision, "deny")
      assert.match(denyReason(answer), /scro is restarting\. Your request is waiting for approval/)
      assert.match(denyReason(answer), new RegExp(`Run scro approval wait ${id}`))
      assert.strictEqual((yield* approvalDetail(browser, id)).status, "pending")

      const later = yield* brokerCall(merge)
      assert.strictEqual(later.decision, "deny")
      assert.match(denyReason(later), /scro is restarting\. Your request is waiting for approval/)
    }).pipe(Effect.provide(worldLayer(worldWithPr()))),
  )
})
