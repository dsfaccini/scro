// The restart check: an approval whose request record the proxy process no
// longer holds, as after a proxy restart, ends with reason `restart`, and the
// person and the agent read why. Any other answer of the request record read
// ends nothing.
import { assert, describe, it } from "@effect/vitest"
import { approvedTtlMs, pendingTtlMs } from "@scro/core"
import { Clock, Deferred, Effect, Fiber, Option } from "effect"
import { TestClock } from "effect/testing"
import {
  type AgentRequest,
  approvalDetail,
  approve,
  brokerCall,
  decode,
  denyReason,
  pendingApprovals,
  runOutHold,
  setUpPhone,
  TestVault,
  TestWorld,
  worldLayer,
} from "../../../test/harness"
import { ActivityReply } from "../../lib/activity-api"
import { approvalStatus } from "../../lib/approval-status"
import { auditText, getActivity } from "../activity"
import { agentApprovalView } from "../agent/approvals"
import { Audit } from "../audit"
import { ProxyRequestRecords } from "../proxy-request-records"
import { findApprovalOn } from "./approvals"
import { restartCheck } from "./restart-check"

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

/** The merge, asked and left pending once its hold ran out: its approval id. */
const pendingMerge = Effect.gen(function* () {
  const { browser } = yield* setUpPhone
  const held = yield* Effect.forkChild(brokerCall(merge))
  const [id = ""] = yield* pendingApprovals(browser)
  yield* runOutHold()
  assert.match(denyReason(yield* Fiber.join(held)), /is waiting for approval/)
  return { browser, id }
})

/** The request ID and retry fingerprint approval `id` names now. */
const bindingOf = (id: string) =>
  Effect.map(
    findApprovalOn(id, (_gate, record) => Effect.succeed({ requestId: record.requestId, fingerprint: record.fingerprint })),
    Option.getOrThrow,
  )

const agentView = (id: string) =>
  Effect.map(
    findApprovalOn(id, (gate, record) => Effect.succeed(agentApprovalView(gate, "https://scro.test", record, 0))),
    Option.getOrUndefined,
  )

describe("the restart check", () => {
  it.effect("keeps an approval whose record the proxy process holds, and ends one whose record is gone", () =>
    Effect.gen(function* () {
      const { browser, id } = yield* pendingMerge
      const vault = yield* TestVault
      assert.deepStrictEqual(yield* restartCheck, [])
      assert.strictEqual((yield* approvalDetail(browser, id)).status, "pending")

      vault.recordsGone = Option.some(new Set([(yield* bindingOf(id)).requestId]))
      assert.deepStrictEqual(yield* restartCheck, [id])

      const detail = yield* approvalDetail(browser, id)
      assert.deepStrictEqual([detail.status, detail.expiredBy], ["expired", "restart"])
      assert.deepStrictEqual(approvalStatus(detail), {
        badge: "ended",
        tone: "neutral",
        text: "Ended: scro restarted before you decided, so it no longer has the request. The agent's next try asks again.",
      })
      const view = yield* agentView(id)
      assert.strictEqual(view?.status, "expired")
      assert.strictEqual(view?.expiredBy, "restart")
      assert.strictEqual(
        view?.message,
        "expired: scro restarted before the person decided, so this approval ended. Send the same request again: it asks the person again.",
      )
      const { history } = yield* browser.get(getActivity, "/api/activity").pipe(Effect.flatMap(decode(ActivityReply)))
      assert.strictEqual(history.find((item) => item.id === id)?.outcome, "expired-by-restart")
      const [expire] = yield* (yield* Audit).list({ kinds: ["approval.expire"], limit: 5 })
      assert.strictEqual(expire === undefined ? "" : auditText(expire), "ended: scro restarted before you decided")

      // Ended once: the next round finds nothing pending.
      assert.deepStrictEqual(yield* restartCheck, [])

      // The agent's next try asks again, with a new approval.
      const again = yield* Effect.forkChild(brokerCall(merge))
      const [next = ""] = yield* pendingApprovals(browser)
      assert.notStrictEqual(next, id)
      yield* runOutHold()
      assert.match(denyReason(yield* Fiber.join(again)), new RegExp(`approval ${next}`))
    }).pipe(Effect.provide(layer())),
  )

  it.effect("leaves an approval past its hour to its deadline, though its record is gone", () =>
    Effect.gen(function* () {
      const { browser, id } = yield* pendingMerge
      const vault = yield* TestVault
      vault.recordsGone = Option.some(new Set([(yield* bindingOf(id)).requestId]))
      yield* TestClock.adjust(pendingTtlMs)
      assert.deepStrictEqual(yield* restartCheck, [])
      const detail = yield* approvalDetail(browser, id)
      assert.deepStrictEqual([detail.status, detail.expiredBy], ["expired", null])
      const [expire] = yield* (yield* Audit).list({ kinds: ["approval.expire"], limit: 5 })
      assert.strictEqual(expire === undefined ? "" : auditText(expire), "expired")
    }).pipe(Effect.provide(layer())),
  )

  it.effect("ends nothing when the request record read fails, as while the vault is locked", () =>
    Effect.gen(function* () {
      const { browser, id } = yield* pendingMerge
      const vault = yield* TestVault
      vault.recordsGone = Option.none()
      assert.deepStrictEqual(yield* restartCheck, [])
      assert.strictEqual((yield* approvalDetail(browser, id)).status, "pending")
    }).pipe(Effect.provide(layer())),
  )

  it.effect("keeps an approval a retry joined after the restart: the retry names a record the proxy process holds", () =>
    Effect.gen(function* () {
      const { browser, id } = yield* pendingMerge
      const vault = yield* TestVault
      const before = (yield* bindingOf(id)).requestId
      vault.recordsGone = Option.some(new Set([before]))

      const retry = yield* Effect.forkChild(brokerCall(merge))
      yield* runOutHold()
      assert.match(denyReason(yield* Fiber.join(retry)), new RegExp(`approval ${id}`))
      assert.notStrictEqual((yield* bindingOf(id)).requestId, before)

      assert.deepStrictEqual(yield* restartCheck, [])
      const detail = yield* approvalDetail(browser, id)
      assert.deepStrictEqual([detail.status, detail.expiredBy], ["pending", null])
    }).pipe(Effect.provide(layer())),
  )

  it.effect("keeps an approval when a retry joins before the restart check receives the old record's answer", () =>
    Effect.gen(function* () {
      const { browser, id } = yield* pendingMerge
      const vault = yield* TestVault
      const before = yield* bindingOf(id)
      vault.recordsGone = Option.some(new Set([before.requestId]))

      const records = yield* ProxyRequestRecords
      const answer = yield* Deferred.make<{ requestId: string; kept: boolean }>()
      const deliver = yield* Deferred.make<void>()
      const delayedRecords = ProxyRequestRecords.of({
        kept: (requestId) =>
          Effect.gen(function* () {
            const kept = yield* records.kept(requestId)
            yield* Deferred.succeed(answer, { requestId, kept })
            yield* Deferred.await(deliver)
            return kept
          }),
      })
      const check = yield* Effect.forkChild(restartCheck.pipe(Effect.provideService(ProxyRequestRecords, delayedRecords)))
      assert.deepStrictEqual(yield* Deferred.await(answer), { requestId: before.requestId, kept: false })

      const retry = yield* Effect.forkChild(brokerCall(merge))
      yield* runOutHold()
      assert.match(denyReason(yield* Fiber.join(retry)), new RegExp(`approval ${id}`))
      const after = yield* bindingOf(id)
      assert.notStrictEqual(after.requestId, before.requestId)
      assert.strictEqual(after.fingerprint, before.fingerprint)

      yield* Deferred.succeed(deliver, undefined)
      assert.deepStrictEqual(yield* Fiber.join(check), [])
      assert.deepStrictEqual(yield* bindingOf(id), after)
      const detail = yield* approvalDetail(browser, id)
      assert.deepStrictEqual([detail.status, detail.expiredBy], ["pending", null])
      assert.deepStrictEqual(yield* (yield* Audit).list({ kinds: ["approval.expire"], limit: 5 }), [])
    }).pipe(Effect.provide(layer())),
  )

  it.effect("gives an unused approval approved before a restart lock its 15 min again from the unlock, once (Q9)", () =>
    Effect.gen(function* () {
      const { browser, phone } = yield* setUpPhone
      const vault = yield* TestVault
      const iso = (ms: number) => new Date(ms).toISOString().replace(/\.\d{3}Z$/, "Z")

      const held = yield* Effect.forkChild(brokerCall(merge))
      const [id = ""] = yield* pendingApprovals(browser)
      yield* runOutHold()
      yield* Fiber.join(held)
      yield* approve(browser, phone, id)
      const approvedAt = yield* Clock.currentTimeMillis

      // 5 min later the proxy restarts and stays locked for 15 min (past the original 15-min deadline).
      yield* TestClock.adjust(5 * 60_000)
      const restartAt = yield* Clock.currentTimeMillis
      vault.state = Option.some({
        vault: "locked",
        since: iso(restartAt),
        window_ends_at: null,
        locked_by: "upgrade",
        upgrade_version: "v0.7.0",
        started_at: iso(restartAt),
      })
      yield* TestClock.adjust(15 * 60_000)
      assert.deepStrictEqual(yield* restartCheck, [])
      assert.strictEqual((yield* approvalDetail(browser, id)).status, "approved")

      // Unlock 20 min after approval: retry window resets to 15 min from unlock.
      const unlockedAt = yield* Clock.currentTimeMillis
      vault.state = Option.some({
        vault: "unlocked",
        since: iso(unlockedAt),
        window_ends_at: iso(unlockedAt + 60 * 60_000),
        locked_by: null,
        started_at: iso(restartAt),
      })
      assert.deepStrictEqual(yield* restartCheck, [])

      // 10 min after unlock (30 min after original approval): still usable and consumes cleanly.
      yield* TestClock.adjust(10 * 60_000)
      assert.isAbove(unlockedAt + approvedTtlMs, approvedAt + approvedTtlMs)
      const retry = yield* brokerCall(merge)
      assert.strictEqual(retry.decision, "allow")
      assert.strictEqual((yield* approvalDetail(browser, id)).status, "consumed")

      // A second restart would never extend an approval twice.
      const held2 = yield* Effect.forkChild(brokerCall(merge))
      const [id2 = ""] = yield* pendingApprovals(browser)
      yield* runOutHold()
      yield* Fiber.join(held2)
      yield* approve(browser, phone, id2)

      yield* TestClock.adjust(5 * 60_000)
      const r2 = yield* Clock.currentTimeMillis
      const u2 = r2 + 2 * 60_000
      yield* TestClock.adjust(2 * 60_000)
      vault.state = Option.some({
        vault: "unlocked",
        since: iso(u2),
        window_ends_at: iso(u2 + 60 * 60_000),
        locked_by: null,
        started_at: iso(r2),
      })
      assert.deepStrictEqual(yield* restartCheck, [])
      // Second restart 10 min later does NOT extend id2 again.
      yield* TestClock.adjust(10 * 60_000)
      const r3 = yield* Clock.currentTimeMillis
      const u3 = r3 + 10 * 60_000
      yield* TestClock.adjust(10 * 60_000)
      vault.state = Option.some({
        vault: "unlocked",
        since: iso(u3),
        window_ends_at: iso(u3 + 60 * 60_000),
        locked_by: null,
        started_at: iso(r3),
      })
      assert.deepStrictEqual(yield* restartCheck, [])
      assert.strictEqual((yield* approvalDetail(browser, id2)).status, "expired")
    }).pipe(Effect.provide(layer())),
  )

  it.effect("expires a pending approval without reason restart when the proxy reports continuous-clock TTL expiry after an NTP rollback", () =>
    Effect.gen(function* () {
      const { browser, id } = yield* pendingMerge
      const reqId = (yield* bindingOf(id)).requestId

      // Approval is only 33m old on wall clock (< 1h pending TTL), while the
      // proxy dropped its record after 63m continuous time across an NTP rollback.
      yield* TestClock.adjust(33 * 60_000)
      const expiredRecords = ProxyRequestRecords.layerFixedStatus((requested) =>
        Option.some(requested === reqId ? "expired" : "kept"),
      )
      assert.deepStrictEqual(yield* restartCheck.pipe(Effect.provide(expiredRecords)), [id])

      const detail = yield* approvalDetail(browser, id)
      assert.deepStrictEqual([detail.status, detail.expiredBy], ["expired", null])
      const view = yield* agentView(id)
      assert.strictEqual(view?.status, "expired")
      assert.isUndefined(view?.expiredBy)
      const [expire] = yield* (yield* Audit).list({ kinds: ["approval.expire"], limit: 5 })
      assert.strictEqual(expire === undefined ? "" : auditText(expire), "expired")
    }).pipe(Effect.provide(layer())),
  )
})
