// in-force-now §4.2: a new yes ends the same agent's yeses it contains, named on the vault page before the tap.
import { assert, describe, it } from "@effect/vitest"
import { defaultPolicy, type GrantWidth } from "@scro/core/github"
import { Effect, Fiber, Result } from "effect"
import {
  type AgentRequest,
  approve,
  begin,
  brokerCall,
  decode,
  holding,
  newAuthenticator,
  nowRead,
  pendingApprovals,
  runOutHold,
  setUp,
  TestBrowser,
  TestWorld,
  worldLayer,
} from "../../../test/harness"
import { ActivityReply, AuditReply } from "../../lib/activity-api"
import { getActivity, listAudit } from "../activity"
import { utc } from "../notify/lock-alerts"
import { chooseRoute } from "./handlers"

const shaA = "a".repeat(40)

const merge = (pr: number): AgentRequest => ({
  method: "PUT",
  url: `https://api.github.com/repos/octo/hello/pulls/${pr}/merge`,
  body: JSON.stringify({ sha: shaA, merge_method: "squash" }),
})

const label = (issue: number): AgentRequest => ({
  method: "POST",
  url: `https://api.github.com/repos/octo/hello/issues/${issue}/labels`,
  body: JSON.stringify({ labels: ["needs-design"] }),
})

/** The defaults, and a rule that asks before `needs-*` labels, which may get any grant (spar-10 §2). */
const world = () => {
  const defaults = defaultPolicy(["octo"])
  const w = new TestWorld({
    ...defaults,
    rules: [...defaults.rules, { action: "label.add", repo: "octo/hello", when: { label: "needs-*" }, mode: "ask" }],
  })
  for (const number of [12, 13, 14]) {
    w.setPullRequest({ repo: "octo/hello", number, base: "main", headSha: shaA, title: "Fix typo", labels: [] })
  }
  return w
}

const signedIn = Effect.gen(function* () {
  const browser = new TestBrowser()
  const phone = newAuthenticator()
  yield* setUp(browser, phone)
  return { browser, phone }
})

/** Asks `request`, approves it with `grant` once it waits, and returns the approval's id. */
const approved = (
  browser: TestBrowser,
  phone: ReturnType<typeof newAuthenticator>,
  request: AgentRequest,
  grant: { readonly width: GrantWidth; readonly minutes: number },
) =>
  Effect.gen(function* () {
    const held = yield* Effect.forkChild(brokerCall(request))
    const [id = ""] = yield* pendingApprovals(browser)
    assert.strictEqual((yield* browser.post(chooseRoute, "/api/approvals/choose", { approvalId: id, chosen: grant })).status, 200)
    const begun = Result.getOrThrow(yield* begin("approval.begin", { approval_id: id }))
    assert.strictEqual((yield* approve(browser, phone, id, { ...grant, uses: 100 })).status, 200)
    assert.strictEqual((yield* Fiber.join(held)).decision, "allow")
    return { id, context: begun.model.context }
  })

/** A request that waits out the hold, so its approval stays pending with no call on it. */
const askedAndLeft = (browser: TestBrowser, request: AgentRequest) =>
  Effect.gen(function* () {
    const held = yield* Effect.forkChild(brokerCall(request))
    yield* holding(1)
    const [id = ""] = yield* pendingApprovals(browser)
    yield* runOutHold()
    yield* Fiber.join(held)
    return id
  })

const audit = (browser: TestBrowser) =>
  browser.get(listAudit, "/api/audit?show=all").pipe(Effect.flatMap(decode(AuditReply)))

const activity = (browser: TestBrowser) => browser.get(getActivity, "/api/activity").pipe(Effect.flatMap(decode(ActivityReply)))

describe("in-force-now §4.2: a yes inside a wider yes", () => {
  it.effect("a wider grant ends the agent's grant it contains, which the vault page names before the tap", () =>
    Effect.gen(function* () {
      const { browser, phone } = yield* signedIn
      const first = yield* approved(browser, phone, label(12), { width: "exact", minutes: 60 })
      assert.isFalse(first.context.some((line) => line.label === "Replaces"))
      const [narrow] = (yield* nowRead(browser)).allowed
      if (narrow?.kind !== "until") return assert.fail("no grant in force")

      const wider = yield* approved(browser, phone, label(13), { width: "wholeRepo", minutes: 240 })
      assert.deepStrictEqual(
        wider.context.filter((line) => line.label === "Replaces").map((line) => line.text),
        [`laptop may ${narrow.reach} until ${utc(narrow.until)}`],
      )
      const allowed = (yield* nowRead(browser)).allowed
      assert.deepStrictEqual(
        allowed.map((yes) => (yes.kind === "until" ? [yes.approvalId] : [])),
        [[wider.id]],
      )
      assert.deepStrictEqual(
        (yield* activity(browser)).ended.map((yes) => [yes.id, yes.ended]),
        [[narrow.id, "replaced"]],
      )
      const revoked = (yield* audit(browser)).entries.find((entry) => entry.kind === "grant.revoke")
      assert.include(revoked?.text ?? "", `a wider yes you signed replaced ${narrow.id}`)
    }).pipe(Effect.provide(worldLayer(world()))),
  )

  it.effect("a wider grant ends the agent's approved request it lets through that the agent has not sent", () =>
    Effect.gen(function* () {
      const { browser, phone } = yield* signedIn
      const lateId = yield* askedAndLeft(browser, merge(14))
      assert.strictEqual((yield* approve(browser, phone, lateId)).status, 200)
      const wider = yield* approved(browser, phone, merge(13), { width: "anyPr", minutes: 240 })
      assert.deepStrictEqual(
        wider.context.filter((line) => line.label === "Replaces").map((line) => line.text),
        ["laptop may merge #14 of octo/hello, once"],
      )
      assert.deepStrictEqual(
        (yield* nowRead(browser)).allowed.map((yes) => yes.kind),
        ["until"],
      )
      const history = new Map((yield* activity(browser)).history.map((h) => [h.id, h.outcome]))
      assert.strictEqual(history.get(lateId), "approved-ended")
      const ended = (yield* audit(browser)).entries.find((entry) => entry.kind === "approval.end")
      assert.include(ended?.text ?? "", "a wider yes you signed replaced it")
      // Its retry rides the wider grant, so nothing asks.
      assert.strictEqual((yield* brokerCall(merge(14))).decision, "allow")
    }).pipe(Effect.provide(worldLayer(world()))),
  )

  it.effect("a grant that does not contain another leaves it in force", () =>
    Effect.gen(function* () {
      const { browser, phone } = yield* signedIn
      yield* approved(browser, phone, label(12), { width: "exact", minutes: 60 })
      const second = yield* approved(browser, phone, label(13), { width: "exact", minutes: 60 })
      assert.isFalse(second.context.some((line) => line.label === "Replaces"))
      assert.lengthOf((yield* nowRead(browser)).allowed, 2)
    }).pipe(Effect.provide(worldLayer(world()))),
  )
})
