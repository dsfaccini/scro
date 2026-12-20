// approval-options §6.7: a grant or policy version signed for one request settles the other waiting requests it lets through.
import { defaultPolicy } from "@scro/core/github"
import { assert, describe, it } from "@effect/vitest"
import { Effect, Fiber, Result, Schema } from "effect"
import {
  type AgentRequest,
  approvalDetail,
  approve,
  begin,
  brokerCall,
  holding,
  newAuthenticator,
  pendingApprovals,
  setUp,
  signPolicy,
  TestBrowser,
  TestWorld,
  worldLayer,
} from "../../../test/harness"
import { createPolicyDraft } from "../policy/handlers"

const shaA = "a".repeat(40)

const merge = (pr: number): AgentRequest => ({
  method: "PUT",
  url: `https://api.github.com/repos/octo/hello/pulls/${pr}/merge`,
  body: JSON.stringify({ sha: shaA, merge_method: "squash" }),
})

const world = (policy: TestWorld["policy"] = defaultPolicy(["octo"])) => {
  const w = new TestWorld(policy)
  for (const number of [12, 13]) {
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

/** The ids of the pending approvals, once `count` exist. */
const pendingCount = (browser: TestBrowser, count: number) =>
  Effect.gen(function* () {
    for (;;) {
      const ids = yield* pendingApprovals(browser)
      if (ids.length >= count) return ids
      yield* holding(count)
    }
  })

describe("approval-options §6.7: settling", () => {
  it.effect("a grant settles the agent's other waiting request it covers; the held call starts over and goes through by it", () =>
    Effect.gen(function* () {
      const { browser, phone } = yield* signedIn
      const first = yield* Effect.forkChild(brokerCall(merge(12)))
      yield* pendingApprovals(browser)
      const second = yield* Effect.forkChild(brokerCall(merge(13)))
      const ids = yield* pendingCount(browser, 2)
      const details = yield* Effect.forEach(ids, (id) => approvalDetail(browser, id))
      const chosen = ids.find((_, i) => details[i]?.intent.includes('"pr":12') === true) ?? ""
      const other = ids.find((id) => id !== chosen) ?? ""
      assert.strictEqual((yield* approve(browser, phone, chosen, { minutes: 240, uses: 100, width: "anyPr" })).status, 200)
      assert.strictEqual((yield* Fiber.join(first)).decision, "allow")
      assert.strictEqual((yield* Fiber.join(second)).decision, "allow")
      assert.strictEqual((yield* approvalDetail(browser, other)).status, "settled")
    }).pipe(Effect.provide(worldLayer(world()))),
  )

  it.effect("approving once settles nothing", () =>
    Effect.gen(function* () {
      const { browser, phone } = yield* signedIn
      const first = yield* Effect.forkChild(brokerCall(merge(12)))
      const [id = ""] = yield* pendingApprovals(browser)
      const second = yield* Effect.forkChild(brokerCall(merge(13)))
      const ids = yield* pendingCount(browser, 2)
      assert.strictEqual((yield* approve(browser, phone, id)).status, 200)
      assert.strictEqual((yield* Fiber.join(first)).decision, "allow")
      const other = ids.find((x) => x !== id) ?? ""
      assert.strictEqual((yield* approvalDetail(browser, other)).status, "pending")
      yield* Fiber.interrupt(second)
    }).pipe(Effect.provide(worldLayer(world()))),
  )

  it.effect("a policy version settles every agent's waiting request it allows", () =>
    Effect.gen(function* () {
      const { browser, phone } = yield* signedIn
      const base = defaultPolicy(["octo"])
      assert.strictEqual((yield* signPolicy(browser, phone, { base: null, policy: base, confirmLoosening: true })).status, 200)
      const held = yield* Effect.forkChild(brokerCall(merge(12)))
      const [id = ""] = yield* pendingApprovals(browser)
      const rule = { action: "pr.merge", repo: "octo/hello", mode: "allow" } as const
      const policy = { ...base, rules: [...base.rules, rule] }
      // The vault page lists what the version lets through before the tap.
      const draft = yield* browser.post(createPolicyDraft, "/api/policy/drafts", { base: 1, policy })
      const { draftId } = Schema.decodeUnknownSync(Schema.Struct({ draftId: Schema.String }))(draft.body)
      const begun = yield* begin("policy.begin", { draft_id: draftId })
      assert.deepStrictEqual(
        Result.getOrThrow(begun).model.context.filter((c) => c.label === "Also lets through, waiting now").map((c) => c.text),
        ["laptop, pr.merge octo/hello#12 base main"],
      )
      const reply = yield* signPolicy(browser, phone, { base: 1, policy, confirmLoosening: true })
      assert.strictEqual(reply.status, 200)
      assert.strictEqual((yield* Fiber.join(held)).decision, "allow")
      assert.strictEqual((yield* approvalDetail(browser, id)).status, "settled")
    }).pipe(Effect.provide(worldLayer(world("signed")))),
  )
})
