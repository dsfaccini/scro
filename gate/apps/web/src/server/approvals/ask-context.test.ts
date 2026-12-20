// in-force-now §3.2: the one line above the choice that says why a request asks although a yes or a no of its agent came near it.
import { assert, describe, it } from "@effect/vitest"
import { defaultPolicy, type GrantWidth } from "@scro/core/github"
import { Effect, Fiber } from "effect"
import { TestClock } from "effect/testing"
import {
  type AgentRequest,
  approvalDetail,
  approve,
  brokerCall,
  holding,
  newAuthenticator,
  pendingApprovals,
  runOutHold,
  setUp,
  TestBrowser,
  TestWorld,
  worldLayer,
} from "../../../test/harness"
import { denyApprovalRoute } from "./handlers"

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

/** The defaults, a rule that asks before `needs-*` labels, and PR #13 changing a CI workflow. */
const world = () => {
  const defaults = defaultPolicy(["octo"])
  const w = new TestWorld({
    ...defaults,
    rules: [...defaults.rules, { action: "label.add", repo: "octo/hello", when: { label: "needs-*" }, mode: "ask" }],
  })
  for (const number of [12, 13, 14]) {
    w.setPullRequest({ repo: "octo/hello", number, base: "main", headSha: shaA, title: "Fix typo", labels: [] })
  }
  w.github = {
    ...w.github,
    pullRequestFiles: [
      ...w.github.pullRequestFiles.filter((f) => f.number !== 13),
      {
        repo: "octo/hello",
        number: 13,
        headSha: shaA,
        changedFiles: 1,
        additions: 2,
        deletions: 0,
        paths: [".github/workflows/ci.yml"],
        renamed: 0,
        complete: true,
      },
    ],
  }
  return w
}

const signedIn = Effect.gen(function* () {
  const browser = new TestBrowser()
  const phone = newAuthenticator()
  yield* setUp(browser, phone)
  return { browser, phone }
})

/** Asks `request` and approves it with a grant of `width` once it waits. */
const allowed = (
  browser: TestBrowser,
  phone: ReturnType<typeof newAuthenticator>,
  request: AgentRequest,
  grant: { readonly width: GrantWidth; readonly minutes: number; readonly uses: number },
) =>
  Effect.gen(function* () {
    const held = yield* Effect.forkChild(brokerCall(request))
    const [id = ""] = yield* pendingApprovals(browser)
    assert.strictEqual((yield* approve(browser, phone, id, grant)).status, 200)
    assert.strictEqual((yield* Fiber.join(held)).decision, "allow")
  })

/** The context of `request`'s approval while it waits; the call is left to run out. */
const contextOf = (browser: TestBrowser, request: AgentRequest) =>
  Effect.gen(function* () {
    const held = yield* Effect.forkChild(brokerCall(request))
    yield* holding(1)
    const [id = ""] = yield* pendingApprovals(browser)
    const detail = yield* approvalDetail(browser, id)
    yield* runOutHold()
    yield* Fiber.join(held)
    return { id, context: detail.askContext }
  })

describe("in-force-now §3.2: why a request asks", () => {
  it.effect("a grant in force that only its exclusion keeps out names what the request does", () =>
    Effect.gen(function* () {
      const { browser, phone } = yield* signedIn
      yield* allowed(browser, phone, merge(12), { width: "anyPr", minutes: 240, uses: 100 })
      const { context } = yield* contextOf(browser, merge(13))
      assert.deepInclude(context ?? {}, {
        kind: "notCovered",
        reach: "merge any PR into main of octo/hello",
        why: "it changes .github/workflows/ci.yml",
      })
    }).pipe(Effect.provide(worldLayer(world()))),
  )

  it.effect("a grant that would have covered it and was used up says so", () =>
    Effect.gen(function* () {
      const { browser, phone } = yield* signedIn
      yield* allowed(browser, phone, label(12), { width: "wholeRepo", minutes: 15, uses: 1 })
      assert.strictEqual((yield* brokerCall(label(13))).decision, "allow")
      const { context } = yield* contextOf(browser, label(14))
      assert.deepInclude(context ?? {}, { kind: "ranOut", ended: "used-up", uses: 1 })
    }).pipe(Effect.provide(worldLayer(world()))),
  )

  it.effect("a grant that would have covered it and ran out of time says when", () =>
    Effect.gen(function* () {
      const { browser, phone } = yield* signedIn
      yield* allowed(browser, phone, label(12), { width: "wholeRepo", minutes: 15, uses: 5 })
      yield* TestClock.adjust(15 * 60_000)
      const { context } = yield* contextOf(browser, label(13))
      assert.deepInclude(context ?? {}, { kind: "ranOut", ended: "ran-out" })
    }).pipe(Effect.provide(worldLayer(world()))),
  )

  it.effect("the person's deny of the same request within the hour says the agent asks again", () =>
    Effect.gen(function* () {
      const { browser } = yield* signedIn
      const first = yield* contextOf(browser, merge(12))
      assert.isNull(first.context)
      assert.strictEqual((yield* browser.post(denyApprovalRoute, "/api/approvals/deny", { approvalId: first.id })).status, 200)
      const again = yield* contextOf(browser, merge(12))
      assert.strictEqual(again.context?.kind, "deniedBefore")
    }).pipe(Effect.provide(worldLayer(world()))),
  )
})
