// persona-03 (docs/reviews/persona-03.md): each test asserts the fix for a problem the review found.
import { defaultPolicy, parseIntent } from "@scro/core/github"
import { assert, describe, it } from "@effect/vitest"
import { Effect, Fiber, Result } from "effect"
import {
  type AgentRequest,
  approvalDetail,
  brokerCall,
  newAuthenticator,
  pendingApprovals,
  runOutHold,
  setUp,
  signPolicy,
  TestBrowser,
  TestWorld,
  worldLayer,
} from "../../../test/harness"

const shaA = "a".repeat(40)
const api = "https://api.github.com/repos/octo/hello"

const signedIn = Effect.gen(function* () {
  const browser = new TestBrowser()
  const phone = newAuthenticator()
  yield* setUp(browser, phone)
  return { browser, phone }
})

describe("persona-03 §5: a gate label's approval shows the PR as a merge's does", () => {
  const world = () => {
    const w = new TestWorld()
    w.setPullRequest({ repo: "octo/hello", number: 2, base: "main", headSha: shaA, title: "Run my tests", labels: [] })
    w.setAutoMerge({ repo: "octo/hello", number: 2, state: "open", autoMerge: false, headRepo: "stranger/hello", headBranch: "patch-1" })
    w.github = {
      ...w.github,
      pullRequestFiles: [
        {
          repo: "octo/hello",
          number: 2,
          headSha: shaA,
          changedFiles: 2,
          additions: 9,
          deletions: 1,
          paths: ["conftest.py", "src/a.py"],
          renamed: 0,
          complete: true,
        },
      ],
      checks: [{ repo: "octo/hello", sha: shaA, state: "pending", counts: [{ state: "pending", count: 1 }] }],
    }
    return w
  }
  const label: AgentRequest = {
    method: "POST",
    url: `${api}/issues/2/labels`,
    body: JSON.stringify({ labels: ["safe-to-test"] }),
  }

  it.effect("names the head, the fork, the files, the sensitive paths and CI, and boxes the title", () =>
    Effect.gen(function* () {
      const { browser } = yield* signedIn
      const held = yield* Effect.forkChild(brokerCall(label))
      const [id = ""] = yield* pendingApprovals(browser)
      const parsed = parseIntent((yield* approvalDetail(browser, id)).intent)
      if (Result.isFailure(parsed)) return assert.fail("intent does not parse")
      const facts = new Map(parsed.success.facts.map((f) => [f.label, f.value]))
      assert.strictEqual(facts.get("PR #2 head commit"), shaA)
      assert.strictEqual(facts.get("PR #2 head branch from a fork"), "yes: stranger/hello")
      assert.strictEqual(facts.get("PR #2 files changed"), "2")
      assert.strictEqual(facts.get("PR #2 sensitive paths"), "conftest.py")
      assert.strictEqual(facts.get("PR #2 CI at aaaaaaa"), "pending")
      assert.deepStrictEqual(
        parsed.success.agentText.filter((t) => t.key.endsWith(":title")).map((t) => t.text),
        ["Run my tests"],
      )
      yield* runOutHold()
      yield* Fiber.join(held)
    }).pipe(Effect.provide(worldLayer(world()))),
  )
})

describe("persona-03 §4: a rule that names a bot command", () => {
  const comment = (body: string): AgentRequest => ({
    method: "POST",
    url: `${api}/issues/12/comments`,
    body: JSON.stringify({ body }),
  })
  const world = () => {
    const w = new TestWorld("signed")
    w.setPullRequest({ repo: "octo/hello", number: 12, base: "main", headSha: shaA, title: "Fix typo", labels: [] })
    // A bot told to approve freezes the PR's head branch, which scro looks up first (spar-10 §1c).
    w.setAutoMerge({ repo: "octo/hello", number: 12, state: "open", autoMerge: false, headRepo: "octo/hello", headBranch: "fix" })
    return w
  }

  it.effect("lets that command through on that repo, and asks for any other text to the bot", () =>
    Effect.gen(function* () {
      const { browser, phone } = yield* signedIn
      const base = defaultPolicy(["octo"])
      const rule = { action: "bot.invoke", repo: "octo/hello", when: { bot: "@coderabbitai", command: "review" }, mode: "allow" } as const
      const policy = { ...base, rules: [...base.rules, rule] }
      assert.strictEqual((yield* signPolicy(browser, phone, { base: null, policy, confirmLoosening: true })).status, 200)

      assert.strictEqual((yield* brokerCall(comment("@coderabbitai review"))).decision, "allow")
      const approve = yield* Effect.forkChild(brokerCall(comment("@coderabbitai approve")))
      const [id = ""] = yield* pendingApprovals(browser)
      const parsed = parseIntent((yield* approvalDetail(browser, id)).intent)
      if (Result.isFailure(parsed)) return assert.fail("intent does not parse")
      assert.deepStrictEqual(
        parsed.success.actions.map((a) => [a.action, a.mode]),
        [
          ["comment.create", "allow"],
          ["review.approve", "ask"],
          ["bot.invoke", "ask"],
        ],
      )
      yield* runOutHold()
      yield* Fiber.join(approve)
    }).pipe(Effect.provide(worldLayer(world()))),
  )
})
