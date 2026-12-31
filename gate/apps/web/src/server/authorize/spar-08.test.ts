// spar-08 (docs/reviews/spar-08.md): each probe turned into a test of the fix.
import { defaultPolicy, parseIntent, type Policy } from "@scro/core/github"
import { assert, describe, it } from "@effect/vitest"
import { Effect, Fiber, Result, Schema } from "effect"
import { SqlClient } from "effect/sql"
import { TestClock } from "effect/testing"
import {
  type AgentRequest,
  type Answer,
  approvalDetail,
  approve,
  brokerCall,
  holding,
  newAuthenticator,
  pendingApprovals,
  queue,
  runOutHold,
  settle,
  setUp,
  TestBrowser,
  TestWorld,
  worldLayer,
} from "../../../test/harness"
import { liftFreeze, vaultCall } from "../../../test/harness"
import { denyApprovalRoute } from "../approvals/handlers"
import { noticeWindowMillis } from "../notify/approval-notices"
import { pendingApprovalsCap } from "./authorize"
import { freezeSettleMillis } from "../github/frozen-branches"

const shaA = "a".repeat(40)
const api = "https://api.github.com/repos/octo/hello"

const autoMergeAllowed: Policy = {
  ...defaultPolicy(["octo"]),
  rules: [...defaultPolicy(["octo"]).rules, { action: "pr.auto_merge", repo: "octo/hello", mode: "allow" }],
}

/** PR 12 (`feature-12` into main), with auto-merge on once enabled, and PR 13. */
const worldFor = (policy: Policy = autoMergeAllowed) => {
  const world = new TestWorld(policy)
  world.github.defaultBranches.push({ repo: "octo/hello", branch: "main" })
  world.setPullRequest({ repo: "octo/hello", number: 12, base: "main", headSha: shaA, title: "Add sizes", labels: [] })
  world.setPullRequest({ repo: "octo/hello", number: 13, base: "main", headSha: shaA, title: "Other", labels: [] })
  world.setAutoMerge({
    repo: "octo/hello",
    number: 12,
    state: "open",
    autoMerge: true,
    headRepo: "octo/hello",
    headBranch: "feature-12",
  })
  world.github = {
    ...world.github,
    nodes: [{ id: "PR_12", type: "PullRequest", repo: "octo/hello", number: 12 }],
  }
  return world
}

const autoMerge: AgentRequest = {
  method: "PUT",
  url: `${api}/pulls/12/merge-async`,
  body: JSON.stringify({ sha: shaA, merge_action: "merge_queue" }),
}

const contentsPush = (branch: string): AgentRequest => ({
  method: "PUT",
  url: `${api}/contents/src/widgets.ts`,
  body: JSON.stringify({ message: "tweak", content: "eA==", branch }),
})

const retarget = (pr: number, base: string): AgentRequest => ({
  method: "PATCH",
  url: `${api}/pulls/${pr}`,
  body: JSON.stringify({ base }),
})

const shaB = "b".repeat(40)

const merge = (pr: number, body: Record<string, string> = {}): AgentRequest => ({
  method: "PUT",
  url: `${api}/pulls/${pr}/merge`,
  body: JSON.stringify({ sha: shaA, merge_method: "squash", ...body }),
})

/** PRs 1 to `count` into main at head A, under the default policy, where a merge asks. */
const worldWithPrs = (count: number) => {
  const world = new TestWorld()
  for (let number = 1; number <= count; number++) {
    world.setPullRequest({ repo: "octo/hello", number, base: "main", headSha: shaA, title: "t", labels: [] })
  }
  return world
}

const signedIn = Effect.gen(function* () {
  const browser = new TestBrowser()
  yield* setUp(browser, newAuthenticator())
  return browser
})

const DenyBody = Schema.fromJsonString(Schema.Struct({ message: Schema.String }))

const messageOf = (answer: Answer): string => {
  if (answer.decision !== "deny") return assert.fail(`expected deny, got ${answer.decision}`)
  return Schema.decodeUnknownSync(DenyBody)(answer.body).message
}

describe("spar-08 §1: a frozen PR cannot be retargeted", () => {
  it.effect("after auto-merge is allowed, retargeting the PR to another base is denied with the freeze", () =>
    Effect.gen(function* () {
      assert.strictEqual((yield* brokerCall(autoMerge)).decision, "allow")
      assert.strictEqual((yield* brokerCall(contentsPush("feature-12"))).decision, "deny")

      const message = messageOf(yield* brokerCall(retarget(12, "release")))
      assert.match(message, /^scro: denied pr\.retarget on octo\/hello#12 base release: /)
      assert.include(message, `auto-merge was allowed for octo/hello#12 at ${shaA}, so scro froze its head branch feature-12`)
      assert.include(message, "the person approved only the base it had")

      const graphql = yield* brokerCall({
        method: "POST",
        url: "https://api.github.com/graphql",
        body: JSON.stringify({
          query: "mutation($id: ID!) { updatePullRequest(input: {pullRequestId: $id, baseRefName: \"release\"}) { clientMutationId } }",
          variables: { id: "PR_12" },
        }),
      })
      if (graphql.decision !== "deny") return assert.fail("expected the GraphQL retarget to be denied")
      assert.include(graphql.body, "scro: denied pr.retarget on octo/hello#12 base release")
      assert.include(graphql.body, "froze its head branch feature-12")

      // Another PR is not frozen.
      assert.strictEqual((yield* brokerCall(retarget(13, "release"))).decision, "allow")
    }).pipe(Effect.provide(worldLayer(worldFor()))),
  )
})

const comment = (body: string): AgentRequest => ({
  method: "POST",
  url: `${api}/issues/12/comments`,
  body: JSON.stringify({ body }),
})

// Mentioning mergify is a bot invocation too (spar-07 H5), which this person allows as well.
const botMergeAllowed: Policy = {
  ...autoMergeAllowed,
  rules: [
    ...autoMergeAllowed.rules,
    { action: "pr.merge", repo: "octo/hello", mode: "allow" },
    { action: "bot.invoke", repo: "octo/hello", mode: "allow" },
  ],
}

const setAutoMerge = (world: TestWorld, state: "open" | "closed" | "merged", autoMerge: boolean) =>
  world.setAutoMerge({ repo: "octo/hello", number: 12, state, autoMerge, headRepo: "octo/hello", headBranch: "feature-12" })

describe("spar-08 §2: a bot merge freezes the head branch", () => {
  it.effect("an allowed chatops queue or merge command freezes the head branch until the PR closes", () => {
    const world = worldFor(botMergeAllowed)
    return Effect.gen(function* () {
      for (const command of ["@mergifyio queue", "bors r+"]) {
        setAutoMerge(world, "open", false)
        assert.strictEqual((yield* brokerCall(comment(`LGTM. ${command}`))).decision, "allow")
        const message = messageOf(yield* brokerCall(contentsPush("feature-12")))
        assert.include(message, `the bot command ${command} was allowed for octo/hello#12 at ${shaA}, so scro froze its head branch feature-12`)
        assert.include(message, "or when the person unfreezes it, which scro branch unfreeze octo/hello#12 asks them to.")
        assert.strictEqual((yield* brokerCall(retarget(12, "release"))).decision, "deny")

        // GitHub shows no bot queue: auto-merge off does not end it, however old the freeze.
        yield* TestClock.adjust(freezeSettleMillis)
        assert.strictEqual((yield* brokerCall(contentsPush("feature-12"))).decision, "deny")
        setAutoMerge(world, "closed", false)
        assert.strictEqual((yield* brokerCall(contentsPush("feature-12"))).decision, "allow")
      }
    }).pipe(Effect.provide(worldLayer(world)))
  })

  it.effect("a review request or assignment that makes a bot merge freezes the branch too (spar-07 H5)", () => {
    const policy: Policy = { ...botMergeAllowed, chatops: [...botMergeAllowed.chatops, { command: "@mergebot", action: "pr.merge" }] }
    const world = worldFor(policy)
    return Effect.gen(function* () {
      const review = { method: "POST", url: `${api}/pulls/12/requested_reviewers`, body: JSON.stringify({ reviewers: ["mergebot"] }) }
      assert.strictEqual((yield* brokerCall(review)).decision, "allow")
      const message = messageOf(yield* brokerCall(contentsPush("feature-12")))
      assert.include(message, "the bot command review request mergebot was allowed for octo/hello#12")
      setAutoMerge(world, "closed", false)
      assert.strictEqual((yield* brokerCall(contentsPush("feature-12"))).decision, "allow")

      setAutoMerge(world, "open", false)
      const assign = { method: "POST", url: `${api}/issues/12/assignees`, body: JSON.stringify({ assignees: ["mergebot"] }) }
      assert.strictEqual((yield* brokerCall(assign)).decision, "allow")
      assert.include(messageOf(yield* brokerCall(contentsPush("feature-12"))), "the bot command assign mergebot was allowed")
    }).pipe(Effect.provide(worldLayer(world)))
  })

  it.effect("Agent Merge freezes the branch until the PR closes, though GitHub shows no auto-merge and it is turned off", () => {
    const world = worldFor(botMergeAllowed)
    return Effect.gen(function* () {
      setAutoMerge(world, "open", false)
      const url = "https://api.github.com/agents/repos/octo/hello/pulls/12/agent-merge"
      const enable = { method: "PUT", url, body: JSON.stringify({ allowed_actions: ["fix_ci"] }) }
      assert.strictEqual((yield* brokerCall(enable)).decision, "allow")
      yield* TestClock.adjust(freezeSettleMillis + 1)
      assert.include(messageOf(yield* brokerCall(contentsPush("feature-12"))), "the bot command agent merge was allowed for octo/hello#12")
      assert.strictEqual((yield* brokerCall(retarget(12, "release"))).decision, "deny")
      for (const head_ref of ["feature-12", "refs/heads/feature-12", "Feature-12"]) {
        const task = {
          method: "POST",
          url: "https://api.github.com/agents/repos/octo/hello/tasks",
          body: JSON.stringify({ prompt: "Tweak it", base_ref: "main", head_ref }),
        }
        assert.include(messageOf(yield* brokerCall(task)), "so scro froze its head branch feature-12", head_ref)
      }

      assert.strictEqual((yield* brokerCall({ method: "DELETE", url })).decision, "allow")
      assert.strictEqual((yield* brokerCall(contentsPush("feature-12"))).decision, "deny")
      setAutoMerge(world, "closed", false)
      assert.strictEqual((yield* brokerCall(contentsPush("feature-12"))).decision, "allow")
    }).pipe(Effect.provide(worldLayer(world)))
  })

  it.effect("a bot command in a new PR is denied, and in a new issue asks as bot.invoke when only pr.merge is allowed", () =>
    Effect.gen(function* () {
      const pr = yield* brokerCall({
        method: "POST",
        url: `${api}/pulls`,
        body: JSON.stringify({ title: "t", head: "feature", base: "main", body: "bors r+" }),
      })
      assert.strictEqual(pr.decision, "deny")
      assert.include(messageOf(pr), "the bot command names no pull request whose head branch scro can freeze")
    }).pipe(Effect.provide(worldLayer(worldFor(botMergeAllowed)))),
  )

  it.effect("issue #61: a PR body with refs/pull/123/merge and a PR comment with standalone /merge both freeze the head branch when approved", () => {
    const world = worldFor(defaultPolicy(["octo"]))
    return Effect.gen(function* () {
      const browser = new TestBrowser()
      const phone = newAuthenticator()
      yield* setUp(browser, phone)
      const edit = yield* Effect.forkChild(
        brokerCall({ method: "PATCH", url: `${api}/pulls/12`, body: JSON.stringify({ body: "See refs/pull/123/merge" }) }),
      )
      const [id = ""] = yield* pendingApprovals(browser)
      const intent = Result.getOrThrow(parseIntent((yield* approvalDetail(browser, id)).intent))
      assert.include(intent.facts.find((fact) => fact.key === "pr:octo/hello#12:freeze")?.value ?? "", "scro freezes branch feature-12")
      assert.include(intent.facts.find((fact) => fact.key.endsWith(":longer-word"))?.value ?? "", "approving freezes the PR's head branch")
      assert.strictEqual((yield* approve(browser, phone, id)).status, 200)
      assert.strictEqual((yield* Fiber.join(edit)).decision, "allow")
      assert.strictEqual((yield* brokerCall(contentsPush("feature-12"))).decision, "deny")

      // Close and reopen PR #12 to clear the first freeze, then verify standalone /merge in a PR comment freezes again.
      setAutoMerge(world, "closed", false)
      assert.strictEqual((yield* brokerCall(contentsPush("feature-12"))).decision, "allow")
      setAutoMerge(world, "open", false)
      const standalone = yield* Effect.forkChild(brokerCall(comment("/merge")))
      const [id2 = ""] = yield* pendingApprovals(browser)
      const intent2 = Result.getOrThrow(parseIntent((yield* approvalDetail(browser, id2)).intent))
      assert.isFalse(intent2.facts.some((fact) => fact.key.endsWith(":longer-word")))
      assert.include(intent2.facts.find((fact) => fact.key === "pr:octo/hello#12:freeze")?.value ?? "", "scro freezes branch feature-12")
      assert.strictEqual((yield* approve(browser, phone, id2)).status, 200)
      assert.strictEqual((yield* Fiber.join(standalone)).decision, "allow")
      assert.strictEqual((yield* brokerCall(contentsPush("feature-12"))).decision, "deny")
    }).pipe(Effect.provide(worldLayer(world)))
  })

  it.effect("issue #61: a new issue with bors r+ asks as bot.invoke even when pr.merge is allowed", () => {
    const mergeOnlyAllowed: Policy = {
      ...autoMergeAllowed,
      rules: [...autoMergeAllowed.rules, { action: "pr.merge", repo: "octo/hello", mode: "allow" }],
    }
    return Effect.gen(function* () {
      const browser = new TestBrowser()
      const phone = newAuthenticator()
      yield* setUp(browser, phone)
      const held = yield* Effect.forkChild(
        brokerCall({ method: "POST", url: `${api}/issues`, body: JSON.stringify({ title: "t", body: "bors r+" }) }),
      )
      const [id = ""] = yield* pendingApprovals(browser)
      const intent = Result.getOrThrow(parseIntent((yield* approvalDetail(browser, id)).intent))
      assert.deepStrictEqual(intent.actions.map((a) => a.action), ["issue.create", "bot.invoke"])
      assert.strictEqual((yield* approve(browser, phone, id)).status, 200)
      assert.strictEqual((yield* Fiber.join(held)).decision, "allow")
      assert.strictEqual((yield* brokerCall(contentsPush("feature-12"))).decision, "allow")
    }).pipe(Effect.provide(worldLayer(worldFor(mergeOnlyAllowed))))
  })

  it.effect("the approval page says a bot merge freezes the branch, and approving it does", () =>
    Effect.gen(function* () {
      const browser = new TestBrowser()
      const phone = newAuthenticator()
      yield* setUp(browser, phone)
      const held = yield* Effect.forkChild(brokerCall(comment("@mergifyio queue")))
      const [id = ""] = yield* pendingApprovals(browser)
      const intent = Result.getOrThrow(parseIntent((yield* approvalDetail(browser, id)).intent))
      const freeze = intent.facts.find((fact) => fact.key === "pr:octo/hello#12:freeze")
      assert.include(freeze?.value ?? "", "scro freezes branch feature-12: every push to it is denied until PR #12 merges or closes, or you unfreeze it on the Now page")
      assert.strictEqual((yield* approve(browser, phone, id)).status, 200)
      assert.strictEqual((yield* Fiber.join(held)).decision, "allow")
      assert.strictEqual((yield* brokerCall(contentsPush("feature-12"))).decision, "deny")
    }).pipe(Effect.provide(worldLayer(worldFor(defaultPolicy(["octo"]))))),
  )

  it.effect("the person lifts a freeze from the approvals page with a passkey signature over it", () => {
    const world = worldFor(botMergeAllowed)
    return Effect.gen(function* () {
      // A freeze names when it froze, a safe integer of at least 1 on the relay.
      yield* TestClock.adjust(1000)
      const browser = new TestBrowser()
      const phone = newAuthenticator()
      yield* setUp(browser, phone)
      assert.strictEqual((yield* brokerCall(comment("bors r+"))).decision, "allow")
      const [frozen] = (yield* queue(browser)).frozen
      if (frozen === undefined) return assert.fail("expected a frozen branch in the queue")
      assert.deepStrictEqual(
        { branch: frozen.branch, pr: frozen.pr, command: frozen.command, headSha: frozen.headSha },
        { branch: "feature-12", pr: 12, command: "bors r+", headSha: shaA },
      )

      const lift = (frozenAt: number) => liftFreeze(phone, "octo/hello", 12, frozenAt)

      // Not without the seam secret, and not a freeze made at another time.
      const unrelayed = yield* vaultCall(
        "unfreeze.begin",
        { pr_repo: "octo/hello", pr: 12, frozen_at: frozen.frozenAt },
        { authorization: "Bearer forged" },
      )
      assert.strictEqual(unrelayed.status, 401)
      assert.strictEqual((yield* lift(frozen.frozenAt + 1)).status, 409)
      assert.strictEqual((yield* brokerCall(contentsPush("feature-12"))).decision, "deny")

      assert.strictEqual((yield* lift(frozen.frozenAt)).status, 200)
      assert.deepStrictEqual((yield* queue(browser)).frozen, [])
      assert.strictEqual((yield* brokerCall(contentsPush("feature-12"))).decision, "allow")
      assert.strictEqual((yield* lift(frozen.frozenAt)).status, 409)

      const sql = yield* SqlClient.SqlClient
      const rows = yield* sql`SELECT kind, signature IS NOT NULL AS signed FROM audit WHERE kind LIKE 'branch.%' ORDER BY id`
      assert.deepStrictEqual(rows, [
        { kind: "branch.freeze", signed: 0 },
        { kind: "branch.unfreeze", signed: 1 },
      ])
    }).pipe(Effect.provide(worldLayer(world)))
  })

  it.effect("the queue lists only freezes GitHub does not show over", () => {
    const world = worldFor()
    return Effect.gen(function* () {
      const browser = new TestBrowser()
      yield* setUp(browser, newAuthenticator())
      assert.strictEqual((yield* brokerCall(autoMerge)).decision, "allow")
      assert.deepStrictEqual((yield* queue(browser)).frozen.map((f) => [f.branch, f.command]), [["feature-12", null]])
      setAutoMerge(world, "merged", false)
      assert.deepStrictEqual((yield* queue(browser)).frozen, [])
    }).pipe(Effect.provide(worldLayer(world)))
  })
})

describe("spar-08 §3: an agent cannot flood the person", () => {
  it.effect("4 holds of 5 distinct merges stop at the pending cap, with a few coalesced notifications", () => {
    const world = worldWithPrs(20)
    return Effect.gen(function* () {
      const browser = yield* signedIn
      const answers: Array<Answer> = []
      for (let round = 0; round < 4; round++) {
        const calls = yield* Effect.forkChild(
          Effect.all(
            Array.from({ length: 5 }, (_, i) => brokerCall(merge(round * 5 + i + 1))),
            { concurrency: "unbounded" },
          ),
        )
        if (round < 3) yield* runOutHold(5)
        answers.push(...(yield* Fiber.join(calls)))
      }
      yield* settle
      const pending = (yield* queue(browser)).agents.flatMap((a) => a.approvals)
      assert.strictEqual(pending.length, pendingApprovalsCap)
      for (const answer of answers.slice(15)) {
        assert.strictEqual(answer.decision === "deny" ? answer.status : 200, 429)
        assert.match(messageOf(answer), /^scro: machine laptop already has 15 requests pending the person's approval, counting those it stopped waiting for\n/)
      }
      // One notification a window at most, the last naming all 15.
      assert.isAtMost(world.notices.length, 5)
      assert.strictEqual(world.notices.at(-1), "machine laptop has 15 requests to decide")
    }).pipe(Effect.provide(worldLayer(world)))
  })

  it.effect("approvals opened inside an agent's window are announced once when it ends, if one still waits", () => {
    const world = worldWithPrs(4)
    return Effect.gen(function* () {
      const browser = yield* signedIn
      const first = yield* Effect.forkChild(brokerCall(merge(1)))
      const [one = ""] = yield* pendingApprovals(browser)
      assert.deepStrictEqual(world.notices, [`Merge a pull request: "pr.merge octo/hello#1 base main"`])

      // Inside the window: nothing now, and nothing at its end once the person denied it.
      yield* TestClock.adjust(10_000)
      const second = yield* Effect.forkChild(brokerCall(merge(2)))
      yield* holding(2)
      const two = (yield* queue(browser)).agents.flatMap((a) => a.approvals).find((a) => a.id !== one)?.id ?? ""
      assert.strictEqual((yield* browser.post(denyApprovalRoute, "/api/approvals/deny", { approvalId: two, standing: true })).status, 200)
      yield* Fiber.join(second)
      yield* TestClock.adjust(noticeWindowMillis - 10_000)
      yield* settle
      assert.strictEqual(world.notices.length, 1)

      // A new window: the first approval notifies at once, the next with its window's end.
      const more = yield* Effect.forkChild(
        Effect.all([brokerCall(merge(3)), brokerCall(merge(4))], { concurrency: "unbounded" }),
      )
      yield* holding(3)
      assert.strictEqual(world.notices.length, 2)
      assert.match(world.notices[1] ?? "", /^Merge a pull request: "pr\.merge octo\/hello#[34] base main"$/)
      yield* TestClock.adjust(noticeWindowMillis)
      yield* settle
      assert.deepStrictEqual(world.notices.slice(2), ["machine laptop has 3 requests to decide"])
      yield* runOutHold(2)
      yield* Fiber.join(first)
      yield* Fiber.join(more)
    }).pipe(Effect.provide(worldLayer(world)))
  })

  it.effect("the person's deny stands for the same merge worded otherwise, not for another head", () => {
    const world = worldWithPrs(12)
    return Effect.gen(function* () {
      const browser = yield* signedIn
      const held = yield* Effect.forkChild(brokerCall(merge(12, { commit_title: "Add sizes" })))
      const [id = ""] = yield* pendingApprovals(browser)
      assert.strictEqual((yield* browser.post(denyApprovalRoute, "/api/approvals/deny", { approvalId: id, standing: true })).status, 200)
      yield* Fiber.join(held)

      const reworded = yield* brokerCall(merge(12, { commit_title: "Add widget sizes", merge_method: "rebase" }))
      assert.match(messageOf(reworded), new RegExp(`^scro: the person denied pr\\.merge octo/hello#12 base main at .* \\(approval ${id}\\)\n`))
      assert.deepStrictEqual((yield* queue(browser)).agents, [])
      assert.strictEqual(world.notices.length, 1)

      world.setPullRequest({ repo: "octo/hello", number: 12, base: "main", headSha: shaB, title: "t", labels: [] })
      const moved = yield* Effect.forkChild(brokerCall({ ...merge(12), body: JSON.stringify({ sha: shaB }) }))
      const [again = ""] = yield* pendingApprovals(browser)
      assert.notStrictEqual(again, id)
      yield* runOutHold()
      assert.match(messageOf(yield* Fiber.join(moved)), /is waiting for approval/)
    }).pipe(Effect.provide(worldLayer(world)))
  })
})
