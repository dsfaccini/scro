// spar-10 (docs/reviews/spar-10.md): each test asserts the fix for a gap the review's probe showed open.
import { defaultPolicy, parseIntent, type Policy } from "@scro/core/github"
import { assert, describe, it } from "@effect/vitest"
import { Effect, Fiber, Result } from "effect"
import { SqlClient } from "effect/sql"
import { TestClock } from "effect/testing"
import {
  type AgentRequest,
  approvalDetail,
  approve,
  brokerCall,
  denyReason,
  newAuthenticator,
  pendingApprovals,
  queue,
  runOutHold,
  setUp,
  TestBrowser,
  TestWorld,
  worldLayer,
} from "../../../test/harness"
import { liftFreeze } from "../../../test/harness"
import { freezeSettleMillis } from "../github/frozen-branches"

const shaA = "a".repeat(40)
const shaB = "b".repeat(40)
const shaC = "c".repeat(40)
const shaE = "e".repeat(40)
const api = "https://api.github.com/repos/octo/hello"

const signedIn = Effect.gen(function* () {
  const browser = new TestBrowser()
  const phone = newAuthenticator()
  yield* setUp(browser, phone)
  return { browser, phone }
})

const stagingNamed: Policy = {
  ...defaultPolicy(["octo"]),
  rules: [
    ...defaultPolicy(["octo"]).rules,
    { action: "workflow.dispatch", repo: "octo/hello", when: { ref: "staging" }, mode: "ask" },
  ],
}

const comparison = (sha: string) => ({
  repo: "octo/hello",
  branch: "main",
  sha,
  baseSha: shaC,
  status: "ahead" as const,
  aheadBy: 1,
  behindBy: 0,
  commits: [{ sha, headline: "Tidy the deploy script" }],
  paths: ["README.md"],
  complete: true,
})

describe("spar-10 §1a: a dispatch is pinned to the commit the page showed", () => {
  const staging = (sha: string) => [{ repo: "octo/hello", ref: "refs/heads/staging", sha }]
  const dispatch: AgentRequest = {
    method: "POST",
    url: `${api}/actions/workflows/deploy.yml/dispatches`,
    body: JSON.stringify({ ref: "staging" }),
  }
  const world = () => {
    const world = new TestWorld(stagingNamed)
    world.github.defaultBranches.push({ repo: "octo/hello", branch: "main" })
    world.github = {
      ...world.github,
      refs: staging(shaB),
      comparisons: [comparison(shaB), comparison(shaE)],
      checks: [{ repo: "octo/hello", sha: shaB, state: "success", counts: [{ state: "success", count: 1 }] }],
    }
    return world
  }

  it.effect("the page shows the ref's head and offers no grant, since a grant would pin that commit", () => {
    const w = world()
    return Effect.gen(function* () {
      const { browser } = yield* signedIn
      yield* Effect.forkChild(brokerCall(dispatch))
      const [id = ""] = yield* pendingApprovals(browser)
      const detail = yield* approvalDetail(browser, id)
      const intent = Result.getOrThrow(parseIntent(detail.intent))
      assert.strictEqual(intent.actions[0]?.targets.sha, shaB)
      assert.deepStrictEqual(
        intent.facts.filter((f) => f.label === "Run on staging: commit the run uses").map((f) => f.value),
        [shaB],
      )
      assert.isNull(detail.grantCap)
    }).pipe(Effect.provide(worldLayer(w)))
  })

  it.effect("a push to the ref while the person reads denies the approved dispatch 409", () => {
    const w = world()
    return Effect.gen(function* () {
      const { browser, phone } = yield* signedIn
      const held = yield* Effect.forkChild(brokerCall(dispatch))
      const [id = ""] = yield* pendingApprovals(browser)
      // The page showed staging at bbbb…; the agent pushes eeee… to staging (allowed) while the person reads.
      w.github = { ...w.github, refs: staging(shaE) }
      assert.strictEqual((yield* approve(browser, phone, id)).status, 200)
      const answer = yield* Fiber.join(held)
      assert.strictEqual(answer.decision === "deny" ? answer.status : 0, 409)
      assert.strictEqual(denyReason(answer), "scro: denied the request: it no longer does what was approved\nAsk again: the approval covered the request as it was.")
      assert.strictEqual((yield* approvalDetail(browser, id)).status, "expired")
    }).pipe(Effect.provide(worldLayer(w)))
  })
})

describe("spar-10 §2: a gate label grant covers its own PR only, and never a fork's", () => {
  const label = (pr: number): AgentRequest => ({
    method: "POST",
    url: `${api}/issues/${pr}/labels`,
    body: JSON.stringify({ labels: ["safe-to-test"] }),
  })
  const world = (headRepo: string) => {
    const world = new TestWorld()
    world.github.defaultBranches.push({ repo: "octo/hello", branch: "main" })
    for (const number of [12, 99]) {
      world.setPullRequest({ repo: "octo/hello", number, base: "main", headSha: shaA, title: "t", labels: [] })
      world.setAutoMerge({ repo: "octo/hello", number, state: "open", autoMerge: false, headRepo, headBranch: `feature-${number}` })
    }
    return world
  }

  it.effect("anyPr is refused for safe-to-test, and the exact grant made on PR 12 leaves PR 99 to ask", () =>
    Effect.gen(function* () {
      const { browser, phone } = yield* signedIn
      const held = yield* Effect.forkChild(brokerCall(label(12)))
      const [id = ""] = yield* pendingApprovals(browser)
      const detail = yield* approvalDetail(browser, id)
      assert.deepStrictEqual(detail.grantWidths, ["exact"])
      const anyPr = yield* approve(browser, phone, id, { minutes: 60, uses: 20, width: "anyPr" })
      assert.strictEqual(anyPr.status, 409)
      assert.match(JSON.stringify(anyPr.body), /covers this pull request only; a wider one would cover any PR in octo\/hello, fork PRs and PRs opened later included/)
      assert.strictEqual((yield* approve(browser, phone, id, { minutes: 60, uses: 20 })).status, 200)
      assert.strictEqual((yield* Fiber.join(held)).decision, "allow")
      assert.strictEqual((yield* brokerCall(label(12))).decision, "allow")

      const other = yield* Effect.forkChild(brokerCall(label(99)))
      const pending = yield* pendingApprovals(browser)
      assert.strictEqual(pending.length, 1)
      yield* runOutHold()
      assert.match(denyReason(yield* Fiber.join(other)), /is waiting for approval/)
    }).pipe(Effect.provide(worldLayer(world("octo/hello")))),
  )

  it.effect("a fork's PR gets no grant at all: the page says why and the server refuses one", () =>
    Effect.gen(function* () {
      const { browser, phone } = yield* signedIn
      const held = yield* Effect.forkChild(brokerCall(label(12)))
      const [id = ""] = yield* pendingApprovals(browser)
      const detail = yield* approvalDetail(browser, id)
      assert.isNull(detail.grantCap)
      assert.deepStrictEqual(detail.grantWidths, [])
      assert.match(detail.noGrant ?? "", /^the head branch of #12 is in the fork ada\/hello/)
      const exact = yield* approve(browser, phone, id, { minutes: 15, uses: 1 })
      assert.strictEqual(exact.status, 409)
      assert.strictEqual((yield* approve(browser, phone, id)).status, 200)
      assert.strictEqual((yield* Fiber.join(held)).decision, "allow")
    }).pipe(Effect.provide(worldLayer(world("ada/hello")))),
  )
})

describe("spar-10 §1b, §1c: a merge label or a bot's approval freezes the PR's head branch", () => {
  const labelOn = (pr: number, label: string): AgentRequest => ({
    method: "POST",
    url: `${api}/issues/${pr}/labels`,
    body: JSON.stringify({ labels: [label] }),
  })
  const push = (branch: string): AgentRequest => ({
    method: "PUT",
    url: `${api}/contents/src/widgets.ts`,
    body: JSON.stringify({ message: "tweak", content: "eA==", branch }),
  })
  const comment = (body: string): AgentRequest => ({ method: "POST", url: `${api}/issues/12/comments`, body: JSON.stringify({ body }) })
  /** PRs 12 and 13 from `feature-12` and `feature-13` into main, at head A, with no labels yet. */
  const world = (policy: Policy = defaultPolicy(["octo"])) => {
    const world = new TestWorld(policy)
    world.github.defaultBranches.push({ repo: "octo/hello", branch: "main" })
    for (const number of [12, 13]) world.setPullRequest(pr(number, []))
    for (const number of [12, 13]) setState(world, number, "open")
    return world
  }
  const pr = (number: number, labels: ReadonlyArray<string>) =>
    ({ repo: "octo/hello", number, base: "main", headSha: shaA, title: "t", labels }) as const
  const setState = (w: TestWorld, number: number, state: "open" | "closed") =>
    w.setAutoMerge({ repo: "octo/hello", number, state, autoMerge: false, headRepo: "octo/hello", headBranch: `feature-${number}` })
  const freezeFact = (browser: TestBrowser, id: string) =>
    Effect.map(approvalDetail(browser, id), (detail) =>
      Result.getOrThrow(parseIntent(detail.intent)).facts.find((fact) => fact.key === "pr:octo/hello#12:freeze")?.value,
    )

  it.effect("an approved automerge label freezes the branch until the label is removed, and the page says so", () => {
    const w = world()
    return Effect.gen(function* () {
      const { browser, phone } = yield* signedIn
      const held = yield* Effect.forkChild(brokerCall(labelOn(12, "automerge")))
      const [id = ""] = yield* pendingApprovals(browser)
      assert.strictEqual(
        yield* freezeFact(browser, id),
        "scro freezes branch feature-12: every push to it is denied until PR #12 merges or closes, the label automerge is removed, or you unfreeze it on the Now page, so the head that merges is the one shown here",
      )
      assert.strictEqual((yield* approve(browser, phone, id)).status, 200)
      assert.strictEqual((yield* Fiber.join(held)).decision, "allow")
      w.setPullRequest(pr(12, ["automerge"]))

      const denied = denyReason(yield* brokerCall(push("feature-12")))
      assert.include(denied, `the merge label automerge was added to octo/hello#12 at ${shaA}, so scro froze its head branch feature-12`)
      assert.include(denied, "--remove-label automerge")
      yield* TestClock.adjust(freezeSettleMillis)
      assert.strictEqual((yield* brokerCall(push("feature-12"))).decision, "deny")
      assert.strictEqual((yield* brokerCall(push("feature-13"))).decision, "allow")

      w.setPullRequest(pr(12, []))
      assert.strictEqual((yield* brokerCall(push("feature-12"))).decision, "allow")
      const sql = yield* SqlClient.SqlClient
      const rows = yield* sql<{ readonly data: string }>`SELECT data FROM audit WHERE kind = 'branch.unfreeze'`
      assert.include(rows[0]?.data ?? "", `"reason":"label-removed"`)
    }).pipe(Effect.provide(worldLayer(w)))
  })

  it.effect("a gate label the person marks freezes too; safe-to-test and a label on an issue do not", () => {
    const defaults = defaultPolicy(["octo"])
    const policy: Policy = {
      ...defaults,
      gateLabels: [...defaults.gateLabels, "ship-it"],
      mergeLabels: ["ship-it"],
      // Policy-allowed gate labels freeze as approved ones do (D176).
      rules: [...defaults.rules, { action: "label.add", repo: "octo/hello", when: { label: "~GATE_LABEL" }, mode: "allow" }],
    }
    const w = world(policy)
    return Effect.gen(function* () {
      assert.strictEqual((yield* brokerCall(labelOn(12, "ship-it"))).decision, "allow")
      assert.include(denyReason(yield* brokerCall(push("feature-12"))), "the merge label ship-it was added to octo/hello#12")
      assert.strictEqual((yield* brokerCall(labelOn(13, "safe-to-test"))).decision, "allow")
      assert.strictEqual((yield* brokerCall(push("feature-13"))).decision, "allow")
      // Issue 7 is no PR, as GitHub's lookup says: nothing merges, so nothing freezes.
      assert.strictEqual((yield* brokerCall(labelOn(7, "automerge"))).decision, "allow")
      assert.strictEqual((yield* brokerCall(push("feature-13"))).decision, "allow")
    }).pipe(Effect.provide(worldLayer(w)))
  })

  it.effect("an approved @coderabbitai approve freezes the branch until the PR closes, with the same lift", () => {
    const w = world()
    return Effect.gen(function* () {
      // A freeze names when it froze, a safe integer of at least 1 on the relay.
      yield* TestClock.adjust(1000)
      const { browser, phone } = yield* signedIn
      const held = yield* Effect.forkChild(brokerCall(comment("Looks good. @coderabbitai approve")))
      const [id = ""] = yield* pendingApprovals(browser)
      assert.include(
        (yield* freezeFact(browser, id)) ?? "",
        "or you unfreeze it on the Now page, since GitHub does not show the bot's queue, so the head the bot approves is the one shown here",
      )
      assert.strictEqual((yield* approve(browser, phone, id)).status, 200)
      assert.strictEqual((yield* Fiber.join(held)).decision, "allow")

      const denied = denyReason(yield* brokerCall(push("feature-12")))
      assert.include(denied, `the bot command @coderabbitai approve was allowed for octo/hello#12 at ${shaA}, so scro froze its head branch feature-12`)
      assert.include(denied, "The bot merges or approves whatever the branch holds when it runs")
      yield* TestClock.adjust(freezeSettleMillis)
      assert.strictEqual((yield* brokerCall(push("feature-12"))).decision, "deny")

      const [frozen] = (yield* queue(browser)).frozen
      assert.deepStrictEqual([frozen?.command, frozen?.label], ["@coderabbitai approve", null])
      const lifted = yield* liftFreeze(phone, "octo/hello", 12, frozen?.frozenAt ?? 0)
      assert.strictEqual(lifted.status, 200)
      assert.strictEqual((yield* brokerCall(push("feature-12"))).decision, "allow")
    }).pipe(Effect.provide(worldLayer(w)))
  })
})
