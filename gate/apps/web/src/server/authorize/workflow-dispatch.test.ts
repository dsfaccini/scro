import { defaultPolicy, parseIntent, type Policy } from "@scro/core/github"
import { assert, describe, it } from "@effect/vitest"
import { Effect, Fiber, Result, Schema } from "effect"
import {
  type AgentRequest,
  type Answer,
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
import { denyApprovalRoute } from "../approvals/handlers"

const shaB = "b".repeat(40)
const shaC = "c".repeat(40)

const dispatch = (ref: string, inputs?: Record<string, string>): AgentRequest => ({
  method: "POST",
  url: "https://api.github.com/repos/octo/hello/actions/workflows/deploy.yml/dispatches",
  body: JSON.stringify({ ref, ...(inputs === undefined ? {} : { inputs }) }),
})

/** `staging` may ask: a rule names it. */
const stagingNamed: Policy = {
  ...defaultPolicy(["octo"]),
  rules: [
    ...defaultPolicy(["octo"]).rules,
    { action: "workflow.dispatch", repo: "octo/hello", when: { ref: "staging" }, mode: "ask" },
  ],
}

const worldFor = (policy: Policy = defaultPolicy(["octo"])) => {
  const world = new TestWorld(policy)
  world.github.defaultBranches.push({ repo: "octo/hello", branch: "main" })
  world.github = {
    ...world.github,
    refs: [
      { repo: "octo/hello", ref: "refs/heads/main", sha: shaC },
      { repo: "octo/hello", ref: "refs/heads/staging", sha: shaB },
    ],
    comparisons: [
      {
        repo: "octo/hello",
        branch: "main",
        sha: shaB,
        baseSha: shaC,
        status: "ahead",
        aheadBy: 1,
        behindBy: 0,
        commits: [{ sha: shaB, headline: "Point deploys at the new host" }],
        paths: ["package.json", "scripts/deploy.sh"],
        complete: true,
      },
    ],
    checks: [{ repo: "octo/hello", sha: shaB, state: "success", counts: [{ state: "success", count: 1 }] }],
  }
  return world
}

const DenyBody = Schema.fromJsonString(Schema.Struct({ message: Schema.String }))

const messageOf = (answer: Answer) =>
  answer.decision === "deny" ? Schema.decodeUnknownSync(DenyBody)(answer.body).message : assert.fail("expected deny")

/** Opens the approval for `request`, returns its facts, and lets the hold run out. */
const factsOfApproval = (request: AgentRequest) =>
  Effect.gen(function* () {
    const browser = new TestBrowser()
    yield* setUp(browser, newAuthenticator())
    const held = yield* Effect.forkChild(brokerCall(request))
    const [id = ""] = yield* pendingApprovals(browser)
    const intent = Result.getOrThrow(parseIntent((yield* approvalDetail(browser, id)).intent))
    yield* runOutHold()
    yield* Fiber.join(held)
    return intent.facts.map((fact) => [fact.label, fact.value])
  })

describe("workflow dispatch (D178)", () => {
  it.effect("asks for a dispatch on the default branch and says so", () =>
    Effect.gen(function* () {
      assert.deepStrictEqual(yield* factsOfApproval(dispatch("main")), [
        ["Run on main: the default branch", "yes"],
        ["Run on main: workflow file", ".github/workflows/deploy.yml"],
        ["Run on main: inputs", "none: the workflow's defaults"],
        ["Run on main: commit the run uses", shaC],
        ["GitHub operation", "actions/create-workflow-dispatch"],
      ])
    }).pipe(Effect.provide(worldLayer(worldFor()))),
  )

  it.effect("denies a dispatch on a ref no rule names", () =>
    Effect.gen(function* () {
      assert.strictEqual(
        messageOf(yield* brokerCall(dispatch("staging"))),
        "scro: denied workflow.dispatch on octo/hello ref staging workflow deploy.yml: the policy denies it",
      )
    }).pipe(Effect.provide(worldLayer(worldFor()))),
  )

  it.effect("asks for a ref a rule names, showing how it differs from the default branch", () =>
    Effect.gen(function* () {
      assert.deepStrictEqual(yield* factsOfApproval(dispatch("staging")), [
        ["Run on staging: the default branch", "no: the run uses the workflow and the scripts it calls as they are on staging, not on main"],
        ["Run on staging: workflow file", ".github/workflows/deploy.yml"],
        ["Run on staging: inputs", "none: the workflow's defaults"],
        ["Run on staging: commit the run uses", shaB],
        ["Run on staging: main head now", shaC],
        ["Run on staging: commits on staging that main lacks", "1"],
        ["Run on staging: commits on main that staging lacks", "0"],
        ["Run on staging: files that differ from main", "2"],
        ["Run on staging: sensitive paths", "package.json"],
        ["Run on staging: CI at bbbbbbb", "success"],
        ["Run on staging: checks", "1 success"],
        ["GitHub operation", "actions/create-workflow-dispatch"],
      ])
    }).pipe(Effect.provide(worldLayer(worldFor(stagingNamed)))),
  )
})

describe("persona-02 §1: a dispatch's inputs", () => {
  const signedIn = Effect.gen(function* () {
    const browser = new TestBrowser()
    const phone = newAuthenticator()
    yield* setUp(browser, phone)
    return { browser, phone }
  })

  it.effect("are in the intent the passkey signs, one fact per input, with the workflow file", () =>
    Effect.gen(function* () {
      const facts = yield* factsOfApproval(dispatch("main", { dry_run: "true", version: "1.2" }))
      assert.deepStrictEqual(facts, [
        ["Run on main: the default branch", "yes"],
        ["Run on main: workflow file", ".github/workflows/deploy.yml"],
        ["Run on main: input dry_run", "true"],
        ["Run on main: input version", "1.2"],
        ["Run on main: commit the run uses", shaC],
        ["GitHub operation", "actions/create-workflow-dispatch"],
      ])
    }).pipe(Effect.provide(worldLayer(worldFor()))),
  )

  it.effect("tell a standing deny apart: denying dry_run=true leaves dry_run=false to ask", () =>
    Effect.gen(function* () {
      const { browser } = yield* signedIn
      const held = yield* Effect.forkChild(brokerCall(dispatch("main", { dry_run: "true" })))
      const [id = ""] = yield* pendingApprovals(browser)
      assert.strictEqual((yield* browser.post(denyApprovalRoute, "/api/approvals/deny", { approvalId: id, standing: true })).status, 200)
      yield* Fiber.join(held)

      assert.match(denyReason(yield* brokerCall(dispatch("main", { dry_run: "true" }))), /^scro: the person denied/)
      const other = yield* Effect.forkChild(brokerCall(dispatch("main", { dry_run: "false" })))
      const [again = ""] = yield* pendingApprovals(browser)
      assert.notStrictEqual(again, id)
      yield* runOutHold()
      assert.match(denyReason(yield* Fiber.join(other)), /is waiting for approval/)
    }).pipe(Effect.provide(worldLayer(worldFor()))),
  )

  it.effect("workflow.dispatch refuses timed grants (grantCap none); approving once does not let another dispatch through", () =>
    Effect.gen(function* () {
      const { browser, phone } = yield* signedIn
      const held = yield* Effect.forkChild(brokerCall(dispatch("main", { dry_run: "true" })))
      const [id = ""] = yield* pendingApprovals(browser)
      assert.strictEqual((yield* approve(browser, phone, id, { minutes: 15, uses: 3 })).status, 409)
      assert.strictEqual((yield* approve(browser, phone, id)).status, 200)
      assert.strictEqual((yield* Fiber.join(held)).decision, "allow")

      const other = yield* Effect.forkChild(brokerCall(dispatch("main", { dry_run: "false" })))
      yield* pendingApprovals(browser)
      assert.strictEqual((yield* queue(browser)).agents.flatMap((a) => a.approvals).length, 1)
      yield* runOutHold()
      assert.match(denyReason(yield* Fiber.join(other)), /is waiting for approval/)
    }).pipe(Effect.provide(worldLayer(worldFor()))),
  )
})
