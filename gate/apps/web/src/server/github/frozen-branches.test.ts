import { agentPaths, CanAnswer, defaultPolicy, parseIntent, type Policy, ResolverError, UnfreezeRequested } from "@scro/core/github"
import { assert, describe, it } from "@effect/vitest"
import { Clock, Effect, Fiber, Result, Schema } from "effect"
import { SqlClient } from "effect/sql"
import { TestClock } from "effect/testing"
import { TestAgent } from "../../../test/agent"
import {
  type AgentRequest,
  approvalDetail,
  approve,
  brokerCall,
  denyReason,
  newAuthenticator,
  ntfyUrl,
  pendingApprovals,
  queue,
  setUp,
  TestBrowser,
  TestWorld,
  worldLayer,
} from "../../../test/harness"
import { freezeSettleMillis } from "./frozen-branches"

const shaA = "a".repeat(40)
const shaB = "b".repeat(40)
const shaC = "c".repeat(40)
const api = "https://api.github.com/repos/octo/hello"

/** Policy version with auto-merge allowed on octo/hello, so no approval is needed. */
const autoMergeAllowed: Policy = {
  ...defaultPolicy(["octo"]),
  rules: [...defaultPolicy(["octo"]).rules, { action: "pr.auto_merge", repo: "octo/hello", mode: "allow" }],
}

/** PR 12 (`feature-12` into main) with auto-merge on once enabled, and PR 13 stacked on `feature-12`. */
const worldFor = (policy: Policy = autoMergeAllowed) => {
  const world = new TestWorld(policy)
  world.github.defaultBranches.push({ repo: "octo/hello", branch: "main" })
  world.setPullRequest({ repo: "octo/hello", number: 12, base: "main", headSha: shaA, title: "Add sizes", labels: [] })
  world.setPullRequest({ repo: "octo/hello", number: 13, base: "feature-12", headSha: shaB, title: "Stack", labels: [] })
  world.setAutoMerge({
    repo: "octo/hello",
    number: 12,
    state: "open",
    autoMerge: true,
    headRepo: "octo/hello",
    headBranch: "feature-12",
  })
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

const pkt = (line: string) => `${(Buffer.byteLength(line) + 4).toString(16).padStart(4, "0")}${line}`

const gitPush = (branch: string): AgentRequest => ({
  method: "POST",
  url: "https://github.com/octo/hello.git/git-receive-pack",
  headers: { "content-type": "application/x-git-receive-pack-request", "user-agent": "git/2.47.0" },
  body: `${pkt(`${shaA} ${shaC} refs/heads/${branch}\0 report-status side-band-64k object-format=sha1\n`)}0000PACK`,
})

/** Every transport that moves `feature-12`, PR 12's head branch. */
const movesOfFeature12: ReadonlyArray<readonly [string, AgentRequest]> = [
  ["contents API", contentsPush("feature-12")],
  ["contents API, other case", contentsPush("Feature-12")],
  ["refs API", { method: "PATCH", url: `${api}/git/refs/heads/feature-12`, body: JSON.stringify({ sha: shaC, force: true }) }],
  ["git push", gitPush("feature-12")],
  ["branch delete", { method: "DELETE", url: `${api}/git/refs/heads/feature-12` }],
  ["update branch", { method: "PUT", url: `${api}/pulls/12/update-branch`, body: "{}" }],
  ["merge into it", { method: "PUT", url: `${api}/pulls/13/merge`, body: JSON.stringify({ sha: shaB }) }],
]

const AuditData = Schema.fromJsonString(Schema.Record(Schema.String, Schema.Unknown))

const auditOf = (prefix: string) =>
  Effect.gen(function* () {
    const sql = yield* SqlClient.SqlClient
    const rows = yield* sql<{ readonly kind: string; readonly data: string }>`
      SELECT kind, data FROM audit WHERE kind LIKE ${`${prefix}%`} ORDER BY id`
    return rows.map((row) => [row.kind, Schema.decodeUnknownSync(AuditData)(row.data)] as const)
  }).pipe(Effect.orDie)

const frozenLine = `auto-merge was allowed for octo/hello#12 at ${shaA}, so scro froze its head branch feature-12`

describe("frozen branches (D176)", () => {
  it.effect("an auto-merge the policy allows freezes the head branch against every transport that moves it", () =>
    Effect.gen(function* () {
      assert.strictEqual((yield* brokerCall(autoMerge)).decision, "allow")
      for (const [name, request] of movesOfFeature12) {
        const answer = yield* brokerCall(request)
        // A git push is rejected with status 200, which git prints as the ref's rejection (D187).
        assert.strictEqual(answer.decision === "deny" ? answer.status : 0, name === "git push" ? 200 : 403, name)
        const message = denyReason(answer)
        assert.include(message, frozenLine, name)
        assert.include(message, "gh pr merge 12 --repo octo/hello --disable-auto", name)
      }
      assert.strictEqual((yield* brokerCall(contentsPush("feature-99"))).decision, "allow")
      assert.deepStrictEqual(yield* auditOf("branch."), [
        ["branch.freeze", { branch: "feature-12", headSha: shaA, pr: 12, prRepo: "octo/hello", repo: "octo/hello" }],
      ])

      const dryRun = yield* new TestAgent("laptop")
        .post(agentPaths.can, { _tag: "Action", action: "git.push", targets: { repo: "octo/hello", branch: "feature-12" } })
        .pipe(Effect.flatMap((reply) => Schema.decodeUnknownEffect(CanAnswer)(reply.body)), Effect.orDie)
      assert.deepStrictEqual([dryRun.mode, dryRun.decidedBy], ["deny", "freeze"])
      assert.include(dryRun.message, frozenLine)
    }).pipe(Effect.provide(worldLayer(worldFor()))),
  )

  it.effect("a freeze ends when GitHub shows the PR merged, or auto-merge off once the freeze settled", () => {
    const world = worldFor()
    const set = (state: "open" | "merged", autoMerge: boolean) =>
      world.setAutoMerge({ repo: "octo/hello", number: 12, state, autoMerge, headRepo: "octo/hello", headBranch: "feature-12" })
    return Effect.gen(function* () {
      assert.strictEqual((yield* brokerCall(autoMerge)).decision, "allow")
      set("open", false)
      // The enable request may not have reached GitHub yet.
      assert.include(denyReason(yield* brokerCall(contentsPush("feature-12"))), frozenLine)
      yield* TestClock.adjust(freezeSettleMillis)
      assert.strictEqual((yield* brokerCall(contentsPush("feature-12"))).decision, "allow")

      set("open", true)
      assert.strictEqual((yield* brokerCall(autoMerge)).decision, "allow")
      assert.include(denyReason(yield* brokerCall(gitPush("feature-12"))), frozenLine)
      set("merged", false)
      assert.strictEqual((yield* brokerCall(gitPush("feature-12"))).decision, "allow")

      assert.deepStrictEqual(
        (yield* auditOf("branch.")).map(([kind, data]) => [kind, data["reason"]]),
        [
          ["branch.freeze", undefined],
          ["branch.unfreeze", "auto-merge-off"],
          ["branch.freeze", undefined],
          ["branch.unfreeze", "merged"],
        ],
      )
    }).pipe(Effect.provide(worldLayer(world)))
  })

  it.effect("an approved auto-merge freezes the branch, and the approval page says it will", () =>
    Effect.gen(function* () {
      const browser = new TestBrowser()
      const phone = newAuthenticator()
      yield* setUp(browser, phone)
      const held = yield* Effect.forkChild(brokerCall(autoMerge))
      const [id = ""] = yield* pendingApprovals(browser)
      const intent = Result.getOrThrow(parseIntent((yield* approvalDetail(browser, id)).intent))
      const freeze = intent.facts.find((fact) => fact.key === "pr:octo/hello#12:freeze")
      assert.strictEqual(freeze?.label, "When you approve")
      assert.include(freeze?.value ?? "", "scro freezes branch feature-12: every push to it is denied until PR #12 merges or closes")
      assert.strictEqual((yield* approve(browser, phone, id)).status, 200)
      assert.strictEqual((yield* Fiber.join(held)).decision, "allow")
      assert.include(denyReason(yield* brokerCall(contentsPush("feature-12"))), frozenLine)
    }).pipe(Effect.provide(worldLayer(worldFor(defaultPolicy(["octo"]))))),
  )

  it.effect("denies an auto-merge whose head branch scro cannot look up, and freezes nothing", () => {
    const world = worldFor()
    world.github.autoMerges = []
    return Effect.gen(function* () {
      const message = denyReason(yield* brokerCall(autoMerge))
      assert.match(message, /^scro: denied pr\.auto_merge on octo\/hello#12 base main: it could not look up the PR's head branch/)
      assert.strictEqual((yield* brokerCall(contentsPush("feature-12"))).decision, "allow")
    }).pipe(Effect.provide(worldLayer(world)))
  })

  it.effect("keeps a freeze it cannot confirm and returns a generic denial", () => {
    const world = worldFor()
    return Effect.gen(function* () {
      assert.strictEqual((yield* brokerCall(autoMerge)).decision, "allow")
      world.github.autoMerges = []
      yield* TestClock.adjust(freezeSettleMillis)
      const unreadable = denyReason(yield* brokerCall(contentsPush("feature-12")))
      assert.strictEqual(unreadable, "scro: this action is blocked by a branch freeze. Ask the person to check the freeze.")
      // Auto-merge off and the merge queue unreadable, as when the vaulted token's GraphQL quota is spent: the freeze stays.
      world.setAutoMerge({ repo: "octo/hello", number: 12, state: "open", autoMerge: false, headRepo: "octo/hello", headBranch: "feature-12" })
      const now = yield* Clock.currentTimeMillis
      world.failing.set(
        "pullRequestInMergeQueue",
        new ResolverError({ lookup: "pullRequestInMergeQueue", key: "octo/hello#12", reason: "unavailable", detail: "GitHub's GraphQL rate limit for the vaulted token is spent", retryAt: now + 30_000 }),
      )
      assert.strictEqual(denyReason(yield* brokerCall(contentsPush("feature-12"))), unreadable)
      assert.deepStrictEqual((yield* auditOf("branch.")).map(([kind]) => kind), ["branch.freeze"])
    }).pipe(Effect.provide(worldLayer(world)))
  })

  it.effect("C225: a PR in GitHub's merge queue keeps its freeze, and the deny and the person's list name the queue and its way out", () => {
    const world = worldFor()
    return Effect.gen(function* () {
      const browser = new TestBrowser()
      yield* setUp(browser, newAuthenticator())
      assert.strictEqual((yield* brokerCall(autoMerge)).decision, "allow")
      // GitHub took the PR into the queue: auto-merge reads off, the queue holds it.
      world.setAutoMerge({ repo: "octo/hello", number: 12, state: "open", autoMerge: false, headRepo: "octo/hello", headBranch: "feature-12" })
      world.github.mergeQueue = [{ repo: "octo/hello", number: 12 }]
      yield* TestClock.adjust(freezeSettleMillis)
      const message = denyReason(yield* brokerCall(gitPush("feature-12")))
      assert.include(message, "auto-merge was allowed for octo/hello#12 at " + shaA + ", and octo/hello#12 is in GitHub's merge queue, so scro froze its head branch feature-12")
      assert.include(message, "leaves the merge queue (Remove from queue on the PR's page, or the GraphQL mutation dequeuePullRequest; turning auto-merge off does not take it out)")
      assert.notInclude(message, "--disable-auto")
      assert.deepStrictEqual(
        (yield* queue(browser)).frozen.map((f) => [f.branch, f.mergeQueue]),
        [["feature-12", true]],
      )
      // Out of the queue, the freeze ends at the next check.
      world.github.mergeQueue = []
      assert.strictEqual((yield* brokerCall(contentsPush("feature-12"))).decision, "allow")
      assert.deepStrictEqual((yield* queue(browser)).frozen, [])
    }).pipe(Effect.provide(worldLayer(world)))
  })

  it.effect("C225: a merge label's freeze reads the PR's labels from the REST answer, and asks GraphQL nothing", () => {
    const world = worldFor({
      ...autoMergeAllowed,
      gateLabels: [...autoMergeAllowed.gateLabels, "ship-it"],
      mergeLabels: ["ship-it"],
      rules: [...autoMergeAllowed.rules, { action: "label.add", repo: "octo/hello", when: { label: "~GATE_LABEL" }, mode: "allow" }],
    })
    world.failing.set("pullRequestInMergeQueue", new ResolverError({ lookup: "pullRequestInMergeQueue", key: "octo/hello#12", reason: "unavailable" }))
    const label = (labels: ReadonlyArray<string>) =>
      world.setAutoMerge({ repo: "octo/hello", number: 12, state: "open", autoMerge: false, headRepo: "octo/hello", headBranch: "feature-12", labels })
    return Effect.gen(function* () {
      label([])
      const added = yield* brokerCall({ method: "POST", url: `${api}/issues/12/labels`, body: JSON.stringify({ labels: ["ship-it"] }) })
      assert.strictEqual(added.decision, "allow")
      label(["Ship-It"])
      yield* TestClock.adjust(freezeSettleMillis)
      assert.include(denyReason(yield* brokerCall(contentsPush("feature-12"))), "the merge label ship-it was added to octo/hello#12")
      label([])
      assert.strictEqual((yield* brokerCall(contentsPush("feature-12"))).decision, "allow")
    }).pipe(Effect.provide(worldLayer(world)))
  })

  it.effect("C229: an agent asks the person to unfreeze; the first ask notifies with the vault page's Unfreeze, a later one does not, and the Now page names who asked", () => {
    const world = worldFor()
    return Effect.gen(function* () {
      const browser = new TestBrowser()
      yield* setUp(browser, newAuthenticator())
      const laptop = new TestAgent("laptop")
      const ask = (agent: TestAgent, body: unknown) => agent.post(agentPaths.unfreezeRequests, body)
      const asked = (reply: { readonly body: unknown }) => Schema.decodeUnknownSync(UnfreezeRequested)(reply.body)
      const ntfys = () => world.sent.filter((r) => r.url === ntfyUrl)
      assert.strictEqual((yield* ask(laptop, { repo: "octo/hello", pr: 12 })).status, 404)
      assert.strictEqual((yield* ask(laptop, { repo: "Octo/Hello", pr: 12 })).status, 400)

      assert.strictEqual((yield* brokerCall(autoMerge)).decision, "allow")
      assert.include(denyReason(yield* brokerCall(contentsPush("feature-12"))), "or when the person unfreezes it, which scro branch unfreeze octo/hello#12 asks them to.")
      const [frozen] = (yield* queue(browser)).frozen
      assert.strictEqual(frozen?.unfreezeAskedBy, null)
      const sent = ntfys().length
      const first = yield* ask(laptop, { repo: "octo/hello", pr: 12 })
      assert.strictEqual(first.status, 201)
      assert.strictEqual(asked(first).message, "scro: asked the person to unfreeze feature-12 in octo/hello; they got a notification. Push again once they unfreeze it.")
      const [notice, ...more] = ntfys().slice(sent)
      assert.deepStrictEqual(more, [])
      assert.strictEqual(notice?.headers["title"], "scro: unfreeze feature-12?")
      assert.strictEqual(notice?.headers["click"], `https://vault.example/#unfreeze=octo/hello/12/${frozen?.frozenAt}&return=/approvals`)
      assert.strictEqual(notice?.body, "machine laptop asks you to unfreeze feature-12 in octo/hello, frozen for octo/hello#12")
      assert.deepStrictEqual((yield* queue(browser)).frozen.map((f) => f.unfreezeAskedBy), ["laptop"])

      // Another agent's ask notifies no one again, and says who asked.
      const again = yield* ask(new TestAgent("ci-bot"), { repo: "octo/hello", pr: 12 })
      assert.strictEqual(again.status, 200)
      assert.match(asked(again).message, /^scro: machine laptop asked the person to unfreeze feature-12 in octo\/hello at \d\d:\d\d UTC/)
      assert.strictEqual(ntfys().length, sent + 1)
      assert.deepStrictEqual((yield* auditOf("branch.unfreeze_ask")).map(([kind, data]) => [kind, data["branch"]]), [["branch.unfreeze_ask", "feature-12"]])

      // A new freeze of the PR is asked about afresh.
      yield* TestClock.adjust(60_000)
      assert.strictEqual((yield* brokerCall(autoMerge)).decision, "allow")
      assert.deepStrictEqual((yield* queue(browser)).frozen.map((f) => f.unfreezeAskedBy), [null])
      assert.strictEqual((yield* ask(laptop, { repo: "octo/hello", pr: 12 })).status, 201)

      // A freeze GitHub shows over ends at the ask, which notifies no one.
      world.setAutoMerge({ repo: "octo/hello", number: 12, state: "closed", autoMerge: false, headRepo: "octo/hello", headBranch: "feature-12" })
      assert.strictEqual((yield* ask(new TestAgent("ci-bot"), { repo: "octo/hello", pr: 12 })).status, 200)
      assert.strictEqual((yield* brokerCall(contentsPush("feature-12"))).decision, "allow")
      assert.strictEqual((yield* ask(laptop, { repo: "octo/hello", pr: 12 })).status, 404)
      assert.strictEqual(ntfys().length, sent + 2)
    }).pipe(Effect.provide(worldLayer(world)))
  })
})
