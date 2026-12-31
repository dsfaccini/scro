// approval-options §6.1–§6.6: the approval page's three options, the stored choice and the "Stop asking" draft.
import { assert, describe, it } from "@effect/vitest"
import { defaultPolicy } from "@scro/core/github"
import { Effect, Fiber, Result, Schema } from "effect"
import { StopAskingReply } from "../../lib/approval-api"
import {
  type AgentRequest,
  approvalDetail,
  approve,
  begin,
  brokerCall,
  newAuthenticator,
  pendingApprovals,
  runOutHold,
  setUp,
  signDraft,
  signPolicy,
  TestBrowser,
  TestWorld,
  worldLayer,
} from "../../../test/harness"
import { chooseRoute, stopAskingRoute } from "./handlers"

const shaA = "a".repeat(40)
const zero = "0".repeat(40)

const merge: AgentRequest = {
  method: "PUT",
  url: "https://api.github.com/repos/octo/hello/pulls/12/merge",
  body: JSON.stringify({ sha: shaA, merge_method: "squash" }),
}

const pkt = (line: string) => `${(Buffer.byteLength(line) + 4).toString(16).padStart(4, "0")}${line}`

/** `git push` of a new branch `branch` to `repo`, as git sends it through the proxy process. */
const newBranchPush = (repo: string, branch: string): AgentRequest => ({
  method: "POST",
  url: `https://github.com/${repo}.git/git-receive-pack`,
  headers: { "content-type": "application/x-git-receive-pack-request", "user-agent": "git/2.47.0" },
  body: `${pkt(`${zero} ${shaA} refs/heads/${branch}\0 report-status side-band-64k object-format=sha1\n`)}0000PACK`,
})

const world = () => {
  const w = new TestWorld("signed")
  w.setPullRequest({ repo: "octo/hello", number: 12, base: "main", headSha: shaA, title: "Fix typo", labels: [] })
  w.github.defaultBranches.push({ repo: "octo/hello", branch: "main" }, { repo: "ada/hello", branch: "main" }, { repo: "bob/lib", branch: "main" })
  // A default-branch push asks only for a commit GitHub has, whose changes the page can show;
  // a push grant is offered on, and covers, only a push whose comparison shows no sensitive path.
  w.github = {
    ...w.github,
    commits: [{ repo: "ada/hello", sha: shaA }],
    comparisons: [
      { repo: "ada/hello", branch: "fix-typo", sha: shaA, baseSha: shaA, status: "ahead", aheadBy: 1, behindBy: 0, commits: [], paths: ["README.md"], complete: true },
      { repo: "ada/hello", branch: "docs", sha: shaA, baseSha: shaA, status: "ahead", aheadBy: 1, behindBy: 0, commits: [], paths: ["README.md"], complete: true },
      { repo: "ada/hello", branch: "release/1", sha: shaA, baseSha: shaA, status: "ahead", aheadBy: 1, behindBy: 0, commits: [], paths: ["README.md"], complete: true },
    ],
  }
  return w
}

const signedIn = Effect.gen(function* () {
  const browser = new TestBrowser()
  const phone = newAuthenticator()
  yield* setUp(browser, phone)
  assert.strictEqual((yield* signPolicy(browser, phone, { base: null, policy: defaultPolicy(["octo"]), confirmLoosening: true })).status, 200)
  return { browser, phone }
})

describe("approval-options: the options of a merge", () => {
  it.effect("only this merge, merges into main for a while, and a high-impact Stop asking for this repo or the owner", () =>
    Effect.gen(function* () {
      const { browser } = yield* signedIn
      const held = yield* Effect.forkChild(brokerCall(merge))
      const [id = ""] = yield* pendingApprovals(browser)
      const { options } = yield* approvalDetail(browser, id)
      assert.strictEqual(options?.once, "This merge only")
      assert.strictEqual(options?.forAWhile?.label, "Merges into main")
      assert.deepStrictEqual(options?.forAWhile?.durations, [240, 15, 60, 480, 1440])
      assert.deepStrictEqual(options?.forAWhile?.widths.map((w) => [w.key, w.reach, w.stillAsks]), [
        ["anyPr", "merge any PR into main of octo/hello", ["PRs that change CI, build or dependency files", "PRs from forks"]],
      ])
      assert.strictEqual(options?.stopAsking?.label, "Merges into main, from now on")
      assert.strictEqual(
        options?.stopAsking?.reaches[0]?.sentence,
        "Changes your policy: every agent, not only laptop, may merge PRs into main of octo/hello until you change it back. Still asks: PRs from forks, PRs that change CI, build or dependency files.",
      )
      assert.deepStrictEqual(options?.stopAsking?.reaches.map((r) => [r.reach, r.chip, r.highImpact]), [
        ["repo", "octo/hello", true],
        ["owner", "all of octo", true],
      ])
      yield* runOutHold()
      yield* Fiber.join(held)
    }).pipe(Effect.provide(worldLayer(world()))),
  )

  it.effect("the choice rides the session to the vault page's offer as chosen; a choice the offer lacks is refused", () =>
    Effect.gen(function* () {
      const { browser, phone } = yield* signedIn
      const held = yield* Effect.forkChild(brokerCall(merge))
      const [id = ""] = yield* pendingApprovals(browser)
      const refused = yield* browser.post(chooseRoute, "/api/approvals/choose", { approvalId: id, chosen: { width: "wholeRepo", minutes: 60 } })
      assert.strictEqual(refused.status, 409)
      // An older version's page still open on the phone: a clear refusal, never another grant.
      const removed = yield* browser.post(chooseRoute, "/api/approvals/choose", { approvalId: id, chosen: { width: "anyPrAndSensitive", minutes: 60 } })
      assert.strictEqual(removed.status, 409)
      assert.isNull(Result.getOrThrow(yield* begin("approval.begin", { approval_id: id })).model.grant?.chosen ?? null)
      const over = yield* browser.post(chooseRoute, "/api/approvals/choose", { approvalId: id, chosen: { width: "anyPr", minutes: 1441 } })
      assert.strictEqual(over.status, 409)
      const chosen = { width: "anyPr", minutes: 240 }
      assert.strictEqual((yield* browser.post(chooseRoute, "/api/approvals/choose", { approvalId: id, chosen })).status, 200)
      const begun = yield* begin("approval.begin", { approval_id: id })
      assert.deepStrictEqual(Result.getOrThrow(begun).model.grant?.chosen, chosen)
      assert.strictEqual((yield* approve(browser, phone, id, { minutes: 240, uses: 100, width: "anyPr" })).status, 200)
      assert.strictEqual((yield* Fiber.join(held)).decision, "allow")
      const decided = yield* approvalDetail(browser, id)
      assert.match(decided.grant?.text ?? "", /pr\.merge in octo\/hello/)
      assert.isNull(decided.options)
    }).pipe(Effect.provide(worldLayer(world()))),
  )

  it.effect("Stop asking saves a high-impact draft with its loosening lines; signing it settles the merge", () =>
    Effect.gen(function* () {
      const { browser, phone } = yield* signedIn
      const held = yield* Effect.forkChild(brokerCall(merge))
      const [id = ""] = yield* pendingApprovals(browser)
      const reply = yield* browser.post(stopAskingRoute, "/api/approvals/stop-asking", { approvalId: id, reach: "repo" })
      assert.strictEqual(reply.status, 200)
      const review = Schema.decodeUnknownSync(StopAskingReply)(reply.body)
      assert.isTrue(review.highImpact)
      assert.strictEqual(review.version, 2)
      assert.isAbove(review.loosening.length, 0)
      assert.strictEqual((yield* signDraft(phone, reply, true)).status, 200)
      assert.strictEqual((yield* Fiber.join(held)).decision, "allow")
      const settled = yield* approvalDetail(browser, id)
      assert.strictEqual(settled.status, "settled")
      assert.strictEqual(settled.settledBy, "your policy now allows it")
    }).pipe(Effect.provide(worldLayer(world()))),
  )
})

describe("owner addition 2: a push outside the listed owners", () => {
  it.effect("offers Stop asking for pushes outside your owners, which an agent could propose, and no List the owner", () =>
    Effect.gen(function* () {
      const { browser, phone } = yield* signedIn
      const held = yield* Effect.forkChild(brokerCall(newBranchPush("ada/hello", "fix-typo")))
      const [id = ""] = yield* pendingApprovals(browser)
      const { options } = yield* approvalDetail(browser, id)
      assert.strictEqual(options?.stopAsking?.label, "Pushes outside your owners, from now on")
      assert.deepStrictEqual(options?.stopAsking?.reaches.map((r) => [r.reach, r.highImpact]), [["outsideOwners", false]])
      const reply = yield* browser.post(stopAskingRoute, "/api/approvals/stop-asking", { approvalId: id, reach: "outsideOwners" })
      assert.isFalse(Schema.decodeUnknownSync(StopAskingReply)(reply.body).highImpact)
      assert.strictEqual((yield* signDraft(phone, reply, true)).status, 200)
      assert.strictEqual((yield* Fiber.join(held)).decision, "allow")
      // Another contributor's fork: no ask. Its default branch still asks.
      assert.strictEqual((yield* brokerCall(newBranchPush("bob/lib", "patch-1"))).decision, "allow")
      const toMain = yield* Effect.forkChild(brokerCall(newBranchPush("ada/hello", "main")))
      yield* runOutHold()
      assert.strictEqual((yield* Fiber.join(toMain)).decision, "deny")
    }).pipe(Effect.provide(worldLayer(world()))),
  )

  it.effect("C214: Any branch signs a grant that covers the fork's other branches, never its default branch or release/*", () =>
    Effect.gen(function* () {
      const { browser, phone } = yield* signedIn
      const held = yield* Effect.forkChild(brokerCall(newBranchPush("ada/hello", "fix-typo")))
      const [id = ""] = yield* pendingApprovals(browser)
      const { options } = yield* approvalDetail(browser, id)
      assert.strictEqual(options?.forAWhile?.label, "Pushes to fix-typo")
      assert.deepStrictEqual(options?.forAWhile?.widths.map((w) => [w.key, w.chip, w.stillAsks]), [
        ["exact", "This branch", ["force pushes", "pushes that change CI, build or dependency files"]],
        ["wholeRepo", "Any branch", ["force pushes", "pushes that change CI, build or dependency files"]],
      ])
      const chosen = { width: "wholeRepo", minutes: 240 }
      assert.strictEqual((yield* browser.post(chooseRoute, "/api/approvals/choose", { approvalId: id, chosen })).status, 200)
      assert.strictEqual((yield* approve(browser, phone, id, { minutes: 240, uses: 250, width: "wholeRepo" })).status, 200)
      assert.strictEqual((yield* Fiber.join(held)).decision, "allow")
      assert.match(
        (yield* approvalDetail(browser, id)).grant?.text ?? "",
        /git\.push on anything in ada\/hello; still asks: force pushes, pushes that change CI, build or dependency files/,
      )
      assert.strictEqual((yield* brokerCall(newBranchPush("ada/hello", "docs"))).decision, "allow")
      const toMain = yield* Effect.forkChild(brokerCall(newBranchPush("ada/hello", "main")))
      yield* runOutHold()
      assert.strictEqual((yield* Fiber.join(toMain)).decision, "deny")
      const toRelease = yield* Effect.forkChild(brokerCall(newBranchPush("ada/hello", "release/1")))
      yield* runOutHold()
      assert.strictEqual((yield* Fiber.join(toRelease)).decision, "deny")
    }).pipe(Effect.provide(worldLayer(world()))),
  )
})
