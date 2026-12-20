import { assert, describe, it } from "@effect/vitest"
import { defaultPolicy } from "@scro/core/github"
import { Clock, Effect, Fiber } from "effect"
import { TestClock } from "effect/testing"
import {
  type AgentRequest,
  approvalDetail,
  approve,
  brokerCall,
  decode,
  denyReason,
  holding,
  newAuthenticator,
  nowRead,
  pendingApprovals,
  proxyBlocks,
  queue,
  runOutHold,
  setUp,
  TestBrowser,
  TestWorld,
  worldLayer,
} from "../../test/harness"
import { ActivityReply, AuditReply } from "../lib/activity-api"
import { auditText, getActivity, listAudit, revokeGrant } from "./activity"
import { askAgainRoute, denyApprovalRoute, endApprovalRoute } from "./approvals/handlers"

const shaA = "a".repeat(40)

const merge = (pr = 12): AgentRequest => ({
  method: "PUT",
  url: `https://api.github.com/repos/octo/hello/pulls/${pr}/merge`,
  body: JSON.stringify({ sha: shaA }),
})

const label = (issue: number, name: string, agentId = "laptop"): AgentRequest => ({
  method: "POST",
  url: `https://api.github.com/repos/octo/hello/issues/${issue}/labels`,
  body: JSON.stringify({ labels: [name] }),
  agentId,
})

/** The defaults, and a rule of the person's that asks before `needs-*` labels, which may get any grant (spar-10 §2). */
const world = () => {
  const defaults = defaultPolicy(["octo"])
  const w = new TestWorld({
    ...defaults,
    rules: [...defaults.rules, { action: "label.add", repo: "octo/hello", when: { label: "needs-*" }, mode: "ask" }],
  })
  for (const number of [12, 13, 14]) {
    w.setPullRequest({ repo: "octo/hello", number, base: "main", headSha: shaA, title: `Fix typo ${number}`, labels: [] })
  }
  return w
}

const signedIn = Effect.gen(function* () {
  const browser = new TestBrowser()
  const phone = newAuthenticator()
  assert.strictEqual((yield* setUp(browser, phone)).status, 200)
  return { browser, phone }
})

const activity = (browser: TestBrowser) => browser.get(getActivity, "/api/activity").pipe(Effect.flatMap(decode(ActivityReply)))

const audit = (browser: TestBrowser, query: string) =>
  browser.get(listAudit, `/api/audit?${query}`).pipe(Effect.flatMap(decode(AuditReply)))

/** A request that waits out the hold, so its approval stays pending with no call on it. */
const askedAndLeft = (request: AgentRequest, browser: TestBrowser, known: ReadonlyArray<string> = []) =>
  Effect.gen(function* () {
    const held = yield* Effect.forkChild(brokerCall(request))
    yield* holding(1)
    const ids = yield* pendingApprovals(browser)
    yield* runOutHold()
    yield* Fiber.join(held)
    const id = ids.find((x) => !known.includes(x))
    return id === undefined ? yield* Effect.die("no new approval") : id
  })

describe("activity page API", () => {
  it.effect("needs a session", () =>
    Effect.gen(function* () {
      const browser = new TestBrowser()
      assert.strictEqual((yield* browser.get(getActivity, "/api/activity")).status, 401)
      assert.strictEqual((yield* browser.get(listAudit, "/api/audit?show=all")).status, 401)
      assert.strictEqual((yield* browser.post(revokeGrant, "/api/grants/revoke", { grantId: "gr_x" })).status, 401)
    }).pipe(Effect.provide(worldLayer(world()))),
  )

  it.effect("Now lists a grant in force with its uses, End with the session makes the agent ask again, and History says it ended", () =>
    Effect.gen(function* () {
      const { browser, phone } = yield* signedIn
      const held = yield* Effect.forkChild(brokerCall(label(12, "needs-design")))
      const [id = ""] = yield* pendingApprovals(browser)
      const start = yield* Clock.currentTimeMillis
      assert.strictEqual((yield* approve(browser, phone, id, { minutes: 15, uses: 5, wholeRepo: true })).status, 200)
      assert.strictEqual((yield* Fiber.join(held)).decision, "allow")
      assert.strictEqual((yield* brokerCall(label(13, "needs-design"))).decision, "allow")

      const [grant] = (yield* nowRead(browser)).allowed
      if (grant === undefined) return assert.fail("no grant in force")
      assert.deepStrictEqual(
        [grant.kind, grant.approvalId, grant.agentId, grant.action, grant.reach, grant.used, grant.uses, grant.until],
        ["until", id, "laptop", "label.add", "do label.add on anything in octo/hello", 1, 5, start + 15 * 60_000],
      )

      assert.strictEqual((yield* browser.post(revokeGrant, "/api/grants/revoke", { grantId: grant.id })).status, 200)
      assert.deepStrictEqual((yield* nowRead(browser)).allowed, [])
      assert.deepStrictEqual(
        (yield* activity(browser)).ended.map((e) => [e.id, e.ended, e.reach]),
        [[grant.id, "person", "do label.add on anything in octo/hello"]],
      )
      assert.strictEqual((yield* browser.post(revokeGrant, "/api/grants/revoke", { grantId: grant.id })).status, 409)
      const after = yield* Effect.forkChild(brokerCall(label(14, "needs-design")))
      yield* holding(1)
      yield* runOutHold()
      assert.strictEqual((yield* Fiber.join(after)).decision, "deny")

      const grants = yield* audit(browser, "show=grants")
      assert.deepStrictEqual(
        grants.entries.map((e) => e.kind),
        ["grant.revoke", "grant.use", "grant.create"],
      )
      assert.include(grants.entries[0]?.text ?? "", `you ended ${grant.id}`)
      assert.include(grants.entries[2]?.text ?? "", `you granted "label.add on anything in octo/hello", for 15 min or 5 uses`)
    }).pipe(Effect.provide(worldLayer(world()))),
  )

  it.effect("a grant that ran out of time leaves Now, and History says it ran out", () =>
    Effect.gen(function* () {
      const { browser, phone } = yield* signedIn
      const held = yield* Effect.forkChild(brokerCall(label(12, "needs-design")))
      const [id = ""] = yield* pendingApprovals(browser)
      yield* approve(browser, phone, id, { minutes: 15, uses: 1 })
      yield* Fiber.join(held)
      assert.lengthOf((yield* nowRead(browser)).allowed, 1)
      assert.deepStrictEqual((yield* activity(browser)).ended, [])
      yield* TestClock.adjust(15 * 60_000)
      assert.deepStrictEqual((yield* nowRead(browser)).allowed, [])
      assert.deepStrictEqual((yield* activity(browser)).ended.map((e) => e.ended), ["ran-out"])
    }).pipe(Effect.provide(worldLayer(world()))),
  )

  it.effect("C226: End on an approved request the agent has not sent makes its next try ask, and History says it ended", () =>
    Effect.gen(function* () {
      const { browser, phone } = yield* signedIn
      const lateId = yield* askedAndLeft(merge(14), browser)
      yield* approve(browser, phone, lateId)
      const [once] = (yield* nowRead(browser)).allowed
      assert.deepStrictEqual([once?.kind, once?.id, once?.reach], ["once", lateId, "merge #14 of octo/hello"])
      assert.strictEqual((yield* browser.post(endApprovalRoute, "/api/approvals/end", { approvalId: lateId })).status, 200)
      assert.strictEqual((yield* browser.post(endApprovalRoute, "/api/approvals/end", { approvalId: lateId })).status, 409)
      assert.deepStrictEqual((yield* nowRead(browser)).allowed, [])
      const history = new Map((yield* activity(browser)).history.map((h) => [h.id, h.outcome]))
      assert.strictEqual(history.get(lateId), "approved-ended")
      // The retry no longer rides the approval: it asks again.
      const again = yield* Effect.forkChild(brokerCall(merge(14)))
      yield* holding(1)
      assert.lengthOf(yield* pendingApprovals(browser), 1)
      yield* runOutHold()
      assert.strictEqual((yield* Fiber.join(again)).decision, "deny")
    }).pipe(Effect.provide(worldLayer(world()))),
  )

  it.effect("C226: a deny that stands for an hour is under Blocked for now, and Ask me again makes the next try ask", () =>
    Effect.gen(function* () {
      const { browser } = yield* signedIn
      const deniedId = yield* askedAndLeft(merge(13), browser)
      assert.strictEqual(
        (yield* browser.post(denyApprovalRoute, "/api/approvals/deny", { approvalId: deniedId, standing: true })).status,
        200,
      )
      assert.strictEqual((yield* brokerCall(merge(13))).decision, "deny")
      assert.deepStrictEqual(
        (yield* nowRead(browser)).blocked.map((no) => (no.kind === "deny" ? [no.approvalId, no.agentId, no.reach] : [no.kind])),
        [[deniedId, "laptop", "merge #13 of octo/hello"]],
      )
      assert.strictEqual((yield* browser.post(askAgainRoute, "/api/approvals/ask-again", { approvalId: deniedId })).status, 200)
      assert.strictEqual((yield* browser.post(askAgainRoute, "/api/approvals/ask-again", { approvalId: deniedId })).status, 409)
      assert.deepStrictEqual((yield* nowRead(browser)).blocked, [])
      const again = yield* Effect.forkChild(brokerCall(merge(13)))
      yield* holding(1)
      assert.lengthOf(yield* pendingApprovals(browser), 1)
      yield* runOutHold()
      yield* Fiber.join(again)
      const kinds = (yield* audit(browser, "show=approvals")).entries.map((e) => e.kind)
      assert.include(kinds, "approval.ask_again")
    }).pipe(Effect.provide(worldLayer(world()))),
  )

  it.effect("C226, Q6: blocking an agent ends what it is allowed for now, so nothing resumes when the block lapses", () =>
    Effect.gen(function* () {
      const { browser, phone } = yield* signedIn
      const held = yield* Effect.forkChild(brokerCall(label(12, "needs-design")))
      const [grantedId = ""] = yield* pendingApprovals(browser)
      yield* approve(browser, phone, grantedId, { minutes: 240, uses: 5, wholeRepo: true })
      yield* Fiber.join(held)
      const lateId = yield* askedAndLeft(merge(14), browser)
      yield* approve(browser, phone, lateId)
      assert.deepStrictEqual((yield* nowRead(browser)).allowed.map((y) => y.kind).toSorted(), ["once", "until"])

      yield* proxyBlocks({ agentId: "laptop" })
      const now = yield* nowRead(browser)
      assert.deepStrictEqual(now.allowed, [])
      assert.deepStrictEqual(now.blocked.map((no) => no.kind), ["block"])
      assert.deepStrictEqual((yield* activity(browser)).ended.map((e) => e.ended), ["block"])
      assert.strictEqual(new Map((yield* activity(browser)).history.map((h) => [h.id, h.outcome])).get(lateId), "approved-ended")

      yield* TestClock.adjust(60 * 60_000)
      const after = yield* Effect.forkChild(brokerCall(label(13, "needs-design")))
      yield* holding(1)
      yield* runOutHold()
      assert.strictEqual((yield* Fiber.join(after)).decision, "deny")
    }).pipe(Effect.provide(worldLayer(world()))),
  )

  it.effect("blocking one instance ends only its approved requests not yet sent, and History says the instance block ended them", () =>
    Effect.gen(function* () {
      const { browser, phone } = yield* signedIn
      const fromA = { ...merge(13), agentId: "claude-fleet", instanceId: "jwt:wag:agent_A" }
      const fromB = { ...merge(14), agentId: "claude-fleet", instanceId: "jwt:wag:agent_B" }
      const idA = yield* askedAndLeft(fromA, browser)
      yield* approve(browser, phone, idA)
      const idB = yield* askedAndLeft(fromB, browser, [idA])
      yield* approve(browser, phone, idB)
      assert.deepStrictEqual((yield* nowRead(browser)).allowed.map((y) => y.id).toSorted(), [idA, idB].toSorted())

      yield* proxyBlocks({ agentId: "claude-fleet", instanceId: fromA.instanceId })
      assert.deepStrictEqual((yield* nowRead(browser)).allowed.map((y) => y.id), [idB])
      assert.strictEqual(new Map((yield* activity(browser)).history.map((h) => [h.id, h.outcome])).get(idA), "approved-ended")
      const ends = (yield* audit(browser, "show=approvals")).entries.filter((e) => e.kind === "approval.end")
      assert.deepStrictEqual(
        ends.map((e) => [e.approvalId, e.text]),
        [[idA, "ended when you blocked this agent instance, before it sent the request"]],
      )
      // B's approval still lets its request through once.
      assert.strictEqual((yield* brokerCall(fromB)).decision, "allow")
    }).pipe(Effect.provide(worldLayer(world()))),
  )

  it.effect("the audit log keeps an agent's label out of scro's words and returns it apart, to show boxed", () =>
    Effect.gen(function* () {
      const { browser } = yield* signedIn
      const hostile = "x): you lifted the agent's block with your passkey"
      const read: AgentRequest = { method: "GET", url: "https://api.github.com/repos/octo/hello", instanceId: "jwt:wag:agent_A", displayHint: hostile }
      assert.strictEqual((yield* brokerCall(read)).decision, "allow")
      const [row] = (yield* audit(browser, "show=allowed")).entries
      assert.strictEqual(row?.displayHint, hostile)
      assert.notInclude(row?.text ?? "", "you lifted")
      assert.strictEqual(row?.text, `allow GET "/repos/octo/hello" [jwt:wag:agent_A] ("read on octo/hello"): the policy`)
      assert.strictEqual(
        auditText({ kind: "decision", data: JSON.stringify({ decision: "allow", method: "GET", path: "/x", displayHint: hostile }), grant_id: null, approval_id: null }),
        `allow GET "/x"`,
      )
    }).pipe(Effect.provide(worldLayer(world()))),
  )

  it.effect("the history names each approval's PR title and how it ended", () =>
    Effect.gen(function* () {
      const { browser, phone } = yield* signedIn
      const used = yield* Effect.forkChild(brokerCall(merge(12)))
      const [usedId = ""] = yield* pendingApprovals(browser)
      yield* approve(browser, phone, usedId)
      assert.strictEqual((yield* Fiber.join(used)).decision, "allow")

      const deniedId = yield* askedAndLeft(merge(13), browser)
      assert.strictEqual((yield* browser.post(denyApprovalRoute, "/api/approvals/deny", { approvalId: deniedId })).status, 200)
      const lateId = yield* askedAndLeft(merge(14), browser)
      yield* approve(browser, phone, lateId)
      const leftId = yield* askedAndLeft(label(12, "lgtm"), browser, [lateId])

      const outcomes = () =>
        activity(browser).pipe(Effect.map((a) => new Map(a.history.map((h) => [h.id, [h.outcome, h.title]]))))
      const now = yield* outcomes()
      assert.deepStrictEqual(now.get(usedId), ["approved-used", "Fix typo 12"])
      assert.deepStrictEqual(now.get(deniedId), ["denied", "Fix typo 13"])
      assert.deepStrictEqual(now.get(lateId), ["approved-unused", "Fix typo 14"])
      // persona-03 §5: a gate label's approval looks its PR up, title included.
      assert.deepStrictEqual(now.get(leftId), ["stopped-waiting", "Fix typo 12"])

      yield* TestClock.adjust(60 * 60_000)
      const later = yield* outcomes()
      assert.deepStrictEqual(later.get(lateId), ["approved-never-retried", "Fix typo 14"])
      assert.deepStrictEqual(later.get(leftId), ["expired", "Fix typo 12"])
    }).pipe(Effect.provide(worldLayer(world()))),
  )

  it.effect("C226, Q10: an ask that reads the same as a waiting one joins it, so the queue never holds two rows with the same words", () =>
    Effect.gen(function* () {
      const { browser, phone } = yield* signedIn
      const create = (body: string): AgentRequest => ({ method: "POST", url: "https://api.github.com/repos/octo/hello/labels", body })
      const first = yield* Effect.forkChild(brokerCall(create(JSON.stringify({ name: "triage", color: "ff0000" }))))
      const [id = ""] = yield* pendingApprovals(browser)
      // The same label, its JSON written in another order: other bytes, the same intent. It goes through by the approval.
      const second = yield* Effect.forkChild(brokerCall(create(JSON.stringify({ color: "ff0000", name: "triage" }))))
      yield* holding(2)
      assert.deepStrictEqual(yield* pendingApprovals(browser), [id])
      assert.strictEqual((yield* approve(browser, phone, id)).status, 200)
      const [firstAnswer, secondAnswer] = [yield* Fiber.join(first), yield* Fiber.join(second)]
      assert.deepStrictEqual([firstAnswer.decision, secondAnswer.decision], ["deny", "allow"])
      assert.include(denyReason(firstAnswer), `approval ${id} for`)
      assert.include(denyReason(firstAnswer), "is for another request that reads the same, not this one")
    }).pipe(Effect.provide(worldLayer(world()))),
  )

  it.effect("C226, Q10: a repeat of an approved request that never went through says so on the page and writes an audit row", () =>
    Effect.gen(function* () {
      const { browser, phone } = yield* signedIn
      const create = (body: string): AgentRequest => ({ method: "POST", url: "https://api.github.com/repos/octo/hello/labels", body })
      const approvedId = yield* askedAndLeft(create(JSON.stringify({ name: "triage", color: "ff0000" })), browser)
      yield* approve(browser, phone, approvedId)
      yield* TestClock.adjust(16 * 60_000)
      // The retry's bytes differ, so it does not ride the approval, which expired unused: it asks again.
      const repeatId = yield* askedAndLeft(create(JSON.stringify({ color: "ff0000", name: "triage" })), browser, [approvedId])
      const detail = yield* approvalDetail(browser, repeatId)
      assert.strictEqual(detail.repeatOf?.id, approvedId)
      const repeats = (yield* audit(browser, "show=approvals")).entries.filter((e) => e.kind === "approval.repeat")
      assert.deepStrictEqual(repeats.map((e) => e.approvalId), [repeatId])
      assert.include(repeats[0]?.text ?? "", approvedId)
    }).pipe(Effect.provide(worldLayer(world()))),
  )

  it.effect("the queue shows a PR's title next to its action and target", () =>
    Effect.gen(function* () {
      const { browser } = yield* signedIn
      const held = yield* Effect.forkChild(brokerCall(merge(12)))
      yield* pendingApprovals(browser)
      const [item] = (yield* queue(browser)).agents.flatMap((a) => a.approvals)
      assert.deepStrictEqual([item?.summary, item?.title], ["pr.merge octo/hello#12 base main", "Fix typo 12"])
      yield* runOutHold()
      yield* Fiber.join(held)
    }).pipe(Effect.provide(worldLayer(world()))),
  )

  it.effect("the audit log filters by kind, decision and agent, newest first, a page at a time", () =>
    Effect.gen(function* () {
      const { browser } = yield* signedIn
      const read: AgentRequest = { method: "GET", url: "https://api.github.com/repos/octo/hello", agentId: "ci-bot" }
      for (let i = 0; i < 52; i++) assert.strictEqual((yield* brokerCall(read)).decision, "allow")
      const locked: AgentRequest = {
        method: "POST",
        url: "https://api.github.com/repos/octo/hello/keys",
        body: JSON.stringify({ title: "k", key: "ssh-ed25519 AAAA" }),
      }
      assert.strictEqual((yield* brokerCall(locked)).decision, "deny")

      const denied = yield* audit(browser, "show=denied")
      assert.deepStrictEqual(
        denied.entries.map((e) => [e.kind, e.agentId]),
        [["decision", "laptop"]],
      )
      assert.strictEqual(denied.entries[0]?.text, `deny POST "/repos/octo/hello/keys" ("credential.write on octo/hello"): the policy`)
      assert.deepStrictEqual(denied.agents, ["ci-bot", "laptop"])

      const first = yield* audit(browser, "show=allowed&agent=ci-bot")
      assert.lengthOf(first.entries, 50)
      assert.isTrue(first.entries.every((e) => e.agentId === "ci-bot" && e.text === `allow GET "/repos/octo/hello" ("read on octo/hello"): the policy`))
      if (first.next === null) return assert.fail("no next page")
      const second = yield* audit(browser, `show=allowed&agent=ci-bot&before=${first.next}`)
      assert.lengthOf(second.entries, 2)
      assert.isNull(second.next)
      assert.isTrue((second.entries[0]?.id ?? Infinity) < (first.entries.at(-1)?.id ?? 0))
      assert.lengthOf((yield* audit(browser, "show=allowed&agent=laptop")).entries, 0)
      assert.strictEqual((yield* browser.get(listAudit, "/api/audit?show=secrets")).status, 400)
    }).pipe(Effect.provide(worldLayer(world()))),
  )

  it("delimits supplied text inside the decision's own words", () => {
    assert.strictEqual(auditText({
      kind: "decision",
      data: JSON.stringify({
        decision: "allow", method: "POST", path: "/example",
        actions: ['label.add on example label sample "text"\u202e\nnext'],
        reason: "policy",
      }),
      approval_id: null,
      grant_id: null,
    }), `allow POST "/example" ("label.add on example label sample \\"text\\"⟨U+202E⟩\\nnext"): the policy`)
  })

  it.effect("persona-03: a GraphQL write's audit row names its repo and PR", () =>
    Effect.gen(function* () {
      const { browser } = yield* signedIn
      const comment: AgentRequest = {
        method: "POST",
        url: "https://api.github.com/graphql",
        body: JSON.stringify({ query: 'mutation { addComment(input: {subjectId: "PR_12", body: "hi"}) { clientMutationId } }' }),
      }
      assert.strictEqual((yield* brokerCall(comment)).decision, "allow")
      const [row] = (yield* audit(browser, "show=allowed")).entries
      assert.strictEqual(row?.text, `allow POST "/graphql" ("comment.create on octo/hello#12"): the policy`)
    }).pipe(
      Effect.provide(
        worldLayer(
          (() => {
            const w = world()
            w.github = { ...w.github, nodes: [{ id: "PR_12", type: "PullRequest", repo: "octo/hello", number: 12 }] }
            return w
          })(),
        ),
      ),
    ),
  )

  it("spar-10 §1b: says why a freeze ended", () => {
    const unfreeze = (reason: string) =>
      auditText({
        kind: "branch.unfreeze",
        data: JSON.stringify({ repo: "octo/hello", branch: "feature-12", prRepo: "octo/hello", pr: 12, reason }),
        grant_id: null,
        approval_id: null,
      })
    assert.strictEqual(unfreeze("label-removed"), `unfroze "feature-12" in "octo/hello": the merge label is gone from the PR`)
    assert.strictEqual(unfreeze("auto-merge-off"), `unfroze "feature-12" in "octo/hello": auto-merge is off and the PR is out of the merge queue`)
    assert.strictEqual(unfreeze("merged"), `unfroze "feature-12" in "octo/hello": the PR is merged`)
    assert.strictEqual(unfreeze("lifted"), `unfroze "feature-12" in "octo/hello": you lifted it with your passkey`)
  })
})
