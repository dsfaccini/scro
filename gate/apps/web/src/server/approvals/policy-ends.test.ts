// in-force-now §4.3, §4.4: a policy version ends the yeses it makes pointless or no longer permits; a later yes leaves a standing deny; a deny wins over a policy change (C273).
import { assert, describe, it } from "@effect/vitest"
import { defaultPolicy, type GrantWidth, type Policy } from "@scro/core/github"
import { Effect, Fiber, Result, Schema } from "effect"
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
  signPolicy,
  tap,
  TestBrowser,
  TestWorld,
  vaultCall,
  worldLayer,
} from "../../../test/harness"
import { ActivityReply, AuditReply } from "../../lib/activity-api"
import { PolicyReview } from "../../lib/api"
import { getActivity, listAudit } from "../activity"
import { sha256Base64Url } from "../crypto"
import { utc } from "../notify/lock-alerts"
import { createPolicyDraft, reviewPolicy } from "../policy/handlers"
import { askAgainRoute, chooseRoute, denyApprovalRoute } from "./handlers"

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

/** The defaults, and a rule that asks before `needs-*` labels. */
const defaults = defaultPolicy(["octo"])
const base: Policy = {
  ...defaults,
  rules: [...defaults.rules, { action: "label.add", repo: "octo/hello", when: { label: "needs-*" }, mode: "ask" }],
}
const withRule = (rule: Policy["rules"][number], policy: Policy = base): Policy => ({ ...policy, rules: [...policy.rules, rule] })
const mergesAllowed = withRule({ action: "pr.merge", repo: "octo/hello", mode: "allow" })

const world = () => {
  const w = new TestWorld("signed")
  for (const number of [12, 13, 14]) {
    w.setPullRequest({ repo: "octo/hello", number, base: "main", headSha: shaA, title: "Fix typo", labels: [] })
  }
  return w
}

/** Signed in, with `base` as version 1. */
const signedIn = Effect.gen(function* () {
  const browser = new TestBrowser()
  const phone = newAuthenticator()
  yield* setUp(browser, phone)
  assert.strictEqual((yield* signPolicy(browser, phone, { base: null, policy: base, confirmLoosening: true })).status, 200)
  return { browser, phone }
})

/** Asks `request`, picks `grant` and approves it with that grant; returns the vault page's context lines. */
const allowedFor = (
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
    return begun.model.context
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

/** An approved request the agent has not sent: `request` asked, left, then approved once. */
const approvedOnce = (browser: TestBrowser, phone: ReturnType<typeof newAuthenticator>, request: AgentRequest) =>
  Effect.gen(function* () {
    const id = yield* askedAndLeft(browser, request)
    assert.strictEqual((yield* approve(browser, phone, id)).status, 200)
    return id
  })

/** `request` denied, and its retries denied without asking for an hour. */
const deniedForAnHour = (browser: TestBrowser, request: AgentRequest) =>
  Effect.gen(function* () {
    const id = yield* askedAndLeft(browser, request)
    assert.strictEqual((yield* browser.post(denyApprovalRoute, "/api/approvals/deny", { approvalId: id, standing: true })).status, 200)
    return id
  })

/** The vault page's context lines for signing `policy` as version 2, by label. */
const versionLines = (browser: TestBrowser, policy: Policy) =>
  Effect.gen(function* () {
    const draft = yield* browser.post(createPolicyDraft, "/api/policy/drafts", { base: 1, policy })
    const { draftId } = Schema.decodeUnknownSync(Schema.Struct({ draftId: Schema.String }))(draft.body)
    const begun = Result.getOrThrow(yield* begin("policy.begin", { draft_id: draftId }))
    return begun.model.context.filter((line) => line.label.startsWith("Ends")).map((line) => [line.label, line.text])
  })

const audit = (browser: TestBrowser) =>
  browser.get(listAudit, "/api/audit?show=all").pipe(Effect.flatMap(decode(AuditReply)))

const activity = (browser: TestBrowser) => browser.get(getActivity, "/api/activity").pipe(Effect.flatMap(decode(ActivityReply)))

describe("in-force-now §4.4: a yes and the policy", () => {
  it.effect("a version that allows a yes's request ends it, named before the tap; History says the policy decides it", () =>
    Effect.gen(function* () {
      const { browser, phone } = yield* signedIn
      yield* allowedFor(browser, phone, merge(12), { width: "anyPr", minutes: 240 })
      const lateId = yield* approvedOnce(browser, phone, label(14))
      const [grant] = (yield* nowRead(browser)).allowed.filter((yes) => yes.kind === "until")
      if (grant === undefined) return assert.fail("no grant in force")

      assert.deepStrictEqual(yield* versionLines(browser, mergesAllowed), [
        ["Ends, because the policy then decides it", `laptop may ${grant.kind === "until" ? grant.reach : ""} until ${utc(grant.until)}`],
      ])
      assert.strictEqual((yield* signPolicy(browser, phone, { base: 1, policy: mergesAllowed, confirmLoosening: true })).status, 200)
      assert.deepStrictEqual(
        (yield* nowRead(browser)).allowed.map((yes) => [yes.kind, yes.id]),
        [["once", lateId]],
      )
      assert.deepStrictEqual(
        (yield* activity(browser)).ended.map((yes) => [yes.id, yes.ended]),
        [[grant.id, "policy"]],
      )
      const revoked = (yield* audit(browser)).entries.find((entry) => entry.kind === "grant.revoke")
      assert.include(revoked?.text ?? "", `policy version 2 allows its request, so ${grant.id} ended`)
      assert.strictEqual((yield* brokerCall(merge(13))).decision, "allow")
    }).pipe(Effect.provide(worldLayer(world()))),
  )

  it.effect("a version that denies a yes's request, or caps its grant lower, ends it as no longer permitted", () =>
    Effect.gen(function* () {
      const { browser, phone } = yield* signedIn
      yield* allowedFor(browser, phone, merge(12), { width: "anyPr", minutes: 240 })
      const lateId = yield* approvedOnce(browser, phone, label(14))
      const tighter: Policy = {
        ...withRule({ action: "label.add", repo: "octo/hello", when: { label: "needs-*" }, mode: "deny" }),
        grantCaps: [{ action: "pr.merge", cap: { minutes: 60, uses: 20 } }],
      }
      assert.deepStrictEqual(
        (yield* versionLines(browser, tighter)).map(([label, text]) => [label, (text ?? "").replace(/ until .*/, "")]),
        [
          ["Ends, because the policy no longer permits it", "laptop may merge any PR into main of octo/hello"],
          ["Ends, because the policy no longer permits it", "laptop may do label.add in octo/hello: label needs-design on #14, once"],
        ],
      )
      assert.strictEqual((yield* signPolicy(browser, phone, { base: 1, policy: tighter })).status, 200)
      assert.deepStrictEqual((yield* nowRead(browser)).allowed, [])
      assert.deepStrictEqual(
        (yield* activity(browser)).ended.map((yes) => yes.ended),
        ["forbidden"],
      )
      const history = new Map((yield* activity(browser)).history.map((h) => [h.id, h.outcome]))
      assert.strictEqual(history.get(lateId), "approved-ended")
      const ended = (yield* audit(browser)).entries.find((entry) => entry.kind === "approval.end")
      assert.include(ended?.text ?? "", "the policy no longer permits it")
    }).pipe(Effect.provide(worldLayer(world()))),
  )

  it.effect("a version that leaves a yes's request asking leaves the yes", () =>
    Effect.gen(function* () {
      const { browser, phone } = yield* signedIn
      yield* allowedFor(browser, phone, merge(12), { width: "anyPr", minutes: 240 })
      const elsewhere = withRule({ action: "pr.merge", repo: "octo/other", mode: "allow" })
      assert.deepStrictEqual(yield* versionLines(browser, elsewhere), [])
      assert.strictEqual((yield* signPolicy(browser, phone, { base: 1, policy: elsewhere, confirmLoosening: true })).status, 200)
      assert.lengthOf((yield* nowRead(browser)).allowed, 1)
    }).pipe(Effect.provide(worldLayer(world()))),
  )
})

describe("C273: a deny wins over a policy change", () => {
  const reviewed = (browser: TestBrowser, policy: Policy) =>
    browser.post(reviewPolicy, "/api/policy/review", { base: 1, policy }).pipe(Effect.flatMap(decode(PolicyReview)))

  it.effect("a version that allows a request denied for an hour cannot be drafted until the deny is lifted; the review names it", () =>
    Effect.gen(function* () {
      const { browser, phone } = yield* signedIn
      const id = yield* deniedForAnHour(browser, merge(13))
      const [deny] = (yield* nowRead(browser)).blocked
      if (deny?.kind !== "deny") return assert.fail("no standing deny")
      assert.deepStrictEqual((yield* reviewed(browser, mergesAllowed)).standingDenies, [
        { approvalId: id, agentId: "laptop", reach: "merge #13 of octo/hello", until: deny.until },
      ])
      const held = yield* browser.post(createPolicyDraft, "/api/policy/drafts", { base: 1, policy: mergesAllowed })
      assert.strictEqual(held.status, 409)
      assert.include(JSON.stringify(held.body), "A deny wins over a policy change")
      assert.strictEqual((yield* brokerCall(merge(13))).decision, "deny")

      assert.strictEqual((yield* browser.post(askAgainRoute, "/api/approvals/ask-again", { approvalId: id })).status, 200)
      assert.deepStrictEqual((yield* reviewed(browser, mergesAllowed)).standingDenies, [])
      assert.strictEqual((yield* signPolicy(browser, phone, { base: 1, policy: mergesAllowed, confirmLoosening: true })).status, 200)
      assert.strictEqual((yield* brokerCall(merge(13))).decision, "allow")
    }).pipe(Effect.provide(worldLayer(world()))),
  )

  it.effect("a version drafted before the deny cannot be signed while the deny holds, at the vault page's begin or its finish", () =>
    Effect.gen(function* () {
      const { browser, phone } = yield* signedIn
      const id = yield* askedAndLeft(browser, merge(13))
      const draft = yield* browser.post(createPolicyDraft, "/api/policy/drafts", { base: 1, policy: mergesAllowed })
      const { draftId } = yield* decode(Schema.Struct({ draftId: Schema.String }))(draft)
      const begun = Result.getOrThrow(yield* begin("policy.begin", { draft_id: draftId }))
      assert.strictEqual((yield* browser.post(denyApprovalRoute, "/api/approvals/deny", { approvalId: id, standing: true })).status, 200)

      const assertion = yield* tap(phone, sha256Base64Url(begun.model.signed.change))
      const finished = yield* vaultCall("policy.finish", { ceremony_id: begun.ceremony_id, confirm_loosening: true, assertion })
      assert.deepStrictEqual([finished.status, JSON.stringify(finished.body).includes('"error":"standing_deny"')], [409, true])
      const again = yield* begin("policy.begin", { draft_id: draftId })
      if (Result.isSuccess(again)) return assert.fail("begin signed a held version")
      assert.deepStrictEqual([again.failure.status, JSON.stringify(again.failure.body).includes('"error":"standing_deny"')], [409, true])
      assert.lengthOf((yield* nowRead(browser)).blocked, 1)
      assert.strictEqual((yield* brokerCall(merge(13))).decision, "deny")
    }).pipe(Effect.provide(worldLayer(world()))),
  )

  it.effect("a request under a deny stays denied when a version allows it on facts the review did not see", () => {
    const w = world()
    w.setPullRequest({ repo: "octo/hello", number: 13, base: "develop", headSha: shaA, title: "Fix typo", labels: [] })
    return Effect.gen(function* () {
      const { browser, phone } = yield* signedIn
      const id = yield* deniedForAnHour(browser, merge(13))
      const intoMain = withRule({ action: "pr.merge", repo: "octo/hello", when: { base: "main" }, mode: "allow" })
      assert.deepStrictEqual((yield* reviewed(browser, intoMain)).standingDenies, [])
      assert.strictEqual((yield* signPolicy(browser, phone, { base: 1, policy: intoMain, confirmLoosening: true })).status, 200)
      w.setPullRequest({ repo: "octo/hello", number: 13, base: "main", headSha: shaA, title: "Fix typo", labels: [] })
      assert.strictEqual((yield* brokerCall(merge(13))).decision, "deny")
      assert.strictEqual((yield* browser.post(askAgainRoute, "/api/approvals/ask-again", { approvalId: id })).status, 200)
      assert.strictEqual((yield* brokerCall(merge(13))).decision, "allow")
    }).pipe(Effect.provide(worldLayer(w)))
  })
})

describe("in-force-now §4.3: a yes and a no", () => {
  it.effect("a wider yes leaves the agent's deny that stands for an hour, and the vault page says so before the tap", () =>
    Effect.gen(function* () {
      const { browser, phone } = yield* signedIn
      yield* deniedForAnHour(browser, merge(13))
      const [deny] = (yield* nowRead(browser)).blocked
      if (deny?.kind !== "deny") return assert.fail("no standing deny")
      const context = yield* allowedFor(browser, phone, merge(12), { width: "anyPr", minutes: 240 })
      assert.deepStrictEqual(
        context.filter((line) => line.label.startsWith("Stays denied")).map((line) => [line.label, line.text]),
        [[`Stays denied until ${utc(deny.until)}`, "laptop's merge #13 of octo/hello"]],
      )
      assert.strictEqual((yield* brokerCall(merge(13))).decision, "deny")
      assert.lengthOf((yield* nowRead(browser)).blocked, 1)
    }).pipe(Effect.provide(worldLayer(world()))),
  )
})
