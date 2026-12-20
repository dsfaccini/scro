import { defaultPolicy, evaluateAction, type Policy, type ProposalChange } from "@scro/core/github"
import { assert, describe, it } from "@effect/vitest"
import { Deferred, Effect, Fiber, Option, Result, Schema } from "effect"
import { SqlClient } from "effect/sql"
import { TestClock } from "effect/testing"
import { AgentProposals, agentPaths, ProposalCreated } from "@scro/core/github"
import { TestAgent } from "../../../test/agent"
import {
  type AgentRequest,
  Answer,
  type Begun,
  begin,
  brokerCall,
  brokerPost,
  callFor,
  decode,
  holding,
  pendingApprovals,
  type Reply,
  runOutHold,
  setUpPhone,
  signDraft,
  signPolicy,
  tap,
  TestBrowser,
  testLayer,
  TestVault,
  TestWorld,
  vaultCall,
  worldLayer,
} from "../../../test/harness"
import type { SoftwareAuthenticator } from "../../../test/software-authenticator"
import { PolicyReview, ProposalDetail, ProposalEditsReview, ProposalList } from "../../lib/api"
import { changeLines, editText } from "../../lib/policy-view"
import { askAgainRoute, denyApprovalRoute } from "../approvals/handlers"
import { sha256Base64Url } from "../crypto"
import type { GateFence } from "../fence"
import type { AppServices } from "../runtime"
import { reviewPolicy } from "./handlers"
import {
  createProposal,
  getProposal,
  listProposals,
  maxOpenProposalsPerAgent,
  maxProposalsPerAgentPerHour,
  createProposalDraft,
  rebaseProposal,
  rejectProposal,
  reviewProposalEdits,
} from "./proposals"
import { githubGate } from "../github/gate"
import { ReadThrough } from "../github/read-through/resolver"
import { PolicySource } from "./source"

const acme = defaultPolicy(["acme"])
const labelsWeb: ProposalChange = [{ _tag: "AddRule", rule: { action: "label.manage", repo: "acme/web", mode: "allow" } }]
const tightenProd: ProposalChange = [{ _tag: "AddRule", rule: { action: "pr.create", repo: "acme/prod", mode: "ask" } }]

/** A signed-in phone with version 1, `acme` listed. */
const firstVersion = Effect.gen(function* () {
  const { browser, phone } = yield* setUpPhone
  const reply = yield* signPolicy(browser, phone, { base: null, policy: acme, confirmLoosening: true })
  assert.deepStrictEqual(reply.body, { version: 1 })
  return { browser, phone }
})

const view = (browser: TestBrowser, id: string) =>
  browser.get(getProposal, `/api/proposal?id=${id}`).pipe(Effect.flatMap(decode(ProposalDetail)))

/** The proposal page's draft of the proposal, then the vault page's begin: the model, or the first refusal. */
const beginSign = (browser: TestBrowser, proposalId: string) =>
  Effect.gen(function* () {
    const draft = yield* browser.post(createProposalDraft, "/api/proposals/draft", { proposalId })
    if (draft.status !== 200) return Result.fail(draft)
    const { draftId } = yield* decode(Schema.Struct({ draftId: Schema.String }))(draft)
    return yield* begin("policy.begin", { draft_id: draftId })
  })

/** The vault page's tap and finish over a begun policy ceremony; a signed version answers `{ version }`. */
const finishSign = (signer: SoftwareAuthenticator, begun: Begun, confirmLoosening = false) =>
  Effect.gen(function* () {
    const assertion = yield* tap(signer, sha256Base64Url(begun.model.signed.change))
    const reply = yield* vaultCall("policy.finish", { ceremony_id: begun.ceremony_id, confirm_loosening: confirmLoosening, assertion })
    if (reply.status !== 200) return reply
    const { version } = yield* decode(Schema.Struct({ version: Schema.Int }))(reply)
    return { ...reply, body: { version } }
  })

/** Signs a proposal the way the proposal page and the vault page do. */
const signProposal = (browser: TestBrowser, signer: SoftwareAuthenticator, proposalId: string, confirm = false) =>
  Effect.gen(function* () {
    const begun = yield* beginSign(browser, proposalId)
    if (Result.isFailure(begun)) return begun.failure
    return yield* finishSign(signer, begun.success, confirm)
  })

const begunOrDie = (result: Result.Result<Begun, Reply>) =>
  Result.isSuccess(result) ? Effect.succeed(result.success) : Effect.die(`begin answered ${result.failure.status}`)

const current = Effect.gen(function* () {
  return yield* (yield* PolicySource).current
})

describe("proposals", () => {
  it.effect("a proposal changes nothing until a passkey signs it", () =>
    Effect.gen(function* () {
      const { browser, phone } = yield* firstVersion
      const { id, base } = yield* createProposal(githubGate, "laptop-claude", labelsWeb, "Manage labels without asking")
      assert.strictEqual(base, 1)
      assert.deepStrictEqual(yield* current, acme)

      const detail = yield* view(browser, id)
      assert.deepStrictEqual(detail.proposal.state, { _tag: "Open", createdAt: 0, base: 1 })
      assert.isTrue(detail.review?.loosens)
      assert.deepStrictEqual(
        detail.review?.diff.modes.map((c) => [c.action, c.repo, c.before, c.after, c.loosens]),
        [["label.manage", "acme/web", "ask", "allow", true]],
      )

      const unconfirmed = yield* signProposal(browser, phone, id)
      assert.strictEqual(unconfirmed.status, 409)
      assert.deepStrictEqual(yield* current, acme)

      const signed = yield* signProposal(browser, phone, id, true)
      assert.deepStrictEqual(signed.body, { version: 2 })
      const policy = yield* current
      assert.deepStrictEqual(policy.rules.at(-1), { action: "label.manage", repo: "acme/web", mode: "allow" })
      assert.deepStrictEqual((yield* view(browser, id)).proposal.state, {
        _tag: "Applied",
        createdAt: 0,
        appliedAt: 0,
        version: 2,
      })
      assert.strictEqual((yield* signProposal(browser, phone, id, true)).status, 409)
    }).pipe(Effect.provide(testLayer)),
  )

  it.effect("C273: a proposal that would allow a request the person denied for an hour cannot be signed until the deny is lifted", () =>
    Effect.gen(function* () {
      const { browser, phone } = yield* firstVersion
      const createLabel: AgentRequest = { method: "POST", url: "https://api.github.com/repos/acme/web/labels", body: JSON.stringify({ name: "needs-design" }) }
      const asked = yield* Effect.forkChild(brokerCall(createLabel))
      yield* holding(1)
      const [approvalId = ""] = yield* pendingApprovals(browser)
      yield* runOutHold()
      yield* Fiber.join(asked)
      assert.strictEqual((yield* browser.post(denyApprovalRoute, "/api/approvals/deny", { approvalId, standing: true })).status, 200)

      const { id } = yield* createProposal(githubGate, "laptop-claude", labelsWeb, "Manage labels without asking")
      assert.deepStrictEqual((yield* view(browser, id)).review?.standingDenies.map((d) => [d.approvalId, d.agentId]), [[approvalId, "laptop"]])
      const held = yield* beginSign(browser, id)
      if (Result.isSuccess(held)) return assert.fail("a held proposal was drafted")
      assert.strictEqual(held.failure.status, 409)
      assert.deepStrictEqual(yield* current, acme)

      assert.strictEqual((yield* browser.post(askAgainRoute, "/api/approvals/ask-again", { approvalId })).status, 200)
      assert.deepStrictEqual((yield* view(browser, id)).review?.standingDenies, [])
      assert.deepStrictEqual((yield* signProposal(browser, phone, id, true)).body, { version: 2 })
    }).pipe(Effect.provide(testLayer)),
  )

  it.effect("a wrong assertion does not apply a proposal", () =>
    Effect.gen(function* () {
      const { browser, phone } = yield* firstVersion
      const { id } = yield* createProposal(githubGate, "laptop-claude", tightenProd, "Ask before PRs on prod")
      const target = yield* beginSign(browser, id).pipe(Effect.flatMap(begunOrDie))
      const other = yield* beginSign(browser, id).pipe(Effect.flatMap(begunOrDie))
      const misdirected = yield* tap(phone, sha256Base64Url(other.model.signed.change))
      const reply = yield* vaultCall("policy.finish", { ceremony_id: target.ceremony_id, confirm_loosening: false, assertion: misdirected })
      assert.strictEqual(reply.status, 403)
      assert.deepStrictEqual(yield* current, acme)
      assert.strictEqual((yield* view(browser, id)).proposal.state._tag, "Open")
    }).pipe(Effect.provide(testLayer)),
  )

  it.effect("a proposal made against an older version applies only after a rebase", () =>
    Effect.gen(function* () {
      const { browser, phone } = yield* firstVersion
      const { id } = yield* createProposal(githubGate, "laptop-claude", tightenProd, "Ask before PRs on prod")
      const early = yield* beginSign(browser, id).pipe(Effect.flatMap(begunOrDie))

      const newer: Policy = { ...acme, gateLabels: [...acme.gateLabels, "ship-it"] }
      assert.deepStrictEqual((yield* signPolicy(browser, phone, { base: 1, policy: newer })).body, { version: 2 })

      const stale = yield* view(browser, id)
      assert.isTrue(stale.proposal.stale)
      assert.isNull(stale.review)
      const refused = yield* beginSign(browser, id)
      assert.strictEqual(Result.isFailure(refused) ? refused.failure.status : 200, 409)
      const late = yield* finishSign(phone, early)
      assert.strictEqual(late.status, 409)
      assert.deepStrictEqual(yield* current, newer)

      assert.strictEqual((yield* browser.post(rebaseProposal, "/api/proposals/rebase", { proposalId: id })).status, 200)
      const rebased = yield* view(browser, id)
      assert.deepStrictEqual([rebased.proposal.stale, rebased.review?.loosens], [false, false])
      assert.deepStrictEqual((yield* signProposal(browser, phone, id)).body, { version: 3 })
      const policy = yield* current
      assert.include(policy.gateLabels, "ship-it")
      assert.deepStrictEqual(policy.rules.at(-1), { action: "pr.create", repo: "acme/prod", mode: "ask" })
    }).pipe(Effect.provide(testLayer)),
  )

  it.effect("a high-impact edit opens alone with inRed confirmation, and bundling it with another edit is refused", () =>
    Effect.gen(function* () {
      const { browser, phone } = yield* firstVersion
      const bundled: ProposalChange = [
        { _tag: "AddRule", rule: { action: "label.manage", repo: "acme/web", mode: "allow" } },
        { _tag: "AddRule", rule: { action: "pr.merge", repo: "acme/web", mode: "allow" } },
      ]
      const refused = yield* Effect.flip(createProposal(githubGate, "laptop-claude", bundled, "Hide merge inside label change"))
      assert.strictEqual(refused._tag, "InvalidProposal")
      assert.include(refused.message, "pr.merge on acme/web would become allow")
      assert.include(refused.message, "A proposal with a high-impact change may carry only that one edit")

      const { id } = yield* createProposal(
        githubGate,
        "laptop-claude",
        [{ _tag: "AddRule", rule: { action: "pr.merge", repo: "acme/web", mode: "allow" } }],
        "Saves you twenty taps a day",
      )
      const detail = yield* view(browser, id)
      assert.deepStrictEqual(detail.inRed, ["AddRule allow pr.merge on repo acme/web"])
      assert.isTrue(detail.review?.loosens)
      assert.deepStrictEqual((yield* signProposal(browser, phone, id, true)).body, { version: 2 })
      assert.deepStrictEqual((yield* current).rules.at(-1), { action: "pr.merge", repo: "acme/web", mode: "allow" })

      const { id: dropGateId } = yield* createProposal(
        githubGate,
        "laptop-claude",
        [{ _tag: "RemoveGateLabel", label: "safe-to-test" }],
        "drop gate label",
      )
      assert.deepStrictEqual((yield* view(browser, dropGateId)).inRed, ["RemoveGateLabel safe-to-test"])
    }).pipe(Effect.provide(testLayer)),
  )

  it.effect("C211: /gemini as a whole word signs as a plain loosening; a workflow command requires red confirmation and must be proposed alone", () =>
    Effect.gen(function* () {
      const { browser, phone } = yield* setUpPhone
      // A policy signed before C187: every command matches anywhere.
      const anywhere: Policy = { ...acme, chatops: acme.chatops.map(({ command, action }) => ({ command, action })) }
      assert.deepStrictEqual((yield* signPolicy(browser, phone, { base: null, policy: anywhere, confirmLoosening: true })).body, { version: 1 })

      const { id: deployId } = yield* createProposal(
        githubGate,
        "laptop-claude",
        [{ _tag: "SetChatopsMatch", command: "/deploy", match: "word" }],
        "docs links ask",
      )
      assert.deepStrictEqual((yield* view(browser, deployId)).inRed, ["SetChatopsMatch “/deploy” whole word"])

      const deployBundled = yield* Effect.flip(
        createProposal(
          githubGate,
          "laptop-claude",
          [
            { _tag: "SetChatopsMatch", command: "/gemini", match: "word" },
            { _tag: "SetChatopsMatch", command: "/deploy", match: "word" },
          ],
          "bundle both",
        ),
      )
      assert.include(deployBundled.message, 'the chatops command "/deploy" would match only as a whole word')
      assert.include(deployBundled.message, "may carry only that one edit")

      const { id } = yield* createProposal(
        githubGate,
        "laptop-claude",
        [{ _tag: "SetChatopsMatch", command: "/gemini", match: "word" }],
        "Gemini docs links and model ids ask for nothing",
      )
      const line =
        "chatops command “/gemini”: bot.invoke, anywhere → bot.invoke, whole word: a “/gemini” inside a longer word, such as a link, no longer counts as bot.invoke"
      const detail = yield* view(browser, id)
      assert.deepStrictEqual(detail.inRed, [])
      assert.isTrue(detail.review?.loosens)
      assert.deepStrictEqual(detail.review === null ? [] : changeLines(detail.review.diff).map((l) => [l.text, l.loosens]), [[line, true]])
      const begun = yield* beginSign(browser, id).pipe(Effect.flatMap(begunOrDie))
      assert.deepStrictEqual(begun.model.summary, { loosens: true, loosening: [line] })
      assert.strictEqual((yield* finishSign(phone, begun)).status, 409)
      assert.deepStrictEqual((yield* signProposal(browser, phone, id, true)).body, { version: 2 })
      assert.deepStrictEqual((yield* current).chatops.find((c) => c.command === "/gemini"), { command: "/gemini", action: "bot.invoke", match: "word" })
    }).pipe(Effect.provide(testLayer)),
  )

  it.effect("a single-edit rebase that now triggers red confirmation succeeds with inRed; a multi-edit one is 409", () =>
    Effect.gen(function* () {
      const { browser, phone } = yield* firstVersion
      const releaseDeny: Policy["rules"][number] = { action: "git.push", repo: "*", when: { branch: "release/*" }, mode: "deny" }
      const gateDeny: Policy["rules"][number] = { action: "label.add", repo: "acme/web", when: { label: "safe-to-test" }, mode: "deny" }
      const guarded: Policy = { ...acme, rules: [...acme.rules, releaseDeny, gateDeny] }
      assert.deepStrictEqual((yield* signPolicy(browser, phone, { base: 1, policy: guarded })).body, { version: 2 })
      // With the person's denies in force, neither proposal is high-impact yet.
      const push = yield* createProposal(
        githubGate,
        "laptop-claude",
        [{ _tag: "RemoveRule", rule: { action: "git.push", repo: "*", when: { branch: "release/*" }, mode: "ask" } }],
        "the deny already covers release branches",
      )
      const gateAllowBundled = yield* createProposal(
        githubGate,
        "laptop-claude",
        [
          { _tag: "AddRule", rule: { action: "label.manage", repo: "acme/web", mode: "allow" } },
          { _tag: "AddRule", rule: { action: "label.add", repo: "acme/web", when: { label: "safe-to-test" }, mode: "allow" } },
        ],
        "tied by the deny",
      )
      assert.deepStrictEqual((yield* signPolicy(browser, phone, { base: 2, policy: acme, confirmLoosening: true })).body, {
        version: 3,
      })
      const pushRebase = yield* browser.post(rebaseProposal, "/api/proposals/rebase", { proposalId: push.id })
      assert.strictEqual(pushRebase.status, 200)
      const rebasedPush = yield* view(browser, push.id)
      assert.isFalse(rebasedPush.proposal.stale)
      assert.deepStrictEqual(rebasedPush.inRed, ["RemoveRule ask git.push on repo any, branch release/*"])

      const gateRebase = yield* browser.post(rebaseProposal, "/api/proposals/rebase", { proposalId: gateAllowBundled.id })
      assert.strictEqual(gateRebase.status, 409)
      const { error } = Schema.decodeUnknownSync(Schema.Struct({ error: Schema.String }))(gateRebase.body)
      assert.include(error, "label.add on acme/web (label safe-to-test) would become allow")
      assert.include(error, "may carry only that one edit")
      assert.isTrue((yield* view(browser, gateAllowBundled.id)).proposal.stale)
    }).pipe(Effect.provide(testLayer)),
  )

  it.effect("a proposal whose edits no longer apply can only be rejected", () =>
    Effect.gen(function* () {
      const { browser, phone } = yield* firstVersion
      const { id } = yield* createProposal(
        githubGate,
        "laptop-claude",
        [{ _tag: "AddGateLabel", label: "run-benchmarks" }],
        "run-benchmarks runs CI with secrets",
      )
      const already: Policy = { ...acme, gateLabels: [...acme.gateLabels, "run-benchmarks"] }
      yield* signPolicy(browser, phone, { base: 1, policy: already })
      const rebase = yield* browser.post(rebaseProposal, "/api/proposals/rebase", { proposalId: id })
      assert.strictEqual(rebase.status, 409)
      assert.strictEqual((yield* browser.post(rejectProposal, "/api/proposals/reject", { proposalId: id })).status, 200)
      assert.strictEqual((yield* view(browser, id)).proposal.state._tag, "Rejected")
      const closed = yield* beginSign(browser, id)
      assert.strictEqual(Result.isFailure(closed) ? closed.failure.status : 200, 409)
      assert.strictEqual((yield* browser.post(rejectProposal, "/api/proposals/reject", { proposalId: id })).status, 409)
    }).pipe(Effect.provide(testLayer)),
  )

  it.effect("a proposal cannot loosen a locked action", () =>
    Effect.gen(function* () {
      const { browser, phone } = yield* firstVersion
      const named = yield* Effect.flip(
        createProposal(
          githubGate,
          "laptop-claude",
          [{ _tag: "AddRule", rule: { action: "credential.write", repo: "*", mode: "allow" } }],
          "I need a deploy key",
        ),
      )
      assert.strictEqual(named._tag, "InvalidProposal")
      assert.match(named.message, /credential\.write is locked/)

      const { id } = yield* createProposal(
        githubGate,
        "laptop-claude",
        [{ _tag: "AddRule", rule: { action: "*", repo: "*", mode: "allow" } }],
        "Allow everything",
      )
      const review = (yield* view(browser, id)).review
      assert.isUndefined(review?.diff.modes.find((c) => c.action === "credential.write"))
      yield* signProposal(browser, phone, id, true)
      const decision = evaluateAction(yield* current, "laptop-claude", {
        action: "credential.write",
        targets: {},
        unresolved: [],
      })
      assert.strictEqual(decision.mode, "deny")
    }).pipe(Effect.provide(testLayer)),
  )

  it.effect("proposals are rate limited per agent", () =>
    Effect.gen(function* () {
      const { browser } = yield* firstVersion
      const propose = (agent: string) => createProposal(githubGate, agent, tightenProd, "Ask before PRs on prod")
      const fill = Effect.gen(function* () {
        const ids: Array<string> = []
        for (let i = 0; i < maxOpenProposalsPerAgent; i++) ids.push((yield* propose("laptop-claude")).id)
        return ids
      })
      const rejectAll = (ids: ReadonlyArray<string>) =>
        Effect.forEach(ids, (proposalId) => browser.post(rejectProposal, "/api/proposals/reject", { proposalId }))

      const first = yield* fill
      const open = yield* Effect.flip(propose("laptop-claude"))
      assert.strictEqual(open._tag, "ProposalRateLimited")
      assert.match(open.message, /open/)
      yield* propose("codex")

      yield* rejectAll(first)
      yield* rejectAll(yield* fill)
      assert.strictEqual(maxProposalsPerAgentPerHour, 2 * maxOpenProposalsPerAgent)
      const hourly = yield* Effect.flip(propose("laptop-claude"))
      assert.strictEqual(hourly._tag, "ProposalRateLimited")
      assert.match(hourly.message, /last hour/)

      const list = yield* browser.get(listProposals, "/api/proposals").pipe(Effect.flatMap(decode(ProposalList)))
      assert.strictEqual(list.proposals.length, 2 * maxOpenProposalsPerAgent + 1)

      yield* TestClock.adjust(60 * 60 * 1000)
      yield* propose("laptop-claude")
    }).pipe(Effect.provide(testLayer)),
  )

  it.effect("the agent's reason is stored with invisible characters stripped", () =>
    Effect.gen(function* () {
      const { browser } = yield* firstVersion
      const { id } = yield* createProposal(githubGate, "laptop-claude", tightenProd, "  Fix‮ typo​ in\u0007 rules  ")
      assert.strictEqual((yield* view(browser, id)).proposal.reason, "Fix typo in rules")
      const blank = yield* Effect.flip(createProposal(githubGate, "laptop-claude", tightenProd, "​‮ "))
      assert.strictEqual(blank._tag, "InvalidProposal")
      const long = yield* Effect.flip(createProposal(githubGate, "laptop-claude", tightenProd, "x".repeat(2001)))
      assert.strictEqual(long._tag, "InvalidProposal")
    }).pipe(Effect.provide(testLayer)),
  )

  it.effect("proposal pages need a session", () =>
    Effect.gen(function* () {
      yield* firstVersion
      const { id } = yield* createProposal(githubGate, "laptop-claude", tightenProd, "Ask before PRs on prod")
      const anonymous = new TestBrowser()
      assert.strictEqual((yield* anonymous.get(listProposals, "/api/proposals")).status, 401)
      assert.strictEqual((yield* anonymous.get(getProposal, `/api/proposal?id=${id}`)).status, 401)
      assert.strictEqual(
        (yield* anonymous.post(rejectProposal, "/api/proposals/reject", { proposalId: id })).status,
        401,
      )
    }).pipe(Effect.provide(testLayer)),
  )
})

describe("spar-06 §1: a proposal never stalls the authorizer", () => {
  /** Rules built so the diff can skip no sample: one condition each, on a different dimension, any repo. */
  // spar-06 §1's worst case, on an action an agent may propose to allow (D177, spar-09 §1.3).
  const worstCase: ProposalChange = Array.from({ length: 50 }, (_, i) => {
    const key = (["agent", "label", "repo"] as const)[i % 3] ?? "agent"
    return key === "repo"
      ? { _tag: "AddRule", rule: { action: "label.manage", repo: `acme/w${i}`, mode: "allow" } }
      : { _tag: "AddRule", rule: { action: "label.manage", repo: "*", when: { [key]: `w${i}` }, mode: "allow" } }
  })

  const millisOf = <A, E, R>(effect: Effect.Effect<A, E, R>) =>
    Effect.gen(function* () {
      const start = performance.now()
      const result = yield* effect
      return { result, millis: performance.now() - start }
    })

  it.effect("/v1/authorize answers in time while the worst proposal is opened, previewed and signed", () =>
    Effect.gen(function* () {
      const { browser, phone } = yield* firstVersion
      const reply = yield* new TestAgent("laptop").post(agentPaths.proposals, {
        edits: worstCase,
        reason: "Manage these labels without asking",
      })
      assert.strictEqual(reply.status, 201)
      const { id } = Schema.decodeUnknownSync(ProposalCreated)(reply.body)
      const sql = yield* SqlClient.SqlClient
      const readThrough = yield* ReadThrough
      const request = () => callFor({ method: "GET", url: "https://api.github.com/repos/acme/web" })
      const authorize = (call: ReturnType<typeof request>) =>
        brokerPost(JSON.stringify(call)).pipe(
          Effect.flatMap((response) =>
            Effect.gen(function* () {
              assert.strictEqual(response.status, 200)
              const answer = yield* decode(Answer)(response)
              if (answer.decision === "deny") {
                const envelope = Schema.decodeUnknownSync(Schema.Record(Schema.String, Schema.Unknown))(response.body)
                assert.notProperty(envelope, "credential_id")
                assert.notProperty(envelope, "request_hash")
              }
              return answer
            }),
          ),
        )
      const decisionEffects = Effect.gen(function* () {
        return {
          approvals: yield* sql`SELECT * FROM approvals ORDER BY id`,
          grants: yield* sql`SELECT * FROM grants ORDER BY id`,
          freezes: yield* sql`SELECT * FROM frozen_branches ORDER BY pr_repo, pr`,
          approvalAudit: yield* sql`SELECT id, kind FROM audit WHERE kind IN ('approval.consume', 'approval.expire') ORDER BY id`,
        }
      })
      const assertOvertaken = (call: ReturnType<typeof request>, answer: Answer) =>
        Effect.gen(function* () {
          assert.strictEqual(answer.decision, "deny")
          if (answer.decision !== "deny") return
          assert.strictEqual(answer.status, 503)
          assert.isFalse(answer.pending_approval)
          assert.include(answer.body, "the request was not sent")
          assert.deepStrictEqual(yield* sql`
            SELECT json_extract(data, '$.reason') AS reason, json_extract(data, '$.status') AS status,
                   approval_id, json_extract(data, '$.credential') AS credential
              FROM audit WHERE kind = 'decision' AND json_extract(data, '$.requestId') = ${call.request_id}
          `, [{ reason: "start-over-uncertain", status: 503, approval_id: null, credential: null }])
        })
      assert.strictEqual((yield* authorize(request())).decision, "allow")
      const effectsBefore = yield* decisionEffects

      const entered = yield* Deferred.make<void>()
      const resume = yield* Deferred.make<void>()
      const overtaken = request()
      const held = yield* Effect.forkChild(authorize(overtaken).pipe(
        Effect.provideService(ReadThrough, ReadThrough.of({
          resolver: (map, options) => Effect.gen(function* () {
            yield* Deferred.succeed(entered, undefined)
            yield* Deferred.await(resume)
            return yield* readThrough.resolver(map, options)
          }),
        })),
      ))
      yield* Deferred.await(entered)

      // Both sides run as promises on the event loop, as the server's requests do: a step that
      // computes without yielding holds every authorize call until it ends. The person's steps are
      // separate page requests, a moment apart.
      const run = Effect.runPromiseWith(yield* Effect.context<Exclude<AppServices, GateFence> | TestVault>())
      const moment = Effect.promise(() => new Promise((resolve) => setTimeout(resolve, 25)))
      const timed: Array<{ call: ReturnType<typeof request>; answer: Answer; millis: number }> = []
      let stepsDone = false
      const authorizing = (async () => {
        while (!stepsDone) {
          const call = request()
          const { result: answer, millis } = await run(millisOf(authorize(call)))
          timed.push({ call, answer, millis })
          await new Promise((resolve) => setTimeout(resolve, 2))
        }
      })()
      const steps = yield* Effect.promise(() =>
        run(
          Effect.gen(function* () {
            yield* moment
            const opened = yield* millisOf(view(browser, id))
            assert.isTrue(opened.result.review?.diff.tooLargeToCompare)
            assert.isTrue(opened.result.review?.loosens)
            const rules = opened.result.proposal.edits.flatMap((e) => (e._tag === "AddRule" ? [e.rule] : []))
            yield* moment
            const preview = yield* millisOf(
              browser
                .post(reviewPolicy, "/api/policy/review", { base: 1, policy: { ...acme, rules: [...acme.rules, ...rules] } })
                .pipe(Effect.flatMap(decode(PolicyReview))),
            )
            assert.isTrue(preview.result.diff.tooLargeToCompare)
            yield* moment
            const unconfirmed = yield* millisOf(signProposal(browser, phone, id))
            assert.strictEqual(unconfirmed.result.status, 409)
            yield* moment
            const signed = yield* millisOf(signProposal(browser, phone, id, true))
            assert.deepStrictEqual(signed.result.body, { version: 2 })
            return [opened.millis, preview.millis, unconfirmed.millis, signed.millis]
          }).pipe(Effect.ensuring(Effect.sync(() => (stepsDone = true)))),
        ),
      ).pipe(Effect.ensuring(Deferred.succeed(resume, undefined)))
      yield* Effect.promise(() => authorizing)
      yield* assertOvertaken(overtaken, yield* Fiber.join(held))
      for (const { call, answer } of timed) {
        if (answer.decision === "deny") yield* assertOvertaken(call, answer)
      }
      assert.strictEqual((yield* authorize(request())).decision, "allow")
      assert.deepStrictEqual(yield* decisionEffects, effectsBefore)
      const latencies = timed.map(({ millis }) => millis)
      assert.isAbove(latencies.length, 3)
      // The diff is bounded (maxDiffWork): no step takes long, so no authorize call waits long.
      for (const millis of steps) assert.isBelow(millis, 1_000, `steps took ${steps.map(Math.round).join(", ")} ms`)
      assert.isBelow(Math.max(...latencies), 1_000, `authorize took ${latencies.map(Math.round).join(", ")} ms`)
    }).pipe(Effect.provide(testLayer)),
  )
})

describe("persona-02 §5: accepting some of a proposal's edits", () => {
  const sensible: ProposalChange = [
    { _tag: "AddRule", rule: { action: "label.manage", repo: "acme/*", mode: "allow" } },
    { _tag: "AddRule", rule: { action: "review.dismiss", repo: "acme/*", mode: "allow" } },
    { _tag: "AddGateLabel", label: "run-benchmarks" },
  ]

  const reviewEdits = (browser: TestBrowser, proposalId: string, edits: ReadonlyArray<number>) =>
    browser.post(reviewProposalEdits, "/api/proposals/review", { proposalId, edits })

  const signEdits = (browser: TestBrowser, signer: SoftwareAuthenticator, proposalId: string, edits: ReadonlyArray<number>) =>
    Effect.gen(function* () {
      const draft = yield* browser.post(createProposalDraft, "/api/proposals/draft", { proposalId, edits })
      if (draft.status !== 200) return draft
      return yield* signDraft(signer, draft, true)
    })

  it.effect("the person signs a subset; the diff, the signed change, the proposal and the agent all name it", () =>
    Effect.gen(function* () {
      const { browser, phone } = yield* firstVersion
      const { id } = yield* createProposal(githubGate, "laptop-claude", sensible, "Sensible permissions for acme")
      const all = yield* view(browser, id)
      assert.deepStrictEqual(all.conflicts, [])
      assert.isTrue(all.review?.diff.modes.some((c) => c.action === "review.dismiss"))

      const subset = yield* reviewEdits(browser, id, [0, 2]).pipe(Effect.flatMap(decode(ProposalEditsReview)))
      assert.isFalse(subset.review.diff.modes.some((c) => c.action === "review.dismiss"))
      assert.isTrue(subset.review.diff.modes.some((c) => c.action === "label.manage"))

      assert.deepStrictEqual((yield* signEdits(browser, phone, id, [0, 2])).body, { version: 2 })
      const policy = yield* current
      assert.deepStrictEqual(policy.rules.at(-1), { action: "label.manage", repo: "acme/*", mode: "allow" })
      assert.isFalse(policy.rules.some((r) => r.action === "review.dismiss" && r.mode === "allow"))
      assert.include(policy.gateLabels, "run-benchmarks")

      assert.deepStrictEqual((yield* view(browser, id)).proposal.state, {
        _tag: "Applied",
        createdAt: 0,
        appliedAt: 0,
        version: 2,
        edits: [0, 2],
      })
      const sql = yield* SqlClient.SqlClient
      const [row] = yield* sql`SELECT change FROM policy_versions WHERE version = 2`
      const { change } = Schema.decodeUnknownSync(Schema.Struct({ change: Schema.String }))(row)
      assert.include(change, `"edits":[0,2]`)
      assert.include(change, `"proposal":"${id}"`)

      const reply = yield* new TestAgent("laptop-claude").get(agentPaths.proposals)
      const listed = yield* Schema.decodeUnknownEffect(AgentProposals)(reply.body).pipe(Effect.orDie)
      assert.deepStrictEqual(listed.proposals[0]?.state, { _tag: "Applied", createdAt: 0, appliedAt: 0, version: 2, edits: [0, 2] })
    }).pipe(Effect.provide(testLayer)),
  )

  it.effect("signing every edit names none in the applied state, and the signed change lists them all", () =>
    Effect.gen(function* () {
      const { browser, phone } = yield* firstVersion
      const { id } = yield* createProposal(githubGate, "laptop-claude", sensible, "Sensible permissions for acme")
      assert.deepStrictEqual((yield* signEdits(browser, phone, id, [0, 1, 2])).body, { version: 2 })
      assert.deepStrictEqual((yield* view(browser, id)).proposal.state, { _tag: "Applied", createdAt: 0, appliedAt: 0, version: 2 })
      const sql = yield* SqlClient.SqlClient
      const [row] = yield* sql`SELECT change FROM policy_versions WHERE version = 2`
      assert.include(Schema.decodeUnknownSync(Schema.Struct({ change: Schema.String }))(row).change, `"edits":[0,1,2]`)
    }).pipe(Effect.provide(testLayer)),
  )

  it.effect("refuses a subset that does not apply alone, none at all, or a multi-edit subset with a high-impact edit, while a single-edit high-impact subset shows inRed", () =>
    Effect.gen(function* () {
      const { browser, phone } = yield* firstVersion
      const addThenRemove: ProposalChange = [
        { _tag: "AddRule", rule: { action: "label.manage", repo: "acme/web", mode: "allow" } },
        { _tag: "RemoveRule", rule: { action: "label.manage", repo: "acme/web", mode: "allow" } },
        { _tag: "AddGateLabel", label: "run-benchmarks" },
      ]
      const first = yield* createProposal(githubGate, "laptop-claude", addThenRemove, "churn")
      const alone = yield* reviewEdits(browser, first.id, [1])
      assert.strictEqual(alone.status, 400)
      assert.include(Schema.decodeUnknownSync(Schema.Struct({ error: Schema.String }))(alone.body).error, "Edit 2 does not apply without the edits you left out")
      assert.strictEqual((yield* reviewEdits(browser, first.id, [])).status, 400)
      assert.strictEqual((yield* reviewEdits(browser, first.id, [2, 0])).status, 400)
      assert.strictEqual((yield* signEdits(browser, phone, first.id, [1])).status, 400)

      // Together the deny ties with the allow and wins; picking only the allow shows it in red,
      // while picking it together with another edit is refused (one-edit rule).
      const tiedMerge: ProposalChange = [
        { _tag: "AddRule", rule: { action: "label.manage", repo: "acme/web", mode: "allow" } },
        { _tag: "AddRule", rule: { action: "pr.merge", repo: "acme/web", mode: "allow" } },
        { _tag: "AddRule", rule: { action: "pr.merge", repo: "acme/web", mode: "deny" } },
      ]
      const second = yield* createProposal(githubGate, "laptop-claude", tiedMerge, "deny merges on web")
      assert.deepStrictEqual((yield* view(browser, second.id)).inRed, [])
      const singleSubset = yield* reviewEdits(browser, second.id, [1])
      assert.strictEqual(singleSubset.status, 200)
      assert.deepStrictEqual(Schema.decodeUnknownSync(ProposalEditsReview)(singleSubset.body).inRed, [
        "AddRule allow pr.merge on repo acme/web",
      ])
      const multiSubset = yield* reviewEdits(browser, second.id, [0, 1])
      assert.strictEqual(multiSubset.status, 400)
      assert.include(Schema.decodeUnknownSync(Schema.Struct({ error: Schema.String }))(multiSubset.body).error, "may carry only that one edit")
      assert.strictEqual((yield* signEdits(browser, phone, second.id, [0, 1])).status, 400)
      assert.deepStrictEqual(yield* current, acme)
    }).pipe(Effect.provide(testLayer)),
  )

  it.effect("a rebase keeps the edits that still apply and names the others, which the person cannot sign", () =>
    Effect.gen(function* () {
      const { browser, phone } = yield* firstVersion
      const { id } = yield* createProposal(
        githubGate,
        "laptop-claude",
        [
          { _tag: "AddGateLabel", label: "run-benchmarks" },
          { _tag: "AddRule", rule: { action: "label.manage", repo: "acme/web", mode: "allow" } },
        ],
        "gate the benchmark label, and labels are fine",
      )
      const gated: Policy = { ...acme, gateLabels: [...acme.gateLabels, "run-benchmarks"] }
      yield* signPolicy(browser, phone, { base: 1, policy: gated })
      assert.strictEqual((yield* browser.post(rebaseProposal, "/api/proposals/rebase", { proposalId: id })).status, 200)
      const rebased = yield* view(browser, id)
      assert.deepStrictEqual(rebased.conflicts.map((c) => c.edit), [0])
      assert.include(rebased.conflicts[0]?.message ?? "", "gate label run-benchmarks is already in the policy")
      assert.deepStrictEqual(rebased.review?.diff.modes.map((c) => c.action), ["label.manage"])
      assert.strictEqual((yield* signEdits(browser, phone, id, [0, 1])).status, 400)
      assert.deepStrictEqual((yield* signProposal(browser, phone, id, true)).body, { version: 3 })
      assert.deepStrictEqual((yield* view(browser, id)).proposal.state, {
        _tag: "Applied",
        createdAt: 0,
        appliedAt: 0,
        version: 3,
        edits: [1],
      })
    }).pipe(Effect.provide(testLayer)),
  )
})

describe("SetReadCredential proposals", () => {
  it.effect("accepts only stored GitHub credential ids, reviews as loosening (D182), and refuses at draft if deleted", () =>
    Effect.gen(function* () {
      const world = new TestWorld("signed")
      world.proxyCredentials = Option.some([
        { id: "github-live", gate: "github", group: "github", label: "live" },
        { id: "aws-prod", gate: "aws", group: "aws", label: "prod" },
      ])
      yield* Effect.gen(function* () {
        const { browser, phone } = yield* setUpPhone
        const initial: Policy = { ...acme, readCredential: "github-gone" }
        yield* signPolicy(browser, phone, { base: null, policy: initial, confirmLoosening: true })
        const agent = new TestAgent("laptop-claude")

        // Non-existent id and non-GitHub id are refused.
        const unknown = yield* agent.post(agentPaths.proposals, {
          edits: [{ _tag: "SetReadCredential", credential: "github-nope" }],
          reason: "Swap deleted read credential",
        })
        assert.strictEqual(unknown.status, 400)
        assert.include(Schema.decodeUnknownSync(Schema.Struct({ error: Schema.String }))(unknown.body).error, "github-nope")

        const wrongGate = yield* agent.post(agentPaths.proposals, {
          edits: [{ _tag: "SetReadCredential", credential: "aws-prod" }],
          reason: "Use AWS credential",
        })
        assert.strictEqual(wrongGate.status, 400)

        // Stored GitHub credential id succeeds; review marks it loosening and has no noEffect warning.
        const created = yield* agent.post(agentPaths.proposals, {
          edits: [{ _tag: "SetReadCredential", credential: "github-live" }],
          reason: "Use stored github-live after github-gone was deleted",
        })
        assert.strictEqual(created.status, 201)
        const { id, noEffect } = Schema.decodeUnknownSync(ProposalCreated)(created.body)
        assert.deepStrictEqual(noEffect, [])
        const detail = yield* view(browser, id)
        assert.isTrue(detail.review?.loosens)
        assert.deepStrictEqual(detail.proposal.edits.map(editText), ["SetReadCredential github-live"])
        assert.deepStrictEqual(detail.review?.diff.credentials, [
          { owner: null, before: "github-gone", after: "github-live", loosens: true },
        ])

        // If the credential is deleted before signing, drafting refuses it.
        world.proxyCredentials = Option.some([])
        const deletedDraft = yield* browser.post(createProposalDraft, "/api/proposals/draft", { proposalId: id })
        assert.strictEqual(deletedDraft.status, 400)

        // Once stored again, unconfirmed loosening returns 409 and confirmed signs version 2.
        world.proxyCredentials = Option.some([{ id: "github-live", gate: "github", group: "github", label: "live" }])
        assert.strictEqual((yield* signProposal(browser, phone, id)).status, 409)
        assert.deepStrictEqual((yield* signProposal(browser, phone, id, true)).body, { version: 2 })
        assert.strictEqual((yield* current).readCredential, "github-live")
      }).pipe(Effect.provide(worldLayer(world)))
    }),
  )

  it.effect("refuses SetReadCredential when the vault credential list is unreadable", () =>
    Effect.gen(function* () {
      const world = new TestWorld("signed")
      world.proxyCredentials = Option.none()
      yield* Effect.gen(function* () {
        yield* setUpPhone
        const reply = yield* new TestAgent("laptop-claude").post(agentPaths.proposals, {
          edits: [{ _tag: "SetReadCredential", credential: "github-live" }],
          reason: "Set read credential",
        })
        assert.strictEqual(reply.status, 400)
        assert.include(Schema.decodeUnknownSync(Schema.Struct({ error: Schema.String }))(reply.body).error, "cannot check stored credentials")
      }).pipe(Effect.provide(worldLayer(world)))
    }),
  )
})
