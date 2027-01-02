// aws-gate.md §10 step 7 (C74): the policy, approval and grant stores, the
// agent API and the pages keyed by gate. A GitHub and an AWS approval sit in
// one queue and each signs on the vault page; the AWS policy is edited,
// reviewed, proposed and signed beside GitHub's, which stays as it was.
import { approvalBatchChallenge, AuthorizeRequest, type AuthorizeResponse, challengeDigest, parseCanonicalJson } from "@scro/core"
import { AgentProposals, agentPaths, ProposalCreated } from "@scro/core/github"
import { assert, beforeEach, describe, it } from "@effect/vitest"
import { Effect, Option, Result, Schema } from "effect"
import { Base64Url } from "effect/encoding"
import { TestAgent } from "../../test/agent"
import { awsAccount, awsCall, awsPolicy, testAws, testAwsGate, withAwsGate } from "../../test/aws-gate"
import {
  approvalDetail,
  approve,
  callFor,
  decode,
  newAuthenticator,
  nowRead,
  queue,
  setUp,
  signDraft,
  tap,
  TestBrowser,
  TestWorld,
  vaultCall,
  worldLayer,
} from "../../test/harness"
import { ActivityReply } from "../lib/activity-api"
import { getActivity } from "./activity"
import { handlerFor } from "./authorize/flow"
import { type GithubGateServices, type GithubGateTypes, githubGate, githubModule } from "./github/gate"
import type { ServedGate } from "./authorize/served-gate"
import { createPolicyDraft, getPolicy, reviewPolicy } from "./policy/handlers"
import { createProposalDraft, getProposal, listProposals } from "./policy/proposals"

const shaA = "a".repeat(40)

const world = () => {
  const w = new TestWorld()
  w.setPullRequest({ repo: "octo/hello", number: 12, base: "main", headSha: shaA, title: "Fix typo", labels: [] })
  return w
}

const layer = () => worldLayer(world(), undefined, withAwsGate)

/** GitHub's gate with asks that answer at once, so a test needs no hold. */
const github: ServedGate<GithubGateTypes, GithubGateServices> = { ...githubGate, module: { ...githubModule, holdMillis: 0 } }

const githubFlow = handlerFor(github)
const awsFlow = handlerFor(testAwsGate)

const decideGithub = (call: AuthorizeRequest) =>
  Effect.gen(function* () {
    const { outcome } = yield* githubFlow.decide(call, new AbortController().signal)
    return yield* githubFlow.answer(call, outcome)
  })

const decideAws = (call: AuthorizeRequest) =>
  Effect.gen(function* () {
    const { outcome } = yield* awsFlow.decide(call, new AbortController().signal)
    return yield* awsFlow.answer(call, outcome)
  })

const mergeCall = () =>
  Schema.decodeUnknownSync(AuthorizeRequest)(
    callFor({
      method: "PUT",
      url: "https://api.github.com/repos/octo/hello/pulls/12/merge",
      body: JSON.stringify({ sha: shaA, merge_method: "squash" }),
    }),
  )

const decision = (answer: AuthorizeResponse) => answer.decision

const signedIn = Effect.gen(function* () {
  const browser = new TestBrowser()
  const phone = newAuthenticator()
  assert.strictEqual((yield* setUp(browser, phone)).status, 200)
  return { browser, phone }
})

/** Signs `policy` as the AWS gate's version after `base` on the vault page. */
const signAws = (browser: TestBrowser, phone: ReturnType<typeof newAuthenticator>, base: number | null, policy: unknown) =>
  Effect.gen(function* () {
    const draft = yield* browser.post(createPolicyDraft, "/api/policy/drafts", { gate: "aws", base, policy, regions: { "aws-main": "us-east-1" } })
    assert.strictEqual(draft.status, 200)
    return yield* signDraft(phone, draft, true)
  })

const AwsInForce = Schema.Struct({ gate: Schema.String, gates: Schema.Array(Schema.String), version: Schema.NullOr(Schema.Int) })

const GetSecret = "secretsmanager GetSecretValue"

describe("two gates", () => {
  // The fake AWS keeps the answers another test file set.
  beforeEach(() => testAws.reset())

  it.effect("a GitHub and an AWS approval sit in one queue and each signs on the vault page", () =>
    Effect.gen(function* () {
      const { browser, phone } = yield* signedIn
      assert.strictEqual((yield* signAws(browser, phone, null, awsPolicy)).status, 200)

      assert.strictEqual(decision(yield* decideGithub(mergeCall())), "deny")
      const secret = yield* awsCall(GetSecret)
      assert.strictEqual(decision(yield* decideAws(secret)), "deny")

      const pending = (yield* queue(browser)).agents.flatMap((a) => a.approvals)
      assert.deepStrictEqual(
        pending.map((a) => a.gate),
        ["github", "aws"],
      )
      const [merge, read] = pending
      if (merge === undefined || read === undefined) return assert.fail("two approvals")

      const detail = yield* approvalDetail(browser, read.id)
      assert.strictEqual(detail.gate, "aws")
      assert.strictEqual(detail.grantAction, "secret.read")
      assert.deepStrictEqual(detail.grantWidths, ["exact"])
      assert.isAbove(detail.view.length, 0)
      assert.deepStrictEqual(
        detail.agentPending.map((a) => a.id),
        [merge.id, read.id],
      )

      const awsBegun = yield* vaultCall("approval.begin", { approval_id: read.id })
      const model = Schema.decodeUnknownSync(
        Schema.Struct({ model: Schema.Struct({ gate: Schema.String, grant: Schema.Struct({ choices: Schema.Array(Schema.Struct({ width: Schema.String })) }) }) }),
      )(awsBegun.body).model
      assert.deepStrictEqual([model.gate, model.grant.choices.map((c) => c.width)], ["aws", ["exact"]])
      assert.strictEqual((yield* approve(browser, phone, merge.id)).status, 200)
      assert.strictEqual((yield* approve(browser, phone, read.id, { minutes: 30, uses: 5, width: "exact" })).status, 200)
      assert.deepStrictEqual((yield* queue(browser)).agents.flatMap((a) => a.approvals), [])

      // The approval lets the retry through once; the grant covers the next ones.
      assert.strictEqual(decision(yield* decideAws(secret)), "allow")
      assert.strictEqual(decision(yield* decideAws(yield* awsCall(GetSecret))), "allow")
      const activity = yield* browser.get(getActivity, "/api/activity").pipe(Effect.flatMap(decode(ActivityReply)))
      assert.deepStrictEqual(
        (yield* nowRead(browser)).allowed.flatMap((g) => (g.kind === "until" ? [[g.kind, g.gate, g.action, g.used, g.uses]] : [])),
        [["until", "aws", "secret.read", 1, 5]],
      )
      assert.deepStrictEqual(
        activity.history.map((h) => h.id).toSorted(),
        [merge.id, read.id].toSorted(),
      )
    }).pipe(Effect.provide(layer())),
  )

  it.effect("an AWS grant the policy does not offer is refused at approval.finish", () =>
    Effect.gen(function* () {
      const { browser, phone } = yield* signedIn
      assert.strictEqual((yield* signAws(browser, phone, null, awsPolicy)).status, 200)
      assert.strictEqual(decision(yield* decideAws(yield* awsCall(GetSecret))), "deny")
      const [read] = (yield* queue(browser)).agents.flatMap((a) => a.approvals)
      if (read === undefined) return assert.fail("an approval")
      const reply = yield* approve(browser, phone, read.id, { minutes: 61, uses: 5, width: "exact" })
      assert.strictEqual(reply.status, 409)
    }).pipe(Effect.provide(layer())),
  )

  it.effect("the AWS policy is edited, reviewed and signed on its own versions, GitHub's untouched", () =>
    Effect.gen(function* () {
      const { browser, phone } = yield* signedIn
      const before = yield* browser.get(getPolicy, "/api/policy?gate=aws").pipe(Effect.flatMap(decode(AwsInForce)))
      assert.deepStrictEqual(before, { gate: "aws", gates: ["github", "aws", "gcp", "googleworkspace", "azure", "cloudflare", "railway", "fly", "hetzner", "slack", "ssbroker", "polar", "llm", "mcp", "pg", "ssh"], version: null })
      assert.strictEqual(yield* signAws(browser, phone, null, awsPolicy).pipe(Effect.map((r) => r.body)).pipe(Effect.map(JSON.stringify)), '{"version":1}')

      const ssmRun = { action: "ssm.run", account: awsAccount, when: { document: "MyDoc", instance: "i-1" }, mode: "allow" }
      const next = { ...awsPolicy, rules: [ssmRun] }
      const review = yield* browser.post(reviewPolicy, "/api/policy/review", { gate: "aws", base: 1, policy: next })
      const Review = Schema.Struct({
        loosens: Schema.Boolean,
        lines: Schema.Array(Schema.Struct({ text: Schema.String, loosens: Schema.Boolean, loopholes: Schema.Array(Schema.Struct({ action: Schema.String })) })),
      })
      const reviewed = yield* decode(Review)(review)
      assert.isTrue(reviewed.loosens)
      assert.deepStrictEqual(
        reviewed.lines.flatMap((l) => l.loopholes.map((x) => x.action)),
        ["ssm.run"],
      )

      const draft = yield* browser.post(createPolicyDraft, "/api/policy/drafts", { gate: "aws", base: 1, policy: next })
      const { draftId } = yield* decode(Schema.Struct({ draftId: Schema.String }))(draft)
      const begun = Schema.decodeUnknownSync(
        Schema.Struct({
          model: Schema.Struct({
            gate: Schema.String,
            signed: Schema.Struct({ change: Schema.String }),
            context: Schema.Array(Schema.Struct({ label: Schema.String })),
          }),
        }),
      )((yield* vaultCall("policy.begin", { draft_id: draftId })).body).model
      const change = Schema.decodeUnknownSync(Schema.Struct({ gate: Schema.String, base: Schema.Int }))(
        Result.getOrThrow(parseCanonicalJson(begun.signed.change)),
      )
      assert.deepStrictEqual([begun.gate, change.gate, change.base], ["aws", "aws", 1])
      assert.isTrue(begun.context.some((line) => line.label.startsWith("Loophole warning")))
      assert.strictEqual((yield* signDraft(phone, draft, true)).status, 200)

      assert.strictEqual((yield* browser.get(getPolicy, "/api/policy?gate=aws").pipe(Effect.flatMap(decode(AwsInForce)))).version, 2)
      assert.strictEqual((yield* browser.get(getPolicy, "/api/policy").pipe(Effect.flatMap(decode(AwsInForce)))).version, null)
      // A GitHub policy as the AWS gate's is refused, and an unknown gate is 404.
      const github = yield* browser.post(reviewPolicy, "/api/policy/review", { gate: "aws", base: 2, policy: { rules: [], owners: [] } })
      assert.strictEqual(github.status, 400)
      assert.strictEqual((yield* browser.post(reviewPolicy, "/api/policy/review", { gate: "nosuch", base: null, policy: {} })).status, 404)
    }).pipe(Effect.provide(layer())),
  )

  it.effect("a deny written with a secret suffix warns in the review and the vault page's ceremony, before the tap (spar-17 §3)", () =>
    Effect.gen(function* () {
      const { browser, phone } = yield* signedIn
      assert.strictEqual((yield* signAws(browser, phone, null, awsPolicy)).status, 200)
      const next = { ...awsPolicy, rules: [...awsPolicy.rules, { action: "secret.read", when: { secret: "prod/db-AbCdEf" }, mode: "deny" }] }
      const Warnings = Schema.Struct({ ruleWarnings: Schema.Array(Schema.Struct({ change: Schema.String, loophole: Schema.Struct({ risk: Schema.String }) })) })
      const reviewed = yield* decode(Warnings)(yield* browser.post(reviewPolicy, "/api/policy/review", { gate: "aws", base: 1, policy: next }))
      assert.deepStrictEqual(reviewed.ruleWarnings.map((w) => w.change), ["deny secret.read"])
      assert.include(reviewed.ruleWarnings[0]?.loophole.risk ?? "", "prod/db-AbCdEf")

      const draft = yield* browser.post(createPolicyDraft, "/api/policy/drafts", { gate: "aws", base: 1, policy: next })
      const { draftId } = yield* decode(Schema.Struct({ draftId: Schema.String }))(draft)
      const begun = Schema.decodeUnknownSync(
        Schema.Struct({ model: Schema.Struct({ context: Schema.Array(Schema.Struct({ label: Schema.String, text: Schema.String, tone: Schema.String })) }) }),
      )((yield* vaultCall("policy.begin", { draft_id: draftId })).body).model
      const [line] = begun.context.filter((l) => l.label.startsWith("Loophole warning"))
      assert.deepInclude(line ?? {}, { label: "Loophole warning: deny secret.read", tone: "warning" })
      assert.include(line?.text ?? "", "Write the bare name, prod/db, to catch both.")
    }).pipe(Effect.provide(layer())),
  )

  it.effect("an agent proposes an AWS edit, the person signs it, and a high-impact allow carries inRed confirmation", () =>
    Effect.gen(function* () {
      const { browser, phone } = yield* signedIn
      assert.strictEqual((yield* signAws(browser, phone, null, awsPolicy)).status, 200)
      const laptop = new TestAgent("laptop")
      const rule = { action: "ssm.run", account: awsAccount, when: { document: "MyDoc" }, mode: "ask" }
      const created = yield* laptop.post(agentPaths.proposals, { gate: "aws", reason: "Ask before running MyDoc", edits: [{ _tag: "AddRule", rule }] })
      assert.strictEqual(created.status, 201)
      const { id } = yield* decode(ProposalCreated)(created)

      const highImpact = yield* laptop.post(agentPaths.proposals, {
        gate: "aws",
        reason: "Read secrets freely",
        edits: [{ _tag: "AddRule", rule: { action: "secret.read", account: awsAccount, mode: "allow" } }],
      })
      assert.strictEqual(highImpact.status, 201)
      const { id: highImpactId } = yield* decode(ProposalCreated)(highImpact)

      const bundled = yield* laptop.post(agentPaths.proposals, {
        gate: "aws",
        reason: "Hide secret read inside routine edit",
        edits: [
          { _tag: "AddRule", rule },
          { _tag: "AddRule", rule: { action: "secret.read", account: awsAccount, mode: "allow" } },
        ],
      })
      assert.strictEqual(bundled.status, 400)

      const mine = yield* laptop.get(agentPaths.proposals).pipe(Effect.flatMap(decode(AgentProposals)))
      assert.deepStrictEqual(
        mine.proposals.map((p) => [p.id, p.gate]).toSorted(),
        [
          [id, "aws"],
          [highImpactId, "aws"],
        ].toSorted(),
      )
      const listed = yield* browser.get(listProposals, "/api/proposals").pipe(
        Effect.flatMap(decode(Schema.Struct({ proposals: Schema.Array(Schema.Struct({ id: Schema.String, gate: Schema.String })) }))),
      )
      assert.deepStrictEqual(
        listed.proposals.map((p) => [p.id, p.gate]).toSorted(),
        [
          [id, "aws"],
          [highImpactId, "aws"],
        ].toSorted(),
      )
      const ProposalDetailCheck = Schema.Struct({
        editLines: Schema.Array(Schema.String),
        inRed: Schema.Array(Schema.String),
        review: Schema.Struct({ loosens: Schema.Boolean }),
      })
      const detail = yield* browser.get(getProposal, `/api/proposal?id=${id}`).pipe(Effect.flatMap(decode(ProposalDetailCheck)))
      assert.deepStrictEqual(detail.editLines, [`AddRule ask ssm.run on account ${awsAccount}, document MyDoc`])
      assert.deepStrictEqual(detail.inRed, [])
      // ssm.run is deny by default: an ask rule for one document loosens it.
      assert.isTrue(detail.review.loosens)

      const highImpactDetail = yield* browser.get(getProposal, `/api/proposal?id=${highImpactId}`).pipe(Effect.flatMap(decode(ProposalDetailCheck)))
      assert.deepStrictEqual(highImpactDetail.inRed, [`AddRule allow secret.read on account ${awsAccount}`])

      const draft = yield* browser.post(createProposalDraft, "/api/proposals/draft", { proposalId: id })
      assert.strictEqual((yield* signDraft(phone, draft, false)).status, 409)
      assert.strictEqual((yield* signDraft(phone, (yield* browser.post(createProposalDraft, "/api/proposals/draft", { proposalId: id })), true)).status, 200)
      const applied = yield* laptop.get(agentPaths.proposals).pipe(Effect.flatMap(decode(AgentProposals)))
      assert.strictEqual(applied.proposals.find((p) => p.id === id)?.state._tag, "Applied")
      const aws = yield* laptop.get(`${agentPaths.policy}?gate=aws`).pipe(
        Effect.flatMap(decode(Schema.Struct({ gate: Schema.String, version: Schema.Int, policy: Schema.Struct({ rules: Schema.Array(Schema.Unknown) }) }))),
      )
      assert.deepStrictEqual([aws.gate, aws.version, aws.policy.rules.at(-1)], ["aws", 2, rule])
    }).pipe(Effect.provide(layer())),
  )

  it.effect("approves a cross-gate heterogeneous GitHub + AWS batch atomically with one passkey tap", () =>
    Effect.gen(function* () {
      const { browser, phone } = yield* signedIn
      assert.strictEqual((yield* signAws(browser, phone, null, awsPolicy)).status, 200)
      assert.strictEqual(decision(yield* decideGithub(mergeCall())), "deny")
      assert.strictEqual(decision(yield* decideAws(yield* awsCall(GetSecret))), "deny")

      const pending = (yield* queue(browser)).agents.flatMap((a) => a.approvals)
      assert.deepStrictEqual(pending.map((a) => a.gate), ["github", "aws"])
      const [gh, aws] = pending
      if (gh === undefined || aws === undefined) return assert.fail("expected two approvals")

      const BatchBegun = Schema.Struct({
        ceremony_id: Schema.String,
        batch_kind: Schema.Literal("approval.batch"),
        heterogeneous: Schema.Literal(true),
        has_high_impact: Schema.Boolean,
        auto_return_allowed: Schema.Literal(false),
        members: Schema.Array(
          Schema.Struct({
            approval_id: Schema.String,
            gate: Schema.String,
            high_impact: Schema.Boolean,
            model: Schema.Struct({
              signed: Schema.Struct({ change: Schema.String, nonce: Schema.String }),
            }),
          }),
        ),
      })

      const begun = yield* vaultCall("approvals.begin", {
        approval_ids: [gh.id, aws.id],
        mode: "batch",
      }).pipe(Effect.flatMap(decode(BatchBegun)))

      assert.strictEqual(begun.members.length, 2)
      assert.deepStrictEqual(begun.members.map((m) => m.gate).toSorted(), ["aws", "github"])
      assert.isFalse(begun.auto_return_allowed)
      assert.isTrue(begun.has_high_impact)

      const digests = yield* Effect.forEach(begun.members, (m) =>
        Effect.gen(function* () {
          const intent = Result.getOrThrow(parseCanonicalJson(m.model.signed.change))
          const digest = yield* challengeDigest({
            intent,
            grantScope: null,
            nonce: Result.getOrThrow(Base64Url.decode(m.model.signed.nonce)),
          })
          return { id: m.approval_id, digest }
        }),
      )
      const challenge = yield* approvalBatchChallenge(digests)
      const assertion = yield* tap(phone, Base64Url.encode(challenge))
      const finished = yield* vaultCall("approvals.finish", {
        ceremony_id: begun.ceremony_id,
        confirm_high_impact: true,
        assertion,
      })
      assert.strictEqual(finished.status, 200)
      assert.deepStrictEqual(finished.body, { ok: true })

      const ghStore = yield* githubGate.approvals
      const awsStore = yield* testAwsGate.approvals
      assert.strictEqual(Option.getOrThrow(yield* ghStore.find(gh.id)).state._tag, "Approved")
      assert.strictEqual(Option.getOrThrow(yield* awsStore.find(aws.id)).state._tag, "Approved")
    }).pipe(Effect.provide(layer())),
  )
})
