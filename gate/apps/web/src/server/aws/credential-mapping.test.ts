/**
 * An agent's proposal of a credential's first account
 * (`decisions/aws-initial-map-proposal.md`), from the agent API to the
 * signed version: what is refused at the proposal, at the draft and at the
 * finish call; and that no grant follows the machine to the newly mapped key.
 */
import type { AuthorizeRequest } from "@scro/core"
import { parseCanonicalJson } from "@scro/core"
import type { AwsPolicyEdit, AwsRule } from "@scro/core/aws"
import { agentPaths, ProposalCreated } from "@scro/core/github"
import { assert, beforeEach, describe, it } from "@effect/vitest"
import { Effect, Option, Result, Schema } from "effect"
import { TestAgent } from "../../../test/agent"
import { awsAccount, awsCall, awsPolicy, awsStamp, callerIdentity, testAws, testAwsGate, withAwsGate } from "../../../test/aws-gate"
import {
  approve,
  decode,
  queue,
  setUpPhone,
  signDraft,
  tap,
  type TestBrowser,
  TestWorld,
  vaultCall,
  worldLayer,
} from "../../../test/harness"
import type { SoftwareAuthenticator } from "../../../test/software-authenticator"
import { handlerFor } from "../authorize/flow"
import { sha256Base64Url } from "../crypto"
import { createPolicyDraft, getPolicy } from "../policy/handlers"
import { createProposalDraft, getProposal } from "../policy/proposals"
import type { ProxyCredential } from "../proxy-credentials"

const second = "aws-second"
const secondStamp = "6b".repeat(16)
const rotatedStamp = "7c".repeat(16)
const otherAccount = "210987654321"
const map: AwsPolicyEdit = { _tag: "MapCredential", credential: second, account: awsAccount }

const held = (id: string, stamp: string, agents: ReadonlyArray<string>): ProxyCredential => ({
  id,
  gate: "aws",
  group: "",
  label: "",
  sts_regions: ["eu-west-1"],
  stamp,
  agents,
})
const main = held("aws-main", awsStamp, ["laptop"])

/** A world whose proxy process holds `aws-main` and `aws-second`, both keys of `awsAccount` on `laptop`. */
const worldOf = () => {
  const world = new TestWorld()
  world.proxyCredentials = Option.some([main, held(second, secondStamp, ["ci", "laptop"])])
  return world
}

/** STS signs with `stamp` for `aws-second`, and names `account`. */
const stsAnswers = (stamp: string, account = awsAccount) => {
  testAws.answer = (credentialId, request) =>
    request.operation === "sts:GetCallerIdentity" ? (credentialId === second ? callerIdentity(account, stamp) : callerIdentity(awsAccount)) : undefined
}

const signAws = (browser: TestBrowser, phone: SoftwareAuthenticator, base: number | null, policy: unknown) =>
  Effect.gen(function* () {
    const draft = yield* browser.post(createPolicyDraft, "/api/policy/drafts", { gate: "aws", base, policy, regions: { "aws-main": "us-east-1" } })
    const reply = yield* signDraft(phone, draft, true)
    assert.strictEqual(reply.status, 200)
  })

/** `aws-main` is mapped, `aws-second` is not, and `rules` stand besides the defaults. */
const started = (rules: ReadonlyArray<AwsRule> = []) =>
  Effect.gen(function* () {
    const { browser, phone } = yield* setUpPhone
    yield* signAws(browser, phone, null, { ...awsPolicy, rules: [...awsPolicy.rules, ...rules] })
    return { browser, phone }
  })

const propose = (edits: ReadonlyArray<unknown>, agent = "laptop") =>
  new TestAgent(agent).post(agentPaths.proposals, { gate: "aws", reason: "Use the second key", edits })

const proposed = Effect.gen(function* () {
  const reply = yield* propose([map])
  assert.strictEqual(reply.status, 201, JSON.stringify(reply.body))
  return (yield* decode(ProposalCreated)(reply)).id
})

const draftOf = (browser: TestBrowser, proposalId: string) => browser.post(createProposalDraft, "/api/proposals/draft", { proposalId })

const Begun = Schema.Struct({
  ceremony_id: Schema.String,
  model: Schema.Struct({
    signed: Schema.Struct({ change: Schema.String }),
    view: Schema.Array(Schema.Struct({ items: Schema.Array(Schema.Struct({ ref: Schema.String })) })),
    context: Schema.Array(Schema.Struct({ label: Schema.String, text: Schema.String, tone: Schema.String })),
  }),
})

const begun = (browser: TestBrowser, proposalId: string) =>
  Effect.gen(function* () {
    const { draftId } = yield* decode(Schema.Struct({ draftId: Schema.String }))(yield* draftOf(browser, proposalId))
    return yield* decode(Begun)(yield* vaultCall("policy.begin", { draft_id: draftId }))
  })

const finish = (phone: SoftwareAuthenticator, ceremony: typeof Begun.Type, confirm = true) =>
  Effect.gen(function* () {
    const assertion = yield* tap(phone, sha256Base64Url(ceremony.model.signed.change))
    return yield* vaultCall("policy.finish", { ceremony_id: ceremony.ceremony_id, confirm_loosening: confirm, assertion })
  })

const Refusal = Schema.Struct({ error: Schema.String, message: Schema.String })
const InForce = Schema.Struct({
  version: Schema.Int,
  policy: Schema.Struct({ credentials: Schema.optionalKey(Schema.Array(Schema.Struct({ credential: Schema.String, account: Schema.String }))) }),
})
const inForce = (browser: TestBrowser) => browser.get(getPolicy, "/api/policy?gate=aws").pipe(Effect.flatMap(decode(InForce)))

describe("an agent proposes a credential's first account", () => {
  // The fake AWS keeps the answers another test file set.
  beforeEach(() => {
    testAws.reset()
    stsAnswers(secondStamp)
  })

  it.effect("the person reads the reach in red, signs it with the evidence, and the credential is mapped", () =>
    Effect.gen(function* () {
      const { browser, phone } = yield* started([{ action: "secret.read", account: awsAccount, when: { agent: "ci" }, mode: "allow" }])
      const id = yield* proposed
      const detail = yield* browser
        .get(getProposal, `/api/proposal?id=${id}`)
        .pipe(Effect.flatMap(decode(Schema.Struct({ inRed: Schema.Array(Schema.String), review: Schema.Struct({ loosens: Schema.Boolean }) }))))
      assert.strictEqual(detail.inRed[0], `MapCredential ${second} to account ${awsAccount}`)
      assert.isTrue(detail.inRed.some((line) => line.startsWith("ci may do this without asking you: secret.read")))
      assert.isTrue(detail.review.loosens)

      const unconfirmed = yield* finish(phone, yield* begun(browser, id), false)
      assert.strictEqual(unconfirmed.status, 409)

      const ceremony = yield* begun(browser, id)
      const reach = ceremony.model.context.filter((line) => line.label === "What this changes")
      assert.deepStrictEqual(reach.map((line) => line.text), detail.inRed.slice(1))
      assert.isTrue(reach.every((line) => line.tone === "danger"))
      assert.isTrue(ceremony.model.view.some((section) => section.items.some((item) => item.ref === "/evidence")))
      const signed = Schema.decodeUnknownSync(
        Schema.Struct({ base: Schema.Int, evidence: Schema.Struct({ credential: Schema.String, stamp: Schema.String, account: Schema.String, region: Schema.String, agents: Schema.Array(Schema.String) }) }),
      )(Result.getOrThrow(parseCanonicalJson(ceremony.model.signed.change)))
      assert.deepStrictEqual(signed, {
        base: 1,
        evidence: { credential: second, stamp: secondStamp, account: awsAccount, region: "eu-west-1", agents: ["ci", "laptop"] },
      })

      assert.strictEqual((yield* finish(phone, ceremony)).status, 200)
      assert.deepStrictEqual(yield* inForce(browser), {
        version: 2,
        policy: { credentials: [{ credential: "aws-main", account: awsAccount }, { credential: second, account: awsAccount }] },
      })
    }).pipe(Effect.provide(worldLayer(worldOf(), undefined, withAwsGate))),
  )

  it.effect("refuses extra edits, a mapped credential, and one this machine does not hold, before it asks STS", () =>
    Effect.gen(function* () {
      yield* started()
      testAws.seen.length = 0
      const rule = { _tag: "AddRule", rule: { action: "secret.read", account: awsAccount, mode: "deny" } }
      const cases: ReadonlyArray<readonly [ReadonlyArray<unknown>, string, string?]> = [
        [[map, rule], "only edit"],
        [[rule, map], "only edit"],
        [[map, { ...map, credential: "aws-third" }], "only edit"],
        [[{ ...map, credential: "aws-main", account: otherAccount }], "already maps aws-main"],
        [[{ ...map, credential: "aws-main" }], "already maps aws-main"],
        [[map], "holds no AWS credential aws-second", "phone"],
        [[{ ...map, credential: "aws-none" }], "holds no AWS credential aws-none"],
        [[{ _tag: "UnmapCredential", credential: "aws-main" }], "Invalid request body"],
      ]
      for (const [edits, said, agent] of cases) {
        const reply = yield* propose(edits, agent)
        assert.strictEqual(reply.status, 400, said)
        assert.include(JSON.stringify(reply.body), said)
      }
      assert.deepStrictEqual(testAws.seen, [])
    }).pipe(Effect.provide(worldLayer(worldOf(), undefined, withAwsGate))),
  )

  const refusedAtPropose = (name: string, arrange: (world: TestWorld) => void, said: string, rules: ReadonlyArray<AwsRule> = []) => {
    const world = worldOf()
    it.effect(`refuses the proposal when ${name}`, () =>
      Effect.gen(function* () {
        yield* started(rules)
        arrange(world)
        const reply = yield* propose([map])
        assert.strictEqual(reply.status, 400)
        assert.include(JSON.stringify(reply.body), said)
      }).pipe(Effect.provide(worldLayer(world, undefined, withAwsGate))),
    )
  }
  refusedAtPropose("STS names another account", () => stsAnswers(secondStamp, otherAccount), "is not in account")
  refusedAtPropose("STS does not answer", () => (testAws.answer = () => undefined), "could not check on AWS")
  refusedAtPropose("STS was asked with another key pair", () => stsAnswers(rotatedStamp), "changed while scro checked")
  refusedAtPropose("the credentials cannot be read", (w) => (w.proxyCredentials = Option.none()), "could not read which machines")
  refusedAtPropose(
    "the proxy process names no stamp or machines",
    (w) => (w.proxyCredentials = Option.some([{ id: second, gate: "aws", group: "", label: "", sts_regions: ["eu-west-1"] }])),
    "holds no AWS credential",
  )
  refusedAtPropose(
    "the credential's rules allow no regional STS endpoint",
    (w) => (w.proxyCredentials = Option.some([{ id: second, gate: "aws", group: "", label: "", stamp: secondStamp, agents: ["laptop"] }])),
    "no regional STS endpoint",
  )
  refusedAtPropose("it would lift a deny", () => undefined, "would lift that deny", [{ action: "secret.read", account: otherAccount, mode: "deny" }])

  const refusedAtFinish = (name: string, change: (world: TestWorld) => void) => {
    const world = worldOf()
    it.effect(`stores nothing when ${name} after the person opened it`, () =>
      Effect.gen(function* () {
        const { browser, phone } = yield* started()
        const ceremony = yield* begun(browser, yield* proposed)
        change(world)
        const reply = yield* finish(phone, ceremony)
        assert.strictEqual(reply.status, 409)
        assert.strictEqual((yield* decode(Refusal)(reply)).error, "stale_proposal")
        assert.deepStrictEqual(yield* inForce(browser), { version: 1, policy: { credentials: [{ credential: "aws-main", account: awsAccount }] } })
      }).pipe(Effect.provide(worldLayer(world, undefined, withAwsGate))),
    )
  }
  refusedAtFinish("the key pair was rotated", (w) => {
    w.proxyCredentials = Option.some([main, held(second, rotatedStamp, ["ci", "laptop"])])
    stsAnswers(rotatedStamp)
  })
  refusedAtFinish("another machine got the credential", (w) => {
    w.proxyCredentials = Option.some([main, held(second, secondStamp, ["ci", "laptop", "phone"])])
  })
  refusedAtFinish("the proposing machine lost the credential", (w) => {
    w.proxyCredentials = Option.some([main, held(second, secondStamp, ["ci"])])
  })
  refusedAtFinish("STS names another account", () => stsAnswers(secondStamp, otherAccount))
  refusedAtFinish("STS does not answer", () => {
    testAws.answer = () => undefined
  })

  it.effect("stores nothing over a newer version, and gathers the evidence again for each draft", () =>
    Effect.gen(function* () {
      const { browser, phone } = yield* started()
      const id = yield* proposed
      const ceremony = yield* begun(browser, id)
      testAws.answer = () => undefined
      assert.strictEqual((yield* draftOf(browser, id)).status, 409)
      stsAnswers(secondStamp)
      yield* signAws(browser, phone, 1, { ...awsPolicy, rules: [...awsPolicy.rules, { action: "secret.read", account: awsAccount, mode: "deny" }] })
      const reply = yield* finish(phone, ceremony)
      assert.deepStrictEqual([reply.status, (yield* decode(Refusal)(reply)).error], [409, "stale_proposal"])
      assert.strictEqual((yield* draftOf(browser, id)).status, 409)
      assert.strictEqual((yield* inForce(browser)).version, 2)
    }).pipe(Effect.provide(worldLayer(worldOf(), undefined, withAwsGate))),
  )

  it.effect("refuses a withdrawn proposal with closed_proposal at finish without calling STS", () =>
    Effect.gen(function* () {
      const { browser, phone } = yield* started()
      const id = yield* proposed
      const ceremony = yield* begun(browser, id)
      const withdrawn = yield* new TestAgent("laptop").post(`${agentPaths.proposals}/${id}/withdraw`, {})
      assert.strictEqual(withdrawn.status, 200)
      testAws.seen.length = 0
      testAws.answer = () => undefined
      const reply = yield* finish(phone, ceremony)
      assert.deepStrictEqual([reply.status, (yield* decode(Refusal)(reply)).error], [409, "closed_proposal"])
      assert.deepStrictEqual(testAws.seen, [])
      assert.strictEqual((yield* inForce(browser)).version, 1)
    }).pipe(Effect.provide(worldLayer(worldOf(), undefined, withAwsGate))),
  )
})

const flow = handlerFor(testAwsGate)
const decide = (call: AuthorizeRequest) =>
  Effect.gen(function* () {
    const { outcome } = yield* flow.decide(call, new AbortController().signal)
    return (yield* flow.answer(call, outcome)).decision
  })

const withKey = (call: AuthorizeRequest, id: string, stamp: string): AuthorizeRequest => ({ ...call, credential_ids: [id], credential_stamps: { [id]: stamp } })

describe("a grant and a newly mapped key of the same machine and account", () => {
  beforeEach(() => {
    testAws.reset()
    stsAnswers(secondStamp)
  })

  const world = worldOf()
  for (const [operation, rules, width] of [
    ["secretsmanager GetSecretValue", [], "exact"],
    ["bedrock-runtime Converse", [{ action: "bedrock.invoke", account: awsAccount, mode: "ask" }], "anyModelAnyRegion"],
  ] satisfies ReadonlyArray<readonly [string, ReadonlyArray<AwsRule>, string]>) {
    it.effect(`${operation}: the identical request on the second key asks again`, () =>
      Effect.gen(function* () {
        const { browser, phone } = yield* started(rules)
        const call = yield* awsCall(operation)
        const pending = Effect.map(queue(browser), (q) => q.agents.flatMap((a) => a.approvals.map((p) => p.id)))
        assert.strictEqual(yield* decide(call), "deny")
        const [approval] = yield* pending
        if (approval === undefined) return assert.fail("no approval")
        assert.strictEqual((yield* approve(browser, phone, approval, { minutes: 15, uses: 5, width })).status, 200)
        // The approval lets the first retry through; the grant covers the next one.
        assert.strictEqual(yield* decide(call), "allow")
        assert.strictEqual(yield* decide(call), "allow")

        assert.strictEqual((yield* finish(phone, yield* begun(browser, yield* proposed))).status, 200)
        assert.deepStrictEqual(yield* pending, [])
        assert.strictEqual(yield* decide(withKey(call, second, secondStamp)), "deny")
        assert.strictEqual((yield* pending).length, 1)
        assert.strictEqual(yield* decide(call), "allow")

        // A rotation of the first key ends what the grant covers too.
        testAws.answer = () => callerIdentity(awsAccount, rotatedStamp)
        assert.strictEqual(yield* decide(withKey(call, "aws-main", rotatedStamp)), "deny")
      }).pipe(Effect.provide(worldLayer(world, undefined, withAwsGate))),
    )
  }
})
