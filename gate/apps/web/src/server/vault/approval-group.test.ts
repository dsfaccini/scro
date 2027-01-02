/**
 * The group tap (C487, `proxy/docs/vault-relay.md` §3): `approvals.begin`
 * and `approvals.finish` approve an approval group, the same agent's asked
 * action on the same repo, each once, with one assertion over the approval
 * group challenge.
 */
import { readFileSync } from "node:fs"
import {
  approvalBatchChallenge,
  approvalBatchChange,
  approvalGroupChallenge,
  approvalGroupChange,
  challengeDigest,
  parseCanonicalJson,
} from "@scro/core"
import { defaultPolicy } from "@scro/core/github"
import { assert, describe, it } from "@effect/vitest"
import { Effect, Fiber, Layer, Option, Result, Schema } from "effect"
import { Base64Url } from "effect/encoding"
import { SqlClient } from "effect/sql"
import {
  approvalDetail,
  brokerCall,
  decode,
  enroll,
  holding,
  newAuthenticator,
  pendingApprovals,
  runOutHold,
  setUp,
  setUpPhone,
  signIn,
  signPolicy,
  tap,
  TestBrowser,
  TestWorld,
  vaultCall,
  worldLayer,
} from "../../../test/harness"
import { ApprovalStore } from "../approvals/store"
import { anyGate, Gates } from "../gate-registry"
import { servedGates } from "../gates"
import { githubGate } from "../github/gate"

/**
 * The served gates with a GitHub approval store that, at the second look at
 * `moving.id`, first lets another request join that approval: for a finish,
 * after its checks and before that member's own approval.
 */
const moving = { id: "", looks: 0 }
const joinsMidFinish = Layer.succeed(Gates, [
  anyGate({
    ...githubGate,
    approvals: Effect.map(githubGate.approvals, (store) => ({
      ...store,
      find: (id: string) =>
        Effect.gen(function* () {
          if (id === moving.id && ++moving.looks === 2) {
            const record = Option.getOrThrow(yield* store.find(id))
            yield* store.joined(id, "req_another", record.intentText, "another-fingerprint")
          }
          return yield* store.find(id)
        }),
    })),
  }),
  ...servedGates.filter((g) => g.id !== githubGate.module.id),
])

const Refusal = Schema.Struct({ error: Schema.String, message: Schema.String })
const refusal = (reply: { readonly status: number; readonly body: unknown }) => [reply.status, Schema.decodeUnknownSync(Refusal)(reply.body).error]

const GroupBegun = Schema.Struct({
  ceremony_id: Schema.String,
  members: Schema.Array(
    Schema.Struct({
      approval_id: Schema.String,
      model: Schema.Struct({
        ceremony: Schema.Literal("approval"),
        grant: Schema.Null,
        signed: Schema.Struct({ change: Schema.String, nonce: Schema.String }),
        context: Schema.Array(Schema.Struct({ label: Schema.String, text: Schema.String })),
      }),
    }),
  ),
})

const SingleBegun = Schema.Struct({
  model: Schema.Struct({
    grant: Schema.NullOr(Schema.Unknown),
    context: Schema.Array(Schema.Struct({ label: Schema.String, text: Schema.String })),
  }),
})

const merge = (pr: number) => ({
  method: "PUT",
  url: `https://api.github.com/repos/octo/hello/pulls/${pr}/merge`,
  body: JSON.stringify({ sha: String(pr).repeat(40).slice(0, 40) }),
})

/** The approval group challenge of a begin answer, as the vault page computes it. */
const challengeOf = (begun: typeof GroupBegun.Type) =>
  Effect.gen(function* () {
    const members = yield* Effect.forEach(begun.members, (m) =>
      Effect.map(
        Effect.orDie(
          challengeDigest({
            intent: Result.getOrThrow(parseCanonicalJson(m.model.signed.change)),
            grantScope: null,
            nonce: Result.getOrThrow(Base64Url.decode(m.model.signed.nonce)),
          }),
        ),
        (digest) => ({ id: m.approval_id, digest }),
      ),
    )
    return Base64Url.encode(yield* approvalGroupChallenge(members))
  })

describe("the group tap (C487)", () => {
  it.effect("one assertion over the approval group challenge approves each member once; any other refuses and approves none", () =>
    Effect.gen(function* () {
      const world = new TestWorld(defaultPolicy(["octo"]))
      world.setPullRequest({ repo: "octo/hello", number: 12, base: "main", headSha: "1".repeat(40), title: "a", labels: [] })
      world.setPullRequest({ repo: "octo/hello", number: 13, base: "main", headSha: "3".repeat(40), title: "b", labels: [] })
      return yield* Effect.gen(function* () {
        const browser = new TestBrowser()
        const phone = newAuthenticator()
        yield* enroll(phone, "approves only")
        assert.strictEqual((yield* signIn(browser, phone)).status, 200)
        const first = yield* Effect.forkChild(brokerCall({ ...merge(12), body: JSON.stringify({ sha: "1".repeat(40) }) }))
        const second = yield* Effect.forkChild(brokerCall({ ...merge(13), body: JSON.stringify({ sha: "3".repeat(40) }) }))
        yield* holding(2)
        const ids = yield* pendingApprovals(browser)
        assert.strictEqual(ids.length, 2)
        const [a = "", b = ""] = ids
        assert.deepStrictEqual((yield* approvalDetail(browser, a)).group, [a, b])

        assert.deepStrictEqual(refusal(yield* vaultCall("approvals.begin", { approval_ids: [a] })), [400, "bad_request"])
        assert.deepStrictEqual(refusal(yield* vaultCall("approvals.begin", { approval_ids: [a, a] })), [400, "bad_request"])
        assert.deepStrictEqual(refusal(yield* vaultCall("approvals.begin", { approval_ids: [a, "apr_AAAAAAAAAAAAAAAA"] })), [404, "not_found"])

        // An assertion over one member's own digest is not the group's.
        const wrong = yield* vaultCall("approvals.begin", { approval_ids: [a, b] }).pipe(Effect.flatMap(decode(GroupBegun)))
        const [m0] = wrong.members
        const own = yield* Effect.orDie(
          challengeDigest({
            intent: Result.getOrThrow(parseCanonicalJson(m0?.model.signed.change ?? "")),
            grantScope: null,
            nonce: Result.getOrThrow(Base64Url.decode(m0?.model.signed.nonce ?? "")),
          }),
        )
        const refused = yield* vaultCall("approvals.finish", { ceremony_id: wrong.ceremony_id, assertion: yield* tap(phone, Base64Url.encode(own)) })
        assert.deepStrictEqual(refusal(refused), [403, "assertion_refused"])
        const store = yield* ApprovalStore
        for (const id of [a, b]) assert.strictEqual(Option.getOrThrow(yield* store.find(id)).state._tag, "Pending")

        const begun = yield* vaultCall("approvals.begin", { approval_ids: [a, b] }).pipe(Effect.flatMap(decode(GroupBegun)))
        assert.deepStrictEqual(
          begun.members.map((m) => m.approval_id),
          [a, b],
        )
        // A member's model carries approval.begin's lines but the grant offer's: pr.merge offers a grant on its own.
        const single = yield* vaultCall("approval.begin", { approval_id: a }).pipe(Effect.flatMap(decode(SingleBegun)))
        assert.isNotNull(single.model.grant)
        const lines = begun.members[0]?.model.context ?? []
        assert.isNotEmpty(lines)
        for (const line of lines) assert.deepInclude(single.model.context, line)
        const assertion = yield* tap(phone, yield* challengeOf(begun))
        const done = yield* vaultCall("approvals.finish", { ceremony_id: begun.ceremony_id, assertion })
        assert.deepStrictEqual([done.status, done.body], [200, { ok: true }])
        for (const id of [a, b]) assert.notStrictEqual(Option.getOrThrow(yield* store.find(id)).state._tag, "Pending")
        assert.deepStrictEqual(refusal(yield* vaultCall("approvals.finish", { ceremony_id: begun.ceremony_id, assertion })), [410, "ceremony_gone"])
        yield* runOutHold(0)
        assert.strictEqual((yield* Fiber.join(first)).decision, "allow")
        assert.strictEqual((yield* Fiber.join(second)).decision, "allow")
      }).pipe(Effect.provide(worldLayer(world)))
    }),
  )

  it.effect("approves none when another request joined a member since begin", () =>
    Effect.gen(function* () {
      const world = new TestWorld(defaultPolicy(["octo"]))
      world.setPullRequest({ repo: "octo/hello", number: 12, base: "main", headSha: "1".repeat(40), title: "a", labels: [] })
      world.setPullRequest({ repo: "octo/hello", number: 13, base: "main", headSha: "3".repeat(40), title: "b", labels: [] })
      return yield* Effect.gen(function* () {
        const { browser, phone } = yield* setUpPhone
        yield* Effect.forkChild(brokerCall({ ...merge(12), body: JSON.stringify({ sha: "1".repeat(40) }) }))
        yield* Effect.forkChild(brokerCall({ ...merge(13), body: JSON.stringify({ sha: "3".repeat(40) }) }))
        yield* holding(2)
        const ids = yield* pendingApprovals(browser)
        const begun = yield* vaultCall("approvals.begin", { approval_ids: ids }).pipe(Effect.flatMap(decode(GroupBegun)))
        // A request with a fingerprint of its own joins the second member.
        yield* Effect.forkChild(brokerCall({ ...merge(13), body: JSON.stringify({ sha: "3".repeat(40) }, null, 1) }))
        yield* holding(3)
        assert.deepStrictEqual(yield* pendingApprovals(browser), ids)
        const assertion = yield* tap(phone, yield* challengeOf(begun))
        const refused = yield* vaultCall("approvals.finish", { ceremony_id: begun.ceremony_id, assertion })
        assert.deepStrictEqual(refusal(refused), [409, "intent_changed"])
        const store = yield* ApprovalStore
        for (const id of ids) assert.strictEqual(Option.getOrThrow(yield* store.find(id)).state._tag, "Pending")
      }).pipe(Effect.provide(worldLayer(world)))
    }),
  )

  it.effect("a member that changes after the checks stops the rest, and the refusal is not_pending with how many were approved", () =>
    Effect.gen(function* () {
      const world = new TestWorld(defaultPolicy(["octo"]))
      world.setPullRequest({ repo: "octo/hello", number: 12, base: "main", headSha: "1".repeat(40), title: "a", labels: [] })
      world.setPullRequest({ repo: "octo/hello", number: 13, base: "main", headSha: "3".repeat(40), title: "b", labels: [] })
      return yield* Effect.gen(function* () {
        const { browser, phone } = yield* setUpPhone
        yield* Effect.forkChild(brokerCall({ ...merge(12), body: JSON.stringify({ sha: "1".repeat(40) }) }))
        yield* Effect.forkChild(brokerCall({ ...merge(13), body: JSON.stringify({ sha: "3".repeat(40) }) }))
        yield* holding(2)
        const ids = yield* pendingApprovals(browser)
        const [a = "", b = ""] = ids
        const begun = yield* vaultCall("approvals.begin", { approval_ids: ids }).pipe(Effect.flatMap(decode(GroupBegun)))
        const assertion = yield* tap(phone, yield* challengeOf(begun))
        Object.assign(moving, { id: b, looks: 0 })
        const stopped = yield* vaultCall("approvals.finish", { ceremony_id: begun.ceremony_id, assertion })
        assert.deepStrictEqual(refusal(stopped), [409, "not_pending"])
        assert.match(Schema.decodeUnknownSync(Refusal)(stopped.body).message, /^1 of 2 approved\./)
        const store = yield* ApprovalStore
        assert.strictEqual(Option.getOrThrow(yield* store.find(a)).state._tag, "Approved")
        assert.strictEqual(Option.getOrThrow(yield* store.find(b)).state._tag, "Pending")
      }).pipe(Effect.provide(worldLayer(world, undefined, joinsMidFinish)))
    }),
  )

  it.effect("approvals.finish includes auto_return: true only for low-impact homogeneous groups when skipApprovalDone is enabled", () =>
    Effect.gen(function* () {
      const labelPolicy = {
        ...defaultPolicy(["octo"]),
        rules: [...defaultPolicy(["octo"]).rules, { action: "label.add" as const, repo: "octo/hello", mode: "ask" as const }],
      }
      const world = new TestWorld(labelPolicy)
      world.setPullRequest({ repo: "octo/hello", number: 12, base: "main", headSha: "1".repeat(40), title: "a", labels: [] })
      world.setPullRequest({ repo: "octo/hello", number: 13, base: "main", headSha: "3".repeat(40), title: "b", labels: [] })
      return yield* Effect.gen(function* () {
        const { browser, phone } = yield* setUpPhone
        assert.strictEqual((yield* signPolicy(browser, phone, { base: null, policy: labelPolicy, confirmLoosening: true })).status, 200)
        const relayOn = yield* vaultCall("settings.skip_approval_done", { skip_approval_done: true })
        assert.strictEqual(relayOn.status, 200)

        // Low-impact homogeneous approval.group keeps auto_return: true and skip_approval_done: true.
        const l1 = yield* Effect.forkChild(
          brokerCall({ method: "POST", url: "https://api.github.com/repos/octo/hello/issues/12/labels", body: JSON.stringify({ labels: ["bug"] }) }),
        )
        const l2 = yield* Effect.forkChild(
          brokerCall({ method: "POST", url: "https://api.github.com/repos/octo/hello/issues/13/labels", body: JSON.stringify({ labels: ["bug"] }) }),
        )
        yield* holding(2)
        const lowIds = yield* pendingApprovals(browser)
        const lowBegun = yield* vaultCall("approvals.begin", { approval_ids: lowIds }).pipe(Effect.flatMap(decode(GroupBegun)))
        const lowAssertion = yield* tap(phone, yield* challengeOf(lowBegun))
        const lowFinished = yield* vaultCall("approvals.finish", { ceremony_id: lowBegun.ceremony_id, assertion: lowAssertion })
        assert.strictEqual(lowFinished.status, 200)
        assert.deepStrictEqual(lowFinished.body, { ok: true, auto_return: true, skip_approval_done: true })
        yield* Fiber.join(l1)
        yield* Fiber.join(l2)

        // High-impact homogeneous approval.group (pr.merge) omits auto_return while still reporting skip_approval_done: true.
        const h1 = yield* Effect.forkChild(brokerCall({ ...merge(12), body: JSON.stringify({ sha: "1".repeat(40) }) }))
        const h2 = yield* Effect.forkChild(brokerCall({ ...merge(13), body: JSON.stringify({ sha: "3".repeat(40) }) }))
        yield* holding(2)
        const hiIds = yield* pendingApprovals(browser)
        const hiBegun = yield* vaultCall("approvals.begin", { approval_ids: hiIds }).pipe(Effect.flatMap(decode(GroupBegun)))
        const hiAssertion = yield* tap(phone, yield* challengeOf(hiBegun))
        const hiFinished = yield* vaultCall("approvals.finish", { ceremony_id: hiBegun.ceremony_id, assertion: hiAssertion })
        assert.strictEqual(hiFinished.status, 200)
        assert.deepStrictEqual(hiFinished.body, { ok: true, skip_approval_done: true })
        yield* Fiber.join(h1)
        yield* Fiber.join(h2)
      }).pipe(Effect.provide(worldLayer(world)))
    }),
  )
})

const Vector = Schema.Struct({
  members: Schema.Array(Schema.Struct({ id: Schema.String, digest: Schema.String })),
  change: Schema.String,
  challenge: Schema.String,
})

const BatchBegun = Schema.Struct({
  ceremony_id: Schema.String,
  batch_kind: Schema.Literal("approval.batch"),
  heterogeneous: Schema.Boolean,
  has_high_impact: Schema.Boolean,
  auto_return_allowed: Schema.Boolean,
  members: Schema.Array(
    Schema.Struct({
      approval_id: Schema.String,
      gate: Schema.String,
      high_impact: Schema.Boolean,
      model: Schema.Struct({
        ceremony: Schema.Literal("approval"),
        grant: Schema.Null,
        signed: Schema.Struct({ change: Schema.String, nonce: Schema.String }),
        context: Schema.Array(Schema.Struct({ label: Schema.String, text: Schema.String })),
      }),
    }),
  ),
})

const batchChallengeOf = (begun: typeof BatchBegun.Type) =>
  Effect.gen(function* () {
    const members = yield* Effect.forEach(begun.members, (m) =>
      Effect.map(
        Effect.orDie(
          challengeDigest({
            intent: Result.getOrThrow(parseCanonicalJson(m.model.signed.change)),
            grantScope: null,
            nonce: Result.getOrThrow(Base64Url.decode(m.model.signed.nonce)),
          }),
        ),
        (digest) => ({ id: m.approval_id, digest }),
      ),
    )
    return {
      change: approvalBatchChange(members),
      challenge: Base64Url.encode(yield* approvalBatchChallenge(members)),
    }
  })

describe("generalized burst batching (approval.batch)", () => {
  const batchPolicy = {
    ...defaultPolicy(["octo"]),
    rules: [
      ...defaultPolicy(["octo"]).rules,
      { action: "label.add", repo: "octo/hello", when: { label: "bug" }, mode: "ask" as const },
    ],
  }

  it.effect("signs heterogeneous actions in one tap, pins high-impact first, requires confirm_high_impact, disables auto_return, and excludes agent text", () =>
    Effect.gen(function* () {
      const world = new TestWorld(batchPolicy)
      world.setPullRequest({ repo: "octo/hello", number: 12, base: "main", headSha: "1".repeat(40), title: "a", labels: [] })
      return yield* Effect.gen(function* () {
        const browser = new TestBrowser()
        const phone = newAuthenticator()
        assert.strictEqual((yield* setUp(browser, phone)).status, 200)
        assert.strictEqual((yield* signPolicy(browser, phone, { base: null, policy: batchPolicy, confirmLoosening: true })).status, 200)
        // Enable skipApprovalDone to verify auto_return stays disabled for heterogeneous/high-impact batches.
        assert.strictEqual((yield* vaultCall("settings.skip_approval_done", { skip_approval_done: true })).status, 200)
        const h1 = yield* Effect.forkChild(
          brokerCall({
            method: "POST",
            url: "https://api.github.com/repos/octo/hello/issues/12/labels",
            body: JSON.stringify({ labels: ["bug"] }),
          }),
        )
        const h2 = yield* Effect.forkChild(brokerCall({ ...merge(12), body: JSON.stringify({ sha: "1".repeat(40) }) }))
        yield* holding(2)
        const ids = yield* pendingApprovals(browser)
        assert.strictEqual(ids.length, 2)
        const [firstId = "", secondId = ""] = ids

        // Attach a creation-time note directly to prove Vault never renders it.
        const sql = yield* SqlClient.SqlClient
        yield* sql`UPDATE approvals SET agent_note = 'UNTRUSTED_NOTE_MUST_NOT_REACH_VAULT' WHERE id = ${firstId}`
        const detail = yield* approvalDetail(browser, firstId)
        assert.isDefined(detail.batchIds)
        assert.strictEqual(detail.batchIds?.length, 2)
        assert.isTrue(detail.batchHeterogeneous)

        // Explicit mode="group" must refuse heterogeneous approval sets with 409 not_one_group.
        assert.deepStrictEqual(
          refusal(yield* vaultCall("approvals.begin", { approval_ids: [firstId, secondId], mode: "group" })),
          [409, "not_one_group"],
        )

        const begun = yield* vaultCall("approvals.begin", { approval_ids: [firstId, secondId], mode: "batch" }).pipe(
          Effect.flatMap(decode(BatchBegun)),
        )
        assert.notInclude(JSON.stringify(begun), "UNTRUSTED_NOTE_MUST_NOT_REACH_VAULT")
        assert.strictEqual(begun.batch_kind, "approval.batch")
        assert.isTrue(begun.heterogeneous)
        assert.isFalse(begun.auto_return_allowed)
        // High-impact member (pr.merge) is pinned to the top.
        assert.isTrue(begun.has_high_impact)
        assert.isTrue(begun.members[0]?.high_impact)

        const { challenge } = yield* batchChallengeOf(begun)
        const assertion = yield* tap(phone, challenge)
        // Missing confirm_high_impact refuses with 409 high_impact_unconfirmed.
        const unconfirmed = yield* vaultCall("approvals.finish", { ceremony_id: begun.ceremony_id, assertion })
        assert.deepStrictEqual(refusal(unconfirmed), [409, "high_impact_unconfirmed"])

        // Fresh ceremony with explicit confirmation commits atomically and disables auto_return.
        const begun2 = yield* vaultCall("approvals.begin", { approval_ids: [firstId, secondId], mode: "batch" }).pipe(
          Effect.flatMap(decode(BatchBegun)),
        )
        const assertion2 = yield* tap(phone, (yield* batchChallengeOf(begun2)).challenge)
        const finished = yield* vaultCall("approvals.finish", {
          ceremony_id: begun2.ceremony_id,
          confirm_high_impact: true,
          assertion: assertion2,
        })
        assert.strictEqual(finished.status, 200)
        assert.deepStrictEqual(finished.body, { ok: true, skip_approval_done: true })
        const store = yield* ApprovalStore
        // Woken held calls may consume immediately after atomic post-commit wake.
        for (const id of ids) assert.include(["Approved", "Consumed"], Option.getOrThrow(yield* store.find(id)).state._tag)
        yield* runOutHold(0)
        assert.strictEqual((yield* Fiber.join(h1)).decision, "allow")
        assert.strictEqual((yield* Fiber.join(h2)).decision, "allow")
      }).pipe(Effect.provide(worldLayer(world)))
    }),
  )

  it.effect("rolls back ALL members atomically when one changes mid-finish (AtomicBatchCommit)", () =>
    Effect.gen(function* () {
      const world = new TestWorld(batchPolicy)
      world.setPullRequest({ repo: "octo/hello", number: 12, base: "main", headSha: "1".repeat(40), title: "a", labels: [] })
      return yield* Effect.gen(function* () {
        const browser = new TestBrowser()
        const phone = newAuthenticator()
        assert.strictEqual((yield* setUp(browser, phone)).status, 200)
        assert.strictEqual((yield* signPolicy(browser, phone, { base: null, policy: batchPolicy, confirmLoosening: true })).status, 200)
        yield* Effect.forkChild(
          brokerCall({
            method: "POST",
            url: "https://api.github.com/repos/octo/hello/issues/12/labels",
            body: JSON.stringify({ labels: ["bug"] }),
          }),
        )
        yield* Effect.forkChild(brokerCall({ ...merge(12), body: JSON.stringify({ sha: "1".repeat(40) }) }))
        yield* holding(2)
        const ids = yield* pendingApprovals(browser)
        const begun = yield* vaultCall("approvals.begin", { approval_ids: ids, mode: "batch" }).pipe(
          Effect.flatMap(decode(BatchBegun)),
        )
        const secondMemberId = begun.members[1]?.approval_id ?? ""
        const assertion = yield* tap(phone, (yield* batchChallengeOf(begun)).challenge)
        Object.assign(moving, { id: secondMemberId, looks: 0 })
        const stopped = yield* vaultCall("approvals.finish", {
          ceremony_id: begun.ceremony_id,
          confirm_high_impact: true,
          assertion,
        })
        assert.deepStrictEqual(refusal(stopped), [409, "intent_changed"])
        const store = yield* ApprovalStore
        // ALL members remain Pending — zero partial commit!
        for (const id of ids) assert.strictEqual(Option.getOrThrow(yield* store.find(id)).state._tag, "Pending")
      }).pipe(Effect.provide(worldLayer(world, undefined, joinsMidFinish)))
    }),
  )
})

describe("the approval group change, shared with the vault page", () => {
  it.effect("reproduces proxy/docs/testdata/approval_group.json", () =>
    Effect.gen(function* () {
      const vector = Schema.decodeUnknownSync(Vector)(
        JSON.parse(readFileSync(new URL("../../../../../../proxy/docs/testdata/approval_group.json", import.meta.url), "utf8")),
      )
      const members = vector.members.map((m) => ({ id: m.id, digest: Result.getOrThrow(Base64Url.decode(m.digest)) }))
      assert.strictEqual(approvalGroupChange(members), vector.change)
      assert.strictEqual(Base64Url.encode(yield* approvalGroupChallenge(members)), vector.challenge)
    }),
  )
})
