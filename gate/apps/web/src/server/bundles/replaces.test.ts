/**
 * Atomic `--replaces` supersession tests for grant bundles:
 * - strict `openedBy` enforcement across agents/instances
 * - `409 approval_in_flight` under active `pending_commits` reservation
 * - `409 replacement_conflict` when already approved/denied/withdrawn
 * - 4-bucket `ScopeDelta` (`COVERED_EXACT`, `WIDENED_SCOPE`, `ADDED_ACTION`, `UNCOVERED_ORIGINAL`)
 * - `409 escalation_unconfirmed` when widened/added and `confirm_escalation` is omitted/false
 * - atomic withdrawal of covered approvals (leaving uncovered approvals pending)
 */
import { assert, describe, it } from "@effect/vitest"
import { defaultPolicy, type Policy } from "@scro/core/github"
import { Effect, Fiber, Option, Schema } from "effect"
import { SqlClient } from "effect/sql"
import { TestAgent } from "../../../test/agent"
import {
  brokerCall,
  decode,
  enroll,
  holding,
  newAuthenticator,
  pendingApprovals,
  setUp,
  signPolicy,
  tap,
  TestBrowser,
  TestWorld,
  vaultCall,
  worldLayer,
} from "../../../test/harness"
import { ApprovalStore } from "../approvals/store"
import { sha256Base64Url } from "../crypto"

const agentCall = (agent: TestAgent, method: string, path: string, body?: unknown, instanceId?: string) =>
  agent.call({
    method,
    path,
    ...(body === undefined ? {} : { body: JSON.stringify(body) }),
    ...(instanceId === undefined ? {} : { instanceId }),
  })

const defaults = defaultPolicy(["octo"])
const basePolicy: Policy = {
  ...defaults,
  rules: [
    ...defaults.rules,
    { action: "label.add", repo: "octo/hello", when: { label: "bug" }, mode: "ask" },
    { action: "label.add", repo: "octo/hello", when: { label: "chore" }, mode: "ask" },
  ],
}

const setupWorld = Effect.gen(function* () {
  const browser = new TestBrowser()
  const phone = newAuthenticator()
  const approvesOnly = newAuthenticator()
  assert.strictEqual((yield* setUp(browser, phone)).status, 200)
  yield* enroll(approvesOnly, "approves only")
  assert.strictEqual((yield* signPolicy(browser, phone, { base: null, policy: basePolicy, confirmLoosening: true })).status, 200)
  const agent = new TestAgent("laptop")
  const other = new TestAgent("other-box")
  return { browser, phone, approvesOnly, agent, other }
})

const BundleBegun = Schema.Struct({
  ceremony_id: Schema.String,
  model: Schema.Struct({
    signed: Schema.Struct({ change: Schema.String, nonce: Schema.String }),
  }),
})

const ProposalResp = Schema.Struct({
  proposal: Schema.Struct({
    id: Schema.String,
    replacesApprovalIds: Schema.optionalKey(Schema.Array(Schema.String)),
    scopeDelta: Schema.optionalKey(
      Schema.Struct({
        coveredExact: Schema.Array(Schema.Unknown),
        widenedScope: Schema.Array(Schema.Unknown),
        addedAction: Schema.Array(Schema.Unknown),
        uncoveredOriginal: Schema.Array(Schema.Unknown),
        requiresEscalationConfirm: Schema.Boolean,
        showReplacesFraming: Schema.Boolean,
      }),
    ),
  }),
})

const labelCall = (label: string) => ({
  method: "POST",
  url: "https://api.github.com/repos/octo/hello/issues/12/labels",
  body: JSON.stringify({ labels: [label] }),
})

const labelMember = (label: string, wholeRepo = false) => ({
  gate: "github",
  scope: {
    action: "label.add",
    repo: "octo/hello",
    wholeRepo,
    targets: wholeRepo ? {} : { label },
  },
  defaultLimit: { minutes: 30, uses: 5 },
  maxLimit: { minutes: 60, uses: 10 },
})

describe("atomic --replaces supersession", () => {
  it.effect("enforces openedBy, refuses in-flight/decided approvals, requires escalation confirmation, and atomically withdraws covered approvals", () =>
    Effect.gen(function* () {
      const world = new TestWorld(basePolicy)
      world.setPullRequest({ repo: "octo/hello", number: 12, base: "main", headSha: "1".repeat(40), title: "a", labels: [] })
      return yield* Effect.gen(function* () {
        const { browser, phone, agent, other } = yield* setupWorld
        const f1 = yield* Effect.forkChild(brokerCall(labelCall("bug")))
        const f2 = yield* Effect.forkChild(brokerCall(labelCall("chore")))
        yield* holding(2)
        const ids = yield* pendingApprovals(browser)
        assert.strictEqual(ids.length, 2)
        const [bugId = "", choreId = ""] = ids

        // 1. Foreign agent cannot reference another agent's pending approval (404 openedBy isolation).
        const foreign = yield* agentCall(other, "POST", "/v1/agent/bundles/proposals", {
          name: "steal-it",
          replacesApprovalIds: [bugId],
          members: [labelMember("bug")],
        })
        assert.strictEqual(foreign.status, 404)

        // 2. Active signing reservation triggers 409 approval_in_flight.
        const sql = yield* SqlClient.SqlClient
        yield* sql`INSERT INTO pending_commits (
          commit_id, target_scope, commit_class, op_kind, payload_json, payload_sha256, passkey_id,
          enforcement_generation, state, created_at, expires_at
        ) VALUES (
          'cmt_inflight_1', ${`approval:${bugId}`}, 'historic_decision', 'approval.finish', '{}', ${"0".repeat(64)}, 'pk_1',
          1, 'prepared', 1, 9999999999999
        )`
        const inFlight = yield* agentCall(agent, "POST", "/v1/agent/bundles/proposals", {
          name: "blocked-by-flight",
          replacesApprovalIds: [bugId],
          members: [labelMember("bug")],
        })
        assert.strictEqual(inFlight.status, 409)
        assert.strictEqual(Reflect.get(Object(inFlight.body), "error"), "approval_in_flight")
        yield* sql`DELETE FROM pending_commits WHERE commit_id = 'cmt_inflight_1'`

        // 3. Added action beyond replaced request requires confirm_escalation on Vault finish.
        const added = yield* agentCall(agent, "POST", "/v1/agent/bundles/proposals", {
          name: "widened-labels",
          replacesApprovalIds: [bugId],
          members: [labelMember("bug"), labelMember("chore")],
        })
        assert.strictEqual(added.status, 201)
        const addedDecoded = Schema.decodeUnknownSync(ProposalResp)(added.body)
        assert.isTrue(addedDecoded.proposal.scopeDelta?.requiresEscalationConfirm)
        assert.isFalse(addedDecoded.proposal.scopeDelta?.showReplacesFraming)
        // Both members share (github, label.add) with bugId, so the extra chore member lands in widenedScope.
        assert.isAtLeast(addedDecoded.proposal.scopeDelta?.widenedScope.length ?? 0, 1)

        const begunWide = yield* Effect.flatMap(
          vaultCall("bundle_template.begin", { proposal_id: addedDecoded.proposal.id }),
          decode(BundleBegun),
        )
        const assertionWide = yield* tap(phone, sha256Base64Url(begunWide.model.signed.change))
        const unconfirmed = yield* vaultCall("bundle_template.finish", {
          ceremony_id: begunWide.ceremony_id,
          confirm_loosening: true,
          confirm_high_impact: true,
          assertion: assertionWide,
        })
        assert.strictEqual(unconfirmed.status, 409)
        assert.strictEqual(Reflect.get(Object(unconfirmed.body), "error"), "escalation_unconfirmed")

        // 4. Bundle for label=bug (covers bugId across any issue/PR, so WIDENED_SCOPE) + uncovered choreId:
        // with confirm_escalation: true, withdraws bugId and leaves choreId pending!
        const replacement = yield* agentCall(agent, "POST", "/v1/agent/bundles/proposals", {
          name: "bug-label-bundle",
          replacesApprovalIds: [bugId, choreId],
          members: [labelMember("bug")],
        })
        assert.strictEqual(replacement.status, 201)
        const replacementDecoded = Schema.decodeUnknownSync(ProposalResp)(replacement.body)
        assert.lengthOf(replacementDecoded.proposal.scopeDelta?.widenedScope ?? [], 1)
        assert.lengthOf(replacementDecoded.proposal.scopeDelta?.uncoveredOriginal ?? [], 1)
        assert.isTrue(replacementDecoded.proposal.scopeDelta?.requiresEscalationConfirm)
        assert.isFalse(replacementDecoded.proposal.scopeDelta?.showReplacesFraming)

        const begunReplace = yield* Effect.flatMap(
          vaultCall("bundle_template.begin", { proposal_id: replacementDecoded.proposal.id }),
          decode(BundleBegun),
        )
        const assertionReplace = yield* tap(phone, sha256Base64Url(begunReplace.model.signed.change))
        const finished = yield* vaultCall("bundle_template.finish", {
          ceremony_id: begunReplace.ceremony_id,
          confirm_loosening: true,
          confirm_high_impact: true,
          confirm_escalation: true,
          assertion: assertionReplace,
        })
        assert.strictEqual(finished.status, 200)

        const store = yield* ApprovalStore
        assert.strictEqual(Option.getOrThrow(yield* store.find(bugId)).state._tag, "Withdrawn")
        assert.strictEqual(Option.getOrThrow(yield* store.find(choreId)).state._tag, "Pending")

        // 5. Referencing the now-withdrawn bugId fails with 409 replacement_conflict.
        const conflict = yield* agentCall(agent, "POST", "/v1/agent/bundles/proposals", {
          name: "stale-replaces",
          replacesApprovalIds: [bugId],
          members: [labelMember("bug")],
        })
        assert.strictEqual(conflict.status, 409)
        assert.strictEqual(Reflect.get(Object(conflict.body), "error"), "replacement_conflict")

        // Verify replacesApprovalIds is cryptographically bound in signed.change and sorted canonically.
        const signedChange: unknown = JSON.parse(begunReplace.model.signed.change)
        const signedIds = typeof signedChange === "object" && signedChange !== null ? Reflect.get(signedChange, "replacesApprovalIds") : undefined
        assert.deepStrictEqual(signedIds, [bugId, choreId].toSorted())

        yield* Fiber.interrupt(f1)
        yield* Fiber.interrupt(f2)
      }).pipe(Effect.provide(worldLayer(world)))
    }),
  )

  it.effect("enforces session/group/machine audience widening and keeps clock-skew evaluation deterministic", () =>
    Effect.gen(function* () {
      const world = new TestWorld(basePolicy)
      return yield* Effect.gen(function* () {
        const { agent, phone } = yield* setupWorld
        const sessionId = "fw:abc12345678:g_run1/m_sess1"
        const groupId = "fw:abc12345678:g_run1"
        const fSess = yield* Effect.forkChild(brokerCall({ ...labelCall("bug"), instanceId: sessionId }))
        const fMach = yield* Effect.forkChild(brokerCall(labelCall("chore")))
        yield* holding(2)

        const sql = yield* SqlClient.SqlClient
        const rows = yield* Schema.decodeUnknownEffect(
          Schema.Array(Schema.Struct({ id: Schema.String, instance_id: Schema.NullOr(Schema.String) })),
        )(yield* sql`SELECT id, instance_id FROM approvals WHERE status = 'pending'`)
        const sessId = rows.find((r) => r.instance_id === sessionId)?.id ?? ""
        const machId = rows.find((r) => r.instance_id === null)?.id ?? ""
        assert.isTrue(sessId.startsWith("apr_"))
        assert.isTrue(machId.startsWith("apr_"))

        const { evaluateReplacesForBundle } = yield* Effect.promise(() => import("./replaces"))
        const baseMember = (overrides: { readonly audience: "session" | "group" | "machine"; readonly groupId: string | null }) => ({
          memberKey: "m0",
          gate: "github",
          action: "label.add",
          scope: { action: "label.add", repo: "octo/hello", wholeRepo: false, targets: { label: "bug" } },
          defaultLimit: { minutes: 15, uses: 1 },
          maxLimit: { minutes: 15, uses: 1 },
          ...overrides,
        })
        const choreSessionMember = {
          memberKey: "m0",
          gate: "github",
          action: "label.add",
          scope: { action: "label.add", repo: "octo/hello", wholeRepo: false, targets: { label: "chore" } },
          defaultLimit: { minutes: 15, uses: 1 },
          maxLimit: { minutes: 15, uses: 1 },
          audience: "session" as const,
          groupId: sessionId,
        }

        // 1. session -> machine: WIDENED_SCOPE (explicit machine-wide widening reason)
        const s2m = yield* evaluateReplacesForBundle({
          replacesApprovalIds: [sessId],
          bundleMembers: [baseMember({ audience: "machine", groupId: null })],
        })
        assert.lengthOf(s2m.scopeDelta.widenedScope, 1)
        assert.include(s2m.scopeDelta.widenedScope[0]?.reasons.join(" ") ?? "", "machine-wide")
        assert.isTrue(s2m.scopeDelta.requiresEscalationConfirm)

        // 2. session -> group: WIDENED_SCOPE (explicit session group widening reason)
        const s2g = yield* evaluateReplacesForBundle({
          replacesApprovalIds: [sessId],
          bundleMembers: [baseMember({ audience: "group", groupId })],
        })
        assert.lengthOf(s2g.scopeDelta.widenedScope, 1)
        assert.include(s2g.scopeDelta.widenedScope[0]?.reasons.join(" ") ?? "", "session group")
        assert.isTrue(s2g.scopeDelta.requiresEscalationConfirm)

        // 3. session -> same session: zero audience widening reasons
        const s2s = yield* evaluateReplacesForBundle({
          replacesApprovalIds: [sessId],
          bundleMembers: [baseMember({ audience: "session", groupId: sessionId })],
        })
        const s2sReasons = s2s.scopeDelta.widenedScope.flatMap((e) => e.reasons).join(" ")
        assert.notInclude(s2sReasons, "machine-wide")
        assert.notInclude(s2sReasons, "session group")
        assert.notInclude(s2sReasons, "different session")

        // 4. machine -> session: narrowing (zero audience widening reasons)
        const m2s = yield* evaluateReplacesForBundle({
          replacesApprovalIds: [machId],
          bundleMembers: [choreSessionMember],
        })
        const m2sReasons = m2s.scopeDelta.widenedScope.flatMap((e) => e.reasons).join(" ")
        assert.notInclude(m2sReasons, "machine-wide")
        assert.notInclude(m2sReasons, "session group")
        assert.notInclude(m2sReasons, "different session")

        // End-to-end: session-bound approval replaced by machine-wide template proposal requires confirm_escalation (409).
        const proposed = yield* agentCall(
          agent,
          "POST",
          "/v1/agent/bundles/proposals",
          {
            name: "sess-to-machine",
            replacesApprovalIds: [sessId],
            members: [
              {
                gate: "github",
                scope: { action: "label.add", repo: "octo/hello", wholeRepo: false, targets: { label: "bug" } },
                defaultLimit: { minutes: 15, uses: 1 },
                maxLimit: { minutes: 15, uses: 1 },
              },
            ],
          },
          sessionId,
        )
        assert.strictEqual(proposed.status, 201)
        const proposedDecoded = Schema.decodeUnknownSync(ProposalResp)(proposed.body)
        assert.isTrue(proposedDecoded.proposal.scopeDelta?.requiresEscalationConfirm)

        const begun = yield* Effect.flatMap(
          vaultCall("bundle_template.begin", { proposal_id: proposedDecoded.proposal.id }),
          decode(BundleBegun),
        )
        const assertion = yield* tap(phone, sha256Base64Url(begun.model.signed.change))
        const unconfirmed = yield* vaultCall("bundle_template.finish", {
          ceremony_id: begun.ceremony_id,
          confirm_loosening: true,
          confirm_high_impact: true,
          assertion,
        })
        assert.strictEqual(unconfirmed.status, 409)
        assert.strictEqual(Reflect.get(Object(unconfirmed.body), "error"), "escalation_unconfirmed")

        // Clock-skew determinism: capture Tx #1 `now` just before deadline, advance clock past deadline,
        // and verify Tx #2 with the same `now` agrees with Tx #1 while a fresh clock rejects with 409.
        const [deadRow] = yield* Schema.decodeUnknownEffect(Schema.Array(Schema.Struct({ deadline: Schema.Number })))(
          yield* sql`SELECT deadline FROM approvals WHERE id = ${sessId}`,
        )
        assert.isDefined(deadRow)
        const tx1Now = (deadRow?.deadline ?? 0) - 10
        const tx1 = yield* evaluateReplacesForBundle({
          replacesApprovalIds: [sessId],
          bundleMembers: [baseMember({ audience: "session", groupId: sessionId })],
          now: tx1Now,
        })
        const { TestClock } = yield* Effect.promise(() => import("effect/testing"))
        yield* TestClock.setTime((deadRow?.deadline ?? 0) + 1_000)
        const tx2SameNow = yield* evaluateReplacesForBundle({
          replacesApprovalIds: [sessId],
          bundleMembers: [baseMember({ audience: "session", groupId: sessionId })],
          now: tx1Now,
        })
        assert.deepStrictEqual(tx2SameNow.scopeDelta, tx1.scopeDelta)
        const tx2FreshClock = yield* Effect.result(
          evaluateReplacesForBundle({
            replacesApprovalIds: [sessId],
            bundleMembers: [baseMember({ audience: "session", groupId: sessionId })],
          }),
        )
        assert.strictEqual(tx2FreshClock._tag, "Failure")
        if (tx2FreshClock._tag === "Failure") {
          assert.strictEqual(tx2FreshClock.failure.code, "replacement_conflict")
        }

        yield* Fiber.interrupt(fSess)
        yield* Fiber.interrupt(fMach)
      }).pipe(Effect.provide(worldLayer(world)))
    }),
  )
})
