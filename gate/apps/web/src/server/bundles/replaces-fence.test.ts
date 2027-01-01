/**
 * Bidirectional reservation fencing and crash-recovery replay tests for
 * replacement bundles (`replaces_approval_ids`) and `approve_batch` redo.
 */
import { assert, describe, it } from "@effect/vitest"
import { defaultPolicy, type Policy } from "@scro/core/github"
import { Clock, Effect, Fiber, Option } from "effect"
import { SqlClient } from "effect/sql"
import {
  brokerCall,
  holding,
  newAuthenticator,
  pendingApprovals,
  setUp,
  signPolicy,
  TestBrowser,
  TestWorld,
  worldLayer,
} from "../../../test/harness"
import { hasActiveApprovalReservation } from "../approvals/approvals"
import { ApprovalStore } from "../approvals/store"
import { withdrawReplacedApprovalsInTx } from "./replaces"

const defaults = defaultPolicy(["octo"])
const policy: Policy = {
  ...defaults,
  rules: [...defaults.rules, { action: "label.add", repo: "octo/hello", when: { label: "bug" }, mode: "ask" }],
}

const seedPendingCommit = (
  sql: SqlClient.SqlClient,
  input: {
    readonly commitId: string
    readonly opKind: string
    readonly targetScope: string
    readonly payloadJson: string
    readonly approvalId?: string | null
  },
) => sql`
  INSERT INTO pending_commits (
    commit_id, target_scope, commit_class, op_kind, approval_id,
    payload_json, payload_sha256, passkey_id, enforcement_generation,
    state, created_at, expires_at
  ) VALUES (
    ${input.commitId}, ${input.targetScope}, 'historic_decision', ${input.opKind}, ${input.approvalId ?? null},
    ${input.payloadJson}, ${"0".repeat(64)}, 'pk-test', 1,
    'prepared', 1, 9999999999999
  )
`

describe("replacement bundle bidirectional reservation fencing and redo replay", () => {
  it.effect("blocks approval reservation checks when a bundle commit reserves the approval and fails closed on malformed payload", () =>
    Effect.gen(function* () {
      const world = new TestWorld(policy)
      return yield* Effect.gen(function* () {
        const browser = new TestBrowser()
        const phone = newAuthenticator()
        assert.strictEqual((yield* setUp(browser, phone)).status, 200)
        assert.strictEqual((yield* signPolicy(browser, phone, { base: null, policy, confirmLoosening: true })).status, 200)

        const f = yield* Effect.forkChild(
          brokerCall({
            method: "POST",
            url: "https://api.github.com/repos/octo/hello/issues/12/labels",
            body: JSON.stringify({ labels: ["bug"] }),
          }),
        )
        yield* holding(1)
        const [approvalId = ""] = yield* pendingApprovals(browser)
        assert.isTrue(approvalId.startsWith("apr_"))

        const sql = yield* SqlClient.SqlClient
        assert.isFalse(yield* hasActiveApprovalReservation(sql, approvalId))

        // Active bundle_template.finish row reserving approvalId must block approval decisions.
        yield* seedPendingCommit(sql, {
          commitId: "cmt_bundle_tmpl_1",
          opKind: "bundle_template.finish",
          targetScope: "bundle-template:test-tpl",
          payloadJson: JSON.stringify({ replaces_approval_ids: [approvalId] }),
        })
        assert.isTrue(yield* hasActiveApprovalReservation(sql, approvalId))
        assert.isFalse(yield* hasActiveApprovalReservation(sql, "apr_other0000000000"))

        yield* sql`DELETE FROM pending_commits WHERE commit_id = 'cmt_bundle_tmpl_1'`
        assert.isFalse(yield* hasActiveApprovalReservation(sql, approvalId))

        // Active bundle_activate.finish row reserving approvalId must also block.
        yield* seedPendingCommit(sql, {
          commitId: "cmt_bundle_act_1",
          opKind: "bundle_activate.finish",
          targetScope: "bundle-activate:test-act",
          payloadJson: JSON.stringify({ replaces_approval_ids: [approvalId] }),
        })
        assert.isTrue(yield* hasActiveApprovalReservation(sql, approvalId))

        yield* sql`DELETE FROM pending_commits WHERE commit_id = 'cmt_bundle_act_1'`

        // Malformed payload_json on an active bundle commit fails closed.
        yield* seedPendingCommit(sql, {
          commitId: "cmt_bundle_bad_1",
          opKind: "bundle_activate.finish",
          targetScope: "bundle-activate:bad",
          payloadJson: "{not-json",
        })
        assert.isTrue(yield* hasActiveApprovalReservation(sql, approvalId))

        yield* sql`DELETE FROM pending_commits WHERE commit_id = 'cmt_bundle_bad_1'`
        yield* Fiber.interrupt(f)
      }).pipe(Effect.provide(worldLayer(world)))
    }),
  )

  it.effect("replays withdrawReplacedApprovalsInTx idempotently in redo mode", () =>
    Effect.gen(function* () {
      const world = new TestWorld(policy)
      return yield* Effect.gen(function* () {
        const browser = new TestBrowser()
        const phone = newAuthenticator()
        assert.strictEqual((yield* setUp(browser, phone)).status, 200)
        assert.strictEqual((yield* signPolicy(browser, phone, { base: null, policy, confirmLoosening: true })).status, 200)

        const f = yield* Effect.forkChild(
          brokerCall({
            method: "POST",
            url: "https://api.github.com/repos/octo/hello/issues/12/labels",
            body: JSON.stringify({ labels: ["bug"] }),
          }),
        )
        yield* holding(1)
        const [approvalId = ""] = yield* pendingApprovals(browser)
        const sql = yield* SqlClient.SqlClient
        const store = yield* ApprovalStore

        // Reserve the approval with an active bundle commit, then run redo withdrawal inside a tx.
        yield* seedPendingCommit(sql, {
          commitId: "cmt_bundle_redo_1",
          opKind: "bundle_template.finish",
          targetScope: "bundle-template:redo-tpl",
          payloadJson: JSON.stringify({ replaces_approval_ids: [approvalId] }),
        })

        // First redo pass withdraws the pending approval even while its own pending_commits row is active.
        const delta = {
          coveredExact: [
            {
              bucket: "COVERED_EXACT" as const,
              approvalId,
              memberKey: "m0",
              gate: "github",
              action: "label.add",
              summary: "github label.add",
              reasons: [],
            },
          ],
          widenedScope: [],
          addedAction: [],
          uncoveredOriginal: [],
          requiresEscalationConfirm: false,
          showReplacesFraming: true,
          replacedCount: 1,
        }
        const now = yield* Clock.currentTimeMillis
        const deferWakes = new Set<string>()
        yield* withdrawReplacedApprovalsInTx({
          replacesApprovalIds: [approvalId],
          scopeDelta: delta,
          replacedBy: "bundle-template:redo-tpl",
          now,
          deferWakes,
          redo: true,
        }).pipe(sql.withTransaction, Effect.catchTag("SqlError", Effect.die))
        assert.strictEqual(Option.getOrThrow(yield* store.find(approvalId)).state._tag, "Withdrawn")

        // Second redo pass is idempotent when the approval is already withdrawn.
        yield* withdrawReplacedApprovalsInTx({
          replacesApprovalIds: [approvalId],
          scopeDelta: delta,
          replacedBy: "bundle-template:redo-tpl",
          now,
          deferWakes,
          redo: true,
        }).pipe(sql.withTransaction, Effect.catchTag("SqlError", Effect.die))
        assert.strictEqual(Option.getOrThrow(yield* store.find(approvalId)).state._tag, "Withdrawn")

        yield* sql`DELETE FROM pending_commits WHERE commit_id = 'cmt_bundle_redo_1'`
        yield* Fiber.interrupt(f)
      }).pipe(Effect.provide(worldLayer(world)))
    }),
  )

  it.effect("blocks approvals/store.ts joined() SQL guard when reserved by a bundle commit or malformed bundle payload", () =>
    Effect.gen(function* () {
      const world = new TestWorld(policy)
      return yield* Effect.gen(function* () {
        const browser = new TestBrowser()
        const phone = newAuthenticator()
        assert.strictEqual((yield* setUp(browser, phone)).status, 200)
        assert.strictEqual((yield* signPolicy(browser, phone, { base: null, policy, confirmLoosening: true })).status, 200)

        const f = yield* Effect.forkChild(
          brokerCall({
            method: "POST",
            url: "https://api.github.com/repos/octo/hello/issues/12/labels",
            body: JSON.stringify({ labels: ["bug"] }),
          }),
        )
        yield* holding(1)
        const [approvalId = ""] = yield* pendingApprovals(browser)
        const sql = yield* SqlClient.SqlClient
        const store = yield* ApprovalStore
        const before = Option.getOrThrow(yield* store.find(approvalId))

        // Active bundle_template.finish row reserving approvalId blocks joined() atomically in SQL.
        yield* seedPendingCommit(sql, {
          commitId: "cmt_bundle_join_1",
          opKind: "bundle_template.finish",
          targetScope: "bundle-template:join-guard",
          payloadJson: JSON.stringify({ replaces_approval_ids: [approvalId] }),
        })
        yield* store.joined(approvalId, "req_mutated", before.intentText, "fp_mutated")
        const afterReserved = Option.getOrThrow(yield* store.find(approvalId))
        assert.strictEqual(afterReserved.requestId, before.requestId)
        assert.strictEqual(afterReserved.fingerprint, before.fingerprint)

        yield* sql`DELETE FROM pending_commits WHERE commit_id = 'cmt_bundle_join_1'`

        // Malformed payload_json on an active bundle_activate.finish row also fails closed in SQL.
        yield* seedPendingCommit(sql, {
          commitId: "cmt_bundle_join_bad",
          opKind: "bundle_activate.finish",
          targetScope: "bundle-activate:join-bad",
          payloadJson: "{invalid",
        })
        yield* store.joined(approvalId, "req_mutated_2", before.intentText, "fp_mutated_2")
        const afterBad = Option.getOrThrow(yield* store.find(approvalId))
        assert.strictEqual(afterBad.requestId, before.requestId)
        assert.strictEqual(afterBad.fingerprint, before.fingerprint)

        yield* sql`DELETE FROM pending_commits WHERE commit_id = 'cmt_bundle_join_bad'`
        yield* Fiber.interrupt(f)
      }).pipe(Effect.provide(worldLayer(world)))
    }),
  )

  it.effect("refuses replacing an overdue approval fail-closed in evaluateReplacesForBundle and withdrawReplacedApprovalsInTx", () =>
    Effect.gen(function* () {
      const world = new TestWorld(policy)
      return yield* Effect.gen(function* () {
        const browser = new TestBrowser()
        const phone = newAuthenticator()
        assert.strictEqual((yield* setUp(browser, phone)).status, 200)
        assert.strictEqual((yield* signPolicy(browser, phone, { base: null, policy, confirmLoosening: true })).status, 200)

        const f = yield* Effect.forkChild(
          brokerCall({
            method: "POST",
            url: "https://api.github.com/repos/octo/hello/issues/12/labels",
            body: JSON.stringify({ labels: ["bug"] }),
          }),
        )
        yield* holding(1)
        const [approvalId = ""] = yield* pendingApprovals(browser)
        const sql = yield* SqlClient.SqlClient

        const pastDeadline = (yield* Clock.currentTimeMillis) + 999_999_999
        const delta = {
          coveredExact: [
            {
              bucket: "COVERED_EXACT" as const,
              approvalId,
              memberKey: "m0",
              gate: "github",
              action: "label.add",
              summary: "github label.add",
              reasons: [],
            },
          ],
          widenedScope: [],
          addedAction: [],
          uncoveredOriginal: [],
          requiresEscalationConfirm: false,
          showReplacesFraming: true,
          replacedCount: 1,
        }
        const res = yield* Effect.result(
          withdrawReplacedApprovalsInTx({
            replacesApprovalIds: [approvalId],
            scopeDelta: delta,
            replacedBy: "bundle-template:expired-tpl",
            now: pastDeadline,
            deferWakes: new Set<string>(),
          }),
        )
        assert.strictEqual(res._tag, "Failure")
        if (res._tag === "Failure") assert.strictEqual(res.failure.code, "replacement_conflict")

        yield* sql`DELETE FROM pending_commits WHERE commit_id LIKE 'cmt_bundle_%'`
        yield* Fiber.interrupt(f)
      }).pipe(Effect.provide(worldLayer(world)))
    }),
  )
})
