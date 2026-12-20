// Start-over cleanup: when the vault starts over,
// every live grant, pending approval and unused approved approval from the old
// vault ends with reason `start-over`, so nothing signed by the lost passkeys
// stays in force.
import { assert, describe, it } from "@effect/vitest"
import { defaultPolicy } from "@scro/core/github"
import { Effect, Fiber, Option } from "effect"
import {
  type AgentRequest,
  approvalDetail,
  approve,
  brokerCall,
  decode,
  denyReason,
  holding,
  pendingApprovals,
  runOutHold,
  setUpPhone,
  TestVault,
  TestWorld,
  worldLayer,
} from "../../../test/harness"
import { ActivityReply } from "../../lib/activity-api"
import { approvalStatus } from "../../lib/approval-status"
import { NowReply } from "../../lib/now-api"
import { auditText, getActivity } from "../activity"
import { agentApprovalView } from "../agent/approvals"
import { Audit } from "../audit"
import { getNow } from "../now"
import type { VaultState } from "../proxy-vault-state"
import { findApprovalOn } from "./approvals"
import { isStartOver, syncVaultStartOver } from "./start-over"

const shaA = "a".repeat(40)
const shaB = "b".repeat(40)
const vaultA = "a".repeat(64)
const vaultB = "b".repeat(64)

const merge = (pr: number, sha: string): AgentRequest => ({
  method: "PUT",
  url: `https://api.github.com/repos/octo/hello/pulls/${pr}/merge`,
  body: JSON.stringify({ sha, merge_method: "squash" }),
})

const label = (issue: number): AgentRequest => ({
  method: "POST",
  url: `https://api.github.com/repos/octo/hello/issues/${issue}/labels`,
  body: JSON.stringify({ labels: ["needs-design"] }),
})

const unlocked = (vaultId: string, stateSeq = 5, auditRecords = 10): VaultState => ({
  vault: "unlocked",
  since: "2026-11-26T09:30:00Z",
  window_ends_at: "2026-11-27T09:30:00Z",
  locked_by: null,
  state_seq: stateSeq,
  audit_records: auditRecords,
  vault_id: vaultId,
})

const layer = () => {
  const defaults = defaultPolicy(["octo"])
  const world = new TestWorld({
    ...defaults,
    rules: [...defaults.rules, { action: "label.add", repo: "octo/hello", when: { label: "needs-*" }, mode: "ask" }],
  })
  world.setPullRequest({ repo: "octo/hello", number: 12, base: "main", headSha: shaA, title: "First PR", labels: [] })
  world.setPullRequest({ repo: "octo/hello", number: 13, base: "main", headSha: shaB, title: "Second PR", labels: [] })
  return worldLayer(world)
}

const agentView = (id: string) =>
  Effect.map(
    findApprovalOn(id, (gate, record) => Effect.succeed(agentApprovalView(gate, "https://scro.test", record, 0))),
    Option.getOrUndefined,
  )

describe("start-over detection", () => {
  it("distinguishes start-over from restart and same-vault reads", () => {
    const kept = { stateSeq: 12, auditRecords: 40, vaultId: vaultA }
    // Uninitialized vault is always a start-over.
    assert.isTrue(isStartOver(kept, { vault: "uninitialized", since: "2026-11-26T09:30:00Z", window_ends_at: null, locked_by: null, state_seq: 0, audit_records: 0, vault_id: null }))
    // A new vault_id is a start-over even when state_seq has grown past the old vault.
    assert.isTrue(isStartOver(kept, unlocked(vaultB, 50, 90)))
    // Same vault_id across unlock, restart or backup restore is not a start-over.
    assert.isFalse(isStartOver(kept, unlocked(vaultA, 13, 41)))
    assert.isFalse(isStartOver(kept, { vault: "locked", since: "2026-11-26T10:00:00Z", window_ends_at: null, locked_by: "start", state_seq: 12, audit_records: 40, vault_id: vaultA }))
    assert.isFalse(isStartOver(kept, { vault: "locked", since: "2026-11-26T10:00:00Z", window_ends_at: null, locked_by: "start", state_seq: 9, audit_records: 30, vault_id: vaultA }))
    // Older proxy without vault_id: fresh setup after counts > 1 is a start-over; first setup is not.
    assert.isTrue(isStartOver({ stateSeq: 12, auditRecords: 40, vaultId: null }, { vault: "locked", since: "2026-11-26T10:00:00Z", window_ends_at: null, locked_by: "setup", state_seq: 1, audit_records: 1 }))
    assert.isFalse(isStartOver(undefined, { vault: "locked", since: "2026-11-26T10:00:00Z", window_ends_at: null, locked_by: "setup", state_seq: 1, audit_records: 1 }))
  })

  it.effect("a start-over ends every live grant and pending approval so the old grant cannot allow after rebuild", () =>
    Effect.gen(function* () {
      const vault = yield* TestVault
      vault.state = Option.some(unlocked(vaultA, 5, 10))
      const { browser, phone } = yield* setUpPhone

      // Open a label.add approval and approve it with a grant covering octo/hello.
      const first = yield* Effect.forkChild(brokerCall(label(12)))
      const [grantedId = ""] = yield* pendingApprovals(browser)
      assert.strictEqual((yield* approve(browser, phone, grantedId, { width: "wholeRepo", minutes: 15, uses: 5 })).status, 200)
      const firstAnswer = yield* Fiber.join(first)
      assert.strictEqual(firstAnswer.decision, "allow")

      // Confirm the grant is live on Now.
      const beforeNow = yield* browser.get(getNow, "/api/now").pipe(Effect.flatMap(decode(NowReply)))
      assert.strictEqual(beforeNow.allowed.length, 1)

      // Open a second pending approval that does not match the grant (PR merge).
      const pendingCall = yield* Effect.forkChild(brokerCall(merge(12, shaA)))
      const [pendingId = ""] = yield* pendingApprovals(browser)
      yield* runOutHold()
      assert.match(denyReason(yield* Fiber.join(pendingCall)), /is waiting for approval/)

      // Simulate a start-over: proxy now reports a brand-new vault_id (even with higher state_seq).
      vault.state = Option.some(unlocked(vaultB, 20, 45))

      // The agent immediately sends a label.add that the old grant would have covered:
      // authorize detects the new vault_id before spending the grant, ends it and asks again.
      const afterStartOver = yield* Effect.forkChild(brokerCall(label(13)))
      yield* holding(1)
      const [newId = ""] = yield* pendingApprovals(browser)
      assert.notStrictEqual(newId, grantedId)
      assert.notStrictEqual(newId, pendingId)
      yield* runOutHold()
      assert.match(denyReason(yield* Fiber.join(afterStartOver)), new RegExp(`approval ${newId}`))

      // The old grant is gone from Now.
      const afterNow = yield* browser.get(getNow, "/api/now").pipe(Effect.flatMap(decode(NowReply)))
      assert.strictEqual(afterNow.allowed.length, 0)

      // The old pending approval ended with reason `start-over`.
      const detail = yield* approvalDetail(browser, pendingId)
      assert.deepStrictEqual([detail.status, detail.expiredBy], ["expired", "start-over"])
      assert.strictEqual(approvalStatus(detail).text, "Ended: the vault started over before you decided. The agent's next try asks again.")
      const view = yield* agentView(pendingId)
      assert.strictEqual(view?.status, "expired")
      assert.strictEqual(view?.expiredBy, "start-over")
      assert.include(view?.message ?? "", "the vault started over")

      // History and audit log record both the revoked grant and the ended approval.
      const { history, ended } = yield* browser.get(getActivity, "/api/activity").pipe(Effect.flatMap(decode(ActivityReply)))
      assert.strictEqual(history.find((item) => item.id === pendingId)?.outcome, "expired-by-start-over")
      assert.strictEqual(ended[0]?.ended, "start-over")
      const grantAudits = yield* (yield* Audit).list({ kinds: ["grant.revoke"], limit: 5 })
      assert.include(grantAudits[0] === undefined ? "" : auditText(grantAudits[0]), "ended when the vault started over")
      const expireAudits = yield* (yield* Audit).list({ kinds: ["approval.expire"], limit: 5 })
      const expireAudit = expireAudits.find((e) => e.approval_id === pendingId)
      assert.strictEqual(expireAudit === undefined ? "" : auditText(expireAudit), "ended when the vault started over")
    }).pipe(Effect.provide(layer())),
  )

  it.effect("seeing an uninitialized vault ends every live grant and pending approval at once", () =>
    Effect.gen(function* () {
      const vault = yield* TestVault
      vault.state = Option.some(unlocked(vaultA, 5, 10))
      const { browser, phone } = yield* setUpPhone

      const first = yield* Effect.forkChild(brokerCall(label(12)))
      const [grantedId = ""] = yield* pendingApprovals(browser)
      assert.strictEqual((yield* approve(browser, phone, grantedId, { width: "wholeRepo", minutes: 15, uses: 5 })).status, 200)
      assert.strictEqual((yield* Fiber.join(first)).decision, "allow")

      const pendingCall = yield* Effect.forkChild(brokerCall(merge(12, shaA)))
      const [pendingId = ""] = yield* pendingApprovals(browser)
      yield* runOutHold()
      yield* Fiber.join(pendingCall)

      // Proxy comes up uninitialized (step 2 of Lost passkeys).
      const started = yield* syncVaultStartOver({
        vault: "uninitialized",
        since: "2026-11-26T10:00:00Z",
        window_ends_at: null,
        locked_by: null,
        state_seq: 0,
        audit_records: 0,
        vault_id: null,
      })
      assert.isTrue(started)
      const nowReply = yield* browser.get(getNow, "/api/now").pipe(Effect.flatMap(decode(NowReply)))
      assert.strictEqual(nowReply.allowed.length, 0)
      assert.strictEqual((yield* approvalDetail(browser, pendingId)).status, "expired")
    }).pipe(Effect.provide(layer())),
  )
})
