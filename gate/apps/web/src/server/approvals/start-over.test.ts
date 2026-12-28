// Start-over cleanup: when the vault starts over,
// every live grant, pending approval and unused approved approval from the old
// vault ends with reason `start-over`, so nothing signed by the lost passkeys
// stays in force.
import { assert, describe, it } from "@effect/vitest"
import { defaultPolicy } from "@scro/core/github"
import { Deferred, Effect, Fiber, Option } from "effect"
import { SqlClient } from "effect/sql"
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
import { commitChainGenesis } from "../device-proof"
import { FenceError, type RetainedStagedFenceHelpers } from "../fence"
import { witnessRead } from "../notify/lock-alerts"
import { getNow } from "../now"
import type { CommitReconcileResponse } from "../proxy-devices"
import {
  allocateVaultStateReadSeq,
  ProxyVaultState,
  tagVaultStateRead,
  type VaultState,
} from "../proxy-vault-state"
import { findApprovalOn } from "./approvals"
import {
  type ConfirmedAuthorizeAuthority,
  isStartOver,
  reconcileRetainedStagedInFence,
  sameAuthorityForConcurrentWitness,
  syncStartOverForAuthorize,
  syncVaultStartOver,
} from "./start-over"
import { syncVaultBlocks } from "./vault-blocks"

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

const stagedUnlocked = (vaultId: string, blocksRev = "1", stateSeq = 5, auditRecords = 10): VaultState => ({
  ...unlocked(vaultId, stateSeq, auditRecords),
  enforcement_mode: "staged",
  enforcement_generation: "0",
  global_signout_epoch: "1",
  fence_seq: "1",
  blocks_rev: blocksRev,
  blocks: [],
})

const enforcedUnlocked = (
  vaultId: string,
  auditRecords = 100,
  stateSeq = 10,
  blocksRev = "1",
  fenceSeq = "5",
  epoch = "1",
): VaultState => ({
  ...unlocked(vaultId, stateSeq, auditRecords),
  enforcement_mode: "enforced",
  enforcement_generation: "1",
  global_signout_epoch: epoch,
  fence_seq: fenceSeq,
  blocks_rev: blocksRev,
  blocks: [],
})

const rateLimit = (): AgentRequest => ({
  method: "GET",
  url: "https://api.github.com/rate_limit",
  body: "",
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

  it.effect("8 overlapping authorize reads on the same staged vault resolving in reverse order all succeed", () =>
    Effect.gen(function* () {
      const sql = yield* SqlClient.SqlClient
      const baseState = stagedUnlocked(vaultA, "1", 5, 10)
      yield* sql`
        UPDATE gate_meta
        SET vault_id = ${vaultA},
            enforcement_mode = 'staged',
            enforcement_generation = 0,
            global_signout_epoch = 1,
            last_fence_seq = 1,
            pending_reconcile_vault_id = NULL,
            pending_reconcile_generation = 0
        WHERE id = 1
      `
      const freshProvider = (state: VaultState) =>
        ProxyVaultState.of({
          read: Effect.suspend(() =>
            Effect.succeed(tagVaultStateRead({ ...state }, allocateVaultStateReadSeq(), allocateVaultStateReadSeq())),
          ),
        })

      // Seed poll_watermark and vault_witness with versioned staged vaultA (`blocks_rev = "1"`).
      const baseline = yield* brokerCall(rateLimit()).pipe(Effect.provideService(ProxyVaultState, freshProvider(baseState)))
      assert.strictEqual(baseline.decision, "allow")

      // Run two back-to-back 8-way waves where all 8 reads overlap and resolve in strict reverse order (7 -> 0).
      for (let wave = 0; wave < 2; wave += 1) {
        const count = 8
        const entered = yield* Effect.forEach(Array.from({ length: count }), () => Deferred.make<void>())
        const release = yield* Effect.forEach(Array.from({ length: count }), () => Deferred.make<void>())
        let totalReads = 0
        const makeBarrierProvider = (idx: number) =>
          ProxyVaultState.of({
            read: Effect.suspend(() => {
              totalReads += 1
              const startSeq = allocateVaultStateReadSeq()
              const enteredGate = entered[idx]
              const releaseGate = release[idx]
              if (enteredGate === undefined || releaseGate === undefined) {
                return Effect.die(new Error("missing barrier"))
              }
              return Effect.gen(function* () {
                yield* Deferred.succeed(enteredGate, undefined)
                yield* Deferred.await(releaseGate)
                return tagVaultStateRead({ ...baseState }, startSeq, allocateVaultStateReadSeq())
              })
            }),
          })

        // Fork each fiber sequentially up to its read barrier so startSeq is strictly ordered 0 < 1 < ... < 7
        // and each fiber[i] is deterministically bound to release[i].
        const fibers: Array<Fiber.Fiber<{ readonly decision: string }>> = []
        for (let i = 0; i < count; i += 1) {
          const enteredGate = entered[i]
          if (enteredGate === undefined) return yield* Effect.die(new Error("missing entered barrier"))
          const fiber = yield* Effect.forkChild(
            brokerCall(rateLimit()).pipe(Effect.provideService(ProxyVaultState, makeBarrierProvider(i))),
          )
          yield* Deferred.await(enteredGate)
          fibers.push(fiber)
        }

        // Release in strict reverse order, awaiting each completion before releasing the next so
        // every earlier request deterministically hits `startSeq < legacyStartSeq.witnessOrStartOver`.
        const decisions: Array<string> = []
        for (let i = count - 1; i >= 0; i -= 1) {
          const gate = release[i]
          const fiber = fibers[i]
          if (gate === undefined || fiber === undefined) return yield* Effect.die(new Error("missing fiber"))
          yield* Deferred.succeed(gate, undefined)
          const answer = yield* Fiber.join(fiber)
          decisions.push(answer.decision)
        }
        assert.strictEqual(decisions.length, count)
        for (const decision of decisions) {
          assert.strictEqual(decision, "allow")
        }
        // Every stale overlapping request resolved via the linearizable committed witness with zero extra reads.
        assert.strictEqual(totalReads, count)
      }
    }).pipe(Effect.provide(layer())),
  )

  it.effect("foreground staged authorize racing with background witnessRead recovers via bounded confirm re-read", () =>
    Effect.gen(function* () {
      const sql = yield* SqlClient.SqlClient
      const baseState = stagedUnlocked(vaultA, "1", 5, 10)
      yield* sql`
        UPDATE gate_meta
        SET vault_id = ${vaultA},
            enforcement_mode = 'staged',
            enforcement_generation = 0,
            global_signout_epoch = 1,
            last_fence_seq = 1,
            pending_reconcile_vault_id = NULL,
            pending_reconcile_generation = 0
        WHERE id = 1
      `
      // Seed baseline via witnessRead only (so lastAcceptedStartOver is still undefined).
      const seedWin = tagVaultStateRead({ ...baseState }, allocateVaultStateReadSeq(), allocateVaultStateReadSeq())
      assert.deepStrictEqual(yield* witnessRead(seedWin, Date.now()), [])

      const entered = yield* Deferred.make<void>()
      const release = yield* Deferred.make<void>()
      let readCount = 0
      const provider = ProxyVaultState.of({
        read: Effect.suspend(() => {
          readCount += 1
          const call = readCount
          const startSeq = allocateVaultStateReadSeq()
          if (call === 1) {
            return Effect.gen(function* () {
              yield* Deferred.succeed(entered, undefined)
              yield* Deferred.await(release)
              return tagVaultStateRead({ ...baseState }, startSeq, allocateVaultStateReadSeq())
            })
          }
          return Effect.succeed(tagVaultStateRead({ ...baseState }, startSeq, allocateVaultStateReadSeq()))
        }),
      })

      const fgFiber = yield* Effect.forkChild(
        syncStartOverForAuthorize("agent-bg-race").pipe(Effect.provideService(ProxyVaultState, provider)),
      )
      yield* Deferred.await(entered)

      // Background witnessRead commits with a higher startSeq while fgFiber is in flight.
      const bgRead = tagVaultStateRead({ ...baseState }, allocateVaultStateReadSeq(), allocateVaultStateReadSeq())
      assert.deepStrictEqual(yield* witnessRead(bgRead, Date.now()), [])

      yield* Deferred.succeed(release, undefined)
      const confirmed = yield* Fiber.join(fgFiber)
      assert.isDefined(confirmed)
      assert.strictEqual(confirmed?.metaVaultId, vaultA)
      // 1 stale initial read + 1 fresh confirm re-read.
      assert.strictEqual(readCount, 2)
    }).pipe(Effect.provide(layer())),
  )

  it.effect("8 overlapping enforced authorize reads with advancing audit_records resolving in reverse order all succeed", () =>
    Effect.gen(function* () {
      const sql = yield* SqlClient.SqlClient
      yield* sql`
        UPDATE gate_meta
        SET vault_id = ${vaultA},
            enforcement_mode = 'enforced',
            enforcement_generation = 1,
            global_signout_epoch = 1,
            last_fence_seq = 5,
            pending_reconcile_vault_id = NULL,
            pending_reconcile_generation = 0
        WHERE id = 1
      `
      const baselineState = enforcedUnlocked(vaultA, 99, 10, "1", "5", "1")
      const seedProvider = ProxyVaultState.of({
        read: Effect.suspend(() =>
          Effect.succeed(tagVaultStateRead({ ...baselineState }, allocateVaultStateReadSeq(), allocateVaultStateReadSeq())),
        ),
      })
      const baseRes = yield* syncStartOverForAuthorize("agent-enforced").pipe(Effect.provideService(ProxyVaultState, seedProvider))
      assert.isDefined(baseRes)

      const count = 8
      const entered = yield* Effect.forEach(Array.from({ length: count }), () => Deferred.make<void>())
      const release = yield* Effect.forEach(Array.from({ length: count }), () => Deferred.make<void>())
      const makeEnforcedBarrierProvider = (idx: number) =>
        ProxyVaultState.of({
          read: Effect.suspend(() => {
            const startSeq = allocateVaultStateReadSeq()
            const state = enforcedUnlocked(vaultA, 100 + idx, 10, "1", "5", "1")
            const enteredGate = entered[idx]
            const releaseGate = release[idx]
            if (enteredGate === undefined || releaseGate === undefined) {
              return Effect.succeed(tagVaultStateRead(state, startSeq, allocateVaultStateReadSeq()))
            }
            return Effect.gen(function* () {
              yield* Deferred.succeed(enteredGate, undefined)
              yield* Deferred.await(releaseGate)
              return tagVaultStateRead(state, startSeq, allocateVaultStateReadSeq())
            })
          }),
        })

      const fibers: Array<Fiber.Fiber<ConfirmedAuthorizeAuthority | undefined>> = []
      for (let i = 0; i < count; i += 1) {
        const enteredGate = entered[i]
        if (enteredGate === undefined) return yield* Effect.die(new Error("missing entered barrier"))
        const fiber = yield* Effect.forkChild(
          syncStartOverForAuthorize("agent-enforced").pipe(Effect.provideService(ProxyVaultState, makeEnforcedBarrierProvider(i))),
        )
        yield* Deferred.await(enteredGate)
        fibers.push(fiber)
      }

      for (let i = count - 1; i >= 0; i -= 1) {
        const gate = release[i]
        const fiber = fibers[i]
        if (gate === undefined || fiber === undefined) return yield* Effect.die(new Error("missing fiber"))
        yield* Deferred.succeed(gate, undefined)
        const confirmed = yield* Fiber.join(fiber)
        assert.isDefined(confirmed)
        assert.strictEqual(confirmed?.metaVaultId, vaultA)
        assert.strictEqual(confirmed?.enforcementGeneration, 1)
      }

      // Negative control: a strictly non-overlapping enforced audit_records rollback MUST still fail closed with 0 retries.
      let rollbackReads = 0
      const rollbackProvider = ProxyVaultState.of({
        read: Effect.suspend(() => {
          rollbackReads += 1
          return Effect.succeed(
            tagVaultStateRead(enforcedUnlocked(vaultA, 100, 10, "1", "5", "1"), allocateVaultStateReadSeq(), allocateVaultStateReadSeq()),
          )
        }),
      })
      const rollbackRes = yield* syncStartOverForAuthorize("agent-enforced").pipe(
        Effect.provideService(ProxyVaultState, rollbackProvider),
      )
      assert.isUndefined(rollbackRes)
      assert.strictEqual(rollbackReads, 1)
    }).pipe(Effect.provide(layer())),
  )

  it.effect("overlapping staged blocks_rev advance recovers via fresh confirm re-read, while real vault change, lower blocks_rev, cached read, ambiguous transition, and reset_pending fail closed", () =>
    Effect.gen(function* () {
      const sql = yield* SqlClient.SqlClient
      const rev1 = stagedUnlocked(vaultA, "1", 5, 10)
      const rev2 = stagedUnlocked(vaultA, "2", 6, 11)
      yield* sql`
        UPDATE gate_meta
        SET vault_id = ${vaultA},
            enforcement_mode = 'staged',
            enforcement_generation = 0,
            global_signout_epoch = 1,
            last_fence_seq = 1,
            pending_reconcile_vault_id = NULL,
            pending_reconcile_generation = 0
        WHERE id = 1
      `
      const makeProvider = (fn: () => VaultState) =>
        ProxyVaultState.of({
          read: Effect.suspend(() =>
            Effect.succeed(tagVaultStateRead({ ...fn() }, allocateVaultStateReadSeq(), allocateVaultStateReadSeq())),
          ),
        })

      // Baseline at blocks_rev = "1".
      assert.isDefined(yield* syncStartOverForAuthorize("agent-neg").pipe(Effect.provideService(ProxyVaultState, makeProvider(() => rev1))))

      // Capture a pre-tagged cached read BEFORE advancing legacyStartSeq.
      const cachedOldRead = tagVaultStateRead({ ...rev1 }, allocateVaultStateReadSeq(), allocateVaultStateReadSeq())
      assert.isDefined(yield* syncStartOverForAuthorize("agent-neg").pipe(Effect.provideService(ProxyVaultState, makeProvider(() => rev1))))

      // Negative 1: pre-captured cached read fails closed immediately with 0 retries.
      let cachedCalls = 0
      const cachedRes = yield* syncStartOverForAuthorize("agent-neg").pipe(
        Effect.provideService(
          ProxyVaultState,
          ProxyVaultState.of({
            read: Effect.sync(() => {
              cachedCalls += 1
              return cachedOldRead
            }),
          }),
        ),
      )
      assert.isUndefined(cachedRes)
      assert.strictEqual(cachedCalls, 1)

      // Positive overlapping blocks_rev advance ("1" -> "2"): Fiber 1 read "1", Fiber 2 committed "2" ->
      // Fiber 1 MUST re-read (not short-circuit on witness) and succeed on fresh "2".
      const enteredRev1 = yield* Deferred.make<void>()
      const releaseRev1 = yield* Deferred.make<void>()
      let revCalls = 0
      const revAdvanceProvider = ProxyVaultState.of({
        read: Effect.suspend(() => {
          revCalls += 1
          const call = revCalls
          const startSeq = allocateVaultStateReadSeq()
          if (call === 1) {
            return Effect.gen(function* () {
              yield* Deferred.succeed(enteredRev1, undefined)
              yield* Deferred.await(releaseRev1)
              return tagVaultStateRead({ ...rev1 }, startSeq, allocateVaultStateReadSeq())
            })
          }
          return Effect.succeed(tagVaultStateRead({ ...rev2 }, startSeq, allocateVaultStateReadSeq()))
        }),
      })
      const fRev1 = yield* Effect.forkChild(
        syncStartOverForAuthorize("agent-neg").pipe(Effect.provideService(ProxyVaultState, revAdvanceProvider)),
      )
      yield* Deferred.await(enteredRev1)
      assert.isDefined(yield* syncStartOverForAuthorize("agent-neg").pipe(Effect.provideService(ProxyVaultState, makeProvider(() => rev2))))
      yield* Deferred.succeed(releaseRev1, undefined)
      assert.isDefined(yield* Fiber.join(fRev1))
      assert.strictEqual(revCalls, 2)

      // Negative 2: non-overlapping lower blocks_rev ("1" < floor "2") fails closed immediately with 0 retries.
      let lowerRevCalls = 0
      const lowerRevRes = yield* brokerCall(rateLimit()).pipe(
        Effect.provideService(
          ProxyVaultState,
          ProxyVaultState.of({
            read: Effect.suspend(() => {
              lowerRevCalls += 1
              return Effect.succeed(tagVaultStateRead({ ...rev1 }, allocateVaultStateReadSeq(), allocateVaultStateReadSeq()))
            }),
          }),
        ),
      )
      assert.strictEqual(lowerRevRes.decision, "deny")
      if (lowerRevRes.decision === "deny") {
        assert.strictEqual(lowerRevRes.status, 503)
      }
      assert.strictEqual(lowerRevCalls, 1)

      // Negative 3: unauthorized real vault change (vaultA -> vaultB) fails closed immediately with 0 retries.
      let vaultChangeCalls = 0
      const vaultBState = stagedUnlocked(vaultB, "3", 1, 1)
      const vaultChangeRes = yield* brokerCall(rateLimit()).pipe(
        Effect.provideService(
          ProxyVaultState,
          ProxyVaultState.of({
            read: Effect.suspend(() => {
              vaultChangeCalls += 1
              return Effect.succeed(tagVaultStateRead({ ...vaultBState }, allocateVaultStateReadSeq(), allocateVaultStateReadSeq()))
            }),
          }),
        ),
      )
      assert.strictEqual(vaultChangeRes.decision, "deny")
      if (vaultChangeRes.decision === "deny") {
        assert.strictEqual(vaultChangeRes.status, 503)
      }
      assert.strictEqual(vaultChangeCalls, 1)

      // Negative 4: overlapping ambiguous_transition (vaultA -> vaultB overlapping active vaultA) fails closed.
      const enteredAmb = yield* Deferred.make<void>()
      const releaseAmb = yield* Deferred.make<void>()
      let ambCalls = 0
      const ambProvider = ProxyVaultState.of({
        read: Effect.suspend(() => {
          ambCalls += 1
          const call = ambCalls
          const startSeq = allocateVaultStateReadSeq()
          if (call === 1) {
            return Effect.gen(function* () {
              yield* Deferred.succeed(enteredAmb, undefined)
              yield* Deferred.await(releaseAmb)
              return tagVaultStateRead({ ...vaultBState }, startSeq, allocateVaultStateReadSeq())
            })
          }
          return Effect.succeed(tagVaultStateRead({ ...vaultBState }, startSeq, allocateVaultStateReadSeq()))
        }),
      })
      const fAmb = yield* Effect.forkChild(
        brokerCall(rateLimit()).pipe(Effect.provideService(ProxyVaultState, ambProvider)),
      )
      yield* Deferred.await(enteredAmb)
      // Complete a healthy vaultA read so fAmb's vaultB read overlaps legacyAuthorityEndSeq -> ambiguous_transition.
      assert.isDefined(yield* syncStartOverForAuthorize("agent-neg").pipe(Effect.provideService(ProxyVaultState, makeProvider(() => rev2))))
      yield* Deferred.succeed(releaseAmb, undefined)
      const ambRes = yield* Fiber.join(fAmb)
      assert.strictEqual(ambRes.decision, "deny")
      if (ambRes.decision === "deny") {
        assert.strictEqual(ambRes.status, 503)
      }

      // Negative 5: intervening reset_pending while an overlapping same-vault read is in flight MUST fail closed.
      const enteredReset = yield* Deferred.make<void>()
      const releaseReset = yield* Deferred.make<void>()
      const resetProvider = ProxyVaultState.of({
        read: Effect.suspend(() => {
          const startSeq = allocateVaultStateReadSeq()
          return Effect.gen(function* () {
            yield* Deferred.succeed(enteredReset, undefined)
            yield* Deferred.await(releaseReset)
            return tagVaultStateRead({ ...rev2 }, startSeq, allocateVaultStateReadSeq())
          })
        }),
      })
      const fReset = yield* Effect.forkChild(
        brokerCall(rateLimit()).pipe(Effect.provideService(ProxyVaultState, resetProvider)),
      )
      yield* Deferred.await(enteredReset)
      // Competing request succeeds on rev2 (setting lastAcceptedStartOver), then Gate enters reset_pending.
      assert.isDefined(yield* syncStartOverForAuthorize("agent-neg").pipe(Effect.provideService(ProxyVaultState, makeProvider(() => rev2))))
      yield* sql`UPDATE gate_meta SET enforcement_mode = 'reset_pending' WHERE id = 1`
      yield* Deferred.succeed(releaseReset, undefined)
      const resetRes = yield* Fiber.join(fReset)
      assert.strictEqual(resetRes.decision, "deny")
      if (resetRes.decision === "deny") {
        assert.strictEqual(resetRes.status, 503)
      }
    }).pipe(Effect.provide(layer())),
  )

  it.effect("vault lock, block advance, or fence after accepted witness clears witness and forces fresh confirmation or refusal", () =>
    Effect.gen(function* () {
      const sql = yield* SqlClient.SqlClient
      const rev1 = stagedUnlocked(vaultA, "1", 5, 10)
      const lockedState: VaultState = {
        vault: "locked",
        since: "2026-11-26T10:00:00Z",
        window_ends_at: null,
        locked_by: "passkey",
        state_seq: 5,
        audit_records: 10,
        vault_id: vaultA,
        enforcement_mode: "staged",
        enforcement_generation: "0",
        global_signout_epoch: "1",
        fence_seq: "1",
        blocks_rev: "1",
        blocks: [],
      }
      const blockedRev2: VaultState = {
        ...stagedUnlocked(vaultA, "2", 6, 11),
        blocks: [
          {
            agent_id: "blocked-agent",
            instance_id: "",
            started_at: "2026-11-26T10:00:00Z",
            ends_at: "2099-11-26T10:00:00Z",
          },
        ],
      }
      const uninitState: VaultState = {
        vault: "uninitialized",
        since: "2026-11-26T10:01:00Z",
        window_ends_at: null,
        locked_by: null,
        state_seq: 0,
        audit_records: 0,
        vault_id: null,
        enforcement_mode: "uninitialized",
        enforcement_generation: "0",
        global_signout_epoch: "1",
        blocks: [],
      }
      yield* sql`
        UPDATE gate_meta
        SET vault_id = ${vaultA},
            enforcement_mode = 'staged',
            enforcement_generation = 0,
            global_signout_epoch = 1,
            last_fence_seq = 1,
            pending_reconcile_vault_id = NULL,
            pending_reconcile_generation = 0
        WHERE id = 1
      `
      const makeProvider = (state: VaultState) =>
        ProxyVaultState.of({
          read: Effect.suspend(() =>
            Effect.succeed(tagVaultStateRead({ ...state }, allocateVaultStateReadSeq(), allocateVaultStateReadSeq())),
          ),
        })

      // Seed baseline at rev1.
      assert.isDefined(yield* syncStartOverForAuthorize("agent-lock").pipe(Effect.provideService(ProxyVaultState, makeProvider(rev1))))

      // Case 1: Vault locks via witnessRead AFTER an accepted unlocked witness completed, then proxy wipes to uninitialized.
      // The in-flight caller MUST NOT reuse the cleared accepted witness — it must re-read fresh and fail closed!
      const enteredLock = yield* Deferred.make<void>()
      const releaseLock = yield* Deferred.make<void>()
      let lockCalls = 0
      const lockRaceProvider = ProxyVaultState.of({
        read: Effect.suspend(() => {
          lockCalls += 1
          const call = lockCalls
          const startSeq = allocateVaultStateReadSeq()
          if (call === 1) {
            return Effect.gen(function* () {
              yield* Deferred.succeed(enteredLock, undefined)
              yield* Deferred.await(releaseLock)
              return tagVaultStateRead({ ...rev1 }, startSeq, allocateVaultStateReadSeq())
            })
          }
          return Effect.succeed(tagVaultStateRead({ ...uninitState }, startSeq, allocateVaultStateReadSeq()))
        }),
      })
      const fLock = yield* Effect.forkChild(
        brokerCall(rateLimit()).pipe(Effect.provideService(ProxyVaultState, lockRaceProvider)),
      )
      yield* Deferred.await(enteredLock)
      // Competing request commits unlocked rev1 (sets lastAcceptedStartOver).
      assert.isDefined(yield* syncStartOverForAuthorize("agent-lock").pipe(Effect.provideService(ProxyVaultState, makeProvider(rev1))))
      // Background witnessRead observes vault locked -> MUST clear lastAcceptedStartOver.
      assert.deepStrictEqual(
        yield* witnessRead(tagVaultStateRead({ ...lockedState }, allocateVaultStateReadSeq(), allocateVaultStateReadSeq()), Date.now()),
        [],
      )
      yield* Deferred.succeed(releaseLock, undefined)
      const lockRes = yield* Fiber.join(fLock)
      assert.strictEqual(lockRes.decision, "deny")
      if (lockRes.decision === "deny") {
        assert.strictEqual(lockRes.status, 503)
      }
      // Proves witness was cleared and a fresh confirm re-read ran (seeing uninitialized -> fail closed).
      assert.strictEqual(lockCalls, 2)

      // Case 2: syncVaultBlocks applies a new block (blocks_rev 1 -> 2) AFTER an accepted rev1 witness completed.
      // In-flight caller holding rev1 MUST NOT reuse accepted rev1 — it must perform a fresh confirm re-read!
      const enteredBlock = yield* Deferred.make<void>()
      const releaseBlock = yield* Deferred.make<void>()
      let blockCalls = 0
      const blockRaceProvider = ProxyVaultState.of({
        read: Effect.suspend(() => {
          blockCalls += 1
          const call = blockCalls
          const startSeq = allocateVaultStateReadSeq()
          if (call === 1) {
            return Effect.gen(function* () {
              yield* Deferred.succeed(enteredBlock, undefined)
              yield* Deferred.await(releaseBlock)
              return tagVaultStateRead({ ...rev1 }, startSeq, allocateVaultStateReadSeq())
            })
          }
          return Effect.succeed(tagVaultStateRead({ ...blockedRev2 }, startSeq, allocateVaultStateReadSeq()))
        }),
      })
      const fBlock = yield* Effect.forkChild(
        syncStartOverForAuthorize("agent-other").pipe(Effect.provideService(ProxyVaultState, blockRaceProvider)),
      )
      yield* Deferred.await(enteredBlock)
      // Competing request commits unlocked rev1 (sets lastAcceptedStartOver at rev1).
      assert.isDefined(yield* syncStartOverForAuthorize("agent-other").pipe(Effect.provideService(ProxyVaultState, makeProvider(rev1))))
      // Background syncVaultBlocks applies rev2 (raises floorRev to 2 and clears lastAcceptedStartOver).
      yield* syncVaultBlocks(tagVaultStateRead({ ...blockedRev2 }, allocateVaultStateReadSeq(), allocateVaultStateReadSeq()))
      yield* Deferred.succeed(releaseBlock, undefined)
      const blockRes = yield* Fiber.join(fBlock)
      assert.isDefined(blockRes)
      assert.strictEqual(blockCalls, 2)

      // Case 3: Gate becomes fenced AFTER an accepted witness completed -> in-flight caller MUST fail closed with 503.
      const enteredFence = yield* Deferred.make<void>()
      const releaseFence = yield* Deferred.make<void>()
      const fenceRaceProvider = ProxyVaultState.of({
        read: Effect.suspend(() => {
          const startSeq = allocateVaultStateReadSeq()
          return Effect.gen(function* () {
            yield* Deferred.succeed(enteredFence, undefined)
            yield* Deferred.await(releaseFence)
            return tagVaultStateRead({ ...blockedRev2 }, startSeq, allocateVaultStateReadSeq())
          })
        }),
      })
      const fFence = yield* Effect.forkChild(
        brokerCall(rateLimit()).pipe(Effect.provideService(ProxyVaultState, fenceRaceProvider)),
      )
      yield* Deferred.await(enteredFence)
      assert.isDefined(yield* syncStartOverForAuthorize("agent-other").pipe(Effect.provideService(ProxyVaultState, makeProvider(blockedRev2))))
      yield* sql`UPDATE gate_meta SET enforcement_mode = 'fenced' WHERE id = 1`
      yield* Deferred.succeed(releaseFence, undefined)
      const fenceRes = yield* Fiber.join(fFence)
      assert.strictEqual(fenceRes.decision, "deny")
      if (fenceRes.decision === "deny") {
        assert.strictEqual(fenceRes.status, 503)
      }
    }).pipe(Effect.provide(layer())),
  )

  it.effect("reconcileRetainedStagedInFence observing locked or advancing staged epoch/fence_seq invalidates accepted witness and prevents reuse", () =>
    Effect.gen(function* () {
      const sql = yield* SqlClient.SqlClient
      const rev1 = stagedUnlocked(vaultA, "1", 5, 10)
      const lockedRev1: VaultState = {
        vault: "locked",
        since: "2026-11-26T10:00:00Z",
        window_ends_at: null,
        locked_by: "passkey",
        state_seq: 5,
        audit_records: 10,
        vault_id: vaultA,
        enforcement_mode: "staged",
        enforcement_generation: "0",
        global_signout_epoch: "1",
        fence_seq: "1",
        blocks_rev: "1",
        blocks: [],
      }
      const epoch2Rev1: VaultState = {
        ...rev1,
        global_signout_epoch: "2",
        fence_seq: "2",
      }
      const uninitState: VaultState = {
        vault: "uninitialized",
        since: "2026-11-26T10:01:00Z",
        window_ends_at: null,
        locked_by: null,
        state_seq: 0,
        audit_records: 0,
        vault_id: null,
        enforcement_mode: "uninitialized",
        enforcement_generation: "0",
        global_signout_epoch: "1",
        blocks: [],
      }
      yield* sql`
        UPDATE gate_meta
        SET vault_id = ${vaultA},
            enforcement_mode = 'staged',
            enforcement_generation = 0,
            global_signout_epoch = 1,
            last_fence_seq = 1,
            pending_reconcile_vault_id = NULL,
            pending_reconcile_generation = 0
        WHERE id = 1
      `
      const makeProvider = (state: VaultState) =>
        ProxyVaultState.of({
          read: Effect.suspend(() =>
            Effect.succeed(tagVaultStateRead({ ...state }, allocateVaultStateReadSeq(), allocateVaultStateReadSeq())),
          ),
        })
      const makeStagedHelpers = (epoch: string, fenceSeq: string): RetainedStagedFenceHelpers => {
        const resp: CommitReconcileResponse = {
          ok: true,
          vault_id: vaultA,
          enforcement_mode: "staged",
          enforcement_generation: "0",
          global_signout_epoch: epoch,
          fence_seq: fenceSeq,
          fence_witness_hash: "c".repeat(64),
          gc_floor_commit_seq: "0",
          gc_floor_digest_chain: commitChainGenesis(vaultA),
          contiguous_acked_commit_seq: "0",
          next_commit_seq: "1",
          unacked_class1_redos: [],
          unacked_terminal_gaps: [],
          retired_class2_entries: [],
          generation_boundaries: [],
          pending_acks: [],
          all_acks_recorded: true,
        }
        return {
          commitReconcile: () => Effect.succeed(resp),
          verifyZeroAllocationEnforcedGenesis: () => ({
            ok: false,
            stickyFence: false,
            code: "unexpected",
            message: "not expected in staged test",
          }),
          setVerifiedStagedWitness: () => Effect.void,
          publishPauseFloor: () => Effect.void,
          publishFencedHealth: () => Effect.void,
          syncHealth: Effect.void,
          failFence: (code, message) => new FenceError({ status: 503, code, message }),
        }
      }

      // Seed baseline at bound staged vaultA (epoch=1, fence_seq=1, blocks_rev=1).
      assert.isDefined(yield* syncStartOverForAuthorize("agent-reconcile").pipe(Effect.provideService(ProxyVaultState, makeProvider(rev1))))

      // Case 1: reconcileRetainedStagedInFence (staged branch) observes vault="locked" with unchanged blocks_rev/counters.
      // It advances legacyStartSeq AND MUST clear lastAcceptedStartOver so an overlapping authorize call must re-read.
      const entered1 = yield* Deferred.make<void>()
      const release1 = yield* Deferred.make<void>()
      let calls1 = 0
      const provider1 = ProxyVaultState.of({
        read: Effect.suspend(() => {
          calls1 += 1
          const call = calls1
          const startSeq = allocateVaultStateReadSeq()
          if (call === 1) {
            return Effect.gen(function* () {
              yield* Deferred.succeed(entered1, undefined)
              yield* Deferred.await(release1)
              return tagVaultStateRead({ ...rev1 }, startSeq, allocateVaultStateReadSeq())
            })
          }
          return Effect.succeed(tagVaultStateRead({ ...uninitState }, startSeq, allocateVaultStateReadSeq()))
        }),
      })
      const f1 = yield* Effect.forkChild(
        brokerCall(rateLimit()).pipe(Effect.provideService(ProxyVaultState, provider1)),
      )
      yield* Deferred.await(entered1)
      // Competing request sets lastAcceptedStartOver = unlocked rev1.
      assert.isDefined(yield* syncStartOverForAuthorize("agent-reconcile").pipe(Effect.provideService(ProxyVaultState, makeProvider(rev1))))
      // reconcileRetainedStagedInFence observes locked with unchanged blocks_rev/counters.
      const recLocked = yield* reconcileRetainedStagedInFence({
        readVaultState: Effect.suspend(() =>
          Effect.succeed(tagVaultStateRead({ ...lockedRev1 }, allocateVaultStateReadSeq(), allocateVaultStateReadSeq())),
        ),
        helpers: makeStagedHelpers("1", "1"),
      })
      assert.strictEqual(recLocked.outcome, "staged_refreshed")
      yield* Deferred.succeed(release1, undefined)
      const res1 = yield* Fiber.join(f1)
      assert.strictEqual(res1.decision, "deny")
      if (res1.decision === "deny") {
        assert.strictEqual(res1.status, 503)
      }
      // Confirmed witness was cleared and fresh re-read ran (observing uninitialized -> 503).
      assert.strictEqual(calls1, 2)

      // Case 2: direct epoch/fence_seq advance in gate_meta/poll_watermark AFTER lastAcceptedStartOver (epoch=1, fence_seq=1)
      // without clearing tracker: tryConcurrentWitness MUST reject the stale witness via conflictsWithPinnedEnforcedVault
      // and staged epoch/fence_seq floor checks.
      const entered2 = yield* Deferred.make<void>()
      const release2 = yield* Deferred.make<void>()
      let calls2 = 0
      const provider2 = ProxyVaultState.of({
        read: Effect.suspend(() => {
          calls2 += 1
          const call = calls2
          const startSeq = allocateVaultStateReadSeq()
          if (call === 1) {
            return Effect.gen(function* () {
              yield* Deferred.succeed(entered2, undefined)
              yield* Deferred.await(release2)
              return tagVaultStateRead({ ...rev1 }, startSeq, allocateVaultStateReadSeq())
            })
          }
          return Effect.succeed(tagVaultStateRead({ ...epoch2Rev1 }, startSeq, allocateVaultStateReadSeq()))
        }),
      })
      const f2 = yield* Effect.forkChild(
        syncStartOverForAuthorize("agent-reconcile").pipe(Effect.provideService(ProxyVaultState, provider2)),
      )
      yield* Deferred.await(entered2)
      assert.isDefined(yield* syncStartOverForAuthorize("agent-reconcile").pipe(Effect.provideService(ProxyVaultState, makeProvider(rev1))))
      // Advance staged epoch/fence_seq via reconcileRetainedStagedInFence with unchanged blocks_rev/counters.
      const recEpoch2 = yield* reconcileRetainedStagedInFence({
        readVaultState: Effect.suspend(() =>
          Effect.succeed(tagVaultStateRead({ ...epoch2Rev1 }, allocateVaultStateReadSeq(), allocateVaultStateReadSeq())),
        ),
        helpers: makeStagedHelpers("2", "2"),
      })
      assert.strictEqual(recEpoch2.outcome, "staged_refreshed")
      yield* Deferred.succeed(release2, undefined)
      // Fiber 2's initial epoch=1 read conflicts with pinned staged epoch=2 (hard stale -> immediate fail-closed, 0 retries).
      assert.isUndefined(yield* Fiber.join(f2))
      assert.strictEqual(calls2, 1)

      // Case 3: poll_watermark epoch/fence_seq advances while gate_meta stays at epoch=2, fence_seq=2 (isolating tryConcurrentWitness floor check).
      const entered3 = yield* Deferred.make<void>()
      const release3 = yield* Deferred.make<void>()
      let calls3 = 0
      const provider3 = ProxyVaultState.of({
        read: Effect.suspend(() => {
          calls3 += 1
          const call = calls3
          const startSeq = allocateVaultStateReadSeq()
          if (call === 1) {
            return Effect.gen(function* () {
              yield* Deferred.succeed(entered3, undefined)
              yield* Deferred.await(release3)
              return tagVaultStateRead({ ...epoch2Rev1 }, startSeq, allocateVaultStateReadSeq())
            })
          }
          return Effect.succeed(tagVaultStateRead({ ...uninitState }, startSeq, allocateVaultStateReadSeq()))
        }),
      })
      const f3 = yield* Effect.forkChild(
        syncStartOverForAuthorize("agent-reconcile").pipe(Effect.provideService(ProxyVaultState, provider3)),
      )
      yield* Deferred.await(entered3)
      // Competing request sets lastAcceptedStartOver = epoch2Rev1 (epoch=2, fence_seq=2).
      assert.isDefined(yield* syncStartOverForAuthorize("agent-reconcile").pipe(Effect.provideService(ProxyVaultState, makeProvider(epoch2Rev1))))
      // Raise poll_watermark.global_signout_epoch to 3 without clearing tracker -> tryConcurrentWitness MUST reject epoch=2 witness and re-read!
      yield* sql`UPDATE poll_watermark SET global_signout_epoch = 3 WHERE id = 1`
      yield* Deferred.succeed(release3, undefined)
      assert.isUndefined(yield* Fiber.join(f3))
      assert.strictEqual(calls3, 2)
    }).pipe(Effect.provide(layer())),
  )

  it.effect("witnessRead(locked) clearing lastAcceptedStartOver during staged syncVaultStartOver post-commit exit cannot be resurrected", () =>
    Effect.gen(function* () {
      const baseSql = yield* SqlClient.SqlClient
      const rev1 = stagedUnlocked(vaultA, "1", 5, 10)
      const lockedRev1: VaultState = {
        vault: "locked",
        since: "2026-11-26T10:00:00Z",
        window_ends_at: null,
        locked_by: "passkey",
        state_seq: 5,
        audit_records: 10,
        vault_id: vaultA,
        enforcement_mode: "staged",
        enforcement_generation: "0",
        global_signout_epoch: "1",
        fence_seq: "1",
        blocks_rev: "1",
        blocks: [],
      }
      const uninitState: VaultState = {
        vault: "uninitialized",
        since: "2026-11-26T10:01:00Z",
        window_ends_at: null,
        locked_by: null,
        state_seq: 0,
        audit_records: 0,
        vault_id: null,
        enforcement_mode: "uninitialized",
        enforcement_generation: "0",
        global_signout_epoch: "1",
        blocks: [],
      }

      // Intercept withTransaction on a shared proxied SqlClient to deterministically reproduce the exact
      // interleaving where Fiber B (witnessRead(locked)) enters withDurableAuthorityWrite first (gen=1),
      // Fiber A (syncVaultStartOver(unlocked)) enters (gen=2) and commits before ensuring, Fiber B runs
      // and clears lastAcceptedStartOver (gen still 2), then Fiber A's ensuring runs (gen=3 === txEpochGen + 1).
      const bEnteredWithDurableWrite = yield* Deferred.make<void>()
      const bStartTx = yield* Deferred.make<void>()
      const bCommittedBeforeEnsuring = yield* Deferred.make<void>()
      const bAllowEnsuring = yield* Deferred.make<void>()
      const aCommittedBeforeEnsuring = yield* Deferred.make<void>()
      const aAllowEnsuring = yield* Deferred.make<void>()
      let interceptMode: "off" | "armed" = "off"
      let armedTxCount = 0
      const wrappedWithTransaction: SqlClient.SqlClient["withTransaction"] = (effect) => {
        if (interceptMode !== "armed") {
          return baseSql.withTransaction(effect)
        }
        const txIdx = ++armedTxCount
        if (txIdx === 1) {
          // Fiber B: witnessRead(locked)
          return Effect.gen(function* () {
            yield* Deferred.succeed(bEnteredWithDurableWrite, undefined)
            yield* Deferred.await(bStartTx)
            const res = yield* baseSql.withTransaction(effect)
            yield* Deferred.succeed(bCommittedBeforeEnsuring, undefined)
            yield* Deferred.await(bAllowEnsuring)
            return res
          })
        }
        if (txIdx === 2) {
          // Fiber A: syncVaultStartOver(unlocked)
          return Effect.gen(function* () {
            const res = yield* baseSql.withTransaction(effect)
            yield* Deferred.succeed(aCommittedBeforeEnsuring, undefined)
            yield* Deferred.await(aAllowEnsuring)
            return res
          })
        }
        return baseSql.withTransaction(effect)
      }
      const proxiedSql = new Proxy(baseSql, {
        get(target, prop, receiver) {
          if (prop === "withTransaction") return wrappedWithTransaction
          return Reflect.get(target, prop, receiver)
        },
      })

      yield* Effect.gen(function* () {
        yield* proxiedSql`
          UPDATE gate_meta
          SET vault_id = ${vaultA},
              enforcement_mode = 'staged',
              enforcement_generation = 0,
              global_signout_epoch = 1,
              last_fence_seq = 1,
              pending_reconcile_vault_id = NULL,
              pending_reconcile_generation = 0
          WHERE id = 1
        `
        // Seed baseline on proxiedSql.
        const seedProvider = ProxyVaultState.of({
          read: Effect.suspend(() =>
            Effect.succeed(tagVaultStateRead({ ...rev1 }, allocateVaultStateReadSeq(), allocateVaultStateReadSeq())),
          ),
        })
        assert.isDefined(
          yield* syncStartOverForAuthorize("agent-hold2").pipe(Effect.provideService(ProxyVaultState, seedProvider)),
        )

        // Fork Fiber C (authorize caller holding rev1; proxy will return uninitialized on confirm re-read).
        const cEntered = yield* Deferred.make<void>()
        const cRelease = yield* Deferred.make<void>()
        let cCalls = 0
        const cProvider = ProxyVaultState.of({
          read: Effect.suspend(() => {
            cCalls += 1
            const call = cCalls
            const startSeq = allocateVaultStateReadSeq()
            if (call === 1) {
              return Effect.gen(function* () {
                yield* Deferred.succeed(cEntered, undefined)
                yield* Deferred.await(cRelease)
                return tagVaultStateRead({ ...rev1 }, startSeq, allocateVaultStateReadSeq())
              })
            }
            return Effect.succeed(tagVaultStateRead({ ...uninitState }, startSeq, allocateVaultStateReadSeq()))
          }),
        })
        const fiberC = yield* Effect.forkChild(
          syncStartOverForAuthorize("agent-hold2").pipe(Effect.provideService(ProxyVaultState, cProvider)),
        )
        yield* Deferred.await(cEntered)

        // Allocate reads for Fiber A (unlocked) and Fiber B (locked) with startSeq_A < startSeq_B, both > Fiber C's callStartSeq.
        const unlockedA = tagVaultStateRead({ ...rev1 }, allocateVaultStateReadSeq(), allocateVaultStateReadSeq())
        const lockedB = tagVaultStateRead({ ...lockedRev1 }, allocateVaultStateReadSeq(), allocateVaultStateReadSeq())

        interceptMode = "armed"
        // 1. Fiber B enters withDurableAuthorityWrite (gen=1) and pauses before its SQLite tx.
        const fiberB = yield* Effect.forkChild(witnessRead(lockedB, Date.now()))
        yield* Deferred.await(bEnteredWithDurableWrite)

        // 2. Fiber A enters withDurableAuthorityWrite (gen=2), commits unlockedA (txEpochGen=2, txWitnessClearGen=0), pauses before ensuring.
        const fiberA = yield* Effect.forkChild(syncVaultStartOver(unlockedA))
        yield* Deferred.await(aCommittedBeforeEnsuring)

        // 3. Fiber B runs SQLite tx, calls clearAcceptedStartOver (witnessClearGen=1) and raises legacyStartSeq, pauses before ensuring (gen still 2).
        yield* Deferred.succeed(bStartTx, undefined)
        yield* Deferred.await(bCommittedBeforeEnsuring)

        // 4. Fiber A's ensuring runs (gen becomes 3 === txEpochGen + 1). witnessClearGen mismatch MUST prevent resurrecting lastAcceptedStartOver!
        yield* Deferred.succeed(aAllowEnsuring, undefined)
        assert.isFalse(yield* Fiber.join(fiberA))

        // 5. Let Fiber B finish cleanly and disarm interception.
        yield* Deferred.succeed(bAllowEnsuring, undefined)
        assert.deepStrictEqual(yield* Fiber.join(fiberB), [])
        interceptMode = "off"

        // 6. Release Fiber C: if Fiber A had resurrected lastAcceptedStartOver, Fiber C would falsely succeed in 1 call;
        //    with witnessClearGen preventing resurrection, Fiber C must re-read fresh (2 calls), observe uninitialized, and fail closed!
        yield* Deferred.succeed(cRelease, undefined)
        assert.isUndefined(yield* Fiber.join(fiberC))
        assert.strictEqual(cCalls, 2)
      }).pipe(Effect.provideService(SqlClient.SqlClient, proxiedSql))
    }).pipe(Effect.provide(layer())),
  )

  it("sameAuthorityForConcurrentWitness enforces monotonicity and block coverage on unversioned/legacy snapshots", () => {
    const blkA = {
      agent_id: "laptop-claude",
      instance_id: "inst-1",
      started_at: "2026-12-20T12:00:00Z",
      ends_at: "2026-12-20T13:00:00Z",
    }
    const blkARenewed = { ...blkA, ends_at: "2026-12-20T14:00:00Z" }
    const blkAShortened = { ...blkA, ends_at: "2026-12-20T12:30:00Z" }
    const blkB = {
      agent_id: "other-agent",
      instance_id: "",
      started_at: "2026-12-20T12:00:00Z",
      ends_at: "2026-12-20T13:00:00Z",
    }
    const base: VaultState = {
      vault: "unlocked",
      since: "2026-12-20T12:00:00Z",
      window_ends_at: "2026-12-20T18:00:00Z",
      locked_by: null,
      vault_id: vaultA,
      state_seq: 10,
      audit_records: 20,
      blocks: [blkA],
    }

    // Equal or monotonic unversioned snapshots with covered blocks pass.
    assert.isTrue(sameAuthorityForConcurrentWitness(base, { ...base }))
    assert.isTrue(
      sameAuthorityForConcurrentWitness(base, {
        ...base,
        state_seq: 11,
        audit_records: 21,
        blocks: [blkARenewed, blkB],
      }),
    )

    // Out-of-order state_seq or audit_records fail closed.
    assert.isFalse(sameAuthorityForConcurrentWitness(base, { ...base, state_seq: 9 }))
    assert.isFalse(sameAuthorityForConcurrentWitness(base, { ...base, audit_records: 19 }))

    // Dropped, shortened, or omitted blocks fail closed when blocks_rev is undefined.
    assert.isFalse(sameAuthorityForConcurrentWitness(base, { ...base, blocks: [] }))
    assert.isFalse(sameAuthorityForConcurrentWitness(base, { ...base, blocks: [blkB] }))
    assert.isFalse(sameAuthorityForConcurrentWitness(base, { ...base, blocks: [blkAShortened] }))
    const { blocks: _omittedBlocks, ...withoutBlocks } = base
    assert.isFalse(sameAuthorityForConcurrentWitness(base, withoutBlocks))

    // Versioned vs unversioned mismatch fails closed, and versioned snapshots still enforce state_seq/audit_records.
    assert.isFalse(sameAuthorityForConcurrentWitness(base, { ...base, blocks_rev: "1" }))
    const versioned: VaultState = { ...base, blocks_rev: "5" }
    assert.isTrue(sameAuthorityForConcurrentWitness(versioned, { ...versioned, blocks_rev: "6", state_seq: 11, audit_records: 21 }))
    assert.isFalse(sameAuthorityForConcurrentWitness(versioned, { ...versioned, blocks_rev: "4" }))
    assert.isFalse(sameAuthorityForConcurrentWitness(versioned, { ...versioned, blocks_rev: "6", state_seq: 9 }))
    assert.isFalse(sameAuthorityForConcurrentWitness(versioned, { ...versioned, blocks_rev: "6", audit_records: 19 }))
  })
})
