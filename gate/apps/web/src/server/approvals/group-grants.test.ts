import { assert, describe, it } from "@effect/vitest"
import { canonicalJson, defaultPolicy, type GrantScope, groupOf } from "@scro/core/github"
import { Clock, Effect, Fiber, Option, Result } from "effect"
import {
  type AgentRequest,
  brokerCall,
  holding,
  newAuthenticator,
  pendingApprovals,
  runOutHold,
  setUp,
  TestBrowser,
  TestWorld,
  worldLayer,
} from "../../../test/harness"
import { initialKeyNoticeMemory, keyNoticeKind, keyNoticeLink, nextKeyNotices } from "../notify/key-notices"
import type { MachineOfferNotice } from "../proxy-notices"
import { proxyItems } from "../waiting"
import { AgentBlocks } from "./agent-blocks"
import { GrantStore } from "./grant-store"
import { ApprovalStore } from "./store"
import { syncVaultBlocks } from "./vault-blocks"

const shaA = "a".repeat(40)

const merge = (pr: number, instanceId?: string): AgentRequest => ({
  method: "PUT",
  url: `https://api.github.com/repos/octo/hello/pulls/${pr}/merge`,
  body: JSON.stringify({ sha: shaA, merge_method: "squash" }),
  ...(instanceId === undefined ? {} : { instanceId }),
})

const world = () => {
  const w = new TestWorld(defaultPolicy(["octo"]))
  for (const number of [12, 13, 14, 15]) {
    w.setPullRequest({ repo: "octo/hello", number, base: "main", headSha: shaA, title: "Fix typo", labels: [] })
  }
  return w
}

describe("group-scoped grants, explicit group blocks, and machine_offer notices", () => {
  it.effect("isolates group grants across groups and handles group vs member vs machine blocks", () =>
    Effect.gen(function* () {
      const browser = new TestBrowser()
      const phone = newAuthenticator()
      yield* setUp(browser, phone)

      const now = yield* Clock.currentTimeMillis
      const grants = yield* GrantStore
      const blocks = yield* AgentBlocks

      const g1 = "fw:AAECAwQFBgc:g_sess01"
      const g2 = "fw:AAECAwQFBgc:g_sess02"
      const m1a = `${g1}/m_a`
      const m1b = `${g1}/m_b`
      const m2a = `${g2}/m_a`

      // Create pending approvals for m1a (in g1) and m2a (in g2).
      const ask = (req: AgentRequest) =>
        Effect.gen(function* () {
          const held = yield* Effect.forkChild(brokerCall(req))
          yield* holding(1)
          yield* runOutHold()
          const res = yield* Fiber.join(held)
          assert.strictEqual(res.decision, "deny")
        })

      yield* ask(merge(12, m1a))
      yield* ask(merge(13, m2a))
      const pendingBefore = yield* pendingApprovals(browser)
      assert.strictEqual(pendingBefore.length, 2)

      // Store a group-scoped grant for g1 and another for g2.
      const scopeBase: GrantScope = {
        agentId: "laptop",
        action: "pr.merge",
        repo: "octo/hello",
        wholeRepo: false,
        targets: { base: "main", fork: false, sensitive: false },
        limit: { minutes: 60, uses: 10 },
      }
      const grant1 = yield* grants.create({ approvalId: pendingBefore[0] ?? "apr_1", scope: { ...scopeBase, groupId: g1 }, now })
      const grant2 = yield* grants.create({ approvalId: pendingBefore[1] ?? "apr_2", scope: { ...scopeBase, groupId: g2 }, now })

      // Active grants query returns only matching group + machine grants.
      assert.deepStrictEqual(
        (yield* grants.active("laptop", now, groupOf(m1b))).map((g) => g.id),
        [grant1.id],
      )
      assert.deepStrictEqual(
        (yield* grants.active("laptop", now, groupOf(m2a))).map((g) => g.id),
        [grant2.id],
      )
      assert.deepStrictEqual(yield* grants.active("laptop", now, undefined), [])

      // Sibling member m1b in g1 is allowed by grant1 without asking; m2a is covered by grant2.
      assert.strictEqual((yield* brokerCall(merge(14, m1b))).decision, "allow")

      // A member block on m1a does NOT revoke grant1 (m1b keeps working).
      const started = new Date(now).toISOString()
      const until = new Date(now + 600_000).toISOString()
      yield* syncVaultBlocks({
        vault: "unlocked",
        locked_by: null,
        since: started,
        window_ends_at: new Date(now + 3_600_000).toISOString(),
        blocks: [{ agent_id: "laptop", instance_id: m1a, started_at: started, ends_at: until }],
      })
      assert.isTrue(Option.isSome(yield* blocks.instanceBlockedUntil("laptop", m1a, now)))
      assert.isTrue(Option.isNone(yield* blocks.instanceBlockedUntil("laptop", m1b, now)))
      assert.deepStrictEqual(
        (yield* grants.active("laptop", now, g1)).map((g) => g.id),
        [grant1.id],
      )

      // An explicit group block on g1/* revokes ONLY g1's grant and reports m1b blocked, leaving g2's grant intact.
      yield* syncVaultBlocks({
        vault: "unlocked",
        locked_by: null,
        since: started,
        window_ends_at: new Date(now + 3_600_000).toISOString(),
        blocks: [{ agent_id: "laptop", instance_id: `${g1}/*`, started_at: started, ends_at: until }],
      })
      assert.isTrue(Option.isSome(yield* blocks.instanceBlockedUntil("laptop", m1b, now)))
      assert.isTrue(Option.isNone(yield* blocks.instanceBlockedUntil("laptop", m2a, now)))
      assert.deepStrictEqual(yield* grants.active("laptop", now, g1), [])
      assert.deepStrictEqual(
        (yield* grants.active("laptop", now, g2)).map((g) => g.id),
        [grant2.id],
      )

      // Rapid block+lift between polls via recent_blocks revokes pre-block grant2
      // while leaving a post-lift grant (created after started_at) intact.
      const rapidStarted = new Date(now + 1000).toISOString()
      const rapidEnds = new Date(now + 3_601_000).toISOString()
      const postLiftGrant = yield* grants.create({
        approvalId: pendingBefore[1] ?? "apr_2",
        scope: { ...scopeBase, groupId: g2 },
        now: now + 5000,
      })
      yield* syncVaultBlocks({
        vault: "unlocked",
        locked_by: null,
        since: started,
        window_ends_at: new Date(now + 3_600_000).toISOString(),
        blocks: [],
        recent_blocks: [{ agent_id: "laptop", instance_id: `${g2}/*`, started_at: rapidStarted, ends_at: rapidEnds }],
      })
      assert.deepStrictEqual(
        (yield* grants.active("laptop", now + 6000, g2)).map((g) => g.id),
        [postLiftGrant.id],
      )

      // ApprovalStore.choose persists audience ("machine") without dropping it.
      yield* ask(merge(15, m1a))
      const pendingAfter = yield* pendingApprovals(browser)
      const latestId = pendingAfter.at(-1) ?? ""
      assert.isTrue(latestId !== "")
      const approvals = yield* ApprovalStore
      yield* approvals.choose(latestId, { width: "anyPr", minutes: 30, audience: "machine" })
      const stored = yield* approvals.find(latestId)
      assert.isTrue(Option.isSome(stored))
      if (Option.isSome(stored)) {
        assert.deepStrictEqual(stored.value.chosen, { width: "anyPr", minutes: 30, audience: "machine" })
      }
      assert.isTrue(Result.isSuccess(canonicalJson({ ok: true })))
    }).pipe(Effect.provide(worldLayer(world()))),
  )

  it("surfaces machine_offer notices in the waiting list and coalesces repeated offers", () => {
    const notice: MachineOfferNotice = {
      kind: "machine_offer",
      id: "BAQEBAQEBAQEBAQEBAQEBA",
      code: "1234 5678",
      key_tier: "secure_enclave",
      expires_at: "2026-12-20T05:10:00Z",
    }
    const notice2: MachineOfferNotice = {
      ...notice,
      id: "CAkKCwwNDg8QERITFBUWFw",
      code: "8765 4321",
    }
    const now = Date.parse("2026-12-20T05:00:00Z")
    const part = proxyItems(
      { vault: Option.none(), unreachableSince: Option.none(), notices: Option.some([notice]), tokens: Option.none() },
      now,
    )
    assert.strictEqual(part.items.length, 1)
    assert.strictEqual(part.items[0]?.kind, "machine_offer")
    assert.strictEqual(part.items[0]?.id, "machine-offer:BAQEBAQEBAQEBAQEBAQEBA")

    const step1 = nextKeyNotices(initialKeyNoticeMemory, Option.some([notice]), now)
    assert.strictEqual(step1.notices.length, 1)
    assert.strictEqual(step1.notices[0]?.title, "A machine enrollment waits")
    assert.include(step1.notices[0]?.body ?? "", "1234 5678")
    assert.strictEqual(keyNoticeKind(notice), "token")
    assert.strictEqual(keyNoticeLink("https://vault.example", "https://ui.example", notice), "https://vault.example/#machine-offer=BAQEBAQEBAQEBAQEBAQEBA")

    // A second machine_offer within noticeWindowMillis is coalesced.
    const step2 = nextKeyNotices(step1.memory, Option.some([notice, notice2]), now + 1000)
    assert.strictEqual(step2.notices.length, 0)
    // After the notice window elapses, the second offer notifies.
    const step3 = nextKeyNotices(step2.memory, Option.some([notice, notice2]), now + 120_000)
    assert.strictEqual(step3.notices.length, 1)
  })
})
