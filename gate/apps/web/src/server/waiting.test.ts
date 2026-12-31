// The waiting list (docs/reviews/waiting-items-audit-2026-11-27.md §4, C253):
// each kind, the order, a failed read, and the items that end once viewed.
import { assert, describe, it } from "@effect/vitest"
import { Clock, Effect, Fiber, Option } from "effect"
import { SqlClient } from "effect/sql"
import { TestClock } from "effect/testing"
import {
  type AgentRequest,
  brokerCall,
  decode,
  holding,
  newAuthenticator,
  nowRead,
  pendingApprovals,
  runOutHold,
  setUp,
  TestBrowser,
  TestVault,
  TestWorld,
  worldLayer,
} from "../../test/harness"
import { type Entry, orderWaiting, WaitingReply } from "../lib/waiting-api"
import { FrozenBranches } from "./github/frozen-branches"
import type { KeyNotice, PasskeyOfferNotice } from "./proxy-notices"
import type { TokenExpiry } from "./proxy-token-expiries"
import type { VaultState } from "./proxy-vault-state"
import { proxyItems, type ProxySources, sourceOfId, tokenStage, waitingSummary } from "./waiting"
import { getWaiting, seeWaiting } from "./waiting-handlers"

const minute = 60_000
const hour = 60 * minute
const iso = (millis: number) => new Date(millis).toISOString().replace(/\.\d{3}Z$/, "Z")
const t0 = Date.parse("2026-11-27T12:00:00Z")

const unlocked = (endsAt: number): VaultState => ({ vault: "unlocked", since: iso(t0 - hour), window_ends_at: iso(endsAt), locked_by: null })
const locked = (by: Extract<VaultState, { vault: "locked" }>["locked_by"]): VaultState => ({
  vault: "locked",
  since: iso(t0 - minute),
  window_ends_at: null,
  locked_by: by,
})
const offer: KeyNotice = {
  kind: "credential_offer",
  id: "AAECAwQFBgcICQoLDA0ODw",
  preset: "deepseek",
  title: "DeepSeek",
  agent_id: "zeppelin-claude",
  token_label: "Mac",
  code: "4821 9930",
  expires_at: iso(t0 + 8 * minute),
}
const request: KeyNotice = {
  kind: "credential_request",
  id: "EBESExQVFhcYGRobHB0eHw",
  preset: "deepseek",
  title: "DeepSeek",
  agent_id: "buildbox",
  token_label: "",
  expires_at: iso(t0 + 50 * minute),
}
const passkeyOffer: PasskeyOfferNotice = { kind: "passkey_offer", id: "BAQEBAQEBAQEBAQEBAQEBA", code: "0584 9215", expires_at: iso(t0 + 9 * minute) }
const token = (expiresAt: number, alerts: ReadonlyArray<number> = [86400]): TokenExpiry => ({
  id: "AbC-12_xyz0",
  agent_id: "buildbox",
  label: "Mac",
  expires_at: iso(expiresAt),
  alerts_s: alerts,
})
const sources = (over: Partial<ProxySources> = {}): ProxySources => ({
  vault: Option.some(unlocked(t0 + 8 * hour)),
  unreachableSince: Option.none(),
  notices: Option.some([]),
  tokens: Option.some([]),
  ...over,
})

describe("the waiting list's proxy items", () => {
  it("a lock the person did not cause waits; one they made holds; the window waits only in its last hour", () => {
    for (const by of ["window", "start", "error"] as const) {
      const part = proxyItems(sources({ vault: Option.some(locked(by)) }), t0)
      assert.deepStrictEqual(
        part.items.map((i) => [i.kind, i.id]),
        [["locked", `vault:locked@${iso(t0 - minute)}`]],
      )
      assert.deepStrictEqual(part.holding, [])
    }
    for (const by of ["passkey", "local"] as const) {
      const part = proxyItems(sources({ vault: Option.some(locked(by)) }), t0)
      assert.deepStrictEqual([part.items, part.holding], [[], [`vault:locked@${iso(t0 - minute)}`]])
    }
    assert.deepStrictEqual(proxyItems(sources({ vault: Option.some(locked("setup")) }), t0).items, [])
    assert.deepStrictEqual(proxyItems(sources({ vault: Option.some(unlocked(t0 + hour + minute)) }), t0).items, [])
    assert.deepStrictEqual(
      proxyItems(sources({ vault: Option.some(unlocked(t0 + 42 * minute)) }), t0).items.map((i) => [i.kind, i.id]),
      [["window", `vault:window@${iso(t0 + 42 * minute)}`]],
    )
  })

  it("the proxy process out of reach waits; a failed read leaves its kinds out and names its source", () => {
    const part = proxyItems(sources({ vault: Option.none(), unreachableSince: Option.some(t0 - 5 * minute), notices: Option.none(), tokens: Option.none() }), t0)
    assert.deepStrictEqual(
      part.items.map((i) => [i.kind, i.id]),
      [["unreachable", `vault:unreachable@${t0 - 5 * minute}`]],
    )
    assert.deepStrictEqual(part.unread, ["vault", "keys", "tokens"])
  })

  it("lists each offer and request with its sender, and a token at each stage it reached", () => {
    const part = proxyItems(sources({ notices: Option.some([offer, request]), tokens: Option.some([token(t0 + 4 * hour, [86400, 3600])]) }), t0)
    assert.deepStrictEqual(
      part.items.map((i) => [i.kind, i.id, i.agentId]),
      [
        ["offer", `offer:${offer.id}`, "zeppelin-claude"],
        ["request", `request:${request.id}`, "buildbox"],
        ["token", `token:AbC-12_xyz0@${iso(t0 + 4 * hour)}:86400`, "buildbox"],
      ],
    )
    const [first] = part.items
    assert.deepStrictEqual(first?.kind === "offer" ? [first.sender, first.code, first.at] : null, ["Mac", "4821 9930", t0 - 2 * minute])
  })

  it("lists a credential-change request with add and remove counts", () => {
    const change: KeyNotice = {
      kind: "credential_request",
      id: "FBESExQVFhcYGRobHB0eHw",
      add: 2,
      remove: 1,
      agent_id: "buildbox",
      token_label: "Mac",
      expires_at: iso(t0 + 50 * minute),
    }
    const part = proxyItems(sources({ notices: Option.some([change]) }), t0)
    assert.strictEqual(part.items.length, 1)
    const [item] = part.items
    assert.deepStrictEqual(item?.kind === "request" ? [item.id, item.agentId, item.change] : null, [
      `request:${change.id}`,
      "buildbox",
      { add: 2, remove: 1 },
    ])
  })

  it("lists a release and a delete request, neither with a credential id", () => {
    const base = { kind: "credential_request", agent_id: "buildbox", token_label: "Mac", expires_at: iso(t0 + 50 * minute) } as const
    const release: KeyNotice = { ...base, id: "FBESExQVFhcYGRobHB0eHw", add: 0, remove: 2 }
    const deletion: KeyNotice = { ...base, id: "GBESExQVFhcYGRobHB0eHw", preset: "openai", title: "OpenAI", delete: true }
    const part = proxyItems(sources({ notices: Option.some([release, deletion]) }), t0)
    assert.deepStrictEqual(
      part.items.map((i) => (i.kind === "request" ? [i.id, i.change ?? null, i.delete ?? false] : null)),
      [
        [`request:${release.id}`, { add: 0, remove: 2 }, false],
        [`request:${deletion.id}`, null, true],
      ],
    )
  })

  it("lists a passkey offer as the vault's, with its code and since its open, and it comes before every agent's item", () => {
    const part = proxyItems(sources({ notices: Option.some([passkeyOffer, offer]) }), t0)
    const [first] = part.items
    assert.deepStrictEqual(first?.kind === "passkey_offer" ? [first.id, first.agentId, first.code, first.at] : null, [
      `passkey-offer:${passkeyOffer.id}`,
      null,
      "0584 9215",
      t0 - minute,
    ])
    assert.deepStrictEqual(
      orderWaiting(part.items, new Set()).map((i) => i.kind),
      ["passkey_offer", "offer"],
    )
    assert.strictEqual(sourceOfId(`passkey-offer:${passkeyOffer.id}`), "keys")
  })

  it("a token waits from its first alert, at the shortest it reached, then expired for 24 h", () => {
    const end = t0 + 10 * hour
    assert.deepStrictEqual(tokenStage(token(end, [3 * 86400, 86400, 3600]), end - 4 * 24 * hour), Option.none())
    assert.deepStrictEqual(tokenStage(token(end, [3 * 86400, 86400, 3600]), end - 2 * 24 * hour), Option.some(3 * 86400))
    assert.deepStrictEqual(tokenStage(token(end, [3 * 86400, 86400, 3600]), end - 30 * minute), Option.some(3600))
    assert.deepStrictEqual(tokenStage(token(end), end), Option.some("expired"))
    assert.deepStrictEqual(tokenStage(token(end), end + 23 * hour), Option.some("expired"))
    assert.deepStrictEqual(tokenStage(token(end), end + 24 * hour), Option.none())
  })
})

describe("the waiting list's order", () => {
  const entry = (id: string, kind: Entry["kind"], agentId: string | null, at: number): Entry => ({ id, kind, agentId, at })

  it("puts the vault first, then each agent by its oldest item, and leaves out a viewed token or window only", () => {
    const items = [
      entry("approval:b2", "approval", "b", 5),
      entry("token:t", "token", "a", 4),
      entry("vault:window@x", "window", null, 9),
      entry("approval:a1", "approval", "a", 3),
      entry("approval:b1", "approval", "b", 1),
      entry("proposal:a2", "proposal", "a", 7),
    ]
    assert.deepStrictEqual(
      orderWaiting(items, new Set()).map((i) => i.id),
      ["vault:window@x", "approval:b1", "approval:b2", "approval:a1", "token:t", "proposal:a2"],
    )
    assert.deepStrictEqual(
      orderWaiting(items, new Set(["token:t", "vault:window@x", "approval:a1"])).map((i) => i.id),
      ["approval:b1", "approval:b2", "approval:a1", "proposal:a2"],
    )
  })
})

const shaA = "a".repeat(40)
const label = (issue: number): AgentRequest => ({
  method: "POST",
  url: `https://api.github.com/repos/octo/hello/issues/${issue}/labels`,
  body: JSON.stringify({ labels: ["needs-design"] }),
})
const world = () => {
  const w = new TestWorld("signed")
  w.setPullRequest({ repo: "octo/hello", number: 12, base: "main", headSha: shaA, title: "Fix typo", labels: [] })
  return w
}

const waiting = (browser: TestBrowser) => browser.get(getWaiting, "/api/waiting").pipe(Effect.flatMap(decode(WaitingReply)))

describe("GET /api/waiting", () => {
  it.effect("needs a session, and so does a view", () =>
    Effect.gen(function* () {
      const browser = new TestBrowser()
      assert.strictEqual((yield* browser.get(getWaiting, "/api/waiting")).status, 401)
      assert.strictEqual((yield* browser.post(seeWaiting, "/api/waiting/seen", { ids: [] })).status, 401)
    }).pipe(Effect.provide(worldLayer(world()))),
  )

  it.effect("lists every kind, counts them, and a push's summary names the same ids", () =>
    Effect.gen(function* () {
      yield* TestClock.setTime(t0)
      const browser = new TestBrowser()
      assert.strictEqual((yield* setUp(browser, newAuthenticator())).status, 200)
      const vault = yield* TestVault
      vault.state = Option.some(unlocked(t0 + 30 * minute))
      vault.notices = Option.some([offer, request])
      vault.tokens = Option.some([token(t0 + 4 * hour)])

      // An approval: a request held to its end, so it stays pending.
      const held = yield* Effect.forkChild(brokerCall(label(12)))
      yield* holding(1)
      const [approvalId = ""] = yield* pendingApprovals(browser)
      yield* runOutHold()
      yield* Fiber.join(held)

      // A proposal and a freeze an agent asked to unfreeze; another freeze nobody asked about.
      const sql = yield* SqlClient.SqlClient
      const now = yield* Clock.currentTimeMillis
      yield* sql`INSERT INTO proposals (id, gate, agent_id, reason, edits, policy, status, created_at)
                 VALUES ('prp_1', 'github', 'laptop', 'why', '[]', '{}', 'open', ${now})`
      const frozen = yield* FrozenBranches
      yield* frozen.freeze(
        [
          { repo: "octo/hello", branch: "fix", prRepo: "octo/hello", pr: 12, headSha: shaA, command: "bors r+" },
          { repo: "octo/hello", branch: "other", prRepo: "octo/hello", pr: 13, headSha: shaA, command: "bors r+" },
        ],
        "laptop",
        now,
      )
      const [freeze] = yield* frozen.ofPullRequest("octo/hello", 12)
      assert.isTrue(yield* frozen.askUnfreeze("octo/hello", 12, freeze?.frozenAt ?? 0, "buildbox", now))

      const list = yield* waiting(browser)
      assert.deepStrictEqual(
        list.items.map((i) => i.kind),
        ["window", "token", "request", "unfreeze", "offer", "approval", "proposal"],
      )
      assert.strictEqual(list.count, 7)
      assert.deepStrictEqual([list.unread, list.holding], [[], []])
      assert.include(
        list.items.map((i) => i.id),
        `approval:${approvalId}`,
      )

      // The asked freeze waits, so Now no longer lists it under Blocked for now; the other stays.
      assert.deepStrictEqual(
        (yield* nowRead(browser)).blocked.map((no) => (no.kind === "freeze" ? no.freeze.pr : no.kind)),
        [13],
      )

      const summary = yield* waitingSummary
      assert.deepStrictEqual(summary.ids.toSorted(), list.items.map((i) => i.id).toSorted())
      assert.deepStrictEqual([summary.count, summary.partial], [7, false])
    }).pipe(Effect.provide(worldLayer(world()))),
  )

  it.effect("a viewed token or window no longer waits; its next stage does; a view of another kind changes nothing", () =>
    Effect.gen(function* () {
      yield* TestClock.setTime(t0)
      const browser = new TestBrowser()
      assert.strictEqual((yield* setUp(browser, newAuthenticator())).status, 200)
      const vault = yield* TestVault
      vault.state = Option.some(unlocked(t0 + 30 * minute))
      vault.tokens = Option.some([token(t0 + 4 * hour)])
      vault.notices = Option.some([offer])
      const before = yield* waiting(browser)
      assert.strictEqual(before.count, 3)

      assert.strictEqual((yield* browser.post(seeWaiting, "/api/waiting/seen", { ids: before.items.map((i) => i.id) })).status, 200)
      const after = yield* waiting(browser)
      assert.deepStrictEqual(
        after.items.map((i) => i.kind),
        ["offer"],
      )
      assert.strictEqual((yield* waitingSummary).count, 1)

      // Past its expiry the token waits again, once.
      yield* TestClock.setTime(t0 + 4 * hour + minute)
      vault.state = Option.some(unlocked(t0 + 8 * hour))
      vault.notices = Option.some([])
      const expired = yield* waiting(browser)
      assert.deepStrictEqual(
        expired.items.map((i) => i.id),
        [`token:AbC-12_xyz0@${iso(t0 + 4 * hour)}:expired`],
      )
      yield* browser.post(seeWaiting, "/api/waiting/seen", { ids: expired.items.map((i) => i.id) })
      assert.strictEqual((yield* waiting(browser)).count, 0)
    }).pipe(Effect.provide(worldLayer(world()))),
  )

  it.effect("a lock the person made waits for no one: Now lists it under Blocked for now, and a push keeps its notice", () =>
    Effect.gen(function* () {
      yield* TestClock.setTime(t0)
      const browser = new TestBrowser()
      assert.strictEqual((yield* setUp(browser, newAuthenticator())).status, 200)
      const vault = yield* TestVault
      vault.state = Option.some(locked("passkey"))
      const list = yield* waiting(browser)
      assert.deepStrictEqual([list.count, list.holding], [0, [`vault:locked@${iso(t0 - minute)}`]])
      assert.deepStrictEqual((yield* nowRead(browser)).blocked, [{ kind: "lock", lockedBy: "passkey", since: t0 - minute }])
      const summary = yield* waitingSummary
      assert.deepStrictEqual([summary.count, summary.ids], [0, [`vault:locked@${iso(t0 - minute)}`]])
    }).pipe(Effect.provide(worldLayer(world()))),
  )

  it.effect("a failed read leaves its kinds out and says which; a locked vault lists no offer", () =>
    Effect.gen(function* () {
      yield* TestClock.setTime(t0)
      const browser = new TestBrowser()
      assert.strictEqual((yield* setUp(browser, newAuthenticator())).status, 200)
      const vault = yield* TestVault
      vault.state = Option.some(locked("start"))
      vault.notices = "locked"
      vault.tokens = Option.none()
      const list = yield* waiting(browser)
      assert.deepStrictEqual(
        [list.items.map((i) => i.kind), list.unread],
        [["locked"], ["tokens"]],
      )
      vault.state = Option.none()
      vault.notices = Option.none()
      assert.deepStrictEqual((yield* waiting(browser)).unread, ["vault", "keys", "tokens"])
    }).pipe(Effect.provide(worldLayer(world()))),
  )
})
