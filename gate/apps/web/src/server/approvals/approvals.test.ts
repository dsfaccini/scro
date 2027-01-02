import { assert, describe, it } from "@effect/vitest"
import { canonicalJson, defaultPolicy, parseIntent } from "@scro/core/github"
import { Effect, Fiber, Option, Result, Schema } from "effect"
import { SqlClient } from "effect/sql"
import { TestClock } from "effect/testing"
import {
  type AgentRequest,
  approvalDetail,
  approve,
  begin,
  brokerCall,
  enroll,
  holding,
  newAuthenticator,
  nowRead,
  pendingApprovals,
  proxyBlocks,
  queue,
  runOutHold,
  setUp,
  signIn,
  tap,
  TestBrowser,
  TestVault,
  TestWorld,
  vaultCall,
  worldLayer,
} from "../../../test/harness"
import { githubModule } from "../github/gate"
import { getSettings, settingsRoute } from "../person-settings"
import { denyApprovalRoute, getApproval, listApprovals } from "./handlers"

const shaA = "a".repeat(40)
const shaB = "b".repeat(40)

const merge = (pr = 12, headSha = shaA, agentId = "laptop"): AgentRequest => ({
  method: "PUT",
  url: `https://api.github.com/repos/octo/hello/pulls/${pr}/merge`,
  body: JSON.stringify({ sha: headSha }),
  agentId,
})

const worldWithPrs = (policy = defaultPolicy(["octo"])) => {
  const world = new TestWorld(policy)
  for (const number of [12, 13]) {
    world.setPullRequest({ repo: "octo/hello", number, base: "main", headSha: shaA, title: "Fix typo", labels: ["bug"] })
  }
  return world
}

const signedIn = Effect.gen(function* () {
  const browser = new TestBrowser()
  const phone = newAuthenticator()
  assert.strictEqual((yield* setUp(browser, phone)).status, 200)
  return { browser, phone }
})

describe("approval pages API", () => {
  it.effect("needs a session", () =>
    Effect.gen(function* () {
      const browser = new TestBrowser()
      assert.strictEqual((yield* browser.get(listApprovals, "/api/approvals")).status, 401)
      assert.strictEqual((yield* browser.get(getApproval, "/api/approval?id=apr_x")).status, 401)
    }).pipe(Effect.provide(worldLayer(new TestWorld()))),
  )

  it.effect("the queue groups pending approvals by agent; the page shows the agent's whole queue", () =>
    Effect.gen(function* () {
      const { browser } = yield* signedIn
      const held = yield* Effect.forkChild(
        Effect.all([brokerCall(merge(12)), brokerCall(merge(13)), brokerCall(merge(12, shaA, "ci-bot"))], {
          concurrency: "unbounded",
        }),
      )
      yield* holding(3)
      const { agents, vaultUrl } = yield* queue(browser)
      assert.strictEqual(vaultUrl, "https://vault.example/")
      const sorted = (summaries: ReadonlyArray<{ readonly summary: string }>) => summaries.map((x) => x.summary).toSorted()
      assert.deepStrictEqual(
        agents.map((a) => [a.agentId, sorted(a.approvals)]).toSorted(),
        [
          ["ci-bot", ["pr.merge octo/hello#12 base main"]],
          ["laptop", ["pr.merge octo/hello#12 base main", "pr.merge octo/hello#13 base main"]],
        ],
      )
      const laptop = agents.find((a) => a.agentId === "laptop")
      const detail = yield* approvalDetail(browser, laptop?.approvals[0]?.id ?? "")
      assert.strictEqual(detail.status, "pending")
      assert.deepStrictEqual(detail.grantCap, { minutes: 1440, uses: 100 })
      assert.strictEqual(detail.vaultUrl, "https://vault.example/")
      assert.deepStrictEqual(sorted(detail.agentPending), [
        "pr.merge octo/hello#12 base main",
        "pr.merge octo/hello#13 base main",
      ])
      yield* runOutHold(3)
      yield* Fiber.join(held)
    }).pipe(Effect.provide(worldLayer(worldWithPrs()))),
  )

  it.effect("C217: the next request is the same agent's oldest other, else the oldest of any agent's", () =>
    Effect.gen(function* () {
      const { browser } = yield* signedIn
      // laptop asks first and third, ci-bot second, a millisecond apart: TestClock stands still otherwise.
      const held = []
      for (const call of [merge(12), merge(12, shaA, "ci-bot"), merge(13)]) {
        held.push(yield* Effect.forkChild(brokerCall(call)))
        yield* holding(held.length)
        yield* TestClock.adjust(1)
      }
      const byAgent = new Map((yield* queue(browser)).agents.map((a) => [a.agentId, a.approvals.map((x) => x.id)]))
      const [first = "", third = ""] = byAgent.get("laptop") ?? []
      const [second = ""] = byAgent.get("ci-bot") ?? []
      const nextOf = (id: string) => Effect.map(approvalDetail(browser, id), (d) => d.next?.id ?? null)
      assert.deepStrictEqual([yield* nextOf(first), yield* nextOf(second), yield* nextOf(third)], [third, first, first])
      for (const id of [first, third]) {
        assert.strictEqual((yield* browser.post(denyApprovalRoute, "/api/approvals/deny", { approvalId: id })).status, 200)
      }
      assert.deepStrictEqual([yield* nextOf(first), yield* nextOf(third), yield* nextOf(second)], [second, second, null])
      yield* runOutHold()
      for (const fiber of held) yield* Fiber.join(fiber)
    }).pipe(Effect.provide(worldLayer(worldWithPrs()))),
  )

  it.effect("C217: where the app goes after a decision is the person's, on every device, the next request until they pick the list", () =>
    Effect.gen(function* () {
      const { browser, phone } = yield* signedIn
      const held = yield* Effect.forkChild(brokerCall(merge(12)))
      const [id = ""] = yield* pendingApprovals(browser)
      assert.deepStrictEqual([(yield* queue(browser)).afterDecision, (yield* approvalDetail(browser, id)).afterDecision], ["next", "next"])
      assert.strictEqual((yield* browser.post(settingsRoute, "/api/settings", { afterDecision: "list" })).status, 200)
      const laptop = new TestBrowser()
      assert.strictEqual((yield* signIn(laptop, phone)).status, 200)
      assert.deepStrictEqual([(yield* queue(laptop)).afterDecision, (yield* approvalDetail(laptop, id)).afterDecision], ["list", "list"])
      assert.strictEqual((yield* laptop.post(settingsRoute, "/api/settings", { afterDecision: "next" })).status, 200)
      assert.strictEqual((yield* queue(browser)).afterDecision, "next")
      assert.strictEqual((yield* laptop.post(settingsRoute, "/api/settings", { afterDecision: "first" })).status, 400)
      assert.strictEqual((yield* laptop.post(settingsRoute, "/api/settings", { afterDecision: "list" }, { origin: "https://evil.example" })).status, 403)
      assert.strictEqual((yield* new TestBrowser().post(settingsRoute, "/api/settings", { afterDecision: "list" })).status, 401)
      assert.strictEqual((yield* queue(browser)).afterDecision, "next")
      // C228: the menu reads it on its own.
      assert.deepStrictEqual((yield* browser.get(getSettings, "/api/settings")).body, {
        afterDecision: "next",
        skipApprovalDone: false,
        agentNoteMaxChars: 500,
        defaultReplyTimeoutSeconds: 45,
        orgMaxReplyTimeoutSeconds: 300,
      })
      assert.strictEqual((yield* new TestBrowser().get(getSettings, "/api/settings")).status, 401)
      // Empty update is rejected; skipApprovalDone saves on every device via both /api/settings and the vault relay.
      assert.strictEqual((yield* browser.post(settingsRoute, "/api/settings", {})).status, 400)
      assert.strictEqual((yield* browser.post(settingsRoute, "/api/settings", { skipApprovalDone: true })).status, 200)
      assert.deepStrictEqual((yield* laptop.get(getSettings, "/api/settings")).body, {
        afterDecision: "next",
        skipApprovalDone: true,
        agentNoteMaxChars: 500,
        defaultReplyTimeoutSeconds: 45,
        orgMaxReplyTimeoutSeconds: 300,
      })
      const relayOff = yield* vaultCall("settings.skip_approval_done", { skip_approval_done: false })
      assert.strictEqual(relayOff.status, 200)
      assert.deepStrictEqual(relayOff.body, { ok: true, skip_approval_done: false })
      assert.deepStrictEqual((yield* browser.get(getSettings, "/api/settings")).body, {
        afterDecision: "next",
        skipApprovalDone: false,
        agentNoteMaxChars: 500,
        defaultReplyTimeoutSeconds: 45,
        orgMaxReplyTimeoutSeconds: 300,
      })
      // approval.finish omits auto_return and skip_approval_done when false (byte-identical default) and includes both when enabled.
      const finOff = yield* approve(browser, phone, id)
      assert.strictEqual(finOff.status, 200)
      assert.deepStrictEqual(finOff.body, { ok: true })
      yield* Fiber.join(held)

      const relayOn = yield* vaultCall("settings.skip_approval_done", { skip_approval_done: true })
      assert.strictEqual(relayOn.status, 200)
      const held2 = yield* Effect.forkChild(brokerCall(merge(13)))
      yield* holding(1)
      const [id2 = ""] = yield* pendingApprovals(browser)
      const finOn = yield* approve(browser, phone, id2)
      assert.strictEqual(finOn.status, 200)
      assert.deepStrictEqual(finOn.body, { ok: true, auto_return: true, skip_approval_done: true })
      yield* Fiber.join(held2)

      // Non-default principal settings are isolated from owner and round-trip through approval.finish.
      const invalidPrincipal = yield* vaultCall(
        "settings.skip_approval_done",
        { skip_approval_done: true },
        { "x-scro-vault-principal": "bad principal" },
      )
      assert.strictEqual(invalidPrincipal.status, 400)
      assert.strictEqual(
        Schema.decodeUnknownSync(Schema.Struct({ error: Schema.String }))(invalidPrincipal.body).error,
        "bad_request",
      )
      const alicePhone = newAuthenticator()
      yield* enroll(alicePhone, "unlocks", "alice@example.com")
      const held3 = yield* Effect.forkChild(brokerCall(merge(12)))
      yield* holding(1)
      const [id3 = ""] = yield* pendingApprovals(browser)
      const finAliceOff = yield* approve(browser, alicePhone, id3)
      assert.strictEqual(finAliceOff.status, 200)
      assert.deepStrictEqual(finAliceOff.body, { ok: true })
      yield* Fiber.join(held3)

      const aliceOn = yield* vaultCall(
        "settings.skip_approval_done",
        { skip_approval_done: true },
        { "x-scro-vault-principal": "alice@example.com" },
      )
      assert.strictEqual(aliceOn.status, 200)
      const held4 = yield* Effect.forkChild(brokerCall(merge(13)))
      yield* holding(1)
      const [id4 = ""] = yield* pendingApprovals(browser)
      const finAliceOn = yield* approve(browser, alicePhone, id4)
      assert.strictEqual(finAliceOn.status, 200)
      assert.deepStrictEqual(finAliceOn.body, { ok: true, auto_return: true, skip_approval_done: true })
      yield* Fiber.join(held4)
    }).pipe(Effect.provide(worldLayer(worldWithPrs()))),
  )

  it.effect("the intent carries facts first and the agent's title stripped of bidi and zero-width characters", () => {
    const world = worldWithPrs()
    world.setPullRequest({
      repo: "octo/hello",
      number: 12,
      base: "main",
      headSha: shaA,
      title: "Fix‮ typo​",
      labels: [],
    })
    return Effect.gen(function* () {
      const { browser } = yield* signedIn
      const held = yield* Effect.forkChild(brokerCall(merge()))
      const [id = ""] = yield* pendingApprovals(browser)
      const intent = Result.getOrThrow(parseIntent((yield* approvalDetail(browser, id)).intent))
      assert.deepStrictEqual(
        intent.facts.map((f) => f.label),
        [
          "PR #12 base branch",
          "PR #12 head commit",
          "PR #12 labels",
          "PR #12 files changed",
          "PR #12 lines",
          "PR #12 sensitive paths",
          "PR #12 CI at aaaaaaa",
          "GitHub operation",
        ],
      )
      assert.deepStrictEqual(intent.agentText.map((t) => t.text), ["Fix typo"])
      yield* runOutHold()
      yield* Fiber.join(held)
    }).pipe(Effect.provide(worldLayer(world)))
  })

  it.effect("shows what changed since the last approved intent for the same action and target", () => {
    const world = worldWithPrs()
    return Effect.gen(function* () {
      const { browser, phone } = yield* signedIn
      const first = yield* Effect.forkChild(brokerCall(merge()))
      const [firstId = ""] = yield* pendingApprovals(browser)
      assert.strictEqual((yield* approvalDetail(browser, firstId)).previous, null)
      // Approved late and never retried, so it expires; the comparison still uses it.
      yield* runOutHold()
      yield* Fiber.join(first)
      yield* approve(browser, phone, firstId)
      yield* TestClock.adjust(15 * 60_000)

      world.setPullRequest({ repo: "octo/hello", number: 12, base: "main", headSha: shaB, title: "Fix typo", labels: [] })
      const second = yield* Effect.forkChild(brokerCall(merge(12, shaB)))
      const [secondId = ""] = yield* pendingApprovals(browser)
      const detail = yield* approvalDetail(browser, secondId)
      assert.strictEqual(detail.previous?.approvedAt, githubModule.holdMillis)
      assert.deepStrictEqual(
        detail.previous?.changes.filter((c) => c.label !== "Body HMAC"),
        [
          { label: "pr.merge headSha", before: shaA, after: shaB },
          { label: "PR #12 head commit", before: shaA, after: shaB },
          { label: "PR #12 labels", before: "bug", after: "none" },
        ],
      )
      yield* runOutHold()
      yield* Fiber.join(second)
    }).pipe(Effect.provide(worldLayer(world)))
  })

  it.effect("flags a repo the person never approved anything on and an agent that never asked", () => {
    const world = worldWithPrs()
    world.setPullRequest({ repo: "octo/other", number: 12, base: "main", headSha: shaA, title: "t", labels: [] })
    return Effect.gen(function* () {
      const { browser, phone } = yield* signedIn
      const first = yield* Effect.forkChild(brokerCall(merge(12)))
      const [firstId = ""] = yield* pendingApprovals(browser)
      assert.deepStrictEqual((yield* approvalDetail(browser, firstId)).firstTime, { repos: ["octo/hello"], agent: true })
      assert.strictEqual((yield* approve(browser, phone, firstId)).status, 200)
      yield* Fiber.join(first)
      assert.deepStrictEqual((yield* approvalDetail(browser, firstId)).firstTime, { repos: ["octo/hello"], agent: true })

      // Asking before means an earlier millisecond; TestClock stands still otherwise.
      yield* TestClock.adjust(1)
      const later = yield* Effect.forkChild(
        Effect.all(
          [
            brokerCall(merge(13)),
            brokerCall(merge(12, shaA, "ci-bot")),
            brokerCall({ ...merge(12), url: "https://api.github.com/repos/octo/other/pulls/12/merge" }),
          ],
          { concurrency: "unbounded" },
        ),
      )
      yield* holding(3)
      const firsts: Record<string, unknown> = {}
      for (const { agentId, approvals } of (yield* queue(browser)).agents) {
        for (const approval of approvals) {
          firsts[`${agentId} ${approval.summary}`] = (yield* approvalDetail(browser, approval.id)).firstTime
        }
      }
      assert.deepStrictEqual(firsts, {
        "laptop pr.merge octo/hello#13 base main": { repos: [], agent: false },
        "ci-bot pr.merge octo/hello#12 base main": { repos: [], agent: true },
        "laptop pr.merge octo/other#12 base main": { repos: ["octo/other"], agent: false },
      })
      yield* runOutHold(3)
      yield* Fiber.join(later)
    }).pipe(Effect.provide(worldLayer(world)))
  })

  it.effect("a machine's block denies what it has waiting, not what another machine has", () =>
    Effect.gen(function* () {
      const { browser } = yield* signedIn
      const held = yield* Effect.forkChild(brokerCall(merge()))
      const other = yield* Effect.forkChild(brokerCall(merge(12, shaA, "ci-bot")))
      yield* holding(2)
      yield* proxyBlocks({ agentId: "laptop" })
      assert.strictEqual((yield* Fiber.join(held)).decision, "deny")
      assert.deepStrictEqual(
        (yield* queue(browser)).agents.map((a) => [a.agentId, a.approvals.length]),
        [["ci-bot", 1], ["laptop", 0]],
      )
      yield* runOutHold()
      yield* Fiber.join(other)
    }).pipe(Effect.provide(worldLayer(worldWithPrs()))),
  )

  it.effect("tells a request the agent waits on now from one it stopped waiting for", () =>
    Effect.gen(function* () {
      const { browser } = yield* signedIn
      const held = yield* Effect.forkChild(brokerCall(merge()))
      const [id = ""] = yield* pendingApprovals(browser)
      yield* holding(1)
      assert.isTrue((yield* approvalDetail(browser, id)).waiting)
      assert.deepStrictEqual((yield* queue(browser)).agents[0]?.approvals.map((a) => a.waiting), [true])
      yield* runOutHold()
      yield* Fiber.join(held)
      const detail = yield* approvalDetail(browser, id)
      assert.deepStrictEqual([detail.status, detail.waiting], ["pending", false])
      assert.deepStrictEqual((yield* queue(browser)).agents[0]?.approvals.map((a) => a.waiting), [false])
    }).pipe(Effect.provide(worldLayer(worldWithPrs()))),
  )

  it.effect("F2: the queue says whether the person ever approved a request, which the backup passkey prompt waits for", () =>
    Effect.gen(function* () {
      const { browser, phone } = yield* signedIn
      assert.isFalse((yield* queue(browser)).approvedOnce)
      const held = yield* Effect.forkChild(brokerCall(merge(12)))
      const [id = ""] = yield* pendingApprovals(browser)
      yield* holding(1)
      assert.isFalse((yield* queue(browser)).approvedOnce)
      assert.strictEqual((yield* approve(browser, phone, id)).status, 200)
      assert.strictEqual((yield* Fiber.join(held)).decision, "allow")
      assert.isTrue((yield* queue(browser)).approvedOnce)
    }).pipe(Effect.provide(worldLayer(worldWithPrs()))),
  )

  it.effect("approving a request the agent waits on answers once the request went through", () =>
    Effect.gen(function* () {
      const { browser, phone } = yield* signedIn
      const held = yield* Effect.forkChild(brokerCall(merge(12)))
      const [waitedOn = ""] = yield* pendingApprovals(browser)
      yield* holding(1)
      assert.strictEqual((yield* approve(browser, phone, waitedOn)).status, 200)
      // No settling: the approval answered after the held request used it.
      assert.strictEqual((yield* approvalDetail(browser, waitedOn)).status, "consumed")
      assert.strictEqual((yield* Fiber.join(held)).decision, "allow")

      const late = yield* Effect.forkChild(brokerCall(merge(13)))
      const [stale = ""] = yield* pendingApprovals(browser)
      yield* runOutHold()
      yield* Fiber.join(late)
      assert.strictEqual((yield* approve(browser, phone, stale)).status, 200)
      assert.strictEqual((yield* approvalDetail(browser, stale)).status, "approved")
    }).pipe(Effect.provide(worldLayer(worldWithPrs()))),
  )
})

describe("blocks", () => {
  const auditKinds = (prefix: string) =>
    Effect.gen(function* () {
      const sql = yield* SqlClient.SqlClient
      const rows = yield* sql`SELECT kind FROM audit WHERE kind LIKE ${prefix} ORDER BY id`.pipe(
        Effect.flatMap(Schema.decodeUnknownEffect(Schema.Array(Schema.Struct({ kind: Schema.String })))),
      )
      return rows.map((row) => row.kind)
    })

  it.effect("the queue shows a blocked machine with nothing pending, until the proxy process lists its block no more", () =>
    Effect.gen(function* () {
      const { browser } = yield* signedIn
      const until = yield* proxyBlocks({ agentId: "laptop" })
      assert.deepStrictEqual((yield* queue(browser)).agents, [{ agentId: "laptop", blockedUntil: until, approvals: [] }])
      yield* proxyBlocks()
      assert.deepStrictEqual((yield* queue(browser)).agents, [])
      assert.deepStrictEqual(yield* auditKinds("agent.%"), ["agent.block", "agent.unblock"])
    }).pipe(Effect.provide(worldLayer(worldWithPrs()))),
  )

  it.effect("a block that ran out is no lift, and neither is one this gate process kept itself", () =>
    Effect.gen(function* () {
      const { browser } = yield* signedIn
      yield* proxyBlocks({ agentId: "laptop" })
      yield* TestClock.adjust(60 * 60_000)
      yield* proxyBlocks()
      const sql = yield* SqlClient.SqlClient
      yield* sql`INSERT INTO agent_blocks ${sql.insert({ agent_id: "laptop", until: 10 * 60 * 60_000, blocked_by: "pk_1", created_at: 0 })}`
      yield* proxyBlocks()
      assert.deepStrictEqual((yield* queue(browser)).agents, [])
      assert.deepStrictEqual(yield* auditKinds("agent.%"), ["agent.block"])
    }).pipe(Effect.provide(worldLayer(worldWithPrs()))),
  )

  it.effect("an approval page that waits for a lift sees it at once", () =>
    Effect.gen(function* () {
      const { browser } = yield* signedIn
      const held = yield* Effect.forkChild(brokerCall(merge()))
      const [id = ""] = yield* pendingApprovals(browser)
      const until = yield* proxyBlocks({ agentId: "laptop" })
      yield* Fiber.join(held)
      assert.strictEqual((yield* approvalDetail(browser, id)).blockedUntil, until)
      const vault = yield* TestVault
      vault.state = Option.map(vault.state, (state) => ({ ...state, blocks: [] }))
      assert.isNull((yield* approvalDetail(browser, id)).blockedUntil)
    }).pipe(Effect.provide(worldLayer(worldWithPrs()))),
  )

  it.effect("after an early lift, a request the block denied asks again", () =>
    Effect.gen(function* () {
      const { browser } = yield* signedIn
      const held = yield* Effect.forkChild(brokerCall(merge()))
      const [first = ""] = yield* pendingApprovals(browser)
      yield* proxyBlocks({ agentId: "laptop" })
      assert.strictEqual((yield* Fiber.join(held)).decision, "deny")
      yield* proxyBlocks()

      const retry = yield* Effect.forkChild(brokerCall(merge()))
      const [second = ""] = yield* pendingApprovals(browser)
      assert.notStrictEqual(second, first)
      yield* runOutHold()
      yield* Fiber.join(retry)
    }).pipe(Effect.provide(worldLayer(worldWithPrs()))),
  )

  it.effect("an approval keeps its run and the run's name, and a run's block denies what that run alone has waiting", () =>
    Effect.gen(function* () {
      const { browser } = yield* signedIn
      const instA = "jwt:wag-prod:agent_01A"
      const instB = "jwt:wag-prod:agent_01B"
      const from = (pr: number, instanceId: string, displayHint: string): AgentRequest => ({
        ...merge(pr, shaA, "claude-fleet"),
        instanceId,
        displayHint,
      })
      const heldA = yield* Effect.forkChild(brokerCall(from(12, instA, "billing-refactor")))
      const [idA = ""] = yield* pendingApprovals(browser)
      const heldB = yield* Effect.forkChild(brokerCall(from(13, instB, "docs")))
      yield* holding(2)

      const detail = yield* approvalDetail(browser, idA)
      assert.deepStrictEqual(
        [detail.agentId, detail.instanceId, detail.displayHint, detail.instanceBlockedUntil],
        ["claude-fleet", instA, "billing-refactor", null],
      )
      const listed = (yield* queue(browser)).agents[0]?.approvals.find((a) => a.id === idA)
      assert.deepStrictEqual([listed?.instanceId, listed?.displayHint], [instA, "billing-refactor"])

      // The same run id under another cloud job is another run.
      yield* proxyBlocks({ agentId: "other-fleet", instanceId: instA })
      assert.strictEqual((yield* approvalDetail(browser, idA)).status, "pending")

      const until = yield* proxyBlocks({ agentId: "claude-fleet", instanceId: instA })
      assert.strictEqual((yield* Fiber.join(heldA)).decision, "deny")
      assert.deepStrictEqual((yield* queue(browser)).agents.flatMap((a) => a.approvals.map((x) => x.instanceId)), [instB])
      assert.deepStrictEqual((yield* nowRead(browser)).blocked, [{ kind: "instance-block", instanceId: instA, agentId: "claude-fleet", until }])

      yield* proxyBlocks()
      assert.deepStrictEqual((yield* nowRead(browser)).blocked, [])
      assert.deepStrictEqual(yield* auditKinds("instance.%"), ["instance.block", "instance.unblock", "instance.block", "instance.unblock"])
      yield* runOutHold()
      yield* Fiber.join(heldB)
    }).pipe(Effect.provide(worldLayer(worldWithPrs()))),
  )
})

describe("approval signatures", () => {
  it.effect("stores the assertion over intent, grant scope and nonce with the approval and in the audit log", () =>
    Effect.gen(function* () {
      const { browser, phone } = yield* signedIn
      const held = yield* Effect.forkChild(brokerCall(merge()))
      const [id = ""] = yield* pendingApprovals(browser)
      assert.strictEqual((yield* approve(browser, phone, id, { minutes: 30, uses: 3 })).status, 200)
      yield* Fiber.join(held)
      const sql = yield* SqlClient.SqlClient
      const [row] = yield* sql`SELECT signed_by, nonce, grant_scope, signature FROM approvals WHERE id = ${id}`
      const stored = Schema.decodeUnknownSync(
        Schema.Struct({ signed_by: Schema.String, nonce: Schema.String, grant_scope: Schema.String, signature: Schema.String }),
      )(row)
      assert.strictEqual(stored.signed_by, phone.credentialIds[0])
      assert.match(stored.grant_scope, /"limit":\{"minutes":30,"uses":3\}/)
      const audit = yield* sql`SELECT kind, signature IS NOT NULL AS signed FROM audit WHERE approval_id = ${id} ORDER BY id`
      assert.deepStrictEqual(audit, [
        { kind: "approval.create", signed: 0 },
        { kind: "approval.approve", signed: 1 },
        { kind: "grant.create", signed: 1 },
        { kind: "approval.consume", signed: 0 },
        { kind: "decision", signed: 0 },
      ])
    }).pipe(Effect.provide(worldLayer(worldWithPrs()))),
  )

  it.effect("refuses a signature over another challenge than the one the gate rebuilds", () =>
    Effect.gen(function* () {
      const { browser, phone } = yield* signedIn
      const held = yield* Effect.forkChild(brokerCall(merge()))
      const [id = ""] = yield* pendingApprovals(browser)
      const begun = Result.getOrThrow(yield* begin("approval.begin", { approval_id: id }))
      // The authenticator signs whatever challenge it is given; here not the D50 digest of what the page shows.
      const response = yield* tap(phone, "bm90IHRoZSBkaWdlc3Q")
      const reply = yield* vaultCall("approval.finish", { ceremony_id: begun.ceremony_id, grant: null, assertion: response })
      assert.strictEqual(reply.status, 403)
      assert.strictEqual((yield* approvalDetail(browser, id)).status, "pending")
      yield* runOutHold()
      yield* Fiber.join(held)
    }).pipe(Effect.provide(worldLayer(worldWithPrs()))),
  )

  it.effect("refuses a grant that differs from the approval's exact or whole-repo scope", () =>
    Effect.gen(function* () {
      const { browser, phone } = yield* signedIn
      const held = yield* Effect.forkChild(brokerCall(merge()))
      const [id = ""] = yield* pendingApprovals(browser)
      const scope = {
        agentId: "laptop",
        action: "pr.merge",
        repo: "octo/hello",
        wholeRepo: false,
        targets: { pr: 13 },
        limit: { minutes: 10, uses: 1 },
      }
      for (const grant of [
        scope,
        { ...scope, agentId: "other", targets: {} },
        { ...scope, repo: "octo/other", targets: {} },
      ]) {
        const begun = Result.getOrThrow(yield* begin("approval.begin", { approval_id: id }))
        const assertion = yield* tap(phone, "Z3JhbnQ")
        const text = Result.getOrThrow(canonicalJson(grant))
        const reply = yield* vaultCall("approval.finish", { ceremony_id: begun.ceremony_id, grant: text, assertion })
        assert.deepStrictEqual([reply.status, JSON.stringify(reply.body).includes("grant_refused")], [409, true])
      }
      // Text that is not canonical is refused too: the page signs bytes, not a value.
      const begun = Result.getOrThrow(yield* begin("approval.begin", { approval_id: id }))
      const assertion = yield* tap(phone, "Z3JhbnQ")
      const loose = JSON.stringify(scope, null, 1)
      assert.strictEqual(
        (yield* vaultCall("approval.finish", { ceremony_id: begun.ceremony_id, grant: loose, assertion })).status,
        409,
      )
      assert.strictEqual((yield* approvalDetail(browser, id)).status, "pending")
      yield* runOutHold()
      yield* Fiber.join(held)
    }).pipe(Effect.provide(worldLayer(worldWithPrs()))),
  )

  it.effect("offers no grant for an action whose cap is none", () =>
    Effect.gen(function* () {
      const { browser, phone } = yield* signedIn
      const held = yield* Effect.forkChild(brokerCall(merge()))
      const [id = ""] = yield* pendingApprovals(browser)
      assert.strictEqual((yield* approvalDetail(browser, id)).grantCap, null)
      assert.strictEqual((yield* approve(browser, phone, id, { minutes: 1, uses: 1 })).status, 409)
      assert.strictEqual((yield* approve(browser, phone, id)).status, 200)
      assert.strictEqual((yield* Fiber.join(held)).decision, "allow")
    }).pipe(
      Effect.provide(
        worldLayer(worldWithPrs({ ...defaultPolicy(["octo"]), grantCaps: [{ action: "pr.merge", cap: "none" }] })),
      ),
    ),
  )

  it.effect("a signed approval cannot be replayed onto a decided approval", () =>
    Effect.gen(function* () {
      const { browser, phone } = yield* signedIn
      const held = yield* Effect.forkChild(brokerCall(merge()))
      const [id = ""] = yield* pendingApprovals(browser)
      assert.strictEqual((yield* approve(browser, phone, id)).status, 200)
      yield* Fiber.join(held)
      assert.strictEqual((yield* approve(browser, phone, id)).status, 409)
    }).pipe(Effect.provide(worldLayer(worldWithPrs()))),
  )
})
