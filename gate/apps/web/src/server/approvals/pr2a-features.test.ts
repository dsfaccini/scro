// PR 2a integration & unit coverage:
// - workflow.rerun anyWorkflow/anyRef widths, tagRun: false, fork PR no-grant, PR recheck context, overlap replaces
// - remembered_picks: 7-day expiry, never preselects option 2, End/deny/block/Forget clearing
// - choosable uses: choose validation, v:1 RenderModel closed schema, approval.begin envelope, enforcement
// - capReason completeness across all 7 gates, owner raised caps up to 24h ceiling, agent proposal refusal
// - stop-asking machine reach: thisMachine (when.agent) vs everyMachine
import { assert, describe, it } from "@effect/vitest"
import { awsActions, awsActionNames } from "@scro/core/aws"
import { cloudflareActions, cloudflareActionNames } from "@scro/core/cloudflare"
import { workspaceActionNames, workspaceActions } from "@scro/core/googleworkspace"
import { flyActions, flyActionNames } from "@scro/core/fly"
import { azureActionNames, azureActions } from "@scro/core/azure"
import { gcpActions, gcpActionNames } from "@scro/core/gcp"
import {
  actionNames as githubActionNames,
  actions as githubActions,
  defaultPolicy,
  grantCapFor,
  grantContains,
  grantOverlaps,
  grantScopeFor,
  offeredGrantWidths,
  Policy,
  recheckDifference,
  type ClassifiedAction,
} from "@scro/core/github"
import { hetznerActionNames, hetznerActions } from "@scro/core/hetzner"
import { polarActionNames, polarActions } from "@scro/core/polar"
import { slackActionNames, slackActions } from "@scro/core/slack"
import { ssbrokerActionNames, ssbrokerActions } from "@scro/core/ssbroker"
import { mcpActionNames, mcpActions } from "@scro/core/mcp"
import { railwayActionNames, railwayActions } from "@scro/core/railway"
import { Clock, Effect, Fiber, Result, Schema } from "effect"
import { SqlClient } from "effect/sql"
import {
  type AgentRequest,
  approvalDetail,
  approve,
  begin,
  brokerCall,
  decode,
  newAuthenticator,
  nowRead,
  pendingApprovals,
  setUp,
  signPolicy,
  TestBrowser,
  TestWorld,
  worldLayer,
} from "../../../test/harness"
import { revokeGrant } from "../activity"
import { githubGate } from "../github/gate"
import { createProposal } from "../policy/proposals"
import { chooseRoute, denyApprovalRoute, stopAskingRoute } from "./handlers"
import { forgetRememberedPickRoute, listRememberedPicksRoute, RememberedPicks, rememberedPickMaxAgeMs } from "./remembered-picks"

const shaA = "a".repeat(40)

const merge = (pr: number): AgentRequest => ({
  method: "PUT",
  url: `https://api.github.com/repos/octo/hello/pulls/${pr}/merge`,
  body: JSON.stringify({ sha: shaA, merge_method: "squash" }),
})

const rerunRequest = (runId: number): AgentRequest => ({
  method: "POST",
  url: `https://api.github.com/repos/octo/hello/actions/runs/${runId}/rerun`,
  body: "{}",
})

const baseWorld = () => {
  const w = new TestWorld("signed")
  for (const number of [12, 13, 14, 15]) {
    w.setPullRequest({ repo: "octo/hello", number, base: "main", headSha: shaA, title: `PR ${number}`, labels: [] })
  }
  w.github = {
    ...w.github,
    workflowRuns: [
      ...(w.github.workflowRuns ?? []),
      {
        repo: "octo/hello",
        id: 101,
        event: "pull_request_review",
        path: ".github/workflows/review.yml",
        workflowName: "CI Review",
        ref: { name: "feat-12", tag: false },
        pr: 12,
      },
      {
        repo: "octo/hello",
        id: 102,
        event: "push",
        path: ".github/workflows/ci.yml",
        workflowName: "CI",
        ref: { name: "feat-12", tag: false },
        pr: 12,
      },
      {
        repo: "octo/hello",
        id: 103,
        event: "pull_request_review",
        path: ".github/workflows/review.yml",
        workflowName: "CI Review",
        ref: { name: "feat-13", tag: false },
        pr: 13,
      },
      {
        repo: "octo/hello",
        id: 104,
        event: "pull_request_target",
        path: ".github/workflows/ci.yml",
        workflowName: "CI",
      },
    ],
  }
  return w
}

const signedIn = Effect.gen(function* () {
  const browser = new TestBrowser()
  const phone = newAuthenticator()
  yield* setUp(browser, phone)
  return { browser, phone }
})

describe("capReason completeness across all gates", () => {
  it("defines a non-empty capReason on every action with a grant cap", () => {
    const tables: ReadonlyArray<readonly [string, ReadonlyArray<readonly [string, { readonly grantCap: unknown; readonly capReason?: string }]>]> = [
      ["github", githubActionNames.map((n) => [n, githubActions[n]])],
      ["aws", awsActionNames.map((n) => [n, awsActions[n]])],
      ["cloudflare", cloudflareActionNames.map((n) => [n, cloudflareActions[n]])],
      ["fly", flyActionNames.map((n) => [n, flyActions[n]])],
      ["gcp", gcpActionNames.map((n) => [n, gcpActions[n]])],
      ["googleworkspace", workspaceActionNames.map((n) => [n, workspaceActions[n]])],
      ["azure", azureActionNames.map((n) => [n, azureActions[n]])],
      ["hetzner", hetznerActionNames.map((n) => [n, hetznerActions[n]])],
      ["slack", slackActionNames.map((n) => [n, slackActions[n]])],
      ["ssbroker", ssbrokerActionNames.map((n) => [n, ssbrokerActions[n]])],
      ["polar", polarActionNames.map((n) => [n, polarActions[n]])],
      ["mcp", mcpActionNames.map((n) => [n, mcpActions[n]])],
      ["railway", railwayActionNames.map((n) => [n, railwayActions[n]])],
    ]
    for (const [gate, entries] of tables) {
      for (const [name, meta] of entries) {
        if (meta.grantCap !== "none") {
          assert.isString(meta.capReason, `${gate}.${name} missing capReason`)
          assert.isAbove((meta.capReason ?? "").trim().length, 0, `${gate}.${name} empty capReason`)
        }
      }
    }
  })
})

describe("workflow.rerun widths, overlap, recheck, and fork PR G2", () => {
  const policy = defaultPolicy(["octo"])
  const rerun = (overrides: Partial<ClassifiedAction["targets"]> = {}): ClassifiedAction => ({
    action: "workflow.rerun",
    targets: {
      repo: "octo/hello",
      runId: 101,
      workflow: "review.yml",
      event: "pull_request_review",
      ref: "feat-12",
      pr: 12,
      tagRun: false,
      ...overrides,
    },
    unresolved: [],
  })

  it("offers exact, anyWorkflow, anyRef, wholeRepo with tagRun: false and per-width cap", () => {
    const action = rerun()
    assert.deepStrictEqual(offeredGrantWidths(policy, action), ["exact", "anyWorkflow", "anyRef", "wholeRepo"])
    const anyWf = Result.getOrThrow(
      grantScopeFor(policy, { agentId: "laptop", action, width: "anyWorkflow", limit: { minutes: 1440, uses: 20 } }),
    )
    assert.strictEqual(anyWf.anyWorkflow, true)
    assert.strictEqual(anyWf.targets.tagRun, false)
    assert.deepStrictEqual(anyWf.targets, { pr: 12, tagRun: false })
    assert.isTrue(Result.isFailure(grantScopeFor(policy, { agentId: "laptop", action, width: "anyRef", limit: { minutes: 120, uses: 20 } })))
    assert.isTrue(Result.isFailure(grantScopeFor(policy, { agentId: "laptop", action, width: "anyWorkflow", limit: { minutes: 1441, uses: 20 } })))
    assert.isTrue(Result.isFailure(grantScopeFor(policy, { agentId: "laptop", action, width: "anyPr", limit: { minutes: 60, uses: 20 } })))

    const anyRef = Result.getOrThrow(
      grantScopeFor(policy, { agentId: "laptop", action, width: "anyRef", limit: { minutes: 60, uses: 20 } }),
    )
    assert.strictEqual(anyRef.anyRef, true)
    assert.deepStrictEqual(anyRef.targets, { workflow: "review.yml", event: "pull_request_review", tagRun: false })
    // Neither contains the other, and both overlap at "review.yml pull_request_review on #12".
    assert.isFalse(grantContains(anyWf, anyRef))
    assert.isFalse(grantContains(anyRef, anyWf))
    assert.isTrue(grantOverlaps(anyWf, anyRef))
    assert.isTrue(grantOverlaps(anyRef, anyWf))

    // Disjoint PRs / workflows do not overlap.
    const otherPr = Result.getOrThrow(
      grantScopeFor(policy, { agentId: "laptop", action: rerun({ pr: 13 }), width: "anyWorkflow", limit: { minutes: 60, uses: 20 } }),
    )
    assert.isFalse(grantOverlaps(anyWf, otherPr))
  })

  it("treats rerun pr as context target in recheckDifference and refuses grants on fork PRs with no branch", () => {
    const signed = [rerun({ pr: 12 })]
    const { pr: _pr, ...withoutPr } = rerun().targets
    const freshClosed: ReadonlyArray<ClassifiedAction> = [{ ...rerun(), targets: withoutPr }]
    assert.isUndefined(recheckDifference(signed, freshClosed))

    const forkRerun: ClassifiedAction = {
      action: "workflow.rerun",
      targets: { repo: "octo/hello", runId: 104, workflow: "ci.yml", event: "pull_request_target" },
      unresolved: [],
    }
    assert.deepStrictEqual(offeredGrantWidths(policy, forkRerun), [])
  })

  it.effect("anyWorkflow grant replaces overlapping anyRef grant and names it in Replaces", () =>
    Effect.gen(function* () {
      const { browser, phone } = yield* signedIn
      // First: anyRef on run 101 (review.yml, pull_request_review)
      const held1 = yield* Effect.forkChild(brokerCall(rerunRequest(101)))
      const [id1 = ""] = yield* pendingApprovals(browser)
      assert.strictEqual((yield* browser.post(chooseRoute, "/api/approvals/choose", { approvalId: id1, chosen: { width: "anyRef", minutes: 60 } })).status, 200)
      assert.strictEqual((yield* approve(browser, phone, id1, { width: "anyRef", minutes: 60, uses: 20 })).status, 200)
      assert.strictEqual((yield* Fiber.join(held1)).decision, "allow")

      // Second: anyWorkflow on run 102 (ci.yml, push, same PR #12) overlaps anyRef at review.yml on #12.
      const held2 = yield* Effect.forkChild(brokerCall(rerunRequest(102)))
      const [id2 = ""] = yield* pendingApprovals(browser)
      assert.strictEqual((yield* browser.post(chooseRoute, "/api/approvals/choose", { approvalId: id2, chosen: { width: "anyWorkflow", minutes: 1440 } })).status, 200)
      const begun2Legacy = Result.getOrThrow(yield* begin("approval.begin", { approval_id: id2 }))
      assert.isNull(begun2Legacy.model.grant?.chosen ?? null)
      const begun2 = Result.getOrThrow(yield* begin("approval.begin", { approval_id: id2, client_capabilities: ["choice_cap_v1"] }))
      assert.isTrue(begun2.model.context.some((line) => line.label === "Replaces"))
      assert.strictEqual((yield* approve(browser, phone, id2, { width: "anyWorkflow", minutes: 1440, uses: 20 })).status, 200)
      assert.strictEqual((yield* Fiber.join(held2)).decision, "allow")

      const allowed = (yield* nowRead(browser)).allowed
      assert.deepStrictEqual(
        allowed.map((yes) => (yes.kind === "until" ? yes.approvalId : null)),
        [id2],
      )
    }).pipe(Effect.provide(worldLayer(baseWorld()))),
  )
})

describe("owner raised grant caps & agent proposal refusal", () => {
  it("allows owner to raise a timed cap up to 24 h ceiling, refuses above ceiling, none, and locked", () => {
    const base = defaultPolicy(["octo"])
    const raised = Schema.decodeUnknownResult(Policy)({
      ...base,
      grantCaps: [{ action: "workflow.rerun", cap: { minutes: 1440, uses: 50 } }],
    })
    assert.isTrue(Result.isSuccess(raised))
    assert.deepStrictEqual(grantCapFor(Result.getOrThrow(raised), "workflow.rerun"), { minutes: 1440, uses: 50 })

    // Above 24 h ceiling fails.
    assert.isTrue(
      Result.isFailure(
        Schema.decodeUnknownResult(Policy)({
          ...base,
          grantCaps: [{ action: "workflow.rerun", cap: { minutes: 1441, uses: 20 } }],
        }),
      ),
    )
    // Cap `none` cannot be raised.
    assert.isTrue(
      Result.isFailure(
        Schema.decodeUnknownResult(Policy)({
          ...base,
          grantCaps: [{ action: "secret.write", cap: { minutes: 60, uses: 5 } }],
        }),
      ),
    )
    // Locked action cannot be raised.
    assert.isTrue(
      Result.isFailure(
        Schema.decodeUnknownResult(Policy)({
          ...base,
          grantCaps: [{ action: "credential.write", cap: { minutes: 60, uses: 5 } }],
        }),
      ),
    )
  })

  it.effect("createProposal refuses even a single-edit proposal raising a grant cap above builtInGrantCap", () =>
    Effect.gen(function* () {
      const res = yield* Effect.result(
        createProposal(
          githubGate,
          "laptop",
          [{ _tag: "SetGrantCap", override: { action: "workflow.rerun", cap: { minutes: 120, uses: 20 } } }],
          "please raise rerun cap",
        ),
      )
      assert.isTrue(Result.isFailure(res))
      if (Result.isFailure(res)) {
        assert.strictEqual(res.failure._tag, "InvalidProposal")
        assert.include(res.failure.message, "only the owner can raise it on the policy page")
      }
    }).pipe(Effect.provide(worldLayer(baseWorld()))),
  )
})

describe("choosable grant count (uses) & v:1 RenderModel closed schema", () => {
  it.effect("validates uses, keeps v:1 RenderModel and approval.begin strictly closed, and stops covering after uses", () =>
    Effect.gen(function* () {
      const { browser, phone } = yield* signedIn
      const held = yield* Effect.forkChild(brokerCall(merge(12)))
      const [id = ""] = yield* pendingApprovals(browser)

      // Refuses uses < 1 and uses > cap.uses.
      assert.strictEqual((yield* browser.post(chooseRoute, "/api/approvals/choose", { approvalId: id, chosen: { width: "anyPr", minutes: 60, uses: 0 } })).status, 409)
      assert.strictEqual((yield* browser.post(chooseRoute, "/api/approvals/choose", { approvalId: id, chosen: { width: "anyPr", minutes: 60, uses: 101 } })).status, 409)
      assert.strictEqual((yield* browser.post(chooseRoute, "/api/approvals/choose", { approvalId: id, chosen: { width: "anyPr", minutes: 60, uses: 2 } })).status, 200)

      const begun = Result.getOrThrow(yield* begin("approval.begin", { approval_id: id }))
      // Envelope MUST be strictly { ceremony_id, model } (proxy render-model.js beginAnswer).
      assert.deepStrictEqual(Object.keys(begun).sort(), ["ceremony_id", "model"])
      // RenderModel v1 /grant/chosen MUST NOT contain `uses` (iOS v1.0 closed schema).
      assert.deepStrictEqual(Object.keys(begun.model.grant?.chosen ?? {}).sort(), ["minutes", "width"])

      // Sign with lowered count = 2.
      assert.strictEqual((yield* approve(browser, phone, id, { width: "anyPr", minutes: 60, uses: 2 })).status, 200)
      assert.strictEqual((yield* Fiber.join(held)).decision, "allow") // approved request itself
      assert.strictEqual((yield* brokerCall(merge(13))).decision, "allow") // grant use 1 of 2
      assert.strictEqual((yield* brokerCall(merge(14))).decision, "allow") // grant use 2 of 2

      // Next merge must ask again (grant used up after 2 uses).
      const next = yield* Effect.forkChild(brokerCall(merge(15)))
      const [idNext = ""] = yield* pendingApprovals(browser)
      assert.isTrue(idNext.startsWith("apr_"))
      assert.strictEqual((yield* browser.post(denyApprovalRoute, "/api/approvals/deny", { approvalId: idNext })).status, 200)
      assert.strictEqual((yield* Fiber.join(next)).decision, "deny")
    }).pipe(Effect.provide(worldLayer(baseWorld()))),
  )
})

describe("remembered picks (7-day expiry, never preselect, End/deny/block/Forget)", () => {
  it.effect("remembers newest grant per kind without preselecting option 2, forgets on Forget, End, deny, and after 7 days", () =>
    Effect.gen(function* () {
      const { browser, phone } = yield* signedIn
      // Approve merge #12 with anyPr, 120 min.
      const h1 = yield* Effect.forkChild(brokerCall(merge(12)))
      const [id1 = ""] = yield* pendingApprovals(browser)
      assert.strictEqual((yield* browser.post(chooseRoute, "/api/approvals/choose", { approvalId: id1, chosen: { width: "anyPr", minutes: 120 } })).status, 200)
      assert.strictEqual((yield* approve(browser, phone, id1, { width: "anyPr", minutes: 120, uses: 100 })).status, 200)
      assert.strictEqual((yield* Fiber.join(h1)).decision, "allow")

      // Listed on session-only GET /api/remembered-picks.
      const listed = yield* browser.get(listRememberedPicksRoute, "/api/remembered-picks").pipe(
        Effect.flatMap(
          decode(
            Schema.Struct({
              picks: Schema.Array(Schema.Struct({ grantId: Schema.String, minutes: Schema.Int, uses: Schema.Int })),
            }),
          ),
        ),
      )
      assert.lengthOf(listed.picks, 1)
      const firstGrantId = listed.picks[0]?.grantId ?? ""
      assert.strictEqual(listed.picks[0]?.minutes, 120)
      assert.strictEqual(listed.picks[0]?.uses, 100)

      // End (person) forgets it immediately.
      assert.strictEqual((yield* browser.post(revokeGrant, "/api/grants/revoke", { grantId: firstGrantId })).status, 200)
      const afterEnd = yield* browser.get(listRememberedPicksRoute, "/api/remembered-picks").pipe(
        Effect.flatMap(decode(Schema.Struct({ picks: Schema.Array(Schema.Unknown) }))),
      )
      assert.lengthOf(afterEnd.picks, 0)

      // Create another grant, then check next ask surfaces rememberedPick without preselecting option 2.
      const h2 = yield* Effect.forkChild(brokerCall(merge(13)))
      const [id2 = ""] = yield* pendingApprovals(browser)
      assert.strictEqual((yield* approve(browser, phone, id2, { width: "anyPr", minutes: 60, uses: 5 })).status, 200)
      assert.strictEqual((yield* Fiber.join(h2)).decision, "allow")

      // Listed with uses: 5 matching the signed grant.
      const listedSecond = yield* browser.get(listRememberedPicksRoute, "/api/remembered-picks").pipe(
        Effect.flatMap(
          decode(
            Schema.Struct({
              picks: Schema.Array(Schema.Struct({ grantId: Schema.String, minutes: Schema.Int, uses: Schema.Int })),
            }),
          ),
        ),
      )
      assert.lengthOf(listedSecond.picks, 1)
      assert.strictEqual(listedSecond.picks[0]?.minutes, 60)
      assert.strictEqual(listedSecond.picks[0]?.uses, 5)

      // End the active grant via SQL only? No, revokeGrant clears remembered_picks; test Forget on a live row first:
      const rp = yield* RememberedPicks
      const now = yield* Clock.currentTimeMillis
      const rows = yield* rp.list(now)
      assert.lengthOf(rows, 1)
      const pick = rows[0]
      assert.isDefined(pick)

      // Simulate expiry > 7 days by backdating signed_at.
      const sql = yield* SqlClient.SqlClient
      yield* sql`UPDATE remembered_picks SET signed_at = ${now - rememberedPickMaxAgeMs - 1000}`
      assert.lengthOf(yield* rp.list(now), 0)

      // Re-insert and verify Forget endpoint clears it.
      if (pick !== undefined) {
        yield* rp.remember({ gate: pick.gate, agentId: pick.agent_id, kind: pick.kind, grantId: pick.grant_id, signedAt: now })
        assert.strictEqual((yield* browser.post(forgetRememberedPickRoute, "/api/remembered-picks/forget", { gate: pick.gate, agentId: pick.agent_id, kind: pick.kind })).status, 200)
        assert.lengthOf(yield* rp.list(now), 0)

        // Re-insert, verify ApprovalOptions exposes rememberedPick and NEVER sets preselected.
        yield* rp.remember({ gate: pick.gate, agentId: pick.agent_id, kind: pick.kind, grantId: pick.grant_id, signedAt: now })
        // Expire the grant itself so the next merge asks instead of riding the grant.
        yield* sql`UPDATE grants SET expires_at = ${now - 1000} WHERE id = ${pick.grant_id}`
        const h3 = yield* Effect.forkChild(brokerCall(merge(14)))
        const [id3 = ""] = yield* pendingApprovals(browser)
        const detail = yield* approvalDetail(browser, id3)
        assert.isNull(detail.options?.forAWhile?.preselected)
        assert.strictEqual(detail.options?.forAWhile?.rememberedPick?.key, "anyPr")
        assert.strictEqual(detail.options?.forAWhile?.rememberedPick?.minutes, 60)
        assert.strictEqual(detail.options?.forAWhile?.rememberedPick?.uses, 5)

        // Clamp remembered uses to the width cap if the stored grant exceeds it.
        const savedScopeRows = yield* Schema.decodeUnknownEffect(Schema.Array(Schema.Struct({ scope: Schema.String })))(
          yield* sql`SELECT scope FROM grants WHERE id = ${pick.grant_id}`,
        )
        const savedScope = savedScopeRows[0]?.scope ?? "{}"
        const overCapScope = JSON.stringify({
          ...JSON.parse(savedScope),
          limit: { minutes: 60, uses: 999 },
        })
        yield* sql`UPDATE grants SET scope = ${overCapScope} WHERE id = ${pick.grant_id}`
        const clampedDetail = yield* approvalDetail(browser, id3)
        assert.isNull(clampedDetail.options?.forAWhile?.preselected)
        assert.strictEqual(clampedDetail.options?.forAWhile?.rememberedPick?.uses, 100)
        yield* sql`UPDATE grants SET scope = ${savedScope} WHERE id = ${pick.grant_id}`

        // Denying a request covered by that width forgets the remembered pick immediately.
        assert.strictEqual((yield* browser.post(denyApprovalRoute, "/api/approvals/deny", { approvalId: id3 })).status, 200)
        assert.strictEqual((yield* Fiber.join(h3)).decision, "deny")
        assert.lengthOf(yield* rp.list(now), 0)
      }
    }).pipe(Effect.provide(worldLayer(baseWorld()))),
  )

  it.effect("stop-asking thisMachine scopes rule with when.agent", () =>
    Effect.gen(function* () {
      const { browser, phone } = yield* signedIn
      assert.strictEqual((yield* signPolicy(browser, phone, { base: null, policy: defaultPolicy(["octo"]), confirmLoosening: true })).status, 200)
      const held = yield* Effect.forkChild(brokerCall(rerunRequest(101)))
      const [id = ""] = yield* pendingApprovals(browser)
      const detail = yield* approvalDetail(browser, id)
      const [repoReach] = detail.options?.stopAsking?.reaches ?? []
      assert.deepStrictEqual(repoReach?.machines?.map((m) => m.reach), ["thisMachine", "everyMachine"])
      assert.deepStrictEqual(repoReach?.machines?.map((m) => m.chip), ["Only laptop", "Every machine"])
      const reply = yield* browser.post(stopAskingRoute, "/api/approvals/stop-asking", { approvalId: id, reach: "repo", machine: "thisMachine" })
      assert.strictEqual(reply.status, 200)
      const draftId = Schema.decodeUnknownSync(Schema.Struct({ draftId: Schema.String }))(reply.body).draftId
      const sql = yield* SqlClient.SqlClient
      const rows = yield* Schema.decodeUnknownEffect(Schema.Array(Schema.Struct({ policy: Schema.String })))(
        yield* sql`SELECT policy FROM policy_drafts WHERE id = ${draftId}`,
      )
      const drafted = Schema.decodeUnknownSync(Schema.fromJsonString(Policy))(rows[0]?.policy ?? "{}")
      const added = drafted.rules.find((r) => r.action === "workflow.rerun" && r.repo === "octo/hello")
      assert.strictEqual(added?.when?.agent, "laptop")
      assert.strictEqual((yield* browser.post(denyApprovalRoute, "/api/approvals/deny", { approvalId: id })).status, 200)
      yield* Fiber.join(held)
    }).pipe(Effect.provide(worldLayer(baseWorld()))),
  )
})
