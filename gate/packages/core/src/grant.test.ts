import { assert, describe, it } from "@effect/vitest"
import { Result } from "effect"
import {
  agentIdLabel,
  grantAudienceLabel,
  grantGroupContains,
  grantGroupMatches,
  grantOfferGroup,
  groupBlockTarget,
  groupOf,
  isCloudJobInstance,
  isGroupBlockSelector,
} from "./grant"
import { defaultPolicy, evaluate, grantContains, grantCovers, grantScopeOf, type Grant } from "./github"

describe("groupOf and forwarder/JWT namespace separation", () => {
  it("strips member suffix only on canonical forwarder instance ids", () => {
    assert.strictEqual(groupOf("fw:AAECAwQFBgc:g_s1a2b3c4"), "fw:AAECAwQFBgc:g_s1a2b3c4")
    assert.strictEqual(groupOf("fw:AAECAwQFBgc:g_s1a2b3c4/m_sub123"), "fw:AAECAwQFBgc:g_s1a2b3c4")
    // Explicit block selector /* is NOT a caller instance id; use groupBlockTarget instead.
    assert.strictEqual(groupOf("fw:AAECAwQFBgc:g_s1a2b3c4/*"), "fw:AAECAwQFBgc:g_s1a2b3c4/*")
    assert.isUndefined(grantOfferGroup("fw:AAECAwQFBgc:g_s1a2b3c4/*"))
  })

  it("keeps JWT instance ids with slashes intact so CI repos never collide", () => {
    const a = "jwt:ci:repo:octo/hello:pull_request"
    const b = "jwt:ci:repo:octo/other:pull_request"
    assert.strictEqual(groupOf(a), a)
    assert.strictEqual(groupOf(b), b)
    assert.notStrictEqual(groupOf(a), groupOf(b))
    assert.isFalse(grantGroupMatches(groupOf(a), b))
    assert.isTrue(grantGroupMatches(groupOf(a), a))
  })

  it("distinguishes explicit group block selectors from member ids", () => {
    assert.isTrue(isGroupBlockSelector("fw:AAECAwQFBgc:g_s1a2b3c4/*"))
    assert.strictEqual(groupBlockTarget("fw:AAECAwQFBgc:g_s1a2b3c4/*"), "fw:AAECAwQFBgc:g_s1a2b3c4")
    assert.isFalse(isGroupBlockSelector("fw:AAECAwQFBgc:g_s1a2b3c4"))
    assert.isFalse(isGroupBlockSelector("fw:AAECAwQFBgc:g_s1a2b3c4/m_sub123"))
    assert.isFalse(isGroupBlockSelector("jwt:ci:repo:octo/hello/*"))
    assert.isUndefined(groupBlockTarget("fw:AAECAwQFBgc:g_s1a2b3c4/m_sub123"))
  })

  it("enforces group-vs-machine matching and containment", () => {
    const g1 = "fw:AAECAwQFBgc:g_group1"
    const g2 = "fw:AAECAwQFBgc:g_group2"
    assert.isTrue(grantGroupMatches(undefined, undefined))
    assert.isTrue(grantGroupMatches(undefined, `${g1}/m_a`))
    assert.isTrue(grantGroupMatches(g1, g1))
    assert.isTrue(grantGroupMatches(g1, `${g1}/m_a`))
    assert.isFalse(grantGroupMatches(g1, `${g2}/m_a`))
    assert.isFalse(grantGroupMatches(g1, undefined))

    assert.isTrue(grantGroupContains(undefined, undefined))
    assert.isTrue(grantGroupContains(undefined, g1))
    assert.isTrue(grantGroupContains(g1, g1))
    assert.isFalse(grantGroupContains(g1, g2))
    assert.isFalse(grantGroupContains(g1, undefined))
  })

  it("derives human-readable audience labels and offer groups", () => {
    assert.strictEqual(grantAudienceLabel("fw:AAECAwQFBgc:g_group1"), "This session group")
    assert.strictEqual(grantAudienceLabel("fw:AAECAwQFBgc:g_group1/m_worker"), "This session group")
    assert.strictEqual(grantAudienceLabel("jwt:ci:repo:octo/hello:run:42"), "This run")
    assert.deepStrictEqual(grantOfferGroup("fw:AAECAwQFBgc:g_group1/m_worker"), {
      id: "fw:AAECAwQFBgc:g_group1",
      label: "This session group",
    })
    assert.isUndefined(grantOfferGroup(undefined))
  })

  it("calls agentId a cloud job only for a verified cloud job instance (C-cloud-job-label)", () => {
    assert.strictEqual(agentIdLabel({ instanceId: "jwt:ci:repo:octo/hello:run:42" }), "Cloud job")
    for (const intent of [{}, { instanceId: undefined }, { instanceId: "fw:AAECAwQFBgc:g_group1" }, { instanceId: "jwt:" }, { instanceId: "jwt:ci" }, { instanceId: "jwt:ci:" }, { instanceId: "jwt::run" }]) {
      assert.strictEqual(agentIdLabel(intent), "Machine name", JSON.stringify(intent))
    }
    assert.isFalse(isCloudJobInstance(null))
  })

  it("isolates GitHub group grants across sibling groups while sharing within one group", () => {
    const policy = defaultPolicy(["octo"])
    const action = {
      action: "pr.merge" as const,
      targets: {
        owner: "octo",
        repo: "octo/hello",
        pr: 7,
        base: "main",
        defaultBranch: "main",
        headSha: "a".repeat(40),
        headRepo: "octo/hello",
        sensitive: false,
      },
      unresolved: [],
    }
    const decision = evaluate(policy, { agentId: "laptop", actions: [action] })
    assert.strictEqual(decision.mode, "ask")

    const g1 = "fw:AAECAwQFBgc:g_group1"
    const g2 = "fw:AAECAwQFBgc:g_group2"
    const scopeG1 = grantScopeOf({ agentId: "laptop", groupId: g1, action, width: "exact", limit: { minutes: 15, uses: 5 } })
    const scopeMachine = grantScopeOf({ agentId: "laptop", action, width: "exact", limit: { minutes: 15, uses: 5 } })
    assert.isDefined(scopeG1)
    assert.isDefined(scopeMachine)
    if (scopeG1 === undefined || scopeMachine === undefined) return

    const grantG1: Grant = { id: "g1", scope: scopeG1, createdAt: 1_000, used: 0 }
    const grantMachine: Grant = { id: "gm", scope: scopeMachine, createdAt: 1_000, used: 0 }

    assert.isTrue(grantCovers(policy, grantG1, { agentId: "laptop", instanceId: `${g1}/m_sub1`, action, now: 2_000 }))
    assert.isFalse(grantCovers(policy, grantG1, { agentId: "laptop", instanceId: `${g2}/m_sub1`, action, now: 2_000 }))
    assert.isFalse(grantCovers(policy, grantG1, { agentId: "laptop", instanceId: undefined, action, now: 2_000 }))
    assert.isTrue(grantCovers(policy, grantMachine, { agentId: "laptop", instanceId: `${g2}/m_sub1`, action, now: 2_000 }))
    assert.isTrue(grantContains(scopeMachine, scopeG1))
    assert.isFalse(grantContains(scopeG1, scopeMachine))
    assert.isTrue(Result.isSuccess(Result.succeed(true)))
  })
})
