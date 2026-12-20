/**
 * spar-06 §1 (`docs/reviews/spar-06-fixes-agent-api.md`): an agent's proposal
 * of 20 rules took scro 23–43 s to diff and 50 ran it out of memory, while
 * `/v1/authorize` waited. The probe asserted the stall; these tests assert
 * the bound.
 */
import { assert, describe, it } from "@effect/vitest"
import { defaultPolicy, evaluate, type Policy } from "./policy"
import { diffLoosens, diffPolicies, maxDiffWork, policyDiff } from "./proposal-diff"

const base = defaultPolicy(["acme"])
const plus = (rules: Policy["rules"]): Policy => ({ ...base, rules: [...base.rules, ...rules] })

const timed = <A>(f: () => A): { readonly result: A; readonly millis: number } => {
  const start = Date.now()
  const result = f()
  return { result, millis: Date.now() - start }
}

/** The review's attack: each rule its own repo, agent, workflow and ref. */
const reviewRules = (n: number): Policy["rules"] =>
  Array.from({ length: n }, (_, i) => ({
    action: "workflow.dispatch",
    repo: `acme/r${i}`,
    when: { agent: `ag${i}`, workflow: `v${i}`, ref: `v${i}` },
    mode: "ask",
  }))

/** Rules built so no sample can be skipped: each has one condition, on a different dimension, and any repo. */
const spreadRules: Policy["rules"] = Array.from({ length: 50 }, (_, i) => {
  const key = (["agent", "workflow", "ref"] as const)[i % 3] ?? "agent"
  return { action: "workflow.dispatch", repo: "*", when: { [key]: `w${i}` }, mode: "allow" }
})

describe("spar-06 §1: the proposal diff is bounded", () => {
  it("the review's 20-edit proposal on workflow.dispatch diffs in well under a second, exactly", () => {
    const after = plus(reviewRules(20))
    const { result, millis } = timed(() => diffPolicies(base, after))
    assert.isBelow(millis, 1_000)
    assert.isDefined(result)
    const changes = result ?? []
    // Every change is a dispatch on one of the 20 repos the rules name.
    assert.isTrue(changes.every((c) => c.action === "workflow.dispatch" && /^acme\/r\d+$/.test(c.repo)))
    assert.strictEqual(new Set(changes.map((c) => c.repo)).size, 20)
  })

  it("the same proposal with 50 edits still diffs exactly", () => {
    const { result, millis } = timed(() => diffPolicies(base, plus(reviewRules(50))))
    assert.isBelow(millis, 1_000)
    assert.strictEqual(new Set((result ?? []).map((c) => c.repo)).size, 50)
  })

  it("a proposal no sample can be skipped for stops at the budget, too large to compare, and counts as loosening", () => {
    const after = plus(spreadRules)
    const { result, millis } = timed(() => policyDiff(base, after))
    assert.isBelow(millis, 2_000)
    assert.isTrue(result.tooLargeToCompare)
    assert.deepStrictEqual(result.modes, [])
    assert.isTrue(diffLoosens(result))
    // Loosening it is: the proposal allows a dispatch on a ref the policy in force denies.
    const dispatch = {
      action: "workflow.dispatch" as const,
      targets: { repo: "acme/web", workflow: "x", ref: "w2", defaultBranch: "main" },
      unresolved: [],
    }
    assert.strictEqual(evaluate(base, { agentId: "laptop", actions: [dispatch] }).mode, "deny")
    assert.strictEqual(evaluate(after, { agentId: "laptop", actions: [dispatch] }).mode, "allow")
  })

  it("a larger budget compares it, so only the budget made it too large", { timeout: 60_000 }, () => {
    const budget = { left: 100 * maxDiffWork }
    const result = diffPolicies(base, plus(spreadRules), budget)
    assert.isDefined(result)
    assert.isAbove(100 * maxDiffWork - budget.left, maxDiffWork)
    assert.isTrue((result ?? []).some((c) => c.loosens))
  })
})
