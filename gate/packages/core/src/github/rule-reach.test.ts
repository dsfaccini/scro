import { assert, describe, it } from "@effect/vitest"
import { type ClassifiedAction } from "./classified-action"
import { defaultPolicy, evaluateAction, type Policy, type Rule } from "./policy"
import { ruleBlockers, ruleFixes } from "./rule-reach"

const policy = defaultPolicy(["e2e-owner"])

const dispatch = (ref: string, workflow = "docs.yml"): ClassifiedAction => ({
  action: "workflow.dispatch",
  targets: { repo: "e2e-owner/widgets", workflow, ref, defaultBranch: "main" },
  unresolved: [],
})

const docs: Rule = { action: "workflow.dispatch", repo: "e2e-owner/widgets", when: { workflow: "docs.yml" }, mode: "allow" }

describe("persona-02 §5: why a rule does not decide", () => {
  it("names the default ref rules that keep an allow for one workflow from deciding", () => {
    const draft: Policy = { ...policy, rules: [...policy.rules, docs] }
    assert.strictEqual(evaluateAction(draft, "laptop", dispatch("main")).mode, "ask")
    assert.strictEqual(evaluateAction(draft, "laptop", dispatch("feature")).mode, "deny")
    const blockers = ruleBlockers(draft, docs)
    assert.deepStrictEqual(
      blockers.map((b) => [b.rule.mode, b.rule.when?.ref, b.narrower]),
      [
        ["ask", "~DEFAULT_BRANCH", ["ref"]],
        ["deny", "*", ["ref"]],
      ],
    )
  })

  it("offers the rules that decide, one per ref condition, and with them the workflow passes on any ref", () => {
    const draft: Policy = { ...policy, rules: [...policy.rules, docs] }
    const fixes = ruleFixes(draft, docs)
    assert.deepStrictEqual(
      fixes.map((f) => f.when),
      [
        { workflow: "docs.yml", ref: "~DEFAULT_BRANCH" },
        { workflow: "docs.yml", ref: "*" },
      ],
    )
    const fixed: Policy = { ...policy, rules: [...policy.rules, ...fixes] }
    for (const ref of ["main", "feature"]) assert.strictEqual(evaluateAction(fixed, "laptop", dispatch(ref)).mode, "allow", ref)
    assert.strictEqual(evaluateAction(fixed, "laptop", dispatch("main", "deploy.yml")).mode, "ask")
    for (const fix of fixes) assert.deepStrictEqual(ruleBlockers(fixed, fix), [])
  })

  it("names nothing for a rule that decides, or one stricter than what it overlaps", () => {
    const merges: Rule = { action: "pr.merge", repo: "e2e-owner/widgets", mode: "deny" }
    assert.deepStrictEqual(ruleBlockers({ ...policy, rules: [...policy.rules, merges] }, merges), [])
    const labels: Rule = { action: "label.manage", repo: "e2e-owner/*", mode: "allow" }
    assert.deepStrictEqual(ruleBlockers({ ...policy, rules: [...policy.rules, labels] }, labels), [])
  })

  it("gives no fix when a blocker is narrower in repo", () => {
    const prod: Rule = { action: "*", repo: "e2e-owner/prod", mode: "deny" }
    const wide: Rule = { action: "label.manage", repo: "e2e-owner/*", mode: "allow" }
    const draft: Policy = { ...policy, rules: [...policy.rules, prod, wide] }
    assert.deepStrictEqual(
      ruleBlockers(draft, wide).map((b) => [b.rule.repo, b.narrower]),
      [["e2e-owner/prod", ["repo"]]],
    )
    assert.deepStrictEqual(ruleFixes(draft, wide), [])
  })
})
