import { assert, describe, it } from "@effect/vitest"
import { Effect, Layer } from "effect"
import type { ClassifiedAction, Targets } from "./classified-action"
import { askFacts } from "./exclusion-facts"
import { defaultPolicy, evaluate, type Policy } from "./policy"
import { agentProposalIssue } from "./proposal-diff"
import { type InMemoryResolverData, inMemoryResolver, Resolver } from "./resolver"
import { stopAskingDrafts } from "./stop-asking"

const sha = "a".repeat(40)
const repo = "pydantic/pydantic-ai"
const base = defaultPolicy(["pydantic"])
/** The rule that lets every rerun on the repo through but one of a tag's run. */
const policy: Policy = { ...base, rules: [...base.rules, { action: "workflow.rerun", repo, when: { tagRun: false }, mode: "allow" }] }

const rerun = (targets: Targets): ClassifiedAction => ({
  action: "workflow.rerun",
  targets: { repo, runId: 7, event: "push", workflow: "ci.yml", ...targets },
  unresolved: [],
})

/** The mode after the ask's facts are looked up, as the authorizer decides. */
const decide = (action: ClassifiedAction, github: InMemoryResolverData = {}) =>
  Effect.gen(function* () {
    const first = evaluate(policy, { agentId: "laptop", actions: [action] })
    if (first.mode !== "ask") return first.mode
    return evaluate(policy, { agentId: "laptop", actions: yield* askFacts(first) }).mode
  }).pipe(Effect.provide(Layer.succeed(Resolver, inMemoryResolver(github))))

describe("C230: a rerun's tagRun condition", () => {
  it.effect("a branch run passes once no tag of its name exists; a tag's run asks", () =>
    Effect.gen(function* () {
      assert.strictEqual(evaluate(policy, { agentId: "laptop", actions: [rerun({ ref: "main" })] }).mode, "ask")
      assert.strictEqual(yield* decide(rerun({ ref: "main" })), "allow")
      assert.strictEqual(yield* decide(rerun({ ref: "v2.76.0", tagRun: true })), "ask")
    }),
  )

  it.effect("a branch run that shares its name with a tag asks, and so does a run on no known ref", () =>
    Effect.gen(function* () {
      assert.strictEqual(yield* decide(rerun({ ref: "v2.76.0" }), { refs: [{ repo, ref: "refs/tags/v2.76.0", sha }] }), "ask")
      assert.strictEqual(yield* decide(rerun({})), "ask")
    }),
  )

  it.effect("the default pull_request rule still lets a pull request run's rerun through", () =>
    Effect.gen(function* () {
      assert.strictEqual(yield* decide(rerun({ event: "pull_request", ref: "fix" })), "allow")
    }),
  )

  it("an agent's proposal cannot add the rule, since a branch run can redeploy or republish", () => {
    assert.strictEqual(agentProposalIssue(base, policy)?._tag, "HighImpact")
  })

  it("Stop asking on a branch run's rerun keeps out a tag's run", () => {
    const action = rerun({ ref: "main", tagRun: false })
    const [draft] = stopAskingDrafts(base, "laptop", action, undefined)
    assert.strictEqual(draft?.rule?.when?.tagRun, false)
  })
})
