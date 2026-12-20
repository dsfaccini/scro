// spar-09 §1.3 (docs/reviews/spar-09-docs.md): the probe that showed an
// agent's proposal could still loosen these, turned into the test of the fix.
import { assert, describe, it } from "@effect/vitest"
import { Result } from "effect"
import { isHighImpact } from "./actions"
import { defaultPolicy, type Policy } from "./policy"
import { applyEdits, editGuide } from "./proposal"
import { agentProposalIssue } from "./proposal-diff"

const base = defaultPolicy(["octo"])
const withRule = (rule: Policy["rules"][number]): Policy => ({ ...base, rules: [...base.rules, rule] })

const refusal = (proposed: Policy, inForce: Policy = base) => {
  const issue = agentProposalIssue(inForce, proposed)
  return issue?._tag === "HighImpact" ? issue.change : issue?._tag
}

describe("spar-09 §1.3: what an agent's proposal cannot loosen", () => {
  it("cannot drop a gate label, safe-to-test or any other", () => {
    for (const gate of ["safe-to-test", "deploy*"]) {
      assert.strictEqual(
        refusal({ ...base, gateLabels: base.gateLabels.filter((label) => label !== gate) }),
        `the gate label ${JSON.stringify(gate)} would no longer ask, so an agent could add or remove it without asking`,
      )
    }
  })

  it("cannot make review.approve, workflow.rerun or workflow.approve allow", () => {
    assert.strictEqual(
      refusal(withRule({ action: "review.approve", repo: "octo/hello", mode: "allow" })),
      "review.approve on octo/hello would become allow",
    )
    assert.match(refusal(withRule({ action: "workflow.rerun", repo: "octo/hello", mode: "allow" })) ?? "", /^workflow\.rerun on octo\/hello .*would become allow$/)
    assert.strictEqual(
      refusal(withRule({ action: "workflow.approve", repo: "octo/hello", mode: "allow" })),
      "workflow.approve on octo/hello would become allow",
    )
    for (const action of ["review.approve", "workflow.rerun", "workflow.approve"] as const) assert.isTrue(isHighImpact(action))
  })

  it("cannot make adding or removing a gate label allow", () => {
    assert.match(
      refusal(withRule({ action: "label.add", repo: "octo/hello", when: { label: "Safe-To-Test" }, mode: "allow" })) ?? "",
      /^label\.add on octo\/hello \(label safe-to-test\) would become allow$/,
    )
    assert.match(
      refusal(withRule({ action: "label.remove", repo: "octo/hello", when: { label: "~GATE_LABEL" }, mode: "allow" })) ?? "",
      /^label\.remove on octo\/hello .*would become allow$/,
    )
  })

  it("cannot drop or remap a chatops command, whatever action it triggers", () => {
    const own: Policy = { ...base, chatops: [...base.chatops, { command: "/triage", action: "label.add" }] }
    assert.strictEqual(
      refusal(base, own),
      'the chatops command "/triage" would no longer count as label.add, so an agent could post it without asking',
    )
  })

  it("still lets an agent list an owner, where pull_request reruns are allowed", () => {
    assert.isUndefined(agentProposalIssue(base, { ...base, owners: [...base.owners, "acme"] }))
    assert.isUndefined(
      agentProposalIssue(
        { ...base, rules: [...base.rules, { action: "workflow.rerun", repo: "octo/hello", when: { event: "pull_request" }, mode: "ask" }] },
        base,
      ),
    )
  })

  it("still lets an agent add a gate label, allow an ordinary label, or allow a rerun that is already allowed", () => {
    assert.isUndefined(agentProposalIssue(base, { ...base, gateLabels: [...base.gateLabels, "run-benchmarks"] }))
    assert.isUndefined(agentProposalIssue(base, withRule({ action: "label.add", repo: "octo/hello", when: { label: "bug" }, mode: "allow" })))
    assert.isUndefined(
      agentProposalIssue(base, withRule({ action: "workflow.rerun", repo: "octo/hello", when: { event: "pull_request" }, mode: "allow" })),
    )
  })
})

describe("spar-09 §1.3: the edit guide's examples, which the skill shows", () => {
  it("are edits an agent may propose, but for the two only the person makes", () => {
    const defaults = defaultPolicy(["acme", "old-org"])
    const inForce: Policy = {
      ...defaults,
      rules: [...defaults.rules, { action: "label.manage", repo: "acme/web", mode: "allow" }],
      grantCaps: [{ action: "pr.merge", cap: { minutes: 30, uses: 2 } }],
      mergeLabels: ["merge-when-green"],
      // Signed before C187, so `/gemini` matches anywhere and SetChatopsMatch's example applies (C211).
      chatops: defaults.chatops.map(({ command, action }) => ({ command, action })),
    }
    const refused = editGuide.flatMap(({ kind, example }) => {
      const proposed = Result.getOrThrow(applyEdits(inForce, [example]))
      return agentProposalIssue(inForce, proposed) === undefined ? [] : [kind]
    })
    assert.deepStrictEqual(refused, ["RemoveGateLabel", "RemoveMergeLabel", "RemoveChatopsCommand"])
  })
})
