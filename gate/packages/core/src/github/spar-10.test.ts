// spar-10 §1b and §1c (docs/reviews/spar-10.md): what freezes a PR's head branch, and what an agent's proposal
// cannot take away from it.
import { assert, describe, it } from "@effect/vitest"
import type { ClassifiedAction } from "./classified-action"
import { freezeTrigger } from "./freeze"
import { defaultPolicy, isMergeLabel, type Policy } from "./policy"
import { agentProposalIssue, diffLoosens, diffMergeLabels, policyDiff } from "./proposal-diff"

const base = defaultPolicy(["octo"])
const marked: Policy = { ...base, gateLabels: [...base.gateLabels, "ship-it"], mergeLabels: ["ship-it"] }

const labelAdd = (label: string, extra: Partial<ClassifiedAction["targets"]> = {}): ClassifiedAction => ({
  action: "label.add",
  targets: { repo: "octo/hello", pr: 12, label, ...extra },
  unresolved: [],
})

describe("spar-10 §1b: merge labels", () => {
  it("are gate labels a merge bot merges on: the built-in ones and those the person marks", () => {
    for (const label of ["automerge", "Auto-Merge", "ready-to-merge", "approved", "LGTM"]) assert.isTrue(isMergeLabel(base, label), label)
    assert.isFalse(isMergeLabel(base, "safe-to-test"))
    assert.isFalse(isMergeLabel(base, "ship-it"))
    assert.isTrue(isMergeLabel(marked, "ship-it"))
    // A label that is no gate label adds without asking, so its freeze would protect nothing.
    assert.isFalse(isMergeLabel({ ...base, gateLabels: base.gateLabels.filter((l) => l !== "approved") }, "approved"))
    assert.isFalse(isMergeLabel({ ...base, mergeLabels: ["ship-it"] }, "ship-it"))
  })

  it("freeze when added, not when removed, renamed onto, or not merge labels", () => {
    assert.deepStrictEqual(freezeTrigger(base, labelAdd("automerge")), { _tag: "MergeLabel", label: "automerge" })
    assert.deepStrictEqual(freezeTrigger(marked, labelAdd("ship-it")), { _tag: "MergeLabel", label: "ship-it" })
    assert.isUndefined(freezeTrigger(base, labelAdd("safe-to-test")))
    assert.isUndefined(freezeTrigger(base, { ...labelAdd("automerge"), action: "label.remove" }))
    assert.isUndefined(freezeTrigger(base, labelAdd("automerge", { renamedFrom: "bug" })))
  })

  it("an agent's proposal may mark one, never drop one, and the review counts dropping one as loosening", () => {
    assert.isUndefined(agentProposalIssue(base, { ...marked }))
    const issue = agentProposalIssue(marked, { ...marked, mergeLabels: [] })
    assert.deepStrictEqual(issue, {
      _tag: "HighImpact",
      kind: "merge-label",
      change: 'the merge label "ship-it" would no longer freeze a PR\'s head branch when added, so a bot could merge whatever an agent pushes after it',
    })
    assert.deepStrictEqual(diffMergeLabels(marked, base), [{ label: "ship-it", marked: false, loosens: true }])
    assert.deepStrictEqual(diffMergeLabels(base, marked), [{ label: "ship-it", marked: true, loosens: false }])
    assert.deepStrictEqual(diffMergeLabels(marked, { ...marked, mergeLabels: ["Ship-It"] }), [])
    assert.isTrue(diffLoosens(policyDiff(marked, { ...marked, mergeLabels: [] })))
  })
})

describe("spar-10 §1c: a bot told to approve", () => {
  it("freezes like a bot told to merge; a plain mention does not", () => {
    const approve: ClassifiedAction = {
      action: "review.approve",
      targets: { repo: "octo/hello", pr: 12, command: "@coderabbitai approve" },
      unresolved: [],
    }
    assert.deepStrictEqual(freezeTrigger(base, approve), { _tag: "BotCommand", command: "@coderabbitai approve", approves: true })
    const merge: ClassifiedAction = { ...approve, action: "pr.merge", targets: { ...approve.targets, command: "bors r+" } }
    assert.deepStrictEqual(freezeTrigger(base, merge), { _tag: "BotCommand", command: "bors r+", approves: false })
    const mention: ClassifiedAction = { ...approve, action: "bot.invoke", targets: { ...approve.targets, command: "@coderabbitai" } }
    assert.isUndefined(freezeTrigger(base, mention))
    // A person's own approving review pins nothing later: GitHub records it on the head it reviews.
    assert.isUndefined(freezeTrigger(base, { ...approve, targets: { repo: "octo/hello", pr: 12 } }))
  })
})
