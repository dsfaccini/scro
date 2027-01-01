import { assert, describe, it } from "@effect/vitest"
import { computeScopeDelta } from "./scope-delta"

const ghApproval = (id: string, action: string, targets: Record<string, unknown>, mode = "ask") => ({
  id,
  gate: "github",
  intent: {
    agentId: "laptop",
    actions: [{ action, mode, targets }],
  },
})

describe("4-bucket ScopeDelta (computeScopeDelta)", () => {
  it("classifies an exact replacement into COVERED_EXACT with no escalation required", () => {
    const delta = computeScopeDelta(
      [ghApproval("apr_1", "label.add", { repo: "octo/hello", label: "bug" })],
      [
        {
          memberKey: "m0",
          gate: "github",
          action: "label.add",
          scope: { action: "label.add", repo: "octo/hello", wholeRepo: false, targets: { label: "bug" } },
        },
      ],
    )
    assert.lengthOf(delta.coveredExact, 1)
    assert.lengthOf(delta.widenedScope, 0)
    assert.lengthOf(delta.addedAction, 0)
    assert.lengthOf(delta.uncoveredOriginal, 0)
    assert.isFalse(delta.requiresEscalationConfirm)
    assert.isTrue(delta.showReplacesFraming)
  })

  it("classifies wildcard, wholeRepo, and dropped target constraints as WIDENED_SCOPE and requires escalation", () => {
    const delta = computeScopeDelta(
      [
        ghApproval("apr_1", "pr.merge", { repo: "octo/hello", pr: 12, base: "main", fork: false, sensitive: false }),
        {
          id: "apr_2",
          gate: "cloudflare",
          intent: {
            agentId: "laptop",
            actions: [{ action: "worker.deploy", mode: "ask", targets: { account: "acc1", resource: "web-staging" } }],
          },
        },
      ],
      [
        {
          memberKey: "m0",
          gate: "github",
          action: "pr.merge",
          scope: { action: "pr.merge", repo: "octo/hello", wholeRepo: false, targets: { base: "main", fork: false, sensitive: false } },
        },
        {
          memberKey: "m1",
          gate: "cloudflare",
          action: "worker.deploy",
          scope: { action: "worker.deploy", account: "acc1", resource: "web-*" },
        },
      ],
    )
    assert.lengthOf(delta.coveredExact, 0)
    assert.lengthOf(delta.widenedScope, 2)
    assert.lengthOf(delta.addedAction, 0)
    assert.lengthOf(delta.uncoveredOriginal, 0)
    assert.isTrue(delta.requiresEscalationConfirm)
    assert.isFalse(delta.showReplacesFraming)
    assert.include(delta.widenedScope[0]?.reasons.join(" ") ?? "", "pr=12")
    assert.include(delta.widenedScope[1]?.reasons.join(" ") ?? "", "web-*")
  })

  it("classifies new actions as ADDED_ACTION and non-matching originals as UNCOVERED_ORIGINAL", () => {
    const delta = computeScopeDelta(
      [ghApproval("apr_1", "label.add", { repo: "octo/hello", label: "bug" })],
      [
        {
          memberKey: "m0",
          gate: "github",
          action: "label.add",
          scope: { action: "label.add", repo: "octo/hello", wholeRepo: false, targets: { label: "chore" } },
        },
      ],
    )
    assert.lengthOf(delta.coveredExact, 0)
    assert.lengthOf(delta.widenedScope, 0)
    assert.lengthOf(delta.addedAction, 1)
    assert.lengthOf(delta.uncoveredOriginal, 1)
    assert.isTrue(delta.requiresEscalationConfirm)
    assert.isFalse(delta.showReplacesFraming)
  })

  it("detects sensitive/wholeRepo/anyCommit flags as widening and keeps benign exclusions exact", () => {
    const exactWithExclusions = computeScopeDelta(
      [ghApproval("apr_1", "pr.merge", { repo: "octo/hello", pr: 7, base: "main" })],
      [
        {
          memberKey: "m0",
          gate: "github",
          action: "pr.merge",
          scope: { action: "pr.merge", repo: "octo/hello", wholeRepo: false, targets: { pr: 7, base: "main", fork: false, sensitive: false } },
        },
      ],
    )
    assert.lengthOf(exactWithExclusions.coveredExact, 1)
    assert.isFalse(exactWithExclusions.requiresEscalationConfirm)

    const widenedCommit = computeScopeDelta(
      [ghApproval("apr_2", "git.push", { repo: "octo/hello", branch: "main", sha: "abc123" })],
      [
        {
          memberKey: "m0",
          gate: "github",
          action: "git.push",
          scope: { action: "git.push", repo: "octo/hello", anyCommit: true, targets: { branch: "main" } },
        },
      ],
    )
    assert.lengthOf(widenedCommit.widenedScope, 1)
    assert.isTrue(widenedCommit.requiresEscalationConfirm)
  })

  it("fails closed when an original approval has no comparable actions", () => {
    const delta = computeScopeDelta(
      [{ id: "apr_empty", gate: "github", intent: null }],
      [
        {
          memberKey: "m0",
          gate: "github",
          action: "label.add",
          scope: { action: "label.add", repo: "octo/hello", targets: { label: "bug" } },
        },
      ],
    )
    assert.lengthOf(delta.uncoveredOriginal, 1)
    assert.lengthOf(delta.addedAction, 1)
    assert.isTrue(delta.requiresEscalationConfirm)
    assert.isFalse(delta.showReplacesFraming)
  })
})
