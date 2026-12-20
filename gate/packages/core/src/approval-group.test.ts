import { assert, describe, it } from "@effect/vitest"
import { approvalGroupKey } from "./approval-group"

const intent = (actions: ReadonlyArray<{ readonly action: string; readonly mode: string; readonly targets: Record<string, unknown> }>) => ({
  agentId: "laptop-claude",
  actions,
})

describe("the approval group (C487)", () => {
  it("groups the agent's one asked action on one repo, and nothing else", () => {
    const disable = { action: "workflow.manage", mode: "ask", targets: { repo: "octo/hello", workflow: "ci.yml" } }
    const key = approvalGroupKey(intent([disable]))
    assert.strictEqual(key, JSON.stringify(["laptop-claude", "workflow.manage", "octo/hello"]))
    assert.strictEqual(approvalGroupKey(intent([{ ...disable, targets: { repo: "octo/hello", workflow: "release.yml" } }])), key)
    assert.strictEqual(approvalGroupKey(intent([disable, { action: "read", mode: "allow", targets: { repo: "octo/hello" } }])), key)
    assert.isNull(approvalGroupKey(intent([disable, { action: "pr.merge", mode: "ask", targets: { repo: "octo/hello" } }])))
    assert.isNull(approvalGroupKey(intent([disable, { action: "read", mode: "allow", targets: { repo: "octo/other" } }])))
    assert.isNull(approvalGroupKey(intent([{ action: "repo.create", mode: "ask", targets: { owner: "octo" } }])))
    assert.isNull(approvalGroupKey(intent([])))
    assert.isNull(approvalGroupKey(null))
  })
})
