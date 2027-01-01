import { assert, describe, it } from "@effect/vitest"
import { Effect } from "effect"
import { Base64Url } from "effect/encoding"
import {
  approvalBatchChallenge,
  approvalBatchChange,
  approvalBatchKey,
  approvalGroupChallenge,
  approvalGroupChange,
  approvalGroupKey,
  intentActionNames,
  isHomogeneousApprovalGroup,
  sortBatchMembers,
} from "./approval-group"

const intent = (
  actions: ReadonlyArray<{ readonly action: string; readonly mode: string; readonly targets: Record<string, unknown> }>,
  agentId = "laptop-claude",
) => ({
  agentId,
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

describe("generalized burst batching (approval.batch)", () => {
  it("extracts lowercased agentId across heterogeneous gates and actions", () => {
    assert.strictEqual(
      approvalBatchKey(intent([{ action: "worker.deploy", mode: "ask", targets: { account: "acc" } }], "Laptop-Claude")),
      "laptop-claude",
    )
    assert.isNull(approvalBatchKey(intent([], "")))
    assert.isNull(approvalBatchKey(null))
  })

  it("distinguishes homogeneous approval.group from heterogeneous approval.batch", () => {
    const a = {
      gate: "github",
      intent: intent([{ action: "pr.merge", mode: "ask", targets: { repo: "octo/hello", pr: 1 } }]),
    }
    const b = {
      gate: "github",
      intent: intent([{ action: "pr.merge", mode: "ask", targets: { repo: "octo/hello", pr: 2 } }]),
    }
    const c = {
      gate: "cloudflare",
      intent: intent([{ action: "worker.deploy", mode: "ask", targets: { account: "acc1" } }]),
    }
    assert.isTrue(isHomogeneousApprovalGroup([a, b]))
    assert.isFalse(isHomogeneousApprovalGroup([a, c]))
    assert.isFalse(isHomogeneousApprovalGroup([a]))
    assert.isFalse(
      isHomogeneousApprovalGroup([
        a,
        { gate: "github", intent: intent([{ action: "label.add", mode: "ask", targets: { repo: "octo/hello", label: "bug" } }]) },
      ]),
    )
  })

  it("pins high-impact members to the top while preserving createdAt order within each tier", () => {
    const sorted = sortBatchMembers([
      { id: "apr_low_1", highImpact: false, createdAt: 10 },
      { id: "apr_hi_2", highImpact: true, createdAt: 30 },
      { id: "apr_low_2", highImpact: false, createdAt: 20 },
      { id: "apr_hi_1", highImpact: true, createdAt: 5 },
    ])
    assert.deepStrictEqual(
      sorted.map((m) => m.id),
      ["apr_hi_1", "apr_hi_2", "apr_low_1", "apr_low_2"],
    )
  })

  it("extracts asked action names and falls back to all action names", () => {
    assert.deepStrictEqual(
      intentActionNames(
        intent([
          { action: "read", mode: "allow", targets: {} },
          { action: "pr.merge", mode: "ask", targets: {} },
        ]),
      ),
      ["pr.merge"],
    )
    assert.deepStrictEqual(intentActionNames(intent([{ action: "read", mode: "allow", targets: {} }])), ["read"])
  })

  it.effect("produces distinct canonical JSON and SHA-256 challenges for approval.group vs approval.batch", () =>
    Effect.gen(function* () {
      const members = [
        { id: "apr_0000000000000001", digest: new Uint8Array(32).fill(1) },
        { id: "apr_0000000000000002", digest: new Uint8Array(32).fill(2) },
      ]
      const groupChange = approvalGroupChange(members)
      const batchChange = approvalBatchChange(members)
      assert.include(groupChange, `"kind":"approval.group"`)
      assert.include(batchChange, `"kind":"approval.batch"`)
      assert.notStrictEqual(groupChange, batchChange)
      const gc = Base64Url.encode(yield* approvalGroupChallenge(members))
      const bc = Base64Url.encode(yield* approvalBatchChallenge(members))
      assert.notStrictEqual(gc, bc)
    }),
  )
})
