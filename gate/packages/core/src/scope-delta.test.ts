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
  it("classifies an exact single-use replacement into COVERED_EXACT with no escalation required", () => {
    const delta = computeScopeDelta(
      [ghApproval("apr_1", "label.add", { repo: "octo/hello", label: "bug" })],
      [
        {
          memberKey: "m0",
          gate: "github",
          action: "label.add",
          scope: { action: "label.add", repo: "octo/hello", wholeRepo: false, targets: { label: "bug" } },
          defaultLimit: { minutes: 15, uses: 1 },
          maxLimit: { minutes: 15, uses: 1 },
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

  it("blocks member-shadowing exploit when an exact member is paired with a wholeRepo sibling", () => {
    const delta = computeScopeDelta(
      [ghApproval("apr_1", "label.add", { repo: "octo/hello", label: "bug" })],
      [
        {
          memberKey: "m0",
          gate: "github",
          action: "label.add",
          scope: { action: "label.add", repo: "octo/hello", wholeRepo: false, targets: { label: "bug" } },
        },
        {
          memberKey: "m1",
          gate: "github",
          action: "label.add",
          scope: { action: "label.add", repo: "octo/hello", wholeRepo: true, targets: {} },
        },
      ],
    )
    assert.lengthOf(delta.coveredExact, 1)
    assert.lengthOf(delta.widenedScope, 1)
    assert.strictEqual(delta.widenedScope[0]?.memberKey, "m1")
    assert.isTrue(delta.requiresEscalationConfirm)
    assert.isFalse(delta.showReplacesFraming)
  })

  it("catches dropped boolean safety exclusions and flipped true exclusions as WIDENED_SCOPE", () => {
    const droppedForced = computeScopeDelta(
      [ghApproval("apr_1", "git.push", { repo: "octo/hello", branch: "main", forced: false, sensitive: false })],
      [
        {
          memberKey: "m0",
          gate: "github",
          action: "git.push",
          scope: { action: "git.push", repo: "octo/hello", wholeRepo: false, targets: { branch: "main", sensitive: false } },
        },
      ],
    )
    assert.lengthOf(droppedForced.widenedScope, 1)
    assert.include(droppedForced.widenedScope[0]?.reasons.join(" ") ?? "", "forced=false")
    assert.isTrue(droppedForced.requiresEscalationConfirm)

    const addedFork = computeScopeDelta(
      [ghApproval("apr_2", "pr.merge", { repo: "octo/hello", pr: 12, base: "main", fork: false })],
      [
        {
          memberKey: "m0",
          gate: "github",
          action: "pr.merge",
          scope: { action: "pr.merge", repo: "octo/hello", wholeRepo: false, targets: { pr: 12, base: "main", fork: true } },
        },
      ],
    )
    assert.lengthOf(addedFork.widenedScope, 1)
    assert.include(addedFork.widenedScope[0]?.reasons.join(" ") ?? "", "fork=true")
    assert.isTrue(addedFork.requiresEscalationConfirm)
  })

  it("extracts top-level target fields on Cloudflare/Fly/Railway and fails closed on widening flags or unknown fields", () => {
    // Cloudflare top-level account & resource fields.
    const cfExact = computeScopeDelta(
      [
        {
          id: "apr_cf",
          gate: "cloudflare",
          intent: {
            agentId: "laptop",
            actions: [{ action: "worker.deploy", mode: "ask", account: "acc1", resource: "web-staging" }],
          },
        },
      ],
      [
        {
          memberKey: "m0",
          gate: "cloudflare",
          action: "worker.deploy",
          scope: { action: "worker.deploy", account: "acc1", resource: "web-staging" },
        },
      ],
    )
    assert.lengthOf(cfExact.coveredExact, 1)
    assert.isFalse(cfExact.requiresEscalationConfirm)

    // Widening flags across multiple gates.
    const multiWidened = computeScopeDelta(
      [
        {
          id: "apr_mcp",
          gate: "mcp",
          intent: {
            agentId: "laptop",
            actions: [{ action: "tool.call", mode: "ask", targets: { tool: "read_file", schemaSha256: "abc" } }],
          },
        },
        {
          id: "apr_polar",
          gate: "polar",
          intent: {
            agentId: "laptop",
            actions: [{ action: "refund.create", mode: "ask", targets: { product: "pro", maxAmount: 500, currency: "usd" } }],
          },
        },
        {
          id: "apr_slack",
          gate: "slack",
          intent: {
            agentId: "laptop",
            actions: [{ action: "message.post", mode: "ask", targets: { channel: "C123" } }],
          },
        },
      ],
      [
        {
          memberKey: "m0",
          gate: "mcp",
          action: "tool.call",
          scope: { action: "tool.call", targets: { tool: "read_file" } }, // drops schemaSha256
        },
        {
          memberKey: "m1",
          gate: "polar",
          action: "refund.create",
          scope: { action: "refund.create", targets: { product: "pro", maxAmount: 1000, currency: "eur" } },
        },
        {
          memberKey: "m2",
          gate: "slack",
          action: "message.post",
          scope: { action: "message.post", broadcast: true, targets: { channel: "C123" } },
        },
      ],
    )
    assert.lengthOf(multiWidened.widenedScope, 3)
    assert.isTrue(multiWidened.requiresEscalationConfirm)

    // Unknown scope field fails closed.
    const unknownField = computeScopeDelta(
      [ghApproval("apr_u", "label.add", { repo: "octo/hello", label: "bug" })],
      [
        {
          memberKey: "m0",
          gate: "github",
          action: "label.add",
          scope: { action: "label.add", repo: "octo/hello", customMysteryFlag: true, targets: { label: "bug" } },
        },
      ],
    )
    assert.lengthOf(unknownField.widenedScope, 1)
    assert.isTrue(unknownField.requiresEscalationConfirm)

    // Width other than "exact" fails closed.
    const nonExactWidth = computeScopeDelta(
      [
        {
          id: "apr_hz",
          gate: "hetzner",
          intent: { agentId: "laptop", actions: [{ action: "server.create", mode: "ask", targets: { name: "box-1" } }] },
        },
      ],
      [
        {
          memberKey: "m0",
          gate: "hetzner",
          action: "server.create",
          scope: { action: "server.create", width: "namePrefix", namePrefix: "box-", targets: { name: "box-1" } },
        },
      ],
    )
    assert.lengthOf(nonExactWidth.widenedScope, 1)
    assert.isTrue(nonExactWidth.requiresEscalationConfirm)
  })

  it("flags a Cloudflare member wider than the replaced request as WIDENED_SCOPE, whatever it leaves out", () => {
    const action = { action: "security.write", mode: "ask", account: "acc1", zoneId: "z1", zone: "example.com" }
    for (const resource of ["ruleset/rs_1", "setting/security_header", "setting/*", "ruleset*"]) {
      for (const scope of [
        { width: "anyOperation", targets: { account: "acc1", zone: "example.com" } },
        { width: "anyInZone", targets: { account: "acc1", zoneId: "z1", zone: "example.com", resource: "*" } },
      ]) {
        const delta = computeScopeDelta(
          [{ id: "apr_cf", gate: "cloudflare", intent: { agentId: "laptop", actions: [{ ...action, resource }] } }],
          [{ memberKey: "m0", gate: "cloudflare", action: "security.write", scope: { action: "security.write", ...scope }, maxLimit: { minutes: 15, uses: 1 } }],
        )
        assert.deepStrictEqual([delta.coveredExact.length, delta.widenedScope.length, delta.uncoveredOriginal.length], [0, 1, 0])
        assert.isTrue(delta.requiresEscalationConfirm)
        assert.isFalse(delta.showReplacesFraming)
        assert.match(delta.widenedScope[0]?.reasons.join("\n") ?? "", /resource=/)
      }
    }
  })

  it("treats multi-use grants (uses > 1) and group/multi-agent audience as WIDENED_SCOPE", () => {
    const multiUse = computeScopeDelta(
      [ghApproval("apr_1", "label.add", { repo: "octo/hello", label: "bug" })],
      [
        {
          memberKey: "m0",
          gate: "github",
          action: "label.add",
          scope: { action: "label.add", repo: "octo/hello", wholeRepo: false, targets: { label: "bug" } },
          maxLimit: { minutes: 30, uses: 5 },
        },
      ],
    )
    assert.lengthOf(multiUse.widenedScope, 1)
    assert.include(multiUse.widenedScope[0]?.reasons.join(" ") ?? "", "multiple uses")
    assert.isTrue(multiUse.requiresEscalationConfirm)

    const groupAud = computeScopeDelta(
      [ghApproval("apr_2", "label.add", { repo: "octo/hello", label: "bug" })],
      [
        {
          memberKey: "m0",
          gate: "github",
          action: "label.add",
          scope: { action: "label.add", repo: "octo/hello", wholeRepo: false, targets: { label: "bug" } },
          audience: "group",
          allowedAgents: ["laptop", "ci-box"],
        },
      ],
    )
    assert.lengthOf(groupAud.widenedScope, 1)
    const reasons = groupAud.widenedScope[0]?.reasons.join(" ") ?? ""
    assert.include(reasons, "session group")
    assert.include(reasons, "2 machines")
    assert.isTrue(groupAud.requiresEscalationConfirm)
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
    assert.lengthOf(delta.widenedScope, 1)
    assert.lengthOf(delta.uncoveredOriginal, 1)
    assert.isTrue(delta.requiresEscalationConfirm)
    assert.isFalse(delta.showReplacesFraming)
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

  it("detects single-machine cross-agent transfer via allowedAgents or scope.agentId", () => {
    const byAllowedAgents = computeScopeDelta(
      [{ id: "apr_a1", gate: "github", intent: { agentId: "agent-a", actions: [{ action: "label.add", mode: "ask", targets: { repo: "octo/hello", label: "bug" } }] } }],
      [
        {
          memberKey: "m0",
          gate: "github",
          action: "label.add",
          allowedAgents: ["agent-b"],
          scope: { action: "label.add", repo: "octo/hello", wholeRepo: false, targets: { label: "bug" } },
        },
      ],
    )
    assert.lengthOf(byAllowedAgents.coveredExact, 0)
    assert.lengthOf(byAllowedAgents.widenedScope, 1)
    assert.include(byAllowedAgents.widenedScope[0]?.reasons.join(" ") ?? "", "different agent")
    assert.isTrue(byAllowedAgents.requiresEscalationConfirm)

    const byScopeAgent = computeScopeDelta(
      [{ id: "apr_a2", gate: "github", intent: { agentId: "agent-a", actions: [{ action: "label.add", mode: "ask", targets: { repo: "octo/hello", label: "bug" } }] } }],
      [
        {
          memberKey: "m0",
          gate: "github",
          action: "label.add",
          scope: { action: "label.add", agentId: "agent-b", repo: "octo/hello", wholeRepo: false, targets: { label: "bug" } },
        },
      ],
    )
    assert.lengthOf(byScopeAgent.coveredExact, 0)
    assert.lengthOf(byScopeAgent.widenedScope, 1)
    assert.include(byScopeAgent.widenedScope[0]?.reasons.join(" ") ?? "", "different agent")
    assert.isTrue(byScopeAgent.requiresEscalationConfirm)
  })

  it("flags any non-exact *Match value and string baseModel as WIDENED_SCOPE", () => {
    for (const opMatch of ["upload", "anyAction"]) {
      const res = computeScopeDelta(
        [{ id: "apr_aws1", gate: "aws", intent: { agentId: "laptop", actions: [{ action: "s3.write", mode: "ask", targets: { bucket: "b1" } }] } }],
        [
          {
            memberKey: "m0",
            gate: "aws",
            action: "s3.write",
            scope: { action: "s3.write", targets: { bucket: "b1", operationMatch: opMatch } },
          },
        ],
      )
      assert.lengthOf(res.coveredExact, 0, opMatch)
      assert.lengthOf(res.widenedScope, 1, opMatch)
      assert.include(res.widenedScope[0]?.reasons.join(" ") ?? "", `operationMatch=${opMatch}`)
      assert.isTrue(res.requiresEscalationConfirm)
    }

    const llmBase = computeScopeDelta(
      [{ id: "apr_llm1", gate: "llm", intent: { agentId: "laptop", actions: [{ action: "messages.create", mode: "ask", targets: { model: "claude-3-5-sonnet-20241022" } }] } }],
      [
        {
          memberKey: "m0",
          gate: "llm",
          action: "messages.create",
          scope: { action: "messages.create", targets: { model: "claude-3-5-sonnet-20241022", modelMatch: "baseModel", baseModel: "anthropic.claude-3-5-sonnet" } },
        },
      ],
    )
    assert.lengthOf(llmBase.coveredExact, 0)
    assert.lengthOf(llmBase.widenedScope, 1)
    const reasons = llmBase.widenedScope[0]?.reasons.join(" ") ?? ""
    assert.include(reasons, "modelMatch=baseModel")
    assert.include(reasons, "base model family")
    assert.isTrue(llmBase.requiresEscalationConfirm)
  })

  it("classifies session/group/machine audience transitions accurately", () => {
    const sessionId = "fw:abc12345678:g_run1/m_sess1"
    const groupId = "fw:abc12345678:g_run1"
    const otherSessionId = "fw:abc12345678:g_run1/m_sess2"
    const baseMember = {
      memberKey: "m0",
      gate: "github",
      action: "label.add",
      scope: { action: "label.add", repo: "octo/hello", wholeRepo: false, targets: { label: "bug" } },
      defaultLimit: { minutes: 15, uses: 1 },
      maxLimit: { minutes: 15, uses: 1 },
    }
    const sessionOrig = { ...ghApproval("apr_sess", "label.add", { repo: "octo/hello", label: "bug" }), instanceId: sessionId }
    const machineOrig = { ...ghApproval("apr_mach", "label.add", { repo: "octo/hello", label: "bug" }), instanceId: null }

    // 1. session -> machine: WIDENED_SCOPE
    const sessToMachine = computeScopeDelta([sessionOrig], [{ ...baseMember, audience: "machine", groupId: null }])
    assert.lengthOf(sessToMachine.coveredExact, 0)
    assert.lengthOf(sessToMachine.widenedScope, 1)
    assert.include(sessToMachine.widenedScope[0]?.reasons.join(" ") ?? "", "machine-wide")
    assert.isTrue(sessToMachine.requiresEscalationConfirm)
    assert.isFalse(sessToMachine.showReplacesFraming)

    // 2. session -> group: WIDENED_SCOPE
    const sessToGroup = computeScopeDelta([sessionOrig], [{ ...baseMember, audience: "group", groupId }])
    assert.lengthOf(sessToGroup.coveredExact, 0)
    assert.lengthOf(sessToGroup.widenedScope, 1)
    assert.include(sessToGroup.widenedScope[0]?.reasons.join(" ") ?? "", "session group")
    assert.isTrue(sessToGroup.requiresEscalationConfirm)
    assert.isFalse(sessToGroup.showReplacesFraming)

    // 3. session -> same session: COVERED_EXACT
    const sessToSame = computeScopeDelta([sessionOrig], [{ ...baseMember, audience: "session", groupId: sessionId }])
    assert.lengthOf(sessToSame.coveredExact, 1)
    assert.lengthOf(sessToSame.widenedScope, 0)
    assert.isFalse(sessToSame.requiresEscalationConfirm)
    assert.isTrue(sessToSame.showReplacesFraming)

    // 3b. session -> different session: WIDENED_SCOPE
    const sessToOther = computeScopeDelta([sessionOrig], [{ ...baseMember, audience: "session", groupId: otherSessionId }])
    assert.lengthOf(sessToOther.coveredExact, 0)
    assert.lengthOf(sessToOther.widenedScope, 1)
    assert.include(sessToOther.widenedScope[0]?.reasons.join(" ") ?? "", "different session")
    assert.isTrue(sessToOther.requiresEscalationConfirm)

    // 4. machine -> session: narrowing (non-widening COVERED_EXACT)
    const machToSession = computeScopeDelta([machineOrig], [{ ...baseMember, audience: "session", groupId: sessionId }])
    assert.lengthOf(machToSession.coveredExact, 1)
    assert.lengthOf(machToSession.widenedScope, 0)
    assert.isFalse(machToSession.requiresEscalationConfirm)
    assert.isTrue(machToSession.showReplacesFraming)
  })
})
