/**
 * Cross-gate unit checks for shared `ScopeAxis` descriptors (`#69` Part 2),
 * `#76` `observable` metadata validation, `widthCaps` completeness across AWS
 * & GCP (Development-lane note), and `none-wins` guard on built-in
 * `widthCap === "none"` (Security-lane N1).
 */
import { assert, describe, it } from "@effect/vitest"
import { Schema } from "effect"
import { awsActions, awsGrantCapFor, awsScopeAxes, AwsGrantWidth } from "./aws"
import { azureScopeAxes } from "./azure"
import { cloudflareActions, cloudflareGrantCapFor, CloudflareGrantWidth, cloudflareScopeAxes, isCloudflareZoneWidth } from "./cloudflare"
import { flyScopeAxes } from "./fly"
import { gcpActions, gcpGrantCapFor, gcpScopeAxes, GcpGrantWidth } from "./gcp"
import { githubScopeAxes } from "./github"
import { workspaceScopeAxes } from "./googleworkspace"
import { hetznerScopeAxes } from "./hetzner"
import { polarScopeAxes } from "./polar"
import { slackScopeAxes } from "./slack"
import { ssbrokerScopeAxes } from "./ssbroker"
import { llmActions, llmGrantCapFor, LlmGrantWidth, llmScopeAxes } from "./llm"
import { mcpScopeAxes } from "./mcp"
import { composableGrantCapForWith, type ActionMeta } from "./policy"
import { railwayScopeAxes } from "./railway"
import { entityChipsFromAxes, isValidObservablePattern, ScopeAxis } from "./scope-axis"

const decodeAxis = Schema.decodeUnknownSync(ScopeAxis)

describe("shared ScopeAxis descriptors (#69 Part 2)", () => {
  const allGateAxes: ReadonlyArray<readonly [string, ReadonlyArray<ScopeAxis>]> = [
    ["aws", awsScopeAxes],
    ["gcp", gcpScopeAxes],
    ["googleworkspace", workspaceScopeAxes],
    ["azure", azureScopeAxes],
    ["cloudflare", cloudflareScopeAxes],
    ["fly", flyScopeAxes],
    ["railway", railwayScopeAxes],
    ["github", githubScopeAxes],
    ["hetzner", hetznerScopeAxes],
    ["slack", slackScopeAxes],
    ["ssbroker", ssbrokerScopeAxes],
    ["polar", polarScopeAxes],
    ["llm", llmScopeAxes],
    ["mcp", mcpScopeAxes],
  ]

  it("validates every gate's ScopeAxis schema and anchored #76 observable regexes", () => {
    for (const [gate, axes] of allGateAxes) {
      assert.isAbove(axes.length, 0, `${gate} should declare at least one ScopeAxis`)
      for (const axis of axes) {
        const decoded = decodeAxis(axis)
        assert.strictEqual(decoded.id, axis.id)
        if (decoded.observable !== undefined) {
          assert.isTrue(
            isValidObservablePattern(decoded.observable.valuePattern),
            `${gate}.${axis.id} observable.valuePattern must be anchored and compile: ${decoded.observable.valuePattern}`,
          )
        }
      }
    }
  })

  it("builds verified target chips from axes and skips empty/unknown sentinels (D29)", () => {
    const chips = entityChipsFromAxes(awsScopeAxes, {
      model: "global.amazon.ergo-1.0",
      region: "us-east-1",
      bucket: "(none)",
      secret: "(unknown)",
      parameter: "",
      // Extra untrusted/unrelated key must never produce a chip.
      agentNote: "evil-injected-text",
    })
    assert.deepStrictEqual(chips, [
      { tone: "a", label: "Model", text: "global.amazon.ergo-1.0" },
      { tone: "b", label: "Region", text: "us-east-1" },
    ])
  })
})

describe("widthCaps completeness & none-wins guard (PR #80 follow-ups)", () => {
  it("asserts every widened AWS and GCP width literal has an explicit widthCaps entry", () => {
    const awsInvokeCaps = awsActions["bedrock.invoke"].widthCaps ?? {}
    const awsAsyncCaps = awsActions["bedrock.async_invoke"].widthCaps ?? {}
    for (const width of AwsGrantWidth.literals) {
      if (width === "exact") continue
      if (width !== "keyPrefix") {
        assert.isDefined(awsInvokeCaps[width], `aws bedrock.invoke missing explicit widthCaps[${width}]`)
      }
      if (width !== "exactAnyOp") {
        assert.isDefined(awsAsyncCaps[width], `aws bedrock.async_invoke missing explicit widthCaps[${width}]`)
      }
    }
    const gcpInvokeCaps = gcpActions["vertex.invoke"].widthCaps ?? {}
    for (const width of GcpGrantWidth.literals) {
      if (width === "exact") continue
      assert.isDefined(gcpInvokeCaps[width], `gcp vertex.invoke missing explicit widthCaps[${width}]`)
    }
    const cfInvokeCaps = cloudflareActions["ai.invoke"].widthCaps ?? {}
    for (const width of CloudflareGrantWidth.literals) {
      if (isCloudflareZoneWidth(width)) continue
      assert.isDefined(cfInvokeCaps[width], `cloudflare ai.invoke missing explicit widthCaps[${width}]`)
    }
    const llmInvokeCaps = llmActions["llm.invoke"].widthCaps ?? {}
    for (const width of LlmGrantWidth.literals) {
      if (width === "exact") continue
      assert.isDefined(llmInvokeCaps[width], `llm llm.invoke missing explicit widthCaps[${width}]`)
    }
  })

  it("enforces none-wins when a built-in widthCap is none even with a policy override (N1)", () => {
    const fakeMeta = (_action: "x"): ActionMeta => ({
      description: "test",
      defaultMode: "ask",
      grantCap: { minutes: 60, uses: 10 },
      widthCaps: { widened: "none", narrow: { minutes: 30, uses: 5 } },
      capReason: "test",
      locked: false,
      conditions: [],
    })
    // Built-in widthCap "none" cannot be overridden by a policy override.
    assert.strictEqual(
      composableGrantCapForWith(fakeMeta, { grantCaps: [{ action: "x", cap: { minutes: 15, uses: 2 } }] }, "x", "widened"),
      "none",
    )
    assert.strictEqual(
      composableGrantCapForWith(fakeMeta, { grantCaps: [] }, "x", "widened"),
      "none",
    )
    // Tightening override clamps narrow via minCap; looser override stays capped at built-in widthCap.
    assert.deepStrictEqual(
      composableGrantCapForWith(fakeMeta, { grantCaps: [{ action: "x", cap: { minutes: 10, uses: 20 } }] }, "x", "narrow"),
      { minutes: 10, uses: 5 },
    )
    assert.deepStrictEqual(
      composableGrantCapForWith(fakeMeta, { grantCaps: [{ action: "x", cap: { minutes: 120, uses: 50 } }] }, "x", "narrow"),
      { minutes: 30, uses: 5 },
    )
    // Also verify real AWS & GCP helpers honor override "none" and base "none".
    assert.strictEqual(
      awsGrantCapFor({ grantCaps: [{ action: "bedrock.invoke", cap: "none" }] }, "bedrock.invoke", "baseModel"),
      "none",
    )
    assert.strictEqual(
      gcpGrantCapFor({ grantCaps: [{ action: "vertex.invoke", cap: "none" }] }, "vertex.invoke", "anyModel"),
      "none",
    )
    assert.strictEqual(
      cloudflareGrantCapFor({ grantCaps: [{ action: "ai.invoke", cap: "none" }] }, "ai.invoke", "anyModel"),
      "none",
    )
    assert.strictEqual(
      cloudflareGrantCapFor({ grantCaps: [{ action: "ai.invoke", cap: "none" }] }, "ai.invoke", "modelFamily"),
      "none",
    )
    assert.strictEqual(
      llmGrantCapFor({ grantCaps: [{ action: "llm.invoke", cap: "none" }] }, "llm.invoke", "anyModel"),
      "none",
    )
    assert.strictEqual(
      llmGrantCapFor({ grantCaps: [{ action: "llm.invoke", cap: "none" }] }, "llm.invoke", "modelFamily"),
      "none",
    )
  })
})
