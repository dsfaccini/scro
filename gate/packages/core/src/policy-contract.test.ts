/**
 * Policy contract suite across all 16 gates:
 * (a) Every gate policy Schema validator invokes `grantCapsIssue` and rejects
 *     duplicate overrides and overrides exceeding an action's ceiling (or any
 *     non-"none" override on a locked / grantCap:"none" action).
 * (b) `policyDiff` detects loosenings on unpinned/unresolved shadowing rules
 *     (`mcp` `when.schemaSha256`, `hetzner` unresolved `server: undefined`,
 *     and operation-qualified `<otherAction>:<op>` rules).
 */
import { assert, describe, it } from "@effect/vitest"
import { Schema } from "effect"
import { AwsPolicy, awsDefaultPolicy } from "./aws/policy"
import { AzurePolicy, azureDefaultPolicy } from "./azure/policy"
import { CloudflarePolicy, cloudflareDefaultPolicy } from "./cloudflare/policy"
import { FlyPolicy, flyDefaultPolicy } from "./fly/policy"
import { GcpPolicy, gcpDefaultPolicy } from "./gcp/policy"
import { Policy as GithubPolicy, defaultPolicy as githubDefaultPolicy } from "./github/policy"
import { WorkspacePolicy, workspaceDefaultPolicy } from "./googleworkspace/policy"
import {
  HetznerPolicy,
  type HetznerRule,
  hetznerAgentProposalIssue,
  hetznerDefaultPolicy,
  hetznerDiffLoosens,
  hetznerPolicyDiff,
} from "./hetzner/policy"
import { LlmPolicy, llmDefaultPolicy } from "./llm/policy"
import {
  McpPolicy,
  type McpRule,
  mcpAgentProposalIssue,
  mcpDefaultPolicy,
  mcpDiffLoosens,
  mcpPolicyDiff,
} from "./mcp/policy"
import { PgPolicy, pgDefaultPolicy } from "./pg/policy"
import { sshDefaultPolicy, SshPolicy } from "./ssh/policy"
import { PolarPolicy, polarDefaultPolicy } from "./polar/policy"
import { RailwayPolicy, railwayDefaultPolicy } from "./railway/policy"
import { RoutePolicy, routeDefaultPolicy } from "./route"
import { SlackPolicy, slackDefaultPolicy } from "./slack/policy"
import { SsbrokerPolicy, ssbrokerDefaultPolicy } from "./ssbroker/policy"

interface PolicyContractEntry {
  readonly gate: string
  readonly isValid: (input: unknown) => boolean
  readonly base: { readonly grantCaps: ReadonlyArray<unknown> }
  /** A single override that violates `grantCapsIssue` (either exceeds ceiling or raises a `none`/locked action). */
  readonly invalidOverride: { readonly action: string; readonly cap: { readonly minutes: number; readonly uses: number } }
  /** A valid override pair that repeats the same action twice (when duplicate check applies). */
  readonly duplicateOverride: { readonly action: string; readonly cap: "none" }
}

const overCeiling = { minutes: 24 * 60 + 1, uses: 1 }

const contracts: ReadonlyArray<PolicyContractEntry> = [
  {
    gate: "github",
    isValid: Schema.is(GithubPolicy),
    base: githubDefaultPolicy(["acme"]),
    invalidOverride: { action: "repo.delete", cap: { minutes: 5, uses: 1 } },
    duplicateOverride: { action: "repo.delete", cap: "none" },
  },
  {
    gate: "aws",
    isValid: Schema.is(AwsPolicy),
    base: awsDefaultPolicy,
    invalidOverride: { action: "object.put", cap: overCeiling },
    duplicateOverride: { action: "object.put", cap: "none" },
  },
  {
    gate: "gcp",
    isValid: Schema.is(GcpPolicy),
    base: gcpDefaultPolicy,
    invalidOverride: { action: "object.delete", cap: { minutes: 5, uses: 1 } },
    duplicateOverride: { action: "object.delete", cap: "none" },
  },
  {
    gate: "googleworkspace",
    isValid: Schema.is(WorkspacePolicy),
    base: workspaceDefaultPolicy,
    invalidOverride: { action: "mail.send", cap: overCeiling },
    duplicateOverride: { action: "mail.send", cap: "none" },
  },
  {
    gate: "azure",
    isValid: Schema.is(AzurePolicy),
    base: azureDefaultPolicy,
    invalidOverride: { action: "secret.write", cap: overCeiling },
    duplicateOverride: { action: "secret.write", cap: "none" },
  },
  {
    gate: "cloudflare",
    isValid: Schema.is(CloudflarePolicy),
    base: cloudflareDefaultPolicy,
    invalidOverride: { action: "dns.record_write", cap: overCeiling },
    duplicateOverride: { action: "dns.record_write", cap: "none" },
  },
  {
    gate: "railway",
    isValid: Schema.is(RailwayPolicy),
    base: railwayDefaultPolicy,
    invalidOverride: { action: "service.delete", cap: overCeiling },
    duplicateOverride: { action: "service.delete", cap: "none" },
  },
  {
    gate: "fly",
    isValid: Schema.is(FlyPolicy),
    base: flyDefaultPolicy,
    invalidOverride: { action: "app.delete", cap: overCeiling },
    duplicateOverride: { action: "app.delete", cap: "none" },
  },
  {
    gate: "hetzner",
    isValid: Schema.is(HetznerPolicy),
    base: hetznerDefaultPolicy,
    invalidOverride: { action: "server.delete", cap: overCeiling },
    duplicateOverride: { action: "server.delete", cap: "none" },
  },
  {
    gate: "slack",
    isValid: Schema.is(SlackPolicy),
    base: slackDefaultPolicy,
    invalidOverride: { action: "message.post", cap: overCeiling },
    duplicateOverride: { action: "message.post", cap: "none" },
  },
  {
    gate: "ssbroker",
    isValid: Schema.is(SsbrokerPolicy),
    base: ssbrokerDefaultPolicy,
    invalidOverride: { action: "broker.directory.publish", cap: { minutes: 5, uses: 1 } },
    duplicateOverride: { action: "broker.directory.publish", cap: "none" },
  },
  {
    gate: "polar",
    isValid: Schema.is(PolarPolicy),
    base: polarDefaultPolicy,
    invalidOverride: { action: "refund.create", cap: { minutes: 61, uses: 1 } },
    duplicateOverride: { action: "refund.create", cap: "none" },
  },
  {
    gate: "llm",
    isValid: Schema.is(LlmPolicy),
    base: llmDefaultPolicy,
    invalidOverride: { action: "llm.invoke", cap: overCeiling },
    duplicateOverride: { action: "llm.invoke", cap: "none" },
  },
  {
    gate: "mcp",
    isValid: Schema.is(McpPolicy),
    base: mcpDefaultPolicy,
    invalidOverride: { action: "mcp.tool_call", cap: overCeiling },
    duplicateOverride: { action: "mcp.tool_call", cap: "none" },
  },
  {
    gate: "pg",
    isValid: Schema.is(PgPolicy),
    base: pgDefaultPolicy,
    invalidOverride: { action: "pg.read", cap: overCeiling },
    duplicateOverride: { action: "pg.read", cap: "none" },
  },
  {
    gate: "ssh",
    isValid: Schema.is(SshPolicy),
    base: sshDefaultPolicy,
    invalidOverride: { action: "ssh.connect", cap: { minutes: 481, uses: 1 } },
    duplicateOverride: { action: "ssh.connect", cap: "none" },
  },
  {
    gate: "route",
    isValid: Schema.is(RoutePolicy),
    base: routeDefaultPolicy,
    invalidOverride: { action: "route.call", cap: { minutes: 61, uses: 10 } },
    duplicateOverride: { action: "route.call", cap: "none" },
  },
]

describe("policy contract suite (17 gates)", () => {
  it("covers all 17 served gates", () => {
    assert.deepStrictEqual(
      contracts.map((c) => c.gate).toSorted(),
      [
        "aws",
        "azure",
        "cloudflare",
        "fly",
        "gcp",
        "github",
        "googleworkspace",
        "hetzner",
        "llm",
        "mcp",
        "pg",
        "polar",
        "railway",
        "route",
        "slack",
        "ssbroker",
        "ssh",
      ],
    )
  })

  for (const contract of contracts) {
    it(`${contract.gate}: policy validator enforces grantCapsIssue`, () => {
      assert.isTrue(contract.isValid(contract.base), `${contract.gate} base policy must be valid`)
      assert.isTrue(
        contract.isValid({ ...contract.base, grantCaps: [contract.duplicateOverride] }),
        `${contract.gate} single valid override must decode so rejections prove grantCapsIssue ran`,
      )
      assert.isFalse(
        contract.isValid({ ...contract.base, grantCaps: [contract.invalidOverride] }),
        `${contract.gate} must reject grantCap override exceeding ceiling / raising none`,
      )
      assert.isFalse(
        contract.isValid({ ...contract.base, grantCaps: [contract.duplicateOverride, contract.duplicateOverride] }),
        `${contract.gate} must reject duplicate grantCap overrides`,
      )
    })
  }

  it("policyDiff detects unpinned/unresolved shadowing rules and operation-qualified rules", () => {
    // 1. MCP: removing an unpinned shadowing ask rule above a retained schemaSha256 allow rule.
    const pin = "b".repeat(64)
    const mcpPinned: McpRule = { action: "mcp.tool_call", credential: "srv-1", tool: "exec", when: { schemaSha256: pin }, mode: "allow" }
    const mcpShadow: McpRule = { action: "mcp.tool_call", credential: "srv-1", tool: "exec", when: { agent: "dev-*" }, mode: "ask" }
    const mcpBefore: McpPolicy = { ...mcpDefaultPolicy, rules: [...mcpDefaultPolicy.rules, mcpPinned, mcpShadow] }
    const mcpAfter: McpPolicy = { ...mcpDefaultPolicy, rules: [...mcpDefaultPolicy.rules, mcpPinned] }
    assert.isTrue(mcpDiffLoosens(mcpPolicyDiff(mcpBefore, mcpAfter)))
    assert.strictEqual(mcpAgentProposalIssue(mcpBefore, mcpAfter)?._tag, "HighImpact")

    // 2. MCP: operation-qualified mcp.list:<op> loosening.
    const mcpOpBefore: McpPolicy = { ...mcpDefaultPolicy, rules: [...mcpDefaultPolicy.rules, { action: "mcp.list:resources/list", mode: "deny" }] }
    assert.isTrue(mcpDiffLoosens(mcpPolicyDiff(mcpOpBefore, mcpDefaultPolicy)))

    // 3. Hetzner: removing a scoped shadowing ask rule above a wildcard allow rule on unresolved server.
    const hzWildcard: HetznerRule = { action: "server.delete", server: "*", mode: "allow" }
    const hzShadow: HetznerRule = { action: "server.delete", server: "db-*", mode: "ask" }
    const hzBefore: HetznerPolicy = { ...hetznerDefaultPolicy, rules: [...hetznerDefaultPolicy.rules, hzWildcard, hzShadow] }
    const hzAfter: HetznerPolicy = { ...hetznerDefaultPolicy, rules: [...hetznerDefaultPolicy.rules, hzWildcard] }
    assert.isTrue(hetznerDiffLoosens(hetznerPolicyDiff(hzBefore, hzAfter)))
    assert.strictEqual(hetznerAgentProposalIssue(hzBefore, hzAfter)?._tag, "HighImpact")

    // 4. Hetzner: operation-qualified api.call:<op> loosening.
    const hzOpBefore: HetznerPolicy = { ...hetznerDefaultPolicy, rules: [...hetznerDefaultPolicy.rules, { action: "api.call:firewalls.delete", mode: "deny" }] }
    assert.isTrue(hetznerDiffLoosens(hetznerPolicyDiff(hzOpBefore, hetznerDefaultPolicy)))
  })
})
