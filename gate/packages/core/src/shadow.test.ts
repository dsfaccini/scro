import { assert, describe, it } from "@effect/vitest"
import { awsDefaultPolicy, awsShadowWarnings } from "./aws"
import { azureDefaultPolicy, azureShadowWarnings } from "./azure"
import {
  type CloudflareCallAction,
  cloudflareDefaultPolicy,
  type CloudflarePolicy,
  cloudflareShadowedAddedRules,
  cloudflareShadowWarnings,
  evaluateCloudflare,
} from "./cloudflare"
import { flyDefaultPolicy, type FlyPolicy, flyShadowedAddedRules, flyShadowWarnings } from "./fly"
import { gcpDefaultPolicy, gcpShadowWarnings } from "./gcp"
import { type ClassifiedAction, defaultPolicy, evaluateAction, githubShadowWarnings, type Policy } from "./github"
import { workspaceDefaultPolicy, workspaceShadowWarnings } from "./googleworkspace"
import { hetznerDefaultPolicy, hetznerShadowWarnings } from "./hetzner"
import { llmDefaultPolicy, llmShadowWarnings } from "./llm"
import { mcpDefaultPolicy, mcpShadowWarnings } from "./mcp"
import { railwayDefaultPolicy, railwayShadowWarnings } from "./railway"
import { classifyEmptyDiff } from "./shadow"
import { polarDefaultPolicy, polarShadowWarnings } from "./polar"
import { slackDefaultPolicy, slackShadowWarnings } from "./slack"
import { ssbrokerDefaultPolicy, ssbrokerShadowWarnings } from "./ssbroker"

const accountId = "0123456789abcdef0123456789abcdef"

const cfAccountRead: CloudflareCallAction = {
  action: "read",
  operationId: "accounts-account-details",
  account: accountId,
  zoneId: undefined,
  zone: undefined,
  resource: "",
  unknown: [],
  unresolved: [],
  lookups: [],
}

describe("incomparable stricter-rule shadow detection (#158)", () => {
  it("warns when an allow omits resource against an incomparable deny with resource: *", () => {
    const policy: CloudflarePolicy = {
      rules: [
        { action: "read", mode: "allow", account: accountId, when: { agent: "A" } },
        { action: "read", mode: "deny", account: "*", resource: "*", when: { agent: "A" } },
      ],
      grantCaps: [],
    }
    // Confirm the evaluator really denies the request because neither rule dominates.
    assert.strictEqual(evaluateCloudflare(policy, { agentId: "A", actions: [cfAccountRead] }).mode, "deny")

    const warnings = cloudflareShadowWarnings(policy)
    assert.lengthOf(warnings, 1)
    const [w] = warnings
    assert.isDefined(w)
    if (w === undefined) return
    assert.strictEqual(w.rule, 0)
    assert.strictEqual(w.shadowedBy, 1)
    assert.deepStrictEqual(w.addFields, [{ field: "resource", value: "*" }])
    assert.include(w.message, "Never takes effect")
    assert.include(w.message, w.shadowedByText)
    assert.include(w.message, '"resource": "*"')
    assert.include(w.message, "this allow rule")
  })

  it("emits no warning under true dominance when the allow is narrower on every field", () => {
    const withResourceStar: CloudflarePolicy = {
      rules: [
        { action: "read", mode: "allow", account: accountId, resource: "*", when: { agent: "A" } },
        { action: "read", mode: "deny", account: "*", resource: "*", when: { agent: "A" } },
      ],
      grantCaps: [],
    }
    assert.strictEqual(evaluateCloudflare(withResourceStar, { agentId: "A", actions: [cfAccountRead] }).mode, "allow")
    assert.deepStrictEqual(cloudflareShadowWarnings(withResourceStar), [])

    const denyOmitsBoth: CloudflarePolicy = {
      rules: [
        { action: "read", mode: "allow", account: accountId, when: { agent: "A" } },
        { action: "read", mode: "deny", when: { agent: "A" } },
      ],
      grantCaps: [],
    }
    assert.strictEqual(evaluateCloudflare(denyOmitsBoth, { agentId: "A", actions: [cfAccountRead] }).mode, "allow")
    assert.deepStrictEqual(cloudflareShadowWarnings(denyOmitsBoth), [])
  })

  it("emits no incomparable warning when the deny dominates or only covers a narrower subset", () => {
    // Deny is strictly narrower on account — allow still wins on every other account.
    const narrowerDeny: CloudflarePolicy = {
      rules: [
        { action: "read", mode: "allow", account: "*", resource: "*" },
        { action: "read", mode: "deny", account: accountId, resource: "*" },
      ],
      grantCaps: [],
    }
    assert.deepStrictEqual(cloudflareShadowWarnings(narrowerDeny), [])

    // Deny dominates allow on every dimension (not incomparable — no field on allow beats deny).
    const dominatingDeny: CloudflarePolicy = {
      rules: [
        { action: "read", mode: "allow" },
        { action: "read", mode: "deny", account: "*", resource: "*" },
      ],
      grantCaps: [],
    }
    assert.deepStrictEqual(cloudflareShadowWarnings(dominatingDeny), [])
  })

  it("lists all missing fields when a stricter rule sets multiple wildcard dimensions", () => {
    const policy: CloudflarePolicy = {
      rules: [
        { action: "read", mode: "allow", account: accountId },
        { action: "read", mode: "deny", account: "*", zone: "*", resource: "*", when: { agent: "*" } },
      ],
      grantCaps: [],
    }
    const [w] = cloudflareShadowWarnings(policy)
    assert.isDefined(w)
    assert.deepStrictEqual(w?.addFields, [
      { field: "when.agent", value: "*" },
      { field: "zone", value: "*" },
      { field: "resource", value: "*" },
    ])
    assert.include(w?.message, '"agent": "*" in "when"')
    assert.include(w?.message, '"zone": "*"')
    assert.include(w?.message, '"resource": "*"')
  })

  it("detects incomparable shadowing across Fly, AWS, GCP, Railway, Hetzner, and GitHub without false positives on Azure vault", () => {
    // Fly: allow app without resource vs deny org:* resource:*
    const flyWarnings = flyShadowWarnings({
      rules: [
        { action: "machine.write", mode: "allow", app: "web-staging" },
        { action: "machine.write", mode: "deny", org: "*", resource: "*" },
      ],
      grantCaps: [],
    })
    assert.lengthOf(flyWarnings, 1)
    assert.deepStrictEqual(flyWarnings[0]?.addFields, [
      { field: "org", value: "*" },
      { field: "resource", value: "*" },
    ])

    // Azure: vault: "*" only matches Key Vault calls, so it does NOT cover an ARM rule omitting vault.
    assert.deepStrictEqual(
      azureShadowWarnings({
        rules: [
          { action: "resource.write", mode: "allow", resourceGroup: "rg-dev" },
          { action: "resource.write", mode: "deny", vault: "*" },
        ],
        grantCaps: [],
      }),
      [],
    )
    // Azure: resource: "*" DOES cover omitted resource on resource.write.
    const azureWarnings = azureShadowWarnings({
      rules: [
        { action: "resource.write", mode: "allow", resourceGroup: "rg-dev" },
        { action: "resource.write", mode: "deny", resource: "*" },
      ],
      grantCaps: [],
    })
    assert.lengthOf(azureWarnings, 1)
    assert.deepStrictEqual(azureWarnings[0]?.addFields, [{ field: "resource", value: "*" }])

    // GitHub: allow workflow.dispatch with workflow condition omitting ref vs deny with ref: "*"
    const ghWarnings = githubShadowWarnings({
      ...defaultPolicy(["acme"]),
      rules: [
        ...defaultPolicy(["acme"]).rules,
        { action: "workflow.dispatch", repo: "acme/web", when: { workflow: "docs.yml" }, mode: "allow" },
      ],
    })
    assert.isTrue(ghWarnings.some((w) => w.addFields.some((f) => f.field === "when.ref" && f.value === "*")))
  })

  it("includes narrowing action when a single-unlocked-action wildcard ties with a specific stricter action", () => {
    // GitHub `branch.*` (actionRank=1, only unlocked action is `branch.delete`) vs `branch.delete` (actionRank=2).
    const base = defaultPolicy(["acme"])
    const policy: Policy = {
      ...base,
      rules: [
        { action: "branch.*", repo: "acme/web", mode: "allow" },
        { action: "branch.delete", repo: "*", when: { branch: "*" }, mode: "deny" },
      ],
    }
    const req: ClassifiedAction = { action: "branch.delete", targets: { repo: "acme/web", branch: "feat" }, unresolved: [] }
    assert.strictEqual(evaluateAction(policy, "laptop", req).mode, "deny")

    const warnings = githubShadowWarnings(policy)
    assert.lengthOf(warnings, 1)
    assert.deepStrictEqual(warnings[0]?.addFields, [
      { field: "action", value: "branch.delete" },
      { field: "when.branch", value: "*" },
    ])
    assert.include(warnings[0]?.message, '"action": "branch.delete"')
    assert.include(warnings[0]?.message, '"branch": "*" in "when"')

    // Adding only `"branch": "*"` still loses (actionRank 1 < 2), so the warning MUST remain with action fix.
    const partialFix: Policy = {
      ...base,
      rules: [
        { action: "branch.*", repo: "acme/web", when: { branch: "*" }, mode: "allow" },
        { action: "branch.delete", repo: "*", when: { branch: "*" }, mode: "deny" },
      ],
    }
    assert.strictEqual(evaluateAction(partialFix, "laptop", req).mode, "deny")
    const partialWarnings = githubShadowWarnings(partialFix)
    assert.lengthOf(partialWarnings, 1)
    assert.deepStrictEqual(partialWarnings[0]?.addFields, [{ field: "action", value: "branch.delete" }])

    // Applying BOTH fixes makes the allow dominate the deny and clears the warning.
    const fullFix: Policy = {
      ...base,
      rules: [
        { action: "branch.delete", repo: "acme/web", when: { branch: "*" }, mode: "allow" },
        { action: "branch.delete", repo: "*", when: { branch: "*" }, mode: "deny" },
      ],
    }
    assert.strictEqual(evaluateAction(fullFix, "laptop", req).mode, "allow")
    assert.deepStrictEqual(githubShadowWarnings(fullFix), [])
  })

  it("reveals invisible and bidi characters in llm.other:... rules inside llmShadowWarnings", () => {
    const bidiAction = "llm.other:foo\u202ebar\u200b"
    const warnings = llmShadowWarnings({
      rules: [
        { action: bidiAction, provider: "openai", mode: "allow" },
        { action: bidiAction, provider: "*", model: "*", mode: "deny" },
      ],
      grantCaps: [],
    })
    assert.lengthOf(warnings, 1)
    const [w] = warnings
    assert.isDefined(w)
    if (w === undefined) return
    assert.notInclude(w.ruleText, "\u202e")
    assert.notInclude(w.ruleText, "\u200b")
    assert.notInclude(w.message, "\u202e")
    assert.notInclude(w.message, "\u200b")
    assert.include(w.ruleText, "U+202E")
    assert.include(w.ruleText, "U+200B")
  })

  it("detects when.agent: * shadowing on Hetzner and MCP without duplicate agent rank suppression", () => {
    const hetznerWarnings = hetznerShadowWarnings({
      rules: [
        { action: "server.create", server: "web-staging", mode: "allow" },
        { action: "server.create", server: "*", when: { agent: "*" }, mode: "deny" },
      ],
      grantCaps: [],
    })
    assert.lengthOf(hetznerWarnings, 1)
    assert.deepStrictEqual(hetznerWarnings[0]?.addFields, [{ field: "when.agent", value: "*" }])
    assert.deepStrictEqual(
      hetznerShadowWarnings({
        rules: [
          { action: "server.create", server: "web-staging", when: { agent: "*" }, mode: "allow" },
          { action: "server.create", server: "*", when: { agent: "*" }, mode: "deny" },
        ],
        grantCaps: [],
      }),
      [],
    )

    const mcpWarnings = mcpShadowWarnings({
      rules: [
        { action: "mcp.tool_call", tool: "search_docs", mode: "allow" },
        { action: "mcp.tool_call", tool: "*", when: { agent: "*" }, mode: "deny" },
      ],
      grantCaps: [],
    })
    assert.lengthOf(mcpWarnings, 1)
    assert.deepStrictEqual(mcpWarnings[0]?.addFields, [{ field: "when.agent", value: "*" }])
    assert.deepStrictEqual(
      mcpShadowWarnings({
        rules: [
          { action: "mcp.tool_call", tool: "search_docs", when: { agent: "*" }, mode: "allow" },
          { action: "mcp.tool_call", tool: "*", when: { agent: "*" }, mode: "deny" },
        ],
        grantCaps: [],
      }),
      [],
    )
  })

  it("emits zero shadow warnings on every gate's default policy", () => {
    assert.deepStrictEqual(cloudflareShadowWarnings(cloudflareDefaultPolicy), [])
    assert.deepStrictEqual(flyShadowWarnings(flyDefaultPolicy), [])
    assert.deepStrictEqual(railwayShadowWarnings(railwayDefaultPolicy), [])
    assert.deepStrictEqual(awsShadowWarnings(awsDefaultPolicy), [])
    assert.deepStrictEqual(gcpShadowWarnings(gcpDefaultPolicy), [])
    assert.deepStrictEqual(azureShadowWarnings(azureDefaultPolicy), [])
    assert.deepStrictEqual(hetznerShadowWarnings(hetznerDefaultPolicy), [])
    assert.deepStrictEqual(llmShadowWarnings(llmDefaultPolicy), [])
    assert.deepStrictEqual(mcpShadowWarnings(mcpDefaultPolicy), [])
    assert.deepStrictEqual(polarShadowWarnings(polarDefaultPolicy), [])
    assert.deepStrictEqual(slackShadowWarnings(slackDefaultPolicy), [])
    assert.deepStrictEqual(ssbrokerShadowWarnings(ssbrokerDefaultPolicy), [])
    assert.deepStrictEqual(workspaceShadowWarnings(workspaceDefaultPolicy), [])
    assert.deepStrictEqual(githubShadowWarnings(defaultPolicy(["acme"])), [])
  })
})

describe("empty-diff classification (#159)", () => {
  it("distinguishes matches_in_force, shadowed (incomparable and equal-rank), and redundant", () => {
    const baseline: FlyPolicy = {
      rules: [
        ...flyDefaultPolicy.rules,
        { action: "machine.write", mode: "deny", app: "web-prod", resource: "*" },
      ],
      grantCaps: [],
    }

    // 1. Identical policy
    assert.deepStrictEqual(
      classifyEmptyDiff({
        baseline,
        next: baseline,
        shadowWarnings: flyShadowWarnings(baseline),
        shadowedAdded: flyShadowedAddedRules(baseline, baseline),
      }),
      { emptyReason: "matches_in_force", shadowedRules: [] },
    )

    // 2. Added incomparable-shadowed rule (surfaced via shadowWarnings, not duplicated in shadowedRules)
    const withIncomparable: FlyPolicy = {
      rules: [
        ...baseline.rules,
        { action: "machine.write", mode: "allow", app: "web-prod", when: { agent: "ci" } },
      ],
      grantCaps: [],
    }
    const incWarnings = flyShadowWarnings(withIncomparable)
    assert.lengthOf(incWarnings, 1)
    assert.deepStrictEqual(
      classifyEmptyDiff({
        baseline,
        next: withIncomparable,
        shadowWarnings: incWarnings,
        shadowedAdded: flyShadowedAddedRules(baseline, withIncomparable),
      }),
      { emptyReason: "shadowed", shadowedRules: [] },
    )

    // 3. Added equal-rank-tied rule (surfaced in shadowedRules)
    const withEqualTie: FlyPolicy = {
      rules: [
        ...baseline.rules,
        { action: "machine.write", mode: "allow", app: "web-prod", resource: "*" },
      ],
      grantCaps: [],
    }
    const tieResult = classifyEmptyDiff({
      baseline,
      next: withEqualTie,
      shadowWarnings: flyShadowWarnings(withEqualTie),
      shadowedAdded: flyShadowedAddedRules(baseline, withEqualTie),
    })
    assert.strictEqual(tieResult.emptyReason, "shadowed")
    assert.lengthOf(tieResult.shadowedRules, 1)
    assert.include(tieResult.shadowedRules[0]?.ruleText, "allow machine.write")
    assert.include(tieResult.shadowedRules[0]?.shadowedByText, "deny machine.write")

    // 4. Added redundant rule (read is already allow by default)
    const withRedundant: FlyPolicy = {
      rules: [
        ...baseline.rules,
        { action: "read", mode: "allow", app: "web-prod" },
      ],
      grantCaps: [],
    }
    assert.deepStrictEqual(
      classifyEmptyDiff({
        baseline,
        next: withRedundant,
        shadowWarnings: flyShadowWarnings(withRedundant),
        shadowedAdded: flyShadowedAddedRules(baseline, withRedundant),
      }),
      { emptyReason: "redundant", shadowedRules: [] },
    )

    // Verify Cloudflare added shadowed detection works too
    const cfBase: CloudflarePolicy = {
      rules: [...cloudflareDefaultPolicy.rules, { action: "read", mode: "deny", account: "*", resource: "*", when: { agent: "A" } }],
      grantCaps: [],
    }
    const cfNext: CloudflarePolicy = {
      rules: [...cfBase.rules, { action: "read", mode: "allow", account: accountId, when: { agent: "A" } }],
      grantCaps: [],
    }
    assert.lengthOf(cloudflareShadowedAddedRules(cfBase, cfNext), 1)
  })
})
