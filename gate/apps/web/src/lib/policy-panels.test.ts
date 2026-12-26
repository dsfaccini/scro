import { readFileSync } from "node:fs"
import { fileURLToPath } from "node:url"
import { assert, describe, it } from "@effect/vitest"
import { isLazyGateId, lazyGateIds, lazyGatePanels, loadGatePanel } from "./policy-panels"

const readLocal = (relative: string) => readFileSync(fileURLToPath(new URL(relative, import.meta.url)), "utf8")

const nonDefaultPanelNames: ReadonlyArray<string> = [
  "AwsPolicyPanel",
  "AzurePolicyPanel",
  "CloudflarePolicyPanel",
  "FlyPolicyPanel",
  "GcpPolicyPanel",
  "GoogleWorkspacePolicyPanel",
  "HetznerPolicyPanel",
  "LlmPolicyPanel",
  "McpPolicyPanel",
  "PgPolicyPanel",
  "RailwayPolicyPanel",
  "SlackPolicyPanel",
]

const nonGithubCoreModules: ReadonlyArray<string> = [
  "@scro/core/aws",
  "@scro/core/azure",
  "@scro/core/cloudflare",
  "@scro/core/fly",
  "@scro/core/gcp",
  "@scro/core/googleworkspace",
  "@scro/core/hetzner",
  "@scro/core/llm",
  "@scro/core/mcp",
  "@scro/core/pg",
  "@scro/core/railway",
  "@scro/core/slack",
]

describe("/policy code splitting and layout stability", () => {
  it("keeps non-default gate policy panels out of static imports in routes/policy.tsx", () => {
    const source = readLocal("../routes/policy.tsx")
    for (const panel of nonDefaultPanelNames) {
      assert.isFalse(
        new RegExp(`^import\\b.*\\b${panel}\\b`, "m").test(source),
        `routes/policy.tsx must not statically import ${panel}`,
      )
    }
    for (const mod of nonGithubCoreModules) {
      assert.isFalse(source.includes(`"${mod}"`), `routes/policy.tsx must not statically import ${mod}`)
    }
  })

  it("keeps non-GitHub provider schemas and action tables out of lib/policy-view.ts", () => {
    const source = readLocal("./policy-view.ts")
    for (const mod of nonGithubCoreModules) {
      assert.isFalse(source.includes(`"${mod}"`), `lib/policy-view.ts must not statically import ${mod}`)
    }
  })

  it("registers all 12 lazy gate panels and deduplicates in-flight dynamic loads", () => {
    assert.strictEqual(lazyGateIds.length, 12)
    assert.isFalse(isLazyGateId("github"))
    assert.isFalse(isLazyGateId("unknown"))
    for (const id of lazyGateIds) {
      assert.isTrue(isLazyGateId(id))
      assert.isDefined(lazyGatePanels[id])
    }
    const first = loadGatePanel("pg")
    const second = loadGatePanel("pg")
    assert.strictEqual(first, second)
  })

  it("sets scrollbar-gutter: stable on html in both gate and vault stylesheets", () => {
    const gateCss = readLocal("../styles.css")
    const vaultCss = readLocal("../../../../../proxy/internal/admin/assets/style.css")
    assert.match(gateCss, /html\s*\{[^}]*scrollbar-gutter:\s*stable\s*;/s)
    assert.match(vaultCss, /html\s*\{[^}]*scrollbar-gutter:\s*stable\s*;/s)
  })
})
