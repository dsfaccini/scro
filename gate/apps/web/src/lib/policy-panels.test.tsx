import { readFileSync } from "node:fs"
import { fileURLToPath } from "node:url"
import { assert, describe, it } from "@effect/vitest"
import { renderToStaticMarkup } from "react-dom/server"
import { GatePanelErrorBoundary } from "../components/GatePanelErrorBoundary"
import {
  createGatePanelRegistry,
  type GateLoader,
  getLazyGatePanel,
  isLazyGateId,
  type LazyGateId,
  lazyGateIds,
  loadGatePanel,
} from "./policy-panels"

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
  "PolarPolicyPanel",
  "RailwayPolicyPanel",
  "SlackPolicyPanel",
  "SsbrokerPolicyPanel",
  "SshPolicyPanel",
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
  "@scro/core/polar",
  "@scro/core/railway",
  "@scro/core/slack",
  "@scro/core/ssbroker",
  "@scro/core/ssh",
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
    // Single persistent <Suspense> + GatePanelErrorBoundary wraps both GitHub and lazy gate branches (no 14-bundle hover fan-out).
    assert.strictEqual([...source.matchAll(/<Suspense\b/g)].length, 1)
    assert.include(source, "<GatePanelErrorBoundary")
    assert.notInclude(source, "preloadServedGatePanels")
    assert.notInclude(source, "onPointerEnter")
  })

  it("keeps non-GitHub provider schemas and action tables out of lib/policy-view.ts", () => {
    const source = readLocal("./policy-view.ts")
    for (const mod of nonGithubCoreModules) {
      assert.isFalse(source.includes(`"${mod}"`), `lib/policy-view.ts must not statically import ${mod}`)
    }
  })

  it("registers all 15 lazy gate panels and deduplicates in-flight dynamic loads", () => {
    assert.strictEqual(lazyGateIds.length, 15)
    assert.isFalse(isLazyGateId("github"))
    assert.isFalse(isLazyGateId("unknown"))
    for (const id of lazyGateIds) {
      assert.isTrue(isLazyGateId(id))
      assert.isDefined(getLazyGatePanel(id))
    }
    const first = loadGatePanel("pg")
    const second = loadGatePanel("pg")
    assert.strictEqual(first, second)
  })

  it("evicts both promise and React.lazy wrapper on failure so retries are never poisoned", async () => {
    let attempts = 0
    const Panel = () => <div>Loaded</div>
    const stubLoader: GateLoader = () => Promise.resolve({ default: Panel })
    const loaders: Record<LazyGateId, GateLoader> = {
      aws: () => {
        attempts += 1
        if (attempts === 1) return Promise.reject(new Error("chunk network error"))
        return Promise.resolve({ default: Panel })
      },
      gcp: stubLoader,
      googleworkspace: stubLoader,
      azure: stubLoader,
      cloudflare: stubLoader,
      railway: stubLoader,
      fly: stubLoader,
      hetzner: stubLoader,
      slack: stubLoader,
      ssbroker: stubLoader,
      polar: stubLoader,
      llm: stubLoader,
      mcp: stubLoader,
      pg: stubLoader,
      ssh: stubLoader,
    }
    const registry = createGatePanelRegistry(loaders)
    const firstComponent = registry.getComponent("aws")
    assert.strictEqual(registry.getComponent("aws"), firstComponent)

    let failed = false
    try {
      await registry.load("aws")
    } catch {
      failed = true
    }
    assert.isTrue(failed)
    assert.strictEqual(attempts, 1)

    // While failed, the rejection stays cached so React's synchronous transition retry commits the ErrorBoundary cleanly.
    assert.strictEqual(registry.getComponent("aws"), firstComponent)

    // Calling reset (as GatePanelErrorBoundary Retry or gate-switch does) evicts both promise and React.lazy wrapper.
    registry.reset("aws")
    const retriedComponent = registry.getComponent("aws")
    assert.notStrictEqual(retriedComponent, firstComponent)
    const loaded = await registry.load("aws")
    assert.strictEqual(loaded.default, Panel)
    assert.strictEqual(attempts, 2)
  })

  it("GatePanelErrorBoundary renders children normally and exposes recovery fallback when failed", () => {
    const okHtml = renderToStaticMarkup(
      <GatePanelErrorBoundary resetKey="aws" gatePick={<span className="gate-pick">AWS</span>} onRetry={() => undefined}>
        <p>Panel content</p>
      </GatePanelErrorBoundary>,
    )
    assert.include(okHtml, "Panel content")

    const errorState = GatePanelErrorBoundary.getDerivedStateFromError()
    assert.deepStrictEqual(errorState, { failed: true })
    assert.deepStrictEqual(
      GatePanelErrorBoundary.getDerivedStateFromProps(
        { resetKey: "github", onRetry: () => undefined, children: null },
        { failed: true, prevResetKey: "fly" },
      ),
      { failed: false, prevResetKey: "github" },
    )
    assert.isNull(
      GatePanelErrorBoundary.getDerivedStateFromProps(
        { resetKey: "fly", onRetry: () => undefined, children: null },
        { failed: true, prevResetKey: "fly" },
      ),
    )
  })

  it("sets scrollbar-gutter: stable on html in both gate and vault stylesheets", () => {
    const gateCss = readLocal("../styles.css")
    const vaultCss = readLocal("../../../../../proxy/internal/admin/assets/style.css")
    assert.match(gateCss, /html\s*\{[^}]*scrollbar-gutter:\s*stable\s*;/s)
    assert.match(vaultCss, /html\s*\{[^}]*scrollbar-gutter:\s*stable\s*;/s)
  })
})
