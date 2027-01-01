import { assert, describe, it } from "@effect/vitest"
import { cloudflareActionNames, cloudflareActions } from "@scro/core/cloudflare"
import { createMemoryHistory, createRootRoute, createRouter, RouterProvider } from "@tanstack/react-router"
import { Effect } from "effect"
import { renderToStaticMarkup } from "react-dom/server"
import { decode, setUpPhone, TestWorld, worldLayer } from "../../test/harness"
import { extractGrantTargets } from "../server/now"
import { BundleDraftModal } from "./AllowedGrantCard"
import { PolicyRuleCard } from "./PolicyRuleCard"
import { PolicyToolbar } from "./PolicyToolbar"
import { RuleBuilderSheet } from "./RuleBuilderSheet"
import { makeRuleBuilderSchema } from "../lib/rule-builder-schema"
import { AllowedSection } from "./Now"
import { BundleViolationList } from "../lib/now-api"
import { createBundleProposalFromGrants } from "../server/bundles/handlers"

const cfSchema = makeRuleBuilderSchema({
  gate: "cloudflare",
  name: "Cloudflare",
  actionNames: cloudflareActionNames,
  meta: (a) => cloudflareActions[a],
  fields: [
    { key: "account", label: "Account", placeholder: "any account", dimensions: ["account"] },
    { key: "resource", label: "Worker / Resource", placeholder: "worker/*", dimensions: ["worker", "resource"] },
  ],
})

const noop = () => undefined

describe("Policy builder & Active Grants bridge UI", () => {
  it("renders compact single-row PolicyToolbar with provider icon, view toggle, and + Add rule", () => {
    const html = renderToStaticMarkup(
      <PolicyToolbar
        gate="cloudflare"
        gates={["github", "cloudflare"]}
        gateLabel="Cloudflare · v13 (3)"
        optionLabel={(id) => (id === "cloudflare" ? "Cloudflare · v13 (3)" : id)}
        viewMode="builder"
        onSelectGate={noop}
        onViewMode={noop}
        onAddRule={noop}
      />,
    )
    assert.include(html, 'class="policy-toolbar"')
    assert.include(html, 'aria-label="Structured rules"')
    assert.include(html, 'aria-label="Advanced JSON"')
    assert.include(html, 'aria-label="Add rule"')
    assert.include(html, "Cloudflare · v13 (3)")
  })

  it("renders rigid 2-row PolicyRuleCard with target chips, cap chip, and collapsible Scope note", () => {
    const html = renderToStaticMarkup(
      <ul>
        <PolicyRuleCard
          mode="allow"
          action="worker.deploy"
          targets={[
            { key: "account", label: "Account", value: "cf-staging" },
            { key: "resource", label: "Resource", value: "worker/sift" },
          ]}
          capText="1h · 20 uses"
          loopholes={[{ action: "worker.deploy", loophole: { risk: "Code can read bound secrets." } }]}
          onEdit={noop}
          onRemove={noop}
        />
      </ul>,
    )
    assert.include(html, 'class="rule-card"')
    assert.include(html, "worker.deploy")
    assert.include(html, "cf-staging")
    assert.include(html, "worker/sift")
    assert.include(html, "1h · 20 uses")
    assert.include(html, "Scope note")
    assert.include(html, 'aria-label="Edit worker.deploy"')
    assert.include(html, 'aria-label="Remove worker.deploy"')
  })

  it("renders 3-step RuleBuilderSheet with zero <input type=\"number\"> elements", () => {
    const html = renderToStaticMarkup(
      <RuleBuilderSheet
        open={true}
        schema={cfSchema}
        observed={[{ dimension: "account", partition: "cf", value: "cf-staging" }]}
        initial={{
          index: null,
          initialStep: 1,
          action: "worker.deploy",
          mode: "ask",
          values: { account: "cf-staging" },
          cap: { minutes: 45, uses: 10 },
          capConfigured: true,
        }}
        onSave={() => null}
        onClose={noop}
      />,
    )
    assert.include(html, "1 Action")
    assert.include(html, "2 Scope")
    assert.include(html, "3 Decision")
    assert.include(html, 'class="rule-sentence"')
    assert.notMatch(html, /type="number"/i)
  })

  it("extracts structured grant targets cleanly without parsing prose", () => {
    assert.deepStrictEqual(
      extractGrantTargets({
        action: "worker.deploy",
        account: "cf-staging",
        targets: { resource: "worker/sift", flag: true },
      }),
      { account: "cf-staging", resource: "worker/sift" },
    )
    assert.deepStrictEqual(extractGrantTargets(null), {})
  })

  it("renders AllowedGrantCard with multi-select checkbox, Promote link, and BundleDraftModal", async () => {
    const rootRoute = createRootRoute({
      component: () => (
        <>
          <AllowedSection
            allowed={[
              {
                kind: "until",
                id: "gr_cf_1",
                gate: "cloudflare",
                agentId: "devbox",
                reach: "deploy worker/sift",
                until: Date.now() + 30 * 60_000,
                approvalId: "apr_1",
                action: "worker.deploy",
                stillAsks: [],
                used: 3,
                uses: 20,
                loopholes: [{ action: "worker.deploy", loophole: { risk: "Should not render on Allowed." } }],
                onHold: null,
                targets: { account: "cf-staging", resource: "worker/sift" },
              },
            ]}
            count={1}
            onEnded={noop}
          />
          <BundleDraftModal
            open={true}
            grants={[
              {
                kind: "until",
                id: "gr_cf_1",
                gate: "cloudflare",
                agentId: "devbox",
                reach: "deploy worker/sift",
                until: Date.now() + 30 * 60_000,
                approvalId: "apr_1",
                action: "worker.deploy",
                stillAsks: [],
                used: 3,
                uses: 20,
                loopholes: [],
                onHold: null,
                targets: { account: "cf-staging", resource: "worker/sift" },
              },
            ]}
            onClose={noop}
            onCreated={noop}
          />
        </>
      ),
    })
    const router = createRouter({ routeTree: rootRoute, history: createMemoryHistory({ initialEntries: ["/"] }) })
    await router.load()
    const html = renderToStaticMarkup(<RouterProvider router={router} />)
    assert.include(html, 'class="allowed-grant-card"')
    assert.include(html, 'aria-label="Select worker.deploy grant"')
    assert.include(html, 'aria-label="Promote worker.deploy to policy rule"')
    assert.include(html, "cf-staging")
    assert.include(html, "worker/sift")
    assert.notInclude(html, "Should not render on Allowed.")
    assert.include(html, "Save 1 grant as bundle")
    assert.notMatch(html, /(?<![\w-])grant-card(?![\w-])/)
  })

  it.effect("POST /api/bundles/proposals refuses missing/inactive grants with explicit violations", () =>
    Effect.gen(function* () {
      const { browser } = yield* setUpPhone
      const res = yield* browser.post(createBundleProposalFromGrants, "/api/bundles/proposals", {
        name: "bad-bundle",
        grantIds: ["gr_missing_1"],
      })
      assert.strictEqual(res.status, 409)
      const body = yield* decode(BundleViolationList)(res)
      assert.isDefined(body.violations)
      assert.strictEqual(body.violations?.[0]?.code, "grant_not_live")
    }).pipe(Effect.provide(worldLayer(new TestWorld("signed")))),
  )
})
