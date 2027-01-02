import { assert, describe, it } from "@effect/vitest"
import { InstanceId, maxBundleMembers, maxPendingBundleProposalsPerAgent } from "@scro/core"
import { cloudflareActionNames, cloudflareActions } from "@scro/core/cloudflare"
import { createMemoryHistory, createRootRoute, createRouter, RouterProvider } from "@tanstack/react-router"
import { Clock, Effect, Result, Schema } from "effect"
import { SqlClient } from "effect/sql"
import { renderToStaticMarkup } from "react-dom/server"
import { TestAgent } from "../../test/agent"
import { decode, newAuthenticator, setUp, signPolicy, tap, TestBrowser, TestWorld, vaultCall, worldLayer } from "../../test/harness"
import { defaultPolicy, type Policy } from "@scro/core/github"
import { sha256Base64Url } from "../server/crypto"
import { extractGrantTargets } from "../server/now"
import { BundleDraftModal } from "./AllowedGrantCard"
import { PolicyRuleCard } from "./PolicyRuleCard"
import { PolicyToolbar } from "./PolicyToolbar"
import { RuleBuilderSheet } from "./RuleBuilderSheet"
import { sshRuleBuilder } from "./SshPolicyPanel"
import { SshRule } from "@scro/core/ssh"
import { buildRuleObject, makeRuleBuilderSchema, unrepresentablePromoteBounds, valuesFromGrantTargets } from "../lib/rule-builder-schema"
import { AllowedSection } from "./Now"
import { BundleProposalFromGrantsReply, BundleViolationList } from "../lib/now-api"
import { createBundleProposalFromGrants } from "../server/bundles/handlers"
import { GrantBundles, uiProposalInstanceId } from "../server/bundles/store"
import { gatesLayer } from "../server/gates"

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

const insertLiveGrant = (input: {
  readonly id: string
  readonly gate: string
  readonly agentId: string
  readonly scope: Record<string, unknown>
  readonly minutes?: number
  readonly uses?: number
  readonly bundleActivationId?: string | null
}) =>
  Effect.gen(function* () {
    const sql = yield* SqlClient.SqlClient
    const now = yield* Clock.currentTimeMillis
    const approvalId = `apr_${input.id}`
    const expiresAt = now + (input.minutes ?? 30) * 60_000
    const uses = input.uses ?? 5
    if (input.bundleActivationId === undefined || input.bundleActivationId === null) {
      yield* sql`INSERT INTO approvals (id, agent_id, fingerprint, subject, intent, request_id, status, state, deadline, created_at, gate)
        VALUES (${approvalId}, ${input.agentId}, ${`fp_${input.id}`}, 'test', '{}', ${`req_${input.id}`}, 'approved', '{"_tag":"Approved"}', ${expiresAt}, ${now}, ${input.gate})`.pipe(
        Effect.orDie,
      )
    }
    yield* sql`INSERT INTO grants (id, approval_id, bundle_activation_id, agent_id, scope, created_at, expires_at, uses, used, revoked_at, gate, revoke_reason, group_id)
      VALUES (${input.id}, ${input.bundleActivationId ? null : approvalId}, ${input.bundleActivationId ?? null}, ${input.agentId}, ${JSON.stringify(input.scope)}, ${now}, ${expiresAt}, ${uses}, 0, NULL, ${input.gate}, NULL, NULL)`.pipe(
      Effect.orDie,
    )
  })

const labelGrantScope = (agentId: string, label = "bug", minutes = 30, uses = 5) => ({
  agentId,
  action: "label.add",
  repo: "octo/hello",
  wholeRepo: false,
  targets: { label },
  limit: { minutes, uses },
})

const baseGithubPolicy: Policy = {
  ...defaultPolicy(["octo"]),
  rules: [
    ...defaultPolicy(["octo"]).rules,
    { action: "label.add", repo: "octo/hello", when: { label: "bug" }, mode: "ask" },
    { action: "label.add", repo: "octo/hello", when: { label: "blocked" }, mode: "deny" },
  ],
}

const setupBundleWorld = Effect.gen(function* () {
  const browser = new TestBrowser()
  const phone = newAuthenticator()
  assert.strictEqual((yield* setUp(browser, phone)).status, 200)
  assert.strictEqual((yield* signPolicy(browser, phone, { base: null, policy: baseGithubPolicy, confirmLoosening: true })).status, 200)
  return { browser, phone, agent: new TestAgent("laptop") }
})

const BundleBegun = Schema.Struct({
  ceremony_id: Schema.String,
  model: Schema.Struct({
    signed: Schema.Struct({ change: Schema.String, nonce: Schema.String }),
  }),
})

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

  it("renders rigid 2-row PolicyRuleCard with all loophole warnings in collapsible Scope note", () => {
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
          loopholes={[
            { action: "worker.deploy", loophole: { risk: "Code can read bound secrets." } },
            { action: "worker.settings_write", loophole: { risk: "Bindings can expose another store." } },
          ]}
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
    assert.include(html, "Scope note (2)")
    assert.include(html, "Code can read bound secrets.")
    assert.include(html, "Bindings can expose another store.")
    assert.include(html, 'aria-label="Edit worker.deploy"')
    assert.include(html, 'aria-label="Remove worker.deploy"')
  })

  it("renders 3-step RuleBuilderSheet with <nav>, Default cap state, and zero <input type=\"number\">", () => {
    const html = renderToStaticMarkup(
      <RuleBuilderSheet
        open={true}
        schema={cfSchema}
        observed={[{ dimension: "account", partition: "cf", value: "cf-staging" }]}
        initial={{
          index: null,
          initialStep: 3,
          action: "worker.deploy",
          mode: "ask",
          values: { account: "cf-staging" },
          cap: null,
          capConfigured: false,
        }}
        onSave={() => null}
        onClose={noop}
      />,
    )
    assert.include(html, "<nav")
    assert.notInclude(html, 'role="tablist"')
    assert.include(html, 'aria-pressed="true">Default</button>')
    assert.include(html, 'aria-pressed="false">Once</button>')
    assert.notMatch(html, /type="number"/i)

    const wildcardHtml = renderToStaticMarkup(
      <RuleBuilderSheet
        open={true}
        schema={cfSchema}
        observed={[]}
        initial={{
          index: null,
          initialStep: 3,
          action: "worker.*",
          mode: "ask",
          values: {},
          cap: null,
          capConfigured: false,
        }}
        onSave={() => null}
        onClose={noop}
      />,
    )
    assert.notInclude(wildcardHtml, "Timed grant cap")
  })

  it("turns an SSH grant into a rule the SSH gate takes, and offers no allow", () => {
    const scope = { agentId: "Laptop", action: "ssh.connect", targetId: "build-box", remoteUser: "deploy", credentialId: "deploy-key", limit: { minutes: 60, uses: 5 } }
    const targets = extractGrantTargets(scope, "ssh")
    const values = valuesFromGrantTargets(sshRuleBuilder.fields, targets)
    assert.deepStrictEqual(values, { target: "build-box", user: "deploy", "when.agent": "laptop" })
    const promoteWarnings = unrepresentablePromoteBounds(sshRuleBuilder.fields, targets)
    assert.deepStrictEqual(promoteWarnings, ["credentialId"])
    const html = renderToStaticMarkup(
      <RuleBuilderSheet
        open={true}
        schema={sshRuleBuilder}
        observed={[]}
        initial={{ index: null, initialStep: 3, action: scope.action, mode: "ask", values, cap: null, capConfigured: false, promoteWarnings }}
        onSave={() => null}
        onClose={noop}
      />,
    )
    assert.include(html, "build-box")
    assert.include(html, "credentialId")
    assert.include(html, "Passkey tap to approve")
    assert.notInclude(html, "Phone tap to approve")
    assert.notInclude(html, "m-allow")
    const rule = (mode: "allow" | "ask" | "deny") =>
      Schema.decodeUnknownResult(SshRule)(buildRuleObject({ baseRule: undefined, fields: sshRuleBuilder.fields, action: scope.action, mode, values }))
    for (const mode of sshRuleBuilder.modes) {
      assert.deepStrictEqual(Result.getOrThrow(rule(mode)), { action: "ssh.connect", target: "build-box", user: "deploy", when: { agent: "laptop" }, mode })
    }
    assert.isTrue(Result.isFailure(rule("allow")))
  })

  it("reveals invisible characters in every schema, rule and grant string it shows", async () => {
    const bidi = "\u202e"
    const shown = "⟨U+202E⟩"
    const schema = {
      ...cfSchema,
      name: `Cloud${bidi}flare`,
      actions: cfSchema.actions.map((a) => ({
        ...a,
        description: `${a.description}${bidi}`,
        ...(a.loophole === undefined ? {} : { loophole: { risk: `risk${bidi}`, narrower: `narrower${bidi}` } }),
      })),
      fields: cfSchema.fields.map((f) => ({ ...f, label: `${f.label}${bidi}`, placeholder: `${f.placeholder}${bidi}` })),
    }
    const action = schema.actions.find((a) => a.loophole !== undefined)?.id ?? ""
    assert.notStrictEqual(action, "")
    const sheet = (initialStep: 1 | 2 | 3, mode: "ask" | "allow", ruleAction: string) =>
      renderToStaticMarkup(
        <RuleBuilderSheet
          open={true}
          schema={schema}
          observed={[]}
          initial={{
            index: null,
            initialStep,
            action: ruleAction,
            mode,
            values: {},
            cap: null,
            capConfigured: false,
            promoteWarnings: [`bound${bidi}`],
          }}
          onSave={() => null}
          onClose={noop}
        />,
      )
    const pages = [sheet(1, "ask", `worker${bidi}.x`), sheet(2, "ask", action), sheet(3, "allow", action)]
    for (const html of pages) assert.notInclude(html, bidi)
    assert.include(pages[0] ?? "", `worker${shown}.x`)
    assert.include(pages[0] ?? "", `Cloud${shown}flare`)
    assert.include(pages[1] ?? "", `bound${shown}`)
    assert.include(pages[1] ?? "", `Account${shown}`)
    assert.include(pages[2] ?? "", `risk${shown} narrower${shown}`)

    const rootRoute = createRootRoute({
      component: () => (
        <AllowedSection
          allowed={[
            {
              kind: "until",
              id: "gr_bidi",
              gate: "cloudflare",
              agentId: `dev${bidi}box`,
              reach: `deploy${bidi} worker`,
              until: Date.now() + 30 * 60_000,
              approvalId: "apr_bidi",
              action: `worker${bidi}.deploy`,
              stillAsks: [`secret${bidi}`],
              used: 0,
              uses: 5,
              loopholes: [],
              onHold: `paused${bidi}`,
              targets: {},
            },
          ]}
          count={1}
          onEnded={noop}
        />
      ),
    })
    const router = createRouter({ routeTree: rootRoute, history: createMemoryHistory({ initialEntries: ["/"] }) })
    await router.load()
    const card = renderToStaticMarkup(<RouterProvider router={router} />)
    assert.notInclude(card, bidi)
    for (const text of [`deploy${shown} worker`, `secret${shown}`, `paused${shown}`]) assert.include(card, text)
  })

  it("extracts gate-aware structured grant targets preserving agent, place, ARNs, pins, and booleans", () => {
    assert.deepStrictEqual(extractGrantTargets(null), {})

    // GitHub: preserves agent, repo, string targets, and boolean safety exclusions.
    assert.deepStrictEqual(
      extractGrantTargets(
        {
          agentId: "Laptop",
          action: "pr.merge",
          repo: "octo/web",
          wholeRepo: false,
          targets: { base: "main", forced: false, sensitive: false, fork: false, tagRun: false },
          limit: { minutes: 30, uses: 3 },
        },
        "github",
      ),
      {
        agent: "laptop",
        repo: "octo/web",
        base: "main",
        forced: "false",
        sensitive: "false",
        fork: "false",
        tagRun: "false",
      },
    )

    // Azure: preserves place.{subscription,resourceGroup,vault}.
    assert.deepStrictEqual(
      extractGrantTargets(
        {
          agentId: "devbox",
          action: "secret.read",
          width: "exact",
          rbacOperation: "microsoft.keyvault/vaults/secrets/readmetadata/action",
          place: { subscription: "sub-1", resourceGroup: "rg-prod", vault: "kv-main" },
          resource: "secrets/db",
          limit: { minutes: 30, uses: 5 },
        },
        "azure",
      ),
      {
        agent: "devbox",
        subscription: "sub-1",
        resourceGroup: "rg-prod",
        vault: "kv-main",
        resource: "secrets/db",
        rbacOperation: "microsoft.keyvault/vaults/secrets/readmetadata/action",
      },
    )

    // AWS: preserves account, object targets.*.arn, and targets.*.region.
    assert.deepStrictEqual(
      extractGrantTargets(
        {
          agentId: "ci",
          action: "object.put",
          operation: "PutObject",
          account: "123456789012",
          width: "exact",
          targets: { bucket: { name: "my-bucket", arn: "arn:aws:s3:::my-bucket", region: "us-east-1" } },
          facts: { decrypts: true },
          limit: { minutes: 15, uses: 5 },
        },
        "aws",
      ),
      {
        agent: "ci",
        account: "123456789012",
        region: "us-east-1",
        resource: "arn:aws:s3:::my-bucket",
        decrypts: "true",
      },
    )

    // MCP: maps target -> tool/uri/prompt and preserves schemaSha256 rug-pull pin.
    const sha = "a".repeat(64)
    assert.deepStrictEqual(
      extractGrantTargets(
        {
          agentId: "devbox",
          action: "mcp.tool_call",
          width: "tool",
          credential: "mcp-docs",
          target: "search_docs",
          schemaSha256: sha,
          limit: { minutes: 30, uses: 5 },
        },
        "mcp",
      ),
      {
        agent: "devbox",
        credential: "mcp-docs",
        tool: "search_docs",
        schemaSha256: sha,
      },
    )

    // Cloudflare: preserves secretBindings and multi-resources.
    assert.deepStrictEqual(
      extractGrantTargets(
        {
          agentId: "devbox",
          action: "worker.deploy",
          width: "anyOperation",
          targets: { account: "cf-staging", secretBindings: "false" },
          resources: ["worker/a", "worker/b"],
          limit: { minutes: 15, uses: 5 },
        },
        "cloudflare",
      ),
      {
        agent: "devbox",
        account: "cf-staging",
        secretBindings: "false",
        resources: "worker/a, worker/b",
      },
    )

    // Slack: preserves audience and broadcast.
    assert.deepStrictEqual(
      extractGrantTargets(
        {
          agentId: "devbox",
          action: "message.post",
          width: "conversationBroadcast",
          workspace: "T12345",
          conversation: "C12345678",
          audience: "public",
          broadcast: true,
          limit: { minutes: 15, uses: 5 },
        },
        "slack",
      ),
      {
        agent: "devbox",
        workspace: "T12345",
        conversation: "C12345678",
        audience: "public",
        broadcast: "true",
      },
    )

    // Google Workspace: preserves recipientDomain, recipient, file.
    assert.deepStrictEqual(
      extractGrantTargets(
        {
          agentId: "devbox",
          action: "file.share",
          width: "exact",
          targets: { file: "file-123", recipient: "ada@example.com", role: "reader" },
          limit: { minutes: 15, uses: 5 },
        },
        "googleworkspace",
      ),
      {
        agent: "devbox",
        file: "file-123",
        recipient: "ada@example.com",
        role: "reader",
      },
    )

    // Polar: preserves maxAmount, currency, paymentMethodId, revokeBenefits.
    assert.deepStrictEqual(
      extractGrantTargets(
        {
          agentId: "devbox",
          credential: "polar-main",
          action: "refund.create",
          width: "customer",
          customer: "cust-1",
          currency: "USD",
          maxAmount: 5000,
          revokeBenefits: false,
          paymentMethodId: "pm_123",
          limit: { minutes: 15, uses: 1 },
        },
        "polar",
      ),
      {
        agent: "devbox",
        credential: "polar-main",
        customer: "cust-1",
        currency: "USD",
        maxAmount: "5000",
        revokeBenefits: "false",
        paymentMethodId: "pm_123",
      },
    )

    // UI proposal owner sentinel is mathematically disjoint from proxy-verified InstanceId.
    assert.isFalse(Schema.is(InstanceId)(uiProposalInstanceId))
  })

  it("renders AllowedGrantCard with 44px checkbox wrap, Promote link, and BundleDraftModal", async () => {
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
    assert.include(html, 'class="allowed-grant-check-wrap"')
    assert.include(html, 'aria-label="Select worker.deploy grant"')
    assert.include(html, 'aria-label="Promote worker.deploy to policy rule"')
    assert.include(html, "cf-staging")
    assert.include(html, "worker/sift")
    assert.notInclude(html, "Should not render on Allowed.")
    assert.include(html, "Save 1 grant as bundle")
    assert.notMatch(html, /(?<![\w-])grant-card(?![\w-])/)
  })

  it("hides Promote button on generic route grants", async () => {
    const rootRoute = createRootRoute({
      component: () => (
        <AllowedSection
          allowed={[
            {
              kind: "until",
              id: "gr_route_1",
              gate: "route",
              agentId: "devbox",
              reach: "POST api.example.com/v1/items",
              until: Date.now() + 30 * 60_000,
              approvalId: "apr_route_1",
              action: "route.call",
              stillAsks: [],
              used: 0,
              uses: 5,
              loopholes: [],
              onHold: null,
              targets: { host: "api.example.com" },
            },
          ]}
          count={1}
          onEnded={noop}
        />
      ),
    })
    const router = createRouter({ routeTree: rootRoute, history: createMemoryHistory({ initialEntries: ["/"] }) })
    await router.load()
    const html = renderToStaticMarkup(<RouterProvider router={router} />)
    assert.notInclude(html, "promote-rule-btn")
    assert.notInclude(html, "Promote route.call to policy rule")
  })

  it.effect("POST /api/bundles/proposals: 201 happy path, bundleTemplateBegin, agent sameOwner isolation, and duplicate 409", () =>
    Effect.gen(function* () {
      const { browser, phone, agent } = yield* setupBundleWorld
      yield* insertLiveGrant({ id: "gr_ok_1", gate: "github", agentId: "laptop", scope: labelGrantScope("laptop") })

      const createdRes = yield* browser.post(createBundleProposalFromGrants, "/api/bundles/proposals", {
        name: "octo-labels",
        grantIds: ["gr_ok_1"],
        description: "Label bug PRs on octo/hello",
      })
      assert.strictEqual(createdRes.status, 201)
      const created = yield* decode(BundleProposalFromGrantsReply)(createdRes)
      assert.match(created.proposalId, /^bdp_[A-Za-z0-9_-]{22}$/)

      // Vault bundle_template.begin accepts the UI-created proposal cleanly.
      const begunRes = yield* vaultCall("bundle_template.begin", { proposal_id: created.proposalId })
      assert.strictEqual(begunRes.status, 200)
      const begun = yield* decode(BundleBegun)(begunRes)
      const assertion = yield* tap(phone, sha256Base64Url(begun.model.signed.change))
      const finished = yield* vaultCall("bundle_template.finish", {
        ceremony_id: begun.ceremony_id,
        confirm_loosening: true,
        confirm_high_impact: true,
        assertion,
      })
      assert.strictEqual(finished.status, 200)

      // Duplicate active template name fails with 409.
      const dupRes = yield* browser.post(createBundleProposalFromGrants, "/api/bundles/proposals", {
        name: "octo-labels",
        grantIds: ["gr_ok_1"],
      })
      assert.strictEqual(dupRes.status, 409)

      // Create another UI proposal and verify agent sameOwner isolation (cannot GET, list, or withdraw it).
      const isolatedRes = yield* browser.post(createBundleProposalFromGrants, "/api/bundles/proposals", {
        name: "octo-labels-2",
        grantIds: ["gr_ok_1"],
      })
      assert.strictEqual(isolatedRes.status, 201)
      const isolated = yield* decode(BundleProposalFromGrantsReply)(isolatedRes)

      const agentGet = yield* agent.call({ method: "GET", path: `/v1/agent/bundles/proposals/${isolated.proposalId}` })
      assert.strictEqual(agentGet.status, 404)
      const agentWithdraw = yield* agent.call({
        method: "POST",
        path: `/v1/agent/bundles/proposals/${isolated.proposalId}/withdraw`,
      })
      assert.strictEqual(agentWithdraw.status, 404)
      const bundles = yield* Effect.service(GrantBundles)
      const listed = yield* bundles.listProposalsByAgent("laptop", null)
      assert.isFalse(listed.some((p) => p.id === isolated.proposalId))
      const listedSpoof = yield* bundles.listProposalsByAgent("laptop", uiProposalInstanceId)
      assert.strictEqual(listedSpoof.length, 0)
    }).pipe(Effect.provide(worldLayer(new TestWorld("signed"), undefined, gatesLayer))),
  )

  it.effect("POST /api/bundles/proposals: enforces validation, mixed-machine 409, quota 429, and floor violations", () =>
    Effect.gen(function* () {
      const { browser } = yield* setupBundleWorld

      // Missing grant -> 409 grant_not_live.
      const missingRes = yield* browser.post(createBundleProposalFromGrants, "/api/bundles/proposals", {
        name: "bad-bundle",
        grantIds: ["gr_missing_1"],
      })
      assert.strictEqual(missingRes.status, 409)
      assert.strictEqual((yield* decode(BundleViolationList)(missingRes)).violations?.[0]?.code, "grant_not_live")

      // > maxBundleMembers -> 400.
      const tooManyRes = yield* browser.post(createBundleProposalFromGrants, "/api/bundles/proposals", {
        name: "too-many",
        grantIds: Array.from({ length: maxBundleMembers + 1 }, (_, i) => `gr_${i}`),
      })
      assert.strictEqual(tooManyRes.status, 400)

      // BundleDescription bounds: empty, >200 chars, control char -> 400.
      yield* insertLiveGrant({ id: "gr_desc_1", gate: "github", agentId: "laptop", scope: labelGrantScope("laptop") })
      for (const description of ["", "x".repeat(201), "bad\u0007desc", "  leading"]) {
        const badDesc = yield* browser.post(createBundleProposalFromGrants, "/api/bundles/proposals", {
          name: "bad-desc",
          grantIds: ["gr_desc_1"],
          description,
        })
        assert.strictEqual(badDesc.status, 400)
      }

      // Already bundled -> 409 already_bundled.
      const sql = yield* SqlClient.SqlClient
      const now = yield* Clock.currentTimeMillis
      yield* sql`INSERT INTO grant_bundle_templates (name, version, base_version, template_digest, description, allowed_agents, members, high_impact, status, change, signed_by, signer_key, nonce, signature, created_at)
        VALUES ('existing-act-tpl', 1, NULL, ${"a".repeat(64)}, NULL, '["laptop"]', '[]', 0, 'active', '{}', 'pk_1', 'k', 'n', '{}', ${now})`.pipe(Effect.orDie)
      yield* sql`INSERT INTO grant_bundle_activations (id, template_name, template_version, template_digest, agent_id, instance_id, group_id, display_hint, members, high_impact, status, created_at, deadline)
        VALUES ('bda_existing_act_00001', 'existing-act-tpl', 1, ${"a".repeat(64)}, 'laptop', NULL, NULL, NULL, '[]', 0, 'active', ${now}, ${now + 3_600_000})`.pipe(Effect.orDie)
      yield* insertLiveGrant({
        id: "gr_bundled_1",
        gate: "github",
        agentId: "laptop",
        scope: labelGrantScope("laptop"),
        bundleActivationId: "bda_existing_act_00001",
      })
      const bundledRes = yield* browser.post(createBundleProposalFromGrants, "/api/bundles/proposals", {
        name: "rebundle",
        grantIds: ["gr_bundled_1"],
      })
      assert.strictEqual(bundledRes.status, 409)
      assert.strictEqual((yield* decode(BundleViolationList)(bundledRes)).violations?.[0]?.code, "already_bundled")

      // Mixed-machine selection -> 409 mixed_machines.
      yield* insertLiveGrant({ id: "gr_mach_a", gate: "github", agentId: "laptop", scope: labelGrantScope("laptop") })
      yield* insertLiveGrant({ id: "gr_mach_b", gate: "github", agentId: "desktop", scope: labelGrantScope("desktop") })
      const mixedRes = yield* browser.post(createBundleProposalFromGrants, "/api/bundles/proposals", {
        name: "mixed-bundle",
        grantIds: ["gr_mach_a", "gr_mach_b"],
      })
      assert.strictEqual(mixedRes.status, 409)
      const mixedBody = yield* decode(BundleViolationList)(mixedRes)
      assert.isTrue(mixedBody.violations?.some((v) => v.code === "mixed_machines"))

      // Policy denied -> 409 policy_denied.
      yield* insertLiveGrant({
        id: "gr_denied_1",
        gate: "github",
        agentId: "laptop",
        scope: labelGrantScope("laptop", "blocked"),
      })
      const deniedRes = yield* browser.post(createBundleProposalFromGrants, "/api/bundles/proposals", {
        name: "denied-bundle",
        grantIds: ["gr_denied_1"],
      })
      assert.strictEqual(deniedRes.status, 409)
      assert.isTrue((yield* decode(BundleViolationList)(deniedRes)).violations?.some((v) => v.code === "policy_denied"))

      // Excluded gates (llm, pg), teardown width, and Hetzner namePrefix -> 409.
      yield* insertLiveGrant({
        id: "gr_llm_1",
        gate: "llm",
        agentId: "laptop",
        scope: {
          agentId: "laptop",
          action: "llm.invoke",
          width: "exact",
          operationId: "chat.completions",
          targets: { provider: "openai", model: "gpt-4o" },
          limit: { minutes: 15, uses: 5 },
        },
      })
      const llmRes = yield* browser.post(createBundleProposalFromGrants, "/api/bundles/proposals", {
        name: "llm-bundle",
        grantIds: ["gr_llm_1"],
      })
      assert.strictEqual(llmRes.status, 409)

      yield* insertLiveGrant({
        id: "gr_pg_1",
        gate: "pg",
        agentId: "laptop",
        scope: {
          agentId: "laptop",
          action: "pg.read",
          targetId: "prod-db",
          operationId: "users.list",
          limit: { minutes: 15, uses: 5 },
        },
      })
      const pgRes = yield* browser.post(createBundleProposalFromGrants, "/api/bundles/proposals", {
        name: "pg-bundle",
        grantIds: ["gr_pg_1"],
      })
      assert.strictEqual(pgRes.status, 409)

      yield* insertLiveGrant({
        id: "gr_teardown_1",
        gate: "hetzner",
        agentId: "laptop",
        scope: {
          agentId: "laptop",
          action: "server.create",
          width: "teardown",
          server: "tmp-box",
          bodyHmac: "c".repeat(64),
          deletes: "server.delete",
          limit: { minutes: 15, uses: 1 },
        },
      })
      const tdRes = yield* browser.post(createBundleProposalFromGrants, "/api/bundles/proposals", {
        name: "td-bundle",
        grantIds: ["gr_teardown_1"],
      })
      assert.strictEqual(tdRes.status, 409)
      const tdBody = yield* decode(BundleViolationList)(tdRes)
      assert.strictEqual(tdBody.violations?.[0]?.code, "teardown_excluded", tdBody.error)

      yield* insertLiveGrant({
        id: "gr_hz_prefix_1",
        gate: "hetzner",
        agentId: "laptop",
        scope: {
          agentId: "laptop",
          action: "server.create",
          width: "namePrefix",
          server: "ci-1",
          prefix: "ci-",
          pairedDelete: true,
          serverType: "cx22",
          location: "hel1",
          locationKind: "location",
          bodyNoNameHmac: "b".repeat(64),
          limit: { minutes: 15, uses: 3 },
        },
      })
      const hzRes = yield* browser.post(createBundleProposalFromGrants, "/api/bundles/proposals", {
        name: "hz-prefix-bundle",
        grantIds: ["gr_hz_prefix_1"],
      })
      assert.strictEqual(hzRes.status, 409)
      assert.isTrue((yield* decode(BundleViolationList)(hzRes)).violations?.some((v) => v.code === "hetzner_prefix_excluded"))

      // Pending UI proposal quota -> 429 after maxPendingBundleProposalsPerAgent pending proposals.
      for (let i = 0; i < maxPendingBundleProposalsPerAgent; i++) {
        const res = yield* browser.post(createBundleProposalFromGrants, "/api/bundles/proposals", {
          name: `quota-bundle-${i}`,
          grantIds: ["gr_desc_1"],
        })
        assert.strictEqual(res.status, 201)
      }
      const overQuota = yield* browser.post(createBundleProposalFromGrants, "/api/bundles/proposals", {
        name: "quota-bundle-overflow",
        grantIds: ["gr_desc_1"],
      })
      assert.strictEqual(overQuota.status, 429)

      // Agent's own pending proposal quota is NOT consumed by UI-created proposals.
      const bundles = yield* Effect.service(GrantBundles)
      assert.strictEqual(yield* bundles.countPendingProposals("laptop"), 0)
      assert.strictEqual(yield* bundles.countPendingUiProposals, maxPendingBundleProposalsPerAgent)
      assert.isTrue(Result.isSuccess(Schema.decodeUnknownResult(BundleProposalFromGrantsReply)({
        proposalId: `bdp_${"A".repeat(22)}`,
        vaultUrl: null,
        name: "ok",
        memberCount: 1,
        gates: ["github"],
        highImpact: false,
      })))
    }).pipe(Effect.provide(worldLayer(new TestWorld("signed"), undefined, gatesLayer))),
  )
})
