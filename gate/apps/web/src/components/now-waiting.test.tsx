// Now's Waiting for you (C253): one row per waiting item, of every kind. An
// approval's and a proposal's row link with the router, which a static
// render has none of, so the browser tests cover those two.
import { assert, describe, it } from "@effect/vitest"
import { createMemoryHistory, createRootRoute, createRouter, RouterProvider } from "@tanstack/react-router"
import { renderToStaticMarkup } from "react-dom/server"
import type { FrozenBranchSummary } from "../lib/approval-api"
import type { WaitingItem } from "../lib/waiting-api"
import { AllowedSection, BlockedSection, WaitingSection } from "./Now"
import { QueueItem } from "./QueueItem"

const t0 = Date.parse("2026-11-27T17:00:00Z")
const minute = 60_000
const hour = 60 * minute
const freeze: FrozenBranchSummary = {
  repo: "acme/web",
  branch: "fix-ci",
  prRepo: "acme/web",
  pr: 12,
  headSha: "a".repeat(40),
  command: null,
  label: null,
  mergeQueue: false,
  agentId: "laptop",
  frozenAt: t0 - 9 * minute,
  unfreezeAskedBy: "buildbox",
}
const items: ReadonlyArray<WaitingItem> = [
  { kind: "window", id: "vault:window@w", agentId: null, at: t0, endsAt: t0 + 42 * minute },
  {
    kind: "approval",
    id: "approval:apr_1",
    agentId: "buildbox",
    at: t0 - 3 * minute,
    approval: { id: "apr_1", gate: "github", summary: "git.push acme/web main", title: null, createdAt: t0 - 3 * minute, waiting: true },
  },
  { kind: "unfreeze", id: "unfreeze:acme/web#12@1", agentId: "buildbox", at: t0 - 9 * minute, freeze },
  { kind: "request", id: "request:R1", agentId: "buildbox", at: t0 - 9 * minute, requestId: "R1", title: "DeepSeek", names: false, expiresAt: t0 + 51 * minute },
  { kind: "token", id: "token:T@x:86400", agentId: "buildbox", at: t0 - hour, tokenId: "T", label: "Mac", expiresAt: t0 + 4 * hour },
  { kind: "proposal", id: "proposal:prp_1", agentId: "laptop", at: t0 - 20 * minute, proposalId: "prp_1", gate: "github" },
  {
    kind: "offer",
    id: "offer:O1",
    agentId: "zeppelin-claude",
    at: t0 - 2 * minute,
    offerId: "O1",
    batch: false,
    title: "DeepSeek",
    sender: "Mac",
    code: "4821 9930",
    expiresAt: t0 + 8 * minute,
  },
]
const noop = () => undefined
/** The rows a render without the router shows. */
const unlinked = items.filter((i) => i.kind !== "approval" && i.kind !== "proposal")

const render = (shown: ReadonlyArray<WaitingItem>, seen: ReadonlySet<string> = new Set()) =>
  renderToStaticMarkup(
    <WaitingSection items={shown} count={shown.length - seen.size} seen={seen} busy={false} now={t0} viewed={noop} onResolve={noop} onUnfreeze={noop} onKeepTemplate={noop} />,
  )
const text = (html: string) => html.replace(/<[^>]+>/g, " ").replace(/\s+/g, " ")

describe("Now's Waiting for you", () => {
  it("one sentence, line and button per kind, the agents as headings when more than one has items", () => {
    const page = text(render(unlinked))
    for (const words of [
      "Waiting for you 5",
      "The vault locks in 42 min",
      "Extend",
      "buildbox",
      "Asks you to unfreeze fix-ci of acme/web",
      "frozen for #12",
      "Asks for a DeepSeek key",
      "Add",
      "Token “Mac” expires in 4 h",
      "Renew",
      "Review",
      "A DeepSeek key from Mac",
      "code 4821 9930",
    ]) {
      assert.include(page, words)
    }
    assert.strictEqual(render(unlinked).match(/class="now-agent-name/g)?.length, 2)
  })

  it("a release, a deletion and a bundle removal each say what the agent asks", () => {
    const request = { kind: "request", agentId: "buildbox", at: t0, names: false, expiresAt: t0 + hour } as const
    const html = render([
      { ...request, id: "request:R1", requestId: "R1", title: "", change: { add: 0, remove: 1 } },
      { ...request, id: "request:R2", requestId: "R2", title: "", change: { add: 0, remove: 2 } },
      { ...request, id: "request:R3", requestId: "R3", title: "DeepSeek", delete: true },
      {
        kind: "bundle_remove",
        id: "bundle-remove:bdr_1",
        agentId: "buildbox",
        at: t0,
        removalId: "bdr_1",
        templateName: "release-prep",
        templateVersion: 2,
        reason: "The release is out",
        activeCount: 1,
        displayHint: null,
      },
    ])
    const page = text(html)
    for (const words of [
      "Asks to release a credential",
      "Asks to release 2 credentials",
      "Asks to delete a DeepSeek key",
      "Asks to remove bundle template: release-prep",
      "Reason (untrusted): The release is out",
      "ends 1 active bundle",
      "Keep template",
    ]) {
      assert.include(page, words)
    }
    assert.include(html, 'aria-label="Keep template release-prep"')
  })

  it("names the agent in each row when one agent has items, and says when nothing waits", () => {
    const one = text(render(unlinked.filter((i) => i.agentId === "buildbox")))
    assert.notInclude(render(unlinked.filter((i) => i.agentId === "buildbox")), "now-agent-name")
    assert.include(one, "buildbox · Asks for a DeepSeek key")
    assert.include(text(render([])), "Nothing is waiting for you.")
  })

  it("a lock the person did not cause, an expired token, and the proxy process out of reach", () => {
    const page = text(
      render([
        { kind: "unreachable", id: "vault:unreachable@1", agentId: null, at: t0, since: t0 - 5 * minute },
        { kind: "locked", id: "vault:locked@x", agentId: null, at: t0, lockedBy: "start", since: t0 - minute },
        { kind: "token", id: "token:T@x:expired", agentId: "buildbox", at: t0, tokenId: "T", label: "", expiresAt: t0 - minute },
      ]),
    )
    for (const words of ["scro cannot reach the proxy process", "The vault is locked: the proxy process restarted", "Unlock", "Token expired"]) {
      assert.include(page, words)
    }
  })

  it("a row viewed on this visit says so and no longer counts", () => {
    const html = render(unlinked, new Set(["token:T@x:86400"]))
    assert.include(text(html), "Waiting for you 4")
    assert.include(html, "now-row now-seen")
    assert.include(text(html), "· seen")
  })

  it("shows the credential change count once in Waiting for you", () => {
    const html = render([
      {
        kind: "request",
        id: "request:R2",
        agentId: "buildbox",
        at: t0 - 2 * minute,
        requestId: "R2",
        title: "credentials",
        names: false,
        change: { add: 2, remove: 1 },
        expiresAt: t0 + 30 * minute,
      },
    ])
    const page = text(html)
    assert.strictEqual(page.split("Add 2, remove 1").length - 1, 1)
    assert.include(page, "Review the credential changes on the vault page.")
  })

  it("omits loophole warnings from timed grants in Allowed for now (C-loophole-warnings-policy-only)", async () => {
    const rootRoute = createRootRoute({
      component: () => (
        <AllowedSection
          allowed={[
            {
              kind: "until",
              id: "gr_1",
              gate: "github",
              agentId: "buildbox",
              reach: "push to main of acme/web",
              until: t0 + hour,
              approvalId: "apr_1",
              action: "git.push",
              stillAsks: [],
              used: 0,
              uses: 10,
              loopholes: [{ action: "git.push", loophole: { risk: "A pushed branch can change a workflow.", narrower: "Name one branch." } }],
              onHold: null,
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
    assert.notInclude(html, "Loophole warning")
    assert.notInclude(html, "A pushed branch can change a workflow.")
  })

  it("Blocked for now lists a lock the person made, with Unlock", () => {
    const page = text(
      renderToStaticMarkup(<BlockedSection blocked={[{ kind: "lock", lockedBy: "passkey", since: t0 }]} count={1} busy={false} onLift={noop} onEnded={noop} />),
    )
    assert.include(page, "Every agent: the vault is locked")
    assert.include(page, "Unlock")
  })

  it("renders a rose machine pill, provider icon tooltip, and omits bottom provider text on QueueItem", async () => {
    const rootRoute = createRootRoute({
      component: () => (
        <>
          <QueueItem
            agentId="laptop-claude"
            approval={{
              id: "apr_cf",
              gate: "cloudflare",
              summary: "security.write setting/always_use_https example.com",
              title: null,
              createdAt: t0 - 2 * minute,
              waiting: true,
              targetChips: [
                { label: "Setting", text: "setting/always_use_https", tone: "a" },
                { label: "Zone", text: "example.com", tone: "b" },
              ],
            }}
          />
          <QueueItem
            approval={{
              id: "apr_gh",
              gate: "github",
              summary: "pull_request.merge acme/web#12",
              title: null,
              createdAt: t0 - minute,
              waiting: false,
            }}
          />
          <QueueItem
            agentId="buildbox"
            approval={{
              id: "apr_fly_1",
              gate: "fly",
              summary: "app.deploy edge",
              title: null,
              createdAt: t0 - minute,
              waiting: true,
            }}
          />
          <QueueItem
            agentId="buildbox"
            approval={{
              id: "apr_fly_2",
              gate: "fly",
              summary: "app.deploy edge-2",
              title: null,
              createdAt: t0 - minute,
              waiting: true,
            }}
          />
          <QueueItem
            agentId="buildbox"
            approval={{
              id: "apr_custom",
              gate: "custom-provider",
              summary: "route.call example",
              title: null,
              createdAt: t0 - minute,
              waiting: true,
            }}
          />
        </>
      ),
    })
    const router = createRouter({ routeTree: rootRoute, history: createMemoryHistory({ initialEntries: ["/"] }) })
    await router.load()
    const html = renderToStaticMarkup(<RouterProvider router={router} />)
    assert.include(html, 'class="machine-chip" translate="no">laptop-claude</code>')
    assert.include(html, 'class="gate-badge" data-tip="Cloudflare"')
    assert.notInclude(html, 'title="Cloudflare"')
    assert.include(html, '<span class="visually-hidden">Cloudflare</span>')
    assert.include(html, 'class="gate-badge" data-tip="GitHub"')
    assert.include(html, 'class="gate-badge" data-tip="Fly.io"')
    assert.include(html, 'class="gate-badge" data-tip="custom-provider"')
    // Brand marks and KEY/MCP surface tags omit .queue-provider-touch; only pg, ssbroker, and unknown icon-only marks emit it on touch.
    assert.notInclude(html, 'class="queue-provider-touch" aria-hidden="true">Cloudflare')
    assert.notInclude(html, 'class="queue-provider-touch" aria-hidden="true">GitHub')
    assert.notInclude(html, 'class="queue-provider-touch" aria-hidden="true">Fly.io')
    assert.include(html, 'class="queue-provider-touch" aria-hidden="true">custom-provider')
    // Verify all 3 caller surface channels across canonical gates + LLM provider hint.
    const surfaceRouter = createRouter({
      routeTree: createRootRoute({
        component: () => (
          <>
            <QueueItem
              agentId="buildbox"
              approval={{
                id: "apr_route",
                gate: "route",
                summary: "POST api.stripe.com/v1/charges",
                title: null,
                createdAt: t0 - minute,
                waiting: true,
              }}
            />
            <QueueItem
              agentId="buildbox"
              approval={{
                id: "apr_llm",
                gate: "llm",
                summary: "llm.invoke gpt-5",
                title: null,
                createdAt: t0 - minute,
                waiting: true,
                targetChips: [
                  { label: "Model", text: "gpt-5", tone: "a" },
                  { label: "Provider", text: "openai", tone: "b" },
                ],
              }}
            />
            <QueueItem
              agentId="buildbox"
              approval={{
                id: "apr_mcp",
                gate: "mcp",
                summary: "call create_issue",
                title: null,
                createdAt: t0 - minute,
                waiting: true,
              }}
            />
            <QueueItem
              agentId="buildbox"
              approval={{
                id: "apr_pg",
                gate: "pg",
                summary: "pg.mutation billing_prod",
                title: null,
                createdAt: t0 - minute,
                waiting: true,
              }}
            />
            <QueueItem
              agentId="buildbox"
              approval={{
                id: "apr_ssbroker",
                gate: "ssbroker",
                summary: "session.read",
                title: null,
                createdAt: t0 - minute,
                waiting: true,
              }}
            />
          </>
        ),
      }),
      history: createMemoryHistory({ initialEntries: ["/"] }),
    })
    await surfaceRouter.load()
    const surfaceHtml = renderToStaticMarkup(<RouterProvider router={surfaceRouter} />)
    assert.include(surfaceHtml, 'class="surface-tag" data-tip="API key"')
    assert.include(surfaceHtml, 'class="surface-tag" data-tip="OpenAI · API key"')
    assert.include(surfaceHtml, 'class="surface-tag" data-tip="MCP server"')
    assert.include(surfaceHtml, 'class="gate-badge" data-tip="PostgreSQL · MCP"')
    assert.include(surfaceHtml, 'class="gate-badge" data-tip="Session Syncer broker"')
    assert.strictEqual(surfaceHtml.match(/class="surface-tag"/g)?.length, 3)
    assert.strictEqual(surfaceHtml.match(/class="queue-provider-touch"/g)?.length, 2)
    assert.include(surfaceHtml, 'class="queue-provider-touch" aria-hidden="true">PostgreSQL · MCP')
    assert.include(surfaceHtml, 'class="queue-provider-touch" aria-hidden="true">Session Syncer broker')
    assert.notInclude(surfaceHtml, 'data-tip="Route"')
    // Grouped/agentless QueueItem omits the machine chip and separator (no orphan dot).
    const ghRow = html.slice(html.indexOf("pull_request.merge") - 400, html.indexOf("pull_request.merge"))
    assert.notInclude(ghRow, "queue-sep")
    // Inline brand SVGs emit no duplicate id attributes across repeated providers.
    assert.notMatch(html, /<svg[^>]*id=|<radialGradient[^>]*id=/)
    // Grouped WaitingSection headings also style the machine name with .machine-chip.
    const groupedHtml = render(unlinked)
    assert.include(groupedHtml, 'class="now-agent-name row"')
    assert.include(groupedHtml, 'class="machine-chip" translate="no">buildbox</code>')
  })
})
