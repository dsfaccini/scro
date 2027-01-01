/**
 * Real-Chromium Playwright browser suite for generalized burst signing and
 * replacement bundle ScopeDelta review:
 * - Burst signing button (`Review & approve all N · high‑impact`) on Approval
 *   screen (with `.ask-foot` hard-bottom-anchored: zero elements below) and
 *   `Now` queue view.
 * - 4-bucket `ScopeDelta` on bundle review: defaults escalated `<details>` open,
 *   stacks full-width above the confirmation checkbox and `Review` button on
 *   390px phone screens, strips `"Replaces N requests"` framing when
 *   `requiresEscalationConfirm: true`, renders all 4 buckets (including amber
 *   `Uncovered original`), and gates `Review` behind the confirmation checkbox.
 *
 * When `SCRO_BURST_REPLACES_SHOTS_DIR` is set, writes Desktop (1280x800) and
 * Phone (390x844) PNG screenshots in Light and Dark modes.
 */
import type { ChildProcess } from "node:child_process"
import { mkdirSync, mkdtempSync, rmSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { type Browser, chromium, type Page } from "playwright-core"
import { afterAll, assert, beforeAll, describe, it } from "vitest"
import { Result } from "effect"
import { canonicalJson } from "@scro/core"
import {
  cloudflareApprovalContext,
  cloudflareDefaultPolicy,
  type CloudflareIntent,
  cloudflareIntentSummary,
  type CloudflarePolicy,
  cloudflarePresenter,
} from "@scro/core/cloudflare"
import type { ApprovalDetail } from "../src/lib/approval-api"
import type { WaitingReply } from "../src/lib/waiting-api"
import { cloudflareApprovalPages } from "../src/server/cloudflare/pages"
import { cloudflareAccount, freePort, signIn, startServer, stopServer, vaultOrigin, type VaultPlayer } from "./app"
import { pickWord } from "./ask"
import { clearRoute, setRoute } from "./route"

const phone = { width: 390, height: 844 }
const desktop = { width: 1280, height: 800 }
const shotsDir = process.env["SCRO_BURST_REPLACES_SHOTS_DIR"] ?? ""

const saveShot = async (page: Page, name: string) => {
  if (shotsDir === "") return
  mkdirSync(shotsDir, { recursive: true })
  await page.screenshot({ path: join(shotsDir, name), fullPage: false })
}

const makeBurstApproval = (id: string): ApprovalDetail => {
  const cfPolicy: CloudflarePolicy = {
    ...cloudflareDefaultPolicy,
    rules: [...cloudflareDefaultPolicy.rules, { action: "worker.deploy", account: cloudflareAccount.id, mode: "ask" }],
  }
  const intent: CloudflareIntent = {
    version: 3,
    agentId: "laptop",
    credential: { id: "cloudflare-main" },
    request: {
      method: "PUT",
      url: `https://api.cloudflare.com/client/v4/accounts/${cloudflareAccount.id}/workers/scripts/staging-api`,
      sentUrl: `https://api.cloudflare.com/client/v4/accounts/${cloudflareAccount.id}/workers/scripts/staging-api`,
      operationId: "worker-script-upload-worker-module",
      bodyHmac: "0".repeat(64),
      bodyTruncated: false,
    },
    actions: [
      {
        action: "worker.deploy",
        mode: "ask",
        operationId: "worker-script-upload-worker-module",
        account: cloudflareAccount.id,
        resource: "worker/staging-api",
        unknown: [],
        worker: { metadata: "read", bindings: [], keeps: [], deletedClasses: [] },
      },
    ],
    facts: [],
    agentText: [],
  }
  return {
    id,
    gate: "cloudflare",
    agentId: intent.agentId,
    status: "pending",
    createdAt: Date.now() - 25_000,
    waiting: true,
    deniedUntil: null,
    denyReason: null,
    expiredBy: null,
    blockedUntil: null,
    intent: Result.getOrThrow(canonicalJson(intent)),
    summary: cloudflareIntentSummary(intent),
    view: cloudflarePresenter.approval(intent),
    context: cloudflareApprovalContext(cfPolicy, intent, null),
    grantAction: "worker.deploy",
    grantCap: { minutes: 60, uses: 10 },
    grantWidths: ["thisWorker"],
    noGrant: null,
    options: cloudflareApprovalPages.options(cfPolicy, intent),
    grant: null,
    settledBy: null,
    agentPending: [],
    group: [],
    batchIds: ["apr_hi00000000000001", id, "apr_lo00000000000003"],
    batchHasHighImpact: true,
    batchHeterogeneous: true,
    repeatOf: null,
    askContext: null,
    next: null,
    afterDecision: "next",
    firstTime: { repos: [], agent: false },
    sameAddressAsAgent: "no",
    previous: null,
    vaultUrl: vaultOrigin,
    turnState: "waiting_for_person",
    turnCount: 0,
    turnDeadline: null,
    questionDeliveredAt: null,
    agentNote: null,
    interactive: true,
    question: null,
    reply: null,
    messages: [],
    agentNoteMaxChars: 500,
    defaultReplyTimeoutSeconds: 45,
    orgMaxReplyTimeoutSeconds: 300,
  }
}

const makeWaitingWithBurstAndDelta = (): WaitingReply => {
  const now = Date.now()
  return {
    count: 4,
    unread: [],
    holding: [],
    items: [
      {
        kind: "approval",
        id: "approval:apr_hi00000000000001",
        agentId: "laptop",
        at: now - 40_000,
        approval: {
          id: "apr_hi00000000000001",
          gate: "github",
          summary: "pr.merge octo/hello#12",
          title: "Merge staging release",
          createdAt: now - 40_000,
          waiting: true,
          highImpact: true,
        },
      },
      {
        kind: "approval",
        id: "approval:apr_lo00000000000002",
        agentId: "laptop",
        at: now - 30_000,
        approval: {
          id: "apr_lo00000000000002",
          gate: "cloudflare",
          summary: "worker.deploy staging-api",
          title: null,
          createdAt: now - 30_000,
          waiting: true,
        },
      },
      {
        kind: "approval",
        id: "approval:apr_lo00000000000003",
        agentId: "laptop",
        at: now - 25_000,
        approval: {
          id: "apr_lo00000000000003",
          gate: "github",
          summary: "label.add octo/hello#12 chore",
          title: null,
          createdAt: now - 25_000,
          waiting: true,
        },
      },
      {
        kind: "bundle_template",
        id: "bundle-template:bdp_AAAAAAAAAAAAAAAAAAAAAA",
        agentId: "laptop",
        at: now - 20_000,
        proposalId: "bdp_AAAAAAAAAAAAAAAAAAAAAA",
        name: "release-prep",
        baseVersion: null,
        memberCount: 3,
        gates: ["cloudflare", "github"],
        highImpact: false,
        displayHint: null,
        replacesApprovalIds: ["apr_hi00000000000001", "apr_lo00000000000002", "apr_lo00000000000003"],
        scopeDelta: {
          coveredExact: [
            {
              bucket: "COVERED_EXACT",
              approvalId: "apr_lo00000000000002",
              memberKey: "m0",
              gate: "cloudflare",
              action: "worker.deploy",
              summary: "cloudflare worker.deploy (resource=staging-api)",
              reasons: [],
            },
          ],
          widenedScope: [
            {
              bucket: "WIDENED_SCOPE",
              approvalId: "apr_hi00000000000001",
              memberKey: "m1",
              gate: "github",
              action: "pr.merge",
              summary: "github pr.merge (pr=12) → github pr.merge (repo=octo/hello, base=main)",
              reasons: ['Drops "pr=12" constraint from original request'],
            },
          ],
          addedAction: [
            {
              bucket: "ADDED_ACTION",
              memberKey: "m2",
              gate: "github",
              action: "label.add",
              summary: "github label.add (repo=octo/hello, label=released)",
              reasons: ["Not present in any replaced request"],
            },
          ],
          uncoveredOriginal: [
            {
              bucket: "UNCOVERED_ORIGINAL",
              approvalId: "apr_lo00000000000003",
              gate: "github",
              action: "label.add",
              summary: "github label.add (repo=octo/hello, pr=12, label=chore)",
              reasons: ["Not covered by any bundle member; stays pending"],
            },
          ],
          requiresEscalationConfirm: true,
          showReplacesFraming: false,
          replacedCount: 3,
        },
      },
    ],
  }
}

describe("burst signing and scope delta browser checks", () => {
  let dir = ""
  let port = 0
  let origin = ""
  let server: ChildProcess | undefined
  let browser: Browser | undefined
  let vault: VaultPlayer

  beforeAll(async () => {
    dir = mkdtempSync(join(tmpdir(), "scro-burst-replaces-browser-"))
    port = await freePort()
    origin = `http://localhost:${port}`
    const started = await startServer(port, join(dir, "scro.db"))
    server = started.server
    vault = started.vault
    browser = await chromium.launch({ headless: true })
  })

  afterAll(async () => {
    await browser?.close()
    if (server !== undefined) await stopServer(server)
    if (dir !== "") rmSync(dir, { recursive: true, force: true })
  })

  it("renders burst button on approval view with hard bottom-anchor and captures shots", async () => {
    assert.isDefined(browser)
    const context = await browser.newContext({ viewport: phone, colorScheme: "light", reducedMotion: "reduce" })
    const page = await context.newPage()
    const id = "apr_lo00000000000002"
    assert.strictEqual(await signIn(page, origin, vault, "/approvals"), "/approvals")
    await setRoute(page, `**/api/approval?id=${id}*`, (route) =>
      route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify(makeBurstApproval(id)) }),
    )
    await setRoute(page, "**/api/waiting/events*", (route) =>
      route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({ seq: 1, changed: false }) }),
    )
    await page.goto(`${origin}/approvals/${id}`, { waitUntil: "networkidle" })
    // Batch signing approves each request once (no grant), so switch the Cloudflare deploy pick from "for 15 min" to "just once".
    await pickWord(page, "How long", /just once/i)
    const burstBtn = page.getByRole("button", { name: /Review & approve all 3 · high‑impact/ })
    await burstBtn.waitFor({ state: "visible" })
    const footAnchorOk = await page.evaluate(() => {
      const foot = document.querySelector(".ask-foot")
      return foot !== null && foot.nextElementSibling === null
    })
    assert.isTrue(footAnchorOk, "expected .ask-foot to remain hard-bottom-anchored with zero elements below")

    await saveShot(page, "approval-burst-phone-light.png")
    await page.emulateMedia({ colorScheme: "dark" })
    await saveShot(page, "approval-burst-phone-dark.png")
    await page.setViewportSize(desktop)
    await saveShot(page, "approval-burst-desktop-dark.png")
    await page.emulateMedia({ colorScheme: "light" })
    await saveShot(page, "approval-burst-desktop-light.png")

    await clearRoute(page, `**/api/approval?id=${id}*`)
    await clearRoute(page, "**/api/waiting/events*")
    await context.close()
  })

  it("renders Now burst button and stacked default-open 4-bucket ScopeDelta with escalation gating", async () => {
    assert.isDefined(browser)
    const context = await browser.newContext({ viewport: phone, colorScheme: "light", reducedMotion: "reduce" })
    const page = await context.newPage()
    assert.strictEqual(await signIn(page, origin, vault, "/approvals"), "/approvals")
    await setRoute(page, "**/api/waiting", (route) =>
      route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify(makeWaitingWithBurstAndDelta()) }),
    )
    await setRoute(page, "**/api/waiting/events*", (route) =>
      route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({ seq: 1, changed: false }) }),
    )
    await page.goto(`${origin}/approvals`, { waitUntil: "networkidle" })
    await page.getByRole("button", { name: /Review & approve all 3 · high‑impact/ }).waitFor({ state: "visible" })

    // Escalated ScopeDelta details must be open by default without clicking summary.
    await page.getByTestId("scope-delta").waitFor({ state: "visible" })
    await page.getByTestId("bucket-widened").waitFor({ state: "visible" })
    await page.getByTestId("bucket-added").waitFor({ state: "visible" })
    await page.getByTestId("bucket-uncovered").waitFor({ state: "visible" })
    await page.getByTestId("bucket-exact").waitFor({ state: "visible" })
    const bodyText = await page.getByTestId("scope-delta").innerText()
    assert.notMatch(bodyText, /Replaces 3 pending requests/i)
    assert.match(bodyText, /Scope expands beyond/i)

    const reviewBtn = page.getByRole("button", { name: /Review bundle template release-prep/ })
    assert.isTrue(await reviewBtn.isDisabled(), "Review button must remain disabled until escalation is confirmed")

    // On 390px phone, ScopeDelta must be stacked full-width above the Review button with zero horizontal overflow.
    const layout = await page.evaluate(() => {
      const delta = document.querySelector("[data-testid='scope-delta']")?.getBoundingClientRect()
      const btn = document.querySelector(".now-stacked-actions > button")?.getBoundingClientRect()
      return {
        overflowX: document.documentElement.scrollWidth > window.innerWidth + 1,
        deltaWidth: delta?.width ?? 0,
        btnBelowDelta: delta !== undefined && btn !== undefined && btn.top >= delta.bottom - 1,
      }
    })
    assert.isFalse(layout.overflowX, "expected no horizontal overflow on 390px phone")
    assert.isAbove(layout.deltaWidth, 300, "expected full-width ScopeDelta panel on 390px phone")
    assert.isTrue(layout.btnBelowDelta, "expected Review button stacked directly below ScopeDelta")

    await saveShot(page, "now-scopedelta-phone-light.png")
    await page.emulateMedia({ colorScheme: "dark" })
    await saveShot(page, "now-scopedelta-phone-dark.png")
    await page.setViewportSize(desktop)
    await saveShot(page, "now-scopedelta-desktop-dark.png")
    await page.emulateMedia({ colorScheme: "light" })
    await saveShot(page, "now-scopedelta-desktop-light.png")

    await page.getByRole("checkbox", { name: /I reviewed the widened or added actions/ }).check()
    assert.isFalse(await reviewBtn.isDisabled(), "Review button must enable after escalation confirmation")

    await clearRoute(page, "**/api/waiting")
    await clearRoute(page, "**/api/waiting/events*")
    await context.close()
  })
})
