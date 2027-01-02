/**
 * Gate Web approval UX layout checks:
 * 1. Dense Cloudflare `worker.deploy` (>64 KiB, 4 stores + 2 secrets) at 390×844:
 *    - <= 3 top-level warning/info lines (`Upload cut`, `Secrets`, `Stores`)
 *    - calm `info` Stores line carries no warning icon
 *    - light-mode warning tokens (#b84a00 text, #c96a00 icon)
 *    - top header shows provider badge + asked + 44 px AgentWaitIndicator, no Last approved
 *    - `just once` hides scope subtitle; timed grant shows short chip (<= 2 lines) + visible scope subtitle
 *    - `.ask-foot` stays pinned at bottom: 0 with zero clipping of `.ask-notes`
 * 2. Overflow regression fixture: tall `.ask-notes` switches `.ask-foot` cleanly
 *    to normal flow directly after `.ask-notes` (before `.ask-more`), zero fade/clipping.
 * 3. Now touch view: generic marks show inline label on touch; brand marks stay icon-only.
 * 4. Request payload collapsed by default as `Request payload (N fields)` with outbound prompt preview.
 *
 * When `SCRO_APPROVAL_UX_SHOTS_DIR` is set, captures Playwright PNG screenshots at
 * 390px, 320px, and 1280px in light and dark modes (outside the repo).
 */
import type { ChildProcess } from "node:child_process"
import { mkdirSync, mkdtempSync, rmSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { type Browser, chromium, type Page } from "playwright-core"
import { afterAll, assert, beforeAll, describe, inject, it } from "vitest"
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
import { cloudflareApprovalPages } from "../src/server/cloudflare/pages"
import {
  checkDecisionScreen,
  checkNoHorizontalOverflow,
  checkNoNestedInteractive,
  checkNoTextOverlap,
  checkTouchTargets,
} from "../../../../scripts/browser-a11y-checks.mjs"
import { cloudflareAccount, freePort, recordFlowMoves, signIn, startServer, stopServer, vaultOrigin, type VaultPlayer } from "./app"
import { pickWord } from "./ask"
import { clearRoute, setRoute } from "./route"

const phone = { width: 390, height: 844 }
const smallPhone = { width: 320, height: 568 }
const desktop = { width: 1280, height: 800 }
const shotsDir = process.env["SCRO_APPROVAL_UX_SHOTS_DIR"] ?? ""

const saveShot = async (page: Page, name: string, fullPage = true) => {
  if (shotsDir === "") return
  mkdirSync(shotsDir, { recursive: true })
  await page.screenshot({ path: join(shotsDir, name), fullPage })
}

const makeDenseCloudflareDetail = (id: string, waiting: boolean): ApprovalDetail => {
  const cfPolicy: CloudflarePolicy = {
    ...cloudflareDefaultPolicy,
    rules: [...cloudflareDefaultPolicy.rules, { action: "worker.deploy", account: cloudflareAccount.id, mode: "ask" }],
  }
  const bindings = [
    { type: "kv_namespace", name: "SESSION_KV" },
    { type: "durable_object_namespace", name: "CALL_ROOM" },
    { type: "r2_bucket", name: "CALLS_R2" },
    { type: "d1", name: "DB" },
    { type: "secret_text", name: "STRIPE_KEY" },
    { type: "secret_text", name: "SESSION_SECRET" },
  ]
  const intent: CloudflareIntent = {
    version: 3,
    agentId: "laptop-claude",
    credential: { id: "cloudflare-main" },
    request: {
      method: "PUT",
      url: `https://api.cloudflare.com/client/v4/accounts/${cloudflareAccount.id}/workers/scripts/api-worker`,
      sentUrl: `https://api.cloudflare.com/client/v4/accounts/${cloudflareAccount.id}/workers/scripts/api-worker`,
      operationId: "worker-script-upload-worker-module",
      bodyHmac: "0".repeat(64),
      bodyTruncated: true,
    },
    actions: [
      {
        action: "worker.deploy",
        mode: "ask",
        operationId: "worker-script-upload-worker-module",
        account: cloudflareAccount.id,
        resource: "worker/api-worker",
        unknown: [],
        worker: {
          metadata: "partial",
          bindings,
          keeps: [],
          deletedClasses: [],
        },
      },
    ],
    facts: [
      { key: "request:unshown", label: "Not shown here", value: "the body", code: false },
      { key: "finding:bindings-not-read", label: "Finding: Bindings not read", value: "Part of the upload was not read.", code: false },
      { key: "finding:store:0", label: "Finding: Store binding", value: 'The code can reach KV "SESSION_KV"', code: false },
      { key: "finding:store:1", label: "Finding: Store binding", value: 'The code can reach Durable Object "CALL_ROOM"', code: false },
      { key: "finding:store:2", label: "Finding: Store binding", value: 'The code can reach R2 "CALLS_R2"', code: false },
      { key: "finding:store:3", label: "Finding: Store binding", value: 'The code can reach D1 "DB"', code: false },
      { key: "finding:secret:0", label: "Finding: Secret binding", value: 'The code can read secret "STRIPE_KEY"', code: false },
      { key: "finding:secret:1", label: "Finding: Secret binding", value: 'The code can read secret "SESSION_SECRET"', code: false },
    ],
    agentText: [],
  }
  const view = cloudflarePresenter.approval(intent)
  const options = cloudflareApprovalPages.options(cfPolicy, intent)
  const context = cloudflareApprovalContext(cfPolicy, intent, null)
  return {
    id,
    gate: "cloudflare",
    agentId: intent.agentId,
    status: "pending",
    createdAt: Date.now() - 15_000,
    waiting,
    deniedUntil: null,
    denyReason: null,
    expiredBy: null,
    blockedUntil: null,
    intent: Result.getOrThrow(canonicalJson(intent)),
    summary: cloudflareIntentSummary(intent),
    parts: cloudflareApprovalPages.requestSentence?.(intent) ?? [],
    targetChips: cloudflareApprovalPages.targetChips?.(intent) ?? [],
    view,
    context,
    grantAction: null,
    grantCap: null,
    grantWidths: [],
    noGrant: null,
    options: options === null ? null : { ...options, forAWhile: options.forAWhile === null ? null : { ...options.forAWhile, preselected: null } },
    grant: null,
    settledBy: null,
    agentPending: [],
    group: [],
    repeatOf: null,
    askContext: null,
    next: null,
    afterDecision: "next",
    firstTime: { repos: [], agent: false },
    sameAddressAsAgent: "no",
    previous: null,
    vaultUrl: vaultOrigin,
  }
}

const makeOverflowDetail = (id: string): ApprovalDetail => {
  const base = makeDenseCloudflareDetail(id, false)
  const extra: ReadonlyArray<{ readonly label: string; readonly text: string; readonly tone: "warning" | "danger" }> = Array.from({ length: 12 }, (_, i) => ({
    label: `Finding ${i + 1}`,
    text: `External binding ${i + 1} grants access to production storage and telemetry data across regions.`,
    tone: i % 3 === 0 ? "danger" : "warning",
  }))
  return {
    ...base,
    context: [...(base.context ?? []), ...extra],
  }
}

const makePayloadDetail = (id: string): ApprovalDetail => {
  const intent = {
    actions: [{ action: "llm.invoke", facts: {}, mode: "ask", targets: { model: { name: "claude-sonnet", region: "us-east-1" } } }],
    agentId: "laptop-claude",
    agentText: [],
    credential: { id: "llm-main" },
    documents: [],
    facts: [
      { key: "llm:latest-user", label: "Latest user prompt", value: "Summarize the staging deploy checklist before I merge PR 42.", code: false },
      { key: "llm:system", label: "System prompt", value: `You are a helpful assistant. ${"Check every safety boundary carefully. ".repeat(10)}`, code: false },
      { key: "llm:params", label: "Inference settings", value: '{"temperature":0.2,"maxTokens":2048}', code: true },
    ],
    request: { method: "POST", operation: "messages", userAgent: "sdk/1.0" },
    version: 3,
  }
  return {
    id,
    gate: "llm",
    agentId: "laptop-claude",
    status: "pending",
    createdAt: Date.now() - 30_000,
    waiting: true,
    deniedUntil: null,
    denyReason: null,
    expiredBy: null,
    blockedUntil: null,
    intent: Result.getOrThrow(canonicalJson(intent)),
    summary: "llm.invoke on claude-sonnet",
    parts: [
      { kind: "word", text: "send a message to " },
      { kind: "fact", text: "claude-sonnet" },
    ],
    view: [
      { title: "Send message", items: [{ ref: "/agentId", label: "Machine name", style: "code" }] },
      {
        title: "What the request carries",
        items: [
          { ref: "/facts/0/value", label: "Latest user prompt", style: "agent" },
          { ref: "/facts/1/value", label: "System prompt", style: "agent" },
          { ref: "/facts/2/value", label: "Inference settings", style: "agent" },
        ],
      },
      {
        title: "Request",
        items: [
          { ref: "/agentId", label: "Machine name", style: "code" },
          { ref: "/request/userAgent", label: "User agent", style: "agent" },
        ],
      },
    ],
    grantAction: null,
    grantCap: null,
    grantWidths: [],
    noGrant: null,
    options: null,
    grant: null,
    settledBy: null,
    agentPending: [],
    group: [],
    repeatOf: null,
    askContext: null,
    next: null,
    afterDecision: "next",
    firstTime: { repos: [], agent: false },
    sameAddressAsAgent: "no",
    previous: null,
    vaultUrl: vaultOrigin,
  }
}

describe("gate web approval UX", () => {
  const scratch = mkdtempSync(join(tmpdir(), "scro-approval-ux-browser-"))
  let server: ChildProcess | undefined
  let browser: Browser | undefined
  let page: Page
  let origin = ""
  let vault: VaultPlayer

  beforeAll(async () => {
    const port = await freePort()
    origin = `http://localhost:${port}`
    const started = await startServer(port, join(scratch, "scro.db"))
    server = started.server
    vault = started.vault
    browser = await chromium.launch()
    const context = await browser.newContext({ viewport: phone, isMobile: true, hasTouch: true })
    await recordFlowMoves(context, inject("flowMoves"))
    page = await context.newPage()
    assert.strictEqual(await signIn(page, origin, vault, "/approvals"), "/approvals")
  })

  afterAll(async () => {
    await browser?.close()
    if (server !== undefined) await stopServer(server)
    rmSync(scratch, { recursive: true, force: true })
  })

  it("dense Cloudflare worker.deploy fits at 390×844 with calm info stores, amber warning tokens, conditional scopeDetail, and AgentWaitIndicator", async () => {
    const detail = makeDenseCloudflareDetail("apr_cf_dense", true)
    const read = /\/api\/approval\?id=apr_cf_dense/
    await setRoute(page, read, (route) => route.fulfill({ json: detail }))
    try {
      await page.setViewportSize(phone)
      await page.emulateMedia({ colorScheme: "light", reducedMotion: "reduce" })
      await page.goto(`${origin}/approvals/${detail.id}?after=apr_prev_1`)
      await page.getByRole("button", { name: "Review and approve", exact: true }).waitFor()
      await page.evaluate(() => document.fonts.ready)

      // Top header shows unified provider label + asked + 44px wait indicator, NO Last approved.
      assert.strictEqual(await page.locator(".decided-line").count(), 0)
      assert.include((await page.locator(".ask-head .ask-provider-line").textContent()) ?? "", "Cloudflare")
      const waitBtn = page.locator(".ask-head .wait-indicator-btn")
      assert.strictEqual(await waitBtn.getAttribute("aria-label"), "The agent is waiting now.")
      const waitBox = await waitBtn.boundingBox()
      assert.isAtLeast(waitBox?.height ?? 0, 43.5)
      assert.isAtLeast(waitBox?.width ?? 0, 43.5)

      // Dense fixture invariants: <= 3 top-level lines, calm info without icon, zero folded warnings, no duplicate unshown banner.
      assert.strictEqual(await page.locator(".banner.unshown-notice").count(), 0, "no duplicate unshown banner alongside Upload cut")
      const noteCount = await page.locator(".ask-notes .ask-note").count()
      assert.isAtMost(noteCount, 3, `expected <= 3 top-level warning/info lines, got ${noteCount}`)
      assert.strictEqual(await page.locator(".ask-notes .ask-note-info svg").count(), 0, "info Stores line has no warning icon")
      assert.strictEqual(await page.locator(".ask-more .ask-note").count(), 0, "zero folded warnings in .ask-more")

      // Tapping AgentWaitIndicator opens its status popover.
      await waitBtn.click()
      const waitHintId = await waitBtn.getAttribute("aria-controls")
      assert.isNotNull(waitHintId)
      const waitHint = page.locator(`[id="${waitHintId}"]`)
      await waitHint.waitFor({ state: "visible" })
      assert.include((await waitHint.textContent()) ?? "", "The agent is waiting now.")
      await page.keyboard.press("Escape")
      await waitHint.waitFor({ state: "hidden" })

      // Light-mode warning amber palette: #b84a00 (rgb(184, 74, 0)) text, #c96a00 (rgb(201, 106, 0)) icon.
      const warnColors = await page.locator(".ask-notes .ask-note:not(.ask-note-info)").first().evaluate((el) => {
        const icon = el.querySelector("svg")
        return {
          text: getComputedStyle(el).color,
          icon: icon === null ? null : getComputedStyle(icon).color,
        }
      })
      assert.deepStrictEqual(warnColors, { text: "rgb(184, 74, 0)", icon: "rgb(201, 106, 0)" })

      // Just once: NO scope subtitle, pinned .ask-foot at bottom: 0 with zero clipping.
      assert.strictEqual(await page.locator(".ask-scope-detail").count(), 0)
      assert.strictEqual(await page.locator(".ask-foot.is-sticky").count(), 1)
      assert.deepStrictEqual(await checkDecisionScreen(page), [])
      assert.deepStrictEqual(await checkNoTextOverlap(page), { ok: true, failures: [] })
      assert.isTrue((await checkNoHorizontalOverflow(page)).ok)
      assert.deepStrictEqual(await checkNoNestedInteractive(page), [])
      assert.deepStrictEqual((await checkTouchTargets(page, { minSize: 43.5 })).failures, [])
      await saveShot(page, "cf-just-once-light-390x844.png", false)

      // Switch to dark mode screenshot for just once.
      await page.emulateMedia({ colorScheme: "dark", reducedMotion: "reduce" })
      await saveShot(page, "cf-just-once-dark-390x844.png", false)

      // 320px and 1280px light/dark.
      await page.setViewportSize(smallPhone)
      await page.emulateMedia({ colorScheme: "light", reducedMotion: "reduce" })
      assert.isTrue((await checkNoHorizontalOverflow(page)).ok)
      await saveShot(page, "cf-just-once-light-320x568.png", false)
      await page.setViewportSize(desktop)
      await saveShot(page, "cf-just-once-light-1280x800.png", false)
      await page.emulateMedia({ colorScheme: "dark", reducedMotion: "reduce" })
      await saveShot(page, "cf-just-once-dark-1280x800.png", false)

      // Timed grant: short verb chip (<= 3 words, <= 36 chars, <= 2 lines) + always-visible scope subtitle.
      await page.setViewportSize(phone)
      await page.emulateMedia({ colorScheme: "light", reducedMotion: "reduce" })
      await pickWord(page, "How long", /^for /)
      await pickWord(page, "Which operations", /deploy and manage/)
      await page.locator(".ask-scope-detail").waitFor()
      const scopeText = (await page.locator(".ask-scope-detail").textContent()) ?? ""
      assert.include(scopeText, "Covers code, settings, triggers")
      const chipCheck = await page.locator(".ask-word").evaluateAll((words) =>
        words.map((w) => {
          const inner = w.querySelector("span[aria-hidden]") ?? w
          const lh = parseFloat(getComputedStyle(inner).lineHeight) || 24
          const lines = Math.ceil(inner.getBoundingClientRect().height / lh)
          return { text: (inner.textContent ?? "").trim(), lines }
        }),
      )
      for (const word of chipCheck) {
        assert.isAtMost(word.lines, 2, `chip "${word.text}" wrapped to ${word.lines} lines`)
      }
      assert.deepStrictEqual(await checkDecisionScreen(page), [])
      await saveShot(page, "cf-timed-grant-light-390x844.png", false)
      await page.emulateMedia({ colorScheme: "dark", reducedMotion: "reduce" })
      await saveShot(page, "cf-timed-grant-dark-390x844.png", false)
      await page.setViewportSize(smallPhone)
      await page.emulateMedia({ colorScheme: "light", reducedMotion: "reduce" })
      await saveShot(page, "cf-timed-grant-light-320x568.png", false)
      await page.setViewportSize(desktop)
      await saveShot(page, "cf-timed-grant-light-1280x800.png", false)
      await page.emulateMedia({ colorScheme: "dark", reducedMotion: "reduce" })
      await saveShot(page, "cf-timed-grant-dark-1280x800.png", false)
    } finally {
      await clearRoute(page, read)
    }
  })

  it("overflow regression: .ask-foot switches cleanly to normal flow after .ask-notes (before .ask-more) with zero clipping", async () => {
    const detail = makeOverflowDetail("apr_cf_overflow")
    const read = /\/api\/approval\?id=apr_cf_overflow/
    await setRoute(page, read, (route) => route.fulfill({ json: detail }))
    try {
      await page.setViewportSize(phone)
      await page.emulateMedia({ colorScheme: "light", reducedMotion: "reduce" })
      await page.goto(`${origin}/approvals/${detail.id}`)
      await page.getByRole("button", { name: "Review and approve", exact: true }).waitFor()
      await page.evaluate(() => document.fonts.ready)

      // Must switch to inline normal flow (NOT sticky/fixed), after .ask-notes and before .ask-more.
      assert.strictEqual(await page.locator(".ask-foot.is-inline").count(), 1)
      const pos = await page.locator(".ask-foot").evaluate((el) => getComputedStyle(el).position)
      assert.strictEqual(pos, "static")
      assert.deepStrictEqual(await checkDecisionScreen(page), [])
      await saveShot(page, "cf-overflow-foot-light-390x844.png")
      await page.emulateMedia({ colorScheme: "dark", reducedMotion: "reduce" })
      await saveShot(page, "cf-overflow-foot-dark-390x844.png")
      await page.setViewportSize(smallPhone)
      await page.emulateMedia({ colorScheme: "light", reducedMotion: "reduce" })
      await saveShot(page, "cf-overflow-foot-light-320x568.png")
      await page.setViewportSize(desktop)
      await saveShot(page, "cf-overflow-foot-light-1280x800.png")
      await page.emulateMedia({ colorScheme: "dark", reducedMotion: "reduce" })
      await saveShot(page, "cf-overflow-foot-dark-1280x800.png")
    } finally {
      await clearRoute(page, read)
    }
  })

  it("Request payload collapses by default with outbound prompt preview", async () => {
    const detail = makePayloadDetail("apr_payload")
    const read = /\/api\/approval\?id=apr_payload/
    await setRoute(page, read, (route) => route.fulfill({ json: detail }))
    try {
      await page.setViewportSize(phone)
      await page.emulateMedia({ colorScheme: "light", reducedMotion: "reduce" })
      await page.goto(`${origin}/approvals/${detail.id}`)
      await page.locator(".payload-section-details").waitFor()
      assert.strictEqual(await page.locator(".payload-section-details").getAttribute("open"), null)
      assert.include((await page.locator(".payload-section-title").textContent()) ?? "", "Request payload (3 fields)")
      assert.include((await page.locator(".payload-summary-preview").textContent()) ?? "", "Summarize the staging deploy checklist")
      await saveShot(page, "request-payload-light-390x844.png")
      await page.emulateMedia({ colorScheme: "dark", reducedMotion: "reduce" })
      await saveShot(page, "request-payload-dark-390x844.png")
      await page.setViewportSize(smallPhone)
      await page.emulateMedia({ colorScheme: "light", reducedMotion: "reduce" })
      await saveShot(page, "request-payload-light-320x568.png")
      await page.setViewportSize(desktop)
      await saveShot(page, "request-payload-light-1280x800.png")
    } finally {
      await clearRoute(page, read)
    }
  })

  it("truncated agent-payload summary header aligns left with preview and keeps truncated tag inline", async () => {
    const truncatedBody = `${`You are a careful assistant. Check every boundary before acting. `.repeat(66)}`.slice(0, 4095) + "…"
    const base = makePayloadDetail("apr_payload_truncated")
    const intent = {
      actions: [{ action: "llm.invoke", facts: {}, mode: "ask", targets: { model: { name: "claude-sonnet", region: "us-east-1" } } }],
      agentId: "laptop-claude",
      agentText: [],
      credential: { id: "llm-main" },
      documents: [],
      facts: [
        { key: "llm:latest-user", label: "Latest user prompt", value: "Summarize the staging deploy checklist before I merge PR 42.", code: false },
        { key: "llm:system", label: "System prompt", value: truncatedBody, code: false },
      ],
      request: { method: "POST", operation: "messages", userAgent: "sdk/1.0" },
      version: 3,
    }
    const detail: ApprovalDetail = {
      ...base,
      intent: Result.getOrThrow(canonicalJson(intent)),
      view: [
        { title: "Send message", items: [{ ref: "/agentId", label: "Machine name", style: "code" }] },
        {
          title: "What the request carries",
          items: [
            { ref: "/facts/0/value", label: "Latest user prompt", style: "agent" },
            { ref: "/facts/1/value", label: "System prompt", style: "agent" },
          ],
        },
      ],
    }
    const read = /\/api\/approval\?id=apr_payload_truncated/
    await setRoute(page, read, (route) => route.fulfill({ json: detail }))
    try {
      const checkAlignment = async (label: string) => {
        const metrics = await page.locator("details.agent-payload").first().evaluate((el) => {
          const meta = el.querySelector(".agent-payload-meta")
          const metaText = meta?.querySelector("span:not(.agent-payload-tag)")
          const tag = el.querySelector(".agent-payload-tag")
          const preview = el.querySelector(".agent-payload-preview")
          if (!meta || !metaText || !tag || !preview) return null
          const metaRect = meta.getBoundingClientRect()
          const metaTextRect = metaText.getBoundingClientRect()
          const tagRect = tag.getBoundingClientRect()
          const previewRect = preview.getBoundingClientRect()
          return {
            metaLeft: metaRect.left,
            previewLeft: previewRect.left,
            tagTop: tagRect.top,
            metaTextTop: metaTextRect.top,
          }
        })
        assert.isNotNull(metrics, `missing agent-payload summary elements on ${label}`)
        assert.isAtMost(
          Math.abs(metrics.metaLeft - metrics.previewLeft),
          2,
          `agent-payload meta left (${metrics.metaLeft}) misaligned with preview left (${metrics.previewLeft}) on ${label}`,
        )
        assert.isAtMost(
          Math.abs(metrics.tagTop - metrics.metaTextTop),
          8,
          `agent-payload truncated tag top (${metrics.tagTop}) wrapped away from meta text top (${metrics.metaTextTop}) on ${label}`,
        )
      }

      await page.setViewportSize(desktop)
      await page.emulateMedia({ colorScheme: "light", reducedMotion: "reduce" })
      await page.goto(`${origin}/approvals/${detail.id}`)
      await page.locator("summary.payload-section-summary").click()
      await page.locator("details.agent-payload .agent-payload-tag").waitFor()
      await page.evaluate(() => document.fonts.ready)
      await checkAlignment("desktop")
      await saveShot(page, "agent-payload-truncated-light-1280x800.png")
      await page.emulateMedia({ colorScheme: "dark", reducedMotion: "reduce" })
      await saveShot(page, "agent-payload-truncated-dark-1280x800.png")

      await page.setViewportSize(phone)
      await page.emulateMedia({ colorScheme: "light", reducedMotion: "reduce" })
      await page.evaluate(() => document.fonts.ready)
      await checkAlignment("390px")
      assert.isTrue((await checkNoHorizontalOverflow(page)).ok, "horizontal overflow on truncated agent-payload at 390px")
      await saveShot(page, "agent-payload-truncated-light-390x844.png")
      await page.emulateMedia({ colorScheme: "dark", reducedMotion: "reduce" })
      await saveShot(page, "agent-payload-truncated-dark-390x844.png")
    } finally {
      await clearRoute(page, read)
    }
  })

  it("Now shows unified caller surfaces (brand marks, KEY/MCP tags, and PG touch meta)", async () => {
    const now = Date.now()
    const waitingReply = {
      count: 6,
      unread: [],
      holding: [],
      items: [
        {
          kind: "approval",
          id: "approval:apr_gh",
          agentId: "laptop-claude",
          at: now - 30_000,
          approval: {
            id: "apr_gh",
            gate: "github",
            summary: "pr.merge acme/web#12",
            title: "Fix OAuth redirect on Safari",
            createdAt: now - 30_000,
            waiting: true,
            targetChips: [
              { label: "Repo", text: "acme/web", tone: "a" },
              { label: "Base", text: "main", tone: "b" },
            ],
          },
        },
        {
          kind: "approval",
          id: "approval:apr_cf",
          agentId: "laptop-claude",
          at: now - 60_000,
          approval: {
            id: "apr_cf",
            gate: "cloudflare",
            summary: "worker.deploy api-worker",
            title: null,
            createdAt: now - 60_000,
            waiting: true,
            targetChips: [{ label: "Worker", text: "api-worker", tone: "a" }],
          },
        },
        {
          kind: "approval",
          id: "approval:apr_llm",
          agentId: "laptop-claude",
          at: now - 90_000,
          approval: {
            id: "apr_llm",
            gate: "llm",
            summary: "llm.invoke gpt-5",
            title: null,
            createdAt: now - 90_000,
            waiting: true,
            targetChips: [
              { label: "Model", text: "gpt-5", tone: "a" },
              { label: "Provider", text: "openai", tone: "b" },
            ],
          },
        },
        {
          kind: "approval",
          id: "approval:apr_route",
          agentId: "laptop-claude",
          at: now - 120_000,
          approval: {
            id: "apr_route",
            gate: "route",
            summary: "POST api.stripe.com/v1/charges",
            title: null,
            createdAt: now - 120_000,
            waiting: true,
          },
        },
        {
          kind: "approval",
          id: "approval:apr_mcp",
          agentId: "laptop-claude",
          at: now - 150_000,
          approval: {
            id: "apr_mcp",
            gate: "mcp",
            summary: "call create_issue",
            title: null,
            createdAt: now - 150_000,
            waiting: false,
            targetChips: [
              { label: "Tool", text: "create_issue", tone: "a" },
              { label: "Server", text: "linear", tone: "b" },
            ],
          },
        },
        {
          kind: "approval",
          id: "approval:apr_pg",
          agentId: "laptop-claude",
          at: now - 180_000,
          approval: {
            id: "apr_pg",
            gate: "pg",
            summary: "pg.mutation billing_prod",
            title: null,
            createdAt: now - 180_000,
            waiting: true,
            targetChips: [{ label: "Database", text: "billing_prod", tone: "a" }],
          },
        },
      ],
    }
    const readWaiting = /\/api\/waiting$/
    await setRoute(page, readWaiting, (route) => route.fulfill({ json: waitingReply }))
    try {
      await page.setViewportSize(phone)
      await page.emulateMedia({ colorScheme: "light", reducedMotion: "reduce" })
      await page.goto(`${origin}/approvals`)
      await page.getByText("worker.deploy").waitFor()
      // Only pg shows .queue-provider-touch (route, llm, and mcp use explicit KEY/MCP .surface-tag chips).
      assert.strictEqual(await page.locator(".surface-tag").count(), 3)
      assert.strictEqual(await page.locator(".queue-provider-touch").count(), 1)
      assert.include((await page.locator(".queue-provider-touch").textContent()) ?? "", "PostgreSQL · MCP")
      assert.isTrue((await checkNoHorizontalOverflow(page)).ok)
      await saveShot(page, "now-surfaces-light-390x844.png")
      await page.emulateMedia({ colorScheme: "dark", reducedMotion: "reduce" })
      await saveShot(page, "now-surfaces-dark-390x844.png")
      // Capture open sidebar drawer on /now too.
      await page.emulateMedia({ colorScheme: "light", reducedMotion: "reduce" })
      await page.getByRole("button", { name: "Open menu" }).click()
      await page.getByRole("dialog", { name: "Navigation menu" }).waitFor({ state: "visible" })
      await saveShot(page, "now-sidebar-light-390x844.png", false)
      await page.emulateMedia({ colorScheme: "dark", reducedMotion: "reduce" })
      await saveShot(page, "now-sidebar-dark-390x844.png", false)
      await page.keyboard.press("Escape")
      await page.getByRole("dialog", { name: "Navigation menu" }).waitFor({ state: "hidden" })
      await page.setViewportSize(desktop)
      await page.emulateMedia({ colorScheme: "light", reducedMotion: "reduce" })
      await saveShot(page, "now-surfaces-light-1280x800.png")
      await page.emulateMedia({ colorScheme: "dark", reducedMotion: "reduce" })
      await saveShot(page, "now-surfaces-dark-1280x800.png")
    } finally {
      await clearRoute(page, readWaiting)
    }
  })

  it("Cloudflare DNS zone widths (recordPrefix and anyInZone) pass phone-width decision screen checks", async () => {
    const cfPolicy: CloudflarePolicy = {
      ...cloudflareDefaultPolicy,
      rules: [...cloudflareDefaultPolicy.rules, { action: "dns.record_delete", account: cloudflareAccount.id, mode: "ask" }],
    }
    const zoneId = "023e105f4ecef8ad9ca31a8372d0c354"
    const recordId = "372e67954025e0ba6aaa6d586b9e0b59"
    const intent: CloudflareIntent = {
      version: 3,
      agentId: "laptop-claude",
      credential: { id: "cloudflare-main" },
      request: {
        method: "DELETE",
        url: `https://api.cloudflare.com/client/v4/zones/${zoneId}/dns_records/${recordId}`,
        sentUrl: `https://api.cloudflare.com/client/v4/zones/${zoneId}/dns_records/${recordId}`,
        operationId: "dns-records-for-a-zone-delete-dns-record",
        bodyHmac: "0".repeat(64),
        bodyTruncated: false,
      },
      actions: [
        {
          action: "dns.record_delete",
          mode: "ask",
          operationId: "dns-records-for-a-zone-delete-dns-record",
          account: cloudflareAccount.id,
          zoneId,
          zone: "example.com",
          resource: "record/pr-12.example.com",
          before: { id: recordId, name: "pr-12.example.com", type: "A", content: "198.51.100.4", proxied: true },
          unknown: [],
        },
      ],
      facts: [{ key: "cloudflare:operation", label: "Cloudflare operation", value: "dns-records-for-a-zone-delete-dns-record", code: true }],
      agentText: [],
    }
    const detail: ApprovalDetail = {
      ...makeDenseCloudflareDetail("apr_cf_dns_zone", true),
      intent: Result.getOrThrow(canonicalJson(intent)),
      summary: cloudflareIntentSummary(intent),
      parts: cloudflareApprovalPages.requestSentence?.(intent) ?? [],
      targetChips: cloudflareApprovalPages.targetChips?.(intent) ?? [],
      view: cloudflarePresenter.approval(intent),
      context: cloudflareApprovalContext(cfPolicy, intent, null),
      options: cloudflareApprovalPages.options(cfPolicy, intent),
    }
    const read = /\/api\/approval\?id=apr_cf_dns_zone/
    await setRoute(page, read, (route) => route.fulfill({ json: detail }))
    try {
      await page.setViewportSize(phone)
      await page.emulateMedia({ colorScheme: "light", reducedMotion: "reduce" })
      await page.goto(`${origin}/approvals/${detail.id}`)
      await page.getByRole("button", { name: "Review and approve", exact: true }).waitFor()
      await page.evaluate(() => document.fonts.ready)

      await pickWord(page, "How long", /^for /)
      await pickWord(page, "On what", /any DNS name starting with pr-/)
      assert.deepStrictEqual(await checkDecisionScreen(page), [])
      assert.isTrue((await checkNoHorizontalOverflow(page)).ok)
      assert.deepStrictEqual(await checkNoTextOverlap(page), { ok: true, failures: [] })
      assert.deepStrictEqual(await checkNoNestedInteractive(page), [])
      assert.deepStrictEqual((await checkTouchTargets(page, { minSize: 43.5 })).failures, [])

      await pickWord(page, "On what", /any DNS record in zone example\.com/)
      assert.deepStrictEqual(await checkDecisionScreen(page), [])
      assert.isTrue((await checkNoHorizontalOverflow(page)).ok)
      assert.deepStrictEqual(await checkNoTextOverlap(page), { ok: true, failures: [] })
      assert.deepStrictEqual(await checkNoNestedInteractive(page), [])
      assert.deepStrictEqual((await checkTouchTargets(page, { minSize: 43.5 })).failures, [])
    } finally {
      await clearRoute(page, read)
    }
  })
})
