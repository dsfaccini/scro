/**
 * Real-Chromium Playwright browser suite for approval communication:
 * - Hard bottom-anchor rule: `.ask-foot` has zero elements rendered after it.
 * - Single 48px floating orb opens unified 3-tab sheet (`Ask | Note | Payload`).
 * - Dynamic tab omission (`Ask` hidden when `interactive: false`, `Note` hidden when absent/disabled).
 * - Invariant 1: Per-`request_id` `localStorage` draft auto-save survives tab switch, dismiss/reopen, and reload.
 * - Invariant 2: Axis-locked horizontal swipe switches tabs and respects inner-scroller guard on `.comms-quick-strip`.
 * - Invariant 3: 2-detent vertical sheet (`medium` -> `full` -> `medium` -> closed; NEVER straight from `full` to closed).
 *
 * When `SCRO_COMMS_SHOTS_DIR` is set, writes PNG screenshots in Light and Dark at 390px and 1280px.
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
import { cloudflareApprovalPages } from "../src/server/cloudflare/pages"
import { cloudflareAccount, freePort, signIn, startServer, stopServer, vaultOrigin, type VaultPlayer } from "./app"
import { clearRoute, setRoute } from "./route"

const phone = { width: 390, height: 844 }
const desktop = { width: 1280, height: 800 }
const shotsDir = process.env["SCRO_COMMS_SHOTS_DIR"] ?? ""

const saveShot = async (page: Page, name: string) => {
  if (shotsDir === "") return
  mkdirSync(shotsDir, { recursive: true })
  await page.screenshot({ path: join(shotsDir, name), fullPage: false })
}

const makeDetail = (
  id: string,
  overrides: Partial<ApprovalDetail> = {},
): ApprovalDetail => {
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
  const view = cloudflarePresenter.approval(intent)
  const options = cloudflareApprovalPages.options(cfPolicy, intent)
  const context = cloudflareApprovalContext(cfPolicy, intent, null)
  return {
    id,
    gate: "cloudflare",
    agentId: intent.agentId,
    status: "pending",
    createdAt: Date.now() - 20_000,
    waiting: true,
    deniedUntil: null,
    denyReason: null,
    expiredBy: null,
    blockedUntil: null,
    intent: Result.getOrThrow(canonicalJson(intent)),
    summary: cloudflareIntentSummary(intent),
    view,
    context,
    grantAction: "worker.deploy",
    grantCap: { minutes: 60, uses: 10 },
    grantWidths: ["thisWorker"],
    noGrant: null,
    options,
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
    turnState: "waiting_for_person",
    turnCount: 0,
    turnDeadline: null,
    questionDeliveredAt: null,
    agentNote: "Deploying staging OAuth callback fix from PR #42 per your staging rule.",
    interactive: true,
    question: null,
    reply: null,
    messages: [],
    agentNoteMaxChars: 500,
    defaultReplyTimeoutSeconds: 45,
    orgMaxReplyTimeoutSeconds: 300,
    ...overrides,
  }
}

const dispatchSwipe = async (
  page: Page,
  selector: string,
  from: { readonly x: number; readonly y: number },
  to: { readonly x: number; readonly y: number },
) => {
  await page.evaluate(
    ({ sel, start, end }) => {
      const el = document.querySelector(sel)
      if (el === null) throw new Error(`missing swipe target: ${sel}`)
      el.dispatchEvent(new PointerEvent("pointerdown", { bubbles: true, cancelable: true, button: 0, pointerType: "touch", clientX: start.x, clientY: start.y }))
      el.dispatchEvent(new PointerEvent("pointermove", { bubbles: true, cancelable: true, pointerType: "touch", clientX: end.x, clientY: end.y }))
      el.dispatchEvent(new PointerEvent("pointerup", { bubbles: true, cancelable: true, pointerType: "touch", clientX: end.x, clientY: end.y }))
    },
    { sel: selector, start: from, end: to },
  )
}

describe("approval comms browser invariants", () => {
  let dir = ""
  let port = 0
  let origin = ""
  let server: ChildProcess | undefined
  let browser: Browser | undefined
  let vault: VaultPlayer

  beforeAll(async () => {
    dir = mkdtempSync(join(tmpdir(), "scro-comms-browser-"))
    port = await freePort()
    origin = `http://localhost:${port}`
    const started = await startServer(port, join(dir, "scro.db"))
    server = started.server
    vault = started.vault
    browser = await chromium.launch({ headless: true })
  }, 60_000)

  afterAll(async () => {
    await browser?.close()
    if (server !== undefined) await stopServer(server)
    if (dir !== "") rmSync(dir, { recursive: true, force: true })
  })

  it("enforces hard bottom-anchor, orb/tabs, draft persistence, swipe tab-switching + scroller guard, and 2-detent vertical sheet", async () => {
    assert(browser !== undefined)
    const context = await browser.newContext({ viewport: phone, colorScheme: "dark" })
    const page = await context.newPage()
    const approvalId = "apr_comms_1"
    let detail = makeDetail(approvalId)
    let eventSeq = 1
    const eventWaiters: Array<() => void> = []
    let notifyPollReady: (() => void) | null = null
    const pollReadyPromise = () =>
      eventWaiters.length > 0
        ? Promise.resolve()
        : new Promise<void>((resolve) => {
            notifyPollReady = resolve
          })
    assert.strictEqual(await signIn(page, origin, vault, "/approvals"), "/approvals")
    await setRoute(page, `**/api/approval?id=${approvalId}*`, (route) =>
      route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify(detail) }),
    )
    await setRoute(page, "**/api/waiting/events*", async (route) => {
      const url = new URL(route.request().url())
      const since = url.searchParams.get("since")
      if (since === null || Number(since) !== eventSeq) {
        await route.fulfill({
          status: 200,
          contentType: "application/json",
          body: JSON.stringify({ seq: eventSeq, changed: since !== null && Number(since) !== eventSeq }),
        })
        return
      }
      await new Promise<void>((resolve) => {
        const timer = setTimeout(resolve, 25_000)
        eventWaiters.push(() => {
          clearTimeout(timer)
          resolve()
        })
        if (notifyPollReady !== null) {
          const fn = notifyPollReady
          notifyPollReady = null
          fn()
        }
      })
      await route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify({ seq: eventSeq, changed: Number(since) !== eventSeq }),
      }).catch(() => undefined)
    })
    await setRoute(page, `**/api/approvals/${approvalId}/ask`, (route) => {
      detail = makeDetail(approvalId, {
        turnState: "waiting_for_agent",
        turnCount: 1,
        turnDeadline: Date.now() + 45_000,
        questionDeliveredAt: Date.now(),
        question: "Did you verify staging config?",
      })
      return route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify({
          ok: true,
          turnState: "waiting_for_agent",
          turnCount: 1,
          turnDeadline: detail.turnDeadline,
          question: "Did you verify staging config?",
        }),
      })
    })

    await page.goto(`${origin}/approvals/${approvalId}`, { waitUntil: "networkidle" })
    await page.locator(".comms-orb").waitFor({ state: "visible" })

    // Zero horizontal overflow at 390px.
    const overflow = await page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth)
    assert.isAtMost(overflow, 0, "expected zero horizontal overflow at 390px")

    // Zero overlap between resting 48px orb and facts box.
    const orbOverlap = await page.evaluate(() => {
      const orb = document.querySelector(".comms-orb")?.getBoundingClientRect()
      const facts = document.querySelector(".ask-facts")?.getBoundingClientRect()
      if (!orb || !facts) return false
      return orb.left < facts.right && orb.right > facts.left && orb.top < facts.bottom && orb.bottom > facts.top
    })
    assert.isFalse(orbOverlap, "expected resting orb not to overlap .ask-facts")

    // Hard bottom-anchor rule: ZERO sibling elements rendered after .ask-foot.
    const afterFootCount = await page.evaluate(() => {
      const foot = document.querySelector(".ask-foot")
      if (foot === null) return -1
      let count = 0
      let next = foot.nextElementSibling
      while (next !== null) {
        count += 1
        next = next.nextElementSibling
      }
      return count
    })
    assert.strictEqual(afterFootCount, 0, "expected ZERO elements beneath .ask-foot")
    await saveShot(page, "phone-dark-orb.png")

    // Open unified sheet -> starts at medium detent on Ask tab.
    await page.locator(".comms-orb").click()
    const sheet = page.locator(".comms-sheet")
    await sheet.waitFor({ state: "visible" })
    assert.strictEqual(await sheet.getAttribute("data-detent"), "medium")

    // Grabber click toggles aria-expanded and medium <-> full detent.
    const grabber = page.locator(".comms-sheet-grabber-btn")
    assert.strictEqual(await grabber.getAttribute("aria-expanded"), "false")
    await grabber.click()
    assert.strictEqual(await grabber.getAttribute("aria-expanded"), "true")
    assert.strictEqual(await sheet.getAttribute("data-detent"), "full")
    await grabber.click()
    assert.strictEqual(await grabber.getAttribute("aria-expanded"), "false")
    assert.strictEqual(await sheet.getAttribute("data-detent"), "medium")

    // Invariant 1: draft auto-save survives tab switch, dismiss/reopen, and reload.
    const composer = page.locator(".comms-composer-input")
    await composer.fill("Did you verify staging config?")
    await page.locator(".comms-draft-pill").waitFor({ state: "visible" })
    await saveShot(page, "phone-dark-sheet-medium-ask.png")

    // Secret-shaped draft must NOT be persisted in localStorage.
    await composer.fill("ghp_1234567890abcdef123456")
    assert.strictEqual(
      await page.evaluate((id) => localStorage.getItem(`scro:ask-draft:${id}`), approvalId),
      null,
      "secret-shaped text must never persist to localStorage",
    )
    await composer.fill("Did you verify staging config?")

    // Invariant 2: horizontal swipe switches Ask -> Note; inner-scroller guard ignores quick-strip swipe.
    await dispatchSwipe(page, ".comms-quick-strip", { x: 260, y: 500 }, { x: 120, y: 505 })
    assert.strictEqual(await page.getByRole("tab", { name: /Ask/i }).getAttribute("aria-selected"), "true")

    await dispatchSwipe(page, ".comms-sheet-head", { x: 260, y: 420 }, { x: 120, y: 422 })
    assert.strictEqual(await page.getByRole("tab", { name: /Note/i }).getAttribute("aria-selected"), "true")

    // Check Payload tab and capture screenshot.
    await page.getByRole("tab", { name: /Payload/i }).click()
    await page.locator(".comms-payload-panel").waitFor({ state: "visible" })
    await saveShot(page, "phone-dark-sheet-payload.png")

    // Return to Note tab for full detent test.
    await page.getByRole("tab", { name: /Note/i }).click()

    // Invariant 3: swipe UP medium -> full; swipe DOWN full -> medium (NEVER closed!); swipe DOWN medium -> closed.
    await dispatchSwipe(page, ".comms-sheet-grabber-btn", { x: 200, y: 380 }, { x: 200, y: 260 })
    assert.strictEqual(await sheet.getAttribute("data-detent"), "full")
    await page.waitForFunction(() => {
      const el = document.querySelector(".comms-sheet")
      return el !== null && el.getBoundingClientRect().height >= window.innerHeight * 0.9
    })
    await saveShot(page, "phone-dark-sheet-full-note.png")

    // Scrolled-body vertical drag guard: scrolling inside `.comms-sheet-body` must NOT collapse sheet.
    const scrolledTo = await page.evaluate(() => {
      const body = document.querySelector(".comms-sheet-body")
      if (body === null) return 0
      const filler = document.createElement("div")
      filler.id = "comms-scroll-filler"
      filler.style.flex = "none"
      filler.style.height = "1200px"
      body.appendChild(filler)
      body.scrollTop = 200
      return body.scrollTop
    })
    assert.isAbove(scrolledTo, 100, "expected .comms-sheet-body to be scrolled before drag guard test")
    await dispatchSwipe(page, ".comms-sheet-body", { x: 200, y: 300 }, { x: 200, y: 460 })
    assert.strictEqual(await sheet.getAttribute("data-detent"), "full", "dragging scrolled body must not collapse sheet")
    await page.evaluate(() => {
      document.querySelector("#comms-scroll-filler")?.remove()
      const body = document.querySelector(".comms-sheet-body")
      if (body !== null) body.scrollTop = 0
    })

    await dispatchSwipe(page, ".comms-sheet-grabber-btn", { x: 200, y: 80 }, { x: 200, y: 220 })
    assert.strictEqual(await sheet.isVisible(), true, "swipe down from full MUST return to medium, never close")
    assert.strictEqual(await sheet.getAttribute("data-detent"), "medium")

    await dispatchSwipe(page, ".comms-sheet-grabber-btn", { x: 200, y: 380 }, { x: 200, y: 500 })
    assert.strictEqual(await sheet.isVisible(), false, "swipe down from medium closes sheet")

    // Reload and confirm draft persisted in localStorage.
    while (eventWaiters.length > 0) eventWaiters.pop()?.()
    await page.reload({ waitUntil: "networkidle" })
    assert.strictEqual(await page.locator(".comms-orb").getAttribute("data-has-draft"), "true")
    await page.locator(".comms-orb").click()
    assert.strictEqual(await page.locator(".comms-composer-input").inputValue(), "Did you verify staging config?")

    // Send question -> card shows Waiting on laptop and localStorage draft is cleared.
    await page.getByRole("button", { name: /Send to laptop/i }).click()
    await page.locator(".comms-coord-card").waitFor({ state: "visible" })
    assert.include(await page.locator(".comms-coord-card").textContent(), "Waiting on laptop")
    assert.strictEqual(
      await page.evaluate((id) => localStorage.getItem(`scro:ask-draft:${id}`), approvalId),
      null,
      "draft must clear after sending",
    )
    await saveShot(page, "phone-dark-waiting.png")

    // Live update to Replied WITHOUT page.reload() via /api/waiting/events long-poll.
    // Wait until the active long-poll has registered in `eventWaiters` before bumping `eventSeq`.
    await pollReadyPromise()
    detail = makeDetail(approvalId, {
      turnState: "replied",
      turnCount: 1,
      question: "Did you verify staging config?",
      reply: "Checked staging env vars and dry-run bundle: zero prod bindings.",
    })
    eventSeq += 1
    while (eventWaiters.length > 0) eventWaiters.pop()?.()
    await page.locator(".comms-coord-card.is-replied").waitFor({ state: "visible", timeout: 10_000 })
    await saveShot(page, "phone-dark-replied.png")

    // Light-mode phone screenshots (wait for color-scheme media query to settle).
    await page.emulateMedia({ colorScheme: "light" })
    await page.waitForFunction(() => window.matchMedia("(prefers-color-scheme: light)").matches)
    await page.reload({ waitUntil: "networkidle" })
    await page.locator(".comms-coord-card.is-replied").waitFor({ state: "visible" })
    await saveShot(page, "phone-light-replied.png")
    await page.locator(".comms-orb").click()
    await saveShot(page, "phone-light-sheet-medium.png")

    // Desktop dark resting orb + sheet screenshots.
    await page.setViewportSize(desktop)
    await page.emulateMedia({ colorScheme: "dark" })
    await page.waitForFunction(() => window.matchMedia("(prefers-color-scheme: dark)").matches)
    await page.keyboard.press("Escape")
    await saveShot(page, "desktop-dark-orb.png")
    await page.locator(".comms-orb").click()
    await saveShot(page, "desktop-dark-sheet-medium.png")
    await page.emulateMedia({ colorScheme: "light" })
    await page.waitForFunction(() => window.matchMedia("(prefers-color-scheme: light)").matches)
    await saveShot(page, "desktop-light-sheet-medium.png")

    // Terminal state clears any saved draft from localStorage.
    await page.evaluate((id) => localStorage.setItem(`scro:ask-draft:${id}`, "Stale unsent draft"), approvalId)
    detail = makeDetail(approvalId, {
      status: "denied",
      turnState: "waiting_for_person",
    })
    await page.reload({ waitUntil: "networkidle" })
    await page.waitForFunction((id) => localStorage.getItem(`scro:ask-draft:${id}`) === null, approvalId)

    // Dynamic tab omission when non-interactive and note disabled.
    detail = makeDetail(approvalId, { interactive: false, agentNote: null, agentNoteMaxChars: 0, turnState: "waiting_for_person" })
    await page.reload({ waitUntil: "networkidle" })
    await page.locator(".comms-orb").click()
    assert.strictEqual(await page.getByRole("tab", { name: /Ask/i }).count(), 0)
    assert.strictEqual(await page.getByRole("tab", { name: /Note/i }).count(), 0)
    assert.strictEqual(await page.getByRole("tab", { name: /Payload/i }).count(), 1)

    await clearRoute(page, "**/api/waiting/events*")
    await clearRoute(page, `**/api/approval?id=${approvalId}*`)
    await clearRoute(page, `**/api/approvals/${approvalId}/ask`)
    await context.close()
  }, 60_000)
})
