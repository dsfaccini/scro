/**
 * The built web app in headless Chromium at phone size (390×844). Every tap
 * hands off to the vault page, whose half the test plays (`app.ts`). `bun run browser` builds the
 * app and runs this file; agent_docs/browser.md explains the browser.
 */
import type { ChildProcess } from "node:child_process"
import { mkdirSync } from "node:fs"
import { mkdtempSync, rmSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import axe from "axe-core"
import { type Browser, chromium, type Locator, type Page } from "playwright-core"
import { afterAll, assert, beforeAll, describe, inject, it } from "vitest"
import { Result, Schema } from "effect"
import { type AwsIntent, type AwsPolicy, awsDefaultPolicy, awsIntentSummary, awsPresenter } from "@scro/core/aws"
import type { Sentence, ViewSection } from "@scro/core"
import { type CloudflareIntent, type CloudflarePolicy, cloudflareDefaultPolicy, cloudflareIntentSummary, cloudflarePresenter } from "@scro/core/cloudflare"
import { gcpDefaultPolicy, gcpGrantCapFor, type GcpIntent, gcpIntentSummary, type GcpPolicy, gcpPresenter } from "@scro/core/gcp"
import { llmDefaultPolicy, type LlmIntent, llmIntentSummary, type LlmPolicy, llmPresenter } from "@scro/core/llm"
import { buildIntent, canonicalJson, defaultPolicy, evaluate, type Intent, intentSummary } from "@scro/core/github"
import { buildPgIntentFromAction, pgIntentSummary, pgPresenter } from "@scro/core/pg"
import type { ApprovalDetail, ApprovalOptions } from "../src/lib/approval-api"
import { approvalOptions } from "../src/server/github/approval-options"
import { githubPresenter } from "../src/server/github/present"
import { requestSentence } from "../src/server/github/sentence"
import { awsApprovalPages } from "../src/server/aws/pages"
import { cloudflareApprovalPages } from "../src/server/cloudflare/pages"
import { gcpApprovalPages } from "../src/server/gcp/pages"
import { llmApprovalPages } from "../src/server/llm/pages"
import { choices, denyOpen, pickWord, says, word } from "./ask"
import { observeBrowserFailure } from "./failure-artifacts.mjs"
import {
  checkActiveFocusNotObscured,
  checkDecisionScreen,
  checkHints,
  checkInputFontSizes,
  checkNoHorizontalOverflow,
  checkNoNestedInteractive,
  checkTouchTargets,
  type TouchTargetWaiver,
} from "../../../../scripts/browser-a11y-checks.mjs"
import {
  agentCall,
  authorizeCall,
  awsAsk,
  mapAwsCredential,
  awsAccount,
  awsAuthorizeCall,
  workspaceDeleteCall,
  workspaceInviteCall,
  workspaceSendCall,
  closeSheet,
  freePort,
  openSheet,
  holdAuthorize,
  signIn,
  startServer,
  stopServer,
  recordFlowMoves,
  vaultOrigin,
  type VaultPlayer,
} from "./app"
import { clearRoute, setRoute, withRoute } from "./route"

const phone = { width: 390, height: 844 }

/** How far above the phone's bottom edge Approve must end: room for a font wider than the one that runs the test (C292). */
const firstScreenMargin = 32

const githubPolicy = defaultPolicy(["acme"])
/** `parts` as the server sends it: the gate's sentence, or none. */
const partsOf = (parts: Sentence | undefined) => (parts === undefined ? {} : { parts })
const githubApproval = (id: string, intent: Intent): ApprovalDetail => ({
  ...partsOf(requestSentence(intent)),
  id, gate: "github", agentId: intent.agentId, status: "pending", createdAt: Date.now(), waiting: true,
  deniedUntil: null, denyReason: null, expiredBy: null, blockedUntil: null,
  intent: Result.getOrThrow(canonicalJson(intent)), summary: intentSummary(intent), view: githubPresenter.approval(intent),
  grantAction: null, grantCap: null, grantWidths: [], noGrant: null, options: approvalOptions(githubPolicy, intent),
  grant: null, settledBy: null, agentPending: [], group: [], repeatOf: null, askContext: null, next: null,
  afterDecision: "next", firstTime: { repos: [], agent: false }, sameAddressAsAgent: "no", previous: null, vaultUrl: vaultOrigin,
})

/** A pending approval of another gate, with the sentence, the options and the sections its server sends. */
const gateApproval = <Policy, GateIntent extends { readonly agentId: string }>(
  id: string,
  gate: string,
  pages: {
    readonly options: (policy: Policy, intent: GateIntent) => ApprovalOptions | null
    readonly requestSentence?: (intent: GateIntent) => Sentence | undefined
    readonly targetChips?: (intent: GateIntent) => ApprovalDetail["targetChips"]
  },
  policy: Policy,
  intent: GateIntent,
  shown: { readonly summary: string; readonly view: ReadonlyArray<ViewSection> },
): ApprovalDetail => ({
  id, gate, agentId: intent.agentId, status: "pending", createdAt: Date.now(), waiting: false,
  deniedUntil: null, denyReason: null, expiredBy: null, blockedUntil: null,
  intent: Result.getOrThrow(canonicalJson(intent)), ...shown, targetChips: pages.targetChips?.(intent) ?? [],
  ...partsOf(pages.requestSentence?.(intent)),
  grantAction: null, grantCap: null, grantWidths: [], noGrant: null, options: pages.options(policy, intent),
  grant: null, settledBy: null, agentPending: [], group: [], repeatOf: null, askContext: null, next: null,
  afterDecision: "next", firstTime: { repos: [], agent: false }, sameAddressAsAgent: "no", previous: null, vaultUrl: vaultOrigin,
})

/** Narrow documented phone touch-target waivers; unused waivers fail the run so waivers never go stale. */
const phoneTouchWaivers: ReadonlyArray<TouchTargetWaiver> = [
  { selector: "p a[href], li a[href]:not(.list-row):not(.card-link), .decided-line a[href]", reason: "WCAG 2.5.8 inline sentence links" },
]

describe("phone layout", () => {
  const scratch = mkdtempSync(join(tmpdir(), "scro-browser-"))
  const held = new AbortController()
  const errors: Array<string> = []
  const usedWaivers = new Set<string>()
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
    page.on("pageerror", (error) => errors.push(error.message))
    page.on("console", (m) => /Content Security Policy|Refused to|ui flow /i.test(m.text()) && errors.push(m.text()))
    // A saved return path wins over onboarding, which a sign-in lands on while no policy version is signed.
    assert.strictEqual(await signIn(page, origin, vault, "/approvals"), "/approvals")
    await page.goto(`${origin}/onboarding`)
  })

  afterAll(async () => {
    held.abort()
    await browser?.close()
    if (server !== undefined) await stopServer(server)
    rmSync(scratch, { recursive: true, force: true })
  })

  it("persona-03 §9: onboarding numbers its steps once, 1 to 4, and asks for no backup passkey before an approval (F2)", async () => {
    await page.getByRole("heading", { name: "Step 4: The defaults you're adopting" }).waitFor()
    assert.deepStrictEqual(await page.locator(".step-number").allInnerTexts(), ["1", "2", "3", "4"])
    assert.strictEqual(await page.getByRole("link", { name: "Add a passkey on the vault page" }).count(), 0)
    await fitsWidth("onboarding")
    assert.deepStrictEqual(errors, [])
  })

  it("C130: a hint opens on a tap within the phone's width, and the next tap or a tap outside closes it", async () => {
    const hint = page.getByRole("button", { name: "What listing an owner does" })
    const text = page.locator(".hint-body", { hasText: "On any other owner's repo" })
    await hint.tap()
    await text.waitFor()
    assert.strictEqual(await hint.getAttribute("aria-expanded"), "true")
    const box = await text.boundingBox()
    assert.isNotNull(box)
    assert.isAtLeast(box?.x ?? -1, 0)
    assert.isAtMost((box?.x ?? Infinity) + (box?.width ?? 0), phone.width)
    await fitsWidth("an open hint")
    await hint.tap()
    await text.waitFor({ state: "hidden" })
    await hint.tap()
    await text.waitFor()
    await page.getByRole("heading", { name: "Step 3: What scro cannot see" }).tap()
    await text.waitFor({ state: "hidden" })
    assert.deepStrictEqual(errors, [])
  })

  it("C130: a hint in a narrow box at the screen's right edge opens as wide as its text needs, with a long word in it", async () => {
    const hint = page.getByRole("button", { name: "What listing an owner does" })
    // The page's own hint, squeezed: no page need hold a box this narrow for the test to run.
    await hint.evaluate((button) => {
      const holder = button.closest(".hint")?.parentElement
      const text = document.getElementById(button.getAttribute("aria-controls") ?? "")
      if (!(holder instanceof HTMLElement) || text === null) throw new Error("the hint has no holder or no text")
      Object.assign(holder.style, { width: "75px", marginInlineStart: "auto", overflow: "hidden" })
      text.append(` repo.${"workflow".repeat(12)}`)
    })
    for (const size of [{ width: 320, height: 568 }, { width: 1280, height: 800 }, phone]) {
      await page.setViewportSize(size)
      assert.deepStrictEqual(await checkHints(page), [], `${size.width}px`)
    }
    const text = page.locator(".hint-body", { hasText: "On any other owner's repo" })
    const frames = () => page.evaluate(() => new Promise((done) => requestAnimationFrame(() => requestAnimationFrame(done))))
    // The explanation stays at its button when the page scrolls, and when content above it grows.
    await hint.tap()
    await text.waitFor()
    const apart = async () => ((await text.boundingBox())?.y ?? NaN) - ((await hint.boundingBox())?.y ?? NaN)
    const before = await apart()
    await page.evaluate(() => window.scrollBy(0, 40))
    await frames()
    assert.approximately(await apart(), before, 1)
    await hint.evaluate((button) => {
      const holder = button.closest(".hint")?.parentElement
      if (holder instanceof HTMLElement) holder.style.marginTop = "30px"
    })
    await page.waitForTimeout(250)
    assert.approximately(await apart(), before, 1)
    await hint.tap()
    // Near the screen's end it opens above.
    await page.evaluate(() => window.scrollTo(0, 0))
    const at = await hint.boundingBox()
    await page.setViewportSize({ width: phone.width, height: Math.round((at?.y ?? 0) + (at?.height ?? 0)) + 60 })
    await hint.tap()
    await text.waitFor()
    await frames()
    const [over, from] = [await text.boundingBox(), await hint.boundingBox()]
    assert.isAtMost((over?.y ?? Infinity) + (over?.height ?? 0), from?.y ?? -1)
    assert.isAtLeast(over?.height ?? 0, 100)
    // On a screen too low for its text, it takes the keyboard's focus and scrolls. With its button off the screen, it closes.
    await page.setViewportSize({ width: phone.width, height: 260 })
    await hint.evaluate((button) => button.scrollIntoView({ block: "center" }))
    await hint.evaluate((button) => button.getAttribute("aria-expanded") === "false" && button instanceof HTMLElement && button.click())
    await frames()
    assert.strictEqual(await text.getAttribute("tabindex"), "0")
    await text.focus()
    await page.keyboard.press("Escape")
    await text.waitFor({ state: "hidden" })
    assert.isTrue(await hint.evaluate((button) => button === document.activeElement), "Escape gives the focus back to the button")
    await hint.tap()
    await text.waitFor()
    await page.setViewportSize(phone)
    await page.evaluate(() => window.scrollTo(0, document.body.scrollHeight))
    await text.waitFor({ state: "hidden" })
    // A browser that knows no popovers, such as Safari 16, opens it as readable.
    await page.evaluate(() => {
      Reflect.deleteProperty(HTMLElement.prototype, "showPopover")
      Reflect.deleteProperty(HTMLElement.prototype, "hidePopover")
      for (const body of document.querySelectorAll(".hint-body")) body.removeAttribute("popover")
    })
    for (const size of [{ width: 320, height: 568 }, { width: 1280, height: 800 }, phone]) {
      await page.setViewportSize(size)
      assert.deepStrictEqual(await checkHints(page), [], `${size.width}px, no popovers`)
    }
    await page.reload()
    assert.deepStrictEqual(errors, [])
  })

  it("persona-03 §8: Approve on a first-time bot.invoke is on the phone's first screen", async () => {
    await page.getByLabel("GitHub users or orgs").fill("acme")
    // B6: one owner and the one id scro knows, the proxy process's one GitHub credential, prefill it.
    await page.waitForFunction(
      () => document.querySelector<HTMLInputElement>("input[list=known-credentials]")?.value === "github-main",
    )
    await page.getByText("I read what scro cannot see").click()
    await page.getByRole("button", { name: "Review the first version" }).click()
    await page.getByRole("button", { name: "Sign on the vault page" }).click()
    await vault.complete(page, "/policy")
    await page.waitForURL(/\/policy/)

    const call = authorizeCall(
      "laptop-claude",
      "POST",
      "https://api.github.com/repos/acme/widgets/issues/9/comments",
      JSON.stringify({ body: "@claude please review the flaky test fix, focus on the retry loop" }),
    )
    await holdAuthorize(origin, call, held.signal)

    await page.goto(`${origin}/approvals`)
    await page.locator("a[href^='/approvals/apr_']").first().click()
    await page.getByText("A first time. Read this one closely.").waitFor()
    await page.locator(".ask-summary", { hasText: "bot.invoke" }).waitFor()
    await onFirstScreen(page.getByRole("button", { name: "Review and approve", exact: true }), "a GitHub approval")
    await fitsWidth("a GitHub approval")
    assert.deepStrictEqual(errors, [])
  })

  it("approval-options §6.2: with a grant picked, its choices open in place and Approve stays on the first screen", async () => {
    const call = authorizeCall("laptop-claude", "POST", "https://api.github.com/repos/acme/widgets/labels", JSON.stringify({ name: "triage", color: "ff0000" }))
    await holdAuthorize(origin, call, held.signal)
    await page.goto(`${origin}/approvals`)
    await page.locator("a[href^='/approvals/apr_']", { hasText: /label/ }).first().click()
    await pickWord(page, "How long", /^for 4 h/)
    assert.match(await says(page), /until .+ up to \d+ times$/)
    await onFirstScreen(page.getByRole("button", { name: "Review and approve", exact: true }), "an approval with a grant picked")
    await fitsWidth("an approval with a grant picked")
    await checkTargets("an approval with a grant picked")
    assert.deepStrictEqual(errors, [])
  })

  it("shows PR warnings before the phone decision and supports keyboard disclosure of the exact commit", async () => {
    const repo = "acme/widgets"
    const headSha = "a134ef9c803b7827c247b9f75d94de707c29eada"
    const diff = `https://github.com/${repo}/compare/${"b".repeat(40)}...${headSha}`
    const url = `https://api.github.com/repos/${repo}/pulls/12/merge`
    const agentId = "build-runner"
    const path = ".github/workflows/release.yml"
    const intentFor = (sensitive: boolean) => buildIntent({
      agentId,
      request: { method: "PUT", url, sentUrl: url, bodyHmac: "0".repeat(64), bodyTruncated: false },
      decision: evaluate(githubPolicy, { agentId, actions: [
        { action: "pr.merge", targets: { repo, pr: 12, base: "main", headSha, headRepo: repo, sensitive }, unresolved: [] },
      ] }),
      facts: [
        { key: `pr:${repo}#12:head`, label: "PR #12 head commit", value: headSha, code: true },
        { key: `pr:${repo}#12:files`, label: "PR #12 files changed", value: "4", code: false },
        { key: `pr:${repo}#12:lines`, label: "PR #12 lines", value: "+42 −12", code: false },
        { key: `pr:${repo}#12:sensitive-paths`, label: "PR #12 sensitive paths", value: sensitive ? path : "none", code: sensitive },
        { key: `pr:${repo}#12:checks`, label: "PR #12 CI at a134ef9", value: "failure", code: false },
        { key: `pr:${repo}#12:diff`, label: "PR #12 diff at a134ef9", value: diff, code: false },
      ],
      agentText: [{ key: `pr:${repo}#12:title`, label: "PR #12 title", text: "Keep retry state across refreshes" }],
      credential: { id: "github-main", owner: "acme" },
    })
    const read = /\/api\/approval\?id=apr_phone_merge/
    for (const sensitive of [false, true]) {
      const id = sensitive ? "apr_phone_merge_sensitive" : "apr_phone_merge"
      // The sensitive one waits in an approval group, whose button joins the two at the screen's end.
      const detail = { ...githubApproval(id, intentFor(sensitive)), group: sensitive ? [id, "apr_phone_merge_grouped"] : [] }
      await setRoute(page, read, (route) => route.fulfill({ json: detail }))
      try {
        await page.goto(`${origin}/approvals/${detail.id}`)
        const approve = page.getByRole("button", { name: "Review and approve", exact: true })
        await approve.waitFor()
        if (sensitive) {
          await page.evaluate(() => document.fonts.ready)
          await onFirstScreen(page.locator(".ask-note", { hasText: "Pull request 12 changes" }).getByText(path, { exact: true }), "the notice of a changed workflow")
          await onFirstScreen(approve, "a PR merge that changes a workflow")
        } else {
          await onFirstScreen(approve, "a PR merge with failed checks")
        }
        assert.strictEqual(await page.getByRole("button", { name: "Review and approve all 2" }).count(), sensitive ? 1 : 0)
        assert.isTrue(await page.getByText("failure", { exact: true }).isVisible())
        assert.strictEqual(await page.getByRole("link", { name: "Open pull request 12 at a134ef9 on GitHub" }).getAttribute("href"), diff)
        const commit = page.locator("summary", { hasText: "Head commit" })
        const full = page.getByText(headSha, { exact: true }).first()
        assert.isFalse(await full.isVisible())
        await commit.press("Enter")
        assert.isTrue(await full.isVisible())
        await fitsWidth("an expanded PR head commit")
        await commit.press("Space")
        assert.isFalse(await full.isVisible())
        assert.deepStrictEqual(errors, [])
      } finally {
        await clearRoute(page, read)
      }
    }
  })

  it("shows a push's sensitive workflow path and pinned diff before the phone decision", async () => {
    const repo = "acme/widgets"
    const sha = "a".repeat(40)
    const base = "b".repeat(40)
    const key = `push:${repo}:main`
    const path = ".github/workflows/release.yml"
    const url = `https://github.com/${repo}.git/git-receive-pack`
    const agentId = "build-runner"
    const detail = githubApproval("apr_phone_push", buildIntent({
      agentId,
      request: { method: "POST", url, sentUrl: url, bodyHmac: "0".repeat(64), bodyTruncated: false },
      decision: evaluate(githubPolicy, { agentId, actions: [
        { action: "git.push", targets: { repo, branch: "main", defaultBranch: "main", sha, sensitive: true, forced: false }, unresolved: [] },
      ] }),
      facts: [
        { key: `${key}:base`, label: "Push to main: main head now", value: base, code: true },
        { key: `${key}:ahead`, label: "Push to main: commits added", value: "2", code: false },
        { key: `${key}:behind`, label: "Push to main: commits dropped from main", value: "0", code: false },
        { key: `${key}:files`, label: "Push to main: files changed", value: "3", code: false },
        { key: `${key}:sensitive-paths`, label: "Push to main: sensitive paths", value: path, code: true },
        { key: `${key}:checks`, label: "Push to main: CI at aaaaaaa", value: "success", code: false },
      ],
      agentText: [],
      credential: { id: "github-main", owner: "acme" },
    }))
    const read = /\/api\/approval\?id=apr_phone_push$/
    await setRoute(page, read, (route) => route.fulfill({ json: detail }))
    try {
      await page.goto(`${origin}/approvals/${detail.id}`)
      const approve = page.getByRole("button", { name: "Review and approve", exact: true })
      await approve.waitFor()
      await onFirstScreen(approve, "a push with a sensitive workflow path")
      const warning = await page.locator(".approval-fact-paths.attention").getByText(path, { exact: true }).boundingBox()
      const decision = await approve.boundingBox()
      assert.isBelow((warning?.y ?? Infinity) + (warning?.height ?? 0), decision?.y ?? 0)
      const link = page.getByRole("link", { name: "Changes up to aaaaaaa on GitHub" })
      assert.strictEqual(await link.getAttribute("href"), `https://github.com/${repo}/compare/${base}...${sha}`)
      await page.locator(".comms-orb").click()
      await page.getByRole("tab", { name: "Payload" }).click()
      assert.isTrue(await page.getByText("Request details", { exact: true }).isVisible())
      await page.keyboard.press("Escape")
      await fitsWidth("a push with a sensitive workflow path")
      assert.deepStrictEqual(errors, [])
    } finally {
      await clearRoute(page, read)
    }
  })

  it("C-approval-page-return: Other refuses a time over the cap; back from the vault page and after a reload, the page as the person left it", async () => {
    await page.goto(`${origin}/approvals`)
    await page.locator("a[href^='/approvals/apr_']", { hasText: /label/ }).first().click()
    await pickWord(page, "How long", /^for 4 h/)
    const times = (await choices(page, "How long")).map((text) => text.replace(/,.*/, ""))
    assert.deepStrictEqual(times, ["just once", "for 15 min", "for 1 h", "for 4 h", "for 8 h", "for 24 h", "from now on (changes your policy)", "another time…"])
    await pickWord(page, "How long", /^another time/)
    const field = page.getByLabel(/^For how many hours/)
    assert.isTrue(await field.evaluate((element) => element === document.activeElement))
    await field.fill("6")
    const approve = page.locator(".ask-buttons .btn-primary")
    const sixHours = await says(page)
    for (const [over, under] of [["30", "6"], ["30.25", "23.75"]] as const) {
      await field.fill(under)
      const before = await says(page)
      await field.fill(over)
      await page.getByText("At most 24 h.", { exact: true }).waitFor()
      assert.strictEqual(await says(page), before)
      assert.isFalse(await approve.isDisabled())
    }
    await field.fill("6")
    await fitsWidth("an approval with another time open")

    // Back from the vault page without a tap: the page as it was, every control usable, the pick changeable.
    await openSheet(page, () => approve.click())
    await closeSheet(page)
    await page.waitForFunction(() => document.querySelector<HTMLButtonElement>(".ask-buttons .btn-primary")?.disabled === false)
    assert.strictEqual(await field.inputValue(), "6")
    assert.strictEqual(await page.locator(".handed-off").count(), 0)
    await pickWord(page, "How long", /^for 1 h/)
    assert.strictEqual(await field.count(), 0)
    assert.notStrictEqual(await says(page), sixHours)

    // A reload of the approval's page keeps the pick; an open from the list starts at just once (approval-options §6.3).
    const selected = () => word(page, "How long").locator("option:checked").textContent()
    await page.reload()
    await word(page, "How long").waitFor()
    assert.match((await selected()) ?? "", /^for 1 h/)
    // An open from a notification, which a home-screen app can load in this same tab, starts at just once too, and drops its mark.
    const approvalPath = new URL(page.url()).pathname
    await page.goto(`${origin}${approvalPath}?from=notification`)
    await page.getByRole("button", { name: "Review and approve", exact: true }).waitFor()
    assert.strictEqual(await selected(), "just once")
    assert.notInclude(page.url(), "from=notification")
    await pickWord(page, "How long", /^for 4 h/)
    await page.reload()
    await word(page, "How long").waitFor()
    assert.match((await selected()) ?? "", /^for 4 h/)
    // Through a sign-in too: the mark rides the return path, and the page after it opens with just once.
    await page.context().clearCookies()
    await page.goto(`${origin}${approvalPath}?from=notification`)
    await page.waitForURL((url) => url.pathname === "/login")
    assert.strictEqual(new URL(page.url()).searchParams.get("next"), `${approvalPath}?from=notification`)
    assert.strictEqual(await signIn(page, origin, vault, `${approvalPath}?from=notification`), approvalPath)
    await page.getByRole("button", { name: "Review and approve", exact: true }).waitFor()
    assert.strictEqual(await selected(), "just once")
    assert.notInclude(page.url(), "from=notification")
    await page.goto(`${origin}/approvals`)
    await page.locator("a[href^='/approvals/apr_']", { hasText: /label/ }).first().click()
    await page.getByRole("button", { name: "Review and approve", exact: true }).waitFor()
    assert.deepStrictEqual(errors, [])
  })

  it("C-approval-page-return: a read that lowers the grant cap shows Other's time again in the new cap's unit", async () => {
    // The read's durations, rewritten: a 2 h cap counts Other in hours, a 1 h cap in minutes.
    let durations = [60, 15, 120]
    const read = /\/api\/approval\?id=/
    const diagnostics = observeBrowserFailure(page.context(), (request) =>
      request.method() === "GET" && read.test(request.url()) ? "approval detail" : undefined,
    )
    try {
      await setRoute(page, read, async (route) => {
        const response = await route.fetch()
        const source = await response.text()
        const body = JSON.stringify(JSON.parse(source, (key, value: unknown) => {
          if (key === "durations") return durations
          if (key === "cap" && value !== null && typeof value === "object" && "minutes" in value) {
            return { ...value, minutes: Math.max(...durations) }
          }
          return value
        }))
        diagnostics.record({ event: "fixture reply", durations, status: response.status() })
        await route.fulfill({ response, body })
      })
      await page.goto(`${origin}/approvals`)
      await page.locator("a[href^='/approvals/apr_']", { hasText: /label/ }).first().click()
      await pickWord(page, "How long", /^for 1 h/)
      await pickWord(page, "How long", /^another time/)
      await page.getByLabel(/^For how many hours/).fill("0.5")
      durations = [60, 15]
      diagnostics.record({ event: "dispatch pageshow", durations })
      await page.evaluate(() => window.dispatchEvent(new Event("pageshow")))
      await page.getByText("at most 1 h.").waitFor()
      const offered = await choices(page, "How long")
      assert.isFalse(offered.includes("another time…"))
      assert.isTrue(offered.includes("for 4 h (the limit is 1 h)!"))
      assert.deepStrictEqual(errors, [])
    } catch (error) {
      const root = process.env["SCRO_BROWSER_FAILURE_DIR"]
      await diagnostics.capture(root === undefined ? undefined : join(root, "grant-cap")).catch((cause: unknown) => {
        console.error("Couldn’t capture grant-cap browser failure", cause)
      })
      throw error
    } finally {
      diagnostics.stop()
      await clearRoute(page, read)
    }
  })

  it("C-approval-page-return: refreshes the cap after a return during the initial approval read", async () => {
    await page.goto(`${origin}/approvals`)
    const href = await page.locator("a[href^='/approvals/apr_']", { hasText: /label/ }).first().getAttribute("href")
    if (href === null) return assert.fail("missing pending approval link")
    const approvalUrl = new URL(href, origin)
    const approvalId = approvalUrl.pathname.split("/").at(-1)
    const approvalRead = (url: URL) => url.pathname === "/api/approval" && url.searchParams.get("id") === approvalId
    await page.goto("about:blank")
    const initial = Promise.withResolvers<void>()
    const prepared = Promise.withResolvers<void>()
    const refreshed = Promise.withResolvers<void>()
    let reads = 0
    await setRoute(page, approvalRead, async (route) => {
      const first = ++reads === 1
      const durations = first ? [60, 15, 120] : [60, 15]
      const response = await route.fetch()
      const body = JSON.stringify(JSON.parse(await response.text(), (key, value: unknown) => {
        if (key === "durations") return durations
        if (key === "cap" && value !== null && typeof value === "object" && "minutes" in value) {
          return { ...value, minutes: Math.max(...durations) }
        }
        return value
      }))
      if (first) {
        prepared.resolve()
        await initial.promise
      }
      await route.fulfill({ response, body })
      if (!first) refreshed.resolve()
    })
    try {
      await page.goto(approvalUrl.href)
      const bound = AbortSignal.timeout(30_000)
      bound.addEventListener("abort", () => {
        prepared.reject(bound.reason)
        refreshed.reject(bound.reason)
      }, { once: true })
      await prepared.promise
      await page.locator('[data-flow="approval"][data-state="Loading"]').waitFor()
      await page.evaluate(() => window.dispatchEvent(new Event("pageshow")))
      assert.strictEqual(reads, 1)
      initial.resolve()
      await refreshed.promise
      await page.locator('[data-flow="approval"][data-read-seq="2"]').waitFor()
      await pickWord(page, "How long", /^for 1 h/)
      const offered = await choices(page, "How long")
      assert.isFalse(offered.some((text) => text.startsWith("for 2 h")))
      assert.isTrue(offered.some((text) => text.startsWith("for 15 min") && !text.endsWith("!")))
      assert.strictEqual(reads, 2)
    } finally {
      initial.resolve()
      await clearRoute(page, approvalRead)
    }
  })

  for (const returnEvent of ["pageshow", "visibilitychange"]) {
    it(`C-approval-page-return: queues a ${returnEvent} return during a read and shows the new cap`, async () => {
      const approvalRead = /\/api\/approval\?id=/
      const older = Promise.withResolvers<void>()
      const olderPrepared = Promise.withResolvers<void>()
      let hold = false
      let durations = [60, 15, 120]
      let reads = 0
      await setRoute(page, approvalRead, async (route) => {
        reads += 1
        const held = hold
        const offered = durations
        hold = false
        const response = await route.fetch()
        const body = JSON.stringify(JSON.parse(await response.text(), (key, value: unknown) => {
          if (key === "durations") return offered
          if (key === "cap" && value !== null && typeof value === "object" && "minutes" in value) {
            return { ...value, minutes: Math.max(...offered) }
          }
          return value
        }))
        if (held) {
          olderPrepared.resolve()
          await older.promise
        }
        await route.fulfill({ response, body })
      })
      try {
        await page.goto(`${origin}/approvals`)
        await page.locator("a[href^='/approvals/apr_']", { hasText: /label/ }).first().click()
        await page.locator('[data-flow="approval"][data-event="Read"]').waitFor()
        await pickWord(page, "How long", /^for 1 h/)
        await pickWord(page, "How long", /^another time/)
        await page.getByLabel(/^For how many hours/).fill("0.5")

        hold = true
        await page.evaluate(() => window.dispatchEvent(new Event("pageshow")))
        const bound = AbortSignal.timeout(30_000)
        bound.addEventListener("abort", () => olderPrepared.reject(bound.reason), { once: true })
        await olderPrepared.promise
        const countBeforeReturn = reads
        durations = [60, 15]
        if (returnEvent === "visibilitychange") {
          await page.evaluate(() => {
            Object.defineProperty(document, "visibilityState", { configurable: true, value: "hidden" })
            document.dispatchEvent(new Event("visibilitychange"))
            window.dispatchEvent(new Event("pageshow"))
          })
          assert.strictEqual(reads, countBeforeReturn)
        }
        await page.evaluate((event) => {
          if (event === "visibilitychange") {
            Reflect.deleteProperty(document, "visibilityState")
            document.dispatchEvent(new Event(event))
          } else {
            window.dispatchEvent(new Event(event))
            window.dispatchEvent(new Event(event))
          }
        }, returnEvent)
        assert.strictEqual(reads, countBeforeReturn)
        older.resolve()
        await page.getByText("at most 1 h.").waitFor()
        assert.isFalse((await choices(page, "How long")).includes("another time…"))
        assert.strictEqual(reads, countBeforeReturn + 1)
      } finally {
        older.resolve()
        await page.evaluate(() => { Reflect.deleteProperty(document, "visibilityState") })
        await clearRoute(page, approvalRead)
      }
    })
  }

  it("C-approval-page-return: shows a failed refresh until the approval is read again", async () => {
    const approvalRead = /\/api\/approval\?id=/
    let failRefresh = false
    await setRoute(page, approvalRead, async (route) => {
      if (failRefresh) await route.fulfill({ status: 503, json: { error: "fixture_unavailable" } })
      else await route.continue()
    })
    try {
      await page.goto(`${origin}/approvals`)
      await page.locator("a[href^='/approvals/apr_']", { hasText: /label/ }).first().click()
      await page.locator('[data-flow="approval"][data-event="Read"]').waitFor()
      const approve = page.getByRole("button", { name: "Review and approve", exact: true })
      await approve.waitFor()
      failRefresh = true
      await page.evaluate(() => window.dispatchEvent(new Event("pageshow")))
      const error = page.getByRole("alert").filter({ hasText: "Couldn’t refresh this approval." })
      await error.waitFor()
      assert.isTrue(await approve.isVisible())
      failRefresh = false
      await page.evaluate(() => window.dispatchEvent(new Event("pageshow")))
      await error.waitFor({ state: "hidden" })
    } finally {
      await clearRoute(page, approvalRead)
    }
  })

  it("C217, C218: the tapped Review and approve stays put until the page leaves; after the approval, the next request starts with it in one line and Approve on the first screen", async () => {
    await page.goto(`${origin}/approvals`)
    await page.locator("a[href^='/approvals/apr_']", { hasText: /label/ }).first().click()
    await word(page, "How long").waitFor()
    const approved = new URL(page.url()).pathname.split("/").at(-1) ?? ""
    // C218: from the tap until the page leaves, the pressed button keeps its words and its place, disabled, and nothing
    // else invites a tap; the hand-off shows only once the page is back. `beforeunload`, as the navigation to the vault
    // page starts, records the page: Playwright waits out a pending navigation before it reads one.
    const before = await page.evaluate(decision)
    await page.evaluate(`addEventListener("beforeunload", () => { window.atLeave = (${decision.toString()})() }, { once: true })`)
    await openSheet(page, () => page.getByRole("button", { name: "Review and approve", exact: true }).click())
    const atLeave = await page.evaluate(() => Reflect.get(window, "atLeave"))
    assert.deepStrictEqual(atLeave, { ...before, disabled: true, busy: "true", denyDisabled: true })
    assert.deepStrictEqual(await page.evaluate(decision), atLeave)
    await vault.play(`#approval=${approved}`)
    await closeSheet(page)
    await page.locator(".ask-head").waitFor({ timeout: 10_000 })
    assert.strictEqual(await page.locator(".decided-line").count(), 0, "approval screen header omits Last approved:")
    await page.locator(".ask-summary", { hasText: "bot.invoke" }).waitFor()
    assert.strictEqual(new URL(page.url()).searchParams.get("after"), approved)
    // C292: the next request shows once its own read answers, so nothing above Approve moves after it shows.
    await onFirstScreen(page.getByRole("button", { name: "Review and approve", exact: true }), "the next request")
    await fitsWidth("the next request")

    // C282, C-sentence-approval-form: Deny opens its own screen, where Cancel stands in Deny's place, so a double tap denies nothing.
    const denyBox = await page.getByRole("button", { name: "Deny", exact: true }).boundingBox()
    if (denyBox === null) return assert.fail("no Deny")
    const spot = { x: denyBox.x + denyBox.width / 2, y: denyBox.y + denyBox.height - 2 }
    await page.touchscreen.tap(spot.x, spot.y)
    await page.touchscreen.tap(spot.x, spot.y)
    await page.getByRole("button", { name: "Review and approve", exact: true }).waitFor()
    assert.strictEqual(await page.locator(".ask-no").count(), 0)
    await page.touchscreen.tap(spot.x, spot.y)
    await page.locator(".ask-no").waitFor()
    assert.match(await says(page), /^Don’t let laptop-claude .+ this time$/)
    const confirmDeny = page.locator(".ask-no").getByRole("button", { name: "Deny", exact: true })
    assert.isAbove((await confirmDeny.boundingBox())?.x ?? 0, denyBox.x + denyBox.width)
    // The way back keeps what the person chose and typed.
    await word(page, "How far this goes").selectOption("hour")
    await page.getByLabel("Tell it what to do instead (optional)").fill("Use the queue")
    await fitsWidth("the Deny screen")
    await checkTargets("the Deny screen")
    await page.getByRole("button", { name: "Cancel", exact: true }).click()
    await page.getByRole("button", { name: "Deny", exact: true }).click()
    assert.strictEqual(await page.getByLabel("Tell it what to do instead (optional)").inputValue(), "Use the queue")
    assert.strictEqual(await word(page, "How far this goes").inputValue(), "hour")
    await word(page, "How far this goes").selectOption("once")

    // The last one decided: Now says nothing waits.
    await confirmDeny.click()
    await page.getByText("Nothing is waiting for you.").waitFor()
    await page.locator(".decided-line", { hasText: /^Last denied: bot\.invoke / }).waitFor()
    await fitsWidth("the list after the last decision")
    assert.deepStrictEqual(errors, [])
  })

  it("C-sentence-approval-form: Back after an approval passes over it to the list, also when the tab opened on it", async () => {
    const labelCall = authorizeCall("laptop-claude", "POST", "https://api.github.com/repos/acme/widgets/labels", JSON.stringify({ name: "back-past", color: "00ff00" }))
    for (const openedOn of ["the list", "the approval"]) {
      const hold = new AbortController()
      const tab = await page.context().newPage()
      try {
        await holdAuthorize(origin, labelCall, hold.signal)
        await tab.goto(`${origin}/approvals`)
        const link = tab.locator("a[href^='/approvals/apr_']", { hasText: /label/ }).first()
        await link.waitFor()
        const path = (await link.getAttribute("href")) ?? ""
        const id = path.split("/").at(-1) ?? ""
        // A tab a link opens has nothing behind the approval, as one a notification opens does.
        const [own] = openedOn === "the list"
          ? [tab, await link.click()]
          : await Promise.all([page.context().waitForEvent("page"), tab.evaluate((url) => void window.open(url, "_blank", "noopener"), path)])
        await own.getByRole("button", { name: "Review and approve", exact: true }).waitFor()
        await vault.play(`#approval=${id}`)
        await own.goto(`${origin}/approvals/${id}/next`)
        await own.getByText("Nothing is waiting for you.").or(own.locator(".decided-line")).or(own.locator(".ask-head")).first().waitFor()
        await own.goBack()
        await own.waitForURL(`${origin}/approvals`)
        await own.getByRole("heading", { name: "Now" }).waitFor()
        if (own !== tab) await own.close()
      } finally {
        hold.abort()
        await tab.close()
      }
    }
  })

  it("reads the decided outcome after a deny commits with a pending reply held", async () => {
    const call = authorizeCall("laptop-claude", "POST", "https://api.github.com/repos/acme/widgets/labels", JSON.stringify({ name: "concurrent-deny", color: "ff0000" }))
    await holdAuthorize(origin, call, held.signal)
    await page.goto(`${origin}/approvals`)
    await page.locator("a[href^='/approvals/apr_']", { hasText: /label/ }).first().click()
    await page.locator('[data-flow="approval"][data-event="Read"]').waitFor()

    const approvalPath = new URL(page.url()).pathname
    const approvalId = approvalPath.split("/").at(-1)
    const approvalRead = (url: URL) => url.pathname === "/api/approval" && url.searchParams.get("id") === approvalId
    const older = Promise.withResolvers<void>()
    const prepared = Promise.withResolvers<string>()
    let reads = 0
    await setRoute(page, approvalRead, async (route) => {
      if (new URL(route.request().frame().url()).pathname !== approvalPath) {
        await route.continue()
        return
      }
      const first = ++reads === 1
      const response = await route.fetch()
      const body = await response.text()
      if (first) {
        prepared.resolve(body)
        await older.promise
      }
      await route.fulfill({ response, body })
    })
    try {
      await page.evaluate(() => window.dispatchEvent(new Event("pageshow")))
      const bound = AbortSignal.timeout(30_000)
      bound.addEventListener("abort", () => prepared.reject(bound.reason), { once: true })
      const old: unknown = JSON.parse(await prepared.promise)
      assert.isTrue(old !== null && typeof old === "object" && "status" in old && old.status === "pending")
      await page.getByRole("button", { name: "Deny", exact: true }).click()
      const confirm = page.locator(".ask-no").getByRole("button", { name: "Deny", exact: true })
      await page.evaluate(() => {
        const fetchFromPage = window.fetch
        Reflect.set(window, "fetch", async (input: RequestInfo | URL, init?: RequestInit) => {
          const response = await fetchFromPage(input, init)
          if (input !== "/api/approvals/deny") return response
          window.fetch = fetchFromPage
          const json = response.json.bind(response)
          response.json = async () => {
            const body: unknown = await json()
            // The next task runs after the approval's POST fulfillment handlers.
            window.setTimeout(() => { document.documentElement.dataset["denyReplyRead"] = "true" }, 0)
            return body
          }
          return response
        })
      })
      const denied = page.waitForResponse((response) =>
        response.request().method() === "POST" && new URL(response.url()).pathname === "/api/approvals/deny",
      )
      await confirm.click()
      assert.isTrue((await denied).ok())
      await page.waitForFunction(() => document.documentElement.dataset["denyReplyRead"] === "true")
      await page.locator('[data-flow="approval"][data-state="Denying"]').waitFor()
      assert.strictEqual(reads, 1)
      older.resolve()
      await page.waitForURL((url) => url.pathname !== approvalPath)
      assert.strictEqual(reads, 2)
    } finally {
      older.resolve()
      await clearRoute(page, approvalRead)
    }
  })

  it("C36: a rule's loophole warning wraps within the phone's width", async () => {
    await page.goto(`${origin}/policy`)
    // F15: the categories fold; a filter opens the ones it matches.
    await page.locator(".policy-filter input").fill("push")
    const warning = page.locator(".loophole").first()
    await warning.waitFor()
    assert.include(await warning.innerText(), "Loophole warning, git.push:")
    const box = await warning.boundingBox()
    assert.isNotNull(box)
    assert.isAtLeast(box?.x ?? -1, 0)
    assert.isAtMost((box?.x ?? Infinity) + (box?.width ?? 0), phone.width)
    assert.deepStrictEqual(errors, [])
  })

  it("Settings reads once when a return crosses a pending read", async () => {
    await page.goto(`${origin}/settings`)
    const setting = page.getByLabel("After a decision")
    const original = await setting.inputValue()
    assert.include(["next", "list"], original)
    const changed = original === "next" ? "list" : "next"
    const settingsRead = (url: URL) => url.pathname === "/api/settings"
    const shows = (value: string) => page.locator(`select:has(option[value="${value}"]:checked)`)
    const returned = () => page.evaluate(() => window.dispatchEvent(new Event("pageshow")))
    const heldRead = Promise.withResolvers<void>()
    const requested = Promise.withResolvers<void>()
    let reads = 0
    await setRoute(page, settingsRead, async (route) => {
      const first = ++reads === 1
      if (first) {
        requested.resolve()
        await heldRead.promise
      }
      await route.fulfill({ json: { afterDecision: first ? changed : original, skipApprovalDone: false } })
    })
    try {
      await returned()
      const bound = AbortSignal.timeout(30_000)
      bound.addEventListener("abort", () => requested.reject(bound.reason), { once: true })
      await requested.promise
      await returned()
      assert.strictEqual(reads, 1)
      heldRead.resolve()
      await shows(changed).waitFor()
      assert.strictEqual(reads, 1, "the overlapping return must not start a trailing read")
      const trailing = await page.waitForRequest(
        (request) => request.method() === "GET" && settingsRead(new URL(request.url())),
        { timeout: 1000 },
      ).then(
        () => true,
        (error: unknown) => {
          if (error instanceof Error && error.name === "TimeoutError") return false
          throw error
        },
      )
      assert.isFalse(trailing, "the overlapping return must not start a trailing read")
      await returned()
      await shows(original).waitFor()
      assert.strictEqual(reads, 2, "a return while idle still refreshes")
    } finally {
      heldRead.resolve()
      await clearRoute(page, settingsRead)
    }
  })

  /** The decision as the page shows it: the approve button's words and place, what is disabled, and whether it says it was handed off. */
  const decision = () => {
    const approve = document.querySelector<HTMLButtonElement>(".ask-buttons .btn-primary")
    const box = approve?.getBoundingClientRect()
    return {
      text: approve?.textContent ?? null,
      place: box === undefined ? null : [box.x, box.y, box.width, box.height],
      disabled: approve?.disabled ?? null,
      busy: approve?.getAttribute("aria-busy") ?? null,
      denyDisabled: document.querySelector<HTMLButtonElement>(".ask-buttons .ask-grey")?.disabled ?? null,
      handedOff: document.querySelector(".handed-off") !== null,
    }
  }

  /**
   * `shown` ends on the phone's first screen, once the page's fonts are in: an approval's button in the bar at the
   * screen's end, its text above that bar, and anything else with `firstScreenMargin` to spare.
   */
  const onFirstScreen = async (shown: Locator, what: string) => {
    await page.evaluate(() => document.fonts.ready)
    const box = await shown.boundingBox()
    if (box === null) return assert.fail(`${what}: no box`)
    const foot = page.locator(".ask-foot")
    const bar = (await foot.count()) === 0 ? null : await foot.boundingBox()
    const inBar = await shown.evaluate((element) => element.closest(".ask-foot") !== null)
    const end = inBar ? phone.height : (bar?.y ?? phone.height - firstScreenMargin)
    assert.isAtMost(box.y + box.height, end, `${what}: the bottom edge`)
  }

  /**
   * The page scrolls only vertically at the phone's width, with no nested interactive controls or <16px inputs, and an
   * approval keeps its screen's pattern.
   */
  const fitsWidth = async (what: string) => {
    const overflow = await checkNoHorizontalOverflow(page)
    assert.isTrue(overflow.ok, `${what} scrolls sideways (${overflow.scrollWidth} > ${overflow.innerWidth})`)
    assert.deepStrictEqual(await checkNoNestedInteractive(page), [], `${what} has nested interactive controls`)
    assert.deepStrictEqual(await checkInputFontSizes(page, 16), [], `${what} has input font-size < 16px`)
    assert.strictEqual((await checkDecisionScreen(page)).join("\n"), "", what)
  }

  /** Asserts every visible interactive target meets 44x44px (allowing only narrow documented waivers). */
  const checkTargets = async (what: string) => {
    const res = await checkTouchTargets(page, { minSize: 43.5, waivers: phoneTouchWaivers })
    for (const sel of res.usedWaivers) usedWaivers.add(sel)
    assert.deepStrictEqual(res.failures, [], `${what} has sub-44px touch targets`)
  }

  /** Saves the page as a picture when `SCRO_WORKSPACE_SCREENSHOTS` names a folder. */
  const shoot = async (name: string) => {
    const folder = process.env["SCRO_WORKSPACE_SCREENSHOTS"]
    if (folder === undefined || folder === "") return
    mkdirSync(folder, { recursive: true })
    await page.screenshot({ path: join(folder, name), fullPage: true })
  }

  it("the AWS policy editor, an AWS approval's Approve and an AWS proposal fit the phone", async () => {
    // C508: the Policy tab names the page, so its title is for a screen reader only; the search and the gate share a row.
    await page.goto(`${origin}/policy`)
    const pick = page.getByRole("combobox", { name: "Gate" })
    await pick.waitFor()
    const title = await page.getByRole("heading", { name: "Policy", level: 1 }).boundingBox()
    assert.isAtMost(title?.height ?? 0, 1)
    const search = page.getByRole("searchbox", { name: "Find in the policy" })
    assert.isTrue(await page.locator(".gate-picker").isVisible())
    // The gate select keeps 16 px so opening it on a phone does not zoom in; the toolbar stays single-row with no overlap.
    assert.strictEqual(await pick.evaluate((select) => getComputedStyle(select).fontSize), "16px")
    assert.isTrue(await page.getByRole("button", { name: "Add GitHub rule" }).isVisible())
    assert.isTrue(await page.getByRole("button", { name: "Edit the policy" }).isVisible())
    await search.focus()
    assert.isTrue(await page.locator(".gate-picker").isVisible())
    await page.keyboard.press("Escape")
    await pick.waitFor()
    // C506: a pick opens that gate's policy.
    const options = await pick.locator("option").allTextContents()
    for (const name of ["GitHub", "AWS", "Google Cloud", "Cloudflare", "Railway"]) {
      assert.isTrue(options.some((t) => t.startsWith(name)), `missing option starting with ${name} in ${options.join(", ")}`)
    }
    // Header stability: scrollbar-gutter: stable keeps nav width constant between short and tall views.
    assert.strictEqual(await page.evaluate(() => getComputedStyle(document.documentElement).scrollbarGutter), "stable")
    // #173: Copy policy button copies the in-force policy JSON and shows immediate feedback.
    await page.evaluate(() => {
      let copied = ""
      Object.defineProperty(navigator, "clipboard", {
        configurable: true,
        value: {
          writeText: async (text: string) => {
            copied = text
            Reflect.set(window, "__scroCopiedPolicy", text)
          },
          readText: async () => copied,
        },
      })
    })
    await page.getByRole("button", { name: "Copy policy" }).click()
    await page.getByRole("button", { name: "Copied policy" }).waitFor()
    const copiedGithub = await page.evaluate(() => String(Reflect.get(window, "__scroCopiedPolicy") ?? ""))
    const parsedGithub = Schema.decodeUnknownSync(
      Schema.fromJsonString(
        Schema.Struct({
          gate: Schema.Literal("github"),
          version: Schema.NullOr(Schema.Int),
          signedAt: Schema.NullOr(Schema.Number),
          policy: Schema.Struct({ rules: Schema.Array(Schema.Unknown), grantCaps: Schema.Array(Schema.Unknown) }),
        }),
      ),
    )(copiedGithub)
    assert.strictEqual(parsedGithub.gate, "github")
    await fitsWidth("the gate select")
    // Hovering/focusing the gate selector must NOT eagerly fan out all 12 inactive provider chunks (C-policy-panel-code-splitting).
    const fetchedPanels: Array<string> = []
    const onReq = (request: { url: () => string }) => {
      const m = /\/assets\/([A-Za-z]+PolicyPanel)-[^/]+\.js/.exec(request.url())
      if (m?.[1] !== undefined) fetchedPanels.push(m[1])
    }
    page.on("request", onReq)
    try {
      await pick.focus()
      await pick.hover()
      await page.waitForTimeout(100)
      assert.deepStrictEqual(fetchedPanels, [], "focusing/hovering Gate select must not preload all inactive panels")
      // Delay the AwsPolicyPanel chunk to prove switching from GitHub keeps GitHub visible with zero <Loading /> flash.
      const releaseAwsChunk = Promise.withResolvers<void>()
      const sawAwsChunk = Promise.withResolvers<void>()
      const awsChunkRoute = /\/assets\/AwsPolicyPanel-[^/]+\.js/
      await setRoute(page, awsChunkRoute, async (route) => {
        sawAwsChunk.resolve()
        await releaseAwsChunk.promise
        await route.continue()
      })
      try {
        await pick.selectOption("aws")
        await page.waitForURL(/\/policy\?gate=aws$/)
        await sawAwsChunk.promise
        // Previous GitHub view must remain visible (no blank/pending fallback) while the lazy chunk is in flight.
        assert.strictEqual(await page.locator(".policy-panel-pending").count(), 0, "switching from GitHub must not flash pending fallback")
        assert.isTrue(await page.getByRole("button", { name: "Edit the policy" }).isVisible(), "previous GitHub panel stays visible while AWS chunk loads")
        releaseAwsChunk.resolve()
        await page.getByRole("button", { name: "Add AWS rule" }).waitFor()
        assert.strictEqual(await page.getByRole("combobox", { name: "Gate" }).inputValue(), "aws")
        assert.deepStrictEqual(fetchedPanels, ["AwsPolicyPanel"], "picking AWS loads only AwsPolicyPanel")
      } finally {
        releaseAwsChunk.resolve()
        await clearRoute(page, awsChunkRoute)
      }
      // Persistent chunk failure shows ErrorBoundary with preserved gatePick, clears cleanly when switching away
      // without clicking Retry, resets so returning later loads fresh, and also recovers directly via Retry.
      const flyChunkRoute = /\/assets\/FlyPolicyPanel-[^/]+\.js/
      let failFly = true
      await setRoute(page, flyChunkRoute, async (route) => {
        if (failFly) {
          await route.abort("failed")
        } else {
          await route.continue()
        }
      })
      try {
        await page.getByRole("combobox", { name: "Gate" }).selectOption("fly")
        await page.getByText("Could not load this policy panel.").waitFor()
        assert.isTrue(await page.getByRole("combobox", { name: "Gate" }).isVisible(), "gate selector stays usable in error boundary")
        // Switch away without clicking Retry: error boundary must clear immediately and render GitHub cleanly.
        await page.getByRole("combobox", { name: "Gate" }).selectOption("github")
        await page.getByRole("button", { name: "Edit the policy" }).waitFor()
        assert.strictEqual(await page.getByText("Could not load this policy panel.").count(), 0, "switching away clears error boundary")
        // Re-enable Fly and switch back without clicking Retry: onReset must have evicted the failed entry.
        failFly = false
        await page.getByRole("combobox", { name: "Gate" }).selectOption("fly")
        await page.getByRole("button", { name: "Add Fly.io rule" }).waitFor()
        // Also verify direct in-place Retry recovery on a failed chunk.
        const gcpChunkRoute = /\/assets\/GcpPolicyPanel-[^/]+\.js/
        let failGcp = true
        await setRoute(page, gcpChunkRoute, async (route) => {
          if (failGcp) {
            await route.abort("failed")
          } else {
            await route.continue()
          }
        })
        try {
          await page.getByRole("combobox", { name: "Gate" }).selectOption("gcp")
          await page.getByText("Could not load this policy panel.").waitFor()
          failGcp = false
          await page.getByRole("button", { name: "Retry" }).click()
          await page.getByRole("button", { name: "Add Google Cloud rule" }).waitFor()
        } finally {
          await clearRoute(page, gcpChunkRoute)
        }
        await page.getByRole("combobox", { name: "Gate" }).selectOption("aws")
        await page.getByRole("button", { name: "Add AWS rule" }).waitFor()
      } finally {
        await clearRoute(page, flyChunkRoute)
      }
    } finally {
      page.off("request", onReq)
    }
    // #173: clipboard failure surfaces accessible error state without throwing.
    await page.evaluate(() => {
      Object.defineProperty(navigator, "clipboard", {
        configurable: true,
        value: { writeText: async () => Promise.reject(new Error("denied")) },
      })
    })
    await page.getByRole("button", { name: "Copy policy" }).click()
    await page.getByRole("button", { name: "Copy policy failed" }).waitFor()
    await page.evaluate(() => {
      let copied = ""
      Object.defineProperty(navigator, "clipboard", {
        configurable: true,
        value: {
          writeText: async (text: string) => {
            copied = text
            Reflect.set(window, "__scroCopiedPolicy", text)
          },
          readText: async () => copied,
        },
      })
    })
    // #173 on non-GitHub gate policy panel too.
    await page.getByRole("button", { name: /Copy policy/ }).click()
    await page.getByRole("button", { name: "Copied policy" }).waitFor()
    const copiedAws = await page.evaluate(() => String(Reflect.get(window, "__scroCopiedPolicy") ?? ""))
    const parsedAws = Schema.decodeUnknownSync(
      Schema.fromJsonString(
        Schema.Struct({
          gate: Schema.Literal("aws"),
          version: Schema.NullOr(Schema.Int),
          signedAt: Schema.NullOr(Schema.Number),
          policy: Schema.Struct({ rules: Schema.Array(Schema.Unknown), grantCaps: Schema.Array(Schema.Unknown) }),
        }),
      ),
    )(copiedAws)
    assert.strictEqual(parsedAws.gate, "aws")
    await page.getByRole("button", { name: "Advanced JSON" }).click()
    const json = await page.locator("textarea.policy-json").boundingBox()
    assert.isNotNull(json)
    assert.isAtMost((json?.x ?? Infinity) + (json?.width ?? 0), phone.width)
    await fitsWidth("the AWS policy editor")

    // #188: AWS STS check region prefills from credentialRegions and restricts multi-region credentials to a <select>.
    const awsPolicyRoute = /\/api\/policy\?gate=aws$/
    const JsonRecord = Schema.fromJsonString(Schema.Record(Schema.String, Schema.Unknown))
    await setRoute(page, awsPolicyRoute, async (route) => {
      const response = await route.fetch()
      const data = Schema.decodeUnknownSync(JsonRecord)(await response.text())
      await route.fulfill({
        response,
        body: JSON.stringify({ ...data, credentialRegions: { "aws-eu": ["us-east-2", "eu-west-1"] } }),
      })
    })
    try {
      await page.goto(`${origin}/policy?gate=aws`)
      await page.getByRole("button", { name: "Advanced JSON" }).click()
      const editor = page.locator("textarea.policy-json")
      const current = Schema.decodeUnknownSync(JsonRecord)(await editor.inputValue())
      await editor.fill(
        JSON.stringify(
          {
            ...current,
            credentials: [
              { credential: "aws-eu", account: "222222222222" },
              { credential: "aws-manual", account: "333333333333" },
            ],
          },
          null,
          2,
        ),
      )
      await page.getByRole("button", { name: "Review & sign" }).click()
      const euRegion = page.getByLabel("Region to check aws-eu in")
      assert.strictEqual(await euRegion.evaluate((el) => el.tagName), "SELECT")
      assert.strictEqual(await euRegion.inputValue(), "us-east-2")
      assert.deepStrictEqual(await euRegion.locator("option").allTextContents(), ["us-east-2", "eu-west-1"])
      const manualRegion = page.getByLabel("Region to check aws-manual in")
      assert.strictEqual(await manualRegion.evaluate((el) => el.tagName), "INPUT")
      assert.notStrictEqual(await manualRegion.getAttribute("placeholder"), "us-east-1")
    } finally {
      await clearRoute(page, awsPolicyRoute)
    }

    await mapAwsCredential(page, origin, vault)
    const id = await awsAsk(origin, awsAuthorizeCall("laptop-claude", "secretsmanager GetSecretValue"))
    await page.goto(`${origin}/approvals/${id}`)
    await page.locator(".ask-sentence").waitFor()
    assert.match(await says(page), /^Let laptop-claude .+ just once$/)
    await onFirstScreen(page.getByRole("button", { name: "Review and approve", exact: true }), "the AWS approval")
    await fitsWidth("the AWS approval")

    const created = Schema.decodeUnknownSync(Schema.Struct({ id: Schema.String }))(
      await agentCall(origin, "laptop-claude", "POST", "/v1/agent/proposals", {
        gate: "aws",
        edits: [{ _tag: "AddRule", rule: { action: "ssm.run", account: "123456789012", when: { document: "MyDoc" }, mode: "ask" } }],
        reason: "Ask before running MyDoc on the build fleet.",
      }),
    )
    await page.goto(`${origin}/proposals/${created.id}`)
    await page.getByRole("button", { name: "Reject" }).first().waitFor()
    await fitsWidth("the AWS proposal")
    assert.deepStrictEqual(errors, [])
  })

  it("a proposal of an AWS credential's first account shows what it changes in red, and signs only after the confirmation", async () => {
    const created = Schema.decodeUnknownSync(Schema.Struct({ id: Schema.String }))(
      await agentCall(origin, "laptop-claude", "POST", "/v1/agent/proposals", {
        gate: "aws",
        edits: [{ _tag: "MapCredential", credential: "aws-ops", account: awsAccount }],
        reason: "Map the ops key, so its requests can ask you.",
      }),
    )
    await page.goto(`${origin}/proposals/${created.id}`)
    const inRed = page.locator(".diff", { hasText: "Only you can make this change" })
    await inRed.getByText(/ci, laptop-claude may ask you to approve/).first().waitFor()
    const sign = page.getByRole("button", { name: "Sign on the vault page to apply" })
    assert.isTrue(await sign.isDisabled())
    await fitsWidth("the reach of a proposed first account")
    await inRed.getByLabel("I reviewed the changes in red and want them").check()
    assert.isFalse(await sign.isDisabled())
    assert.deepStrictEqual(errors, [])
  })

  it("the Google Cloud policy editor fits the phone", async () => {
    await page.goto(`${origin}/policy?gate=gcp`)
    await page.getByRole("button", { name: "Advanced JSON" }).click()
    const json = await page.locator("textarea.policy-json").boundingBox()
    assert.isNotNull(json)
    assert.isAtMost((json?.x ?? Infinity) + (json?.width ?? 0), phone.width)
    await fitsWidth("the Google Cloud policy editor")
    assert.deepStrictEqual(errors, [])
  })

  it("a Gmail send names its hidden external recipient above Approve, and the internal domains are edited from the phone", async () => {
    await holdAuthorize(origin, workspaceSendCall("laptop-claude"), held.signal)
    await page.goto(`${origin}/approvals`)
    await page.locator("a[href^='/approvals/apr_']", { hasText: /mail\.send/ }).first().click()
    await page.locator(".ask-sentence").waitFor()
    await onFirstScreen(page.locator("main").getByText("eve@evil.example").first(), "a send's external recipient")
    await onFirstScreen(page.getByRole("button", { name: "Review and approve", exact: true }), "a Gmail send")
    assert.isTrue(await page.getByText("Please check the travel line before Friday.").last().isVisible())
    await fitsWidth("a Gmail send")
    await checkTargets("a Gmail send")
    await shoot("googleworkspace-approval-390x844.png")

    await page.goto(`${origin}/policy?gate=googleworkspace`)
    const domains = page.getByRole("region", { name: "Internal domains" })
    await domains.getByText("None. Every recipient is external.").waitFor()
    // The account of the send above suggests its own domain.
    await domains.getByRole("button", { name: "Add example.com, your account's domain" }).waitFor()
    await onFirstScreen(domains.getByRole("textbox", { name: "New internal domain" }), "the internal domains")
    await fitsWidth("the Google Workspace policy")
    await checkTargets("the Google Workspace policy")
    await shoot("googleworkspace-policy-390x844.png")
    const field = domains.getByRole("textbox", { name: "New internal domain" })
    await field.fill("ana@example.com")
    await domains.getByRole("button", { name: "Add", exact: true }).click()
    await domains.getByText("ana@example.com is not a domain. Enter one such as example.com.").waitFor()
    await field.fill("outlook.com")
    await domains.getByRole("button", { name: "Add", exact: true }).click()
    await domains.getByText("Anyone can get an address at outlook.com, so it cannot be internal.").waitFor()
    await field.fill("Example.com")
    // A review that does not open says so in the card, beside the button that asked for it.
    await withRoute(page, "**/api/policy/review", (route) => route.abort("internetdisconnected"), async () => {
      await domains.getByRole("button", { name: "Add", exact: true }).click()
      await domains.getByText("scro did not answer. Check your connection, then try again.").waitFor()
    })
    // Cancel leads back to the policy page, not to a JSON draft, with the domain still typed.
    await domains.getByRole("button", { name: "Add", exact: true }).click()
    await page.getByRole("button", { name: "Cancel", exact: true }).click()
    assert.strictEqual(await field.inputValue(), "Example.com")
    await domains.getByRole("button", { name: "Add", exact: true }).click()
    await page.getByRole("button", { name: "Sign on the vault page" }).waitFor()
    await fitsWidth("the review of an internal domain")
    await shoot("googleworkspace-policy-review-390x844.png")
    await page.getByRole("button", { name: "Sign on the vault page" }).click()
    await vault.complete(page, "/policy?gate=googleworkspace")
    await domains.getByRole("button", { name: "Remove internal domain example.com" }).waitFor()
    assert.strictEqual(await field.inputValue(), "")
    await checkTargets("the Google Workspace policy with an internal domain")
    await page.getByRole("button", { name: "Advanced JSON" }).click()
    const json = await page.locator("textarea.policy-json").boundingBox()
    assert.isAtMost((json?.x ?? Infinity) + (json?.width ?? 0), phone.width)
    await fitsWidth("the Google Workspace policy editor")
    assert.deepStrictEqual(errors, [])
  })

  it("an invitation shows its title, time and text, a file delete names the file, and a send to one address offers a grant", async () => {
    const open = async (call: Parameters<typeof holdAuthorize>[1], action: string, sentence: RegExp) => {
      await holdAuthorize(origin, call, held.signal)
      await page.goto(`${origin}/approvals`)
      await page.locator("a[href^='/approvals/apr_']", { hasText: action, hasNotText: "eve@evil.example" }).first().click()
      await page.locator(".ask-sentence").waitFor()
      assert.match(await says(page), sentence)
    }
    await open(workspaceInviteCall("invite-agent"), "event.invite", /^Let invite-agent .+ just once$/)
    await onFirstScreen(page.locator("main").getByText("bo@other.example").first(), "an invitation's external guest")
    await onFirstScreen(page.getByRole("button", { name: "Review and approve", exact: true }), "an invitation")
    assert.isTrue(await page.getByText("2027-01-12 09:00 UTC", { exact: true }).last().isVisible())
    assert.isTrue(await page.getByText("Please bring your numbers.").last().isVisible())
    await fitsWidth("an invitation")
    await checkTargets("an invitation")
    await shoot("googleworkspace-invitation-390x844.png")

    await open(workspaceDeleteCall("delete-agent"), "file.delete", /^Let delete-agent .+ just once$/)
    await onFirstScreen(page.locator("main").getByText("Budget 2027").first(), "the name of the file to delete")
    await onFirstScreen(page.getByRole("button", { name: "Review and approve", exact: true }), "a file delete")
    await fitsWidth("a file delete")
    await checkTargets("a file delete")
    await shoot("googleworkspace-file-delete-390x844.png")

    await open(workspaceSendCall("grant-agent", []), "mail.send", /^Let grant-agent send this mail to ana@example\.com/)
    await pickWord(page, "How long", /^for 1 h/)
    await fitsWidth("a send with a grant picked")
    await checkTargets("a send with a grant picked")
    await shoot("googleworkspace-send-grant-390x844.png")
    assert.deepStrictEqual(errors, [])
  })

  it("the Cloudflare policy editor and the five gate tabs fit the phone", async () => {
    await page.goto(`${origin}/policy?gate=cloudflare`)
    await page.getByRole("button", { name: "Advanced JSON" }).click()
    const json = await page.locator("textarea.policy-json").boundingBox()
    assert.isNotNull(json)
    assert.isAtMost((json?.x ?? Infinity) + (json?.width ?? 0), phone.width)
    await fitsWidth("the Cloudflare policy editor")
    assert.deepStrictEqual(errors, [])
  })

  it("the Railway policy editor fits the phone", async () => {
    await page.goto(`${origin}/policy?gate=railway`)
    await page.getByRole("button", { name: "Advanced JSON" }).click()
    const json = await page.locator("textarea.policy-json").boundingBox()
    assert.isNotNull(json)
    assert.isAtMost((json?.x ?? Infinity) + (json?.width ?? 0), phone.width)
    await fitsWidth("the Railway policy editor")
    assert.deepStrictEqual(errors, [])
  })

  it("the Hetzner Cloud policy editor edits rules with the 3-step builder, supports Advanced JSON, and shows review failures in the draft bar", async () => {
    await page.goto(`${origin}/policy?gate=hetzner`)
    await page.getByRole("button", { name: "Add Hetzner Cloud rule" }).waitFor()
    await fitsWidth("the Hetzner policy rule list")
    await checkTargets("the Hetzner policy rule list")

    // Add a bltest-* rule via the 3-step progressive sentence builder sheet.
    await page.getByRole("button", { name: "Add Hetzner Cloud rule" }).click()
    const sheet = page.getByRole("dialog", { name: "New rule" })
    await sheet.waitFor()
    await sheet.getByRole("button", { name: /server\.delete/ }).click()
    await sheet.getByLabel("Server name / prefix").fill("bltest-*")
    await sheet.getByLabel("Machine").fill("laptop-claude")
    await sheet.getByRole("button", { name: "Next →" }).click()
    await sheet.getByRole("button", { name: /Allow/ }).click()
    await sheet.getByRole("button", { name: "Save to draft" }).click()
    await page.locator(".rule-card", { hasText: "bltest-*" }).waitFor()
    await fitsWidth("the Hetzner policy rule builder with added rule")
    await checkTargets("the Hetzner policy rule builder with added rule")

    // Check 320px narrow width and dark color scheme on the structured editor.
    await page.emulateMedia({ colorScheme: "dark" })
    await page.setViewportSize({ width: 320, height: 568 })
    await fitsWidth("the Hetzner policy rule builder at 320px dark")
    await page.setViewportSize(phone)
    await page.emulateMedia({ colorScheme: "light" })

    // Edit the added rule.
    await page.locator(".rule-card", { hasText: "bltest-*" }).getByRole("button", { name: "Edit server.delete" }).click()
    const editSheet = page.getByRole("dialog", { name: "Edit rule" })
    await editSheet.getByRole("button", { name: "2 Scope" }).click()
    await editSheet.getByLabel("Server name / prefix").fill("scro-ci")
    await editSheet.getByLabel("Machine").fill("")
    await editSheet.getByRole("button", { name: "3 Decision" }).click()
    await editSheet.getByRole("button", { name: "Save to draft" }).click()
    await page.locator(".rule-card", { hasText: "scro-ci" }).waitFor()

    // Review changes from the structured edit.
    const review = page.getByRole("button", { name: "Review & sign" })
    await review.click()
    await page.getByText("server.delete on server scro-ci: ask → allow").waitFor()
    await page.getByRole("button", { name: "Back to the draft" }).click()

    // Switch to Advanced JSON and verify failure UX stays in the draft bar.
    await page.getByRole("button", { name: "Advanced JSON" }).click()
    const json = page.locator("textarea.policy-json")
    const text = await json.inputValue()

    const barFailure = page.locator(".draft-bar .banner")
    const invalid = () => json.getAttribute("aria-invalid")
    const failsInBar = async (message: string) => {
      await json.evaluate((el) => el.scrollIntoView({ block: "center" }))
      const before = await json.boundingBox()
      await review.click()
      await barFailure.getByText(message).waitFor()
      const box = await barFailure.boundingBox()
      assert.isAtMost((box?.y ?? Infinity) + (box?.height ?? 0), phone.height, `${message}: the bar's failure is on screen`)
      assert.isTrue(await review.isVisible())
      assert.isNull(await invalid())
      assert.strictEqual((await json.boundingBox())?.y, before?.y, `${message}: the draft did not move`)
      await fitsWidth(`the draft bar with "${message}"`)
      await checkTargets(`the draft bar with "${message}"`)
    }

    await withRoute(
      page,
      "**/api/policy/review",
      (route) => route.fulfill({ status: 409, json: { error: "The policy changed since this was made." } }),
      () => failsInBar("The policy changed since you opened it."),
    )
    await barFailure.getByRole("button", { name: "Reload" }).click()
    await barFailure.waitFor({ state: "detached" })
    assert.strictEqual(await json.inputValue(), text)

    await withRoute(
      page,
      "**/api/policy/review",
      (route) => route.abort("internetdisconnected"),
      () => failsInBar("scro did not answer. Check your connection, then try again."),
    )
    await json.press("End")
    await json.press("Space")
    await barFailure.waitFor({ state: "detached" })

    await json.fill("{")
    await review.click()
    await page.locator(".field-error").getByText("The draft is not JSON.").waitFor()
    assert.strictEqual(await invalid(), "true")
    assert.strictEqual(await barFailure.count(), 0)
    await page.getByRole("button", { name: "Discard" }).click()
    assert.deepStrictEqual(errors, [])
  })

  it("the store choice's page, its review with an account id among the lines, fits the phone", async () => {
    await page.goto(`${origin}/onboarding/cloudflare/cloudflare-main`)
    await page.getByRole("button", { name: "Sign on the vault page" }).waitFor()
    await fitsWidth("the store choice's page")
    assert.deepStrictEqual(errors, [])
  })

  it("a fixed strip covers the top edge of a scrolled page, so iOS fills the status bar with one color instead of the content blurred and dimmed", async () => {
    const cdp = await page.context().newCDPSession(page)
    const decoder = await page.context().newPage()
    // A home-screen app on an iPhone with a Dynamic Island, then a browser tab.
    for (const inset of [59, 0]) {
      await cdp.send("Emulation.setSafeAreaInsetsOverride", { insets: { top: inset, topMax: inset } })
      await page.goto(`${origin}/policy`)
      await page.getByRole("button", { name: "Edit the policy" }).waitFor()
      await page.evaluate(() => window.scrollTo(0, 1200))
      // WebKit fills the status bar from the fixed element at the point 4px inside the top edge. Its hit test
      // ignores pointer-events, which elementFromPoint honors, so pointer-events is lifted for the probe.
      const edge = await page.evaluate(() => {
        const sheet = new CSSStyleSheet()
        sheet.replaceSync("* { pointer-events: auto !important; }")
        document.adoptedStyleSheets = [...document.adoptedStyleSheets, sheet]
        const element = document.elementFromPoint(innerWidth / 2, 4)
        document.adoptedStyleSheets = document.adoptedStyleSheets.filter((s) => s !== sheet)
        if (element === null) return null
        const style = getComputedStyle(element)
        const box = element.getBoundingClientRect()
        return { className: element.className, position: style.position, backdrop: style.backdropFilter, background: style.backgroundColor, width: box.width, height: box.height, bottom: box.bottom }
      })
      assert.isNotNull(edge)
      assert.strictEqual(edge?.className, "top-edge")
      assert.strictEqual(edge?.position, "fixed")
      assert.strictEqual(edge?.backdrop, "none")
      assert.match(edge?.background ?? "", /^rgb\(/)
      assert.isAtLeast(edge?.width ?? 0, 0.9 * (phone.width - 8))
      assert.isAbove(edge?.height ?? 0, 10)
      assert.isAtLeast(edge?.bottom ?? 0, Math.max(inset, 5))
      // The screenshot of what sits under the status bar is that one color.
      const shot = await page.screenshot({ clip: { x: 0, y: 0, width: phone.width, height: Math.max(inset, 5) } })
      const colors = await decoder.evaluate(async (png) => {
        const image = new Image()
        image.src = `data:image/png;base64,${png}`
        await image.decode()
        const canvas = document.createElement("canvas")
        canvas.width = image.width
        canvas.height = image.height
        const context = canvas.getContext("2d")
        if (context === null) return []
        context.drawImage(image, 0, 0)
        const data = context.getImageData(0, 0, image.width, image.height).data
        const seen = new Set<string>()
        for (let i = 0; i < data.length; i += 4) seen.add(`rgb(${data[i]}, ${data[i + 1]}, ${data[i + 2]})`)
        return [...seen]
      }, shot.toString("base64"))
      assert.deepStrictEqual(colors, [edge?.background], `under the status bar at inset ${inset}`)
    }
    await cdp.send("Emulation.setSafeAreaInsetsOverride", { insets: {} })
    await decoder.close()
    assert.deepStrictEqual(errors, [])
  })

  it("the header: the logo menu trigger, the bell, and the primary tabs below; version and copyright live in the drawer footer", async () => {
    await page.goto(`${origin}/approvals`)
    const trigger = page.locator("header button.logo-menu-btn")
    await trigger.waitFor()
    assert.strictEqual(await page.locator("button.burger").count(), 0)
    assert.strictEqual(await page.locator(".app-version").count(), 0)
    assert.strictEqual(await trigger.getAttribute("aria-haspopup"), "dialog")
    assert.strictEqual(await trigger.getAttribute("aria-expanded"), "false")
    assert.strictEqual((await trigger.textContent())?.trim(), "scro.dev")
    const [logoBox, nav] = await Promise.all([trigger.boundingBox(), page.locator(".nav").boundingBox()])
    if (logoBox === null || nav === null) return assert.fail("the logo trigger or the nav has no box")
    assert.isAtLeast(logoBox.width, 44)
    assert.isAtLeast(logoBox.height, 44)
    assert.isAtLeast(nav.y, logoBox.y + logoBox.height)
    const bell = page.getByRole("button", { name: /^Notifications/ })
    const ring = await bell.boundingBox()
    if (ring === null) return assert.fail("the bell has no box")
    assert.isAtLeast(ring.x, logoBox.x + logoBox.width)
    assert.isAtMost(ring.x + ring.width, phone.width)
    assert.isAtLeast(ring.y, logoBox.y - 4)
    assert.isAtMost(ring.y + ring.height, logoBox.y + logoBox.height + 4)
    // No Vault pill in the Gate topbar.
    assert.strictEqual(await page.locator("header").getByRole("link", { name: /Vault/i }).count(), 0)
    // The views are tabs, each its icon and its name and a tap high; Now's carries how many items wait (C262).
    const waiting = Schema.decodeUnknownSync(Schema.Struct({ count: Schema.Int }))(await page.evaluate(() => fetch("/api/waiting").then((r) => r.json())))
    const nowName = waiting.count > 0 ? `Now ${waiting.count > 9 ? "9+" : waiting.count} waiting` : "Now"
    await page.getByRole("link", { name: nowName, exact: true }).waitFor()
    const views = page.getByRole("navigation", { name: "Main" }).getByRole("link")
    // Each link's name is its own text, so a voice command that says what shows reaches it.
    assert.deepStrictEqual(await views.evaluateAll((links) => links.map((a) => [a.getAttribute("aria-label"), a.textContent])), [
      [null, nowName],
      [null, "Policy"],
      [null, "Proposals"],
    ])
    for (const box of await views.evaluateAll((links) => links.map((a) => a.getBoundingClientRect().height))) assert.isAtLeast(box, 44)
    // The count sits inside the link, so the header never moves when it lands.
    if (waiting.count > 0) {
      const [link, count] = await Promise.all([views.first().boundingBox(), page.locator(".nav .nav-count").boundingBox()])
      if (link === null || count === null) return assert.fail("the Now link or its count has no box")
      assert.isAtLeast(count.y, link.y)
      assert.isAtMost(count.x + count.width, link.x + link.width)
    }
    await fitsWidth("the header")
    // The menu opens at the left edge, the phone's full height, animates the brackets open, and fits its width.
    await trigger.click()
    const menu = page.getByRole("dialog", { name: "Navigation menu" })
    await menu.getByRole("link", { name: "Passkeys" }).waitFor()
    assert.strictEqual(await trigger.getAttribute("aria-expanded"), "true")
    assert.strictEqual(await page.locator(".logo-menu-btn .scro-mark-svg.is-open").count(), 1)
    await page.waitForFunction(() => {
      const el = document.querySelector("dialog.modal.modal-side[open]")
      if (!el) return false
      const t = getComputedStyle(el).transform
      return t === "none" || t === "matrix(1, 0, 0, 1, 0, 0)"
    })
    // Full Gate drawer inventory and footer.
    for (const name of ["Policy", "Proposals", "Bundles", "History", "Passkeys", "Settings"]) {
      await menu.getByRole("link", { name, exact: true }).waitFor()
    }
    assert.strictEqual(await menu.getByRole("link", { name: /^Now/ }).count(), 1)
    assert.strictEqual(await menu.getByRole("link", { name: "Vault page" }).getAttribute("href"), vaultOrigin)
    assert.deepStrictEqual(await menu.locator(".drawer-foot span").allInnerTexts(), ["scro dev", "© 2026 David Sanchez"])
    const panel = await menu.boundingBox()
    if (panel === null) return assert.fail("the menu has no box")
    assert.strictEqual(panel.x, 0)
    assert.isAtMost(panel.width, phone.width)
    assert.isAtMost(panel.y + panel.height, phone.height)
    await fitsWidth("the menu")
    await page.keyboard.press("Escape")
    await menu.waitFor({ state: "hidden" })
    assert.strictEqual(await trigger.getAttribute("aria-expanded"), "false")
    // C506: Now's title is for a screen reader only, since its tab names it.
    const title = await page.getByRole("heading", { name: "Now", level: 1 }).boundingBox()
    assert.isAtMost(title?.height ?? 0, 1)
    // C506: Settings opens from the menu, omits primary nav tabs, and fits the phone; text sizes take at once,
    // Small keeps >= 16px inputs and 44px touch targets (G2), and Menu → Now returns to Now.
    await trigger.click()
    assert.strictEqual(await menu.getByRole("link", { name: /^Now/ }).count(), 1)
    await menu.getByRole("link", { name: "Settings" }).click()
    await page.getByLabel("After a decision").waitFor()
    assert.strictEqual(await page.locator(".nav").count(), 0)
    await fitsWidth("the settings page")
    await checkTargets("the settings page")
    const rootSize = () => page.evaluate(() => getComputedStyle(document.documentElement).fontSize)
    assert.strictEqual(await rootSize(), "16px")
    await page.getByLabel("Text size").selectOption("small")
    assert.strictEqual(await rootSize(), "14px")
    await fitsWidth("the settings page at Small")
    await checkTargets("the settings page at Small")
    await page.getByLabel("Text size").selectOption("large")
    assert.strictEqual(await rootSize(), "18px")
    await page.reload()
    await page.getByLabel("After a decision").waitFor()
    assert.strictEqual(await rootSize(), "18px")
    assert.strictEqual(await page.getByLabel("Text size").inputValue(), "large")
    await page.getByLabel("Text size").selectOption("default")
    assert.strictEqual(await rootSize(), "16px")
    // Return to Now via Menu → Now.
    await trigger.click()
    await menu.getByRole("link", { name: /^Now/ }).click()
    await page.waitForURL(/\/approvals/)
    await page.getByRole("heading", { name: "Now", level: 1 }).waitFor()
    // The bell's dialog fits the phone's first screen.
    await bell.click()
    const dialog = await page.getByRole("dialog", { name: "Notifications" }).boundingBox()
    if (dialog === null) return assert.fail("the notifications dialog has no box")
    assert.isAtLeast(dialog.x, 0)
    assert.isAtMost(dialog.x + dialog.width, phone.width)
    assert.isAtMost(dialog.y + dialog.height, phone.height)
    await fitsWidth("the notifications dialog")
    await page.keyboard.press("Escape")
    assert.deepStrictEqual(errors, [])
  })

  it("touch swipe opens Menu from the left edge on Now, ignores vertical scroll, and closes on swipe left", async () => {
    const errors: Array<string> = []
    page.on("pageerror", (error) => errors.push(String(error)))
    await page.setViewportSize(phone)
    await page.goto(`${origin}/approvals`)
    await page.getByRole("heading", { name: "Now", level: 1 }).waitFor()
    await page.waitForFunction(() => document.documentElement.dataset["menuSwipeReady"] === "true")
    const overscroll = await page.evaluate(() => ({
      html: getComputedStyle(document.documentElement).overscrollBehaviorX,
      body: getComputedStyle(document.body).overscrollBehaviorX,
    }))
    assert.strictEqual(overscroll.html, "none")
    assert.strictEqual(overscroll.body, "none")

    // Verify left-edge touchstart suppresses native WebKit back-swipe on non-interactive surface only.
    const guard = await page.evaluate(() => {
      const dispatch = (target: Element, clientX: number): boolean => {
        const touch = new Touch({ identifier: 1, target, clientX, clientY: 320, screenX: clientX, screenY: 320, pageX: clientX, pageY: 320 })
        const ev = new TouchEvent("touchstart", { bubbles: true, cancelable: true, touches: [touch], targetTouches: [touch], changedTouches: [touch] })
        target.dispatchEvent(ev)
        return ev.defaultPrevented
      }
      const trigger = document.querySelector("button.logo-menu-btn")
      const main = document.getElementById("main")
      return {
        edgeOnMain: main !== null ? dispatch(main, 12) : false,
        midOnMain: main !== null ? dispatch(main, 60) : true,
        edgeOnButton: trigger !== null ? dispatch(trigger, 12) : true,
      }
    })
    assert.isTrue(guard.edgeOnMain, "left-edge touchstart on /approvals main must call preventDefault")
    assert.isFalse(guard.midOnMain, "touchstart outside left edge must not call preventDefault")
    assert.isFalse(guard.edgeOnButton, "left-edge touchstart on interactive button must not call preventDefault")

    const cdp = await page.context().newCDPSession(page)
    const swipe = async (x0: number, y0: number, x1: number, y1: number, steps = 6) => {
      await cdp.send("Input.dispatchTouchEvent", { type: "touchStart", touchPoints: [{ x: x0, y: y0 }] })
      for (let i = 1; i <= steps; i++) {
        const t = i / steps
        await cdp.send("Input.dispatchTouchEvent", {
          type: "touchMove",
          touchPoints: [{ x: Math.round(x0 + (x1 - x0) * t), y: Math.round(y0 + (y1 - y0) * t) }],
        })
      }
      await cdp.send("Input.dispatchTouchEvent", { type: "touchEnd", touchPoints: [] })
    }

    const menu = page.getByRole("dialog", { name: "Navigation menu" })
    // Vertical scroll gesture near left edge must NOT open Menu.
    await swipe(16, 300, 20, 440)
    assert.isFalse(await menu.isVisible(), "vertical swipe must not open Menu")
    // Horizontal right swipe from left edge opens Menu cleanly.
    await swipe(14, 320, 120, 324)
    await menu.waitFor({ state: "visible" })
    await page.waitForFunction(() => {
      const el = document.querySelector("dialog.modal.modal-side[open]")
      if (!el) return false
      const t = getComputedStyle(el).transform
      return t === "none" || t === "matrix(1, 0, 0, 1, 0, 0)"
    })
    const box = await menu.boundingBox()
    assert.strictEqual(box?.x, 0)
    // Symmetrical left swipe closes Menu cleanly.
    await swipe(220, 320, 60, 322)
    await menu.waitFor({ state: "hidden" })

    // Swiping right from 17–28px across a pending QueueItem card (<a class="list-row">) still opens Menu
    // while keeping touchstart preventDefault() off the card link itself.
    const cardId = await holdAuthorize(
      origin,
      authorizeCall("laptop-swipe-card", "POST", "https://api.github.com/repos/acme/widgets/labels", JSON.stringify({ name: "swipe-card" })),
      held.signal,
    )
    await page.goto(`${origin}/approvals`)
    const cardLink = page.locator(`a.list-row[href="/approvals/${cardId}"]`)
    await cardLink.waitFor({ state: "visible" })
    const cardBox = await cardLink.boundingBox()
    if (cardBox === null) return assert.fail("pending QueueItem card has no box")
    const cardMidY = Math.round(cardBox.y + cardBox.height / 2)
    const cardEdgeX = Math.max(17, Math.min(28, Math.round(cardBox.x + 8)))
    const cardDefaultPrevented = await page.evaluate(
      ({ id, x, y }) => {
        const el = document.querySelector(`a.list-row[href="/approvals/${id}"]`)
        if (el === null) return true
        const touch = new Touch({ identifier: 2, target: el, clientX: x, clientY: y, screenX: x, screenY: y, pageX: x, pageY: y })
        const ev = new TouchEvent("touchstart", { bubbles: true, cancelable: true, touches: [touch], targetTouches: [touch], changedTouches: [touch] })
        el.dispatchEvent(ev)
        return ev.defaultPrevented
      },
      { id: cardId, x: cardEdgeX, y: cardMidY },
    )
    assert.isFalse(cardDefaultPrevented, "left-edge touchstart on QueueItem card link must not call preventDefault")
    await swipe(cardEdgeX, cardMidY, cardEdgeX + 100, cardMidY + 4)
    await menu.waitFor({ state: "visible" })
    await swipe(220, cardMidY, 60, cardMidY + 2)
    await menu.waitFor({ state: "hidden" })

    await cdp.detach()
    assert.deepStrictEqual(errors, [])
  })

  it("Back navigation onto a finished approval skips straight to /approvals with zero flash", async () => {
    const approvalId = await holdAuthorize(
      origin,
      authorizeCall("laptop-back-test", "POST", "https://api.github.com/repos/acme/widgets/labels", JSON.stringify({ name: "skip-me" })),
      held.signal,
    )
    await page.setViewportSize(phone)
    await page.goto(`${origin}/approvals/${approvalId}`)
    await page.locator('[data-flow="approval"][data-read-seq="1"]').waitFor()
    // Mark approval finished as the vault hand-off return flow does.
    await page.evaluate((id) => sessionStorage.setItem(`scro.approval-finished.${id}`, "1"), approvalId)
    // Navigate forward via Menu -> History (push) so the finished approval sits one step behind in SPA history.
    await page.getByRole("button", { name: "Open menu" }).click()
    await page.getByRole("dialog", { name: "Navigation menu" }).getByRole("link", { name: "History" }).click()
    await page.waitForURL(/\/history/)
    // SPA Back (popstate) must skip the finished approval and replace straight to /approvals.
    await page.goBack()
    await page.waitForURL(/\/approvals\/?$/)
    assert.strictEqual(await page.getByRole("button", { name: "Review and approve", exact: true }).count(), 0)
  })

  it("C273: a policy change that would let a denied request through lists the deny with Ask me again, and signs only once it is lifted", async () => {
    // Stop asking is for every agent, so another agent's same request drafts a version that lets the denied one through.
    const openLabelAsk = async (agentId: string): Promise<string> => {
      const approvalId = await holdAuthorize(
        origin,
        authorizeCall(agentId, "POST", "https://api.github.com/repos/acme/widgets/labels", JSON.stringify({ name: "wanted" })),
        held.signal,
      )
      await page.goto(`${origin}/approvals`)
      await page.locator(`a[href='/approvals/${approvalId}']`).click()
      await page.locator('[data-flow="approval"][data-read-seq="1"]').waitFor()
      await word(page, "How long").waitFor()
      return approvalId
    }
    let deniedApprovalId: string | undefined
    let lifted = false
    try {
      deniedApprovalId = await openLabelAsk("laptop-claude")
      const denyReply = page.waitForResponse((response) =>
        response.request().method() === "POST" && new URL(response.url()).pathname === "/api/approvals/deny",
      )
      await denyOpen(page, "hour")
      assert.isTrue((await denyReply).ok())
      await page.waitForURL((url) => url.pathname !== `/approvals/${deniedApprovalId}`)

      await openLabelAsk("buildbox")
      await pickWord(page, "How long", /^from now on/)
      await pickWord(page, "Who", /^every machine/)
      await page.getByRole("button", { name: "Review the policy change" }).click()
      const denies = page.locator(".diff-held")
      await denies.getByText("Held by your denies").waitFor()
      const sign = page.getByRole("button", { name: /^Sign version \d+ on the vault page$/ })
      assert.isTrue(await sign.isDisabled())
      await fitsWidth("a policy review a deny holds")
      await denies.getByRole("button", { name: /^Ask me again: laptop-claude: / }).click()
      await denies.getByText(/^Ended\. laptop-claude's next try asks you\.$/).waitFor()
      lifted = true
      assert.isFalse(await sign.isDisabled())
      await page.getByRole("button", { name: "Back", exact: true }).click()
      await word(page, "How long").waitFor()
      assert.deepStrictEqual(errors, [])
    } finally {
      if (deniedApprovalId !== undefined && !lifted) {
        await page
          .evaluate(async (approvalId) => {
            await fetch("/api/approvals/ask-again", {
              method: "POST",
              headers: { "content-type": "application/json" },
              body: JSON.stringify({ approvalId }),
            })
          }, deniedApprovalId)
          .catch(() => undefined)
      }
    }
  })

  it("a proposal that allows a high-impact action shows that rule in red, and signs only after the confirmation", async () => {
    const propose = async (rule: object, reason: string) =>
      Schema.decodeUnknownSync(Schema.Struct({ id: Schema.String }))(
        await agentCall(origin, "laptop-claude", "POST", "/v1/agent/proposals", {
          edits: [{ _tag: "AddRule", rule }],
          reason,
        }),
      ).id
    const highImpactId = await propose({ action: "pr.merge", repo: "acme/widgets", mode: "allow" }, "Allow merges on acme/widgets")
    await page.goto(`${origin}/proposals/${highImpactId}`)
    const inRed = page.locator(".diff", { hasText: "Only you can make this change" })
    await inRed.getByText(/pr\.merge/).waitFor()
    const sign = page.getByRole("button", { name: "Sign on the vault page to apply" })
    assert.isTrue(await sign.isDisabled())
    await fitsWidth("a proposal's high-impact rule in red")
    await inRed.getByLabel("I reviewed the changes in red and want them").check()
    assert.isFalse(await sign.isDisabled())

    const routineId = await propose({ action: "label.manage", repo: "acme/widgets", mode: "allow" }, "Manage labels on acme/widgets")
    await page.goto(`${origin}/proposals/${routineId}`)
    await sign.waitFor()
    assert.strictEqual(await inRed.count(), 0)
    assert.isFalse(await sign.isDisabled())
    assert.deepStrictEqual(errors, [])
  })

  it("every other page fits the phone, signed in and signed out", async () => {
    const created = Schema.decodeUnknownSync(Schema.Struct({ id: Schema.String }))(
      await agentCall(origin, "laptop-claude", "POST", "/v1/agent/proposals", {
        edits: [{ _tag: "AddGateLabel", label: "deploy-*" }],
        reason: "Ask before any deploy-* label goes on a PR in acme/widgets.",
      }),
    )
    const pages: ReadonlyArray<readonly [string, string, () => Locator]> = [
      ["/", "the overview", () => page.getByRole("heading", { name: "Overview" })],
      // F15: the signing passkey's id no longer stretches the page.
      ["/policy", "the policy", () => page.getByRole("button", { name: "Edit the policy" })],
      ["/approvals", "Now", () => page.locator("a[href^='/approvals/apr_']").first()],
      ["/proposals", "the proposals", () => page.locator(`a[href='/proposals/${created.id}']`)],
      [`/proposals/${created.id}`, "a GitHub proposal", () => page.getByRole("button", { name: "Reject" }).first()],
      ["/history", "History", () => page.getByRole("heading", { name: "History" })],
      ["/history?section=audit", "History's audit log", () => page.getByRole("heading", { name: "History" })],
      ["/signin", "the sign-in landing without a code", () => page.getByText("This page needs the code the vault page sends back.")],
      ["/settings", "the settings", () => page.getByLabel("After a decision")],
      ["/passkeys", "the passkeys", () => page.getByRole("button", { name: "Sign out", exact: true })],
    ]
    // C239: the policy's sub-tabs scroll sideways in their own row, and the open one is scrolled into it.
    await page.goto(`${origin}/policy?section=caps`)
    const caps = page.getByRole("navigation", { name: "Policy sections" }).getByRole("link", { name: "Grant caps" })
    await caps.waitFor()
    const tab = await caps.boundingBox()
    if (tab === null) return assert.fail("the Grant caps tab has no box")
    assert.isAtLeast(tab.x, 0)
    assert.isAtMost(tab.x + tab.width, phone.width)
    await fitsWidth("the policy's sub-tabs")
    for (const [path, what, shown] of pages) {
      await page.goto(`${origin}${path}`)
      await shown().waitFor()
      await fitsWidth(what)
      if (path === "/approvals" || path === "/policy" || path === "/proposals" || path === "/settings") {
        await checkTargets(what)
      }
    }
    // G14: focus is never obscured behind sticky .draft-bar or .policy-fab while editing /policy.
    await page.goto(`${origin}/policy`)
    await page.getByRole("button", { name: "Edit the policy" }).click()
    await page.locator(".policy-filter input").focus()
    assert.isTrue((await checkActiveFocusNotObscured(page, [".top-edge", ".draft-bar", ".policy-fab"])).ok)
    await page.getByRole("button", { name: "Discard" }).click()

    // G20: view-switch cache check — revisiting Now and Policy via SPA tabs never flashes Loading.
    await page.goto(`${origin}/approvals`)
    await page.getByRole("navigation", { name: "Now sections" }).waitFor()
    await page.getByRole("navigation", { name: "Main" }).getByRole("link", { name: "Policy" }).click()
    await page.getByRole("button", { name: "Edit the policy" }).waitFor()
    await page.getByRole("navigation", { name: "Main" }).getByRole("link", { name: /^Now/ }).click()
    assert.strictEqual(await page.getByText("Loading…").count(), 0)
    await page.getByRole("navigation", { name: "Main" }).getByRole("link", { name: "Policy" }).click()
    assert.strictEqual(await page.getByText("Loading…").count(), 0)

    // A rerun: two words to widen, a cap of each grant's own, a rule only for what it can name, the last pick, 390 px and 320 px.
    {
      const repo = "acme/widgets"
      const url = `https://api.github.com/repos/${repo}/actions/runs/42/rerun`
      const intent = buildIntent({
        agentId: "build-runner",
        request: { method: "POST", url, sentUrl: url, bodyHmac: "0".repeat(64), bodyTruncated: false },
        decision: evaluate(githubPolicy, {
          agentId: "build-runner",
          actions: [
            {
              action: "workflow.rerun",
              targets: { repo, runId: 42, workflow: "ci-review.yml", event: "pull_request_review", ref: "fix-login", pr: 482, tagRun: false },
              unresolved: [],
            },
          ],
        }),
        facts: [{ key: `rerun:${repo}:42:checks`, label: "Run status", value: "success", code: false }],
        agentText: [],
        credential: { id: "github-main", owner: "acme" },
      })
      const base = githubApproval("apr_rerun_words", intent)
      if (base.options === null || base.options.forAWhile === null) return assert.fail("a rerun offers no grant")
      const detail: ApprovalDetail = {
        ...base,
        options: {
          ...base.options,
          forAWhile: { ...base.options.forAWhile, rememberedPick: { key: "anyRef", minutes: 60, uses: 5, kind: "workflow.rerun:anyRef", signedAt: Date.now() - 86_400_000 } },
        },
      }
      const routePattern = /\/api\/approval\?id=apr_rerun_words$/
      await setRoute(page, routePattern, (route) => route.fulfill({ json: detail }))
      try {
        await page.goto(`${origin}/approvals/apr_rerun_words`)
        // Always opens on just once, even with a last pick.
        const lastPick = page.getByRole("region", { name: "Last pick" })
        await lastPick.waitFor()
        assert.match(await says(page), /^Let build-runner rerun ci-review\.yml started by pull request review on pull request 482 of acme\/widgets just once$/)
        assert.include(await lastPick.innerText(), "up to 5 times")
        // Picking it again restores the reach, the time and the count.
        await lastPick.getByRole("button", { name: "Pick it again", exact: true }).click()
        assert.match(await says(page), /rerun ci-review\.yml started by pull request review on any branch of acme\/widgets until .+ up to 5 times$/)
        assert.strictEqual(await lastPick.count(), 0)
        await pickWord(page, "How long", /^just once/)
        // One word at a time, and a grant narrower than any rule offers no rule.
        await pickWord(page, "Which workflows", /^any workflow/)
        assert.match(await says(page), /rerun any workflow on pull request 482 of acme\/widgets until /)
        assert.isTrue((await choices(page, "How long")).some((text) => /^from now on \(.+\)!$/.test(text)))
        await pickWord(page, "How many times", /^10 times/)
        assert.match(await says(page), /up to 10 times$/)
        await pickWord(page, "Which workflows", /^ci-review\.yml/)
        await pickWord(page, "On which branches", /^any branch/)
        await pickWord(page, "How long", /^from now on/)
        assert.match(await says(page), /^Let build-runner rerun .+ from now on$/)
        await pickWord(page, "Who", /^every machine/)
        assert.match(await says(page), /^Let every machine rerun /)
        await fitsWidth("a rerun from now on at 390px")
        await checkTargets("a rerun from now on at 390px")
        await page.setViewportSize({ width: 320, height: 640 })
        await fitsWidth("a rerun from now on at 320px")
        await page.setViewportSize(phone)
      } finally {
        await clearRoute(page, routePattern)
      }
    }

    // Model requests of each gate: 390x844 layout, touch targets, axe WCAG 2.2 AA, and a sentence that says any
    // operation once a word is widened, never "whole account", and no model on a guardrail alone.
    {
      const account = "123456789012"
      const shotsDir = process.env["SCRO_CF_SHOTS_DIR"] ?? process.env["SCRO_BEDROCK_SHOTS_DIR"]
      if (shotsDir !== undefined && shotsDir !== "") mkdirSync(shotsDir, { recursive: true })
      const runAxe = async (label: string) => {
        await page.evaluate(axe.source)
        const result = await page.evaluate(
          `axe.run(document, { runOnly: { type: "tag", values: ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"] } })`,
        )
        const decoded = Schema.decodeUnknownSync(
          Schema.Struct({ violations: Schema.Array(Schema.Struct({ id: Schema.String, help: Schema.String })) }),
        )(result)
        assert.deepStrictEqual(
          decoded.violations.map((v) => `${v.id}: ${v.help}`),
          [],
          `axe violations on ${label}`,
        )
      }
      const saveShot = async (name: string) => {
        if (shotsDir === undefined || shotsDir === "") return
        await page.screenshot({ path: join(shotsDir, name), fullPage: true })
      }
      const bPolicy: AwsPolicy = {
        ...awsDefaultPolicy,
        credentials: [{ credential: "aws-main", account }],
        rules: [...awsDefaultPolicy.rules, { action: "bedrock.invoke", account, mode: "ask" }],
      }
      const makeModelIntent = (model: string): AwsIntent => ({
        version: 3,
        agentId: "laptop-claude",
        credential: { id: "aws-main", account, stamp: "5a".repeat(16) },
        request: {
          method: "POST",
          url: `https://bedrock-runtime.us-east-1.amazonaws.com/model/${encodeURIComponent(model)}/converse`,
          sentUrl: `https://bedrock-runtime.us-east-1.amazonaws.com/model/${encodeURIComponent(model)}/converse`,
          bodyHmac: "0".repeat(64),
          bodyTruncated: false,
          operation: "Converse",
          signing: { service: "bedrock", region: "us-east-1", service_model: "bedrock-runtime" },
        },
        actions: [
          {
            action: "bedrock.invoke",
            mode: "ask",
            targets: { model: { name: model, account, region: "us-east-1" } },
            facts: {},
          },
        ],
        facts: [{ key: "aws:iam-actions", label: "IAM actions", value: "bedrock:InvokeModel", code: true }],
        agentText: [],
        documents: [],
      })
      const makeGuardrailIntent = (guardrail: string): AwsIntent => ({
        version: 3,
        agentId: "laptop-claude",
        credential: { id: "aws-main", account, stamp: "5a".repeat(16) },
        request: {
          method: "POST",
          url: `https://bedrock-runtime.us-east-1.amazonaws.com/guardrail/${guardrail}/version/DRAFT/apply`,
          sentUrl: `https://bedrock-runtime.us-east-1.amazonaws.com/guardrail/${guardrail}/version/DRAFT/apply`,
          bodyHmac: "0".repeat(64),
          bodyTruncated: false,
          operation: "ApplyGuardrail",
          signing: { service: "bedrock", region: "us-east-1", service_model: "bedrock-runtime" },
        },
        actions: [
          {
            action: "bedrock.invoke",
            mode: "ask",
            targets: { guardrail: { name: guardrail, account, region: "us-east-1" } },
            facts: {},
          },
        ],
        facts: [{ key: "aws:iam-actions", label: "IAM actions", value: "bedrock:ApplyGuardrail", code: true }],
        agentText: [],
        documents: [],
      })
      const makeBedrockDetail = (id: string, intent: AwsIntent): ApprovalDetail =>
        gateApproval(id, "aws", awsApprovalPages, bPolicy, intent, { summary: awsIntentSummary(intent), view: awsPresenter.approval(intent) })

      const modelDetail = makeBedrockDetail("apr_bedrock_model", makeModelIntent("global.amazon.ergo-1.0"))
      const guardrailDetail = makeBedrockDetail("apr_bedrock_guardrail", makeGuardrailIntent("gr-prod-1"))
      const s3Intent: AwsIntent = {
        version: 3,
        agentId: "laptop-claude",
        credential: { id: "aws-main", account, stamp: "5a".repeat(16) },
        request: {
          method: "PUT",
          url: "https://my-bucket.s3.us-east-1.amazonaws.com/reports/out.json",
          sentUrl: "https://my-bucket.s3.us-east-1.amazonaws.com/reports/out.json",
          bodyHmac: "0".repeat(64),
          bodyTruncated: false,
          operation: "PutObject",
          signing: { service: "s3", region: "us-east-1", service_model: "s3" },
        },
        actions: [
          {
            action: "object.put",
            mode: "ask",
            targets: {
              bucket: { name: "my-bucket", account, region: "us-east-1" },
              key: { name: "reports/out.json", account, region: "us-east-1" },
            },
            facts: {},
          },
        ],
        facts: [{ key: "aws:iam-actions", label: "IAM actions", value: "s3:PutObject", code: true }],
        agentText: [],
        documents: [],
      }
      const s3Detail: ApprovalDetail = { ...makeBedrockDetail("apr_aws_s3", s3Intent), options: null }
      const vPolicy: GcpPolicy = {
        ...gcpDefaultPolicy,
        rules: [...gcpDefaultPolicy.rules, { action: "vertex.invoke", project: "p1", mode: "ask" }],
      }
      const vertexIntent: GcpIntent = {
        version: 3,
        agentId: "laptop-claude",
        credential: { id: "gcp-main" },
        request: {
          method: "POST",
          url: "https://us-central1-aiplatform.googleapis.com/v1/projects/p1/locations/us-central1/publishers/google/models/gemini-2.5-flash:generateContent",
          sentUrl: "https://us-central1-aiplatform.googleapis.com/v1/projects/p1/locations/us-central1/publishers/google/models/gemini-2.5-flash:generateContent",
          bodyHmac: "0".repeat(64),
          bodyTruncated: false,
          methodId: "aiplatform.projects.locations.publishers.models.generateContent",
          document: "aiplatform.v1",
        },
        actions: [
          {
            action: "vertex.invoke",
            mode: "ask",
            method: "aiplatform.projects.locations.publishers.models.generateContent",
            targets: { project: "p1", location: "us-central1", model: "google/gemini-2.5-flash" },
            resource: "projects/p1/locations/us-central1/publishers/google/models/gemini-2.5-flash",
            unknown: [],
          },
        ],
        facts: [],
        agentText: [],
      }
      const vertexDetail = gateApproval("apr_gcp_vertex", "gcp", gcpApprovalPages, vPolicy, vertexIntent, { summary: gcpIntentSummary(vertexIntent), view: gcpPresenter.approval(vertexIntent) })
      assert.deepStrictEqual(gcpGrantCapFor(vPolicy, "vertex.invoke", "anyModelAnyLocation"), { minutes: 60, uses: 2_000 })
      const modelRoute = /\/api\/approval\?id=apr_bedrock_model$/
      const guardrailRoute = /\/api\/approval\?id=apr_bedrock_guardrail$/
      const s3Route = /\/api\/approval\?id=apr_aws_s3$/
      const vertexRoute = /\/api\/approval\?id=apr_gcp_vertex$/
      // Cloudflare Workers AI composable scopes (#84) + non-model /browser-rendering/* omitting Model axis.
      const cfAccount = "0123456789abcdef0123456789abcdef"
      const cfModel = "@cf/meta/llama-3.1-8b-instruct"
      const cfPolicy: CloudflarePolicy = {
        ...cloudflareDefaultPolicy,
        rules: [...cloudflareDefaultPolicy.rules, { action: "ai.invoke", account: cfAccount, mode: "ask" }],
      }
      const cfAiIntent: CloudflareIntent = {
        version: 3,
        agentId: "laptop-claude",
        credential: { id: "cf-main" },
        request: {
          method: "POST",
          sentUrl: `https://api.cloudflare.com/client/v4/accounts/${cfAccount}/ai/v1/chat/completions`,
          url: `https://api.cloudflare.com/client/v4/accounts/${cfAccount}/ai/v1/chat/completions`,
          bodyHmac: "0".repeat(64),
          bodyTruncated: false,
          operationId: "scro:ai-chat-completions",
        },
        actions: [
          {
            action: "ai.invoke",
            mode: "ask",
            operationId: "scro:ai-chat-completions",
            account: cfAccount,
            resource: `model/${cfModel}`,
            unknown: [],
          },
        ],
        facts: [],
        agentText: [],
      }
      const cfAiDetail = gateApproval("apr_cf_ai", "cloudflare", cloudflareApprovalPages, cfPolicy, cfAiIntent, { summary: cloudflareIntentSummary(cfAiIntent), view: cloudflarePresenter.approval(cfAiIntent) })
      const cfBrowserIntent: CloudflareIntent = {
        version: 3,
        agentId: "laptop-claude",
        credential: { id: "cf-main" },
        request: {
          method: "POST",
          sentUrl: `https://api.cloudflare.com/client/v4/accounts/${cfAccount}/browser-rendering/content`,
          url: `https://api.cloudflare.com/client/v4/accounts/${cfAccount}/browser-rendering/content`,
          bodyHmac: "0".repeat(64),
          bodyTruncated: false,
          operationId: "brapi-post_Content",
        },
        actions: [
          {
            action: "ai.invoke",
            mode: "ask",
            operationId: "brapi-post_Content",
            account: cfAccount,
            resource: "",
            unknown: [],
          },
        ],
        facts: [],
        agentText: [],
      }
      const cfBrowserDetail = gateApproval("apr_cf_browser", "cloudflare", cloudflareApprovalPages, cfPolicy, cfBrowserIntent, { summary: cloudflareIntentSummary(cfBrowserIntent), view: cloudflarePresenter.approval(cfBrowserIntent) })
      const cfAiRoute = /\/api\/approval\?id=apr_cf_ai$/
      const cfBrowserRoute = /\/api\/approval\?id=apr_cf_browser$/
      const llmAskPolicy: LlmPolicy = {
        rules: llmDefaultPolicy.rules.map((r) => (r.action === "llm.invoke" ? { ...r, mode: "ask" as const } : r)),
        grantCaps: [],
      }
      const llmOrModel = "anthropic/claude-sonnet-4"
      const llmOrIntent: LlmIntent = {
        version: 3,
        agentId: "laptop",
        credential: { id: "llm-openrouter" },
        request: {
          method: "POST",
          url: "https://openrouter.ai/api/v1/chat/completions",
          sentUrl: "https://openrouter.ai/api/v1/chat/completions",
          bodyHmac: "0".repeat(64),
          bodyTruncated: false,
          operationId: "openrouter:chat.completions.create",
          provider: "openrouter",
        },
        actions: [
          {
            action: "llm.invoke",
            operationId: "openrouter:chat.completions.create",
            mode: "ask",
            provider: "openrouter",
            model: llmOrModel,
            unknown: [],
          },
        ],
        facts: [
          { key: "llm:provider", label: "Provider", value: "openrouter", code: true },
          { key: "llm:operation", label: "Operation", value: "openrouter:chat.completions.create", code: true },
          { key: "llm:turns", label: "Conversation", value: "1 turn (user) · 24 chars", code: false },
          { key: "request:policy-redacted", label: "Not shown by policy (redacted)", value: "messages", code: true },
        ],
        agentText: [],
      }
      const llmOrDetail = gateApproval("apr_llm_invoke", "llm", llmApprovalPages, llmAskPolicy, llmOrIntent, { summary: llmIntentSummary(llmOrIntent), view: llmPresenter.approval(llmOrIntent) })
      const llmToolIntent: LlmIntent = {
        version: 3,
        agentId: "laptop",
        credential: { id: "llm-anthropic" },
        request: {
          method: "POST",
          url: "https://api.anthropic.com/v1/messages",
          sentUrl: "https://api.anthropic.com/v1/messages",
          bodyHmac: "0".repeat(64),
          bodyTruncated: false,
          operationId: "anthropic:messages.create",
          provider: "anthropic",
        },
        actions: [
          {
            action: "llm.invoke",
            operationId: "anthropic:messages.create",
            mode: "allow",
            provider: "anthropic",
            model: "claude-sonnet-4",
            unknown: [],
          },
          {
            action: "llm.tool_invoke",
            operationId: "anthropic:messages.create",
            mode: "ask",
            provider: "anthropic",
            model: "claude-sonnet-4",
            unknown: [],
          },
        ],
        facts: [
          { key: "llm:provider", label: "Provider", value: "anthropic", code: true },
          { key: "llm:operation", label: "Operation", value: "anthropic:messages.create", code: true },
          { key: "llm:turns", label: "Conversation", value: "1 turn (user) · 42 chars", code: false },
          { key: "llm:tools", label: "Declared tools", value: "1 tool (1 high risk)", code: false },
          { key: "request:policy-redacted", label: "Not shown by policy (redacted)", value: "messages, tools", code: true },
          { key: "finding:0:llm-high-risk-tool", label: "Finding: High-risk model tools", value: "Request declares high-risk model tools: remote MCP server (mcp_servers)", code: false },
        ],
        agentText: [],
      }
      const llmToolDetail: ApprovalDetail = { ...gateApproval("apr_llm_tool", "llm", llmApprovalPages, llmAskPolicy, llmToolIntent, { summary: llmIntentSummary(llmToolIntent), view: llmPresenter.approval(llmToolIntent) }), options: null }
      const llmInvokeRoute = /\/api\/approval\?id=apr_llm_invoke$/
      const llmToolRoute = /\/api\/approval\?id=apr_llm_tool$/
      await setRoute(page, modelRoute, (route) => route.fulfill({ json: modelDetail }))
      await setRoute(page, guardrailRoute, (route) => route.fulfill({ json: guardrailDetail }))
      await setRoute(page, s3Route, (route) => route.fulfill({ json: s3Detail }))
      await setRoute(page, vertexRoute, (route) => route.fulfill({ json: vertexDetail }))
      await setRoute(page, cfAiRoute, (route) => route.fulfill({ json: cfAiDetail }))
      await setRoute(page, cfBrowserRoute, (route) => route.fulfill({ json: cfBrowserDetail }))
      await setRoute(page, llmInvokeRoute, (route) => route.fulfill({ json: llmOrDetail }))
      await setRoute(page, llmToolRoute, (route) => route.fulfill({ json: llmToolDetail }))
      try {
        await page.emulateMedia({ colorScheme: "light", reducedMotion: "reduce" })
        await page.setViewportSize(phone)
        await page.goto(`${origin}/approvals/apr_bedrock_model`)
        await word(page, "Which models").waitFor()
        await pickWord(page, "How long", /^for 1 h/)
        assert.match(await says(page), /^Let laptop-claude converse on global\.amazon\.ergo-1\.0 in us-east-1/)
        await fitsWidth("Bedrock narrow exact at 390px")
        await checkTargets("Bedrock narrow exact at 390px")
        await runAxe("Bedrock narrow exact light")
        await saveShot("01-bedrock-exact-light-390x844.png")

        // A wider model and region cover any operation, and the sentence says so.
        await pickWord(page, "Which models", /^amazon\.ergo-1\.0/)
        await pickWord(page, "Where it runs", /any region/)
        assert.match(await says(page), /send any request to amazon\.ergo-1\.0 .*in any region/)
        await fitsWidth("Bedrock baseModel+anyRegion at 390px")
        await checkTargets("Bedrock baseModel+anyRegion at 390px")
        await runAxe("Bedrock baseModel+anyRegion light")
        await saveShot("02-bedrock-basemodel-anyregion-light-390x844.png")

        await page.emulateMedia({ colorScheme: "dark", reducedMotion: "reduce" })
        await runAxe("Bedrock baseModel+anyRegion dark")
        await saveShot("02b-bedrock-basemodel-anyregion-dark-390x844.png")
        await page.emulateMedia({ colorScheme: "light", reducedMotion: "reduce" })

        // From now on keeps the model and the region, and says honestly what it covers.
        await pickWord(page, "How long", /^from now on/)
        assert.notInclude((await page.locator("main").innerText()).toLowerCase(), "whole account")
        assert.match(await says(page), /amazon\.ergo-1\.0 .*in any region.* from now on$/)
        await fitsWidth("Bedrock From now on at 390px")
        await checkTargets("Bedrock From now on at 390px")
        await runAxe("Bedrock From now on light")
        await saveShot("03-bedrock-stop-asking-light-390x844.png")

        // Guardrail-only ApplyGuardrail omits Model axis completely
        await page.goto(`${origin}/approvals/apr_bedrock_guardrail`)
        await word(page, "Where it runs").waitFor()
        assert.strictEqual(await word(page, "Which models").count(), 0)
        await pickWord(page, "How long", /^for 1 h/)
        assert.include(await says(page), "gr-prod-1")
        await fitsWidth("Bedrock guardrail-only at 390px")
        await checkTargets("Bedrock guardrail-only at 390px")
        await runAxe("Bedrock guardrail-only light")
        await saveShot("04-bedrock-guardrail-only-light-390x844.png")

        // Verify entity-colored target chips on Now -> Waiting rows fit cleanly at 390px without overflow.
        const waitingRoute = /\/api\/waiting$/
        await setRoute(page, waitingRoute, async (route) => {
          const response = await route.fetch()
          const body = Schema.decodeUnknownSync(
            Schema.Struct({
              count: Schema.Int,
              items: Schema.Array(Schema.Record(Schema.String, Schema.Unknown)),
              unread: Schema.Array(Schema.String),
              holding: Schema.Array(Schema.String),
            }),
          )(await response.json())
          const item = {
            kind: "approval",
            id: "approval:apr_bedrock_model",
            agentId: "laptop-claude",
            at: Date.now(),
            approval: {
              id: "apr_bedrock_model",
              gate: "aws",
              summary: modelDetail.summary,
              targetChips: modelDetail.targetChips ?? [],
              title: null,
              createdAt: Date.now(),
              waiting: false,
            },
          }
          await route.fulfill({ json: { ...body, count: body.count + 1, items: [item, ...body.items] } })
        })
        try {
          await page.goto(`${origin}/approvals`)
          await page.locator(".entity-chips-compact").first().waitFor()
          await fitsWidth("Now waiting with Bedrock target chips at 390px")
          await runAxe("Now waiting Bedrock target chips light")
          // PR #80 polish: row title omits repeated target text when primary chips already show it.
          const firstRowTitle = await page.locator(".list-row").first().locator(".list-title").innerText()
          assert.notInclude(firstRowTitle, "global.amazon.ergo-1.0", `expected compact row title without duplicate model text, got: ${firstRowTitle}`)
          const chipRowHeight = await page.locator(".entity-chips-compact").first().evaluate((el) => el.getBoundingClientRect().height)
          assert.isAtMost(chipRowHeight, 44, `compact chips must stay within 2 lines (got ${chipRowHeight}px)`)
          await saveShot("05-now-waiting-chips-light-390x844.png")
        } finally {
          await clearRoute(page, waitingRoute)
        }

        // GCP vertex.invoke composable scopes (#69 Part 2b) at 390x844
        await page.goto(`${origin}/approvals/apr_gcp_vertex`)
        await word(page, "Which models").waitFor()
        await pickWord(page, "How long", /^for 1 h/)
        assert.include(await says(page), "google/gemini-2.5-flash in us-central1 of project p1")
        await fitsWidth("GCP vertex.invoke exact at 390px")
        await checkTargets("GCP vertex.invoke exact at 390px")
        await runAxe("GCP vertex.invoke exact light")
        await saveShot("06-gcp-vertex-exact-light-390x844.png")

        await pickWord(page, "Which models", /^any model/)
        await pickWord(page, "Where it runs", /^in any location/)
        assert.include(await says(page), "send any request to any model in any location")
        await fitsWidth("GCP vertex.invoke anyModel+anyLocation at 390px")
        await checkTargets("GCP vertex.invoke anyModel+anyLocation at 390px")
        await runAxe("GCP vertex.invoke anyModel+anyLocation light")
        await saveShot("07-gcp-vertex-anymodel-anyloc-light-390x844.png")

        await pickWord(page, "How long", /^from now on/)
        await word(page, "Who").waitFor()
        const gcpBody = (await page.locator("main").innerText()).toLowerCase()
        assert.notInclude(gcpBody, "whole project")
        assert.notInclude(gcpBody, "whole account")
        await fitsWidth("GCP vertex.invoke From now on at 390px")
        await checkTargets("GCP vertex.invoke From now on at 390px")
        await runAxe("GCP vertex.invoke From now on light")
        await saveShot("08-gcp-vertex-stop-asking-light-390x844.png")

        // AWS S3 object.put, whose bucket the page names, at 390x844
        await page.goto(`${origin}/approvals/apr_aws_s3`)
        await page.locator(".ask-sentence").waitFor()
        assert.include(await page.locator("main").innerText(), "my-bucket")
        await fitsWidth("AWS S3 approval at 390px")
        await runAxe("AWS S3 approval light")
        await saveShot("09-aws-s3-target-chips-light-390x844.png")

        // Cloudflare Workers AI composable scopes (#84) at 390x844
        await page.goto(`${origin}/approvals/apr_cf_ai`)
        await word(page, "Which models").waitFor()
        await pickWord(page, "How long", /^for 1 h/)
        assert.include(await says(page), cfModel)
        assert.notInclude(await says(page), `model/${cfModel}`)
        await fitsWidth("Cloudflare ai.invoke exact at 390px")
        await checkTargets("Cloudflare ai.invoke exact at 390px")
        await runAxe("Cloudflare ai.invoke exact light")
        await saveShot("10-cloudflare-ai-exact-light-390x844.png")

        await pickWord(page, "Which models", /^@cf\/meta\/\*/)
        assert.include(await says(page), "run AI on @cf/meta/*")
        assert.include((await page.locator(".ask-scope-detail").textContent()) ?? "", "any AI or browser request")
        await fitsWidth("Cloudflare ai.invoke modelFamily at 390px")
        await checkTargets("Cloudflare ai.invoke modelFamily at 390px")
        await runAxe("Cloudflare ai.invoke modelFamily light")
        await saveShot("11-cloudflare-ai-family-light-390x844.png")

        await pickWord(page, "Which models", /^any model/)
        assert.include(await says(page), "run AI on any model")
        assert.include((await page.locator(".ask-scope-detail").textContent()) ?? "", "any AI or browser request")
        await fitsWidth("Cloudflare ai.invoke anyModel at 390px")
        await checkTargets("Cloudflare ai.invoke anyModel at 390px")
        await runAxe("Cloudflare ai.invoke anyModel light")
        await saveShot("12-cloudflare-ai-anymodel-light-390x844.png")

        await pickWord(page, "How long", /^from now on/)
        await word(page, "Who").waitFor()
        const cfBody = (await page.locator("main").innerText()).toLowerCase()
        assert.notInclude(cfBody, "whole account")
        await fitsWidth("Cloudflare ai.invoke From now on at 390px")
        await checkTargets("Cloudflare ai.invoke From now on at 390px")
        await runAxe("Cloudflare ai.invoke From now on light")
        await saveShot("13-cloudflare-ai-stop-asking-light-390x844.png")

        // Non-model Cloudflare /browser-rendering/* omits Model axis completely at 390x844.
        await page.goto(`${origin}/approvals/apr_cf_browser`)
        await word(page, "How long").waitFor()
        assert.strictEqual(await word(page, "Which models").count(), 0)
        await fitsWidth("Cloudflare browser-rendering at 390px")
        await checkTargets("Cloudflare browser-rendering at 390px")
        await runAxe("Cloudflare browser-rendering light")
        await saveShot("14-cloudflare-browser-no-model-light-390x844.png")

        // Direct LLM gate Policy panel, llm.invoke composable scopes, and additive llm.tool_invoke at 390x844.
        await page.goto(`${origin}/policy?gate=llm`)
        await page.getByText("Passkey-signed policy", { exact: true }).waitFor()
        assert.include(await page.locator("main").innerText(), "llm.invoke")
        await fitsWidth("Direct LLM policy panel at 390px")
        await checkTargets("Direct LLM policy panel at 390px")
        await runAxe("Direct LLM policy panel light")
        await saveShot("15-llm-policy-light-390x844.png")

        await page.goto(`${origin}/approvals/apr_llm_invoke`)
        await word(page, "Which models").waitFor()
        await pickWord(page, "How long", /^for 1 h/)
        assert.include(await says(page), llmOrModel)
        await fitsWidth("Direct LLM invoke exact at 390px")
        await checkTargets("Direct LLM invoke exact at 390px")
        await runAxe("Direct LLM invoke exact light")
        await saveShot("16-llm-invoke-openrouter-light-390x844.png")

        await pickWord(page, "Which models", /^anthropic\/\*/)
        assert.match(await says(page), /send any request to anthropic\/\*/)
        await fitsWidth("Direct LLM invoke modelFamily at 390px")
        await checkTargets("Direct LLM invoke modelFamily at 390px")
        await runAxe("Direct LLM invoke modelFamily light")
        await saveShot("17-llm-invoke-family-light-390x844.png")

        await page.goto(`${origin}/approvals/apr_llm_tool`)
        await page.getByText("High-risk model tools").first().waitFor()
        await fitsWidth("Direct LLM tool_invoke finding at 390px")
        await checkTargets("Direct LLM tool_invoke finding at 390px")
        await runAxe("Direct LLM tool_invoke finding light")
        await saveShot("18-llm-tool-invoke-light-390x844.png")
      } finally {
        await clearRoute(page, modelRoute)
        await clearRoute(page, guardrailRoute)
        await clearRoute(page, s3Route)
        await clearRoute(page, vertexRoute)
        await clearRoute(page, cfAiRoute)
        await clearRoute(page, cfBrowserRoute)
        await clearRoute(page, llmInvokeRoute)
        await clearRoute(page, llmToolRoute)
      }
    }

    // Named PostgreSQL operations: 3-slot single-use mutation approval card + History Executions receipt.
    {
      const pgShotsDir = process.env["SCRO_PG_SHOTS_DIR"]
      if (pgShotsDir !== undefined && pgShotsDir !== "") mkdirSync(pgShotsDir, { recursive: true })
      const savePgShot = async (name: string) => {
        if (pgShotsDir === undefined || pgShotsDir === "") return
        await page.screenshot({ path: join(pgShotsDir, name), fullPage: true })
      }
      const runPgAxe = async (label: string) => {
        await page.evaluate(axe.source)
        const result = await page.evaluate(
          `axe.run(document, { runOnly: { type: "tag", values: ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"] } })`,
        )
        const decoded = Schema.decodeUnknownSync(
          Schema.Struct({ violations: Schema.Array(Schema.Struct({ id: Schema.String, help: Schema.String })) }),
        )(result)
        assert.deepStrictEqual(
          decoded.violations.map((v) => `${v.id}: ${v.help}`),
          [],
          `axe violations on ${label}`,
        )
      }
      const pgIntent = buildPgIntentFromAction({
        agentId: "laptop-claude",
        requestId: "req_pg_browser_1",
        url: "https://pg.scro.agent/mcp/sample-prod",
        bodyHmac: "0".repeat(64),
        credential: { id: "pg-sample-exec" },
        action: {
          action: "pg.mutation",
          targets: { target: "sample-prod", operation: "item.retry" },
          unresolved: [],
          targetId: "sample-prod",
          targetRevision: 1,
          environment: "production",
          endpointHostPortDb: "db.internal.example:5432/appdb",
          tenantId: "acme",
          tenantLabel: "Acme",
          operationId: "item.retry",
          mcpToolName: "item_retry",
          kind: "mutation",
          resourceType: "item",
          resourceId: "742",
          displayArgsJson: JSON.stringify({ job_id: 742, expected_revision: 2 }),
          displayEffect: "Retry failed job 742 · production / Acme · attempt 2 → 3 · once",
          requestedRole: "exec",
          credentialId: "pg-sample-exec",
          credentialStamp: "a".repeat(32),
          contractSha256: "2".repeat(64),
          opSha256: "3".repeat(64),
          sqlRevision: "2026-12-22.1",
          expectedObjectSha256: "4".repeat(64),
          tlsCaSha256: "1".repeat(64),
          expectedRevision: "2",
          idempotencyKeySha256: "5".repeat(64),
          requestCommitment: "7".repeat(64),
          actionId: "act_pg_browser_1",
        },
      })
      const pgDetail: ApprovalDetail = {
        id: "apr_pg_demo",
        gate: "pg",
        agentId: "laptop-claude",
        status: "pending",
        createdAt: Date.now(),
        waiting: true,
        deniedUntil: null,
        denyReason: null,
        expiredBy: null,
        blockedUntil: null,
        intent: Result.getOrThrow(canonicalJson(pgIntent)),
        summary: pgIntentSummary(pgIntent),
        view: pgPresenter.approval(pgIntent),
        grantAction: null,
        grantCap: null,
        grantWidths: [],
        noGrant: "pg.mutation gets no grant: each execution needs its own passkey tap",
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
      const pgApprovalRoute = "**/api/approval?id=apr_pg_demo"
      const pgExecRoute = "**/api/history/executions*"
      await setRoute(page, pgApprovalRoute, (route) => route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify(pgDetail) }))
      await setRoute(page, pgExecRoute, (route) =>
        route.fulfill({
          status: 200,
          contentType: "application/json",
          body: JSON.stringify({
            items: [
              {
                actionId: "act_pg_browser_1",
                requestId: "req_pg_browser_1",
                gate: "pg",
                agentId: "laptop-claude",
                targetId: "sample-prod",
                targetRevision: 1,
                operationId: "item.retry",
                requestedRole: "exec",
                resourceRef: "item:742",
                policyVersion: 2,
                opSha256: "3".repeat(64),
                sqlRevision: "2026-12-22.1",
                approvalId: "apr_pg_demo",
                state: "succeeded_reconciled",
                rowCount: 1,
                resultBytes: 86,
                durationMs: 42,
                refusalReason: null,
                authorizedAt: Date.now() - 1000,
                settledAt: Date.now(),
              },
            ],
          }),
        }),
      )
      try {
        for (const scheme of ["light", "dark"] as const) {
          await page.emulateMedia({ colorScheme: scheme })
          await page.setViewportSize(phone)
          await page.goto(`${origin}/approvals/apr_pg_demo`)
          await page.getByText("Retry failed job 742").first().waitFor()
          await fitsWidth(`PG approval card (${scheme} 390px)`)
          await checkTargets(`PG approval card (${scheme} 390px)`)
          await runPgAxe(`PG approval card (${scheme} 390px)`)
          await savePgShot(`pg-approval-${scheme}-390x844.png`)

          await page.goto(`${origin}/history?section=executions`)
          await page.getByText("Succeeded (reconciled)").first().waitFor()
          await fitsWidth(`History Executions (${scheme} 390px)`)
          await checkTargets(`History Executions (${scheme} 390px)`)
          await runPgAxe(`History Executions (${scheme} 390px)`)
          await savePgShot(`pg-executions-${scheme}-390x844.png`)

          await page.setViewportSize({ width: 320, height: 640 })
          await page.goto(`${origin}/approvals/apr_pg_demo`)
          await page.getByText("Retry failed job 742").first().waitFor()
          await fitsWidth(`PG approval card (${scheme} 320px)`)
          await savePgShot(`pg-approval-${scheme}-320x640.png`)

          await page.goto(`${origin}/history?section=executions`)
          await page.getByText("Succeeded (reconciled)").first().waitFor()
          await fitsWidth(`History Executions (${scheme} 320px)`)
          await savePgShot(`pg-executions-${scheme}-320x640.png`)
        }
        await page.emulateMedia({ colorScheme: "light" })
        await page.setViewportSize(phone)
      } finally {
        await clearRoute(page, pgApprovalRoute)
        await clearRoute(page, pgExecRoute)
      }
    }

    // Policy rule builder & Active Grants bridge: 44px targets, Custom cap clamping, Promote hand-off, BundleDraftModal (201 & 409).
    await page.goto(`${origin}/policy?gate=cloudflare`)
    await page.getByRole("button", { name: "Add Cloudflare rule" }).waitFor()
    await page.getByRole("button", { name: "Add Cloudflare rule" }).click()
    const rbSheet = page.getByRole("dialog", { name: "New rule" })
    await rbSheet.waitFor()
    await fitsWidth("RuleBuilderSheet step 1")
    await checkTargets("RuleBuilderSheet step 1")
    await rbSheet.getByRole("button", { name: /worker\.deploy/ }).first().click()
    await rbSheet.getByText("2. Narrow the scope").waitFor()
    await fitsWidth("RuleBuilderSheet step 2")
    await checkTargets("RuleBuilderSheet step 2")
    await rbSheet.getByRole("button", { name: "Next →" }).click()
    await rbSheet.getByText("3. What should scro do?").waitFor()
    assert.strictEqual(await rbSheet.getByRole("button", { name: "Default", exact: true }).getAttribute("aria-pressed"), "true")
    assert.strictEqual(await rbSheet.getByRole("button", { name: "Once", exact: true }).getAttribute("aria-pressed"), "false")
    await fitsWidth("RuleBuilderSheet step 3")
    await checkTargets("RuleBuilderSheet step 3")
    await rbSheet.getByRole("button", { name: "Custom…" }).click()
    await rbSheet.getByLabel("Custom duration").fill("999")
    await rbSheet.getByRole("button", { name: "h", exact: true }).click()
    await rbSheet.getByText(/Clamped to worker\.deploy safety cap/).waitFor()
    await rbSheet.getByRole("button", { name: "m", exact: true }).click()
    assert.strictEqual(await rbSheet.locator('input[type="number"]').count(), 0)
    await fitsWidth("RuleBuilderSheet step 3 custom cap")
    await checkTargets("RuleBuilderSheet step 3 custom cap")
    await rbSheet.getByRole("button", { name: "Close" }).click()
    await rbSheet.waitFor({ state: "hidden" })

    const bridgeNowRoute = "**/api/now"
    const bridgeBundleRoute = "**/api/bundles/proposals"
    await setRoute(page, bridgeNowRoute, (route) =>
      route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify({
          allowed: [
            {
              kind: "until",
              id: "gr_bridge_1",
              gate: "cloudflare",
              agentId: "devbox",
              reach: "deploy worker/sift",
              until: Date.now() + 30 * 60_000,
              approvalId: "apr_bridge_1",
              action: "worker.deploy",
              stillAsks: [],
              used: 1,
              uses: 10,
              loopholes: [],
              onHold: null,
              targets: {
                agent: "devbox",
                account: "cf-staging",
                resource: "worker/sift",
                secretBindings: "false",
              },
            },
            {
              kind: "until",
              id: "gr_bridge_2",
              gate: "cloudflare",
              agentId: "ci-runner",
              reach: "write kv/cache",
              until: Date.now() + 30 * 60_000,
              approvalId: "apr_bridge_2",
              action: "kv.write",
              stillAsks: [],
              used: 0,
              uses: 5,
              loopholes: [],
              onHold: null,
              targets: { agent: "ci-runner", account: "cf-staging", resource: "kv/cache" },
            },
          ],
          blocked: [],
          vaultUrl: vaultOrigin,
          approvedOnce: true,
        }),
      }),
    )
    try {
      await page.goto(`${origin}/approvals?section=allowed`)
      await page.locator(".allowed-grant-card").first().waitFor()
      await fitsWidth("AllowedGrantCard list")
      await checkTargets("AllowedGrantCard list")

      // Mixed-machine selection disables submit and surfaces clear warning.
      await page.locator(".allowed-grant-card").nth(0).locator(".allowed-grant-check-wrap").click()
      await page.locator(".allowed-grant-card").nth(1).locator(".allowed-grant-check-wrap").click()
      await page.locator(".selection-bar").getByText("2 selected").waitFor()
      await page.locator(".selection-bar").getByRole("button", { name: "Save as bundle…" }).click()
      const mixedModal = page.getByRole("dialog", { name: "Save grants as bundle" })
      await mixedModal.getByText(/Selected grants span multiple machines/).waitFor()
      assert.isTrue(await mixedModal.getByRole("button", { name: "Review & save on Vault →" }).isDisabled())
      await fitsWidth("BundleDraftModal mixed machines")
      await checkTargets("BundleDraftModal mixed machines")
      await mixedModal.getByRole("button", { name: "Close" }).click()
      await mixedModal.waitFor({ state: "hidden" })

      // Single-machine 409 refusal keeps error banner visible.
      await page.locator(".allowed-grant-card").nth(1).locator(".allowed-grant-check-wrap").click()
      await page.locator(".selection-bar").getByText("1 selected").waitFor()
      await setRoute(page, bridgeBundleRoute, (route) =>
        route.fulfill({
          status: 409,
          contentType: "application/json",
          body: JSON.stringify({ error: "cloudflare worker.deploy: denied by policy", violations: [] }),
        }),
      )
      await page.locator(".selection-bar").getByRole("button", { name: "Save as bundle…" }).click()
      const refuseModal = page.getByRole("dialog", { name: "Save grants as bundle" })
      await refuseModal.getByRole("button", { name: "Review & save on Vault →" }).click()
      await refuseModal.getByRole("alert").getByText(/denied by policy/).waitFor()
      await refuseModal.getByRole("button", { name: "Close" }).click()
      await refuseModal.waitFor({ state: "hidden" })
      await clearRoute(page, bridgeBundleRoute)

      // Single-machine 201 happy path persists created state after onCreated() clears selectedIds.
      await setRoute(page, bridgeBundleRoute, (route) =>
        route.fulfill({
          status: 201,
          contentType: "application/json",
          body: JSON.stringify({
            proposalId: `bdp_${"A".repeat(22)}`,
            vaultUrl: vaultOrigin,
            name: "cf-worker-deploy",
            memberCount: 1,
            gates: ["cloudflare"],
            highImpact: false,
          }),
        }),
      )
      await page.locator(".selection-bar").getByRole("button", { name: "Save as bundle…" }).click()
      const okModal = page.getByRole("dialog", { name: "Save grants as bundle" })
      await okModal.getByRole("button", { name: "Review & save on Vault →" }).click()
      await okModal.getByRole("status").getByText(/Bundle template proposal/).waitFor()
      await okModal.getByRole("link", { name: "Open on Vault page →" }).waitFor()
      const doneBtn = okModal.getByRole("button", { name: "Done", exact: true })
      const vaultLink = okModal.getByRole("link", { name: "Open on Vault page →" })
      const [doneBox, linkBox] = await Promise.all([doneBtn.boundingBox(), vaultLink.boundingBox()])
      assert.isAtMost(doneBox?.y ?? Infinity, (linkBox?.y ?? 0) + (linkBox?.height ?? 0))
      await fitsWidth("BundleDraftModal created")
      await checkTargets("BundleDraftModal created")
      await okModal.getByRole("button", { name: "Done", exact: true }).click()
      await okModal.waitFor({ state: "hidden" })

      // Promote-to-Policy hand-off opens Step 2 (Scope review) with mode "ask" and preserved agent/bounds + warning.
      await page.locator(".allowed-grant-card", { hasText: "worker.deploy" }).getByRole("link", { name: /Promote worker\.deploy to policy rule/ }).click()
      const promotedSheet = page.getByRole("dialog", { name: "New rule" })
      await promotedSheet.waitFor()
      assert.strictEqual(await promotedSheet.getByRole("button", { name: "2 Scope" }).getAttribute("aria-current"), "step")
      await promotedSheet.getByText(/secretBindings/).waitFor()
      assert.strictEqual(await promotedSheet.getByLabel("Machine").inputValue(), "devbox")
      assert.strictEqual(await promotedSheet.getByLabel("Account").inputValue(), "cf-staging")
      assert.strictEqual(await promotedSheet.getByLabel("Worker / Resource").inputValue(), "worker/sift")
      await promotedSheet.getByRole("button", { name: "Next →" }).click()
      assert.strictEqual(await promotedSheet.locator(".decision-cards").getByRole("button", { name: /^Ask/ }).getAttribute("aria-pressed"), "true")
      await promotedSheet.getByRole("button", { name: "Close" }).click()
      await promotedSheet.waitFor({ state: "hidden" })
    } finally {
      await clearRoute(page, bridgeNowRoute)
      await clearRoute(page, bridgeBundleRoute)
    }

    // G20: 320px narrow-viewport reflow smoke on core routes.
    await page.setViewportSize({ width: 320, height: 640 })
    for (const [path, what] of [
      ["/approvals", "Now at 320px"],
      ["/policy", "Policy at 320px"],
      ["/proposals", "Proposals at 320px"],
      ["/settings", "Settings at 320px"],
    ] as const) {
      await page.goto(`${origin}${path}`)
      await page.waitForLoadState("networkidle")
      const overflow = await checkNoHorizontalOverflow(page)
      assert.isTrue(overflow.ok, `${what} scrolls sideways (${overflow.scrollWidth} > ${overflow.innerWidth})`)
    }
    await page.setViewportSize(phone)

    // Ensure every documented touch-target waiver was actually exercised (no stale waivers).
    const unused = phoneTouchWaivers.map((w) => w.selector).filter((s) => !usedWaivers.has(s))
    assert.deepStrictEqual(unused, [], "stale touch-target waiver(s) in phoneTouchWaivers")

    await page.goto(`${origin}/passkeys`)
    await page.getByRole("button", { name: "Sign out", exact: true }).click()
    await page.waitForURL(/\/login/)
    await page.getByRole("button", { name: "Sign in on the vault page" }).waitFor()
    await fitsWidth("sign in")
    await page.goto(`${origin}/`)
    await page.getByRole("link", { name: "Sign in with a passkey" }).waitFor()
    await fitsWidth("the overview, signed out")
    assert.deepStrictEqual(errors, [])
  })
})
