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
import { awsGrantOffer, awsPresenter, awsRuleChip, awsRuleReach, awsScopeAxesForAction, awsStopAskingDrafts, awsAskedAction, bedrockInvokeWidthCaps, type AwsIntent, type AwsPolicy, awsDefaultPolicy, awsIntentSummary } from "@scro/core/aws"
import { entityChipsFromAxes, resolveScopeAxis } from "@scro/core"
import {
  aiInvokeWidthCaps,
  cloudflareAskedAction,
  cloudflareDefaultPolicy,
  cloudflareGrantOffer,
  cloudflareIntentSummary,
  cloudflareModelAxis,
  cloudflareModelFamily,
  cloudflareOperationAxis,
  cloudflarePresenter,
  cloudflareRuleReach,
  cloudflareScopeAxesForAction,
  cloudflareStopAskingDrafts,
  type CloudflareIntent,
  type CloudflarePolicy,
  stripCloudflareModelPrefix,
} from "@scro/core/cloudflare"
import { gcpAskedAction, gcpDefaultPolicy, gcpGrantCapFor, gcpGrantOffer, gcpIntentSummary, gcpPresenter, gcpRuleChip, gcpRuleReach, gcpScopeAxesForAction, gcpStopAskingDrafts, type GcpIntent, type GcpPolicy, vertexInvokeWidthCaps, vertexMethodShort } from "@scro/core/gcp"
import {
  llmActions,
  llmAskedAction,
  llmDefaultPolicy,
  llmGrantCapFor,
  llmGrantOffer,
  type LlmIntent,
  llmIntentSummary,
  llmModelAxis,
  llmOperationAxis,
  type LlmPolicy,
  llmPresenter,
  llmProviderAxis,
  llmRuleReach,
  llmScopeAxes,
  llmStopAskingDrafts,
} from "@scro/core/llm"
import { buildIntent, canonicalJson, defaultPolicy, evaluate, type Intent, intentSummary } from "@scro/core/github"
import { buildPgIntentFromAction, pgIntentSummary, pgPresenter } from "@scro/core/pg"
import type { ApprovalDetail } from "../src/lib/approval-api"
import { approvalOptions } from "../src/server/github/approval-options"
import { githubPresenter } from "../src/server/github/present"
import { observeBrowserFailure } from "./failure-artifacts.mjs"
import {
  checkActiveFocusNotObscured,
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

const phone = { width: 390, height: 844 }

/** How far above the phone's bottom edge Approve must end: room for a font wider than the one that runs the test (C292). */
const firstScreenMargin = 32

const githubPolicy = defaultPolicy(["acme"])
const githubApproval = (id: string, intent: Intent): ApprovalDetail => ({
  id, gate: "github", agentId: intent.agentId, status: "pending", createdAt: Date.now(), waiting: true,
  deniedUntil: null, denyReason: null, expiredBy: null, blockedUntil: null,
  intent: Result.getOrThrow(canonicalJson(intent)), summary: intentSummary(intent), view: githubPresenter.approval(intent),
  grantAction: null, grantCap: null, grantWidths: [], noGrant: null, options: approvalOptions(githubPolicy, intent),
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
    holdAuthorize(origin, call, held.signal)

    await page.goto(`${origin}/approvals`)
    await page.locator("a[href^='/approvals/apr_']").first().click()
    await page.getByText("A first time. Read this one closely.").waitFor()
    await page.getByRole("heading", { name: /bot\.invoke/ }).waitFor()
    await onFirstScreen(page.getByRole("button", { name: "Review and approve", exact: true }), "a GitHub approval")
    await fitsWidth("a GitHub approval")
    assert.deepStrictEqual(errors, [])
  })

  it("approval-options §6.2: with a grant picked, its choices open in place and Approve stays on the first screen", async () => {
    const call = authorizeCall("laptop-claude", "POST", "https://api.github.com/repos/acme/widgets/labels", JSON.stringify({ name: "triage", color: "ff0000" }))
    holdAuthorize(origin, call, held.signal)
    await page.goto(`${origin}/approvals`)
    await page.locator("a[href^='/approvals/apr_']", { hasText: /label/ }).first().click()
    const question = page.getByRole("group", { name: "Allow" })
    await question.getByRole("group", { name: "For" }).getByRole("button", { name: "4 h", exact: true }).click()
    await onFirstScreen(page.getByRole("button", { name: /^Review: allow until / }), "an approval with a grant picked")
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
      const detail = githubApproval(sensitive ? "apr_phone_merge_sensitive" : "apr_phone_merge", intentFor(sensitive))
      await page.route(read, (route) => route.fulfill({ json: detail }))
      try {
        await page.goto(`${origin}/approvals/${detail.id}`)
        const approve = page.getByRole("button", { name: "Review and approve", exact: true })
        await approve.waitFor()
        if (sensitive) {
          await page.evaluate(() => document.fonts.ready)
          const warning = await page.locator(".approval-fact-paths.attention").getByText(path, { exact: true }).boundingBox()
          const decision = await approve.boundingBox()
          assert.isBelow((warning?.y ?? Infinity) + (warning?.height ?? 0), decision?.y ?? 0)
          assert.isAtMost((decision?.y ?? Infinity) + (decision?.height ?? 0), phone.height)
        } else {
          await onFirstScreen(approve, "a PR merge with failed checks")
        }
        assert.isTrue(await page.getByText("failure", { exact: true }).isVisible())
        assert.strictEqual(await page.getByRole("link", { name: "Changes at a134ef9 on GitHub" }).getAttribute("href"), diff)
        const commit = page.locator("summary", { hasText: "PR #12 head commit" })
        const full = page.getByText(headSha, { exact: true }).first()
        assert.isFalse(await full.isVisible())
        await commit.press("Enter")
        assert.isTrue(await full.isVisible())
        await fitsWidth("an expanded PR head commit")
        await commit.press("Space")
        assert.isFalse(await full.isVisible())
        assert.deepStrictEqual(errors, [])
      } finally {
        await page.unroute(read)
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
    await page.route(read, (route) => route.fulfill({ json: detail }))
    try {
      await page.goto(`${origin}/approvals/${detail.id}`)
      const approve = page.getByRole("button", { name: "Review and approve", exact: true })
      await approve.waitFor()
      await onFirstScreen(approve, "a push with a sensitive workflow path")
      const warning = await page.locator(".approval-fact-paths.attention").getByText(path, { exact: true }).boundingBox()
      const decision = await approve.boundingBox()
      assert.isBelow((warning?.y ?? Infinity) + (warning?.height ?? 0), decision?.y ?? 0)
      assert.isTrue(await page.getByRole("button", { name: "Request metadata" }).isVisible())
      const link = page.getByRole("link", { name: "Changes up to aaaaaaa on GitHub" })
      assert.strictEqual(await link.getAttribute("href"), `https://github.com/${repo}/compare/${base}...${sha}`)
      await fitsWidth("a push with a sensitive workflow path")
      assert.deepStrictEqual(errors, [])
    } finally {
      await page.unroute(read)
    }
  })

  it("C-approval-page-return: Other refuses a time over the cap; back from the vault page and after a reload, the page as the person left it", async () => {
    await page.goto(`${origin}/approvals`)
    await page.locator("a[href^='/approvals/apr_']", { hasText: /label/ }).first().click()
    const question = page.getByRole("group", { name: "Allow" })
    const durations = question.getByRole("group", { name: "For" })
    await durations.getByRole("button", { name: "4 h", exact: true }).click()
    const chipTexts = (await durations.getByRole("button").allInnerTexts()).map((t) => t.replace(/\s+/g, " ").trim())
    assert.deepStrictEqual(chipTexts, ["Once", "15 min", "1 h", "4 h", "24 h", "Other", "From now on"])
    await durations.getByRole("button", { name: "Other" }).click()
    const field = page.getByLabel(/^For how many hours/)
    assert.isTrue(await field.evaluate((element) => element === document.activeElement))
    await field.fill("6")
    const approve = page.locator(".decision-buttons .btn-approve")
    const sixHours = await approve.innerText()
    const sentenceBefore = await page.locator(".live-sentence").innerText()
    await field.fill("30")
    await page.getByText("At most 24 h.").waitFor()
    assert.strictEqual(await approve.innerText(), sixHours)
    assert.strictEqual(await page.locator(".live-sentence").innerText(), sentenceBefore)
    assert.isFalse(await approve.isDisabled())
    await field.fill("23.75")
    const twentyThreeHours = await approve.innerText()
    const twentyThreeSentence = await page.locator(".live-sentence").innerText()
    await field.fill("30.25")
    await page.getByText("At most 24 h.").waitFor()
    assert.strictEqual(await approve.innerText(), twentyThreeHours)
    assert.strictEqual(await page.locator(".live-sentence").innerText(), twentyThreeSentence)
    await field.fill("6")
    await fitsWidth("an approval with Other open")

    // Back from the vault page without a tap: the page as it was, every control usable, the pick changeable.
    await openSheet(page, () => approve.click())
    await closeSheet(page)
    await page.waitForFunction(() => document.querySelector<HTMLButtonElement>(".decision-buttons .btn-approve")?.disabled === false)
    assert.strictEqual(await field.inputValue(), "6")
    assert.strictEqual(await page.locator(".handed-off").count(), 0)
    await durations.getByRole("button", { name: "1 h" }).click()
    assert.strictEqual(await field.count(), 0)
    assert.notStrictEqual(await approve.innerText(), sixHours)

    // A reload of the approval's page keeps the pick; an open from the list starts at Once (approval-options §6.3).
    await page.reload()
    await page.getByRole("group", { name: "For" }).getByRole("button", { name: "1 h", pressed: true }).waitFor()
    // An open from a notification, which a home-screen app can load in this same tab, starts at Once too, and drops its mark.
    const approvalPath = new URL(page.url()).pathname
    await page.goto(`${origin}${approvalPath}?from=notification`)
    await page.getByRole("button", { name: "Review and approve", exact: true }).waitFor()
    assert.notInclude(page.url(), "from=notification")
    await durations.getByRole("button", { name: "4 h", exact: true }).click()
    await page.reload()
    await page.getByRole("group", { name: "For" }).getByRole("button", { name: "4 h", pressed: true }).waitFor()
    // Through a sign-in too: the mark rides the return path, and the page after it opens with Once.
    await page.context().clearCookies()
    await page.goto(`${origin}${approvalPath}?from=notification`)
    await page.waitForURL((url) => url.pathname === "/login")
    assert.strictEqual(new URL(page.url()).searchParams.get("next"), `${approvalPath}?from=notification`)
    assert.strictEqual(await signIn(page, origin, vault, `${approvalPath}?from=notification`), approvalPath)
    await page.getByRole("button", { name: "Review and approve", exact: true }).waitFor()
    assert.strictEqual(await durations.getByRole("button", { name: "Once", exact: true }).getAttribute("aria-pressed"), "true")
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
      await page.route(read, async (route) => {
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
      await page.getByRole("group", { name: "For" }).getByRole("button", { name: "1 h", exact: true }).click()
      await page.getByRole("group", { name: "For" }).getByRole("button", { name: "Other" }).click()
      await page.getByLabel(/^For how many hours/).fill("0.5")
      durations = [60, 15]
      diagnostics.record({ event: "dispatch pageshow", durations })
      await page.evaluate(() => window.dispatchEvent(new Event("pageshow")))
      await page.getByText("limit 1 h", { exact: true }).waitFor()
      assert.strictEqual(await page.getByRole("group", { name: "For" }).getByRole("button", { name: "Other" }).count(), 0)
      assert.deepStrictEqual(errors, [])
    } catch (error) {
      const root = process.env["SCRO_BROWSER_FAILURE_DIR"]
      await diagnostics.capture(root === undefined ? undefined : join(root, "grant-cap")).catch((cause: unknown) => {
        console.error("Couldn’t capture grant-cap browser failure", cause)
      })
      throw error
    } finally {
      diagnostics.stop()
      await page.unroute(read)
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
    let reads = 0
    await page.route(approvalRead, async (route) => {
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
    })
    try {
      await page.goto(approvalUrl.href)
      const bound = AbortSignal.timeout(30_000)
      bound.addEventListener("abort", () => prepared.reject(bound.reason), { once: true })
      await prepared.promise
      await page.locator('[data-flow="approval"][data-state="Loading"]').waitFor()
      await page.evaluate(() => window.dispatchEvent(new Event("pageshow")))
      assert.strictEqual(reads, 1)
      initial.resolve()
      await page.getByRole("group", { name: "For" }).getByRole("button", { name: "1 h", exact: true }).click()
      const durations = page.getByRole("group", { name: "For" })
      await durations.getByRole("button", { name: /1 h/ }).waitFor()
      assert.strictEqual(await durations.getByRole("button", { name: "2 h", exact: true }).count(), 0)
      assert.isTrue(await durations.getByRole("button", { name: "15 min", exact: true }).isVisible())
      assert.strictEqual(reads, 2)
    } finally {
      initial.resolve()
      await page.unroute(approvalRead)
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
      await page.route(approvalRead, async (route) => {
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
        await page.getByRole("group", { name: "For" }).getByRole("button", { name: "1 h", exact: true }).click()
        await page.getByRole("group", { name: "For" }).getByRole("button", { name: "Other" }).click()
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
        await page.getByText("limit 1 h", { exact: true }).waitFor()
        assert.strictEqual(await page.getByRole("group", { name: "For" }).getByRole("button", { name: "Other" }).count(), 0)
        assert.strictEqual(reads, countBeforeReturn + 1)
      } finally {
        older.resolve()
        await page.evaluate(() => { Reflect.deleteProperty(document, "visibilityState") })
        await page.unroute(approvalRead)
      }
    })
  }

  it("C-approval-page-return: shows a failed refresh until the approval is read again", async () => {
    const approvalRead = /\/api\/approval\?id=/
    let failRefresh = false
    await page.route(approvalRead, async (route) => {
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
      await page.unroute(approvalRead)
    }
  })

  it("C217, C218: the tapped Review and approve stays put until the page leaves; after the approval, the next request starts with it in one line and Approve on the first screen", async () => {
    await page.goto(`${origin}/approvals`)
    await page.locator("a[href^='/approvals/apr_']", { hasText: /label/ }).first().click()
    await page.getByRole("group", { name: "Allow" }).waitFor()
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
    await page.locator(".decided-line", { hasText: /^Last approved: label\.manage / }).waitFor({ timeout: 10_000 })
    await page.getByRole("heading", { name: /bot\.invoke/ }).waitFor()
    assert.strictEqual(new URL(page.url()).searchParams.get("after"), approved)
    // C292: the next request shows once its own read answers, so nothing above Approve moves after it shows.
    await onFirstScreen(page.getByRole("button", { name: "Review and approve", exact: true }), "the next request")
    await fitsWidth("the next request")

    // C282: a deny takes a second tap below the buttons; a double tap where Deny was lands on Cancel. Before the tap
    // nothing of it is on the page, and its question never moves Approve.
    assert.strictEqual(await page.locator(".decision .confirm").count(), 0)
    const approveBefore = await page.getByRole("button", { name: "Review and approve", exact: true }).boundingBox()
    const denyBox = await page.getByRole("button", { name: "Deny", exact: true }).boundingBox()
    if (denyBox === null) return assert.fail("no Deny")
    const spot = { x: denyBox.x + denyBox.width / 2, y: denyBox.y + denyBox.height - 2 }
    await page.touchscreen.tap(spot.x, spot.y)
    await page.touchscreen.tap(spot.x, spot.y)
    await page.getByRole("button", { name: "Deny", exact: true }).waitFor()
    assert.strictEqual(await page.getByRole("group", { name: "Deny this request?" }).count(), 0)
    await page.touchscreen.tap(spot.x, spot.y)
    const confirmDeny = page.getByRole("group", { name: "Deny this request?" }).getByRole("button", { name: "Deny" })
    assert.isAbove((await confirmDeny.boundingBox())?.y ?? 0, denyBox.y + denyBox.height)
    assert.isFalse(await page.getByRole("button", { name: "Review and approve", exact: true }).isDisabled())
    assert.deepStrictEqual(await page.getByRole("button", { name: "Review and approve", exact: true }).boundingBox(), approveBefore)
    await fitsWidth("Deny's second tap")

    // The last one decided: Now says nothing waits.
    await confirmDeny.click()
    await page.getByText("Nothing is waiting for you.").waitFor()
    await page.locator(".decided-line", { hasText: /^Last denied: bot\.invoke / }).waitFor()
    await fitsWidth("the list after the last decision")
    assert.deepStrictEqual(errors, [])
  })

  it("reads the decided outcome after a deny commits with a pending reply held", async () => {
    const call = authorizeCall("laptop-claude", "POST", "https://api.github.com/repos/acme/widgets/labels", JSON.stringify({ name: "concurrent-deny", color: "ff0000" }))
    holdAuthorize(origin, call, held.signal)
    await page.goto(`${origin}/approvals`)
    await page.locator("a[href^='/approvals/apr_']", { hasText: /label/ }).first().click()
    await page.locator('[data-flow="approval"][data-event="Read"]').waitFor()

    const approvalPath = new URL(page.url()).pathname
    const approvalId = approvalPath.split("/").at(-1)
    const approvalRead = (url: URL) => url.pathname === "/api/approval" && url.searchParams.get("id") === approvalId
    const older = Promise.withResolvers<void>()
    const prepared = Promise.withResolvers<string>()
    let reads = 0
    await page.route(approvalRead, async (route) => {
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
      const confirm = page.getByRole("group", { name: "Deny this request?" }).getByRole("button", { name: "Deny" })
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
      await page.locator(".decided-line", { hasText: /^Last denied: label\.manage / }).waitFor()
      assert.strictEqual(reads, 2)
    } finally {
      older.resolve()
      await page.unroute(approvalRead)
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
    await page.route(settingsRead, async (route) => {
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
      await page.unroute(settingsRead)
    }
  })

  /** The decision as the page shows it: the approve button's words and place, what is disabled, and whether it says it was handed off. */
  const decision = () => {
    const approve = document.querySelector<HTMLButtonElement>(".decision-buttons .btn-approve")
    const box = approve?.getBoundingClientRect()
    return {
      text: approve?.textContent ?? null,
      place: box === undefined ? null : [box.x, box.y, box.width, box.height],
      disabled: approve?.disabled ?? null,
      busy: approve?.getAttribute("aria-busy") ?? null,
      denyDisabled: document.querySelector<HTMLButtonElement>(".decision-buttons .btn-deny")?.disabled ?? null,
      handedOff: document.querySelector(".handed-off") !== null,
    }
  }

  /** `button` ends on the phone's first screen with `firstScreenMargin` to spare, once the page's fonts are in. */
  const onFirstScreen = async (button: Locator, what: string) => {
    await page.evaluate(() => document.fonts.ready)
    const box = await button.boundingBox()
    if (box === null) return assert.fail(`${what}: the button has no box`)
    assert.isAtMost(box.y + box.height, phone.height - firstScreenMargin, `${what}: the button's bottom edge`)
  }

  /** The page scrolls only vertically at the phone's width, with no nested interactive controls or <16px inputs. */
  const fitsWidth = async (what: string) => {
    const overflow = await checkNoHorizontalOverflow(page)
    assert.isTrue(overflow.ok, `${what} scrolls sideways (${overflow.scrollWidth} > ${overflow.innerWidth})`)
    assert.deepStrictEqual(await checkNoNestedInteractive(page), [], `${what} has nested interactive controls`)
    assert.deepStrictEqual(await checkInputFontSizes(page, 16), [], `${what} has input font-size < 16px`)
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
    const middle = (box: { y: number; height: number } | null) => (box?.y ?? 0) + (box?.height ?? 0) / 2
    assert.approximately(middle(await search.boundingBox()), middle(await page.locator(".gate-pick").boundingBox()), 2)
    // The gate shows in small type; the select itself keeps 16 px, so opening it does not zoom a phone in.
    assert.strictEqual(await pick.evaluate((select) => getComputedStyle(select).fontSize), "16px")
    // While the search has focus it grows over the gate and the hint, so a long find shows; the Edit FAB stays visible,
    // and pressing Tab from Search reaches Gate select and Hint cleanly (G3).
    const narrow = (await search.boundingBox())?.width ?? 0
    await search.focus()
    assert.isFalse(await page.locator(".gate-pick").isVisible())
    assert.isAtLeast((await search.boundingBox())?.width ?? 0, narrow + 100)
    assert.isTrue(await page.getByRole("button", { name: "Edit the policy" }).isVisible())
    await page.keyboard.press("Tab")
    assert.strictEqual(await page.evaluate(() => document.activeElement?.getAttribute("aria-label")), "Gate")
    assert.isTrue(await page.locator(".gate-pick").isVisible())
    await page.keyboard.press("Tab")
    assert.strictEqual(await page.evaluate(() => document.activeElement?.getAttribute("aria-label")), "About Policy")
    await page.keyboard.press("Escape")
    await pick.waitFor()
    // C506: a pick opens that gate's policy.
    assert.includeMembers(await pick.locator("option").allTextContents(), ["GitHub", "AWS", "Google Cloud", "Cloudflare", "Railway"])
    await fitsWidth("the gate select")
    await pick.selectOption("aws")
    await page.waitForURL(/\/policy\?gate=aws$/)
    assert.strictEqual(await page.getByRole("combobox", { name: "Gate" }).inputValue(), "aws")
    await page.getByRole("button", { name: "Edit the AWS policy" }).click()
    const json = await page.locator("textarea.policy-json").boundingBox()
    assert.isNotNull(json)
    assert.isAtMost((json?.x ?? Infinity) + (json?.width ?? 0), phone.width)
    await fitsWidth("the AWS policy editor")

    await mapAwsCredential(page, origin, vault)
    const id = await awsAsk(origin, awsAuthorizeCall("laptop-claude", "secretsmanager GetSecretValue"))
    await page.goto(`${origin}/approvals/${id}`)
    await page.getByRole("heading", { name: /secret\.read/ }).first().waitFor()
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

  it("the Google Cloud policy editor fits the phone", async () => {
    await page.goto(`${origin}/policy?gate=gcp`)
    await page.getByRole("button", { name: "Edit the Google Cloud policy" }).click()
    const json = await page.locator("textarea.policy-json").boundingBox()
    assert.isNotNull(json)
    assert.isAtMost((json?.x ?? Infinity) + (json?.width ?? 0), phone.width)
    await fitsWidth("the Google Cloud policy editor")
    assert.deepStrictEqual(errors, [])
  })

  it("a Gmail send names its hidden external recipient above Approve, and the internal domains are edited from the phone", async () => {
    holdAuthorize(origin, workspaceSendCall("laptop-claude"), held.signal)
    await page.goto(`${origin}/approvals`)
    await page.locator("a[href^='/approvals/apr_']", { hasText: /mail\.send/ }).first().click()
    await page.getByRole("heading", { name: /mail\.send/ }).first().waitFor()
    assert.isTrue(await page.getByRole("heading", { name: "mail.send to ana@example.com, external (+1 external)" }).isVisible())
    await onFirstScreen(page.getByText("Bcc eve@evil.example · external"), "a send's external recipient")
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
    await page.route("**/api/policy/review", (route) => route.abort("internetdisconnected"))
    await domains.getByRole("button", { name: "Add", exact: true }).click()
    await domains.getByText("scro did not answer. Check your connection, then try again.").waitFor()
    await page.unroute("**/api/policy/review")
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
    await page.getByRole("button", { name: "Edit the Google Workspace policy" }).click()
    const json = await page.locator("textarea.policy-json").boundingBox()
    assert.isAtMost((json?.x ?? Infinity) + (json?.width ?? 0), phone.width)
    await fitsWidth("the Google Workspace policy editor")
    assert.deepStrictEqual(errors, [])
  })

  it("an invitation shows its title, time and text, a file delete names the file, and a send to one address offers a grant", async () => {
    const open = async (call: object, action: string, heading: RegExp) => {
      holdAuthorize(origin, call, held.signal)
      await page.goto(`${origin}/approvals`)
      await page.locator("a[href^='/approvals/apr_']", { hasText: action, hasNotText: "eve@evil.example" }).first().click()
      await page.getByRole("heading", { name: heading }).first().waitFor()
    }
    await open(workspaceInviteCall("invite-agent"), "event.invite", /event\.invite/)
    await onFirstScreen(page.getByText("Guest bo@other.example · external"), "an invitation's external guest")
    await onFirstScreen(page.getByRole("button", { name: "Review and approve", exact: true }), "an invitation")
    assert.isTrue(await page.getByText("2027-01-12 09:00 UTC", { exact: true }).last().isVisible())
    assert.isTrue(await page.getByText("Please bring your numbers.").last().isVisible())
    await fitsWidth("an invitation")
    await checkTargets("an invitation")
    await shoot("googleworkspace-invitation-390x844.png")

    await open(workspaceDeleteCall("delete-agent"), "file.delete", /file\.delete/)
    await onFirstScreen(page.locator(".entity-chip", { hasText: "Budget 2027" }), "the name of the file to delete")
    await onFirstScreen(page.getByRole("button", { name: "Review and approve", exact: true }), "a file delete")
    await fitsWidth("a file delete")
    await checkTargets("a file delete")
    await shoot("googleworkspace-file-delete-390x844.png")

    await open(workspaceSendCall("grant-agent", []), "mail.send", /mail\.send to ana@example\.com/)
    await page.getByRole("group", { name: "For" }).getByRole("button", { name: "1 h", exact: true }).click()
    await fitsWidth("a send with a grant picked")
    await checkTargets("a send with a grant picked")
    await shoot("googleworkspace-send-grant-390x844.png")
    assert.deepStrictEqual(errors, [])
  })

  it("the Cloudflare policy editor and the five gate tabs fit the phone", async () => {
    await page.goto(`${origin}/policy?gate=cloudflare`)
    await page.getByRole("button", { name: "Edit the Cloudflare policy" }).click()
    const json = await page.locator("textarea.policy-json").boundingBox()
    assert.isNotNull(json)
    assert.isAtMost((json?.x ?? Infinity) + (json?.width ?? 0), phone.width)
    await fitsWidth("the Cloudflare policy editor")
    assert.deepStrictEqual(errors, [])
  })

  it("the Railway policy editor fits the phone", async () => {
    await page.goto(`${origin}/policy?gate=railway`)
    await page.getByRole("button", { name: "Edit the Railway policy" }).click()
    const json = await page.locator("textarea.policy-json").boundingBox()
    assert.isNotNull(json)
    assert.isAtMost((json?.x ?? Infinity) + (json?.width ?? 0), phone.width)
    await fitsWidth("the Railway policy editor")
    assert.deepStrictEqual(errors, [])
  })

  it("the Hetzner Cloud policy editor edits rules with a form, keeps raw JSON behind a disclosure, and shows review failures in the draft bar", async () => {
    await page.goto(`${origin}/policy?gate=hetzner`)
    await page.getByRole("button", { name: "Edit the Hetzner Cloud policy" }).click()
    await fitsWidth("the Hetzner policy rule form")
    await checkTargets("the Hetzner policy rule form")

    // Add a bltest-* rule via the form (no JSON required on a phone).
    await page.getByRole("button", { name: "Add rule" }).click()
    await page.getByLabel("Action").selectOption("server.delete")
    await page.getByLabel("Server name or prefix").fill("bltest-*")
    await page.getByLabel("Machine", { exact: true }).selectOption("specific")
    await page.getByLabel("Machine name", { exact: true }).fill("laptop-claude")
    await page.getByLabel("Mode").selectOption("allow")
    await page.locator(".hz-rule-actions").getByRole("button", { name: "Add rule" }).click()
    await page.getByText("server.delete on server bltest-*, machine laptop-claude").waitFor()
    await fitsWidth("the Hetzner policy rule form with added rule")
    await checkTargets("the Hetzner policy rule form with added rule")

    // Check 320px narrow width and dark color scheme on the form editor.
    await page.emulateMedia({ colorScheme: "dark" })
    await page.setViewportSize({ width: 320, height: 568 })
    await fitsWidth("the Hetzner policy rule form at 320px dark")
    await page.setViewportSize(phone)
    await page.emulateMedia({ colorScheme: "light" })

    // Edit the added rule.
    await page.getByRole("button", { name: /Edit rule allow server\.delete on server bltest-\*/ }).click()
    await page.getByLabel("Server name or prefix").fill("scro-ci")
    await page.getByLabel("Machine", { exact: true }).selectOption("every")
    await page.getByRole("button", { name: "Save rule" }).click()
    await page.getByText("server.delete on server scro-ci").waitFor()

    // Remove and Undo.
    await page.getByRole("button", { name: /Remove rule allow server\.delete on server scro-ci/ }).click()
    await page.getByRole("button", { name: "Undo" }).click()
    await page.getByText("server.delete on server scro-ci").waitFor()

    // Review changes from the form edit.
    const review = page.getByRole("button", { name: "Review changes" })
    await review.click()
    await page.getByText("server.delete on server scro-ci: ask → allow").waitFor()
    await page.getByRole("button", { name: "Back to the draft" }).click()

    // Open raw JSON secondary disclosure and verify failure UX stays in the draft bar.
    await page.getByText("Edit raw JSON").click()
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

    await page.route("**/api/policy/review", (route) => route.fulfill({ status: 409, json: { error: "The policy changed since this was made." } }))
    await failsInBar("The policy changed since you opened it.")
    await page.unroute("**/api/policy/review")
    await barFailure.getByRole("button", { name: "Reload" }).click()
    await barFailure.waitFor({ state: "detached" })
    assert.strictEqual(await json.inputValue(), text)

    await page.route("**/api/policy/review", (route) => route.abort("internetdisconnected"))
    await failsInBar("scro did not answer. Check your connection, then try again.")
    await page.unroute("**/api/policy/review")
    await json.press("End")
    await json.press("Space")
    await barFailure.waitFor({ state: "detached" })

    await json.fill("{")
    await review.click()
    await page.locator(".field-error").getByText("The draft is not JSON.").waitFor()
    assert.strictEqual(await invalid(), "true")
    assert.strictEqual(await barFailure.count(), 0)
    await page.getByRole("button", { name: "Discard draft" }).click()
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

  it("the header: the burger, the brand, the scro version and the copyright, and the bell in one row, the views as tabs under it (C228, C506)", async () => {
    await page.goto(`${origin}/approvals`)
    const version = page.locator(".app-version")
    await version.waitFor()
    assert.deepStrictEqual(await version.locator("span").allInnerTexts(), ["dev", "© 2026 David Sanchez"])
    const [brand, shown, nav] = await Promise.all([page.locator(".brand").boundingBox(), version.boundingBox(), page.locator(".nav").boundingBox()])
    if (brand === null || shown === null || nav === null) return assert.fail("the brand, the version or the nav has no box")
    assert.isAtLeast(shown.x, brand.x + brand.width)
    assert.isAtMost(shown.x + shown.width, phone.width)
    assert.isAtLeast(shown.y, brand.y)
    assert.isAtMost(shown.y + shown.height, brand.y + brand.height)
    assert.strictEqual(nav.y, brand.y + brand.height)
    const bell = page.getByRole("button", { name: /^Notifications/ })
    const ring = await bell.boundingBox()
    if (ring === null) return assert.fail("the bell has no box")
    assert.isAtLeast(ring.x, shown.x + shown.width)
    assert.isAtMost(ring.x + ring.width, phone.width)
    assert.isAtLeast(ring.y, brand.y)
    assert.isAtMost(ring.y + ring.height, brand.y + brand.height)
    const burger = page.getByRole("button", { name: "Menu" })
    const bars = await burger.boundingBox()
    if (bars === null) return assert.fail("the burger has no box")
    assert.isAtLeast(bars.x, 0)
    assert.isAtMost(bars.x + bars.width, brand.x)
    assert.isAtLeast(bars.y, brand.y)
    assert.isAtMost(bars.y + bars.height, brand.y + brand.height)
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
      const [link, count] = await Promise.all([views.first().boundingBox(), page.locator(".nav-count").boundingBox()])
      if (link === null || count === null) return assert.fail("the Now link or its count has no box")
      assert.isAtLeast(count.y, link.y)
      assert.isAtMost(count.x + count.width, link.x + link.width)
    }
    await fitsWidth("the header")
    // The menu opens at the left edge, the phone's full height, and fits its width.
    await burger.click()
    const menu = page.getByRole("dialog", { name: "Menu" })
    await menu.getByRole("link", { name: "Passkeys" }).waitFor()
    // The vault page opens from the menu too (C228), at the address the session read names.
    assert.strictEqual(await menu.getByRole("link", { name: "Vault page" }).getAttribute("href"), vaultOrigin)
    const panel = await menu.boundingBox()
    if (panel === null) return assert.fail("the menu has no box")
    assert.strictEqual(panel.x, 0)
    assert.isAtMost(panel.width, phone.width)
    assert.isAtMost(panel.y + panel.height, phone.height)
    await fitsWidth("the menu")
    await page.keyboard.press("Escape")
    await menu.waitFor({ state: "hidden" })
    // C506: Now's title is for a screen reader only, since its tab names it.
    const title = await page.getByRole("heading", { name: "Now", level: 1 }).boundingBox()
    assert.isAtMost(title?.height ?? 0, 1)
    // C506: Settings opens from the menu, omits primary nav tabs, and fits the phone; text sizes take at once,
    // Small keeps >= 16px inputs and 44px touch targets (G2), and Menu → Now returns to Now.
    await burger.click()
    assert.strictEqual(await menu.getByRole("link", { name: "Now" }).count(), 1)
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
    await burger.click()
    await menu.getByRole("link", { name: "Now" }).click()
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

  it("C273: a policy change that would let a denied request through lists the deny with Ask me again, and signs only once it is lifted", async () => {
    // Stop asking is for every agent, so another agent's same request drafts a version that lets the denied one through.
    const openLabelAsk = async (agentId: string) => {
      holdAuthorize(origin, authorizeCall(agentId, "POST", "https://api.github.com/repos/acme/widgets/labels", JSON.stringify({ name: "wanted" })), held.signal)
      await page.goto(`${origin}/approvals`)
      await page.locator("a[href^='/approvals/apr_']", { hasText: /label/ }).first().click()
      await page.getByRole("group", { name: "Allow" }).waitFor()
    }
    await openLabelAsk("laptop-claude")
    await page.getByText("Other ways to say no").click()
    await page.getByRole("button", { name: "Deny, and don't ask me again for 1 h" }).click()
    await page.getByRole("group", { name: "Deny, and don't ask again for 1 h?" }).getByRole("button", { name: "Deny" }).click()
    await page.locator(".decided-line", { hasText: /^Last denied: label\.manage / }).waitFor()

    await openLabelAsk("buildbox")
    await page.getByRole("group", { name: "For" }).getByRole("button", { name: "From now on", exact: true }).click()
    await page.getByRole("button", { name: "Review the policy change" }).click()
    const denies = page.locator(".diff-held")
    await denies.getByText("Held by your denies").waitFor()
    const sign = page.getByRole("button", { name: /^Sign version \d+ on the vault page$/ })
    assert.isTrue(await sign.isDisabled())
    await fitsWidth("a policy review a deny holds")
    await denies.getByRole("button", { name: /^Ask me again: laptop-claude: / }).click()
    await denies.getByText(/^Ended\. laptop-claude's next try asks you\.$/).waitFor()
    assert.isFalse(await sign.isDisabled())
    await page.getByRole("button", { name: "Back", exact: true }).click()
    await page.getByRole("group", { name: "Allow" }).waitFor()
    assert.deepStrictEqual(errors, [])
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
    await page.getByRole("button", { name: "Discard draft" }).click()

    // G20: view-switch cache check — revisiting Now and Policy via SPA tabs never flashes Loading.
    await page.goto(`${origin}/approvals`)
    await page.getByRole("navigation", { name: "Now sections" }).waitFor()
    await page.getByRole("navigation", { name: "Main" }).getByRole("link", { name: "Policy" }).click()
    await page.getByRole("button", { name: "Edit the policy" }).waitFor()
    await page.getByRole("navigation", { name: "Main" }).getByRole("link", { name: /^Now/ }).click()
    assert.strictEqual(await page.getByText("Loading…").count(), 0)
    await page.getByRole("navigation", { name: "Main" }).getByRole("link", { name: "Policy" }).click()
    assert.strictEqual(await page.getByText("Loading…").count(), 0)

    // Pattern A: workflow.rerun DoF switching, dynamic cap, locked From now on, count stepper, compact tooltip, 390px + 320px reflow.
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
      const base = githubApproval("apr_pattern_a_rerun", intent)
      const detail: ApprovalDetail = {
        ...base,
        options: {
          once: "This request only",
          forAWhile: {
            label: "Requests like this",
            widths: [
              { key: "exact", chip: "This workflow on #482", reach: "rerun CI Review started by pull_request_review on #482 of acme/widgets", stillAsks: ["reruns of runs on a tag"], cap: { minutes: 60, uses: 20 }, letThrough: null },
              { key: "anyWorkflow", chip: "Any workflow on #482", reach: "rerun any workflow on #482 of acme/widgets", stillAsks: ["reruns of runs on a tag"], cap: { minutes: 1440, uses: 20 }, letThrough: null },
              { key: "anyRef", chip: "This workflow on any branch", reach: "rerun CI Review started by pull_request_review on any branch of acme/widgets", stillAsks: ["reruns of runs on a tag"], cap: { minutes: 60, uses: 20 }, letThrough: null },
              { key: "wholeRepo", chip: "Any rerun", reach: "rerun any workflow in acme/widgets", stillAsks: ["reruns of runs on a tag"], cap: { minutes: 60, uses: 20 }, letThrough: null },
            ],
            durations: [60, 15],
            uses: 20,
            usesNoun: "uses",
            capReason: "Reruns can repeat side-effecting workflows.",
            rememberedPick: { key: "anyRef", minutes: 60, uses: 5, kind: "workflow.rerun:anyRef", signedAt: Date.now() - 86_400_000 },
            preselected: null,
          },
          stopAsking: {
            label: "Requests like this, from now on",
            reaches: [
              {
                reach: "repo",
                chip: "acme/widgets",
                sentence: "Changes your policy: every agent may rerun CI Review on any branch of acme/widgets until you change it back.",
                highImpact: true,
                machines: [
                  { reach: "thisMachine", chip: "Only build-runner", sentence: "Changes your policy: only build-runner may rerun CI Review on any branch of acme/widgets until you change it back." },
                  { reach: "everyMachine", chip: "Every machine", sentence: "Changes your policy: every agent may rerun CI Review on any branch of acme/widgets until you change it back." },
                ],
              },
            ],
          },
        },
      }
      const routePattern = /\/api\/approval\?id=apr_pattern_a_rerun$/
      await page.route(routePattern, (route) => route.fulfill({ json: detail }))
      try {
        await page.goto(`${origin}/approvals/apr_pattern_a_rerun`)
        await page.getByRole("group", { name: "Workflow" }).waitFor()
        // Always opens on Once even with a remembered pick.
        assert.strictEqual(await page.getByRole("group", { name: "For" }).getByRole("button", { name: "Once", exact: true }).getAttribute("aria-pressed"), "true")
        const rememberedBar = page.getByRole("region", { name: "Last pick" })
        await rememberedBar.waitFor()
        assert.include(await rememberedBar.innerText(), "5 uses")
        const rememberedShotsDir = process.env["SCRO_REMEMBERED_SHOTS_DIR"]
        if (rememberedShotsDir !== undefined && rememberedShotsDir !== "") {
          mkdirSync(rememberedShotsDir, { recursive: true })
          await page.emulateMedia({ colorScheme: "light" })
          await page.screenshot({ path: join(rememberedShotsDir, "last-pick-before-apply-390x844.png"), fullPage: true })
        }
        // Apply restores width, duration, and count.
        await rememberedBar.getByRole("button", { name: "Apply", exact: true }).click()
        assert.strictEqual(await page.getByRole("group", { name: "Workflow" }).getByRole("button", { name: "CI Review" }).getAttribute("aria-pressed"), "true")
        assert.strictEqual(await page.getByRole("group", { name: "Target" }).getByRole("button", { name: "Any branch" }).getAttribute("aria-pressed"), "true")
        assert.strictEqual(await page.getByRole("group", { name: "For" }).getByRole("button", { name: "1 h", exact: true }).getAttribute("aria-pressed"), "true")
        assert.strictEqual(await page.getByRole("group", { name: "Count" }).locator("output").innerText(), "5")
        assert.include((await page.locator(".sentence-kicker").innerText()).toLowerCase(), "up to 5 uses")
        if (rememberedShotsDir !== undefined && rememberedShotsDir !== "") {
          await page.screenshot({ path: join(rememberedShotsDir, "last-pick-after-apply-390x844.png"), fullPage: true })
        }
        // Reset back to Once so the width-switching checks below start from the default state.
        await page.getByRole("group", { name: "For" }).getByRole("button", { name: "Once", exact: true }).click()
        // Compact 24px visual tooltip trigger with >= 44px phone hit target (::after).
        const hintMetrics = await page.locator(".hint-button").first().evaluate((el) => {
          const rect = el.getBoundingClientRect()
          const after = getComputedStyle(el, "::after")
          return { w: rect.width, h: rect.height, aw: parseFloat(after.width), ah: parseFloat(after.height) }
        })
        assert.isAtMost(hintMetrics.w, 26, "compact tooltip visual width")
        assert.isAtMost(hintMetrics.h, 26, "compact tooltip visual height")
        assert.isAtLeast(hintMetrics.aw, 44, "tooltip touch hit width")
        assert.isAtLeast(hintMetrics.ah, 44, "tooltip touch hit height")
        // Switch Workflow -> Any workflow updates dynamic cap to 24 h.
        await page.getByRole("group", { name: "Workflow" }).getByRole("button", { name: /Any workflow/ }).click()
        await page.getByText("limit 24 h", { exact: true }).waitFor()
        // From now on is locked on ephemeral PR scope; clicking opens tooltip with quick switch.
        const lockedPolicy = page.getByRole("group", { name: "For" }).getByRole("button", { name: "From now on" })
        assert.strictEqual(await lockedPolicy.getAttribute("aria-disabled"), "true")
        await lockedPolicy.click({ force: true })
        await page.getByRole("button", { name: "Switch to any branch" }).click()
        await page.getByText("limit 1 h", { exact: true }).waitFor()
        // Count stepper updates live signed sentence (20 -> 15 in steps of 5).
        await page.getByRole("button", { name: "Decrease count" }).click()
        assert.include(await page.locator(".sentence-kicker").innerText(), "15 USES")
        // Now From now on is unlocked and enables machine reach toggle.
        assert.isNull(await lockedPolicy.getAttribute("aria-disabled"))
        await lockedPolicy.click()
        await page.getByRole("group", { name: "Which machines" }).waitFor()
        await fitsWidth("Pattern A workflow.rerun at 390px")
        await checkTargets("Pattern A workflow.rerun at 390px")
        await page.setViewportSize({ width: 320, height: 640 })
        await fitsWidth("Pattern A workflow.rerun at 320px")
        await page.setViewportSize(phone)
      } finally {
        await page.unroute(routePattern)
      }
    }

    // Pattern A AWS Bedrock composable scopes (#69 Part 2a): 390x844 layout, touch targets, axe WCAG 2.2 AA,
    // locked Operation chip when widened, Stop-asking honesty (zero "whole account"), and guardrail-only (no Model axis).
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
        credential: { id: "aws-main", account },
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
        credential: { id: "aws-main", account },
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
      const widthChips: Readonly<Record<string, string>> = {
        exact: "This target",
        exactAnyOp: "Any op",
        exactAnyRegion: "Any region",
        baseModel: "Base model",
        baseModelAnyRegion: "Base model, any region",
        anyModel: "Any model",
        anyModelAnyRegion: "Any model, any region",
      }
      const makeBedrockDetail = (id: string, intent: AwsIntent): ApprovalDetail => {
        const offer = awsGrantOffer(bPolicy, intent)
        const action = awsAskedAction(intent)
        const drafts = awsStopAskingDrafts(bPolicy, intent)
        const caps: Readonly<Record<string, { readonly minutes: number; readonly uses: number }>> = bedrockInvokeWidthCaps
        return {
          id,
          gate: "aws",
          agentId: intent.agentId,
          status: "pending",
          createdAt: Date.now(),
          waiting: false,
          deniedUntil: null,
          denyReason: null,
          expiredBy: null,
          blockedUntil: null,
          intent: Result.getOrThrow(canonicalJson(intent)),
          summary: awsIntentSummary(intent),
          targetChips: (() => {
            const action = awsAskedAction(intent)
            if (action === undefined) return []
            const chips: Array<{ readonly tone: "a" | "b" | "c"; readonly label: string; readonly text: string }> = []
            if (action.targets.model !== undefined) chips.push({ tone: "a", label: "Model", text: action.targets.model.name })
            else if (action.targets.guardrail !== undefined) chips.push({ tone: "a", label: "Guardrail", text: action.targets.guardrail.name })
            const region = action.targets.model?.region ?? action.targets.guardrail?.region ?? intent.request.signing?.region
            if (region !== undefined && region !== "") chips.push({ tone: "b", label: "Region", text: region })
            chips.push({ tone: "c", label: "Operation", text: intent.request.operation })
            return chips
          })(),
          view: awsPresenter.approval(intent),
          grantAction: offer?.action ?? null,
          grantCap: offer?.cap ?? null,
          grantWidths: offer?.choices.map((c) => c.width) ?? [],
          noGrant: null,
          options: offer === null || action === undefined ? null : {
            once: "This request only",
            forAWhile: {
              label: "Requests like this",
              widths: offer.choices.map((c) => ({
                key: c.width,
                chip: widthChips[c.width] ?? c.width,
                reach: `run ${c.label}`,
                stillAsks: [],
                ...(caps[c.width] === undefined ? {} : { cap: caps[c.width] }),
                tone: c.tone,
                letThrough: null,
              })),
              durations: [240, 15, 60, 480],
              uses: offer.cap.uses,
              usesNoun: "uses",
              capReason: "Synchronous Bedrock inference runs per request without modifying resources, so grants stay capped at 8 h and 50,000 uses (tighter when widened across models or regions).",
              preselected: null,
            },
            stopAsking: drafts.length === 0 ? null : {
              label: "Requests like this, from now on",
              reaches: drafts.map((d) => ({
                reach: d.reach,
                chip: awsRuleChip(d.rule),
                sentence: `Changes your policy: every agent, not only ${intent.agentId}, may ${awsRuleReach(d.rule)} until you change it back.`,
                highImpact: false,
                machines: [
                  { reach: "thisMachine" as const, chip: `Only ${intent.agentId}`, sentence: `Changes your policy: only ${intent.agentId} may ${awsRuleReach(d.rule)} until you change it back.` },
                  { reach: "everyMachine" as const, chip: "Every machine", sentence: `Changes your policy: every agent, not only ${intent.agentId}, may ${awsRuleReach(d.rule)} until you change it back.` },
                ],
              })),
            },
          },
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

      const modelDetail = makeBedrockDetail("apr_bedrock_model", makeModelIntent("global.amazon.ergo-1.0"))
      const guardrailDetail = makeBedrockDetail("apr_bedrock_guardrail", makeGuardrailIntent("gr-prod-1"))
      const s3Intent: AwsIntent = {
        version: 3,
        agentId: "laptop-claude",
        credential: { id: "aws-main", account },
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
      const s3Detail: ApprovalDetail = {
        ...modelDetail,
        id: "apr_aws_s3",
        intent: Result.getOrThrow(canonicalJson(s3Intent)),
        summary: awsIntentSummary(s3Intent),
        targetChips: [
          ...entityChipsFromAxes(awsScopeAxesForAction("object.put"), {
            bucket: "my-bucket",
            region: "us-east-1",
            operation: "PutObject",
          }),
        ],
        view: awsPresenter.approval(s3Intent),
        options: null,
        grantAction: "object.put",
        grantCap: { minutes: 60, uses: 50 },
        grantWidths: ["exact", "keyPrefix"],
      }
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
      const vertexOffer = gcpGrantOffer(vPolicy, vertexIntent)
      const vertexAction = gcpAskedAction(vertexIntent)
      const vertexDrafts = gcpStopAskingDrafts(vPolicy, vertexIntent)
      const vertexWidthChips: Readonly<Record<string, string>> = {
        exact: "This target",
        exactAnyOp: "Any method",
        exactAnyLocation: "Any location",
        anyModel: "Any model",
        anyModelAnyLocation: "Any model, any location",
      }
      const vertexCaps: Readonly<Record<string, { readonly minutes: number; readonly uses: number }>> = vertexInvokeWidthCaps
      const vertexDetail: ApprovalDetail = {
        id: "apr_gcp_vertex",
        gate: "gcp",
        agentId: vertexIntent.agentId,
        status: "pending",
        createdAt: Date.now(),
        waiting: false,
        deniedUntil: null,
        denyReason: null,
        expiredBy: null,
        blockedUntil: null,
        intent: Result.getOrThrow(canonicalJson(vertexIntent)),
        summary: gcpIntentSummary(vertexIntent),
        targetChips: [
          ...entityChipsFromAxes(gcpScopeAxesForAction("vertex.invoke", { hasModel: true }), {
            model: "google/gemini-2.5-flash",
            location: "us-central1",
            operation: vertexMethodShort("aiplatform.projects.locations.publishers.models.generateContent"),
          }),
        ],
        view: gcpPresenter.approval(vertexIntent),
        grantAction: vertexOffer?.action ?? null,
        grantCap: vertexOffer?.cap ?? null,
        grantWidths: vertexOffer?.choices.map((c) => c.width) ?? [],
        noGrant: null,
        options:
          vertexOffer === null || vertexAction === undefined
            ? null
            : {
                once: "This request only",
                forAWhile: {
                  label: "Requests like this",
                  widths: vertexOffer.choices.map((c) => ({
                    key: c.width,
                    chip: vertexWidthChips[c.width] ?? c.width,
                    reach: `run ${c.label}`,
                    stillAsks: [],
                    ...(vertexCaps[c.width] === undefined ? {} : { cap: vertexCaps[c.width] }),
                    tone: c.tone,
                    letThrough: null,
                  })),
                  durations: [240, 15, 60, 480],
                  uses: vertexOffer.cap.uses,
                  usesNoun: "uses",
                  capReason: "Vertex AI inference runs per request without modifying resources, so grants stay capped at 8 h and 50,000 uses (tighter when widened across models or locations).",
                  preselected: null,
                },
                stopAsking:
                  vertexDrafts.length === 0
                    ? null
                    : {
                        label: "Requests like this, from now on",
                        reaches: vertexDrafts.map((d) => ({
                          reach: d.reach,
                          chip: gcpRuleChip(d.rule),
                          sentence: `Changes your policy: every agent, not only ${vertexIntent.agentId}, may ${gcpRuleReach(d.rule)} until you change it back.`,
                          highImpact: false,
                          machines: [
                            {
                              reach: "thisMachine" as const,
                              chip: `Only ${vertexIntent.agentId}`,
                              sentence: `Changes your policy: only ${vertexIntent.agentId} may ${gcpRuleReach(d.rule)} until you change it back.`,
                            },
                            {
                              reach: "everyMachine" as const,
                              chip: "Every machine",
                              sentence: `Changes your policy: every agent, not only ${vertexIntent.agentId}, may ${gcpRuleReach(d.rule)} until you change it back.`,
                            },
                          ],
                        })),
                      },
                scopeAxes: [...gcpScopeAxesForAction("vertex.invoke", { hasModel: true })],
              },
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
      const cfAiOffer = cloudflareGrantOffer(cfPolicy, cfAiIntent)
      const cfAiAction = cloudflareAskedAction(cfAiIntent)
      const cfAiDrafts = cloudflareStopAskingDrafts(cfPolicy, cfAiIntent)
      const cfFamily = cloudflareModelFamily(`model/${cfModel}`)
      const cfAiCaps: Readonly<Record<string, { readonly minutes: number; readonly uses: number }>> = aiInvokeWidthCaps
      const cfAiDetail: ApprovalDetail = {
        id: "apr_cf_ai",
        gate: "cloudflare",
        agentId: cfAiIntent.agentId,
        status: "pending",
        createdAt: Date.now(),
        waiting: false,
        deniedUntil: null,
        denyReason: null,
        expiredBy: null,
        blockedUntil: null,
        intent: Result.getOrThrow(canonicalJson(cfAiIntent)),
        summary: cloudflareIntentSummary(cfAiIntent),
        targetChips: [
          ...entityChipsFromAxes(cloudflareScopeAxesForAction("ai.invoke", { hasModel: true }), {
            model: cfModel,
            operation: "scro:ai-chat-completions",
          }),
        ],
        view: cloudflarePresenter.approval(cfAiIntent),
        grantAction: cfAiOffer?.action ?? null,
        grantCap: cfAiOffer?.cap ?? null,
        grantWidths: cfAiOffer?.choices.map((c) => c.width) ?? [],
        noGrant: null,
        options:
          cfAiOffer === null || cfAiAction === undefined
            ? null
            : {
                once: "This request only",
                forAWhile: {
                  label: "Requests like this",
                  widths: cfAiOffer.choices.map((c) => ({
                    key: c.width,
                    chip:
                      c.width === "modelFamily" && cfFamily !== undefined
                        ? stripCloudflareModelPrefix(cfFamily)
                        : c.width === "anyModel"
                          ? "Any model"
                          : c.width === "anyOperation"
                            ? "Any operation"
                            : "This operation",
                    reach:
                      c.width === "exact"
                        ? `do ai.invoke (scro:ai-chat-completions) on model/${cfModel} in account ${cfAccount}`
                        : c.width === "anyOperation"
                          ? `do ai.invoke (any ai.invoke op) on model/${cfModel} in account ${cfAccount}`
                          : c.width === "modelFamily"
                            ? `do ai.invoke (any ai.invoke op) on ${cfFamily ?? `model/${cfModel}`} in account ${cfAccount}`
                            : `do ai.invoke (any ai.invoke op) on any model in account ${cfAccount}`,
                    stillAsks: [],
                    ...(cfAiCaps[c.width] === undefined ? {} : { cap: cfAiCaps[c.width] }),
                    ...(c.width === "modelFamily" || c.width === "anyModel" ? { tone: "warning" as const } : {}),
                    letThrough: null,
                  })),
                  durations: [240, 15, 60, 480],
                  uses: cfAiOffer.cap.uses,
                  usesNoun: "uses",
                  capReason: "Workers AI inference runs per request, capped at 8 h / 50,000 uses (4 h / 10,000 uses across any model).",
                  preselected: null,
                },
                stopAsking: {
                  label: "Requests like this, from now on",
                  reaches: cfAiDrafts.map((d) => ({
                    reach: d.reach,
                    chip:
                      d.reach === "anyModel"
                        ? "Any model"
                        : d.rule.resource !== undefined
                          ? stripCloudflareModelPrefix(d.rule.resource)
                          : "This model",
                    sentence: `Changes your policy: every agent may ${cloudflareRuleReach(d.rule)} until you change it back.`,
                    highImpact: false,
                    machines: [
                      {
                        reach: "thisMachine",
                        chip: `Only ${cfAiIntent.agentId}`,
                        sentence: `Changes your policy: only ${cfAiIntent.agentId} may ${cloudflareRuleReach(d.rule)} until you change it back.`,
                      },
                      {
                        reach: "everyMachine",
                        chip: "Every machine",
                        sentence: `Changes your policy: every agent may ${cloudflareRuleReach(d.rule)} until you change it back.`,
                      },
                    ],
                  })),
                },
                scopeAxes: [
                  resolveScopeAxis(cloudflareModelAxis, {
                    options: [
                      { id: "exact", label: cfModel, active: true },
                      ...(cfFamily === undefined ? [] : [{ id: "modelFamily", label: stripCloudflareModelPrefix(cfFamily), active: false }]),
                      { id: "any", label: "Any model", active: false },
                    ],
                  }),
                  resolveScopeAxis(cloudflareOperationAxis, {
                    options: [
                      { id: "exact", label: "scro:ai-chat-completions", active: true, widthKey: "exact" },
                      { id: "any", label: "Any ai.invoke op", active: false, widthKey: "anyOperation" },
                    ],
                  }),
                ],
              },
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
      const cfBrowserOffer = cloudflareGrantOffer(cfPolicy, cfBrowserIntent)
      const cfBrowserDrafts = cloudflareStopAskingDrafts(cfPolicy, cfBrowserIntent)
      const cfBrowserDetail: ApprovalDetail = {
        id: "apr_cf_browser",
        gate: "cloudflare",
        agentId: cfBrowserIntent.agentId,
        status: "pending",
        createdAt: Date.now(),
        waiting: false,
        deniedUntil: null,
        denyReason: null,
        expiredBy: null,
        blockedUntil: null,
        intent: Result.getOrThrow(canonicalJson(cfBrowserIntent)),
        summary: cloudflareIntentSummary(cfBrowserIntent),
        targetChips: [
          ...entityChipsFromAxes(cloudflareScopeAxesForAction("ai.invoke", { hasModel: false }), {
            operation: "brapi-post_Content",
          }),
        ],
        view: cloudflarePresenter.approval(cfBrowserIntent),
        grantAction: cfBrowserOffer?.action ?? null,
        grantCap: cfBrowserOffer?.cap ?? null,
        grantWidths: cfBrowserOffer?.choices.map((c) => c.width) ?? [],
        noGrant: null,
        options:
          cfBrowserOffer === null
            ? null
            : {
                once: "This request only",
                forAWhile: {
                  label: "Requests like this",
                  widths: cfBrowserOffer.choices.map((c) => ({
                    key: c.width,
                    chip: "This operation",
                    reach: `do ${c.label}`,
                    stillAsks: [],
                    letThrough: null,
                  })),
                  durations: [240, 15, 60, 480],
                  uses: cfBrowserOffer.cap.uses,
                  usesNoun: "uses",
                  preselected: null,
                },
                stopAsking: {
                  label: "Requests like this, from now on",
                  reaches: cfBrowserDrafts.map((d) => ({
                    reach: d.reach,
                    chip: "whole account",
                    sentence: `Changes your policy: every agent may ${cloudflareRuleReach(d.rule)} until you change it back.`,
                    highImpact: false,
                  })),
                },
                scopeAxes: [cloudflareOperationAxis],
              },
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
      const llmOrOffer = llmGrantOffer(llmAskPolicy, llmOrIntent)
      const llmOrAction = llmAskedAction(llmOrIntent)
      const llmOrDrafts = llmStopAskingDrafts(llmAskPolicy, llmOrIntent)
      const llmOrDetail: ApprovalDetail = {
        id: "apr_llm_invoke",
        gate: "llm",
        agentId: llmOrIntent.agentId,
        status: "pending",
        createdAt: Date.now(),
        waiting: false,
        deniedUntil: null,
        denyReason: null,
        expiredBy: null,
        blockedUntil: null,
        intent: Result.getOrThrow(canonicalJson(llmOrIntent)),
        summary: llmIntentSummary(llmOrIntent),
        targetChips: [
          ...entityChipsFromAxes(llmScopeAxes, {
            model: llmOrModel,
            provider: "openrouter",
            operation: "openrouter:chat.completions.create",
          }),
        ],
        view: llmPresenter.approval(llmOrIntent),
        grantAction: llmOrOffer?.action ?? null,
        grantCap: llmOrOffer?.cap ?? null,
        grantWidths: llmOrOffer?.choices.map((c) => c.width) ?? [],
        noGrant: null,
        options:
          llmOrOffer === null || llmOrAction === undefined
            ? null
            : {
                once: "This request only",
                forAWhile: {
                  label: "Requests like this",
                  widths: llmOrOffer.choices.map((c) => {
                    const cap = llmGrantCapFor(llmAskPolicy, "llm.invoke", c.width)
                    return {
                      key: c.width,
                      chip:
                        c.width === "modelFamily"
                          ? "anthropic/*"
                          : c.width === "anyModel"
                            ? "Any model"
                            : c.width === "anyOperation"
                              ? "Any llm.invoke op"
                              : "This operation",
                      reach:
                        c.width === "exact"
                          ? `do llm.invoke (openrouter:chat.completions.create) on ${llmOrModel} on openrouter`
                          : c.width === "anyOperation"
                            ? `do llm.invoke (any llm.invoke op) on ${llmOrModel} on openrouter`
                            : c.width === "modelFamily"
                              ? "do llm.invoke (any llm.invoke op) on anthropic/* on openrouter"
                              : "do llm.invoke (any llm.invoke op) on any model on openrouter",
                      stillAsks: [],
                      ...(cap === "none" ? {} : { cap }),
                      ...(c.width === "modelFamily" || c.width === "anyModel" ? { tone: "warning" as const } : {}),
                      letThrough: null,
                    }
                  }),
                  durations: [240, 15, 60, 480],
                  uses: llmOrOffer.cap.uses,
                  usesNoun: "uses",
                  capReason: llmActions["llm.invoke"].capReason ?? null,
                  preselected: null,
                },
                stopAsking: {
                  label: "Requests like this, from now on",
                  reaches: llmOrDrafts.map((d) => ({
                    reach: d.reach,
                    chip: d.reach === "anyModel" ? "Any model" : d.reach === "modelFamily" ? "anthropic/*" : llmOrModel,
                    sentence: `Changes your policy: every agent, not only laptop, may ${llmRuleReach(d.rule)} until you change it back.`,
                    highImpact: false,
                    machines: [
                      {
                        reach: "thisMachine" as const,
                        chip: "Only laptop",
                        sentence: `Changes your policy: only laptop may ${llmRuleReach(d.rule)} until you change it back.`,
                      },
                      {
                        reach: "everyMachine" as const,
                        chip: "Every machine",
                        sentence: `Changes your policy: every agent, not only laptop, may ${llmRuleReach(d.rule)} until you change it back.`,
                      },
                    ],
                  })),
                },
                scopeAxes: [
                  resolveScopeAxis(llmModelAxis, {
                    options: [
                      { id: "exact", label: llmOrModel, active: true },
                      { id: "modelFamily", label: "anthropic/*", active: false },
                      { id: "any", label: "Any model", active: false },
                    ],
                  }),
                  llmProviderAxis,
                  resolveScopeAxis(llmOperationAxis, {
                    options: [
                      { id: "exact", label: "openrouter:chat.completions.create", active: true, widthKey: "exact" },
                      { id: "any", label: "Any llm.invoke op", active: false, widthKey: "anyOperation" },
                    ],
                  }),
                ],
              },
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
      const llmToolDetail: ApprovalDetail = {
        id: "apr_llm_tool",
        gate: "llm",
        agentId: llmToolIntent.agentId,
        status: "pending",
        createdAt: Date.now(),
        waiting: false,
        deniedUntil: null,
        denyReason: null,
        expiredBy: null,
        blockedUntil: null,
        intent: Result.getOrThrow(canonicalJson(llmToolIntent)),
        summary: llmIntentSummary(llmToolIntent),
        targetChips: [
          ...entityChipsFromAxes(llmScopeAxes, {
            model: "claude-sonnet-4",
            provider: "anthropic",
            operation: "anthropic:messages.create",
          }),
        ],
        view: llmPresenter.approval(llmToolIntent),
        grantAction: "llm.tool_invoke",
        grantCap: { minutes: 60, uses: 20 },
        grantWidths: ["exact", "anyOperation"],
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
      const llmInvokeRoute = /\/api\/approval\?id=apr_llm_invoke$/
      const llmToolRoute = /\/api\/approval\?id=apr_llm_tool$/
      await page.route(modelRoute, (route) => route.fulfill({ json: modelDetail }))
      await page.route(guardrailRoute, (route) => route.fulfill({ json: guardrailDetail }))
      await page.route(s3Route, (route) => route.fulfill({ json: s3Detail }))
      await page.route(vertexRoute, (route) => route.fulfill({ json: vertexDetail }))
      await page.route(cfAiRoute, (route) => route.fulfill({ json: cfAiDetail }))
      await page.route(cfBrowserRoute, (route) => route.fulfill({ json: cfBrowserDetail }))
      await page.route(llmInvokeRoute, (route) => route.fulfill({ json: llmOrDetail }))
      await page.route(llmToolRoute, (route) => route.fulfill({ json: llmToolDetail }))
      try {
        await page.emulateMedia({ colorScheme: "light", reducedMotion: "reduce" })
        await page.setViewportSize(phone)
        await page.goto(`${origin}/approvals/apr_bedrock_model`)
        await page.getByRole("group", { name: "Model" }).waitFor()
        await page.getByRole("group", { name: "Region" }).waitFor()
        // Narrow exact timed grant
        await page.getByRole("group", { name: "For" }).getByRole("button", { name: "1 h", exact: true }).click()
        await page.getByRole("group", { name: "Operation" }).getByRole("button", { name: "Converse", exact: true }).waitFor()
        assert.include(await page.locator(".live-sentence").innerText(), "Converse")
        await fitsWidth("Bedrock narrow exact at 390px")
        await checkTargets("Bedrock narrow exact at 390px")
        await runAxe("Bedrock narrow exact light")
        await saveShot("01-bedrock-exact-light-390x844.png")

        // baseModel + anyRegion -> Operation visibly flips to locked "Any bedrock.invoke op"
        await page.getByRole("group", { name: "Model" }).getByRole("button", { name: "amazon.ergo-1.0", exact: true }).click()
        await page.getByRole("group", { name: "Region" }).getByRole("button", { name: "Any region" }).click()
        const lockedOp = page.getByRole("group", { name: "Operation" }).getByRole("button", { name: /Any bedrock\.invoke op/ })
        assert.strictEqual(await lockedOp.getAttribute("aria-disabled"), "true")
        assert.include(await page.locator(".live-sentence").innerText(), "any bedrock.invoke op")
        assert.include(await page.locator(".live-sentence").innerText(), "amazon.ergo-1.0 (any region prefix)")
        assert.include(await page.locator(".live-sentence").innerText(), "in any region")
        await fitsWidth("Bedrock baseModel+anyRegion at 390px")
        await checkTargets("Bedrock baseModel+anyRegion at 390px")
        await runAxe("Bedrock baseModel+anyRegion light")
        await saveShot("02-bedrock-basemodel-anyregion-light-390x844.png")

        await page.emulateMedia({ colorScheme: "dark", reducedMotion: "reduce" })
        await runAxe("Bedrock baseModel+anyRegion dark")
        await saveShot("02b-bedrock-basemodel-anyregion-dark-390x844.png")
        await page.emulateMedia({ colorScheme: "light", reducedMotion: "reduce" })

        // From now on preserves Model & Region axes, honest text, zero "whole account"
        await page.getByRole("group", { name: "For" }).getByRole("button", { name: "From now on", exact: true }).click()
        await page.getByRole("group", { name: "Which machines" }).waitFor()
        const bodyText = (await page.locator("main").innerText()).toLowerCase()
        assert.notInclude(bodyText, "whole account")
        // PR #80 polish: Stop-asking sentence does not repeat "until you change it back." right above the footer.
        const amberText = await page.locator(".sentence-panel.is-policy").innerText()
        assert.strictEqual((amberText.match(/until you change it back/gi) ?? []).length, 1, `expected single occurrence in amber card, got: ${amberText}`)
        assert.include(await page.locator(".live-sentence").innerText(), "amazon.ergo-1.0 (any region prefix)")
        assert.include(await page.locator(".live-sentence").innerText(), "in any region")
        assert.strictEqual(
          await page.getByRole("group", { name: "Model" }).getByRole("button", { name: "amazon.ergo-1.0", exact: true }).getAttribute("aria-pressed"),
          "true",
        )
        assert.strictEqual(
          await page.getByRole("group", { name: "Region" }).getByRole("button", { name: "Any region" }).getAttribute("aria-pressed"),
          "true",
        )
        await fitsWidth("Bedrock From now on at 390px")
        await checkTargets("Bedrock From now on at 390px")
        await runAxe("Bedrock From now on light")
        await saveShot("03-bedrock-stop-asking-light-390x844.png")

        // Guardrail-only ApplyGuardrail omits Model axis completely
        await page.goto(`${origin}/approvals/apr_bedrock_guardrail`)
        await page.getByRole("group", { name: "Region" }).waitFor()
        assert.strictEqual(await page.getByRole("group", { name: "Model" }).count(), 0)
        await page.getByRole("group", { name: "For" }).getByRole("button", { name: "1 h", exact: true }).click()
        assert.include(await page.locator(".live-sentence").innerText(), "guardrail gr-prod-1")
        await fitsWidth("Bedrock guardrail-only at 390px")
        await checkTargets("Bedrock guardrail-only at 390px")
        await runAxe("Bedrock guardrail-only light")
        await saveShot("04-bedrock-guardrail-only-light-390x844.png")

        // Verify entity-colored target chips on Now -> Waiting rows fit cleanly at 390px without overflow.
        const waitingRoute = /\/api\/waiting$/
        await page.route(waitingRoute, async (route) => {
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
          await page.unroute(waitingRoute)
        }

        // GCP vertex.invoke composable scopes (#69 Part 2b) at 390x844
        await page.goto(`${origin}/approvals/apr_gcp_vertex`)
        await page.getByRole("group", { name: "Model" }).waitFor()
        await page.getByRole("group", { name: "Location" }).waitFor()
        await page.getByRole("group", { name: "For" }).getByRole("button", { name: "1 h", exact: true }).click()
        assert.include(await page.locator(".live-sentence").innerText(), "generateContent")
        await fitsWidth("GCP vertex.invoke exact at 390px")
        await checkTargets("GCP vertex.invoke exact at 390px")
        await runAxe("GCP vertex.invoke exact light")
        await saveShot("06-gcp-vertex-exact-light-390x844.png")

        await page.getByRole("group", { name: "Model" }).getByRole("button", { name: "Any model" }).click()
        await page.getByRole("group", { name: "Location" }).getByRole("button", { name: "Any location" }).click()
        const lockedMethod = page.getByRole("group", { name: "Operation" }).getByRole("button", { name: /Any vertex\.invoke method/ })
        assert.strictEqual(await lockedMethod.getAttribute("aria-disabled"), "true")
        assert.include(await page.locator(".live-sentence").innerText(), "any vertex.invoke method")
        assert.include(await page.locator(".live-sentence").innerText(), "any model")
        assert.include(await page.locator(".live-sentence").innerText(), "in any location")
        await fitsWidth("GCP vertex.invoke anyModel+anyLocation at 390px")
        await checkTargets("GCP vertex.invoke anyModel+anyLocation at 390px")
        await runAxe("GCP vertex.invoke anyModel+anyLocation light")
        await saveShot("07-gcp-vertex-anymodel-anyloc-light-390x844.png")

        await page.getByRole("group", { name: "For" }).getByRole("button", { name: "From now on", exact: true }).click()
        await page.getByRole("group", { name: "Which machines" }).waitFor()
        const gcpBody = (await page.locator("main").innerText()).toLowerCase()
        assert.notInclude(gcpBody, "whole project")
        assert.notInclude(gcpBody, "whole account")
        await fitsWidth("GCP vertex.invoke From now on at 390px")
        await checkTargets("GCP vertex.invoke From now on at 390px")
        await runAxe("GCP vertex.invoke From now on light")
        await saveShot("08-gcp-vertex-stop-asking-light-390x844.png")

        // AWS S3 object.put on shared ScopeAxis target chips at 390x844
        await page.goto(`${origin}/approvals/apr_aws_s3`)
        await page.locator(".entity-chips").first().waitFor()
        assert.include(await page.locator(".entity-chips").first().innerText(), "my-bucket")
        await fitsWidth("AWS S3 target chips at 390px")
        await runAxe("AWS S3 target chips light")
        await saveShot("09-aws-s3-target-chips-light-390x844.png")

        // Cloudflare Workers AI composable scopes (#84) at 390x844
        await page.goto(`${origin}/approvals/apr_cf_ai`)
        await page.getByRole("group", { name: "Model" }).waitFor()
        assert.include(await page.locator(".entity-chips").first().innerText(), cfModel)
        assert.notInclude(await page.locator(".entity-chips").first().innerText(), `model/${cfModel}`)
        await page.getByRole("group", { name: "For" }).getByRole("button", { name: "1 h", exact: true }).click()
        assert.include(await page.locator(".live-sentence").innerText(), "scro:ai-chat-completions")
        await fitsWidth("Cloudflare ai.invoke exact at 390px")
        await checkTargets("Cloudflare ai.invoke exact at 390px")
        await runAxe("Cloudflare ai.invoke exact light")
        await saveShot("10-cloudflare-ai-exact-light-390x844.png")

        await page.getByRole("group", { name: "Model" }).getByRole("button", { name: "@cf/meta/*", exact: true }).click()
        const cfLockedOp = page.getByRole("group", { name: "Operation" }).getByRole("button", { name: /Any ai\.invoke op/ })
        assert.strictEqual(await cfLockedOp.getAttribute("aria-disabled"), "true")
        assert.include(await page.locator(".live-sentence").innerText(), "any ai.invoke op")
        assert.include(await page.locator(".live-sentence").innerText(), "@cf/meta/*")
        assert.notInclude(await page.locator(".live-sentence").innerText(), "any region prefix")
        await fitsWidth("Cloudflare ai.invoke modelFamily at 390px")
        await checkTargets("Cloudflare ai.invoke modelFamily at 390px")
        await runAxe("Cloudflare ai.invoke modelFamily light")
        await saveShot("11-cloudflare-ai-family-light-390x844.png")

        await page.getByRole("group", { name: "Model" }).getByRole("button", { name: "Any model", exact: true }).click()
        assert.strictEqual(await cfLockedOp.getAttribute("aria-disabled"), "true")
        assert.include(await page.locator(".live-sentence").innerText(), "any ai.invoke op")
        assert.include(await page.locator(".live-sentence").innerText(), "any model")
        await fitsWidth("Cloudflare ai.invoke anyModel at 390px")
        await checkTargets("Cloudflare ai.invoke anyModel at 390px")
        await runAxe("Cloudflare ai.invoke anyModel light")
        await saveShot("12-cloudflare-ai-anymodel-light-390x844.png")

        await page.getByRole("group", { name: "For" }).getByRole("button", { name: "From now on", exact: true }).click()
        await page.getByRole("group", { name: "Which machines" }).waitFor()
        const cfBody = (await page.locator("main").innerText()).toLowerCase()
        assert.notInclude(cfBody, "whole account")
        await fitsWidth("Cloudflare ai.invoke From now on at 390px")
        await checkTargets("Cloudflare ai.invoke From now on at 390px")
        await runAxe("Cloudflare ai.invoke From now on light")
        await saveShot("13-cloudflare-ai-stop-asking-light-390x844.png")

        // Non-model Cloudflare /browser-rendering/* omits Model axis completely at 390x844.
        await page.goto(`${origin}/approvals/apr_cf_browser`)
        await page.getByRole("group", { name: "For" }).waitFor()
        assert.strictEqual(await page.getByRole("group", { name: "Model" }).count(), 0)
        assert.include(await page.locator(".entity-chips").first().innerText(), "brapi-post_Content")
        await fitsWidth("Cloudflare browser-rendering at 390px")
        await checkTargets("Cloudflare browser-rendering at 390px")
        await runAxe("Cloudflare browser-rendering light")
        await saveShot("14-cloudflare-browser-no-model-light-390x844.png")

        // Direct LLM gate (#86 Slice 1) Policy panel, llm.invoke composable scopes, and additive llm.tool_invoke at 390x844.
        await page.goto(`${origin}/policy?gate=llm`)
        await page.getByText("Default on Direct LLM").waitFor()
        assert.include(await page.locator("main").innerText(), "llm.invoke")
        await fitsWidth("Direct LLM policy panel at 390px")
        await checkTargets("Direct LLM policy panel at 390px")
        await runAxe("Direct LLM policy panel light")
        await saveShot("15-llm-policy-light-390x844.png")

        await page.goto(`${origin}/approvals/apr_llm_invoke`)
        await page.getByRole("group", { name: "Model" }).waitFor()
        assert.include(await page.locator(".entity-chips").first().innerText(), llmOrModel)
        await page.getByRole("group", { name: "For" }).getByRole("button", { name: "1 h", exact: true }).click()
        await fitsWidth("Direct LLM invoke exact at 390px")
        await checkTargets("Direct LLM invoke exact at 390px")
        await runAxe("Direct LLM invoke exact light")
        await saveShot("16-llm-invoke-openrouter-light-390x844.png")

        await page.getByRole("group", { name: "Model" }).getByRole("button", { name: "anthropic/*", exact: true }).click()
        const llmLockedOp = page.getByRole("group", { name: "Operation" }).getByRole("button", { name: /Any llm\.invoke op/ })
        assert.strictEqual(await llmLockedOp.getAttribute("aria-disabled"), "true")
        assert.include(await page.locator(".live-sentence").innerText(), "any llm.invoke op")
        assert.include(await page.locator(".live-sentence").innerText(), "anthropic/*")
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
        await page.unroute(modelRoute)
        await page.unroute(guardrailRoute)
        await page.unroute(s3Route)
        await page.unroute(vertexRoute)
        await page.unroute(cfAiRoute)
        await page.unroute(cfBrowserRoute)
        await page.unroute(llmInvokeRoute)
        await page.unroute(llmToolRoute)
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
      await page.route(pgApprovalRoute, (route) => route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify(pgDetail) }))
      await page.route(pgExecRoute, (route) =>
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
        await page.unroute(pgApprovalRoute)
        await page.unroute(pgExecRoute)
      }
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
