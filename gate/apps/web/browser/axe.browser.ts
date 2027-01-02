/**
 * axe (WCAG 2.0, 2.1 and 2.2, A and AA) on every page of the built web app, at
 * phone (390×844) and laptop (1280×800) size, light and dark, through the whole
 * flow, with the vault page's half of each tap played from Node (`app.ts`). Each case walks part of the flow and
 * fails on any axe violation, CSP violation or page error in its states.
 * `bun run browser` builds the app and runs this file.
 */
import type { ChildProcess } from "node:child_process"
import { mkdtempSync, rmSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import axe from "axe-core"
import { Schema } from "effect"
import { type Browser, chromium, type Page } from "playwright-core"
import { afterAll, assert, beforeAll, describe, inject, it } from "vitest"
import {
  checkDecisionScreen,
  checkHints,
  checkInputFontSizes,
  checkNoHorizontalOverflow,
  checkNoNestedInteractive,
  checkThemeColorMatchesTopEdge,
} from "../../../../scripts/browser-a11y-checks.mjs"
import {
  agentCall,
  authorizeCall,
  awsAccount,
  closeSheet,
  openSheet,
  awsAsk,
  awsAuthorizeCall,
  cloudflareAccount,
  freePort,
  gitPushCall,
  holdAuthorize,
  proxyTime,
  secret,
  serveVault,
  startServer,
  stopServer,
  recordFlowMoves,
  seedFreeze,
  variableValue,
  type VaultPlayer,
  workspaceSendCall,
  vaultOrigin,
} from "./app"
import { denyOpen, pickWord, says, word } from "./ask"
import { withRoute } from "./route"

const viewports = { phone: { width: 390, height: 844 }, laptop: { width: 1280, height: 800 } }
const themes = ["light", "dark"] as const
const wcag = ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"]

const AxeResults = Schema.Struct({
  violations: Schema.Array(
    Schema.Struct({
      id: Schema.String,
      help: Schema.String,
      nodes: Schema.Array(Schema.Struct({ target: Schema.Array(Schema.Unknown), failureSummary: Schema.optional(Schema.String) })),
    }),
  ),
})
const decodeResults = Schema.decodeUnknownSync(AxeResults)
const DraftReply = Schema.Struct({ draftId: Schema.String })
const PolicyJson = Schema.Struct({ version: Schema.NullOr(Schema.Int), policy: Schema.Record(Schema.String, Schema.Unknown) })
const AwsPolicyJson = Schema.decodeUnknownSync(
  Schema.fromJsonString(Schema.Struct({ rules: Schema.Array(Schema.Unknown), grantCaps: Schema.Array(Schema.Unknown) })),
)

describe("axe on every page", () => {
  const scratch = mkdtempSync(join(tmpdir(), "scro-axe-"))
  const held = new AbortController()
  const problems: Array<string> = []
  let server: ChildProcess | undefined
  let browser: Browser | undefined
  let page: Page
  let origin = ""
  let vault: VaultPlayer

  /** Runs axe on the page as it stands at each size and theme; records what it finds. */
  const audit = async (state: string, asks = false) => {
    await page.waitForLoadState("load")
    await page.evaluate(() => new Promise((resolve) => requestAnimationFrame(() => requestAnimationFrame(resolve))))
    // No hover state from the last click.
    await page.mouse.move(0, 0)
    const nested = await checkNoNestedInteractive(page)
    if (nested.length > 0) problems.push(`nested interactive on ${state}: ${JSON.stringify(nested)}`)
    for (const [size, viewport] of Object.entries(viewports)) {
      await page.setViewportSize(viewport)
      if (size === "phone") {
        const overflow = await checkNoHorizontalOverflow(page)
        if (!overflow.ok) problems.push(`horizontal overflow on ${state}, ${size}: ${overflow.scrollWidth} > ${overflow.innerWidth}`)
        const smallInputs = await checkInputFontSizes(page, 16)
        if (smallInputs.length > 0) problems.push(`input < 16px on ${state}, ${size}: ${JSON.stringify(smallInputs)}`)
      }
      for (const theme of themes) {
        // Reduced motion turns off the buttons' color transitions: axe reads a
        // color mid-transition and reports contrast no settled page has.
        await page.emulateMedia({ colorScheme: theme, reducedMotion: "reduce" })
        const themeEdge = await checkThemeColorMatchesTopEdge(page, theme)
        if (!themeEdge.ok) problems.push(`theme-color mismatch on ${state}, ${size}, ${theme}: ${JSON.stringify(themeEdge)}`)
        if (asks && (await page.locator(".ask .ask-foot").count()) !== 1) problems.push(`no approval screen on ${state}, ${size}, ${theme}`)
        for (const wrong of await checkDecisionScreen(page)) problems.push(`${state}, ${size}, ${theme}: ${wrong}`)
        // Evaluated through the DevTools protocol, which the CSP does not block, as a script tag would be.
        if (!(await page.evaluate(() => "axe" in window))) {
          await page.evaluate(axe.source)
        }
        // Dark mode only alters CSS color tokens, so full WCAG runs on light and color-contrast runs on dark;
        // heading-order is viewport- and theme-independent so it runs once per state.
        const results = decodeResults(
          theme === "light"
            ? await page.evaluate(`axe.run(document, { runOnly: { type: "tag", values: ${JSON.stringify(wcag)} } })`)
            : await page.evaluate(`axe.run(document, { runOnly: { type: "rule", values: ["color-contrast"] } })`),
        )
        const headingViolations =
          size === "phone" && theme === "light"
            ? decodeResults(
                await page.evaluate(`axe.run(document, { runOnly: { type: "rule", values: ["heading-order"] } })`),
              ).violations
            : []
        for (const v of [...results.violations, ...headingViolations]) {
          const nodes = v.nodes.map((n) => `${n.target.join(" ")}: ${n.failureSummary ?? ""}`.replaceAll("\n", " "))
          problems.push(`axe ${v.id} on ${state}, ${size}, ${theme}: ${v.help}\n  ${nodes.join("\n  ")}`)
        }
      }
    }
    const cramped = await page
      .locator("li.list-row")
      .evaluateAll((rows) => rows.filter((row) => getComputedStyle(row).borderLeftWidth !== "0px" && parseFloat(getComputedStyle(row).paddingTop) < 8).map((row) => row.textContent))
    if (cramped.length > 0) problems.push(`cards with no space above their text on ${state}: ${JSON.stringify(cramped)}`)
    for (const viewport of [{ width: 320, height: 568 }, viewports.laptop, viewports.phone]) {
      await page.setViewportSize(viewport)
      problems.push(...(await checkHints(page)).map((problem) => `${problem}, on ${state}, ${viewport.width}px`))
    }
    await page.emulateMedia({ colorScheme: "light", reducedMotion: "reduce" })
  }

  /** Audits a state that asks for a decision; one with no approval screen for `checkDecisionScreen` to read is a problem. */
  const auditAsk = (state: string) => audit(state, true)

  /** The problems found since the last call. */
  const found = () => problems.splice(0)
  const button = (name: string | RegExp) => page.getByRole("button", { name, exact: typeof name === "string" }).first()
  const goto = async (path: string, heading?: string) => {
    await page.goto(`${origin}${path}`)
    if (heading !== undefined) await page.getByRole("heading", { name: heading }).first().waitFor()
  }

  beforeAll(async () => {
    const port = await freePort()
    origin = `http://localhost:${port}`
    const started = await startServer(port, join(scratch, "scro.db"))
    server = started.server
    vault = started.vault
    browser = await chromium.launch()
    const context = await browser.newContext({ viewport: viewports.phone })
    await recordFlowMoves(context, inject("flowMoves"))
    page = await context.newPage()
    page.on("pageerror", (error) => problems.push(`page error at ${page.url()}: ${error.message}`))
    page.on("console", (m) => /Content Security Policy|Refused to|ui flow /i.test(m.text()) && problems.push(`${page.url()}: ${m.text()}`))
    await serveVault(context)
  })

  afterAll(async () => {
    held.abort()
    await browser?.close()
    if (server !== undefined) await stopServer(server)
    rmSync(scratch, { recursive: true, force: true })
  })

  it("sign in and onboarding", async () => {
    await goto("/")
    await page.getByRole("link", { name: "Sign in with a passkey" }).waitFor()
    await audit("overview, signed out")
    // The server renders the sign-in button disabled: before the page hydrates, a tap on it did nothing.
    const served = await (await fetch(`${origin}/login`)).text()
    assert.match(served, /<button[^>]*\sdisabled=""[^>]*>(?:(?!<\/button>)[\s\S])*Sign in on the vault page<\/button>/)
    await goto("/login", "Sign in to scro")
    await audit("sign in")
    await button("Sign in on the vault page").click()
    await vault.complete(page, "/")
    // While no policy version is signed, the sign-in lands on onboarding.
    await page.waitForURL((url) => url.origin === origin && url.pathname === "/onboarding")
    await page.getByLabel("GitHub users or orgs").waitFor()
    await audit("onboarding")
    // C130: a hint opens on hover and on focus, and Escape closes it; axe reads one pinned open by a click.
    const ownersHint = button("What listing an owner does")
    const ownersText = page.locator(".hint-body", { hasText: "On any other owner's repo" })
    await ownersHint.hover()
    await ownersText.waitFor()
    await page.mouse.move(0, 0)
    await ownersText.waitFor({ state: "hidden" })
    await ownersHint.focus()
    await ownersText.waitFor()
    await page.keyboard.press("Escape")
    await ownersText.waitFor({ state: "hidden" })
    await ownersHint.click()
    await audit("onboarding, a hint open")
    await page.keyboard.press("Escape")
    await ownersText.waitFor({ state: "hidden" })
    await page.getByLabel("GitHub users or orgs").fill("octo, acme")
    // B6: no id scro knows names either owner, so both fields start empty; C149: each id shows its label.
    await page.getByText("Ids scro knows: github-main (octo bot).").first().waitFor()
    await audit("onboarding, ids to fill")
    await page.getByLabel("Credential id of octo's token").fill("github-octo")
    await page.getByLabel("Credential id of acme's token").fill("github-acme")
    await page.getByText("I read what scro cannot see").click()
    await page.locator("details.fold summary").first().click()
    await audit("onboarding, owners and tokens")
    await button("Review the first version").click()
    await button("Sign on the vault page").waitFor()
    await audit("onboarding, review")
    // The vault page in a sheet: the page stays, reads the policy itself, and once version 1 is in force goes on to
    // the overview (ui-states §4.5).
    const drafted = page.waitForResponse((r) => new URL(r.url()).pathname === "/api/policy/drafts")
    await openSheet(page, () => button("Sign on the vault page").click())
    const { draftId } = Schema.decodeUnknownSync(DraftReply)(await (await drafted).json())
    // C218: the hand-off shows once the page is back in view.
    assert.strictEqual(await page.getByText("Sign on the vault page, then close it. This page updates itself.").count(), 0)
    await closeSheet(page)
    await page.getByText("Sign on the vault page, then close it. This page updates itself.").waitFor()
    await button("Open the vault page again").waitFor()
    await audit("onboarding, handed off")
    await vault.play(`#policy=${draftId}`)
    await page.waitForURL((url) => url.origin === origin && url.pathname === "/", { timeout: 10_000 })
    assert.deepStrictEqual(found(), [])
  })

  it("policy: view, draft and review", async () => {
    await goto("/policy")
    await button("Edit the policy").waitFor()
    await audit("policy")
    // C239: each sub-tab shows its part of the policy, its name in the URL.
    const policyTabs = page.getByRole("navigation", { name: "Policy sections" })
    for (const [name, section] of [
      ["Labels", "labels"],
      ["Chatops", "chatops"],
      ["Grant caps", "caps"],
      ["Owners", "owners"],
    ] as const) {
      await policyTabs.getByRole("link", { name }).click()
      await page.waitForURL((url) => url.searchParams.get("section") === section)
      assert.strictEqual(await policyTabs.getByRole("link", { name }).getAttribute("aria-current"), "page")
      await audit(`policy, ${name}`)
    }
    await button("About Listed owners").click()
    await audit("policy, a hint open")
    await page.keyboard.press("Escape")
    // C241: a search shows every tab's matches at once; each tab says how many, and one with none is dimmed.
    await page.locator(".policy-filter input").fill("merge")
    await policyTabs.locator(".subtab-count").first().waitFor()
    assert.strictEqual(await policyTabs.locator("[aria-current=page]").count(), 0)
    assert.strictEqual(await policyTabs.getByRole("link", { name: /^Owners/ }).getAttribute("aria-disabled"), "true")
    await audit("policy, a search")
    await page.locator(".policy-filter input").fill("")
    // The pencil FAB opens the draft on the same tabs; a dot marks the tab whose part the draft changes.
    await button("Edit the policy").click()
    await page.locator(".policy-filter input").fill("tag")
    const mode = page.locator("select[aria-label^='Mode for ']:visible").first()
    await mode.selectOption((await mode.inputValue()) === "deny" ? "ask" : "deny")
    // C510: a rule's mode pill shows the mode it picks, its trash can beside it at the row's right end.
    const rule = page.locator(".rule-list li", { has: page.locator("select[aria-label^='Mode for ']:visible") }).first()
    assert.strictEqual(await rule.locator(".mode-pick > span").textContent(), await rule.locator("select").inputValue())
    const trashButton = rule.getByRole("button", { name: /^Remove rule / })
    const [row, trash] = await Promise.all([rule.boundingBox(), trashButton.boundingBox()])
    assert.isAtMost((row?.x ?? 0) + (row?.width ?? 0) - ((trash?.x ?? 0) + (trash?.width ?? 0)), 8)
    // Reversible delete (O3-a): tapping Trash stages inline "Removed — Undo", and Undo restores the row.
    await trashButton.click()
    const undoRow = page.locator(".rule-list .rule-undo", { hasText: "Removed" }).first()
    await undoRow.waitFor()
    await undoRow.getByRole("button", { name: "Undo" }).click()
    await rule.locator("select[aria-label^='Mode for ']:visible").waitFor()
    await page.locator(".policy-filter input").fill("")
    await policyTabs.getByRole("link", { name: /^Actions\W+changed$/ }).waitFor()
    await audit("policy, draft")
    await button("Review & sign").click()
    await button("Back to the draft").waitFor()
    await audit("policy, review")
    await button("Back to the draft").click()
    // C36: a loosening that allows workflow.rerun shows its loophole warning in the review.
    await page.locator(".policy-filter input").fill("rerun")
    await page.locator("select[aria-label^='Mode for ']:visible").first().selectOption("allow")
    await button("Review & sign").click()
    await page.locator(".diff-loosening .loophole").first().waitFor()
    await audit("policy, review with a loophole warning")
    await button("Back to the draft").click()
    await button("Discard").click()
    assert.deepStrictEqual(found(), [])
  })

  it("proposals: list, proposal and reject", async () => {
    const created = Schema.decodeUnknownSync(Schema.Struct({ id: Schema.String }))(
      await agentCall(origin, "laptop", "POST", "/v1/agent/proposals", {
        edits: [{ _tag: "AddGateLabel", label: "deploy-*" }],
        reason: "Ask before any deploy-* label goes on a PR in acme/web.",
      }),
    )
    await goto("/proposals", "Proposals")
    await audit("proposals")
    await goto(`/proposals/${created.id}`)
    await button("Reject").waitFor()
    await audit("proposal")
    // F13: the edit changes nothing in effect, so the primary action closes it with no tap; signing waits in a fold.
    await page.getByText("Sign it anyway").waitFor()
    assert.strictEqual(await button("Sign on the vault page to apply").isVisible(), false)
    await button("Reject").click()
    await audit("proposal, reject")
    await button("Close: no change in effect").click()
    await page.getByText("rejected", { exact: true }).waitFor()
    assert.strictEqual(await page.getByRole("button", { name: "Close: no change in effect" }).count(), 0)
    assert.deepStrictEqual(found(), [])
  })

  it("approvals: queue, deny reason, approved with a grant, machine blocked and lifted", async () => {
    const labelCreate = JSON.stringify({ name: "release", description: "", color: "ff0000" })
    await holdAuthorize(origin, authorizeCall("laptop", "POST", "https://api.github.com/repos/octo/web/labels", labelCreate), held.signal)
    const labelEdit = JSON.stringify({ color: "00ff00" })
    await holdAuthorize(origin, authorizeCall("ci-runner", "PATCH", "https://api.github.com/repos/acme/api/labels/bug", labelEdit), held.signal)
    await goto("/approvals", "Now")
    await page.locator("a[href^='/approvals/apr_']").nth(1).waitFor()
    const vaultLock = page.getByRole("link", { name: "open the vault page to lock the vault" })
    assert.strictEqual(await vaultLock.getAttribute("href"), "https://vault.test")
    await audit("now")

    // The bell's dialog takes focus, turns notifications on from there, and gives focus back to the bell on Escape.
    const bell = page.getByRole("button", { name: /^Notifications/ })
    await bell.click()
    const dialog = page.getByRole("dialog", { name: "Notifications" })
    await dialog.getByRole("button", { name: "Turn on" }).waitFor()
    assert.isTrue(await dialog.evaluate((d) => d.contains(document.activeElement)))
    await audit("approvals, notifications")
    // The headless shell refuses notification permission, so turning on ends in the blocked error.
    await dialog.getByRole("button", { name: "Turn on" }).click()
    await dialog.getByRole("alert").getByText("Notifications are blocked for this site.").waitFor()
    await audit("approvals, notifications blocked")
    await page.keyboard.press("Escape")
    await dialog.waitFor({ state: "hidden" })
    assert.isTrue(await bell.evaluate((b) => b === document.activeElement))

    await page.locator("a[href^='/approvals/apr_']").first().click()
    await button("Review and approve").waitFor()
    await auditAsk("approval")
    // C-sentence-approval-form: the Deny screen holds the note, the block and the vault lock, the last two on the vault page.
    await button("Deny").click()
    await page.getByLabel("Tell it what to do instead (optional)").waitFor()
    await auditAsk("approval, Deny")
    await word(page, "How far this goes").selectOption("stop")
    assert.strictEqual(await page.getByRole("link", { name: "Go to the lock" }).getAttribute("href"), "https://vault.test")
    await auditAsk("approval, Deny, stop every agent")
    await button("Cancel").click()
    // The vault page in a sheet over this page, as on an iPhone home-screen app (ui-states §4.1): the hand-off goes
    // nowhere, the page stays, and it learns the outcome from its own reads, with no tap. The vault page approves
    // with a grant for this target only, so the activity page lists one.
    const approvalPath = new URL(page.url()).pathname
    const approvalId = approvalPath.split("/").at(-1) ?? ""
    await openSheet(page, () => button("Review and approve").click())
    await closeSheet(page)
    // C-approval-page-return: back from the vault page, the page as it was, while its reads watch for the outcome.
    await page.waitForFunction(() => document.querySelector<HTMLButtonElement>(".ask-buttons .btn-primary")?.disabled === false)
    await auditAsk("approval, back from the vault page")
    await vault.play(`#approval=${approvalId}`, { grant: "exact" })
    // C217: the decision moves on to the request that waits next, which starts with what the person just did.
    await page.waitForURL((url) => url.pathname.startsWith("/approvals/apr_") && url.pathname !== approvalPath && url.searchParams.get("after") === approvalId, {
      timeout: 10_000,
    })
    await page.locator(".ask-head").waitFor()
    assert.strictEqual(await page.locator(".decided-line").count(), 0, "approval screen header omits Last approved:")
    await button("Review and approve").waitFor()
    await auditAsk("approval, the next request after an approval")
    // F3: the decided approval, opened by its address, shows the outcome in place of the decision and its warnings,
    // and its next step is the request that waits.
    await goto(approvalPath)
    // C506: the badge says what happened; no banner repeats it.
    await page.getByRole("status").filter({ hasText: /^approved/ }).first().waitFor()
    assert.strictEqual(new URL(page.url()).pathname, approvalPath)
    assert.strictEqual(await page.getByRole("button", { name: "Review and approve" }).count(), 0)
    assert.strictEqual(await page.getByText("A first time. Read this one closely.").count(), 0)
    await page.getByRole("link", { name: /^Next: / }).waitFor()
    await audit("approval, approved")

    // C-machine-block: the block is on the vault page. It denies what its machine has waiting, and Blocked shows it.
    await goto("/approvals", "Now")
    await page.locator("a[href^='/approvals/apr_']").first().click()
    await button("Deny").click()
    await word(page, "How far this goes").selectOption("block")
    const toMachine = page.getByRole("link", { name: "Go to the block" })
    const machine = /#machine=([^&]+)&return=\/approvals\/apr_/.exec((await toMachine.getAttribute("href")) ?? "")?.[1] ?? ""
    const blockedAt = Date.now()
    vault.proxy.blocks = [{ agent_id: machine, instance_id: "", started_at: proxyTime(blockedAt), ends_at: proxyTime(blockedAt + 60 * 60_000) }]
    await goto("/approvals", "Now")
    await page.getByText("Nothing is waiting for you.").waitFor()
    await page.getByRole("navigation", { name: "Now sections" }).getByRole("link", { name: /^Blocked/ }).click()
    const unblock = page.getByRole("button", { name: /^Unblock / })
    await unblock.waitFor()
    await audit("now, nothing waits, agent blocked")
    // A lift in a sheet: the page reads Now until the block is gone (ui-states §4.6).
    const blocked = ((await unblock.getAttribute("aria-label")) ?? "").replace(/^Unblock /, "")
    await openSheet(page, () => unblock.click())
    await closeSheet(page)
    await page.getByText("Unblock on the vault page, then close it. This page updates itself.").waitFor()
    await audit("approvals, lift handed off")
    assert.strictEqual(blocked, machine)
    await vault.play(`#machine=${machine}`)
    await page.getByText("is unblocked.").waitFor({ timeout: 10_000 })
    assert.strictEqual(await page.getByRole("button", { name: /^Unblock / }).count(), 0)
    assert.strictEqual(new URL(page.url()).pathname, "/approvals")
    assert.deepStrictEqual(found(), [])
  })

  it("refuses a required GitHub lookup when the call offers a different credential", async () => {
    const call = authorizeCall("ci-runner", "DELETE", "https://api.github.com/repos/acme/widgets/git/refs/heads/feature", "", "github-main")
    const reply = await fetch(`${origin}/v1/authorize`, {
      method: "POST",
      headers: { authorization: `Bearer ${secret}`, "content-type": "application/json" },
      body: JSON.stringify(call),
      signal: AbortSignal.timeout(10_000),
    })
    assert.strictEqual(reply.status, 200)
    assert.deepStrictEqual(await reply.json(), {
      decision: "deny",
      status: 403,
      content_type: "application/json; charset=utf-8",
      body: JSON.stringify({
        message: "scro: denied branch.delete on acme/widgets branch feature: a policy rule needs the repo's default branch, and scro could not look it up: no offered GitHub credential covers this lookup\nTell the person.",
        documentation_url: `${origin}/approvals`,
      }),
      pending_approval: false,
    })
  })

  it("variable approvals open the change or new value and show one view at a time", async () => {
    const vars = "https://api.github.com/repos/acme/widgets/actions/variables"
    const next = variableValue.replace("old.example.com", "new.example.net")
    const credential = "github-acme"
    const deny = async () => {
      await denyOpen(page)
      await page.locator(".decided-line", { hasText: "Last denied" }).waitFor()
    }
    const changeCall = authorizeCall("ci-runner", "PATCH", `${vars}/PACKAGE_CACHE`, JSON.stringify({ value: next }), credential)
    await holdAuthorize(origin, changeCall, held.signal)
    await goto("/approvals")
    await page.locator("a[href^='/approvals/apr_']", { hasText: "PACKAGE_CACHE" }).click()
    const tabs = page.getByRole("tablist", { name: "PACKAGE_CACHE" })
    const change = tabs.getByRole("tab", { name: "Change" })
    await tabs.getByRole("tab", { name: "Change", selected: true }).waitFor()
    const value = page.getByRole("tabpanel")
    assert.strictEqual(await value.locator("del", { hasText: "old" }).count(), 1)
    assert.strictEqual(await value.locator("ins", { hasText: "new" }).count(), 1)
    await page.getByText("GitHub value → requested value", { exact: true }).waitFor()
    const hosts = page.locator(".variable-hosts.attention")
    assert.include(await hosts.innerText(), "new.example.net")
    await auditAsk("variable approval, change")

    for (const tab of await tabs.getByRole("tab").all()) {
      const box = await tab.boundingBox()
      assert.isAtLeast(box?.width ?? 0, 44)
      assert.isAtLeast(box?.height ?? 0, 44)
    }
    await change.press("ArrowRight")
    const newValue = tabs.getByRole("tab", { name: "New value", selected: true })
    await newValue.waitFor()
    assert.isTrue(await newValue.evaluate((node) => node === document.activeElement))
    assert.strictEqual(await tabs.locator('[tabindex="0"]').count(), 1)
    assert.strictEqual(await newValue.getAttribute("aria-controls"), await value.getAttribute("id"))
    assert.strictEqual(await value.getAttribute("aria-labelledby"), await newValue.getAttribute("id"))
    assert.strictEqual(await value.innerText(), next)
    await page.getByText("From the request", { exact: true }).waitFor()
    assert.isTrue(await hosts.isVisible())
    await page.keyboard.press("Tab")
    assert.isTrue(await value.evaluate((node) => node === document.activeElement))
    await change.press("ArrowLeft")
    const current = tabs.getByRole("tab", { name: "Value now", selected: true })
    await current.waitFor()
    assert.isTrue(await current.evaluate((node) => node === document.activeElement))
    assert.strictEqual(await value.innerText(), variableValue)
    await page.getByText("GitHub lookup", { exact: true }).waitFor()
    assert.isTrue(await hosts.isVisible())
    await deny()

    const createCall = authorizeCall("ci-runner", "POST", vars, JSON.stringify({ name: "NEW_FLAG", value: "enabled" }), credential)
    await holdAuthorize(origin, createCall, held.signal)
    await goto("/approvals")
    await page.locator("a[href^='/approvals/apr_']", { hasText: "NEW_FLAG" }).click()
    const unset = page.getByRole("tablist", { name: "NEW_FLAG" })
    await unset.getByRole("tab", { name: "New value", selected: true }).waitFor()
    assert.strictEqual(await unset.getByRole("tab", { name: "Change" }).count(), 0)
    assert.strictEqual(await value.innerText(), "enabled")
    const absent = page.getByText("No current value on GitHub.", { exact: true })
    await absent.waitFor()
    await page.getByText("No hosts in the requested value.", { exact: true }).waitFor()
    await unset.getByRole("tab", { name: "Value now" }).click()
    assert.strictEqual(await value.innerText(), "not set")
    assert.isTrue(await absent.isVisible())
    await auditAsk("variable approval, unset current value")
    await deny()

    // The fake GitHub listener answers 502 for variable lookups it does not recognize.
    const unavailableCall = authorizeCall("ci-runner", "PATCH", `${vars}/UNAVAILABLE_FLAG`, JSON.stringify({ value: next }), credential)
    await holdAuthorize(origin, unavailableCall, held.signal)
    await goto("/approvals")
    await page.locator("a[href^='/approvals/apr_']", { hasText: "UNAVAILABLE_FLAG" }).click()
    const unavailable = page.getByRole("tablist", { name: "UNAVAILABLE_FLAG" })
    const showNew = unavailable.getByRole("tab", { name: "New value" })
    await unavailable.getByRole("tab", { name: "New value", selected: true }).waitFor()
    const failed = page.getByText("Could not look up the current value on GitHub.", { exact: true })
    const warningBeforeDecision = async () => {
      const approve = await button("Review and approve").boundingBox()
      for (const warning of [failed, hosts]) {
        const box = await warning.boundingBox()
        assert.isBelow((box?.y ?? Infinity) + (box?.height ?? 0), approve?.y ?? 0)
      }
    }
    assert.strictEqual(await value.innerText(), next)
    assert.include(await hosts.innerText(), "new.example.net")
    assert.isFalse(await absent.isVisible())
    await warningBeforeDecision()
    await unavailable.getByRole("tab", { name: "Value now" }).click()
    assert.strictEqual(await value.innerText(), "could not be looked up")
    await warningBeforeDecision()
    await showNew.click()
    assert.strictEqual(await value.innerText(), next)
    await warningBeforeDecision()
    await auditAsk("variable approval, unavailable current value")
    await deny()
    assert.deepStrictEqual(found(), [])
  })

  it("approval options: one sentence at three lengths, a deny for an hour, pushes outside your owners from now on, and settling", async () => {
    // A push to a contributor's fork goes out with its own token, which no owner maps; the map's other entries go,
    // so its repo's default branch reads with that token.
    const inForce = Schema.decodeUnknownSync(PolicyJson)(await page.evaluate(async () => (await fetch("/api/policy")).json()))
    const { credentials: _credentials, readCredential: _read, ...unmapped } = inForce.policy
    const drafted = Schema.decodeUnknownSync(DraftReply)(
      await page.evaluate(
        async (body) => (await fetch("/api/policy/drafts", { method: "POST", headers: { "content-type": "application/json" }, body })).json(),
        JSON.stringify({ base: inForce.version, policy: unmapped }),
      ),
    )
    await vault.play(`#policy=${drafted.draftId}`)
    await holdAuthorize(origin, authorizeCall("laptop", "POST", "https://api.github.com/repos/octo/web/labels", JSON.stringify({ name: "triage", color: "ff0000" })), held.signal)
    await holdAuthorize(origin, gitPushCall("laptop", "ada/web", "fix-typo"), held.signal)
    await holdAuthorize(origin, authorizeCall("laptop", "POST", "https://api.github.com/repos/octo/docs/labels", JSON.stringify({ name: "docs", color: "00ff00" })), held.signal)
    await goto("/approvals", "Now")
    const linkTo = (text: RegExp) => page.locator("a[href^='/approvals/apr_']", { hasText: text }).first()
    await linkTo(/octo\/web/).waitFor()
    await linkTo(/ada\/web/).waitFor()
    await linkTo(/octo\/docs/).waitFor()

    // in-force-now §3.2: one sentence at three lengths, opening on just once; Approve follows the pick.
    await linkTo(/octo\/web/).click()
    await button("Review and approve").waitFor()
    assert.match(await says(page), / just once$/)
    await pickWord(page, "How long", /^for 4 h/)
    assert.match(await says(page), / until /)
    await auditAsk("approval, until a time")
    await pickWord(page, "How long", /^from now on/)
    await button("Review the policy change").waitFor()
    await page.getByText(/^This changes your policy/).waitFor()
    await auditAsk("approval, from now on")
    await pickWord(page, "How long", /^just once/)
    await button("Review and approve").waitFor()
    // owner feedback item 28: Deny covers this request; the standing deny is its own choice.
    const deniedPath = new URL(page.url()).pathname
    await denyOpen(page, "hour")
    // C217: the deny moves on to the agent's next request, which opens on just once with no Last denied header.
    await page.waitForURL((url) => url.pathname.startsWith("/approvals/apr_") && url.pathname !== deniedPath)
    await page.locator(".ask-head").waitFor()
    assert.strictEqual(await page.locator(".decided-line").count(), 0)
    assert.match(await says(page), / just once$/)
    await auditAsk("approval, the next request after a deny")
    await goto(deniedPath)
    await page.getByText(/^Denied\. The agent's next tries are denied without asking for an hour/).waitFor()
    await audit("approval, denied for an hour")

    // C217: with Show the list, a decision lands on the list, where the rest still waits. The setting is on
    // the Settings page, which the menu opens (C506).
    await goto("/approvals", "Now")
    await page.getByRole("button", { name: "Open menu" }).click()
    const menu = page.getByRole("dialog", { name: "Navigation menu" })
    await menu.getByRole("link", { name: "History" }).waitFor()
    await menu.getByRole("link", { name: "Passkeys" }).waitFor()
    await menu.getByRole("link", { name: "Settings" }).click()
    const after = page.getByLabel("After a decision")
    assert.strictEqual(await after.inputValue(), "next")
    await audit("settings")
    const saved = page.waitForResponse((r) => r.url().endsWith("/api/settings") && r.request().method() === "POST" && r.status() === 200)
    await after.selectOption("list")
    await saved
    await goto("/approvals", "Now")
    await linkTo(/octo\/docs/).click()
    await denyOpen(page)
    await page.locator(".decided-line", { hasText: /^Last denied: label\.manage octo\/docs/ }).waitFor()
    assert.strictEqual(new URL(page.url()).pathname, "/approvals")
    await linkTo(/ada\/web/).waitFor()
    await audit("approvals, after a deny")
    await goto("/settings", "Settings")
    const back = page.waitForResponse((r) => r.url().endsWith("/api/settings") && r.request().method() === "POST" && r.status() === 200)
    await after.selectOption("next")
    await back
    await goto("/approvals", "Now")

    // Owner addition 2: a push to a fork's branch offers to stop asking for pushes outside the owners; signing it on
    // the vault page settles the waiting push.
    await linkTo(/ada\/web/).click()
    await pickWord(page, "How long", /^from now on/)
    assert.match(await says(page), /^Let .+ push to .+ outside your owners.* from now on$/)
    assert.strictEqual(await page.getByText(/^List ada/).count(), 0)
    const approvalPath = new URL(page.url()).pathname
    await button("Review the policy change").click()
    // The vault page's way back moves on, as after an approval: nothing else waits, so to the list.
    assert.match(await vault.complete(page, `${approvalPath}/next`), /^#policy=[A-Za-z0-9_-]{22}&return=\/approvals\/apr_[A-Za-z0-9_-]{16}\/next$/)
    await page.locator(".decided-line", { hasText: /^Went through: git\.push / }).waitFor({ timeout: 10_000 })
    await page.getByText("Nothing is waiting for you.").waitFor()
    await audit("now, nothing waits")
    await goto(approvalPath)
    await page.getByText(/^Went through: your policy now allows it\.$/).waitFor()
    await audit("approval, settled")
    assert.deepStrictEqual(found(), [])
  })

  it("AWS: policy, approval and proposal", async () => {
    await goto("/policy?gate=aws")
    await button("Add AWS rule").waitFor()
    await audit("AWS policy")
    await button("Advanced JSON").click()
    const json = page.locator("textarea.policy-json")
    const policy = AwsPolicyJson(await json.inputValue())
    // The credential map entry lets an ask open an approval; the review asks for the region its account check reads in.
    await json.fill(
      JSON.stringify(
        {
          ...policy,
          rules: [...policy.rules, { action: "bedrock.invoke", region: "eu-west-1", mode: "ask" }],
          credentials: [{ credential: "aws-main", account: awsAccount }],
        },
        null,
        2,
      ),
    )
    await audit("AWS policy, draft")
    await button("Review & sign").click()
    await button("Sign on the vault page").waitFor()
    await page.getByLabel("Region to check aws-main in").fill("us-east-1")
    await audit("AWS policy, review")
    await button("Sign on the vault page").click()
    // R8: the vault page goes back to the page that sent it; a query is no return path, so the AWS tab's is /policy.
    assert.match(await vault.complete(page, "/policy?gate=aws"), /^#policy=[A-Za-z0-9_-]{22}&return=\/policy$/)
    // The passkey that signed, by the name the person gave it, inside the About AWS policy hint.
    await button("About AWS policy").click()
    await page.getByText(/AWS policy version 1, signed by the passkey phone/).waitFor()
    await page.keyboard.press("Escape")
    await audit("AWS policy, signed")

    const id = await awsAsk(origin, awsAuthorizeCall("laptop", "secretsmanager GetSecretValue"))
    await goto(`/approvals/${id}`)
    await button("Review and approve").waitFor()
    await auditAsk("AWS approval")
    await button("Review and approve").click()
    await vault.complete(page, `/approvals/${id}/next`)
    await page.waitForURL((url) => url.pathname !== `/approvals/${id}` && url.pathname !== `/approvals/${id}/next`)
    await goto(`/approvals/${id}`)
    await page.getByRole("status").filter({ hasText: /^approved/ }).first().waitFor()
    await audit("AWS approval, approved")

    const created = Schema.decodeUnknownSync(Schema.Struct({ id: Schema.String }))(
      await agentCall(origin, "laptop", "POST", "/v1/agent/proposals", {
        gate: "aws",
        edits: [{ _tag: "AddRule", rule: { action: "ssm.run", account: "123456789012", when: { document: "MyDoc" }, mode: "ask" } }],
        reason: "Ask before running MyDoc on the build fleet.",
      }),
    )
    await goto(`/proposals/${created.id}`)
    await button("Reject").waitFor()
    await audit("AWS proposal")
    assert.deepStrictEqual(found(), [])
  })

  it("Google Cloud: policy, draft and review", async () => {
    await goto("/policy?gate=gcp")
    await button("Add Google Cloud rule").waitFor()
    await audit("Google Cloud policy")
    await button("Advanced JSON").click()
    const json = page.locator("textarea.policy-json")
    const policy = Schema.decodeUnknownSync(Schema.fromJsonString(Schema.Struct({ rules: Schema.Array(Schema.Unknown), grantCaps: Schema.Array(Schema.Unknown) })))(
      await json.inputValue(),
    )
    await json.fill(JSON.stringify({ ...policy, rules: [...policy.rules, { action: "object.read", resource: "gs://cassettes/*", mode: "allow" }] }, null, 2))
    await audit("Google Cloud policy, draft")
    await button("Review & sign").click()
    await button("Sign on the vault page").waitFor()
    await audit("Google Cloud policy, review")
    assert.deepStrictEqual(found(), [])
  })

  it("Google Workspace: a send's approval, the policy, its internal domains and their review", async () => {
    await holdAuthorize(origin, workspaceSendCall("laptop"), held.signal)
    await goto("/approvals")
    await page.locator("a[href^='/approvals/apr_']", { hasText: /mail\.send/ }).first().click()
    await button("Review and approve").waitFor()
    await auditAsk("Gmail send")
    await goto("/policy?gate=googleworkspace")
    const domains = page.getByRole("region", { name: "Internal domains" })
    await domains.waitFor()
    await audit("Google Workspace policy")
    await domains.getByRole("button", { name: "Add", exact: true }).click()
    await domains.getByText("Enter a domain first.").waitFor()
    await audit("Google Workspace policy, a domain missing")
    await domains.getByRole("textbox", { name: "New internal domain" }).fill("example.com")
    await domains.getByRole("button", { name: "Add", exact: true }).click()
    await button("Sign on the vault page").waitFor()
    await audit("Google Workspace policy, review")
    assert.deepStrictEqual(found(), [])
  })

  it("Cloudflare: policy, draft and review", async () => {
    await goto("/policy?gate=cloudflare")
    await button("Add Cloudflare rule").waitFor()
    await audit("Cloudflare policy")
    // RuleBuilderSheet: Steps 1 -> 2 -> 3 -> Custom… cap (axe + WCAG + zero type=number).
    await button("Add Cloudflare rule").click()
    const sheet = page.getByRole("dialog", { name: "New rule" })
    await sheet.waitFor()
    await audit("Cloudflare rule builder, step 1")
    await sheet.getByRole("button", { name: /worker\.deploy/ }).first().click()
    await sheet.getByText("2. Narrow the scope").waitFor()
    await audit("Cloudflare rule builder, step 2")
    await sheet.getByRole("button", { name: "Next →" }).click()
    await sheet.getByText("3. What should scro do?").waitFor()
    await audit("Cloudflare rule builder, step 3")
    await sheet.getByRole("button", { name: "Custom…" }).click()
    await sheet.getByLabel("Custom duration").fill("999")
    await sheet.getByRole("button", { name: "h", exact: true }).click()
    await sheet.getByText(/Clamped to worker\.deploy safety cap/).waitFor()
    assert.strictEqual(await sheet.locator('input[type="number"]').count(), 0)
    await audit("Cloudflare rule builder, step 3 custom cap")
    await sheet.getByRole("button", { name: "Close" }).click()
    await sheet.waitFor({ state: "hidden" })

    await button("Advanced JSON").click()
    const json = page.locator("textarea.policy-json")
    const policy = Schema.decodeUnknownSync(Schema.fromJsonString(Schema.Struct({ rules: Schema.Array(Schema.Unknown), grantCaps: Schema.Array(Schema.Unknown) })))(
      await json.inputValue(),
    )
    await json.fill(JSON.stringify({ ...policy, rules: [...policy.rules, { action: "dns.record_write", zone: "example.com", resource: "record/dev-*", mode: "allow" }] }, null, 2))
    await audit("Cloudflare policy, draft")
    await button("Review & sign").click()
    await button("Sign on the vault page").waitFor()
    await audit("Cloudflare policy, review")
    assert.deepStrictEqual(found(), [])
  })

  it("Railway: policy, draft and review", async () => {
    await goto("/policy?gate=railway")
    await button("Add Railway rule").waitFor()
    await audit("Railway policy")
    await button("Advanced JSON").click()
    const json = page.locator("textarea.policy-json")
    const policy = Schema.decodeUnknownSync(Schema.fromJsonString(Schema.Struct({ rules: Schema.Array(Schema.Unknown), grantCaps: Schema.Array(Schema.Unknown) })))(
      await json.inputValue(),
    )
    await json.fill(JSON.stringify({ ...policy, rules: [...policy.rules, { action: "service.deploy", project: "0b1c2d3e-0000-4000-8000-00000000b001", mode: "allow" }] }, null, 2))
    await audit("Railway policy, draft")
    await button("Review & sign").click()
    await button("Sign on the vault page").waitFor()
    await audit("Railway policy, review")
    assert.deepStrictEqual(found(), [])
  })

  it("Cloudflare: Let agents do what this token allows, signed on the vault page (C365)", async () => {
    const path = "/onboarding/cloudflare/cloudflare-main"
    await goto(path, "Let agents do what this token allows")
    await button("Sign on the vault page").waitFor()
    await page.getByRole("heading", { name: `On ${cloudflareAccount.name} ${cloudflareAccount.id}` }).waitFor()
    await page.getByText(new RegExp(`^worker\\.deploy .*${cloudflareAccount.id}.*: ask → allow`)).first().waitFor()
    await audit("Cloudflare store choice, review")
    await button("Sign on the vault page").click()
    assert.match(await vault.complete(page, path), /^#policy=[A-Za-z0-9_-]{22}&return=\/onboarding\/cloudflare\/cloudflare-main$/)
    // Back on the page, the version in force holds the account's rules.
    await page.getByText(new RegExp(`^Agents do what this token allows on ${cloudflareAccount.name} ${cloudflareAccount.id}, without asking`)).waitFor()
    await audit("Cloudflare store choice, signed")
    const signed = Schema.decodeUnknownSync(Schema.Struct({ policy: Schema.Struct({ rules: Schema.Array(Schema.Unknown) }) }))(
      await (await page.request.get(`${origin}/api/policy?gate=cloudflare`)).json(),
    )
    assert.deepInclude(signed.policy.rules, { action: "worker.deploy", account: cloudflareAccount.id, mode: "allow" })
    assert.notDeepInclude(signed.policy.rules, { action: "access.app_delete", account: cloudflareAccount.id, mode: "allow" })
    assert.deepStrictEqual(found(), [])
  })

  // No workflow scan finding or notification device: those need GitHub lookups
  // and a push service, which this run has none of.
  it("Now's rows, End, History and the overview", async () => {
    // C509: what is allowed for now is under the Allowed sub-tab.
    await goto("/approvals?section=allowed", "Now")
    // The grant the approvals test made; rendered as a rigid 2-row allowed-grant-card.
    const grantCard = page.locator(".allowed-grant-card").first()
    const end = grantCard.getByRole("button", { name: /^End: / }).first()
    await end.waitFor()
    // Audit AllowedGrantCard + selection-bar + BundleDraftModal with axe.
    await grantCard.locator(".allowed-grant-check-wrap").click()
    await page.locator(".selection-bar").getByText("1 selected").waitFor()
    await audit("now, allowed for now, selection bar")
    await page.locator(".selection-bar").getByRole("button", { name: "Save as bundle…" }).click()
    const bundleModal = page.getByRole("dialog", { name: "Save grants as bundle" })
    await bundleModal.waitFor()
    await audit("now, bundle draft modal")
    await bundleModal.getByRole("button", { name: "Close" }).click()
    await bundleModal.waitFor({ state: "hidden" })
    await grantCard.locator(".allowed-grant-check-wrap").click()
    await audit("now, allowed for now, details open")
    await end.click()
    await page.getByText(/^Ended\. .*'s next request like this asks you\.$/).first().waitFor()
    await audit("now, a row ended")

    // C229, C253: an agent asks to unfreeze a frozen branch; it waits for the person, and Unfreeze on the vault page ends it.
    const frozenAt = seedFreeze(join(scratch, "scro.db"), "octo/web", 12, "feature-12", "laptop-claude")
    await agentCall(origin, "laptop-claude", "POST", "/v1/agent/unfreeze-requests", { repo: "octo/web", pr: 12 })
    await goto("/approvals", "Now")
    await page.getByText("Asks you to unfreeze feature-12 of octo/web").waitFor()
    assert.isAtMost(await page.evaluate(() => document.documentElement.scrollWidth), viewports.phone.width)
    await audit("now, a frozen branch an agent asked to unfreeze")
    await openSheet(page, () => button("Unfreeze feature-12").click())
    await closeSheet(page)
    await page.getByText("Unfreeze on the vault page, then close it. This page updates itself.").waitFor()
    await vault.play(`#unfreeze=octo/web/12/${frozenAt}`)
    await page.getByText("is unfrozen.").waitFor({ timeout: 10_000 })
    assert.strictEqual(await page.getByRole("button", { name: /^Unfreeze / }).count(), 0)
    await goto("/history", "History")
    await audit("history, requests")
    // C239: History's sub-tabs.
    const historyTabs = page.getByRole("navigation", { name: "History sections" })
    // Exercise the collapsible filter bar, custom date range, and 320px overflow before leaving Requests.
    const filtersToggle = page.getByRole("button", { name: /^Filters/ })
    if (await filtersToggle.isVisible()) await filtersToggle.click()
    await page.getByLabel("Time window", { exact: true }).selectOption("custom")
    await page.getByLabel("From", { exact: true }).waitFor()
    await page.getByLabel("To", { exact: true }).waitFor()
    await audit("history, requests with filters and custom range")
    await page.setViewportSize({ width: 320, height: 640 })
    assert.isAtMost(await page.evaluate(() => document.documentElement.scrollWidth), 320)
    await page.setViewportSize(viewports.phone)
    await page.getByLabel("Time window", { exact: true }).selectOption("all")
    await page.getByLabel("Search history", { exact: true }).fill("no-such-history-entry-xyz")
    await page.getByText("Nothing matches these filters.").waitFor()
    await page.getByRole("button", { name: "Clear filters" }).click()
    await page.getByLabel("Search history", { exact: true }).waitFor()
    await historyTabs.getByRole("link", { name: "Ended" }).click()
    await page.locator("ul.list").getByText("Ended by you").first().waitFor()
    await audit("history, ended")
    await historyTabs.getByRole("link", { name: "Workflow scan" }).click()
    await page.waitForURL((url) => url.searchParams.get("section") === "scan")
    await audit("history, workflow scan")
    await historyTabs.getByRole("link", { name: "Audit log" }).click()
    await page.waitForURL((url) => url.searchParams.get("section") === "audit")
    await audit("history, audit log")
    // The activity page's address lands on History.
    await goto("/activity", "History")
    await goto("/")
    // F2: approvals worked with one passkey that unlocks, so the overview asks for a backup.
    await page.getByRole("link", { name: "Add a passkey on the vault page" }).waitFor()
    await audit("overview")
    assert.deepStrictEqual(found(), [])
  })

  // C253: one row per waiting item, the vault's first, each with the one button that resolves it.
  it("Now: every kind that waits, a viewed token, a key stored on the vault page, and the vault's locks", async () => {
    const now = Math.floor(Date.now() / 1000) * 1000
    vault.proxy.windowEndsAt = now + 42 * 60_000
    const offer = {
      kind: "credential_offer",
      id: "AAECAwQFBgcICQoLDA0ODw",
      preset: "deepseek",
      title: "DeepSeek",
      agent_id: "zeppelin-claude",
      token_label: "Mac",
      code: "4821 9930",
      expires_at: proxyTime(now + 8 * 60_000),
    }
    const request = { ...offer, kind: "credential_request", id: "EBESExQVFhcYGRobHB0eHw", agent_id: "buildbox", token_label: "", code: undefined }
    const passkeyOffer = { kind: "passkey_offer", id: "BAQEBAQEBAQEBAQEBAQEBA", code: "0584 9215", expires_at: proxyTime(now + 9 * 60_000) }
    vault.proxy.notices = [passkeyOffer, offer, request]
    vault.proxy.tokens = [{ id: "AbC-12_xyz0", agent_id: "buildbox", label: "Mac", expires_at: proxyTime(now + 4 * 60 * 60_000), alerts_s: [86400] }]
    await agentCall(origin, "buildbox", "POST", "/v1/agent/proposals", {
      edits: [{ _tag: "AddGateLabel", label: "release-*" }],
      reason: "Ask before any release-* label goes on a PR.",
    })
    await holdAuthorize(origin, authorizeCall("buildbox", "POST", "https://api.github.com/repos/octo/web/labels", JSON.stringify({ name: "wait", color: "00ff00" })), held.signal)
    seedFreeze(join(scratch, "scro.db"), "octo/web", 14, "fix-ci", "laptop")
    await agentCall(origin, "buildbox", "POST", "/v1/agent/unfreeze-requests", { repo: "octo/web", pr: 14 })

    await goto("/approvals", "Now")
    for (const words of [
      "The vault locks in",
      "A passkey offer waits",
      "Proposes a change to the github policy",
      "label.manage",
      "Asks you to unfreeze fix-ci of octo/web",
      "Asks for a DeepSeek key",
      "Token “Mac” expires in 4 h",
      "A DeepSeek key from Mac",
    ]) {
      await page.getByText(words).first().waitFor()
    }
    assert.isAtMost(await page.evaluate(() => document.documentElement.scrollWidth), viewports.phone.width)
    // The Now tab's count is the heading's (C262) and the Waiting sub-tab's (C509).
    await page.getByRole("link", { name: /^Now \d+ waiting$/ }).waitFor()
    const counts = await page.evaluate(() => [
      document.querySelector(".now-section .heading-count")?.textContent,
      document.querySelector(".nav a[href='/approvals'] .nav-count")?.textContent,
      document.querySelector("nav[aria-label='Now sections'] a[aria-current='page'] .subtab-count")?.textContent,
    ])
    assert.strictEqual(counts[0], counts[1])
    assert.strictEqual(counts[0], counts[2])
    await audit("now, every kind waiting")

    // The window and the token end once viewed (C253): this visit keeps them, saying so; the next lists neither.
    await page.getByText("Token “Mac” expires in 4 h").scrollIntoViewIfNeeded()
    await page.locator(".now-seen", { hasText: "Token “Mac” expires in 4 h" }).waitFor()
    await page.locator(".now-seen", { hasText: "The vault locks in" }).waitFor()
    await goto("/approvals", "Now")
    await page.getByText("A DeepSeek key from Mac").waitFor()
    assert.strictEqual(await page.getByText("Token “Mac” expires in 4 h").count(), 0)
    assert.strictEqual(await page.getByText("The vault locks in").count(), 0)

    // A key stored on the vault page in a sheet: the page reads the list until the offer is gone.
    await openSheet(page, () => button("Review: a DeepSeek key from Mac").click())
    await closeSheet(page)
    await page.getByText("Store the key on the vault page, then close it. This page updates itself.").waitFor()
    await audit("now, a key handed off")
    vault.proxy.notices = [request]
    await page.getByText("The DeepSeek key from Mac no longer waits.").waitFor({ timeout: 10_000 })

    // A lock the person made waits for no one: it is under Blocked for now. One they did not make waits.
    vault.lockByPasskey()
    await goto("/approvals?section=blocked", "Now")
    await page.getByText("Every agent: the vault is locked").waitFor()
    await audit("now, the vault locked with a passkey")
    vault.lockSinceStart()
    await goto("/approvals", "Now")
    await page.getByText("The vault is locked: the proxy process restarted").waitFor()
    await audit("now, the vault locked by a restart")
    vault.unlock()
    vault.proxy.windowEndsAt = now + 8 * 60 * 60_000
    vault.proxy.notices = []
    vault.proxy.tokens = []
    assert.deepStrictEqual(found(), [])
  })

  it("passkeys: the list, sign out everywhere, sign out", async () => {
    await goto("/passkeys", "Passkeys")
    await page.getByRole("link", { name: /vault/i }).first().waitFor()
    await audit("passkeys")
    await button("Emergency vault-wide sign-out").click()
    await audit("passkeys, emergency vault-wide sign-out confirm")
    await button("Cancel").click()
    await button("Sign out").click()
    await page.waitForURL(/\/login/)
    await audit("sign in, signed out")
    assert.deepStrictEqual(found(), [])
  })

  it("a locked vault: sign-in, the overview and the passkeys page lead to the unlock, and back", async () => {
    // A proxy process start: no passkey tap checks until the unlock, so the vault page unlocks first, then signs in.
    vault.lockSinceStart()
    await goto("/login", "Sign in to scro")
    await page.getByText("The vault page unlocks it, then signs you in").waitFor()
    await audit("sign in, vault locked since a start")
    await button("Unlock and sign in on the vault page").click()
    assert.match(await vault.complete(page, "/"), /^#signin=/)
    await page.waitForURL((url) => url.origin === origin && url.pathname !== "/signin" && url.pathname !== "/login")
    assert.strictEqual(vault.proxy.vault, "unlocked")

    // A window's end: taps still check, agents' requests fail. The unlock hand-off comes back to the page it left.
    vault.lockByWindow()
    await goto("/")
    await page.getByText("Agents' requests fail until you unlock it.").waitFor()
    await audit("overview, vault locked")
    await button("Unlock on the vault page").click()
    assert.strictEqual(await vault.complete(page, "/"), "#unlock=/")
    await page.getByRole("heading", { name: "Overview" }).waitFor()
    await page.waitForLoadState("networkidle")
    assert.strictEqual(await page.getByText("The vault is locked.").count(), 0)

    // A home-screen app keeps its page under the vault page's sheet: here the hand-off goes nowhere, and the page
    // sees the unlock by its own reads, with no tap and no navigation.
    vault.lockSinceStart()
    await goto("/passkeys", "Passkeys")
    await page.getByText("agents' requests and approvals fail.").waitFor()
    await audit("passkeys, vault locked since a start")
    await withRoute(page, `${vaultOrigin}/**`, (route) => route.abort("aborted"), async () => {
      const before = page.url()
      await button("Unlock on the vault page").click()
      await button("Unlock on the vault page").waitFor()
      vault.unlock()
      await page.getByText("The vault is locked.").waitFor({ state: "detached", timeout: 15_000 })
      await page.locator(".list-row .list-title", { hasText: "phone" }).first().waitFor()
      assert.strictEqual(page.url(), before)
      // The watch ends once it saw the vault unlocked: no more reads.
      let reads = 0
      const counted = (request: { url: () => string }) => {
        if (new URL(request.url()).pathname === "/api/session") reads += 1
      }
      page.on("request", counted)
      await page.waitForTimeout(4_000)
      page.off("request", counted)
      assert.strictEqual(reads, 0)
    })
    assert.deepStrictEqual(found(), [])
  })
})
