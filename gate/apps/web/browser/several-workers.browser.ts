/**
 * One yes for several Workers (C-observed-values) on a phone (390×844) and on
 * a desktop, in both color schemes, with axe: the sheet behind the approval
 * sentence's Worker, what each check changes, the policy change from it, and
 * the policy page's card for the Workers scro knows.
 */
import type { ChildProcess } from "node:child_process"
import { mkdirSync, mkdtempSync, rmSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import axe from "axe-core"
import { Schema } from "effect"
import { type Browser, chromium, type Page } from "playwright-core"
import { afterAll, assert, beforeAll, describe, it } from "vitest"
import { checkDecisionScreen, checkInputFontSizes, checkNoHorizontalOverflow, checkNoNestedInteractive } from "../../../../scripts/browser-a11y-checks.mjs"
import { freePort, holdAuthorize, signIn, startServer, stopServer, type VaultPlayer, workerDeployCall } from "./app"
import { pickWord, says } from "./ask"

const phone = { width: 390, height: 844 }
const desktop = { width: 1280, height: 800 }
const wcag = ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"]
const shotsDir = process.env["SCRO_SHOTS_DIR"]

const AxeResults = Schema.Struct({
  violations: Schema.Array(Schema.Struct({ id: Schema.String, nodes: Schema.Array(Schema.Struct({ target: Schema.Array(Schema.Unknown) })) })),
})

describe("one yes for several Workers", () => {
  const scratch = mkdtempSync(join(tmpdir(), "scro-workers-browser-"))
  const held = new AbortController()
  const errors: Array<string> = []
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
    page = await context.newPage()
    page.on("pageerror", (error) => errors.push(error.message))
    page.on("console", (m) => /Content Security Policy|Refused to|ui flow /i.test(m.text()) && errors.push(m.text()))
    await signIn(page, origin, vault, "/approvals")
  })

  afterAll(async () => {
    held.abort()
    await browser?.close()
    if (server !== undefined) await stopServer(server)
    rmSync(scratch, { recursive: true, force: true })
  })

  /** Layout and axe at both sizes and in both color schemes, with a screenshot of each with `SCRO_SHOTS_DIR`. */
  const check = async (name: string, decision: boolean) => {
    await page.waitForLoadState("networkidle")
    for (const [size, viewport] of [["1280", desktop], ["390", phone]] as const) {
      await page.setViewportSize(viewport)
      assert.deepStrictEqual(await checkNoNestedInteractive(page), [], `nested interactive on ${name}, ${size}`)
      assert.deepStrictEqual(await checkInputFontSizes(page, 16), [], `small inputs on ${name}, ${size}`)
      const overflow = await checkNoHorizontalOverflow(page)
      assert.isTrue(overflow.ok, `horizontal overflow on ${name}, ${size}: ${overflow.scrollWidth} > ${overflow.innerWidth}`)
      if (decision) assert.deepStrictEqual(await checkDecisionScreen(page), [], `decision screen on ${name}, ${size}`)
      for (const colorScheme of ["dark", "light"] as const) {
        await page.emulateMedia({ colorScheme, reducedMotion: "reduce" })
        await page.evaluate(axe.source)
        const results = Schema.decodeUnknownSync(AxeResults)(await page.evaluate(`axe.run(document, { runOnly: { type: "tag", values: ${JSON.stringify(wcag)} } })`))
        assert.deepStrictEqual(results.violations, [], `axe on ${name}, ${size}, ${colorScheme}`)
        if (shotsDir !== undefined && shotsDir !== "") {
          mkdirSync(shotsDir, { recursive: true })
          await page.screenshot({ path: join(shotsDir, `${name}-${size}-${colorScheme}.png`) })
        }
      }
    }
  }

  const word = () => page.getByRole("button", { name: /Change which Workers$/ })
  const sheet = () => page.getByRole("dialog", { name: "Which Workers" })

  it("opens on the request's own Worker, adds each one checked, and hands the pick to the vault page", async () => {
    await holdAuthorize(origin, workerDeployCall("laptop", "web"), held.signal)
    await holdAuthorize(origin, workerDeployCall("laptop", "docs-preview"), held.signal)
    const id = await holdAuthorize(origin, workerDeployCall("laptop", "api"), held.signal)
    await page.goto(`${origin}/approvals/${id}`)
    await word().waitFor()
    assert.notInclude(await says(page), "+")
    await check("workers-closed", true)

    await word().tap()
    await sheet().waitFor()
    const own = sheet().getByRole("checkbox", { name: /^api/ })
    assert.isTrue(await own.isChecked())
    assert.isTrue(await own.isDisabled())
    const web = sheet().getByRole("checkbox", { name: /^web/ })
    const docs = sheet().getByRole("checkbox", { name: /^docs-preview/ })
    assert.deepStrictEqual([await web.isChecked(), await docs.isChecked()], [false, false])
    await web.check()
    await docs.check()
    await check("workers-sheet", false)
    // The whole row is the tap target.
    const row = await sheet().locator("label.several-row").nth(1).boundingBox()
    assert.isAtLeast(row?.height ?? 0, 44)
    await page.keyboard.press("Escape")
    await sheet().waitFor({ state: "hidden" })
    assert.isTrue(await word().evaluate((el) => el === document.activeElement), "focus goes back to the word")
    assert.include(await says(page), "+2")
    await check("workers-picked", true)

    // From "just once" the first tick widens the yes, which the sheet says, and unticking it goes back.
    await word().tap()
    await web.uncheck()
    await docs.uncheck()
    await sheet().getByRole("button", { name: "Done" }).tap()
    await pickWord(page, "How long", /^just once$/)
    const once = await says(page)
    await word().tap()
    await sheet().getByText(/^With another Worker, the yes lets it deploy and manage each\. Covers code, settings, triggers, and deleting versions, deployments and previews\.$/).waitFor()
    await check("workers-from-once", false)
    await web.check()
    assert.include(await says(page), "+1")
    await web.uncheck()
    assert.strictEqual(await says(page), once)
    await web.check()
    await docs.check()
    await sheet().getByRole("button", { name: "Done" }).tap()

    // A reload of the page keeps the pick.
    await page.reload()
    await word().waitFor()
    assert.include(await says(page), "+2")
    await page.getByRole("button", { name: "Review and approve", exact: true }).tap()
    await vault.complete(page, `/approvals/${id}`)
    assert.deepStrictEqual(errors, [])
  })

  it("adds one rule for each from now on, and lists the known ones on the policy page", async () => {
    await page.goto(`${origin}/policy?gate=cloudflare`)
    const card = page.getByRole("region", { name: "Rules for several Workers" })
    await card.waitFor()
    await card.scrollIntoViewIfNeeded()
    await check("workers-policy", false)
    await card.getByRole("button", { name: "Review changes" }).tap()
    await card.getByText("Pick or type a Worker first.").waitFor()
    await card.getByRole("checkbox", { name: "api" }).check()
    await card.getByLabel("Other Workers, by name").fill("Billing")
    await card.getByRole("button", { name: "Review changes" }).tap()
    await card.getByText("Billing is not a Worker name.").waitFor()
    const many = Array.from({ length: 17 }, (_, i) => `worker-with-a-rather-long-name-for-a-phone-${i}`)
    await card.getByLabel("Other Workers, by name").fill(["billing", ...many].join(" "))
    // An allow of tails endorses each name, and a deploy of it still asks; worker.delete is not offered on this card.
    const actionOptions = await card.getByLabel("Action").locator("option").allTextContents()
    assert.notInclude(actionOptions, "worker.delete")
    await card.getByLabel("Mode").selectOption("allow")
    await card.getByLabel("Action").selectOption("worker.tail")
    await card.getByRole("button", { name: "Review changes" }).tap()
    await page.getByRole("button", { name: "Sign on the vault page" }).waitFor()
    const review = await page.locator("main").innerText()
    assert.include(review, "worker/api")
    assert.include(review, "worker/billing")
    await page.getByRole("button", { name: "Sign on the vault page" }).tap()
    await vault.complete(page, "/policy?gate=cloudflare")

    const id = await holdAuthorize(origin, workerDeployCall("desktop", "shop"), held.signal)
    await page.goto(`${origin}/approvals/${id}`)
    await word().waitFor()
    await pickWord(page, "How long", /^from now on/)
    await word().tap()
    for (const box of (await sheet().getByRole("checkbox").all()).slice(1, 16)) await box.check()
    await sheet().getByText("At most 16 at once.").waitFor()
    assert.isTrue(await sheet().getByRole("checkbox").last().isDisabled())
    await check("workers-sheet-full", false)
    await sheet().getByRole("button", { name: "Done" }).tap()
    assert.include(await says(page), "+15")
    await check("workers-from-now-on", true)
    assert.deepStrictEqual(errors, [])
  })
})
