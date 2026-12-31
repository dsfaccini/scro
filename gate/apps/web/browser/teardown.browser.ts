/**
 * The approval page of a create whose delete the person can allow with it, on
 * a phone (390×844), with axe (C-tracked-create-teardown).
 */
import type { ChildProcess } from "node:child_process"
import { mkdirSync, mkdtempSync, rmSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import axe from "axe-core"
import { Schema } from "effect"
import { type Browser, chromium, type Page } from "playwright-core"
import { afterAll, assert, beforeAll, describe, it } from "vitest"
import { checkNoHorizontalOverflow, checkNoNestedInteractive, checkTouchTargets } from "../../../../scripts/browser-a11y-checks.mjs"
import { authorizeCall, freePort, holdAuthorize, signIn, startServer, stopServer, type VaultPlayer } from "./app"
import { choices, pickWord, says } from "./ask"

const phone = { width: 390, height: 844 }
const wcag = ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"]
const shotsDir = process.env["SCRO_SHOTS_DIR"]
const inlineLinks = [{ selector: "p a[href], li a[href]:not(.list-row):not(.card-link)", reason: "WCAG 2.5.8 inline sentence links" }]

const AxeResults = Schema.Struct({
  violations: Schema.Array(Schema.Struct({ id: Schema.String, nodes: Schema.Array(Schema.Struct({ target: Schema.Array(Schema.Unknown) })) })),
})

const account = "023e105f4ecef8ad9ca31a8372d0c353"
const createDatabase = {
  ...authorizeCall("laptop", "POST", `https://api.cloudflare.com/client/v4/accounts/${account}/d1/database`, JSON.stringify({ name: "preview-db" }), "cloudflare-main"),
  gate: "cloudflare",
  headers: { "content-type": "application/json" },
}

describe("the approval of a create on a phone", () => {
  const scratch = mkdtempSync(join(tmpdir(), "scro-teardown-browser-"))
  const held = new AbortController()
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
    await signIn(page, origin, vault, "/approvals")
  })

  afterAll(async () => {
    held.abort()
    await browser?.close()
    if (server !== undefined) await stopServer(server)
    rmSync(scratch, { recursive: true, force: true })
  })

  /** Layout, targets and axe in both color schemes, and screenshots at phone and desktop width with `SCRO_SHOTS_DIR`. */
  const check = async (name: string) => {
    await page.waitForLoadState("networkidle")
    assert.deepStrictEqual(await checkNoNestedInteractive(page), [], `nested interactive on ${name}`)
    const overflow = await checkNoHorizontalOverflow(page)
    assert.isTrue(overflow.ok, `horizontal overflow on ${name}: ${overflow.scrollWidth} > ${overflow.innerWidth}`)
    assert.deepStrictEqual((await checkTouchTargets(page, { waivers: inlineLinks })).failures, [], `touch targets on ${name}`)
    for (const colorScheme of ["dark", "light"] as const) {
      await page.emulateMedia({ colorScheme, reducedMotion: "reduce" })
      await page.evaluate(axe.source)
      const results = Schema.decodeUnknownSync(AxeResults)(await page.evaluate(`axe.run(document, { runOnly: { type: "tag", values: ${JSON.stringify(wcag)} } })`))
      assert.deepStrictEqual(results.violations, [], `axe on ${name}, ${colorScheme}`)
    }
    if (shotsDir === undefined || shotsDir === "") return
    mkdirSync(shotsDir, { recursive: true })
    for (const viewport of [phone, { width: 1280, height: 800 }]) {
      await page.setViewportSize(viewport)
      for (const colorScheme of ["dark", "light"] as const) {
        await page.emulateMedia({ colorScheme, reducedMotion: "reduce" })
        await page.screenshot({ path: join(shotsDir, `${name}-${viewport.width}-${colorScheme}.png`), fullPage: true })
      }
    }
    await page.setViewportSize(phone)
  }

  it("opens on just once, and lets the person also allow the delete of what it makes", async () => {
    await holdAuthorize(origin, createDatabase, held.signal)
    await page.goto(`${origin}/approvals`)
    await page.locator("a[href^='/approvals/apr_']").first().click()
    await page.getByRole("button", { name: "Review and approve", exact: true }).waitFor()
    assert.match(await says(page), / just once$/)
    assert.notInclude(await says(page), "delete")
    assert.include(await choices(page, "How long"), "just once, and delete it within 1 h")
    await check("teardown-off")

    await pickWord(page, "How long", /^just once, and delete it within 1 h$/)
    assert.include(await says(page), ", then delete only that database until ")
    await check("teardown-picked")

    await pickWord(page, "How long", /^delete it within 15 min/)
    assert.include(await says(page), ", then delete only that database until ")
    await pickWord(page, "How long", /^just once$/)
    assert.match(await says(page), / just once$/)
    assert.notInclude(await says(page), "delete")
  })
})
