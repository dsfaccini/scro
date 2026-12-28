/**
 * The telemetry question on the overview (`docs/design/telemetry.md` §4.9):
 * a browser in an EU time zone reports its place, the question shows as the
 * overview's last section on a phone (390×844), with axe, and an answer takes
 * it away for good.
 */
import type { ChildProcess } from "node:child_process"
import { mkdirSync, mkdtempSync, rmSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import axe from "axe-core"
import { Schema } from "effect"
import { type Browser, chromium, type Page } from "playwright-core"
import { afterAll, assert, beforeAll, describe, it } from "vitest"
import { checkHints, checkNoHorizontalOverflow, checkNoNestedInteractive, checkTouchTargets } from "../../../../scripts/browser-a11y-checks.mjs"
import { freePort, signIn, startServer, stopServer } from "./app"

const phone = { width: 390, height: 844 }
const wcag = ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"]
const shotsDir = process.env["SCRO_SHOTS_DIR"]
const inlineLinks = [{ selector: "p a[href], li a[href]:not(.list-row):not(.card-link)", reason: "WCAG 2.5.8 inline sentence links" }]
const AxeResults = Schema.Struct({
  violations: Schema.Array(Schema.Struct({ id: Schema.String, nodes: Schema.Array(Schema.Struct({ target: Schema.Array(Schema.Unknown) })) })),
})

describe("the telemetry question on a phone", () => {
  const scratch = mkdtempSync(join(tmpdir(), "scro-telemetry-browser-"))
  let server: ChildProcess | undefined
  let browser: Browser | undefined
  let page: Page
  let origin = ""

  beforeAll(async () => {
    const port = await freePort()
    origin = `http://localhost:${port}`
    const started = await startServer(port, join(scratch, "scro.db"), { SCRO_GATE_TELEMETRY: "on" })
    server = started.server
    browser = await chromium.launch()
    const context = await browser.newContext({ viewport: phone, isMobile: true, hasTouch: true, timezoneId: "Europe/Ljubljana" })
    page = await context.newPage()
    await signIn(page, origin, started.vault, "/")
  })

  afterAll(async () => {
    await browser?.close()
    if (server !== undefined) await stopServer(server)
    rmSync(scratch, { recursive: true, force: true })
  })

  const shoot = async (name: string) => {
    if (shotsDir === undefined || shotsDir === "") return
    mkdirSync(shotsDir, { recursive: true })
    for (const viewport of [{ width: 1280, height: 800 }, phone]) {
      await page.setViewportSize(viewport)
      for (const colorScheme of ["dark", "light"] as const) {
        await page.emulateMedia({ colorScheme, reducedMotion: "reduce" })
        await page.screenshot({ path: join(shotsDir, `${name}-${viewport.width}-${colorScheme}.png`), fullPage: true })
      }
    }
  }

  it("asks a browser in the EU, last on the overview, and an answer stands", async () => {
    const question = page.getByRole("region", { name: "Send weekly usage counts to scro?" })
    await question.waitFor()
    assert.isTrue(await question.evaluate((card) => card.nextElementSibling === null), "the question is not the last section")
    assert.deepStrictEqual(await checkHints(page), [])
    assert.deepStrictEqual(await checkNoNestedInteractive(page), [])
    assert.isTrue((await checkNoHorizontalOverflow(page)).ok)
    assert.deepStrictEqual((await checkTouchTargets(page, { waivers: inlineLinks })).failures, [])
    for (const colorScheme of ["dark", "light"] as const) {
      await page.emulateMedia({ colorScheme, reducedMotion: "reduce" })
      await page.evaluate(axe.source)
      const results = Schema.decodeUnknownSync(AxeResults)(await page.evaluate(`axe.run(document, { runOnly: { type: "tag", values: ${JSON.stringify(wcag)} } })`))
      assert.deepStrictEqual(results.violations, [], `axe, ${colorScheme}`)
    }
    await shoot("telemetry-question")
    await question.getByRole("button", { name: "About weekly usage counts" }).click()
    await question.getByRole("link", { name: "The counter list" }).waitFor()
    await shoot("telemetry-question-hint")
    await page.keyboard.press("Escape")

    await question.getByRole("button", { name: "Don't send" }).click()
    await question.waitFor({ state: "detached" })
    await page.reload()
    await page.getByRole("heading", { name: "Overview" }).waitFor()
    await page.waitForLoadState("networkidle")
    assert.strictEqual(await question.count(), 0, "the question came back after an answer")
  })
})
