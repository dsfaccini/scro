/**
 * The loader of a wait (C-brand-loaders): the approval page while its read is
 * held, on a phone and a desktop, light and dark, with and without motion.
 * `SCRO_SHOTS_DIR` keeps the pictures.
 */
import type { ChildProcess } from "node:child_process"
import { mkdirSync, mkdtempSync, rmSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { type Browser, chromium, type Page } from "playwright-core"
import { afterAll, assert, beforeAll, describe, it } from "vitest"
import { authorizeCall, freePort, holdAuthorize, signIn, startServer, stopServer } from "./app"
import { withRoute } from "./route"

const shotsDir = process.env["SCRO_SHOTS_DIR"]
const kinds = ["turn", "trace", "relay"]
const sizes = [
  { name: "phone", viewport: { width: 390, height: 844 } },
  { name: "desktop", viewport: { width: 1280, height: 800 } },
]

describe("the loader of a wait", () => {
  const scratch = mkdtempSync(join(tmpdir(), "scro-loader-browser-"))
  const held = new AbortController()
  let server: ChildProcess | undefined
  let browser: Browser | undefined
  let page: Page
  let origin = ""

  beforeAll(async () => {
    const port = await freePort()
    origin = `http://localhost:${port}`
    const started = await startServer(port, join(scratch, "scro.db"))
    server = started.server
    browser = await chromium.launch()
    page = await (await browser.newContext({ viewport: { width: 390, height: 844 } })).newPage()
    await signIn(page, origin, started.vault, "/approvals")
  })

  afterAll(async () => {
    held.abort()
    await browser?.close()
    if (server !== undefined) await stopServer(server)
    rmSync(scratch, { recursive: true, force: true })
  })

  it("moves while the approval loads, pulses alone under reduced motion, and leaves with the wait", async () => {
    await holdAuthorize(origin, authorizeCall("laptop", "POST", "https://api.github.com/repos/acme/widgets/issues/7/labels", '{"labels":["deploy"]}'), held.signal)
    await page.goto(`${origin}/approvals`)
    const href = await page.locator("a[href^='/approvals/apr_']").first().getAttribute("href")
    assert.isNotNull(href)
    let release = () => {}
    const released = new Promise<void>((resolve) => {
      release = resolve
    })
    await withRoute(
      page,
      (url) => url.pathname === "/api/approval",
      async (route) => {
        await released
        await route.continue()
      },
      async () => {
        await page.goto(`${origin}${href}`, { waitUntil: "commit" })
        await page.locator(".wait-page > .loader[data-kind]").waitFor()
        const mark = page.locator(".wait-page > .loader")
        const kind = await mark.getAttribute("data-kind")
        assert.include(kinds, kind)
        assert.strictEqual(await mark.getAttribute("aria-hidden"), "true")
        assert.strictEqual(await page.getByRole("status").filter({ hasText: "Loading…" }).count(), 1)
        for (const reducedMotion of ["reduce", "no-preference"] as const) {
          for (const colorScheme of ["light", "dark"] as const) {
            await page.emulateMedia({ colorScheme, reducedMotion })
            const names = await mark.evaluate((el) => el.getAnimations({ subtree: true }).map((a) => (a instanceof CSSAnimation ? a.animationName : "other")))
            if (reducedMotion === "reduce") assert.deepStrictEqual(names, ["loader-pulse"])
            else assert.isTrue(names.some((name) => name.startsWith(`loader-${kind}`)), names.join())
            if (shotsDir === undefined || shotsDir === "") continue
            mkdirSync(shotsDir, { recursive: true })
            for (const { name, viewport } of sizes) {
              await page.setViewportSize(viewport)
              // The fade-in is the loader's own one animation; the drawing's never end.
              await mark.evaluate((el) => Promise.all(el.getAnimations().map((a) => a.finished)).then(() => undefined))
              await page.screenshot({ path: join(shotsDir, `loader-${name}-${colorScheme}-${reducedMotion}.png`) })
            }
          }
        }
        assert.strictEqual(await mark.getAttribute("data-kind"), kind, "a redraw keeps the pick")
        release()
        await page.getByRole("button", { name: "Review and approve", exact: true }).waitFor()
        assert.strictEqual(await page.locator(".loader").count(), 0)
      },
    )
  })
})
