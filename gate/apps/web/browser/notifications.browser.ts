/**
 * The real service worker, `public/sw.js`, in headless Chromium: the root
 * asks it for a sweep when a page opens and when it comes back into view,
 * and the worker reads the waiting list with the page's session and badges
 * its count. What a sweep closes is
 * `src/server/notify/service-worker.test.ts`: the headless shell refuses
 * notification permission, and no CI runner has an iPhone (the iOS facts are
 * in the root `DECISIONS.md`, C193).
 */
import type { ChildProcess } from "node:child_process"
import { mkdtempSync, rmSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { Schema } from "effect"
import { type Browser, chromium, type Page, type Worker } from "playwright-core"
import { afterAll, assert, beforeAll, describe, it } from "vitest"
import { authorizeCall, freePort, holdAuthorize, signIn, startServer, stopServer, type VaultPlayer } from "./app"
import { setRoute } from "./route"

// The headless shell's renderer crashes on the Badging API in a service
// worker; the worker records the counts instead.
const badgeRecorder = `self.badges = []
for (const name of ["setAppBadge", "clearAppBadge"]) {
  Object.defineProperty(self.navigator, name, { value: async (count) => void self.badges.push(count ?? 0) })
}
`

describe("notifications", () => {
  const scratch = mkdtempSync(join(tmpdir(), "scro-browser-"))
  const held = new AbortController()
  const errors: Array<string> = []
  let server: ChildProcess | undefined
  let browser: Browser | undefined
  let page: Page
  let worker: Worker
  let origin = ""
  let vault: VaultPlayer

  beforeAll(async () => {
    const port = await freePort()
    origin = `http://localhost:${port}`
    const started = await startServer(port, join(scratch, "scro.db"))
    server = started.server
    vault = started.vault
    browser = await chromium.launch()
    const context = await browser.newContext()
    await setRoute(context, `${origin}/sw.js`, async (route) => {
      const response = await route.fetch()
      await route.fulfill({ response, body: badgeRecorder + (await response.text()) })
    })
    page = await context.newPage()
    page.on("pageerror", (error) => errors.push(error.message))
    page.on("console", (m) => /Content Security Policy|Refused to/i.test(m.text()) && errors.push(m.text()))
    await signIn(page, origin, vault, "/approvals")
  })

  afterAll(async () => {
    held.abort()
    await browser?.close()
    if (server !== undefined) await stopServer(server)
    rmSync(scratch, { recursive: true, force: true })
  })

  /** The approval ids of the service worker's next read of the waiting list, and its count, once `act` ran. */
  const sweepRead = async (act: () => Promise<unknown>) => {
    // The page reads the list too; only the worker's read is the sweep's.
    const read = page.context().waitForEvent("response", (r) => r.url() === `${origin}/api/waiting` && r.request().serviceWorker() === worker)
    await act()
    const response = await read
    const list = Schema.decodeUnknownSync(Schema.Struct({ count: Schema.Number, items: Schema.Array(Schema.Struct({ id: Schema.String })) }))(
      await response.json(),
    )
    return { count: list.count, ids: list.items.flatMap((item) => (item.id.startsWith("approval:") ? [item.id.slice("approval:".length)] : [])) }
  }

  /** The counts the service worker set on the app's icon, 0 for a clear, once its sweep ran. */
  const badges = async (count: number) => {
    for (let tries = 1; ; tries++) {
      const set = Schema.decodeUnknownSync(Schema.Array(Schema.Number))(await worker.evaluate((): unknown => Reflect.get(self, "badges")))
      if (set.length >= count || tries === 50) return set
      await page.waitForTimeout(100)
    }
  }

  it("the root asks the service worker for a sweep on open and on return; the worker reads the waiting list with the session and badges its count", async () => {
    for (const repo of ["octo/web", "octo/api"]) {
      const body = JSON.stringify({ name: "release", description: "", color: "ff0000" })
      await holdAuthorize(origin, authorizeCall("laptop", "POST", `https://api.github.com/repos/${repo}/labels`, body), held.signal)
    }
    await page.goto(`${origin}/approvals`)
    await page.locator("a[href^='/approvals/apr_']").nth(1).waitFor()
    const ids = await page
      .locator("a[href^='/approvals/apr_']")
      .evaluateAll((links) => links.map((link) => link.getAttribute("href")?.replace("/approvals/", "") ?? ""))
    // The Approvals page's "Turn on" registers it with a push subscription, which needs a push service.
    const registered = page.context().waitForEvent("serviceworker")
    await page.evaluate(async () => {
      await navigator.serviceWorker.register("/sw.js", { scope: "/" })
      await navigator.serviceWorker.ready
    })
    worker = await registered

    // The app opens.
    const opened = await sweepRead(() => page.reload())
    assert.strictEqual(opened.count, 2)
    assert.sameMembers(opened.ids, ids)
    assert.deepStrictEqual(await badges(1), [2])

    // Denied in the app; the app comes back into view.
    const [denied, pending] = ids
    const status = await page.evaluate(
      (approvalId) =>
        fetch("/api/approvals/deny", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ approvalId }) }).then(
          (r) => r.status,
        ),
      denied,
    )
    assert.strictEqual(status, 200)
    const returned = await sweepRead(() => page.evaluate(() => document.dispatchEvent(new Event("visibilitychange"))))
    assert.deepStrictEqual(returned, { count: 1, ids: [pending] })
    assert.deepStrictEqual(await badges(2), [2, 1])
    assert.deepStrictEqual(errors, [])
  })
})
