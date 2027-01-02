/**
 * The generic gate's approval page on a phone (390×844), with axe: a delete an
 * ask rule holds, its grants, one that keeps the request's body, and a route
 * that approves one request at a time (C-route-grants).
 */
import type { ChildProcess } from "node:child_process"
import { mkdirSync, mkdtempSync, rmSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import axe from "axe-core"
import { Schema } from "effect"
import { type Browser, chromium, type Page } from "playwright-core"
import { afterAll, assert, beforeAll, describe, it } from "vitest"
import { checkDecisionScreen, checkNoHorizontalOverflow, checkNoNestedInteractive, checkTouchTargets } from "../../../../scripts/browser-a11y-checks.mjs"
import { authorizeCall, freePort, holdAuthorize, signIn, startServer, stopServer, type VaultPlayer } from "./app"
import { choices, pickWord, says } from "./ask"

const phone = { width: 390, height: 844 }
const wcag = ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"]
const shotsDir = process.env["SCRO_SHOTS_DIR"]
const inlineLinks = [{ selector: "p a[href], li a[href]:not(.list-row):not(.card-link)", reason: "WCAG 2.5.8 inline sentence links" }]

const AxeResults = Schema.Struct({
  violations: Schema.Array(Schema.Struct({ id: Schema.String, nodes: Schema.Array(Schema.Struct({ target: Schema.Array(Schema.Unknown) })) })),
})

const send = (method: string, url: string, askRule: string, body = "") => ({
  ...authorizeCall("laptop", method, url, body, "example-key"),
  gate: "route",
  headers: body === "" ? {} : { "content-type": "application/json" },
  ask_rule: askRule,
})

describe("the generic gate on a phone", () => {
  const scratch = mkdtempSync(join(tmpdir(), "scro-route-browser-"))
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

  /** Layout, targets and axe in both color schemes, and a screenshot with `SCRO_SHOTS_DIR`. */
  const check = async (name: string) => {
    await page.waitForLoadState("networkidle")
    assert.deepStrictEqual(await checkNoNestedInteractive(page), [], `nested interactive on ${name}`)
    const overflow = await checkNoHorizontalOverflow(page)
    assert.isTrue(overflow.ok, `horizontal overflow on ${name}: ${overflow.scrollWidth} > ${overflow.innerWidth}`)
    assert.deepStrictEqual((await checkTouchTargets(page, { waivers: inlineLinks })).failures, [], `touch targets on ${name}`)
    for (const colorScheme of ["dark", "light"] as const) {
      await page.emulateMedia({ colorScheme, reducedMotion: "reduce" })
      assert.deepStrictEqual(await checkDecisionScreen(page), [], `decision screen on ${name}, ${colorScheme}`)
      await page.evaluate(axe.source)
      const results = Schema.decodeUnknownSync(AxeResults)(await page.evaluate(`axe.run(document, { runOnly: { type: "tag", values: ${JSON.stringify(wcag)} } })`))
      assert.deepStrictEqual(results.violations, [], `axe on ${name}, ${colorScheme}`)
      if (shotsDir !== undefined && shotsDir !== "") {
        mkdirSync(shotsDir, { recursive: true })
        await page.screenshot({ path: join(shotsDir, `${name}-${colorScheme}-390x844.png`), fullPage: true })
      }
    }
  }

  const open = async (call: ReturnType<typeof send>) => {
    const id = await holdAuthorize(origin, call, held.signal)
    await page.goto(`${origin}/approvals/${id}`)
    await page.getByRole("button", { name: "Review and approve", exact: true }).waitFor()
  }

  it("opens a delete with this request only, and widens it to the ask rule's pattern", async () => {
    await open(send("DELETE", "https://api.example.com/v2/instances/0b7c1f3e-55aa-4c1b-9d0e-3f1f6a2b8c77", "DELETE api.example.com/v2/instances/*"))
    assert.include(await says(page), "send DELETE to api.example.com/v2/instances/0b7c1f3e-55aa-4c1b-9d0e-3f1f6a2b8c77 just once")
    await check("route-delete-once")

    assert.isFalse((await choices(page, "How long")).some((choice) => choice.startsWith("from now on") && !choice.endsWith("!")))
    await pickWord(page, "How long", /^for 1 h/)
    await pickWord(page, "Where", /instances\/\*/)
    assert.include(await says(page), "send DELETE to api.example.com/v2/instances/*")
    await check("route-delete-grant")
  })

  it("says a grant of a request with a body keeps that body", async () => {
    await open(send("POST", "https://api.example.com/v2/instances/i-1/halt?force=true", "POST api.example.com/v2/instances/*/halt", '{"reason":"cleanup"}'))
    await pickWord(page, "How long", /^for 1 h/)
    await pickWord(page, "Where", /instances\/\*\/halt/)
    assert.include(await says(page), "api.example.com/v2/instances/*/halt?force=true")
    assert.include(await page.locator("main").innerText(), "Only with this same body.")
    await check("route-body-grant")
  })

  it("offers no time on a route that approves one request at a time", async () => {
    await open(send("POST", "https://registry.npmjs.org/-/package/left-pad/trust", "POST registry.npmjs.org/-/package/*/trust", "{}"))
    assert.isFalse((await choices(page, "How long")).some((choice) => choice.startsWith("for ") && !choice.endsWith("!")))
    await check("route-no-grant")
  })
})
