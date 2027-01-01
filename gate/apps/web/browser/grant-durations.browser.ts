/**
 * The grant durations a policy offers (C-policy-grant-durations) and a cloud
 * job's approval (C-cloud-job-label) on a phone (390×844), with axe: the
 * person sets the times on the policy page, signs, and the approval offers them.
 */
import type { ChildProcess } from "node:child_process"
import { mkdirSync, mkdtempSync, rmSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import axe from "axe-core"
import { Schema } from "effect"
import { type Browser, chromium, type Page } from "playwright-core"
import { afterAll, assert, beforeAll, describe, it } from "vitest"
import { checkInputFontSizes, checkNoHorizontalOverflow, checkNoNestedInteractive } from "../../../../scripts/browser-a11y-checks.mjs"
import { authorizeCall, freePort, holdAuthorize, signIn, startServer, stopServer, type VaultPlayer } from "./app"
import { choices, pickWord } from "./ask"

const phone = { width: 390, height: 844 }
const wcag = ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"]
const shotsDir = process.env["SCRO_SHOTS_DIR"]

const AxeResults = Schema.Struct({
  violations: Schema.Array(Schema.Struct({ id: Schema.String, nodes: Schema.Array(Schema.Struct({ target: Schema.Array(Schema.Unknown) })) })),
})

describe("a policy's grant durations and a cloud job's approval on a phone", () => {
  const scratch = mkdtempSync(join(tmpdir(), "scro-durations-browser-"))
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
    await signIn(page, origin, vault, "/policy?section=caps")
  })

  afterAll(async () => {
    held.abort()
    await browser?.close()
    if (server !== undefined) await stopServer(server)
    rmSync(scratch, { recursive: true, force: true })
  })

  /** Layout and axe in both color schemes, and a screenshot of each with `SCRO_SHOTS_DIR`. */
  const check = async (name: string) => {
    await page.waitForLoadState("networkidle")
    assert.deepStrictEqual(await checkNoNestedInteractive(page), [], `nested interactive on ${name}`)
    assert.deepStrictEqual(await checkInputFontSizes(page, 16), [], `small inputs on ${name}`)
    const overflow = await checkNoHorizontalOverflow(page)
    assert.isTrue(overflow.ok, `horizontal overflow on ${name}: ${overflow.scrollWidth} > ${overflow.innerWidth}`)
    for (const colorScheme of ["dark", "light"] as const) {
      await page.emulateMedia({ colorScheme, reducedMotion: "reduce" })
      await page.evaluate(axe.source)
      const results = Schema.decodeUnknownSync(AxeResults)(await page.evaluate(`axe.run(document, { runOnly: { type: "tag", values: ${JSON.stringify(wcag)} } })`))
      assert.deepStrictEqual(results.violations, [], `axe on ${name}, ${colorScheme}`)
      if (shotsDir !== undefined && shotsDir !== "") {
        mkdirSync(shotsDir, { recursive: true })
        await page.screenshot({ path: join(shotsDir, `${name}-390-${colorScheme}.png`) })
      }
    }
  }

  it("sets the times offered on the policy page and offers them on a cloud job's approval", async () => {
    await page.goto(`${origin}/policy?section=caps`)
    await page.getByText("Times offered: 15 min, 1 h, 4 h, 8 h, 24 h").waitFor()
    await page.getByRole("button", { name: "Edit the policy" }).click()
    const field = page.getByLabel("Times offered", { exact: true })
    const form = page.locator("form", { has: field })
    await field.fill("30, 120")
    await page.getByRole("button", { name: "Review & sign" }).click()
    await page.getByRole("alert").filter({ hasText: "Give each time a unit, such as 30 min, 2 h." }).waitFor()
    assert.strictEqual(await page.getByRole("heading", { name: "Review the changes" }).count(), 0)
    await check("policy-times-refused")
    await form.getByRole("button", { name: "Use defaults" }).click()
    await page.getByRole("alert").waitFor({ state: "detached" })
    assert.strictEqual(await field.inputValue(), "15 min, 1 h, 4 h, 8 h, 24 h")
    await field.fill("2 h, 30 min")
    await form.getByRole("button", { name: "Set", exact: true }).click()
    await page.getByRole("alert").waitFor({ state: "detached" })
    assert.isTrue(await form.getByRole("button", { name: "Use defaults" }).isEnabled())
    assert.strictEqual(await field.inputValue(), "30 min, 2 h")
    await check("policy-times")

    // Typed and not set: the review holds it.
    await form.getByRole("button", { name: "Use defaults" }).click()
    await field.fill("30 min, 2 h")
    await page.getByRole("button", { name: "Review & sign" }).click()
    await page.getByText("Times offered for a grant: 15 min, 1 h, 4 h, 8 h, 24 h → 30 min, 2 h").waitFor()
    assert.strictEqual(await page.getByRole("heading", { name: "Changes no access" }).count(), 1)
    assert.strictEqual(await page.getByRole("heading", { name: "Gives agents less access" }).count(), 0)
    await check("policy-times-review")
    await page.getByRole("button", { name: "Sign on the vault page" }).click()
    await vault.complete(page, "/policy")

    // This server reads nothing from GitHub, so the request is one whose grant needs no looked-up fact.
    const label = authorizeCall("ci-hello", "POST", "https://api.github.com/repos/octo/hello/labels", JSON.stringify({ name: "triage" }))
    const id = await holdAuthorize(origin, { ...label, instance_id: "jwt:ci:repo:octo/hello:run:42" }, held.signal)
    await page.goto(`${origin}/approvals/${id}`)
    await page.getByRole("button", { name: "Review and approve", exact: true }).waitFor()
    const times = await choices(page, "How long")
    assert.isTrue(times.some((text) => text.startsWith("for 30 min,")), times.join(" | "))
    assert.isTrue(times.some((text) => text.startsWith("for 2 h,")), times.join(" | "))
    assert.isFalse(times.some((text) => text.startsWith("for 15 min")), times.join(" | "))
    await pickWord(page, "How long", /^for 2 h,/)
    await page.locator(".comms-orb").click()
    await page.getByRole("tab", { name: "Payload" }).click()
    await page.locator("details").evaluateAll((all) => all.forEach((d) => d.setAttribute("open", "")))
    const text = await page.locator("main").innerText()
    assert.include(text, "Cloud job")
    assert.notInclude(text, "Machine name")
    const cloudJob = page.getByText("Cloud job", { exact: true }).first()
    await cloudJob.scrollIntoViewIfNeeded()
    await check("approval-cloud-job")
  })
})
