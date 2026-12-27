/**
 * The Polar gate's approval pages and policy page on a phone (390×844), with
 * axe: a refund and its grant, a plan change that charges now, and the policy
 * with a rule's draft and review.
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
const PolicyJson = Schema.fromJsonString(Schema.Struct({ rules: Schema.Array(Schema.Unknown), grantCaps: Schema.Array(Schema.Unknown) }))

const order = "00000000-0000-4000-8000-000000000001"
const subscription = "00000000-0000-4000-8000-000000000004"
const product = "00000000-0000-4000-8000-000000000006"
const team = "00000000-0000-4000-8000-000000000007"

const polarSend = (method: string, path: string, body: object) => ({
  ...authorizeCall("laptop", method, `https://api.polar.sh${path}`, JSON.stringify(body), "polar-main"),
  gate: "polar",
  headers: { "content-type": "application/json" },
})

describe("the Polar gate on a phone", () => {
  const scratch = mkdtempSync(join(tmpdir(), "scro-polar-browser-"))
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
    await signIn(page, origin, vault, "/policy?gate=polar")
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
    }
    if (shotsDir !== undefined && shotsDir !== "") {
      mkdirSync(shotsDir, { recursive: true })
      await page.screenshot({ path: join(shotsDir, `${name}.png`), fullPage: true })
    }
  }

  const openApproval = async (text: RegExp) => {
    await page.goto(`${origin}/approvals`)
    await page.locator("a[href^='/approvals/apr_']", { hasText: text }).first().click()
    await page.getByRole("button", { name: "Review and approve", exact: true }).waitFor()
  }

  it("opens a refund with this request only, and states the most a grant can move", async () => {
    await holdAuthorize(origin, polarSend("POST", "/v1/refunds/", { order_id: order, reason: "customer_request", amount: 1250, comment: "Billed twice after the plan change" }), held.signal)
    await openApproval(/refund\.create 12\.50 USD to Ada Example/)
    const text = await page.locator("main").innerText()
    for (const shown of ["12.50 USD plus tax", "Partial: 40.00 USD can be refunded", "10.00 USD", "Pro plan", "Goes on: the refund does not end it", "Billed twice after the plan change"]) assert.include(text, shown)
    assert.include(await says(page), "refund 12.50 USD to Ada Example just once")
    await check("polar-refund-390")

    // Nothing offers a rule: a refund always asks unless the policy page says otherwise.
    assert.isFalse((await choices(page, "How long")).some((choice) => choice.startsWith("from now on") && !choice.endsWith("!")))
    await pickWord(page, "How long", /^for 1 h/)
    assert.include(await says(page), "refund up to 12.50 USD each to Ada Example, at most 125.00 USD in total")
    await pickWord(page, "Where", /^any customer/)
    await check("polar-refund-grant-390")
  })

  it("shows the plan a subscription moves to, and that the amount is unknown", async () => {
    await holdAuthorize(origin, polarSend("PATCH", `/v1/subscriptions/${subscription}`, { product_id: team, seats: 9, proration_behavior: "invoice" }), held.signal)
    await openApproval(/subscription\.change/)
    const text = await page.locator("main").innerText()
    for (const shown of ["Team plan", "99.00 USD", "5 → 9", "scro cannot read"]) assert.include(text, shown)
    await check("polar-plan-change-390")
  })

  it("lists the policy's rules, and reviews a rule for one product", async () => {
    await page.goto(`${origin}/policy?gate=polar`)
    await page.getByRole("button", { name: "Edit the Polar policy" }).waitFor()
    await check("polar-policy-390")
    await page.getByRole("button", { name: "Edit the Polar policy" }).click()
    const json = page.locator("textarea.policy-json")
    const policy = Schema.decodeUnknownSync(PolicyJson)(await json.inputValue())
    await json.fill(JSON.stringify({ ...policy, rules: [...policy.rules, { action: "subscription.cancel", product, mode: "allow" }] }, null, 2))
    await page.getByRole("button", { name: "Review changes" }).click()
    await page.getByRole("button", { name: "Sign on the vault page" }).waitFor()
    assert.include(await page.locator("main").innerText(), product)
    await check("polar-policy-review-390")
  })
})
