/**
 * The Session Syncer broker gate's approval pages and policy page on a phone
 * (390×844), with axe: an ephemeral and a controller enroll, a directory, a
 * revoke, a pending device, and a rule's draft and review.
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
import { directoryBody, enrollBody } from "../../../packages/core/src/ssbroker/requests.fixture"
import { authorizeCall, freePort, holdAuthorize, signIn, startServer, stopServer, type VaultPlayer } from "./app"
import { pickWord, says } from "./ask"

const phone = { width: 390, height: 844 }
const wcag = ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"]
const shotsDir = process.env["SCRO_SHOTS_DIR"]
const inlineLinks = [{ selector: "p a[href], li a[href]:not(.list-row):not(.card-link)", reason: "WCAG 2.5.8 inline sentence links" }]

const AxeResults = Schema.Struct({
  violations: Schema.Array(Schema.Struct({ id: Schema.String, nodes: Schema.Array(Schema.Struct({ target: Schema.Array(Schema.Unknown) })) })),
})
const PolicyJson = Schema.fromJsonString(Schema.Struct({ rules: Schema.Array(Schema.Unknown), grantCaps: Schema.Array(Schema.Unknown) }))

const broker = "broker-admin.example.com"

const adminCall = (method: string, path: string, body?: object) => ({
  ...authorizeCall("laptop", method, `https://${broker}/v1/admin/${path}`, body === undefined ? "" : JSON.stringify(body), "ss-broker-main"),
  gate: "ssbroker",
  headers: { "content-type": "application/json" },
})

describe("the broker gate on a phone", () => {
  const scratch = mkdtempSync(join(tmpdir(), "scro-ssbroker-browser-"))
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
    await signIn(page, origin, vault, "/policy?gate=ssbroker")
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

  /** The approval page says `warning` in the open, not in a fold. */
  const warns = async (warning: string) => {
    const note = page.locator(".ask-notes .ask-note", { hasText: warning })
    assert.strictEqual(await note.count(), 1, warning)
    assert.isTrue(await note.isVisible(), warning)
  }

  it("opens an ephemeral enroll with this request only, and offers the same machine for a while or from now on", async () => {
    await holdAuthorize(origin, adminCall("POST", "enroll", enrollBody()), held.signal)
    await openApproval(/ci-runner-01/)
    const text = await page.locator("main").innerText()
    for (const shown of ["ci-runner-01", "ephemeral", "acme/api, acme/web", "2027-01-05 12:00 UTC", "e213e60038ea9150"]) assert.include(text, shown)
    assert.match(await says(page), /enroll ci-runner-01 as ephemeral just once$/)
    assert.notInclude(await says(page), "with any keys")
    await check("ssbroker-enroll-ephemeral-390")
    await pickWord(page, "How long", /^for 1 h/)
    assert.include(await says(page), "enroll ci-runner-01 as ephemeral, with any keys")
    await check("ssbroker-enroll-ephemeral-1h-390")
    await pickWord(page, "How long", /^from now on/)
    assert.include(await says(page), "enroll ci-runner-01 as ephemeral, with any keys, projects and expiry")
    await check("ssbroker-enroll-ephemeral-from-now-on-390")
  })

  it("warns of a controller, and offers this request only", async () => {
    await holdAuthorize(origin, adminCall("POST", "enroll", enrollBody({ host_id: "laptop-2", tier: "controller", expires_at_ms: null, allowed_projects: null })), held.signal)
    await openApproval(/laptop-2/)
    await warns("A controller can send instructions to all your other machines, as you.")
    await warns("If this machine is already enrolled, approving replaces its keys, token and tier, and undoes a revoke.")
    await check("ssbroker-enroll-controller-390")
  })

  it("shows a directory, a revoke and a pending device", async () => {
    await holdAuthorize(origin, adminCall("POST", "directory", directoryBody()), held.signal)
    await openApproval(/directory/)
    const directory = await page.locator("main").innerText()
    for (const shown of ["Machine laptop", "feeef59530e4f964", "revoked from 2026-12-20 00:00 UTC", "0011223344556677"]) assert.include(directory, shown)
    await warns("This replaces the whole directory: machines trust only what it lists. scro does not check its signature or compare it with the last one.")
    await check("ssbroker-directory-390")

    await holdAuthorize(origin, adminCall("POST", "revoke", { host_id: "buildbox", tier: "worker_box" }), held.signal)
    await openApproval(/buildbox/)
    await warns("The broker disconnects this machine and refuses it until it is enrolled again.")
    await check("ssbroker-revoke-390")

    await holdAuthorize(origin, adminCall("DELETE", "pending-devices/dev-0a1b2c3d"), held.signal)
    await openApproval(/dev-0a1b2c3d/)
    await check("ssbroker-pending-device-390")
  })

  it("lists the policy's rules, and reviews a rule for one test machine name", async () => {
    await page.goto(`${origin}/policy?gate=ssbroker`)
    await page.getByRole("button", { name: "Edit the Session Syncer broker policy" }).waitFor()
    await check("ssbroker-policy-390")
    await page.getByRole("button", { name: "Edit the Session Syncer broker policy" }).click()
    const json = page.locator("textarea.policy-json")
    const policy = Schema.decodeUnknownSync(PolicyJson)(await json.inputValue())
    const rule = { action: "broker.machine.enroll", host: "ci-*", tier: "ephemeral", mode: "allow" }
    await json.fill(JSON.stringify({ ...policy, rules: [...policy.rules, rule] }, null, 2))
    await check("ssbroker-policy-draft-390")
    await page.getByRole("button", { name: "Review changes" }).click()
    await page.getByRole("button", { name: "Sign on the vault page" }).waitFor()
    assert.include(await page.locator("main").innerText(), "ci-*")
    await check("ssbroker-policy-review-390")
  })
})
