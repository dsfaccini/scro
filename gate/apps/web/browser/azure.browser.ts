/**
 * The Azure gate's pages on a phone (390×844): its policy page and editor,
 * and an approval of a template that runs a script and opens a network rule
 * to any address. Each fits the width and passes axe. With `SCRO_SHOTS_DIR`
 * set, it saves a screenshot of each.
 */
import type { ChildProcess } from "node:child_process"
import { createHash } from "node:crypto"
import { mkdirSync, mkdtempSync, rmSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import axe from "axe-core"
import { Schema } from "effect"
import { type Browser, chromium, type Page } from "playwright-core"
import { afterAll, assert, beforeAll, describe, it } from "vitest"
import { armCall, deploy, group, type Sent, template } from "../../../packages/core/src/azure/requests.fixture"
import { checkNoHorizontalOverflow, checkNoNestedInteractive } from "../../../../scripts/browser-a11y-checks.mjs"
import { freePort, holdAuthorize, signIn, startServer, stopServer } from "./app"

const wcag = ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"]
const shotsDir = process.env["SCRO_SHOTS_DIR"]

const AxeResults = Schema.Struct({ violations: Schema.Array(Schema.Struct({ id: Schema.String, help: Schema.String })) })

const authorizeCall = (requestId: string, sent: Sent) => {
  const bytes = Buffer.from(JSON.stringify(sent.body), "utf8")
  return {
    request_id: requestId,
    gate: "azure",
    agent_id: "laptop",
    agent_addr: "192.0.2.10",
    credential_ids: ["azure-main"],
    credential_stamps: { "azure-main": "9c".repeat(16) },
    method: sent.method,
    url: sent.url,
    headers: { "content-type": "application/json", "user-agent": "AZURECLI/2.80.0", commandname: "deployment group create" },
    body_b64: bytes.toString("base64url"),
    body_truncated: false,
    body_sha256: createHash("sha256").update(bytes).digest("hex"),
    signing: null,
  }
}

const check = async (page: Page, label: string) => {
  await page.waitForLoadState("networkidle")
  assert.deepStrictEqual(await checkNoNestedInteractive(page), [], `nested interactive on ${label}`)
  const overflow = await checkNoHorizontalOverflow(page)
  assert.isTrue(overflow.ok, `horizontal overflow on ${label}: ${overflow.scrollWidth} > ${overflow.innerWidth}`)
  await page.evaluate(axe.source)
  const results = Schema.decodeUnknownSync(AxeResults)(await page.evaluate(`axe.run(document, { runOnly: { type: "tag", values: ${JSON.stringify(wcag)} } })`))
  assert.deepStrictEqual(results.violations, [], `axe violations on ${label}`)
  if (shotsDir === undefined || shotsDir === "") return
  mkdirSync(shotsDir, { recursive: true })
  await page.screenshot({ path: join(shotsDir, `azure-${label}-390.png`), fullPage: true })
}

describe("the Azure gate on a phone", () => {
  const scratch = mkdtempSync(join(tmpdir(), "scro-azure-browser-"))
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
    const context = await browser.newContext({ viewport: { width: 390, height: 844 }, isMobile: true, hasTouch: true })
    page = await context.newPage()
    await signIn(page, origin, started.vault, "/policy?gate=azure")
  })

  afterAll(async () => {
    await browser?.close()
    if (server !== undefined) await stopServer(server)
    rmSync(scratch, { recursive: true, force: true })
  })

  it("shows the policy and its editor", async () => {
    await page.goto(`${origin}/policy?gate=azure`)
    await page.getByRole("button", { name: "Edit the Azure policy" }).waitFor()
    await check(page, "policy")
    await page.getByRole("button", { name: "Edit the Azure policy" }).click()
    await page.locator("textarea.policy-json").waitFor()
    await check(page, "policy-editor")
  })

  it("shows a deployment's approval: what it deploys, the script it runs and the rule open to any address", async () => {
    const rule = { type: "Microsoft.Network/networkSecurityGroups/securityRules", name: "web/ssh", properties: { access: "Allow", direction: "Inbound", sourceAddressPrefix: "*" } }
    const script = { type: "Microsoft.Resources/deploymentScripts", name: "seed", properties: { scriptContent: "az storage blob upload-batch --source ./seed" } }
    const held = new AbortController()
    try {
      await holdAuthorize(origin, authorizeCall("req_azureDeploy00000000001", deploy(template([rule, script]))), held.signal)
      await page.goto(`${origin}/approvals`)
      const link = page.locator("a[href^='/approvals/apr_']", { hasText: /template\.deploy/ }).first()
      await link.waitFor()
      await link.click()
      await page.getByRole("button", { name: "Review and approve" }).waitFor()
      const text = (await page.locator("main").textContent()) ?? ""
      for (const shown of ["deploy template", "Open to any address", "upload-batch", "network.expose", "code.run"]) assert.include(text, shown)
      await check(page, "approval")
    } finally {
      held.abort()
    }
  })
})

describe("the Azure gate's network rule on a phone", () => {
  const scratch = mkdtempSync(join(tmpdir(), "scro-azure-rule-"))
  let server: ChildProcess | undefined
  let browser: Browser | undefined

  afterAll(async () => {
    await browser?.close()
    if (server !== undefined) await stopServer(server)
    rmSync(scratch, { recursive: true, force: true })
  })

  it("shows the rule's terms", async () => {
    const port = await freePort()
    const origin = `http://localhost:${port}`
    const started = await startServer(port, join(scratch, "scro.db"))
    server = started.server
    browser = await chromium.launch()
    const page = await (await browser.newContext({ viewport: { width: 390, height: 844 }, isMobile: true, hasTouch: true })).newPage()
    await signIn(page, origin, started.vault, "/approvals")
    const properties = { access: "Allow", direction: "Inbound", protocol: "Tcp", sourceAddressPrefix: "*", destinationPortRange: "22" }
    const rule = armCall("PUT", `${group}/providers/Microsoft.Network/networkSecurityGroups/web/securityRules/ssh`, { properties })
    const held = new AbortController()
    try {
      await holdAuthorize(origin, authorizeCall("req_azureRule0000000000001", rule), held.signal)
      await page.goto(`${origin}/approvals`)
      const link = page.locator("a[href^='/approvals/apr_']", { hasText: /network\.expose/ }).first()
      await link.waitFor()
      await link.click()
      await page.getByRole("button", { name: "Review and approve" }).waitFor()
      assert.include((await page.locator("main").textContent()) ?? "", "destinationportrange: 22")
      await check(page, "network-rule")
    } finally {
      held.abort()
    }
  })
})
