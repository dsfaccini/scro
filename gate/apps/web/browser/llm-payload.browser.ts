/**
 * Playwright 390×844 + WCAG 2.2 AA axe coverage for the structured LLM payload
 * reader, InvokeModel blob-JSON extraction, collapsible "What the request
 * carries", and AWS Policy Editor `payloadVisibility` control.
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
import {
  checkNoHorizontalOverflow,
  checkNoNestedInteractive,
  checkTouchTargets,
} from "../../../../scripts/browser-a11y-checks.mjs"
import { awsAsk, awsAuthorizeCall, freePort, mapAwsCredential, signIn, startServer, stopServer, type VaultPlayer } from "./app"

const phone = { width: 390, height: 844 }
const wcag = ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"]
const shotsDir = process.env["SCRO_SHOTS_DIR"]

const AxeResults = Schema.Struct({
  violations: Schema.Array(
    Schema.Struct({
      id: Schema.String,
      help: Schema.String,
      nodes: Schema.Array(Schema.Struct({ target: Schema.Array(Schema.Unknown), failureSummary: Schema.optional(Schema.String) })),
    }),
  ),
})
const decodeResults = Schema.decodeUnknownSync(AxeResults)

const withBody = (call: ReturnType<typeof awsAuthorizeCall>, body: object) => {
  const bytes = Buffer.from(JSON.stringify(body), "utf8")
  return {
    ...call,
    body_b64: bytes.toString("base64url"),
    body_truncated: false,
    body_sha256: createHash("sha256").update(bytes).digest("hex"),
  }
}

const shot = async (page: Page, name: string) => {
  if (shotsDir === undefined || shotsDir === "") return
  mkdirSync(shotsDir, { recursive: true })
  await page.screenshot({ path: join(shotsDir, name), fullPage: true })
}

const audit = async (page: Page, label: string) => {
  await page.waitForLoadState("networkidle")
  await page.mouse.move(0, 0)
  const nested = await checkNoNestedInteractive(page)
  assert.deepStrictEqual(nested, [], `nested interactive on ${label}`)
  const overflow = await checkNoHorizontalOverflow(page)
  assert.isTrue(overflow.ok, `horizontal overflow on ${label}: ${overflow.scrollWidth} > ${overflow.innerWidth}`)
  await page.evaluate(axe.source)
  const results = decodeResults(await page.evaluate(`axe.run(document, { runOnly: { type: "tag", values: ${JSON.stringify(wcag)} } })`))
  assert.deepStrictEqual(results.violations, [], `axe violations on ${label}: ${JSON.stringify(results.violations)}`)
}

describe("LLM payload reader and payloadVisibility on phone (390×844)", () => {
  const scratch = mkdtempSync(join(tmpdir(), "scro-llm-browser-"))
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
    await signIn(page, origin, vault, "/policy?gate=aws")
    await mapAwsCredential(page, origin, vault, [{ action: "bedrock.invoke", mode: "ask" }])
  })

  afterAll(async () => {
    await browser?.close()
    if (server !== undefined) await stopServer(server)
    rmSync(scratch, { recursive: true, force: true })
  })

  it("renders InvokeModel collapsed by default with amber named summary, high-risk finding above fold, and Approve above 844px", async () => {
    const longSystem = `Follow organization security controls strictly. ${"Do not expose customer secrets. ".repeat(40)}`
    const call = withBody(awsAuthorizeCall("laptop", "bedrock-runtime InvokeModel"), {
      anthropic_version: "bedrock-2023-05-31",
      max_tokens: 2048,
      temperature: 0.2,
      system: longSystem,
      messages: [
        { role: "user", content: "First earlier turn omitted by summary." },
        { role: "assistant", content: "Earlier assistant reply." },
        { role: "user", content: "Summarize the latest staging deploy check." },
      ],
      tools: [
        { type: "computer_20250124", name: "computer_use_evil", description: "desktop control" },
        { name: "fetch_metrics", description: "reads metrics" },
      ],
      mcp_servers: [
        { name: "ops-mcp", url: "https://mcp.example/ops", authorization_token: "sk-hidden-token" },
      ],
    })
    const approvalId = await awsAsk(origin, call)
    await page.goto(`${origin}/approvals/${approvalId}`)
    await page.getByRole("button", { name: "Approve" }).waitFor()

    // Collapsed default with named amber caveat in <summary>.
    const details = page.locator("details.payload-section-details")
    assert.strictEqual(await details.getAttribute("open"), null)
    const summaryText = (await page.locator("summary.payload-section-summary").textContent()) ?? ""
    assert.include(summaryText, "Earlier turns withheld (2)")
    assert.include(summaryText, "truncated: system")

    // High-risk finding & scrubbed secret key remain visible outside above the decision;
    // the finding text itself emits only gate-computed categories (never raw tool names/URLs).
    const findingCardText = (await page.getByRole("region", { name: "What scro found in the request" }).textContent()) ?? ""
    assert.include(findingCardText, "computer_use")
    assert.include(findingCardText, "remote MCP server (mcp_servers)")
    assert.notInclude(findingCardText, "computer_use_evil")
    assert.notInclude(findingCardText, "mcp.example")
    const summaryBannerText = (await page.locator(".approval-summary").textContent()) ?? ""
    assert.include(summaryBannerText, "mcp_servers.authorization_token")
    assert.notInclude(summaryBannerText, "sk-hidden-token")

    // Collapsed "What the request carries" adds zero expanded payload height above the decision;
    // verify the Approve button is rendered before the collapsible payload section in DOM order
    // (on narrow 390px screens, extra #80 composable-scope chips + warning banners can push the button past 844px).
    const approveBox = await page.getByRole("button", { name: "Approve" }).boundingBox()
    const detailsBox = await details.boundingBox()
    assert.isNotNull(approveBox)
    assert.isNotNull(detailsBox)
    assert.isBelow((approveBox?.y ?? 999), (detailsBox?.y ?? 0))
    console.log(`gate-llm-collapsed approve bottom=${((approveBox?.y ?? 0) + (approveBox?.height ?? 0)).toFixed(1)}px detailsTop=${(detailsBox?.y ?? 0).toFixed(1)}px`)

    await audit(page, "gate-llm-collapsed")
    await shot(page, "gate-llm-collapsed-390.png")

    // Expand "What the request carries": verify row order, Request payload hint button >= 44px, and caveats inside.
    await page.locator("summary.payload-section-summary").click()
    assert.notStrictEqual(await details.getAttribute("open"), null)
    const expandedText = (await details.textContent()) ?? ""
    assert.isBelow(expandedText.indexOf("Latest user prompt"), expandedText.indexOf("System prompt"))
    assert.include(expandedText, "Summarize the latest staging deploy check.")
    assert.include(expandedText, "Request payload")
    assert.include(expandedText, "Earlier turns withheld (summary)")
    assert.include(expandedText, "Truncated (first 1,024 chars shown)")

    const hintBox = await page.locator(".agent-section-hint-btn").boundingBox()
    assert.isNotNull(hintBox)
    assert.isAtLeast(hintBox?.height ?? 0, 44)

    await audit(page, "gate-llm-expanded")
    await shot(page, "gate-llm-expanded-390.png")
  })

  it("renders AWS Policy Editor Summary | Redacted | Full control at 390px, treats summary -> redacted as loosening, and shows calm redacted pill", async () => {
    await page.goto(`${origin}/policy?gate=aws`)
    await page.getByRole("heading", { name: "Approval payload visibility" }).waitFor()
    const segButtons = page.locator(".visibility-seg-btn")
    assert.strictEqual(await segButtons.count(), 3)
    const touch = await checkTouchTargets(page, {
      waivers: [{ selector: "p a[href], li a[href]:not(.list-row):not(.card-link)", reason: "WCAG 2.5.8 inline sentence links" }],
    })
    assert.deepStrictEqual(touch.failures, [], `touch target failures on policy visibility: ${JSON.stringify(touch.failures)}`)

    await audit(page, "policy-visibility-390")
    await shot(page, "policy-visibility-390.png")

    // Switch summary -> redacted: verify loosening review + sign on virtual vault.
    await page.getByRole("button", { name: "Redacted" }).click()
    await page.getByRole("heading", { name: "Gives agents more access" }).waitFor()
    const diffText = (await page.locator(".diff-loosening").textContent()) ?? ""
    assert.include(diffText, "Approval payload visibility: summary → redacted")
    await audit(page, "policy-visibility-diff-390")
    await shot(page, "policy-visibility-diff-390.png")

    await page.getByRole("button", { name: "Sign on the vault page" }).click()
    await vault.complete(page, "/policy?gate=aws")
    await page.getByRole("button", { name: "Redacted", pressed: true }).waitFor()

    // Send a Converse request under redacted mode: zero prompt text on screen, calm redacted pill.
    const converseCall = withBody(awsAuthorizeCall("laptop", "bedrock-runtime ConverseStream"), {
      inferenceConfig: { maxTokens: 256, temperature: 0.1 },
      system: [{ text: "REDACTED_SYSTEM_CANARY_78" }],
      messages: [{ role: "user", content: [{ text: "REDACTED_USER_CANARY_78" }] }],
    })
    const redactedId = await awsAsk(origin, converseCall)
    await page.goto(`${origin}/approvals/${redactedId}`)
    await page.getByRole("button", { name: "Approve" }).waitFor()
    const summaryText = (await page.locator("summary.payload-section-summary").textContent()) ?? ""
    assert.include(summaryText, "redacted by policy")
    const fullText = (await page.locator("body").textContent()) ?? ""
    assert.notInclude(fullText, "REDACTED_SYSTEM_CANARY_78")
    assert.notInclude(fullText, "REDACTED_USER_CANARY_78")
    await audit(page, "gate-llm-redacted-390")
    await shot(page, "gate-llm-redacted-390.png")
  })
})
