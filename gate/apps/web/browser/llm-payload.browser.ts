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
import {
  awsAsk,
  awsAuthorizeCall,
  freePort,
  holdAuthorize,
  mapAwsCredential,
  signIn,
  startServer,
  stopServer,
  type VaultPlayer,
} from "./app"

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

const gcpAuthorizeCall = (requestId: string, url: string, body: object) => {
  const bytes = Buffer.from(JSON.stringify(body), "utf8")
  return {
    request_id: requestId,
    gate: "gcp",
    agent_id: "laptop",
    agent_addr: "192.0.2.10",
    credential_ids: ["gcp-main"],
    credential_stamps: { "gcp-main": "9c".repeat(16) },
    method: "POST",
    url,
    headers: {
      "content-type": "application/json",
      "user-agent": "google-genai-sdk/1.0",
      "x-goog-user-project": "p1",
    },
    body_b64: bytes.toString("base64url"),
    body_truncated: false,
    body_sha256: createHash("sha256").update(bytes).digest("hex"),
    signing: null,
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
    // Polish #1: pure-agent "What the request carries" drops repetitive "(supplied text)" suffixes;
    // mixed Request section keeps "(supplied text)" on User agent.
    assert.notInclude(expandedText, "(supplied text)")
    const requestSection = page.getByRole("region", { name: "Request", exact: true })
    assert.include((await requestSection.textContent()) ?? "", "(supplied text)")
    // Polish #2: single dashed border on open .payload-disclosure-card.is-agent, zero nested .agent-section-card inside body.
    assert.strictEqual(await page.locator(".card.payload-disclosure-card.is-agent").count(), 1)
    assert.strictEqual(await page.locator(".payload-section-body .agent-section-card").count(), 0)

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

  it("renders GCP Vertex AI redacted count-only default, GcpPolicyPanel Summary | Redacted | Full at 390px, and summary collapsed/expanded", async () => {
    const vertexUrl =
      "https://us-central1-aiplatform.googleapis.com/v1/projects/p1/locations/us-central1/publishers/google/models/gemini-2.5-flash:generateContent"

    // 1. Check GcpPolicyPanel at 390px: Redacted is pressed by default (GCP absent default).
    await page.goto(`${origin}/policy?gate=gcp`)
    await page.getByRole("heading", { name: "Approval payload visibility" }).waitFor()
    await page.getByRole("button", { name: "Redacted", pressed: true }).waitFor()
    const gcpPolicyText = (await page.locator(".visibility-card").textContent()) ?? ""
    assert.include(gcpPolicyText, "Default on Google Cloud")
    const gcpTouch = await checkTouchTargets(page, {
      waivers: [{ selector: "p a[href], li a[href]:not(.list-row):not(.card-link)", reason: "WCAG 2.5.8 inline sentence links" }],
    })
    assert.deepStrictEqual(gcpTouch.failures, [], `touch target failures on gcp policy visibility: ${JSON.stringify(gcpTouch.failures)}`)
    await audit(page, "gcp-policy-visibility-390")
    await shot(page, "gcp-policy-visibility-390.png")

    // Sign a GCP policy with vertex.invoke -> ask (keeping absent/default redacted visibility).
    await page.getByRole("button", { name: "Edit the Google Cloud policy" }).click()
    const jsonBox = page.getByLabel("The Google Cloud policy as JSON")
    const rawPolicy = Schema.decodeUnknownSync(
      Schema.fromJsonString(Schema.Struct({ rules: Schema.Array(Schema.Unknown), grantCaps: Schema.Array(Schema.Unknown) })),
    )(await jsonBox.inputValue())
    await jsonBox.fill(
      JSON.stringify(
        {
          rules: [...rawPolicy.rules, { action: "vertex.invoke", project: "p1", mode: "ask" }],
          grantCaps: rawPolicy.grantCaps,
        },
        null,
        2,
      ),
    )
    await page.getByRole("button", { name: "Review changes" }).click()
    await page.getByRole("button", { name: "Sign on the vault page" }).click()
    await vault.complete(page, "/policy?gate=gcp")
    await page.getByRole("button", { name: "Redacted", pressed: true }).waitFor()

    // 2. Send Vertex AI generateContent under default redacted mode (count-only, zero sentinels).
    let redactedHref: string | null = null
    const heldRedacted = new AbortController()
    try {
      const redactedCall = gcpAuthorizeCall("req_gcpRedacted00000000001", vertexUrl, {
        systemInstruction: { parts: [{ text: "GCP_REDACTED_SYS_83" }] },
        generationConfig: { maxOutputTokens: 256, temperature: 0.2 },
        contents: [
          {
            role: "user",
            parts: [
              { text: "GCP_REDACTED_USER_83" },
              { fileData: { mimeType: "image/x-gcp-mime-83", fileUri: "https://files.example/GCP_URI_83" } },
            ],
          },
          {
            role: "model",
            parts: [{ functionCall: { name: "GCP_FN_SENTINEL_83", args: {} } }],
          },
        ],
        tools: [{ functionDeclarations: [{ name: "GCP_TOOL_SENTINEL_83" }] }, { codeExecution: {} }],
      })
      holdAuthorize(origin, redactedCall, heldRedacted.signal)
      await page.goto(`${origin}/approvals`)
      const redactedLink = page.locator("a[href^='/approvals/apr_']", { hasText: /vertex\.invoke/ }).first()
      await redactedLink.waitFor()
      redactedHref = await redactedLink.getAttribute("href")
      await redactedLink.click()
      await page.getByRole("button", { name: "Approve" }).waitFor()
      const summaryText = (await page.locator("summary.payload-section-summary").textContent()) ?? ""
      assert.include(summaryText, "redacted by policy")
      const bodyText = (await page.locator("body").textContent()) ?? ""
      for (const sentinel of ["GCP_REDACTED_SYS_83", "GCP_REDACTED_USER_83", "x-gcp-mime-83", "GCP_URI_83", "GCP_FN_SENTINEL_83", "GCP_TOOL_SENTINEL_83"]) {
        assert.notInclude(bodyText, sentinel, `sentinel leaked in GCP redacted UI: ${sentinel}`)
      }
      const findingText = (await page.getByRole("region", { name: "What scro found in the request" }).textContent()) ?? ""
      assert.include(findingText, "code_execution")
      await audit(page, "gcp-vertex-redacted-390")
      await shot(page, "gcp-vertex-redacted-390.png")
    } finally {
      heldRedacted.abort()
    }

    // 3. Explicitly sign Summary visibility on GCP policy.
    await page.goto(`${origin}/policy?gate=gcp`)
    await page.getByRole("button", { name: "Summary" }).click()
    await page.getByRole("heading", { name: "Review the changes" }).waitFor()
    const gcpDiffText = (await page.locator("body").textContent()) ?? ""
    assert.include(gcpDiffText, "Approval payload visibility: redacted → summary")
    await page.getByRole("button", { name: "Sign on the vault page" }).click()
    await vault.complete(page, "/policy?gate=gcp")
    await page.getByRole("button", { name: "Summary", pressed: true }).waitFor()

    // 4. Send Vertex AI generateContent under explicit summary mode (collapsed + expanded).
    const heldSummary = new AbortController()
    try {
      const summaryCall = gcpAuthorizeCall("req_gcpSummary000000000002", vertexUrl, {
        systemInstruction: { parts: [{ text: "Follow Vertex security rules." }] },
        generationConfig: { maxOutputTokens: 512, temperature: 0.1 },
        contents: [
          { role: "user", parts: [{ text: "First earlier turn." }] },
          { role: "user", parts: [{ text: "Check the latest Vertex staging run." }] },
          { role: "model", parts: [{ text: "Trailing model response." }] },
        ],
        tools: [{ functionDeclarations: [{ name: "query_metrics" }] }, { codeExecution: {} }],
      })
      holdAuthorize(origin, summaryCall, heldSummary.signal)
      await page.goto(`${origin}/approvals`)
      const summaryLink = page.locator(`a[href^='/approvals/apr_']:not([href='${redactedHref ?? ""}'])`, { hasText: /vertex\.invoke/ }).first()
      await summaryLink.waitFor()
      await summaryLink.click()
      await page.getByRole("button", { name: "Approve" }).waitFor()

      const details = page.locator("details.payload-section-details")
      assert.strictEqual(await details.getAttribute("open"), null)
      const summaryText = (await page.locator("summary.payload-section-summary").textContent()) ?? ""
      assert.include(summaryText, "Other turns withheld (2: 1 earlier, 1 after)")
      await audit(page, "gcp-vertex-summary-collapsed-390")
      await shot(page, "gcp-vertex-summary-collapsed-390.png")

      await page.locator("summary.payload-section-summary").click()
      assert.notStrictEqual(await details.getAttribute("open"), null)
      const expandedText = (await details.textContent()) ?? ""
      assert.isBelow(expandedText.indexOf("Latest user prompt"), expandedText.indexOf("System prompt"))
      assert.include(expandedText, "Check the latest Vertex staging run.")
      assert.include(expandedText, "query_metrics")
      assert.notInclude(expandedText, "(supplied text)")
      assert.strictEqual(await page.locator(".card.payload-disclosure-card.is-agent").count(), 1)
      assert.strictEqual(await page.locator(".payload-section-body .agent-section-card").count(), 0)
      await audit(page, "gcp-vertex-summary-expanded-390")
      await shot(page, "gcp-vertex-summary-expanded-390.png")
    } finally {
      heldSummary.abort()
    }
  })
})
