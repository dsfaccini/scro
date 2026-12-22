/**
 * The Slack gate's approval page and policy page on a phone (390×844), with
 * axe: the page a post opens with, its switches, a post to a shared channel,
 * and a rule's draft and review.
 */
import type { ChildProcess } from "node:child_process"
import { mkdirSync, mkdtempSync, rmSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import axe from "axe-core"
import { Schema } from "effect"
import { type Browser, chromium, type Page } from "playwright-core"
import { afterAll, assert, beforeAll, describe, it } from "vitest"
import { checkNoHorizontalOverflow, checkNoNestedInteractive, checkTouchTargets } from "../../../../scripts/browser-a11y-checks.mjs"
import { authorizeCall, freePort, holdAuthorize, signIn, startServer, stopServer, type VaultPlayer } from "./app"

const phone = { width: 390, height: 844 }
const wcag = ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"]
const shotsDir = process.env["SCRO_SHOTS_DIR"]
const inlineLinks = [{ selector: "p a[href], li a[href]:not(.list-row):not(.card-link)", reason: "WCAG 2.5.8 inline sentence links" }]

const AxeResults = Schema.Struct({
  violations: Schema.Array(Schema.Struct({ id: Schema.String, nodes: Schema.Array(Schema.Struct({ target: Schema.Array(Schema.Unknown) })) })),
})
const PolicyJson = Schema.fromJsonString(Schema.Struct({ rules: Schema.Array(Schema.Unknown), grantCaps: Schema.Array(Schema.Unknown) }))

const slackPost = (args: object) => ({
  ...authorizeCall("laptop", "POST", "https://slack.com/api/chat.postMessage", JSON.stringify(args), "slack-main"),
  gate: "slack",
  headers: { "content-type": "application/json; charset=utf-8" },
})

describe("the Slack gate on a phone", () => {
  const scratch = mkdtempSync(join(tmpdir(), "scro-slack-browser-"))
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
    await signIn(page, origin, vault, "/policy?gate=slack")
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
    await page.getByRole("button", { name: /approve|^Review: allow/i }).waitFor()
  }
  const group = (name: string) => page.getByRole("group", { name, exact: true })
  const fromNowOn = () => group("For").getByRole("button", { name: "From now on", exact: true })
  const sentence = () => page.locator(".live-sentence").innerText()

  it("opens a reply in a public channel with this request only, and offers where and which actions", async () => {
    holdAuthorize(
      origin,
      slackPost({
        channel: "C0RELEASE1",
        thread_ts: "1700000000.000100",
        text: "Weekly update",
        blocks: [{ type: "section", text: { type: "mrkdwn", text: "Release 2.4 is out. Notes: <https://docs.example/2.4|the changelog>" } }],
      }),
      held.signal,
    )
    await openApproval(/release-notes/)
    const text = await page.locator("main").innerText()
    for (const shown of ["Public channel · 214 members", "Release 2.4 is out. Notes: the changelog ⟨https://docs.example/2.4⟩", "Weekly update"]) assert.include(text, shown)
    const pressed = (name: string) => group("Conversation").getByRole("button", { name, exact: true }).getAttribute("aria-pressed")
    assert.include(await sentence(), "this request once")
    assert.strictEqual(await group("For").getByRole("button", { name: "Once", exact: true }).getAttribute("aria-pressed"), "true")
    await check("slack-post-390")

    await group("Conversation").getByRole("button", { name: "Any public channel" }).click()
    await group("Action").getByRole("button", { name: "Post and edit" }).click()
    assert.strictEqual(await pressed("Any public channel"), "true")
    assert.include(await sentence(), "any public channel")
    await check("slack-post-any-public-390")

    await group("For").getByRole("button", { name: "From now on", exact: true }).click()
    assert.strictEqual(await pressed("Any public channel"), "true")
    assert.include(await sentence(), "in any public channel")
    assert.strictEqual(await group("Action").getByRole("button", { name: "Post and edit" }).getAttribute("aria-disabled"), "true")
    assert.strictEqual(await group("Where").count(), 0)
    await group("Conversation").getByRole("button", { name: "#release-notes" }).click()
    assert.strictEqual(await pressed("#release-notes"), "true")
    assert.include(await sentence(), "in #release-notes while it is a public channel")
    assert.strictEqual(await fromNowOn().getAttribute("aria-pressed"), "true")
    await check("slack-post-from-now-on-390")

    await group("For").getByRole("button", { name: "1 h", exact: true }).click()
    assert.strictEqual(await pressed("#release-notes"), "true")
    await group("Conversation").getByRole("button", { name: "This thread" }).click()
    assert.strictEqual(await group("Action").getByRole("button", { name: "Post and edit" }).getAttribute("aria-disabled"), "true")
    assert.strictEqual(await fromNowOn().getAttribute("aria-disabled"), "true")
    await fromNowOn().click({ force: true })
    await page.getByText("A rule cannot name one thread.").waitFor()
    await check("slack-post-thread-390")
    await page.getByRole("button", { name: "Switch to #release-notes" }).click()
    assert.strictEqual(await pressed("#release-notes"), "true")
  })

  it("opens a post to a shared channel that notifies everyone with this request only, and warns of both", async () => {
    holdAuthorize(origin, slackPost({ channel: "C0SHARED01", text: "<!channel> The launch moved to Friday" }), held.signal)
    await openApproval(/ext-acme-launch/)
    const text = await page.locator("main").innerText()
    assert.include(text, "Shared with another company")
    assert.include(text, "Everyone in the channel or in a user group")
    const warned = await page.locator(".approval-hero .ent-warning").allInnerTexts()
    assert.deepStrictEqual(warned.map((chip) => /Shared with another company|Notifies a group/.exec(chip)?.[0]), ["Shared with another company", "Notifies a group"])
    assert.include(await sentence(), "this request once")
    await check("slack-post-shared-390")
  })

  it("lists the policy's rules, and reviews a rule for one channel", async () => {
    await page.goto(`${origin}/policy?gate=slack`)
    await page.getByRole("button", { name: "Edit the Slack policy" }).waitFor()
    await check("slack-policy-390")
    await page.getByRole("button", { name: "Edit the Slack policy" }).click()
    const json = page.locator("textarea.policy-json")
    const policy = Schema.decodeUnknownSync(PolicyJson)(await json.inputValue())
    const rule = { action: "message.post", workspace: "T0EXAMPLE", conversation: "C0RELEASE1", when: { audience: "public", broadcast: false }, mode: "allow" }
    await json.fill(JSON.stringify({ ...policy, rules: [...policy.rules, rule] }, null, 2))
    await check("slack-policy-draft-390")
    await page.getByRole("button", { name: "Review changes" }).click()
    await page.getByRole("button", { name: "Sign on the vault page" }).waitFor()
    assert.include(await page.locator("main").innerText(), "C0RELEASE1")
    await check("slack-policy-review-390")
  })
})
