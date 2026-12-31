/**
 * Phone-width (390×844) browser checks for Grant Bundles:
 * - Now → Waiting (`bundle_template` + `bundle_activate` rows)
 * - Now → Allowed (3-member and 12-member compact bundle cards + Details ▾)
 * - Now → Waiting (`bundle_remove` row): Keep template, then a signed removal
 * - `/bundles` read-only template list + inline Remove confirmation (Q1/Q4)
 *
 * Checks zero horizontal overflow, no nested interactive controls, WCAG 2.2 AA
 * axe rules, and optionally saves PNG screenshots when SCRO_BUNDLE_SCREENSHOTS is set.
 */
import type { ChildProcess } from "node:child_process"
import { mkdirSync, mkdtempSync, rmSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { defaultPolicy } from "@scro/core/github"
import axe from "axe-core"
import { Schema } from "effect"
import { type Browser, chromium, type Page } from "playwright-core"
import { afterAll, assert, beforeAll, describe, it } from "vitest"
import {
  checkNoHorizontalOverflow,
  checkNoNestedInteractive,
} from "../../../../scripts/browser-a11y-checks.mjs"
import { agentCall, freePort, signIn, startServer, stopServer, type VaultPlayer } from "./app"

const phone = { width: 390, height: 844 }
const wcag = ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"]
const screenshotDir = process.env.SCRO_BUNDLE_SCREENSHOTS

const AxeResults = Schema.Struct({
  violations: Schema.Array(
    Schema.Struct({
      id: Schema.String,
      help: Schema.String,
    }),
  ),
})
const decodeResults = Schema.decodeUnknownSync(AxeResults)
const ProposalReply = Schema.Struct({ proposal: Schema.Struct({ id: Schema.String }) })
const ActivationReply = Schema.Struct({ id: Schema.String })
const RemovalReply = Schema.Struct({ id: Schema.String, status: Schema.String })

const labelMember = (label: string): {
  readonly gate: string
  readonly scope: Record<string, unknown>
  readonly defaultLimit: { readonly minutes: number; readonly uses: number }
  readonly maxLimit: { readonly minutes: number; readonly uses: number }
} => ({
  gate: "github",
  scope: { action: "label.add", repo: "acme/web", wholeRepo: false, targets: { label } },
  defaultLimit: { minutes: 30, uses: 5 },
  maxLimit: { minutes: 60, uses: 10 },
})

const mergeMember = {
  gate: "github",
  scope: { action: "pr.merge", repo: "acme/web", wholeRepo: false, targets: { base: "main", fork: false, sensitive: false } },
  defaultLimit: { minutes: 30, uses: 3 },
  maxLimit: { minutes: 60, uses: 5 },
}

const signBundleTemplate = async (vault: VaultPlayer, proposalId: string) => {
  await vault.play(`#bundle-template=${proposalId}&return=/approvals`)
}

const activateBundle = async (vault: VaultPlayer, activationId: string) => {
  await vault.play(`#bundle-activate=${activationId}&return=/approvals`)
}

const checkPage = async (page: Page, name: string) => {
  await page.waitForLoadState("networkidle")
  const overflow = await checkNoHorizontalOverflow(page)
  assert.isTrue(overflow.ok, `${name}: horizontal overflow (${overflow.scrollWidth} > ${overflow.innerWidth})`)
  const nested = await checkNoNestedInteractive(page)
  assert.deepStrictEqual(nested, [], `${name}: nested interactive`)
  await page.emulateMedia({ colorScheme: "light", reducedMotion: "reduce" })
  await page.evaluate(axe.source)
  const raw: unknown = await page.evaluate(`axe.run(document, { runOnly: { type: "tag", values: ${JSON.stringify(wcag)} } })`)
  const results = decodeResults(raw)
  assert.deepStrictEqual(results.violations, [], `${name}: axe violations`)
  if (screenshotDir) {
    mkdirSync(screenshotDir, { recursive: true })
    await page.screenshot({ path: join(screenshotDir, `${name}.png`), fullPage: true })
  }
}

describe("grant bundles phone layout", () => {
  const scratch = mkdtempSync(join(tmpdir(), "scro-bundles-browser-"))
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
    await vault.enroll()
    browser = await chromium.launch()
    const context = await browser.newContext({ viewport: phone })
    page = await context.newPage()
    await signIn(page, origin, vault, "/approvals")

    // Seed a policy that asks for label.add on acme/web so all bundle members mint.
    const DraftReply = Schema.Struct({ draftId: Schema.String })
    const defaults = defaultPolicy(["acme"])
    const policy = {
      ...defaults,
      rules: [
        ...defaults.rules,
        { action: "label.add", repo: "acme/web", mode: "ask" },
        { action: "pr.merge", repo: "acme/web", mode: "ask" },
      ],
    }
    const draftRes = await page.evaluate(
      async (body) => {
        const res = await fetch("/api/policy/drafts", {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify(body),
        })
        const json: unknown = await res.json()
        if (!res.ok) throw new Error(`policy draft ${res.status}: ${JSON.stringify(json)}`)
        return json
      },
      { gate: "github", base: null, policy },
    )
    const draft = Schema.decodeUnknownSync(DraftReply)(draftRes)
    await vault.play(`#policy=${draft.draftId}&return=/policy`)
  })

  afterAll(async () => {
    await browser?.close()
    if (server) await stopServer(server)
    rmSync(scratch, { recursive: true, force: true })
  })

  it("renders 3-member and 12-member bundles on Now and /bundles with inline Remove confirmation", async () => {
    // Propose 3-member bundle → check Waiting row.
    const p3Raw = await agentCall(origin, "laptop", "POST", "/v1/agent/bundles/proposals", {
      name: "release-prep",
      description: "Label and merge release PRs",
      members: [labelMember("bug"), labelMember("chore"), mergeMember],
    })
    const p3 = Schema.decodeUnknownSync(ProposalReply)(p3Raw).proposal
    await page.goto(`${origin}/approvals`)
    await page.getByText("bundle template: release-prep").waitFor()
    await checkPage(page, "now-waiting-bundle-template-3m")

    await signBundleTemplate(vault, p3.id)

    // Propose & sign 12-member bundle.
    const twelveMembers = [...Array.from({ length: 11 }, (_, i) => labelMember(`lbl-${i + 1}`)), mergeMember]
    const p12Raw = await agentCall(origin, "laptop", "POST", "/v1/agent/bundles/proposals", {
      name: "max-bundle-12",
      description: "Twelve-member bundle stress layout",
      members: twelveMembers,
    })
    const p12 = Schema.decodeUnknownSync(ProposalReply)(p12Raw).proposal
    await signBundleTemplate(vault, p12.id)

    // Request activation for 3-member → check Waiting row.
    const a3Raw = await agentCall(origin, "laptop", "POST", "/v1/agent/bundles/release-prep/requests", {})
    const a3 = Schema.decodeUnknownSync(ActivationReply)(a3Raw)
    await page.goto(`${origin}/approvals`)
    await page.getByText("bundle: release-prep").waitFor()
    await checkPage(page, "now-waiting-bundle-activate-3m")

    // Request activation for 12-member, activate both → check Now Allowed cards.
    const a12Raw = await agentCall(origin, "laptop", "POST", "/v1/agent/bundles/max-bundle-12/requests", {})
    const a12 = Schema.decodeUnknownSync(ActivationReply)(a12Raw)
    await activateBundle(vault, a3.id)
    await activateBundle(vault, a12.id)

    await page.goto(`${origin}/approvals?section=allowed`)
    await page.getByText("max-bundle-12").first().waitFor()
    await checkPage(page, "now-allowed-bundles-compact")

    // Expand Details ▾ on the 12-member bundle card.
    await page.locator(".now-details summary", { hasText: "max-bundle-12" }).click()
    await page.locator(".now-details[open] .now-more").first().waitFor()
    await checkPage(page, "now-allowed-bundle-12m-expanded")

    // Check /bundles read-only template list + inline Remove confirmation.
    await page.goto(`${origin}/bundles`)
    await page.getByText("release-prep").waitFor()
    await checkPage(page, "bundles-page-list")

    await page.getByRole("button", { name: "Remove template release-prep" }).click()
    await page.getByText(/Remove template and end 1 active bundle\?/).waitFor()
    await checkPage(page, "bundles-page-inline-confirm")

    await page.getByRole("button", { name: "Cancel" }).click()
    await page.getByRole("button", { name: "Remove template release-prep" }).waitFor()
  })

  it("shows an agent's request to remove a template, keeps it with one tap, and removes it once signed", async () => {
    const ask = async (reason: string) =>
      Schema.decodeUnknownSync(RemovalReply)(
        await agentCall(origin, "laptop", "POST", "/v1/agent/bundles/release-prep/removals", { reason }),
      )
    const statusOf = async (id: string) =>
      Schema.decodeUnknownSync(RemovalReply)(await agentCall(origin, "laptop", "GET", `/v1/agent/bundles/removals/${id}`)).status
    const review = page.getByRole("button", { name: "Review removing bundle template release-prep" })

    const kept = await ask("The release shipped, and a sentence long enough to wrap on a phone screen says why nothing needs this template now")
    await page.goto(`${origin}/approvals`)
    await review.waitFor()
    await checkPage(page, "now-waiting-bundle-remove")
    await page.locator(".now-details summary", { hasText: "release-prep" }).first().click()
    const keep = page.getByRole("button", { name: "Keep template release-prep" })
    await keep.waitFor()
    await checkPage(page, "now-waiting-bundle-remove-expanded")
    await keep.click()
    await review.waitFor({ state: "detached" })
    assert.strictEqual(await statusOf(kept.id), "rejected")

    const removed = await ask("The release shipped")
    await vault.play(`#bundle-remove=${removed.id}&return=/approvals`)
    assert.strictEqual(await statusOf(removed.id), "removed")
    await page.goto(`${origin}/bundles`)
    await page.getByText("max-bundle-12").waitFor()
    assert.strictEqual(await page.getByText("release-prep").count(), 0)
  })
})
