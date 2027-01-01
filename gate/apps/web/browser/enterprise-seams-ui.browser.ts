/**
 * Real-Chromium verification for multi-principal passkeys & sign-out,
 * unsigned approval duration shortcuts, unified 4-level payload visibility,
 * Gate SQLite audit chain status, and Vault Web corporate network substrate.
 *
 * Captures Desktop (1280×800) + Phone (390×844) × Dark + Light screenshots
 * when `SCRO_SHOTS_DIR` is set.
 */
import type { ChildProcess } from "node:child_process"
import { mkdirSync, mkdtempSync, readFileSync, rmSync } from "node:fs"
import { createServer, type Server } from "node:http"
import { tmpdir } from "node:os"
import { extname, join, resolve } from "node:path"
import axe from "axe-core"
import { Schema } from "effect"
import { type Browser, chromium, type Page } from "playwright-core"
import { afterAll, assert, beforeAll, describe, it } from "vitest"
import {
  checkInputFontSizes,
  checkNoHorizontalOverflow,
  checkNoNestedInteractive,
  checkTouchTargets,
} from "../../../../scripts/browser-a11y-checks.mjs"
import { freePort, signIn, startServer, stopServer, type VaultPlayer } from "./app"
import { withRoute } from "./route"

const phone = { width: 390, height: 844 }
const desktop = { width: 1280, height: 800 }
const wcag = ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"]
const shotsDir = process.env["SCRO_SHOTS_DIR"]

const AxeResults = Schema.Struct({
  violations: Schema.Array(Schema.Struct({ id: Schema.String, nodes: Schema.Array(Schema.Struct({ target: Schema.Array(Schema.Unknown) })) })),
})

const vaultAssetsDir = resolve(import.meta.dirname, "../../../../proxy/internal/admin/assets")
const mimeTypes: Readonly<Record<string, string>> = {
  ".html": "text/html; charset=utf-8",
  ".js": "application/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".svg": "image/svg+xml",
}

const touchWaivers = [
  { selector: "p a[href], li a[href]:not(.list-row):not(.card-link)", reason: "WCAG 2.5.8 inline sentence links" },
]

async function auditAndCapture(
  url: string,
  name: string,
  targetPage: Page,
  opts: {
    readonly setup?: (page: Page) => Promise<void>
  } = {},
) {
  for (const vp of [
    { key: "desktop", size: desktop, isMobile: false },
    { key: "phone", size: phone, isMobile: true },
  ] as const) {
    await targetPage.setViewportSize(vp.size)
    await targetPage.goto(url)
    await targetPage.waitForLoadState("networkidle")
    if (opts.setup !== undefined) await opts.setup(targetPage)
    await targetPage.evaluate(() => window.scrollTo(0, 0))

    if (vp.isMobile) {
      assert.deepStrictEqual(await checkNoNestedInteractive(targetPage), [], `nested interactive on ${name}`)
      assert.deepStrictEqual(await checkInputFontSizes(targetPage, 16), [], `input font floor on ${name}`)
      const overflow = await checkNoHorizontalOverflow(targetPage)
      assert.isTrue(overflow.ok, `horizontal overflow on ${name}: ${overflow.scrollWidth} > ${overflow.innerWidth}`)
      const touch = await checkTouchTargets(targetPage, { waivers: touchWaivers })
      assert.deepStrictEqual(touch.failures, [], `touch target failures on ${name}: ${JSON.stringify(touch.failures)}`)
    }

    for (const colorScheme of ["dark", "light"] as const) {
      await targetPage.emulateMedia({ colorScheme, reducedMotion: "reduce" })
      await targetPage.evaluate(axe.source)
      const results = Schema.decodeUnknownSync(AxeResults)(
        await targetPage.evaluate(`axe.run(document, { runOnly: { type: "tag", values: ${JSON.stringify(wcag)} } })`),
      )
      assert.deepStrictEqual(results.violations, [], `axe violations on ${name} (${vp.key}, ${colorScheme}): ${JSON.stringify(results.violations)}`)
      if (shotsDir !== undefined && shotsDir !== "") {
        mkdirSync(shotsDir, { recursive: true })
        await targetPage.screenshot({ path: join(shotsDir, `${name}-${vp.key}-${colorScheme}.png`), fullPage: true })
      }
    }
  }
}

describe("enterprise seams UI across Gate and Vault", () => {
  const scratch = mkdtempSync(join(tmpdir(), "scro-enterprise-seams-browser-"))
  let server: ChildProcess | undefined
  let browser: Browser | undefined
  let vaultServer: Server | undefined
  let page: Page
  let origin = ""
  let vaultUrl = ""
  let vault: VaultPlayer

  beforeAll(async () => {
    const port = await freePort()
    origin = `http://localhost:${port}`
    const started = await startServer(port, join(scratch, "scro.db"))
    server = started.server
    vault = started.vault

    const vaultPort = await freePort()
    vaultUrl = `http://localhost:${vaultPort}`
    vaultServer = createServer((req, res) => {
      const pathName = (req.url ?? "/").split("?")[0] ?? "/"
      if (pathName === "/v1/status") {
        res.writeHead(200, { "content-type": "application/json", "cache-control": "no-store" })
        res.end(
          JSON.stringify({
            vault: "unlocked",
            window_ends_at: new Date(Date.now() + 3600_000).toISOString(),
            setup_needed: false,
            max_window_s: 86400,
            max_token_ttl_s: 604800,
            gates: ["github", "aws"],
            passkeys: [
              {
                credential_id: "cGFzc2tleV8x",
                name: "MacBook Pro Touch ID",
                alg: -7,
                kind: "unlocks",
                backup_eligible: false,
                sign_count: 1,
                created_at: new Date().toISOString(),
              },
            ],
            passkeys_verified: true,
            security_changes: [],
            state_seq: 1,
            token_set_credentials: "on",
            ui_origin: origin,
            passkey_offers: false,
            breach_canaries_enabled: false,
            proxy_port: 8080,
            ca_hash: "a1b2c3d4",
            ca_curve: "P-384",
            ca_sha256: "0".repeat(64),
            no_proxy: [],
            network_substrate: {
              upstream_ca: {
                label: "corp-root-ca.pem",
                cert_count: 2,
                sha256: "94e2c11ab81c0000111122223333444455556666777788889999aaaabbbbcccc",
              },
              upstream_proxy_url: "https://swg.corp.internal:8443",
              jwks_allow_cidrs: ["10.20.0.0/16"],
            },
          }),
        )
        return
      }
      if (pathName.startsWith("/v1/")) {
        res.writeHead(200, { "content-type": "application/json" })
        res.end(JSON.stringify({ credentials: [], tokens: [], jwt_trusts: [], pg_targets: [], blocks: [], entries: [], offers: [], requests: [], known_devices: [], blocked_devices: [] }))
        return
      }
      const assetRel = pathName === "/" ? "index.html" : pathName.replace(/^\/assets\//, "").replace(/^\/+/, "")
      const filePath = join(vaultAssetsDir, assetRel)
      try {
        const bytes = readFileSync(filePath)
        res.writeHead(200, { "content-type": mimeTypes[extname(filePath)] ?? "application/octet-stream" })
        res.end(bytes)
      } catch {
        res.writeHead(404)
        res.end("not found")
      }
    })
    await new Promise<void>((resolveListen) => vaultServer?.listen(vaultPort, "127.0.0.1", () => resolveListen()))

    browser = await chromium.launch()
    const context = await browser.newContext({ viewport: phone, isMobile: true, hasTouch: true })
    page = await context.newPage()
    await signIn(page, origin, vault, "/settings")
  })

  afterAll(async () => {
    await browser?.close()
    if (vaultServer !== undefined) {
      await new Promise<void>((resolveClose) => vaultServer?.close(() => resolveClose()))
    }
    if (server !== undefined) await stopServer(server)
    rmSync(scratch, { recursive: true, force: true })
  })

  it("renders solo settings with unsigned duration shortcuts (no number input), 4-level payload lattice, and captures screenshots", async () => {
    await auditAndCapture(`${origin}/settings`, "settings-solo", page, {
      setup: async (p) => {
        await p.getByRole("heading", { name: "Approval duration shortcuts" }).waitFor()
        assert.strictEqual(await p.locator('input[type="number"]').count(), 0, "no native number spinbuttons allowed")
        await p.getByText("Unsigned · Instant save", { exact: true }).waitFor()
        await p.getByText("Passkey-signed policy", { exact: true }).waitFor()
        await p.getByRole("button", { name: "Sign out your devices" }).waitFor()
        await p.getByRole("button", { name: "Emergency vault-wide sign-out" }).waitFor()
      },
    })

    // Add a custom 30m shortcut with zero passkey taps.
    await page.setViewportSize(phone)
    await page.goto(`${origin}/settings`)
    await page.getByLabel("Custom duration amount").fill("30")
    await page.getByRole("button", { name: "+ Add" }).click()
    await page.getByRole("button", { name: /30m/, pressed: true }).waitFor()
  })

  it("renders multi-principal passkey grouping and emergency vault-wide sign-out confirmation", async () => {
    await withRoute(
      page,
      "**/api/passkeys",
      async (route) => {
        await route.fulfill({
          status: 200,
          contentType: "application/json",
          body: JSON.stringify({
            available: true,
            passkeys: [
              {
                id: "pk_owner_1",
                name: "MacBook Pro Touch ID",
                kind: "unlocks",
                createdAt: new Date().toISOString(),
                current: true,
                principalId: "owner",
                roles: ["owner"],
              },
              {
                id: "pk_alice_1",
                name: "Alice iPhone Face ID",
                kind: "approves only",
                createdAt: new Date().toISOString(),
                current: false,
                principalId: "pri_alice",
                roles: ["approver"],
              },
            ],
          }),
        })
      },
      async () => {
        await auditAndCapture(`${origin}/passkeys`, "settings-multi-principal", page, {
          setup: async (p) => {
            await p.getByText("pri_alice").waitFor()
            await p.getByRole("button", { name: "Emergency vault-wide sign-out" }).click()
            await p.getByRole("button", { name: "Confirm vault-wide sign-out" }).waitFor()
          },
        })
      },
    )
  })

  it("renders audit chain verified state and tampered diagnostic banner", async () => {
    await withRoute(
      page,
      "**/api/audit/chain",
      async (route) => {
        await route.fulfill({
          status: 200,
          contentType: "application/json",
          body: JSON.stringify({
            ok: true,
            checkedCount: 3,
            latestSeq: 3,
            tipHash: "e62a7910bc42",
            recent: [
              { id: 3, seq: 3, at: Date.now(), kind: "grant.use", gate: "aws", agentId: "ci", prevHash: "c19e05aa1234", entryHash: "e62a7910bc42" },
              { id: 2, seq: 2, at: Date.now() - 60_000, kind: "approval.approve", gate: "github", agentId: "laptop", prevHash: "7b2d40ff9876", entryHash: "c19e05aa1234" },
            ],
          }),
        })
      },
      async () => {
        await auditAndCapture(`${origin}/history?section=audit`, "audit-chain", page, {
          setup: async (p) => {
            await p.getByText("Verified · 3 intact").waitFor()
            // Expand recent links fold so touch targets and axe cover contents inside it.
            await p.locator(".audit-chain-fold summary").first().click()
            await p.getByText("grant.use").waitFor()
            // Verify solo default hides principal/workspace badges.
            assert.strictEqual(await p.locator(".badge-principal").count(), 0)
            assert.strictEqual(await p.locator(".badge-ws").count(), 0)
          },
        })
      },
    )

    // Tampered diagnostic state assertion.
    await withRoute(
      page,
      "**/api/audit/chain",
      async (route) => {
        await route.fulfill({
          status: 200,
          contentType: "application/json",
          body: JSON.stringify({
            ok: false,
            checkedCount: 2,
            latestSeq: 3,
            brokenSeq: 2,
            brokenId: 2,
            reason: "entry_hash mismatch at seq 2",
            recent: [
              { id: 3, seq: 3, at: Date.now(), kind: "grant.use", gate: "aws", agentId: "ci", prevHash: "c19e05aa1234", entryHash: "e62a7910bc42" },
              { id: 2, seq: 2, at: Date.now() - 60_000, kind: "approval.approve", gate: "github", agentId: "laptop", prevHash: "7b2d40ff9876", entryHash: "9f01aa000000" },
            ],
          }),
        })
      },
      async () => {
        await page.goto(`${origin}/history?section=audit`)
        await page.getByText("Tamper detected at #2").waitFor()
        await page.getByText("entry_hash mismatch at seq 2").waitFor()
      },
    )
  })

  it("renders Vault Web read-only corporate network substrate card without userinfo credentials", async () => {
    await auditAndCapture(`${vaultUrl}/#vault`, "vault-network-corp", page, {
      setup: async (p) => {
        await p.getByRole("heading", { name: "Upstream egress & trust" }).waitFor()
        const text = (await p.locator("#network-substrate-card").textContent()) ?? ""
        assert.include(text, "corp-root-ca.pem")
        assert.include(text, "https://swg.corp.internal:8443")
        assert.include(text, "10.20.0.0/16")
        assert.include(text, "OIDC/JWKS fetchers only")
        assert.include(text, "scro doctor")
        assert.include(text, "SCRO_PROXY_DATA_DIR=/var/lib/scro scro-proxy audit verify")
        assert.notInclude(text, "@swg.corp.internal")
        const fits = await p.evaluate(() => {
          const card = document.getElementById("network-substrate-card")
          if (!card) return false
          const cardRight = card.getBoundingClientRect().right
          return [...card.querySelectorAll(".substrate-cmd-box")].every(
            (el) => el.getBoundingClientRect().right <= cardRight + 1,
          )
        })
        assert.isTrue(fits, "substrate command box must not overflow card width")
      },
    })
  })

  it("keeps Vault Web corporate network substrate card hidden in solo mode", async () => {
    await withRoute(
      page,
      `${vaultUrl}/v1/status`,
      async (route) => {
        await route.fulfill({
          status: 200,
          contentType: "application/json",
          body: JSON.stringify({
            vault: "unlocked",
            window_ends_at: new Date(Date.now() + 3600_000).toISOString(),
            setup_needed: false,
            max_window_s: 86400,
            max_token_ttl_s: 604800,
            gates: ["github"],
            passkeys: [],
            passkeys_verified: true,
            security_changes: [],
            state_seq: 1,
            token_set_credentials: "on",
            ui_origin: origin,
            passkey_offers: false,
            breach_canaries_enabled: false,
            proxy_port: 8080,
            ca_hash: "a1b2c3d4",
            ca_curve: "P-384",
            ca_sha256: "0".repeat(64),
            no_proxy: [],
          }),
        })
      },
      async () => {
        await page.setViewportSize(phone)
        await page.goto(`${vaultUrl}/#vault`)
        await page.reload()
        await page.waitForLoadState("networkidle")
        await page.locator("#overview").waitFor()
        assert.isTrue(await page.locator("#network-substrate-card").isHidden())
      },
    )
  })
})
