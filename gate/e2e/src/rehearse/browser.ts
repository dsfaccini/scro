/**
 * Portable dual-origin HTTPS bridge and unrouted Chromium CDP virtual-passkey
 * driver for autonomous rehearsal.
 *
 * Key invariants:
 * - Launches Chromium via `@scro/e2e`'s pinned `playwright-core` on both macOS
 *   and Linux without relying on `headless-chromium.sh`.
 * - Runs an UNROUTED browser context (no `context.route(...)`) so Chromium's
 *   HTTP cache stays enabled for genuine `Cache-Control: no-store` and reload
 *   verification.
 * - Isolates browser networking with `--no-proxy-server`,
 *   `--host-resolver-rules="MAP vault.test …, MAP gate.test …, MAP * ~NOTFOUND"`,
 *   and `--ignore-certificate-errors-spki-list=<pin>`.
 * - Records every origin request directly at the HTTPS bridge so callers can
 *   prove a browser reload hit the origin rather than disk/memory cache.
 * - Stops immediately on unexpected origin, CSP violation, or page error.
 */
import { createHash, X509Certificate } from "node:crypto"
import { existsSync, mkdirSync, readFileSync } from "node:fs"
import { request as httpRequest } from "node:http"
import { createServer as createHttpsServer, type Server as HttpsServer } from "node:https"
import { homedir } from "node:os"
import { join } from "node:path"
import { Schema } from "effect"
import { type Browser, type BrowserContext, type CDPSession, chromium, type Page, type Response as PwResponse } from "playwright-core"
import { makeUpstreamCertificates } from "../fake-github/certs"
import { freePort } from "../processes"
import { expectCondition, expectEqual, RehearsalAssertionError } from "./types"

export const gateOrigin = "https://gate.test"
export const vaultOrigin = "https://vault.test"

export interface BridgeHit {
  readonly host: string
  readonly method: string
  readonly path: string
  readonly query: string
  readonly status: number
  readonly cacheControl: string | undefined
}

export class OriginBridge {
  readonly hits: Array<BridgeHit> = []

  private constructor(
    readonly port: number,
    readonly spkiPin: string,
    private readonly server: HttpsServer,
  ) {}

  static async start(input: { readonly dir: string; readonly gatePort: number; readonly vaultPort: number }): Promise<OriginBridge> {
    const tlsDir = join(input.dir, "bridge-tls")
    mkdirSync(tlsDir, { recursive: true, mode: 0o700 })
    const tls = await makeUpstreamCertificates(tlsDir, ["gate.test", "vault.test"])
    const spki = new X509Certificate(readFileSync(tls.certPem)).publicKey.export({ type: "spki", format: "der" })
    const spkiPin = createHash("sha256").update(spki).digest("base64")
    const port = await freePort()

    const hits: Array<BridgeHit> = []
    const server = createHttpsServer({ cert: readFileSync(tls.certPem), key: readFileSync(tls.keyPem) }, (req, res) => {
      const host = (req.headers.host ?? "").split(":")[0]?.toLowerCase() ?? ""
      const targetPort = host === "gate.test" ? input.gatePort : host === "vault.test" ? input.vaultPort : undefined
      if (targetPort === undefined) {
        res.writeHead(421).end()
        return
      }
      const rawUrl = req.url ?? "/"
      const qIdx = rawUrl.indexOf("?")
      const path = qIdx < 0 ? rawUrl : rawUrl.slice(0, qIdx)
      const query = qIdx < 0 ? "" : rawUrl.slice(qIdx + 1)
      const method = req.method ?? "GET"

      const forwarded = httpRequest(
        { host: "127.0.0.1", port: targetPort, method, path: rawUrl, headers: req.headers },
        (ans) => {
          const status = ans.statusCode ?? 502
          const ccHeader = ans.headers["cache-control"]
          const cacheControl = Array.isArray(ccHeader) ? ccHeader.join(", ") : ccHeader
          hits.push({ host, method, path, query, status, cacheControl })
          res.writeHead(status, ans.headers)
          ans.pipe(res)
        },
      )
      forwarded.on("error", () => {
        if (!res.headersSent) res.writeHead(502).end()
      })
      req.pipe(forwarded)
    })

    await new Promise<void>((resolve) => server.listen(port, "127.0.0.1", resolve))
    const bridge = new OriginBridge(port, spkiPin, server)
    // Share the array reference cleanly.
    Object.defineProperty(bridge, "hits", { value: hits, enumerable: true, writable: false })
    return bridge
  }

  since(mark: number): ReadonlyArray<BridgeHit> {
    return this.hits.slice(mark)
  }

  async close(): Promise<void> {
    await new Promise<void>((resolve) => {
      this.server.closeAllConnections()
      this.server.close(() => resolve())
    })
  }
}

export interface BrowserApiEvent {
  readonly origin: string
  readonly method: string
  readonly path: string
  readonly status: number
  readonly cacheControl: string | undefined
}

const CredentialListResponse = Schema.Struct({
  credentials: Schema.Array(
    Schema.Struct({
      id: Schema.String,
      gate: Schema.optionalKey(Schema.NullOr(Schema.String)),
      group: Schema.optionalKey(Schema.NullOr(Schema.String)),
      placeholder: Schema.String,
    }),
  ),
})

const PolicyGetResponse = Schema.Struct({
  gate: Schema.String,
  gates: Schema.Array(Schema.String),
  version: Schema.NullOr(Schema.Int),
  policy: Schema.Unknown,
  signedAt: Schema.NullOr(Schema.Union([Schema.Number, Schema.String])),
  signedBy: Schema.NullOr(Schema.String),
  signedByName: Schema.NullOr(Schema.String),
})

export type PolicyGetBody = typeof PolicyGetResponse.Type

const PolicyBeginResponse = Schema.Struct({
  ceremony_id: Schema.String,
  model: Schema.Struct({
    gate: Schema.optionalKey(Schema.String),
    signed: Schema.Struct({
      change: Schema.String,
    }),
  }),
})

export type PolicyBeginBody = typeof PolicyBeginResponse.Type

const ApprovalQueueResponse = Schema.Struct({
  agents: Schema.Array(
    Schema.Struct({
      approvals: Schema.Array(Schema.Struct({ id: Schema.String })),
    }),
  ),
})

const ApprovalDetailResponse = Schema.Struct({
  id: Schema.String,
  gate: Schema.String,
  status: Schema.String,
  waiting: Schema.Boolean,
  intent: Schema.optionalKey(Schema.String),
})

export type ApprovalDetailBody = typeof ApprovalDetailResponse.Type

const caHash = (pem: string | Buffer): string =>
  createHash("sha256").update(new X509Certificate(pem).raw).digest("hex")

const resolveBrowsersPath = (): string => {
  const fromEnv = process.env["PLAYWRIGHT_BROWSERS_PATH"]
  if (fromEnv !== undefined && fromEnv !== "") return fromEnv
  return process.platform === "darwin"
    ? join(homedir(), "Library", "Caches", "ms-playwright")
    : join(homedir(), ".cache", "ms-playwright")
}

export const buildBrowserEnv = (browserHome: string): Record<string, string> => {
  const env: Record<string, string> = {
    PATH: process.env["PATH"] ?? "/usr/bin:/bin",
    HOME: browserHome,
    PLAYWRIGHT_BROWSERS_PATH: resolveBrowsersPath(),
  }
  if (process.platform === "linux") {
    const libsRoot = process.env["SCRO_GATE_CHROMIUM_LIBS"] ?? join(homedir(), ".cache", "scro", "chromium-libs")
    const libDir = join(libsRoot, "usr", "lib", "x86_64-linux-gnu")
    if (existsSync(libDir)) {
      const prior = process.env["LD_LIBRARY_PATH"]
      env["LD_LIBRARY_PATH"] = prior !== undefined && prior !== "" ? `${libDir}:${prior}` : libDir
    }
    const fontsRoot = process.env["SCRO_GATE_CHROMIUM_FONTS"] ?? join(homedir(), ".cache", "scro", "chromium-fonts")
    const fontsConf = join(fontsRoot, "fonts.conf")
    if (existsSync(fontsConf)) env["FONTCONFIG_FILE"] = fontsConf
  }
  return env
}

export class RehearsalBrowser {
  readonly apiEvents: Array<BrowserApiEvent> = []
  readonly unexpectedOrigins: Array<string> = []
  readonly pageErrors: Array<string> = []
  readonly cspViolations: Array<string> = []
  #assertions = 0

  private constructor(
    readonly bridge: OriginBridge,
    private readonly browser: Browser,
    readonly context: BrowserContext,
    readonly page: Page,
    readonly cdp: CDPSession,
    readonly authenticatorId: string,
    private readonly gatePort: number,
    private readonly vaultPort: number,
    private readonly registerSecret: (secret: string) => void,
  ) {}

  static async launch(input: {
    readonly workDir: string
    readonly gatePort: number
    readonly vaultPort: number
    readonly registerSecret: (secret: string) => void
  }): Promise<RehearsalBrowser> {
    const bridge = await OriginBridge.start({
      dir: input.workDir,
      gatePort: input.gatePort,
      vaultPort: input.vaultPort,
    })
    const browserHome = join(input.workDir, "browser-home")
    mkdirSync(browserHome, { recursive: true, mode: 0o700 })

    let browser: Browser | undefined
    try {
      browser = await chromium.launch({
        env: buildBrowserEnv(browserHome),
        args: [
          "--no-proxy-server",
          `--host-resolver-rules=MAP vault.test 127.0.0.1:${bridge.port}, MAP gate.test 127.0.0.1:${bridge.port}, MAP * ~NOTFOUND`,
          `--ignore-certificate-errors-spki-list=${bridge.spkiPin}`,
        ],
      })
      // Unrouted context: DO NOT call context.route(...) so HTTP caching remains active.
      const context = await browser.newContext({
        viewport: { width: 390, height: 844 },
        colorScheme: "light",
        serviceWorkers: "block",
      })
      await context.grantPermissions(["clipboard-read", "clipboard-write"], { origin: vaultOrigin })
      const page = await context.newPage()
      page.setDefaultTimeout(15_000)

      await page.addInitScript(
        `document.addEventListener("securitypolicyviolation", (event) => {
          console.error("CSP_VIOLATION: " + event.violatedDirective + " " + event.blockedURI);
        });`,
      )

      const cdp = await context.newCDPSession(page)
      await cdp.send("WebAuthn.enable")
      const { authenticatorId } = await cdp.send("WebAuthn.addVirtualAuthenticator", {
        options: {
          protocol: "ctap2",
          ctap2Version: "ctap2_1",
          transport: "internal",
          hasResidentKey: true,
          hasUserVerification: true,
          hasPrf: true,
          isUserVerified: true,
          automaticPresenceSimulation: true,
        },
      })

      const rb = new RehearsalBrowser(bridge, browser, context, page, cdp, authenticatorId, input.gatePort, input.vaultPort, input.registerSecret)
      cdp.on("WebAuthn.credentialAsserted", () => {
        rb.#assertions++
      })
      page.on("pageerror", (error) => {
        rb.pageErrors.push(error.message)
      })
      page.on("console", (msg) => {
        const text = msg.text()
        if (text.includes("CSP_VIOLATION:") || /Content Security Policy|Refused to/i.test(text)) {
          rb.cspViolations.push(text)
        }
      })
      page.on("request", (req) => {
        const url = req.url()
        if (url.startsWith("data:") || url.startsWith("blob:") || url === "about:blank") return
        const origin = new URL(url).origin
        if (origin !== gateOrigin && origin !== vaultOrigin) {
          rb.unexpectedOrigins.push(`${req.method()} ${origin}`)
        }
      })
      page.on("response", (res) => {
        const url = res.url()
        if (!url.startsWith("https://")) return
        const parsed = new URL(url)
        if (parsed.pathname.startsWith("/api/") || parsed.pathname.startsWith("/v1/")) {
          rb.apiEvents.push({
            origin: parsed.origin,
            method: res.request().method(),
            path: parsed.pathname,
            status: res.status(),
            cacheControl: res.headers()["cache-control"],
          })
        }
      })

      return rb
    } catch (error) {
      await browser?.close().catch(() => undefined)
      await bridge.close().catch(() => undefined)
      throw error
    }
  }

  get assertionCount(): number {
    return this.#assertions
  }

  assertNoBrowserErrors(): void {
    if (this.unexpectedOrigins.length > 0) {
      throw new RehearsalAssertionError(
        `browser attempted unexpected external origins: ${this.unexpectedOrigins.join(", ")}`,
        "only https://gate.test and https://vault.test",
        this.unexpectedOrigins.join(", "),
      )
    }
    if (this.cspViolations.length > 0) {
      throw new RehearsalAssertionError(
        `browser recorded CSP violations: ${this.cspViolations.join("; ")}`,
        "zero CSP violations",
        this.cspViolations.join("; "),
      )
    }
    if (this.pageErrors.length > 0) {
      throw new RehearsalAssertionError(
        `browser recorded page errors: ${this.pageErrors.join("; ")}`,
        "zero page errors",
        this.pageErrors.join("; "),
      )
    }
  }

  /** Reads a JSON API route using the browser's current cookies for `origin`, bypassing browser cache. */
  async readJson<A>(origin: typeof gateOrigin | typeof vaultOrigin, path: string, schema: Schema.Decoder<A>): Promise<A> {
    const port = origin === gateOrigin ? this.gatePort : this.vaultPort
    const cookies = await this.context.cookies(origin)
    for (const c of cookies) this.registerSecret(c.value)
    const cookieHeader = cookies.map((c) => `${c.name}=${c.value}`).join("; ")
    const res = await fetch(`http://127.0.0.1:${port}${path}`, {
      headers: cookieHeader === "" ? {} : { cookie: cookieHeader },
    })
    if (!res.ok) {
      throw new RehearsalAssertionError(
        `GET ${path} on ${origin} returned ${res.status}`,
        "HTTP 200",
        `HTTP ${res.status}`,
      )
    }
    const text = await res.text()
    return Schema.decodeUnknownSync(Schema.fromJsonString(schema))(text)
  }

  async readPolicy(gate: string): Promise<PolicyGetBody> {
    return this.readJson(gateOrigin, `/api/policy?gate=${encodeURIComponent(gate)}`, PolicyGetResponse)
  }

  /** Sends an authenticated JSON POST to the gate origin and returns status + body text. */
  async postGateJson(path: string, body: unknown): Promise<{ readonly status: number; readonly text: string }> {
    const cookies = await this.context.cookies(gateOrigin)
    for (const c of cookies) this.registerSecret(c.value)
    const cookieHeader = cookies.map((c) => `${c.name}=${c.value}`).join("; ")
    const res = await fetch(`http://127.0.0.1:${this.gatePort}${path}`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        origin: gateOrigin,
        ...(cookieHeader === "" ? {} : { cookie: cookieHeader }),
      },
      body: JSON.stringify(body),
    })
    return { status: res.status, text: await res.text() }
  }

  async listApprovalIds(): Promise<ReadonlyArray<string>> {
    const queue = await this.readJson(gateOrigin, "/api/approvals", ApprovalQueueResponse)
    return queue.agents.flatMap((agent) => agent.approvals.map((a) => a.id))
  }

  async readApproval(id: string): Promise<ApprovalDetailBody> {
    return this.readJson(gateOrigin, `/api/approval?id=${encodeURIComponent(id)}`, ApprovalDetailResponse)
  }

  private waitForPost(path: string): Promise<PwResponse> {
    return this.page.waitForResponse((res) => new URL(res.url()).pathname === path && res.request().method() === "POST")
  }

  private async actionTap(): Promise<PwResponse> {
    const [res] = await Promise.all([this.waitForPost("/v1/actions"), this.page.locator("#tap-approve").click()])
    expectCondition(res.ok(), "/v1/actions tap", "HTTP 2xx", `HTTP ${res.status()}`)
    expectEqual(res.headers()["cache-control"], "no-store", "/v1/actions Cache-Control")
    await this.page.locator("#tap").waitFor({ state: "hidden" })
    return res
  }

  private async ceremonyTap(kind: string, expectOk = true): Promise<PwResponse> {
    const path = `/v1/relay/${kind}.finish`
    const [res] = await Promise.all([this.waitForPost(path), this.page.locator("#ceremony-approve").click()])
    if (expectOk) {
      expectCondition(res.ok(), `${path} tap`, "HTTP 2xx", `HTTP ${res.status()}`)
    }
    return res
  }

  /** Enrolls the fresh virtual passkey through the real Vault setup flow and unlocks the vault. */
  async setupVaultAndUnlock(setupCode: string, passkeyName = "Rehearsal passkey"): Promise<void> {
    this.registerSecret(setupCode)
    await this.page.goto(vaultOrigin)
    await this.page.locator("#setup-code").fill(setupCode)
    await this.page.locator("#setup-name").fill(passkeyName)
    await this.page.locator("#setup-form button[type=submit]").click()
    await this.page.locator("#tap-approve").click()
    const nextHeading = this.page.locator("#tap").getByRole("heading", { name: /Set up the vault|Read the new passkey's key/ })
    await nextHeading.waitFor()
    if ((await nextHeading.innerText()).includes("Read the new passkey")) {
      await this.page.locator("#tap-approve").click()
      await this.page.locator("#tap").getByRole("heading", { name: "Set up the vault" }).waitFor()
    }
    await this.actionTap()
    await this.page.locator("#unlock-button").click()
    await this.actionTap()

    const creds = await this.cdp.send("WebAuthn.getCredentials", { authenticatorId: this.authenticatorId })
    expectEqual(creds.credentials.length, 1, "enrolled virtual passkey count")
    const list = await this.readJson(vaultOrigin, "/v1/credentials", CredentialListResponse)
    expectEqual(list.credentials.length, 0, "initial vaulted credential count")
    this.assertNoBrowserErrors()
  }

  /** Stores a synthetic provider credential through the real Vault credential UI. */
  async addCredential(input: {
    readonly presetChoice: string
    readonly label: string
    readonly secret: string
    readonly expectedGate: string
    readonly extraFields?: ReadonlyArray<{ readonly selector: string; readonly value: string }>
  }): Promise<{ readonly id: string; readonly placeholder: string; readonly gate: string }> {
    this.registerSecret(input.secret)
    await this.page.goto(`${vaultOrigin}/#credentials`)
    await this.page.locator("#credential-add").click()
    await this.page.locator("#credential-search").fill(input.presetChoice)
    await this.page.locator(`#credential-choices [data-choice="${input.presetChoice}"]`).click()
    await this.page.locator("#credential-form:not([hidden])").waitFor()
    const id = await this.page.locator("#cred-id").inputValue()
    expectCondition(id.length > 0, "assigned credential id", "non-empty id", JSON.stringify(id))
    await this.page.locator("#cred-label").fill(input.label)
    await this.page.locator("#cred-secret").fill(input.secret)
    for (const extra of input.extraFields ?? []) {
      await this.page.locator(extra.selector).fill(extra.value)
    }
    await this.page.locator("#credential-form button[type=submit]").click()
    await this.actionTap()
    await this.page.locator("#credential-dialog").waitFor({ state: "hidden" })
    await this.page.locator("#credential-add").waitFor({ state: "visible" })

    const list = await this.readJson(vaultOrigin, "/v1/credentials", CredentialListResponse)
    const stored = list.credentials.find((c) => c.id === id)
    if (stored === undefined) {
      throw new RehearsalAssertionError(`stored credential ${id} missing from /v1/credentials`, id, "missing")
    }
    expectEqual(stored.gate ?? "", input.expectedGate, `stored credential ${id} gate`)
    this.assertNoBrowserErrors()
    return { id, placeholder: stored.placeholder, gate: stored.gate ?? "" }
  }

  /** Mints a scoped machine token through the real Vault UI and verifies its CA pin. */
  async mintMachine(input: {
    readonly credentialId: string
    readonly agentId: string
    readonly proxyHost: string
    readonly expectedProxyPort: number
    readonly extraCredentialIds?: ReadonlyArray<string>
  }): Promise<{ readonly setupLine: string; readonly caSha256: string; readonly proxyUrl: string }> {
    const tokensNav = this.page.locator('#nav a[href="#tokens"]')
    if (this.page.url().startsWith(vaultOrigin) && (await tokensNav.isVisible())) {
      await tokensNav.click()
    } else {
      await this.page.goto(`${vaultOrigin}/#tokens`)
    }
    await this.page.locator("#token-add").click()
    await this.page.locator("#token-dialog[open]").waitFor()
    const wantedIds = new Set([input.credentialId, ...(input.extraCredentialIds ?? [])])
    const checkboxes = this.page.locator("#token-credentials input[type=checkbox]")
    const count = await checkboxes.count()
    for (let i = 0; i < count; i++) {
      const box = checkboxes.nth(i)
      const val = await box.getAttribute("value")
      if (val !== null && wantedIds.has(val)) {
        if (!(await box.isChecked())) await box.check()
      } else if (await box.isChecked()) {
        await box.uncheck()
      }
    }
    await this.page.locator("#token-agent").fill(input.agentId)
    await this.page.locator("#token-host").fill(input.proxyHost)
    await this.page.locator("#token-form button[type=submit]").click()
    await this.actionTap()

    await this.page.getByRole("button", { name: "Copy setup line", exact: true }).click()
    const rawClip: unknown = await this.page.evaluate("navigator.clipboard.readText()")
    const setupLine = Schema.decodeUnknownSync(Schema.String)(rawClip).trim()
    this.registerSecret(setupLine)
    const parts = setupLine.split(" ca-sha256=")
    const proxyUrl = parts[0] ?? ""
    const caSha256 = parts[1] ?? ""
    expectCondition(proxyUrl.startsWith("https://") && /^[a-f0-9]{64}$/.test(caSha256), "minted setup line", "https://... ca-sha256=<64 hex>", "malformed setup line")
    const parsedProxy = new URL(proxyUrl)
    this.registerSecret(parsedProxy.password)
    expectEqual(parsedProxy.hostname, input.proxyHost, "minted proxy hostname")
    expectEqual(Number(parsedProxy.port), input.expectedProxyPort, "minted proxy port")
    expectEqual(parsedProxy.username, input.agentId, "minted proxy agent id")

    const caRes = await fetch(`http://127.0.0.1:${this.vaultPort}/v1/ca.pem`)
    expectCondition(caRes.ok, "GET /v1/ca.pem", "HTTP 200", `HTTP ${caRes.status}`)
    const fingerprint = caHash(await caRes.text())
    expectEqual(caSha256, fingerprint, "setup line CA SHA-256 matches /v1/ca.pem")

    await this.page.getByRole("button", { name: "Done, hide the token" }).click()
    this.assertNoBrowserErrors()
    return { setupLine, caSha256, proxyUrl }
  }

  /** Signs in to `https://gate.test` through the real Vault relay ceremony. */
  async signInGate(): Promise<void> {
    await this.page.goto(`${gateOrigin}/login`)
    await this.page.getByRole("button", { name: "Sign in on the vault page", exact: true }).click()
    await this.page.waitForURL((url) => url.origin === vaultOrigin && url.hash.startsWith("#signin="))
    await this.ceremonyTap("signin")
    await this.page.waitForURL((url) => url.origin === gateOrigin && url.pathname !== "/signin" && url.pathname !== "/login")
    this.assertNoBrowserErrors()
  }

  /**
   * Opens a JSON-panel policy page (`/policy?gate=<gate>`), checks initial
   * `Cache-Control: no-store`, edits the draft, reviews the diff, optionally
   * signs on the Vault page, returns, performs an ordinary unrouted reload,
   * and verifies the fresh origin read.
   */
  async editAndSignJsonPolicy(input: {
    readonly gate: string
    readonly gateDisplayName: string
    readonly expectedBaseVersion: number | null
    readonly transformDraft: (currentPolicy: unknown) => unknown
    readonly expectedDiffContains?: ReadonlyArray<string>
    readonly forbiddenDiffContains?: ReadonlyArray<string>
    readonly expectNoChange?: boolean
    readonly action: "sign" | "close" | "sign-anyway"
    readonly beforeFinish?: (begin: PolicyBeginBody) => Promise<void>
    readonly expectFinishStatus?: number
    readonly expectedSignerName?: string
  }): Promise<{ readonly beginBody?: PolicyBeginBody; readonly reloadedPolicy?: PolicyGetBody }> {
    const bridgeMark = this.bridge.hits.length
    await this.page.goto(`${gateOrigin}/policy?gate=${encodeURIComponent(input.gate)}`)
    const editBtn = this.page.getByRole("button", { name: `Edit the ${input.gateDisplayName} policy` })
    await editBtn.waitFor()

    // Verify GET /api/policy?gate=<gate> hit origin with Cache-Control: no-store.
    const initialPolicyHit = this.bridge
      .since(bridgeMark)
      .find((h) => h.host === "gate.test" && h.method === "GET" && h.path === "/api/policy" && h.query.includes(`gate=${input.gate}`))
    expectCondition(initialPolicyHit !== undefined, `initial GET /api/policy?gate=${input.gate}`, "origin hit", "no origin hit")
    expectEqual(initialPolicyHit?.cacheControl, "no-store", `GET /api/policy?gate=${input.gate} Cache-Control`)

    const beforePolicy = await this.readPolicy(input.gate)
    expectEqual(beforePolicy.version, input.expectedBaseVersion, `${input.gate} initial policy version`)

    await editBtn.click()
    const textarea = this.page.locator("textarea.policy-json")
    await textarea.waitFor()
    const rawText = await textarea.inputValue()
    const currentObj: unknown = JSON.parse(rawText)
    const nextObj = input.transformDraft(currentObj)
    await textarea.fill(JSON.stringify(nextObj, null, 2))
    await this.page.getByRole("button", { name: "Review changes", exact: true }).click()

    await this.page.getByRole("heading", { name: "Review the changes" }).waitFor()
    const reviewText = await this.page.locator(".policy-view").innerText()

    if (input.expectNoChange === true) {
      expectCondition(
        reviewText.includes("No change in effect"),
        `${input.gate} no-change review`,
        'review text contains "No change in effect"',
        reviewText.slice(0, 300),
      )
    } else {
      expectCondition(
        !reviewText.includes("No change in effect"),
        `${input.gate} non-empty diff review`,
        "effective diff lines shown",
        reviewText.slice(0, 300),
      )
    }

    for (const needle of input.expectedDiffContains ?? []) {
      expectCondition(reviewText.includes(needle), `${input.gate} review diff contains "${needle}"`, needle, reviewText.slice(0, 400))
    }
    for (const forbidden of input.forbiddenDiffContains ?? []) {
      expectCondition(!reviewText.includes(forbidden), `${input.gate} review diff excludes "${forbidden}"`, `not containing ${forbidden}`, reviewText.slice(0, 400))
    }

    if (input.action === "close") {
      await this.page.getByRole("button", { name: /Close: no change in effect/ }).click()
      await editBtn.waitFor()
      const afterClose = await this.readPolicy(input.gate)
      expectEqual(afterClose.version, input.expectedBaseVersion, `${input.gate} version unchanged after Close`)
      this.assertNoBrowserErrors()
      return {}
    }

    if (input.action === "sign-anyway") {
      await this.page.locator("details.fold summary", { hasText: "Sign it anyway" }).click()
    }

    const vaultBridgeMark = this.bridge.hits.length
    const [beginRes] = await Promise.all([
      this.waitForPost("/v1/relay/policy.begin"),
      this.page.getByRole("button", { name: "Sign on the vault page", exact: true }).click(),
    ])
    await this.page.waitForURL((url) => url.origin === vaultOrigin && url.hash.startsWith("#policy="))
    expectCondition(beginRes.ok(), "POST /v1/relay/policy.begin", "HTTP 200", `HTTP ${beginRes.status()}`)
    expectEqual(beginRes.headers()["cache-control"], "no-store", "/v1/relay/policy.begin Cache-Control")
    const beginBody = Schema.decodeUnknownSync(Schema.fromJsonString(PolicyBeginResponse))(await beginRes.text())

    // Inspect signed change payload on Vault page before signing.
    const signedChangeRaw: unknown = JSON.parse(beginBody.model.signed.change)
    const SignedChangeShape = Schema.Struct({
      kind: Schema.Literal("policy.version"),
      gate: Schema.optionalKey(Schema.String),
      base: Schema.NullOr(Schema.Int),
      policy: Schema.Unknown,
    })
    const signedChange = Schema.decodeUnknownSync(SignedChangeShape)(signedChangeRaw)
    expectEqual(signedChange.gate ?? "github", input.gate, "vault signed change gate binding")
    expectEqual(signedChange.base, input.expectedBaseVersion, "vault signed change base binding")

    const confirmBox = this.page.locator("#ceremony-confirm")
    if ((await confirmBox.count()) > 0 && (await confirmBox.isVisible())) {
      await confirmBox.check()
    }

    if (input.beforeFinish !== undefined) {
      await input.beforeFinish(beginBody)
    }

    const expectStatus = input.expectFinishStatus ?? 200
    const finishRes = await this.ceremonyTap("policy", expectStatus === 200)
    expectEqual(finishRes.status(), expectStatus, "POST /v1/relay/policy.finish status")
    expectEqual(finishRes.headers()["cache-control"], "no-store", "/v1/relay/policy.finish Cache-Control")

    if (expectStatus !== 200) {
      await this.page.locator("#ceremony-error:not([hidden])").waitFor()
      return { beginBody }
    }

    // Verify all Vault JSON responses during policy ceremony carried Cache-Control: no-store.
    const vaultJsonHits = this.bridge
      .since(vaultBridgeMark)
      .filter((h) => h.host === "vault.test" && (h.path.startsWith("/v1/relay/") || h.path === "/v1/status"))
    expectCondition(vaultJsonHits.length > 0, "vault JSON hits during policy ceremony", ">= 1 hit", "0 hits")
    for (const hit of vaultJsonHits) {
      expectEqual(hit.cacheControl, "no-store", `vault ${hit.method} ${hit.path} Cache-Control`)
    }

    // Return to gate policy page.
    await this.page.getByRole("link", { name: "Back to scro" }).click()
    await this.page.waitForURL((url) => url.origin === gateOrigin)

    // Perform an ORDINARY browser reload (no cache bypass) in the unrouted context!
    const reloadMark = this.bridge.hits.length
    await this.page.goto(`${gateOrigin}/policy?gate=${encodeURIComponent(input.gate)}`)
    await editBtn.waitFor()
    const reloadHitMark = this.bridge.hits.length
    await this.page.reload({ waitUntil: "networkidle" })
    await editBtn.waitFor()

    const reloadPolicyHits = this.bridge
      .since(reloadHitMark)
      .filter((h) => h.host === "gate.test" && h.method === "GET" && h.path === "/api/policy" && h.query.includes(`gate=${input.gate}`))
    expectCondition(
      reloadPolicyHits.length >= 1,
      `ordinary reload hit origin for GET /api/policy?gate=${input.gate}`,
      ">= 1 fresh origin read (not cached)",
      `${reloadPolicyHits.length} origin hits (bridge hits since nav: ${this.bridge.since(reloadMark).length})`,
    )
    for (const hit of reloadPolicyHits) {
      expectEqual(hit.status, 200, `reload GET /api/policy?gate=${input.gate} status`)
      expectEqual(hit.cacheControl, "no-store", `reload GET /api/policy?gate=${input.gate} Cache-Control`)
    }

    const reloadedPolicy = await this.readPolicy(input.gate)
    const expectedVersion = (input.expectedBaseVersion ?? 0) + 1
    expectEqual(reloadedPolicy.version, expectedVersion, `${input.gate} policy version after unrouted reload`)
    expectEqual(
      JSON.stringify(reloadedPolicy.policy),
      JSON.stringify(nextObj),
      `${input.gate} canonical installed policy matches signed draft`,
    )
    if (input.expectedSignerName !== undefined) {
      expectEqual(reloadedPolicy.signedByName, input.expectedSignerName, `${input.gate} policy signer name`)
    }

    // Ensure the "No ... policy version is signed yet" banner is gone.
    const unsignedBannerCount = await this.page.getByText(`No ${input.gateDisplayName} policy version is signed yet.`).count()
    expectEqual(unsignedBannerCount, 0, `${input.gate} unsigned warning banner absent after signing`)
    this.assertNoBrowserErrors()
    return { beginBody, reloadedPolicy }
  }

  /**
   * Decides a pending approval on `https://gate.test/approvals/<id>` through the
   * real Gate + Vault ceremony page.
   */
  async decideApproval(input: {
    readonly approvalId: string
    readonly decision: "approve" | "deny"
    readonly mode?: "once" | "grant"
    readonly grantWidthLabel?: string
    readonly expectedText?: ReadonlyArray<string>
  }): Promise<void> {
    await this.page.goto(`${gateOrigin}/approvals/${encodeURIComponent(input.approvalId)}`)

    if (input.decision === "deny") {
      const denyBtn = this.page.getByRole("button", { name: /^Deny$/i }).first()
      await denyBtn.waitFor()
      await denyBtn.click()
      const confirmDeny = this.page.locator(".confirm").getByRole("button", { name: /^Deny$/i })
      await confirmDeny.waitFor()
      const [denyRes] = await Promise.all([
        this.page.waitForResponse((res) => res.request().method() === "POST" && res.url().includes("/deny")),
        confirmDeny.click(),
      ])
      expectCondition(denyRes.ok(), "POST approval deny", "HTTP 200", `HTTP ${denyRes.status()}`)
      this.assertNoBrowserErrors()
      return
    }

    if (input.mode === "once") {
      const onceRadio = this.page.getByText("This request only", { exact: true })
      await onceRadio.waitFor()
      await onceRadio.click()
    } else if (input.mode === "grant") {
      const grantRadio = this.page.getByText(/Requests like this, until/i).first()
      await grantRadio.waitFor()
      await grantRadio.click()
      if (input.grantWidthLabel !== undefined) {
        const changeBtn = this.page.getByText("Change what it covers", { exact: true })
        if ((await changeBtn.count()) > 0 && (await changeBtn.isVisible())) {
          await changeBtn.click()
        }
        const widthChip = this.page.getByRole("button", { name: input.grantWidthLabel, exact: true })
        await widthChip.waitFor()
        await widthChip.click()
      }
    }

    const handoffBtn = this.page.getByRole("button", { name: /^Review:|review and approve|approve.*on.*vault/i })
    await handoffBtn.waitFor()
    const [beginRes] = await Promise.all([this.waitForPost("/v1/relay/approval.begin"), handoffBtn.click()])
    await this.page.waitForURL((url) => url.origin === vaultOrigin && url.hash.startsWith("#approval="))
    if (beginRes.status() === 401) {
      await this.page.locator("#ceremony-signin").waitFor()
      const [authedBegin] = await Promise.all([
        this.waitForPost("/v1/relay/approval.begin"),
        this.page.locator("#ceremony-signin").click(),
      ])
      expectCondition(authedBegin.ok(), "authenticated approval.begin", "HTTP 200", `HTTP ${authedBegin.status()}`)
    } else {
      expectCondition(beginRes.ok(), "approval.begin", "HTTP 200", `HTTP ${beginRes.status()}`)
    }

    await this.page.locator("#ceremony-approve:enabled").waitFor()
    const visible = await this.page.locator("#ceremony-main").innerText()
    for (const needle of input.expectedText ?? []) {
      expectCondition(visible.includes(needle), `approval review contains "${needle}"`, needle, visible.slice(0, 400))
    }
    await this.ceremonyTap("approval")
    this.assertNoBrowserErrors()
  }

  async captureFailureScreenshot(redactorCheck: (text: string) => boolean): Promise<Buffer | undefined> {
    try {
      const domText = await this.page.locator("body").innerText().catch(() => "")
      if (redactorCheck(domText)) {
        // Hide any text inputs or secret elements before capturing if raw secret appeared on screen.
        await this.page.addStyleTag({ content: "input, code, pre { filter: blur(8px) !important; }" }).catch(() => undefined)
      }
      return await this.page.screenshot({ animations: "disabled" })
    } catch {
      return undefined
    }
  }

  async close(): Promise<void> {
    await this.browser.close().catch(() => undefined)
    await this.bridge.close().catch(() => undefined)
  }
}
