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

export type RehearsalBrowserMode =
  | {
      readonly kind: "local-bridge"
      readonly gatePort: number
      readonly vaultPort: number
    }
  | {
      readonly kind: "remote-https"
      readonly gateOrigin: string
      readonly vaultOrigin: string
      readonly forceQuic?: boolean
    }

const normalizeOrigin = (raw: string, label: string): URL => {
  const parsed = new URL(raw)
  if (parsed.protocol !== "https:") {
    throw new RehearsalAssertionError(`${label} must use https://`, "https:// origin", parsed.protocol)
  }
  return new URL(parsed.origin)
}

const originHostPort = (parsed: URL): string => {
  const port = parsed.port === "" ? "443" : parsed.port
  return `${parsed.hostname}:${port}`
}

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

const WaitingListResponse = Schema.Struct({
  items: Schema.Array(
    Schema.Struct({
      kind: Schema.String,
      approval: Schema.optionalKey(Schema.Struct({ id: Schema.String })),
    }),
  ),
})

type CredentialListBody = typeof CredentialListResponse.Type

export interface RehearsalRequestLike {
  url(): string
  method(): string
}

export interface RehearsalResponseLike {
  url(): string
  request(): RehearsalRequestLike
  status(): number
  ok(): boolean
  text(): Promise<string>
}

export interface RehearsalPageLike {
  on(event: "request", listener: (req: RehearsalRequestLike) => void): unknown
  on(event: "response", listener: (res: RehearsalResponseLike) => void): unknown
  on(event: "framenavigated", listener: (frame: unknown) => void): unknown
  off(event: "request", listener: (req: RehearsalRequestLike) => void): unknown
  off(event: "response", listener: (res: RehearsalResponseLike) => void): unknown
  off(event: "framenavigated", listener: (frame: unknown) => void): unknown
  mainFrame(): unknown
  goto(url: string): Promise<unknown>
}

const matchesOriginPath = (rawUrl: string, origin: string, pathname: string): boolean => {
  try {
    const parsed = new URL(rawUrl)
    return parsed.origin === origin && parsed.pathname === pathname
  } catch {
    return false
  }
}

/**
 * Watches for a post-store `GET /v1/credentials` response after
 * `POST /v1/actions` succeeds, ignoring stale pre-store responses that
 * completed before or remained in flight across the store action.
 *
 * If an overlapping post-action response arrives without `credentialId`, it is
 * retained as a fallback and waiting continues until either a response
 * containing `credentialId` arrives or `timeoutMs` elapses. Returning
 * `undefined` means no post-action credential list response arrived in time.
 */
export const createPostActionCredentialWaiter = (input: {
  readonly page: Pick<RehearsalPageLike, "on" | "off">
  readonly vaultOrigin: string
  readonly credentialId: string
  readonly timeoutMs?: number
}): {
  readonly wait: () => Promise<CredentialListBody | undefined>
  readonly dispose: () => void
} => {
  const timeoutMs = input.timeoutMs ?? 10_000
  let actionSucceeded = false
  const postActionRequests = new Set<RehearsalRequestLike>()
  let lastPostStoreList: CredentialListBody | undefined
  let matchedList: CredentialListBody | undefined
  const inFlight = new Set<Promise<void>>()
  let done = false
  let resolveWait: ((value: CredentialListBody | undefined) => void) | undefined
  let timer: ReturnType<typeof setTimeout> | undefined

  const cleanup = (): void => {
    if (timer !== undefined) {
      clearTimeout(timer)
      timer = undefined
    }
    input.page.off("request", onRequest)
    input.page.off("response", onResponse)
  }

  const finish = (value: CredentialListBody | undefined): void => {
    if (done) return
    done = true
    cleanup()
    resolveWait?.(value)
    resolveWait = undefined
  }

  const onRequest = (req: RehearsalRequestLike): void => {
    if (done || !actionSucceeded || req.method() !== "GET") return
    if (matchesOriginPath(req.url(), input.vaultOrigin, "/v1/credentials")) {
      postActionRequests.add(req)
    }
  }

  const onResponse = (res: RehearsalResponseLike): void => {
    if (done) return
    const req = res.request()
    const status = res.status()
    if (
      !actionSucceeded &&
      req.method() === "POST" &&
      status >= 200 &&
      status < 300 &&
      matchesOriginPath(res.url(), input.vaultOrigin, "/v1/actions")
    ) {
      actionSucceeded = true
      return
    }
    if (
      !actionSucceeded ||
      req.method() !== "GET" ||
      status !== 200 ||
      !matchesOriginPath(res.url(), input.vaultOrigin, "/v1/credentials")
    ) {
      return
    }
    const isPostActionReq = postActionRequests.has(req)
    const task = res
      .text()
      .then((body) => {
        if (done) return
        const decoded = Schema.decodeUnknownSync(Schema.fromJsonString(CredentialListResponse))(body)
        if (decoded.credentials.some((c) => c.id === input.credentialId)) {
          matchedList = decoded
          finish(decoded)
        } else if (isPostActionReq) {
          lastPostStoreList = decoded
        }
      })
      .catch(() => undefined)
      .finally(() => {
        inFlight.delete(task)
      })
    inFlight.add(task)
  }

  input.page.on("request", onRequest)
  input.page.on("response", onResponse)

  return {
    wait: () => {
      if (done) return Promise.resolve(matchedList ?? lastPostStoreList)
      return new Promise((resolve) => {
        resolveWait = resolve
        timer = setTimeout(() => {
          if (done) return
          void Promise.allSettled(inFlight).then(() => {
            finish(matchedList ?? lastPostStoreList)
          })
        }, timeoutMs)
      })
    },
    dispose: () => {
      done = true
      cleanup()
      resolveWait = undefined
    },
  }
}

/**
 * Navigates to `url` and resolves with the first matching response whose
 * request started after the main frame committed the new navigation, avoiding
 * stale responses from the previous page.
 */
export const navigateAndWaitForResponse = async <R extends RehearsalResponseLike>(input: {
  readonly page: {
    on(event: "request", listener: (req: RehearsalRequestLike) => void): unknown
    on(event: "response", listener: (res: R) => void): unknown
    on(event: "framenavigated", listener: (frame: unknown) => void): unknown
    off(event: "request", listener: (req: RehearsalRequestLike) => void): unknown
    off(event: "response", listener: (res: R) => void): unknown
    off(event: "framenavigated", listener: (frame: unknown) => void): unknown
    mainFrame(): unknown
    goto(url: string): Promise<unknown>
  }
  readonly url: string
  readonly origin: string
  readonly pathname: string
  readonly method: string
  readonly timeoutMs?: number
}): Promise<R | undefined> => {
  const timeoutMs = input.timeoutMs ?? 10_000
  const mainFrame = input.page.mainFrame()
  let navigated = false
  const postNavRequests = new Set<RehearsalRequestLike>()
  let settled = false
  let matched: R | undefined
  let resolveWait: ((value: R | undefined) => void) | undefined
  let timer: ReturnType<typeof setTimeout> | undefined

  const cleanup = (): void => {
    if (timer !== undefined) {
      clearTimeout(timer)
      timer = undefined
    }
    input.page.off("framenavigated", onFrameNavigated)
    input.page.off("request", onRequest)
    input.page.off("response", onResponse)
  }

  const finish = (value: R | undefined): void => {
    if (settled) return
    settled = true
    matched = value
    cleanup()
    resolveWait?.(value)
    resolveWait = undefined
  }

  const onFrameNavigated = (frame: unknown): void => {
    if (frame === mainFrame) navigated = true
  }

  const onRequest = (req: RehearsalRequestLike): void => {
    if (settled || !navigated || req.method() !== input.method) return
    if (matchesOriginPath(req.url(), input.origin, input.pathname)) {
      postNavRequests.add(req)
    }
  }

  const onResponse = (res: R): void => {
    if (settled) return
    if (postNavRequests.has(res.request())) {
      finish(res)
    }
  }

  input.page.on("framenavigated", onFrameNavigated)
  input.page.on("request", onRequest)
  input.page.on("response", onResponse)

  try {
    await input.page.goto(input.url)
    if (settled) return matched
    return await new Promise<R | undefined>((resolve) => {
      resolveWait = resolve
      timer = setTimeout(() => finish(undefined), timeoutMs)
    })
  } finally {
    cleanup()
  }
}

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
  #lastCredentials: typeof CredentialListResponse.Type | undefined
  readonly #allowedOrigins: ReadonlySet<string>

  private constructor(
    readonly mode: RehearsalBrowserMode,
    readonly bridge: OriginBridge | null,
    readonly gateOriginUrl: string,
    readonly vaultOriginUrl: string,
    private readonly browser: Browser,
    readonly context: BrowserContext,
    readonly page: Page,
    readonly cdp: CDPSession,
    readonly authenticatorId: string,
    private readonly registerSecret: (secret: string) => void,
  ) {
    this.#allowedOrigins = new Set([gateOriginUrl, vaultOriginUrl])
  }

  static async launch(input: {
    readonly workDir: string
    readonly mode: RehearsalBrowserMode
    readonly registerSecret: (secret: string) => void
  }): Promise<RehearsalBrowser> {
    const mode = input.mode
    let bridge: OriginBridge | null = null
    let resolvedGateOrigin = gateOrigin
    let resolvedVaultOrigin = vaultOrigin
    const launchArgs: Array<string> = ["--no-proxy-server"]

    if (mode.kind === "local-bridge") {
      bridge = await OriginBridge.start({
        dir: input.workDir,
        gatePort: mode.gatePort,
        vaultPort: mode.vaultPort,
      })
      launchArgs.push(
        `--host-resolver-rules=MAP vault.test 127.0.0.1:${bridge.port}, MAP gate.test 127.0.0.1:${bridge.port}, MAP * ~NOTFOUND`,
        `--ignore-certificate-errors-spki-list=${bridge.spkiPin}`,
      )
    } else {
      const gateUrl = normalizeOrigin(mode.gateOrigin, "gateOrigin")
      const vaultUrl = normalizeOrigin(mode.vaultOrigin, "vaultOrigin")
      resolvedGateOrigin = gateUrl.origin
      resolvedVaultOrigin = vaultUrl.origin
      if (mode.forceQuic === true) {
        launchArgs.push(`--origin-to-force-quic-on=${originHostPort(gateUrl)},${originHostPort(vaultUrl)}`)
      }
    }

    const browserHome = join(input.workDir, "browser-home")
    mkdirSync(browserHome, { recursive: true, mode: 0o700 })

    let browser: Browser | undefined
    try {
      browser = await chromium.launch({
        env: buildBrowserEnv(browserHome),
        args: launchArgs,
      })
      // Unrouted context: DO NOT call context.route(...) so HTTP caching remains active.
      // One persistent BrowserContext keeps IndexedDB R21 device keys across ceremonies.
      const context = await browser.newContext({
        viewport: { width: 390, height: 844 },
        colorScheme: "light",
        serviceWorkers: "block",
      })
      await context.grantPermissions(["clipboard-read", "clipboard-write"], { origin: resolvedVaultOrigin })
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

      const rb = new RehearsalBrowser(
        mode,
        bridge,
        resolvedGateOrigin,
        resolvedVaultOrigin,
        browser,
        context,
        page,
        cdp,
        authenticatorId,
        input.registerSecret,
      )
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
        if (!rb.#allowedOrigins.has(origin)) {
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
          if (res.request().method() === "GET" && res.status() === 200) {
            if (parsed.origin === rb.vaultOriginUrl && parsed.pathname === "/v1/credentials") {
              void res
                .text()
                .then((body) => {
                  rb.#lastCredentials = Schema.decodeUnknownSync(Schema.fromJsonString(CredentialListResponse))(body)
                })
                .catch(() => undefined)
            }
          }
        }
      })

      return rb
    } catch (error) {
      await browser?.close().catch(() => undefined)
      await bridge?.close().catch(() => undefined)
      throw error
    }
  }

  get assertionCount(): number {
    return this.#assertions
  }

  private requireBridge(caller: string): OriginBridge {
    if (this.bridge === null) {
      throw new RehearsalAssertionError(
        `${caller} requires local-bridge mode`,
        "mode.kind === 'local-bridge'",
        `mode.kind === '${this.mode.kind}'`,
      )
    }
    return this.bridge
  }

  assertNoBrowserErrors(): void {
    if (this.unexpectedOrigins.length > 0) {
      const expected = [...this.#allowedOrigins].join(" and ")
      throw new RehearsalAssertionError(
        `browser attempted unexpected external origins: ${this.unexpectedOrigins.join(", ")}`,
        `only ${expected}`,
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

  /** Reads a JSON API route using the browser's current cookies for `origin`, bypassing browser cache (local-bridge only). */
  async readJson<A>(origin: string, path: string, schema: Schema.Decoder<A>): Promise<A> {
    if (this.mode.kind !== "local-bridge") {
      throw new RehearsalAssertionError(
        `readJson(${path}) is forbidden in remote-https mode; read state from page responses or DOM`,
        "local-bridge mode",
        this.mode.kind,
      )
    }
    const port = origin === this.gateOriginUrl ? this.mode.gatePort : this.mode.vaultPort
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
    return this.readJson(this.gateOriginUrl, `/api/policy?gate=${encodeURIComponent(gate)}`, PolicyGetResponse)
  }

  /** Sends an authenticated JSON POST to the gate origin and returns status + body text (local-bridge only). */
  async postGateJson(path: string, body: unknown): Promise<{ readonly status: number; readonly text: string }> {
    if (this.mode.kind !== "local-bridge") {
      throw new RehearsalAssertionError(
        `postGateJson(${path}) is forbidden in remote-https mode`,
        "local-bridge mode",
        this.mode.kind,
      )
    }
    const cookies = await this.context.cookies(this.gateOriginUrl)
    for (const c of cookies) this.registerSecret(c.value)
    const cookieHeader = cookies.map((c) => `${c.name}=${c.value}`).join("; ")
    const res = await fetch(`http://127.0.0.1:${this.mode.gatePort}${path}`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        origin: this.gateOriginUrl,
        ...(cookieHeader === "" ? {} : { cookie: cookieHeader }),
      },
      body: JSON.stringify(body),
    })
    return { status: res.status, text: await res.text() }
  }

  async listApprovalIds(): Promise<ReadonlyArray<string>> {
    if (this.mode.kind === "remote-https") {
      return this.listApprovalIdsFromUi()
    }
    const queue = await this.readJson(this.gateOriginUrl, "/api/approvals", ApprovalQueueResponse)
    return queue.agents.flatMap((agent) => agent.approvals.map((a) => a.id))
  }

  /** Lists pending approval IDs via the real Gate UI (`/approvals`) without out-of-band fetches. */
  async listApprovalIdsFromUi(): Promise<ReadonlyArray<string>> {
    const res = await navigateAndWaitForResponse({
      page: this.page,
      url: `${this.gateOriginUrl}/approvals`,
      origin: this.gateOriginUrl,
      pathname: "/api/waiting",
      method: "GET",
      timeoutMs: 10_000,
    })
    if (res !== undefined && res.ok()) {
      const body = await res.text().catch(() => "")
      try {
        const decoded = Schema.decodeUnknownSync(Schema.fromJsonString(WaitingListResponse))(body)
        return decoded.items.flatMap((item) =>
          item.kind === "approval" && item.approval !== undefined ? [item.approval.id] : [],
        )
      } catch {
        // Fall through to DOM extraction.
      }
    }
    const hrefs = await this.page.locator('a[href^="/approvals/apr_"]').evaluateAll((els) =>
      els.map((el) => el.getAttribute("href") ?? "").filter((h) => h.startsWith("/approvals/apr_")),
    )
    return [...new Set(hrefs.map((h) => h.slice("/approvals/".length).split(/[?#]/)[0] ?? "").filter((id) => id !== ""))]
  }

  async readApproval(id: string): Promise<ApprovalDetailBody> {
    return this.readJson(this.gateOriginUrl, `/api/approval?id=${encodeURIComponent(id)}`, ApprovalDetailResponse)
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
    await this.page.goto(this.vaultOriginUrl)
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
    if (this.mode.kind === "local-bridge") {
      const list = await this.readJson(this.vaultOriginUrl, "/v1/credentials", CredentialListResponse)
      expectEqual(list.credentials.length, 0, "initial vaulted credential count")
    } else if (this.#lastCredentials !== undefined) {
      expectEqual(this.#lastCredentials.credentials.length, 0, "initial vaulted credential count")
    }
    this.assertNoBrowserErrors()
  }

  /** Stores a synthetic or live provider credential through the real Vault credential UI. */
  async addCredential(input: {
    readonly presetChoice: string
    readonly label: string
    readonly secret: string
    readonly expectedGate: string
    readonly extraFields?: ReadonlyArray<{ readonly selector: string; readonly value: string }>
  }): Promise<{ readonly id: string; readonly placeholder: string; readonly gate: string }> {
    this.registerSecret(input.secret)
    await this.page.goto(`${this.vaultOriginUrl}/#credentials`)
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
    const credsWaiter =
      this.mode.kind === "remote-https"
        ? createPostActionCredentialWaiter({
            page: this.page,
            vaultOrigin: this.vaultOriginUrl,
            credentialId: id,
            timeoutMs: 10_000,
          })
        : undefined
    let list: CredentialListBody | undefined
    try {
      await this.actionTap()
      await this.page.locator("#credential-dialog").waitFor({ state: "hidden" })
      await this.page.locator("#credential-add").waitFor({ state: "visible" })

      if (this.mode.kind === "local-bridge") {
        list = await this.readJson(this.vaultOriginUrl, "/v1/credentials", CredentialListResponse)
      } else {
        list = await credsWaiter?.wait()
        if (list !== undefined) {
          this.#lastCredentials = list
        }
      }
    } finally {
      credsWaiter?.dispose()
    }
    if (list !== undefined) {
      const stored = list.credentials.find((c) => c.id === id)
      if (stored === undefined) {
        throw new RehearsalAssertionError(`stored credential ${id} missing from /v1/credentials`, id, "missing")
      }
      expectEqual(stored.gate ?? "", input.expectedGate, `stored credential ${id} gate`)
      this.assertNoBrowserErrors()
      return { id, placeholder: stored.placeholder, gate: stored.gate ?? "" }
    }
    this.assertNoBrowserErrors()
    return { id, placeholder: `scro-${id}`, gate: input.expectedGate }
  }

  /** Mints a scoped machine token through the real Vault UI and verifies its CA pin. */
  async mintMachine(input: {
    readonly credentialId: string
    readonly agentId: string
    readonly proxyHost: string
    readonly expectedProxyPort?: number
    readonly extraCredentialIds?: ReadonlyArray<string>
  }): Promise<{ readonly setupLine: string; readonly caSha256: string; readonly proxyUrl: string }> {
    const tokensNav = this.page.locator('#nav a[href="#tokens"]')
    if (this.page.url().startsWith(this.vaultOriginUrl) && (await tokensNav.isVisible())) {
      await tokensNav.click()
    } else {
      await this.page.goto(`${this.vaultOriginUrl}/#tokens`)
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
    if (input.expectedProxyPort !== undefined) {
      expectEqual(Number(parsedProxy.port), input.expectedProxyPort, "minted proxy port")
    }
    expectEqual(parsedProxy.username, input.agentId, "minted proxy agent id")

    const caUrl =
      this.mode.kind === "local-bridge"
        ? `http://127.0.0.1:${this.mode.vaultPort}/v1/ca.pem`
        : `${this.vaultOriginUrl}/v1/ca.pem`
    const caRes = await fetch(caUrl)
    expectCondition(caRes.ok, "GET /v1/ca.pem", "HTTP 200", `HTTP ${caRes.status}`)
    const fingerprint = caHash(await caRes.text())
    expectEqual(caSha256, fingerprint, "setup line CA SHA-256 matches /v1/ca.pem")

    await this.page.getByRole("button", { name: "Done, hide the token" }).click()
    this.assertNoBrowserErrors()
    return { setupLine, caSha256, proxyUrl }
  }

  /**
   * Signs in to the Gate origin through the real Vault relay ceremony.
   * Handles both single-tap (local non-enforced) and R21 enforced
   * `403 ui_key_bind_required` -> `/signin/bind` -> second `ceremonyTap("signin")`
   * within the same persistent `BrowserContext`.
   */
  async signInGate(): Promise<void> {
    await this.page.goto(`${this.gateOriginUrl}/login`)
    await this.page.getByRole("button", { name: "Sign in on the vault page", exact: true }).click()
    await this.page.waitForURL((url) => url.origin === this.vaultOriginUrl && url.hash.startsWith("#signin="))
    const firstHash = new URL(this.page.url()).hash
    await this.page.locator("#ceremony-approve:enabled").waitFor()
    const firstRes = await this.ceremonyTap("signin", false)
    if (firstRes.status() === 403) {
      const errBody = await firstRes.text().catch(() => "")
      if (!errBody.includes("ui_key_bind_required")) {
        throw new RehearsalAssertionError(
          `/v1/relay/signin.finish returned 403 without ui_key_bind_required: ${errBody.slice(0, 300)}`,
          "HTTP 200 or 403 ui_key_bind_required",
          `HTTP 403 ${errBody.slice(0, 300)}`,
        )
      }
      // R21 enforced mode: app.js calls startVaultRootedUiKeyBind(), navigates through
      // /signin/bind on gateOrigin, and returns to vaultOrigin with a bound #signin=... hash.
      await this.page.waitForURL(
        (url) => url.origin === this.vaultOriginUrl && url.hash.startsWith("#signin=") && url.hash !== firstHash,
      )
      await this.page.locator("#ceremony-approve:enabled").waitFor()
      await this.ceremonyTap("signin", true)
    } else {
      expectCondition(firstRes.ok(), "/v1/relay/signin.finish tap", "HTTP 2xx", `HTTP ${firstRes.status()}`)
    }
    await this.page.waitForURL(
      (url) =>
        url.origin === this.gateOriginUrl &&
        url.pathname !== "/signin" &&
        url.pathname !== "/signin/bind" &&
        url.pathname !== "/login",
    )
    this.assertNoBrowserErrors()
  }

  /** Signs the first GitHub policy version on `/onboarding` using the real UI and Vault passkey tap. */
  async signFirstGithubPolicy(input: { readonly owner: string; readonly credentialId: string }): Promise<void> {
    await this.page.goto(`${this.gateOriginUrl}/onboarding`)
    await this.page.getByLabel(/GitHub users or orgs/i).fill(input.owner)
    const idInput = this.page.locator('input[id^="cred-"], input[placeholder*="github-"]').first()
    if ((await idInput.count()) > 0 && (await idInput.isVisible())) {
      const current = (await idInput.inputValue()).trim()
      if (current === "") await idInput.fill(input.credentialId)
    }
    await this.page.getByLabel(/I read what scro cannot see/i).check()
    await this.page.getByRole("button", { name: "Review the first version", exact: true }).click()
    const signBtn = this.page.getByRole("button", { name: "Sign on the vault page", exact: true })
    await signBtn.waitFor()
    const [beginRes] = await Promise.all([this.waitForPost("/v1/relay/policy.begin"), signBtn.click()])
    await this.page.waitForURL((url) => url.origin === this.vaultOriginUrl && url.hash.startsWith("#policy="))
    expectCondition(beginRes.ok(), "POST /v1/relay/policy.begin", "HTTP 200", `HTTP ${beginRes.status()}`)
    const confirmBox = this.page.locator("#ceremony-confirm")
    if ((await confirmBox.count()) > 0 && (await confirmBox.isVisible())) {
      await confirmBox.check()
    }
    await this.ceremonyTap("policy", true)
    await this.page.getByRole("link", { name: "Back to scro" }).click()
    await this.page.waitForURL((url) => url.origin === this.gateOriginUrl)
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
    const bridge = this.requireBridge("editAndSignJsonPolicy")
    const bridgeMark = bridge.hits.length
    await this.page.goto(`${this.gateOriginUrl}/policy?gate=${encodeURIComponent(input.gate)}`)
    const editBtn = this.page.getByRole("button", { name: `Edit the ${input.gateDisplayName} policy` })
    await editBtn.waitFor()

    // Verify GET /api/policy?gate=<gate> hit origin with Cache-Control: no-store.
    const initialPolicyHit = bridge
      .since(bridgeMark)
      .find((h) => h.host === "gate.test" && h.method === "GET" && h.path === "/api/policy" && h.query.includes(`gate=${input.gate}`))
    expectCondition(initialPolicyHit !== undefined, `initial GET /api/policy?gate=${input.gate}`, "origin hit", "no origin hit")
    expectEqual(initialPolicyHit?.cacheControl, "no-store", `GET /api/policy?gate=${input.gate} Cache-Control`)

    const beforePolicy = await this.readPolicy(input.gate)
    expectEqual(beforePolicy.version, input.expectedBaseVersion, `${input.gate} initial policy version`)

    await editBtn.click()
    const textarea = this.page.locator("textarea.policy-json")
    await textarea.waitFor({ state: "attached" })
    // Some panels keep the JSON in a closed "Edit raw JSON" fold.
    if (!(await textarea.isVisible())) await this.page.locator(".policy-json-fold > summary").click()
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

    const vaultBridgeMark = bridge.hits.length
    const [beginRes] = await Promise.all([
      this.waitForPost("/v1/relay/policy.begin"),
      this.page.getByRole("button", { name: "Sign on the vault page", exact: true }).click(),
    ])
    await this.page.waitForURL((url) => url.origin === this.vaultOriginUrl && url.hash.startsWith("#policy="))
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
    const vaultJsonHits = bridge
      .since(vaultBridgeMark)
      .filter((h) => h.host === "vault.test" && (h.path.startsWith("/v1/relay/") || h.path === "/v1/status"))
    expectCondition(vaultJsonHits.length > 0, "vault JSON hits during policy ceremony", ">= 1 hit", "0 hits")
    for (const hit of vaultJsonHits) {
      expectEqual(hit.cacheControl, "no-store", `vault ${hit.method} ${hit.path} Cache-Control`)
    }

    // Return to gate policy page.
    await this.page.getByRole("link", { name: "Back to scro" }).click()
    await this.page.waitForURL((url) => url.origin === this.gateOriginUrl)

    // Perform an ORDINARY browser reload (no cache bypass) in the unrouted context!
    const reloadMark = bridge.hits.length
    await this.page.goto(`${this.gateOriginUrl}/policy?gate=${encodeURIComponent(input.gate)}`)
    await editBtn.waitFor()
    const reloadHitMark = bridge.hits.length
    await this.page.reload({ waitUntil: "networkidle" })
    await editBtn.waitFor()

    const reloadPolicyHits = bridge
      .since(reloadHitMark)
      .filter((h) => h.host === "gate.test" && h.method === "GET" && h.path === "/api/policy" && h.query.includes(`gate=${input.gate}`))
    expectCondition(
      reloadPolicyHits.length >= 1,
      `ordinary reload hit origin for GET /api/policy?gate=${input.gate}`,
      ">= 1 fresh origin read (not cached)",
      `${reloadPolicyHits.length} origin hits (bridge hits since nav: ${bridge.since(reloadMark).length})`,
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
   * Decides a pending approval on `<gateOrigin>/approvals/<id>` through the
   * real Gate + Vault ceremony page.
   */
  async decideApproval(input: {
    readonly approvalId: string
    readonly decision: "approve" | "deny"
    readonly mode?: "once" | "grant"
    readonly grantWidthLabel?: string
    readonly expectedText?: ReadonlyArray<string>
  }): Promise<void> {
    await this.page.goto(`${this.gateOriginUrl}/approvals/${encodeURIComponent(input.approvalId)}`)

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

    const forGroup = this.page.getByRole("group", { name: "For" })
    if (input.mode === "once") {
      const onceChip = forGroup.getByRole("button", { name: "Once", exact: true })
      const handoffReady = this.page.getByRole("button", { name: /^Review:|review and approve|approve.*on.*vault/i })
      await Promise.race([onceChip.waitFor(), handoffReady.waitFor()])
      if ((await onceChip.count()) > 0 && (await onceChip.isVisible())) {
        await onceChip.click()
      }
    } else if (input.mode === "grant") {
      await forGroup.waitFor()
      const grantChip = forGroup.locator("button.time-chip:not(.is-locked):not(.policy-chip):not(.time-chip-other)").filter({
        hasNotText: /^Once$/,
      }).first()
      await grantChip.waitFor()
      await grantChip.click()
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
    await this.page.waitForURL((url) => url.origin === this.vaultOriginUrl && url.hash.startsWith("#approval="))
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
    await this.bridge?.close().catch(() => undefined)
  }
}
