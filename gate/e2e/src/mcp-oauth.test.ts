/**
 * End-to-end test of two-leg federated OAuth 2.1 custody for remote MCP:
 * - POST /v1/mcp/enroll-intent on scro.agent
 * - RFC 9728 PRM + RFC 8414 AS discovery + DCR + Leg-1/Leg-2 PKCE S256
 * - Keybox credential offer + passkey credential.add + synthetic CODE_SCRO
 * - Placeholder `scro-mcp-<cred_id>` returned to harness (never upstream tokens)
 * - Tool call through gate `mcp` + expiry-triggered single-use refresh rotation
 * - Vault lock returns HTTP 503 (never 401) + unlock recovery from oauth_sessions.json
 * - Zero-secret-on-disk walk across temp dir, SQLite DBs, logs, and configs
 * - Hostile SSRF token_endpoint rejected by network guard
 */
import { createHash, randomBytes, X509Certificate } from "node:crypto"
import { mkdirSync, readdirSync, readFileSync, statSync } from "node:fs"
import { join } from "node:path"
import { Schema } from "effect"
import { chromium } from "playwright-core"
import { afterAll, beforeAll, describe, expect, it } from "vitest"
import { approveOnce, waitForNewApproval } from "./approver"
import { ApprovalQueue } from "../../apps/web/src/lib/approval-api"
import { authOAuthHost, type FakeMcpOAuth, hostileMcpHost, mcpOAuthHost } from "./fake-mcp-oauth"
import { run } from "./processes"
import { buildBrowserEnv, OriginBridge } from "./rehearse/browser"
import { Stack, vaultOrigin } from "./stack"
import { VaultActions } from "./vault-actions"

const Minted = Schema.Struct({ token: Schema.String, id: Schema.String })
const OfferView = Schema.Struct({
  offer_id: Schema.String,
  sealed_sha256: Schema.String,
  preset: Schema.String,
  hosts: Schema.Array(Schema.String),
  mcp_oauth: Schema.Struct({
    resource_origin: Schema.String,
    token_endpoint: Schema.String,
    client_id: Schema.String,
    cross_site_token_endpoint: Schema.optionalKey(Schema.Boolean),
  }),
})
const AddResult = Schema.Struct({
  id: Schema.String,
  redirect_url: Schema.String,
})
const RegisterReply = Schema.Struct({ client_id: Schema.String })

const oauthAgent = "mcp-oauth-e2e"

const parseHttp = (raw: string): { readonly status: number; readonly headers: Record<string, string>; readonly body: string } => {
  let rest = raw
  let head = ""
  while (rest.startsWith("HTTP/")) {
    const sep = rest.indexOf("\r\n\r\n")
    const altSep = rest.indexOf("\n\n")
    const useCrlf = sep >= 0 && (altSep < 0 || sep < altSep)
    const splitAt = useCrlf ? sep : altSep
    const delimLen = useCrlf ? 4 : 2
    if (splitAt < 0) break
    head = rest.slice(0, splitAt)
    rest = rest.slice(splitAt + delimLen)
  }
  const lines = head.split(/\r?\n/)
  const status = Number((lines[0] ?? "HTTP/1.1 0").split(" ")[1] ?? "0")
  const headers: Record<string, string> = {}
  for (const line of lines.slice(1)) {
    const colon = line.indexOf(":")
    if (colon <= 0) continue
    headers[line.slice(0, colon).trim().toLowerCase()] = line.slice(colon + 1).trim()
  }
  return { status, headers, body: rest }
}

const walkFiles = (root: string): ReadonlyArray<string> => {
  const out: Array<string> = []
  const stack: Array<string> = [root]
  while (stack.length > 0) {
    const cur = stack.pop()
    if (cur === undefined) continue
    for (const ent of readdirSync(cur)) {
      const full = join(cur, ent)
      const st = statSync(full)
      if (st.isDirectory()) stack.push(full)
      else if (st.isFile() && st.size <= 32 * 1024 * 1024) out.push(full)
    }
  }
  return out
}

describe("two-leg federated MCP OAuth 2.1 custody", () => {
  let stack: Stack
  let fake: FakeMcpOAuth
  let page: VaultActions
  let proxyLine = ""
  let caPemPath = ""
  let tokenId = ""
  let agentSecret = ""

  const proxyCurl = async (opts: {
    readonly method?: string
    readonly url: string
    readonly body?: string
    readonly contentType?: string
    readonly headers?: ReadonlyArray<string>
  }) => {
    const args = [
      "-sS",
      "-i",
      "--proxy",
      proxyLine,
      "--cacert",
      caPemPath,
      "--proxy-cacert",
      caPemPath,
      "-X",
      opts.method ?? "GET",
      ...(opts.contentType === undefined ? [] : ["-H", `Content-Type: ${opts.contentType}`]),
      ...(opts.headers ?? []).flatMap((h) => ["-H", h]),
      ...(opts.body === undefined ? [] : ["--data-binary", "@-"]),
      opts.url,
    ]
    const res = await run("curl", args, {
      env: { PATH: "/usr/bin:/bin" },
      ...(opts.body === undefined ? {} : { stdin: opts.body }),
      timeoutMs: 90_000,
    })
    return parseHttp(res.stdout)
  }

  beforeAll(async () => {
    stack = await Stack.start({ mcpOAuth: true })
    if (stack.fakeMcpOAuth === undefined) throw new Error("missing fakeMcpOAuth")
    fake = stack.fakeMcpOAuth
    page = new VaultActions(stack)
    caPemPath = stack.agent.boot.ca_pem_path

    const minted = await page.act(
      { kind: "token.mint", agent_id: oauthAgent, credentials: [], ttl_s: 3600, source_cidrs: ["127.0.0.1/32"] },
      Minted,
    )
    tokenId = minted.id
    agentSecret = minted.token
    proxyLine = `https://${oauthAgent}:${agentSecret}@127.0.0.1:${new URL(stack.agent.boot.https_proxy).port}`
  }, 180_000)

  afterAll(async () => {
    await stack?.stop(false)
    await fake?.stop()
  })

  const pendingIds = async (): Promise<ReadonlySet<string>> => {
    const queue = await stack.browser.get("/api/approvals", ApprovalQueue)
    return new Set(queue.agents.flatMap((a) => a.approvals.map((x) => x.id)))
  }

  it("enrolls via two-leg PKCE, refreshes rotating tokens, returns 503 while locked, leaks zero secrets, and blocks SSRF", async () => {
    // 1. Register enroll-intent for mcp-oauth.e2e.test
    const enroll = await proxyCurl({
      method: "POST",
      url: "https://scro.agent/v1/mcp/enroll-intent",
      contentType: "application/json",
      body: JSON.stringify({ host: mcpOAuthHost }),
    })
    expect(enroll.status).toBe(200)

    // 2. Unauthenticated probe returns 401 pointing at Leg 1 PRM
    const probe = await proxyCurl({
      method: "POST",
      url: `https://${mcpOAuthHost}/mcp`,
      contentType: "application/json",
      body: JSON.stringify({ jsonrpc: "2.0", id: 0, method: "initialize" }),
    })
    expect(probe.status).toBe(401)
    expect(probe.headers["www-authenticate"]).toContain(`https://${mcpOAuthHost}/.well-known/oauth-protected-resource`)

    // 3. Leg 1 PRM, AS metadata, and DCR /register
    const prm = await proxyCurl({ url: `https://${mcpOAuthHost}/.well-known/oauth-protected-resource` })
    expect(prm.status).toBe(200)
    expect(prm.body).toContain(`https://${mcpOAuthHost}`)

    const reg = await proxyCurl({
      method: "POST",
      url: `https://${mcpOAuthHost}/register`,
      contentType: "application/json",
      body: JSON.stringify({ redirect_uris: ["http://127.0.0.1:43210/callback"], client_name: "e2e-harness" }),
    })
    expect(reg.status).toBe(201)
    const regJson = Schema.decodeUnknownSync(Schema.fromJsonString(RegisterReply))(reg.body)

    // 4. Leg 1 /authorize -> redirects to upstream fake AS
    const verifierH = randomBytes(32).toString("base64url")
    const challengeH = createHash("sha256").update(verifierH).digest("base64url")
    const authParams = new URLSearchParams({
      response_type: "code",
      client_id: regJson.client_id,
      redirect_uri: "http://127.0.0.1:43210/callback",
      code_challenge: challengeH,
      code_challenge_method: "S256",
      state: "h-state-1",
    })
    const authRes = await proxyCurl({ url: `https://${mcpOAuthHost}/authorize?${authParams.toString()}` })
    expect(authRes.status).toBe(302)
    const upAuthLoc = authRes.headers["location"] ?? ""
    expect(upAuthLoc).toContain(`https://${authOAuthHost}/authorize`)

    // 5. Simulate person completing upstream AS consent directly against fake AS
    const upAuthUrl = new URL(upAuthLoc)
    const directUpUrl = new URL(upAuthLoc)
    directUpUrl.port = String(fake.asPort)
    const upConsent = await run(
      "curl",
      ["-sS", "-i", "--cacert", fake.caPem, "--resolve", `${authOAuthHost}:${fake.asPort}:127.0.0.1`, directUpUrl.toString()],
      { env: { PATH: "/usr/bin:/bin" }, timeoutMs: 30_000 },
    )
    const upConsentParsed = parseHttp(upConsent.stdout)
    expect(upConsentParsed.status).toBe(302)
    const cbLoc = upConsentParsed.headers["location"] ?? ""
    expect(cbLoc).toContain(`https://${mcpOAuthHost}/oauth/callback`)
    expect(upAuthUrl.searchParams.get("code_challenge_method")).toBe("S256")

    // 6. Proxy handles Leg 2 /oauth/callback -> exchanges code in RAM -> stages keybox offer
    const cbRes = await proxyCurl({ url: cbLoc })
    expect(cbRes.status).toBe(302)
    const vaultLoc = cbRes.headers["location"] ?? ""
    expect(vaultLoc.startsWith(`${vaultOrigin}/#offer=`)).toBe(true)
    expect(vaultLoc).not.toContain("&")
    const offerId = new URLSearchParams(vaultLoc.split("#")[1] ?? "").get("offer") ?? ""
    expect(offerId.length).toBeGreaterThan(0)

    // 7. Approver views offer and verifies real built Vault UI (app.js + vault.js) in Chromium
    const offer = await page.call("GET", `/v1/credential-offers/${offerId}`, OfferView)
    expect(offer.preset).toBe("mcp")
    expect(offer.mcp_oauth.resource_origin).toBe(`https://${mcpOAuthHost}`)
    expect(offer.mcp_oauth.token_endpoint).toBe(`https://${authOAuthHost}/token`)
    // Both hosts share eTLD+1 "e2e.test", so cross_site_token_endpoint is false (omitted).
    expect(offer.mcp_oauth.cross_site_token_endpoint ?? false).toBe(false)

    const bridge = await OriginBridge.start({
      dir: join(stack.dir, "pw-bridge"),
      gatePort: Number(new URL(stack.browser.baseUrl).port),
      vaultPort: Number(new URL(stack.browser.vault.baseUrl).port),
    })
    const browserHome = join(stack.dir, "pw-home")
    mkdirSync(browserHome, { recursive: true, mode: 0o700 })
    const pwBrowser = await chromium.launch({
      env: buildBrowserEnv(browserHome),
      args: [
        "--no-proxy-server",
        `--host-resolver-rules=MAP vault.test 127.0.0.1:${bridge.port}, MAP gate.test 127.0.0.1:${bridge.port}, MAP * ~NOTFOUND`,
        `--ignore-certificate-errors-spki-list=${bridge.spkiPin}`,
      ],
    })
    const shotDir = process.env["SCRO_MCP_OAUTH_SCREENSHOT_DIR"]
    if (shotDir !== undefined && shotDir !== "") {
      mkdirSync(shotDir, { recursive: true })
    }
    const readCookie = stack.browser.vault.readCookieHeader()
    const cookieEq = readCookie?.indexOf("=") ?? -1
    const vaultCookies: Array<{
      readonly name: string
      readonly value: string
      readonly url: string
      readonly httpOnly: boolean
      readonly secure: boolean
      readonly sameSite: "Lax"
    }> =
      readCookie !== undefined && cookieEq > 0
        ? [
            {
              name: readCookie.slice(0, cookieEq),
              value: readCookie.slice(cookieEq + 1),
              url: `${vaultOrigin}/`,
              httpOnly: true,
              secure: true,
              sameSite: "Lax",
            },
          ]
        : []
    try {
      const sameCtx = await pwBrowser.newContext({
        viewport: { width: 390, height: 844 },
        deviceScaleFactor: 2,
        colorScheme: "light",
        serviceWorkers: "block",
      })
      if (vaultCookies.length > 0) await sameCtx.addCookies(vaultCookies)
      const samePage = await sameCtx.newPage()
      samePage.setDefaultTimeout(15_000)
      await samePage.goto(vaultLoc, { waitUntil: "domcontentloaded" })
      await samePage.locator("#key-store").waitFor({ state: "visible" })
      // Wait for prepareKey challenge fetch so the primary button is enabled before capture.
      await samePage.locator("#key-store:not([disabled])").waitFor({ state: "visible", timeout: 10_000 }).catch(() => {})
      const bodyText = (await samePage.textContent("body")) ?? ""
      expect(bodyText).not.toContain("link_refused")
      expect(bodyText).not.toContain("Changes that widen access")
      expect(await samePage.locator("#key-danger-title").count()).toBe(0)
      expect(await samePage.locator("#key-widen").count()).toBe(0)
      expect(await samePage.locator("#key-oauth-cross-site").count()).toBe(0)
      const titleText = (await samePage.locator("#key-dialog-title").textContent()) ?? ""
      expect(titleText).toBe(`Store ${mcpOAuthHost} OAuth`)
      expect(titleText).not.toContain(":443")
      const lineText = (await samePage.locator("#key-line").textContent()) ?? ""
      expect(lineText).not.toContain(":443")
      expect(lineText).toContain("OAuth 2.1")
      const machineBox = samePage.locator(`#key-agents input[name="token"][value="${tokenId}"]`)
      expect(await machineBox.isChecked()).toBe(true)
      expect((await samePage.locator("#key-store").textContent()) ?? "").toBe(`Store for ${oauthAgent} with passkey`)
      if (shotDir !== undefined && shotDir !== "") {
        await samePage.screenshot({ path: join(shotDir, "mcp-oauth-offer-same-site.png"), fullPage: false, animations: "disabled" })
      }
      await sameCtx.close()

      if (shotDir !== undefined && shotDir !== "") {
        const crossCtx = await pwBrowser.newContext({
          viewport: { width: 390, height: 844 },
          deviceScaleFactor: 2,
          colorScheme: "light",
          serviceWorkers: "block",
        })
        if (vaultCookies.length > 0) await crossCtx.addCookies(vaultCookies)
        const crossPage = await crossCtx.newPage()
        crossPage.setDefaultTimeout(15_000)
        await crossPage.route(`**/v1/credential-offers/${offerId}`, async (route) => {
          const resp = await stack.browser.vault.call("GET", `/v1/credential-offers/${offerId}`)
          const raw = await resp.json()
          const isObj = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null && !Array.isArray(v)
          if (isObj(raw) && isObj(raw["mcp_oauth"])) {
            raw["mcp_oauth"] = {
              ...raw["mcp_oauth"],
              cross_site_token_endpoint: true,
            }
          }
          await route.fulfill({ status: resp.status, contentType: "application/json", json: raw })
        })
        await crossPage.goto(vaultLoc, { waitUntil: "domcontentloaded" })
        await crossPage.locator("#key-oauth-cross-site").waitFor({ state: "visible" })
        await crossPage.locator("#key-store:not([disabled])").waitFor({ state: "visible", timeout: 10_000 }).catch(() => {})
        expect(await crossPage.locator("#key-danger-title").count()).toBe(0)
        expect(await crossPage.locator("#key-widen").count()).toBe(0)
        expect(await crossPage.locator(`#key-agents input[name="token"][value="${tokenId}"]`).isChecked()).toBe(true)
        await crossPage.screenshot({ path: join(shotDir, "mcp-oauth-offer-cross-site-warning.png"), fullPage: false, animations: "disabled" })
        await crossCtx.close()
      }
    } finally {
      await pwBrowser.close()
      await bridge.close()
    }

    const credId = "mcp-oauth-e2e-cred"
    const added = await page.act(
      {
        kind: "credential.add",
        id: credId,
        sealed_sha256: offer.sealed_sha256,
        allow: [{ host: `${mcpOAuthHost}:443`, methods: ["*"], path: "/**" }],
        deny: [],
        inject: [{ host: `${mcpOAuthHost}:443`, scheme: "mcp_oauth" }],
        gate: "mcp",
        group: "",
        env: [],
        label: "E2E OAuth MCP",
        tokens: [tokenId],
        offer: offer.offer_id,
        mcp_oauth: {
          resource_origin: offer.mcp_oauth.resource_origin,
          token_endpoint: offer.mcp_oauth.token_endpoint,
          client_id: offer.mcp_oauth.client_id,
        },
      },
      AddResult,
    )
    const cbParsed = new URL(added.redirect_url)
    const codeScro = cbParsed.searchParams.get("code") ?? ""
    expect(codeScro.length).toBeGreaterThan(0)
    expect(cbParsed.searchParams.get("state")).toBe("h-state-1")

    // Verify GET /oauth/complete?offer=<id> redirects once to the validated harness callback URL (single-use).
    const completeRes = await proxyCurl({ url: `https://${mcpOAuthHost}/oauth/complete?offer=${encodeURIComponent(offerId)}` })
    expect(completeRes.status).toBe(302)
    expect(completeRes.headers["location"]).toBe(added.redirect_url)
    const completeReplay = await proxyCurl({ url: `https://${mcpOAuthHost}/oauth/complete?offer=${encodeURIComponent(offerId)}` })
    expect(completeReplay.status).toBe(404)

    // 8. Leg 1 /token verifies PKCE S256 and returns placeholder scro-mcp-<cred_id>
    const tokRes = await proxyCurl({
      method: "POST",
      url: `https://${mcpOAuthHost}/token`,
      contentType: "application/x-www-form-urlencoded",
      body: new URLSearchParams({
        grant_type: "authorization_code",
        code: codeScro,
        client_id: regJson.client_id,
        redirect_uri: "http://127.0.0.1:43210/callback",
        code_verifier: verifierH,
      }).toString(),
    })
    expect(tokRes.status).toBe(200)
    expect(tokRes.body).toContain(`scro-mcp-${credId}`)
    for (const s of fake.issuedSecrets) {
      expect(tokRes.body).not.toContain(s)
    }
    const placeholder = `scro-mcp-${credId}`

    // 9. tools/call through gate `mcp` triggers single-use refresh (expires_in=60 < 5m)
    const seen = await pendingIds()
    const callPending = proxyCurl({
      method: "POST",
      url: `https://${mcpOAuthHost}/mcp`,
      contentType: "application/json",
      headers: [`Authorization: Bearer ${placeholder}`, "MCP-Protocol-Version: 2025-11-25"],
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "ping_tool", arguments: {} } }),
    })
    const apr = await waitForNewApproval(stack.browser, seen)
    await approveOnce(stack.browser, stack.phone, apr.id)
    const callRes = await callPending
    expect(callRes.status).toBe(200)
    expect(callRes.body).toContain("ok:ping_tool:seq=2")
    expect(fake.refreshCount).toBe(1)

    // 10. Lock vault -> Leg 1 /token returns HTTP 503 (never 401!)
    await page.lockVault()
    const lockedTok = await proxyCurl({
      method: "POST",
      url: `https://${mcpOAuthHost}/token`,
      contentType: "application/x-www-form-urlencoded",
      body: new URLSearchParams({ grant_type: "refresh_token", refresh_token: placeholder }).toString(),
    })
    expect(lockedTok.status).toBe(503)

    // 11. Unlock -> recovers seamlessly from oauth_sessions.json
    await page.unlockVault()
    const seen2 = await pendingIds()
    const call2Pending = proxyCurl({
      method: "POST",
      url: `https://${mcpOAuthHost}/mcp`,
      contentType: "application/json",
      headers: [`Authorization: Bearer ${placeholder}`, "MCP-Protocol-Version: 2025-11-25"],
      body: JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/call", params: { name: "ping_tool", arguments: {} } }),
    })
    const apr2 = await waitForNewApproval(stack.browser, seen2)
    await approveOnce(stack.browser, stack.phone, apr2.id)
    const call2Res = await call2Pending
    expect(call2Res.status).toBe(200)
    expect(call2Res.body).toContain("ok:ping_tool:seq=2")

    // 12. Hostile SSRF test: token_endpoint pointing to http/https 127.0.0.1:8082/v1/fetch
    // and RFC1918 10.0.0.1 are refused before dialing upstream.
    const enrollHostile = await proxyCurl({
      method: "POST",
      url: "https://scro.agent/v1/mcp/enroll-intent",
      contentType: "application/json",
      body: JSON.stringify({ host: hostileMcpHost }),
    })
    expect(enrollHostile.status).toBe(200)
    const regH = await proxyCurl({
      method: "POST",
      url: `https://${hostileMcpHost}/register`,
      contentType: "application/json",
      body: JSON.stringify({ redirect_uris: ["http://127.0.0.1:43211/callback"] }),
    })
    const regHJson = Schema.decodeUnknownSync(Schema.fromJsonString(RegisterReply))(regH.body)
    const ssrfLoopbackHTTP = await proxyCurl({
      url: `https://${hostileMcpHost}/authorize?${new URLSearchParams({
        response_type: "code",
        client_id: regHJson.client_id,
        redirect_uri: "http://127.0.0.1:43211/callback",
        code_challenge: challengeH,
        code_challenge_method: "S256",
        state: "s-h-http",
      }).toString()}`,
    })
    expect(ssrfLoopbackHTTP.status).toBe(400)

    fake.setHostileTokenEndpoint("https://127.0.0.1:8082/v1/fetch")
    const ssrfLoopbackHTTPS = await proxyCurl({
      url: `https://${hostileMcpHost}/authorize?${new URLSearchParams({
        response_type: "code",
        client_id: regHJson.client_id,
        redirect_uri: "http://127.0.0.1:43211/callback",
        code_challenge: challengeH,
        code_challenge_method: "S256",
        state: "s-h-https",
      }).toString()}`,
    })
    expect(ssrfLoopbackHTTPS.status).toBe(403)

    fake.setHostileTokenEndpoint("https://10.0.0.1/token")
    const ssrfRfc1918 = await proxyCurl({
      url: `https://${hostileMcpHost}/authorize?${new URLSearchParams({
        response_type: "code",
        client_id: regHJson.client_id,
        redirect_uri: "http://127.0.0.1:43211/callback",
        code_challenge: challengeH,
        code_challenge_method: "S256",
        state: "s-h2",
      }).toString()}`,
    })
    expect(ssrfRfc1918.status).toBe(403)

    // 13. Zero-secret-on-disk walk across temp dir, SQLite DBs, logs, and configs.
    for (const file of [...walkFiles(stack.dir), ...walkFiles(stack.agent.home)]) {
      const content = readFileSync(file).toString("latin1")
      for (const secret of fake.issuedSecrets) {
        if (content.includes(secret)) {
          throw new Error(`upstream OAuth secret leaked to disk in ${file}`)
        }
      }
    }
    const caHash = createHash("sha256").update(new X509Certificate(readFileSync(caPemPath)).raw).digest("hex")
    expect(caHash.length).toBe(64)
  }, 180_000)
})
