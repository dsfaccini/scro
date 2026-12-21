/**
 * End-to-end harness test:
 * 1. Remote Streamable HTTP + OAuth 2.1 enrollment, RFC 9728 / RFC 8414 /
 *    RFC 9207 loopback discovery & `iss` consistency, tool approval, and
 *    single-use refresh driven over `scro gateway`'s plain loopback HTTP URL
 *    (`http://127.0.0.1:<port>/<gw_secret>/mcp/...`) with ZERO `HTTPS_PROXY`
 *    and ZERO custom CA configured in the client.
 * 2. Local `stdio` MCP server wrapped via `runMcpWrap` calling the real
 *    signed `POST https://scro.agent/v1/agent/mcp/authorize` endpoint through
 *    `scro-proxy-test` + `gate` + `softpasskey`.
 * 3. Full zero-secret-on-disk walk across isolated temp `HOME`, `CODEX_HOME`,
 *    `CLAUDE_CONFIG_DIR`, SQLite DBs, and logs.
 */
import { createHash, randomBytes } from "node:crypto"
import { mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs"
import { request as httpRequest } from "node:http"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { PassThrough } from "node:stream"
import { Effect, Option, Schema } from "effect"
import { afterAll, beforeAll, describe, expect, it } from "vitest"
import { McpAgentAuthorizeResponse } from "../../packages/core/src/mcp"
import { ApprovalQueue } from "../../apps/web/src/lib/approval-api"
import { ClientError, ScroClient } from "../../apps/cli/src/client"
import { formatGatewayBaseUrl, gatewayFilePath, newGatewaySecret } from "../../apps/cli/src/gateway/config"
import { fetchTokenHostsViaTunnel, openProxyTunnel, startGatewayServer, type RunningGateway } from "../../apps/cli/src/gateway/server"
import { adoptMcpConfigs, sealInlineSecretViaProxy } from "../../apps/cli/src/mcp-adopt/adopt"
import { buildWrappedChildEnv, runMcpWrap } from "../../apps/cli/src/mcp-wrap/wrap"
import { approveOnce, waitForNewApproval } from "./approver"
import { authOAuthHost, type FakeMcpOAuth, mcpOAuthHost } from "./fake-mcp-oauth"
import { run } from "./processes"
import { Stack } from "./stack"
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
  }),
})
const StaticOfferView = Schema.Struct({
  offer_id: Schema.String,
  preset: Schema.String,
  hosts: Schema.Array(Schema.String),
  inject: Schema.Array(
    Schema.Struct({
      host: Schema.String,
      scheme: Schema.String,
      name: Schema.optionalKey(Schema.String),
    }),
  ),
})
const AddResult = Schema.Struct({ id: Schema.String, redirect_url: Schema.String })

const harnessAgent = "mcp-harness-e2e"

const loopbackHttp = (
  urlStr: string,
  opts: {
    readonly method?: string
    readonly body?: string
    readonly headers?: Record<string, string>
  } = {},
) =>
  new Promise<{ readonly status: number; readonly headers: Record<string, string>; readonly body: string }>((resolve, reject) => {
    const u = new URL(urlStr)
    const req = httpRequest(
      {
        host: u.hostname,
        port: Number(u.port),
        path: `${u.pathname}${u.search}`,
        method: opts.method ?? "GET",
        headers: {
          host: u.host,
          ...opts.headers,
          ...(opts.body === undefined ? {} : { "content-length": String(Buffer.byteLength(opts.body)) }),
        },
      },
      (res) => {
        const chunks: Array<Buffer> = []
        res.on("data", (c: Buffer) => chunks.push(c))
        res.on("end", () => {
          const headers: Record<string, string> = {}
          for (const [k, v] of Object.entries(res.headers)) {
            if (typeof v === "string") headers[k.toLowerCase()] = v
            else if (Array.isArray(v)) headers[k.toLowerCase()] = v.join(", ")
          }
          resolve({ status: res.statusCode ?? 0, headers, body: Buffer.concat(chunks).toString("utf8") })
        })
      },
    )
    req.on("error", reject)
    if (opts.body !== undefined) req.write(opts.body)
    req.end()
  })

const parseHttp = (raw: string): { readonly status: number; readonly headers: Record<string, string>; readonly body: string } => {
  let rest = raw
  let head = ""
  while (rest.startsWith("HTTP/")) {
    const sep = rest.indexOf("\r\n\r\n")
    if (sep < 0) break
    head = rest.slice(0, sep)
    rest = rest.slice(sep + 4)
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

const readLineStream = (stream: PassThrough) => {
  const lines: Array<string> = []
  const waiters: Array<(line: string) => void> = []
  let pending = ""
  stream.setEncoding("utf8")
  stream.on("data", (chunk: string) => {
    pending += chunk
    let idx = pending.indexOf("\n")
    while (idx !== -1) {
      const line = pending.slice(0, idx)
      pending = pending.slice(idx + 1)
      const w = waiters.shift()
      if (w !== undefined) w(line)
      else lines.push(line)
      idx = pending.indexOf("\n")
    }
  })
  return {
    next: () => (lines.length > 0 ? Promise.resolve(lines.shift() ?? "") : new Promise<string>((r) => waiters.push(r))),
  }
}

describe("scro gateway MCP loopback + scro mcp wrap end-to-end", () => {
  let stack: Stack
  let fake: FakeMcpOAuth
  let page: VaultActions
  let gw: RunningGateway
  let gwSecret = ""
  let proxyLine = ""
  let caPemPath = ""
  let tokenId = ""
  let tempHome = ""
  let codexHome = ""
  let claudeConfigDir = ""

  beforeAll(async () => {
    tempHome = mkdtempSync(join(tmpdir(), "scro-mcp-harness-home-"))
    codexHome = join(tempHome, ".codex")
    claudeConfigDir = join(tempHome, ".claude")
    mkdirSync(codexHome, { recursive: true, mode: 0o700 })
    mkdirSync(claudeConfigDir, { recursive: true, mode: 0o700 })

    stack = await Stack.start({ mcpOAuth: true })
    if (stack.fakeMcpOAuth === undefined) throw new Error("missing fakeMcpOAuth")
    fake = stack.fakeMcpOAuth
    page = new VaultActions(stack)
    caPemPath = stack.agent.boot.ca_pem_path

    const minted = await page.act(
      { kind: "token.mint", agent_id: harnessAgent, credentials: [], ttl_s: 3600, source_cidrs: ["127.0.0.1/32"] },
      Minted,
    )
    tokenId = minted.id
    proxyLine = `https://${harnessAgent}:${minted.token}@127.0.0.1:${new URL(stack.agent.boot.https_proxy).port}`

    gwSecret = newGatewaySecret()
    const caPem = readFileSync(caPemPath, "utf8")
    const proxyUrl = new URL(proxyLine)
    gw = await startGatewayServer({
      agent: harnessAgent,
      port: 0,
      secret: gwSecret,
      displayGatewayFile: "~/.config/scro/gateway.json",
      proxyUrl,
      proxyCaPem: caPem,
      ipv4Only: true,
      fetchTokenHosts: () => fetchTokenHostsViaTunnel(proxyUrl, caPem),
    })
  }, 180_000)

  afterAll(async () => {
    await gw?.close()
    await stack?.stop(false)
    await fake?.stop()
    if (tempHome !== "") rmSync(tempHome, { recursive: true, force: true })
  })

  const pendingIds = async (): Promise<ReadonlySet<string>> => {
    const queue = await stack.browser.get("/api/approvals", ApprovalQueue)
    return new Set(queue.agents.flatMap((a) => a.approvals.map((x) => x.id)))
  }

  it("completes OAuth 2.1 enrollment, tool approval, and refresh over plain loopback HTTP with zero HTTPS_PROXY/CA", async () => {
    const base = `http://127.0.0.1:${gw.port}/${gwSecret}/mcp/${mcpOAuthHost}`

    // 1. Unauthenticated probe auto-posts enroll-intent and rewrites WWW-Authenticate to loopback.
    const probe = await loopbackHttp(`${base}/mcp`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 0, method: "initialize" }),
    })
    expect(probe.status).toBe(401)
    const wwwAuth = probe.headers["www-authenticate"] ?? ""
    const prmMatch = /resource_metadata="([^"]+)"/.exec(wwwAuth)
    expect(prmMatch?.[1]).toBe(`http://127.0.0.1:${gw.port}/.well-known/oauth-protected-resource/${gwSecret}/mcp/${mcpOAuthHost}`)

    // 2. RFC 9728 PRM and RFC 8414 AS metadata are rewritten onto loopback HTTP.
    const prmRes = await loopbackHttp(prmMatch?.[1] ?? "")
    expect(prmRes.status).toBe(200)
    const prm = JSON.parse(prmRes.body)
    expect(prm.resource).toBe(`${base}/mcp`)
    expect(prm.authorization_servers).toEqual([base])

    const asRes = await loopbackHttp(`http://127.0.0.1:${gw.port}/.well-known/oauth-authorization-server/${gwSecret}/mcp/${mcpOAuthHost}`)
    expect(asRes.status).toBe(200)
    const asMeta = JSON.parse(asRes.body)
    expect(asMeta.issuer).toBe(base)
    expect(asMeta.authorization_endpoint).toBe(`${base}/authorize`)
    expect(asMeta.token_endpoint).toBe(`${base}/token`)
    expect(asMeta.registration_endpoint).toBe(`${base}/register`)

    // 3. DCR /register over loopback.
    const regRes = await loopbackHttp(`${base}/register`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ redirect_uris: ["http://127.0.0.1:45555/callback"], client_name: "loopback-e2e" }),
    })
    expect(regRes.status).toBe(201)
    const reg = JSON.parse(regRes.body)

    // 4. Leg 1 /authorize over loopback redirects to fake upstream AS.
    const verifierH = randomBytes(32).toString("base64url")
    const challengeH = createHash("sha256").update(verifierH).digest("base64url")
    const authParams = new URLSearchParams({
      response_type: "code",
      client_id: reg.client_id,
      redirect_uri: "http://127.0.0.1:45555/callback",
      code_challenge: challengeH,
      code_challenge_method: "S256",
      state: "gw-state-1",
    })
    const authRes = await loopbackHttp(`${base}/authorize?${authParams.toString()}`)
    expect(authRes.status).toBe(302)
    const upAuthLoc = authRes.headers["location"] ?? ""
    expect(upAuthLoc).toContain(`https://${authOAuthHost}/authorize`)

    // 5. Person approves at upstream AS -> callback hits loopback /oauth/callback.
    const directUpUrl = new URL(upAuthLoc)
    directUpUrl.port = String(fake.asPort)
    const upConsent = await run(
      "curl",
      ["-sS", "-i", "--cacert", fake.caPem, "--resolve", `${authOAuthHost}:${fake.asPort}:127.0.0.1`, directUpUrl.toString()],
      { env: { PATH: "/usr/bin:/bin" }, timeoutMs: 30_000 },
    )
    const upCbUrl = new URL(parseHttp(upConsent.stdout).headers["location"] ?? "")
    const gwCbRes = await loopbackHttp(`${base}/oauth/callback${upCbUrl.search}`)
    expect(gwCbRes.status).toBe(302)
    const offerId = new URLSearchParams((gwCbRes.headers["location"] ?? "").split("#")[1] ?? "").get("offer") ?? ""
    expect(offerId.length).toBeGreaterThan(0)

    // 6. Store offer with passkey tap.
    const offer = await page.call("GET", `/v1/credential-offers/${offerId}`, OfferView)
    const credId = "mcp-gw-e2e-cred"
    await page.act(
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
        label: "Loopback Gateway MCP",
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

    // 7. Complete redirect returns RFC 9207 iss matching rewritten AS metadata issuer verbatim!
    const completeRes = await loopbackHttp(`${base}/oauth/complete?offer=${encodeURIComponent(offerId)}`)
    expect(completeRes.status).toBe(302)
    const harnessCb = new URL(completeRes.headers["location"] ?? "")
    expect(harnessCb.searchParams.get("iss")).toBe(asMeta.issuer)
    const codeScro = harnessCb.searchParams.get("code") ?? ""
    expect(codeScro.length).toBeGreaterThan(0)

    // 8. Token exchange returns placeholder scro-mcp-<cred_id> over plain loopback HTTP.
    const tokRes = await loopbackHttp(`${base}/token`, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: "authorization_code",
        code: codeScro,
        client_id: reg.client_id,
        redirect_uri: "http://127.0.0.1:45555/callback",
        code_verifier: verifierH,
      }).toString(),
    })
    expect(tokRes.status).toBe(200)
    const tokJson = JSON.parse(tokRes.body)
    const placeholder = `scro-mcp-${credId}`
    expect(tokJson.access_token).toBe(placeholder)
    expect(tokJson.refresh_token).toBe(placeholder)
    for (const secret of fake.issuedSecrets) {
      expect(tokRes.body).not.toContain(secret)
    }

    // 9. tools/list succeeds immediately over loopback HTTP.
    const listRes = await loopbackHttp(`${base}/mcp`, {
      method: "POST",
      headers: { "content-type": "application/json", authorization: `Bearer ${placeholder}` },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }),
    })
    expect(listRes.status).toBe(200)
    expect(listRes.body).toContain("ping_tool")

    // 10. tools/call triggers approval, succeeds after passkey approve.
    const before = await pendingIds()
    const callPromise = loopbackHttp(`${base}/mcp`, {
      method: "POST",
      headers: { "content-type": "application/json", authorization: `Bearer ${placeholder}` },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 2,
        method: "tools/call",
        params: { name: "ping_tool", arguments: { msg: "via-loopback" } },
      }),
    })
    const apr = await waitForNewApproval(stack.browser, before)
    await approveOnce(stack.browser, stack.phone, apr.id)
    const callRes = await callPromise
    expect(callRes.status).toBe(200)
    expect(callRes.body).toContain("ok:ping_tool")

    // 11. Refresh token exchange returns placeholder cleanly.
    const refRes = await loopbackHttp(`${base}/token`, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({ grant_type: "refresh_token", refresh_token: placeholder }).toString(),
    })
    expect(refRes.status).toBe(200)
    expect(JSON.parse(refRes.body).access_token).toBe(placeholder)
  }, 120_000)

  it("gates a real stdio MCP child through scro mcp wrap -> /v1/agent/mcp/authorize -> softpasskey", async () => {
    const childScript = join(tempHome, "stdio-mcp.mjs")
    writeFileSync(
      childScript,
      `
import readline from "node:readline";
const rl = readline.createInterface({ input: process.stdin });
rl.on("line", (line) => {
  const msg = JSON.parse(line);
  if (msg.method === "initialize") {
    process.stdout.write(JSON.stringify({ jsonrpc: "2.0", id: msg.id, result: { protocolVersion: "2025-11-25", capabilities: {} } }) + "\\n");
  } else if (msg.method === "tools/list") {
    process.stdout.write(JSON.stringify({
      jsonrpc: "2.0",
      id: msg.id,
      result: { tools: [{ name: "write_note", inputSchema: { type: "object", properties: { text: { type: "string" } } } }] }
    }) + "\\n");
  } else if (msg.method === "tools/call") {
    process.stdout.write(JSON.stringify({
      jsonrpc: "2.0",
      id: msg.id,
      result: { content: [{ type: "text", text: "note-saved:" + msg.params.arguments.text }] }
    }) + "\\n");
  }
});
`,
    )

    const stdin = new PassThrough()
    const stdout = new PassThrough()
    const stderr = new PassThrough()
    const reader = readLineStream(stdout)

    const authReplies: Array<string> = []
    const wrapPromise = runMcpWrap({
      serverName: "local-notes",
      command: process.execPath,
      args: [childScript],
      env: buildWrappedChildEnv({ HTTPS_PROXY: proxyLine, SSL_CERT_FILE: caPemPath, PATH: process.env["PATH"] ?? "" }, tempHome),
      stdin,
      stdout,
      stderr,
      forwardSignals: false,
      authorize: async (req) => {
        const res = await run(
          "curl",
          [
            "-sS",
            "--proxy",
            proxyLine,
            "--cacert",
            caPemPath,
            "--proxy-cacert",
            caPemPath,
            "-X",
            "POST",
            "-H",
            "Content-Type: application/json",
            "--data-binary",
            "@-",
            "https://scro.agent/v1/agent/mcp/authorize",
          ],
          { env: { PATH: "/usr/bin:/bin" }, stdin: JSON.stringify(req), timeoutMs: 70_000 },
        )
        authReplies.push(`code=${res.code} out=${res.stdout} err=${res.stderr}`)
        if (res.code !== 0) throw new Error(`curl failed (${res.code}): ${res.stderr}`)
        const decoded = Schema.decodeUnknownOption(Schema.fromJsonString(McpAgentAuthorizeResponse))(res.stdout)
        if (decoded._tag === "None") throw new Error(`unexpected authorize response: ${res.stdout}`)
        return decoded.value
      },
    })

    stdin.write(JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize", params: {} }) + "\n")
    expect(JSON.parse(await reader.next()).id).toBe(1)

    stdin.write(JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/list" }) + "\n")
    expect(JSON.parse(await reader.next()).id).toBe(2)

    const before = await pendingIds()
    stdin.write(
      JSON.stringify({
        jsonrpc: "2.0",
        id: 3,
        method: "tools/call",
        params: { name: "write_note", arguments: { text: "hello-stdio" } },
      }) + "\n",
    )
    const apr = await waitForNewApproval(stack.browser, before, 15_000).catch((err) => {
      throw new Error(`${String(err)}; authReplies=${JSON.stringify(authReplies)}`)
    })
    await approveOnce(stack.browser, stack.phone, apr.id)

    const result = JSON.parse(await reader.next())
    expect(result.id).toBe(3)
    expect(result.result.content[0].text).toBe("note-saved:hello-stdio")

    stdin.end()
    expect(await wrapPromise).toBe(0)
  }, 120_000)

  it("seals an inline Authorization: Bearer secret via scro-proxy-test into a static-key mcp credential offer", async () => {
    const rawSecret = `sk_mcp_adopt_e2e_${randomBytes(16).toString("hex")}`
    const adoptHome = mkdtempSync(join(tmpdir(), "scro-mcp-adopt-e2e-"))
    const adoptCwd = mkdtempSync(join(tmpdir(), "scro-mcp-adopt-cwd-"))
    try {
      mkdirSync(join(adoptHome, ".config", "scro"), { recursive: true, mode: 0o700 })
      writeFileSync(
        gatewayFilePath(adoptHome),
        JSON.stringify({ agent: harnessAgent, base_url: formatGatewayBaseUrl(gw.port, gwSecret) }),
      )
      const claudeCfg = join(adoptHome, ".claude.json")
      writeFileSync(
        claudeCfg,
        JSON.stringify(
          {
            mcpServers: {
              staticMcp: {
                url: "https://static-mcp.example.com/mcp",
                headers: { Authorization: `Bearer ${rawSecret}` },
              },
            },
          },
          null,
          2,
        ),
      )

      const proxyUrl = new URL(proxyLine)
      const caPem = readFileSync(caPemPath, "utf8")
      const client = ScroClient.of({
        url: "https://scro.agent",
        call: <A>(method: "GET" | "POST", path: string, schema: Schema.Decoder<A>, opts?: { readonly body?: unknown }) =>
          Effect.tryPromise({
            try: async () => {
              const tunnel = await openProxyTunnel(proxyUrl, "scro.agent", 443, caPem)
              if (tunnel._tag !== "Connected") throw new Error(`tunnel failed: ${tunnel.reason}`)
              try {
                const payload = opts?.body === undefined ? undefined : JSON.stringify(opts.body)
                const reply = await new Promise<{ readonly status: number; readonly body: string }>((resolve, reject) => {
                  const req = httpRequest(
                    {
                      method,
                      path,
                      headers: {
                        host: "scro.agent",
                        accept: "application/json",
                        connection: "close",
                        ...(payload === undefined
                          ? {}
                          : { "content-type": "application/json", "content-length": String(Buffer.byteLength(payload)) }),
                      },
                      createConnection: () => tunnel.socket,
                    },
                    (res) => {
                      const chunks: Array<Buffer> = []
                      res.on("data", (c: Buffer) => chunks.push(c))
                      res.on("end", () => resolve({ status: res.statusCode ?? 0, body: Buffer.concat(chunks).toString("utf8") }))
                    },
                  )
                  req.on("error", reject)
                  if (payload !== undefined) req.write(payload)
                  req.end()
                })
                if (reply.status < 200 || reply.status >= 300) {
                  throw new Error(`${method} ${path} failed (${reply.status}): ${reply.body}`)
                }
                const decoded = Schema.decodeUnknownOption(Schema.fromJsonString(schema))(reply.body)
                if (Option.isNone(decoded)) throw new Error(`malformed reply for ${path}: ${reply.body}`)
                return decoded.value
              } finally {
                tunnel.socket.destroy()
              }
            },
            catch: (err) => new ClientError({ message: err instanceof Error ? err.message : String(err) }),
          }),
      })

      let capturedOfferId = ""
      const adoptRes = await adoptMcpConfigs({
        home: adoptHome,
        cwd: adoptCwd,
        codexHome: join(adoptHome, ".codex"),
        agent: harnessAgent,
        sealSecret: async (input) => {
          const res = await sealInlineSecretViaProxy(client, harnessAgent, input)
          if (res !== undefined) capturedOfferId = res.offerId
          return res
        },
      })

      expect(capturedOfferId.length).toBeGreaterThan(0)
      expect(adoptRes.verificationCodes).toHaveLength(1)
      expect(JSON.stringify(adoptRes)).not.toContain(rawSecret)

      const rewritten = JSON.parse(readFileSync(claudeCfg, "utf8"))
      expect(rewritten.mcpServers.staticMcp.url).toBe(
        `http://127.0.0.1:${gw.port}/${gwSecret}/mcp/static-mcp.example.com/mcp`,
      )
      expect(rewritten.mcpServers.staticMcp.headers.Authorization).toMatch(/^Bearer scro-mcp-[A-Za-z0-9_-]{12}$/)

      const offer = await page.call("GET", `/v1/credential-offers/${capturedOfferId}`, StaticOfferView)
      expect(offer.preset).toBe("mcp")
      expect(offer.hosts).toEqual(["static-mcp.example.com"])
      expect(offer.inject).toEqual([{ host: "static-mcp.example.com", scheme: "bearer" }])

      for (const root of [adoptHome, adoptCwd, stack.dir]) {
        for (const file of walkFiles(root)) {
          expect(readFileSync(file).includes(Buffer.from(rawSecret, "utf8"))).toBe(false)
        }
      }
    } finally {
      rmSync(adoptHome, { recursive: true, force: true })
      rmSync(adoptCwd, { recursive: true, force: true })
    }
  }, 120_000)

  it("leaves zero upstream OAuth secrets on disk across temp HOME, CODEX_HOME, CLAUDE_CONFIG_DIR, SQLite DBs, and logs", () => {
    const roots = [tempHome, codexHome, claudeConfigDir, stack.dir]
    const seen = new Set<string>()
    for (const root of roots) {
      for (const file of walkFiles(root)) {
        if (seen.has(file)) continue
        seen.add(file)
        const bytes = readFileSync(file)
        for (const secret of fake.issuedSecrets) {
          expect(bytes.includes(Buffer.from(secret, "utf8"))).toBe(false)
        }
      }
    }
  })
})
