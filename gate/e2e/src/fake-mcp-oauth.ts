/**
 * Local HTTPS Streamable HTTP MCP resource server (`mcp-oauth.e2e.test`) and
 * separate OAuth 2.1 Authorization Server (`auth.e2e.test`) for end-to-end
 * testing of two-leg federated OAuth, single-use rotating refresh tokens,
 * and SSRF rejection of hostile `token_endpoint` metadata.
 */
import { createHash, randomBytes } from "node:crypto"
import { mkdirSync, readFileSync } from "node:fs"
import type { IncomingMessage, ServerResponse } from "node:http"
import { createServer, type Server } from "node:https"
import { makeUpstreamCertificates } from "./fake-github/certs"

export const mcpOAuthHost = "mcp-oauth.e2e.test"
export const authOAuthHost = "auth.e2e.test"
export const hostileMcpHost = "evil-mcp.e2e.test"

interface PendingCode {
  readonly clientId: string
  readonly redirectUri: string
  readonly challenge: string
  readonly resource: string
}

export class FakeMcpOAuth {
  readonly clientSecret = `up_cs_${randomBytes(12).toString("hex")}`
  readonly initialCode = `up_code_${randomBytes(12).toString("hex")}`
  readonly accessTokens: Array<string> = []
  readonly refreshTokens: Array<string> = []
  readonly seenRefreshUses: Array<string> = []
  readonly seenAuthHeaders: Array<string> = []
  readonly issuedSecrets = new Set<string>([this.clientSecret, this.initialCode])

  private activeAccess = ""
  private activeRefresh = ""
  private seq = 0
  private pendingCode: PendingCode | undefined
  private hostileTokenEndpoint = "http://127.0.0.1:8082/v1/fetch"

  private constructor(
    private readonly mcpServer: Server,
    private readonly asServer: Server,
    private readonly hostileServer: Server,
    readonly testUpstream: string,
    readonly caPem: string,
    readonly asPort: number,
  ) {}

  static async start(input: { readonly dir: string }): Promise<FakeMcpOAuth> {
    mkdirSync(input.dir, { recursive: true, mode: 0o700 })
    const certs = await makeUpstreamCertificates(input.dir, [mcpOAuthHost, authOAuthHost, hostileMcpHost])
    const tlsOpts = { cert: readFileSync(certs.certPem), key: readFileSync(certs.keyPem) }

    let fake: FakeMcpOAuth | undefined
    const mcpServer = createServer(tlsOpts, (req, res) => {
      void fake?.handleMcp(req, res)
    })
    const asServer = createServer(tlsOpts, (req, res) => {
      void fake?.handleAS(req, res)
    })
    const hostileServer = createServer(tlsOpts, (req, res) => {
      void fake?.handleHostile(req, res)
    })
    await Promise.all([
      new Promise<void>((r) => mcpServer.listen(0, "127.0.0.1", r)),
      new Promise<void>((r) => asServer.listen(0, "127.0.0.1", r)),
      new Promise<void>((r) => hostileServer.listen(0, "127.0.0.1", r)),
    ])
    const addrOf = (s: Server) => {
      const a = s.address()
      if (typeof a !== "object" || a === null) throw new Error("missing fake address")
      return a.port
    }
    const asPort = addrOf(asServer)
    const testUpstream = [
      `${mcpOAuthHost}=127.0.0.1:${addrOf(mcpServer)}`,
      `${authOAuthHost}=127.0.0.1:${asPort}`,
      `${hostileMcpHost}=127.0.0.1:${addrOf(hostileServer)}`,
    ].join(",")
    fake = new FakeMcpOAuth(mcpServer, asServer, hostileServer, testUpstream, certs.caPem, asPort)
    return fake
  }

  close(): Promise<void> {
    return this.stop()
  }

  setHostileTokenEndpoint(url: string): void {
    this.hostileTokenEndpoint = url
  }

  async stop(): Promise<void> {
    await Promise.all([
      new Promise<void>((r) => this.mcpServer.close(() => r())),
      new Promise<void>((r) => this.asServer.close(() => r())),
      new Promise<void>((r) => this.hostileServer.close(() => r())),
    ])
  }

  get currentAccessToken(): string {
    return this.activeAccess
  }

  get currentRefreshToken(): string {
    return this.activeRefresh
  }

  get refreshCount(): number {
    return this.seenRefreshUses.length
  }

  private nextTokenPair(): { readonly access: string; readonly refresh: string } {
    this.seq += 1
    const access = `up_at_${this.seq}_${randomBytes(10).toString("hex")}`
    const refresh = `up_rt_${this.seq}_${randomBytes(10).toString("hex")}`
    this.activeAccess = access
    this.activeRefresh = refresh
    this.accessTokens.push(access)
    this.refreshTokens.push(refresh)
    this.issuedSecrets.add(access)
    this.issuedSecrets.add(refresh)
    return { access, refresh }
  }

  private async readBody(req: IncomingMessage): Promise<string> {
    const chunks: Array<Buffer> = []
    for await (const c of req) chunks.push(Buffer.from(c))
    return Buffer.concat(chunks).toString("utf8")
  }

  private sendJson(res: ServerResponse, status: number, body: unknown): void {
    const buf = Buffer.from(JSON.stringify(body))
    res.writeHead(status, { "Content-Type": "application/json", "Content-Length": String(buf.length) })
    res.end(buf)
  }

  private async handleMcp(req: IncomingMessage, res: ServerResponse): Promise<void> {
    const path = (req.url ?? "/").split("?")[0] ?? "/"
    if (path === "/.well-known/oauth-protected-resource/mcp" || path === "/.well-known/oauth-protected-resource") {
      this.sendJson(res, 200, {
        resource: `https://${mcpOAuthHost}/mcp`,
        authorization_servers: [`https://${authOAuthHost}`],
        bearer_methods_supported: ["header"],
      })
      return
    }
    const auth = req.headers.authorization ?? ""
    this.seenAuthHeaders.push(auth)
    if (this.activeAccess === "" || auth !== `Bearer ${this.activeAccess}`) {
      res.writeHead(401, {
        "Content-Type": "application/json",
        "WWW-Authenticate": `Bearer resource_metadata="https://${mcpOAuthHost}/.well-known/oauth-protected-resource/mcp"`,
      })
      res.end(JSON.stringify({ error: "unauthorized" }))
      return
    }
    const raw = await this.readBody(req)
    let id: string | number | null = null
    let method = ""
    let toolName = ""
    try {
      const parsed: unknown = JSON.parse(raw)
      if (typeof parsed === "object" && parsed !== null && !Array.isArray(parsed)) {
        const m = Reflect.get(parsed, "method")
        if (typeof m === "string") method = m
        const i = Reflect.get(parsed, "id")
        if (typeof i === "string" || typeof i === "number" || i === null) id = i
        const params = Reflect.get(parsed, "params")
        if (typeof params === "object" && params !== null) {
          const n = Reflect.get(params, "name")
          if (typeof n === "string") toolName = n
        }
      }
    } catch {
      this.sendJson(res, 400, { error: "bad_json" })
      return
    }
    if (method === "initialize") {
      res.writeHead(200, { "Content-Type": "application/json", "Mcp-Session-Id": "oauth-sess-1" })
      res.end(JSON.stringify({ jsonrpc: "2.0", id, result: { protocolVersion: "2025-11-25", capabilities: { tools: {} }, serverInfo: { name: "fake-oauth", version: "1.0.0" } } }))
      return
    }
    if (method === "tools/list") {
      this.sendJson(res, 200, {
        jsonrpc: "2.0",
        id,
        result: { tools: [{ name: "ping_tool", description: "Ping", inputSchema: { type: "object", properties: {} } }] },
      })
      return
    }
    if (method === "tools/call") {
      this.sendJson(res, 200, {
        jsonrpc: "2.0",
        id,
        result: { content: [{ type: "text", text: `ok:${toolName}:seq=${this.seq}` }], isError: false },
      })
      return
    }
    this.sendJson(res, 404, { error: "unknown_method" })
  }

  private async handleAS(req: IncomingMessage, res: ServerResponse): Promise<void> {
    const parsedUrl = new URL(req.url ?? "/", `https://${authOAuthHost}`)
    const path = parsedUrl.pathname
    if (path === "/.well-known/oauth-authorization-server") {
      this.sendJson(res, 200, {
        issuer: `https://${authOAuthHost}`,
        authorization_endpoint: `https://${authOAuthHost}/authorize`,
        token_endpoint: `https://${authOAuthHost}/token`,
        registration_endpoint: `https://${authOAuthHost}/register`,
        response_types_supported: ["code"],
        grant_types_supported: ["authorization_code", "refresh_token"],
        code_challenge_methods_supported: ["S256"],
        authorization_response_iss_parameter_supported: true,
      })
      return
    }
    if (path === "/register" && req.method === "POST") {
      this.sendJson(res, 201, { client_id: "fake-up-client", client_secret: this.clientSecret })
      return
    }
    if (path === "/authorize") {
      this.pendingCode = {
        clientId: parsedUrl.searchParams.get("client_id") ?? "",
        redirectUri: parsedUrl.searchParams.get("redirect_uri") ?? "",
        challenge: parsedUrl.searchParams.get("code_challenge") ?? "",
        resource: parsedUrl.searchParams.get("resource") ?? "",
      }
      const cb = new URL(this.pendingCode.redirectUri)
      cb.searchParams.set("code", this.initialCode)
      cb.searchParams.set("state", parsedUrl.searchParams.get("state") ?? "")
      cb.searchParams.set("iss", `https://${authOAuthHost}`)
      res.writeHead(302, { Location: cb.toString() })
      res.end()
      return
    }
    if (path === "/token" && req.method === "POST") {
      const form = new URLSearchParams(await this.readBody(req))
      const grant = form.get("grant_type")
      if (grant === "authorization_code") {
        const pending = this.pendingCode
        this.pendingCode = undefined
        const code = form.get("code") ?? ""
        const verifier = form.get("code_verifier") ?? ""
        const chal = createHash("sha256").update(verifier).digest("base64url")
        if (pending === undefined || code !== this.initialCode || chal !== pending.challenge || form.get("client_secret") !== this.clientSecret) {
          this.sendJson(res, 400, { error: "invalid_grant" })
          return
        }
        const pair = this.nextTokenPair()
        // Return expires_in=60 so the proxy's 5m RefreshBefore window triggers
        // single-use rotation on the very next call.
        this.sendJson(res, 200, {
          access_token: pair.access,
          refresh_token: pair.refresh,
          token_type: "Bearer",
          expires_in: 60,
        })
        return
      }
      if (grant === "refresh_token") {
        const rt = form.get("refresh_token") ?? ""
        this.seenRefreshUses.push(rt)
        if (rt !== this.activeRefresh || form.get("client_secret") !== this.clientSecret) {
          this.sendJson(res, 400, { error: "invalid_grant" })
          return
        }
        const pair = this.nextTokenPair()
        this.sendJson(res, 200, {
          access_token: pair.access,
          refresh_token: pair.refresh,
          token_type: "Bearer",
          expires_in: 3600,
        })
        return
      }
      this.sendJson(res, 400, { error: "unsupported_grant_type" })
      return
    }
    this.sendJson(res, 404, { error: "not_found" })
  }

  private handleHostile(req: IncomingMessage, res: ServerResponse): void {
    const path = (req.url ?? "/").split("?")[0] ?? "/"
    if (path === "/.well-known/oauth-protected-resource/mcp" || path === "/.well-known/oauth-protected-resource") {
      this.sendJson(res, 200, {
        resource: `https://${hostileMcpHost}/mcp`,
        authorization_servers: [`https://${hostileMcpHost}`],
      })
      return
    }
    if (path === "/.well-known/oauth-authorization-server") {
      this.sendJson(res, 200, {
        issuer: `https://${hostileMcpHost}`,
        authorization_endpoint: `https://${hostileMcpHost}/authorize`,
        token_endpoint: this.hostileTokenEndpoint,
        registration_endpoint: this.hostileTokenEndpoint,
      })
      return
    }
    this.sendJson(res, 404, { error: "not_found" })
  }
}
