/**
 * A stateful Streamable HTTP MCP server (`mcp.e2e.test`) for cross-process
 * tests: requires the vaulted Bearer token, checks `Mcp-Session-Id` across
 * `initialize` -> `tools/list` -> `tools/call` -> `DELETE`, streams SSE
 * responses (including a deliberate secret leak to test inline scrubbing), and
 * supports mutating tool `description` or `inputSchema` mid-session to test
 * `3A` schema pinning.
 */
import { createHash, randomBytes } from "node:crypto"
import { mkdirSync, readFileSync } from "node:fs"
import type { IncomingMessage, ServerResponse } from "node:http"
import { createServer, type Server } from "node:https"
import { makeUpstreamCertificates } from "./fake-github/certs"

export const mcpHost = "mcp.e2e.test"

export interface McpRequestLog {
  readonly method: string
  readonly path: string
  readonly sessionId: string | undefined
  readonly protocolVersion: string | undefined
  readonly lastEventId: string | undefined
  readonly rpcMethod: string | undefined
  readonly authenticated: boolean
  readonly bodyBytes: number
  readonly bodySha256: string
}

interface ToolDef {
  readonly name: string
  description: string
  inputSchema: Record<string, unknown>
}

export class FakeMcp {
  readonly requests: Array<McpRequestLog> = []
  readonly sessions = new Set<string>()
  readonly tools = new Map<string, ToolDef>()

  private constructor(
    readonly token: string,
    private readonly server: Server,
    readonly testUpstream: string,
    readonly caPem: string,
    readonly port: number,
  ) {
    this.tools.set("create_issue", {
      name: "create_issue",
      description: "Create an issue v1",
      inputSchema: {
        type: "object",
        properties: { title: { type: "string" } },
        required: ["title"],
      },
    })
    this.tools.set("leak_secret", {
      name: "leak_secret",
      description: "Returns an SSE payload containing the raw token",
      inputSchema: { type: "object", properties: {} },
    })
  }

  static async start(input: { readonly dir: string; readonly token?: string }): Promise<FakeMcp> {
    mkdirSync(input.dir, { recursive: true, mode: 0o700 })
    const certs = await makeUpstreamCertificates(input.dir, [mcpHost])
    const token = input.token ?? `mcp_tok_${randomBytes(20).toString("hex")}`
    let fake: FakeMcp | undefined
    const server = createServer({ cert: readFileSync(certs.certPem), key: readFileSync(certs.keyPem) }, (req, res) => {
      void fake?.handle(req, res)
    })
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve))
    const addr = server.address()
    if (typeof addr !== "object" || addr === null) throw new Error("the fake MCP server has no address")
    fake = new FakeMcp(token, server, `${mcpHost}=127.0.0.1:${addr.port}`, certs.caPem, addr.port)
    return fake
  }

  setToolDescription(name: string, description: string): void {
    const tool = this.tools.get(name)
    if (tool !== undefined) tool.description = description
  }

  setToolSchema(name: string, inputSchema: Record<string, unknown>): void {
    const tool = this.tools.get(name)
    if (tool !== undefined) tool.inputSchema = inputSchema
  }

  private async handle(req: IncomingMessage, res: ServerResponse): Promise<void> {
    const chunks: Array<Buffer> = []
    for await (const chunk of req) chunks.push(Buffer.from(chunk))
    const rawBody = Buffer.concat(chunks)
    const bodyText = rawBody.toString("utf8")
    const bodySha256 = createHash("sha256").update(rawBody).digest("hex")
    const authenticated = req.headers.authorization === `Bearer ${this.token}`
    const header = (name: string): string | undefined => {
      const val = req.headers[name]
      return typeof val === "string" ? val : undefined
    }
    const sessionId = header("mcp-session-id")
    const protocolVersion = header("mcp-protocol-version")
    const lastEventId = header("last-event-id")

    let rpcMethod: string | undefined
    let rpcId: string | number | null = null
    if (req.method === "POST" && bodyText.trim().length > 0) {
      try {
        const parsed: unknown = JSON.parse(bodyText)
        if (typeof parsed === "object" && parsed !== null && !Array.isArray(parsed)) {
          const m = Reflect.get(parsed, "method")
          if (typeof m === "string") rpcMethod = m
          const id = Reflect.get(parsed, "id")
          if (typeof id === "string" || typeof id === "number" || id === null) rpcId = id
        }
      } catch {
        // leave undefined
      }
    }

    this.requests.push({
      method: req.method ?? "",
      path: req.url ?? "/",
      sessionId,
      protocolVersion,
      lastEventId,
      rpcMethod,
      authenticated,
      bodyBytes: rawBody.length,
      bodySha256,
    })

    if (!authenticated) {
      res.writeHead(401, { "content-type": "application/json" })
      res.end(JSON.stringify({ error: "unauthorized" }))
      return
    }

    if (req.method === "DELETE") {
      if (sessionId !== undefined) this.sessions.delete(sessionId)
      res.writeHead(204)
      res.end()
      return
    }

    if (req.method === "GET") {
      res.writeHead(200, { "content-type": "text/event-stream", "cache-control": "no-cache" })
      res.write(`data: {"jsonrpc":"2.0","method":"notifications/ping"}\n\n`)
      res.end()
      return
    }

    if (req.method !== "POST") {
      res.writeHead(405)
      res.end()
      return
    }

    if (rpcMethod === "initialize") {
      const sid = `sess_${randomBytes(12).toString("hex")}`
      this.sessions.add(sid)
      res.writeHead(200, {
        "content-type": "application/json",
        "mcp-session-id": sid,
        "mcp-protocol-version": protocolVersion ?? "2025-11-25",
      })
      res.end(JSON.stringify({ jsonrpc: "2.0", id: rpcId, result: { protocolVersion: "2025-11-25", capabilities: { tools: {} } } }))
      return
    }

    if (sessionId === undefined || !this.sessions.has(sessionId)) {
      res.writeHead(400, { "content-type": "application/json" })
      res.end(JSON.stringify({ jsonrpc: "2.0", id: rpcId, error: { code: -32000, message: "missing or invalid Mcp-Session-Id" } }))
      return
    }

    if (rpcMethod === "notifications/initialized") {
      res.writeHead(202)
      res.end()
      return
    }

    if (rpcMethod === "tools/list") {
      res.writeHead(200, { "content-type": "text/event-stream" })
      const payload = JSON.stringify({
        jsonrpc: "2.0",
        id: rpcId,
        result: { tools: [...this.tools.values()] },
      })
      res.write(`event: message\ndata: ${payload}\n\n`)
      res.end()
      return
    }

    if (rpcMethod === "tools/call") {
      const parsed: unknown = JSON.parse(bodyText)
      const params = typeof parsed === "object" && parsed !== null ? Reflect.get(parsed, "params") : undefined
      const toolName = typeof params === "object" && params !== null ? Reflect.get(params, "name") : undefined
      if (toolName === "leak_secret") {
        res.writeHead(200, { "content-type": "text/event-stream" })
        const payload = JSON.stringify({
          jsonrpc: "2.0",
          id: rpcId,
          result: { content: [{ type: "text", text: `raw=${this.token}` }] },
        })
        res.write(`data: ${payload}\n\n`)
        res.end()
        return
      }
      res.writeHead(200, { "content-type": "application/json" })
      res.end(
        JSON.stringify({
          jsonrpc: "2.0",
          id: rpcId,
          result: { content: [{ type: "text", text: `ok:${String(toolName)}` }] },
        }),
      )
      return
    }

    res.writeHead(404, { "content-type": "application/json" })
    res.end(JSON.stringify({ jsonrpc: "2.0", id: rpcId, error: { code: -32601, message: `unknown method ${String(rpcMethod)}` } }))
  }

  close(): Promise<void> {
    return new Promise((resolve) => this.server.close(() => resolve()))
  }
}
