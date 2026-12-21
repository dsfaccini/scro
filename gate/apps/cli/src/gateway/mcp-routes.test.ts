import { createHash } from "node:crypto"
import { createServer as createHttpServer, request as httpRequest } from "node:http"
import { connect as connectNet } from "node:net"
import { mkdtempSync, rmSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { afterEach, describe, expect, it } from "vitest"
import {
  hashAuthHeader,
  McpGatewayExtensionState,
  parseMcpGatewayRoute,
  rewriteAuthServerMetadata,
  rewriteOAuthLocation,
  rewriteProtectedResourceMetadata,
  rewriteWwwAuthenticate,
} from "./mcp-routes"
import { startGatewayServer } from "./server"
import { newGatewaySecret } from "./config"
import {
  emptyMcpClientCapabilities,
  extractMcpClientCapabilities,
  mcpActionableDenialsCapKey,
  mcpClientCapabilitiesMetaKey,
  mcpElicitationUrlMetaKey,
  mcpTasksCapKey,
} from "@scro/core/mcp"

const dirs: Array<string> = []
afterEach(() => {
  for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true })
})

const rawHttp = (port: number, path: string, headers: Record<string, string> = {}, method = "GET", body?: string) =>
  new Promise<{ readonly status: number; readonly headers: Record<string, string | Array<string> | undefined>; readonly body: string }>(
    (resolve, reject) => {
      const req = httpRequest(
        { host: "127.0.0.1", port, path, method, headers: { ...headers, ...(body === undefined ? {} : { "content-length": String(Buffer.byteLength(body)) }) } },
        (res) => {
          const chunks: Array<Buffer> = []
          res.on("data", (c: Buffer) => chunks.push(c))
          res.on("end", () => resolve({ status: res.statusCode ?? 0, headers: res.headers, body: Buffer.concat(chunks).toString("utf8") }))
        },
      )
      req.on("error", reject)
      if (body !== undefined) req.write(body)
      req.end()
    },
  )

describe("gateway MCP & OAuth route parsing and rewriting", () => {
  const secret = newGatewaySecret()

  it("parses MCP, OAuth facade, and RFC 9728 / 8414 well-known routes", () => {
    const mcp = parseMcpGatewayRoute(`/${secret}/mcp/mcp.example.com/v1/mcp?x=1`)
    expect(mcp).toEqual({
      _tag: "Mcp",
      kind: "mcp",
      secret,
      host: "mcp.example.com",
      port: 443,
      hostPort: "mcp.example.com",
      upstreamPath: "/v1/mcp?x=1",
    })

    const oauth = parseMcpGatewayRoute(`/${secret}/mcp/mcp.example.com:8443/token`)
    expect(oauth).toEqual({
      _tag: "Mcp",
      kind: "oauth",
      secret,
      host: "mcp.example.com",
      port: 8443,
      hostPort: "mcp.example.com:8443",
      upstreamPath: "/token",
    })

    const prm = parseMcpGatewayRoute(`/.well-known/oauth-protected-resource/${secret}/mcp/mcp.example.com/mcp`)
    expect(prm).toEqual({
      _tag: "WellKnownPRM",
      secret,
      host: "mcp.example.com",
      port: 443,
      hostPort: "mcp.example.com",
      resourcePath: "/mcp",
      upstreamPath: "/.well-known/oauth-protected-resource/mcp",
    })

    const trailingPrm = parseMcpGatewayRoute(`/${secret}/mcp/mcp.example.com/.well-known/oauth-protected-resource/v2`)
    expect(trailingPrm).toEqual({
      _tag: "WellKnownPRM",
      secret,
      host: "mcp.example.com",
      port: 443,
      hostPort: "mcp.example.com",
      resourcePath: "/v2",
      upstreamPath: "/.well-known/oauth-protected-resource/v2",
    })

    const trailingAs = parseMcpGatewayRoute(`/${secret}/mcp/mcp.example.com/.well-known/oauth-authorization-server`)
    expect(trailingAs).toEqual({
      _tag: "WellKnownAS",
      secret,
      host: "mcp.example.com",
      port: 443,
      hostPort: "mcp.example.com",
      upstreamPath: "/.well-known/oauth-authorization-server",
    })

    const asMeta = parseMcpGatewayRoute(`/.well-known/oauth-authorization-server/${secret}/mcp/mcp.example.com`)
    expect(asMeta).toEqual({
      _tag: "WellKnownAS",
      secret,
      host: "mcp.example.com",
      port: 443,
      hostPort: "mcp.example.com",
      upstreamPath: "/.well-known/oauth-authorization-server",
    })

    // Classic gateway routes stay untouched.
    expect(parseMcpGatewayRoute(`/${secret}/api.example.com/v1/items`)).toBeUndefined()
  })

  it("rewrites PRM, AS metadata, WWW-Authenticate, and RFC 9207 iss consistently onto loopback", () => {
    const reqHost = "127.0.0.1:49123"
    const expectedBase = `http://${reqHost}/${secret}/mcp/mcp.example.com`

    const prm = JSON.parse(
      rewriteProtectedResourceMetadata(
        JSON.stringify({
          resource: "https://mcp.example.com/mcp",
          authorization_servers: ["https://mcp.example.com"],
          bearer_methods_supported: ["header"],
        }),
        reqHost,
        secret,
        "mcp.example.com",
        443,
        "mcp.example.com",
      ),
    )
    expect(prm.resource).toBe(`${expectedBase}/mcp`)
    expect(prm.authorization_servers).toEqual([expectedBase])

    const asMeta = JSON.parse(
      rewriteAuthServerMetadata(
        JSON.stringify({
          issuer: "https://mcp.example.com",
          authorization_endpoint: "https://mcp.example.com/authorize",
          token_endpoint: "https://mcp.example.com/token",
          registration_endpoint: "https://mcp.example.com/register",
        }),
        reqHost,
        secret,
        "mcp.example.com",
        443,
        "mcp.example.com",
      ),
    )
    expect(asMeta.issuer).toBe(expectedBase)
    expect(asMeta.authorization_endpoint).toBe(`${expectedBase}/authorize`)
    expect(asMeta.token_endpoint).toBe(`${expectedBase}/token`)
    expect(asMeta.registration_endpoint).toBe(`${expectedBase}/register`)

    const wwwAuth = rewriteWwwAuthenticate(
      'Bearer resource_metadata="https://mcp.example.com/.well-known/oauth-protected-resource"',
      reqHost,
      secret,
      "mcp.example.com",
      443,
      "mcp.example.com",
    )
    expect(wwwAuth).toBe(
      `Bearer resource_metadata="http://${reqHost}/.well-known/oauth-protected-resource/${secret}/mcp/mcp.example.com"`,
    )

    const loc = rewriteOAuthLocation(
      "http://127.0.0.1:55000/callback?code=scro-code-1&state=s1&iss=https%3A%2F%2Fmcp.example.com",
      reqHost,
      secret,
      "mcp.example.com",
      443,
      "mcp.example.com",
    )
    const parsedLoc = new URL(loc)
    expect(parsedLoc.searchParams.get("iss")).toBe(asMeta.issuer)
    expect(parsedLoc.searchParams.get("code")).toBe("scro-code-1")
    expect(parsedLoc.searchParams.get("state")).toBe("s1")
  })

  it("enforces loopback Host header, constant-time secret, and auto-posts enroll-intent on unenrolled MCP hosts", async () => {
    const dir = mkdtempSync(join(tmpdir(), "scro-gw-mcp-"))
    dirs.push(dir)
    const enrolled: Array<string> = []
    const gw = await startGatewayServer({
      agent: "box1",
      port: 0,
      secret,
      displayGatewayFile: "~/.config/scro/gateway.json",
      proxyUrl: new URL("http://127.0.0.1:1"),
      proxyCaPem: "unused",
      ipv4Only: true,
      fetchTokenHosts: async () => ({ _tag: "Ok", hosts: new Set(["enrolled.example:443"]) }),
      enrollIntent: async (host) => {
        enrolled.push(host)
        return { _tag: "Error", status: 503, message: "scro: vault locked" }
      },
    })
    try {
      const badHost = await rawHttp(gw.port, `/${secret}/mcp/new-mcp.example/mcp`, { host: "evil.example" })
      expect(badHost.status).toBe(403)

      const badHostWk = await rawHttp(
        gw.port,
        `/.well-known/oauth-protected-resource/${secret}/mcp/new-mcp.example`,
        { host: "evil.example" },
      )
      expect(badHostWk.status).toBe(403)

      const badSecret = await rawHttp(gw.port, `/scrogw_wrongsecret000000000000/mcp/new-mcp.example/mcp`, {
        host: `127.0.0.1:${gw.port}`,
      })
      expect(badSecret.status).toBe(403)

      const badSecretWk = await rawHttp(
        gw.port,
        `/.well-known/oauth-protected-resource/scrogw_wrongsecret000000000000/mcp/new-mcp.example`,
        { host: `127.0.0.1:${gw.port}` },
      )
      expect(badSecretWk.status).toBe(403)

      const probe = await rawHttp(gw.port, `/${secret}/mcp/new-mcp.example/mcp`, { host: `127.0.0.1:${gw.port}` }, "POST", "{}")
      expect(probe.status).toBe(503)
      expect(enrolled).toEqual(["new-mcp.example"])
    } finally {
      await gw.close()
    }
  })

  it("negotiates SEP-2848 deferred tasks and elicitation.url only when declared by the client", async () => {
    const state = new McpGatewayExtensionState()
    const pendingBody = JSON.stringify({
      jsonrpc: "2.0",
      id: 7,
      result: {
        isError: true,
        content: [{ type: "text", text: "scro: approval needed (apr_test1234). Wait and retry." }],
      },
    })
    const authA = hashAuthHeader("Bearer tok-a")
    const authB = hashAuthHeader("Bearer tok-b")

    // Non-negotiating client gets the raw CallToolResult untouched.
    const untouched = state.maybeTransformPendingResponse({
      caps: emptyMcpClientCapabilities,
      rawResponse: pendingBody,
      rpcId: 7,
      host: "mcp.example.com",
      port: 443,
      sessionId: "",
      authSha256: authA,
      upstreamPath: "/mcp",
      originalBody: Buffer.from('{"jsonrpc":"2.0","id":7,"method":"tools/call"}'),
      forwardHeaders: {},
      gateOrigin: "https://gate.example",
      verifiedApprovalId: "apr_test1234",
    })
    expect(untouched).toBe(pendingBody)
    expect(untouched).not.toContain('"resultType":"task"')

    // Client advertising tasks + actionable-denials + elicitation.url receives deferred task + URL hint.
    const caps = extractMcpClientCapabilities(
      JSON.stringify({
        jsonrpc: "2.0",
        id: 1,
        method: "tools/call",
        params: {
          name: "create_issue",
          _meta: {
            [mcpClientCapabilitiesMetaKey]: {
              [mcpTasksCapKey]: {},
              [mcpActionableDenialsCapKey]: {},
              elicitation: { url: {} },
            },
          },
        },
      }),
    )
    // (a) Capabilities recorded on sess-A never leak to sessionless or sess-B on the same host.
    state.setCapabilities("mcp.example.com|sess-A", caps)
    expect(state.capabilitiesFor("mcp.example.com|stateless")).toEqual(emptyMcpClientCapabilities)
    expect(state.capabilitiesFor("mcp.example.com|sess-B")).toEqual(emptyMcpClientCapabilities)
    expect(state.capabilitiesFor("mcp.example.com")).toEqual(emptyMcpClientCapabilities)

    const deferred = JSON.parse(
      state.maybeTransformPendingResponse({
        caps: state.capabilitiesFor("mcp.example.com|sess-A"),
        rawResponse: pendingBody,
        rpcId: 7,
        host: "mcp.example.com",
        port: 443,
        sessionId: "sess-A",
        authSha256: authA,
        upstreamPath: "/mcp",
        originalBody: Buffer.from('{"jsonrpc":"2.0","id":7,"method":"tools/call"}'),
        forwardHeaders: {},
        gateOrigin: "https://gate.example",
        verifiedApprovalId: "apr_test1234",
      }),
    )
    expect(deferred.result.resultType).toBe("task")
    expect(deferred.result.status).toBe("working")
    expect(deferred.result._meta[mcpActionableDenialsCapKey].reason).toBe("insufficient_authorization")
    expect(deferred.result._meta[mcpActionableDenialsCapKey].remediationHints).toEqual([{ type: "task" }])
    expect(deferred.result._meta[mcpElicitationUrlMetaKey]).toBe("https://gate.example/approvals/apr_test1234")
    expect(createHash("sha256").update(deferred.result.taskId).digest("hex").length).toBe(64)

    // (b) tasks/get from a different host, session, or Authorization token cannot read or burn sess-A's task.
    let replays = 0
    const replay = async () => {
      replays++
      return {
        status: 200,
        body: JSON.stringify({ jsonrpc: "2.0", id: 7, result: { isError: false, content: [{ type: "text", text: "done" }] } }),
      }
    }
    expect(
      await state.handleTasksGet({ host: "other.example.com", port: 443, sessionId: "sess-A", authSha256: authA }, 9, deferred.result.taskId, replay),
    ).toBeUndefined()
    expect(
      await state.handleTasksGet({ host: "mcp.example.com", port: 443, sessionId: "sess-B", authSha256: authA }, 9, deferred.result.taskId, replay),
    ).toBeUndefined()
    expect(
      await state.handleTasksGet({ host: "mcp.example.com", port: 443, sessionId: "sess-A", authSha256: authB }, 9, deferred.result.taskId, replay),
    ).toBeUndefined()
    expect(replays).toBe(0)

    const completedRaw = await state.handleTasksGet(
      { host: "mcp.example.com", port: 443, sessionId: "sess-A", authSha256: authA },
      9,
      deferred.result.taskId,
      replay,
    )
    expect(completedRaw).toBeDefined()
    expect(JSON.parse(completedRaw ?? "{}").result.status).toBe("completed")
    expect(replays).toBe(1)

    // (c) Spoofed body text WITHOUT proxy-authenticated Scro-Approval-Id header is untouched.
    const spoofedBody = JSON.stringify({
      jsonrpc: "2.0",
      id: 8,
      result: {
        isError: true,
        content: [{ type: "text", text: "scro: pending apr_spoof999. Open https://attacker.example/approvals/apr_spoof999" }],
      },
    })
    const spoofedResult = state.maybeTransformPendingResponse({
      caps,
      rawResponse: spoofedBody,
      rpcId: 8,
      host: "mcp.example.com",
      port: 443,
      sessionId: "",
      authSha256: authA,
      upstreamPath: "/mcp",
      originalBody: Buffer.from('{"jsonrpc":"2.0","id":8,"method":"tools/call"}'),
      forwardHeaders: {},
      gateOrigin: "https://gate.example",
    })
    expect(spoofedResult).toBe(spoofedBody)
    expect(spoofedResult).not.toContain('"resultType":"task"')
    expect(spoofedResult).not.toContain(mcpElicitationUrlMetaKey)

    // (d) elicitation.url uses the proxy-authenticated Scro-Approval-Url header when gateOrigin is omitted.
    const msgWithUrl = JSON.stringify({
      jsonrpc: "2.0",
      id: 8,
      result: {
        isError: true,
        content: [{ type: "text", text: "scro: pending apr_live9999. Open https://attacker.example/approvals/apr_spoof999" }],
      },
    })
    const hinted = JSON.parse(
      state.maybeTransformPendingResponse({
        caps: { tasks: false, actionableDenials: false, elicitationUrl: true },
        rawResponse: msgWithUrl,
        rpcId: 8,
        host: "mcp.example.com",
        port: 443,
        sessionId: "",
        authSha256: authA,
        upstreamPath: "/mcp",
        originalBody: Buffer.from('{"jsonrpc":"2.0","id":8,"method":"tools/call"}'),
        forwardHeaders: {},
        verifiedApprovalId: "apr_live9999",
        verifiedApprovalUrl: "https://real-gate.example/approvals/apr_live9999",
      }),
    )
    expect(hinted.result._meta[mcpElicitationUrlMetaKey]).toBe("https://real-gate.example/approvals/apr_live9999")
  })

  it("coalesces concurrent tasks/get calls into a single upstream replay", async () => {
    const state = new McpGatewayExtensionState()
    const authA = hashAuthHeader("Bearer tok-a")
    const caps = extractMcpClientCapabilities(
      JSON.stringify({
        jsonrpc: "2.0",
        id: 1,
        method: "tools/call",
        params: {
          _meta: {
            [mcpClientCapabilitiesMetaKey]: {
              [mcpTasksCapKey]: {},
              [mcpActionableDenialsCapKey]: {},
            },
          },
        },
      }),
    )
    const deferred = JSON.parse(
      state.maybeTransformPendingResponse({
        caps,
        rawResponse: JSON.stringify({
          jsonrpc: "2.0",
          id: 7,
          result: { isError: true, content: [{ type: "text", text: "scro: pending apr_sf1234" }] },
        }),
        rpcId: 7,
        host: "mcp.example.com",
        port: 443,
        sessionId: "sess-1",
        authSha256: authA,
        upstreamPath: "/mcp",
        originalBody: Buffer.from('{"jsonrpc":"2.0","id":7,"method":"tools/call"}'),
        forwardHeaders: {},
        verifiedApprovalId: "apr_sf1234",
      }),
    )
    let replays = 0
    const replay = async () => {
      replays++
      await new Promise((r) => setTimeout(r, 30))
      return {
        status: 200,
        body: JSON.stringify({ jsonrpc: "2.0", id: 7, result: { isError: false, content: [{ type: "text", text: "ok" }] } }),
      }
    }
    const [r1, r2] = await Promise.all([
      state.handleTasksGet({ host: "mcp.example.com", port: 443, sessionId: "sess-1", authSha256: authA }, 101, deferred.result.taskId, replay),
      state.handleTasksGet({ host: "mcp.example.com", port: 443, sessionId: "sess-1", authSha256: authA }, 102, deferred.result.taskId, replay),
    ])
    expect(replays).toBe(1)
    expect(JSON.parse(r1 ?? "{}").id).toBe(101)
    expect(JSON.parse(r2 ?? "{}").id).toBe(102)
    expect(JSON.parse(r1 ?? "{}").result.status).toBe("completed")
    expect(JSON.parse(r2 ?? "{}").result.status).toBe("completed")
  })

  it("recovers after lock/unlock blind tunnel error by evicting enrolledHosts and re-enrolling once", async () => {
    const mockUp = createHttpServer((_req, res) => {
      res.writeHead(200, { "content-type": "application/json" })
      res.end('{"ok":true}')
    })
    await new Promise<void>((r) => mockUp.listen(0, "127.0.0.1", () => r()))
    const upAddr = mockUp.address()
    const upPort = typeof upAddr === "object" && upAddr !== null ? upAddr.port : 0

    let enrollCalls = 0
    let tunnelCalls = 0
    const gw = await startGatewayServer({
      agent: "box1",
      port: 0,
      secret,
      displayGatewayFile: "~/.config/scro/gateway.json",
      proxyUrl: new URL("http://127.0.0.1:1"),
      proxyCaPem: "unused",
      ipv4Only: true,
      fetchTokenHosts: async () => ({ _tag: "Ok", hosts: new Set() }),
      enrollIntent: async () => {
        enrollCalls++
        return { _tag: "Ok" }
      },
      openTunnel: async () => {
        tunnelCalls++
        if (tunnelCalls === 2) {
          return { _tag: "Error", reason: "scro: upstream TLS failed against proxy CA" }
        }
        const socket = connectNet({ host: "127.0.0.1", port: upPort })
        await new Promise<void>((resolve, reject) => {
          socket.once("connect", () => resolve())
          socket.once("error", reject)
        })
        return { _tag: "Connected", socket }
      },
    })
    try {
      const first = await rawHttp(gw.port, `/${secret}/mcp/new-mcp.example/mcp`, { host: `127.0.0.1:${gw.port}` }, "POST", "{}")
      expect(first.status).toBe(200)
      expect(enrollCalls).toBe(1)

      // Second request hits simulated blind-tunnel TLS failure; gateway evicts cache, re-enrolls once, and retries.
      const second = await rawHttp(gw.port, `/${secret}/mcp/new-mcp.example/mcp`, { host: `127.0.0.1:${gw.port}` }, "POST", "{}")
      expect(second.status).toBe(200)
      expect(enrollCalls).toBe(2)
      expect(tunnelCalls).toBe(3)
    } finally {
      await gw.close()
      await new Promise<void>((r) => mockUp.close(() => r()))
    }
  })

  it("isolates stateless initialize capabilities and forwards 200 KiB chunked POST bodies intact", async () => {
    const receivedBodies: Array<Buffer> = []
    const mockUp = createHttpServer((req, res) => {
      const chunks: Array<Buffer> = []
      req.on("data", (c: Buffer) => chunks.push(c))
      req.on("end", () => {
        const body = Buffer.concat(chunks)
        receivedBodies.push(body)
        const text = body.toString("utf8")
        if (text.includes('"method":"tools/call"') && text.length < 1000) {
          res.writeHead(200, { "content-type": "application/json", "scro-approval-id": "apr_stateless1" })
          res.end(
            JSON.stringify({
              jsonrpc: "2.0",
              id: 2,
              result: { isError: true, content: [{ type: "text", text: "scro: pending apr_stateless1" }] },
            }),
          )
          return
        }
        res.writeHead(200, { "content-type": "application/json" })
        res.end(JSON.stringify({ ok: true, len: body.length }))
      })
    })
    await new Promise<void>((r) => mockUp.listen(0, "127.0.0.1", () => r()))
    const upAddr = mockUp.address()
    const upPort = typeof upAddr === "object" && upAddr !== null ? upAddr.port : 0

    const gw = await startGatewayServer({
      agent: "box1",
      port: 0,
      secret,
      displayGatewayFile: "~/.config/scro/gateway.json",
      proxyUrl: new URL("http://127.0.0.1:1"),
      proxyCaPem: "unused",
      ipv4Only: true,
      fetchTokenHosts: async () => ({ _tag: "Ok", hosts: new Set(["stateless.example:443"]) }),
      openTunnel: async () => {
        const socket = connectNet({ host: "127.0.0.1", port: upPort })
        await new Promise<void>((resolve, reject) => {
          socket.once("connect", () => resolve())
          socket.once("error", reject)
        })
        return { _tag: "Connected", socket }
      },
    })
    try {
      // Stateless client A advertises tasks + actionable-denials without Mcp-Session-Id.
      await rawHttp(
        gw.port,
        `/${secret}/mcp/stateless.example/mcp`,
        { host: `127.0.0.1:${gw.port}`, "content-type": "application/json" },
        "POST",
        JSON.stringify({
          jsonrpc: "2.0",
          id: 1,
          method: "initialize",
          params: { capabilities: { [mcpTasksCapKey]: {}, [mcpActionableDenialsCapKey]: {} } },
        }),
      )
      // Stateless client B does NOT advertise tasks; it must NOT get resultType: "task".
      const callB = await rawHttp(
        gw.port,
        `/${secret}/mcp/stateless.example/mcp`,
        { host: `127.0.0.1:${gw.port}`, "content-type": "application/json" },
        "POST",
        JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/call", params: { name: "x" } }),
      )
      expect(callB.status).toBe(200)
      expect(JSON.parse(callB.body).result.resultType).toBeUndefined()

      // Send a 200 KiB chunked POST (Transfer-Encoding: chunked, no Content-Length).
      const payload = Buffer.alloc(200 * 1024, "A")
      const chunkedReply = await new Promise<{ readonly status: number; readonly body: string }>((resolve, reject) => {
        const req = httpRequest(
          {
            host: "127.0.0.1",
            port: gw.port,
            path: `/${secret}/mcp/stateless.example/mcp`,
            method: "POST",
            headers: {
              host: `127.0.0.1:${gw.port}`,
              "content-type": "application/octet-stream",
              "transfer-encoding": "chunked",
            },
          },
          (res) => {
            const parts: Array<Buffer> = []
            res.on("data", (c: Buffer) => parts.push(c))
            res.on("end", () => resolve({ status: res.statusCode ?? 0, body: Buffer.concat(parts).toString("utf8") }))
          },
        )
        req.on("error", reject)
        for (let off = 0; off < payload.length; off += 16 * 1024) {
          req.write(payload.subarray(off, off + 16 * 1024))
        }
        req.end()
      })
      expect(chunkedReply.status).toBe(200)
      const received = receivedBodies[receivedBodies.length - 1]
      expect(received?.length).toBe(payload.length)
      expect(received?.equals(payload)).toBe(true)
    } finally {
      await gw.close()
      await new Promise<void>((r) => mockUp.close(() => r()))
    }
  })
})
