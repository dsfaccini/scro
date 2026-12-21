/**
 * Tests for the loopback gateway (`scro gateway`, `scro setup gateway`) and
 * its `scro doctor` checks (`docs/design/loopback-gateway.md` §4, §6).
 */
import { createServer as createHttpServer, request as httpRequest } from "node:http"
import { createServer as createTcpServer, Socket } from "node:net"
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs"
import { tmpdir, userInfo } from "node:os"
import { join } from "node:path"
import { createServer as createTlsServer, TLSSocket } from "node:tls"
import { assert, describe, it } from "@effect/vitest"
import { Effect, Layer } from "effect"
import { AgentMachine } from "../intake/source"
import { SelfCommand } from "../run"
import { runCli } from "../run-cli"
import { testProxyCA } from "../keys/test-proxy-listener"
import type { TokenReply } from "../keys/wire"
import { startForwarderServer } from "../forwarder/server"
import { hashForwarderSecret, newForwarderSecret } from "../forwarder/store"
import {
  formatGatewayBaseUrl,
  gatewayFilePath,
  newGatewaySecret,
  parseGatewayFile,
  writeGatewayFile,
} from "./config"
import {
  canonicalGatewayHost,
  fetchTokenHostsViaTunnel,
  hostsFromTokenReply,
  isAllowedGatewayHostHeader,
  parseGatewayTarget,
  rewriteLocation,
  startGatewayServer,
  type TokenFetchResult,
} from "./server"
import { serviceLogCapBytes, type StartWait } from "../service-log"
import { type CommandResult, gatewayLaunchAgentPath, gatewaySystemdUnitPath, resolveGatewayEnvFile, runGatewayInProcess, ServiceSystem, systemdQuote } from "./setup"

const capToken = "scro_tok0000000001_secretsecretsecretsecret"

/** Sends a raw HTTP request to `127.0.0.1:port` with an explicit `Host` header. */
const rawHttp = (
  port: number,
  options: {
    readonly method?: string
    readonly path: string
    readonly host?: string
    readonly headers?: Readonly<Record<string, string>>
    readonly body?: string
  },
): Promise<{ readonly status: number; readonly headers: Readonly<Record<string, string | ReadonlyArray<string> | undefined>>; readonly body: string }> =>
  new Promise((resolve, reject) => {
    const req = httpRequest(
      {
        host: "127.0.0.1",
        port,
        method: options.method ?? "GET",
        path: options.path,
        headers: {
          host: options.host ?? `localhost:${port}`,
          ...options.headers,
        },
      },
      (res) => {
        const chunks: Array<Buffer> = []
        res.on("data", (c: Buffer) => chunks.push(c))
        res.on("end", () =>
          resolve({
            status: res.statusCode ?? 0,
            headers: res.headers,
            body: Buffer.concat(chunks).toString("utf8"),
          }),
        )
      },
    )
    req.on("error", reject)
    if (options.body !== undefined) req.write(options.body)
    req.end()
  })

/** Sends raw bytes on a TCP socket and reads the HTTP response until close. */
const rawTcp = (port: number, payload: string): Promise<string> =>
  new Promise((resolve, reject) => {
    const sock = new Socket()
    const chunks: Array<Buffer> = []
    sock.on("data", (c: Buffer) => chunks.push(c))
    sock.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")))
    sock.on("error", reject)
    sock.connect(port, "127.0.0.1", () => sock.write(payload))
  })

/**
 * Starts a fake proxy listener (TLS or plain TCP) that answers `CONNECT`,
 * optionally refuses with a given status/body, or upgrades the tunnel to a TLS
 * server presenting `innerLeaf` and running `onInnerRequest`.
 */
const startFakeProxyListener = async (input: {
  readonly tls?: { readonly key: string; readonly cert: string }
  readonly refuseConnect?: { readonly status: number; readonly body: string }
  readonly innerLeaf?: { readonly key: string; readonly cert: string }
  readonly onConnect?: (target: string, authHeader: string | undefined) => void
  readonly onInnerRequest?: (req: import("node:http").IncomingMessage, res: import("node:http").ServerResponse) => void
}) => {
  const innerHttp = createHttpServer((req, res) => {
    if (input.onInnerRequest !== undefined) input.onInnerRequest(req, res)
    else {
      res.writeHead(200, { "content-type": "application/json" })
      res.end(JSON.stringify({ ok: true, host: req.headers.host, url: req.url, auth: req.headers.authorization }))
    }
  })

  const handleSocket = (socket: Socket) => {
    let buf = Buffer.alloc(0)
    const onData = (chunk: Buffer) => {
      buf = Buffer.concat([buf, chunk])
      const end = buf.indexOf("\r\n\r\n")
      if (end < 0) return
      socket.removeListener("data", onData)
      const head = buf.subarray(0, end).toString("latin1").split("\r\n")
      const target = (head[0] ?? "").split(" ")[1] ?? ""
      const auth = head.find((l) => /^proxy-authorization:/i.test(l))
      input.onConnect?.(target, auth)

      if (input.refuseConnect !== undefined) {
        const body = input.refuseConnect.body
        socket.end(
          `HTTP/1.1 ${input.refuseConnect.status} Refused\r\nContent-Type: text/plain\r\nContent-Length: ${Buffer.byteLength(body)}\r\nConnection: close\r\n\r\n${body}`,
        )
        return
      }
      socket.write("HTTP/1.1 200 Connection Established\r\n\r\n")
      const rest = buf.subarray(end + 4)
      if (rest.length > 0) socket.unshift(rest)
      if (input.innerLeaf === undefined) {
        socket.destroy()
        return
      }
      const tlsSock = new TLSSocket(socket, {
        isServer: true,
        key: input.innerLeaf.key,
        cert: input.innerLeaf.cert,
      })
      tlsSock.on("error", () => undefined)
      innerHttp.emit("connection", tlsSock)
    }
    socket.on("data", onData)
    socket.on("error", () => undefined)
  }

  const server =
    input.tls !== undefined
      ? createTlsServer({ key: input.tls.key, cert: input.tls.cert }, handleSocket)
      : createTcpServer(handleSocket)

  const port = await new Promise<number>((resolve, reject) => {
    server.once("error", reject)
    server.listen(0, "127.0.0.1", () => {
      const addr = server.address()
      resolve(typeof addr === "object" && addr !== null ? addr.port : 0)
    })
  })

  return {
    port,
    close: async () => {
      await new Promise<void>((r) => server.close(() => r()))
      await new Promise<void>((r) => innerHttp.close(() => r()))
    },
  }
}

describe("loopback gateway helpers", () => {
  it("parses targets, enforces Host headers, collects only stored hosts, and rewrites redirects strictly", () => {
    assert.isTrue(isAllowedGatewayHostHeader("localhost:47100", 47100))
    assert.isTrue(isAllowedGatewayHostHeader("127.0.0.1:47100", 47100))
    assert.isTrue(isAllowedGatewayHostHeader("[::1]:47100", 47100))
    assert.isFalse(isAllowedGatewayHostHeader("rebound.example:47100", 47100))
    assert.isFalse(isAllowedGatewayHostHeader("localhost:9999", 47100))

    assert.deepStrictEqual(parseGatewayTarget("/scrogw_abc/api.mistral.ai/v1/models?limit=5"), {
      _tag: "Ok",
      secret: "scrogw_abc",
      host: "api.mistral.ai",
      port: 443,
      upstreamPath: "/v1/models?limit=5",
    })
    assert.deepStrictEqual(parseGatewayTarget("/scrogw_abc/api.mistral.ai:8443"), {
      _tag: "Ok",
      secret: "scrogw_abc",
      host: "api.mistral.ai",
      port: 8443,
      upstreamPath: "/",
    })
    assert.strictEqual(parseGatewayTarget("https://api.mistral.ai/v1/models")._tag, "BadForm")
    assert.strictEqual(parseGatewayTarget("/scrogw_abc/api.mistral.ai:00443/v1")._tag, "BadForm")
    assert.strictEqual(parseGatewayTarget("/")._tag, "MissingSecret")
    assert.strictEqual(canonicalGatewayHost("api.mistral.ai"), "api.mistral.ai:443")
    assert.strictEqual(canonicalGatewayHost("example.com:8443"), "example.com:8443")
    assert.strictEqual(canonicalGatewayHost("example.com:00443"), undefined)

    const tokenReply: TokenReply = {
      token: { id: "tok_1", agent_id: "box1-usage", label: "", expires_at: "2027-01-01T00:00:00Z", bound_at: null },
      credentials: [
        { id: "mistral-1", status: "stored", hosts: ["api.mistral.ai"] },
        { id: "old-1", status: "deleted", hosts: ["deleted.example.com"] },
        { id: "openai-1", status: "stored", hosts: ["api.openai.com", "custom.example.com:8443"] },
      ],
    }
    const hosts = hostsFromTokenReply(tokenReply)
    assert.deepStrictEqual([...hosts].sort(), ["api.mistral.ai:443", "api.openai.com:443", "custom.example.com:8443"])

    const secret = "scrogw_secret1234567890123456"
    // Absolute token host -> rewritten
    assert.strictEqual(
      rewriteLocation("https://api.openai.com/v1/next?a=1", "api.mistral.ai", 443, "/v1/start", hosts, 47100, secret),
      `http://localhost:47100/${secret}/api.openai.com/v1/next?a=1`,
    )
    // Non-443 token host -> rewritten when matching port, untouched when wrong port
    assert.strictEqual(
      rewriteLocation("https://custom.example.com:8443/v1/x", "api.mistral.ai", 443, "/v1/start", hosts, 47100, secret),
      `http://localhost:47100/${secret}/custom.example.com:8443/v1/x`,
    )
    assert.strictEqual(
      rewriteLocation("https://api.mistral.ai:8443/v1/x", "api.mistral.ai", 443, "/v1/start", hosts, 47100, secret),
      "https://api.mistral.ai:8443/v1/x",
    )
    // Relative Location -> resolved against upstream token host and rewritten
    assert.strictEqual(
      rewriteLocation("/v1/rel?b=2", "api.mistral.ai", 443, "/v1/start", hosts, 47100, secret),
      `http://localhost:47100/${secret}/api.mistral.ai/v1/rel?b=2`,
    )
    // Other host -> unchanged
    assert.strictEqual(
      rewriteLocation("https://evil.example.com/steal", "api.mistral.ai", 443, "/v1/start", hosts, 47100, secret),
      "https://evil.example.com/steal",
    )
    // http: Location (even to a token host) -> unchanged
    assert.strictEqual(
      rewriteLocation("http://api.mistral.ai/v1/plain", "api.mistral.ai", 443, "/v1/start", hosts, 47100, secret),
      "http://api.mistral.ai/v1/plain",
    )
    // Userinfo in Location -> unchanged
    assert.strictEqual(
      rewriteLocation("https://user@api.mistral.ai/v1/auth", "api.mistral.ai", 443, "/v1/start", hosts, 47100, secret),
      "https://user@api.mistral.ai/v1/auth",
    )

    // systemdQuote escapes % and $ and rejects control characters
    assert.strictEqual(systemdQuote("/opt/scro/scro"), "/opt/scro/scro")
    assert.strictEqual(systemdQuote("/tmp/my %h/$USER/scro"), '"/tmp/my %%h/$$USER/scro"')
    assert.throws(() => systemdQuote("/opt/scro\nExecStart=/bin/evil"))
  })
})

describe("loopback gateway server", () => {
  it("forwards allowed token hosts, strips CORS/hop-by-hop headers, rewrites 3xx Locations, streams SSE, and refuses every invalid case", async () => {
    const ca = testProxyCA(["IP:127.0.0.1", "DNS:api.mistral.ai", "DNS:api.openai.com"])
    const otherCa = testProxyCA(["DNS:blind.example.com"])
    const proxyLeaf = ca.leaves[0]
    const mistralLeaf = ca.leaves[1]
    const blindLeaf = otherCa.leaves[0]
    if (proxyLeaf === undefined || mistralLeaf === undefined || blindLeaf === undefined) return assert.fail("missing certs")

    let seenConnectAuth: string | undefined
    const seenHeaders: Array<Record<string, string | ReadonlyArray<string> | undefined>> = []
    const proxy = await startFakeProxyListener({
      tls: { key: proxyLeaf.key, cert: `${proxyLeaf.cert}${ca.pem}` },
      innerLeaf: mistralLeaf,
      onConnect: (_target, auth) => {
        seenConnectAuth = auth
      },
      onInnerRequest: (req, res) => {
        seenHeaders.push(req.headers)
        if (req.url === "/v1/redirect-token") {
          res.writeHead(302, { location: "https://api.openai.com/v1/target", "access-control-allow-origin": "*" })
          res.end()
          return
        }
        if (req.url === "/v1/redirect-rel") {
          res.writeHead(307, { location: "/v1/relative-hop" })
          res.end()
          return
        }
        if (req.url === "/v1/redirect-other") {
          res.writeHead(302, { location: "https://outside.example.com/x" })
          res.end()
          return
        }
        if (req.url === "/v1/redirect-http") {
          res.writeHead(302, { location: "http://api.mistral.ai/v1/plain" })
          res.end()
          return
        }
        if (req.url === "/v1/redirect-user") {
          res.writeHead(302, { location: "https://user@api.mistral.ai/v1/u" })
          res.end()
          return
        }
        if (req.url === "/v1/sse") {
          res.writeHead(200, { "content-type": "text/event-stream", "cache-control": "no-cache" })
          res.write("data: first\n\n")
          setTimeout(() => {
            res.write("data: second\n\n")
            res.end()
          }, 30)
          return
        }
        res.writeHead(200, { "content-type": "application/json", "access-control-allow-origin": "*" })
        res.end(JSON.stringify({ host: req.headers.host, url: req.url, auth: req.headers.authorization }))
      },
    })

    const dir = mkdtempSync(join(tmpdir(), "scro-gw-test-"))
    const gwFile = join(dir, "gateway.json")
    const envFile = join(dir, "env")
    const secret = newGatewaySecret()
    await Effect.runPromise(writeGatewayFile(gwFile, { agent: "box1-usage", base_url: formatGatewayBaseUrl(47100, secret) }))
    writeFileSync(envFile, `export HTTPS_PROXY=https://box1-usage:${capToken}@127.0.0.1:${proxy.port}\n`, { mode: 0o600 })

    let currentHosts = new Set(["api.mistral.ai", "api.openai.com"])
    let envChanged = false
    const gw = await startGatewayServer({
      agent: "box1-usage",
      port: 0,
      secret,
      displayGatewayFile: "~/.config/scro/gateway.json",
      gatewayFilePath: gwFile,
      envFilePath: envFile,
      proxyUrl: new URL(`https://box1-usage:${capToken}@127.0.0.1:${proxy.port}`),
      proxyCaPem: ca.pem,
      fetchTokenHosts: async () => ({ _tag: "Ok", hosts: new Set(currentHosts) }),
      refreshCooldownMillis: 0,
      watchPollMillis: 50,
      onEnvProxyChanged: () => {
        envChanged = true
      },
      ipv4Only: true,
    })

    try {
      // 1. Allowed request forwards placeholder, sets Host to upstream host, strips CORS and hop-by-hop headers.
      const ok = await rawHttp(gw.port, {
        path: `/${secret}/api.mistral.ai/v1/models`,
        headers: {
          authorization: "Bearer scro-mistral-k3n9x2ab",
          connection: "keep-alive, x-custom-hop",
          "x-custom-hop": "drop-me",
          "proxy-authorization": "Basic should-drop",
        },
      })
      assert.strictEqual(ok.status, 200)
      assert.strictEqual(ok.headers["access-control-allow-origin"], undefined)
      const parsedBody = JSON.parse(ok.body)
      assert.deepStrictEqual(parsedBody, {
        host: "api.mistral.ai",
        url: "/v1/models",
        auth: "Bearer scro-mistral-k3n9x2ab",
      })
      assert.strictEqual(seenHeaders[0]?.["x-custom-hop"], undefined)
      assert.strictEqual(seenHeaders[0]?.["proxy-authorization"], undefined)
      assert.include(seenConnectAuth ?? "", Buffer.from(`box1-usage:${capToken}`).toString("base64"))

      // 2. Host header check against DNS rebinding.
      const rebound = await rawHttp(gw.port, {
        host: `evil.example.com:${gw.port}`,
        path: `/${secret}/api.mistral.ai/v1/models`,
      })
      assert.strictEqual(rebound.status, 403)
      assert.include(rebound.body, "scro:")

      // 3. Wrong or missing secret.
      const badSecret = await rawHttp(gw.port, { path: "/scrogw_wrong/api.mistral.ai/v1/models" })
      assert.strictEqual(badSecret.status, 403)
      assert.strictEqual(
        badSecret.body.trim(),
        "scro: this gateway takes its secret as the first path segment; the base URL is in ~/.config/scro/gateway.json",
      )

      // 4. Host not on the token.
      const otherHost = await rawHttp(gw.port, { path: `/${secret}/api.example.com/v1/models` })
      assert.strictEqual(otherHost.status, 403)
      assert.strictEqual(
        otherHost.body.trim(),
        "scro: api.example.com is not a host of box1-usage's credentials; the gateway sends only to those",
      )

      // 5. CONNECT and absolute-form target refused with 400.
      const connectResp = await rawTcp(gw.port, "CONNECT api.mistral.ai:443 HTTP/1.1\r\nHost: api.mistral.ai:443\r\n\r\n")
      assert.include(connectResp, "400 Bad Request")
      assert.include(connectResp, "scro:")

      const absResp = await rawTcp(
        gw.port,
        `GET https://api.mistral.ai/v1/models HTTP/1.1\r\nHost: localhost:${gw.port}\r\nConnection: close\r\n\r\n`,
      )
      assert.include(absResp, "400 Bad Request")

      // 6. Redirects: never followed; Location rewritten iff https + no userinfo + token host.
      const rToken = await rawHttp(gw.port, { path: `/${secret}/api.mistral.ai/v1/redirect-token` })
      assert.strictEqual(rToken.status, 302)
      assert.strictEqual(rToken.headers["location"], `http://localhost:${gw.port}/${secret}/api.openai.com/v1/target`)

      const rRel = await rawHttp(gw.port, { path: `/${secret}/api.mistral.ai/v1/redirect-rel` })
      assert.strictEqual(rRel.status, 307)
      assert.strictEqual(rRel.headers["location"], `http://localhost:${gw.port}/${secret}/api.mistral.ai/v1/relative-hop`)

      const rOther = await rawHttp(gw.port, { path: `/${secret}/api.mistral.ai/v1/redirect-other` })
      assert.strictEqual(rOther.status, 302)
      assert.strictEqual(rOther.headers["location"], "https://outside.example.com/x")

      const rHttp = await rawHttp(gw.port, { path: `/${secret}/api.mistral.ai/v1/redirect-http` })
      assert.strictEqual(rHttp.status, 302)
      assert.strictEqual(rHttp.headers["location"], "http://api.mistral.ai/v1/plain")

      const rUser = await rawHttp(gw.port, { path: `/${secret}/api.mistral.ai/v1/redirect-user` })
      assert.strictEqual(rUser.status, 302)
      assert.strictEqual(rUser.headers["location"], "https://user@api.mistral.ai/v1/u")

      // 7. SSE streaming works end-to-end.
      const sse = await rawHttp(gw.port, { path: `/${secret}/api.mistral.ai/v1/sse` })
      assert.strictEqual(sse.status, 200)
      assert.strictEqual(sse.body, "data: first\n\ndata: second\n\n")

      // 8. Secret rotation via gateway.json reload.
      const rotatedSecret = newGatewaySecret()
      await Effect.runPromise(writeGatewayFile(gwFile, { agent: "box1-usage", base_url: formatGatewayBaseUrl(gw.port, rotatedSecret) }))
      await new Promise((r) => setTimeout(r, 120))
      const oldDenied = await rawHttp(gw.port, { path: `/${secret}/api.mistral.ai/v1/models` })
      assert.strictEqual(oldDenied.status, 403)
      const newAllowed = await rawHttp(gw.port, { path: `/${rotatedSecret}/api.mistral.ai/v1/models` })
      assert.strictEqual(newAllowed.status, 200)

      // 9. Env file watch triggers callback when HTTPS_PROXY changes.
      assert.isFalse(envChanged)
      writeFileSync(envFile, `export HTTPS_PROXY=https://box1-usage:scro_newtoken_99999999@127.0.0.1:${proxy.port}\n`, { mode: 0o600 })
      await new Promise((r) => setTimeout(r, 150))
      assert.isTrue(envChanged)
    } finally {
      await gw.close()
      await proxy.close()
    }
  })

  it("refuses a blind-tunnel host whose certificate is not signed by the proxy CA, and maps proxy 407 to 502 with its scro: line", async () => {
    const ca = testProxyCA(["IP:127.0.0.1"])
    const foreignCa = testProxyCA(["DNS:api.mistral.ai"])
    const proxyLeaf = ca.leaves[0]
    const foreignLeaf = foreignCa.leaves[0]
    if (proxyLeaf === undefined || foreignLeaf === undefined) return assert.fail("missing certs")

    // Case A: blind-tunnel host presents a certificate signed by another CA -> refused by inner TLS pinning.
    const blindProxy = await startFakeProxyListener({
      tls: { key: proxyLeaf.key, cert: `${proxyLeaf.cert}${ca.pem}` },
      innerLeaf: foreignLeaf,
    })
    const secret = newGatewaySecret()
    const gwA = await startGatewayServer({
      agent: "box1-usage",
      port: 0,
      secret,
      displayGatewayFile: "~/.config/scro/gateway.json",
      proxyUrl: new URL(`https://box1-usage:${capToken}@127.0.0.1:${blindProxy.port}`),
      proxyCaPem: ca.pem,
      fetchTokenHosts: async () => ({ _tag: "Ok", hosts: new Set(["api.mistral.ai"]) }),
      ipv4Only: true,
    })
    try {
      const res = await rawHttp(gwA.port, { path: `/${secret}/api.mistral.ai/v1/models` })
      assert.strictEqual(res.status, 502)
      assert.include(res.body, "scro: upstream TLS for api.mistral.ai failed against the proxy CA")
    } finally {
      await gwA.close()
      await blindProxy.close()
    }

    // Case B: proxy listener refuses CONNECT with 407 "capability token expired at ..." -> 502 text/plain with that line.
    const expiredProxy = await startFakeProxyListener({
      tls: { key: proxyLeaf.key, cert: `${proxyLeaf.cert}${ca.pem}` },
      refuseConnect: { status: 407, body: "scro: machine token expired at 2026-12-09T10:00:00Z\n" },
    })
    const gwB = await startGatewayServer({
      agent: "box1-usage",
      port: 0,
      secret,
      displayGatewayFile: "~/.config/scro/gateway.json",
      proxyUrl: new URL(`https://box1-usage:${capToken}@127.0.0.1:${expiredProxy.port}`),
      proxyCaPem: ca.pem,
      fetchTokenHosts: async () => ({ _tag: "Ok", hosts: new Set(["api.mistral.ai"]) }),
      ipv4Only: true,
    })
    try {
      const res = await rawHttp(gwB.port, { path: `/${secret}/api.mistral.ai/v1/models` })
      assert.strictEqual(res.status, 502)
      assert.strictEqual(res.body.trim(), "scro: machine token expired at 2026-12-09T10:00:00Z")
    } finally {
      await gwB.close()
      await expiredProxy.close()
    }
  })

  it("refuses to start when proxy lacks GET /v1/token (404), and handles vault-locked startup (503)", async () => {
    const ca = testProxyCA(["IP:127.0.0.1"])
    const secret = newGatewaySecret()

    let failedMsg = ""
    try {
      await startGatewayServer({
        agent: "box1-usage",
        port: 0,
        secret,
        displayGatewayFile: "~/.config/scro/gateway.json",
        proxyUrl: new URL(`https://box1-usage:${capToken}@127.0.0.1:1`),
        proxyCaPem: ca.pem,
        fetchTokenHosts: async () => ({ _tag: "Unsupported" }),
        ipv4Only: true,
      })
    } catch (error) {
      failedMsg = error instanceof Error ? error.message : String(error)
    }
    assert.include(failedMsg, "GET /v1/token")

    // Vault locked at startup -> starts and returns 503 with the route's scro: message.
    const lockedGw = await startGatewayServer({
      agent: "box1-usage",
      port: 0,
      secret,
      displayGatewayFile: "~/.config/scro/gateway.json",
      proxyUrl: new URL(`https://box1-usage:${capToken}@127.0.0.1:1`),
      proxyCaPem: ca.pem,
      fetchTokenHosts: async (): Promise<TokenFetchResult> => ({
        _tag: "Error",
        status: 503,
        message: "scro: vault locked; unlock it on the vault page",
      }),
      refreshCooldownMillis: 10_000,
      ipv4Only: true,
    })
    try {
      const res = await rawHttp(lockedGw.port, { path: `/${secret}/api.mistral.ai/v1/models` })
      assert.strictEqual(res.status, 503)
      assert.strictEqual(res.body.trim(), "scro: vault locked; unlock it on the vault page")
    } finally {
      await lockedGw.close()
    }

    // A read the proxy listener holds at startup -> listens without it, and a request waits for the read.
    let answer: ((result: TokenFetchResult) => void) | undefined
    const heldGw = await startGatewayServer({
      agent: "box1-usage",
      port: 0,
      secret,
      displayGatewayFile: "~/.config/scro/gateway.json",
      proxyUrl: new URL(`https://box1-usage:${capToken}@127.0.0.1:1`),
      proxyCaPem: ca.pem,
      fetchTokenHosts: () =>
        new Promise<TokenFetchResult>((resolve) => {
          answer = resolve
        }),
      startHostsWaitMillis: 50,
      ipv4Only: true,
    })
    try {
      const pending = rawHttp(heldGw.port, { path: `/${secret}/api.mistral.ai/v1/models` })
      await new Promise((r) => setTimeout(r, 50))
      answer?.({ _tag: "Unsupported" })
      const res = await pending
      assert.strictEqual(res.status, 503)
      assert.include(res.body, "does not serve GET /v1/token")
    } finally {
      await heldGw.close()
    }
  })

  it("chains cleanly through the local token forwarder (app -> gateway -> forwarder -> proxy listener)", async () => {
    const ca = testProxyCA(["IP:127.0.0.1", "DNS:api.mistral.ai"])
    const proxyLeaf = ca.leaves[0]
    const mistralLeaf = ca.leaves[1]
    if (proxyLeaf === undefined || mistralLeaf === undefined) return assert.fail("missing certs")

    let proxySeenAuth: string | undefined
    const proxy = await startFakeProxyListener({
      tls: { key: proxyLeaf.key, cert: `${proxyLeaf.cert}${ca.pem}` },
      innerLeaf: mistralLeaf,
      onConnect: (_target, auth) => {
        proxySeenAuth = auth
      },
    })

    const storeDir = mkdtempSync(join(tmpdir(), "scro-chain-store-"))
    const fwSecret = newForwarderSecret()
    writeFileSync(
      join(storeDir, "box1-usage.json"),
      JSON.stringify({
        agent_id: "box1-usage",
        proxy_host: "127.0.0.1",
        proxy_port: proxy.port,
        token: capToken,
        ca_pem: ca.pem,
        secret_sha256: hashForwarderSecret(fwSecret),
        user: userInfo().username,
      }),
      { mode: 0o600 },
    )
    const forwarder = await startForwarderServer({ port: 0, storeDir, ipv4Only: true })
    const gwSecret = newGatewaySecret()
    const gw = await startGatewayServer({
      agent: "box1-usage",
      port: 0,
      secret: gwSecret,
      displayGatewayFile: "~/.config/scro/gateway.json",
      proxyUrl: new URL(`http://box1-usage:${fwSecret}@127.0.0.1:${forwarder.port}`),
      proxyCaPem: ca.pem,
      fetchTokenHosts: async () => ({ _tag: "Ok", hosts: new Set(["api.mistral.ai"]) }),
      ipv4Only: true,
    })

    try {
      const res = await rawHttp(gw.port, {
        path: `/${gwSecret}/api.mistral.ai/v1/usage`,
        headers: { authorization: "Bearer scro-mistral-k3n9x2ab" },
      })
      assert.strictEqual(res.status, 200)
      assert.deepStrictEqual(JSON.parse(res.body), {
        ok: true,
        host: "api.mistral.ai",
        url: "/v1/usage",
        auth: "Bearer scro-mistral-k3n9x2ab",
      })
      // Proxy listener received the real capability token, NOT the forwarder secret or gateway secret.
      const expectedAuth = `Basic ${Buffer.from(`box1-usage:${capToken}`).toString("base64")}`
      assert.include(proxySeenAuth ?? "", expectedAuth)
      assert.notInclude(proxySeenAuth ?? "", fwSecret)
      assert.notInclude(proxySeenAuth ?? "", gwSecret)
    } finally {
      await gw.close()
      await forwarder.close()
      await proxy.close()
    }
  })

  it("enforces outer CA pinning, port-scoped token hosts, TTL host expiry, duplicate Host/Upgrade/Expect guards, gateway deletion, and CA rotation watch", async () => {
    const ca = testProxyCA(["IP:127.0.0.1", "DNS:api.mistral.ai", "DNS:custom.example.com"])
    const rogueCa = testProxyCA(["IP:127.0.0.1"])
    const proxyLeaf = ca.leaves[0]
    const mistralLeaf = ca.leaves[1]
    const customLeaf = ca.leaves[2]
    const rogueLeaf = rogueCa.leaves[0]
    if (proxyLeaf === undefined || mistralLeaf === undefined || customLeaf === undefined || rogueLeaf === undefined) {
      return assert.fail("missing certs")
    }

    // 1. Outer TLS hop pinned to proxyCaPem alone: a MITM proxy presenting a cert from another CA never sees Proxy-Authorization.
    let rogueSawConnect = false
    const rogueProxy = await startFakeProxyListener({
      tls: { key: rogueLeaf.key, cert: `${rogueLeaf.cert}${rogueCa.pem}` },
      innerLeaf: mistralLeaf,
      onConnect: () => {
        rogueSawConnect = true
      },
    })
    const secret = newGatewaySecret()
    const gwRogue = await startGatewayServer({
      agent: "box1-usage",
      port: 0,
      secret,
      displayGatewayFile: "~/.config/scro/gateway.json",
      proxyUrl: new URL(`https://box1-usage:${capToken}@127.0.0.1:${rogueProxy.port}`),
      proxyCaPem: ca.pem,
      fetchTokenHosts: async () => ({ _tag: "Ok", hosts: new Set(["api.mistral.ai"]) }),
      ipv4Only: true,
    })
    try {
      const res = await rawHttp(gwRogue.port, { path: `/${secret}/api.mistral.ai/v1/models` })
      assert.strictEqual(res.status, 502)
      assert.isFalse(rogueSawConnect)
    } finally {
      await gwRogue.close()
      await rogueProxy.close()
    }

    // 2. Port-scoped host check, Expect stripping, Timing-Allow-Origin stripping, CORP/nosniff, Upgrade 400, duplicate Host 403, TTL expiry, deleted gateway.json, CA watch.
    const seenTargets: Array<string> = []
    const seenExpect: Array<string | undefined> = []
    let sseClosedByUpstream = false
    const proxy = await startFakeProxyListener({
      tls: { key: proxyLeaf.key, cert: `${proxyLeaf.cert}${ca.pem}` },
      innerLeaf: customLeaf,
      onConnect: (target) => {
        seenTargets.push(target)
      },
      onInnerRequest: (req, res) => {
        seenExpect.push(req.headers.expect)
        if (req.url === "/v1/hang-sse") {
          res.writeHead(200, { "content-type": "text/event-stream" })
          res.write("data: hello\n\n")
          req.on("close", () => {
            sseClosedByUpstream = true
          })
          return
        }
        res.writeHead(200, {
          "content-type": "application/json",
          "timing-allow-origin": "*",
          "access-control-allow-origin": "*",
        })
        res.end(JSON.stringify({ ok: true, host: req.headers.host }))
      },
    })

    const dir = mkdtempSync(join(tmpdir(), "scro-gw-sec-"))
    const gwFile = join(dir, "gateway.json")
    const caFile = join(dir, "ca.pem")
    await Effect.runPromise(writeGatewayFile(gwFile, { agent: "box1-usage", base_url: formatGatewayBaseUrl(47100, secret) }))
    writeFileSync(caFile, ca.pem, { mode: 0o644 })
    let allowedHosts = new Set(["api.mistral.ai", "custom.example.com:8443"])
    let caChanged = false

    const gw = await startGatewayServer({
      agent: "box1-usage",
      port: 0,
      secret,
      displayGatewayFile: "~/.config/scro/gateway.json",
      gatewayFilePath: gwFile,
      caFilePath: caFile,
      proxyUrl: new URL(`https://box1-usage:${capToken}@127.0.0.1:${proxy.port}`),
      proxyCaPem: ca.pem,
      fetchTokenHosts: async () => ({ _tag: "Ok", hosts: new Set(allowedHosts) }),
      refreshCooldownMillis: 0,
      hostsTtlMillis: 80,
      watchPollMillis: 40,
      onEnvProxyChanged: () => {
        caChanged = true
      },
      ipv4Only: true,
    })

    try {
      // Wrong port on a 443-only token host -> 403 before dialing CONNECT.
      const wrongPort = await rawHttp(gw.port, { path: `/${secret}/api.mistral.ai:8443/v1/models` })
      assert.strictEqual(wrongPort.status, 403)
      assert.strictEqual(wrongPort.headers["x-content-type-options"], "nosniff")
      assert.strictEqual(wrongPort.headers["cross-origin-resource-policy"], "same-origin")
      assert.deepStrictEqual(seenTargets, [])

      // Matching non-443 credential host -> 200; strips Expect and Timing-Allow-Origin; sets CORP + nosniff.
      const okCustom = await rawHttp(gw.port, {
        path: `/${secret}/custom.example.com:8443/v1/ok`,
        headers: { expect: "100-continue" },
      })
      assert.strictEqual(okCustom.status, 200)
      assert.deepStrictEqual(seenTargets, ["custom.example.com:8443"])
      assert.strictEqual(seenExpect[0], undefined)
      assert.strictEqual(okCustom.headers["timing-allow-origin"], undefined)
      assert.strictEqual(okCustom.headers["cross-origin-resource-policy"], "same-origin")
      assert.strictEqual(okCustom.headers["x-content-type-options"], "nosniff")

      // Protocol upgrade -> 400.
      const upgradeResp = await rawTcp(
        gw.port,
        `GET /${secret}/custom.example.com:8443/ws HTTP/1.1\r\nHost: localhost:${gw.port}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n`,
      )
      assert.include(upgradeResp, "400 Bad Request")

      // Duplicate Host header -> 403 (or 400 from parser).
      const dupHost = await rawTcp(
        gw.port,
        `GET /${secret}/custom.example.com:8443/v1/ok HTTP/1.1\r\nHost: localhost:${gw.port}\r\nHost: evil.example:${gw.port}\r\nConnection: close\r\n\r\n`,
      )
      assert.isTrue(dupHost.includes("403 Forbidden") || dupHost.includes("400 Bad Request"))

      // SSE client disconnect tears down upstream request promptly.
      await new Promise<void>((resolve, reject) => {
        const req = httpRequest(
          {
            host: "127.0.0.1",
            port: gw.port,
            path: `/${secret}/custom.example.com:8443/v1/hang-sse`,
            headers: { host: `localhost:${gw.port}` },
          },
          (res) => {
            res.once("data", () => {
              req.destroy()
              resolve()
            })
          },
        )
        req.on("error", () => undefined)
        req.end()
        setTimeout(() => reject(new Error("SSE initial chunk timed out")), 3_000)
      })
      await new Promise((r) => setTimeout(r, 100))
      assert.isTrue(sseClosedByUpstream)

      // Stale revoked host ages out after hostsTtlMillis.
      allowedHosts = new Set(["api.mistral.ai"])
      await new Promise((r) => setTimeout(r, 120))
      const afterRevoke = await rawHttp(gw.port, { path: `/${secret}/custom.example.com:8443/v1/ok` })
      assert.strictEqual(afterRevoke.status, 403)

      // Deleting gateway.json fails closed (old secret rejected with 403).
      rmSync(gwFile)
      await new Promise((r) => setTimeout(r, 100))
      const afterDelete = await rawHttp(gw.port, { path: `/${secret}/api.mistral.ai/v1/models` })
      assert.strictEqual(afterDelete.status, 403)

      // Replacing ca.pem triggers restart callback.
      assert.isFalse(caChanged)
      writeFileSync(caFile, rogueCa.pem, { mode: 0o644 })
      await new Promise((r) => setTimeout(r, 120))
      assert.isTrue(caChanged)
    } finally {
      await gw.close()
      await proxy.close()
    }

    // 3. Plain http:// HTTPS_PROXY is refused for non-loopback hosts.
    const gwNonLoopback = await startGatewayServer({
      agent: "box1-usage",
      port: 0,
      secret,
      displayGatewayFile: "~/.config/scro/gateway.json",
      proxyUrl: new URL(`http://box1-usage:${capToken}@remote.example.com:8080`),
      proxyCaPem: ca.pem,
      fetchTokenHosts: async () => ({ _tag: "Ok", hosts: new Set(["api.mistral.ai"]) }),
      ipv4Only: true,
    })
    try {
      const res = await rawHttp(gwNonLoopback.port, { path: `/${secret}/api.mistral.ai/v1/models` })
      assert.strictEqual(res.status, 502)
      assert.include(res.body, "plain http:// HTTPS_PROXY is allowed only for loopback")
    } finally {
      await gwNonLoopback.close()
    }

    // 4. In-flight 3xx redirect after --new-secret rotation never leaks the new secret to the old-secret client,
    //    and keep-alive chunked non-200 CONNECT refusals return promptly with their scro: line.
    const rotDir = mkdtempSync(join(tmpdir(), "scro-gw-rot-"))
    const rotGwFile = join(rotDir, "gateway.json")
    const oldSecret = newGatewaySecret()
    const newSecret = newGatewaySecret()
    await Effect.runPromise(writeGatewayFile(rotGwFile, { agent: "box1-usage", base_url: formatGatewayBaseUrl(47100, oldSecret) }))

    const slowRedirectProxy = await startFakeProxyListener({
      tls: { key: proxyLeaf.key, cert: `${proxyLeaf.cert}${ca.pem}` },
      innerLeaf: mistralLeaf,
      onInnerRequest: (_req, res) => {
        setTimeout(() => {
          res.writeHead(302, { location: "https://api.mistral.ai/v1/after-rotate" })
          res.end()
        }, 120)
      },
    })
    const gwRot = await startGatewayServer({
      agent: "box1-usage",
      port: 0,
      secret: oldSecret,
      displayGatewayFile: "~/.config/scro/gateway.json",
      gatewayFilePath: rotGwFile,
      proxyUrl: new URL(`https://box1-usage:${capToken}@127.0.0.1:${slowRedirectProxy.port}`),
      proxyCaPem: ca.pem,
      fetchTokenHosts: async () => ({ _tag: "Ok", hosts: new Set(["api.mistral.ai"]) }),
      watchPollMillis: 25,
      ipv4Only: true,
    })
    try {
      const inFlight = rawHttp(gwRot.port, { path: `/${oldSecret}/api.mistral.ai/v1/slow` })
      await new Promise((r) => setTimeout(r, 30))
      await Effect.runPromise(writeGatewayFile(rotGwFile, { agent: "box1-usage", base_url: formatGatewayBaseUrl(gwRot.port, newSecret) }))
      const res = await inFlight
      assert.strictEqual(res.status, 302)
      assert.notInclude(String(res.headers["location"] ?? ""), newSecret)
    } finally {
      await gwRot.close()
      await slowRedirectProxy.close()
    }

    // Keep-alive chunked CONNECT refusal returns promptly with its scro: line.
    const chunkedProxy = createTlsServer({ key: proxyLeaf.key, cert: `${proxyLeaf.cert}${ca.pem}` }, (sock) => {
      sock.once("data", () => {
        const msg = "scro: chunked guard refusal\n"
        sock.write(
          `HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain\r\nTransfer-Encoding: chunked\r\nConnection: keep-alive\r\n\r\n${Buffer.byteLength(msg).toString(16)}\r\n${msg}\r\n0\r\n\r\n`,
        )
      })
    })
    const chunkedPort = await new Promise<number>((resolve, reject) => {
      chunkedProxy.once("error", reject)
      chunkedProxy.listen(0, "127.0.0.1", () => {
        const addr = chunkedProxy.address()
        resolve(typeof addr === "object" && addr !== null ? addr.port : 0)
      })
    })
    const gwChunked = await startGatewayServer({
      agent: "box1-usage",
      port: 0,
      secret,
      displayGatewayFile: "~/.config/scro/gateway.json",
      proxyUrl: new URL(`https://box1-usage:${capToken}@127.0.0.1:${chunkedPort}`),
      proxyCaPem: ca.pem,
      fetchTokenHosts: async () => ({ _tag: "Ok", hosts: new Set(["api.mistral.ai"]) }),
      ipv4Only: true,
    })
    try {
      const res = await rawHttp(gwChunked.port, { path: `/${secret}/api.mistral.ai/v1/models` })
      assert.strictEqual(res.status, 502)
      assert.strictEqual(res.body.trim(), "scro: chunked guard refusal")
    } finally {
      await gwChunked.close()
      await new Promise<void>((r) => chunkedProxy.close(() => r()))
    }

    // 5. POST body forwarding, ::1 dual-stack listener, immediate close() with open SSE, startup watch baseline against running values, and pinned GET /v1/token fetch.
    const postBodies: Array<string> = []
    const postProxy = await startFakeProxyListener({
      tls: { key: proxyLeaf.key, cert: `${proxyLeaf.cert}${ca.pem}` },
      innerLeaf: mistralLeaf,
      onInnerRequest: (req, res) => {
        if (req.url === "/v1/token") {
          res.writeHead(200, { "content-type": "application/json" })
          res.end(
            JSON.stringify({
              token: { id: "tok_1", agent_id: "box1-usage", label: "", expires_at: "2027-01-01T00:00:00Z", bound_at: null },
              credentials: [{ id: "m1", status: "stored", hosts: ["api.mistral.ai"] }],
            }),
          )
          return
        }
        if (req.url === "/v1/open-stream") {
          res.writeHead(200, { "content-type": "text/event-stream" })
          res.write("data: streaming\n\n")
          return
        }
        const chunks: Array<Buffer> = []
        req.on("data", (c: Buffer) => chunks.push(c))
        req.on("end", () => {
          const text = Buffer.concat(chunks).toString("utf8")
          postBodies.push(text)
          res.writeHead(200, { "content-type": "application/json" })
          res.end(JSON.stringify({ method: req.method, body: text }))
        })
      },
    })

    // Pinned GET /v1/token succeeds against proxy CA and refuses rogue CA before CONNECT.
    const pinnedHosts = await fetchTokenHostsViaTunnel(
      new URL(`https://box1-usage:${capToken}@127.0.0.1:${postProxy.port}`),
      ca.pem,
      "api.mistral.ai",
    )
    assert.strictEqual(pinnedHosts._tag, "Ok")
    if (pinnedHosts._tag === "Ok") assert.deepStrictEqual([...pinnedHosts.hosts], ["api.mistral.ai:443"])
    const rogueHosts = await fetchTokenHostsViaTunnel(
      new URL(`https://box1-usage:${capToken}@127.0.0.1:${postProxy.port}`),
      rogueCa.pem,
      "api.mistral.ai",
    )
    assert.strictEqual(rogueHosts._tag, "Error")

    // Watch compares directly against running options.proxyUrl.href even when env file already changed before listen.
    const preChangedDir = mkdtempSync(join(tmpdir(), "scro-gw-prechg-"))
    const preChangedEnv = join(preChangedDir, "env")
    writeFileSync(preChangedEnv, `export HTTPS_PROXY=https://box1-usage:scro_different_9999@127.0.0.1:${postProxy.port}\n`, { mode: 0o600 })
    let preChangedFired = false
    const gwFull = await startGatewayServer({
      agent: "box1-usage",
      port: 0,
      secret,
      displayGatewayFile: "~/.config/scro/gateway.json",
      envFilePath: preChangedEnv,
      proxyUrl: new URL(`https://box1-usage:${capToken}@127.0.0.1:${postProxy.port}`),
      proxyCaPem: ca.pem,
      fetchTokenHosts: async () => ({ _tag: "Ok", hosts: new Set(["api.mistral.ai"]) }),
      watchPollMillis: 30,
      onEnvProxyChanged: () => {
        preChangedFired = true
      },
      ipv4Only: false,
    })

    try {
      // POST with JSON body forwarded intact.
      const postRes = await rawHttp(gwFull.port, {
        method: "POST",
        path: `/${secret}/api.mistral.ai/v1/chat/completions`,
        headers: { "content-type": "application/json" },
        body: '{"model":"mistral-large"}',
      })
      assert.strictEqual(postRes.status, 200)
      assert.deepStrictEqual(postBodies, ['{"model":"mistral-large"}'])

      // ::1 listener works when IPv6 loopback is available.
      await new Promise<void>((resolve) => {
        const req = httpRequest(
          {
            host: "::1",
            port: gwFull.port,
            path: `/${secret}/api.mistral.ai/v1/ipv6`,
            headers: { host: `[::1]:${gwFull.port}` },
          },
          (res) => {
            res.resume()
            res.on("end", () => {
              assert.strictEqual(res.statusCode, 200)
              resolve()
            })
          },
        )
        req.on("error", () => resolve())
        req.end()
      })

      // Watch catches env file that already differed from running proxyUrl at startup.
      await new Promise((r) => setTimeout(r, 80))
      assert.isTrue(preChangedFired)

      // close() resolves promptly even while an SSE stream is open.
      const openReq = httpRequest(
        {
          host: "127.0.0.1",
          port: gwFull.port,
          path: `/${secret}/api.mistral.ai/v1/open-stream`,
          headers: { host: `localhost:${gwFull.port}` },
        },
        (res) => {
          res.resume()
        },
      )
      openReq.on("error", () => undefined)
      openReq.end()
      await new Promise((r) => setTimeout(r, 40))
      const closeStart = Date.now()
      await gwFull.close()
      assert.isBelow(Date.now() - closeStart, 1_000)
    } finally {
      await postProxy.close()
    }
  })
})

describe("scro setup gateway and scro doctor gateway checks", () => {
  it.effect("installs macOS launch agent, rotates secret keeping port, checks doctor on missing binary/env, and removes cleanly without printing secret", () =>
    Effect.gen(function* () {
      const home = mkdtempSync(join(tmpdir(), "scro-setup-gw-"))
      const scroDir = join(home, ".config", "scro")
      mkdirSync(scroDir, { recursive: true })
      const fakeBin = join(home, "scro-bin")
      writeFileSync(fakeBin, "#!/bin/sh\n", { mode: 0o755 })
      writeFileSync(join(scroDir, "env"), `export HTTPS_PROXY=https://box1-usage:${capToken}@vault.example.com:8080\n`, {
        mode: 0o600,
      })
      const calls: Array<ReadonlyArray<string>> = []
      let booted = false
      let start: StartWait = { started: true }
      // The gateway file's secret when setup waits for the gateway's start.
      let secretAtStart: string | undefined
      const sys = Layer.succeed(
        ServiceSystem,
        ServiceSystem.of({
          platform: "darwin",
          uid: () => 501,
          waitForStart: () =>
            Effect.sync(() => {
              secretAtStart = existsSync(gatewayFilePath(home)) ? parseGatewayFile(readFileSync(gatewayFilePath(home), "utf8"))?.secret : undefined
              return start
            }),
          run: (argv) => {
            calls.push(argv)
            if (argv[0] === "launchctl" && argv[1] === "print") {
              return Effect.succeed(
                booted ? { code: 0, stdout: "state = running\n", stderr: "" } : { code: 113, stdout: "", stderr: "Could not find service" },
              )
            }
            if (argv[0] === "launchctl" && argv[1] === "bootout") booted = false
            if (argv[0] === "launchctl" && argv[1] === "bootstrap") booted = true
            return Effect.succeed({ code: 0, stdout: "", stderr: "" })
          },
        }),
      )
      const machine = Layer.succeed(AgentMachine, AgentMachine.of({ cwd: home, home, etc: "/etc", env: { HOME: home, PATH: "/usr/bin:/bin" } }))
      const self = Layer.succeed(SelfCommand, SelfCommand.of({ argv: [fakeBin] }))

      // A first start that fails takes back the new gateway file and unloads the job.
      start = { started: false, failedStart: "scro: refused to start: the service manager handed over [::1]:1, 0.0.0.0:0" }
      const refused = yield* runCli({ url: "http://127.0.0.1:9", machine, self, serviceSystem: sys }, "setup", "gateway")
      assert.strictEqual(refused.code, 1)
      assert.include(refused.err.join("\n"), "the gateway did not start: ~/.config/scro/gateway.log ends with: scro: refused to start")
      assert.isFalse(existsSync(gatewayFilePath(home)))
      assert.deepStrictEqual(calls.at(-1)?.slice(0, 2), ["launchctl", "bootout"])
      start = { started: true }

      const install = yield* runCli({ url: "http://127.0.0.1:9", machine, self, serviceSystem: sys }, "setup", "gateway")
      assert.deepStrictEqual([install.code, install.err], [0, []])
      const gwPath = gatewayFilePath(home)
      const first = parseGatewayFile(readFileSync(gwPath, "utf8"))
      assert.isDefined(first)
      assert.strictEqual(first?.agent, "box1-usage")
      assert.strictEqual(statSync(gwPath).mode & 0o777, 0o600)
      // Never prints the gateway secret to stdout!
      assert.notInclude(install.out.join("\n"), first?.secret ?? "scrogw_")

      const plistPath = gatewayLaunchAgentPath(home)
      assert.isTrue(existsSync(plistPath))
      const plistText = readFileSync(plistPath, "utf8")
      assert.include(plistText, fakeBin)
      assert.include(plistText, "<key>SCRO_SOCKET_ACTIVATED</key>\n    <string>1</string>")
      assert.include(plistText, "<key>Sockets</key>")
      assert.include(plistText, `<string>${first?.port}</string>`)
      assert.isTrue(calls.some((c) => c[0] === "launchctl" && c[1] === "bootstrap"))

      // --new-secret keeps port, rotates secret, and leaves launchd sockets bound (no bootout/bootstrap when plist unchanged).
      const callsBeforeRotate = calls.length
      const rotate = yield* runCli(
        { url: "http://127.0.0.1:9", machine, self, serviceSystem: sys },
        "setup",
        "gateway",
        "--new-secret",
      )
      assert.deepStrictEqual([rotate.code, rotate.err], [0, []])
      const rotateCalls = calls.slice(callsBeforeRotate)
      assert.isFalse(rotateCalls.some((c) => c[0] === "launchctl" && (c[1] === "bootout" || c[1] === "bootstrap")))
      const second = parseGatewayFile(readFileSync(gwPath, "utf8"))
      assert.strictEqual(second?.port, first?.port)
      assert.notStrictEqual(second?.secret, first?.secret)
      assert.notInclude(rotate.out.join("\n"), second?.secret ?? "scrogw_")

      // A job whose start failed shows as running while it holds, and another process may answer on its port: setup
      // loads it again, and --new-secret fails before it writes the secret while that process holds the port.
      const gwLog = join(scroDir, "gateway.log")
      writeFileSync(gwLog, "scro gateway: listening on localhost:1\nscro: refused to start: the service manager handed over [::1]:1, 0.0.0.0:0\n")
      const holder = createTcpServer()
      yield* Effect.promise(() => new Promise<void>((resolve) => holder.listen(second?.port, "127.0.0.1", () => resolve())))
      try {
        const held = yield* runCli({ url: "http://127.0.0.1:9", machine, self, serviceSystem: sys }, "setup", "gateway", "--new-secret")
        assert.strictEqual(held.code, 1)
        assert.include(held.err.join("\n"), `localhost:${second?.port} is already in use by another process`)
        assert.strictEqual(parseGatewayFile(readFileSync(gwPath, "utf8"))?.secret, second?.secret)
        const failedDoctor = (yield* runCli({ url: "http://127.0.0.1:9", machine, self, serviceSystem: sys }, "doctor")).out.join("\n")
        assert.include(failedDoctor, "failed: its log ~/.config/scro/gateway.log ends with: scro: refused to start")
      } finally {
        yield* Effect.promise(() => new Promise<void>((resolve) => holder.close(() => resolve())))
      }
      // When the gateway it loads again does not start, the old secret stays.
      start = { started: false, failedStart: "scro: could not read the proxy CA at ~/.config/scro/ca.pem" }
      const failedReload = yield* runCli({ url: "http://127.0.0.1:9", machine, self, serviceSystem: sys }, "setup", "gateway", "--new-secret")
      assert.strictEqual(failedReload.code, 1)
      assert.include(failedReload.err.join("\n"), "the gateway did not start: ~/.config/scro/gateway.log ends with: scro: could not read the proxy CA")
      assert.strictEqual(parseGatewayFile(readFileSync(gwPath, "utf8"))?.secret, second?.secret)
      start = { started: true }
      const callsBeforeReload = calls.length
      const reloaded = yield* runCli({ url: "http://127.0.0.1:9", machine, self, serviceSystem: sys }, "setup", "gateway", "--new-secret")
      assert.deepStrictEqual([reloaded.code, reloaded.err], [0, []])
      assert.isTrue(calls.slice(callsBeforeReload).some((c) => c[0] === "launchctl" && c[1] === "bootstrap"))
      // The gateway starts on the old file, and the new secret reaches the file only once it listens.
      assert.strictEqual(secretAtStart, second?.secret)
      assert.notStrictEqual(parseGatewayFile(readFileSync(gwPath, "utf8"))?.secret, second?.secret)
      // A log that ends with its emptying does not tell whether the gateway serves: doctor says so, and setup loads it
      // again.
      writeFileSync(gwLog, `scro gateway: emptied this log at ${serviceLogCapBytes} bytes\n`)
      const emptiedDoctor = (yield* runCli({ url: "http://127.0.0.1:9", machine, self, serviceSystem: sys }, "doctor")).out.join("\n")
      assert.include(
        emptiedDoctor,
        `its log ~/.config/scro/gateway.log ends with: scro gateway: emptied this log at ${serviceLogCapBytes} bytes, so scro doctor could not check whether its latest start failed`,
      )
      assert.notInclude(emptiedDoctor, "failed: its log")
      const callsBeforeEmptied = calls.length
      const afterEmptied = yield* runCli({ url: "http://127.0.0.1:9", machine, self, serviceSystem: sys }, "setup", "gateway", "--new-secret")
      assert.deepStrictEqual([afterEmptied.code, afterEmptied.err], [0, []])
      assert.isTrue(calls.slice(callsBeforeEmptied).some((c) => c[0] === "launchctl" && c[1] === "bootstrap"))
      writeFileSync(gwLog, "scro gateway: listening on localhost:1\n")

      // Doctor reports missing binary when binary is moved/deleted.
      yield* Effect.promise(() => import("node:fs/promises").then((fs) => fs.rm(fakeBin)))
      const doc = yield* runCli({ url: "http://127.0.0.1:9", machine, self, serviceSystem: sys }, "doctor")
      assert.include(doc.out.join("\n"), `binary ${fakeBin} no longer exists`)
      assert.include(doc.out.join("\n"), "scro setup gateway")

      // --remove stops service and removes plist, its log and gateway.json.
      const logPath = join(scroDir, "gateway.log")
      writeFileSync(logPath, "scro gateway: listening\n")
      const remove = yield* runCli({ url: "http://127.0.0.1:9", machine, self, serviceSystem: sys }, "setup", "gateway", "--remove")
      assert.deepStrictEqual([remove.code, remove.err], [0, []])
      assert.isFalse(existsSync(plistPath))
      assert.isFalse(existsSync(logPath))
      assert.isFalse(existsSync(gwPath))
    }),
  )

  it.effect("installs Linux systemd user unit and prints lingering hint without enabling it", () =>
    Effect.gen(function* () {
      const home = mkdtempSync(join(tmpdir(), "scro-setup-gw-linux-"))
      const scroDir = join(home, ".config", "scro")
      mkdirSync(scroDir, { recursive: true })
      writeFileSync(
        join(scroDir, "env.app"),
        `export HTTPS_PROXY=https://app:${capToken}@vault.example.com:8080\n`,
        { mode: 0o600 },
      )
      const calls: Array<ReadonlyArray<string>> = []
      // What a command answers in place of doing its work, by its words.
      const faults = new Map<string, CommandResult>()
      // Whether the gateway file existed when setup started the socket unit.
      let fileAtSocketStart: boolean | undefined
      const sys = Layer.succeed(
        ServiceSystem,
        ServiceSystem.of({
          platform: "linux",
          uid: () => 1000,
          waitForStart: () => Effect.succeed({ started: true }),
          run: (argv) => {
            calls.push(argv)
            if (argv.join(" ") === "systemctl --user start scro-gateway-app.socket") {
              fileAtSocketStart ??= existsSync(gatewayFilePath(home, "app"))
            }
            return Effect.succeed(faults.get(argv.join(" ")) ?? { code: 0, stdout: "", stderr: "" })
          },
        }),
      )
      const machine = Layer.succeed(AgentMachine, AgentMachine.of({ cwd: home, home, etc: "/etc", env: { HOME: home, PATH: "/usr/bin:/bin" } }))
      const self = Layer.succeed(SelfCommand, SelfCommand.of({ argv: ["/usr/local/bin/scro"] }))

      const res = yield* runCli({ url: "http://127.0.0.1:9", machine, self, serviceSystem: sys }, "setup", "gateway", "--agent", "app")
      assert.deepStrictEqual([res.code, res.err], [0, []])
      assert.include(res.out.join("\n"), "loginctl enable-linger")
      assert.isFalse(calls.some((c) => c[0] === "loginctl"))
      const unitPath = gatewaySystemdUnitPath(home, "app")
      const sockPath = unitPath.replace(/\.service$/, ".socket")
      assert.isTrue(existsSync(unitPath))
      assert.isTrue(existsSync(sockPath))
      const unitText = readFileSync(unitPath, "utf8")
      const sockText = readFileSync(sockPath, "utf8")
      assert.include(unitText, "Requires=scro-gateway-app.socket")
      // systemctl start ends only once the gateway says that it listens.
      assert.include(unitText, "Type=notify\nNotifyAccess=all\n")
      assert.include(unitText, "Environment=SCRO_SOCKET_ACTIVATED=1")
      assert.include(unitText, "ExecStart=/usr/local/bin/scro gateway --agent app")
      assert.include(sockText, "ListenStream=127.0.0.1:")
      assert.include(sockText, "ReusePort=no")
      assert.isTrue(calls.some((c) => c.join(" ") === "systemctl --user enable scro-gateway-app.socket"))
      assert.isTrue(existsSync(gatewayFilePath(home, "app")))
      // The gateway file is written only once systemd holds the port.
      assert.isFalse(fileAtSocketStart)

      // A changed socket unit is applied while the old socket is active: stop both units, then start the socket.
      writeFileSync(sockPath, "[Socket]\nListenStream=127.0.0.1:1\n")
      calls.length = 0
      const again = yield* runCli({ url: "http://127.0.0.1:9", machine, self, serviceSystem: sys }, "setup", "gateway", "--agent", "app")
      assert.deepStrictEqual([again.code, again.err], [0, []])
      const stopIdx = calls.findIndex((c) => c.join(" ") === "systemctl --user stop scro-gateway-app.service scro-gateway-app.socket")
      const startSockIdx = calls.findIndex((c) => c.join(" ") === "systemctl --user start scro-gateway-app.socket")
      assert.isTrue(stopIdx >= 0 && startSockIdx > stopIdx, JSON.stringify(calls))
      assert.strictEqual(readFileSync(sockPath, "utf8"), sockText)

      // A service that does not start fails setup.
      const isServiceActive = "systemctl --user is-active --quiet scro-gateway-app.service"
      faults.set(isServiceActive, { code: 3, stdout: "", stderr: "" })
      faults.set("systemctl --user start scro-gateway-app.service", { code: 1, stdout: "", stderr: "Job for scro-gateway-app.service failed.\n" })
      const unstarted = yield* runCli({ url: "http://127.0.0.1:9", machine, self, serviceSystem: sys }, "setup", "gateway", "--agent", "app")
      assert.strictEqual(unstarted.code, 1)
      assert.include(unstarted.err.join("\n"), "systemctl --user start scro-gateway-app.service failed (1): Job for scro-gateway-app.service failed.")
      assert.notInclude(unstarted.out.join("\n"), "Installed and started")
      faults.clear()

      // --remove fails and removes nothing while the gateway runs; it passes when systemd has no such units left.
      const remove = runCli({ url: "http://127.0.0.1:9", machine, self, serviceSystem: sys }, "setup", "gateway", "--agent", "app", "--remove")
      const isActive = "systemctl --user is-active scro-gateway-app.socket scro-gateway-app.service"
      faults.set("systemctl --user stop scro-gateway-app.socket scro-gateway-app.service", { code: 1, stdout: "", stderr: "Access denied\n" })
      faults.set(isActive, { code: 0, stdout: "active\nactive\n", stderr: "" })
      const failed = yield* remove
      assert.strictEqual(failed.code, 1)
      assert.include(failed.err.join("\n"), "systemctl --user stop scro-gateway-app.socket scro-gateway-app.service failed (1): Access denied")
      assert.isTrue(existsSync(unitPath))
      assert.isTrue(existsSync(gatewayFilePath(home, "app")))
      faults.set(isActive, { code: 4, stdout: "inactive\ninactive\n", stderr: "" })
      const removed = yield* remove
      assert.deepStrictEqual([removed.code, removed.err], [0, []])
      assert.isFalse(existsSync(unitPath))
      assert.isFalse(existsSync(gatewayFilePath(home, "app")))
    }),
  )

  it.effect("refuses an env file whose HTTPS_PROXY names no valid machine name", () =>
    Effect.gen(function* () {
      const home = mkdtempSync(join(tmpdir(), "scro-gw-bad-agent-"))
      const scroDir = join(home, ".config", "scro")
      mkdirSync(scroDir, { recursive: true })
      writeFileSync(join(scroDir, "env"), `export HTTPS_PROXY=https://bad%0Aid:${capToken}@vault.example.com:8080\n`, { mode: 0o600 })
      const machine = Layer.succeed(AgentMachine, AgentMachine.of({ cwd: home, home, etc: "/etc", env: { HOME: home, PATH: "/usr/bin:/bin" } }))
      const res = yield* runCli({ url: "http://127.0.0.1:9", machine }, "setup", "gateway")
      assert.strictEqual(res.code, 1)
      assert.include(res.err.join("\n"), "the HTTPS_PROXY line in ~/.config/scro/env names no valid machine name")
      assert.isFalse(existsSync(gatewayFilePath(home)))

      yield* writeGatewayFile(gatewayFilePath(home), { agent: "app", base_url: formatGatewayBaseUrl(47123, newGatewaySecret()) })
      const err = yield* Effect.flip(
        runGatewayInProcess(undefined).pipe(
          Effect.provide(Layer.succeed(AgentMachine, AgentMachine.of({ cwd: home, home, etc: "/etc", env: { HOME: home } }))),
        ),
      )
      assert.include(err.message, "names no valid machine name")
    }),
  )

  it.effect("without --agent always targets ~/.config/scro/env regardless of caller HTTPS_PROXY, and runGatewayInProcess refuses agent mismatch", () =>
    Effect.gen(function* () {
      const home = mkdtempSync(join(tmpdir(), "scro-gw-mismatch-"))
      const scroDir = join(home, ".config", "scro")
      mkdirSync(scroDir, { recursive: true })
      writeFileSync(join(scroDir, "env"), `export HTTPS_PROXY=https://main:${capToken}@vault.example.com:8080\n`, { mode: 0o600 })
      writeFileSync(join(scroDir, "env.app"), `export HTTPS_PROXY=https://app:${capToken}@vault.example.com:8080\n`, { mode: 0o600 })

      const callerUnderApp = {
        home,
        env: { HOME: home, HTTPS_PROXY: `https://app:${capToken}@vault.example.com:8080` },
      }
      // Without --agent, resolveGatewayEnvFile ignores caller HTTPS_PROXY and returns ~/.config/scro/env.
      assert.strictEqual(yield* resolveGatewayEnvFile(callerUnderApp, undefined), join(scroDir, "env"))
      assert.strictEqual(yield* resolveGatewayEnvFile(callerUnderApp, "app"), join(scroDir, "env.app"))

      // If gateway.json says "app" while ~/.config/scro/env says "main", runGatewayInProcess refuses to start.
      yield* writeGatewayFile(gatewayFilePath(home), { agent: "app", base_url: formatGatewayBaseUrl(47123, newGatewaySecret()) })
      const err = yield* Effect.flip(
        runGatewayInProcess(undefined).pipe(
          Effect.provide(
            Layer.succeed(
              AgentMachine,
              AgentMachine.of({ cwd: home, home, etc: "/etc", env: { HOME: home, HTTPS_PROXY: `https://main:${capToken}@vault.example.com:8080` } }),
            ),
          ),
        ),
      )
      assert.include(err.message, "is for machine app, but ~/.config/scro/env names main")
    }),
  )
})
