import { execFile } from "node:child_process"
import { chmodSync, existsSync, lstatSync, mkdtempSync, rmSync, symlinkSync, writeFileSync, readFileSync } from "node:fs"
import { request as httpRequest, createServer, type RequestListener } from "node:http"
import { join } from "node:path"
import { promisify } from "node:util"
import { assert, describe, expect, it } from "@effect/vitest"
import { Effect, Fiber, Redacted } from "effect"
import { approve, brokerSecret, newAuthenticator, setUp, TestBrowser, TestWorld, worldLayer } from "../../test/harness"
import { held, target } from "../../test/ssh-login"
import { clientAddress } from "./client-address"
import { WebConfig } from "./config"
import { fetchProxySeam, withSeamQuery, withSeamSuffix } from "./fetch-listener"
import {
  createSeamHandler,
  createUiHandler,
  isSeamPath,
  isSeamPathCaseInsensitive,
  startSeamUnixListener,
  startUiListener,
} from "./listeners"
import { ProxySshTargets } from "./proxy-ssh-targets"

const makeTempSocketDir = (prefix: string): string => {
  const dir = mkdtempSync(join("/tmp", prefix))
  chmodSync(dir, 0o700)
  return dir
}

const listenUnix = async (socketPath: string, mode: number, handler: RequestListener) => {
  const server = createServer(handler)
  await new Promise<void>((resolve, reject) => {
    server.once("error", reject)
    server.listen(socketPath, () => resolve())
  })
  chmodSync(socketPath, mode)
  const close = () =>
    new Promise<void>((resolve) => {
      server.closeAllConnections()
      server.close(() => resolve())
    })
  return { server, close }
}

describe("fetchProxySeam (Unix domain socket)", () => {
  it("succeeds over a mode-0700 directory and mode-0600 socket for GET, POST, headers, body, query, suffix and abort", async () => {
    const dir = makeTempSocketDir("scro-uds-ok-")
    const socketPath = join(dir, "proxy.sock")
    const received: Array<{ method: string; url: string; auth: string; body: string }> = []
    const backend = await listenUnix(socketPath, 0o600, (req, res) => {
      const chunks: Array<Buffer> = []
      req.on("data", (c: Buffer) => chunks.push(c))
      req.on("end", () => {
        received.push({
          method: req.method ?? "",
          url: req.url ?? "",
          auth: req.headers.authorization ?? "",
          body: Buffer.concat(chunks).toString("utf8"),
        })
        if (req.url === "/v1/slow") {
          setTimeout(() => {
            if (!res.writableEnded && !res.destroyed) {
              res.writeHead(200, { "content-type": "application/json" }).end('{"ok":true}')
            }
          }, 2_000).unref()
          return
        }
        res.writeHead(200, { "content-type": "application/json", "x-test": "yes" }).end('{"ok":true}')
      })
    })
    try {
      const getTarget = withSeamQuery(
        { _tag: "Unix", socketPath, path: "/v1/canary-events" },
        new URLSearchParams({ after_seq: "10", limit: "5" }),
      )
      const getRes = await fetchProxySeam(getTarget, {
        method: "GET",
        headers: { authorization: "Bearer test-secret" },
      })
      assert.strictEqual(getRes.status, 200)
      assert.strictEqual(getRes.headers.get("x-test"), "yes")
      assert.strictEqual(await getRes.text(), '{"ok":true}')

      const suffixTarget = withSeamSuffix({ _tag: "Unix", socketPath, path: "/v1/request-records/" }, "req/1")
      const postRes = await fetchProxySeam(suffixTarget, {
        method: "POST",
        headers: { authorization: "Bearer test-secret", "content-type": "application/json" },
        body: JSON.stringify({ hello: "world" }),
      })
      assert.strictEqual(postRes.status, 200)
      assert.strictEqual(await postRes.text(), '{"ok":true}')

      assert.deepStrictEqual(received, [
        { method: "GET", url: "/v1/canary-events?after_seq=10&limit=5", auth: "Bearer test-secret", body: "" },
        { method: "POST", url: "/v1/request-records/req%2F1", auth: "Bearer test-secret", body: '{"hello":"world"}' },
      ])

      const controller = new AbortController()
      const abortPromise = fetchProxySeam(
        { _tag: "Unix", socketPath, path: "/v1/slow" },
        { signal: controller.signal },
      )
      setTimeout(() => controller.abort(new Error("cancelled-by-test")), 20)
      await expect(abortPromise).rejects.toThrow(/cancelled-by-test/)
    } finally {
      await backend.close()
      rmSync(dir, { recursive: true, force: true })
    }
  })

  it("fails closed for wrong dir mode, wrong socket mode, symlink, regular file, and missing socket", async () => {
    const dir = makeTempSocketDir("scro-uds-fail-")
    const socketPath = join(dir, "proxy.sock")
    const backend = await listenUnix(socketPath, 0o600, (_req, res) => {
      res.writeHead(200).end("should-not-reach")
    })
    try {
      // Wrong socket mode (0644)
      chmodSync(socketPath, 0o644)
      await expect(fetchProxySeam({ _tag: "Unix", socketPath, path: "/v1/status" })).rejects.toThrow(/0600/)
      chmodSync(socketPath, 0o600)

      // Wrong directory mode (0755)
      chmodSync(dir, 0o755)
      await expect(fetchProxySeam({ _tag: "Unix", socketPath, path: "/v1/status" })).rejects.toThrow(/0700/)
      chmodSync(dir, 0o700)

      // Symlink to socket
      const linkPath = join(dir, "link.sock")
      symlinkSync(socketPath, linkPath)
      await expect(fetchProxySeam({ _tag: "Unix", socketPath: linkPath, path: "/v1/status" })).rejects.toThrow(/socket/)

      // Regular file
      const filePath = join(dir, "regular.sock")
      writeFileSync(filePath, "not a socket", { mode: 0o600 })
      await expect(fetchProxySeam({ _tag: "Unix", socketPath: filePath, path: "/v1/status" })).rejects.toThrow(/socket/)

      // Missing socket
      await expect(fetchProxySeam({ _tag: "Unix", socketPath: join(dir, "missing.sock"), path: "/v1/status" })).rejects.toThrow()
    } finally {
      await backend.close()
      rmSync(dir, { recursive: true, force: true })
    }
  })
})

describe("SSH logins when only the proxy process's socket is configured", () => {
  it.effect("reads the SSH targets over the socket, and lets an approved login through", () =>
    Effect.gen(function* () {
      const dir = makeTempSocketDir("scro-uds-ssh-")
      yield* Effect.addFinalizer(() => Effect.sync(() => rmSync(dir, { recursive: true, force: true })))
      const socketPath = join(dir, "proxy.sock")
      const reads: Array<string> = []
      yield* Effect.acquireRelease(
        Effect.promise(() =>
          listenUnix(socketPath, 0o600, (req, res) => {
            reads.push(`${req.method} ${req.url} ${req.headers.authorization === `Bearer ${brokerSecret}`}`)
            res.writeHead(200, { "content-type": "application/json" }).end(JSON.stringify({ targets: [target] }))
          }),
        ),
        (backend) => Effect.promise(() => backend.close()),
      )
      yield* Effect.gen(function* () {
        const config = yield* WebConfig
        const socketOnly = WebConfig.of({
          origin: config.origin,
          databasePath: config.databasePath,
          brokerFetch: { _tag: "Unix", socketPath },
          seamSecret: Redacted.make(brokerSecret),
          secureCookies: config.secureCookies,
          sessionIdleMillis: config.sessionIdleMillis,
          uiOnly: config.uiOnly,
          trustProxy: config.trustProxy,
          cookieFreeSession: config.cookieFreeSession,
        })
        assert.isUndefined(socketOnly.brokerFetchUrl)
        const browser = new TestBrowser()
        const passkey = newAuthenticator()
        assert.strictEqual((yield* setUp(browser, passkey)).status, 200)
        const { call, approvalId } = yield* held().pipe(
          Effect.provide(ProxySshTargets.layer),
          Effect.provideService(WebConfig, socketOnly),
        )
        assert.strictEqual((yield* approve(browser, passkey, approvalId)).status, 200)
        assert.strictEqual((yield* Fiber.join(call)).decision, "allow")
      }).pipe(Effect.provide(worldLayer(new TestWorld())))
      assert.deepStrictEqual(reads, ["GET /v1/ssh-targets true"])
    }).pipe(Effect.scoped),
  )
})

describe("UI-only isolation and private UDS seam listener", () => {
  it("partitions routes in createUiHandler and createSeamHandler", async () => {
    const called: Array<string> = []
    const base = async (req: Request) => {
      called.push(`${req.method} ${new URL(req.url).pathname}`)
      return new Response("ok", { status: 200 })
    }

    assert.strictEqual(isSeamPath("/v1"), true)
    assert.strictEqual(isSeamPath("/v1/"), true)
    assert.strictEqual(isSeamPath("/v1/authorize"), true)
    assert.strictEqual(isSeamPath("/V1/authorize"), false)
    assert.strictEqual(isSeamPath("/v10/other"), false)
    assert.strictEqual(isSeamPath("/api/health"), false)
    assert.strictEqual(isSeamPathCaseInsensitive("/V1"), true)
    assert.strictEqual(isSeamPathCaseInsensitive("/V1/authorize"), true)

    const ui = createUiHandler(base, { uiOnly: true, nativeTls: true })
    for (const path of [
      "/v1",
      "/v1/authorize",
      "/v1/status",
      "/v1/agent/whoami",
      "/v1/vault/approval.begin",
      "/%761/authorize",
      "/v1%2fauthorize",
      "/V1",
      "/V1/authorize",
      "/%561/authorize",
      "/V1/status",
    ]) {
      const res = await ui(new Request(`https://gate.example.com${path}`))
      assert.strictEqual(res.status, 404, path)
      assert.strictEqual(res.headers.get("strict-transport-security"), "max-age=31536000", path)
    }
    assert.deepStrictEqual(called, [])

    const uiOk = await ui(new Request("https://gate.example.com/approvals"))
    assert.strictEqual(uiOk.status, 200)
    assert.strictEqual(uiOk.headers.get("strict-transport-security"), "max-age=31536000")

    called.length = 0
    const seam = createSeamHandler(base)
    for (const [method, path, expected] of [
      ["POST", "/v1/authorize", 200],
      ["GET", "/v1/status", 200],
      ["GET", "/api/health", 200],
      ["GET", "/V1", 404],
      ["POST", "/V1/authorize", 404],
      ["GET", "/%561/authorize", 404],
      ["GET", "/V1/status", 404],
      ["GET", "/", 404],
      ["GET", "/approvals", 404],
      ["GET", "/api/session", 404],
      ["POST", "/api/health", 404],
    ] as const) {
      const res = await seam(new Request(`http://localhost${path}`, { method }))
      assert.strictEqual(res.status, expected, `${method} ${path}`)
    }
    assert.deepStrictEqual(called, ["POST /v1/authorize", "GET /v1/status", "GET /api/health"])
  })

  it("serves only /v1/* and GET /api/health over a 0600 UDS, unlinks on close, and refuses non-socket files", async () => {
    const dir = makeTempSocketDir("scro-seam-srv-")
    const socketPath = join(dir, "gate.sock")
    const listener = await startSeamUnixListener(socketPath, async (req) => {
      return Response.json({ method: req.method, path: new URL(req.url).pathname })
    })
    try {
      const stat = lstatSync(socketPath)
      assert.strictEqual(stat.isSocket(), true)
      assert.strictEqual(stat.mode & 0o7777, 0o600)

      const authRes = await fetchProxySeam({ _tag: "Unix", socketPath, path: "/v1/authorize" }, { method: "POST", body: "{}" })
      assert.strictEqual(authRes.status, 200)
      assert.deepStrictEqual(await authRes.json(), { method: "POST", path: "/v1/authorize" })

      const healthRes = await fetchProxySeam({ _tag: "Unix", socketPath, path: "/api/health" }, { method: "GET" })
      assert.strictEqual(healthRes.status, 200)

      for (const [method, path] of [
        ["GET", "/"],
        ["GET", "/approvals"],
        ["GET", "/api/session"],
        ["POST", "/api/health"],
      ] as const) {
        const res = await fetchProxySeam({ _tag: "Unix", socketPath, path }, { method })
        assert.strictEqual(res.status, 404, `${method} ${path}`)
      }

      await listener.close()
      assert.strictEqual(existsSync(socketPath), false)

      const regularFile = join(dir, "not-a-socket.sock")
      writeFileSync(regularFile, "keep-me", { mode: 0o600 })
      await expect(startSeamUnixListener(regularFile, async () => new Response("ok"))).rejects.toThrow(/non-socket/)
      assert.strictEqual(existsSync(regularFile), true)
    } finally {
      await listener.close()
      rmSync(dir, { recursive: true, force: true })
    }
  })

  it("rejects malformed Host headers and absolute-form request URLs with 400", async () => {
    const ui = await startUiListener(
      { hostname: "127.0.0.1", port: 0, uiOnly: true },
      async () => new Response("should-not-reach", { status: 200 }),
    )
    try {
      const sendRaw = (host: string, path: string) =>
        new Promise<number>((resolve, reject) => {
          const req = httpRequest(
            { host: "127.0.0.1", port: ui.port, path, method: "GET", headers: { host } },
            (res) => {
              res.resume()
              res.on("end", () => resolve(res.statusCode ?? 0))
            },
          )
          req.on("error", reject)
          req.end()
        })

      for (const badHost of ["evil.com/path", "evil.com?x=1", "evil.com#frag", "user@evil.com", "evil.com\\x"]) {
        assert.strictEqual(await sendRaw(badHost, "/approvals"), 400, badHost)
      }
      assert.strictEqual(await sendRaw("127.0.0.1", "http://evil.com/approvals"), 400)
    } finally {
      await ui.close()
    }
  })

  it("rejects prematurely closed upstream Unix responses instead of hanging", async () => {
    const dir = makeTempSocketDir("scro-uds-premature-")
    const socketPath = join(dir, "drop.sock")
    const backend = await listenUnix(socketPath, 0o600, (_req, res) => {
      res.writeHead(200, { "content-type": "application/json", "content-length": "100" })
      res.write('{"partial":')
      setTimeout(() => res.socket?.destroy(), 10)
    })
    try {
      await expect(
        fetchProxySeam({ _tag: "Unix", socketPath, path: "/v1/status" }),
      ).rejects.toThrow(/aborted|closed before response completed/)
    } finally {
      await backend.close()
      rmSync(dir, { recursive: true, force: true })
    }
  })

  it("starts a native TLS 1.3 UI listener with HSTS", async () => {
    const dir = makeTempSocketDir("scro-tls-srv-")
    const certPath = join(dir, "cert.pem")
    const keyPath = join(dir, "key.pem")
    await promisify(execFile)("openssl", [
      "req",
      "-x509",
      "-newkey",
      "ec",
      "-pkeyopt",
      "ec_paramgen_curve:prime256v1",
      "-nodes",
      "-keyout",
      keyPath,
      "-out",
      certPath,
      "-days",
      "1",
      "-subj",
      "/CN=127.0.0.1",
      "-addext",
      "subjectAltName=IP:127.0.0.1",
    ])
    const cert = readFileSync(certPath, "utf8")
    const key = readFileSync(keyPath, "utf8")
    const ui = await startUiListener(
      { hostname: "127.0.0.1", port: 0, uiOnly: true, tls: { cert, key } },
      async (req) => new Response(`path=${new URL(req.url).pathname}`, { status: 200 }),
    )
    try {
      const { request: httpsRequest } = await import("node:https")
      const check = (path: string) =>
        new Promise<{ status: number; hsts: string | undefined; protocol: string | null }>((resolve, reject) => {
          const req = httpsRequest(
            { host: "127.0.0.1", port: ui.port, path, ca: cert, rejectUnauthorized: true },
            (res) => {
              const tlsSocket = res.socket
              const protocol = "getProtocol" in tlsSocket && typeof tlsSocket.getProtocol === "function" ? tlsSocket.getProtocol() : null
              res.resume()
              res.on("end", () => {
                resolve({
                  status: res.statusCode ?? 0,
                  hsts: res.headers["strict-transport-security"],
                  protocol,
                })
              })
            },
          )
          req.on("error", reject)
          req.end()
        })

      const ok = await check("/approvals")
      assert.strictEqual(ok.status, 200)
      assert.strictEqual(ok.hsts, "max-age=31536000")
      assert.strictEqual(ok.protocol, "TLSv1.3")

      const blocked = await check("/v1/authorize")
      assert.strictEqual(blocked.status, 404)
      assert.strictEqual(blocked.hsts, "max-age=31536000")
    } finally {
      await ui.close()
      rmSync(dir, { recursive: true, force: true })
    }
  })
})

describe("clientAddress", () => {
  const makeRequest = (forwardedFor: string | undefined, peer: string): Request => {
    const headers = new Headers()
    if (forwardedFor !== undefined) headers.set("x-forwarded-for", forwardedFor)
    const req = new Request("https://gate.example.com/api/approval", { headers })
    Object.defineProperty(req, "ip", { value: peer, enumerable: true })
    return req
  }

  it("ignores X-Forwarded-For when trustProxy is false and honors rightmost entry when true", () => {
    const req = makeRequest("203.0.113.1, 198.51.100.2", "::ffff:127.0.0.1")
    assert.strictEqual(clientAddress(req, false), "127.0.0.1")
    assert.strictEqual(clientAddress(req, true), "198.51.100.2")
    assert.strictEqual(clientAddress(req), "198.51.100.2")
  })
})
