/**
 * Deterministic schedule replay for `verification/tla/ConfinementLease.tla`
 * against the real `startForwarderServer`, `SessionRegistry`, and loopback
 * TCP sockets (with an injectable clock and a fake TLS 1.3 upstream proxy).
 */
import { execFile } from "node:child_process"
import { createHash, randomBytes } from "node:crypto"
import { chmod, mkdir, mkdtemp, readFile, rm, writeFile } from "node:fs/promises"
import { request as httpRequest } from "node:http"
import { createServer as createTcpServer, connect as connectTcp, type Server } from "node:net"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { createServer as createTlsServer, type TLSSocket } from "node:tls"
import { promisify } from "node:util"
import { Effect, Layer } from "effect"
import { afterEach, describe, expect, it } from "vitest"
import { AgentMachine } from "../intake/source"
import { runWithEnvFile, SelfCommand } from "../run"
import { createMachineKey, writeMachineKeyFile } from "./keys"
import { type RunningForwarder, startForwarderServer } from "./server"
import { endForwarderSession, listForwarderSessions, mintForwarderSession, type ForwarderEndpoint } from "./session-client"
import { hashForwarderSecret, newForwarderSecret, writeJsonAtomically } from "./store"

const execFileAsync = promisify(execFile)

const createTestTlsProxy = async (): Promise<{
  readonly port: number
  readonly caPem: string
  readonly close: () => Promise<void>
  readonly activeSockets: () => number
}> => {
  const certDir = await mkdtemp(join(tmpdir(), "scro-lease-cert-"))
  const keyPath = join(certDir, "key.pem")
  const certPath = join(certDir, "cert.pem")
  await execFileAsync("openssl", [
    "req",
    "-x509",
    "-newkey",
    "ec",
    "-pkeyopt",
    "ec_paramgen_curve:prime256v1",
    "-keyout",
    keyPath,
    "-out",
    certPath,
    "-days",
    "1",
    "-nodes",
    "-subj",
    "/CN=127.0.0.1",
    "-addext",
    "subjectAltName=IP:127.0.0.1",
  ])
  const key = await readFile(keyPath, "utf8")
  const cert = await readFile(certPath, "utf8")
  const sockets = new Set<TLSSocket>()
  const server = createTlsServer({ key, cert, minVersion: "TLSv1.3", ALPNProtocols: ["http/1.1"] }, (sock) => {
    sockets.add(sock)
    sock.once("close", () => sockets.delete(sock))
    let buf = Buffer.alloc(0)
    const onData = (chunk: Buffer) => {
      buf = Buffer.concat([buf, chunk])
      if (buf.includes("\r\n\r\n")) {
        sock.removeListener("data", onData)
        sock.write("HTTP/1.1 200 Connection Established\r\n\r\n")
        // Echo server inside the established tunnel.
        sock.on("data", (d: Buffer) => {
          if (sock.writable) sock.write(d)
        })
      }
    }
    sock.on("data", onData)
    sock.on("error", () => sock.destroy())
  })
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", () => resolve()))
  const addr = server.address()
  const port = typeof addr === "object" && addr !== null ? addr.port : 0
  return {
    port,
    caPem: cert,
    activeSockets: () => sockets.size,
    close: async () => {
      for (const s of sockets) s.destroy()
      await new Promise<void>((resolve) => server.close(() => resolve()))
      await rm(certDir, { recursive: true, force: true })
    },
  }
}

const findFreePortPair = async (count: number): Promise<number> => {
  const servers: Array<Server> = []
  try {
    // Probe a small contiguous range starting from a high random port.
    for (let attempt = 0; attempt < 40; attempt++) {
      const start = 35_000 + (randomBytes(2).readUInt16BE(0) % 20_000)
      const batch: Array<Server> = []
      let ok = true
      for (let i = 0; i < count; i++) {
        const srv = createTcpServer()
        const bound = await new Promise<boolean>((resolve) => {
          srv.once("error", () => resolve(false))
          srv.listen(start + i, "127.0.0.1", () => resolve(true))
        })
        if (!bound) {
          ok = false
          break
        }
        batch.push(srv)
      }
      await Promise.all(batch.map((s) => new Promise<void>((r) => s.close(() => r()))))
      if (ok) return start
    }
    throw new Error("could not find contiguous free loopback ports")
  } finally {
    await Promise.all(servers.map((s) => new Promise<void>((r) => s.close(() => r()))))
  }
}

const rawHttp = (
  port: number,
  raw: string,
): Promise<{ readonly statusLine: string; readonly raw: string }> =>
  new Promise((resolve, reject) => {
    const sock = connectTcp({ host: "127.0.0.1", port })
    const chunks: Array<Buffer> = []
    let settled = false
    const done = () => {
      if (settled) return
      settled = true
      sock.destroy()
      const text = Buffer.concat(chunks).toString("utf8")
      resolve({ statusLine: text.split("\r\n")[0] ?? "", raw: text })
    }
    sock.once("error", (err) => {
      if (!settled) {
        settled = true
        reject(err)
      }
    })
    sock.once("connect", () => sock.write(raw))
    sock.on("data", (c: Buffer) => {
      chunks.push(c)
      const joined = Buffer.concat(chunks).toString("utf8")
      if (joined.includes("\r\n\r\n")) done()
    })
    sock.once("close", done)
  })

const openConnectTunnel = (
  port: number,
  agentId: string,
  secret: string,
): Promise<{
  readonly statusLine: string
  readonly sendEcho: (msg: string) => Promise<string>
  readonly waitClosed: () => Promise<void>
  readonly close: () => void
}> =>
  new Promise((resolve, reject) => {
    const sock = connectTcp({ host: "127.0.0.1", port })
    const auth = Buffer.from(`${agentId}:${secret}`, "utf8").toString("base64")
    let head = Buffer.alloc(0)
    let closed = false
    const closeResolvers: Array<() => void> = []
    sock.once("close", () => {
      closed = true
      for (const r of closeResolvers) r()
    })
    sock.once("error", (err) => {
      if (head.length === 0) reject(err)
      closed = true
      for (const r of closeResolvers) r()
    })
    const onHead = (chunk: Buffer) => {
      head = Buffer.concat([head, chunk])
      const end = head.indexOf("\r\n\r\n")
      if (end < 0) return
      sock.removeListener("data", onHead)
      const statusLine = head.subarray(0, end).toString("latin1").split("\r\n")[0] ?? ""
      resolve({
        statusLine,
        sendEcho: (msg: string) =>
          new Promise<string>((resEcho, rejEcho) => {
            const onEcho = (d: Buffer) => {
              sock.removeListener("data", onEcho)
              resEcho(d.toString("utf8"))
            }
            sock.once("error", rejEcho)
            sock.on("data", onEcho)
            sock.write(msg)
          }),
        waitClosed: () => (closed ? Promise.resolve() : new Promise<void>((r) => closeResolvers.push(r))),
        close: () => sock.destroy(),
      })
    }
    sock.on("data", onHead)
    sock.once("connect", () => {
      sock.write(`CONNECT api.example.invalid:443 HTTP/1.1\r\nHost: api.example.invalid:443\r\nProxy-Authorization: Basic ${auth}\r\n\r\n`)
    })
  })

const controlGet = (port: number, agentId: string, secret: string): Promise<number> =>
  new Promise((resolve, reject) => {
    const auth = Buffer.from(`${agentId}:${secret}`, "utf8").toString("base64")
    const req = httpRequest(
      {
        host: "127.0.0.1",
        port,
        method: "GET",
        path: "/_scro/v1/sessions",
        headers: {
          Host: `localhost:${port}`,
          "X-Scro-Forwarder-Control": "1",
          "Proxy-Authorization": `Basic ${auth}`,
        },
      },
      (res) => {
        res.resume()
        res.on("end", () => resolve(res.statusCode ?? 0))
      },
    )
    req.on("error", reject)
    req.end()
  })

const cleanups: Array<() => Promise<void>> = []

afterEach(async () => {
  while (cleanups.length > 0) {
    const fn = cleanups.pop()
    if (fn !== undefined) await fn()
  }
})

const setupFixture = async (poolSize: number) => {
  const upstream = await createTestTlsProxy()
  cleanups.push(() => upstream.close())

  const storeDir = await mkdtemp(join(tmpdir(), "scro-lease-store-"))
  await chmod(storeDir, 0o700)
  cleanups.push(() => rm(storeDir, { recursive: true, force: true }))

  const created = await createMachineKey({ forceSoftware: true })
  await Effect.runPromise(writeMachineKeyFile(storeDir, "box1", created.file))
  const rootSecret = newForwarderSecret()
  const tokenId = createHash("sha256").update("tok1").digest("base64url").slice(0, 11)
  const token = `scro_${tokenId}_${randomBytes(32).toString("base64url")}`
  const writeRecord = async (tok: string) => {
    await Effect.runPromise(
      writeJsonAtomically(
        join(storeDir, "box1.json"),
        {
          agent_id: "box1",
          proxy_host: "127.0.0.1",
          proxy_port: upstream.port,
          token: tok,
          ca_pem: upstream.caPem,
          secret_sha256: hashForwarderSecret(rootSecret),
          user: "agent",
          key_tier: "forwarder",
          key_file: "box1.key",
          public_key: created.signer.publicKeyB64Url,
          token_id: tokenId,
        },
        0o600,
      ),
    )
  }
  await writeRecord(token)

  const poolStart = await findFreePortPair(poolSize)
  const poolEnd = poolStart + poolSize - 1
  let nowMs = Date.now()
  const fw: RunningForwarder = await startForwarderServer({
    port: 0,
    storeDir,
    ipv4Only: true,
    leasePool: { start: poolStart, end: poolEnd },
    leaseSweepIntervalMillis: 60,
    now: () => nowMs,
    lookupPeerUid: async () => undefined,
  })
  cleanups.push(() => fw.close())

  const rootEndpoint: ForwarderEndpoint = {
    host: "127.0.0.1",
    port: fw.port,
    agentId: "box1",
    secret: rootSecret,
    isSession: false,
  }
  return {
    fw,
    upstream,
    storeDir,
    poolStart,
    poolEnd,
    rootSecret,
    rootEndpoint,
    tokenId,
    writeRecord,
    advanceSeconds: (s: number) => {
      nowMs += s * 1000
    },
  }
}

describe("ConfinementLease.tla deterministic schedule replays", () => {
  it("WitnessLeaseConnectAndCleanReuse + strict data-port scoping", async () => {
    const f = await setupFixture(1)
    const s1 = await mintForwarderSession(f.rootEndpoint, { mode: "init", label: "s1", lease: true })
    expect(s1.lease).toBeDefined()
    if (s1.lease === undefined) return
    expect(s1.lease.port).toBe(f.poolStart)
    expect(s1.lease.management_port).toBe(f.fw.port)
    expect(s1.proxy_url).toContain(`:${s1.lease.port}`)

    // Control request on lease port is forbidden even with valid root secret.
    expect(await controlGet(s1.lease.port, "box1", f.rootSecret)).toBe(403)
    // Non-CONNECT request on lease port is forbidden.
    const nonConnect = await rawHttp(s1.lease.port, "GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
    expect(nonConnect.statusLine).toContain("403")
    // Root secret on CONNECT on lease port is rejected with 407.
    const rootAuth = Buffer.from(`box1:${f.rootSecret}`, "utf8").toString("base64")
    const rootConnect = await rawHttp(
      s1.lease.port,
      `CONNECT api.example.invalid:443 HTTP/1.1\r\nHost: api.example.invalid:443\r\nProxy-Authorization: Basic ${rootAuth}\r\n\r\n`,
    )
    expect(rootConnect.statusLine).toContain("407")
    // Sibling session secret on s1's lease port is rejected with 407.
    const sibling = await mintForwarderSession(f.rootEndpoint, { mode: "spawn", label: "sib" })
    const sibAuth = Buffer.from(`box1:${sibling.secret}`, "utf8").toString("base64")
    const sibConnect = await rawHttp(
      s1.lease.port,
      `CONNECT api.example.invalid:443 HTTP/1.1\r\nHost: api.example.invalid:443\r\nProxy-Authorization: Basic ${sibAuth}\r\n\r\n`,
    )
    expect(sibConnect.statusLine).toContain("407")

    // Own session secret succeeds and tunnels bytes.
    const tunnel = await openConnectTunnel(s1.lease.port, "box1", s1.secret)
    expect(tunnel.statusLine).toContain("200")
    expect(await tunnel.sendEcho("hello-lease")).toBe("hello-lease")

    // Ending s1 tears down the active tunnel and frees the port for clean reuse.
    const ended = await endForwarderSession({ ...f.rootEndpoint, secret: s1.secret }, {})
    expect(ended).toBe(1)
    await tunnel.waitClosed()

    const s2 = await mintForwarderSession(f.rootEndpoint, { mode: "init", label: "s2", lease: true })
    expect(s2.lease?.port).toBe(f.poolStart)
  })

  it("WitnessExhaustionRefusesSecondSession (including EADDRINUSE collision skip)", async () => {
    const f = await setupFixture(2)
    // Occupy poolStart + 1 with an external listener simulating EADDRINUSE collision.
    const blocker = createTcpServer()
    await new Promise<void>((resolve) => blocker.listen(f.poolStart + 1, "127.0.0.1", () => resolve()))
    cleanups.push(() => new Promise<void>((resolve) => blocker.close(() => resolve())))

    const s1 = await mintForwarderSession(f.rootEndpoint, { mode: "init", label: "s1", lease: true })
    expect(s1.lease?.port).toBe(f.poolStart)

    // Second leased session skips the colliding port and hits pool exhaustion -> 503.
    await expect(
      mintForwarderSession(f.rootEndpoint, { mode: "init", label: "s2", lease: true }),
    ).rejects.toThrow(/local confinement lease pool exhausted/)

    // Rolling back a failed leased fork from a member-scoped session must preserve the parent session.
    const m1 = await mintForwarderSession({ ...f.rootEndpoint, secret: s1.secret, isSession: true }, { mode: "fork", label: "m1" })
    const m1Endpoint: ForwarderEndpoint = { ...f.rootEndpoint, secret: m1.secret, isSession: true }
    await expect(
      mintForwarderSession(m1Endpoint, { mode: "fork", label: "m1-leased", lease: true }),
    ).rejects.toThrow(/local confinement lease pool exhausted/)
    const listed = await listForwarderSessions(m1Endpoint)
    expect(listed.sessions.some((s) => s.instance_suffix === m1.session.instance_suffix && s.display_hint === "m1")).toBe(true)
  })

  it("WitnessRecordRotationTearsDownLeaseTunnel and TTL expiry sweep releases lease", async () => {
    const f = await setupFixture(1)
    const s1 = await mintForwarderSession(f.rootEndpoint, { mode: "init", label: "s1", ttlSeconds: 30, lease: true })
    expect(s1.lease?.port).toBe(f.poolStart)
    if (s1.lease === undefined) return

    const tunnel = await openConnectTunnel(s1.lease.port, "box1", s1.secret)
    expect(tunnel.statusLine).toContain("200")
    expect(await tunnel.sendEcho("before-rotate")).toBe("before-rotate")

    // Rotate machine token record -> reloadAll detects generation change -> tears down active lease tunnel.
    const nextToken = `scro_${f.tokenId}_${randomBytes(32).toString("base64url")}`
    await f.writeRecord(nextToken)
    await tunnel.waitClosed()

    // Lease port is cleanly reusable after rotation teardown.
    const s2 = await mintForwarderSession(f.rootEndpoint, { mode: "init", label: "s2", ttlSeconds: 10, lease: true })
    expect(s2.lease?.port).toBe(f.poolStart)
    if (s2.lease === undefined) return

    const tunnel2 = await openConnectTunnel(s2.lease.port, "box1", s2.secret)
    expect(tunnel2.statusLine).toContain("200")
    // Advance clock past TTL -> periodic sweep tears down tunnel and frees port.
    f.advanceSeconds(20)
    await tunnel2.waitClosed()

    const s3 = await mintForwarderSession(f.rootEndpoint, { mode: "init", label: "s3", lease: true })
    expect(s3.lease?.port).toBe(f.poolStart)
  })

  it("WitnessNestedInheritedReuseOnly", async () => {
    const home = await mkdtemp(join(tmpdir(), "scro-witness-nested-"))
    cleanups.push(() => rm(home, { recursive: true, force: true }))
    const scroDir = join(home, ".config", "scro")
    await mkdir(scroDir, { recursive: true, mode: 0o700 })
    await writeFile(join(scroDir, "ca.pem"), "ca\n", { mode: 0o644 })

    const layer = Layer.succeed(AgentMachine, {
      home,
      cwd: home,
      etc: "/etc",
      env: {
        HOME: home,
        PATH: "/usr/bin:/bin",
        HTTPS_PROXY: "http://box1:scrofw_s_tok@localhost:49100",
        https_proxy: "http://box1:scrofw_s_tok@localhost:49100",
        SCRO_CONFINEMENT_ACTIVE: "1",
      },
    })
    const selfLayer = Layer.succeed(SelfCommand, SelfCommand.of({ argv: ["bun", "--config=/dev/null", "--no-env-file", join(import.meta.dirname, "..", "bin.ts")] }))

    const escape = await Effect.runPromise(
      runWithEnvFile(["/usr/bin/true"], undefined, undefined, { confinement: "none" }).pipe(
        Effect.provide(layer),
        Effect.provide(selfLayer),
      ),
    )
    expect(escape._tag).toBe("Refused")

    const widen = await Effect.runPromise(
      runWithEnvFile(["/usr/bin/true"], undefined, undefined, { isolated: true }).pipe(
        Effect.provide(layer),
        Effect.provide(selfLayer),
      ),
    )
    expect(widen._tag).toBe("Refused")

    const reuse = await Effect.runPromise(
      runWithEnvFile(["/usr/bin/true"]).pipe(Effect.provide(layer), Effect.provide(selfLayer)),
    )
    expect(reuse).toEqual({ _tag: "Exited", code: 0 })
  })
})
