/**
 * Tests for the token forwarder (`scro forwarder`, `scro setup forwarder`),
 * env-file forwarder line handling, and `scro doctor` checks
 * (`docs/design/token-forwarder.md` §4, §5, §7).
 */
import { execFile } from "node:child_process"
import { createHash, randomBytes } from "node:crypto"
import { chmodSync, existsSync, lstatSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, readlinkSync, rmSync, statSync, symlinkSync, writeFileSync } from "node:fs"
import { createServer as createHttpServer } from "node:http"
import { createServer as createHttpsServer, request as httpsRequest } from "node:https"
import { connect, createServer as createTcpServer, Socket } from "node:net"
import { tmpdir, userInfo } from "node:os"
import { dirname, join } from "node:path"
import { createServer as createTlsServer } from "node:tls"
import { afterEach, assert, beforeEach, describe, it } from "@effect/vitest"
import { Effect, Fiber, Layer, Schema } from "effect"
import { vi } from "vitest"
import packageJson from "../../package.json" with { type: "json" }
import { AttestationTransport, makeLiveAttestationTransport } from "../attestation/live"
import { createSyntheticAuthority, serveHttpsEndpoint } from "../attestation/test-fixtures"
import { doctorFoundExitCode } from "../cli"
import type { CommandResult } from "../gateway/setup"
import { writeAtomically } from "../intake/rewrite"
import { AgentMachine } from "../intake/source"
import {
  agentIdOf,
  capabilityTokenAgentsOf,
  capabilityTokenPairsOf,
  capabilityTokenUrlOf,
  envFileText,
  gitCredentialLines,
  hasCapabilityTokenLine,
  hasForwarderLine,
  holdsOtherAgent,
  isForwarderUrl,
  proxyAgentId,
  proxyUrlOf,
  writeEnvFile,
} from "../keys/env-file"
import { subjectHash } from "../keys/cert-dir"
import { setupFromLine } from "../keys/setup-proxy"
import { serveProxyTLS, testProxyCA } from "../keys/test-proxy-listener"
import type { MachineTokenStatus } from "../proxy-refusal"
import { fakeClipboard, runCli, scriptedKeys } from "../run-cli"
import { serviceLogCapBytes, type StartWait } from "../service-log"
import { canBindIPv6Loopback, resolveActivatedFds, socketActivatedEnv, systemdActivatedFds } from "../socket-activation"
import { type EnrollFetch } from "./enroll"
import { machineOfferCode } from "./keys"
import { type ForwarderLogEntry, isValidConnectTarget, parseProxyBasicAuth, startForwarderServer } from "./server"
import {
  fetchSetupLinesViaForwarder,
  ForwarderSystem,
  groupNamesOf,
  type OsUserInfo,
  hasTouchIdSudo,
  parseSudoRights,
  pickFreeDarwinRoleUid,
  renderForwarderLaunchDaemon,
  renderForwarderSystemdSocket,
  renderForwarderSystemdUnit,
  separateUserSteps,
  validateExistingForwarderUser,
} from "./setup"
import {
  agentRecordPath,
  checkProtectedStoreDir,
  checkRootOwnedPath,
  checkSourceBinarySafe,
  checkStoreDirEntry,
  formatForwarderUrl,
  forwarderConfigPath,
  hashForwarderSecret,
  listPrivateAgentRecords,
  newForwarderSecret,
  readAgentRecord,
  readForwarderStatus,
  readPrivateAgentRecord,
  writeJsonAtomically,
  writeTextAtomically,
} from "./store"
import {
  buildRotatedEnvBody,
  executeUserHomeOp,
  runUserHomeHelperProcess,
  UserHomeRequestSchema,
  type UserHomeFailure,
  type UserHomeRequest,
} from "./user-home"

const tokenA = "scro_tok000000000A_secretsecretsecretsecret"
const tokenB = "scro_tok000000000B_secretsecretsecretsecret"

/** Reads chunks from `socket` until `done(buf)` returns true or the socket closes. */
const readUntil = (socket: Socket, done: (buf: Buffer) => boolean): Promise<Buffer> =>
  new Promise((resolve) => {
    let buf = Buffer.alloc(0)
    const onData = (c: Buffer) => {
      buf = Buffer.concat([buf, c])
      if (done(buf)) {
        cleanup()
        resolve(buf)
      }
    }
    const onEnd = () => {
      cleanup()
      resolve(buf)
    }
    const cleanup = () => {
      socket.removeListener("data", onData)
      socket.removeListener("end", onEnd)
      socket.removeListener("close", onEnd)
    }
    socket.on("data", onData)
    socket.once("end", onEnd)
    socket.once("close", onEnd)
  })

describe("forwarder line env-file helpers and setup env --connect refusal", () => {
  it.effect("recognizes forwarder lines in agentIdOf, proxyAgentId, holdsOtherAgent, and refuses scro setup env --connect on a forwarded agent", () =>
    Effect.gen(function* () {
      const fwSecret = newForwarderSecret()
      const fwUrl = formatForwarderUrl("box1-claude", fwSecret, 47200)
      const envText = `export HTTPS_PROXY=${fwUrl}\nexport GH_TOKEN=scro-github-main\n`

      assert.isTrue(isForwarderUrl(fwUrl))
      assert.isTrue(hasForwarderLine(envText))
      assert.strictEqual(proxyAgentId(fwUrl), "box1-claude")
      assert.strictEqual(agentIdOf(envText), "box1-claude")
      assert.isFalse(holdsOtherAgent(envText, "box1-claude"))
      assert.isTrue(holdsOtherAgent(envText, "other-agent"))
      // Reject non-loopback or non-scrofw_ http URLs
      assert.isFalse(isForwarderUrl(`http://box1-claude:${fwSecret}@evil.example:47200`))
      assert.isFalse(isForwarderUrl("http://box1-claude:scro_wrong@localhost:47200"))
      // The session label that scro run --label adds to a username is no part of the agent id, and hides no token.
      for (const labelled of [`http://box1-claude+ios-app:${fwSecret}@localhost:47200`, `https://box1-claude+ios-app:${tokenA}@vault.example.com:8080`]) {
        assert.strictEqual(proxyAgentId(labelled), "box1-claude")
        assert.strictEqual(agentIdOf(`export HTTPS_PROXY=${labelled}\n`), "box1-claude")
      }
      assert.isTrue(hasForwarderLine(`export HTTPS_PROXY=http://box1-claude+ios-app:${fwSecret}@localhost:47200\n`))
      const labelledToken = `export HTTPS_PROXY=https://box1-claude+ios-app:${tokenA}@vault.example.com:8080\n`
      assert.deepStrictEqual(capabilityTokenAgentsOf(labelledToken), ["box1-claude"])
      assert.deepStrictEqual(capabilityTokenPairsOf(labelledToken), [{ agent: "box1-claude", token: tokenA }])

      // scro setup env --connect refuses an agent id whose env file holds a forwarder line
      const home = mkdtempSync(join(tmpdir(), "scro-fw-refuse-"))
      const dir = join(home, ".config", "scro")
      mkdirSync(dir, { recursive: true, mode: 0o700 })
      writeFileSync(join(dir, "env"), envText, { mode: 0o600 })
      const machine = Layer.succeed(
        AgentMachine,
        AgentMachine.of({ cwd: home, home, etc: "/etc", env: { HOME: home, USER: "agent", PATH: "/usr/bin:/bin" } }),
      )
      const sha = "a".repeat(64)
      const line = `https://box1-claude:${tokenA}@vault.example.com:8080 ca-sha256=${sha}`
      const r = yield* runCli(
        { url: "http://127.0.0.1:9", machine, keys: scriptedKeys({ typed: [line] }).layer },
        "setup",
        "env",
        "--connect",
      )
      assert.strictEqual(r.code, 1)
      assert.include(r.err.join("\n"), "sudo scro setup forwarder --user agent")
      assert.notInclude(r.err.join("\n"), tokenA)
      assert.strictEqual(readFileSync(join(dir, "env"), "utf8"), envText)
    }),
  )
})

describe("token forwarder server", () => {
  it("enforces CONNECT-only, D128 two-strike 407, per-user isolation, passes proxy 407/403 bodies unchanged, and tunnels bytes without logging secrets", async () => {
    const ca = testProxyCA(["IP:127.0.0.1"])
    const leaf = ca.leaves[0]
    if (leaf === undefined) return assert.fail("no leaf")

    let mode: "ok" | "expired" | "guard" | "chunked" = "ok"
    const seenProxyAuths: Array<string> = []
    const proxyServer = createTlsServer({ key: leaf.key, cert: `${leaf.cert}${ca.pem}` }, (sock) => {
      let buf = Buffer.alloc(0)
      const onData = (chunk: Buffer) => {
        buf = Buffer.concat([buf, chunk])
        const end = buf.indexOf("\r\n\r\n")
        if (end < 0) return
        sock.removeListener("data", onData)
        const lines = buf.subarray(0, end).toString("latin1").split("\r\n")
        const auth = lines.find((l) => /^proxy-authorization:/i.test(l)) ?? ""
        seenProxyAuths.push(auth)
        if (mode === "expired") {
          const body = "scro: machine token expired at 2026-12-09T12:00:00Z\n"
          sock.end(
            `HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm="scro"\r\nContent-Type: text/plain\r\nContent-Length: ${Buffer.byteLength(body)}\r\nConnection: close\r\n\r\n${body}`,
          )
          return
        }
        if (mode === "guard") {
          const body = "scro: destination is not a public address\n"
          sock.end(
            `HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain\r\nContent-Length: ${Buffer.byteLength(body)}\r\nConnection: close\r\n\r\n${body}`,
          )
          return
        }
        if (mode === "chunked") {
          const msg = "scro: chunked upstream refusal\n"
          // Keep upstream socket open after chunked terminator to ensure forwarder does not hang waiting for EOF.
          sock.write(
            `HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain\r\nTransfer-Encoding: chunked\r\nConnection: keep-alive\r\n\r\n${Buffer.byteLength(msg).toString(16)}\r\n${msg}\r\n0\r\n\r\n`,
          )
          return
        }
        sock.write("HTTP/1.1 200 Connection Established\r\n\r\n")
        const rest = buf.subarray(end + 4)
        if (rest.length > 0) sock.write(rest)
        // Echo tunnel bytes back to verify bidirectional piping.
        sock.on("data", (d: Buffer) => sock.write(d))
      }
      sock.on("data", onData)
    })

    const proxyPort = await new Promise<number>((resolve, reject) => {
      proxyServer.once("error", reject)
      proxyServer.listen(0, "127.0.0.1", () => {
        const addr = proxyServer.address()
        resolve(typeof addr === "object" && addr !== null ? addr.port : 0)
      })
    })

    const storeDir = mkdtempSync(join(tmpdir(), "scro-fw-store-"))
    const secretA = newForwarderSecret()
    const secretB = newForwarderSecret()
    const currentUser = userInfo().username
    writeFileSync(
      join(storeDir, "usera-claude.json"),
      JSON.stringify({
        agent_id: "usera-claude",
        proxy_host: "127.0.0.1",
        proxy_port: proxyPort,
        token: tokenA,
        ca_pem: ca.pem,
        secret_sha256: hashForwarderSecret(secretA),
        user: currentUser,
      }),
      { mode: 0o600 },
    )
    writeFileSync(
      join(storeDir, "userb-codex.json"),
      JSON.stringify({
        agent_id: "userb-codex",
        proxy_host: "127.0.0.1",
        proxy_port: proxyPort,
        token: tokenB,
        ca_pem: ca.pem,
        secret_sha256: hashForwarderSecret(secretB),
        user: currentUser,
      }),
      { mode: 0o600 },
    )

    const logs: Array<ForwarderLogEntry> = []
    const fw = await startForwarderServer({
      port: 0,
      storeDir,
      onLog: (entry) => logs.push(entry),
      ipv4Only: true,
    })

    try {
      // 1. Non-CONNECT method -> 405 and closed.
      const s405 = new Socket()
      await new Promise<void>((r) => s405.connect(fw.port, "127.0.0.1", () => r()))
      s405.write("GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\n\r\n")
      const r405 = (await readUntil(s405, () => false)).toString("utf8")
      assert.include(r405, "HTTP/1.1 405 Method Not Allowed")
      assert.include(r405, "scro: token forwarder accepts CONNECT only")

      // 2. First 407 keeps socket open for retry (D128); retry with userA's secret succeeds.
      const sRetry = new Socket()
      await new Promise<void>((r) => sRetry.connect(fw.port, "127.0.0.1", () => r()))
      sRetry.write("CONNECT api.github.com:443 HTTP/1.1\r\nHost: api.github.com:443\r\n\r\n")
      const first407 = (await readUntil(sRetry, (b) => b.includes("scro: forwarder secret missing or unknown\n"))).toString("utf8")
      assert.include(first407, "HTTP/1.1 407 Proxy Authentication Required")
      assert.include(first407, "Connection: keep-alive")

      // Retry on the SAME socket with valid forwarder secret for usera-claude.
      const authA = Buffer.from(`usera-claude:${secretA}`).toString("base64")
      sRetry.write(`CONNECT api.github.com:443 HTTP/1.1\r\nHost: api.github.com:443\r\nProxy-Authorization: Basic ${authA}\r\n\r\n`)
      const established = (await readUntil(sRetry, (b) => b.includes("\r\n\r\n"))).toString("utf8")
      assert.include(established, "HTTP/1.1 200 Connection Established")
      sRetry.write("hello-through-tunnel")
      const echoed = (await readUntil(sRetry, (b) => b.includes("hello-through-tunnel"))).toString("utf8")
      assert.strictEqual(echoed, "hello-through-tunnel")
      sRetry.end()

      // 3. Two OS users kept apart: userA's secret cannot authenticate as userB's agent id; second 407 closes socket.
      const sCross = new Socket()
      await new Promise<void>((r) => sCross.connect(fw.port, "127.0.0.1", () => r()))
      const wrongCross = Buffer.from(`userb-codex:${secretA}`).toString("base64")
      sCross.write(`CONNECT api.github.com:443 HTTP/1.1\r\nHost: api.github.com:443\r\nProxy-Authorization: Basic ${wrongCross}\r\n\r\n`)
      const cross1 = (await readUntil(sCross, (b) => b.includes("scro: forwarder secret missing or unknown\n"))).toString("utf8")
      assert.include(cross1, "Connection: keep-alive")
      sCross.write(`CONNECT api.github.com:443 HTTP/1.1\r\nHost: api.github.com:443\r\nProxy-Authorization: Basic ${wrongCross}\r\n\r\n`)
      const cross2 = (await readUntil(sCross, () => false)).toString("utf8")
      assert.include(cross2, "Connection: close")

      // 4. Proxy listener 407 passed on with its exact body.
      mode = "expired"
      const sExp = new Socket()
      await new Promise<void>((r) => sExp.connect(fw.port, "127.0.0.1", () => r()))
      sExp.write(`CONNECT api.github.com:443 HTTP/1.1\r\nHost: api.github.com:443\r\nProxy-Authorization: Basic ${authA}\r\n\r\n`)
      const expResp = (await readUntil(sExp, () => false)).toString("utf8")
      assert.include(expResp, "HTTP/1.1 407 Proxy Authentication Required")
      assert.include(expResp, "scro: machine token expired at 2026-12-09T12:00:00Z")

      // 5. Proxy listener 403 passed on with its exact body.
      mode = "guard"
      const sGuard = new Socket()
      await new Promise<void>((r) => sGuard.connect(fw.port, "127.0.0.1", () => r()))
      sGuard.write(`CONNECT 10.0.0.1:443 HTTP/1.1\r\nHost: 10.0.0.1:443\r\nProxy-Authorization: Basic ${authA}\r\n\r\n`)
      const guardResp = (await readUntil(sGuard, () => false)).toString("utf8")
      assert.include(guardResp, "HTTP/1.1 403 Forbidden")
      assert.include(guardResp, "scro: destination is not a public address")

      // Upstream saw the capability token, never the forwarder secret; logs contain no secret.
      assert.isTrue(seenProxyAuths.every((a) => a.includes(Buffer.from(`usera-claude:${tokenA}`).toString("base64"))))
      const serializedLogs = JSON.stringify(logs)
      assert.notInclude(serializedLogs, tokenA)
      assert.notInclude(serializedLogs, secretA)
      assert.include(serializedLogs, "usera-claude")

      // 6. HTTP/1.0 closes immediately on first 407 (no keep-alive desync).
      const s10 = new Socket()
      await new Promise<void>((r) => s10.connect(fw.port, "127.0.0.1", () => r()))
      s10.write("CONNECT api.github.com:443 HTTP/1.0\r\nHost: api.github.com:443\r\n\r\n")
      const r10 = (await readUntil(s10, () => false)).toString("utf8")
      assert.include(r10, "407 Proxy Authentication Required")
      assert.include(r10, "Connection: close")

      // 7. CONNECT carrying a body (Content-Length: 5) rejected with 400 and closed.
      const sBody = new Socket()
      await new Promise<void>((r) => sBody.connect(fw.port, "127.0.0.1", () => r()))
      sBody.write("CONNECT api.github.com:443 HTTP/1.1\r\nHost: api.github.com:443\r\nContent-Length: 5\r\n\r\nhello")
      const rBody = (await readUntil(sBody, () => false)).toString("utf8")
      assert.include(rBody, "400 Bad Request")
      assert.include(rBody, "Connection: close")

      // 8. Duplicate Proxy-Authorization headers rejected with 407.
      const sDup = new Socket()
      await new Promise<void>((r) => sDup.connect(fw.port, "127.0.0.1", () => r()))
      sDup.write(
        `CONNECT api.github.com:443 HTTP/1.1\r\nHost: api.github.com:443\r\nProxy-Authorization: Basic ${authA}\r\nProxy-Authorization: Basic ${authA}\r\nConnection: close\r\n\r\n`,
      )
      const rDup = (await readUntil(sDup, () => false)).toString("utf8")
      assert.include(rDup, "407 Proxy Authentication Required")
      assert.include(rDup, "Connection: close")

      // 9. Chunked non-200 upstream response with keep-alive returns promptly without waiting for timeout.
      mode = "chunked"
      const sChunked = new Socket()
      await new Promise<void>((r) => sChunked.connect(fw.port, "127.0.0.1", () => r()))
      sChunked.write(`CONNECT api.github.com:443 HTTP/1.1\r\nHost: api.github.com:443\r\nProxy-Authorization: Basic ${authA}\r\n\r\n`)
      const rChunked = (await readUntil(sChunked, () => false)).toString("utf8")
      assert.include(rChunked, "HTTP/1.1 403 Forbidden")
      assert.include(rChunked, "scro: chunked upstream refusal")

      // 10. Abruptly closing/resetting a client socket immediately after sending a request does not crash the daemon.
      const sAbrupt = new Socket()
      await new Promise<void>((r) => sAbrupt.connect(fw.port, "127.0.0.1", () => r()))
      sAbrupt.write("CONNECT api.github.com:443 HTTP/1.1\r\nHost: api.github.com:443\r\n\r\n")
      sAbrupt.destroy()
      await new Promise((r) => setTimeout(r, 40))

      mode = "ok"
      const sAfterAbrupt = new Socket()
      await new Promise<void>((r) => sAfterAbrupt.connect(fw.port, "127.0.0.1", () => r()))
      sAfterAbrupt.write(`CONNECT api.github.com:443 HTTP/1.1\r\nHost: api.github.com:443\r\nProxy-Authorization: Basic ${authA}\r\n\r\n`)
      const afterOk = (await readUntil(sAfterAbrupt, (b) => b.includes("\r\n\r\n"))).toString("utf8")
      assert.include(afterOk, "HTTP/1.1 200 Connection Established")

      // 11. The session label that scro run --label adds to the username goes on to the proxy listener.
      const sLabel = new Socket()
      await new Promise<void>((r) => sLabel.connect(fw.port, "127.0.0.1", () => r()))
      const authLabel = Buffer.from(`usera-claude+ios-app:${secretA}`).toString("base64")
      sLabel.write(`CONNECT api.github.com:443 HTTP/1.1\r\nHost: api.github.com:443\r\nProxy-Authorization: Basic ${authLabel}\r\n\r\n`)
      assert.include((await readUntil(sLabel, (b) => b.includes("\r\n\r\n"))).toString("utf8"), "HTTP/1.1 200 Connection Established")
      assert.strictEqual(seenProxyAuths.at(-1), `Proxy-Authorization: Basic ${Buffer.from(`usera-claude+ios-app:${tokenA}`).toString("base64")}`)
      sLabel.destroy()
      sAfterAbrupt.destroy()

      // 11. One corrupt record in storeDir does not lock out valid agents.
      writeFileSync(join(storeDir, "corrupt-agent.json"), "{not-valid-json", { mode: 0o600 })
      await new Promise((r) => setTimeout(r, 300))
      const sStillValid = new Socket()
      await new Promise<void>((r) => sStillValid.connect(fw.port, "127.0.0.1", () => r()))
      sStillValid.write(`CONNECT api.github.com:443 HTTP/1.1\r\nHost: api.github.com:443\r\nProxy-Authorization: Basic ${authA}\r\n\r\n`)
      const stillValidOk = (await readUntil(sStillValid, (b) => b.includes("\r\n\r\n"))).toString("utf8")
      assert.include(stillValidOk, "HTTP/1.1 200 Connection Established")
      sStillValid.destroy()
    } finally {
      await fw.close()
      await new Promise<void>((r) => proxyServer.close(() => r()))
    }
  })

  it("separates unauthenticated and per-agent tunnel limits with 503 scro: refusals and times out idle tunnels", async () => {
    const ca = testProxyCA(["IP:127.0.0.1"])
    const leaf = ca.leaves[0]
    if (leaf === undefined) return assert.fail("no leaf")
    const proxyServer = createTlsServer({ key: leaf.key, cert: `${leaf.cert}${ca.pem}` }, (sock) => {
      sock.once("data", () => {
        sock.write("HTTP/1.1 200 Connection Established\r\n\r\n")
      })
    })
    const proxyPort = await new Promise<number>((resolve, reject) => {
      proxyServer.once("error", reject)
      proxyServer.listen(0, "127.0.0.1", () => {
        const addr = proxyServer.address()
        resolve(typeof addr === "object" && addr !== null ? addr.port : 0)
      })
    })

    const storeDir = mkdtempSync(join(tmpdir(), "scro-fw-cap-"))
    const secretA = newForwarderSecret()
    writeFileSync(
      join(storeDir, "box-a.json"),
      JSON.stringify({
        agent_id: "box-a",
        proxy_host: "127.0.0.1",
        proxy_port: proxyPort,
        token: tokenA,
        ca_pem: ca.pem,
        secret_sha256: hashForwarderSecret(secretA),
        user: userInfo().username,
      }),
      { mode: 0o600 },
    )
    const fw = await startForwarderServer({
      port: 0,
      storeDir,
      maxUnauthenticated: 1,
      maxTunnelsPerAgent: 1,
      tunnelIdleTimeoutMillis: 120,
      ipv4Only: true,
    })

    try {
      // Unauthenticated cap: 1st pending socket holds the single unauth slot; 2nd evicts the oldest idle socket with a 503.
      const pending = new Socket()
      pending.on("error", () => undefined)
      let pendingAnswer = ""
      pending.on("data", (c: Buffer) => {
        pendingAnswer += c.toString("utf8")
      })
      await new Promise<void>((r) => pending.connect(fw.port, "127.0.0.1", () => r()))
      await new Promise((r) => setTimeout(r, 20))
      const pendingEvicted = new Promise<boolean>((resolve) => {
        const t = setTimeout(() => resolve(false), 1_000)
        pending.once("close", () => {
          clearTimeout(t)
          resolve(true)
        })
      })
      const auth = Buffer.from(`box-a:${secretA}`).toString("base64")
      const tun1 = new Socket()
      await new Promise<void>((r) => tun1.connect(fw.port, "127.0.0.1", () => r()))
      tun1.write(`CONNECT api.github.com:443 HTTP/1.1\r\nHost: api.github.com:443\r\nProxy-Authorization: Basic ${auth}\r\n\r\n`)
      const tun1Head = (await readUntil(tun1, (b) => b.includes("\r\n\r\n"))).toString("utf8")
      assert.include(tun1Head, "200 Connection Established")
      assert.isTrue(await pendingEvicted)
      assert.include(pendingAnswer, "503 Service Unavailable")
      assert.include(pendingAnswer, "scro: the token forwarder has too many connections waiting to send a request; retry")

      // Per-agent tunnel cap: 1st tunnel is open (releasing unauth slot); 2nd for same agent gets 503 scro:.

      const tun2 = new Socket()
      await new Promise<void>((r) => tun2.connect(fw.port, "127.0.0.1", () => r()))
      tun2.write(`CONNECT api.github.com:443 HTTP/1.1\r\nHost: api.github.com:443\r\nProxy-Authorization: Basic ${auth}\r\n\r\n`)
      const tun2Resp = (await readUntil(tun2, () => false)).toString("utf8")
      assert.include(tun2Resp, "503 Service Unavailable")
      assert.include(tun2Resp, "scro: token forwarder tunnel limit reached for box-a")

      // Idle timeout closes tun1 automatically after ~120ms.
      const closed = await new Promise<boolean>((resolve) => {
        const t = setTimeout(() => resolve(false), 1_000)
        tun1.once("close", () => {
          clearTimeout(t)
          resolve(true)
        })
      })
      assert.isTrue(closed)
    } finally {
      await fw.close()
      await new Promise<void>((r) => proxyServer.close(() => r()))
    }
  })

  it("handles 40+ concurrent CONNECT bursts, evicts oldest idle unauthenticated sockets, destroys held error sockets, and closes promptly with open tunnels", async () => {
    const ca = testProxyCA(["IP:127.0.0.1"])
    const leaf = ca.leaves[0]
    if (leaf === undefined) return assert.fail("no leaf")

    const proxyServer = createTlsServer({ key: leaf.key, cert: `${leaf.cert}${ca.pem}` }, (sock) => {
      let buf = Buffer.alloc(0)
      const onData = (chunk: Buffer) => {
        buf = Buffer.concat([buf, chunk])
        const end = buf.indexOf("\r\n\r\n")
        if (end < 0) return
        sock.removeListener("data", onData)
        sock.write("HTTP/1.1 200 Connection Established\r\n\r\n")
      }
      sock.on("data", onData)
      sock.on("error", () => sock.destroy())
    })
    await new Promise<void>((r) => proxyServer.listen(0, "127.0.0.1", () => r()))
    const pAddr = proxyServer.address()
    if (pAddr === null || typeof pAddr === "string") return assert.fail("no addr")

    const storeDir = mkdtempSync(join(tmpdir(), "scro-fw-burst-"))
    const secret = newForwarderSecret()
    await Effect.runPromise(
      writeJsonAtomically(
        agentRecordPath(storeDir, "box-burst"),
        {
          agent_id: "box-burst",
          proxy_host: "127.0.0.1",
          proxy_port: pAddr.port,
          token: tokenA,
          ca_pem: ca.pem,
          secret_sha256: hashForwarderSecret(secret),
          user: userInfo().username,
        },
        0o600,
      ),
    )

    const auth = Buffer.from(`box-burst:${secret}`).toString("base64")

    // 1. Burst of 40 simultaneous CONNECTs under default maxUnauthenticated (256): all 40 succeed, zero 503s.
    const burstFw = await startForwarderServer({
      port: 0,
      storeDir,
      ipv4Only: true,
      closeLingerMillis: 60,
    })
    try {
      const burstSockets: Array<Socket> = []
      const heads = await Promise.all(
        Array.from({ length: 40 }, async () => {
          const s = new Socket()
          burstSockets.push(s)
          await new Promise<void>((r) => s.connect(burstFw.port, "127.0.0.1", () => r()))
          s.write(`CONNECT api.github.com:443 HTTP/1.1\r\nHost: api.github.com:443\r\nProxy-Authorization: Basic ${auth}\r\n\r\n`)
          return (await readUntil(s, (b) => b.includes("\r\n\r\n"))).toString("utf8")
        }),
      )
      for (const h of heads) assert.include(h, "200 Connection Established")

      // 2. A client that reads its 405 and holds its side open: the server closes its own side after closeLingerMillis.
      const held = new Socket({ allowHalfOpen: true })
      held.on("error", () => undefined)
      await new Promise<void>((r) => held.connect(burstFw.port, "127.0.0.1", () => r()))
      held.write("GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
      const errResp = (await readUntil(held, (b) => b.includes("405 Method Not Allowed"))).toString("utf8")
      assert.include(errResp, "405 Method Not Allowed")
      await new Promise((r) => setTimeout(r, 150))
      // Once the server's socket is gone, the next write from the held side is reset by the kernel.
      const heldClosed = new Promise<boolean>((resolve) => {
        const t = setTimeout(() => resolve(false), 1_000)
        held.once("close", () => {
          clearTimeout(t)
          resolve(true)
        })
      })
      held.write("x")
      setTimeout(() => {
        if (!held.destroyed) held.write("x")
      }, 50)
      assert.isTrue(await heldClosed)

      // 3. close() completes promptly while all 40 tunnels are still open!
      const closeStart = Date.now()
      await burstFw.close()
      assert.isBelow(Date.now() - closeStart, 1_000)
      for (const s of burstSockets) s.destroy()
    } finally {
      await burstFw.close()
    }

    // 4. Unauthenticated idle flood (4 idle sockets against maxUnauthenticated=4) is evicted by a valid CONNECT.
    const floodFw = await startForwarderServer({
      port: 0,
      storeDir,
      ipv4Only: true,
      maxUnauthenticated: 4,
      closeLingerMillis: 60,
    })
    const idleSockets: Array<Socket> = []
    try {
      for (let i = 0; i < 4; i++) {
        const s = new Socket()
        s.on("error", () => undefined)
        await new Promise<void>((r) => s.connect(floodFw.port, "127.0.0.1", () => r()))
        idleSockets.push(s)
      }
      let oldestAnswer = ""
      idleSockets[0]?.on("data", (c: Buffer) => {
        oldestAnswer += c.toString("utf8")
      })
      const oldestClosed = new Promise<boolean>((resolve) => {
        const t = setTimeout(() => resolve(false), 1_000)
        idleSockets[0]?.once("close", () => {
          clearTimeout(t)
          resolve(true)
        })
      })
      const legit = new Socket()
      await new Promise<void>((r) => legit.connect(floodFw.port, "127.0.0.1", () => r()))
      legit.write(`CONNECT api.github.com:443 HTTP/1.1\r\nHost: api.github.com:443\r\nProxy-Authorization: Basic ${auth}\r\n\r\n`)
      const head = (await readUntil(legit, (b) => b.includes("\r\n\r\n"))).toString("utf8")
      assert.include(head, "200 Connection Established")
      assert.isTrue(await oldestClosed)
      assert.include(oldestAnswer, "503 Service Unavailable")
      legit.destroy()
    } finally {
      for (const s of idleSockets) s.destroy()
      await floodFw.close()
      await new Promise<void>((r) => proxyServer.close(() => r()))
    }
  })
})

describe("binary ownership check and sudo rights parser", () => {
  it("refuses writable parent directories, non-root owners, multi-hop non-root symlinks, non-regular files; accepts Linux 0777 root symlinks and root-owned 0755 chain", async () => {
    const ok = await checkRootOwnedPath("/opt/scro/scro", {
      lstat: async () => ({ uid: 0, mode: 0o755, isSymbolicLink: false, isDirectory: true, isFile: true }),
    })
    assert.strictEqual(ok, undefined)

    // Linux root-owned symlink reports mode 0777 and must be allowed when target is root-owned 0755.
    const linuxSymlinkOk = await checkRootOwnedPath("/opt/scro/scro", {
      lstat: async (p) =>
        p === "/opt"
          ? { uid: 0, mode: 0o777, isSymbolicLink: true }
          : { uid: 0, mode: 0o755, isSymbolicLink: false, isDirectory: p !== "/var/opt/scro/scro", isFile: p === "/var/opt/scro/scro" },
      readlink: async (p) => (p === "/opt" ? "var/opt" : ""),
    })
    assert.strictEqual(linuxSymlinkOk, undefined)

    // Multi-hop symlink A -> /tmp/mid -> /opt/real/scro: catches intermediate symlink in non-root/writable /tmp!
    const multiHopBad = await checkRootOwnedPath("/opt/a", {
      lstat: async (p) => {
        if (p === "/opt/a") return { uid: 0, mode: 0o777, isSymbolicLink: true }
        if (p === "/tmp") return { uid: 0, mode: 0o1777, isSymbolicLink: false, isDirectory: true }
        if (p === "/tmp/mid") return { uid: 0, mode: 0o777, isSymbolicLink: true }
        return { uid: 0, mode: 0o755, isSymbolicLink: false, isDirectory: p !== "/opt/real/scro", isFile: p === "/opt/real/scro" }
      },
      readlink: async (p) => (p === "/opt/a" ? "/tmp/mid" : "/opt/real/scro"),
    })
    assert.include(multiHopBad ?? "", "/tmp is writable by group or others")

    const writableParent = await checkRootOwnedPath("/usr/local/bin/scro", {
      lstat: async (p) => ({ uid: 0, mode: p === "/usr/local" ? 0o775 : 0o755, isSymbolicLink: false, isDirectory: p !== "/usr/local/bin/scro", isFile: p === "/usr/local/bin/scro" }),
    })
    assert.include(writableParent ?? "", "/usr/local is writable by group or others")

    const nonRootOwner = await checkRootOwnedPath("/usr/local/bin/scro", {
      lstat: async (p) => ({ uid: p === "/usr/local/bin" ? 501 : 0, mode: 0o755, isSymbolicLink: false, isDirectory: p !== "/usr/local/bin/scro", isFile: p === "/usr/local/bin/scro" }),
    })
    assert.include(nonRootOwner ?? "", "/usr/local/bin is owned by uid 501, not root")

    // Symlink resolving directly to `/` must fail requireRegularFile.
    const symlinkToRoot = await checkRootOwnedPath("/opt/to-root", {
      lstat: async (p) =>
        p === "/opt/to-root"
          ? { uid: 0, mode: 0o777, isSymbolicLink: true }
          : { uid: 0, mode: 0o755, isSymbolicLink: false, isDirectory: true, isFile: false },
      readlink: async () => "/",
    })
    assert.include(symlinkToRoot ?? "", "/ is not a regular file")

    // Step-by-step `..` after a symlink inspects the symlink's actual parent (/tmp), not lexical /opt.
    const dotDotAfterSymlink = await checkRootOwnedPath("/opt/link/../scro", {
      lstat: async (p) => {
        if (p === "/opt/link") return { uid: 0, mode: 0o777, isSymbolicLink: true }
        if (p === "/tmp") return { uid: 0, mode: 0o1777, isSymbolicLink: false, isDirectory: true }
        if (p === "/tmp/sub") return { uid: 0, mode: 0o755, isSymbolicLink: false, isDirectory: true }
        return { uid: 0, mode: 0o755, isSymbolicLink: false, isDirectory: p !== "/tmp/scro", isFile: p === "/tmp/scro" }
      },
      readlink: async () => "/tmp/sub",
    })
    assert.include(dotDotAfterSymlink ?? "", "/tmp is writable by group or others")

    // Source binary safety check against targetUser (including supplementary GIDs).
    const srcOwnedByTarget = await checkSourceBinarySafe("/Users/agent/.bun/bin/scro", { uid: 501, gid: 20 }, {
      lstat: async (p) => ({ uid: p.startsWith("/Users/agent") ? 501 : 0, gid: 20, mode: 0o755, isSymbolicLink: false, isDirectory: p !== "/Users/agent/.bun/bin/scro", isFile: p === "/Users/agent/.bun/bin/scro" }),
    })
    assert.include(srcOwnedByTarget ?? "", "owned by uid 501")

    const srcSuppGroupWritable = await checkSourceBinarySafe(
      "/opt/homebrew/bin/scro",
      { uid: 502, gid: 20, gids: [20, 80] },
      {
        lstat: async (p) => ({
          uid: p.startsWith("/opt/homebrew") ? 501 : 0,
          gid: p.startsWith("/opt/homebrew") ? 80 : 0,
          mode: p === "/opt/homebrew/bin/scro" ? 0o775 : 0o755,
          isSymbolicLink: false,
          isDirectory: p !== "/opt/homebrew/bin/scro",
          isFile: p === "/opt/homebrew/bin/scro",
        }),
      },
    )
    assert.include(srcSuppGroupWritable ?? "", "writable by group 80")

    const srcSafeOtherAdmin = await checkSourceBinarySafe("/opt/homebrew/bin/scro", { uid: 502, gid: 20, gids: [20] }, {
      lstat: async (p) => ({ uid: p.startsWith("/opt/homebrew") ? 501 : 0, gid: 80, mode: 0o755, isSymbolicLink: false, isDirectory: p !== "/opt/homebrew/bin/scro", isFile: p === "/opt/homebrew/bin/scro" }),
    })
    assert.strictEqual(srcSafeOtherAdmin, undefined)
  })

  it("classifies sudo -l -U output into nopasswd (including !authenticate), password, none, and unknown (fail closed)", () => {
    assert.strictEqual(
      parseSudoRights({ code: 0, stdout: "User agent may run the following commands:\n    (ALL) NOPASSWD: ALL\n", stderr: "" }),
      "nopasswd",
    )
    assert.strictEqual(
      parseSudoRights({
        code: 0,
        stdout: "Matching Defaults entries for agent:\n    !authenticate\nUser agent may run the following commands:\n    (ALL : ALL) ALL\n",
        stderr: "",
      }),
      "nopasswd",
    )
    assert.strictEqual(
      parseSudoRights({ code: 0, stdout: "User agent may run the following commands on host:\n    (ALL) ALL\n", stderr: "" }),
      "password",
    )
    assert.strictEqual(
      parseSudoRights({ code: 1, stdout: "", stderr: "User agent is not allowed to run sudo on box1.\n" }),
      "none",
    )
    assert.strictEqual(
      parseSudoRights({ code: 1, stdout: "", stderr: "Utilisateur agent n'est pas autorise\n" }),
      "unknown",
    )
    assert.strictEqual(parseSudoRights({ code: 127, stdout: "", stderr: "spawn sudo ENOENT" }), "unknown")
  })

  it("validates CONNECT targets, rejects duplicate Proxy-Authorization, protects agentRecordPath and config machine name, and hardens service templates", async () => {
    assert.isTrue(isValidConnectTarget("api.github.com:443"))
    assert.isTrue(isValidConnectTarget("127.0.0.1:8443"))
    assert.isTrue(isValidConnectTarget("[::1]:443"))
    assert.isFalse(isValidConnectTarget("api.github.com:0"))
    assert.isFalse(isValidConnectTarget("api.github.com:70000"))
    assert.isFalse(isValidConnectTarget("api.github.com:00443"))
    assert.isFalse(isValidConnectTarget("[[[::443"))

    const b64 = Buffer.from("agent:scrofw_abc").toString("base64")
    assert.isDefined(parseProxyBasicAuth([`Proxy-Authorization: Basic ${b64}`]))
    assert.strictEqual(
      parseProxyBasicAuth([`Proxy-Authorization: Basic ${b64}`, `Proxy-Authorization: Basic ${b64}`]),
      undefined,
    )

    // Agent named "config" does not collide with _config.json, and traversal is refused.
    assert.notStrictEqual(agentRecordPath("/var/lib/scro/tokens", "config"), forwarderConfigPath("/var/lib/scro/tokens"))
    assert.throws(() => agentRecordPath("/var/lib/scro/tokens", "../status"))

    const plist = renderForwarderLaunchDaemon({
      user: "_scro",
      group: "_scro",
      binaryPath: "/Library/Application Support/scro/scro",
      port: 47200,
    })
    assert.include(plist, "<key>UserName</key>\n  <string>_scro</string>")
    assert.include(plist, "<key>GroupName</key>\n  <string>_scro</string>")
    assert.include(plist, "<key>SCRO_SOCKET_ACTIVATED</key>\n    <string>1</string>")
    assert.include(plist, "<key>ThrottleInterval</key>\n  <integer>1</integer>")
    assert.include(plist, "<key>Sockets</key>")
    assert.include(plist, "<string>47200</string>")
    assert.include(plist, "<key>Core</key>\n    <integer>0</integer>")
    assert.include(plist, "<key>NumberOfFiles</key>\n    <integer>4096</integer>")

    const sockUnit = renderForwarderSystemdSocket({ port: 47200 })
    assert.include(sockUnit, "ListenStream=127.0.0.1:47200")
    assert.include(sockUnit, "ListenStream=[::1]:47200")
    assert.include(sockUnit, "ReusePort=no")
    assert.include(sockUnit, "Before=systemd-user-sessions.service")
    assert.include(sockUnit, "WantedBy=sockets.target")

    const unit = renderForwarderSystemdUnit({
      user: "scro",
      group: "scro",
      binaryPath: "/opt/scro/scro",
      storeDir: "/var/lib/scro/tokens",
    })
    assert.include(unit, "Requires=scro-forwarder.socket")
    assert.include(unit, "After=network.target scro-forwarder.socket")
    assert.include(unit, "Environment=SCRO_SOCKET_ACTIVATED=1")
    assert.include(unit, "Type=notify")
    assert.include(unit, "User=scro")
    assert.include(unit, "Group=scro")
    assert.include(unit, "UMask=0077")
    assert.include(unit, "ProtectSystem=strict")
    assert.include(unit, "ReadOnlyPaths=/var/lib/scro/tokens")
    assert.include(unit, "ProtectHome=yes")
    assert.include(unit, "PrivateTmp=yes")
    assert.include(unit, "CapabilityBoundingSet=")
    assert.include(unit, "Before=systemd-user-sessions.service")
    assert.include(unit, "WantedBy=multi-user.target")
    assert.include(unit, "LimitCORE=0")
    assert.include(unit, "SuccessExitStatus=130 143")

    // Socket-activation env parsing and fail-closed refusal when SCRO_SOCKET_ACTIVATED=1 receives no fds.
    assert.deepStrictEqual(systemdActivatedFds({ LISTEN_PID: "42", LISTEN_FDS: "2" }, 42), [3, 4])
    assert.isUndefined(systemdActivatedFds({ LISTEN_PID: "41", LISTEN_FDS: "2" }, 42))
    assert.isUndefined(systemdActivatedFds({ LISTEN_PID: "42", LISTEN_FDS: "0" }, 42))
    assert.deepStrictEqual(
      await resolveActivatedFds({ platform: "linux", pid: 42, env: { [socketActivatedEnv]: "1", LISTEN_PID: "42", LISTEN_FDS: "2" } }),
      [3, 4],
    )
    assert.deepStrictEqual(
      await resolveActivatedFds({ platform: "darwin", env: { [socketActivatedEnv]: "1" }, launchd: async () => [4, 5] }),
      [4, 5],
    )
    const linuxRefused = await resolveActivatedFds({ platform: "linux", pid: 42, env: { [socketActivatedEnv]: "1" } }).then(
      () => undefined,
      (e: unknown) => (e instanceof Error ? e.message : String(e)),
    )
    assert.include(linuxRefused ?? "", "refusing to bind the port directly")
    const darwinRefused = await resolveActivatedFds({
      platform: "darwin",
      env: { [socketActivatedEnv]: "1" },
      launchd: async () => undefined,
    }).then(
      () => undefined,
      (e: unknown) => (e instanceof Error ? e.message : String(e)),
    )
    assert.include(darwinRefused ?? "", "refusing to bind the port directly")
    assert.isUndefined(await resolveActivatedFds({ platform: "linux", pid: 42, env: {} }))
  })

  it("refuses symlinks in user-home helper and strips arbitrary non-setup lines on rotate-env", async () => {
    const home = mkdtempSync(join(tmpdir(), "scro-fw-uh-"))
    const outside = mkdtempSync(join(tmpdir(), "scro-fw-out-"))
    mkdirSync(join(home, ".config"), { recursive: true, mode: 0o700 })
    symlinkSync(outside, join(home, ".config", "scro"))

    const badDir = await executeUserHomeOp({ op: "write-ca-certs", home, caPem: "dummy" })
    assert.isFalse(badDir.ok)
    if (!badDir.ok) assert.include(badDir.error, "symlink")

    const home2 = mkdtempSync(join(tmpdir(), "scro-fw-uh2-"))
    const scroDir2 = join(home2, ".config", "scro")
    mkdirSync(scroDir2, { recursive: true, mode: 0o700 })
    const secretFile = join(outside, "shadow")
    writeFileSync(secretFile, "root:$6$secret:19000:0:99999:7:::\n")
    symlinkSync(secretFile, join(scroDir2, "env"))

    const badEnv = await executeUserHomeOp({
      op: "rotate-env",
      home: home2,
      agent: "box1-claude",
      envPath: join(scroDir2, "env"),
      forwarderLine: "export HTTPS_PROXY=http://box1-claude:scrofw_new@localhost:47200",
    })
    assert.isFalse(badEnv.ok)
    if (!badEnv.ok) assert.include(badEnv.error, "symlink")

    // buildRotatedEnvBody strips non-setup lines and all duplicate HTTPS_PROXY lines.
    const rotated = buildRotatedEnvBody(
      [
        "export HTTPS_PROXY=http://box1-claude:scrofw_old@localhost:47200",
        "export HTTPS_PROXY=https://box1-claude:scro_leaked@vault.example:8080",
        "root:$6$secret:19000:0:99999:7:::",
        "export GH_TOKEN=scro-github-main",
      ].join("\n"),
      "export HTTPS_PROXY=http://box1-claude:scrofw_new@localhost:47200",
    )
    assert.include(rotated, "export HTTPS_PROXY=http://box1-claude:scrofw_new@localhost:47200")
    assert.include(rotated, "export GH_TOKEN=scro-github-main")
    assert.notInclude(rotated, "scro_leaked")
    assert.notInclude(rotated, "scrofw_old")
    assert.notInclude(rotated, "$6$secret")

    // Each rotation keeps one copy of the git credential lines, right after the forwarder line.
    const forwarderLine = "export HTTPS_PROXY=http://box1-claude:scrofw_new@localhost:47200"
    const thrice = [1, 2, 3].reduce((text) => buildRotatedEnvBody(text, forwarderLine), rotated)
    assert.deepStrictEqual(thrice.split("\n").slice(0, 3), [forwarderLine, ...gitCredentialLines])
    for (const line of gitCredentialLines) assert.strictEqual(thrice.split("\n").filter((l) => l === line).length, 1)
    assert.include(thrice, "export GH_TOKEN=scro-github-main")
  })

  it("accepts the released rotate-env request and enforces a supplied preflight path", async () => {
    const home = mkdtempSync(join(tmpdir(), "scro-fw-shape-"))
    try {
      const agent = "fixture-agent"
      const dir = join(home, ".config", "scro")
      const envPath = join(dir, `env.${agent}`)
      mkdirSync(dir, { recursive: true, mode: 0o700 })
      const oldEnv = `export HTTPS_PROXY=${formatForwarderUrl(agent, newForwarderSecret(), 47200)}\n`
      writeFileSync(envPath, oldEnv, { mode: 0o600 })
      const request = {
        op: "rotate-env",
        home,
        agent,
        forwarderLine: `export HTTPS_PROXY=${formatForwarderUrl(agent, newForwarderSecret(), 47200)}`,
      }
      const decode = Schema.decodeUnknownSync(UserHomeRequestSchema)
      const inspected = await executeUserHomeOp(decode({ op: "preflight-rotation-env", home, agent }))
      assert.deepEqual(inspected, {
        ok: true,
        envPath,
        envDigest: hashForwarderSecret(oldEnv),
        forwarderUrlDigest: hashForwarderSecret(proxyUrlOf(oldEnv) ?? ""),
        matchesForwarderUrl: false,
      })
      const changed = await executeUserHomeOp(decode({ ...request, envPath: join(dir, "env") }))
      assert.isFalse(changed.ok)
      if (!changed.ok) assert.include(changed.error, "changed after verification")
      assert.strictEqual(readFileSync(envPath, "utf8"), oldEnv)

      const legacy = decode(request)
      const result = await executeUserHomeOp(legacy)
      assert.deepEqual(result, { ok: true, envPath })
      assert.isTrue(readFileSync(envPath, "utf8").startsWith(request.forwarderLine + "\n"))

      const target = join(home, "outside")
      writeFileSync(target, oldEnv, { mode: 0o600 })
      rmSync(envPath)
      symlinkSync(target, envPath)
      const refused = await executeUserHomeOp(legacy)
      assert.isFalse(refused.ok)
      if (!refused.ok) assert.include(refused.error, "without a symlink")
      assert.strictEqual(readFileSync(target, "utf8"), oldEnv)
    } finally {
      rmSync(home, { recursive: true, force: true })
    }
  })

  it("distinguishes a helper write refusal from a missing reply", async () => {
    const home = mkdtempSync(join(tmpdir(), "scro-fw-reply-"))
    try {
      const helper = join(home, "helper")
      const request: UserHomeRequest = { op: "preflight-rotation-env", home, agent: "fixture-agent" }
      const run = runUserHomeHelperProcess(helper, { uid: 501, gid: 20, home }, request)
      writeFileSync(helper, "#!/bin/sh\ncat >/dev/null\nprintf '%s\\n' '{\"ok\":false,\"error\":\"fixture refused\"}'\nexit 1\n", { mode: 0o700 })
      assert.deepEqual(await Effect.runPromise(Effect.flip(run)), { outcome: "refused", message: "fixture refused" })
      writeFileSync(helper, "#!/bin/sh\ncat >/dev/null\nexit 1\n", { mode: 0o700 })
      assert.deepEqual(await Effect.runPromise(Effect.flip(run)), { outcome: "unconfirmed", message: "user-home helper exited 1" })
    } finally {
      rmSync(home, { recursive: true, force: true })
    }
  })
})

describe("scro setup forwarder and scro doctor forwarder checks", () => {
  const makeTestForwarderSystem = (options: {
    readonly platform?: "darwin" | "linux"
    readonly uid?: number
    readonly isCompiledBinary?: boolean
    readonly rootPathErr?: string
    readonly protectedStoreErr?: string
    readonly onListPrivateRecords?: () => void
    readonly sourceBinaryErr?: string
    readonly serviceRunning?: boolean
    readonly binaryChanges?: boolean
    readonly sudoOut?: { readonly code: number; readonly stdout: string; readonly stderr: string }
    readonly users?: Readonly<Record<string, OsUserInfo>>
    readonly servedLines?: ReadonlyArray<string>
    readonly writeUserEnv?: typeof writeEnvFile
    readonly writeStoreJson?: typeof writeJsonAtomically
    readonly runUserHomeOverride?: (user: OsUserInfo, req: UserHomeRequest) => Effect.Effect<import("./user-home").UserHomeSuccess, UserHomeFailure> | undefined
    readonly loseRotateReply?: boolean
    readonly releasedUserHome?: boolean
    /** How the forwarder's start ends (default: it starts). */
    readonly start?: StartWait
    /** The service manager shows the forwarder running only once its start was waited for, as launchd may. */
    readonly runsOnlyOnceStarted?: boolean
    readonly enrollFetch?: EnrollFetch | undefined
    readonly sudoUser?: string
    /** System config files by path; any other is missing. */
    readonly systemFiles?: Readonly<Record<string, string>>
    /** What the proxy listener says of an old machine token (default: nothing). */
    readonly tokenStatus?: (proxyUrl: URL) => MachineTokenStatus
  }) => {
    const root = mkdtempSync(join(tmpdir(), "scro-fw-sys-"))
    const paths = {
      user: options.platform === "linux" ? "scro" : "_scro",
      baseDir: join(root, "base"),
      storeDir: join(root, "base", "tokens"),
      binaryPath: join(root, "bin", "scro"),
      statusPath: join(root, "base", "status.json"),
      servicePath: join(root, "service", options.platform === "linux" ? "scro-forwarder.service" : "dev.scro.forwarder.plist"),
      ...(options.platform === "linux" ? {} : { logPath: join(root, "logs", "forwarder.log") }),
    }
    const calls: Array<ReadonlyArray<string>> = []
    const starts: Array<StartWait> = []
    const users = new Map<string, OsUserInfo>(Object.entries(options.users ?? {}))
    /** What a command answers in place of doing its work, by its words. */
    const faults = new Map<string, CommandResult>()
    let running = options.serviceRunning ?? false
    const layer = Layer.succeed(
      ForwarderSystem,
      ForwarderSystem.of({
        platform: options.platform ?? "darwin",
        paths,
        uid: () => options.uid ?? 0,
        execPath: () => join(root, "src-scro"),
        isCompiledBinary: () => options.isCompiledBinary ?? true,
        run: (argv) => {
          calls.push(argv)
          const fault = faults.get(argv.join(" "))
          if (fault !== undefined) return Effect.succeed(fault)
          if (argv[0] === "sudo") {
            return Effect.succeed(
              options.sudoOut ?? { code: 1, stdout: "", stderr: "User is not allowed to run sudo" },
            )
          }
          if (argv[0] === "dscl" && argv[1] === "." && argv[2] === "-list" && argv[3] === "/Users" && argv[4] === "UniqueID") {
            return Effect.succeed({ code: 0, stdout: "_foo 450\n_bar 451\n", stderr: "" })
          }
          if (argv[0] === "sysadminctl" && argv[1] === "-addUser") {
            const uidIdx = argv.indexOf("-UID")
            const parsedUid = uidIdx >= 0 ? Number(argv[uidIdx + 1]) : 499
            const uid = Number.isInteger(parsedUid) ? parsedUid : 499
            users.set("_scro", { name: "_scro", group: "_scro", uid, gid: uid, shell: "/usr/bin/false", home: "/var/empty" })
          }
          if (argv[0] === "useradd") {
            users.set("scro", { name: "scro", group: "scro", uid: 499, gid: 499, shell: "/usr/sbin/nologin", home: "/nonexistent" })
          }
          if (argv[0] === "userdel" || (argv[0] === "dscl" && argv[2] === "-delete")) {
            users.delete(paths.user)
          }
          if (argv[0] === "launchctl" && argv[1] === "bootout") {
            running = false
          }
          if (argv[0] === "launchctl" && argv[1] === "print") {
            return Effect.succeed(running ? { code: 0, stdout: "state = running\n", stderr: "" } : { code: 113, stdout: "", stderr: "Could not find service" })
          }
          if ((argv[0] === "launchctl" && (argv[1] === "bootstrap" || argv[1] === "kickstart")) || (argv[0] === "systemctl" && (argv[1] === "start" || argv[1] === "restart"))) {
            running = options.runsOnlyOnceStarted !== true
          }
          if (argv[0] === "systemctl" && argv[1] === "disable") {
            running = false
          }
          return Effect.succeed({ code: 0, stdout: "", stderr: "" })
        },
        lookupUser: (name) => Effect.succeed(users.get(name)),
        checkRootPath: () => Effect.succeed(options.rootPathErr),
        checkProtectedStore: () => {
          if (options.protectedStoreErr !== undefined) return Effect.succeed(options.protectedStoreErr)
          const realOwner = {
            uid: typeof process.getuid === "function" ? process.getuid() : 0,
            gid: typeof process.getgid === "function" ? process.getgid() : 0,
          }
          return Effect.promise(() => checkStoreDirEntry(paths.storeDir, realOwner))
        },
        listPrivateRecords: () => {
          options.onListPrivateRecords?.()
          const realOwner = {
            uid: typeof process.getuid === "function" ? process.getuid() : 0,
            gid: typeof process.getgid === "function" ? process.getgid() : 0,
          }
          return listPrivateAgentRecords(paths.storeDir, realOwner)
        },
        checkSourceBinary: () => Effect.succeed(options.sourceBinaryErr),
        ensureRootDir: (dirPath) =>
          Effect.tryPromise({
            try: async () => {
              mkdirSync(dirPath, { recursive: true })
            },
            catch: (e) => String(e),
          }),
        copyBinary: (_src, dest) =>
          Effect.tryPromise({
            try: async () => {
              const existed = existsSync(dest)
              mkdirSync(join(root, "bin"), { recursive: true })
              writeFileSync(dest, "#!/bin/sh\n", { mode: 0o755 })
              return options.binaryChanges ?? !existed
            },
            catch: (e) => String(e),
          }),
        writeStoreJson: (path, value, mode) => (options.writeStoreJson ?? writeJsonAtomically)(path, value, mode),
        writeRootFile: (path, content, mode) => writeTextAtomically(path, content, mode),
        runUserHome: (user, req) => Effect.gen(function* () {
          const override = options.runUserHomeOverride?.(user, req)
          if (override !== undefined) return yield* override
          if ((req.op === "preflight-rotation-env" || req.op === "inspect-home-endpoints") && options.releasedUserHome === true) {
            return yield* Effect.fail<UserHomeFailure>({ outcome: "refused", message: "invalid user-home request payload" })
          }
          const response = yield* Effect.promise(() => executeUserHomeOp(req, options.writeUserEnv))
          if (req.op === "rotate-env" && options.loseRotateReply === true) {
            return yield* Effect.fail<UserHomeFailure>({ outcome: "unconfirmed", message: "fixture lost helper reply" })
          }
          if (response.ok) return response
          return yield* Effect.fail<UserHomeFailure>({
            outcome: "refused",
            message: response.error,
            ...(response.code === undefined ? {} : { code: response.code }),
          })
        }),
        chown: () => Effect.succeed(undefined),
        chmod: () => Effect.succeed(undefined),
        isServiceRunning: () => Effect.succeed(options.serviceRunning ?? running),
        waitForStart: () =>
          Effect.sync(() => {
            const start = options.start ?? { started: true }
            starts.push(start)
            if (options.runsOnlyOnceStarted === true) running = start.started
            return start
          }),
        fetchSetupLines: () => Effect.succeed(options.servedLines),
        sudoUser: () => options.sudoUser,
        readSystemFile: (path) => Effect.succeed(options.systemFiles?.[path]),
        tokenStatus: (proxyUrl) => Effect.succeed(options.tokenStatus?.(proxyUrl) ?? "unknown"),
        ...(options.enrollFetch === undefined ? {} : { enrollFetch: options.enrollFetch }),
      }),
    )
    return { root, paths, calls, starts, users, faults, layer }
  }

  /** Runs a setup with a pasted setup line for the OS user `agent`, on a machine that answers as `options` says. */
  const pasteSetup = (
    options: Parameters<typeof makeTestForwarderSystem>[0] & {
      readonly groups?: ReadonlyArray<string>
      readonly faults?: Readonly<Record<string, string>>
      /** The machine token the env file holds before setup. */
      readonly oldToken?: string
      /** The old token's proxy, when it is not the new one's. */
      readonly oldProxy?: string
      readonly json?: boolean
    },
  ) =>
    Effect.gen(function* () {
      const ca = testProxyCA(["IP:127.0.0.1"])
      const leaf = ca.leaves[0]
      if (leaf === undefined) return assert.fail("no leaf")
      const listener = yield* serveProxyTLS(leaf, ca.pem)
      const home = mkdtempSync(join(tmpdir(), "scro-fw-weak-"))
      const asked: Array<string> = []
      const sys = makeTestForwarderSystem({
        users: { agent: { name: "agent", group: "staff", uid: 1001, gid: 1001, groups: options.groups ?? ["staff"], home } },
        ...options,
        tokenStatus: (url) => {
          asked.push(url.password)
          return options.tokenStatus?.(url) ?? "unknown"
        },
      })
      yield* Effect.addFinalizer(() =>
        Effect.sync(() => {
          for (const dir of [home, sys.root]) rmSync(dir, { recursive: true, force: true })
        }),
      )
      for (const [command, stdout] of Object.entries(options.faults ?? {})) sys.faults.set(command, { code: 0, stdout, stderr: "" })
      if (options.oldToken !== undefined) {
        mkdirSync(join(home, ".config", "scro"), { recursive: true, mode: 0o700 })
        const proxy = options.oldProxy ?? `127.0.0.1:${listener.port}`
        writeFileSync(join(home, ".config", "scro", "env"), `export HTTPS_PROXY=https://box1-claude:${options.oldToken}@${proxy}\n`, { mode: 0o600 })
      }
      const line = `https://box1-claude:${tokenB}@127.0.0.1:${listener.port} ca-sha256=${ca.sha256}`
      const result = yield* runCli(
        { url: "http://127.0.0.1:9", forwarderSystem: sys.layer, keys: scriptedKeys({ stdin: line }).layer },
        ...(options.json === true ? ["--json"] : []),
        "setup",
        "forwarder",
        "--user",
        "agent",
        "--stdin",
      )
      assert.strictEqual(result.code, 0, result.err.join("\n"))
      return { out: result.out.join("\n"), err: result.err.join("\n"), asked }
    })

  const passwordSudo = { code: 0, stdout: "User agent may run the following commands:\n    (ALL) ALL\n", stderr: "" }

  it.effect("warns that the forwarder protects little for an administrator or the person's own login, and names the steps to a user of the agents' own", () =>
    Effect.gen(function* () {
      const consoleOwner = "stat -f %Su /dev/console"
      const touchId = "# sudo_local\nauth       sufficient     pam_tid.so\n"

      const mac = yield* pasteSetup({
        sudoOut: passwordSudo,
        groups: ["staff", "admin"],
        faults: { [consoleOwner]: "agent\n" },
        systemFiles: { "/etc/pam.d/sudo_local": touchId },
      })
      assert.include(
        mac.err,
        "the token forwarder protects little here: agent is your own login user and has sudo with a password or Touch ID, so one prompt you approve lets an agent running as agent read the token store.",
      )
      assert.include(mac.err, "sudo sysadminctl -addUser agents -password -")
      assert.include(mac.err, "sudo scro setup forwarder --user agents")

      // An administrator without a sudo rule still becomes root through a system dialog.
      const group = yield* pasteSetup({ groups: ["staff", "admin"], faults: { [consoleOwner]: "root\n" } })
      assert.include(group.err, "agent is an administrator (group admin), so")

      const graphical = yield* pasteSetup({
        platform: "linux",
        faults: {
          "loginctl show-user agent --property=Display --value": "c2\n",
          "loginctl show-session c2 --property=Type --value": "wayland\n",
        },
      })
      assert.include(graphical.err, "agent is your own login user, so an agent running as agent shares your login session and can act as you there.")
      assert.include(graphical.err, "sudo useradd --create-home --shell /bin/bash agents")

      const ranSudo = yield* pasteSetup({ platform: "linux", sudoUser: "agent", sudoOut: passwordSudo, json: true })
      assert.notInclude(ranSudo.err, "protects little")
      assert.include(ranSudo.out, "agent is your own login user and has sudo with a password, so")
    }).pipe(Effect.scoped),
  )

  it.effect("warns of nothing for an unprivileged user of the agents' own", () =>
    Effect.gen(function* () {
      const mac = yield* pasteSetup({
        sudoUser: "alice",
        faults: { "stat -f %Su /dev/console": "alice\n" },
        systemFiles: { "/etc/pam.d/sudo": "auth sufficient pam_tid.so\n" },
      })
      const linux = yield* pasteSetup({
        platform: "linux",
        sudoUser: "alice",
        faults: {
          "loginctl show-user agent --property=Display --value": "7\n",
          "loginctl show-session 7 --property=Type --value": "tty\n",
        },
      })
      for (const run of [mac, linux]) assert.notInclude(run.err, "warning:")
    }).pipe(Effect.scoped),
  )

  it("reads an active pam_tid line only", () => {
    assert.isTrue(hasTouchIdSudo("auth       sufficient     pam_tid.so"))
    assert.isTrue(hasTouchIdSudo("auth include sudo_local\nauth sufficient /usr/lib/pam/pam_tid.so.2 # Touch ID"))
    assert.isFalse(hasTouchIdSudo("#auth       sufficient     pam_tid.so\nauth required pam_opendirectory.so"))
  })

  it("prints enroll or paste setup steps for an isolated agents user on macOS and Linux", () => {
    assert.include(separateUserSteps("darwin", true), "sudo sysadminctl -addUser agents -password -")
    assert.include(separateUserSteps("darwin", true), "sudo scro setup forwarder --enroll --user agents --vault URL")
    assert.include(separateUserSteps("linux", true), "sudo useradd --create-home --shell /bin/bash agents")
    assert.include(separateUserSteps("linux", false), "sudo scro setup forwarder --user agents")
  })

  it("capabilityTokenUrlOf skips malformed percent-encoding without throwing", () => {
    const text = [
      "export HTTPS_PROXY=https://box1-claude:scro_%ZZ@proxy.example.com:8080",
      `export HTTPS_PROXY=https://box1-claude:${tokenA}@proxy.example.com:8080`,
    ].join("\n")
    const found = capabilityTokenUrlOf(text, tokenA)
    assert.strictEqual(found?.hostname, "proxy.example.com")
    assert.strictEqual(capabilityTokenUrlOf(text, "scro_missing"), undefined)
  })

  it.effect("asks to revoke the old direct token only while it still works, and says how to tell when it cannot check", () =>
    Effect.gen(function* () {
      const active = yield* pasteSetup({ oldToken: tokenA, tokenStatus: () => "active" })
      assert.include(active.err, "previously held a direct machine token for box1-claude, which is still active. Once forwarding works, revoke that old token on the vault page")
      assert.deepStrictEqual(active.asked, [tokenA])

      const revoked = yield* pasteSetup({ oldToken: tokenA, tokenStatus: () => "inactive" })
      assert.notInclude(revoked.err, "revoke")

      const unknown = yield* pasteSetup({ oldToken: tokenA })
      assert.include(unknown.err, "scro could not check whether it is still active. If you chose Revoke it with the same tap on the vault page, it is already revoked. If you chose Keep it,")

      // The new proxy CA vouches for no other endpoint, so the old token never goes to one.
      const elsewhere = yield* pasteSetup({ oldToken: tokenA, oldProxy: "old.example.com:8080", tokenStatus: () => "active" })
      assert.include(elsewhere.err, "scro could not check whether it is still active.")
      assert.deepStrictEqual(elsewhere.asked, [])

      for (const run of [active, revoked, unknown, elsewhere]) assert.notInclude(run.out + run.err, tokenA)
    }).pipe(Effect.scoped),
  )

  /** A store that forwards each agent id for its OS user, as setup leaves it. */
  const writeTestStore = (paths: { readonly storeDir: string }, agents: Readonly<Record<string, string>>) =>
    Effect.gen(function* () {
      const probe = createTcpServer()
      const port = yield* Effect.promise(
        () =>
          new Promise<number>((resolve) => {
            probe.listen(0, "127.0.0.1", () => {
              const addr = probe.address()
              probe.close(() => resolve(typeof addr === "object" && addr !== null ? addr.port : 0))
            })
          }),
      )
      mkdirSync(paths.storeDir, { recursive: true })
      writeFileSync(forwarderConfigPath(paths.storeDir), JSON.stringify({ port }))
      for (const [agent, user] of Object.entries(agents)) {
        const record = {
          agent_id: agent,
          proxy_host: "127.0.0.1",
          proxy_port: 9,
          token: tokenA,
          ca_pem: testProxyCA(["IP:127.0.0.1"]).pem,
          secret_sha256: hashForwarderSecret(newForwarderSecret()),
          user,
        }
        writeFileSync(agentRecordPath(paths.storeDir, agent), JSON.stringify(record), { mode: 0o600 })
      }
      return port
    })

  const rotationFixture = (options: Pick<Parameters<typeof makeTestForwarderSystem>[0], "writeUserEnv" | "writeStoreJson" | "loseRotateReply" | "releasedUserHome" | "serviceRunning"> = {}) =>
    Effect.gen(function* () {
      const home = mkdtempSync(join(tmpdir(), "scro-fw-rotation-home-"))
      const sys = makeTestForwarderSystem({
        ...options,
        users: {
          agent: { name: "agent", group: "staff", uid: 501, gid: 20, home },
          _scro: { name: "_scro", group: "_scro", uid: 450, gid: 450, shell: "/usr/bin/false", home: "/var/empty" },
        },
      })
      yield* Effect.addFinalizer(() => Effect.sync(() => {
        rmSync(home, { recursive: true, force: true })
        rmSync(sys.root, { recursive: true, force: true })
      }))
      const agent = "fixture-agent"
      const port = yield* writeTestStore(sys.paths, { [agent]: "agent" })
      const record = yield* readAgentRecord(sys.paths.storeDir, agent)
      if (record === undefined) throw new Error("missing fixture record")
      const secret = newForwarderSecret()
      const recPath = agentRecordPath(sys.paths.storeDir, agent)
      const priorRecord = JSON.stringify({ ...record, secret_sha256: hashForwarderSecret(secret) })
      writeFileSync(recPath, priorRecord)
      const dir = join(home, ".config", "scro")
      mkdirSync(dir, { recursive: true, mode: 0o700 })
      const envPath = join(dir, `env.${agent}`)
      const priorEnv = `export HTTPS_PROXY=${formatForwarderUrl(agent, secret, port)}\n`
      writeFileSync(envPath, priorEnv, { mode: 0o600 })
      const setup = (mode: "--new-secret" | "--remove") => runCli({ url: "http://127.0.0.1:9", forwarderSystem: sys.layer },
        "setup", "forwarder", "--user", "agent", mode)
      const assertPriorState = () => {
        assert.strictEqual(readFileSync(envPath, "utf8"), priorEnv)
        assert.strictEqual(readFileSync(recPath, "utf8"), priorRecord)
        assert.deepEqual(readdirSync(sys.paths.storeDir).sort(), ["_config.json", `${agent}.json`])
      }
      const assertRotatedState = Effect.gen(function* () {
        const saved = yield* readAgentRecord(sys.paths.storeDir, agent)
        const text = readFileSync(envPath, "utf8")
        const url = proxyUrlOf(text)
        assert.strictEqual(saved?.token, tokenA)
        assert.isString(url)
        assert.strictEqual(saved?.secret_sha256, hashForwarderSecret(new URL(url ?? "").password), "persisted env secret matches token store")
        assert.notStrictEqual(text, priorEnv)
        assert.deepEqual(readdirSync(sys.paths.storeDir).sort(), ["_config.json", `${agent}.json`])
      })
      return { ...sys, home, agent, secret, record, envPath, recPath, priorEnv, priorRecord, rotate: setup("--new-secret"), remove: setup("--remove"), assertPriorState, assertRotatedState }
    })

  it.effect("discards a paused forwarded refresh after rotation and uses the new secret on a fresh call", () =>
    Effect.gen(function* () {
      const fixture = yield* rotationFixture({ serviceRunning: true })
      const ca = testProxyCA(["IP:127.0.0.1,DNS:scro.agent"])
      const leaf = ca.leaves[0]
      if (leaf === undefined) return assert.fail("missing fixture certificate")
      const requested = Promise.withResolvers<boolean>()
      const release = Promise.withResolvers<void>()
      const changedLine = "export GH_TOKEN=scro-github-refreshed"
      const lines = [changedLine]
      const proxy = createHttpsServer({ key: leaf.key, cert: leaf.cert + ca.pem }, (req, res) => {
        if (req.method !== "GET" || req.url !== "/v1/setup-lines") {
          res.writeHead(404).end()
          return
        }
        requested.resolve(true)
        void release.promise.then(() => res.writeHead(200, { "Content-Type": "application/json" }).end(JSON.stringify({ lines })))
      })
      const proxyPort = yield* Effect.acquireRelease(
        Effect.promise(() => new Promise<number>((resolve, reject) => {
          proxy.once("error", reject)
          proxy.listen(0, "127.0.0.1", () => {
            const address = proxy.address()
            if (address === null || typeof address === "string") reject(new Error("missing fixture proxy port"))
            else resolve(address.port)
          })
        })),
        () => Effect.promise(() => new Promise<void>((resolve) => {
          release.resolve()
          proxy.closeAllConnections()
          proxy.close(() => resolve())
        })),
      )
      const auth = `Basic ${Buffer.from(`${fixture.agent}:${tokenA}`).toString("base64")}`
      proxy.on("connect", (req, socket, head) => {
        if (req.url !== "scro.agent:443" || req.headers["proxy-authorization"] !== auth) {
          socket.end("HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\n\r\n")
          return
        }
        const upstream = connect(proxyPort, "127.0.0.1", () => {
          socket.write("HTTP/1.1 200 Connection Established\r\n\r\n")
          upstream.write(head)
          socket.pipe(upstream).pipe(socket)
        })
        socket.on("error", () => upstream.destroy())
        socket.on("close", () => upstream.destroy())
        upstream.on("error", () => socket.destroy())
      })
      writeFileSync(fixture.recPath, JSON.stringify({
        ...fixture.record, proxy_port: proxyPort, ca_pem: ca.pem, secret_sha256: hashForwarderSecret(fixture.secret),
      }))
      const forwarder = yield* Effect.acquireRelease(
        Effect.promise(() =>
          startForwarderServer({
            port: 0,
            storeDir: fixture.paths.storeDir,
            ipv4Only: true,
            resolveUserUid: async () => process.getuid?.(),
          }),
        ),
        (fw) => Effect.promise(fw.close),
      )
      writeFileSync(forwarderConfigPath(fixture.paths.storeDir), JSON.stringify({ port: forwarder.port }))
      mkdirSync(dirname(fixture.paths.servicePath), { recursive: true })
      writeFileSync(fixture.paths.servicePath, renderForwarderLaunchDaemon({
        user: "_scro", group: "_scro", binaryPath: fixture.paths.binaryPath, port: forwarder.port,
        ipv6: yield* Effect.promise(canBindIPv6Loopback),
        ...(fixture.paths.logPath === undefined ? {} : { logPath: fixture.paths.logPath }),
      }))
      const caPath = join(dirname(fixture.envPath), "ca.pem")
      writeFileSync(caPath, ca.pem, { mode: 0o644 })
      const oldUrl = formatForwarderUrl(fixture.agent, fixture.secret, forwarder.port)
      writeFileSync(fixture.envPath, envFileText(`export HTTPS_PROXY=${oldUrl}`, ['export NODE_EXTRA_CA_CERTS="$HOME/.config/scro/ca.pem"']))

      const refresh = yield* Effect.forkScoped(Effect.callback<{ readonly code: number; readonly stderr: string }>((resume) => {
        const child = execFile("bun", [join(import.meta.dirname, "../bin.ts"), "setup", "env"], {
          env: {
            HOME: fixture.home,
            PATH: `${process.env["PATH"] ?? "/usr/bin:/bin"}:${process.env["HOME"] ?? ""}/.bun/bin`,
            HTTPS_PROXY: oldUrl,
          },
          timeout: 10_000,
        }, (error, _stdout, stderr) => {
          requested.resolve(false)
          resume(Effect.succeed({ code: error === null ? 0 : typeof error.code === "number" ? error.code : 1, stderr }))
        })
        return Effect.sync(() => { child.kill() })
      }))
      try {
        if (!(yield* Effect.promise(() => requested.promise))) return assert.fail((yield* Fiber.join(refresh)).stderr)
        const rotated = yield* fixture.rotate
        assert.strictEqual(rotated.code, 0, rotated.err.join("\n"))
        yield* fixture.assertRotatedState
      } finally {
        release.resolve()
      }
      const stale = yield* Fiber.join(refresh)
      yield* fixture.assertRotatedState
      assert.strictEqual(stale.code, 1, stale.stderr)
      assert.include(stale.stderr, "the env file changed during refresh")
      const finalText = readFileSync(fixture.envPath, "utf8")
      assert.notInclude(finalText, changedLine)
      const secret = new URL(proxyUrlOf(finalText) ?? "").password
      assert.notStrictEqual(secret, fixture.secret)
      const call = fetchSetupLinesViaForwarder({ port: forwarder.port, agent: fixture.agent, secret, caPem: ca.pem })
      const immediate = yield* call
      if (immediate === undefined) {
        yield* Effect.promise(() => new Promise((resolve) => setTimeout(resolve, 300)))
      }
      assert.deepEqual(immediate ?? (yield* call), lines)
    }).pipe(Effect.scoped),
  )

  it.effect("refuses an unsafe selected env before starting the forwarder or writing a replacement hash", () =>
    Effect.gen(function* () {
      const fixture = yield* rotationFixture()
      const escapedEnv = join(fixture.root, "elsewhere")
      writeFileSync(escapedEnv, fixture.priorEnv, { mode: 0o600 })
      rmSync(fixture.envPath)
      symlinkSync(escapedEnv, fixture.envPath)
      const result = yield* fixture.rotate
      assert.strictEqual(result.code, 1)
      assert.include(result.err.join("\n"), "could not inspect agent's env file")
      assert.include(result.err.join("\n"), "without a symlink")
      assert.deepEqual(fixture.starts, [])
      fixture.assertPriorState()
    }).pipe(Effect.scoped),
  )

  it.effect("restores the working record when the env write fails after service startup", () =>
    Effect.gen(function* () {
      const attempts: Array<string> = []
      const fixture = yield* rotationFixture({
        writeUserEnv: (path) => Effect.sync(() => { attempts.push(path) }).pipe(
          Effect.andThen(Effect.fail("fixture env write failed")),
        ),
      })
      const result = yield* fixture.rotate
      assert.strictEqual(result.code, 1)
      assert.include(result.err.join("\n"), "fixture env write failed")
      assert.deepEqual(fixture.starts, [{ started: true }])
      assert.deepEqual(attempts, [fixture.envPath])
      fixture.assertPriorState()
    }).pipe(Effect.scoped),
  )

  it.effect("keeps the prior secret when another process holds the env publication lock", () =>
    Effect.gen(function* () {
      const fixture = yield* rotationFixture()
      mkdirSync(join(dirname(fixture.envPath), ".env-lock"), { mode: 0o700 })
      const result = yield* fixture.rotate
      assert.strictEqual(result.code, 1)
      assert.include(result.err.join("\n"), "Another scro env update may be running")
      fixture.assertPriorState()
    }).pipe(Effect.scoped),
  )

  it.effect("keeps the existing env when the record write fails", () =>
    Effect.gen(function* () {
      const fixture = yield* rotationFixture({
        writeStoreJson: () => Effect.fail("fixture store write failed"),
        writeUserEnv: () => Effect.die(new Error("env write ran after the store write failed")),
      })
      const result = yield* fixture.rotate
      assert.strictEqual(result.code, 1)
      assert.include(result.err.join("\n"), "fixture store write failed")
      fixture.assertPriorState()
    }).pipe(Effect.scoped),
  )

  it.effect("requires an upgrade for an installed helper that lacks preflight support", () =>
    Effect.gen(function* () {
      const fixture = yield* rotationFixture({ releasedUserHome: true })
      const result = yield* fixture.rotate
      assert.strictEqual(result.code, 1)
      assert.include(result.err.join("\n"), "sudo scro setup forwarder --user agent --upgrade")
      assert.deepEqual(fixture.starts, [])
      fixture.assertPriorState()
    }).pipe(Effect.scoped),
  )

  it.effect("keeps the replacement hash when the helper reply is lost after the env rename", () =>
    Effect.gen(function* () {
      const fixture = yield* rotationFixture({ loseRotateReply: true })
      assert.strictEqual((yield* fixture.rotate).code, 0)
      yield* fixture.assertRotatedState
    }).pipe(Effect.scoped),
  )

  it.effect("restores the old hash when the reply is lost and owner inspection finds the original env", () =>
    Effect.gen(function* () {
      const fixture = yield* rotationFixture({
        loseRotateReply: true,
        writeUserEnv: () => Effect.fail("fixture env write failed"),
      })
      const result = yield* fixture.rotate
      assert.strictEqual(result.code, 1)
      assert.include(result.err.join("\n"), "fixture lost helper reply")
      fixture.assertPriorState()
    }).pipe(Effect.scoped),
  )

  it.effect("restores the old hash after a lost reply when only the env placeholders changed", () =>
    Effect.gen(function* () {
      const changedLine = "export GH_TOKEN=scro-github-refreshed"
      const fixture = yield* rotationFixture({
        loseRotateReply: true,
        writeUserEnv: (path) => Effect.sync(() => readFileSync(path, "utf8") + changedLine + "\n").pipe(
          Effect.flatMap((text) => writeEnvFile(path, text)),
          Effect.andThen(Effect.fail("fixture rotation did not publish")),
        ),
      })
      const result = yield* fixture.rotate
      assert.strictEqual(result.code, 1)
      assert.include(result.err.join("\n"), "fixture lost helper reply")
      assert.strictEqual(readFileSync(fixture.recPath, "utf8"), fixture.priorRecord)
      assert.strictEqual(readFileSync(fixture.envPath, "utf8"), fixture.priorEnv + changedLine + "\n")
      assert.deepEqual(readdirSync(fixture.paths.storeDir).sort(), ["_config.json", `${fixture.agent}.json`])
    }).pipe(Effect.scoped),
  )

  it.effect("keeps the prior record available when owner inspection cannot confirm either env state", () =>
    Effect.gen(function* () {
      const unrelatedEnv = "export GH_TOKEN=scro-fixture\n"
      const fixture = yield* rotationFixture({
        loseRotateReply: true,
        writeUserEnv: (path) => writeEnvFile(path, unrelatedEnv),
      })
      const priorInode = statSync(fixture.recPath).ino
      const result = yield* fixture.rotate
      assert.strictEqual(result.code, 1)
      assert.include(result.err.join("\n"), "Could not confirm which secret the env file holds")
      const backup = readdirSync(fixture.paths.storeDir).find((name) => name.includes(".before-rotation."))
      if (backup === undefined) return assert.fail("missing prior record")
      const backupPath = join(fixture.paths.storeDir, backup)
      assert.include(result.err.join("\n"), backupPath)
      assert.strictEqual(statSync(backupPath).ino, priorInode)
      assert.strictEqual(readFileSync(backupPath, "utf8"), fixture.priorRecord)
      assert.notStrictEqual(readFileSync(fixture.recPath, "utf8"), fixture.priorRecord)
      assert.strictEqual(readFileSync(fixture.envPath, "utf8"), unrelatedEnv)
    }).pipe(Effect.scoped),
  )

  it.effect("keeps a record changed outside the setup lock during a failed env write", () =>
    Effect.gen(function* () {
      let replaceRecord = Effect.void
      const fixture = yield* rotationFixture({
        writeUserEnv: () => Effect.suspend(() => replaceRecord).pipe(Effect.andThen(Effect.fail("fixture env write failed"))),
      })
      const concurrentRecord = fixture.priorRecord.replace(tokenA, tokenB)
      replaceRecord = Effect.sync(() => writeFileSync(fixture.recPath, concurrentRecord))
      const result = yield* fixture.rotate
      assert.strictEqual(result.code, 1)
      assert.include(result.err.join("\n"), "The token store record changed during rotation")
      assert.strictEqual(readFileSync(fixture.recPath, "utf8"), concurrentRecord)
      assert.strictEqual(readFileSync(fixture.envPath, "utf8"), fixture.priorEnv)
    }).pipe(Effect.scoped),
  )

  it.effect("serializes rotation with other setup commands for the same record", () =>
    Effect.gen(function* () {
      const entered = Promise.withResolvers<boolean>()
      const release = Promise.withResolvers<void>()
      const fixture = yield* rotationFixture({
        writeUserEnv: (path, body) => Effect.promise(() => {
          entered.resolve(true)
          return release.promise
        }).pipe(Effect.andThen(writeEnvFile(path, body))),
      })
      const first = yield* Effect.forkScoped(fixture.rotate.pipe(Effect.ensuring(Effect.sync(() => entered.resolve(false)))))
      const writing = yield* Effect.promise(() => entered.promise)
      if (!writing) return assert.fail((yield* Fiber.join(first)).err.join("\n"))
      const concurrent = yield* fixture.remove.pipe(Effect.ensuring(Effect.sync(release.resolve)))
      assert.strictEqual(concurrent.code, 1)
      assert.include(concurrent.err.join("\n"), "Another token forwarder setup may be running")
      const rotated = yield* Fiber.join(first)
      assert.strictEqual(rotated.code, 0, rotated.err.join("\n"))
      yield* fixture.assertRotatedState
    }).pipe(Effect.scoped),
  )

  it.effect("refuses non-root, root/_scro target user, NOPASSWD/unknown sudo, non-compiled binary, unsafe source binary, and --proxy in argv", () =>
    Effect.gen(function* () {
      const userHome = mkdtempSync(join(tmpdir(), "scro-fw-u-"))
      const nonRoot = makeTestForwarderSystem({
        uid: 501,
        users: { agent: { name: "agent", group: "staff", uid: 501, gid: 20, home: userHome } },
      })
      const rNonRoot = yield* runCli(
        { url: "http://127.0.0.1:9", forwarderSystem: nonRoot.layer },
        "setup",
        "forwarder",
        "--user",
        "agent",
      )
      assert.strictEqual(rNonRoot.code, 1)
      assert.include(rNonRoot.err.join("\n"), "must run as root")

      const asRoot = makeTestForwarderSystem({
        uid: 0,
        users: {
          root: { name: "root", group: "wheel", uid: 0, gid: 0, home: "/root" },
          _scro: { name: "_scro", group: "_scro", uid: 499, gid: 499, home: "/var/empty" },
          agent: { name: "agent", group: "staff", uid: 501, gid: 20, home: userHome },
        },
        sudoOut: { code: 0, stdout: "User agent may run the following commands:\n (ALL) NOPASSWD: ALL\n", stderr: "" },
      })
      const rRootUser = yield* runCli(
        { url: "http://127.0.0.1:9", forwarderSystem: asRoot.layer },
        "setup",
        "forwarder",
        "--user",
        "root",
      )
      assert.strictEqual(rRootUser.code, 1)
      assert.include(rRootUser.err.join("\n"), "--user cannot be root")

      const rSelfUser = yield* runCli(
        { url: "http://127.0.0.1:9", forwarderSystem: asRoot.layer },
        "setup",
        "forwarder",
        "--user",
        "_scro",
      )
      assert.strictEqual(rSelfUser.code, 1)
      assert.include(rSelfUser.err.join("\n"), "forwarder's own OS user")

      const rNopasswd = yield* runCli(
        { url: "http://127.0.0.1:9", forwarderSystem: asRoot.layer },
        "setup",
        "forwarder",
        "--user",
        "agent",
      )
      assert.strictEqual(rNopasswd.code, 1)
      assert.include(rNopasswd.err.join("\n"), "NOPASSWD")

      // Unknown sudo output fails closed.
      const unknownSudo = makeTestForwarderSystem({
        uid: 0,
        users: { agent: { name: "agent", group: "staff", uid: 501, gid: 20, home: userHome } },
        sudoOut: { code: 1, stdout: "", stderr: "localized failure" },
      })
      const rUnknownSudo = yield* runCli(
        { url: "http://127.0.0.1:9", forwarderSystem: unknownSudo.layer },
        "setup",
        "forwarder",
        "--user",
        "agent",
      )
      assert.strictEqual(rUnknownSudo.code, 1)
      assert.include(rUnknownSudo.err.join("\n"), "could not verify sudo rights")

      // Non-compiled binary refused.
      const uncompiled = makeTestForwarderSystem({
        uid: 0,
        isCompiledBinary: false,
        users: { agent: { name: "agent", group: "staff", uid: 501, gid: 20, home: userHome } },
      })
      const rUncompiled = yield* runCli(
        { url: "http://127.0.0.1:9", forwarderSystem: uncompiled.layer },
        "setup",
        "forwarder",
        "--user",
        "agent",
      )
      assert.strictEqual(rUncompiled.code, 1)
      assert.include(rUncompiled.err.join("\n"), "compiled standalone scro binary")

      // Source binary owned by targetUser refused.
      const unsafeSrc = makeTestForwarderSystem({
        uid: 0,
        sourceBinaryErr: "/opt/scro is owned by uid 501",
        users: { agent: { name: "agent", group: "staff", uid: 501, gid: 20, home: userHome } },
      })
      const rUnsafeSrc = yield* runCli(
        { url: "http://127.0.0.1:9", forwarderSystem: unsafeSrc.layer },
        "setup",
        "forwarder",
        "--user",
        "agent",
      )
      assert.strictEqual(rUnsafeSrc.code, 1)
      assert.include(rUnsafeSrc.err.join("\n"), "owned by uid 501")

      const rArgvProxy = yield* runCli(
        { url: "http://127.0.0.1:9", forwarderSystem: asRoot.layer },
        "setup",
        "forwarder",
        "--user",
        "agent",
        "--proxy",
        `https://box1:${tokenA}@vault.example.com:8080`,
      )
      assert.strictEqual(rArgvProxy.code, 1)
      assert.notInclude(rArgvProxy.err.join("\n"), tokenA)

      // Root-equivalent group (docker) refused.
      const dockerUser = makeTestForwarderSystem({
        platform: "linux",
        uid: 0,
        users: {
          agent: { name: "agent", group: "agent", uid: 1001, gid: 1001, groups: ["agent", "docker"], home: userHome },
        },
      })
      const rDocker = yield* runCli(
        { url: "http://127.0.0.1:9", forwarderSystem: dockerUser.layer },
        "setup",
        "forwarder",
        "--user",
        "agent",
      )
      assert.strictEqual(rDocker.code, 1)
      assert.include(rDocker.err.join("\n"), "root-equivalent group docker")

      // Existing non-system login account named `scro` refused.
      assert.include(
        validateExistingForwarderUser({ name: "scro", group: "scro", uid: 1005, gid: 1005, shell: "/bin/bash", home: "/home/scro" }, "linux", 1000) ?? "",
        "non-system account",
      )
      assert.include(
        validateExistingForwarderUser({ name: "scro", group: "scro", uid: 499, gid: 499, shell: "/bin/bash", home: "/home/scro" }, "linux", 1000) ?? "",
        "login shell /bin/bash",
      )
      assert.strictEqual(
        validateExistingForwarderUser({ name: "scro", group: "scro", uid: 499, gid: 499, shell: "/usr/sbin/nologin", home: "/nonexistent" }, "linux", 1000),
        undefined,
      )
      assert.strictEqual(
        validateExistingForwarderUser({ name: "_scro", group: "_scro", uid: 299, gid: 299, shell: "/usr/bin/false", home: "/var/empty" }, "darwin"),
        undefined,
      )
    }),
  )

  it.effect("doctor reports a forwarder whose last start failed or whose service is not running, with its log", () =>
    Effect.gen(function* () {
      const home = mkdtempSync(join(tmpdir(), "scro-fw-doctor-"))
      const machine = Layer.succeed(AgentMachine, AgentMachine.of({ cwd: home, home, etc: "/etc", env: { HOME: home, USER: "agent", PATH: "/usr/bin:/bin" } }))
      const status = JSON.stringify({ version: packageJson.version, port: 47200, agents: {} })
      const running = makeTestForwarderSystem({ serviceRunning: true })
      mkdirSync(running.paths.baseDir, { recursive: true })
      writeFileSync(running.paths.statusPath, status)
      const doctor = (sys: typeof running) => runCli({ url: "http://127.0.0.1:9", machine, forwarderSystem: sys.layer }, "doctor")

      // Running with a log it cannot read: a note names the command that can.
      const unread = (yield* doctor(running)).out.join("\n")
      assert.notInclude(unread, "failed;")
      assert.include(unread, `runs, but this account may not read its log ${running.paths.logPath}`)
      assert.include(unread, `sudo tail -n 5 ${running.paths.logPath}`)

      const logPath = running.paths.logPath ?? ""
      mkdirSync(join(running.root, "logs"), { recursive: true })
      writeFileSync(logPath, "scro forwarder: listening on localhost:47200\nscro: refused to start: the service manager handed over 0.0.0.0:0\n")
      const failed = (yield* doctor(running)).out.join("\n")
      assert.include(failed, "failed; its log ends with: scro: refused to start: the service manager handed over 0.0.0.0:0")
      assert.include(failed, "sudo scro setup forwarder --user agent")

      writeFileSync(logPath, "scro: refused to start: the service manager handed over 0.0.0.0:0\nscro forwarder: listening on localhost:47200\n")
      assert.notInclude((yield* doctor(running)).out.join("\n"), "failed;")

      // A log that ends with its emptying does not tell whether the forwarder serves.
      writeFileSync(logPath, `scro forwarder: emptied this log at ${serviceLogCapBytes} bytes\n`)
      const emptied = (yield* doctor(running)).out.join("\n")
      assert.notInclude(emptied, "failed;")
      assert.include(
        emptied,
        `its log ${logPath} ends with: scro forwarder: emptied this log at ${serviceLogCapBytes} bytes, so scro doctor could not check whether its latest start failed`,
      )
      assert.include(emptied, "Run sudo scro setup forwarder --user agent: it loads the forwarder again")

      const stopped = makeTestForwarderSystem({ serviceRunning: false })
      mkdirSync(stopped.paths.baseDir, { recursive: true })
      writeFileSync(stopped.paths.statusPath, status)
      assert.include(
        (yield* doctor(stopped)).out.join("\n"),
        `is installed but its service is not running; sudo tail -n 5 ${stopped.paths.logPath} shows why`,
      )
    }),
  )

  it.effect("--new-secret on macOS loads a forwarder whose start failed again, and keeps the secret while another process holds the port", () =>
    Effect.gen(function* () {
      const userHome = mkdtempSync(join(tmpdir(), "scro-fw-rotate-"))
      const sys = makeTestForwarderSystem({
        serviceRunning: true,
        users: {
          agent: { name: "agent", group: "staff", uid: 501, gid: 20, home: userHome },
          _scro: { name: "_scro", group: "_scro", uid: 450, gid: 450, shell: "/usr/bin/false", home: "/var/empty" },
        },
        sudoOut: { code: 0, stdout: "User agent may run the following commands:\n    (ALL) ALL\n", stderr: "" },
      })
      const holder = createTcpServer()
      const port = yield* Effect.promise(
        () =>
          new Promise<number>((resolve) => {
            holder.listen(0, "127.0.0.1", () => {
              const addr = holder.address()
              resolve(typeof addr === "object" && addr !== null ? addr.port : 0)
            })
          }),
      )
      try {
        mkdirSync(sys.paths.storeDir, { recursive: true })
        writeFileSync(forwarderConfigPath(sys.paths.storeDir), JSON.stringify({ port }))
        const recPath = agentRecordPath(sys.paths.storeDir, "box1-claude")
        const record = {
          agent_id: "box1-claude",
          proxy_host: "127.0.0.1",
          proxy_port: 9,
          token: tokenA,
          ca_pem: testProxyCA(["IP:127.0.0.1"]).pem,
          secret_sha256: hashForwarderSecret(newForwarderSecret()),
          user: "agent",
        }
        writeFileSync(recPath, JSON.stringify(record), { mode: 0o600 })
        // The job shows as running while it holds after the refusal; only its log tells. A log that ends with its
        // emptying tells nothing yet, so setup loads that job again too.
        mkdirSync(join(sys.root, "logs"), { recursive: true })
        const machine = Layer.succeed(AgentMachine, AgentMachine.of({ cwd: userHome, home: userHome, etc: "/etc", env: { HOME: userHome, PATH: "/usr/bin:/bin" } }))
        for (const log of ["scro: refused to start: the service manager handed over 0.0.0.0:0\n", `scro forwarder: emptied this log at ${serviceLogCapBytes} bytes\n`]) {
          writeFileSync(sys.paths.logPath ?? "", log)
          const callsBefore = sys.calls.length
          const res = yield* runCli(
            { url: "http://127.0.0.1:9", machine, forwarderSystem: sys.layer },
            "setup",
            "forwarder",
            "--user",
            "agent",
            "--new-secret",
          )
          assert.strictEqual(res.code, 1)
          assert.include(res.err.join("\n"), `localhost:${port} is already in use by another process`)
          assert.isTrue(sys.calls.slice(callsBefore).some((c) => c[0] === "launchctl" && c[1] === "bootout"))
          assert.strictEqual(JSON.parse(readFileSync(recPath, "utf8")).secret_sha256, record.secret_sha256)
        }
      } finally {
        holder.close()
      }
    }),
  )

  it.effect("--new-secret on macOS keeps the secret when the forwarder it loads again fails to start", () =>
    Effect.gen(function* () {
      const userHome = mkdtempSync(join(tmpdir(), "scro-fw-rotate-"))
      const failedStart = "scro: could not read the proxy CA at /var/empty/ca.pem"
      const sys = makeTestForwarderSystem({
        users: {
          agent: { name: "agent", group: "staff", uid: 501, gid: 20, home: userHome },
          _scro: { name: "_scro", group: "_scro", uid: 450, gid: 450, shell: "/usr/bin/false", home: "/var/empty" },
        },
        sudoOut: { code: 0, stdout: "User agent may run the following commands:\n    (ALL) ALL\n", stderr: "" },
        start: { started: false, failedStart },
      })
      const probe = createTcpServer()
      const port = yield* Effect.promise(
        () =>
          new Promise<number>((resolve) => {
            probe.listen(0, "127.0.0.1", () => {
              const addr = probe.address()
              probe.close(() => resolve(typeof addr === "object" && addr !== null ? addr.port : 0))
            })
          }),
      )
      mkdirSync(sys.paths.storeDir, { recursive: true })
      writeFileSync(forwarderConfigPath(sys.paths.storeDir), JSON.stringify({ port }))
      const recPath = agentRecordPath(sys.paths.storeDir, "box1-claude")
      const record = {
        agent_id: "box1-claude",
        proxy_host: "127.0.0.1",
        proxy_port: 9,
        token: tokenA,
        ca_pem: testProxyCA(["IP:127.0.0.1"]).pem,
        secret_sha256: hashForwarderSecret(newForwarderSecret()),
        user: "agent",
      }
      writeFileSync(recPath, JSON.stringify(record), { mode: 0o600 })
      const machine = Layer.succeed(AgentMachine, AgentMachine.of({ cwd: userHome, home: userHome, etc: "/etc", env: { HOME: userHome, PATH: "/usr/bin:/bin" } }))
      const res = yield* runCli(
        { url: "http://127.0.0.1:9", machine, forwarderSystem: sys.layer },
        "setup",
        "forwarder",
        "--user",
        "agent",
        "--new-secret",
      )
      assert.strictEqual(res.code, 1)
      assert.include(res.err.join("\n"), `token forwarder did not start: ${sys.paths.logPath} ends with: ${failedStart}`)
      assert.isTrue(sys.calls.some((c) => c[0] === "launchctl" && c[1] === "bootstrap"))
      assert.strictEqual(JSON.parse(readFileSync(recPath, "utf8")).secret_sha256, record.secret_sha256)
    }),
  )

  it.effect("on macOS asks whether the forwarder runs only once it started, at install and --upgrade", () =>
    Effect.gen(function* () {
      const ca = testProxyCA(["IP:127.0.0.1"])
      const leaf = ca.leaves[0]
      if (leaf === undefined) return assert.fail("no leaf")
      const listener = yield* serveProxyTLS(leaf, ca.pem)
      const userHome = mkdtempSync(join(tmpdir(), "scro-fw-slow-"))
      const sys = makeTestForwarderSystem({
        users: { agent: { name: "agent", group: "staff", uid: 501, gid: 20, home: userHome } },
        runsOnlyOnceStarted: true,
        binaryChanges: true,
      })
      const stdin = `https://box1-claude:${tokenA}@127.0.0.1:${listener.port} ca-sha256=${ca.sha256}`
      const installed = yield* runCli(
        { url: "http://127.0.0.1:9", forwarderSystem: sys.layer, keys: scriptedKeys({ stdin }).layer },
        "setup",
        "forwarder",
        "--user",
        "agent",
        "--stdin",
      )
      assert.strictEqual(installed.code, 0, installed.err.join("\n"))
      assert.include(readFileSync(join(userHome, ".config", "scro", "env"), "utf8"), "export HTTPS_PROXY=http://box1-claude:scrofw_")
      const upgraded = yield* runCli({ url: "http://127.0.0.1:9", forwarderSystem: sys.layer }, "setup", "forwarder", "--user", "agent", "--upgrade")
      assert.strictEqual(upgraded.code, 0, upgraded.err.join("\n"))
      assert.isTrue(sys.calls.some((c) => c[0] === "launchctl" && c[1] === "kickstart"))

      // One that starts, and then is not reported as running, gets no secret.
      const home = mkdtempSync(join(tmpdir(), "scro-fw-stopped-"))
      const stopped = makeTestForwarderSystem({
        users: { agent: { name: "agent", group: "staff", uid: 501, gid: 20, home } },
        serviceRunning: false,
      })
      const refused = yield* runCli(
        { url: "http://127.0.0.1:9", forwarderSystem: stopped.layer, keys: scriptedKeys({ stdin }).layer },
        "setup",
        "forwarder",
        "--user",
        "agent",
        "--stdin",
      )
      assert.strictEqual(refused.code, 1)
      assert.include(refused.err.join("\n"), "the service manager does not report the token forwarder as running")
      assert.isFalse(existsSync(join(home, ".config", "scro", "env")))
      assert.isFalse(existsSync(stopped.paths.statusPath))
    }).pipe(Effect.scoped),
  )

  it.effect("the last --remove fails while the service or the OS user stays, and runs again", () =>
    Effect.gen(function* () {
      const deleteUser = { darwin: "dscl . -delete /Users/_scro", linux: "userdel scro" }
      const cases: ReadonlyArray<{
        readonly platform: "darwin" | "linux"
        readonly faults: Readonly<Record<string, CommandResult>>
        readonly error: string
      }> = [
        {
          platform: "darwin",
          faults: { [deleteUser.darwin]: { code: 70, stdout: "", stderr: "DS Error: -14120 (eDSPermissionError)\n" } },
          error: "could not delete OS user _scro: dscl . -delete /Users/_scro (70): DS Error: -14120 (eDSPermissionError)",
        },
        {
          platform: "darwin",
          faults: { [deleteUser.darwin]: { code: 0, stdout: "refused, yet exits 0\n", stderr: "" } },
          error: "could not delete OS user _scro: dscl . -delete /Users/_scro (0): refused, yet exits 0",
        },
        {
          platform: "linux",
          faults: { [deleteUser.linux]: { code: 8, stdout: "", stderr: "userdel: user scro is currently used by process 4242\n" } },
          error: "could not delete OS user scro: userdel scro (8): userdel: user scro is currently used by process 4242",
        },
        {
          platform: "linux",
          faults: {
            "systemctl stop scro-forwarder.socket scro-forwarder.service": { code: 1, stdout: "", stderr: "Access denied\n" },
            "systemctl is-active scro-forwarder.socket scro-forwarder.service": { code: 0, stdout: "active\nactive\n", stderr: "" },
          },
          error: "systemctl stop scro-forwarder.socket scro-forwarder.service failed (1): Access denied",
        },
        {
          platform: "linux",
          faults: { "systemctl daemon-reload": { code: 1, stdout: "", stderr: "Connection timed out\n" } },
          error: "systemctl daemon-reload failed (1): Connection timed out",
        },
      ]
      for (const { platform, faults, error } of cases) {
        const name = platform === "darwin" ? "_scro" : "scro"
        const sys = makeTestForwarderSystem({
          platform,
          users: {
            agent: { name: "agent", group: "agent", uid: 1001, gid: 1001, home: mkdtempSync(join(tmpdir(), "scro-fw-rm-")) },
            [name]: { name, group: name, uid: 450, gid: 450, shell: "/usr/bin/false", home: "/var/empty" },
          },
        })
        yield* writeTestStore(sys.paths, { "box1-claude": "agent" })
        const remove = runCli({ url: "http://127.0.0.1:9", forwarderSystem: sys.layer }, "setup", "forwarder", "--user", "agent", "--remove")
        for (const [argv, answer] of Object.entries(faults)) sys.faults.set(argv, answer)
        const failed = yield* remove
        assert.strictEqual(failed.code, 1, error)
        assert.include(failed.err.join("\n"), error)
        assert.notInclude(failed.out.join("\n"), "Removed")
        assert.isTrue(sys.users.has(name))
        assert.isTrue(existsSync(agentRecordPath(sys.paths.storeDir, "box1-claude")))

        sys.faults.clear()
        const removed = yield* remove
        assert.strictEqual(removed.code, 0, removed.err.join("\n"))
        assert.include(removed.out.join("\n"), `and OS user ${name}.`)
        assert.isFalse(sys.users.has(name))
        assert.isFalse(existsSync(sys.paths.storeDir))
      }
    }),
  )

  it.effect("a partial --remove fails when the forwarder it loads again does not start", () =>
    Effect.gen(function* () {
      const sys = makeTestForwarderSystem({
        users: {
          agent1: { name: "agent1", group: "staff", uid: 501, gid: 20, home: mkdtempSync(join(tmpdir(), "scro-fw-p1-")) },
          agent2: { name: "agent2", group: "staff", uid: 502, gid: 20, home: mkdtempSync(join(tmpdir(), "scro-fw-p2-")) },
          _scro: { name: "_scro", group: "_scro", uid: 450, gid: 450, shell: "/usr/bin/false", home: "/var/empty" },
        },
        start: { started: false, failedStart: "scro: no token forwarder configuration" },
      })
      yield* writeTestStore(sys.paths, { "box-a1": "agent1", "box-a2": "agent2" })
      const res = yield* runCli({ url: "http://127.0.0.1:9", forwarderSystem: sys.layer }, "setup", "forwarder", "--user", "agent2", "--remove")
      assert.strictEqual(res.code, 1)
      assert.include(
        res.err.join("\n"),
        `Removed box-a2 for agent2 from the token forwarder. But the forwarder does not serve the others: token forwarder did not start: ${sys.paths.logPath} ends with: scro: no token forwarder configuration. Fix that, then run sudo scro setup forwarder --user agent1 --upgrade`,
      )
      assert.isFalse(existsSync(agentRecordPath(sys.paths.storeDir, "box-a2")))
      assert.isTrue(existsSync(agentRecordPath(sys.paths.storeDir, "box-a1")))
    }),
  )

  it("reads every group id lists, also when it exits 1 for a group without a name", () => {
    assert.deepStrictEqual(groupNamesOf({ code: 1, stdout: "agent docker 998\n", stderr: "id: cannot find name for group ID 998\n" }, "agent"), [
      "agent",
      "docker",
      "998",
    ])
    assert.deepStrictEqual(groupNamesOf({ code: 0, stdout: "docker\n", stderr: "" }, "agent"), ["agent", "docker"])
    assert.isUndefined(groupNamesOf({ code: 1, stdout: "", stderr: "id: agent: no such user\n" }, "agent"))
  })

  it.effect("installs forwarder, refuses cross-user overwrite and unowned --remove, keeps secret on re-mint, rotates with --new-secret, refuses --connect when env deleted, catches multi-line token in doctor, upgrades, and removes cleanly", () =>
    Effect.gen(function* () {
      const ca = testProxyCA(["IP:127.0.0.1"])
      const leaf = ca.leaves[0]
      if (leaf === undefined) return assert.fail("no leaf")
      const listener = yield* serveProxyTLS(leaf, ca.pem)

      const userHome = mkdtempSync(join(tmpdir(), "scro-fw-agent-"))
      const bobHome = mkdtempSync(join(tmpdir(), "scro-fw-bob-"))
      const sys = makeTestForwarderSystem({
        platform: "linux",
        uid: 0,
        users: {
          agent: { name: "agent", group: "agent", uid: 1001, gid: 1001, home: userHome },
          bob: { name: "bob", group: "bob", uid: 1002, gid: 1002, home: bobHome },
        },
        sudoOut: { code: 0, stdout: "User agent may run the following commands:\n    (ALL) ALL\n", stderr: "" },
        servedLines: ['export SSL_CERT_FILE="$HOME/.config/scro/ca-bundle.pem"', "export GH_TOKEN=scro-github-main"],
      })
      const setupLine = `https://box1-claude:${tokenA}@127.0.0.1:${listener.port} ca-sha256=${ca.sha256}`
      const clip = fakeClipboard(setupLine)

      const installed = yield* runCli(
        {
          url: "http://127.0.0.1:9",
          forwarderSystem: sys.layer,
          keys: scriptedKeys({ typed: [setupLine] }).layer,
          clipboard: clip.layer,
        },
        "setup",
        "forwarder",
        "--user",
        "agent",
      )
      assert.deepStrictEqual([installed.code], [0])
      // Password sudo warns on stderr.
      assert.include(installed.err.join("\n"), "sudo with a password")
      assert.isTrue(clip.state.cleared)
      // Never prints capability token or forwarder secret!
      assert.notInclude(installed.out.join("\n"), tokenA)
      assert.notInclude(installed.out.join("\n"), "scrofw_")

      const envFile = join(userHome, ".config", "scro", "env")
      const envText = readFileSync(envFile, "utf8")
      assert.strictEqual(statSync(envFile).mode & 0o777, 0o600)
      assert.isTrue(hasForwarderLine(envText))
      assert.include(envText, "export GH_TOKEN=scro-github-main")
      assert.notInclude(envText, tokenA)
      const firstRec = yield* readAgentRecord(sys.paths.storeDir, "box1-claude")
      assert.strictEqual(firstRec?.token, tokenA)
      assert.isTrue(existsSync(sys.paths.servicePath))

      // Cross-user overwrite of box1-claude by bob is refused!
      const crossUser = yield* runCli(
        {
          url: "http://127.0.0.1:9",
          forwarderSystem: sys.layer,
          keys: scriptedKeys({ typed: [setupLine] }).layer,
        },
        "setup",
        "forwarder",
        "--user",
        "bob",
      )
      assert.strictEqual(crossUser.code, 1)
      assert.include(crossUser.err.join("\n"), "already forwarded for OS user agent")

      // --remove for bob (who owns 0 agents) does NOT tear down agent's forwarder!
      const removeBob = yield* runCli(
        { url: "http://127.0.0.1:9", forwarderSystem: sys.layer },
        "setup",
        "forwarder",
        "--user",
        "bob",
        "--remove",
      )
      assert.strictEqual(removeBob.code, 0)
      assert.include(removeBob.out.join("\n"), "Nothing was changed")
      assert.isTrue(existsSync(sys.paths.storeDir))
      assert.isTrue(existsSync(sys.paths.servicePath))

      // Even if agent deletes ~/.config/scro/env, scro setup env --connect refuses because status.json lists box1-claude!
      const agentMachine = Layer.succeed(
        AgentMachine,
        AgentMachine.of({ cwd: userHome, home: userHome, etc: "/etc", env: { HOME: userHome, USER: "agent", PATH: "/usr/bin:/bin" } }),
      )
      const connectBypass = yield* runCli(
        {
          url: "http://127.0.0.1:9",
          machine: Layer.succeed(
            AgentMachine,
            AgentMachine.of({ cwd: bobHome, home: bobHome, etc: "/etc", env: { HOME: bobHome, USER: "agent", PATH: "/usr/bin:/bin" } }),
          ),
          forwarderSystem: sys.layer,
          keys: scriptedKeys({ typed: [setupLine] }).layer,
        },
        "setup",
        "env",
        "--connect",
      )
      assert.strictEqual(connectBypass.code, 1)
      assert.include(connectBypass.err.join("\n"), "managed by the token forwarder for agent")

      // Re-mint for the same agent id keeps the forwarder secret (§4.5).
      const remintLine = `https://box1-claude:${tokenB}@127.0.0.1:${listener.port} ca-sha256=${ca.sha256}`
      const remint = yield* runCli(
        {
          url: "http://127.0.0.1:9",
          forwarderSystem: sys.layer,
          keys: scriptedKeys({ typed: [remintLine] }).layer,
        },
        "setup",
        "forwarder",
        "--user",
        "agent",
      )
      assert.strictEqual(remint.code, 0)
      const remintRec = yield* readAgentRecord(sys.paths.storeDir, "box1-claude")
      assert.strictEqual(remintRec?.token, tokenB)
      assert.strictEqual(remintRec?.secret_sha256, firstRec?.secret_sha256)

      // --new-secret rotates forwarder secret and keeps capability token without restarting a running service.
      const callsBeforeRotate = sys.calls.length
      const rotated = yield* runCli(
        { url: "http://127.0.0.1:9", forwarderSystem: sys.layer },
        "setup",
        "forwarder",
        "--user",
        "agent",
        "--new-secret",
      )
      assert.strictEqual(rotated.code, 0)
      assert.isFalse(sys.calls.slice(callsBeforeRotate).some((c) => c[0] === "systemctl" && c[1] === "restart"))
      const rotatedRec = yield* readAgentRecord(sys.paths.storeDir, "box1-claude")
      assert.strictEqual(rotatedRec?.token, tokenB)
      assert.notStrictEqual(rotatedRec?.secret_sha256, firstRec?.secret_sha256)
      assert.notStrictEqual(readFileSync(envFile, "utf8"), envText)

      // --agent mismatch on install is refused before writing anything.
      const mismatch = yield* runCli(
        {
          url: "http://127.0.0.1:9",
          forwarderSystem: sys.layer,
          keys: scriptedKeys({ typed: [setupLine] }).layer,
        },
        "setup",
        "forwarder",
        "--user",
        "agent",
        "--agent",
        "other-agent",
      )
      assert.strictEqual(mismatch.code, 1)
      assert.include(mismatch.err.join("\n"), "not other-agent")

      // Switching from direct env file: refuses reusing exact same capability token (including --stdin), warns on a fresh token.
      const migrateHome = mkdtempSync(join(tmpdir(), "scro-fw-mig-"))
      mkdirSync(join(migrateHome, ".config", "scro"), { recursive: true, mode: 0o700 })
      writeFileSync(
        join(migrateHome, ".config", "scro", "env"),
        `export HTTPS_PROXY=https://mig-agent:${tokenA}@127.0.0.1:${listener.port}\n`,
        { mode: 0o600 },
      )
      const migSys = makeTestForwarderSystem({
        platform: "darwin",
        uid: 0,
        users: { mig: { name: "mig", group: "staff", uid: 505, gid: 20, home: migrateHome } },
      })
      const sameTokenLine = `https://mig-agent:${tokenA}@127.0.0.1:${listener.port} ca-sha256=${ca.sha256}`
      const refusedSame = yield* runCli(
        {
          url: "http://127.0.0.1:9",
          forwarderSystem: migSys.layer,
          keys: scriptedKeys({ stdin: sameTokenLine }).layer,
        },
        "setup",
        "forwarder",
        "--user",
        "mig",
        "--stdin",
      )
      assert.strictEqual(refusedSame.code, 1)
      assert.include(refusedSame.err.join("\n"), "already holds this machine token")

      const freshTokenLine = `https://mig-agent:${tokenB}@127.0.0.1:${listener.port} ca-sha256=${ca.sha256}`
      const warnMigrated = yield* runCli(
        {
          url: "http://127.0.0.1:9",
          forwarderSystem: migSys.layer,
          keys: scriptedKeys({ stdin: freshTokenLine }).layer,
        },
        "setup",
        "forwarder",
        "--user",
        "mig",
        "--stdin",
      )
      assert.strictEqual(warnMigrated.code, 0)
      assert.include(warnMigrated.err.join("\n"), "revoke that old token on the vault page")
      // macOS _scro user creation picks the first free UID in 450..499 and locks down shell and home.
      const sysadminCall = migSys.calls.find((c) => c[0] === "sysadminctl" && c[1] === "-addUser")
      assert.deepStrictEqual(sysadminCall, [
        "sysadminctl",
        "-addUser",
        "_scro",
        "-UID",
        "452",
        "-shell",
        "/usr/bin/false",
        "-home",
        "/var/empty",
        "-roleAccount",
      ])
      assert.strictEqual(pickFreeDarwinRoleUid("_a 450\n_b 451\nroot 0\nagent 501\n"), 452)
      assert.isUndefined(
        pickFreeDarwinRoleUid(
          Array.from({ length: 50 }, (_, i) => `_u${i} ${450 + i}`).join("\n"),
        ),
      )
      // macOS initial install runs bootout, checks launchctl print, then bootstrap; --upgrade with binary change runs kickstart -k.
      const bootoutIdx = migSys.calls.findIndex((c) => c[0] === "launchctl" && c[1] === "bootout")
      const printIdx = migSys.calls.findIndex((c, i) => i > bootoutIdx && c[0] === "launchctl" && c[1] === "print")
      const bootstrapIdx = migSys.calls.findIndex((c, i) => i > printIdx && c[0] === "launchctl" && c[1] === "bootstrap")
      assert.isTrue(bootoutIdx >= 0 && printIdx > bootoutIdx && bootstrapIdx > printIdx)
      // The launch daemon's stderr goes to a log file that setup made.
      const migLog = migSys.paths.logPath ?? ""
      assert.include(readFileSync(migSys.paths.servicePath, "utf8"), `<key>StandardErrorPath</key>\n  <string>${migLog}</string>`)
      assert.isTrue(existsSync(migLog))
      // The last --remove on macOS deletes only the role account's record, not its home, /var/empty, which other system
      // accounts share, and only once launchd unloaded the service.
      const migRemoved = yield* runCli({ url: "http://127.0.0.1:9", forwarderSystem: migSys.layer }, "setup", "forwarder", "--user", "mig", "--remove")
      assert.strictEqual(migRemoved.code, 0, migRemoved.err.join("\n"))
      const deleteIdx = migSys.calls.findIndex((c) => c.join(" ") === "dscl . -delete /Users/_scro")
      assert.isTrue(deleteIdx > migSys.calls.findLastIndex((c) => c[0] === "launchctl" && c[1] === "print"))
      assert.isFalse(existsSync(migLog))

      // Doctor detects (a) version mismatch and (b) a capability token appended AFTER a forwarder line (multi-line HTTPS_PROXY).
      const status = yield* readForwarderStatus(sys.paths.statusPath)
      assert.isDefined(status)
      writeFileSync(
        sys.paths.statusPath,
        JSON.stringify({ version: "0.0.1-old", port: status?.port ?? 47200, agents: { "box1-claude": "agent" } }),
      )
      const multiLineEnv = `export HTTPS_PROXY=http://box1-claude:scrofw_dummy@localhost:47200\nexport HTTPS_PROXY=https://box1-claude:${tokenB}@127.0.0.1:${listener.port}\n`
      assert.isTrue(hasCapabilityTokenLine(multiLineEnv))
      writeFileSync(envFile, multiLineEnv, { mode: 0o600 })
      const doc = yield* runCli({ url: "http://127.0.0.1:9", machine: agentMachine, forwarderSystem: sys.layer }, "doctor")
      assert.strictEqual(doc.code, doctorFoundExitCode)
      assert.include(doc.out.join("\n"), "a machine token left in the env file of forwarded machine box1-claude")
      assert.include(doc.out.join("\n"), "runs scro v0.0.1-old")
      assert.include(doc.out.join("\n"), "sudo scro setup forwarder --user agent --upgrade")
      assert.notInclude(doc.out.join("\n"), tokenB)

      // --upgrade updates status.json version and binary_sha256; if a setup run copies a new binary
      // and fails before restarting, status.json keeps the old binary_sha256 so the next --upgrade still restarts.
      const beforeFailStatus = yield* readForwarderStatus(sys.paths.statusPath)
      const oldSha = beforeFailStatus?.binary_sha256
      writeFileSync(sys.paths.binaryPath, "#!/bin/sh\n# upgraded binary bytes v2\n", { mode: 0o755 })
      const callsBeforeUpgrade = sys.calls.length
      const upgraded = yield* runCli(
        { url: "http://127.0.0.1:9", forwarderSystem: sys.layer },
        "setup",
        "forwarder",
        "--user",
        "agent",
        "--upgrade",
      )
      assert.strictEqual(upgraded.code, 0)
      const upgradeCalls = sys.calls.slice(callsBeforeUpgrade)
      // Even though copyBinary saw identical bytes (source already overwritten / fake copy), binary_sha256 differed from status.json so restart ran.
      assert.isTrue(upgradeCalls.some((c) => c[0] === "systemctl" && c[1] === "restart" && c[2] === "scro-forwarder.service"))
      const afterUpgrade = yield* readForwarderStatus(sys.paths.statusPath)
      assert.notStrictEqual(afterUpgrade?.version, "0.0.1-old")
      assert.isDefined(afterUpgrade?.binary_sha256)
      assert.notStrictEqual(afterUpgrade?.binary_sha256, oldSha)

      // Partial --remove does not restart the service and preserves the running binary's version and binary_sha256.
      const partialHome = mkdtempSync(join(tmpdir(), "scro-fw-partial-"))
      const partialSys = makeTestForwarderSystem({
        platform: "linux",
        uid: 0,
        users: {
          agent1: { name: "agent1", group: "agent1", uid: 1001, gid: 1001, home: partialHome },
          agent2: { name: "agent2", group: "agent2", uid: 1002, gid: 1002, home: mkdtempSync(join(tmpdir(), "scro-fw-partial2-")) },
        },
      })
      const p1 = yield* runCli(
        {
          url: "http://127.0.0.1:9",
          forwarderSystem: partialSys.layer,
          keys: scriptedKeys({ stdin: `https://box-a1:${tokenA}@127.0.0.1:${listener.port} ca-sha256=${ca.sha256}` }).layer,
        },
        "setup",
        "forwarder",
        "--user",
        "agent1",
        "--stdin",
      )
      assert.strictEqual(p1.code, 0)
      const p2 = yield* runCli(
        {
          url: "http://127.0.0.1:9",
          forwarderSystem: partialSys.layer,
          keys: scriptedKeys({ stdin: `https://box-a2:${tokenB}@127.0.0.1:${listener.port} ca-sha256=${ca.sha256}` }).layer,
        },
        "setup",
        "forwarder",
        "--user",
        "agent2",
        "--stdin",
      )
      assert.strictEqual(p2.code, 0)
      writeFileSync(
        partialSys.paths.statusPath,
        JSON.stringify({
          version: "0.0.1-running",
          binary_sha256: "a".repeat(64),
          port: 47200,
          agents: { "box-a1": "agent1", "box-a2": "agent2" },
        }),
      )
      const pRem = yield* runCli(
        { url: "http://127.0.0.1:9", forwarderSystem: partialSys.layer },
        "setup",
        "forwarder",
        "--user",
        "agent2",
        "--remove",
      )
      assert.strictEqual(pRem.code, 0)
      const afterPartial = yield* readForwarderStatus(partialSys.paths.statusPath)
      assert.strictEqual(afterPartial?.version, "0.0.1-running")
      assert.strictEqual(afterPartial?.binary_sha256, "a".repeat(64))
      assert.deepStrictEqual(afterPartial?.agents, { "box-a1": "agent1" })

      // --remove cleans up socket unit, service, store, binary and user when no agents remain.
      const sockUnitPath = sys.paths.servicePath.replace(/\.service$/, ".socket")
      assert.isTrue(existsSync(sockUnitPath))
      const removed = yield* runCli(
        { url: "http://127.0.0.1:9", forwarderSystem: sys.layer },
        "setup",
        "forwarder",
        "--user",
        "agent",
        "--remove",
      )
      assert.strictEqual(removed.code, 0)
      assert.isFalse(existsSync(sys.paths.storeDir))
      assert.isFalse(existsSync(sys.paths.servicePath))
      assert.isFalse(existsSync(sockUnitPath))
      assert.isFalse(existsSync(sys.paths.binaryPath))
      assert.isTrue(sys.calls.some((c) => c[0] === "systemctl" && c[1] === "disable" && c[2] === "scro-forwarder.socket"))
      assert.isTrue(sys.calls.some((c) => c[0] === "userdel" && c[1] === "scro"))
      assert.include(removed.out.join("\n"), "scro setup env --connect")
    }).pipe(Effect.scoped),
  )

  describe("scro setup forwarder --refresh-ca", () => {
    it("checkProtectedStoreDir and readPrivateAgentRecord enforce non-symlink, owner, mode, filename, record ID and user bindings", async () => {
      const owner = {
        uid: typeof process.getuid === "function" ? process.getuid() : 0,
        gid: typeof process.getgid === "function" ? process.getgid() : 0,
      }
      // Fake PathCheckOps checks for root-owned parent chain + storeDir ownership/mode/type.
      const baseOps = (overrides: Record<string, { uid: number; gid: number; mode: number; isSymbolicLink?: boolean; isDirectory?: boolean; isFile?: boolean }> = {}) => ({
        lstat: async (p: string) => {
          const hit = overrides[p]
          if (hit !== undefined) return hit
          if (p === "/var/lib/scro/tokens") return { uid: 499, gid: 499, mode: 0o40700, isSymbolicLink: false, isDirectory: true, isFile: false }
          return { uid: 0, gid: 0, mode: 0o40755, isSymbolicLink: false, isDirectory: true, isFile: false }
        },
        readlink: async () => "",
      })
      assert.isUndefined(await checkProtectedStoreDir("/var/lib/scro/tokens", { uid: 499, gid: 499 }, baseOps()))
      assert.isDefined(
        await checkProtectedStoreDir(
          "/var/lib/scro/tokens",
          { uid: 499, gid: 499 },
          baseOps({ "/var/lib/scro": { uid: 1000, gid: 1000, mode: 0o40755, isSymbolicLink: false, isDirectory: true, isFile: false } }),
        ),
      )
      assert.isDefined(
        await checkProtectedStoreDir(
          "/var/lib/scro/tokens",
          { uid: 499, gid: 499 },
          baseOps({ "/var/lib/scro/tokens": { uid: 499, gid: 499, mode: 0o120777, isSymbolicLink: true, isDirectory: false, isFile: false } }),
        ),
      )
      assert.isDefined(
        await checkProtectedStoreDir(
          "/var/lib/scro/tokens",
          { uid: 499, gid: 499 },
          baseOps({ "/var/lib/scro/tokens": { uid: 1000, gid: 499, mode: 0o40700, isSymbolicLink: false, isDirectory: true, isFile: false } }),
        ),
      )
      assert.isDefined(
        await checkProtectedStoreDir(
          "/var/lib/scro/tokens",
          { uid: 499, gid: 499 },
          baseOps({ "/var/lib/scro/tokens": { uid: 499, gid: 1000, mode: 0o40700, isSymbolicLink: false, isDirectory: true, isFile: false } }),
        ),
      )
      assert.isDefined(
        await checkProtectedStoreDir(
          "/var/lib/scro/tokens",
          { uid: 499, gid: 499 },
          baseOps({ "/var/lib/scro/tokens": { uid: 499, gid: 499, mode: 0o40750, isSymbolicLink: false, isDirectory: true, isFile: false } }),
        ),
      )

      const dir = mkdtempSync(join(tmpdir(), "scro-fw-priv-"))
      try {
        const storeDir = join(dir, "tokens")
        mkdirSync(storeDir, { mode: 0o700 })
        assert.isUndefined(await checkStoreDirEntry(storeDir, owner))
        const linkStore = join(dir, "tokens-link")
        symlinkSync(storeDir, linkStore)
        assert.include((await checkStoreDirEntry(linkStore, owner)) ?? "", "symlink")

        const validRec = {
          agent_id: "box-a",
          proxy_host: "127.0.0.1",
          proxy_port: 8443,
          token: tokenA,
          ca_pem: "PEM",
          secret_sha256: hashForwarderSecret(newForwarderSecret()),
          user: "agent",
        }
        const recPath = join(storeDir, "box-a.json")
        writeFileSync(recPath, JSON.stringify(validRec), { mode: 0o600 })
        const ok = await Effect.runPromise(readPrivateAgentRecord(storeDir, "box-a.json", owner))
        assert.deepStrictEqual(ok, { record: validRec, mode: 0o600 })

        // Wrong expected uid/gid rejected.
        const wrongUid = await Effect.runPromise(Effect.flip(readPrivateAgentRecord(storeDir, "box-a.json", { uid: owner.uid + 1, gid: owner.gid })))
        assert.include(wrongUid, "uid")
        const wrongGid = await Effect.runPromise(Effect.flip(readPrivateAgentRecord(storeDir, "box-a.json", { uid: owner.uid, gid: owner.gid + 1 })))
        assert.include(wrongGid, "gid")

        // Mode 0400 is accepted (preserving mode 0400); permissive or unreadable modes (0640, 0700, 0200, 0000) are rejected.
        chmodSync(recPath, 0o400)
        const okReadOnly = await Effect.runPromise(readPrivateAgentRecord(storeDir, "box-a.json", owner))
        assert.deepStrictEqual(okReadOnly, { record: validRec, mode: 0o400 })
        for (const badPerm of [0o640, 0o700, 0o200, 0o000]) {
          chmodSync(recPath, badPerm)
          const badMode = await Effect.runPromise(Effect.flip(readPrivateAgentRecord(storeDir, "box-a.json", owner)))
          assert.isTrue(
            badMode.includes("expected 0600 or 0400") || badMode.includes("EACCES"),
            `mode ${badPerm.toString(8)}: ${badMode}`,
          )
        }
        chmodSync(recPath, 0o600)

        // Unsupported extra JSON field rejected without echoing key or value.
        writeFileSync(
          join(storeDir, "extra-field.json"),
          JSON.stringify({ ...validRec, agent_id: "extra-field", SECRET_EXTRA_KEY: "SECRET_EXTRA_VAL" }),
          { mode: 0o600 },
        )
        const extraErr = await Effect.runPromise(Effect.flip(readPrivateAgentRecord(storeDir, "extra-field.json", owner)))
        assert.include(extraErr, "unsupported field")
        assert.include(extraErr, "extra-field.json")
        assert.notInclude(extraErr, "SECRET_EXTRA_KEY")
        assert.notInclude(extraErr, "SECRET_EXTRA_VAL")
        rmSync(join(storeDir, "extra-field.json"))

        // Symlink record rejected via O_NOFOLLOW.
        symlinkSync(recPath, join(storeDir, "sym-box.json"))
        const symErr = await Effect.runPromise(Effect.flip(readPrivateAgentRecord(storeDir, "sym-box.json", owner)))
        assert.include(symErr, "symlink")
        rmSync(join(storeDir, "sym-box.json"))

        // Non-regular file (directory) rejected.
        mkdirSync(join(storeDir, "dir-box.json"), { mode: 0o600 })
        const dirErr = await Effect.runPromise(Effect.flip(readPrivateAgentRecord(storeDir, "dir-box.json", owner)))
        assert.include(dirErr, "not a regular file")
        rmSync(join(storeDir, "dir-box.json"), { recursive: true })

        // Filename / record agent_id mismatch rejected without echoing unvalidated JSON field value.
        writeFileSync(join(storeDir, "other-name.json"), JSON.stringify({ ...validRec, agent_id: "SECRET_UNVALIDATED_ID" }), { mode: 0o600 })
        const mismatchErr = await Effect.runPromise(Effect.flip(readPrivateAgentRecord(storeDir, "other-name.json", owner)))
        assert.include(mismatchErr, "mismatched agent_id")
        assert.include(mismatchErr, "other-name.json")
        assert.notInclude(mismatchErr, "SECRET_UNVALIDATED_ID")
        rmSync(join(storeDir, "other-name.json"))

        // Invalid OS user rejected without echoing unvalidated JSON field value.
        writeFileSync(join(storeDir, "bad-user.json"), JSON.stringify({ ...validRec, agent_id: "bad-user", user: "../SECRET_USER" }), { mode: 0o600 })
        const userErr = await Effect.runPromise(Effect.flip(readPrivateAgentRecord(storeDir, "bad-user.json", owner)))
        assert.include(userErr, "invalid user field")
        assert.include(userErr, "bad-user.json")
        assert.notInclude(userErr, "SECRET_USER")
        rmSync(join(storeDir, "bad-user.json"))

        // Mode 0755 storeDir rejected.
        chmodSync(storeDir, 0o755)
        assert.include((await checkStoreDirEntry(storeDir, owner)) ?? "", "expected 0700")
        // Verify inspect-home-endpoints returns only endpoint metadata (never secrets/tokens), skips forwarder URLs, and rejects symlinks.
        const metaHome = mkdtempSync(join(tmpdir(), "scro-fw-meta-"))
        try {
          // Missing ~/.config/scro returns empty without creating directory.
          const emptyRes = await executeUserHomeOp({ op: "inspect-home-endpoints", home: metaHome })
          assert.deepStrictEqual(emptyRes, { ok: true, directEndpoints: [] })
          assert.isFalse(existsSync(join(metaHome, ".config", "scro")))

          const metaDir = join(metaHome, ".config", "scro")
          mkdirSync(metaDir, { recursive: true, mode: 0o700 })
          const metaFwSecret = newForwarderSecret()
          writeFileSync(join(metaDir, "env"), `export HTTPS_PROXY=${formatForwarderUrl("box-a", metaFwSecret, 47200)}\nexport https_proxy="$HTTPS_PROXY"\n`, { mode: 0o600 })
          writeFileSync(join(metaDir, "env.direct-one"), `export HTTPS_PROXY=https://direct-one:${tokenB}@other-proxy.example.com:8443\n`, { mode: 0o600 })
          writeFileSync(join(metaDir, "env.direct-lower"), `export https_proxy=https://direct-lower:${tokenB}@lower-proxy.example.com:9443\n`, { mode: 0o600 })
          writeFileSync(join(metaDir, "env.direct-bare"), `https_proxy='https://direct-bare:${tokenB}@bare-proxy.example.com'\n`, { mode: 0o600 })
          const metaRes = await executeUserHomeOp({ op: "inspect-home-endpoints", home: metaHome })
          assert.deepStrictEqual(metaRes, {
            ok: true,
            directEndpoints: [
              { file: "env.direct-bare", agent: "direct-bare", host: "bare-proxy.example.com", port: 443 },
              { file: "env.direct-lower", agent: "direct-lower", host: "lower-proxy.example.com", port: 9443 },
              { file: "env.direct-one", agent: "direct-one", host: "other-proxy.example.com", port: 8443 },
            ],
          })
          const metaSerialized = JSON.stringify(metaRes)
          assert.notInclude(metaSerialized, tokenB)
          assert.notInclude(metaSerialized, metaFwSecret)

          // Unparseable/shell-expanded proxy values and non-empty profiles without a recognizable proxy line fail closed without leaking values.
          for (const badBody of [
            `export https_proxy="$OTHER_PROXY"\n`,
            `export https_proxy="$HTTPS_PROXY"\n`,
            `export FOO=1 https_proxy=https://direct-x:${tokenB}@x.example.com:8443\n`,
            `export https_proxy=http://not-forwarder.example.com:8080\n`,
            `eval "export https_proxy=https://hidden:${tokenB}@hidden.example.com:8443"\n`,
          ]) {
            writeFileSync(join(metaDir, "env.unknown"), badBody, { mode: 0o600 })
            const badRes = await executeUserHomeOp({ op: "inspect-home-endpoints", home: metaHome })
            assert.isFalse(badRes.ok)
            if (!badRes.ok) {
              assert.include(badRes.error, "could not determine proxy endpoint")
              assert.notInclude(badRes.error, tokenB)
              assert.notInclude(badRes.error, "hidden.example.com")
            }
          }
          rmSync(join(metaDir, "env.unknown"))

          // Symlink env file fails closed.
          symlinkSync(join(metaDir, "env.direct-one"), join(metaDir, "env.link"))
          const symHomeRes = await executeUserHomeOp({ op: "inspect-home-endpoints", home: metaHome })
          assert.isFalse(symHomeRes.ok)
        } finally {
          rmSync(metaHome, { recursive: true, force: true })
        }
      } finally {
        rmSync(dir, { recursive: true, force: true })
      }
    })

    it.effect("refuses invalid pins, combined modes, and unsafe helper or store before privileged reads", () =>
      Effect.gen(function* () {
        const home = mkdtempSync(join(tmpdir(), "scro-fw-ref-val-"))
        let readCount = 0
        const sys = makeTestForwarderSystem({
          platform: "linux",
          users: {
            agent: { name: "agent", group: "agent", uid: 1000, gid: 1000, groups: ["agent"], home },
            scro: { name: "scro", group: "scro", uid: 499, gid: 499, shell: "/usr/sbin/nologin", home: "/nonexistent" },
          },
          onListPrivateRecords: () => {
            readCount++
          },
        })
        try {
          mkdirSync(sys.paths.storeDir, { recursive: true, mode: 0o700 })
          const goodSha = "a".repeat(64)
          for (const args of [
            ["setup", "forwarder", "--user", "agent", "--refresh-ca", goodSha, "--stdin"],
            ["setup", "forwarder", "--user", "agent", "--refresh-ca", goodSha, "--new-secret"],
            ["setup", "forwarder", "--user", "agent", "--refresh-ca", goodSha, "--upgrade"],
            ["setup", "forwarder", "--user", "agent", "--refresh-ca", goodSha, "--remove"],
            ["setup", "forwarder", "--user", "agent", "--refresh-ca", "not-a-sha"],
            ["setup", "forwarder", "--user", "agent", "--refresh-ca", "A".repeat(64)],
            ["setup", "forwarder", "--user", "agent", "--refresh-ca", `ca-sha256=${goodSha}`],
          ]) {
            const r = yield* runCli({ url: "http://127.0.0.1:9", forwarderSystem: sys.layer }, ...args)
            assert.strictEqual(r.code, 1, args.join(" "))
          }
          assert.strictEqual(readCount, 0, "invalid mode/pin must not trigger privileged reads")

          // Unsafe installed helper binary refused before privileged reads.
          const badHelper = makeTestForwarderSystem({
            platform: "linux",
            rootPathErr: "/opt/scro/scro is owned by uid 1000, not root",
            users: {
              agent: { name: "agent", group: "agent", uid: 1000, gid: 1000, groups: ["agent"], home },
              scro: { name: "scro", group: "scro", uid: 499, gid: 499, shell: "/usr/sbin/nologin", home: "/nonexistent" },
            },
            onListPrivateRecords: () => {
              readCount++
            },
          })
          const rHelper = yield* runCli(
            { url: "http://127.0.0.1:9", forwarderSystem: badHelper.layer },
            "setup",
            "forwarder",
            "--user",
            "agent",
            "--refresh-ca",
            goodSha,
          )
          assert.strictEqual(rHelper.code, 1)
          assert.include(rHelper.err.join("\n"), "not root")
          assert.strictEqual(readCount, 0)
          rmSync(badHelper.root, { recursive: true, force: true })

          // Unsafe protected store refused before privileged reads.
          const badStore = makeTestForwarderSystem({
            platform: "linux",
            protectedStoreErr: "/var/lib/scro/tokens has mode 755; expected 0700",
            users: {
              agent: { name: "agent", group: "agent", uid: 1000, gid: 1000, groups: ["agent"], home },
              scro: { name: "scro", group: "scro", uid: 499, gid: 499, shell: "/usr/sbin/nologin", home: "/nonexistent" },
            },
            onListPrivateRecords: () => {
              readCount++
            },
          })
          const rStore = yield* runCli(
            { url: "http://127.0.0.1:9", forwarderSystem: badStore.layer },
            "setup",
            "forwarder",
            "--user",
            "agent",
            "--refresh-ca",
            goodSha,
          )
          assert.strictEqual(rStore.code, 1)
          assert.include(rStore.err.join("\n"), "expected 0700")
          assert.strictEqual(readCount, 0)
          rmSync(badStore.root, { recursive: true, force: true })
        } finally {
          rmSync(home, { recursive: true, force: true })
          rmSync(sys.root, { recursive: true, force: true })
        }
      }),
    )

    it.effect("rotates synthetic old to new CA, preserves token/secret/files/other user, keeps established tunnel alive, and new tunnel succeeds after reload", () =>
      Effect.gen(function* () {
        const oldCa = testProxyCA(["IP:127.0.0.1"])
        const newCa = testProxyCA(["IP:127.0.0.1"])
        const oldLeaf = oldCa.leaves[0]
        const newLeaf = newCa.leaves[0]
        if (oldLeaf === undefined || newLeaf === undefined) return assert.fail("no leaf")

        let activeCa: "old" | "new" = "old"
        const seenTlsData: Array<string> = []
        const seenAuths: Array<string> = []
        const upstreamServer = createTlsServer(
          {
            key: oldLeaf.key,
            cert: `${oldLeaf.cert}${oldCa.pem}`,
          },
          (sock) => {
            let buf = Buffer.alloc(0)
            const onData = (chunk: Buffer) => {
              buf = Buffer.concat([buf, chunk])
              seenTlsData.push(chunk.toString("latin1"))
              const end = buf.indexOf("\r\n\r\n")
              if (end < 0) return
              sock.removeListener("data", onData)
              const lines = buf.subarray(0, end).toString("latin1").split("\r\n")
              const auth = lines.find((l) => /^proxy-authorization:/i.test(l)) ?? ""
              seenAuths.push(auth)
              sock.write("HTTP/1.1 200 Connection Established\r\n\r\n")
              const rest = buf.subarray(end + 4)
              if (rest.length > 0) sock.write(rest)
              sock.on("data", (d: Buffer) => sock.write(d))
            }
            sock.on("data", onData)
          },
        )
        const upstreamPort = yield* Effect.promise(
          () =>
            new Promise<number>((resolve, reject) => {
              upstreamServer.once("error", reject)
              upstreamServer.listen(0, "127.0.0.1", () => {
                const addr = upstreamServer.address()
                resolve(typeof addr === "object" && addr !== null ? addr.port : 0)
              })
            }),
        )

        const home = mkdtempSync(join(tmpdir(), "scro-fw-rotca-home-"))
        const otherHome = mkdtempSync(join(tmpdir(), "scro-fw-rotca-other-"))
        const sys = makeTestForwarderSystem({
          platform: "linux",
          users: {
            agent: { name: "agent", group: "agent", uid: 1000, gid: 1000, groups: ["agent"], home },
            other: { name: "other", group: "other", uid: 1001, gid: 1001, groups: ["other"], home: otherHome },
            scro: { name: "scro", group: "scro", uid: 499, gid: 499, shell: "/usr/sbin/nologin", home: "/nonexistent" },
          },
        })
        let fw: Awaited<ReturnType<typeof startForwarderServer>> | undefined
        let established: Socket | undefined
        try {
          mkdirSync(sys.paths.storeDir, { recursive: true, mode: 0o700 })
          mkdirSync(dirname(sys.paths.binaryPath), { recursive: true, mode: 0o755 })
          mkdirSync(dirname(sys.paths.servicePath), { recursive: true, mode: 0o755 })
          mkdirSync(join(home, ".config", "scro"), { recursive: true, mode: 0o700 })

          const secretA = newForwarderSecret()
          const secretOther = newForwarderSecret()
          const startedFw = yield* Effect.promise(() =>
            startForwarderServer({
              port: 0,
              storeDir: sys.paths.storeDir,
              ipv4Only: true,
              resolveUserUid: async () => process.getuid?.(),
            }),
          )
          fw = startedFw

          const configBytes = `${JSON.stringify({ port: startedFw.port }, null, 2)}\n`
          const statusBytes = `${JSON.stringify({ version: packageJson.version, port: startedFw.port, agents: { "box-a": "agent", "other-box": "other" } }, null, 2)}\n`
          const serviceBytes = "[Unit]\nDescription=sentinel-service\n"
          const runnerBytes = "#!/bin/sh\n# sentinel-runner\n"
          const envBytes = `export HTTPS_PROXY=${formatForwarderUrl("box-a", secretA, startedFw.port)}\nexport GH_TOKEN=scro-github-main\n`
          const otherRecordBytes = `${JSON.stringify({
            agent_id: "other-box",
            proxy_host: "other-proxy.example.com",
            proxy_port: 8443,
            token: tokenB,
            ca_pem: oldCa.pem,
            secret_sha256: hashForwarderSecret(secretOther),
            user: "other",
          }, null, 2)}\n`

          writeFileSync(forwarderConfigPath(sys.paths.storeDir), configBytes, { mode: 0o600 })
          writeFileSync(sys.paths.statusPath, statusBytes, { mode: 0o644 })
          writeFileSync(sys.paths.servicePath, serviceBytes, { mode: 0o644 })
          writeFileSync(sys.paths.binaryPath, runnerBytes, { mode: 0o755 })
          writeFileSync(join(home, ".config", "scro", "env"), envBytes, { mode: 0o600 })
          writeFileSync(join(home, ".config", "scro", "ca.pem"), oldCa.pem, { mode: 0o644 })
          writeFileSync(
            agentRecordPath(sys.paths.storeDir, "box-a"),
            `${JSON.stringify({
              agent_id: "box-a",
              proxy_host: "127.0.0.1",
              proxy_port: upstreamPort,
              token: tokenA,
              ca_pem: oldCa.pem,
              secret_sha256: hashForwarderSecret(secretA),
              user: "agent",
            }, null, 2)}\n`,
            { mode: 0o600 },
          )
          writeFileSync(agentRecordPath(sys.paths.storeDir, "other-box"), otherRecordBytes, { mode: 0o600 })

          // Wait briefly so the watcher reloads the written records, then open an established tunnel on oldCA.
          const openTunnel = (secret: string) =>
            new Promise<{ readonly sock: Socket; readonly head: string }>((resolve, reject) => {
              const sock = connect(startedFw.port, "127.0.0.1", () => {
                const auth = Buffer.from(`box-a:${secret}`, "utf8").toString("base64")
                sock.write(`CONNECT api.github.com:443 HTTP/1.1\r\nHost: api.github.com:443\r\nProxy-Authorization: Basic ${auth}\r\n\r\n`)
              })
              let buf = Buffer.alloc(0)
              const onData = (c: Buffer) => {
                buf = Buffer.concat([buf, c])
                const end = buf.indexOf("\r\n\r\n")
                if (end >= 0) {
                  sock.removeListener("data", onData)
                  sock.removeListener("error", reject)
                  resolve({ sock, head: buf.subarray(0, end).toString("latin1") })
                }
              }
              sock.on("data", onData)
              sock.once("error", reject)
            })

          const waitFor200 = async () => {
            const deadline = Date.now() + 3000
            while (Date.now() < deadline) {
              const res = await openTunnel(secretA)
              if (res.head.startsWith("HTTP/1.1 200")) return res.sock
              res.sock.destroy()
              await new Promise((r) => setTimeout(r, 80))
            }
            throw new Error("forwarder did not establish tunnel within 3s")
          }

          const establishedSock = yield* Effect.promise(waitFor200)
          established = establishedSock
          establishedSock.write("ping-before-rotation")
          const echoBefore = yield* Effect.promise(() => readUntil(establishedSock, (b) => b.includes("ping-before-rotation")))
          assert.include(echoBefore.toString("utf8"), "ping-before-rotation")

          // Rotate upstream TLS server to newCA; existing established tunnel keeps its TLS session.
          activeCa = "new"
          upstreamServer.setSecureContext({ key: newLeaf.key, cert: `${newLeaf.cert}${newCa.pem}` })
          assert.strictEqual(activeCa, "new")

          // New tunnel fails with 502 while private pin is still oldCA.
          const stale = yield* Effect.promise(() => openTunnel(secretA))
          assert.include(stale.head, "502 Bad Gateway")
          stale.sock.destroy()

          // Refresh CA: verify ZERO application bytes (and no capability token) are sent on the CA fetch.
          const dataCountBefore = seenTlsData.length
          const callsBefore = sys.calls.length
          const refreshed = yield* runCli(
            { url: "http://127.0.0.1:9", forwarderSystem: sys.layer },
            "setup",
            "forwarder",
            "--user",
            "agent",
            "--refresh-ca",
            newCa.sha256,
          )
          assert.strictEqual(refreshed.code, 0, refreshed.err.join("\n"))
          assert.strictEqual(seenTlsData.length, dataCountBefore, "CA fetch must send zero bytes and no capability token")
          // Only sudo -l -U check ran; zero systemctl/launchctl/useradd calls.
          const newCalls = sys.calls.slice(callsBefore)
          assert.isTrue(newCalls.every((c) => c[0] === "sudo"), `unexpected system calls: ${JSON.stringify(newCalls)}`)

          // Private record updated ONLY ca_pem; token, secret_sha256, destination and user preserved.
          const updatedRec = yield* readAgentRecord(sys.paths.storeDir, "box-a")
          assert.isDefined(updatedRec)
          assert.strictEqual(updatedRec?.ca_pem, newCa.pem)
          assert.strictEqual(updatedRec?.token, tokenA)
          assert.strictEqual(updatedRec?.secret_sha256, hashForwarderSecret(secretA))
          assert.strictEqual(updatedRec?.proxy_host, "127.0.0.1")
          assert.strictEqual(updatedRec?.proxy_port, upstreamPort)
          assert.strictEqual(updatedRec?.user, "agent")

          // Home CA and certs directory updated to newCA.
          assert.strictEqual(readFileSync(join(home, ".config", "scro", "ca.pem"), "utf8"), newCa.pem)
          const newHash = subjectHash(newCa.pem)
          assert.isDefined(newHash)
          assert.strictEqual(readlinkSync(join(home, ".config", "scro", "certs")), `certs.${newHash}`)
          assert.strictEqual(readFileSync(join(home, ".config", "scro", `certs.${newHash}`, `${newHash}.0`), "utf8"), newCa.pem)

          // Env, config, status, service, runner, and unrelated user's record stay byte-for-byte untouched.
          assert.strictEqual(readFileSync(join(home, ".config", "scro", "env"), "utf8"), envBytes)
          assert.strictEqual(readFileSync(forwarderConfigPath(sys.paths.storeDir), "utf8"), configBytes)
          assert.strictEqual(readFileSync(sys.paths.statusPath, "utf8"), statusBytes)
          assert.strictEqual(readFileSync(sys.paths.servicePath, "utf8"), serviceBytes)
          assert.strictEqual(readFileSync(sys.paths.binaryPath, "utf8"), runnerBytes)
          assert.strictEqual(readFileSync(agentRecordPath(sys.paths.storeDir, "other-box"), "utf8"), otherRecordBytes)

          // Established tunnel retained its TLS state and keeps carrying data.
          establishedSock.write("ping-after-rotation")
          const echoAfter = yield* Effect.promise(() => readUntil(establishedSock, (b) => b.includes("ping-after-rotation")))
          assert.include(echoAfter.toString("utf8"), "ping-after-rotation")

          // New tunnel succeeds with the exact same token and local forwarder secret after forwarder reloads the store.
          const afterSock = yield* Effect.promise(waitFor200)
          afterSock.write("hello-new-ca")
          const echoNew = yield* Effect.promise(() => readUntil(afterSock, (b) => b.includes("hello-new-ca")))
          assert.include(echoNew.toString("utf8"), "hello-new-ca")
          afterSock.destroy()
          assert.isTrue(
            seenAuths.at(-1)?.includes(Buffer.from(`box-a:${tokenA}`, "utf8").toString("base64")) === true,
            "new tunnel must still attach the preserved capability token",
          )
        } finally {
          established?.destroy()
          const toClose = fw
          if (toClose !== undefined) yield* Effect.promise(() => toClose.close())
          yield* Effect.promise(() => new Promise<void>((r) => upstreamServer.close(() => r())))
          rmSync(home, { recursive: true, force: true })
          rmSync(otherHome, { recursive: true, force: true })
          rmSync(sys.root, { recursive: true, force: true })
        }
      }),
    )

    it.effect("covers wrong hash, wrong/ambiguous selection, same-endpoint records, conflicting endpoints, record mutation before publication, and cert-dir failure recovery", () =>
      Effect.gen(function* () {
        const oldCa = testProxyCA(["IP:127.0.0.1"])
        const newCa = testProxyCA(["IP:127.0.0.1"])
        const wrongHostCa = testProxyCA(["DNS:other.example.com"])
        const newLeaf = newCa.leaves[0]
        const wrongHostLeaf = wrongHostCa.leaves[0]
        if (newLeaf === undefined || wrongHostLeaf === undefined) return assert.fail("no leaf")
        const listener = yield* serveProxyTLS(newLeaf, newCa.pem)
        const wrongHostListener = yield* serveProxyTLS(wrongHostLeaf, wrongHostCa.pem)

        const home = mkdtempSync(join(tmpdir(), "scro-fw-cases-home-"))
        const otherHome = mkdtempSync(join(tmpdir(), "scro-fw-cases-other-"))
        let failStoreWrite = false
        const sys = makeTestForwarderSystem({
          platform: "linux",
          users: {
            agent: { name: "agent", group: "agent", uid: 1000, gid: 1000, groups: ["agent"], home },
            other: { name: "other", group: "other", uid: 1001, gid: 1001, groups: ["other"], home: otherHome },
            scro: { name: "scro", group: "scro", uid: 499, gid: 499, shell: "/usr/sbin/nologin", home: "/nonexistent" },
          },
          writeStoreJson: (p, v, m, o) =>
            failStoreWrite ? Effect.fail("simulated disk full") : writeJsonAtomically(p, v, m, o),
        })
        try {
          mkdirSync(sys.paths.storeDir, { recursive: true, mode: 0o700 })
          mkdirSync(join(home, ".config", "scro"), { recursive: true, mode: 0o700 })
          writeFileSync(join(home, ".config", "scro", "ca.pem"), oldCa.pem, { mode: 0o644 })

          const writeRec = (id: string, user: string, port: number, caPem: string) =>
            writeFileSync(
              agentRecordPath(sys.paths.storeDir, id),
              `${JSON.stringify({
                agent_id: id,
                proxy_host: "127.0.0.1",
                proxy_port: port,
                token: tokenA,
                ca_pem: caPem,
                secret_sha256: hashForwarderSecret(newForwarderSecret()),
                user,
              }, null, 2)}\n`,
              { mode: 0o600 },
            )

          // 1. No records for user -> refused.
          writeRec("other-box", "other", listener.port, oldCa.pem)
          const rNone = yield* runCli(
            { url: "http://127.0.0.1:9", forwarderSystem: sys.layer },
            "setup",
            "forwarder",
            "--user",
            "agent",
            "--refresh-ca",
            newCa.sha256,
          )
          assert.strictEqual(rNone.code, 1)
          assert.include(rNone.err.join("\n"), "no forwarded machine names found")

          // 2. Selecting another user's agent -> refused, other user's record untouched.
          const rWrongUser = yield* runCli(
            { url: "http://127.0.0.1:9", forwarderSystem: sys.layer },
            "setup",
            "forwarder",
            "--user",
            "agent",
            "--agent",
            "other-box",
            "--refresh-ca",
            newCa.sha256,
          )
          assert.strictEqual(rWrongUser.code, 1)
          assert.strictEqual((yield* readAgentRecord(sys.paths.storeDir, "other-box"))?.ca_pem, oldCa.pem)

          // 3. Wrong hash -> refused before any writes.
          writeRec("box-a", "agent", listener.port, oldCa.pem)
          const rWrongHash = yield* runCli(
            { url: "http://127.0.0.1:9", forwarderSystem: sys.layer },
            "setup",
            "forwarder",
            "--user",
            "agent",
            "--refresh-ca",
            oldCa.sha256,
          )
          assert.strictEqual(rWrongHash.code, 1)
          assert.include(rWrongHash.err.join("\n"), "in --refresh-ca")
          assert.strictEqual((yield* readAgentRecord(sys.paths.storeDir, "box-a"))?.ca_pem, oldCa.pem)
          assert.strictEqual(readFileSync(join(home, ".config", "scro", "ca.pem"), "utf8"), oldCa.pem)

          // 4. Leaf host mismatch -> refused before any writes.
          writeRec("box-a", "agent", wrongHostListener.port, oldCa.pem)
          const rWrongHost = yield* runCli(
            { url: "http://127.0.0.1:9", forwarderSystem: sys.layer },
            "setup",
            "forwarder",
            "--user",
            "agent",
            "--refresh-ca",
            wrongHostCa.sha256,
          )
          assert.strictEqual(rWrongHost.code, 1)
          assert.include(rWrongHost.err.join("\n"), "did not issue for 127.0.0.1")
          assert.strictEqual((yield* readAgentRecord(sys.paths.storeDir, "box-a"))?.ca_pem, oldCa.pem)
          writeRec("box-a", "agent", listener.port, oldCa.pem)

          // 5. Conflicting endpoint for same user -> refused even with --agent, before writes.
          writeRec("box-conflict", "agent", wrongHostListener.port, oldCa.pem)
          const rConflict = yield* runCli(
            { url: "http://127.0.0.1:9", forwarderSystem: sys.layer },
            "setup",
            "forwarder",
            "--user",
            "agent",
            "--agent",
            "box-a",
            "--refresh-ca",
            newCa.sha256,
          )
          assert.strictEqual(rConflict.code, 1)
          assert.include(rConflict.err.join("\n"), "another configured proxy endpoint")
          assert.strictEqual((yield* readAgentRecord(sys.paths.storeDir, "box-a"))?.ca_pem, oldCa.pem)
          assert.strictEqual(readFileSync(join(home, ".config", "scro", "ca.pem"), "utf8"), oldCa.pem)
          rmSync(agentRecordPath(sys.paths.storeDir, "box-conflict"))

          // 5b. Mixed direct and forwarded profiles in the same home:
          // - conflicting direct profile endpoint is refused before writes (without leaking its token);
          // - same-endpoint direct profile is allowed; unrelated user's direct/forwarded profiles stay untouched.
          const otherScroDir = join(otherHome, ".config", "scro")
          mkdirSync(otherScroDir, { recursive: true, mode: 0o700 })
          const otherDirectEnv = `export HTTPS_PROXY=https://other-direct:${tokenB}@unrelated-proxy.example.com:8443\n`
          writeFileSync(join(otherScroDir, "env"), otherDirectEnv, { mode: 0o600 })
          writeFileSync(join(otherScroDir, "ca.pem"), oldCa.pem, { mode: 0o644 })

          const conflictingDirectPath = join(home, ".config", "scro", "env.direct-other")
          const conflictingDirectBody = `export HTTPS_PROXY=https://direct-other:${tokenB}@other-proxy.example.com:8443\n`
          writeFileSync(conflictingDirectPath, conflictingDirectBody, { mode: 0o600 })
          const rDirectConflict = yield* runCli(
            { url: "http://127.0.0.1:9", forwarderSystem: sys.layer },
            "setup",
            "forwarder",
            "--user",
            "agent",
            "--refresh-ca",
            newCa.sha256,
          )
          assert.strictEqual(rDirectConflict.code, 1)
          assert.include(rDirectConflict.err.join("\n"), "another configured proxy endpoint")
          assert.include(rDirectConflict.err.join("\n"), "direct env.direct-other")
          assert.notInclude(rDirectConflict.err.join("\n"), tokenB)
          assert.strictEqual((yield* readAgentRecord(sys.paths.storeDir, "box-a"))?.ca_pem, oldCa.pem)
          assert.strictEqual(readFileSync(join(home, ".config", "scro", "ca.pem"), "utf8"), oldCa.pem)
          rmSync(conflictingDirectPath)

          // Lowercase https_proxy direct profile targeting another endpoint is also refused before writes without leaking its token.
          const conflictingLowerPath = join(home, ".config", "scro", "env.direct-lower")
          writeFileSync(conflictingLowerPath, `export https_proxy=https://direct-lower:${tokenB}@other-proxy.example.com:8443\n`, { mode: 0o600 })
          const rLowerConflict = yield* runCli(
            { url: "http://127.0.0.1:9", forwarderSystem: sys.layer },
            "setup",
            "forwarder",
            "--user",
            "agent",
            "--refresh-ca",
            newCa.sha256,
          )
          assert.strictEqual(rLowerConflict.code, 1)
          assert.include(rLowerConflict.err.join("\n"), "another configured proxy endpoint")
          assert.include(rLowerConflict.err.join("\n"), "direct env.direct-lower")
          assert.notInclude(rLowerConflict.err.join("\n"), tokenB)
          assert.strictEqual((yield* readAgentRecord(sys.paths.storeDir, "box-a"))?.ca_pem, oldCa.pem)
          assert.strictEqual(readFileSync(join(home, ".config", "scro", "ca.pem"), "utf8"), oldCa.pem)
          rmSync(conflictingLowerPath)

          // Same-endpoint direct profiles (both HTTPS_PROXY and lowercase https_proxy) in the same home are compatible,
          // while unrelated user's profiles stay untouched.
          const sameDirectPath = join(home, ".config", "scro", "env.direct-same")
          const sameDirectBody = `export HTTPS_PROXY=https://direct-same:${tokenB}@127.0.0.1:${listener.port}\n`
          const sameLowerPath = join(home, ".config", "scro", "env.direct-lower-same")
          const sameLowerBody = `export https_proxy=https://direct-lower-same:${tokenB}@127.0.0.1:${listener.port}\n`
          writeFileSync(sameDirectPath, sameDirectBody, { mode: 0o600 })
          writeFileSync(sameLowerPath, sameLowerBody, { mode: 0o600 })
          const rDirectSame = yield* runCli(
            { url: "http://127.0.0.1:9", forwarderSystem: sys.layer },
            "setup",
            "forwarder",
            "--user",
            "agent",
            "--refresh-ca",
            newCa.sha256,
          )
          assert.strictEqual(rDirectSame.code, 0, rDirectSame.err.join("\n"))
          assert.strictEqual((yield* readAgentRecord(sys.paths.storeDir, "box-a"))?.ca_pem, newCa.pem)
          assert.strictEqual(readFileSync(join(home, ".config", "scro", "ca.pem"), "utf8"), newCa.pem)
          assert.strictEqual(readFileSync(sameDirectPath, "utf8"), sameDirectBody)
          assert.strictEqual(readFileSync(sameLowerPath, "utf8"), sameLowerBody)
          assert.strictEqual(readFileSync(join(otherScroDir, "env"), "utf8"), otherDirectEnv)
          assert.strictEqual(readFileSync(join(otherScroDir, "ca.pem"), "utf8"), oldCa.pem)
          assert.strictEqual((yield* readAgentRecord(sys.paths.storeDir, "other-box"))?.ca_pem, oldCa.pem)
          rmSync(sameDirectPath)
          rmSync(sameLowerPath)
          // Reset box-a and home ca.pem/certs for subsequent test steps.
          writeRec("box-a", "agent", listener.port, oldCa.pem)
          writeFileSync(join(home, ".config", "scro", "ca.pem"), oldCa.pem, { mode: 0o644 })
          rmSync(join(home, ".config", "scro", "certs"), { force: true })
          const newCertHashCleanup = subjectHash(newCa.pem)
          if (newCertHashCleanup !== undefined) {
            rmSync(join(home, ".config", "scro", `certs.${newCertHashCleanup}`), { recursive: true, force: true })
          }

          // Older installed helper lacking inspect-home-endpoints is refused before writes with --upgrade guidance.
          const oldHelperSys = makeTestForwarderSystem({
            platform: "linux",
            releasedUserHome: true,
            users: {
              agent: { name: "agent", group: "agent", uid: 1000, gid: 1000, groups: ["agent"], home },
              scro: { name: "scro", group: "scro", uid: 499, gid: 499, shell: "/usr/sbin/nologin", home: "/nonexistent" },
            },
          })
          try {
            mkdirSync(oldHelperSys.paths.storeDir, { recursive: true, mode: 0o700 })
            writeFileSync(
              agentRecordPath(oldHelperSys.paths.storeDir, "box-a"),
              `${JSON.stringify({
                agent_id: "box-a",
                proxy_host: "127.0.0.1",
                proxy_port: listener.port,
                token: tokenA,
                ca_pem: oldCa.pem,
                secret_sha256: hashForwarderSecret(newForwarderSecret()),
                user: "agent",
              }, null, 2)}\n`,
              { mode: 0o600 },
            )
            const rOldHelper = yield* runCli(
              { url: "http://127.0.0.1:9", forwarderSystem: oldHelperSys.layer },
              "setup",
              "forwarder",
              "--user",
              "agent",
              "--refresh-ca",
              newCa.sha256,
            )
            assert.strictEqual(rOldHelper.code, 1)
            assert.include(rOldHelper.err.join("\n"), "--upgrade")
            assert.strictEqual((yield* readAgentRecord(oldHelperSys.paths.storeDir, "box-a"))?.ca_pem, oldCa.pem)
          } finally {
            rmSync(oldHelperSys.root, { recursive: true, force: true })
          }

          // 6. Same-endpoint records: ambiguous without --agent; with --agent refreshes one at a time.
          writeRec("box-b", "agent", listener.port, oldCa.pem)
          const rAmbig = yield* runCli(
            { url: "http://127.0.0.1:9", forwarderSystem: sys.layer },
            "setup",
            "forwarder",
            "--user",
            "agent",
            "--refresh-ca",
            newCa.sha256,
          )
          assert.strictEqual(rAmbig.code, 1)
          assert.include(rAmbig.err.join("\n"), "pass --agent ID")

          // 7. Failure before private publication (store write fails): private pin and home CA stay old.
          failStoreWrite = true
          const rWriteFail = yield* runCli(
            { url: "http://127.0.0.1:9", forwarderSystem: sys.layer },
            "setup",
            "forwarder",
            "--user",
            "agent",
            "--agent",
            "box-a",
            "--refresh-ca",
            newCa.sha256,
          )
          failStoreWrite = false
          assert.strictEqual(rWriteFail.code, 1)
          assert.include(rWriteFail.err.join("\n"), "simulated disk full")
          assert.strictEqual((yield* readAgentRecord(sys.paths.storeDir, "box-a"))?.ca_pem, oldCa.pem)
          assert.strictEqual(readFileSync(join(home, ".config", "scro", "ca.pem"), "utf8"), oldCa.pem)

          // 7b. Preserves accepted 0400 mode on rewrite, and refuses records with unsupported fields without rewriting.
          const roPath = agentRecordPath(sys.paths.storeDir, "box-a")
          chmodSync(roPath, 0o400)
          const rReadOnly = yield* runCli(
            { url: "http://127.0.0.1:9", forwarderSystem: sys.layer },
            "setup",
            "forwarder",
            "--user",
            "agent",
            "--agent",
            "box-a",
            "--refresh-ca",
            newCa.sha256,
          )
          assert.strictEqual(rReadOnly.code, 0, rReadOnly.err.join("\n"))
          assert.strictEqual(statSync(roPath).mode & 0o7777, 0o400)
          assert.strictEqual((yield* readAgentRecord(sys.paths.storeDir, "box-a"))?.ca_pem, newCa.pem)
          chmodSync(roPath, 0o600)
          const withExtra = `${JSON.stringify({
            agent_id: "box-a",
            proxy_host: "127.0.0.1",
            proxy_port: listener.port,
            token: tokenA,
            ca_pem: oldCa.pem,
            secret_sha256: hashForwarderSecret(newForwarderSecret()),
            user: "agent",
            future_field: "preserve-me",
          }, null, 2)}\n`
          writeFileSync(roPath, withExtra, { mode: 0o600 })
          const rExtra = yield* runCli(
            { url: "http://127.0.0.1:9", forwarderSystem: sys.layer },
            "setup",
            "forwarder",
            "--user",
            "agent",
            "--agent",
            "box-a",
            "--refresh-ca",
            newCa.sha256,
          )
          assert.strictEqual(rExtra.code, 1)
          assert.include(rExtra.err.join("\n"), "unsupported field")
          assert.strictEqual(readFileSync(roPath, "utf8"), withExtra)
          // Reset box-a and home ca.pem/certs for step 8.
          writeRec("box-a", "agent", listener.port, oldCa.pem)
          writeFileSync(join(home, ".config", "scro", "ca.pem"), oldCa.pem, { mode: 0o644 })
          rmSync(join(home, ".config", "scro", "certs"), { force: true })
          const resetHash = subjectHash(newCa.pem)
          if (resetHash !== undefined) {
            rmSync(join(home, ".config", "scro", `certs.${resetHash}`), { recursive: true, force: true })
          }

          // 8a. Temporary directory at ~/.config/scro/certs yields a precise path repair message that preserves env files (never advising moving ~/.config/scro aside).
          const certsLink = join(home, ".config", "scro", "certs")
          mkdirSync(certsLink, { mode: 0o700 })
          const rCertDirBlocker = yield* runCli(
            { url: "http://127.0.0.1:9", forwarderSystem: sys.layer },
            "setup",
            "forwarder",
            "--user",
            "agent",
            "--agent",
            "box-a",
            "--refresh-ca",
            newCa.sha256,
          )
          assert.strictEqual(rCertDirBlocker.code, 1)
          assert.include(rCertDirBlocker.err.join("\n"), "~/.config/scro/certs must be a link")
          assert.include(rCertDirBlocker.err.join("\n"), "keeping agent's env files and forwarder secrets")
          assert.notInclude(rCertDirBlocker.err.join("\n"), "move ~/.config/scro aside")
          assert.notInclude(rCertDirBlocker.err.join("\n"), "fresh setup line")
          rmSync(certsLink, { recursive: true, force: true })

          // 8b. Failure rebuilding cert dir after writing home CA: keeps new private pin, reports precise cert-path repair preserving env files, and retry finishes even when private pin already matches.
          const newHash = subjectHash(newCa.pem)
          assert.isDefined(newHash)
          const blockingTarget = join(home, ".config", "scro", `certs.${newHash}`)
          writeFileSync(blockingTarget, "blocker", { mode: 0o600 })
          const rCertFail = yield* runCli(
            { url: "http://127.0.0.1:9", forwarderSystem: sys.layer },
            "setup",
            "forwarder",
            "--user",
            "agent",
            "--agent",
            "box-a",
            "--refresh-ca",
            newCa.sha256,
          )
          assert.strictEqual(rCertFail.code, 1)
          assert.include(rCertFail.err.join("\n"), "kept it in place")
          assert.include(rCertFail.err.join("\n"), "could not set up")
          assert.include(rCertFail.err.join("\n"), "leaving agent's env files and forwarder secrets")
          assert.notInclude(rCertFail.err.join("\n"), "move ~/.config/scro aside")
          assert.notInclude(rCertFail.err.join("\n"), "fresh setup line")
          assert.include(rCertFail.err.join("\n"), `--refresh-ca ${newCa.sha256} --agent box-a`)
          // Private pin was published and KEPT; box-b and other-box untouched; home ca.pem was written before cert-dir rebuild failed.
          assert.strictEqual((yield* readAgentRecord(sys.paths.storeDir, "box-a"))?.ca_pem, newCa.pem)
          assert.strictEqual((yield* readAgentRecord(sys.paths.storeDir, "box-b"))?.ca_pem, oldCa.pem)
          assert.strictEqual((yield* readAgentRecord(sys.paths.storeDir, "other-box"))?.ca_pem, oldCa.pem)
          assert.strictEqual(readFileSync(join(home, ".config", "scro", "ca.pem"), "utf8"), newCa.pem)
          assert.isFalse(existsSync(certsLink))

          // Remove blocker and retry same command: succeeds even though private pin already matches.
          rmSync(blockingTarget, { force: true })
          const rRetry = yield* runCli(
            { url: "http://127.0.0.1:9", forwarderSystem: sys.layer },
            "setup",
            "forwarder",
            "--user",
            "agent",
            "--agent",
            "box-a",
            "--refresh-ca",
            newCa.sha256,
          )
          assert.strictEqual(rRetry.code, 0, rRetry.err.join("\n"))
          assert.include(rRetry.out.join("\n"), "already matched")
          assert.include(rRetry.out.join("\n"), "box-b")
          assert.strictEqual(readlinkSync(certsLink), `certs.${newHash}`)
          assert.strictEqual(readFileSync(join(home, ".config", "scro", `certs.${newHash}`, `${newHash}.0`), "utf8"), newCa.pem)

          // Now refresh same-endpoint sibling box-b.
          const rSibling = yield* runCli(
            { url: "http://127.0.0.1:9", forwarderSystem: sys.layer },
            "setup",
            "forwarder",
            "--user",
            "agent",
            "--agent",
            "box-b",
            "--refresh-ca",
            newCa.sha256,
          )
          assert.strictEqual(rSibling.code, 0, rSibling.err.join("\n"))
          assert.strictEqual((yield* readAgentRecord(sys.paths.storeDir, "box-b"))?.ca_pem, newCa.pem)
          assert.strictEqual((yield* readAgentRecord(sys.paths.storeDir, "other-box"))?.ca_pem, oldCa.pem)

          // 9. Recheck before publication catches record change outside the setup lock during CA fetch.
          const raceLeaf = newCa.leaves[0]
          if (raceLeaf === undefined) return assert.fail("no leaf")
          const raceRecPath = agentRecordPath(sys.paths.storeDir, "box-a")
          const raceSecretHash = hashForwarderSecret(newForwarderSecret())
          let racePort = 0
          const raceServer = createTlsServer({ key: raceLeaf.key, cert: `${raceLeaf.cert}${newCa.pem}` }, (sock) => sock.end())
          // Mutate on raw TCP accept, strictly before the TLS handshake completes and pinnedProxyCA returns.
          raceServer.on("connection", () => {
            writeFileSync(
              raceRecPath,
              `${JSON.stringify({
                agent_id: "box-a",
                proxy_host: "127.0.0.1",
                proxy_port: racePort,
                token: tokenB,
                ca_pem: oldCa.pem,
                secret_sha256: raceSecretHash,
                user: "agent",
              }, null, 2)}\n`,
              { mode: 0o600 },
            )
          })
          racePort = yield* Effect.promise(
            () =>
              new Promise<number>((resolve, reject) => {
                raceServer.once("error", reject)
                raceServer.listen(0, "127.0.0.1", () => {
                  const addr = raceServer.address()
                  resolve(typeof addr === "object" && addr !== null ? addr.port : 0)
                })
              }),
          )
          try {
            rmSync(agentRecordPath(sys.paths.storeDir, "box-b"))
            writeRec("box-a", "agent", racePort, oldCa.pem)
            writeFileSync(join(home, ".config", "scro", "ca.pem"), oldCa.pem, { mode: 0o644 })
            const rRace = yield* runCli(
              { url: "http://127.0.0.1:9", forwarderSystem: sys.layer },
              "setup",
              "forwarder",
              "--user",
              "agent",
              "--refresh-ca",
              newCa.sha256,
            )
            assert.strictEqual(rRace.code, 1)
            assert.include(rRace.err.join("\n"), "changed during CA refresh")
            // External change preserved and home CA untouched.
            assert.strictEqual((yield* readAgentRecord(sys.paths.storeDir, "box-a"))?.token, tokenB)
            assert.strictEqual((yield* readAgentRecord(sys.paths.storeDir, "box-a"))?.ca_pem, oldCa.pem)
            assert.strictEqual(readFileSync(join(home, ".config", "scro", "ca.pem"), "utf8"), oldCa.pem)
          } finally {
            yield* Effect.promise(() => new Promise<void>((r) => raceServer.close(() => r())))
          }
        } finally {
          rmSync(home, { recursive: true, force: true })
          rmSync(otherHome, { recursive: true, force: true })
          rmSync(sys.root, { recursive: true, force: true })
        }
      }).pipe(Effect.scoped),
    )

    it.effect("holds setup lock while the dropped-user helper runs and stops/reaps a held helper on interruption before another setup runs", () =>
      Effect.gen(function* () {
        const oldCa = testProxyCA(["IP:127.0.0.1"])
        const newCa = testProxyCA(["IP:127.0.0.1"])
        const newLeaf = newCa.leaves[0]
        if (newLeaf === undefined) return assert.fail("no leaf")
        const listener = yield* serveProxyTLS(newLeaf, newCa.pem)

        const home = mkdtempSync(join(tmpdir(), "scro-fw-held-home-"))
        const work = mkdtempSync(join(tmpdir(), "scro-fw-held-work-"))
        const readyFlag = join(work, "ready.flag")
        const lateFlag = join(work, "late.flag")
        const heldHelper = join(work, "held-helper.sh")
        // Traps SIGTERM to verify the interruption finalizer escalates to SIGKILL and reaps before releasing .setup-lock.
        writeFileSync(
          heldHelper,
          `#!/bin/sh\ntrap '' TERM\ncat >/dev/null\n: > "${readyFlag}"\nsleep 2\n: > "${lateFlag}"\nprintf '%s\\n' '{"ok":true}'\n`,
          { mode: 0o700 },
        )

        let useHeldHelper = true
        const sys = makeTestForwarderSystem({
          platform: "linux",
          users: {
            agent: { name: "agent", group: "agent", uid: 1000, gid: 1000, groups: ["agent"], home },
            scro: { name: "scro", group: "scro", uid: 499, gid: 499, shell: "/usr/sbin/nologin", home: "/nonexistent" },
          },
          runUserHomeOverride: (user, req) => {
            if (useHeldHelper && req.op === "inspect-home-endpoints") {
              return runUserHomeHelperProcess(heldHelper, user, req)
            }
            return undefined
          },
        })
        try {
          mkdirSync(sys.paths.storeDir, { recursive: true, mode: 0o700 })
          mkdirSync(join(home, ".config", "scro"), { recursive: true, mode: 0o700 })
          writeFileSync(join(home, ".config", "scro", "ca.pem"), oldCa.pem, { mode: 0o644 })
          writeFileSync(
            agentRecordPath(sys.paths.storeDir, "box-a"),
            `${JSON.stringify({
              agent_id: "box-a",
              proxy_host: "127.0.0.1",
              proxy_port: listener.port,
              token: tokenA,
              ca_pem: oldCa.pem,
              secret_sha256: hashForwarderSecret(newForwarderSecret()),
              user: "agent",
            }, null, 2)}\n`,
            { mode: 0o600 },
          )

          const fiber = yield* Effect.forkChild(
            runCli(
              { url: "http://127.0.0.1:9", forwarderSystem: sys.layer },
              "setup",
              "forwarder",
              "--user",
              "agent",
              "--refresh-ca",
              newCa.sha256,
            ),
          )

          // Wait until the held helper process is active.
          yield* Effect.promise(async () => {
            const deadline = Date.now() + 3000
            while (Date.now() < deadline) {
              if (existsSync(readyFlag)) return
              await new Promise((r) => setTimeout(r, 25))
            }
            throw new Error("held helper did not start within 3s")
          })

          // Setup lock must stay held while the helper is running, blocking concurrent setup.
          assert.isTrue(existsSync(join(sys.paths.baseDir, ".setup-lock")))
          const concurrent = yield* runCli(
            { url: "http://127.0.0.1:9", forwarderSystem: sys.layer },
            "setup",
            "forwarder",
            "--user",
            "agent",
            "--refresh-ca",
            newCa.sha256,
          )
          assert.strictEqual(concurrent.code, 1)
          assert.include(concurrent.err.join("\n"), "Another token forwarder setup may be running")

          // Interrupt the first refresh: must stop and reap the held helper before releasing .setup-lock.
          yield* Fiber.interrupt(fiber)
          assert.isFalse(existsSync(join(sys.paths.baseDir, ".setup-lock")))
          // Confirm the reaped helper cannot perform a late write.
          yield* Effect.promise(() => new Promise((r) => setTimeout(r, 350)))
          assert.isFalse(existsSync(lateFlag))

          // Follow-up setup acquires the lock cleanly and finishes the home CA refresh.
          useHeldHelper = false
          const followUp = yield* runCli(
            { url: "http://127.0.0.1:9", forwarderSystem: sys.layer },
            "setup",
            "forwarder",
            "--user",
            "agent",
            "--refresh-ca",
            newCa.sha256,
          )
          assert.strictEqual(followUp.code, 0, followUp.err.join("\n"))
          assert.strictEqual(readFileSync(join(home, ".config", "scro", "ca.pem"), "utf8"), newCa.pem)
        } finally {
          rmSync(home, { recursive: true, force: true })
          rmSync(work, { recursive: true, force: true })
          rmSync(sys.root, { recursive: true, force: true })
        }
      }).pipe(Effect.scoped),
    )

    it.effect("defers cancellation through bounded write-ca-certs so ~/.config/scro/.env-lock is never orphaned on interruption", () =>
      Effect.gen(function* () {
        const oldCa = testProxyCA(["IP:127.0.0.1"])
        const newCa = testProxyCA(["IP:127.0.0.1"])
        const [newLeaf] = newCa.leaves
        if (newLeaf === undefined) return assert.fail("no leaf")
        const listener = yield* serveProxyTLS(newLeaf, newCa.pem)

        const home = mkdtempSync(join(tmpdir(), "scro-fw-envlock-int-"))
        const scroDir = join(home, ".config", "scro")
        const envLock = join(scroDir, ".env-lock")
        const lockExists = (p: string): boolean => {
          try {
            lstatSync(p)
            return true
          } catch {
            return false
          }
        }

        let markLockTaken: (() => void) | undefined
        const lockTaken = new Promise<void>((resolve) => {
          markLockTaken = resolve
        })
        let allowFinish: (() => void) | undefined
        const finishGate = new Promise<void>((resolve) => {
          allowFinish = resolve
        })
        let interceptWrite = true

        const sys = makeTestForwarderSystem({
          platform: "linux",
          users: {
            agent: { name: "agent", group: "agent", uid: 1000, gid: 1000, groups: ["agent"], home },
            scro: { name: "scro", group: "scro", uid: 499, gid: 499, shell: "/usr/sbin/nologin", home: "/nonexistent" },
          },
          runUserHomeOverride: (_user, req) => {
            if (req.op === "write-ca-certs" && interceptWrite) {
              interceptWrite = false
              return Effect.gen(function* () {
                const res = yield* Effect.promise(() =>
                  executeUserHomeOp(req, undefined, {
                    afterEnvLock: async () => {
                      assert.isTrue(lockExists(envLock))
                      assert.isTrue(lstatSync(envLock).isSymbolicLink())
                      assert.match(readlinkSync(envLock), /^owner:[0-9a-f]{32}$/)
                      markLockTaken?.()
                      await finishGate
                    },
                  }),
                )
                if (res.ok) return res
                return yield* Effect.fail<UserHomeFailure>({
                  outcome: "refused",
                  message: res.error,
                  ...(res.code === undefined ? {} : { code: res.code }),
                })
              })
            }
            return undefined
          },
        })
        try {
          mkdirSync(sys.paths.storeDir, { recursive: true, mode: 0o700 })
          mkdirSync(scroDir, { recursive: true, mode: 0o700 })
          const fwSecret = newForwarderSecret()
          writeFileSync(join(scroDir, "env"), `export HTTPS_PROXY=${formatForwarderUrl("box-a", fwSecret, 47200)}\n`, { mode: 0o600 })
          writeFileSync(join(scroDir, "ca.pem"), oldCa.pem, { mode: 0o644 })
          writeFileSync(
            agentRecordPath(sys.paths.storeDir, "box-a"),
            `${JSON.stringify({
              agent_id: "box-a",
              proxy_host: "127.0.0.1",
              proxy_port: listener.port,
              token: tokenA,
              ca_pem: oldCa.pem,
              secret_sha256: hashForwarderSecret(fwSecret),
              user: "agent",
            }, null, 2)}\n`,
            { mode: 0o600 },
          )

          const fiber = yield* Effect.forkChild(
            runCli(
              { url: "http://127.0.0.1:9", forwarderSystem: sys.layer },
              "setup",
              "forwarder",
              "--user",
              "agent",
              "--refresh-ca",
              newCa.sha256,
            ),
          )

          // Wait until write-ca-certs has acquired ~/.config/scro/.env-lock.
          yield* Effect.promise(() => lockTaken)
          assert.isTrue(lockExists(envLock))
          assert.isTrue(existsSync(join(sys.paths.baseDir, ".setup-lock")))

          // Request interruption while inside the .env-lock critical section: cancellation must wait for the bounded publication and lock release.
          const interrupting = yield* Effect.forkChild(Fiber.interrupt(fiber))
          yield* Effect.promise(() => new Promise((r) => setTimeout(r, 100)))
          assert.isTrue(lockExists(envLock))
          assert.isTrue(existsSync(join(sys.paths.baseDir, ".setup-lock")))

          // Release the publication gate: write-ca-certs finishes, releases .env-lock, then .setup-lock releases.
          allowFinish?.()
          yield* Fiber.join(interrupting)

          assert.isFalse(lockExists(envLock))
          assert.isFalse(existsSync(join(sys.paths.baseDir, ".setup-lock")))
          assert.strictEqual(readFileSync(join(scroDir, "ca.pem"), "utf8"), newCa.pem)
          const newHash = subjectHash(newCa.pem)
          assert.isDefined(newHash)
          assert.strictEqual(readlinkSync(join(scroDir, "certs")), `certs.${newHash}`)

          // A follow-up setup runs immediately with neither .env-lock nor .setup-lock left behind.
          const followUp = yield* runCli(
            { url: "http://127.0.0.1:9", forwarderSystem: sys.layer },
            "setup",
            "forwarder",
            "--user",
            "agent",
            "--refresh-ca",
            newCa.sha256,
          )
          assert.strictEqual(followUp.code, 0, followUp.err.join("\n"))
        } finally {
          allowFinish?.()
          rmSync(home, { recursive: true, force: true })
          rmSync(sys.root, { recursive: true, force: true })
        }
      }).pipe(Effect.scoped),
    )

    it.effect("serializes home refresh with direct setup and refuses overwriting a direct profile installed after root-side inspection", () =>
      Effect.gen(function* () {
        const oldCa = testProxyCA(["IP:127.0.0.1"])
        const newCa = testProxyCA(["IP:127.0.0.1"])
        const otherCa = testProxyCA(["IP:127.0.0.1"])
        const [newLeaf] = newCa.leaves
        const [otherLeaf] = otherCa.leaves
        if (newLeaf === undefined || otherLeaf === undefined) return assert.fail("no leaf")
        const listener = yield* serveProxyTLS(newLeaf, newCa.pem)
        const otherListener = yield* serveProxyTLS(otherLeaf, otherCa.pem)

        const home = mkdtempSync(join(tmpdir(), "scro-fw-race-home-"))
        const scroDir = join(home, ".config", "scro")
        const machineLayer = Layer.succeed(
          AgentMachine,
          AgentMachine.of({ cwd: home, home, etc: "/etc", env: { HOME: home, USER: "agent", SHELL: "/bin/sh" } }),
        )

        let installDirectBeforeWrite = true
        let inspectCount = 0
        const sys = makeTestForwarderSystem({
          platform: "linux",
          users: {
            agent: { name: "agent", group: "agent", uid: 1000, gid: 1000, groups: ["agent"], home },
            scro: { name: "scro", group: "scro", uid: 499, gid: 499, shell: "/usr/sbin/nologin", home: "/nonexistent" },
          },
          runUserHomeOverride: (_user, req) => {
            if (req.op === "inspect-home-endpoints") {
              inspectCount += 1
              return undefined
            }
            if (req.op === "write-ca-certs" && installDirectBeforeWrite) {
              installDirectBeforeWrite = false
              return Effect.gen(function* () {
                // Direct setup completes after the last root-side inspection while refresh is about to update the home.
                yield* setupFromLine({
                  proxy: `https://direct-late:${tokenB}@127.0.0.1:${otherListener.port}`,
                  caSha256: otherCa.sha256,
                  everyShell: false,
                  forwarderStatusPath: sys.paths.statusPath,
                }).pipe(
                  Effect.provide(machineLayer),
                  Effect.mapError((e): UserHomeFailure => ({ outcome: "refused", message: e.message })),
                )
                const res = yield* Effect.promise(() => executeUserHomeOp(req))
                if (res.ok) return res
                return yield* Effect.fail<UserHomeFailure>({
                  outcome: "refused",
                  message: res.error,
                  ...(res.code === undefined ? {} : { code: res.code }),
                })
              })
            }
            return undefined
          },
        })
        try {
          mkdirSync(sys.paths.storeDir, { recursive: true, mode: 0o700 })
          mkdirSync(scroDir, { recursive: true, mode: 0o700 })
          const fwSecret = newForwarderSecret()
          writeFileSync(join(scroDir, "env"), `export HTTPS_PROXY=${formatForwarderUrl("box-a", fwSecret, 47200)}\n`, { mode: 0o600 })
          writeFileSync(join(scroDir, "ca.pem"), oldCa.pem, { mode: 0o644 })
          writeFileSync(
            agentRecordPath(sys.paths.storeDir, "box-a"),
            `${JSON.stringify({
              agent_id: "box-a",
              proxy_host: "127.0.0.1",
              proxy_port: listener.port,
              token: tokenA,
              ca_pem: oldCa.pem,
              secret_sha256: hashForwarderSecret(fwSecret),
              user: "agent",
            }, null, 2)}\n`,
            { mode: 0o600 },
          )

          // 1. Direct setup completes after both root-side inspections: write-ca-certs rechecks under .env-lock and refuses
          // before overwriting the newly installed direct profile's home CA and cert dir, while keeping the private pin.
          const rLateConflict = yield* runCli(
            { url: "http://127.0.0.1:9", forwarderSystem: sys.layer },
            "setup",
            "forwarder",
            "--user",
            "agent",
            "--refresh-ca",
            newCa.sha256,
          )
          assert.strictEqual(inspectCount, 2)
          assert.strictEqual(rLateConflict.code, 1)
          const conflictErr = rLateConflict.err.join("\n")
          assert.include(conflictErr, "Updated the forwarder's private proxy CA pin for box-a and kept it in place.")
          assert.include(conflictErr, "Refused to update agent's shared home CA")
          assert.include(conflictErr, "another configured proxy endpoint")
          assert.include(conflictErr, "direct env.direct-late")
          assert.include(conflictErr, `sudo scro setup forwarder --user agent --refresh-ca ${newCa.sha256}`)
          assert.notInclude(conflictErr, tokenB)
          assert.notInclude(conflictErr, "Fix or remove only that CA/certificate path")
          // Private pin updated; direct profile's home CA and certs remain untouched at otherCa.
          assert.strictEqual((yield* readAgentRecord(sys.paths.storeDir, "box-a"))?.ca_pem, newCa.pem)
          assert.strictEqual(readFileSync(join(scroDir, "ca.pem"), "utf8"), otherCa.pem)
          const otherHash = subjectHash(otherCa.pem)
          assert.isDefined(otherHash)
          assert.strictEqual(readlinkSync(join(scroDir, "certs")), `certs.${otherHash}`)
          assert.isTrue(existsSync(join(scroDir, "env.direct-late")))

          // 2. Both direct setup and home CA refresh honor ~/.config/scro/.env-lock without modifying trust or env files.
          const envLock = join(scroDir, ".env-lock")
          mkdirSync(envLock, { mode: 0o700 })
          const directWhileLocked = yield* Effect.result(
            setupFromLine({
              proxy: `https://direct-locked:${tokenB}@127.0.0.1:${otherListener.port}`,
              caSha256: otherCa.sha256,
              everyShell: false,
              forwarderStatusPath: sys.paths.statusPath,
            }).pipe(Effect.provide(machineLayer)),
          )
          assert.strictEqual(directWhileLocked._tag, "Failure")
          if (directWhileLocked._tag === "Failure") {
            assert.include(directWhileLocked.failure.message, ".env-lock")
          }
          assert.isFalse(existsSync(join(scroDir, "env.direct-locked")))

          // Remove the conflicting direct profile, keep .env-lock held: refresh refuses on lock and preserves retry contract.
          rmSync(join(scroDir, "env.direct-late"))
          const refreshWhileLocked = yield* runCli(
            { url: "http://127.0.0.1:9", forwarderSystem: sys.layer },
            "setup",
            "forwarder",
            "--user",
            "agent",
            "--refresh-ca",
            newCa.sha256,
          )
          assert.strictEqual(refreshWhileLocked.code, 1)
          assert.include(refreshWhileLocked.err.join("\n"), ".env-lock")
          assert.include(refreshWhileLocked.err.join("\n"), `Retry: sudo scro setup forwarder --user agent --refresh-ca ${newCa.sha256}`)
          assert.strictEqual(readFileSync(join(scroDir, "ca.pem"), "utf8"), otherCa.pem)
          rmSync(envLock, { recursive: true, force: true })

          // 3. Retrying the exact command once the conflict and lock clear finishes updating home CA/certs.
          const rRetry = yield* runCli(
            { url: "http://127.0.0.1:9", forwarderSystem: sys.layer },
            "setup",
            "forwarder",
            "--user",
            "agent",
            "--refresh-ca",
            newCa.sha256,
          )
          assert.strictEqual(rRetry.code, 0, rRetry.err.join("\n"))
          assert.include(rRetry.out.join("\n"), "already matched; refreshed agent's home CA")
          assert.strictEqual(readFileSync(join(scroDir, "ca.pem"), "utf8"), newCa.pem)
          const newHash = subjectHash(newCa.pem)
          assert.isDefined(newHash)
          assert.strictEqual(readlinkSync(join(scroDir, "certs")), `certs.${newHash}`)

          // 4. Vault "Without the scro CLI" shell setup command serializes on ~/.config/scro/.env-lock and is caught
          // at write-ca-certs's final locked recheck when it completes after root-side inspection.
          const otherCaHash = subjectHash(otherCa.pem)
          assert.isDefined(otherCaHash)
          const withoutCliScript = [
            "(",
            'mkdir -p "$HOME/.config/scro" || exit 1',
            'scro_lock="$HOME/.config/scro/.env-lock"',
            `mkdir -m 700 "$scro_lock" 2>/dev/null || { printf '%s\\n' 'Another scro env update may be running (CLI or vault shell command). Retry after it finishes. If none is running, remove ~/.config/scro/.env-lock (rm -rf ~/.config/scro/.env-lock) and retry' >&2; exit 1; }`,
            `trap 'rmdir "$scro_lock" 2>/dev/null' EXIT`,
            "trap 'exit 130' INT; trap 'exit 143' TERM; trap 'exit 129' HUP",
            `mkdir -p "$HOME/.config/scro" && cat > "$HOME/.config/scro/ca.pem" <<'EOF'\n${otherCa.pem.replace(/\n*$/, "\n")}EOF`,
            `mkdir -p "$HOME/.config/scro/certs.${otherCaHash}" && cp "$HOME/.config/scro/ca.pem" "$HOME/.config/scro/certs.${otherCaHash}/${otherCaHash}.0" && ln -sfn "certs.${otherCaHash}" "$HOME/.config/scro/certs"`,
            `scro_env="$HOME/.config/scro/env"; ! grep '^export HTTPS_PROXY=' "$scro_env" 2>/dev/null | grep -qv '^export HTTPS_PROXY=https://direct-shell:' || scro_env="$scro_env.direct-shell"`,
            `(umask 077; cat > "$scro_env" <<'EOF'\nexport HTTPS_PROXY=https://direct-shell:${tokenB}@127.0.0.1:${otherListener.port}\nEOF\n) || exit 1`,
            ")",
          ].join("\n")

          // While .env-lock is held, the Without the scro CLI setup command refuses and writes nothing.
          mkdirSync(envLock, { mode: 0o700 })
          const lockedShellExit = yield* Effect.promise(
            () =>
              new Promise<{ readonly code: number; readonly stderr: string }>((resolve) => {
                execFile("/bin/sh", ["-c", withoutCliScript], { env: { HOME: home, PATH: "/usr/bin:/bin" } }, (err, _stdout, stderr) => {
                  const code = err === null ? 0 : typeof err.code === "number" ? err.code : 1
                  resolve({ code, stderr })
                })
              }),
          )
          assert.strictEqual(lockedShellExit.code, 1)
          assert.include(lockedShellExit.stderr, ".env-lock")
          assert.isFalse(existsSync(join(scroDir, "env.direct-shell")))
          assert.strictEqual(readFileSync(join(scroDir, "ca.pem"), "utf8"), newCa.pem)
          rmSync(envLock, { recursive: true, force: true })

          // Interleaving: Without the scro CLI setup completes after the last root-side inspection right before write-ca-certs.
          let runShellBeforeWrite = true
          const shellSys = makeTestForwarderSystem({
            platform: "linux",
            users: {
              agent: { name: "agent", group: "agent", uid: 1000, gid: 1000, groups: ["agent"], home },
              scro: { name: "scro", group: "scro", uid: 499, gid: 499, shell: "/usr/sbin/nologin", home: "/nonexistent" },
            },
            runUserHomeOverride: (_user, req) => {
              if (req.op === "write-ca-certs" && runShellBeforeWrite) {
                runShellBeforeWrite = false
                return Effect.gen(function* () {
                  const shellRun = yield* Effect.promise(
                    () =>
                      new Promise<{ readonly code: number; readonly stderr: string }>((resolve) => {
                        execFile("/bin/sh", ["-c", withoutCliScript], { env: { HOME: home, PATH: "/usr/bin:/bin" } }, (err, _stdout, stderr) => {
                          const code = err === null ? 0 : typeof err.code === "number" ? err.code : 1
                          resolve({ code, stderr })
                        })
                      }),
                  )
                  assert.strictEqual(shellRun.code, 0, shellRun.stderr)
                  const res = yield* Effect.promise(() => executeUserHomeOp(req))
                  if (res.ok) return res
                  return yield* Effect.fail<UserHomeFailure>({
                    outcome: "refused",
                    message: res.error,
                    ...(res.code === undefined ? {} : { code: res.code }),
                  })
                })
              }
              return undefined
            },
          })
          try {
            mkdirSync(shellSys.paths.storeDir, { recursive: true, mode: 0o700 })
            writeFileSync(
              agentRecordPath(shellSys.paths.storeDir, "box-a"),
              `${JSON.stringify({
                agent_id: "box-a",
                proxy_host: "127.0.0.1",
                proxy_port: listener.port,
                token: tokenA,
                ca_pem: oldCa.pem,
                secret_sha256: hashForwarderSecret(fwSecret),
                user: "agent",
              }, null, 2)}\n`,
              { mode: 0o600 },
            )
            const rShellConflict = yield* runCli(
              { url: "http://127.0.0.1:9", forwarderSystem: shellSys.layer },
              "setup",
              "forwarder",
              "--user",
              "agent",
              "--refresh-ca",
              newCa.sha256,
            )
            assert.strictEqual(rShellConflict.code, 1)
            assert.include(rShellConflict.err.join("\n"), "Refused to update agent's shared home CA")
            assert.include(rShellConflict.err.join("\n"), "direct env.direct-shell")
            assert.notInclude(rShellConflict.err.join("\n"), tokenB)
            // Direct shell setup's home CA and certs remain untouched at otherCa while box-a's private pin updated to newCa.
            assert.strictEqual((yield* readAgentRecord(shellSys.paths.storeDir, "box-a"))?.ca_pem, newCa.pem)
            assert.strictEqual(readFileSync(join(scroDir, "ca.pem"), "utf8"), otherCa.pem)
            assert.strictEqual(readlinkSync(join(scroDir, "certs")), `certs.${otherCaHash}`)
            assert.isFalse(existsSync(envLock))
          } finally {
            rmSync(shellSys.root, { recursive: true, force: true })
          }
        } finally {
          rmSync(home, { recursive: true, force: true })
          rmSync(sys.root, { recursive: true, force: true })
        }
      }).pipe(Effect.scoped),
    )

    it.effect("setup --enroll --replace refuses before it opens an offer, and accepts a 0664 ca-bundle.pem", () =>
      Effect.gen(function* () {
        const home = mkdtempSync(join(tmpdir(), "scro-fw-enroll-home-"))
        const scroDir = join(home, ".config", "scro")
        const bundle = join(scroDir, "ca-bundle.pem")
        const caPath = join(scroDir, "ca.pem")
        mkdirSync(scroDir, { recursive: true, mode: 0o700 })
        const writeBundle = (mode: number) => {
          rmSync(bundle, { force: true })
          writeFileSync(bundle, "a CA the group added\n")
          chmodSync(bundle, mode)
        }
        const requests: Array<string> = []
        const vault = createHttpServer((req, res) => {
          requests.push(`${req.method} ${req.url}`)
          res.writeHead(409).end(JSON.stringify({ message: "stub vault stops here" }))
        })
        yield* Effect.promise(() => new Promise<void>((done) => vault.listen(0, "127.0.0.1", done)))
        const address = vault.address()
        const port = typeof address === "object" && address !== null ? address.port : 0
        const scroUser = { name: "scro", group: "scro", uid: 499, gid: 499, shell: "/usr/sbin/nologin", home: "/nonexistent" }
        const checked = new Set<string>()
        const sys = makeTestForwarderSystem({
          platform: "linux",
          users: { agent: { name: "agent", group: "agent", uid: 1000, gid: 1000, groups: ["agent"], home }, scro: scroUser },
          runUserHomeOverride: (_user, req) => {
            if (req.op === "read-setup-env") checked.add(req.agent)
            return undefined
          },
        })
        yield* Effect.addFinalizer(() => Effect.sync(() => {
          vault.close()
          rmSync(home, { recursive: true, force: true })
          rmSync(sys.root, { recursive: true, force: true })
        }))
        // A record an older CLI wrote names its token id only inside the token.
        const replacedId = "AAECAwQFBgc"
        yield* writeTestStore(sys.paths, { "old-box": "agent" })
        const record = yield* readAgentRecord(sys.paths.storeDir, "old-box")
        writeFileSync(agentRecordPath(sys.paths.storeDir, "old-box"), JSON.stringify({ ...record, token: `scro_${replacedId}_${"s".repeat(43)}` }))
        const enroll = runCli({ url: "http://127.0.0.1:9", forwarderSystem: sys.layer },
          "setup", "forwarder", "--enroll", "--user", "agent", "--vault", `http://127.0.0.1:${port}`, "--replace", replacedId)
        const refusedBeforeOffer = (reason: RegExp) =>
          Effect.gen(function* () {
            const refused = yield* enroll
            assert.strictEqual(refused.code, 1)
            assert.match(refused.err.join("\n"), reason)
            assert.deepStrictEqual(requests, [], "no request reached the vault")
          })

        writeBundle(0o666)
        yield* refusedBeforeOffer(/No enrollment was opened.*ca-bundle\.pem grants write permission/)
        rmSync(bundle)
        symlinkSync("elsewhere.pem", bundle)
        yield* refusedBeforeOffer(/ca-bundle\.pem must be a regular file/)
        writeBundle(0o664)
        writeFileSync(caPath, "x")
        chmodSync(caPath, 0o664)
        yield* refusedBeforeOffer(/ca\.pem grants write permission/)
        rmSync(caPath)
        const sibling = join(scroDir, "env.other")
        writeFileSync(sibling, "export HTTPS_PROXY=$(cat elsewhere)\n", { mode: 0o600 })
        yield* refusedBeforeOffer(/could not determine proxy endpoint in .*env\.other/)
        rmSync(sibling)
        const setupLock = join(sys.paths.baseDir, ".setup-lock")
        mkdirSync(setupLock)
        yield* refusedBeforeOffer(/Another token forwarder setup may be running/)
        rmSync(setupLock, { recursive: true })
        sys.users.set("scro", { ...scroUser, shell: "/bin/bash" })
        yield* refusedBeforeOffer(/refused: .*scro/)
        sys.users.set("scro", scroUser)

        const opened = yield* enroll
        assert.include(opened.err.join("\n"), "stub vault stops here")
        assert.deepStrictEqual(requests, ["GET /v1/machine-offers/challenge"])
        assert.isFalse(existsSync(setupLock), "no lock is held while the person decides")
        assert.deepStrictEqual([...checked], ["old-box"], "checks the files of the replaced token's machine name")
        assert.strictEqual(statSync(bundle).mode & 0o777, 0o664, "the preflight leaves the bundle as it is")
      }).pipe(Effect.scoped),
    )

    it.effect("setup rebuilds a 0664 ca-bundle.pem from the system roots and the new CA", () =>
      Effect.gen(function* () {
        const home = mkdtempSync(join(tmpdir(), "scro-fw-bundle-home-"))
        const scroDir = join(home, ".config", "scro")
        const bundle = join(scroDir, "ca-bundle.pem")
        mkdirSync(scroDir, { recursive: true, mode: 0o700 })
        writeFileSync(bundle, "a CA the group added\n")
        chmodSync(bundle, 0o664)
        const ca = testProxyCA(["IP:127.0.0.1"])
        const [leaf] = ca.leaves
        if (leaf === undefined) return assert.fail("no leaf")
        const listener = yield* serveProxyTLS(leaf, ca.pem)
        const sys = makeTestForwarderSystem({
          platform: "linux",
          users: {
            agent: { name: "agent", group: "agent", uid: 1000, gid: 1000, groups: ["agent"], home },
            scro: { name: "scro", group: "scro", uid: 499, gid: 499, shell: "/usr/sbin/nologin", home: "/nonexistent" },
          },
        })
        yield* Effect.addFinalizer(() => Effect.sync(() => {
          rmSync(home, { recursive: true, force: true })
          rmSync(sys.root, { recursive: true, force: true })
        }))
        const line = `https://old-box:${tokenA}@127.0.0.1:${listener.port} ca-sha256=${ca.sha256}`
        const done = yield* runCli({ url: "http://127.0.0.1:9", forwarderSystem: sys.layer, keys: scriptedKeys({ stdin: line }).layer },
          "setup", "forwarder", "--user", "agent", "--stdin")
        assert.strictEqual(done.code, 0, done.err.join("\n"))
        assert.strictEqual(statSync(bundle).mode & 0o777, 0o644)
        const text = readFileSync(bundle, "utf8")
        assert.isTrue(text.endsWith(ca.pem))
        assert.notInclude(text, "a CA the group added")
      }).pipe(Effect.scoped),
    )

    it.effect("enforces a SIGKILL deadline on a stalled SIGTERM-ignoring write-ca-certs child, recovers only its own .env-lock, and succeeds on retry", () =>
      Effect.gen(function* () {
        const oldCa = testProxyCA(["IP:127.0.0.1"])
        const newCa = testProxyCA(["IP:127.0.0.1"])
        const [newLeaf] = newCa.leaves
        if (newLeaf === undefined) return assert.fail("no leaf")
        const listener = yield* serveProxyTLS(newLeaf, newCa.pem)

        const home = mkdtempSync(join(tmpdir(), "scro-fw-stall-home-"))
        const work = mkdtempSync(join(tmpdir(), "scro-fw-stall-work-"))
        const scroDir = join(home, ".config", "scro")
        const envLock = join(scroDir, ".env-lock")
        const lockExists = (p: string): boolean => {
          try {
            lstatSync(p)
            return true
          } catch {
            return false
          }
        }
        const lockedFlag = join(work, "locked")
        const lateFlag = join(work, "late-write")
        const stalledHelper = join(work, "stalled-helper.sh")

        // Traps SIGTERM (matching runUserHomeHelperCli during write-ca-certs), acquires .env-lock atomically
        // via symlink with the passed lockOwner (matching withEnvPublicationLock), and stalls past the deadline
        // so SIGKILL escalation and owner-scoped lock recovery run.
        writeFileSync(
          stalledHelper,
          [
            "#!/bin/sh",
            "trap '' TERM",
            "payload=$(cat)",
            `owner=$(printf '%s' "$payload" | sed -n 's/.*"lockOwner":"\\([0-9a-f]*\\)".*/\\1/p')`,
            `ln -s "owner:$owner" "${envLock}"`,
            `: > "${lockedFlag}"`,
            "sleep 3",
            `: > "${lateFlag}"`,
            `printf '%s\\n' '{"ok":true}'`,
          ].join("\n") + "\n",
          { mode: 0o700 },
        )

        let stallNextWrite = true
        const sys = makeTestForwarderSystem({
          platform: "linux",
          users: {
            agent: { name: "agent", group: "agent", uid: 1000, gid: 1000, groups: ["agent"], home },
            scro: { name: "scro", group: "scro", uid: 499, gid: 499, shell: "/usr/sbin/nologin", home: "/nonexistent" },
          },
          runUserHomeOverride: (user, req) => {
            if (req.op === "write-ca-certs" && stallNextWrite) {
              stallNextWrite = false
              return runUserHomeHelperProcess(stalledHelper, user, req, { timeoutMs: 250, killGraceMs: 100 })
            }
            return undefined
          },
        })
        try {
          mkdirSync(sys.paths.storeDir, { recursive: true, mode: 0o700 })
          mkdirSync(scroDir, { recursive: true, mode: 0o700 })
          const fwSecret = newForwarderSecret()
          writeFileSync(join(scroDir, "env"), `export HTTPS_PROXY=${formatForwarderUrl("box-a", fwSecret, 47200)}\n`, { mode: 0o600 })
          writeFileSync(join(scroDir, "ca.pem"), oldCa.pem, { mode: 0o644 })
          writeFileSync(
            agentRecordPath(sys.paths.storeDir, "box-a"),
            `${JSON.stringify({
              agent_id: "box-a",
              proxy_host: "127.0.0.1",
              proxy_port: listener.port,
              token: tokenA,
              ca_pem: oldCa.pem,
              secret_sha256: hashForwarderSecret(fwSecret),
              user: "agent",
            }, null, 2)}\n`,
            { mode: 0o600 },
          )

          // 1. Stalled child atomically takes symlink .env-lock, ignores SIGTERM at 250ms, is SIGKILLed and reaped
          // after 100ms grace, and setup recovers only its own .env-lock before releasing .setup-lock.
          const startedAt = Date.now()
          const rTimedOut = yield* runCli(
            { url: "http://127.0.0.1:9", forwarderSystem: sys.layer },
            "setup",
            "forwarder",
            "--user",
            "agent",
            "--refresh-ca",
            newCa.sha256,
          )
          const elapsedMs = Date.now() - startedAt
          assert.strictEqual(rTimedOut.code, 1)
          assert.isBelow(elapsedMs, 2500)
          const errText = rTimedOut.err.join("\n")
          assert.include(errText, "Updated the forwarder's private proxy CA pin for box-a and kept it in place.")
          assert.include(errText, "timed out after 250ms")
          assert.include(errText, `Retry: sudo scro setup forwarder --user agent --refresh-ca ${newCa.sha256}`)
          assert.notInclude(errText, "rm -rf")
          assert.notInclude(errText, "~/.config/scro/.env-lock")
          assert.isTrue(existsSync(lockedFlag))
          assert.isFalse(lockExists(envLock))
          assert.isFalse(existsSync(join(sys.paths.baseDir, ".setup-lock")))
          assert.strictEqual((yield* readAgentRecord(sys.paths.storeDir, "box-a"))?.ca_pem, newCa.pem)
          assert.strictEqual(readFileSync(join(scroDir, "ca.pem"), "utf8"), oldCa.pem)

          // Confirm the reaped child cannot perform a late write.
          yield* Effect.promise(() => new Promise((r) => setTimeout(r, 300)))
          assert.isFalse(existsSync(lateFlag))

          // 2. Control: release-env-lock never removes a lock owned by another process (empty dir, dir with owner file,
          // regular file, or symlink with a mismatched owner token).
          mkdirSync(envLock, { mode: 0o700 })
          const foreignNoOwner = yield* Effect.promise(() =>
            executeUserHomeOp({ op: "release-env-lock", home, lockOwner: "a".repeat(32) }),
          )
          assert.isFalse(foreignNoOwner.ok)
          assert.isTrue(lockExists(envLock))
          writeFileSync(join(envLock, "owner"), "a".repeat(32), { mode: 0o600 })
          const foreignDirWithOwner = yield* Effect.promise(() =>
            executeUserHomeOp({ op: "release-env-lock", home, lockOwner: "a".repeat(32) }),
          )
          assert.isFalse(foreignDirWithOwner.ok)
          assert.isTrue(lockExists(envLock))
          rmSync(envLock, { recursive: true, force: true })
          symlinkSync(`owner:${"b".repeat(32)}`, envLock)
          const foreignWrongSymlink = yield* Effect.promise(() =>
            executeUserHomeOp({ op: "release-env-lock", home, lockOwner: "a".repeat(32) }),
          )
          assert.isFalse(foreignWrongSymlink.ok)
          assert.strictEqual(readlinkSync(envLock), `owner:${"b".repeat(32)}`)
          rmSync(envLock, { force: true })

          // 3. Immediate retry succeeds: private pin already matches and home CA/certs update cleanly.
          const rRetry = yield* runCli(
            { url: "http://127.0.0.1:9", forwarderSystem: sys.layer },
            "setup",
            "forwarder",
            "--user",
            "agent",
            "--refresh-ca",
            newCa.sha256,
          )
          assert.strictEqual(rRetry.code, 0, rRetry.err.join("\n"))
          assert.include(rRetry.out.join("\n"), "already matched; refreshed agent's home CA")
          assert.strictEqual(readFileSync(join(scroDir, "ca.pem"), "utf8"), newCa.pem)
          const newHash = subjectHash(newCa.pem)
          assert.isDefined(newHash)
          assert.strictEqual(readlinkSync(join(scroDir, "certs")), `certs.${newHash}`)
          assert.isFalse(lockExists(envLock))
          assert.isFalse(existsSync(join(sys.paths.baseDir, ".setup-lock")))

          // 4. Ordinary forwarder setup's write-ca-certs and --new-secret's rotate-env also enforce the deadline
          // and recover their own atomic symlink lock on timeout.
          let stallRotate = true
          const rotSys = makeTestForwarderSystem({
            platform: "linux",
            users: {
              agent: { name: "agent", group: "agent", uid: 1000, gid: 1000, groups: ["agent"], home },
              scro: { name: "scro", group: "scro", uid: 499, gid: 499, shell: "/usr/sbin/nologin", home: "/nonexistent" },
            },
            runUserHomeOverride: (user, req) => {
              if (req.op === "rotate-env" && stallRotate) {
                stallRotate = false
                return runUserHomeHelperProcess(stalledHelper, user, req, { timeoutMs: 250, killGraceMs: 100 })
              }
              return undefined
            },
          })
          try {
            mkdirSync(rotSys.paths.storeDir, { recursive: true, mode: 0o700 })
            writeFileSync(forwarderConfigPath(rotSys.paths.storeDir), JSON.stringify({ port: 47200 }))
            writeFileSync(
              agentRecordPath(rotSys.paths.storeDir, "box-a"),
              `${JSON.stringify({
                agent_id: "box-a",
                proxy_host: "127.0.0.1",
                proxy_port: listener.port,
                token: tokenA,
                ca_pem: newCa.pem,
                secret_sha256: hashForwarderSecret(fwSecret),
                user: "agent",
              }, null, 2)}\n`,
              { mode: 0o600 },
            )
            const rStalledRotate = yield* runCli(
              { url: "http://127.0.0.1:9", forwarderSystem: rotSys.layer },
              "setup",
              "forwarder",
              "--user",
              "agent",
              "--new-secret",
            )
            assert.strictEqual(rStalledRotate.code, 1)
            assert.isFalse(lockExists(envLock))
            assert.isFalse(existsSync(join(rotSys.paths.baseDir, ".setup-lock")))
            // Retry of --new-secret succeeds cleanly once the stalled child's lock was recovered.
            const rRetryRotate = yield* runCli(
              { url: "http://127.0.0.1:9", forwarderSystem: rotSys.layer },
              "setup",
              "forwarder",
              "--user",
              "agent",
              "--new-secret",
            )
            assert.strictEqual(rRetryRotate.code, 0, rRetryRotate.err.join("\n"))
            assert.isFalse(lockExists(envLock))
          } finally {
            rmSync(rotSys.root, { recursive: true, force: true })
          }

          let stallInitialHome = true
          const initSys = makeTestForwarderSystem({
            platform: "linux",
            users: {
              agent: { name: "agent", group: "agent", uid: 1000, gid: 1000, groups: ["agent"], home },
              scro: { name: "scro", group: "scro", uid: 499, gid: 499, shell: "/usr/sbin/nologin", home: "/nonexistent" },
            },
            runUserHomeOverride: (user, req) => {
              if (req.op === "write-setup-home" && stallInitialHome) {
                stallInitialHome = false
                return runUserHomeHelperProcess(stalledHelper, user, req, { timeoutMs: 250, killGraceMs: 100 })
              }
              return undefined
            },
          })
          try {
            const initLine = `https://box-init:${tokenA}@127.0.0.1:${listener.port} ca-sha256=${newCa.sha256}`
            const rStalledInit = yield* runCli(
              { url: "http://127.0.0.1:9", forwarderSystem: initSys.layer, keys: scriptedKeys({ stdin: initLine }).layer },
              "setup",
              "forwarder",
              "--user",
              "agent",
              "--stdin",
            )
            assert.strictEqual(rStalledInit.code, 1)
            const stalledInitErr = rStalledInit.err.join("\n")
            assert.include(stalledInitErr, "timed out after 250ms")
            assert.include(stalledInitErr, "could not confirm whether agent's home CA, certs, or env file were updated")
            assert.notInclude(stalledInitErr, "did not update agent's home CA")
            assert.notInclude(stalledInitErr, "rm -rf")
            assert.notInclude(stalledInitErr, "~/.config/scro/.env-lock")
            assert.isFalse(lockExists(envLock))
            assert.isFalse(existsSync(join(initSys.paths.baseDir, ".setup-lock")))
            const rRetryInit = yield* runCli(
              { url: "http://127.0.0.1:9", forwarderSystem: initSys.layer, keys: scriptedKeys({ stdin: initLine }).layer },
              "setup",
              "forwarder",
              "--user",
              "agent",
              "--stdin",
            )
            assert.strictEqual(rRetryInit.code, 0, rRetryInit.err.join("\n"))
            assert.isFalse(lockExists(envLock))
            assert.isTrue(existsSync(join(scroDir, "env.box-init")))
          } finally {
            rmSync(initSys.root, { recursive: true, force: true })
          }

          // 5. Concurrent direct setup during initial forwarder setup (between read-setup-env and write-setup-home):
          // write-setup-home rechecks env file selection, preflight digest, and shared endpoint under .env-lock,
          // refusing before overwriting the concurrent direct profile or its shared home CA/certs and reporting
          // the partial state (protected record saved, home untouched).
          const raceHome = mkdtempSync(join(tmpdir(), "scro-fw-init-race-"))
          const raceScroDir = join(raceHome, ".config", "scro")
          const otherCa = testProxyCA(["IP:127.0.0.1"])
          const [otherLeaf] = otherCa.leaves
          if (otherLeaf === undefined) return assert.fail("no other leaf")
          const otherListener = yield* serveProxyTLS(otherLeaf, otherCa.pem)
          const raceMachineLayer = Layer.succeed(
            AgentMachine,
            AgentMachine.of({ cwd: raceHome, home: raceHome, etc: "/etc", env: { HOME: raceHome, USER: "agent", SHELL: "/bin/sh" } }),
          )
          let raceDirectBeforeWrite = true
          const raceInitSys = makeTestForwarderSystem({
            platform: "linux",
            users: {
              agent: { name: "agent", group: "agent", uid: 1000, gid: 1000, groups: ["agent"], home: raceHome },
              scro: { name: "scro", group: "scro", uid: 499, gid: 499, shell: "/usr/sbin/nologin", home: "/nonexistent" },
            },
            runUserHomeOverride: (_user, req) => {
              if (req.op === "write-setup-home" && raceDirectBeforeWrite) {
                raceDirectBeforeWrite = false
                return Effect.gen(function* () {
                  // Concurrent direct setup for a different endpoint lands at ~/.config/scro/env with otherCa after read-setup-env selected ~/.config/scro/env.
                  yield* setupFromLine({
                    proxy: `https://direct-race:${tokenB}@127.0.0.1:${otherListener.port}`,
                    caSha256: otherCa.sha256,
                    everyShell: false,
                    forwarderStatusPath: raceInitSys.paths.statusPath,
                  }).pipe(
                    Effect.provide(raceMachineLayer),
                    Effect.mapError((e): UserHomeFailure => ({ outcome: "refused", message: e.message })),
                  )
                  const res = yield* Effect.promise(() => executeUserHomeOp(req))
                  if (res.ok) return res
                  return yield* Effect.fail<UserHomeFailure>({
                    outcome: "refused",
                    message: res.error,
                    ...(res.code === undefined ? {} : { code: res.code }),
                  })
                })
              }
              return undefined
            },
          })
          try {
            const raceInitLine = `https://box-race:${tokenA}@127.0.0.1:${listener.port} ca-sha256=${newCa.sha256}`
            const rRaceRefused = yield* runCli(
              { url: "http://127.0.0.1:9", forwarderSystem: raceInitSys.layer, keys: scriptedKeys({ stdin: raceInitLine }).layer },
              "setup",
              "forwarder",
              "--user",
              "agent",
              "--stdin",
            )
            assert.strictEqual(rRaceRefused.code, 1)
            const raceErr = rRaceRefused.err.join("\n")
            assert.include(raceErr, "Saved the token forwarder record for box-race")
            assert.include(raceErr, "did not update agent's home CA or env file")
            assert.include(raceErr, "env file selected for setup changed during setup")
            // Concurrent direct profile's env file, CA, and certs must remain untouched.
            assert.include(readFileSync(join(raceScroDir, "env"), "utf8"), "direct-race:")
            assert.strictEqual(readFileSync(join(raceScroDir, "ca.pem"), "utf8"), otherCa.pem)
            const otherHash = subjectHash(otherCa.pem)
            assert.isDefined(otherHash)
            assert.strictEqual(readlinkSync(join(raceScroDir, "certs")), `certs.${otherHash}`)
            assert.isFalse(existsSync(join(raceScroDir, "env.box-race")))
            assert.isFalse(lockExists(join(raceScroDir, ".env-lock")))

            // Retry while the conflicting different-endpoint direct profile stays in ~/.config/scro/env:
            // write-setup-home validates the shared endpoint under .env-lock and refuses before overwriting otherCa.
            const rEndpointConflict = yield* runCli(
              { url: "http://127.0.0.1:9", forwarderSystem: raceInitSys.layer, keys: scriptedKeys({ stdin: raceInitLine }).layer },
              "setup",
              "forwarder",
              "--user",
              "agent",
              "--stdin",
            )
            assert.strictEqual(rEndpointConflict.code, 1)
            assert.include(rEndpointConflict.err.join("\n"), "another configured proxy endpoint")
            assert.strictEqual(readFileSync(join(raceScroDir, "ca.pem"), "utf8"), otherCa.pem)
            assert.isFalse(existsSync(join(raceScroDir, "env.box-race")))

            // When the direct profile in ~/.config/scro/env shares the same endpoint (listener.port), retry selects
            // env.box-race beside it and succeeds without overwriting ~/.config/scro/env.
            writeFileSync(
              join(raceScroDir, "env"),
              `export HTTPS_PROXY=https://direct-same:${tokenB}@127.0.0.1:${listener.port}\n`,
              { mode: 0o600 },
            )
            const rRaceRetry = yield* runCli(
              { url: "http://127.0.0.1:9", forwarderSystem: raceInitSys.layer, keys: scriptedKeys({ stdin: raceInitLine }).layer },
              "setup",
              "forwarder",
              "--user",
              "agent",
              "--stdin",
            )
            assert.strictEqual(rRaceRetry.code, 0, rRaceRetry.err.join("\n"))
            assert.include(readFileSync(join(raceScroDir, "env"), "utf8"), "direct-same:")
            assert.include(readFileSync(join(raceScroDir, "env.box-race"), "utf8"), "box-race:scrofw_")
            assert.strictEqual(readFileSync(join(raceScroDir, "ca.pem"), "utf8"), newCa.pem)
          } finally {
            rmSync(raceHome, { recursive: true, force: true })
            rmSync(raceInitSys.root, { recursive: true, force: true })
          }

          // 6. Partial-write and post-env indeterminate outcome reporting & recovery for write-setup-home:
          // Distinguish refusals before publication from partial writes (post-CA certs failure, post-CA+certs
          // env failure) and unconfirmed outcomes after env publication, and verify clean recovery on retry.
          const newCaHash = subjectHash(newCa.pem)
          assert.isDefined(newCaHash)
          const partialCertsHome = mkdtempSync(join(tmpdir(), "scro-fw-partial-certs-"))
          const partialCertsScroDir = join(partialCertsHome, ".config", "scro")
          mkdirSync(partialCertsScroDir, { recursive: true, mode: 0o700 })
          const certsBlocker = join(partialCertsScroDir, `certs.${newCaHash}`)
          writeFileSync(certsBlocker, "not-a-directory\n")
          const partialCertsSys = makeTestForwarderSystem({
            platform: "linux",
            users: {
              agent: { name: "agent", group: "agent", uid: 1000, gid: 1000, groups: ["agent"], home: partialCertsHome },
              scro: { name: "scro", group: "scro", uid: 499, gid: 499, shell: "/usr/sbin/nologin", home: "/nonexistent" },
            },
          })
          try {
            const partialCertsLine = `https://box-part-certs:${tokenA}@127.0.0.1:${listener.port} ca-sha256=${newCa.sha256}`
            const rCertsFail = yield* runCli(
              { url: "http://127.0.0.1:9", forwarderSystem: partialCertsSys.layer, keys: scriptedKeys({ stdin: partialCertsLine }).layer },
              "setup",
              "forwarder",
              "--user",
              "agent",
              "--stdin",
            )
            assert.strictEqual(rCertsFail.code, 1)
            const certsErr = rCertsFail.err.join("\n")
            assert.include(certsErr, "stopped partway")
            assert.include(certsErr, "wrote ~/.config/scro/ca.pem, but could not set up ~/.config/scro/certs")
            assert.notInclude(certsErr, "did not update agent's home CA")
            assert.strictEqual(readFileSync(join(partialCertsScroDir, "ca.pem"), "utf8"), newCa.pem)
            assert.isFalse(existsSync(join(partialCertsScroDir, "env")))
            assert.isFalse(lockExists(join(partialCertsScroDir, ".env-lock")))

            rmSync(certsBlocker, { force: true })
            const rCertsRetry = yield* runCli(
              { url: "http://127.0.0.1:9", forwarderSystem: partialCertsSys.layer, keys: scriptedKeys({ stdin: partialCertsLine }).layer },
              "setup",
              "forwarder",
              "--user",
              "agent",
              "--stdin",
            )
            assert.strictEqual(rCertsRetry.code, 0, rCertsRetry.err.join("\n"))
            assert.strictEqual(readlinkSync(join(partialCertsScroDir, "certs")), `certs.${newCaHash}`)
            assert.include(readFileSync(join(partialCertsScroDir, "env"), "utf8"), "box-part-certs:scrofw_")
          } finally {
            rmSync(partialCertsHome, { recursive: true, force: true })
            rmSync(partialCertsSys.root, { recursive: true, force: true })
          }

          const partialEnvHome = mkdtempSync(join(tmpdir(), "scro-fw-partial-env-"))
          const partialEnvScroDir = join(partialEnvHome, ".config", "scro")
          let failEnvWriteOnce = true
          const partialEnvSys = makeTestForwarderSystem({
            platform: "linux",
            users: {
              agent: { name: "agent", group: "agent", uid: 1000, gid: 1000, groups: ["agent"], home: partialEnvHome },
              scro: { name: "scro", group: "scro", uid: 499, gid: 499, shell: "/usr/sbin/nologin", home: "/nonexistent" },
            },
            runUserHomeOverride: (_user, req) => {
              if (req.op === "write-setup-home" && failEnvWriteOnce) {
                failEnvWriteOnce = false
                return Effect.gen(function* () {
                  const res = yield* Effect.promise(() =>
                    executeUserHomeOp(req, () => Effect.fail("simulated env write failure")),
                  )
                  if (res.ok) return res
                  return yield* Effect.fail<UserHomeFailure>({
                    outcome: "refused",
                    message: res.error,
                    ...(res.code === undefined ? {} : { code: res.code }),
                  })
                })
              }
              return undefined
            },
          })
          try {
            const partialEnvLine = `https://box-part-env:${tokenA}@127.0.0.1:${listener.port} ca-sha256=${newCa.sha256}`
            const rEnvFail = yield* runCli(
              { url: "http://127.0.0.1:9", forwarderSystem: partialEnvSys.layer, keys: scriptedKeys({ stdin: partialEnvLine }).layer },
              "setup",
              "forwarder",
              "--user",
              "agent",
              "--stdin",
            )
            assert.strictEqual(rEnvFail.code, 1)
            const envFailErr = rEnvFail.err.join("\n")
            assert.include(envFailErr, "stopped partway")
            assert.include(envFailErr, "wrote ~/.config/scro/ca.pem and ~/.config/scro/certs, but could not write ~/.config/scro/env")
            assert.include(envFailErr, "simulated env write failure")
            assert.notInclude(envFailErr, "did not update agent's home CA")
            assert.strictEqual(readFileSync(join(partialEnvScroDir, "ca.pem"), "utf8"), newCa.pem)
            assert.strictEqual(readlinkSync(join(partialEnvScroDir, "certs")), `certs.${newCaHash}`)
            assert.isFalse(existsSync(join(partialEnvScroDir, "env")))
            assert.isFalse(lockExists(join(partialEnvScroDir, ".env-lock")))

            const rEnvRetry = yield* runCli(
              { url: "http://127.0.0.1:9", forwarderSystem: partialEnvSys.layer, keys: scriptedKeys({ stdin: partialEnvLine }).layer },
              "setup",
              "forwarder",
              "--user",
              "agent",
              "--stdin",
            )
            assert.strictEqual(rEnvRetry.code, 0, rEnvRetry.err.join("\n"))
            assert.include(readFileSync(join(partialEnvScroDir, "env"), "utf8"), "box-part-env:scrofw_")
          } finally {
            rmSync(partialEnvHome, { recursive: true, force: true })
            rmSync(partialEnvSys.root, { recursive: true, force: true })
          }

          const postEnvHome = mkdtempSync(join(tmpdir(), "scro-fw-post-env-"))
          const postEnvScroDir = join(postEnvHome, ".config", "scro")
          let loseAfterEnvWriteOnce = true
          const postEnvSys = makeTestForwarderSystem({
            platform: "linux",
            users: {
              agent: { name: "agent", group: "agent", uid: 1000, gid: 1000, groups: ["agent"], home: postEnvHome },
              scro: { name: "scro", group: "scro", uid: 499, gid: 499, shell: "/usr/sbin/nologin", home: "/nonexistent" },
            },
            runUserHomeOverride: (_user, req) => {
              if (req.op === "write-setup-home" && loseAfterEnvWriteOnce) {
                loseAfterEnvWriteOnce = false
                return Effect.gen(function* () {
                  const res = yield* Effect.promise(() => executeUserHomeOp(req))
                  assert.isTrue(res.ok)
                  if (req.lockOwner !== undefined) {
                    symlinkSync(`owner:${req.lockOwner}`, join(postEnvScroDir, ".env-lock"))
                  }
                  return yield* Effect.fail<UserHomeFailure>({
                    outcome: "unconfirmed",
                    message: "helper closed without a response after committing env",
                  })
                })
              }
              return undefined
            },
          })
          try {
            const postEnvLine = `https://box-post-env:${tokenA}@127.0.0.1:${listener.port} ca-sha256=${newCa.sha256}`
            const rPostEnv = yield* runCli(
              { url: "http://127.0.0.1:9", forwarderSystem: postEnvSys.layer, keys: scriptedKeys({ stdin: postEnvLine }).layer },
              "setup",
              "forwarder",
              "--user",
              "agent",
              "--stdin",
            )
            assert.strictEqual(rPostEnv.code, 1)
            const postEnvErr = rPostEnv.err.join("\n")
            assert.include(postEnvErr, "could not confirm whether agent's home CA, certs, or env file were updated")
            assert.notInclude(postEnvErr, "did not update agent's home CA")
            assert.notInclude(postEnvErr, "rm -rf")
            assert.notInclude(postEnvErr, "~/.config/scro/.env-lock")
            // CA, certs, and env all landed before the response was lost, and runLockedUserHome recovered the owned lock.
            assert.strictEqual(readFileSync(join(postEnvScroDir, "ca.pem"), "utf8"), newCa.pem)
            assert.strictEqual(readlinkSync(join(postEnvScroDir, "certs")), `certs.${newCaHash}`)
            const committedEnv = readFileSync(join(postEnvScroDir, "env"), "utf8")
            assert.include(committedEnv, "box-post-env:scrofw_")
            assert.isFalse(lockExists(join(postEnvScroDir, ".env-lock")))

            // Retry reconciles cleanly and keeps the already-published forwarder secret.
            const rPostEnvRetry = yield* runCli(
              { url: "http://127.0.0.1:9", forwarderSystem: postEnvSys.layer, keys: scriptedKeys({ stdin: postEnvLine }).layer },
              "setup",
              "forwarder",
              "--user",
              "agent",
              "--stdin",
            )
            assert.strictEqual(rPostEnvRetry.code, 0, rPostEnvRetry.err.join("\n"))
            assert.strictEqual(readFileSync(join(postEnvScroDir, "env"), "utf8"), committedEnv)
            assert.isFalse(lockExists(join(postEnvScroDir, ".env-lock")))
          } finally {
            rmSync(postEnvHome, { recursive: true, force: true })
            rmSync(postEnvSys.root, { recursive: true, force: true })
          }

          // 6d. Fault after CA rename before writeCa returns (both after onRenamed and before the write marker):
          // Neither case may report "did not update ... home CA".
          const postRenameHome = mkdtempSync(join(tmpdir(), "scro-fw-post-rename-"))
          const postRenameScroDir = join(postRenameHome, ".config", "scro")
          let postRenameMode: "after-marker" | "before-marker" | "normal" = "after-marker"
          const postRenameSys = makeTestForwarderSystem({
            platform: "linux",
            users: {
              agent: { name: "agent", group: "agent", uid: 1000, gid: 1000, groups: ["agent"], home: postRenameHome },
              scro: { name: "scro", group: "scro", uid: 499, gid: 499, shell: "/usr/sbin/nologin", home: "/nonexistent" },
            },
            runUserHomeOverride: (_user, req) => {
              if (req.op === "write-setup-home" && postRenameMode !== "normal") {
                const mode = postRenameMode
                postRenameMode = "normal"
                return Effect.gen(function* () {
                  const res = yield* Effect.promise(() =>
                    executeUserHomeOp(req, writeEnvFile, {
                      writeCa: async (path, bytes, fileMode, tag, hooks) => {
                        await writeAtomically(path, bytes, fileMode, tag, mode === "after-marker" ? hooks : undefined)
                        throw new Error(`simulated post-rename fault (${mode})`)
                      },
                    }),
                  )
                  if (res.ok) return res
                  return yield* Effect.fail<UserHomeFailure>({
                    outcome: "refused",
                    message: res.error,
                    ...(res.code === undefined ? {} : { code: res.code }),
                  })
                })
              }
              return undefined
            },
          })
          try {
            const postRenameLine = `https://box-post-rename:${tokenA}@127.0.0.1:${listener.port} ca-sha256=${newCa.sha256}`
            const rAfterMarker = yield* runCli(
              { url: "http://127.0.0.1:9", forwarderSystem: postRenameSys.layer, keys: scriptedKeys({ stdin: postRenameLine }).layer },
              "setup",
              "forwarder",
              "--user",
              "agent",
              "--stdin",
            )
            assert.strictEqual(rAfterMarker.code, 1)
            const afterMarkerErr = rAfterMarker.err.join("\n")
            assert.include(afterMarkerErr, "stopped partway")
            assert.include(afterMarkerErr, "wrote ~/.config/scro/ca.pem")
            assert.notInclude(afterMarkerErr, "did not update agent's home CA")
            assert.strictEqual(readFileSync(join(postRenameScroDir, "ca.pem"), "utf8"), newCa.pem)
            assert.isFalse(existsSync(join(postRenameScroDir, "env")))

            rmSync(join(postRenameScroDir, "ca.pem"), { force: true })
            postRenameMode = "before-marker"
            const rBeforeMarker = yield* runCli(
              { url: "http://127.0.0.1:9", forwarderSystem: postRenameSys.layer, keys: scriptedKeys({ stdin: postRenameLine }).layer },
              "setup",
              "forwarder",
              "--user",
              "agent",
              "--stdin",
            )
            assert.strictEqual(rBeforeMarker.code, 1)
            const beforeMarkerErr = rBeforeMarker.err.join("\n")
            assert.include(beforeMarkerErr, "could not confirm whether agent's home CA, certs, or env file were updated")
            assert.notInclude(beforeMarkerErr, "did not update agent's home CA")
            assert.strictEqual(readFileSync(join(postRenameScroDir, "ca.pem"), "utf8"), newCa.pem)
            assert.isFalse(existsSync(join(postRenameScroDir, "env")))

            const rPostRenameRetry = yield* runCli(
              { url: "http://127.0.0.1:9", forwarderSystem: postRenameSys.layer, keys: scriptedKeys({ stdin: postRenameLine }).layer },
              "setup",
              "forwarder",
              "--user",
              "agent",
              "--stdin",
            )
            assert.strictEqual(rPostRenameRetry.code, 0, rPostRenameRetry.err.join("\n"))
            assert.include(readFileSync(join(postRenameScroDir, "env"), "utf8"), "box-post-rename:scrofw_")
          } finally {
            rmSync(postRenameHome, { recursive: true, force: true })
            rmSync(postRenameSys.root, { recursive: true, force: true })
          }

          // 6e. Unconfirmed lock cleanup and foreign lock preservation report targetUser's actual lock path (never ~/).
          const lockMsgHome = mkdtempSync(join(tmpdir(), "scro-fw-lock-msg-"))
          const lockMsgScroDir = join(lockMsgHome, ".config", "scro")
          const lockMsgPath = join(lockMsgScroDir, ".env-lock")
          mkdirSync(lockMsgScroDir, { recursive: true, mode: 0o700 })
          let lockMsgMode: "unconfirmed-release" | "foreign-lock" = "unconfirmed-release"
          const lockMsgSys = makeTestForwarderSystem({
            platform: "linux",
            users: {
              agent: { name: "agent", group: "agent", uid: 1000, gid: 1000, groups: ["agent"], home: lockMsgHome },
              scro: { name: "scro", group: "scro", uid: 499, gid: 499, shell: "/usr/sbin/nologin", home: "/nonexistent" },
            },
            runUserHomeOverride: (_user, req) => {
              if (req.op === "write-setup-home") {
                if (lockMsgMode === "foreign-lock" && !lockExists(lockMsgPath)) {
                  mkdirSync(lockMsgPath, { mode: 0o700 })
                }
                return Effect.fail<UserHomeFailure>({
                  outcome: "unconfirmed",
                  message: "timed out after 250ms",
                })
              }
              if (req.op === "release-env-lock" && lockMsgMode === "unconfirmed-release") {
                return Effect.fail<UserHomeFailure>({
                  outcome: "unconfirmed",
                  message: "release helper failed",
                })
              }
              return undefined
            },
          })
          try {
            const lockMsgLine = `https://box-lock-msg:${tokenA}@127.0.0.1:${listener.port} ca-sha256=${newCa.sha256}`
            const rUnconfirmedCleanup = yield* runCli(
              { url: "http://127.0.0.1:9", forwarderSystem: lockMsgSys.layer, keys: scriptedKeys({ stdin: lockMsgLine }).layer },
              "setup",
              "forwarder",
              "--user",
              "agent",
              "--stdin",
            )
            assert.strictEqual(rUnconfirmedCleanup.code, 1)
            const unconfirmedCleanupErr = rUnconfirmedCleanup.err.join("\n")
            assert.include(unconfirmedCleanupErr, `could not confirm cleanup of ${lockMsgPath}`)
            assert.include(unconfirmedCleanupErr, "inspect it as agent")
            assert.notInclude(unconfirmedCleanupErr, "~/.config/scro/.env-lock")
            assert.notInclude(unconfirmedCleanupErr, "rm -rf")

            lockMsgMode = "foreign-lock"
            const rForeignLock = yield* runCli(
              { url: "http://127.0.0.1:9", forwarderSystem: lockMsgSys.layer, keys: scriptedKeys({ stdin: lockMsgLine }).layer },
              "setup",
              "forwarder",
              "--user",
              "agent",
              "--stdin",
            )
            assert.strictEqual(rForeignLock.code, 1)
            const foreignLockErr = rForeignLock.err.join("\n")
            assert.include(foreignLockErr, `${lockMsgPath} is held by another process; leave it in place`)
            assert.notInclude(foreignLockErr, "~/.config/scro/.env-lock")
            assert.notInclude(foreignLockErr, "rm -rf")
            // Foreign lock must stay untouched on disk.
            assert.isTrue(lstatSync(lockMsgPath).isDirectory())
          } finally {
            rmSync(lockMsgHome, { recursive: true, force: true })
            rmSync(lockMsgSys.root, { recursive: true, force: true })
          }
        } finally {
          rmSync(home, { recursive: true, force: true })
          rmSync(work, { recursive: true, force: true })
          rmSync(sys.root, { recursive: true, force: true })
        }
      }).pipe(Effect.scoped),
    )
  })

  describe("setup forwarder --attest-manifest", () => {
    const pinName = "SCRO_ATTEST_MANIFEST_KEY_SHA256"
    const authority = createSyntheticAuthority()

    beforeEach(() => {
      vi.stubEnv(pinName, authority.manifestKeySha256)
    })

    afterEach(() => {
      vi.useRealTimers()
      vi.unstubAllEnvs()
    })

    it.effect("enforces setup-derived proxy_ca_sha256, live TLS leaf SPKIs, and settings_sha256 before writing store or env", () =>
      Effect.gen(function* () {
        const tlsCa = testProxyCA(["IP:127.0.0.1", "IP:127.0.0.1"])
        const [vaultLeaf, uiLeaf] = tlsCa.leaves
        if (vaultLeaf === undefined || uiLeaf === undefined) return assert.fail("missing TLS leaves")
        const proxyCa = testProxyCA(["IP:127.0.0.1"])
        const [proxyLeaf] = proxyCa.leaves
        if (proxyLeaf === undefined) return assert.fail("missing proxy leaf")

        const listener = yield* serveProxyTLS(proxyLeaf, proxyCa.pem)
        const uiServer = yield* serveHttpsEndpoint(uiLeaf, tlsCa.pem)
        const settingsSha256 = "22".repeat(32)
        let mode: "match" | "wrong-ca" = "match"
        let vaultSpki = ""
        const vaultServer = yield* serveHttpsEndpoint(vaultLeaf, tlsCa.pem, (req, res) => {
          const nonce = new URL(req.url ?? "/", "https://127.0.0.1").searchParams.get("nonce") ?? ""
          res.writeHead(200, { "content-type": "application/json" })
          res.end(
            authority.buildAwsBundle({
              nonce,
              proxyCaSha256: mode === "wrong-ca" ? "ee".repeat(32) : proxyCa.sha256,
              settingsSha256,
              vaultTlsSpkiSha256: vaultSpki,
              uiTlsSpkiSha256: uiServer.spkiSha256,
            }),
          )
        })
        vaultSpki = vaultServer.spkiSha256

        const work = mkdtempSync(join(tmpdir(), "scro-fw-attest-"))
        const homeBad = mkdtempSync(join(tmpdir(), "scro-fw-attest-bad-"))
        const homeOk = mkdtempSync(join(tmpdir(), "scro-fw-attest-ok-"))
        const manifestPath = join(work, "manifest.json")
        writeFileSync(manifestPath, authority.manifestJson, "utf8")
        const attestationTransport = Layer.succeed(AttestationTransport, makeLiveAttestationTransport({ ca: [tlsCa.pem] }))

        const sysBad = makeTestForwarderSystem({
          platform: "linux",
          users: {
            agent: { name: "agent", group: "agent", uid: 1000, gid: 1000, groups: ["agent"], home: homeBad },
            scro: { name: "scro", group: "scro", uid: 499, gid: 499, shell: "/usr/sbin/nologin", home: "/nonexistent" },
          },
        })
        const sysOk = makeTestForwarderSystem({
          platform: "linux",
          users: {
            agent: { name: "agent", group: "agent", uid: 1000, gid: 1000, groups: ["agent"], home: homeOk },
            scro: { name: "scro", group: "scro", uid: 499, gid: 499, shell: "/usr/sbin/nologin", home: "/nonexistent" },
          },
        })
        yield* Effect.addFinalizer(() =>
          Effect.sync(() => {
            rmSync(work, { recursive: true, force: true })
            rmSync(homeBad, { recursive: true, force: true })
            rmSync(homeOk, { recursive: true, force: true })
            rmSync(sysBad.root, { recursive: true, force: true })
            rmSync(sysOk.root, { recursive: true, force: true })
          }),
        )

        const line = `https://box-attested:${tokenA}@127.0.0.1:${listener.port} ca-sha256=${proxyCa.sha256}`

        // Mismatch fails closed: no token store record, no env file written.
        mode = "wrong-ca"
        const rFail = yield* runCli(
          {
            url: "http://127.0.0.1:9",
            forwarderSystem: sysBad.layer,
            keys: scriptedKeys({ stdin: line }).layer,
            attestationTransport,
          },
          "setup",
          "forwarder",
          "--user",
          "agent",
          "--stdin",
          "--attest-manifest",
          manifestPath,
          "--attest-vault",
          vaultServer.url,
          "--attest-ui",
          uiServer.url,
          "--attest-settings-sha256",
          settingsSha256,
        )
        assert.strictEqual(rFail.code, 1)
        assert.match(rFail.err.join("\n"), /proxy_ca_sha256.*Nothing was written/i)
        assert.isFalse(existsSync(agentRecordPath(sysBad.paths.storeDir, "box-attested")))
        assert.isFalse(existsSync(join(homeBad, ".config", "scro", "env")))

        // --enroll --proxy --ca-sha256 fails closed before opening any enrollment offer on mismatch.
        const rEnrollFail = yield* runCli(
          {
            url: "http://127.0.0.1:9",
            forwarderSystem: sysBad.layer,
            attestationTransport,
          },
          "setup",
          "forwarder",
          "--user",
          "agent",
          "--enroll",
          "--proxy",
          `127.0.0.1:${listener.port}`,
          "--ca-sha256",
          proxyCa.sha256,
          "--attest-manifest",
          manifestPath,
          "--attest-vault",
          vaultServer.url,
          "--attest-ui",
          uiServer.url,
          "--attest-settings-sha256",
          settingsSha256,
        )
        assert.strictEqual(rEnrollFail.code, 1)
        assert.match(rEnrollFail.err.join("\n"), /proxy_ca_sha256.*Nothing was written/i)
        assert.isFalse(existsSync(agentRecordPath(sysBad.paths.storeDir, "box-attested")))

        // Matching attestation succeeds and installs the forwarder record + env.
        mode = "match"
        const rOk = yield* runCli(
          {
            url: "http://127.0.0.1:9",
            forwarderSystem: sysOk.layer,
            keys: scriptedKeys({ stdin: line }).layer,
            attestationTransport,
          },
          "setup",
          "forwarder",
          "--user",
          "agent",
          "--stdin",
          "--attest-manifest",
          manifestPath,
          "--attest-vault",
          vaultServer.url,
          "--attest-ui",
          uiServer.url,
          "--attest-settings-sha256",
          settingsSha256,
        )
        assert.strictEqual(rOk.code, 0, rOk.err.join("\n"))
        assert.isTrue(existsSync(agentRecordPath(sysOk.paths.storeDir, "box-attested")))
        assert.isTrue(existsSync(join(homeOk, ".config", "scro", "env")))

        // Refuses --attest-* on maintenance and standalone canary modes.
        const rUpgrade = yield* runCli(
          { url: "http://127.0.0.1:9", forwarderSystem: sysOk.layer, attestationTransport },
          "setup",
          "forwarder",
          "--user",
          "agent",
          "--upgrade",
          "--attest-manifest",
          manifestPath,
          "--attest-vault",
          vaultServer.url,
        )
        assert.strictEqual(rUpgrade.code, 1)
        assert.match(rUpgrade.err.join("\n"), /only be used when installing or enrolling/i)

        const rCanaries = yield* runCli(
          { url: "http://127.0.0.1:9", forwarderSystem: sysOk.layer, attestationTransport },
          "setup",
          "forwarder",
          "--user",
          "agent",
          "--canaries",
          "--attest-manifest",
          manifestPath,
          "--attest-vault",
          vaultServer.url,
        )
        assert.strictEqual(rCanaries.code, 1)
        assert.match(rCanaries.err.join("\n"), /only be used when installing or enrolling/i)
      }).pipe(Effect.scoped),
    )

    it.effect("verifies live attestation BEFORE opening machine offers on --enroll --vault and pins admitted ca_sha256", () =>
      Effect.gen(function* () {
        const tlsCa = testProxyCA(["IP:127.0.0.1", "IP:127.0.0.1"])
        const [vaultLeaf, uiLeaf] = tlsCa.leaves
        if (vaultLeaf === undefined || uiLeaf === undefined) return assert.fail("missing TLS leaves")
        const proxyCa = testProxyCA(["IP:127.0.0.1"])
        const [proxyLeaf] = proxyCa.leaves
        if (proxyLeaf === undefined) return assert.fail("missing proxy leaf")

        const listener = yield* serveProxyTLS(proxyLeaf, proxyCa.pem)
        const uiServer = yield* serveHttpsEndpoint(uiLeaf, tlsCa.pem)
        const settingsSha256 = "22".repeat(32)
        const offerRequests: Array<string> = []
        let admittedCaSha256 = proxyCa.sha256
        let vaultSpki = ""

        const vaultServer = yield* serveHttpsEndpoint(vaultLeaf, tlsCa.pem, (req, res) => {
          const url = req.url ?? "/"
          if (req.method === "GET" && url.startsWith("/v1/attestation?")) {
            const nonce = new URL(url, "https://127.0.0.1").searchParams.get("nonce") ?? ""
            res.writeHead(200, { "content-type": "application/json" })
            res.end(
              authority.buildAwsBundle({
                nonce,
                proxyCaSha256: proxyCa.sha256,
                settingsSha256,
                vaultTlsSpkiSha256: vaultSpki,
                uiTlsSpkiSha256: uiServer.spkiSha256,
              }),
            )
            return
          }
          offerRequests.push(`${req.method ?? ""} ${url}`)
          if (req.method === "GET" && url === "/v1/machine-offers/challenge") {
            res.writeHead(200, { "content-type": "application/json" })
            res.end(
              JSON.stringify({
                challenge: randomBytes(32).toString("base64url"),
                nonce: "enroll-nonce-1",
                expires_at: "2030-01-01T00:00:00Z",
              }),
            )
            return
          }
          const chunks: Array<Buffer> = []
          req.on("data", (c: Buffer) => chunks.push(c))
          req.on("end", () => {
            const bodyText = Buffer.concat(chunks).toString("utf8")
            if (req.method === "POST" && url === "/v1/machine-offers") {
              const parsed = Schema.decodeUnknownSync(
                Schema.fromJsonString(
                  Schema.Struct({
                    public_key: Schema.String,
                    secret_sha256: Schema.String,
                    replace_token_id: Schema.optionalKey(Schema.String),
                  }),
                ),
              )(bodyText)
              const offerIdBytes = Buffer.alloc(16, 0x42)
              const code = machineOfferCode(
                offerIdBytes,
                Buffer.from(parsed.public_key, "base64url"),
                Buffer.from(parsed.secret_sha256, "base64url"),
                parsed.replace_token_id ?? "",
              )
              res.writeHead(201, { "content-type": "application/json" })
              res.end(
                JSON.stringify({
                  offer_id: offerIdBytes.toString("base64url"),
                  code,
                  expires_at: "2030-01-01T00:00:00Z",
                }),
              )
              return
            }
            if (req.method === "POST" && url === "/v1/machine-offers/status") {
              res.writeHead(200, { "content-type": "application/json" })
              res.end(
                JSON.stringify({
                  state: "admitted",
                  token_id: "AAECAwQFBgc",
                  agent_id: "box-enrolled",
                  expires_at: "2030-01-01T00:00:00Z",
                  ca_sha256: admittedCaSha256,
                  proxy_host: "127.0.0.1",
                  proxy_port: listener.port,
                }),
              )
              return
            }
            res.writeHead(404)
            res.end()
          })
        })
        vaultSpki = vaultServer.spkiSha256

        const customEnrollFetch: EnrollFetch = (url, init) =>
          new Promise((resolve, reject) => {
            const parsed = new URL(url)
            const req = httpsRequest(
              {
                host: parsed.hostname,
                port: Number(parsed.port),
                path: `${parsed.pathname}${parsed.search}`,
                method: init?.method ?? "GET",
                headers: { ...init?.headers, connection: "close" },
                ca: [tlsCa.pem],
                rejectUnauthorized: true,
                agent: false,
              },
              (res) => {
                const chunks: Array<Buffer> = []
                res.on("data", (c: Buffer) => chunks.push(c))
                res.on("end", () => {
                  const text = Buffer.concat(chunks).toString("utf8")
                  resolve({ status: res.statusCode ?? 0, text: async () => text })
                })
                res.on("error", reject)
              },
            )
            req.on("error", reject)
            if (init?.body !== undefined) req.write(init.body, "utf8")
            req.end()
          })

        const work = mkdtempSync(join(tmpdir(), "scro-fw-enroll-attest-"))
        const homeFail = mkdtempSync(join(tmpdir(), "scro-fw-enroll-fail-"))
        const homeMismatch = mkdtempSync(join(tmpdir(), "scro-fw-enroll-ca-"))
        const homeOk = mkdtempSync(join(tmpdir(), "scro-fw-enroll-ok-"))
        const manifestPath = join(work, "manifest.json")
        writeFileSync(manifestPath, authority.manifestJson, "utf8")
        const attestationTransport = Layer.succeed(AttestationTransport, makeLiveAttestationTransport({ ca: [tlsCa.pem] }))

        const makeSys = (home: string) =>
          makeTestForwarderSystem({
            platform: "linux",
            users: {
              agent: { name: "agent", group: "agent", uid: 1000, gid: 1000, groups: ["agent"], home },
              scro: { name: "scro", group: "scro", uid: 499, gid: 499, shell: "/usr/sbin/nologin", home: "/nonexistent" },
            },
            enrollFetch: customEnrollFetch,
          })
        const sysFail = makeSys(homeFail)
        const sysMismatch = makeSys(homeMismatch)
        const sysOk = makeSys(homeOk)
        yield* Effect.addFinalizer(() =>
          Effect.sync(() => {
            rmSync(work, { recursive: true, force: true })
            rmSync(homeFail, { recursive: true, force: true })
            rmSync(homeMismatch, { recursive: true, force: true })
            rmSync(homeOk, { recursive: true, force: true })
            rmSync(sysFail.root, { recursive: true, force: true })
            rmSync(sysMismatch.root, { recursive: true, force: true })
            rmSync(sysOk.root, { recursive: true, force: true })
          }),
        )

        // 1. Rejects http:// --vault and mismatched --attest-vault origins before any network call.
        const rHttp = yield* runCli(
          { url: "http://127.0.0.1:9", forwarderSystem: sysFail.layer, attestationTransport },
          "setup",
          "forwarder",
          "--user",
          "agent",
          "--enroll",
          "--vault",
          "http://127.0.0.1:8081",
          "--attest-manifest",
          manifestPath,
          "--attest-settings-sha256",
          settingsSha256,
        )
        assert.strictEqual(rHttp.code, 1)
        assert.match(rHttp.err.join("\n"), /must use https:\/\//i)

        const rDiffOrigin = yield* runCli(
          { url: "http://127.0.0.1:9", forwarderSystem: sysFail.layer, attestationTransport },
          "setup",
          "forwarder",
          "--user",
          "agent",
          "--enroll",
          "--vault",
          vaultServer.url,
          "--attest-vault",
          uiServer.url,
          "--attest-manifest",
          manifestPath,
          "--attest-settings-sha256",
          settingsSha256,
        )
        assert.strictEqual(rDiffOrigin.code, 1)
        assert.match(rDiffOrigin.err.join("\n"), /must match --vault/i)

        // 2. Fail-before-offer: wrong settings_sha256 aborts BEFORE GET /v1/machine-offers/challenge.
        const rPreFail = yield* runCli(
          { url: "http://127.0.0.1:9", forwarderSystem: sysFail.layer, attestationTransport },
          "setup",
          "forwarder",
          "--user",
          "agent",
          "--enroll",
          "--vault",
          vaultServer.url,
          "--attest-manifest",
          manifestPath,
          "--attest-ui",
          uiServer.url,
          "--attest-settings-sha256",
          "dd".repeat(32),
        )
        assert.strictEqual(rPreFail.code, 1)
        assert.match(rPreFail.err.join("\n"), /settings_sha256.*Nothing was written/i)
        assert.deepStrictEqual(offerRequests, [], "no machine-offer request may run when pre-enrollment attestation fails")
        assert.isFalse(existsSync(join(homeFail, ".config", "scro", "env")))

        // 3. Post-admission CA mismatch fails closed before writing store or env.
        admittedCaSha256 = "ee".repeat(32)
        const rCaMismatch = yield* runCli(
          { url: "http://127.0.0.1:9", forwarderSystem: sysMismatch.layer, attestationTransport },
          "setup",
          "forwarder",
          "--user",
          "agent",
          "--enroll",
          "--vault",
          vaultServer.url,
          "--attest-manifest",
          manifestPath,
          "--attest-ui",
          uiServer.url,
          "--attest-settings-sha256",
          settingsSha256,
        )
        assert.strictEqual(rCaMismatch.code, 1)
        assert.match(rCaMismatch.err.join("\n"), /does not match the attested proxy_ca_sha256.*Nothing was written/i)
        assert.isFalse(existsSync(agentRecordPath(sysMismatch.paths.storeDir, "box-enrolled")))
        assert.isFalse(existsSync(join(homeMismatch, ".config", "scro", "env")))

        // 4. Happy path: pre-enrollment attestation passes, offer completes, admitted ca_sha256 matches, store + env written.
        offerRequests.length = 0
        admittedCaSha256 = proxyCa.sha256
        const rOk = yield* runCli(
          { url: "http://127.0.0.1:9", forwarderSystem: sysOk.layer, attestationTransport },
          "setup",
          "forwarder",
          "--user",
          "agent",
          "--enroll",
          "--vault",
          vaultServer.url,
          "--attest-manifest",
          manifestPath,
          "--attest-ui",
          uiServer.url,
          "--attest-settings-sha256",
          settingsSha256,
        )
        assert.strictEqual(rOk.code, 0, rOk.err.join("\n"))
        assert.deepStrictEqual(offerRequests, [
          "GET /v1/machine-offers/challenge",
          "POST /v1/machine-offers",
          "POST /v1/machine-offers/status",
        ])
        assert.isTrue(existsSync(agentRecordPath(sysOk.paths.storeDir, "box-enrolled")))
        assert.isTrue(existsSync(join(homeOk, ".config", "scro", "env")))
        assert.strictEqual(
          createHash("sha256").update(readFileSync(join(homeOk, ".config", "scro", "ca.pem"))).digest("hex"),
          createHash("sha256").update(proxyCa.pem).digest("hex"),
        )
      }).pipe(Effect.scoped),
    )
  })
})
