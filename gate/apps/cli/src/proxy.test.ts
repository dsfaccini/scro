// The CLI binary's runtime, Bun, reaching scro the way an agent machine
// does: through an HTTPS proxy that wants the capability token, to the agent
// host scro.agent, trusting the proxy CA from SSL_CERT_FILE or
// NODE_EXTRA_CA_CERTS. Needs `bun` and `openssl` on PATH.
import { execFile, execFileSync } from "node:child_process"
import { mkdirSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs"
import { createServer } from "node:https"
import { connect } from "node:net"
import type { AddressInfo } from "node:net"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { serveAgentApi } from "@scro/web/test/agent"
import { testLayer } from "@scro/web/test/harness"
import { assert, describe, it } from "@effect/vitest"
import { Effect } from "effect"
import { proxyRefusal } from "./proxy-refusal"

const proxyUser = "laptop"
const proxyToken = "scro_test-token"
const refusal = "scro: machine token expired at 2026-12-03 12:25 UTC; ask the person to renew it on the vault page"

/** A throwaway CA and a certificate for scro.agent and 127.0.0.1, signed by it. */
const certificates = () => {
  const dir = mkdtempSync(join(tmpdir(), "scro-proxy-"))
  const at = (name: string) => join(dir, name)
  const openssl = (...args: Array<string>) => execFileSync("openssl", args, { stdio: "ignore" })
  const ec = ["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes"]
  openssl("req", "-x509", ...ec, "-keyout", at("ca.key"), "-out", at("ca.crt"), "-days", "2", "-subj", "/CN=test proxy CA")
  openssl("req", ...ec, "-keyout", at("leaf.key"), "-out", at("leaf.csr"), "-subj", "/CN=scro.agent")
  writeFileSync(at("ext.cnf"), "subjectAltName=DNS:scro.agent,IP:127.0.0.1\nextendedKeyUsage=serverAuth\n")
  openssl(
    "x509",
    "-req",
    "-in",
    at("leaf.csr"),
    "-CA",
    at("ca.crt"),
    "-CAkey",
    at("ca.key"),
    "-CAcreateserial",
    "-out",
    at("leaf.crt"),
    "-days",
    "2",
    "-extfile",
    at("ext.cnf"),
  )
  return { ca: at("ca.crt"), key: readFileSync(at("leaf.key"), "utf8"), cert: readFileSync(at("leaf.crt"), "utf8") }
}

/**
 * An HTTPS CONNECT proxy on 127.0.0.1, like the proxy process's listener: it wants
 * the capability token as Basic proxy auth and tunnels scro.agent:443 to
 * `agentHost`. Returns its port; it closes with the scope.
 */
const serveProxy = (tls: { readonly key: string; readonly cert: string }, agentHost: URL) =>
  Effect.gen(function* () {
    const expected = `Basic ${Buffer.from(`${proxyUser}:${proxyToken}`).toString("base64")}`
    const proxy = createServer(tls)
    proxy.on("connect", (req, socket, head) => {
      if (req.headers["proxy-authorization"] !== expected) {
        // The proxy process names its reason in the body; with the token "bare" this proxy names none.
        const bare = req.headers["proxy-authorization"] === `Basic ${Buffer.from(`${proxyUser}:bare`).toString("base64")}`
        const body = bare ? "" : `${refusal}\n`
        socket.end(`HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: ${Buffer.byteLength(body)}\r\n\r\n${body}`)
        return
      }
      if (req.url !== "scro.agent:443") {
        socket.end("HTTP/1.1 403 Forbidden\r\n\r\n")
        return
      }
      const upstream = connect(Number(agentHost.port), agentHost.hostname, () => {
        socket.write("HTTP/1.1 200 Connection Established\r\n\r\n")
        upstream.write(head)
        upstream.pipe(socket)
        socket.pipe(upstream)
      })
      upstream.on("error", () => socket.destroy())
      socket.on("error", () => upstream.destroy())
    })
    yield* Effect.acquireRelease(
      Effect.callback<void>((resume) => {
        proxy.listen(0, "127.0.0.1", () => resume(Effect.void))
      }),
      () =>
        Effect.callback<void>((resume) => {
          proxy.closeAllConnections()
          proxy.close(() => resume(Effect.void))
        }),
    )
    const address: AddressInfo | string | null = proxy.address()
    if (address === null || typeof address === "string") return yield* Effect.die("proxy has no port")
    return address.port
  })

interface Ran {
  readonly code: number
  readonly stdout: string
  readonly stderr: string
}

/** Runs the CLI entry point under Bun with `env` added to a clean environment. */
const bunCli = (env: Record<string, string>, ...args: Array<string>) =>
  Effect.callback<Ran>((resume) => {
    execFile(
      "bun",
      [join(import.meta.dirname, "bin.ts"), ...args],
      { env: { PATH: process.env["PATH"] ?? "", HOME: process.env["HOME"] ?? "", ...env }, timeout: 30_000 },
      (error, stdout, stderr) => {
        const code = error === null ? 0 : typeof error.code === "number" ? error.code : 1
        resume(Effect.succeed({ code, stdout, stderr }))
      },
    )
  })

describe("scro through the proxy process's proxy", () => {
  it.effect(
    "Bun honors HTTPS_PROXY with the machine token and trusts the proxy CA from SSL_CERT_FILE or NODE_EXTRA_CA_CERTS",
    () =>
      Effect.gen(function* () {
        const tls = certificates()
        const agentHost = new URL(yield* serveAgentApi("laptop", tls))
        const port = yield* serveProxy(tls, agentHost)
        const proxy = `https://${proxyUser}:${proxyToken}@127.0.0.1:${port}`

        const viaCertFile = yield* bunCli({ HTTPS_PROXY: proxy, SSL_CERT_FILE: tls.ca }, "whoami")
        assert.deepStrictEqual([viaCertFile.code, viaCertFile.stdout.split("\n")[0]], [0, "machine laptop"])
        const viaExtraCerts = yield* bunCli({ HTTPS_PROXY: proxy, NODE_EXTRA_CA_CERTS: tls.ca }, "whoami")
        assert.deepStrictEqual([viaExtraCerts.code, viaExtraCerts.stdout.split("\n")[0]], [0, "machine laptop"])

        const untrusted = yield* bunCli({ HTTPS_PROXY: proxy }, "whoami")
        assert.strictEqual(untrusted.code, 1)
        assert.include(untrusted.stderr, "Could not reach scro at https://scro.agent")
        const wrongToken = yield* bunCli(
          { HTTPS_PROXY: `https://${proxyUser}:nope@127.0.0.1:${port}`, SSL_CERT_FILE: tls.ca },
          "whoami",
        )
        assert.strictEqual(wrongToken.code, 1)
        assert.strictEqual(wrongToken.stderr.split("\n")[0], refusal)
        assert.include(wrongToken.stderr, "407")
        const bare = yield* bunCli({ HTTPS_PROXY: `https://${proxyUser}:bare@127.0.0.1:${port}`, SSL_CERT_FILE: tls.ca }, "whoami")
        assert.strictEqual(bare.code, 1)
        assert.include(bare.stderr, "407")
        assert.include(untrusted.stderr, "Set HTTPS_PROXY")

        const closed = yield* bunCli({ HTTPS_PROXY: `https://${proxyUser}:${proxyToken}@127.0.0.1:1`, SSL_CERT_FILE: tls.ca }, "whoami")
        assert.strictEqual(closed.code, 1)
        assert.include(closed.stderr, "The proxy process at 127.0.0.1:1 did not answer: it may be restarting, or this computer cannot reach 127.0.0.1:1.")
        assert.notInclude(closed.stderr, proxyToken)
      }).pipe(Effect.scoped, Effect.provide(testLayer)),
    60_000,
  )

  it.effect("reads the listener's 407 reason only from a listener the trusted CAs verify", () =>
    Effect.gen(function* () {
      const tls = certificates()
      const agentHost = new URL(yield* serveAgentApi("laptop", tls))
      const port = yield* serveProxy(tls, agentHost)
      const proxy = new URL(`https://${proxyUser}:nope@127.0.0.1:${port}`)
      assert.strictEqual(yield* proxyRefusal(proxy, "scro.agent:443", [readFileSync(tls.ca, "utf8")]), refusal)
      assert.strictEqual(yield* proxyRefusal(proxy, "scro.agent:443", []), undefined)
    }).pipe(Effect.scoped, Effect.provide(testLayer)),
  )

  it.effect("on a shell without HTTPS_PROXY, scro's own commands load ~/.config/scro/env for their requests; a proxy the caller set wins (C274)", () =>
    Effect.gen(function* () {
      const tls = certificates()
      const agentHost = new URL(yield* serveAgentApi("laptop", tls))
      const port = yield* serveProxy(tls, agentHost)
      const home = mkdtempSync(join(tmpdir(), "scro-home-"))
      mkdirSync(join(home, ".config", "scro"), { recursive: true, mode: 0o700 })
      const proxyLine = `export HTTPS_PROXY=https://${proxyUser}:${proxyToken}@127.0.0.1:${port}`
      writeFileSync(join(home, ".config", "scro", "env"), `${proxyLine}\nexport NODE_EXTRA_CA_CERTS=${tls.ca}\n`, { mode: 0o600 })

      for (const args of [["whoami"], ["--json", "whoami"], ["--log-level", "error", "whoami"]]) {
        const bare = yield* bunCli({ HOME: home }, ...args)
        assert.strictEqual(bare.code, 0, bare.stderr)
        assert.include(bare.stdout, "laptop")
      }
      const callers = yield* bunCli({ HOME: home, HTTPS_PROXY: `https://${proxyUser}:nope@127.0.0.1:${port}`, SSL_CERT_FILE: tls.ca }, "whoami")
      assert.strictEqual(callers.code, 1)
      assert.include(callers.stderr, refusal)
    }).pipe(Effect.scoped, Effect.provide(testLayer)),
    60_000,
  )
})
