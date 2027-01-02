/** scro's SSH agent and `scro ssh dial`, over the agent protocol and a loopback TCP server. */
import { execFile, spawn, spawnSync } from "node:child_process"
import { createHash, generateKeyPairSync } from "node:crypto"
import { mkdirSync, mkdtempSync, realpathSync, rmSync, statSync, writeFileSync } from "node:fs"
import { createServer as createTlsServer } from "node:https"
import { connect, createServer, type Server, type Socket } from "node:net"
import { join } from "node:path"
import { PassThrough } from "node:stream"
import { Effect, Schema } from "effect"
import { afterAll, afterEach, assert, beforeEach, describe, it } from "vitest"
import { createMachineKey, KEY_PROOF_HEADER, writeMachineKeyFile } from "../forwarder/keys"
import { endForwarderSession, mintForwarderSession, parseForwarderProxyUrl } from "../forwarder/session-client"
import { startForwarderServer } from "../forwarder/server"
import { hashForwarderSecret, newForwarderSecret } from "../forwarder/store"
import { testProxyCA } from "../keys/test-proxy-listener"
import { agentMessage, dialExtension, extensionFrame, FrameReader, maxAgentFrame, sessionBindExtension } from "./agent-protocol"
import { readSshAgentStatus, type RunningSshAgent, startSshAgent } from "./agent-server"
import { dialSsh } from "./dial"
import { argumentsOf, commandOf, sshDestination } from "./peer"
import { publicKeyOf, sshFingerprint } from "./public-key"
import { identityRow, listenOnLoopback, startTestBroker, type TestBroker } from "./test-broker"

const signBody = Schema.decodeUnknownSync(
  Schema.Struct({
    public_key_blob_b64: Schema.String,
    data_b64: Schema.String,
    flags: Schema.Int,
    session_binds: Schema.Array(Schema.Struct({ host_key: Schema.String, session_id: Schema.String, signature: Schema.String, is_forwarding: Schema.Boolean })),
  }),
)

const pem = generateKeyPairSync("ec", {
  namedCurve: "P-384",
  publicKeyEncoding: { type: "spki", format: "pem" },
  privateKeyEncoding: { type: "pkcs8", format: "pem" },
}).privateKey
const parsed = publicKeyOf(Buffer.from(pem))
if ("problem" in parsed) throw new Error(parsed.problem)
const userKey = parsed

// A Unix socket's path holds about 100 bytes, fewer than the folder macOS names in TMPDIR leaves.
const root = mkdtempSync(join(realpathSync("/tmp"), "scro-ssh-test-"))
let broker: TestBroker
let agent: RunningSshAgent

beforeEach(async () => {
  broker = await startTestBroker()
  broker.answers.set("/v1/identities", () => ({ status: 200, body: { identities: [identityRow("deploy-key", userKey)] } }))
  broker.answers.set("/v1/sign", () => ({ status: 200, body: { signature_b64: Buffer.from("signature").toString("base64") } }))
  broker.answers.set("/v1/dial-check", () => ({ status: 200, body: { ok: true, lease_ttl_ms: 15_000 } }))
  agent = await startSshAgent({ socketPath: join(root, "a", "agent.sock"), endpoint: () => Promise.resolve(broker.endpoint) })
})
afterEach(async () => {
  await agent.close()
  await broker.close()
})
afterAll(() => rmSync(root, { recursive: true, force: true }))

const u32 = (n: number) => {
  const b = Buffer.alloc(4)
  b.writeUInt32BE(n)
  return b
}
const str = (b: Buffer | string) => Buffer.concat([u32(Buffer.byteLength(b)), Buffer.from(b)])
const frameOf = (type: number, ...parts: ReadonlyArray<Buffer>) => {
  const body = Buffer.concat([Buffer.from([type]), ...parts])
  return Buffer.concat([u32(body.length), body])
}
const bindFrame = (forwarding: boolean) =>
  frameOf(agentMessage.extension, str(sessionBindExtension), str("host"), str("session"), str("sig"), Buffer.from([forwarding ? 1 : 0]))
const signRequest = frameOf(agentMessage.signRequest, str(userKey.blob), str("login"), u32(4))

/** Sends frames on one connection and resolves with the first `count` replies, or all before the agent closed it. */
const exchange = (frames: ReadonlyArray<Buffer>, count: number): Promise<ReadonlyArray<Buffer>> =>
  new Promise((resolve, reject) => {
    const socket = connect(agent.socketPath)
    const reader = new FrameReader()
    const out: Array<Buffer> = []
    socket.on("error", reject)
    socket.on("close", () => resolve(out))
    socket.on("connect", () => {
      for (const frame of frames) socket.write(frame)
    })
    socket.on("data", (chunk: Buffer) => {
      out.push(...(reader.push(chunk) ?? []))
      if (out.length >= count) socket.destroy()
    })
  })
const types = (messages: ReadonlyArray<Buffer>) => messages.map((m) => m[0])

const expectSoon = async (holds: () => boolean) => {
  for (let i = 0; i < 300 && !holds(); i++) await new Promise((resolve) => setTimeout(resolve, 10))
  assert.isTrue(holds())
}

describe("scro's SSH agent", () => {
  it("passes a login on with every session the client bound, in order", async () => {
    const replies = await exchange([bindFrame(true), bindFrame(false), signRequest], 3)
    assert.deepStrictEqual(types(replies), [agentMessage.success, agentMessage.success, agentMessage.signResponse])
    assert.deepStrictEqual(replies[2]?.subarray(1), str("signature"))
    const b64 = (text: string) => Buffer.from(text).toString("base64")
    const bind = { host_key: b64("host"), session_id: b64("session"), signature: b64("sig") }
    assert.deepStrictEqual(broker.calls.map((c) => c.path), ["/v1/sign"])
    assert.deepStrictEqual(signBody(broker.calls[0]?.body), {
      public_key_blob_b64: userKey.blob.toString("base64"),
      data_b64: b64("login"),
      flags: 4,
      session_binds: [
        { ...bind, is_forwarding: true },
        { ...bind, is_forwarding: false },
      ],
    })
  })

  it("keeps one connection's sessions out of another's", async () => {
    await exchange([bindFrame(false)], 1)
    await exchange([signRequest], 1)
    assert.isEmpty(signBody(broker.calls[0]?.body).session_binds)
  })

  it("lists the vault's keys to OpenSSH's ssh-add", async () => {
    const replies = await exchange([frameOf(agentMessage.requestIdentities)], 1)
    assert.deepStrictEqual(types(replies), [agentMessage.identitiesAnswer])
    assert.include(replies[0]?.toString("utf8") ?? "", "deploy-key (if refused, run: scro ssh status)")
    const listed = await new Promise<string | "enoent">((resolve, reject) =>
      execFile("ssh-add", ["-l"], { env: { PATH: process.env["PATH"], HOME: root, SSH_AUTH_SOCK: agent.socketPath } }, (error, stdout) => {
        if (error === null) return resolve(stdout)
        if (typeof error === "object" && error !== null && "code" in error && error.code === "ENOENT") return resolve("enoent")
        reject(error)
      }),
    )
    if (listed !== "enoent") {
      assert.include(listed, sshFingerprint(userKey.blob))
      assert.include(listed, "deploy-key (if refused, run: scro ssh status)")
    }
  })

  it("refuses to add, remove or lock keys, and every extension but its own", async () => {
    const changes = [17, 18, 19, 20, 22, 23, 25, 26].map((type) => frameOf(type, str("x")))
    const replies = await exchange([...changes, extensionFrame("query")], changes.length + 1)
    assert.deepStrictEqual(types(replies), [...changes, 0].map(() => agentMessage.failure))
    assert.isEmpty(broker.calls)
  })

  it("keeps why scro refused a login, with its link", async () => {
    broker.answers.set("/v1/sign", () => ({
      status: 403,
      body: { error: "denied", message: "scro: the person denied this login", approval_id: "apr_1", approval_url: "https://gate.example/approvals/apr_1" },
    }))
    assert.deepStrictEqual(types(await exchange([signRequest], 1)), [agentMessage.failure])
    const status = await readSshAgentStatus(agent.socketPath)
    assert.deepStrictEqual(
      status?.refusals.map((r) => [r.kind, r.code, r.message]),
      [["refused", "denied", "scro: the person denied this login https://gate.example/approvals/apr_1"]],
    )
  })

  it("keeps the latest 32 refusals", async () => {
    let n = 0
    broker.answers.set("/v1/sign", () => ({ status: 403, body: { error: "denied", message: `scro: ${++n}` } }))
    await exchange(Array.from({ length: 34 }, () => signRequest), 34)
    const status = await readSshAgentStatus(agent.socketPath)
    assert.strictEqual(status?.refusals.length, 32)
    assert.strictEqual(status?.refusals[0]?.message, "scro: 3")
  })

  it("gives up the broker call when the client goes away", async () => {
    const asked = new Promise<void>((resolve) =>
      broker.answers.set("/v1/sign", () => {
        resolve()
        return "hang"
      }),
    )
    const socket = connect(agent.socketPath)
    socket.write(signRequest)
    await asked
    socket.destroy()
    await expectSoon(() => broker.abandoned.includes("/v1/sign"))
  })

  it("signs nothing on a connection bound more than 4 times or in a way it cannot read", async () => {
    const tooMany = await exchange([...Array.from({ length: 5 }, () => bindFrame(false)), signRequest], 6)
    assert.deepStrictEqual(types(tooMany), [...Array.from({ length: 4 }, () => agentMessage.success), agentMessage.failure, agentMessage.failure])
    const torn = frameOf(agentMessage.extension, str(sessionBindExtension), str("host"))
    assert.deepStrictEqual(types(await exchange([torn, signRequest], 2)), [agentMessage.failure, agentMessage.failure])
    assert.isEmpty(broker.calls)
  })

  it("hangs up on a message over the protocol's bound", async () => {
    assert.isEmpty(await exchange([u32(maxAgentFrame + 1)], 1))
  })

  it("parses frames delivered one byte at a time without quadratic copying", () => {
    const reader = new FrameReader()
    const payload = Buffer.from([agentMessage.requestIdentities])
    const wire = Buffer.concat([u32(payload.length), payload])
    const out: Array<Buffer> = []
    for (let i = 0; i < wire.length; i++) {
      const parsed = reader.push(wire.subarray(i, i + 1))
      assert.isDefined(parsed)
      out.push(...(parsed ?? []))
    }
    assert.strictEqual(out.length, 1)
    assert.deepStrictEqual(out[0], payload)
  })

  it("destroys a client socket that overflows the pipelined frame queue", async () => {
    const socket = connect(agent.socketPath)
    const closed = new Promise<void>((resolve) => socket.once("close", () => resolve()))
    socket.on("error", () => undefined)
    socket.on("data", () => undefined)
    // Send >64 small pipelined frames in one burst so they arrive together and exceed the queue cap.
    const ping = frameOf(agentMessage.requestIdentities)
    socket.once("connect", () => {
      socket.write(Buffer.concat(Array.from({ length: 80 }, () => ping)))
    })
    await closed
  })

  it("does not leak closed dial sockets when a peer disconnects during dial registration", async () => {
    const sock = connect(agent.socketPath)
    sock.on("error", () => undefined)
    await new Promise<void>((resolve) => sock.once("connect", () => resolve()))
    sock.write(extensionFrame(dialExtension, { host: "example.com", port: 22 }))
    sock.destroy()
    // Trigger a refusal notice immediately afterward; tell() must not throw on a destroyed socket.
    broker.answers.set("/v1/sign", () => ({ status: 403, body: { error: "denied", message: "scro: denied" } }))
    assert.deepStrictEqual(types(await exchange([signRequest], 1)), [agentMessage.failure])
  })

  it("signs nothing and says why when this machine has no token", async () => {
    await agent.close()
    agent = await startSshAgent({ socketPath: agent.socketPath, endpoint: () => Promise.resolve("scro: no token") })
    assert.deepStrictEqual(types(await exchange([signRequest], 1)), [agentMessage.failure])
    assert.strictEqual((await readSshAgentStatus(agent.socketPath))?.refusals[0]?.message, "scro: no token")
  })

  it("gives its socket to this user alone, and leaves it to an agent that replaced it", async () => {
    assert.strictEqual(statSync(agent.socketPath).mode & 0o777, 0o600)
    assert.strictEqual(statSync(join(root, "a")).mode & 0o777, 0o700)
    const next = await startSshAgent({ socketPath: agent.socketPath, endpoint: () => Promise.resolve(broker.endpoint) })
    await agent.close()
    assert.isDefined(await readSshAgentStatus(next.socketPath))
    await next.close()
    assert.isUndefined(await readSshAgentStatus(next.socketPath))
  })
})

describe("scro ssh dial", () => {
  let server: Server
  let port: number
  let opened: Array<Socket>

  beforeEach(async () => {
    opened = []
    server = createServer((socket) => {
      opened.push(socket)
      socket.on("error", () => socket.destroy())
      socket.write("hello\n")
      socket.pipe(socket)
    })
    port = await listenOnLoopback(server)
  })
  afterEach(async () => {
    for (const socket of opened) socket.destroy()
    await new Promise<void>((resolve) => server.close(() => resolve()))
  })

  const dial = () => {
    const input = new PassThrough()
    const output = new PassThrough()
    const said: Array<string> = []
    const open = new Promise<void>((resolve) => output.once("data", () => resolve()))
    const exit = dialSsh({
      host: "127.0.0.1",
      port,
      endpoint: () => Promise.resolve(broker.endpoint),
      agentSocket: agent.socketPath,
      input,
      output,
      say: (line) => said.push(line),
      recheckMillis: 20,
    })
    return { input, open, exit, said }
  }

  it("connects nowhere when scro refuses", async () => {
    broker.answers.set("/v1/dial-check", () => ({ status: 403, body: { error: "self_ssh_forbidden", message: "scro: SSH to this machine itself is off" } }))
    const d = dial()
    assert.strictEqual(await d.exit, 1)
    assert.deepStrictEqual(d.said, ["scro: SSH to this machine itself is off"])
    assert.deepStrictEqual(broker.calls.map((c) => c.body), [{ host: "127.0.0.1", port }])
    assert.isEmpty(opened)
  })

  it("closes an open connection once the vault locks", async () => {
    const d = dial()
    await d.open
    broker.answers.set("/v1/dial-check", () => ({ status: 503, body: { error: "vault_person_locked", message: "scro: vault locked: the person locked the vault" } }))
    assert.strictEqual(await d.exit, 1)
    assert.include(d.said.join("\n"), "scro: vault locked: the person locked the vault")
    await expectSoon(() => opened[0]?.destroyed === true)
  })

  it("closes an open connection when its lease ends with no answer", async () => {
    broker.answers.set("/v1/dial-check", () => ({ status: 200, body: { ok: true, lease_ttl_ms: 300 } }))
    const d = dial()
    await d.open
    broker.answers.set("/v1/dial-check", () => "hang")
    assert.strictEqual(await d.exit, 1)
    assert.include(d.said.join("\n"), "the proxy process stopped answering")
  })

  it("rejects malformed hosts and out-of-range ports before opening any socket", async () => {
    const badTargets: ReadonlyArray<readonly [string, number]> = [
      ["example.com\r\nX-Injected: 1", 22],
      ["bad host", 22],
      ["bad..host.example", 22],
      ["[127.0.0.1]", 22],
      ["", 22],
      ["127.0.0.1", 0],
      ["127.0.0.1", 65536],
    ]
    for (const [host, badPort] of badTargets) {
      const said: Array<string> = []
      const code = await dialSsh({
        host,
        port: badPort,
        endpoint: () => Promise.resolve({ proxyUrl: "http://laptop:scrofw_secret@127.0.0.1:9999", caPem: "" }),
        agentSocket: undefined,
        input: new PassThrough(),
        output: new PassThrough(),
        say: (line) => said.push(line),
      })
      assert.strictEqual(code, 1, `expected failure for ${JSON.stringify(host)}:${badPort}`)
      assert.isNotEmpty(said)
    }
    let endpointReachedForUnderscore = false
    const underscoreCode = await dialSsh({
      host: "web_box_1.internal.example",
      port: 22,
      endpoint: () => {
        endpointReachedForUnderscore = true
        return Promise.resolve("scro: stopped at endpoint")
      },
      agentSocket: undefined,
      input: new PassThrough(),
      output: new PassThrough(),
      say: () => undefined,
    })
    assert.strictEqual(underscoreCode, 1)
    assert.isTrue(endpointReachedForUnderscore)
    assert.isEmpty(broker.calls)
    assert.isEmpty(opened)
  })

  it("handles an immediate forwarder disconnect right after 200 Connection Established without hanging", async () => {
    const dropForwarder = createServer((sock) => {
      sock.on("error", () => sock.destroy())
      sock.once("data", () => {
        sock.write("HTTP/1.1 200 Connection Established\r\n\r\n", () => {
          sock.resetAndDestroy()
        })
      })
    })
    const dropPort = await listenOnLoopback(dropForwarder)
    try {
      const code = await dialSsh({
        host: "127.0.0.1",
        port: 22,
        endpoint: () => Promise.resolve({ proxyUrl: `http://laptop:scrofw_testsecret@127.0.0.1:${dropPort}`, caPem: "" }),
        agentSocket: undefined,
        input: new PassThrough(),
        output: new PassThrough(),
        say: () => undefined,
      })
      assert.strictEqual(code, 1)
    } finally {
      await new Promise<void>((resolve) => dropForwarder.close(() => resolve()))
    }
  })

  it("prints a refusal of the login it carries, and ends with 0 when the client closes", async () => {
    broker.answers.set("/v1/sign", () => ({ status: 403, body: { error: "hostkey_changed", message: "scro: this server shows another host key" } }))
    const d = dial()
    await d.open
    await exchange([signRequest], 1)
    await expectSoon(() => d.said.includes("scro: this server shows another host key"))
    d.input.end()
    assert.strictEqual(await d.exit, 0)
  })
})

describe("sshDestination", () => {
  it("reads the host and the port an ssh command names", () => {
    const cases: ReadonlyArray<readonly [ReadonlyArray<string>, ReturnType<typeof sshDestination>]> = [
      [["/usr/bin/ssh", "-p", "2222", "deploy@Build.Example.com", "ls"], { host: "build.example.com", port: 2222 }],
      [["ssh", "-vp2222", "build.example.com"], { host: "build.example.com", port: 2222 }],
      [["ssh", "build.example.com", "-p", "2222", "ls", "-p", "3"], { host: "build.example.com", port: 2222 }],
      [["ssh", "-oPort=2222", "-p", "22", "build.example.com"], { host: "build.example.com", port: 2222 }],
      [["ssh", "-o", "port 2222", "build.example.com"], { host: "build.example.com", port: 2222 }],
      [["ssh", "-o", "Port=ssh", "-p", "2222", "build.example.invalid"], { host: "build.example.invalid" }],
      [["ssh", "-oPort=ssh", "-p", "2222", "build.example.invalid"], { host: "build.example.invalid" }],
      [["ssh", "-p", "000022", "build.example.invalid"], { host: "build.example.invalid", port: 22 }],
      [["ssh", "-o", "Port=000022", "-p", "2222", "build.example.invalid"], { host: "build.example.invalid", port: 22 }],
      [["ssh", "-p", "00000", "build.example.invalid"], { host: "build.example.invalid" }],
      [["ssh", "-o", "ProxyCommand=nc -p 22 %h", "build.example.com"], { host: "build.example.com" }],
      [["ssh", "-F", "/tmp/team config", "build.example.invalid"], { host: "build.example.invalid" }],
      [["ssh", "-p", "0", "build.example.com"], { host: "build.example.com" }],
      [["ssh", "--", "build.example.com", "-p", "22"], { host: "build.example.com" }],
      [["ssh", "--", "-flag-looking-alias"], undefined],
      [["ssh", "ssh://deploy@[2001:db8::1]:2222/foo"], { host: "2001:db8::1", port: 2222 }],
      [["ssh", "ssh://deploy@build.example.com:2222"], { host: "build.example.com", port: 2222 }],
      [["ssh", "-p", "22", "ssh://build.example.com:2222"], { host: "build.example.com", port: 22 }],
      [["ssh", "2001:0db8::1"], { host: "2001:0db8::1" }],
      [["ssh", "prod:web"], undefined],
      [["ssh", "foo..bar"], undefined],
      [["ssh", "2001:db8::1%en0"], undefined],
      [["/usr/bin/git", "fetch", "origin"], undefined],
    ]
    for (const [argv, want] of cases) assert.deepStrictEqual(sshDestination(argv), want, argv.join(" "))
  })

  it("matches OpenSSH -G first-wins port selection and leading-zero normalization", () => {
    const sshPort = (args: ReadonlyArray<string>): number | undefined => {
      const r = spawnSync("ssh", ["-G", "-F", "/dev/null", "-o", "CanonicalizeHostname=no", ...args], {
        encoding: "utf8",
        env: { PATH: process.env["PATH"], HOME: root },
      })
      if (r.error !== undefined && "code" in r.error && r.error.code === "ENOENT") return undefined
      assert.strictEqual(r.status, 0, `ssh -G ${args.join(" ")}: ${r.stderr}`)
      const line = r.stdout.split("\n").find((l) => l.startsWith("port "))
      return line === undefined ? undefined : Number(line.slice(5).trim())
    }
    const namedFirst = ["-o", "Port=ssh", "-p", "2222", "build.example.invalid"]
    const namedPort = sshPort(namedFirst)
    if (namedPort !== undefined) {
      assert.strictEqual(namedPort, 22)
      assert.deepStrictEqual(sshDestination(["ssh", ...namedFirst]), { host: "build.example.invalid" })
    }
    const padded = ["-p", "000022", "build.example.invalid"]
    const paddedPort = sshPort(padded)
    if (paddedPort !== undefined) {
      assert.strictEqual(paddedPort, 22)
      assert.deepStrictEqual(sshDestination(["ssh", ...padded]), { host: "build.example.invalid", port: paddedPort })
    }
  })

  it("gets arguments whole, or none of them", async () => {
    const script = "process.stdout.write('ready'); setInterval(() => {}, 1000)"
    const argv = [process.execPath, "-e", script, "--", "-F", "/tmp/team config", "", "build.example.invalid"]
    const child = spawn(process.execPath, argv.slice(1), { stdio: ["ignore", "pipe", "inherit"] })
    try {
      await new Promise<void>((resolve) => child.stdout.once("data", () => resolve()))
      const command = await commandOf(child.pid ?? 0)
      assert.include(command?.words.join(" "), "team config")
      // Only Linux tells this runtime where each argument ends; the CLI's own runtime asks macOS too.
      assert.deepStrictEqual(command?.argv, process.platform === "linux" ? argv : undefined)
    } finally {
      child.kill("SIGKILL")
    }
  })

  it("reads macOS's argument block", () => {
    const block = (count: number, text: string) => Buffer.concat([Buffer.from(Int32Array.of(count).buffer), Buffer.from(text)])
    const args = "/usr/bin/ssh\0\0\0\0ssh\0-F\0/tmp/team config\0build.example.invalid\0HOME=/home/a\0"
    assert.deepStrictEqual(argumentsOf(block(4, args)), ["ssh", "-F", "/tmp/team config", "build.example.invalid"])
    assert.isUndefined(argumentsOf(block(9, args)), "a block cut short")
    assert.isUndefined(argumentsOf(Buffer.alloc(2)))
  })
})

describe("scro ssh dial via forwarder lifeline seam", () => {
  it("gates TCP through upstream dial-check on root and confinement lease ports, and cuts on lock or session end", async () => {
    const dir = mkdtempSync(join(realpathSync("/tmp"), "scro-fw-lifeline-"))
    const storeDir = join(dir, "tokens")
    mkdirSync(storeDir, { recursive: true, mode: 0o700 })

    // Echo target server representing sshd.
    const opened: Array<Socket> = []
    const echo = createServer((sock) => {
      opened.push(sock)
      sock.on("error", () => sock.destroy())
      sock.write("SSH-2.0-test\n")
      sock.pipe(sock)
    })
    const echoPort = await listenOnLoopback(echo)

    // TLS proxy listener serving CONNECT ssh.scro.agent:443 -> inner TLS /v1/dial-check.
    const ca = testProxyCA(["DNS:ssh.scro.agent", "IP:127.0.0.1"])
    const sshLeaf = ca.leaves[0]
    const proxyLeaf = ca.leaves[1]
    if (sshLeaf === undefined || proxyLeaf === undefined) throw new Error("missing test certs")
    let dialAnswer: { readonly status: number; readonly body: unknown } = { status: 200, body: { ok: true, lease_ttl_ms: 15_000 } }
    const inner = createTlsServer({ key: sshLeaf.key, cert: `${sshLeaf.cert}${ca.pem}` }, (req, res) => {
      req.resume()
      req.on("end", () => {
        res.writeHead(dialAnswer.status, { "Content-Type": "application/json" })
        res.end(JSON.stringify(dialAnswer.body))
      })
    })
    const innerPort = await listenOnLoopback(inner)

    const outerSockets = new Set<Socket>()
    const seenKeyProofs: Array<string> = []
    const outer = createTlsServer({ key: proxyLeaf.key, cert: `${proxyLeaf.cert}${ca.pem}`, minVersion: "TLSv1.3", ALPNProtocols: ["http/1.1"] })
    outer.on("connect", (req, client: Socket) => {
      outerSockets.add(client)
      client.on("error", () => client.destroy())
      const proof = req.headers[KEY_PROOF_HEADER.toLowerCase()]
      if (typeof proof === "string") seenKeyProofs.push(proof)
      if (req.url !== "ssh.scro.agent:443") {
        client.end("HTTP/1.1 403 Forbidden\r\n\r\n")
        return
      }
      const up = connect(innerPort, "127.0.0.1", () => {
        client.write("HTTP/1.1 200 Connection Established\r\n\r\n")
        client.pipe(up)
        up.pipe(client)
      })
      up.on("error", () => client.destroy())
      client.on("close", () => up.destroy())
    })
    const proxyPort = await listenOnLoopback(outer)

    const created = await createMachineKey({ forceSoftware: true })
    await Effect.runPromise(writeMachineKeyFile(storeDir, "laptop", created.file))
    const secret = newForwarderSecret()
    const tokenId = createHash("sha256").update("tok-ssh").digest("base64url").slice(0, 11)
    writeFileSync(
      join(storeDir, "laptop.json"),
      JSON.stringify({
        agent_id: "laptop",
        user: process.env["USER"] ?? "user",
        secret_sha256: hashForwarderSecret(secret),
        token: `scro_${tokenId}_secretvalue1234567890abcdef`,
        proxy_host: "127.0.0.1",
        proxy_port: proxyPort,
        ca_pem: ca.pem,
        key_tier: "forwarder",
        key_file: "laptop.key",
        public_key: created.signer.publicKeyB64Url,
        token_id: tokenId,
      }),
      { mode: 0o600 },
    )

    const fw = await startForwarderServer({
      port: 0,
      storeDir,
      ipv4Only: true,
      leasePool: { start: 49210, end: 49219 },
      sshDialRecheckMillis: 25,
      allowLoopbackSshDial: true,
      lookupPeerUid: async () => undefined,
    })

    try {
      const rootProxyUrl = `http://laptop:${secret}@127.0.0.1:${fw.port}`

      // 1. Refusal before TCP connect opens nothing.
      dialAnswer = { status: 403, body: { error: "self_ssh_forbidden", message: "scro: SSH to this machine is off" } }
      const refusedSaid: Array<string> = []
      const refusedExit = await dialSsh({
        host: "127.0.0.1",
        port: echoPort,
        endpoint: () => Promise.resolve({ proxyUrl: rootProxyUrl, caPem: ca.pem }),
        agentSocket: undefined,
        input: new PassThrough(),
        output: new PassThrough(),
        say: (line) => refusedSaid.push(line),
      })
      assert.strictEqual(refusedExit, 1)
      assert.include(refusedSaid.join("\n"), "scro: SSH to this machine is off")
      assert.isEmpty(opened)

      // 2. Lease minted without allowSshDial rejects X-Scro-SSH-Dial: 1 with 403.
      dialAnswer = { status: 200, body: { ok: true, lease_ttl_ms: 15_000 } }
      const rootEp = parseForwarderProxyUrl(rootProxyUrl)
      if (rootEp === undefined) throw new Error("bad root forwarder url")
      const noSshLease = await mintForwarderSession(rootEp, { mode: "init", lease: true })
      const noSshSaid: Array<string> = []
      const noSshExit = await dialSsh({
        host: "127.0.0.1",
        port: echoPort,
        endpoint: () => Promise.resolve({ proxyUrl: noSshLease.proxy_url, caPem: ca.pem }),
        agentSocket: undefined,
        input: new PassThrough(),
        output: new PassThrough(),
        say: (line) => noSshSaid.push(line),
      })
      assert.strictEqual(noSshExit, 1)
      assert.include(noSshSaid.join("\n"), "SSH dial is not enabled for this confinement lease")
      assert.isEmpty(opened)
      await endForwarderSession(rootEp, { instanceSuffix: noSshLease.session.instance_suffix })

      // 3. Even with allowLoopbackSshDial: true, dialing the forwarder's own port or lease pool is refused with 403.
      const ownPortSaid: Array<string> = []
      const ownPortExit = await dialSsh({
        host: "127.0.0.1",
        port: fw.port,
        endpoint: () => Promise.resolve({ proxyUrl: rootProxyUrl, caPem: ca.pem }),
        agentSocket: undefined,
        input: new PassThrough(),
        output: new PassThrough(),
        say: (line) => ownPortSaid.push(line),
      })
      assert.strictEqual(ownPortExit, 1)
      assert.include(ownPortSaid.join("\n"), "is forbidden")

      // 4. Non-SSH remote server and >255-byte SSH-2.0 banner are rejected with 502 before 200 Connection Established,
      // while RFC 4253 §4.2 SP comments (e.g. Ubuntu/Debian sshd banners) relay cleanly.
      const httpServer = createServer((sock) => {
        sock.on("error", () => sock.destroy())
        sock.end("HTTP/1.1 200 OK\r\n\r\n")
      })
      const longBannerServer = createServer((sock) => {
        sock.on("error", () => sock.destroy())
        sock.end(`SSH-2.0-${"a".repeat(250)}\r\n`)
      })
      let ubuntuReceivedClient = ""
      const ubuntuServer = createServer((sock) => {
        sock.on("error", () => sock.destroy())
        sock.on("data", (chunk: Buffer) => {
          ubuntuReceivedClient += chunk.toString("utf8")
          if (ubuntuReceivedClient.includes("\n")) sock.end("PONG\n")
        })
        sock.write("SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5\r\n")
      })
      const httpPort = await listenOnLoopback(httpServer)
      const longBannerPort = await listenOnLoopback(longBannerServer)
      const ubuntuPort = await listenOnLoopback(ubuntuServer)
      try {
        for (const badPort of [httpPort, longBannerPort]) {
          const badRemoteSaid: Array<string> = []
          const badRemoteExit = await dialSsh({
            host: "127.0.0.1",
            port: badPort,
            endpoint: () => Promise.resolve({ proxyUrl: rootProxyUrl, caPem: ca.pem }),
            agentSocket: undefined,
            input: new PassThrough(),
            output: new PassThrough(),
            say: (line) => badRemoteSaid.push(line),
          })
          assert.strictEqual(badRemoteExit, 1)
          assert.include(badRemoteSaid.join("\n"), "did not present an SSH-2.0 banner")
        }

        const ubuntuIn = new PassThrough()
        const ubuntuOut = new PassThrough()
        const ubuntuChunks: Array<string> = []
        ubuntuOut.on("data", (c: Buffer) => ubuntuChunks.push(c.toString("utf8")))
        const ubuntuExit = dialSsh({
          host: "127.0.0.1",
          port: ubuntuPort,
          endpoint: () => Promise.resolve({ proxyUrl: rootProxyUrl, caPem: ca.pem }),
          agentSocket: undefined,
          input: ubuntuIn,
          output: ubuntuOut,
          say: () => undefined,
        })
        await expectSoon(() => ubuntuChunks.join("").includes("Ubuntu-3ubuntu13.5"))
        ubuntuIn.write("SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u3\r\n")
        await ubuntuExit
        assert.include(ubuntuReceivedClient, "Debian-2+deb12u3")
        assert.include(ubuntuChunks.join(""), "PONG")
      } finally {
        await Promise.all([httpServer, longBannerServer, ubuntuServer].map((s) => new Promise<void>((resolve) => s.close(() => resolve()))))
      }

      // 5. Non-SSH client payload to an SSH-2.0 server tears down with 0 bytes reaching the remote server.
      let receivedFromClient = 0
      const strictSshServer = createServer((sock) => {
        sock.on("error", () => sock.destroy())
        sock.on("data", (chunk: Buffer) => {
          receivedFromClient += chunk.length
        })
        sock.write("SSH-2.0-test\r\n")
      })
      const strictSshPort = await listenOnLoopback(strictSshServer)
      try {
        const badClientIn = new PassThrough()
        const badClientOut = new PassThrough()
        const badClientExit = dialSsh({
          host: "127.0.0.1",
          port: strictSshPort,
          endpoint: () => Promise.resolve({ proxyUrl: rootProxyUrl, caPem: ca.pem }),
          agentSocket: undefined,
          input: badClientIn,
          output: badClientOut,
          say: () => undefined,
        })
        badClientIn.write("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")
        await badClientExit
        assert.strictEqual(receivedFromClient, 0)
      } finally {
        await new Promise<void>((resolve) => strictSshServer.close(() => resolve()))
      }

      // 6. Allowed lifeline on a confinement lease port relays bytes and tears down on vault lock.
      const leased = await mintForwarderSession(rootEp, { mode: "init", lease: true, allowSshDial: true })
      const leaseProxyUrl = leased.proxy_url

      const in1 = new PassThrough()
      const out1 = new PassThrough()
      const open1 = new Promise<string>((resolve) => out1.once("data", (c: Buffer) => resolve(c.toString("utf8"))))
      const exit1 = dialSsh({
        host: "127.0.0.1",
        port: echoPort,
        endpoint: () => Promise.resolve({ proxyUrl: leaseProxyUrl, caPem: ca.pem }),
        agentSocket: undefined,
        input: in1,
        output: out1,
        say: () => undefined,
      })
      assert.include(await open1, "SSH-2.0-test")
      in1.write("SSH-2.0-client\r\n")

      // Flip dial-check to vault locked: forwarder must destroy remote socket immediately.
      dialAnswer = { status: 503, body: { error: "vault_locked", message: "scro: vault locked" } }
      await expectSoon(() => opened[0]?.destroyed === true)
      await exit1

      // 7. Ending the session destroys an active lifeline on its lease port immediately.
      dialAnswer = { status: 200, body: { ok: true, lease_ttl_ms: 15_000 } }
      const leased2 = await mintForwarderSession(rootEp, { mode: "init", lease: true, allowSshDial: true })
      const in2 = new PassThrough()
      const out2 = new PassThrough()
      const open2 = new Promise<string>((resolve) => out2.once("data", (c: Buffer) => resolve(c.toString("utf8"))))
      const exit2 = dialSsh({
        host: "127.0.0.1",
        port: echoPort,
        endpoint: () => Promise.resolve({ proxyUrl: leased2.proxy_url, caPem: ca.pem }),
        agentSocket: undefined,
        input: in2,
        output: out2,
        say: () => undefined,
      })
      assert.include(await open2, "SSH-2.0-test")
      in2.write("SSH-2.0-client\r\n")
      await endForwarderSession(rootEp, { instanceSuffix: leased2.session.instance_suffix })
      await expectSoon(() => opened[1]?.destroyed === true)
      await exit2
      assert.isAbove(seenKeyProofs.length, 0, "expected Scro-Key-Proof on upstream dial-check")

      // 8. Default forwarder (allowLoopbackSshDial: false) blocks 127.0.0.1 and 169.254.169.254 with 403 before TCP.
      const strictFw = await startForwarderServer({
        port: 0,
        storeDir,
        ipv4Only: true,
        leasePool: { start: 49220, end: 49229 },
        sshDialRecheckMillis: 25,
        lookupPeerUid: async () => undefined,
      })
      try {
        const strictRootUrl = `http://laptop:${secret}@127.0.0.1:${strictFw.port}`
        for (const blockedHost of ["127.0.0.1", "169.254.169.254"]) {
          const said: Array<string> = []
          const code = await dialSsh({
            host: blockedHost,
            port: echoPort,
            endpoint: () => Promise.resolve({ proxyUrl: strictRootUrl, caPem: ca.pem }),
            agentSocket: undefined,
            input: new PassThrough(),
            output: new PassThrough(),
            say: (line) => said.push(line),
          })
          assert.strictEqual(code, 1)
          assert.include(said.join("\n"), "is forbidden")
        }
        assert.strictEqual(opened.length, 2)
      } finally {
        await strictFw.close()
      }
    } finally {
      await fw.close()
      for (const s of opened) s.destroy()
      for (const s of outerSockets) s.destroy()
      inner.closeAllConnections()
      outer.closeAllConnections()
      await Promise.all([echo, inner, outer].map((srv) => new Promise<void>((resolve) => srv.close(() => resolve()))))
      rmSync(dir, { recursive: true, force: true })
    }
  })
})
