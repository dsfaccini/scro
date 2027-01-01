/** scro's SSH agent and `scro ssh dial`, over the agent protocol and a loopback TCP server. */
import { execFile } from "node:child_process"
import { generateKeyPairSync } from "node:crypto"
import { mkdtempSync, realpathSync, rmSync, statSync } from "node:fs"
import { connect, createServer, type Server, type Socket } from "node:net"
import { join } from "node:path"
import { PassThrough } from "node:stream"
import { Schema } from "effect"
import { afterAll, afterEach, assert, beforeEach, describe, it } from "vitest"
import { agentMessage, extensionFrame, FrameReader, maxAgentFrame, sessionBindExtension } from "./agent-protocol"
import { readSshAgentStatus, type RunningSshAgent, startSshAgent } from "./agent-server"
import { dialSsh } from "./dial"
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
    const listed = await new Promise<string>((resolve, reject) =>
      execFile("ssh-add", ["-l"], { env: { PATH: process.env["PATH"], HOME: root, SSH_AUTH_SOCK: agent.socketPath } }, (error, stdout) =>
        error === null ? resolve(stdout) : reject(error),
      ),
    )
    assert.include(listed, sshFingerprint(userKey.blob))
    assert.include(listed, "deploy-key (if refused, run: scro ssh status)")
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
