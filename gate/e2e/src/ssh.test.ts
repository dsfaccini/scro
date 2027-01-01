/**
 * SSH logins through the real `scro` CLI, its SSH agent, the gate process and
 * the proxy process: the person makes a key and enrolls a server on the vault
 * page, and approves each login with a passkey assertion the proxy process
 * verifies itself. This test plays the SSH client and the server's host key
 * over the ssh-agent protocol, with the bytes OpenSSH sends, and checks each
 * signature against the public key. No SSH server runs.
 */
import { createPublicKey, generateKeyPairSync, randomBytes, sign, verify } from "node:crypto"
import { spawn } from "node:child_process"
import { copyFileSync, existsSync, mkdirSync, writeFileSync } from "node:fs"
import { connect, createServer, type Server, type Socket } from "node:net"
import { join } from "node:path"
import { sshGrantWidth } from "@scro/core/ssh"
import { Schema } from "effect"
import { afterAll, afterEach, beforeAll, describe, expect, it } from "vitest"
import { agentMessage, FrameReader, sessionBindExtension } from "../../apps/cli/src/ssh/agent-protocol"
import { approveOnce, denyApproval, waitForNewApproval } from "./approver"
import { scroBinary } from "./paths"
import { waitFor } from "./processes"
import { Stack } from "./stack"
import { VaultActions } from "./vault-actions"

const u32 = (n: number) => {
  const b = Buffer.alloc(4)
  b.writeUInt32BE(n)
  return b
}
const str = (b: Buffer | string) => Buffer.concat([u32(Buffer.byteLength(b)), Buffer.from(b)])
/** The strings `bytes` holds, one after another. */
const strings = (bytes: Buffer): ReadonlyArray<Buffer> => {
  const out: Array<Buffer> = []
  for (let at = 0; at < bytes.length; ) {
    const end = at + 4 + bytes.readUInt32BE(at)
    out.push(bytes.subarray(at + 4, end))
    at = end
  }
  return out
}

/** A server's Ed25519 host key. */
const hostKey = () => {
  const { privateKey, publicKey } = generateKeyPairSync("ed25519")
  const blob = Buffer.concat([str("ssh-ed25519"), str(Buffer.from(publicKey.export({ format: "jwk" }).x ?? "", "base64url"))])
  return { blob, line: `ssh-ed25519 ${blob.toString("base64")}`, sign: (session: Buffer) => Buffer.concat([str("ssh-ed25519"), str(sign(null, session, privateKey))]) }
}
type HostKey = ReturnType<typeof hostKey>

const keyAlgorithm = "ecdsa-sha2-nistp384"
/** Whether `signature` is `keyBlob`'s signature of `data`, as an SSH server checks it. */
const verifies = (keyBlob: Buffer, data: Buffer, signature: Buffer) => {
  const point = strings(keyBlob)[2] ?? Buffer.alloc(0)
  const key = createPublicKey({
    format: "jwk",
    key: { kty: "EC", crv: "P-384", x: point.subarray(1, 49).toString("base64url"), y: point.subarray(49, 97).toString("base64url") },
  })
  const [algorithm, pair] = strings(signature)
  const fixed = strings(pair ?? Buffer.alloc(0)).map((n) => Buffer.concat([Buffer.alloc(48), n]).subarray(-48))
  return algorithm?.toString() === keyAlgorithm && verify("sha384", data, { key, dsaEncoding: "ieee-p1363" }, Buffer.concat(fixed))
}

const Offer = Schema.Struct({ offer_id: Schema.String, code: Schema.String, token_id: Schema.String, key: Schema.optionalKey(Schema.Unknown), target: Schema.optionalKey(Schema.Unknown) })

describe("SSH logins with a key that stays in the vault", () => {
  let stack: Stack
  let page: VaultActions
  const env: Record<string, string> = {}
  const children: Array<{ readonly stop: () => Promise<void> }> = []
  const outputs: Array<() => string> = []
  const seen = new Set<string>()
  const build = hostKey()
  const stranger = hostKey()
  let socketPath = ""
  let keyBlob: Buffer = Buffer.alloc(0)
  let passed = false

  /** A `scro` command that runs until it ends or the test stops it. */
  const start = (...args: ReadonlyArray<string>) => {
    const child = spawn(scroBinary, args, { env, stdio: ["pipe", "pipe", "pipe"] })
    let output = ""
    for (const stream of [child.stdout, child.stderr]) stream.setEncoding("utf8").on("data", (chunk: string) => (output += chunk))
    const ended = new Promise<number | null>((resolve) => child.once("close", resolve))
    outputs.push(() => `scro ${args.join(" ")}: ${output}`)
    children.push({
      stop: async () => {
        if (child.exitCode === null) child.kill("SIGTERM")
        await ended
      },
    })
    return { child, ended, output: () => output }
  }

  /** The id of the offer `command` printed a link to. */
  const offerLink = (kind: "ssh-key" | "ssh-target", command: ReturnType<typeof start>) =>
    waitFor("the offer's link", 30_000, () => {
      const link = new RegExp(`/#${kind}=([A-Za-z0-9_-]+)`).exec(command.output())?.[1]
      if (link === undefined && command.child.exitCode !== null) throw new Error(`the command ended early: ${command.output()}`)
      return link
    })

  /** Runs a command that offers something to the vault page, and has the person store it. */
  const offer = async (kind: "ssh-key" | "ssh-target", args: ReadonlyArray<string>, store: (o: typeof Offer.Type) => Promise<unknown>) => {
    const command = start("ssh", ...args)
    const id = await offerLink(kind, command)
    const offered = await page.call("GET", `/v1/${kind}-offers/${id}`, Offer)
    expect(command.output()).toContain(`Code ${offered.code}.`)
    await store(offered)
    expect(await command.ended, command.output()).toBe(0)
    return command.output()
  }

  /** One SSH login as OpenSSH asks its agent for it: resolves with the signature, or undefined when the agent refused. */
  const login = async (host: HostKey, options: { readonly user?: string; readonly through?: HostKey } = {}) => {
    const session = randomBytes(32)
    const bind = (h: HostKey, id: Buffer, forwarding: boolean) =>
      str(Buffer.concat([Buffer.from([agentMessage.extension]), str(sessionBindExtension), str(h.blob), str(id), str(h.sign(id)), Buffer.from([forwarding ? 1 : 0])]))
    const data = Buffer.concat([
      str(session),
      Buffer.from([50]),
      str(options.user ?? "deploy"),
      str("ssh-connection"),
      str("publickey-hostbound-v00@openssh.com"),
      Buffer.from([1]),
      str(keyAlgorithm),
      str(keyBlob),
      str(host.blob),
    ])
    const request = Buffer.concat([Buffer.from([agentMessage.signRequest]), str(keyBlob), str(data), u32(0)])
    const frames = [...(options.through === undefined ? [] : [bind(options.through, randomBytes(32), true)]), bind(host, session, false), str(request)]
    const reply = await new Promise<Buffer>((resolve, reject) => {
      const socket = connect(socketPath)
      const reader = new FrameReader()
      const replies: Array<Buffer> = []
      socket.on("error", reject)
      socket.on("close", () => reject(new Error(`the agent closed the connection after ${replies.length} replies`)))
      socket.on("connect", () => socket.write(Buffer.concat(frames)))
      socket.on("data", (chunk: Buffer) => {
        replies.push(...(reader.push(chunk) ?? []))
        const last = replies[frames.length - 1]
        if (last === undefined) return
        resolve(last)
        socket.destroy()
      })
    })
    if (reply[0] === agentMessage.failure) return undefined
    expect(reply[0]).toBe(agentMessage.signResponse)
    const signature = strings(reply.subarray(1))[0] ?? Buffer.alloc(0)
    expect(verifies(keyBlob, data, signature)).toBe(true)
    return signature
  }

  const nextApproval = async () => {
    const approval = await waitForNewApproval(stack.browser, seen)
    seen.add(approval.id)
    return approval.id
  }
  const status = async () => {
    const r = await stack.agent.scro(["ssh", "status"])
    expect(r.code, r.stderr).toBe(0)
    return r.stdout
  }

  beforeAll(async () => {
    stack = await Stack.start()
    page = new VaultActions(stack)
    Object.assign(env, stack.agent.env)
    const dir = join(stack.agent.home, ".config", "scro")
    mkdirSync(dir, { recursive: true, mode: 0o700 })
    copyFileSync(stack.agent.boot.ca_pem_path, join(dir, "ca.pem"))
    writeFileSync(join(dir, "env"), `export HTTPS_PROXY=${stack.agent.boot.https_proxy}\n`, { mode: 0o600 })
    socketPath = join(dir, "ssh", "agent.sock")
  }, 300_000)

  afterEach((context) => {
    if (context.task.result?.state === "fail") console.error(`${outputs.map((output) => output()).join("\n")}\n${stack.logTail()}`)
  })

  afterAll(async () => {
    for (const child of children) await child.stop()
    await stack?.stop(!passed)
  }, 60_000)

  it("makes a key in the vault and enrolls a server", async () => {
    const made = await offer("ssh-key", ["key", "create", "deploy-key"], (o) =>
      page.act({ kind: "ssh_key.generate", id: "deploy-key", type: "p384", offer_id: o.offer_id, tokens: [o.token_id] }, Schema.Unknown),
    )
    const line = made.split("\n").find((l) => l.startsWith(`${keyAlgorithm} `))
    expect(line, made).toBeDefined()
    keyBlob = Buffer.from(line?.split(" ")[1] ?? "", "base64")

    const known = join(stack.agent.home, "known_hosts")
    writeFileSync(known, `build.example.com ${build.line}\n`)
    writeFileSync(join(stack.agent.home, "known_other"), `other.example.com ${stranger.line}\n`)
    await offer("ssh-target", ["target", "add", "build-box", "--host", "build.example.com", "--user", "deploy", "--hostkey-file", known], (o) =>
      page.act({ kind: "ssh_target.put", offer_id: o.offer_id, target: o.target }, Schema.Unknown),
    )

    expect((await stack.agent.scro(["setup", "ssh"])).code).toBe(0)
    start("ssh", "agent")
    await waitFor("the SSH agent", 30_000, () => (existsSync(socketPath) ? true : undefined))
    expect((await stack.agent.scro(["ssh", "key", "list"])).stdout).toContain("deploy-key")
    expect((await stack.agent.scro(["ssh", "target", "list"])).stdout).toContain("deploy@build.example.com:22")
  }, 120_000)

  it("tells the command when the person dismisses its offer, and stores nothing", async () => {
    const dismiss = async (kind: "ssh-key" | "ssh-target", args: ReadonlyArray<string>) => {
      const command = start("ssh", ...args)
      const id = await offerLink(kind, command)
      await page.call("DELETE", `/v1/${kind}-offers/${id}`, Schema.Unknown)
      expect(await command.ended, command.output()).toBe(1)
      expect(command.output()).toContain("the person dismissed it on the vault page")
      await expect(page.call("DELETE", `/v1/${kind}-offers/${id}`, Schema.Unknown)).rejects.toThrow(/404/)
    }
    await dismiss("ssh-key", ["key", "create", "unwanted-key"])
    await dismiss("ssh-target", ["target", "add", "unwanted-box", "--host", "other.example.com", "--user", "deploy", "--hostkey-file", join(stack.agent.home, "known_other")])
    expect((await stack.agent.scro(["ssh", "key", "list"])).stdout).not.toContain("unwanted-key")
    expect((await stack.agent.scro(["ssh", "target", "list"])).stdout).not.toContain("unwanted-box")
  }, 90_000)

  it("signs a login only after the person approved that login", async () => {
    const signed = login(build)
    const id = await nextApproval()
    const { intent } = await approveOnce(stack.browser, stack.phone, id)
    expect(intent).toContain("build-box")
    expect(await signed).toBeDefined()
  }, 60_000)

  it("uses a grant for the logins the person allowed, then asks again", async () => {
    const first = login(build)
    await approveOnce(stack.browser, stack.phone, await nextApproval(), { width: sshGrantWidth, limit: { minutes: 15, uses: 2 } })
    expect(await first).toBeDefined()
    const afterFirst = await stack.agent.scro(["grant", "list"])
    expect(afterFirst.code, afterFirst.stderr).toBe(0)
    expect(afterFirst.stdout).toContain("build-box")
    expect(await login(build)).toBeDefined()
    const afterSecond = await stack.agent.scro(["grant", "list"])
    expect(afterSecond.code, afterSecond.stderr).toBe(0)
    expect(afterSecond.stdout).not.toContain("build-box")
    const third = login(build)
    await denyApproval(stack.browser, await nextApproval())
    expect(await third).toBeUndefined()
    expect(await status()).toContain("the person denied this login")
  }, 90_000)

  it("offers no grant for a server nobody enrolled", async () => {
    const signed = login(stranger)
    const id = await nextApproval()
    await expect(approveOnce(stack.browser, stack.phone, id, { width: sshGrantWidth, limit: { minutes: 15, uses: 2 } })).rejects.toThrow(/offers no grant/)
    await approveOnce(stack.browser, stack.phone, id)
    expect(await signed).toBeDefined()
  }, 60_000)

  it("refuses a user the target does not allow and a forwarded agent, and asks no one", async () => {
    expect(await login(build, { user: "root" })).toBeUndefined()
    expect(await status()).toContain("does not allow the remote user root")
    expect(await login(build, { through: stranger })).toBeUndefined()
    expect(await status()).toContain("it came through a forwarded SSH agent")
  }, 60_000)

  it("closes an open connection, and signs nothing, once the vault locks", async () => {
    const sockets = new Set<Socket>()
    const echo: Server = createServer((socket) => {
      sockets.add(socket)
      socket.on("error", () => socket.destroy())
      socket.pipe(socket)
    })
    await new Promise<void>((resolve) => echo.listen(0, "127.0.0.1", () => resolve()))
    const address = echo.address()
    const port = typeof address === "object" && address !== null ? address.port : 0
    try {
      const dial = start("ssh", "dial", "--host", "127.0.0.1", "--port", String(port))
      dial.child.stdin.write("still here\n")
      await waitFor("the echo", 30_000, () => (dial.output().includes("still here") ? true : undefined))
      await page.lockVault()
      expect(await dial.ended, dial.output()).toBe(1)
      expect(dial.output()).toContain("closed this SSH connection")
      expect(await login(build)).toBeUndefined()
      expect(await status()).toContain("vault")
    } finally {
      for (const socket of sockets) socket.destroy()
      await new Promise<void>((resolve) => echo.close(() => resolve()))
    }
    passed = true
  }, 90_000)
})
