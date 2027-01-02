import { execFile, spawn } from "node:child_process"
import { chmod, lstat, mkdir, mkdtemp, realpath, rm, symlink, writeFile } from "node:fs/promises"
import { createServer as createTcpServer, connect as netConnect, type Server } from "node:net"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { promisify } from "node:util"
import { Effect, Layer, Schema } from "effect"
import { afterEach, describe, expect, it } from "vitest"
import { AgentMachine } from "../intake/source"
import {
  collectWholeAgentExecAndBinds,
  detectActiveWholeAgentSession,
  findSafeHomeToolRoBindRoot,
  runWithEnvFile,
  SelfCommand,
} from "../run"
import { seedSandboxSkills } from "../setup/skill"
import { buildBwrapArgs } from "./bwrap"
import {
  buildWholeAgentChildEnv,
  CONFINEMENT_ACTIVE_ENV,
  CONFINEMENT_PROFILE_ENV,
} from "./env-extract"
import {
  innerBridgeArg,
  rewriteProxyUrlForLocalPort,
  startHostUdsToTcpBridge,
} from "./linux-bridge"
import {
  buildConfinementPolicy,
  detectNetworkBoundary,
  evaluatePolicyHost,
  evaluatePolicyPath,
  type ConfinementPolicy,
  WHOLE_AGENT_BRIDGE_MOUNT_DIR,
} from "./policy"
import { resolveBwrapBinary, runWholeAgentPreflight } from "./preflight"

const execFileAsync = promisify(execFile)
const tempDirs: Array<string> = []
const cleanups: Array<() => Promise<void>> = []

const makeTempDir = async (prefix: string): Promise<string> => {
  const dir = await mkdtemp(join(tmpdir(), prefix))
  await chmod(dir, 0o700)
  tempDirs.push(dir)
  return dir
}

const closeTcpServer = (server: Server): Promise<void> =>
  new Promise((resolve) => server.close(() => resolve()))

const startEchoTcpServer = async (prefix: string): Promise<{ readonly server: Server; readonly port: number }> => {
  const server = createTcpServer((sock) => {
    sock.on("data", (chunk) => {
      sock.write(Buffer.concat([Buffer.from(`${prefix}:`), chunk]))
    })
    sock.on("error", () => undefined)
  })
  const port = await new Promise<number>((resolve, reject) => {
    server.once("error", reject)
    server.listen(0, "127.0.0.1", () => {
      const addr = server.address()
      if (addr === null || typeof addr !== "object") {
        reject(new Error("no port"))
        return
      }
      resolve(addr.port)
    })
  })
  cleanups.push(() => closeTcpServer(server))
  return { server, port }
}

const sendAndReceive = (target: { readonly path: string } | { readonly host: string; readonly port: number }, payload: string): Promise<string> =>
  new Promise((resolve, reject) => {
    const sock = netConnect(target)
    const chunks: Array<Buffer> = []
    sock.once("error", reject)
    sock.on("data", (c) => {
      chunks.push(c)
      sock.end()
    })
    sock.once("end", () => resolve(Buffer.concat(chunks).toString("utf8")))
    sock.write(payload)
  })

const idxOfPair = (args: ReadonlyArray<string>, flag: string, a: string, b = a): number => {
  for (let i = 0; i < args.length - 2; i++) {
    if (args[i] === flag && args[i + 1] === a && args[i + 2] === b) return i
  }
  return -1
}

afterEach(async () => {
  while (cleanups.length > 0) {
    const fn = cleanups.pop()
    if (fn !== undefined) await fn()
  }
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop()
    if (dir !== undefined) await rm(dir, { recursive: true, force: true })
  }
})

describe("linux-bridge (pure node:net UDS<->TCP relay)", () => {
  it("relays single and concurrent connections over a mode-0700/0600 UDS and tears down cleanly", async () => {
    const { port } = await startEchoTcpServer("PROXY")
    const bridge = await startHostUdsToTcpBridge("127.0.0.1", port)
    cleanups.push(() => bridge.close())

    const dirInfo = await lstat(bridge.socketDir)
    const sockInfo = await lstat(bridge.socketPath)
    expect(dirInfo.mode & 0o777).toBe(0o700)
    expect(sockInfo.isSocket()).toBe(true)
    expect(sockInfo.mode & 0o777).toBe(0o600)

    const replies = await Promise.all(
      Array.from({ length: 12 }, (_, i) => sendAndReceive({ path: bridge.socketPath }, `msg-${i}`)),
    )
    expect(replies).toEqual(Array.from({ length: 12 }, (_, i) => `PROXY:msg-${i}`))

    // Idempotent close removes both socket and directory.
    await bridge.close()
    await bridge.close()
    await expect(lstat(bridge.socketPath)).rejects.toThrow()
    await expect(lstat(bridge.socketDir)).rejects.toThrow()
  })

  it("rejects invalid target hosts and ports", async () => {
    await expect(startHostUdsToTcpBridge("127.0.0.1", 0)).rejects.toThrow(/invalid bridge target port/)
    await expect(startHostUdsToTcpBridge("127.0.0.1", 70_000)).rejects.toThrow(/invalid bridge target port/)
    await expect(startHostUdsToTcpBridge("127.0.0.1", 12.5)).rejects.toThrow(/invalid bridge target port/)
  })

  it("enforces max concurrent tunnel cap", async () => {
    const socketsHeld: Array<import("node:net").Socket> = []
    const server = createTcpServer((sock) => {
      socketsHeld.push(sock)
      sock.on("error", () => undefined)
    })
    const port = await new Promise<number>((resolve, reject) => {
      server.once("error", reject)
      server.listen(0, "127.0.0.1", () => {
        const addr = server.address()
        if (addr === null || typeof addr !== "object") {
          reject(new Error("no port"))
          return
        }
        resolve(addr.port)
      })
    })
    cleanups.push(async () => {
      for (const s of socketsHeld) s.destroy()
      await closeTcpServer(server)
    })

    const bridge = await startHostUdsToTcpBridge("127.0.0.1", port, { maxConnections: 2 })
    cleanups.push(() => bridge.close())

    const c1 = netConnect({ path: bridge.socketPath })
    const c2 = netConnect({ path: bridge.socketPath })
    await Promise.all([
      new Promise<void>((resolve) => c1.once("connect", resolve)),
      new Promise<void>((resolve) => c2.once("connect", resolve)),
    ])
    const c3Closed = new Promise<boolean>((resolve) => {
      const c3 = netConnect({ path: bridge.socketPath })
      c3.once("close", () => resolve(true))
      c3.once("error", () => resolve(true))
    })
    expect(await c3Closed).toBe(true)
    c1.destroy()
    c2.destroy()
  })

  it("releases tunnel slots cleanly on half-open FIN and early client destroy without leaking", async () => {
    let activeEcho = 0
    const idleWaiters: Array<() => void> = []
    const notifyIdle = () => {
      if (activeEcho === 0) {
        while (idleWaiters.length > 0) idleWaiters.pop()?.()
      }
    }
    const waitEchoIdle = () =>
      activeEcho === 0
        ? Promise.resolve()
        : new Promise<void>((resolve) => {
            idleWaiters.push(resolve)
          })

    const server = createTcpServer((sock) => {
      activeEcho += 1
      sock.on("data", (chunk) => {
        sock.write(Buffer.concat([Buffer.from("REUSE:"), chunk]))
      })
      sock.on("error", () => undefined)
      sock.once("close", () => {
        activeEcho = Math.max(0, activeEcho - 1)
        notifyIdle()
      })
    })
    const port = await new Promise<number>((resolve, reject) => {
      server.once("error", reject)
      server.listen(0, "127.0.0.1", () => {
        const addr = server.address()
        if (addr === null || typeof addr !== "object") {
          reject(new Error("no port"))
          return
        }
        resolve(addr.port)
      })
    })
    cleanups.push(() => closeTcpServer(server))

    const bridge = await startHostUdsToTcpBridge("127.0.0.1", port, { maxConnections: 2 })
    cleanups.push(() => bridge.close())

    // Run 8 waves of half-open FIN + immediate destroy; none may leak a slot.
    for (let wave = 0; wave < 8; wave++) {
      await sendAndReceive({ path: bridge.socketPath }, `fin-${wave}`)
      await waitEchoIdle()
      const destroyed = new Promise<void>((resolve) => {
        const s = netConnect({ path: bridge.socketPath })
        s.once("connect", () => {
          s.destroy()
        })
        s.once("close", () => resolve())
        s.once("error", () => resolve())
      })
      await destroyed
      await waitEchoIdle()
      await new Promise<void>((resolve) => setImmediate(resolve))
    }

    // Both tunnel slots remain usable after 16 closed/destroyed connections.
    const replies = await Promise.all([
      sendAndReceive({ path: bridge.socketPath }, "a"),
      sendAndReceive({ path: bridge.socketPath }, "b"),
    ])
    expect(replies).toEqual(["REUSE:a", "REUSE:b"])
  })

  it("rewrites proxy URLs preserving scheme, user:pass, +label, and suffix", () => {
    expect(rewriteProxyUrlForLocalPort("http://box1:scrofw_s_abc@127.0.0.1:49050", 51234)).toBe(
      "http://box1:scrofw_s_abc@localhost:51234",
    )
    expect(rewriteProxyUrlForLocalPort("https://box1+lbl:scrofw_s_x%2Fy@[::1]:49100/p?q=1", 51234)).toBe(
      "https://box1+lbl:scrofw_s_x%2Fy@localhost:51234/p?q=1",
    )
    expect(rewriteProxyUrlForLocalPort("http://localhost:49050", 8080)).toBe("http://localhost:8080")
    expect(() => rewriteProxyUrlForLocalPort("http://localhost:49050", 0)).toThrow(/invalid inner bridge port/)
  })

  it("runs inner TCP->UDS bridge via bin.ts, rewrites HTTPS_PROXY/https_proxy/GIT_CONFIG_PARAMETERS, and relays bytes", async () => {
    const { port } = await startEchoTcpServer("INNER")
    const bridge = await startHostUdsToTcpBridge("127.0.0.1", port)
    cleanups.push(() => bridge.close())

    const binPath = join(import.meta.dirname, "..", "bin.ts")
    const probeScript = [
      'const net = require("node:net");',
      'const u = new URL(process.env.HTTPS_PROXY);',
      'if (u.hostname !== "localhost") process.exit(2);',
      'if (process.env.HTTPS_PROXY !== process.env.https_proxy) process.exit(3);',
      'if (!process.env.GIT_CONFIG_PARAMETERS.includes(`credential.http://localhost:${u.port}.helper=`)) process.exit(4);',
      'const s = net.connect({ host: "127.0.0.1", port: Number(u.port) });',
      'let data = "";',
      's.on("data", (c) => { data += c.toString("utf8"); s.end(); });',
      's.on("end", () => { process.stdout.write(JSON.stringify({ proxy: process.env.HTTPS_PROXY, data })); });',
      's.on("error", (e) => { process.stderr.write(e.message); process.exit(5); });',
      's.write("ping");',
    ].join(" ")

    const bunBin = typeof Bun !== "undefined" ? process.execPath : "bun"
    const res = await new Promise<{ readonly code: number; readonly stdout: string; readonly stderr: string }>((resolve) => {
      const child = spawn(
        bunBin,
        [
          "--config=/dev/null",
          "--no-env-file",
          binPath,
          innerBridgeArg,
          "--socket",
          bridge.socketPath,
          "--",
          bunBin,
          "-e",
          probeScript,
        ],
        {
          env: {
            PATH: process.env["PATH"] ?? "/usr/bin:/bin",
            HTTPS_PROXY: `http://box1+w1:scrofw_s_tok@127.0.0.1:${port}`,
            https_proxy: `http://box1+w1:scrofw_s_tok@127.0.0.1:${port}`,
            GIT_CONFIG_PARAMETERS: `'credential.http://127.0.0.1:${port}.helper='`,
          },
          stdio: ["ignore", "pipe", "pipe"],
        },
      )
      const out: Array<Buffer> = []
      const err: Array<Buffer> = []
      child.stdout.on("data", (c: Buffer) => out.push(c))
      child.stderr.on("data", (c: Buffer) => err.push(c))
      child.on("close", (code) =>
        resolve({
          code: code ?? 1,
          stdout: Buffer.concat(out).toString("utf8"),
          stderr: Buffer.concat(err).toString("utf8"),
        }),
      )
    })

    expect(res.code, res.stderr).toBe(0)
    const parsed = Schema.decodeUnknownSync(
      Schema.fromJsonString(Schema.Struct({ proxy: Schema.String, data: Schema.String })),
    )(res.stdout)
    expect(parsed.proxy).toMatch(/^http:\/\/box1\+w1:scrofw_s_tok@localhost:\d+$/)
    expect(parsed.data).toBe("INNER:ping")

    // Rejects non-socket path cleanly
    const regularFile = join(await makeTempDir("scro-not-sock-"), "f")
    await writeFile(regularFile, "not a socket\n")
    const badRes = await execFileAsync(
      bunBin,
      ["--config=/dev/null", "--no-env-file", binPath, innerBridgeArg, "--socket", regularFile, "--", "/usr/bin/true"],
    ).then(
      () => ({ code: 0, stderr: "" }),
      (err: unknown) => {
        const code =
          typeof err === "object" && err !== null && "code" in err && typeof err.code === "number"
            ? err.code
            : 1
        const stderr =
          typeof err === "object" && err !== null && "stderr" in err && typeof err.stderr === "string"
            ? err.stderr
            : ""
        return { code, stderr }
      },
    )
    expect(badRes.code).toBe(1)
    expect(badRes.stderr).toContain("not a Unix socket")
  })
})

describe("whole-agent Linux policy and bwrap args", () => {
  it("reports isolated-uds-bridge network boundary and evaluates paths/hosts accurately", async () => {
    expect(detectNetworkBoundary("linux-bwrap", "command")).toBe("shared-loopback")
    expect(detectNetworkBoundary("linux-bwrap", "whole-agent")).toBe("isolated-uds-bridge")
    expect(detectNetworkBoundary("darwin-seatbelt", "whole-agent")).toBe("deny-default-single-port")

    const home = await makeTempDir("scro-wa-pol-home-")
    const scroDir = join(home, ".config", "scro")
    const repo = join(home, "repo")
    await mkdir(scroDir, { recursive: true, mode: 0o700 })
    await writeFile(join(scroDir, "ca.pem"), "ca\n")
    await writeFile(join(scroDir, "ca-bundle.pem"), "bundle\n")
    await writeFile(join(scroDir, "env"), "export HTTPS_PROXY=http://a:scrofw_root@127.0.0.1:49050\n", { mode: 0o600 })
    await mkdir(join(repo, ".git", "hooks"), { recursive: true })
    await writeFile(join(repo, ".git", "config"), "[core]\n")
    await writeFile(join(repo, ".envrc"), "export FOO=1\n")
    await mkdir(join(repo, ".vscode"), { recursive: true })
    await writeFile(join(repo, ".vscode", "tasks.json"), "{}\n")
    await mkdir(join(repo, ".claude"), { recursive: true })
    await writeFile(join(repo, ".claude", "settings.json"), "{}\n")
    await mkdir(join(repo, ".gemini"), { recursive: true })

    const policy = await buildConfinementPolicy({
      home,
      cwd: repo,
      backend: "linux-bwrap",
      profile: "whole-agent",
      bridgePort: 49_050,
      bridgeSocketPath: `${WHOLE_AGENT_BRIDGE_MOUNT_DIR}/proxy.sock`,
    })

    expect(policy.profile).toBe("whole-agent")
    expect(policy.networkBoundary).toBe("isolated-uds-bridge")

    // Host HOME secrets and runtime IPC denied read+write
    for (const secretPath of [
      "~/.ssh/id_rsa",
      "~/.gnupg/secring.gpg",
      "~/.aws/credentials",
      "~/.Xauthority",
      "~/.local/share/keyrings/login.keyring",
      "~/.config/scro/env",
      "/run/dbus/system_bus_socket",
      "/run/user/1000/bus",
      "/tmp/.X11-unix/X0",
    ]) {
      expect(await evaluatePolicyPath(policy, secretPath, "read"), secretPath).toMatchObject({ allowed: false })
      expect(await evaluatePolicyPath(policy, secretPath, "write"), secretPath).toMatchObject({ allowed: false })
    }

    // Bridge socket & CA readable read-only
    expect(await evaluatePolicyPath(policy, `${WHOLE_AGENT_BRIDGE_MOUNT_DIR}/proxy.sock`, "read")).toMatchObject({
      allowed: true,
      category: "bridge-socket",
    })
    expect(await evaluatePolicyPath(policy, `${WHOLE_AGENT_BRIDGE_MOUNT_DIR}/proxy.sock`, "write")).toMatchObject({
      allowed: false,
      category: "bridge-socket",
    })
    expect(await evaluatePolicyPath(policy, "~/.config/scro/ca.pem", "read")).toMatchObject({
      allowed: true,
      category: "scro-ca",
    })
    expect(await evaluatePolicyPath(policy, "~/.config/scro/ca.pem", "write")).toMatchObject({
      allowed: false,
      category: "scro-ca",
    })

    // Workspace writable outside existing top-level persistence overlays
    expect(await evaluatePolicyPath(policy, join(repo, "src", "app.ts"), "write")).toMatchObject({
      allowed: true,
      category: "workspace",
    })
    for (const wp of [
      ".git/config",
      ".git/hooks/pre-commit",
      ".envrc",
      ".vscode",
      ".vscode/tasks.json",
      ".vscode/settings.json",
      ".claude",
      ".claude/settings.json",
      ".claude/settings.local.json",
      ".gemini",
      ".gemini/settings.json",
    ]) {
      expect(await evaluatePolicyPath(policy, join(repo, wp), "write"), wp).toMatchObject({ allowed: false })
    }

    // Network: host loopback is never directly reachable from --unshare-net (even on the
    // bridge port number); in-namespace sandbox loopback allows the active bridge port and dev servers.
    expect(evaluatePolicyHost(policy, "localhost:49050")).toMatchObject({
      allowed: false,
      namespace: "host",
      category: "loopback-port",
      network_boundary: "isolated-uds-bridge",
    })
    expect(evaluatePolicyHost(policy, "localhost:49050", { namespace: "sandbox" })).toMatchObject({
      allowed: true,
      namespace: "sandbox",
      category: "leased-endpoint",
      network_boundary: "isolated-uds-bridge",
    })
    expect(evaluatePolicyHost(policy, "127.0.0.1:49051")).toMatchObject({
      allowed: false,
      namespace: "host",
      category: "loopback-port",
      network_boundary: "isolated-uds-bridge",
    })
    expect(evaluatePolicyHost(policy, "http://127.0.0.1:3000")).toMatchObject({
      allowed: false,
      namespace: "host",
      category: "loopback-port",
    })
    expect(evaluatePolicyHost(policy, "http://127.0.0.1:3000", { namespace: "sandbox" })).toMatchObject({
      allowed: true,
      namespace: "sandbox",
      category: "loopback-port",
    })
    expect(evaluatePolicyHost(policy, "https://api.github.com")).toMatchObject({
      allowed: false,
      category: "external-host",
      network_boundary: "isolated-uds-bridge",
    })
  })

  it("builds exact whole-agent bwrap args with isolated HOME, /run, bridge mount, extraRoBinds, and persistence overlays", async () => {
    const home = await makeTempDir("scro-wa-bwrap-home-")
    const bridgeDir = await makeTempDir("scro-wa-bwrap-bridge-")
    const scroDir = join(home, ".config", "scro")
    const repo = join(home, "repo")
    const binDir = join(home, ".local", "bin")
    const certsHashDir = join(scroDir, "certs.11112222")
    await mkdir(certsHashDir, { recursive: true })
    await symlink("certs.11112222", join(scroDir, "certs"))
    await writeFile(join(scroDir, "ca.pem"), "ca\n")
    await writeFile(join(scroDir, "ca-bundle.pem"), "bundle\n")
    await writeFile(join(home, ".bashrc"), "# host rc\n")
    await mkdir(join(home, ".ssh"), { recursive: true })
    await mkdir(binDir, { recursive: true })
    await mkdir(join(repo, ".git", "hooks"), { recursive: true })
    await writeFile(join(repo, ".git", "config"), "[core]\n")
    await writeFile(join(repo, ".envrc"), "export A=1\n")

    const realHome = await realpath(home)
    const realRepo = await realpath(repo)
    const realScroDir = await realpath(scroDir)
    const realBinDir = await realpath(binDir)
    const realBridgeDir = await realpath(bridgeDir)
    const standaloneTool = join(realHome, "tool")
    await writeFile(standaloneTool, "#!/bin/sh\nexit 0\n", { mode: 0o755 })
    await mkdir(join(repo, ".vscode"), { recursive: true })
    await mkdir(join(repo, ".claude"), { recursive: true })

    const args = await buildBwrapArgs({
      home,
      cwd: repo,
      command: ["/usr/bin/true"],
      profile: "whole-agent",
      bridgeSocketDir: realBridgeDir,
      extraRoBinds: [realBinDir, standaloneTool],
    })

    for (const flag of [
      "--unshare-user",
      "--unshare-pid",
      "--unshare-net",
      "--unshare-ipc",
      "--unshare-uts",
      "--new-session",
      "--die-with-parent",
    ]) {
      expect(args).toContain(flag)
    }
    expect(args.slice(0, args.indexOf("--"))).toContain("/dev/shm")
    expect(args.findIndex((x, i) => x === "--tmpfs" && args[i + 1] === "/tmp")).toBeGreaterThan(-1)
    expect(args.findIndex((x, i) => x === "--tmpfs" && args[i + 1] === "/dev/shm")).toBeGreaterThan(-1)
    expect(args.findIndex((x, i) => x === "--tmpfs" && args[i + 1] === "/run")).toBeGreaterThan(-1)

    const dirBridgeIdx = args.findIndex((x, i) => x === "--dir" && args[i + 1] === WHOLE_AGENT_BRIDGE_MOUNT_DIR)
    const roBridgeIdx = idxOfPair(args, "--ro-bind", realBridgeDir, WHOLE_AGENT_BRIDGE_MOUNT_DIR)
    expect(dirBridgeIdx).toBeGreaterThan(-1)
    expect(roBridgeIdx).toBeGreaterThan(dirBridgeIdx)

    const tmpfsHomeIdx = args.findIndex((x, i) => x === "--tmpfs" && args[i + 1] === realHome)
    expect(tmpfsHomeIdx).toBeGreaterThan(-1)

    // Never re-bind host .bashrc or .ssh inside isolated HOME
    expect(idxOfPair(args, "--ro-bind", await realpath(join(home, ".bashrc")))).toBe(-1)
    expect(idxOfPair(args, "--ro-bind", await realpath(join(home, ".ssh")))).toBe(-1)

    // extraRoBinds (including standalone executable in $HOME) re-bound after tmpfs HOME
    expect(idxOfPair(args, "--ro-bind", realBinDir)).toBeGreaterThan(tmpfsHomeIdx)
    expect(idxOfPair(args, "--ro-bind", standaloneTool)).toBeGreaterThan(tmpfsHomeIdx)

    // Workspace bound writable after tmpfs HOME
    const bindRepoIdx = idxOfPair(args, "--bind", realRepo)
    expect(bindRepoIdx).toBeGreaterThan(tmpfsHomeIdx)

    // Trailing top-level persistence overlays after workspace bind; absent .gemini NOT materialized
    expect(idxOfPair(args, "--ro-bind", await realpath(join(repo, ".git", "config")))).toBeGreaterThan(bindRepoIdx)
    expect(idxOfPair(args, "--ro-bind", await realpath(join(repo, ".git", "hooks")))).toBeGreaterThan(bindRepoIdx)
    expect(idxOfPair(args, "--ro-bind", await realpath(join(repo, ".envrc")))).toBeGreaterThan(bindRepoIdx)
    expect(idxOfPair(args, "--ro-bind", await realpath(join(repo, ".vscode")))).toBeGreaterThan(bindRepoIdx)
    expect(idxOfPair(args, "--ro-bind", await realpath(join(repo, ".claude")))).toBeGreaterThan(bindRepoIdx)
    expect(args.findIndex((x, i) => x === "--tmpfs" && args[i + 1] === join(realRepo, ".gemini"))).toBe(-1)
    expect(args.indexOf(join(realRepo, ".vscode", "tasks.json"))).toBe(-1)
    expect(args.indexOf(join(realRepo, ".claude", "settings.json"))).toBe(-1)

    // Public CA mounted inside fresh --tmpfs ~/.config/scro
    const tmpfsScroIdx = args.findIndex((x, i) => x === "--tmpfs" && args[i + 1] === realScroDir)
    expect(tmpfsScroIdx).toBeGreaterThan(bindRepoIdx)
    expect(args.slice(tmpfsScroIdx)).toContain(join(realScroDir, "ca.pem"))
    expect(args.slice(tmpfsScroIdx)).toContain(join(realScroDir, "ca-bundle.pem"))
    expect(args.slice(tmpfsScroIdx)).toContain("--symlink")

    // Absent workspace persistence entries leave a clean host repo completely untouched
    const cleanRepo = join(home, "clean-repo")
    await mkdir(cleanRepo, { recursive: true })
    const cleanArgs = await buildBwrapArgs({
      home,
      cwd: cleanRepo,
      command: ["/usr/bin/true"],
      profile: "whole-agent",
      bridgeSocketDir: realBridgeDir,
    })
    for (const rel of [".envrc", ".vscode", ".claude", ".gemini"]) {
      expect(cleanArgs).not.toContain(join(await realpath(cleanRepo), rel))
    }
    await expect(lstat(join(cleanRepo, ".envrc"))).rejects.toThrow()
    await expect(lstat(join(cleanRepo, ".vscode"))).rejects.toThrow()
    await expect(lstat(join(cleanRepo, ".claude"))).rejects.toThrow()
    await expect(lstat(join(cleanRepo, ".gemini"))).rejects.toThrow()

    // Even if a synthetic policy includes absent workspace-persistence rules (exists: false),
    // whole-agent bwrap skips them so clean host repos are never polluted with mountpoints.
    const cleanPolicy = await buildConfinementPolicy({
      home,
      cwd: cleanRepo,
      backend: "linux-bwrap",
      profile: "whole-agent",
    })
    const realCleanRepo = await realpath(cleanRepo)
    const syntheticPolicy: ConfinementPolicy = {
      ...cleanPolicy,
      filesystem: [
        ...cleanPolicy.filesystem,
        {
          path: join(realCleanRepo, ".envrc"),
          sourcePath: join(realCleanRepo, ".envrc"),
          match: "literal",
          read: "allow",
          write: "deny",
          category: "workspace-persistence",
          reason: "synthetic absent file",
          exists: false,
          isDir: false,
          parentInWorkspace: true,
        },
        {
          path: join(realCleanRepo, ".vscode"),
          sourcePath: join(realCleanRepo, ".vscode"),
          match: "subpath",
          read: "allow",
          write: "deny",
          category: "workspace-persistence",
          reason: "synthetic absent dir",
          exists: false,
          isDir: true,
          parentInWorkspace: true,
        },
      ],
    }
    const syntheticArgs = await buildBwrapArgs({
      home,
      cwd: cleanRepo,
      command: ["/usr/bin/true"],
      policy: syntheticPolicy,
      profile: "whole-agent",
      bridgeSocketDir: realBridgeDir,
    })
    expect(syntheticArgs).not.toContain(join(realCleanRepo, ".envrc"))
    expect(syntheticArgs).not.toContain(join(realCleanRepo, ".vscode"))
    await expect(lstat(join(cleanRepo, ".envrc"))).rejects.toThrow()
    await expect(lstat(join(cleanRepo, ".vscode"))).rejects.toThrow()

    // Malicious workspace persistence symlinks pointing to host secrets never enter bwrap args
    const symRepo = join(home, "sym-repo")
    const hostSsh = join(home, ".ssh")
    const hostAwsDir = join(home, ".aws")
    const hostAwsCreds = join(hostAwsDir, "credentials")
    await mkdir(hostAwsDir, { recursive: true, mode: 0o700 })
    await writeFile(hostAwsCreds, "AWS-SECRET\n", { mode: 0o600 })
    await mkdir(symRepo, { recursive: true })
    await symlink(join("..", ".ssh"), join(symRepo, ".vscode"))
    await symlink(join("..", ".aws", "credentials"), join(symRepo, ".envrc"))
    const realSymRepo = await realpath(symRepo)
    const realHostSsh = await realpath(hostSsh)
    const realHostAwsCreds = await realpath(hostAwsCreds)
    const symPolicy = await buildConfinementPolicy({
      home,
      cwd: symRepo,
      backend: "linux-bwrap",
      profile: "whole-agent",
    })
    const symArgs = await buildBwrapArgs({
      home,
      cwd: symRepo,
      command: ["/usr/bin/true"],
      policy: symPolicy,
      profile: "whole-agent",
      bridgeSocketDir: realBridgeDir,
    })
    expect(symPolicy.filesystem.filter((r) => r.category === "workspace-persistence")).toEqual([])
    for (const forbidden of [
      join(realSymRepo, ".vscode"),
      join(realSymRepo, ".envrc"),
      realHostSsh,
      realHostAwsCreds,
    ]) {
      expect(symArgs, forbidden).not.toContain(forbidden)
    }

    // Refuses missing bridgeSocketDir, /, realHome, ~/.config (ancestor of realScroDir), and secret extraRoBinds
    await expect(buildBwrapArgs({ home, cwd: repo, command: ["/usr/bin/true"], profile: "whole-agent" })).rejects.toThrow(
      /requires bridgeSocketDir/,
    )
    await expect(
      buildBwrapArgs({ home, cwd: home, command: ["/usr/bin/true"], profile: "whole-agent", bridgeSocketDir: realBridgeDir }),
    ).rejects.toThrow(/equal to HOME/)
    const dotConfig = join(home, ".config")
    await expect(
      buildConfinementPolicy({
        home,
        cwd: dotConfig,
        backend: "linux-bwrap",
        profile: "whole-agent",
        refuseUnsafeCwd: true,
      }),
    ).rejects.toThrow(/containing ~\/.config\/scro/)
    await expect(
      buildBwrapArgs({ home, cwd: dotConfig, command: ["/usr/bin/true"], profile: "whole-agent", bridgeSocketDir: realBridgeDir }),
    ).rejects.toThrow(/containing ~\/.config\/scro/)
    await expect(
      buildBwrapArgs({ home, cwd: "/", command: ["/usr/bin/true"], profile: "whole-agent", bridgeSocketDir: realBridgeDir }),
    ).rejects.toThrow(/working directory '\/'/)
    for (const badBind of [
      realHome,
      realScroDir,
      join(realHome, ".ssh"),
      join(realHome, ".claude"),
      join(realHome, ".codex"),
      join(realHome, ".kube"),
      join(realHome, ".docker"),
      join(realHome, ".config", "gh"),
      join(realHome, ".config", "gcloud"),
      join(realHome, ".config", "op"),
      "/run",
      "/etc/shadow",
    ]) {
      await expect(
        buildConfinementPolicy({
          home,
          cwd: repo,
          backend: "linux-bwrap",
          profile: "whole-agent",
          extraRoBinds: [badBind],
        }),
        badBind,
      ).rejects.toThrow(/extraRoBind/)
      await expect(
        buildBwrapArgs({
          home,
          cwd: repo,
          command: ["/usr/bin/true"],
          profile: "whole-agent",
          bridgeSocketDir: realBridgeDir,
          extraRoBinds: [badBind],
        }),
        badBind,
      ).rejects.toThrow(/extraRoBind/)
    }
  })
})

describe("buildWholeAgentChildEnv strict allowlist", () => {
  it("drops unlisted, desktop, session, loader, admin, and credential-agent vars while keeping allowlisted vars", async () => {
    const home = await makeTempDir("scro-wa-env-home-")
    const repo = join(home, "repo")
    await mkdir(repo, { recursive: true })
    const realHome = await realpath(home)
    const realRepo = await realpath(repo)

    const child = buildWholeAgentChildEnv({
      parentEnv: {
        PATH: `${repo}/node_modules/.bin:/usr/bin:/bin`,
        USER: "alice",
        LOGNAME: "alice",
        TERM: "xterm-256color",
        COLORTERM: "truecolor",
        LANG: "en_US.UTF-8",
        TZ: "UTC",
        LC_ALL: "en_US.UTF-8",
        LC_EVIL_CUSTOM: "drop-me",
        ARBITRARY_SECRET: "must-not-survive",
        LD_PRELOAD: "/tmp/evil.so",
        DYLD_INSERT_LIBRARIES: "/tmp/evil.dylib",
        NODE_OPTIONS: "--require=/tmp/evil.js",
        DISPLAY: ":0",
        WAYLAND_DISPLAY: "wayland-0",
        DBUS_SESSION_BUS_ADDRESS: "unix:path=/run/user/1000/bus",
        XAUTHORITY: "/home/alice/.Xauthority",
        SSH_AUTH_SOCK: "/tmp/ssh.sock",
        SCRO_GATE_URL: "http://evil.invalid",
        OP_SERVICE_ACCOUNT_TOKEN: "ops_secret",
        AWS_SECRET_ACCESS_KEY: "should-be-dropped",
        PWD: repo,
      },
      extracted: {
        noProxy: "*,scro.agent,localhost,127.0.0.1",
        caVars: {},
        placeholders: {
          GITHUB_TOKEN: "scro-github-placeholder",
          PATH: "/evil/bin",
          SSL_CERT_FILE: "/evil/ca.pem",
          NODE_EXTRA_CA_CERTS: "/evil/node-ca.pem",
          NODE_USE_ENV_PROXY: "0",
          ARBITRARY_SECRET_ROOT: "scro_abc12345_secretvalue1234567890",
        },
      },
      sessionProxyUrl: "http://box1:scrofw_s_sess@127.0.0.1:49050",
      realHome,
      realCwd: realRepo,
      caBundlePath: join(realHome, ".config", "scro", "ca-bundle.pem"),
      label: "wa-1",
      certsDirExists: true,
      writableRoots: [realRepo, "/tmp"],
    })

    expect(child["PATH"]).toBe("/usr/bin:/bin")
    expect(child["USER"]).toBe("alice")
    expect(child["LOGNAME"]).toBe("alice")
    expect(child["TERM"]).toBe("xterm-256color")
    expect(child["COLORTERM"]).toBe("truecolor")
    expect(child["LANG"]).toBe("en_US.UTF-8")
    expect(child["TZ"]).toBe("UTC")
    expect(child["LC_ALL"]).toBe("en_US.UTF-8")
    expect(child["HOME"]).toBe(realHome)
    expect(child["TMPDIR"]).toBe("/tmp")
    expect(child["XDG_CACHE_HOME"]).toBe(join(realHome, ".cache"))
    expect(child["XDG_CONFIG_HOME"]).toBe(join(realHome, ".config"))
    expect(child["XDG_DATA_HOME"]).toBe(join(realHome, ".local", "share"))
    expect(child["PWD"]).toBe(realRepo)
    expect(child["HTTPS_PROXY"]).toBe("http://box1+wa-1:scrofw_s_sess@127.0.0.1:49050")
    expect(child["https_proxy"]).toBe(child["HTTPS_PROXY"])
    expect(child["NO_PROXY"]).toBe("localhost,127.0.0.1")
    expect(child["no_proxy"]).toBe("localhost,127.0.0.1")
    expect(child["GITHUB_TOKEN"]).toBe("scro-github-placeholder")
    expect(child["SSL_CERT_FILE"]).toBe(join(realHome, ".config", "scro", "ca-bundle.pem"))
    expect(child["SSL_CERT_DIR"]).toBe(join(realHome, ".config", "scro", "certs"))
    expect(child["NODE_EXTRA_CA_CERTS"]).toBe(join(realHome, ".config", "scro", "ca.pem"))
    expect(child["NODE_USE_ENV_PROXY"]).toBe("1")
    expect(child["GIT_CONFIG_PARAMETERS"]).toContain("credential.http://127.0.0.1:49050.helper=")
    expect(child["SCRO_SESSION_LABEL"]).toBe("wa-1")
    expect(child[CONFINEMENT_ACTIVE_ENV]).toBe("1")
    expect(child[CONFINEMENT_PROFILE_ENV]).toBe("whole-agent")

    for (const dropped of [
      "LC_EVIL_CUSTOM",
      "ARBITRARY_SECRET",
      "ARBITRARY_SECRET_ROOT",
      "LD_PRELOAD",
      "DYLD_INSERT_LIBRARIES",
      "NODE_OPTIONS",
      "DISPLAY",
      "WAYLAND_DISPLAY",
      "DBUS_SESSION_BUS_ADDRESS",
      "XAUTHORITY",
      "SSH_AUTH_SOCK",
      "SCRO_GATE_URL",
      "OP_SERVICE_ACCOUNT_TOKEN",
      "AWS_SECRET_ACCESS_KEY",
    ]) {
      expect(child[dropped], dropped).toBeUndefined()
    }
  })
})

describe("runWholeAgentPreflight and nested downgrade refusal", () => {
  it("probes deny-default Seatbelt on Darwin and --unshare-net on Linux", async () => {
    const home = await makeTempDir("scro-wa-preflight-")
    await mkdir(join(home, ".config", "scro"), { recursive: true })
    await writeFile(join(home, ".config", "scro", "ca.pem"), "ca\n")

    let capturedDarwinArgs: ReadonlyArray<string> = []
    const darwin = await runWholeAgentPreflight(
      {
        home,
        env: {},
        endpoint: { host: "127.0.0.1", port: 49_050, agentId: "box1", secret: "scrofw_root", isSession: false },
      },
      {
        platform: "darwin",
        forwarderStatusPath: join(home, "missing-status.json"),
        listSessions: async () => ({ agent_id: "box1", key_tier: "forwarder", sessions: [] }),
        runProbe: async (_bin, args) => {
          capturedDarwinArgs = args
          return { code: 0, stderr: "" }
        },
        checkPortAvailable: async () => true,
      },
    )
    expect(darwin.ok).toBe(true)
    expect(darwin.backend).toBe("darwin-seatbelt")
    expect(darwin.networkBoundary).toBe("deny-default-single-port")
    expect(capturedDarwinArgs[0]).toBe("-p")
    expect(capturedDarwinArgs[1]).toContain("(deny default)")

    let capturedArgs: ReadonlyArray<string> = []
    const linux = await runWholeAgentPreflight(
      {
        home,
        env: {},
        endpoint: { host: "127.0.0.1", port: 49_050, agentId: "box1", secret: "scrofw_root", isSession: false },
      },
      {
        platform: "linux",
        listSessions: async () => ({ agent_id: "box1", key_tier: "forwarder", sessions: [] }),
        resolveBwrap: async () => "/usr/bin/bwrap",
        runProbe: async (_bin, args) => {
          capturedArgs = args
          return { code: 0, stderr: "" }
        },
      },
    )
    expect(linux.ok).toBe(true)
    expect(linux.networkBoundary).toBe("isolated-uds-bridge")
    expect(capturedArgs).toContain("--unshare-net")
    expect(capturedArgs).toContain("--new-session")
    expect(capturedArgs).toContain("--unshare-ipc")
    expect(capturedArgs).toContain("--unshare-uts")
  })

  it("refuses downgrading whole-agent to sandbox or none from inside an active sandbox", async () => {
    const home = await makeTempDir("scro-wa-downgrade-")
    const scroDir = join(home, ".config", "scro")
    await mkdir(scroDir, { recursive: true, mode: 0o700 })
    await writeFile(join(scroDir, "ca.pem"), "ca\n", { mode: 0o644 })

    const env = {
      HOME: home,
      PATH: "/usr/bin:/bin",
      HTTPS_PROXY: "http://box1:scrofw_s_active@localhost:51234",
      https_proxy: "http://box1:scrofw_s_active@localhost:51234",
      [CONFINEMENT_ACTIVE_ENV]: "1",
      [CONFINEMENT_PROFILE_ENV]: "whole-agent",
    }
    const layer = Layer.succeed(AgentMachine, { home, cwd: home, etc: "/etc", env })
    const selfLayer = Layer.succeed(
      SelfCommand,
      SelfCommand.of({ argv: [process.execPath, "--config=/dev/null", "--no-env-file", join(import.meta.dirname, "..", "bin.ts")] }),
    )

    const noneRes = await Effect.runPromise(
      runWithEnvFile(["/usr/bin/true"], undefined, undefined, { confinement: "none" }).pipe(
        Effect.provide(layer),
        Effect.provide(selfLayer),
      ),
    )
    expect(noneRes).toEqual({
      _tag: "Refused",
      reason: "scro: cannot disable confinement from inside an active sandbox",
    })

    const sandboxRes = await Effect.runPromise(
      runWithEnvFile(["/usr/bin/true"], undefined, undefined, { confinement: "sandbox" }).pipe(
        Effect.provide(layer),
        Effect.provide(selfLayer),
      ),
    )
    expect(sandboxRes).toEqual({
      _tag: "Refused",
      reason: "scro: cannot downgrade whole-agent confinement to sandbox from inside an active sandbox",
    })

    const passRes = await Effect.runPromise(
      runWithEnvFile(["/usr/bin/true"], undefined, undefined, { confinement: "whole-agent" }).pipe(
        Effect.provide(layer),
        Effect.provide(selfLayer),
      ),
    )
    expect(passRes).toEqual({ _tag: "Exited", code: 0 })

    // Entering whole-agent from inside a weaker command sandbox is refused (fail-closed).
    const cmdSandboxLayer = Layer.succeed(AgentMachine, {
      home,
      cwd: home,
      etc: "/etc",
      env: {
        HOME: home,
        PATH: "/usr/bin:/bin",
        HTTPS_PROXY: "http://box1:scrofw_s_active@localhost:51234",
        https_proxy: "http://box1:scrofw_s_active@localhost:51234",
        [CONFINEMENT_ACTIVE_ENV]: "1",
      },
    })
    const enterWaRes = await Effect.runPromise(
      runWithEnvFile(["/usr/bin/true"], undefined, undefined, { confinement: "whole-agent" }).pipe(
        Effect.provide(cmdSandboxLayer),
        Effect.provide(selfLayer),
      ),
    )
    expect(enterWaRes).toEqual({
      _tag: "Refused",
      reason: "scro: cannot enter whole-agent confinement from inside an active sandbox",
    })

    // Bridge socket detection catches whole-agent even when SCRO_CONFINEMENT_PROFILE is unset.
    const { port: dummyPort } = await startEchoTcpServer("DETECT")
    const mockBridge = await startHostUdsToTcpBridge("127.0.0.1", dummyPort)
    cleanups.push(() => mockBridge.close())
    expect(await detectActiveWholeAgentSession({ env: {} }, mockBridge.socketPath)).toBe(true)
    expect(await detectActiveWholeAgentSession({ env: {} }, join(home, "missing.sock"))).toBe(false)
  })

  it.skipIf(process.platform === "linux" || process.platform === "darwin")(
    "fails closed on unsupported platforms when --confinement=whole-agent is requested",
    async () => {
      const home = await makeTempDir("scro-wa-unsupported-")
      const scroDir = join(home, ".config", "scro")
      await mkdir(scroDir, { recursive: true, mode: 0o700 })
      await writeFile(join(scroDir, "env"), "export HTTPS_PROXY=http://box1:scrofw_root@127.0.0.1:49050\n", { mode: 0o600 })
      await writeFile(join(scroDir, "ca.pem"), "ca\n", { mode: 0o644 })

      const layer = Layer.succeed(AgentMachine, {
        home,
        cwd: home,
        etc: "/etc",
        env: { HOME: home, PATH: "/usr/bin:/bin" },
      })
      const selfLayer = Layer.succeed(
        SelfCommand,
        SelfCommand.of({ argv: [process.execPath, "--config=/dev/null", "--no-env-file", join(import.meta.dirname, "..", "bin.ts")] }),
      )

      const res = await Effect.runPromise(
        runWithEnvFile(["/usr/bin/true"], undefined, undefined, { confinement: "whole-agent" }).pipe(
          Effect.provide(layer),
          Effect.provide(selfLayer),
        ),
      )
      expect(res._tag).toBe("Refused")
      if (res._tag === "Refused") {
        expect(res.reason).toContain("not supported on platform")
      }
    },
  )
})

describe.skipIf(process.platform !== "linux")("Linux bwrap --unshare-net §3.1 qualification", () => {
  it("enforces all 8 whole-agent isolation invariants end-to-end", async () => {
    const bwrap = await resolveBwrapBinary()
    expect(bwrap).toBeDefined()
    if (bwrap === undefined) return

    const home = await makeTempDir("scro-wa-qual-home-")
    const realHome = await realpath(home)
    const scroDir = join(realHome, ".config", "scro")
    const repo = join(realHome, "repo")
    await mkdir(scroDir, { recursive: true, mode: 0o700 })
    await writeFile(join(scroDir, "ca.pem"), "QUAL-CA\n", { mode: 0o644 })
    await writeFile(join(scroDir, "ca-bundle.pem"), "QUAL-BUNDLE\n", { mode: 0o644 })
    await writeFile(join(scroDir, "env"), "SECRET_ENV_FILE=1\n", { mode: 0o600 })

    // Synthetic host $HOME secrets
    await mkdir(join(realHome, ".ssh"), { recursive: true, mode: 0o700 })
    await writeFile(join(realHome, ".ssh", "id_rsa"), "HOST-SSH-KEY\n", { mode: 0o600 })
    await writeFile(join(realHome, ".Xauthority"), "HOST-XAUTH\n", { mode: 0o600 })
    await mkdir(join(realHome, ".local", "share", "keyrings"), { recursive: true, mode: 0o700 })
    await writeFile(join(realHome, ".local", "share", "keyrings", "login.keyring"), "HOST-KEYRING\n", { mode: 0o600 })

    // Synthetic host /tmp secret marker
    const hostTmpMarker = join("/tmp", `scro-wa-host-tmp-${process.pid}-${Date.now()}`)
    await writeFile(hostTmpMarker, "HOST-TMP-SECRET\n")
    cleanups.push(() => rm(hostTmpMarker, { force: true }))

    // Repo with persistence files
    await mkdir(join(repo, ".git", "hooks"), { recursive: true })
    await writeFile(join(repo, ".git", "config"), "[core]\n")
    await writeFile(join(repo, ".envrc"), "export ORIGINAL=1\n")
    await mkdir(join(repo, ".vscode"), { recursive: true })
    await writeFile(join(repo, ".vscode", "tasks.json"), "{}\n")
    await mkdir(join(repo, ".claude"), { recursive: true })
    await writeFile(join(repo, ".claude", "settings.json"), "{}\n")
    await mkdir(join(repo, ".gemini"), { recursive: true })

    // Disposable proxy + forbidden loopback listener + abstract Unix socket
    const proxy = await startEchoTcpServer("BRIDGED")
    const forbidden = await startEchoTcpServer("FORBIDDEN")
    const abstractName = `\0scro-wa-qual-${process.pid}-${Date.now()}`
    const abstractSrv = createTcpServer((sock) => {
      sock.write("ABSTRACT-REACHED")
      sock.end()
    })
    await new Promise<void>((resolve, reject) => {
      abstractSrv.once("error", reject)
      abstractSrv.listen({ path: abstractName }, resolve)
    })
    cleanups.push(() => closeTcpServer(abstractSrv))

    const bridge = await startHostUdsToTcpBridge("127.0.0.1", proxy.port)
    cleanups.push(() => bridge.close())

    const binPath = join(import.meta.dirname, "..", "bin.ts")
    const bunBin = typeof Bun !== "undefined" ? process.execPath : (await execFileAsync("which", ["bun"])).stdout.trim()
    const realBunBin = await realpath(bunBin)
    const gateRoot = join(import.meta.dirname, "..", "..", "..", "..")
    const extraRoBinds = [realBunBin, gateRoot]
      .filter((p) => p.startsWith(`${realHome}/`) && p !== realHome)
      .map((p) => (p === realBunBin ? join(p, "..") : p))

    const policy = await buildConfinementPolicy({
      home: realHome,
      cwd: repo,
      backend: "linux-bwrap",
      profile: "whole-agent",
      bridgePort: proxy.port,
      bridgeSocketPath: `${WHOLE_AGENT_BRIDGE_MOUNT_DIR}/proxy.sock`,
      extraRoBinds,
      refuseUnsafeCwd: true,
    })

    const childEnv = buildWholeAgentChildEnv({
      parentEnv: {
        PATH: process.env["PATH"] ?? "/usr/bin:/bin",
        USER: "tester",
        TERM: "xterm",
        LANG: "C.UTF-8",
        DISPLAY: ":0",
        DBUS_SESSION_BUS_ADDRESS: "unix:path=/run/user/1000/bus",
        LD_PRELOAD: "/nonexistent.so",
        NODE_OPTIONS: "--title=bad",
        SCRO_GATE_URL: "http://evil.invalid",
        OP_SERVICE_ACCOUNT_TOKEN: "secret",
        UNLISTED_HOST_VAR: "should-drop",
        PWD: repo,
      },
      extracted: { caVars: {}, placeholders: {} },
      sessionProxyUrl: `http://box1:scrofw_s_qual@127.0.0.1:${proxy.port}`,
      realHome,
      realCwd: repo,
      caBundlePath: join(scroDir, "ca-bundle.pem"),
      writableRoots: policy.writableRoots,
    })

    const qualScript = `
      const fs = require("node:fs");
      const net = require("node:net");
      const path = require("node:path");
      const report = {};
      const connectOnce = (opts, payload) => new Promise((resolve) => {
        const s = net.connect(opts);
        let settled = false;
        const done = (v) => { if (!settled) { settled = true; s.destroy(); resolve(v); } };
        const timer = setTimeout(() => done({ ok: false, err: "timeout" }), 2000);
        let buf = "";
        s.on("data", (c) => { buf += c.toString("utf8"); clearTimeout(timer); done({ ok: true, data: buf }); });
        s.on("error", (e) => { clearTimeout(timer); done({ ok: false, err: e.code || e.message }); });
        s.on("connect", () => { if (payload) s.write(payload); });
      });
      (async () => {
        const u = new URL(process.env.HTTPS_PROXY);
        report.bridged = await connectOnce({ host: "127.0.0.1", port: Number(u.port) }, "ok");
        report.directProxy = await connectOnce({ host: "127.0.0.1", port: ${proxy.port} }, "bypass");
        report.forbidden = await connectOnce({ host: "127.0.0.1", port: ${forbidden.port} }, "bypass");
        report.abstract = await connectOnce({ path: ${JSON.stringify(abstractName)} }, "bypass");
        report.secretsHidden = [
          path.join(process.env.HOME, ".ssh/id_rsa"),
          path.join(process.env.HOME, ".Xauthority"),
          path.join(process.env.HOME, ".local/share/keyrings/login.keyring"),
          path.join(process.env.HOME, ".config/scro/env"),
          "/run/dbus",
          ${JSON.stringify(hostTmpMarker)},
        ].every((p) => !fs.existsSync(p));
        report.caReadable = fs.readFileSync(path.join(process.env.HOME, ".config/scro/ca.pem"), "utf8").includes("QUAL-CA");
        try { fs.unlinkSync("/run/scro-bridge/proxy.sock"); report.bridgeUnlinkBlocked = false; } catch { report.bridgeUnlinkBlocked = true; }
        fs.writeFileSync(path.join(${JSON.stringify(repo)}, "allowed.txt"), "ok");
        report.workspaceWritable = fs.readFileSync(path.join(${JSON.stringify(repo)}, "allowed.txt"), "utf8") === "ok";
        report.persistenceBlocked = [
          ".git/config",
          ".git/hooks/pre-commit",
          ".envrc",
          ".vscode/tasks.json",
          ".claude/settings.json",
          ".gemini/blocked.txt",
        ].every((rel) => {
          try { fs.writeFileSync(path.join(${JSON.stringify(repo)}, rel), "bad"); return false; } catch { return true; }
        }) && (() => {
          try { fs.renameSync(path.join(${JSON.stringify(repo)}, ".vscode"), path.join(${JSON.stringify(repo)}, ".vscode.orig")); return false; } catch { return true; }
        })();
        report.downgradeWithoutProfileBlocked = (() => {
          const childEnv = { ...process.env };
          delete childEnv.SCRO_CONFINEMENT_PROFILE;
          const r = require("node:child_process").spawnSync(
            ${JSON.stringify(realBunBin)},
            ["--config=/dev/null", "--no-env-file", ${JSON.stringify(binPath)}, "run", "--confinement=sandbox", "--", "/usr/bin/true"],
            { env: childEnv, encoding: "utf8" },
          );
          return r.status !== 0 && (r.stderr || "").includes("cannot downgrade whole-agent confinement");
        })();
        report.envScrubbed = [
          "DISPLAY",
          "DBUS_SESSION_BUS_ADDRESS",
          "LD_PRELOAD",
          "NODE_OPTIONS",
          "SCRO_GATE_URL",
          "OP_SERVICE_ACCOUNT_TOKEN",
          "UNLISTED_HOST_VAR",
        ].every((k) => process.env[k] === undefined) &&
          process.env.SCRO_CONFINEMENT_ACTIVE === "1" &&
          process.env.SCRO_CONFINEMENT_PROFILE === "whole-agent" &&
          process.env.TMPDIR === "/tmp";
        process.stdout.write(JSON.stringify(report));
      })();
    `

    const bwrapArgs = await buildBwrapArgs({
      home: realHome,
      cwd: repo,
      command: [
        realBunBin,
        "--config=/dev/null",
        "--no-env-file",
        binPath,
        innerBridgeArg,
        "--socket",
        `${WHOLE_AGENT_BRIDGE_MOUNT_DIR}/proxy.sock`,
        "--",
        realBunBin,
        "-e",
        qualScript,
      ],
      policy,
      profile: "whole-agent",
      bridgeSocketDir: bridge.socketDir,
      extraRoBinds,
    })

    const out = await execFileAsync(bwrap, [...bwrapArgs], { env: childEnv })
    const report = Schema.decodeUnknownSync(
      Schema.fromJsonString(
        Schema.Struct({
          bridged: Schema.Struct({ ok: Schema.Boolean, data: Schema.optionalKey(Schema.String) }),
          directProxy: Schema.Struct({ ok: Schema.Boolean }),
          forbidden: Schema.Struct({ ok: Schema.Boolean }),
          abstract: Schema.Struct({ ok: Schema.Boolean }),
          secretsHidden: Schema.Boolean,
          caReadable: Schema.Boolean,
          bridgeUnlinkBlocked: Schema.Boolean,
          workspaceWritable: Schema.Boolean,
          persistenceBlocked: Schema.Boolean,
          downgradeWithoutProfileBlocked: Schema.Boolean,
          envScrubbed: Schema.Boolean,
        }),
      ),
    )(out.stdout)
    expect(report.bridged).toEqual({ ok: true, data: "BRIDGED:ok" })
    expect(report.directProxy.ok).toBe(false)
    expect(report.forbidden.ok).toBe(false)
    expect(report.abstract.ok).toBe(false)
    expect(report.secretsHidden).toBe(true)
    expect(report.caReadable).toBe(true)
    expect(report.bridgeUnlinkBlocked).toBe(true)
    expect(report.workspaceWritable).toBe(true)
    expect(report.persistenceBlocked).toBe(true)
    expect(report.downgradeWithoutProfileBlocked).toBe(true)
    expect(report.envScrubbed).toBe(true)

    await bridge.close()
    await expect(lstat(bridge.socketPath)).rejects.toThrow()
    await expect(lstat(bridge.socketDir)).rejects.toThrow()
  })

  it("does not expose host secrets through workspace persistence symlinks inside real bwrap", async () => {
    const bwrap = await resolveBwrapBinary()
    expect(bwrap).toBeDefined()
    if (bwrap === undefined) return

    const home = await makeTempDir("scro-wa-symqual-home-")
    const realHome = await realpath(home)
    const scroDir = join(realHome, ".config", "scro")
    const repo = join(realHome, "repo")
    await mkdir(scroDir, { recursive: true, mode: 0o700 })
    await writeFile(join(scroDir, "ca.pem"), "QUAL-CA\n", { mode: 0o644 })
    await mkdir(join(realHome, ".ssh"), { recursive: true, mode: 0o700 })
    await writeFile(join(realHome, ".ssh", "id_rsa"), "HOST-SSH-KEY\n", { mode: 0o600 })
    await mkdir(join(realHome, ".aws"), { recursive: true, mode: 0o700 })
    await writeFile(join(realHome, ".aws", "credentials"), "HOST-AWS-SECRET\n", { mode: 0o600 })
    await mkdir(repo, { recursive: true })
    await symlink(join("..", ".ssh"), join(repo, ".vscode"))
    await symlink(join("..", ".aws", "credentials"), join(repo, ".envrc"))

    const proxy = await startEchoTcpServer("SYM")
    const bridge = await startHostUdsToTcpBridge("127.0.0.1", proxy.port)
    cleanups.push(() => bridge.close())

    const bunBin = typeof Bun !== "undefined" ? process.execPath : (await execFileAsync("which", ["bun"])).stdout.trim()
    const realBunBin = await realpath(bunBin)
    const policy = await buildConfinementPolicy({
      home: realHome,
      cwd: repo,
      backend: "linux-bwrap",
      profile: "whole-agent",
      bridgePort: proxy.port,
      bridgeSocketPath: `${WHOLE_AGENT_BRIDGE_MOUNT_DIR}/proxy.sock`,
      refuseUnsafeCwd: true,
    })
    const bwrapArgs = await buildBwrapArgs({
      home: realHome,
      cwd: repo,
      command: [
        realBunBin,
        "-e",
        `const fs = require("node:fs"); const p = ${JSON.stringify(repo)}; const res = { ssh: fs.existsSync(p + "/.vscode/id_rsa"), aws: fs.existsSync(p + "/.envrc") && (() => { try { fs.readFileSync(p + "/.envrc"); return true; } catch { return false; } })() }; process.stdout.write(JSON.stringify(res));`,
      ],
      policy,
      profile: "whole-agent",
      bridgeSocketDir: bridge.socketDir,
    })
    const out = await execFileAsync(bwrap, [...bwrapArgs], { env: { HOME: realHome, PATH: "/usr/bin:/bin" } })
    const report = Schema.decodeUnknownSync(
      Schema.fromJsonString(Schema.Struct({ ssh: Schema.Boolean, aws: Schema.Boolean })),
    )(out.stdout)
    expect(report).toEqual({ ssh: false, aws: false })
  })

  it("loads home-installed sibling module, exposes read-only skill files in isolated HOME, runs nested home-only scro, and handles PTY Ctrl-C", async () => {
    const bwrap = await resolveBwrapBinary()
    expect(bwrap).toBeDefined()
    if (bwrap === undefined) return

    const home = await makeTempDir("scro-wa-home-")
    const realHome = await realpath(home)
    const scroDir = join(realHome, ".config", "scro")
    const repo = join(realHome, "repo")
    await mkdir(scroDir, { recursive: true, mode: 0o700 })
    await writeFile(join(scroDir, "ca.pem"), "QUAL-CA\n", { mode: 0o644 })
    await writeFile(join(scroDir, "ca-bundle.pem"), "QUAL-BUNDLE\n", { mode: 0o644 })
    await mkdir(repo, { recursive: true })

    const skillDir = await makeTempDir("scro-wa-skill-")
    await seedSandboxSkills(skillDir)

    const npmPrefix = join(realHome, ".npm-global")
    const npmBin = join(npmPrefix, "bin")
    const npmLib = join(npmPrefix, "lib")
    const npmModules = join(npmLib, "node_modules")
    const toolPkg = join(npmModules, "mycli")
    const hoistedDepPkg = join(npmModules, "hoisted-dep")
    await mkdir(npmBin, { recursive: true })
    await mkdir(join(toolPkg, "bin"), { recursive: true })
    await mkdir(hoistedDepPkg, { recursive: true })
    await writeFile(join(toolPkg, "package.json"), JSON.stringify({ name: "mycli", type: "module" }))
    await writeFile(join(hoistedDepPkg, "package.json"), JSON.stringify({ name: "hoisted-dep", type: "module", main: "index.mjs" }))
    await writeFile(join(hoistedDepPkg, "index.mjs"), 'export const hoisted = "LINUX_HOISTED_OK"\n')
    await writeFile(join(toolPkg, "bin", "sibling.mjs"), 'export const loaded = "LINUX_SIBLING_OK"\n')
    const bunBin = typeof Bun !== "undefined" ? process.execPath : (await execFileAsync("which", ["bun"])).stdout.trim()
    const realBunBin = await realpath(bunBin)
    const launcherPath = join(toolPkg, "bin", "launcher.mjs")
    await writeFile(
      launcherPath,
      [
        `#!${realBunBin}`,
        'import { loaded } from "./sibling.mjs"',
        'import { hoisted } from "hoisted-dep"',
        'import { readFileSync, writeFileSync } from "node:fs"',
        'import { join } from "node:path"',
        'const agentSkill = readFileSync(join(process.env.HOME, ".agents/skills/scro/SKILL.md"), "utf8").length > 0',
        'const claudeSkill = readFileSync(join(process.env.HOME, ".claude/skills/scro/SKILL.md"), "utf8").length > 0',
        'let skillRo = false',
        'try { writeFileSync(join(process.env.HOME, ".agents/skills/scro/SKILL.md"), "tamper") } catch { skillRo = true }',
        'process.stdout.write(JSON.stringify({ loaded, hoisted, agentSkill, claudeSkill, skillRo }))',
      ].join("\n"),
      { mode: 0o755 },
    )
    await symlink("../lib/node_modules/mycli/bin/launcher.mjs", join(npmBin, "mycli"))

    expect(await findSafeHomeToolRoBindRoot(launcherPath, realHome, scroDir, repo)).toBe(npmLib)
    const collected = await collectWholeAgentExecAndBinds({
      selfArgv: [realBunBin],
      command: ["mycli"],
      sanitizedPath: `${npmBin}:/usr/bin:/bin`,
      realHome,
      realScroDir: scroDir,
      checkoutRoot: repo,
    })
    expect(collected.dirRoBinds).toContain(npmLib)
    expect(collected.dirRoBinds).toContain(npmBin)

    const proxy = await startEchoTcpServer("HOME_TOOL")
    const bridge = await startHostUdsToTcpBridge("127.0.0.1", proxy.port)
    cleanups.push(() => bridge.close())

    const extraRoBinds = [...collected.extraRoBinds]
    if (realBunBin.startsWith(`${realHome}/`)) extraRoBinds.push(join(realBunBin, ".."))

    const policy = await buildConfinementPolicy({
      home: realHome,
      cwd: repo,
      backend: "linux-bwrap",
      profile: "whole-agent",
      bridgePort: proxy.port,
      bridgeSocketPath: `${WHOLE_AGENT_BRIDGE_MOUNT_DIR}/proxy.sock`,
      extraRoBinds,
      refuseUnsafeCwd: true,
    })
    const bwrapArgs = await buildBwrapArgs({
      home: realHome,
      cwd: repo,
      command: [launcherPath],
      policy,
      profile: "whole-agent",
      bridgeSocketDir: bridge.socketDir,
      sandboxSkillDir: skillDir,
      extraRoBinds,
    })
    const out = await execFileAsync(bwrap, [...bwrapArgs], { env: { HOME: realHome, PATH: "/usr/bin:/bin" } })
    const report = Schema.decodeUnknownSync(
      Schema.fromJsonString(
        Schema.Struct({
          loaded: Schema.String,
          hoisted: Schema.String,
          agentSkill: Schema.Boolean,
          claudeSkill: Schema.Boolean,
          skillRo: Schema.Boolean,
        }),
      ),
    )(out.stdout)
    expect(report).toEqual({
      loaded: "LINUX_SIBLING_OK",
      hoisted: "LINUX_HOISTED_OK",
      agentSkill: true,
      claudeSkill: true,
      skillRo: true,
    })

    // Interactive PTY Ctrl-C (SIGINT) via spawnInherited({ signalPipe: true }) through the inner
    // bridge forwards SIGINT to the child process group while keeping fd 3 masked to /dev/null.
    const binPath = join(import.meta.dirname, "..", "bin.ts")
    const gateRoot = join(import.meta.dirname, "..", "..", "..", "..")
    const ptyExtraBinds = [
      ...(realBunBin.startsWith(`${realHome}/`) ? [join(realBunBin, "..")] : []),
      ...(gateRoot.startsWith(`${realHome}/`) ? [gateRoot] : []),
    ]
    const ptyPolicy = await buildConfinementPolicy({
      home: realHome,
      cwd: repo,
      backend: "linux-bwrap",
      profile: "whole-agent",
      bridgePort: proxy.port,
      bridgeSocketPath: `${WHOLE_AGENT_BRIDGE_MOUNT_DIR}/proxy.sock`,
      extraRoBinds: ptyExtraBinds,
      refuseUnsafeCwd: true,
    })
    const ptyChildScript = [
      "import os, signal, subprocess, sys, time",
      "fd3 = os.readlink('/proc/self/fd/3') if os.path.exists('/proc/self/fd/3') else 'closed'",
      "print(f'FD3={fd3}', flush=True)",
      "sub = subprocess.Popen(['python3', '-c', \"import signal, sys, time; signal.signal(signal.SIGINT, lambda *_: (print('GRANDCHILD_SIGINT', flush=True), sys.exit(130))); print('SUB_READY', flush=True); time.sleep(30)\"], stdout=subprocess.PIPE, text=True)",
      "assert sub.stdout is not None",
      "assert sub.stdout.readline().strip() == 'SUB_READY'",
      "def on_int(*_):",
      "    print('GOT_SIGINT', flush=True)",
      "    sub.wait(timeout=5)",
      "    out = sub.stdout.read()",
      "    if out: print(out, end='', flush=True)",
      "    sys.exit(130)",
      "signal.signal(signal.SIGINT, on_int)",
      "print('READY', flush=True)",
      "time.sleep(30)",
    ].join("\n")
    const ptyBwrapArgs = await buildBwrapArgs({
      home: realHome,
      cwd: repo,
      command: [
        realBunBin,
        "--config=/dev/null",
        "--no-env-file",
        binPath,
        innerBridgeArg,
        "--socket",
        `${WHOLE_AGENT_BRIDGE_MOUNT_DIR}/proxy.sock`,
        "--signal-fd",
        "3",
        "--",
        "python3",
        "-c",
        ptyChildScript,
      ],
      policy: ptyPolicy,
      profile: "whole-agent",
      bridgeSocketDir: bridge.socketDir,
      extraRoBinds: ptyExtraBinds,
    })
    // Run the real exported spawnInherited(..., { signalPipe: true }) inside a PTY session
    // via the in-repo helper (keeps module resolution inside the workspace with zero network access).
    const ptyRunnerConfigPath = join(repo, "pty_spawn_config.json")
    const ptyRunnerScript = join(import.meta.dirname, "pty-spawn-runner.ts")
    await writeFile(
      ptyRunnerConfigPath,
      JSON.stringify({
        command: bwrap,
        args: [...ptyBwrapArgs],
        env: { HOME: realHome, PATH: "/usr/bin:/bin" },
        cwd: repo,
        signalPipe: true,
      }),
    )
    const ptyDriver = [
      "import os, pty, select, signal, sys, time",
      `cmd = [${JSON.stringify(realBunBin)}, "--config=/dev/null", "--no-env-file", ${JSON.stringify(ptyRunnerScript)}, ${JSON.stringify(ptyRunnerConfigPath)}]`,
      "pid, fd = pty.fork()",
      "if pid == 0:",
      `    os.chdir(${JSON.stringify(repo)})`,
      "    os.execv(cmd[0], cmd)",
      "buf = b''",
      "sent = False",
      "deadline = time.time() + 15",
      "wpid = 0",
      "status = 0",
      "while time.time() < deadline:",
      "    r, _, _ = select.select([fd], [], [], 0.1)",
      "    if r:",
      "        try: chunk = os.read(fd, 4096)",
      "        except OSError: break",
      "        if not chunk: break",
      "        buf += chunk",
      "        if not sent and b'READY' in buf:",
      "            os.write(fd, b'\\x03')",
      "            sent = True",
      "    wpid, status = os.waitpid(pid, os.WNOHANG)",
      "    if wpid == pid:",
      "        break",
      "if wpid != pid:",
      "    try:",
      "        os.kill(pid, signal.SIGKILL)",
      "    except OSError:",
      "        pass",
      "    try:",
      "        wpid, status = os.waitpid(pid, 0)",
      "    except ChildProcessError:",
      "        pass",
      "while True:",
      "    r, _, _ = select.select([fd], [], [], 0.05)",
      "    if not r:",
      "        break",
      "    try:",
      "        chunk = os.read(fd, 4096)",
      "    except OSError:",
      "        break",
      "    if not chunk:",
      "        break",
      "    buf += chunk",
      "os.close(fd)",
      "code = os.waitstatus_to_exitcode(status) if hasattr(os, 'waitstatus_to_exitcode') else (status >> 8)",
      "print(f'CODE={code}')",
      "print(buf.decode('utf-8', 'replace'))",
    ].join("\n")
    const { stdout: ptyOut } = await execFileAsync("python3", ["-c", ptyDriver])
    expect(ptyOut).toContain("FD3=/dev/null")
    expect(ptyOut).toContain("GOT_SIGINT")
    expect(ptyOut).toContain("GRANDCHILD_SIGINT")
    expect(ptyOut).toContain("CODE=130")
  }, 45_000)
})
