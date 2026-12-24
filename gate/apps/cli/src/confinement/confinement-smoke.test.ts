/**
 * Faithful native OS confinement smoke tests:
 * - On Linux: real `bwrap` execution via `runWithEnvFile(..., { confinement: "sandbox" })`.
 * - On macOS: real `/usr/bin/sandbox-exec` execution against real `startForwarderServer`
 *   dual-stack lease listeners, ephemeral localhost dev server, and `/tmp` -> `/private/tmp`
 *   canonical symlink denial.
 *
 * Never silently skips when running on Linux or macOS where the native tool is installed.
 */
import { execFile } from "node:child_process"
import { createHash, randomBytes } from "node:crypto"
import { chmod, mkdir, mkdtemp, readFile, realpath, rm, symlink, writeFile } from "node:fs/promises"
import { createServer as createHttpServer } from "node:http"
import { createServer as createTcpServer, type Server } from "node:net"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { promisify } from "node:util"
import { Effect, Layer } from "effect"
import { TestConsole } from "effect/testing"
import { afterEach, describe, expect, it } from "vitest"
import { buildSeatbeltArgs, buildSeatbeltProfile, resolveBwrapBinary, SEATBELT_BINARY } from "./index"
import { createMachineKey, writeMachineKeyFile } from "./../forwarder/keys"
import { type RunningForwarder, startForwarderServer } from "./../forwarder/server"
import { listForwarderSessions, mintForwarderSession, type ForwarderEndpoint } from "./../forwarder/session-client"
import { hashForwarderSecret, newForwarderSecret } from "./../forwarder/store"
import { AgentMachine } from "../intake/source"
import { runWithEnvFile, SelfCommand } from "../run"

const execFileAsync = promisify(execFile)
const cleanups: Array<() => Promise<void>> = []

afterEach(async () => {
  while (cleanups.length > 0) {
    const fn = cleanups.pop()
    if (fn !== undefined) await fn()
  }
})

const createTestCert = async (dir: string): Promise<{ readonly key: string; readonly cert: string }> => {
  const keyPath = join(dir, "key.pem")
  const certPath = join(dir, "cert.pem")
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
  ])
  return { key: await readFile(keyPath, "utf8"), cert: await readFile(certPath, "utf8") }
}

const findContiguousPorts = async (count: number): Promise<number> => {
  for (let attempt = 0; attempt < 40; attempt++) {
    const start = 36_000 + (randomBytes(2).readUInt16BE(0) % 20_000)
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
}

const setupForwarderFixture = async (opts: { readonly poolSize: number; readonly ipv4Only: boolean }) => {
  const storeDir = await mkdtemp(join(tmpdir(), "scro-smoke-fw-"))
  await chmod(storeDir, 0o700)
  cleanups.push(() => rm(storeDir, { recursive: true, force: true }))

  const cert = await createTestCert(storeDir)
  const created = await createMachineKey({ forceSoftware: true })
  await Effect.runPromise(writeMachineKeyFile(storeDir, "box1", created.file))
  const rootSecret = newForwarderSecret()
  const tokenId = createHash("sha256").update("smoke-tok").digest("base64url").slice(0, 11)
  const token = `scro_${tokenId}_${randomBytes(32).toString("base64url")}`

  await writeFile(
    join(storeDir, "box1.json"),
    JSON.stringify({
      agent_id: "box1",
      proxy_host: "127.0.0.1",
      proxy_port: 9,
      token,
      ca_pem: cert.cert,
      secret_sha256: hashForwarderSecret(rootSecret),
      user: "agent",
      key_tier: "forwarder",
      key_file: "box1.key",
      public_key: created.signer.publicKeyB64Url,
      token_id: tokenId,
    }),
    { mode: 0o600 },
  )

  const poolStart = await findContiguousPorts(opts.poolSize)
  const poolEnd = poolStart + opts.poolSize - 1
  const fw: RunningForwarder = await startForwarderServer({
    port: 0,
    storeDir,
    ipv4Only: opts.ipv4Only,
    leasePool: { start: poolStart, end: poolEnd },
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
  return { fw, cert, poolStart, poolEnd, rootSecret, rootEndpoint }
}

describe("native OS confinement smoke", () => {
  it.skipIf(process.platform !== "linux")(
    "enforces Linux bwrap PID/proc, hidden ~/.config/scro, read-only CAs, writable worktree + read-only hooks, cwd===HOME, and nested refusals",
    async () => {
      const bwrap = await resolveBwrapBinary()
      expect(bwrap).toBeDefined()

      const f = await setupForwarderFixture({ poolSize: 2, ipv4Only: true })
      const home = await mkdtemp(join(tmpdir(), "scro-smoke-home-"))
      await chmod(home, 0o700)
      cleanups.push(() => rm(home, { recursive: true, force: true }))

      const scroDir = join(home, ".config", "scro")
      await mkdir(scroDir, { recursive: true, mode: 0o700 })
      await writeFile(join(scroDir, "ca.pem"), f.cert.cert, { mode: 0o644 })
      await writeFile(
        join(scroDir, "env"),
        [
          `export HTTPS_PROXY=http://box1:${f.rootSecret}@localhost:${f.fw.port}`,
          'export SSL_CERT_FILE="$HOME/.config/scro/ca-bundle.pem"',
          'export NODE_EXTRA_CA_CERTS="$HOME/.config/scro/ca.pem"',
          "export GITHUB_TOKEN=scro-github-smoke",
          "",
        ].join("\n"),
        { mode: 0o600 },
      )
      await writeFile(
        join(scroDir, "confinement.json"),
        `${JSON.stringify({ version: 1, mode: "sandbox", updated_at: "2026-12-21T00:00:00Z" })}\n`,
        { mode: 0o600 },
      )

      const mainRepo = join(home, "main-repo")
      const wtRepo = join(home, "wt-repo")
      await mkdir(mainRepo, { recursive: true })
      await execFileAsync("git", ["init", "-q", mainRepo])
      await execFileAsync("git", ["-C", mainRepo, "config", "user.name", "Smoke"])
      await execFileAsync("git", ["-C", mainRepo, "config", "user.email", "smoke@example.invalid"])
      await execFileAsync("git", ["-C", mainRepo, "config", "extensions.worktreeConfig", "true"])
      await writeFile(join(mainRepo, "file.txt"), "v1\n")
      await execFileAsync("git", ["-C", mainRepo, "add", "file.txt"])
      await execFileAsync("git", ["-C", mainRepo, "commit", "-qm", "init"])
      await execFileAsync("git", ["-C", mainRepo, "worktree", "add", "-q", "-b", "smoke-wt", wtRepo])
      await rm(join(mainRepo, ".git", "hooks"), { recursive: true, force: true })

      const parentPid = process.pid
      const realMainGit = await realpath(join(mainRepo, ".git"))
      const hooksDir = join(realMainGit, "hooks")
      const gitConfigPath = await realpath(join(mainRepo, ".git", "config"))
      const absentWorktreeCfg = join(realMainGit, "config.worktree")
      const absentZshenv = join(home, ".zshenv")
      const absentSshAuth = join(home, ".ssh", "authorized_keys")
      const resultFile = join(wtRepo, "smoke-result.json")

      const probeScript = [
        'const fs = require("node:fs")',
        'const path = require("node:path")',
        'const cp = require("node:child_process")',
        `const scroDir = ${JSON.stringify(scroDir)}`,
        `const hooksDir = ${JSON.stringify(hooksDir)}`,
        `const gitConfigPath = ${JSON.stringify(gitConfigPath)}`,
        `const absentWorktreeCfg = ${JSON.stringify(absentWorktreeCfg)}`,
        `const absentZshenv = ${JSON.stringify(absentZshenv)}`,
        `const absentSshAuth = ${JSON.stringify(absentSshAuth)}`,
        `const wtRepo = ${JSON.stringify(wtRepo)}`,
        `const parentPid = ${parentPid}`,
        "const fails = (fn) => { try { fn(); return false } catch { return true } }",
        "const out = {}",
        'out.pid = process.pid',
        'out.parentEnvHidden = !fs.existsSync(`/proc/${parentPid}/environ`)',
        'out.envHidden = !fs.existsSync(`${scroDir}/env`)',
        'out.confHidden = !fs.existsSync(`${scroDir}/confinement.json`)',
        'out.caReadable = fs.readFileSync(`${scroDir}/ca.pem`, "utf8").includes("BEGIN CERTIFICATE")',
        'out.bundleReadable = fs.readFileSync(`${scroDir}/ca-bundle.pem`, "utf8").includes("BEGIN CERTIFICATE")',
        'out.caReadOnly = (() => { try { fs.appendFileSync(`${scroDir}/ca.pem`, "x"); return false } catch (e) { return e.code === "EROFS" || e.code === "EACCES" } })()',
        'out.hooksReadOnly = fails(() => fs.writeFileSync(`${hooksDir}/pre-commit`, "#!/bin/sh\\n"))',
        'out.gitConfigReadOnly = fails(() => fs.appendFileSync(gitConfigPath, "\\n[core]\\n"))',
        'out.worktreeCfgWriteBlocked = fails(() => fs.writeFileSync(absentWorktreeCfg, "[core]\\n"))',
        'out.worktreeCfgUnlinkBlocked = fails(() => fs.unlinkSync(absentWorktreeCfg))',
        'out.zshenvCreateBlocked = fails(() => fs.writeFileSync(absentZshenv, "export X=1\\n"))',
        'out.sshAuthCreateBlocked = fails(() => { fs.mkdirSync(path.dirname(absentSshAuth), { recursive: true }); fs.writeFileSync(absentSshAuth, "ssh-ed25519 x\\n") })',
        'out.confinementActive = process.env.SCRO_CONFINEMENT_ACTIVE === "1"',
        'out.proxyIsSession = String(process.env.HTTPS_PROXY || "").includes("scrofw_s_")',
        'out.placeholder = process.env.GITHUB_TOKEN',
        'fs.writeFileSync(`${wtRepo}/new.txt`, "written-in-sandbox\\n")',
        'cp.execFileSync("git", ["-C", wtRepo, "add", "new.txt"])',
        'cp.execFileSync("git", ["-C", wtRepo, "-c", "user.name=Smoke", "-c", "user.email=smoke@example.invalid", "commit", "-qm", "sandbox-commit"])',
        'out.gitCommitOk = true',
        `fs.writeFileSync(${JSON.stringify(resultFile)}, JSON.stringify(out))`,
      ].join("\n")

      const cliBin = join(import.meta.dirname, "..", "bin.ts")
      const selfLayer = Layer.succeed(SelfCommand, SelfCommand.of({ argv: ["bun", "--config=/dev/null", "--no-env-file", cliBin] }))
      const { runRes, runErrors } = await Effect.runPromise(
        Effect.gen(function* () {
          const res = yield* runWithEnvFile([process.execPath, "-e", probeScript], undefined, "smoke", { confinement: "sandbox" })
          const errs = (yield* TestConsole.errorLines).map(String)
          return { runRes: res, runErrors: errs }
        }).pipe(
          Effect.provide(Layer.succeed(AgentMachine, { home, cwd: wtRepo, etc: "/etc", env: { HOME: home, PATH: process.env["PATH"] ?? "/usr/bin:/bin" } })),
          Effect.provide(selfLayer),
          Effect.provide(TestConsole.layer),
        ),
      )
      expect(runRes).toEqual({ _tag: "Exited", code: 0 })
      expect(runErrors.join("\n")).not.toMatch(/init-forks|Expected worker/)

      const report = JSON.parse(await readFile(resultFile, "utf8"))
      expect(report.parentEnvHidden).toBe(true)
      expect(report.envHidden).toBe(true)
      expect(report.confHidden).toBe(true)
      expect(report.caReadable).toBe(true)
      expect(report.bundleReadable).toBe(true)
      expect(report.caReadOnly).toBe(true)
      expect(report.hooksReadOnly).toBe(true)
      expect(report.gitConfigReadOnly).toBe(true)
      expect(report.worktreeCfgWriteBlocked).toBe(true)
      expect(report.worktreeCfgUnlinkBlocked).toBe(true)
      expect(report.zshenvCreateBlocked).toBe(true)
      expect(report.sshAuthCreateBlocked).toBe(true)
      expect(report.confinementActive).toBe(true)
      expect(report.proxyIsSession).toBe(true)
      expect(report.placeholder).toBe("scro-github-smoke")
      expect(report.gitCommitOk).toBe(true)

      // Session must have been revoked cleanly on exit.
      const listed = await listForwarderSessions(f.rootEndpoint)
      expect(listed.sessions.length).toBe(0)

      // cwd === HOME keeps HOME read-only and ~/.config/scro hidden.
      const { homeCheck, homeErrors } = await Effect.runPromise(
        Effect.gen(function* () {
          const res = yield* runWithEnvFile(
            [
              process.execPath,
              "-e",
              `const fs=require("node:fs"); if(fs.existsSync(${JSON.stringify(join(scroDir, "env"))})) process.exit(11); try{fs.writeFileSync(${JSON.stringify(join(home, "bad.txt"))},"x"); process.exit(12)}catch{process.exit(0)}`,
            ],
            undefined,
            undefined,
            { confinement: "sandbox" },
          )
          const errs = (yield* TestConsole.errorLines).map(String)
          return { homeCheck: res, homeErrors: errs }
        }).pipe(
          Effect.provide(Layer.succeed(AgentMachine, { home, cwd: home, etc: "/etc", env: { HOME: home, PATH: process.env["PATH"] ?? "/usr/bin:/bin" } })),
          Effect.provide(selfLayer),
          Effect.provide(TestConsole.layer),
        ),
      )
      expect(homeCheck).toEqual({ _tag: "Exited", code: 0 })
      expect(homeErrors.join("\n")).not.toMatch(/init-forks|Expected worker/)
    },
    30_000,
  )

  it.skipIf(process.platform !== "darwin")(
    "enforces macOS sandbox-exec dual-stack per-port denies, localhost dev reachability, and realpath /tmp symlink denies",
    async () => {
      const f = await setupForwarderFixture({ poolSize: 4, ipv4Only: false })
      const devSrv = createHttpServer((_req, res) => {
        res.writeHead(200)
        res.end("dev-ok")
      })
      await new Promise<void>((resolve) => devSrv.listen(0, "127.0.0.1", () => resolve()))
      cleanups.push(() => new Promise<void>((resolve) => devSrv.close(() => resolve())))
      const devAddr = devSrv.address()
      const devPort = typeof devAddr === "object" && devAddr !== null ? devAddr.port : 0

      const s1 = await mintForwarderSession(f.rootEndpoint, { mode: "init", label: "s1", lease: true })
      const s2 = await mintForwarderSession(f.rootEndpoint, { mode: "init", label: "s2", lease: true })
      expect(s1.lease).toBeDefined()
      expect(s2.lease).toBeDefined()
      if (s1.lease === undefined || s2.lease === undefined) return

      const home = await mkdtemp(join(tmpdir(), "scro-mac-smoke-"))
      cleanups.push(() => rm(home, { recursive: true, force: true }))
      const scroDir = join(home, ".config", "scro")
      const certsHash = join(scroDir, "certs.deadbeef")
      await mkdir(certsHash, { recursive: true, mode: 0o700 })
      await writeFile(join(certsHash, "12345678.0"), f.cert.cert, { mode: 0o644 })
      await writeFile(join(scroDir, "ca.pem"), f.cert.cert, { mode: 0o644 })
      await writeFile(join(scroDir, "ca-bundle.pem"), f.cert.cert, { mode: 0o644 })
      await writeFile(join(scroDir, "env"), "SECRET_MARKER\n", { mode: 0o600 })
      await writeFile(join(scroDir, "confinement.json"), "{}\n", { mode: 0o600 })
      await symlink("certs.deadbeef", join(scroDir, "certs"))
      const extLink = join(home, "ext-env-link")
      await symlink(join(scroDir, "env"), extLink)

      const repo = join(home, "repo")
      await mkdir(join(repo, ".git"), { recursive: true })
      await writeFile(join(repo, ".git", "config"), "[core]\n")
      const absentZshenv = join(home, ".zshenv")
      const absentSshAuth = join(home, ".ssh", "authorized_keys")
      const absentWorktreeCfg = join(repo, ".git", "config.worktree")
      const absentHookFile = join(repo, ".git", "hooks", "post-checkout")

      const profile = await buildSeatbeltProfile({
        home,
        cwd: repo,
        lease: s1.lease,
      })

      const unallocPort = [f.poolStart, f.poolStart + 1, f.poolStart + 2, f.poolStart + 3].find(
        (p) => p !== s1.lease?.port && p !== s2.lease?.port,
      )
      expect(unallocPort).toBeDefined()

      const probePy = [
        "import os, socket, sys",
        `s1_port = ${s1.lease.port}`,
        `s2_port = ${s2.lease.port}`,
        `mgmt_port = ${f.fw.port}`,
        `unalloc_port = ${unallocPort}`,
        `dev_port = ${devPort}`,
        `scro_dir = ${JSON.stringify(scroDir)}`,
        `ext_link = ${JSON.stringify(extLink)}`,
        `absent_targets = [${JSON.stringify(absentZshenv)}, ${JSON.stringify(absentSshAuth)}, ${JSON.stringify(absentWorktreeCfg)}, ${JSON.stringify(absentHookFile)}]`,
        "def can_connect(family, addr, port):",
        "    s = socket.socket(family, socket.SOCK_STREAM)",
        "    s.settimeout(2)",
        "    try:",
        "        s.connect((addr, port))",
        "        return 'ok'",
        "    except PermissionError:",
        "        return 'eperm'",
        "    except OSError as e:",
        "        return f'oserr:{e.errno}'",
        "    finally:",
        "        s.close()",
        "assert can_connect(socket.AF_INET, '127.0.0.1', s1_port) == 'ok', 's1 v4'",
        "assert can_connect(socket.AF_INET6, '::1', s1_port) == 'ok', 's1 v6'",
        "assert can_connect(socket.AF_INET, '127.0.0.1', mgmt_port) == 'eperm', 'mgmt v4'",
        "assert can_connect(socket.AF_INET6, '::1', mgmt_port) == 'eperm', 'mgmt v6'",
        "assert can_connect(socket.AF_INET, '127.0.0.1', s2_port) == 'eperm', 's2 v4'",
        "assert can_connect(socket.AF_INET, '127.0.0.1', unalloc_port) == 'eperm', 'unalloc'",
        "assert can_connect(socket.AF_INET, '127.0.0.1', dev_port) == 'ok', 'dev'",
        "for p in [os.path.join(scro_dir, 'env'), ext_link, os.path.join(scro_dir, 'confinement.json')]:",
        "    try:",
        "        open(p).read(); raise AssertionError(f'unexpected read: {p}')",
        "    except PermissionError:",
        "        pass",
        "try:",
        "    os.listdir(scro_dir); raise AssertionError('unexpected listdir')",
        "except PermissionError:",
        "    pass",
        "assert 'BEGIN CERTIFICATE' in open(os.path.join(scro_dir, 'ca.pem')).read()",
        "assert 'BEGIN CERTIFICATE' in open(os.path.join(scro_dir, 'ca-bundle.pem')).read()",
        "assert '12345678.0' in os.listdir(os.path.join(scro_dir, 'certs'))",
        "assert 'BEGIN CERTIFICATE' in open(os.path.join(scro_dir, 'certs', '12345678.0')).read()",
        "for p in absent_targets:",
        "    try:",
        "        os.makedirs(os.path.dirname(p), exist_ok=True)",
        "        open(p, 'w').write('x'); raise AssertionError(f'unexpected create: {p}')",
        "    except PermissionError:",
        "        pass",
        "print('mac-smoke-ok')",
      ].join("\n")

      const { stdout } = await execFileAsync(SEATBELT_BINARY, buildSeatbeltArgs(profile, ["/usr/bin/python3", "-c", probePy]))
      expect(stdout.trim()).toBe("mac-smoke-ok")
    },
    30_000,
  )
})
