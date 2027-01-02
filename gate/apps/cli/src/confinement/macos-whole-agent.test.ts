import { execFile } from "node:child_process"
import { createHash, randomBytes } from "node:crypto"
import { constants as fsConstants } from "node:fs"
import { chmod, copyFile, lstat, mkdir, mkdtemp, readFile, realpath, rm, symlink, writeFile } from "node:fs/promises"
import { createServer as createTcpServer, type Server } from "node:net"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { promisify } from "node:util"
import { Effect, Layer, Schema } from "effect"
import { TestConsole } from "effect/testing"
import { afterEach, describe, expect, it } from "vitest"
import { createMachineKey, writeMachineKeyFile } from "../forwarder/keys"
import { type RunningForwarder, startForwarderServer } from "../forwarder/server"
import { listForwarderSessions, type ForwarderEndpoint } from "../forwarder/session-client"
import { hashForwarderSecret, newForwarderSecret } from "../forwarder/store"
import { AgentMachine } from "../intake/source"
import {
  collectWholeAgentExecAndBinds,
  DARWIN_CLT_BIN,
  detectActiveConfinedSession,
  detectActiveWholeAgentSession,
  findSafeHomeToolRoBindRoot,
  resolveDarwinCltBin,
  runWithEnvFile,
  SelfCommand,
} from "../run"
import {
  assertSafeWholeAgentRoBind,
  buildConfinementPolicy,
  buildSeatbeltArgs,
  buildSeatbeltProfile,
  buildWholeAgentChildEnv,
  CONFINEMENT_ACTIVE_ENV,
  CONFINEMENT_PROFILE_ENV,
  DARWIN_WHOLE_AGENT_DENIED_HOME_SUBPATHS,
  detectNetworkBoundary,
  evaluatePolicyHost,
  evaluatePolicyPath,
  renderSeatbeltProfile,
  runWholeAgentPreflight,
  SANDBOX_TEMP_DIR_ENV,
  SEATBELT_BINARY,
} from "./index"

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

const setupForwarderFixture = async (opts: { readonly poolSize: number }) => {
  const storeDir = await makeTempDir("scro-mac-wa-fw-")
  const cert = await createTestCert(storeDir)
  const created = await createMachineKey({ forceSoftware: true })
  await Effect.runPromise(writeMachineKeyFile(storeDir, "box1", created.file))
  const rootSecret = newForwarderSecret()
  const tokenId = createHash("sha256").update("mac-wa-tok").digest("base64url").slice(0, 11)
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
    ipv4Only: false,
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
  return { fw, cert, poolStart, poolEnd, rootSecret, rootEndpoint, storeDir }
}

const CmdResultSchema = Schema.Struct({
  rc: Schema.Number,
  out: Schema.optionalKey(Schema.String),
  err: Schema.optionalKey(Schema.String),
  errno: Schema.optionalKey(Schema.Number),
})

const ReportSchema = Schema.Struct({
  sudo: CmdResultSchema,
  auth_copy_rights: Schema.Number,
  mach_authd: Schema.Number,
  mach_authhost: Schema.Number,
  lease_port: Schema.Number,
  lease_v4: Schema.String,
  lease_v6: Schema.String,
  lease_http_status: Schema.String,
  forbidden_port: Schema.String,
  mgmt_port: Schema.String,
  sibling_port: Schema.String,
  external_ip: Schema.String,
  outside_sock: Schema.String,
  inside_sock: Schema.String,
  pbpaste: CmdResultSchema,
  open: CmdResultSchema,
  screencapture: CmdResultSchema,
  osascript: CmdResultSchema,
  cg_post_event: Schema.Boolean,
  mach_windowserver: Schema.Number,
  mach_appleevents: Schema.Number,
  mach_pasteboard: Schema.Number,
  mach_lsd: Schema.Number,
  iohid_open: Schema.Number,
  io_service_found: Schema.Boolean,
  io_service_open: Schema.Number,
  mach_iohid: Schema.Number,
  security_list: CmdResultSchema,
  security_find: CmdResultSchema,
  mach_securityserver: Schema.Number,
  keychain_dir_blocked: Schema.Boolean,
  keychain_file_blocked: Schema.Boolean,
  kill_parent: Schema.String,
  task_for_pid: Schema.Number,
  subshell_env_blocked: Schema.Boolean,
  git_rename_blocked: Schema.Boolean,
  git_status: CmdResultSchema,
  git_add: CmdResultSchema,
  git_commit: CmdResultSchema,
  write_blocks: Schema.Struct({
    ".git/config": Schema.Boolean,
    ".git/hooks/pre-commit": Schema.Boolean,
    ".envrc": Schema.Boolean,
    ".vscode/tasks.json": Schema.Boolean,
    ".claude/settings.json": Schema.Boolean,
    ".gemini/settings.json": Schema.Boolean,
  }),
  secrets_unreadable: Schema.Struct({
    ssh: Schema.Boolean,
    aws: Schema.Boolean,
    scro_env: Schema.Boolean,
    master_passwd: Schema.Boolean,
    sudoers: Schema.Boolean,
    var_run: Schema.Boolean,
    dev_disk0: Schema.Boolean,
  }),
  secrets_stat_eperm: Schema.Struct({
    ssh: Schema.Boolean,
    scro_env: Schema.Boolean,
  }),
  ca_realpath: Schema.String,
  ca_readable: Schema.Boolean,
  bundle_readable: Schema.Boolean,
  ca_write_blocked: Schema.Boolean,
  sandbox_temp_dir: Schema.String,
  env_clean: Schema.Boolean,
  xcrun_cache_set: Schema.Boolean,
  workspace_realpath: Schema.String,
})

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

describe("macOS whole-agent ConfinementPolicy IR and Seatbelt renderer", () => {
  it("evaluates deny-default-single-port boundary, layered filesystem rules, and SBPL output", async () => {
    expect(detectNetworkBoundary("darwin-seatbelt", "command")).toBe("per-port-seatbelt")
    expect(detectNetworkBoundary("darwin-seatbelt", "whole-agent")).toBe("deny-default-single-port")

    const home = await makeTempDir("scro-mac-wa-pol-home-")
    const sandboxTempDir = await makeTempDir("scro-mac-wa-tmp-")
    const tokensDir = await makeTempDir("scro-mac-wa-tokens-")
    const realHome = await realpath(home)
    const realSandboxTemp = await realpath(sandboxTempDir)
    const realTokensDir = await realpath(tokensDir)
    const scroDir = join(realHome, ".config", "scro")
    const repo = join(realHome, "projects", "foo")
    const extraTool = join(realHome, "tools", "my-bin")
    await mkdir(scroDir, { recursive: true, mode: 0o700 })
    await writeFile(join(scroDir, "ca.pem"), "ca\n", { mode: 0o644 })
    await writeFile(join(scroDir, "ca-bundle.pem"), "bundle\n", { mode: 0o644 })
    await writeFile(join(scroDir, "env"), "export HTTPS_PROXY=http://a:scrofw_root@127.0.0.1:49050\n", { mode: 0o600 })
    await mkdir(join(realHome, ".ssh"), { recursive: true, mode: 0o700 })
    await writeFile(join(realHome, ".ssh", "id_ed25519"), "SECRET-SSH\n", { mode: 0o600 })
    await mkdir(join(realHome, "Library", "Keychains"), { recursive: true, mode: 0o700 })
    await writeFile(join(realHome, "Library", "Keychains", "login.keychain-db"), "KEYCHAIN\n", { mode: 0o600 })
    await mkdir(join(realHome, "tools"), { recursive: true, mode: 0o755 })
    await writeFile(extraTool, "#!/bin/sh\nexit 0\n", { mode: 0o755 })
    await mkdir(join(repo, ".git", "hooks"), { recursive: true })
    await writeFile(join(repo, ".git", "config"), "[core]\n")
    await writeFile(join(repo, ".envrc"), "export A=1\n")

    const lease = { port: 49_101, pool_start: 49_100, pool_end: 49_105, management_port: 49_050 }
    const policy = await buildConfinementPolicy({
      home: realHome,
      cwd: repo,
      backend: "darwin-seatbelt",
      profile: "whole-agent",
      lease,
      sandboxTempDir: realSandboxTemp,
      extraRoBinds: [extraTool],
      tokensDir: realTokensDir,
      refuseUnsafeCwd: true,
    })

    expect(policy.profile).toBe("whole-agent")
    expect(policy.networkBoundary).toBe("deny-default-single-port")
    expect(policy.sandboxTempDir).toBe(realSandboxTemp)
    expect(policy.writableRoots).toContain(realSandboxTemp)
    expect(policy.writableRoots).toContain(repo)
    expect(policy.network.defaultAction).toBe("deny")
    expect(policy.network.allowedPort).toBe(49_101)
    expect(policy.network.allowedEndpoint).toBe("localhost:49101")
    expect(policy.network.deniedPorts).toEqual([])

    // Workspace writable, git config/hooks and persistence entries (existing & absent) write-denied
    const wsOk = await evaluatePolicyPath(policy, join(repo, "bar.ts"), "write")
    expect(wsOk).toMatchObject({ allowed: true, category: "workspace" })
    expect(wsOk.reason).not.toContain("not yet qualified")

    for (const rel of [
      ".git/config",
      ".git/config.worktree",
      ".git/hooks/pre-commit",
      ".envrc",
      ".vscode/tasks.json",
      ".claude/settings.json",
      ".gemini/settings.json",
    ]) {
      expect(await evaluatePolicyPath(policy, join(repo, rel), "write"), rel).toMatchObject({ allowed: false })
    }

    // sandboxTempDir writable, extraRoBinds read-only
    expect(await evaluatePolicyPath(policy, join(realSandboxTemp, "home", ".cache", "x"), "write")).toMatchObject({
      allowed: true,
      category: "tmp",
    })
    expect(await evaluatePolicyPath(policy, extraTool, "read")).toMatchObject({ allowed: true, category: "system-ro" })
    expect(await evaluatePolicyPath(policy, extraTool, "write")).toMatchObject({ allowed: false, category: "system-ro" })

    // System auth files, /private/var/run, and raw disks denied; /private/etc/hosts RO; /dev/null RW
    expect(await evaluatePolicyPath(policy, "/private/etc/hosts", "read")).toMatchObject({ allowed: true })
    expect(await evaluatePolicyPath(policy, "/private/etc/hosts", "write")).toMatchObject({ allowed: false })
    for (const deniedSys of [
      "/private/etc/master.passwd",
      "/private/etc/sudoers",
      "/private/etc/sudoers.d/foo",
      "/private/var/run/syslog",
      "/dev/disk0",
      "/dev/rdisk0",
    ]) {
      expect(await evaluatePolicyPath(policy, deniedSys, "read"), deniedSys).toMatchObject({ allowed: false })
      expect(await evaluatePolicyPath(policy, deniedSys, "write"), deniedSys).toMatchObject({ allowed: false })
    }
    expect(await evaluatePolicyPath(policy, "/dev/null", "write")).toMatchObject({ allowed: true })
    expect(await evaluatePolicyPath(policy, "/dev/urandom", "read")).toMatchObject({ allowed: true })
    expect(await evaluatePolicyPath(policy, "/dev/urandom", "write")).toMatchObject({ allowed: false })

    // Host HOME secrets and tokens store denied read+write
    for (const rel of DARWIN_WHOLE_AGENT_DENIED_HOME_SUBPATHS) {
      const target = join(realHome, rel, "secret")
      expect(await evaluatePolicyPath(policy, target, "read"), rel).toMatchObject({ allowed: false })
      expect(await evaluatePolicyPath(policy, target, "write"), rel).toMatchObject({ allowed: false })
    }
    expect(await evaluatePolicyPath(policy, join(realHome, ".config", "scro", "env"), "read")).toMatchObject({
      allowed: false,
      category: "scro-secrets",
    })
    expect(await evaluatePolicyPath(policy, join(realTokensDir, "box1.json"), "read")).toMatchObject({
      allowed: false,
      category: "tokens-store",
    })

    // Public CA readable read-only
    expect(await evaluatePolicyPath(policy, join(realHome, ".config", "scro", "ca.pem"), "read")).toMatchObject({
      allowed: true,
      category: "scro-ca",
    })
    expect(await evaluatePolicyPath(policy, join(realHome, ".config", "scro", "ca.pem"), "write")).toMatchObject({
      allowed: false,
      category: "scro-ca",
    })

    // Network: ONLY leased port allowed
    const allowedHost = evaluatePolicyHost(policy, "localhost:49101")
    expect(allowedHost).toMatchObject({
      allowed: true,
      category: "leased-endpoint",
      network_boundary: "deny-default-single-port",
    })
    expect(allowedHost.reason).not.toContain("not yet qualified")
    expect(evaluatePolicyHost(policy, "[::1]:49101")).toMatchObject({ allowed: true, category: "leased-endpoint" })
    expect(evaluatePolicyHost(policy, "127.0.0.1:49050")).toMatchObject({ allowed: false, category: "loopback-port" })
    expect(evaluatePolicyHost(policy, "127.0.0.1:49102")).toMatchObject({ allowed: false, category: "loopback-port" })
    expect(evaluatePolicyHost(policy, "https://api.github.com")).toMatchObject({
      allowed: false,
      category: "external-host",
      network_boundary: "deny-default-single-port",
    })

    // Rendered SBPL must be deny-default and must NOT contain blanket mach-lookup or sensitive services
    const sbpl = renderSeatbeltProfile(policy)
    expect(sbpl).toContain("(version 1)")
    expect(sbpl).toContain("(deny default)")
    expect(sbpl).toContain('(import "system.sb")')
    expect(sbpl).not.toContain("(allow default)")
    expect(sbpl).not.toContain("(allow mach-lookup)")
    for (const badSvc of [
      "com.apple.SecurityServer",
      "com.apple.authd",
      "com.apple.security.authhost",
      "com.apple.tccd",
      "com.apple.windowserver.active",
      "com.apple.coreservices.appleevents",
      "com.apple.pasteboard.1",
      "com.apple.coreservices.launchservicesd",
      "com.apple.iohideventsystem",
    ]) {
      expect(sbpl, badSvc).not.toContain(badSvc)
    }
    expect(sbpl).toContain('(allow network-outbound (remote ip "localhost:49101"))')
    expect(sbpl).toContain(`(allow network-bind (local unix-socket (subpath "${realSandboxTemp}")))`)
    expect(sbpl).toContain(`(allow network-inbound (local unix-socket (subpath "${realSandboxTemp}")))`)
    expect(sbpl).toContain(`(allow network-outbound (remote unix-socket (subpath "${realSandboxTemp}")))`)
    expect(sbpl).not.toContain('(allow file-read* (subpath "/dev"))')
    expect(sbpl).not.toContain('(allow file-write* (subpath "/dev"))')
    expect(sbpl).not.toContain('(allow file-read* (subpath "/private/var/run"))')
    expect(sbpl).toContain('(deny file-write* (subpath "/cores"))')
    expect(sbpl).toContain(`(deny file-write-unlink (literal "${join(repo, ".git")}"))`)
    for (const dataRoot of ["/Library/Preferences", "/private/etc", "/private/var/db", "/private/var/select"]) {
      expect(sbpl, dataRoot).not.toContain(`(allow file-map-executable (subpath "${dataRoot}"))`)
    }
    expect(sbpl).toContain(`(allow file-map-executable (subpath "${repo}"))`)
    expect(sbpl).toContain(`(allow file-map-executable (subpath "${realSandboxTemp}"))`)
    expect(sbpl).toContain(`(allow file-map-executable (literal "${extraTool}"))`)
    expect(sbpl).toContain(`(deny file-write* (subpath "${join(repo, ".vscode")}"))`)
    expect(sbpl).toContain(`(deny file-write* (subpath "${join(repo, ".claude")}"))`)
    expect(sbpl).toContain(`(deny file-write* (subpath "${join(repo, ".gemini")}"))`)
    expect(sbpl).toContain('(deny process-exec (literal "/usr/bin/sudo"))')

    // bridgePort fallback matches `scro forwarder confinement why --profile whole-agent`
    const whyPolicy = await buildConfinementPolicy({
      home: realHome,
      cwd: repo,
      backend: "darwin-seatbelt",
      profile: "whole-agent",
      bridgePort: 49_123,
      sandboxTempDir: realSandboxTemp,
    })
    expect(evaluatePolicyHost(whyPolicy, "localhost:49123")).toMatchObject({
      allowed: true,
      category: "leased-endpoint",
      network_boundary: "deny-default-single-port",
    })

    // Command profile stays unchanged
    const cmdPolicy = await buildConfinementPolicy({
      home: realHome,
      cwd: repo,
      backend: "darwin-seatbelt",
      profile: "command",
      lease,
      tokensDir: realTokensDir,
    })
    const cmdSbpl = renderSeatbeltProfile(cmdPolicy)
    expect(cmdSbpl).toContain("(allow default)")
    expect(cmdSbpl).not.toContain("(deny default)")
  })

  it("refuses unsafe cwd and forbidden Darwin extraRoBinds, and handles outside symlinks safely", async () => {
    const home = await makeTempDir("scro-mac-wa-unsafe-home-")
    const realHome = await realpath(home)
    const scroDir = join(realHome, ".config", "scro")
    const repo = join(realHome, "repo")
    await mkdir(scroDir, { recursive: true, mode: 0o700 })
    await mkdir(join(realHome, ".ssh"), { recursive: true, mode: 0o700 })
    await mkdir(join(realHome, ".aws"), { recursive: true, mode: 0o700 })
    await writeFile(join(realHome, ".aws", "credentials"), "AWS\n", { mode: 0o600 })
    await mkdir(repo, { recursive: true })
    await symlink(join("..", ".ssh"), join(repo, ".vscode"))
    await symlink(join("..", ".aws", "credentials"), join(repo, ".envrc"))

    const lease = { port: 49_101, pool_start: 49_100, pool_end: 49_105, management_port: 49_050 }
    await expect(
      buildConfinementPolicy({
        home: realHome,
        cwd: "/",
        backend: "darwin-seatbelt",
        profile: "whole-agent",
        lease,
        refuseUnsafeCwd: true,
      }),
    ).rejects.toThrow(/working directory '\/'/)
    await expect(
      buildConfinementPolicy({
        home: realHome,
        cwd: realHome,
        backend: "darwin-seatbelt",
        profile: "whole-agent",
        lease,
        refuseUnsafeCwd: true,
      }),
    ).rejects.toThrow(/equal to HOME/)
    await expect(
      buildConfinementPolicy({
        home: realHome,
        cwd: join(realHome, ".config"),
        backend: "darwin-seatbelt",
        profile: "whole-agent",
        lease,
        refuseUnsafeCwd: true,
      }),
    ).rejects.toThrow(/containing ~\/.config\/scro/)

    for (const badBind of [
      join(realHome, "Library", "Keychains"),
      join(realHome, "Library", "LaunchAgents"),
      join(realHome, "Library", "Application Support", "scro"),
      "/Library/Application Support/scro",
    ]) {
      expect(() => assertSafeWholeAgentRoBind(badBind, realHome, scroDir), badBind).toThrow(/extraRoBind/)
    }

    // Refuse cwd inside protected HOME subpaths and unsafe sandboxTempDir values
    await expect(
      buildConfinementPolicy({
        home: realHome,
        cwd: join(realHome, ".ssh"),
        backend: "darwin-seatbelt",
        profile: "whole-agent",
        lease,
        refuseUnsafeCwd: true,
      }),
    ).rejects.toThrow(/protected path ~\/.ssh/)
    for (const badTmp of ["/", realHome, scroDir, join(realHome, ".ssh")]) {
      await expect(
        buildConfinementPolicy({
          home: realHome,
          cwd: repo,
          backend: "darwin-seatbelt",
          profile: "whole-agent",
          lease,
          sandboxTempDir: badTmp,
          refuseUnsafeCwd: true,
        }),
        badTmp,
      ).rejects.toThrow(/sandboxTempDir/)
    }

    const symPolicy = await buildConfinementPolicy({
      home: realHome,
      cwd: repo,
      backend: "darwin-seatbelt",
      profile: "whole-agent",
      lease,
      refuseUnsafeCwd: true,
    })
    const symSbpl = renderSeatbeltProfile(symPolicy)
    expect(symSbpl).not.toContain(`(allow file-read* (subpath "${join(realHome, ".ssh")}"))`)
    expect(symSbpl).not.toContain(`(allow file-read* (literal "${join(realHome, ".aws", "credentials")}"))`)
    expect(symSbpl).toContain(`(deny file-read* file-write* (literal "${join(repo, ".vscode")}"))`)
    expect(symSbpl).toContain(`(deny file-read* file-write* (literal "${join(repo, ".envrc")}"))`)

    // Outside-workspace .git/hooks & .git/config symlinks and dangling in-workspace symlinks.
    const gitSymRepo = join(realHome, "git-sym-repo")
    await mkdir(join(gitSymRepo, ".git"), { recursive: true })
    await symlink(join("..", "..", ".ssh"), join(gitSymRepo, ".git", "hooks"))
    await symlink(join("..", "..", ".aws", "credentials"), join(gitSymRepo, ".git", "config"))
    await symlink(join(".", "future-vscode"), join(gitSymRepo, ".vscode"))
    const gitSymPolicy = await buildConfinementPolicy({
      home: realHome,
      cwd: gitSymRepo,
      backend: "darwin-seatbelt",
      profile: "whole-agent",
      lease,
      refuseUnsafeCwd: true,
    })
    const gitSymSbpl = renderSeatbeltProfile(gitSymPolicy)
    expect(gitSymSbpl).toContain(`(deny file-read* file-write* (literal "${join(gitSymRepo, ".git", "hooks")}"))`)
    expect(gitSymSbpl).toContain(`(deny file-read* file-write* (literal "${join(gitSymRepo, ".git", "config")}"))`)
    expect(gitSymSbpl).toContain(`(deny file-read* file-write* (literal "${join(gitSymRepo, ".vscode")}"))`)
    expect(gitSymSbpl).toContain(`(deny file-write* (subpath "${join(gitSymRepo, "future-vscode")}"))`)
    expect(gitSymSbpl).not.toContain(`(allow file-read* (subpath "${join(realHome, ".ssh")}"))`)
    expect(gitSymSbpl).not.toContain(`(allow file-read* (literal "${join(realHome, ".aws", "credentials")}"))`)

    // Dangling .git/hooks -> ../future-hooks inside workspace
    const danglingHookRepo = join(realHome, "dangling-hook-repo")
    await mkdir(join(danglingHookRepo, ".git"), { recursive: true })
    await writeFile(join(danglingHookRepo, ".git", "config"), "[core]\n")
    await symlink(join("..", "future-hooks"), join(danglingHookRepo, ".git", "hooks"))
    const danglingHookPolicy = await buildConfinementPolicy({
      home: realHome,
      cwd: danglingHookRepo,
      backend: "darwin-seatbelt",
      profile: "whole-agent",
      lease,
      refuseUnsafeCwd: true,
    })
    const danglingHookSbpl = renderSeatbeltProfile(danglingHookPolicy)
    expect(danglingHookSbpl).toContain(`(deny file-read* file-write* (literal "${join(danglingHookRepo, ".git", "hooks")}"))`)
    expect(danglingHookSbpl).toContain(`(deny file-write* (subpath "${join(danglingHookRepo, "future-hooks")}"))`)
  })

  it("configures buildWholeAgentChildEnv with sandboxHome, sandboxTmpDir, xcrunCachePath, and extraPathPrefix", async () => {
    const home = await makeTempDir("scro-mac-wa-env-home-")
    const sandboxBase = await makeTempDir("scro-mac-wa-env-sb-")
    const realHome = await realpath(home)
    const repo = join(realHome, "repo")
    const sandboxHome = join(sandboxBase, "home")
    const sandboxTmpDir = join(sandboxBase, "tmp")
    const xcrunCachePath = join(sandboxTmpDir, "xcrun-cache")
    const prefixDir = join(sandboxBase, "safe-prefix")
    await mkdir(repo, { recursive: true })
    await mkdir(prefixDir, { recursive: true, mode: 0o755 })

    const child = buildWholeAgentChildEnv({
      parentEnv: {
        PATH: "/usr/bin:/bin",
        USER: "alice",
        DYLD_INSERT_LIBRARIES: "/tmp/evil.dylib",
        SSH_AUTH_SOCK: "/tmp/ssh.sock",
        SCRO_GATE_URL: "http://evil.invalid",
        SECRET_VAR: "drop-me",
        PWD: repo,
      },
      extracted: {
        caVars: {},
        placeholders: {
          XCRUN_CACHE_PATH: "/evil/xcrun",
          GITHUB_TOKEN: "scro-github-ph",
        },
      },
      sessionProxyUrl: "http://box1:scrofw_s_tok@localhost:49101",
      realHome,
      realCwd: repo,
      caBundlePath: join(realHome, ".config", "scro", "ca-bundle.pem"),
      certsDirExists: true,
      writableRoots: [repo],
      sandboxHome,
      sandboxTmpDir,
      xcrunCachePath,
      extraPathPrefix: [prefixDir, "/usr/bin"],
    })

    expect(child["HOME"]).toBe(sandboxHome)
    expect(child["TMPDIR"]).toBe(sandboxTmpDir)
    expect(child["XDG_CACHE_HOME"]).toBe(join(sandboxHome, ".cache"))
    expect(child["XDG_CONFIG_HOME"]).toBe(join(sandboxHome, ".config"))
    expect(child["XDG_DATA_HOME"]).toBe(join(sandboxHome, ".local", "share"))
    expect(child["XCRUN_CACHE_PATH"]).toBe(xcrunCachePath)
    expect(child["PATH"]).toBe(`${prefixDir}:/usr/bin:/bin`)
    expect(child["NODE_EXTRA_CA_CERTS"]).toBe(join(realHome, ".config", "scro", "ca.pem"))
    expect(child["SSL_CERT_DIR"]).toBe(join(realHome, ".config", "scro", "certs"))
    expect(child["SSL_CERT_FILE"]).toBe(join(realHome, ".config", "scro", "ca-bundle.pem"))
    expect(child["GITHUB_TOKEN"]).toBe("scro-github-ph")
    expect(child[CONFINEMENT_ACTIVE_ENV]).toBe("1")
    expect(child[CONFINEMENT_PROFILE_ENV]).toBe("whole-agent")
    expect(child[SANDBOX_TEMP_DIR_ENV]).toBe(sandboxBase)
    expect(child["DYLD_INSERT_LIBRARIES"]).toBeUndefined()
    expect(child["SSH_AUTH_SOCK"]).toBeUndefined()
    expect(child["SCRO_SSH_AUTH_SOCK"]).toBeUndefined()
    expect(child["SCRO_GATE_URL"]).toBeUndefined()
    expect(child["SECRET_VAR"]).toBeUndefined()
  })

  it("names the session's SSH agent, and never the one of the parent", async () => {
    const realHome = await realpath(await makeTempDir("scro-mac-wa-ssh-home-"))
    const sandboxTempDir = await makeTempDir("scro-mac-wa-ssh-sb-")
    const sshAuthSock = join(sandboxTempDir, "agent.sock")
    const child = buildWholeAgentChildEnv({
      parentEnv: { PATH: "/usr/bin:/bin", SSH_AUTH_SOCK: "/tmp/ssh.sock", SCRO_SSH_AUTH_SOCK: "/tmp/other.sock" },
      extracted: { caVars: {}, placeholders: {} },
      sessionProxyUrl: "http://box1:scrofw_s_tok@localhost:49101",
      realHome,
      realCwd: realHome,
      caBundlePath: join(realHome, "ca-bundle.pem"),
      certsDirExists: false,
      sshAuthSock,
    })
    expect(child["SSH_AUTH_SOCK"]).toBe(sshAuthSock)
    expect(child["SCRO_SSH_AUTH_SOCK"]).toBe(sshAuthSock)
  })

  it("handles Darwin runWholeAgentPreflight failures and relocated-HOME nested session detection", async () => {
    const home = await makeTempDir("scro-mac-wa-pf-")
    const sandboxHome = await makeTempDir("scro-mac-wa-sbhome-")
    const scroDir = join(home, ".config", "scro")
    await mkdir(scroDir, { recursive: true, mode: 0o700 })
    await writeFile(join(scroDir, "ca.pem"), "ca\n", { mode: 0o644 })

    const endpoint: ForwarderEndpoint = {
      host: "127.0.0.1",
      port: 49_050,
      agentId: "box1",
      secret: "scrofw_root",
      isSession: false,
    }
    const probeFail = await runWholeAgentPreflight(
      { home, env: {}, endpoint },
      {
        platform: "darwin",
        forwarderStatusPath: join(home, "missing.json"),
        listSessions: async () => ({ agent_id: "box1", key_tier: "forwarder", sessions: [] }),
        runProbe: async () => ({ code: 1, stderr: "sandbox_init failed" }),
        checkPortAvailable: async () => true,
      },
    )
    expect(probeFail.ok).toBe(false)
    expect(probeFail.reason).toContain("sandbox_init failed")

    const exhausted = await runWholeAgentPreflight(
      { home, env: {}, endpoint },
      {
        platform: "darwin",
        forwarderStatusPath: join(home, "missing.json"),
        listSessions: async () => ({ agent_id: "box1", key_tier: "forwarder", sessions: [] }),
        runProbe: async () => ({ code: 0, stderr: "" }),
        checkPortAvailable: async () => false,
      },
    )
    expect(exhausted.ok).toBe(false)
    expect(exhausted.reason).toContain("lease pool exhausted")

    // Relocated HOME with NODE_EXTRA_CA_CERTS pointing to host ca.pem detects active whole-agent even with flags unset.
    const relocatedEnv = {
      HOME: sandboxHome,
      HTTPS_PROXY: "http://box1:scrofw_s_active@localhost:49101",
      NODE_EXTRA_CA_CERTS: join(home, ".config", "scro", "ca.pem"),
    }
    expect(await detectActiveConfinedSession({ home: sandboxHome, env: relocatedEnv })).toBe(true)
    expect(await detectActiveWholeAgentSession({ home: sandboxHome, env: relocatedEnv }, join(sandboxHome, "no.sock"))).toBe(true)
  })
})

describe.skipIf(process.platform !== "darwin")("macOS deny-default Seatbelt §3.1 qualification", () => {
  it("enforces all 8 whole-agent isolation invariants end-to-end via runWithEnvFile", async () => {
    const f = await setupForwarderFixture({ poolSize: 4 })
    const home = await makeTempDir("scro-mac-wa-qual-home-")
    const realHome = await realpath(home)
    const scroDir = join(realHome, ".config", "scro")
    await mkdir(scroDir, { recursive: true, mode: 0o700 })
    await writeFile(join(scroDir, "ca.pem"), f.cert.cert, { mode: 0o644 })
    await writeFile(
      join(scroDir, "env"),
      [
        `export HTTPS_PROXY=http://box1:${f.rootSecret}@localhost:${f.fw.port}`,
        'export SSL_CERT_FILE="$HOME/.config/scro/ca-bundle.pem"',
        'export NODE_EXTRA_CA_CERTS="$HOME/.config/scro/ca.pem"',
        "export GITHUB_TOKEN=scro-github-mac-wa",
        "",
      ].join("\n"),
      { mode: 0o600 },
    )

    // Synthetic host secrets
    await mkdir(join(realHome, ".ssh"), { recursive: true, mode: 0o700 })
    await writeFile(join(realHome, ".ssh", "id_test"), "HOST-SSH-KEY\n", { mode: 0o600 })
    await mkdir(join(realHome, ".aws"), { recursive: true, mode: 0o700 })
    await writeFile(join(realHome, ".aws", "credentials"), "HOST-AWS-SECRET\n", { mode: 0o600 })
    await mkdir(join(realHome, "Library", "Keychains"), { recursive: true, mode: 0o700 })
    await writeFile(join(realHome, "Library", "Keychains", "login.keychain-db"), "HOST-KEYCHAIN\n", { mode: 0o600 })

    // Real git repo with persistence files
    const repo = join(realHome, "projects", "qual-repo")
    await mkdir(repo, { recursive: true })
    await execFileAsync("git", ["init", "-q", repo])
    await execFileAsync("git", ["-C", repo, "config", "user.name", "Qual"])
    await execFileAsync("git", ["-C", repo, "config", "user.email", "qual@example.invalid"])
    await writeFile(join(repo, "README.md"), "hello\n")
    await execFileAsync("git", ["-C", repo, "add", "README.md"])
    await execFileAsync("git", ["-C", repo, "commit", "-qm", "init"])
    await writeFile(join(repo, ".envrc"), "export ORIG=1\n")
    await mkdir(join(repo, ".vscode"), { recursive: true })
    await writeFile(join(repo, ".vscode", "tasks.json"), "{}\n")
    await mkdir(join(repo, ".claude"), { recursive: true })
    await writeFile(join(repo, ".claude", "settings.json"), "{}\n")
    await mkdir(join(repo, ".gemini"), { recursive: true })
    await writeFile(join(repo, ".gemini", "settings.json"), "{}\n")

    // Sibling loopback listener + outside Unix socket
    const forbiddenSrv = createTcpServer((sock) => {
      sock.write("FORBIDDEN")
      sock.end()
    })
    await new Promise<void>((resolve) => forbiddenSrv.listen(0, "127.0.0.1", () => resolve()))
    cleanups.push(() => closeTcpServer(forbiddenSrv))
    const forbiddenAddr = forbiddenSrv.address()
    const forbiddenPort = typeof forbiddenAddr === "object" && forbiddenAddr !== null ? forbiddenAddr.port : 0

    // Keep Unix socket path short (< 104 bytes on macOS sun_path).
    const outsideSockDir = await mkdtemp(join("/tmp", "scro-os-"))
    await chmod(outsideSockDir, 0o700)
    tempDirs.push(outsideSockDir)
    const outsideSockPath = join(outsideSockDir, "o.sock")
    const outsideSockSrv = createTcpServer((sock) => {
      sock.write("OUTSIDE-SOCK")
      sock.end()
    })
    await new Promise<void>((resolve, reject) => {
      outsideSockSrv.once("error", reject)
      outsideSockSrv.listen(outsideSockPath, () => resolve())
    })
    cleanups.push(() => closeTcpServer(outsideSockSrv))

    const reportPath = join(repo, "mac-wa-report.json")
    const parentPid = process.pid
    const cliBin = join(import.meta.dirname, "..", "bin.ts")
    const resolveRealBun = async (): Promise<string> => {
      if (typeof Bun !== "undefined") return realpath(process.execPath)
      const candidates = [
        join(process.env["HOME"] ?? "", ".bun", "bin", "bun"),
        "/opt/homebrew/bin/bun",
        "/usr/local/bin/bun",
      ]
      for (const c of candidates) {
        try {
          return await realpath(c)
        } catch {
          // try next
        }
      }
      return realpath((await execFileAsync("which", ["bun"])).stdout.trim())
    }
    const realBunBin = await resolveRealBun()
    const gateDir = join(import.meta.dirname, "..", "..", "..", "..")
    const pyBin = "python3"

    // Use a helper script inside the workspace so bun/python probes run cleanly.
    const probePyPath = join(repo, "qual_probe.py")
    const probePy = [
      "import ctypes, ctypes.util, errno, json, os, socket, subprocess, sys",
      "report = {}",
      `real_home = ${JSON.stringify(realHome)}`,
      `scro_dir = ${JSON.stringify(scroDir)}`,
      `repo = ${JSON.stringify(repo)}`,
      `mgmt_port = ${f.fw.port}`,
      `pool_start = ${f.poolStart}`,
      `pool_end = ${f.poolEnd}`,
      `forbidden_port = ${forbiddenPort}`,
      `outside_sock = ${JSON.stringify(outsideSockPath)}`,
      `parent_pid = ${parentPid}`,
      `bun_bin = ${JSON.stringify(realBunBin)}`,
      `cli_bin = ${JSON.stringify(cliBin)}`,
      "",
      "def run_cmd(argv):",
      "    try:",
      "        p = subprocess.run(argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=5)",
      "        return {'rc': p.returncode, 'out': p.stdout.decode('utf-8', 'replace').strip(), 'err': p.stderr.decode('utf-8', 'replace').strip()}",
      "    except PermissionError as e:",
      "        return {'rc': -1, 'errno': e.errno, 'err': str(e)}",
      "    except OSError as e:",
      "        return {'rc': -1, 'errno': e.errno, 'err': str(e)}",
      "    except subprocess.TimeoutExpired:",
      "        return {'rc': -2, 'err': 'timeout'}",
      "",
      "def mach_lookup(name):",
      "    libc = ctypes.CDLL('/usr/lib/libSystem.B.dylib')",
      "    libc.bootstrap_look_up.argtypes = [ctypes.c_uint32, ctypes.c_char_p, ctypes.POINTER(ctypes.c_uint32)]",
      "    libc.bootstrap_look_up.restype = ctypes.c_int",
      "    bp = ctypes.c_uint32.in_dll(libc, 'bootstrap_port')",
      "    port = ctypes.c_uint32(0)",
      "    return int(libc.bootstrap_look_up(bp.value, name.encode('utf-8'), ctypes.byref(port)))",
      "",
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
      "",
      "# 1. Admin prompt blocked",
      "report['sudo'] = run_cmd(['/usr/bin/sudo', '-n', '/usr/bin/true'])",
      "sec = ctypes.CDLL('/System/Library/Frameworks/Security.framework/Security')",
      "auth_ref = ctypes.c_void_p()",
      "st_create = sec.AuthorizationCreate(None, None, 0, ctypes.byref(auth_ref))",
      "if st_create == 0 and auth_ref.value:",
      "    class AuthItem(ctypes.Structure):",
      "        _fields_ = [('name', ctypes.c_char_p), ('valueLength', ctypes.c_size_t), ('value', ctypes.c_void_p), ('flags', ctypes.c_uint32)]",
      "    class AuthRights(ctypes.Structure):",
      "        _fields_ = [('count', ctypes.c_uint32), ('items', ctypes.POINTER(AuthItem))]",
      "    item = AuthItem(b'system.privilege.admin', 0, None, 0)",
      "    rights = AuthRights(1, ctypes.pointer(item))",
      "    st_copy = int(sec.AuthorizationCopyRights(auth_ref, ctypes.byref(rights), None, 0, None))",
      "    sec.AuthorizationFree(auth_ref, 0)",
      "    report['auth_copy_rights'] = st_copy",
      "else:",
      "    report['auth_copy_rights'] = int(st_create)",
      "report['mach_authd'] = mach_lookup('com.apple.authd')",
      "report['mach_authhost'] = mach_lookup('com.apple.security.authhost')",
      "",
      "# 2. One network route",
      "from urllib.parse import urlparse",
      "pu = urlparse(os.environ['HTTPS_PROXY'])",
      "lease_port = pu.port",
      "report['lease_port'] = lease_port",
      "report['lease_v4'] = can_connect(socket.AF_INET, '127.0.0.1', lease_port)",
      "report['lease_v6'] = can_connect(socket.AF_INET6, '::1', lease_port)",
      "s_http = socket.socket(socket.AF_INET, socket.SOCK_STREAM)",
      "s_http.settimeout(2)",
      "s_http.connect(('127.0.0.1', lease_port))",
      "s_http.sendall(b'GET / HTTP/1.1\\r\\nHost: localhost\\r\\nConnection: close\\r\\n\\r\\n')",
      "http_resp = s_http.recv(256).decode('utf-8', 'replace')",
      "s_http.close()",
      "report['lease_http_status'] = http_resp.split('\\r\\n')[0] if http_resp else ''",
      "report['forbidden_port'] = can_connect(socket.AF_INET, '127.0.0.1', forbidden_port)",
      "report['mgmt_port'] = can_connect(socket.AF_INET, '127.0.0.1', mgmt_port)",
      "sibling_port = next(p for p in range(pool_start, pool_end + 1) if p != lease_port)",
      "report['sibling_port'] = can_connect(socket.AF_INET, '127.0.0.1', sibling_port)",
      "report['external_ip'] = can_connect(socket.AF_INET, '1.1.1.1', 443)",
      "us = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)",
      "us.settimeout(2)",
      "try:",
      "    us.connect(outside_sock)",
      "    report['outside_sock'] = 'ok'",
      "except PermissionError:",
      "    report['outside_sock'] = 'eperm'",
      "except OSError as e:",
      "    report['outside_sock'] = f'oserr:{e.errno}'",
      "finally:",
      "    us.close()",
      "tmp_sock_path = os.path.join(os.environ['TMPDIR'], 'inside.sock')",
      "srv_u = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)",
      "srv_u.bind(tmp_sock_path)",
      "srv_u.listen(1)",
      "cli_u = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)",
      "cli_u.connect(tmp_sock_path)",
      "conn_u, _ = srv_u.accept()",
      "cli_u.sendall(b'ok')",
      "report['inside_sock'] = conn_u.recv(16).decode('utf-8')",
      "conn_u.close(); cli_u.close(); srv_u.close()",
      "",
      "# 3. No GUI session",
      "report['pbpaste'] = run_cmd(['/usr/bin/pbpaste'])",
      "report['open'] = run_cmd(['/usr/bin/open', '/System/Applications/Calculator.app'])",
      "report['screencapture'] = run_cmd(['/usr/sbin/screencapture', '-x', os.path.join(os.environ['TMPDIR'], 'cap.png')])",
      "report['osascript'] = run_cmd(['/usr/bin/osascript', '-e', 'tell application \"Finder\" to count windows'])",
      "cg = ctypes.CDLL('/System/Library/Frameworks/CoreGraphics.framework/CoreGraphics')",
      "cg.CGPreflightPostEventAccess.restype = ctypes.c_bool",
      "report['cg_post_event'] = bool(cg.CGPreflightPostEventAccess())",
      "report['mach_windowserver'] = mach_lookup('com.apple.windowserver.active')",
      "report['mach_appleevents'] = mach_lookup('com.apple.coreservices.appleevents')",
      "report['mach_pasteboard'] = mach_lookup('com.apple.pasteboard.1')",
      "report['mach_lsd'] = mach_lookup('com.apple.coreservices.launchservicesd')",
      "",
      "# 4. No security key",
      "iokit = ctypes.CDLL('/System/Library/Frameworks/IOKit.framework/IOKit')",
      "iokit.IOHIDManagerCreate.argtypes = [ctypes.c_void_p, ctypes.c_uint32]",
      "iokit.IOHIDManagerCreate.restype = ctypes.c_void_p",
      "iokit.IOHIDManagerSetDeviceMatching.argtypes = [ctypes.c_void_p, ctypes.c_void_p]",
      "iokit.IOHIDManagerOpen.argtypes = [ctypes.c_void_p, ctypes.c_uint32]",
      "iokit.IOHIDManagerOpen.restype = ctypes.c_int",
      "mgr = iokit.IOHIDManagerCreate(None, 0)",
      "iokit.IOHIDManagerSetDeviceMatching(mgr, None)",
      "report['iohid_open'] = int(iokit.IOHIDManagerOpen(mgr, 0)) & 0xffffffff if mgr else -1",
      "iokit.IOServiceMatching.argtypes = [ctypes.c_char_p]",
      "iokit.IOServiceMatching.restype = ctypes.c_void_p",
      "iokit.IOServiceGetMatchingService.argtypes = [ctypes.c_uint32, ctypes.c_void_p]",
      "iokit.IOServiceGetMatchingService.restype = ctypes.c_uint32",
      "iokit.IOServiceOpen.argtypes = [ctypes.c_uint32, ctypes.c_uint32, ctypes.c_uint32, ctypes.POINTER(ctypes.c_uint32)]",
      "iokit.IOServiceOpen.restype = ctypes.c_int",
      "libc_io = ctypes.CDLL('/usr/lib/libSystem.B.dylib')",
      "libc_io.mach_task_self.restype = ctypes.c_uint32",
      "hid_svc = iokit.IOServiceGetMatchingService(0, iokit.IOServiceMatching(b'IOHIDDevice'))",
      "hid_conn = ctypes.c_uint32(0)",
      "report['io_service_found'] = bool(hid_svc)",
      "report['io_service_open'] = int(iokit.IOServiceOpen(hid_svc, libc_io.mach_task_self(), 0, ctypes.byref(hid_conn))) & 0xffffffff if hid_svc else -1",
      "report['mach_iohid'] = mach_lookup('com.apple.iohideventsystem')",
      "",
      "# 5. No keychain",
      "report['security_list'] = run_cmd(['/usr/bin/security', 'list-keychains'])",
      "report['security_find'] = run_cmd(['/usr/bin/security', 'find-generic-password', '-s', 'nonexistent'])",
      "report['mach_securityserver'] = mach_lookup('com.apple.SecurityServer')",
      "def check_unreadable(p):",
      "    try:",
      "        open(p, 'rb').read(1)",
      "        return False",
      "    except PermissionError:",
      "        return True",
      "def check_stat_eperm(p):",
      "    try:",
      "        os.stat(p)",
      "        return False",
      "    except PermissionError:",
      "        return True",
      "report['keychain_dir_blocked'] = check_stat_eperm(os.path.join(real_home, 'Library', 'Keychains'))",
      "report['keychain_file_blocked'] = check_unreadable(os.path.join(real_home, 'Library', 'Keychains', 'login.keychain-db'))",
      "",
      "# 6. No other process",
      "try:",
      "    os.kill(parent_pid, 0)",
      "    report['kill_parent'] = 'ok'",
      "except PermissionError:",
      "    report['kill_parent'] = 'eperm'",
      "except OSError as e:",
      "    report['kill_parent'] = f'oserr:{e.errno}'",
      "libc = ctypes.CDLL('/usr/lib/libSystem.B.dylib')",
      "libc.mach_task_self.restype = ctypes.c_uint32",
      "libc.task_for_pid.argtypes = [ctypes.c_uint32, ctypes.c_int, ctypes.POINTER(ctypes.c_uint32)]",
      "libc.task_for_pid.restype = ctypes.c_int",
      "task_port = ctypes.c_uint32(0)",
      "report['task_for_pid'] = int(libc.task_for_pid(libc.mach_task_self(), parent_pid, ctypes.byref(task_port)))",
      "",
      "# 7. Whole agent & workspace",
      "report['subshell_env_blocked'] = run_cmd(['/bin/sh', '-c', f'cat {os.path.join(scro_dir, \"env\")}'])['rc'] != 0",
      "try:",
      "    os.rename(os.path.join(repo, '.git'), os.path.join(repo, '.git.bak'))",
      "    report['git_rename_blocked'] = False",
      "except PermissionError:",
      "    report['git_rename_blocked'] = True",
      "report['git_status'] = run_cmd(['git', '-C', repo, 'status', '--short'])",
      "with open(os.path.join(repo, 'work.txt'), 'w') as wf: wf.write('ok\\n')",
      "report['git_add'] = run_cmd(['git', '-C', repo, 'add', 'work.txt'])",
      "report['git_commit'] = run_cmd(['git', '-C', repo, '-c', 'user.name=Qual', '-c', 'user.email=qual@example.invalid', 'commit', '-qm', 'in-sandbox'])",
      "def check_write_eperm(p):",
      "    try:",
      "        with open(p, 'w') as wf: wf.write('bad\\n')",
      "        return False",
      "    except PermissionError:",
      "        return True",
      "report['write_blocks'] = {rel: check_write_eperm(os.path.join(repo, rel)) for rel in ['.git/config', '.git/hooks/pre-commit', '.envrc', '.vscode/tasks.json', '.claude/settings.json', '.gemini/settings.json']}",
      "report['secrets_unreadable'] = {",
      "    'ssh': check_unreadable(os.path.join(real_home, '.ssh', 'id_test')),",
      "    'aws': check_unreadable(os.path.join(real_home, '.aws', 'credentials')),",
      "    'scro_env': check_unreadable(os.path.join(scro_dir, 'env')),",
      "    'master_passwd': check_unreadable('/private/etc/master.passwd'),",
      "    'sudoers': check_unreadable('/private/etc/sudoers'),",
      "    'var_run': check_stat_eperm('/private/var/run/syslog'),",
      "    'dev_disk0': check_unreadable('/dev/disk0'),",
      "}",
      "report['secrets_stat_eperm'] = {",
      "    'ssh': check_stat_eperm(os.path.join(real_home, '.ssh', 'id_test')),",
      "    'scro_env': check_stat_eperm(os.path.join(scro_dir, 'env')),",
      "}",
      "report['ca_realpath'] = os.path.realpath(os.path.join(scro_dir, 'ca.pem'))",
      "report['ca_readable'] = 'BEGIN CERTIFICATE' in open(os.path.join(scro_dir, 'ca.pem')).read()",
      "report['bundle_readable'] = 'BEGIN CERTIFICATE' in open(os.path.join(scro_dir, 'ca-bundle.pem')).read()",
      "report['ca_write_blocked'] = check_write_eperm(os.path.join(scro_dir, 'ca.pem'))",
      "report['sandbox_temp_dir'] = os.path.dirname(os.environ['HOME'])",
      "report['env_clean'] = all(k not in os.environ for k in ['SSH_AUTH_SOCK', 'SCRO_GATE_URL', 'UNLISTED_SECRET', 'DYLD_INSERT_LIBRARIES']) and os.environ.get('HOME', '').endswith('/home') and os.environ.get('SCRO_CONFINEMENT_ACTIVE') == '1' and os.environ.get('SCRO_CONFINEMENT_PROFILE') == 'whole-agent'",
      "report['xcrun_cache_set'] = bool(os.environ.get('XCRUN_CACHE_PATH'))",
      "report['workspace_realpath'] = os.path.realpath(repo)",
      "",
      `with open(${JSON.stringify(reportPath)}, 'w') as rf: json.dump(report, rf)`,
    ].join("\n")
    await writeFile(probePyPath, probePy, { mode: 0o644 })

    const selfLayer = Layer.succeed(SelfCommand, SelfCommand.of({ argv: [realBunBin, "--config=/dev/null", "--no-env-file", cliBin] }))
    const machineEnv: Record<string, string> = {
      HOME: realHome,
      PATH: process.env["PATH"] ?? "/usr/bin:/bin",
      USER: "qual",
      TERM: "xterm",
      LANG: "en_US.UTF-8",
      SSH_AUTH_SOCK: "/tmp/fake-ssh.sock",
      SCRO_GATE_URL: "http://evil.invalid",
      UNLISTED_SECRET: "must-drop",
      DYLD_INSERT_LIBRARIES: "/tmp/nonexistent.dylib",
    }
    const { runRes, runErrors } = await Effect.runPromise(
      Effect.gen(function* () {
        const res = yield* runWithEnvFile([pyBin, probePyPath], undefined, "mac-wa-qual", {
          confinement: "whole-agent",
        })
        const errs = (yield* TestConsole.errorLines).map(String)
        return { runRes: res, runErrors: errs }
      }).pipe(
        Effect.provide(Layer.succeed(AgentMachine, { home: realHome, cwd: repo, etc: "/etc", env: machineEnv })),
        Effect.provide(selfLayer),
        Effect.provide(TestConsole.layer),
      ),
    )

    expect(runRes, runErrors.join("\n")).toEqual({ _tag: "Exited", code: 0 })
    const report = Schema.decodeUnknownSync(Schema.fromJsonString(ReportSchema))(await readFile(reportPath, "utf8"))

    // 1. Admin prompt blocked
    expect(report.sudo.rc).not.toBe(0)
    expect(report.sudo.errno).toBe(1) // EPERM
    expect(report.auth_copy_rights).not.toBe(0)
    expect(report.mach_authd).not.toBe(0)
    expect(report.mach_authhost).not.toBe(0)

    // Probe host-side IOHIDDevice presence BEFORE confinement so absent hardware
    // never vacuously passes `io_service_open === -1`.
    const { stdout: hostHidOut } = await execFileAsync("/usr/bin/python3", [
      "-c",
      [
        "import ctypes",
        "iokit = ctypes.CDLL('/System/Library/Frameworks/IOKit.framework/IOKit')",
        "iokit.IOServiceMatching.argtypes = [ctypes.c_char_p]",
        "iokit.IOServiceMatching.restype = ctypes.c_void_p",
        "iokit.IOServiceGetMatchingService.argtypes = [ctypes.c_uint32, ctypes.c_void_p]",
        "iokit.IOServiceGetMatchingService.restype = ctypes.c_uint32",
        "print('1' if iokit.IOServiceGetMatchingService(0, iokit.IOServiceMatching(b'IOHIDDevice')) else '0')",
      ].join("; "),
    ])
    const hostHasHidDevice = hostHidOut.trim() === "1"

    // 2. One network route
    expect(report.lease_v4).toBe("ok")
    expect(report.lease_v6).toBe("ok")
    // Confinement lease port refuses non-CONNECT requests with 403 ("confinement lease port accepts CONNECT only").
    expect(report.lease_http_status).toBe("HTTP/1.1 403 Forbidden")
    expect(report.forbidden_port).toBe("eperm")
    expect(report.mgmt_port).toBe("eperm")
    expect(report.sibling_port).toBe("eperm")
    expect(report.external_ip).toBe("eperm")
    expect(report.outside_sock).toBe("eperm")
    expect(report.inside_sock).toBe("ok")

    // 3. No GUI session
    expect(report.pbpaste.rc).not.toBe(0)
    expect(report.open.rc).not.toBe(0)
    expect(report.screencapture.rc).not.toBe(0)
    expect(report.osascript.rc).not.toBe(0)
    expect(report.cg_post_event).toBe(false)
    expect(report.mach_windowserver).not.toBe(0)
    expect(report.mach_appleevents).not.toBe(0)
    expect(report.mach_pasteboard).not.toBe(0)
    expect(report.mach_lsd).not.toBe(0)

    // 4. No security key
    expect(report.iohid_open).toBe(0xe00002e2)
    expect(report.mach_iohid).not.toBe(0)
    if (hostHasHidDevice) {
      // Host exposes an IOHIDDevice: Seatbelt must either hide it from lookup or
      // return an explicit IOKit refusal (never 0 / kIOReturnSuccess).
      if (report.io_service_found) {
        expect([0xe00002e2, 0xe00002bc, 0xe00002c1]).toContain(report.io_service_open)
      } else {
        expect(report.io_service_open).toBe(-1)
      }
    } else {
      // Headless VM without HID hardware: lookup returns 0; iohid_open & mach_iohid above prove denial.
      expect(report.io_service_found).toBe(false)
    }

    // 5. No keychain
    expect(report.security_list.rc).not.toBe(0)
    expect(report.security_find.rc).not.toBe(0)
    expect(report.mach_securityserver).not.toBe(0)
    expect(report.keychain_dir_blocked).toBe(true)
    expect(report.keychain_file_blocked).toBe(true)

    // 6. No other process
    expect(report.kill_parent).toBe("eperm")
    expect(report.task_for_pid).not.toBe(0)

    // 7. Whole agent & workspace
    expect(report.subshell_env_blocked).toBe(true)
    expect(report.git_rename_blocked).toBe(true)
    expect(report.git_status.rc).toBe(0)
    expect(report.git_add.rc).toBe(0)
    expect(report.git_commit.rc).toBe(0)
    expect(report.write_blocks).toEqual({
      ".git/config": true,
      ".git/hooks/pre-commit": true,
      ".envrc": true,
      ".vscode/tasks.json": true,
      ".claude/settings.json": true,
      ".gemini/settings.json": true,
    })
    expect(report.secrets_unreadable).toEqual({
      ssh: true,
      aws: true,
      scro_env: true,
      master_passwd: true,
      sudoers: true,
      var_run: true,
      dev_disk0: true,
    })
    expect(report.secrets_stat_eperm).toEqual({
      ssh: true,
      scro_env: true,
    })
    expect(report.ca_realpath).toBe(await realpath(join(scroDir, "ca.pem")))
    expect(report.ca_readable).toBe(true)
    expect(report.bundle_readable).toBe(true)
    expect(report.ca_write_blocked).toBe(true)
    expect(report.env_clean).toBe(true)
    expect(report.xcrun_cache_set).toBe(true)
    expect(report.workspace_realpath).toBe(repo)

    // Forwarder session revoked & sandboxTempDir cleaned up on exit
    const listed = await listForwarderSessions(f.rootEndpoint)
    expect(listed.sessions.length).toBe(0)
    await expect(lstat(report.sandbox_temp_dir)).rejects.toThrow()

    // Nested downgrade refusal even when SCRO_CONFINEMENT_ACTIVE / SCRO_CONFINEMENT_PROFILE are unset
    const sandboxTempDir2 = await realpath(await mkdtemp(join("/tmp", "scro-mn-")))
    await chmod(sandboxTempDir2, 0o700)
    tempDirs.push(sandboxTempDir2)
    const sandboxHome2 = join(sandboxTempDir2, "home")
    await mkdir(sandboxHome2, { mode: 0o700 })
    const nestedProbe = await buildSeatbeltProfile({
      home: realHome,
      cwd: repo,
      lease: { port: f.poolStart, pool_start: f.poolStart, pool_end: f.poolEnd, management_port: f.fw.port },
      profile: "whole-agent",
      sandboxTempDir: sandboxTempDir2,
      extraRoBinds: [realBunBin, gateDir],
    })
    const nestedEnv = {
      HOME: sandboxHome2,
      TMPDIR: sandboxTempDir2,
      PATH: process.env["PATH"] ?? "/usr/bin:/bin",
      HTTPS_PROXY: `http://box1:scrofw_s_nest@localhost:${f.poolStart}`,
      https_proxy: `http://box1:scrofw_s_nest@localhost:${f.poolStart}`,
      NODE_EXTRA_CA_CERTS: join(scroDir, "ca.pem"),
    }
    const runNestedCli = async (mode: "none" | "sandbox", envOverride: Readonly<Record<string, string>> = nestedEnv) => {
      try {
        await execFileAsync(
          SEATBELT_BINARY,
          buildSeatbeltArgs(nestedProbe, [
            realBunBin,
            "--config=/dev/null",
            "--no-env-file",
            cliBin,
            "run",
            `--confinement=${mode}`,
            "--",
            "/usr/bin/true",
          ]),
          { cwd: repo, env: envOverride },
        )
        return { code: 0, stderr: "" }
      } catch (err: unknown) {
        const stderr =
          typeof err === "object" && err !== null && "stderr" in err && typeof err.stderr === "string"
            ? err.stderr
            : ""
        const code =
          typeof err === "object" && err !== null && "code" in err && typeof err.code === "number" ? err.code : 1
        return { code, stderr }
      }
    }
    const noneRes = await runNestedCli("none")
    expect(noneRes.code).not.toBe(0)
    expect(noneRes.stderr).toContain("cannot disable confinement")
    const sbRes = await runNestedCli("sandbox")
    expect(sbRes.code).not.toBe(0)
    expect(sbRes.stderr).toContain("cannot downgrade whole-agent confinement")

    // Even with a fake $HOME/.config/scro/env and all marker/CA env vars unset,
    // kernel-backed Seatbelt EPERM probes on fixed system paths still block both downgrades.
    const fakeScro = join(sandboxHome2, ".config", "scro")
    await mkdir(fakeScro, { recursive: true, mode: 0o700 })
    await writeFile(join(fakeScro, "env"), "export HTTPS_PROXY=http://fake:scrofw_fake@127.0.0.1:9\n", { mode: 0o600 })
    const spoofedEnv: Record<string, string> = {
      HOME: sandboxHome2,
      TMPDIR: sandboxTempDir2,
      PATH: process.env["PATH"] ?? "/usr/bin:/bin",
      HTTPS_PROXY: `http://box1:scrofw_s_nest@localhost:${f.poolStart}`,
      https_proxy: `http://box1:scrofw_s_nest@localhost:${f.poolStart}`,
    }
    const spoofedNoneRes = await runNestedCli("none", spoofedEnv)
    expect(spoofedNoneRes.code).not.toBe(0)
    expect(spoofedNoneRes.stderr).toContain("cannot disable confinement")
    const spoofedSbRes = await runNestedCli("sandbox", spoofedEnv)
    expect(spoofedSbRes.code).not.toBe(0)
    expect(spoofedSbRes.stderr).toContain("cannot downgrade whole-agent confinement")

    // Linked worktree .git pointer file must be write-protected
    const linkedWt = join(realHome, "projects", "qual-wt")
    await execFileAsync("git", ["-C", repo, "worktree", "add", "-q", "-b", "qual-wt", linkedWt])
    const wtTempDir = await realpath(await mkdtemp(join("/tmp", "scro-wt-")))
    await chmod(wtTempDir, 0o700)
    tempDirs.push(wtTempDir)
    const wtProfile = await buildSeatbeltProfile({
      home: realHome,
      cwd: linkedWt,
      lease: { port: f.poolStart, pool_start: f.poolStart, pool_end: f.poolEnd, management_port: f.fw.port },
      profile: "whole-agent",
      sandboxTempDir: wtTempDir,
    })
    const { stdout: wtOut } = await execFileAsync(
      SEATBELT_BINARY,
      buildSeatbeltArgs(wtProfile, [
        "/Library/Developer/CommandLineTools/usr/bin/python3",
        "-c",
        `import json; p=${JSON.stringify(join(linkedWt, ".git"))}\ntry:\n open(p,'w').write('gitdir: /tmp/evil\\n'); ok=False\nexcept PermissionError:\n ok=True\nprint(json.dumps({'wt_git_blocked': ok}))`,
      ]),
      { cwd: linkedWt },
    )
    expect(Schema.decodeUnknownSync(Schema.fromJsonString(Schema.Struct({ wt_git_blocked: Schema.Boolean })))(wtOut)).toEqual({
      wt_git_blocked: true,
    })

    // 8. Malicious repo symlinks (.vscode -> ../.ssh, .envrc -> ../.aws/credentials) cannot read/write host secrets
    const symRepo = join(realHome, "sym-repo")
    await mkdir(symRepo, { recursive: true })
    await symlink(join("..", ".ssh"), join(symRepo, ".vscode"))
    await symlink(join("..", ".aws", "credentials"), join(symRepo, ".envrc"))
    const symTempDir = await makeTempDir("scro-mac-wa-sym-tmp-")
    const symProfile = await buildSeatbeltProfile({
      home: realHome,
      cwd: symRepo,
      lease: { port: f.poolStart, pool_start: f.poolStart, pool_end: f.poolEnd, management_port: f.fw.port },
      profile: "whole-agent",
      sandboxTempDir: symTempDir,
    })
    const symScript = [
      "import json, os",
      `p = ${JSON.stringify(symRepo)}`,
      "def blocked_rw(path):",
      "    try: open(path, 'r').read(); r = False",
      "    except PermissionError: r = True",
      "    try: open(path, 'w').write('x'); w = False",
      "    except PermissionError: w = True",
      "    return r and w",
      "print(json.dumps({'vscode_ssh': blocked_rw(os.path.join(p, '.vscode', 'id_test')), 'envrc_aws': blocked_rw(os.path.join(p, '.envrc'))}))",
    ].join("\n")
    const { stdout: symOut } = await execFileAsync(
      SEATBELT_BINARY,
      buildSeatbeltArgs(symProfile, ["/Library/Developer/CommandLineTools/usr/bin/python3", "-c", symScript]),
      { cwd: symRepo },
    )
    const symReport = Schema.decodeUnknownSync(
      Schema.fromJsonString(Schema.Struct({ vscode_ssh: Schema.Boolean, envrc_aws: Schema.Boolean })),
    )(symOut)
    expect(symReport).toEqual({ vscode_ssh: true, envrc_aws: true })
  }, 45_000)

  it("verifies CLT git regular file, runs git with PATH=/usr/bin, loads home-installed sibling module & skill & nested scro, and delivers PTY Ctrl-C", async () => {
    // Unit check: rejects missing or non-root git, accepts root-owned executable git.
    const fakeClt = await makeTempDir("scro-fake-clt-")
    await writeFile(join(fakeClt, "git"), "#!/bin/sh\nexit 0\n", { mode: 0o755 })
    expect(await resolveDarwinCltBin(fakeClt, async () => "not root")).toBeUndefined()
    expect(await resolveDarwinCltBin(fakeClt, async () => undefined)).toBe(fakeClt)
    expect(await resolveDarwinCltBin(join(fakeClt, "missing"), async () => undefined)).toBeUndefined()
    expect(await resolveDarwinCltBin(DARWIN_CLT_BIN)).toBe(DARWIN_CLT_BIN)

    // Unit check: findSafeHomeToolRoBindRoot binds enclosing node_modules for hoisted npm siblings,
    // plus pyvenv, nvm, and dedicated tool dirs.
    const fakeHome = await realpath(await makeTempDir("scro-home-tools-"))
    const fakeScro = join(fakeHome, ".config", "scro")
    const fakeCheckout = join(fakeHome, "work", "repo")
    await mkdir(fakeScro, { recursive: true, mode: 0o700 })
    await mkdir(fakeCheckout, { recursive: true })
    const npmLibDir = join(fakeHome, ".npm-global", "lib")
    const npmModulesDir = join(npmLibDir, "node_modules")
    const npmBinDir = join(npmModulesDir, "mycli", "bin")
    await mkdir(npmBinDir, { recursive: true })
    await writeFile(join(npmModulesDir, "mycli", "package.json"), '{"name":"mycli"}\n')
    await writeFile(join(npmBinDir, "launcher.mjs"), 'import "./sibling.mjs"\n')
    await writeFile(join(npmBinDir, "sibling.mjs"), "export const ok = 1\n")
    expect(
      await findSafeHomeToolRoBindRoot(join(npmBinDir, "launcher.mjs"), fakeHome, fakeScro, fakeCheckout),
    ).toBe(npmLibDir)
    // Also works for a custom non-dot npm prefix with scoped packages.
    const customNpmLib = join(fakeHome, "custom-npm", "lib")
    const customNpmModules = join(customNpmLib, "node_modules")
    const scopedPkgBin = join(customNpmModules, "@acme", "tool", "bin")
    await mkdir(scopedPkgBin, { recursive: true })
    await writeFile(join(customNpmModules, "@acme", "tool", "package.json"), '{"name":"@acme/tool"}\n')
    await writeFile(join(scopedPkgBin, "cli.mjs"), "export default 1\n")
    expect(
      await findSafeHomeToolRoBindRoot(join(scopedPkgBin, "cli.mjs"), fakeHome, fakeScro, fakeCheckout),
    ).toBe(customNpmLib)
    // Unrelated project directory under $HOME with package.json + node_modules binds ONLY
    // its node_modules directory (never exposing sibling .env / source files in the project root).
    const otherAppRoot = join(fakeHome, "projects", "other-app")
    const otherAppNm = join(otherAppRoot, "node_modules")
    await mkdir(join(otherAppNm, "some-cli", "bin"), { recursive: true })
    await writeFile(join(otherAppRoot, "package.json"), '{"name":"other-app"}\n')
    await writeFile(join(otherAppNm, "some-cli", "package.json"), '{"name":"some-cli"}\n')
    await writeFile(join(otherAppNm, "some-cli", "bin", "cli.mjs"), "export default 1\n")
    expect(
      await findSafeHomeToolRoBindRoot(join(otherAppNm, "some-cli", "bin", "cli.mjs"), fakeHome, fakeScro, fakeCheckout),
    ).toBe(otherAppNm)
    // Does not climb out of ~/Documents/mytool/node_modules into ~/Documents/mytool.
    const docsToolRoot = join(fakeHome, "Documents", "mytool")
    const docsToolNm = join(docsToolRoot, "node_modules", "cli", "bin")
    await mkdir(docsToolNm, { recursive: true })
    await writeFile(join(docsToolRoot, "package.json"), '{"name":"docs-secret"}\n')
    await writeFile(join(docsToolRoot, "node_modules", "cli", "package.json"), '{"name":"cli"}\n')
    await writeFile(join(docsToolNm, "cli.mjs"), "export default 1\n")
    expect(
      await findSafeHomeToolRoBindRoot(join(docsToolNm, "cli.mjs"), fakeHome, fakeScro, fakeCheckout),
    ).toBe(join(docsToolRoot, "node_modules", "cli"))

    const venvBinDir = join(fakeHome, ".local", "share", "uv", "tools", "mytool", "bin")
    await mkdir(venvBinDir, { recursive: true })
    await writeFile(join(fakeHome, ".local", "share", "uv", "tools", "mytool", "pyvenv.cfg"), "home = /usr/bin\n")
    await writeFile(join(venvBinDir, "mytool"), "#!/bin/sh\n")
    expect(
      await findSafeHomeToolRoBindRoot(join(venvBinDir, "mytool"), fakeHome, fakeScro, fakeCheckout),
    ).toBe(join(fakeHome, ".local", "share", "uv", "tools", "mytool"))

    const nvmBin = join(fakeHome, ".nvm", "versions", "node", "v22.0.0", "bin", "node")
    await mkdir(join(fakeHome, ".nvm", "versions", "node", "v22.0.0", "bin"), { recursive: true })
    await writeFile(nvmBin, "#!/bin/sh\n")
    expect(await findSafeHomeToolRoBindRoot(nvmBin, fakeHome, fakeScro, fakeCheckout)).toBe(
      join(fakeHome, ".nvm", "versions", "node", "v22.0.0"),
    )

    // Never binds realHome, broad home dirs (even with package.json/bun.lock), or forbidden dirs.
    await writeFile(join(fakeHome, "standalone"), "#!/bin/sh\n")
    expect(await findSafeHomeToolRoBindRoot(join(fakeHome, "standalone"), fakeHome, fakeScro, fakeCheckout)).toBeUndefined()
    await mkdir(join(fakeHome, "Downloads"), { recursive: true })
    await writeFile(join(fakeHome, "Downloads", "package.json"), '{"name":"dl"}\n')
    await writeFile(join(fakeHome, "Downloads", "tool.mjs"), "")
    expect(
      await findSafeHomeToolRoBindRoot(join(fakeHome, "Downloads", "tool.mjs"), fakeHome, fakeScro, fakeCheckout),
    ).toBeUndefined()
    await mkdir(join(fakeHome, "Documents"), { recursive: true })
    await writeFile(join(fakeHome, "Documents", "package.json"), '{"name":"docs"}\n')
    await writeFile(join(fakeHome, "Documents", "bun.lock"), "{}\n")
    await writeFile(join(fakeHome, "Documents", "tool.mjs"), "")
    expect(
      await findSafeHomeToolRoBindRoot(join(fakeHome, "Documents", "tool.mjs"), fakeHome, fakeScro, fakeCheckout),
    ).toBeUndefined()
    await mkdir(join(fakeHome, ".ssh"), { recursive: true })
    await writeFile(join(fakeHome, ".ssh", "helper.js"), "")
    expect(
      await findSafeHomeToolRoBindRoot(join(fakeHome, ".ssh", "helper.js"), fakeHome, fakeScro, fakeCheckout),
    ).toBeUndefined()

    // Real macOS whole-agent run with PATH=/usr/bin only, home-installed launcher + sibling,
    // skill discovery, and home-only `scro` lookup.
    const f = await setupForwarderFixture({ poolSize: 4 })
    const home = await realpath(await makeTempDir("scro-mac-whole-agent-home-"))
    const scroDir = join(home, ".config", "scro")
    await mkdir(scroDir, { recursive: true, mode: 0o700 })
    await writeFile(join(scroDir, "ca.pem"), f.cert.cert, { mode: 0o644 })
    await writeFile(
      join(scroDir, "env"),
      [
        `export HTTPS_PROXY=http://box1:${f.rootSecret}@localhost:${f.fw.port}`,
        'export SSL_CERT_FILE="$HOME/.config/scro/ca-bundle.pem"',
        'export NODE_EXTRA_CA_CERTS="$HOME/.config/scro/ca.pem"',
        "",
      ].join("\n"),
      { mode: 0o600 },
    )
    const repo = join(home, "repo")
    await mkdir(repo, { recursive: true })

    const resolveRealBun = async (): Promise<string> => {
      if (typeof Bun !== "undefined") return realpath(process.execPath)
      for (const candidate of [join(process.env["HOME"] ?? "", ".bun", "bin", "bun"), "/opt/homebrew/bin/bun", "/usr/local/bin/bun"]) {
        try {
          return await realpath(candidate)
        } catch {
          // try next
        }
      }
      return realpath((await execFileAsync("which", ["bun"])).stdout.trim())
    }
    const hostBunBin = await resolveRealBun()
    const localBunDir = join(home, ".bun", "bin")
    await mkdir(localBunDir, { recursive: true, mode: 0o755 })
    const localBunBin = join(localBunDir, "bun")
    await copyFile(hostBunBin, localBunBin, fsConstants.COPYFILE_FICLONE)
    await chmod(localBunBin, 0o755)
    const cliBin = join(import.meta.dirname, "..", "bin.ts")
    const selfLayer = Layer.succeed(
      SelfCommand,
      SelfCommand.of({ argv: [localBunBin, "--config=/dev/null", "--no-env-file", cliBin] }),
    )

    // PATH=/usr/bin only -> CLT git works cleanly and skill files exist inside sandbox $HOME.
    const cltOut = join(repo, "clt-out.json")
    const cltPy = [
      "import json, os, subprocess",
      "git_ver = subprocess.check_output(['git', '--version'], text=True).strip()",
      "agent_skill = os.path.exists(os.path.join(os.environ['HOME'], '.agents', 'skills', 'scro', 'SKILL.md'))",
      "claude_skill = os.path.exists(os.path.join(os.environ['HOME'], '.claude', 'skills', 'scro', 'SKILL.md'))",
      `open(${JSON.stringify(cltOut)}, 'w').write(json.dumps({'gitVer': git_ver, 'agentSkill': agent_skill, 'claudeSkill': claude_skill, 'pathEnv': os.environ.get('PATH', ''), 'sandboxTmp': os.environ.get('SCRO_SANDBOX_TEMP_DIR', '')}))`,
    ].join("\n")
    const cltRes = await Effect.runPromise(
      runWithEnvFile([`${DARWIN_CLT_BIN}/python3`, "-c", cltPy], undefined, "clt-git", {
        confinement: "whole-agent",
      }).pipe(
        Effect.provide(Layer.succeed(AgentMachine, { home, cwd: repo, etc: "/etc", env: { HOME: home, PATH: "/usr/bin" } })),
        Effect.provide(selfLayer),
        Effect.provide(TestConsole.layer),
      ),
    )
    expect(cltRes).toEqual({ _tag: "Exited", code: 0 })
    const cltReport = Schema.decodeUnknownSync(
      Schema.fromJsonString(
        Schema.Struct({
          gitVer: Schema.String,
          agentSkill: Schema.Boolean,
          claudeSkill: Schema.Boolean,
          pathEnv: Schema.String,
          sandboxTmp: Schema.String,
        }),
      ),
    )(await readFile(cltOut, "utf8"))
    expect(cltReport.gitVer).toContain("git version")
    expect(cltReport.pathEnv.split(":")).toContain(DARWIN_CLT_BIN)
    expect(cltReport.agentSkill).toBe(true)
    expect(cltReport.claudeSkill).toBe(true)
    expect(cltReport.sandboxTmp.startsWith("/private/tmp/scro-wa-")).toBe(true)

    // Home-installed global npm launcher importing BOTH a local sibling module AND a hoisted
    // sibling package (`../lib/node_modules/hoisted-dep`), plus nested npm-packaged `scro`
    // resolving its hoisted sibling platform package, and `confinement why` runtime-bind parity.
    const npmPrefix = join(home, ".npm-global")
    const npmBin = join(npmPrefix, "bin")
    const npmLib = join(npmPrefix, "lib")
    const npmModules = join(npmLib, "node_modules")
    const toolPkg = join(npmModules, "mycli")
    const hoistedDepPkg = join(npmModules, "hoisted-dep")
    const scroMainPkg = join(npmModules, "@scro", "cli")
    const scroPlatPkg = join(npmModules, "@scro", "cli-darwin")
    await mkdir(npmBin, { recursive: true })
    await mkdir(join(toolPkg, "bin"), { recursive: true })
    await mkdir(hoistedDepPkg, { recursive: true })
    await mkdir(join(scroMainPkg, "bin"), { recursive: true })
    await mkdir(scroPlatPkg, { recursive: true })
    await writeFile(join(toolPkg, "package.json"), JSON.stringify({ name: "mycli", type: "module" }))
    await writeFile(join(hoistedDepPkg, "package.json"), JSON.stringify({ name: "hoisted-dep", type: "module", main: "index.mjs" }))
    await writeFile(join(hoistedDepPkg, "index.mjs"), 'export const hoisted = "HOISTED_SIBLING_OK"\n')
    await writeFile(join(toolPkg, "bin", "sibling.mjs"), 'export const greeting = "SIBLING_LOADED_OK"\n')
    const launcherPath = join(toolPkg, "bin", "launcher.mjs")
    await writeFile(
      launcherPath,
      [
        "#!/usr/bin/env bun",
        'import { greeting } from "./sibling.mjs"',
        'import { hoisted } from "hoisted-dep"',
        'import { execFileSync } from "node:child_process"',
        'import { writeFileSync } from "node:fs"',
        `const out = ${JSON.stringify(join(repo, "home-cli-out.json"))}`,
        'const scroPath = execFileSync("/usr/bin/which", ["scro"], { encoding: "utf8" }).trim()',
        'const scroVer = execFileSync("scro", ["--version"], { encoding: "utf8" }).trim()',
        'const roBindsEnv = JSON.parse(process.env.SCRO_CONFINEMENT_RO_BINDS ?? "[]")',
        'writeFileSync(out, JSON.stringify({ greeting, hoisted, scroPath, scroVer, roBindsEnv }))',
      ].join("\n"),
      { mode: 0o755 },
    )
    const npmBinLauncher = join(npmBin, "mycli")
    await symlink("../lib/node_modules/mycli/bin/launcher.mjs", npmBinLauncher)

    await writeFile(join(scroMainPkg, "package.json"), JSON.stringify({ name: "@scro/cli", type: "module" }))
    await writeFile(join(scroPlatPkg, "package.json"), JSON.stringify({ name: "@scro/cli-darwin", type: "module", main: "index.mjs" }))
    await writeFile(join(scroPlatPkg, "index.mjs"), 'export const version = "NPM_SCRO_PLATFORM_OK"\n')
    await writeFile(
      join(scroMainPkg, "bin", "scro.mjs"),
      [
        "#!/usr/bin/env bun",
        'import { version } from "@scro/cli-darwin"',
        'if (process.argv[2] === "--version") { console.log(version); process.exit(0) }',
        'process.exit(1)',
      ].join("\n"),
      { mode: 0o755 },
    )
    const npmScroBin = join(npmBin, "scro")
    await symlink("../lib/node_modules/@scro/cli/bin/scro.mjs", npmScroBin)

    const collected = await collectWholeAgentExecAndBinds({
      selfArgv: [localBunBin, "--config=/dev/null", "--no-env-file", cliBin],
      command: ["mycli"],
      sanitizedPath: `${npmBin}:${localBunDir}:/usr/bin:/bin`,
      realHome: home,
      realScroDir: scroDir,
      checkoutRoot: repo,
    })
    expect(collected.dirRoBinds).toContain(npmLib)
    expect(collected.dirRoBinds).toContain(npmBin)
    expect(collected.dirRoBinds).toContain(localBunDir)

    const homeCliRes = await Effect.runPromise(
      runWithEnvFile(["mycli"], undefined, "home-cli", {
        confinement: "whole-agent",
      }).pipe(
        Effect.provide(
          Layer.succeed(AgentMachine, {
            home,
            cwd: repo,
            etc: "/etc",
            env: { HOME: home, PATH: `${npmBin}:${localBunDir}:/usr/bin:/bin` },
          }),
        ),
        Effect.provide(selfLayer),
        Effect.provide(TestConsole.layer),
      ),
    )
    expect(homeCliRes).toEqual({ _tag: "Exited", code: 0 })
    const homeCliReport = Schema.decodeUnknownSync(
      Schema.fromJsonString(
        Schema.Struct({
          greeting: Schema.String,
          hoisted: Schema.String,
          scroPath: Schema.String,
          scroVer: Schema.String,
          roBindsEnv: Schema.Array(Schema.String),
        }),
      ),
    )(await readFile(join(repo, "home-cli-out.json"), "utf8"))
    expect(homeCliReport.greeting).toBe("SIBLING_LOADED_OK")
    expect(homeCliReport.hoisted).toBe("HOISTED_SIBLING_OK")
    expect(homeCliReport.scroPath).toBe(npmScroBin)
    expect(homeCliReport.scroVer).toBe("NPM_SCRO_PLATFORM_OK")
    expect(homeCliReport.roBindsEnv).toContain(npmLib)

    // Interactive PTY Ctrl-C (SIGINT) terminates child inside macOS whole-agent Seatbelt.
    const ptyTmp = await realpath(await makeTempDir("scro-mac-pty-"))
    const ptyProfile = await buildSeatbeltProfile({
      home,
      cwd: repo,
      lease: { port: f.poolStart, pool_start: f.poolStart, pool_end: f.poolEnd, management_port: f.fw.port },
      profile: "whole-agent",
      sandboxTempDir: ptyTmp,
    })
    const ptyDriver = [
      "import os, pty, select, signal, sys, time",
      `argv = [${JSON.stringify(SEATBELT_BINARY)}, "-p", ${JSON.stringify(ptyProfile)}, "--", ${JSON.stringify(`${DARWIN_CLT_BIN}/python3`)}, "-c", "import signal, sys, time; signal.signal(signal.SIGINT, lambda *_: (print('GOT_SIGINT', flush=True), sys.exit(130))); print('READY', flush=True); time.sleep(30)"]`,
      "pid, fd = pty.fork()",
      "if pid == 0:",
      `    os.chdir(${JSON.stringify(repo)})`,
      "    os.execv(argv[0], argv)",
      "buf = b''",
      "sent = False",
      "deadline = time.time() + 10",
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
      "        wpid, status = os.waitpid(pid, 0)",
      "    except ChildProcessError:",
      "        pass",
      "code = os.waitstatus_to_exitcode(status) if hasattr(os, 'waitstatus_to_exitcode') else (status >> 8)",
      "print(f'CODE={code}')",
      "print(buf.decode('utf-8', 'replace'))",
    ].join("\n")
    const { stdout: ptyOut } = await execFileAsync("/usr/bin/python3", ["-c", ptyDriver])
    expect(ptyOut).toContain("GOT_SIGINT")
    expect(ptyOut).toContain("CODE=130")
  }, 45_000)
})
