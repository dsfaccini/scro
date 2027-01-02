import { execFile } from "node:child_process"
import { chmod, mkdir, mkdtemp, realpath, rm, symlink, writeFile } from "node:fs/promises"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { promisify } from "node:util"
import { afterEach, describe, expect, it } from "vitest"
import { buildBwrapArgs } from "./bwrap"
import {
  buildConfinementPolicy,
  evaluatePolicyHost,
  evaluatePolicyPath,
} from "./policy"
import { buildSeatbeltProfile } from "./seatbelt"

const execFileAsync = promisify(execFile)
const tempDirs: Array<string> = []

const makeTempDir = async (prefix: string): Promise<string> => {
  const dir = await mkdtemp(join(tmpdir(), prefix))
  await chmod(dir, 0o700)
  tempDirs.push(dir)
  return dir
}

afterEach(async () => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop()
    if (dir !== undefined) await rm(dir, { recursive: true, force: true })
  }
})

describe("scro's SSH setup in a sandbox", () => {
  const machine = async () => {
    const home = await realpath(await makeTempDir("scro-policy-ssh-"))
    const scroDir = join(home, ".config", "scro")
    const repo = join(home, "repo")
    await mkdir(join(scroDir, "ssh"), { recursive: true, mode: 0o700 })
    await mkdir(repo)
    await mkdir(join(home, ".ssh"), { mode: 0o700 })
    await writeFile(join(scroDir, "ca.pem"), "ca\n")
    await writeFile(join(scroDir, "ssh_config"), "# scro\n")
    return { home, scroDir, repo }
  }

  it("keeps its config readable under the command profile, and the machine's SSH agent out of reach", async () => {
    const { home, scroDir, repo } = await machine()
    const lease = { port: 49_101, pool_start: 49_100, pool_end: 49_103, management_port: 49_050 }
    const config = join(scroDir, "ssh_config")
    for (const backend of ["darwin-seatbelt", "linux-bwrap"] as const) {
      const policy = await buildConfinementPolicy({ home, cwd: repo, backend, ...(backend === "darwin-seatbelt" ? { lease } : {}) })
      expect(await evaluatePolicyPath(policy, config, "read")).toMatchObject({ allowed: true, category: "ssh-config" })
      expect(await evaluatePolicyPath(policy, config, "write")).toMatchObject({ allowed: false, category: "ssh-config" })
      expect(await evaluatePolicyPath(policy, join(scroDir, "ssh", "agent.sock"), "read")).toMatchObject({ allowed: false, category: "scro-secrets" })
    }
    const profile = await buildSeatbeltProfile({ home, cwd: repo, lease })
    expect(profile).toContain(`(allow file-read* (literal "${config}"))`)
    expect(profile).toContain(`(deny network-outbound (remote unix-socket (subpath "${scroDir}/ssh")))`)
    const args = await buildBwrapArgs({ home, cwd: repo, command: ["/bin/true"] })
    expect(args.join(" ")).toContain(`--ro-bind ${config} ${config}`)
  })

  it("mounts the session's own config in a Linux whole-agent HOME, and takes it from the bridge folder alone", async () => {
    const { home, repo } = await machine()
    const bridge = await realpath(await makeTempDir("scro-policy-ssh-bridge-"))
    const sshConfigFile = join(bridge, "ssh_config")
    await writeFile(sshConfigFile, "# session\n")
    const seen = join(home, ".ssh", "config")
    const input = { home, cwd: repo, backend: "linux-bwrap", profile: "whole-agent" } as const
    const policy = await buildConfinementPolicy({ ...input, sessionSsh: true })
    expect(await evaluatePolicyPath(policy, seen, "read")).toMatchObject({ allowed: true, category: "ssh-config" })
    expect(await evaluatePolicyPath(policy, seen, "write")).toMatchObject({ allowed: false, category: "ssh-config" })
    expect(await evaluatePolicyPath(policy, join(home, ".ssh", "id_ed25519"), "read")).toMatchObject({ allowed: false })
    expect(await evaluatePolicyPath(await buildConfinementPolicy(input), seen, "read")).toMatchObject({ allowed: false })

    const bwrap = { home, cwd: repo, command: ["/bin/true"], profile: "whole-agent", bridgeSocketDir: bridge } as const
    const args = (await buildBwrapArgs({ ...bwrap, sshConfigFile })).join(" ")
    expect(args.indexOf(`--ro-bind ${sshConfigFile} ${seen}`)).toBeGreaterThan(args.indexOf(`--tmpfs ${home}`))
    await expect(buildBwrapArgs({ ...bwrap, sshConfigFile: join(home, ".ssh", "config") })).rejects.toThrow(/outside the bridge/)
  })
})

describe("ConfinementPolicy IR and shared evaluators", () => {
  it("evaluates Darwin paths and loopback ports in parity with buildSeatbeltProfile", async () => {
    const home = await makeTempDir("scro-policy-mac-home-")
    const tokensDir = await makeTempDir("scro-policy-mac-tokens-")
    const repo = join(home, "repo")
    const scroDir = join(home, ".config", "scro")
    const certsHashDir = join(scroDir, "certs.abcdef12")
    await mkdir(certsHashDir, { recursive: true, mode: 0o700 })
    await writeFile(join(certsHashDir, "12345678.0"), "cert\n")
    await symlink("certs.abcdef12", join(scroDir, "certs"))
    await writeFile(join(scroDir, "ca.pem"), "ca\n")
    await writeFile(join(scroDir, "ca-bundle.pem"), "bundle\n")
    await writeFile(join(scroDir, "env"), "export HTTPS_PROXY=http://a:scrofw_root@localhost:49050\n", { mode: 0o600 })
    await writeFile(join(scroDir, "env.other"), "export HTTPS_PROXY=http://b:scrofw_other@localhost:49060\n", { mode: 0o600 })
    await symlink(join(scroDir, "env"), join(home, "env-link"))

    await mkdir(join(repo, ".git", "hooks"), { recursive: true })
    await writeFile(join(repo, ".git", "config"), "[core]\n")
    await writeFile(join(home, ".zshrc"), "# z\n")
    await mkdir(join(home, ".ssh"), { recursive: true, mode: 0o700 })

    const lease = { port: 49_101, pool_start: 49_100, pool_end: 49_103, management_port: 49_050 }
    const policy = await buildConfinementPolicy({
      home,
      cwd: repo,
      backend: "darwin-seatbelt",
      lease,
      tokensDir,
    })

    const profile = await buildSeatbeltProfile({ home, cwd: repo, lease, tokensDir })
    const realScroDir = await realpath(scroDir)
    const realTokensDir = await realpath(tokensDir)
    const realHooksDir = await realpath(join(repo, ".git", "hooks"))
    const realGitConfig = await realpath(join(repo, ".git", "config"))
    const realCa = await realpath(join(scroDir, "ca.pem"))

    // Parity with generated SBPL (including explicit write-deny on scro-ca)
    expect(profile).toContain(`(deny file-read* file-write* (subpath "${realScroDir}"))`)
    expect(profile).toContain(`(allow file-read* (literal "${realCa}"))`)
    expect(profile).toContain(`(deny file-write* (literal "${realCa}"))`)
    expect(profile).toContain(`(deny file-read* file-write* (subpath "${realTokensDir}"))`)
    expect(profile).toContain(`(deny file-write* (subpath "${realHooksDir}"))`)
    expect(profile).toContain(`(deny file-write* (literal "${realGitConfig}"))`)
    expect(profile).toContain('(deny network-outbound (remote ip "localhost:49050"))')
    expect(profile).toContain('(deny network-outbound (remote ip "localhost:49060"))')
    expect(profile).toContain('(deny network-outbound (remote ip "localhost:49100"))')
    expect(profile).not.toContain('(deny network-outbound (remote ip "localhost:49101"))')

    // tokens-store is denied unconditionally even when absent
    const absentTokensDir = join(home, "absent-tokens")
    const absentTokensProfile = await buildSeatbeltProfile({
      home,
      cwd: repo,
      lease,
      tokensDir: absentTokensDir,
    })
    expect(absentTokensProfile).toContain(`(deny file-read* file-write* (subpath "${absentTokensDir}"))`)

    // Darwin writableRoots never includes realHome or / when running from $HOME
    const homePolicy = await buildConfinementPolicy({
      home,
      cwd: home,
      backend: "darwin-seatbelt",
      lease,
      tokensDir,
    })
    const realHome = await realpath(home)
    expect(homePolicy.writableRoots).not.toContain(realHome)
    expect(homePolicy.writableRoots).not.toContain("/")

    // Secrets vs public CA exceptions
    expect(await evaluatePolicyPath(policy, "~/.config/scro/env", "read")).toMatchObject({
      allowed: false,
      category: "scro-secrets",
      backend: "darwin-seatbelt",
      network_boundary: "per-port-seatbelt",
    })
    expect(await evaluatePolicyPath(policy, join(home, "env-link"), "read")).toMatchObject({
      allowed: false,
      category: "scro-secrets",
    })
    expect(await evaluatePolicyPath(policy, "~/.config/scro/ca.pem", "read")).toMatchObject({
      allowed: true,
      category: "scro-ca",
    })
    expect(await evaluatePolicyPath(policy, "~/.config/scro/ca.pem", "write")).toMatchObject({
      allowed: false,
      category: "scro-ca",
    })
    expect(await evaluatePolicyPath(policy, "~/.config/scro/ca-bundle.pem", "read")).toMatchObject({
      allowed: true,
      category: "scro-ca",
    })
    expect(await evaluatePolicyPath(policy, "~/.config/scro/certs/12345678.0", "read")).toMatchObject({
      allowed: true,
      category: "scro-ca",
    })

    // Tokens store
    expect(await evaluatePolicyPath(policy, join(tokensDir, "box1.json"), "read")).toMatchObject({
      allowed: false,
      category: "tokens-store",
    })

    // Git config & hooks (existing and absent)
    expect(await evaluatePolicyPath(policy, join(repo, ".git", "config"), "write")).toMatchObject({
      allowed: false,
      category: "git-config",
    })
    expect(await evaluatePolicyPath(policy, join(repo, ".git", "config.worktree"), "write")).toMatchObject({
      allowed: false,
      category: "git-config",
    })
    expect(await evaluatePolicyPath(policy, join(repo, ".git", "hooks", "pre-commit"), "write")).toMatchObject({
      allowed: false,
      category: "git-hooks",
    })

    // Persistence dotfiles & dirs (existing and absent)
    expect(await evaluatePolicyPath(policy, "~/.zshrc", "write")).toMatchObject({
      allowed: false,
      category: "persistence-dotfile",
    })
    expect(await evaluatePolicyPath(policy, "~/.zshenv", "write")).toMatchObject({
      allowed: false,
      category: "persistence-dotfile",
    })
    expect(await evaluatePolicyPath(policy, "~/.ssh/authorized_keys", "write")).toMatchObject({
      allowed: false,
      category: "persistence-dir",
    })
    expect(await evaluatePolicyPath(policy, "~/Library/LaunchAgents/com.test.plist", "write")).toMatchObject({
      allowed: false,
      category: "persistence-dir",
    })

    // Workspace write allowed
    expect(await evaluatePolicyPath(policy, join(repo, "src", "index.ts"), "write")).toMatchObject({
      allowed: true,
    })

    // Network evaluation (including non-canonical IPv6 loopback and *.localhost)
    expect(evaluatePolicyHost(policy, "localhost:49050")).toMatchObject({
      allowed: false,
      category: "management-port",
      network_boundary: "per-port-seatbelt",
    })
    expect(evaluatePolicyHost(policy, "sub.localhost:49050")).toMatchObject({
      allowed: false,
      category: "management-port",
    })
    expect(evaluatePolicyHost(policy, "[::1]:49050")).toMatchObject({
      allowed: false,
      category: "management-port",
    })
    expect(evaluatePolicyHost(policy, "[0:0:0:0:0:0:0:1]:49050")).toMatchObject({
      allowed: false,
      category: "management-port",
    })
    expect(evaluatePolicyHost(policy, "[::ffff:127.0.0.1]:49050")).toMatchObject({
      allowed: false,
      category: "management-port",
    })
    expect(evaluatePolicyHost(policy, "http://127.0.0.1:49100/health")).toMatchObject({
      allowed: false,
      category: "lease-pool-port",
    })
    expect(evaluatePolicyHost(policy, "localhost:49060")).toMatchObject({
      allowed: false,
      category: "other-forwarder-port",
    })
    expect(evaluatePolicyHost(policy, "localhost:49101")).toMatchObject({
      allowed: true,
      category: "leased-endpoint",
    })
    expect(evaluatePolicyHost(policy, "127.0.0.1:3000")).toMatchObject({
      allowed: true,
      category: "loopback-port",
    })
    expect(evaluatePolicyHost(policy, "https://api.github.com")).toMatchObject({
      allowed: true,
      category: "external-host",
    })
    expect(evaluatePolicyHost(policy, "http://bad:99999")).toMatchObject({
      allowed: false,
    })

    // scro-ca symlink pointing outside realScroDir gets explicit deny file-write*
    const outsideCa = join(home, "outside-ca.pem")
    await writeFile(outsideCa, "outside-ca\n")
    await rm(join(scroDir, "ca.pem"))
    await symlink(outsideCa, join(scroDir, "ca.pem"))
    const symlinkCaPolicy = await buildConfinementPolicy({
      home,
      cwd: repo,
      backend: "darwin-seatbelt",
      lease,
      tokensDir,
    })
    const symlinkCaProfile = await buildSeatbeltProfile({
      home,
      cwd: repo,
      lease,
      tokensDir,
      policy: symlinkCaPolicy,
    })
    const realOutsideCa = await realpath(outsideCa)
    expect(symlinkCaProfile).toContain(`(allow file-read* (literal "${realOutsideCa}"))`)
    expect(symlinkCaProfile).toContain(`(deny file-write* (literal "${realOutsideCa}"))`)
    expect(await evaluatePolicyPath(symlinkCaPolicy, "~/.config/scro/ca.pem", "write")).toMatchObject({
      allowed: false,
      category: "scro-ca",
    })
  })

  it("evaluates Linux bwrap paths, linked worktrees, absent /tmp hooksPath, systemd persistence, and shared-loopback network truthfully", async () => {
    const home = await makeTempDir("scro-policy-linux-home-")
    const scroDir = join(home, ".config", "scro")
    await mkdir(scroDir, { recursive: true, mode: 0o700 })
    await writeFile(join(scroDir, "ca.pem"), "ca\n")
    await writeFile(join(scroDir, "env"), "secret\n", { mode: 0o600 })
    await mkdir(join(home, ".config", "systemd", "user"), { recursive: true })
    await writeFile(join(home, ".bashrc"), "# rc\n")

    const mainRepo = join(home, "main-repo")
    const wtRepo = join(home, "linked-wt")
    await mkdir(mainRepo, { recursive: true })
    await execFileAsync("git", ["init", "-q", mainRepo])
    await execFileAsync("git", ["-C", mainRepo, "config", "user.name", "Test"])
    await execFileAsync("git", ["-C", mainRepo, "config", "user.email", "test@example.invalid"])
    await writeFile(join(mainRepo, "a.txt"), "hello\n")
    await execFileAsync("git", ["-C", mainRepo, "add", "a.txt"])
    await execFileAsync("git", ["-C", mainRepo, "commit", "-qm", "init"])
    await execFileAsync("git", ["-C", mainRepo, "worktree", "add", "-q", "-b", "wt", wtRepo])

    const policy = await buildConfinementPolicy({
      home,
      cwd: wtRepo,
      backend: "linux-bwrap",
      managementPort: 49_050,
    })
    const args = await buildBwrapArgs({ home, cwd: wtRepo, command: ["/usr/bin/true"] })
    expect(args).toContain(await realpath(wtRepo))
    expect(args).toContain(await realpath(join(mainRepo, ".git")))

    // absent hooksPath under /tmp (outside workspace roots and temp HOME) gets masked read-only in bwrap
    const extHooksParent = await mkdtemp("/tmp/scro-bwrap-exthooks-")
    tempDirs.push(extHooksParent)
    const absentExtHooks = join(extHooksParent, "nested", "hooks")
    await execFileAsync("git", ["-C", mainRepo, "config", "core.hooksPath", absentExtHooks])
    const extPolicy = await buildConfinementPolicy({
      home,
      cwd: wtRepo,
      backend: "linux-bwrap",
      realpathFn: async (p) => p,
    })
    const extArgs = await buildBwrapArgs({
      home,
      cwd: wtRepo,
      command: ["/usr/bin/true"],
      policy: extPolicy,
    })
    const tmpfsIdx = extArgs.findIndex((x, i) => x === "--tmpfs" && extArgs[i + 1] === absentExtHooks)
    const remountIdx = extArgs.findIndex((x, i) => x === "--remount-ro" && extArgs[i + 1] === absentExtHooks)
    expect(tmpfsIdx).toBeGreaterThan(-1)
    expect(remountIdx).toBe(tmpfsIdx + 2)

    // Workspace & linked commonGitDir writable
    expect(await evaluatePolicyPath(policy, join(wtRepo, "new.ts"), "write")).toMatchObject({
      allowed: true,
      category: "workspace",
    })
    expect(await evaluatePolicyPath(policy, join(mainRepo, ".git", "HEAD"), "write")).toMatchObject({
      allowed: true,
      category: "workspace",
    })

    // Git config & hooks write-denied
    expect(await evaluatePolicyPath(policy, join(mainRepo, ".git", "config"), "write")).toMatchObject({
      allowed: false,
      category: "git-config",
    })
    expect(await evaluatePolicyPath(policy, join(mainRepo, ".git", "hooks", "pre-commit"), "write")).toMatchObject({
      allowed: false,
      category: "git-hooks",
    })

    // Read-only system root & home
    expect(await evaluatePolicyPath(policy, "/etc/hosts", "read")).toMatchObject({
      allowed: true,
      category: "system-ro",
    })
    expect(await evaluatePolicyPath(policy, "/etc/hosts", "write")).toMatchObject({
      allowed: false,
      category: "system-ro",
    })
    expect(await evaluatePolicyPath(policy, join(home, "outside.txt"), "write")).toMatchObject({
      allowed: false,
    })

    // Persistence dotfile & systemd dir write-denied
    expect(await evaluatePolicyPath(policy, join(home, ".bashrc"), "write")).toMatchObject({
      allowed: false,
      category: "persistence-dotfile",
    })
    expect(await evaluatePolicyPath(policy, join(home, ".config", "systemd", "user", "a.service"), "write")).toMatchObject({
      allowed: false,
      category: "persistence-dir",
    })

    // Secrets hidden vs ca.pem readable read-only
    expect(await evaluatePolicyPath(policy, join(scroDir, "env"), "read")).toMatchObject({
      allowed: false,
      category: "scro-secrets",
    })
    expect(await evaluatePolicyPath(policy, join(scroDir, "ca.pem"), "read")).toMatchObject({
      allowed: true,
      category: "scro-ca",
    })
    expect(await evaluatePolicyPath(policy, join(scroDir, "ca.pem"), "write")).toMatchObject({
      allowed: false,
      category: "scro-ca",
    })

    // Shared loopback is reported truthfully (no per-port firewall)
    expect(evaluatePolicyHost(policy, "localhost:49050")).toMatchObject({
      allowed: true,
      network_boundary: "shared-loopback",
      category: "loopback-port",
    })
  })
})
