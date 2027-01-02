import { execFile } from "node:child_process"
import { mkdir, mkdtemp, realpath, rm, symlink, writeFile } from "node:fs/promises"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { promisify } from "node:util"
import { afterEach, describe, expect, it } from "vitest"
import { buildConfinementPolicy } from "./policy"
import {
  assertSafeSbplPath,
  buildSeatbeltArgs,
  buildSeatbeltProfile,
  discoverOtherForwarderPorts,
  escapeSbplString,
  renderSeatbeltProfile,
  renderWholeAgentSeatbeltProfile,
} from "./seatbelt"

const execFileAsync = promisify(execFile)

const tempDirs: Array<string> = []

const makeTempDir = async (prefix: string): Promise<string> => {
  const dir = await mkdtemp(join(tmpdir(), prefix))
  tempDirs.push(dir)
  return dir
}

afterEach(async () => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop()
    if (dir !== undefined) await rm(dir, { recursive: true, force: true })
  }
})

describe("seatbelt SBPL generator", () => {
  it("rejects control characters and escapes backslashes and double quotes", () => {
    expect(() => assertSafeSbplPath("/tmp/bad\nline")).toThrow(/control characters/)
    expect(() => assertSafeSbplPath("/tmp/bad\rline")).toThrow(/control characters/)
    expect(() => assertSafeSbplPath("/tmp/bad\0null")).toThrow(/control characters/)
    expect(() => assertSafeSbplPath("/tmp/bad\x1fctl")).toThrow(/control characters/)
    expect(escapeSbplString('/tmp/a"b\\c')).toBe('/tmp/a\\"b\\\\c')
  })

  it("denies management port, sibling pool ports, and extra forwarder ports while leaving leased port open", async () => {
    const home = await makeTempDir("scro-sbpl-home-")
    const repo = join(home, "repo")
    const scroDir = join(home, ".config", "scro")
    const certsHashDir = join(scroDir, "certs.abcdef12")
    const hooksDir = join(repo, ".git", "hooks")
    await mkdir(certsHashDir, { recursive: true, mode: 0o700 })
    await writeFile(join(certsHashDir, "12345678.0"), "fake-cert\n")
    await mkdir(hooksDir, { recursive: true })
    await writeFile(join(scroDir, "ca.pem"), "fake-ca\n")
    await writeFile(join(scroDir, "ca-bundle.pem"), "fake-bundle\n")
    await symlink("certs.abcdef12", join(scroDir, "certs"))
    await writeFile(join(scroDir, "env"), "export HTTPS_PROXY=http://a:scrofw_root@localhost:49050\n")
    await writeFile(join(scroDir, "env.other"), "export HTTPS_PROXY=http://b:scrofw_other@localhost:49060\n")
    await writeFile(join(home, ".zshrc"), "# zshrc\n")
    await mkdir(join(home, ".ssh"), { recursive: true, mode: 0o700 })

    const ports = await discoverOtherForwarderPorts(home)
    expect(ports).toEqual([49_050, 49_060])

    const tokensDir = await makeTempDir("scro-sbpl-tokens-")
    const profile = await buildSeatbeltProfile({
      home,
      cwd: repo,
      lease: { port: 49_101, pool_start: 49_100, pool_end: 49_103, management_port: 49_050 },
      tokensDir,
    })

    expect(profile).toContain("(version 1)")
    expect(profile).toContain("(allow default)")
    expect(profile).toContain('(deny network-outbound (remote ip "localhost:49050"))')
    expect(profile).toContain('(deny network-outbound (remote ip "localhost:49060"))')
    expect(profile).toContain('(deny network-outbound (remote ip "localhost:49100"))')
    expect(profile).toContain('(deny network-outbound (remote ip "localhost:49102"))')
    expect(profile).toContain('(deny network-outbound (remote ip "localhost:49103"))')
    expect(profile).not.toContain('(deny network-outbound (remote ip "localhost:49101"))')

    const realScroDir = await realpath(scroDir)
    const realHome = await realpath(home)
    const realCa = await realpath(join(scroDir, "ca.pem"))
    const realBundle = await realpath(join(scroDir, "ca-bundle.pem"))
    const realCerts = await realpath(certsHashDir)
    const realHooks = await realpath(hooksDir)
    const realTokens = await realpath(tokensDir)
    const realZshrc = await realpath(join(home, ".zshrc"))

    expect(profile.indexOf(`(deny file-read* file-write* (subpath "${realScroDir}"))`)).toBeLessThan(
      profile.indexOf(`(allow file-read* (literal "${realCa}"))`),
    )
    expect(profile).toContain(`(allow file-read-metadata (literal "${realScroDir}"))`)
    expect(profile).toContain(`(allow file-read* (literal "${realBundle}"))`)
    expect(profile).toContain(`(allow file-read* (literal "${join(realScroDir, "certs")}"))`)
    expect(profile).toContain(`(allow file-read* (subpath "${realCerts}"))`)
    expect(profile).toContain(`(deny file-read* file-write* (subpath "${realTokens}"))`)
    expect(profile).toContain(`(deny file-write* (literal "${realZshrc}"))`)
    expect(profile).toContain(`(deny file-write* (literal "${join(realHome, ".zshenv")}"))`)
    expect(profile).toContain(`(deny file-write* (subpath "${join(realHome, "Library", "LaunchAgents")}"))`)
    expect(profile).toContain(`(deny file-write* (subpath "${realHooks}"))`)
    const realGitConfig = await realpath(join(repo, ".git"))
    const realRepo = await realpath(repo)
    expect(profile).toContain(`(deny file-write* (literal "${join(realGitConfig, "config")}"))`)
    expect(profile).toContain(`(deny file-write* (literal "${join(realGitConfig, "config.worktree")}"))`)
    expect(profile).toContain(`(deny file-write-unlink (literal "${realGitConfig}"))`)
    expect(profile).not.toContain(`(deny file-write-unlink (literal "${realRepo}"))`)

    const args = buildSeatbeltArgs(profile, ["/usr/bin/true"])
    expect(args).toEqual(["-p", profile, "--", "/usr/bin/true"])
  })

  it("denies default hooks subpath and git config even when hooks directory does not exist yet", async () => {
    const home = await makeTempDir("scro-sbpl-nohooks-")
    const repo = join(home, "repo")
    await mkdir(join(repo, ".git"), { recursive: true })
    await writeFile(join(repo, ".git", "config"), "[core]\n")
    await mkdir(join(home, ".config", "scro"), { recursive: true })

    const profile = await buildSeatbeltProfile({
      home,
      cwd: repo,
      lease: { port: 49_100, pool_start: 49_100, pool_end: 49_100, management_port: 49_050 },
    })
    const realGitDir = await realpath(join(repo, ".git"))
    const realRepo = await realpath(repo)
    expect(profile).toContain(`(deny file-write* (subpath "${join(realGitDir, "hooks")}"))`)
    expect(profile).toContain(`(deny file-write* (literal "${join(realGitDir, "config")}"))`)
    expect(profile).toContain(`(deny file-write-unlink (literal "${realGitDir}"))`)
    expect(profile).not.toContain(`(deny file-write-unlink (literal "${realRepo}"))`)
  })

  it("matches whole-agent file-write-unlink ancestor protection for .git, custom hooksPath, and linked worktrees", async () => {
    const home = await makeTempDir("scro-sbpl-unlink-")
    const scroDir = join(home, ".config", "scro")
    await mkdir(scroDir, { recursive: true })
    const repo = join(home, "repo")
    const nestedHooks = join(repo, "tools", "sub", "hooks")
    await mkdir(join(repo, ".git"), { recursive: true })
    await mkdir(nestedHooks, { recursive: true })
    await writeFile(join(repo, ".git", "config"), "[core]\n\thooksPath = tools/sub/hooks\n")

    const realHome = await realpath(home)
    const realRepo = await realpath(repo)
    const realGitDir = await realpath(join(repo, ".git"))
    const realTools = await realpath(join(repo, "tools"))
    const realToolsSub = await realpath(join(repo, "tools", "sub"))
    const sandboxTempDir = await makeTempDir("scro-sbpl-tmp-")
    const realSandboxTemp = await realpath(sandboxTempDir)
    const lease = { port: 49_100, pool_start: 49_100, pool_end: 49_100, management_port: 49_050 }

    const cmdPolicy = await buildConfinementPolicy({
      home: realHome,
      cwd: realRepo,
      backend: "darwin-seatbelt",
      profile: "command",
      lease,
    })
    const wholePolicy = await buildConfinementPolicy({
      home: realHome,
      cwd: realRepo,
      backend: "darwin-seatbelt",
      profile: "whole-agent",
      lease,
      sandboxTempDir: realSandboxTemp,
    })
    const extractUnlinks = (sbpl: string) =>
      sbpl.split("\n").filter((line) => line.startsWith("(deny file-write-unlink "))

    const cmdSbpl = renderSeatbeltProfile(cmdPolicy)
    const wholeSbpl = renderWholeAgentSeatbeltProfile(wholePolicy)
    expect(extractUnlinks(cmdSbpl)).toEqual([
      `(deny file-write-unlink (literal "${realGitDir}"))`,
      `(deny file-write-unlink (literal "${realTools}"))`,
      `(deny file-write-unlink (literal "${realToolsSub}"))`,
    ])
    expect(extractUnlinks(cmdSbpl)).toEqual(extractUnlinks(wholeSbpl))

    // Linked worktree: protects worktrees/ and worktrees/<name> without locking wtRepo itself.
    const mainRepo = join(home, "wt-main")
    const wtRepo = join(home, "wt-linked")
    await mkdir(mainRepo, { recursive: true })
    await execFileAsync("git", ["init", "-q", mainRepo])
    await execFileAsync("git", ["-C", mainRepo, "config", "user.name", "Test"])
    await execFileAsync("git", ["-C", mainRepo, "config", "user.email", "test@example.invalid"])
    await writeFile(join(mainRepo, "a.txt"), "hello\n")
    await execFileAsync("git", ["-C", mainRepo, "add", "a.txt"])
    await execFileAsync("git", ["-C", mainRepo, "commit", "-qm", "init"])
    await execFileAsync("git", ["-C", mainRepo, "worktree", "add", "-q", "-b", "wt", wtRepo])

    const realWt = await realpath(wtRepo)
    const realWorktrees = await realpath(join(mainRepo, ".git", "worktrees"))
    const realWtGitDir = await realpath(join(mainRepo, ".git", "worktrees", "wt-linked"))
    const wtSbpl = await buildSeatbeltProfile({
      home: realHome,
      cwd: realWt,
      lease,
    })
    expect(wtSbpl).toContain(`(deny file-write-unlink (literal "${realWorktrees}"))`)
    expect(wtSbpl).toContain(`(deny file-write-unlink (literal "${realWtGitDir}"))`)
    expect(wtSbpl).not.toContain(`(deny file-write-unlink (literal "${realWt}"))`)
  })

  it("escapes quotes in canonicalized repo hook paths", async () => {
    const home = await makeTempDir("scro-sbpl-quote-")
    const tricky = join(home, 'repo"name')
    const hooksDir = join(tricky, ".git", "hooks")
    await mkdir(hooksDir, { recursive: true })
    await mkdir(join(home, ".config", "scro"), { recursive: true })

    const profile = await buildSeatbeltProfile({
      home,
      cwd: tricky,
      lease: { port: 49_100, pool_start: 49_100, pool_end: 49_100, management_port: 49_050 },
    })
    expect(profile).toContain('repo\\"name/.git/hooks')
    expect(profile).toContain('(deny file-write-unlink (literal "')
    expect(profile).toContain('repo\\"name/.git"))')
  })
})
