import { execFile } from "node:child_process"
import { mkdir, mkdtemp, realpath, rm, symlink, writeFile } from "node:fs/promises"
import { tmpdir } from "node:os"
import { dirname, join } from "node:path"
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
  SEATBELT_BINARY,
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
    expect(profile).toContain(`(deny file-write-unlink (literal "${realRepo}"))`)
    expect(profile).toContain(`(deny file-write-unlink (literal "${realHome}"))`)
    expect(profile).toContain(`(deny file-write-unlink (literal "${join(realHome, ".config")}"))`)
    expect(profile).not.toContain('(deny file-write-unlink (literal "/"))')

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
    const realHome = await realpath(home)
    expect(profile).toContain(`(deny file-write* (subpath "${join(realGitDir, "hooks")}"))`)
    expect(profile).toContain(`(deny file-write* (literal "${join(realGitDir, "config")}"))`)
    expect(profile).toContain(`(deny file-write-unlink (literal "${realGitDir}"))`)
    expect(profile).toContain(`(deny file-write-unlink (literal "${realRepo}"))`)
    expect(profile).toContain(`(deny file-write-unlink (literal "${realHome}"))`)
    expect(profile).not.toContain('(deny file-write-unlink (literal "/"))')
  })

  it("protects full ancestors in command mode and external linked-worktree git dirs in both modes", async () => {
    const home = await makeTempDir("scro-sbpl-unlink-")
    const scroDir = join(home, ".config", "scro")
    await mkdir(scroDir, { recursive: true })
    const repo = join(home, "repo")
    const nestedHooks = join(repo, "tools", "sub", "hooks")
    const sharedHooks = join(home, "shared", "hooks")
    await mkdir(join(repo, ".git"), { recursive: true })
    await mkdir(nestedHooks, { recursive: true })
    await mkdir(sharedHooks, { recursive: true })
    await writeFile(join(repo, ".git", "config"), "[core]\n\thooksPath = tools/sub/hooks\n")

    const realHome = await realpath(home)
    const realRepo = await realpath(repo)
    const realGitDir = await realpath(join(repo, ".git"))
    const realTools = await realpath(join(repo, "tools"))
    const realToolsSub = await realpath(join(repo, "tools", "sub"))
    const realShared = await realpath(join(home, "shared"))
    const sandboxTempDir = await makeTempDir("scro-sbpl-tmp-")
    const realSandboxTemp = await realpath(sandboxTempDir)
    const tokensDir = await makeTempDir("scro-sbpl-tokens-")
    const realTokens = await realpath(tokensDir)
    const lease = { port: 49_100, pool_start: 49_100, pool_end: 49_100, management_port: 49_050 }

    const cmdPolicy = await buildConfinementPolicy({
      home: realHome,
      cwd: realRepo,
      backend: "darwin-seatbelt",
      profile: "command",
      lease,
      tokensDir: realTokens,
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

    const cmdUnlinks = extractUnlinks(renderSeatbeltProfile(cmdPolicy))
    const wholeUnlinks = extractUnlinks(renderWholeAgentSeatbeltProfile(wholePolicy))
    expect(wholeUnlinks).toEqual([
      `(deny file-write-unlink (literal "${realGitDir}"))`,
      `(deny file-write-unlink (literal "${realTools}"))`,
      `(deny file-write-unlink (literal "${realToolsSub}"))`,
    ])
    for (const required of [
      realGitDir,
      realTools,
      realToolsSub,
      realRepo,
      realHome,
      join(realHome, ".config"),
      dirname(realTokens),
    ]) {
      expect(cmdUnlinks).toContain(`(deny file-write-unlink (literal "${required}"))`)
    }
    expect(cmdUnlinks).not.toContain('(deny file-write-unlink (literal "/"))')

    // External hooksPath outside checkoutRoot (../shared/hooks): command mode protects shared/ too.
    await writeFile(join(repo, ".git", "config"), "[core]\n\thooksPath = ../shared/hooks\n")
    const extHooksSbpl = await buildSeatbeltProfile({ home: realHome, cwd: realRepo, lease })
    expect(extHooksSbpl).toContain(`(deny file-write-unlink (literal "${realShared}"))`)
    expect(extHooksSbpl).toContain(`(deny file-write-unlink (literal "${realRepo}"))`)

    // $HOME/.git: protects $HOME/.git and $HOME in command mode.
    const homeWithGit = await makeTempDir("scro-sbpl-homegit-")
    const realHomeWithGit = await realpath(homeWithGit)
    await mkdir(join(realHomeWithGit, ".config", "scro"), { recursive: true })
    const homeGitDir = join(realHomeWithGit, ".git")
    await mkdir(homeGitDir, { recursive: true })
    await writeFile(join(homeGitDir, "config"), "[core]\n")
    const homeGitSbpl = await buildSeatbeltProfile({ home: realHomeWithGit, cwd: realHomeWithGit, lease })
    expect(homeGitSbpl).toContain(`(deny file-write-unlink (literal "${homeGitDir}"))`)
    expect(homeGitSbpl).toContain(`(deny file-write-unlink (literal "${realHomeWithGit}"))`)

    // Linked worktree: both modes protect commonGitDir, worktrees/, and worktrees/<name>;
    // command mode also write-denies wt-linked/.git and protects wt-linked and wt-main.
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

    const realMain = await realpath(mainRepo)
    const realCommonGit = await realpath(join(mainRepo, ".git"))
    const realWt = await realpath(wtRepo)
    const realWorktrees = await realpath(join(mainRepo, ".git", "worktrees"))
    const realWtGitDir = await realpath(join(mainRepo, ".git", "worktrees", "wt-linked"))
    const wtCmdSbpl = await buildSeatbeltProfile({
      home: realHome,
      cwd: realWt,
      lease,
    })
    expect(wtCmdSbpl).toContain(`(deny file-write* (literal "${join(realWt, ".git")}"))`)
    expect(wtCmdSbpl).toContain(`(deny file-write-unlink (literal "${realWt}"))`)
    expect(wtCmdSbpl).toContain(`(deny file-write-unlink (literal "${realMain}"))`)
    expect(wtCmdSbpl).toContain(`(deny file-write-unlink (literal "${realCommonGit}"))`)
    expect(wtCmdSbpl).toContain(`(deny file-write-unlink (literal "${realWorktrees}"))`)
    expect(wtCmdSbpl).toContain(`(deny file-write-unlink (literal "${realWtGitDir}"))`)

    const wtWholePolicy = await buildConfinementPolicy({
      home: realHome,
      cwd: realWt,
      backend: "darwin-seatbelt",
      profile: "whole-agent",
      lease,
      sandboxTempDir: realSandboxTemp,
    })
    const wtWholeSbpl = renderWholeAgentSeatbeltProfile(wtWholePolicy)
    expect(wtWholeSbpl).toContain(`(deny file-write-unlink (literal "${realCommonGit}"))`)
    expect(wtWholeSbpl).toContain(`(deny file-write-unlink (literal "${realWorktrees}"))`)
    expect(wtWholeSbpl).toContain(`(deny file-write-unlink (literal "${realWtGitDir}"))`)

    // Symlinked .git in command mode denies writes on symlink and target without denying reads.
    const symRepo = join(home, "sym-repo")
    const outsideGit = join(home, "outside-git")
    await mkdir(symRepo, { recursive: true })
    await mkdir(outsideGit, { recursive: true })
    await writeFile(join(outsideGit, "config"), "[core]\n")
    await symlink(outsideGit, join(symRepo, ".git"))
    const realSymRepo = await realpath(symRepo)
    const realOutsideGit = await realpath(outsideGit)
    const symCmdPolicy = await buildConfinementPolicy({
      home: realHome,
      cwd: realSymRepo,
      backend: "darwin-seatbelt",
      profile: "command",
      lease,
    })
    const symLinkRule = symCmdPolicy.filesystem.find((r) => r.path === join(realSymRepo, ".git"))
    expect(symLinkRule).toMatchObject({ category: "git-config", read: "allow", write: "deny" })
    const symTargetRule = symCmdPolicy.filesystem.find((r) => r.path === realOutsideGit)
    expect(symTargetRule).toMatchObject({ category: "git-config", read: "allow", write: "deny" })
    const symCmdSbpl = renderSeatbeltProfile(symCmdPolicy)
    expect(symCmdSbpl).toContain(`(deny file-write* (literal "${join(realSymRepo, ".git")}"))`)
    expect(symCmdSbpl).toContain(`(deny file-write* (literal "${realOutsideGit}"))`)
  })

  it.skipIf(process.platform !== "darwin")(
    "blocks .git, repo, commonGitDir rename and wt-linked/.git overwrite under live macOS sandbox-exec command mode",
    async () => {
      const home = await makeTempDir("scro-sbpl-live-cmd-")
      const scroDir = join(home, ".config", "scro")
      await mkdir(scroDir, { recursive: true })
      const lease = { port: 49_100, pool_start: 49_100, pool_end: 49_100, management_port: 49_050 }

      const repo = join(home, "std-repo")
      await mkdir(repo, { recursive: true })
      await execFileAsync("git", ["init", "-q", repo])
      await execFileAsync("git", ["-C", repo, "config", "user.name", "Test"])
      await execFileAsync("git", ["-C", repo, "config", "user.email", "test@example.invalid"])
      await writeFile(join(repo, "file.txt"), "one\n")
      await execFileAsync("git", ["-C", repo, "add", "file.txt"])
      await execFileAsync("git", ["-C", repo, "commit", "-qm", "init"])

      const realHome = await realpath(home)
      const realRepo = await realpath(repo)
      const stdProfile = await buildSeatbeltProfile({ home: realHome, cwd: realRepo, lease })
      const stdPy = [
        "import errno, os, subprocess",
        "def expect_eperm(label, fn):",
        "    try:",
        "        fn()",
        "        raise AssertionError(f'{label} unexpectedly succeeded')",
        "    except OSError as e:",
        "        assert e.errno == errno.EPERM, f'{label} got errno {e.errno} ({os.strerror(e.errno)})'",
        `expect_eperm('rename .git', lambda: os.rename(${JSON.stringify(join(realRepo, ".git"))}, ${JSON.stringify(join(realRepo, ".git.bak"))}))`,
        `expect_eperm('rename repo', lambda: os.rename(${JSON.stringify(realRepo)}, ${JSON.stringify(realRepo + ".bak")}))`,
        `open(${JSON.stringify(join(realRepo, "scratch.txt"))}, 'w').write('ok\\n')`,
        `os.rename(${JSON.stringify(join(realRepo, "scratch.txt"))}, ${JSON.stringify(join(realRepo, "scratch2.txt"))})`,
        `os.unlink(${JSON.stringify(join(realRepo, "scratch2.txt"))})`,
        `subprocess.check_call(['git', '-C', ${JSON.stringify(realRepo)}, 'status', '--short'])`,
        `open(${JSON.stringify(join(realRepo, "file.txt"))}, 'a').write('two\\n')`,
        `subprocess.check_call(['git', '-C', ${JSON.stringify(realRepo)}, 'add', 'file.txt'])`,
        `subprocess.check_call(['git', '-C', ${JSON.stringify(realRepo)}, 'commit', '-qm', 'sandbox'])`,
        "print('CMD_STD_OK')",
      ].join("\n")
      const stdOut = await execFileAsync(SEATBELT_BINARY, buildSeatbeltArgs(stdProfile, ["/usr/bin/python3", "-c", stdPy]))
      expect(stdOut.stdout.trim()).toBe("CMD_STD_OK")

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

      const realCommonGit = await realpath(join(mainRepo, ".git"))
      const realWt = await realpath(wtRepo)
      const wtProfile = await buildSeatbeltProfile({ home: realHome, cwd: realWt, lease })
      const wtPy = [
        "import errno, os, subprocess",
        "def expect_eperm(label, fn):",
        "    try:",
        "        fn()",
        "        raise AssertionError(f'{label} unexpectedly succeeded')",
        "    except OSError as e:",
        "        assert e.errno == errno.EPERM, f'{label} got errno {e.errno} ({os.strerror(e.errno)})'",
        `expect_eperm('rename commonGitDir', lambda: os.rename(${JSON.stringify(realCommonGit)}, ${JSON.stringify(realCommonGit + ".bak")}))`,
        `expect_eperm('overwrite wt .git', lambda: open(${JSON.stringify(join(realWt, ".git"))}, 'w').write('gitdir: /tmp/evil\\n'))`,
        `expect_eperm('rename wt repo', lambda: os.rename(${JSON.stringify(realWt)}, ${JSON.stringify(realWt + ".bak")}))`,
        `subprocess.check_call(['git', '-C', ${JSON.stringify(realWt)}, 'status', '--short'])`,
        `open(${JSON.stringify(join(realWt, "a.txt"))}, 'a').write('world\\n')`,
        `subprocess.check_call(['git', '-C', ${JSON.stringify(realWt)}, 'add', 'a.txt'])`,
        `subprocess.check_call(['git', '-C', ${JSON.stringify(realWt)}, 'commit', '-qm', 'wt-sandbox'])`,
        "print('CMD_WT_OK')",
      ].join("\n")
      const wtOut = await execFileAsync(SEATBELT_BINARY, buildSeatbeltArgs(wtProfile, ["/usr/bin/python3", "-c", wtPy]))
      expect(wtOut.stdout.trim()).toBe("CMD_WT_OK")
    },
    30_000,
  )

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
