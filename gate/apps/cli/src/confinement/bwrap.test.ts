import { execFile } from "node:child_process"
import { chmod, mkdir, mkdtemp, readFile, realpath, rm, symlink, writeFile } from "node:fs/promises"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { promisify } from "node:util"
import { Effect, Layer } from "effect"
import { afterEach, describe, expect, it } from "vitest"
import { AgentMachine } from "../intake/source"
import { runWithEnvFile, SelfCommand, withEnvFileLoaded } from "../run"
import { buildBwrapArgs } from "./bwrap"
import {
  applyLabelToProxyUrl,
  buildConfinedChildEnv,
  CONFINEMENT_ACTIVE_ENV,
  extractEnvFileSettings,
  materializeCaBundle,
} from "./env-extract"
import { detectActiveConfinedSession } from "../run"
import { startSshAgent } from "../ssh/agent-server"
import { resolveBwrapBinary } from "./preflight"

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

const idxOfPair = (args: ReadonlyArray<string>, flag: string, a: string, b = a): number => {
  for (let i = 0; i < args.length - 2; i++) {
    if (args[i] === flag && args[i + 1] === a && args[i + 2] === b) return i
  }
  return -1
}

describe("bwrap mount builder", () => {
  it("refuses / and paths inside ~/.config/scro", async () => {
    const home = await makeTempDir("scro-bwrap-refuse-")
    const scroDir = join(home, ".config", "scro")
    await mkdir(scroDir, { recursive: true })
    await expect(buildBwrapArgs({ home, cwd: "/", command: ["/usr/bin/true"] })).rejects.toThrow(/working directory '\/'/)
    await expect(buildBwrapArgs({ home, cwd: scroDir, command: ["/usr/bin/true"] })).rejects.toThrow(/inside ~\/.config\/scro/)
  })

  it("keeps temp HOME read-only when cwd === HOME and places scro mask + CA re-binds last", async () => {
    const home = await makeTempDir("scro-bwrap-home-")
    const scroDir = join(home, ".config", "scro")
    const certsHashDir = join(scroDir, "certs.12345678")
    await mkdir(certsHashDir, { recursive: true })
    await writeFile(join(scroDir, "ca.pem"), "ca\n")
    await writeFile(join(scroDir, "ca-bundle.pem"), "bundle\n")
    await symlink("certs.12345678", join(scroDir, "certs"))
    await writeFile(join(home, ".bashrc"), "# rc\n")

    const realHome = await realpath(home)
    const realScroDir = await realpath(scroDir)
    const args = await buildBwrapArgs({ home, cwd: home, command: ["/usr/bin/true"] })

    // On Linux tmpdir() resolves under /tmp/, which --tmpfs /tmp masks, so realHome is re-bound read-only.
    // On macOS tmpdir() resolves under /private/var/folders/, which --ro-bind / / already covers.
    if (realHome.startsWith("/tmp/")) {
      expect(idxOfPair(args, "--ro-bind", realHome)).toBeGreaterThan(-1)
    } else {
      expect(idxOfPair(args, "--ro-bind", realHome)).toBe(-1)
    }
    expect(idxOfPair(args, "--bind", realHome)).toBe(-1)
    const tmpfsScroIdx = args.findIndex((x, i) => x === "--tmpfs" && args[i + 1] === realScroDir)
    expect(tmpfsScroIdx).toBeGreaterThan(idxOfPair(args, "--ro-bind", await realpath(join(home, ".bashrc"))))
    expect(args.slice(tmpfsScroIdx)).toContain(join(realScroDir, "ca.pem"))
    expect(args.slice(tmpfsScroIdx)).toContain(join(realScroDir, "ca-bundle.pem"))
    expect(args.slice(tmpfsScroIdx)).toContain("--symlink")

    // Exercise the /tmp/ HOME read-only re-bind branch deterministically on every OS.
    const mappedHome = "/tmp/scro-bwrap-synthetic-home"
    const mappedArgs = await buildBwrapArgs({
      home: mappedHome,
      cwd: mappedHome,
      command: ["/usr/bin/true"],
      realpathFn: async (p) => p,
    })
    const tmpfsTmpIdx = mappedArgs.findIndex((x, i) => x === "--tmpfs" && mappedArgs[i + 1] === "/tmp")
    const roHomeIdx = idxOfPair(mappedArgs, "--ro-bind", mappedHome)
    expect(tmpfsTmpIdx).toBeGreaterThan(-1)
    expect(roHomeIdx).toBeGreaterThan(tmpfsTmpIdx)
    expect(idxOfPair(mappedArgs, "--bind", mappedHome)).toBe(-1)
  })

  it("binds linked git worktree commonGitDir writable while overlaying hooks read-only after writable binds", async () => {
    const home = await makeTempDir("scro-bwrap-wt-")
    const scroDir = join(home, ".config", "scro")
    await mkdir(scroDir, { recursive: true })
    await writeFile(join(scroDir, "ca.pem"), "ca\n")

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

    const realWt = await realpath(wtRepo)
    const realCommonGit = await realpath(join(mainRepo, ".git"))
    const realGitConfig = await realpath(join(mainRepo, ".git", "config"))
    const realHooks = await realpath(join(mainRepo, ".git", "hooks"))
    const realScroDir = await realpath(scroDir)
    const absentWorktreeCfg = join(realCommonGit, "config.worktree")
    const emptyPlaceholder = join(realScroDir, ".empty")

    const args = await buildBwrapArgs({ home, cwd: wtRepo, command: ["/usr/bin/true"] })
    const bindWtIdx = idxOfPair(args, "--bind", realWt)
    const bindCommonIdx = idxOfPair(args, "--bind", realCommonGit)
    const roConfigIdx = idxOfPair(args, "--ro-bind", realGitConfig)
    const roAbsentCfgIdx = idxOfPair(args, "--ro-bind", emptyPlaceholder, absentWorktreeCfg)
    const roHooksIdx = idxOfPair(args, "--ro-bind", realHooks)
    const tmpfsScroIdx = args.findIndex((x, i) => x === "--tmpfs" && args[i + 1] === realScroDir)

    expect(bindWtIdx).toBeGreaterThan(-1)
    expect(bindCommonIdx).toBeGreaterThan(-1)
    expect(roConfigIdx).toBeGreaterThan(bindWtIdx)
    expect(roConfigIdx).toBeGreaterThan(bindCommonIdx)
    expect(roAbsentCfgIdx).toBeGreaterThan(bindCommonIdx)
    expect(roHooksIdx).toBeGreaterThan(bindWtIdx)
    expect(roHooksIdx).toBeGreaterThan(bindCommonIdx)
    expect(tmpfsScroIdx).toBeGreaterThan(roHooksIdx)
    expect(tmpfsScroIdx).toBeGreaterThan(roConfigIdx)
    expect(tmpfsScroIdx).toBeGreaterThan(roAbsentCfgIdx)
  })

  it("masks absent hooks directory with read-only tmpfs after writable binds", async () => {
    const home = await makeTempDir("scro-bwrap-nohooks-")
    const scroDir = join(home, ".config", "scro")
    await mkdir(scroDir, { recursive: true })
    const repo = join(home, "repo")
    await mkdir(join(repo, ".git"), { recursive: true })
    await writeFile(join(repo, ".git", "config"), "[core]\n")
    const realGitDir = await realpath(join(repo, ".git"))
    const absentHooks = join(realGitDir, "hooks")

    const args = await buildBwrapArgs({ home, cwd: repo, command: ["/usr/bin/true"] })
    const bindRepoIdx = idxOfPair(args, "--bind", await realpath(repo))
    const tmpfsHooksIdx = args.findIndex((x, i) => x === "--tmpfs" && args[i + 1] === absentHooks)
    const remountHooksIdx = args.findIndex((x, i) => x === "--remount-ro" && args[i + 1] === absentHooks)
    expect(tmpfsHooksIdx).toBeGreaterThan(bindRepoIdx)
    expect(remountHooksIdx).toBe(tmpfsHooksIdx + 2)
  })
})

describe("env-extract and child env scrubbing", () => {
  it("extracts public CA vars, NO_PROXY, placeholders, and scrubs root secrets and multiplexer sockets", async () => {
    const home = await makeTempDir("scro-env-extract-")
    const scroDir = join(home, ".config", "scro")
    await mkdir(scroDir, { recursive: true })
    await writeFile(join(scroDir, "ca.pem"), "FAKE-CA\n")
    const fakeRoot = join(home, "roots.pem")
    await writeFile(fakeRoot, "SYSTEM-ROOT\n")
    const bundlePath = await materializeCaBundle(home, { systemRootCandidates: [fakeRoot] })
    const bundleText = await readFile(bundlePath, "utf8")
    expect(bundleText).toContain("SYSTEM-ROOT")
    expect(bundleText).toContain("FAKE-CA")

    const envText = [
      "export HTTPS_PROXY=http://box1:scrofw_rootsecret@localhost:49000",
      "export NO_PROXY=localhost,127.0.0.1",
      'export SSL_CERT_FILE="$HOME/.config/scro/ca-bundle.pem"',
      'export REQUESTS_CA_BUNDLE="$SSL_CERT_FILE"',
      'export NODE_EXTRA_CA_CERTS="$HOME/.config/scro/ca.pem"',
      'export NODE_USE_ENV_PROXY="${NODE_USE_ENV_PROXY:-1}"',
      "export GITHUB_TOKEN=scro-github-1234",
      "",
    ].join("\n")
    const extracted = extractEnvFileSettings(envText, home)
    expect(extracted.proxyUrl).toBe("http://box1:scrofw_rootsecret@localhost:49000")
    expect(extracted.noProxy).toBe("localhost,127.0.0.1")
    expect(extracted.placeholders["GITHUB_TOKEN"]).toBe("scro-github-1234")

    const child = buildConfinedChildEnv({
      parentEnv: {
        PATH: "/work/scro_local_confinement_integration/bin:/usr/bin",
        DB_NAME: "scro_dev",
        HOME: home,
        SSH_AUTH_SOCK: "/tmp/ssh.sock",
        GPG_AGENT_INFO: "/tmp/gpg.sock",
        TMUX: "/tmp/tmux,123,0",
        HERDR_SOCKET: "/tmp/herdr.sock",
        SCRO_ENV_FILE_LOADED: "1",
        SCRO_SESSION_PROXY_OVERRIDE: "http://box1:scrofw_s_old@localhost:49000",
        LEAKY_TOKEN: "scro_abc12345_secretvalue1234567890",
        LEAKY_FW: "http://box1:scrofw_rootsecretvalue1234@localhost:49000",
        MIXED_FW: "scrofw_s_sessionvalue1234 scrofw_rootsecretvalue1234",
        PROJECT_VAR: "keep-me",
      },
      extracted,
      sessionProxyUrl: "http://box1:scrofw_s_session@localhost:49100",
      home,
      caBundlePath: bundlePath,
      label: "worker-1",
      isLinuxBwrap: true,
    })

    expect(child["PATH"]).toBe("/work/scro_local_confinement_integration/bin:/usr/bin")
    expect(child["DB_NAME"]).toBe("scro_dev")
    expect(child["PROJECT_VAR"]).toBe("keep-me")
    expect(child["GITHUB_TOKEN"]).toBe("scro-github-1234")
    expect(child["HTTPS_PROXY"]).toBe("http://box1+worker-1:scrofw_s_session@localhost:49100")
    expect(child["https_proxy"]).toBe(child["HTTPS_PROXY"])
    expect(child["NO_PROXY"]).toBe("localhost,127.0.0.1")
    expect(child["no_proxy"]).toBe("localhost,127.0.0.1")
    expect(child["GIT_CONFIG_PARAMETERS"]).toContain("credential.http://localhost:49100.helper=")
    expect(child[CONFINEMENT_ACTIVE_ENV]).toBe("1")
    expect(child["TMPDIR"]).toBe("/tmp")
    expect(child["XDG_CACHE_HOME"]).toBe("/tmp/.cache")
    expect(child["SSH_AUTH_SOCK"]).toBeUndefined()
    expect(child["GPG_AGENT_INFO"]).toBeUndefined()
    expect(child["TMUX"]).toBeUndefined()
    expect(child["HERDR_SOCKET"]).toBeUndefined()
    expect(child["SCRO_ENV_FILE_LOADED"]).toBeUndefined()
    expect(child["SCRO_SESSION_PROXY_OVERRIDE"]).toBeUndefined()
    expect(child["LEAKY_TOKEN"]).toBeUndefined()
    expect(child["LEAKY_FW"]).toBeUndefined()
    expect(child["MIXED_FW"]).toBeUndefined()
    expect(applyLabelToProxyUrl("http://box1+old:scrofw_s_x@localhost:49100", "new")).toBe(
      "http://box1+new:scrofw_s_x@localhost:49100",
    )
  })
})

describe("nested confined session enforcement in run.ts", () => {
  it("refuses --confinement=none and scope-changing flags, and allows plain managed-shim passthrough", async () => {
    const home = await makeTempDir("scro-nested-run-")
    const scroDir = join(home, ".config", "scro")
    await mkdir(scroDir, { recursive: true, mode: 0o700 })
    await writeFile(join(scroDir, "ca.pem"), "ca\n", { mode: 0o644 })
    await chmod(scroDir, 0o700)

    const env = {
      HOME: home,
      PATH: "/usr/bin:/bin",
      HTTPS_PROXY: "http://box1:scrofw_s_active@localhost:49100",
      https_proxy: "http://box1:scrofw_s_active@localhost:49100",
    }
    const layer = Layer.succeed(AgentMachine, { home, cwd: home, etc: "/etc", env })
    const selfLayer = Layer.succeed(SelfCommand, SelfCommand.of({ argv: ["bun", "--config=/dev/null", "--no-env-file", join(import.meta.dirname, "..", "bin.ts")] }))

    // Even without SCRO_CONFINEMENT_ACTIVE, hidden env + readable ca.pem + session URL detects active sandbox.
    const disableRes = await Effect.runPromise(
      runWithEnvFile(["/usr/bin/true"], undefined, undefined, { confinement: "none" }).pipe(
        Effect.provide(layer),
        Effect.provide(selfLayer),
      ),
    )
    expect(disableRes).toEqual({
      _tag: "Refused",
      reason: "scro: cannot disable confinement from inside an active sandbox",
    })

    for (const opts of [
      { session: true },
      { isolated: true },
      { only: "cred-1" },
      { noCredentials: true },
      { ttlSeconds: 60 },
    ]) {
      const widenRes = await Effect.runPromise(
        runWithEnvFile(["/usr/bin/true"], undefined, undefined, opts).pipe(
          Effect.provide(layer),
          Effect.provide(selfLayer),
        ),
      )
      expect(widenRes).toEqual({
        _tag: "Refused",
        reason: "scro: cannot mint or change session scope from inside a confined run",
      })
    }

    const switchAgentRes = await Effect.runPromise(
      runWithEnvFile(["/usr/bin/true"], "otherbox").pipe(
        Effect.provide(layer),
        Effect.provide(selfLayer),
      ),
    )
    expect(switchAgentRes).toEqual({
      _tag: "Refused",
      reason: "scro: cannot mint or change session scope from inside a confined run",
    })

    const passRes = await Effect.runPromise(
      runWithEnvFile(["/usr/bin/true"], undefined, "nested-label").pipe(
        Effect.provide(layer),
        Effect.provide(selfLayer),
      ),
    )
    expect(passRes).toEqual({ _tag: "Exited", code: 0 })

    // withEnvFileLoaded executes inProcess directly without reading ~/.config/scro/env.
    const wrapped = await Effect.runPromise(
      withEnvFileLoaded(["mcp", "wrap"], Effect.succeed(42)).pipe(
        Effect.provide(layer),
        Effect.provide(selfLayer),
      ),
    )
    expect(wrapped).toBe(42)

    // Stray SCRO_CONFINEMENT_ACTIVE=1 without a forwarder session proxy URL must not trigger nested passthrough.
    expect(
      await detectActiveConfinedSession({
        home,
        env: { HOME: home, PATH: "/usr/bin:/bin", SCRO_CONFINEMENT_ACTIVE: "1" },
      }),
    ).toBe(false)
  })
})

describe("Linux bwrap SSH agent socket integration", () => {
  it("connects to a --ro-bind session agent.sock inside --unshare-user --unshare-pid on Linux", async () => {
    if (process.platform !== "linux") return
    const bwrapBin = await resolveBwrapBinary()
    if (bwrapBin === undefined) return
    const probe = await execFileAsync(bwrapBin, ["--ro-bind", "/", "/", "--unshare-user", "--unshare-pid", "--proc", "/proc", "--", "/bin/true"]).then(
      () => true,
      () => false,
    )
    if (!probe) return

    const home = await makeTempDir("scro-bwrap-ssh-")
    const scroDir = join(home, ".config", "scro")
    await mkdir(scroDir, { recursive: true, mode: 0o700 })
    await writeFile(join(scroDir, "ca.pem"), "ca\n", { mode: 0o644 })
    const agentDir = await makeTempDir("scro-bwrap-sock-")
    await chmod(agentDir, 0o700)
    const sockPath = join(agentDir, "agent.sock")
    const agent = await startSshAgent({
      socketPath: sockPath,
      endpoint: () => Promise.resolve("scro: test-no-broker"),
    })
    try {
      const realAgentDir = await realpath(agentDir)
      const realSock = join(realAgentDir, "agent.sock")
      // Ask the SSH agent for SSH_AGENTC_REQUEST_IDENTITIES (frame: len=1, type=11) from inside bwrap.
      const script = [
        'const net = require("node:net");',
        `const s = net.connect(${JSON.stringify(realSock)});`,
        's.on("connect", () => s.write(Buffer.from([0, 0, 0, 1, 11])));',
        's.on("data", (d) => { process.stdout.write("TYPE=" + d[4]); s.destroy(); });',
        's.on("error", (e) => { process.stderr.write(String(e)); process.exit(2); });',
      ].join(" ")
      const args = await buildBwrapArgs({
        home,
        cwd: home,
        visibleDirs: [realAgentDir],
        command: [process.execPath, "-e", script],
      })
      const { stdout } = await execFileAsync(bwrapBin, [...args], { timeout: 10_000 })
      // SSH_AGENT_IDENTITIES_ANSWER = 12.
      expect(stdout.trim()).toBe("TYPE=12")
    } finally {
      await agent.close()
    }
  })
})
