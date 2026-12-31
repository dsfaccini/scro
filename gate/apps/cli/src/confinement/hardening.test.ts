import { chmod, mkdir, mkdtemp, realpath, rm, symlink, writeFile } from "node:fs/promises"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { afterEach, describe, expect, it } from "vitest"
import type { PathCheckOps } from "../forwarder/store"
import {
  buildConfinedChildEnv,
  CONFINEMENT_ACTIVE_ENV,
  sanitizeNoProxyForAgentHost,
  sanitizePathForSandbox,
  STRIPPED_CHILD_ENV_NAMES,
  validatePwdMatchesCwd,
} from "./env-extract"
import { resolveBwrapBinary } from "./preflight"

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

describe("dangerous env scrubbing", () => {
  it("strips every dangerous exact env var and LD_/DYLD_/BASH_FUNC_/OP_ prefix from parentEnv and placeholders, and never lets placeholders overwrite PATH/PWD", () => {
    const exactVars = [
      "BASH_ENV",
      "ENV",
      "CDPATH",
      "GLOBIGNORE",
      "PROMPT_COMMAND",
      "SHELLOPTS",
      "BASHOPTS",
      "PS4",
      "IFS",
      "ZDOTDIR",
      "PYTHONSTARTUP",
      "PYTHONPATH",
      "PYTHONHOME",
      "NODE_OPTIONS",
      "NODE_PATH",
      "BUN_OPTIONS",
      "PERL5OPT",
      "PERL5LIB",
      "RUBYOPT",
      "RUBYLIB",
      "GEM_PATH",
      "GEM_HOME",
      "JAVA_TOOL_OPTIONS",
      "_JAVA_OPTIONS",
      "DOTNET_STARTUP_HOOKS",
      "GOFLAGS",
      "GCONV_PATH",
      "HOSTALIASES",
      "SCRO_GATE_URL",
      "DISPLAY",
      "WAYLAND_DISPLAY",
      "XAUTHORITY",
      "DBUS_SESSION_BUS_ADDRESS",
      "XDG_RUNTIME_DIR",
      "SSH_AGENT_PID",
      "SCREENDIR",
      "STY",
      "ZELLIJ",
      "ZELLIJ_SESSION_NAME",
      "KITTY_LISTEN_ON",
      "WEZTERM_UNIX_SOCKET",
    ]
    const parentEnv: Record<string, string> = {
      PATH: "/usr/bin:/bin",
      KEEP_ME: "ok",
      LD_PRELOAD: "/tmp/evil.so",
      LD_LIBRARY_PATH: "/tmp",
      DYLD_INSERT_LIBRARIES: "/tmp/evil.dylib",
      "BASH_FUNC_curl%%": "() { echo pwned; }",
      OP_SERVICE_ACCOUNT_TOKEN: "ops_secret",
    }
    for (const name of exactVars) {
      expect(STRIPPED_CHILD_ENV_NAMES.has(name)).toBe(true)
      parentEnv[name] = "bad"
    }

    const child = buildConfinedChildEnv({
      parentEnv,
      extracted: {
        caVars: {},
        placeholders: {
          PATH: "/evil/bin",
          PWD: "/evil/cwd",
          SCRO_GATE_URL: "http://evil.invalid",
          LD_AUDIT: "/tmp/audit.so",
          SAFE_PLACEHOLDER: "scro-demo-1234",
        },
      },
      sessionProxyUrl: "http://box1:scrofw_s_sess@localhost:49100",
      home: "/nonexistent-home",
      caBundlePath: "/nonexistent-home/.config/scro/ca-bundle.pem",
      isLinuxBwrap: false,
    })

    for (const name of exactVars) {
      expect(child[name]).toBeUndefined()
    }
    expect(child["PATH"]).toBe("/usr/bin:/bin")
    expect(child["PWD"]).toBeUndefined()
    expect(child["LD_PRELOAD"]).toBeUndefined()
    expect(child["LD_LIBRARY_PATH"]).toBeUndefined()
    expect(child["LD_AUDIT"]).toBeUndefined()
    expect(child["DYLD_INSERT_LIBRARIES"]).toBeUndefined()
    expect(child["BASH_FUNC_curl%%"]).toBeUndefined()
    expect(child["OP_SERVICE_ACCOUNT_TOKEN"]).toBeUndefined()
    expect(child["KEEP_ME"]).toBe("ok")
    expect(child["SAFE_PLACEHOLDER"]).toBe("scro-demo-1234")
    expect(child[CONFINEMENT_ACTIVE_ENV]).toBe("1")
  })
})

describe("PWD validation", () => {
  it("allows matching canonical paths and /tmp -> /private/tmp symlinks, and fails closed on mismatch", async () => {
    const base = await makeTempDir("scro-pwd-test-")
    const realBase = await realpath(base)
    const link = join(base, "symdir")
    const target = join(base, "realdir")
    await mkdir(target, { mode: 0o700 })
    await symlink(target, link)

    expect(validatePwdMatchesCwd(undefined, target)).toBe(await realpath(target))
    expect(validatePwdMatchesCwd("", target)).toBe(await realpath(target))
    expect(validatePwdMatchesCwd(link, target)).toBe(await realpath(target))

    if (process.platform === "darwin") {
      const tmpLink = `/tmp/scro-pwd-link-${Date.now()}`
      try {
        await symlink(target, tmpLink)
        expect(validatePwdMatchesCwd(tmpLink, target)).toBe(await realpath(target))
      } finally {
        await rm(tmpLink, { force: true })
      }
    }

    const other = join(base, "other")
    await mkdir(other, { mode: 0o700 })
    expect(() => validatePwdMatchesCwd(other, target)).toThrow(/does not match/)
    expect(() => validatePwdMatchesCwd("relative/path", target)).toThrow(/absolute path/)
    expect(() => validatePwdMatchesCwd(join(realBase, "does-not-exist"), target)).toThrow(/could not be resolved/)

    const child = buildConfinedChildEnv({
      parentEnv: { PWD: link },
      extracted: { caVars: {}, placeholders: {} },
      sessionProxyUrl: "http://box1:scrofw_s_sess@localhost:49100",
      home: base,
      caBundlePath: join(base, "ca-bundle.pem"),
      isLinuxBwrap: false,
      cwd: target,
    })
    expect(child["PWD"]).toBe(await realpath(target))
  })
})

describe("PATH sanitization", () => {
  it("drops empty, relative, dot-dot, writable-root, nonexistent /tmp or world-writable-ancestor dirs, and world-writable sticky dirs; keeps group-writable dirs outside writableRoots", async () => {
    const base = await makeTempDir("scro-path-san-")
    const checkout = join(base, "checkout")
    const checkoutBin = join(checkout, "node_modules", ".bin")
    const groupWritable = join(base, "group-writable")
    const worldWritable = join(base, "world-writable")
    const stickyWorldWritable = join(base, "sticky-world-writable")
    const safeDir = join(base, "safe-bin")
    const tmpBin = await mkdtemp("/tmp/scro-path-tmp-")
    await chmod(tmpBin, 0o755)
    tempDirs.push(tmpBin)

    await mkdir(checkoutBin, { recursive: true, mode: 0o755 })
    await mkdir(groupWritable, { mode: 0o755 })
    await chmod(groupWritable, 0o775)
    await mkdir(worldWritable, { mode: 0o755 })
    await chmod(worldWritable, 0o777)
    await mkdir(stickyWorldWritable, { mode: 0o755 })
    await chmod(stickyWorldWritable, 0o1777)
    await mkdir(safeDir, { mode: 0o755 })
    await chmod(safeDir, 0o755)

    // Nonexistent dirs under /tmp and under a world-writable ancestor (e.g. stickyWorldWritable)
    const futureTmpBin = "/tmp/scro-future-nonexistent-bin/sub"
    const futureWorldWritableChild = join(stickyWorldWritable, "future-bin")

    // Check mode & workspace filtering independently of whether os.tmpdir() lives under /tmp:
    // groupWritable (0775) and safeDir (0755) are kept; worldWritable (0777), stickyWorldWritable (01777),
    // children under a world-writable ancestor, checkoutBin, and malformed entries are dropped.
    const raw = [
      "",
      ".",
      "relative/bin",
      "/usr/../tmp",
      checkoutBin,
      futureWorldWritableChild,
      groupWritable,
      worldWritable,
      stickyWorldWritable,
      "http://evil.invalid/bin",
      safeDir,
      "/usr/bin",
      "/bin",
      "/usr/bin",
    ].join(":")

    expect(sanitizePathForSandbox(raw, [checkout])).toBe([groupWritable, safeDir, "/usr/bin", "/bin"].join(":"))

    // Existing and nonexistent directories under /tmp are dropped when /tmp is a writable root.
    expect(
      sanitizePathForSandbox([tmpBin, futureTmpBin, "/usr/bin", "/bin"].join(":"), [checkout, "/tmp", "/private/tmp"]),
    ).toBe("/usr/bin:/bin")
    expect(sanitizePathForSandbox(undefined, [checkout])).toBe("")
  })
})

describe("NO_PROXY sanitization", () => {
  it("strips wildcards, schemes, bare colons, multiple leading dots, and matching suffixes while preserving CIDRs and safe hosts", () => {
    expect(
      sanitizeNoProxyForAgentHost(
        [
          "localhost",
          "*",
          "**",
          "scro.agent",
          ".scro.agent",
          "..scro.agent",
          "SCRO.AGENT:443",
          "scro.agent:",
          "https://scro.agent",
          "http://.scro.agent:8080/path",
          "agent",
          ".agent",
          "..agent",
          "*.agent",
          "*agent",
          "*scro.agent",
          "*.scro.agent",
          "127.0.0.1",
          "::1",
          "10.0.0.0/8",
          "internal.example.com",
          "myagent.internal",
        ].join(","),
      ),
    ).toBe("localhost,127.0.0.1,::1,10.0.0.0/8,internal.example.com,myagent.internal")

    const child = buildConfinedChildEnv({
      parentEnv: { NO_PROXY: "*,scro.agent" },
      extracted: {
        noProxy: "*,**,.agent,..scro.agent,https://scro.agent:443,localhost,127.0.0.1",
        caVars: {},
        placeholders: {},
      },
      sessionProxyUrl: "http://box1:scrofw_s_sess@localhost:49100",
      home: "/nonexistent-home",
      caBundlePath: "/nonexistent-home/.config/scro/ca-bundle.pem",
      isLinuxBwrap: false,
    })
    expect(child["NO_PROXY"]).toBe("localhost,127.0.0.1")
    expect(child["no_proxy"]).toBe("localhost,127.0.0.1")

    const strippedAll = buildConfinedChildEnv({
      parentEnv: {},
      extracted: { noProxy: "*,**,*agent,..scro.agent", caVars: {}, placeholders: {} },
      sessionProxyUrl: "http://box1:scrofw_s_sess@localhost:49100",
      home: "/nonexistent-home",
      caBundlePath: "/nonexistent-home/.config/scro/ca-bundle.pem",
      isLinuxBwrap: false,
    })
    expect(strippedAll["NO_PROXY"]).toBeUndefined()
    expect(strippedAll["no_proxy"]).toBeUndefined()
  })
})

describe("resolveBwrapBinary root-ownership enforcement", () => {
  it("ignores untrusted PATH shadowing and rejects non-root-owned or writable bwrap binaries", async () => {
    const dir = await makeTempDir("scro-bwrap-bin-")
    const fakeBwrap = join(dir, "bwrap")
    await writeFile(fakeBwrap, "#!/bin/sh\nexit 0\n", { mode: 0o755 })

    const makeOps = (uid: number, mode: number): PathCheckOps => ({
      lstat: async (p) => {
        if (p === "/usr/bin/bwrap") return { uid, mode, isFile: true, isDirectory: false, isSymbolicLink: false }
        return { uid: 0, mode: 0o755, isFile: false, isDirectory: true, isSymbolicLink: false }
      },
      readlink: async () => {
        throw new Error("not a symlink")
      },
    })

    expect(
      await resolveBwrapBinary({
        candidates: ["/usr/bin/bwrap"],
        accessFn: async () => undefined,
        pathCheckOps: makeOps(1000, 0o755),
      }),
    ).toBeUndefined()

    expect(
      await resolveBwrapBinary({
        candidates: ["/usr/bin/bwrap"],
        accessFn: async () => undefined,
        pathCheckOps: makeOps(0, 0o775),
      }),
    ).toBeUndefined()

    expect(
      await resolveBwrapBinary({
        candidates: ["/usr/bin/bwrap"],
        accessFn: async () => undefined,
        pathCheckOps: makeOps(0, 0o755),
      }),
    ).toBe("/usr/bin/bwrap")

    const prevPath = process.env["PATH"]
    process.env["PATH"] = `${dir}:${prevPath ?? ""}`
    try {
      const resolved = await resolveBwrapBinary()
      expect(resolved).not.toBe(fakeBwrap)
    } finally {
      process.env["PATH"] = prevPath
    }
  })
})
