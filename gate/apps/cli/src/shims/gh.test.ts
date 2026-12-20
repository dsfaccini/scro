import { spawn, spawnSync } from "node:child_process"
import {
  chmodSync,
  closeSync,
  existsSync,
  linkSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  openSync,
  readFileSync,
  readlinkSync,
  rmSync,
  statSync,
  symlinkSync,
  unlinkSync,
  writeFileSync,
  writeSync,
} from "node:fs"
import { createServer as createHttpServer } from "node:http"
import { tmpdir } from "node:os"
import { dirname, join, resolve } from "node:path"
import { TLSSocket, createSecureContext } from "node:tls"
import { assert, describe, it } from "@effect/vitest"
import { Effect, Layer } from "effect"
import { runDoctor } from "../doctor"
import { AgentMachine } from "../intake/source"
import { ghSource } from "../intake/sources/gh"
import { keyMachine } from "../keys/test-machine"
import { testProxyCA } from "../keys/test-proxy-listener"
import { runCli, scriptedKeys } from "../run-cli"
import { formatGhManualCommand, ghShimConfig, ghShimHeaderPrefix, ghShimScript, setupGhShim } from "./gh"
import { classifyShimBytes, renderNestedFrameGuard, renderPosixShim } from "./managed-shim"

const setup = (
  machine: Layer.Layer<AgentMachine>,
  args: ReadonlyArray<string>,
  keys = scriptedKeys({ isTTY: false }),
) => runCli({ url: "http://127.0.0.1:9", machine, keys: keys.layer }, "setup", "gh", ...args)

const machineLayer = (home: string, pathEnv: string) =>
  Layer.succeed(AgentMachine, AgentMachine.of({ cwd: home, home, etc: "/etc", env: { HOME: home, PATH: pathEnv } }))

const writeExec = (path: string, content: string | Uint8Array, mode = 0o755) => {
  mkdirSync(dirname(path), { recursive: true })
  writeFileSync(path, content, { mode })
  chmodSync(path, mode)
}

let cachedBunPath: string | undefined

/** A real `bun` binary path on this machine (resolved past any PATH shim wrappers). */
const realBunPath = (): string => {
  if (cachedBunPath !== undefined) return cachedBunPath
  const found = spawnSync("/bin/sh", ["-c", "bun -e 'console.log(process.execPath)'"], { encoding: "utf8" })
  const p = found.stdout.trim()
  if (found.status !== 0 || p === "") throw new Error("bun is required to run gh shim tests")
  cachedBunPath = p
  return p
}

/** Makes a minimal `scro` stub that implements `scro run -- <cmd> ...` by execing the command directly. */
const writePassThroughScro = (dir: string) => {
  const p = join(dir, "scro")
  writeExec(
    p,
    [
      "#!/bin/sh",
      'if [ "${1:-}" != "run" ] || [ "${2:-}" != "--" ]; then',
      '  printf "unexpected scro args: %s\\n" "$*" >&2',
      "  exit 91",
      "fi",
      "shift 2",
      'exec "$@"',
    ].join("\n") + "\n",
  )
  return p
}

const withTempDir = <A>(fn: (dir: string) => A): A => {
  const dir = mkdtempSync(join(tmpdir(), "scro-gh-shim-test-"))
  try {
    return fn(dir)
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
}

const spawnAsync = (
  command: string,
  args: ReadonlyArray<string>,
  options: {
    readonly cwd?: string
    readonly env: NodeJS.ProcessEnv
    readonly timeoutMs?: number
    readonly onSpawn?: (killGroup: () => void) => void
  },
): Promise<{ readonly status: number | null; readonly stdout: string; readonly stderr: string }> =>
  new Promise((resolveSpawn, rejectSpawn) => {
    const child = spawn(command, args, {
      cwd: options.cwd,
      env: options.env,
      detached: true,
      stdio: ["ignore", "pipe", "pipe"],
    })
    const killGroup = () => {
      if (child.pid === undefined) return
      try {
        process.kill(-child.pid, "SIGKILL")
      } catch {
        try {
          child.kill("SIGKILL")
        } catch {
          // already exited
        }
      }
    }
    options.onSpawn?.(killGroup)
    let stdout = ""
    let stderr = ""
    let settled = false
    const limit = options.timeoutMs ?? 12_000
    const timer = setTimeout(() => {
      if (settled) return
      settled = true
      killGroup()
      rejectSpawn(new Error(`spawnAsync timed out after ${limit}ms`))
    }, limit)
    child.stdout.on("data", (chunk: Buffer) => {
      stdout += chunk.toString("utf8")
    })
    child.stderr.on("data", (chunk: Buffer) => {
      stderr += chunk.toString("utf8")
    })
    child.on("error", (err) => {
      if (settled) return
      settled = true
      clearTimeout(timer)
      rejectSpawn(err)
    })
    child.on("close", (status) => {
      if (settled) return
      settled = true
      clearTimeout(timer)
      resolveSpawn({ status, stdout, stderr })
    })
  })

describe("scro setup gh", () => {
  it.effect("offers the shim interactively, installs on accept, reports shadowing and idempotency, and supports --dir and --remove", () =>
    Effect.gen(function* () {
      const m = keyMachine()
      const binDir = join(m.home, "vendor-bin")
      const realGh = join(binDir, "gh")
      writeExec(realGh, "#!/bin/sh\nexit 0\n")

      // Interactive accept writes ~/.local/bin/gh and warns when ~/.local/bin is not yet on PATH.
      const keys = scriptedKeys({ isTTY: true, confirmed: [true] })
      const first = yield* setup(machineLayer(m.home, `${binDir}:/usr/bin:/bin`), [], keys)
      assert.strictEqual(first.code, 0, first.err.join("\n"))
      const shimPath = join(m.home, ".local", "bin", "gh")
      assert.isTrue(existsSync(shimPath))
      assert.strictEqual(readFileSync(shimPath, "utf8"), ghShimScript)
      assert.strictEqual(statSync(shimPath).mode & 0o777, 0o755)
      assert.include(keys.asked[0] ?? "", "Install the managed gh shim at ~/.local/bin/gh?")
      assert.include(keys.asked[0] ?? "", "plain `gh` can run outside scro")
      assert.include(first.out.join("\n"), "Wrote the managed gh shim at ~/.local/bin/gh.")
      assert.include(first.out.join("\n"), 'export PATH="$HOME/.local/bin":"$PATH"')

      // Second run when shadowed by vendor gh reports shadowing and changes nothing.
      const shadowed = yield* setup(machineLayer(m.home, `${binDir}:${join(m.home, ".local", "bin")}:/usr/bin:/bin`), ["--shim"])
      assert.strictEqual(shadowed.code, 0, shadowed.err.join("\n"))
      assert.include(shadowed.out.join("\n"), "already up to date")
      assert.include(shadowed.out.join("\n"), "appears before ~/.local/bin/gh on PATH")

      // Custom --dir install + JSON output + --remove + second --remove (absent).
      const customDir = join(m.home, "custom-bin")
      const customLayer = machineLayer(m.home, `${customDir}:${binDir}:/usr/bin:/bin`)
      const customJson = yield* setup(customLayer, ["--shim", "--dir", customDir, "--json"])
      assert.strictEqual(customJson.code, 0, customJson.err.join("\n"))
      const parsed = JSON.parse(customJson.out.join("\n"))
      assert.strictEqual(parsed.action, "wrote")
      assert.strictEqual(parsed.path, "~/custom-bin/gh")
      assert.strictEqual(parsed.onPath, true)
      assert.isUndefined(parsed.shadowedBy)
      const customShimPath = join(customDir, "gh")
      assert.strictEqual(readFileSync(customShimPath, "utf8"), ghShimScript)

      const rm1 = yield* setup(customLayer, ["--remove", "--dir", customDir, "--json"])
      assert.strictEqual(rm1.code, 0, rm1.err.join("\n"))
      const rm1Json = JSON.parse(rm1.out.join("\n"))
      assert.strictEqual(rm1Json.action, "removed")
      assert.strictEqual(rm1Json.path, "~/custom-bin/gh")
      assert.isFalse(existsSync(customShimPath))
      assert.strictEqual(typeof rm1Json.backupPath, "string")
      const backupAbs = rm1Json.backupPath.replace(/^~\//, `${m.home}/`)
      assert.isTrue(existsSync(backupAbs))
      assert.strictEqual(statSync(dirname(backupAbs)).mode & 0o777, 0o700)
      assert.strictEqual(statSync(backupAbs).mode & 0o777, 0o755)

      const rm2 = yield* setup(customLayer, ["--remove", "--dir", customDir])
      assert.strictEqual(rm2.code, 0, rm2.err.join("\n"))
      assert.include(rm2.out.join("\n"), "No managed gh shim")
    }),
  )

  it.effect("supports declining interactively and with --no-shim without writing, preserving destination user wrappers", () =>
    Effect.gen(function* () {
      const m = keyMachine()
      const destDir = join(m.home, ".local", "bin")
      const laterDir = join(m.home, "later-bin")
      const userWrapper = join(destDir, "gh")
      const laterGh = join(laterDir, "gh")
      const wrapperContent = "#!/bin/sh\n# user custom gh wrapper\nexec /usr/bin/gh \"$@\"\n"
      writeExec(userWrapper, wrapperContent)
      writeExec(laterGh, "#!/bin/sh\nexit 0\n")
      const pathWithWrapper = machineLayer(m.home, `${destDir}:${laterDir}:/usr/bin:/bin`)

      // --no-shim writes nothing, preserves the user's wrapper, and names it in the manual command.
      const declined = yield* setup(pathWithWrapper, ["--no-shim"])
      assert.strictEqual(declined.code, 0, declined.err.join("\n"))
      const declinedText = declined.out.join("\n")
      assert.include(declinedText, "Skipped installing the managed gh shim")
      assert.include(declinedText, "plain `gh` can run outside scro")
      assert.include(declinedText, formatGhManualCommand(userWrapper))
      assert.strictEqual(readFileSync(userWrapper, "utf8"), wrapperContent)

      // Interactive decline writes nothing either when ~/.local/bin/gh is absent.
      unlinkSync(userWrapper)
      const keys = scriptedKeys({ isTTY: true, confirmed: [false] })
      const declinedTty = yield* setup(pathWithWrapper, [], keys)
      assert.strictEqual(declinedTty.code, 0, declinedTty.err.join("\n"))
      assert.isFalse(existsSync(userWrapper))
      assert.include(declinedTty.out.join("\n"), formatGhManualCommand(laterGh))

      // Missing real gh on PATH prints install guidance and generic manual command.
      const missing = yield* setup(machineLayer(m.home, "/nonexistent-gh-bin"), ["--no-shim"])
      assert.strictEqual(missing.code, 0, missing.err.join("\n"))
      assert.include(missing.out.join("\n"), "https://cli.github.com")
      assert.include(missing.out.join("\n"), "scro run -- gh")
    }),
  )

  it.effect("requires explicit --shim or --no-shim noninteractively and rejects invalid flag combinations and --dir values", () =>
    Effect.gen(function* () {
      const m = keyMachine()
      const shimPath = join(m.home, ".local", "bin", "gh")

      const noChoice = yield* setup(m.layer, [])
      assert.strictEqual(noChoice.code, 1)
      assert.include(noChoice.err.join("\n"), "Noninteractive setup requires an explicit shim choice")
      assert.isFalse(existsSync(shimPath))

      const both = yield* setup(m.layer, ["--shim", "--no-shim"])
      assert.strictEqual(both.code, 1)
      assert.include(both.err.join("\n"), "at most one of --shim or --no-shim")

      const removeAndShim = yield* setup(m.layer, ["--remove", "--shim"])
      assert.strictEqual(removeAndShim.code, 1)
      assert.include(removeAndShim.err.join("\n"), "--remove cannot be combined")

      const relDir = yield* setup(m.layer, ["--shim", "--dir", "relative/bin"])
      assert.strictEqual(relDir.code, 1)
      assert.include(relDir.err.join("\n"), "must be an absolute path")

      const ctrlDir = yield* setup(m.layer, ["--shim", "--dir", "/tmp/bad\ndir"])
      assert.strictEqual(ctrlDir.code, 1)
      assert.include(ctrlDir.err.join("\n"), "without control characters")
    }),
  )

  it.effect("preserves pre-existing user gh wrappers, symlinks, modified shims, BOM files, and non-executable shims", () =>
    Effect.gen(function* () {
      const m = keyMachine()
      const shimPath = join(m.home, ".local", "bin", "gh")

      // 1. Pre-existing user gh wrapper (e.g. a custom gh-gateway wrapper) is untouched on both install and --remove.
      const userWrapper = "#!/bin/sh\n# custom user gh-gateway wrapper\nexec /usr/local/bin/gh-gateway \"$@\"\n"
      writeExec(shimPath, userWrapper)
      const insWrapper = yield* setup(m.layer, ["--shim"])
      assert.strictEqual(insWrapper.code, 1)
      assert.include(insWrapper.err.join("\n"), "not managed by scro")
      assert.strictEqual(readFileSync(shimPath, "utf8"), userWrapper)
      const rmWrapper = yield* setup(m.layer, ["--remove"])
      assert.strictEqual(rmWrapper.code, 1)
      assert.include(rmWrapper.err.join("\n"), "not managed by scro")
      assert.strictEqual(readFileSync(shimPath, "utf8"), userWrapper)

      // 2. Symlink at destination is refused without following.
      unlinkSync(shimPath)
      const symTarget = join(m.home, "real-gh-target")
      writeExec(symTarget, ghShimScript)
      symlinkSync(symTarget, shimPath)
      const insSym = yield* setup(m.layer, ["--shim"])
      assert.strictEqual(insSym.code, 1)
      assert.include(insSym.err.join("\n"), "is a symlink")
      assert.strictEqual(readlinkSync(shimPath), symTarget)
      const rmSym = yield* setup(m.layer, ["--remove"])
      assert.strictEqual(rmSym.code, 1)
      assert.include(rmSym.err.join("\n"), "is a symlink")
      assert.isTrue(lstatSync(shimPath).isSymbolicLink())

      // 3. User-modified managed shim and UTF-8 BOM variant are refused and preserved.
      unlinkSync(shimPath)
      const modified = `${ghShimScript}# local user tweak\n`
      writeExec(shimPath, modified)
      assert.strictEqual(classifyShimBytes(new TextEncoder().encode(modified), ghShimConfig)._tag, "Modified")
      const insMod = yield* setup(m.layer, ["--shim"])
      assert.strictEqual(insMod.code, 1)
      assert.include(insMod.err.join("\n"), "was modified after scro wrote it")
      assert.strictEqual(readFileSync(shimPath, "utf8"), modified)
      const rmMod = yield* setup(m.layer, ["--remove"])
      assert.strictEqual(rmMod.code, 1)
      assert.strictEqual(readFileSync(shimPath, "utf8"), modified)

      const bomBytes = Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), Buffer.from(ghShimScript, "utf8")])
      writeExec(shimPath, bomBytes)
      assert.strictEqual(classifyShimBytes(new Uint8Array(bomBytes), ghShimConfig)._tag, "Modified")
      const rmBom = yield* setup(m.layer, ["--remove"])
      assert.strictEqual(rmBom.code, 1)
      assert.isTrue(readFileSync(shimPath).equals(bomBytes))

      // 4. Non-executable byte-identical shim refuses --shim with chmod 755 fix, while --remove succeeds.
      writeExec(shimPath, ghShimScript, 0o444)
      const insNonExec = yield* setup(m.layer, ["--shim"])
      assert.strictEqual(insNonExec.code, 1)
      assert.include(insNonExec.err.join("\n"), `chmod 755 ${shimPath}`)
      assert.strictEqual(statSync(shimPath).mode & 0o777, 0o444)
      const rmNonExec = yield* setup(m.layer, ["--remove"])
      assert.strictEqual(rmNonExec.code, 0, rmNonExec.err.join("\n"))
      assert.isFalse(existsSync(shimPath))
    }),
  )

  it.effect("upgrades an unmodified prior shipped gh shim while preserving late writes and hard-linked inode permissions", () =>
    Effect.gen(function* () {
      const m = keyMachine()
      const shimPath = join(m.home, ".local", "bin", "gh")
      const olderShippedV0 = renderPosixShim({
        command: "gh",
        version: "v0",
        headerComment: ["Previous shipped gh shim v0."],
        missingTargetMessage: "scro: real gh CLI not found on PATH",
        execRealBlock: 'SCRO_GH_SHIM_ACTIVE=1 exec "$_scro" run -- "$_real" "$@"',
      })
      writeExec(shimPath, olderShippedV0, 0o755)
      const hardLink = join(m.home, "gh-hardlink")
      linkSync(shimPath, hardLink)
      const fd = openSync(shimPath, "a")
      const keys = scriptedKeys({ isTTY: false })
      try {
        const upgraded = yield* setupGhShim({
          remove: false,
          choice: "install",
          previousShipped: [olderShippedV0],
          hooks: {
            beforeLink: () => {
              writeSync(fd, "# late write during gh shim upgrade\n", null, "utf8")
            },
          },
        }).pipe(Effect.provide(m.layer), Effect.provide(keys.layer))
        assert.isUndefined(upgraded.refused)
        assert.strictEqual(upgraded.action, "replaced")
        assert.strictEqual(readFileSync(shimPath, "utf8"), ghShimScript)
        assert.strictEqual(statSync(hardLink).mode & 0o777, 0o755)
        assert.isDefined(upgraded.backupPath)
        const backupAbs = (upgraded.backupPath ?? "").replace(/^~\//, `${m.home}/`)
        assert.strictEqual(statSync(dirname(backupAbs)).mode & 0o777, 0o700)
        assert.strictEqual(statSync(backupAbs).ino, statSync(hardLink).ino)
        assert.include(readFileSync(backupAbs, "utf8"), "# late write during gh shim upgrade\n")
      } finally {
        closeSync(fd)
      }
    }),
  )
})

describe("managed gh shim runtime behavior", () => {
  it("resolves the real gh without selecting itself, symlinks, duplicate managed shims, or ./gh, and forwards args, stdio, cwd, and exit status", () => {
    withTempDir((tmp) => {
      const shimDir = join(tmp, "shim")
      const symDir = join(tmp, "sym")
      const dupDir = join(tmp, "dup")
      const scroDir = join(tmp, "scro-bin")
      const realDir = join(tmp, "real-bin")
      const projDir = join(tmp, "project")
      mkdirSync(projDir, { recursive: true })

      writePassThroughScro(scroDir)

      const shimPath = join(shimDir, "gh")
      writeExec(shimPath, ghShimScript)
      mkdirSync(symDir, { recursive: true })
      symlinkSync(shimPath, join(symDir, "gh"))
      writeExec(join(dupDir, "gh"), `#!/bin/sh\n${ghShimHeaderPrefix} v99\nexit 99\n`)

      // A ./gh file in cwd must never be chosen via empty PATH entries.
      writeExec(join(projDir, "gh"), "#!/bin/sh\necho WRONG_CWD_GH\nexit 88\n")

      const realGh = join(realDir, "gh")
      writeExec(
        realGh,
        [
          "#!/bin/sh",
          'printf "real=%s\\n" "$0"',
          'printf "cwd=%s\\n" "$(pwd)"',
          'printf "depth=%s\\n" "${SCRO_GH_SHIM_DEPTH:-}"',
          'printf "argc=%s\\n" "$#"',
          'for a in "$@"; do printf "arg=%s\\n" "$a"; done',
          'printf "stderr-line\\n" >&2',
          "exit 42",
        ].join("\n") + "\n",
      )

      const res = spawnSync(
        "/bin/sh",
        ["-c", 'exec gh pr view "127" --json "headRefOid,state" -- "spaced arg"'],
        {
          cwd: projDir,
          encoding: "utf8",
          env: {
            PATH: `${symDir}:${shimDir}::${dupDir}:${scroDir}:${realDir}:/usr/bin:/bin:`,
          },
        },
      )
      assert.strictEqual(res.status, 42, res.stderr)
      assert.strictEqual(res.stderr, "stderr-line\n")
      assert.strictEqual(
        res.stdout,
        [
          `real=${realGh}`,
          `cwd=${projDir}`,
          "depth=1",
          "argc=7",
          "arg=pr",
          "arg=view",
          "arg=127",
          "arg=--json",
          "arg=headRefOid,state",
          "arg=--",
          "arg=spaced arg",
          "",
        ].join("\n"),
      )
    })
  })

  it("fails closed on recursion, missing scro, and missing real gh", () => {
    withTempDir((tmp) => {
      const shimDir = join(tmp, "shim")
      const scroDir = join(tmp, "scro-bin")
      const cycleDir = join(tmp, "cycle-bin")
      const realDir = join(tmp, "real-bin")
      const shimPath = join(shimDir, "gh")
      writeExec(shimPath, ghShimScript)
      writePassThroughScro(scroDir)
      writeExec(join(realDir, "gh"), "#!/bin/sh\necho SHOULD_NOT_RUN\nexit 0\n")

      // 1. Pre-set recursion guard exits 126 without invoking scro or gh.
      const guard = spawnSync(shimPath, ["api", "user"], {
        encoding: "utf8",
        env: { PATH: `${shimDir}:${scroDir}:${realDir}:/usr/bin:/bin`, SCRO_GH_SHIM_ACTIVE: "1" },
      })
      assert.strictEqual(guard.status, 126)
      assert.include(guard.stderr, "recursion detected")
      assert.strictEqual(guard.stdout, "")

      // 2. External non-managed gh calling gh recursively (same args and mutating args) exits 126.
      writeExec(join(cycleDir, "gh"), '#!/bin/sh\nexec gh "$@"\n')
      const cycle = spawnSync(shimPath, ["api", "user"], {
        encoding: "utf8",
        env: { PATH: `${shimDir}:${scroDir}:${cycleDir}:/usr/bin:/bin` },
      })
      assert.strictEqual(cycle.status, 126)
      assert.include(cycle.stderr, "recursion detected")

      const mutCycleDir = join(tmp, "mut-cycle-bin")
      writeExec(join(mutCycleDir, "gh"), '#!/bin/sh\nexec gh --extra "$@"\n')
      const mutCycle = spawnSync(shimPath, ["api", "user"], {
        encoding: "utf8",
        env: { PATH: `${shimDir}:${scroDir}:${mutCycleDir}:/usr/bin:/bin` },
      })
      assert.strictEqual(mutCycle.status, 126)
      assert.include(mutCycle.stderr, "recursion detected")

      // 2b. Legitimate nested gh shell alias through the same PATH succeeds (including glob metacharacters and
      // large multi-argument payloads exceeding Linux's 128 KiB per-string exec limit), exports only bounded
      // fingerprints (never raw sensitive option values) to the inherited environment, and refuses self-recursive aliases.
      const aliasDir = join(tmp, "alias-bin")
      const secretArgSentinel = "sensitive-option-value-never-in-env-98765"
      const bigChunk = "x".repeat(20_000)
      writeExec(
        join(aliasDir, "gh"),
        [
          "#!/bin/sh",
          'if [ "${1:-}" = "whoami-alias" ]; then',
          '  exec /bin/sh -c \'exec gh api user --jq "$1" --body "$2"\' _ "${2:-.login}" "${3:-}"',
          "fi",
          'if [ "${1:-}" = "big-alias" ]; then',
          "  shift",
          '  exec /bin/sh -c \'exec gh api-big "$@"\' _ "$@"',
          "fi",
          'if [ "${1:-}" = "self-loop" ]; then',
          '  exec /bin/sh -c \'exec gh self-loop\'',
          "fi",
          'total_bytes=0',
          'for _x in "$@"; do total_bytes=$((total_bytes + ${#_x})); done',
          'printf "nested=%s depth=%s f1=%s f2=%s argc=%s bytes=%s\\n" "$0" "${SCRO_GH_SHIM_DEPTH:-}" "${SCRO_GH_SHIM_FRAME_1:-}" "${SCRO_GH_SHIM_FRAME_2:-}" "$#" "$total_bytes"',
        ].join("\n") + "\n",
      )
      const aliasRes = spawnSync("/bin/sh", ["-c", `exec gh whoami-alias "a*b?c[1]" "${secretArgSentinel}"`], {
        encoding: "utf8",
        env: { PATH: `${shimDir}:${scroDir}:${aliasDir}:/usr/bin:/bin` },
      })
      assert.strictEqual(aliasRes.status, 0, aliasRes.stderr)
      assert.include(aliasRes.stdout, `nested=${join(aliasDir, "gh")} depth=2 `)
      assert.notInclude(aliasRes.stdout, secretArgSentinel, "raw argument values must never appear in inherited frame env vars")
      const f1Match = /f1=([^\s]+)/.exec(aliasRes.stdout)
      const f2Match = /f2=([^\s]+)/.exec(aliasRes.stdout)
      assert.match(f1Match?.[1] ?? "", /^s256:[0-9a-f]{64}$/)
      assert.match(f2Match?.[1] ?? "", /^s256:[0-9a-f]{64}$/)
      assert.notStrictEqual(f1Match?.[1], f2Match?.[1])

      // 8 arguments of 20 KiB each = 160 KiB total (> 128 KiB MAX_ARG_STRLEN per-string execve limit on Linux).
      const bigArgs = [bigChunk, bigChunk, bigChunk, bigChunk, bigChunk, bigChunk, bigChunk, bigChunk]
      const bigRes = spawnSync(shimPath, ["big-alias", ...bigArgs], {
        encoding: "utf8",
        env: { PATH: `${shimDir}:${scroDir}:${aliasDir}:/usr/bin:/bin` },
      })
      assert.strictEqual(bigRes.status, 0, bigRes.stderr)
      assert.include(bigRes.stdout, `nested=${join(aliasDir, "gh")} depth=2 `)
      assert.include(bigRes.stdout, `argc=9 bytes=${"api-big".length + 8 * bigChunk.length}`)

      const selfLoopRes = spawnSync("/bin/sh", ["-c", "exec gh self-loop"], {
        encoding: "utf8",
        env: { PATH: `${shimDir}:${scroDir}:${aliasDir}:/usr/bin:/bin` },
      })
      assert.strictEqual(selfLoopRes.status, 126)
      assert.include(selfLoopRes.stderr, "recursion detected")

      // 3. Missing scro fails closed with 127 and never runs real gh directly.
      const noScro = spawnSync(shimPath, ["api", "user"], {
        encoding: "utf8",
        env: { PATH: `${shimDir}:${realDir}:/usr/bin:/bin` },
      })
      assert.strictEqual(noScro.status, 127)
      assert.include(noScro.stderr, "scro command not found")
      assert.strictEqual(noScro.stdout, "")

      // 4. Missing real gh exits 127 with install guidance (isolated PATH without any host gh).
      const noGhIsolated = spawnSync("/bin/sh", [shimPath, "api", "user"], {
        encoding: "utf8",
        env: { PATH: `${shimDir}:${scroDir}` },
      })
      assert.strictEqual(noGhIsolated.status, 127)
      assert.include(noGhIsolated.stderr, "real gh CLI not found")
      assert.include(noGhIsolated.stderr, "https://cli.github.com")
    })
  })

  it("uses only fixed-path trusted SHA-256 helpers in a clean child environment, never invokes PATH decoys, and fails closed when missing or failing", () => {
    withTempDir((tmp) => {
      const shimDir = join(tmp, "shim")
      const decoyDir = join(tmp, "decoy-bin")
      const scroDir = join(tmp, "scro-bin")
      const realDir = join(tmp, "real-bin")
      const decoyMarker = join(tmp, "decoy-invoked")
      const realMarker = join(tmp, "real-invoked")

      writePassThroughScro(scroDir)
      writeExec(
        join(realDir, "gh"),
        `#!/bin/sh\nprintf 'ran\\n' > '${realMarker.replaceAll("'", "'\\''")}'\nprintf 'f1=%s caller=%s\\n' "\${SCRO_GH_SHIM_FRAME_1:-}" "\${SCRO_CALLER_ENV_SENTINEL:-}"\n`,
      )

      // Inert PATH decoys placed ahead of everything else on PATH.
      for (const name of ["env", "sha256sum", "shasum", "openssl", "cksum"]) {
        writeExec(
          join(decoyDir, name),
          `#!/bin/sh\nprintf '%s\\n' '${name}' >> '${decoyMarker.replaceAll("'", "'\\''")}'\nprintf '%064d  -\\n' 0\n`,
        )
      }

      // 1. Shipped ghShimScript ignores all PATH decoys and produces a validated s256:<64-hex> frame while preserving caller env for gh.
      const shippedShim = join(shimDir, "gh")
      writeExec(shippedShim, ghShimScript)
      const normalRes = spawnSync(shippedShim, ["api", "user", "--body", "sensitive-decoy-check"], {
        encoding: "utf8",
        env: {
          PATH: `${decoyDir}:${shimDir}:${scroDir}:${realDir}:/usr/bin:/bin`,
          SCRO_CALLER_ENV_SENTINEL: "keep-for-managed-command",
          PERL5OPT: "-MNonexistentModule",
          PERL5LIB: decoyDir,
          PERLLIB: decoyDir,
          OPENSSL_CONF: join(tmp, "nonexistent-openssl.cnf"),
          OPENSSL_MODULES: decoyDir,
          OPENSSL_ENGINES: decoyDir,
        },
      })
      assert.strictEqual(normalRes.status, 0, normalRes.stderr)
      assert.isFalse(existsSync(decoyMarker), "PATH env/hash decoys must never be invoked")
      assert.match(normalRes.stdout.trim(), /^f1=s256:[0-9a-f]{64} caller=keep-for-managed-command$/)
      unlinkSync(realMarker)

      // Helper to build a gh shim using the shared renderNestedFrameGuard with controlled fixed-path tool definitions.
      const makeGuardedShim = (name: string, tools: Parameters<typeof renderNestedFrameGuard>[1]) => {
        const p = join(tmp, name, "gh")
        writeExec(
          p,
          renderPosixShim({
            command: "gh",
            version: "v1-test",
            headerComment: ["Test gh shim for trusted SHA-256 helper boundaries."],
            missingTargetMessage: "scro: real gh CLI not found on PATH",
            execRealBlock: `${renderNestedFrameGuard("gh", tools)}\nexec "$_scro" run -- "$_real" "$@"`,
          }),
        )
        return p
      }

      // 2. Clean child environment control: caller-controlled interpreter/crypto variables never reach the hash helper,
      // while the calling environment is preserved for the managed command.
      const helperEnvDump = join(tmp, "helper-env.txt")
      const inspectHex = "abcdef0123456789".repeat(4)
      const inspectTool = join(tmp, "tools", "inspect-env-sha256")
      writeExec(
        inspectTool,
        [
          "#!/bin/sh",
          `{`,
          `  printf 'PATH=%s\\n' "\${PATH:-}"`,
          `  printf 'LC_ALL=%s\\n' "\${LC_ALL:-}"`,
          `  printf 'PERL5OPT=%s\\n' "\${PERL5OPT:-}"`,
          `  printf 'PERL5LIB=%s\\n' "\${PERL5LIB:-}"`,
          `  printf 'PERLLIB=%s\\n' "\${PERLLIB:-}"`,
          `  printf 'OPENSSL_CONF=%s\\n' "\${OPENSSL_CONF:-}"`,
          `  printf 'OPENSSL_MODULES=%s\\n' "\${OPENSSL_MODULES:-}"`,
          `  printf 'OPENSSL_ENGINES=%s\\n' "\${OPENSSL_ENGINES:-}"`,
          `  printf 'SCRO_CALLER_ENV_SENTINEL=%s\\n' "\${SCRO_CALLER_ENV_SENTINEL:-}"`,
          `} > '${helperEnvDump.replaceAll("'", "'\\''")}'`,
          `printf '%s  -\\n' '${inspectHex}'`,
        ].join("\n") + "\n",
      )
      const inspectShim = makeGuardedShim("inspect-env-shim", {
        trustedSha256Tools: [{ path: inspectTool, args: [], outputFormat: "first" }],
      })
      const inspectRes = spawnSync(inspectShim, ["api", "user", "--body", "sensitive-env-check"], {
        encoding: "utf8",
        env: {
          PATH: `${decoyDir}:${dirname(inspectShim)}:${scroDir}:${realDir}:/usr/bin:/bin`,
          SCRO_CALLER_ENV_SENTINEL: "caller-preserved",
          PERL5OPT: "-MScroInertCheck",
          PERL5LIB: decoyDir,
          PERLLIB: decoyDir,
          OPENSSL_CONF: join(tmp, "bad-openssl.cnf"),
          OPENSSL_MODULES: decoyDir,
          OPENSSL_ENGINES: decoyDir,
        },
      })
      assert.strictEqual(inspectRes.status, 0, inspectRes.stderr)
      assert.strictEqual(inspectRes.stdout.trim(), `f1=s256:${inspectHex} caller=caller-preserved`)
      assert.isFalse(existsSync(decoyMarker))
      assert.strictEqual(
        readFileSync(helperEnvDump, "utf8"),
        [
          "PATH=/usr/bin:/bin",
          "LC_ALL=C",
          "PERL5OPT=",
          "PERL5LIB=",
          "PERLLIB=",
          "OPENSSL_CONF=",
          "OPENSSL_MODULES=",
          "OPENSSL_ENGINES=",
          "SCRO_CALLER_ENV_SENTINEL=",
          "",
        ].join("\n"),
      )
      unlinkSync(realMarker)

      // 2b. When /usr/bin/shasum is installed on the host, verify an inert Perl startup module in PERL5LIB/PERL5OPT is never loaded.
      if (existsSync("/usr/bin/shasum")) {
        const perlModDir = join(tmp, "perl-inert")
        const perlLoadedMarker = join(tmp, "perl-module-loaded")
        mkdirSync(perlModDir, { recursive: true })
        writeFileSync(
          join(perlModDir, "ScroInertCheck.pm"),
          `package ScroInertCheck;\nopen my $fh, ">", ${JSON.stringify(perlLoadedMarker)} or die;\nprint $fh "loaded\\n";\nclose $fh;\n1;\n`,
        )
        const shasumShim = makeGuardedShim("shasum-env-shim", {
          trustedSha256Tools: [{ path: "/usr/bin/shasum", args: ["-a", "256"], outputFormat: "first" }],
        })
        const shasumRes = spawnSync(shasumShim, ["api", "user", "--body", "sensitive-perl-check"], {
          encoding: "utf8",
          env: {
            PATH: `${decoyDir}:${dirname(shasumShim)}:${scroDir}:${realDir}:/usr/bin:/bin`,
            SCRO_CALLER_ENV_SENTINEL: "shasum-caller-ok",
            PERL5LIB: perlModDir,
            PERLLIB: perlModDir,
            PERL5OPT: "-MScroInertCheck",
          },
        })
        assert.strictEqual(shasumRes.status, 0, shasumRes.stderr)
        assert.match(shasumRes.stdout.trim(), /^f1=s256:[0-9a-f]{64} caller=shasum-caller-ok$/)
        assert.isFalse(existsSync(perlLoadedMarker), "PERL5OPT/PERL5LIB must not load caller Perl code into /usr/bin/shasum")
        assert.isFalse(existsSync(decoyMarker))
        unlinkSync(realMarker)
      }

      // 3. When no trusted fixed-path env or SHA-256 helper is available, fail closed with 127 without invoking PATH decoys, scro, or gh.
      const missingEnvShim = makeGuardedShim("missing-env-shim", {
        trustedEnvPaths: [join(tmp, "nonexistent", "env")],
      })
      const missingEnvRes = spawnSync(missingEnvShim, ["api", "user"], {
        encoding: "utf8",
        env: { PATH: `${decoyDir}:${dirname(missingEnvShim)}:${scroDir}:${realDir}:/usr/bin:/bin` },
      })
      assert.strictEqual(missingEnvRes.status, 127)
      assert.include(missingEnvRes.stderr, "requires a trusted system env tool")
      assert.isFalse(existsSync(decoyMarker), "PATH env decoy must never be invoked when fixed-path env is missing")
      assert.isFalse(existsSync(realMarker))

      const missingShim = makeGuardedShim("missing-hash-shim", {
        trustedSha256Tools: [{ path: join(tmp, "nonexistent", "sha256sum"), args: [], outputFormat: "first" }],
      })
      const missingRes = spawnSync(missingShim, ["api", "user", "--body", "sensitive-missing-check"], {
        encoding: "utf8",
        env: { PATH: `${decoyDir}:${dirname(missingShim)}:${scroDir}:${realDir}:/usr/bin:/bin` },
      })
      assert.strictEqual(missingRes.status, 127)
      assert.include(missingRes.stderr, "requires a trusted system SHA-256 tool")
      assert.isFalse(existsSync(decoyMarker), "PATH hash decoys must never be invoked when fixed-path tools are missing")
      assert.isFalse(existsSync(realMarker), "real gh must not run when trusted SHA-256 helper is missing")

      // 4. Helper exiting non-zero (even after printing 64 hex chars) fails closed with 126.
      const exitErrTool = join(tmp, "tools", "exit-err-sha256")
      writeExec(exitErrTool, "#!/bin/sh\nprintf '%064d  -\\n' 0\nexit 1\n")
      const exitErrShim = makeGuardedShim("exit-err-shim", {
        trustedSha256Tools: [{ path: exitErrTool, args: [], outputFormat: "first" }],
      })
      const exitErrRes = spawnSync(exitErrShim, ["api", "user"], {
        encoding: "utf8",
        env: { PATH: `${decoyDir}:${dirname(exitErrShim)}:${scroDir}:${realDir}:/usr/bin:/bin` },
      })
      assert.strictEqual(exitErrRes.status, 126)
      assert.include(exitErrRes.stderr, "failed to compute a valid SHA-256 frame fingerprint")
      assert.isFalse(existsSync(decoyMarker))
      assert.isFalse(existsSync(realMarker))

      // 5. Helper exiting 0 with empty, malformed, or multiline stdout fails closed with 126.
      for (const [label, script] of [
        ["empty", "#!/bin/sh\nexit 0\n"],
        ["short", "#!/bin/sh\nprintf 'abcd  -\\n'\n"],
        ["nonhex", "#!/bin/sh\nprintf 'zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz  -\\n'\n"],
        ["multiline", "#!/bin/sh\nprintf '%064d  -\\nextra\\n' 0\n"],
      ] as const) {
        const badTool = join(tmp, "tools", `bad-${label}-sha256`)
        writeExec(badTool, script)
        const badShim = makeGuardedShim(`bad-${label}-shim`, {
          trustedSha256Tools: [{ path: badTool, args: [], outputFormat: "first" }],
        })
        const badRes = spawnSync(badShim, ["api", "user"], {
          encoding: "utf8",
          env: { PATH: `${decoyDir}:${dirname(badShim)}:${scroDir}:${realDir}:/usr/bin:/bin` },
        })
        assert.strictEqual(badRes.status, 126, `expected ${label} hash helper output to fail closed`)
        assert.include(badRes.stderr, "failed to compute a valid SHA-256 frame fingerprint")
        assert.isFalse(existsSync(decoyMarker))
        assert.isFalse(existsSync(realMarker))
      }

      // 6. Verify outputFormat "last" extraction (openssl dgst -sha256 shape) and reject invalid tool/env paths.
      const lastHex = "0123456789abcdef".repeat(4)
      const opensslLikeTool = join(tmp, "tools", "openssl-like-sha256")
      writeExec(opensslLikeTool, `#!/bin/sh\nprintf 'SHA2-256(stdin)= %s\\n' '${lastHex}'\n`)
      const opensslLikeShim = makeGuardedShim("openssl-like-shim", {
        trustedSha256Tools: [{ path: opensslLikeTool, args: ["dgst", "-sha256"], outputFormat: "last" }],
      })
      const opensslLikeRes = spawnSync(opensslLikeShim, ["api", "user"], {
        encoding: "utf8",
        env: { PATH: `${decoyDir}:${dirname(opensslLikeShim)}:${scroDir}:${realDir}:/usr/bin:/bin`, SCRO_CALLER_ENV_SENTINEL: "ok" },
      })
      assert.strictEqual(opensslLikeRes.status, 0, opensslLikeRes.stderr)
      assert.strictEqual(opensslLikeRes.stdout.trim(), `f1=s256:${lastHex} caller=ok`)
      assert.isFalse(existsSync(decoyMarker))
      unlinkSync(realMarker)

      assert.throws(
        () => renderNestedFrameGuard("gh", { trustedSha256Tools: [{ path: "sha256sum", args: [], outputFormat: "first" }] }),
        /must be absolute/,
      )
      assert.throws(
        () => renderNestedFrameGuard("gh", { trustedSha256Tools: [{ path: "/tmp/a=b", args: [], outputFormat: "first" }] }),
        /must not contain '='/,
      )
      assert.throws(
        () => renderNestedFrameGuard("gh", { trustedEnvPaths: ["env"] }),
        /must be absolute/,
      )
    })
  })

  it("routes normal gh command and shell aliases through scro run while preserving saved-login discovery and local-only logout", { timeout: 35_000 }, async () => {
    const tmp = mkdtempSync(join(tmpdir(), "scro-gh-proxy-test-"))
    const ca = testProxyCA(["DNS:api.github.com"])
    const leaf = ca.leaves[0]
    if (leaf === undefined) throw new Error("missing test CA leaf")

    const seenConnects: Array<{ readonly target: string; readonly proxyAuth: string | undefined }> = []
    const seenApiRequests: Array<{ readonly path: string; readonly auth: string | undefined }> = []

    const proxyServer = createHttpServer((_req, res) => {
      res.writeHead(405)
      res.end()
    })
    proxyServer.on("connect", (req, clientSocket) => {
      clientSocket.on("error", () => {})
      seenConnects.push({
        target: req.url ?? "",
        proxyAuth: req.headers["proxy-authorization"],
      })
      if (req.url !== "api.github.com:443") {
        clientSocket.end("HTTP/1.1 502 Bad Gateway\r\n\r\n")
        return
      }
      clientSocket.write("HTTP/1.1 200 Connection Established\r\n\r\n")
      const tlsSocket = new TLSSocket(clientSocket, {
        isServer: true,
        secureContext: createSecureContext({ key: leaf.key, cert: `${leaf.cert}${ca.pem}` }),
      })
      let raw = ""
      tlsSocket.on("data", (chunk: Buffer) => {
        raw += chunk.toString("utf8")
        if (!raw.includes("\r\n\r\n")) return
        const lines = raw.split("\r\n")
        const reqLine = lines[0] ?? ""
        const reqPath = reqLine.split(" ")[1] ?? ""
        const authHeader = lines.find((line) => line.toLowerCase().startsWith("authorization:"))
        const auth = authHeader === undefined ? undefined : authHeader.slice(authHeader.indexOf(":") + 1).trim()
        seenApiRequests.push({ path: reqPath, auth })
        const body = JSON.stringify({ login: "synthetic-octocat" })
        tlsSocket.end(
          `HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: ${Buffer.byteLength(body)}\r\nConnection: close\r\n\r\n${body}`,
        )
      })
      tlsSocket.on("error", () => clientSocket.destroy())
    })

    let killSpawned: (() => void) | undefined
    await new Promise<void>((resolveListen) => proxyServer.listen(0, "127.0.0.1", resolveListen))
    try {
      const address = proxyServer.address()
      const port = typeof address === "object" && address !== null ? address.port : 0

      const home = join(tmp, "home")
      const projDir = join(tmp, "checkout")
      const scroDir = join(home, ".config", "scro")
      const shimDir = join(home, ".local", "bin")
      const cliBinDir = join(tmp, "cli-bin")
      const realDir = join(tmp, "real-gh-bin")
      mkdirSync(scroDir, { recursive: true, mode: 0o700 })
      mkdirSync(projDir, { recursive: true })
      mkdirSync(realDir, { recursive: true })
      chmodSync(scroDir, 0o700)

      const caFile = join(scroDir, "ca-bundle.pem")
      writeFileSync(caFile, ca.pem, { mode: 0o644 })
      const envFile = join(scroDir, "env")
      writeFileSync(
        envFile,
        [
          `export HTTPS_PROXY=http://testbox:scro_synthetic_token@127.0.0.1:${port}`,
          `export SSL_CERT_FILE='${caFile.replaceAll("'", "'\\''")}'`,
          "export GH_TOKEN=scro-github-synthetic1",
          "",
        ].join("\n"),
        { mode: 0o600 },
      )
      chmodSync(envFile, 0o600)

      const bunPath = realBunPath()
      const scroBinTs = resolve(import.meta.dirname, "../bin.ts")
      writeExec(
        join(cliBinDir, "scro"),
        `#!/bin/sh\nexec '${bunPath.replaceAll("'", "'\\''")}' --config=/dev/null --no-env-file '${scroBinTs.replaceAll("'", "'\\''")}' "$@"\n`,
      )

      // Synthetic real gh executable modeling:
      // - a saved local login (stored in `savedLoginFile`, mimicking keyring/hosts storage)
      // - `gh auth token` returning GH_TOKEN if set, else the saved login (matching real gh precedence)
      // - `gh auth logout` refusing while GH_TOKEN is set and clearing the saved login locally only on `--no-revoke`
      // - a shell alias (`gh whoami-alias`) invoking ordinary `gh api user` through the same PATH
      // - ordinary `gh api user` calling https://api.github.com/user via HTTPS_PROXY + SSL_CERT_FILE + GH_TOKEN
      const savedLoginFile = join(tmp, "gh-saved-keyring-token")
      const syntheticSavedLogin = ["gho", "syntheticSavedLoginFixture0000000000"].join("_")
      writeFileSync(savedLoginFile, `${syntheticSavedLogin}\n`, { mode: 0o600 })

      const realGhScript = join(realDir, "gh-impl.mjs")
      writeFileSync(
        realGhScript,
        [
          'import { existsSync, readFileSync, unlinkSync } from "node:fs"',
          'import { spawnSync } from "node:child_process"',
          `const savedPath = ${JSON.stringify(savedLoginFile)}`,
          'const args = process.argv.slice(2)',
          'if (args[0] === "auth" && args[1] === "token") {',
          '  if (process.env.GH_TOKEN) { console.log(process.env.GH_TOKEN); process.exit(0) }',
          '  if (existsSync(savedPath)) { console.log(readFileSync(savedPath, "utf8").trim()); process.exit(0) }',
          '  process.exit(1)',
          '}',
          'if (args[0] === "auth" && args[1] === "logout") {',
          '  if (process.env.GH_TOKEN) {',
          '    console.error("The value of the GH_TOKEN environment variable is being used for authentication.")',
          '    process.exit(1)',
          '  }',
          '  // Model pflag effective Boolean parsing (last occurrence wins, strconv.ParseBool spellings).',
          '  const parsePflagBool = (v) => {',
          '    if (["1", "t", "T", "true", "TRUE", "True"].includes(v)) return true',
          '    if (["0", "f", "F", "false", "FALSE", "False"].includes(v)) return false',
          '    return undefined',
          '  }',
          '  let effectiveNoRevoke = false',
          '  for (let i = 2; i < args.length; i += 1) {',
          '    const a = args[i]',
          '    if (a === "--") break',
          '    if (a === "-h" || a === "--hostname" || a === "-u" || a === "--user") { i += 1; continue }',
          '    if (a === "--no-revoke") { effectiveNoRevoke = true; continue }',
          '    if (a.startsWith("--no-revoke=")) {',
          '      const parsed = parsePflagBool(a.slice("--no-revoke=".length))',
          '      if (parsed === undefined) { console.error("invalid boolean value"); process.exit(1) }',
          '      effectiveNoRevoke = parsed',
          '    }',
          '  }',
          '  if (!effectiveNoRevoke) { console.error("network revoke attempted without effective --no-revoke"); process.exit(1) }',
          '  if (existsSync(savedPath)) unlinkSync(savedPath)',
          '  console.log("Logged out locally")',
          '  process.exit(0)',
          '}',
          'if (args[0] === "whoami-alias") {',
          '  const child = spawnSync("/bin/sh", ["-c", "exec gh api user"], { stdio: "inherit", env: process.env })',
          '  process.exit(child.status ?? 1)',
          '}',
          'const main = async () => {',
          '  const res = await fetch("https://api.github.com/user", {',
          '    headers: { Authorization: `token ${process.env.GH_TOKEN ?? ""}` },',
          '  })',
          '  const data = await res.json()',
          '  console.log(JSON.stringify({ status: res.status, cwd: process.cwd(), args, data }))',
          '}',
          'main().catch((err) => { console.error(err); process.exit(1) })',
        ].join("\n") + "\n",
      )
      const realGh = join(realDir, "gh")
      writeExec(
        realGh,
        `#!/bin/sh\nexec '${bunPath.replaceAll("'", "'\\''")}' --config=/dev/null --no-env-file '${realGhScript.replaceAll("'", "'\\''")}' "$@"\n`,
      )

      // Place a decoy ./gh in projDir and include relative `.` ahead of shimDir/realDir in inspection PATH
      // to verify local credential inspection and cleanup exclude relative PATH entries.
      writeExec(join(projDir, "gh"), "#!/bin/sh\necho DECOY_RELATIVE_GH\nexit 88\n")

      // Install via real `scro setup gh --shim` into ~/.local/bin/gh.
      const pathEnv = `${shimDir}:${cliBinDir}:${realDir}:/usr/bin:/bin`
      const pathWithRelative = `.:${pathEnv}`
      const setupLayer = Layer.succeed(
        AgentMachine,
        AgentMachine.of({ cwd: projDir, home, etc: "/etc", env: { HOME: home, PATH: pathWithRelative, NO_PROXY: "" } }),
      )
      const installed = await spawnAsync(join(cliBinDir, "scro"), ["setup", "gh", "--shim"], {
        cwd: projDir,
        timeoutMs: 12_000,
        onSpawn: (killGroup) => {
          killSpawned = killGroup
        },
        env: { HOME: home, PATH: pathEnv, NO_PROXY: "" },
      })
      assert.strictEqual(installed.status, 0, installed.stderr)
      const shimPath = join(shimDir, "gh")
      assert.isTrue(existsSync(shimPath))
      assert.strictEqual(readFileSync(shimPath, "utf8"), ghShimScript)

      // 1. Saved-login discovery ignores relative `.` and the managed shim, flags the real gh login without leaking the secret,
      // and prints remediation naming the resolved real gh executable with all token vars unset and --no-revoke.
      const discoveredBefore = await Effect.runPromise(ghSource.discover({ paths: [] }).pipe(Effect.provide(setupLayer)))
      assert.deepStrictEqual(discoveredBefore.candidates, [])
      assert.isDefined(discoveredBefore.leftBehind)
      assert.strictEqual(discoveredBefore.leftBehind?.length, 1)
      assert.strictEqual(discoveredBefore.leftBehind?.[0]?.name, realGh)
      assert.notInclude(discoveredBefore.leftBehind?.[0]?.reason ?? "", syntheticSavedLogin)
      assert.include(
        discoveredBefore.leftBehind?.[0]?.reason ?? "",
        `env -u GH_TOKEN -u GITHUB_TOKEN -u GH_ENTERPRISE_TOKEN -u GITHUB_ENTERPRISE_TOKEN ${realGh} auth logout --no-revoke --hostname github.com`,
      )
      const doctorBefore = await Effect.runPromise(runDoctor.pipe(Effect.provide(setupLayer)))
      const ghFinding = doctorBefore.find((f) => f.source === "gh auth token" && f.name === realGh && f.note !== true)
      assert.isDefined(ghFinding, `expected scro doctor to report saved gh login at ${realGh}, got ${JSON.stringify(doctorBefore)}`)
      assert.notInclude(JSON.stringify(doctorBefore), syntheticSavedLogin)
      const printedFix = ghFinding?.fix ?? ""
      const remediationMatch = /Then run (env -u [^\n,]+? auth logout --no-revoke --hostname github\.com)/.exec(printedFix)
      assert.isNotNull(remediationMatch, `expected executable remediation in doctor fix, got: ${printedFix}`)
      const printedCommand = remediationMatch?.[1] ?? ""

      // 2. Executing the exact printed doctor remediation clears the saved login even with all token variables set and shim+`.` on PATH.
      const ranRemediation = await spawnAsync("/bin/sh", ["-c", printedCommand], {
        cwd: projDir,
        timeoutMs: 12_000,
        onSpawn: (killGroup) => {
          killSpawned = killGroup
        },
        env: {
          HOME: home,
          PATH: pathWithRelative,
          NO_PROXY: "",
          GH_TOKEN: "scro-github-synthetic1",
          GITHUB_TOKEN: "scro-github-synthetic2",
          GH_ENTERPRISE_TOKEN: "scro-github-synthetic3",
          GITHUB_ENTERPRISE_TOKEN: "scro-github-synthetic4",
        },
      })
      assert.strictEqual(ranRemediation.status, 0, ranRemediation.stderr)
      assert.notInclude(ranRemediation.stdout, "DECOY_RELATIVE_GH")
      assert.isFalse(existsSync(savedLoginFile))
      const doctorAfterRemediation = await Effect.runPromise(runDoctor.pipe(Effect.provide(setupLayer)))
      assert.isFalse(
        doctorAfterRemediation.some((f) => f.source === "gh auth token" && f.note !== true),
        `expected no saved gh login after running printed doctor remediation, got ${JSON.stringify(doctorAfterRemediation)}`,
      )

      // 3. Relative decoy WITHOUT a managed shim: printed cleanup still binds to the resolved absolute realGh (never bare `gh` or `./gh`).
      writeFileSync(savedLoginFile, `${syntheticSavedLogin}\n`, { mode: 0o600 })
      const unshimmedLayer = Layer.succeed(
        AgentMachine,
        AgentMachine.of({ cwd: projDir, home, etc: "/etc", env: { HOME: home, PATH: `.:${realDir}:/usr/bin:/bin`, NO_PROXY: "" } }),
      )
      const unshimmedDoctor = await Effect.runPromise(runDoctor.pipe(Effect.provide(unshimmedLayer)))
      const unshimmedFinding = unshimmedDoctor.find((f) => f.source === "gh auth token" && f.name === realGh && f.note !== true)
      assert.isDefined(unshimmedFinding)
      const unshimmedMatch = /Then run (env -u [^\n,]+? auth logout --no-revoke --hostname github\.com)/.exec(unshimmedFinding?.fix ?? "")
      assert.isNotNull(unshimmedMatch, `expected resolved-path remediation without shim, got: ${unshimmedFinding?.fix ?? ""}`)
      assert.include(unshimmedMatch?.[1] ?? "", realGh)
      const ranUnshimmed = await spawnAsync("/bin/sh", ["-c", unshimmedMatch?.[1] ?? ""], {
        cwd: projDir,
        timeoutMs: 12_000,
        onSpawn: (killGroup) => {
          killSpawned = killGroup
        },
        env: { HOME: home, PATH: `.:${realDir}:/usr/bin:/bin`, NO_PROXY: "", GH_TOKEN: "scro-github-synthetic1" },
      })
      assert.strictEqual(ranUnshimmed.status, 0, ranUnshimmed.stderr)
      assert.notInclude(ranUnshimmed.stdout, "DECOY_RELATIVE_GH")
      assert.isFalse(existsSync(savedLoginFile))

      // 4. Unresolved hosts.yml fallback (no real gh on any absolute PATH entry, only decoy `./gh` + managed shim):
      // doctor reports the hosts.yml bypass with no bare `gh auth logout` that could trigger shell PATH lookup.
      const ghConfigDir = join(home, ".config", "gh")
      mkdirSync(ghConfigDir, { recursive: true, mode: 0o700 })
      const hostsYmlPath = join(ghConfigDir, "hosts.yml")
      writeFileSync(hostsYmlPath, `github.com:\n    oauth_token: ${syntheticSavedLogin}\n    user: octo\n`, { mode: 0o600 })
      const unresolvedLayer = Layer.succeed(
        AgentMachine,
        AgentMachine.of({ cwd: projDir, home, etc: "/etc", env: { HOME: home, PATH: `.:${shimDir}`, NO_PROXY: "" } }),
      )
      const unresolvedDoctor = await Effect.runPromise(runDoctor.pipe(Effect.provide(unresolvedLayer)))
      const hostsFinding = unresolvedDoctor.find((f) => f.source === "~/.config/gh/hosts.yml" && f.note !== true)
      assert.isDefined(hostsFinding, `expected hosts.yml finding when no absolute gh is found, got ${JSON.stringify(unresolvedDoctor)}`)
      assert.notInclude(hostsFinding?.fix ?? "", " gh auth logout")
      assert.notInclude(JSON.stringify(unresolvedDoctor), syntheticSavedLogin)
      unlinkSync(hostsYmlPath)

      // 5. Every logout invocation through the managed shim itself (including `--no-revoke` and conflicting Boolean flags)
      // stays gated through `scro run` (never parses gh flags or bypasses scro run).
      writeFileSync(savedLoginFile, `${syntheticSavedLogin}\n`, { mode: 0o600 })
      for (const logoutArgs of [
        ["auth", "logout", "--hostname", "github.com"],
        ["auth", "logout", "--no-revoke", "--hostname", "github.com"],
        ["auth", "logout", "--no-revoke", "--no-revoke=false"],
        ["auth", "logout", "--no-revoke=true", "--no-revoke=0"],
      ]) {
        const gatedLogout = await spawnAsync(shimPath, logoutArgs, {
          cwd: projDir,
          timeoutMs: 12_000,
          onSpawn: (killGroup) => {
            killSpawned = killGroup
          },
          env: { HOME: home, PATH: pathEnv, NO_PROXY: "" },
        })
        assert.notStrictEqual(gatedLogout.status, 0, `expected ${logoutArgs.join(" ")} to route through scro run and fail with GH_TOKEN`)
        assert.include(gatedLogout.stderr, "GH_TOKEN", `expected scro run to set GH_TOKEN for ${logoutArgs.join(" ")}`)
        assert.isTrue(existsSync(savedLoginFile))
      }
      unlinkSync(savedLoginFile)

      // 4. Positive control: ordinary `gh api user` routes through scro run, synthetic TLS proxy, SSL_CERT_FILE, and GH_TOKEN placeholder.
      const res = await spawnAsync("/bin/sh", ["-c", "exec gh api user"], {
        cwd: projDir,
        timeoutMs: 12_000,
        onSpawn: (killGroup) => {
          killSpawned = killGroup
        },
        env: {
          HOME: home,
          PATH: pathEnv,
          NO_PROXY: "",
        },
      })

      assert.strictEqual(res.status, 0, res.stderr)
      const parsed = JSON.parse(res.stdout.trim())
      assert.strictEqual(parsed.status, 200)
      assert.strictEqual(parsed.cwd, projDir)
      assert.deepStrictEqual(parsed.args, ["api", "user"])
      assert.deepStrictEqual(parsed.data, { login: "synthetic-octocat" })

      // 5. Shell alias (`gh whoami-alias` -> `gh api user` through the same PATH) succeeds through scro run and the synthetic TLS proxy.
      const aliasProxyRes = await spawnAsync("/bin/sh", ["-c", "exec gh whoami-alias"], {
        cwd: projDir,
        timeoutMs: 12_000,
        onSpawn: (killGroup) => {
          killSpawned = killGroup
        },
        env: {
          HOME: home,
          PATH: pathEnv,
          NO_PROXY: "",
        },
      })
      assert.strictEqual(aliasProxyRes.status, 0, aliasProxyRes.stderr)
      const aliasParsed = JSON.parse(aliasProxyRes.stdout.trim())
      assert.strictEqual(aliasParsed.status, 200)
      assert.deepStrictEqual(aliasParsed.args, ["api", "user"])
      assert.deepStrictEqual(aliasParsed.data, { login: "synthetic-octocat" })

      assert.isTrue(
        seenConnects.some(
          (c) =>
            c.target === "api.github.com:443" &&
            c.proxyAuth === `Basic ${Buffer.from("testbox:scro_synthetic_token").toString("base64")}`,
        ),
        `expected CONNECT api.github.com:443 through proxy, got ${JSON.stringify(seenConnects)}`,
      )
      assert.deepStrictEqual(seenApiRequests, [
        { path: "/user", auth: "token scro-github-synthetic1" },
        { path: "/user", auth: "token scro-github-synthetic1" },
      ])
    } finally {
      killSpawned?.()
      proxyServer.closeAllConnections()
      await new Promise<void>((resolveClose) => proxyServer.close(() => resolveClose()))
      rmSync(tmp, { recursive: true, force: true })
    }
  })
})
