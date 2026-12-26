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
import { AgentMachine } from "../intake/source"
import { keyMachine } from "../keys/test-machine"
import { testProxyCA } from "../keys/test-proxy-listener"
import { runCli, scriptedKeys } from "../run-cli"
import {
  flyShimConfig,
  flyShimHeaderPrefix,
  flyShimScript,
  flyctlShimConfig,
  flyctlShimHeaderPrefix,
  flyctlShimScript,
  formatFlyManualCommand,
  setupFlyShim,
} from "./fly"
import { classifyShimBytes, renderNestedFrameGuard, renderPosixShim } from "./managed-shim"

const setup = (
  machine: Layer.Layer<AgentMachine>,
  args: ReadonlyArray<string>,
  keys = scriptedKeys({ isTTY: false }),
) => runCli({ url: "http://127.0.0.1:9", machine, keys: keys.layer }, "setup", "fly", ...args)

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
  if (found.status !== 0 || p === "") throw new Error("bun is required to run fly shim tests")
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
  const dir = mkdtempSync(join(tmpdir(), "scro-fly-shim-test-"))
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

describe("scro setup fly", () => {
  it.effect("offers both fly and flyctl shims interactively, installs on accept, reports shadowing and idempotency, and supports --dir, --json, and --remove", () =>
    Effect.gen(function* () {
      const m = keyMachine()
      const binDir = join(m.home, "vendor-bin")
      const realFlyctl = join(binDir, "flyctl")
      writeExec(realFlyctl, "#!/bin/sh\nexit 0\n")
      symlinkSync(realFlyctl, join(binDir, "fly"))

      // Single interactive prompt writes both ~/.local/bin/fly and ~/.local/bin/flyctl.
      const keys = scriptedKeys({ isTTY: true, confirmed: [true] })
      const first = yield* setup(machineLayer(m.home, `${binDir}:/usr/bin:/bin`), [], keys)
      assert.strictEqual(first.code, 0, first.err.join("\n"))
      const flyShimPath = join(m.home, ".local", "bin", "fly")
      const flyctlShimPath = join(m.home, ".local", "bin", "flyctl")
      assert.strictEqual(readFileSync(flyShimPath, "utf8"), flyShimScript)
      assert.strictEqual(readFileSync(flyctlShimPath, "utf8"), flyctlShimScript)
      assert.strictEqual(statSync(flyShimPath).mode & 0o777, 0o755)
      assert.strictEqual(statSync(flyctlShimPath).mode & 0o777, 0o755)
      assert.include(first.out.join("\n"), "Wrote the managed fly shim at ~/.local/bin/fly.")
      assert.include(first.out.join("\n"), "Wrote the managed flyctl shim at ~/.local/bin/flyctl.")
      assert.include(first.out.join("\n"), "Add ~/.local/bin before the real flyctl and fly binaries on PATH")

      // Second run with shim dir shadowed by binDir reports shadowing for both commands and keeps both unchanged.
      const shadowed = yield* setup(
        machineLayer(m.home, `${binDir}:${join(m.home, ".local", "bin")}:/usr/bin:/bin`),
        ["--shim"],
      )
      assert.strictEqual(shadowed.code, 0, shadowed.err.join("\n"))
      assert.include(shadowed.out.join("\n"), "already up to date")
      assert.include(shadowed.out.join("\n"), "so fly uses the managed shim")
      assert.include(shadowed.out.join("\n"), "so flyctl uses the managed shim")

      // Removing with --remove deletes both unmodified managed shims cleanly; second remove reports absent.
      const removed = yield* setup(machineLayer(m.home, `${join(m.home, ".local", "bin")}:${binDir}:/usr/bin:/bin`), [
        "--remove",
      ])
      assert.strictEqual(removed.code, 0, removed.err.join("\n"))
      assert.isFalse(existsSync(flyShimPath))
      assert.isFalse(existsSync(flyctlShimPath))
      assert.include(removed.out.join("\n"), "Removed the managed fly shim")
      assert.include(removed.out.join("\n"), "Removed the managed flyctl shim")

      const absent = yield* setup(machineLayer(m.home, `${binDir}:/usr/bin:/bin`), ["--remove"])
      assert.strictEqual(absent.code, 0, absent.err.join("\n"))
      assert.include(absent.out.join("\n"), "No managed fly or flyctl shims")

      // Custom --dir with --json returns structured output covering both shims.
      const customDir = join(m.home, "custom-bin")
      const customJson = yield* setup(machineLayer(m.home, `${customDir}:${binDir}:/usr/bin:/bin`), [
        "--shim",
        "--dir",
        customDir,
        "--json",
      ])
      assert.strictEqual(customJson.code, 0, customJson.err.join("\n"))
      const parsed = JSON.parse(customJson.out.join("\n"))
      assert.strictEqual(parsed.action, "wrote")
      assert.strictEqual(parsed.onPath, true)
      assert.strictEqual(parsed.shims.fly.action, "wrote")
      assert.strictEqual(parsed.shims.flyctl.action, "wrote")
      assert.strictEqual(readFileSync(join(customDir, "fly"), "utf8"), flyShimScript)
      assert.strictEqual(readFileSync(join(customDir, "flyctl"), "utf8"), flyctlShimScript)

      // Partial removal succeeds when only one shim remains.
      unlinkSync(join(customDir, "fly"))
      const partialRemove = yield* setup(machineLayer(m.home, `${customDir}:${binDir}:/usr/bin:/bin`), [
        "--remove",
        "--dir",
        customDir,
      ])
      assert.strictEqual(partialRemove.code, 0, partialRemove.err.join("\n"))
      assert.isFalse(existsSync(join(customDir, "flyctl")))
      assert.include(partialRemove.out.join("\n"), "Removed the managed flyctl shim")
    }),
  )

  it.effect("supports declining with --no-shim without writing, prefers flyctl for manual command, and rejects invalid flags/dirs", () =>
    Effect.gen(function* () {
      const m = keyMachine()
      const binDir = join(m.home, "vendor-bin")
      const realFlyctl = join(binDir, "flyctl")
      writeExec(realFlyctl, "#!/bin/sh\nexit 0\n")

      // Noninteractive without --shim or --no-shim fails closed and writes neither shim.
      const noChoice = yield* setup(machineLayer(m.home, `${binDir}:/usr/bin:/bin`), [])
      assert.strictEqual(noChoice.code, 1)
      assert.include(noChoice.err.join("\n"), "Pass --shim")
      assert.isFalse(existsSync(join(m.home, ".local", "bin", "fly")))
      assert.isFalse(existsSync(join(m.home, ".local", "bin", "flyctl")))

      // Interactive decline writes nothing and prints the manual command pointing at real flyctl.
      const declineKeys = scriptedKeys({ isTTY: true, confirmed: [false] })
      const declined = yield* setup(machineLayer(m.home, `${binDir}:/usr/bin:/bin`), [], declineKeys)
      assert.strictEqual(declined.code, 0, declined.err.join("\n"))
      assert.isFalse(existsSync(join(m.home, ".local", "bin", "fly")))
      assert.isFalse(existsSync(join(m.home, ".local", "bin", "flyctl")))
      assert.include(declined.out.join("\n"), "can run outside scro unless the environment is already set up for it")
      assert.include(declined.out.join("\n"), formatFlyManualCommand(realFlyctl))

      // --no-shim preserves an existing destination wrapper and still resolves real executables.
      const userWrapper = '#!/bin/sh\nexec /usr/local/bin/flyctl "$@"\n'
      const destFlyctl = join(m.home, ".local", "bin", "flyctl")
      writeExec(destFlyctl, userWrapper)
      const noShim = yield* setup(
        machineLayer(m.home, `${join(m.home, ".local", "bin")}:${binDir}:/usr/bin:/bin`),
        ["--no-shim"],
      )
      assert.strictEqual(noShim.code, 0, noShim.err.join("\n"))
      assert.strictEqual(readFileSync(destFlyctl, "utf8"), userWrapper)
      assert.include(noShim.out.join("\n"), formatFlyManualCommand(destFlyctl))

      // Flag conflicts and invalid --dir values fail closed.
      const both = yield* setup(m.layer, ["--shim", "--no-shim"])
      assert.strictEqual(both.code, 1)
      const rmShim = yield* setup(m.layer, ["--remove", "--shim"])
      assert.strictEqual(rmShim.code, 1)

      // Unsupported --table and conflicting --json --table fail before writing any shim.
      const mTable = keyMachine()
      const tableOnly = yield* setup(mTable.layer, ["--shim", "--table"])
      assert.strictEqual(tableOnly.code, 1)
      assert.include(tableOnly.err.join("\n"), "--table is for list replies")
      assert.strictEqual(tableOnly.out.length, 0)
      assert.isFalse(existsSync(join(mTable.home, ".local", "bin", "fly")))
      assert.isFalse(existsSync(join(mTable.home, ".local", "bin", "flyctl")))

      const jsonAndTable = yield* setup(mTable.layer, ["--shim", "--json", "--table"])
      assert.strictEqual(jsonAndTable.code, 1)
      assert.include(jsonAndTable.err.join("\n"), "--json and --table cannot be used together")
      assert.strictEqual(jsonAndTable.out.length, 0)
      assert.isFalse(existsSync(join(mTable.home, ".local", "bin", "fly")))

      const relDir = yield* setup(m.layer, ["--shim", "--dir", "relative/bin"])
      assert.strictEqual(relDir.code, 1)
      assert.include(relDir.err.join("\n"), "must be an absolute path")
      const ctrlDir = yield* setup(m.layer, ["--shim", "--dir", "/tmp/bad\ndir"])
      assert.strictEqual(ctrlDir.code, 1)
      assert.include(ctrlDir.err.join("\n"), "without control characters")
      const regularFile = join(m.home, "not-a-dir")
      writeFileSync(regularFile, "file\n")
      const danglingDir = join(m.home, "dangling-dir")
      symlinkSync(join(m.home, "missing-target"), danglingDir)
      for (const flag of ["--shim", "--no-shim"]) {
        const fileDir = yield* setup(m.layer, [flag, "--dir", regularFile])
        assert.strictEqual(fileDir.code, 1)
        assert.include(fileDir.err.join("\n"), "is not a directory")

        const brokenDir = yield* setup(m.layer, [flag, "--dir", danglingDir])
        assert.strictEqual(brokenDir.code, 1)
        assert.include(brokenDir.err.join("\n"), "is a broken symlink")

        const brokenAncestor = yield* setup(m.layer, [flag, "--dir", join(danglingDir, "nested")])
        assert.strictEqual(brokenAncestor.code, 1)
        assert.include(brokenAncestor.err.join("\n"), "has a broken symlink ancestor")
      }
    }),
  )

  it.effect("preserves pre-existing wrappers (such as Concourse fly), symlinks, modified shims, BOM files, concurrent replacements, and upgrades safely without half-writes", () =>
    Effect.gen(function* () {
      const m = keyMachine()
      const flyPath = join(m.home, ".local", "bin", "fly")
      const flyctlPath = join(m.home, ".local", "bin", "flyctl")

      // Pre-existing non-scro `fly` (e.g., Concourse CI fly) refuses install before touching flyctl.
      const concourseFly = '#!/bin/sh\n# concourse fly\necho concourse\n'
      writeExec(flyPath, concourseFly)
      const installRefusedFly = yield* setup(m.layer, ["--shim"])
      assert.strictEqual(installRefusedFly.code, 1)
      assert.include(installRefusedFly.err.join("\n"), "not managed by scro")
      assert.strictEqual(readFileSync(flyPath, "utf8"), concourseFly)
      assert.isFalse(existsSync(flyctlPath), "must not half-install flyctl when fly is unrelated")

      // Pre-existing non-scro `flyctl` refuses install before touching fly.
      unlinkSync(flyPath)
      const userFlyctl = '#!/bin/sh\nexec /usr/local/bin/flyctl "$@"\n'
      writeExec(flyctlPath, userFlyctl)
      const installRefusedFlyctl = yield* setup(m.layer, ["--shim"])
      assert.strictEqual(installRefusedFlyctl.code, 1)
      assert.include(installRefusedFlyctl.err.join("\n"), "not managed by scro")
      assert.strictEqual(readFileSync(flyctlPath, "utf8"), userFlyctl)
      assert.isFalse(existsSync(flyPath), "must not half-install fly when flyctl is unrelated")

      // Symlink pointing at an identical managed shim is refused and preserved on --remove.
      unlinkSync(flyctlPath)
      const symTarget = join(m.home, "real-fly-target")
      writeExec(symTarget, flyShimScript)
      symlinkSync(symTarget, flyPath)
      writeExec(flyctlPath, flyctlShimScript)
      const rmSym = yield* setup(m.layer, ["--remove"])
      assert.strictEqual(rmSym.code, 1)
      assert.strictEqual(readlinkSync(flyPath), symTarget)
      assert.isTrue(lstatSync(flyPath).isSymbolicLink())
      assert.strictEqual(readFileSync(flyctlPath, "utf8"), flyctlShimScript, "must not remove flyctl when fly is refused")

      // User-modified shim and UTF-8 BOM-prefixed shim are classified as Modified and preserved.
      unlinkSync(flyPath)
      const modified = `${flyShimScript}# user tweak\n`
      writeExec(flyPath, modified)
      assert.strictEqual(classifyShimBytes(new TextEncoder().encode(modified), flyShimConfig)._tag, "Modified")
      const rmMod = yield* setup(m.layer, ["--remove"])
      assert.strictEqual(rmMod.code, 1)
      assert.strictEqual(readFileSync(flyPath, "utf8"), modified)
      assert.strictEqual(readFileSync(flyctlPath, "utf8"), flyctlShimScript)

      unlinkSync(flyPath)
      const bom = Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), Buffer.from(flyctlShimScript, "utf8")])
      writeExec(flyctlPath, bom)
      assert.strictEqual(classifyShimBytes(new Uint8Array(bom), flyctlShimConfig)._tag, "Modified")
      const rmBom = yield* setup(m.layer, ["--remove"])
      assert.strictEqual(rmBom.code, 1)
      assert.isTrue(readFileSync(flyctlPath).equals(bom))

      // Byte-identical non-executable shim refuses install with chmod guidance.
      unlinkSync(flyctlPath)
      writeExec(flyPath, flyShimScript, 0o644)
      const nonExec = yield* setup(m.layer, ["--shim"])
      assert.strictEqual(nonExec.code, 1)
      assert.include(nonExec.err.join("\n"), "chmod 755")
      assert.isFalse(existsSync(flyctlPath))

      // Concurrent replacement during --remove is restored without clobbering.
      unlinkSync(flyPath)
      writeExec(flyPath, flyShimScript)
      writeExec(flyctlPath, flyctlShimScript)
      const keys = scriptedKeys({ isTTY: false })
      const concurrentWrapper = "#!/bin/sh\necho concurrent-flyctl\n"
      const rmRace = yield* setupFlyShim({
        remove: true,
        choice: "install",
        hooks: {
          flyctl: {
            beforeCapture: () => {
              unlinkSync(flyctlPath)
              writeExec(flyctlPath, concurrentWrapper)
            },
          },
        },
      }).pipe(Effect.provide(m.layer), Effect.provide(keys.layer))
      assert.isDefined(rmRace.refused)
      assert.include(rmRace.refused ?? "", "preserved the replacement file")
      assert.include(rmRace.refused ?? "", "already removed above")
      assert.strictEqual(readFileSync(flyctlPath, "utf8"), concurrentWrapper)

      // Upgrading prior shipped fly and flyctl shims preserves late writes and hard-linked alias permissions.
      unlinkSync(flyctlPath)
      const oldFly = renderPosixShim({
        command: "fly",
        version: "v0",
        headerComment: ["Previous shipped fly shim v0."],
        missingTargetMessage: "scro: real fly CLI not found",
        execRealBlock: 'exec "$_scro" run -- "$_real" "$@"',
      })
      const oldFlyctl = renderPosixShim({
        command: "flyctl",
        version: "v0",
        headerComment: ["Previous shipped flyctl shim v0."],
        missingTargetMessage: "scro: real flyctl CLI not found",
        execRealBlock: 'exec "$_scro" run -- "$_real" "$@"',
      })
      assert.isTrue(oldFly.includes(flyShimHeaderPrefix))
      assert.isTrue(oldFlyctl.includes(flyctlShimHeaderPrefix))
      writeExec(flyPath, oldFly)
      writeExec(flyctlPath, oldFlyctl)
      const flyHardLink = join(m.home, "fly-hardlink-alias")
      const flyctlHardLink = join(m.home, "flyctl-hardlink-alias")
      linkSync(flyPath, flyHardLink)
      linkSync(flyctlPath, flyctlHardLink)
      const flyFd = openSync(flyPath, "a")
      const flyctlFd = openSync(flyctlPath, "a")
      try {
        const upgraded = yield* setupFlyShim({
          remove: false,
          choice: "install",
          previousShipped: { fly: [oldFly], flyctl: [oldFlyctl] },
          hooks: {
            fly: {
              beforeLink: () => {
                writeSync(flyFd, "# late fly write\n", null, "utf8")
              },
            },
            flyctl: {
              beforeLink: () => {
                writeSync(flyctlFd, "# late flyctl write\n", null, "utf8")
              },
            },
          },
        }).pipe(Effect.provide(m.layer), Effect.provide(keys.layer))
        assert.isUndefined(upgraded.refused)
        assert.strictEqual(upgraded.action, "replaced")
        assert.strictEqual(readFileSync(flyPath, "utf8"), flyShimScript)
        assert.strictEqual(readFileSync(flyctlPath, "utf8"), flyctlShimScript)
        assert.strictEqual(statSync(flyHardLink).mode & 0o777, 0o755)
        assert.strictEqual(statSync(flyctlHardLink).mode & 0o777, 0o755)
        const flyBackup = (upgraded.backupPath ?? "").replace(/^~\//, `${m.home}/`)
        const flyctlBackup = (upgraded.flyctlBackupPath ?? "").replace(/^~\//, `${m.home}/`)
        assert.include(readFileSync(flyBackup, "utf8"), "# late fly write\n")
        assert.include(readFileSync(flyctlBackup, "utf8"), "# late flyctl write\n")
      } finally {
        closeSync(flyFd)
        closeSync(flyctlFd)
      }
    }),
  )
})

describe("managed fly and flyctl shim runtime behavior", () => {
  it("resolves flyctl before fly (avoiding non-Fly fly collisions), falls back to fly for fly only, prevents cwd/symlink/duplicate hijacking, and catches single and cross-command recursion", () => {
    withTempDir((tmp) => {
      const shimDir = join(tmp, "shim")
      const aliasShimDir = join(tmp, "alias-shim")
      const dupShimDir = join(tmp, "dup-shim")
      const scroDir = join(tmp, "scro-bin")
      const concourseDir = join(tmp, "concourse-bin")
      const realDir = join(tmp, "real-bin")
      const flyOnlyDir = join(tmp, "fly-only-bin")
      const workDir = join(tmp, "work")
      mkdirSync(workDir, { recursive: true })

      const flyShimPath = join(shimDir, "fly")
      const flyctlShimPath = join(shimDir, "flyctl")
      writeExec(flyShimPath, flyShimScript)
      writeExec(flyctlShimPath, flyctlShimScript)
      mkdirSync(aliasShimDir, { recursive: true })
      symlinkSync(flyShimPath, join(aliasShimDir, "fly"))
      symlinkSync(flyctlShimPath, join(aliasShimDir, "flyctl"))
      writeExec(join(dupShimDir, "fly"), flyShimScript)
      writeExec(join(dupShimDir, "flyctl"), flyctlShimScript)
      writePassThroughScro(scroDir)

      // Decoys in cwd must never be chosen when PATH includes empty entries.
      writeExec(join(workDir, "fly"), '#!/bin/sh\necho "CWD_HIJACK_FLY"\nexit 99\n')
      writeExec(join(workDir, "flyctl"), '#!/bin/sh\necho "CWD_HIJACK_FLYCTL"\nexit 99\n')

      // Colliding non-Fly `fly` earlier on PATH than real `flyctl`.
      writeExec(join(concourseDir, "fly"), '#!/bin/sh\necho "CONCOURSE_FLY"\nexit 98\n')

      // Real synthetic flyctl verifies forwarding of args, cwd, stdout, stderr, and exit status.
      const realFlyctl = join(realDir, "flyctl")
      writeExec(
        realFlyctl,
        [
          "#!/bin/sh",
          'printf "real=%s cwd=%s argc=%s\\n" "$0" "$PWD" "$#"',
          'for a in "$@"; do printf "arg=[%s]\\n" "$a"; done',
          'printf "err-line\\n" >&2',
          "exit 42",
        ].join("\n") + "\n",
      )

      // `fly` prefers real `flyctl` even when a colliding `fly` appears earlier on PATH.
      const flyRes = spawnSync(
        "/bin/sh",
        ["-c", 'exec fly machine exec m_1 "echo hi; uname" --app "my app"'],
        {
          cwd: workDir,
          encoding: "utf8",
          env: { PATH: `${aliasShimDir}:${shimDir}::${dupShimDir}:${scroDir}:${concourseDir}:${realDir}:/usr/bin:/bin:` },
        },
      )
      assert.strictEqual(flyRes.status, 42)
      assert.include(flyRes.stdout, `real=${realFlyctl} cwd=${workDir} argc=6`)
      assert.include(flyRes.stdout, "arg=[echo hi; uname]")
      assert.include(flyRes.stdout, "arg=[--app]\narg=[my app]")
      assert.notInclude(flyRes.stdout, "CONCOURSE_FLY")
      assert.notInclude(flyRes.stdout, "CWD_HIJACK")
      assert.strictEqual(flyRes.stderr.trim(), "err-line")

      // `flyctl` resolves real `flyctl` with the same forwarding guarantees.
      const flyctlRes = spawnSync("/bin/sh", ["-c", 'exec flyctl logs --no-tail --app "my app"'], {
        cwd: workDir,
        encoding: "utf8",
        env: { PATH: `${aliasShimDir}:${shimDir}::${dupShimDir}:${scroDir}:${concourseDir}:${realDir}:/usr/bin:/bin:` },
      })
      assert.strictEqual(flyctlRes.status, 42)
      assert.include(flyctlRes.stdout, `real=${realFlyctl} cwd=${workDir} argc=4`)
      assert.include(flyctlRes.stdout, "arg=[--app]\narg=[my app]")

      // When only `fly` exists (no `flyctl` on PATH), `fly` falls back to `fly` while `flyctl` fails closed with 127.
      const realFlyOnly = join(flyOnlyDir, "fly")
      writeExec(realFlyOnly, '#!/bin/sh\nprintf "fly-only=%s\\n" "$0"\n')
      const fallbackRes = spawnSync("/bin/sh", ["-c", "exec fly status"], {
        encoding: "utf8",
        env: { PATH: `${shimDir}:${scroDir}:${flyOnlyDir}:/usr/bin:/bin` },
      })
      assert.strictEqual(fallbackRes.status, 0, fallbackRes.stderr)
      assert.strictEqual(fallbackRes.stdout.trim(), `fly-only=${realFlyOnly}`)

      const noFlyctlFallback = spawnSync("/bin/sh", ["-c", "exec flyctl status"], {
        encoding: "utf8",
        env: { PATH: `${shimDir}:${scroDir}:${flyOnlyDir}:/usr/bin:/bin` },
      })
      assert.strictEqual(noFlyctlFallback.status, 127)
      assert.include(noFlyctlFallback.stderr, "real flyctl CLI not found")

      // Cross-command nesting (`fly` -> `flyctl` with different args) succeeds with hashed frames,
      // while cross-command cycles (`fly` -> `flyctl` -> `fly` same args) and self-loops fail closed with 126.
      const nestedDir = join(tmp, "nested-bin")
      const secretArgSentinel = "SCRO_SYNTH_FLY_ARG_SENTINEL_1"
      writeExec(
        join(nestedDir, "flyctl"),
        [
          "#!/bin/sh",
          'if [ "${1:-}" = "nested-to-flyctl" ]; then',
          '  exec /bin/sh -c \'exec flyctl status "$@"\' _ "$@"',
          "fi",
          'if [ "${1:-}" = "cross-cycle" ]; then',
          '  exec /bin/sh -c \'exec flyctl cross-cycle-hop\'',
          "fi",
          'if [ "${1:-}" = "cross-cycle-hop" ]; then',
          '  exec /bin/sh -c \'exec fly cross-cycle\'',
          "fi",
          'printf "nested=%s depth=%s f1=%s f2=%s\\n" "$0" "${SCRO_FLY_SHIM_DEPTH:-}" "${SCRO_FLY_SHIM_FRAME_1:-}" "${SCRO_FLY_SHIM_FRAME_2:-}"',
        ].join("\n") + "\n",
      )

      const nestedRes = spawnSync("/bin/sh", ["-c", `exec fly nested-to-flyctl "${secretArgSentinel}"`], {
        encoding: "utf8",
        env: { PATH: `${shimDir}:${scroDir}:${nestedDir}:/usr/bin:/bin` },
      })
      assert.strictEqual(nestedRes.status, 0, nestedRes.stderr)
      assert.include(nestedRes.stdout, `nested=${join(nestedDir, "flyctl")} depth=2 `)
      assert.notInclude(nestedRes.stdout, secretArgSentinel)
      const f1 = /f1=([^\s]+)/.exec(nestedRes.stdout)?.[1] ?? ""
      const f2 = /f2=([^\s]+)/.exec(nestedRes.stdout)?.[1] ?? ""
      assert.match(f1, /^s256:[0-9a-f]{64}$/)
      assert.match(f2, /^s256:[0-9a-f]{64}$/)
      assert.notStrictEqual(f1, f2)

      const crossCycleRes = spawnSync("/bin/sh", ["-c", "exec fly cross-cycle"], {
        encoding: "utf8",
        env: { PATH: `${shimDir}:${scroDir}:${nestedDir}:/usr/bin:/bin` },
      })
      assert.strictEqual(crossCycleRes.status, 126)
      assert.include(crossCycleRes.stderr, "recursion detected")

      // Either active flag stops both shims.
      const flyActiveOnFlyctl = spawnSync(flyctlShimPath, ["status"], {
        encoding: "utf8",
        env: { PATH: `${shimDir}:${scroDir}:${realDir}:/usr/bin:/bin`, SCRO_FLY_SHIM_ACTIVE: "1" },
      })
      assert.strictEqual(flyActiveOnFlyctl.status, 126)
      assert.include(flyActiveOnFlyctl.stderr, "recursion detected")

      const flyctlActiveOnFly = spawnSync(flyShimPath, ["status"], {
        encoding: "utf8",
        env: { PATH: `${shimDir}:${scroDir}:${realDir}:/usr/bin:/bin`, SCRO_FLYCTL_SHIM_ACTIVE: "1" },
      })
      assert.strictEqual(flyctlActiveOnFly.status, 126)
      assert.include(flyctlActiveOnFly.stderr, "recursion detected")

      // Missing scro fails closed with 127 without running real flyctl.
      const noScro = spawnSync(flyShimPath, ["status"], {
        encoding: "utf8",
        env: { PATH: `${shimDir}:${realDir}:/usr/bin:/bin` },
      })
      assert.strictEqual(noScro.status, 127)
      assert.include(noScro.stderr, "scro command not found")
      assert.strictEqual(noScro.stdout, "")

      // Missing both flyctl and fly exits 127 with Fly.io install guidance.
      const noFly = spawnSync("/bin/sh", [flyShimPath, "status"], {
        encoding: "utf8",
        env: { PATH: `${shimDir}:${scroDir}` },
      })
      assert.strictEqual(noFly.status, 127)
      assert.include(noFly.stderr, "real flyctl or fly CLI not found")
      assert.include(noFly.stderr, "https://fly.io/docs/flyctl/install/")
    })
  })

  it("ignores PATH env/hash decoys and clears interpreter/crypto startup variables before hashing while keeping caller env for flyctl", () => {
    withTempDir((tmp) => {
      const shimDir = join(tmp, "shim")
      const decoyDir = join(tmp, "decoy-bin")
      const scroDir = join(tmp, "scro-bin")
      const realDir = join(tmp, "real-bin")
      const decoyMarker = join(tmp, "decoy-invoked")

      writePassThroughScro(scroDir)
      writeExec(
        join(realDir, "flyctl"),
        '#!/bin/sh\nprintf "f1=%s caller=%s\\n" "${SCRO_FLY_SHIM_FRAME_1:-}" "${SCRO_CALLER_ENV_SENTINEL:-}"\n',
      )
      for (const name of ["env", "sha256sum", "shasum", "openssl", "cksum"]) {
        writeExec(
          join(decoyDir, name),
          `#!/bin/sh\nprintf '%s\\n' '${name}' >> '${decoyMarker.replaceAll("'", "'\\''")}'\nprintf '%064d  -\\n' 0\n`,
        )
      }
      const flyShimPath = join(shimDir, "fly")
      writeExec(flyShimPath, flyShimScript)

      const res = spawnSync(flyShimPath, ["status"], {
        encoding: "utf8",
        env: {
          PATH: `${decoyDir}:${shimDir}:${scroDir}:${realDir}:/usr/bin:/bin`,
          SCRO_CALLER_ENV_SENTINEL: "keep-for-fly",
          PERL5OPT: "-MNonexistentModule",
          PERL5LIB: decoyDir,
          PERLLIB: decoyDir,
          OPENSSL_CONF: join(tmp, "nonexistent-openssl.cnf"),
          OPENSSL_MODULES: decoyDir,
          OPENSSL_ENGINES: decoyDir,
        },
      })
      assert.strictEqual(res.status, 0, res.stderr)
      assert.isFalse(existsSync(decoyMarker), "PATH env/hash decoys must never be invoked")
      assert.match(res.stdout.trim(), /^f1=s256:[0-9a-f]{64} caller=keep-for-fly$/)

      // Missing fixed-path hash tool fails closed with 127 without running real flyctl.
      const missingToolShim = join(tmp, "missing-hash", "fly")
      writeExec(
        missingToolShim,
        renderPosixShim({
          command: "fly",
          version: "v1-test",
          headerComment: ["Test fly shim with unavailable hash tool."],
          resolveCommands: ["flyctl", "fly"],
          missingTargetMessage: "scro: real flyctl CLI not found",
          execRealBlock: `${renderNestedFrameGuard("fly", {
            trustedSha256Tools: [{ path: join(tmp, "no-such-sha256"), args: [], outputFormat: "first" }],
          })}\nexec "$_scro" run -- "$_real" "$@"`,
        }),
      )
      const missingRes = spawnSync(missingToolShim, ["status"], {
        encoding: "utf8",
        env: { PATH: `${decoyDir}:${dirname(missingToolShim)}:${scroDir}:${realDir}:/usr/bin:/bin` },
      })
      assert.strictEqual(missingRes.status, 127)
      assert.include(missingRes.stderr, "SHA-256")
      assert.isFalse(existsSync(decoyMarker))
    })
  })

  it("routes both fly and flyctl through scro run and a synthetic TLS proxy with FLY_API_TOKEN, metrics/update env, and proxy CA trust", async () => {
    const tmp = mkdtempSync(join(tmpdir(), "scro-fly-proxy-test-"))
    const killChildren: Array<() => void> = []
    const seenRequests: Array<{ readonly target: string; readonly path: string; readonly auth: string }> = []
    const ca = testProxyCA(["DNS:api.fly.io"])
    const leaf = ca.leaves[0]
    if (leaf === undefined) throw new Error("expected synthetic leaf certificate")

    const proxyServer = createHttpServer((_req, res) => {
      res.writeHead(405)
      res.end()
    })
    proxyServer.on("connect", (req, clientSocket) => {
      const target = req.url ?? ""
      clientSocket.write("HTTP/1.1 200 Connection Established\r\n\r\n")
      const tlsSocket = new TLSSocket(clientSocket, {
        isServer: true,
        secureContext: createSecureContext({ key: leaf.key, cert: leaf.cert }),
      })
      let buf = ""
      tlsSocket.on("data", (chunk: Buffer) => {
        buf += chunk.toString("utf8")
        if (!buf.includes("\r\n\r\n")) return
        const [reqLine, ...headerLines] = buf.split("\r\n")
        const path = reqLine?.split(" ")[1] ?? ""
        let auth = ""
        for (const line of headerLines) {
          if (line.toLowerCase().startsWith("authorization:")) {
            auth = line.slice("authorization:".length).trim()
          }
        }
        seenRequests.push({ target, path, auth })
        const body = JSON.stringify({ data: { apps: { nodes: [{ name: "demo-app" }] } } })
        tlsSocket.end(
          `HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: ${Buffer.byteLength(body)}\r\nConnection: close\r\n\r\n${body}`,
        )
      })
    })

    try {
      await new Promise<void>((resolveListen) => proxyServer.listen(0, "127.0.0.1", () => resolveListen()))
      const addr = proxyServer.address()
      if (addr === null || typeof addr === "string") throw new Error("expected tcp address")
      const proxyUrl = `http://127.0.0.1:${addr.port}`

      const home = join(tmp, "home")
      const shimDir = join(home, ".local", "bin")
      const scroDir = join(tmp, "scro-bin")
      const realDir = join(tmp, "real-bin")
      const scroConfigDir = join(home, ".config", "scro")
      mkdirSync(scroConfigDir, { recursive: true })
      chmodSync(tmp, 0o700)
      chmodSync(home, 0o700)
      chmodSync(join(home, ".config"), 0o700)
      chmodSync(scroConfigDir, 0o700)
      const caPath = join(scroConfigDir, "ca.pem")
      writeFileSync(caPath, ca.pem, { mode: 0o600 })
      writeFileSync(
        join(scroConfigDir, "env"),
        [
          `export HTTPS_PROXY=${proxyUrl}`,
          `export SSL_CERT_FILE=${caPath}`,
          "export FLY_SEND_METRICS=0",
          "export FLY_NO_UPDATE_CHECK=1",
          "export FLY_ACCESS_TOKEN=scro-fly-synthetic1",
          "export FLY_API_TOKEN=scro-fly-synthetic1",
        ].join("\n") + "\n",
        { mode: 0o600 },
      )

      const bun = realBunPath()
      const cliBin = resolve(import.meta.dirname, "../bin.ts")
      writeExec(
        join(scroDir, "scro"),
        `#!/bin/sh\nexec '${bun.replaceAll("'", "'\\''")}' '${cliBin.replaceAll("'", "'\\''")}' "$@"\n`,
      )

      // Synthetic real flyctl binary using Bun's fetch with HTTPS_PROXY + SSL_CERT_FILE + FLY_API_TOKEN.
      writeExec(
        join(realDir, "flyctl"),
        [
          `#!${bun}`,
          'const token = process.env.FLY_ACCESS_TOKEN || process.env.FLY_API_TOKEN || ""',
          'const res = await fetch("https://api.fly.io/graphql", {',
          '  method: "POST",',
          '  headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },',
          '  body: JSON.stringify({ query: "query { apps { nodes { name } } }" }),',
          "})",
          "const data = await res.json()",
          "console.log(JSON.stringify({ status: res.status, sendMetrics: process.env.FLY_SEND_METRICS, noUpdate: process.env.FLY_NO_UPDATE_CHECK, data }))",
        ].join("\n") + "\n",
      )

      writeExec(join(shimDir, "fly"), flyShimScript)
      writeExec(join(shimDir, "flyctl"), flyctlShimScript)

      for (const cmd of ["fly apps list", "flyctl apps list"]) {
        const res = await spawnAsync("/bin/sh", ["-c", `exec ${cmd}`], {
          env: {
            HOME: home,
            PATH: `${shimDir}:${scroDir}:${realDir}:/usr/bin:/bin`,
          },
          timeoutMs: 12_000,
          onSpawn: (kill) => {
            killChildren.push(kill)
          },
        })
        assert.strictEqual(res.status, 0, `${cmd}: ${res.stderr}`)
        const out = JSON.parse(res.stdout.trim())
        assert.strictEqual(out.status, 200)
        assert.strictEqual(out.sendMetrics, "0")
        assert.strictEqual(out.noUpdate, "1")
        assert.strictEqual(out.data.data.apps.nodes[0].name, "demo-app")
      }

      assert.strictEqual(seenRequests.length, 2)
      for (const req of seenRequests) {
        assert.strictEqual(req.target, "api.fly.io:443")
        assert.strictEqual(req.path, "/graphql")
        assert.strictEqual(req.auth, "Bearer scro-fly-synthetic1")
      }
    } finally {
      for (const kill of killChildren) kill()
      await new Promise<void>((resolveClose) => proxyServer.close(() => resolveClose()))
      rmSync(tmp, { recursive: true, force: true })
    }
  }, 20_000)
})
