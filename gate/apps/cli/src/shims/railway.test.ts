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
import { classifyShimBytes, renderNestedFrameGuard, renderPosixShim } from "./managed-shim"
import {
  formatRailwayManualCommand,
  railwayShimConfig,
  railwayShimHeaderPrefix,
  railwayShimScript,
  setupRailwayShim,
} from "./railway"

const setup = (
  machine: Layer.Layer<AgentMachine>,
  args: ReadonlyArray<string>,
  keys = scriptedKeys({ isTTY: false }),
) => runCli({ url: "http://127.0.0.1:9", machine, keys: keys.layer }, "setup", "railway", ...args)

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
  if (found.status !== 0 || p === "") throw new Error("bun is required to run railway shim tests")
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
  const dir = mkdtempSync(join(tmpdir(), "scro-railway-shim-test-"))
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

describe("scro setup railway", () => {
  it.effect("offers the shim interactively, installs on accept, reports shadowing and idempotency, and supports --dir, --json, and --remove", () =>
    Effect.gen(function* () {
      const m = keyMachine()
      const binDir = join(m.home, "vendor-bin")
      const realRailway = join(binDir, "railway")
      writeExec(realRailway, "#!/bin/sh\nexit 0\n")

      // Interactive accept writes ~/.local/bin/railway and warns when ~/.local/bin is not yet on PATH.
      const keys = scriptedKeys({ isTTY: true, confirmed: [true] })
      const first = yield* setup(machineLayer(m.home, `${binDir}:/usr/bin:/bin`), [], keys)
      assert.strictEqual(first.code, 0, first.err.join("\n"))
      const shimPath = join(m.home, ".local", "bin", "railway")
      assert.strictEqual(readFileSync(shimPath, "utf8"), railwayShimScript)
      assert.strictEqual(statSync(shimPath).mode & 0o777, 0o755)
      assert.include(first.out.join("\n"), "Wrote the managed railway shim at ~/.local/bin/railway.")
      assert.include(first.out.join("\n"), "Add ~/.local/bin before the real railway binary on PATH")

      // Second run with shim dir shadowed by binDir reports shadowing and keeps shim unchanged.
      const shadowed = yield* setup(
        machineLayer(m.home, `${binDir}:${join(m.home, ".local", "bin")}:/usr/bin:/bin`),
        ["--shim"],
      )
      assert.strictEqual(shadowed.code, 0, shadowed.err.join("\n"))
      assert.include(shadowed.out.join("\n"), "already up to date")
      assert.include(shadowed.out.join("\n"), "appears before")

      // Removing with --remove deletes the unmodified managed shim cleanly; second remove reports absent.
      const removed = yield* setup(machineLayer(m.home, `${join(m.home, ".local", "bin")}:${binDir}:/usr/bin:/bin`), [
        "--remove",
      ])
      assert.strictEqual(removed.code, 0, removed.err.join("\n"))
      assert.isFalse(existsSync(shimPath))
      assert.include(removed.out.join("\n"), "Removed the managed railway shim")

      const absent = yield* setup(machineLayer(m.home, `${binDir}:/usr/bin:/bin`), ["--remove"])
      assert.strictEqual(absent.code, 0, absent.err.join("\n"))
      assert.include(absent.out.join("\n"), "No managed railway shim")

      // Custom --dir with --json returns structured output.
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
      assert.strictEqual(readFileSync(join(customDir, "railway"), "utf8"), railwayShimScript)
    }),
  )

  it.effect("supports declining with --no-shim without writing, preserves destination wrappers, and rejects invalid flags/dirs", () =>
    Effect.gen(function* () {
      const m = keyMachine()
      const binDir = join(m.home, "vendor-bin")
      const realRailway = join(binDir, "railway")
      writeExec(realRailway, "#!/bin/sh\nexit 0\n")

      // Noninteractive without --shim or --no-shim fails closed.
      const noChoice = yield* setup(machineLayer(m.home, `${binDir}:/usr/bin:/bin`), [])
      assert.strictEqual(noChoice.code, 1)
      assert.include(noChoice.err.join("\n"), "Pass --shim")
      assert.isFalse(existsSync(join(m.home, ".local", "bin", "railway")))

      // Interactive decline writes nothing and prints the manual command pointing at the real railway.
      const declineKeys = scriptedKeys({ isTTY: true, confirmed: [false] })
      const declined = yield* setup(machineLayer(m.home, `${binDir}:/usr/bin:/bin`), [], declineKeys)
      assert.strictEqual(declined.code, 0, declined.err.join("\n"))
      assert.isFalse(existsSync(join(m.home, ".local", "bin", "railway")))
      assert.include(declined.out.join("\n"), "can run outside scro unless the environment is already set up for it")
      assert.include(declined.out.join("\n"), formatRailwayManualCommand(realRailway))

      // --no-shim preserves an existing destination wrapper and still resolves the real executable behind it.
      const userWrapper = '#!/bin/sh\nexec /usr/local/bin/railway "$@"\n'
      const destShim = join(m.home, ".local", "bin", "railway")
      writeExec(destShim, userWrapper)
      const noShim = yield* setup(
        machineLayer(m.home, `${join(m.home, ".local", "bin")}:${binDir}:/usr/bin:/bin`),
        ["--no-shim"],
      )
      assert.strictEqual(noShim.code, 0, noShim.err.join("\n"))
      assert.strictEqual(readFileSync(destShim, "utf8"), userWrapper)
      assert.include(noShim.out.join("\n"), formatRailwayManualCommand(destShim))

      // Flag conflicts and invalid --dir values fail closed.
      const both = yield* setup(m.layer, ["--shim", "--no-shim"])
      assert.strictEqual(both.code, 1)
      const rmShim = yield* setup(m.layer, ["--remove", "--shim"])
      assert.strictEqual(rmShim.code, 1)

      // Unsupported --table and conflicting --json --table fail before writing the shim.
      const mTable = keyMachine()
      const tableOnly = yield* setup(mTable.layer, ["--shim", "--table"])
      assert.strictEqual(tableOnly.code, 1)
      assert.include(tableOnly.err.join("\n"), "--table is for list replies")
      assert.strictEqual(tableOnly.out.length, 0)
      assert.isFalse(existsSync(join(mTable.home, ".local", "bin", "railway")))

      const jsonAndTable = yield* setup(mTable.layer, ["--shim", "--json", "--table"])
      assert.strictEqual(jsonAndTable.code, 1)
      assert.include(jsonAndTable.err.join("\n"), "--json and --table cannot be used together")
      assert.strictEqual(jsonAndTable.out.length, 0)
      assert.isFalse(existsSync(join(mTable.home, ".local", "bin", "railway")))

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

  it.effect("preserves pre-existing wrappers, symlinks, modified shims, BOM files, non-executable shims, concurrent replacements, and upgrades safely", () =>
    Effect.gen(function* () {
      const m = keyMachine()
      const shimPath = join(m.home, ".local", "bin", "railway")

      // Pre-existing wrapper is preserved and refused on install and remove.
      const userWrapper = '#!/bin/sh\n# custom railway\nexec /usr/local/bin/railway "$@"\n'
      writeExec(shimPath, userWrapper)
      const installRefused = yield* setup(m.layer, ["--shim"])
      assert.strictEqual(installRefused.code, 1)
      assert.include(installRefused.err.join("\n"), "not managed by scro")
      assert.strictEqual(readFileSync(shimPath, "utf8"), userWrapper)

      const removeWrapper = yield* setup(m.layer, ["--remove"])
      assert.strictEqual(removeWrapper.code, 1)
      assert.strictEqual(readFileSync(shimPath, "utf8"), userWrapper)

      // Symlink pointing at an identical managed shim is refused and preserved.
      unlinkSync(shimPath)
      const symTarget = join(m.home, "real-railway-target")
      writeExec(symTarget, railwayShimScript)
      symlinkSync(symTarget, shimPath)
      const rmSym = yield* setup(m.layer, ["--remove"])
      assert.strictEqual(rmSym.code, 1)
      assert.strictEqual(readlinkSync(shimPath), symTarget)
      assert.isTrue(lstatSync(shimPath).isSymbolicLink())

      // User-modified shim and UTF-8 BOM-prefixed shim are classified as Modified and preserved.
      unlinkSync(shimPath)
      const modified = `${railwayShimScript}# user tweak\n`
      writeExec(shimPath, modified)
      assert.strictEqual(classifyShimBytes(new TextEncoder().encode(modified), railwayShimConfig)._tag, "Modified")
      const rmMod = yield* setup(m.layer, ["--remove"])
      assert.strictEqual(rmMod.code, 1)
      assert.strictEqual(readFileSync(shimPath, "utf8"), modified)

      unlinkSync(shimPath)
      const bom = Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), Buffer.from(railwayShimScript, "utf8")])
      writeExec(shimPath, bom)
      assert.strictEqual(classifyShimBytes(new Uint8Array(bom), railwayShimConfig)._tag, "Modified")
      const rmBom = yield* setup(m.layer, ["--remove"])
      assert.strictEqual(rmBom.code, 1)
      assert.isTrue(readFileSync(shimPath).equals(bom))

      // Byte-identical non-executable file refuses install with chmod guidance instead of reporting up to date.
      unlinkSync(shimPath)
      writeExec(shimPath, railwayShimScript, 0o644)
      const nonExec = yield* setup(m.layer, ["--shim"])
      assert.strictEqual(nonExec.code, 1)
      assert.include(nonExec.err.join("\n"), "chmod 755")

      // Concurrent replacement during --remove is restored without clobbering.
      unlinkSync(shimPath)
      writeExec(shimPath, railwayShimScript)
      const keys = scriptedKeys({ isTTY: false })
      const concurrentWrapper = "#!/bin/sh\necho concurrent-railway\n"
      const rmRace = yield* setupRailwayShim({
        remove: true,
        choice: "install",
        hooks: {
          beforeCapture: () => {
            unlinkSync(shimPath)
            writeExec(shimPath, concurrentWrapper)
          },
        },
      }).pipe(Effect.provide(m.layer), Effect.provide(keys.layer))
      assert.isDefined(rmRace.refused)
      assert.include(rmRace.refused ?? "", "preserved the replacement file")
      assert.strictEqual(readFileSync(shimPath, "utf8"), concurrentWrapper)

      // Upgrading a prior shipped railway shim preserves late writes and hard-linked alias permissions.
      unlinkSync(shimPath)
      const oldRailway = renderPosixShim({
        command: "railway",
        version: "v0",
        headerComment: ["Previous shipped railway shim v0."],
        missingTargetMessage: "scro: real railway CLI not found",
        execRealBlock: 'exec "$_scro" run -- "$_real" "$@"',
      })
      assert.isTrue(oldRailway.includes(railwayShimHeaderPrefix))
      writeExec(shimPath, oldRailway)
      const hardLink = join(m.home, "railway-hardlink-alias")
      linkSync(shimPath, hardLink)
      const fd = openSync(shimPath, "a")
      try {
        const upgraded = yield* setupRailwayShim({
          remove: false,
          choice: "install",
          previousShipped: [oldRailway],
          hooks: {
            beforeLink: () => {
              writeSync(fd, "# late railway write\n", null, "utf8")
            },
          },
        }).pipe(Effect.provide(m.layer), Effect.provide(keys.layer))
        assert.isUndefined(upgraded.refused)
        assert.strictEqual(upgraded.action, "replaced")
        assert.strictEqual(readFileSync(shimPath, "utf8"), railwayShimScript)
        assert.strictEqual(statSync(hardLink).mode & 0o777, 0o755)
        const backupPath = (upgraded.backupPath ?? "").replace(/^~\//, `${m.home}/`)
        assert.include(readFileSync(backupPath, "utf8"), "# late railway write\n")
      } finally {
        closeSync(fd)
      }
    }),
  )
})

describe("managed railway shim runtime behavior", () => {
  it("resolves real railway without self/symlink/duplicate/cwd hijacking, forwards args/stdio/cwd/exit, and fails closed on recursion or missing binaries", () => {
    withTempDir((tmp) => {
      const shimDir = join(tmp, "shim")
      const aliasShimDir = join(tmp, "alias-shim")
      const dupShimDir = join(tmp, "dup-shim")
      const scroDir = join(tmp, "scro-bin")
      const realDir = join(tmp, "real-bin")
      const workDir = join(tmp, "work")
      mkdirSync(workDir, { recursive: true })

      const shimPath = join(shimDir, "railway")
      writeExec(shimPath, railwayShimScript)
      mkdirSync(aliasShimDir, { recursive: true })
      symlinkSync(shimPath, join(aliasShimDir, "railway"))
      writeExec(join(dupShimDir, "railway"), railwayShimScript)
      writePassThroughScro(scroDir)

      // Decoy ./railway in cwd must never be chosen when PATH includes empty/relative entries.
      writeExec(join(workDir, "railway"), '#!/bin/sh\necho "CWD_HIJACK"\nexit 99\n')

      // Real synthetic railway verifies forwarding of args, cwd, stdout, stderr, and exit status.
      const realRailway = join(realDir, "railway")
      writeExec(
        realRailway,
        [
          "#!/bin/sh",
          'printf "real=%s cwd=%s argc=%s\\n" "$0" "$PWD" "$#"',
          'for a in "$@"; do printf "arg=[%s]\\n" "$a"; done',
          'printf "err-line\\n" >&2',
          "exit 42",
        ].join("\n") + "\n",
      )

      const res = spawnSync(
        "/bin/sh",
        ["-c", 'exec railway up --detach --service "web app" --message "a=b;c"'],
        {
          cwd: workDir,
          encoding: "utf8",
          env: { PATH: `${aliasShimDir}:${shimDir}::${dupShimDir}:${scroDir}:${realDir}:/usr/bin:/bin:` },
        },
      )
      assert.strictEqual(res.status, 42)
      assert.include(res.stdout, `real=${realRailway} cwd=${workDir} argc=6`)
      assert.include(res.stdout, "arg=[--service]\narg=[web app]")
      assert.include(res.stdout, "arg=[--message]\narg=[a=b;c]")
      assert.notInclude(res.stdout, "CWD_HIJACK")
      assert.strictEqual(res.stderr.trim(), "err-line")

      // Normal nested railway invocation with different args succeeds with hashed frame (no raw argv in env),
      // while a self-loop cycle fails closed with 126.
      const nestedDir = join(tmp, "nested-bin")
      const secretArgSentinel = "SCRO_SYNTH_RAILWAY_ARG_SENTINEL_1"
      writeExec(
        join(nestedDir, "railway"),
        [
          "#!/bin/sh",
          'if [ "${1:-}" = "alias-wrapper" ]; then',
          '  exec /bin/sh -c \'exec railway status "$@"\' _ "$@"',
          "fi",
          'if [ "${1:-}" = "self-loop" ]; then',
          '  exec /bin/sh -c \'exec railway self-loop\'',
          "fi",
          'printf "nested=%s depth=%s f1=%s f2=%s\\n" "$0" "${SCRO_RAILWAY_SHIM_DEPTH:-}" "${SCRO_RAILWAY_SHIM_FRAME_1:-}" "${SCRO_RAILWAY_SHIM_FRAME_2:-}"',
        ].join("\n") + "\n",
      )

      const aliasRes = spawnSync("/bin/sh", ["-c", `exec railway alias-wrapper "${secretArgSentinel}"`], {
        encoding: "utf8",
        env: { PATH: `${shimDir}:${scroDir}:${nestedDir}:/usr/bin:/bin` },
      })
      assert.strictEqual(aliasRes.status, 0, aliasRes.stderr)
      assert.include(aliasRes.stdout, `nested=${join(nestedDir, "railway")} depth=2 `)
      assert.notInclude(aliasRes.stdout, secretArgSentinel)
      const f1 = /f1=([^\s]+)/.exec(aliasRes.stdout)?.[1] ?? ""
      const f2 = /f2=([^\s]+)/.exec(aliasRes.stdout)?.[1] ?? ""
      assert.match(f1, /^s256:[0-9a-f]{64}$/)
      assert.match(f2, /^s256:[0-9a-f]{64}$/)
      assert.notStrictEqual(f1, f2)

      const loopRes = spawnSync("/bin/sh", ["-c", "exec railway self-loop"], {
        encoding: "utf8",
        env: { PATH: `${shimDir}:${scroDir}:${nestedDir}:/usr/bin:/bin` },
      })
      assert.strictEqual(loopRes.status, 126)
      assert.include(loopRes.stderr, "recursion detected")

      // Active flag recursion guard fails closed with 126.
      const activeRes = spawnSync(shimPath, ["status"], {
        encoding: "utf8",
        env: { PATH: `${shimDir}:${scroDir}:${realDir}:/usr/bin:/bin`, SCRO_RAILWAY_SHIM_ACTIVE: "1" },
      })
      assert.strictEqual(activeRes.status, 126)
      assert.include(activeRes.stderr, "recursion detected")

      // Missing scro fails closed with 127 without running real railway.
      const noScro = spawnSync(shimPath, ["status"], {
        encoding: "utf8",
        env: { PATH: `${shimDir}:${realDir}:/usr/bin:/bin` },
      })
      assert.strictEqual(noScro.status, 127)
      assert.include(noScro.stderr, "scro command not found")
      assert.strictEqual(noScro.stdout, "")

      // Missing real railway exits 127 with Railway CLI install guidance.
      const noRailway = spawnSync("/bin/sh", [shimPath, "status"], {
        encoding: "utf8",
        env: { PATH: `${shimDir}:${scroDir}` },
      })
      assert.strictEqual(noRailway.status, 127)
      assert.include(noRailway.stderr, "real railway CLI not found")
      assert.include(noRailway.stderr, "https://docs.railway.com/guides/cli")
    })
  })

  it("ignores PATH env/hash decoys and clears interpreter/crypto startup variables before hashing while keeping caller env for railway", () => {
    withTempDir((tmp) => {
      const shimDir = join(tmp, "shim")
      const decoyDir = join(tmp, "decoy-bin")
      const scroDir = join(tmp, "scro-bin")
      const realDir = join(tmp, "real-bin")
      const decoyMarker = join(tmp, "decoy-invoked")

      writePassThroughScro(scroDir)
      writeExec(
        join(realDir, "railway"),
        '#!/bin/sh\nprintf "f1=%s caller=%s\\n" "${SCRO_RAILWAY_SHIM_FRAME_1:-}" "${SCRO_CALLER_ENV_SENTINEL:-}"\n',
      )
      for (const name of ["env", "sha256sum", "shasum", "openssl", "cksum"]) {
        writeExec(
          join(decoyDir, name),
          `#!/bin/sh\nprintf '%s\\n' '${name}' >> '${decoyMarker.replaceAll("'", "'\\''")}'\nprintf '%064d  -\\n' 0\n`,
        )
      }
      const shimPath = join(shimDir, "railway")
      writeExec(shimPath, railwayShimScript)

      const res = spawnSync(shimPath, ["status"], {
        encoding: "utf8",
        env: {
          PATH: `${decoyDir}:${shimDir}:${scroDir}:${realDir}:/usr/bin:/bin`,
          SCRO_CALLER_ENV_SENTINEL: "keep-for-railway",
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
      assert.match(res.stdout.trim(), /^f1=s256:[0-9a-f]{64} caller=keep-for-railway$/)

      // Missing fixed-path hash tool fails closed with 127 without running real railway.
      const missingToolShim = join(tmp, "missing-hash", "railway")
      writeExec(
        missingToolShim,
        renderPosixShim({
          command: "railway",
          version: "v1-test",
          headerComment: ["Test railway shim with unavailable hash tool."],
          missingTargetMessage: "scro: real railway CLI not found",
          execRealBlock: `${renderNestedFrameGuard("railway", {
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

  it("routes railway through scro run and a synthetic TLS proxy with RAILWAY_API_TOKEN, telemetry/timeout env, and proxy CA trust", async () => {
    const tmp = mkdtempSync(join(tmpdir(), "scro-railway-proxy-test-"))
    const killChildren: Array<() => void> = []
    let connectTarget = ""
    let seenAuth = ""
    let seenPath = ""
    const ca = testProxyCA(["DNS:backboard.railway.com"])
    const leaf = ca.leaves[0]
    if (leaf === undefined) throw new Error("expected synthetic leaf certificate")

    const proxyServer = createHttpServer((_req, res) => {
      res.writeHead(405)
      res.end()
    })
    proxyServer.on("connect", (req, clientSocket) => {
      connectTarget = req.url ?? ""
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
        seenPath = reqLine?.split(" ")[1] ?? ""
        for (const line of headerLines) {
          if (line.toLowerCase().startsWith("authorization:")) {
            seenAuth = line.slice("authorization:".length).trim()
          }
        }
        const body = JSON.stringify({ data: { apiToken: { workspaces: [{ id: "ws_1", name: "demo" }] } } })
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
          "export RAILWAY_NO_TELEMETRY=1",
          "export RAILWAY_HTTP_TIMEOUT=300",
          "export RAILWAY_API_TOKEN=scro-railway-synthetic1",
        ].join("\n") + "\n",
        { mode: 0o600 },
      )

      const bun = realBunPath()
      const cliBin = resolve(import.meta.dirname, "../bin.ts")
      writeExec(
        join(scroDir, "scro"),
        `#!/bin/sh\nexec '${bun.replaceAll("'", "'\\''")}' '${cliBin.replaceAll("'", "'\\''")}' "$@"\n`,
      )

      // Synthetic real railway binary using Bun's fetch with HTTPS_PROXY + SSL_CERT_FILE + RAILWAY_API_TOKEN.
      writeExec(
        join(realDir, "railway"),
        [
          `#!${bun}`,
          'const token = process.env.RAILWAY_API_TOKEN ?? ""',
          'const res = await fetch("https://backboard.railway.com/graphql/v2", {',
          '  method: "POST",',
          '  headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },',
          '  body: JSON.stringify({ query: "query { apiToken { workspaces { id name } } }" }),',
          "})",
          "const data = await res.json()",
          "console.log(JSON.stringify({ status: res.status, noTelemetry: process.env.RAILWAY_NO_TELEMETRY, timeout: process.env.RAILWAY_HTTP_TIMEOUT, data }))",
        ].join("\n") + "\n",
      )

      writeExec(join(shimDir, "railway"), railwayShimScript)

      const res = await spawnAsync("/bin/sh", ["-c", "exec railway status"], {
        env: {
          HOME: home,
          PATH: `${shimDir}:${scroDir}:${realDir}:/usr/bin:/bin`,
        },
        timeoutMs: 12_000,
        onSpawn: (kill) => {
          killChildren.push(kill)
        },
      })
      assert.strictEqual(res.status, 0, res.stderr)
      assert.strictEqual(connectTarget, "backboard.railway.com:443")
      assert.strictEqual(seenPath, "/graphql/v2")
      assert.strictEqual(seenAuth, "Bearer scro-railway-synthetic1")
      const out = JSON.parse(res.stdout.trim())
      assert.strictEqual(out.status, 200)
      assert.strictEqual(out.noTelemetry, "1")
      assert.strictEqual(out.timeout, "300")
      assert.strictEqual(out.data.data.apiToken.workspaces[0].name, "demo")
    } finally {
      for (const kill of killChildren) kill()
      await new Promise<void>((resolveClose) => proxyServer.close(() => resolveClose()))
      rmSync(tmp, { recursive: true, force: true })
    }
  }, 20_000)
})
