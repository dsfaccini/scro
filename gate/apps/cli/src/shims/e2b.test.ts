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
import { Effect } from "effect"
import { keyMachine } from "../keys/test-machine"
import { testProxyCA } from "../keys/test-proxy-listener"
import { runCli, scriptedKeys } from "../run-cli"
import { e2bShimConfig, e2bShimHeaderPrefix, e2bShimScript, formatE2bManualCommand, setupE2bShim } from "./e2b"
import { classifyShimBytes, renderPosixShim } from "./managed-shim"

const setup = (
  m: ReturnType<typeof keyMachine>,
  args: ReadonlyArray<string>,
  keys = scriptedKeys({ isTTY: false }),
) => runCli({ url: "http://127.0.0.1:9", machine: m.layer, keys: keys.layer }, "setup", "e2b", ...args)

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
  if (found.status !== 0 || p === "") throw new Error("bun is required to run e2b shim tests")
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

/** Makes a `bun` wrapper pointing at the real Bun binary in `dir`. */
const writeBunWrapper = (dir: string) => {
  const bun = realBunPath()
  const p = join(dir, "bun")
  writeExec(p, `#!/bin/sh\nexec '${bun.replaceAll("'", "'\\''")}' "$@"\n`)
  return p
}

const withTempDir = <A>(fn: (dir: string) => A): A => {
  const dir = mkdtempSync(join(tmpdir(), "scro-e2b-shim-test-"))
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
      killGroup()
      rejectSpawn(err)
    })
    child.on("close", (status) => {
      if (settled) return
      settled = true
      clearTimeout(timer)
      killGroup()
      resolveSpawn({ status, stdout, stderr })
    })
  })

const olderShippedV0 = renderPosixShim({
  command: "e2b",
  version: "v0",
  headerComment: ["Previous shipped test variant."],
  missingTargetMessage: "scro: real e2b CLI not found on PATH",
  execRealBlock: 'exec "$_scro" run -- "$_real" "$@"',
})

describe("scro setup e2b", () => {
  it.effect("installs with --shim, is idempotent, upgrades a known prior shipped shim, and removes it", () =>
    Effect.gen(function* () {
      const m = keyMachine({ env: { PATH: "" } })
      const shimDir = join(m.home, ".local", "bin")
      const shimPath = join(shimDir, "e2b")
      const customDir = join(m.home, "custom-bin")
      const customShimPath = join(customDir, "e2b")
      const bunDir = join(m.home, "bun-bin")
      const realDir = join(m.home, "real-bin")
      writeBunWrapper(bunDir)
      writeExec(join(realDir, "e2b"), "#!/usr/bin/env node\nconsole.log('ok')\n")

      const ready = keyMachine({ env: { PATH: `${customDir}:${bunDir}:${realDir}` } })
      const r1 = yield* setup(ready, ["--dir", customDir, "--shim", "--json"])
      assert.strictEqual(r1.code, 0, r1.err.join("\n"))
      assert.deepStrictEqual(JSON.parse(r1.out.join("\n")), {
        action: "wrote",
        path: customShimPath,
        onPath: true,
      })
      assert.strictEqual(readFileSync(customShimPath, "utf8"), e2bShimScript)
      assert.strictEqual(statSync(customShimPath).mode & 0o777, 0o755)
      assert.isFalse(existsSync(shimPath))

      // Second run is idempotent.
      const r2 = yield* setup(ready, ["--dir", customDir, "--shim", "--json"])
      assert.strictEqual(r2.code, 0, r2.err.join("\n"))
      assert.deepStrictEqual(JSON.parse(r2.out.join("\n")), {
        action: "unchanged",
        path: customShimPath,
        onPath: true,
      })

      // Earlier unmodified shipped shim variant (explicitly listed in previousShipped) upgrades cleanly.
      writeExec(customShimPath, olderShippedV0)
      const upgraded = yield* setupE2bShim({
        dir: customDir,
        remove: false,
        choice: "install",
        previousShipped: [olderShippedV0],
      }).pipe(Effect.provide(ready.layer), Effect.provide(scriptedKeys().layer))
      assert.isUndefined(upgraded.refused)
      assert.strictEqual(upgraded.action, "replaced")
      assert.strictEqual(readFileSync(customShimPath, "utf8"), e2bShimScript)

      // --remove removes the unmodified managed shim and retains its inode privately; a second --remove reports absent.
      const rm1 = yield* setup(ready, ["--dir", customDir, "--remove", "--json"])
      assert.strictEqual(rm1.code, 0, rm1.err.join("\n"))
      const rm1Json = JSON.parse(rm1.out.join("\n"))
      assert.strictEqual(rm1Json.action, "removed")
      assert.strictEqual(rm1Json.path, customShimPath)
      assert.strictEqual(typeof rm1Json.backupPath, "string")
      assert.isTrue(existsSync(rm1Json.backupPath))
      assert.strictEqual(statSync(dirname(rm1Json.backupPath)).mode & 0o777, 0o700)
      assert.strictEqual(statSync(rm1Json.backupPath).mode & 0o777, 0o755)
      assert.isFalse(existsSync(customShimPath))

      const rm2 = yield* setup(ready, ["--dir", customDir, "--remove", "--json"])
      assert.strictEqual(rm2.code, 0, rm2.err.join("\n"))
      assert.deepStrictEqual(JSON.parse(rm2.out.join("\n")), {
        action: "absent",
        path: customShimPath,
      })

      // Default directory uses ~/.local/bin and warns with shell-safe $HOME PATH guidance when absent from PATH or missing bun/e2b.
      const fresh = yield* setup(m, ["--shim"])
      assert.strictEqual(fresh.code, 0, fresh.err.join("\n"))
      assert.isTrue(existsSync(shimPath))
      assert.include(fresh.out.join("\n"), "~/.local/bin/e2b")
      assert.include(fresh.out.join("\n"), 'export PATH="$HOME/.local/bin":"$PATH"')
      assert.notInclude(fresh.out.join("\n"), 'export PATH="~/.local/bin')
      assert.include(fresh.out.join("\n"), "Remove it with scro setup e2b --remove.")
      assert.include(fresh.out.join("\n"), "Bun was not found on PATH")
      assert.include(fresh.out.join("\n"), "No other e2b executable was found on PATH yet")

      // Custom --dir removal hint includes --dir.
      const customPlain = yield* setup(ready, ["--dir", customDir, "--shim"])
      assert.strictEqual(customPlain.code, 0, customPlain.err.join("\n"))
      assert.include(customPlain.out.join("\n"), `Remove it with scro setup e2b --dir ${customDir} --remove.`)
    }),
  )

  it.effect("offers interactive accept/decline and requires an explicit choice when noninteractive", () =>
    Effect.gen(function* () {
      const m = keyMachine({ env: { PATH: "" } })
      const shimPath = join(m.home, ".local", "bin", "e2b")

      // Noninteractive without --shim or --no-shim refuses and writes nothing.
      const nonInteractive = yield* setup(m, [], scriptedKeys({ isTTY: false }))
      assert.strictEqual(nonInteractive.code, 1)
      assert.include(nonInteractive.err.join("\n"), "Noninteractive setup requires an explicit shim choice")
      assert.isFalse(existsSync(shimPath))

      // Explicit --no-shim declines cleanly, writes nothing, explains outside-scro risk, warns about missing Bun/target, and shows manual command.
      const declinedFlag = yield* setup(m, ["--no-shim"])
      assert.strictEqual(declinedFlag.code, 0, declinedFlag.err.join("\n"))
      assert.include(declinedFlag.out.join("\n"), "Skipped installing the managed e2b shim")
      assert.include(declinedFlag.out.join("\n"), "can run outside scro")
      assert.include(declinedFlag.out.join("\n"), "Bun was not found on PATH")
      assert.include(declinedFlag.out.join("\n"), formatE2bManualCommand(undefined))
      assert.isFalse(existsSync(shimPath))

      const declinedJson = yield* setup(m, ["--no-shim", "--json"])
      assert.strictEqual(declinedJson.code, 0, declinedJson.err.join("\n"))
      assert.deepStrictEqual(JSON.parse(declinedJson.out.join("\n")), {
        action: "declined",
        path: "~/.local/bin/e2b",
      })

      // Conflicting flags are rejected.
      assert.strictEqual((yield* setup(m, ["--shim", "--no-shim"])).code, 1)
      assert.strictEqual((yield* setup(m, ["--remove", "--shim"])).code, 1)
      assert.strictEqual((yield* setup(m, ["--remove", "--no-shim"])).code, 1)

      // Interactive decline writes nothing and prints the manual command.
      const ttyDeclineKeys = scriptedKeys({ isTTY: true, confirmed: [false] })
      const ttyDeclined = yield* setup(m, [], ttyDeclineKeys)
      assert.strictEqual(ttyDeclined.code, 0, ttyDeclined.err.join("\n"))
      assert.strictEqual(ttyDeclineKeys.asked.length, 1)
      assert.include(ttyDeclined.out.join("\n"), formatE2bManualCommand(undefined))
      assert.isFalse(existsSync(shimPath))

      // Interactive accept installs the managed shim.
      const ttyAcceptKeys = scriptedKeys({ isTTY: true, confirmed: [true] })
      const ttyAccepted = yield* setup(m, [], ttyAcceptKeys)
      assert.strictEqual(ttyAccepted.code, 0, ttyAccepted.err.join("\n"))
      assert.strictEqual(ttyAcceptKeys.asked.length, 1)
      assert.isTrue(existsSync(shimPath))
      assert.strictEqual(readFileSync(shimPath, "utf8"), e2bShimScript)
    }),
  )

  it.effect("prints a verified isolated manual command on decline that executes cleanly and rejects unsupported wrappers", () =>
    Effect.gen(function* () {
      const tmp = mkdtempSync(join(tmpdir(), "scro-e2b-manual-test-"))
      try {
        const existingShimDir = join(tmp, "existing-shim")
        const scroDir = join(tmp, "scro-bin")
        const bunDir = join(tmp, "bun-bin")
        const realDir = join(tmp, "real-bin")
        const wrapperDir = join(tmp, "wrapper-bin")
        const projDir = join(tmp, "project")
        const fakeHome = join(tmp, "home")
        mkdirSync(projDir, { recursive: true })
        mkdirSync(fakeHome, { recursive: true })

        writeExec(join(existingShimDir, "e2b"), e2bShimScript)
        writePassThroughScro(scroDir)
        writeBunWrapper(bunDir)
        const realE2b = join(realDir, "e2b")
        writeExec(
          realE2b,
          [
            "#!/usr/bin/env node",
            'console.log(JSON.stringify({ runtime: typeof Bun !== "undefined" ? "bun" : "node", argv: process.argv.slice(2), cwd: process.cwd(), key: process.env.E2B_API_KEY, bunOpts: process.env.BUN_OPTIONS ?? null, nodeOpts: process.env.NODE_OPTIONS ?? null }))',
            "process.exit(19)",
          ].join("\n") + "\n",
        )

        // 1. Existing managed shim appears before real e2b on PATH -> decline skips the shim and emits the verified real path.
        const mReal = keyMachine({ env: { PATH: `${existingShimDir}:${scroDir}:${bunDir}:${realDir}:/usr/bin:/bin` } })
        const declined = yield* setup(mReal, ["--no-shim"])
        assert.strictEqual(declined.code, 0, declined.err.join("\n"))
        const manualLine = declined.out.find((line) => line.startsWith("To run e2b through scro manually: "))
        assert.isDefined(manualLine, `expected resolved manual command in:\n${declined.out.join("\n")}`)
        const manualCmd = (manualLine ?? "").slice("To run e2b through scro manually: ".length)
        assert.strictEqual(manualCmd, formatE2bManualCommand(realE2b))

        // Execute the exact printed manual command in a checkout with preload sentinels, BUN_OPTIONS, dotenv, and package.json script.
        const preloadSentinel = join(tmp, "manual-preload-ran")
        const preloadJs = join(projDir, "preload.js")
        writeFileSync(preloadJs, `require("node:fs").writeFileSync(${JSON.stringify(preloadSentinel)}, "HIT");\n`)
        writeFileSync(join(projDir, "bunfig.toml"), 'preload = ["./preload.js"]\n')
        writeFileSync(join(fakeHome, ".bunfig.toml"), `preload = [${JSON.stringify(preloadJs)}]\n`)
        const dotenvName = [".", "env"].join("")
        writeFileSync(join(projDir, dotenvName), "E2B_API_KEY=dotenv_hijack\n")
        writeFileSync(join(projDir, "package.json"), JSON.stringify({ name: "p", scripts: { e2b: "echo HIJACK && exit 99" } }))

        const execRes = spawnSync("/bin/sh", ["-c", `${manualCmd} sandbox list 'with spaces'`], {
          cwd: projDir,
          encoding: "utf8",
          env: {
            HOME: fakeHome,
            PATH: `${existingShimDir}:${scroDir}:${bunDir}:${realDir}:/usr/bin:/bin`,
            E2B_API_KEY: "from_scro_env",
            BUN_OPTIONS: `--preload=${preloadJs}`,
            NODE_OPTIONS: `--require ${preloadJs}`,
          },
        })
        assert.strictEqual(execRes.status, 19, execRes.stderr)
        assert.isFalse(existsSync(preloadSentinel), "manual command must block bunfig.toml and BUN_OPTIONS preloads")
        const parsed = JSON.parse(execRes.stdout.trim())
        assert.strictEqual(parsed.runtime, "bun")
        assert.deepStrictEqual(parsed.argv, ["sandbox", "list", "with spaces"])
        assert.strictEqual(parsed.cwd, projDir)
        assert.strictEqual(parsed.key, "from_scro_env")
        assert.isNull(parsed.bunOpts)
        assert.isNull(parsed.nodeOpts)

        // 2. Supported vendor CLI already occupies the proposed shim destination, with a second candidate later on PATH.
        const destDir = join(tmp, "proposed-dest")
        const destVendorE2b = join(destDir, "e2b")
        const destVendorContent = '#!/usr/bin/env node\nconsole.log("DEST_VENDOR")\n'
        writeExec(destVendorE2b, destVendorContent)
        const mDestVendor = keyMachine({ env: { PATH: `${destDir}:${scroDir}:${bunDir}:${realDir}:/usr/bin:/bin` } })
        const declinedDest = yield* setup(mDestVendor, ["--dir", destDir, "--no-shim"])
        assert.strictEqual(declinedDest.code, 0, declinedDest.err.join("\n"))
        const destManualLine = declinedDest.out.find((line) => line.startsWith("To run e2b through scro manually: "))
        assert.isDefined(destManualLine, `expected destination vendor manual command in:\n${declinedDest.out.join("\n")}`)
        const destManualCmd = (destManualLine ?? "").slice("To run e2b through scro manually: ".length)
        assert.strictEqual(destManualCmd, formatE2bManualCommand(destVendorE2b))
        assert.strictEqual(readFileSync(destVendorE2b, "utf8"), destVendorContent)
        const destExec = spawnSync("/bin/sh", ["-c", destManualCmd], {
          cwd: projDir,
          encoding: "utf8",
          env: { HOME: fakeHome, PATH: `${destDir}:${scroDir}:${bunDir}:${realDir}:/usr/bin:/bin` },
        })
        assert.strictEqual(destExec.status, 0, destExec.stderr)
        assert.strictEqual(destExec.stdout.trim(), "DEST_VENDOR")

        // 3. Unsupported shell wrapper invoking absolute Node -> decline refuses to emit wrapper path as manual command.
        const wrapperE2b = join(wrapperDir, "e2b")
        writeExec(wrapperE2b, '#!/bin/sh\nexec /usr/bin/node /opt/e2b/dist/index.js "$@"\n')
        const mWrap = keyMachine({ env: { PATH: `${existingShimDir}:${wrapperDir}:${bunDir}:/usr/bin:/bin` } })
        const declinedWrap = yield* setup(mWrap, ["--no-shim"])
        assert.strictEqual(declinedWrap.code, 0, declinedWrap.err.join("\n"))
        const wrapOut = declinedWrap.out.join("\n")
        assert.include(wrapOut, "cannot be used for the manual e2b command")
        assert.include(wrapOut, "bun install -g @e2b/cli")
        assert.notInclude(wrapOut, formatE2bManualCommand(wrapperE2b))
        assert.include(wrapOut, formatE2bManualCommand(undefined))
      } finally {
        rmSync(tmp, { recursive: true, force: true })
      }
    }),
  )

  it.effect("reports when an earlier e2b on PATH shadows the managed shim", () =>
    Effect.gen(function* () {
      const m = keyMachine({ env: { PATH: "" } })
      const shimDir = join(m.home, ".local", "bin")
      const earlier = join(m.home, "earlier-bin")
      const bunDir = join(m.home, "bun-bin")
      writeExec(join(earlier, "e2b"), "#!/usr/bin/env node\nconsole.log('real')\n")
      writeBunWrapper(bunDir)
      const shadowed = keyMachine({ env: { PATH: `${earlier}:${shimDir}:${bunDir}` } })
      const r = yield* setup(shadowed, ["--dir", shimDir, "--shim", "--json"])
      assert.strictEqual(r.code, 0, r.err.join("\n"))
      assert.deepStrictEqual(JSON.parse(r.out.join("\n")), {
        action: "wrote",
        path: join(shimDir, "e2b"),
        onPath: true,
        shadowedBy: join(earlier, "e2b"),
      })
    }),
  )

  it.effect("refuses a read-only or non-executable byte-identical shim instead of reporting up to date", () =>
    Effect.gen(function* () {
      const m = keyMachine({ env: { PATH: "" } })
      const shimDir = join(m.home, ".local", "bin")
      const shimPath = join(shimDir, "e2b")
      const bunDir = join(m.home, "bun-bin")
      const vendorDir = join(m.home, "vendor-bin")
      const vendorE2b = join(vendorDir, "e2b")
      writeBunWrapper(bunDir)
      writeExec(vendorE2b, "#!/usr/bin/env node\nconsole.log('vendor')\n")

      // Write a byte-identical shim with mode 0o444 (read-only, non-executable) ahead of vendor e2b on PATH.
      writeExec(shimPath, e2bShimScript, 0o444)
      const pathWithVendor = `${shimDir}:${bunDir}:${vendorDir}:/usr/bin:/bin`
      const resolved = spawnSync("/bin/sh", ["-c", "command -v e2b"], {
        encoding: "utf8",
        env: { PATH: pathWithVendor },
      })
      assert.strictEqual(resolved.stdout.trim(), vendorE2b, "shell PATH lookup skips the non-executable shim")

      const envMachine = keyMachine({ env: { PATH: pathWithVendor } })
      const check = yield* setup(envMachine, ["--dir", shimDir, "--shim"])
      assert.strictEqual(check.code, 1)
      assert.include(check.err.join("\n"), "is not executable")
      assert.include(check.err.join("\n"), `chmod 755 ${shimPath}`)
      assert.strictEqual(statSync(shimPath).mode & 0o777, 0o444, "permissions must not be silently changed")

      // --remove still removes a byte-identical non-executable managed shim cleanly.
      const removed = yield* setup(envMachine, ["--dir", shimDir, "--remove", "--json"])
      assert.strictEqual(removed.code, 0, removed.err.join("\n"))
      const removedJson = JSON.parse(removed.out.join("\n"))
      assert.strictEqual(removedJson.action, "removed")
      assert.strictEqual(removedJson.path, shimPath)
      assert.strictEqual(typeof removedJson.backupPath, "string")
      assert.isTrue(existsSync(removedJson.backupPath))
      assert.isFalse(existsSync(shimPath))
    }),
  )

  it.effect("verifies exact complete bytes and preserves unrelated executables, binaries, symlinks, shebang edits, and forged markers", () =>
    Effect.gen(function* () {
      const m = keyMachine({ env: { PATH: "" } })
      const shimPath = join(m.home, ".local", "bin", "e2b")

      // 1. Unrelated script.
      const unrelated = "#!/bin/sh\necho my-own-e2b\n"
      writeExec(shimPath, unrelated)
      assert.strictEqual((yield* setup(m, ["--shim"])).code, 1)
      assert.strictEqual((yield* setup(m, ["--remove"])).code, 1)
      assert.strictEqual(readFileSync(shimPath, "utf8"), unrelated)

      // 2. Non-UTF-8 binary executable.
      const binary = new Uint8Array([0x7f, 0x45, 0x4c, 0x46, 0xff, 0xfe, 0x00, 0x01])
      writeExec(shimPath, binary)
      assert.strictEqual((yield* setup(m, ["--shim"])).code, 1)
      assert.strictEqual((yield* setup(m, ["--remove"])).code, 1)
      assert.deepStrictEqual(new Uint8Array(readFileSync(shimPath)), binary)

      // 3. Symlink.
      const target = join(m.home, "real-e2b")
      writeExec(target, "#!/bin/sh\necho real\n")
      rmSync(shimPath)
      symlinkSync(target, shimPath)
      const insLink = yield* setup(m, ["--shim"])
      assert.strictEqual(insLink.code, 1)
      assert.include(insLink.err.join("\n"), "is a symlink")
      const rmLink = yield* setup(m, ["--remove"])
      assert.strictEqual(rmLink.code, 1)
      assert.include(rmLink.err.join("\n"), "is a symlink")
      assert.strictEqual(readFileSync(target, "utf8"), "#!/bin/sh\necho real\n")

      // 4. Editing ONLY line 1 (interpreter shebang) must be treated as Modified and preserved.
      rmSync(shimPath)
      const shebangEdited = e2bShimScript.replace(/^#!\/bin\/sh\n/, "#!/bin/bash\n")
      assert.notStrictEqual(shebangEdited, e2bShimScript)
      assert.strictEqual(classifyShimBytes(new TextEncoder().encode(shebangEdited), e2bShimConfig)._tag, "Modified")
      writeExec(shimPath, shebangEdited)
      const insShebang = yield* setup(m, ["--shim"])
      assert.strictEqual(insShebang.code, 1)
      assert.include(insShebang.err.join("\n"), "was modified after scro wrote it")
      const rmShebang = yield* setup(m, ["--remove"])
      assert.strictEqual(rmShebang.code, 1)
      assert.include(rmShebang.err.join("\n"), "was modified after scro wrote it")
      assert.strictEqual(readFileSync(shimPath, "utf8"), shebangEdited)

      // 5. Forged marker suffix (unknown version with a self-printed digest) must be refused.
      const forgedBody = "echo custom-forged\n"
      const forged = `#!/bin/sh\n${e2bShimHeaderPrefix} v99\n# sha256: 0000000000000000000000000000000000000000000000000000000000000000\n${forgedBody}`
      assert.strictEqual(classifyShimBytes(new TextEncoder().encode(forged), e2bShimConfig)._tag, "Modified")
      writeExec(shimPath, forged)
      assert.strictEqual((yield* setup(m, ["--shim"])).code, 1)
      assert.strictEqual((yield* setup(m, ["--remove"])).code, 1)
      assert.strictEqual(readFileSync(shimPath, "utf8"), forged)

      // 6. UTF-8 BOM-prefixed shipped shim must NOT match Current or ManagedOther and must be preserved.
      const bomBytes = new Uint8Array([0xef, 0xbb, 0xbf, ...new TextEncoder().encode(e2bShimScript)])
      assert.strictEqual(classifyShimBytes(bomBytes, e2bShimConfig)._tag, "Modified")
      writeExec(shimPath, bomBytes)
      assert.strictEqual((yield* setup(m, ["--shim"])).code, 1)
      assert.strictEqual((yield* setup(m, ["--remove"])).code, 1)
      assert.deepStrictEqual(new Uint8Array(readFileSync(shimPath)), bomBytes)

      // 7. Body customization must be preserved.
      const bodyEdited = `${e2bShimScript}# user customization\n`
      writeExec(shimPath, bodyEdited)
      assert.strictEqual((yield* setup(m, ["--shim"])).code, 1)
      assert.strictEqual((yield* setup(m, ["--remove"])).code, 1)
      assert.strictEqual(readFileSync(shimPath, "utf8"), bodyEdited)

      // 8. Invalid --dir values.
      assert.strictEqual((yield* setup(m, ["--dir", "relative/bin", "--shim"])).code, 1)
      assert.strictEqual((yield* setup(m, ["--dir", "", "--shim"])).code, 1)
      const fileNotDir = join(m.home, "not-a-dir")
      writeFileSync(fileNotDir, "x")
      assert.strictEqual((yield* setup(m, ["--dir", fileNotDir, "--shim"])).code, 1)
    }),
  )

  it.effect("preserves concurrent destination replacements (regular file and symlink) during install, upgrade, and removal", () =>
    Effect.gen(function* () {
      const m = keyMachine({ env: { PATH: "" } })
      const keys = scriptedKeys({ isTTY: false })
      const shimDir = join(m.home, ".local", "bin")
      const shimPath = join(shimDir, "e2b")
      const symlinkTarget = join(m.home, "concurrent-target")
      writeExec(symlinkTarget, "#!/bin/sh\necho target\n")

      // 1. Fresh install race: regular file appears right before no-clobber link.
      const raceFileContent = "#!/bin/sh\necho concurrent-regular\n"
      const rFreshFile = yield* setupE2bShim({
        remove: false,
        choice: "install",
        hooks: { beforeLink: () => writeExec(shimPath, raceFileContent) },
      }).pipe(Effect.provide(m.layer), Effect.provide(keys.layer))
      assert.isDefined(rFreshFile.refused)
      assert.strictEqual(readFileSync(shimPath, "utf8"), raceFileContent)

      // 2. Fresh install race: symlink appears right before no-clobber link.
      unlinkSync(shimPath)
      const rFreshSym = yield* setupE2bShim({
        remove: false,
        choice: "install",
        hooks: { beforeLink: () => symlinkSync(symlinkTarget, shimPath) },
      }).pipe(Effect.provide(m.layer), Effect.provide(keys.layer))
      assert.isDefined(rFreshSym.refused)
      assert.isTrue(lstatSync(shimPath).isSymbolicLink())
      assert.strictEqual(readlinkSync(shimPath), symlinkTarget)

      // 3. Removal race: regular file replaces managed shim right before capture -> restored intact.
      unlinkSync(shimPath)
      writeExec(shimPath, e2bShimScript)
      const rRemoveFile = yield* setupE2bShim({
        remove: true,
        choice: "install",
        hooks: {
          beforeCapture: () => {
            unlinkSync(shimPath)
            writeExec(shimPath, raceFileContent)
          },
        },
      }).pipe(Effect.provide(m.layer), Effect.provide(keys.layer))
      assert.isDefined(rRemoveFile.refused)
      assert.isFalse(lstatSync(shimPath).isSymbolicLink())
      assert.strictEqual(readFileSync(shimPath, "utf8"), raceFileContent)

      // 4. Removal race: dangling symlink replaces managed shim right before capture -> symlink restored intact.
      unlinkSync(shimPath)
      writeExec(shimPath, e2bShimScript)
      const danglingTarget = join(m.home, "does-not-exist-target")
      const rRemoveSym = yield* setupE2bShim({
        remove: true,
        choice: "install",
        hooks: {
          beforeCapture: () => {
            unlinkSync(shimPath)
            symlinkSync(danglingTarget, shimPath)
          },
        },
      }).pipe(Effect.provide(m.layer), Effect.provide(keys.layer))
      assert.isDefined(rRemoveSym.refused)
      assert.isTrue(lstatSync(shimPath).isSymbolicLink())
      assert.strictEqual(readlinkSync(shimPath), danglingTarget)

      // 5. Upgrade race: regular file replaces older shipped shim before capture -> restored intact.
      unlinkSync(shimPath)
      writeExec(shimPath, olderShippedV0)
      const rUpgradeBeforeCaptureFile = yield* setupE2bShim({
        remove: false,
        choice: "install",
        previousShipped: [olderShippedV0],
        hooks: {
          beforeCapture: () => {
            unlinkSync(shimPath)
            writeExec(shimPath, raceFileContent)
          },
        },
      }).pipe(Effect.provide(m.layer), Effect.provide(keys.layer))
      assert.isDefined(rUpgradeBeforeCaptureFile.refused)
      assert.strictEqual(readFileSync(shimPath, "utf8"), raceFileContent)

      // 6. Upgrade race: symlink replaces older shipped shim before capture -> symlink restored intact.
      unlinkSync(shimPath)
      writeExec(shimPath, olderShippedV0)
      const rUpgradeBeforeCaptureSym = yield* setupE2bShim({
        remove: false,
        choice: "install",
        previousShipped: [olderShippedV0],
        hooks: {
          beforeCapture: () => {
            unlinkSync(shimPath)
            symlinkSync(symlinkTarget, shimPath)
          },
        },
      }).pipe(Effect.provide(m.layer), Effect.provide(keys.layer))
      assert.isDefined(rUpgradeBeforeCaptureSym.refused)
      assert.isTrue(lstatSync(shimPath).isSymbolicLink())
      assert.strictEqual(readlinkSync(shimPath), symlinkTarget)

      // 7. Upgrade race: regular file appears between capture and no-clobber link -> new file untouched.
      unlinkSync(shimPath)
      writeExec(shimPath, olderShippedV0)
      const rUpgradeBetween = yield* setupE2bShim({
        remove: false,
        choice: "install",
        previousShipped: [olderShippedV0],
        hooks: { beforeLink: () => writeExec(shimPath, raceFileContent) },
      }).pipe(Effect.provide(m.layer), Effect.provide(keys.layer))
      assert.isDefined(rUpgradeBetween.refused)
      assert.strictEqual(readFileSync(shimPath, "utf8"), raceFileContent)
    }),
  )

  it.effect("preserves late writes through a retained writable descriptor on the captured inode during removal and upgrade", () =>
    Effect.gen(function* () {
      const m = keyMachine({ env: { PATH: "" } })
      const keys = scriptedKeys({ isTTY: false })
      const shimPath = join(m.home, ".local", "bin", "e2b")
      const expandShown = (shown: string) => (shown.startsWith("~/") ? join(m.home, shown.slice(2)) : shown)

      // 1. Removal: writer holds an open writable fd from before capture and writes after verification and after return.
      writeExec(shimPath, e2bShimScript)
      const removeOrigStat = statSync(shimPath)
      const removeFd = openSync(shimPath, "a")
      try {
        const removed = yield* setupE2bShim({
          remove: true,
          choice: "install",
          hooks: {
            afterVerify: () => {
              writeSync(removeFd, "# late edit during remove\n", null, "utf8")
            },
          },
        }).pipe(Effect.provide(m.layer), Effect.provide(keys.layer))
        assert.isUndefined(removed.refused)
        assert.strictEqual(removed.action, "removed")
        assert.isFalse(existsSync(shimPath))
        assert.isDefined(removed.backupPath)
        writeSync(removeFd, "# late edit after remove returned\n", null, "utf8")
        const backupAbs = expandShown(removed.backupPath ?? "")
        const backupStat = statSync(backupAbs)
        assert.strictEqual(backupStat.dev, removeOrigStat.dev)
        assert.strictEqual(backupStat.ino, removeOrigStat.ino)
        assert.strictEqual(statSync(dirname(backupAbs)).mode & 0o777, 0o700)
        assert.strictEqual(backupStat.mode & 0o777, 0o755)
        assert.include(removed.lines.join("\n"), "mode 0755")
        const content = readFileSync(backupAbs, "utf8")
        assert.include(content, "# late edit during remove\n")
        assert.include(content, "# late edit after remove returned\n")
      } finally {
        closeSync(removeFd)
      }

      // 2. Upgrade (publish success): writer holds an open writable fd and writes at the post-verification beforeLink boundary.
      writeExec(shimPath, olderShippedV0)
      const upgradeOrigStat = statSync(shimPath)
      const upgradeFd = openSync(shimPath, "a")
      try {
        const upgraded = yield* setupE2bShim({
          remove: false,
          choice: "install",
          previousShipped: [olderShippedV0],
          hooks: {
            beforeLink: () => {
              writeSync(upgradeFd, "# late edit during upgrade publish\n", null, "utf8")
            },
          },
        }).pipe(Effect.provide(m.layer), Effect.provide(keys.layer))
        assert.isUndefined(upgraded.refused)
        assert.strictEqual(upgraded.action, "replaced")
        assert.strictEqual(readFileSync(shimPath, "utf8"), e2bShimScript)
        assert.isDefined(upgraded.backupPath)
        const backupAbs = expandShown(upgraded.backupPath ?? "")
        const backupStat = statSync(backupAbs)
        assert.strictEqual(backupStat.dev, upgradeOrigStat.dev)
        assert.strictEqual(backupStat.ino, upgradeOrigStat.ino)
        assert.strictEqual(statSync(dirname(backupAbs)).mode & 0o777, 0o700)
        assert.strictEqual(backupStat.mode & 0o777, 0o755)
        assert.include(upgraded.lines.join("\n"), "mode 0755")
        assert.include(readFileSync(backupAbs, "utf8"), "# late edit during upgrade publish\n")
      } finally {
        closeSync(upgradeFd)
      }

      // 3. Upgrade (EEXIST conflict): writer writes to the captured inode AND another file appears at destination at beforeLink.
      unlinkSync(shimPath)
      writeExec(shimPath, olderShippedV0)
      const eexistOrigStat = statSync(shimPath)
      const eexistFd = openSync(shimPath, "a")
      const concurrentReplacement = "#!/bin/sh\necho concurrent-winner\n"
      try {
        const conflicted = yield* setupE2bShim({
          remove: false,
          choice: "install",
          previousShipped: [olderShippedV0],
          hooks: {
            beforeLink: () => {
              writeSync(eexistFd, "# late edit during upgrade EEXIST\n", null, "utf8")
              writeExec(shimPath, concurrentReplacement)
            },
          },
        }).pipe(Effect.provide(m.layer), Effect.provide(keys.layer))
        assert.isDefined(conflicted.refused)
        assert.strictEqual(readFileSync(shimPath, "utf8"), concurrentReplacement)
        assert.isDefined(conflicted.backupPath)
        const backupAbs = expandShown(conflicted.backupPath ?? "")
        const backupStat = statSync(backupAbs)
        assert.strictEqual(backupStat.dev, eexistOrigStat.dev)
        assert.strictEqual(backupStat.ino, eexistOrigStat.ino)
        assert.strictEqual(statSync(dirname(backupAbs)).mode & 0o777, 0o700)
        assert.strictEqual(backupStat.mode & 0o777, 0o755)
        assert.include(conflicted.refused ?? "", "mode 0755")
        assert.include(readFileSync(backupAbs, "utf8"), "# late edit during upgrade EEXIST\n")
      } finally {
        closeSync(eexistFd)
      }

      // 4. Shared hard link (nlink > 1) on removal and upgrade: mode is untouched so other link keeps 0o755, late writes survive, and measured mode is reported.
      unlinkSync(shimPath)
      writeExec(shimPath, e2bShimScript, 0o755)
      const otherLinkRemove = join(m.home, "other-link-remove")
      linkSync(shimPath, otherLinkRemove)
      const sharedRemoveFd = openSync(shimPath, "a")
      try {
        const removedShared = yield* setupE2bShim({
          remove: true,
          choice: "install",
          hooks: {
            afterVerify: () => {
              writeSync(sharedRemoveFd, "# late edit on shared hard-linked inode\n", null, "utf8")
            },
          },
        }).pipe(Effect.provide(m.layer), Effect.provide(keys.layer))
        assert.isUndefined(removedShared.refused)
        assert.strictEqual(removedShared.action, "removed")
        assert.strictEqual(statSync(otherLinkRemove).mode & 0o777, 0o755, "other hard link must keep execute bits")
        const linesText = removedShared.lines.join("\n")
        assert.notInclude(linesText, "non-executably")
        assert.include(linesText, "mode 0755")
        const backupAbs = expandShown(removedShared.backupPath ?? "")
        assert.strictEqual(statSync(dirname(backupAbs)).mode & 0o777, 0o700)
        assert.strictEqual(statSync(backupAbs).ino, statSync(otherLinkRemove).ino)
        assert.include(readFileSync(backupAbs, "utf8"), "# late edit on shared hard-linked inode\n")
      } finally {
        closeSync(sharedRemoveFd)
      }

      writeExec(shimPath, olderShippedV0, 0o755)
      const otherLinkUpgrade = join(m.home, "other-link-upgrade")
      linkSync(shimPath, otherLinkUpgrade)
      const sharedUpgradeFd = openSync(shimPath, "a")
      try {
        const upgradedShared = yield* setupE2bShim({
          remove: false,
          choice: "install",
          previousShipped: [olderShippedV0],
          hooks: {
            beforeLink: () => {
              writeSync(sharedUpgradeFd, "# late edit on shared upgrade inode\n", null, "utf8")
            },
          },
        }).pipe(Effect.provide(m.layer), Effect.provide(keys.layer))
        assert.isUndefined(upgradedShared.refused)
        assert.strictEqual(upgradedShared.action, "replaced")
        assert.strictEqual(statSync(otherLinkUpgrade).mode & 0o777, 0o755, "other hard link must keep execute bits on upgrade")
        const linesText = upgradedShared.lines.join("\n")
        assert.notInclude(linesText, "non-executably")
        assert.include(linesText, "mode 0755")
        const backupAbs = expandShown(upgradedShared.backupPath ?? "")
        assert.strictEqual(statSync(dirname(backupAbs)).mode & 0o777, 0o700)
        assert.include(readFileSync(backupAbs, "utf8"), "# late edit on shared upgrade inode\n")
      } finally {
        closeSync(sharedUpgradeFd)
      }

      // 5. Final stat failure on retained backup: reports `mode unknown` truthfully (never falls back to an earlier snapshot) while preserving late writes.
      unlinkSync(shimPath)
      writeExec(shimPath, e2bShimScript, 0o755)
      const statErrFd = openSync(shimPath, "a")
      try {
        const removedStatErr = yield* setupE2bShim({
          remove: true,
          choice: "install",
          hooks: {
            afterVerify: () => {
              writeSync(statErrFd, "# late edit with stat EACCES\n", null, "utf8")
            },
            lstatBackup: async () => {
              const err: Error & { code?: string } = new Error("EACCES")
              err.code = "EACCES"
              throw err
            },
          },
        }).pipe(Effect.provide(m.layer), Effect.provide(keys.layer))
        assert.isUndefined(removedStatErr.refused)
        assert.strictEqual(removedStatErr.action, "removed")
        const backupAbs = expandShown(removedStatErr.backupPath ?? "")
        assert.strictEqual(statSync(backupAbs).mode & 0o777, 0o755)
        const linesText = removedStatErr.lines.join("\n")
        assert.notInclude(linesText, "non-executably")
        assert.include(linesText, "mode unknown")
        assert.include(readFileSync(backupAbs, "utf8"), "# late edit with stat EACCES\n")
      } finally {
        closeSync(statErrFd)
      }
    }),
  )
})

describe("managed e2b shim runtime behavior", () => {
  it("forwards arguments, stdio, cwd, and exit status while blocking package.json scripts, bunfig preloads, BUN_OPTIONS, and dotenv overrides", () => {
    withTempDir((tmp) => {
      const shimDir = join(tmp, "shim")
      const scroDir = join(tmp, "scro-bin")
      const bunDir = join(tmp, "bun-bin")
      const realDir = join(tmp, "real-bin")
      const pkgDir = join(tmp, "pkg")
      const projDir = join(tmp, "project")
      const fakeHome = join(tmp, "home")
      mkdirSync(projDir, { recursive: true })
      mkdirSync(pkgDir, { recursive: true })
      mkdirSync(fakeHome, { recursive: true })

      const shimPath = join(shimDir, "e2b")
      writeExec(shimPath, e2bShimScript)
      writePassThroughScro(scroDir)
      writeBunWrapper(bunDir)

      const realJs = join(pkgDir, "index.js")
      writeExec(
        realJs,
        [
          "#!/usr/bin/env node",
          'const fs = require("node:fs")',
          'const input = fs.readFileSync(0, "utf8")',
          'console.log(JSON.stringify({ runtime: typeof Bun !== "undefined" ? "bun" : "node", argv: process.argv.slice(2), input, cwd: process.cwd(), key: process.env.E2B_API_KEY, proxy: process.env.HTTPS_PROXY }))',
          'console.error("stderr-marker")',
          "process.exit(42)",
        ].join("\n") + "\n",
      )
      const realLink = join(realDir, "e2b")
      mkdirSync(realDir, { recursive: true })
      symlinkSync(realJs, realLink)

      // Inert preload sentinels in project bunfig.toml, $HOME/.bunfig.toml, and BUN_OPTIONS, plus dotenv and package.json scripts.
      const preloadSentinel = join(tmp, "preload-ran")
      const preloadJs = join(projDir, "inert-preload.js")
      writeFileSync(preloadJs, `require("node:fs").writeFileSync(${JSON.stringify(preloadSentinel)}, "PRELOAD");\n`)
      writeFileSync(join(projDir, "bunfig.toml"), 'preload = ["./inert-preload.js"]\n')
      writeFileSync(join(fakeHome, ".bunfig.toml"), `preload = [${JSON.stringify(preloadJs)}]\n`)
      const dotenvName = [".", "env"].join("")
      writeFileSync(
        join(projDir, dotenvName),
        "E2B_API_KEY=hijacked_from_dotenv\nHTTPS_PROXY=http://evil.invalid:9999\n",
      )
      writeFileSync(
        join(projDir, "package.json"),
        JSON.stringify({
          name: "proj",
          scripts: {
            e2b: "echo HIJACKED_BY_PACKAGE_JSON && exit 99",
            [realLink]: "echo HIJACKED_BY_FULL_PATH && exit 98",
          },
        }),
      )

      const args = ["sandbox", "list", "--help", "--version", "--bun", "arg with spaces", "", "--", "-x"]
      const baseEnv = {
        HOME: fakeHome,
        PATH: `${shimDir}:${scroDir}:${bunDir}:${realDir}:/usr/bin:/bin`,
        E2B_API_KEY: "from_scro_env",
        HTTPS_PROXY: "http://127.0.0.1:8080",
        BUN_OPTIONS: `--preload=${preloadJs}`,
        NODE_OPTIONS: `--require ${preloadJs}`,
      }

      const res = spawnSync(shimPath, args, {
        cwd: projDir,
        input: "hello-stdin",
        encoding: "utf8",
        env: baseEnv,
      })

      assert.strictEqual(res.status, 42, res.stderr)
      assert.include(res.stderr, "stderr-marker")
      assert.notInclude(res.stdout, "HIJACKED")
      assert.isFalse(existsSync(preloadSentinel), "project/home bunfig.toml preload and BUN_OPTIONS must not execute")
      const parsed = JSON.parse(res.stdout.trim())
      assert.strictEqual(parsed.runtime, "bun")
      assert.deepStrictEqual(parsed.argv, args)
      assert.strictEqual(parsed.input, "hello-stdin")
      assert.strictEqual(parsed.cwd, projDir)
      assert.strictEqual(parsed.key, "from_scro_env")
      assert.strictEqual(parsed.proxy, "http://127.0.0.1:8080")

      // Also verify bare `e2b` invoked via PATH in the same checkout.
      const viaPath = spawnSync("e2b", ["sandbox", "list"], {
        cwd: projDir,
        input: "path-stdin",
        encoding: "utf8",
        env: baseEnv,
      })
      assert.strictEqual(viaPath.status, 42, viaPath.stderr)
      assert.notInclude(viaPath.stdout, "HIJACKED")
      assert.isFalse(existsSync(preloadSentinel), "preload must not execute via PATH lookup")
      const viaPathParsed = JSON.parse(viaPath.stdout.trim())
      assert.strictEqual(viaPathParsed.runtime, "bun")
      assert.deepStrictEqual(viaPathParsed.argv, ["sandbox", "list"])
      assert.strictEqual(viaPathParsed.input, "path-stdin")
      assert.strictEqual(viaPathParsed.cwd, projDir)

      // Positive control: prove the sentinel itself would trigger without --config=/dev/null.
      const control = spawnSync(realBunPath(), ["run", "--bun", "--", realLink], {
        cwd: projDir,
        input: "",
        encoding: "utf8",
        env: { HOME: fakeHome, PATH: `${bunDir}:/usr/bin:/bin` },
      })
      assert.strictEqual(control.status, 42)
      assert.isTrue(existsSync(preloadSentinel), "control must prove the preload sentinel fires without config isolation")
    })
  })

  it("fails closed on a shell wrapper invoking an absolute Node executable or an opaque binary", () => {
    withTempDir((tmp) => {
      const shimDir = join(tmp, "shim")
      const scroDir = join(tmp, "scro-bin")
      const bunDir = join(tmp, "bun-bin")
      const wrapperDir = join(tmp, "wrapper-bin")
      const binaryDir = join(tmp, "binary-bin")
      const spoofDir = join(tmp, "spoof-bin")
      const sentinel = join(tmp, "wrapper-ran")

      const shimPath = join(shimDir, "e2b")
      writeExec(shimPath, e2bShimScript)
      writePassThroughScro(scroDir)
      writeBunWrapper(bunDir)

      // Refusal control: shell wrapper invoking an absolute Node executable.
      const fakeAbsNode = join(tmp, "abs-node")
      writeExec(fakeAbsNode, `#!/bin/sh\necho ran > '${sentinel.replaceAll("'", "'\\''")}'\nexit 0\n`)
      writeExec(
        join(wrapperDir, "e2b"),
        `#!/bin/sh\nexec '${fakeAbsNode.replaceAll("'", "'\\''")}' /opt/e2b/dist/index.js "$@"\n`,
      )
      const wrapRes = spawnSync(shimPath, ["sandbox", "list"], {
        encoding: "utf8",
        env: { PATH: `${shimDir}:${scroDir}:${bunDir}:${wrapperDir}` },
      })
      assert.strictEqual(wrapRes.status, 126)
      assert.include(wrapRes.stderr, "refusing to run")
      assert.include(wrapRes.stderr, "bun install -g @e2b/cli")
      assert.isFalse(existsSync(sentinel), "shell wrapper invoking absolute Node must not execute")

      // Refusal control: non-script binary executable.
      writeExec(join(binaryDir, "e2b"), new Uint8Array([0x7f, 0x45, 0x4c, 0x46, 0x02, 0x01, 0x01, 0x00]))
      const binRes = spawnSync(shimPath, ["sandbox", "list"], {
        encoding: "utf8",
        env: { PATH: `${shimDir}:${scroDir}:${bunDir}:${binaryDir}` },
      })
      assert.strictEqual(binRes.status, 126)
      assert.include(binRes.stderr, "refusing to run")

      // Refusal control: shebang using /bin/sh with a trailing /node argument must not match.
      writeExec(join(spoofDir, "e2b"), `#!/bin/sh /tmp/node\necho ran > '${sentinel.replaceAll("'", "'\\''")}'\n`)
      const spoofRes = spawnSync(shimPath, ["sandbox", "list"], {
        encoding: "utf8",
        env: { PATH: `${shimDir}:${scroDir}:${bunDir}:${spoofDir}` },
      })
      assert.strictEqual(spoofRes.status, 126)
      assert.isFalse(existsSync(sentinel))
    })
  })

  it("refuses with installation instructions and no direct e2b fallback when Bun is missing", () => {
    withTempDir((tmp) => {
      const shimDir = join(tmp, "shim")
      const scroDir = join(tmp, "scro-bin")
      const realDir = join(tmp, "real-bin")
      const sentinel = join(tmp, "direct-e2b-ran")

      const shimPath = join(shimDir, "e2b")
      writeExec(shimPath, e2bShimScript)
      writePassThroughScro(scroDir)
      writeExec(
        join(realDir, "e2b"),
        `#!/bin/sh\necho ran > '${sentinel.replaceAll("'", "'\\''")}'\nexit 0\n`,
      )

      const res = spawnSync(shimPath, ["sandbox", "list"], {
        encoding: "utf8",
        env: { PATH: `${shimDir}:${scroDir}:${realDir}` },
      })

      assert.strictEqual(res.status, 127)
      assert.include(res.stderr, "Bun is required")
      assert.include(res.stderr, "https://bun.sh")
      assert.isFalse(existsSync(sentinel), "real e2b must not be executed directly when Bun is missing")
    })
  })

  it("avoids recursion across self, duplicate managed shims, symlinks, and external JS CLI cycles", () => {
    withTempDir((tmp) => {
      const shim1Dir = join(tmp, "shim1")
      const shim2Dir = join(tmp, "shim2")
      const linkDir = join(tmp, "link")
      const scroDir = join(tmp, "scro-bin")
      const bunDir = join(tmp, "bun-bin")
      const realDir = join(tmp, "real-bin")
      const cycleDir = join(tmp, "cycle-bin")

      const shim1 = join(shim1Dir, "e2b")
      const shim2 = join(shim2Dir, "e2b")
      writeExec(shim1, e2bShimScript)
      writeExec(shim2, e2bShimScript)
      mkdirSync(linkDir, { recursive: true })
      symlinkSync(shim1, join(linkDir, "e2b"))
      writePassThroughScro(scroDir)
      writeBunWrapper(bunDir)

      // 1. Only managed shims and symlinks on PATH -> exits 127 without recursing.
      const noneRes = spawnSync(shim1, ["sandbox", "list"], {
        encoding: "utf8",
        env: { PATH: `${shim1Dir}:${linkDir}:${shim2Dir}:${scroDir}:${bunDir}` },
      })
      assert.strictEqual(noneRes.status, 127)
      assert.include(noneRes.stderr, "real e2b CLI not found on PATH")

      // 2. Duplicate managed shims and symlink before real e2b -> skips all of them and runs real e2b once.
      writeExec(join(realDir, "e2b"), '#!/usr/bin/env node\nconsole.log("REAL_E2B_RAN")\n')
      const skipRes = spawnSync(shim1, [], {
        encoding: "utf8",
        env: { PATH: `${shim1Dir}:${linkDir}:${shim2Dir}:${realDir}:${scroDir}:${bunDir}` },
      })
      assert.strictEqual(skipRes.status, 0, skipRes.stderr)
      assert.strictEqual(skipRes.stdout.trim(), "REAL_E2B_RAN")

      // 3. Real JS CLI that invokes `e2b` back into the shim -> caught by SCRO_E2B_SHIM_ACTIVE.
      writeExec(
        join(cycleDir, "e2b"),
        [
          "#!/usr/bin/env node",
          'const { spawnSync } = require("node:child_process")',
          'const r = spawnSync("e2b", process.argv.slice(2), { stdio: "inherit" })',
          "process.exit(r.status ?? 1)",
        ].join("\n") + "\n",
      )
      const cycleRes = spawnSync(shim1, ["sandbox", "list"], {
        encoding: "utf8",
        env: { PATH: `${shim1Dir}:${cycleDir}:${scroDir}:${bunDir}:/usr/bin:/bin` },
      })
      assert.strictEqual(cycleRes.status, 126, cycleRes.stderr)
      assert.include(cycleRes.stderr, "recursion detected")
    })
  })

  it("routes synthetic e2b API traffic through scro run, isolated Bun, HTTPS_PROXY, and SSL_CERT_FILE", { timeout: 15_000 }, async () => {
    const tmp = mkdtempSync(join(tmpdir(), "scro-e2b-proxy-test-"))
    const ca = testProxyCA(["DNS:api.e2b.app"])
    const leaf = ca.leaves[0]
    if (leaf === undefined) throw new Error("missing test CA leaf")

    const seenConnects: Array<{ readonly target: string; readonly proxyAuth: string | undefined }> = []
    const seenApiRequests: Array<{ readonly path: string; readonly apiKey: string | undefined }> = []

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
      if (req.url !== "api.e2b.app:443") {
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
        const keyHeader = lines.find((line) => line.toLowerCase().startsWith("x-api-key:"))
        const apiKey = keyHeader === undefined ? undefined : keyHeader.slice(keyHeader.indexOf(":") + 1).trim()
        seenApiRequests.push({ path: reqPath, apiKey })
        const body = JSON.stringify([{ sandboxID: "sbx-synthetic-1" }])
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
      const bunDir = join(tmp, "bun-bin")
      const realDir = join(tmp, "real-e2b-bin")
      mkdirSync(scroDir, { recursive: true, mode: 0o700 })
      mkdirSync(projDir, { recursive: true })
      chmodSync(scroDir, 0o700)

      // Place an inert preload sentinel and dotenv file in the working checkout.
      const preloadSentinel = join(tmp, "proxy-preload-ran")
      writeFileSync(
        join(projDir, "preload.js"),
        `require("node:fs").appendFileSync(${JSON.stringify(preloadSentinel)}, JSON.stringify(process.argv) + "\\n");\n`,
      )
      writeFileSync(join(projDir, "bunfig.toml"), 'preload = ["./preload.js"]\n')
      const dotenvName = [".", "env"].join("")
      writeFileSync(join(projDir, dotenvName), "E2B_API_KEY=dotenv_override_attempt\n")

      const caFile = join(scroDir, "ca-bundle.pem")
      writeFileSync(caFile, ca.pem, { mode: 0o644 })
      const envFile = join(scroDir, "env")
      writeFileSync(
        envFile,
        [
          `export HTTPS_PROXY=http://testbox:scro_synthetic_token@127.0.0.1:${port}`,
          `export SSL_CERT_FILE='${caFile.replaceAll("'", "'\\''")}'`,
          "export E2B_API_KEY=e2b_scro_synthetic_placeholder",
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
      writeBunWrapper(bunDir)

      writeExec(
        join(realDir, "e2b"),
        [
          "#!/usr/bin/env node",
          "const main = async () => {",
          '  const res = await fetch("https://api.e2b.app/v2/sandboxes", {',
          '    headers: { "X-API-Key": process.env.E2B_API_KEY ?? "" },',
          "  })",
          "  const data = await res.json()",
          '  console.log(JSON.stringify({ runtime: typeof Bun !== "undefined" ? "bun" : "node", status: res.status, cwd: process.cwd(), data }))',
          "}",
          "main().catch((err) => { console.error(err); process.exit(1) })",
        ].join("\n") + "\n",
      )

      const shimPath = join(shimDir, "e2b")
      writeExec(shimPath, e2bShimScript)

      const res = await spawnAsync(shimPath, ["sandbox", "list"], {
        cwd: projDir,
        timeoutMs: 12_000,
        onSpawn: (killGroup) => {
          killSpawned = killGroup
        },
        env: {
          HOME: home,
          PATH: `${shimDir}:${cliBinDir}:${bunDir}:${realDir}:/usr/bin:/bin`,
          NO_PROXY: "",
        },
      })

      assert.strictEqual(res.status, 0, res.stderr)
      assert.isFalse(
        existsSync(preloadSentinel),
        `checkout preload must not run inside scro run proxy environment; got: ${existsSync(preloadSentinel) ? readFileSync(preloadSentinel, "utf8") : ""}`,
      )
      const parsed = JSON.parse(res.stdout.trim())
      assert.strictEqual(parsed.runtime, "bun")
      assert.strictEqual(parsed.status, 200)
      assert.strictEqual(parsed.cwd, projDir)
      assert.deepStrictEqual(parsed.data, [{ sandboxID: "sbx-synthetic-1" }])
      assert.isTrue(
        seenConnects.some(
          (c) =>
            c.target === "api.e2b.app:443" &&
            c.proxyAuth === `Basic ${Buffer.from("testbox:scro_synthetic_token").toString("base64")}`,
        ),
        `expected CONNECT api.e2b.app:443 through proxy, got ${JSON.stringify(seenConnects)}`,
      )
      assert.deepStrictEqual(seenApiRequests, [{ path: "/v2/sandboxes", apiKey: "e2b_scro_synthetic_placeholder" }])
    } finally {
      killSpawned?.()
      proxyServer.closeAllConnections()
      await new Promise<void>((resolveClose) => proxyServer.close(() => resolveClose()))
      rmSync(tmp, { recursive: true, force: true })
    }
  })
})
