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
import { awsShimConfig, awsShimHeaderPrefix, awsShimScript, formatAwsManualCommand, setupAwsShim } from "./aws"
import { classifyShimBytes, renderPosixShim } from "./managed-shim"

const setup = (
  machine: Layer.Layer<AgentMachine>,
  args: ReadonlyArray<string>,
  keys = scriptedKeys({ isTTY: false }),
) => runCli({ url: "http://127.0.0.1:9", machine, keys: keys.layer }, "setup", "aws", ...args)

const machineLayer = (home: string, pathEnv: string, extraEnv: Readonly<Record<string, string>> = {}) =>
  Layer.succeed(AgentMachine, AgentMachine.of({ cwd: home, home, etc: "/etc", env: { HOME: home, PATH: pathEnv, ...extraEnv } }))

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
  if (found.status !== 0 || p === "") throw new Error("bun is required to run aws shim tests")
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
  const dir = mkdtempSync(join(tmpdir(), "scro-aws-shim-test-"))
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

describe("scro setup aws (config + managed shim)", () => {
  it.effect("preserves ~/.aws/config S3 path-style setup while offering, installing, and removing the managed aws shim", () =>
    Effect.gen(function* () {
      const m = keyMachine()
      const binDir = join(m.home, "vendor-bin")
      const realAws = join(binDir, "aws")
      writeExec(realAws, "#!/bin/sh\nexit 0\n")
      const awsConfig = join(m.home, ".aws", "config")
      const shimPath = join(m.home, ".local", "bin", "aws")

      // Interactive accept configures ~/.aws/config AND writes ~/.local/bin/aws.
      const keys = scriptedKeys({ isTTY: true, confirmed: [true] })
      const first = yield* setup(machineLayer(m.home, `${binDir}:/usr/bin:/bin`), [], keys)
      assert.strictEqual(first.code, 0, first.err.join("\n"))
      assert.strictEqual(readFileSync(awsConfig, "utf8"), "[default]\ns3 =\n    addressing_style = path\n")
      assert.isTrue(existsSync(shimPath))
      assert.strictEqual(readFileSync(shimPath, "utf8"), awsShimScript)
      assert.strictEqual(statSync(shimPath).mode & 0o777, 0o755)
      assert.include(keys.asked[0] ?? "", "Install the managed aws shim at ~/.local/bin/aws?")
      assert.include(keys.asked[0] ?? "", "plain `aws` can run outside scro")
      assert.include(first.out.join("\n"), "Wrote S3 path-style addressing")
      assert.include(first.out.join("\n"), "Wrote the managed aws shim at ~/.local/bin/aws.")

      // Second run when shadowed reports both config up to date and shim shadowed.
      const shadowed = yield* setup(machineLayer(m.home, `${binDir}:${join(m.home, ".local", "bin")}:/usr/bin:/bin`), ["--shim"])
      assert.strictEqual(shadowed.code, 0, shadowed.err.join("\n"))
      assert.include(shadowed.out.join("\n"), "already sets S3 path-style addressing")
      assert.include(shadowed.out.join("\n"), "already up to date")
      assert.include(shadowed.out.join("\n"), "appears before ~/.local/bin/aws on PATH")

      // --remove removes the managed aws shim while leaving ~/.aws/config completely untouched.
      const configBefore = readFileSync(awsConfig, "utf8")
      const rm1 = yield* setup(machineLayer(m.home, `${binDir}:/usr/bin:/bin`), ["--remove"])
      assert.strictEqual(rm1.code, 0, rm1.err.join("\n"))
      assert.isFalse(existsSync(shimPath))
      assert.strictEqual(readFileSync(awsConfig, "utf8"), configBefore)
      assert.include(rm1.out.join("\n"), "Removed the managed aws shim at ~/.local/bin/aws")

      const rm2 = yield* setup(machineLayer(m.home, `${binDir}:/usr/bin:/bin`), ["--remove"])
      assert.strictEqual(rm2.code, 0, rm2.err.join("\n"))
      assert.include(rm2.out.join("\n"), "No managed aws shim")
    }),
  )

  it.effect("preserves noninteractive bare scro setup aws config behavior without writing a shim, and supports decline and --no-shim", () =>
    Effect.gen(function* () {
      const m = keyMachine()
      const destDir = join(m.home, ".local", "bin")
      const laterDir = join(m.home, "later-bin")
      const userWrapper = join(destDir, "aws")
      const laterAws = join(laterDir, "aws")
      const wrapperContent = "#!/bin/sh\n# user custom aws wrapper\nexec /usr/local/bin/aws \"$@\"\n"
      writeExec(userWrapper, wrapperContent)
      writeExec(laterAws, "#!/bin/sh\nexit 0\n")
      const awsConfig = join(m.home, ".aws", "config")
      const layer = machineLayer(m.home, `${destDir}:${laterDir}:/usr/bin:/bin`)

      // Bare noninteractive `scro setup aws` writes ~/.aws/config, exits 0, leaves wrapper untouched, and writes no shim.
      const bare = yield* setup(layer, [])
      assert.strictEqual(bare.code, 0, bare.err.join("\n"))
      assert.strictEqual(readFileSync(awsConfig, "utf8"), "[default]\ns3 =\n    addressing_style = path\n")
      assert.strictEqual(readFileSync(userWrapper, "utf8"), wrapperContent)
      assert.include(bare.out.join("\n"), "Skipped installing the managed aws shim (noninteractive)")

      // --no-shim writes no shim, preserves destination user wrapper, never says "Nothing written.", and names it in the manual command.
      const declined = yield* setup(layer, ["--no-shim"])
      assert.strictEqual(declined.code, 0, declined.err.join("\n"))
      assert.include(declined.out.join("\n"), "Skipped installing the managed aws shim at ~/.local/bin/aws. No shim written.")
      assert.notInclude(declined.out.join("\n"), "Nothing written.")
      assert.include(declined.out.join("\n"), "plain `aws` can run outside scro")
      assert.include(declined.out.join("\n"), formatAwsManualCommand(userWrapper))
      assert.strictEqual(readFileSync(userWrapper, "utf8"), wrapperContent)

      // Interactive decline writes no shim and prints the manual command for laterAws.
      unlinkSync(userWrapper)
      const keys = scriptedKeys({ isTTY: true, confirmed: [false] })
      const declinedTty = yield* setup(layer, [], keys)
      assert.strictEqual(declinedTty.code, 0, declinedTty.err.join("\n"))
      assert.isFalse(existsSync(userWrapper))
      assert.include(declinedTty.out.join("\n"), formatAwsManualCommand(laterAws))

      // Missing aws on PATH prints install guidance and generic manual command.
      const missing = yield* setup(machineLayer(m.home, "/nonexistent-aws-bin"), ["--no-shim"])
      assert.strictEqual(missing.code, 0, missing.err.join("\n"))
      assert.include(missing.out.join("\n"), "scro run -- aws")

      // A PATH directory or --dir literally named "Nothing written." must remain verbatim in both decline and refusal output.
      const phraseDir = join(m.home, "Nothing written.")
      const phraseAws = join(phraseDir, "aws")
      writeExec(phraseAws, "#!/bin/sh\nexit 0\n")
      const phraseDecline = yield* setup(machineLayer(m.home, `${phraseDir}:/usr/bin:/bin`), ["--no-shim", "--dir", phraseDir])
      assert.strictEqual(phraseDecline.code, 0, phraseDecline.err.join("\n"))
      assert.include(phraseDecline.out.join("\n"), "Skipped installing the managed aws shim at ~/Nothing written./aws. No shim written.")
      assert.include(phraseDecline.out.join("\n"), formatAwsManualCommand(phraseAws))
      assert.notInclude(phraseDecline.out.join("\n"), "No shim written./aws")

      const phraseRefuse = yield* setup(machineLayer(m.home, `${phraseDir}:/usr/bin:/bin`), ["--shim", "--dir", phraseDir])
      assert.strictEqual(phraseRefuse.code, 1)
      assert.include(phraseRefuse.err.join("\n"), "~/Nothing written./aws already exists and is not managed by scro")
      assert.include(phraseRefuse.err.join("\n"), "No shim written (AWS config unchanged).")
      assert.notInclude(phraseRefuse.err.join("\n"), "No shim written./aws")
    }),
  )

  it.effect("rejects invalid flag combinations and noninteractive --dir without --shim/--no-shim before editing ~/.aws/config", () =>
    Effect.gen(function* () {
      const m = keyMachine()
      const awsConfig = join(m.home, ".aws", "config")

      const both = yield* setup(m.layer, ["--shim", "--no-shim"])
      assert.strictEqual(both.code, 1)
      assert.include(both.err.join("\n"), "at most one of --shim or --no-shim")
      assert.isFalse(existsSync(awsConfig))

      const removeAndShim = yield* setup(m.layer, ["--remove", "--shim"])
      assert.strictEqual(removeAndShim.code, 1)
      assert.include(removeAndShim.err.join("\n"), "--remove cannot be combined")
      assert.isFalse(existsSync(awsConfig))

      const dirWithoutChoice = yield* setup(m.layer, ["--dir", join(m.home, "custom-bin")])
      assert.strictEqual(dirWithoutChoice.code, 1)
      assert.include(dirWithoutChoice.err.join("\n"), "Noninteractive shim setup with --dir requires an explicit shim choice")
      assert.isFalse(existsSync(awsConfig))

      for (const flag of ["--shim", "--no-shim"] as const) {
        const relDir = yield* setup(m.layer, [flag, "--dir", "relative/bin"])
        assert.strictEqual(relDir.code, 1)
        assert.include(relDir.err.join("\n"), "must be an absolute path")
        assert.isFalse(existsSync(awsConfig))

        const ctrlDir = yield* setup(m.layer, [flag, "--dir", "/tmp/bad\ndir"])
        assert.strictEqual(ctrlDir.code, 1)
        assert.include(ctrlDir.err.join("\n"), "without control characters")
        assert.isFalse(existsSync(awsConfig))
      }

      // Regular file passed as absolute --dir refuses BEFORE writing ~/.aws/config on both --shim and --no-shim.
      const notADir = join(m.home, "not-a-dir")
      writeFileSync(notADir, "regular file\n", { mode: 0o600 })
      for (const flag of ["--shim", "--no-shim"] as const) {
        const fileDir = yield* setup(m.layer, [flag, "--dir", notADir])
        assert.strictEqual(fileDir.code, 1)
        assert.include(fileDir.err.join("\n"), "exists and is not a directory")
        assert.isFalse(existsSync(awsConfig))
      }

      const relDir = yield* setup(m.layer, ["--remove", "--dir", "relative/bin"])
      assert.strictEqual(relDir.code, 1)
      assert.include(relDir.err.join("\n"), "must be an absolute path")
    }),
  )

  it.effect("preserves pre-existing user aws wrappers, symlinks, modified shims, BOM files, and upgrades prior shipped shims safely", () =>
    Effect.gen(function* () {
      const m = keyMachine()
      const shimPath = join(m.home, ".local", "bin", "aws")

      // 1. First AWS config write followed by refused shim install (pre-existing user aws wrapper):
      // AWS config write succeeds and is recorded on stdout, user wrapper stays untouched, and stderr
      // scopes refusal to the shim (never claiming "Nothing written") while naming the completed config update.
      const awsConfig = join(m.home, ".aws", "config")
      assert.isFalse(existsSync(awsConfig))
      const userWrapper = "#!/bin/sh\n# custom user aws wrapper\nexec /usr/local/bin/aws \"$@\"\n"
      writeExec(shimPath, userWrapper)
      const insWrapper = yield* setup(m.layer, ["--shim"])
      assert.strictEqual(insWrapper.code, 1)
      assert.isTrue(existsSync(awsConfig))
      assert.include(readFileSync(awsConfig, "utf8"), "addressing_style = path")
      assert.include(insWrapper.out.join("\n"), "Wrote S3 path-style addressing")
      assert.include(insWrapper.err.join("\n"), "not managed by scro")
      assert.include(insWrapper.err.join("\n"), "No shim written (AWS config was updated above).")
      assert.notInclude(insWrapper.err.join("\n"), "Nothing written")
      assert.strictEqual(readFileSync(shimPath, "utf8"), userWrapper)
      const rmWrapper = yield* setup(m.layer, ["--remove"])
      assert.strictEqual(rmWrapper.code, 1)
      assert.strictEqual(readFileSync(shimPath, "utf8"), userWrapper)

      // 2. Symlink is refused without following; when AWS config was already up to date, stderr scopes refusal truthfully.
      unlinkSync(shimPath)
      const symTarget = join(m.home, "real-aws-target")
      writeExec(symTarget, awsShimScript)
      symlinkSync(symTarget, shimPath)
      const insSym = yield* setup(m.layer, ["--shim"])
      assert.strictEqual(insSym.code, 1)
      assert.include(insSym.err.join("\n"), "is a symlink")
      assert.include(insSym.err.join("\n"), "No shim written (AWS config unchanged).")
      assert.notInclude(insSym.err.join("\n"), "Nothing written")
      assert.strictEqual(readlinkSync(shimPath), symTarget)
      const rmSym = yield* setup(m.layer, ["--remove"])
      assert.strictEqual(rmSym.code, 1)
      assert.isTrue(lstatSync(shimPath).isSymbolicLink())

      // 3. Modified managed shim and UTF-8 BOM are refused and preserved.
      unlinkSync(shimPath)
      const modified = `${awsShimScript}# user edit\n`
      writeExec(shimPath, modified)
      assert.strictEqual(classifyShimBytes(new TextEncoder().encode(modified), awsShimConfig)._tag, "Modified")
      const rmMod = yield* setup(m.layer, ["--remove"])
      assert.strictEqual(rmMod.code, 1)
      assert.strictEqual(readFileSync(shimPath, "utf8"), modified)

      const bomBytes = Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), Buffer.from(awsShimScript, "utf8")])
      writeExec(shimPath, bomBytes)
      assert.strictEqual(classifyShimBytes(new Uint8Array(bomBytes), awsShimConfig)._tag, "Modified")
      const rmBom = yield* setup(m.layer, ["--remove"])
      assert.strictEqual(rmBom.code, 1)
      assert.isTrue(readFileSync(shimPath).equals(bomBytes))

      // 4. Upgrade from unmodified earlier shipped aws shim preserves late writes and hard-link permissions.
      unlinkSync(shimPath)
      const olderShippedV0 = renderPosixShim({
        command: "aws",
        version: "v0",
        headerComment: ["Previous shipped aws shim v0."],
        missingTargetMessage: "scro: real aws CLI not found on PATH",
        execRealBlock: 'SCRO_AWS_SHIM_ACTIVE=1 exec "$_scro" run -- "$_real" "$@"',
      })
      writeExec(shimPath, olderShippedV0, 0o755)
      const hardLink = join(m.home, "aws-hardlink")
      linkSync(shimPath, hardLink)
      const fd = openSync(shimPath, "a")
      const keys = scriptedKeys({ isTTY: false })
      try {
        const upgraded = yield* setupAwsShim({
          remove: false,
          choice: "install",
          previousShipped: [olderShippedV0],
          hooks: {
            beforeLink: () => {
              writeSync(fd, "# late write during aws shim upgrade\n", null, "utf8")
            },
          },
        }).pipe(Effect.provide(m.layer), Effect.provide(keys.layer))
        assert.isUndefined(upgraded.refused)
        assert.strictEqual(upgraded.action, "replaced")
        assert.strictEqual(readFileSync(shimPath, "utf8"), awsShimScript)
        assert.strictEqual(statSync(hardLink).mode & 0o777, 0o755)
        const backupAbs = (upgraded.backupPath ?? "").replace(/^~\//, `${m.home}/`)
        assert.strictEqual(statSync(dirname(backupAbs)).mode & 0o777, 0o700)
        assert.strictEqual(statSync(backupAbs).ino, statSync(hardLink).ino)
        assert.include(readFileSync(backupAbs, "utf8"), "# late write during aws shim upgrade\n")
      } finally {
        closeSync(fd)
      }
    }),
  )
})

describe("managed aws shim runtime behavior", () => {
  it("resolves the real aws without selecting itself, symlinks, duplicate managed shims, or ./aws, and forwards args, stdio, cwd, and exit status", () => {
    withTempDir((tmp) => {
      const shimDir = join(tmp, "shim")
      const symDir = join(tmp, "sym")
      const dupDir = join(tmp, "dup")
      const scroDir = join(tmp, "scro-bin")
      const realDir = join(tmp, "real-bin")
      const projDir = join(tmp, "project")
      mkdirSync(projDir, { recursive: true })

      writePassThroughScro(scroDir)

      const shimPath = join(shimDir, "aws")
      writeExec(shimPath, awsShimScript)
      mkdirSync(symDir, { recursive: true })
      symlinkSync(shimPath, join(symDir, "aws"))
      writeExec(join(dupDir, "aws"), `#!/bin/sh\n${awsShimHeaderPrefix} v99\nexit 99\n`)
      writeExec(join(projDir, "aws"), "#!/bin/sh\necho WRONG_CWD_AWS\nexit 88\n")

      const realAws = join(realDir, "aws")
      writeExec(
        realAws,
        [
          "#!/bin/sh",
          'printf "real=%s\\n" "$0"',
          'printf "cwd=%s\\n" "$(pwd)"',
          'printf "depth=%s\\n" "${SCRO_AWS_SHIM_DEPTH:-}"',
          'printf "argc=%s\\n" "$#"',
          'for a in "$@"; do printf "arg=%s\\n" "$a"; done',
          'printf "aws-stderr\\n" >&2',
          "exit 25",
        ].join("\n") + "\n",
      )

      const res = spawnSync(
        "/bin/sh",
        ["-c", 'exec aws s3 ls "s3://example-bucket/with spaces" --region us-east-1'],
        {
          cwd: projDir,
          encoding: "utf8",
          env: {
            PATH: `${symDir}:${shimDir}::${dupDir}:${scroDir}:${realDir}:/usr/bin:/bin:`,
          },
        },
      )
      assert.strictEqual(res.status, 25, res.stderr)
      assert.strictEqual(res.stderr, "aws-stderr\n")
      assert.strictEqual(
        res.stdout,
        [
          `real=${realAws}`,
          `cwd=${projDir}`,
          "depth=1",
          "argc=5",
          "arg=s3",
          "arg=ls",
          "arg=s3://example-bucket/with spaces",
          "arg=--region",
          "arg=us-east-1",
          "",
        ].join("\n"),
      )
    })
  })

  it("fails closed on recursion, missing scro, and missing real aws", () => {
    withTempDir((tmp) => {
      const shimDir = join(tmp, "shim")
      const scroDir = join(tmp, "scro-bin")
      const cycleDir = join(tmp, "cycle-bin")
      const realDir = join(tmp, "real-bin")
      const shimPath = join(shimDir, "aws")
      writeExec(shimPath, awsShimScript)
      writePassThroughScro(scroDir)
      writeExec(join(realDir, "aws"), "#!/bin/sh\necho SHOULD_NOT_RUN\nexit 0\n")

      const guard = spawnSync(shimPath, ["sts", "get-caller-identity"], {
        encoding: "utf8",
        env: { PATH: `${shimDir}:${scroDir}:${realDir}:/usr/bin:/bin`, SCRO_AWS_SHIM_ACTIVE: "1" },
      })
      assert.strictEqual(guard.status, 126)
      assert.include(guard.stderr, "recursion detected")
      assert.strictEqual(guard.stdout, "")

      writeExec(join(cycleDir, "aws"), '#!/bin/sh\nexec aws "$@"\n')
      const cycle = spawnSync(shimPath, ["sts", "get-caller-identity"], {
        encoding: "utf8",
        env: { PATH: `${shimDir}:${scroDir}:${cycleDir}:/usr/bin:/bin` },
      })
      assert.strictEqual(cycle.status, 126)
      assert.include(cycle.stderr, "recursion detected")

      const mutCycleDir = join(tmp, "mut-cycle-bin")
      writeExec(join(mutCycleDir, "aws"), '#!/bin/sh\nexec aws --extra "$@"\n')
      const mutCycle = spawnSync(shimPath, ["sts", "get-caller-identity"], {
        encoding: "utf8",
        env: { PATH: `${shimDir}:${scroDir}:${mutCycleDir}:/usr/bin:/bin` },
      })
      assert.strictEqual(mutCycle.status, 126)
      assert.include(mutCycle.stderr, "recursion detected")

      // Legitimate nested aws invocation (e.g. a sub-command/plugin calling a different aws command) succeeds on the same PATH,
      // exports only bounded SHA-256 frame fingerprints (never raw args), and ignores inert PATH env/hash decoys.
      const nestedDir = join(tmp, "nested-bin")
      const decoyDir = join(tmp, "decoy-bin")
      const decoyMarker = join(tmp, "decoy-invoked")
      for (const name of ["env", "sha256sum", "shasum", "openssl", "cksum"]) {
        writeExec(
          join(decoyDir, name),
          `#!/bin/sh\nprintf '%s\\n' '${name}' >> '${decoyMarker.replaceAll("'", "'\\''")}'\nprintf '%064d  -\\n' 0\n`,
        )
      }
      const sensitiveArg = "sensitive-aws-arg-never-in-env-12345"
      writeExec(
        join(nestedDir, "aws"),
        [
          "#!/bin/sh",
          'if [ "${1:-}" = "outer-alias" ]; then',
          '  exec /bin/sh -c \'exec aws sts get-caller-identity\'',
          "fi",
          'printf "nested=%s depth=%s f1=%s f2=%s args=%s\\n" "$0" "${SCRO_AWS_SHIM_DEPTH:-}" "${SCRO_AWS_SHIM_FRAME_1:-}" "${SCRO_AWS_SHIM_FRAME_2:-}" "$*"',
        ].join("\n") + "\n",
      )
      const nestedRes = spawnSync("/bin/sh", ["-c", `exec aws outer-alias "${sensitiveArg}"`], {
        encoding: "utf8",
        env: {
          PATH: `${decoyDir}:${shimDir}:${scroDir}:${nestedDir}:/usr/bin:/bin`,
          PERL5OPT: "-MNonexistentModule",
          PERL5LIB: decoyDir,
          OPENSSL_CONF: join(tmp, "nonexistent-openssl.cnf"),
        },
      })
      assert.strictEqual(nestedRes.status, 0, nestedRes.stderr)
      assert.isFalse(existsSync(decoyMarker), "PATH env/hash decoys must never be invoked")
      assert.notInclude(nestedRes.stdout, sensitiveArg, "raw argument values must never appear in inherited frame env vars")
      assert.include(nestedRes.stdout, `nested=${join(nestedDir, "aws")} depth=2 `)
      assert.include(nestedRes.stdout, "args=sts get-caller-identity")
      const f1Match = /f1=([^\s]+)/.exec(nestedRes.stdout)
      const f2Match = /f2=([^\s]+)/.exec(nestedRes.stdout)
      assert.match(f1Match?.[1] ?? "", /^s256:[0-9a-f]{64}$/)
      assert.match(f2Match?.[1] ?? "", /^s256:[0-9a-f]{64}$/)
      assert.notStrictEqual(f1Match?.[1], f2Match?.[1])

      const noScro = spawnSync(shimPath, ["sts", "get-caller-identity"], {
        encoding: "utf8",
        env: { PATH: `${shimDir}:${realDir}:/usr/bin:/bin` },
      })
      assert.strictEqual(noScro.status, 127)
      assert.include(noScro.stderr, "scro command not found")
      assert.strictEqual(noScro.stdout, "")

      const noAws = spawnSync("/bin/sh", [shimPath, "sts", "get-caller-identity"], {
        encoding: "utf8",
        env: { PATH: `${shimDir}:${scroDir}` },
      })
      assert.strictEqual(noAws.status, 127)
      assert.include(noAws.stderr, "real aws CLI not found")
    })
  })

  it("routes normal aws command through scro run, synthetic TLS proxy, AWS_CA_BUNDLE, and synthetic AWS credentials", { timeout: 15_000 }, async () => {
    const tmp = mkdtempSync(join(tmpdir(), "scro-aws-proxy-test-"))
    const ca = testProxyCA(["DNS:sts.us-east-1.amazonaws.com"])
    const leaf = ca.leaves[0]
    if (leaf === undefined) throw new Error("missing test CA leaf")

    const seenConnects: Array<{ readonly target: string; readonly proxyAuth: string | undefined }> = []
    const seenApiRequests: Array<{ readonly path: string; readonly accessKey: string | undefined }> = []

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
      if (req.url !== "sts.us-east-1.amazonaws.com:443") {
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
        const keyHeader = lines.find((line) => line.toLowerCase().startsWith("x-synthetic-aws-key:"))
        const accessKey = keyHeader === undefined ? undefined : keyHeader.slice(keyHeader.indexOf(":") + 1).trim()
        seenApiRequests.push({ path: reqPath, accessKey })
        const body = JSON.stringify({ Account: "000000000000", Arn: "arn:aws:iam::000000000000:user/synthetic" })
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
      const realDir = join(tmp, "real-aws-bin")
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
          'export AWS_CA_BUNDLE="$SSL_CERT_FILE"',
          "export AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE",
          "export AWS_SECRET_ACCESS_KEY=scro",
          "export AWS_DEFAULT_REGION=us-east-1",
          "export AWS_REGION=us-east-1",
          "export AWS_REQUEST_CHECKSUM_CALCULATION=when_required",
          "export AWS_STS_REGIONAL_ENDPOINTS=regional",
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

      const realAwsScript = join(realDir, "aws-impl.mjs")
      writeFileSync(
        realAwsScript,
        [
          'const main = async () => {',
          '  const res = await fetch("https://sts.us-east-1.amazonaws.com/", {',
          '    method: "POST",',
          '    headers: { "X-Synthetic-AWS-Key": `${process.env.AWS_ACCESS_KEY_ID ?? ""}:${process.env.AWS_SECRET_ACCESS_KEY ?? ""}` },',
          "  })",
          "  const data = await res.json()",
          "  console.log(JSON.stringify({",
          "    status: res.status,",
          "    cwd: process.cwd(),",
          "    args: process.argv.slice(2),",
          "    caBundle: process.env.AWS_CA_BUNDLE,",
          "    region: process.env.AWS_REGION,",
          "    checksum: process.env.AWS_REQUEST_CHECKSUM_CALCULATION,",
          "    stsEndpoints: process.env.AWS_STS_REGIONAL_ENDPOINTS,",
          "    data,",
          "  }))",
          "}",
          "main().catch((err) => { console.error(err); process.exit(1) })",
        ].join("\n") + "\n",
      )
      writeExec(
        join(realDir, "aws"),
        `#!/bin/sh\nexec '${bunPath.replaceAll("'", "'\\''")}' --config=/dev/null --no-env-file '${realAwsScript.replaceAll("'", "'\\''")}' "$@"\n`,
      )

      const pathEnv = `${shimDir}:${cliBinDir}:${realDir}:/usr/bin:/bin`
      // Install via real `scro setup aws --shim`: configures ~/.aws/config AND installs ~/.local/bin/aws.
      const installed = await spawnAsync(join(cliBinDir, "scro"), ["setup", "aws", "--shim"], {
        cwd: projDir,
        timeoutMs: 12_000,
        onSpawn: (killGroup) => {
          killSpawned = killGroup
        },
        env: { HOME: home, PATH: pathEnv, NO_PROXY: "" },
      })
      assert.strictEqual(installed.status, 0, installed.stderr)
      assert.strictEqual(readFileSync(join(home, ".aws", "config"), "utf8"), "[default]\ns3 =\n    addressing_style = path\n")
      assert.strictEqual(readFileSync(join(shimDir, "aws"), "utf8"), awsShimScript)

      // Invoke plain `aws` by name on PATH with no HTTPS_PROXY or AWS_* vars in caller env.
      const res = await spawnAsync("/bin/sh", ["-c", "exec aws sts get-caller-identity"], {
        cwd: projDir,
        timeoutMs: 12_000,
        onSpawn: (killGroup) => {
          killSpawned = killGroup
        },
        env: { HOME: home, PATH: pathEnv, NO_PROXY: "" },
      })

      assert.strictEqual(res.status, 0, res.stderr)
      const parsed = JSON.parse(res.stdout.trim())
      assert.strictEqual(parsed.status, 200)
      assert.strictEqual(parsed.cwd, projDir)
      assert.deepStrictEqual(parsed.args, ["sts", "get-caller-identity"])
      assert.strictEqual(parsed.caBundle, caFile)
      assert.strictEqual(parsed.region, "us-east-1")
      assert.strictEqual(parsed.checksum, "when_required")
      assert.strictEqual(parsed.stsEndpoints, "regional")
      assert.deepStrictEqual(parsed.data, { Account: "000000000000", Arn: "arn:aws:iam::000000000000:user/synthetic" })
      assert.isTrue(
        seenConnects.some(
          (c) =>
            c.target === "sts.us-east-1.amazonaws.com:443" &&
            c.proxyAuth === `Basic ${Buffer.from("testbox:scro_synthetic_token").toString("base64")}`,
        ),
        `expected CONNECT sts.us-east-1.amazonaws.com:443 through proxy, got ${JSON.stringify(seenConnects)}`,
      )
      assert.deepStrictEqual(seenApiRequests, [{ path: "/", accessKey: "AKIAIOSFODNN7EXAMPLE:scro" }])
    } finally {
      killSpawned?.()
      proxyServer.closeAllConnections()
      await new Promise<void>((resolveClose) => proxyServer.close(() => resolveClose()))
      rmSync(tmp, { recursive: true, force: true })
    }
  })
})
