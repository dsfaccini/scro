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
import { keyMachine } from "../keys/test-machine"
import { testProxyCA } from "../keys/test-proxy-listener"
import { envFileLoaded } from "../run"
import { runCli, scriptedKeys } from "../run-cli"
import {
  formatGcloudManualCommand,
  gcloudRevokeWithheldFix,
  gcloudShimConfig,
  gcloudShimHeaderPrefix,
  gcloudShimScript,
  setupGcloudShim,
} from "./gcloud"
import { classifyShimBytes, renderPosixShim } from "./managed-shim"

const gcpPlaceholder = "scro-gcp-k3n9x2ab"

const setup = (
  machine: Layer.Layer<AgentMachine>,
  args: ReadonlyArray<string>,
  keys = scriptedKeys({ isTTY: false }),
) => runCli({ url: "http://127.0.0.1:9", machine, keys: keys.layer }, "setup", "gcloud", ...args)

const gcloudMachineLayer = (home: string, pathEnv: string, extraEnv: Readonly<Record<string, string>> = {}) =>
  Layer.succeed(
    AgentMachine,
    AgentMachine.of({
      cwd: home,
      home,
      etc: "/etc",
      env: {
        HOME: home,
        PATH: pathEnv,
        [envFileLoaded]: "1",
        GOOGLE_OAUTH_ACCESS_TOKEN: gcpPlaceholder,
        SSL_CERT_FILE: join(home, ".config", "scro", "ca-bundle.pem"),
        ...extraEnv,
      },
    }),
  )

const writeExec = (path: string, content: string | Uint8Array, mode = 0o755) => {
  mkdirSync(dirname(path), { recursive: true })
  writeFileSync(path, content, { mode })
  chmodSync(path, mode)
}

let cachedBunPath: string | undefined

const realBunPath = (): string => {
  if (cachedBunPath !== undefined) return cachedBunPath
  const found = spawnSync("/bin/sh", ["-c", "bun -e 'console.log(process.execPath)'"], { encoding: "utf8" })
  const p = found.stdout.trim()
  if (found.status !== 0 || p === "") throw new Error("bun is required to run gcloud shim tests")
  cachedBunPath = p
  return p
}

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
  const dir = mkdtempSync(join(tmpdir(), "scro-gcloud-shim-test-"))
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

describe("scro setup gcloud", () => {
  it.effect("preserves gcloud config/ADC setup, offers the shim interactively, reports shadowing, and supports --dir and --remove without touching gcloud config", () =>
    Effect.gen(function* () {
      const m = keyMachine()
      const binDir = join(m.home, "vendor-bin")
      const realGcloud = join(binDir, "gcloud")
      writeExec(realGcloud, "#!/bin/sh\nexit 0\n")

      const adcFile = join(m.home, ".config", "gcloud", "application_default_credentials.json")
      const tokenFile = join(m.home, ".config", "scro", "gcloud-access-token")
      const configDefault = join(m.home, ".config", "gcloud", "configurations", "config_default")

      // Interactive accept writes ADC/token/gcloud config AND ~/.local/bin/gcloud.
      const keys = scriptedKeys({ isTTY: true, confirmed: [true] })
      const first = yield* setup(gcloudMachineLayer(m.home, `${binDir}:/usr/bin:/bin`), ["--project", "my-proj-123"], keys)
      assert.strictEqual(first.code, 0, first.err.join("\n"))
      assert.strictEqual(JSON.parse(readFileSync(adcFile, "utf8"))["quota_project_id"], "my-proj-123")
      assert.strictEqual(readFileSync(tokenFile, "utf8"), `${gcpPlaceholder}\n`)
      assert.include(readFileSync(configDefault, "utf8"), "project = my-proj-123")
      const shimPath = join(m.home, ".local", "bin", "gcloud")
      assert.isTrue(existsSync(shimPath))
      assert.strictEqual(readFileSync(shimPath, "utf8"), gcloudShimScript)
      assert.strictEqual(statSync(shimPath).mode & 0o777, 0o755)
      assert.include(keys.asked[0] ?? "", "Install the managed gcloud shim at ~/.local/bin/gcloud?")
      assert.include(first.out.join("\n"), "Wrote the managed gcloud shim at ~/.local/bin/gcloud.")
      assert.include(first.out.join("\n"), 'export PATH="$HOME/.local/bin":"$PATH"')

      // Second run when shadowed reports shadowing and changes nothing.
      const shadowed = yield* setup(
        gcloudMachineLayer(m.home, `${binDir}:${join(m.home, ".local", "bin")}:/usr/bin:/bin`),
        ["--shim"],
      )
      assert.strictEqual(shadowed.code, 0, shadowed.err.join("\n"))
      assert.include(shadowed.out.join("\n"), "already up to date")
      assert.include(shadowed.out.join("\n"), "appears before ~/.local/bin/gcloud on PATH")

      // Custom --dir install + --remove leaves ADC/token/gcloud config untouched and works even without a gcp credential in env.
      const customDir = join(m.home, "custom-bin")
      const customLayer = gcloudMachineLayer(m.home, `${customDir}:${binDir}:/usr/bin:/bin`)
      const customInstall = yield* setup(customLayer, ["--shim", "--dir", customDir])
      assert.strictEqual(customInstall.code, 0, customInstall.err.join("\n"))
      const customShimPath = join(customDir, "gcloud")
      assert.strictEqual(readFileSync(customShimPath, "utf8"), gcloudShimScript)

      const adcBefore = readFileSync(adcFile, "utf8")
      const tokenBefore = readFileSync(tokenFile, "utf8")
      const configBefore = readFileSync(configDefault, "utf8")
      const noCredLayer = Layer.succeed(
        AgentMachine,
        AgentMachine.of({ cwd: m.home, home: m.home, etc: "/etc", env: { HOME: m.home, PATH: `${customDir}:${binDir}:/usr/bin:/bin` } }),
      )
      const rm1 = yield* setup(noCredLayer, ["--remove", "--dir", customDir])
      assert.strictEqual(rm1.code, 0, rm1.err.join("\n"))
      assert.isFalse(existsSync(customShimPath))
      assert.strictEqual(readFileSync(adcFile, "utf8"), adcBefore)
      assert.strictEqual(readFileSync(tokenFile, "utf8"), tokenBefore)
      assert.strictEqual(readFileSync(configDefault, "utf8"), configBefore)

      const rm2 = yield* setup(noCredLayer, ["--remove", "--dir", customDir])
      assert.strictEqual(rm2.code, 0, rm2.err.join("\n"))
      assert.include(rm2.out.join("\n"), "No managed gcloud shim")
    }),
  )

  it.effect("supports declining interactively and with --no-shim while writing gcloud config and preserving destination wrappers", () =>
    Effect.gen(function* () {
      const m = keyMachine()
      const destDir = join(m.home, ".local", "bin")
      const laterDir = join(m.home, "later-bin")
      const userWrapper = join(destDir, "gcloud")
      const laterGcloud = join(laterDir, "gcloud")
      const wrapperContent = '#!/bin/sh\n# custom user gcloud wrapper\nexec /usr/local/bin/gcloud "$@"\n'
      writeExec(userWrapper, wrapperContent)
      writeExec(laterGcloud, "#!/bin/sh\nexit 0\n")
      const pathWithWrapper = gcloudMachineLayer(m.home, `${destDir}:${laterDir}:/usr/bin:/bin`)

      const declined = yield* setup(pathWithWrapper, ["--no-shim"])
      assert.strictEqual(declined.code, 0, declined.err.join("\n"))
      const declinedText = declined.out.join("\n")
      assert.include(declinedText, "Wrote the placeholder ADC file")
      assert.include(declinedText, "Skipped installing the managed gcloud shim at ~/.local/bin/gcloud. No shim written.")
      assert.notInclude(declinedText, "Nothing written.")
      assert.include(declinedText, "plain `gcloud` can run outside scro")
      assert.include(declinedText, formatGcloudManualCommand(userWrapper))
      assert.strictEqual(readFileSync(userWrapper, "utf8"), wrapperContent)

      unlinkSync(userWrapper)
      const keys = scriptedKeys({ isTTY: true, confirmed: [false] })
      const declinedTty = yield* setup(pathWithWrapper, [], keys)
      assert.strictEqual(declinedTty.code, 0, declinedTty.err.join("\n"))
      assert.isFalse(existsSync(userWrapper))
      assert.include(declinedTty.out.join("\n"), formatGcloudManualCommand(laterGcloud))

      const missing = yield* setup(gcloudMachineLayer(m.home, "/nonexistent-gcloud-bin"), ["--no-shim"])
      assert.strictEqual(missing.code, 0, missing.err.join("\n"))
      assert.include(missing.out.join("\n"), "https://cloud.google.com/sdk/docs/install")
      assert.include(missing.out.join("\n"), "scro run -- gcloud")

      // A PATH directory or --dir literally named "Nothing written." must remain verbatim in both decline and refusal output.
      const phraseDir = join(m.home, "Nothing written.")
      const phraseGcloud = join(phraseDir, "gcloud")
      writeExec(phraseGcloud, "#!/bin/sh\nexit 0\n")
      const phraseDecline = yield* setup(gcloudMachineLayer(m.home, `${phraseDir}:/usr/bin:/bin`), ["--no-shim", "--dir", phraseDir])
      assert.strictEqual(phraseDecline.code, 0, phraseDecline.err.join("\n"))
      assert.include(phraseDecline.out.join("\n"), "Skipped installing the managed gcloud shim at ~/Nothing written./gcloud. No shim written.")
      assert.include(phraseDecline.out.join("\n"), formatGcloudManualCommand(phraseGcloud))
      assert.notInclude(phraseDecline.out.join("\n"), "No shim written./gcloud")

      const phraseRefuse = yield* setup(gcloudMachineLayer(m.home, `${phraseDir}:/usr/bin:/bin`), ["--shim", "--dir", phraseDir])
      assert.strictEqual(phraseRefuse.code, 1)
      assert.include(phraseRefuse.err.join("\n"), "~/Nothing written./gcloud already exists and is not managed by scro")
      assert.include(phraseRefuse.err.join("\n"), "No shim written (gcloud config/ADC unchanged).")
      assert.notInclude(phraseRefuse.err.join("\n"), "No shim written./gcloud")
    }),
  )

  it.effect("preserves bare noninteractive gcloud config setup, rejects invalid flags/dirs before writing config, and writes no shim when ADC is refused", () =>
    Effect.gen(function* () {
      const m = keyMachine()
      const layer = gcloudMachineLayer(m.home, "/usr/bin:/bin")
      const shimPath = join(m.home, ".local", "bin", "gcloud")
      const gcloudDir = join(m.home, ".config", "gcloud")

      // Invalid flag combinations and invalid --dir fail BEFORE touching gcloud config/ADC.
      const both = yield* setup(layer, ["--shim", "--no-shim"])
      assert.strictEqual(both.code, 1)
      assert.include(both.err.join("\n"), "at most one of --shim or --no-shim")
      assert.isFalse(existsSync(gcloudDir))

      const removeAndShim = yield* setup(layer, ["--remove", "--shim"])
      assert.strictEqual(removeAndShim.code, 1)
      assert.include(removeAndShim.err.join("\n"), "--remove cannot be combined")

      const removeAndProject = yield* setup(layer, ["--remove", "--project", "my-proj-123"])
      assert.strictEqual(removeAndProject.code, 1)
      assert.include(removeAndProject.err.join("\n"), "--remove cannot be combined")

      const dirWithoutChoice = yield* setup(layer, ["--dir", join(m.home, "custom-bin")])
      assert.strictEqual(dirWithoutChoice.code, 1)
      assert.include(dirWithoutChoice.err.join("\n"), "Noninteractive shim setup with --dir requires an explicit shim choice")
      assert.isFalse(existsSync(gcloudDir))

      for (const flag of ["--shim", "--no-shim"] as const) {
        const relDir = yield* setup(layer, [flag, "--dir", "relative/bin"])
        assert.strictEqual(relDir.code, 1)
        assert.include(relDir.err.join("\n"), "must be an absolute path")
        assert.isFalse(existsSync(gcloudDir))

        const ctrlDir = yield* setup(layer, [flag, "--dir", "/tmp/bad\ndir"])
        assert.strictEqual(ctrlDir.code, 1)
        assert.include(ctrlDir.err.join("\n"), "without control characters")
        assert.isFalse(existsSync(gcloudDir))
      }

      // Regular file, dangling symlink, or broken-symlink ancestor passed as --dir refuses BEFORE creating
      // gcloud config, ADC, or token file on both --shim and --no-shim.
      const notADir = join(m.home, "not-a-dir")
      writeFileSync(notADir, "regular file\n", { mode: 0o600 })
      const danglingDir = join(m.home, "dangling-dir")
      symlinkSync(join(m.home, "missing-target"), danglingDir)
      const tokenFile = join(m.home, ".config", "scro", "gcloud-access-token")
      for (const flag of ["--shim", "--no-shim"] as const) {
        const fileDir = yield* setup(layer, [flag, "--dir", notADir])
        assert.strictEqual(fileDir.code, 1)
        assert.include(fileDir.err.join("\n"), "exists and is not a directory")
        assert.isFalse(existsSync(gcloudDir))
        assert.isFalse(existsSync(tokenFile))

        const brokenDir = yield* setup(layer, [flag, "--dir", danglingDir])
        assert.strictEqual(brokenDir.code, 1)
        assert.include(brokenDir.err.join("\n"), "is a broken symlink")
        assert.isFalse(existsSync(gcloudDir))
        assert.isFalse(existsSync(tokenFile))

        const brokenAncestor = yield* setup(layer, [flag, "--dir", join(danglingDir, "nested")])
        assert.strictEqual(brokenAncestor.code, 1)
        assert.include(brokenAncestor.err.join("\n"), "has a broken symlink ancestor")
        assert.isFalse(existsSync(gcloudDir))
        assert.isFalse(existsSync(tokenFile))
      }

      // Bare noninteractive `scro setup gcloud` still updates gcloud config/ADC without writing a shim.
      const bare = yield* setup(layer, [])
      assert.strictEqual(bare.code, 0, bare.err.join("\n"))
      assert.isTrue(existsSync(join(gcloudDir, "application_default_credentials.json")))
      assert.isFalse(existsSync(shimPath))
      assert.include(bare.out.join("\n"), "Skipped installing the managed gcloud shim (noninteractive)")

      // Refused real Google ADC writes no shim even with --shim.
      const mReal = keyMachine()
      const realAdcPath = join(mReal.home, ".config", "gcloud", "application_default_credentials.json")
      mkdirSync(dirname(realAdcPath), { recursive: true })
      writeFileSync(realAdcPath, JSON.stringify({ type: "service_account", client_email: "a@b.iam.gserviceaccount.com", private_key: "scro" }), { mode: 0o600 })
      const refusedAdc = yield* setup(gcloudMachineLayer(mReal.home, "/usr/bin:/bin"), ["--shim"])
      assert.strictEqual(refusedAdc.code, 1)
      assert.include(refusedAdc.err.join("\n"), "holds a service account key")
      assert.isFalse(existsSync(join(mReal.home, ".local", "bin", "gcloud")))
    }),
  )

  it.effect("preserves pre-existing user gcloud wrappers, symlinks, modified shims, BOM files, and upgrades prior shipped shims safely", () =>
    Effect.gen(function* () {
      const m = keyMachine()
      const layer = gcloudMachineLayer(m.home, "/usr/bin:/bin")
      const shimPath = join(m.home, ".local", "bin", "gcloud")

      // 1. First gcloud config/ADC/token write followed by refused shim install (pre-existing user gcloud wrapper):
      // provider files are written and recorded on stdout, user wrapper stays untouched, and stderr scopes
      // refusal to the shim (never claiming "Nothing written") while naming the completed provider update.
      const adcFile = join(m.home, ".config", "gcloud", "application_default_credentials.json")
      assert.isFalse(existsSync(adcFile))
      const userWrapper = '#!/bin/sh\n# custom user gcloud wrapper\nexec /usr/local/bin/gcloud "$@"\n'
      writeExec(shimPath, userWrapper)
      const insWrapper = yield* setup(layer, ["--shim"])
      assert.strictEqual(insWrapper.code, 1)
      assert.isTrue(existsSync(adcFile))
      assert.include(insWrapper.out.join("\n"), "Wrote the placeholder ADC file")
      assert.include(insWrapper.err.join("\n"), "not managed by scro")
      assert.include(insWrapper.err.join("\n"), "No shim written (gcloud config/ADC updated above).")
      assert.notInclude(insWrapper.err.join("\n"), "Nothing written")
      assert.strictEqual(readFileSync(shimPath, "utf8"), userWrapper)
      const rmWrapper = yield* setup(layer, ["--remove"])
      assert.strictEqual(rmWrapper.code, 1)
      assert.strictEqual(readFileSync(shimPath, "utf8"), userWrapper)

      // 2. Symlink is refused without following; when gcloud config/ADC is already up to date, stderr scopes refusal truthfully.
      unlinkSync(shimPath)
      const symTarget = join(m.home, "real-gcloud-target")
      writeExec(symTarget, gcloudShimScript)
      symlinkSync(symTarget, shimPath)
      const insSym = yield* setup(layer, ["--shim"])
      assert.strictEqual(insSym.code, 1)
      assert.include(insSym.err.join("\n"), "is a symlink")
      assert.include(insSym.err.join("\n"), "No shim written (gcloud config/ADC unchanged).")
      assert.notInclude(insSym.err.join("\n"), "Nothing written")
      assert.strictEqual(readlinkSync(shimPath), symTarget)
      const rmSym = yield* setup(layer, ["--remove"])
      assert.strictEqual(rmSym.code, 1)
      assert.isTrue(lstatSync(shimPath).isSymbolicLink())

      unlinkSync(shimPath)
      const modified = `${gcloudShimScript}# user edit\n`
      writeExec(shimPath, modified)
      assert.strictEqual(classifyShimBytes(new TextEncoder().encode(modified), gcloudShimConfig)._tag, "Modified")
      const rmMod = yield* setup(layer, ["--remove"])
      assert.strictEqual(rmMod.code, 1)
      assert.strictEqual(readFileSync(shimPath, "utf8"), modified)

      const bomBytes = Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), Buffer.from(gcloudShimScript, "utf8")])
      writeExec(shimPath, bomBytes)
      assert.strictEqual(classifyShimBytes(new Uint8Array(bomBytes), gcloudShimConfig)._tag, "Modified")
      const rmBom = yield* setup(layer, ["--remove"])
      assert.strictEqual(rmBom.code, 1)
      assert.isTrue(readFileSync(shimPath).equals(bomBytes))

      // Upgrade from unmodified earlier shipped gcloud shim preserves late writes and hard-link permissions.
      unlinkSync(shimPath)
      const olderShippedV0 = renderPosixShim({
        command: "gcloud",
        version: "v0",
        headerComment: ["Previous shipped gcloud shim v0."],
        missingTargetMessage: "scro: real gcloud CLI not found on PATH",
        execRealBlock: 'SCRO_GCLOUD_SHIM_ACTIVE=1 exec "$_scro" run -- "$_real" "$@"',
      })
      writeExec(shimPath, olderShippedV0, 0o755)
      const hardLink = join(m.home, "gcloud-hardlink")
      linkSync(shimPath, hardLink)
      const fd = openSync(shimPath, "a")
      const keys = scriptedKeys({ isTTY: false })
      try {
        const upgraded = yield* setupGcloudShim({
          remove: false,
          choice: "install",
          previousShipped: [olderShippedV0],
          hooks: {
            beforeLink: () => {
              writeSync(fd, "# late write during gcloud shim upgrade\n", null, "utf8")
            },
          },
        }).pipe(Effect.provide(layer), Effect.provide(keys.layer))
        assert.isUndefined(upgraded.refused)
        assert.strictEqual(upgraded.action, "replaced")
        assert.strictEqual(readFileSync(shimPath, "utf8"), gcloudShimScript)
        assert.strictEqual(statSync(hardLink).mode & 0o777, 0o755)
        assert.isDefined(upgraded.backupPath)
        const backupAbs = (upgraded.backupPath ?? "").replace(/^~\//, `${m.home}/`)
        assert.strictEqual(statSync(dirname(backupAbs)).mode & 0o777, 0o700)
        assert.strictEqual(statSync(backupAbs).ino, statSync(hardLink).ino)
        assert.include(readFileSync(backupAbs, "utf8"), "# late write during gcloud shim upgrade\n")
      } finally {
        closeSync(fd)
      }
    }),
  )
})

describe("managed gcloud shim runtime behavior", () => {
  it("resolves the real gcloud without selecting itself, symlinks, duplicate managed shims, or ./gcloud, and forwards args, stdio, cwd, and exit status", () => {
    withTempDir((tmp) => {
      const shimDir = join(tmp, "shim")
      const symDir = join(tmp, "sym")
      const dupDir = join(tmp, "dup")
      const scroDir = join(tmp, "scro-bin")
      const realDir = join(tmp, "real-bin")
      const projDir = join(tmp, "project")
      mkdirSync(projDir, { recursive: true })

      writePassThroughScro(scroDir)
      const shimPath = join(shimDir, "gcloud")
      writeExec(shimPath, gcloudShimScript)
      mkdirSync(symDir, { recursive: true })
      symlinkSync(shimPath, join(symDir, "gcloud"))
      writeExec(join(dupDir, "gcloud"), `#!/bin/sh\n${gcloudShimHeaderPrefix} v99\nexit 99\n`)
      writeExec(join(projDir, "gcloud"), "#!/bin/sh\necho WRONG_CWD_GCLOUD\nexit 88\n")

      const realGcloud = join(realDir, "gcloud")
      writeExec(
        realGcloud,
        [
          "#!/bin/sh",
          'printf "real=%s\\n" "$0"',
          'printf "cwd=%s\\n" "$(pwd)"',
          'printf "depth=%s\\n" "${SCRO_GCLOUD_SHIM_DEPTH:-}"',
          'printf "argc=%s\\n" "$#"',
          'for a in "$@"; do printf "arg=%s\\n" "$a"; done',
          'printf "stderr-line\\n" >&2',
          "exit 23",
        ].join("\n") + "\n",
      )

      const res = spawnSync("/bin/sh", ["-c", 'exec gcloud storage ls "gs://example-bucket/with spaces" --project "my-proj"'], {
        cwd: projDir,
        encoding: "utf8",
        env: { PATH: `${symDir}:${shimDir}::${dupDir}:${scroDir}:${realDir}:/usr/bin:/bin:` },
      })
      assert.strictEqual(res.status, 23, res.stderr)
      assert.strictEqual(res.stderr, "stderr-line\n")
      assert.strictEqual(
        res.stdout,
        [
          `real=${realGcloud}`,
          `cwd=${projDir}`,
          "depth=1",
          "argc=5",
          "arg=storage",
          "arg=ls",
          "arg=gs://example-bucket/with spaces",
          "arg=--project",
          "arg=my-proj",
          "",
        ].join("\n"),
      )
    })
  })

  it("fails closed on recursion, missing scro, and missing real gcloud, while permitting legitimate nested calls with isolated SHA-256 frames", () => {
    withTempDir((tmp) => {
      const shimDir = join(tmp, "shim")
      const scroDir = join(tmp, "scro-bin")
      const cycleDir = join(tmp, "cycle-bin")
      const realDir = join(tmp, "real-bin")
      const shimPath = join(shimDir, "gcloud")
      writeExec(shimPath, gcloudShimScript)
      writePassThroughScro(scroDir)
      writeExec(join(realDir, "gcloud"), "#!/bin/sh\necho SHOULD_NOT_RUN\nexit 0\n")

      const guard = spawnSync(shimPath, ["projects", "list"], {
        encoding: "utf8",
        env: { PATH: `${shimDir}:${scroDir}:${realDir}:/usr/bin:/bin`, SCRO_GCLOUD_SHIM_ACTIVE: "1" },
      })
      assert.strictEqual(guard.status, 126)
      assert.include(guard.stderr, "recursion detected")
      assert.strictEqual(guard.stdout, "")

      writeExec(join(cycleDir, "gcloud"), '#!/bin/sh\nexec gcloud "$@"\n')
      const cycle = spawnSync(shimPath, ["projects", "list"], {
        encoding: "utf8",
        env: { PATH: `${shimDir}:${scroDir}:${cycleDir}:/usr/bin:/bin` },
      })
      assert.strictEqual(cycle.status, 126)
      assert.include(cycle.stderr, "recursion detected")

      const mutCycleDir = join(tmp, "mut-cycle-bin")
      writeExec(join(mutCycleDir, "gcloud"), '#!/bin/sh\nexec gcloud --extra "$@"\n')
      const mutCycle = spawnSync(shimPath, ["projects", "list"], {
        encoding: "utf8",
        env: { PATH: `${shimDir}:${scroDir}:${mutCycleDir}:/usr/bin:/bin` },
      })
      assert.strictEqual(mutCycle.status, 126)
      assert.include(mutCycle.stderr, "recursion detected")

      // Legitimate nested gcloud invocation succeeds on the same PATH, exports only bounded s256 fingerprints,
      // and ignores inert PATH env/hash decoys and caller interpreter/crypto startup variables.
      const nestedDir = join(tmp, "nested-bin")
      const decoyDir = join(tmp, "decoy-bin")
      const decoyMarker = join(tmp, "decoy-invoked")
      for (const name of ["env", "sha256sum", "shasum", "openssl", "cksum"]) {
        writeExec(
          join(decoyDir, name),
          `#!/bin/sh\nprintf '%s\\n' '${name}' >> '${decoyMarker.replaceAll("'", "'\\''")}'\nprintf '%064d  -\\n' 0\n`,
        )
      }
      const sensitiveArg = "sensitive-gcloud-arg-never-in-env-54321"
      writeExec(
        join(nestedDir, "gcloud"),
        [
          "#!/bin/sh",
          'if [ "${1:-}" = "outer-helper" ]; then',
          '  exec /bin/sh -c \'exec gcloud config list\'',
          "fi",
          'printf "nested=%s depth=%s f1=%s f2=%s args=%s\\n" "$0" "${SCRO_GCLOUD_SHIM_DEPTH:-}" "${SCRO_GCLOUD_SHIM_FRAME_1:-}" "${SCRO_GCLOUD_SHIM_FRAME_2:-}" "$*"',
        ].join("\n") + "\n",
      )
      const nestedRes = spawnSync("/bin/sh", ["-c", `exec gcloud outer-helper "${sensitiveArg}"`], {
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
      assert.include(nestedRes.stdout, `nested=${join(nestedDir, "gcloud")} depth=2 `)
      assert.include(nestedRes.stdout, "args=config list")
      const f1Match = /f1=([^\s]+)/.exec(nestedRes.stdout)
      const f2Match = /f2=([^\s]+)/.exec(nestedRes.stdout)
      assert.match(f1Match?.[1] ?? "", /^s256:[0-9a-f]{64}$/)
      assert.match(f2Match?.[1] ?? "", /^s256:[0-9a-f]{64}$/)
      assert.notStrictEqual(f1Match?.[1], f2Match?.[1])

      const noScro = spawnSync(shimPath, ["projects", "list"], {
        encoding: "utf8",
        env: { PATH: `${shimDir}:${realDir}:/usr/bin:/bin` },
      })
      assert.strictEqual(noScro.status, 127)
      assert.include(noScro.stderr, "scro command not found")
      assert.strictEqual(noScro.stdout, "")

      const noGcloud = spawnSync("/bin/sh", [shimPath, "projects", "list"], {
        encoding: "utf8",
        env: { PATH: `${shimDir}:${scroDir}` },
      })
      assert.strictEqual(noGcloud.status, 127)
      assert.include(noGcloud.stderr, "real gcloud CLI not found")
      assert.include(noGcloud.stderr, "https://cloud.google.com/sdk/docs/install")
    })
  })

  it("routes normal gcloud command through scro run, synthetic TLS proxy, custom CA certs, and synthetic gcp placeholders", { timeout: 20_000 }, async () => {
    const tmp = mkdtempSync(join(tmpdir(), "scro-gcloud-proxy-test-"))
    const ca = testProxyCA(["DNS:storage.googleapis.com"])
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
      if (req.url !== "storage.googleapis.com:443") {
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
        const body = JSON.stringify({ items: [{ name: "synthetic-bucket" }] })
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
      const sdkRoot = join(tmp, "google-cloud-sdk")
      const realDir = join(sdkRoot, "bin")
      mkdirSync(scroDir, { recursive: true, mode: 0o700 })
      mkdirSync(projDir, { recursive: true })
      mkdirSync(join(sdkRoot, ".install"), { recursive: true })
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
          'export CLOUDSDK_CORE_CUSTOM_CA_CERTS_FILE="$SSL_CERT_FILE"',
          "export CLOUDSDK_AUTH_ACCESS_TOKEN=scro-gcp-synthetic1",
          "export GOOGLE_OAUTH_ACCESS_TOKEN=scro-gcp-synthetic1",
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

      const realGcloudScript = join(realDir, "gcloud-impl.mjs")
      const diagnosedGcloudDir = join(home, ".config", "gcloud")
      const legacyDir = join(diagnosedGcloudDir, "legacy_credentials")
      writeFileSync(
        realGcloudScript,
        [
          'import { rmSync } from "node:fs"',
          `const expectedConfigDir = ${JSON.stringify(diagnosedGcloudDir)}`,
          `const legacyDir = ${JSON.stringify(legacyDir)}`,
          "const args = process.argv.slice(2)",
          'if (args[0] === "auth" && args[1] === "revoke" && args[2] === "--all") {',
          '  const blocked = ["HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy", "CLOUDSDK_PROXY_TYPE", "CLOUDSDK_PROXY_ADDRESS", "CLOUDSDK_PROXY_PORT", "CLOUDSDK_AUTH_ACCESS_TOKEN"].filter((k) => Boolean(process.env[k]))',
          '  if (blocked.length > 0 || (process.env.CLOUDSDK_AUTH_ACCESS_TOKEN_FILE ?? "") !== "") {',
          '    console.error(`scro: revoke refused with proxy or token vars set: ${blocked.join(",")}`)',
          "    process.exit(1)",
          "  }",
          '  if (process.env.CLOUDSDK_CONFIG !== expectedConfigDir || process.env.CLOUDSDK_ACTIVE_CONFIG_NAME !== "default") {',
          '    console.error(`scro: unexpected config context: config=${process.env.CLOUDSDK_CONFIG ?? ""} active=${process.env.CLOUDSDK_ACTIVE_CONFIG_NAME ?? ""}`)',
          "    process.exit(1)",
          "  }",
          "  rmSync(legacyDir, { recursive: true, force: true })",
          '  console.log("Revoked gcloud CLI credentials")',
          "  process.exit(0)",
          "}",
          "const main = async () => {",
          '  const res = await fetch("https://storage.googleapis.com/storage/v1/b?project=my-test-proj", {',
          '    headers: { Authorization: `Bearer ${process.env.CLOUDSDK_AUTH_ACCESS_TOKEN ?? ""}` },',
          "  })",
          "  const data = await res.json()",
          "  console.log(JSON.stringify({",
          "    status: res.status,",
          "    cwd: process.cwd(),",
          "    args,",
          "    customCa: process.env.CLOUDSDK_CORE_CUSTOM_CA_CERTS_FILE,",
          "    oauthToken: process.env.GOOGLE_OAUTH_ACCESS_TOKEN,",
          "    data,",
          "  }))",
          "}",
          "main().catch((err) => { console.error(err); process.exit(1) })",
        ].join("\n") + "\n",
      )
      const realGcloud = join(realDir, "gcloud")
      writeExec(
        realGcloud,
        `#!/bin/sh\nexec '${bunPath.replaceAll("'", "'\\''")}' --config=/dev/null --no-env-file '${realGcloudScript.replaceAll("'", "'\\''")}' "$@"\n`,
      )

      // Decoy ./gcloud in projDir to ensure doctor remediation ignores relative PATH entries.
      writeExec(join(projDir, "gcloud"), "#!/bin/sh\necho DECOY_RELATIVE_GCLOUD\nexit 88\n")

      const pathEnv = `${shimDir}:${cliBinDir}:${realDir}:/usr/bin:/bin`
      // Install via real `scro setup gcloud --project my-test-proj --shim` with env already loaded.
      const installed = await spawnAsync(join(cliBinDir, "scro"), ["setup", "gcloud", "--project", "my-test-proj", "--shim"], {
        cwd: projDir,
        timeoutMs: 12_000,
        onSpawn: (killGroup) => {
          killSpawned = killGroup
        },
        env: {
          HOME: home,
          PATH: pathEnv,
          NO_PROXY: "",
          HTTPS_PROXY: `http://testbox:scro_synthetic_token@127.0.0.1:${port}`,
          SSL_CERT_FILE: caFile,
          GOOGLE_OAUTH_ACCESS_TOKEN: "scro-gcp-synthetic1",
        },
      })
      assert.strictEqual(installed.status, 0, installed.stderr)
      const shimPath = join(shimDir, "gcloud")
      assert.isTrue(existsSync(shimPath))
      assert.strictEqual(readFileSync(shimPath, "utf8"), gcloudShimScript)
      assert.strictEqual(
        JSON.parse(readFileSync(join(home, ".config", "gcloud", "application_default_credentials.json"), "utf8"))["quota_project_id"],
        "my-test-proj",
      )
      assert.strictEqual(readFileSync(join(home, ".config", "scro", "gcloud-access-token"), "utf8"), "scro-gcp-synthetic1\n")

      // Saved gcloud login store: doctor still detects saved logins while the managed shim is installed,
      // withholds any copyable automatic direct-revoke command (because gcloud loads user and installation-wide
      // [proxy] properties that can change before paste and honors Python startup variables), never emits bare
      // `env` or `gcloud` commands, and discloses remote server-side revocation across all accounts vs vaulted ADC.
      mkdirSync(join(legacyDir, "synthetic@example.com"), { recursive: true })
      const decoyBinDir = join(tmp, "doctor-decoy-bin")
      const envDecoyMarker = join(tmp, "doctor-env-decoy-invoked")
      writeExec(
        join(decoyBinDir, "env"),
        `#!/bin/sh\nprintf 'env-decoy\\n' > '${envDecoyMarker.replaceAll("'", "'\\''")}'\nexit 87\n`,
      )
      const pathWithDecoys = `${decoyBinDir}:.:${pathEnv}`
      const doctorShimmedLayer = Layer.succeed(
        AgentMachine,
        AgentMachine.of({ cwd: projDir, home, etc: "/etc", env: { HOME: home, PATH: pathWithDecoys } }),
      )
      const doctorBefore = await Effect.runPromise(runDoctor.pipe(Effect.provide(doctorShimmedLayer)))
      const gcloudFinding = doctorBefore.find((f) => f.what === "gcloud's login store holds an account" && f.note !== true)
      assert.isDefined(gcloudFinding, `expected gcloud login store finding, got ${JSON.stringify(doctorBefore)}`)
      assert.strictEqual(gcloudFinding?.fix, gcloudRevokeWithheldFix)
      assert.include(gcloudFinding?.fix ?? "", "on Google's servers")
      assert.include(gcloudFinding?.fix ?? "", "leaves a separate vaulted ADC login intact")
      assert.include(gcloudFinding?.fix ?? "", "CLOUDSDK_CONFIG")
      assert.include(gcloudFinding?.fix ?? "", "CLOUDSDK_ACTIVE_CONFIG_NAME")
      assert.notInclude(gcloudFinding?.fix ?? "", "Run env ")
      assert.notInclude(gcloudFinding?.fix ?? "", "Run /usr/bin/env")
      assert.notInclude(gcloudFinding?.fix ?? "", realGcloud)
      assert.isFalse(existsSync(envDecoyMarker))

      // Equally indented sibling [proxy] options, colon-delimited [proxy] options, and installation-wide
      // <sdk_root>/properties all keep the copyable direct-revoke command withheld.
      const cfgDefaultPath = join(home, ".config", "gcloud", "configurations", "config_default")
      const cfgDefaultBefore = readFileSync(cfgDefaultPath, "utf8")
      const installPropsPath = join(sdkRoot, "properties")
      writeFileSync(
        cfgDefaultPath,
        `${cfgDefaultBefore}\n[proxy]\n  rdns = true\n  type: http\n  address: 127.0.0.1\n  port: ${port}\n`,
        { mode: 0o600 },
      )
      writeFileSync(installPropsPath, `[proxy]\ntype: http\naddress: 127.0.0.1\nport: ${port}\n`, { mode: 0o644 })
      const proxyCfgDoctor = await Effect.runPromise(runDoctor.pipe(Effect.provide(doctorShimmedLayer)))
      const proxyCfgFinding = proxyCfgDoctor.find((f) => f.what === "gcloud's login store holds an account" && f.note !== true)
      assert.strictEqual(proxyCfgFinding?.fix, gcloudRevokeWithheldFix)
      writeFileSync(cfgDefaultPath, cfgDefaultBefore, { mode: 0o600 })
      unlinkSync(installPropsPath)

      rmSync(legacyDir, { recursive: true, force: true })
      const doctorAfter = await Effect.runPromise(runDoctor.pipe(Effect.provide(doctorShimmedLayer)))
      assert.isFalse(doctorAfter.some((f) => f.what === "gcloud's login store holds an account" && f.note !== true))

      // Run plain `gcloud` through the managed shim without HTTPS_PROXY in caller env.
      const res = await spawnAsync("/bin/sh", ["-c", "exec gcloud storage buckets list --project my-test-proj"], {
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
      assert.deepStrictEqual(parsed.args, ["storage", "buckets", "list", "--project", "my-test-proj"])
      assert.strictEqual(parsed.customCa, caFile)
      assert.strictEqual(parsed.oauthToken, "scro-gcp-synthetic1")
      assert.deepStrictEqual(parsed.data, { items: [{ name: "synthetic-bucket" }] })

      assert.isTrue(
        seenConnects.some(
          (c) =>
            c.target === "storage.googleapis.com:443" &&
            c.proxyAuth === `Basic ${Buffer.from("testbox:scro_synthetic_token").toString("base64")}`,
        ),
        `expected CONNECT storage.googleapis.com:443 through proxy, got ${JSON.stringify(seenConnects)}`,
      )
      assert.deepStrictEqual(seenApiRequests, [
        { path: "/storage/v1/b?project=my-test-proj", auth: "Bearer scro-gcp-synthetic1" },
      ])
    } finally {
      killSpawned?.()
      proxyServer.closeAllConnections()
      await new Promise<void>((resolveClose) => proxyServer.close(() => resolveClose()))
      rmSync(tmp, { recursive: true, force: true })
    }
  })
})
