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
import { runCli, scriptedKeys } from "../run-cli"
import {
  cfLogoutWithheldFix,
  cfShimWithheldNote,
  formatWranglerManualCommand,
  setupCloudflareShim,
  wranglerLogoutWithheldFix,
  wranglerShimConfig,
  wranglerShimHeaderPrefix,
  wranglerShimScript,
} from "./cloudflare"
import { classifyShimBytes, renderPosixShim } from "./managed-shim"

const setup = (
  machine: Layer.Layer<AgentMachine>,
  args: ReadonlyArray<string>,
  keys = scriptedKeys({ isTTY: false }),
) => runCli({ url: "http://127.0.0.1:9", machine, keys: keys.layer }, "setup", "cloudflare", ...args)

const machineLayer = (home: string, pathEnv: string) =>
  Layer.succeed(AgentMachine, AgentMachine.of({ cwd: home, home, etc: "/etc", env: { HOME: home, PATH: pathEnv } }))

const writeExec = (path: string, content: string | Uint8Array, mode = 0o755) => {
  mkdirSync(dirname(path), { recursive: true })
  writeFileSync(path, content, { mode })
  chmodSync(path, mode)
}

const realBunPath = (): string => {
  const fromPath = spawnSync("which", ["bun"], { encoding: "utf8" }).stdout.trim()
  return fromPath || process.execPath
}

const writePassThroughScro = (dir: string) => {
  writeExec(
    join(dir, "scro"),
    `#!/bin/sh
if [ "$1" = "run" ] && [ "$2" = "--" ]; then
  shift 2
  exec "$@"
fi
printf 'unexpected scro invocation: %s\\n' "$*" >&2
exit 97
`,
  )
}

const withTempDir = <T>(fn: (dir: string) => T): T => {
  const dir = mkdtempSync(join(tmpdir(), "scro-cloudflare-shim-test-"))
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

describe("scro setup cloudflare", () => {
  it.effect("offers wrangler interactively, installs on accept, reports shadowing, withholds cf leaving existing cf untouched, and supports --dir, --json, and --remove", () =>
    Effect.gen(function* () {
      const m = keyMachine()
      const binDir = join(m.home, "vendor-bin")
      const realWrangler = join(binDir, "wrangler")
      const cloudFoundryCf = join(binDir, "cf")
      const cfBody = "#!/bin/sh\necho 'cf version 8.7.0 (Cloud Foundry)'\n"
      writeExec(realWrangler, "#!/bin/sh\nexit 0\n")
      writeExec(cloudFoundryCf, cfBody)

      // Interactive decline writes nothing and prints manual wrangler + cf withheld note.
      const declineKeys = scriptedKeys({ isTTY: true, confirmed: [false] })
      const declined = yield* setup(machineLayer(m.home, `${binDir}:/usr/bin:/bin`), [], declineKeys)
      assert.strictEqual(declined.code, 0, declined.err.join("\n"))
      const wranglerShim = join(m.home, ".local", "bin", "wrangler")
      const cfDestPath = join(m.home, ".local", "bin", "cf")
      assert.isFalse(existsSync(wranglerShim))
      assert.isFalse(existsSync(cfDestPath))
      assert.strictEqual(declineKeys.asked.length, 1)
      assert.include(declineKeys.asked[0] ?? "", "Install the managed wrangler shim at ~/.local/bin/wrangler?")
      assert.include(declined.out.join("\n"), formatWranglerManualCommand(realWrangler))
      assert.include(declined.out.join("\n"), cfShimWithheldNote)
      assert.notInclude(declined.out.join("\n"), `scro run -- ${cloudFoundryCf}`)

      // Interactive accept installs wrangler, withholds cf, and leaves Cloud Foundry cf untouched.
      const acceptKeys = scriptedKeys({ isTTY: true, confirmed: [true] })
      const accepted = yield* setup(machineLayer(m.home, `${binDir}:/usr/bin:/bin`), [], acceptKeys)
      assert.strictEqual(accepted.code, 0, accepted.err.join("\n"))
      assert.strictEqual(readFileSync(wranglerShim, "utf8"), wranglerShimScript)
      assert.isFalse(existsSync(cfDestPath))
      assert.strictEqual(readFileSync(cloudFoundryCf, "utf8"), cfBody)
      assert.include(accepted.out.join("\n"), cfShimWithheldNote)

      // Re-running with --shim when shadowed reports up to date + shadowing and still never writes cf.
      const shadowed = yield* setup(
        machineLayer(m.home, `${binDir}:${join(m.home, ".local", "bin")}:/usr/bin:/bin`),
        ["--shim"],
      )
      assert.strictEqual(shadowed.code, 0, shadowed.err.join("\n"))
      assert.isFalse(existsSync(cfDestPath))
      assert.include(shadowed.out.join("\n"), "wrangler shim at ~/.local/bin/wrangler is already up to date")
      assert.include(shadowed.out.join("\n"), "appears before ~/.local/bin/wrangler on PATH")
      assert.include(shadowed.out.join("\n"), cfShimWithheldNote)

      // Custom --dir install + JSON output + --remove + second --remove (absent), preserving any cf at destination.
      const customDir = join(m.home, "custom-bin")
      const customCf = join(customDir, "cf")
      writeExec(customCf, cfBody)
      const customLayer = machineLayer(m.home, `${customDir}:${binDir}:/usr/bin:/bin`)
      const customJson = yield* setup(customLayer, ["--shim", "--dir", customDir, "--json"])
      assert.strictEqual(customJson.code, 0, customJson.err.join("\n"))
      const parsed = JSON.parse(customJson.out.join("\n"))
      assert.strictEqual(parsed.action, "wrote")
      assert.strictEqual(parsed.cfShim, "withheld")
      assert.strictEqual(readFileSync(join(customDir, "wrangler"), "utf8"), wranglerShimScript)
      assert.strictEqual(readFileSync(customCf, "utf8"), cfBody)

      const rm1 = yield* setup(customLayer, ["--remove", "--dir", customDir, "--json"])
      assert.strictEqual(rm1.code, 0, rm1.err.join("\n"))
      const rm1Json = JSON.parse(rm1.out.join("\n"))
      assert.strictEqual(rm1Json.action, "removed")
      assert.strictEqual(rm1Json.cfShim, "withheld")
      assert.isFalse(existsSync(join(customDir, "wrangler")))
      assert.strictEqual(readFileSync(customCf, "utf8"), cfBody, "--remove must leave cf untouched")

      const rm2 = yield* setup(customLayer, ["--remove", "--dir", customDir])
      assert.strictEqual(rm2.code, 0, rm2.err.join("\n"))
      assert.include(rm2.out.join("\n"), "No managed wrangler shim")
    }),
  )

  it.effect("supports declining with --no-shim without writing, preserves destination wrappers, and rejects invalid output flags/dirs before any write", () =>
    Effect.gen(function* () {
      const m = keyMachine()
      const destDir = join(m.home, ".local", "bin")
      const userWrangler = join(destDir, "wrangler")
      const userCf = join(destDir, "cf")
      const wranglerWrapper = '#!/bin/sh\nexec /usr/local/bin/wrangler "$@"\n'
      const cfWrapper = '#!/bin/sh\nexec /usr/local/bin/cf "$@"\n'
      writeExec(userWrangler, wranglerWrapper)
      writeExec(userCf, cfWrapper)
      const layer = machineLayer(m.home, `${destDir}:/usr/bin:/bin`)

      const declined = yield* setup(layer, ["--no-shim"])
      assert.strictEqual(declined.code, 0, declined.err.join("\n"))
      const text = declined.out.join("\n")
      assert.include(text, formatWranglerManualCommand(userWrangler))
      assert.include(text, "plain `wrangler` can run outside scro")
      assert.include(text, cfShimWithheldNote)
      assert.include(text, "scro run -- /path/to/cloudflare-cf")
      assert.notInclude(text, `scro run -- ${userCf}`)
      assert.strictEqual(readFileSync(userWrangler, "utf8"), wranglerWrapper)
      assert.strictEqual(readFileSync(userCf, "utf8"), cfWrapper)

      const missing = yield* setup(machineLayer(m.home, "/nonexistent-cf-bin"), ["--no-shim"])
      assert.strictEqual(missing.code, 0, missing.err.join("\n"))
      assert.include(missing.out.join("\n"), "scro run -- wrangler")
      assert.include(missing.out.join("\n"), "scro run -- /path/to/cloudflare-cf")

      // Noninteractive without explicit choice refuses and writes nothing.
      const m2 = keyMachine()
      const noChoice = yield* setup(m2.layer, [])
      assert.strictEqual(noChoice.code, 1)
      assert.include(noChoice.err.join("\n"), "Noninteractive")
      assert.isFalse(existsSync(join(m2.home, ".local", "bin", "wrangler")))
      assert.isFalse(existsSync(join(m2.home, ".local", "bin", "cf")))

      const both = yield* setup(m2.layer, ["--shim", "--no-shim"])
      assert.strictEqual(both.code, 1)
      const rmShim = yield* setup(m2.layer, ["--remove", "--shim"])
      assert.strictEqual(rmShim.code, 1)

      // Unsupported --table and conflicting --json --table fail before modifying any shim path.
      const tableOnly = yield* setup(m2.layer, ["--shim", "--table"])
      assert.strictEqual(tableOnly.code, 1)
      assert.include(tableOnly.err.join("\n"), "--table is for list replies")
      assert.strictEqual(tableOnly.out.length, 0)
      assert.isFalse(existsSync(join(m2.home, ".local", "bin", "wrangler")))
      assert.isFalse(existsSync(join(m2.home, ".local", "bin", "cf")))

      const jsonAndTable = yield* setup(m2.layer, ["--shim", "--json", "--table"])
      assert.strictEqual(jsonAndTable.code, 1)
      assert.include(jsonAndTable.err.join("\n"), "--json and --table cannot be used together")
      assert.strictEqual(jsonAndTable.out.length, 0)
      assert.isFalse(existsSync(join(m2.home, ".local", "bin", "wrangler")))
      assert.isFalse(existsSync(join(m2.home, ".local", "bin", "cf")))

      const relDir = yield* setup(m2.layer, ["--shim", "--dir", "relative/bin"])
      assert.strictEqual(relDir.code, 1)
      assert.include(relDir.err.join("\n"), "must be an absolute path")
      const ctrlDir = yield* setup(m2.layer, ["--shim", "--dir", "/tmp/bad\ndir"])
      assert.strictEqual(ctrlDir.code, 1)
      assert.include(ctrlDir.err.join("\n"), "without control characters")
      const regularFileDir = join(m2.home, "not-a-dir")
      writeFileSync(regularFileDir, "file\n")
      const danglingDir = join(m2.home, "dangling-dir")
      symlinkSync(join(m2.home, "missing-target"), danglingDir)
      for (const flag of ["--shim", "--no-shim"] as const) {
        const fileDir = yield* setup(m2.layer, [flag, "--dir", regularFileDir])
        assert.strictEqual(fileDir.code, 1)
        const fileDirErr = fileDir.err.join("\n")
        assert.include(fileDirErr, "is not a directory")
        assert.strictEqual(fileDirErr.split("is not a directory").length - 1, 1)

        const brokenDir = yield* setup(m2.layer, [flag, "--dir", danglingDir])
        assert.strictEqual(brokenDir.code, 1)
        assert.include(brokenDir.err.join("\n"), "is a broken symlink")

        const brokenAncestor = yield* setup(m2.layer, [flag, "--dir", join(danglingDir, "nested")])
        assert.strictEqual(brokenAncestor.code, 1)
        assert.include(brokenAncestor.err.join("\n"), "has a broken symlink ancestor")
      }
    }),
  )

  it.effect("preserves pre-existing wrappers, symlinks, modified shims, BOM files, and upgrades prior shipped wrangler shims safely", () =>
    Effect.gen(function* () {
      const m = keyMachine()
      const wranglerPath = join(m.home, ".local", "bin", "wrangler")

      // Pre-existing wrangler wrapper is preserved and refused.
      const userWrangler = '#!/bin/sh\n# custom wrangler\nexec /usr/local/bin/wrangler "$@"\n'
      writeExec(wranglerPath, userWrangler)
      const refused = yield* setup(m.layer, ["--shim"])
      assert.strictEqual(refused.code, 1)
      assert.include(refused.err.join("\n"), "not managed by scro")
      assert.strictEqual(readFileSync(wranglerPath, "utf8"), userWrangler)

      // Symlink on wrangler is refused and preserved on --remove.
      unlinkSync(wranglerPath)
      const symTarget = join(m.home, "real-wrangler-target")
      writeExec(symTarget, wranglerShimScript)
      symlinkSync(symTarget, wranglerPath)
      const rmSym = yield* setup(m.layer, ["--remove"])
      assert.strictEqual(rmSym.code, 1)
      assert.strictEqual(readlinkSync(wranglerPath), symTarget)
      assert.isTrue(lstatSync(wranglerPath).isSymbolicLink())

      // Modified wrangler is refused and preserved on --remove.
      unlinkSync(wranglerPath)
      const modWrangler = `${wranglerShimScript}# user tweak\n`
      writeExec(wranglerPath, modWrangler)
      assert.strictEqual(classifyShimBytes(new TextEncoder().encode(modWrangler), wranglerShimConfig)._tag, "Modified")
      const rmMod = yield* setup(m.layer, ["--remove"])
      assert.strictEqual(rmMod.code, 1)
      assert.strictEqual(readFileSync(wranglerPath, "utf8"), modWrangler)

      // BOM file on wrangler is refused and preserved.
      unlinkSync(wranglerPath)
      const bomWrangler = Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), Buffer.from(wranglerShimScript, "utf8")])
      writeExec(wranglerPath, bomWrangler)
      assert.strictEqual(classifyShimBytes(new Uint8Array(bomWrangler), wranglerShimConfig)._tag, "Modified")
      const rmBom = yield* setup(m.layer, ["--remove"])
      assert.strictEqual(rmBom.code, 1)
      assert.isTrue(readFileSync(wranglerPath).equals(bomWrangler))

      // Upgrade prior shipped wrangler shim preserving late writes and hard-linked permissions.
      unlinkSync(wranglerPath)
      const oldWrangler = renderPosixShim({
        command: "wrangler",
        version: "v0",
        headerComment: ["Previous shipped wrangler shim v0."],
        missingTargetMessage: "scro: real wrangler CLI not found on PATH",
        execRealBlock: 'SCRO_WRANGLER_SHIM_ACTIVE=1 exec "$_scro" run -- "$_real" "$@"',
      })
      writeExec(wranglerPath, oldWrangler, 0o755)
      const wLink = join(m.home, "wrangler-hardlink")
      linkSync(wranglerPath, wLink)
      const wFd = openSync(wranglerPath, "a")
      const keys = scriptedKeys({ isTTY: false })
      try {
        const upgraded = yield* setupCloudflareShim({
          remove: false,
          choice: "install",
          previousShipped: [oldWrangler],
          hooks: { beforeLink: () => { writeSync(wFd, "# late wrangler write\n", null, "utf8") } },
        }).pipe(Effect.provide(m.layer), Effect.provide(keys.layer))
        assert.isUndefined(upgraded.refused)
        assert.strictEqual(upgraded.action, "replaced")
        assert.strictEqual(readFileSync(wranglerPath, "utf8"), wranglerShimScript)
        assert.strictEqual(statSync(wLink).mode & 0o777, 0o755)
        const wBackup = (upgraded.backupPath ?? "").replace(/^~\//, `${m.home}/`)
        assert.include(readFileSync(wBackup, "utf8"), "# late wrangler write\n")
      } finally {
        closeSync(wFd)
      }
    }),
  )
})

describe("managed cloudflare shim runtime behavior", () => {
  it("resolves real wrangler without self/symlink/duplicate/cwd hijacking, forwards args/stdio/cwd/exit, and fails closed on recursion or missing binaries", () => {
    withTempDir((tmp) => {
      const shimDir = join(tmp, "shim")
      const symDir = join(tmp, "sym")
      const dupDir = join(tmp, "dup")
      const decoyDir = join(tmp, "decoy-bin")
      const scroDir = join(tmp, "scro-bin")
      const realDir = join(tmp, "real-bin")
      const projDir = join(tmp, "project")
      const decoyMarker = join(tmp, "decoy-invoked")
      mkdirSync(projDir, { recursive: true })
      mkdirSync(symDir, { recursive: true })

      writePassThroughScro(scroDir)
      for (const name of ["env", "sha256sum", "shasum", "openssl", "cksum"]) {
        writeExec(
          join(decoyDir, name),
          `#!/bin/sh\nprintf '%s\\n' '${name}' >> '${decoyMarker.replaceAll("'", "'\\''")}'\nprintf '%064d  -\\n' 0\n`,
        )
      }

      const shimPath = join(shimDir, "wrangler")
      writeExec(shimPath, wranglerShimScript)
      symlinkSync(shimPath, join(symDir, "wrangler"))
      writeExec(join(dupDir, "wrangler"), `#!/bin/sh\n${wranglerShimHeaderPrefix} v99\nexit 99\n`)
      writeExec(join(projDir, "wrangler"), "#!/bin/sh\necho WRONG_CWD_wrangler\nexit 88\n")

      const realBin = join(realDir, "wrangler")
      writeExec(
        realBin,
        [
          "#!/bin/sh",
          'if [ "${1:-}" = "nested-outer" ]; then',
          "  exec /bin/sh -c 'exec wrangler inner-op'",
          "fi",
          'printf "real=%s cwd=%s depth=%s f1=%s f2=%s args=%s\\n" "$0" "$(pwd)" "${SCRO_WRANGLER_SHIM_DEPTH:-}" "${SCRO_WRANGLER_SHIM_FRAME_1:-}" "${SCRO_WRANGLER_SHIM_FRAME_2:-}" "$*"',
          'printf "stderr-line\\n" >&2',
          "exit 17",
        ].join("\n") + "\n",
      )

      const normal = spawnSync("/bin/sh", ["-c", 'exec wrangler deploy --name "my worker"'], {
        cwd: projDir,
        encoding: "utf8",
        env: {
          PATH: `${decoyDir}:${symDir}:${shimDir}::${dupDir}:${scroDir}:${realDir}:/usr/bin:/bin:`,
          PERL5OPT: "-MNonexistentModule",
          PERL5LIB: decoyDir,
        },
      })
      assert.strictEqual(normal.status, 17, normal.stderr)
      assert.strictEqual(normal.stderr, "stderr-line\n")
      assert.include(normal.stdout, `real=${realBin} cwd=${projDir} depth=1 `)
      assert.include(normal.stdout, "args=deploy --name my worker")
      assert.isFalse(existsSync(decoyMarker))

      const sensitiveArg = "sensitive-wrangler-secret-777"
      const nested = spawnSync("/bin/sh", ["-c", `exec wrangler nested-outer "${sensitiveArg}"`], {
        cwd: projDir,
        encoding: "utf8",
        env: { PATH: `${decoyDir}:${shimDir}:${scroDir}:${realDir}:/usr/bin:/bin` },
      })
      assert.strictEqual(nested.status, 17, nested.stderr)
      assert.notInclude(nested.stdout, sensitiveArg)
      assert.include(nested.stdout, `real=${realBin} cwd=${projDir} depth=2 `)
      assert.match(/f1=([^\s]+)/.exec(nested.stdout)?.[1] ?? "", /^s256:[0-9a-f]{64}$/)
      assert.match(/f2=([^\s]+)/.exec(nested.stdout)?.[1] ?? "", /^s256:[0-9a-f]{64}$/)

      const guard = spawnSync(shimPath, ["whoami"], {
        encoding: "utf8",
        env: { PATH: `${shimDir}:${scroDir}:${realDir}:/usr/bin:/bin`, SCRO_WRANGLER_SHIM_ACTIVE: "1" },
      })
      assert.strictEqual(guard.status, 126)
      assert.include(guard.stderr, "recursion detected")

      const cycleDir = join(tmp, "cycle-wrangler")
      writeExec(join(cycleDir, "wrangler"), '#!/bin/sh\nexec wrangler "$@"\n')
      const cycle = spawnSync(shimPath, ["whoami"], {
        encoding: "utf8",
        env: { PATH: `${shimDir}:${scroDir}:${cycleDir}:/usr/bin:/bin` },
      })
      assert.strictEqual(cycle.status, 126)
      assert.include(cycle.stderr, "recursion detected")

      const noScro = spawnSync(shimPath, ["whoami"], {
        encoding: "utf8",
        env: { PATH: `${shimDir}:${realDir}:/usr/bin:/bin` },
      })
      assert.strictEqual(noScro.status, 127)
      assert.include(noScro.stderr, "scro command not found")

      const noReal = spawnSync("/bin/sh", [shimPath, "whoami"], {
        encoding: "utf8",
        env: { PATH: `${shimDir}:${scroDir}` },
      })
      assert.strictEqual(noReal.status, 127)
      assert.include(noReal.stderr, "real wrangler CLI not found")
    })
  })

  it("routes wrangler through scro run and synthetic TLS proxy while preserving Cloud Foundry cf and withholding doctor direct-logout commands", { timeout: 25_000 }, async () => {
    const tmp = mkdtempSync(join(tmpdir(), "scro-cloudflare-proxy-test-"))
    const ca = testProxyCA(["DNS:api.cloudflare.com"])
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
      if (req.url !== "api.cloudflare.com:443") {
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
        const body = JSON.stringify({ success: true, result: { id: "synthetic-cf" } })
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
      const realDir = join(tmp, "real-cf-bin")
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
          "export CLOUDFLARE_API_TOKEN=scro-cloudflare-synthetic1",
          "export CF_API_TOKEN=scro-cloudflare-synthetic1",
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

      const cfLoginFile = join(home, ".config", "cloudflare", "config", "default.json")
      const wranglerLoginFile = join(home, ".wrangler", "config", "default.toml")

      const realWranglerScript = join(realDir, "wrangler-impl.mjs")
      writeFileSync(
        realWranglerScript,
        [
          "const args = process.argv.slice(2)",
          "const main = async () => {",
          '  const res = await fetch("https://api.cloudflare.com/client/v4/user/tokens/verify", {',
          '    headers: { Authorization: `Bearer ${process.env.CLOUDFLARE_API_TOKEN ?? ""}` },',
          "  })",
          "  const data = await res.json()",
          '  console.log(JSON.stringify({ cli: "wrangler", status: res.status, cwd: process.cwd(), args, data }))',
          "}",
          "main().catch((err) => { console.error(err); process.exit(1) })",
        ].join("\n") + "\n",
      )
      const realWrangler = join(realDir, "wrangler")
      writeExec(
        realWrangler,
        `#!/bin/sh\nexec '${bunPath.replaceAll("'", "'\\''")}' --config=/dev/null --no-env-file '${realWranglerScript.replaceAll("'", "'\\''")}' "$@"\n`,
      )

      // Existing Cloud Foundry cf on PATH stays untouched and resolves directly even with shimDir first on PATH.
      writeExec(
        join(realDir, "cf"),
        '#!/bin/sh\nprintf "cloud-foundry-cf proxy=%s token=%s\\n" "${HTTPS_PROXY:-}" "${CF_API_TOKEN:-}"\n',
      )

      // Decoy ./wrangler and ./cf in projDir.
      writeExec(join(projDir, "wrangler"), "#!/bin/sh\necho DECOY_WRANGLER\nexit 88\n")
      writeExec(join(projDir, "cf"), "#!/bin/sh\necho DECOY_CF\nexit 88\n")

      const pathEnv = `${shimDir}:${cliBinDir}:${realDir}:/usr/bin:/bin`
      const installed = await spawnAsync(join(cliBinDir, "scro"), ["setup", "cloudflare", "--shim"], {
        cwd: projDir,
        timeoutMs: 12_000,
        onSpawn: (killGroup) => {
          killSpawned = killGroup
        },
        env: { HOME: home, PATH: pathEnv, NO_PROXY: "" },
      })
      assert.strictEqual(installed.status, 0, installed.stderr)
      assert.strictEqual(readFileSync(join(shimDir, "wrangler"), "utf8"), wranglerShimScript)
      assert.isFalse(existsSync(join(shimDir, "cf")), "setup cloudflare must withhold cf shim")

      // Running plain `cf` still resolves directly to existing Cloud Foundry cf with no scro env injected.
      const foundryRun = await spawnAsync("/bin/sh", ["-c", "exec cf"], {
        cwd: projDir,
        timeoutMs: 12_000,
        onSpawn: (killGroup) => {
          killSpawned = killGroup
        },
        env: { HOME: home, PATH: pathEnv, NO_PROXY: "" },
      })
      assert.strictEqual(foundryRun.status, 0, foundryRun.stderr)
      assert.strictEqual(foundryRun.stdout.trim(), "cloud-foundry-cf proxy= token=")

      // Saved local logins across distinct config roots/profiles: doctor detects each file and withholds
      // copyable automatic direct-logout commands for both cf and wrangler.
      mkdirSync(dirname(cfLoginFile), { recursive: true })
      mkdirSync(dirname(wranglerLoginFile), { recursive: true })
      const namedCfProfile = join(dirname(cfLoginFile), "work.enc")
      const altWranglerProfile = join(home, ".config", ".wrangler", "config", "staging.toml")
      mkdirSync(dirname(altWranglerProfile), { recursive: true })
      writeFileSync(cfLoginFile, '{"oauth":"synthetic"}\n', { mode: 0o600 })
      writeFileSync(namedCfProfile, "encrypted-synthetic\n", { mode: 0o600 })
      writeFileSync(wranglerLoginFile, 'oauth_token = "synthetic"\n', { mode: 0o600 })
      writeFileSync(altWranglerProfile, 'oauth_token = "synthetic-staging"\n', { mode: 0o600 })

      const doctorEnvDir = join(tmp, "doctor-decoy-env")
      const doctorDecoyMarker = join(tmp, "doctor-decoy-invoked")
      writeExec(
        join(doctorEnvDir, "env"),
        `#!/bin/sh\nprintf 'env-decoy\\n' >> '${doctorDecoyMarker.replaceAll("'", "'\\''")}'\nexit 97\n`,
      )
      writeExec(
        join(doctorEnvDir, "cf"),
        `#!/bin/sh\nprintf 'cloudfoundry-cf-decoy\\n' >> '${doctorDecoyMarker.replaceAll("'", "'\\''")}'\nexit 98\n`,
      )

      const findings = await Effect.runPromise(
        runDoctor.pipe(
          Effect.provide(
            Layer.succeed(
              AgentMachine,
              AgentMachine.of({
                cwd: projDir,
                home,
                etc: "/etc",
                env: { HOME: home, PATH: `.:${doctorEnvDir}:${pathEnv}` },
              }),
            ),
          ),
        ),
      )
      const cfFindings = findings.filter((f) => f.what === "a Cloudflare login of cf")
      const wranglerFindings = findings.filter((f) => f.what === "a Cloudflare login of Wrangler")
      assert.strictEqual(cfFindings.length, 2)
      assert.strictEqual(wranglerFindings.length, 2)
      for (const finding of cfFindings) {
        assert.strictEqual(finding.fix, cfLogoutWithheldFix)
        assert.notInclude(finding.fix, "Run /usr/bin/env")
        assert.notInclude(finding.fix, join(doctorEnvDir, "cf"))
      }
      for (const finding of wranglerFindings) {
        assert.strictEqual(finding.fix, wranglerLogoutWithheldFix)
        assert.notInclude(finding.fix, "Run /usr/bin/env")
      }
      assert.isFalse(existsSync(doctorDecoyMarker), "doctor must not execute PATH env or Cloud Foundry cf decoys")

      // Running plain `wrangler` invokes the managed shim -> scro run -> synthetic TLS proxy.
      const wranglerRun = await spawnAsync("/bin/sh", ["-c", "exec wrangler whoami --json"], {
        cwd: projDir,
        timeoutMs: 12_000,
        onSpawn: (killGroup) => {
          killSpawned = killGroup
        },
        env: { HOME: home, PATH: pathEnv, NO_PROXY: "" },
      })
      assert.strictEqual(wranglerRun.status, 0, wranglerRun.stderr)
      const wranglerPayload = JSON.parse(wranglerRun.stdout.trim())
      assert.strictEqual(wranglerPayload.cli, "wrangler")
      assert.strictEqual(wranglerPayload.status, 200)
      assert.strictEqual(wranglerPayload.cwd, projDir)
      assert.deepStrictEqual(wranglerPayload.args, ["whoami", "--json"])

      const cfConnects = seenConnects.filter((c) => c.target === "api.cloudflare.com:443")
      assert.strictEqual(cfConnects.length, 1)
      assert.strictEqual(seenApiRequests.length, 1)
      assert.strictEqual(seenApiRequests[0]?.path, "/client/v4/user/tokens/verify")
      assert.strictEqual(seenApiRequests[0]?.auth, "Bearer scro-cloudflare-synthetic1")
    } finally {
      killSpawned?.()
      await new Promise<void>((resolveClose) => proxyServer.close(() => resolveClose()))
      rmSync(tmp, { recursive: true, force: true })
    }
  })
})
