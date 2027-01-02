import { execFileSync } from "node:child_process"
import { createHash } from "node:crypto"
import { constants as fsConstants } from "node:fs"
import { closeSync, existsSync, lstatSync, mkdirSync, mkdtempSync, openSync, readdirSync, readFileSync, readlinkSync, rmSync, symlinkSync, writeFileSync } from "node:fs"
import { rename } from "node:fs/promises"
import { tmpdir } from "node:os"
import { dirname, join } from "node:path"
import { afterEach, assert, describe, it } from "@effect/vitest"
import { Effect, Layer, Result, Schema } from "effect"
import { ForwarderSystem, type OsUserInfo } from "../forwarder/setup"
import { agentRecordPath, checkStoreDirEntry, type FileOwner, writeJsonAtomically, writeTextAtomically } from "../forwarder/store"
import type { CommandResult } from "../gateway/setup"
import { runCli } from "../run-cli"
import { defaultLaptopPaths, hasForwarderServicesInstalled, hasLaptopServicesInstalled, type LaptopPaths } from "../system-services"
import {
  formatBlockedEndpoints,
  LaptopConfigSchema,
  LaptopLaunchConfigSchema,
  readLaptopConfig,
  readLaptopLaunchConfig,
  validateLaptopPorts,
  validateMagicDnsUiOrigin,
  validateMagicDnsVaultOrigin,
  validateTailnetIp,
  validateUiOrigin,
  validateVaultOrigin,
} from "./store"
import {
  checkServicesReadyReal,
  GateTreeSwap,
  laptopRootCustodyWarning,
  LaptopSystem,
  parseLaunchctlPrint,
  parseSystemdShowExit,
  restoreTlsPairSymlink,
  setupLaptop,
  tailscaleCertArgv,
  type ServiceReadinessResult,
  validateTlsPairPem,
  writeTlsPairAtomically,
} from "./setup"
import {
  renderLaptopGateLaunchDaemon,
  renderLaptopGateService,
  renderLaptopGateSockets,
  renderLaptopProxyLaunchDaemon,
  renderLaptopProxyService,
  renderLaptopProxySockets,
  renderLaptopTmpfiles,
  systemdEnvQuote,
} from "./units"

const tempDirs: Array<string> = []
const makeTempDir = (prefix: string): string => {
  const dir = mkdtempSync(join(tmpdir(), prefix))
  tempDirs.push(dir)
  return dir
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop()
    if (dir !== undefined) rmSync(dir, { recursive: true, force: true })
  }
})

const testLaptopPaths = (root: string, platform: "darwin" | "linux"): LaptopPaths => {
  const user = platform === "darwin" ? "_scro" : "scro"
  const baseDir = join(root, "base")
  const installDir = join(root, "install")
  const runDir = join(root, "run")
  const tlsDir = join(baseDir, "tls")
  const svcDir = join(root, "services")
  const logDir = join(root, "logs")
  return {
    user,
    baseDir,
    installDir,
    proxyBinaryPath: join(installDir, "scro-proxy"),
    gateBinaryPath: join(installDir, "scro-gate"),
    proxyDataDir: join(baseDir, "proxy"),
    gateDataDir: join(baseDir, "gate"),
    runDir,
    gateSeamSocketPath: join(runDir, "gate.sock"),
    proxyFetchSocketPath: join(runDir, "fetch.sock"),
    configPath: join(baseDir, "laptop.json"),
    launchConfigPath: join(baseDir, "laptop-launch.json"),
    seamSecretPath: join(baseDir, "laptop-seam.secret"),
    tlsDir,
    vaultTlsCertPath: join(tlsDir, "vault-current", "cert.pem"),
    vaultTlsKeyPath: join(tlsDir, "vault-current", "key.pem"),
    uiTlsCertPath: join(tlsDir, "ui-current", "cert.pem"),
    uiTlsKeyPath: join(tlsDir, "ui-current", "key.pem"),
    ...(platform === "darwin"
      ? {
          logDir,
          proxyLogPath: join(logDir, "proxy.log"),
          gateLogPath: join(logDir, "gate.log"),
          proxyServicePath: join(svcDir, "dev.scro.proxy.plist"),
          gateServicePath: join(svcDir, "dev.scro.gate.plist"),
        }
      : {
          proxyServicePath: join(svcDir, "scro-proxy.service"),
          gateServicePath: join(svcDir, "scro-gate.service"),
          proxyProxySocketUnitPath: join(svcDir, "scro-proxy-proxy.socket"),
          proxyVaultSocketUnitPath: join(svcDir, "scro-proxy-vault.socket"),
          proxyFetchSocketUnitPath: join(svcDir, "scro-proxy-fetch.socket"),
          gateUiSocketUnitPath: join(svcDir, "scro-gate-ui.socket"),
          gateSeamSocketUnitPath: join(svcDir, "scro-gate-seam.socket"),
          tmpfilesPath: join(svcDir, "tmpfiles-scro.conf"),
        }),
  }
}

const makeTestLaptopSystem = (options: {
  readonly platform?: "darwin" | "linux"
  readonly euid?: number
  readonly env?: Readonly<Record<string, string | undefined>>
  readonly execPath?: string
  readonly users?: Readonly<Record<string, OsUserInfo>>
  readonly tmutilFail?: boolean
  readonly tmpfilesFail?: boolean
  readonly resolvesLoopback?: boolean
  readonly sourceCheckErr?: (srcPath: string) => string | undefined
  readonly rootPathCheckErr?: (targetPath: string) => string | undefined
  readonly inspectSeamErr?: string
  readonly issueCertFail?: string
  readonly failSecondTlsRename?: boolean
  readonly failTlsWriteAt?: number
  readonly onRestoreTlsPair?: (linkPath: string) => void
  readonly renamePath?: (oldPath: string, newPath: string) => Promise<void>
  readonly probeNodeRuntime?: (runtimePath: string) => { readonly major: number; readonly version: string } | undefined
  readonly onRun?: (argv: ReadonlyArray<string>) => CommandResult | undefined
  readonly readinessResult?: ServiceReadinessResult | (() => ServiceReadinessResult)
}) => {
  const platform = options.platform ?? "linux"
  const root = makeTempDir("scro-laptop-sys-")
  const paths = testLaptopPaths(root, platform)
  const forwarderPaths = {
    user: paths.user,
    baseDir: paths.baseDir,
    storeDir: join(paths.baseDir, "tokens"),
    binaryPath: join(root, "bin", "scro"),
    statusPath: join(paths.baseDir, "status.json"),
    servicePath: join(root, "services", platform === "darwin" ? "dev.scro.forwarder.plist" : "scro-forwarder.service"),
    ...(platform === "darwin" ? { logPath: join(root, "logs", "forwarder.log") } : {}),
  }
  const users = new Map<string, OsUserInfo>(Object.entries(options.users ?? {}))
  const calls: Array<ReadonlyArray<string>> = []
  const fileModes = new Map<string, number>()
  const fileOwners = new Map<string, FileOwner>()
  const dirModes = new Map<string, number>()
  const dirOwners = new Map<string, FileOwner>()
  const runningUnits = new Set<string>()
  const tailscaleCertHosts: Array<string> = []
  let issueCertCount = 0
  let tlsWriteCount = 0

  const layer = Layer.succeed(
    LaptopSystem,
    LaptopSystem.of({
      platform,
      paths,
      forwarderPaths,
      euid: () => options.euid ?? 0,
      env: () => options.env ?? {},
      execPath: () => options.execPath ?? join(root, "runtime-bun"),
      run: (argv) => {
        calls.push(argv)
        const hookResult = options.onRun?.(argv)
        if (hookResult !== undefined) {
          return Effect.succeed(hookResult)
        }
        if (argv[0] === "dscl" && argv[1] === "." && argv[2] === "-list") {
          return Effect.succeed({ code: 0, stdout: "_foo 450\n", stderr: "" })
        }
        if (argv[0] === "sysadminctl" && argv[1] === "-addUser") {
          users.set("_scro", { name: "_scro", group: "_scro", uid: 451, gid: 451, shell: "/usr/bin/false", home: "/var/empty" })
        }
        if (argv[0] === "useradd") {
          users.set("scro", { name: "scro", group: "scro", uid: 499, gid: 499, shell: "/usr/sbin/nologin", home: "/nonexistent" })
        }
        if (argv[0] === "userdel" || (argv[0] === "dscl" && argv[2] === "-delete")) {
          users.delete(paths.user)
        }
        if (argv[0] === "tmutil" && options.tmutilFail === true) {
          return Effect.succeed({ code: 1, stdout: "", stderr: "tmutil unavailable" })
        }
        if (argv[0] === "systemd-tmpfiles" && options.tmpfilesFail === true) {
          return Effect.succeed({ code: 127, stdout: "", stderr: "not found" })
        }
        if (argv[0] === "launchctl" && argv[1] === "bootout") {
          runningUnits.delete(argv[2] ?? "")
        }
        if (argv[0] === "launchctl" && argv[1] === "print") {
          return Effect.succeed(runningUnits.has(argv[2] ?? "") ? { code: 0, stdout: "state = running\n", stderr: "" } : { code: 113, stdout: "", stderr: "not found" })
        }
        if (argv[0] === "launchctl" && argv[1] === "bootstrap") {
          const plist = argv[3] ?? ""
          runningUnits.add(plist.includes("proxy") ? "system/dev.scro.proxy" : "system/dev.scro.gate")
        }
        if (argv[0] === "systemctl" && argv[1] === "start" && argv[2] !== undefined) {
          runningUnits.add(argv[2])
        }
        if (argv[0] === "systemctl" && argv[1] === "restart" && argv[2] !== undefined) {
          runningUnits.add(argv[2])
        }
        if (argv[0] === "systemctl" && argv[1] === "stop") {
          for (const unit of argv.slice(2)) runningUnits.delete(unit)
        }
        if (argv[0] === "systemctl" && argv[1] === "is-active") {
          const queried = argv.slice(2)
          const states = queried.map((u) => (runningUnits.has(u) ? "active" : "inactive"))
          return Effect.succeed({
            code: states.includes("active") ? 0 : 3,
            stdout: `${states.join("\n")}\n`,
            stderr: "",
          })
        }
        return Effect.succeed({ code: 0, stdout: "", stderr: "" })
      },
      lookupUser: (name) => Effect.succeed(users.get(name)),
      checkSourceBinary: (srcPath) => Effect.succeed(options.sourceCheckErr?.(srcPath)),
      checkRootPath: (targetPath) =>
        Effect.succeed(
          options.rootPathCheckErr !== undefined
            ? options.rootPathCheckErr(targetPath)
            : options.sourceCheckErr?.(targetPath),
        ),
      readRegularNoFollow: (path) =>
        Effect.try({
          try: () => {
            const fd = openSync(path, fsConstants.O_RDONLY | fsConstants.O_NOFOLLOW)
            try {
              return readFileSync(fd, "utf8")
            } finally {
              closeSync(fd)
            }
          },
          catch: (error) => (error instanceof Error ? error.message : String(error)),
        }),
      inspectPrivateFile: (path, expectedOwner, expectedMode) => {
        if (options.inspectSeamErr !== undefined) return Effect.fail(options.inspectSeamErr)
        if (!existsSync(path)) return Effect.succeed(undefined)
        const recordedOwner = fileOwners.get(path)
        const recordedMode = fileModes.get(path)
        if (recordedOwner !== undefined && (recordedOwner.uid !== expectedOwner.uid || recordedOwner.gid !== expectedOwner.gid)) {
          return Effect.fail(`wrong owner on ${path}`)
        }
        if (recordedMode !== undefined && recordedMode !== expectedMode) {
          return Effect.fail(`wrong mode on ${path}: ${recordedMode.toString(8)}`)
        }
        return Effect.succeed(readFileSync(path, "utf8"))
      },
      ensureRootDir: (dirPath) =>
        Effect.sync(() => {
          mkdirSync(dirPath, { recursive: true })
          dirModes.set(dirPath, 0o755)
          dirOwners.set(dirPath, { uid: 0, gid: 0 })
        }),
      copyBinary: (src, dest) =>
        Effect.sync(() => {
          mkdirSync(join(dest, ".."), { recursive: true })
          writeFileSync(dest, readFileSync(src))
          fileModes.set(dest, 0o755)
          fileOwners.set(dest, { uid: 0, gid: 0 })
          return true
        }),
      copyAsset: (src, dest, _targetUser, mode) =>
        Effect.sync(() => {
          mkdirSync(join(dest, ".."), { recursive: true })
          writeFileSync(dest, readFileSync(src), { mode })
          fileModes.set(dest, mode)
          fileOwners.set(dest, { uid: 0, gid: 0 })
          return true
        }),
      writeOwnedFile: (path, content, mode, owner) =>
        Effect.tap(writeTextAtomically(path, content, mode), () =>
          Effect.sync(() => {
            fileModes.set(path, mode)
            fileOwners.set(path, owner)
          }),
        ),
      writeOwnedBytes: (path, bytes, mode, owner) =>
        Effect.sync(() => {
          mkdirSync(join(path, ".."), { recursive: true })
          writeFileSync(path, bytes, { mode })
          fileModes.set(path, mode)
          fileOwners.set(path, owner)
        }),
      writeOwnedJson: (path, value, mode, owner) =>
        Effect.tap(writeJsonAtomically(path, value, mode), () =>
          Effect.sync(() => {
            fileModes.set(path, mode)
            fileOwners.set(path, owner)
          }),
        ),
      writeTlsPair: (input) =>
        Effect.tryPromise({
          try: async () => {
            tlsWriteCount += 1
            if (options.failSecondTlsRename === true || options.failTlsWriteAt === tlsWriteCount) {
              throw new Error("simulated tls symlink rename failure")
            }
            const selfOwner: FileOwner = {
              uid: typeof process.getuid === "function" ? process.getuid() : 0,
              gid: typeof process.getgid === "function" ? process.getgid() : 0,
            }
            const res = await writeTlsPairAtomically({
              certPath: input.certPath,
              keyPath: input.keyPath,
              certPem: input.certPem,
              keyPem: input.keyPem,
              owner: selfOwner,
              keepPrevious: input.keepPrevious,
              verifyDir: async (dirPath) => {
                mkdirSync(dirPath, { recursive: true })
              },
            })
            fileModes.set(input.certPath, 0o644)
            fileOwners.set(input.certPath, input.owner)
            fileModes.set(input.keyPath, 0o600)
            fileOwners.set(input.keyPath, input.owner)
            return res
          },
          catch: (error) => (error instanceof Error ? error.message : String(error)),
        }),
      restoreTlsPair: (activation, restoreOpts) =>
        Effect.tryPromise({
          try: () => {
            options.onRestoreTlsPair?.(activation.currentLinkPath)
            return restoreTlsPairSymlink(activation, restoreOpts)
          },
          catch: (error) => (error instanceof Error ? error.message : String(error)),
        }),
      renamePath: (oldPath, newPath) =>
        Effect.tryPromise({
          try: () => (options.renamePath !== undefined ? options.renamePath(oldPath, newPath) : rename(oldPath, newPath)),
          catch: (error) => (error instanceof Error ? error.message : String(error)),
        }),
      probeNodeRuntime: (runtimePath) =>
        Effect.sync(() =>
          options.probeNodeRuntime !== undefined
            ? options.probeNodeRuntime(runtimePath)
            : { major: 24, version: "v24.0.0" },
        ),
      writeRootFile: (path, content, mode) =>
        Effect.tap(writeTextAtomically(path, content, mode), () =>
          Effect.sync(() => {
            fileModes.set(path, mode)
            fileOwners.set(path, { uid: 0, gid: 0 })
          }),
        ),
      readTextFile: (path) =>
        Effect.sync(() => (existsSync(path) ? readFileSync(path, "utf8") : undefined)),
      fileSha256: (path) =>
        Effect.promise(async () => {
          if (!existsSync(path)) return undefined
          const { createHash } = await import("node:crypto")
          return createHash("sha256").update(readFileSync(path)).digest("hex")
        }),
      chown: (path, uid, gid) =>
        Effect.sync(() => {
          fileOwners.set(path, { uid, gid })
        }),
      chmod: (path, mode) =>
        Effect.sync(() => {
          fileModes.set(path, mode)
        }),
      mkdirOwned: (dirPath, mode, owner) =>
        Effect.sync(() => {
          mkdirSync(dirPath, { recursive: true })
          dirModes.set(dirPath, mode)
          dirOwners.set(dirPath, owner)
        }),
      canBindIPv6: () => Effect.succeed(true),
      issueTailscaleCert: (host) =>
        Effect.gen(function* () {
          tailscaleCertHosts.push(host)
          if (options.issueCertFail !== undefined) {
            return yield* Effect.fail(options.issueCertFail)
          }
          issueCertCount += 1
          return generateSelfSignedPair(`${host}-${issueCertCount}`)
        }),
      awaitServicesReady: () => {
        if (options.readinessResult === undefined) return Effect.succeed({ ok: true })
        return Effect.succeed(
          typeof options.readinessResult === "function" ? options.readinessResult() : options.readinessResult,
        )
      },
      resolvesLoopback: () => Effect.succeed(options.resolvesLoopback ?? true),
      nowIso: () => "2026-12-31T12:00:00.000Z",
    }),
  )

  return {
    root,
    paths,
    forwarderPaths,
    users,
    calls,
    fileModes,
    fileOwners,
    dirModes,
    dirOwners,
    runningUnits,
    tailscaleCertHosts,
    getIssueCertCount: () => issueCertCount,
    layer,
  }
}

const makeBundle = (
  kind: "binary" | "entry",
  extraAsset?: string,
  options?: { readonly manifestMaxStateVersion?: number; readonly withNodeModules?: boolean },
): string => {
  const dir = makeTempDir("scro-laptop-bundle-")
  writeFileSync(join(dir, "scro-proxy"), "proxy-binary-v1")
  if (kind === "binary") {
    writeFileSync(join(dir, "scro-gate"), "gate-binary-v1")
  } else {
    const serverDir = join(dir, "gate", "dist", "server")
    mkdirSync(serverDir, { recursive: true })
    writeFileSync(join(serverDir, "server.js"), "console.log('gate-v1')\n")
    if (extraAsset !== undefined) {
      const clientDir = join(dir, "gate", "dist", "client")
      mkdirSync(clientDir, { recursive: true })
      writeFileSync(join(clientDir, extraAsset), "asset-bytes")
    }
    if (options?.withNodeModules === true) {
      const pkgDir = join(dir, "gate", "node_modules", "srvx")
      mkdirSync(pkgDir, { recursive: true })
      writeFileSync(join(pkgDir, "index.js"), "export const srvx = true\n")
      writeFileSync(join(dir, "gate", "package.json"), JSON.stringify({ type: "module" }) + "\n")
    }
  }
  if (options?.manifestMaxStateVersion !== undefined) {
    writeFileSync(
      join(dir, "release-manifest.json"),
      JSON.stringify({
        version: "v0.14.0",
        max_state_version: options.manifestMaxStateVersion,
      }) + "\n",
    )
  }
  return dir
}

const generatedCertCache = new Map<string, { readonly certPem: string; readonly keyPem: string }>()

const generateSelfSignedPair = (cn: string): { readonly certPem: string; readonly keyPem: string } => {
  const cached = generatedCertCache.get(cn)
  if (cached !== undefined) return cached
  const dir = mkdtempSync(join(tmpdir(), "scro-x509-cache-"))
  try {
    const keyPath = join(dir, "key.pem")
    const certPath = join(dir, "cert.pem")
    execFileSync(
      "openssl",
      [
        "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
        "-nodes", "-keyout", keyPath, "-out", certPath, "-days", "365", "-subj", `/CN=${cn}`,
      ],
      { stdio: "pipe" },
    )
    const pair = { certPem: readFileSync(certPath, "utf8"), keyPem: readFileSync(keyPath, "utf8") }
    generatedCertCache.set(cn, pair)
    return pair
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
}

const makeTlsFixtures = () => {
  const dir = makeTempDir("scro-laptop-tls-")
  const vaultCert = join(dir, "vault.crt")
  const vaultKey = join(dir, "vault.key")
  const uiCert = join(dir, "ui.crt")
  const uiKey = join(dir, "ui.key")
  const vaultPair = generateSelfSignedPair("vault.example.com")
  const uiPair = generateSelfSignedPair("gate.example.com")
  writeFileSync(vaultCert, vaultPair.certPem)
  writeFileSync(vaultKey, vaultPair.keyPem)
  writeFileSync(uiCert, uiPair.certPem)
  writeFileSync(uiKey, uiPair.keyPem)
  return { dir, vaultCert, vaultKey, uiCert, uiKey }
}

describe("laptop deployment validation", () => {
  it("validates vault origins matching D41 and rejects trailing dots", () => {
    const ok = validateVaultOrigin("https://vault.example.com")
    assert.isTrue(ok.ok)
    if (ok.ok) {
      assert.strictEqual(ok.origin, "https://vault.example.com")
      assert.strictEqual(ok.host, "vault.example.com")
      assert.strictEqual(ok.port, 443)
    }
    for (const bad of [
      "",
      "http://vault.example.com",
      "https://localhost",
      "https://localhost:8443",
      "https://vault.localhost",
      "https://127.0.0.1",
      "https://100.64.0.1:8443",
      "https://[::1]:8443",
      "https://vault",
      "https://vault.example.com.",
      "https://user:pass@vault.example.com",
      "https://vault.example.com/path",
      "https://vault.example.com?x=1",
      "https://vault.example.com?",
      "https://vault.example.com#frag",
      "https://-vault.example.com",
      "https://--force.example.com",
      "https://vault.-example.com",
      "https://.example.com",
      "https://vault..example.com",
    ]) {
      const res = validateVaultOrigin(bad)
      assert.isFalse(res.ok, `expected vault origin rejected: ${bad}`)
    }
  })

  it("ends the flags before the host in the tailscale cert command line", () => {
    assert.deepStrictEqual(
      tailscaleCertArgv({ bin: "/usr/bin/tailscale", certFile: "/t/vault.crt", keyFile: "/t/vault.key", host: "box.example-tailnet.ts.net" }),
      ["/usr/bin/tailscale", "cert", "--cert-file", "/t/vault.crt", "--key-file", "/t/vault.key", "--", "box.example-tailnet.ts.net"],
    )
  })

  it("validates UI origins matching C3 and rejects trailing dots", () => {
    assert.isTrue(validateUiOrigin("https://gate.example.com", "vault.example.com").ok)
    for (const bad of [
      "http://gate.example.com",
      "https://vault.example.com",
      "https://vault.example.com:8444",
      "https://sub.vault.example.com",
      "https://gate.example.com.",
      "https://user@gate.example.com",
      "https://gate.example.com/ui",
      "https://gate.example.com?a=1",
      "https://gate.example.com#top",
    ]) {
      const res = validateUiOrigin(bad, "vault.example.com")
      assert.isFalse(res.ok, `expected UI origin rejected: ${bad}`)
    }
  })

  it("validates MagicDNS vault and UI origins", () => {
    assert.isTrue(validateMagicDnsVaultOrigin("https://laptop.example-tailnet.ts.net").ok)
    assert.isTrue(validateMagicDnsVaultOrigin("https://laptop.example-tailnet.ts.net:8443").ok)
    for (const bad of [
      "https://ts.net",
      "https://vault.example.com",
      "http://laptop.example-tailnet.ts.net",
      "https://laptop.example-tailnet.ts.net.",
      "https://localhost",
    ]) {
      assert.isFalse(validateMagicDnsVaultOrigin(bad).ok, `expected rejected: ${bad}`)
    }
    assert.isTrue(validateMagicDnsUiOrigin("http://scro-gate.localhost:8444", 8444).ok)
    for (const bad of [
      "https://scro-gate.localhost:8444",
      "http://scro-gate.localhost",
      "http://scro-gate.localhost:9999",
      "http://localhost:8444",
      "http://other.localhost:8444",
      "http://scro-gate.localhost:8444/path",
    ]) {
      assert.isFalse(validateMagicDnsUiOrigin(bad, 8444).ok, `expected rejected: ${bad}`)
    }
  })

  it("validates distinct laptop ports and optional tailnet IP literals", () => {
    assert.isTrue(validateLaptopPorts({ proxyPort: 8080, vaultPort: 8443, uiPort: 8444 }).ok)
    assert.isTrue(validateLaptopPorts({ proxyPort: 8080, vaultPort: 443, uiPort: 8444 }).ok)
    assert.isFalse(validateLaptopPorts({ proxyPort: 443, vaultPort: 8443, uiPort: 8444 }).ok)
    assert.isFalse(validateLaptopPorts({ proxyPort: 8080, vaultPort: 8080, uiPort: 8444 }).ok)
    assert.isFalse(validateLaptopPorts({ proxyPort: 8080, vaultPort: 443, uiPort: 443 }).ok)
    assert.isTrue(validateTailnetIp("100.100.100.5").ok)
    assert.isTrue(validateTailnetIp("fd7a:115c:a1e0::1").ok)
    for (const bad of ["", "tailnet.example.com", "127.0.0.1", "0.0.0.0", "::1", "::", "::ffff:127.0.0.1", "fe80::1%en0"]) {
      assert.isFalse(validateTailnetIp(bad).ok)
    }
    assert.strictEqual(
      formatBlockedEndpoints({ vaultPort: 8443, uiPort: 8444, tailnetIp: "fd7a:115c:a1e0::1" }),
      "127.0.0.1:8443,[::1]:8443,127.0.0.1:8444,[::1]:8444,[fd7a:115c:a1e0::1]:8443,[fd7a:115c:a1e0::1]:8444",
    )
  })
})

describe("laptop deployment unit renderers", () => {
  it("quotes systemd Environment= values without doubling dollar signs and renders tmpfiles", () => {
    assert.strictEqual(systemdEnvQuote("FOO=bar$baz"), '"FOO=bar$baz"')
    assert.strictEqual(systemdEnvQuote("FOO=hello $world"), '"FOO=hello $world"')
    assert.strictEqual(systemdEnvQuote("FOO=100%"), '"FOO=100%%"')
    assert.strictEqual(
      renderLaptopTmpfiles({ runDir: "/run/scro", user: "scro", group: "scro" }),
      "d /run/scro 0700 scro scro -\n",
    )
  })

  it("renders hardened Linux systemd socket and service units with serve arg, Service=, and FreeBind=yes", () => {
    const proxySockets = renderLaptopProxySockets({
      user: "scro",
      group: "scro",
      proxyPort: 8080,
      vaultPort: 8443,
      fetchSocketPath: "/run/scro/fetch.sock",
      tailnetIp: "100.64.0.10",
    })
    assert.include(proxySockets.proxy.content, "Service=scro-proxy.service")
    assert.notInclude(proxySockets.proxy.content, "FreeBind=yes")
    assert.include(proxySockets.vault.content, "Service=scro-proxy.service")
    assert.include(proxySockets.vault.content, "FreeBind=yes")
    assert.include(proxySockets.vault.content, "ListenStream=100.64.0.10:8443")
    assert.include(proxySockets.fetch.content, "Service=scro-proxy.service")

    const proxySvc = renderLaptopProxyService({
      user: "scro",
      group: "scro",
      proxyBinaryPath: "/opt/scro/laptop/scro-proxy",
      proxyDataDir: "/var/lib/scro/proxy",
      runDir: "/run/scro",
      gateSeamSocketPath: "/run/scro/gate.sock",
      proxyFetchSocketPath: "/run/scro/fetch.sock",
      seamSecretPath: "/var/lib/scro/laptop-seam.secret",
      vaultTlsCertPath: "/var/lib/scro/tls/vault.crt",
      vaultTlsKeyPath: "/var/lib/scro/tls/vault.key",
      vaultOrigin: "https://vault.example.com",
      uiOrigin: "https://gate.example.com",
      proxyPort: 8080,
      vaultPort: 8443,
      uiPort: 8444,
      tailnetIp: "100.64.0.10",
    })
    assert.include(proxySvc, "ExecStart=/opt/scro/laptop/scro-proxy serve")
    assert.include(proxySvc, "SCRO_PROXY_BLOCKED_ENDPOINTS=127.0.0.1:8443,[::1]:8443,127.0.0.1:8444,[::1]:8444,100.64.0.10:8443,100.64.0.10:8444")
    assert.include(proxySvc, "RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX AF_NETLINK")
    assert.include(proxySvc, "LimitCORE=0")

    // MagicDNS gate sockets stay loopback-only even when tailnetIp is given.
    const magicGateSockets = renderLaptopGateSockets({
      user: "scro",
      group: "scro",
      uiPort: 8444,
      seamSocketPath: "/run/scro/gate.sock",
      mode: "magicdns",
      tailnetIp: "100.64.0.10",
    })
    assert.include(magicGateSockets.ui.content, "Service=scro-gate.service")
    assert.notInclude(magicGateSockets.ui.content, "100.64.0.10")
    assert.notInclude(magicGateSockets.ui.content, "FreeBind=yes")
    assert.include(magicGateSockets.seam.content, "Service=scro-gate.service")

    const magicGateSvc = renderLaptopGateService({
      user: "scro",
      group: "scro",
      gateBinaryPath: "/opt/scro/laptop/scro-gate",
      gateDataDir: "/var/lib/scro/gate",
      runDir: "/run/scro",
      gateSeamSocketPath: "/run/scro/gate.sock",
      proxyFetchSocketPath: "/run/scro/fetch.sock",
      seamSecretPath: "/var/lib/scro/laptop-seam.secret",
      uiTlsCertPath: "/var/lib/scro/tls/ui.crt",
      uiTlsKeyPath: "/var/lib/scro/tls/ui.key",
      vaultOrigin: "https://laptop.example-tailnet.ts.net",
      uiOrigin: "http://scro-gate.localhost:8444",
      uiPort: 8444,
      mode: "magicdns",
      version: "v0.14.0",
    })
    assert.include(magicGateSvc, "SCRO_GATE_DEPLOYMENT=laptop")
    assert.include(magicGateSvc, "SCRO_VERSION=v0.14.0")
    assert.include(magicGateSvc, "SCRO_GATE_COOKIE_FREE_SESSION=true")
    assert.include(magicGateSvc, "SCRO_GATE_UI_ONLY=true")
    assert.include(magicGateSvc, "SCRO_GATE_TRUST_PROXY=false")
    assert.include(magicGateSvc, "RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX\n")
    assert.notInclude(magicGateSvc, "AF_NETLINK")
    assert.notInclude(magicGateSvc, "SCRO_GATE_TLS_CERT")
    assert.notInclude(magicGateSvc, "SCRO_GATE_TLS_KEY")
  })

  it("renders macOS LaunchDaemon plists with serve arg, HOST/PORT, and SCRO_PROXY_PROXY_ADDR", () => {
    const proxyPlist = renderLaptopProxyLaunchDaemon({
      user: "_scro",
      group: "_scro",
      proxyBinaryPath: "/Library/Application Support/scro/laptop/scro-proxy",
      proxyDataDir: "/Library/Application Support/scro/proxy",
      runDir: "/Library/Application Support/scro/run",
      gateSeamSocketPath: "/Library/Application Support/scro/run/gate.sock",
      proxyFetchSocketPath: "/Library/Application Support/scro/run/fetch.sock",
      seamSecretPath: "/Library/Application Support/scro/laptop-seam.secret",
      vaultTlsCertPath: "/Library/Application Support/scro/tls/vault.crt",
      vaultTlsKeyPath: "/Library/Application Support/scro/tls/vault.key",
      vaultOrigin: "https://vault.example.com",
      uiOrigin: "https://gate.example.com",
      proxyPort: 8080,
      vaultPort: 8443,
      uiPort: 8444,
      logPath: "/Library/Logs/scro/proxy.log",
    })
    assert.include(proxyPlist, "<string>serve</string>")
    assert.include(proxyPlist, "<key>SCRO_PROXY_PROXY_ADDR</key>")
    assert.include(proxyPlist, "<string>127.0.0.1:8080</string>")
    assert.include(proxyPlist, "<key>SCRO_PROXY_VAULT_ADDR</key>")
    assert.include(proxyPlist, "<string>127.0.0.1:8443</string>")

    const gatePlist = renderLaptopGateLaunchDaemon({
      user: "_scro",
      group: "_scro",
      gateBinaryPath: "/usr/local/bin/node",
      gateArgs: ["/Library/Application Support/scro/laptop/gate/dist/server/server.js"],
      gateDataDir: "/Library/Application Support/scro/gate",
      runDir: "/Library/Application Support/scro/run",
      gateSeamSocketPath: "/Library/Application Support/scro/run/gate.sock",
      proxyFetchSocketPath: "/Library/Application Support/scro/run/fetch.sock",
      seamSecretPath: "/Library/Application Support/scro/laptop-seam.secret",
      uiTlsCertPath: "/Library/Application Support/scro/tls/ui.crt",
      uiTlsKeyPath: "/Library/Application Support/scro/tls/ui.key",
      vaultOrigin: "https://vault.example.com",
      uiOrigin: "https://gate.example.com",
      uiPort: 8444,
      version: "v0.14.0",
      logPath: "/Library/Logs/scro/gate.log",
    })
    assert.include(gatePlist, "<key>SCRO_GATE_DEPLOYMENT</key>")
    assert.include(gatePlist, "<string>laptop</string>")
    assert.include(gatePlist, "<key>SCRO_VERSION</key>")
    assert.include(gatePlist, "<string>v0.14.0</string>")
    assert.include(gatePlist, "<key>HOST</key>")
    assert.include(gatePlist, "<string>127.0.0.1</string>")
    assert.include(gatePlist, "<key>PORT</key>")
    assert.include(gatePlist, "<string>8444</string>")
    for (const plist of [proxyPlist, gatePlist]) {
      assert.match(plist, /<key>Umask<\/key>\s*<integer>63<\/integer>/)
    }
  })
})

describe("setupLaptop lifecycle", () => {
  it.effect("refuses non-root, confined sessions, macOS port 443/tailnet-ip, symlink TLS, and entry bundles without --gate-runtime", () =>
    Effect.gen(function* () {
      const bundle = makeBundle("binary")
      const entryBundle = makeBundle("entry")
      const tls = makeTlsFixtures()
      const baseUsers = { alice: { name: "alice", group: "alice", uid: 1000, gid: 1000, home: "/home/alice" } }

      const nonRoot = makeTestLaptopSystem({ platform: "linux", euid: 1000, users: baseUsers })
      const nonRootRes = yield* Effect.result(
        setupLaptop({
          user: "alice", bundle, vaultOrigin: "https://vault.example.com", uiOrigin: "https://gate.example.com",
          vaultTlsCert: tls.vaultCert, vaultTlsKey: tls.vaultKey, uiTlsCert: tls.uiCert, uiTlsKey: tls.uiKey,
          upgrade: false, remove: false, purgeData: false,
        }).pipe(Effect.provide(nonRoot.layer)),
      )
      assert.isTrue(Result.isFailure(nonRootRes))

      const confined = makeTestLaptopSystem({ platform: "linux", env: { SCRO_CONFINEMENT_ACTIVE: "1" }, users: baseUsers })
      const confinedRes = yield* Effect.result(
        setupLaptop({
          user: "alice", bundle, vaultOrigin: "https://vault.example.com", uiOrigin: "https://gate.example.com",
          vaultTlsCert: tls.vaultCert, vaultTlsKey: tls.vaultKey, uiTlsCert: tls.uiCert, uiTlsKey: tls.uiKey,
          upgrade: false, remove: false, purgeData: false,
        }).pipe(Effect.provide(confined.layer)),
      )
      assert.isTrue(Result.isFailure(confinedRes))

      const envStrippedConfined = makeTestLaptopSystem({ platform: "linux", env: {}, users: baseUsers })
      const envStrippedLayer = Layer.effect(
        LaptopSystem,
        Effect.map(LaptopSystem, (sys) => ({ ...sys, detectConfined: async () => true })),
      ).pipe(Layer.provide(envStrippedConfined.layer))
      const envStrippedRes = yield* Effect.result(
        setupLaptop({
          user: "alice", bundle, vaultOrigin: "https://vault.example.com", uiOrigin: "https://gate.example.com",
          vaultTlsCert: tls.vaultCert, vaultTlsKey: tls.vaultKey, uiTlsCert: tls.uiCert, uiTlsKey: tls.uiKey,
          upgrade: false, remove: false, purgeData: false,
        }).pipe(Effect.provide(envStrippedLayer)),
      )
      assert.isTrue(Result.isFailure(envStrippedRes))

      // macOS rejects port 443 and --tailnet-ip until launchd multi-socket activation is wired.
      const macSys = makeTestLaptopSystem({ platform: "darwin", users: baseUsers })
      const mac443 = yield* Effect.result(
        setupLaptop({
          user: "alice", bundle, vaultOrigin: "https://vault.example.com", uiOrigin: "https://gate.example.com",
          vaultPort: 443, vaultTlsCert: tls.vaultCert, vaultTlsKey: tls.vaultKey, uiTlsCert: tls.uiCert, uiTlsKey: tls.uiKey,
          upgrade: false, remove: false, purgeData: false,
        }).pipe(Effect.provide(macSys.layer)),
      )
      assert.isTrue(Result.isFailure(mac443))

      const macTailnet = yield* Effect.result(
        setupLaptop({
          user: "alice", bundle, vaultOrigin: "https://vault.example.com", uiOrigin: "https://gate.example.com",
          tailnetIp: "100.64.0.9", vaultTlsCert: tls.vaultCert, vaultTlsKey: tls.vaultKey, uiTlsCert: tls.uiCert, uiTlsKey: tls.uiKey,
          upgrade: false, remove: false, purgeData: false,
        }).pipe(Effect.provide(macSys.layer)),
      )
      assert.isTrue(Result.isFailure(macTailnet))

      // Entry bundle requires a root-owned Node 24+ runtime (auto-detected or via --gate-runtime).
      const linuxSys = makeTestLaptopSystem({
        platform: "linux",
        users: baseUsers,
        probeNodeRuntime: () => undefined,
      })
      const noRuntime = yield* Effect.result(
        setupLaptop({
          user: "alice", bundle: entryBundle, vaultOrigin: "https://vault.example.com", uiOrigin: "https://gate.example.com",
          vaultTlsCert: tls.vaultCert, vaultTlsKey: tls.vaultKey, uiTlsCert: tls.uiCert, uiTlsKey: tls.uiKey,
          upgrade: false, remove: false, purgeData: false,
        }).pipe(Effect.provide(linuxSys.layer)),
      )
      assert.isTrue(Result.isFailure(noRuntime))
      if (Result.isFailure(noRuntime)) assert.include(noRuntime.failure.message, "--gate-runtime")

      // Symlink TLS key rejected (O_NOFOLLOW).
      const linkKey = join(tls.dir, "vault-link.key")
      symlinkSync(tls.vaultKey, linkKey)
      const symRes = yield* Effect.result(
        setupLaptop({
          user: "alice", bundle, vaultOrigin: "https://vault.example.com", uiOrigin: "https://gate.example.com",
          vaultTlsCert: tls.vaultCert, vaultTlsKey: linkKey, uiTlsCert: tls.uiCert, uiTlsKey: tls.uiKey,
          upgrade: false, remove: false, purgeData: false,
        }).pipe(Effect.provide(linuxSys.layer)),
      )
      assert.isTrue(Result.isFailure(symRes))
    }),
  )

  it.effect("installs with tmpfiles, restarts on Linux --upgrade, preserves seam secret and ca_path, and keeps OS user without --purge-data", () =>
    Effect.gen(function* () {
      const bundleV1 = makeBundle("binary")
      const bundleV2 = makeBundle("binary")
      writeFileSync(join(bundleV2, "scro-proxy"), "proxy-binary-v2")
      const tls = makeTlsFixtures()
      const sys = makeTestLaptopSystem({
        platform: "linux",
        tmpfilesFail: false,
        users: { alice: { name: "alice", group: "alice", uid: 1000, gid: 1000, home: "/home/alice" } },
      })

      const installed = yield* setupLaptop({
        user: "alice",
        bundle: bundleV1,
        vaultOrigin: "https://vault.example.com:8443",
        uiOrigin: "https://gate.example.com:8444",
        caPath: "/etc/scro/public-ca.pem",
        vaultTlsCert: tls.vaultCert,
        vaultTlsKey: tls.vaultKey,
        uiTlsCert: tls.uiCert,
        uiTlsKey: tls.uiKey,
        upgrade: false,
        remove: false,
        purgeData: false,
      }).pipe(Effect.provide(sys.layer))

      assert.strictEqual(installed.action, "installed")
      assert.include(installed.warnings, laptopRootCustodyWarning)
      assert.isTrue(sys.paths.tmpfilesPath !== undefined && existsSync(sys.paths.tmpfilesPath))
      if (sys.paths.tmpfilesPath !== undefined) {
        assert.include(readFileSync(sys.paths.tmpfilesPath, "utf8"), `d ${sys.paths.runDir} 0700 scro scro -`)
      }
      assert.isTrue(sys.calls.some((c) => c[0] === "systemd-tmpfiles" && c[1] === "--create"))
      assert.isTrue(yield* Effect.promise(() => hasLaptopServicesInstalled(sys.paths)))

      const secretV1 = readFileSync(sys.paths.seamSecretPath, "utf8")
      const cfgV1 = yield* Effect.promise(() => readLaptopConfig(sys.paths.configPath))
      assert.isTrue(cfgV1 !== undefined && Result.isSuccess(Schema.decodeUnknownResult(LaptopConfigSchema)(cfgV1)))

      // Upgrade restarts both services and preserves seam secret + ca_path.
      sys.calls.length = 0
      const upgraded = yield* setupLaptop({
        bundle: bundleV2,
        upgrade: true,
        remove: false,
        purgeData: false,
      }).pipe(Effect.provide(sys.layer))
      assert.strictEqual(upgraded.action, "upgraded")
      assert.strictEqual(readFileSync(sys.paths.seamSecretPath, "utf8"), secretV1)
      assert.isTrue(sys.calls.some((c) => c[0] === "systemctl" && c[1] === "restart" && c[2] === "scro-gate.service"))
      assert.isTrue(sys.calls.some((c) => c[0] === "systemctl" && c[1] === "restart" && c[2] === "scro-proxy.service"))
      const launchV2 = yield* Effect.promise(() => readLaptopLaunchConfig(sys.paths.launchConfigPath))
      assert.strictEqual(launchV2?.ca_path, "/etc/scro/public-ca.pem")
      assert.isTrue(launchV2 !== undefined && Result.isSuccess(Schema.decodeUnknownResult(LaptopLaunchConfigSchema)(launchV2)))

      // --remove without --purge-data keeps OS user `scro` even when no forwarder exists!
      const rmKeepData = yield* setupLaptop({
        upgrade: false,
        remove: true,
        purgeData: false,
      }).pipe(Effect.provide(sys.layer))
      assert.strictEqual(rmKeepData.action, "removed")
      assert.isTrue(sys.users.has("scro"))
      assert.include(rmKeepData.lines.join("\n"), "vault and gate data directories are kept")
      assert.isTrue(sys.paths.tmpfilesPath === undefined || !existsSync(sys.paths.tmpfilesPath))
      assert.isTrue(existsSync(sys.paths.proxyDataDir))
      assert.isTrue(existsSync(sys.paths.gateDataDir))

      // --remove --purge-data when forwarder exists still keeps OS user.
      mkdirSync(sys.forwarderPaths.storeDir, { recursive: true })
      assert.isTrue(yield* Effect.promise(() => hasForwarderServicesInstalled(sys.forwarderPaths)))
      const rmWithFw = yield* setupLaptop({
        upgrade: false,
        remove: true,
        purgeData: true,
      }).pipe(Effect.provide(sys.layer))
      assert.isTrue(sys.users.has("scro"))
      assert.include(rmWithFw.lines.join("\n"), "token forwarder is still installed")
      assert.isFalse(existsSync(sys.paths.proxyDataDir))

      // --remove --purge-data without forwarder deletes OS user.
      rmSync(sys.forwarderPaths.storeDir, { recursive: true, force: true })
      yield* setupLaptop({
        upgrade: false,
        remove: true,
        purgeData: true,
      }).pipe(Effect.provide(sys.layer))
      assert.isFalse(sys.users.has("scro"))
    }),
  )

  it.effect("supports --magicdns mode with tailscale cert staging, cookie-free loopback UI, and /etc/hosts warning", () =>
    Effect.gen(function* () {
      const bundle = makeBundle("binary")
      const sys = makeTestLaptopSystem({
        platform: "linux",
        resolvesLoopback: false,
        users: { alice: { name: "alice", group: "alice", uid: 1000, gid: 1000, home: "/home/alice" } },
      })

      const installed = yield* setupLaptop({
        user: "alice",
        bundle,
        magicDns: true,
        vaultOrigin: "https://laptop.example-tailnet.ts.net:8443",
        tailnetIp: "100.64.0.42",
        upgrade: false,
        remove: false,
        purgeData: false,
      }).pipe(Effect.provide(sys.layer))

      assert.strictEqual(installed.action, "installed")
      assert.deepStrictEqual(sys.tailscaleCertHosts, ["laptop.example-tailnet.ts.net"])
      assert.strictEqual(sys.fileModes.get(sys.paths.vaultTlsKeyPath), 0o600)
      assert.isFalse(existsSync(sys.paths.uiTlsKeyPath))
      assert.isTrue(installed.warnings.some((w) => w.includes("/etc/hosts") && w.includes("scro-gate.localhost")))

      const cfg = yield* Effect.promise(() => readLaptopConfig(sys.paths.configPath))
      assert.strictEqual(cfg?.mode, "magicdns")
      assert.strictEqual(cfg?.ui_origin, "http://scro-gate.localhost:8444")
      const launch = yield* Effect.promise(() => readLaptopLaunchConfig(sys.paths.launchConfigPath))
      assert.strictEqual(launch?.mode, "magicdns")
      assert.strictEqual(launch?.ui_origin, "http://scro-gate.localhost:8444")

      const gateUnit = readFileSync(sys.paths.gateServicePath, "utf8")
      assert.include(gateUnit, "SCRO_GATE_COOKIE_FREE_SESSION=true")
      assert.notInclude(gateUnit, "SCRO_GATE_TLS_CERT")
      const gateUiSocket = readFileSync(sys.paths.gateUiSocketUnitPath ?? "", "utf8")
      assert.notInclude(gateUiSocket, "100.64.0.42")
    }),
  )

  it.effect("replaces full gate/ tree cleanly (dist, node_modules, package.json) on macOS entry bundle upgrade", () =>
    Effect.gen(function* () {
      const bundleV1 = makeBundle("entry", "old.js", { withNodeModules: true })
      const bundleV2 = makeBundle("entry", "new.js", { withNodeModules: true })
      const tls = makeTlsFixtures()
      const sys = makeTestLaptopSystem({
        platform: "darwin",
        tmutilFail: true,
        users: { alice: { name: "alice", group: "staff", uid: 501, gid: 20, home: join(tmpdir(), "scro-laptop-alice-home") } },
      })

      yield* setupLaptop({
        user: "alice",
        bundle: bundleV1,
        gateRuntime: "/usr/local/bin/node",
        vaultOrigin: "https://vault.example.com:8443",
        uiOrigin: "https://gate.example.com:8444",
        vaultTlsCert: tls.vaultCert,
        vaultTlsKey: tls.vaultKey,
        uiTlsCert: tls.uiCert,
        uiTlsKey: tls.uiKey,
        upgrade: false,
        remove: false,
        purgeData: false,
      }).pipe(Effect.provide(sys.layer))

      const oldAsset = join(sys.paths.installDir, "gate", "dist", "client", "old.js")
      const newAsset = join(sys.paths.installDir, "gate", "dist", "client", "new.js")
      const stagedSrvx = join(sys.paths.installDir, "gate", "node_modules", "srvx", "index.js")
      const stagedPkg = join(sys.paths.installDir, "gate", "package.json")
      assert.isTrue(existsSync(oldAsset))
      assert.isTrue(existsSync(stagedSrvx))
      assert.isTrue(existsSync(stagedPkg))
      assert.isTrue([...sys.fileModes.entries()].some(([p, m]) => p.endsWith("/client/old.js") && m === 0o644))

      // Default ca_path lives inside proxyDataDir, not baseDir.
      const launch = yield* Effect.promise(() => readLaptopLaunchConfig(sys.paths.launchConfigPath))
      assert.strictEqual(launch?.ca_path, join(sys.paths.proxyDataDir, "ca.pem"))

      yield* setupLaptop({
        bundle: bundleV2,
        gateRuntime: "/usr/local/bin/node",
        upgrade: true,
        remove: false,
        purgeData: false,
      }).pipe(Effect.provide(sys.layer))

      assert.isFalse(existsSync(oldAsset))
      assert.isTrue(existsSync(newAsset))
      assert.isTrue(existsSync(stagedSrvx))
      assert.isTrue([...sys.fileModes.entries()].some(([p, m]) => p.endsWith("/client/new.js") && m === 0o644))
    }),
  )

  it.effect("refuses state.json version downgrade before modifying any files or services", () =>
    Effect.gen(function* () {
      const legacyBundle = makeBundle("binary")
      const v5Bundle = makeBundle("binary", undefined, { manifestMaxStateVersion: 5 })
      const v6Bundle = makeBundle("binary", undefined, { manifestMaxStateVersion: 6 })
      const tls = makeTlsFixtures()
      const sys = makeTestLaptopSystem({
        platform: "linux",
        users: { alice: { name: "alice", group: "alice", uid: 1000, gid: 1000, home: "/home/alice" } },
      })
      mkdirSync(sys.paths.proxyDataDir, { recursive: true, mode: 0o700 })
      const statePath = join(sys.paths.proxyDataDir, "state.json")
      writeFileSync(statePath, JSON.stringify({ version: 6 }) + "\n")

      // 1. state.json v6 + legacy bundle (defaults to 5) -> refused before touching files/services.
      const resLegacy = yield* Effect.result(
        setupLaptop({
          user: "alice", bundle: legacyBundle, vaultOrigin: "https://vault.example.com:8443", uiOrigin: "https://gate.example.com:8444",
          vaultTlsCert: tls.vaultCert, vaultTlsKey: tls.vaultKey, uiTlsCert: tls.uiCert, uiTlsKey: tls.uiKey,
          upgrade: false, remove: false, purgeData: false,
        }).pipe(Effect.provide(sys.layer)),
      )
      assert.isTrue(Result.isFailure(resLegacy))
      if (Result.isFailure(resLegacy)) {
        assert.include(resLegacy.failure.message, "version 6")
        assert.include(resLegacy.failure.message, "up to version 5")
      }
      assert.isFalse(existsSync(sys.paths.proxyBinaryPath))
      assert.strictEqual(sys.calls.length, 0)

      // 2. state.json v6 + manifest max_state_version: 5 -> refused before touching files/services.
      const resV5 = yield* Effect.result(
        setupLaptop({
          user: "alice", bundle: v5Bundle, vaultOrigin: "https://vault.example.com:8443", uiOrigin: "https://gate.example.com:8444",
          vaultTlsCert: tls.vaultCert, vaultTlsKey: tls.vaultKey, uiTlsCert: tls.uiCert, uiTlsKey: tls.uiKey,
          upgrade: false, remove: false, purgeData: false,
        }).pipe(Effect.provide(sys.layer)),
      )
      assert.isTrue(Result.isFailure(resV5))
      assert.isFalse(existsSync(sys.paths.proxyBinaryPath))
      assert.strictEqual(sys.calls.length, 0)

      // 3. state.json v6 + manifest max_state_version: 6 -> allowed.
      const okV6 = yield* setupLaptop({
        user: "alice", bundle: v6Bundle, vaultOrigin: "https://vault.example.com:8443", uiOrigin: "https://gate.example.com:8444",
        vaultTlsCert: tls.vaultCert, vaultTlsKey: tls.vaultKey, uiTlsCert: tls.uiCert, uiTlsKey: tls.uiKey,
        upgrade: false, remove: false, purgeData: false,
      }).pipe(Effect.provide(sys.layer))
      assert.strictEqual(okV6.action, "installed")

      // 4. state.json v5 + manifest max_state_version: 5 -> allowed.
      writeFileSync(statePath, JSON.stringify({ version: 5 }) + "\n")
      const okV5 = yield* setupLaptop({
        bundle: v5Bundle, upgrade: true, remove: false, purgeData: false,
      }).pipe(Effect.provide(sys.layer))
      assert.strictEqual(okV5.action, "upgraded")
    }),
  )

  it.effect("stages TLS pairs atomically and renews MagicDNS certs on --upgrade / --renew-cert", () =>
    Effect.gen(function* () {
      const bundle = makeBundle("binary")
      const tls = makeTlsFixtures()
      const users = { alice: { name: "alice", group: "alice", uid: 1000, gid: 1000, home: "/home/alice" } }

      // Two-domain install followed by bad TLS upgrade leaves old pairs untouched.
      const sys = makeTestLaptopSystem({ platform: "linux", users })
      yield* setupLaptop({
        user: "alice", bundle, vaultOrigin: "https://vault.example.com:8443", uiOrigin: "https://gate.example.com:8444",
        vaultTlsCert: tls.vaultCert, vaultTlsKey: tls.vaultKey, uiTlsCert: tls.uiCert, uiTlsKey: tls.uiKey,
        upgrade: false, remove: false, purgeData: false,
      }).pipe(Effect.provide(sys.layer))

      const origVaultCert = readFileSync(sys.paths.vaultTlsCertPath, "utf8")
      const origVaultKey = readFileSync(sys.paths.vaultTlsKeyPath, "utf8")
      const origUiCert = readFileSync(sys.paths.uiTlsCertPath, "utf8")
      const origUiKey = readFileSync(sys.paths.uiTlsKeyPath, "utf8")

      // --renew-cert refused in two-domain mode.
      const renewTwoDomain = yield* Effect.result(
        setupLaptop({ bundle, renewCert: true, upgrade: true, remove: false, purgeData: false }).pipe(Effect.provide(sys.layer)),
      )
      assert.isTrue(Result.isFailure(renewTwoDomain))

      const badTlsDir = makeTempDir("scro-laptop-bad-tls-")
      const newVaultCert = join(badTlsDir, "new-vault.crt")
      const badVaultKey = join(badTlsDir, "bad-vault.key")
      const newUiCert = join(badTlsDir, "new-ui.crt")
      const missingUiKey = join(badTlsDir, "missing-ui.key")
      writeFileSync(newVaultCert, "-----BEGIN CERTIFICATE-----\nnew-vault\n-----END CERTIFICATE-----\n")
      writeFileSync(badVaultKey, "not-a-pem-key")
      writeFileSync(newUiCert, "-----BEGIN CERTIFICATE-----\nnew-ui\n-----END CERTIFICATE-----\n")

      const badVaultRes = yield* Effect.result(
        setupLaptop({
          bundle, vaultTlsCert: newVaultCert, vaultTlsKey: badVaultKey,
          upgrade: true, remove: false, purgeData: false,
        }).pipe(Effect.provide(sys.layer)),
      )
      assert.isTrue(Result.isFailure(badVaultRes))
      assert.strictEqual(readFileSync(sys.paths.vaultTlsCertPath, "utf8"), origVaultCert)
      assert.strictEqual(readFileSync(sys.paths.vaultTlsKeyPath, "utf8"), origVaultKey)

      const badUiRes = yield* Effect.result(
        setupLaptop({
          bundle, uiTlsCert: newUiCert, uiTlsKey: missingUiKey,
          upgrade: true, remove: false, purgeData: false,
        }).pipe(Effect.provide(sys.layer)),
      )
      assert.isTrue(Result.isFailure(badUiRes))
      assert.strictEqual(readFileSync(sys.paths.uiTlsCertPath, "utf8"), origUiCert)
      assert.strictEqual(readFileSync(sys.paths.uiTlsKeyPath, "utf8"), origUiKey)

      // MagicDNS install, --upgrade renewal, --renew-cert renewal, and failed renewal preservation.
      const magicSys = makeTestLaptopSystem({ platform: "linux", users })
      yield* setupLaptop({
        user: "alice", bundle, magicDns: true, vaultOrigin: "https://lap.example-tailnet.ts.net:8443",
        upgrade: false, remove: false, purgeData: false,
      }).pipe(Effect.provide(magicSys.layer))
      assert.strictEqual(magicSys.getIssueCertCount(), 1)
      const cert1 = readFileSync(magicSys.paths.vaultTlsCertPath, "utf8")
      const key1 = readFileSync(magicSys.paths.vaultTlsKeyPath, "utf8")

      yield* setupLaptop({
        bundle, upgrade: true, remove: false, purgeData: false,
      }).pipe(Effect.provide(magicSys.layer))
      assert.strictEqual(magicSys.getIssueCertCount(), 2)
      const cert2 = readFileSync(magicSys.paths.vaultTlsCertPath, "utf8")
      const key2 = readFileSync(magicSys.paths.vaultTlsKeyPath, "utf8")
      assert.notStrictEqual(cert2, cert1)
      assert.notStrictEqual(key2, key1)

      yield* setupLaptop({
        bundle, renewCert: true, upgrade: true, remove: false, purgeData: false,
      }).pipe(Effect.provide(magicSys.layer))
      assert.strictEqual(magicSys.getIssueCertCount(), 3)
      const cert3 = readFileSync(magicSys.paths.vaultTlsCertPath, "utf8")
      const key3 = readFileSync(magicSys.paths.vaultTlsKeyPath, "utf8")
      assert.notStrictEqual(cert3, cert2)

      // Failed Tailscale cert renewal preserves cert3/key3 untouched.
      const failingCertSys = makeTestLaptopSystem({
        platform: "linux",
        users,
        issueCertFail: "tailscale cert unavailable",
      })
      mkdirSync(join(failingCertSys.paths.tlsDir, "vault-v0"), { recursive: true, mode: 0o700 })
      mkdirSync(failingCertSys.paths.baseDir, { recursive: true, mode: 0o755 })
      writeFileSync(join(failingCertSys.paths.tlsDir, "vault-v0", "cert.pem"), cert3, { mode: 0o644 })
      writeFileSync(join(failingCertSys.paths.tlsDir, "vault-v0", "key.pem"), key3, { mode: 0o600 })
      symlinkSync("vault-v0", dirname(failingCertSys.paths.vaultTlsCertPath))
      writeFileSync(
        failingCertSys.paths.configPath,
        JSON.stringify({
          version: 1, mode: "magicdns", user: "alice",
          ui_origin: "http://scro-gate.localhost:8444", vault_origin: "https://lap.example-tailnet.ts.net:8443",
          proxy_port: 8080, vault_port: 8443, ui_port: 8444,
          proxy_binary_sha256: "a".repeat(64), gate_entry_sha256: "b".repeat(64), installed_at: "2026-12-31T12:00:00.000Z",
        }),
        { mode: 0o600 },
      )
      const renewFailRes = yield* Effect.result(
        setupLaptop({ bundle, renewCert: true, upgrade: true, remove: false, purgeData: false }).pipe(Effect.provide(failingCertSys.layer)),
      )
      assert.isTrue(Result.isFailure(renewFailRes))
      assert.strictEqual(readFileSync(failingCertSys.paths.vaultTlsCertPath, "utf8"), cert3)
      assert.strictEqual(readFileSync(failingCertSys.paths.vaultTlsKeyPath, "utf8"), key3)

      // Reject corrupt PEM certificate (fail closed, never skip checkPrivateKey).
      const corruptPair = validateTlsPairPem(
        "-----BEGIN CERTIFICATE-----\nnot-der\n-----END CERTIFICATE-----\n",
        origVaultKey,
        "vault",
      )
      assert.isDefined(corruptPair)
      assert.include(corruptPair ?? "", "invalid")

      // Real self-signed X.509 cert paired with a mismatched private key is refused before staging.
      const pairA = generateSelfSignedPair("vault-a.example.com")
      const pairB = generateSelfSignedPair("vault-b.example.com")
      const x509Dir = makeTempDir("scro-laptop-x509-")
      const certA = join(x509Dir, "certA.pem")
      const keyA = join(x509Dir, "keyA.pem")
      const keyB = join(x509Dir, "keyB.pem")
      writeFileSync(certA, pairA.certPem)
      writeFileSync(keyA, pairA.keyPem)
      writeFileSync(keyB, pairB.keyPem)
      const mismatchRes = yield* Effect.result(
        setupLaptop({
          bundle, vaultTlsCert: certA, vaultTlsKey: keyB,
          upgrade: true, remove: false, purgeData: false,
        }).pipe(Effect.provide(sys.layer)),
      )
      assert.isTrue(Result.isFailure(mismatchRes))
      if (Result.isFailure(mismatchRes)) {
        assert.include(mismatchRes.failure.message, "does not match certificate")
      }
      assert.strictEqual(readFileSync(sys.paths.vaultTlsCertPath, "utf8"), origVaultCert)
      assert.strictEqual(readFileSync(sys.paths.vaultTlsKeyPath, "utf8"), origVaultKey)

      // Direct real-filesystem test of single-reference symlink writeTlsPairAtomically:
      // concurrent reader sees (pairA, pairA) right up to the single atomic symlink rename,
      // then (pairB, pairB), and restoreTlsPairSymlink atomically flips back to pairA.
      const realTlsDir = makeTempDir("scro-real-tls-")
      const realCertPath = join(realTlsDir, "vault-current", "cert.pem")
      const realKeyPath = join(realTlsDir, "vault-current", "key.pem")
      const selfOwner: FileOwner = {
        uid: typeof process.getuid === "function" ? process.getuid() : 0,
        gid: typeof process.getgid === "function" ? process.getgid() : 0,
      }
      const noopVerify = async () => {}
      yield* Effect.promise(() =>
        writeTlsPairAtomically({
          certPath: realCertPath,
          keyPath: realKeyPath,
          certPem: pairA.certPem,
          keyPem: pairA.keyPem,
          owner: selfOwner,
          verifyDir: noopVerify,
        }),
      )
      assert.isTrue(lstatSync(dirname(realCertPath)).isSymbolicLink())
      assert.strictEqual(readFileSync(realCertPath, "utf8"), pairA.certPem)
      assert.strictEqual(readFileSync(realKeyPath, "utf8"), pairA.keyPem)

      let sawBeforeFlip = false
      let renameCalls = 0
      const activatedB = yield* Effect.promise(() =>
        writeTlsPairAtomically({
          certPath: realCertPath,
          keyPath: realKeyPath,
          certPem: pairB.certPem,
          keyPem: pairB.keyPem,
          owner: selfOwner,
          keepPrevious: true,
          verifyDir: noopVerify,
          onBeforeActivate: async () => {
            // Even after pairB files are staged and fsynced, the live symlink still points at pairA!
            assert.strictEqual(readFileSync(realCertPath, "utf8"), pairA.certPem)
            assert.strictEqual(readFileSync(realKeyPath, "utf8"), pairA.keyPem)
            sawBeforeFlip = true
          },
          renameFn: async (oldPath, newPath) => {
            renameCalls += 1
            await rename(oldPath, newPath)
          },
        }),
      )
      assert.isTrue(sawBeforeFlip)
      assert.strictEqual(renameCalls, 1) // Exactly ONE atomic symlink rename!
      assert.strictEqual(readFileSync(realCertPath, "utf8"), pairB.certPem)
      assert.strictEqual(readFileSync(realKeyPath, "utf8"), pairB.keyPem)

      // Atomic rollback flips symlink back to pairA and deletes staged pairB directory.
      yield* Effect.promise(() => restoreTlsPairSymlink(activatedB))
      assert.strictEqual(readFileSync(realCertPath, "utf8"), pairA.certPem)
      assert.strictEqual(readFileSync(realKeyPath, "utf8"), pairA.keyPem)
      assert.isFalse(existsSync(activatedB.stagedDir))

      // Failed symlink rename leaves pairA untouched and cleans up staged dir.
      const realRollbackErr = yield* Effect.result(
        Effect.tryPromise(() =>
          writeTlsPairAtomically({
            certPath: realCertPath,
            keyPath: realKeyPath,
            certPem: pairB.certPem,
            keyPem: pairB.keyPem,
            owner: selfOwner,
            verifyDir: noopVerify,
            renameFn: async () => {
              throw new Error("simulated symlink rename EIO")
            },
          }),
        ),
      )
      assert.isTrue(Result.isFailure(realRollbackErr))
      assert.strictEqual(readFileSync(realCertPath, "utf8"), pairA.certPem)
      assert.strictEqual(readFileSync(realKeyPath, "utf8"), pairA.keyPem)

      // Simulated TLS symlink rename failure leaves existing pair completely intact and rolls back upgrade.
      const renameFailSys = makeTestLaptopSystem({
        platform: "linux",
        users,
        failSecondTlsRename: true,
      })
      mkdirSync(join(renameFailSys.paths.tlsDir, "vault-v0"), { recursive: true, mode: 0o700 })
      mkdirSync(join(renameFailSys.paths.tlsDir, "ui-v0"), { recursive: true, mode: 0o700 })
      mkdirSync(renameFailSys.paths.baseDir, { recursive: true, mode: 0o755 })
      writeFileSync(join(renameFailSys.paths.tlsDir, "vault-v0", "cert.pem"), origVaultCert, { mode: 0o644 })
      writeFileSync(join(renameFailSys.paths.tlsDir, "vault-v0", "key.pem"), origVaultKey, { mode: 0o600 })
      symlinkSync("vault-v0", dirname(renameFailSys.paths.vaultTlsCertPath))
      writeFileSync(join(renameFailSys.paths.tlsDir, "ui-v0", "cert.pem"), origUiCert, { mode: 0o644 })
      writeFileSync(join(renameFailSys.paths.tlsDir, "ui-v0", "key.pem"), origUiKey, { mode: 0o600 })
      symlinkSync("ui-v0", dirname(renameFailSys.paths.uiTlsCertPath))
      writeFileSync(
        renameFailSys.paths.configPath,
        JSON.stringify({
          version: 1, mode: "two-domain", user: "alice",
          ui_origin: "https://gate.example.com:8444", vault_origin: "https://vault.example.com:8443",
          proxy_port: 8080, vault_port: 8443, ui_port: 8444,
          proxy_binary_sha256: "a".repeat(64), gate_entry_sha256: "b".repeat(64), installed_at: "2026-12-31T12:00:00.000Z",
        }),
        { mode: 0o600 },
      )
      const renameFailRes = yield* Effect.result(
        setupLaptop({
          bundle, vaultTlsCert: certA, vaultTlsKey: keyA,
          upgrade: true, remove: false, purgeData: false,
        }).pipe(Effect.provide(renameFailSys.layer)),
      )
      assert.isTrue(Result.isFailure(renameFailRes))
      assert.strictEqual(readFileSync(renameFailSys.paths.vaultTlsCertPath, "utf8"), origVaultCert)
      assert.strictEqual(readFileSync(renameFailSys.paths.vaultTlsKeyPath, "utf8"), origVaultKey)
    }),
  )

  for (const platform of ["linux", "darwin"] as const) {
    it.effect(`fails closed on exit-78 readiness failure and rolls back --upgrade on ${platform}`, () =>
      Effect.gen(function* () {
        const bundleV1 = makeBundle("entry", "good.js", { withNodeModules: true })
        const bundleV2 = makeBundle("entry", "broken.js", { withNodeModules: true })
        writeFileSync(join(bundleV2, "scro-proxy"), "proxy-binary-v2-broken")
        const tls = makeTlsFixtures()
        const users = { alice: { name: "alice", group: "alice", uid: 1000, gid: 1000, home: "/home/alice" } }

        // 1. Fresh install with exit-78 writes NO laptop.json or laptop-launch.json.
        const freshSys = makeTestLaptopSystem({
          platform,
          users,
          readinessResult: {
            ok: false,
            reason: platform === "linux" ? "scro-gate.service entered state failed (exit status 78)" : "system/dev.scro.gate exited with code 78",
            logs: "EX_CONFIG: bad gate entry",
          },
        })
        const freshRes = yield* Effect.result(
          setupLaptop({
            user: "alice", bundle: bundleV1, gateRuntime: "/usr/local/bin/node",
            vaultOrigin: "https://vault.example.com:8443", uiOrigin: "https://gate.example.com:8444",
            vaultTlsCert: tls.vaultCert, vaultTlsKey: tls.vaultKey, uiTlsCert: tls.uiCert, uiTlsKey: tls.uiKey,
            upgrade: false, remove: false, purgeData: false,
          }).pipe(Effect.provide(freshSys.layer)),
        )
        assert.isTrue(Result.isFailure(freshRes))
        if (Result.isFailure(freshRes)) {
          assert.include(freshRes.failure.message, "78")
          assert.include(freshRes.failure.message, "EX_CONFIG")
        }
        assert.isFalse(existsSync(freshSys.paths.configPath))
        assert.isFalse(existsSync(freshSys.paths.launchConfigPath))
        assert.isFalse(existsSync(freshSys.paths.proxyServicePath))
        assert.isFalse(existsSync(freshSys.paths.gateServicePath))
        if (platform === "linux") {
          assert.isTrue(freshSys.calls.some((c) => c[0] === "systemctl" && c[1] === "disable"))
        }

        // 2. Upgrade with exit-78 rolls back non-UTF-8 binaries, gate/ tree, and preserves laptop.json!
        const nonUtf8ProxyV1 = Buffer.from([0x7f, 0x45, 0x4c, 0x46, 0xff, 0xfe, 0x00, 0x80, 0x01])
        const nonUtf8GateV1 = Buffer.from([0x7f, 0x45, 0x4c, 0x46, 0xaa, 0xbb, 0x00, 0x99, 0x02])
        writeFileSync(join(bundleV1, "scro-proxy"), nonUtf8ProxyV1)
        const binBundleV1 = makeBundle("binary")
        writeFileSync(join(binBundleV1, "scro-proxy"), nonUtf8ProxyV1)
        writeFileSync(join(binBundleV1, "scro-gate"), nonUtf8GateV1)

        let failNext = false
        const upgSys = makeTestLaptopSystem({
          platform,
          users,
          readinessResult: () =>
            failNext
              ? { ok: false, reason: "service exited with code 78", logs: "failed cold start" }
              : { ok: true },
        })
        yield* setupLaptop({
          user: "alice", bundle: bundleV1, gateRuntime: "/usr/local/bin/node",
          vaultOrigin: "https://vault.example.com:8443", uiOrigin: "https://gate.example.com:8444",
          vaultTlsCert: tls.vaultCert, vaultTlsKey: tls.vaultKey, uiTlsCert: tls.uiCert, uiTlsKey: tls.uiKey,
          upgrade: false, remove: false, purgeData: false,
        }).pipe(Effect.provide(upgSys.layer))

        const configBefore = readFileSync(upgSys.paths.configPath, "utf8")
        const launchBefore = readFileSync(upgSys.paths.launchConfigPath, "utf8")
        const proxyBeforeBytes = readFileSync(upgSys.paths.proxyBinaryPath)
        assert.isTrue(proxyBeforeBytes.equals(nonUtf8ProxyV1))

        failNext = true
        upgSys.calls.length = 0
        const upgRes = yield* Effect.result(
          setupLaptop({
            bundle: bundleV2, gateRuntime: "/usr/local/bin/node",
            upgrade: true, remove: false, purgeData: false,
          }).pipe(Effect.provide(upgSys.layer)),
        )
        assert.isTrue(Result.isFailure(upgRes))
        if (Result.isFailure(upgRes)) {
          assert.include(upgRes.failure.message, "78")
        }
        // Previous non-UTF-8 binary restored byte-for-byte, gate/ tree restored, laptop.json preserved!
        assert.isTrue(readFileSync(upgSys.paths.proxyBinaryPath).equals(nonUtf8ProxyV1))
        assert.isTrue(existsSync(join(upgSys.paths.installDir, "gate", "dist", "client", "good.js")))
        assert.isFalse(existsSync(join(upgSys.paths.installDir, "gate", "dist", "client", "broken.js")))
        assert.strictEqual(readFileSync(upgSys.paths.configPath, "utf8"), configBefore)
        assert.strictEqual(readFileSync(upgSys.paths.launchConfigPath, "utf8"), launchBefore)
        if (platform === "linux") {
          const stopIdx = upgSys.calls.findIndex((c) => c[0] === "systemctl" && c[1] === "stop" && c.includes("scro-proxy-proxy.socket"))
          assert.isAbove(stopIdx, -1)
          const reloadAfterStop = upgSys.calls.slice(stopIdx + 1).findIndex((c) => c[0] === "systemctl" && c[1] === "daemon-reload")
          assert.isAbove(reloadAfterStop, -1)
          assert.isTrue(upgSys.calls.some((c) => c[0] === "systemctl" && c[1] === "restart" && c[2] === "scro-gate.service"))
          assert.isTrue(upgSys.calls.some((c) => c[0] === "systemctl" && c[1] === "restart" && c[2] === "scro-proxy.service"))
        } else {
          assert.isTrue(upgSys.calls.some((c) => c[0] === "launchctl" && c[1] === "bootstrap"))
        }

        // 3. Binary -> entry upgrade rollback removes newly created installDir/gate and restores scro-gate binary!
        let failBinToEntry = false
        const b2eSys = makeTestLaptopSystem({
          platform,
          users,
          readinessResult: () =>
            failBinToEntry ? { ok: false, reason: "exit 78" } : { ok: true },
        })
        yield* setupLaptop({
          user: "alice", bundle: binBundleV1,
          vaultOrigin: "https://vault.example.com:8443", uiOrigin: "https://gate.example.com:8444",
          vaultTlsCert: tls.vaultCert, vaultTlsKey: tls.vaultKey, uiTlsCert: tls.uiCert, uiTlsKey: tls.uiKey,
          upgrade: false, remove: false, purgeData: false,
        }).pipe(Effect.provide(b2eSys.layer))
        failBinToEntry = true
        const b2eRes = yield* Effect.result(
          setupLaptop({
            bundle: bundleV2, gateRuntime: "/usr/local/bin/node",
            upgrade: true, remove: false, purgeData: false,
          }).pipe(Effect.provide(b2eSys.layer)),
        )
        assert.isTrue(Result.isFailure(b2eRes))
        assert.isFalse(existsSync(join(b2eSys.paths.installDir, "gate")))
        assert.isTrue(readFileSync(b2eSys.paths.gateBinaryPath).equals(nonUtf8GateV1))
      }),
    )
  }

  it("parses systemd auto-restart exit codes, launchctl print, and polls readiness fail-fast", async () => {
    assert.deepStrictEqual(
      parseSystemdShowExit("ActiveState=activating\nSubState=auto-restart\nExecMainStatus=78\n"),
      { activeState: "activating", subState: "auto-restart", execMainStatus: 78 },
    )
    assert.deepStrictEqual(
      parseLaunchctlPrint("state = waiting\nlast exit code = 78\n"),
      { state: "waiting", lastExitCode: 78 },
    )

    const paths = testLaptopPaths(makeTempDir("scro-ready-"), "linux")
    const autoRestartRes = await checkServicesReadyReal(
      "linux",
      paths,
      (argv) => {
        if (argv[0] === "systemctl") {
          return Effect.succeed({ code: 0, stdout: "ActiveState=activating\nSubState=auto-restart\nExecMainStatus=78\n", stderr: "" })
        }
        return Effect.succeed({ code: 0, stdout: "EX_CONFIG", stderr: "" })
      },
      {
        mode: "magicdns",
        proxyPort: 1,
        uiPort: 2,
        uiHost: "scro-gate.localhost",
        gateSeamSocketPath: join(paths.runDir, "missing.sock"),
        seamSecret: "secret",
        timeoutMs: 2_000,
      },
    )
    assert.isFalse(autoRestartRes.ok)
    if (!autoRestartRes.ok) {
      assert.include(autoRestartRes.reason, "auto-restart")
      assert.include(autoRestartRes.reason, "78")
    }

    // Non-zero `systemctl show` must continue outer poll instead of skipping to TCP check.
    let showCalls = 0
    const nonZeroRes = await checkServicesReadyReal(
      "linux",
      paths,
      (argv) => {
        if (argv[0] === "systemctl") {
          showCalls += 1
          return Effect.succeed({ code: 1, stdout: "", stderr: "unavailable" })
        }
        return Effect.succeed({ code: 0, stdout: "", stderr: "" })
      },
      {
        mode: "magicdns",
        proxyPort: 1,
        uiPort: 2,
        uiHost: "scro-gate.localhost",
        gateSeamSocketPath: join(paths.runDir, "missing.sock"),
        seamSecret: "secret",
        timeoutMs: 300,
      },
    )
    assert.isFalse(nonZeroRes.ok)
    assert.isAtLeast(showCalls, 1)
    if (!nonZeroRes.ok) {
      assert.include(nonZeroRes.reason, "systemctl show")
    }
  })

  it.effect("refuses user-owned release-manifest.json before reading it", () =>
    Effect.gen(function* () {
      const bundle = makeBundle("binary", undefined, { manifestMaxStateVersion: 6 })
      const tls = makeTlsFixtures()
      const sys = makeTestLaptopSystem({
        platform: "linux",
        users: { alice: { name: "alice", group: "alice", uid: 1000, gid: 1000, home: "/home/alice" } },
        sourceCheckErr: (p) => (p.endsWith("release-manifest.json") ? "owned by uid 1000" : undefined),
      })
      const res = yield* Effect.result(
        setupLaptop({
          user: "alice", bundle, vaultOrigin: "https://vault.example.com:8443", uiOrigin: "https://gate.example.com:8444",
          vaultTlsCert: tls.vaultCert, vaultTlsKey: tls.vaultKey, uiTlsCert: tls.uiCert, uiTlsKey: tls.uiKey,
          upgrade: false, remove: false, purgeData: false,
        }).pipe(Effect.provide(sys.layer)),
      )
      assert.isTrue(Result.isFailure(res))
      if (Result.isFailure(res)) {
        assert.include(res.failure.message, "release-manifest.json")
        assert.include(res.failure.message, "owned by uid 1000")
      }
    }),
  )

  it.effect("recovers previous gate/ tree on injected activation rename EIO and reports rollback restart failures", () =>
    Effect.gen(function* () {
      const bundleV1 = makeBundle("entry", "v1-good.js", { withNodeModules: true })
      const bundleV2 = makeBundle("entry", "v2-fail.js", { withNodeModules: true })
      const tls = makeTlsFixtures()
      const users = { alice: { name: "alice", group: "alice", uid: 1000, gid: 1000, home: "/home/alice" } }

      let failGateActivate = false
      let failRollbackRestart = false
      const sys = makeTestLaptopSystem({
        platform: "linux",
        users,
        renamePath: async (oldPath, newPath) => {
          if (failGateActivate && newPath.endsWith("/gate") && oldPath.includes(".gate.new.")) {
            throw Object.assign(new Error("EIO during gate tree activation"), { code: "EIO" })
          }
          await rename(oldPath, newPath)
        },
        onRun: (argv) => {
          if (failRollbackRestart && argv[0] === "systemctl" && argv[1] === "restart" && argv[2] === "scro-proxy.service") {
            return { code: 1, stdout: "", stderr: "proxy restart failed" }
          }
          return undefined
        },
      })

      yield* setupLaptop({
        user: "alice", bundle: bundleV1, gateRuntime: "/usr/local/bin/node",
        vaultOrigin: "https://vault.example.com:8443", uiOrigin: "https://gate.example.com:8444",
        vaultTlsCert: tls.vaultCert, vaultTlsKey: tls.vaultKey, uiTlsCert: tls.uiCert, uiTlsKey: tls.uiKey,
        upgrade: false, remove: false, purgeData: false,
      }).pipe(Effect.provide(sys.layer))

      // 1. Injected EIO during rename(nextGateDir, liveDir) leaves previous v1 gate/ intact and restored once.
      failGateActivate = true
      const eioRes = yield* Effect.result(
        setupLaptop({ bundle: bundleV2, upgrade: true, remove: false, purgeData: false }).pipe(Effect.provide(sys.layer)),
      )
      assert.isTrue(Result.isFailure(eioRes))
      if (Result.isFailure(eioRes)) {
        assert.include(eioRes.failure.message, "EIO during gate tree activation")
      }
      assert.isTrue(existsSync(join(sys.paths.installDir, "gate", "dist", "client", "v1-good.js")))
      assert.isFalse(existsSync(join(sys.paths.installDir, "gate", "dist", "client", "v2-fail.js")))

      // 2. Rollback restart failure is surfaced instead of swallowed.
      failRollbackRestart = true
      const restartFailRes = yield* Effect.result(
        setupLaptop({ bundle: bundleV2, upgrade: true, remove: false, purgeData: false }).pipe(Effect.provide(sys.layer)),
      )
      assert.isTrue(Result.isFailure(restartFailRes))
      if (Result.isFailure(restartFailRes)) {
        assert.include(restartFailRes.failure.message, "rollback also encountered errors")
        assert.include(restartFailRes.failure.message, "proxy restart failed")
      }
      assert.isTrue(existsSync(join(sys.paths.installDir, "gate", "dist", "client", "v1-good.js")))

      // 3. Direct GateTreeSwap unit check for idempotent single-owner rollback.
      const swapDir = makeTempDir("scro-swap-unit-")
      const swap = new GateTreeSwap(swapDir, "t1")
      mkdirSync(join(swap.liveDir, "dist"), { recursive: true })
      writeFileSync(join(swap.liveDir, "dist", "keep.txt"), "keep")
      swap.markStaged()
      mkdirSync(swap.nextDir, { recursive: true })
      writeFileSync(join(swap.nextDir, "bad.txt"), "bad")
      yield* Effect.promise(() => swap.backupExisting(true, rename))
      assert.strictEqual(swap.state, "backed_up")
      yield* Effect.promise(() => swap.rollback(rename))
      assert.strictEqual(swap.state, "rolled_back")
      yield* Effect.promise(() => swap.rollback(rename)) // second call is a safe no-op
      assert.strictEqual(readFileSync(join(swap.liveDir, "dist", "keep.txt"), "utf8"), "keep")
      assert.isFalse(existsSync(swap.nextDir))
      assert.isFalse(existsSync(swap.prevDir))
    }),
  )

  it.effect("re-checks state.json while scro-proxy is stopped on --upgrade so mid-flight schema bump never activates older binary", () =>
    Effect.gen(function* () {
      const bundleV5 = makeBundle("binary", undefined, { manifestMaxStateVersion: 5 })
      const bundleV5Upgrade = makeBundle("binary", undefined, { manifestMaxStateVersion: 5 })
      writeFileSync(join(bundleV5Upgrade, "scro-proxy"), "proxy-binary-downgrade-should-never-install")
      const tls = makeTlsFixtures()
      const users = { alice: { name: "alice", group: "alice", uid: 1000, gid: 1000, home: "/home/alice" } }

      let bumpStateOnProxyStop = false
      let statePath = ""
      const sys = makeTestLaptopSystem({
        platform: "linux",
        users,
        onRun: (argv) => {
          if (
            bumpStateOnProxyStop &&
            argv[0] === "systemctl" &&
            argv[1] === "stop" &&
            argv.includes("scro-proxy.service") &&
            argv.includes("scro-proxy-proxy.socket") &&
            argv.includes("scro-proxy-vault.socket") &&
            argv.includes("scro-proxy-fetch.socket")
          ) {
            // Simulate running scro-proxy flushing state.json v6 right before stopping.
            writeFileSync(statePath, JSON.stringify({ version: 6 }) + "\n")
            bumpStateOnProxyStop = false
          }
          return undefined
        },
      })
      statePath = join(sys.paths.proxyDataDir, "state.json")

      yield* setupLaptop({
        user: "alice", bundle: bundleV5,
        vaultOrigin: "https://vault.example.com:8443", uiOrigin: "https://gate.example.com:8444",
        vaultTlsCert: tls.vaultCert, vaultTlsKey: tls.vaultKey, uiTlsCert: tls.uiCert, uiTlsKey: tls.uiKey,
        upgrade: false, remove: false, purgeData: false,
      }).pipe(Effect.provide(sys.layer))

      writeFileSync(statePath, JSON.stringify({ version: 5 }) + "\n")
      const originalProxyBytes = readFileSync(sys.paths.proxyBinaryPath, "utf8")
      bumpStateOnProxyStop = true
      sys.calls.length = 0

      const raceRes = yield* Effect.result(
        setupLaptop({
          bundle: bundleV5Upgrade,
          upgrade: true, remove: false, purgeData: false,
        }).pipe(Effect.provide(sys.layer)),
      )
      assert.isTrue(Result.isFailure(raceRes))
      if (Result.isFailure(raceRes)) {
        assert.include(raceRes.failure.message, "version 6")
        assert.include(raceRes.failure.message, "up to version 5")
      }
      // Incompatible binary was NEVER written, proxy sockets + service were stopped before re-check,
      // and previous scro-proxy was restarted cleanly.
      assert.strictEqual(readFileSync(sys.paths.proxyBinaryPath, "utf8"), originalProxyBytes)
      assert.isTrue(
        sys.calls.some(
          (c) =>
            c[0] === "systemctl" &&
            c[1] === "stop" &&
            c.includes("scro-proxy.service") &&
            c.includes("scro-proxy-proxy.socket") &&
            c.includes("scro-proxy-vault.socket") &&
            c.includes("scro-proxy-fetch.socket"),
        ),
      )
      assert.isTrue(sys.calls.some((c) => c[0] === "systemctl" && c[1] === "restart" && c[2] === "scro-proxy.service"))
    }),
  )

  it.effect("auto-detects root-owned Node 24+ when --gate-runtime is omitted and refuses user-owned or Node < 24 runtimes", () =>
    Effect.gen(function* () {
      const bundle = makeBundle("entry", "app.js", { withNodeModules: true })
      const tls = makeTlsFixtures()
      const users = { alice: { name: "alice", group: "alice", uid: 1000, gid: 1000, home: "/home/alice" } }

      // 1. Auto-detects safe /usr/bin/node when /usr/local/bin/node is owned by a non-root user (even != targetUser)
      // and /opt/homebrew/bin/node is Node 22.
      const probedPaths: Array<string> = []
      const autoSys = makeTestLaptopSystem({
        platform: "linux",
        users,
        rootPathCheckErr: (p) => (p === "/usr/local/bin/node" ? "owned by uid 502, not root (uid 0)" : undefined),
        probeNodeRuntime: (p) => {
          probedPaths.push(p)
          if (p === "/opt/homebrew/bin/node") return { major: 22, version: "v22.12.0" }
          if (p === "/usr/bin/node") return { major: 24, version: "v24.1.0" }
          return undefined
        },
      })
      const installed = yield* setupLaptop({
        user: "alice", bundle,
        vaultOrigin: "https://vault.example.com:8443", uiOrigin: "https://gate.example.com:8444",
        vaultTlsCert: tls.vaultCert, vaultTlsKey: tls.vaultKey, uiTlsCert: tls.uiCert, uiTlsKey: tls.uiKey,
        upgrade: false, remove: false, purgeData: false,
      }).pipe(Effect.provide(autoSys.layer))
      assert.strictEqual(installed.action, "installed")
      // Non-root /usr/local/bin/node was NEVER executed!
      assert.notInclude(probedPaths, "/usr/local/bin/node")
      const cfg = yield* Effect.promise(() => readLaptopConfig(autoSys.paths.configPath))
      assert.strictEqual(cfg?.gate_runtime, "/usr/bin/node")

      // 2. Explicit --gate-runtime owned by another non-root user (uid 502) is refused before probing.
      const nonRootExplicitSys = makeTestLaptopSystem({
        platform: "darwin",
        users,
        rootPathCheckErr: (p) => (p === "/opt/homebrew/bin/node" ? "owned by uid 502, not root (uid 0)" : undefined),
        probeNodeRuntime: () => {
          throw new Error("must never execute non-root --gate-runtime")
        },
      })
      const nonRootExplicitRes = yield* Effect.result(
        setupLaptop({
          user: "alice", bundle, gateRuntime: "/opt/homebrew/bin/node",
          vaultOrigin: "https://vault.example.com:8443", uiOrigin: "https://gate.example.com:8444",
          vaultTlsCert: tls.vaultCert, vaultTlsKey: tls.vaultKey, uiTlsCert: tls.uiCert, uiTlsKey: tls.uiKey,
          upgrade: false, remove: false, purgeData: false,
        }).pipe(Effect.provide(nonRootExplicitSys.layer)),
      )
      assert.isTrue(Result.isFailure(nonRootExplicitRes))
      if (Result.isFailure(nonRootExplicitRes)) {
        assert.include(nonRootExplicitRes.failure.message, "not root")
      }

      // 3. Explicit --gate-runtime that does not report a Node version is refused.
      const nonNodeSys = makeTestLaptopSystem({
        platform: "linux",
        users,
        probeNodeRuntime: () => undefined,
      })
      const nonNodeRes = yield* Effect.result(
        setupLaptop({
          user: "alice", bundle, gateRuntime: "/usr/bin/not-node",
          vaultOrigin: "https://vault.example.com:8443", uiOrigin: "https://gate.example.com:8444",
          vaultTlsCert: tls.vaultCert, vaultTlsKey: tls.vaultKey, uiTlsCert: tls.uiCert, uiTlsKey: tls.uiKey,
          upgrade: false, remove: false, purgeData: false,
        }).pipe(Effect.provide(nonNodeSys.layer)),
      )
      assert.isTrue(Result.isFailure(nonNodeRes))
      if (Result.isFailure(nonNodeRes)) {
        assert.include(nonNodeRes.failure.message, "did not report a Node 24+ version")
      }

      // 4. When no root-owned Node 24+ exists, fails with actionable staging instructions (macOS and Linux).
      for (const plat of ["darwin", "linux"] as const) {
        const noNodeSys = makeTestLaptopSystem({
          platform: plat,
          users,
          sourceCheckErr: (p) => (p.endsWith("/node") ? "owned by uid 1000" : undefined),
          probeNodeRuntime: () => {
            throw new Error("must never execute untrusted candidate")
          },
        })
        const noNodeRes = yield* Effect.result(
          setupLaptop({
            user: "alice", bundle,
            vaultOrigin: "https://vault.example.com:8443", uiOrigin: "https://gate.example.com:8444",
            vaultTlsCert: tls.vaultCert, vaultTlsKey: tls.vaultKey, uiTlsCert: tls.uiCert, uiTlsKey: tls.uiKey,
            upgrade: false, remove: false, purgeData: false,
          }).pipe(Effect.provide(noNodeSys.layer)),
        )
        assert.isTrue(Result.isFailure(noNodeRes))
        if (Result.isFailure(noNodeRes)) {
          const grp = plat === "darwin" ? "wheel" : "root"
          assert.include(noNodeRes.failure.message, "--gate-runtime")
          assert.include(
            noNodeRes.failure.message,
            `sudo install -d -o root -g ${grp} -m 0755 /usr/local/lib/scro-runtime && sudo install -o root -g ${grp} -m 0755 "$(which node)" /usr/local/lib/scro-runtime/node`,
          )
        }
      }

      // Verify `install -d` creates a missing parent directory before `install` copies a runtime binary.
      const runtimeStageRoot = makeTempDir("scro-runtime-stage-")
      const fakeNodeSrc = join(runtimeStageRoot, "src-node")
      writeFileSync(fakeNodeSrc, "#!/bin/sh\necho v24.0.0\n", { mode: 0o755 })
      const missingParent = join(runtimeStageRoot, "usr-local-lib", "scro-runtime")
      const stagedNodeDest = join(missingParent, "node")
      assert.isFalse(existsSync(missingParent))
      assert.throws(() => execFileSync("install", ["-m", "0755", fakeNodeSrc, stagedNodeDest], { stdio: "pipe" }))
      execFileSync("install", ["-d", "-m", "0755", missingParent], { stdio: "pipe" })
      execFileSync("install", ["-m", "0755", fakeNodeSrc, stagedNodeDest], { stdio: "pipe" })
      assert.strictEqual(readFileSync(stagedNodeDest, "utf8"), "#!/bin/sh\necho v24.0.0\n")
      assert.strictEqual(lstatSync(stagedNodeDest).mode & 0o777, 0o755)

      // 3. Explicit --gate-runtime pointing to Node 22 is refused.
      const oldNodeSys = makeTestLaptopSystem({
        platform: "linux",
        users,
        probeNodeRuntime: () => ({ major: 22, version: "v22.5.0" }),
      })
      const oldNodeRes = yield* Effect.result(
        setupLaptop({
          user: "alice", bundle, gateRuntime: "/usr/bin/node",
          vaultOrigin: "https://vault.example.com:8443", uiOrigin: "https://gate.example.com:8444",
          vaultTlsCert: tls.vaultCert, vaultTlsKey: tls.vaultKey, uiTlsCert: tls.uiCert, uiTlsKey: tls.uiKey,
          upgrade: false, remove: false, purgeData: false,
        }).pipe(Effect.provide(oldNodeSys.layer)),
      )
      assert.isTrue(Result.isFailure(oldNodeRes))
      if (Result.isFailure(oldNodeRes)) {
        assert.include(oldNodeRes.failure.message, "v22.5.0")
        assert.include(oldNodeRes.failure.message, "Node 24+")
      }
    }),
  )

  it.effect("migrates legacy <baseDir>/ca.pem and flat tls/*.{crt,key} on --upgrade while preserving custom ca_path", () =>
    Effect.gen(function* () {
      const bundle = makeBundle("binary")
      const tls = makeTlsFixtures()
      const users = { alice: { name: "alice", group: "alice", uid: 1000, gid: 1000, home: "/home/alice" } }

      const sys = makeTestLaptopSystem({ platform: "linux", users })
      mkdirSync(sys.paths.baseDir, { recursive: true, mode: 0o755 })
      mkdirSync(sys.paths.tlsDir, { recursive: true, mode: 0o700 })
      // Seed legacy install layout: flat tls/vault.{crt,key}, tls/ui.{crt,key}, and ca_path = <baseDir>/ca.pem.
      writeFileSync(join(sys.paths.tlsDir, "vault.crt"), readFileSync(tls.vaultCert, "utf8"), { mode: 0o644 })
      writeFileSync(join(sys.paths.tlsDir, "vault.key"), readFileSync(tls.vaultKey, "utf8"), { mode: 0o600 })
      writeFileSync(join(sys.paths.tlsDir, "ui.crt"), readFileSync(tls.uiCert, "utf8"), { mode: 0o644 })
      writeFileSync(join(sys.paths.tlsDir, "ui.key"), readFileSync(tls.uiKey, "utf8"), { mode: 0o600 })
      writeFileSync(
        sys.paths.configPath,
        JSON.stringify({
          version: 1, mode: "two-domain", user: "alice",
          ui_origin: "https://gate.example.com:8444", vault_origin: "https://vault.example.com:8443",
          proxy_port: 8080, vault_port: 8443, ui_port: 8444,
          proxy_binary_sha256: "a".repeat(64), gate_entry_sha256: "b".repeat(64), installed_at: "2026-12-31T12:00:00.000Z",
        }),
        { mode: 0o600 },
      )
      writeFileSync(
        sys.paths.launchConfigPath,
        JSON.stringify({
          version: 1, mode: "two-domain", proxy_url_base: "https://localhost:8080",
          agent_host: "scro.agent", ca_path: join(sys.paths.baseDir, "ca.pem"),
          ui_origin: "https://gate.example.com:8444", vault_origin: "https://vault.example.com:8443", proxy_port: 8080,
        }),
        { mode: 0o644 },
      )

      const migrated = yield* setupLaptop({
        bundle, upgrade: true, remove: false, purgeData: false,
      }).pipe(Effect.provide(sys.layer))
      assert.strictEqual(migrated.action, "upgraded")
      // Legacy <baseDir>/ca.pem migrated to <proxyDataDir>/ca.pem!
      const launchAfter = yield* Effect.promise(() => readLaptopLaunchConfig(sys.paths.launchConfigPath))
      assert.strictEqual(launchAfter?.ca_path, join(sys.paths.proxyDataDir, "ca.pem"))
      // Legacy flat TLS pairs migrated to atomic symlinked vault-current / ui-current,
      // and superseded flat files are removed after readiness passes!
      assert.isTrue(lstatSync(dirname(sys.paths.vaultTlsCertPath)).isSymbolicLink())
      assert.isTrue(lstatSync(dirname(sys.paths.uiTlsCertPath)).isSymbolicLink())
      assert.strictEqual(readFileSync(sys.paths.vaultTlsCertPath, "utf8"), readFileSync(tls.vaultCert, "utf8"))
      assert.strictEqual(readFileSync(sys.paths.uiTlsCertPath, "utf8"), readFileSync(tls.uiCert, "utf8"))
      assert.isFalse(existsSync(join(sys.paths.tlsDir, "vault.crt")))
      assert.isFalse(existsSync(join(sys.paths.tlsDir, "vault.key")))
      assert.isFalse(existsSync(join(sys.paths.tlsDir, "ui.crt")))
      assert.isFalse(existsSync(join(sys.paths.tlsDir, "ui.key")))

      // Custom ca_path override is preserved across --upgrade.
      writeFileSync(
        sys.paths.launchConfigPath,
        JSON.stringify({
          version: 1, mode: "two-domain", proxy_url_base: "https://localhost:8080",
          agent_host: "scro.agent", ca_path: "/etc/ssl/custom-scro-ca.pem",
          ui_origin: "https://gate.example.com:8444", vault_origin: "https://vault.example.com:8443", proxy_port: 8080,
        }),
        { mode: 0o644 },
      )
      const preserved = yield* setupLaptop({
        bundle, upgrade: true, remove: false, purgeData: false,
      }).pipe(Effect.provide(sys.layer))
      assert.strictEqual(preserved.action, "upgraded")
      const launchCustom = yield* Effect.promise(() => readLaptopLaunchConfig(sys.paths.launchConfigPath))
      assert.strictEqual(launchCustom?.ca_path, "/etc/ssl/custom-scro-ca.pem")
    }),
  )

  for (const platform of ["linux", "darwin"] as const) {
    it.effect(`retains state-compatible proxy binary and backup snapshots when forward upgrade advances state.json past backup max_proxy_state_version on ${platform}`, () =>
      Effect.gen(function* () {
        const bundleV5 = makeBundle("entry", "v5.js", { withNodeModules: true, manifestMaxStateVersion: 5 })
        const bundleV6 = makeBundle("entry", "v6.js", { withNodeModules: true, manifestMaxStateVersion: 6 })
        writeFileSync(join(bundleV5, "scro-proxy"), "proxy-binary-v5")
        writeFileSync(join(bundleV6, "scro-proxy"), "proxy-binary-v6-state-compatible")
        const tls = makeTlsFixtures()
        const users = { alice: { name: "alice", group: "alice", uid: 1000, gid: 1000, home: "/home/alice" } }

        let advanceStateOnProxyStart = false
        let statePath = ""
        let proxyStartedBytes: Array<string> = []
        let failForwardReadiness = false
        const sys = makeTestLaptopSystem({
          platform,
          users,
          onRun: (argv) => {
            const isProxyStart =
              (platform === "linux" && argv[0] === "systemctl" && argv[1] === "restart" && argv[2] === "scro-proxy.service") ||
              (platform === "darwin" && argv[0] === "launchctl" && argv[1] === "bootstrap" && (argv[3] ?? "").includes("proxy"))
            if (isProxyStart && existsSync(sys.paths.proxyBinaryPath)) {
              proxyStartedBytes.push(readFileSync(sys.paths.proxyBinaryPath, "utf8"))
              if (advanceStateOnProxyStart) {
                writeFileSync(statePath, JSON.stringify({ version: 6 }) + "\n")
                advanceStateOnProxyStart = false
              }
            }
            return undefined
          },
          readinessResult: () =>
            failForwardReadiness
              ? { ok: false, reason: "scro-gate failed cold-start readiness (exit 78)" }
              : { ok: true },
        })
        statePath = join(sys.paths.proxyDataDir, "state.json")

        // Install v5 and persist max_proxy_state_version = 5.
        yield* setupLaptop({
          user: "alice",
          bundle: bundleV5,
          gateRuntime: "/usr/local/bin/node",
          vaultOrigin: "https://vault.example.com:8443",
          uiOrigin: "https://gate.example.com:8444",
          vaultTlsCert: tls.vaultCert,
          vaultTlsKey: tls.vaultKey,
          uiTlsCert: tls.uiCert,
          uiTlsKey: tls.uiKey,
          upgrade: false,
          remove: false,
          purgeData: false,
        }).pipe(Effect.provide(sys.layer))
        const installedCfg = yield* Effect.promise(() => readLaptopConfig(sys.paths.configPath))
        assert.strictEqual(installedCfg?.max_proxy_state_version, 5)

        // Also verify legacy installs without max_proxy_state_version in laptop.json default to 5.
        assert.isDefined(installedCfg)
        if (installedCfg !== undefined) {
          const { max_proxy_state_version: _omit, ...legacyCfg } = installedCfg
          writeFileSync(sys.paths.configPath, JSON.stringify(legacyCfg), { mode: 0o600 })
        }
        writeFileSync(statePath, JSON.stringify({ version: 5 }) + "\n")

        proxyStartedBytes = []
        advanceStateOnProxyStart = true
        failForwardReadiness = true
        const upgRes = yield* Effect.result(
          setupLaptop({
            bundle: bundleV6,
            gateRuntime: "/usr/local/bin/node",
            upgrade: true,
            remove: false,
            purgeData: false,
          }).pipe(Effect.provide(sys.layer)),
        )
        assert.isTrue(Result.isFailure(upgRes))
        if (Result.isFailure(upgRes)) {
          assert.include(upgRes.failure.message, "version 6")
          assert.include(upgRes.failure.message, "max_proxy_state_version (5)")
          assert.include(upgRes.failure.message, ".upgrade-backup-")
        }
        // State-compatible v6 proxy binary is retained; v5 binary was NEVER restored or started against v6 state!
        assert.strictEqual(readFileSync(sys.paths.proxyBinaryPath, "utf8"), "proxy-binary-v6-state-compatible")
        assert.deepStrictEqual(proxyStartedBytes, ["proxy-binary-v6-state-compatible"])
        // Backup directory (with backup-meta.json) and gate-tree backup snapshot remain on disk!
        const backupDirs = readdirSync(sys.paths.baseDir).filter((n) => n.startsWith(".upgrade-backup-"))
        assert.strictEqual(backupDirs.length, 1)
        const metaRaw = readFileSync(join(sys.paths.baseDir, backupDirs[0] ?? "", "backup-meta.json"), "utf8")
        assert.include(metaRaw, '"max_proxy_state_version": 5')
        const prevGateDirs = readdirSync(sys.paths.installDir).filter((n) => n.startsWith(".gate.prev."))
        assert.strictEqual(prevGateDirs.length, 1)
      }),
    )
  }

  it.effect("protects against Linux proxy socket-activation advancing state.json before scro-gate.service restart fails", () =>
    Effect.gen(function* () {
      const bundleV5 = makeBundle("binary", undefined, { manifestMaxStateVersion: 5 })
      const bundleV6 = makeBundle("binary", undefined, { manifestMaxStateVersion: 6 })
      writeFileSync(join(bundleV5, "scro-proxy"), "proxy-binary-v5")
      writeFileSync(join(bundleV6, "scro-proxy"), "proxy-binary-v6-socket-activated")
      const tls = makeTlsFixtures()
      const users = { alice: { name: "alice", group: "alice", uid: 1000, gid: 1000, home: "/home/alice" } }

      let upgradePhase = false
      let statePath = ""
      let proxyRestartsAfterAdvance = 0
      const sys = makeTestLaptopSystem({
        platform: "linux",
        users,
        onRun: (argv) => {
          if (upgradePhase && argv[0] === "systemctl" && argv[1] === "start" && argv[2] === "scro-proxy-fetch.socket") {
            // Simulate socket activation launching the newly staged v6 scro-proxy and migrating state.json -> 6.
            writeFileSync(statePath, JSON.stringify({ version: 6 }) + "\n")
          }
          if (upgradePhase && argv[0] === "systemctl" && argv[1] === "restart" && argv[2] === "scro-gate.service") {
            return { code: 1, stdout: "", stderr: "gate restart failed after proxy socket activation" }
          }
          if (upgradePhase && argv[0] === "systemctl" && argv[1] === "restart" && argv[2] === "scro-proxy.service") {
            proxyRestartsAfterAdvance += 1
          }
          return undefined
        },
      })
      statePath = join(sys.paths.proxyDataDir, "state.json")

      yield* setupLaptop({
        user: "alice",
        bundle: bundleV5,
        vaultOrigin: "https://vault.example.com:8443",
        uiOrigin: "https://gate.example.com:8444",
        vaultTlsCert: tls.vaultCert,
        vaultTlsKey: tls.vaultKey,
        uiTlsCert: tls.uiCert,
        uiTlsKey: tls.uiKey,
        upgrade: false,
        remove: false,
        purgeData: false,
      }).pipe(Effect.provide(sys.layer))
      writeFileSync(statePath, JSON.stringify({ version: 5 }) + "\n")

      upgradePhase = true
      const res = yield* Effect.result(
        setupLaptop({
          bundle: bundleV6,
          upgrade: true,
          remove: false,
          purgeData: false,
        }).pipe(Effect.provide(sys.layer)),
      )
      assert.isTrue(Result.isFailure(res))
      if (Result.isFailure(res)) {
        assert.include(res.failure.message, "version 6")
        assert.include(res.failure.message, "max_proxy_state_version (5)")
        assert.include(res.failure.message, ".upgrade-backup-")
      }
      assert.strictEqual(readFileSync(sys.paths.proxyBinaryPath, "utf8"), "proxy-binary-v6-socket-activated")
      assert.strictEqual(proxyRestartsAfterAdvance, 0)
      assert.strictEqual(
        readdirSync(sys.paths.baseDir).filter((n) => n.startsWith(".upgrade-backup-")).length,
        1,
      )
    }),
  )

  it.effect("verifies restored-service readiness before cleanupBackup and retains all snapshots when restored readiness fails", () =>
    Effect.gen(function* () {
      const bundleV1 = makeBundle("entry", "v1.js", { withNodeModules: true })
      const bundleV2 = makeBundle("entry", "v2.js", { withNodeModules: true })
      writeFileSync(join(bundleV1, "scro-proxy"), "proxy-v1")
      writeFileSync(join(bundleV2, "scro-proxy"), "proxy-v2")
      const tls1 = makeTlsFixtures()
      const tls2 = makeTlsFixtures()
      const users = { alice: { name: "alice", group: "alice", uid: 1000, gid: 1000, home: "/home/alice" } }

      // Case 1: forward readiness fails AND restored-service readiness fails after restart exits 0 -> retain ALL snapshots.
      let readinessQueue: Array<ServiceReadinessResult> = [{ ok: true }]
      let readinessCalls = 0
      const failRecoverySys = makeTestLaptopSystem({
        platform: "linux",
        users,
        readinessResult: () => {
          readinessCalls += 1
          return readinessQueue.shift() ?? { ok: true }
        },
      })
      yield* setupLaptop({
        user: "alice",
        bundle: bundleV1,
        gateRuntime: "/usr/local/bin/node",
        vaultOrigin: "https://vault.example.com:8443",
        uiOrigin: "https://gate.example.com:8444",
        vaultTlsCert: tls1.vaultCert,
        vaultTlsKey: tls1.vaultKey,
        uiTlsCert: tls1.uiCert,
        uiTlsKey: tls1.uiKey,
        upgrade: false,
        remove: false,
        purgeData: false,
      }).pipe(Effect.provide(failRecoverySys.layer))

      readinessCalls = 0
      readinessQueue = [
        { ok: false, reason: "forward v2 readiness failed (exit 78)" },
        { ok: false, reason: "restored v1 service exited early (exit 1)" },
      ]
      const failRecoveryRes = yield* Effect.result(
        setupLaptop({
          bundle: bundleV2,
          gateRuntime: "/usr/local/bin/node",
          vaultTlsCert: tls2.vaultCert,
          vaultTlsKey: tls2.vaultKey,
          upgrade: true,
          remove: false,
          purgeData: false,
        }).pipe(Effect.provide(failRecoverySys.layer)),
      )
      assert.isTrue(Result.isFailure(failRecoveryRes))
      assert.strictEqual(readinessCalls, 2)
      if (Result.isFailure(failRecoveryRes)) {
        assert.include(failRecoveryRes.failure.message, "forward v2 readiness failed")
        assert.include(failRecoveryRes.failure.message, "restored services failed readiness after rollback")
        assert.include(failRecoveryRes.failure.message, "restored v1 service exited early")
        assert.include(failRecoveryRes.failure.message, ".upgrade-backup-")
      }
      // Binary, gate-tree, TLS, and unit backup snapshots MUST all remain on disk!
      assert.strictEqual(
        readdirSync(failRecoverySys.paths.baseDir).filter((n) => n.startsWith(".upgrade-backup-")).length,
        1,
      )
      assert.strictEqual(
        readdirSync(failRecoverySys.paths.installDir).filter((n) => n.startsWith(".gate.prev.")).length,
        1,
      )
      // Both original and staged vault TLS version directories are preserved.
      assert.isAtLeast(
        readdirSync(failRecoverySys.paths.tlsDir).filter((n) => n.startsWith("vault-v")).length,
        2,
      )

      // Case 2: forward readiness fails, restored-service readiness SUCCEEDS -> snapshots are cleaned up.
      let okRecoveryQueue: Array<ServiceReadinessResult> = [{ ok: true }]
      const okRecoverySys = makeTestLaptopSystem({
        platform: "linux",
        users,
        readinessResult: () => okRecoveryQueue.shift() ?? { ok: true },
      })
      yield* setupLaptop({
        user: "alice",
        bundle: bundleV1,
        gateRuntime: "/usr/local/bin/node",
        vaultOrigin: "https://vault.example.com:8443",
        uiOrigin: "https://gate.example.com:8444",
        vaultTlsCert: tls1.vaultCert,
        vaultTlsKey: tls1.vaultKey,
        uiTlsCert: tls1.uiCert,
        uiTlsKey: tls1.uiKey,
        upgrade: false,
        remove: false,
        purgeData: false,
      }).pipe(Effect.provide(okRecoverySys.layer))

      okRecoveryQueue = [
        { ok: false, reason: "forward v2 readiness failed" },
        { ok: true },
      ]
      const okRecoveryRes = yield* Effect.result(
        setupLaptop({
          bundle: bundleV2,
          gateRuntime: "/usr/local/bin/node",
          vaultTlsCert: tls2.vaultCert,
          vaultTlsKey: tls2.vaultKey,
          upgrade: true,
          remove: false,
          purgeData: false,
        }).pipe(Effect.provide(okRecoverySys.layer)),
      )
      assert.isTrue(Result.isFailure(okRecoveryRes))
      assert.strictEqual(readFileSync(okRecoverySys.paths.proxyBinaryPath, "utf8"), "proxy-v1")
      assert.strictEqual(
        readdirSync(okRecoverySys.paths.baseDir).filter((n) => n.startsWith(".upgrade-backup-")).length,
        0,
      )
      assert.strictEqual(
        readdirSync(okRecoverySys.paths.installDir).filter((n) => n.startsWith(".gate.prev.")).length,
        0,
      )
      assert.strictEqual(
        readdirSync(okRecoverySys.paths.tlsDir).filter((n) => n.startsWith("vault-v")).length,
        1,
      )
    }),
  )

  it.effect("rejects Linux deactivating and empty post-stop status before replacing binaries or inspecting state.json", () =>
    Effect.gen(function* () {
      const bundleV1 = makeBundle("binary")
      const bundleV2 = makeBundle("binary")
      writeFileSync(join(bundleV1, "scro-proxy"), "proxy-original")
      writeFileSync(join(bundleV2, "scro-proxy"), "proxy-replacement-must-not-write")
      const tls = makeTlsFixtures()
      const users = { alice: { name: "alice", group: "alice", uid: 1000, gid: 1000, home: "/home/alice" } }

      for (const badCase of [
        { label: "deactivating", stdout: "inactive\ninactive\ninactive\ndeactivating\n", code: 3 },
        { label: "empty", stdout: "", code: 1 },
      ]) {
        let injectBadIsActive = false
        const sys = makeTestLaptopSystem({
          platform: "linux",
          users,
          onRun: (argv) => {
            if (injectBadIsActive && argv[0] === "systemctl" && argv[1] === "is-active") {
              return { code: badCase.code, stdout: badCase.stdout, stderr: "" }
            }
            return undefined
          },
        })
        yield* setupLaptop({
          user: "alice",
          bundle: bundleV1,
          vaultOrigin: "https://vault.example.com:8443",
          uiOrigin: "https://gate.example.com:8444",
          vaultTlsCert: tls.vaultCert,
          vaultTlsKey: tls.vaultKey,
          uiTlsCert: tls.uiCert,
          uiTlsKey: tls.uiKey,
          upgrade: false,
          remove: false,
          purgeData: false,
        }).pipe(Effect.provide(sys.layer))

        // Corrupt state.json AFTER initial install; if pre-stop fails closed before inspecting
        // state.json under the lock, the pre-stop error (not a JSON/version error) must win
        // once preflight passes — test with valid state.json on preflight and verify stop rejects
        // before binary replacement.
        writeFileSync(join(sys.paths.proxyDataDir, "state.json"), JSON.stringify({ version: 5 }) + "\n")
        injectBadIsActive = true
        const res = yield* Effect.result(
          setupLaptop({
            bundle: bundleV2,
            upgrade: true,
            remove: false,
            purgeData: false,
          }).pipe(Effect.provide(sys.layer)),
        )
        assert.isTrue(Result.isFailure(res), badCase.label)
        if (Result.isFailure(res)) {
          assert.include(res.failure.message, "could not confirm terminal stopped state before upgrade")
          if (badCase.label === "deactivating") {
            assert.include(res.failure.message, "deactivating")
          } else {
            assert.include(res.failure.message, "empty/indeterminate")
          }
        }
        assert.strictEqual(readFileSync(sys.paths.proxyBinaryPath, "utf8"), "proxy-original")
        assert.strictEqual(
          readdirSync(sys.paths.baseDir).filter((n) => n.startsWith(".upgrade-backup-")).length,
          0,
        )
      }
    }),
  )

  it.effect("quiesces services before rolling back first TLS surface when rotating second TLS surface fails", () =>
    Effect.gen(function* () {
      const bundle = makeBundle("binary")
      const tlsV1 = makeTlsFixtures()
      const tlsV2 = makeTlsFixtures()
      const users = { alice: { name: "alice", group: "alice", uid: 1000, gid: 1000, home: "/home/alice" } }

      const events: Array<string> = []
      let failUiTls = false
      const sys = makeTestLaptopSystem({
        platform: "linux",
        users,
        failTlsWriteAt: 4, // calls 1,2 are initial install vault+ui; call 3 is upgrade vault (succeeds); call 4 is upgrade ui (fails!)
        onRun: (argv) => {
          if (failUiTls && argv[0] === "systemctl" && argv[1] === "stop" && argv.includes("scro-gate.service")) {
            events.push("quiesce-stop")
          }
          return undefined
        },
        onRestoreTlsPair: (linkPath) => {
          events.push(`restore-tls:${linkPath}`)
        },
      })

      yield* setupLaptop({
        user: "alice",
        bundle,
        vaultOrigin: "https://vault.example.com:8443",
        uiOrigin: "https://gate.example.com:8444",
        vaultTlsCert: tlsV1.vaultCert,
        vaultTlsKey: tlsV1.vaultKey,
        uiTlsCert: tlsV1.uiCert,
        uiTlsKey: tlsV1.uiKey,
        upgrade: false,
        remove: false,
        purgeData: false,
      }).pipe(Effect.provide(sys.layer))

      const origVaultCert = readFileSync(sys.paths.vaultTlsCertPath, "utf8")
      const origVaultKey = readFileSync(sys.paths.vaultTlsKeyPath, "utf8")
      const origUiCert = readFileSync(sys.paths.uiTlsCertPath, "utf8")
      const origUiKey = readFileSync(sys.paths.uiTlsKeyPath, "utf8")

      failUiTls = true
      const res = yield* Effect.result(
        setupLaptop({
          bundle,
          vaultTlsCert: tlsV2.vaultCert,
          vaultTlsKey: tlsV2.vaultKey,
          uiTlsCert: tlsV2.uiCert,
          uiTlsKey: tlsV2.uiKey,
          upgrade: true,
          remove: false,
          purgeData: false,
        }).pipe(Effect.provide(sys.layer)),
      )
      assert.isTrue(Result.isFailure(res))
      // Services MUST be quiesced BEFORE vault-current symlink is rolled back!
      const stopIdx = events.indexOf("quiesce-stop")
      const restoreIdx = events.findIndex((e) => e.startsWith("restore-tls:"))
      assert.isAbove(stopIdx, -1)
      assert.isAbove(restoreIdx, stopIdx)
      // First surface (vault-current) rolled back cleanly to v1, second surface (ui-current) remained v1.
      assert.strictEqual(readFileSync(sys.paths.vaultTlsCertPath, "utf8"), origVaultCert)
      assert.strictEqual(readFileSync(sys.paths.vaultTlsKeyPath, "utf8"), origVaultKey)
      assert.strictEqual(readFileSync(sys.paths.uiTlsCertPath, "utf8"), origUiCert)
      assert.strictEqual(readFileSync(sys.paths.uiTlsKeyPath, "utf8"), origUiKey)
    }),
  )

  it.effect("binds max_proxy_state_version to proxy_sha256 across an interrupted downgrade and subsequent v6 recovery", () =>
    Effect.gen(function* () {
      const bundleV5 = makeBundle("entry", "v5.js", { withNodeModules: true, manifestMaxStateVersion: 5 })
      const bundleV6Initial = makeBundle("entry", "v6.js", { withNodeModules: true, manifestMaxStateVersion: 6 })
      const bundleV6Retry = makeBundle("entry", "v6-retry.js", { withNodeModules: true, manifestMaxStateVersion: 6 })
      writeFileSync(join(bundleV5, "scro-proxy"), "proxy-binary-v5-interrupted")
      writeFileSync(join(bundleV6Initial, "scro-proxy"), "proxy-binary-v6-initial")
      writeFileSync(join(bundleV6Retry, "scro-proxy"), "proxy-binary-v6-retry-compatible")
      const tls = makeTlsFixtures()
      const users = { alice: { name: "alice", group: "alice", uid: 1000, gid: 1000, home: "/home/alice" } }

      let phase: "install" | "attempt1" | "attempt2" = "install"
      let attempt1FailedReadiness = false
      let advanceStateOnAttempt2ProxyStart = false
      let attempt2ProxyStarts: Array<string> = []
      let statePath = ""
      const sys = makeTestLaptopSystem({
        platform: "linux",
        users,
        onRun: (argv) => {
          if (phase === "attempt1" && attempt1FailedReadiness && argv[0] === "systemctl" && argv[1] === "is-active") {
            // Simulate recovery quiesce stop failure during attempt 1 so rollback aborts
            // with the staged v5 executable left on disk while laptop.json still records v6.
            return { code: 1, stdout: "", stderr: "systemd bus unavailable during recovery stop" }
          }
          if (
            phase === "attempt2" &&
            argv[0] === "systemctl" &&
            argv[1] === "restart" &&
            argv[2] === "scro-proxy.service" &&
            existsSync(sys.paths.proxyBinaryPath)
          ) {
            attempt2ProxyStarts.push(readFileSync(sys.paths.proxyBinaryPath, "utf8"))
            if (advanceStateOnAttempt2ProxyStart) {
              writeFileSync(statePath, JSON.stringify({ version: 6 }) + "\n")
              advanceStateOnAttempt2ProxyStart = false
            }
          }
          return undefined
        },
        readinessResult: () => {
          if (phase === "attempt1") {
            attempt1FailedReadiness = true
            return { ok: false, reason: "attempt 1 v5 readiness failed" }
          }
          if (phase === "attempt2") {
            return { ok: false, reason: "attempt 2 v6 gate readiness failed (exit 78)" }
          }
          return { ok: true }
        },
      })
      statePath = join(sys.paths.proxyDataDir, "state.json")

      // Initial v6 install persists both max_proxy_state_version: 6 and proxy_sha256.
      yield* setupLaptop({
        user: "alice",
        bundle: bundleV6Initial,
        gateRuntime: "/usr/local/bin/node",
        vaultOrigin: "https://vault.example.com:8443",
        uiOrigin: "https://gate.example.com:8444",
        vaultTlsCert: tls.vaultCert,
        vaultTlsKey: tls.vaultKey,
        uiTlsCert: tls.uiCert,
        uiTlsKey: tls.uiKey,
        upgrade: false,
        remove: false,
        purgeData: false,
      }).pipe(Effect.provide(sys.layer))
      const expectedV6Sha = createHash("sha256").update("proxy-binary-v6-initial").digest("hex")
      const expectedV5Sha = createHash("sha256").update("proxy-binary-v5-interrupted").digest("hex")
      const initialCfg = yield* Effect.promise(() => readLaptopConfig(sys.paths.configPath))
      assert.strictEqual(initialCfg?.max_proxy_state_version, 6)
      assert.strictEqual(initialCfg?.proxy_sha256, expectedV6Sha)
      writeFileSync(statePath, JSON.stringify({ version: 5 }) + "\n")

      // Attempt 1: stage a v5 downgrade (preflight allows while state.json is 5), fail readiness,
      // and fail recovery stop -> leaves v5 binary on disk while laptop.json still says ceiling 6.
      phase = "attempt1"
      const attempt1Res = yield* Effect.result(
        setupLaptop({
          bundle: bundleV5,
          gateRuntime: "/usr/local/bin/node",
          upgrade: true,
          remove: false,
          purgeData: false,
        }).pipe(Effect.provide(sys.layer)),
      )
      assert.isTrue(Result.isFailure(attempt1Res))
      assert.strictEqual(readFileSync(sys.paths.proxyBinaryPath, "utf8"), "proxy-binary-v5-interrupted")
      const cfgAfterAttempt1 = yield* Effect.promise(() => readLaptopConfig(sys.paths.configPath))
      assert.strictEqual(cfgAfterAttempt1?.max_proxy_state_version, 6)
      assert.strictEqual(cfgAfterAttempt1?.proxy_sha256, expectedV6Sha)

      // Attempt 2: run v6 upgrade again, advance state.json to 6 on proxy start, fail gate readiness.
      // Recovery MUST notice archived v5 binary digest != laptop.json proxy_sha256, cap its ceiling
      // at 5, refuse to restore/start the mismatched v5 archive on v6 state, and preserve backups.
      phase = "attempt2"
      attempt2ProxyStarts = []
      advanceStateOnAttempt2ProxyStart = true
      const attempt2Res = yield* Effect.result(
        setupLaptop({
          bundle: bundleV6Retry,
          gateRuntime: "/usr/local/bin/node",
          upgrade: true,
          remove: false,
          purgeData: false,
        }).pipe(Effect.provide(sys.layer)),
      )
      assert.isTrue(Result.isFailure(attempt2Res))
      if (Result.isFailure(attempt2Res)) {
        assert.include(attempt2Res.failure.message, "version 6")
        assert.include(attempt2Res.failure.message, "max_proxy_state_version (5)")
        assert.include(attempt2Res.failure.message, "proxy_sha256")
        assert.include(attempt2Res.failure.message, ".upgrade-backup-")
      }
      assert.strictEqual(readFileSync(sys.paths.proxyBinaryPath, "utf8"), "proxy-binary-v6-retry-compatible")
      assert.deepStrictEqual(attempt2ProxyStarts, ["proxy-binary-v6-retry-compatible"])
      const backupDirs = readdirSync(sys.paths.baseDir).filter((n) => n.startsWith(".upgrade-backup-"))
      assert.isAtLeast(backupDirs.length, 2)
      const latestMeta = backupDirs
        .map((d) => readFileSync(join(sys.paths.baseDir, d, "backup-meta.json"), "utf8"))
        .find((m) => m.includes(expectedV5Sha))
      assert.isDefined(latestMeta)
      assert.include(latestMeta ?? "", '"max_proxy_state_version": 5')
      assert.include(latestMeta ?? "", '"proxy_sha256_verified": false')
    }),
  )

  it.effect("does not restart services and preserves backups when GateTreeSwap.rollback fails with a rename error", () =>
    Effect.gen(function* () {
      const bundleV1 = makeBundle("entry", "v1.js", { withNodeModules: true })
      const bundleV2 = makeBundle("entry", "v2.js", { withNodeModules: true })
      writeFileSync(join(bundleV1, "scro-proxy"), "proxy-v1")
      writeFileSync(join(bundleV2, "scro-proxy"), "proxy-v2")
      const tls = makeTlsFixtures()
      const users = { alice: { name: "alice", group: "alice", uid: 1000, gid: 1000, home: "/home/alice" } }

      let inRollbackPhase = false
      const rollbackStartCommands: Array<string> = []
      const sys = makeTestLaptopSystem({
        platform: "linux",
        users,
        renamePath: async (oldPath, newPath) => {
          if (oldPath.includes(".restore.")) {
            throw new Error("EXDEV: simulated gate tree rollback rename failure")
          }
          await rename(oldPath, newPath)
        },
        onRun: (argv) => {
          if (
            inRollbackPhase &&
            argv[0] === "systemctl" &&
            (argv[1] === "restart" || argv[1] === "start" || argv[1] === "daemon-reload")
          ) {
            rollbackStartCommands.push(argv.join(" "))
          }
          return undefined
        },
        readinessResult: () => {
          if (inRollbackPhase) {
            return { ok: false, reason: "forward v2 readiness failed" }
          }
          return { ok: true }
        },
      })

      yield* setupLaptop({
        user: "alice",
        bundle: bundleV1,
        gateRuntime: "/usr/local/bin/node",
        vaultOrigin: "https://vault.example.com:8443",
        uiOrigin: "https://gate.example.com:8444",
        vaultTlsCert: tls.vaultCert,
        vaultTlsKey: tls.vaultKey,
        uiTlsCert: tls.uiCert,
        uiTlsKey: tls.uiKey,
        upgrade: false,
        remove: false,
        purgeData: false,
      }).pipe(Effect.provide(sys.layer))

      inRollbackPhase = true
      const res = yield* Effect.result(
        setupLaptop({
          bundle: bundleV2,
          gateRuntime: "/usr/local/bin/node",
          upgrade: true,
          remove: false,
          purgeData: false,
        }).pipe(Effect.provide(sys.layer)),
      )
      assert.isTrue(Result.isFailure(res))
      if (Result.isFailure(res)) {
        assert.include(res.failure.message, "forward v2 readiness failed")
        assert.include(res.failure.message, "gate tree rollback failed")
        assert.include(res.failure.message, "simulated gate tree rollback rename failure")
        assert.include(res.failure.message, ".upgrade-backup-")
      }
      // Zero service start/restart commands issued after gate tree rollback failed!
      const postFailureStarts = rollbackStartCommands.slice(
        rollbackStartCommands.lastIndexOf("systemctl restart scro-proxy.service") + 1,
      )
      // Specifically verify no restart occurred AFTER the forward attempt's restart.
      assert.strictEqual(
        rollbackStartCommands.filter((c) => c === "systemctl restart scro-gate.service").length,
        1,
      )
      assert.strictEqual(
        rollbackStartCommands.filter((c) => c === "systemctl restart scro-proxy.service").length,
        1,
      )
      assert.deepStrictEqual(postFailureStarts, [])
      // Backups remain intact on disk.
      assert.strictEqual(
        readdirSync(sys.paths.baseDir).filter((n) => n.startsWith(".upgrade-backup-")).length,
        1,
      )
      assert.strictEqual(
        readdirSync(sys.paths.installDir).filter((n) => n.startsWith(".gate.prev.")).length,
        1,
      )
    }),
  )

  it.effect("aborts macOS rollback before touching TLS symlinks when launchctl returns exit 127", () =>
    Effect.gen(function* () {
      const bundleV1 = makeBundle("binary")
      const bundleV2 = makeBundle("binary")
      writeFileSync(join(bundleV1, "scro-proxy"), "proxy-darwin-v1")
      writeFileSync(join(bundleV2, "scro-proxy"), "proxy-darwin-v2")
      const tlsV1 = makeTlsFixtures()
      const tlsV2 = makeTlsFixtures()
      const users = { alice: { name: "alice", group: "alice", uid: 1000, gid: 1000, home: "/home/alice" } }

      let upgradeStarted = false
      let failDarwinLaunchctl = false
      let restoreTlsCalled = 0
      let rollbackBootstrapCalled = 0
      const sys = makeTestLaptopSystem({
        platform: "darwin",
        users,
        onRun: (argv) => {
          if (upgradeStarted && failDarwinLaunchctl && argv[0] === "launchctl" && (argv[1] === "bootout" || argv[1] === "print")) {
            return { code: 127, stdout: "", stderr: "launchctl: command not found" }
          }
          if (upgradeStarted && failDarwinLaunchctl && argv[0] === "launchctl" && argv[1] === "bootstrap") {
            rollbackBootstrapCalled += 1
          }
          return undefined
        },
        onRestoreTlsPair: () => {
          restoreTlsCalled += 1
        },
        readinessResult: () => {
          if (upgradeStarted) {
            failDarwinLaunchctl = true
            return { ok: false, reason: "forward darwin readiness failed" }
          }
          return { ok: true }
        },
      })

      yield* setupLaptop({
        user: "alice",
        bundle: bundleV1,
        vaultOrigin: "https://vault.example.com:8443",
        uiOrigin: "https://gate.example.com:8444",
        vaultTlsCert: tlsV1.vaultCert,
        vaultTlsKey: tlsV1.vaultKey,
        uiTlsCert: tlsV1.uiCert,
        uiTlsKey: tlsV1.uiKey,
        upgrade: false,
        remove: false,
        purgeData: false,
      }).pipe(Effect.provide(sys.layer))
      const origVaultTarget = readlinkSync(dirname(sys.paths.vaultTlsCertPath))
      assert.isTrue(origVaultTarget.startsWith("vault-v"))

      upgradeStarted = true
      const res = yield* Effect.result(
        setupLaptop({
          bundle: bundleV2,
          vaultTlsCert: tlsV2.vaultCert,
          vaultTlsKey: tlsV2.vaultKey,
          upgrade: true,
          remove: false,
          purgeData: false,
        }).pipe(Effect.provide(sys.layer)),
      )
      assert.isTrue(Result.isFailure(res))
      if (Result.isFailure(res)) {
        assert.include(res.failure.message, "forward darwin readiness failed")
        assert.include(res.failure.message, "could not quiesce services before rollback")
        assert.include(res.failure.message, "exit 127")
        assert.include(res.failure.message, ".upgrade-backup-")
      }
      // Rollback aborted before changing TLS symlinks or restarting services; backups kept intact.
      assert.strictEqual(restoreTlsCalled, 0)
      assert.strictEqual(rollbackBootstrapCalled, 0)
      const currentVaultTarget = readlinkSync(dirname(sys.paths.vaultTlsCertPath))
      assert.notStrictEqual(currentVaultTarget, origVaultTarget)
      assert.strictEqual(readFileSync(sys.paths.vaultTlsCertPath, "utf8"), readFileSync(tlsV2.vaultCert, "utf8"))
      assert.strictEqual(
        readdirSync(sys.paths.baseDir).filter((n) => n.startsWith(".upgrade-backup-")).length,
        1,
      )
      assert.isAtLeast(
        readdirSync(sys.paths.tlsDir).filter((n) => n.startsWith("vault-v")).length,
        2,
      )
    }),
  )

  it.effect("stops Linux rollback socket restore on first socket failure, quiesces all units, and retains snapshots", () =>
    Effect.gen(function* () {
      const bundleV1 = makeBundle("entry", "v1.js", { withNodeModules: true })
      const bundleV2 = makeBundle("entry", "v2.js", { withNodeModules: true })
      const tlsV1 = makeTlsFixtures()
      const tlsV2 = makeTlsFixtures()
      const users = { alice: { name: "alice", group: "alice", uid: 1000, gid: 1000, home: "/home/alice" } }

      let upgradeStarted = false
      let inRollback = false
      const rollbackSocketStarts: Array<string> = []
      const rollbackServiceRestarts: Array<string> = []
      let sysUnits: Set<string> | undefined
      let simulatedActivation = false

      const sys = makeTestLaptopSystem({
        platform: "linux",
        users,
        onRun: (argv) => {
          if (!inRollback) return undefined
          if (argv[0] === "systemctl" && argv[1] === "start" && argv[2] !== undefined) {
            rollbackSocketStarts.push(argv[2])
            if (argv[2] === "scro-proxy-proxy.socket") {
              sysUnits?.add("scro-proxy.service")
              simulatedActivation = true
              return { code: 1, stdout: "", stderr: "first socket start failed" }
            }
          }
          if (argv[0] === "systemctl" && argv[1] === "restart" && argv[2] !== undefined) {
            rollbackServiceRestarts.push(argv[2])
          }
          return undefined
        },
        readinessResult: () => {
          if (upgradeStarted) {
            inRollback = true
            return { ok: false, reason: "forward v2 readiness failed" }
          }
          return { ok: true }
        },
      })
      sysUnits = sys.runningUnits

      yield* setupLaptop({
        user: "alice",
        bundle: bundleV1,
        gateRuntime: "/usr/local/bin/node",
        vaultOrigin: "https://vault.example.com:8443",
        uiOrigin: "https://gate.example.com:8444",
        vaultTlsCert: tlsV1.vaultCert,
        vaultTlsKey: tlsV1.vaultKey,
        uiTlsCert: tlsV1.uiCert,
        uiTlsKey: tlsV1.uiKey,
        upgrade: false,
        remove: false,
        purgeData: false,
      }).pipe(Effect.provide(sys.layer))

      upgradeStarted = true
      const res = yield* Effect.result(
        setupLaptop({
          bundle: bundleV2,
          gateRuntime: "/usr/local/bin/node",
          vaultTlsCert: tlsV2.vaultCert,
          vaultTlsKey: tlsV2.vaultKey,
          upgrade: true,
          remove: false,
          purgeData: false,
        }).pipe(Effect.provide(sys.layer)),
      )

      assert.isTrue(Result.isFailure(res))
      if (Result.isFailure(res)) {
        assert.include(res.failure.message, "forward v2 readiness failed")
        assert.include(res.failure.message, "scro-proxy-proxy.socket")
        assert.include(res.failure.message, "first socket start failed")
        assert.include(res.failure.message, ".upgrade-backup-")
      }
      assert.isTrue(simulatedActivation)
      assert.deepStrictEqual(rollbackSocketStarts, ["scro-proxy-proxy.socket"])
      assert.deepStrictEqual(rollbackServiceRestarts, [])
      assert.strictEqual(sys.runningUnits.size, 0)
      const isActiveCalls = sys.calls.filter((c) => c[0] === "systemctl" && c[1] === "is-active")
      const lastIsActive = isActiveCalls[isActiveCalls.length - 1]
      assert.deepStrictEqual(lastIsActive, [
        "systemctl",
        "is-active",
        "scro-proxy-proxy.socket",
        "scro-proxy-vault.socket",
        "scro-proxy-fetch.socket",
        "scro-proxy.service",
        "scro-gate-ui.socket",
        "scro-gate-seam.socket",
        "scro-gate.service",
      ])
      assert.strictEqual(
        readdirSync(sys.paths.baseDir).filter((n) => n.startsWith(".upgrade-backup-")).length,
        1,
      )
      assert.strictEqual(
        readdirSync(sys.paths.installDir).filter((n) => n.startsWith(".gate.prev.")).length,
        1,
      )
      assert.isAtLeast(
        readdirSync(sys.paths.tlsDir).filter((n) => n.startsWith("vault-v")).length,
        2,
      )
    }),
  )

  it.effect("quiesces earlier sockets and socket-activated service on last socket failure and reports cleanup errors", () =>
    Effect.gen(function* () {
      const bundleV1 = makeBundle("entry", "v1.js", { withNodeModules: true })
      const bundleV2 = makeBundle("entry", "v2.js", { withNodeModules: true })
      const tlsV1 = makeTlsFixtures()
      const tlsV2 = makeTlsFixtures()
      const users = { alice: { name: "alice", group: "alice", uid: 1000, gid: 1000, home: "/home/alice" } }

      // Case 1: last socket fails after earlier sockets and on-demand scro-proxy.service activation;
      // quiesceAllServices stops and verifies all 7 units so zero remain active at return.
      let upgradeStarted = false
      let inRollback = false
      let proxyActivatedDuringLoop = false
      const rollbackSocketStarts: Array<string> = []
      const rollbackServiceRestarts: Array<string> = []
      let sysUnits: Set<string> | undefined

      const cleanQuiesceSys = makeTestLaptopSystem({
        platform: "linux",
        users,
        onRun: (argv) => {
          if (!inRollback) return undefined
          if (argv[0] === "systemctl" && argv[1] === "start" && argv[2] !== undefined) {
            rollbackSocketStarts.push(argv[2])
            if (argv[2] === "scro-proxy-fetch.socket") {
              sysUnits?.add("scro-proxy.service")
              proxyActivatedDuringLoop = true
              return undefined
            }
            if (argv[2] === "scro-gate-seam.socket") {
              return { code: 1, stdout: "", stderr: "last socket start failed" }
            }
          }
          if (argv[0] === "systemctl" && argv[1] === "restart" && argv[2] !== undefined) {
            rollbackServiceRestarts.push(argv[2])
          }
          return undefined
        },
        readinessResult: () => {
          if (upgradeStarted) {
            inRollback = true
            return { ok: false, reason: "forward v2 readiness failed" }
          }
          return { ok: true }
        },
      })
      sysUnits = cleanQuiesceSys.runningUnits

      yield* setupLaptop({
        user: "alice",
        bundle: bundleV1,
        gateRuntime: "/usr/local/bin/node",
        vaultOrigin: "https://vault.example.com:8443",
        uiOrigin: "https://gate.example.com:8444",
        vaultTlsCert: tlsV1.vaultCert,
        vaultTlsKey: tlsV1.vaultKey,
        uiTlsCert: tlsV1.uiCert,
        uiTlsKey: tlsV1.uiKey,
        upgrade: false,
        remove: false,
        purgeData: false,
      }).pipe(Effect.provide(cleanQuiesceSys.layer))

      upgradeStarted = true
      const cleanRes = yield* Effect.result(
        setupLaptop({
          bundle: bundleV2,
          gateRuntime: "/usr/local/bin/node",
          vaultTlsCert: tlsV2.vaultCert,
          vaultTlsKey: tlsV2.vaultKey,
          upgrade: true,
          remove: false,
          purgeData: false,
        }).pipe(Effect.provide(cleanQuiesceSys.layer)),
      )

      assert.isTrue(Result.isFailure(cleanRes))
      if (Result.isFailure(cleanRes)) {
        assert.include(cleanRes.failure.message, "forward v2 readiness failed")
        assert.include(cleanRes.failure.message, "scro-gate-seam.socket")
        assert.include(cleanRes.failure.message, "last socket start failed")
        assert.include(cleanRes.failure.message, ".upgrade-backup-")
      }
      assert.isTrue(proxyActivatedDuringLoop)
      assert.deepStrictEqual(rollbackSocketStarts, [
        "scro-proxy-proxy.socket",
        "scro-proxy-vault.socket",
        "scro-proxy-fetch.socket",
        "scro-gate-ui.socket",
        "scro-gate-seam.socket",
      ])
      assert.deepStrictEqual(rollbackServiceRestarts, [])
      assert.strictEqual(cleanQuiesceSys.runningUnits.size, 0)
      const cleanIsActiveCalls = cleanQuiesceSys.calls.filter((c) => c[0] === "systemctl" && c[1] === "is-active")
      assert.deepStrictEqual(cleanIsActiveCalls[cleanIsActiveCalls.length - 1], [
        "systemctl",
        "is-active",
        "scro-proxy-proxy.socket",
        "scro-proxy-vault.socket",
        "scro-proxy-fetch.socket",
        "scro-proxy.service",
        "scro-gate-ui.socket",
        "scro-gate-seam.socket",
        "scro-gate.service",
      ])
      assert.strictEqual(
        readdirSync(cleanQuiesceSys.paths.baseDir).filter((n) => n.startsWith(".upgrade-backup-")).length,
        1,
      )
      assert.strictEqual(
        readdirSync(cleanQuiesceSys.paths.installDir).filter((n) => n.startsWith(".gate.prev.")).length,
        1,
      )
      assert.isAtLeast(
        readdirSync(cleanQuiesceSys.paths.tlsDir).filter((n) => n.startsWith("vault-v")).length,
        2,
      )

      // Case 2: cleanup quiesce fails after last socket failure -> both diagnostics are reported
      // and snapshots are retained.
      let failUpgradeStarted = false
      let failInRollback = false
      let lastSocketFailed = false
      const failRollbackServiceRestarts: Array<string> = []
      let failSysUnits: Set<string> | undefined

      const failQuiesceSys = makeTestLaptopSystem({
        platform: "linux",
        users,
        onRun: (argv) => {
          if (!failInRollback) return undefined
          if (argv[0] === "systemctl" && argv[1] === "start" && argv[2] !== undefined) {
            if (argv[2] === "scro-proxy-fetch.socket") {
              failSysUnits?.add("scro-proxy.service")
              return undefined
            }
            if (argv[2] === "scro-gate-seam.socket") {
              lastSocketFailed = true
              return { code: 1, stdout: "", stderr: "last socket start failed" }
            }
          }
          if (argv[0] === "systemctl" && argv[1] === "restart" && argv[2] !== undefined) {
            failRollbackServiceRestarts.push(argv[2])
          }
          if (lastSocketFailed && argv[0] === "systemctl" && argv[1] === "stop") {
            return { code: 1, stdout: "", stderr: "stop timed out" }
          }
          return undefined
        },
        readinessResult: () => {
          if (failUpgradeStarted) {
            failInRollback = true
            return { ok: false, reason: "forward v2 readiness failed" }
          }
          return { ok: true }
        },
      })
      failSysUnits = failQuiesceSys.runningUnits

      yield* setupLaptop({
        user: "alice",
        bundle: bundleV1,
        gateRuntime: "/usr/local/bin/node",
        vaultOrigin: "https://vault.example.com:8443",
        uiOrigin: "https://gate.example.com:8444",
        vaultTlsCert: tlsV1.vaultCert,
        vaultTlsKey: tlsV1.vaultKey,
        uiTlsCert: tlsV1.uiCert,
        uiTlsKey: tlsV1.uiKey,
        upgrade: false,
        remove: false,
        purgeData: false,
      }).pipe(Effect.provide(failQuiesceSys.layer))

      failUpgradeStarted = true
      const failQuiesceRes = yield* Effect.result(
        setupLaptop({
          bundle: bundleV2,
          gateRuntime: "/usr/local/bin/node",
          vaultTlsCert: tlsV2.vaultCert,
          vaultTlsKey: tlsV2.vaultKey,
          upgrade: true,
          remove: false,
          purgeData: false,
        }).pipe(Effect.provide(failQuiesceSys.layer)),
      )

      assert.isTrue(Result.isFailure(failQuiesceRes))
      if (Result.isFailure(failQuiesceRes)) {
        assert.include(failQuiesceRes.failure.message, "forward v2 readiness failed")
        assert.include(failQuiesceRes.failure.message, "last socket start failed")
        assert.include(failQuiesceRes.failure.message, "after failed rollback socket restore")
        assert.include(failQuiesceRes.failure.message, "scro-proxy.service=active")
        assert.include(failQuiesceRes.failure.message, "stop timed out")
        assert.include(failQuiesceRes.failure.message, ".upgrade-backup-")
      }
      assert.deepStrictEqual(failRollbackServiceRestarts, [])
      assert.strictEqual(
        readdirSync(failQuiesceSys.paths.baseDir).filter((n) => n.startsWith(".upgrade-backup-")).length,
        1,
      )
      assert.strictEqual(
        readdirSync(failQuiesceSys.paths.installDir).filter((n) => n.startsWith(".gate.prev.")).length,
        1,
      )
      assert.isAtLeast(
        readdirSync(failQuiesceSys.paths.tlsDir).filter((n) => n.startsWith("vault-v")).length,
        2,
      )
    }),
  )

  it.effect("quiesces all units on rollback service-restart and macOS bootstrap failures", () =>
    Effect.gen(function* () {
      const bundleV1 = makeBundle("entry", "v1.js", { withNodeModules: true })
      const bundleV2 = makeBundle("entry", "v2.js", { withNodeModules: true })
      const tlsV1 = makeTlsFixtures()
      const tlsV2 = makeTlsFixtures()
      const users = { alice: { name: "alice", group: "alice", uid: 1000, gid: 1000, home: "/home/alice" } }

      // Linux Case 1: scro-gate.service restart fails during rollback -> skips scro-proxy.service
      // restart, quiesces all 7 units (including the 5 sockets started earlier), retains snapshots.
      let gateUpgradeStarted = false
      let gateInRollback = false
      const gateRollbackRestarts: Array<string> = []
      const gateFailSys = makeTestLaptopSystem({
        platform: "linux",
        users,
        onRun: (argv) => {
          if (!gateInRollback) return undefined
          if (argv[0] === "systemctl" && argv[1] === "restart" && argv[2] !== undefined) {
            gateRollbackRestarts.push(argv[2])
            if (argv[2] === "scro-gate.service") {
              return { code: 1, stdout: "", stderr: "gate rollback restart failed" }
            }
          }
          return undefined
        },
        readinessResult: () => {
          if (gateUpgradeStarted) {
            gateInRollback = true
            return { ok: false, reason: "forward v2 readiness failed" }
          }
          return { ok: true }
        },
      })
      yield* setupLaptop({
        user: "alice",
        bundle: bundleV1,
        gateRuntime: "/usr/local/bin/node",
        vaultOrigin: "https://vault.example.com:8443",
        uiOrigin: "https://gate.example.com:8444",
        vaultTlsCert: tlsV1.vaultCert,
        vaultTlsKey: tlsV1.vaultKey,
        uiTlsCert: tlsV1.uiCert,
        uiTlsKey: tlsV1.uiKey,
        upgrade: false,
        remove: false,
        purgeData: false,
      }).pipe(Effect.provide(gateFailSys.layer))
      gateUpgradeStarted = true
      const gateFailRes = yield* Effect.result(
        setupLaptop({
          bundle: bundleV2,
          gateRuntime: "/usr/local/bin/node",
          vaultTlsCert: tlsV2.vaultCert,
          vaultTlsKey: tlsV2.vaultKey,
          upgrade: true,
          remove: false,
          purgeData: false,
        }).pipe(Effect.provide(gateFailSys.layer)),
      )
      assert.isTrue(Result.isFailure(gateFailRes))
      if (Result.isFailure(gateFailRes)) {
        assert.include(gateFailRes.failure.message, "gate rollback restart failed")
        assert.include(gateFailRes.failure.message, ".upgrade-backup-")
      }
      assert.deepStrictEqual(gateRollbackRestarts, ["scro-gate.service"])
      assert.strictEqual(gateFailSys.runningUnits.size, 0)
      assert.strictEqual(
        readdirSync(gateFailSys.paths.baseDir).filter((n) => n.startsWith(".upgrade-backup-")).length,
        1,
      )

      // Linux Case 2: scro-proxy.service restart fails after scro-gate.service started ->
      // quiesces scro-gate.service and all 5 sockets; cleanup failure diagnostic is appended.
      let proxyUpgradeStarted = false
      let proxyInRollback = false
      let proxyRestartFailed = false
      const proxyFailSys = makeTestLaptopSystem({
        platform: "linux",
        users,
        onRun: (argv) => {
          if (!proxyInRollback) return undefined
          if (argv[0] === "systemctl" && argv[1] === "restart" && argv[2] === "scro-proxy.service") {
            proxyRestartFailed = true
            return { code: 1, stdout: "", stderr: "proxy rollback restart failed" }
          }
          if (proxyRestartFailed && argv[0] === "systemctl" && argv[1] === "stop") {
            return { code: 1, stdout: "", stderr: "stop bus error" }
          }
          return undefined
        },
        readinessResult: () => {
          if (proxyUpgradeStarted) {
            proxyInRollback = true
            return { ok: false, reason: "forward v2 readiness failed" }
          }
          return { ok: true }
        },
      })
      yield* setupLaptop({
        user: "alice",
        bundle: bundleV1,
        gateRuntime: "/usr/local/bin/node",
        vaultOrigin: "https://vault.example.com:8443",
        uiOrigin: "https://gate.example.com:8444",
        vaultTlsCert: tlsV1.vaultCert,
        vaultTlsKey: tlsV1.vaultKey,
        uiTlsCert: tlsV1.uiCert,
        uiTlsKey: tlsV1.uiKey,
        upgrade: false,
        remove: false,
        purgeData: false,
      }).pipe(Effect.provide(proxyFailSys.layer))
      proxyUpgradeStarted = true
      const proxyFailRes = yield* Effect.result(
        setupLaptop({
          bundle: bundleV2,
          gateRuntime: "/usr/local/bin/node",
          vaultTlsCert: tlsV2.vaultCert,
          vaultTlsKey: tlsV2.vaultKey,
          upgrade: true,
          remove: false,
          purgeData: false,
        }).pipe(Effect.provide(proxyFailSys.layer)),
      )
      assert.isTrue(Result.isFailure(proxyFailRes))
      if (Result.isFailure(proxyFailRes)) {
        assert.include(proxyFailRes.failure.message, "proxy rollback restart failed")
        assert.include(proxyFailRes.failure.message, "after failed rollback service restart")
        assert.include(proxyFailRes.failure.message, "scro-gate.service=active")
        assert.include(proxyFailRes.failure.message, "stop bus error")
        assert.include(proxyFailRes.failure.message, ".upgrade-backup-")
      }
      assert.strictEqual(
        readdirSync(proxyFailSys.paths.baseDir).filter((n) => n.startsWith(".upgrade-backup-")).length,
        1,
      )

      // macOS Case: proxy bootstrap fails after gate bootstrap succeeded ->
      // quiesces system/dev.scro.gate so zero launchd jobs stay active, retains snapshots.
      let macUpgradeStarted = false
      let macInRollback = false
      const macRollbackBootstraps: Array<string> = []
      const macFailSys = makeTestLaptopSystem({
        platform: "darwin",
        users,
        onRun: (argv) => {
          if (!macInRollback) return undefined
          if (argv[0] === "launchctl" && argv[1] === "bootstrap" && argv[3] !== undefined) {
            macRollbackBootstraps.push(argv[3])
            if (argv[3].includes("proxy")) {
              return { code: 1, stdout: "", stderr: "proxy bootstrap failed" }
            }
          }
          return undefined
        },
        readinessResult: () => {
          if (macUpgradeStarted) {
            macInRollback = true
            return { ok: false, reason: "forward darwin v2 readiness failed" }
          }
          return { ok: true }
        },
      })
      yield* setupLaptop({
        user: "alice",
        bundle: bundleV1,
        gateRuntime: "/usr/local/bin/node",
        vaultOrigin: "https://vault.example.com:8443",
        uiOrigin: "https://gate.example.com:8444",
        vaultTlsCert: tlsV1.vaultCert,
        vaultTlsKey: tlsV1.vaultKey,
        uiTlsCert: tlsV1.uiCert,
        uiTlsKey: tlsV1.uiKey,
        upgrade: false,
        remove: false,
        purgeData: false,
      }).pipe(Effect.provide(macFailSys.layer))
      macUpgradeStarted = true
      const macFailRes = yield* Effect.result(
        setupLaptop({
          bundle: bundleV2,
          gateRuntime: "/usr/local/bin/node",
          vaultTlsCert: tlsV2.vaultCert,
          vaultTlsKey: tlsV2.vaultKey,
          upgrade: true,
          remove: false,
          purgeData: false,
        }).pipe(Effect.provide(macFailSys.layer)),
      )
      assert.isTrue(Result.isFailure(macFailRes))
      if (Result.isFailure(macFailRes)) {
        assert.include(macFailRes.failure.message, "proxy bootstrap failed")
        assert.include(macFailRes.failure.message, ".upgrade-backup-")
      }
      assert.strictEqual(macRollbackBootstraps.length, 2)
      assert.strictEqual(macFailSys.runningUnits.size, 0)
      assert.strictEqual(
        readdirSync(macFailSys.paths.baseDir).filter((n) => n.startsWith(".upgrade-backup-")).length,
        1,
      )
    }),
  )
})

describe("setupForwarder --remove preserves shared OS user when laptop services exist", () => {
  const makeForwarderTestLayer = (platform: "darwin" | "linux", withLaptop: boolean) => {
    const root = makeTempDir("scro-shared-fw-")
    const user = platform === "darwin" ? "_scro" : "scro"
    const baseDir = join(root, "base")
    const storeDir = join(baseDir, "tokens")
    const svcDir = join(root, "services")
    const logDir = join(root, "logs")
    const paths = {
      user,
      baseDir,
      storeDir,
      binaryPath: join(root, "bin", "scro"),
      statusPath: join(baseDir, "status.json"),
      servicePath: join(svcDir, platform === "darwin" ? "dev.scro.forwarder.plist" : "scro-forwarder.service"),
      ...(platform === "darwin" ? { logPath: join(logDir, "forwarder.log") } : {}),
    }
    const laptopPaths = testLaptopPaths(root, platform)
    mkdirSync(storeDir, { recursive: true, mode: 0o700 })
    mkdirSync(svcDir, { recursive: true })
    writeFileSync(paths.servicePath, "svc")
    if (withLaptop) {
      writeFileSync(laptopPaths.configPath, JSON.stringify({ version: 1 }))
    }
    const users = new Map<string, OsUserInfo>([
      ["agent", { name: "agent", group: "agent", uid: 1001, gid: 1001, home: makeTempDir("scro-shared-home-") }],
      [user, { name: user, group: user, uid: 450, gid: 450, shell: "/usr/bin/false", home: "/var/empty" }],
    ])
    const realOwner = {
      uid: typeof process.getuid === "function" ? process.getuid() : 0,
      gid: typeof process.getgid === "function" ? process.getgid() : 0,
    }
    const layer = Layer.succeed(
      ForwarderSystem,
      ForwarderSystem.of({
        platform,
        paths,
        laptopPaths,
        uid: () => 0,
        execPath: () => join(root, "src-scro"),
        isCompiledBinary: () => true,
        run: (argv): Effect.Effect<CommandResult> => {
          if (argv[0] === "sudo") return Effect.succeed({ code: 1, stdout: "", stderr: "User is not allowed to run sudo" })
          if (argv[0] === "userdel" || (argv[0] === "dscl" && argv[2] === "-delete")) users.delete(user)
          if (argv[0] === "launchctl" && argv[1] === "print") return Effect.succeed({ code: 113, stdout: "", stderr: "not found" })
          return Effect.succeed({ code: 0, stdout: "", stderr: "" })
        },
        lookupUser: (name) => Effect.succeed(users.get(name)),
        checkRootPath: () => Effect.succeed(undefined),
        checkProtectedStore: () => Effect.promise(() => checkStoreDirEntry(storeDir, realOwner)),
        listPrivateRecords: () => Effect.succeed([]),
        checkSourceBinary: () => Effect.succeed(undefined),
        ensureRootDir: (dirPath) => Effect.sync(() => { mkdirSync(dirPath, { recursive: true }) }),
        copyBinary: () => Effect.succeed(false),
        writeStoreJson: writeJsonAtomically,
        writeRootFile: writeTextAtomically,
        runUserHome: () => Effect.fail({ outcome: "refused", message: "unused" }),
        chown: () => Effect.succeed(undefined),
        chmod: () => Effect.succeed(undefined),
        isServiceRunning: () => Effect.succeed(false),
        waitForStart: () => Effect.succeed({ started: true }),
        fetchSetupLines: () => Effect.succeed(undefined),
        sudoUser: () => undefined,
        readSystemFile: () => Effect.succeed(undefined),
        tokenStatus: () => Effect.succeed("unknown"),
      }),
    )
    return { paths, laptopPaths, users, layer }
  }

  it.effect("preserves _scro/scro and shared baseDir when laptop services exist, deletes otherwise", () =>
    Effect.gen(function* () {
      const withLaptop = makeForwarderTestLayer("darwin", true)
      yield* writeJsonAtomically(agentRecordPath(withLaptop.paths.storeDir, "box1-claude"), {
        agent_id: "box1-claude",
        proxy_host: "vault.example.com",
        proxy_port: 8080,
        token: "tok_test",
        ca_pem: "pem",
        secret_sha256: "a".repeat(64),
        user: "agent",
      }, 0o600)
      const kept = yield* runCli(
        { url: "http://127.0.0.1:9", forwarderSystem: withLaptop.layer },
        "setup",
        "forwarder",
        "--user",
        "agent",
        "--remove",
      )
      assert.strictEqual(kept.code, 0, kept.err.join("\n"))
      assert.isTrue(withLaptop.users.has("_scro"))
      assert.isTrue(existsSync(withLaptop.paths.baseDir))
      assert.isFalse(existsSync(withLaptop.paths.storeDir))
      assert.include(kept.out.join("\n"), "Kept OS user _scro")
      assert.include(kept.out.join("\n"), "laptop deployment services are still installed")

      const withoutLaptop = makeForwarderTestLayer("linux", false)
      yield* writeJsonAtomically(agentRecordPath(withoutLaptop.paths.storeDir, "box1-claude"), {
        agent_id: "box1-claude",
        proxy_host: "vault.example.com",
        proxy_port: 8080,
        token: "tok_test",
        ca_pem: "pem",
        secret_sha256: "a".repeat(64),
        user: "agent",
      }, 0o600)
      const deleted = yield* runCli(
        { url: "http://127.0.0.1:9", forwarderSystem: withoutLaptop.layer },
        "setup",
        "forwarder",
        "--user",
        "agent",
        "--remove",
      )
      assert.strictEqual(deleted.code, 0, deleted.err.join("\n"))
      assert.isFalse(withoutLaptop.users.has("scro"))
      assert.include(deleted.out.join("\n"), "and OS user scro.")
      assert.strictEqual(defaultLaptopPaths("linux").tmpfilesPath, "/etc/tmpfiles.d/scro.conf")
    }),
  )
})
