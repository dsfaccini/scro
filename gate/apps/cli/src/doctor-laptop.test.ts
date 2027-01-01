import { chmodSync, lstatSync, mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs"
import net from "node:net"
import { join } from "node:path"
import { afterEach, assert, describe, it } from "@effect/vitest"
import { Effect } from "effect"
import { laptopNotes } from "./doctor"
import type { LaptopPaths } from "./system-services"

const tempDirs: Array<string> = []
const openServers: Array<net.Server> = []

const makeTempDir = (prefix: string): string => {
  // Keep paths short so Unix domain sockets stay below the 103-byte sun_path limit on macOS.
  const dir = mkdtempSync(join("/tmp", prefix))
  tempDirs.push(dir)
  return dir
}

const createUnixSocket = (socketPath: string, mode: number): Promise<void> =>
  new Promise((resolve, reject) => {
    const server = net.createServer()
    openServers.push(server)
    server.once("error", reject)
    server.listen(socketPath, () => {
      try {
        chmodSync(socketPath, mode)
        resolve()
      } catch (error) {
        reject(error)
      }
    })
  })

afterEach(async () => {
  while (openServers.length > 0) {
    const server = openServers.pop()
    if (server !== undefined) {
      await new Promise<void>((resolve) => server.close(() => resolve()))
    }
  }
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop()
    if (dir !== undefined) rmSync(dir, { recursive: true, force: true })
  }
})

const makePaths = (root: string, platform: "linux" | "darwin"): LaptopPaths => {
  const baseDir = join(root, "b")
  const installDir = join(root, "i")
  const runDir = join(root, "r")
  const tlsDir = join(baseDir, "t")
  const svcDir = join(root, "s")
  return {
    user: platform === "darwin" ? "_scro" : "scro",
    baseDir,
    installDir,
    proxyBinaryPath: join(installDir, "scro-proxy"),
    gateBinaryPath: join(installDir, "scro-gate"),
    proxyDataDir: join(baseDir, "p"),
    gateDataDir: join(baseDir, "g"),
    runDir,
    gateSeamSocketPath: join(runDir, "g.sock"),
    proxyFetchSocketPath: join(runDir, "f.sock"),
    configPath: join(baseDir, "laptop.json"),
    launchConfigPath: join(baseDir, "laptop-launch.json"),
    seamSecretPath: join(baseDir, "laptop-seam.secret"),
    tlsDir,
    vaultTlsCertPath: join(tlsDir, "vault-current", "cert.pem"),
    vaultTlsKeyPath: join(tlsDir, "vault-current", "key.pem"),
    uiTlsCertPath: join(tlsDir, "ui-current", "cert.pem"),
    uiTlsKeyPath: join(tlsDir, "ui-current", "key.pem"),
    proxyServicePath: join(svcDir, platform === "darwin" ? "dev.scro.proxy.plist" : "scro-proxy.service"),
    gateServicePath: join(svcDir, platform === "darwin" ? "dev.scro.gate.plist" : "scro-gate.service"),
    ...(platform === "linux"
      ? {
          proxyProxySocketUnitPath: join(svcDir, "scro-proxy-proxy.socket"),
          proxyVaultSocketUnitPath: join(svcDir, "scro-proxy-vault.socket"),
          proxyFetchSocketUnitPath: join(svcDir, "scro-proxy-fetch.socket"),
          gateUiSocketUnitPath: join(svcDir, "scro-gate-ui.socket"),
          gateSeamSocketUnitPath: join(svcDir, "scro-gate-seam.socket"),
        }
      : {}),
  }
}

const seedHealthyInstall = async (paths: LaptopPaths, mode: "two-domain" | "magicdns" = "two-domain") => {
  mkdirSync(paths.baseDir, { recursive: true, mode: 0o755 })
  for (const dir of [paths.proxyDataDir, paths.gateDataDir, paths.runDir, paths.tlsDir]) {
    mkdirSync(dir, { recursive: true, mode: 0o700 })
    chmodSync(dir, 0o700)
  }
  mkdirSync(join(paths.proxyServicePath, ".."), { recursive: true, mode: 0o755 })
  writeFileSync(
    paths.launchConfigPath,
    JSON.stringify({
      version: 1,
      mode,
      proxy_url_base: "https://localhost:8080",
      agent_host: "scro.agent",
      ca_path: join(paths.proxyDataDir, "ca.pem"),
      ui_origin: mode === "magicdns" ? "http://scro-gate.localhost:8444" : "https://gate.example.com:8444",
      vault_origin: mode === "magicdns" ? "https://lap.example-tailnet.ts.net:8443" : "https://vault.example.com:8443",
      proxy_port: 8080,
    }),
    { mode: 0o644 },
  )
  writeFileSync(join(paths.proxyDataDir, "ca.pem"), "CA\n", { mode: 0o644 })
  for (const unitPath of [
    paths.proxyServicePath,
    paths.gateServicePath,
    paths.proxyProxySocketUnitPath,
    paths.proxyVaultSocketUnitPath,
    paths.proxyFetchSocketUnitPath,
    paths.gateUiSocketUnitPath,
    paths.gateSeamSocketUnitPath,
  ]) {
    if (unitPath === undefined) continue
    writeFileSync(unitPath, "unit\n", { mode: 0o644 })
    chmodSync(unitPath, 0o644)
  }
  // Place sentinel secrets in 0600 files that doctor must never print.
  writeFileSync(paths.seamSecretPath, "SENTINEL_SEAM_SECRET_VALUE\n", { mode: 0o600 })
  chmodSync(paths.seamSecretPath, 0o600)
  writeFileSync(
    paths.configPath,
    JSON.stringify({
      version: 1,
      mode,
      user: "alice",
      ui_origin: mode === "magicdns" ? "http://scro-gate.localhost:8444" : "https://gate.example.com:8444",
      vault_origin: mode === "magicdns" ? "https://lap.example-tailnet.ts.net:8443" : "https://vault.example.com:8443",
      proxy_port: 8080,
      vault_port: 8443,
      ui_port: 8444,
      proxy_binary_sha256: "a".repeat(64),
      gate_entry_sha256: "b".repeat(64),
      installed_at: "2026-12-31T12:00:00.000Z",
    }),
    { mode: 0o600 },
  )
  chmodSync(paths.configPath, 0o600)
  const vaultVersionDir = join(paths.tlsDir, "vault-v1")
  mkdirSync(vaultVersionDir, { recursive: true, mode: 0o700 })
  writeFileSync(join(vaultVersionDir, "cert.pem"), "CERT\n", { mode: 0o644 })
  writeFileSync(join(vaultVersionDir, "key.pem"), "SENTINEL_TLS_KEY_VALUE\n", { mode: 0o600 })
  chmodSync(join(vaultVersionDir, "key.pem"), 0o600)
  symlinkSync("vault-v1", join(paths.tlsDir, "vault-current"))
  if (mode === "two-domain") {
    const uiVersionDir = join(paths.tlsDir, "ui-v1")
    mkdirSync(uiVersionDir, { recursive: true, mode: 0o700 })
    writeFileSync(join(uiVersionDir, "cert.pem"), "UI_CERT\n", { mode: 0o644 })
    writeFileSync(join(uiVersionDir, "key.pem"), "SENTINEL_UI_TLS_KEY_VALUE\n", { mode: 0o600 })
    chmodSync(join(uiVersionDir, "key.pem"), 0o600)
    symlinkSync("ui-v1", join(paths.tlsDir, "ui-current"))
  }
  await createUnixSocket(paths.gateSeamSocketPath, 0o600)
  await createUnixSocket(paths.proxyFetchSocketPath, 0o600)
}

const machine = { home: "/tmp/unused-home", env: {} }

describe("laptopNotes (passive scro doctor checks)", () => {
  it.effect("returns no findings when no laptop deployment is installed", () =>
    Effect.gen(function* () {
      const root = makeTempDir("sdl-n-")
      const paths = makePaths(root, "linux")
      const notes = yield* laptopNotes(machine, {
        platform: "linux",
        paths,
        resolveBwrap: async () => undefined,
      })
      assert.deepStrictEqual(notes, [])
    }),
  )

  it.effect("returns no findings for a healthy Linux install", () =>
    Effect.gen(function* () {
      const root = makeTempDir("sdl-l-")
      const paths = makePaths(root, "linux")
      yield* Effect.promise(() => seedHealthyInstall(paths))
      const notes = yield* laptopNotes(machine, {
        platform: "linux",
        paths,
        resolveBwrap: async () => "/usr/bin/bwrap",
      })
      assert.deepStrictEqual(notes, [])
    }),
  )

  it.effect("returns no findings for a healthy macOS install excluded from Time Machine", () =>
    Effect.gen(function* () {
      const root = makeTempDir("sdl-d-")
      const paths = makePaths(root, "darwin")
      yield* Effect.promise(() => seedHealthyInstall(paths))
      const checkedDirs: Array<string> = []
      const notes = yield* laptopNotes(machine, {
        platform: "darwin",
        paths,
        runTmutil: async (dir) => {
          checkedDirs.push(dir)
          return { code: 0, stdout: `[Excluded] ${dir}\n` }
        },
        checkSeatbelt: async () => true,
      })
      assert.deepStrictEqual(notes, [])
      assert.deepStrictEqual(checkedDirs, [paths.proxyDataDir, paths.gateDataDir])
    }),
  )

  it.effect("flags permissive dirs, missing/writable units, missing socket unit, and missing bwrap on Linux without leaking secrets", () =>
    Effect.gen(function* () {
      const root = makeTempDir("sdl-b-")
      const paths = makePaths(root, "linux")
      yield* Effect.promise(() => seedHealthyInstall(paths))
      chmodSync(paths.proxyDataDir, 0o755)
      chmodSync(paths.tlsDir, 0o755)
      chmodSync(paths.proxyServicePath, 0o666)
      rmSync(paths.gateServicePath)
      if (paths.gateSeamSocketUnitPath !== undefined) rmSync(paths.gateSeamSocketUnitPath)
      if (paths.proxyFetchSocketUnitPath !== undefined) chmodSync(paths.proxyFetchSocketUnitPath, 0o664)

      const notes = yield* laptopNotes(machine, {
        platform: "linux",
        paths,
        resolveBwrap: async () => undefined,
      })

      assert.isTrue(notes.every((n) => n.note === true))
      const text = JSON.stringify(notes)
      assert.include(text, "0755")
      assert.include(text, paths.tlsDir)
      assert.include(text, "sudo scro setup laptop --upgrade --bundle <dir>")
      assert.include(text, "chmod 0700")
      assert.include(text, "writable by group or other users")
      assert.include(text, "gate unit is missing")
      assert.include(text, "gate seam socket unit is missing")
      assert.include(text, "proxy fetch socket unit is writable")
      assert.include(text, "scro run --confinement=whole-agent")
      assert.include(text, "bubblewrap")
      assert.notInclude(text, "SENTINEL_SEAM_SECRET_VALUE")
      assert.notInclude(text, "SENTINEL_CONFIG_VALUE")
      assert.notInclude(text, "SENTINEL_TLS_KEY_VALUE")
      assert.notInclude(text, "SENTINEL_UI_TLS_KEY_VALUE")
    }),
  )

  it.effect("flags absent dirs, 0600 dir missing traverse bit, bad seam socket/file mode, 0644 seamSecret, and missing configPath", () =>
    Effect.gen(function* () {
      const root = makeTempDir("sdl-s-")
      const paths = makePaths(root, "linux")
      yield* Effect.promise(() => seedHealthyInstall(paths))

      // Remove proxyDataDir, runDir, tlsDir; set gateDataDir to 0600 (missing execute bit!).
      rmSync(paths.proxyDataDir, { recursive: true, force: true })
      rmSync(paths.tlsDir, { recursive: true, force: true })
      chmodSync(paths.gateDataDir, 0o600)
      chmodSync(paths.seamSecretPath, 0o644)
      rmSync(paths.configPath)
      // Over-permissive real UDS socket on gateSeamSocketPath and regular file on proxyFetchSocketPath.
      chmodSync(paths.gateSeamSocketPath, 0o644)
      rmSync(paths.proxyFetchSocketPath)
      writeFileSync(paths.proxyFetchSocketPath, "not-a-socket", { mode: 0o644 })

      const notes = yield* laptopNotes(machine, {
        platform: "linux",
        paths,
        resolveBwrap: async () => "/usr/bin/bwrap",
      })
      const text = JSON.stringify(notes)
      assert.include(text, `${paths.proxyDataDir}`)
      assert.include(text, `${paths.tlsDir}`)
      assert.include(text, "directory is missing")
      assert.include(text, "mode 0600 (expected 0700)")
      assert.include(text, "seam secret file has mode 0644 (expected 0600)")
      assert.include(text, "config file is missing")
      assert.include(text, "gate seam socket has mode 0644 (expected 0600)")
      assert.include(text, "proxy fetch socket is not a Unix socket")
      assert.include(text, "ca_path in laptop-launch.json does not exist")
      assert.notInclude(text, "SENTINEL_SEAM_SECRET_VALUE")
    }),
  )

  it.effect("flags absent runDir and emits an explicit sudo note for EACCES private paths without false-missing errors", () =>
    Effect.gen(function* () {
      const root = makeTempDir("sdl-e-")
      const paths = makePaths(root, "darwin")
      yield* Effect.promise(() => seedHealthyInstall(paths))
      rmSync(paths.runDir, { recursive: true, force: true })

      const eaccesPaths = new Set([
        paths.vaultTlsKeyPath,
        paths.uiTlsKeyPath,
        paths.gateSeamSocketPath,
        paths.proxyFetchSocketPath,
        join(paths.proxyDataDir, "ca.pem"),
      ])
      const notes = yield* laptopNotes(machine, {
        platform: "darwin",
        paths,
        runTmutil: async () => ({ code: 0, stdout: "[Excluded]\n" }),
        checkSeatbelt: async () => true,
        lstat: async (p) => {
          if (eaccesPaths.has(p)) {
            const err = Object.assign(new Error("EACCES"), { code: "EACCES" })
            throw err
          }
          return lstatSync(p)
        },
      })
      // Reports missing runDir AND one informational note naming the EACCES private paths and instructing `sudo scro doctor`.
      assert.strictEqual(notes.length, 2)
      assert.strictEqual(notes[0]?.source, paths.runDir)
      assert.include(notes[0]?.what ?? "", "directory is missing")
      assert.strictEqual(notes[1]?.source, paths.baseDir)
      assert.include(notes[1]?.what ?? "", "could not verify 5 private laptop deployment paths without root")
      assert.include(notes[1]?.what ?? "", paths.vaultTlsKeyPath)
      assert.include(notes[1]?.what ?? "", paths.gateSeamSocketPath)
      assert.include(notes[1]?.fix ?? "", "sudo scro doctor")
      assert.notInclude(JSON.stringify(notes), "key file is missing")
      assert.notInclude(JSON.stringify(notes), "socket is missing")
    }),
  )

  it.effect("flags malformed laptop-launch.json and malformed readable laptop.json without printing contents", () =>
    Effect.gen(function* () {
      const root = makeTempDir("sdl-mal-")
      const paths = makePaths(root, "linux")
      yield* Effect.promise(() => seedHealthyInstall(paths))
      writeFileSync(paths.launchConfigPath, '{"broken":"SENTINEL_BAD_LAUNCH"}\n', { mode: 0o644 })
      writeFileSync(paths.configPath, '{"secret":"SENTINEL_BAD_CONFIG"}\n', { mode: 0o600 })
      chmodSync(paths.configPath, 0o600)

      const notes = yield* laptopNotes(machine, {
        platform: "linux",
        paths,
        resolveBwrap: async () => "/usr/bin/bwrap",
      })
      const text = JSON.stringify(notes)
      assert.include(text, "laptop-launch.json is malformed")
      assert.include(text, "laptop.json is malformed")
      assert.notInclude(text, "SENTINEL_BAD_LAUNCH")
      assert.notInclude(text, "SENTINEL_BAD_CONFIG")

      // Symlinked laptop-launch.json is explicitly flagged.
      const realLaunch = join(root, "real-launch.json")
      writeFileSync(realLaunch, "{}\n", { mode: 0o644 })
      rmSync(paths.launchConfigPath)
      symlinkSync(realLaunch, paths.launchConfigPath)
      const symNotes = yield* laptopNotes(machine, {
        platform: "linux",
        paths,
        resolveBwrap: async () => "/usr/bin/bwrap",
      })
      assert.include(JSON.stringify(symNotes), "laptop-launch.json is a symlink")
    }),
  )

  it.effect("consumes laptop-launch.json mode for UI TLS key requirement and validates ca_path", () =>
    Effect.gen(function* () {
      // magicdns mode: missing uiTlsKeyPath is OK!
      const magicRoot = makeTempDir("sdl-m-")
      const magicPaths = makePaths(magicRoot, "linux")
      yield* Effect.promise(() => seedHealthyInstall(magicPaths, "magicdns"))
      const magicNotes = yield* laptopNotes(machine, {
        platform: "linux",
        paths: magicPaths,
        resolveBwrap: async () => "/usr/bin/bwrap",
      })
      assert.deepStrictEqual(magicNotes, [])

      // two-domain mode: missing uiTlsKeyPath is flagged!
      const tdRoot = makeTempDir("sdl-t-")
      const tdPaths = makePaths(tdRoot, "linux")
      yield* Effect.promise(() => seedHealthyInstall(tdPaths, "two-domain"))
      rmSync(tdPaths.uiTlsKeyPath)
      const tdNotes = yield* laptopNotes(machine, {
        platform: "linux",
        paths: tdPaths,
        resolveBwrap: async () => "/usr/bin/bwrap",
      })
      assert.strictEqual(tdNotes.length, 1)
      assert.include(tdNotes[0]?.what ?? "", "UI TLS private key file is missing")
    }),
  )

  it.effect("flags symlinked units and symlinked data dirs and skips tmutil on symlinked dirs", () =>
    Effect.gen(function* () {
      const root = makeTempDir("sdl-y-")
      const paths = makePaths(root, "darwin")
      yield* Effect.promise(() => seedHealthyInstall(paths))
      const realDir = join(root, "real-proxy-data")
      mkdirSync(realDir, { mode: 0o755 })
      rmSync(paths.proxyDataDir, { recursive: true, force: true })
      symlinkSync(realDir, paths.proxyDataDir)

      const realUnit = join(root, "real-proxy.plist")
      writeFileSync(realUnit, "unit\n", { mode: 0o644 })
      rmSync(paths.proxyServicePath)
      symlinkSync(realUnit, paths.proxyServicePath)

      const checkedDirs: Array<string> = []
      const notes = yield* laptopNotes(machine, {
        platform: "darwin",
        paths,
        runTmutil: async (dir) => {
          checkedDirs.push(dir)
          return { code: 0, stdout: `[Excluded] ${dir}\n` }
        },
        checkSeatbelt: async () => true,
      })

      assert.strictEqual(notes.length, 3) // symlinked dir, missing ca_path (in symlinked dir), symlinked unit
      assert.deepStrictEqual(checkedDirs, [paths.gateDataDir])
      const text = JSON.stringify(notes)
      assert.include(text, "directory path is a symlink")
      assert.include(text, "unit is a symlink")
      assert.include(text, "sudo scro setup laptop --upgrade --bundle <dir>")
      assert.notInclude(text, "chmod 0644")
      assert.notInclude(text, "chmod 0700")
    }),
  )

  it.effect("distinguishes EACCES and EIO on unit files from missing units", () =>
    Effect.gen(function* () {
      const root = makeTempDir("sdl-u-")
      const paths = makePaths(root, "linux")
      yield* Effect.promise(() => seedHealthyInstall(paths))
      const notes = yield* laptopNotes(machine, {
        platform: "linux",
        paths,
        resolveBwrap: async () => "/usr/bin/bwrap",
        lstat: async (p) => {
          if (p === paths.proxyServicePath) throw Object.assign(new Error("EACCES"), { code: "EACCES" })
          if (p === paths.gateServicePath) throw Object.assign(new Error("EIO"), { code: "EIO" })
          return lstatSync(p)
        },
      })
      const text = JSON.stringify(notes)
      assert.include(text, "proxy unit is inaccessible")
      assert.include(text, "could not inspect laptop deployment gate unit (EIO)")
      assert.notInclude(text, "unit is missing")
    }),
  )

  it.effect("flags Time Machine [Included] dirs and missing sandbox-exec on macOS, handling tmutil spawn errors cleanly", () =>
    Effect.gen(function* () {
      const root = makeTempDir("sdl-i-")
      const paths = makePaths(root, "darwin")
      yield* Effect.promise(() => seedHealthyInstall(paths))

      const notes = yield* laptopNotes(machine, {
        platform: "darwin",
        paths,
        runTmutil: async (dir) => {
          if (dir === paths.proxyDataDir) return { code: 0, stdout: `[Included] ${dir}\n` }
          throw new Error("spawn EACCES")
        },
        checkSeatbelt: async () => false,
      })

      assert.isTrue(notes.every((n) => n.note === true))
      assert.strictEqual(notes.length, 2)
      const text = JSON.stringify(notes)
      assert.include(text, "Time Machine")
      assert.include(text, "sudo tmutil addexclusion")
      assert.include(text, "/usr/bin/sandbox-exec")
      assert.include(text, "scro run --confinement=whole-agent")
      assert.notInclude(text, "SENTINEL_SEAM_SECRET_VALUE")
      assert.notInclude(text, "SENTINEL_CONFIG_VALUE")
    }),
  )
})
