import { chmodSync, mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { afterEach, assert, describe, it } from "@effect/vitest"
import { Effect } from "effect"
import { laptopNotes } from "./doctor"
import type { LaptopPaths } from "./system-services"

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

const makePaths = (root: string, platform: "linux" | "darwin"): LaptopPaths => {
  const baseDir = join(root, "base")
  const installDir = join(root, "install")
  const runDir = join(root, "run")
  const tlsDir = join(baseDir, "tls")
  const svcDir = join(root, "services")
  return {
    user: platform === "darwin" ? "_scro" : "scro",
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
    vaultTlsCertPath: join(tlsDir, "vault.crt"),
    vaultTlsKeyPath: join(tlsDir, "vault.key"),
    uiTlsCertPath: join(tlsDir, "ui.crt"),
    uiTlsKeyPath: join(tlsDir, "ui.key"),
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

const seedHealthyInstall = (paths: LaptopPaths) => {
  mkdirSync(paths.baseDir, { recursive: true, mode: 0o755 })
  for (const dir of [paths.proxyDataDir, paths.gateDataDir, paths.runDir, paths.tlsDir]) {
    mkdirSync(dir, { recursive: true, mode: 0o700 })
    chmodSync(dir, 0o700)
  }
  mkdirSync(join(paths.proxyServicePath, ".."), { recursive: true, mode: 0o755 })
  writeFileSync(paths.launchConfigPath, JSON.stringify({ version: 1 }), { mode: 0o644 })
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
  // Place sentinel secrets in 0600 files that doctor must never read or print.
  writeFileSync(paths.seamSecretPath, "SENTINEL_SEAM_SECRET_VALUE\n", { mode: 0o600 })
  writeFileSync(paths.configPath, JSON.stringify({ secret: "SENTINEL_CONFIG_VALUE" }), { mode: 0o600 })
  writeFileSync(paths.vaultTlsKeyPath, "SENTINEL_TLS_KEY_VALUE\n", { mode: 0o600 })
}

const machine = { home: "/tmp/unused-home", env: {} }

describe("laptopNotes (passive scro doctor checks)", () => {
  it.effect("returns no findings when no laptop deployment is installed", () =>
    Effect.gen(function* () {
      const root = makeTempDir("scro-doc-laptop-none-")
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
      const root = makeTempDir("scro-doc-laptop-linux-ok-")
      const paths = makePaths(root, "linux")
      seedHealthyInstall(paths)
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
      const root = makeTempDir("scro-doc-laptop-darwin-ok-")
      const paths = makePaths(root, "darwin")
      seedHealthyInstall(paths)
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
      const root = makeTempDir("scro-doc-laptop-linux-bad-")
      const paths = makePaths(root, "linux")
      seedHealthyInstall(paths)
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
    }),
  )

  it.effect("flags symlinked units and symlinked data dirs and skips tmutil on symlinked dirs", () =>
    Effect.gen(function* () {
      const root = makeTempDir("scro-doc-laptop-symlinks-")
      const paths = makePaths(root, "darwin")
      seedHealthyInstall(paths)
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

      assert.strictEqual(notes.length, 2)
      assert.deepStrictEqual(checkedDirs, [paths.gateDataDir])
      const text = JSON.stringify(notes)
      assert.include(text, "directory path is a symlink")
      assert.include(text, "unit is a symlink")
      assert.include(text, "sudo scro setup laptop --upgrade --bundle <dir>")
      assert.notInclude(text, "chmod 0644")
      assert.notInclude(text, "chmod 0700")
    }),
  )

  it.effect("flags Time Machine [Included] dirs and missing sandbox-exec on macOS, handling tmutil spawn errors cleanly", () =>
    Effect.gen(function* () {
      const root = makeTempDir("scro-doc-laptop-darwin-bad-")
      const paths = makePaths(root, "darwin")
      seedHealthyInstall(paths)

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
