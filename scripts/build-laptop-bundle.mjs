#!/usr/bin/env node
// Builds a reproducible, self-contained laptop release bundle:
//   scro-laptop-<version>-<platform>.tar.gz
//   release-manifest.json
//   SHA256SUMS
//
// The tarball extracts directly into a root-owned bundle directory ready for
// `sudo scro setup laptop --bundle <dir> --gate-runtime <node>`:
//   scro-proxy
//   gate/package.json
//   gate/dist/...
//   gate/node_modules/... (symlink-free hoisted production closure of @scro/web)
//   release-manifest.json
//
// Usage:
//   node scripts/build-laptop-bundle.mjs \
//     --version v0.15.0 \
//     --platform darwin-arm64 \
//     --proxy-bin /path/to/scro-proxy \
//     [--gate-dir /path/to/prebuilt-gate-dir] \
//     [--max-state-version N] \
//     --out /path/to/out
//
// SOURCE_DATE_EPOCH sets every entry's mtime; unset, it uses the checked-out commit time.
// Zero external dependencies.

import { execFileSync } from "node:child_process"
import { createHash } from "node:crypto"
import fs from "node:fs"
import os from "node:os"
import path from "node:path"
import { fileURLToPath } from "node:url"
import { parseArgs } from "node:util"
import { gzipSync } from "node:zlib"

const defaultRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..")

const VALID_PLATFORMS = new Set(["darwin-arm64", "darwin-x64", "linux-x64", "linux-arm64"])
const VERSION_PATTERN = /^v\d+\.\d+\.\d+(-rc\.[1-9]\d*)?$/

const WORKSPACE_MANIFESTS = [
  "package.json",
  "bun.lock",
  "packages/core/package.json",
  "apps/web/package.json",
  "apps/cli/package.json",
  "e2e/package.json",
  "scripts/canary/package.json",
]

const fail = (message) => {
  throw new Error(message)
}

const sha256Hex = (bytes) => createHash("sha256").update(bytes).digest("hex")

/** Reads `const stateVersion = N` from `proxy/internal/store/store.go`. */
export const readProxyStateVersion = (root) => {
  const storePath = path.join(root, "proxy/internal/store/store.go")
  const source = fs.readFileSync(storePath, "utf8")
  const match = /^\s*const\s+stateVersion\s*=\s*(\d+)\b/m.exec(source)
  if (match === null) fail("could not read stateVersion in proxy/internal/store/store.go")
  const value = Number(match[1])
  if (!Number.isSafeInteger(value) || value < 1) fail(`invalid stateVersion in ${storePath}: ${match[1]}`)
  return value
}

/** Reads sorted gate migration filenames from `gate/apps/web/src/server/db/migrations`. */
export const readGateMigrations = (root) => {
  const migrationsDir = path.join(root, "gate/apps/web/src/server/db/migrations")
  const migrations = fs
    .readdirSync(migrationsDir, { withFileTypes: true })
    .filter((entry) => entry.isFile())
    .map((entry) => entry.name)
    .sort()
  if (migrations.length === 0) fail(`no gate migrations in ${migrationsDir}`)
  return migrations
}

const octal = (value, width) => value.toString(8).padStart(width - 1, "0") + "\0"

const formatPaxRecord = (key, value) => {
  const payload = ` ${key}=${value}\n`
  let len = Buffer.byteLength(payload) + 1
  while (true) {
    const line = `${len}${payload}`
    const actual = Buffer.byteLength(line)
    if (actual === len) return Buffer.from(line, "utf8")
    len = actual
  }
}

const splitUstarPath = (fullPath) => {
  if (Buffer.byteLength(fullPath) <= 100) {
    return { name: fullPath, prefix: "" }
  }
  const slashPositions = []
  for (let i = 0; i < fullPath.length; i++) {
    if (fullPath[i] === "/") slashPositions.push(i)
  }
  for (let i = slashPositions.length - 1; i >= 0; i--) {
    const split = slashPositions[i]
    const prefix = fullPath.slice(0, split)
    const name = fullPath.slice(split + 1)
    if (
      name.length > 0 &&
      Buffer.byteLength(name) <= 100 &&
      Buffer.byteLength(prefix) <= 155
    ) {
      return { name, prefix }
    }
  }
  return null
}

const makeTarHeader = ({ name, prefix, mode, size, epoch, typeflag }) => {
  const header = Buffer.alloc(512)
  header.write(name, 0)
  header.write(octal(mode, 8), 100)
  header.write(octal(0, 8), 108)
  header.write(octal(0, 8), 116)
  header.write(octal(size, 12), 124)
  header.write(octal(epoch, 12), 136)
  header.write(" ".repeat(8), 148)
  header.write(typeflag, 156)
  header.write("ustar\0" + "00", 257)
  header.write("root", 265)
  header.write("root", 297)
  if (prefix !== "") {
    header.write(prefix, 345)
  }
  const sum = header.reduce((total, byte) => total + byte, 0)
  header.write(sum.toString(8).padStart(6, "0") + "\0 ", 148)
  return header
}

const pad512 = (buf) => {
  const rem = buf.length % 512
  return rem === 0 ? buf : Buffer.concat([buf, Buffer.alloc(512 - rem)])
}

/** One deterministic ustar entry, emitting a POSIX PAX extended header when path exceeds ustar limits. */
const tarEntry = ({ name, content, executable, directory }, epoch) => {
  const parts = []
  const split = splitUstarPath(name)
  let headerName
  let headerPrefix
  if (split !== null) {
    headerName = split.name
    headerPrefix = split.prefix
  } else {
    const paxData = formatPaxRecord("path", name)
    const fallbackName = `PaxHeader/${sha256Hex(Buffer.from(name, "utf8")).slice(0, 32)}`
    parts.push(
      makeTarHeader({
        name: fallbackName,
        prefix: "",
        mode: 0o644,
        size: paxData.length,
        epoch,
        typeflag: "x",
      }),
      pad512(paxData),
    )
    const base = path.posix.basename(name.replace(/\/$/, ""))
    headerName = Buffer.byteLength(base) <= 99 ? base : sha256Hex(Buffer.from(name, "utf8")).slice(0, 32)
    headerPrefix = ""
  }
  parts.push(
    makeTarHeader({
      name: headerName,
      prefix: headerPrefix,
      mode: executable || directory ? 0o755 : 0o644,
      size: content.length,
      epoch,
      typeflag: directory ? "5" : "0",
    }),
  )
  if (content.length > 0) parts.push(pad512(content))
  return Buffer.concat(parts)
}

/** Collects all regular files and directories under `srcDir` into `files`, refusing symlinks. */
const collectTree = (srcDir, destPrefix, files, options = {}) => {
  const skipTopLevel = options.skipTopLevel ?? new Set()
  const walk = (currentDir, currentPrefix, isRoot) => {
    const entries = fs.readdirSync(currentDir, { withFileTypes: true }).sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0))
    for (const entry of entries) {
      if (isRoot && skipTopLevel.has(entry.name)) continue
      const fullPath = path.join(currentDir, entry.name)
      const archivePath = `${currentPrefix}/${entry.name}`
      const st = fs.lstatSync(fullPath)
      if (st.isSymbolicLink()) {
        fail(`unexpected symlink in laptop bundle input: ${fullPath}`)
      }
      if (st.isDirectory()) {
        walk(fullPath, archivePath, false)
      } else if (st.isFile()) {
        files.set(archivePath, {
          content: fs.readFileSync(fullPath),
          executable: (st.mode & 0o100) !== 0,
        })
      } else {
        fail(`unexpected non-regular entry in laptop bundle input: ${fullPath}`)
      }
    }
  }
  walk(srcDir, destPrefix, true)
}

/**
 * Stages a self-contained, symlink-free `gate/` directory using a temporary
 * hoisted production install of `@scro/web` from `gate/bun.lock`.
 */
const stageProductionGateFromRepo = (root, tempDir, version) => {
  const gateRoot = path.join(root, "gate")
  const webDistDir = path.join(gateRoot, "apps/web/dist")
  // Always rebuild with SCRO_BUILD_VERSION so both server and client bundles
  // carry the exact release tag instead of falling back to "dev".
  execFileSync("bun", ["run", "--filter", "@scro/web", "build"], {
    cwd: gateRoot,
    env: { ...process.env, SCRO_BUILD_VERSION: version },
    stdio: "inherit",
  })
  const installStage = path.join(tempDir, "gate-prod-install")
  fs.mkdirSync(installStage, { recursive: true })
  for (const rel of WORKSPACE_MANIFESTS) {
    const dst = path.join(installStage, rel)
    fs.mkdirSync(path.dirname(dst), { recursive: true })
    fs.copyFileSync(path.join(gateRoot, rel), dst)
  }
  execFileSync(
    "bun",
    ["install", "--frozen-lockfile", "--production", "--filter", "@scro/web", "--ignore-scripts", "--linker=hoisted"],
    { cwd: installStage, stdio: "pipe" },
  )
  const webNodeModules = path.join(installStage, "apps/web/node_modules")
  if (fs.existsSync(webNodeModules) && fs.readdirSync(webNodeModules).length > 0) {
    fail("expected hoisted production install with empty apps/web/node_modules")
  }
  return {
    packageJsonPath: path.join(gateRoot, "apps/web/package.json"),
    distDir: webDistDir,
    nodeModulesDir: path.join(installStage, "node_modules"),
    skipNodeModulesTopLevel: new Set([".bin", "@scro"]),
  }
}

/**
 * Builds the deterministic laptop release archive, release manifest, and SHA256SUMS.
 */
export const buildLaptopBundle = ({
  root = defaultRoot,
  version,
  platform,
  proxyBin,
  gateDir,
  maxStateVersion,
  epoch,
}) => {
  if (!VERSION_PATTERN.test(version)) fail(`--version must be vX.Y.Z or vX.Y.Z-rc.N, not ${version}`)
  if (!VALID_PLATFORMS.has(platform)) fail(`--platform must be one of ${[...VALID_PLATFORMS].join(", ")}, not ${platform}`)
  if (!Number.isSafeInteger(epoch) || epoch <= 0) fail("the entry time must be a positive number of seconds")
  if (!proxyBin || !fs.existsSync(proxyBin) || !fs.lstatSync(proxyBin).isFile()) {
    fail(`--proxy-bin must point to a regular file: ${proxyBin}`)
  }

  const resolvedMaxStateVersion = maxStateVersion ?? readProxyStateVersion(root)
  if (!Number.isSafeInteger(resolvedMaxStateVersion) || resolvedMaxStateVersion < 1) {
    fail(`--max-state-version must be a positive integer, not ${resolvedMaxStateVersion}`)
  }
  const gateMigrations = readGateMigrations(root)

  const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), "scro-laptop-build-"))
  try {
    const files = new Map()
    const proxyBytes = fs.readFileSync(proxyBin)
    files.set("scro-proxy", { content: proxyBytes, executable: true })

    let gateSources
    if (gateDir !== undefined) {
      const distDir = path.join(gateDir, "dist")
      const serverEntry = path.join(distDir, "server/server.js")
      const nodeModulesDir = path.join(gateDir, "node_modules")
      const packageJsonPath = path.join(gateDir, "package.json")
      if (!fs.existsSync(serverEntry)) fail(`--gate-dir is missing dist/server/server.js: ${gateDir}`)
      if (!fs.existsSync(nodeModulesDir)) fail(`--gate-dir is missing node_modules/: ${gateDir}`)
      if (!fs.existsSync(packageJsonPath)) fail(`--gate-dir is missing package.json: ${gateDir}`)
      gateSources = {
        packageJsonPath,
        distDir,
        nodeModulesDir,
        skipNodeModulesTopLevel: new Set([".bin", "@scro"]),
      }
    } else {
      gateSources = stageProductionGateFromRepo(root, tempDir, version)
    }

    const pkgStat = fs.lstatSync(gateSources.packageJsonPath)
    if (!pkgStat.isFile()) fail(`gate package.json is not a regular file: ${gateSources.packageJsonPath}`)
    files.set("gate/package.json", {
      content: fs.readFileSync(gateSources.packageJsonPath),
      executable: false,
    })

    collectTree(gateSources.distDir, "gate/dist", files)
    collectTree(gateSources.nodeModulesDir, "gate/node_modules", files, {
      skipTopLevel: gateSources.skipNodeModulesTopLevel,
    })

    const gateEntry = files.get("gate/dist/server/server.js")
    if (gateEntry === undefined) fail("gate/dist/server/server.js missing from staged bundle")

    const manifest = {
      version,
      platform,
      proxy_sha256: sha256Hex(proxyBytes),
      gate_entry_sha256: sha256Hex(gateEntry.content),
      gate_migrations: gateMigrations,
      max_state_version: resolvedMaxStateVersion,
    }
    const manifestBytes = Buffer.from(JSON.stringify(manifest, null, 2) + "\n", "utf8")
    files.set("release-manifest.json", { content: manifestBytes, executable: false })

    const directories = new Set()
    for (const fileName of files.keys()) {
      for (let dir = path.posix.dirname(fileName); dir !== "."; dir = path.posix.dirname(dir)) {
        directories.add(dir)
      }
    }
    const entries = [
      ...[...directories].map((dir) => ({ name: `${dir}/`, content: Buffer.alloc(0), directory: true, executable: false })),
      ...[...files].map(([name, file]) => ({ name, content: file.content, directory: false, executable: file.executable })),
    ].sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0))

    const tar = Buffer.concat([...entries.map((entry) => tarEntry(entry, epoch)), Buffer.alloc(1024)])
    const archive = gzipSync(tar, { level: 9 })
    archive[9] = 255 // Deterministic OS byte ("unknown").
    const archiveName = `scro-laptop-${version}-${platform}.tar.gz`
    const manifestName = "release-manifest.json"
    const checksumLines = [
      [manifestName, sha256Hex(manifestBytes)],
      [archiveName, sha256Hex(archive)],
    ]
      .sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0))
      .map(([name, hash]) => `${hash}  ${name}\n`)
      .join("")

    return {
      archiveName,
      archive,
      manifestName,
      manifestBytes,
      manifest,
      checksums: checksumLines,
    }
  } finally {
    fs.rmSync(tempDir, { recursive: true, force: true })
  }
}

const main = () => {
  const { values } = parseArgs({
    options: {
      version: { type: "string" },
      tag: { type: "string" },
      platform: { type: "string" },
      "proxy-bin": { type: "string" },
      "gate-dir": { type: "string" },
      "max-state-version": { type: "string" },
      out: { type: "string" },
    },
  })
  const version = values.version ?? values.tag
  const { platform, "proxy-bin": proxyBin, "gate-dir": gateDir, "max-state-version": maxStateRaw, out } = values
  if (!version || !platform || !proxyBin || !out) {
    fail("usage: build-laptop-bundle.mjs --version vX.Y.Z --platform PLATFORM --proxy-bin PATH [--gate-dir DIR] [--max-state-version N] --out DIR")
  }
  const maxStateVersion = maxStateRaw === undefined ? undefined : Number(maxStateRaw)
  if (maxStateRaw !== undefined && (!Number.isSafeInteger(maxStateVersion) || maxStateVersion < 1)) {
    fail(`--max-state-version must be a positive integer, not ${maxStateRaw}`)
  }
  const seconds =
    process.env.SOURCE_DATE_EPOCH ??
    execFileSync("git", ["log", "-1", "--format=%ct"], { cwd: defaultRoot, encoding: "utf8" }).trim()
  const bundle = buildLaptopBundle({
    root: defaultRoot,
    version,
    platform,
    proxyBin,
    gateDir,
    maxStateVersion,
    epoch: Number(seconds),
  })
  fs.mkdirSync(out, { recursive: true })
  fs.writeFileSync(path.join(out, bundle.archiveName), bundle.archive)
  fs.writeFileSync(path.join(out, bundle.manifestName), bundle.manifestBytes)
  fs.writeFileSync(path.join(out, "SHA256SUMS"), bundle.checksums)
  process.stdout.write(bundle.checksums)
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  try {
    main()
  } catch (error) {
    console.error(`build-laptop-bundle: ${error instanceof Error ? error.message : error}`)
    process.exit(1)
  }
}
