// Tests scripts/build-laptop-bundle.mjs: deterministic output, long-path tar
// handling, zero symlinks, manifest/checksum accuracy, and a live clean-host
// Node 24 boot from an extracted bundle outside the repo with zero parent
// node_modules.

import assert from "node:assert/strict"
import { execFileSync, spawn } from "node:child_process"
import { createHash } from "node:crypto"
import fs from "node:fs"
import http from "node:http"
import net from "node:net"
import os from "node:os"
import path from "node:path"
import { test } from "node:test"
import { fileURLToPath } from "node:url"
import { buildLaptopBundle, readGateMigrations, readProxyStateVersion } from "./build-laptop-bundle.mjs"

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..")
const version = "v0.14.0"
const platform = "darwin-arm64"
const epoch = 1_700_000_000

const run = (command, args, options = {}) => execFileSync(command, args, { encoding: "utf8", ...options })

const makeTempDir = (t, prefix = "scro-lb-") => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix))
  fs.chmodSync(dir, 0o700)
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }))
  return dir
}

const makeShortTempDir = (t) => {
  // Keep Unix domain socket paths well below the 103-byte sun_path limit on macOS.
  const dir = fs.mkdtempSync("/tmp/slb-")
  fs.chmodSync(dir, 0o700)
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }))
  return dir
}

const makeSyntheticGateDir = (t, extraLongPath = false) => {
  const dir = makeTempDir(t, "scro-lb-gate-")
  fs.mkdirSync(path.join(dir, "dist/server"), { recursive: true })
  fs.mkdirSync(path.join(dir, "dist/client"), { recursive: true })
  fs.mkdirSync(path.join(dir, "node_modules/fake-pkg"), { recursive: true })
  fs.writeFileSync(path.join(dir, "package.json"), JSON.stringify({ name: "gate-test", type: "module" }) + "\n")
  fs.writeFileSync(path.join(dir, "dist/server/server.js"), "console.log('ok')\n")
  fs.writeFileSync(path.join(dir, "dist/client/index.html"), "<html></html>\n")
  fs.writeFileSync(path.join(dir, "node_modules/fake-pkg/index.js"), "export const ok = true\n")
  if (extraLongPath) {
    const deepDir = path.join(
      dir,
      "node_modules",
      "a-very-long-package-directory-name-segment-one",
      "nested-directory-segment-two",
      "nested-directory-segment-three",
      "nested-directory-segment-four",
      "nested-directory-segment-five",
      "nested-directory-segment-six",
    )
    fs.mkdirSync(deepDir, { recursive: true })
    fs.writeFileSync(
      path.join(deepDir, "extremely-long-runtime-module-filename-exceeding-ustar-limits-completely.mjs"),
      "export default 1\n",
    )
  }
  return dir
}

const findFreePort = () =>
  new Promise((resolve, reject) => {
    const server = net.createServer()
    server.on("error", reject)
    server.listen(0, "127.0.0.1", () => {
      const addr = server.address()
      const port = typeof addr === "object" && addr !== null ? addr.port : 0
      server.close(() => resolve(port))
    })
  })

const fetchUnix = (socketPath, reqPath, headers = {}) =>
  new Promise((resolve, reject) => {
    const req = http.request({ socketPath, path: reqPath, method: "GET", headers, timeout: 3000 }, (res) => {
      const chunks = []
      res.on("data", (chunk) => chunks.push(chunk))
      res.on("end", () => resolve({ status: res.statusCode ?? 0, body: Buffer.concat(chunks).toString("utf8") }))
    })
    req.on("timeout", () => req.destroy(new Error("unix health check timed out")))
    req.on("error", reject)
    req.end()
  })

const fetchTcp = (port, reqPath) =>
  new Promise((resolve, reject) => {
    const req = http.request({ host: "127.0.0.1", port, path: reqPath, method: "GET", timeout: 3000 }, (res) => {
      const chunks = []
      res.on("data", (chunk) => chunks.push(chunk))
      res.on("end", () => resolve({ status: res.statusCode ?? 0, body: Buffer.concat(chunks).toString("utf8") }))
    })
    req.on("timeout", () => req.destroy(new Error("tcp health check timed out")))
    req.on("error", reject)
    req.end()
  })

const assertNoSymlinks = (dir) => {
  const walk = (cur) => {
    for (const entry of fs.readdirSync(cur, { withFileTypes: true })) {
      const full = path.join(cur, entry.name)
      const st = fs.lstatSync(full)
      assert.equal(st.isSymbolicLink(), false, `unexpected symlink in extracted bundle: ${full}`)
      if (st.isDirectory()) walk(full)
    }
  }
  walk(dir)
}

test("buildLaptopBundle is deterministic, handles long paths via ustar/PAX, and verifies SHA256SUMS", (t) => {
  const work = makeTempDir(t)
  const proxyBin = path.join(work, "scro-proxy")
  fs.writeFileSync(proxyBin, "proxy-binary-bytes", { mode: 0o755 })
  const gateDir = makeSyntheticGateDir(t, true)

  const first = buildLaptopBundle({ root, version, platform, proxyBin, gateDir, epoch })
  // Mutate source mtimes and modes to prove archive bytes do not depend on checkout state.
  fs.utimesSync(proxyBin, 1, 1)
  fs.chmodSync(path.join(gateDir, "dist/server/server.js"), 0o600)
  fs.utimesSync(path.join(gateDir, "dist/server/server.js"), 1, 1)
  const second = buildLaptopBundle({ root, version, platform, proxyBin, gateDir, epoch })

  assert.ok(first.archive.equals(second.archive))
  assert.equal(first.checksums, second.checksums)
  assert.equal(first.manifest.max_state_version, readProxyStateVersion(root))
  assert.equal(first.manifest.proxy_sha256, createHash("sha256").update("proxy-binary-bytes").digest("hex"))
  assert.deepEqual(first.manifest.gate_migrations, readGateMigrations(root))

  const outDir = makeTempDir(t, "scro-lb-out-")
  fs.writeFileSync(path.join(outDir, first.archiveName), first.archive)
  fs.writeFileSync(path.join(outDir, first.manifestName), first.manifestBytes)
  fs.writeFileSync(path.join(outDir, "SHA256SUMS"), first.checksums)
  assert.match(run("shasum", ["-a", "256", "-c", "SHA256SUMS"], { cwd: outDir }), /OK/)

  const extractDir = makeTempDir(t, "scro-lb-extract-")
  run("tar", ["-xzf", path.join(outDir, first.archiveName), "-C", extractDir])
  assertNoSymlinks(extractDir)
  assert.ok(fs.existsSync(path.join(extractDir, "scro-proxy")))
  assert.ok(fs.existsSync(path.join(extractDir, "gate/package.json")))
  assert.ok(fs.existsSync(path.join(extractDir, "gate/dist/server/server.js")))
  assert.ok(fs.existsSync(path.join(extractDir, "gate/node_modules/fake-pkg/index.js")))
  assert.ok(fs.existsSync(path.join(extractDir, "release-manifest.json")))

  const longFile = path.join(
    extractDir,
    "gate/node_modules",
    "a-very-long-package-directory-name-segment-one",
    "nested-directory-segment-two",
    "nested-directory-segment-three",
    "nested-directory-segment-four",
    "nested-directory-segment-five",
    "nested-directory-segment-six",
    "extremely-long-runtime-module-filename-exceeding-ustar-limits-completely.mjs",
  )
  assert.equal(fs.readFileSync(longFile, "utf8"), "export default 1\n")
  // Tamper check.
  fs.appendFileSync(path.join(outDir, first.archiveName), "x")
  assert.throws(() => run("shasum", ["-a", "256", "-c", "SHA256SUMS"], { cwd: outDir, stdio: "pipe" }))
})

test("buildLaptopBundle refuses invalid versions, platforms, missing proxy bin, and symlinks", (t) => {
  const work = makeTempDir(t)
  const proxyBin = path.join(work, "scro-proxy")
  fs.writeFileSync(proxyBin, "proxy")
  const gateDir = makeSyntheticGateDir(t)
  assert.throws(() => buildLaptopBundle({ root, version: "1.0.0", platform, proxyBin, gateDir, epoch }), /--version/)
  assert.throws(() => buildLaptopBundle({ root, version, platform: "windows-x64", proxyBin, gateDir, epoch }), /--platform/)
  assert.throws(() => buildLaptopBundle({ root, version, platform, proxyBin: path.join(work, "nope"), gateDir, epoch }), /--proxy-bin/)
  assert.throws(() => buildLaptopBundle({ root, version, platform, proxyBin, gateDir, maxStateVersion: 0, epoch }), /--max-state-version/)

  fs.symlinkSync(path.join(gateDir, "package.json"), path.join(gateDir, "dist/link.json"))
  assert.throws(() => buildLaptopBundle({ root, version, platform, proxyBin, gateDir, epoch }), /symlink/)
})

const tcpConnectOk = (port, timeoutMs = 1500) =>
  new Promise((resolve) => {
    const socket = net.createConnection({ host: "127.0.0.1", port })
    let settled = false
    const finish = (ok) => {
      if (settled) return
      settled = true
      socket.destroy()
      resolve(ok)
    }
    socket.setTimeout(timeoutMs)
    socket.once("connect", () => finish(true))
    socket.once("timeout", () => finish(false))
    socket.once("error", () => finish(false))
  })

const stopChild = async (child) => {
  if (child === undefined || child.exitCode !== null) return
  child.kill("SIGTERM")
  await new Promise((resolve) => {
    const timer = setTimeout(() => {
      if (child.exitCode === null) child.kill("SIGKILL")
      resolve()
    }, 3000)
    child.once("exit", () => {
      clearTimeout(timer)
      resolve()
    })
  })
}

const generateSelfSignedTls = (dir, host) => {
  const versionDir = path.join(dir, "vault-v1")
  const currentLink = path.join(dir, "vault-current")
  fs.mkdirSync(versionDir, { recursive: true, mode: 0o700 })
  const certPath = path.join(versionDir, "cert.pem")
  const keyPath = path.join(versionDir, "key.pem")
  run("openssl", [
    "req",
    "-x509",
    "-newkey",
    "ec",
    "-pkeyopt",
    "ec_paramgen_curve:prime256v1",
    "-nodes",
    "-keyout",
    keyPath,
    "-out",
    certPath,
    "-days",
    "1",
    "-subj",
    `/CN=${host}`,
    "-addext",
    `subjectAltName=DNS:${host}`,
  ])
  fs.chmodSync(certPath, 0o644)
  fs.chmodSync(keyPath, 0o600)
  fs.symlinkSync("vault-v1", currentLink)
  return {
    certPath: path.join(currentLink, "cert.pem"),
    keyPath: path.join(currentLink, "key.pem"),
  }
}

test("real repo laptop bundle extracts into empty /tmp dir and boots gate (plus real scro-proxy when SCRO_TEST_PROXY_BIN is set)", async (t) => {
  const outDir = makeTempDir(t, "scro-lb-real-out-")
  const shortDir = makeShortTempDir(t)
  const realProxyBin = process.env.SCRO_TEST_PROXY_BIN
  const proxyBin = realProxyBin || path.join(outDir, "scro-proxy")
  if (!realProxyBin) {
    fs.writeFileSync(proxyBin, "placeholder-proxy-for-gate-boot-test", { mode: 0o755 })
  }
  const bundlePlatform =
    process.platform === "darwin"
      ? process.arch === "arm64"
        ? "darwin-arm64"
        : "darwin-x64"
      : process.arch === "arm64"
        ? "linux-arm64"
        : "linux-x64"

  const script = path.join(root, "scripts/build-laptop-bundle.mjs")
  const stdout = run(
    process.execPath,
    [script, "--version", version, "--platform", bundlePlatform, "--proxy-bin", proxyBin, "--out", outDir],
    { cwd: root, env: { ...process.env, SOURCE_DATE_EPOCH: String(epoch) } },
  )
  assert.match(stdout, /release-manifest\.json/)
  assert.match(stdout, new RegExp(`scro-laptop-${version}-${bundlePlatform}\\.tar\\.gz`))
  assert.match(run("shasum", ["-a", "256", "-c", "SHA256SUMS"], { cwd: outDir }), /OK/)

  const extractDir = path.join(shortDir, "ext")
  fs.mkdirSync(extractDir, { mode: 0o700 })
  run("tar", ["-xzf", path.join(outDir, `scro-laptop-${version}-${bundlePlatform}.tar.gz`), "-C", extractDir])
  assertNoSymlinks(extractDir)

  const manifest = JSON.parse(fs.readFileSync(path.join(extractDir, "release-manifest.json"), "utf8"))
  assert.equal(manifest.max_state_version, readProxyStateVersion(root))

  const runDir = path.join(shortDir, "run")
  const gateDataDir = path.join(shortDir, "gate-data")
  const proxyDataDir = path.join(shortDir, "proxy-data")
  const tlsDir = path.join(shortDir, "tls")
  fs.mkdirSync(runDir, { mode: 0o700 })
  fs.mkdirSync(gateDataDir, { mode: 0o700 })
  fs.mkdirSync(proxyDataDir, { mode: 0o700 })
  fs.mkdirSync(tlsDir, { mode: 0o700 })

  const seamSocket = path.join(runDir, "g.sock")
  const fetchSocket = path.join(runDir, "f.sock")
  const seamSecret = "a".repeat(64)
  const seamSecretFile = path.join(shortDir, "seam.secret")
  fs.writeFileSync(seamSecretFile, `${seamSecret}\n`, { mode: 0o600 })
  fs.chmodSync(seamSecretFile, 0o600)

  const dbPath = path.join(gateDataDir, "scro.db")
  const uiPort = await findFreePort()
  const proxyPort = await findFreePort()
  const vaultPort = await findFreePort()
  const vaultHost = "laptop.example-tailnet.ts.net"
  const serverEntry = path.join(extractDir, "gate/dist/server/server.js")

  const gateChild = spawn(process.execPath, [serverEntry], {
    cwd: extractDir,
    env: {
      PATH: process.env.PATH ?? "/usr/bin:/bin",
      HOME: shortDir,
      NODE_ENV: "production",
      HOST: "127.0.0.1",
      PORT: String(uiPort),
      SCRO_VERSION: manifest.version,
      SCRO_GATE_DEPLOYMENT: "laptop",
      SCRO_GATE_DATABASE: dbPath,
      SCRO_GATE_ORIGIN: `http://scro-gate.localhost:${uiPort}`,
      SCRO_GATE_VAULT_URL: `https://${vaultHost}:${vaultPort}`,
      SCRO_GATE_SEAM_SOCKET: seamSocket,
      ...(realProxyBin ? { SCRO_GATE_PROXY_FETCH_SOCKET: fetchSocket } : {}),
      SCRO_GATE_SEAM_SECRET_FILE: seamSecretFile,
      SCRO_GATE_UI_ONLY: "true",
      SCRO_GATE_TRUST_PROXY: "false",
      SCRO_GATE_COOKIE_FREE_SESSION: "true",
    },
    stdio: ["ignore", "pipe", "pipe"],
  })
  let gateStderr = ""
  gateChild.stderr.on("data", (chunk) => { gateStderr += chunk.toString("utf8") })

  let proxyChild
  let proxyStderr = ""
  if (realProxyBin) {
    const tls = generateSelfSignedTls(tlsDir, vaultHost)
    const extractedProxyBin = path.join(extractDir, "scro-proxy")
    const blockedEndpoints = [
      `127.0.0.1:${vaultPort}`,
      `[::1]:${vaultPort}`,
      `127.0.0.1:${uiPort}`,
      `[::1]:${uiPort}`,
    ].join(",")
    proxyChild = spawn(extractedProxyBin, ["serve"], {
      cwd: extractDir,
      env: {
        PATH: process.env.PATH ?? "/usr/bin:/bin",
        HOME: shortDir,
        SCRO_PROXY_DATA_DIR: proxyDataDir,
        SCRO_PROXY_PROXY_ADDR: `127.0.0.1:${proxyPort}`,
        SCRO_PROXY_VAULT_ADDR: `127.0.0.1:${vaultPort}`,
        SCRO_PROXY_VAULT_TLS_CERT: tls.certPath,
        SCRO_PROXY_VAULT_TLS_KEY: tls.keyPath,
        SCRO_PROXY_GATE_SOCKET: seamSocket,
        SCRO_PROXY_FETCH_SOCKET: fetchSocket,
        SCRO_PROXY_AGENT_HOST: "scro.agent",
        SCRO_PROXY_PROXY_HOSTS: "localhost",
        SCRO_PROXY_PROXY_PORT: String(proxyPort),
        SCRO_PROXY_BLOCKED_ENDPOINTS: blockedEndpoints,
        SCRO_PROXY_VAULT_ORIGIN: `https://${vaultHost}:${vaultPort}`,
        SCRO_PROXY_UI_ORIGIN: `http://scro-gate.localhost:${uiPort}`,
        SCRO_PROXY_SEAM_SECRET_FILE: seamSecretFile,
      },
      stdio: ["ignore", "pipe", "pipe"],
    })
    proxyChild.stderr.on("data", (chunk) => { proxyStderr += chunk.toString("utf8") })
  }

  try {
    let ok = false
    const deadline = Date.now() + 20_000
    while (Date.now() < deadline) {
      if (gateChild.exitCode !== null) {
        throw new Error(`gate server exited early with code ${gateChild.exitCode}: ${gateStderr}`)
      }
      if (proxyChild !== undefined && proxyChild.exitCode !== null) {
        throw new Error(`scro-proxy exited early with code ${proxyChild.exitCode}: ${proxyStderr}`)
      }
      try {
        const res = await fetchTcp(uiPort, "/api/health")
        if (res.status === 200) {
          const healthJson = JSON.parse(res.body)
          assert.equal(healthJson.version, manifest.version, `expected /api/health version ${manifest.version}, got ${res.body}`)
          const seamRes = await fetchUnix(seamSocket, "/v1/status", {
            Authorization: `Bearer ${seamSecret}`,
          })
          assert.equal(seamRes.status, 200, `unexpected seam /v1/status: ${seamRes.status} ${seamRes.body}`)
          const statusJson = JSON.parse(seamRes.body)
          assert.equal(statusJson.version, manifest.version, `expected /v1/status version ${manifest.version}, got ${seamRes.body}`)
          if (realProxyBin) {
            const proxyReady = (await tcpConnectOk(proxyPort)) && (await tcpConnectOk(vaultPort))
            if (!proxyReady) {
              await new Promise((r) => setTimeout(r, 150))
              continue
            }
            const sessionRes = await fetchTcp(uiPort, "/api/session")
            if (sessionRes.status !== 200) {
              await new Promise((r) => setTimeout(r, 150))
              continue
            }
            const sessionJson = JSON.parse(sessionRes.body)
            if (typeof sessionJson.vault !== "string" || sessionJson.vault === "") {
              await new Promise((r) => setTimeout(r, 150))
              continue
            }
            assert.equal(sessionJson.vault, "uninitialized", `expected uninitialized vault state over UDS seam, got ${sessionRes.body}`)
            assert.equal(fs.lstatSync(seamSocket).mode & 0o777, 0o600, "gate seam socket must have mode 0600")
            assert.equal(fs.lstatSync(fetchSocket).mode & 0o777, 0o600, "proxy fetch socket must have mode 0600")
          }
          ok = true
          break
        }
      } catch (err) {
        if (err instanceof assert.AssertionError) throw err
        // Services still starting.
      }
      await new Promise((r) => setTimeout(r, 150))
    }
    assert.equal(
      ok,
      true,
      `extracted bundle did not reach ready state within 20s.\ngate stderr:\n${gateStderr}\nproxy stderr:\n${proxyStderr}`,
    )
  } finally {
    await stopChild(proxyChild)
    await stopChild(gateChild)
  }
})
