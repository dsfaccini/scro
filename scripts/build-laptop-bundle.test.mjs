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

test("real repo laptop bundle extracts into empty /tmp dir and boots Node 24 /api/health 200 with zero parent node_modules", async (t) => {
  const outDir = makeTempDir(t, "scro-lb-real-out-")
  const shortDir = makeShortTempDir(t)
  const proxyBin = path.join(outDir, "scro-proxy")
  fs.writeFileSync(proxyBin, "placeholder-proxy-for-gate-boot-test", { mode: 0o755 })

  const script = path.join(root, "scripts/build-laptop-bundle.mjs")
  const stdout = run(
    process.execPath,
    [script, "--version", version, "--platform", platform, "--proxy-bin", proxyBin, "--out", outDir],
    { cwd: root, env: { ...process.env, SOURCE_DATE_EPOCH: String(epoch) } },
  )
  assert.match(stdout, /release-manifest\.json/)
  assert.match(stdout, new RegExp(`scro-laptop-${version}-${platform}\\.tar\\.gz`))
  assert.match(run("shasum", ["-a", "256", "-c", "SHA256SUMS"], { cwd: outDir }), /OK/)

  const extractDir = path.join(shortDir, "ext")
  fs.mkdirSync(extractDir, { mode: 0o700 })
  run("tar", ["-xzf", path.join(outDir, `scro-laptop-${version}-${platform}.tar.gz`), "-C", extractDir])
  assertNoSymlinks(extractDir)

  const manifest = JSON.parse(fs.readFileSync(path.join(extractDir, "release-manifest.json"), "utf8"))
  assert.equal(manifest.max_state_version, readProxyStateVersion(root))

  const runDir = path.join(shortDir, "run")
  const dataDir = path.join(shortDir, "data")
  fs.mkdirSync(runDir, { mode: 0o700 })
  fs.mkdirSync(dataDir, { mode: 0o700 })
  const seamSocket = path.join(runDir, "g.sock")
  const dbPath = path.join(dataDir, "scro.db")
  const port = await findFreePort()
  const serverEntry = path.join(extractDir, "gate/dist/server/server.js")

  const child = spawn(process.execPath, [serverEntry], {
    cwd: extractDir,
    env: {
      PATH: process.env.PATH ?? "/usr/bin:/bin",
      HOME: shortDir,
      NODE_ENV: "production",
      HOST: "127.0.0.1",
      PORT: String(port),
      SCRO_GATE_DEPLOYMENT: "laptop",
      SCRO_GATE_DATABASE: dbPath,
      SCRO_GATE_ORIGIN: `http://scro-gate.localhost:${port}`,
      SCRO_GATE_VAULT_URL: "https://laptop.example-tailnet.ts.net:8443",
      SCRO_GATE_SEAM_SOCKET: seamSocket,
      SCRO_GATE_SEAM_SECRET: "a".repeat(64),
      SCRO_GATE_UI_ONLY: "true",
      SCRO_GATE_TRUST_PROXY: "false",
      SCRO_GATE_COOKIE_FREE_SESSION: "true",
    },
    stdio: ["ignore", "pipe", "pipe"],
  })
  let stderr = ""
  child.stderr.on("data", (chunk) => { stderr += chunk.toString("utf8") })

  try {
    let ok = false
    const deadline = Date.now() + 15_000
    while (Date.now() < deadline) {
      if (child.exitCode !== null) {
        throw new Error(`gate server exited early with code ${child.exitCode}: ${stderr}`)
      }
      try {
        const res = await fetchTcp(port, "/api/health")
        if (res.status === 200) {
          const healthJson = JSON.parse(res.body)
          assert.equal(healthJson.version, manifest.version, `expected /api/health version ${manifest.version}, got ${res.body}`)
          const seamRes = await fetchUnix(seamSocket, "/v1/status", {
            Authorization: `Bearer ${"a".repeat(64)}`,
          })
          assert.equal(seamRes.status, 200, `unexpected seam /v1/status: ${seamRes.status} ${seamRes.body}`)
          const statusJson = JSON.parse(seamRes.body)
          assert.equal(statusJson.version, manifest.version, `expected /v1/status version ${manifest.version}, got ${seamRes.body}`)
          ok = true
          break
        }
      } catch (err) {
        if (err instanceof assert.AssertionError) throw err
        // Server still starting.
      }
      await new Promise((r) => setTimeout(r, 150))
    }
    assert.equal(ok, true, `gate server did not serve GET /api/health 200 within 15s: ${stderr}`)
  } finally {
    if (child.exitCode === null) {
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
  }
})
