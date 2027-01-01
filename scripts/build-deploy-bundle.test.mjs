// Tests scripts/build-deploy-bundle.mjs on this checkout. The Compose test needs docker compose.

import assert from "node:assert/strict"
import { execFile, execFileSync } from "node:child_process"
import fs from "node:fs"
import os from "node:os"
import path from "node:path"
import { test } from "node:test"
import { fileURLToPath } from "node:url"
import { promisify } from "node:util"
import { BUNDLED, LEFT_OUT, buildBundle } from "./build-deploy-bundle.mjs"

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..")
const tag = "v9.8.7"
const epoch = 1_700_000_000
const images = {
  proxy: `ghcr.io/dsfaccini/scro-proxy:9.8.7@sha256:${"a".repeat(64)}`,
  gate: `ghcr.io/dsfaccini/scro-gate:9.8.7@sha256:${"b".repeat(64)}`,
}
const facts = ["gate/apps/web/src/server/db/migrations", "proxy/internal/store/store.go"]
const run = (command, args, options = {}) => execFileSync(command, args, { encoding: "utf8", ...options })

const tempDir = (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "scro-bundle-"))
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }))
  return dir
}

/** Writes the bundle into a temp directory and unpacks it with the system's tar, as a deployment does. */
const unpacked = (t) => {
  const dir = tempDir(t)
  const bundle = buildBundle({ root, tag, images, epoch })
  fs.writeFileSync(path.join(dir, bundle.name), bundle.archive)
  fs.writeFileSync(path.join(dir, `${bundle.name}.sha256`), bundle.checksum)
  run("tar", ["-xzf", bundle.name], { cwd: dir })
  return { dir, bundle, deploy: path.join(dir, "scro/gate/deploy") }
}

/** A copy of the files the bundle reads, so a test can change them. */
const copyOfInputs = (t) => {
  const dir = tempDir(t)
  for (const name of [...BUNDLED, ...facts]) fs.cpSync(path.join(root, name), path.join(dir, name), { recursive: true })
  return dir
}

test("every file of gate/deploy/ is either bundled or left out for a stated reason", () => {
  const tracked = run("git", ["ls-files", "--cached", "--others", "--exclude-standard", "gate/deploy"], { cwd: root }).trim().split("\n").sort()
  const listed = [...BUNDLED.filter((name) => name.startsWith("gate/deploy/")), ...LEFT_OUT.keys()].sort()
  assert.deepEqual(listed, tracked)
})

test("every deployment runs one Caddy, pinned by the same digest", () => {
  const digests = [
    "gate/deploy/compose.yml",
    "gate/deploy/caddy-dns/Dockerfile",
    "gate/deploy/railway/caddy.Dockerfile",
    "gate/deploy/fly/deploy.sh",
    "image/build-image.sh",
  ].map((name) => {
    const pins = [...fs.readFileSync(path.join(root, name), "utf8").matchAll(/\bcaddy(?::[\d.]+)?@(sha256:[0-9a-f]{64})/g)]
    assert.equal(pins.length, 1, name)
    return pins[0][1]
  })
  assert.equal(new Set(digests).size, 1, digests.join("\n"))
})

test("the bytes do not depend on the checkout's file times, umask or location", (t) => {
  const copy = copyOfInputs(t)
  for (const name of BUNDLED) {
    const file = path.join(copy, name)
    const executable = (fs.statSync(path.join(root, name)).mode & 0o100) !== 0
    fs.chmodSync(file, executable ? 0o700 : 0o600)
    fs.utimesSync(file, 1, 1)
  }
  const first = buildBundle({ root, tag, images, epoch })
  const second = buildBundle({ root: copy, tag, images, epoch })
  assert.ok(first.archive.equals(second.archive))
  assert.equal(first.checksum, second.checksum)
})

test("the archive holds the listed files, owned by root, at the given time", (t) => {
  const { dir, bundle } = unpacked(t)
  const files = run("tar", ["-tzf", bundle.name], { cwd: dir }).trim().split("\n").filter((name) => !name.endsWith("/"))
  assert.deepEqual(files.sort(), [...BUNDLED, "gate/deploy/release.json"].map((name) => `scro/${name}`).sort())
  for (const line of run("tar", ["--numeric-owner", "-tvzf", bundle.name], { cwd: dir, env: { ...process.env, TZ: "UTC" } }).trim().split("\n")) {
    assert.match(line, /^(drwxr-xr-x|-rwxr-xr-x|-rw-r--r--) +0(\/| +0 +)/)
    assert.match(line, /2023/)
  }
  for (const name of BUNDLED) {
    const mode = (file) => fs.statSync(file).mode & 0o100
    assert.equal(mode(path.join(dir, "scro", name)), mode(path.join(root, name)), name)
    if (name !== "gate/deploy/compose.yml") {
      assert.ok(fs.readFileSync(path.join(dir, "scro", name)).equals(fs.readFileSync(path.join(root, name))), name)
    }
  }
})

test("the checksum file verifies the bundle and refuses a changed one", (t) => {
  const { dir, bundle } = unpacked(t)
  const check = () => run("shasum", ["-a", "256", "-c", `${bundle.name}.sha256`], { cwd: dir, stdio: "pipe" })
  assert.match(check(), /OK/)
  fs.appendFileSync(path.join(dir, bundle.name), "x")
  assert.throws(check)
})

test("release.json carries what the host kit's rollback compares", (t) => {
  const { deploy } = unpacked(t)
  const release = JSON.parse(fs.readFileSync(path.join(deploy, "release.json"), "utf8"))
  assert.equal(release.version, tag)
  assert.deepEqual(release.images, images)
  assert.deepEqual(release.gateMigrations, fs.readdirSync(path.join(root, facts[0])).sort())
  assert.match(fs.readFileSync(path.join(root, facts[1]), "utf8"), new RegExp(`const stateVersion = ${release.proxyStateVersion}\\b`))
  assert.match(fs.readFileSync(path.join(root, facts[1]), "utf8"), new RegExp(`const baseStateVersion = ${release.proxyBaseStateVersion}\\b`))
})

test("Compose runs the pinned images and builds neither, on both network models", async (t) => {
  const { deploy } = unpacked(t)
  const env = { ...process.env, SCRO_TAILNET_IP: "100.64.0.7", SCRO_GATE_SEAM_SECRET: "test-only-0123456789abcdef0123456789abcdef" }
  const base = ["compose", "--env-file", ".env.example", "-f", "compose.yml"]
  const overlays = [[], ["-f", "tailnet.yml"], ["-f", "admission-fence/compose.r21.yml"], ["-f", "small-vm.yml"]]
  const rendered = await Promise.all(
    overlays.map((overlay) => promisify(execFile)("docker", [...base, ...overlay, "config", "--format", "json"], { cwd: deploy, env })),
  )
  for (const { stdout } of rendered) {
    const { services } = JSON.parse(stdout)
    for (const service of ["proxy", "gate"]) {
      assert.equal(services[service].image, images[service])
      assert.equal(services[service].build, undefined)
    }
  }
})

test("refuses a tag or image that would not pin this release", () => {
  const build = (change) => () => buildBundle({ root, tag, images, epoch, ...change })
  assert.throws(build({ tag: "9.8.7" }), /the tag must be/)
  assert.throws(build({ tag: "v9.8.7-rc.0" }), /the tag must be/)
  assert.throws(build({ tag: "v9.8.8" }), /the proxy image must be/)
  assert.throws(build({ images: { ...images, gate: "ghcr.io/dsfaccini/scro-gate:9.8.7" } }), /the gate image must be/)
  assert.throws(build({ images: { proxy: images.gate, gate: images.proxy } }), /the proxy image must be/)
  assert.throws(build({ epoch: Number.NaN }), /the entry time/)
})

test("CLI writes the bundle and checksum for an RC tag and verifies with shasum", (t) => {
  const outDir = tempDir(t)
  const rcTag = "v9.8.7-rc.1"
  const rcProxy = `ghcr.io/dsfaccini/scro-proxy:9.8.7-rc.1@sha256:${"c".repeat(64)}`
  const rcGate = `ghcr.io/dsfaccini/scro-gate:9.8.7-rc.1@sha256:${"d".repeat(64)}`
  const script = path.join(root, "scripts/build-deploy-bundle.mjs")
  const stdout = run(
    process.execPath,
    [script, "--tag", rcTag, "--proxy-image", rcProxy, "--gate-image", rcGate, "--out", outDir],
    { cwd: root, env: { ...process.env, SOURCE_DATE_EPOCH: String(epoch) } },
  )
  const name = `scro-deploy-${rcTag}.tar.gz`
  assert.match(stdout, new RegExp(`^[0-9a-f]{64}  ${name}\\n$`))
  assert.match(run("shasum", ["-a", "256", "-c", `${name}.sha256`], { cwd: outDir }), /OK/)
})

test("refuses a tree it cannot pin or describe", (t) => {
  const copy = copyOfInputs(t)
  const build = () => buildBundle({ root: copy, tag, images, epoch })
  const change = (name, from, to) => {
    const file = path.join(copy, name)
    const text = fs.readFileSync(file, "utf8")
    fs.writeFileSync(file, text.replace(from, to))
    return () => fs.writeFileSync(file, text)
  }
  const restore = change("gate/deploy/compose.yml", "scro-gate:unreleased", "scro-gate:1.0.0")
  assert.throws(build, /scro-gate:unreleased exactly once/)
  restore()
  change(facts[1], "const stateVersion", "const otherVersion")
  assert.throws(build, /stateVersion/)
})
