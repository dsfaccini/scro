#!/usr/bin/env node
// Builds a release's deploy bundle: the files a self-hosted deployment runs from, with the release's
// published images pinned by digest, and its checksum file. .github/workflows/images-release.yml runs
// it on a tag, after both images are published. The same tree, arguments and Node version give the
// same bytes: file order, owners, modes and times come from here, not from the checkout.
//
//   node scripts/build-deploy-bundle.mjs --tag v1.2.3 \
//     --proxy-image ghcr.io/dsfaccini/scro-proxy:1.2.3@sha256:<64 hex digits> \
//     --gate-image ghcr.io/dsfaccini/scro-gate:1.2.3@sha256:<64 hex digits> --out <directory>
//
// SOURCE_DATE_EPOCH sets every entry's time; unset, it is the time of the checked-out commit.
// Zero external dependencies.

import { execFileSync } from "node:child_process"
import { createHash } from "node:crypto"
import fs from "node:fs"
import path from "node:path"
import { fileURLToPath } from "node:url"
import { parseArgs } from "node:util"
import { gzipSync } from "node:zlib"

const defaultRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..")

/** Files of gate/deploy/ a deployment runs from, plus the licence texts that go with every copy. */
export const BUNDLED = [
  "LICENSE",
  "NOTICE",
  "gate/deploy/.env.example",
  "gate/deploy/Caddyfile",
  "gate/deploy/admission-fence/Caddyfile.host",
  "gate/deploy/admission-fence/compose.r21.yml",
  "gate/deploy/admission-fence/scro-ingress-fence.service",
  "gate/deploy/caddy-dns/Caddyfile",
  "gate/deploy/caddy-dns/Dockerfile",
  "gate/deploy/compose.yml",
  "gate/deploy/fly/deploy.sh",
  "gate/deploy/host/cloud-init.tailnet.yaml",
  "gate/deploy/host/cloud-init.yaml",
  "gate/deploy/host/scro-host",
  "gate/deploy/host/tailnet-guard",
  "gate/deploy/host/tailnet-policy.hujson",
  "gate/deploy/host/upgrade-notice.py",
  "gate/deploy/host/wait-tailnet",
  "gate/deploy/proxy-gate.env.example",
  "gate/deploy/small-vm.yml",
  "gate/deploy/tailnet.yml",
]

/** The other files of gate/deploy/, each with why the bundle leaves it out. The test fails on a new file in neither list. */
export const LEFT_OUT = new Map([
  ["gate/deploy/.dockerignore", "for railway/caddy.Dockerfile's context"],
  ["gate/deploy/admission-fence/README.md", "a guide; the docs hold it"],
  ["gate/deploy/compose.build.yml", "builds from source; its absence tells the host kit to pull"],
  ["gate/deploy/fly/deploy.test.sh", "a test"],
  ["gate/deploy/host/scro-host.test.sh", "a test"],
  ["gate/deploy/host/upgrade-notice.test.py", "a test"],
  ["gate/deploy/railway/caddy.Dockerfile", "Railway builds from a checkout"],
  ["gate/deploy/railway/overview.md", "Railway's template"],
  ["gate/deploy/railway/template.json", "Railway's template"],
  ["gate/deploy/run-local.sh", "runs from source, for development"],
])

const COMPOSE = "gate/deploy/compose.yml"
const RELEASE = "gate/deploy/release.json"
const SERVICES = ["proxy", "gate"]

const fail = (message) => {
  throw new Error(message)
}

const checkImage = (service, tag, image) => {
  const version = tag.slice(1).replaceAll(".", "\\.")
  const pattern = new RegExp(`^ghcr\\.io/[a-z0-9-]+/scro-${service}:${version}@sha256:[0-9a-f]{64}$`)
  if (!pattern.test(image)) fail(`the ${service} image must be ghcr.io/<owner>/scro-${service}:${tag.slice(1)}@sha256:<digest>, not ${image}`)
}

const pinImages = (compose, images) => {
  let out = compose
  for (const service of SERVICES) {
    const unreleased = new RegExp(`^( +image: )ghcr\\.io/dsfaccini/scro-${service}:unreleased$`, "gm")
    if ([...out.matchAll(unreleased)].length !== 1) fail(`${COMPOSE} must name scro-${service}:unreleased exactly once`)
    out = out.replace(unreleased, (_, key) => key + images[service])
  }
  return out
}

/** What the host kit reads from source in a source tree: rollback compares the migrations and the state version. */
const releaseFacts = (root, tag, images) => {
  const migrationsDir = path.join(root, "gate/apps/web/src/server/db/migrations")
  const gateMigrations = fs
    .readdirSync(migrationsDir, { withFileTypes: true })
    .filter((entry) => entry.isFile())
    .map((entry) => entry.name)
    .sort()
  if (gateMigrations.length === 0) fail(`no gate migrations in ${migrationsDir}`)
  const store = fs.readFileSync(path.join(root, "proxy/internal/store/store.go"), "utf8")
  const state = /^\s*const\s+stateVersion\s*=\s*(\d+)\b/m.exec(store)
  if (state === null) fail("could not read stateVersion in proxy/internal/store/store.go")
  const proxyStateVersion = Number(state[1])
  const baseState = /^\s*const\s+baseStateVersion\s*=\s*(\d+)\b/m.exec(store)
  const proxyBaseStateVersion = baseState === null ? proxyStateVersion : Number(baseState[1])
  return { version: tag, images, gateMigrations, proxyStateVersion, proxyBaseStateVersion }
}

const octal = (value, width) => value.toString(8).padStart(width - 1, "0") + "\0"

/** One ustar entry: the header, then the content padded to 512-byte blocks. */
const tarEntry = ({ name, content, executable, directory }, epoch) => {
  if (Buffer.byteLength(name) > 100) fail(`the path is too long for a tar header: ${name}`)
  const header = Buffer.alloc(512)
  header.write(name, 0)
  header.write(octal(executable || directory ? 0o755 : 0o644, 8), 100)
  header.write(octal(0, 8), 108)
  header.write(octal(0, 8), 116)
  header.write(octal(content.length, 12), 124)
  header.write(octal(epoch, 12), 136)
  header.write(" ".repeat(8), 148)
  header.write(directory ? "5" : "0", 156)
  header.write("ustar\0" + "00", 257)
  header.write("root", 265)
  header.write("root", 297)
  const sum = header.reduce((total, byte) => total + byte, 0)
  header.write(sum.toString(8).padStart(6, "0") + "\0 ", 148)
  return Buffer.concat([header, content, Buffer.alloc((512 - (content.length % 512)) % 512)])
}

/** The bundle's name and bytes, and its checksum file, for the tree at root. */
export const buildBundle = ({ root, tag, images, epoch }) => {
  if (!/^v\d+\.\d+\.\d+(-rc\.[1-9]\d*)?$/.test(tag)) fail(`the tag must be vX.Y.Z or vX.Y.Z-rc.N, not ${tag}`)
  if (!Number.isSafeInteger(epoch) || epoch <= 0) fail("the entry time must be a positive number of seconds")
  for (const service of SERVICES) checkImage(service, tag, images[service])

  const files = new Map()
  for (const name of BUNDLED) {
    const file = path.join(root, name)
    if (!fs.lstatSync(file).isFile()) fail(`${name} is not a regular file`)
    files.set(name, { content: fs.readFileSync(file), executable: (fs.statSync(file).mode & 0o100) !== 0 })
  }
  const compose = files.get(COMPOSE).content.toString("utf8")
  files.set(COMPOSE, { content: Buffer.from(pinImages(compose, images)), executable: false })
  const facts = releaseFacts(root, tag, images)
  files.set(RELEASE, { content: Buffer.from(JSON.stringify(facts, null, 2) + "\n"), executable: false })

  const directories = new Set()
  for (const name of files.keys()) {
    for (let dir = path.posix.dirname(name); dir !== "."; dir = path.posix.dirname(dir)) directories.add(dir)
  }
  const entries = [
    { name: "scro/", content: Buffer.alloc(0), directory: true },
    ...[...directories].map((dir) => ({ name: `scro/${dir}/`, content: Buffer.alloc(0), directory: true })),
    ...[...files].map(([name, file]) => ({ name: `scro/${name}`, ...file })),
  ].sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0))

  const tar = Buffer.concat([...entries.map((entry) => tarEntry(entry, epoch)), Buffer.alloc(1024)])
  const archive = gzipSync(tar, { level: 9 })
  archive[9] = 255 // The gzip header names the builder's OS; 255 is "unknown".
  const name = `scro-deploy-${tag}.tar.gz`
  const sha256 = createHash("sha256").update(archive).digest("hex")
  return { name, archive, checksum: `${sha256}  ${name}\n` }
}

const main = () => {
  const { values } = parseArgs({
    options: {
      tag: { type: "string" },
      "proxy-image": { type: "string" },
      "gate-image": { type: "string" },
      out: { type: "string" },
    },
  })
  const { tag, out, "proxy-image": proxy, "gate-image": gate } = values
  if (!tag || !proxy || !gate || !out) fail("usage: build-deploy-bundle.mjs --tag TAG --proxy-image REF --gate-image REF --out DIRECTORY")
  const seconds =
    process.env.SOURCE_DATE_EPOCH ?? execFileSync("git", ["log", "-1", "--format=%ct"], { cwd: defaultRoot, encoding: "utf8" }).trim()
  const bundle = buildBundle({ root: defaultRoot, tag, images: { proxy, gate }, epoch: Number(seconds) })
  fs.mkdirSync(out, { recursive: true })
  fs.writeFileSync(path.join(out, bundle.name), bundle.archive)
  fs.writeFileSync(path.join(out, `${bundle.name}.sha256`), bundle.checksum)
  process.stdout.write(bundle.checksum)
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  try {
    main()
  } catch (error) {
    console.error(`build-deploy-bundle: ${error instanceof Error ? error.message : error}`)
    process.exit(1)
  }
}
