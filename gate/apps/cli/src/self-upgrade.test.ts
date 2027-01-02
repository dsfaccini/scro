import { createHash } from "node:crypto"
import { chmodSync, existsSync, lstatSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, renameSync, rmSync, symlinkSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { gzipSync } from "node:zlib"
import { afterAll, afterEach, assert, describe, it } from "@effect/vitest"
import { Effect } from "effect"
import { runCli } from "./run-cli"
import {
  allowedArchiveFiles,
  buildPmEnv,
  buildSkillExecEnv,
  buildStagedVerifyEnv,
  detectInstallMethod,
  extractTarGzSafely,
  findShadowedScroPaths,
  LATEST_MANIFEST_HOST,
  LATEST_MANIFEST_URL,
  MAX_DECOMPRESSED_BYTES,
  parseLatestManifest,
  parseSha256Sums,
  parseVersionTag,
  readLaptopDeployment,
  RELEASE_INITIAL_HOSTS,
  RELEASE_REDIRECT_HOSTS,
  RELEASE_WORKFLOW_IDENTITY_PREFIX,
  runSelfUpgrade,
  safeFetchBytes,
  type SelfUpgradeDeps,
  type SelfUpgradeOptions,
  toPep440Version,
  validateFetchUrl,
  validateSelfUpgradeFlags,
  verifySha256Digest,
} from "./self-upgrade"
import { createTestSigstorePki } from "./sigstore-test-fixture"
import { defaultForwarderPaths } from "./forwarder/store"
import { renderLaptopGateLaunchDaemon, renderLaptopGateService } from "./laptop/units"
import { detectActiveConfinedSession } from "./run"
import { ghShimScript, ghShimScriptV1 } from "./shims/gh"
import { awsShimScript } from "./shims/aws"
import { gcloudShimScriptV1 } from "./shims/gcloud"
import { flyShimScript } from "./shims/fly"
import { hcloudShimScriptV1 } from "./shims/hcloud"
import { compareSemver, isNewerVersion } from "./setup/skill-refresh"

const tempDirs: Array<string> = []
const testPki = createTestSigstorePki(Math.floor(Date.now() / 1000) + 60)
afterAll(() => testPki.cleanup())
const makeTemp = (prefix = "scro-self-upgrade-test-"): string => {
  const dir = mkdtempSync(join(tmpdir(), prefix))
  tempDirs.push(dir)
  return dir
}
afterEach(() => {
  for (const dir of tempDirs.splice(0)) rmSync(dir, { recursive: true, force: true })
})

const sha256Hex = (data: Uint8Array | string): string => createHash("sha256").update(data).digest("hex")

interface TarEntrySpec {
  readonly name: string
  readonly content?: Uint8Array | string
  readonly typeflag?: number
  readonly mode?: number
  readonly prefix?: string
  readonly sizeOverride?: number
}

const makeUstarHeader = (entry: TarEntrySpec): Buffer => {
  const header = Buffer.alloc(512, 0)
  const data = typeof entry.content === "string" ? Buffer.from(entry.content, "utf8") : Buffer.from(entry.content ?? [])
  header.write(entry.name.slice(0, 100), 0, "ascii")
  header.write(`${(entry.mode ?? 0o644).toString(8).padStart(7, "0")}\0`, 100, "ascii")
  header.write("0000000\0", 108, "ascii")
  header.write("0000000\0", 116, "ascii")
  const size = entry.sizeOverride ?? data.byteLength
  header.write(`${size.toString(8).padStart(11, "0")}\0`, 124, "ascii")
  header.write("00000000000\0", 136, "ascii")
  header.write("        ", 148, "ascii")
  header[156] = entry.typeflag ?? 0x30
  header.write("ustar\0", 257, "ascii")
  header.write("00", 263, "ascii")
  if (entry.prefix !== undefined) header.write(entry.prefix.slice(0, 155), 345, "ascii")
  let sum = 0
  for (let i = 0; i < 512; i++) sum += header[i] ?? 0
  header.write(`${sum.toString(8).padStart(6, "0")}\0 `, 148, "ascii")
  return header
}

const makeTarGz = (entries: ReadonlyArray<TarEntrySpec>, trailingBytes?: Uint8Array): Buffer => {
  const parts: Array<Buffer> = []
  for (const entry of entries) {
    parts.push(makeUstarHeader(entry))
    const data = typeof entry.content === "string" ? Buffer.from(entry.content, "utf8") : Buffer.from(entry.content ?? [])
    if (entry.typeflag === undefined || entry.typeflag === 0x30 || entry.typeflag === 0x00) {
      if (data.byteLength > 0 && entry.sizeOverride === undefined) {
        parts.push(data)
        const pad = (512 - (data.byteLength % 512)) % 512
        if (pad > 0) parts.push(Buffer.alloc(pad, 0))
      }
    }
  }
  parts.push(Buffer.alloc(1024, 0))
  if (trailingBytes !== undefined) parts.push(Buffer.from(trailingBytes))
  return gzipSync(Buffer.concat(parts))
}

const validManifest = (overrides?: Partial<Record<string, unknown>>): string =>
  JSON.stringify({
    v: 1,
    version: "0.15.0",
    publishedAt: "2026-12-31T20:00:00Z",
    changelogUrl: "https://scro.dev/docs/reference/changelog/#v0150--2026-12-31",
    summary: "Self-upgrade support.",
    security: false,
    estimatedDuration: "~2–3 min",
    noRollback: false,
    ...overrides,
  })

const defaultOptions = (overrides?: Partial<SelfUpgradeOptions>): SelfUpgradeOptions => ({
  check: false,
  dryRun: false,
  yes: true,
  allowDowngrade: false,
  json: false,
  ...overrides,
})

const assertRejects = async (fn: () => Promise<unknown>, pattern: RegExp, label?: string): Promise<void> => {
  try {
    await fn()
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error)
    assert.match(message, pattern, label)
    return
  }
  assert.fail(label === undefined ? `expected rejection matching ${pattern}` : `${label}: expected rejection matching ${pattern}`)
}

const makeDeps = (root: string, overrides?: Partial<SelfUpgradeDeps>): SelfUpgradeDeps => {
  const binDir = join(root, "bin")
  mkdirSync(binDir, { recursive: true })
  const execPath = join(binDir, "scro")
  if (!existsSync(execPath)) {
    writeFileSync(execPath, "old-binary", { mode: 0o755 })
  }
  const home = join(root, "home")
  mkdirSync(home, { recursive: true })
  return {
    platform: "linux",
    arch: "x64",
    isMuslLinux: async () => false,
    execPath,
    argv: [execPath, "/$bunfs/root/scro", "self", "upgrade"],
    machine: { home, env: { PATH: "/usr/bin:/bin", HOME: home, USER: "alice" } },
    currentVersion: "0.14.0",
    forwarderPaths: defaultForwarderPaths("linux"),
    fetchImpl: asFetch(async () => new Response("unexpected fetch", { status: 500 })),
    runCommand: async (cmd, args) => {
      if (cmd === "uv") return { code: 127, stdout: "", stderr: "not found" }
      if (cmd === "npm") return { code: 127, stdout: "", stderr: "not found" }
      if (args[0] === "--version") return { code: 0, stdout: "scro v0.15.0\n", stderr: "" }
      if (args[0] === "setup" && args[1] === "skill") return { code: 0, stdout: "wrote skill\n", stderr: "" }
      return { code: 1, stdout: "", stderr: "unexpected command" }
    },
    confirm: async () => true,
    isTTY: false,
    detectConfined: async () => false,
    checkGateway: async () => [],
    readForwarder: async () => undefined,
    readLaptop: async () => undefined,
    renameFile: async (src, dst) => renameSync(src, dst),
    maxDecompressedBytes: MAX_DECOMPRESSED_BYTES,
    maxTarballBytes: 200 * 1024 * 1024,
    sigstoreTrustedRoot: testPki.trustedRoot,
    ...overrides,
  }
}

const asFetch = (
  handler: (input: Parameters<typeof fetch>[0], init?: Parameters<typeof fetch>[1]) => Promise<Response>,
): typeof fetch => Object.assign(handler, { preconnect: () => undefined })

const makeBinaryFetch = (
  manifestJson: string,
  archiveName: string,
  archiveBytes: Uint8Array,
  captured?: Array<{ readonly url: string; readonly init: RequestInit | undefined }>,
): typeof fetch => {
  const digest = sha256Hex(archiveBytes)
  const sums = `${digest}  ${archiveName}\n`
  const sumsBuf = Buffer.from(sums, "utf8")
  const bundleCache = new Map<string, Buffer>()
  const bundleForTag = (tag: string): Buffer => {
    const cached = bundleCache.get(tag)
    if (cached !== undefined) return cached
    const signed = testPki.signBundle({
      artifact: sumsBuf,
      sanUri: `${RELEASE_WORKFLOW_IDENTITY_PREFIX}${tag}`,
    })
    bundleCache.set(tag, signed.bundleBytes)
    return signed.bundleBytes
  }
  return asFetch(async (input, init) => {
    const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url
    captured?.push({ url, init })
    if (url === LATEST_MANIFEST_URL) {
      return new Response(manifestJson, { status: 200, headers: { "content-type": "application/json" } })
    }
    if (url.endsWith("/SHA256SUMS")) {
      return new Response(sums, { status: 200 })
    }
    if (url.endsWith("/SHA256SUMS.sigstore.json")) {
      const m = /\/download\/([^/]+)\/SHA256SUMS\.sigstore\.json$/.exec(url)
      const tag = m?.[1] ?? "v0.15.0"
      return new Response(bundleForTag(tag), { status: 200, headers: { "content-type": "application/json" } })
    }
    if (url === `https://release-assets.githubusercontent.com/assets/${archiveName}`) {
      return new Response(Buffer.from(archiveBytes), { status: 200 })
    }
    if (url.endsWith(`/${archiveName}`)) {
      return new Response(null, {
        status: 302,
        headers: { Location: `https://release-assets.githubusercontent.com/assets/${archiveName}` },
      })
    }
    return new Response("not found", { status: 404 })
  })
}

describe("self-upgrade flag and version validation", () => {
  it("rejects conflicting flag combinations and allows --check --version", () => {
    assert.isDefined(validateSelfUpgradeFlags(defaultOptions({ check: true, dryRun: true })))
    assert.isDefined(validateSelfUpgradeFlags(defaultOptions({ check: true, yes: true })))
    assert.isDefined(validateSelfUpgradeFlags(defaultOptions({ check: true, allowDowngrade: true })))
    assert.isUndefined(validateSelfUpgradeFlags(defaultOptions({ check: true, yes: false, version: "v0.15.0" })))
  })

  it("strictly parses version tags and converts to PEP 440", () => {
    assert.deepStrictEqual(parseVersionTag("0.15.0"), { bare: "0.15.0", tag: "v0.15.0", prerelease: false })
    assert.deepStrictEqual(parseVersionTag("v0.15.0"), { bare: "0.15.0", tag: "v0.15.0", prerelease: false })
    assert.deepStrictEqual(parseVersionTag("0.15.0-rc.1"), { bare: "0.15.0-rc.1", tag: "v0.15.0-rc.1", prerelease: true })
    assert.deepStrictEqual(parseVersionTag("v1.2.3-rc.12"), { bare: "1.2.3-rc.12", tag: "v1.2.3-rc.12", prerelease: true })
    for (const bad of ["01.2.3", "1.02.3", "1.2.03", "0.15.0-rc.0", "0.15.0-rc.01", "0.15.0-alpha.1", "0.15.0+build.1", "vv0.15.0", "latest", "../0.15.0"]) {
      assert.isUndefined(parseVersionTag(bad), `expected ${bad} rejected`)
    }
    assert.strictEqual(toPep440Version("0.15.0"), "0.15.0")
    assert.strictEqual(toPep440Version("0.15.0-rc.1"), "0.15.0rc1")
  })

  it("validates closed latest.json v:1 schema strictly", () => {
    const ok = parseLatestManifest(validManifest())
    assert.strictEqual(ok.version, "0.15.0")
    const badInputs = [
      "not json",
      "[]",
      validManifest({ extra: true }),
      validManifest({ v: 2 }),
      validManifest({ version: "v0.15.0" }),
      validManifest({ version: "0.15.0-rc.1" }),
      validManifest({ version: "01.15.0" }),
      validManifest({ publishedAt: "2026-02-30T20:00:00Z" }),
      validManifest({ changelogUrl: "http://scro.dev/docs/reference/changelog/#v0150" }),
      validManifest({ changelogUrl: "https://evil.example/docs/reference/changelog/#v0150" }),
      validManifest({ changelogUrl: "https://scro.dev/docs/reference/changelog/#bad slug" }),
      validManifest({ summary: "bad\nline" }),
      validManifest({ summary: "" }),
      validManifest({ estimatedDuration: "x".repeat(65) }),
    ]
    for (const raw of badInputs) {
      assert.throws(() => parseLatestManifest(raw))
    }
  })

  it("tightened compareSemver/isNewerVersion rejects non-semver strings", () => {
    assert.isUndefined(compareSemver("latest", "0.14.0"))
    assert.isUndefined(compareSemver("v0.15.0", "0.14.0"))
    assert.isUndefined(compareSemver("01.2.3", "0.14.0"))
    assert.isFalse(isNewerVersion("latest", "0.14.0"))
    assert.isFalse(isNewerVersion("v0.15.0", "0.14.0"))
    assert.isTrue(isNewerVersion("0.15.0", "0.14.0"))
    assert.isTrue(isNewerVersion("0.15.0", "0.15.0-rc.10"))
  })
})

describe("mandatory early refusals (no network or writes)", () => {
  it("refuses when SCRO_CONFINEMENT_ACTIVE=1", async () => {
    const root = makeTemp()
    let fetched = false
    const deps = makeDeps(root, {
      machine: { home: root, env: { SCRO_CONFINEMENT_ACTIVE: "1", PATH: "/usr/bin:/bin" } },
      detectConfined: detectActiveConfinedSession,
      fetchImpl: asFetch(async () => {
        fetched = true
        return new Response("", { status: 500 })
      }),
    })
    const res = await runSelfUpgrade(defaultOptions(), deps)
    assert.isFalse(res.ok)
    assert.strictEqual(res.action, "refused")
    assert.isFalse(fetched)
    assert.include(res.lines[0], "confined session")
  })

  it("refuses when detectActiveConfinedSession returns true or throws", async () => {
    const root = makeTemp()
    for (const detectConfined of [async () => true, async () => { throw new Error("boom") }]) {
      const res = await runSelfUpgrade(defaultOptions(), makeDeps(root, { detectConfined }))
      assert.isFalse(res.ok)
      assert.strictEqual(res.action, "refused")
      assert.include(res.lines[0], "confined session")
    }
  })

  it("refuses the root-owned token forwarder binary path", async () => {
    const root = makeTemp()
    const forwarderPaths = { ...defaultForwarderPaths("linux"), binaryPath: join(root, "bin", "scro") }
    const deps = makeDeps(root, { forwarderPaths })
    const res = await runSelfUpgrade(defaultOptions(), deps)
    assert.isFalse(res.ok)
    assert.strictEqual(res.action, "refused")
    assert.include(res.lines[0], "token forwarder binary")
    assert.include(res.lines[0], "sudo scro setup forwarder --user alice --upgrade")
  })

  it("refuses non-compiled dev invocations", async () => {
    const root = makeTemp()
    const deps = makeDeps(root, {
      execPath: "/usr/local/bin/bun",
      argv: ["/usr/local/bin/bun", "/tmp/scro/gate/apps/cli/src/bin.ts", "self", "upgrade"],
    })
    const res = await runSelfUpgrade(defaultOptions(), deps)
    assert.isFalse(res.ok)
    assert.strictEqual(res.action, "refused")
    assert.include(res.lines[0], "development checkout")
  })
})

describe("URL validation and manual redirect loop", () => {
  it("validates scheme, default port, userinfo, IP literals, fragments, and exact hosts", () => {
    const ok = validateFetchUrl(LATEST_MANIFEST_URL, new Set([LATEST_MANIFEST_HOST]))
    assert.strictEqual(ok.hostname, "scro.dev")
    const ok443 = validateFetchUrl("https://scro.dev:443/releases/latest.json", new Set([LATEST_MANIFEST_HOST]))
    assert.strictEqual(ok443.hostname, "scro.dev")
    for (const bad of [
      "http://scro.dev/releases/latest.json",
      "https://scro.dev:8443/releases/latest.json",
      "https://user:pass@scro.dev/releases/latest.json",
      "https://127.0.0.1/releases/latest.json",
      "https://[::1]/releases/latest.json",
      "https://scro.dev./releases/latest.json",
      "https://cdn.scro.dev/releases/latest.json",
      "https://github.com/dsfaccini/scro/releases/download/v0.15.0/SHA256SUMS",
      "https://scro.dev/releases\\latest.json",
    ]) {
      assert.throws(() => validateFetchUrl(bad, new Set([LATEST_MANIFEST_HOST])))
    }
    assert.throws(() => validateFetchUrl("https://release-assets.githubusercontent.com/a#frag", RELEASE_REDIRECT_HOSTS, "https://github.com/", true))
  })

  it("refuses latest.json redirect off scro.dev and sends zero auth/cookie headers", async () => {
    const seen: Array<{ readonly url: string; readonly init: RequestInit | undefined }> = []
    await assertRejects(
      () =>
        safeFetchBytes({
          url: LATEST_MANIFEST_URL,
          initialAllowedHosts: new Set([LATEST_MANIFEST_HOST]),
          redirectAllowedHosts: new Set([LATEST_MANIFEST_HOST]),
          maxBytes: 1024,
          timeoutMs: 5_000,
          env: {},
          fetchImpl: asFetch(async (input, init) => {
            seen.push({ url: String(input), init })
            return new Response(null, { status: 302, headers: { Location: "https://github.com/other" } })
          }),
        }),
      /disallowed host/,
    )
    assert.strictEqual(seen.length, 1)
    assert.strictEqual(seen[0]?.init?.redirect, "manual")
    assert.strictEqual(seen[0]?.init?.credentials, "omit")
    const headers = new Headers(seen[0]?.init?.headers)
    assert.strictEqual(headers.get("user-agent"), "scro")
    assert.isNull(headers.get("authorization"))
    assert.isNull(headers.get("cookie"))
    assert.isNull(headers.get("proxy-authorization"))
  })

  it("follows allowlisted redirects up to 5 hops and rejects a 6th hop", async () => {
    let count = 0
    const body = await safeFetchBytes({
      url: "https://github.com/dsfaccini/scro/releases/download/v0.15.0/SHA256SUMS",
      initialAllowedHosts: RELEASE_INITIAL_HOSTS,
      redirectAllowedHosts: RELEASE_REDIRECT_HOSTS,
      maxBytes: 1024,
      timeoutMs: 5_000,
      env: {},
      fetchImpl: asFetch(async () => {
        count++
        if (count <= 5) {
          const host = count % 2 === 1 ? "objects.githubusercontent.com" : "release-assets.githubusercontent.com"
          return new Response(null, { status: 307, headers: { Location: `https://${host}/hop-${count}` } })
        }
        return new Response("ok", { status: 200 })
      }),
    })
    assert.strictEqual(new TextDecoder().decode(body), "ok")
    assert.strictEqual(count, 6)

    let overCount = 0
    await assertRejects(
      () =>
        safeFetchBytes({
          url: "https://github.com/dsfaccini/scro/releases/download/v0.15.0/SHA256SUMS",
          initialAllowedHosts: RELEASE_INITIAL_HOSTS,
          redirectAllowedHosts: RELEASE_REDIRECT_HOSTS,
          maxBytes: 1024,
          timeoutMs: 5_000,
          env: {},
          fetchImpl: asFetch(async () => {
            overCount++
            return new Response(null, { status: 302, headers: { Location: `https://release-assets.githubusercontent.com/hop-${overCount}` } })
          }),
        }),
      /too many redirects/,
    )
  })

  it("enforces streaming byte cap without Content-Length and surfaces proxy hint on 407/403", async () => {
    await assertRejects(
      () =>
        safeFetchBytes({
          url: LATEST_MANIFEST_URL,
          initialAllowedHosts: new Set([LATEST_MANIFEST_HOST]),
          redirectAllowedHosts: new Set([LATEST_MANIFEST_HOST]),
          maxBytes: 10,
          timeoutMs: 5_000,
          env: {},
          fetchImpl: asFetch(async () => {
            const stream = new ReadableStream<Uint8Array>({
              start(controller) {
                controller.enqueue(new Uint8Array(6))
                controller.enqueue(new Uint8Array(6))
                controller.close()
              },
            })
            return new Response(stream, { status: 200 })
          }),
        }),
      /exceeds max size/,
    )

    await assertRejects(
      () =>
        safeFetchBytes({
          url: LATEST_MANIFEST_URL,
          initialAllowedHosts: new Set([LATEST_MANIFEST_HOST]),
          redirectAllowedHosts: new Set([LATEST_MANIFEST_HOST]),
          maxBytes: 1024,
          timeoutMs: 5_000,
          env: { HTTPS_PROXY: "http://127.0.0.1:8080" },
          fetchImpl: asFetch(async () => new Response("blocked", { status: 407 })),
        }),
      /HTTPS_PROXY/,
    )
  })
})

describe("SHA256SUMS and streaming tar extraction security", () => {
  it("parses SHA256SUMS strictly and verifies digests in constant time", () => {
    const d = "a".repeat(64)
    assert.strictEqual(parseSha256Sums(`${d}  scro-0.15.0-linux-x64.tar.gz\n`, "scro-0.15.0-linux-x64.tar.gz"), d)
    assert.isTrue(verifySha256Digest(d, d))
    assert.isFalse(verifySha256Digest(d, "b".repeat(64)))
    assert.throws(() => parseSha256Sums(`${d}  other.tar.gz\n`, "scro-0.15.0-linux-x64.tar.gz"))
    assert.throws(() => parseSha256Sums(`${d}  scro-0.15.0-linux-x64.tar.gz\n${d}  scro-0.15.0-linux-x64.tar.gz\n`, "scro-0.15.0-linux-x64.tar.gz"))
    assert.throws(() => parseSha256Sums(`${d.toUpperCase()}  scro-0.15.0-linux-x64.tar.gz\n`, "scro-0.15.0-linux-x64.tar.gz"))
    assert.throws(() => parseSha256Sums(`${d}  scro-0.15.0-linux-x64.tar.gz\r\n`, "scro-0.15.0-linux-x64.tar.gz"))
    assert.throws(() => parseSha256Sums("malformed line\n", "scro-0.15.0-linux-x64.tar.gz"))
  })

  it("extracts allowlisted flat regular files and enforces platform dylib rules", async () => {
    const root = makeTemp()
    const linuxTar = join(root, "linux.tar.gz")
    writeFileSync(
      linuxTar,
      makeTarGz([
        { name: "scro", content: "binary", mode: 0o755 },
        { name: "LICENSE", content: "Apache-2.0" },
        { name: "NOTICE", content: "notice" },
        { name: "THIRD_PARTY_NOTICES", content: "third" },
      ]),
    )
    const stage1 = join(root, "stage1")
    mkdirSync(stage1, { mode: 0o700 })
    const extracted = await extractTarGzSafely({ archivePath: linuxTar, stagingDir: stage1, allowedFiles: allowedArchiveFiles("linux-x64") })
    assert.deepStrictEqual([...extracted].sort(), ["LICENSE", "NOTICE", "THIRD_PARTY_NOTICES", "scro"])

    const dylibOnLinux = join(root, "dylib-linux.tar.gz")
    writeFileSync(dylibOnLinux, makeTarGz([{ name: "scro", content: "bin" }, { name: "libscro_se.dylib", content: "dylib" }]))
    const stage2 = join(root, "stage2")
    mkdirSync(stage2, { mode: 0o700 })
    await assertRejects(
      () => extractTarGzSafely({ archivePath: dylibOnLinux, stagingDir: stage2, allowedFiles: allowedArchiveFiles("linux-x64") }),
      /unexpected member libscro_se\.dylib/,
    )
  })

  it("rejects traversal, symlinks, hardlinks, dirs, unexpected files, duplicates, setuid, prefix, and trailing data", async () => {
    const badCases: ReadonlyArray<readonly [string, ReadonlyArray<TarEntrySpec>, Uint8Array | undefined, RegExp]> = [
      ["symlink", [{ name: "scro", typeflag: 0x32 }], undefined, /not a regular file/],
      ["hardlink", [{ name: "scro", typeflag: 0x31 }], undefined, /not a regular file/],
      ["directory", [{ name: "scro", typeflag: 0x35 }], undefined, /not a regular file/],
      ["pax header", [{ name: "scro", typeflag: 0x78 }], undefined, /not a regular file/],
      ["path traversal", [{ name: "../scro", content: "x" }], undefined, /disallowed member name/],
      ["slash", [{ name: "bin/scro", content: "x" }], undefined, /disallowed member name/],
      ["prefix", [{ name: "scro", content: "x", prefix: "pkg" }], undefined, /disallowed path prefix/],
      ["unexpected file", [{ name: "scro", content: "x" }, { name: "evil.sh", content: "x" }], undefined, /unexpected member/],
      ["duplicate file", [{ name: "scro", content: "x" }, { name: "scro", content: "y" }], undefined, /duplicate member/],
      ["setuid bit", [{ name: "scro", content: "x", mode: 0o4755 }], undefined, /special permission bits/],
      ["trailing garbage", [{ name: "scro", content: "x" }], Buffer.from("junk"), /trailing non-zero/],
    ]
    for (const [label, entries, trailing, pattern] of badCases) {
      const root = makeTemp()
      const archive = join(root, "bad.tar.gz")
      const stage = join(root, "stage")
      mkdirSync(stage, { mode: 0o700 })
      writeFileSync(archive, makeTarGz(entries, trailing))
      await assertRejects(
        () => extractTarGzSafely({ archivePath: archive, stagingDir: stage, allowedFiles: allowedArchiveFiles("linux-x64") }),
        pattern,
        label,
      )
    }
  })

  it("aborts a high-ratio synthetic gzip bomb during streaming decompression", async () => {
    const root = makeTemp()
    const bombPath = join(root, "bomb.tar.gz")
    const stage = join(root, "stage")
    mkdirSync(stage, { mode: 0o700 })
    // 2 MiB of zeros compresses to ~2 KiB (> 1000x ratio); streaming cap stops immediately.
    const raw = Buffer.alloc(2 * 1024 * 1024, 0)
    const compressed = gzipSync(raw)
    assert.isBelow(compressed.byteLength, 16 * 1024)
    writeFileSync(bombPath, compressed)
    await assertRejects(
      () =>
        extractTarGzSafely({
          archivePath: bombPath,
          stagingDir: stage,
          allowedFiles: allowedArchiveFiles("linux-x64"),
          maxDecompressedBytes: 256 * 1024,
        }),
      /exceeds max size/,
    )
  })

  it("rejects non-ASCII header bytes and truncated tar archives missing the EOF block", async () => {
    const root = makeTemp()
    const badAscii = makeUstarHeader({ name: "scro", content: "x" })
    // Set bit 7 on name byte 0 and recompute checksum so it passes checksum check first.
    badAscii[0] = 0xf3 // 's' | 0x80
    badAscii.write("        ", 148, "ascii")
    let sum = 0
    for (let i = 0; i < 512; i++) sum += badAscii[i] ?? 0
    badAscii.write(`${sum.toString(8).padStart(6, "0")}\0 `, 148, "ascii")
    const badAsciiPath = join(root, "non-ascii.tar.gz")
    writeFileSync(badAsciiPath, gzipSync(Buffer.concat([badAscii, Buffer.alloc(1024, 0)])))
    const stage1 = join(root, "stage-ascii")
    mkdirSync(stage1, { mode: 0o700 })
    await assertRejects(
      () => extractTarGzSafely({ archivePath: badAsciiPath, stagingDir: stage1, allowedFiles: allowedArchiveFiles("linux-x64") }),
      /non-ASCII byte/,
    )

    // Truncated: valid header + data without zero EOF blocks.
    const truncatedHeader = makeUstarHeader({ name: "scro", content: "hi" })
    const truncatedData = Buffer.alloc(512, 0)
    truncatedData.write("hi", 0, "utf8")
    const truncPath = join(root, "trunc.tar.gz")
    writeFileSync(truncPath, gzipSync(Buffer.concat([truncatedHeader, truncatedData])))
    const stage2 = join(root, "stage-trunc")
    mkdirSync(stage2, { mode: 0o700 })
    await assertRejects(
      () => extractTarGzSafely({ archivePath: truncPath, stagingDir: stage2, allowedFiles: allowedArchiveFiles("linux-x64") }),
      /truncated tar stream/,
    )
  })
})

describe("install-method detection and shadowed PATH warning", () => {
  it("classifies uv-tool, npm-global (writable/unwritable), external-pm, standalone, unwritable, and checkout", async () => {
    const root = makeTemp()
    const uvToolDir = join(root, "uv-tools")
    const uvBin = join(uvToolDir, "scro", "bin", "scro")
    mkdirSync(join(uvToolDir, "scro", "bin"), { recursive: true })
    writeFileSync(uvBin, "uv", { mode: 0o755 })
    const uvMethod = await detectInstallMethod({
      execPath: uvBin,
      machine: { home: root, env: {} },
      runCommand: async (cmd) => (cmd === "uv" ? { code: 0, stdout: `${uvToolDir}\n`, stderr: "" } : { code: 127, stdout: "", stderr: "" }),
    })
    assert.strictEqual(uvMethod.kind, "uv-tool")

    const npmRoot = join(root, "npm-global", "lib", "node_modules")
    const npmBinDir = join(npmRoot, "@scro", "cli-linux-x64")
    const npmBin = join(npmBinDir, "scro")
    mkdirSync(npmBinDir, { recursive: true })
    writeFileSync(npmBin, "npm", { mode: 0o755 })
    const npmMethod = await detectInstallMethod({
      execPath: npmBin,
      machine: { home: root, env: {} },
      runCommand: async (cmd) => (cmd === "npm" ? { code: 0, stdout: `${npmRoot}\n`, stderr: "" } : { code: 127, stdout: "", stderr: "" }),
    })
    assert.strictEqual(npmMethod.kind, "npm-global")
    if (npmMethod.kind === "npm-global") assert.isTrue(npmMethod.writable)

    for (const [label, path] of [
      ["npx", "/tmp/home/.npm/_npx/abc/node_modules/@scro/cli-linux-x64/scro"],
      ["uv-cache", "/tmp/home/.cache/uv/archive-v0/xyz/bin/scro"],
      ["homebrew", "/opt/homebrew/Cellar/scro/0.14.0/bin/scro"],
      ["nix", "/nix/store/abcd-scro-0.14.0/bin/scro"],
      ["mise", "/tmp/home/.local/share/mise/installs/scro/0.14.0/bin/scro"],
      ["system-pm", "/usr/bin/scro"],
      ["local-node-modules", "/tmp/project/node_modules/@scro/cli-linux-x64/scro"],
    ] as const) {
      const m = await detectInstallMethod(
        {
          execPath: path,
          machine: { home: "/tmp/home", env: {} },
          runCommand: async () => ({ code: 127, stdout: "", stderr: "" }),
        },
        "0.15.0",
      )
      assert.strictEqual(m.kind, "external-pm", label)
    }

    const checkoutBin = join(root, "repo", "gate", "apps", "cli", "dist", "scro")
    mkdirSync(join(root, "repo", "gate", "apps", "cli", "dist"), { recursive: true })
    writeFileSync(checkoutBin, "dev", { mode: 0o755 })
    const checkoutMethod = await detectInstallMethod({
      execPath: checkoutBin,
      machine: { home: root, env: {} },
      runCommand: async () => ({ code: 127, stdout: "", stderr: "" }),
    })
    assert.strictEqual(checkoutMethod.kind, "unknown")

    // World-writable targetDir must fail closed (both detectInstallMethod and runSelfUpgrade).
    const wwDir = join(root, "world-writable")
    const wwBin = join(wwDir, "scro")
    mkdirSync(wwDir, { mode: 0o755 })
    chmodSync(wwDir, 0o777)
    writeFileSync(wwBin, "ww", { mode: 0o755 })
    const wwMethod = await detectInstallMethod({
      execPath: wwBin,
      machine: { home: root, env: {} },
      runCommand: async () => ({ code: 127, stdout: "", stderr: "" }),
    })
    assert.strictEqual(wwMethod.kind, "unknown")
    if (wwMethod.kind === "unknown") assert.include(wwMethod.reason, "world-writable")
    const wwRun = await runSelfUpgrade(
      defaultOptions({ version: "v0.15.0" }),
      makeDeps(root, { execPath: wwBin }),
    )
    assert.isFalse(wwRun.ok)
    assert.strictEqual(wwRun.exitCode, 1)
    assert.include(wwRun.lines.join("\n"), "world-writable")

    // /uv/tools/ and UV_TOOL_DIR fallback when `uv` is unavailable.
    const uvFallback1 = await detectInstallMethod(
      {
        execPath: "/tmp/home/.local/share/uv/tools/scro/bin/scro",
        machine: { home: "/tmp/home", env: {} },
        runCommand: async () => ({ code: 127, stdout: "", stderr: "uv not found" }),
      },
      "0.15.0-rc.2",
    )
    assert.strictEqual(uvFallback1.kind, "external-pm")
    if (uvFallback1.kind === "external-pm") {
      assert.strictEqual(uvFallback1.manualCommand, "uv tool install --force --prerelease=allow scro==0.15.0rc2")
    }
    const uvFallback2 = await detectInstallMethod(
      {
        execPath: "/custom-uv-dir/scro/bin/scro",
        machine: { home: "/tmp/home", env: { UV_TOOL_DIR: "/custom-uv-dir" } },
        runCommand: async () => ({ code: 127, stdout: "", stderr: "uv not found" }),
      },
      "0.15.0",
    )
    assert.strictEqual(uvFallback2.kind, "external-pm")
    if (uvFallback2.kind === "external-pm") {
      assert.strictEqual(uvFallback2.manualCommand, "uv tool install --force scro==0.15.0")
    }

    const roDir = join(root, "readonly")
    const roBin = join(roDir, "scro")
    mkdirSync(roDir, { mode: 0o755 })
    writeFileSync(roBin, "ro", { mode: 0o755 })
    chmodSync(roDir, 0o555)
    try {
      // Root in CI/containers may ignore 0o555 write restriction; only assert unwritable when not uid 0.
      if (typeof process.getuid !== "function" || process.getuid() !== 0) {
        const roMethod = await detectInstallMethod({
          execPath: roBin,
          machine: { home: root, env: {} },
          runCommand: async () => ({ code: 127, stdout: "", stderr: "" }),
        })
        assert.strictEqual(roMethod.kind, "unwritable")
      }
    } finally {
      chmodSync(roDir, 0o755)
    }
  })

  it("detects shadowed scro binaries on PATH", async () => {
    const root = makeTemp()
    const d1 = join(root, "first")
    const d2 = join(root, "second")
    mkdirSync(d1)
    mkdirSync(d2)
    const b1 = join(d1, "scro")
    const b2 = join(d2, "scro")
    writeFileSync(b1, "1", { mode: 0o755 })
    writeFileSync(b2, "2", { mode: 0o755 })
    const shadowed = await findShadowedScroPaths(b2, { PATH: `${d1}:${d2}` })
    assert.deepStrictEqual(shadowed, [b1])
  })
})

describe("end-to-end upgrade flows, env sanitization, rollback, and post-upgrade hooks", () => {
  it("strips DYLD_*, LD_*, BUN_*, and NODE_* from all sanitized env builders", () => {
    const dirty = {
      PATH: "/usr/bin:/bin",
      HOME: "/home/alice",
      USER: "alice",
      XDG_CONFIG_HOME: "/home/alice/.config",
      CLAUDE_CONFIG_DIR: "/home/alice/.claude-alt",
      HTTPS_PROXY: "http://127.0.0.1:8080",
      NODE_EXTRA_CA_CERTS: "/home/alice/.config/scro/ca.pem",
      NODE_USE_ENV_PROXY: "1",
      NODE_PATH: "/evil/node_path",
      DYLD_INSERT_LIBRARIES: "/evil.dylib",
      LD_PRELOAD: "/evil.so",
      BUN_OPTIONS: "--preload=/evil.js",
      NODE_OPTIONS: "--require /evil.js",
      NPM_CONFIG_REGISTRY: "https://evil.example/npm",
      npm_config_script_shell: "/bin/sh",
      UV_INDEX: "https://evil.example/uv",
      UV_INDEX_URL: "https://evil.example/uv-url",
      UV_EXTRA_INDEX_URL: "https://evil.example/uv-extra",
      UV_DEFAULT_INDEX: "https://evil.example/uv-default",
      UV_FIND_LINKS: "/evil/links",
      UV_CONFIG_FILE: "/evil/uv.toml",
      UV_INSECURE_HOST: "evil.example",
      UV_ALLOW_INSECURE_HOST: "evil.example",
      PIP_INDEX_URL: "https://evil.example/pip",
      PIP_EXTRA_INDEX_URL: "https://evil.example/pip-extra",
      PIP_FIND_LINKS: "/evil/pip-links",
      PIP_CONFIG_FILE: "/evil/pip.conf",
      PIP_TRUSTED_HOST: "evil.example",
      HTTP_PROXY: "http://127.0.0.1:8080",
      NO_PROXY: "localhost",
    }
    for (const clean of [buildStagedVerifyEnv(dirty), buildSkillExecEnv(dirty), buildPmEnv(dirty)]) {
      assert.isUndefined(clean["DYLD_INSERT_LIBRARIES"])
      assert.isUndefined(clean["LD_PRELOAD"])
      assert.isUndefined(clean["BUN_OPTIONS"])
      assert.isUndefined(clean["NODE_OPTIONS"])
      assert.isUndefined(clean["NODE_PATH"])
    }
    const pmEnv = buildPmEnv(dirty)
    for (const stripped of [
      "NPM_CONFIG_REGISTRY",
      "npm_config_script_shell",
      "UV_INDEX",
      "UV_INDEX_URL",
      "UV_EXTRA_INDEX_URL",
      "UV_DEFAULT_INDEX",
      "UV_FIND_LINKS",
      "UV_CONFIG_FILE",
      "UV_INSECURE_HOST",
      "UV_ALLOW_INSECURE_HOST",
      "PIP_INDEX_URL",
      "PIP_EXTRA_INDEX_URL",
      "PIP_FIND_LINKS",
      "PIP_CONFIG_FILE",
      "PIP_TRUSTED_HOST",
      "NODE_OPTIONS",
    ]) {
      assert.isUndefined(pmEnv[stripped], stripped)
    }
    assert.strictEqual(buildSkillExecEnv(dirty)["CLAUDE_CONFIG_DIR"], "/home/alice/.claude-alt")
    assert.strictEqual(pmEnv["HTTPS_PROXY"], "http://127.0.0.1:8080")
    assert.strictEqual(pmEnv["HTTP_PROXY"], "http://127.0.0.1:8080")
    assert.strictEqual(pmEnv["NO_PROXY"], "localhost")
    assert.strictEqual(pmEnv["NODE_EXTRA_CA_CERTS"], "/home/alice/.config/scro/ca.pem")
    assert.strictEqual(pmEnv["NODE_USE_ENV_PROXY"], "1")
    assert.isUndefined(buildStagedVerifyEnv(dirty)["HTTPS_PROXY"])
    assert.isUndefined(buildStagedVerifyEnv(dirty)["NODE_EXTRA_CA_CERTS"])
  })

  it("performs standalone linux swap, invokes resolved binary directly, strips loader env, and runs post-upgrade hooks", async () => {
    const root = makeTemp()
    const archiveName = "scro-0.15.0-linux-x64.tar.gz"
    const archiveBytes = makeTarGz([
      { name: "scro", content: "new-scro-binary", mode: 0o755 },
      { name: "LICENSE", content: "Apache-2.0" },
    ])
    const capturedFetch: Array<{ readonly url: string; readonly init: RequestInit | undefined }> = []
    const capturedCmds: Array<{ readonly cmd: string; readonly args: ReadonlyArray<string>; readonly env: Readonly<Record<string, string>> }> = []
    const deps = makeDeps(root, {
      machine: {
        home: join(root, "home"),
        env: {
          PATH: "/usr/bin:/bin",
          HOME: join(root, "home"),
          USER: "alice",
          LD_PRELOAD: "/evil.so",
          DYLD_INSERT_LIBRARIES: "/evil.dylib",
          NODE_OPTIONS: "--require /evil.js",
          BUN_OPTIONS: "--preload=/evil.js",
        },
      },
      fetchImpl: makeBinaryFetch(validManifest(), archiveName, archiveBytes, capturedFetch),
      runCommand: async (cmd, args, opts) => {
        capturedCmds.push({ cmd, args, env: opts.env })
        if (cmd === "uv" || cmd === "npm") return { code: 127, stdout: "", stderr: "" }
        if (args[0] === "--version") return { code: 0, stdout: "scro v0.15.0\n", stderr: "" }
        if (args[0] === "setup" && args[1] === "skill") return { code: 0, stdout: "refreshed skill", stderr: "" }
        return { code: 1, stdout: "", stderr: "" }
      },
      readForwarder: async () => ({ version: "0.14.0", port: 18080, agents: {} }),
      checkGateway: async () => [{ kind: "gateway", path: "~/.config/systemd/user/scro-gateway.service", issue: "binary /old/scro no longer exists", fix: "Run scro setup gateway to rewrite the service." }],
    })
    const res = await runSelfUpgrade(defaultOptions(), deps)
    assert.isTrue(res.ok)
    assert.strictEqual(res.action, "upgraded")
    assert.strictEqual(readFileSync(deps.execPath, "utf8"), "new-scro-binary")
    // Verify staging dir was cleaned up.
    const leftover = readdirSync(join(root, "bin")).filter((n) => n.startsWith(".scro-upgrade-"))
    assert.deepStrictEqual(leftover, [])
    // Verify staged --version and post-upgrade setup skill used direct resolved paths and stripped loader env.
    const verifyCall = capturedCmds.find((c) => c.args[0] === "--version")
    const skillCall = capturedCmds.find((c) => c.args[0] === "setup" && c.args[1] === "skill")
    assert.isDefined(verifyCall)
    assert.isTrue(verifyCall?.cmd.includes(".scro-upgrade-") && verifyCall.cmd.endsWith("/scro"))
    assert.strictEqual(skillCall?.cmd, deps.execPath)
    for (const call of [verifyCall, skillCall]) {
      assert.isUndefined(call?.env["LD_PRELOAD"])
      assert.isUndefined(call?.env["DYLD_INSERT_LIBRARIES"])
      assert.isUndefined(call?.env["NODE_OPTIONS"])
      assert.isUndefined(call?.env["BUN_OPTIONS"])
    }
    // Verify forwarder and gateway warnings surfaced without running sudo.
    assert.include(res.post?.forwarderWarning, "sudo scro setup forwarder --user alice --upgrade")
    assert.lengthOf(res.post?.gatewayWarnings ?? [], 1)
    assert.isFalse(capturedCmds.some((c) => c.cmd === "sudo"))
  })

  it("co-upgrades macOS libscro_se.dylib and rolls back on second rename failure", async () => {
    const root = makeTemp()
    const archiveName = "scro-0.15.0-darwin-arm64.tar.gz"
    const archiveBytes = makeTarGz([
      { name: "scro", content: "new-darwin-scro", mode: 0o755 },
      { name: "libscro_se.dylib", content: "new-dylib", mode: 0o755 },
    ])
    const binDir = join(root, "bin")
    mkdirSync(binDir, { recursive: true })
    const execPath = join(binDir, "scro")
    const dylibPath = join(binDir, "libscro_se.dylib")
    writeFileSync(execPath, "old-darwin-scro", { mode: 0o755 })
    writeFileSync(dylibPath, "old-dylib", { mode: 0o755 })

    // Fault on renaming staged scro -> execPath (after dylib was backed up and replaced).
    const depsFail = makeDeps(root, {
      platform: "darwin",
      arch: "arm64",
      execPath,
      fetchImpl: makeBinaryFetch(validManifest(), archiveName, archiveBytes),
      renameFile: async (src, dst) => {
        if (dst === execPath) throw new Error("simulated EXDEV on binary rename")
        renameSync(src, dst)
      },
    })
    const failRes = await runSelfUpgrade(defaultOptions(), depsFail)
    assert.isFalse(failRes.ok)
    assert.strictEqual(readFileSync(execPath, "utf8"), "old-darwin-scro")
    assert.strictEqual(readFileSync(dylibPath, "utf8"), "old-dylib")

    // Fault on renaming staged dylib -> dylibTarget (must restore backupDylib cleanly inside try/catch).
    const depsDylibFail = makeDeps(root, {
      platform: "darwin",
      arch: "arm64",
      execPath,
      fetchImpl: makeBinaryFetch(validManifest(), archiveName, archiveBytes),
      renameFile: async (src, dst) => {
        if (dst === dylibPath && !src.endsWith(".bak")) throw new Error("simulated dylib rename failure")
        renameSync(src, dst)
      },
    })
    const dylibFailRes = await runSelfUpgrade(defaultOptions(), depsDylibFail)
    assert.isFalse(dylibFailRes.ok)
    assert.strictEqual(readFileSync(execPath, "utf8"), "old-darwin-scro")
    assert.strictEqual(readFileSync(dylibPath, "utf8"), "old-dylib")

    // Happy path co-upgrade.
    const depsOk = makeDeps(root, {
      platform: "darwin",
      arch: "arm64",
      execPath,
      fetchImpl: makeBinaryFetch(validManifest(), archiveName, archiveBytes),
    })
    const okRes = await runSelfUpgrade(defaultOptions(), depsOk)
    assert.isTrue(okRes.ok)
    assert.strictEqual(readFileSync(execPath, "utf8"), "new-darwin-scro")
    assert.strictEqual(readFileSync(dylibPath, "utf8"), "new-dylib")
  })

  it("refuses macOS swap when sibling libscro_se.dylib is a symlink", async () => {
    const root = makeTemp()
    const archiveName = "scro-0.15.0-darwin-arm64.tar.gz"
    const archiveBytes = makeTarGz([
      { name: "scro", content: "new-darwin-scro", mode: 0o755 },
      { name: "libscro_se.dylib", content: "new-dylib", mode: 0o755 },
    ])
    const binDir = join(root, "bin")
    mkdirSync(binDir, { recursive: true })
    const execPath = join(binDir, "scro")
    const realTarget = join(root, "outside.dylib")
    writeFileSync(execPath, "old-darwin-scro", { mode: 0o755 })
    writeFileSync(realTarget, "outside", { mode: 0o755 })
    symlinkSync(realTarget, join(binDir, "libscro_se.dylib"))
    assert.isTrue(lstatSync(join(binDir, "libscro_se.dylib")).isSymbolicLink())

    const res = await runSelfUpgrade(
      defaultOptions(),
      makeDeps(root, {
        platform: "darwin",
        arch: "arm64",
        execPath,
        fetchImpl: makeBinaryFetch(validManifest(), archiveName, archiveBytes),
      }),
    )
    assert.isFalse(res.ok)
    assert.include(res.lines.join("\n"), "not a regular non-symlink file")
    assert.strictEqual(readFileSync(realTarget, "utf8"), "outside")
  })

  it("supports --check, already-up-to-date, and downgrade guard with --allow-downgrade", async () => {
    const root = makeTemp()
    const fetchCheck = makeBinaryFetch(validManifest({ security: true }), "unused.tar.gz", new Uint8Array())
    const checkRes = await runSelfUpgrade(defaultOptions({ check: true, yes: false }), makeDeps(root, { fetchImpl: fetchCheck }))
    assert.isTrue(checkRes.ok)
    assert.strictEqual(checkRes.action, "check")
    assert.include(checkRes.lines.join("\n"), "security release")
    assert.include(checkRes.lines.join("\n"), "https://scro.dev/docs/reference/changelog/#v0150--2026-12-31")

    const upToDate = await runSelfUpgrade(
      defaultOptions(),
      makeDeps(root, { currentVersion: "0.15.0", fetchImpl: fetchCheck }),
    )
    assert.isTrue(upToDate.ok)
    assert.strictEqual(upToDate.action, "up-to-date")

    const newerCheck = await runSelfUpgrade(
      defaultOptions({ check: true, yes: false }),
      makeDeps(root, { currentVersion: "0.16.0", fetchImpl: fetchCheck }),
    )
    assert.isTrue(newerCheck.ok)
    assert.include(newerCheck.lines.join("\n"), "refusing to downgrade")

    const newerUpgrade = await runSelfUpgrade(
      defaultOptions(),
      makeDeps(root, { currentVersion: "0.16.0", fetchImpl: fetchCheck }),
    )
    assert.isFalse(newerUpgrade.ok)
    assert.strictEqual(newerUpgrade.action, "refused")

    const refusedDowngrade = await runSelfUpgrade(
      defaultOptions({ version: "v0.13.0", allowDowngrade: false }),
      makeDeps(root, { currentVersion: "0.14.0" }),
    )
    assert.isFalse(refusedDowngrade.ok)
    assert.include(refusedDowngrade.lines[0], "--allow-downgrade")

    const allowedDowngrade = await runSelfUpgrade(
      defaultOptions({ version: "v0.13.0", allowDowngrade: true }),
      makeDeps(root, {
        currentVersion: "0.14.0",
        fetchImpl: makeBinaryFetch(
          validManifest({ version: "0.13.0" }),
          "scro-0.13.0-linux-x64.tar.gz",
          makeTarGz([{ name: "scro", content: "old-0.13.0", mode: 0o755 }]),
        ),
        runCommand: async (cmd, args) => {
          if (cmd === "uv" || cmd === "npm") return { code: 127, stdout: "", stderr: "" }
          if (args[0] === "--version") return { code: 0, stdout: "scro v0.13.0\n", stderr: "" }
          if (args[0] === "setup" && args[1] === "skill") return { code: 1, stdout: "", stderr: "symlink refused" }
          return { code: 1, stdout: "", stderr: "" }
        },
      }),
    )
    assert.isTrue(allowedDowngrade.ok)
    assert.strictEqual(allowedDowngrade.action, "downgraded")
    assert.isFalse(allowedDowngrade.post?.skillRefresh.ok)
    assert.include(allowedDowngrade.post?.skillRefresh.warning, "symlink refused")
  })

  it("warns that a noRollback release cannot be rolled back in the check, dry run, prompt and upgrade", async () => {
    const root = makeTemp()
    const archiveName = "scro-0.15.0-linux-x64.tar.gz"
    const archive = makeTarGz([{ name: "scro", content: "new", mode: 0o755 }])
    const fetchImpl = makeBinaryFetch(validManifest({ noRollback: true }), archiveName, archive)
    const warning = "scro v0.15.0 does not support rollback"
    for (const options of [{ check: true }, { dryRun: true }, { dryRun: true, version: "v0.15.0" }]) {
      const res = await runSelfUpgrade(defaultOptions({ yes: false, ...options }), makeDeps(root, { fetchImpl }))
      assert.isTrue(res.ok)
      assert.include(res.lines.join("\n"), warning)
      assert.include(res.warnings.join("\n"), warning)
      assert.strictEqual(res.manifest?.noRollback, true)
    }
    const prompts: Array<string> = []
    const cancelled = await runSelfUpgrade(
      defaultOptions({ yes: false }),
      makeDeps(root, {
        fetchImpl,
        isTTY: true,
        confirm: async (message) => {
          prompts.push(message)
          return false
        },
      }),
    )
    assert.strictEqual(cancelled.action, "cancelled")
    assert.strictEqual(cancelled.manifest?.noRollback, true)
    assert.include(prompts[0] ?? "", warning)
    const brewRefused = await runSelfUpgrade(
      defaultOptions({ yes: false }),
      makeDeps(root, { fetchImpl, execPath: "/opt/homebrew/Cellar/scro/0.14.0/bin/scro" }),
    )
    assert.isFalse(brewRefused.ok)
    assert.strictEqual(brewRefused.manifest?.noRollback, true)
    assert.include(brewRefused.lines.join("\n"), warning)
    assert.include(brewRefused.lines.join("\n"), "brew upgrade scro")
    const nonTtyRefused = await runSelfUpgrade(
      defaultOptions({ yes: false }),
      makeDeps(root, { fetchImpl, isTTY: false }),
    )
    assert.isFalse(nonTtyRefused.ok)
    assert.strictEqual(nonTtyRefused.manifest?.noRollback, true)
    assert.include(nonTtyRefused.lines.join("\n"), warning)
    const upgraded = await runSelfUpgrade(defaultOptions(), makeDeps(root, { fetchImpl }))
    assert.strictEqual(upgraded.action, "upgraded")
    assert.include(upgraded.lines.join("\n"), warning)
  })

  it("stays silent about rollback when the manifest allows it, names another release or cannot be read", async () => {
    const root = makeTemp()
    const sums = `${"a".repeat(64)}  scro-0.15.0-linux-x64.tar.gz\n`
    const bundle = testPki.signBundle({
      artifact: Buffer.from(sums, "utf8"),
      sanUri: `${RELEASE_WORKFLOW_IDENTITY_PREFIX}v0.15.0`,
    }).bundleBytes
    const withManifest = (manifest: Response) =>
      asFetch(async (input) => {
        const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url
        if (url === LATEST_MANIFEST_URL) return manifest
        if (url.endsWith("/SHA256SUMS.sigstore.json")) return new Response(bundle, { status: 200 })
        return new Response(sums, { status: 200 })
      })
    for (const manifest of [
      new Response(validManifest(), { status: 200 }),
      new Response(validManifest({ version: "0.16.0", noRollback: true }), { status: 200 }),
      new Response("down", { status: 503 }),
    ]) {
      const res = await runSelfUpgrade(
        defaultOptions({ dryRun: true, version: "v0.15.0" }),
        makeDeps(root, { fetchImpl: withManifest(manifest) }),
      )
      assert.isTrue(res.ok, res.lines.join("\n"))
      assert.notInclude(res.lines.join("\n"), "rollback")
    }
  })

  it("points at the laptop deployment's upgrade and lets the new binary refresh unmodified managed shims", async () => {
    const root = makeTemp()
    const shimDir = join(root, "home", ".local", "bin")
    mkdirSync(shimDir, { recursive: true })
    const shims: Readonly<Record<string, string>> = {
      gh: ghShimScriptV1,
      hcloud: hcloudShimScriptV1,
      aws: awsShimScript,
      gcloud: gcloudShimScriptV1,
      fly: flyShimScript,
      railway: `${ghShimScript}# edited\n`,
      e2b: "#!/bin/sh\necho mine\n",
    }
    for (const [name, content] of Object.entries(shims)) writeFileSync(join(shimDir, name), content, { mode: 0o755 })
    const archiveName = "scro-0.15.0-linux-x64.tar.gz"
    const archive = makeTarGz([{ name: "scro", content: "new", mode: 0o755 }])
    const calls: Array<{ readonly cmd: string; readonly args: string }> = []
    const deps = makeDeps(root, {
      fetchImpl: makeBinaryFetch(validManifest(), archiveName, archive),
      readLaptop: async () => ({ version: "0.14.0" }),
      runCommand: async (cmd, args) => {
        calls.push({ cmd, args: args.join(" ") })
        if (args[0] === "--version") return { code: 0, stdout: "scro v0.15.0\n", stderr: "" }
        if (args[1] === "gh") return { code: 0, stdout: "Updated. Kept ~/.local/bin/.gh.scro-backup-x/gh\nmore\n", stderr: "" }
        if (args[1] === "skill") return { code: 0, stdout: "", stderr: "" }
        return { code: 1, stdout: "", stderr: "disk full" }
      },
    })
    const res = await runSelfUpgrade(defaultOptions(), deps)
    assert.strictEqual(res.action, "upgraded")
    const setups = calls.filter((c) => c.args.endsWith("--shim"))
    assert.deepStrictEqual(setups, [
      { cmd: deps.execPath, args: "setup gh --shim" },
      { cmd: deps.execPath, args: "setup hcloud --shim" },
    ])
    assert.deepStrictEqual(res.post?.shims.refreshed, ["gh"])
    const out = res.lines.join("\n")
    assert.include(out, "Managed shims up to date: gh")
    assert.include(out, "could not refresh the managed hcloud shim (disk full). Run scro setup hcloud --shim")
    assert.include(out, ".gh.scro-backup-x/gh")
    for (const cli of ["aws", "gcloud"]) {
      assert.include(out, `the managed ${cli} shim may be from an older scro. Run scro setup ${cli} --shim`)
    }
    assert.notMatch(out, /managed (railway|e2b|fly)/)
    assert.include(out, "The laptop deployment runs scro v0.14.0 (CLI is now v0.15.0).")
    assert.include(out, "sudo scro setup laptop --upgrade --bundle <bundle dir>")
    assert.isFalse(calls.some((c) => c.cmd === "sudo"))
    for (const [name, content] of Object.entries(shims)) assert.strictEqual(readFileSync(join(shimDir, name), "utf8"), content)

    for (const version of ["0.15.0", "0.16.0"]) {
      const current = await runSelfUpgrade(
        defaultOptions(),
        makeDeps(makeTemp(), {
          fetchImpl: makeBinaryFetch(validManifest(), archiveName, archive),
          readLaptop: async () => ({ version }),
        }),
      )
      assert.strictEqual(current.action, "upgraded")
      assert.isUndefined(current.post?.laptopWarning)
    }
  })

  it("reads the laptop deployment's version from the systemd unit and the launchd plist", async () => {
    const root = makeTemp()
    const launchConfigPath = join(root, "laptop-launch.json")
    const gateServicePath = join(root, "gate.service")
    assert.isUndefined(await readLaptopDeployment({ launchConfigPath, gateServicePath }))
    writeFileSync(
      launchConfigPath,
      JSON.stringify({
        version: 1,
        proxy_url_base: "https://127.0.0.1:8080",
        agent_host: "scro.agent",
        ca_path: "/ca",
        ui_origin: "https://gate.example.com",
        vault_origin: "https://vault.example.com",
        proxy_port: 8080,
      }),
    )
    assert.deepStrictEqual(await readLaptopDeployment({ launchConfigPath, gateServicePath }), {})
    const input = {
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
      vaultOrigin: "https://vault.example.com",
      uiOrigin: "https://gate.example.com",
      uiPort: 8444,
      version: "v0.14.0",
    }
    for (const service of [renderLaptopGateService(input), renderLaptopGateLaunchDaemon({ ...input, logPath: "/Library/Logs/scro/gate.log" })]) {
      writeFileSync(gateServicePath, service)
      assert.deepStrictEqual(await readLaptopDeployment({ launchConfigPath, gateServicePath }), { version: "0.14.0" })
    }
  })

  it("upgrades uv-tool with PEP 440 prerelease flag and checks npm-global writability", async () => {
    const root = makeTemp()
    const uvToolDir = join(root, "uv-tools")
    const uvBin = join(uvToolDir, "scro", "bin", "scro")
    mkdirSync(join(uvToolDir, "scro", "bin"), { recursive: true })
    writeFileSync(uvBin, "uv-old", { mode: 0o755 })
    const uvCalls: Array<ReadonlyArray<string>> = []
    const uvRes = await runSelfUpgrade(
      defaultOptions({ version: "v0.15.0-rc.2" }),
      makeDeps(root, {
        execPath: uvBin,
        runCommand: async (cmd, args) => {
          uvCalls.push([cmd, ...args])
          if (cmd === "uv" && args[0] === "tool" && args[1] === "dir") return { code: 0, stdout: `${uvToolDir}\n`, stderr: "" }
          if (cmd === "uv" && args[0] === "tool" && args[1] === "install") return { code: 0, stdout: "ok\n", stderr: "" }
          if (args[0] === "setup" && args[1] === "skill") return { code: 0, stdout: "", stderr: "" }
          return { code: 1, stdout: "", stderr: "" }
        },
      }),
    )
    assert.isTrue(uvRes.ok)
    assert.strictEqual(uvRes.installMethod, "uv-tool")
    assert.isTrue(
      uvCalls.some(
        (c) => c.join(" ") === "uv tool install --force --prerelease=allow scro==0.15.0rc2",
      ),
    )

    const npmRoot = join(root, "npm", "lib", "node_modules")
    const npmBinDir = join(npmRoot, "@scro", "cli-linux-x64")
    const npmBin = join(npmBinDir, "scro")
    mkdirSync(npmBinDir, { recursive: true })
    writeFileSync(npmBin, "npm-old", { mode: 0o755 })
    const npmCalls: Array<ReadonlyArray<string>> = []
    const npmRes = await runSelfUpgrade(
      defaultOptions({ version: "v0.15.0" }),
      makeDeps(root, {
        execPath: npmBin,
        runCommand: async (cmd, args) => {
          npmCalls.push([cmd, ...args])
          if (cmd === "npm" && args[0] === "root") return { code: 0, stdout: `${npmRoot}\n`, stderr: "" }
          if (cmd === "npm" && args[0] === "install") return { code: 0, stdout: "ok\n", stderr: "" }
          if (args[0] === "setup" && args[1] === "skill") return { code: 0, stdout: "", stderr: "" }
          return { code: 1, stdout: "", stderr: "" }
        },
      }),
    )
    assert.isTrue(npmRes.ok)
    assert.strictEqual(npmRes.installMethod, "npm-global")
    assert.isTrue(npmCalls.some((c) => c.join(" ") === "npm install -g --ignore-scripts @scro/cli@0.15.0"))

    // Nested npm-global binary with <prefix>/bin/scro -> launcher.js produces zero false-positive PATH warning.
    const nestedRoot = join(root, "nested-npm")
    const nestedNodeModules = join(nestedRoot, "lib", "node_modules")
    const launcherPath = join(nestedNodeModules, "@scro", "cli", "launcher.js")
    const nestedBinDir = join(nestedNodeModules, "@scro", "cli", "node_modules", "@scro", "cli-linux-x64")
    const nestedBin = join(nestedBinDir, "scro")
    const prefixBinDir = join(nestedRoot, "bin")
    mkdirSync(nestedBinDir, { recursive: true })
    mkdirSync(prefixBinDir, { recursive: true })
    writeFileSync(launcherPath, "#!/usr/bin/env node\n", { mode: 0o755 })
    writeFileSync(nestedBin, "nested-npm-bin", { mode: 0o755 })
    symlinkSync(launcherPath, join(prefixBinDir, "scro"))
    const nestedRes = await runSelfUpgrade(
      defaultOptions({ version: "v0.15.0" }),
      makeDeps(root, {
        execPath: nestedBin,
        machine: { home: join(root, "home"), env: { PATH: `${prefixBinDir}:/usr/bin:/bin`, HOME: join(root, "home") } },
        runCommand: async (cmd, args) => {
          if (cmd === "npm" && args[0] === "root") return { code: 0, stdout: `${nestedNodeModules}\n`, stderr: "" }
          if (cmd === "npm" && args[0] === "install") return { code: 0, stdout: "ok\n", stderr: "" }
          if (args[0] === "setup" && args[1] === "skill") return { code: 0, stdout: "", stderr: "" }
          return { code: 1, stdout: "", stderr: "" }
        },
        readForwarder: async () => ({ version: "0.15.0", port: 18080, agents: {} }),
      }),
    )
    assert.isTrue(nestedRes.ok)
    assert.deepStrictEqual(nestedRes.shadowedPaths, [])
    assert.deepStrictEqual(nestedRes.warnings, [])
    assert.isUndefined(nestedRes.post?.forwarderWarning)

    // Unwritable npm-global fails closed printing sudo npm install -g @scro/cli@<ver>.
    if (typeof process.getuid !== "function" || process.getuid() !== 0) {
      chmodSync(npmBinDir, 0o555)
      try {
        const roNpmRes = await runSelfUpgrade(
          defaultOptions({ version: "v0.15.0" }),
          makeDeps(root, {
            execPath: npmBin,
            runCommand: async (cmd, args) => {
              if (cmd === "npm" && args[0] === "root") return { code: 0, stdout: `${npmRoot}\n`, stderr: "" }
              return { code: 127, stdout: "", stderr: "" }
            },
          }),
        )
        assert.isFalse(roNpmRes.ok)
        assert.strictEqual(roNpmRes.exitCode, 1)
        assert.include(roNpmRes.lines.join("\n"), "sudo npm install -g @scro/cli@0.15.0")
      } finally {
        chmodSync(npmBinDir, 0o755)
      }
    }
  })

  it("covers dry-run, interactive/TTY/JSON confirmation rules, and external-pm/unwritable/unknown refusals", async () => {
    const root = makeTemp()
    const archiveName = "scro-0.15.0-linux-x64.tar.gz"
    const drySums = `${"a".repeat(64)}  ${archiveName}\n`
    const dryBundle = testPki.signBundle({
      artifact: Buffer.from(drySums, "utf8"),
      sanUri: `${RELEASE_WORKFLOW_IDENTITY_PREFIX}v0.15.0`,
    }).bundleBytes
    const fetchedUrls: Array<string> = []
    const dryFetch = asFetch(async (input) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url
      fetchedUrls.push(url)
      if (url === LATEST_MANIFEST_URL) return new Response(validManifest(), { status: 200 })
      if (url.endsWith("/SHA256SUMS")) return new Response(drySums, { status: 200 })
      if (url.endsWith("/SHA256SUMS.sigstore.json")) return new Response(dryBundle, { status: 200 })
      return new Response("tarball should not be fetched", { status: 500 })
    })
    const dryRes = await runSelfUpgrade(
      defaultOptions({ dryRun: true, json: true, yes: false }),
      makeDeps(root, { fetchImpl: dryFetch }),
    )
    assert.isTrue(dryRes.ok)
    assert.strictEqual(dryRes.action, "dry-run")
    assert.strictEqual(dryRes.checksum, "a".repeat(64))
    assert.isFalse(fetchedUrls.some((u) => u.endsWith(".tar.gz")))
    assert.strictEqual(readFileSync(join(root, "bin", "scro"), "utf8"), "old-binary")

    // Non-TTY without --yes fails closed.
    const nonTty = await runSelfUpgrade(
      defaultOptions({ yes: false }),
      makeDeps(root, { isTTY: false, fetchImpl: dryFetch }),
    )
    assert.isFalse(nonTty.ok)
    assert.strictEqual(nonTty.exitCode, 1)
    assert.include(nonTty.lines[0], "non-interactive self upgrade requires --yes")

    // TTY with --json and without --yes fails closed (no prompt ANSI on JSON stdout).
    const jsonNoYes = await runSelfUpgrade(
      defaultOptions({ yes: false, json: true }),
      makeDeps(root, { isTTY: true, fetchImpl: dryFetch }),
    )
    assert.isFalse(jsonNoYes.ok)
    assert.strictEqual(jsonNoYes.exitCode, 1)
    assert.include(jsonNoYes.lines[0], "--json self upgrade requires --yes")

    // Interactive TTY cancel exits 0 with action cancelled.
    const cancelled = await runSelfUpgrade(
      defaultOptions({ yes: false }),
      makeDeps(root, { isTTY: true, confirm: async () => false, fetchImpl: dryFetch }),
    )
    assert.isTrue(cancelled.ok)
    assert.strictEqual(cancelled.exitCode, 0)
    assert.strictEqual(cancelled.action, "cancelled")

    // external-pm refusal (Homebrew) and unknown refusal (checkout) exit 1 with manual command.
    const brewRes = await runSelfUpgrade(
      defaultOptions({ version: "v0.15.0" }),
      makeDeps(root, { execPath: "/opt/homebrew/Cellar/scro/0.14.0/bin/scro" }),
    )
    assert.isFalse(brewRes.ok)
    assert.strictEqual(brewRes.exitCode, 1)
    assert.include(brewRes.lines.join("\n"), "brew upgrade scro")

    const checkoutBin = join(root, "repo", "gate", "apps", "cli", "dist", "scro")
    mkdirSync(join(root, "repo", "gate", "apps", "cli", "dist"), { recursive: true })
    writeFileSync(checkoutBin, "dev", { mode: 0o755 })
    const unknownRes = await runSelfUpgrade(
      defaultOptions({ version: "v0.15.0" }),
      makeDeps(root, { execPath: checkoutBin }),
    )
    assert.isFalse(unknownRes.ok)
    assert.strictEqual(unknownRes.exitCode, 1)
    assert.include(unknownRes.lines.join("\n"), "Manual upgrade:")

    if (typeof process.getuid !== "function" || process.getuid() !== 0) {
      const roDir = join(root, "ro-standalone")
      const roBin = join(roDir, "scro")
      mkdirSync(roDir, { mode: 0o755 })
      writeFileSync(roBin, "ro", { mode: 0o755 })
      chmodSync(roDir, 0o555)
      try {
        const unwritableRes = await runSelfUpgrade(
          defaultOptions({ version: "v0.15.0" }),
          makeDeps(root, { execPath: roBin }),
        )
        assert.isFalse(unwritableRes.ok)
        assert.strictEqual(unwritableRes.exitCode, 1)
        assert.include(unwritableRes.lines.join("\n"), "Manual upgrade:")
      } finally {
        chmodSync(roDir, 0o755)
      }
    }
  })

  it("fails closed before parsing SHA256SUMS when SHA256SUMS.sigstore.json is missing or invalid", async () => {
    const root = makeTemp()
    const archiveName = "scro-0.15.0-linux-x64.tar.gz"
    const sums = `${"a".repeat(64)}  ${archiveName}\n`
    const sumsBuf = Buffer.from(sums, "utf8")
    const cases: ReadonlyArray<{ readonly name: string; readonly bundle: () => Response; readonly expected: RegExp }> = [
      { name: "missing bundle", bundle: () => new Response("missing", { status: 404 }), expected: /HTTP 404/ },
      { name: "malformed json", bundle: () => new Response("{bad", { status: 200 }), expected: /not valid UTF-8 JSON/ },
      {
        name: "tampered sums",
        bundle: () =>
          new Response(
            testPki.signBundle({
              artifact: Buffer.from(`${"b".repeat(64)}  ${archiveName}\n`, "utf8"),
              sanUri: `${RELEASE_WORKFLOW_IDENTITY_PREFIX}v0.15.0`,
            }).bundleBytes,
            { status: 200 },
          ),
        expected: /messageDigest does not match|signature over SHA256SUMS is invalid/,
      },
      {
        name: "wrong workflow",
        bundle: () =>
          new Response(
            testPki.signBundle({
              artifact: sumsBuf,
              sanUri: "https://github.com/dsfaccini/scro/.github/workflows/images-release.yml@refs/tags/v0.15.0",
            }).bundleBytes,
            { status: 200 },
          ),
        expected: /identity mismatch/,
      },
      {
        name: "wrong tag",
        bundle: () =>
          new Response(
            testPki.signBundle({
              artifact: sumsBuf,
              sanUri: `${RELEASE_WORKFLOW_IDENTITY_PREFIX}v0.14.9`,
            }).bundleBytes,
            { status: 200 },
          ),
        expected: /identity mismatch/,
      },
      {
        name: "wrong issuer",
        bundle: () =>
          new Response(
            testPki.signBundle({
              artifact: sumsBuf,
              sanUri: `${RELEASE_WORKFLOW_IDENTITY_PREFIX}v0.15.0`,
              issuerV1: "https://evil.example.com",
              issuerV2: "https://evil.example.com",
            }).bundleBytes,
            { status: 200 },
          ),
        expected: /OIDC issuer mismatch/,
      },
      {
        name: "untrusted CA",
        bundle: () =>
          new Response(
            testPki.signBundle({
              artifact: sumsBuf,
              sanUri: `${RELEASE_WORKFLOW_IDENTITY_PREFIX}v0.15.0`,
              useUntrustedChain: true,
            }).bundleBytes,
            { status: 200 },
          ),
        expected: /does not chain to a pinned trusted Fulcio root CA/,
      },
    ]
    for (const c of cases) {
      const fetchImpl = asFetch(async (input) => {
        const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url
        if (url === LATEST_MANIFEST_URL) return new Response(validManifest(), { status: 200 })
        if (url.endsWith("/SHA256SUMS")) return new Response(sums, { status: 200 })
        if (url.endsWith("/SHA256SUMS.sigstore.json")) return c.bundle()
        return new Response("tarball must not be fetched", { status: 500 })
      })
      const res = await runSelfUpgrade(defaultOptions({ dryRun: true }), makeDeps(root, { fetchImpl }))
      assert.isFalse(res.ok, c.name)
      assert.strictEqual(res.exitCode, 1, c.name)
      assert.match(res.lines.join("\n"), c.expected, c.name)
    }
  })

  it.effect("routes scro self upgrade --version and rejects conflicting flags through the CLI parser", () =>
    Effect.gen(function* () {
      const conflict = yield* runCli({ url: "http://127.0.0.1:9" }, "self", "upgrade", "--check", "--dry-run")
      assert.strictEqual(conflict.code, 1)
      assert.include(conflict.err.join("\n"), "--check and --dry-run cannot be used together")

      // Must hit our --version validation/dev refusal rather than Effect CLI's built-in --version printer.
      const badVer = yield* runCli({ url: "http://127.0.0.1:9" }, "self", "upgrade", "--check", "--version", "not-a-semver")
      assert.strictEqual(badVer.code, 1)
      assert.include(badVer.err.join("\n"), "invalid --version")

      // --json emits structured JSON output on stdout even when refusing early.
      const jsonRefusal = yield* runCli({ url: "http://127.0.0.1:9" }, "self", "upgrade", "--check", "--version", "not-a-semver", "--json")
      assert.strictEqual(jsonRefusal.code, 1)
      const parsed = JSON.parse(jsonRefusal.out.join("\n"))
      assert.strictEqual(parsed.ok, false)
      assert.strictEqual(parsed.action, "refused")
    }),
  )
})
