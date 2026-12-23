/**
 * Vitest-free build and topology launcher shared by the Vitest e2e suites
 * (`stack.ts`) and the autonomous rehearsal runner (`rehearse/`).
 *
 * Manages:
 * - content-addressed build reuse (`--reuse-build`, rejected in Tier 2)
 * - starting local provider fakes and writing one combined test CA bundle
 * - running `deploy/run-local.sh` with `SCRO_PROXY_TEST_UPSTREAM_STRICT=1` and
 *   `SCRO_GATE_PUSH_RELAY_URL=off`
 * - stopping processes cleanly on SIGTERM and cleaning up temporary state
 */
import { execFileSync } from "node:child_process"
import { createHash } from "node:crypto"
import { cpSync, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs"
import { homedir, tmpdir } from "node:os"
import { join, resolve } from "node:path"
import { FakeAws } from "./fake-aws"
import { FakeCloudflare } from "./fake-cloudflare"
import { FakeFly } from "./fake-fly"
import { FakeGitHub, githubHosts } from "./fake-github/server"
import { FakeGoogle } from "./fake-google"
import { FakeHetzner } from "./fake-hetzner"
import { FakeSlack } from "./fake-slack"
import { FakeKeyApis } from "./fake-key-apis"
import { FakeMcp } from "./fake-mcp"
import { FakeMcpOAuth } from "./fake-mcp-oauth"
import { FakeRailway } from "./fake-railway"
import { repoRoot, scroBinary } from "./paths"
import { freePort, run } from "./processes"

export const runLocal = join(repoRoot, "deploy", "run-local.sh")

/** The proxy process checkout: `SCRO_PROXY_DIR`, else `../proxy` next to `gate/`. */
export const brokerDir = (): string => {
  const dir = resolve(process.env["SCRO_PROXY_DIR"] ?? join(repoRoot, "..", "proxy"))
  if (!existsSync(join(dir, "cmd", "scro-proxy-testkit"))) {
    throw new Error(
      `${dir} is not a proxy process source with scro-proxy-testkit. ` +
        "Set SCRO_PROXY_DIR to one; see agent_docs/e2e.md.",
    )
  }
  return dir
}

/** The variables the build tools need from the caller's environment, and nothing else. */
export const toolEnv = (): Record<string, string> => {
  const env: Record<string, string> = {}
  for (const name of ["PATH", "HOME", "GOPATH", "GOCACHE", "GOMODCACHE", "GOFLAGS", "GOPROXY", "TMPDIR", "UV_CACHE_DIR"]) {
    const value = process.env[name]
    if (value !== undefined) env[name] = value
  }
  return env
}

const ignoreDirNames = new Set(["node_modules", "dist", ".git", ".output", ".vinxi", ".nitro", ".vite", "bin", "tmp"])

const collectFilesSorted = (root: string, rel = ""): Array<string> => {
  const target = rel === "" ? root : join(root, rel)
  if (!existsSync(target)) return []
  const entries = readdirSync(target, { withFileTypes: true }).toSorted((a, b) => a.name.localeCompare(b.name))
  const out: Array<string> = []
  for (const entry of entries) {
    if (entry.isDirectory()) {
      if (ignoreDirNames.has(entry.name)) continue
      out.push(...collectFilesSorted(root, rel === "" ? entry.name : `${rel}/${entry.name}`))
    } else if (entry.isFile()) {
      out.push(rel === "" ? entry.name : `${rel}/${entry.name}`)
    }
  }
  return out
}

const toolVersion = (cmd: string, args: ReadonlyArray<string>): string => {
  try {
    return execFileSync(cmd, args, { env: toolEnv(), encoding: "utf8" }).trim()
  } catch {
    return "unknown"
  }
}

/**
 * Computes a content digest over all proxy and gate build inputs, lockfiles,
 * build flags, and toolchain versions so `--reuse-build` never serves stale
 * artifacts.
 */
export const computeBuildDigest = (proxyDir: string): string => {
  const hash = createHash("sha256")
  const goBin = existsSync(join(homedir(), ".local", "go", "bin", "go")) ? join(homedir(), ".local", "go", "bin", "go") : "go"
  hash.update("flags:PROXY_BUILD=test:CGO_ENABLED=0:trimpath\n")
  hash.update(`go:${toolVersion(goBin, ["version"])}\n`)
  hash.update(`bun:${toolVersion("bun", ["--version"])}\n`)
  hash.update(`node:${process.version}\n`)

  const hashTree = (label: string, base: string, subpaths: ReadonlyArray<string>) => {
    for (const sub of subpaths) {
      const full = join(base, sub)
      if (!existsSync(full)) continue
      const statFiles = statSync(full).isDirectory()
        ? collectFilesSorted(full).map((f) => `${sub}/${f}`)
        : [sub]
      for (const rel of statFiles) {
        hash.update(`${label}:${rel}\0`)
        hash.update(readFileSync(join(base, rel)))
        hash.update("\0")
      }
    }
  }

  hashTree("proxy", proxyDir, ["go.mod", "go.sum", "cmd", "internal"])
  hashTree("gate", repoRoot, [
    "package.json",
    "bun.lock",
    "tsconfig.base.json",
    "deploy/run-local.sh",
    "deploy/proxy-gate.env.example",
    "packages/core/package.json",
    "packages/core/tsconfig.json",
    "packages/core/src",
    "packages/core/vendor",
    "apps/web/package.json",
    "apps/web/tsconfig.json",
    "apps/web/vite.config.ts",
    "apps/web/public",
    "apps/web/src",
    "apps/cli/package.json",
    "apps/cli/tsconfig.json",
    "apps/cli/src",
  ])
  return hash.digest("hex")
}

export interface BuiltArtifacts {
  /** Directory containing `scro-proxy-test` and `scro-proxy-testkit`. */
  readonly binDir: string
  /** Content digest of all build inputs and toolchain versions. */
  readonly digest: string
  /** True when binaries and built web/cli outputs were reused from cache. */
  readonly reused: boolean
  /** Removes scratch build directories (keeps content-addressed cache entries). */
  readonly cleanup: () => void
}

export interface BuildOptions {
  /** Reuse content-hashed binaries when inputs, dependencies, toolchain and flags match. */
  readonly reuseBuild?: boolean
  /** Reject `--reuse-build` when running in offline qualification tier. */
  readonly offlineQualification?: boolean
  /** Override cache directory (defaults to `~/.cache/scro/rehearse-builds`). */
  readonly cacheRoot?: string
}

const webDistServer = () => join(repoRoot, "apps", "web", "dist", "server", "server.js")
const webDigestStamp = () => join(repoRoot, "apps", "web", "dist", ".rehearse-digest")
const cliDigestStamp = () => join(repoRoot, "apps", "cli", "dist", ".rehearse-digest")

const readStamp = (path: string): string | undefined => (existsSync(path) ? readFileSync(path, "utf8").trim() : undefined)

/**
 * Builds `scro` CLI, `@scro/web`, `scro-proxy-test`, and `scro-proxy-testkit`,
 * or reuses matching content-hashed binaries when `reuseBuild` is true.
 */
export const buildArtifacts = async (options: BuildOptions = {}): Promise<BuiltArtifacts> => {
  const proxy = brokerDir()
  const reuse = options.reuseBuild === true
  if (reuse && options.offlineQualification === true) {
    throw new Error("--reuse-build is rejected in offline-qualification tier; run a fresh build instead")
  }
  const digest = computeBuildDigest(proxy)
  const cacheRoot = options.cacheRoot ?? join(homedir(), ".cache", "scro", "rehearse-builds")
  const cacheEntry = join(cacheRoot, digest)
  const stampFile = join(cacheEntry, "stamp.json")
  const cachedBin = join(cacheEntry, "bin")

  if (
    reuse &&
    existsSync(stampFile) &&
    existsSync(join(cachedBin, "scro-proxy-test")) &&
    existsSync(join(cachedBin, "scro-proxy-testkit")) &&
    existsSync(scroBinary) &&
    existsSync(webDistServer()) &&
    readStamp(webDigestStamp()) === digest &&
    readStamp(cliDigestStamp()) === digest
  ) {
    const stamp = readFileSync(stampFile, "utf8")
    if (stamp.includes(digest)) {
      return {
        binDir: cachedBin,
        digest,
        reused: true,
        cleanup: () => {},
      }
    }
  }

  const scratch = mkdtempSync(join(tmpdir(), "scro-e2e-build-"))
  const binDir = join(scratch, "bin")
  try {
    await run("bun", ["run", "--filter", "@scro/cli", "build"], { env: toolEnv(), cwd: repoRoot, timeoutMs: 600_000 })
    await run("bash", [runLocal, "build", binDir], {
      env: { ...toolEnv(), SCRO_PROXY_DIR: proxy, PROXY_BUILD: "test" },
      cwd: repoRoot,
      timeoutMs: 600_000,
    })
    writeFileSync(webDigestStamp(), `${digest}\n`, { mode: 0o600 })
    writeFileSync(cliDigestStamp(), `${digest}\n`, { mode: 0o600 })
  } catch (error) {
    rmSync(scratch, { recursive: true, force: true })
    throw error
  }

  if (reuse) {
    mkdirSync(cachedBin, { recursive: true, mode: 0o700 })
    cpSync(binDir, cachedBin, { recursive: true })
    writeFileSync(stampFile, JSON.stringify({ digest, builtAt: new Date().toISOString() }) + "\n", { mode: 0o600 })
    rmSync(scratch, { recursive: true, force: true })
    return {
      binDir: cachedBin,
      digest,
      reused: false,
      cleanup: () => {},
    }
  }

  return {
    binDir,
    digest,
    reused: false,
    cleanup: () => rmSync(scratch, { recursive: true, force: true }),
  }
}

/**
 * Stops what `run-local.sh start` started in `dir`. Synchronous, so it also
 * runs on process exit. False when a process did not stop on SIGTERM and had
 * to be killed.
 */
export const stopTopologyProcesses = (dir: string): boolean => {
  try {
    execFileSync("bash", [runLocal, "stop", dir], { stdio: "ignore" })
    return true
  } catch {
    return false
  }
}

export interface TopologyOptions {
  /** Directory with prebuilt `scro-proxy-test` and `scro-proxy-testkit`. */
  readonly builtBin: string
  /** Scratch directory to run in; created if omitted. */
  readonly dir?: string
  /** Logical UI origin for both processes (defaults to `http://localhost:<gatePort>`). */
  readonly gateOrigin?: string
  /** Optional loopback relay for observing the private Proxy-to-Gate seam. */
  readonly gateSeam?: (gateUrl: string) => Promise<{ readonly port: number; close(): Promise<void> }>
  /** Enable `SCRO_PROXY_TEST_UPSTREAM_STRICT=1` (fail closed on unmapped hosts/dials). */
  readonly strictUpstreams?: boolean
  /** Pass `SCRO_GATE_PUSH_RELAY_URL` to the gate process (defaults to `"off"`). */
  readonly pushRelayUrl?: string
  readonly passkeyOffers?: boolean
  readonly breachCanaries?: boolean
  readonly pgBroker?: boolean
  readonly adjustableClock?: boolean
  /** Vaulted GitHub tokens for `FakeGitHub` (default: starts one token if `github !== false`). */
  readonly githubTokens?: ReadonlyArray<string>
  /** Whether to start `FakeGitHub` (default: true). */
  readonly github?: boolean
  readonly aws?: boolean
  readonly google?: boolean
  readonly keyApis?: boolean
  readonly cloudflare?: boolean
  readonly railway?: boolean
  readonly fly?: boolean
  readonly hetzner?: boolean
  readonly slack?: boolean
  readonly mcp?: boolean
  readonly mcpOAuth?: boolean
}

export interface TopologyFakes {
  readonly github: FakeGitHub | undefined
  readonly aws: FakeAws | undefined
  readonly google: FakeGoogle | undefined
  readonly keyApis: FakeKeyApis | undefined
  readonly cloudflare: FakeCloudflare | undefined
  readonly railway: FakeRailway | undefined
  readonly fly: FakeFly | undefined
  readonly hetzner: FakeHetzner | undefined
  readonly slack: FakeSlack | undefined
  readonly mcp: FakeMcp | undefined
  readonly mcpOAuth: FakeMcpOAuth | undefined
}

export interface RunningTopology {
  readonly dir: string
  readonly gatePort: number
  readonly proxyPort: number
  readonly adminPort: number
  readonly fetchPort: number
  readonly gateOrigin: string
  readonly fakes: TopologyFakes
  readonly clockFile: string | undefined
  readonly restart: (name: "proxy" | "gate", extraEnv?: Readonly<Record<string, string>>) => Promise<void>
  readonly stopGateOnly: () => Promise<void>
  readonly advanceClock: (seconds: number) => void
  readonly logTail: (lines?: number) => string
  readonly stop: (keepDir?: boolean) => Promise<void>
}

const tailFile = (path: string, lines: number) =>
  existsSync(path) ? readFileSync(path, "utf8").split("\n").slice(-lines).join("\n") : "(no log)"

/**
 * Starts the requested local provider fakes plus `gate` and `proxytest` via
 * `deploy/run-local.sh` with no Vitest dependency and without bootstrapping
 * credentials or policies.
 */
export const startTopology = async (options: TopologyOptions): Promise<RunningTopology> => {
  const dir = options.dir ?? mkdtempSync(join(tmpdir(), "scro-topo-"))
  mkdirSync(dir, { recursive: true, mode: 0o700 })
  const onExit = () => stopTopologyProcesses(dir)

  let github: FakeGitHub | undefined
  let fakeAws: FakeAws | undefined
  let fakeGoogle: FakeGoogle | undefined
  let keyApis: FakeKeyApis | undefined
  let fakeCloudflare: FakeCloudflare | undefined
  let fakeRailway: FakeRailway | undefined
  let fakeFly: FakeFly | undefined
  let fakeHetzner: FakeHetzner | undefined
  let fakeSlack: FakeSlack | undefined
  let fakeMcp: FakeMcp | undefined
  let fakeMcpOAuth: FakeMcpOAuth | undefined
  let gateSeam: Awaited<ReturnType<NonNullable<TopologyOptions["gateSeam"]>>> | undefined

  const closeFakes = async () => {
    await github?.close()
    await fakeAws?.close()
    await fakeGoogle?.close()
    await keyApis?.close()
    await fakeCloudflare?.close()
    await fakeRailway?.close()
    await fakeFly?.close()
    await fakeHetzner?.close()
    await fakeSlack?.close()
    await fakeMcp?.close()
    await fakeMcpOAuth?.close()
    await gateSeam?.close()
  }

  try {
    const broker = brokerDir()
    if (options.github !== false) {
      github = await FakeGitHub.start({
        dir: join(dir, "github"),
        vaultedTokens: options.githubTokens ?? ["ghp_e2edefaultplaceholder0000000000"],
      })
    }
    if (options.aws === true) fakeAws = await FakeAws.start({ proxyDir: broker, dir: join(dir, "aws"), env: toolEnv() })
    if (options.google === true) fakeGoogle = await FakeGoogle.start({ proxyDir: broker, dir: join(dir, "google"), env: toolEnv() })
    if (options.keyApis === true) keyApis = await FakeKeyApis.start({ dir: join(dir, "key-apis") })
    if (options.cloudflare === true) fakeCloudflare = await FakeCloudflare.start({ dir: join(dir, "cloudflare") })
    if (options.railway === true) fakeRailway = await FakeRailway.start({ dir: join(dir, "railway") })
    if (options.fly === true) fakeFly = await FakeFly.start({ dir: join(dir, "fly") })
    if (options.hetzner === true) fakeHetzner = await FakeHetzner.start({ dir: join(dir, "hetzner") })
    if (options.slack === true) fakeSlack = await FakeSlack.start({ dir: join(dir, "slack") })
    if (options.mcp === true) fakeMcp = await FakeMcp.start({ dir: join(dir, "mcp") })
    if (options.mcpOAuth === true) fakeMcpOAuth = await FakeMcpOAuth.start({ dir: join(dir, "mcp-oauth") })

    const caPaths: Array<string> = []
    const upstreamPairs: Array<string> = []
    if (github !== undefined) {
      caPaths.push(github.caPem)
      for (const host of githubHosts) upstreamPairs.push(`${host}=${github.address}`)
    }
    for (const fake of [fakeAws, fakeGoogle, keyApis, fakeCloudflare, fakeRailway, fakeFly, fakeHetzner, fakeSlack, fakeMcp, fakeMcpOAuth]) {
      if (fake !== undefined) {
        caPaths.push(fake.caPem)
        upstreamPairs.push(fake.testUpstream)
      }
    }
    if (caPaths.length === 0 || upstreamPairs.length === 0) {
      throw new Error("startTopology requires at least one fake upstream")
    }

    const upstreamCa = join(dir, "upstream-cas.pem")
    writeFileSync(upstreamCa, caPaths.map((p) => readFileSync(p, "utf8")).join("\n"), { mode: 0o600 })

    const [gatePort, proxyPort, adminPort, fetchPort] = await Promise.all([freePort(), freePort(), freePort(), freePort()])
    const gateOrigin = options.gateOrigin ?? `http://localhost:${gatePort}`
    const gateUrl = `http://127.0.0.1:${gatePort}`
    gateSeam = await options.gateSeam?.(gateUrl)
    const clockFile = options.adjustableClock === true ? join(dir, "proxy-clock-seconds") : undefined
    if (clockFile !== undefined) writeFileSync(clockFile, "0\n", { mode: 0o600 })

    process.once("exit", onExit)
    await run("bash", [runLocal, "start", dir], {
      env: {
        ...toolEnv(),
        SCRO_PROXY_DIR: broker,
        PROXY_BUILD: "test",
        BUILT_BIN: options.builtBin,
        SCRO_PROXY_TEST_UPSTREAM: upstreamPairs.join(","),
        SCRO_PROXY_TEST_UPSTREAM_CA: upstreamCa,
        ...(options.strictUpstreams === true ? { SCRO_PROXY_TEST_UPSTREAM_STRICT: "1" } : {}),
        SCRO_GATE_PORT: String(gatePort),
        ...(gateSeam === undefined ? {} : { SCRO_RUN_LOCAL_GATE_SEAM_PORT: String(gateSeam.port) }),
        SCRO_GATE_ORIGIN: gateOrigin,
        SCRO_GATE_PUSH_RELAY_URL: options.pushRelayUrl ?? "off",
        PROXY_LISTEN_PORT: String(proxyPort),
        PROXY_VAULT_PORT: String(adminPort),
        PROXY_FETCH_PORT: String(fetchPort),
        ...(options.passkeyOffers === true ? { SCRO_PROXY_PASSKEY_OFFERS: "on" } : {}),
        ...(options.breachCanaries === true ? { SCRO_PROXY_BREACH_CANARIES: "on" } : {}),
        ...(options.pgBroker === true ? { SCRO_PROXY_PG_BROKER: "on" } : {}),
        ...(clockFile === undefined ? {} : { SCRO_PROXY_TEST_CLOCK_FILE: clockFile }),
      },
      cwd: repoRoot,
      timeoutMs: 600_000,
    })

    let clockOffset = 0
    return {
      dir,
      gatePort,
      proxyPort,
      adminPort,
      fetchPort,
      gateOrigin,
      fakes: { github, aws: fakeAws, google: fakeGoogle, keyApis, cloudflare: fakeCloudflare, railway: fakeRailway, fly: fakeFly, hetzner: fakeHetzner, slack: fakeSlack, mcp: fakeMcp, mcpOAuth: fakeMcpOAuth },
      clockFile,
      restart: async (name, extraEnv = {}) => {
        await run("bash", [runLocal, "restart", dir, name], { env: { ...toolEnv(), ...extraEnv }, cwd: repoRoot, timeoutMs: 60_000 })
      },
      stopGateOnly: async () => {
        await run("bash", [runLocal, "stop", dir, "gate"], { env: toolEnv(), cwd: repoRoot, timeoutMs: 60_000 })
      },
      advanceClock: (seconds) => {
        if (clockFile === undefined) throw new Error("topology was started without adjustableClock")
        clockOffset += seconds
        writeFileSync(clockFile, `${clockOffset}\n`, { mode: 0o600 })
      },
      logTail: (lines = 40) =>
        ["gate", "proxy"].map((name) => `--- ${name}.log ---\n${tailFile(join(dir, `${name}.log`), lines)}`).join("\n"),
      stop: async (keepDir = false) => {
        const stopped = stopTopologyProcesses(dir)
        process.removeListener("exit", onExit)
        await closeFakes()
        if (!keepDir) rmSync(dir, { recursive: true, force: true })
        if (!stopped) throw new Error(`scro or the proxy process did not stop within 10 s of SIGTERM; logs in ${dir}`)
      },
    }
  } catch (error) {
    stopTopologyProcesses(dir)
    process.removeListener("exit", onExit)
    await closeFakes()
    throw new Error(`topology did not start; logs in ${dir}`, { cause: error })
  }
}
