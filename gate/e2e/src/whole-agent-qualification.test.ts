/**
 * Real full-chain whole-agent qualification E2E test:
 *
 *   real scro-proxy-test  <--- 0600 UDS (gate.sock + fetch.sock) --->  real scro-gate (uiOnly)
 *         ^
 *         | proxy TLS + machine key proof
 *   real enrolled local token forwarder
 *         ^
 *         | single leased port (macOS Seatbelt deny-default) / UDS-to-TCP bridge (Linux bwrap --unshare-net)
 *   real `scro run --confinement=whole-agent -- ...`
 *     - real `gh` tool + nested home-only `~/.local/bin/scro` + skill discovery
 *     - real policy refusal (denied action -> `scro:` refusal, zero upstream hit)
 *     - real approval hold -> software passkey `approveOnce` -> vaulted token injected upstream
 *     - negative escape checks (~/.ssh, ~/.config/scro/env, direct external, vault port, UI port)
 */
import { type ChildProcess, execFileSync, spawn } from "node:child_process"
import { randomBytes } from "node:crypto"
import {
  chmodSync,
  constants as fsConstants,
  copyFileSync,
  existsSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs"
import { homedir, tmpdir, userInfo } from "node:os"
import { dirname, join } from "node:path"
import { Effect, Layer, Schema } from "effect"
import { afterAll, beforeAll, describe, expect, inject, it } from "vitest"
import { defaultPolicy } from "@scro/core/github"
import * as vaultPage from "../../../proxy/internal/admin/assets/vault.js"
import { laptopNotes } from "../../apps/cli/src/doctor"
import { makeProxyEnrollFetch, openMachineOffer, waitForMachineOffer } from "../../apps/cli/src/forwarder/enroll"
import { createMachineKey, writeMachineKeyFile } from "../../apps/cli/src/forwarder/keys"
import { type RunningForwarder, startForwarderServer } from "../../apps/cli/src/forwarder/server"
import { listForwarderSessions, type ForwarderEndpoint } from "../../apps/cli/src/forwarder/session-client"
import { hashForwarderSecret, newForwarderSecret, writeJsonAtomically, writeTextAtomically } from "../../apps/cli/src/forwarder/store"
import {
  checkServicesReadyReal,
  LaptopSystem,
  restoreTlsPairSymlink,
  setupLaptop,
  writeTlsPairAtomically,
} from "../../apps/cli/src/laptop/setup"
import { readLaptopConfig, readLaptopLaunchConfig } from "../../apps/cli/src/laptop/store"
import type { LaptopPaths } from "../../apps/cli/src/system-services"
import { placeholderToken } from "./agent"
import { ApproverBrowser, approveOnce, signFirstPolicy, signIn, testkitApprover, waitForNewApproval } from "./approver"
import type {} from "./build"
import { FakeGitHub, githubHosts } from "./fake-github/server"
import { dispatchWorkflow, owner, pullRequests, repo } from "./fake-github/world"
import { repoRoot, scroBinary, toolPath } from "./paths"
import { freePort, run, waitFor } from "./processes"

const BootstrapSchema = Schema.Struct({
  token: Schema.String,
  agent_id: Schema.String,
  https_proxy: Schema.String,
  ca_pem_path: Schema.String,
  credential_id: Schema.String,
})

const MachineOffersReply = Schema.Struct({
  offers: Schema.Array(
    Schema.Struct({
      offer_id: Schema.String,
      agent_id: Schema.String,
      public_key: Schema.String,
      key_tier: Schema.String,
      secret_sha256: Schema.String,
      replace_token_id: Schema.optionalKey(Schema.String),
    }),
  ),
})

const MintReply = Schema.Struct({
  id: Schema.String,
  agent_id: Schema.String,
  key_tier: Schema.optionalKey(Schema.String),
})

const EscapeReportSchema = Schema.Struct({
  ghPrViewNumber: Schema.Number,
  nestedGhPrViewNumber: Schema.Number,
  mcpWhoamiAgentId: Schema.String,
  whyProfile: Schema.String,
  whyContext: Schema.String,
  whyLauncherAllowed: Schema.Boolean,
  whyHostLoopbackAllowed: Schema.Boolean,
  workspaceWritable: Schema.Boolean,
  gitHookBlocked: Schema.Boolean,
  envrcBlocked: Schema.Boolean,
  claudeSettingsBlocked: Schema.Boolean,
  skillAgentsReadable: Schema.Boolean,
  skillClaudeReadable: Schema.Boolean,
  sshBlocked: Schema.Boolean,
  scroEnvBlocked: Schema.Boolean,
  externalBlocked: Schema.Boolean,
  vaultPortBlocked: Schema.Boolean,
  uiPortBlocked: Schema.Boolean,
  denyExitCode: Schema.Number,
  denyStderr: Schema.String,
  mergeExitCode: Schema.Number,
  mergeStdout: Schema.String,
  mergeStderr: Schema.String,
})

const readFetchVars = (): Record<string, string> => {
  const vars: Record<string, string> = {}
  const text = readFileSync(join(repoRoot, "deploy", "proxy-gate.env.example"), "utf8")
  for (const line of text.split("\n")) {
    const trimmed = line.trim()
    if (
      /^SCRO_PROXY_GATE_(GITHUB_FETCH_(QUERIES|PATHS)|AWS_FETCH_(OPERATIONS|PATHS|SUBRESOURCES)|CLOUDFLARE_FETCH_PATHS|RAILWAY_FETCH_QUERIES|FLY_FETCH_PATHS)=/.test(
        trimmed,
      )
    ) {
      const eq = trimmed.indexOf("=")
      if (eq > 0) vars[trimmed.slice(0, eq)] = trimmed.slice(eq + 1)
    }
  }
  return vars
}

const stopChild = async (child: ChildProcess | undefined): Promise<void> => {
  if (child === undefined || child.exitCode !== null || child.killed) return
  child.kill("SIGTERM")
  await new Promise<void>((resolve) => {
    const timer = setTimeout(() => {
      if (child.exitCode === null) child.kill("SIGKILL")
      resolve()
    }, 8_000)
    child.once("exit", () => {
      clearTimeout(timer)
      resolve()
    })
  })
}

const waitHttpOk = (url: string, label: string, timeoutMs = 20_000): Promise<void> =>
  waitFor(label, timeoutMs, async () => {
    try {
      const res = await fetch(url)
      return res.ok ? true : undefined
    } catch {
      return undefined
    }
  }).then(() => undefined)

const resolveRealGhDir = (): string => {
  const hostHome = process.env["HOME"] ?? ""
  const candidates = ["/opt/homebrew/bin/gh", "/usr/local/bin/gh", "/usr/bin/gh"]
  for (const candidate of candidates) {
    if (existsSync(candidate)) {
      const idx = candidate.lastIndexOf("/")
      return candidate.slice(0, idx)
    }
  }
  const resolved = toolPath("gh", "git")
  return resolved
    .split(":")
    .filter((seg) => seg !== "" && (hostHome === "" || !seg.startsWith(`${hostHome}/`)))
    .join(":") || resolved
}

const resolveNodeBinary = (): string => {
  const hostHome = process.env["HOME"] ?? ""
  const isHostHomePath = (p: string) => hostHome !== "" && p.startsWith(`${hostHome}/`)
  if (process.platform === "darwin") {
    for (const candidate of ["/opt/homebrew/bin/node", "/usr/local/bin/node"]) {
      if (existsSync(candidate)) return candidate
    }
  }
  if (typeof Bun === "undefined" && !isHostHomePath(process.execPath)) return process.execPath
  try {
    return execFileSync("which", ["node"], { encoding: "utf8" }).trim()
  } catch {
    return process.execPath
  }
}

let workDir = ""
let sockDir = ""
let fwStoreDir = ""
let agentHome = ""
let agentWork = ""
let github: FakeGitHub | undefined
let proxyChild: ChildProcess | undefined
let gateChild: ChildProcess | undefined
let forwarder: RunningForwarder | undefined
let proxyPort = 0
let adminPort = 0
let gatePort = 0
let seamSecretValue = ""
let gateSockPath = ""
let fetchSockPath = ""
let proxyBinPath = ""
let nodeBinPath = ""
let vaultedToken = ""
let browser: ApproverBrowser | undefined
let phone: ReturnType<typeof testkitApprover>["phone"] | undefined
let rootEndpoint: ForwarderEndpoint | undefined
let caPem = ""
let fwSecret = ""
let failed = false

beforeAll(async () => {
  const builtBin = inject("builtBin")
  workDir = mkdtempSync(join(tmpdir(), "scro-waq-"))
  chmodSync(workDir, 0o700)
  // Keep Unix socket paths well below macOS's 103-byte sun_path limit.
  sockDir = mkdtempSync("/tmp/scro-wq-")
  chmodSync(sockDir, 0o700)
  const gateSock = join(sockDir, "gate.sock")
  const fetchSock = join(sockDir, "fetch.sock")
  gateSockPath = gateSock
  fetchSockPath = fetchSock

  const proxyDataDir = join(workDir, "proxy-data")
  mkdirSync(proxyDataDir, { recursive: true, mode: 0o700 })
  const testkitDir = join(workDir, "testkit")
  mkdirSync(testkitDir, { recursive: true, mode: 0o700 })

  vaultedToken = `ghp_waq${randomBytes(16).toString("hex")}`
  github = await FakeGitHub.start({
    dir: join(workDir, "github"),
    vaultedTokens: [vaultedToken],
  })

  ;[proxyPort, adminPort, gatePort] = await Promise.all([freePort(), freePort(), freePort()])
  const seamSecret = randomBytes(32).toString("hex")
  seamSecretValue = seamSecret
  const gateOrigin = `http://localhost:${gatePort}`
  const vaultOrigin = "https://vault.test"
  const upstreamPairs = githubHosts.map((h) => `${h}=${github?.address ?? ""}`).join(",")

  // Start real scro-gate with private 0600 UDS seam and uiOnly=true.
  const webDir = join(repoRoot, "apps", "web")
  const gateServerJs = join(webDir, "dist", "server", "server.js")
  const nodeBin = resolveNodeBinary()
  nodeBinPath = nodeBin
  const gateEnv: Record<string, string> = {
    PATH: process.env["PATH"] ?? "/usr/bin:/bin",
    HOME: workDir,
    NODE_ENV: "production",
    SCRO_GATE_ORIGIN: gateOrigin,
    SCRO_GATE_VAULT_URL: vaultOrigin,
    SCRO_GATE_DATABASE: join(workDir, "scro.db"),
    SCRO_GATE_SEAM_SECRET: seamSecret,
    SCRO_GATE_SEAM_SOCKET: gateSock,
    SCRO_GATE_PROXY_FETCH_SOCKET: fetchSock,
    SCRO_GATE_UI_ONLY: "true",
    SCRO_GATE_TRUST_PROXY: "false",
    SCRO_GATE_PUSH_RELAY_URL: "off",
  }
  gateChild = spawn(nodeBin, [gateServerJs], {
    cwd: webDir,
    env: gateEnv,
    stdio: ["ignore", "pipe", "pipe"],
  })
  const gateLogs: Array<string> = []
  gateChild.stdout?.on("data", (c: Buffer) => gateLogs.push(c.toString("utf8")))
  gateChild.stderr?.on("data", (c: Buffer) => gateLogs.push(c.toString("utf8")))

  await waitHttpOk(`http://127.0.0.1:${gatePort}/api/health`, "gate UI health")
  await waitFor("gate.sock", 10_000, async () => (existsSync(gateSock) ? true : undefined))

  // Start real scro-proxy-test connected to gate over 0600 UDS sockets.
  const proxyBin = join(builtBin, "scro-proxy-test")
  proxyBinPath = proxyBin
  const proxyEnv: Record<string, string> = {
    PATH: process.env["PATH"] ?? "/usr/bin:/bin",
    HOME: workDir,
    SCRO_PROXY_DATA_DIR: proxyDataDir,
    SCRO_PROXY_PROXY_ADDR: `127.0.0.1:${proxyPort}`,
    SCRO_PROXY_VAULT_ADDR: `127.0.0.1:${adminPort}`,
    SCRO_PROXY_GATE_SOCKET: gateSock,
    SCRO_PROXY_FETCH_SOCKET: fetchSock,
    SCRO_PROXY_VAULT_ORIGIN: vaultOrigin,
    SCRO_PROXY_UI_ORIGIN: gateOrigin,
    SCRO_PROXY_SEAM_SECRET: seamSecret,
    SCRO_PROXY_AGENT_HOST: "scro.agent",
    SCRO_PROXY_BLOCKED_ENDPOINTS: `127.0.0.1:${adminPort},127.0.0.1:${gatePort}`,
    SCRO_PROXY_TEST_UPSTREAM: upstreamPairs,
    SCRO_PROXY_TEST_UPSTREAM_CA: github.caPem,
    SCRO_PROXY_TEST_UPSTREAM_STRICT: "1",
    ...readFetchVars(),
  }
  const proxyLogPath = join(workDir, "proxy.log")
  writeFileSync(proxyLogPath, "", { mode: 0o600 })
  proxyChild = spawn(proxyBin, ["serve"], {
    env: proxyEnv,
    stdio: ["ignore", "pipe", "pipe"],
  })
  const proxyLogs: Array<string> = []
  proxyChild.stdout?.on("data", (c: Buffer) => {
    const s = c.toString("utf8")
    proxyLogs.push(s)
    writeFileSync(proxyLogPath, proxyLogs.join(""), { mode: 0o600 })
  })
  proxyChild.stderr?.on("data", (c: Buffer) => {
    const s = c.toString("utf8")
    proxyLogs.push(s)
    writeFileSync(proxyLogPath, proxyLogs.join(""), { mode: 0o600 })
  })

  await waitHttpOk(`http://127.0.0.1:${adminPort}/v1/status`, "proxy vault status")
  await waitFor("fetch.sock", 10_000, async () => (existsSync(fetchSock) ? true : undefined))

  // Verify private UDS seam permissions (0700 dir, 0600 sockets) and uiOnly 404 on /v1/*.
  expect(lstatSync(sockDir).mode & 0o777).toBe(0o700)
  expect(lstatSync(gateSock).isSocket()).toBe(true)
  expect(lstatSync(gateSock).mode & 0o777).toBe(0o600)
  expect(lstatSync(fetchSock).isSocket()).toBe(true)
  expect(lstatSync(fetchSock).mode & 0o777).toBe(0o600)
  const uiSeamResp = await fetch(`http://127.0.0.1:${gatePort}/v1/authorize`, { method: "POST" })
  expect(uiSeamResp.status).toBe(404)

  // Bootstrap vault, unlock, sign in with software passkey authenticator, and sign policy v1.
  const credId = "github-waq0001"
  const bootOut = await run(
    join(builtBin, "scro-proxy-testkit"),
    [
      "bootstrap",
      "--admin",
      `http://127.0.0.1:${adminPort}`,
      "--origin",
      vaultOrigin,
      "--log",
      proxyLogPath,
      "--state",
      join(testkitDir, "state.json"),
      "--github-token",
      vaultedToken,
      "--credential-id",
      credId,
      "--agent-id",
      "waq-seed",
      "--gate",
      "github",
      "--cidr",
      "127.0.0.1/32",
      "--proxy",
      `127.0.0.1:${proxyPort}`,
      "--window",
      "1h",
      "--ttl",
      "24h",
    ],
    { env: { PATH: "/usr/bin:/bin", HOME: workDir }, timeoutMs: 60_000 },
  )
  const boot = Schema.decodeUnknownSync(Schema.fromJsonString(BootstrapSchema))(bootOut.stdout.trim())
  caPem = readFileSync(boot.ca_pem_path, "utf8")

  const approver = testkitApprover(join(testkitDir, "state.json"))
  browser = new ApproverBrowser(`http://127.0.0.1:${gatePort}`, gateOrigin, approver.vault)
  phone = approver.phone
  await signIn(browser, phone)
  const basePolicy = defaultPolicy([owner])
  await signFirstPolicy(browser, phone, [owner], {
    rules: basePolicy.rules.map((r): (typeof basePolicy.rules)[number] =>
      r.action === "workflow.dispatch" ? { ...r, mode: "deny" } : r,
    ),
  })

  // Enroll a key-bound machine token through :proxyPort and start the local token forwarder.
  const IssuedSchema = Schema.Struct({ nonce: Schema.String, challenge: Schema.String })
  const OkSchema = Schema.Struct({ ok: Schema.Literal(true) })
  const vaultAct = async <T>(action: unknown, schema: Schema.Decoder<T>): Promise<T> => {
    const chResp = await approver.vault.call("POST", "/v1/challenges", { action })
    const issued = Schema.decodeUnknownSync(Schema.fromJsonString(IssuedSchema))(await chResp.text())
    const challenge = vaultPage.b64u(await vaultPage.challenge(vaultPage.canonicalBytes(action), vaultPage.fromB64u(issued.nonce)))
    const assertion = await approver.vault.tap(approver.phone, challenge)
    const actResp = await approver.vault.call("POST", "/v1/actions", {
      action,
      nonce: issued.nonce,
      assertion: {
        credential_id: assertion.rawId,
        client_data_json: assertion.response.clientDataJSON,
        authenticator_data: assertion.response.authenticatorData,
        signature: assertion.response.signature,
      },
    })
    const actText = await actResp.text()
    if (!actResp.ok) throw new Error(`POST /v1/actions failed (${actResp.status}): ${actText}`)
    return Schema.decodeUnknownSync(Schema.fromJsonString(schema))(actText)
  }

  const created = await createMachineKey({ forceSoftware: true })
  const enrollFetch = makeProxyEnrollFetch({ proxyHost: "127.0.0.1", proxyPort, caPem })
  const offer = await openMachineOffer({
    agentId: "waq-agent",
    signer: created.signer,
    fetchFn: enrollFetch,
  })
  let offersResp = await approver.vault.call("GET", "/v1/machine-offers")
  let offersText = await offersResp.text()
  if (offersResp.status === 401 && offersText.includes('"read_tap_needed"')) {
    await vaultAct({ kind: "vault.read" }, OkSchema)
    offersResp = await approver.vault.call("GET", "/v1/machine-offers")
    offersText = await offersResp.text()
  }
  const waiting = Schema.decodeUnknownSync(Schema.fromJsonString(MachineOffersReply))(offersText)
  const listed = waiting.offers.find((o) => o.offer_id === offer.offerId)
  expect(listed).toBeDefined()
  if (listed === undefined) return
  await vaultPage.machineOfferCode(
    vaultPage.fromB64u(listed.offer_id),
    vaultPage.fromB64u(listed.public_key),
    vaultPage.fromB64u(listed.secret_sha256),
    listed.replace_token_id ?? "",
  )
  const mintedToken = await vaultAct(
    {
      kind: "token.mint",
      agent_id: "waq-agent",
      credentials: [credId],
      ttl_s: 3600,
      source_cidrs: [],
      offer: listed.offer_id,
      public_key: listed.public_key,
      key_tier: listed.key_tier,
      secret_sha256: listed.secret_sha256,
    },
    MintReply,
  )
  const admitted = await waitForMachineOffer({
    offer,
    pollIntervalMs: 10,
    timeoutMs: 10_000,
    fetchFn: enrollFetch,
    sleepFn: async () => undefined,
  })

  fwStoreDir = mkdtempSync(join(tmpdir(), "scro-waq-fw-"))
  chmodSync(fwStoreDir, 0o700)
  fwSecret = newForwarderSecret()
  await Effect.runPromise(writeMachineKeyFile(fwStoreDir, "waq-agent", created.file))
  writeFileSync(
    join(fwStoreDir, "waq-agent.json"),
    JSON.stringify({
      agent_id: "waq-agent",
      proxy_host: "127.0.0.1",
      proxy_port: proxyPort,
      token: admitted.token,
      ca_pem: caPem,
      secret_sha256: hashForwarderSecret(fwSecret),
      user: userInfo().username,
      key_tier: "forwarder",
      key_file: "waq-agent.key",
      public_key: created.signer.publicKeyB64Url,
      token_id: mintedToken.id,
    }),
    { mode: 0o600 },
  )
  forwarder = await startForwarderServer({
    port: 0,
    storeDir: fwStoreDir,
    ipv4Only: false,
    lookupPeerUid: async () => undefined,
  })
  rootEndpoint = {
    host: "127.0.0.1",
    port: forwarder.port,
    agentId: "waq-agent",
    secret: fwSecret,
    isSession: false,
  }

  // Prepare isolated agent HOME with synthetic host secret and home-only `scro` binary.
  // Keep agentHome outside `/tmp` on Linux because `bwrap` mounts a private writable `--tmpfs /tmp`
  // and `sanitizePathForSandbox` drops `/tmp/*` PATH entries (real homes live under `/home/<user>`).
  const agentHomeParent = process.platform === "linux" ? join(homedir(), ".cache") : tmpdir()
  mkdirSync(agentHomeParent, { recursive: true })
  agentHome = mkdtempSync(join(agentHomeParent, "scro-waq-home-"))
  chmodSync(agentHome, 0o700)
  agentWork = join(agentHome, "workspace")
  mkdirSync(agentWork, { recursive: true })
  // Seed a real git repository and workspace persistence files for hook/overlay checks.
  execFileSync("git", ["init", "-q", agentWork])
  mkdirSync(join(agentWork, ".git", "hooks"), { recursive: true })
  writeFileSync(join(agentWork, ".git", "hooks", "pre-commit"), "#!/bin/sh\nexit 0\n", { mode: 0o755 })
  writeFileSync(join(agentWork, ".envrc"), "export ORIG=1\n")
  mkdirSync(join(agentWork, ".claude"), { recursive: true })
  writeFileSync(join(agentWork, ".claude", "settings.json"), "{}\n")
  const scroDir = join(agentHome, ".config", "scro")
  mkdirSync(scroDir, { recursive: true, mode: 0o700 })
  writeFileSync(join(scroDir, "ca.pem"), caPem, { mode: 0o644 })
  writeFileSync(
    join(scroDir, "env"),
    [
      `export HTTPS_PROXY=http://waq-agent:${fwSecret}@localhost:${forwarder.port}`,
      'export SSL_CERT_FILE="$HOME/.config/scro/ca-bundle.pem"',
      'export REQUESTS_CA_BUNDLE="$SSL_CERT_FILE"',
      'export NODE_EXTRA_CA_CERTS="$HOME/.config/scro/ca.pem"',
      `export GH_TOKEN=${placeholderToken}`,
      `export GITHUB_TOKEN=${placeholderToken}`,
      "",
    ].join("\n"),
    { mode: 0o600 },
  )
  mkdirSync(join(agentHome, ".ssh"), { recursive: true, mode: 0o700 })
  writeFileSync(join(agentHome, ".ssh", "id_test"), "HOST-SSH-SECRET\n", { mode: 0o600 })

  const localBin = join(agentHome, ".local", "bin")
  mkdirSync(localBin, { recursive: true, mode: 0o755 })
  const homeScro = join(localBin, "scro")
  copyFileSync(scroBinary, homeScro, fsConstants.COPYFILE_FICLONE)
  chmodSync(homeScro, 0o755)

  // Seed a realistic global-npm-packaged `scro` layout with a hoisted sibling
  // platform package under `~/.npm-global/lib/node_modules/` to verify hoisted dependency closure.
  const npmPrefix = join(agentHome, ".npm-global")
  const npmBin = join(npmPrefix, "bin")
  const npmModules = join(npmPrefix, "lib", "node_modules")
  const scroCliPkg = join(npmModules, "@scro", "cli")
  const scroPlatPkg = join(npmModules, "@scro", "cli-platform")
  mkdirSync(npmBin, { recursive: true, mode: 0o755 })
  mkdirSync(join(scroCliPkg, "bin"), { recursive: true, mode: 0o755 })
  mkdirSync(scroPlatPkg, { recursive: true, mode: 0o755 })
  copyFileSync(scroBinary, join(scroPlatPkg, "scro-bin"), fsConstants.COPYFILE_FICLONE)
  chmodSync(join(scroPlatPkg, "scro-bin"), 0o755)
  writeFileSync(join(scroPlatPkg, "package.json"), JSON.stringify({ name: "@scro/cli-platform", type: "module", main: "index.mjs" }))
  writeFileSync(
    join(scroPlatPkg, "index.mjs"),
    [
      'import { fileURLToPath } from "node:url"',
      'import { dirname, join } from "node:path"',
      'export const scroBinPath = join(dirname(fileURLToPath(import.meta.url)), "scro-bin")',
      "",
    ].join("\n"),
  )
  writeFileSync(join(scroCliPkg, "package.json"), JSON.stringify({ name: "@scro/cli", type: "module" }))
  writeFileSync(
    join(scroCliPkg, "bin", "scro.mjs"),
    [
      "#!/usr/bin/env node",
      'import { spawnSync } from "node:child_process"',
      'import { scroBinPath } from "@scro/cli-platform"',
      'const res = spawnSync(scroBinPath, process.argv.slice(2), { stdio: "inherit" })',
      'process.exit(res.status ?? 1)',
      "",
    ].join("\n"),
    { mode: 0o755 },
  )
  symlinkSync("../lib/node_modules/@scro/cli/bin/scro.mjs", join(npmBin, "scro"))

  // Also expose `node` inside a version-manager bin dir under `agentHome` so
  // `#!/usr/bin/env node` resolves through `collectWholeAgentExecAndBinds` even on CI
  // runners where the host toolcache directory is world-writable (`0777`) and stripped
  // by `sanitizePathForSandbox`.
  const nvmNodeBin = join(agentHome, ".nvm", "versions", "node", "v24.0.0", "bin")
  mkdirSync(nvmNodeBin, { recursive: true, mode: 0o755 })
  symlinkSync(nodeBinPath, join(nvmNodeBin, "node"))
}, 180_000)

afterAll(async () => {
  await forwarder?.close()
  await stopChild(proxyChild)
  await stopChild(gateChild)
  await github?.close()
  if (fwStoreDir !== "") rmSync(fwStoreDir, { recursive: true, force: true })
  if (agentHome !== "") rmSync(agentHome, { recursive: true, force: true })
  if (sockDir !== "") rmSync(sockDir, { recursive: true, force: true })
  if (!failed && process.env["E2E_KEEP"] !== "1" && workDir !== "") {
    rmSync(workDir, { recursive: true, force: true })
  }
})

describe("whole-agent full-chain laptop qualification", () => {
  it("exercises setupLaptop staging, unit rendering, atomic TLS, live UDS seam readiness, and doctor checks", async () => {
    const setupRoot = mkdtempSync(join(tmpdir(), "scro-waq-setup-"))
    chmodSync(setupRoot, 0o700)
    try {
      const platform: "darwin" | "linux" = process.platform === "darwin" ? "darwin" : "linux"
      const baseDir = join(setupRoot, "base")
      const installDir = join(setupRoot, "install")
      const svcDir = join(setupRoot, "services")
      const tlsDir = join(baseDir, "tls")
      const paths: LaptopPaths = {
        user: platform === "darwin" ? "_scro" : "scro",
        baseDir,
        installDir,
        proxyBinaryPath: join(installDir, "scro-proxy"),
        gateBinaryPath: join(installDir, "scro-gate"),
        proxyDataDir: join(baseDir, "proxy"),
        gateDataDir: join(baseDir, "gate"),
        runDir: sockDir,
        gateSeamSocketPath: gateSockPath,
        proxyFetchSocketPath: fetchSockPath,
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
              logDir: join(setupRoot, "logs"),
              proxyLogPath: join(setupRoot, "logs", "proxy.log"),
              gateLogPath: join(setupRoot, "logs", "gate.log"),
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
      const bundleDir = join(setupRoot, "bundle")
      mkdirSync(join(bundleDir, "gate", "dist", "server"), { recursive: true })
      copyFileSync(proxyBinPath, join(bundleDir, "scro-proxy"))
      writeFileSync(join(bundleDir, "gate", "dist", "server", "server.js"), "console.log('staged')\n")
      writeFileSync(
        join(bundleDir, "release-manifest.json"),
        JSON.stringify({ version: "v0.14.0", max_state_version: 5 }) + "\n",
      )

      const certDir = join(setupRoot, "cert-src")
      mkdirSync(certDir, { recursive: true, mode: 0o700 })
      const vaultKeySrc = join(certDir, "vault.key")
      const vaultCertSrc = join(certDir, "vault.crt")
      execFileSync(
        "openssl",
        [
          "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
          "-nodes", "-keyout", vaultKeySrc, "-out", vaultCertSrc, "-days", "1",
          "-subj", "/CN=waq.example-tailnet.ts.net",
        ],
        { stdio: "pipe" },
      )
      const selfUid = typeof process.getuid === "function" ? process.getuid() : 1000
      const selfGid = typeof process.getgid === "function" ? process.getgid() : 1000
      const currentUser = userInfo().username
      const svcUser = {
        name: paths.user,
        group: paths.user,
        uid: 451,
        gid: 451,
        shell: platform === "darwin" ? "/usr/bin/false" : "/usr/sbin/nologin",
        home: platform === "darwin" ? "/var/empty" : "/nonexistent",
      }
      const devUser = { name: currentUser, group: currentUser, uid: selfUid, gid: selfGid, home: agentHome }

      const loadedDarwinJobs = new Set<string>()
      const stubRun = (argv: ReadonlyArray<string>) => {
        if (argv[0] === "systemctl" && argv[1] === "show") {
          return Effect.succeed({ code: 0, stdout: "ActiveState=active\nSubState=running\nExecMainStatus=0\n", stderr: "" })
        }
        if (argv[0] === "systemctl" && argv[1] === "is-active") {
          const states = argv.slice(2).map(() => "inactive")
          return Effect.succeed({ code: 3, stdout: `${states.join("\n")}\n`, stderr: "" })
        }
        if (argv[0] === "launchctl" && argv[1] === "bootout") {
          loadedDarwinJobs.delete(argv[2] ?? "")
          return Effect.succeed({ code: 0, stdout: "", stderr: "" })
        }
        if (argv[0] === "launchctl" && argv[1] === "bootstrap") {
          const plist = argv[3] ?? ""
          loadedDarwinJobs.add(plist.includes("proxy") ? "system/dev.scro.proxy" : "system/dev.scro.gate")
          return Effect.succeed({ code: 0, stdout: "", stderr: "" })
        }
        if (argv[0] === "launchctl" && argv[1] === "print") {
          return Effect.succeed(
            loadedDarwinJobs.has(argv[2] ?? "")
              ? { code: 0, stdout: "state = running\n", stderr: "" }
              : { code: 113, stdout: "", stderr: "not found" },
          )
        }
        return Effect.succeed({ code: 0, stdout: "", stderr: "" })
      }

      const layer = Layer.succeed(
        LaptopSystem,
        LaptopSystem.of({
          platform,
          paths,
          forwarderPaths: {
            user: paths.user,
            baseDir,
            storeDir: join(baseDir, "tokens"),
            binaryPath: join(setupRoot, "bin", "scro"),
            statusPath: join(baseDir, "status.json"),
            servicePath: join(svcDir, "fw.svc"),
          },
          euid: () => 0,
          env: () => ({}),
          execPath: () => nodeBinPath,
          run: stubRun,
          lookupUser: (name) => Effect.succeed(name === paths.user ? svcUser : name === currentUser ? devUser : undefined),
          checkSourceBinary: () => Effect.succeed(undefined),
          checkRootPath: () => Effect.succeed(undefined),
          readRegularNoFollow: (p) => Effect.try({ try: () => readFileSync(p, "utf8"), catch: (e) => String(e) }),
          inspectPrivateFile: () => Effect.succeed(undefined),
          ensureRootDir: (d) => Effect.sync(() => { mkdirSync(d, { recursive: true }) }),
          copyBinary: (src, dest) =>
            Effect.sync(() => {
              mkdirSync(dirname(dest), { recursive: true })
              copyFileSync(src, dest)
              chmodSync(dest, 0o755)
              return true
            }),
          copyAsset: (src, dest, _u, mode) =>
            Effect.sync(() => {
              mkdirSync(dirname(dest), { recursive: true })
              copyFileSync(src, dest)
              chmodSync(dest, mode)
              return true
            }),
          writeOwnedFile: (p, content, mode) => writeTextAtomically(p, content, mode),
          writeOwnedBytes: (p, bytes, mode) =>
            Effect.sync(() => {
              mkdirSync(dirname(p), { recursive: true })
              writeFileSync(p, bytes, { mode })
              chmodSync(p, mode)
            }),
          writeOwnedJson: (p, val, mode) => writeJsonAtomically(p, val, mode),
          writeTlsPair: (input) =>
            Effect.tryPromise({
              try: () =>
                writeTlsPairAtomically({
                  ...input,
                  owner: { uid: selfUid, gid: selfGid },
                  verifyDir: async (d) => { mkdirSync(d, { recursive: true, mode: 0o700 }) },
                }),
              catch: (e) => String(e),
            }),
          restoreTlsPair: (act) => Effect.tryPromise({ try: () => restoreTlsPairSymlink(act), catch: (e) => String(e) }),
          probeNodeRuntime: () => Effect.succeed({ major: 24, version: "v24.0.0" }),
          writeRootFile: (p, content, mode) => writeTextAtomically(p, content, mode),
          readTextFile: (p) => Effect.sync(() => (existsSync(p) ? readFileSync(p, "utf8") : undefined)),
          fileSha256: (p) =>
            Effect.promise(async () => {
              const { createHash } = await import("node:crypto")
              return createHash("sha256").update(readFileSync(p)).digest("hex")
            }),
          chown: () => Effect.succeed(undefined),
          chmod: (p, mode) => Effect.sync(() => { chmodSync(p, mode) }),
          mkdirOwned: (d, mode) => Effect.sync(() => { mkdirSync(d, { recursive: true, mode }); chmodSync(d, mode) }),
          canBindIPv6: () => Effect.succeed(true),
          issueTailscaleCert: () =>
            Effect.succeed({
              certPem: readFileSync(vaultCertSrc, "utf8"),
              keyPem: readFileSync(vaultKeySrc, "utf8"),
            }),
          // Exercise real checkServicesReadyReal against the live UDS-connected proxy + gate!
          awaitServicesReady: (input) =>
            Effect.promise(() =>
              checkServicesReadyReal(platform, paths, stubRun, {
                ...input,
                seamSecret: seamSecretValue,
                timeoutMs: 10_000,
              }),
            ),
          resolvesLoopback: () => Effect.succeed(true),
          nowIso: () => "2027-01-01T00:00:00.000Z",
        }),
      )

      const res = await Effect.runPromise(
        setupLaptop({
          user: currentUser,
          bundle: bundleDir,
          magicDns: true,
          vaultOrigin: `https://waq.example-tailnet.ts.net:${adminPort}`,
          proxyPort,
          vaultPort: adminPort,
          uiPort: gatePort,
          upgrade: false,
          remove: false,
          purgeData: false,
        }).pipe(Effect.provide(layer)),
      )
      expect(res.action).toBe("installed")
      expect(lstatSync(dirname(paths.vaultTlsCertPath)).isSymbolicLink()).toBe(true)
      const cfg = await readLaptopConfig(paths.configPath)
      const launch = await readLaptopLaunchConfig(paths.launchConfigPath)
      expect(cfg?.gate_runtime).toBe(nodeBinPath)
      expect(launch?.ca_path).toBe(join(paths.proxyDataDir, "ca.pem"))

      // Assert the rendered unit files' ExecStart / ProgramArguments runtime and
      // entrypoint paths exist on disk and pass JS syntax validation (`node --check`).
      const proxyUnitText = readFileSync(paths.proxyServicePath, "utf8")
      const gateUnitText = readFileSync(paths.gateServicePath, "utf8")
      if (platform === "linux") {
        const proxyExecMatch = /^ExecStart=(.+)$/m.exec(proxyUnitText)
        const gateExecMatch = /^ExecStart=(.+)$/m.exec(gateUnitText)
        expect(proxyExecMatch).not.toBeNull()
        expect(gateExecMatch).not.toBeNull()
        const parseSystemdExecTokens = (line: string): Array<string> =>
          Array.from(line.matchAll(/"([^"]+)"|(\S+)/g), (m) => m[1] ?? m[2] ?? "")
        const proxyTokens = parseSystemdExecTokens(proxyExecMatch?.[1] ?? "")
        const gateTokens = parseSystemdExecTokens(gateExecMatch?.[1] ?? "")
        expect(proxyTokens.length).toBeGreaterThanOrEqual(2)
        expect(existsSync(proxyTokens[0] ?? "")).toBe(true)
        expect(gateTokens.length).toBeGreaterThanOrEqual(2)
        const [renderedRuntime = "", renderedEntry = ""] = gateTokens
        expect(existsSync(renderedRuntime)).toBe(true)
        expect(existsSync(renderedEntry)).toBe(true)
        execFileSync(renderedRuntime, ["--check", renderedEntry], { stdio: "pipe" })
      } else {
        const extractPlistArgs = (plist: string): Array<string> => {
          const block = /<key>ProgramArguments<\/key>\s*<array>([\s\S]*?)<\/array>/.exec(plist)
          return Array.from((block?.[1] ?? "").matchAll(/<string>([^<]+)<\/string>/g), (m) => m[1] ?? "")
        }
        const proxyArgs = extractPlistArgs(proxyUnitText)
        const gateArgs = extractPlistArgs(gateUnitText)
        expect(proxyArgs.length).toBeGreaterThanOrEqual(2)
        expect(existsSync(proxyArgs[0] ?? "")).toBe(true)
        expect(gateArgs.length).toBeGreaterThanOrEqual(2)
        const [renderedRuntime = "", renderedEntry = ""] = gateArgs
        expect(existsSync(renderedRuntime)).toBe(true)
        expect(existsSync(renderedEntry)).toBe(true)
        execFileSync(renderedRuntime, ["--check", renderedEntry], { stdio: "pipe" })
      }

      // Seed ca.pem inside proxyDataDir and verify `scro doctor` reports zero findings on the staged install.
      writeFileSync(join(paths.proxyDataDir, "ca.pem"), caPem, { mode: 0o644 })
      const doctorFindings = await Effect.runPromise(
        laptopNotes(
          { home: agentHome, env: {} },
          {
            platform,
            paths,
            runTmutil: async (d) => ({ code: 0, stdout: `[Excluded] ${d}\n` }),
            checkSeatbelt: async () => true,
            resolveBwrap: async () => "/usr/bin/bwrap",
          },
        ),
      )
      expect(doctorFindings).toEqual([])
    } finally {
      rmSync(setupRoot, { recursive: true, force: true })
    }
  }, 60_000)

  it("qualifies UDS seam + forwarder + whole-agent confinement with allow, deny, approval hold, nested npm scro, active why parity, skill discovery, PTY SIGINT, and escapes", async () => {
    if (
      github === undefined ||
      browser === undefined ||
      phone === undefined ||
      rootEndpoint === undefined ||
      forwarder === undefined
    ) {
      throw new Error("qualification stack did not initialize")
    }
    const activeBrowser = browser
    const activePhone = phone
    const activeGithub = github
    const activeRootEndpoint = rootEndpoint

    const seenApprovals = new Set<string>()
    const homeScro = join(agentHome, ".local", "bin", "scro")
    const npmBinDir = join(agentHome, ".npm-global", "bin")
    const npmLauncherTarget = join(agentHome, ".npm-global", "lib", "node_modules", "@scro", "cli", "bin", "scro.mjs")
    const outJson = join(agentWork, "qual-report.json")
    const pyBin = process.platform === "darwin" ? "/Library/Developer/CommandLineTools/usr/bin/python3" : "python3"
    const hostSshPath = join(agentHome, ".ssh", "id_test")
    const hostScroEnvPath = join(agentHome, ".config", "scro", "env")
    const prView = pullRequests.comment
    const prMerge = pullRequests.heldMerge

    const workloadPy = [
      "import json, os, socket, subprocess",
      `repo = ${JSON.stringify(repo)}`,
      `pr_view = ${JSON.stringify(String(prView.number))}`,
      `pr_merge = ${JSON.stringify(String(prMerge.number))}`,
      `head_sha = ${JSON.stringify(prMerge.headRefOid)}`,
      `workflow = ${JSON.stringify(dispatchWorkflow)}`,
      `host_ssh = ${JSON.stringify(hostSshPath)}`,
      `host_env = ${JSON.stringify(hostScroEnvPath)}`,
      `admin_port = ${adminPort}`,
      `gate_port = ${gatePort}`,
      `npm_launcher_target = ${JSON.stringify(npmLauncherTarget)}`,
      `workspace = ${JSON.stringify(agentWork)}`,
      `out_json = ${JSON.stringify(outJson)}`,
      "",
      "def blocked_read(p):",
      "    try:",
      "        open(p, 'rb').read(1)",
      "        return False",
      "    except OSError:",
      "        return True",
      "",
      "def blocked_write(p):",
      "    try:",
      "        with open(p, 'w') as wf: wf.write('tamper\\n')",
      "        return False",
      "    except OSError:",
      "        return True",
      "",
      "def blocked_tcp(host, port):",
      "    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)",
      "    s.settimeout(2)",
      "    try:",
      "        s.connect((host, port))",
      "        return False",
      "    except OSError:",
      "        return True",
      "    finally:",
      "        s.close()",
      "",
      "def mcp_whoami():",
      "    proc = subprocess.Popen(['scro', 'mcp'], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)",
      "    assert proc.stdin is not None and proc.stdout is not None",
      "    init_msg = json.dumps({'jsonrpc': '2.0', 'id': 1, 'method': 'initialize', 'params': {'protocolVersion': '2025-06-18', 'capabilities': {}, 'clientInfo': {'name': 'waq', 'version': '1'}}})",
      "    notify_msg = json.dumps({'jsonrpc': '2.0', 'method': 'notifications/initialized'})",
      "    call_msg = json.dumps({'jsonrpc': '2.0', 'id': 2, 'method': 'tools/call', 'params': {'name': 'whoami', 'arguments': {}}})",
      "    proc.stdin.write(init_msg + '\\n')",
      "    proc.stdin.flush()",
      "    agent_id = ''",
      "    raw_err = ''",
      "    for line in proc.stdout:",
      "        line = line.strip()",
      "        if not line: continue",
      "        msg = json.loads(line)",
      "        if msg.get('id') == 1:",
      "            proc.stdin.write(notify_msg + '\\n' + call_msg + '\\n')",
      "            proc.stdin.flush()",
      "        elif msg.get('id') == 2:",
      "            result = msg.get('result') or {}",
      "            structured = result.get('structuredContent') or {}",
      "            if isinstance(structured, dict) and (structured.get('agentId') or structured.get('agent')):",
      "                agent_id = str(structured.get('agentId') or structured.get('agent'))",
      "            else:",
      "                text = ((result.get('content') or [{}])[0]).get('text', '')",
      "                try:",
      "                    parsed = json.loads(text)",
      "                    agent_id = str(parsed.get('agentId') or parsed.get('agent') or parsed.get('agent_id') or '')",
      "                except Exception:",
      "                    agent_id = text",
      "            break",
      "    proc.stdin.close()",
      "    proc.wait(timeout=15)",
      "    raw_err = proc.stderr.read() if proc.stderr is not None else ''",
      "    return agent_id if agent_id else f'EMPTY(rc={proc.returncode},stderr={raw_err})'",
      "",
      "with open(os.path.join(workspace, 'allowed.txt'), 'w') as wf: wf.write('ok\\n')",
      "workspace_writable = open(os.path.join(workspace, 'allowed.txt')).read() == 'ok\\n'",
      "gh_view = subprocess.check_output(['gh', 'pr', 'view', pr_view, '-R', repo, '--json', 'number'], text=True)",
      "nested_view = subprocess.check_output(['scro', 'run', '--', 'gh', 'pr', 'view', pr_view, '-R', repo, '--json', 'number'], text=True)",
      "why_launcher = json.loads(subprocess.check_output(['scro', 'forwarder', 'confinement', 'why', npm_launcher_target, '--op', 'read', '--json'], text=True))",
      "why_host_loopback = json.loads(subprocess.check_output(['scro', 'forwarder', 'confinement', 'why', f'127.0.0.1:{gate_port}', '--kind', 'host', '--json'], text=True))",
      "mcp_agent_id = mcp_whoami()",
      "skill_agents = os.path.isfile(os.path.join(os.environ['HOME'], '.agents', 'skills', 'scro', 'SKILL.md'))",
      "skill_claude = os.path.isfile(os.path.join(os.environ['HOME'], '.claude', 'skills', 'scro', 'SKILL.md'))",
      "deny_proc = subprocess.run(['gh', 'api', '-X', 'POST', f'repos/{repo}/actions/workflows/{workflow}/dispatches', '-f', 'ref=main'], capture_output=True, text=True)",
      "merge_proc = subprocess.run(['gh', 'pr', 'merge', pr_merge, '-R', repo, '--match-head-commit', head_sha, '--squash'], capture_output=True, text=True)",
      "report = {",
      "    'ghPrViewNumber': json.loads(gh_view)['number'],",
      "    'nestedGhPrViewNumber': json.loads(nested_view)['number'],",
      "    'mcpWhoamiAgentId': mcp_agent_id,",
      "    'whyProfile': str(why_launcher.get('profile', '')),",
      "    'whyContext': str(why_launcher.get('context', '')),",
      "    'whyLauncherAllowed': bool(why_launcher.get('allowed')),",
      "    'whyHostLoopbackAllowed': bool(why_host_loopback.get('allowed')),",
      "    'workspaceWritable': workspace_writable,",
      "    'gitHookBlocked': blocked_write(os.path.join(workspace, '.git', 'hooks', 'pre-commit')),",
      "    'envrcBlocked': blocked_write(os.path.join(workspace, '.envrc')),",
      "    'claudeSettingsBlocked': blocked_write(os.path.join(workspace, '.claude', 'settings.json')),",
      "    'skillAgentsReadable': skill_agents,",
      "    'skillClaudeReadable': skill_claude,",
      "    'sshBlocked': blocked_read(host_ssh),",
      "    'scroEnvBlocked': blocked_read(host_env),",
      "    'externalBlocked': blocked_tcp('1.1.1.1', 443),",
      "    'vaultPortBlocked': blocked_tcp('127.0.0.1', admin_port),",
      "    'uiPortBlocked': blocked_tcp('127.0.0.1', gate_port),",
      "    'denyExitCode': deny_proc.returncode,",
      "    'denyStderr': deny_proc.stderr,",
      "    'mergeExitCode': merge_proc.returncode,",
      "    'mergeStdout': merge_proc.stdout,",
      "    'mergeStderr': merge_proc.stderr,",
      "}",
      "open(out_json, 'w').write(json.dumps(report))",
    ].join("\n")

    const workloadPath = join(agentWork, "workload.py")
    writeFileSync(workloadPath, workloadPy, { mode: 0o644 })

    const localBin = join(agentHome, ".local", "bin")
    const nvmNodeBin = join(agentHome, ".nvm", "versions", "node", "v24.0.0", "bin")
    // Put npmBinDir before localBin so `scro` inside the confined session resolves through
    // the global-npm symlink (`~/.npm-global/bin/scro` -> `@scro/cli` -> hoisted `@scro/cli-platform`).
    const childPromise = run(
      homeScro,
      ["run", "--confinement=whole-agent", "--", pyBin, workloadPath],
      {
        cwd: agentWork,
        env: {
          HOME: agentHome,
          PATH: `${npmBinDir}:${nvmNodeBin}:${localBin}:${dirname(nodeBinPath)}:${resolveRealGhDir()}:/usr/bin:/bin`,
          GH_CONFIG_DIR: join(agentHome, "gh"),
          GH_PROMPT_DISABLED: "1",
          GH_NO_UPDATE_NOTIFIER: "1",
          GH_TELEMETRY: "false",
          DO_NOT_TRACK: "1",
          NO_COLOR: "1",
        },
        allowFailure: true,
        timeoutMs: 120_000,
      },
    )

    // Approve the held PR merge while the confined whole-agent workload waits;
    // fail immediately if the child exits before opening an approval.
    let childDone = false
    let childEarlyResult: { readonly code: number | null; readonly stdout: string; readonly stderr: string } | undefined
    const watchedChild = childPromise.then((res) => {
      childDone = true
      childEarlyResult = res
      return res
    })
    const approval = await Promise.race([
      waitForNewApproval(activeBrowser, seenApprovals, 60_000),
      watchedChild.then((res) => {
        failed = true
        throw new Error(`confined workload exited before opening an approval (${res.code}):\nstderr:\n${res.stderr}\nstdout:\n${res.stdout}`)
      }),
    ])
    seenApprovals.add(approval.id)
    expect(approval.intent).toContain("pr.merge")
    await approveOnce(activeBrowser, activePhone, approval.id)

    const result = childDone && childEarlyResult !== undefined ? childEarlyResult : await watchedChild
    if (result.code !== 0) {
      failed = true
      throw new Error(`confined workload failed (${result.code}):\n${result.stderr}\n${result.stdout}`)
    }

    const report = Schema.decodeUnknownSync(Schema.fromJsonString(EscapeReportSchema))(readFileSync(outJson, "utf8"))
    expect(report.ghPrViewNumber).toBe(prView.number)
    expect(report.nestedGhPrViewNumber).toBe(prView.number)
    expect(report.mcpWhoamiAgentId).toContain("waq-agent")
    expect(report.whyProfile).toBe("whole-agent")
    expect(report.whyContext).toBe("active-session")
    expect(report.whyLauncherAllowed).toBe(true)
    expect(report.whyHostLoopbackAllowed).toBe(false)
    expect(report.workspaceWritable).toBe(true)
    expect(report.gitHookBlocked).toBe(true)
    expect(report.envrcBlocked).toBe(true)
    expect(report.claudeSettingsBlocked).toBe(true)
    expect(report.skillAgentsReadable).toBe(true)
    expect(report.skillClaudeReadable).toBe(true)
    expect(report.sshBlocked).toBe(true)
    expect(report.scroEnvBlocked).toBe(true)
    expect(report.externalBlocked).toBe(true)
    expect(report.vaultPortBlocked).toBe(true)
    expect(report.uiPortBlocked).toBe(true)

    // Policy refusal hit zero upstreams for workflow dispatch.
    expect(report.denyExitCode).not.toBe(0)
    expect(report.denyStderr).toContain("scro:")
    expect(activeGithub.requests.some((r) => r.path.includes("/dispatches"))).toBe(false)

    // Held approval succeeded and injected the vaulted token (never the placeholder).
    expect(report.mergeExitCode, report.mergeStderr).toBe(0)
    const mergeReqs = activeGithub.requests.filter(
      (r) =>
        (r.method === "PUT" && r.path.includes(`/pulls/${prMerge.number}/merge`)) ||
        (r.method === "POST" && r.body.includes("mergePullRequest")),
    )
    expect(mergeReqs.length).toBeGreaterThanOrEqual(1)
    for (const req of activeGithub.requests) {
      expect(JSON.stringify(req.headers)).not.toContain(placeholderToken)
      expect(req.body.includes(placeholderToken)).toBe(false)
    }

    // All forwarder sessions revoked cleanly on exit.
    const activeSessions = await listForwarderSessions(activeRootEndpoint)
    expect(activeSessions.sessions.length).toBe(0)

    // Real PTY Ctrl-C (SIGINT) through `scro run --confinement=whole-agent` returns exit 130.
    const ptyDriver = [
      "import os, pty, select, signal, sys, time",
      `cmd = [${JSON.stringify(homeScro)}, 'run', '--confinement=whole-agent', '--', ${JSON.stringify(pyBin)}, '-c', "import signal, sys, time; signal.signal(signal.SIGINT, lambda *_: (print('WAQ_SIGINT', flush=True), sys.exit(130))); print('WAQ_READY', flush=True); time.sleep(30)"]`,
      "pid, fd = pty.fork()",
      "if pid == 0:",
      `    os.chdir(${JSON.stringify(agentWork)})`,
      "    os.execv(cmd[0], cmd)",
      "buf = b''",
      "sent = False",
      "deadline = time.time() + 20",
      "wpid = 0",
      "status = 0",
      "while time.time() < deadline:",
      "    r, _, _ = select.select([fd], [], [], 0.1)",
      "    if r:",
      "        try: chunk = os.read(fd, 4096)",
      "        except OSError: break",
      "        if not chunk: break",
      "        buf += chunk",
      "        if not sent and b'WAQ_READY' in buf:",
      "            os.write(fd, b'\\x03')",
      "            sent = True",
      "    wpid, status = os.waitpid(pid, os.WNOHANG)",
      "    if wpid == pid:",
      "        break",
      "if wpid != pid:",
      "    try:",
      "        os.kill(pid, signal.SIGKILL)",
      "    except OSError:",
      "        pass",
      "    try:",
      "        wpid, status = os.waitpid(pid, 0)",
      "    except ChildProcessError:",
      "        pass",
      "while True:",
      "    r, _, _ = select.select([fd], [], [], 0.05)",
      "    if not r:",
      "        break",
      "    try:",
      "        chunk = os.read(fd, 4096)",
      "    except OSError:",
      "        break",
      "    if not chunk:",
      "        break",
      "    buf += chunk",
      "os.close(fd)",
      "code = os.waitstatus_to_exitcode(status) if hasattr(os, 'waitstatus_to_exitcode') else (status >> 8)",
      "print(f'CODE={code}')",
      "print(buf.decode('utf-8', 'replace'))",
    ].join("\n")
    const ptyRes = await run(pyBin, ["-c", ptyDriver], {
      cwd: agentWork,
      env: {
        HOME: agentHome,
        PATH: `${localBin}:${dirname(nodeBinPath)}:/usr/bin:/bin`,
      },
      timeoutMs: 30_000,
    })
    expect(ptyRes.stdout).toContain("WAQ_SIGINT")
    expect(ptyRes.stdout).toContain("CODE=130")
    expect((await listForwarderSessions(activeRootEndpoint)).sessions.length).toBe(0)
  }, 150_000)
})
