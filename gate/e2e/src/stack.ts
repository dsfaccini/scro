/**
 * Starts the whole chain on loopback: the fake GitHub, then the gate process
 * and the proxy process test build with `deploy/run-local.sh` (D153), the compose
 * topology as processes. Then it bootstraps the proxy process vault, whose
 * passkey the approver's software authenticator adopts from the testkit state
 * file, signs in through the vault page and signs policy version 1 listing
 * the test owner.
 * With `credentialOwners` the vault holds one token per owner in one credential
 * group, and the policy maps each credential to its owner (D181).
 */
import { execFileSync } from "node:child_process"
import { randomBytes, timingSafeEqual } from "node:crypto"
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs"
import { readFile } from "node:fs/promises"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { DatabaseSync } from "node:sqlite"
import { setTimeout as delay } from "node:timers/promises"
import { Schema } from "effect"
import { inject } from "vitest"
import { Agent } from "./agent"
import { ApproverBrowser, type Authenticator, signFirstPolicy, signIn, testkitApprover } from "./approver"
import { brokerDir, runLocal, toolEnv } from "./build"
import { FakeAws } from "./fake-aws"
import { FakeCloudflare } from "./fake-cloudflare"
import { FakeFly } from "./fake-fly"
import { FakeGoogle } from "./fake-google"
import { FakeGitHub, githubHosts } from "./fake-github/server"
import { FakeKeyApis } from "./fake-key-apis"
import { FakeRailway } from "./fake-railway"
import { owner } from "./fake-github/world"
import { computeAdmissionAck } from "../../apps/web/src/server/health"
import { isCanonicalB64u } from "../../apps/web/src/server/proxy-devices"
import { VaultState } from "../../apps/web/src/server/proxy-vault-state"
import { repoRoot } from "./paths"
import { freePort, run } from "./processes"
import { VaultActions } from "./vault-actions"

/** The agent id the capability token carries. */
export const agentId = "e2e-agent"

/** What `scro-proxy-testkit bootstrap` prints. */
const Bootstrap = Schema.Struct({
  token: Schema.String,
  agent_id: Schema.String,
  https_proxy: Schema.String,
  ca_pem_path: Schema.String,
  credential_id: Schema.String,
  credential_ids: Schema.Array(Schema.String),
})
export type Bootstrap = typeof Bootstrap.Type

/** The vault origin `deploy/run-local.sh` gives the proxy process and the gate process. */
export const vaultOrigin = "https://vault.test"

/**
 * The id of the default stack's one GitHub credential: one the vault page
 * could assign (C149). `deploy/run-local.sh` sets no
 * `SCRO_GATE_PROXY_CREDENTIAL_ID`, so the gate process reads with it as the
 * proxy process's one GitHub credential, which the credential read names.
 */
export const githubCredentialId = "github-k3n9x2ab"

/** A vaulted credential and the owner whose fine-grained token it stands for. */
export interface CredentialOwner {
  readonly credential: string
  readonly owner: string
}

export interface StackOptions {
  /** Optional loopback relay for observing the private Proxy-to-Gate seam. */
  readonly gateSeam?: (gateUrl: string) => Promise<{ readonly port: number; close(): Promise<void> }>
  /**
   * One credential per owner, all in the credential group `github`, listed and
   * mapped in policy version 1. Default: one credential and no group.
   */
  readonly credentialOwners?: ReadonlyArray<CredentialOwner>
  /** The policy's read credential, with `credentialOwners`. */
  readonly readCredential?: string
  /** Starts the proxy process with `SCRO_PROXY_PASSKEY_OFFERS=on` (`proxy/docs/design/ui-merge.md` §8). */
  readonly passkeyOffers?: boolean
  readonly adjustableClock?: boolean
  readonly gateOrigin?: string
  /** Also starts the fake AWS (`proxy/e2e/fake-aws`) and maps its hosts to it beside GitHub's. */
  readonly aws?: boolean
  /** Also starts the fake Google (`proxy/e2e/fake-google`) and maps its hosts to it beside GitHub's. */
  readonly google?: boolean
  /** Also starts the fake TypeSafe and Tailscale APIs (`fake-key-apis.ts`) and maps their hosts to it. */
  readonly keyApis?: boolean
  /** Also starts the fake Cloudflare (`fake-cloudflare.ts`) and maps `api.cloudflare.com` to it. */
  readonly cloudflare?: boolean
  /** Also starts the fake Railway (`fake-railway.ts`) and maps `backboard.railway.com` to it. */
  readonly railway?: boolean
  /** Also starts the fake Fly.io (`fake-fly.ts`) and maps `api.fly.io`, `api.machines.dev` and `registry.fly.io` to it. */
  readonly fly?: boolean
}

/**
 * Stops what `run-local.sh start` started in `dir`. Synchronous, so it also
 * runs on process exit. False when a process did not stop on SIGTERM and had
 * to be killed.
 */
const stopTopology = (dir: string) => {
  try {
    execFileSync("bash", [runLocal, "stop", dir], { stdio: "ignore" })
    return true
  } catch {
    return false
  }
}

const tail = (path: string, lines: number) =>
  existsSync(path) ? readFileSync(path, "utf8").split("\n").slice(-lines).join("\n") : "(no log)"

const Hex64 = Schema.String.check(Schema.isPattern(/^[0-9a-f]{64}$/))
const StagedHealth = Schema.Struct({
  r21_device_auth_v1: Schema.Literal(true),
  boot_id: Schema.String,
  vault_id: Hex64,
  mode: Schema.Literal("staged"),
  enforcement_generation: Schema.Literal("0"),
  fence_witness_hash: Schema.optionalKey(Hex64),
})
const StagedFence = Schema.Struct({
  vault_id: Hex64,
  enforcement_mode: Schema.Literal("staged"),
  enforcement_generation: Schema.Literal("0"),
  witness_hash: Hex64,
})

export async function waitForStagedWitnessReady(
  gateUrl: string,
  fencePath: string,
  vaultId: string,
  key: Uint8Array,
  probe: (url: string, init?: RequestInit) => Promise<Response> = fetch,
): Promise<void> {
  const signal = AbortSignal.timeout(12_000)
  let expected = "(unread)"
  let observed = "(unread)"
  try {
    for (;;) {
      const nonce = randomBytes(16).toString("base64url")
      const response = await probe(`${gateUrl}/api/health`, {
        headers: { "X-Scro-Admission-Nonce": nonce },
        signal,
        redirect: "error",
      })
      const text = await response.text()
      if (response.status !== 200) throw new Error(`staged Gate health answered ${response.status}`)
      const health = Schema.decodeUnknownSync(Schema.fromJsonString(StagedHealth))(text)
      if (health.vault_id !== vaultId || !isCanonicalB64u(health.boot_id, 16)) {
        throw new Error("staged Gate health has the wrong Vault or boot identity")
      }
      const witness = health.fence_witness_hash ?? ""
      const ack = response.headers.get("X-Scro-Admission-Ack")
      const mac = computeAdmissionAck(key, "gate", health.boot_id, nonce, "0", "staged", witness)
      if (ack === null || !isCanonicalB64u(ack, 32) || !timingSafeEqual(Buffer.from(ack), Buffer.from(mac))) {
        throw new Error("staged Gate health has an invalid admission ACK")
      }
      // Fence may advance while the Gate health response is in flight.
      const fence = Schema.decodeUnknownSync(Schema.fromJsonString(StagedFence))(
        await readFile(fencePath, { encoding: "utf8", signal }),
      )
      if (fence.vault_id !== vaultId) throw new Error("live staged Fence has the wrong Vault identity")
      expected = fence.witness_hash
      observed = witness || "(omitted)"
      if (witness === expected) return
      await delay(250, undefined, { signal })
    }
  } catch (error) {
    if (!signal.aborted) throw error
    throw new Error(`staged witness readiness timed out: expected ${expected}, observed ${observed}`, { cause: error })
  }
}

export class Stack {
  private constructor(
    /** Scratch directory with every log, key and database of the run. */
    readonly dir: string,
    readonly github: FakeGitHub,
    /** The approver device, signed in with `phone` through the vault page. */
    readonly browser: ApproverBrowser,
    /** The authenticator holding the passkey the testkit registered on the proxy process's list. */
    readonly phone: Authenticator,
    readonly agent: Agent,
    /** The GitHub token in the proxy process vault, the first one with several; only the fake GitHub may see it. */
    readonly vaultedToken: string,
    /** Each credential's token, with `credentialOwners`. */
    readonly vaultedTokens: ReadonlyMap<string, string>,
    /** The fake AWS, with `aws`. */
    readonly fakeAws: FakeAws | undefined,
    /** The fake Google, with `google`. */
    readonly fakeGoogle: FakeGoogle | undefined,
    /** The fake TypeSafe and Tailscale APIs, with `keyApis`. */
    readonly keyApis: FakeKeyApis | undefined,
    /** The fake Cloudflare, with `cloudflare`. */
    readonly fakeCloudflare: FakeCloudflare | undefined,
    /** The fake Railway, with `railway`. */
    readonly fakeRailway: FakeRailway | undefined,
    /** The fake Fly.io, with `fly`. */
    readonly fakeFly: FakeFly | undefined,
    private readonly onExit: () => void,
    readonly waitForStagedWitnessReady: () => Promise<void>,
    private readonly gateSeam?: { close(): Promise<void> },
  ) {}

  static async start(options: StackOptions = {}): Promise<Stack> {
    const dir = mkdtempSync(join(tmpdir(), "scro-e2e-"))
    const onExit = () => stopTopology(dir)
    let github: FakeGitHub | undefined
    let fakeAws: FakeAws | undefined
    let fakeGoogle: FakeGoogle | undefined
    let keyApis: FakeKeyApis | undefined
    let fakeCloudflare: FakeCloudflare | undefined
    let fakeRailway: FakeRailway | undefined
    let fakeFly: FakeFly | undefined
    let gateSeam: Awaited<ReturnType<NonNullable<StackOptions["gateSeam"]>>> | undefined
    try {
      const broker = brokerDir()

      const group = options.credentialOwners ?? []
      const vaultedTokens = new Map(group.map((c) => [c.credential, `ghp_e2e${randomBytes(16).toString("hex")}`]))
      const vaultedToken = vaultedTokens.values().next().value ?? `ghp_e2e${randomBytes(16).toString("hex")}`
      const upstream = await FakeGitHub.start({
        dir: join(dir, "github"),
        vaultedTokens: vaultedTokens.size > 0 ? [...vaultedTokens.values()] : [vaultedToken],
      })
      github = upstream
      if (options.aws === true) fakeAws = await FakeAws.start({ proxyDir: broker, dir: join(dir, "aws"), env: toolEnv() })
      if (options.google === true) fakeGoogle = await FakeGoogle.start({ proxyDir: broker, dir: join(dir, "google"), env: toolEnv() })
      if (options.keyApis === true) keyApis = await FakeKeyApis.start({ dir: join(dir, "key-apis") })
      if (options.cloudflare === true) fakeCloudflare = await FakeCloudflare.start({ dir: join(dir, "cloudflare") })
      if (options.railway === true) fakeRailway = await FakeRailway.start({ dir: join(dir, "railway") })
      if (options.fly === true) fakeFly = await FakeFly.start({ dir: join(dir, "fly") })
      // The test build reads one CA file whole: every running fake's CA.
      const upstreamCa = join(dir, "upstream-cas.pem")
      writeFileSync(
        upstreamCa,
        [upstream.caPem, ...[fakeAws, fakeGoogle, keyApis, fakeCloudflare, fakeRailway, fakeFly].flatMap((fake) => (fake === undefined ? [] : [fake.caPem]))]
          .map((p) => readFileSync(p, "utf8"))
          .join("\n"),
      )

      const [gatePort, proxyPort, adminPort, fetchPort] = await Promise.all([
        freePort(),
        freePort(),
        freePort(),
        freePort(),
      ])
      const gateOrigin = options.gateOrigin ?? `http://localhost:${gatePort}`
      const gateUrl = `http://127.0.0.1:${gatePort}`
      gateSeam = await options.gateSeam?.(gateUrl)
      process.once("exit", onExit)
      const clock = join(dir, "proxy-clock-seconds")
      if (options.adjustableClock === true) writeFileSync(clock, "0\n", { mode: 0o600 })
      await run("bash", [runLocal, "start", dir], {
        env: {
          ...toolEnv(),
          SCRO_PROXY_DIR: broker,
          PROXY_BUILD: "test",
          BUILT_BIN: inject("builtBin"),
          SCRO_PROXY_TEST_UPSTREAM: [
            ...githubHosts.map((host) => `${host}=${upstream.address}`),
            ...[fakeAws, fakeGoogle, keyApis, fakeCloudflare, fakeRailway, fakeFly].flatMap((fake) => (fake === undefined ? [] : [fake.testUpstream])),
          ].join(","),
          SCRO_PROXY_TEST_UPSTREAM_CA: upstreamCa,
          SCRO_GATE_PORT: String(gatePort),
          ...(gateSeam === undefined ? {} : { SCRO_RUN_LOCAL_GATE_SEAM_PORT: String(gateSeam.port) }),
          SCRO_GATE_ORIGIN: gateOrigin,
          PROXY_LISTEN_PORT: String(proxyPort),
          PROXY_VAULT_PORT: String(adminPort),
          PROXY_FETCH_PORT: String(fetchPort),
          ...(options.passkeyOffers === true ? { SCRO_PROXY_PASSKEY_OFFERS: "on" } : {}),
          ...(options.adjustableClock === true ? { SCRO_PROXY_TEST_CLOCK_FILE: clock } : {}),
        },
        cwd: repoRoot,
        timeoutMs: 600_000,
      })
      const testkitDir = join(dir, "testkit")
      mkdirSync(testkitDir, { mode: 0o700 })
      const bootstrap = await run(
        join(dir, "bin", "scro-proxy-testkit"),
        [
          "bootstrap",
          "--admin", `http://127.0.0.1:${adminPort}`, "--origin", vaultOrigin,
          "--log", join(dir, "proxy.log"), "--state", join(testkitDir, "state.json"),
          ...(group.length === 0
            ? ["--github-token", vaultedToken, "--credential-id", githubCredentialId]
            : ["--group", "github", ...group.flatMap((c) => ["--github-token", vaultedTokens.get(c.credential) ?? "", "--credential-id", c.credential])]),
          "--agent-id", agentId, "--gate", "github",
          "--cidr", "127.0.0.1/32", "--proxy", `127.0.0.1:${proxyPort}`, "--window", "1h", "--ttl", "24h",
        ],
        { env: { PATH: "/usr/bin:/bin", HOME: dir }, timeoutMs: 60_000 },
      )
      const boot = Schema.decodeUnknownSync(Schema.fromJsonString(Bootstrap))(bootstrap.stdout.trim())

      const state = await readVaultState(dir)
      const vaultId = Schema.decodeUnknownSync(Hex64)(state.vault_id)
      const fenceDir = join(dir, "fence")
      mkdirSync(fenceDir, { mode: 0o700 })
      const fencePath = join(fenceDir, "fence.json")
      const admissionKey = randomBytes(32)
      const keyPath = join(dir, "admission.key")
      writeFileSync(keyPath, admissionKey, { mode: 0o600 })
      const ready = () => waitForStagedWitnessReady(gateUrl, fencePath, vaultId, admissionKey)
      const { vault, phone } = testkitApprover(join(testkitDir, "state.json"), ready)
      const browser = new ApproverBrowser(gateUrl, gateOrigin, vault)
      const agentHome = join(dir, "agent-home")
      mkdirSync(agentHome, { mode: 0o700 })
      const stack = new Stack(
        dir, upstream, browser, phone, new Agent(agentHome, boot), vaultedToken, vaultedTokens,
        fakeAws, fakeGoogle, keyApis, fakeCloudflare, fakeRailway, fakeFly, onExit, ready, gateSeam,
      )
      // Seed only the predecessor's retained witness while Gate is stopped.
      await run("bash", [runLocal, "stop", dir, "gate"], { env: toolEnv(), cwd: repoRoot, timeoutMs: 60_000 })
      await stack.#restart("proxy", {
        SCRO_RUN_LOCAL_ALLOW_STAGED_BOOTSTRAP: "1",
        SCRO_PROXY_FENCE_PATH: fencePath,
        SCRO_PROXY_ADMISSION_KEY_FILE: keyPath,
      })
      await new VaultActions(stack).unlockVault()
      const db = new DatabaseSync(join(dir, "scro.db"))
      try {
        db.prepare("INSERT INTO vault_witness (id, state_seq, audit_records, vault_id) VALUES (1, 0, 0, ?) ON CONFLICT (id) DO UPDATE SET vault_id = excluded.vault_id").run(vaultId)
      } finally {
        db.close()
      }
      await stack.#restart("gate", { SCRO_GATE_ADMISSION_KEY_FILE: keyPath })
      await ready()
      // An agent signature's timestamp is in whole seconds, and the gate process refuses one from
      // before it started (`agent/signature.ts`), so a `scro` call in the second it started gets 503.
      await new Promise((resolve) => setTimeout(resolve, 1000 - (Date.now() % 1000)))
      await signIn(browser, phone)
      await signFirstPolicy(
        browser,
        phone,
        group.length === 0 ? [owner] : [...new Set(group.map((c) => c.owner))],
        group.length === 0
          ? {}
          : {
              credentials: group,
              ...(options.readCredential === undefined ? {} : { readCredential: options.readCredential }),
            },
      )

      return stack
    } catch (error) {
      stopTopology(dir)
      process.removeListener("exit", onExit)
      await github?.close()
      await fakeAws?.close()
      await fakeGoogle?.close()
      await keyApis?.close()
      await fakeCloudflare?.close()
      await fakeRailway?.close()
      await fakeFly?.close()
      await gateSeam?.close()
      throw new Error(`the e2e stack did not start; logs in ${dir}`, { cause: error })
    }
  }

  get origin(): string {
    return this.browser.origin
  }

  /**
   * Sends SIGTERM to the proxy process test build, waits for it to exit, and
   * starts it again on the same data dir and ports, then waits for its
   * listener, as a crash or an upgrade restarts it. It starts locked (proxy D5).
   */
  restartProxy(): Promise<void> {
    return this.#restart("proxy")
  }

  /** The same for the gate process, over the same database. */
  restartGate(): Promise<void> {
    return this.#restart("gate")
  }

  async #restart(name: "proxy" | "gate", env: Record<string, string> = {}) {
    await run("bash", [runLocal, "restart", this.dir, name], { env: { ...toolEnv(), ...env }, cwd: repoRoot, timeoutMs: 60_000 })
  }

  /** The vault state read on the fetch listener with the seam secret, as the gate process polls it (`proxy/docs/seam.md` §7). */
  vaultState(): Promise<VaultState> {
    return readVaultState(this.dir)
  }

  /** The last lines of each log, for a failed scenario. */
  logTail(lines = 40): string {
    return ["gate", "proxy"]
      .map((name) => `--- ${name}.log ---\n${tail(join(this.dir, `${name}.log`), lines)}`)
      .join("\n")
  }

  /**
   * Stops every process. Keeps the scratch directory when `keep` is true.
   * Fails when scro or the proxy process did not stop on SIGTERM.
   */
  async stop(keep: boolean): Promise<void> {
    const stopped = stopTopology(this.dir)
    process.removeListener("exit", this.onExit)
    await this.github.close()
    await this.fakeAws?.close()
    await this.fakeGoogle?.close()
    await this.keyApis?.close()
    await this.fakeCloudflare?.close()
    await this.fakeRailway?.close()
    await this.fakeFly?.close()
    await this.gateSeam?.close()
    if (!stopped) throw new Error(`scro or the proxy process did not stop within 10 s of SIGTERM; logs in ${this.dir}`)
    if (!keep) rmSync(this.dir, { recursive: true, force: true })
  }
}

async function readVaultState(dir: string): Promise<VaultState> {
  const topology = readFileSync(join(dir, "topology.sh"), "utf8")
  const exported = (name: string) => new RegExp(`^export ${name}=(.*)$`, "m").exec(topology)?.[1] ?? ""
  const response = await fetch(`${exported("PROXY_FETCH_URL")}/v1/vault-state`, {
    headers: { authorization: `Bearer ${exported("SCRO_GATE_SEAM_SECRET")}` },
  })
  if (!response.ok) throw new Error(`the vault state read answered ${response.status}`)
  return Schema.decodeUnknownSync(Schema.fromJsonString(VaultState))(await response.text())
}
