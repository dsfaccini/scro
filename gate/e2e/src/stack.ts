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
import { randomBytes, timingSafeEqual } from "node:crypto"
import { mkdirSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs"
import { readFile } from "node:fs/promises"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { DatabaseSync } from "node:sqlite"
import { setTimeout as delay } from "node:timers/promises"
import { Schema } from "effect"
import { inject } from "vitest"
import type {} from "./build"
import { Agent } from "./agent"
import { ApproverBrowser, type Authenticator, signFirstPolicy, signIn, testkitApprover } from "./approver"
import type { FakeAws } from "./fake-aws"
import type { FakeCloudflare } from "./fake-cloudflare"
import type { FakeFly } from "./fake-fly"
import type { FakeGoogle } from "./fake-google"
import type { FakeGitHub } from "./fake-github/server"
import type { FakeHetzner } from "./fake-hetzner"
import type { FakeSlack } from "./fake-slack"
import type { FakeMcp } from "./fake-mcp"
import type { FakeMcpOAuth } from "./fake-mcp-oauth"
import type { FakeKeyApis } from "./fake-key-apis"
import type { FakeRailway } from "./fake-railway"
import { owner } from "./fake-github/world"
import { computeAdmissionAck } from "../../apps/web/src/server/health"
import { isCanonicalB64u } from "../../apps/web/src/server/proxy-devices"
import { VaultState } from "../../apps/web/src/server/proxy-vault-state"
import { run } from "./processes"
import { type RunningTopology, startTopology } from "./topology"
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
  /** Starts the proxy process with `SCRO_PROXY_BREACH_CANARIES=on`. */
  readonly breachCanaries?: boolean
  /** Starts the proxy process with `SCRO_PROXY_PG_BROKER=on`. */
  readonly pgBroker?: boolean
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
  /** Also starts the fake Hetzner Cloud (`fake-hetzner.ts`) and maps `api.hetzner.cloud` to it. */
  readonly hetzner?: boolean
  /** Also starts the fake Slack (`fake-slack.ts`) and maps `slack.com` and `files.slack.com` to it. */
  readonly slack?: boolean
  /** Also starts the fake MCP server (`fake-mcp.ts`) and maps `mcp.e2e.test` to it. */
  readonly mcp?: boolean
  /** Also starts the fake OAuth 2.1 AS + MCP server (`fake-mcp-oauth.ts`). */
  readonly mcpOAuth?: boolean
}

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
    /** The fake Hetzner Cloud, with `hetzner`. */
    readonly fakeHetzner: FakeHetzner | undefined,
    /** The fake Slack, with `slack`. */
    readonly fakeSlack: FakeSlack | undefined,
    /** The fake MCP server, with `mcp`. */
    readonly fakeMcp: FakeMcp | undefined,
    /** The fake OAuth 2.1 AS + MCP server, with `mcpOAuth`. */
    readonly fakeMcpOAuth: FakeMcpOAuth | undefined,
    private readonly topology: RunningTopology,
    readonly waitForStagedWitnessReady: () => Promise<void>,
  ) {}

  static async start(options: StackOptions = {}): Promise<Stack> {
    const dir = mkdtempSync(join(tmpdir(), "scro-e2e-"))
    let topology: RunningTopology | undefined
    try {
      const group = options.credentialOwners ?? []
      const vaultedTokens = new Map(group.map((c) => [c.credential, `ghp_e2e${randomBytes(16).toString("hex")}`]))
      const vaultedToken = vaultedTokens.values().next().value ?? `ghp_e2e${randomBytes(16).toString("hex")}`
      topology = await startTopology({
        builtBin: inject("builtBin"),
        dir,
        ...(options.gateOrigin === undefined ? {} : { gateOrigin: options.gateOrigin }),
        ...(options.gateSeam === undefined ? {} : { gateSeam: options.gateSeam }),
        ...(options.passkeyOffers === undefined ? {} : { passkeyOffers: options.passkeyOffers }),
        ...(options.breachCanaries === undefined ? {} : { breachCanaries: options.breachCanaries }),
        ...(options.pgBroker === undefined ? {} : { pgBroker: options.pgBroker }),
        ...(options.adjustableClock === undefined ? {} : { adjustableClock: options.adjustableClock }),
        github: true,
        githubTokens: vaultedTokens.size > 0 ? [...vaultedTokens.values()] : [vaultedToken],
        ...(options.aws === undefined ? {} : { aws: options.aws }),
        ...(options.google === undefined ? {} : { google: options.google }),
        ...(options.keyApis === undefined ? {} : { keyApis: options.keyApis }),
        ...(options.cloudflare === undefined ? {} : { cloudflare: options.cloudflare }),
        ...(options.railway === undefined ? {} : { railway: options.railway }),
        ...(options.fly === undefined ? {} : { fly: options.fly }),
        ...(options.hetzner === undefined ? {} : { hetzner: options.hetzner }),
        ...(options.slack === undefined ? {} : { slack: options.slack }),
        ...(options.mcp === undefined ? {} : { mcp: options.mcp }),
        ...(options.mcpOAuth === undefined ? {} : { mcpOAuth: options.mcpOAuth }),
      })
      const upstream = topology.fakes.github
      if (upstream === undefined) throw new Error("topology did not start FakeGitHub")
      const gateUrl = `http://127.0.0.1:${topology.gatePort}`

      const testkitDir = join(dir, "testkit")
      mkdirSync(testkitDir, { mode: 0o700 })
      const bootstrap = await run(
        join(dir, "bin", "scro-proxy-testkit"),
        [
          "bootstrap",
          "--admin", `http://127.0.0.1:${topology.adminPort}`, "--origin", vaultOrigin,
          "--log", join(dir, "proxy.log"), "--state", join(testkitDir, "state.json"),
          ...(group.length === 0
            ? ["--github-token", vaultedToken, "--credential-id", githubCredentialId]
            : ["--group", "github", ...group.flatMap((c) => ["--github-token", vaultedTokens.get(c.credential) ?? "", "--credential-id", c.credential])]),
          "--agent-id", agentId, "--gate", "github",
          "--cidr", "127.0.0.1/32", "--proxy", `127.0.0.1:${topology.proxyPort}`, "--window", "1h", "--ttl", "24h",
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
      const browser = new ApproverBrowser(gateUrl, topology.gateOrigin, vault)
      const agentHome = join(dir, "agent-home")
      mkdirSync(agentHome, { mode: 0o700 })
      const stack = new Stack(
        dir,
        upstream,
        browser,
        phone,
        new Agent(agentHome, boot),
        vaultedToken,
        vaultedTokens,
        topology.fakes.aws,
        topology.fakes.google,
        topology.fakes.keyApis,
        topology.fakes.cloudflare,
        topology.fakes.railway,
        topology.fakes.fly,
        topology.fakes.hetzner,
        topology.fakes.slack,
        topology.fakes.mcp,
        topology.fakes.mcpOAuth,
        topology,
        ready,
      )
      // Seed only the predecessor's retained witness while Gate is stopped.
      await topology.stopGateOnly()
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
      await topology?.stop(true).catch(() => undefined)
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
    await this.topology.restart(name, env)
  }

  /** The vault state read on the fetch listener with the seam secret, as the gate process polls it (`proxy/docs/seam.md` §7). */
  vaultState(): Promise<VaultState> {
    return readVaultState(this.dir)
  }

  /** The last lines of each log, for a failed scenario. */
  logTail(lines = 40): string {
    return this.topology.logTail(lines)
  }

  /**
   * Stops every process. Keeps the scratch directory when `keep` is true.
   * Fails when scro or the proxy process did not stop on SIGTERM.
   */
  async stop(keep: boolean): Promise<void> {
    await this.topology.stop(keep)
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
