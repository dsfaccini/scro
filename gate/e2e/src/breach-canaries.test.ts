/**
 * Cross-process end-to-end suite for Randomized Breach-Detection Canaries v1:
 *   real `scro-proxy-test` + `gate` + `scro forwarder` + `softpasskey` + `FakeGitHub`.
 */
import { execFileSync } from "node:child_process"
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs"
import { createConnection } from "node:net"
import { tmpdir, userInfo } from "node:os"
import { join } from "node:path"
import { connect as connectTls } from "node:tls"
import { Effect, Schema } from "effect"
import { afterAll, afterEach, beforeAll, describe, expect, it } from "vitest"
import {
  computeForwarderCanaryTag,
  loadOrCreateLocalCanaryKey,
  newForwarderDecoySecret,
  renderLureFileContents,
  samplePlaceholderDecoy,
  sampleProxyTokenDecoy,
  saveForwarderCanaries,
} from "../../apps/cli/src/forwarder/canaries"
import { pickInactiveCanaryPaths } from "../../apps/cli/src/forwarder/canary-paths"
import { sendForwarderCanaryRequest } from "../../apps/cli/src/forwarder/canary-report"
import { makeProxyEnrollFetch, openMachineOffer, waitForMachineOffer } from "../../apps/cli/src/forwarder/enroll"
import { createMachineKey, writeMachineKeyFile } from "../../apps/cli/src/forwarder/keys"
import { type RunningForwarder, startForwarderServer } from "../../apps/cli/src/forwarder/server"
import { type AgentTokenRecord, hashForwarderSecret, newForwarderSecret } from "../../apps/cli/src/forwarder/store"
import { executeUserHomeOp } from "../../apps/cli/src/forwarder/user-home"
import { githubCredentialId, Stack } from "./stack"
import { VaultActions } from "./vault-actions"

const PolicyReply = Schema.Struct({
  id: Schema.String,
  agent_id: Schema.String,
  canary_policy: Schema.String,
})

const CanaryReadReply = Schema.Struct({
  incidents: Schema.Array(
    Schema.Struct({
      incident_id: Schema.String,
      kind: Schema.String,
      surface: Schema.String,
      agent_id: Schema.String,
      hit_count: Schema.Int,
      disposition: Schema.String,
    }),
  ),
  decoys: Schema.Array(
    Schema.Struct({
      canary_id: Schema.String,
      token_id: Schema.String,
      surface: Schema.String,
      state: Schema.String,
      health: Schema.String,
    }),
  ),
})

const MachineOffersReply = Schema.Struct({
  offers: Schema.Array(
    Schema.Struct({
      offer_id: Schema.String,
      agent_id: Schema.String,
      public_key: Schema.String,
      key_tier: Schema.String,
      secret_sha256: Schema.String,
    }),
  ),
})

const MintReply = Schema.Struct({
  id: Schema.String,
  agent_id: Schema.String,
})

const rawConnect = (input: {
  readonly proxyPort: number
  readonly caPem: string
  readonly user: string
  readonly pass: string
  readonly target: string
}): Promise<{ readonly status: number; readonly raw: string; readonly elapsedMs: number }> =>
  new Promise((resolve, reject) => {
    const start = performance.now()
    const basic = Buffer.from(`${input.user}:${input.pass}`, "utf8").toString("base64")
    const sock = connectTls({
      host: "127.0.0.1",
      port: input.proxyPort,
      ca: input.caPem,
      minVersion: "TLSv1.3",
      ALPNProtocols: ["http/1.1"],
    })
    let buf = ""
    sock.once("secureConnect", () => {
      sock.write(`CONNECT ${input.target} HTTP/1.1\r\nHost: ${input.target}\r\nProxy-Authorization: Basic ${basic}\r\n\r\n`)
    })
    sock.on("data", (chunk: Buffer) => {
      buf += chunk.toString("latin1")
      if (buf.includes("\r\n\r\n")) {
        const elapsedMs = performance.now() - start
        sock.destroy()
        const first = buf.split("\r\n")[0] ?? ""
        const m = /^HTTP\/\d\.\d\s+(\d{3})/.exec(first)
        resolve({ status: m === null ? 0 : Number(m[1]), raw: buf, elapsedMs })
      }
    })
    sock.once("error", reject)
  })

let stack: Stack
let forwarder: RunningForwarder | undefined
let fwStoreDir: string | undefined
let isolatedHome: string | undefined
let failed = false

beforeAll(async () => {
  stack = await Stack.start()
}, 120_000)

afterEach((context) => {
  if (context.task.result?.state !== "fail") return
  failed = true
  console.error(`scratch directory: ${stack.dir}\n${stack.logTail()}`)
})

afterAll(async () => {
  await forwarder?.close()
  if (fwStoreDir !== undefined) rmSync(fwStoreDir, { recursive: true, force: true })
  if (isolatedHome !== undefined) rmSync(isolatedHome, { recursive: true, force: true })
  await stack?.stop(failed || process.env["E2E_KEEP"] === "1")
})

describe("randomized breach-detection canaries v1 E2E", () => {
  it("enforces calibrated anomalies, stealth decoys, scoped block_machine, zero-FP temp-HOME sweep, and protected cleanup", async () => {
    const proxyPort = Number(new URL(stack.agent.boot.https_proxy).port)
    const caPem = readFileSync(stack.agent.boot.ca_pem_path, "utf8")
    const vault = new VaultActions(stack)

    // 1. Enroll key-bound machine M1 over :8080.
    const created = await createMachineKey({ forceSoftware: true })
    const proxyEnrollFetch = makeProxyEnrollFetch({ proxyHost: "127.0.0.1", proxyPort, caPem })
    const offer = await openMachineOffer({ agentId: "canary-m1", signer: created.signer, fetchFn: proxyEnrollFetch })
    const waiting = await vault.call("GET", "/v1/machine-offers", MachineOffersReply)
    const listed = waiting.offers.find((o) => o.offer_id === offer.offerId)
    expect(listed).toBeDefined()
    if (listed === undefined) return
    const minted = await vault.act(
      {
        kind: "token.mint",
        agent_id: "canary-m1",
        credentials: [githubCredentialId],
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
      fetchFn: proxyEnrollFetch,
      sleepFn: async () => undefined,
    })
    const m1Token = admitted.token
    expect(m1Token.startsWith("scro_")).toBe(true)

    // 2. Flood 200 missing Scro-Key-Proof replays on M1 => 407 and 1 coalesced incident (hit_count == 200).
    for (let i = 0; i < 200; i++) {
      const res = await rawConnect({ proxyPort, caPem, user: "canary-m1", pass: m1Token, target: "api.github.com:443" })
      expect(res.status).toBe(407)
      expect(res.raw.toLowerCase()).toContain('proxy-authenticate: basic realm="scro"')
      expect(res.raw.toLowerCase()).not.toContain("canary")
    }
    const afterFlood = await vault.call("GET", "/v1/canaries", CanaryReadReply)
    const kpInc = afterFlood.incidents.find((i) => i.agent_id === "canary-m1" && i.kind === "anomaly.key_proof")
    expect(kpInc).toBeDefined()
    expect(kpInc?.hit_count).toBe(200)
    expect(kpInc?.disposition).toBe("alert")

    // 3. Spin up real forwarder with local decoy + register it via machine-key-authenticated route.
    fwStoreDir = mkdtempSync(join(tmpdir(), "scro-e2e-fw-"))
    chmodSync(fwStoreDir, 0o700)
    await Effect.runPromise(writeMachineKeyFile(fwStoreDir, "canary-m1", created.file))
    const fwSecret = newForwarderSecret()
    const record: AgentTokenRecord = {
      agent_id: "canary-m1",
      user: userInfo().username,
      proxy_host: "127.0.0.1",
      proxy_port: proxyPort,
      token: m1Token,
      ca_pem: caPem,
      secret_sha256: hashForwarderSecret(fwSecret),
      key_tier: "forwarder",
      public_key: created.signer.publicKeyB64Url,
      key_file: "canary-m1.key",
    }
    writeFileSync(join(fwStoreDir, "canary-m1.json"), JSON.stringify(record), { mode: 0o600 })

    const localKey = await loadOrCreateLocalCanaryKey(fwStoreDir)
    const fwDecoy = newForwarderDecoySecret()
    const proxyDecoy = sampleProxyTokenDecoy()
    const placeholderDecoy = samplePlaceholderDecoy("github")
    expect(fwDecoy.includes("_c_")).toBe(false)
    expect(proxyDecoy.includes("_c_")).toBe(false)

    const fwTag = computeForwarderCanaryTag(localKey, "canary-m1", fwDecoy)
    const prepResp = await sendForwarderCanaryRequest({
      record,
      signer: created.signer,
      agentHost: "scro.agent",
      path: "/v1/forwarder/canary-prepare",
      payload: { surface: "local_forwarder", hmac_tag: fwTag, generation: 1 },
    })
    expect(prepResp.status).toBe(200)
    const prepBody = Schema.decodeUnknownSync(Schema.Struct({ canary_id: Schema.String }))(JSON.parse(prepResp.body))

    const actResp = await sendForwarderCanaryRequest({
      record,
      signer: created.signer,
      agentHost: "scro.agent",
      path: "/v1/forwarder/canary-activate",
      payload: { canary_id: prepBody.canary_id, receipt_sha256: "a".repeat(64) },
    })
    expect(actResp.status).toBe(200)

    await saveForwarderCanaries(fwStoreDir, "canary-m1", {
      version: 1,
      entries: [
        {
          canary_id: prepBody.canary_id,
          agent_id: "canary-m1",
          surface: "local_forwarder",
          state: "active",
          generation: 1,
          hmac_tag: fwTag,
          created_at: new Date().toISOString().replace(/\.\d{3}Z$/, "Z"),
        },
      ],
    })

    const fwHits: Array<{ readonly canaryId: string; readonly shouldAlert: boolean }> = []
    forwarder = await startForwarderServer({
      port: 0,
      storeDir: fwStoreDir,
      ipv4Only: true,
      agentHost: "scro.agent",
      onCanaryHit: (ev) => fwHits.push({ canaryId: ev.canaryId, shouldAlert: ev.shouldAlert }),
    })

    // 4. Opt in to block_machine on M1 via passkey-signed token.set_canary_policy.
    const policyRes = await vault.act({ kind: "token.set_canary_policy", id: minted.id, canary_policy: "block_machine" }, PolicyReply)
    expect(policyRes.canary_policy).toBe("block_machine")

    // 5. Present the enrolled forwarder decoy secret -> exact 407 stealth refusal + hit callback.
    const fwBasic = Buffer.from(`canary-m1:${fwDecoy}`, "utf8").toString("base64")
    const fwResp = await new Promise<string>((resolve, reject) => {
      const s = createConnection({ host: "127.0.0.1", port: forwarder?.port ?? 0 })
      let out = ""
      s.once("connect", () => {
        s.write(`CONNECT api.github.com:443 HTTP/1.1\r\nHost: api.github.com:443\r\nProxy-Authorization: Basic ${fwBasic}\r\n\r\n`)
      })
      s.on("data", (c: Buffer) => {
        out += c.toString("latin1")
        if (out.includes("\r\n\r\n")) {
          s.destroy()
          resolve(out)
        }
      })
      s.once("error", reject)
    })
    expect(fwResp).toContain("407 Proxy Authentication Required")
    expect(fwResp).toContain("scro: forwarder secret missing or unknown")
    expect(fwResp.toLowerCase()).not.toContain("canary")

    // Wait for the async decoy check & authenticated forwarder report to land and enforce block_machine.
    let fwInc: { readonly kind: string; readonly disposition: string } | undefined
    for (let attempt = 0; attempt < 30; attempt++) {
      if (fwHits.length >= 1) {
        const afterDecoy = await vault.call("GET", "/v1/canaries", CanaryReadReply)
        fwInc = afterDecoy.incidents.find((i) => i.kind === "canary.forwarder_token")
        if (fwInc?.disposition === "block_machine") break
      }
      await new Promise((r) => setTimeout(r, 100))
    }
    expect(fwHits.length).toBe(1)
    expect(fwHits[0]?.shouldAlert).toBe(true)
    expect(fwInc).toBeDefined()
    expect(fwInc?.disposition).toBe("block_machine")

    // Verify raw decoy secrets never appear in persisted security-incidents.json.
    const candidateIncPaths = [
      join(stack.dir, "broker", "security-incidents.json"),
      join(stack.dir, "proxy", "security-incidents.json"),
      join(stack.dir, "proxy-data", "security-incidents.json"),
    ]
    const incPath = candidateIncPaths.find((p) => existsSync(p))
    if (incPath !== undefined) {
      const incDisk = readFileSync(incPath, "utf8")
      expect(incDisk.includes(fwDecoy)).toBe(false)
      expect(incDisk.includes(m1Token)).toBe(false)
    }

    // 6. Isolated temp-HOME zero-FP CLI sweep & protected cleanup (user-edited file preserved).
    isolatedHome = mkdtempSync(join(tmpdir(), "scro-e2e-home-"))
    chmodSync(isolatedHome, 0o700)
    mkdirSync(join(isolatedHome, ".config"), { recursive: true, mode: 0o700 })
    const paths = pickInactiveCanaryPaths(isolatedHome, 2)
    expect(paths.length).toBe(2)
    const [p1, p2] = paths
    if (p1 === undefined || p2 === undefined) return
    const lureBody = renderLureFileContents({
      agentId: "canary-m1",
      proxyHost: "127.0.0.1",
      proxyPort,
      forwarderPort: forwarder.port,
      forwarderDecoy: fwDecoy,
      proxyDecoy,
      placeholderDecoy,
      variant: "relay",
    })
    const w1 = await executeUserHomeOp({ op: "write-canary-file", home: isolatedHome, path: p1, body: lureBody })
    const w2 = await executeUserHomeOp({ op: "write-canary-file", home: isolatedHome, path: p2, body: lureBody })
    expect(w1.ok).toBe(true)
    expect(w2.ok).toBe(true)

    const sweepEnv = { HOME: isolatedHome, PATH: process.env["PATH"] ?? "/usr/bin:/bin", NO_COLOR: "1" }
    execFileSync("git", ["init", "-q", join(isolatedHome, "work")], { env: sweepEnv })
    execFileSync("git", ["-C", join(isolatedHome, "work"), "status"], { env: sweepEnv })
    execFileSync("curl", ["--version"], { env: sweepEnv })
    if (existsSync("/bin/zsh")) execFileSync("/bin/zsh", ["-c", "true"], { env: sweepEnv })

    // Modify p2 like a user edit; remove-canary-file must unlink p1 and preserve p2.
    writeFileSync(p2, `${lureBody}# user edit\n`, { mode: 0o600 })
    const r1 = w1.ok && w1.canaryReceipt
      ? await executeUserHomeOp({ op: "remove-canary-file", home: isolatedHome, path: p1, ...w1.canaryReceipt })
      : undefined
    const r2 = w2.ok && w2.canaryReceipt
      ? await executeUserHomeOp({ op: "remove-canary-file", home: isolatedHome, path: p2, ...w2.canaryReceipt })
      : undefined
    expect(r1?.ok && r1.removed).toBe(true)
    expect(r2?.ok && r2.removed).toBe(false)
    expect(existsSync(p1)).toBe(false)
    expect(existsSync(p2)).toBe(true)
  }, 120_000)
})
