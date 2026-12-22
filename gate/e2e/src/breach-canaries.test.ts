/**
 * Cross-process end-to-end suite for Randomized Breach-Detection Canaries v1:
 *   real `scro-proxy-test` + `gate` + `scro forwarder` + `softpasskey` + `FakeGitHub`.
 */
import { execFileSync } from "node:child_process"
import { createHmac, randomBytes } from "node:crypto"
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs"
import { createConnection } from "node:net"
import { tmpdir, userInfo } from "node:os"
import { join } from "node:path"
import { connect as connectTls } from "node:tls"
import { Effect, Layer, Redacted, Schema } from "effect"
import { afterAll, afterEach, beforeAll, describe, expect, it } from "vitest"
import {
  computeForwarderCanaryTag,
  loadForwarderCanaries,
  loadOrCreateLocalCanaryKey,
  newForwarderDecoySecret,
  samplePlaceholderDecoy,
  sampleProxyTokenDecoy,
  saveForwarderCanaries,
} from "../../apps/cli/src/forwarder/canaries"
import { sendForwarderCanaryRequest } from "../../apps/cli/src/forwarder/canary-report"
import { makeProxyEnrollFetch, openMachineOffer, waitForMachineOffer } from "../../apps/cli/src/forwarder/enroll"
import { createMachineKey, writeMachineKeyFile } from "../../apps/cli/src/forwarder/keys"
import { type RunningForwarder, startForwarderServer } from "../../apps/cli/src/forwarder/server"
import { mintForwarderSession, parseForwarderProxyUrl } from "../../apps/cli/src/forwarder/session-client"
import { ForwarderSystem, type OsUserInfo, setupForwarder } from "../../apps/cli/src/forwarder/setup"
import {
  type AgentTokenRecord,
  hashForwarderSecret,
  listPrivateAgentRecords,
  newForwarderSecret,
  writeJsonAtomically,
} from "../../apps/cli/src/forwarder/store"
import { executeUserHomeOp } from "../../apps/cli/src/forwarder/user-home"
import { Clipboard, KeyInput } from "../../apps/cli/src/keys/key-input"
import { approveOnce, waitForNewApproval } from "./approver"
import { pullRequests, repo } from "./fake-github/world"
import { scroBinary } from "./paths"
import { run } from "./processes"
import { githubCredentialId, Stack } from "./stack"
import { Ok, VaultActions } from "./vault-actions"

const PolicyReply = Schema.Struct({
  id: Schema.String,
  agent_id: Schema.String,
  canary_policy: Schema.String,
})

const PrepareReply = Schema.Struct({
  canary_id: Schema.String,
  state: Schema.String,
  generation: Schema.Int,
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

const BlocksReply = Schema.Struct({
  blocks: Schema.Array(
    Schema.Struct({
      agent_id: Schema.String,
      instance_id: Schema.optionalKey(Schema.String),
      started_at: Schema.String,
      ends_at: Schema.String,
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

const computeProxyMetaTag = (metaKey: Buffer, domain: string, value: string): string =>
  createHmac("sha256", metaKey).update(domain, "utf8").update(value, "utf8").digest("hex")

const rawConnect = (input: {
  readonly proxyPort: number
  readonly caPem: string
  readonly user: string
  readonly pass: string
  readonly target: string
}): Promise<{ readonly status: number; readonly raw: string; readonly elapsedMs: number }> =>
  new Promise((resolve, reject) => {
    const basic = Buffer.from(`${input.user}:${input.pass}`, "utf8").toString("base64")
    const sock = connectTls({
      host: "127.0.0.1",
      port: input.proxyPort,
      ca: input.caPem,
      minVersion: "TLSv1.3",
      ALPNProtocols: ["http/1.1"],
    })
    let buf = ""
    let start = 0
    sock.once("secureConnect", () => {
      start = performance.now()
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

const httpsRequestViaForwarder = (input: {
  readonly forwarderPort: number
  readonly user: string
  readonly secret: string
  readonly caPem: string
  readonly connectHost: string
  readonly requestPath: string
  readonly headers?: ReadonlyArray<string>
  readonly method?: string
  readonly body?: string
}): Promise<{ readonly connectStatus: number; readonly status: number; readonly raw: string }> =>
  new Promise((resolve, reject) => {
    const method = input.method ?? "GET"
    const target = `${input.connectHost}:443`
    const basic = Buffer.from(`${input.user}:${input.secret}`, "utf8").toString("base64")
    const tcp = createConnection({ host: "127.0.0.1", port: input.forwarderPort })
    let head = ""
    const onConnect = (chunk: Buffer) => {
      head += chunk.toString("latin1")
      if (!head.includes("\r\n\r\n")) return
      tcp.off("data", onConnect)
      const first = head.split("\r\n")[0] ?? ""
      const m = /^HTTP\/\d\.\d\s+(\d{3})/.exec(first)
      const connectStatus = m === null ? 0 : Number(m[1])
      if (connectStatus !== 200) {
        tcp.destroy()
        resolve({ connectStatus, status: connectStatus, raw: head })
        return
      }
      const tls = connectTls({
        socket: tcp,
        ca: input.caPem,
        servername: input.connectHost,
        ALPNProtocols: ["http/1.1"],
      })
      tls.once("secureConnect", () => {
        const bodyBuf = Buffer.from(input.body ?? "", "utf8")
        const lines = [
          `${method} ${input.requestPath} HTTP/1.1`,
          `Host: ${input.connectHost}`,
          ...(input.headers ?? []),
          ...(bodyBuf.length > 0 ? [`Content-Length: ${bodyBuf.length}`] : []),
          "Connection: close",
          "",
          "",
        ]
        tls.write(lines.join("\r\n"))
        if (bodyBuf.length > 0) tls.write(bodyBuf)
      })
      const chunks: Array<Buffer> = []
      tls.on("data", (c: Buffer) => chunks.push(c))
      tls.once("end", () => {
        const raw = Buffer.concat(chunks).toString("utf8")
        const statusLine = raw.split("\r\n")[0] ?? ""
        const sm = /^HTTP\/\d\.\d\s+(\d{3})/.exec(statusLine)
        resolve({ connectStatus, status: sm === null ? 0 : Number(sm[1]), raw })
      })
      tls.once("error", reject)
    }
    tcp.once("connect", () => {
      tcp.write(`CONNECT ${target} HTTP/1.1\r\nHost: ${target}\r\nProxy-Authorization: Basic ${basic}\r\n\r\n`)
    })
    tcp.on("data", onConnect)
    tcp.once("error", reject)
  })

const rawForwarderConnect = (port: number, user: string, secret: string, target = "api.github.com:443"): Promise<string> =>
  new Promise((resolve, reject) => {
    const basic = Buffer.from(`${user}:${secret}`, "utf8").toString("base64")
    const s = createConnection({ host: "127.0.0.1", port })
    let out = ""
    s.once("connect", () => {
      s.write(`CONNECT ${target} HTTP/1.1\r\nHost: ${target}\r\nProxy-Authorization: Basic ${basic}\r\n\r\n`)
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

const makeTestForwarderSystemLayer = (input: {
  readonly storeDir: string
  readonly targetUser: OsUserInfo
  readonly forwarderUser: OsUserInfo
  readonly forwarderPort: number
}) => {
  const statusPath = join(input.storeDir, "status.json")
  const paths = {
    user: input.forwarderUser.name,
    group: input.forwarderUser.group,
    baseDir: input.storeDir,
    storeDir: input.storeDir,
    binaryPath: scroBinary,
    servicePath: join(input.storeDir, "scro-forwarder.service"),
    statusPath,
  }
  const sysLayer = Layer.succeed(
    ForwarderSystem,
    ForwarderSystem.of({
      platform: "linux",
      paths,
      uid: () => 0,
      execPath: () => scroBinary,
      isCompiledBinary: () => true,
      run: (argv) => {
        if (argv[0] === "sudo" && argv[1] === "-l") {
          return Effect.succeed({ code: 1, stdout: "", stderr: `User ${input.targetUser.name} is not allowed to run sudo` })
        }
        return Effect.succeed({ code: 0, stdout: "", stderr: "" })
      },
      lookupUser: (name) => {
        if (name === input.targetUser.name) return Effect.succeed(input.targetUser)
        if (name === input.forwarderUser.name) return Effect.succeed(input.forwarderUser)
        return Effect.succeed(undefined)
      },
      checkRootPath: () => Effect.succeed(undefined),
      checkProtectedStore: () => Effect.succeed(undefined),
      listPrivateRecords: () => listPrivateAgentRecords(input.storeDir, { uid: input.forwarderUser.uid, gid: input.forwarderUser.gid }),
      checkSourceBinary: () => Effect.succeed(undefined),
      ensureRootDir: () => Effect.void,
      copyBinary: () => Effect.succeed(false),
      writeStoreJson: (path, value, mode) => writeJsonAtomically(path, value, mode),
      writeRootFile: () => Effect.void,
      runUserHome: (_user, req) =>
        Effect.tryPromise({
          try: async () => {
            const res = await executeUserHomeOp(req)
            if (!res.ok) throw new Error(res.error)
            return res
          },
          catch: (err) => ({ outcome: "refused", message: err instanceof Error ? err.message : String(err) }),
        }),
      chown: () => Effect.void,
      chmod: () => Effect.void,
      isServiceRunning: () => Effect.succeed(true),
      waitForStart: () => Effect.succeed({ started: true }),
      fetchSetupLines: () => Effect.succeed(undefined),
    }),
  )
  const keyInputLayer = Layer.succeed(
    KeyInput,
    KeyInput.of({
      isTTY: false,
      text: () => Effect.succeed(""),
      hidden: () => Effect.succeed(Redacted.make("")),
      chooseAgent: () => Effect.succeed(""),
      confirm: () => Effect.succeed(false),
      line: Effect.succeed(Redacted.make("")),
      all: () => Effect.succeed(new Uint8Array()),
      muted: (eff) => Effect.map(eff, (value) => ({ value, typed: false })),
    }),
  )
  const clipboardLayer = Layer.succeed(
    Clipboard,
    Clipboard.of({
      read: Effect.succeed(undefined),
      clear: Effect.succeed(false),
    }),
  )
  return Layer.mergeAll(sysLayer, keyInputLayer, clipboardLayer)
}

let stack: Stack
let forwarder: RunningForwarder | undefined
let fwStoreDir: string | undefined
let isolatedHome: string | undefined
let failed = false
const handled = new Set<string>()

const enrollMachine = async (
  vault: VaultActions,
  proxyPort: number,
  caPem: string,
  agentId: string,
) => {
  const created = await createMachineKey({ forceSoftware: true })
  const proxyEnrollFetch = makeProxyEnrollFetch({ proxyHost: "127.0.0.1", proxyPort, caPem })
  const offer = await openMachineOffer({ agentId, signer: created.signer, fetchFn: proxyEnrollFetch })
  const waiting = await vault.call("GET", "/v1/machine-offers", MachineOffersReply)
  const listed = waiting.offers.find((o) => o.offer_id === offer.offerId)
  expect(listed).toBeDefined()
  if (listed === undefined) throw new Error(`offer missing for ${agentId}`)
  const minted = await vault.act(
    {
      kind: "token.mint",
      agent_id: agentId,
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
  return { created, minted, token: admitted.token }
}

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
  it("verifies flood non-starvation, all 3 decoy surfaces, locked vault, tunnel impersonation defense, scoped blocks, and CLI lifecycle", async () => {
    const proxyPort = Number(new URL(stack.agent.boot.https_proxy).port)
    const caPem = readFileSync(stack.agent.boot.ca_pem_path, "utf8")
    const vault = new VaultActions(stack)
    const proxyDataDir = join(stack.dir, "proxy-data")

    // 1. Enroll key-bound machines M1 and sibling M2.
    const m1 = await enrollMachine(vault, proxyPort, caPem, "canary-m1")
    const m2 = await enrollMachine(vault, proxyPort, caPem, "canary-m2")
    expect(m1.token.startsWith("scro_")).toBe(true)
    expect(m2.token.startsWith("scro_")).toBe(true)

    // 2. Flood non-starvation: trigger a pending approval concurrently with 200 anomaly replays.
    const pr = pullRequests.comment
    const mergePromise = run(
      "gh",
      ["pr", "merge", String(pr.number), "-R", repo, "--merge", "--match-head-commit", pr.headRefOid],
      { env: stack.agent.env, allowFailure: true, timeoutMs: 60_000 },
    )
    const floodPromise = (async () => {
      for (let i = 0; i < 200; i++) {
        const res = await rawConnect({ proxyPort, caPem, user: "canary-m1", pass: m1.token, target: "api.github.com:443" })
        expect(res.status).toBe(407)
        expect(res.raw.toLowerCase()).toContain('proxy-authenticate: basic realm="scro"')
        expect(res.raw.toLowerCase()).not.toContain("canary")
      }
    })()

    const approval = await waitForNewApproval(stack.browser, handled)
    handled.add(approval.id)
    await approveOnce(stack.browser, stack.phone, approval.id)
    await Promise.all([mergePromise, floodPromise])

    const afterFlood = await vault.call("GET", "/v1/canaries", CanaryReadReply)
    const kpInc = afterFlood.incidents.find((i) => i.agent_id === "canary-m1" && i.kind === "anomaly.key_proof")
    expect(kpInc).toBeDefined()
    expect(kpInc?.hit_count).toBe(200)
    expect(kpInc?.disposition).toBe("alert")

    // 3. Spin up real forwarder with M1 and M2 records + register all 3 real-grammar decoy surfaces.
    fwStoreDir = mkdtempSync(join(tmpdir(), "scro-e2e-fw-"))
    chmodSync(fwStoreDir, 0o700)
    const me = userInfo()
    await Effect.runPromise(writeMachineKeyFile(fwStoreDir, "canary-m1", m1.created.file))
    await Effect.runPromise(writeMachineKeyFile(fwStoreDir, "canary-m2", m2.created.file))
    const fwSecretM1 = newForwarderSecret()
    const fwSecretM2 = newForwarderSecret()
    const recM1: AgentTokenRecord = {
      agent_id: "canary-m1",
      user: me.username,
      proxy_host: "127.0.0.1",
      proxy_port: proxyPort,
      token: m1.token,
      ca_pem: caPem,
      secret_sha256: hashForwarderSecret(fwSecretM1),
      key_tier: "forwarder",
      public_key: m1.created.signer.publicKeyB64Url,
      key_file: "canary-m1.key",
    }
    const recM2: AgentTokenRecord = {
      agent_id: "canary-m2",
      user: me.username,
      proxy_host: "127.0.0.1",
      proxy_port: proxyPort,
      token: m2.token,
      ca_pem: caPem,
      secret_sha256: hashForwarderSecret(fwSecretM2),
      key_tier: "forwarder",
      public_key: m2.created.signer.publicKeyB64Url,
      key_file: "canary-m2.key",
    }
    writeFileSync(join(fwStoreDir, "canary-m1.json"), JSON.stringify(recM1), { mode: 0o600 })
    writeFileSync(join(fwStoreDir, "canary-m2.json"), JSON.stringify(recM2), { mode: 0o600 })

    const localKey = await loadOrCreateLocalCanaryKey(fwStoreDir)
    const metaKey = readFileSync(join(proxyDataDir, "canary-meta.key"))
    const fwDecoy = newForwarderDecoySecret()
    const proxyDecoy = sampleProxyTokenDecoy()
    const placeholderDecoy = samplePlaceholderDecoy("gemini")
    expect(fwDecoy.includes("_c_")).toBe(false)
    expect(proxyDecoy.includes("_c_")).toBe(false)

    const registerAndActivate = async (surface: string, tag: string) => {
      const prep = await sendForwarderCanaryRequest({
        record: recM1,
        signer: m1.created.signer,
        agentHost: "scro.agent",
        path: "/v1/forwarder/canary-prepare",
        payload: { surface, hmac_tag: tag, generation: 1 },
      })
      expect(prep.status).toBe(200)
      const parsed = Schema.decodeUnknownSync(PrepareReply)(JSON.parse(prep.body))
      const act = await sendForwarderCanaryRequest({
        record: recM1,
        signer: m1.created.signer,
        agentHost: "scro.agent",
        path: "/v1/forwarder/canary-activate",
        payload: { canary_id: parsed.canary_id, receipt_sha256: "a".repeat(64) },
      })
      expect(act.status).toBe(200)
      return parsed.canary_id
    }

    const fwTag = computeForwarderCanaryTag(localKey, "canary-m1", fwDecoy)
    const fwCanaryId = await registerAndActivate("local_forwarder", fwTag)
    const proxyCanaryId = await registerAndActivate("proxy_connect", computeProxyMetaTag(metaKey, "scro/v1/token-canary\0", proxyDecoy))
    await registerAndActivate("proxy_http_header", computeProxyMetaTag(metaKey, "scro/v1/placeholder-canary\0", placeholderDecoy))

    await saveForwarderCanaries(fwStoreDir, "canary-m1", {
      version: 1,
      entries: [
        {
          canary_id: fwCanaryId,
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
    writeFileSync(join(fwStoreDir, "_config.json"), JSON.stringify({ port: forwarder.port }), { mode: 0o600 })

    // 4. Tunnel impersonation negative test: unsigned inner requests through forwarder CONNECT scro.agent:443 get 403.
    const impRetire = await httpsRequestViaForwarder({
      forwarderPort: forwarder.port,
      user: "canary-m1",
      secret: fwSecretM1,
      caPem,
      connectHost: "scro.agent",
      requestPath: "/v1/forwarder/canary-retire",
      method: "POST",
      headers: ["Content-Type: application/json"],
      body: JSON.stringify({ canary_id: fwCanaryId }),
    })
    expect(impRetire.connectStatus).toBe(200)
    expect(impRetire.status).toBe(403)

    const impReport = await httpsRequestViaForwarder({
      forwarderPort: forwarder.port,
      user: "canary-m1",
      secret: fwSecretM1,
      caPem,
      connectHost: "scro.agent",
      requestPath: "/v1/forwarder/canary-report",
      method: "POST",
      headers: ["Content-Type: application/json"],
      body: JSON.stringify({ event_id: `evt_${randomBytes(16).toString("hex")}`, canary_id: fwCanaryId, generation: 1 }),
    })
    expect(impReport.connectStatus).toBe(200)
    expect(impReport.status).toBe(403)

    // 5. All 3 real-grammar decoy surfaces + zero upstream egress + locked vault check.
    const fwResp = await rawForwarderConnect(forwarder.port, "canary-m1", fwDecoy)
    expect(fwResp).toContain("407 Proxy Authentication Required")
    expect(fwResp).toContain("scro: forwarder secret missing or unknown")
    expect(fwResp.toLowerCase()).not.toContain("canary")

    const proxyHit = await rawConnect({ proxyPort, caPem, user: "canary-m1", pass: proxyDecoy, target: "api.github.com:443" })
    expect(proxyHit.status).toBe(407)
    expect(proxyHit.raw.toLowerCase()).not.toContain("canary")
    expect(proxyHit.elapsedMs).toBeLessThan(100)
    console.info(`breach-canaries E2E proxy CONNECT decoy round-trip=${proxyHit.elapsedMs.toFixed(2)}ms`)

    const ghBefore = stack.github.requests.length
    const phHit = await httpsRequestViaForwarder({
      forwarderPort: forwarder.port,
      user: "canary-m1",
      secret: fwSecretM1,
      caPem,
      connectHost: "api.github.com",
      requestPath: `/repos/${repo}/issues`,
      headers: [`x-goog-api-key: ${placeholderDecoy}`],
    })
    expect(phHit.status).toBe(401)
    expect(phHit.raw.toLowerCase()).toContain("www-authenticate: bearer")
    expect(phHit.raw.toLowerCase()).not.toContain("canary")
    expect(stack.github.since(ghBefore).length).toBe(0)

    // Locked vault: proxy CONNECT decoy still returns stealth 407.
    await vault.lockVault()
    const lockedHit = await rawConnect({ proxyPort, caPem, user: "canary-m1", pass: proxyDecoy, target: "api.github.com:443" })
    expect(lockedHit.status).toBe(407)
    expect(lockedHit.raw.toLowerCase()).not.toContain("canary")
    await vault.unlockVault()

    // 6. Scoped enforcement: block_machine on M1 isolates M1, preserves M2, and never extends ends_at.
    const policyBM = await vault.act({ kind: "token.set_canary_policy", id: m1.minted.id, canary_policy: "block_machine" }, PolicyReply)
    expect(policyBM.canary_policy).toBe("block_machine")

    const bmHit1 = await rawConnect({ proxyPort, caPem, user: "canary-m1", pass: proxyDecoy, target: "api.github.com:443" })
    expect(bmHit1.status).toBe(407)

    const m1Blocked = await httpsRequestViaForwarder({
      forwarderPort: forwarder.port,
      user: "canary-m1",
      secret: fwSecretM1,
      caPem,
      connectHost: "api.github.com",
      requestPath: `/repos/${repo}/issues`,
    })
    expect(m1Blocked.status).toBe(403)

    const m2Allowed = await httpsRequestViaForwarder({
      forwarderPort: forwarder.port,
      user: "canary-m2",
      secret: fwSecretM2,
      caPem,
      connectHost: "api.github.com",
      requestPath: `/repos/${repo}/issues`,
    })
    expect(m2Allowed.status).toBe(200)

    const blocks1 = await vault.call("GET", "/v1/blocks", BlocksReply)
    const m1Block1 = blocks1.blocks.find((b) => b.agent_id === "canary-m1" && (b.instance_id ?? "") === "")
    expect(m1Block1).toBeDefined()
    await new Promise((r) => setTimeout(r, 1500))
    await rawConnect({ proxyPort, caPem, user: "canary-m1", pass: proxyDecoy, target: "api.github.com:443" })
    const blocks2 = await vault.call("GET", "/v1/blocks", BlocksReply)
    const m1Block2 = blocks2.blocks.find((b) => b.agent_id === "canary-m1" && (b.instance_id ?? "") === "")
    expect(m1Block2?.ends_at).toBe(m1Block1?.ends_at)

    await vault.act({ kind: "block.lift", agent_id: "canary-m1" }, Ok)

    // Scoped enforcement: block_session isolates attributed G1, preserves G2, alerts only on unattributed decoy.
    const policyBS = await vault.act({ kind: "token.set_canary_policy", id: m1.minted.id, canary_policy: "block_session" }, PolicyReply)
    expect(policyBS.canary_policy).toBe("block_session")

    const fwEndpoint = parseForwarderProxyUrl(`http://canary-m1:${fwSecretM1}@127.0.0.1:${forwarder.port}`)
    if (fwEndpoint === undefined) throw new Error("expected parsed forwarder endpoint")
    const g1 = await mintForwarderSession(fwEndpoint, { mode: "init", label: "g1" })
    const g2 = await mintForwarderSession(fwEndpoint, { mode: "init", label: "g2" })
    const g1Creds = parseForwarderProxyUrl(g1.proxy_url)
    const g2Creds = parseForwarderProxyUrl(g2.proxy_url)
    if (g1Creds === undefined || g2Creds === undefined) throw new Error("expected parsed session proxy URLs")

    const g1Decoy = await httpsRequestViaForwarder({
      forwarderPort: forwarder.port,
      user: g1Creds.agentId,
      secret: g1Creds.secret,
      caPem,
      connectHost: "api.github.com",
      requestPath: `/repos/${repo}/issues`,
      headers: [`x-goog-api-key: ${placeholderDecoy}`],
    })
    expect(g1Decoy.status).toBe(401)

    const g1After = await httpsRequestViaForwarder({
      forwarderPort: forwarder.port,
      user: g1Creds.agentId,
      secret: g1Creds.secret,
      caPem,
      connectHost: "api.github.com",
      requestPath: `/repos/${repo}/issues`,
    })
    expect(g1After.status).toBe(403)

    const g2After = await httpsRequestViaForwarder({
      forwarderPort: forwarder.port,
      user: g2Creds.agentId,
      secret: g2Creds.secret,
      caPem,
      connectHost: "api.github.com",
      requestPath: `/repos/${repo}/issues`,
    })
    expect(g2After.status).toBe(200)

    // Unattributed naked proxy decoy must record alert_only_unattributed_session and NOT block M1.
    await rawConnect({ proxyPort, caPem, user: "canary-m1", pass: proxyDecoy, target: "api.github.com:443" })
    const afterUnattr = await vault.call("GET", "/v1/canaries", CanaryReadReply)
    const unattrInc = afterUnattr.incidents.find((i) => i.kind === "canary.proxy_token" && i.disposition === "alert_only_unattributed_session")
    expect(unattrInc).toBeDefined()
    const blocksAfterUnattr = await vault.call("GET", "/v1/blocks", BlocksReply)
    expect(blocksAfterUnattr.blocks.some((b) => b.agent_id === "canary-m1" && (b.instance_id ?? "") === "")).toBe(false)

    // 7. Unconditional file existence + zero-raw-secret scan across incidents, canaries, logs, and SQLite DB.
    const incPath = join(proxyDataDir, "security-incidents.json")
    const canPath = join(proxyDataDir, "canaries.json")
    const dbPath = join(stack.dir, "scro.db")
    expect(existsSync(incPath)).toBe(true)
    expect(existsSync(canPath)).toBe(true)
    expect(existsSync(dbPath)).toBe(true)
    const secretsToHide = [fwDecoy, proxyDecoy, placeholderDecoy, m1.token, m2.token]
    for (const file of [incPath, canPath, join(stack.dir, "proxy.log"), join(stack.dir, "gate.log")]) {
      if (!existsSync(file)) continue
      const content = readFileSync(file, "utf8")
      for (const secret of secretsToHide) {
        expect(content.includes(secret)).toBe(false)
      }
    }
    const dbRaw = readFileSync(dbPath)
    for (const secret of secretsToHide) {
      expect(dbRaw.includes(Buffer.from(secret, "utf8"))).toBe(false)
    }

    // 8. Real setupForwarder CLI lifecycle (--canaries, temp-HOME sweep, --rotate-canaries, --disable-canaries).
    isolatedHome = mkdtempSync(join(tmpdir(), "scro-e2e-home-"))
    chmodSync(isolatedHome, 0o700)
    mkdirSync(join(isolatedHome, ".config"), { recursive: true, mode: 0o700 })
    const targetUser: OsUserInfo = { name: me.username, group: me.username, uid: me.uid, gid: me.gid, home: isolatedHome }
    const fwUser: OsUserInfo = { name: "scro", group: "scro", uid: Math.max(100, me.uid - 1), gid: me.gid, home: "/var/empty" }
    const fwLayer = makeTestForwarderSystemLayer({ storeDir: fwStoreDir, targetUser, forwarderUser: fwUser, forwarderPort: forwarder.port })

    const enrollRes = await Effect.runPromise(
      setupForwarder({
        user: me.username,
        agent: "canary-m1",
        newSecret: false,
        upgrade: false,
        remove: false,
        stdin: false,
        canaries: true,
        canaryPolicy: "alert",
      }).pipe(Effect.provide(fwLayer)),
    )
    expect(enrollRes.action).toBe("canaries")
    expect(enrollRes.lines.some((l) => l.includes("Enrolled 2 breach canaries") && l.includes("generation 2"))).toBe(true)
    expect(enrollRes.lines.some((l) => l.includes("requires passkey signing"))).toBe(true)

    const enrolledFile = await loadForwarderCanaries(fwStoreDir, "canary-m1")
    const activeEntries = enrolledFile.entries.filter((e) => e.state === "active" && e.receipt !== undefined)
    expect(activeEntries.length).toBe(2)

    const sweepEnv = { HOME: isolatedHome, PATH: process.env["PATH"] ?? "/usr/bin:/bin", NO_COLOR: "1" }
    execFileSync("git", ["init", "-q", join(isolatedHome, "work")], { env: sweepEnv })
    execFileSync("git", ["-C", join(isolatedHome, "work"), "status"], { env: sweepEnv })
    execFileSync("curl", ["--version"], { env: sweepEnv })
    if (existsSync("/usr/bin/zsh") || existsSync("/bin/zsh")) {
      execFileSync("zsh", ["-c", "true"], { env: sweepEnv })
    }
    execFileSync("rg", ["--version"], { env: sweepEnv })
    execFileSync("gh", ["--version"], { env: sweepEnv })
    execFileSync("aws", ["--version"], { env: sweepEnv })
    const doctorOut = await run(scroBinary, ["doctor"], { env: sweepEnv, allowFailure: false, timeoutMs: 30_000 })
    expect(doctorOut.code).toBe(0)

    const hitsBeforeRotate = fwHits.length
    const rotateRes = await Effect.runPromise(
      setupForwarder({
        user: me.username,
        agent: "canary-m1",
        newSecret: false,
        upgrade: false,
        remove: false,
        stdin: false,
        rotateCanaries: true,
      }).pipe(Effect.provide(fwLayer)),
    )
    expect(rotateRes.action).toBe("canaries")
    expect(rotateRes.lines.some((l) => l.includes("Enrolled 2 breach canaries") && l.includes("generation 3"))).toBe(true)

    // Presenting retired gen-1 decoy denies silently with no new alert.
    await rawForwarderConnect(forwarder.port, "canary-m1", fwDecoy)
    await new Promise((r) => setTimeout(r, 100))
    const gen2File = await loadForwarderCanaries(fwStoreDir, "canary-m1")
    const gen2Active = gen2File.entries.filter((e) => e.state === "active" && e.receipt !== undefined)
    expect(gen2Active.length).toBe(2)
    expect(fwHits.slice(hitsBeforeRotate).every((h) => !h.shouldAlert)).toBe(true)

    // Modify one gen-2 file like a user edit; --disable-canaries must remove unmodified and preserve edited.
    const [r1, r2] = gen2Active.map((e) => e.receipt)
    if (r1 === undefined || r2 === undefined) throw new Error("expected 2 gen-2 receipts")
    const origBody2 = readFileSync(r2.path, "utf8")
    writeFileSync(r2.path, `${origBody2}# user edit\n`, { mode: 0o600 })

    await Effect.runPromise(
      setupForwarder({
        user: me.username,
        agent: "canary-m1",
        newSecret: false,
        upgrade: false,
        remove: false,
        stdin: false,
        disableCanaries: true,
      }).pipe(Effect.provide(fwLayer)),
    )
    expect(existsSync(r1.path)).toBe(false)
    expect(existsSync(r2.path)).toBe(true)
    const retiredFile = await loadForwarderCanaries(fwStoreDir, "canary-m1")
    expect(retiredFile.entries.some((e) => e.state === "active")).toBe(false)
    // Quiet reference check so proxyCanaryId is used if needed.
    expect(proxyCanaryId.startsWith("can_")).toBe(true)
  }, 180_000)
})
