/**
 * Cross-process end-to-end suite for Randomized Breach-Detection Canaries v1:
 *   real `scro-proxy-test` + `gate` + `scro forwarder` + `softpasskey` + `FakeGitHub`.
 */
import { execFileSync, spawnSync } from "node:child_process"
import { randomBytes } from "node:crypto"
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs"
import { createConnection } from "node:net"
import { tmpdir, userInfo } from "node:os"
import { join } from "node:path"
import { connect as connectTls } from "node:tls"
import { Effect, Layer, Redacted, Schema } from "effect"
import { afterAll, afterEach, beforeAll, describe, expect, it } from "vitest"
import { loadForwarderCanaries } from "../../apps/cli/src/forwarder/canaries"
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

const extractPlantedDecoys = (paths: ReadonlyArray<string>): {
  readonly fwDecoy: string
  readonly proxyDecoy: string
  readonly relayPlaceholder: string
  readonly stagingPlaceholder: string
} => {
  let fwDecoy: string | undefined
  let proxyDecoy: string | undefined
  let relayPlaceholder: string | undefined
  let stagingPlaceholder: string | undefined
  for (const p of paths) {
    const text = readFileSync(p, "utf8")
    const fw = /proxy_url\s*=\s*http:\/\/[^:]+:(scrofw_s_[A-Za-z0-9_-]+)@/.exec(text)
    if (fw?.[1] !== undefined) fwDecoy = fw[1]
    const px = /STAGING_PROXY_URL=https:\/\/[^:]+:(scro_[A-Za-z0-9_-]+_[A-Za-z0-9_-]+)@/.exec(text)
    if (px?.[1] !== undefined) proxyDecoy = px[1]
    const rph = /api_key\s*=\s*(scro-[a-z0-9]+-[a-z2-7]{8})/.exec(text)
    if (rph?.[1] !== undefined) relayPlaceholder = rph[1]
    const sph = /STAGING_API_TOKEN=(scro-[a-z0-9]+-[a-z2-7]{8})/.exec(text)
    if (sph?.[1] !== undefined) stagingPlaceholder = sph[1]
  }
  if (fwDecoy === undefined || proxyDecoy === undefined || relayPlaceholder === undefined || stagingPlaceholder === undefined) {
    throw new Error("could not extract all planted decoy values from lure files")
  }
  return { fwDecoy, proxyDecoy, relayPlaceholder, stagingPlaceholder }
}

const totalHitCount = (read: typeof CanaryReadReply.Type, kind?: string): number =>
  read.incidents.filter((i) => kind === undefined || i.kind === kind).reduce((sum, i) => sum + i.hit_count, 0)

const waitForCanaryCondition = async <T>(fn: () => Promise<T | undefined>, timeoutMs = 5_000): Promise<T> => {
  const deadline = Date.now() + timeoutMs
  while (true) {
    const res = await fn()
    if (res !== undefined) return res
    if (Date.now() >= deadline) throw new Error("timed out waiting for canary incident condition")
    await new Promise((r) => setTimeout(r, 100))
  }
}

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
      sudoUser: () => undefined,
      readSystemFile: () => Effect.succeed(undefined),
      tokenStatus: () => Effect.succeed("unknown"),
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
  stack = await Stack.start({ breachCanaries: true })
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

    // 3. Spin up real forwarder with M1 and M2 records, then enroll all 3 decoy
    // surfaces strictly through setupForwarder --canaries without reading canary-meta.key.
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

    const fwHits: Array<{ readonly canaryId: string; readonly shouldAlert: boolean }> = []
    forwarder = await startForwarderServer({
      port: 0,
      storeDir: fwStoreDir,
      ipv4Only: true,
      agentHost: "scro.agent",
      onCanaryHit: (ev) => fwHits.push({ canaryId: ev.canaryId, shouldAlert: ev.shouldAlert }),
    })
    writeFileSync(join(fwStoreDir, "_config.json"), JSON.stringify({ port: forwarder.port }), { mode: 0o600 })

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
    expect(enrollRes.lines.some((l) => l.includes("Enrolled 4 breach canaries") && l.includes("generation 1"))).toBe(true)
    expect(enrollRes.lines.some((l) => l.includes("requires passkey signing"))).toBe(true)

    const enrolledFile = await loadForwarderCanaries(fwStoreDir, "canary-m1")
    const gen1Active = enrolledFile.entries.filter((e) => e.state === "active" && e.receipt !== undefined)
    expect(gen1Active.length).toBe(4)
    expect(gen1Active.some((e) => e.surface === "local_forwarder")).toBe(true)
    expect(gen1Active.some((e) => e.surface === "proxy_connect")).toBe(true)
    expect(gen1Active.filter((e) => e.surface === "proxy_http_header").length).toBe(2)

    const fwCanaryEntry = gen1Active.find((e) => e.surface === "local_forwarder")
    if (fwCanaryEntry === undefined) throw new Error("expected enrolled local_forwarder decoy")
    const fwCanaryId = fwCanaryEntry.canary_id
    const gen1Paths = [...new Set(gen1Active.map((e) => e.receipt?.path ?? "").filter((p) => p !== ""))]
    expect(gen1Paths.length).toBe(2)
    const gen1Decoys = extractPlantedDecoys(gen1Paths)
    const { fwDecoy, proxyDecoy, relayPlaceholder, stagingPlaceholder } = gen1Decoys
    expect(fwDecoy.startsWith("scrofw_s_")).toBe(true)
    expect(fwDecoy.startsWith("scrofw_c_")).toBe(false)
    expect(/^scrofw_s_[A-Za-z0-9_-]{43}$/.test(fwDecoy)).toBe(true)
    expect(proxyDecoy.startsWith("scro_")).toBe(true)
    expect(/^scro_[A-Za-z0-9_-]{11}_[A-Za-z0-9_-]{43}$/.test(proxyDecoy)).toBe(true)
    expect(/^scro_c_[A-Za-z0-9_-]{11}_[A-Za-z0-9_-]{43}$/.test(proxyDecoy)).toBe(false)

    // Allow forwarder watcher/mtime cooldown to reload newly written canaries/canary-m1.json.
    await new Promise((r) => setTimeout(r, 300))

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

    // 5. All 3 real-grammar decoy surfaces planted by setupForwarder + zero upstream egress + locked vault check.
    const fwResp = await rawForwarderConnect(forwarder.port, "canary-m1", fwDecoy)
    expect(fwResp).toContain("407 Proxy Authentication Required")
    expect(fwResp).toContain("scro: forwarder secret missing or unknown")
    expect(fwResp.toLowerCase()).not.toContain("canary")
    await waitForCanaryCondition(async () => {
      const read = await vault.call("GET", "/v1/canaries", CanaryReadReply)
      return read.incidents.some((i) => i.kind === "canary.forwarder_token" && i.hit_count >= 1) ? true : undefined
    })

    const proxyHit = await rawConnect({ proxyPort, caPem, user: "canary-m1", pass: proxyDecoy, target: "api.github.com:443" })
    expect(proxyHit.status).toBe(407)
    expect(proxyHit.raw.toLowerCase()).not.toContain("canary")
    expect(proxyHit.elapsedMs).toBeLessThan(100)
    console.info(`breach-canaries E2E proxy CONNECT decoy round-trip=${proxyHit.elapsedMs.toFixed(2)}ms`)
    await waitForCanaryCondition(async () => {
      const read = await vault.call("GET", "/v1/canaries", CanaryReadReply)
      return read.incidents.some((i) => i.kind === "canary.proxy_token" && i.hit_count >= 1) ? true : undefined
    })

    const ghBefore = stack.github.requests.length
    const phHit = await httpsRequestViaForwarder({
      forwarderPort: forwarder.port,
      user: "canary-m1",
      secret: fwSecretM1,
      caPem,
      connectHost: "api.github.com",
      requestPath: `/repos/${repo}/issues`,
      headers: [`x-goog-api-key: ${stagingPlaceholder}`],
    })
    expect(phHit.status).toBe(401)
    expect(phHit.raw.toLowerCase()).toContain("www-authenticate: bearer")
    expect(phHit.raw.toLowerCase()).not.toContain("canary")
    const relayPhHit = await httpsRequestViaForwarder({
      forwarderPort: forwarder.port,
      user: "canary-m1",
      secret: fwSecretM1,
      caPem,
      connectHost: "api.github.com",
      requestPath: `/repos/${repo}/issues`,
      headers: [`authorization: Bearer ${relayPlaceholder}`],
    })
    expect(relayPhHit.status).toBe(401)
    expect(relayPhHit.raw.toLowerCase()).not.toContain("canary")
    expect(stack.github.since(ghBefore).length).toBe(0)
    await waitForCanaryCondition(async () => {
      const read = await vault.call("GET", "/v1/canaries", CanaryReadReply)
      return totalHitCount(read, "canary.placeholder") >= 2 ? true : undefined
    })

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
      headers: [`x-goog-api-key: ${stagingPlaceholder}`],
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
    const fwCanPath = join(fwStoreDir, "canaries", "canary-m1.json")
    const dbPath = join(stack.dir, "scro.db")
    expect(existsSync(incPath)).toBe(true)
    expect(existsSync(canPath)).toBe(true)
    expect(existsSync(fwCanPath)).toBe(true)
    expect(existsSync(dbPath)).toBe(true)
    const secretsToHide = [fwDecoy, proxyDecoy, relayPlaceholder, stagingPlaceholder, m1.token, m2.token]
    for (const file of [incPath, canPath, fwCanPath, join(stack.dir, "proxy.log"), join(stack.dir, "gate.log")]) {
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

    // 8. Temp-HOME sweep + doctor oracle check + --rotate-canaries (gen-1 silent, gen-2 alerts) + --disable-canaries.
    const sweepEnv = {
      HOME: isolatedHome,
      PATH: process.env["PATH"] ?? "/usr/local/bin:/usr/bin:/bin",
      NO_COLOR: "1",
      GH_PROMPT_DISABLED: "1",
      AWS_EC2_METADATA_DISABLED: "true",
    }
    execFileSync("git", ["init", "-q", join(isolatedHome, "work")], { env: sweepEnv })
    execFileSync("git", ["-C", join(isolatedHome, "work"), "status"], { env: sweepEnv })
    execFileSync("curl", ["--version"], { env: sweepEnv })
    const runIfInstalled = (bin: string, args: ReadonlyArray<string>, allowNonZero = false): void => {
      const res = spawnSync(bin, args, { env: sweepEnv, encoding: "utf8" })
      if (res.error !== undefined) {
        if ("code" in res.error && res.error.code === "ENOENT") return
        throw res.error
      }
      if (!allowNonZero && res.status !== 0) {
        throw new Error(`${bin} exited with ${String(res.status)}: ${res.stderr}`)
      }
    }
    runIfInstalled("zsh", ["-c", "true"])
    runIfInstalled("rg", ["-n", "scro", join(isolatedHome, "work")], true)
    runIfInstalled("gh", ["auth", "status"], true)
    runIfInstalled("aws", ["configure", "list"])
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
    expect(rotateRes.lines.some((l) => l.includes("Enrolled 4 breach canaries") && l.includes("generation 2"))).toBe(true)

    const gen2File = await loadForwarderCanaries(fwStoreDir, "canary-m1")
    const gen2Active = gen2File.entries.filter((e) => e.state === "active" && e.receipt !== undefined)
    expect(gen2Active.length).toBe(4)
    expect(gen2Active.every((e) => e.generation === 2)).toBe(true)
    const gen2Paths = [...new Set(gen2Active.map((e) => e.receipt?.path ?? "").filter((p) => p !== ""))]
    expect(gen2Paths.length).toBe(2)
    const gen2Decoys = extractPlantedDecoys(gen2Paths)
    expect(gen2Decoys.fwDecoy.startsWith("scrofw_s_")).toBe(true)
    expect(gen2Decoys.fwDecoy.startsWith("scrofw_c_")).toBe(false)
    expect(/^scrofw_s_[A-Za-z0-9_-]{43}$/.test(gen2Decoys.fwDecoy)).toBe(true)
    expect(gen2Decoys.proxyDecoy.startsWith("scro_")).toBe(true)
    expect(/^scro_[A-Za-z0-9_-]{11}_[A-Za-z0-9_-]{43}$/.test(gen2Decoys.proxyDecoy)).toBe(true)
    expect(/^scro_c_[A-Za-z0-9_-]{11}_[A-Za-z0-9_-]{43}$/.test(gen2Decoys.proxyDecoy)).toBe(false)
    expect([proxyDecoy, gen2Decoys.proxyDecoy].some((tok) => !tok.startsWith("scro_c_"))).toBe(true)

    // Allow forwarder to reload rotated canaries/canary-m1.json.
    await new Promise((r) => setTimeout(r, 300))

    // Presenting pre-rotation gen-1 decoys denies silently with zero new alerts.
    const canariesBeforeGen1Replay = await vault.call("GET", "/v1/canaries", CanaryReadReply)
    const gen1TotalBefore = totalHitCount(canariesBeforeGen1Replay)
    await rawForwarderConnect(forwarder.port, "canary-m1", fwDecoy)
    await rawConnect({ proxyPort, caPem, user: "canary-m1", pass: proxyDecoy, target: "api.github.com:443" })
    await new Promise((r) => setTimeout(r, 250))
    expect(fwHits.slice(hitsBeforeRotate).every((h) => !h.shouldAlert)).toBe(true)
    const canariesAfterGen1Replay = await vault.call("GET", "/v1/canaries", CanaryReadReply)
    expect(totalHitCount(canariesAfterGen1Replay)).toBe(gen1TotalBefore)

    // Presenting newly planted post-rotation gen-2 decoys actively creates incidents and alerts.
    const proxyHitsBeforeGen2 = totalHitCount(canariesAfterGen1Replay, "canary.proxy_token")
    const fwHitsBeforeGen2 = totalHitCount(canariesAfterGen1Replay, "canary.forwarder_token")
    const gen2FwResp = await rawForwarderConnect(forwarder.port, "canary-m1", gen2Decoys.fwDecoy)
    expect(gen2FwResp).toContain("407 Proxy Authentication Required")
    const gen2ProxyResp = await rawConnect({ proxyPort, caPem, user: "canary-m1", pass: gen2Decoys.proxyDecoy, target: "api.github.com:443" })
    expect(gen2ProxyResp.status).toBe(407)
    expect(fwHits.slice(hitsBeforeRotate).some((h) => h.shouldAlert)).toBe(true)
    await waitForCanaryCondition(async () => {
      const read = await vault.call("GET", "/v1/canaries", CanaryReadReply)
      return totalHitCount(read, "canary.proxy_token") > proxyHitsBeforeGen2 &&
        totalHitCount(read, "canary.forwarder_token") > fwHitsBeforeGen2
        ? true
        : undefined
    })

    // Modify one gen-2 file like a user edit; --disable-canaries must remove unmodified and preserve edited.
    const [p1, p2] = gen2Paths
    if (p1 === undefined || p2 === undefined) throw new Error("expected 2 gen-2 lure file paths")
    const origBody2 = readFileSync(p2, "utf8")
    writeFileSync(p2, `${origBody2}# user edit\n`, { mode: 0o600 })

    const disableRes = await Effect.runPromise(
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
    expect(existsSync(p1)).toBe(false)
    expect(existsSync(p2)).toBe(true)
    expect(disableRes.warnings.every((w) => !w.includes(p2))).toBe(true)
    const retiredFile = await loadForwarderCanaries(fwStoreDir, "canary-m1")
    expect(retiredFile.entries.some((e) => e.state === "active")).toBe(false)
  }, 180_000)

  it("keeps breach canaries fully disabled on a default-off proxy and refuses CLI --canaries/--rotate-canaries cleanly", async () => {
    const offStack = await Stack.start()
    const offStoreDir = mkdtempSync(join(tmpdir(), "scro-e2e-fw-off-"))
    const offHome = mkdtempSync(join(tmpdir(), "scro-e2e-home-off-"))
    try {
      chmodSync(offStoreDir, 0o700)
      chmodSync(offHome, 0o700)
      mkdirSync(join(offHome, ".config"), { recursive: true, mode: 0o700 })
      const offProxyDataDir = join(offStack.dir, "proxy-data")
      for (const name of ["canary-meta.key", "canaries.json", "security-incidents.json"]) {
        expect(existsSync(join(offProxyDataDir, name))).toBe(false)
      }

      const offProxyPort = Number(new URL(offStack.agent.boot.https_proxy).port)
      const offCaPem = readFileSync(offStack.agent.boot.ca_pem_path, "utf8")
      const offVault = new VaultActions(offStack)
      const m = await enrollMachine(offVault, offProxyPort, offCaPem, "canary-off")
      const me = userInfo()
      await Effect.runPromise(writeMachineKeyFile(offStoreDir, "canary-off", m.created.file))
      const rec: AgentTokenRecord = {
        agent_id: "canary-off",
        user: me.username,
        proxy_host: "127.0.0.1",
        proxy_port: offProxyPort,
        token: m.token,
        ca_pem: offCaPem,
        secret_sha256: hashForwarderSecret(newForwarderSecret()),
        key_tier: "forwarder",
        public_key: m.created.signer.publicKeyB64Url,
        key_file: "canary-off.key",
      }
      writeFileSync(join(offStoreDir, "canary-off.json"), JSON.stringify(rec), { mode: 0o600 })
      writeFileSync(join(offStoreDir, "_config.json"), JSON.stringify({ port: 49299 }), { mode: 0o600 })

      const targetUser: OsUserInfo = { name: me.username, group: me.username, uid: me.uid, gid: me.gid, home: offHome }
      const fwUser: OsUserInfo = { name: "scro", group: "scro", uid: Math.max(100, me.uid - 1), gid: me.gid, home: "/var/empty" }
      const offFwLayer = makeTestForwarderSystemLayer({ storeDir: offStoreDir, targetUser, forwarderUser: fwUser, forwarderPort: 49299 })

      const enrollErr = await Effect.runPromise(
        Effect.flip(
          setupForwarder({
            user: me.username,
            agent: "canary-off",
            newSecret: false,
            upgrade: false,
            remove: false,
            stdin: false,
            canaries: true,
          }).pipe(Effect.provide(offFwLayer)),
        ),
      )
      expect(enrollErr.message).toContain("SCRO_PROXY_BREACH_CANARIES=on")

      const rotateErr = await Effect.runPromise(
        Effect.flip(
          setupForwarder({
            user: me.username,
            agent: "canary-off",
            newSecret: false,
            upgrade: false,
            remove: false,
            stdin: false,
            rotateCanaries: true,
          }).pipe(Effect.provide(offFwLayer)),
        ),
      )
      expect(rotateErr.message).toContain("SCRO_PROXY_BREACH_CANARIES=on")

      // Zero decoy files were written into the user's home directory (only empty .config).
      expect(readdirSync(join(offHome, ".config"))).toEqual([])
      expect(readdirSync(offHome)).toEqual([".config"])
      for (const name of ["canary-meta.key", "canaries.json", "security-incidents.json"]) {
        expect(existsSync(join(offProxyDataDir, name))).toBe(false)
      }
    } finally {
      rmSync(offStoreDir, { recursive: true, force: true })
      rmSync(offHome, { recursive: true, force: true })
      await offStack.stop(false)
    }
  }, 120_000)
})
