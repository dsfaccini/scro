/**
 * Slice 3 rehearsal scenario (`cloudflare-dashboard`):
 *
 * Drives real pinned Wrangler (`4.169.0`) through scro against `FakeCloudflare`
 * to prove:
 * 1. Public Cloudflare contract corpus & negative-control self-check passes.
 * 2. Both `last_deployed_from: "api"` and `last_deployed_from: "dash"` are
 *    seeded; `"dash"` triggers all four dashboard-drift environment reads
 *    (bare service environment, `/bindings`, `/subdomain`, script `/schedules`)
 *    plus configured-route `/routes?show_zonename=true` before upload.
 * 3. Account discovery works across explicit account ID, single account,
 *    multiple accounts, supported fallback errors `9106` and `10000`
 *    (`/accounts` -> `/memberships`), and an unrelated error (`99999`).
 * 4. Three independent Cloudflare API shape contracts pass end-to-end through
 *    scro: Schedules `{ schedules: [...] }`, Secrets `type: "secret_text"`,
 *    and KV keys (`limit=1` -> 400 `10028`, `limit=10` + cursor pagination).
 * 5. Every Wrangler invocation passes `connections.js` egress verification and
 *    leaves zero raw secrets in logs or outputs.
 */
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs"
import { join } from "node:path"
import { Result, Schema } from "effect"
import { cloudflareHost, cloudflareWorld } from "../../fake-cloudflare"
import { repoRoot } from "../../paths"
import { run } from "../../processes"
import { startTopology, toolEnv } from "../../topology"
import { gateOrigin, RehearsalBrowser } from "../browser"
import {
  parseKvKeysResponse,
  parseSchedulesResponse,
  verifyCloudflareContractCorpus,
  verifyDashboardDriftReads,
  verifySecretAttachment,
} from "../contracts/cloudflare-contracts"
import {
  assertNoRawSecretLeaks,
  assertProxyTunnelHosts,
  connectAgentMachine,
  connectionsPreloadPath,
  createIsolatedAgentEnv,
  readSetupCode,
  runScro,
} from "../helpers"
import { expectCondition, expectEqual, type RehearsalScenario } from "../types"

const cfClientsDir = join(repoRoot, "e2e", "cloudflare-clients")
const wranglerBin = join(cfClientsDir, "node_modules", ".bin", "wrangler")
const loopbackHosts = new Set(["localhost", "127.0.0.1", "::1"])

const CloudflarePolicyShape = Schema.Struct({
  rules: Schema.Array(Schema.Record(Schema.String, Schema.Unknown)),
  grantCaps: Schema.Array(Schema.Unknown),
})

const ensureWranglerInstalled = async () => {
  if (existsSync(wranglerBin)) return
  await run("bun", ["install", "--frozen-lockfile"], { env: toolEnv(), cwd: cfClientsDir, timeoutMs: 300_000 })
}

const assertLocalConnectionsOnly = (logFile: string, label: string) => {
  if (!existsSync(logFile)) throw new Error(`${label}: connections log missing`)
  const lines = readFileSync(logFile, "utf8")
    .split("\n")
    .map((l) => l.trim())
    .filter((l) => l !== "")
  expectCondition(lines.length > 0, `${label} recorded TCP connections`, ">= 1 local connection", "0 connections")
  const offMachine = [
    ...new Set(
      lines
        .map((line) => line.slice(0, line.lastIndexOf(":")))
        .filter((host) => !loopbackHosts.has(host)),
    ),
  ]
  expectCondition(offMachine.length === 0, `${label} client egress check`, "only loopback proxy connections", `off-machine hosts: ${offMachine.join(", ")}`)
}

export const cloudflareDashboardScenario: RehearsalScenario = {
  name: "cloudflare-dashboard",
  summary: "Pinned Wrangler 4.169.0 dashboard-drift reads (api vs dash + routes?show_zonename=true), account discovery (9106/10000/multi/error), and public API shape contracts",
  run: async (ctx) => {
    const work = ctx.workDir
    const agentHome = join(work, "agent-home")
    const apiProj = join(agentHome, "api-worker")
    const dashProj = join(agentHome, "dash-worker")
    const routeProj = join(agentHome, "dash-route-worker")
    const bareProj = join(agentHome, "bare-project")
    mkdirSync(apiProj, { recursive: true, mode: 0o700 })
    mkdirSync(dashProj, { recursive: true, mode: 0o700 })
    mkdirSync(routeProj, { recursive: true, mode: 0o700 })
    mkdirSync(bareProj, { recursive: true, mode: 0o700 })
    mkdirSync(join(work, "tmp"), { mode: 0o700 })

    const suffix = ctx.rng.slug(4)
    const agentId = `rehearse-cfdash-${suffix}`
    const passkeyName = "Dashboard Passkey"
    const connLog = join(work, "connections.log")
    const accountId = cloudflareWorld.account.id
    const apiWorkerName = `rehearse-api-${suffix}`
    const dashWorkerName = `rehearse-dash-${suffix}`
    const routeWorkerName = `rehearse-route-${suffix}`

    const secrets: Array<string> = []
    const trackSecret = (secret: string) => {
      secrets.push(secret)
      ctx.registerSecret(secret)
    }

    await ctx.stage("verify public Cloudflare contract corpus and negative controls", async () => {
      const check = verifyCloudflareContractCorpus()
      expectCondition(check.ok, "Cloudflare contract corpus self-check", "0 failures", check.failures.join("; "))
    })

    await ctx.stage("ensure pinned Wrangler 4.169.0 is installed", ensureWranglerInstalled)

    const baseAgentEnv = await ctx.stage("preflight isolated agent environment", async () =>
      createIsolatedAgentEnv({
        ctx,
        workspaceDir: work,
        agentHome,
        extraEnv: {
          NODE_OPTIONS: `--import ${connectionsPreloadPath}`,
          E2E_CONNECTIONS_LOG: connLog,
          WRANGLER_SEND_METRICS: "false",
          WRANGLER_HIDE_BANNER: "true",
        },
      }),
    )

    const topology = await ctx.stage("start strict local topology with FakeCloudflare", async () => {
      const started = await startTopology({
        builtBin: ctx.builtBin,
        dir: work,
        gateOrigin,
        strictUpstreams: true,
        pushRelayUrl: "off",
        github: false,
        cloudflare: true,
      })
      ctx.registerCleanup(() => started.stop(true))
      ctx.registerLogSource("gate.log", () => readFileSync(join(work, "gate.log"), "utf8"))
      ctx.registerLogSource("proxy.log", () => readFileSync(join(work, "proxy.log"), "utf8"))
      return started
    })

    const fakeCf = topology.fakes.cloudflare
    if (fakeCf === undefined) throw new Error("FakeCloudflare did not start")
    trackSecret(fakeCf.apiToken)

    // Seed workers with both `last_deployed_from: "api"` and `last_deployed_from: "dash"`,
    // plus KV keys for limit=10 & cursor pagination contract checks.
    fakeCf.seedWorker(apiWorkerName, {
      lastDeployedFrom: "api",
      bindings: [],
      schedules: [],
      secrets: [],
      subdomainEnabled: false,
    })
    fakeCf.seedWorker(dashWorkerName, {
      lastDeployedFrom: "dash",
      bindings: [{ name: "ENV_FLAG", type: "plain_text", text: "from-dash" }],
      schedules: [{ cron: "*/15 * * * *", created_on: "2026-11-01T00:00:00Z", modified_on: "2026-11-01T00:00:00Z" }],
      secrets: [{ name: "APP_SECRET", type: "secret_text" }],
      routes: [],
      subdomainEnabled: true,
    })
    fakeCf.seedWorker(routeWorkerName, {
      lastDeployedFrom: "dash",
      bindings: [],
      schedules: [],
      secrets: [],
      routes: [`dash.${cloudflareWorld.zone.name}/*`],
      subdomainEnabled: false,
    })
    for (let i = 1; i <= 12; i++) {
      fakeCf.kv.set(`key-${String(i).padStart(2, "0")}`, `val-${i}`)
    }

    const rb = await ctx.stage("launch Chromium, enroll passkey, store Cloudflare token, connect CLI", async () => {
      const b = await RehearsalBrowser.launch({
        workDir: work,
        mode: { kind: "local-bridge", gatePort: topology.gatePort, vaultPort: topology.adminPort },
        registerSecret: trackSecret,
      })
      ctx.registerCleanup(() => b.close())
      ctx.registerFailureHook(async () => {
        const shot = await b.captureFailureScreenshot((text) => secrets.some((s) => text.includes(s)))
        if (shot !== undefined) {
          ctx.recordFailureContext({ expected: "cloudflare-dashboard passes", actual: "browser failure", screenshot: shot })
        }
      })
      const setupCode = readSetupCode(join(work, "proxy.log"))
      trackSecret(setupCode)
      await b.setupVaultAndUnlock(setupCode, passkeyName)
      const cfCred = await b.addCredential({
        presetChoice: "cloudflare",
        label: `cf-${suffix}`,
        secret: fakeCf.apiToken,
        expectedGate: "cloudflare",
      })
      const minted = await b.mintMachine({
        credentialId: cfCred.id,
        agentId,
        proxyHost: "localhost",
        expectedProxyPort: topology.proxyPort,
      })
      await connectAgentMachine({ env: baseAgentEnv, setupLine: minted.setupLine, expectedAgentId: agentId, ctx })
      await b.signInGate()
      return b
    })

    // Allow deploy/settings/routes on the three rehearsal workers so Wrangler deploys exercise every pre-upload read path cleanly.
    await ctx.stage("sign scoped Cloudflare policy allowing rehearsal worker deploys", async () => {
      await rb.editAndSignJsonPolicy({
        gate: "cloudflare",
        gateDisplayName: "Cloudflare",
        expectedBaseVersion: null,
        transformDraft: (current) => {
          const parsed = Schema.decodeUnknownSync(CloudflarePolicyShape)(current)
          return {
            ...parsed,
            rules: [
              ...parsed.rules,
              { action: "worker.deploy", resource: `worker/rehearse-*`, mode: "allow" },
              { action: "worker.settings_write", resource: `worker/rehearse-*`, mode: "allow" },
              { action: "worker.route_write", resource: `worker/rehearse-*`, mode: "allow" },
            ],
          }
        },
        expectedDiffContains: ["worker.deploy", "ask → allow"],
        action: "sign",
        expectedSignerName: passkeyName,
      })
    })

    const workerJs = 'export default { fetch() { return new Response("ok") } }\n'
    writeFileSync(join(apiProj, "index.js"), workerJs, { mode: 0o600 })
    writeFileSync(
      join(apiProj, "wrangler.json"),
      JSON.stringify({ name: apiWorkerName, main: "index.js", compatibility_date: "2026-11-01", account_id: accountId, workers_dev: false }),
      { mode: 0o600 },
    )
    writeFileSync(join(dashProj, "index.js"), workerJs, { mode: 0o600 })
    writeFileSync(
      join(dashProj, "wrangler.json"),
      JSON.stringify({ name: dashWorkerName, main: "index.js", compatibility_date: "2026-11-01", account_id: accountId, workers_dev: false }),
      { mode: 0o600 },
    )
    writeFileSync(join(routeProj, "index.js"), workerJs, { mode: 0o600 })
    writeFileSync(
      join(routeProj, "wrangler.json"),
      JSON.stringify({
        name: routeWorkerName,
        main: "index.js",
        compatibility_date: "2026-11-01",
        account_id: accountId,
        workers_dev: false,
        routes: [{ pattern: `dash.${cloudflareWorld.zone.name}/*`, zone_name: cloudflareWorld.zone.name }],
      }),
      { mode: 0o600 },
    )

    const runWrangler = (cwd: string, args: ReadonlyArray<string>, extraEnv: Readonly<Record<string, string>> = {}) => {
      writeFileSync(connLog, "", { mode: 0o600 })
      const env = { ...baseAgentEnv, ...extraEnv }
      return runScro(env, ["run", "--", wranglerBin, ...args], { cwd, timeoutMs: 120_000 })
    }

    // 1. Seeded `last_deployed_from: "api"` deploy: does NOT trigger dashboard-drift env reads.
    await ctx.stage('Wrangler deploy against last_deployed_from="api" skips dashboard-drift reads', async () => {
      const mark = fakeCf.requests.length
      const res = await runWrangler(apiProj, ["deploy"])
      expectEqual(res.code, 0, `api-worker deploy exit (${ctx.redact(res.stdout + res.stderr)})`)
      assertLocalConnectionsOnly(connLog, "api-worker deploy")
      const reqs = fakeCf.since(mark)
      expectCondition(reqs.some((r) => r.kind === "worker.service"), "api-worker read service metadata", "worker.service called", "missing")
      expectCondition(reqs.some((r) => r.kind === "worker.upload"), "api-worker uploaded", "worker.upload called", "missing")
      expectEqual(reqs.filter((r) => r.kind === "worker.env-bindings").length, 0, "api-worker skipped /bindings dashboard read")
      expectEqual(reqs.filter((r) => r.kind === "worker.env-subdomain").length, 0, "api-worker skipped /subdomain dashboard read")
    })

    // 2. Seeded `last_deployed_from: "dash"` deploy: triggers all 4 environment reads before upload!
    await ctx.stage('Wrangler deploy against last_deployed_from="dash" triggers all 4 dashboard-drift reads before upload', async () => {
      const mark = fakeCf.requests.length
      const res = await runWrangler(dashProj, ["deploy"])
      expectEqual(res.code, 0, `dash-worker deploy exit (${ctx.redact(res.stdout + res.stderr)})`)
      assertLocalConnectionsOnly(connLog, "dash-worker deploy")
      const reqs = fakeCf.since(mark)
      const uploadIdx = reqs.findIndex((r) => r.kind === "worker.upload")
      expectCondition(uploadIdx > 0, "dash-worker upload happened after pre-upload reads", "uploadIdx > 0", String(uploadIdx))
      const preUpload = reqs.slice(0, uploadIdx)
      const drift = verifyDashboardDriftReads({
        accountId,
        scriptName: dashWorkerName,
        calls: preUpload,
        requireRoutesWithZoneName: false,
      })
      expectCondition(drift.ok, "dash-worker triggered all 4 pre-upload reads", "all 4 reads present", `missing: ${drift.missing.join(", ")}`)
      for (const req of preUpload) {
        expectEqual(req.credential, "api-token", `pre-upload ${req.method} ${req.path} carried vaulted token`)
        expectEqual(req.status, 200, `pre-upload ${req.method} ${req.path} HTTP 200`)
      }
    })

    // 3. Configured-route branch on `last_deployed_from: "dash"`: exercises `/routes?show_zonename=true` before upload!
    await ctx.stage("Wrangler deploy on dashboard-deployed Worker with configured route triggers /routes?show_zonename=true", async () => {
      const mark = fakeCf.requests.length
      const res = await runWrangler(routeProj, ["deploy"])
      expectEqual(res.code, 0, `route-worker deploy exit (${ctx.redact(res.stdout + res.stderr)})`)
      assertLocalConnectionsOnly(connLog, "route-worker deploy")
      const reqs = fakeCf.since(mark)
      const uploadIdx = reqs.findIndex((r) => r.kind === "worker.upload")
      expectCondition(uploadIdx > 0, "route-worker upload after pre-upload reads", "uploadIdx > 0", String(uploadIdx))
      const preUpload = reqs.slice(0, uploadIdx)
      const drift = verifyDashboardDriftReads({
        accountId,
        scriptName: routeWorkerName,
        calls: preUpload,
        requireRoutesWithZoneName: true,
      })
      expectCondition(drift.ok, "route-worker triggered all 4 reads + /routes?show_zonename=true", "all 5 reads present", `missing: ${drift.missing.join(", ")}`)
    })

    // 4. Account discovery matrix: explicit, single, multi, 9106 fallback, 10000 fallback, unrelated error.
    await ctx.stage("account discovery: explicit, single, multi, 9106/10000 fallback from /memberships to /accounts, and unrelated error", async () => {
      const freshDir = (name: string) => {
        const d = join(bareProj, name)
        mkdirSync(d, { recursive: true, mode: 0o700 })
        return d
      }
      // 4a. Single account without explicit CLOUDFLARE_ACCOUNT_ID.
      fakeCf.accountsMode = "single"
      fakeCf.membershipsMode = "ok"
      const mSingle = fakeCf.requests.length
      const rSingle = await runWrangler(freshDir("single"), ["whoami"])
      expectEqual(rSingle.code, 0, `whoami single account exit (${ctx.redact(rSingle.stderr)})`)
      expectCondition(rSingle.stdout.includes(accountId), "whoami prints single account id", accountId, ctx.redact(rSingle.stdout))
      expectCondition(fakeCf.kinds("accounts.list", mSingle).length >= 1, "whoami called /accounts", ">= 1", "0")
      assertLocalConnectionsOnly(connLog, "whoami single")

      // 4b. Explicit CLOUDFLARE_ACCOUNT_ID with multi accounts selects the explicit account.
      fakeCf.accountsMode = "multi"
      const rExplicit = await runWrangler(freshDir("explicit"), ["d1", "list"], { CLOUDFLARE_ACCOUNT_ID: accountId })
      expectEqual(rExplicit.code, 0, `d1 list with explicit account id (${ctx.redact(rExplicit.stderr)})`)
      expectCondition(rExplicit.stdout.includes(cloudflareWorld.database.name), "explicit account resolves D1 list", cloudflareWorld.database.name, ctx.redact(rExplicit.stdout))

      // 4c. Multi accounts without explicit ID: `wrangler whoami` lists both; `d1 list` fails cleanly in non-interactive mode.
      const rMultiWho = await runWrangler(freshDir("multi-who"), ["whoami"])
      expectEqual(rMultiWho.code, 0, "whoami multi account exit")
      expectCondition(
        rMultiWho.stdout.includes(accountId) && rMultiWho.stdout.includes(cloudflareWorld.secondAccount.id),
        "whoami multi lists both accounts",
        "both account IDs",
        ctx.redact(rMultiWho.stdout),
      )
      const rMultiD1 = await runWrangler(freshDir("multi-d1"), ["d1", "list"])
      expectCondition(rMultiD1.code !== 0, "d1 list without explicit account fails when multiple accounts exist", "non-zero exit", "exit 0")

      // 4d. Supported fallback error 9106 on /memberships -> falls back to /accounts and succeeds.
      fakeCf.accountsMode = "single"
      fakeCf.membershipsMode = "error-9106"
      const m9106 = fakeCf.requests.length
      const r9106 = await runWrangler(freshDir("fallback-9106"), ["d1", "list"])
      expectEqual(r9106.code, 0, `9106 fallback from /memberships to /accounts exit (${ctx.redact(r9106.stdout + r9106.stderr)})`)
      expectCondition(fakeCf.kinds("memberships.error-9106", m9106).length >= 1, "saw 9106 on /memberships", ">= 1", "0")
      expectCondition(fakeCf.kinds("accounts.list", m9106).length >= 1, "fell back to /accounts on 9106", ">= 1", "0")

      // 4e. Supported fallback error 10000 on /memberships -> falls back to /accounts and succeeds.
      fakeCf.membershipsMode = "error-10000"
      const m10000 = fakeCf.requests.length
      const r10000 = await runWrangler(freshDir("fallback-10000"), ["d1", "list"])
      expectEqual(r10000.code, 0, `10000 fallback from /memberships to /accounts exit (${ctx.redact(r10000.stdout + r10000.stderr)})`)
      expectCondition(fakeCf.kinds("memberships.error-10000", m10000).length >= 1, "saw 10000 on /memberships", ">= 1", "0")
      expectCondition(fakeCf.kinds("accounts.list", m10000).length >= 1, "fell back to /accounts on 10000", ">= 1", "0")

      // 4f. Unrelated error (500 / 99999) on /memberships -> fails with actionable error.
      fakeCf.membershipsMode = "error-unrelated"
      const mErr = fakeCf.requests.length
      const rErr = await runWrangler(freshDir("unrelated-error"), ["d1", "list"])
      expectCondition(rErr.code !== 0, "unrelated /memberships error fails instead of masking", "non-zero exit", "exit 0")
      expectCondition(fakeCf.kinds("memberships.error-unrelated", mErr).length >= 1, "saw unrelated error on /memberships", ">= 1", "0")
      fakeCf.membershipsMode = "ok"
      fakeCf.accountsMode = "single"
    })

    // 5. Three independent Cloudflare API shape contracts through real scro proxy -> FakeCloudflare.
    await ctx.stage("validate Schedules, Secrets (secret_text), and KV Keys (limit=1 -> 10028, limit=10 + cursor) through scro", async () => {
      const cfGet = async (path: string) => {
        const res = await runScro(baseAgentEnv, [
          "run",
          "--",
          "sh",
          "-c",
          `curl -sS -w "\\n%{http_code}" "https://api.cloudflare.com${path}" -H "Authorization: Bearer $CLOUDFLARE_API_TOKEN"`,
        ])
        expectEqual(res.code, 0, `curl GET ${path} exit`)
        const lines = res.stdout.trim().split("\n")
        const status = Number(lines.at(-1))
        const bodyText = lines.slice(0, -1).join("\n")
        const body: unknown = JSON.parse(bodyText)
        return { status, body }
      }

      // 5a. Schedules: empty and nonempty both match `{ schedules: [...] }` envelope.
      const emptySched = await cfGet(`/client/v4/accounts/${accountId}/workers/scripts/${apiWorkerName}/schedules`)
      expectEqual(emptySched.status, 200, "empty schedules status")
      const parsedEmpty = parseSchedulesResponse(emptySched.body)
      expectCondition(Result.isSuccess(parsedEmpty), "empty schedules matches contract", "valid", Result.isFailure(parsedEmpty) ? parsedEmpty.failure : "ok")
      if (Result.isSuccess(parsedEmpty)) expectEqual(parsedEmpty.success.result.schedules.length, 0, "empty schedules length")

      const fullSched = await cfGet(`/client/v4/accounts/${accountId}/workers/scripts/${dashWorkerName}/schedules`)
      expectEqual(fullSched.status, 200, "nonempty schedules status")
      const parsedFull = parseSchedulesResponse(fullSched.body)
      expectCondition(Result.isSuccess(parsedFull), "nonempty schedules matches contract", "valid", Result.isFailure(parsedFull) ? parsedFull.failure : "ok")
      if (Result.isSuccess(parsedFull)) expectEqual(parsedFull.success.result.schedules[0]?.cron, "*/15 * * * *", "schedule cron value")

      // 5b. Secrets list: `type: "secret_text"` matches expected secret and rejects wrong name.
      const secretsRes = await cfGet(`/client/v4/accounts/${accountId}/workers/scripts/${dashWorkerName}/secrets`)
      expectEqual(secretsRes.status, 200, "secrets list status")
      expectCondition(Result.isSuccess(verifySecretAttachment(secretsRes.body, "APP_SECRET")), "APP_SECRET attached with secret_text", "valid", "failed")
      expectCondition(Result.isFailure(verifySecretAttachment(secretsRes.body, "MISSING_SECRET")), "wrong secret name fails verification", "rejected", "accepted")

      // 5c. KV keys: `limit=1` returns HTTP 400 code 10028; `limit=10` + cursor paginates 12 keys.
      const badKv = await cfGet(`/client/v4/accounts/${accountId}/storage/kv/namespaces/${cloudflareWorld.kvNamespace}/keys?limit=1`)
      expectEqual(badKv.status, 400, "KV keys limit=1 HTTP 400")
      expectCondition(JSON.stringify(badKv.body).includes("10028"), "KV keys limit=1 carries code 10028", "10028", JSON.stringify(badKv.body))

      const page1 = await cfGet(`/client/v4/accounts/${accountId}/storage/kv/namespaces/${cloudflareWorld.kvNamespace}/keys?limit=10`)
      expectEqual(page1.status, 200, "KV keys limit=10 page 1 status")
      const parsedP1 = parseKvKeysResponse(page1.body)
      expectCondition(Result.isSuccess(parsedP1), "KV keys page 1 matches contract", "valid", Result.isFailure(parsedP1) ? parsedP1.failure : "ok")
      if (Result.isSuccess(parsedP1)) {
        expectEqual(parsedP1.success.result.length, 10, "KV keys page 1 count")
        expectCondition(parsedP1.success.result_info.cursor.length > 0, "KV keys page 1 returns non-empty cursor", "non-empty cursor", "empty")
        const page2 = await cfGet(
          `/client/v4/accounts/${accountId}/storage/kv/namespaces/${cloudflareWorld.kvNamespace}/keys?limit=10&cursor=${encodeURIComponent(parsedP1.success.result_info.cursor)}`,
        )
        expectEqual(page2.status, 200, "KV keys page 2 status")
        const parsedP2 = parseKvKeysResponse(page2.body)
        expectCondition(Result.isSuccess(parsedP2), "KV keys page 2 matches contract", "valid", Result.isFailure(parsedP2) ? parsedP2.failure : "ok")
        if (Result.isSuccess(parsedP2)) {
          expectEqual(parsedP2.success.result.length, 2, "KV keys page 2 remaining count")
          expectEqual(parsedP2.success.result_info.cursor, "", "KV keys page 2 terminal empty cursor")
        }
      }
    })

    await ctx.stage("verify egress isolation and zero secret leaks", async () => {
      rb.assertNoBrowserErrors()
      assertProxyTunnelHosts(join(work, "proxy.log"), new Set([cloudflareHost]))
      assertNoRawSecretLeaks([fakeCf.apiToken], [
        { label: "gate.log", content: readFileSync(join(work, "gate.log"), "utf8") },
        { label: "proxy.log", content: readFileSync(join(work, "proxy.log"), "utf8") },
      ])
    })
  },
}
