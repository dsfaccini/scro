/**
 * Slice 2 rehearsal scenario (`losing-allow`):
 *
 * Exercises rule specificity tie-breaking on Cloudflare account reads:
 * 1. Sign baseline policy v1 with a `read` deny carrying `resource: "*"`.
 * 2. Draft v2 adding a `read` allow scoped to the fixture account and agent
 *    `laptop` with `resource` omitted:
 *    - wins on account and agent, loses on resource -> tie -> stricter deny wins.
 *    - Verify independently: core evaluator returns `deny`, policy page review
 *      reports "No change in effect", and proxy enforces `403` (code `9403`)
 *      with zero `account.read` calls upstream.
 * 3. Give ONLY that allow `resource: "*"`:
 *    - Policy page review reports a scoped `deny → allow` change.
 *    - Sign v2, reload unrouted, verify `version: 2`.
 *    - Agent `laptop` succeeds with HTTP 200 and exactly 1 `account.read` on
 *      `FakeCloudflare`.
 *    - Sibling agent `other-agent` stays denied (`403`, code `9403`) with zero
 *      protected reads upstream.
 */
import { mkdirSync, readFileSync } from "node:fs"
import { join } from "node:path"
import {
  type CloudflareCallAction,
  type CloudflarePolicy,
  cloudflareDefaultPolicy,
  evaluateCloudflare,
} from "@scro/core/cloudflare"
import { Schema } from "effect"
import { cloudflareHost, cloudflareWorld } from "../../fake-cloudflare"
import { startTopology } from "../../topology"
import { gateOrigin, RehearsalBrowser } from "../browser"
import {
  assertNoRawSecretLeaks,
  assertProxyTunnelHosts,
  connectAgentMachine,
  createIsolatedAgentEnv,
  readSetupCode,
  runScro,
} from "../helpers"
import { expectCondition, expectEqual, type RehearsalScenario } from "../types"

const CloudflarePolicyShape = Schema.Struct({
  rules: Schema.Array(Schema.Record(Schema.String, Schema.Unknown)),
  grantCaps: Schema.Array(Schema.Unknown),
})

export const losingAllowScenario: RehearsalScenario = {
  name: "losing-allow",
  summary: "Cloudflare losing-allow specificity tie (evaluator + review + proxy enforcement) and winning scoped allow with sibling agent isolation",
  run: async (ctx) => {
    const work = ctx.workDir
    const laptopHome = join(work, "agent-laptop")
    const otherHome = join(work, "agent-other")
    mkdirSync(laptopHome, { mode: 0o700 })
    mkdirSync(otherHome, { mode: 0o700 })
    mkdirSync(join(work, "tmp"), { mode: 0o700 })

    const suffix = ctx.rng.slug(4)
    const laptopAgent = "laptop"
    const otherAgent = `other-${suffix}`
    const passkeyName = "Losing Allow Passkey"
    const accountId = cloudflareWorld.account.id

    const secrets: Array<string> = []
    const trackSecret = (secret: string) => {
      secrets.push(secret)
      ctx.registerSecret(secret)
    }

    const laptopEnv = await ctx.stage("preflight isolated agent environments", async () => {
      const a = createIsolatedAgentEnv({ ctx, workspaceDir: work, agentHome: laptopHome })
      return a
    })
    const otherEnv = createIsolatedAgentEnv({ ctx, workspaceDir: work, agentHome: otherHome })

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

    const rb = await ctx.stage("launch unrouted Chromium, enroll passkey, add Cloudflare credential, mint two agents", async () => {
      const b = await RehearsalBrowser.launch({
        workDir: work,
        mode: { kind: "local-bridge", gatePort: topology.gatePort, vaultPort: topology.adminPort },
        registerSecret: trackSecret,
      })
      ctx.registerCleanup(() => b.close())
      ctx.registerFailureHook(async () => {
        const shot = await b.captureFailureScreenshot((text) => secrets.some((s) => text.includes(s)))
        if (shot !== undefined) {
          ctx.recordFailureContext({ expected: "losing-allow scenario passes", actual: "browser failure", screenshot: shot })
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
      const laptopMint = await b.mintMachine({
        credentialId: cfCred.id,
        agentId: laptopAgent,
        proxyHost: "localhost",
        expectedProxyPort: topology.proxyPort,
      })
      const otherMint = await b.mintMachine({
        credentialId: cfCred.id,
        agentId: otherAgent,
        proxyHost: "localhost",
        expectedProxyPort: topology.proxyPort,
      })
      await connectAgentMachine({ env: laptopEnv, setupLine: laptopMint.setupLine, expectedAgentId: laptopAgent, ctx })
      await connectAgentMachine({ env: otherEnv, setupLine: otherMint.setupLine, expectedAgentId: otherAgent, ctx })
      await b.signInGate()
      return b
    })

    // 1. Sign baseline Cloudflare policy v1: deny `read` with `resource: "*"`.
    await ctx.stage("sign baseline Cloudflare policy v1 with deny read (resource: *)", async () => {
      await rb.editAndSignJsonPolicy({
        gate: "cloudflare",
        gateDisplayName: "Cloudflare",
        expectedBaseVersion: null,
        transformDraft: (current) => {
          const parsed = Schema.decodeUnknownSync(CloudflarePolicyShape)(current)
          return {
            ...parsed,
            rules: [...parsed.rules, { action: "read", resource: "*", mode: "deny" }],
          }
        },
        expectedDiffContains: ["read", "allow → deny"],
        action: "sign",
        expectedSignerName: passkeyName,
      })
    })

    const accountReadAction: CloudflareCallAction = {
      action: "read",
      operationId: "accounts-account-details",
      account: accountId,
      zoneId: undefined,
      zone: undefined,
      resource: "",
      unknown: [],
      unresolved: [],
      lookups: [],
    }

    // 2. Independent evaluator check + UI review + live proxy enforcement for losing allow (resource omitted).
    await ctx.stage("verify losing allow (resource omitted) produces no change and proxy enforces 9403 deny", async () => {
      const losingPolicy: CloudflarePolicy = {
        rules: [
          ...cloudflareDefaultPolicy.rules,
          { action: "read", resource: "*", mode: "deny" },
          { action: "read", account: accountId, when: { agent: laptopAgent }, mode: "allow" },
        ],
        grantCaps: [],
      }
      const evalResult = evaluateCloudflare(losingPolicy, {
        agentId: laptopAgent,
        actions: [accountReadAction],
      })
      expectEqual(evalResult.mode, "deny", "independent evaluator decision for losing allow")

      // Review on the real Policy UI: must show "No change in effect" -> Close leaves v1.
      await rb.editAndSignJsonPolicy({
        gate: "cloudflare",
        gateDisplayName: "Cloudflare",
        expectedBaseVersion: 1,
        transformDraft: (current) => {
          const parsed = Schema.decodeUnknownSync(CloudflarePolicyShape)(current)
          return {
            ...parsed,
            rules: [...parsed.rules, { action: "read", account: accountId, when: { agent: laptopAgent }, mode: "allow" }],
          }
        },
        expectNoChange: true,
        action: "close",
      })

      // Live proxy check: GET /client/v4/accounts/<id> is refused 403 / 9403 with zero upstream calls.
      const mark = fakeCf.requests.length
      const res = await runScro(laptopEnv, [
        "run",
        "--",
        "sh",
        "-c",
        `curl -sS -w "\\n%{http_code}" "https://api.cloudflare.com/client/v4/accounts/${accountId}" -H "Authorization: Bearer $CLOUDFLARE_API_TOKEN"`,
      ])
      expectEqual(res.code, 0, "denied account read curl exit")
      const lines = res.stdout.trim().split("\n")
      expectEqual(lines.at(-1), "403", `denied account read HTTP status (${ctx.redact(res.stdout)})`)
      expectCondition(res.stdout.includes("9403"), "denied account read carries Cloudflare code 9403", "9403", ctx.redact(res.stdout))
      expectEqual(fakeCf.kinds("account.read", mark).length, 0, "zero account.read calls upstream under losing allow")
    })

    // 3. Add `resource: "*"` ONLY to that allow -> scoped deny -> allow -> sign v2 -> laptop allowed, sibling denied.
    await ctx.stage("add resource: * to allow -> verify scoped deny -> allow, laptop succeeds once, sibling stays denied", async () => {
      const winningPolicy: CloudflarePolicy = {
        rules: [
          ...cloudflareDefaultPolicy.rules,
          { action: "read", resource: "*", mode: "deny" },
          { action: "read", account: accountId, resource: "*", when: { agent: laptopAgent }, mode: "allow" },
        ],
        grantCaps: [],
      }
      const laptopEval = evaluateCloudflare(winningPolicy, {
        agentId: laptopAgent,
        actions: [accountReadAction],
      })
      const otherEval = evaluateCloudflare(winningPolicy, {
        agentId: otherAgent,
        actions: [accountReadAction],
      })
      expectEqual(laptopEval.mode, "allow", "evaluator allows laptop with resource: *")
      expectEqual(otherEval.mode, "deny", "evaluator keeps sibling agent denied")

      await rb.editAndSignJsonPolicy({
        gate: "cloudflare",
        gateDisplayName: "Cloudflare",
        expectedBaseVersion: 1,
        transformDraft: (current) => {
          const parsed = Schema.decodeUnknownSync(CloudflarePolicyShape)(current)
          return {
            ...parsed,
            rules: [...parsed.rules, { action: "read", account: accountId, resource: "*", when: { agent: laptopAgent }, mode: "allow" }],
          }
        },
        expectedDiffContains: ["read", laptopAgent, accountId, "deny → allow"],
        action: "sign",
        expectedSignerName: passkeyName,
      })

      // Laptop succeeds with 1 account.read upstream.
      const okMark = fakeCf.requests.length
      const laptopRes = await runScro(laptopEnv, [
        "run",
        "--",
        "sh",
        "-c",
        `curl -sS -w "\\n%{http_code}" "https://api.cloudflare.com/client/v4/accounts/${accountId}" -H "Authorization: Bearer $CLOUDFLARE_API_TOKEN"`,
      ])
      expectEqual(laptopRes.code, 0, "allowed laptop read curl exit")
      expectEqual(laptopRes.stdout.trim().split("\n").at(-1), "200", `allowed laptop read status (${ctx.redact(laptopRes.stdout)})`)
      const reads = fakeCf.kinds("account.read", okMark)
      expectEqual(reads.length, 1, "laptop account.read upstream count")
      expectEqual(reads[0]?.credential, "api-token", "account.read carried vaulted token")

      // Sibling agent stays denied with 0 upstream reads.
      const sibMark = fakeCf.requests.length
      const otherRes = await runScro(otherEnv, [
        "run",
        "--",
        "sh",
        "-c",
        `curl -sS -w "\\n%{http_code}" "https://api.cloudflare.com/client/v4/accounts/${accountId}" -H "Authorization: Bearer $CLOUDFLARE_API_TOKEN"`,
      ])
      expectEqual(otherRes.code, 0, "sibling denied read curl exit")
      expectEqual(otherRes.stdout.trim().split("\n").at(-1), "403", "sibling denied read HTTP status")
      expectCondition(otherRes.stdout.includes("9403"), "sibling denial carries code 9403", "9403", ctx.redact(otherRes.stdout))
      expectEqual(fakeCf.kinds("account.read", sibMark).length, 0, "zero account.read calls for sibling agent")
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
