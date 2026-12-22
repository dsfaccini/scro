/**
 * Slice 1 rehearsal scenario (`fly-first-sign`):
 *
 * Exercises the full Fly.io first-signing, cache-regression, readback, and
 * sibling-enforcement chain with zero real keys and zero human taps:
 * 1. Fresh unsigned Fly gate (`version: null`) + `FakeFly` with two seeded apps.
 * 2. Real Chromium CDP virtual passkey setup, unlock, Fly credential add,
 *    machine token mint, `scro setup env --connect`, and Gate sign-in.
 * 3. Append an `allow` for `machine.write` scoped to `scro-e2e-app` on the
 *    real `/policy?gate=fly` page; verify ask -> allow diff for that app and
 *    no change for `scro-e2e-sibling`.
 * 4. Inspect Vault `policy.begin` (Fly gate, `base: null`, full draft), sign
 *    with virtual passkey, verify `Cache-Control: no-store` on both Gate and
 *    Vault JSON responses, return to Gate, perform an ORDINARY unrouted
 *    browser reload, and prove fresh origin read returning `version: 1`, exact
 *    canonical policy, and signer name (failing on `version: null`).
 * 5. Send `POST /v1/apps/scro-e2e-app/machines` via `scro run` and assert
 *    exactly one `machines.create` with expected image and vaulted Fly token.
 * 6. Send `POST /v1/apps/scro-e2e-sibling/machines` via `scro run`, verify it
 *    holds and asks, deny it, assert zero sibling creates upstream, and allow
 *    separate app lookup (`GET /v1/apps/scro-e2e-sibling`).
 */
import { mkdirSync, readFileSync } from "node:fs"
import { join } from "node:path"
import { Schema } from "effect"
import { flyHosts } from "../../fake-fly"
import { waitFor } from "../../processes"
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

const FlyPolicyShape = Schema.Struct({
  rules: Schema.Array(Schema.Record(Schema.String, Schema.Unknown)),
  grantCaps: Schema.Array(Schema.Unknown),
})

export const flyFirstSignScenario: RehearsalScenario = {
  name: "fly-first-sign",
  summary: "Unsigned Fly first sign, unrouted Cache-Control: no-store reload check, exact readback, Machine create enforcement and sibling control",
  run: async (ctx) => {
    const work = ctx.workDir
    const agentHome = join(work, "agent-home")
    mkdirSync(agentHome, { mode: 0o700 })
    mkdirSync(join(work, "tmp"), { mode: 0o700 })

    const suffix = ctx.rng.slug(4)
    const primaryApp = `scro-e2e-app-${suffix}`
    const siblingApp = `scro-e2e-sibling-${suffix}`
    const agentId = `rehearse-fly-${suffix}`
    const passkeyName = "Rehearsal Fly Passkey"
    const testImage = `registry.fly.io/${primaryApp}:v1-${suffix}`

    const recordedSecrets: Array<string> = []
    const trackSecret = (secret: string) => {
      recordedSecrets.push(secret)
      ctx.registerSecret(secret)
    }

    const agentEnv = await ctx.stage("preflight isolated agent environment", async () =>
      createIsolatedAgentEnv({ ctx, workspaceDir: work, agentHome }),
    )

    const topology = await ctx.stage("start strict local topology with FakeFly", async () => {
      const started = await startTopology({
        builtBin: ctx.builtBin,
        dir: work,
        gateOrigin,
        strictUpstreams: true,
        pushRelayUrl: "off",
        github: false,
        fly: true,
      })
      ctx.registerCleanup(() => started.stop(true))
      ctx.registerLogSource("gate.log", () => readFileSync(join(work, "gate.log"), "utf8"))
      ctx.registerLogSource("proxy.log", () => readFileSync(join(work, "proxy.log"), "utf8"))
      return started
    })

    const fakeFly = topology.fakes.fly
    if (fakeFly === undefined) throw new Error("FakeFly did not start")
    trackSecret(fakeFly.token)
    fakeFly.seedApp(primaryApp)
    fakeFly.seedApp(siblingApp)

    const rb = await ctx.stage("launch unrouted Chromium with CDP virtual authenticator", async () => {
      const b = await RehearsalBrowser.launch({
        workDir: work,
        mode: { kind: "local-bridge", gatePort: topology.gatePort, vaultPort: topology.adminPort },
        registerSecret: trackSecret,
      })
      ctx.registerCleanup(() => b.close())
      ctx.registerFailureHook(async () => {
        const shot = await b.captureFailureScreenshot((text) => recordedSecrets.some((s) => text.includes(s)))
        if (shot !== undefined) {
          ctx.recordFailureContext({ expected: "scenario to complete", actual: "browser failure", screenshot: shot })
        }
      })
      return b
    })

    const setupCode = readSetupCode(join(work, "proxy.log"))
    trackSecret(setupCode)

    await ctx.stage("enroll virtual passkey and unlock vault", async () => {
      await rb.setupVaultAndUnlock(setupCode, passkeyName)
    })

    const storedCred = await ctx.stage("add synthetic Fly credential in Vault UI", async () =>
      rb.addCredential({
        presetChoice: "fly",
        label: `fly-${suffix}`,
        secret: fakeFly.token,
        expectedGate: "fly",
      }),
    )

    const minted = await ctx.stage("mint scoped machine token in Vault UI", async () =>
      rb.mintMachine({
        credentialId: storedCred.id,
        agentId,
        proxyHost: "127.0.0.1",
        expectedProxyPort: topology.proxyPort,
      }),
    )

    await ctx.stage("connect CLI via scro setup env --connect", async () => {
      await connectAgentMachine({ env: agentEnv, setupLine: minted.setupLine, expectedAgentId: agentId, ctx })
    })

    await ctx.stage("sign in to Gate through Vault relay", async () => {
      await rb.signInGate()
    })

    await ctx.stage(
      "unsigned Fly first sign, Cache-Control: no-store and unrouted reload readback",
      async () => {
        const { reloadedPolicy } = await rb.editAndSignJsonPolicy({
          gate: "fly",
          gateDisplayName: "Fly.io",
          expectedBaseVersion: null,
          transformDraft: (current) => {
            const parsed = Schema.decodeUnknownSync(FlyPolicyShape)(current)
            return {
              ...parsed,
              rules: [
                ...parsed.rules,
                { action: "machine.write", app: primaryApp, mode: "allow" },
              ],
            }
          },
          expectedDiffContains: ["machine.write", primaryApp, "ask → allow"],
          forbiddenDiffContains: [siblingApp],
          action: "sign",
          expectedSignerName: passkeyName,
        })
        expectEqual(reloadedPolicy?.version ?? null, 1, "reloaded Fly policy version (must not be null)")
        return { version: reloadedPolicy?.version, signer: reloadedPolicy?.signedByName }
      },
      (res) => res,
    )

    // Prove enforcement on allowed primary app.
    const outputs: Array<{ readonly label: string; readonly content: string }> = []
    await ctx.stage("enforce allowed Machine create on primary app", async () => {
      const mark = fakeFly.requests.length
      const payload = JSON.stringify({
        name: `m-primary-${suffix}`,
        region: "iad",
        config: { image: testImage },
      })
      const res = await runScro(agentEnv, [
        "run",
        "--",
        "sh",
        "-c",
        `curl -sS -w "\\n%{http_code}" -X POST "https://api.machines.dev/v1/apps/${primaryApp}/machines" -H "Authorization: Bearer $FLY_API_TOKEN" -H "Content-Type: application/json" -d '${payload}'`,
      ])
      outputs.push({ label: "primary-create-stdout", content: res.stdout }, { label: "primary-create-stderr", content: res.stderr })
      expectEqual(res.code, 0, `primary Machine create curl exit (${ctx.redact(res.stderr)})`)
      const lines = res.stdout.trim().split("\n")
      expectEqual(lines.at(-1), "200", `primary Machine create HTTP status (${ctx.redact(res.stdout)})`)

      const creates = fakeFly.kinds("machines.create", mark)
      expectEqual(creates.length, 1, "primary app machines.create upstream count")
      expectEqual(creates[0]?.credential, "flyv1", "primary create carried vaulted Fly token")
      const createdMachine = [...fakeFly.machines.values()].find((m) => m.app === primaryApp)
      expectCondition(createdMachine !== undefined, "created machine in FakeFly", primaryApp, "not found")
      expectEqual(createdMachine?.config["image"], testImage, "created machine image matches request")
    })

    // Prove sibling app holds, asks, is denied with zero upstream creates, while lookup is allowed.
    await ctx.stage("enforce sibling app ask, deny with zero creates, and allow app lookup", async () => {
      const mark = fakeFly.requests.length
      const priorIds = new Set(await rb.listApprovalIds())
      const payload = JSON.stringify({
        name: `m-sibling-${suffix}`,
        region: "iad",
        config: { image: testImage },
      })
      const abort = new AbortController()
      const pendingCall = runScro(
        agentEnv,
        [
          "run",
          "--",
          "sh",
          "-c",
          `curl -sS -w "\\n%{http_code}" -X POST "https://api.machines.dev/v1/apps/${siblingApp}/machines" -H "Authorization: Bearer $FLY_API_TOKEN" -H "Content-Type: application/json" -d '${payload}'`,
        ],
        { signal: abort.signal },
      )

      let siblingResult: Awaited<typeof pendingCall> | undefined
      try {
        const approvalId = await Promise.race([
          waitFor("sibling pending approval", 20_000, async () => {
            const ids = await rb.listApprovalIds()
            return ids.find((id) => !priorIds.has(id))
          }),
          pendingCall.then((r) => {
            throw new Error(`sibling create returned early (code=${r.code}): ${ctx.redact(r.stdout + r.stderr)}`)
          }),
        ])

        const detail = await rb.readApproval(approvalId)
        expectEqual(detail.gate, "fly", "sibling approval gate")
        expectEqual(detail.waiting, true, "sibling approval waiting")
        expectEqual(fakeFly.kinds("machines.create", mark).length, 0, "zero sibling creates while held")

        await rb.decideApproval({ approvalId, decision: "deny" })
        siblingResult = await pendingCall
        outputs.push(
          { label: "sibling-create-stdout", content: siblingResult.stdout },
          { label: "sibling-create-stderr", content: siblingResult.stderr },
        )
        const status = siblingResult.stdout.trim().split("\n").at(-1)
        expectEqual(status, "403", `denied sibling Machine create HTTP status (${ctx.redact(siblingResult.stdout)})`)
        expectEqual(fakeFly.kinds("machines.create", mark).length, 0, "zero sibling creates after denial")
      } finally {
        if (siblingResult === undefined) abort.abort()
        await pendingCall.catch(() => undefined)
      }

      // Separate app lookup (`GET /v1/apps/<sibling>`) stays allowed.
      const lookupMark = fakeFly.requests.length
      const lookup = await runScro(agentEnv, [
        "run",
        "--",
        "sh",
        "-c",
        `curl -sS -w "\\n%{http_code}" "https://api.machines.dev/v1/apps/${siblingApp}" -H "Authorization: Bearer $FLY_API_TOKEN"`,
      ])
      outputs.push({ label: "sibling-lookup-stdout", content: lookup.stdout })
      expectEqual(lookup.code, 0, "sibling app lookup curl exit")
      expectEqual(lookup.stdout.trim().split("\n").at(-1), "200", "sibling app lookup HTTP status")
      expectCondition(fakeFly.kinds("machines.app-get", lookupMark).length >= 1, "sibling app lookup reached FakeFly", ">= 1", "0")
    })

    await ctx.stage("verify egress isolation and zero secret leaks", async () => {
      rb.assertNoBrowserErrors()
      assertProxyTunnelHosts(join(work, "proxy.log"), new Set(flyHosts))
      assertNoRawSecretLeaks([fakeFly.token], [
        ...outputs,
        { label: "gate.log", content: readFileSync(join(work, "gate.log"), "utf8") },
        { label: "proxy.log", content: readFileSync(join(work, "proxy.log"), "utf8") },
      ])
    })
  },
}
