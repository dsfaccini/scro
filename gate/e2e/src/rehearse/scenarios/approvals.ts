/**
 * Slice 2 rehearsal scenario (`approvals`):
 *
 * Drives real pinned Wrangler (`4.169.0`) D1 operations through scro with a
 * real Chromium virtual passkey to prove:
 * 1. Hold + canonical `scro approval wait <id>` started BEFORE deciding:
 *    pending approval has `waiting: true`, zero upstream queries while held,
 *    approve once through Gate + Vault -> waiter exits 0 and Wrangler finishes
 *    with exactly one `d1.query` upstream.
 * 2. Denial causes zero upstream mutations and refuses with code `9403`.
 * 3. Exact grant reuse, target change, exhausted uses, and expired grant:
 *    - Sign Cloudflare grant cap `{ action: "d1.query", cap: { minutes: 15, uses: 2 } }`.
 *    - Approve D1 query with exact grant (prompts=1, queries=1).
 *    - Follow-up compatible D1 query passes without a new prompt (prompts=1, queries=2).
 *    - Different target (`kv key put`) opens a new prompt (prompts=2, denied).
 *    - 3rd D1 query after 2 uses exhausted opens a new prompt (prompts=3); approve with
 *      exact grant again, then expire the grant row in disposable SQLite `grants` table
 *      and prove the next D1 query opens a new prompt (prompts=4, denied).
 * 4. Optional `--real-time` check: measures one real 50-second Cloudflare hold
 *    with a monotonic clock (`48s <= elapsed <= 65s`), asserts code `9428` with
 *    exact approval ID and `waiting: false`, proves post-timeout approval does
 *    not revive the timed-out call, then `scro approval wait <id>` + retry runs once.
 */
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs"
import { join } from "node:path"
import { DatabaseSync } from "node:sqlite"
import { Schema } from "effect"
import { cloudflareHost, cloudflareWorld } from "../../fake-cloudflare"
import { repoRoot } from "../../paths"
import { run, waitFor } from "../../processes"
import { startTopology, toolEnv } from "../../topology"
import { gateOrigin, RehearsalBrowser } from "../browser"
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
  if (!existsSync(logFile)) {
    throw new Error(`${label}: connections log missing (${logFile})`)
  }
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

export const approvalsScenario: RehearsalScenario = {
  name: "approvals",
  summary: "Real Wrangler D1 hold, canonical scro approval wait, deny, exact grant reuse/target/exhaust/expiry, and --real-time 50s timeout",
  run: async (ctx) => {
    const work = ctx.workDir
    const agentHome = join(work, "agent-home")
    const projectDir = join(agentHome, "project")
    mkdirSync(projectDir, { recursive: true, mode: 0o700 })
    mkdirSync(join(work, "tmp"), { mode: 0o700 })

    const suffix = ctx.rng.slug(4)
    const agentId = `rehearse-apr-${suffix}`
    const passkeyName = "Approvals Passkey"
    const connLog = join(work, "connections.log")

    const secrets: Array<string> = []
    const trackSecret = (secret: string) => {
      secrets.push(secret)
      ctx.registerSecret(secret)
    }

    await ctx.stage("ensure pinned Wrangler 4.169.0 is installed", ensureWranglerInstalled)

    const agentEnv = await ctx.stage("preflight isolated agent environment", async () =>
      createIsolatedAgentEnv({
        ctx,
        workspaceDir: work,
        agentHome,
        extraEnv: {
          NODE_OPTIONS: `--import ${connectionsPreloadPath}`,
          E2E_CONNECTIONS_LOG: connLog,
          WRANGLER_SEND_METRICS: "false",
          WRANGLER_HIDE_BANNER: "true",
          CLOUDFLARE_ACCOUNT_ID: cloudflareWorld.account.id,
        },
      }),
    )

    writeFileSync(
      join(projectDir, "wrangler.json"),
      JSON.stringify({
        name: `rehearse-d1-${suffix}`,
        compatibility_date: "2026-11-01",
        account_id: cloudflareWorld.account.id,
        d1_databases: [
          {
            binding: "DB",
            database_name: cloudflareWorld.database.name,
            database_id: cloudflareWorld.database.uuid,
          },
        ],
      }),
      { mode: 0o600 },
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
          ctx.recordFailureContext({ expected: "approvals scenario passes", actual: "browser failure", screenshot: shot })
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
      await connectAgentMachine({ env: agentEnv, setupLine: minted.setupLine, expectedAgentId: agentId, ctx })
      await b.signInGate()
      return b
    })

    // Configure d1.query grant cap to 2 uses so we can exercise exact grant reuse AND exhaustion cleanly.
    await ctx.stage("sign Cloudflare policy with 2-use grant cap on d1.query", async () => {
      await rb.editAndSignJsonPolicy({
        gate: "cloudflare",
        gateDisplayName: "Cloudflare",
        expectedBaseVersion: null,
        transformDraft: (current) => {
          const parsed = Schema.decodeUnknownSync(CloudflarePolicyShape)(current)
          return {
            ...parsed,
            grantCaps: [{ action: "d1.query", cap: { minutes: 15, uses: 2 } }],
          }
        },
        expectedDiffContains: ["d1.query"],
        action: "sign",
        expectedSignerName: passkeyName,
      })
    })

    const runWrangler = (args: ReadonlyArray<string>, signal?: AbortSignal) => {
      writeFileSync(connLog, "", { mode: 0o600 })
      return runScro(agentEnv, ["run", "--", wranglerBin, ...args], {
        cwd: projectDir,
        timeoutMs: 120_000,
        ...(signal === undefined ? {} : { signal }),
      })
    }

    const seenApprovals = new Set<string>()
    const nextApprovalId = async (pending: Promise<unknown>, label: string): Promise<string> => {
      const id = await Promise.race([
        waitFor(label, 25_000, async () => {
          const ids = await rb.listApprovalIds()
          return ids.find((x) => !seenApprovals.has(x))
        }),
        pending.then(() => {
          throw new Error(`${label}: command exited before approval opened`)
        }),
      ])
      seenApprovals.add(id)
      return id
    }

    // 1. Held D1 query + canonical `scro approval wait <id>` started BEFORE deciding + approve once.
    await ctx.stage("held Wrangler D1 query + canonical scro approval wait + approve once", async () => {
      const mark = fakeCf.requests.length
      const abort = new AbortController()
      const pending = runWrangler(["d1", "execute", cloudflareWorld.database.name, "--remote", "--command", "SELECT 1"], abort.signal)
      let done = false
      try {
        const approvalId = await nextApprovalId(pending, "held D1 query approval")
        const detail = await rb.readApproval(approvalId)
        expectEqual(detail.gate, "cloudflare", "D1 approval gate")
        expectEqual(detail.waiting, true, "D1 approval waiting while held")
        expectEqual(fakeCf.kinds("d1.query", mark).length, 0, "zero d1.query upstream while held")

        // Start canonical `scro approval wait <id>` BEFORE deciding.
        const waiter = runScro(agentEnv, ["run", "--", "scro", "approval", "wait", approvalId, "--timeout", "1m"])
        await rb.decideApproval({ approvalId, decision: "approve", mode: "once" })

        const [waitRes, cmdRes] = await Promise.all([waiter, pending])
        done = true
        expectEqual(waitRes.code, 0, `canonical scro approval wait exit (${ctx.redact(waitRes.stderr)})`)
        expectEqual(cmdRes.code, 0, `held Wrangler D1 query exit (${ctx.redact(cmdRes.stderr)})`)
        expectEqual(fakeCf.kinds("d1.query", mark).length, 1, "exactly one d1.query upstream after approval")
        assertLocalConnectionsOnly(connLog, "held D1 query")
      } finally {
        if (!done) abort.abort()
        await pending.catch(() => undefined)
      }
    })

    // 2. Denial causes zero upstream mutations.
    await ctx.stage("denied Wrangler D1 query causes zero mutations upstream", async () => {
      const mark = fakeCf.requests.length
      const abort = new AbortController()
      const pending = runWrangler(["d1", "execute", cloudflareWorld.database.name, "--remote", "--command", "SELECT 2"], abort.signal)
      let done = false
      try {
        const approvalId = await nextApprovalId(pending, "denied D1 query approval")
        await rb.decideApproval({ approvalId, decision: "deny" })
        const cmdRes = await pending
        done = true
        expectCondition(cmdRes.code !== 0, "denied Wrangler D1 query fails", "non-zero exit", `exit ${cmdRes.code}`)
        expectCondition((cmdRes.stdout + cmdRes.stderr).includes("9403"), "denied Wrangler prints 9403", "9403", ctx.redact(cmdRes.stdout + cmdRes.stderr))
        expectEqual(fakeCf.kinds("d1.query", mark).length, 0, "zero d1.query calls after denial")
      } finally {
        if (!done) abort.abort()
        await pending.catch(() => undefined)
      }
    })

    // 3. Exact grant reuse, target change, exhausted uses, and expired grant.
    await ctx.stage("exact grant reuse, target change, exhausted uses, and expired grant", async () => {
      let promptCount = 0
      const baseMark = fakeCf.requests.length

      // 3a. First query approved with exact grant (cap = 2 uses).
      const abort1 = new AbortController()
      const p1 = runWrangler(["d1", "execute", cloudflareWorld.database.name, "--remote", "--command", "SELECT 10"], abort1.signal)
      let done1 = false
      try {
        const id1 = await nextApprovalId(p1, "grant-opening D1 query")
        promptCount++
        await rb.decideApproval({ approvalId: id1, decision: "approve", mode: "grant" })
        const r1 = await p1
        done1 = true
        expectEqual(r1.code, 0, `grant-opening D1 query exit (${ctx.redact(r1.stderr)})`)
      } finally {
        if (!done1) abort1.abort()
        await p1.catch(() => undefined)
      }
      expectEqual(promptCount, 1, "prompts after grant creation")
      expectEqual(fakeCf.kinds("d1.query", baseMark).length, 1, "protected calls after grant creation")

      // 3b. Compatible follow-up runs WITHOUT another tap (uses remaining: 2 -> 1 -> 0).
      const r2 = await runWrangler(["d1", "execute", cloudflareWorld.database.name, "--remote", "--command", "SELECT 11"])
      expectEqual(r2.code, 0, `grant-reused D1 query #1 exit (${ctx.redact(r2.stderr)})`)
      const r3 = await runWrangler(["d1", "execute", cloudflareWorld.database.name, "--remote", "--command", "SELECT 12"])
      expectEqual(r3.code, 0, `grant-reused D1 query #2 exit (${ctx.redact(r3.stderr)})`)
      expectEqual(promptCount, 1, "zero extra prompts during 2 grant uses")
      expectEqual(fakeCf.kinds("d1.query", baseMark).length, 3, "3 protected d1.query calls total (1 approval + 2 grant uses)")

      // 3c. Exhausted uses: next compatible D1 query MUST open a new approval prompt.
      const abortEx = new AbortController()
      const pEx = runWrangler(["d1", "execute", cloudflareWorld.database.name, "--remote", "--command", "SELECT 13"], abortEx.signal)
      let doneEx = false
      let secondGrantApprovalId = ""
      try {
        secondGrantApprovalId = await nextApprovalId(pEx, "post-exhaustion D1 query")
        promptCount++
        // Approve with another exact grant so we can test target change & expiry.
        await rb.decideApproval({ approvalId: secondGrantApprovalId, decision: "approve", mode: "grant" })
        const rEx = await pEx
        doneEx = true
        expectEqual(rEx.code, 0, "post-exhaustion approved D1 query exit")
      } finally {
        if (!doneEx) abortEx.abort()
        await pEx.catch(() => undefined)
      }
      expectEqual(promptCount, 2, "exhausted grant required new prompt")
      expectEqual(fakeCf.kinds("d1.query", baseMark).length, 4, "4 protected d1.query calls")

      // 3d. Different target (KV write) MUST NOT ride the D1 grant -> opens a new prompt (deny it).
      const kvMark = fakeCf.requests.length
      const abortKv = new AbortController()
      const pKv = runWrangler(
        ["kv", "key", "put", "--remote", "--namespace-id", cloudflareWorld.kvNamespace, "rehearse-k", "rehearse-v"],
        abortKv.signal,
      )
      let doneKv = false
      try {
        const kvId = await nextApprovalId(pKv, "different-target KV write")
        promptCount++
        await rb.decideApproval({ approvalId: kvId, decision: "deny" })
        const rKv = await pKv
        doneKv = true
        expectCondition(rKv.code !== 0, "denied different-target KV write fails", "non-zero exit", `exit ${rKv.code}`)
        expectEqual(fakeCf.kinds("kv.put", kvMark).length, 0, "zero kv.put upstream")
      } finally {
        if (!doneKv) abortKv.abort()
        await pKv.catch(() => undefined)
      }

      // 3e. Expire the active D1 grant in disposable SQLite -> next compatible D1 query MUST open a new prompt.
      const db = new DatabaseSync(join(work, "scro.db"))
      try {
        const expired = db
          .prepare("UPDATE grants SET expires_at = 0 WHERE approval_id = ?")
          .run(secondGrantApprovalId)
        expectEqual(Number(expired.changes), 1, "expired grant mutated row count")
      } finally {
        db.close()
      }
      const abortExp = new AbortController()
      const pExp = runWrangler(["d1", "execute", cloudflareWorld.database.name, "--remote", "--command", "SELECT 14"], abortExp.signal)
      let doneExp = false
      try {
        const expId = await nextApprovalId(pExp, "post-expiry D1 query")
        promptCount++
        await rb.decideApproval({ approvalId: expId, decision: "deny" })
        const rExp = await pExp
        doneExp = true
        expectCondition(rExp.code !== 0, "denied post-expiry D1 query fails", "non-zero exit", `exit ${rExp.code}`)
      } finally {
        if (!doneExp) abortExp.abort()
        await pExp.catch(() => undefined)
      }
      expectEqual(promptCount, 4, "total distinct prompts across reuse/exhaust/target/expiry")
      expectEqual(fakeCf.kinds("d1.query", baseMark).length, 4, "expired grant allowed zero extra queries")
    })

    // 4. Optional `--real-time` 50-second hold measurement.
    if (ctx.options.realTime) {
      await ctx.stage("measure real 50s Cloudflare hold timeout (--real-time), refusal 9428, no revival, wait + retry once", async () => {
        const mark = fakeCf.requests.length
        const t0 = performance.now()
        const timedOut = await runWrangler(["d1", "execute", cloudflareWorld.database.name, "--remote", "--command", "SELECT 50"])
        const elapsedMs = Math.round(performance.now() - t0)
        expectCondition(timedOut.code !== 0, "timed-out D1 query exits non-zero", "non-zero exit", `exit ${timedOut.code}`)
        expectCondition(elapsedMs >= 48_000 && elapsedMs <= 65_000, "real-time 50s hold elapsed", "48000..65000 ms", `${elapsedMs} ms`)
        const combined = timedOut.stdout + timedOut.stderr
        expectCondition(combined.includes("9428"), "timeout refusal carries code 9428", "9428", ctx.redact(combined))
        const matchId = /\b(apr_[A-Za-z0-9_-]+)\b/.exec(combined)?.[1]
        expectCondition(matchId !== undefined, "timeout refusal names approval ID", "apr_...", ctx.redact(combined))
        const approvalId = matchId ?? ""
        seenApprovals.add(approvalId)

        const detail = await rb.readApproval(approvalId)
        expectEqual(detail.waiting, false, "timed-out approval waiting=false")
        expectEqual(fakeCf.kinds("d1.query", mark).length, 0, "zero d1.query on timeout")

        // Approve AFTER timeout -> must NOT revive the timed-out call.
        await rb.decideApproval({ approvalId, decision: "approve", mode: "once" })
        await new Promise((resolve) => setTimeout(resolve, 400))
        expectEqual(fakeCf.kinds("d1.query", mark).length, 0, "approving after timeout does not revive original call")

        // Canonical `scro approval wait` exits 0 and retrying once executes the query once.
        const waitRes = await runScro(agentEnv, ["run", "--", "scro", "approval", "wait", approvalId, "--timeout", "1m"])
        expectEqual(waitRes.code, 0, "post-timeout scro approval wait exit")
        const retryRes = await runWrangler(["d1", "execute", cloudflareWorld.database.name, "--remote", "--command", "SELECT 50"])
        expectEqual(retryRes.code, 0, `post-timeout retry exit (${ctx.redact(retryRes.stderr)})`)
        expectEqual(fakeCf.kinds("d1.query", mark).length, 1, "retry executes exactly one d1.query")
        return { elapsedMs }
      }, (r) => r)
    }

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
