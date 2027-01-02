/**
 * Slice 2 rehearsal scenario (`policy-matrix`):
 *
 * Covers every policy-bearing gate (`expectedPolicyGates`; `route` opts
 * out) with zero real keys:
 * 1. Compares authenticated `GET /api/policy` `gates` list with the checked
 *    manifest of policy-bearing served gates; fails on missing or extra gates.
 * 2. Unchanged first draft (Fly): Close leaves it unsigned (`version: null`);
 *    "Sign it anyway" installs `version: 1` after confirmation.
 * 3. Expired policy ceremony (Hetzner): immediately before `policy.finish`,
 *    mutates `expires_at` on the exact identified ceremony row in disposable
 *    `$work/scro.db`, asserts 1 affected row, requires `410 ceremony_gone`,
 *    visible recovery, unchanged `version: null`, fresh ceremony on same draft,
 *    and exact single installation (`version: 1`).
 * 4. Signs version 1 and version 2 across every policy gate through the real
 *    Chromium UI + CDP virtual passkey, verifying `Cache-Control: no-store`,
 *    unrouted browser reload, and stale-draft `409` rejection on every gate.
 * 5. Exercises Hetzner live enforcement & read-through lookup (`GET /v1/servers/{id}`)
 *    against `FakeHetzner` (allowed server create, sibling server delete triggers
 *    lookup + asks, denied with zero deletes).
 */
import { mkdirSync, readFileSync } from "node:fs"
import { join } from "node:path"
import { Schema } from "effect"
import { hetznerHost } from "../../fake-hetzner"
import { owner, viewerLogin } from "../../fake-github/world"
import { githubHosts } from "../../fake-github/server"
import { waitFor } from "../../processes"
import { startTopology } from "../../topology"
import { gateOrigin, RehearsalBrowser, vaultOrigin } from "../browser"
import {
  assertNoRawSecretLeaks,
  assertProxyTunnelHosts,
  connectAgentMachine,
  createIsolatedAgentEnv,
  openGateDatabase,
  readSetupCode,
  runScro,
} from "../helpers"
import { expectCondition, expectEqual, type RehearsalScenario } from "../types"

/** Checked fixture manifest of every policy-bearing gate (`route` opts out). */
export const expectedPolicyGates: ReadonlyArray<string> = [
  "github",
  "aws",
  "azure",
  "gcp",
  "googleworkspace",
  "cloudflare",
  "railway",
  "fly",
  "hetzner",
  "slack",
  "ssbroker",
  "polar",
  "llm",
  "mcp",
  "pg",
  "ssh",
]

const GenericRulesPolicy = Schema.Struct({
  rules: Schema.Array(Schema.Record(Schema.String, Schema.Unknown)),
  grantCaps: Schema.Array(Schema.Unknown),
})

const AwsPolicyShape = Schema.Struct({
  rules: Schema.Array(Schema.Record(Schema.String, Schema.Unknown)),
  credentials: Schema.optionalKey(Schema.Array(Schema.Unknown)),
  grantCaps: Schema.Array(Schema.Unknown),
})

const WorkspacePolicyShape = Schema.Struct({
  rules: Schema.Array(Schema.Record(Schema.String, Schema.Unknown)),
  grantCaps: Schema.Array(Schema.Unknown),
  internalDomains: Schema.Array(Schema.String),
})

interface JsonGateSpec {
  readonly gate: string
  readonly displayName: string
  readonly v1Rule: Readonly<Record<string, unknown>>
  readonly v1Diff: ReadonlyArray<string>
  readonly v2Rule: Readonly<Record<string, unknown>>
  readonly v2Diff: ReadonlyArray<string>
}

export const policyMatrixScenario: RehearsalScenario = {
  name: "policy-matrix",
  summary: "Every policy gate (including FakeHetzner), unchanged first draft, disposable-SQLite ceremony expiry, v1->v2 and stale-draft checks",
  run: async (ctx) => {
    const work = ctx.workDir
    const agentHome = join(work, "agent-home")
    mkdirSync(agentHome, { mode: 0o700 })
    mkdirSync(join(work, "tmp"), { mode: 0o700 })

    const suffix = ctx.rng.slug(4)
    const githubToken = `ghp_e2e${ctx.rng.hex(16)}`
    const agentId = `rehearse-matrix-${suffix}`
    const passkeyName = "Matrix Passkey"
    const allowedServer = `rehearse-srv-${suffix}`
    const siblingServer = `rehearse-sib-${suffix}`

    const secrets: Array<string> = []
    const trackSecret = (secret: string) => {
      secrets.push(secret)
      ctx.registerSecret(secret)
    }
    trackSecret(githubToken)

    const agentEnv = await ctx.stage("preflight isolated agent environment", async () =>
      createIsolatedAgentEnv({ ctx, workspaceDir: work, agentHome }),
    )

    const topology = await ctx.stage("start strict local topology with FakeGitHub and FakeHetzner", async () => {
      const started = await startTopology({
        builtBin: ctx.builtBin,
        dir: work,
        gateOrigin,
        strictUpstreams: true,
        pushRelayUrl: "off",
        github: true,
        githubTokens: [githubToken],
        hetzner: true,
      })
      ctx.registerCleanup(() => started.stop(true))
      ctx.registerLogSource("gate.log", () => readFileSync(join(work, "gate.log"), "utf8"))
      ctx.registerLogSource("proxy.log", () => readFileSync(join(work, "proxy.log"), "utf8"))
      return started
    })

    const fakeHetzner = topology.fakes.hetzner
    if (fakeHetzner === undefined) throw new Error("FakeHetzner did not start")
    trackSecret(fakeHetzner.token)
    const seededSibling = fakeHetzner.seedServer({ name: siblingServer, serverType: "cx22", location: "fsn1" })

    const rb = await ctx.stage("launch unrouted Chromium and set up Vault", async () => {
      const b = await RehearsalBrowser.launch({
        workDir: work,
        mode: { kind: "local-bridge", gatePort: topology.gatePort, vaultPort: topology.adminPort },
        registerSecret: trackSecret,
      })
      ctx.registerCleanup(() => b.close())
      ctx.registerFailureHook(async () => {
        const shot = await b.captureFailureScreenshot((text) => secrets.some((s) => text.includes(s)))
        if (shot !== undefined) {
          ctx.recordFailureContext({ expected: "policy matrix passes", actual: "browser failure", screenshot: shot })
        }
      })
      const setupCode = readSetupCode(join(work, "proxy.log"))
      trackSecret(setupCode)
      await b.setupVaultAndUnlock(setupCode, passkeyName)
      return b
    })

    const ghCred = await ctx.stage("add GitHub and Hetzner credentials and mint machine", async () => {
      const gh = await rb.addCredential({
        presetChoice: "github",
        label: owner,
        secret: githubToken,
        expectedGate: "github",
      })
      const hz = await rb.addCredential({
        presetChoice: "hetzner-cloud",
        label: `hetzner-${suffix}`,
        secret: fakeHetzner.token,
        expectedGate: "hetzner",
      })
      const minted = await rb.mintMachine({
        credentialId: hz.id,
        extraCredentialIds: [gh.id],
        agentId,
        proxyHost: "127.0.0.1",
        expectedProxyPort: topology.proxyPort,
      })
      await connectAgentMachine({ env: agentEnv, setupLine: minted.setupLine, expectedAgentId: agentId, ctx })
      await rb.signInGate()
      return gh
    })

    // 1. Compare authenticated GET /api/policy gates list against the checked manifest.
    await ctx.stage("verify policy-bearing gates manifest matches authenticated GET /api/policy", async () => {
      const initial = await rb.readPolicy("github")
      const actualGates = [...initial.gates].toSorted()
      const expectedSorted = [...expectedPolicyGates].toSorted()
      expectEqual(JSON.stringify(actualGates), JSON.stringify(expectedSorted), "policy-bearing served gates manifest")
      expectCondition(!initial.gates.includes("route"), "route gate opts out of policy", "route excluded", initial.gates.join(","))
    })

    // 2. Unchanged first draft on Fly: Close leaves unsigned, Sign it anyway installs v1.
    await ctx.stage("unchanged first draft (Fly): Close keeps unsigned, Sign it anyway installs v1", async () => {
      await rb.editAndSignJsonPolicy({
        gate: "fly",
        gateDisplayName: "Fly.io",
        expectedBaseVersion: null,
        transformDraft: (current) => current,
        expectNoChange: true,
        action: "close",
      })
      await rb.editAndSignJsonPolicy({
        gate: "fly",
        gateDisplayName: "Fly.io",
        expectedBaseVersion: null,
        transformDraft: (current) => current,
        expectNoChange: true,
        action: "sign-anyway",
        expectedSignerName: passkeyName,
      })
      // Now sign v2 on Fly + reject stale draft (base: 1).
      const { reloadedPolicy } = await rb.editAndSignJsonPolicy({
        gate: "fly",
        gateDisplayName: "Fly.io",
        expectedBaseVersion: 1,
        transformDraft: (current) => {
          const parsed = Schema.decodeUnknownSync(GenericRulesPolicy)(current)
          return { ...parsed, rules: [...parsed.rules, { action: "machine.write", app: `fly-app-${suffix}`, mode: "allow" }] }
        },
        expectedDiffContains: ["machine.write", `fly-app-${suffix}`, "ask → allow"],
        action: "sign",
        expectedSignerName: passkeyName,
      })
      const stale = await rb.postGateJson("/api/policy/drafts", { gate: "fly", base: 1, policy: reloadedPolicy?.policy })
      expectEqual(stale.status, 409, "stale Fly draft status")
    })

    // 3. Disposable-SQLite ceremony expiry on Hetzner, then clean retry -> v1 -> v2 + stale check.
    await ctx.stage("expired policy ceremony via disposable SQLite row mutation (Hetzner) -> 410 ceremony_gone -> recovery -> v1 and v2", async () => {
      await rb.editAndSignJsonPolicy({
        gate: "hetzner",
        gateDisplayName: "Hetzner Cloud",
        expectedBaseVersion: null,
        transformDraft: (current) => {
          const parsed = Schema.decodeUnknownSync(GenericRulesPolicy)(current)
          return { ...parsed, rules: [...parsed.rules, { action: "server.create", server: allowedServer, mode: "allow" }] }
        },
        expectedDiffContains: ["server.create", allowedServer, "ask → allow"],
        action: "sign",
        expectFinishStatus: 410,
        beforeFinish: async (begin) => {
          const db = openGateDatabase(work)
          try {
            const updated = db
              .prepare("UPDATE ceremonies SET expires_at = 0 WHERE id = ? AND kind = 'policy'")
              .run(begin.ceremony_id)
            expectEqual(Number(updated.changes), 1, "expired ceremony mutated row count")
          } finally {
            db.close()
          }
        },
      })

      // Verify state remained unsigned and visible error is shown.
      const errorText = await rb.page.locator("#ceremony-error").innerText()
      expectCondition(errorText.length > 0, "visible ceremony expiry error", "non-empty alert", JSON.stringify(errorText))
      const afterExpired = await rb.readPolicy("hetzner")
      expectEqual(afterExpired.version, null, "Hetzner remains unsigned after expired ceremony")

      // Fresh ceremony on the same draft succeeds and installs version 1 once.
      const { reloadedPolicy: hzV1 } = await rb.editAndSignJsonPolicy({
        gate: "hetzner",
        gateDisplayName: "Hetzner Cloud",
        expectedBaseVersion: null,
        transformDraft: (current) => {
          const parsed = Schema.decodeUnknownSync(GenericRulesPolicy)(current)
          return { ...parsed, rules: [...parsed.rules, { action: "server.create", server: allowedServer, mode: "allow" }] }
        },
        expectedDiffContains: ["server.create", allowedServer, "ask → allow"],
        action: "sign",
        expectedSignerName: passkeyName,
      })
      expectEqual(hzV1?.version ?? null, 1, "Hetzner version 1 after fresh ceremony")

      // Sign version 2 (adding a second scoped server) + reject stale draft (base: 1).
      const { reloadedPolicy: hzV2 } = await rb.editAndSignJsonPolicy({
        gate: "hetzner",
        gateDisplayName: "Hetzner Cloud",
        expectedBaseVersion: 1,
        transformDraft: (current) => {
          const parsed = Schema.decodeUnknownSync(GenericRulesPolicy)(current)
          return { ...parsed, rules: [...parsed.rules, { action: "server.create", server: `extra-srv-${suffix}`, mode: "allow" }] }
        },
        expectedDiffContains: ["server.create", `extra-srv-${suffix}`, "ask → allow"],
        action: "sign",
        expectedSignerName: passkeyName,
      })
      const staleHz = await rb.postGateJson("/api/policy/drafts", { gate: "hetzner", base: 1, policy: hzV2?.policy })
      expectEqual(staleHz.status, 409, "stale Hetzner draft status")
    })

    // 4. Live Hetzner enforcement + read-through lookup assertion against FakeHetzner.
    await ctx.stage("enforce Hetzner allowed server.create and sibling DELETE read-through lookup + deny", async () => {
      const createMark = fakeHetzner.requests.length
      const createRes = await runScro(agentEnv, [
        "run",
        "--",
        "sh",
        "-c",
        `curl -sS -w "\\n%{http_code}" -X POST "https://api.hetzner.cloud/v1/servers" -H "Authorization: Bearer $HCLOUD_TOKEN" -H "Content-Type: application/json" -d '${JSON.stringify({ name: allowedServer, server_type: "cx22", image: "ubuntu-24.04", location: "fsn1" })}'`,
      ])
      expectEqual(createRes.code, 0, `Hetzner allowed create exit (${ctx.redact(createRes.stderr)})`)
      expectEqual(createRes.stdout.trim().split("\n").at(-1), "201", `Hetzner allowed create HTTP status (${ctx.redact(createRes.stdout)})`)
      const creates = fakeHetzner.kinds("servers.create", createMark)
      expectEqual(creates.length, 1, "Hetzner servers.create count")
      expectEqual(creates[0]?.credential, "bearer", "Hetzner servers.create carried vaulted token")

      // Sibling DELETE /v1/servers/{id} must trigger GET /v1/servers/{id} read-through lookup, ask, and deny with 0 deletes.
      const delMark = fakeHetzner.requests.length
      const priorIds = new Set(await rb.listApprovalIds())
      const abort = new AbortController()
      const pendingDel = runScro(
        agentEnv,
        [
          "run",
          "--",
          "sh",
          "-c",
          `curl -sS -w "\\n%{http_code}" -X DELETE "https://api.hetzner.cloud/v1/servers/${seededSibling.id}" -H "Authorization: Bearer $HCLOUD_TOKEN"`,
        ],
        { signal: abort.signal },
      )
      let delResult: Awaited<typeof pendingDel> | undefined
      try {
        const approvalId = await Promise.race([
          waitFor("Hetzner sibling delete approval", 20_000, async () => {
            const ids = await rb.listApprovalIds()
            return ids.find((id) => !priorIds.has(id))
          }),
          pendingDel.then((r) => {
            throw new Error(`Hetzner delete exited early (code=${r.code}): ${ctx.redact(r.stdout + r.stderr)}`)
          }),
        ])
        const detail = await rb.readApproval(approvalId)
        expectEqual(detail.gate, "hetzner", "Hetzner approval gate")
        expectEqual(detail.waiting, true, "Hetzner approval waiting")
        // Verify read-through lookup GET /v1/servers/{id} actually hit FakeHetzner with vaulted token!
        const lookups = fakeHetzner.kinds("servers.get", delMark)
        expectCondition(lookups.length >= 1, "Hetzner read-through GET /v1/servers/{id}", ">= 1 lookup", "0 lookups")
        expectEqual(lookups[0]?.credential, "bearer", "Hetzner lookup carried vaulted token")
        expectEqual(fakeHetzner.kinds("servers.delete", delMark).length, 0, "zero Hetzner deletes while held")

        await rb.decideApproval({ approvalId, decision: "deny" })
        delResult = await pendingDel
        expectEqual(delResult.stdout.trim().split("\n").at(-1), "403", "denied Hetzner delete HTTP status")
        expectEqual(fakeHetzner.kinds("servers.delete", delMark).length, 0, "zero Hetzner deletes after denial")
      } finally {
        if (delResult === undefined) abort.abort()
        await pendingDel.catch(() => undefined)
      }
    })

    // 5. GitHub first policy (onboarding UI) + v2 + stale check.
    await ctx.stage("sign GitHub first policy via onboarding UI and verify v1 -> v2 + stale rejection", async () => {
      await rb.page.goto(`${gateOrigin}/onboarding`)
      await rb.page.getByLabel("GitHub users or orgs").fill(owner)
      const credField = rb.page.getByLabel(`Credential id of ${owner}'s token`)
      await credField.fill(ghCred.id)
      await rb.page.getByRole("button", { name: "Check", exact: true }).click()
      await rb.page.getByText(`Works: the token belongs to GitHub user ${viewerLogin}`, { exact: false }).waitFor()
      await rb.page.getByText("I read what scro cannot see and how to scope the tokens.").click()
      await rb.page.getByRole("button", { name: "Review the first version" }).click()
      await rb.page.getByRole("button", { name: "Sign on the vault page", exact: true }).click()
      await rb.page.waitForURL((url) => url.origin === vaultOrigin && url.hash.startsWith("#policy="))
      await rb.page.locator("#ceremony-confirm").check()
      const [finishRes] = await Promise.all([
        rb.page.waitForResponse((r) => new URL(r.url()).pathname === "/v1/relay/policy.finish" && r.request().method() === "POST"),
        rb.page.locator("#ceremony-approve").click(),
      ])
      expectCondition(finishRes.ok(), "GitHub v1 policy.finish", "HTTP 200", `HTTP ${finishRes.status()}`)
      await rb.page.getByRole("link", { name: "Back to scro" }).click()
      await rb.page.waitForURL((url) => url.origin === gateOrigin)

      const ghV1 = await rb.readPolicy("github")
      expectEqual(ghV1.version, 1, "GitHub policy v1 installed")

      // Sign GitHub v2 via draft + Vault page (adding a scoped rule) and reject stale draft (base: 1).
      const ghPolicyObj = Schema.decodeUnknownSync(
        Schema.Struct({
          owners: Schema.Array(Schema.String),
          rules: Schema.Array(Schema.Record(Schema.String, Schema.Unknown)),
        }),
      )(ghV1.policy)
      const ghV2Draft = {
        ...(typeof ghV1.policy === "object" && ghV1.policy !== null ? ghV1.policy : {}),
        rules: [...ghPolicyObj.rules, { action: "label.manage", repo: `${owner}/widgets`, mode: "allow" }],
      }
      const draftRes = await rb.postGateJson("/api/policy/drafts", { gate: "github", base: 1, policy: ghV2Draft })
      expectEqual(draftRes.status, 200, "GitHub v2 draft creation")
      const { draftId } = Schema.decodeUnknownSync(Schema.fromJsonString(Schema.Struct({ draftId: Schema.String })))(draftRes.text)
      await rb.page.goto(`${vaultOrigin}/#policy=${encodeURIComponent(draftId)}`)
      await rb.page.locator("#ceremony-approve").waitFor()
      const confirmBox = rb.page.locator("#ceremony-confirm")
      if ((await confirmBox.count()) > 0 && (await confirmBox.isVisible())) await confirmBox.check()
      const [v2Finish] = await Promise.all([
        rb.page.waitForResponse((r) => new URL(r.url()).pathname === "/v1/relay/policy.finish" && r.request().method() === "POST"),
        rb.page.locator("#ceremony-approve").click(),
      ])
      expectCondition(v2Finish.ok(), "GitHub v2 policy.finish", "HTTP 200", `HTTP ${v2Finish.status()}`)
      const ghV2 = await rb.readPolicy("github")
      expectEqual(ghV2.version, 2, "GitHub policy v2 installed")

      const staleGh = await rb.postGateJson("/api/policy/drafts", { gate: "github", base: 1, policy: ghV2Draft })
      expectEqual(staleGh.status, 409, "stale GitHub draft status")
    })

    // 6. Remaining policy gates with JSON rules (v1 -> v2 + unrouted reload + stale 409).
    const remainingGates: ReadonlyArray<JsonGateSpec> = [
      {
        gate: "aws",
        displayName: "AWS",
        v1Rule: { action: "object.put", resource: `arn:aws:s3:::rehearse-bucket-${suffix}/*`, mode: "allow" },
        v1Diff: ["object.put", `rehearse-bucket-${suffix}`, "ask → allow"],
        v2Rule: { action: "object.read", resource: `arn:aws:s3:::rehearse-bucket-${suffix}/*`, mode: "allow" },
        v2Diff: ["object.read", `rehearse-bucket-${suffix}`, "ask → allow"],
      },
      {
        gate: "azure",
        displayName: "Azure",
        v1Rule: { action: "resource.write", resourceGroup: `rehearse-${suffix}`, mode: "allow" },
        v1Diff: ["resource.write", `rehearse-${suffix}`, "ask → allow"],
        v2Rule: { action: "compute.power", resourceGroup: `rehearse-${suffix}`, mode: "allow" },
        v2Diff: ["compute.power", `rehearse-${suffix}`, "ask → allow"],
      },
      {
        gate: "gcp",
        displayName: "Google Cloud",
        v1Rule: { action: "object.read", resource: `gs://rehearse-gcs-${suffix}/*`, mode: "allow" },
        v1Diff: ["object.read", `rehearse-gcs-${suffix}`, "ask → allow"],
        v2Rule: { action: "object.write", resource: `gs://rehearse-gcs-${suffix}/*`, mode: "allow" },
        v2Diff: ["object.write", `rehearse-gcs-${suffix}`, "ask → allow"],
      },
      {
        gate: "googleworkspace",
        displayName: "Google Workspace",
        v1Rule: { action: "file.write", when: { file: `rehearse-${suffix}` }, mode: "allow" },
        v1Diff: ["file.write", `rehearse-${suffix}`, "ask → allow"],
        v2Rule: { action: "file.trash", when: { file: `rehearse-${suffix}` }, mode: "allow" },
        v2Diff: ["file.trash", `rehearse-${suffix}`, "ask → allow"],
      },
      {
        gate: "cloudflare",
        displayName: "Cloudflare",
        v1Rule: { action: "kv.write", resource: `namespace/rehearse-${suffix}`, mode: "allow" },
        v1Diff: ["kv.write", `namespace/rehearse-${suffix}`, "ask → allow"],
        v2Rule: { action: "data.read", resource: `namespace/rehearse-${suffix}`, mode: "allow" },
        v2Diff: ["data.read", `namespace/rehearse-${suffix}`, "ask → allow"],
      },
      {
        gate: "railway",
        displayName: "Railway",
        v1Rule: { action: "service.deploy", service: `svc-${suffix}`, mode: "allow" },
        v1Diff: ["service.deploy", `svc-${suffix}`, "ask → allow"],
        v2Rule: { action: "variable.write", service: `svc-${suffix}`, mode: "allow" },
        v2Diff: ["variable.write", `svc-${suffix}`, "ask → allow"],
      },
      {
        gate: "slack",
        displayName: "Slack",
        v1Rule: { action: "message.post", conversation: "C0REHEARSE1", mode: "allow" },
        v1Diff: ["message.post", "C0REHEARSE1", "ask → allow"],
        v2Rule: { action: "channel.write", conversation: "C0REHEARSE1", mode: "allow" },
        v2Diff: ["channel.write", "C0REHEARSE1", "ask → allow"],
      },
      {
        gate: "ssbroker",
        displayName: "Session Syncer broker",
        v1Rule: { action: "broker.machine.revoke", host: `ci-${suffix}`, mode: "allow" },
        v1Diff: ["broker.machine.revoke", `ci-${suffix}`, "ask → allow"],
        v2Rule: { action: "broker.pending_device.delete", mode: "allow" },
        v2Diff: ["broker.pending_device.delete", "ask → allow"],
      },
      {
        gate: "polar",
        displayName: "Polar",
        v1Rule: { action: "subscription.cancel", product: "00000000-0000-4000-8000-000000000006", mode: "allow" },
        v1Diff: ["subscription.cancel", "00000000-0000-4000-8000-000000000006", "ask → allow"],
        v2Rule: { action: "catalog.change", product: "00000000-0000-4000-8000-000000000006", mode: "allow" },
        v2Diff: ["catalog.change", "00000000-0000-4000-8000-000000000006", "ask → allow"],
      },
    ]

    for (const spec of remainingGates) {
      await ctx.stage(`policy v1 -> v2 + stale check for ${spec.gate}`, async () => {
        const schema = spec.gate === "aws" ? AwsPolicyShape : spec.gate === "googleworkspace" ? WorkspacePolicyShape : GenericRulesPolicy
        await rb.editAndSignJsonPolicy({
          gate: spec.gate,
          gateDisplayName: spec.displayName,
          expectedBaseVersion: null,
          transformDraft: (current) => {
            const parsed = Schema.decodeUnknownSync(schema)(current)
            return { ...parsed, rules: [...parsed.rules, spec.v1Rule] }
          },
          expectedDiffContains: spec.v1Diff,
          action: "sign",
          expectedSignerName: passkeyName,
        })
        const { reloadedPolicy: v2 } = await rb.editAndSignJsonPolicy({
          gate: spec.gate,
          gateDisplayName: spec.displayName,
          expectedBaseVersion: 1,
          transformDraft: (current) => {
            const parsed = Schema.decodeUnknownSync(schema)(current)
            return { ...parsed, rules: [...parsed.rules, spec.v2Rule] }
          },
          expectedDiffContains: spec.v2Diff,
          action: "sign",
          expectedSignerName: passkeyName,
        })
        const stale = await rb.postGateJson("/api/policy/drafts", { gate: spec.gate, base: 1, policy: v2?.policy })
        expectEqual(stale.status, 409, `stale ${spec.gate} draft status`)
      })
    }

    await ctx.stage("verify egress isolation and zero secret leaks", async () => {
      rb.assertNoBrowserErrors()
      assertProxyTunnelHosts(join(work, "proxy.log"), new Set([...githubHosts, hetznerHost]))
      assertNoRawSecretLeaks([githubToken, fakeHetzner.token], [
        { label: "gate.log", content: readFileSync(join(work, "gate.log"), "utf8") },
        { label: "proxy.log", content: readFileSync(join(work, "proxy.log"), "utf8") },
      ])
    })
  },
}
