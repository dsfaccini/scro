/**
 * Comprehensive tests for Grant Bundles (`docs/design/grant-bundles.md`,
 * `decisions/grant-bundles.md`):
 * - template proposal validation (wildcards, missing exclusions, cap overflow,
 *   locked actions, unknown gate, route exclusion, Hetzner namePrefix exclusion)
 * - `bundle.template` signing (`unlocks` required, `confirm_loosening`,
 *   `confirm_high_impact`, versioning v1 → v2, stale proposal conflict)
 * - `bundle.activate` (`verifiedSigner` accepts `approves only`, reads strictly
 *   from signed template bytes, `template_stale` on drift or removal,
 *   `already_allowed` disposition & all-already-allowed 409, standing deny 409,
 *   `confirm_high_impact` server-side 409, `policy_changed` between begin/finish)
 * - `policy-ends.ts` tightening/loosening on bundle-minted grants (`approval_id = NULL`)
 * - C243 replacement isolation strictly within same `(agentId, groupId)`
 * - `bundle.remove`: an agent's request to remove a template, its passkey tap,
 *   its rejection, withdrawal, expiry and stale version
 * - Q4 template removal ends only activations minted from that exact `(name, version)`
 * - machine/group block revocation (`revokeForBlockInTx`)
 * - agent API `(agent_id, instance_id)` isolation + self-revoke (`EndReason: "agent"`)
 * - Cloudflare members by Worker name prefix, new Access app and custom domain,
 *   spent through the authorize flow (C-cloudflare-worker-prefix-grants)
 * - Cloudflare members that reach a whole zone with no resource named, their
 *   disclosure and the confirmed widening (#410, C-cloudflare-zone-settings-width)
 * - an AWS member's grant bound to the one mapped key pair the machine holds
 * - `Now` grouping without duplicate `NowYes`, preserving two members sharing `(gate, action)`
 */
import { assert, beforeEach, describe, it } from "@effect/vitest"
import { awsCallActions, awsGrantScopeFor, classifyAwsCall } from "@scro/core/aws"
import { cloudflareDefaultPolicy, type CloudflarePolicy } from "@scro/core/cloudflare"
import { defaultPolicy, type Policy } from "@scro/core/github"
import { Clock, Duration, Effect, Option, Result, Schema } from "effect"
import { TestClock } from "effect/testing"
import { SqlClient } from "effect/sql"
import { A, form, formHeaders, metadata, module } from "../../../../../packages/core/src/cloudflare/requests.fixture"
import { TestAgent } from "../../../test/agent"
import { awsAccount, awsCall, awsPolicy, awsStamp, callerIdentity, testAws, testAwsGate, withAwsGate } from "../../../test/aws-gate"
import { account as cfAccount, cloudflareCall, testCloudflare, testCloudflareGate, withCloudflareGate, zone as cfZone } from "../../../test/cloudflare-gate"
import {
  decode,
  enroll,
  newAuthenticator,
  nowRead,
  queue,
  setUp,
  signDraft,
  signPolicy,
  tap,
  TestBrowser,
  TestWorld,
  untilListened,
  vaultCall,
  worldLayer,
} from "../../../test/harness"
import { ActivityReply } from "../../lib/activity-api"
import { getActivity } from "../activity"
import { handlerFor } from "../authorize/flow"
import { sha256Base64Url } from "../crypto"
import { sha256Hex } from "../device-proof"
import { createPolicyDraft } from "../policy/handlers"
import type { ProxyCredential } from "../proxy-credentials"
import { expectedCommitPurposeForOpKind } from "../proxy-devices"
import { createGateStartupCallbacks } from "../session-routes"
import { evaluateScopeMode, revalidateActivationMember } from "./floor"
import { sshDefaultPolicy } from "@scro/core/ssh"
import { sshGate } from "../ssh/gate"
import { getWaiting } from "../waiting-handlers"
import { WaitingReply } from "../../lib/waiting-api"
import {
  denyBundleActivation,
  listSavedTemplates,
  rejectBundleProposal,
  rejectBundleRemoval,
  removeSavedTemplate,
  revokeActiveBundle,
} from "./handlers"
import { GrantBundles } from "./store"

const awsFlow = handlerFor(testAwsGate)
const cloudflareFlow = handlerFor(testCloudflareGate)

const agentCall = (agent: TestAgent, method: string, path: string, body?: unknown, instanceId?: string) =>
  agent.call({
    method,
    path,
    ...(body === undefined ? {} : { body: JSON.stringify(body) }),
    ...(instanceId === undefined ? {} : { instanceId }),
  })

const readJson = (res: { readonly body: unknown }) => Effect.succeed(res.body)

const labelMember = (label = "bug") => ({
  gate: "github",
  scope: {
    action: "label.add",
    repo: "octo/hello",
    wholeRepo: false,
    targets: { label },
  },
  defaultLimit: { minutes: 30, uses: 5 },
  maxLimit: { minutes: 60, uses: 10 },
})

const reviewMember = {
  gate: "github",
  scope: {
    action: "review.approve",
    repo: "octo/hello",
    wholeRepo: false,
    targets: { pr: 12 },
  },
  defaultLimit: { minutes: 30, uses: 3 },
  maxLimit: { minutes: 60, uses: 5 },
}

const mergeMember = {
  gate: "github",
  scope: {
    action: "pr.merge",
    repo: "octo/hello",
    wholeRepo: false,
    targets: { base: "main", fork: false, sensitive: false },
  },
  defaultLimit: { minutes: 30, uses: 3 },
  maxLimit: { minutes: 60, uses: 5 },
}

const defaults = defaultPolicy(["octo"])
const basePolicy: Policy = {
  ...defaults,
  rules: [
    ...defaults.rules,
    { action: "label.add", repo: "octo/hello", when: { label: "bug" }, mode: "ask" },
    { action: "label.add", repo: "octo/hello", when: { label: "chore" }, mode: "ask" },
  ],
}

const setupWorld = Effect.gen(function* () {
  const browser = new TestBrowser()
  const phone = newAuthenticator()
  const approvesOnly = newAuthenticator()
  assert.strictEqual((yield* setUp(browser, phone)).status, 200)
  yield* enroll(approvesOnly, "approves only")
  assert.strictEqual((yield* signPolicy(browser, phone, { base: null, policy: basePolicy, confirmLoosening: true })).status, 200)
  const agent = new TestAgent("laptop")
  return { browser, phone, approvesOnly, agent }
})

const BundleBegun = Schema.Struct({
  ceremony_id: Schema.String,
  model: Schema.Struct({
    signed: Schema.Struct({ change: Schema.String, nonce: Schema.String }),
  }),
})

const signProposal = (
  signer: ReturnType<typeof newAuthenticator>,
  proposalId: string,
  opts: { readonly confirmLoosening?: boolean; readonly confirmHighImpact?: boolean } = {},
) =>
  Effect.gen(function* () {
    const raw = yield* vaultCall("bundle_template.begin", { proposal_id: proposalId })
    if (raw.status !== 200) return Result.fail(raw)
    const begun = yield* decode(BundleBegun)(raw)
    const assertion = yield* tap(signer, sha256Base64Url(begun.model.signed.change))
    const reply = yield* vaultCall("bundle_template.finish", {
      ceremony_id: begun.ceremony_id,
      confirm_loosening: opts.confirmLoosening ?? true,
      confirm_high_impact: opts.confirmHighImpact ?? true,
      assertion,
    })
    return Result.succeed(reply)
  })

const activateWith = (
  signer: ReturnType<typeof newAuthenticator>,
  activationId: string,
  opts: { readonly confirmHighImpact?: boolean } = {},
) =>
  Effect.gen(function* () {
    const raw = yield* vaultCall("bundle_activate.begin", { activation_id: activationId })
    if (raw.status !== 200) return Result.fail(raw)
    const begun = yield* decode(BundleBegun)(raw)
    const assertion = yield* tap(signer, sha256Base64Url(begun.model.signed.change))
    const reply = yield* vaultCall("bundle_activate.finish", {
      ceremony_id: begun.ceremony_id,
      confirm_high_impact: opts.confirmHighImpact ?? true,
      assertion,
    })
    return Result.succeed(reply)
  })

const ProposalResp = Schema.Struct({ proposal: Schema.Struct({ id: Schema.String, highImpact: Schema.Boolean }) })
const ActivationResp = Schema.Struct({ id: Schema.String, status: Schema.String, highImpact: Schema.Boolean })

describe("grant bundles", () => {
  it.effect("rejects wildcards in allowedAgents, unknown gates, missing fixed exclusions, and caps overflow", () =>
    Effect.gen(function* () {
      const { agent } = yield* setupWorld

      const wildcard = yield* agentCall(agent, "POST", "/v1/agent/bundles/proposals", {
        name: "bad-wild",
        allowedAgents: ["all"],
        members: [labelMember()],
      })
      assert.strictEqual(wildcard.status, 400)

      const unknownGate = yield* agentCall(agent, "POST", "/v1/agent/bundles/proposals", {
        name: "bad-gate",
        members: [{ gate: "nogate", scope: { action: "http.post" } }],
      })
      assert.strictEqual(unknownGate.status, 409)

      // A generic gate grant pins the ask rule that held a request, so no template can hold one ahead of it (C-route-grants).
      const routeMember = yield* agentCall(agent, "POST", "/v1/agent/bundles/proposals", {
        name: "bad-route",
        members: [
          {
            gate: "route",
            scope: {
              action: "route.call",
              width: "rulePattern",
              credential: "example-key",
              rule: "DELETE api.example.com/v2/instances/*",
              method: "DELETE",
              host: "api.example.com",
              path: "/v2/instances/*",
            },
            defaultLimit: { minutes: 15, uses: 5 },
            maxLimit: { minutes: 60, uses: 10 },
          },
        ],
      })
      assert.strictEqual(routeMember.status, 409)
      assert.include(JSON.stringify(routeMember.body), "Gate route has no policy and cannot join a grant bundle.")

      const missingExclusion = yield* agentCall(agent, "POST", "/v1/agent/bundles/proposals", {
        name: "bad-excl",
        members: [
          {
            gate: "github",
            scope: { action: "pr.merge", repo: "octo/hello", wholeRepo: false, targets: { base: "main", sensitive: false } },
          },
        ],
      })
      assert.strictEqual(missingExclusion.status, 409)

      const overCap = yield* agentCall(agent, "POST", "/v1/agent/bundles/proposals", {
        name: "bad-cap",
        members: [
          {
            ...labelMember(),
            defaultLimit: { minutes: 99999, uses: 1 },
            maxLimit: { minutes: 99999, uses: 1 },
          },
        ],
      })
      assert.strictEqual(overCap.status, 409)
    }).pipe(Effect.provide(worldLayer(new TestWorld("signed")))),
  )

  it.effect("enforces unlocks on template sign, allows approves-only on activate, enforces confirm_high_impact, and groups Now cleanly", () =>
    Effect.gen(function* () {
      const { browser, phone, approvesOnly, agent } = yield* setupWorld

      const propRes = yield* agentCall(agent, "POST", "/v1/agent/bundles/proposals", {
        name: "release-prep",
        description: "Label and merge release PRs",
        members: [labelMember("bug"), labelMember("chore"), labelMember("docs"), mergeMember],
      })
      assert.strictEqual(propRes.status, 201, JSON.stringify(propRes.body))
      const prop = Schema.decodeUnknownSync(ProposalResp)(yield* readJson(propRes)).proposal
      assert.isTrue(prop.highImpact)

      // Approves-only passkey is refused for bundle.template.
      const refusedUnlocks = Result.getOrThrow(yield* signProposal(approvesOnly, prop.id))
      assert.strictEqual(refusedUnlocks.status, 403)
      assert.strictEqual(Schema.decodeUnknownSync(Schema.Struct({ error: Schema.String }))(refusedUnlocks.body).error, "unlocks_required")

      // Missing confirm_high_impact is refused server-side.
      const refusedHi = Result.getOrThrow(yield* signProposal(phone, prop.id, { confirmHighImpact: false }))
      assert.strictEqual(refusedHi.status, 409)

      // Unlocks passkey succeeds.
      const signed = Result.getOrThrow(yield* signProposal(phone, prop.id))
      assert.strictEqual(signed.status, 200)

      // Request activation with two members having the same (gate, action) (`label.add`).
      const actRes = yield* agentCall(agent, "POST", "/v1/agent/bundles/release-prep/requests", {})
      assert.strictEqual(actRes.status, 201)
      const act = Schema.decodeUnknownSync(ActivationResp)(yield* readJson(actRes))
      assert.isTrue(act.highImpact)

      // Missing confirm_high_impact on activate is refused server-side.
      const refusedActHi = Result.getOrThrow(yield* activateWith(approvesOnly, act.id, { confirmHighImpact: false }))
      assert.strictEqual(refusedActHi.status, 409)

      // Approves-only passkey succeeds on bundle.activate (Q2 ruling).
      const activated = Result.getOrThrow(yield* activateWith(approvesOnly, act.id))
      assert.strictEqual(activated.status, 200)

      // Now shows ONE grouped bundle card (no duplicate NowYes), preserving both label.add members.
      const now = yield* nowRead(browser)
      const bundleRows = now.allowed.filter((x) => x.kind === "bundle")
      const untilRows = now.allowed.filter((x) => x.kind === "until")
      assert.lengthOf(bundleRows, 1)
      assert.lengthOf(untilRows, 0)
      const bundleRow = bundleRows[0]
      if (bundleRow === undefined || bundleRow.kind !== "bundle") return assert.fail("missing bundle row")
      assert.strictEqual(bundleRow.templateName, "release-prep")
      // bug + chore + pr.merge mint; docs is already_allowed by default policy.
      assert.strictEqual(bundleRow.activeCount, 3)
      assert.lengthOf(bundleRow.members, 4)
      assert.strictEqual(bundleRow.members.filter((m) => m.action === "label.add" && m.status === "active").length, 2)
      assert.strictEqual(bundleRow.members.filter((m) => m.status === "already_allowed").length, 1)

      // Verify grants have approval_id IS NULL and bundle_activation_id = act.id.
      const sql = yield* SqlClient.SqlClient
      const rows = Schema.decodeUnknownSync(
        Schema.Array(Schema.Struct({ approval_id: Schema.NullOr(Schema.String), bundle_activation_id: Schema.NullOr(Schema.String) })),
      )(yield* sql`SELECT approval_id, bundle_activation_id FROM grants`)
      assert.lengthOf(rows, 3)
      for (const r of rows) {
        assert.isNull(r.approval_id)
        assert.strictEqual(r.bundle_activation_id, act.id)
      }
    }).pipe(Effect.provide(worldLayer(new TestWorld("signed")))),
  )

  it.effect("enforces exact (agent_id, instance_id) isolation, self-revoke with reason 'agent', and Q4 version-scoped template removal", () =>
    Effect.gen(function* () {
      const { browser, phone, agent } = yield* setupWorld
      const otherAgent = new TestAgent("desktop")

      // Propose and sign v1.
      const p1Res = yield* agentCall(agent, "POST", "/v1/agent/bundles/proposals", {
        name: "ops",
        members: [labelMember("bug"), reviewMember],
      })
      const p1 = Schema.decodeUnknownSync(ProposalResp)(yield* readJson(p1Res)).proposal
      assert.strictEqual(Result.getOrThrow(yield* signProposal(phone, p1.id)).status, 200)

      // Activate v1 from session instance A.
      const a1Res = yield* agentCall(agent, "POST", "/v1/agent/bundles/ops/requests", { audience: "group" }, "fw:abc:g_one/m_1")
      assert.strictEqual(a1Res.status, 201)
      const a1 = Schema.decodeUnknownSync(ActivationResp)(yield* readJson(a1Res))
      assert.strictEqual(Result.getOrThrow(yield* activateWith(phone, a1.id)).status, 200)

      // Other agent cannot read/revoke a1; sibling instance cannot revoke a1.
      assert.strictEqual((yield* agentCall(otherAgent, "GET", `/v1/agent/bundles/activations/${a1.id}`)).status, 404)
      assert.strictEqual((yield* agentCall(agent, "POST", `/v1/agent/bundles/activations/${a1.id}/revoke`, {}, "fw:abc:g_two/m_2")).status, 404)

      // Propose and sign v2.
      const p2Res = yield* agentCall(agent, "POST", "/v1/agent/bundles/proposals", {
        name: "ops",
        baseVersion: 1,
        members: [labelMember("bug")],
      })
      const p2 = Schema.decodeUnknownSync(ProposalResp)(yield* readJson(p2Res)).proposal
      assert.strictEqual(Result.getOrThrow(yield* signProposal(phone, p2.id)).status, 200)

      // Activate v2.
      const a2Res = yield* agentCall(agent, "POST", "/v1/agent/bundles/ops/requests", {})
      const a2 = Schema.decodeUnknownSync(ActivationResp)(yield* readJson(a2Res))
      assert.strictEqual(Result.getOrThrow(yield* activateWith(phone, a2.id)).status, 200)

      // Q4: removing v2 ends ONLY v2's active bundle; v1's active bundle remains active.
      const listed = yield* browser.get(listSavedTemplates, "/api/bundles/templates")
      assert.strictEqual(listed.status, 200)
      const rmRes = yield* browser.post(removeSavedTemplate, "/api/bundles/templates/remove", { name: "ops", version: 2 })
      assert.strictEqual(rmRes.status, 200)
      const rmBody = Schema.decodeUnknownSync(Schema.Struct({ endedActivations: Schema.Int, revokedGrants: Schema.Int }))(rmRes.body)
      assert.strictEqual(rmBody.endedActivations, 1)
      assert.strictEqual(rmBody.revokedGrants, 1)

      const nowAfterRm = yield* nowRead(browser)
      const remainingBundles = nowAfterRm.allowed.filter((x) => x.kind === "bundle")
      assert.lengthOf(remainingBundles, 1)
      if (remainingBundles[0]?.kind === "bundle") assert.strictEqual(remainingBundles[0].templateVersion, 1)

      // Exact creator self-revokes v1 activation → EndReason "agent".
      const selfRevoke = yield* agentCall(agent, "POST", `/v1/agent/bundles/activations/${a1.id}/revoke`, {}, "fw:abc:g_one/m_1")
      assert.strictEqual(selfRevoke.status, 200)
      const activity = yield* browser.get(getActivity, "/api/activity").pipe(Effect.flatMap(decode(ActivityReply)))
      const agentEnded = activity.ended.filter((e) => e.ended === "agent")
      assert.lengthOf(agentEnded, 2)
    }).pipe(Effect.provide(worldLayer(new TestWorld("signed")))),
  )

  it.effect("marks policy-ends on bundle-minted grants when policy allows or tightens, and detects policy_changed at finish", () =>
    Effect.gen(function* () {
      const { browser, phone, agent } = yield* setupWorld

      const propRes = yield* agentCall(agent, "POST", "/v1/agent/bundles/proposals", {
        name: "labels",
        members: [labelMember("bug")],
      })
      assert.strictEqual(propRes.status, 201, JSON.stringify(propRes.body))
      const prop = Schema.decodeUnknownSync(ProposalResp)(yield* readJson(propRes)).proposal
      assert.strictEqual(Result.getOrThrow(yield* signProposal(phone, prop.id)).status, 200)

      const actRes = yield* agentCall(agent, "POST", "/v1/agent/bundles/labels/requests", {})
      const act = Schema.decodeUnknownSync(ActivationResp)(yield* readJson(actRes))
      assert.strictEqual(Result.getOrThrow(yield* activateWith(phone, act.id)).status, 200)

      // Signing a policy that allows `label.add bug` ends the bundle-minted grant with reason "policy".
      const allowBug: Policy = {
        ...defaults,
        rules: [...defaults.rules, { action: "label.add", repo: "octo/hello", when: { label: "bug" }, mode: "allow" }],
      }
      assert.strictEqual((yield* signPolicy(browser, phone, { base: 1, policy: allowBug, confirmLoosening: true })).status, 200)

      assert.lengthOf((yield* nowRead(browser)).allowed, 0)
      const activity = yield* browser.get(getActivity, "/api/activity").pipe(Effect.flatMap(decode(ActivityReply)))
      assert.strictEqual(activity.ended[0]?.ended, "policy")

      // Now requesting activation fails with 409 because every member is already_allowed.
      const allAllowed = yield* agentCall(agent, "POST", "/v1/agent/bundles/labels/requests", {})
      assert.strictEqual(allAllowed.status, 409)
    }).pipe(Effect.provide(worldLayer(new TestWorld("signed")))),
  )

  it.effect("revokes active bundle on block and detects template_stale when stored loophole/highImpact drifts", () =>
    Effect.gen(function* () {
      const { browser, phone, agent } = yield* setupWorld

      const propRes = yield* agentCall(agent, "POST", "/v1/agent/bundles/proposals", {
        name: "drift-test",
        members: [labelMember("bug")],
      })
      assert.strictEqual(propRes.status, 201, JSON.stringify(propRes.body))
      const prop = Schema.decodeUnknownSync(ProposalResp)(yield* readJson(propRes)).proposal
      assert.strictEqual(Result.getOrThrow(yield* signProposal(phone, prop.id)).status, 200)

      // Tamper the template member's stored highImpact to simulate drift since signing.
      const sql = yield* SqlClient.SqlClient
      const rows = Schema.decodeUnknownSync(Schema.Array(Schema.Struct({ members: Schema.String })))(
        yield* sql`SELECT members FROM grant_bundle_templates WHERE name = 'drift-test'`,
      )
      const parsed = JSON.parse(rows[0]?.members ?? "[]")
      parsed[0].highImpact = true
      yield* sql`UPDATE grant_bundle_templates SET members = ${JSON.stringify(parsed)} WHERE name = 'drift-test'`

      const driftReq = yield* agentCall(agent, "POST", "/v1/agent/bundles/drift-test/requests", {})
      assert.strictEqual(driftReq.status, 409)
      const driftBody = Schema.decodeUnknownSync(Schema.Struct({ error: Schema.String }))(yield* readJson(driftReq))
      assert.include(driftBody.error, "changed since the template was signed")

      // Restore valid template and test block revocation + one-click End.
      parsed[0].highImpact = false
      yield* sql`UPDATE grant_bundle_templates SET members = ${JSON.stringify(parsed)} WHERE name = 'drift-test'`
      const actRes = yield* agentCall(agent, "POST", "/v1/agent/bundles/drift-test/requests", {})
      const act = Schema.decodeUnknownSync(ActivationResp)(yield* readJson(actRes))
      assert.strictEqual(Result.getOrThrow(yield* activateWith(phone, act.id)).status, 200)

      // UI one-click revoke works.
      const uiRevoke = yield* browser.post(revokeActiveBundle, "/api/bundles/revoke", { activationId: act.id })
      assert.strictEqual(uiRevoke.status, 200)
      assert.lengthOf((yield* nowRead(browser)).allowed, 0)

      // Block revocation in tx ends active bundle.
      const act2Res = yield* agentCall(agent, "POST", "/v1/agent/bundles/drift-test/requests", {})
      const act2 = Schema.decodeUnknownSync(ActivationResp)(yield* readJson(act2Res))
      assert.strictEqual(Result.getOrThrow(yield* activateWith(phone, act2.id)).status, 200)
      yield* (yield* GrantBundles).revokeForBlockInTx({
        agentId: "laptop",
        instanceId: null,
        groupId: null,
        now: yield* Clock.currentTimeMillis,
      })
      assert.lengthOf((yield* nowRead(browser)).allowed, 0)
    }).pipe(Effect.provide(worldLayer(new TestWorld("signed")))),
  )

  it("evaluates GitHub ~DEFAULT_BRANCH rules conservatively without collapsing ask rules to deny", () => {
    const retargetMain = { action: "pr.retarget", repo: "octo/hello", wholeRepo: false, targets: { base: "main" } }
    const retargetRelease = { action: "pr.retarget", repo: "octo/hello", wholeRepo: false, targets: { base: "release/1.0" } }
    const retargetWholeRepo = { action: "pr.retarget", repo: "octo/hello", wholeRepo: true, targets: {} }
    const pushMain = {
      action: "git.push",
      repo: "octo/hello",
      wholeRepo: false,
      anyCommit: true,
      targets: { branch: "main", forced: false, sensitive: false },
    }

    assert.strictEqual(evaluateScopeMode("github", defaults, "laptop", retargetMain), "ask")
    assert.strictEqual(evaluateScopeMode("github", defaults, "laptop", { ...retargetMain, targets: { base: "dev" } }), "ask")
    assert.strictEqual(evaluateScopeMode("github", defaults, "laptop", pushMain), "ask")
    assert.strictEqual(evaluateScopeMode("github", defaults, "laptop", retargetWholeRepo), "deny")

    const denyDefaultRetarget: Policy = {
      ...defaults,
      rules: [...defaults.rules, { action: "pr.retarget", repo: "octo/hello", when: { base: "~DEFAULT_BRANCH" }, mode: "deny" }],
    }
    assert.strictEqual(evaluateScopeMode("github", denyDefaultRetarget, "laptop", retargetMain), "deny")

    const denyReleaseRetarget: Policy = {
      ...defaults,
      rules: [...defaults.rules, { action: "pr.retarget", repo: "octo/hello", when: { base: "release/*" }, mode: "deny" }],
    }
    assert.strictEqual(evaluateScopeMode("github", denyReleaseRetarget, "laptop", retargetRelease), "deny")

    const denyDefaultPush: Policy = {
      ...defaults,
      rules: [...defaults.rules, { action: "git.push", repo: "octo/hello", when: { branch: "~DEFAULT_BRANCH" }, mode: "deny" }],
    }
    assert.strictEqual(evaluateScopeMode("github", denyDefaultPush, "laptop", pushMain), "deny")

    assert.strictEqual(
      evaluateScopeMode("github", defaults, "laptop", { action: "repo.delete", repo: "octo/hello", wholeRepo: true, targets: {} }),
      "deny",
    )
  })

  it.effect("allows proposing, signing, and activating a pr.retarget bundle when ~DEFAULT_BRANCH is ask", () =>
    Effect.gen(function* () {
      const { phone, agent } = yield* setupWorld
      const propRes = yield* agentCall(agent, "POST", "/v1/agent/bundles/proposals", {
        name: "retarget-main",
        members: [
          {
            gate: "github",
            scope: { action: "pr.retarget", repo: "octo/hello", wholeRepo: false, targets: { base: "main" } },
            defaultLimit: { minutes: 15, uses: 5 },
            maxLimit: { minutes: 60, uses: 10 },
          },
        ],
      })
      assert.strictEqual(propRes.status, 201, JSON.stringify(propRes.body))
      const prop = Schema.decodeUnknownSync(ProposalResp)(yield* readJson(propRes)).proposal
      assert.strictEqual(Result.getOrThrow(yield* signProposal(phone, prop.id)).status, 200)

      const actRes = yield* agentCall(agent, "POST", "/v1/agent/bundles/retarget-main/requests", {})
      assert.strictEqual(actRes.status, 201, JSON.stringify(actRes.body))
      const act = Schema.decodeUnknownSync(ActivationResp)(yield* readJson(actRes))
      assert.strictEqual(Result.getOrThrow(yield* activateWith(phone, act.id)).status, 200)
    }).pipe(Effect.provide(worldLayer(new TestWorld("signed")))),
  )

  it.effect("bundles Cloudflare assets.upload alongside worker deploy steps within 15 min / 5 uses and rejects over-cap limits", () =>
    Effect.gen(function* () {
      const { browser, phone, agent } = yield* setupWorld
      const account = "023e105f4ecef8ad9ca31a8372d0c353"
      const cfPolicy: CloudflarePolicy = {
        ...cloudflareDefaultPolicy,
        rules: [
          ...cloudflareDefaultPolicy.rules,
          { action: "assets.upload", account, resource: "worker/api", mode: "ask" },
        ],
      }
      const draft = yield* browser.post(createPolicyDraft, "/api/policy/drafts", {
        gate: "cloudflare",
        base: null,
        policy: cfPolicy,
      })
      assert.strictEqual(draft.status, 200, JSON.stringify(draft.body))
      assert.strictEqual((yield* signDraft(phone, draft, true)).status, 200)

      const workerMember = (action: string, limit = { minutes: 15, uses: 5 }) => ({
        gate: "cloudflare",
        scope: {
          action,
          width: "anyOperation",
          targets: { account, resource: "worker/api" },
        },
        defaultLimit: limit,
        maxLimit: limit,
      })

      const overCap = yield* agentCall(agent, "POST", "/v1/agent/bundles/proposals", {
        name: "cf-deploy-over",
        members: [workerMember("assets.upload", { minutes: 16, uses: 5 })],
      })
      assert.strictEqual(overCap.status, 409)
      assert.include(JSON.stringify(overCap.body), "exceeds its grant cap (15 min, 5 uses)")

      const teardown = yield* agentCall(agent, "POST", "/v1/agent/bundles/proposals", {
        name: "cf-teardown",
        members: [{ ...workerMember("d1.write"), scope: { action: "d1.write", width: "teardown", deletes: "d1.delete", operationId: "d1-create-database", targets: { account } } }],
      })
      assert.strictEqual(teardown.status, 409)
      assert.include(JSON.stringify(teardown.body), "a bundle cannot hold it")

      const propRes = yield* agentCall(agent, "POST", "/v1/agent/bundles/proposals", {
        name: "cf-deploy",
        members: [
          workerMember("assets.upload"),
          workerMember("worker.deploy"),
          workerMember("worker.settings_write"),
          workerMember("worker.route_write"),
        ],
      })
      assert.strictEqual(propRes.status, 201, JSON.stringify(propRes.body))
      const prop = Schema.decodeUnknownSync(ProposalResp)(yield* readJson(propRes)).proposal
      assert.strictEqual(Result.getOrThrow(yield* signProposal(phone, prop.id)).status, 200)

      const actRes = yield* agentCall(agent, "POST", "/v1/agent/bundles/cf-deploy/requests", {})
      assert.strictEqual(actRes.status, 201, JSON.stringify(actRes.body))
      const act = Schema.decodeUnknownSync(ActivationResp)(yield* readJson(actRes))
      assert.strictEqual(Result.getOrThrow(yield* activateWith(phone, act.id)).status, 200)

      const now = yield* nowRead(browser)
      const bundleRow = now.allowed.find((x) => x.kind === "bundle" && x.templateName === "cf-deploy")
      assert.isDefined(bundleRow)
      if (bundleRow?.kind === "bundle") {
        assert.strictEqual(bundleRow.activeCount, 4)
        assert.isTrue(bundleRow.members.some((m) => m.action === "assets.upload" && m.status === "active"))
      }

      // A proposal alone keeps no Worker's name; the signature over the template does (C-observed-values).
      const several = { ...workerMember("worker.deploy"), scope: { action: "worker.deploy", width: "anyOperation", targets: { account }, resources: ["worker/billing", "worker/shop"] } }
      const sql = yield* SqlClient.SqlClient
      const kept = sql`SELECT value FROM observed_values WHERE gate = 'cloudflare' AND partition = ${account} ORDER BY value`
      const proposed = yield* agentCall(agent, "POST", "/v1/agent/bundles/proposals", { name: "cf-several", members: [several] })
      assert.strictEqual(proposed.status, 201, JSON.stringify(proposed.body))
      const names = (rows: ReadonlyArray<unknown>) => JSON.stringify(rows)
      assert.notInclude(names(yield* kept), "billing")
      const severalId = Schema.decodeUnknownSync(ProposalResp)(yield* readJson(proposed)).proposal.id
      assert.strictEqual(Result.getOrThrow(yield* signProposal(phone, severalId)).status, 200)
      assert.include(names(yield* kept), "billing")
      assert.include(names(yield* kept), "shop")
    }).pipe(Effect.provide(worldLayer(new TestWorld("signed")))),
  )

  it.effect("allows bounded 15m/5u GitHub repo-scaffolding bundles (repo.create prefix, repo.settings, repo.protection) and rejects wildcards or over-cap limits", () =>
    Effect.gen(function* () {
      const { browser, phone, agent } = yield* setupWorld

      // Under default policy, repo.settings and repo.protection are denied -> bundle proposal is refused.
      const deniedDefault = yield* agentCall(agent, "POST", "/v1/agent/bundles/proposals", {
        name: "scaffold-denied",
        members: [
          {
            gate: "github",
            scope: { action: "repo.settings", repo: "octo/demo", wholeRepo: false, targets: {} },
            defaultLimit: { minutes: 15, uses: 5 },
            maxLimit: { minutes: 15, uses: 5 },
          },
        ],
      })
      assert.strictEqual(deniedDefault.status, 409)
      assert.include(JSON.stringify(deniedDefault.body), "denied by the standing policy")

      // Sign a policy that sets repo.settings and repo.protection to ask on octo/*.
      const askScaffolding: Policy = {
        ...basePolicy,
        rules: [
          ...basePolicy.rules,
          { action: "repo.settings", repo: "octo/*", mode: "ask" },
          { action: "repo.protection", repo: "octo/*", mode: "ask" },
        ],
      }
      assert.strictEqual((yield* signPolicy(browser, phone, { base: 1, policy: askScaffolding, confirmLoosening: true })).status, 200)

      // Bare wildcard on repo.create or prefix on repo.settings or wholeRepo=true or >15m/5u are rejected.
      for (const badMember of [
        { gate: "github", scope: { action: "repo.create", repo: "*", wholeRepo: false, targets: {} }, defaultLimit: { minutes: 15, uses: 5 }, maxLimit: { minutes: 15, uses: 5 } },
        { gate: "github", scope: { action: "repo.settings", repo: "octo/demo*", wholeRepo: false, targets: {} }, defaultLimit: { minutes: 15, uses: 5 }, maxLimit: { minutes: 15, uses: 5 } },
        { gate: "github", scope: { action: "repo.protection", repo: "octo/demo", wholeRepo: true, targets: {} }, defaultLimit: { minutes: 15, uses: 5 }, maxLimit: { minutes: 15, uses: 5 } },
        { gate: "github", scope: { action: "repo.create", repo: "octo/demo*", wholeRepo: false, targets: {} }, defaultLimit: { minutes: 16, uses: 5 }, maxLimit: { minutes: 16, uses: 5 } },
      ]) {
        const bad = yield* agentCall(agent, "POST", "/v1/agent/bundles/proposals", {
          name: "scaffold-bad",
          members: [badMember],
        })
        assert.strictEqual(bad.status, 409, JSON.stringify(badMember))
      }

      // Valid multi-repo scaffolding bundle: repo.create prefix + settings/protection on explicit repos.
      const propRes = yield* agentCall(agent, "POST", "/v1/agent/bundles/proposals", {
        name: "scaffold-demo",
        description: "Bootstrap octo/demo and octo/demo-private",
        members: [
          {
            gate: "github",
            scope: { action: "repo.create", repo: "octo/demo*", wholeRepo: false, targets: {} },
            defaultLimit: { minutes: 15, uses: 5 },
            maxLimit: { minutes: 15, uses: 5 },
          },
          {
            gate: "github",
            scope: { action: "repo.settings", repo: "octo/demo", wholeRepo: false, targets: {} },
            defaultLimit: { minutes: 15, uses: 5 },
            maxLimit: { minutes: 15, uses: 5 },
          },
          {
            gate: "github",
            scope: { action: "repo.settings", repo: "octo/demo-private", wholeRepo: false, targets: {} },
            defaultLimit: { minutes: 15, uses: 5 },
            maxLimit: { minutes: 15, uses: 5 },
          },
          {
            gate: "github",
            scope: { action: "repo.protection", repo: "octo/demo", wholeRepo: false, targets: {} },
            defaultLimit: { minutes: 15, uses: 5 },
            maxLimit: { minutes: 15, uses: 5 },
          },
        ],
      })
      assert.strictEqual(propRes.status, 201, JSON.stringify(propRes.body))
      const prop = Schema.decodeUnknownSync(ProposalResp)(yield* readJson(propRes)).proposal
      assert.strictEqual(Result.getOrThrow(yield* signProposal(phone, prop.id)).status, 200)

      const actRes = yield* agentCall(agent, "POST", "/v1/agent/bundles/scaffold-demo/requests", {})
      assert.strictEqual(actRes.status, 201, JSON.stringify(actRes.body))
      const act = Schema.decodeUnknownSync(ActivationResp)(yield* readJson(actRes))
      assert.strictEqual(Result.getOrThrow(yield* activateWith(phone, act.id)).status, 200)

      const now = yield* nowRead(browser)
      const bundleRow = now.allowed.find((x) => x.kind === "bundle" && x.templateName === "scaffold-demo")
      assert.isDefined(bundleRow)
      if (bundleRow?.kind === "bundle") {
        assert.strictEqual(bundleRow.activeCount, 4)
      }
    }).pipe(Effect.provide(worldLayer(new TestWorld("signed")))),
  )
})

const RemovalResp = Schema.Struct({
  id: Schema.String,
  templateName: Schema.String,
  templateVersion: Schema.Int,
  reason: Schema.String,
  status: Schema.String,
  url: Schema.String,
})

const RemovalBegun = Schema.Struct({
  ceremony_id: Schema.String,
  model: Schema.Struct({
    signed: Schema.Struct({ change: Schema.String, nonce: Schema.String }),
    context: Schema.Array(Schema.Struct({ label: Schema.String, text: Schema.String, tone: Schema.String })),
  }),
})

describe("an agent's request to remove a bundle template", () => {
  const savedTemplate = (agent: TestAgent, phone: ReturnType<typeof newAuthenticator>, name: string, base: number | null = null) =>
    Effect.gen(function* () {
      const proposed = yield* agentCall(agent, "POST", "/v1/agent/bundles/proposals", { name, baseVersion: base, members: [labelMember("bug")] })
      const { proposal } = Schema.decodeUnknownSync(ProposalResp)(proposed.body)
      assert.strictEqual(Result.getOrThrow(yield* signProposal(phone, proposal.id)).status, 200)
    })
  const ask = (agent: TestAgent, name: string, instanceId?: string, reason = "The release is out") =>
    agentCall(agent, "POST", `/v1/agent/bundles/${name}/removals`, { reason, displayHint: "release run" }, instanceId)
  const asked = (agent: TestAgent, name: string, instanceId?: string, reason?: string) =>
    Effect.flatMap(ask(agent, name, instanceId, reason), decode(RemovalResp))
  const statusOf = (agent: TestAgent, id: string) =>
    Effect.map(Effect.flatMap(agentCall(agent, "GET", `/v1/agent/bundles/removals/${id}`), decode(RemovalResp)), (r) => r.status)
  const waitingRemovals = (browser: TestBrowser) =>
    Effect.map(Effect.flatMap(browser.get(getWaiting, "/api/waiting"), decode(WaitingReply)), (list) =>
      list.items.flatMap((item) => (item.kind === "bundle_remove" ? [item] : [])),
    )
  const finish = (signer: ReturnType<typeof newAuthenticator>, begun: typeof RemovalBegun.Type) =>
    Effect.gen(function* () {
      return yield* vaultCall("bundle_remove.finish", {
        ceremony_id: begun.ceremony_id,
        assertion: yield* tap(signer, sha256Base64Url(begun.model.signed.change)),
      })
    })

  it.effect("waits for the person, says what it ends, and one tap of any passkey removes the template and ends its grants", () =>
    Effect.gen(function* () {
      const { browser, phone, approvesOnly, agent } = yield* setupWorld
      yield* savedTemplate(agent, phone, "ops")
      const activation = Schema.decodeUnknownSync(ActivationResp)((yield* agentCall(agent, "POST", "/v1/agent/bundles/ops/requests", {})).body)
      assert.strictEqual(Result.getOrThrow(yield* activateWith(phone, activation.id)).status, 200)

      const first = yield* ask(agent, "ops")
      assert.strictEqual(first.status, 201)
      const removal = yield* decode(RemovalResp)(first)
      assert.strictEqual(removal.status, "pending")
      // The same ask again joins the open request.
      const again = yield* ask(agent, "ops")
      assert.strictEqual(again.status, 200)
      assert.strictEqual((yield* decode(RemovalResp)(again)).id, removal.id)

      // The request changes nothing by itself.
      assert.strictEqual((yield* agentCall(agent, "GET", "/v1/agent/bundles/ops")).status, 200)
      const rows = yield* waitingRemovals(browser)
      assert.lengthOf(rows, 1)
      assert.strictEqual(rows[0]?.reason, "The release is out")
      assert.strictEqual(rows[0]?.activeCount, 1)

      const begun = yield* Effect.flatMap(vaultCall("bundle_remove.begin", { removal_id: removal.id }), decode(RemovalBegun))
      assert.deepStrictEqual(begun.model.context.map((line) => [line.label, line.tone]), [
        ["Ends now", "danger"],
        ["Machines that lose it", "warning"],
        ["Template", "info"],
        ["Session label (untrusted)", "info"],
      ])
      const done = yield* finish(approvesOnly, begun)
      assert.deepStrictEqual(done.body, { ok: true, name: "ops", version: 1, ended: 1 })
      assert.strictEqual(yield* statusOf(agent, removal.id), "removed")
      assert.strictEqual((yield* agentCall(agent, "GET", "/v1/agent/bundles/ops")).status, 404)
      assert.lengthOf((yield* nowRead(browser)).allowed.filter((x) => x.kind === "bundle"), 0)
      assert.lengthOf(yield* waitingRemovals(browser), 0)

      const sql = yield* SqlClient.SqlClient
      const logged = yield* sql`SELECT signature, json_extract(data, '$.removalId') AS removal FROM audit WHERE kind = 'bundle.template_remove'`
      assert.lengthOf(logged, 1)
      assert.strictEqual(Reflect.get(logged[0] ?? {}, "removal"), removal.id)
      assert.isString(Reflect.get(logged[0] ?? {}, "signature"))

      // An agent that stopped waiting asks again and reads that it is gone.
      const settled = yield* ask(agent, "ops")
      assert.strictEqual(settled.status, 200)
      assert.strictEqual((yield* decode(RemovalResp)(settled)).status, "removed")

      // A second tap has nothing left to sign.
      assert.strictEqual((yield* vaultCall("bundle_remove.begin", { removal_id: removal.id })).status, 409)
    }).pipe(Effect.provide(worldLayer(new TestWorld("signed")))),
  )

  it.effect("the person's rejection, the agent's withdrawal and the deadline each end it with the template kept", () =>
    Effect.gen(function* () {
      const { browser, phone, agent } = yield* setupWorld
      yield* savedTemplate(agent, phone, "ops")

      const rejected = yield* asked(agent, "ops")
      const open = yield* Effect.flatMap(vaultCall("bundle_remove.begin", { removal_id: rejected.id }), decode(RemovalBegun))
      assert.strictEqual((yield* browser.post(rejectBundleRemoval, "/api/bundles/removals/reject", { removalId: rejected.id })).status, 200)
      assert.strictEqual((yield* browser.post(rejectBundleRemoval, "/api/bundles/removals/reject", { removalId: rejected.id })).status, 409)
      assert.strictEqual(yield* statusOf(agent, rejected.id), "rejected")
      // A ceremony begun before the rejection removes nothing.
      assert.strictEqual((yield* finish(phone, open)).status, 409)

      // The same ask reads the rejection. Another reason asks anew, and a third takes the second back.
      const again = yield* asked(agent, "ops")
      assert.deepStrictEqual([again.id, again.status], [rejected.id, "rejected"])
      const second = yield* asked(agent, "ops", undefined, "Nobody runs it any more")
      const withdrawn = yield* asked(agent, "ops", undefined, "🧹".repeat(200))
      assert.strictEqual(yield* statusOf(agent, second.id), "withdrawn")
      assert.lengthOf(yield* waitingRemovals(browser), 1)
      assert.strictEqual((yield* agentCall(agent, "POST", `/v1/agent/bundles/removals/${withdrawn.id}/withdraw`)).status, 200)
      assert.strictEqual((yield* vaultCall("bundle_remove.begin", { removal_id: withdrawn.id })).status, 409)

      const late = yield* asked(agent, "ops", undefined, "The migration is over")
      yield* TestClock.adjust(Duration.hours(24))
      assert.strictEqual(yield* statusOf(agent, late.id), "expired")
      assert.strictEqual((yield* agentCall(agent, "GET", "/v1/agent/bundles/ops")).status, 200)
    }).pipe(Effect.provide(worldLayer(new TestWorld("signed")))),
  )

  it.effect("names every machine that loses the template", () =>
    Effect.gen(function* () {
      const { phone, agent } = yield* setupWorld
      const machines = ["laptop", ...Array.from({ length: 31 }, (_, i) => `m${String(i).padStart(2, "0")}`.padEnd(64, "x"))]
      const proposed = yield* agentCall(agent, "POST", "/v1/agent/bundles/proposals", {
        name: "wide",
        baseVersion: null,
        allowedAgents: machines,
        members: [labelMember("bug")],
      })
      const { proposal } = Schema.decodeUnknownSync(ProposalResp)(proposed.body)
      assert.strictEqual(Result.getOrThrow(yield* signProposal(phone, proposal.id)).status, 200)
      const removal = yield* asked(agent, "wide")
      const begun = yield* Effect.flatMap(vaultCall("bundle_remove.begin", { removal_id: removal.id }), decode(RemovalBegun))
      const named = begun.model.context.flatMap((line) => (line.label === "Machines that lose it" ? line.text.split(", ") : []))
      assert.sameMembers(named, machines)
    }).pipe(Effect.provide(worldLayer(new TestWorld("signed")))),
  )

  it.effect("names one version: a newer one, or a removal on the Bundles page, settles the request", () =>
    Effect.gen(function* () {
      const { browser, phone, agent } = yield* setupWorld
      yield* savedTemplate(agent, phone, "ops")
      const stale = yield* asked(agent, "ops")
      const open = yield* Effect.flatMap(vaultCall("bundle_remove.begin", { removal_id: stale.id }), decode(RemovalBegun))
      yield* savedTemplate(agent, phone, "ops", 1)
      const refused = yield* finish(phone, open)
      assert.strictEqual(refused.status, 409)
      assert.deepInclude(refused.body, { error: "template_stale" })
      assert.strictEqual(yield* statusOf(agent, stale.id), "expired")
      assert.strictEqual((yield* agentCall(agent, "GET", "/v1/agent/bundles/ops")).status, 200)

      const direct = yield* asked(agent, "ops")
      assert.strictEqual(direct.templateVersion, 2)
      assert.strictEqual((yield* browser.post(removeSavedTemplate, "/api/bundles/templates/remove", { name: "ops", version: 2 })).status, 200)
      assert.strictEqual(yield* statusOf(agent, direct.id), "removed")
    }).pipe(Effect.provide(worldLayer(new TestWorld("signed")))),
  )

  it.effect("a removal the proxy process committed before a crash is applied once at the next start, even past its deadline", () =>
    Effect.gen(function* () {
      const { phone, agent } = yield* setupWorld
      yield* savedTemplate(agent, phone, "ops")
      const removal = yield* asked(agent, "ops")
      const begun = yield* Effect.flatMap(vaultCall("bundle_remove.begin", { removal_id: removal.id }), decode(RemovalBegun))
      const assertion = yield* tap(phone, sha256Base64Url(begun.model.signed.change))
      const payload = JSON.stringify({
        change: begun.model.signed.change,
        nonce: begun.model.signed.nonce,
        removal_id: removal.id,
        signature: JSON.stringify(assertion),
        signer: { alg: -7, credential_id: assertion.id, kind: "approves only", public_key: "" },
      })
      const entry = {
        commit_id: "commit-1",
        commit_seq: "1",
        commit_class: "historic_decision",
        committed_fence_seq: "1",
        enforcement_generation: "1",
        op_kind: "bundle_remove.finish",
        passkey_id: assertion.id,
        device_id: null,
        payload_sha256: null,
        redo_payload_json: payload,
      } as const
      yield* TestClock.adjust(Duration.hours(25))
      assert.strictEqual(yield* statusOf(agent, removal.id), "expired")
      const { applyHistoricRedo } = yield* createGateStartupCallbacks()
      if (applyHistoricRedo === undefined) return assert.fail("no redo applier")
      // Another passkey's redo, a mismatched nonce, a mismatched digest, or a change that names another request applies nothing.
      assert.isTrue(Result.isFailure(yield* Effect.result(applyHistoricRedo({ ...entry, passkey_id: "someone-else" }))))
      const otherRequest = JSON.stringify({ ...JSON.parse(payload), removal_id: `bdr_${"Z".repeat(22)}` })
      assert.isTrue(Result.isFailure(yield* Effect.result(applyHistoricRedo({ ...entry, redo_payload_json: otherRequest }))))
      const wrongNonce = JSON.stringify({ ...JSON.parse(payload), nonce: "AAAAAAAAAAAAAAAAAAAAAA" })
      assert.isTrue(Result.isFailure(yield* Effect.result(applyHistoricRedo({ ...entry, redo_payload_json: wrongNonce }))))
      const wrongDigestChange = JSON.stringify({ ...JSON.parse(begun.model.signed.change), templateDigest: "0".repeat(64) })
      const wrongDigest = JSON.stringify({ ...JSON.parse(payload), change: wrongDigestChange })
      assert.isTrue(Result.isFailure(yield* Effect.result(applyHistoricRedo({ ...entry, redo_payload_json: wrongDigest }))))
      assert.strictEqual((yield* agentCall(agent, "GET", "/v1/agent/bundles/ops")).status, 200)
      yield* applyHistoricRedo(entry)
      yield* applyHistoricRedo(entry)
      assert.strictEqual(yield* statusOf(agent, removal.id), "removed")
      assert.strictEqual((yield* agentCall(agent, "GET", "/v1/agent/bundles/ops")).status, 404)
    }).pipe(Effect.provide(worldLayer(new TestWorld("signed")))),
  )

  it.effect("keeps to the machine's own templates and requests, and bounds the reason and the open requests", () =>
    Effect.gen(function* () {
      const { phone, agent } = yield* setupWorld
      const other = new TestAgent("desktop")
      for (const n of [1, 2, 3, 4, 5, 6]) yield* savedTemplate(agent, phone, `ops-${n}`)
      assert.strictEqual((yield* ask(other, "ops-1")).status, 404)
      assert.strictEqual((yield* ask(agent, "no-such")).status, 404)
      for (const reason of ["", " padded", "two\nlines", "x".repeat(201)]) {
        assert.strictEqual((yield* agentCall(agent, "POST", "/v1/agent/bundles/ops-1/removals", { reason })).status, 400, JSON.stringify(reason))
      }
      const mine = yield* asked(agent, "ops-1", "fw:abc:g_one/m_1")
      for (const [who, session] of [[other, undefined], [agent, "fw:abc:g_two/m_2"]] as const) {
        assert.strictEqual((yield* agentCall(who, "GET", `/v1/agent/bundles/removals/${mine.id}`, undefined, session)).status, 404)
        assert.strictEqual((yield* agentCall(who, "POST", `/v1/agent/bundles/removals/${mine.id}/withdraw`, undefined, session)).status, 404)
      }
      for (const n of [2, 3, 4, 5]) assert.strictEqual((yield* ask(agent, `ops-${n}`)).status, 201)
      assert.strictEqual((yield* ask(agent, "ops-6")).status, 429)
    }).pipe(Effect.provide(worldLayer(new TestWorld("signed")))),
  )

  it.effect("refuses non-commit transitions on a removal reserved in pending_commits while commit still succeeds", () =>
    Effect.gen(function* () {
      const { browser, phone, approvesOnly, agent } = yield* setupWorld
      yield* savedTemplate(agent, phone, "ops")
      const removal = yield* asked(agent, "ops")
      const sql = yield* SqlClient.SqlClient
      const now = yield* Clock.currentTimeMillis
      yield* sql`INSERT INTO pending_commits (
        commit_id, target_scope, commit_class, op_kind, payload_json, payload_sha256,
        passkey_id, enforcement_generation, state, created_at, expires_at
      ) VALUES (
        ${"cmt_bundle_rm_1"}, ${`bundle_remove:${removal.id}`}, 'historic_decision', 'bundle_remove.finish',
        '{}', ${"0".repeat(64)}, 'pk_test', 1, 'prepared', ${now}, ${now + 60_000}
      )`

      // rejectRemoval, withdrawRemoval, and replacing askRemoval all fail closed with 409.
      assert.strictEqual((yield* browser.post(rejectBundleRemoval, "/api/bundles/removals/reject", { removalId: removal.id })).status, 409)
      assert.strictEqual((yield* agentCall(agent, "POST", `/v1/agent/bundles/removals/${removal.id}/withdraw`)).status, 409)
      assert.strictEqual((yield* ask(agent, "ops", undefined, "A different reason")).status, 409)
      // Asking again with the same reason stays idempotent.
      const same = yield* ask(agent, "ops")
      assert.strictEqual(same.status, 200)
      assert.strictEqual((yield* decode(RemovalResp)(same)).id, removal.id)
      // expireOverdue skips the reserved removal even after its deadline.
      yield* TestClock.adjust(Duration.hours(25))
      assert.strictEqual(yield* statusOf(agent, removal.id), "pending")
      // Overdue-reserved askRemoval still refuses replacement (409) and keeps same-reason idempotent (200).
      assert.strictEqual((yield* ask(agent, "ops", undefined, "A different reason after deadline")).status, 409)
      const sameLate = yield* ask(agent, "ops")
      assert.strictEqual(sameLate.status, 200)
      assert.strictEqual((yield* decode(RemovalResp)(sameLate)).id, removal.id)

      // commitRemoval still completes cleanly and transitions the reserved row to 'removed'.
      const begun = yield* Effect.flatMap(vaultCall("bundle_remove.begin", { removal_id: removal.id }), decode(RemovalBegun))
      const done = yield* finish(approvesOnly, begun)
      assert.strictEqual(done.status, 200)
      assert.strictEqual(yield* statusOf(agent, removal.id), "removed")
    }).pipe(Effect.provide(worldLayer(new TestWorld("signed")))),
  )

  it.effect("expires overdue non-reserved removals inside askRemoval without hitting the unique pending index", () =>
    Effect.gen(function* () {
      const { phone, agent } = yield* setupWorld
      yield* savedTemplate(agent, phone, "ops")
      const first = yield* asked(agent, "ops", undefined, "Old reason")
      yield* TestClock.adjust(Duration.hours(25))
      // Call GrantBundles.askRemoval directly without an intervening expireOverdue call.
      const bundles = yield* GrantBundles
      const tmplOpt = yield* bundles.findActiveTemplate("ops")
      assert.isTrue(Option.isSome(tmplOpt))
      if (Option.isNone(tmplOpt)) return
      const res = yield* bundles.askRemoval({
        template: tmplOpt.value,
        agentId: agent.agentId,
        instanceId: null,
        displayHint: "fresh run",
        reason: "New reason",
      })
      assert.isTrue(Option.isSome(res))
      if (Option.isNone(res)) return
      assert.isTrue(res.value.created)
      assert.notStrictEqual(res.value.removal.id, first.id)
      assert.strictEqual(yield* statusOf(agent, first.id), "expired")
      assert.strictEqual(yield* statusOf(agent, res.value.removal.id), "pending")
    }).pipe(Effect.provide(worldLayer(new TestWorld("signed")))),
  )

  it.effect("expireOverdue skips pending proposals and activations reserved in pending_commits", () =>
    Effect.gen(function* () {
      const { phone, agent } = yield* setupWorld
      yield* savedTemplate(agent, phone, "ops")
      const propRes = yield* agentCall(agent, "POST", "/v1/agent/bundles/proposals", { name: "next-tpl", members: [labelMember("bug")] })
      const { proposal } = Schema.decodeUnknownSync(ProposalResp)(propRes.body)
      const act = Schema.decodeUnknownSync(ActivationResp)((yield* agentCall(agent, "POST", "/v1/agent/bundles/ops/requests", {})).body)
      const sql = yield* SqlClient.SqlClient
      const now = yield* Clock.currentTimeMillis
      yield* sql`INSERT INTO pending_commits (
        commit_id, target_scope, commit_class, op_kind, payload_json, payload_sha256,
        passkey_id, enforcement_generation, state, created_at, expires_at
      ) VALUES
        (${"cmt_bundle_tpl_1"}, ${`bundle_template:next-tpl`}, 'historic_decision', 'bundle_template.finish',
         '{}', ${"0".repeat(64)}, 'pk_test', 1, 'prepared', ${now}, ${now + 60_000}),
        (${"cmt_bundle_act_1"}, ${`bundle_activate:${act.id}`}, 'historic_decision', 'bundle_activate.finish',
         '{}', ${"0".repeat(64)}, 'pk_test', 1, 'prepared', ${now}, ${now + 60_000})`

      const bundles = yield* GrantBundles
      yield* TestClock.adjust(Duration.hours(25))
      yield* bundles.expireOverdue
      const foundProp = yield* bundles.findProposal(proposal.id)
      const foundAct = yield* bundles.findActivation(act.id)
      assert.strictEqual(Option.isSome(foundProp) ? foundProp.value.status : null, "pending")
      assert.strictEqual(Option.isSome(foundAct) ? foundAct.value.status : null, "pending")
    }).pipe(Effect.provide(worldLayer(new TestWorld("signed")))),
  )

  it.effect("removing a template expires pending activations, clears Waiting, and refuses staged activation commits", () =>
    Effect.gen(function* () {
      const { browser, phone, agent } = yield* setupWorld
      const bundles = yield* GrantBundles

      // Path 1: removal via /api/bundles/templates/remove
      yield* savedTemplate(agent, phone, "ops")
      const act1 = Schema.decodeUnknownSync(ActivationResp)((yield* agentCall(agent, "POST", "/v1/agent/bundles/ops/requests", {})).body)
      const begun1 = yield* Effect.flatMap(vaultCall("bundle_activate.begin", { activation_id: act1.id }), decode(BundleBegun))
      assert.strictEqual((yield* browser.post(removeSavedTemplate, "/api/bundles/templates/remove", { name: "ops", version: 1 })).status, 200)
      const found1 = yield* bundles.findActivation(act1.id)
      assert.strictEqual(Option.isSome(found1) ? found1.value.status : null, "expired")
      const wait1 = yield* decode(WaitingReply)(yield* browser.get(getWaiting, "/api/waiting"))
      assert.lengthOf(wait1.items.filter((i) => i.kind === "bundle_activate"), 0)

      // Finishing a ceremony begun before template removal fails closed with template_stale and mints zero grants.
      const finishStale = yield* vaultCall("bundle_activate.finish", {
        ceremony_id: begun1.ceremony_id,
        confirm_high_impact: true,
        assertion: yield* tap(phone, sha256Base64Url(begun1.model.signed.change)),
      })
      assert.strictEqual(finishStale.status, 409)
      assert.deepInclude(finishStale.body, { error: "template_stale" })
      assert.lengthOf(yield* bundles.memberGrantsFor(act1.id), 0)

      // Path 2: removal via bundle_remove.finish
      yield* savedTemplate(agent, phone, "ops-rm")
      const act2 = Schema.decodeUnknownSync(ActivationResp)((yield* agentCall(agent, "POST", "/v1/agent/bundles/ops-rm/requests", {})).body)
      const removal = yield* asked(agent, "ops-rm")
      const begunRm = yield* Effect.flatMap(vaultCall("bundle_remove.begin", { removal_id: removal.id }), decode(RemovalBegun))
      assert.strictEqual((yield* finish(phone, begunRm)).status, 200)
      const found2 = yield* bundles.findActivation(act2.id)
      assert.strictEqual(Option.isSome(found2) ? found2.value.status : null, "expired")
      const wait2 = yield* decode(WaitingReply)(yield* browser.get(getWaiting, "/api/waiting"))
      assert.lengthOf(wait2.items.filter((i) => i.kind === "bundle_activate"), 0)

      // Direct commitActivation on a reserved pending activation whose template was removed also fails with template_stale.
      yield* savedTemplate(agent, phone, "ops-direct")
      const act3 = Schema.decodeUnknownSync(ActivationResp)((yield* agentCall(agent, "POST", "/v1/agent/bundles/ops-direct/requests", {})).body)
      const sql = yield* SqlClient.SqlClient
      const now = yield* Clock.currentTimeMillis
      yield* sql`INSERT INTO pending_commits (
        commit_id, target_scope, commit_class, op_kind, payload_json, payload_sha256,
        passkey_id, enforcement_generation, state, created_at, expires_at
      ) VALUES (
        ${"cmt_bundle_act_stale"}, ${`bundle_activate:${act3.id}`}, 'historic_decision', 'bundle_activate.finish',
        '{}', ${"0".repeat(64)}, 'pk_test', 1, 'prepared', ${now}, ${now + 60_000}
      )`
      // Direct removeTemplate is now blocked (409) while a pending activation is reserved.
      assert.strictEqual((yield* browser.post(removeSavedTemplate, "/api/bundles/templates/remove", { name: "ops-direct", version: 1 })).status, 409)
      // Even if the template row becomes inactive underneath a reserved pending activation, commitActivation fails closed with template_stale.
      yield* sql`UPDATE grant_bundle_templates SET status = 'removed', removed_at = ${now}, removed_by = 'test' WHERE name = 'ops-direct' AND version = 1`
      const act3Row = yield* bundles.findActivation(act3.id)
      assert.strictEqual(Option.isSome(act3Row) ? act3Row.value.status : null, "pending")
      const directErr = yield* Effect.result(
        bundles.commitActivation({
          activationId: act3.id,
          members: Option.isSome(act3Row) ? act3Row.value.members : [],
          signer: { alg: -7, credentialId: "pk_test", kind: "unlocks", publicKey: "" },
          nonce: "AAAAAAAAAAAAAAAAAAAAAA",
          signature: "{}",
          now,
        }),
      )
      assert.isTrue(Result.isFailure(directErr))
      if (Result.isFailure(directErr)) {
        assert.strictEqual(directErr.failure.code, "template_stale")
      }
      assert.lengthOf(yield* bundles.memberGrantsFor(act3.id), 0)
    }).pipe(Effect.provide(worldLayer(new TestWorld("signed")))),
  )

  it.effect("superseding a template expires pending removals and activations for the superseded version", () =>
    Effect.gen(function* () {
      const { browser, phone, agent } = yield* setupWorld
      const bundles = yield* GrantBundles
      yield* savedTemplate(agent, phone, "ops")
      const pendingAct = Schema.decodeUnknownSync(ActivationResp)((yield* agentCall(agent, "POST", "/v1/agent/bundles/ops/requests", {})).body)
      const pendingRm = yield* asked(agent, "ops")
      assert.lengthOf(yield* waitingRemovals(browser), 1)
      const beforeWait = yield* decode(WaitingReply)(yield* browser.get(getWaiting, "/api/waiting"))
      assert.lengthOf(beforeWait.items.filter((i) => i.kind === "bundle_activate"), 1)

      yield* savedTemplate(agent, phone, "ops", 1)

      const foundAct = yield* bundles.findActivation(pendingAct.id)
      const foundRm = yield* bundles.findRemoval(pendingRm.id)
      assert.strictEqual(Option.isSome(foundAct) ? foundAct.value.status : null, "expired")
      assert.strictEqual(Option.isSome(foundRm) ? foundRm.value.status : null, "expired")
      const afterWait = yield* decode(WaitingReply)(yield* browser.get(getWaiting, "/api/waiting"))
      assert.lengthOf(afterWait.items.filter((i) => i.kind === "bundle_activate" || i.kind === "bundle_remove"), 0)
    }).pipe(Effect.provide(worldLayer(new TestWorld("signed")))),
  )

  it("maps bundle_template.finish, bundle_activate.finish, and bundle_remove.finish under historic_decision", () => {
    for (const opKind of ["bundle_template.finish", "bundle_activate.finish", "bundle_remove.finish"] as const) {
      assert.deepStrictEqual(expectedCommitPurposeForOpKind("historic_decision", opKind), {
        relayName: opKind,
        purpose: `relay.finish:${opKind}`,
        scopedDeny: false,
      })
      assert.isUndefined(expectedCommitPurposeForOpKind("live_publication", opKind))
    }
  })

  it.effect("guards proposals, activations, template removal, blocks, and inactive-template expiry against pending_commits", () =>
    Effect.gen(function* () {
      const { browser, phone, agent } = yield* setupWorld
      const bundles = yield* GrantBundles
      const sql = yield* SqlClient.SqlClient
      const now = yield* Clock.currentTimeMillis
      const insertCommit = (commitId: string, scope: string, opKind: string) =>
        sql`INSERT INTO pending_commits (
          commit_id, target_scope, commit_class, op_kind, payload_json, payload_sha256,
          passkey_id, enforcement_generation, state, created_at, expires_at
        ) VALUES (
          ${commitId}, ${scope}, 'historic_decision', ${opKind}, '{}', ${"0".repeat(64)},
          'pk_test', 1, 'prepared', ${now}, ${now + 60_000}
        )`

      // Proposal reservation guards (withdrawProposal, rejectProposal, removeSavedTemplate, revokeForBlockInTx).
      const propRes = yield* agentCall(agent, "POST", "/v1/agent/bundles/proposals", { name: "prop-guard", members: [labelMember("bug")] })
      const { proposal: reservedProp } = Schema.decodeUnknownSync(ProposalResp)(propRes.body)
      yield* insertCommit("cmt_prop_guard", "bundle_template:prop-guard", "bundle_template.finish")
      assert.strictEqual((yield* agentCall(agent, "POST", `/v1/agent/bundles/proposals/${reservedProp.id}/withdraw`)).status, 409)
      assert.strictEqual((yield* browser.post(rejectBundleProposal, "/api/bundles/proposals/reject", { proposalId: reservedProp.id })).status, 409)

      // Active template + activation + removal reservation guards.
      yield* savedTemplate(agent, phone, "act-guard")
      const act = Schema.decodeUnknownSync(ActivationResp)((yield* agentCall(agent, "POST", "/v1/agent/bundles/act-guard/requests", {})).body)
      yield* insertCommit("cmt_act_guard", `bundle_activate:${act.id}`, "bundle_activate.finish")
      assert.strictEqual((yield* agentCall(agent, "POST", `/v1/agent/bundles/activations/${act.id}/withdraw`)).status, 409)
      assert.strictEqual((yield* browser.post(denyBundleActivation, "/api/bundles/activations/deny", { activationId: act.id })).status, 409)
      // removeSavedTemplate refuses while a pending activation for that template version is reserved.
      assert.strictEqual((yield* browser.post(removeSavedTemplate, "/api/bundles/templates/remove", { name: "act-guard", version: 1 })).status, 409)

      // removeSavedTemplate also refuses while a bundle_template:<name> commit is reserved.
      yield* insertCommit("cmt_tpl_guard_live", "bundle_template:act-guard", "bundle_template.finish")
      assert.strictEqual((yield* browser.post(removeSavedTemplate, "/api/bundles/templates/remove", { name: "act-guard", version: 1 })).status, 409)

      // revokeForBlockInTx skips reserved pending proposal/activation/removal, while still settling unreserved rows.
      yield* savedTemplate(agent, phone, "blk-unreserved")
      const unresAct = Schema.decodeUnknownSync(ActivationResp)((yield* agentCall(agent, "POST", "/v1/agent/bundles/blk-unreserved/requests", {})).body)
      const rmReserved = yield* asked(agent, "act-guard")
      const rmUnreserved = yield* asked(agent, "blk-unreserved")
      yield* insertCommit("cmt_rm_blk", `bundle_remove:${rmReserved.id}`, "bundle_remove.finish")

      yield* bundles.revokeForBlockInTx({ agentId: agent.agentId, instanceId: null, groupId: null, now })
      assert.strictEqual(Option.isSome(yield* bundles.findProposal(reservedProp.id)) ? (yield* bundles.findProposal(reservedProp.id)).pipe(Option.getOrThrow).status : null, "pending")
      assert.strictEqual(Option.getOrThrow(yield* bundles.findActivation(act.id)).status, "pending")
      assert.strictEqual(Option.getOrThrow(yield* bundles.findRemoval(rmReserved.id)).status, "pending")
      assert.strictEqual(Option.getOrThrow(yield* bundles.findActivation(unresAct.id)).status, "denied")
      assert.strictEqual(Option.getOrThrow(yield* bundles.findRemoval(rmUnreserved.id)).status, "rejected")

      // expireOverdue expires unreserved pending activations whose template is no longer active, while skipping reserved ones.
      yield* savedTemplate(agent, phone, "inactive-exp")
      const actInactive = Schema.decodeUnknownSync(ActivationResp)((yield* agentCall(agent, "POST", "/v1/agent/bundles/inactive-exp/requests", {})).body)
      yield* sql`UPDATE grant_bundle_templates SET status = 'removed', removed_at = ${now}, removed_by = 'test' WHERE name = 'inactive-exp' AND version = 1`
      yield* bundles.expireOverdue
      assert.strictEqual(Option.getOrThrow(yield* bundles.findActivation(actInactive.id)).status, "expired")
      assert.strictEqual(Option.getOrThrow(yield* bundles.findActivation(act.id)).status, "pending")
    }).pipe(Effect.provide(worldLayer(new TestWorld("signed")))),
  )

  it.effect("bundle_template.finish and bundle_activate.finish historic redo handlers enforce invariants and replay idempotently", () =>
    Effect.gen(function* () {
      const { phone, approvesOnly, agent } = yield* setupWorld
      const bundles = yield* GrantBundles
      const { applyHistoricRedo } = yield* createGateStartupCallbacks()
      if (applyHistoricRedo === undefined) return assert.fail("no redo applier")

      // 1. bundle_template.finish redo
      const propRes = yield* agentCall(agent, "POST", "/v1/agent/bundles/proposals", { name: "redo-ops", members: [labelMember("bug")] })
      const { proposal } = Schema.decodeUnknownSync(ProposalResp)(propRes.body)
      const begunTpl = yield* Effect.flatMap(vaultCall("bundle_template.begin", { proposal_id: proposal.id }), decode(BundleBegun))
      const tplAssertion = yield* tap(phone, sha256Base64Url(begunTpl.model.signed.change))
      const tplDigest = sha256Hex(begunTpl.model.signed.change)
      const decidedAt = yield* Clock.currentTimeMillis
      const tplPayload = JSON.stringify({
        change: begunTpl.model.signed.change,
        decided_at: decidedAt,
        name: "redo-ops",
        nonce: begunTpl.model.signed.nonce,
        proposal_id: proposal.id,
        signature: JSON.stringify(tplAssertion),
        signer: { alg: -7, credential_id: tplAssertion.id, kind: "unlocks", public_key: "" },
        template_digest: tplDigest,
        version: 1,
      })
      const tplEntry = {
        commit_id: "cmt_tpl_redo_1",
        commit_seq: "1",
        commit_class: "historic_decision",
        committed_fence_seq: "1",
        enforcement_generation: "1",
        op_kind: "bundle_template.finish",
        passkey_id: tplAssertion.id,
        device_id: null,
        payload_sha256: null,
        redo_payload_json: tplPayload,
      } as const

      // Rejects approves-only signer, mismatched digest, mismatched proposal_id, and mismatched nonce.
      const approvesOnlyTpl = JSON.stringify({
        ...JSON.parse(tplPayload),
        signer: { alg: -7, credential_id: tplAssertion.id, kind: "approves only", public_key: "" },
      })
      assert.isTrue(Result.isFailure(yield* Effect.result(applyHistoricRedo({ ...tplEntry, redo_payload_json: approvesOnlyTpl }))))
      const badDigestTpl = JSON.stringify({ ...JSON.parse(tplPayload), template_digest: "0".repeat(64) })
      assert.isTrue(Result.isFailure(yield* Effect.result(applyHistoricRedo({ ...tplEntry, redo_payload_json: badDigestTpl }))))
      const badPropTpl = JSON.stringify({ ...JSON.parse(tplPayload), proposal_id: `bdp_${"Z".repeat(22)}` })
      assert.isTrue(Result.isFailure(yield* Effect.result(applyHistoricRedo({ ...tplEntry, redo_payload_json: badPropTpl }))))
      const badNonceTpl = JSON.stringify({ ...JSON.parse(tplPayload), nonce: "AAAAAAAAAAAAAAAAAAAAAA" })
      assert.isTrue(Result.isFailure(yield* Effect.result(applyHistoricRedo({ ...tplEntry, redo_payload_json: badNonceTpl }))))
      assert.isTrue(Option.isNone(yield* bundles.findTemplateVersion("redo-ops", 1)))

      // Applies once and replays idempotently.
      const firstTplOut = yield* applyHistoricRedo(tplEntry)
      if (firstTplOut?.resultJson === undefined || firstTplOut.resultJson === null) return assert.fail("expected redo result")
      assert.deepStrictEqual(JSON.parse(firstTplOut.resultJson), {
        ok: true,
        name: "redo-ops",
        version: 1,
        template_digest: tplDigest,
      })
      assert.isTrue(Option.isSome(yield* bundles.findTemplateVersion("redo-ops", 1)))
      const secondTplOut = yield* applyHistoricRedo(tplEntry)
      if (secondTplOut?.resultJson === undefined || secondTplOut.resultJson === null) return assert.fail("expected redo result")
      assert.strictEqual(secondTplOut.resultJson, firstTplOut.resultJson)

      // 2. bundle_activate.finish redo
      const act = Schema.decodeUnknownSync(ActivationResp)((yield* agentCall(agent, "POST", "/v1/agent/bundles/redo-ops/requests", {})).body)
      const begunAct = yield* Effect.flatMap(vaultCall("bundle_activate.begin", { activation_id: act.id }), decode(BundleBegun))
      const actAssertion = yield* tap(approvesOnly, sha256Base64Url(begunAct.model.signed.change))
      const actDecidedAt = yield* Clock.currentTimeMillis
      const actPayload = JSON.stringify({
        activation_id: act.id,
        change: begunAct.model.signed.change,
        decided_at: actDecidedAt,
        nonce: begunAct.model.signed.nonce,
        policy_snapshots: [],
        signature: JSON.stringify(actAssertion),
        signer: { alg: -7, credential_id: actAssertion.id, kind: "approves only", public_key: "" },
        template_digest: tplDigest,
        template_name: "redo-ops",
        template_version: 1,
      })
      const actEntry = {
        commit_id: "cmt_act_redo_1",
        commit_seq: "2",
        commit_class: "historic_decision",
        committed_fence_seq: "2",
        enforcement_generation: "1",
        op_kind: "bundle_activate.finish",
        passkey_id: actAssertion.id,
        device_id: null,
        payload_sha256: null,
        redo_payload_json: actPayload,
      } as const

      // Rejects signer mismatch and tampered activation_id / nonce / template_digest.
      assert.isTrue(Result.isFailure(yield* Effect.result(applyHistoricRedo({ ...actEntry, passkey_id: "someone-else" }))))
      assert.isTrue(
        Result.isFailure(
          yield* Effect.result(
            applyHistoricRedo({
              ...actEntry,
              redo_payload_json: JSON.stringify({ ...JSON.parse(actPayload), activation_id: `bda_${"Z".repeat(22)}` }),
            }),
          ),
        ),
      )
      assert.isTrue(
        Result.isFailure(
          yield* Effect.result(
            applyHistoricRedo({
              ...actEntry,
              redo_payload_json: JSON.stringify({ ...JSON.parse(actPayload), template_digest: "0".repeat(64) }),
            }),
          ),
        ),
      )

      // Refuses to mint grants if the template was removed before redo replay.
      const sql = yield* SqlClient.SqlClient
      yield* sql`UPDATE grant_bundle_templates SET status = 'removed', removed_at = ${actDecidedAt}, removed_by = 'test' WHERE name = 'redo-ops' AND version = 1`
      assert.isTrue(Result.isFailure(yield* Effect.result(applyHistoricRedo(actEntry))))
      assert.lengthOf(yield* bundles.memberGrantsFor(act.id), 0)

      // Restore template to active, apply once, and verify idempotent replay.
      yield* sql`UPDATE grant_bundle_templates SET status = 'active', removed_at = NULL, removed_by = NULL WHERE name = 'redo-ops' AND version = 1`
      const firstActOut = yield* applyHistoricRedo(actEntry)
      if (firstActOut?.resultJson === undefined || firstActOut.resultJson === null) return assert.fail("expected redo result")
      const firstActJson = Schema.decodeUnknownSync(
        Schema.Struct({
          ok: Schema.Literal(true),
          activation_id: Schema.String,
          grant_ids: Schema.Array(Schema.String),
          already_allowed_count: Schema.Int,
        }),
      )(JSON.parse(firstActOut.resultJson))
      assert.strictEqual(firstActJson.activation_id, act.id)
      assert.lengthOf(firstActJson.grant_ids, 1)
      const secondActOut = yield* applyHistoricRedo(actEntry)
      if (secondActOut?.resultJson === undefined || secondActOut.resultJson === null) return assert.fail("expected redo result")
      assert.strictEqual(secondActOut.resultJson, firstActOut.resultJson)
    }).pipe(Effect.provide(worldLayer(new TestWorld("signed")))),
  )
})

describe("Cloudflare members that name a target before it exists", () => {
  beforeEach(() => testCloudflare.reset())

  const limit = { minutes: 15, uses: 5 }
  const member = (action: string, targets: Record<string, string>) => ({
    gate: "cloudflare",
    scope: { action, width: "anyOperation", targets: { account: cfAccount, ...targets } },
    defaultLimit: limit,
    maxLimit: limit,
  })

  it.effect("one activation lets a prefix's deploys, the app's create and the domain's attach through, and no neighbour", () =>
    Effect.gen(function* () {
      const { browser, phone, agent } = yield* setupWorld
      const refused = yield* agentCall(agent, "POST", "/v1/agent/bundles/proposals", { name: "cf-wide", members: [member("worker.deploy", { resource: "worker/*" })] })
      assert.strictEqual(refused.status, 409)
      assert.include(JSON.stringify(refused.body), "worker/<prefix>*")

      const proposed = yield* agentCall(agent, "POST", "/v1/agent/bundles/proposals", {
        name: "cf-app",
        members: [
          member("worker.deploy", { resource: "worker/app-*" }),
          member("access.app_write", { resource: "access/app-admin" }),
          member("worker.route_write", { resource: "worker/app-admin", zone: "example.com" }),
        ],
      })
      assert.strictEqual(proposed.status, 201, JSON.stringify(proposed.body))
      const { proposal } = yield* decode(ProposalResp)(proposed)
      assert.strictEqual(Result.getOrThrow(yield* signProposal(phone, proposal.id)).status, 200)
      const act = yield* decode(ActivationResp)(yield* agentCall(agent, "POST", "/v1/agent/bundles/cf-app/requests", {}))
      assert.strictEqual(Result.getOrThrow(yield* activateWith(phone, act.id)).status, 200)

      const decide = (sent: Parameters<typeof cloudflareCall>[0]) =>
        Effect.gen(function* () {
          const call = cloudflareCall(sent, { agentId: "laptop" })
          const { outcome } = yield* cloudflareFlow.decide(call, new AbortController().signal)
          return (yield* cloudflareFlow.answer(call, outcome)).decision
        })
      const deploy = (script: string) =>
        decide({ method: "PUT", url: `${A}/workers/scripts/${script}`, body: form([metadata({ main_module: "index.js", bindings: [] }), module]), headers: formHeaders })
      const createApp = (name: string) => decide({ method: "POST", url: `${A}/access/apps`, body: { name, type: "self_hosted", domain: "admin.example.com" } })
      const attach = (service: string) => decide({ method: "PUT", url: `${A}/workers/domains`, body: { service, hostname: "admin.example.com", zone_id: cfZone } })

      assert.deepStrictEqual([yield* deploy("app-site"), yield* deploy("app-admin"), yield* createApp("app-admin"), yield* attach("app-admin")], ["allow", "allow", "allow", "allow"])
      // Each neighbour opens an approval of its own; none of the four calls above did.
      for (const neighbour of [deploy("other-site"), createApp("app-other"), attach("app-site")]) yield* Effect.forkChild(neighbour)
      const asked = yield* untilListened(
        Effect.map(queue(browser), (q) => {
          const summaries = q.agents.flatMap((x) => x.approvals.map((p) => p.summary))
          return summaries.length >= 3 ? Option.some(summaries.toSorted()) : Option.none()
        }),
      )
      assert.lengthOf(asked, 3)
      for (const [i, name] of ["access/app-other", "worker/other-site", "worker/app-site"].entries()) assert.include(asked[i], name)
      const live = yield* (yield* testCloudflareGate.grants).live(yield* Clock.currentTimeMillis)
      assert.deepStrictEqual(Object.fromEntries(live.map((g) => [g.grant.scope.action, g.grant.used])), { "worker.deploy": 2, "access.app_write": 1, "worker.route_write": 1 })
    }).pipe(Effect.provide(worldLayer(new TestWorld("signed"), undefined, withCloudflareGate))),
  )

  it.effect("#410: a member that names a zone and no resource covers its rulesets and settings, and replacing one request with it needs the widening confirmed", () =>
    Effect.gen(function* () {
      const { browser, phone, agent } = yield* setupWorld
      const decide = (sent: Parameters<typeof cloudflareCall>[0]) =>
        Effect.gen(function* () {
          const call = cloudflareCall(sent, { agentId: "laptop" })
          const { outcome } = yield* cloudflareFlow.decide(call, new AbortController().signal)
          return (yield* cloudflareFlow.answer(call, outcome)).decision
        })
      const Z = `https://api.cloudflare.com/client/v4/zones/${cfZone}`
      const ruleset = { method: "PUT", url: `${Z}/rulesets/rs_1`, body: { rules: [] } }
      const asking = (count: number) =>
        untilListened(
          Effect.map(queue(browser), (q) => {
            const approvals = q.agents.flatMap((x) => x.approvals)
            return approvals.length >= count ? Option.some(approvals) : Option.none()
          }),
        )
      yield* Effect.forkChild(decide(ruleset))
      const [waiting] = yield* asking(1)

      const over = yield* agentCall(agent, "POST", "/v1/agent/bundles/proposals", {
        name: "cf-zone",
        members: [{ ...member("zone.settings_write", { zone: "example.com" }), defaultLimit: { minutes: 60, uses: 20 }, maxLimit: { minutes: 60, uses: 20 } }],
      })
      assert.strictEqual(over.status, 409)
      assert.include(JSON.stringify(over.body), "15 min, 20 uses")
      const proposed = yield* agentCall(agent, "POST", "/v1/agent/bundles/proposals", {
        name: "cf-zone",
        replacesApprovalIds: [waiting?.id],
        members: [member("security.write", { zone: "example.com" }), member("dns.settings_write", { zone: "example.com" })],
      })
      assert.strictEqual(proposed.status, 201, JSON.stringify(proposed.body))
      const { proposal } = yield* decode(ProposalResp)(proposed)

      // The vault page says how far each member reaches, and repeats the action's loophole.
      const begun = yield* vaultCall("bundle_template.begin", { proposal_id: proposal.id })
      assert.strictEqual(begun.status, 200)
      const { ceremony_id, model } = yield* decode(
        Schema.Struct({
          ceremony_id: Schema.String,
          model: Schema.Struct({ signed: Schema.Struct({ change: Schema.String }), context: Schema.Array(Schema.Struct({ label: Schema.String, text: Schema.String, tone: Schema.String })) }),
        }),
      )(begun)
      assert.deepStrictEqual(
        model.context.filter((line) => line.label === "Wide reach").map((line) => [line.text, line.tone]),
        [
          [`A grant covers dns.settings_write (any operation) on any DNS setting in every zone named example.com in account ${cfAccount}.`, "warning"],
          [`A grant covers security.write (any operation) on every security setting and ruleset in every zone named example.com in account ${cfAccount}.`, "warning"],
        ],
      )
      assert.isTrue(model.context.some((line) => line.label === "Widened scope"))
      assert.include(model.signed.change, "A change can turn a protection off for every visitor.")
      const finish = (confirmed: object, ceremonyId: string, change: string) =>
        Effect.flatMap(tap(phone, sha256Base64Url(change)), (assertion) =>
          vaultCall("bundle_template.finish", { ceremony_id: ceremonyId, confirm_loosening: true, confirm_high_impact: true, ...confirmed, assertion }),
        )
      const unconfirmed = yield* finish({}, ceremony_id, model.signed.change)
      assert.strictEqual(unconfirmed.status, 409)
      assert.include(JSON.stringify(unconfirmed.body), "escalation_unconfirmed")
      const again = yield* decode(BundleBegun)(yield* vaultCall("bundle_template.begin", { proposal_id: proposal.id }))
      assert.strictEqual((yield* finish({ confirm_escalation: true }, again.ceremony_id, again.model.signed.change)).status, 200)

      const act = yield* decode(ActivationResp)(yield* agentCall(agent, "POST", "/v1/agent/bundles/cf-zone/requests", {}))
      const actBegun = yield* decode(
        Schema.Struct({
          model: Schema.Struct({ context: Schema.Array(Schema.Struct({ label: Schema.String, text: Schema.String, tone: Schema.String })) }),
        }),
      )(yield* vaultCall("bundle_activate.begin", { activation_id: act.id }))
      assert.deepStrictEqual(
        actBegun.model.context.filter((line) => line.label === "Wide reach").map((line) => [line.text, line.tone]),
        [
          [`A grant covers dns.settings_write (any operation) on any DNS setting in every zone named example.com in account ${cfAccount}.`, "warning"],
          [`A grant covers security.write (any operation) on every security setting and ruleset in every zone named example.com in account ${cfAccount}.`, "warning"],
        ],
      )
      assert.strictEqual(Result.getOrThrow(yield* activateWith(phone, act.id)).status, 200)
      const before = (yield* queue(browser)).agents.flatMap((x) => x.approvals).length
      const answers = [
        yield* decide(ruleset),
        yield* decide({ method: "PATCH", url: `${Z}/settings/security_header`, body: { value: { strict_transport_security: { enabled: true } } } }),
        yield* decide({ method: "PATCH", url: `${Z}/dnssec`, body: { status: "active" } }),
      ]
      assert.deepStrictEqual(answers, ["allow", "allow", "allow"])
      const live = yield* (yield* testCloudflareGate.grants).live(yield* Clock.currentTimeMillis)
      assert.deepStrictEqual(Object.fromEntries(live.map((g) => [g.grant.scope.action, g.grant.used])), { "security.write": 2, "dns.settings_write": 1 })

      // Invisible characters in a proposed zone name stay visible in the Wide reach warning line.
      const bidi = yield* decode(ProposalResp)(
        yield* agentCall(agent, "POST", "/v1/agent/bundles/proposals", {
          name: "cf-bidi",
          members: [member("security.write", { zone: "example.com\u202e" })],
        }),
      )
      const bidiBegun = yield* decode(
        Schema.Struct({
          model: Schema.Struct({ context: Schema.Array(Schema.Struct({ label: Schema.String, text: Schema.String, tone: Schema.String })) }),
        }),
      )(yield* vaultCall("bundle_template.begin", { proposal_id: bidi.proposal.id }))
      assert.include(bidiBegun.model.context.find((line) => line.label === "Wide reach")?.text ?? "", "example.com⟨U+202E⟩")

      // Another kind of protection, and another action, still ask.
      for (const sent of [
        { method: "DELETE", url: `${Z}/firewall/access_rules/rules/r_1` },
        { method: "PATCH", url: `${Z}/settings/brotli`, body: { value: "on" } },
      ]) yield* Effect.forkChild(decide(sent))
      assert.lengthOf(yield* asking(before + 2), before + 2)
    }).pipe(Effect.provide(worldLayer(new TestWorld("signed"), undefined, withCloudflareGate))),
  )

  it("evaluates a zone width as the strictest of the targets it covers", () => {
    const zoned = { zoneId: cfZone, zone: "example.com" }
    const wide = (action: string, width: string, targets: Record<string, string>) => ({ ...member(action, { ...zoned, ...targets }).scope, width })
    const modeOf = (scope: ReturnType<typeof wide>, ...rules: CloudflarePolicy["rules"]) =>
      evaluateScopeMode("cloudflare", { ...cloudflareDefaultPolicy, rules: [...cloudflareDefaultPolicy.rules, ...rules] }, "laptop", scope)
    const prefix = wide("dns.record_delete", "recordPrefix", { resource: "record/pr-*", recordType: "A" })
    const records = wide("dns.record_delete", "anyInZone", { resource: "record/*", recordType: "A" })
    const deny = { action: "dns.record_delete", mode: "deny" } as const
    assert.strictEqual(modeOf(prefix), "ask")
    assert.strictEqual(modeOf(prefix, { ...deny, resource: "record/pr-prod.example.com" }), "deny")
    assert.strictEqual(modeOf(prefix, { ...deny, resource: "record/pr-prod*" }), "deny")
    assert.strictEqual(modeOf(prefix, { ...deny, resource: "record/pr-*" }, { action: "dns.record_delete", resource: "record/pr-~", mode: "allow" }), "deny")
    assert.strictEqual(modeOf(prefix, { ...deny, resource: "record/api.example.com" }), "ask")
    assert.strictEqual(modeOf(prefix, { ...deny, resource: "record/pr-prod*", zone: "example.org" }), "ask")
    assert.strictEqual(modeOf(prefix, { ...deny, when: { recordType: "TXT" } }), "ask")
    assert.strictEqual(modeOf(records, { ...deny, resource: "record/api.example.com" }), "deny")
    assert.strictEqual(modeOf(records, { ...deny, resource: "record/api.example.org" }), "ask")
    assert.strictEqual(modeOf(records, { ...deny, resource: "record/example.com" }), "deny")
    assert.strictEqual(modeOf(records, { action: "dns.record_delete", zone: "example.com", mode: "allow" }), "allow")
    const settings = wide("security.write", "anyInZone", { resource: "setting/*" })
    const rulesets = wide("security.write", "anyInZone", { resource: "ruleset*" })
    const denySsl = { action: "security.write", resource: "setting/ssl", mode: "deny" } as const
    assert.deepStrictEqual([modeOf(settings), modeOf(settings, denySsl), modeOf(rulesets, denySsl)], ["ask", "deny", "ask"])
    assert.strictEqual(modeOf(rulesets, { action: "security.write", resource: "ruleset-phase/*", mode: "deny" }), "deny")
    // Both kinds at once, and a member that leaves the resource out, take the strictest rule on either kind.
    const bare = (action: string) => ({ ...wide(action, "anyOperation", {}), targets: { account: cfAccount, zone: "example.com" } })
    for (const scope of [wide("security.write", "anyInZone", { resource: "*" }), bare("security.write")]) {
      assert.strictEqual(modeOf(scope), "ask")
      assert.strictEqual(modeOf(scope, denySsl), "deny")
      assert.strictEqual(modeOf(scope, { action: "security.write", resource: "ruleset/waf", mode: "deny" }), "deny")
      assert.strictEqual(modeOf(scope, { action: "security.write", resource: "s*", mode: "deny" }), "deny")
      assert.strictEqual(modeOf(scope, { action: "security.write", resource: "r*", mode: "deny" }), "deny")
      assert.strictEqual(modeOf(scope, { action: "security.write", resource: "firewall-rule/x", mode: "deny" }), "ask")
      const allow = { action: "security.write", zone: "example.com", mode: "allow" } as const
      assert.strictEqual(modeOf(scope, allow), "allow")
      assert.strictEqual(modeOf(scope, allow, { action: "security.write", zone: "example.com", resource: "ruleset/waf", mode: "ask" }), "ask")
    }
    for (const scope of [wide("dns.settings_write", "anyInZone", { resource: "*" }), bare("dns.settings_write")]) {
      assert.deepStrictEqual([modeOf(scope), modeOf(scope, { action: "dns.settings_write", zone: "example.com", mode: "deny" })], ["ask", "deny"])
    }
    assert.strictEqual(modeOf(bare("zone.settings_write"), { action: "zone.settings_write", resource: "setting/brotli", mode: "deny" }), "deny")
  })

  it("evaluates a prefix as the strictest of the Workers it covers", () => {
    const scope = member("worker.deploy", { resource: "worker/app-*" }).scope
    const mode = (...rules: CloudflarePolicy["rules"]) => evaluateScopeMode("cloudflare", { ...cloudflareDefaultPolicy, rules: [...cloudflareDefaultPolicy.rules, ...rules] }, "laptop", scope)
    const allow = { action: "worker.deploy", account: cfAccount, resource: "worker/app-*", mode: "allow" } as const
    const maxWorker = `worker/app-${"x".repeat(124)}`
    assert.strictEqual(mode(), "ask")
    assert.strictEqual(mode(allow), "allow")
    assert.strictEqual(mode(allow, { action: "worker.deploy", resource: "worker/app-admin", mode: "ask" }), "ask")
    assert.strictEqual(mode(allow, { action: "worker.deploy", resource: "worker/app-prod*", mode: "deny" }), "deny")
    assert.strictEqual(mode(allow, { action: "worker.deploy", resource: `${maxWorker}*`, mode: "deny" }), "deny")
    assert.strictEqual(mode({ action: "worker.deploy", resource: "worker/other", mode: "deny" }), "ask")

    // An unknown-zone worker.route_write member fails closed on zone-scoped deny rules and never matches zone-scoped allow rules.
    const unknownZoneRoute = member("worker.route_write", { resource: "worker/app-*", zone: "(unknown)" }).scope
    const routeMode = (...rules: CloudflarePolicy["rules"]) =>
      evaluateScopeMode("cloudflare", { ...cloudflareDefaultPolicy, rules: [...cloudflareDefaultPolicy.rules, ...rules] }, "laptop", unknownZoneRoute)
    assert.strictEqual(routeMode({ action: "worker.route_write", account: cfAccount, zone: "prod.example.com", mode: "deny" }), "deny")
    assert.strictEqual(
      routeMode(
        { action: "worker.route_write", account: cfAccount, resource: "worker/app-*", mode: "allow" },
        { action: "worker.route_write", account: cfAccount, zone: "prod.example.com", mode: "deny" },
      ),
      "deny",
    )
    assert.strictEqual(routeMode({ action: "worker.route_write", account: cfAccount, resource: "worker/app-*", zone: "example.com", mode: "allow" }), "ask")
    assert.strictEqual(routeMode({ action: "worker.route_write", account: cfAccount, resource: "worker/app-*", mode: "allow" }), "allow")
  })
})

describe("an AWS member's key pair", () => {
  beforeEach(() => testAws.reset())

  const key = (id: string, stamp: string): ProxyCredential => ({ id, gate: "aws", group: "", label: "", stamp, agents: ["laptop"] })
  const secondStamp = "6b".repeat(16)

  it.effect("a bundle grant keeps the one mapped key the machine holds, and covers no other; two mapped keys are refused", () => {
    const world = new TestWorld("signed")
    return Effect.gen(function* () {
      const { browser, phone, approvesOnly, agent } = yield* setupWorld
      const signAws = (base: number | null, credentials: ReadonlyArray<string>) =>
        Effect.gen(function* () {
          const policy = { ...awsPolicy, credentials: credentials.map((credential) => ({ credential, account: awsAccount })) }
          const regions = Object.fromEntries(credentials.map((c) => [c, "us-east-1"]))
          const draft = yield* browser.post(createPolicyDraft, "/api/policy/drafts", { gate: "aws", base, policy, regions })
          assert.strictEqual((yield* signDraft(phone, draft, true)).status, 200)
        })
      testAws.answer = (id) => callerIdentity(awsAccount, id === "aws-second" ? secondStamp : awsStamp)
      yield* signAws(null, ["aws-main"])

      const call = yield* awsCall("secretsmanager GetSecretValue")
      const actions = awsCallActions(Result.getOrThrow(classifyAwsCall(call, { credentialAccount: awsAccount })), awsAccount, { id: "aws-main", stamp: awsStamp })
      const [action] = actions
      if (action === undefined) return assert.fail("no action")
      const limit = { minutes: 15, uses: 3 }
      const { agentId: _, limit: __, ...scope } = Result.getOrThrow(awsGrantScopeFor(awsPolicy, { agentId: "laptop", action, width: "exact", limit }))
      const propRes = yield* agentCall(agent, "POST", "/v1/agent/bundles/proposals", {
        name: "read-secret",
        // Copied from a grant given before the key was stored again: the template drops the key pair it names.
        members: [{ gate: "aws", scope: { ...scope, credential: { id: "aws-main", stamp: "7c".repeat(16) } }, defaultLimit: limit, maxLimit: limit }],
      })
      assert.strictEqual(propRes.status, 201, JSON.stringify(propRes.body))
      const { proposal } = yield* decode(ProposalResp)(propRes)
      assert.strictEqual(Result.getOrThrow(yield* signProposal(phone, proposal.id)).status, 200)

      const ask = () => agentCall(agent, "POST", "/v1/agent/bundles/read-secret/requests", {})
      // The proxy process's list cannot be read, or names no mapped key of this machine.
      for (const listed of [Option.none(), Option.some([key("aws-second", secondStamp)])]) {
        world.proxyCredentials = listed
        assert.strictEqual((yield* ask()).status, 409)
      }

      world.proxyCredentials = Option.some([key("aws-main", awsStamp), key("aws-second", secondStamp)])
      const act = yield* decode(ActivationResp)(yield* ask())
      assert.strictEqual(Result.getOrThrow(yield* activateWith(approvesOnly, act.id)).status, 200)
      const [grant] = yield* (yield* testAwsGate.grants).live(yield* Clock.currentTimeMillis)
      assert.deepStrictEqual(grant?.grant.scope.credential, { id: "aws-main", stamp: awsStamp })

      const decide = (c: typeof call) =>
        Effect.gen(function* () {
          const { outcome } = yield* awsFlow.decide(c, new AbortController().signal)
          return (yield* awsFlow.answer(c, outcome)).decision
        })
      assert.strictEqual(yield* decide(call), "allow")
      yield* signAws(1, ["aws-main", "aws-second"])
      assert.strictEqual(yield* decide({ ...call, credential_ids: ["aws-second"], credential_stamps: { "aws-second": secondStamp } }), "deny")

      const both = yield* ask()
      assert.strictEqual(both.status, 409)
      assert.include(JSON.stringify(both.body), "holds several mapped AWS credentials")
    }).pipe(Effect.provide(worldLayer(world, undefined, withAwsGate)))
  })
})

describe("callerNonce gates (ssh) in grant bundles", () => {
  it.effect("rejects ssh.connect explicitly with unsupported_gate at proposal and activation validation", () =>
    Effect.gen(function* () {
      const { agent } = yield* setupWorld
      const propRes = yield* agentCall(agent, "POST", "/v1/agent/bundles/proposals", {
        name: "ssh-bundle",
        members: [
          {
            gate: "ssh",
            scope: {
              action: "ssh.connect",
              targetId: "build-box",
              remoteUser: "deploy",
              credentialId: "deploy-key",
            },
            defaultLimit: { minutes: 15, uses: 2 },
            maxLimit: { minutes: 60, uses: 5 },
          },
        ],
      })
      assert.strictEqual(propRes.status, 409, JSON.stringify(propRes.body))
      const bodyText = JSON.stringify(propRes.body)
      assert.include(bodyText, "unsupported_gate")
      assert.include(bodyText, "per-login passkey verification")

      const reval = yield* revalidateActivationMember(sshGate, {
        member: {
          memberKey: "ssh:ssh.connect:build-box",
          gate: "ssh",
          action: "ssh.connect",
          scope: { action: "ssh.connect", targetId: "build-box", remoteUser: "deploy", credentialId: "deploy-key" },
          defaultLimit: { minutes: 15, uses: 2 },
          maxLimit: { minutes: 60, uses: 5 },
          highImpact: true,
        },
        policy: sshDefaultPolicy,
        agentId: "laptop",
        groupId: undefined,
        limit: { minutes: 15, uses: 2 },
        now: yield* Clock.currentTimeMillis,
      })
      assert.isTrue(Result.isFailure(reval))
      if (Result.isFailure(reval)) {
        assert.strictEqual(reval.failure.code, "policy_floor_failed")
        assert.strictEqual(reval.failure.violation.code, "unsupported_gate")
      }
    }).pipe(Effect.provide(worldLayer(new TestWorld("signed")))),
  )
})
