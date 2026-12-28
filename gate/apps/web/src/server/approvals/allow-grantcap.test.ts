/**
 * Regression tests for allow-by-default grant caps across all 8 policy-bearing
 * gates (Part 1 of #69): tightening non-destructive allow-by-default actions
 * to `ask` offers timed grants instead of forcing `Once only`, while actions
 * intentionally kept at `grantCap: "none"` remain non-grantable.
 */
import { assert, describe, it } from "@effect/vitest"
import { type ActionMeta, AuthorizeRequest, authorizeRequestBody, type GrantCap, sha256 } from "@scro/core"
import {
  awsActionNames,
  awsActions,
  awsCallActions,
  awsCredentialChoice,
  awsDefaultPolicy,
  awsGrantCapFor,
  awsGrantOffer,
  awsGrantScopeFor,
  buildAwsIntent,
  callAccount,
  callCredentialKey,
  classifyAwsCall,
  evaluateAws,
  gatherAwsIntent,
} from "@scro/core/aws"
import {
  cloudflareActionNames,
  cloudflareActions,
  cloudflareDefaultPolicy,
  cloudflareGrantCapFor,
  cloudflareGrantOffer,
  CloudflareResolver,
  classifyCloudflareWithLookups,
  evaluateCloudflare,
  gatherCloudflareIntent,
  buildCloudflareIntent,
} from "@scro/core/cloudflare"
import { workspaceActionNames, workspaceActions, workspaceGrantCapFor } from "@scro/core/googleworkspace"
import { flyActionNames, flyActions, flyDefaultPolicy, flyGrantCapFor, flyGrantScopeFor, classifyFlyWithLookups, FlyResolver, unavailableFlyResolver } from "@scro/core/fly"
import { azureActionNames, azureActions, azureGrantCapFor } from "@scro/core/azure"
import { classifyGcpCall, gcpActionNames, gcpActions, gcpDefaultPolicy, gcpGrantCapFor, gcpGrantScopeFor } from "@scro/core/gcp"
import {
  actionNames as githubActionNames,
  actions as githubActions,
  defaultPolicy as githubDefaultPolicy,
  grantCapFor,
  grantScopeFor,
  offeredGrantWidths,
} from "@scro/core/github"
import { hetznerActionNames, hetznerActions, hetznerGrantCapFor } from "@scro/core/hetzner"
import { polarActionNames, polarActions, polarGrantCapFor } from "@scro/core/polar"
import { slackActionNames, slackActions, slackGrantCapFor } from "@scro/core/slack"
import { mcpActionNames, mcpActions, mcpGrantCapFor } from "@scro/core/mcp"
import {
  railwayActionNames,
  railwayActions,
  railwayDefaultPolicy,
  railwayGrantCapFor,
  railwayGrantScopeFor,
  classifyRailwayWithLookups,
  RailwayResolver,
  unavailableRailwayResolver,
} from "@scro/core/railway"
import { ssbrokerActionNames, ssbrokerActions, ssbrokerGrantCapFor } from "@scro/core/ssbroker"
import { Effect, Result, Schema } from "effect"
import { Base64Url, Hex } from "effect/encoding"
import { captured } from "../../../../../packages/core/src/aws/read/test-call"
import { A, account as cfAccount, api as cfApi, authorize as cfAuthorize, envelope, fakeCloudflare, realRequests as cfRealRequests, zone, zoneAnswer } from "../../../../../packages/core/src/cloudflare/requests.fixture"
import { call as flyCall, realRequests as flyRealRequests } from "../../../../../packages/core/src/fly/requests.fixture"
import { authorize as rwAuthorize } from "../../../../../packages/core/src/railway/lookup.fixture"
import { realRequests as rwRealRequests } from "../../../../../packages/core/src/railway/real-requests.fixture"
import { awsApprovalPages } from "../aws/pages"

interface AuditEntry {
  readonly key: string
  readonly meta: Pick<ActionMeta<string>, "defaultMode" | "grantCap" | "capReason">
  readonly cap: GrantCap
}

const entriesOf = <A extends string>(
  gate: string,
  names: ReadonlyArray<A>,
  table: Readonly<Record<A, Pick<ActionMeta<string>, "defaultMode" | "grantCap" | "capReason">>>,
  capFor: (name: A) => GrantCap,
): ReadonlyArray<AuditEntry> => names.map((name) => ({ key: `${gate}.${name}`, meta: table[name], cap: capFor(name) }))

const intentionallyNoneAllow: ReadonlySet<string> = new Set([
  // Untargeted catch-all with no server target; `hetznerGrantIssue` refuses grants without one.
  "hetzner.api.call",
  // Reads of the broker name no machine, and a grant covers one machine.
  "ssbroker.broker.read",
  // No repo target (`conditions: []`); GitHub grant scope requires `action.targets.repo`.
  "github.account.activity",
  // Transport/handshake/listing calls carry no tool/URI/prompt target; `mcpGrantWidthsFor` returns `[]`.
  "mcp.mcp.transport",
  "mcp.mcp.handshake",
  "mcp.mcp.list",
])

describe("allow-by-default grant caps across all gates", () => {
  it("gives every non-destructive allow-by-default action a timed grant cap and keeps intentional exceptions at none", () => {
    const allEntries: ReadonlyArray<AuditEntry> = [
      ...entriesOf("aws", awsActionNames, awsActions, (name) => awsGrantCapFor({ grantCaps: [] }, name)),
      ...entriesOf("cloudflare", cloudflareActionNames, cloudflareActions, (name) => cloudflareGrantCapFor({ grantCaps: [] }, name)),
      ...entriesOf("gcp", gcpActionNames, gcpActions, (name) => gcpGrantCapFor({ grantCaps: [] }, name)),
      ...entriesOf("googleworkspace", workspaceActionNames, workspaceActions, (name) => workspaceGrantCapFor({ grantCaps: [] }, name)),
      ...entriesOf("azure", azureActionNames, azureActions, (name) => azureGrantCapFor({ grantCaps: [] }, name)),
      ...entriesOf("fly", flyActionNames, flyActions, (name) => flyGrantCapFor({ grantCaps: [] }, name)),
      ...entriesOf("railway", railwayActionNames, railwayActions, (name) => railwayGrantCapFor({ grantCaps: [] }, name)),
      ...entriesOf("hetzner", hetznerActionNames, hetznerActions, (name) => hetznerGrantCapFor({ grantCaps: [] }, name)),
      ...entriesOf("slack", slackActionNames, slackActions, (name) => slackGrantCapFor({ grantCaps: [] }, name)),
      ...entriesOf("ssbroker", ssbrokerActionNames, ssbrokerActions, (name) => ssbrokerGrantCapFor({ grantCaps: [] }, name)),
      ...entriesOf("polar", polarActionNames, polarActions, (name) => polarGrantCapFor({ grantCaps: [] }, name)),
      ...entriesOf("github", githubActionNames, githubActions, (name) => grantCapFor({ grantCaps: [] }, name)),
      ...entriesOf("mcp", mcpActionNames, mcpActions, (name) => mcpGrantCapFor({ grantCaps: [] }, name)),
    ]

    for (const { key, meta, cap } of allEntries) {
      if (meta.defaultMode !== "allow") continue
      if (intentionallyNoneAllow.has(key)) {
        assert.strictEqual(cap, "none", `${key} should stay grantCap: "none"`)
        assert.strictEqual(meta.grantCap, "none", `${key} table grantCap should stay "none"`)
      } else {
        assert.notStrictEqual(cap, "none", `${key} must have a timed grantCap`)
        assert.isString(meta.capReason, `${key} must define capReason`)
        assert.isAbove((meta.capReason ?? "").trim().length, 0, `${key} must define non-empty capReason`)
      }
    }
  })

  it.effect("tightening AWS bedrock.invoke and read to ask offers timed grants on the approval path", () =>
    Effect.gen(function* () {
      const account = "123456789012"
      const tightened = {
        ...awsDefaultPolicy,
        credentials: [{ credential: "aws-main", account }],
        rules: [
          ...awsDefaultPolicy.rules,
          { action: "bedrock.invoke", account, mode: "ask" as const },
          { action: "read", account, mode: "ask" as const },
        ],
      }

      for (const name of ["bedrock-runtime Converse", "s3 ListBuckets"] as const) {
        const raw = captured(name)
        const digest = yield* sha256(authorizeRequestBody(raw))
        const call = Schema.decodeUnknownSync(AuthorizeRequest)({
          ...raw,
          request_id: `req_${name}`,
          gate: "aws",
          agent_id: "laptop",
          agent_addr: "192.0.2.10",
          credential_ids: ["aws-main"],
          credential_stamps: { "aws-main": "5a".repeat(16) },
          body_sha256: Hex.encode(digest),
        })
        const credentialAccount = callAccount(tightened, call.credential_ids)
        const classified = Result.getOrThrow(classifyAwsCall(call, credentialAccount === undefined ? {} : { credentialAccount }))
        const decision = evaluateAws(tightened, { agentId: call.agent_id, actions: awsCallActions(classified, credentialAccount, callCredentialKey(tightened, call)) })
        assert.strictEqual(decision.mode, "ask", name)
        const gathered = yield* gatherAwsIntent(call, decision, tightened)
        const choice = awsCredentialChoice(tightened, call.credential_ids, call.credential_stamps)
        if (choice._tag === "Refused") return assert.fail(choice.message)
        const intent = buildAwsIntent({ call, url: classified.url, decision, gathered, credential: choice.credential, bodyHmac: "0".repeat(64) })

        const isBedrock = name === "bedrock-runtime Converse"
        const expectedCap = isBedrock ? { minutes: 480, uses: 50_000 } : { minutes: 60, uses: 50 }
        const expectedDurations = isBedrock ? [240, 15, 60, 480] : [60, 15]

        const offer = awsGrantOffer(tightened, intent)
        assert.isNotNull(offer, `${name} should offer timed grants`)
        assert.deepStrictEqual(offer?.cap, expectedCap, name)
        assert.deepStrictEqual(
          offer?.choices.map((c) => c.width),
          isBedrock
            ? ["exact", "exactAnyOp", "exactAnyRegion", "baseModel", "baseModelAnyRegion", "anyModel", "anyModelAnyRegion"]
            : ["exact"],
          name,
        )

        const options = awsApprovalPages.options?.(tightened, intent) ?? null
        assert.isNotNull(options?.forAWhile, `${name} approval options should include forAWhile (not forced to Once only)`)
        assert.deepStrictEqual(options?.forAWhile?.durations, expectedDurations, name)
        assert.strictEqual(options?.forAWhile?.uses, expectedCap.uses, name)

        const action = decision.actions[0]?.action
        assert.isDefined(action)
        if (action !== undefined) {
          assert.isTrue(Result.isSuccess(awsGrantScopeFor(tightened, { agentId: "laptop", action, width: "exact", limit: expectedCap })), name)
        }
      }
    }),
  )

  it.effect("tightening Cloudflare assets.upload, ai.invoke, and cache.purge to ask offers timed grants", () =>
    Effect.gen(function* () {
      const lookups = fakeCloudflare((url) => {
        if (url === `${cfApi}/zones/${zone}`) return zoneAnswer
        if (url === `${A}/workers/scripts/api/settings`) return envelope({ bindings: [] })
        return undefined
      })
      const policy = {
        ...cloudflareDefaultPolicy,
        rules: [
          ...cloudflareDefaultPolicy.rules,
          { action: "assets.upload", account: cfAccount, mode: "ask" as const },
          { action: "ai.invoke", account: cfAccount, mode: "ask" as const },
          { action: "cache.purge", account: cfAccount, mode: "ask" as const },
        ],
      }
      for (const actionName of ["assets.upload", "ai.invoke", "cache.purge"] as const) {
        const entry = cfRealRequests.find(([a]) => a === actionName)
        if (entry === undefined) return assert.fail(`no fixture for ${actionName}`)
        const call = cfAuthorize(entry[1])
        const classified = yield* Effect.provideService(classifyCloudflareWithLookups(call), CloudflareResolver, lookups.resolver)
        const decision = evaluateCloudflare(policy, { agentId: "laptop", actions: classified.actions })
        assert.strictEqual(decision.mode, "ask", actionName)
        const gathered = yield* gatherCloudflareIntent(call, decision)
        const intent = buildCloudflareIntent({ call, url: call.url, decision, gathered, credential: { id: "cloudflare-main" }, bodyHmac: "1".repeat(64) })
        const offer = cloudflareGrantOffer(policy, intent)
        assert.isNotNull(offer, `${actionName} should offer timed grants`)
        const expectedCap =
          actionName === "assets.upload"
            ? { minutes: 15, uses: 5 }
            : actionName === "ai.invoke"
              ? { minutes: 480, uses: 50_000 }
              : { minutes: 60, uses: 100 }
        assert.deepStrictEqual(offer?.cap, expectedCap, actionName)
        if (actionName === "assets.upload") {
          const anyOp = offer?.choices.find((c) => c.width === "anyOperation")
          assert.isDefined(anyOp)
          assert.deepStrictEqual(JSON.parse(anyOp?.scope ?? "{}").targets, { account: cfAccount, resource: "worker/api" })
        }
      }
    }),
  )

  it("tightening GCP vertex.invoke to ask yields a timed grant scope", () => {
    const body = JSON.stringify({ contents: [{ role: "user", parts: [{ text: "hi" }] }] })
    const classified = Result.getOrThrow(
      classifyGcpCall({
        method: "POST",
        url: "https://us-central1-aiplatform.googleapis.com/v1/projects/p1/locations/us-central1/publishers/google/models/gemini-2.5-flash:generateContent",
        headers: { "content-type": "application/json" },
        body_b64: Base64Url.encode(new TextEncoder().encode(body)),
        body_truncated: false,
      }),
    )
    const action = classified.actions[0]
    assert.strictEqual(action?.action, "vertex.invoke")
    assert.deepStrictEqual(gcpGrantCapFor(gcpDefaultPolicy, "vertex.invoke"), { minutes: 480, uses: 50_000 })
    if (action !== undefined) {
      assert.isTrue(Result.isSuccess(gcpGrantScopeFor(gcpDefaultPolicy, { agentId: "laptop", action, limit: { minutes: 480, uses: 50_000 } })))
    }
  })

  it.effect("tightening Fly allow-by-default actions yields timed grant scopes when org is known, while carries() keeps unknown-org calls ungrantable", () =>
    Effect.gen(function* () {
      const resolver = unavailableFlyResolver
      const orgRead = flyCall({ method: "GET", url: "https://api.machines.dev/v1/apps?org_slug=acme" })
      const orgCall = Schema.decodeUnknownSync(AuthorizeRequest)({
        ...orgRead,
        request_id: "req_fly_org_read",
        gate: "fly",
        agent_id: "laptop",
        agent_addr: "192.0.2.10",
        credential_ids: ["fly-main"],
        credential_stamps: { "fly-main": "5a".repeat(16) },
        body_sha256: Hex.encode(yield* sha256(authorizeRequestBody(orgRead))),
        signing: null,
      })
      const orgClassified = yield* Effect.provideService(classifyFlyWithLookups(orgCall), FlyResolver, resolver)
      const orgAction = orgClassified.actions[0]
      assert.strictEqual(orgAction?.action, "read")
      if (orgAction !== undefined) {
        const scope = flyGrantScopeFor(flyDefaultPolicy, { agentId: "laptop", action: orgAction, width: "exact", limit: { minutes: 60, uses: 100 } })
        assert.isTrue(Result.isSuccess(scope), `org-scoped read: ${Result.isFailure(scope) ? scope.failure.message : "ok"}`)
      }

      // App-scoped allow-default calls skip the org lookup via carries(), so org stays unknown and flyGrantIssue fails closed.
      for (const actionName of ["read", "logs.read", "machine.lease", "image.upload"] as const) {
        const raw = flyCall(flyRealRequests[actionName])
        const call = Schema.decodeUnknownSync(AuthorizeRequest)({
          ...raw,
          request_id: `req_fly_${actionName}`,
          gate: "fly",
          agent_id: "laptop",
          agent_addr: "192.0.2.10",
          credential_ids: ["fly-main"],
          credential_stamps: { "fly-main": "5a".repeat(16) },
          body_sha256: raw.body_streamed === true ? "" : Hex.encode(yield* sha256(authorizeRequestBody(raw))),
          signing: null,
        })
        const classified = yield* Effect.provideService(classifyFlyWithLookups(call), FlyResolver, resolver)
        const action = classified.actions[0]
        assert.strictEqual(action?.action, actionName)
        if (action !== undefined) {
          assert.deepStrictEqual(action.unknown, ["org"], actionName)
          assert.isTrue(
            Result.isFailure(flyGrantScopeFor(flyDefaultPolicy, { agentId: "laptop", action, width: "exact", limit: { minutes: 60, uses: 100 } })),
            actionName,
          )
        }
      }
    }),
  )

  it.effect("tightening Railway allow-by-default actions yields timed grant scopes", () =>
    Effect.gen(function* () {
      const resolver = unavailableRailwayResolver
      for (const actionName of ["read", "telemetry.send", "account.activity"] as const) {
        const entry = rwRealRequests.find(([a]) => a === actionName)
        if (entry === undefined) return assert.fail(`no fixture for ${actionName}`)
        const call = rwAuthorize(entry[1])
        const classified = yield* Effect.provideService(classifyRailwayWithLookups(call), RailwayResolver, resolver)
        const action = classified.actions[0]
        assert.strictEqual(action?.action, actionName)
        if (action !== undefined) {
          const scope = railwayGrantScopeFor(railwayDefaultPolicy, { agentId: "laptop", action, width: "exact", limit: { minutes: 60, uses: 100 } })
          assert.isTrue(Result.isSuccess(scope), `${actionName}: ${Result.isFailure(scope) ? scope.failure.message : "ok"}`)
        }
      }
    }),
  )

  it("tightening GitHub allow-by-default repo actions offers timed grants while account.activity stays none", () => {
    const policy = githubDefaultPolicy(["octo"])
    const tightened = {
      ...policy,
      rules: [...policy.rules, { action: "comment.create", repo: "octo/hello", mode: "ask" as const }],
    }
    const comment = { action: "comment.create" as const, targets: { repo: "octo/hello", pr: 12 }, unresolved: [] }
    assert.deepStrictEqual(grantCapFor(tightened, "comment.create"), { minutes: 1440, uses: 100 })
    const widths = offeredGrantWidths(tightened, comment)
    assert.isAbove(widths.length, 0)
    const firstWidth = widths[0]
    assert.isDefined(firstWidth)
    if (firstWidth !== undefined) {
      assert.isTrue(Result.isSuccess(grantScopeFor(tightened, { agentId: "laptop", action: comment, width: firstWidth, limit: { minutes: 60, uses: 10 } })))
    }
    assert.strictEqual(grantCapFor(tightened, "account.activity"), "none")
  })
})
