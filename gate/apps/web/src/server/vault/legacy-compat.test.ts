/**
 * Legacy-client offer compatibility matrix and `client_capabilities[]`
 * negotiation tests (`proxy/docs/vault-relay.md` §3).
 *
 * Covers every gate in `servedGates` across capability subsets (`[]`, legacy
 * `supports_choice_cap: true` mapped strictly to `choice_cap_v1`,
 * `["choice_cap_v1", "teardown_v1"]`, the current vault page's list with
 * `grant_durations_v1`, and forward-compat unknown capabilities),
 * asserting that every kept choice's grant built at the shaped `offer.cap`
 * (or `choice.cap`) passes `checkedGrant` / `approval.finish`.
 */
import { readFileSync } from "node:fs"
import { resolve } from "node:path"
import { assert, describe, it } from "@effect/vitest"
import {
  ActionV1,
  type AuthorizeRequest,
  AuthorizeRequest as AuthorizeRequestSchema,
  canonicalJson,
  choiceCapOf,
  evaluateWith,
  type GateTypes,
  type GrantOffer,
  parseCanonicalJson,
  teardownWidth,
} from "@scro/core"
import { buildIntent as buildGithubIntent, defaultPolicy, evaluate as evaluateGithub } from "@scro/core/github"
import { azureDefaultPolicy } from "@scro/core/azure"
import { cloudflareDefaultPolicy } from "@scro/core/cloudflare"
import { flyDefaultPolicy } from "@scro/core/fly"
import { gcpDefaultPolicy } from "@scro/core/gcp"
import { workspaceDefaultPolicy } from "@scro/core/googleworkspace"
import { hetznerDefaultPolicy, HetznerLookupFailed, HetznerResolver, type HetznerGateTypes } from "@scro/core/hetzner"
import { llmDefaultPolicy } from "@scro/core/llm"
import { mcpDefaultPolicy, mcpGateId } from "@scro/core/mcp"
import { buildPgIntentFromAction, classifyPgActionV1, pgGrantOffer, PgPolicy } from "@scro/core/pg"
import { polarDefaultPolicy } from "@scro/core/polar"
import { railwayDefaultPolicy } from "@scro/core/railway"
import { buildRouteIntent, classifyRoute, routeDefaultPolicy, routeGrantOffer, routePolicyRules } from "@scro/core/route"
import { slackDefaultPolicy } from "@scro/core/slack"
import { ssbrokerDefaultPolicy } from "@scro/core/ssbroker"
import { buildSshIntent, classifySshActionV1, sshDefaultPolicy, sshGrantOffer } from "@scro/core/ssh"
import { Effect, Fiber, Layer, Result, Schema } from "effect"
import { utf8 } from "../../../../../packages/core/src/digest"
import { A } from "../../../../../packages/core/src/cloudflare/requests.fixture"
import { M } from "../../../../../packages/core/src/fly/requests.fixture"
import { ids } from "../../../../../packages/core/src/railway/requests.fixture"
import { enrollBody, broker as ssbrokerHost, ssbrokerCredentialId } from "../../../../../packages/core/src/ssbroker/requests.fixture"
import { sshLogin } from "../../../../../packages/core/src/ssh/requests.fixture"
import { awsAccount, awsCall, awsPolicy, testAws, testAwsGate } from "../../../test/aws-gate"
import { azureCall, testAzureGate } from "../../../test/azure-gate"
import { cloudflareCall, testCloudflare, testCloudflareGate } from "../../../test/cloudflare-gate"
import { flyCall, testFlyGate } from "../../../test/fly-gate"
import {
  approve,
  begin,
  callFor,
  newAuthenticator,
  pendingApprovals,
  runOutHold,
  setUp,
  signDraft,
  TestBrowser,
  TestWorld,
  vaultCall,
  worldLayer,
} from "../../../test/harness"
import { polarCall, polarIds, testPolarGate } from "../../../test/polar-gate"
import { railwayCall, testRailwayGate } from "../../../test/railway-gate"
import { slackCall, testSlackGate } from "../../../test/slack-gate"
import { held as heldLogin, world as sshWorld } from "../../../test/ssh-login"
import { testWorkspace, testWorkspaceGate, workspaceCall } from "../../../test/workspace-gate"
import { armCall, group } from "../../../../../packages/core/src/azure/requests.fixture"
import { realRequests } from "../../../../../packages/core/src/googleworkspace/requests.fixture"
import { chooseRoute } from "../approvals/handlers"
import { handlerFor } from "../authorize/flow"
import type { ServedGate } from "../authorize/served-gate"
import { anyGate, Gates, type GateServices } from "../gate-registry"
import { servedGates } from "../gates"
import { gcpGate } from "../gcp/gate"
import { githubGate } from "../github/gate"
import { hetznerGate } from "../hetzner/gate"
import { llmGate } from "../llm/gate"
import { mcpGate } from "../mcp/gate"
import { pgGate } from "../pg/gate"
import { createPolicyDraft } from "../policy/handlers"
import { routeGate } from "../route/gate"
import { ssbrokerGate } from "../ssbroker/gate"
import { sshGate } from "../ssh/gate"
import { resolveClientCapabilities, shapeOfferForLegacyClient, withGrantDurations } from "./approval"

const capSubsets = [
  { name: "legacy_empty", caps: resolveClientCapabilities({}) },
  { name: "ios_1_0_0_supports_choice_cap_only", caps: resolveClientCapabilities({ supports_choice_cap: true }) },
  { name: "before_grant_durations", caps: resolveClientCapabilities({ supports_choice_cap: true, client_capabilities: ["choice_cap_v1", "teardown_v1"] }) },
  { name: "before_grant_group", caps: resolveClientCapabilities({ supports_choice_cap: true, client_capabilities: ["choice_cap_v1", "teardown_v1", "grant_durations_v1"] }) },
  { name: "full_current", caps: resolveClientCapabilities({ supports_choice_cap: true, client_capabilities: ["choice_cap_v1", "teardown_v1", "grant_durations_v1", "grant_group_v1"] }) },
  { name: "future_unknown_ignored", caps: resolveClientCapabilities({ client_capabilities: ["choice_cap_v1", "teardown_v1", "future_cap_v99"] }) },
] as const

const asRequest = (raw: object): AuthorizeRequest => Schema.decodeUnknownSync(AuthorizeRequestSchema)(raw)

const VectorSchema = Schema.Struct({ action: ActionV1 })

const assertMatrixForOffer = <T extends GateTypes, R>(input: {
  readonly gate: ServedGate<T, R>
  readonly policy: T["policy"]
  readonly intent: T["intent"]
  readonly offer: GrantOffer
  readonly knownValues?: ReadonlyArray<string>
  readonly expectWidths?: { readonly hasAnyResource?: boolean; readonly hasTeardown?: boolean }
}) => {
  const { gate, policy, intent, offer } = input
  const known = input.knownValues ?? []
  const originalCaps = new Map(offer.choices.map((choice) => [choice.width, choiceCapOf(offer, choice)]))

  for (const subset of capSubsets) {
    const label = `${gate.module.id} [${subset.name}]`
    const hasChoiceCap = subset.caps.has("choice_cap_v1")
    const hasTeardown = subset.caps.has("teardown_v1")
    const { offer: shaped, droppedWidth, droppedGroup } = shapeOfferForLegacyClient(offer, subset.caps)

    assert.strictEqual(droppedGroup, offer.group !== undefined && !subset.caps.has("grant_group_v1"), `${label}: group offer`)
    if (droppedGroup) {
      assert.isNull(shaped, `${label}: a grant went to a client that cannot limit it to the group`)
      continue
    }
    if (shaped === null) {
      assert.isTrue(droppedWidth, `${label}: shaped null without dropping a width`)
      continue
    }

    const withPolicyList = withGrantDurations(shaped, [30, 120], subset.caps)
    if (subset.caps.has("grant_durations_v1")) assert.deepStrictEqual(withPolicyList, { ...shaped, durations: [30, 120] }, label)
    else assert.deepStrictEqual(withPolicyList, shaped, `${label}: durations leaked to client without grant_durations_v1`)
    assert.deepStrictEqual(withGrantDurations(shaped, undefined, subset.caps), shaped, `${label}: durations sent for a policy that sets none`)

    if (!hasChoiceCap) {
      assert.isTrue(
        shaped.choices.every((c) => c.cap === undefined),
        `${label}: choice.cap leaked to client without choice_cap_v1`,
      )
      assert.isFalse(
        shaped.choices.some((c) => c.width === "anyResource"),
        `${label}: anyResource leaked to client without choice_cap_v1`,
      )
      for (const c of shaped.choices) {
        const orig = originalCaps.get(c.width)
        assert.isDefined(orig, `${label}: unknown width ${c.width}`)
        if (orig !== undefined) {
          assert.isAtMost(shaped.cap.minutes, orig.minutes, `${label}: legacy offer.cap.minutes widened ${c.width}`)
          assert.isAtMost(shaped.cap.uses, orig.uses, `${label}: legacy offer.cap.uses widened ${c.width}`)
        }
      }
    }

    if (!hasTeardown) {
      assert.isFalse(
        shaped.choices.some((c) => c.width === teardownWidth),
        `${label}: teardown leaked to client without teardown_v1`,
      )
    } else if (input.expectWidths?.hasTeardown === true) {
      assert.isTrue(
        shaped.choices.some((c) => c.width === teardownWidth),
        `${label}: expected teardown choice when teardown_v1 is advertised`,
      )
    }

    if (hasChoiceCap && input.expectWidths?.hasAnyResource === true) {
      assert.isTrue(
        shaped.choices.some((c) => c.width === "anyResource"),
        `${label}: expected anyResource choice when choice_cap_v1 is advertised`,
      )
    }

    // For EVERY kept choice, constructing a grant at the shaped cap (choice.cap ?? offer.cap)
    // must pass `checkedGrant` (the exact validation `approval.finish` runs).
    for (const choice of shaped.choices) {
      const cap = choiceCapOf(shaped, choice)
      assert.isAtMost(cap.minutes, shaped.cap.minutes, `${label}: choice.cap.minutes > offer.cap.minutes for ${choice.width}`)
      assert.isAtMost(cap.uses, shaped.cap.uses, `${label}: choice.cap.uses > offer.cap.uses for ${choice.width}`)

      const parsed = parseCanonicalJson(choice.scope)
      assert.isTrue(Result.isSuccess(parsed), `${label}: choice.scope not canonical JSON for ${choice.width}`)
      if (Result.isFailure(parsed) || typeof parsed.success !== "object" || parsed.success === null || Array.isArray(parsed.success)) continue
      const grantText = canonicalJson({ ...parsed.success, limit: { minutes: cap.minutes, uses: cap.uses } })
      assert.isTrue(Result.isSuccess(grantText), `${label}: grant JSON failed for ${choice.width}`)
      if (Result.isFailure(grantText)) continue
      const checked = gate.pages.checkedGrant(policy, intent, grantText.success, known)
      assert.isTrue(
        Result.isSuccess(checked),
        `${label}: checkedGrant refused ${choice.width} at shaped cap ${JSON.stringify(cap)}: ${Result.isFailure(checked) ? checked.failure : ""}`,
      )
    }
  }
}

const buildRealOffer = <T extends GateTypes, R>(
  gate: ServedGate<T, R>,
  policy: T["policy"],
  call: AuthorizeRequest,
  extra?: { readonly knownValues?: ReadonlyArray<string>; readonly expectWidths?: { readonly hasAnyResource?: boolean; readonly hasTeardown?: boolean } },
) =>
  gate.withLookups(
    Effect.gen(function* () {
      const classified = yield* gate.module.classify(call, policy)
      const first = evaluateWith(gate.module.rules, policy, { agentId: call.agent_id, actions: classified.actions })
      const decision =
        gate.module.askFacts !== undefined && first.mode === "ask"
          ? evaluateWith(gate.module.rules, policy, { agentId: call.agent_id, actions: yield* gate.module.askFacts(first) })
          : first
      const chosen = gate.module.chooseCredential(call, classified, policy, { signed: true, origin: "https://gate.example" })
      assert.strictEqual(chosen._tag, "Chosen", `${gate.module.id}: chooseCredential refused fixture`)
      if (chosen._tag !== "Chosen") return
      const gathered = yield* gate.module.gatherIntent(call, decision, policy)
      const intent = gate.module.buildIntent({
        call,
        url: classified.url,
        decision,
        gathered,
        credential: chosen.credential,
        bodyHmac: "a".repeat(64),
      })
      const offer = gate.pages.grantOffer(policy, intent, null)
      assert.isNotNull(offer, `${gate.module.id}: expected non-null GrantOffer`)
      if (offer === null) return
      assertMatrixForOffer({
        gate,
        policy,
        intent,
        offer,
        ...(extra?.knownValues === undefined ? {} : { knownValues: extra.knownValues }),
        ...(extra?.expectWidths === undefined ? {} : { expectWidths: extra.expectWidths }),
      })
    }),
    call,
    policy,
  )

const testHetznerGate: ServedGate<HetznerGateTypes, GateServices> = {
  ...hetznerGate,
  withLookups: (effect) =>
    Effect.provideService(
      effect,
      HetznerResolver,
      HetznerResolver.of({
        fetch: () => Effect.fail(new HetznerLookupFailed({ detail: "unused" })),
        selfAddresses: Effect.succeed([]),
      }),
    ),
}

const servedWithMocks = Layer.succeed(
  Gates,
  servedGates.map((gate) => {
    switch (gate.id) {
      case hetznerGate.module.id:
        return anyGate(testHetznerGate)
      case testFlyGate.module.id:
        return anyGate(testFlyGate)
      case testCloudflareGate.module.id:
        return anyGate(testCloudflareGate)
      case testRailwayGate.module.id:
        return anyGate(testRailwayGate)
      default:
        return gate
    }
  }),
)

describe("legacy-compat matrix across all servedGates", () => {
  it.effect("every gate in servedGates satisfies shapeOfferForLegacyClient × checkedGrant across all capability subsets", () =>
    Effect.gen(function* () {
      const covered = new Set<string>()
      const mark = (id: string) => covered.add(id)

      // 1. github (exercises per-width choice.cap on workflow.rerun with pr set: 60m vs 1440m!)
      mark(githubGate.module.id)
      const ghPolicy = defaultPolicy(["octo"])
      const ghDecision = evaluateGithub(ghPolicy, {
        agentId: "laptop",
        actions: [{ action: "workflow.rerun", targets: { repo: "octo/hello", runId: 8, workflow: "ci.yml", event: "pull_request_target", ref: "feat/x", pr: 12, tagRun: false }, unresolved: [] }],
      })
      const ghIntent = buildGithubIntent({
        agentId: "laptop",
        request: { method: "POST", url: "https://api.github.com/repos/octo/hello/actions/runs/1/rerun", sentUrl: "https://api.github.com/repos/octo/hello/actions/runs/1/rerun", bodyHmac: "a".repeat(64), bodyTruncated: false },
        decision: ghDecision,
        facts: [],
        agentText: [],
        credential: { id: "gh-main", owner: "octo" },
      })
      const ghOffer = githubGate.pages.grantOffer(ghPolicy, ghIntent, null)
      assert.isNotNull(ghOffer, "github: expected non-null GrantOffer for workflow.rerun with pr")
      if (ghOffer !== null) {
        assertMatrixForOffer({ gate: githubGate, policy: ghPolicy, intent: ghIntent, offer: ghOffer })
      }

      // 2. aws
      mark(testAwsGate.module.id)
      testAws.reset()
      yield* buildRealOffer(
        testAwsGate,
        awsPolicy,
        yield* awsCall("s3 PutObject", (c) => ({
          ...c,
          url: "https://my-bucket.s3.amazonaws.com/reports/2026/q3.csv",
          headers: { ...c.headers, "content-type": "text/csv", "x-amz-expected-bucket-owner": awsAccount },
        })),
      )

      // 3. gcp (exercises per-width choice.cap on vertex.invoke: 480m/50k vs 240m/10k vs 60m/2k!)
      mark(gcpGate.module.id)
      const gcpPolicy = {
        ...gcpDefaultPolicy,
        rules: [...gcpDefaultPolicy.rules, { action: "vertex.invoke" as const, project: "p1", mode: "ask" as const }],
      }
      const gcpCall = asRequest({
        ...callFor({
          method: "POST",
          url: "https://us-central1-aiplatform.googleapis.com/v1/projects/p1/locations/us-central1/publishers/google/models/gemini-2.5-flash:generateContent",
          body: JSON.stringify({ contents: [{ parts: [{ text: "hi" }] }] }),
          headers: { "content-type": "application/json" },
          candidates: ["gcp-main"],
        }),
        gate: "gcp",
      })
      yield* buildRealOffer(gcpGate, gcpPolicy, gcpCall)

      // 4. googleworkspace
      mark(testWorkspaceGate.module.id)
      testWorkspace.reset()
      yield* buildRealOffer(testWorkspaceGate, workspaceDefaultPolicy, workspaceCall(realRequests["file.trash"]))

      // 5. azure
      mark(testAzureGate.module.id)
      const azCall = azureCall(armCall("PUT", `${group}/providers/Microsoft.Storage/storageAccounts/logs`, { properties: { publicNetworkAccess: "Disabled" } }))
      yield* buildRealOffer(testAzureGate, azureDefaultPolicy, azCall)

      // 6. cloudflare (exercises anyResource tighter cap AND teardown width!)
      mark(testCloudflareGate.module.id)
      const acct = A.slice(A.lastIndexOf("/") + 1)
      const dbId = "e2e0d1d1-0000-4000-8000-00000000d1d1"
      testCloudflare.answer = (url) =>
        url.endsWith(`/accounts/${acct}/d1/database/${dbId}`)
          ? { status: 200, stamp: "c1".repeat(16), body: utf8(JSON.stringify({ success: true, errors: [], messages: [], result: { uuid: dbId, name: "app-db" } })) }
          : undefined
      yield* buildRealOffer(
        testCloudflareGate,
        cloudflareDefaultPolicy,
        cloudflareCall({ method: "POST", url: `${A}/d1/database/${dbId}/query`, body: { sql: "SELECT 1" } }),
        { expectWidths: { hasAnyResource: true } },
      )
      yield* buildRealOffer(
        testCloudflareGate,
        cloudflareDefaultPolicy,
        cloudflareCall({ method: "POST", url: `${A}/d1/database`, body: { name: "temp-db" } }),
        { expectWidths: { hasTeardown: true } },
      )

      // 7. railway (exercises teardown width!)
      mark(testRailwayGate.module.id)
      yield* buildRealOffer(
        testRailwayGate,
        railwayDefaultPolicy,
        railwayCall({
          body: {
            query: `mutation ($input: ServiceCreateInput!) { serviceCreate(input: $input) { id } }`,
            variables: { input: { projectId: ids.project, name: "temp-svc" } },
          },
        }),
        { expectWidths: { hasTeardown: true } },
      )

      // 8. fly (exercises teardown width!)
      mark(testFlyGate.module.id)
      yield* buildRealOffer(
        testFlyGate,
        flyDefaultPolicy,
        flyCall({ method: "POST", url: `${M}/apps/demo/machines`, body: { name: "temp-m", config: { image: "nginx" } } }),
        { expectWidths: { hasTeardown: true } },
      )

      // 9. hetzner (exercises teardown width!)
      mark(testHetznerGate.module.id)
      const hetznerCreate = asRequest({
        ...callFor({
          method: "POST",
          url: "https://api.hetzner.cloud/v1/servers",
          body: JSON.stringify({ name: "bltest-vm", server_type: "cx23", image: "ubuntu-24.04", location: "fsn1" }),
          headers: { "content-type": "application/json" },
          candidates: ["hetzner-main"],
        }),
        gate: "hetzner",
      })
      yield* buildRealOffer(testHetznerGate, hetznerDefaultPolicy, hetznerCreate, { expectWidths: { hasTeardown: true } })

      // 10. slack
      mark(testSlackGate.module.id)
      yield* buildRealOffer(testSlackGate, slackDefaultPolicy, slackCall("chat.postMessage", { channel: "C0RELEASE1", text: "hi" }))

      // 11. ssbroker
      mark(ssbrokerGate.module.id)
      const ssCall = asRequest({
        ...callFor({
          method: "POST",
          url: `https://${ssbrokerHost}/v1/admin/enroll`,
          body: JSON.stringify(enrollBody()),
          headers: { "content-type": "application/json" },
          candidates: [ssbrokerCredentialId],
          agentId: "zeppelin-claude",
        }),
        gate: "ssbroker",
      })
      yield* buildRealOffer(ssbrokerGate, ssbrokerDefaultPolicy, ssCall)

      // 12. polar
      mark(testPolarGate.module.id)
      yield* buildRealOffer(
        testPolarGate,
        polarDefaultPolicy,
        polarCall("POST", "/v1/refunds/", { order_id: polarIds.order, reason: "customer_request", amount: 500 }),
      )

      // 13. llm (exercises per-width cap lowering: exact 480m/50k vs anyModel 240m/10k!)
      mark(llmGate.module.id)
      const llmAskPolicy = {
        ...llmDefaultPolicy,
        rules: [...llmDefaultPolicy.rules, { action: "llm.invoke" as const, mode: "ask" as const }],
      }
      const llmCall = asRequest({
        ...callFor({
          method: "POST",
          url: "https://api.openai.com/v1/chat/completions",
          body: JSON.stringify({ model: "gpt-4o", messages: [{ role: "user", content: "hi" }] }),
          headers: { "content-type": "application/json" },
          candidates: ["llm-cred"],
        }),
        gate: "llm",
      })
      yield* buildRealOffer(llmGate, llmAskPolicy, llmCall)

      // 14. mcp
      mark(mcpGate.module.id)
      const mcpCall = asRequest({
        ...callFor({
          method: "POST",
          url: "https://mcp.linear.app/mcp",
          body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "create_issue", arguments: { title: "ship" } } }),
          headers: { "content-type": "application/json" },
          candidates: ["mcp-linear"],
          agentId: "laptop",
        }),
        gate: mcpGateId,
        credential_stamps: { "mcp-linear": "aa".repeat(16) },
      })
      yield* buildRealOffer(mcpGate, mcpDefaultPolicy, mcpCall)

      // 15. pg
      mark(pgGate.module.id)
      const vectorPath = resolve(import.meta.dirname, "../../../../../../proxy/docs/testdata/action_v1.json")
      const vec = Schema.decodeUnknownSync(VectorSchema)(JSON.parse(readFileSync(vectorPath, "utf8")))
      const readCall = classifyPgActionV1({
        ...vec.action,
        identity: { ...vec.action.identity, environment: "staging", tenant_label: "Acme Staging" },
        operation: {
          ...vec.action.operation,
          operation_id: "item.lookup",
          kind: "read",
          requested_role: "read",
          credential_id: "pg-sample-reader",
          resource_type: "order",
          resource_id: "ord_42",
          display_effect: "Look up order ord_42",
        },
      })
      const pgPolicy = Schema.decodeUnknownSync(PgPolicy)({
        targets: [
          {
            targetId: readCall.targetId,
            targetRevision: readCall.targetRevision,
            environment: readCall.environment,
            endpointHostPortDb: readCall.endpointHostPortDb,
            tlsCaSha256: readCall.tlsCaSha256,
            readCredentialId: "pg-sample-reader",
            readDbUser: "scro_reader",
            execCredentialId: "pg-sample-exec",
            execDbUser: "scro_exec",
            contractSha256: readCall.contractSha256,
            operations: [
              {
                operationId: readCall.operationId,
                kind: "read",
                opSha256: readCall.opSha256,
                sqlRevision: readCall.sqlRevision,
                expectedObjectSha256: readCall.expectedObjectSha256,
                mode: "ask",
              },
            ],
          },
        ],
        rules: [],
        grantCaps: [],
      })
      const pgIntent = buildPgIntentFromAction({
        agentId: "laptop",
        instanceId: "inst-1",
        requestId: "req_abcdefghijklmnopqrstuv",
        url: `https://pg.scro.agent/mcp/${readCall.targetId}`,
        bodyHmac: "a".repeat(64),
        action: readCall,
        credential: { id: "pg-sample-reader" },
      })
      const pgOffer = pgGrantOffer(pgPolicy, pgIntent)
      assert.isNotNull(pgOffer, "pg: expected non-null GrantOffer")
      if (pgOffer !== null) {
        assertMatrixForOffer({
          gate: pgGate,
          policy: pgPolicy,
          intent: pgIntent,
          offer: pgOffer,
        })
      }

      // 16. route
      mark(routeGate.module.id)
      const routeRequest = asRequest({
        ...callFor({ method: "DELETE", url: "https://api.example.com/v2/instances/i-1", candidates: ["r1"], body: "" }),
        gate: "route",
        ask_rule: "DELETE api.example.com/v2/instances/*",
      })
      const routeClassified = yield* classifyRoute(routeRequest)
      const routeDecision = evaluateWith(routePolicyRules, routeDefaultPolicy, { agentId: routeRequest.agent_id, actions: routeClassified.actions })
      const routeIntent = buildRouteIntent({
        call: routeRequest,
        url: routeClassified.url,
        decision: routeDecision,
        gathered: { facts: [], agentText: [], unreviewable: [] },
        credential: { id: "r1" },
        bodyHmac: "a".repeat(64),
      })
      const routeOffer = routeGrantOffer(routeDefaultPolicy, routeIntent)
      assert.isNotNull(routeOffer, "route: expected non-null GrantOffer")
      if (routeOffer !== null) assertMatrixForOffer({ gate: routeGate, policy: routeDefaultPolicy, intent: routeIntent, offer: routeOffer })

      // 17. ssh
      mark(sshGate.module.id)
      const sshAction = Result.getOrThrow(classifySshActionV1(sshLogin()))
      const sshIntent = buildSshIntent({ agentId: "laptop", instanceId: undefined, bodyHmac: "a".repeat(64), action: sshAction })
      const sshOffer = sshGrantOffer(sshDefaultPolicy, sshIntent)
      assert.isNotNull(sshOffer, "ssh: expected non-null GrantOffer")
      if (sshOffer !== null) assertMatrixForOffer({ gate: sshGate, policy: sshDefaultPolicy, intent: sshIntent, offer: sshOffer })

      // Fail if a new gate is added to servedGates without joining the legacy-compat matrix.
      assert.deepStrictEqual(
        servedGates.map((g) => g.id).sort(),
        [...covered].sort(),
        "legacy-compat matrix must cover every gate in servedGates",
      )
    }).pipe(Effect.provide(worldLayer(new TestWorld(), undefined, servedWithMocks))),
  )

  it.effect("negotiates client_capabilities[], ignores unknown caps, rejects malformed/oversized arrays, and keeps legacy supports_choice_cap clients off teardown", () =>
    Effect.gen(function* () {
      const browser = new TestBrowser()
      const phone = newAuthenticator()
      assert.strictEqual((yield* setUp(browser, phone)).status, 200)

      const hetznerCreate = asRequest({
        ...callFor({
          method: "POST",
          url: "https://api.hetzner.cloud/v1/servers",
          body: JSON.stringify({ name: "compat-vm", server_type: "cx23", image: "ubuntu-24.04", location: "fsn1" }),
          headers: { "content-type": "application/json" },
          candidates: ["hetzner-main"],
        }),
        gate: "hetzner",
      })
      const flow = handlerFor(testHetznerGate)
      const held = yield* Effect.forkChild(flow.decide(hetznerCreate, new AbortController().signal))
      const [id = ""] = yield* pendingApprovals(browser)
      yield* runOutHold()
      yield* Fiber.join(held)

      // Choose teardown on the web approval page.
      assert.strictEqual(
        (yield* browser.post(chooseRoute, "/api/approvals/choose", { approvalId: id, chosen: { width: "teardown", minutes: 60, uses: 1 } })).status,
        200,
      )

      // 1. Unknown capability name is ignored cleanly (forward compatibility).
      const futureReply = yield* vaultCall("approval.begin", {
        approval_id: id,
        client_capabilities: ["choice_cap_v1", "future_cap_v99"],
      })
      assert.strictEqual(futureReply.status, 200)
      const futureBegun = yield* begin("approval.begin", {
        approval_id: id,
        client_capabilities: ["choice_cap_v1", "future_cap_v99"],
      })
      assert.isTrue(Result.isSuccess(futureBegun))
      if (Result.isSuccess(futureBegun)) {
        assert.notInclude(futureBegun.success.model.grant?.choices.map((c) => c.width) ?? [], "teardown")
        assert.isNull(futureBegun.success.model.grant?.chosen ?? null)
        assert.isTrue(
          futureBegun.success.model.context.some(
            (line) => line.tone === "info" && line.text === "This version of the page cannot allow the delete too. It approves this request once.",
          ),
        )
      }

      // 2. Malformed or oversized client_capabilities are rejected with 400 bad_request.
      for (const bad of [
        ["UPPERCASE"],
        ["has-hyphen"],
        [""],
        ["a".repeat(65)],
        Array.from({ length: 33 }, (_, i) => `cap_${i}`),
      ]) {
        const res = yield* vaultCall("approval.begin", { approval_id: id, client_capabilities: bad })
        assert.strictEqual(res.status, 400, `expected 400 for malformed client_capabilities: ${JSON.stringify(bad)}`)
      }

      // 3. Legacy clients sending supports_choice_cap: true without client_capabilities NEVER get teardown,
      // drops chosen teardown pick to null, and gets the exact fallback info line.
      const ios100 = yield* begin("approval.begin", { approval_id: id, supports_choice_cap: true })
      assert.isTrue(Result.isSuccess(ios100))
      if (Result.isSuccess(ios100)) {
        assert.notInclude(ios100.success.model.grant?.choices.map((c) => c.width) ?? [], "teardown")
        assert.isNull(ios100.success.model.grant?.chosen ?? null)
        assert.isTrue(
          ios100.success.model.context.some(
            (line) => line.tone === "info" && line.text === "This version of the page cannot allow the delete too. It approves this request once.",
          ),
        )
      }

      // 4. Client advertising teardown_v1 receives teardown and its preselected choice.
      const current = yield* begin("approval.begin", {
        approval_id: id,
        supports_choice_cap: true,
        client_capabilities: ["choice_cap_v1", "teardown_v1"],
      })
      assert.isTrue(Result.isSuccess(current))
      if (Result.isSuccess(current)) {
        assert.include(current.success.model.grant?.choices.map((c) => c.width) ?? [], "teardown")
        assert.strictEqual(current.success.model.grant?.chosen?.width, "teardown")
      }
    }).pipe(Effect.provide(worldLayer(new TestWorld(), undefined, servedWithMocks))),
  )

  it.effect("offers a session group's SSH login no grant without grant_group_v1, and approves it once", () =>
    Effect.gen(function* () {
      const browser = new TestBrowser()
      const passkey = newAuthenticator()
      assert.strictEqual((yield* setUp(browser, passkey)).status, 200)
      const groupId = "fw:AAECAwQFBgc:g_build1"
      const { call, approvalId } = yield* heldLogin({ instanceId: `${groupId}/m_worker1` })
      const Offered = Schema.Struct({
        model: Schema.Struct({
          context: Schema.Array(Schema.Struct({ label: Schema.String, text: Schema.String })),
          grant: Schema.NullOr(Schema.Struct({ group: Schema.optionalKey(Schema.Struct({ id: Schema.String })) })),
        }),
      })
      const offered = (body: object) =>
        Effect.gen(function* () {
          const reply = yield* vaultCall("approval.begin", { approval_id: approvalId, ...body })
          assert.strictEqual(reply.status, 200, JSON.stringify(reply.body))
          return Schema.decodeUnknownSync(Offered)(reply.body).model
        })

      // Clients that omit `grant_group_v1` (whether sending no capabilities or only `supports_choice_cap`) may not handle `grant.group`.
      for (const legacy of [{}, { supports_choice_cap: true }]) {
        const model = yield* offered(legacy)
        assert.isNull(model.grant, JSON.stringify(legacy))
        assert.isTrue(model.context.some((line) => line.text.startsWith("This version of the app cannot limit a grant to one session.")))
      }
      const current = yield* offered({ client_capabilities: ["choice_cap_v1", "grant_group_v1"] })
      assert.strictEqual(current.grant?.group?.id, groupId)

      assert.strictEqual((yield* approve(browser, passkey, approvalId)).status, 200)
      const decision = yield* Fiber.join(call)
      assert.strictEqual(decision.decision, "allow")
      assert.isUndefined(decision.grant_id)
      assert.strictEqual(decision.proof?.grant_text, "null")
    }).pipe(Effect.provide(sshWorld())),
  )

  it.effect("lowers offer.cap to elementwise min when choice_cap_v1 is absent and passes approval.finish", () =>
    Effect.gen(function* () {
      const browser = new TestBrowser()
      const phone = newAuthenticator()
      assert.strictEqual((yield* setUp(browser, phone)).status, 200)

      const llmAskPolicy = {
        ...llmDefaultPolicy,
        rules: [...llmDefaultPolicy.rules, { action: "llm.invoke" as const, mode: "ask" as const }],
      }
      const draft = yield* browser.post(createPolicyDraft, "/api/policy/drafts", { gate: "llm", base: null, policy: llmAskPolicy })
      assert.strictEqual(draft.status, 200, JSON.stringify(draft.body))
      assert.strictEqual((yield* signDraft(phone, draft, true)).status, 200)

      const flow = handlerFor(llmGate)
      const call = asRequest({
        ...callFor({
          method: "POST",
          url: "https://api.openai.com/v1/chat/completions",
          body: JSON.stringify({ model: "gpt-4o", messages: [{ role: "user", content: "hi" }] }),
          headers: { "content-type": "application/json" },
          candidates: ["llm-cred"],
        }),
        gate: "llm",
      })
      const held = yield* Effect.forkChild(flow.decide(call, new AbortController().signal))
      const [id = ""] = yield* pendingApprovals(browser)
      yield* runOutHold()
      yield* Fiber.join(held)

      // Choose `exact` at its full cap (480m, 50,000 uses) which exceeds `anyModel`'s (240m, 10,000 uses).
      assert.strictEqual(
        (yield* browser.post(chooseRoute, "/api/approvals/choose", { approvalId: id, chosen: { width: "exact", minutes: 480, uses: 50_000 } })).status,
        200,
      )

      // Legacy client without choice_cap_v1 gets lowered offer.cap { 240, 10_000 }, no choice.cap,
      // and drops the 480m stored pick to chosen: null.
      const legacyReply = yield* vaultCall("approval.begin", { approval_id: id })
      assert.strictEqual(legacyReply.status, 200)
      const legacyBody = Schema.decodeUnknownSync(
        Schema.Struct({
          ceremony_id: Schema.String,
          model: Schema.Struct({
            grant: Schema.NullOr(
              Schema.Struct({
                cap: Schema.Struct({ minutes: Schema.Number, uses: Schema.Number }),
                choices: Schema.Array(
                  Schema.Struct({
                    width: Schema.String,
                    cap: Schema.optionalKey(Schema.Struct({ minutes: Schema.Number, uses: Schema.Number })),
                  }),
                ),
                chosen: Schema.NullOr(
                  Schema.Struct({
                    width: Schema.String,
                    minutes: Schema.Number,
                    uses: Schema.optionalKey(Schema.Number),
                  }),
                ),
              }),
            ),
          }),
        }),
      )(legacyReply.body)
      const grant = legacyBody.model.grant
      assert.isNotNull(grant)
      if (grant === null) return
      assert.deepStrictEqual(grant.cap, { minutes: 240, uses: 10_000 })
      assert.isTrue(grant.choices.every((c) => c.cap === undefined))
      assert.isNull(grant.chosen)

      // Stored pick whose minutes fit the lowered legacy cap (240) but whose uses exceed it (50_000 > 10_000)
      // MUST also drop to chosen: null (checked before stripping chosen.uses).
      assert.strictEqual(
        (yield* browser.post(chooseRoute, "/api/approvals/choose", { approvalId: id, chosen: { width: "exact", minutes: 240, uses: 50_000 } })).status,
        200,
      )
      const legacyOverUses = yield* begin("approval.begin", { approval_id: id })
      assert.isTrue(Result.isSuccess(legacyOverUses))
      if (Result.isSuccess(legacyOverUses)) {
        assert.isNull(legacyOverUses.success.model.grant?.chosen ?? null)
      }

      // Approving `anyModel` at the legacy client's lowered offer.cap passes approval.finish (HTTP 200).
      const finished = yield* approve(browser, phone, id, { width: "anyModel", minutes: grant.cap.minutes, uses: grant.cap.uses })
      assert.strictEqual(finished.status, 200, JSON.stringify(finished.body))
    }).pipe(Effect.provide(worldLayer(new TestWorld(), undefined, servedWithMocks))),
  )
})
