import { assert, describe, it } from "@effect/vitest"
import { sentenceText } from "@scro/core"
import {
  buildRailwayIntent,
  classifyRailwayWithLookups,
  evaluateRailway,
  gatherRailwayIntent,
  railwayDefaultPolicy,
  railwayOperationWords,
  RailwayResolver,
} from "@scro/core/railway"
import { Effect } from "effect"
import { authorize, fakeRailway } from "../../../../../packages/core/src/railway/lookup.fixture"
import { cli, op } from "../../../../../packages/core/src/railway/real-requests.fixture"
import { ids, up } from "../../../../../packages/core/src/railway/requests.fixture"
import { railwayApprovalPages, railwayTargetChips } from "./pages"

const intentFor = (sent: Parameters<typeof authorize>[0]) =>
  Effect.gen(function* () {
    const call = authorize(sent)
    const { actions } = yield* classifyRailwayWithLookups(call)
    const decision = evaluateRailway(railwayDefaultPolicy, { agentId: call.agent_id, actions })
    const gathered = yield* gatherRailwayIntent(call, decision)
    return buildRailwayIntent({ call, url: call.url, decision, gathered, credential: { id: "railway-main" }, bodyHmac: "1".repeat(64) })
  }).pipe(Effect.provideService(RailwayResolver, fakeRailway().resolver))

describe("Railway approval pages", () => {
  it.effect("uses action.named human names in StopAsking options and railwayTargetChips", () =>
    Effect.gen(function* () {
      const intent = yield* intentFor(
        op("mutation($input: VariableUpsertInput!) { variableUpsert(input: $input) }", {
          input: { projectId: ids.project, environmentId: ids.environment, serviceId: ids.service, name: "LOG_LEVEL", value: "info" },
        }),
      )
      const options = railwayApprovalPages.options(railwayDefaultPolicy, intent)
      const reaches = options?.stopAsking?.reaches ?? []
      assert.deepStrictEqual(
        reaches.map((r) => [r.reach, sentenceText(r.parts ?? [])]),
        [
          ["service", 'set or delete any variable of service "api" in environment "staging" of project "shop"'],
          ["environment", 'set or delete any variable in environment "staging" of project "shop"'],
          ["project", 'set or delete any variable in project "shop"'],
        ],
      )
      for (const reach of reaches) {
        assert.notInclude(reach.sentence, ids.service)
        assert.notInclude(reach.sentence, ids.environment)
        assert.notInclude(reach.sentence, ids.project)
      }
      assert.deepStrictEqual(railwayTargetChips(intent), [
        { tone: "a", label: "Service", text: "api" },
        { tone: "b", label: "Environment", text: "staging" },
        { tone: "c", label: "Operation", text: "Mutation.variableUpsert" },
      ])
      const blankNamed = {
        ...intent,
        actions: intent.actions.map((a) => ({ ...a, named: { project: "shop", service: "", environment: "(unknown)" } })),
      }
      assert.deepStrictEqual(railwayTargetChips(blankNamed), [
        { tone: "a", label: "Service", text: ids.service },
        { tone: "b", label: "Environment", text: ids.environment },
        { tone: "c", label: "Operation", text: "Mutation.variableUpsert" },
      ])
    }),
  )

  it.effect("shows all environments instead of literal * in railwayTargetChips for everyEnvironment mutations", () =>
    Effect.gen(function* () {
      const intent = yield* intentFor(
        op("mutation($serviceId: String!, $input: ServiceInstanceUpdateInput!) { serviceInstanceUpdate(serviceId: $serviceId, input: $input) }", {
          serviceId: ids.service,
          input: { numReplicas: 2 },
        }),
      )
      assert.deepStrictEqual(railwayTargetChips(intent), [
        { tone: "a", label: "Service", text: "api" },
        { tone: "b", label: "Environment", text: "all environments" },
        { tone: "c", label: "Operation", text: "Mutation.serviceInstanceUpdate" },
      ])
    }),
  )

  it.effect("uses concise railwayOperationWords for up, Query.variables, Query.deploymentLogs, and other Query fields", () =>
    Effect.gen(function* () {
      assert.strictEqual(railwayOperationWords("up"), "Upload and deploy")
      assert.strictEqual(railwayOperationWords("Query.variables"), "Read variables")
      assert.strictEqual(railwayOperationWords("Query.deploymentLogs"), "Read deployment logs")
      assert.strictEqual(railwayOperationWords("Query.httpLogs"), "Read HTTP logs")
      assert.strictEqual(railwayOperationWords("Query.dnsQueryLogs"), "Read DNS query logs")
      assert.strictEqual(railwayOperationWords("Query.railqlQuery"), "Run RailQL query")
      assert.strictEqual(railwayOperationWords("Query.project"), "Read project")

      const upload = yield* intentFor(up(ids.service))
      assert.strictEqual(sentenceText(railwayApprovalPages.requestSentence?.(upload) ?? []), 'upload and deploy on "api" ("staging") in "shop"')

      const vars = yield* intentFor(
        cli("gql/queries/strings/VariablesForServiceDeployment.graphql", {
          projectId: ids.project,
          environmentId: ids.environment,
          serviceId: ids.service,
        }),
      )
      assert.strictEqual(sentenceText(railwayApprovalPages.requestSentence?.(vars) ?? []), 'read deployment variables on "api" ("staging") in "shop"')

      const logs = yield* intentFor(op("query($id: String!) { deploymentLogs(deploymentId: $id) { message } }", { id: ids.deployment }))
      assert.strictEqual(sentenceText(railwayApprovalPages.requestSentence?.(logs) ?? []), 'read deployment logs on "api" ("staging") in "shop"')
    }),
  )

  it.effect("preserves requestSentence and targetChips on multi-action railway up new-service requests", () =>
    Effect.gen(function* () {
      const intent = yield* intentFor(up(""))
      assert.strictEqual(sentenceText(railwayApprovalPages.requestSentence?.(intent) ?? []), 'create and deploy a new service ("staging") in "shop"')
      assert.deepStrictEqual(railwayTargetChips(intent), [
        { tone: "a", label: "Service", text: "new service" },
        { tone: "b", label: "Environment", text: "staging" },
        { tone: "c", label: "Operation", text: "up" },
      ])
      assert.isNull(railwayApprovalPages.options(railwayDefaultPolicy, intent))
      assert.isNull(railwayApprovalPages.grantOffer(railwayDefaultPolicy, intent))
    }),
  )
})
