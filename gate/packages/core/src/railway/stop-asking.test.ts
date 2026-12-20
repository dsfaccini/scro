/**
 * "From now on" on the gate `railway` and what settles or ends a yes
 * (`docs/design/railway.md` §8.3, `docs/design/gate-parity.md` G2, G3):
 * drafts on this service in this environment, this environment and this
 * project, each offered only when it allows the request and only at the
 * reaches whose ids the request names; settling and a version's end of a
 * yes judged on the stored intent.
 */
import { assert, describe, it } from "@effect/vitest"
import { Effect, Result } from "effect"
import type { AuthorizeRequest } from "../authorize-request"
import { railwayGrantScopeFor } from "./grant"
import { buildRailwayIntent, gatherRailwayIntent } from "./intent"
import { classifyRailwayWithLookups, RailwayResolver } from "./lookup"
import { authorize, fakeRailway } from "./lookup.fixture"
import { evaluateRailway, railwayDefaultPolicy, type RailwayPolicy } from "./policy"
import { railwayAskedAction } from "./present"
import { cli, op } from "./real-requests.fixture"
import { ids, up } from "./requests.fixture"
import { railwayLetsThrough, railwayPolicyEnds, railwayRuleReach, railwayStopAskingDrafts } from "./stop-asking"

const { project, environment, service } = ids

const intentOf = (policy: RailwayPolicy, call: AuthorizeRequest) =>
  Effect.gen(function* () {
    const out = yield* Effect.result(Effect.provideService(classifyRailwayWithLookups(call), RailwayResolver, fakeRailway().resolver))
    if (Result.isFailure(out)) return assert.fail(`${call.url}: ${out.failure.message}`)
    const decision = evaluateRailway(policy, { agentId: "laptop", actions: out.success.actions })
    const gathered = yield* gatherRailwayIntent(call, decision)
    return buildRailwayIntent({ call, url: call.url, decision, gathered, credential: { id: "railway-main" }, bodyHmac: "1".repeat(64) })
  })

const restart = authorize(cli("gql/mutations/strings/DeploymentRestart.graphql", { id: ids.deployment }))

describe("from now on on Railway", () => {
  it.effect("drafts this service in this environment, then the environment, then the project, each allowing the request for every agent", () =>
    Effect.gen(function* () {
      const intent = yield* intentOf(railwayDefaultPolicy, restart)
      const drafts = railwayStopAskingDrafts(railwayDefaultPolicy, intent)
      assert.deepStrictEqual(
        drafts.map((d) => [d.reach, d.rule]),
        [
          ["service", { action: "deployment.control", project, environment, service, mode: "allow" }],
          ["environment", { action: "deployment.control", project, environment, mode: "allow" }],
          ["project", { action: "deployment.control", project, mode: "allow" }],
        ],
      )
      assert.strictEqual(railwayRuleReach(drafts[0]?.rule ?? { action: "*", mode: "deny" }), `do deployment.control on service ${service} in environment ${environment} of project ${project}`)
      assert.strictEqual(railwayRuleReach(drafts[2]?.rule ?? { action: "*", mode: "deny" }), `do deployment.control in project ${project}`)
      const action = railwayAskedAction(intent)
      if (action === undefined) return assert.fail("no asked action")
      for (const d of drafts) assert.strictEqual(evaluateRailway(d.policy, { agentId: "other", actions: [action] }).mode, "allow")
    }),
  )

  it.effect("offers only the project for a request on every environment, and nothing where it names no project", () =>
    Effect.gen(function* () {
      const create = yield* intentOf(railwayDefaultPolicy, authorize(cli("gql/mutations/strings/ServiceCreate.graphql", { projectId: project, environmentId: environment })))
      assert.deepStrictEqual(
        railwayStopAskingDrafts(railwayDefaultPolicy, create).map((d) => d.reach),
        ["project"],
      )
      const domain = yield* intentOf(railwayDefaultPolicy, authorize(cli("gql/mutations/strings/ServiceDomainDelete.graphql", { id: ids.domain })))
      assert.deepStrictEqual(railwayStopAskingDrafts(railwayDefaultPolicy, domain), [])
      const init = yield* intentOf(railwayDefaultPolicy, authorize(cli("gql/mutations/strings/ProjectCreate.graphql", { name: "api", workspaceId: ids.workspace })))
      assert.deepStrictEqual(railwayStopAskingDrafts(railwayDefaultPolicy, init), [])
    }),
  )

  it.effect("offers none for an action with no grant, such as project.delete, nor where a narrower ask the person wrote stays", () =>
    Effect.gen(function* () {
      const remove = yield* intentOf(railwayDefaultPolicy, authorize(cli("gql/mutations/strings/ProjectScheduleDelete.graphql", { id: project })))
      assert.deepStrictEqual(railwayStopAskingDrafts(railwayDefaultPolicy, remove), [])
      const strict: RailwayPolicy = { ...railwayDefaultPolicy, rules: [...railwayDefaultPolicy.rules, { action: "deployment.control", project, environment, service, mode: "ask" }] }
      const intent = yield* intentOf(strict, restart)
      assert.deepStrictEqual(
        railwayStopAskingDrafts(strict, intent).map((d) => d.reach),
        ["service"],
      )
    }),
  )
})

describe("settling and the end of a yes", () => {
  it.effect("settle by a policy that allows the request or a grant that covers it, and end a yes a version denies", () =>
    Effect.gen(function* () {
      const intent = yield* intentOf(railwayDefaultPolicy, authorize(up(service)))
      assert.isFalse(railwayLetsThrough(railwayDefaultPolicy, intent, [], 1))
      const action = railwayAskedAction(intent)
      if (action === undefined) return assert.fail("no asked action")
      const scope = railwayGrantScopeFor(railwayDefaultPolicy, { agentId: "laptop", action, width: "exact", limit: { minutes: 15, uses: 5 } })
      if (Result.isFailure(scope)) return assert.fail(scope.failure.message)
      const grant = { id: "g1", scope: scope.success, createdAt: 0, used: 0 }
      assert.isTrue(railwayLetsThrough(railwayDefaultPolicy, intent, [grant], 1))
      assert.isFalse(railwayLetsThrough(railwayDefaultPolicy, intent, [grant], 16 * 60_000))
      const allow: RailwayPolicy = { ...railwayDefaultPolicy, rules: [...railwayDefaultPolicy.rules, { action: "service.deploy", project, environment, service, mode: "allow" }] }
      const deny: RailwayPolicy = { ...railwayDefaultPolicy, rules: [...railwayDefaultPolicy.rules, { action: "service.deploy", project, mode: "deny" }] }
      assert.deepStrictEqual(
        [railwayPolicyEnds(allow, intent, grant, 1), railwayPolicyEnds(deny, intent, null, 1), railwayPolicyEnds(railwayDefaultPolicy, intent, grant, 1)],
        ["policy", "forbidden", null],
      )
    }),
  )

  it.effect("do not settle a request an allow of another service would let through", () =>
    Effect.gen(function* () {
      const intent = yield* intentOf(railwayDefaultPolicy, authorize(op("mutation($e: String!, $s: String!) { serviceInstanceRedeploy(environmentId: $e, serviceId: $s) }", { e: environment, s: service })))
      const other: RailwayPolicy = { ...railwayDefaultPolicy, rules: [...railwayDefaultPolicy.rules, { action: "service.deploy", service: ids.database, mode: "allow" }] }
      assert.isFalse(railwayLetsThrough(other, intent, [], 1))
    }),
  )
})
