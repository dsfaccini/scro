/**
 * The Railway policy, grants, intent and presenter (`docs/design/railway.md`
 * §8.3, §8.5, §8.7): each row's default from a real request through its
 * lookups; locks; doubt, every and none fail closed; the grant widths and
 * the upload's preselected `exact`; the intent round trip with every view
 * item naming a part of it and no variable value in it; the effective diff
 * and the agent's proposals.
 */
import { assert, describe, it } from "@effect/vitest"
import { Effect, Result, Schema } from "effect"
import type { AuthorizeRequest } from "../authorize-request"
import { canonicalJson } from "../intent"
import { asJson, resolvePointer } from "../render-model"
import { type RailwayActionName, railwayActionNames, railwayActions } from "./actions"
import { checkedRailwayGrant, railwayGrantContains, railwayGrantCovers, type RailwayGrantScope, railwayGrantScopeFor, railwayGrantWidthsFor } from "./grant"
import { buildRailwayIntent, gatherRailwayIntent, parseRailwayIntent, railwayIntentSummary, railwayRetryRequest } from "./intent"
import { classifyRailwayWithLookups, type RailwayCallAction, RailwayResolver } from "./lookup"
import { authorize, fakeRailway } from "./lookup.fixture"
import { evaluateRailway, railwayDefaultPolicy, railwayGrantCapFor, RailwayPolicy, type RailwayRule } from "./policy"
import { railwayAgentProposalIssue, railwayPolicyDiff } from "./policy-diff"
import { railwayApprovalContext, railwayAskedAction, railwayGrantOffer, railwayPreselectedWidth, railwayPresenter } from "./present"
import { applyRailwayEdits } from "./proposal"
import { railwayRecheckDifference, railwaySignedAction, railwayStandingDenyKey } from "./recheck"
import { cli, op, realRequests } from "./real-requests.fixture"
import { ids, up } from "./requests.fixture"

const { workspace, project, environment, production, service, database, domain } = ids

const classified = (call: AuthorizeRequest) =>
  Effect.gen(function* () {
    const out = yield* Effect.result(Effect.provideService(classifyRailwayWithLookups(call), RailwayResolver, fakeRailway().resolver))
    if (Result.isFailure(out)) return assert.fail(`${call.url}: ${out.failure.code}: ${out.failure.message}`)
    return out.success.actions
  })

const decide = (policy: RailwayPolicy, call: AuthorizeRequest) => Effect.map(classified(call), (actions) => evaluateRailway(policy, { agentId: "laptop", actions }))

const intentOf = (call: AuthorizeRequest, policy: RailwayPolicy = railwayDefaultPolicy) =>
  Effect.gen(function* () {
    const decision = yield* decide(policy, call)
    const gathered = yield* gatherRailwayIntent(call, decision)
    return { intent: buildRailwayIntent({ call, url: call.url, decision, gathered, credential: { id: "railway-main" }, bodyHmac: "1".repeat(64) }), gathered }
  })

const only = (actions: ReadonlyArray<RailwayCallAction>, name: RailwayActionName): RailwayCallAction => {
  const found = actions.filter((a) => a.action === name)
  const [a] = found
  if (found.length !== 1 || a === undefined) throw new Error(`${found.length} ${name} actions`)
  return a
}

const withRules = (rules: ReadonlyArray<RailwayRule>): RailwayPolicy => ({ rules: [...railwayDefaultPolicy.rules, ...rules], grantCaps: [] })

const deploy = authorize(up(service))
const variables = (values: Readonly<Record<string, string>>) =>
  authorize(cli("gql/mutations/strings/VariableCollectionUpsert.graphql", { projectId: project, environmentId: environment, serviceId: service, variables: values }))

describe("the default policy", () => {
  it("gives each unlocked action its default mode, and none to a locked one", () => {
    for (const name of railwayActionNames) {
      const rules = railwayDefaultPolicy.rules.filter((r) => r.action === name)
      if (railwayActions[name].locked) assert.deepStrictEqual(rules, [], name)
      else assert.deepStrictEqual(rules, [{ action: name, mode: railwayActions[name].defaultMode }], name)
    }
    assert.isTrue(Schema.is(RailwayPolicy)(railwayDefaultPolicy))
  })

  for (const [want, sent] of realRequests) {
    it.effect(`decides ${want} from a real request as its row's default`, () =>
      Effect.gen(function* () {
        const decision = yield* decide(railwayDefaultPolicy, authorize(sent))
        const mine = decision.actions.find((d) => d.action.action === want)
        assert.isDefined(mine, `${want} in ${decision.actions.map((d) => d.action.action).join(", ")}`)
        assert.strictEqual(mine?.mode, railwayActions[want].locked ? "deny" : railwayActions[want].defaultMode, want)
      }),
    )
  }
})

describe("locked actions", () => {
  it.effect("are deny under a policy that allows *", () =>
    Effect.gen(function* () {
      const all: RailwayPolicy = { rules: [{ action: "*", mode: "allow" }], grantCaps: [] }
      for (const [want, sent] of realRequests) {
        if (!railwayActions[want].locked) continue
        const decision = yield* decide(all, authorize(sent))
        assert.strictEqual(decision.mode, "deny", want)
      }
    }),
  )

  it("cannot be loosened by a rule or an override", () => {
    assert.isFalse(Schema.is(RailwayPolicy)({ rules: [{ action: "credential.mint", mode: "allow" }], grantCaps: [] }))
    assert.isFalse(Schema.is(RailwayPolicy)({ rules: [], grantCaps: [{ action: "credential.mint", cap: { minutes: 60, uses: 5 } }] }))
    assert.isTrue(Schema.is(RailwayPolicy)({ rules: [], grantCaps: [{ action: "service.deploy", cap: { minutes: 60, uses: 5 } }] }))
    assert.isFalse(Schema.is(RailwayPolicy)({ rules: [], grantCaps: [{ action: "service.deploy", cap: { minutes: 1441, uses: 5 } }] }))
    assert.isTrue(Schema.is(RailwayPolicy)({ rules: [], grantCaps: [{ action: "service.deploy", cap: { minutes: 5, uses: 1 } }] }))
  })
})

describe("rules", () => {
  it.effect("match a project, an environment and a service by id", () =>
    Effect.gen(function* () {
      const allowStaging = withRules([{ action: "service.deploy", project, environment, mode: "allow" }])
      assert.strictEqual((yield* decide(allowStaging, deploy)).mode, "allow")
      const production = authorize({ ...up(service), url: (up(service).url ?? "").replace(environment, ids.production) })
      assert.strictEqual((yield* decide(allowStaging, production)).mode, "ask")
      const otherService = withRules([{ action: "service.deploy", service: database, mode: "allow" }])
      assert.strictEqual((yield* decide(otherService, deploy)).mode, "ask")
    }),
  )

  it.effect("read every environment as doubt: only * in an allow, and an ask or deny on one environment matches it", () =>
    Effect.gen(function* () {
      const create = authorize(cli("gql/mutations/strings/ServiceCreate.graphql", { projectId: project, environmentId: environment }))
      assert.strictEqual(only(yield* classified(create), "service.create").environment, "*")
      assert.strictEqual((yield* decide(withRules([{ action: "service.create", environment, mode: "allow" }]), create)).mode, "ask")
      assert.strictEqual((yield* decide(withRules([{ action: "service.create", project, mode: "allow" }]), create)).mode, "allow")
      assert.strictEqual((yield* decide(withRules([{ action: "service.create", project, mode: "allow" }, { action: "service.create", project, environment: production, mode: "deny" }]), create)).mode, "deny")
    }),
  )

  it.effect("match a target the action does not act within only by *: a new service, the shared variables", () =>
    Effect.gen(function* () {
      const shared = authorize(op("mutation($input: VariableCollectionUpsertInput!) { variableCollectionUpsert(input: $input) }", { input: { projectId: project, environmentId: environment, variables: { A: "1" } } }))
      const write = only(yield* classified(shared), "variable.write")
      assert.strictEqual(write.service, "")
      assert.strictEqual((yield* decide(withRules([{ action: "variable.write", service: "*", mode: "allow" }]), shared)).mode, "allow")
      assert.strictEqual((yield* decide(withRules([{ action: "variable.write", service, mode: "allow" }]), shared)).mode, "ask")
    }),
  )

  it.effect("let no allow narrower than * reach a request shown by id alone (§8.3)", () =>
    Effect.gen(function* () {
      const remove = authorize(cli("gql/mutations/strings/ServiceDomainDelete.graphql", { id: domain }))
      const a = only(yield* classified(remove), "domain.write")
      assert.deepStrictEqual([a.idOnly, a.resource], [true, `domain/${domain}`])
      assert.strictEqual((yield* decide(withRules([{ action: "domain.write", project, mode: "allow" }]), remove)).mode, "ask")
      assert.strictEqual((yield* decide(withRules([{ action: "domain.write", project, mode: "deny" }]), remove)).mode, "deny")
    }),
  )
})

describe("grants", () => {
  const limit = { minutes: 15, uses: 5 }
  const scope = (action: RailwayCallAction, width: "exact" | "anyOperation"): RailwayGrantScope => {
    const out = railwayGrantScopeFor(railwayDefaultPolicy, { agentId: "laptop", action, width, limit })
    if (Result.isFailure(out)) throw new Error(out.failure.message)
    return out.success
  }
  const grant = (s: RailwayGrantScope) => ({ id: "g1", scope: s, createdAt: 0, used: 0 })

  it.effect("exact covers the same field on the same targets; anyOperation any deploy of that service in that environment", () =>
    Effect.gen(function* () {
      const a = only(yield* classified(deploy), "service.deploy")
      assert.deepStrictEqual(railwayGrantWidthsFor(a), ["exact", "anyOperation"])
      const exact = scope(a, "exact")
      assert.deepStrictEqual(exact, {
        agentId: "laptop",
        action: "service.deploy",
        width: "exact",
        field: "up",
        targets: { workspace, project, environment, service, resource: "(none)" },
        limit,
      })
      const covers = (s: RailwayGrantScope, action: RailwayCallAction) => railwayGrantCovers(railwayDefaultPolicy, grant(s), { agentId: "laptop", action, now: 1 })
      assert.isTrue(covers(exact, only(yield* classified(deploy), "service.deploy")))
      const redeploy = only(yield* classified(authorize(op("mutation($e: String!, $s: String!) { serviceInstanceRedeploy(environmentId: $e, serviceId: $s) }", { e: environment, s: service }))), "service.deploy")
      assert.isFalse(covers(exact, redeploy))
      assert.isTrue(covers(scope(a, "anyOperation"), redeploy))
      assert.isFalse(covers(exact, only(yield* classified(authorize(up(database))), "service.deploy")))
      assert.isTrue(railwayGrantContains(scope(a, "anyOperation"), exact))
      assert.isFalse(railwayGrantContains(exact, scope(a, "anyOperation")))
      assert.isFalse(railwayGrantCovers(railwayDefaultPolicy, grant(exact), { agentId: "other", action: a, now: 1 }))
    }),
  )

  it.effect("only exact for an ask shown by id, and none past the cap or for a failed lookup", () =>
    Effect.gen(function* () {
      const remove = only(yield* classified(authorize(cli("gql/mutations/strings/ServiceDomainDelete.graphql", { id: domain }))), "domain.write")
      assert.deepStrictEqual(railwayGrantWidthsFor(remove), ["exact"])
      const a = only(yield* classified(deploy), "service.deploy")
      assert.isTrue(Result.isFailure(railwayGrantScopeFor(railwayDefaultPolicy, { agentId: "laptop", action: a, width: "exact", limit: { minutes: 16, uses: 5 } })))
      assert.deepStrictEqual(railwayGrantWidthsFor({ ...a, lookupFailed: "x" }), [])
      const text = canonicalJson(scope(a, "exact"))
      if (Result.isFailure(text)) return assert.fail("not canonical")
      assert.isTrue(Result.isSuccess(checkedRailwayGrant(railwayDefaultPolicy, { agentId: "laptop", action: a }, scope(a, "exact"), text.success)))
      assert.isTrue(Result.isFailure(checkedRailwayGrant(railwayDefaultPolicy, { agentId: "laptop", action: a }, scope(a, "exact"), text.success.replace(service, database))))
    }),
  )
})

describe("the intent and the approval view", () => {
  it.effect("keeps omitted inputs with their Railway GraphQL mutation, even for repeated fields", () =>
    Effect.gen(function* () {
      const { intent } = yield* intentOf(authorize(op(`mutation($a: VariableCollectionUpsertInput!, $b: VariableCollectionUpsertInput!) {
        first: variableCollectionUpsert(input: $a)
        second: variableCollectionUpsert(input: $b)
      }`, {
        a: { projectId: project, environmentId: environment, serviceId: service, variables: { SAMPLE: "fixture-a" } },
        b: { projectId: project, environmentId: environment, serviceId: service, variables: { SAMPLE: "fixture-b" }, skipDeploys: true },
      })))
      const unshown = intent.facts.find((fact) => fact.key === "request:unshown")?.value ?? ""
      assert.include(unshown, "1. variableCollectionUpsert.input.variables")
      assert.include(unshown, "2. variableCollectionUpsert.input.variables")
      assert.include(unshown, "2. variableCollectionUpsert.input.skipDeploys")
      assert.notInclude(unshown, "input.serviceId")
      assert.notInclude(JSON.stringify(intent), "fixture-")
    }),
  )

  it.effect("round-trips through canonical JSON, and every view item names a part of it", () =>
    Effect.gen(function* () {
      for (const [want, sent] of realRequests) {
        if (railwayActions[want].defaultMode !== "ask" || railwayActions[want].locked) continue
        const { intent } = yield* intentOf(authorize(sent))
        const text = canonicalJson(intent)
        if (Result.isFailure(text)) return assert.fail(`${want}: not canonical: ${text.failure.message}`)
        assert.isTrue(Result.isSuccess(parseRailwayIntent(text.success)), want)
        const doc = asJson(intent)
        if (doc === undefined) throw new Error("not JSON")
        for (const section of railwayPresenter.approval(intent)) {
          for (const item of section.items) {
            const node = resolvePointer(doc, item.ref)
            assert.isTrue(node !== undefined && (item.style === "document" || node === null || typeof node !== "object"), `${want}: ${item.ref}`)
          }
        }
      }
    }),
  )

  it.effect("names the project, environment and service, and a variable write's names but never a value", () =>
    Effect.gen(function* () {
      const { intent } = yield* intentOf(variables({ API_KEY: "s3cr3t-value", DATABASE_URL: "${{Postgres.DATABASE_URL}}" }))
      assert.strictEqual(railwayIntentSummary(intent), `variable.write on "api" ("staging") in "shop" (+1 more)`)
      // The first section says what the request does, in the mutation field's words.
      assert.strictEqual(railwayPresenter.approval(intent)[0]?.title, "Variable collection upsert")
      assert.deepInclude(intent.actions[0] ?? {}, { variables: ["API_KEY", "DATABASE_URL"], named: { project: "shop", environment: "staging", service: "api" } })
      const namedService = railwayPresenter.approval(intent)[0]?.items.find((item) => item.ref === "/actions/0/named/service")
      assert.strictEqual(namedService?.label, "Service from Railway")
      assert.strictEqual(namedService?.style, "code")
      const text = canonicalJson(intent)
      assert.notInclude(Result.getOrElse(text, () => ""), "s3cr3t")
      assert.deepStrictEqual(
        intent.facts.map((f) => f.key),
        [
          "finding:0:Redeploys",
          "finding:1:Variable reference",
          "loophole:variable.write",
          "loophole:secret.read",
          "request:unshown",
        ],
      )
      assert.include(intent.facts.at(-1)?.value, "input.variables")
      assert.deepInclude(railwayApprovalContext(railwayDefaultPolicy, intent, null)[0], { label: "Not shown here", tone: "warning" })
    }),
  )

  it.effect("preselects exact at the cap on the upload's deploy only; the offer itself names no choice (C287)", () =>
    Effect.gen(function* () {
      const { intent } = yield* intentOf(deploy)
      const action = railwayAskedAction(intent)
      if (action === undefined) return assert.fail("no asked action")
      assert.strictEqual(railwayPreselectedWidth(action), "exact")
      const offer = railwayGrantOffer(railwayDefaultPolicy, intent)
      assert.deepStrictEqual([offer?.cap, offer?.choices.map((c) => c.width), offer?.chosen], [{ minutes: 15, uses: 5 }, ["exact", "anyOperation"], null])
      const redeploy = yield* intentOf(authorize(op("mutation($e: String!, $s: String!) { serviceInstanceRedeploy(environmentId: $e, serviceId: $s) }", { e: environment, s: service })))
      const other = railwayAskedAction(redeploy.intent)
      assert.isUndefined(other === undefined ? undefined : railwayPreselectedWidth(other))
      // Creating a service and deploying it ask twice, so the upload with no service gets no grant.
      const created = yield* intentOf(authorize(up("")))
      assert.isNull(railwayGrantOffer(railwayDefaultPolicy, created.intent))
      if (offer === null) return assert.fail("no offer")
      assert.deepStrictEqual(railwayApprovalContext(railwayDefaultPolicy, intent, offer), [
        { label: "Not shown here", text: "Approving sends the body unseen.", tone: "warning" },
      ])
      assert.deepStrictEqual(railwayApprovalContext(railwayDefaultPolicy, intent, { ...offer, chosen: { width: "exact", minutes: 15 } }), [
        { label: "Not shown here", text: "Approving sends the body unseen.", tone: "warning" },
      ])
    }),
  )

  it.effect("denies an ask whose place no lookup can name as unreviewable, and asks one shown by id", () =>
    Effect.gen(function* () {
      const token = yield* intentOf(authorize(op("mutation($id: String!) { projectTokenDelete(id: $id) }", { id: "tok-1" })))
      assert.lengthOf(token.gathered.unreviewable, 1)
      assert.include(token.gathered.unreviewable[0] ?? "", "scro cannot name its project on Railway")
      const archive = yield* intentOf(authorize(cli("gql/mutations/strings/CloudAgentArchive.graphql", { id: "agent-1" })))
      assert.deepStrictEqual(archive.gathered.unreviewable, [])
    }),
  )

  it("keeps the call's request hash as the fingerprint: the upload keeps body_sha256", () => {
    assert.isUndefined(railwayRetryRequest(deploy))
  })

  it.effect("blocks railqlQuery(environmentId) when a service-scoped deny covers data.read on any service", () =>
    Effect.gen(function* () {
      const policy = withRules([
        { action: "data.read", workspace, project, environment, mode: "allow" },
        { action: "data.read", workspace, project, environment, service: database, mode: "deny" },
      ])
      const call = authorize(
        op("query($e: String, $q: String!, $s: DateTime!) { railqlQuery(environmentId: $e, query: $q, startDate: $s) { __typename } }", {
          e: environment,
          q: "logs",
          s: "2026-12-26T00:00:00Z",
        }),
      )
      const decision = yield* decide(policy, call)
      assert.strictEqual(decision.mode, "deny")
      assert.strictEqual(only(yield* classified(call), "data.read").service, "*")
    }),
  )
})

describe("the re-check and the standing deny", () => {
  it.effect("compare what the lookups read again", () =>
    Effect.gen(function* () {
      const actions = yield* classified(deploy)
      const signed = actions.map(railwaySignedAction)
      assert.isUndefined(railwayRecheckDifference(signed, actions))
      const moved = actions.map((a) => ({ ...a, service: database }))
      assert.include(railwayRecheckDifference(signed, moved) ?? "", `its service was ${service} and is now ${database}`)
      assert.notStrictEqual(railwayStandingDenyKey("laptop", signed), railwayStandingDenyKey("laptop", moved.map(railwaySignedAction)))
    }),
  )
})

describe("the effective diff and proposals", () => {
  it("shows a loosening and its loophole warning, and stops an agent from allowing a high-impact action", () => {
    const next = withRules([{ action: "service.deploy", project, environment, mode: "allow" }])
    const diff = railwayPolicyDiff(railwayDefaultPolicy, next)
    assert.isTrue(diff.modes.some((m) => m.loosens && m.action === "service.deploy" && m.where.environment === environment))
    assert.isFalse(diff.modes.some((m) => m.loosens && m.where.environment === "(every)"))
    assert.deepInclude(railwayAgentProposalIssue(railwayDefaultPolicy, next) ?? {}, { _tag: "HighImpact" })
    const settings = withRules([{ action: "service.settings_write", project, mode: "allow" }])
    assert.isUndefined(railwayAgentProposalIssue(railwayDefaultPolicy, settings))
    const applied = applyRailwayEdits(railwayDefaultPolicy, [{ _tag: "AddRule", rule: { action: "service.settings_write", project, mode: "allow" } }])
    assert.isTrue(Result.isSuccess(applied))
    assert.isTrue(Result.isFailure(applyRailwayEdits(railwayDefaultPolicy, [{ _tag: "AddRule", rule: { action: "access.grant", mode: "allow" } }])))
  })
})

describe("sandboxCreate publicDomains policy and facts", () => {
  it.effect("still asks under a sandbox.write allow rule, records domains and loophole in facts, and caps network.expose at 15 min / 5", () =>
    Effect.gen(function* () {
      const req = authorize(
        op("mutation($input: SandboxCreateInput!) { sandboxCreate(input: $input) { id } }", {
          input: {
            environmentId: environment,
            networkIsolation: "PRIVATE",
            publicDomains: [{ port: 8080, prefix: "demo" }, { port: 3000 }],
          },
        }),
      )
      const allowSandboxWrite = withRules([{ action: "sandbox.write", environment, mode: "allow" }])
      const decision = yield* decide(allowSandboxWrite, req)
      assert.strictEqual(decision.mode, "ask")
      const { intent } = yield* intentOf(req, allowSandboxWrite)
      const domainFact = intent.facts.find((f) => f.label === "Finding: Public domains")
      assert.isDefined(domainFact)
      assert.include(domainFact?.value ?? "", '"demo"')
      assert.include(domainFact?.value ?? "", "8080")
      assert.include(domainFact?.value ?? "", "port 3000")
      assert.isTrue(intent.facts.some((f) => f.key === "loophole:network.expose"))
      assert.deepStrictEqual(railwayGrantCapFor(railwayDefaultPolicy, "network.expose"), { minutes: 15, uses: 5 })
      const expose = only(yield* classified(req), "network.expose")
      assert.deepStrictEqual(railwayGrantWidthsFor(expose), ["exact"])
    }),
  )
})

