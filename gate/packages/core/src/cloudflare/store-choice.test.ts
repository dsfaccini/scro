/**
 * The store choice "Let agents do what this token allows" (C365,
 * `docs/design/service-onboarding.md` P9): the policy version it signs,
 * decided against one real request per action of the table, and the read of
 * the token's accounts.
 */
import { assert, describe, it } from "@effect/vitest"
import { Effect, Result, Schema } from "effect"
import providerFixturesRaw from "../../../../../proxy/docs/testdata/provider_responses.json"
import type { AuthorizeRequest } from "../authorize-request"
import { utf8 } from "../digest"
import { cloudflareActions } from "./actions"
import { CloudflareResolver, classifyCloudflareWithLookups, cloudflareFetchPaths } from "./lookup"
import { cloudflareDefaultPolicy, CloudflarePolicy, evaluateCloudflare } from "./policy"
import { cloudflarePolicyDiff } from "./policy-diff"
import { account, api, authorize, envelope, errorEnvelope, fakeCloudflare, realRequests, type Sent, zone, zoneAnswer } from "./requests.fixture"
import {
  cloudflareAccountsPath,
  cloudflareStoreChoiceActions,
  cloudflareStoreChoiceAllowed,
  cloudflareStoreChoiceDenied,
  cloudflareStoreChoiceRules,
  readCloudflareAccounts,
  withCloudflareStoreChoice,
} from "./store-choice"

/** A Cloudflare that answers every lookup: the zone, any record by id, any Workers v2 Worker as `api`, settings with no binding. */
const everything = () =>
  fakeCloudflare((url) => {
    const record = /\/dns_records\/([0-9a-f]{32})$/.exec(url)
    if (record !== null) return envelope({ id: record[1], name: "api.example.com", type: "A", content: "198.51.100.4", proxied: true })
    const worker = /\/workers\/workers\/([^/]+)$/.exec(url)
    if (worker !== null) return envelope({ id: worker[1], name: "api" })
    if (url.endsWith("/settings")) return envelope({ bindings: [] })
    return url === `${api}/zones/${zone}` ? zoneAnswer : undefined
  })

const decide = (policy: CloudflarePolicy, sent: Sent) =>
  Effect.gen(function* () {
    const call: AuthorizeRequest = authorize(sent)
    const out = yield* Effect.result(Effect.provideService(classifyCloudflareWithLookups(call), CloudflareResolver, everything().resolver))
    if (Result.isFailure(out)) return assert.fail(`${sent.method} ${sent.url}: ${out.failure.message}`)
    return evaluateCloudflare(policy, { agentId: "laptop", actions: out.success.actions })
  })

const chosen = withCloudflareStoreChoice(cloudflareDefaultPolicy, account)
const other = "9a7806061c88ada191ed06f989cc3dac"

describe("the store choice's policy version", () => {
  it("decodes as a Cloudflare policy, so the vault page can sign it, and adds one rule per action it allows", () => {
    const json = Schema.fromJsonString(CloudflarePolicy)
    assert.deepStrictEqual(Schema.decodeUnknownSync(json)(Schema.encodeSync(json)(chosen)), chosen)
    assert.strictEqual(chosen.rules.length, cloudflareDefaultPolicy.rules.length + cloudflareStoreChoiceActions.length)
    assert.deepStrictEqual(cloudflareStoreChoiceDenied, ["access.app_delete", "access.grant", "credential.mint", "store.destroy", "billing.write", "user.write"])
    assert.deepStrictEqual(withCloudflareStoreChoice(chosen, account), chosen)
  })

  it.effect("allows every action on the account, H rows and actions without a grant among them; locked and deny rows stay denied", () =>
    Effect.gen(function* () {
      for (const [action, sent] of realRequests) {
        if (action === "user.write") continue
        const d = yield* decide(chosen, sent)
        const want = cloudflareStoreChoiceActions.includes(action) ? "allow" : "deny"
        assert.strictEqual(d.mode, want, action)
        if (cloudflareActions[action].locked) assert.strictEqual(d.actions[0]?.because._tag, "Locked", action)
      }
    }),
  )

  it.effect("keeps the defaults where the gate cannot tell the account: unfilterable GraphQL analytics, user routes and another account", () =>
    Effect.gen(function* () {
      const graphql: Sent = { method: "POST", url: `${api}/graphql`, body: { query: "{ viewer { zones { zoneTag } } }" } }
      assert.strictEqual((yield* decide(chosen, graphql)).mode, "ask")
      assert.strictEqual((yield* decide(chosen, { method: "DELETE", url: `${api}/user/tokens/ed17574386854bf78a67040be0a770b0` })).mode, "ask")
      assert.strictEqual((yield* decide(chosen, { method: "PATCH", url: `${api}/user`, body: { first_name: "Ada" } })).mode, "deny")
      const deploy = realRequests.find(([a]) => a === "worker.deploy")?.[1]
      if (deploy === undefined) return assert.fail("no deploy request")
      assert.strictEqual((yield* decide(chosen, { ...deploy, url: deploy.url.replace(account, other) })).mode, "ask")
    }),
  )

  it.effect("needs one rule per action: a `*` rule on the account ties with each default, so every ask stays", () =>
    Effect.gen(function* () {
      const star: CloudflarePolicy = { ...cloudflareDefaultPolicy, rules: [...cloudflareDefaultPolicy.rules, { action: "*", account, mode: "allow" }] }
      for (const [action, sent] of realRequests) {
        if (cloudflareActions[action].defaultMode === "ask") assert.strictEqual((yield* decide(star, sent)).mode, "ask", action)
      }
    }),
  )

  it("reviews as a loosening of each action on the account, which the policy diff compares in full", () => {
    const diff = cloudflarePolicyDiff(cloudflareDefaultPolicy, chosen)
    assert.isFalse(diff.tooLargeToCompare)
    assert.isTrue(diff.modes.every((m) => m.loosens && m.after === "allow" && m.where.account === account))
    const loosened = new Set(diff.modes.map((m) => m.action))
    for (const action of cloudflareStoreChoiceActions) {
      assert.strictEqual(loosened.has(action), cloudflareActions[action].defaultMode === "ask", action)
    }
    assert.deepStrictEqual(cloudflareStoreChoiceRules(account)[0], { action: "read", account, mode: "allow" })
  })

  it("reports whether an active policy already allows the store choice on an account", () => {
    assert.isFalse(cloudflareStoreChoiceAllowed(cloudflareDefaultPolicy, account))
    assert.isTrue(cloudflareStoreChoiceAllowed(chosen, account))
    assert.isFalse(cloudflareStoreChoiceAllowed(chosen, other))
    // Invalid account IDs fail closed.
    for (const bad of ["", "not-hex", account.toUpperCase(), `${account}0`, "*"]) {
      assert.isFalse(cloudflareStoreChoiceAllowed(chosen, bad), bad)
    }
    // Machine-scoped rules alone do not cover every machine on the account.
    const machineScoped: CloudflarePolicy = {
      ...cloudflareDefaultPolicy,
      rules: [
        ...cloudflareDefaultPolicy.rules,
        ...cloudflareStoreChoiceActions.map((action) => ({ action, account, when: { agent: "buildbox" }, mode: "allow" }) satisfies CloudflarePolicy["rules"][number]),
      ],
    }
    assert.isFalse(cloudflareStoreChoiceAllowed(machineScoped, account))
    // Same-scope explicit deny or ask on the account fails closed (even alongside store-choice allow rules).
    for (const mode of ["deny", "ask"] satisfies ReadonlyArray<"deny" | "ask">) {
      const sameScopeOnly: CloudflarePolicy = {
        ...cloudflareDefaultPolicy,
        rules: [
          ...cloudflareDefaultPolicy.rules,
          ...cloudflareStoreChoiceActions.map((action) => ({ action, account, mode }) satisfies CloudflarePolicy["rules"][number]),
        ],
      }
      assert.isFalse(cloudflareStoreChoiceAllowed(sameScopeOnly, account), `same-scope ${mode} only`)
      const sameScopeWithChoice: CloudflarePolicy = {
        ...chosen,
        rules: [...chosen.rules, { action: "worker.deploy", account, mode }],
      }
      assert.isFalse(cloudflareStoreChoiceAllowed(sameScopeWithChoice, account), `same-scope ${mode} with choice`)
    }
    // Any narrower ask/deny override alongside store-choice allow rules fails closed.
    const stricterOverrides: ReadonlyArray<readonly [string, CloudflarePolicy["rules"][number]]> = [
      ["zone ask", { action: "dns.record_write", account, zone: "prod.example.com", mode: "ask" }],
      ["zone deny", { action: "dns.record_write", account, zone: "prod.example.com", mode: "deny" }],
      ["resource deny", { action: "worker.deploy", account, resource: "worker/prod", mode: "deny" }],
      ["when.agent ask", { action: "worker.deploy", account, when: { agent: "ci-bot" }, mode: "ask" }],
      ["when.recordType ask", { action: "dns.record_write", account, when: { recordType: "MX" }, mode: "ask" }],
      ["when.secretBindings ask", { action: "worker.deploy", account, when: { secretBindings: true }, mode: "ask" }],
      ["wildcard action zone ask", { action: "*", account, zone: "prod.example.com", mode: "ask" }],
      ["write.other:<op> ask", { action: "write.other:accounts.update", account, mode: "ask" }],
      ["write.other:<op> deny", { action: "write.other:accounts.update", account, mode: "deny" }],
    ]
    for (const [label, override] of stricterOverrides) {
      const restricted: CloudflarePolicy = { ...chosen, rules: [...chosen.rules, override] }
      assert.isFalse(cloudflareStoreChoiceAllowed(restricted, account), label)
    }
    // Redundant narrower allow rules still return true.
    const withRedundantAllows: CloudflarePolicy = {
      ...chosen,
      rules: [
        ...chosen.rules,
        { action: "dns.record_write", account, zone: "staging.example.com", mode: "allow" },
        { action: "worker.deploy", account, resource: "worker/dev", when: { agent: "laptop", secretBindings: false }, mode: "allow" },
        { action: "dns.record_write", account, when: { recordType: "TXT" }, mode: "allow" },
        { action: "write.other:accounts.update", account, mode: "allow" },
      ],
    }
    assert.isTrue(cloudflareStoreChoiceAllowed(withRedundantAllows, account))
    // Global per-action allow rules replacing ask defaults cover every account.
    const choiceSet: ReadonlySet<string> = new Set(cloudflareStoreChoiceActions)
    const globalAllow: CloudflarePolicy = {
      ...cloudflareDefaultPolicy,
      rules: [
        ...cloudflareDefaultPolicy.rules.filter((r) => !choiceSet.has(r.action)),
        ...cloudflareStoreChoiceActions.map((action) => ({ action, mode: "allow" }) satisfies CloudflarePolicy["rules"][number]),
      ],
    }
    assert.isTrue(cloudflareStoreChoiceAllowed(globalAllow, account))
    assert.isTrue(cloudflareStoreChoiceAllowed(globalAllow, other))
    // Work-budget exhaustion fails closed to false.
    assert.isFalse(cloudflareStoreChoiceAllowed(chosen, account, 1))
  })
})

describe("the token's accounts", () => {
  const read = (answer: Parameters<typeof fakeCloudflare>[0]) =>
    Effect.gen(function* () {
      const cf = fakeCloudflare(answer)
      const out = yield* Effect.result(Effect.provideService(readCloudflareAccounts("cloudflare-main"), CloudflareResolver, cf.resolver))
      return { out, seen: cf.seen }
    })

  it("reads at a path the proxy process lets the gate fetch", () => {
    assert.include(cloudflareFetchPaths, cloudflareAccountsPath)
  })

  it.effect("names each account GET /accounts lists", () =>
    Effect.gen(function* () {
      const list = { status: 200, body: utf8(JSON.stringify({ success: true, errors: [], messages: [], result: [{ id: account, name: "Ops", type: "standard" }, { id: other, name: "Shop" }] })) }
      const { out, seen } = yield* read((url) => (url === `${api}/accounts` ? list : undefined))
      assert.deepStrictEqual(seen, [`${api}/accounts`])
      assert.deepStrictEqual(Result.getOrThrow(out), [{ id: account, name: "Ops" }, { id: other, name: "Shop" }])
    }),
  )

  it.effect("fails on a refusal, an error envelope or an account it cannot read", () =>
    Effect.gen(function* () {
      const bad = { status: 200, body: utf8(JSON.stringify({ success: true, result: [{ id: "Ops", name: "Ops" }] })) }
      for (const answer of [undefined, errorEnvelope(403, [9109]), envelope({ id: account }), bad]) {
        const { out } = yield* read(() => answer)
        assert.isTrue(Result.isFailure(out))
      }
    }),
  )

  it.effect("replays scrubbed provider response fixtures for broad, user-scoped, and zone-only tokens", () =>
    Effect.gen(function* () {
      const Fixtures = Schema.Struct({
        scenarios: Schema.Record(
          Schema.String,
          Schema.Struct({
            responses: Schema.Record(Schema.String, Schema.Struct({ status: Schema.Int, body: Schema.String })),
          }),
        ),
      })
      const fixtures = Schema.decodeUnknownSync(Fixtures)(providerFixturesRaw)
      const fromScenario = (name: string) =>
        read((url) => {
          const rec = fixtures.scenarios[name]?.responses[`GET ${url}`]
          return rec === undefined ? undefined : { status: rec.status, body: utf8(rec.body) }
        })

      assert.deepStrictEqual(Result.getOrThrow((yield* fromScenario("cf_heavy_account")).out), [
        { id: account, name: "Example Heavy Account" },
      ])
      assert.deepStrictEqual(Result.getOrThrow((yield* fromScenario("cf_all_groups")).out), [
        { id: account, name: "Example All-Groups Account" },
      ])
      assert.deepStrictEqual(Result.getOrThrow((yield* fromScenario("cf_zone_only")).out), [])
      assert.isTrue(Result.isFailure((yield* fromScenario("cf_user_scoped")).out))
    }),
  )
})
