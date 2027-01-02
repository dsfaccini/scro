/**
 * The Cloudflare policy, grants, intent and presenter
 * (`docs/design/cloudflare.md` §8.4 to §8.7): each row's default from a real
 * request, each lock under every policy, each grant cap, doubt, both sides
 * of a DNS write by id, the conditions, grant widths and what an approval
 * preselects, the effective diff and proposals, approval views whose every
 * item names a part of the signed intent, and the retry request.
 */
import { assert, describe, it } from "@effect/vitest"
import { Effect, Result, Schema } from "effect"
import { Base64Url } from "effect/encoding"
import { callFingerprint } from "../approval"
import type { AuthorizeRequest } from "../authorize-request"
import { canonicalJson } from "../intent"
import { asJson, resolvePointer } from "../render-model"
import { titleWords } from "../sentence"
import { truncatedKey, unshownKey } from "../unshown"
import { type CloudflareActionName, cloudflareActionNames, cloudflareActions } from "./actions"
import { type CloudflareGrant, CloudflareGrantScope, checkedCloudflareGrant, cloudflareGrantContains, cloudflareGrantCovers, cloudflareGrantScopeFor, type CloudflareGrantWidth, cloudflareGrantWidthsFor, coveringCloudflareGrants } from "./grant"
import { buildCloudflareIntent, type CloudflareIntent, cloudflareActionWhere, cloudflareIntentSummary, cloudflareRetryRequest, gatherCloudflareIntent, maxCloudflarePreviewText, parseCloudflareIntent } from "./intent"
import { type CloudflareCallAction, CloudflareResolver, classifyCloudflareWithLookups } from "./lookup"
import { cloudflareModel } from "./models.gen"
import { operationAction } from "./operation-actions"
import { cloudflareDefaultPolicy, cloudflareGrantCapFor, CloudflarePolicy, type CloudflareRule, evaluateCloudflare } from "./policy"
import { cloudflareAgentProposalIssue, cloudflarePolicyDiff } from "./policy-diff"
import { cloudflareApprovalContext, cloudflareAskedAction, cloudflareGrantOffer, cloudflareOperationWords, cloudflarePreselectedWidth, cloudflarePresenter } from "./present"
import { applyCloudflareEdits } from "./proposal"
import { A, account, api, authorize, envelope, fakeCloudflare, form, formHeaders, metadata, module, realRequests, type Sent, Z, zone, zoneAnswer } from "./requests.fixture"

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

const actionsOf = (call: AuthorizeRequest) =>
  Effect.gen(function* () {
    const out = yield* Effect.result(Effect.provideService(classifyCloudflareWithLookups(call), CloudflareResolver, everything().resolver))
    if (Result.isFailure(out)) return assert.fail(`${call.method} ${call.url}: ${out.failure.message}`)
    return out.success.actions
  })

const decide = (policy: CloudflarePolicy, call: AuthorizeRequest) =>
  Effect.map(actionsOf(call), (actions) => evaluateCloudflare(policy, { agentId: "laptop", actions }))

const real = (want: CloudflareActionName): AuthorizeRequest => {
  const found = realRequests.find(([a]) => a === want)
  if (found === undefined) throw new Error(`no real request for ${want}`)
  return authorize(found[1])
}

/** The action `want` of its real request, as the lookups filled it. */
const actionOf = (want: CloudflareActionName) =>
  Effect.map(actionsOf(real(want)), (actions) => {
    const a = actions.find((x) => x.action === want)
    if (a === undefined) throw new Error(`no ${want}`)
    return a
  })

const allowAll: CloudflarePolicy = { rules: [{ action: "*", mode: "allow" }], grantCaps: [] }
const withRules = (rules: ReadonlyArray<CloudflareRule>): CloudflarePolicy => ({ rules: [...cloudflareDefaultPolicy.rules, ...rules], grantCaps: [] })

describe("the default policy", () => {
  it("gives each unlocked action its default mode, and none to a locked one", () => {
    for (const name of cloudflareActionNames) {
      const rule = cloudflareDefaultPolicy.rules.find((r) => r.action === name)
      assert.strictEqual(rule?.mode, cloudflareActions[name].locked ? undefined : cloudflareActions[name].defaultMode, name)
    }
    assert.deepStrictEqual(
      cloudflareActionNames.filter((n) => cloudflareActions[n].locked),
      ["access.grant", "credential.mint", "store.destroy"],
    )
  })

  it("reads back from its JSON, as the policy page reads it, and takes r2.* and d1.* patterns", () => {
    const json = Schema.fromJsonString(CloudflarePolicy)
    assert.deepStrictEqual(Schema.decodeUnknownSync(json)(Schema.encodeSync(json)(cloudflareDefaultPolicy)), cloudflareDefaultPolicy)
    for (const action of ["r2.*", "d1.query", "*.r2"]) {
      assert.strictEqual(Result.isSuccess(Schema.decodeUnknownResult(CloudflarePolicy)({ rules: [{ action, mode: "ask" }], grantCaps: [] })), action !== "*.r2", action)
    }
  })

  for (const [want, sent] of realRequests) {
    it.effect(`decides ${want} from a real request as its row's default`, () =>
      Effect.gen(function* () {
        const decision = yield* decide(cloudflareDefaultPolicy, authorize(sent))
        const d = decision.actions.find((x) => x.action.action === want)
        assert.strictEqual(d?.mode, cloudflareActions[want].locked ? "deny" : cloudflareActions[want].defaultMode, `${sent.method} ${sent.url}`)
      }),
    )
  }
})

describe("locked actions", () => {
  const locked = cloudflareActionNames.filter((n) => cloudflareActions[n].locked)

  it.effect("are deny under every policy, one that allows * among them", () =>
    Effect.gen(function* () {
      for (const policy of [cloudflareDefaultPolicy, allowAll, withRules([{ action: "credential.*", mode: "ask" }])]) {
        for (const name of locked) {
          const decision = yield* decide(policy, real(name))
          assert.strictEqual(decision.mode, "deny", name)
          assert.isTrue(decision.actions.some((d) => d.because._tag === "Locked"), name)
        }
      }
    }),
  )

  it("cannot be loosened by a rule or a proposal", () => {
    for (const name of locked) {
      assert.isTrue(Result.isFailure(Schema.decodeUnknownResult(CloudflarePolicy)({ rules: [{ action: name, mode: "allow" }], grantCaps: [] })), name)
      assert.isTrue(Result.isFailure(applyCloudflareEdits(cloudflareDefaultPolicy, [{ _tag: "AddRule", rule: { action: name, mode: "ask" } }])), name)
    }
  })
})

describe("grant caps", () => {
  for (const name of cloudflareActionNames) {
    it.effect(`${name}: ${JSON.stringify(cloudflareActions[name].grantCap)}`, () =>
      Effect.gen(function* () {
        const cap = cloudflareGrantCapFor(cloudflareDefaultPolicy, name)
        assert.deepStrictEqual(cap, cloudflareActions[name].locked ? "none" : cloudflareActions[name].grantCap)
        const action = yield* actionOf(name)
        if (action === undefined) return assert.fail(`no ${name}`)
        const scope = (minutes: number, uses: number) =>
          cloudflareGrantScopeFor(cloudflareDefaultPolicy, { agentId: "laptop", action, width: "exact", limit: { minutes, uses } })
        if (cap === "none") {
          const refused = scope(1, 1)
          assert.isTrue(Result.isFailure(refused) && refused.failure.reason === "not-grantable", name)
          return
        }
        assert.isTrue(Result.isSuccess(scope(cap.minutes, cap.uses)), name)
        for (const [m, u] of [
          [cap.minutes + 1, cap.uses],
          [cap.minutes, cap.uses + 1],
        ]) {
          const over = scope(m ?? 0, u ?? 0)
          assert.isTrue(Result.isFailure(over) && over.failure.reason === "cap-exceeded", name)
        }
        const tighter: CloudflarePolicy = { ...cloudflareDefaultPolicy, grantCaps: [{ action: name, cap: { minutes: 1, uses: 1 } }] }
        assert.deepStrictEqual(cloudflareGrantCapFor(tighter, name), { minutes: 1, uses: 1 })
      }),
    )
  }

  it("allows owner to raise a timed cap up to 24 h and refuses above ceiling or on cap none", () => {
    assert.isTrue(Result.isSuccess(Schema.decodeUnknownResult(CloudflarePolicy)({ rules: [], grantCaps: [{ action: "worker.deploy", cap: { minutes: 60, uses: 5 } }] })))
    assert.isTrue(Result.isFailure(Schema.decodeUnknownResult(CloudflarePolicy)({ rules: [], grantCaps: [{ action: "worker.deploy", cap: { minutes: 1441, uses: 5 } }] })))
    assert.isTrue(Result.isFailure(Schema.decodeUnknownResult(CloudflarePolicy)({ rules: [], grantCaps: [{ action: "r2.public_write", cap: { minutes: 1, uses: 1 } }] })))
  })

  it.effect("scopes assets.upload anyOperation grants to account and Worker resource with a 15 min / 5 use cap", () =>
    Effect.gen(function* () {
      const action = yield* actionOf("assets.upload")
      const other = (yield* actionsOf(authorize({ method: "POST", url: `${A}/workers/scripts/other/assets-upload-session`, body: { manifest: {} } })))[0]
      if (other === undefined) return assert.fail("no other assets.upload")
      const scope = cloudflareGrantScopeFor(cloudflareDefaultPolicy, {
        agentId: "laptop",
        action,
        width: "anyOperation",
        limit: { minutes: 15, uses: 5 },
      })
      assert.isTrue(Result.isSuccess(scope))
      if (Result.isFailure(scope)) return
      assert.deepStrictEqual(scope.success.targets, { account, resource: "worker/api" })
      const grant: CloudflareGrant = { id: "g-assets", scope: scope.success, createdAt: 0, used: 0 }
      assert.isTrue(cloudflareGrantCovers(cloudflareDefaultPolicy, grant, { agentId: "laptop", action, now: 1000 }))
      assert.isFalse(cloudflareGrantCovers(cloudflareDefaultPolicy, grant, { agentId: "laptop", action: other, now: 1000 }))
      const over = cloudflareGrantScopeFor(cloudflareDefaultPolicy, {
        agentId: "laptop",
        action,
        width: "anyOperation",
        limit: { minutes: 16, uses: 5 },
      })
      assert.isTrue(Result.isFailure(over) && over.failure.reason === "cap-exceeded")
    }),
  )
})

describe("rules", () => {
  const create = (name: string, type = "A"): AuthorizeRequest => authorize({ method: "POST", url: `${Z}/dns_records`, body: { name, type, content: "198.51.100.4", proxied: true } })

  it.effect("match an account, a zone glob, a resource and a record type", () =>
    Effect.gen(function* () {
      const dev = withRules([{ action: "dns.record_write", zone: "example.com", resource: "record/dev-*", when: { recordType: "A" }, mode: "allow" }])
      assert.strictEqual((yield* decide(dev, create("dev-1"))).mode, "allow")
      assert.strictEqual((yield* decide(dev, create("dev-1", "MX"))).mode, "ask")
      assert.strictEqual((yield* decide(dev, create("api"))).mode, "ask")
      assert.strictEqual((yield* decide(withRules([{ action: "*", account, mode: "deny" }]), create("dev-1"))).mode, "deny")
      assert.strictEqual((yield* decide(withRules([{ action: "*", account: "0".repeat(32), mode: "deny" }]), create("dev-1"))).mode, "ask")
      // The pattern language has a trailing * only: a leading one is refused, not read as a suffix.
      assert.isTrue(Result.isFailure(Schema.decodeUnknownResult(CloudflarePolicy)({ rules: [{ action: "*", zone: "*.example.com", mode: "deny" }], grantCaps: [] })))
    }),
  )

  it.effect("read doubt as fail closed: a zone the lookup cannot tell matches an allow only by *, and an ask or deny always", () =>
    Effect.gen(function* () {
      const out = yield* Effect.provideService(classifyCloudflareWithLookups(create("a.dev")), CloudflareResolver, fakeCloudflare(() => undefined).resolver)
      const { actions } = out
      const scoped = withRules([{ action: "dns.record_write", zone: "example.com", mode: "allow" }])
      assert.strictEqual(evaluateCloudflare(scoped, { agentId: "laptop", actions }).mode, "ask")
      assert.strictEqual(evaluateCloudflare(withRules([{ action: "dns.record_write", zone: "*", mode: "allow" }]), { agentId: "laptop", actions }).mode, "allow")
      assert.strictEqual(evaluateCloudflare(withRules([{ action: "dns.record_write", zone: "other.com", mode: "deny" }]), { agentId: "laptop", actions }).mode, "deny")
    }),
  )

  it.effect("match none of an account route's zone but by *, and secretBindings only on Worker code", () =>
    Effect.gen(function* () {
      const kv = real("kv.write")
      assert.strictEqual((yield* decide(withRules([{ action: "kv.write", zone: "example.com", mode: "allow" }]), kv)).mode, "ask")
      assert.strictEqual((yield* decide(withRules([{ action: "kv.write", zone: "example.com", mode: "deny" }]), kv)).mode, "ask")
      const noSecrets = withRules([{ action: "worker.deploy", resource: "worker/api", when: { secretBindings: false }, mode: "allow" }])
      assert.strictEqual((yield* decide(noSecrets, real("worker.deploy"))).mode, "allow")
      const secret = authorize({
        method: "PUT",
        url: `${A}/workers/scripts/api`,
        body: form([metadata({ main_module: "index.js", bindings: [{ type: "secret_text", name: "API_KEY", text: "x" }] }), module]),
        headers: { "content-type": "multipart/form-data; boundary=----formdata-undici-0485731269" },
      })
      assert.strictEqual((yield* decide(noSecrets, secret)).mode, "ask")
      assert.strictEqual((yield* decide(withRules([{ action: "kv.write", when: { secretBindings: false }, mode: "allow" }]), kv)).mode, "ask")
    }),
  )
})

describe("grants", () => {
  const grantOf = (action: CloudflareCallAction, width: CloudflareGrantWidth): CloudflareGrant => {
    const scope = cloudflareGrantScopeFor(cloudflareDefaultPolicy, { agentId: "laptop", action, width, limit: { minutes: 15, uses: 5 } })
    if (Result.isFailure(scope)) throw new Error(scope.failure.message)
    return { id: "g1", scope: scope.success, createdAt: 0, used: 0 }
  }
  const covered = (grant: CloudflareGrant, call: AuthorizeRequest) =>
    Effect.map(decide(cloudflareDefaultPolicy, call), (decision) => coveringCloudflareGrants(cloudflareDefaultPolicy, decision, [grant], { agentId: "laptop", now: 1000 }))

  it.effect("anyOperation on a Worker covers every deploy step of that Worker, and exact only the same operation", () =>
    Effect.gen(function* () {
      const deploy = yield* actionOf("worker.deploy")
      const any = grantOf(deploy, "anyOperation")
      const versions = authorize({ method: "POST", url: `${A}/workers/scripts/api/versions`, body: form([metadata({ main_module: "index.js", bindings: [] }), module]), headers: { "content-type": "multipart/form-data; boundary=----formdata-undici-0485731269" } })
      const workflow = authorize({ method: "PUT", url: `${A}/workflows/jobs`, body: { class_name: "Jobs", script_name: "api" }, headers: { "content-type": "text/plain;charset=UTF-8" } })
      const other = authorize({ method: "PUT", url: `${A}/workers/scripts/web`, body: form([metadata({ main_module: "index.js", bindings: [] }), module]), headers: { "content-type": "multipart/form-data; boundary=----formdata-undici-0485731269" } })
      assert.deepStrictEqual(yield* covered(any, real("worker.deploy")), [{ id: "g1", count: 1 }])
      assert.deepStrictEqual(yield* covered(any, versions), [{ id: "g1", count: 1 }])
      assert.deepStrictEqual(yield* covered(any, workflow), [{ id: "g1", count: 1 }])
      assert.strictEqual(yield* covered(any, other), undefined)
      const exact = grantOf(deploy, "exact")
      assert.deepStrictEqual(yield* covered(exact, real("worker.deploy")), [{ id: "g1", count: 1 }])
      assert.strictEqual(yield* covered(exact, versions), undefined)
    }),
  )

  it.effect("a rule or a grant for zone.write alone lets a zone's pause through and still asks for its plan", () =>
    Effect.gen(function* () {
      const pause = authorize({ method: "PATCH", url: Z, body: { paused: true } })
      const plan = authorize({ method: "PATCH", url: Z, body: { plan: { id: "x" } } })
      const rule = (action: "zone.write" | "spend.commit", mode: "allow" | "deny"): CloudflareRule => ({ action, zone: "example.com", mode })
      assert.strictEqual((yield* decide(withRules([rule("zone.write", "allow")]), pause)).mode, "allow")
      assert.strictEqual((yield* decide(withRules([rule("zone.write", "allow")]), plan)).mode, "ask")
      assert.strictEqual((yield* decide(withRules([rule("zone.write", "allow"), rule("spend.commit", "allow")]), plan)).mode, "allow")
      assert.strictEqual((yield* decide(withRules([rule("spend.commit", "deny")]), plan)).mode, "deny")
      assert.strictEqual((yield* decide(withRules([rule("spend.commit", "deny")]), pause)).mode, "ask")
      const [action] = yield* actionsOf(pause)
      if (action === undefined) return assert.fail("no action")
      const grant = grantOf(action, "exact")
      assert.deepStrictEqual(yield* covered(grant, pause), [{ id: "g1", count: 1 }])
      assert.strictEqual(yield* covered(grant, plan), undefined)
    }),
  )

  it.effect("anyOperation on a container application covers its PATCH and its rollout, and no other application", () =>
    Effect.gen(function* () {
      const modify = authorize({ method: "PATCH", url: `${A}/containers/applications/app1`, body: { configuration: { image: "registry.cloudflare.com/a/app:2" } } })
      const rollout = authorize({ method: "POST", url: `${A}/containers/applications/app1/rollouts`, body: { strategy: "rolling", kind: "full_auto" } })
      const other = authorize({ method: "POST", url: `${A}/containers/applications/app2/rollouts`, body: { strategy: "rolling", kind: "full_auto" } })
      const [action] = yield* actionsOf(modify)
      if (action === undefined) throw new Error("no action")
      const any = grantOf(action, "anyOperation")
      assert.deepStrictEqual(any.scope.targets, { account, resource: "container/app1" })
      assert.deepStrictEqual(yield* covered(any, rollout), [{ id: "g1", count: 1 }])
      assert.strictEqual(yield* covered(any, other), undefined)
      assert.strictEqual(yield* covered(grantOf(action, "exact"), rollout), undefined)
    }),
  )

  it.effect("none for an action whose zone the lookup could not tell", () =>
    Effect.gen(function* () {
      const out = yield* Effect.provideService(classifyCloudflareWithLookups(real("dns.record_write")), CloudflareResolver, fakeCloudflare(() => undefined).resolver)
      const [action] = out.actions
      if (action === undefined) throw new Error("no action")
      assert.isTrue(Result.isFailure(cloudflareGrantScopeFor(cloudflareDefaultPolicy, { agentId: "laptop", action, width: "exact", limit: { minutes: 1, uses: 1 } })))
    }),
  )

  it.effect("#223: exact grants pin ruleset_phase, ruleset/rule, snippet_name, and route_id without widening across sibling targets", () =>
    Effect.gen(function* () {
      const pairs: ReadonlyArray<readonly [string, Sent, Sent, string]> = [
        [
          "updateZoneEntrypointRuleset",
          { method: "PUT", url: `${Z}/rulesets/phases/http_request_firewall_custom/entrypoint`, body: { rules: [] } },
          { method: "PUT", url: `${Z}/rulesets/phases/http_ratelimit/entrypoint`, body: { rules: [] } },
          "ruleset-phase/http_request_firewall_custom",
        ],
        [
          "updateZoneRulesetRule (different ruleset & rule)",
          { method: "PATCH", url: `${Z}/rulesets/rs_waf_block/rules/r_1`, body: { enabled: false } },
          { method: "PATCH", url: `${Z}/rulesets/rs_ddos_override/rules/r_999`, body: { enabled: false } },
          "ruleset-rule/rs_waf_block/r_1",
        ],
        [
          "updateZoneRulesetRule (sibling rule in same ruleset)",
          { method: "PATCH", url: `${Z}/rulesets/rs_waf_block/rules/r_1`, body: { enabled: false } },
          { method: "PATCH", url: `${Z}/rulesets/rs_waf_block/rules/r_2`, body: { enabled: false } },
          "ruleset-rule/rs_waf_block/r_1",
        ],
        [
          "updateZoneSnippet",
          { method: "PUT", url: `${Z}/snippets/header_fix`, body: form([{ name: "metadata", content: JSON.stringify({ main_module: "fix.js" }) }]), headers: formHeaders },
          { method: "PUT", url: `${Z}/snippets/auth_bypass`, body: form([{ name: "metadata", content: JSON.stringify({ main_module: "bypass.js" }) }]), headers: formHeaders },
          "snippet/header_fix",
        ],
        [
          "worker-routes-delete-route",
          { method: "DELETE", url: `${Z}/workers/routes/rt_dev` },
          { method: "DELETE", url: `${Z}/workers/routes/rt_prod` },
          "route/rt_dev",
        ],
        [
          "worker-routes-update-route (empty script unbind)",
          { method: "PUT", url: `${Z}/workers/routes/rt_dev`, body: { pattern: "dev.example.com/*", script: "" } },
          { method: "PUT", url: `${Z}/workers/routes/rt_prod`, body: { pattern: "prod.example.com/*", script: "" } },
          "route/rt_dev",
        ],
      ]
      for (const [label, target, sibling, wantResource] of pairs) {
        const [a] = yield* actionsOf(authorize(target))
        if (a === undefined) return assert.fail(`no action for ${label}`)
        assert.strictEqual(a.resource, wantResource, label)
        assert.deepStrictEqual(cloudflareGrantWidthsFor(a), ["exact", "anyOperation", ...(wantResource.startsWith("ruleset") ? ["anyInZone" as const] : [])], label)
        const exact = grantOf(a, "exact")
        assert.strictEqual(exact.scope.targets.resource, wantResource, label)
        assert.deepStrictEqual(yield* covered(exact, authorize(target)), [{ id: "g1", count: 1 }], label)
        assert.strictEqual(yield* covered(exact, authorize(sibling)), undefined, label)
        const any = grantOf(a, "anyOperation")
        assert.strictEqual(yield* covered(any, authorize(sibling)), undefined, label)
      }
      // Standalone DELETE and empty-script unbind on /zones/{zone_id}/workers/routes/{route_id} do not preselect
      // deploy anyOperation, and DELETE /accounts/{account_id}/workers/domains/{domain_id} with unknown zone gets no grant.
      for (const routeSent of [
        { method: "DELETE", url: `${Z}/workers/routes/rt_dev` },
        { method: "PUT", url: `${Z}/workers/routes/rt_dev`, body: { pattern: "dev.example.com/*", script: "" } },
      ]) {
        const [routeAction] = yield* actionsOf(authorize(routeSent))
        assert.isDefined(routeAction)
        if (routeAction !== undefined) assert.isUndefined(cloudflarePreselectedWidth(routeAction))
      }
      const [domainDelete] = yield* actionsOf(authorize({ method: "DELETE", url: `${A}/workers/domains/dom_1` }))
      assert.isDefined(domainDelete)
      if (domainDelete !== undefined) {
        assert.strictEqual(domainDelete.resource, "domain/dom_1")
        assert.deepStrictEqual(cloudflareGrantWidthsFor(domainDelete), [])
      }
    }),
  )

  it.effect("#223: DNS record_write and record_delete anyOperation grants pin recordType and reject type changes or renames", () =>
    Effect.gen(function* () {
      const writeA = authorize({ method: "POST", url: `${Z}/dns_records`, body: { name: "preview.example.com", type: "A", content: "198.51.100.4", proxied: true } })
      const writeTxt = authorize({ method: "POST", url: `${Z}/dns_records`, body: { name: "preview.example.com", type: "TXT", content: "v=spf1 -all" } })
      const [actionA] = yield* actionsOf(writeA)
      if (actionA === undefined) return assert.fail("no DNS write action")
      const anyA = grantOf(actionA, "anyOperation")
      assert.strictEqual(anyA.scope.targets.recordType, "A")
      assert.deepStrictEqual(yield* covered(anyA, writeA), [{ id: "g1", count: 1 }])
      assert.strictEqual(yield* covered(anyA, writeTxt), undefined)

      // PATCH updating content of an existing A record at the same name (omitting type) is covered;
      // PATCH changing its type to TXT or renaming it offers exact only and is NOT covered.
      const recordId = "372e67954025e0ba6aaa6d586b9e0b59"
      const previewResolver = fakeCloudflare((url) => {
        if (url === `${api}/zones/${zone}`) return zoneAnswer
        if (url === `${api}/zones/${zone}/dns_records/${recordId}`) {
          return envelope({ id: recordId, name: "preview.example.com", type: "A", content: "198.51.100.4", proxied: true })
        }
        return undefined
      })
      const resolvePreview = (sent: Sent) =>
        Effect.gen(function* () {
          const out = yield* Effect.provideService(classifyCloudflareWithLookups(authorize(sent)), CloudflareResolver, previewResolver.resolver)
          return out.actions[0]
        })
      const patchContent = yield* resolvePreview({ method: "PATCH", url: `${Z}/dns_records/${recordId}`, body: { content: "198.51.100.9" } })
      const patchToTxt = yield* resolvePreview({ method: "PATCH", url: `${Z}/dns_records/${recordId}`, body: { type: "TXT", content: "v=spf1 -all" } })
      const patchRename = yield* resolvePreview({ method: "PATCH", url: `${Z}/dns_records/${recordId}`, body: { name: "other.example.com" } })
      const deleteA = yield* resolvePreview({ method: "DELETE", url: `${Z}/dns_records/${recordId}` })
      if (patchContent === undefined || patchToTxt === undefined || patchRename === undefined || deleteA === undefined) {
        return assert.fail("expected DNS actions")
      }
      assert.isTrue(cloudflareGrantCovers(cloudflareDefaultPolicy, anyA, { agentId: "laptop", action: patchContent, now: 1000 }))
      assert.isFalse(cloudflareGrantCovers(cloudflareDefaultPolicy, anyA, { agentId: "laptop", action: patchToTxt, now: 1000 }))
      assert.isFalse(cloudflareGrantCovers(cloudflareDefaultPolicy, anyA, { agentId: "laptop", action: patchRename, now: 1000 }))
      assert.deepStrictEqual(cloudflareGrantWidthsFor(patchToTxt), ["exact"])
      assert.deepStrictEqual(cloudflareGrantWidthsFor(patchRename), ["exact"])

      // dns.record_delete anyOperation pins before.type ("A") and does not cover a TXT delete at the same name.
      // No approval offers it, since it reaches only the same record again; a bundle may hold it.
      assert.notInclude(cloudflareGrantWidthsFor(deleteA), "anyOperation")
      const anyDeleteA: CloudflareGrant = { ...anyA, scope: { ...anyA.scope, action: "dns.record_delete" } }
      const txtDeleteResolver = fakeCloudflare((url) => {
        if (url === `${api}/zones/${zone}`) return zoneAnswer
        if (url === `${api}/zones/${zone}/dns_records/${recordId}`) {
          return envelope({ id: recordId, name: "preview.example.com", type: "TXT", content: "v=spf1 -all" })
        }
        return undefined
      })
      const deleteTxt = (yield* Effect.provideService(
        classifyCloudflareWithLookups(authorize({ method: "DELETE", url: `${Z}/dns_records/${recordId}` })),
        CloudflareResolver,
        txtDeleteResolver.resolver,
      )).actions[0]
      if (deleteTxt === undefined) return assert.fail("no deleteTxt")
      assert.isTrue(cloudflareGrantCovers(cloudflareDefaultPolicy, anyDeleteA, { agentId: "laptop", action: deleteA, now: 1000 }))
      assert.isFalse(cloudflareGrantCovers(cloudflareDefaultPolicy, anyDeleteA, { agentId: "laptop", action: deleteTxt, now: 1000 }))

      // Schema refuses a DNS anyOperation grant without recordType, and cloudflareGrantContains respects recordType.
      assert.isTrue(
        Result.isFailure(
          Schema.decodeUnknownResult(CloudflareGrantScope)({
            agentId: "laptop",
            action: "dns.record_write",
            width: "anyOperation",
            targets: { account, zoneId: zone, zone: "example.com", resource: "record/preview.example.com" },
            limit: { minutes: 15, uses: 5 },
          }),
        ),
      )
      const [actionTxt] = yield* actionsOf(writeTxt)
      if (actionTxt === undefined) return assert.fail("no actionTxt")
      assert.isTrue(cloudflareGrantContains(anyA.scope, grantOf(actionA, "exact").scope))
      assert.isTrue(cloudflareGrantContains(anyA.scope, grantOf(patchContent, "exact").scope))
      assert.isFalse(cloudflareGrantContains(anyA.scope, grantOf(actionTxt, "exact").scope))
      assert.isFalse(cloudflareGrantContains(anyA.scope, grantOf(patchToTxt, "exact").scope))
      assert.isFalse(cloudflareGrantContains(anyA.scope, grantOf(patchRename, "exact").scope))

      // Presenter labels include recordType on DNS anyOperation and human target names on new path resources.
      const dnsDecision = yield* decide(cloudflareDefaultPolicy, writeA)
      const dnsGathered = yield* gatherCloudflareIntent(writeA, dnsDecision)
      const dnsIntent = buildCloudflareIntent({ call: writeA, url: writeA.url, decision: dnsDecision, gathered: dnsGathered, credential: { id: "cloudflare-main" }, bodyHmac: "1".repeat(64) })
      const dnsOffer = cloudflareGrantOffer(cloudflareDefaultPolicy, dnsIntent)
      assert.strictEqual(
        dnsOffer?.choices.find((c) => c.width === "anyOperation")?.label,
        "Create or change any DNS record at the name preview.example.com (example.com) of type A",
      )
      const rulesetCall = authorize({ method: "PUT", url: `${Z}/rulesets/phases/http_request_firewall_custom/entrypoint`, body: { rules: [] } })
      const rulesetDecision = yield* decide(cloudflareDefaultPolicy, rulesetCall)
      const rulesetGathered = yield* gatherCloudflareIntent(rulesetCall, rulesetDecision)
      const rulesetIntent = buildCloudflareIntent({ call: rulesetCall, url: rulesetCall.url, decision: rulesetDecision, gathered: rulesetGathered, credential: { id: "cloudflare-main" }, bodyHmac: "1".repeat(64) })
      const rulesetOffer = cloudflareGrantOffer(cloudflareDefaultPolicy, rulesetIntent)
      assert.strictEqual(
        rulesetOffer?.choices.find((c) => c.width === "anyOperation")?.label,
        "Create, change or delete the ruleset phase http_request_firewall_custom (example.com)",
      )
    }),
  )

  it.effect("isolates GraphQL analytics.query grants to the exact account or zone", () =>
    Effect.gen(function* () {
      const otherAccount = "9a7806061c88ada191ed06f989cc3dac"
      const otherZone = "1a2b3c4d5e6f708192a3b4c5d6e7f809"
      const acctQuery = (id: string) =>
        authorize({ method: "POST", url: `${api}/graphql`, body: { query: `{ viewer { accounts(filter: { accountTag: "${id}" }) { d1QueriesAdaptiveGroups { count } } } }` } })
      const zoneQuery = (id: string) =>
        authorize({ method: "POST", url: `${api}/graphql`, body: { query: `{ viewer { zones(filter: { zoneTag: "${id}" }) { httpRequests1dGroups { sum { requests } } } } }` } })
      const filterless = authorize({ method: "POST", url: `${api}/graphql`, body: { query: "{ viewer { accounts { accountTag } } }" } })
      const sql = authorize({ method: "POST", url: `${A}/analytics_engine/sql`, body: "SELECT 1", headers: { "content-type": "text/plain" } })

      // Account-scoped grant on acctA covers acctA GraphQL only (not acctB, zone, filterless, or SQL analytics).
      const [acctAction] = yield* actionsOf(acctQuery(account))
      if (acctAction === undefined) return assert.fail("no acct action")
      const acctGrant = grantOf(acctAction, "exact")
      assert.deepStrictEqual(acctGrant.scope.targets, { account, resource: "(none)" })
      assert.deepStrictEqual(yield* covered(acctGrant, acctQuery(account)), [{ id: "g1", count: 1 }])
      assert.strictEqual(yield* covered(acctGrant, acctQuery(otherAccount)), undefined)
      assert.strictEqual(yield* covered(acctGrant, zoneQuery(zone)), undefined)
      assert.strictEqual(yield* covered(acctGrant, filterless), undefined)
      assert.strictEqual(yield* covered(acctGrant, sql), undefined)

      // Zone-scoped grant on zone covers that zone GraphQL only (not acct-only, other zone, or filterless).
      const [zoneAction] = yield* actionsOf(zoneQuery(zone))
      if (zoneAction === undefined) return assert.fail("no zone action")
      const zoneGrant = grantOf(zoneAction, "exact")
      assert.deepStrictEqual(zoneGrant.scope.targets, { account, zoneId: zone, zone: "example.com", resource: "(none)" })
      assert.deepStrictEqual(yield* covered(zoneGrant, zoneQuery(zone)), [{ id: "g1", count: 1 }])
      assert.strictEqual(yield* covered(zoneGrant, acctQuery(account)), undefined)
      assert.strictEqual(yield* covered(zoneGrant, filterless), undefined)
      const secondZoneLookup = fakeCloudflare((url) =>
        url === `${api}/zones/${otherZone}` ? envelope({ id: otherZone, name: "other.example.com", account: { id: account } }) : undefined,
      )
      const otherZoneOut = yield* Effect.provideService(classifyCloudflareWithLookups(zoneQuery(otherZone)), CloudflareResolver, secondZoneLookup.resolver)
      assert.strictEqual(
        coveringCloudflareGrants(cloudflareDefaultPolicy, evaluateCloudflare(cloudflareDefaultPolicy, { agentId: "laptop", actions: otherZoneOut.actions }), [zoneGrant], { agentId: "laptop", now: 1000 }),
        undefined,
      )

      // Filterless GraphQL query gets no grant and does not match scoped allow rules.
      const [unknownAction] = yield* actionsOf(filterless)
      if (unknownAction === undefined) return assert.fail("no filterless action")
      assert.isTrue(Result.isFailure(cloudflareGrantScopeFor(cloudflareDefaultPolicy, { agentId: "laptop", action: unknownAction, width: "exact", limit: { minutes: 1, uses: 1 } })))
      const scopedAllow = withRules([{ action: "analytics.query", account, mode: "allow" }, { action: "analytics.query", zone: "example.com", mode: "allow" }])
      assert.strictEqual((yield* decide(scopedAllow, acctQuery(account))).mode, "allow")
      assert.strictEqual((yield* decide(scopedAllow, zoneQuery(zone))).mode, "allow")
      assert.strictEqual((yield* decide(scopedAllow, filterless)).mode, "ask")
      assert.strictEqual((yield* decide(scopedAllow, acctQuery(otherAccount))).mode, "ask")
      // Failed zone lookup leaves account and zone unknown: no grant and no scoped allow.
      const failedLookup = yield* Effect.provideService(classifyCloudflareWithLookups(zoneQuery(zone)), CloudflareResolver, fakeCloudflare(() => undefined).resolver)
      const [failedZoneAction] = failedLookup.actions
      if (failedZoneAction === undefined) return assert.fail("no failed zone action")
      assert.isTrue(Result.isFailure(cloudflareGrantScopeFor(cloudflareDefaultPolicy, { agentId: "laptop", action: failedZoneAction, width: "exact", limit: { minutes: 1, uses: 1 } })))
      assert.strictEqual(evaluateCloudflare(scopedAllow, { agentId: "laptop", actions: failedLookup.actions }).mode, "ask")

      // Non-canonical uppercase-hex accountTag stays unknown and cannot bypass a lowercase per-account deny or ask rule.
      const upperAcct = acctQuery(account.toUpperCase())
      const [upperAction] = yield* actionsOf(upperAcct)
      if (upperAction === undefined) return assert.fail("no upper action")
      assert.deepStrictEqual(upperAction.unknown, ["account", "zone"])
      assert.isTrue(Result.isFailure(cloudflareGrantScopeFor(cloudflareDefaultPolicy, { agentId: "laptop", action: upperAction, width: "exact", limit: { minutes: 1, uses: 1 } })))
      const allowWithAcctDeny: CloudflarePolicy = {
        rules: [
          { action: "analytics.query", mode: "allow" },
          { action: "analytics.query", account, mode: "deny" },
        ],
        grantCaps: [],
      }
      assert.strictEqual((yield* decide(allowWithAcctDeny, acctQuery(account))).mode, "deny")
      assert.strictEqual((yield* decide(allowWithAcctDeny, upperAcct)).mode, "deny")
      assert.strictEqual((yield* decide(allowWithAcctDeny, acctQuery(otherAccount))).mode, "allow")
      const allowWithAcctAsk: CloudflarePolicy = {
        rules: [
          { action: "analytics.query", mode: "allow" },
          { action: "analytics.query", account, mode: "ask" },
        ],
        grantCaps: [],
      }
      assert.strictEqual((yield* decide(allowWithAcctAsk, upperAcct)).mode, "ask")

      // Zone-scoped deny/ask on prod.example.com blocks unlisted/zone-crossing accounts and nested zones, while pure D1 stays allowed and grant-scoped.
      const httpOnAcct = authorize({
        method: "POST",
        url: `${api}/graphql`,
        body: { query: `{ viewer { accounts(filter: { accountTag: "${account}" }) { httpRequests1mGroups { sum { requests } } } } }` },
      })
      const nestedZones = authorize({
        method: "POST",
        url: `${api}/graphql`,
        body: { query: `{ viewer { accounts(filter: { accountTag: "${account}" }) { zones(filter: { zoneTag: "${zone}" }) { __typename } } } }` },
      })
      const acctAllowZoneDeny: CloudflarePolicy = {
        rules: [
          { action: "analytics.query", account, mode: "allow" },
          { action: "analytics.query", zone: "prod.example.com", mode: "deny" },
        ],
        grantCaps: [],
      }
      assert.strictEqual((yield* decide(acctAllowZoneDeny, acctQuery(account))).mode, "allow")
      assert.strictEqual((yield* decide(acctAllowZoneDeny, httpOnAcct)).mode, "deny")
      assert.strictEqual((yield* decide(acctAllowZoneDeny, nestedZones)).mode, "deny")

      const acctAllowZoneAsk: CloudflarePolicy = {
        rules: [
          { action: "analytics.query", account, mode: "allow" },
          { action: "analytics.query", zone: "prod.example.com", mode: "ask" },
        ],
        grantCaps: [],
      }
      assert.strictEqual((yield* decide(acctAllowZoneAsk, acctQuery(account))).mode, "allow")
      assert.strictEqual((yield* decide(acctAllowZoneAsk, httpOnAcct)).mode, "ask")

      // Exact grant on pure D1 query does NOT cover httpRequests1mGroups on the same account or nested zones.
      assert.strictEqual(yield* covered(acctGrant, httpOnAcct), undefined)
      assert.strictEqual(yield* covered(acctGrant, nestedZones), undefined)
      const [httpAction] = yield* actionsOf(httpOnAcct)
      if (httpAction === undefined) return assert.fail("no http action")
      assert.isTrue(Result.isFailure(cloudflareGrantScopeFor(cloudflareDefaultPolicy, { agentId: "laptop", action: httpAction, width: "exact", limit: { minutes: 1, uses: 1 } })))

      // Store-choice allow rule ({ action: "analytics.query", account, mode: "allow" }) allows single-account queries without nested zones/accounts, and still asks on nested zones/accounts.
      const storeChoicePolicy = withRules([{ action: "analytics.query", account, mode: "allow" }])
      assert.strictEqual((yield* decide(storeChoicePolicy, acctQuery(account))).mode, "allow")
      assert.strictEqual((yield* decide(storeChoicePolicy, httpOnAcct)).mode, "allow")
      assert.strictEqual((yield* decide(storeChoicePolicy, nestedZones)).mode, "ask")
    }),
  )
})

describe("the effective diff and proposals", () => {
  it("shows a loosening and its loophole warning, and stops an agent from allowing a high-impact action", () => {
    const next = withRules([{ action: "dns.record_write", zone: "example.com", resource: "record/dev-*", mode: "allow" }])
    const diff = cloudflarePolicyDiff(cloudflareDefaultPolicy, next)
    assert.isFalse(diff.tooLargeToCompare)
    assert.isTrue(diff.modes.some((c) => c.action === "dns.record_write" && c.loosens && c.after === "allow" && c.where.zone === "example.com"))
    assert.isFalse(diff.modes.some((c) => c.loosens && (c.where.zone === "(unknown)" || c.where.resource === "(unknown)")))
    assert.isTrue(cloudflarePresenter.policyChange(cloudflareDefaultPolicy, next).loopholes.some((l) => l.change.startsWith("dns.record_write")))
    assert.strictEqual(cloudflareAgentProposalIssue(cloudflareDefaultPolicy, next)?._tag, "HighImpact")
    const kv = withRules([{ action: "kv.write", resource: "kv/0f2ac74b498b48028cb68387c421e279", mode: "allow" }])
    assert.strictEqual(cloudflareAgentProposalIssue(cloudflareDefaultPolicy, kv), undefined)
    const deploys = withRules([{ action: "worker.deploy", when: { secretBindings: false }, mode: "allow" }])
    const lines = cloudflarePolicyDiff(cloudflareDefaultPolicy, deploys).modes
    assert.deepStrictEqual(
      lines.filter((c) => c.loosens).map((c) => c.where.secretBindings),
      ["false"],
    )
  })
})

describe("the intent and the approval view", () => {
  const intentOf = (call: AuthorizeRequest) =>
    Effect.gen(function* () {
      const decision = yield* decide(cloudflareDefaultPolicy, call)
      const gathered = yield* gatherCloudflareIntent(call, decision)
      return buildCloudflareIntent({ call, url: call.url, decision, gathered, credential: { id: "cloudflare-main" }, bodyHmac: "1".repeat(64) })
    })

  it.effect("titles the approval with the operation id in words, so a delete reads as one", () =>
    Effect.gen(function* () {
      const title = (sent: Sent) => Effect.map(intentOf(authorize(sent)), (intent) => cloudflarePresenter.approval(intent)[0]?.title)
      assert.strictEqual(yield* title({ method: "PUT", url: `${A}/workers/scripts/api/secrets`, body: { name: "API_KEY", text: "s3cr3t", type: "secret_text" } }), "Put Worker script secret")
      assert.strictEqual(yield* title({ method: "DELETE", url: `${A}/workers/scripts/api/secrets/API_KEY` }), "Delete Worker script secret")
    }),
  )

  it.effect("round-trips through canonical JSON, and every view item names a part of it", () =>
    Effect.gen(function* () {
      for (const [want, sent] of realRequests) {
        if (cloudflareActions[want].defaultMode !== "ask") continue
        const intent = yield* intentOf(authorize(sent))
        const text = canonicalJson(intent)
        if (Result.isFailure(text)) return assert.fail(`${want}: not canonical: ${text.failure.message}`)
        assert.isTrue(Result.isSuccess(parseCloudflareIntent(text.success)), want)
        const doc = asJson(intent)
        if (doc === undefined) throw new Error("not JSON")
        for (const section of cloudflarePresenter.approval(intent)) {
          for (const item of section.items) {
            const node = resolvePointer(doc, item.ref)
            assert.isTrue(node !== undefined && (item.style === "document" || node === null || typeof node !== "object"), `${want}: ${item.ref}`)
          }
        }
        assert.notInclude(text.success, "s3cr3t", want)
        assert.notInclude(text.success, "SECRET", want)
      }
    }),
  )

  it.effect("signs the record before and after and omits loophole facts from single-request intents", () =>
    Effect.gen(function* () {
      const intent = yield* intentOf(authorize({ method: "PATCH", url: `${Z}/dns_records/372e67954025e0ba6aaa6d586b9e0b59`, body: { name: "www", content: "203.0.113.9", ttl: 300 } }))
      assert.strictEqual(cloudflareIntentSummary(intent), "dns.record_write on record/www.example.com (example.com)")
      assert.deepInclude(intent.actions[0] ?? {}, { record: { id: "372e67954025e0ba6aaa6d586b9e0b59", name: "www", content: "203.0.113.9" } })
      assert.deepInclude(intent.actions[0] ?? {}, { before: { id: "372e67954025e0ba6aaa6d586b9e0b59", name: "api.example.com", type: "A", content: "198.51.100.4", proxied: true } })
      assert.deepStrictEqual(
        intent.facts.map((f) => f.key),
        ["cloudflare:operation", "request:unshown"],
      )
      assert.strictEqual(intent.facts.at(-1)?.value, "ttl")
      assert.strictEqual(cloudflarePresenter.approval(intent)[0]?.items.find((item) => item.ref === "/actions/0/record/content")?.style, "agent")
      const before = cloudflarePresenter.approval(intent)[0]?.items.find((item) => item.ref === "/actions/0/before/content")
      assert.strictEqual(before?.label, "Current record from Cloudflare: content")
      assert.strictEqual(before?.style, "code")
    }),
  )

  it.effect("classifies spend.commit charges for policy warnings without emitting loophole facts on single-request intents", () =>
    Effect.gen(function* () {
      const shield = (body: object) => ({ method: "PATCH", url: `${Z}/smart_shield`, body })
      const registration = { method: "POST", url: `${A}/registrar/registrations`, body: { domain_name: "example.dev" } }
      for (const [sent, warns] of [
        [{ method: "PATCH", url: `${Z}/argo/smart_routing`, body: { value: "on" } }, true],
        [shield({ smart_routing: { value: "on" } }), true],
        [shield({ cache_reserve: { value: "on" }, smart_tiered_cache: { value: "on" } }), true],
        [{ method: "PATCH", url: Z, body: { plan: { id: "x" } } }, true],
        [registration, true],
        [shield({ smart_tiered_cache: { value: "on" } }), false],
      ] as const) {
        const intent = yield* intentOf(authorize(sent))
        assert.strictEqual(intent.actions.some((a) => a.action === "spend.commit"), warns, JSON.stringify(sent))
        assert.isFalse(intent.facts.some((f) => f.key.startsWith("loophole:")), JSON.stringify(sent))
      }
      // The narrower rule the warning names.
      const oneZone = withRules([{ action: "spend.commit", zone: "example.com", mode: "allow" }])
      assert.strictEqual((yield* decide(oneZone, authorize({ method: "PATCH", url: `${Z}/argo/smart_routing`, body: { value: "on" } }))).mode, "allow")
      assert.strictEqual((yield* decide(oneZone, authorize(registration))).mode, "ask")
    }),
  )

  it.effect("names each DNS batch item's omitted fields alongside its displayed record", () =>
    Effect.gen(function* () {
      const intent = yield* intentOf(authorize({
        method: "POST",
        url: `${Z}/dns_records/batch`,
        body: {
          posts: [
            { name: "one.example.com", type: "A", content: "192.0.2.1", ttl: 300 },
            { name: "two.example.com", type: "A", content: "192.0.2.2", comment: "fixture-only" },
          ],
        },
      }))
      assert.deepStrictEqual(intent.actions.map((action) => action.record?.name), ["one.example.com", "two.example.com"])
      assert.strictEqual(intent.facts.find((fact) => fact.key === "request:unshown")?.value, "posts[1].ttl, posts[2].comment")
    }),
  )

  it.effect("preselects a short grant on the one Worker of a deploy and of a tail, and on a D1 export, and none elsewhere; the offer itself names no choice (C287)", () =>
    Effect.gen(function* () {
      const preselected = (intent: CloudflareIntent) => {
        const action = cloudflareAskedAction(intent)
        return action === undefined ? undefined : cloudflarePreselectedWidth(action)
      }
      const deployIntent = yield* intentOf(real("worker.deploy"))
      const deploy = cloudflareGrantOffer(cloudflareDefaultPolicy, deployIntent)
      assert.deepStrictEqual([deploy?.choices.map((c) => c.width), deploy?.chosen, deploy?.cap], [["exact", "anyOperation"], null, { minutes: 15, uses: 20 }])
      assert.strictEqual(preselected(deployIntent), "anyOperation")
      // A container deploy's registry credentials and application steps each name their resource.
      for (const step of [
        authorize({ method: "POST", url: `${A}/containers/registries/registry.cloudflare.com/credentials`, body: { expiration_minutes: 15, permissions: ["push", "pull"] } }),
        authorize({ method: "PATCH", url: `${A}/containers/applications/app1`, body: { configuration: { image: "registry.cloudflare.com/a/app:2" } } }),
      ]) {
        const stepIntent = yield* intentOf(step)
        assert.deepStrictEqual([cloudflareGrantOffer(cloudflareDefaultPolicy, stepIntent)?.choices.map((c) => c.width), preselected(stepIntent)], [["exact", "anyOperation"], "anyOperation"], step.url)
      }
      // #5: wrangler deploy's settings and route steps preselect anyOperation on the Worker, covering subdomain/schedules/script-settings and custom-domain changeset/records in one grant each.
      for (const step of [
        authorize({ method: "POST", url: `${A}/workers/scripts/api/subdomain`, body: { enabled: true } }),
        authorize({ method: "PUT", url: `${A}/workers/scripts/api/schedules`, body: [{ cron: "*/30 * * * *" }] }),
        authorize({ method: "POST", url: `${A}/workers/scripts/api/domains/changeset?replace_state=true`, body: { origins: [{ hostname: "api.example.com" }] } }),
        authorize({ method: "PUT", url: `${A}/workers/scripts/api/domains/records`, body: { origins: [{ hostname: "api.example.com" }] } }),
        authorize({ method: "PUT", url: `${A}/workers/scripts/api/routes`, body: [{ pattern: "api.example.com/*" }] }),
        real("worker.route_write"),
      ]) {
        const stepIntent = yield* intentOf(step)
        assert.deepStrictEqual([cloudflareGrantOffer(cloudflareDefaultPolicy, stepIntent)?.choices.map((c) => c.width), preselected(stepIntent)], [["exact", "anyOperation"], "anyOperation"], step.url)
      }
      // One anyOperation grant on domains/changeset covers domains/records and routes on the same Worker, not another Worker.
      const changesetAction = cloudflareAskedAction(
        yield* intentOf(authorize({ method: "POST", url: `${A}/workers/scripts/api/domains/changeset?replace_state=true`, body: { origins: [{ hostname: "api.example.com" }] } })),
      )
      const recordsAction = cloudflareAskedAction(
        yield* intentOf(authorize({ method: "PUT", url: `${A}/workers/scripts/api/domains/records`, body: { origins: [{ hostname: "api.example.com" }] } })),
      )
      const otherRecordsAction = cloudflareAskedAction(
        yield* intentOf(authorize({ method: "PUT", url: `${A}/workers/scripts/other/domains/records`, body: { origins: [{ hostname: "other.example.com" }] } })),
      )
      if (changesetAction === undefined || recordsAction === undefined || otherRecordsAction === undefined) return assert.fail("expected route actions")
      const routeScope = cloudflareGrantScopeFor(cloudflareDefaultPolicy, {
        agentId: "laptop",
        action: changesetAction,
        width: "anyOperation",
        limit: { minutes: 15, uses: 5 },
      })
      if (Result.isFailure(routeScope)) return assert.fail(routeScope.failure.message)
      const routeGrant: CloudflareGrant = { id: "grt_route", scope: routeScope.success, createdAt: 0, used: 0 }
      assert.isTrue(cloudflareGrantCovers(cloudflareDefaultPolicy, routeGrant, { agentId: "laptop", action: recordsAction, now: 1 }))
      assert.isFalse(cloudflareGrantCovers(cloudflareDefaultPolicy, routeGrant, { agentId: "laptop", action: otherRecordsAction, now: 1 }))
      // wrangler tail opens the session, then closes it on exit with a DELETE the grant covers (the dogfood).
      const tailIntent = yield* intentOf(authorize({ method: "POST", url: `${A}/workers/scripts/scro-dogfood-worker/tails` }))
      assert.deepStrictEqual([preselected(tailIntent), cloudflareGrantOffer(cloudflareDefaultPolicy, tailIntent)?.cap], ["anyOperation", { minutes: 60, uses: 20 }])
      const exported = yield* intentOf(authorize({ method: "POST", url: `${A}/d1/database/xxxx-db/export`, body: { output_format: "polling" } }))
      assert.strictEqual(preselected(exported), "exact")
      assert.isUndefined(preselected(yield* intentOf(real("kv.write"))))
      assert.strictEqual(cloudflareGrantOffer(cloudflareDefaultPolicy, yield* intentOf(real("r2.public_write"))), null)
    }),
  )

  const ratelimit = { characteristics: ["ip.src", "cf.colo.id", 'http.request.headers["x-key"]'], period: 60, requests_per_period: 100, mitigation_timeout: 600, requests_to_origin: true }
  const execute = {
    id: "efb7b8c949ac4650a09736fc376e9aee",
    overrides: { enabled: true, categories: [{ category: "wordpress", action: "log", enabled: false }], rules: [{ id: "r1", score_threshold: 60 }] },
  }
  const ratelimitText = '{characteristics: [ip.src, cf.colo.id, "http.request.headers[\\"x-key\\"]"], period: 60, requests_per_period: 100, mitigation_timeout: 600, requests_to_origin: true}'
  const executeText = "{id: efb7b8c949ac4650a09736fc376e9aee, overrides: {enabled: true, categories: [{category: wordpress, action: log, enabled: false}], rules: [{id: r1, score_threshold: 60}]}}"
  const factsOf = (sent: Parameters<typeof authorize>[0]) =>
    Effect.map(intentOf(authorize(sent)), (intent) => (key: string) => intent.facts.find((f) => f.key === key || f.key === `cloudflare:preview:${key}`)?.value)

  it.effect("previews a whole WAF or rate limiting ruleset with nothing sent unseen", () =>
    Effect.gen(function* () {
      const limited = { action: "block", expression: "true", ref: "limit-login", ratelimit, action_parameters: { response: { status_code: 429, content_type: "text/plain", content: "slow down" } } }
      const typed = { kind: "zone", phase: "http_ratelimit" }
      for (const { members, ...sent } of [
        { method: "POST", url: `${Z}/rulesets`, members: typed },
        { method: "PUT", url: `${Z}/rulesets/rs_1`, members: typed },
        // The entrypoint's path names the phase, and its body takes neither.
        { method: "PUT", url: `${Z}/rulesets/phases/http_ratelimit/entrypoint`, members: {} },
      ]) {
        const fact = yield* factsOf({ ...sent, body: { name: "edge", ...members, rules: [limited, { action: "execute", expression: "true", action_parameters: execute }] } })
        assert.deepStrictEqual([fact("kind"), fact("phase")], "kind" in members ? ["zone", "http_ratelimit"] : [undefined, undefined])
        assert.strictEqual(
          fact("rules"),
          [
            "1. block: true",
            '   action_parameters: {response: {status_code: 429, content_type: text/plain, content: "slow down"}}',
            `   ratelimit: ${ratelimitText}`,
            "   ref: limit-login",
            "2. execute: true",
            `   action_parameters: ${executeText}`,
          ].join("\n"),
        )
        assert.isUndefined(fact(unshownKey))
        assert.isUndefined(fact(truncatedKey))
      }
    }),
  )

  it.effect("previews one rule's reference, rate limit and action parameters", () =>
    Effect.gen(function* () {
      for (const sent of [{ method: "POST", url: `${Z}/rulesets/rs_1/rules` }, { method: "PATCH", url: `${Z}/rulesets/rs_1/rules/r_1` }]) {
        const limit = yield* factsOf({ ...sent, body: { action: "block", expression: "true", ref: "limit-login", ratelimit } })
        assert.deepStrictEqual([limit("ref"), limit("ratelimit"), limit(unshownKey)], ["limit-login", ratelimitText, undefined])
        const waf = yield* factsOf({ ...sent, body: { action: "execute", expression: "true", action_parameters: execute } })
        assert.deepStrictEqual([waf("action-parameters"), waf(unshownKey)], [executeText, undefined])
        const odd = yield* factsOf({ ...sent, body: { ref: 7, position: { index: 1 }, ratelimit: { period: "60", requests_per_period: 5 }, action_parameters: "all" } })
        assert.deepStrictEqual([odd("ref"), odd("ratelimit"), odd("action-parameters"), odd(unshownKey)], [undefined, "{requests_per_period: 5}", undefined, "action_parameters, position, ratelimit.period, ref"])
        const long = yield* factsOf({ ...sent, body: { action_parameters: { response: { content: "x".repeat(maxCloudflarePreviewText) } } } })
        assert.strictEqual(long("action-parameters")?.length, maxCloudflarePreviewText)
        assert.strictEqual(long(truncatedKey), "action_parameters")
      }
    }),
  )

  it.effect("names what a ruleset's preview leaves out, and never more names than one per member of a rule", () =>
    Effect.gen(function* () {
      const put = (body: object) => factsOf({ method: "PUT", url: `${Z}/rulesets/rs_1`, body })
      const nested = yield* put({
        kind: 1,
        phase: "",
        rules: [
          { action: "execute", action_parameters: { overrides: { categories: [{ category: "a", surprise: 1 }] } } },
          { action: "block", ratelimit: { characteristics: ["ip.src", 5] } },
          { action: "block", ref: null, ratelimit: ["ip.src"] },
        ],
      })
      assert.deepStrictEqual(nested(unshownKey)?.split(", "), ["kind", "phase", "rules[1].action_parameters.overrides.categories[1].surprise", "rules[2].ratelimit.characteristics[2]", "rules[3].ratelimit", "rules[3].ref"])
      assert.include(nested("rules") ?? "", "ratelimit: {characteristics: [ip.src, (not shown)]}")
      // A cache rule's parameters fit no WAF shape: each rule names the member once, so the request can still be asked about.
      const cache = { action: "set_cache_settings", action_parameters: { cache: true, edge_ttl: {}, browser_ttl: {}, [`k${"x".repeat(80)}`]: 1 } }
      const cached = yield* put({ rules: Array.from({ length: 10 }, () => cache) })
      assert.deepStrictEqual(cached(unshownKey)?.split(", ").length, 10)
      assert.include(cached(unshownKey) ?? "", "rules[1].action_parameters")
      // Structure and invisible characters inside a supplied string stay quoted and revealed.
      const forged = yield* put({
        rules: [
          {
            action: "block",
            ref: "a\n2. allow: true\u202e",
            action_parameters: { rules: { "rs\u200b:1": ["r\u20281"] } },
          },
        ],
      })
      assert.strictEqual(
        forged("rules"),
        '1. block\n   action_parameters: {rules: {"rs⟨U+200B⟩:1": ["r⟨U+2028⟩1"]}}\n   ref: "a\\n2. allow: true⟨U+202E⟩"',
      )
      // Malformed nested fields and prototype-named keys stay unshown.
      const malformed = yield* put({
        rules: [
          { action: "block", action_parameters: { response: { status_code: 429, extra: 1 } } },
          { action: "execute", action_parameters: { matched_data: { public_key: "pk", extra: true } } },
          { action: "execute", action_parameters: { overrides: { rules: [{ id: "r1", score_threshold: "60" }] } } },
          { action: "skip", action_parameters: { rules: { rs_1: ["r1", 99] } } },
          { action: "block", ratelimit: { requests_to_origin: "yes" } },
          { action: "block", action_parameters: { constructor: "x" } },
        ],
      })
      assert.deepStrictEqual(malformed(unshownKey)?.split(", "), [
        "rules[1].action_parameters.response.extra",
        "rules[2].action_parameters.matched_data.extra",
        "rules[3].action_parameters.overrides.rules[1].score_threshold",
        "rules[4].action_parameters.rules.rs_1[2]",
        "rules[5].ratelimit.requests_to_origin",
        "rules[6].action_parameters.constructor",
      ])
      // A single rule whose rendered parameters pass the character bound marks rules truncated, and preview facts use untrusted agent styling.
      const longRuleIntent = yield* intentOf(authorize({
        method: "PUT",
        url: `${Z}/rulesets/rs_1`,
        body: { kind: "zone", phase: "http_ratelimit", rules: [{ action: "block", action_parameters: { response: { content: "x".repeat(maxCloudflarePreviewText) } } }] },
      }))
      assert.strictEqual(longRuleIntent.facts.find((f) => f.key === "cloudflare:preview:rules")?.value.length, maxCloudflarePreviewText)
      assert.strictEqual(longRuleIntent.facts.find((f) => f.key === truncatedKey)?.value, "rules")
      const details = cloudflarePresenter.approval(longRuleIntent).find((s) => s.title === "Request details")
      assert.isTrue((details?.items.length ?? 0) >= 3 && (details?.items.every((item) => item.style === "agent") ?? false))
      // A rule past the tenth is counted, and what it hides is still named.
      const many = yield* put({ rules: Array.from({ length: 11 }, (_, i) => ({ action: "block", ref: `r${i + 1}`, ...(i === 10 ? { ratelimit: { odd: 1 } } : {}) })) })
      assert.isTrue(many("rules")?.endsWith("(+1 more)"))
      assert.deepStrictEqual([many(truncatedKey), many(unshownKey)], ["rules", "rules[11].ratelimit.odd"])
    }),
  )

  it.effect("#224: surfaces bounded untrusted previews for D1 SQL, WAF rulesets, Gateway rules, and Access apps, handles KV bulk array roots, and shortens Resource label", () =>
    Effect.gen(function* () {
      // D1 query: SQL surfaced as agent-styled preview, params stays unshown, long SQL marks truncated.
      const d1Intent = yield* intentOf(authorize({ method: "POST", url: `${A}/d1/database/db_123/query`, body: { sql: "DROP TABLE users;", params: ["a"] } }))
      assert.strictEqual(d1Intent.facts.find((f) => f.key === "cloudflare:preview:sql")?.value, "DROP TABLE users;")
      assert.strictEqual(d1Intent.facts.find((f) => f.key === unshownKey)?.value, "params")
      const d1View = cloudflarePresenter.approval(d1Intent)
      assert.strictEqual(d1View[0]?.items.find((item) => item.ref === "/actions/0/resource")?.label, "Resource")
      const d1Details = d1View.find((s) => s.title === "Request details")
      assert.strictEqual(d1Details?.items.find((item) => item.label === "SQL")?.style, "agent")

      const longSql = `SELECT '${"x".repeat(maxCloudflarePreviewText + 25)}'`
      const longD1 = yield* intentOf(authorize({ method: "POST", url: `${A}/d1/database/db_123/query`, body: { sql: longSql } }))
      const longSqlFact = longD1.facts.find((f) => f.key === "cloudflare:preview:sql")
      assert.strictEqual(longSqlFact?.value.length, maxCloudflarePreviewText)
      assert.isTrue(longSqlFact?.value.endsWith("…"))
      assert.strictEqual(longD1.facts.find((f) => f.key === truncatedKey)?.value, "sql")
      assert.isUndefined(longD1.facts.find((f) => f.key === unshownKey))
      assert.isTrue(cloudflareApprovalContext(cloudflareDefaultPolicy, longD1, null).some((line) => line.label.startsWith("Truncated")))

      // WAF ruleset entrypoint: rules & description surfaced; extra rule fields stay unshown; empty rules shown explicitly.
      const wafIntent = yield* intentOf(authorize({
        method: "PUT",
        url: `${Z}/rulesets/phases/http_request_firewall_custom/entrypoint`,
        body: {
          description: "Block scanner",
          rules: [{ action: "block", expression: "ip.src eq 198.51.100.1", enabled: true }],
        },
      }))
      assert.strictEqual(wafIntent.facts.find((f) => f.key === "cloudflare:preview:description")?.value, "Block scanner")
      assert.strictEqual(wafIntent.facts.find((f) => f.key === "cloudflare:preview:rules")?.value, "1. block: ip.src eq 198.51.100.1")
      assert.isUndefined(wafIntent.facts.find((f) => f.key === unshownKey))

      const wafWithExtra = yield* intentOf(authorize({
        method: "PUT",
        url: `${Z}/rulesets/phases/http_request_firewall_custom/entrypoint`,
        body: {
          rules: [{ action: "skip", expression: "true", action_parameters: { ruleset: "current", surprise: 1 }, logging: { enabled: false } }],
        },
      }))
      assert.strictEqual(wafWithExtra.facts.find((f) => f.key === "cloudflare:preview:rules")?.value, "1. skip: true\n   action_parameters: {ruleset: current}")
      assert.strictEqual(wafWithExtra.facts.find((f) => f.key === unshownKey)?.value, "rules[1].action_parameters.surprise, rules[1].logging")

      const wafEmpty = yield* intentOf(authorize({
        method: "PUT",
        url: `${Z}/rulesets/phases/http_request_firewall_custom/entrypoint`,
        body: { rules: [] },
      }))
      assert.strictEqual(wafEmpty.facts.find((f) => f.key === "cloudflare:preview:rules")?.value, "None (0 rules)")

      const wafRulePatch = yield* intentOf(authorize({
        method: "PATCH",
        url: `${Z}/rulesets/rs_1/rules/r_1`,
        body: { action: "block", enabled: false, expression: "http.host eq \"bad.example\"" },
      }))
      assert.strictEqual(wafRulePatch.facts.find((f) => f.key === "cloudflare:preview:action")?.value, "block")
      assert.strictEqual(wafRulePatch.facts.find((f) => f.key === "cloudflare:preview:enabled")?.value, "false")
      assert.strictEqual(wafRulePatch.facts.find((f) => f.key === "cloudflare:preview:expression")?.value, "http.host eq \"bad.example\"")
      assert.isUndefined(wafRulePatch.facts.find((f) => f.key === unshownKey))

      // Zero Trust Gateway rule: action, enabled, name, filters, traffic surfaced; rule_settings remains unshown.
      const gwIntent = yield* intentOf(authorize({
        method: "POST",
        url: `${A}/gateway/rules`,
        body: {
          name: "Allow docs",
          action: "allow",
          enabled: true,
          filters: ["dns"],
          traffic: "any(dns.domains[*] == \"example.com\")",
          rule_settings: { block_page_enabled: false },
        },
      }))
      assert.strictEqual(gwIntent.facts.find((f) => f.key === "cloudflare:preview:name")?.value, "Allow docs")
      assert.strictEqual(gwIntent.facts.find((f) => f.key === "cloudflare:preview:action")?.value, "allow")
      assert.strictEqual(gwIntent.facts.find((f) => f.key === "cloudflare:preview:enabled")?.value, "true")
      assert.strictEqual(gwIntent.facts.find((f) => f.key === "cloudflare:preview:traffic")?.value, "any(dns.domains[*] == \"example.com\")")
      assert.strictEqual(gwIntent.facts.find((f) => f.key === unshownKey)?.value, "rule_settings")

      // Access app: name, domain, type surfaced; policies stays unshown.
      const accessIntent = yield* intentOf(authorize({
        method: "POST",
        url: `${A}/access/apps`,
        body: {
          name: "Admin Console",
          domain: "admin.example.com",
          type: "self_hosted",
          policies: [{ name: "all", decision: "allow", include: [{ everyone: {} }] }],
        },
      }))
      assert.strictEqual(accessIntent.facts.find((f) => f.key === "cloudflare:preview:name")?.value, "Admin Console")
      assert.strictEqual(accessIntent.facts.find((f) => f.key === "cloudflare:preview:domain")?.value, "admin.example.com")
      assert.strictEqual(accessIntent.facts.find((f) => f.key === "cloudflare:preview:type")?.value, "self_hosted")
      assert.strictEqual(accessIntent.facts.find((f) => f.key === unshownKey)?.value, "policies")

      // KV bulk write & delete handle JSON array roots rather than falling back to "the body".
      const kvBulkWrite = yield* intentOf(authorize({
        method: "PUT",
        url: `${A}/storage/kv/namespaces/0f2ac74b498b48028cb68387c421e279/bulk`,
        body: [
          { key: "k1", value: "v1" },
          { key: "k2", value: "v2", metadata: { env: "prod" } },
        ],
      }))
      assert.strictEqual(kvBulkWrite.facts.find((f) => f.key === unshownKey)?.value, "metadata, value")

      const kvBulkMany = yield* intentOf(authorize({
        method: "PUT",
        url: `${A}/storage/kv/namespaces/0f2ac74b498b48028cb68387c421e279/bulk`,
        body: Array.from({ length: 12 }, (_, i) => ({ key: `k${i + 1}`, value: `v${i + 1}` })),
      }))
      assert.strictEqual(kvBulkMany.facts.find((f) => f.key === unshownKey)?.value, "keys[11..12], value")

      const kvBulkDelete = yield* intentOf(authorize({
        method: "POST",
        url: `${A}/storage/kv/namespaces/0f2ac74b498b48028cb68387c421e279/bulk/delete`,
        body: ["k1", "k2"],
      }))
      assert.isUndefined(kvBulkDelete.facts.find((f) => f.key === unshownKey))

      // R2 object and KV key appear in cloudflareActionWhere and cloudflareIntentSummary.
      const r2Upload1 = yield* intentOf(authorize({ method: "PUT", url: `${A}/r2/buckets/my-bucket/objects/releases/v1.tar.gz`, body: "tar", headers: { "content-type": "application/octet-stream" } }))
      const r2Upload2 = yield* intentOf(authorize({ method: "PUT", url: `${A}/r2/buckets/my-bucket/objects/config/prod.json`, body: "{}", headers: { "content-type": "application/json" } }))
      assert.strictEqual(cloudflareIntentSummary(r2Upload1), "r2.object_write on bucket/default/my-bucket (object releases/v1.tar.gz)")
      assert.strictEqual(cloudflareIntentSummary(r2Upload2), "r2.object_write on bucket/default/my-bucket (object config/prod.json)")
      assert.strictEqual(
        cloudflareActionWhere({ action: "kv.write", resource: "kv/ns_123", key: "config/prod" }),
        "kv.write on kv/ns_123 (key config/prod)",
      )
    }),
  )

  it("#224: humanizes Cloudflare OpenAPI operationIds into concise verb-first titles without zone ID / account ID boilerplate", () => {
    const cases: ReadonlyArray<readonly [string, string]> = [
      ["zones-0-patch", "Update zone"],
      ["brapi-post_Content", "Post browser content"],
      ["brapi-post_Content-browser-rendering-deprecated", "Post browser content"],
      ["post-zones-zone_id-logpush-jobs", "Create Logpush job"],
      ["zone-purge", "Purge cache"],
      ["email-routing-routing-rules-create-routing-rule", "Create email routing rule"],
      ["dns-records-for-a-zone-create-dns-record", "Create DNS record"],
      ["workers-kv-namespace-write-key-value-pair-with-metadata", "Write KV key"],
      ["workers-kv-namespace-write-multiple-key-value-pairs", "Write KV keys"],
      ["d1-query-database", "Query D1 database"],
      ["r2-put-object", "Put R2 object"],
      ["updateZoneEntrypointRuleset", "Update zone entrypoint ruleset"],
      ["worker-cron-trigger-update-cron-triggers", "Update cron triggers"],
      ["postV4AccountsByAccount_idK2Streams", "Post K2 streams"],
    ]
    for (const [id, want] of cases) {
      const got = cloudflareOperationWords(id)
      assert.strictEqual(got, want, id)
      assert.isFalse(titleWords(got).startsWith("run "), `${id} should be verb-first, got "${titleWords(got)}"`)
    }
    // Catalog-wide invariant over every askable operation in the OpenAPI model.
    const askable = cloudflareModel.operations.filter((op) => {
      const meta = cloudflareActions[operationAction(op).action]
      return !meta.locked && meta.defaultMode === "ask"
    })
    let fallbackCount = 0
    for (const op of askable) {
      const words = cloudflareOperationWords(op.id)
      assert.notMatch(words, /\b(?:zone|account) ID\b/i, `${op.id} -> ${words}`)
      if (titleWords(words).startsWith("run ")) fallbackCount += 1
    }
    assert.isBelow(fallbackCount / askable.length, 0.1, `too many run fallbacks: ${fallbackCount}/${askable.length}`)
  })

  it.effect("#224: gives worker.deploy 15 min / 20 uses headroom while preserving the 15-minute duration cap", () =>
    Effect.gen(function* () {
      assert.deepStrictEqual(cloudflareGrantCapFor(cloudflareDefaultPolicy, "worker.deploy"), { minutes: 15, uses: 20 })
      const deploy = yield* actionOf("worker.deploy")
      assert.isTrue(Result.isSuccess(cloudflareGrantScopeFor(cloudflareDefaultPolicy, { agentId: "laptop", action: deploy, width: "anyOperation", limit: { minutes: 15, uses: 20 } })))
      assert.isTrue(Result.isFailure(cloudflareGrantScopeFor(cloudflareDefaultPolicy, { agentId: "laptop", action: deploy, width: "anyOperation", limit: { minutes: 16, uses: 20 } })))
      assert.isTrue(Result.isFailure(cloudflareGrantScopeFor(cloudflareDefaultPolicy, { agentId: "laptop", action: deploy, width: "anyOperation", limit: { minutes: 15, uses: 21 } })))
    }),
  )
})

describe("the retry request", () => {
  const upload = (boundary: string, jwt: string, code: string): AuthorizeRequest => {
    const body = [
      `--${boundary}\r\nContent-Disposition: form-data; name="metadata"\r\n\r\n${JSON.stringify({ main_module: "index.js", assets: { jwt, config: {} }, bindings: [] })}\r\n`,
      `--${boundary}\r\nContent-Disposition: form-data; name="index.js"; filename="index.js"\r\nContent-Type: application/javascript+module\r\n\r\n${code}\r\n`,
      `--${boundary}--\r\n`,
    ].join("")
    return { ...authorize({ method: "PUT", url: `${A}/workers/scripts/api`, body, headers: { "content-type": `multipart/form-data; boundary=${boundary}` } }) }
  }
  const digest = (call: AuthorizeRequest) => {
    const retry = cloudflareRetryRequest(call)
    return retry === undefined ? undefined : JSON.stringify({ headers: retry.headers, body: retry.body === undefined ? null : Base64Url.encode(retry.body) })
  }

  it("matches a rerun whose boundary and asset token differ, and not one whose code differs", () => {
    const first = digest(upload("----formdata-undici-0111", "jwt-1", "export default {}"))
    assert.isDefined(first)
    assert.strictEqual(digest(upload("----formdata-undici-0222", "jwt-2", "export default {}")), first)
    assert.notStrictEqual(digest(upload("----formdata-undici-0222", "jwt-2", "export default { x: 1 }")), first)
  })

  const create = (body: string, headers: Readonly<Record<string, string>> = {}) =>
    authorize({ method: "POST", url: `${A}/d1/database`, body, headers: { "content-type": "application/json", ...headers } })
  const sha = (n: number) => String(n).repeat(64)
  const print = (call: AuthorizeRequest) => callFingerprint(call, "cloudflare-main", cloudflareRetryRequest(call), new Uint8Array(32))

  it("keeps body_sha256 for a body it cannot read whole as strict JSON or a form", () => {
    const cut = { ...create('{ "name": "app-db" }'), body_truncated: true }
    for (const call of [cut, { ...upload("b1", "j", "c"), body_truncated: true }, real("kv.write"), create('{"name":'), create('{"name":"a","name":"b"}'), create('{"n":9007199254740993}'), real("worker.delete")]) {
      assert.deepStrictEqual(cloudflareRetryRequest(call), { headers: call.headers, body: undefined })
    }
  })

  it.effect("ignores the client's run headers in any case, on JSON, a form and a body it cannot read", () =>
    Effect.gen(function* () {
      const bodies = [create('{"name":"app-db"}'), upload("b1", "j", "c"), real("kv.write"), { ...create('{"name":"app-db"}'), body_truncated: true }]
      for (const call of bodies) {
        const run = (headers: Readonly<Record<string, string>>) => print({ ...call, headers: { ...call.headers, ...headers } })
        const first = yield* run({ "user-agent": "wrangler/4.1", "wrangler-session-id": "a" })
        assert.strictEqual(yield* run({ "User-Agent": "wrangler/4.2", "Wrangler-Session-Id": "b" }), first)
        assert.strictEqual(yield* run({}), first)
      }
    }),
  )

  it.effect("reads JSON whatever its key order and whitespace, and tells every key and value apart", () =>
    Effect.gen(function* () {
      const record = (body: string) => authorize({ method: "POST", url: `${Z}/dns_records`, body, headers: { "content-type": "application/json" } })
      const first = record('{"name":"app-db","data":{"a":1,"b":[1,2]}}')
      const print1 = yield* print({ ...first, body_sha256: sha(1) })
      assert.strictEqual(yield* print({ ...record('{ "data": { "b": [1, 2], "a": 1 },\n "name": "app-db" }'), body_sha256: sha(2) }), print1)
      for (const other of ['{"name":"app-dc","data":{"a":1,"b":[1,2]}}', '{"name":"app-db","data":{"a":1,"b":[2,1]}}', '{"name":"app-db","data":{"a":"1","b":[1,2]}}', '{"name":"app-db","tags":{"a":1,"b":[1,2]}}']) {
        assert.notStrictEqual(yield* print({ ...record(other), body_sha256: sha(2) }), print1, other)
      }
      // A cut body or one that is not strict JSON is never rewritten: its own digest stands.
      for (const kept of [{ ...first, body_truncated: true }, record('{"name":"a","name":"b"}')]) {
        assert.notStrictEqual(yield* print({ ...kept, body_sha256: sha(1) }), yield* print({ ...kept, body_sha256: sha(2) }))
      }
    }),
  )

  it.effect("keeps every other header, the credential, the method and the URL", () =>
    Effect.gen(function* () {
      const base = create('{"name":"app-db"}', { "if-match": '"1"', "cf-r2-jurisdiction": "eu", "x-custom": "1", "x-auth-email": "a@example.com", authorization: "Bearer a", "content-length": "17", "content-md5": "a", "if-none-match": "a" })
      const first = yield* print(base)
      for (const name of Object.keys(base.headers)) {
        const value = name === "content-type" ? "application/json; charset=utf-8" : `${base.headers[name]}2`
        assert.notStrictEqual(yield* print({ ...base, headers: { ...base.headers, [name]: value } }), first, name)
      }
      assert.notStrictEqual(yield* print({ ...base, url: `${base.url}?x=1` }), first)
      assert.notStrictEqual(yield* callFingerprint(base, "cloudflare-other", cloudflareRetryRequest(base), new Uint8Array(32)), first)
      assert.notStrictEqual(yield* print({ ...base, method: "PUT" }), first)
    }),
  )
})

describe("anyResource grant width and per-width caps", () => {
  const allowlisted = new Set<CloudflareActionName>(["d1.query", "d1.write", "kv.write", "r2.object_write"])
  const acctB = "11111111111111111111111111111111"

  const withWildcardAction = (action: CloudflareActionName, resource: string | undefined, overrides: Partial<CloudflareCallAction> = {}): CloudflareCallAction => ({
    action,
    operationId: overrides.operationId ?? `${action}-op`,
    account,
    zoneId: undefined,
    zone: undefined,
    resource,
    unknown: [],
    unresolved: [],
    lookups: [],
    ...overrides,
  })

  it("offers anyResource only on the four v1 data-plane actions and never preselects it", () => {
    const sampleResource = (action: CloudflareActionName): string => {
      if (action === "d1.query" || action === "d1.write") return "d1/db-1"
      if (action === "kv.write") return "kv/ns-1"
      if (action === "r2.object_write") return "bucket/default/assets"
      if (action === "ai.invoke") return "model/@cf/meta/llama-3.1-8b-instruct"
      return "worker/api"
    }
    for (const action of cloudflareActionNames) {
      const sample = withWildcardAction(action, sampleResource(action), action === "dns.record_write" || action === "dns.record_delete" ? { record: { type: "A" } } : {})
      const widths = cloudflareGrantWidthsFor(sample)
      if (allowlisted.has(action)) {
        assert.include(widths, "anyResource", `${action} should offer anyResource`)
      } else {
        assert.notInclude(widths, "anyResource", `${action} must never offer anyResource`)
      }
      assert.notStrictEqual(cloudflarePreselectedWidth(sample), "anyResource", `${action} must never preselect anyResource`)
    }
    for (const excluded of [
      "worker.deploy",
      "worker.settings_write",
      "worker.route_write",
      "dns.record_write",
      "r2.bucket_write",
      "queue.write",
      "pages.write",
      "data.read",
      "secret.read",
      "secret.write",
      "d1.delete",
      "kv.delete",
      "r2.object_delete",
      "r2.bucket_delete",
      "worker.delete",
      "pages.delete",
      "dns.record_delete",
    ] as const) {
      assert.notInclude(cloudflareGrantWidthsFor(withWildcardAction(excluded, sampleResource(excluded))), "anyResource")
    }
  })

  it("enforces tighter anyResource caps across scope creation, finish check, coverage, and policy overrides", () => {
    const d1Query = withWildcardAction("d1.query", "d1/db-1", { operationId: "d1-query-database" })
    const d1Write = withWildcardAction("d1.write", "d1/db-1", { operationId: "d1-update-database" })
    const kvWrite = withWildcardAction("kv.write", "kv/ns-1", { operationId: "workers-kv-namespace-write-key-value-pair-with-metadata" })
    const r2Write = withWildcardAction("r2.object_write", "bucket/default/assets", { operationId: "r2-put-object" })

    assert.deepStrictEqual(cloudflareGrantCapFor(cloudflareDefaultPolicy, "d1.query", "anyResource"), { minutes: 15, uses: 25 })
    assert.deepStrictEqual(cloudflareGrantCapFor(cloudflareDefaultPolicy, "d1.query", "exact"), { minutes: 60, uses: 100 })
    assert.deepStrictEqual(cloudflareGrantCapFor(cloudflareDefaultPolicy, "d1.query", "anyOperation"), { minutes: 60, uses: 100 })
    assert.deepStrictEqual(cloudflareGrantCapFor(cloudflareDefaultPolicy, "d1.write", "anyResource"), { minutes: 15, uses: 10 })
    assert.deepStrictEqual(cloudflareGrantCapFor(cloudflareDefaultPolicy, "kv.write", "anyResource"), { minutes: 15, uses: 25 })
    assert.deepStrictEqual(cloudflareGrantCapFor(cloudflareDefaultPolicy, "r2.object_write", "anyResource"), { minutes: 15, uses: 25 })

    // Narrow widths accept 60m/100u while anyResource rejects 16m or 26u.
    assert.isTrue(Result.isSuccess(cloudflareGrantScopeFor(cloudflareDefaultPolicy, { agentId: "laptop", action: d1Query, width: "exact", limit: { minutes: 60, uses: 100 } })))
    assert.isTrue(Result.isSuccess(cloudflareGrantScopeFor(cloudflareDefaultPolicy, { agentId: "laptop", action: d1Query, width: "anyOperation", limit: { minutes: 60, uses: 100 } })))
    assert.isTrue(Result.isSuccess(cloudflareGrantScopeFor(cloudflareDefaultPolicy, { agentId: "laptop", action: d1Query, width: "anyResource", limit: { minutes: 15, uses: 25 } })))
    assert.isTrue(Result.isFailure(cloudflareGrantScopeFor(cloudflareDefaultPolicy, { agentId: "laptop", action: d1Query, width: "anyResource", limit: { minutes: 16, uses: 25 } })))
    assert.isTrue(Result.isFailure(cloudflareGrantScopeFor(cloudflareDefaultPolicy, { agentId: "laptop", action: d1Query, width: "anyResource", limit: { minutes: 15, uses: 26 } })))
    assert.isTrue(Result.isFailure(cloudflareGrantScopeFor(cloudflareDefaultPolicy, { agentId: "laptop", action: d1Write, width: "anyResource", limit: { minutes: 15, uses: 11 } })))
    assert.isTrue(Result.isFailure(cloudflareGrantScopeFor(cloudflareDefaultPolicy, { agentId: "laptop", action: kvWrite, width: "anyResource", limit: { minutes: 16, uses: 25 } })))
    assert.isTrue(Result.isFailure(cloudflareGrantScopeFor(cloudflareDefaultPolicy, { agentId: "laptop", action: r2Write, width: "anyResource", limit: { minutes: 15, uses: 26 } })))

    // checkedCloudflareGrant refuses over-cap signed text.
    const overCapScope = {
      agentId: "laptop",
      action: "d1.query" as const,
      width: "anyResource" as const,
      targets: { account, resource: "d1/*" },
      limit: { minutes: 16, uses: 25 },
    }
    const overCapText = Result.getOrThrow(canonicalJson(overCapScope))
    assert.isTrue(Result.isFailure(checkedCloudflareGrant(cloudflareDefaultPolicy, { agentId: "laptop", action: d1Query }, overCapScope, overCapText)))

    // Tightening policy grantCaps lowers anyResource further and stops existing 15m/25u grants immediately.
    const validWide = Result.getOrThrow(cloudflareGrantScopeFor(cloudflareDefaultPolicy, { agentId: "laptop", action: d1Query, width: "anyResource", limit: { minutes: 15, uses: 25 } }))
    const grant: CloudflareGrant = { id: "grt_d1_wide", scope: validWide, createdAt: 0, used: 0 }
    const otherDb = withWildcardAction("d1.query", "d1/db-2", { operationId: "d1-query-database" })
    assert.isTrue(cloudflareGrantCovers(cloudflareDefaultPolicy, grant, { agentId: "laptop", action: otherDb, now: 1 }))

    const tightened: CloudflarePolicy = { ...cloudflareDefaultPolicy, grantCaps: [{ action: "d1.query", cap: { minutes: 10, uses: 5 } }] }
    assert.deepStrictEqual(cloudflareGrantCapFor(tightened, "d1.query", "anyResource"), { minutes: 10, uses: 5 })
    assert.isFalse(cloudflareGrantCovers(tightened, grant, { agentId: "laptop", action: otherDb, now: 1 }))

    // Raising policy grantCaps above 15m/25u raises exact/anyOperation while never raising anyResource.
    const raised: CloudflarePolicy = { ...cloudflareDefaultPolicy, grantCaps: [{ action: "d1.query", cap: { minutes: 120, uses: 200 } }] }
    assert.deepStrictEqual(cloudflareGrantCapFor(raised, "d1.query", "exact"), { minutes: 120, uses: 200 })
    assert.deepStrictEqual(cloudflareGrantCapFor(raised, "d1.query", "anyOperation"), { minutes: 120, uses: 200 })
    assert.deepStrictEqual(cloudflareGrantCapFor(raised, "d1.query", "anyResource"), { minutes: 15, uses: 25 })
    assert.isTrue(Result.isSuccess(cloudflareGrantScopeFor(raised, { agentId: "laptop", action: d1Query, width: "exact", limit: { minutes: 120, uses: 200 } })))
    assert.isTrue(Result.isSuccess(cloudflareGrantScopeFor(raised, { agentId: "laptop", action: d1Query, width: "anyOperation", limit: { minutes: 120, uses: 200 } })))
    assert.isTrue(Result.isFailure(cloudflareGrantScopeFor(raised, { agentId: "laptop", action: d1Query, width: "anyResource", limit: { minutes: 16, uses: 25 } })))
  })

  it("enforces account, kind, jurisdiction, create, restore, deny-first, and schema isolation boundaries", () => {
    const d1Query = withWildcardAction("d1.query", "d1/db-1", { operationId: "d1-query-database" })
    const d1QueryOther = withWildcardAction("d1.query", "d1/db-2", { operationId: "d1-query-database" })
    const d1QueryAcctB = withWildcardAction("d1.query", "d1/db-2", { account: acctB, operationId: "d1-query-database" })
    const d1Write = withWildcardAction("d1.write", "d1/db-1", { operationId: "d1-update-database" })
    const d1Create = withWildcardAction("d1.write", "", { operationId: "d1-create-database" })
    const d1Restore = withWildcardAction("d1.write", "d1/db-1", { operationId: "d1-time-travel-restore" })
    const d1Delete = withWildcardAction("d1.delete", "d1/db-1", { operationId: "d1-delete-database" })
    const kvWrite = withWildcardAction("kv.write", "kv/ns-1", { operationId: "workers-kv-namespace-write-key-value-pair-with-metadata" })
    const kvOther = withWildcardAction("kv.write", "kv/ns-2", { operationId: "workers-kv-namespace-write-key-value-pair-with-metadata" })
    const kvCreate = withWildcardAction("kv.write", "", { operationId: "workers-kv-namespace-create-a-namespace" })
    const kvDelete = withWildcardAction("kv.delete", "kv/ns-1", { operationId: "workers-kv-namespace-delete-key-value-pair" })
    const r2Default = withWildcardAction("r2.object_write", "bucket/default/one", { operationId: "r2-put-object" })
    const r2DefaultOther = withWildcardAction("r2.object_write", "bucket/default/two", { operationId: "r2-put-object" })
    const r2Eu = withWildcardAction("r2.object_write", "bucket/eu/two", { operationId: "r2-put-object" })
    const r2ObjDelete = withWildcardAction("r2.object_delete", "bucket/default/one", { operationId: "r2-delete-object" })
    const r2BucketWrite = withWildcardAction("r2.bucket_write", "bucket/default/one", { operationId: "r2-patch-bucket" })

    const wideOf = (action: CloudflareCallAction, uses = 10): CloudflareGrant => ({
      id: `grt_${action.action}`,
      scope: Result.getOrThrow(cloudflareGrantScopeFor(cloudflareDefaultPolicy, { agentId: "laptop", action, width: "anyResource", limit: { minutes: 15, uses } })),
      createdAt: 0,
      used: 0,
    })

    // D1 isolation
    const d1Grant = wideOf(d1Query)
    assert.isTrue(cloudflareGrantCovers(cloudflareDefaultPolicy, d1Grant, { agentId: "laptop", action: d1QueryOther, now: 1 }))
    assert.isFalse(cloudflareGrantCovers(cloudflareDefaultPolicy, d1Grant, { agentId: "laptop", action: d1QueryAcctB, now: 1 }))
    assert.isFalse(cloudflareGrantCovers(cloudflareDefaultPolicy, d1Grant, { agentId: "laptop", action: d1Delete, now: 1 }))
    assert.isFalse(cloudflareGrantCovers(cloudflareDefaultPolicy, d1Grant, { agentId: "laptop", action: kvWrite, now: 1 }))

    // d1.write excludes create and time_travel/restore; a create offers only the delete of what it makes beside itself
    assert.deepStrictEqual(cloudflareGrantWidthsFor(d1Create), ["exact", "teardown"])
    assert.deepStrictEqual(cloudflareGrantWidthsFor(d1Restore), ["exact", "anyOperation"])
    const d1WriteGrant = wideOf(d1Write)
    assert.isFalse(cloudflareGrantCovers(cloudflareDefaultPolicy, d1WriteGrant, { agentId: "laptop", action: d1Create, now: 1 }))
    assert.isFalse(cloudflareGrantCovers(cloudflareDefaultPolicy, d1WriteGrant, { agentId: "laptop", action: d1Restore, now: 1 }))
    const exactRestoreScope = Result.getOrThrow(cloudflareGrantScopeFor(cloudflareDefaultPolicy, { agentId: "laptop", action: d1Restore, width: "exact", limit: { minutes: 15, uses: 1 } }))
    assert.isFalse(cloudflareGrantContains(d1WriteGrant.scope, exactRestoreScope))

    // KV isolation
    assert.deepStrictEqual(cloudflareGrantWidthsFor(kvCreate), ["exact"])
    const kvGrant = wideOf(kvWrite)
    assert.isTrue(cloudflareGrantCovers(cloudflareDefaultPolicy, kvGrant, { agentId: "laptop", action: kvOther, now: 1 }))
    assert.isFalse(cloudflareGrantCovers(cloudflareDefaultPolicy, kvGrant, { agentId: "laptop", action: kvCreate, now: 1 }))
    assert.isFalse(cloudflareGrantCovers(cloudflareDefaultPolicy, kvGrant, { agentId: "laptop", action: kvDelete, now: 1 }))
    assert.isFalse(cloudflareGrantCovers(cloudflareDefaultPolicy, kvGrant, { agentId: "laptop", action: d1Query, now: 1 }))

    // R2 jurisdiction isolation
    const r2Grant = wideOf(r2Default)
    assert.strictEqual(r2Grant.scope.targets.resource, "bucket/default/*")
    assert.isTrue(cloudflareGrantCovers(cloudflareDefaultPolicy, r2Grant, { agentId: "laptop", action: r2DefaultOther, now: 1 }))
    assert.isFalse(cloudflareGrantCovers(cloudflareDefaultPolicy, r2Grant, { agentId: "laptop", action: r2Eu, now: 1 }))
    assert.isFalse(cloudflareGrantCovers(cloudflareDefaultPolicy, r2Grant, { agentId: "laptop", action: r2ObjDelete, now: 1 }))
    assert.isFalse(cloudflareGrantCovers(cloudflareDefaultPolicy, r2Grant, { agentId: "laptop", action: r2BucketWrite, now: 1 }))

    // Resource-specific deny rule always beats an active d1/* anyResource grant.
    const denyPolicy: CloudflarePolicy = {
      rules: [...cloudflareDefaultPolicy.rules, { action: "d1.query", account, resource: "d1/prod-uuid", mode: "deny" }],
      grantCaps: [],
    }
    const prodQuery = withWildcardAction("d1.query", "d1/prod-uuid", { operationId: "d1-query-database" })
    const denyDecision = evaluateCloudflare(denyPolicy, { agentId: "laptop", actions: [prodQuery] })
    assert.strictEqual(denyDecision.mode, "deny")
    assert.isUndefined(coveringCloudflareGrants(denyPolicy, denyDecision, [d1Grant], { agentId: "laptop", now: 1 }))

    // Unknown account or resource never offers anyResource.
    assert.deepStrictEqual(cloudflareGrantWidthsFor(withWildcardAction("d1.query", "d1/db-1", { unknown: ["account"] })), [])
    assert.deepStrictEqual(cloudflareGrantWidthsFor(withWildcardAction("d1.query", undefined, { unknown: ["resource"] })), [])
    assert.deepStrictEqual(cloudflareGrantWidthsFor(withWildcardAction("d1.query", "d1/db-1", { account: undefined })), ["exact", "anyOperation"])

    // Schema invariants: reject malformed anyResource and wildcard exact/anyOperation.
    const decodeScope = Schema.decodeUnknownResult(CloudflareGrantScope)
    assert.isTrue(Result.isFailure(decodeScope({ agentId: "laptop", action: "d1.query", width: "anyResource", operationId: "d1-query-database", targets: { account, resource: "d1/*" }, limit: { minutes: 15, uses: 5 } })))
    assert.isTrue(Result.isFailure(decodeScope({ agentId: "laptop", action: "d1.query", width: "anyResource", targets: { account, resource: "d1/db-1" }, limit: { minutes: 15, uses: 5 } })))
    assert.isTrue(Result.isFailure(decodeScope({ agentId: "laptop", action: "d1.query", width: "anyResource", targets: { account, resource: "kv/*" }, limit: { minutes: 15, uses: 5 } })))
    assert.isTrue(Result.isFailure(decodeScope({ agentId: "laptop", action: "d1.query", width: "anyResource", targets: { resource: "d1/*" }, limit: { minutes: 15, uses: 5 } })))
    assert.isTrue(Result.isFailure(decodeScope({ agentId: "laptop", action: "d1.query", width: "anyResource", targets: { account, resource: "d1/*", zone: "example.com" }, limit: { minutes: 15, uses: 5 } })))
    assert.isTrue(Result.isFailure(decodeScope({ agentId: "laptop", action: "d1.query", width: "exact", operationId: "d1-query-database", targets: { account, resource: "d1/*" }, limit: { minutes: 15, uses: 5 } })))
    assert.isTrue(Result.isFailure(decodeScope({ agentId: "laptop", action: "d1.query", width: "anyOperation", targets: { account, resource: "d1/*" }, limit: { minutes: 15, uses: 5 } })))
  })
})
