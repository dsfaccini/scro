/**
 * The Fly gate module past the classifier (`docs/design/fly.md` §6): the
 * lookups and how each fails closed, the policy's doubt, the grant widths,
 * the "from now on" drafts, the preselected width and the retry request.
 */
import { assert, describe, it } from "@effect/vitest"
import { Effect, Result } from "effect"
import type { AuthorizeRequest } from "../authorize-request"
import { utf8 } from "../digest"
import { quoteSuppliedText } from "../intent-schema"
import { type FlyGrant, flyGrantContains, flyGrantCovers, flyGrantIssue, flyGrantScopeOf, type FlyGrantWidth, flyGrantWidthsFor } from "./grant"
import { buildFlyIntent, flyRetryRequest, gatherFlyIntent } from "./intent"
import { classifyFlyWithLookups, type FlyCallAction, FlyLookupFailed, type FlyLookupAnswer, FlyResolver, makeFlyAppCache } from "./lookup"
import { evaluateFly, flyDefaultPolicy, type FlyPolicy, type FlyRule } from "./policy"
import { flyApprovalContext, flyGrantOffer, flyNoGrantReason, flyOperationWords, flyPreselectedWidth, flyPresenter } from "./present"
import { flyTargetNames } from "./reach-words"
import { flyRecheckDifference, flySignedAction } from "./recheck"
import { app, call, F, gql, M, machine, R, realRequests, type Sent } from "./requests.fixture"
import { flyStopAskingDrafts } from "./stop-asking"
import { namedTarget } from "../sentence"

const credential = "fly"
const stamp = "f1".repeat(16)
const org = "personal"
const volume = "vol_4y5k2k9z7m3n6p8r"

const authorize = (sent: Sent, candidates: readonly [string, ...Array<string>] = [credential]): AuthorizeRequest => ({
  ...call(sent),
  request_id: "req_fly_0001",
  gate: "fly",
  agent_id: "laptop",
  agent_addr: "192.0.2.10",
  credential_ids: candidates,
  credential_stamps: Object.fromEntries(candidates.map((c) => [c, stamp])),
  body_sha256: sent.streamed === true ? "" : "0".repeat(64),
  signing: null,
})

const json = (value: object, status = 200, signedWith = stamp): FlyLookupAnswer => ({ status, stamp: signedWith, body: utf8(JSON.stringify(value)) })

const appAnswer = (name: string, slug = org) => json({ id: name, name, organization: { slug } })

/** A fake Machines API: each answer by URL, every other lookup fails; `seen` lists the URLs read. */
const fakeFly = (answers: Readonly<Record<string, FlyLookupAnswer>> = { [`${M}/apps/${app}`]: appAnswer(app) }, now = () => 0) => {
  const seen: Array<string> = []
  const resolver = FlyResolver.of({
    apps: makeFlyAppCache(),
    now,
    fetch: (_credentialId, url) =>
      Effect.suspend(() => {
        seen.push(url)
        const a = answers[url]
        return a === undefined ? Effect.fail(new FlyLookupFailed({ detail: `${url}: the fake Fly.io has no answer` })) : Effect.succeed(a)
      }),
  })
  return { resolver, seen }
}

const resolve = (sent: Sent, fake = fakeFly(), candidates?: readonly [string, ...Array<string>]) =>
  Effect.provideService(Effect.result(classifyFlyWithLookups(authorize(sent, candidates))), FlyResolver, fake.resolver)

const actionsOf = (sent: Sent, fake = fakeFly()) =>
  Effect.gen(function* () {
    const out = yield* resolve(sent, fake)
    if (Result.isFailure(out)) return assert.fail(`${out.failure.code}: ${out.failure.message}`)
    return out.success.actions
  })

const one = (actions: ReadonlyArray<FlyCallAction>): FlyCallAction => {
  const [a] = actions
  assert.strictEqual(actions.length, 1)
  if (a === undefined) throw new Error("no action")
  return a
}

const onMachine = (id: string): Sent => ({ method: "POST", url: `${M}/apps/${app}/machines/${id}`, body: { config: { image: `registry.fly.io/${app}:deployment-01` } } })
const stopMachine = (id: string): Sent => ({ method: "POST", url: `${M}/apps/${app}/machines/${id}/stop`, body: {} })
const deleteVolume: Sent = { method: "DELETE", url: `${M}/apps/${app}/volumes/${volume}` }

const appDeletes: ReadonlyArray<Sent> = [realRequests["app.delete"], gql("mutation($a: ID!) { deleteApp(appId: $a) { organization { id } } }", { a: app })]

const withVolumes = (volumes: FlyLookupAnswer) => fakeFly({ [`${M}/apps/${app}`]: appAnswer(app), [`${M}/apps/${app}/volumes`]: volumes })

const modeOf = (policy: FlyPolicy, action: FlyCallAction) => evaluateFly(policy, { agentId: "laptop", actions: [action] }).mode

const withRules = (...rules: ReadonlyArray<FlyRule>): FlyPolicy => ({ rules: [...rules, ...flyDefaultPolicy.rules], grantCaps: [] })

describe("the lookups", () => {
  it.effect("fill an asked action's org from its app, and read each app once in five minutes", () =>
    Effect.gen(function* () {
      let now = 0
      const fake = fakeFly(undefined, () => now)
      const action = one(yield* actionsOf(onMachine(machine), fake))
      assert.deepInclude(action, { action: "machine.write", org, app, resource: `machine/${machine}` })
      assert.isUndefined(action.lookupFailed)
      yield* actionsOf(stopMachine(machine), fake)
      assert.deepStrictEqual(fake.seen, [`${M}/apps/${app}`])
      now = 5 * 60 * 1000
      yield* actionsOf(onMachine(machine), fake)
      assert.strictEqual(fake.seen.length, 2)
    }),
  )

  it.effect("leave the org unknown and the reason on the action when the app lookup fails, is refused or names no org", () =>
    Effect.gen(function* () {
      for (const answers of [{}, { [`${M}/apps/${app}`]: json({ error: "not found" }, 404) }, { [`${M}/apps/${app}`]: json({ name: app }) }]) {
        const action = one(yield* actionsOf(onMachine(machine), fakeFly(answers)))
        assert.isUndefined(action.org)
        assert.include(action.unknown, "org")
        assert.include(action.lookupFailed ?? "", "scro could not read the app's org")
        assert.deepStrictEqual(flyGrantWidthsFor(action), [])
      }
    }),
  )

  it.effect("fail an answer signed with another credential stamp", () =>
    Effect.gen(function* () {
      const action = one(yield* actionsOf(onMachine(machine), fakeFly({ [`${M}/apps/${app}`]: json({ organization: { slug: org } }, 200, "e2".repeat(16)) })))
      assert.include(action.lookupFailed ?? "", "another credential stamp")
    }),
  )

  it.effect("refuse a call that needs a lookup and offers several candidates", () =>
    Effect.gen(function* () {
      const out = yield* resolve(onMachine(machine), fakeFly(), [credential, "fly-2"])
      assert.isTrue(Result.isFailure(out) && out.failure.code === "several-credentials")
    }),
  )

  it.effect("send no lookup for an allow row", () =>
    Effect.gen(function* () {
      const fake = fakeFly()
      assert.strictEqual(one(yield* actionsOf(realRequests.read, fake)).action, "read")
      assert.deepStrictEqual(fake.seen, [])
    }),
  )

  it.effect("make a volume delete store.destroy when its snapshots are off or cannot be read", () =>
    Effect.gen(function* () {
      const volumeUrl = `${M}/apps/${app}/volumes/${volume}`
      const on = yield* actionsOf(deleteVolume, fakeFly({ [`${M}/apps/${app}`]: appAnswer(app), [volumeUrl]: json({ id: volume, auto_backup_enabled: true }) }))
      assert.strictEqual(one(on).action, "volume.delete")
      const off = yield* resolve(deleteVolume, fakeFly({ [`${M}/apps/${app}`]: appAnswer(app), [volumeUrl]: json({ id: volume, auto_backup_enabled: false }) }))
      if (Result.isFailure(off)) return assert.fail(off.failure.message)
      assert.strictEqual(one(off.success.actions).action, "store.destroy")
      assert.deepInclude(off.success.findings, { kind: "no-snapshots" })
      const unread = one(yield* actionsOf(deleteVolume))
      assert.strictEqual(unread.action, "store.destroy")
      assert.include(unread.lookupFailed ?? "", "snapshots")
      assert.strictEqual(modeOf(flyDefaultPolicy, unread), "deny")
    }),
  )

  it.effect("ask for an app delete when the app holds no volume, read afresh each time, with an exact grant only", () =>
    Effect.gen(function* () {
      for (const sent of appDeletes) {
        for (const none of [[], [{ id: volume, state: "destroyed" }]]) {
          const fake = withVolumes(json(none))
          const action = one(yield* actionsOf(sent, fake))
          assert.deepInclude(action, { action: "app.delete", org, app, unresolved: [], unknown: [] })
          assert.isUndefined(action.lookupFailed)
          assert.strictEqual(modeOf(flyDefaultPolicy, action), "ask")
          assert.deepStrictEqual(flyGrantWidthsFor(action), ["exact"])
          yield* actionsOf(sent, fake)
          assert.strictEqual(fake.seen.filter((url) => url.endsWith("/volumes")).length, 2)
        }
      }
    }),
  )

  it.effect("make an app delete store.destroy when the app holds a volume, one still in pending_destroy included", () =>
    Effect.gen(function* () {
      const allowDeletes = withRules({ action: "app.delete", mode: "allow" })
      for (const sent of appDeletes) {
        for (const state of ["created", "pending_destroy", "a_state_scro_does_not_know"]) {
          const action = one(yield* actionsOf(sent, withVolumes(json([{ id: "vol_gone", state: "destroyed" }, { id: volume, state }]))))
          assert.strictEqual(action.action, "store.destroy", state)
          assert.isUndefined(action.lookupFailed)
          assert.isTrue(action.holdsVolume)
          assert.strictEqual(modeOf(allowDeletes, action), "deny")
        }
      }
    }),
  )

  it.effect("make an app delete store.destroy when a lookup fails or its answer cannot be read", () =>
    Effect.gen(function* () {
      const volumesUrl = `${M}/apps/${app}/volumes`
      const allowDeletes = withRules({ action: "app.delete", mode: "allow" })
      const fakes = [
        () => fakeFly({}),
        () => fakeFly(),
        () => fakeFly({ [volumesUrl]: json([]) }),
        () => withVolumes(json([], 500)),
        () => withVolumes(json({ volumes: [] })),
        () => withVolumes(json([{ id: volume }])),
        () => withVolumes(json([null])),
        () => withVolumes(json([], 200, "e2".repeat(16))),
      ]
      for (const sent of appDeletes) {
        for (const [i, fake] of fakes.entries()) {
          const action = one(yield* actionsOf(sent, fake()))
          assert.strictEqual(action.action, "store.destroy", String(i))
          assert.isDefined(action.lookupFailed, String(i))
          assert.strictEqual(modeOf(allowDeletes, action), "deny", String(i))
        }
      }
    }),
  )

  it.effect("fail the re-check of an approved app delete once the app holds a volume", () =>
    Effect.gen(function* () {
      const [sent] = appDeletes
      if (sent === undefined) return assert.fail("no app delete")
      const signed = (yield* actionsOf(sent, withVolumes(json([])))).map(flySignedAction)
      assert.isUndefined(flyRecheckDifference(signed, yield* actionsOf(sent, withVolumes(json([])))))
      assert.isDefined(flyRecheckDifference(signed, yield* actionsOf(sent, withVolumes(json([{ id: volume, state: "created" }])))))
    }),
  )
})

describe("the policy", () => {
  it.effect("decides each action's default: reads allow, writes ask, remote builds deny, WireGuard is locked", () =>
    Effect.gen(function* () {
      const expected: ReadonlyArray<readonly [Sent, string]> = [
        [realRequests.read, "allow"],
        [realRequests["machine.write"], "ask"],
        [realRequests["machine.exec"], "ask"],
        [realRequests["build.remote"], "deny"],
        [realRequests["wireguard.connect"], "deny"],
        [realRequests["credential.mint"], "deny"],
      ]
      for (const [sent, mode] of expected) {
        const actions = yield* actionsOf(sent)
        assert.strictEqual(evaluateFly(flyDefaultPolicy, { agentId: "laptop", actions }).mode, mode, sent.url)
      }
    }),
  )

  it.effect("matches an org it could not read only with * in an allow rule, and always in a deny rule", () =>
    Effect.gen(function* () {
      const known = one(yield* actionsOf(onMachine(machine)))
      const unknown = one(yield* actionsOf(onMachine(machine), fakeFly({})))
      const allowPersonal = withRules({ action: "machine.write", org, mode: "allow" })
      assert.strictEqual(modeOf(allowPersonal, known), "allow")
      assert.strictEqual(modeOf(allowPersonal, unknown), "ask")
      assert.strictEqual(modeOf(withRules({ action: "machine.write", org: "*", mode: "allow" }), unknown), "allow")
      assert.strictEqual(modeOf(withRules({ action: "machine.write", org: "other", mode: "deny" }), unknown), "deny")
      assert.strictEqual(modeOf(withRules({ action: "machine.write", app: "other-*", mode: "allow" }), known), "ask")
    }),
  )
})

const grantOf = (action: FlyCallAction, width: FlyGrantWidth): FlyGrant => {
  const scope = flyGrantScopeOf({ agentId: "laptop", action, width, limit: { minutes: 15, uses: 50 } })
  if (scope === undefined) throw new Error(`no ${width} grant`)
  return { id: "grt_1", scope, createdAt: 0, used: 0 }
}

describe("the grants", () => {
  it.effect("cover by width: wholeApp any Machine of the app, anyOperation any request on the Machine, exact the operation", () =>
    Effect.gen(function* () {
      const update = one(yield* actionsOf(onMachine(machine)))
      const otherMachine = one(yield* actionsOf(onMachine("148e")))
      const stop = one(yield* actionsOf(stopMachine(machine)))
      const otherApp = one(
        yield* actionsOf({ method: "POST", url: `${M}/apps/shop/machines/${machine}`, body: {} }, fakeFly({ [`${M}/apps/shop`]: appAnswer("shop") })),
      )
      assert.deepStrictEqual(flyGrantWidthsFor(update), ["exact", "anyOperation", "wholeApp"])
      const covers = (grant: FlyGrant, action: FlyCallAction) => flyGrantCovers(flyDefaultPolicy, grant, { agentId: "laptop", action, now: 1 })
      const whole = grantOf(update, "wholeApp")
      assert.deepStrictEqual(whole.scope.targets, { org, app })
      assert.deepStrictEqual([update, otherMachine, stop, otherApp].map((a) => covers(whole, a)), [true, true, true, false])
      const anyOp = grantOf(update, "anyOperation")
      assert.deepStrictEqual([update, otherMachine, stop].map((a) => covers(anyOp, a)), [true, false, true])
      const exact = grantOf(update, "exact")
      assert.deepStrictEqual([update, stop].map((a) => covers(exact, a)), [true, false])
      assert.isFalse(flyGrantCovers(flyDefaultPolicy, whole, { agentId: "other", action: update, now: 1 }))
      assert.isTrue(flyGrantContains(whole.scope, exact.scope))
      assert.isFalse(flyGrantContains(exact.scope, whole.scope))
    }),
  )

  it.effect("preselect wholeApp only for deploy-sequence machine.write operations and anyOperation for exec", () =>
    Effect.gen(function* () {
      assert.strictEqual(flyPreselectedWidth(one(yield* actionsOf(onMachine(machine)))), "wholeApp")
      assert.strictEqual(flyPreselectedWidth(one(yield* actionsOf({ method: "POST", url: `${M}/apps/${app}/machines`, body: { config: { image: "img:1" } } }))), "wholeApp")
      assert.strictEqual(flyPreselectedWidth(one(yield* actionsOf({ method: "POST", url: `${F}/api/v1/builds`, body: { app_name: app } }))), "wholeApp")
      assert.strictEqual(flyPreselectedWidth(one(yield* actionsOf({ method: "POST", url: `${F}/api/v1/releases`, body: { app_name: app, image: "img:1" } }))), "wholeApp")
      assert.strictEqual(flyPreselectedWidth(one(yield* actionsOf({ method: "PUT", url: `${R}/v2/${app}/manifests/deployment-01`, body: {} }))), "wholeApp")
      assert.strictEqual(flyPreselectedWidth(one(yield* actionsOf(realRequests["machine.exec"]))), "anyOperation")
      assert.isUndefined(flyPreselectedWidth(one(yield* actionsOf(realRequests["machine.write"], fakeFly({})))))
      for (const nonDeploy of [
        { method: "DELETE", url: `${M}/apps/${app}/machines/${machine}` },
        stopMachine(machine),
        { method: "POST", url: `${M}/apps/${app}/machines/${machine}/cordon`, body: {} },
        { method: "POST", url: `${M}/apps/${app}/machines/${machine}/signal`, body: { signal: 15 } },
        { method: "DELETE", url: `${R}/v2/${app}/manifests/deployment-01` },
        { method: "DELETE", url: `${R}/v2/${app}/blobs/sha256:abc` },
        gql(`mutation { saveDeploymentSource(input: { appId: "${app}", provider: "github", repositoryId: "repo-1" }) { app { id } } }`),
      ] satisfies ReadonlyArray<Sent>) {
        assert.isUndefined(flyPreselectedWidth(one(yield* actionsOf(nonDeploy))), nonDeploy.url)
      }
      const manifestDelete = one(yield* actionsOf({ method: "DELETE", url: `${R}/v2/${app}/manifests/deployment-01` }))
      assert.strictEqual(manifestDelete.operationId, "scro:registry-manifest-delete")
    }),
  )

  it.effect("resolves org_slug personal via /v1/tokens/current when unambiguous, and explains the alias when unresolved", () =>
    Effect.gen(function* () {
      const tokenUrl = `${M}/tokens/current`
      const resolvedFake = fakeFly({ [tokenUrl]: json({ tokens: [{ org_slug: "acme-personal", token_id: "t1" }] }) })
      const resolved = one(yield* actionsOf(realRequests["app.write"], resolvedFake))
      assert.strictEqual(resolved.org, "acme-personal")
      assert.isUndefined(resolved.orgAlias)
      assert.deepStrictEqual(resolved.unknown, [])
      assert.isUndefined(resolved.lookupFailed)
      // Apps_create drops vacuous wholeApp width even when org and app are known.
      assert.deepStrictEqual(flyGrantWidthsFor(resolved), ["exact"])
      const resolvedCall = authorize(realRequests["app.write"])
      const resolvedDecision = evaluateFly(flyDefaultPolicy, { agentId: "laptop", actions: [resolved] })
      const resolvedIntent = buildFlyIntent({
        call: resolvedCall,
        url: resolvedCall.url,
        decision: resolvedDecision,
        gathered: yield* gatherFlyIntent(resolvedCall, resolvedDecision),
        credential: { id: credential },
        bodyHmac: "0".repeat(64),
      })
      assert.deepStrictEqual(
        flyGrantOffer(flyDefaultPolicy, resolvedIntent)?.choices.map((c) => c.width),
        ["exact"],
      )
      assert.deepStrictEqual(
        flyStopAskingDrafts(flyDefaultPolicy, resolvedIntent).map((d) => [d.reach, d.rule.org]),
        [
          ["app", "acme-personal"],
          ["org", "acme-personal"],
        ],
      )

      // Unresolved personal alias (missing lookup, multi-org token, mixed/malformed entries, or literal "personal" answer) stays askable with a clear noGrantReason.
      for (const answers of [
        {},
        { [tokenUrl]: json({ tokens: [] }) },
        { [tokenUrl]: json({ tokens: [{ org_slug: "org-a" }, { org_slug: "org-b" }] }) },
        { [tokenUrl]: json({ tokens: [{ org_slug: "personal" }] }) },
        { [tokenUrl]: json({ tokens: [{ org_slug: "acme" }, { user: "u1" }] }) },
        { [tokenUrl]: json({ tokens: [{ org_slug: "acme" }, { org_slug: "personal" }] }) },
        { [tokenUrl]: json({ tokens: [{ org_slug: "acme" }, { org_slug: "" }] }) },
        { [tokenUrl]: json({ tokens: [{ org_slug: "acme" }, { org_slug: "bad/slug" }] }) },
        { [tokenUrl]: json({ tokens: [{ org_slug: "acme" }, null] }) },
      ]) {
        const unresolved = one(yield* actionsOf(realRequests["app.write"], fakeFly(answers)))
        assert.isUndefined(unresolved.org)
        assert.strictEqual(unresolved.orgAlias, "personal")
        assert.deepStrictEqual(unresolved.unknown, ["org"])
        assert.isUndefined(unresolved.lookupFailed)
        assert.include(flyGrantIssue(unresolved) ?? "", '"personal" org alias')
        assert.notInclude(flyGrantIssue(unresolved) ?? "", "names a target scro cannot read")
        const unresolvedCall = authorize(realRequests["app.write"])
        const unresolvedDecision = evaluateFly(flyDefaultPolicy, { agentId: "laptop", actions: [unresolved] })
        const unresolvedIntent = buildFlyIntent({
          call: unresolvedCall,
          url: unresolvedCall.url,
          decision: unresolvedDecision,
          gathered: yield* gatherFlyIntent(unresolvedCall, unresolvedDecision),
          credential: { id: credential },
          bodyHmac: "0".repeat(64),
        })
        assert.isNull(flyGrantOffer(flyDefaultPolicy, unresolvedIntent))
        assert.deepStrictEqual(flyStopAskingDrafts(flyDefaultPolicy, unresolvedIntent), [])
        assert.include(flyNoGrantReason(flyDefaultPolicy, unresolvedIntent) ?? "", '"personal" org alias')
      }

      // A cached personal-org lookup must never satisfy lookUpApp for an app named "personal-org:" or "personal-org".
      const sharedFake = fakeFly({ [tokenUrl]: json({ tokens: [{ org_slug: "acme-personal" }] }) })
      assert.strictEqual(one(yield* actionsOf(realRequests["app.write"], sharedFake)).org, "acme-personal")
      const colonApp = one(yield* actionsOf({ method: "POST", url: `${M}/apps/personal-org:/machines/${machine}`, body: {} }, sharedFake))
      assert.isUndefined(colonApp.org)
      assert.include(colonApp.lookupFailed ?? "", "a name scro cannot send as it is")
      const plainApp = one(yield* actionsOf({ method: "POST", url: `${M}/apps/personal-org/machines/${machine}`, body: {} }, sharedFake))
      assert.isUndefined(plainApp.org)
      assert.include(plainApp.lookupFailed ?? "", "scro could not read the app's org")
    }),
  )

  it.effect("drops vacuous wholeApp width on graphql:createApp and omits (none) from Managed Postgres Vault widthLabel", () =>
    Effect.gen(function* () {
      const createGql = gql(`mutation { createApp(input: { organizationId: "org-1", name: "${app}" }) { app { id } } }`)
      const createAction: FlyCallAction = {
        ...one(yield* actionsOf(createGql)),
        org: "acme",
        unknown: [],
      }
      assert.deepStrictEqual(flyGrantWidthsFor(createAction), ["exact"])

      const pgSent: Sent = { method: "POST", url: `${M}/postgres/pg_1/databases/app/query`, body: { sql: "SELECT 1" } }
      const pgAction = one(yield* actionsOf(pgSent, fakeFly({})))
      const pgCall = authorize(pgSent)
      const pgDecision = evaluateFly(flyDefaultPolicy, { agentId: "laptop", actions: [pgAction] })
      const pgIntent = buildFlyIntent({
        call: pgCall,
        url: pgCall.url,
        decision: pgDecision,
        gathered: { facts: [], agentText: [], unreviewable: [] },
        credential: { id: credential },
        bodyHmac: "0".repeat(64),
      })
      const offer = flyGrantOffer(flyDefaultPolicy, pgIntent)
      const anyOp = offer?.choices.find((c) => c.width === "anyOperation")
      assert.isDefined(anyOp)
      assert.strictEqual(anyOp?.label, "Run any SQL (reads and writes) on the Postgres cluster pg_1")
      assert.notInclude(anyOp?.label ?? "", "(none)")
      assert.notInclude(anyOp?.label ?? "", "(unknown)")
    }),
  )

  it("humanizes scro:release-* and graphql:createAddOn operation words and names certificate, release, and image targets", () => {
    assert.strictEqual(flyOperationWords("scro:release-create"), "Create release")
    assert.strictEqual(flyOperationWords("scro:release-update"), "Update release")
    assert.strictEqual(flyOperationWords("scro:build-create"), "Create build")
    assert.strictEqual(flyOperationWords("scro:registry-manifest-delete"), "Delete image manifest")
    assert.strictEqual(flyOperationWords("graphql:createAddOn"), "Create add-on")
    assert.strictEqual(flyOperationWords("graphql:updateAddOn"), "Update add-on")
    assert.strictEqual(namedTarget(flyTargetNames, "certificate/app.example.com"), "the certificate app.example.com")
    assert.strictEqual(namedTarget(flyTargetNames, "release/rel_1"), "the release rel_1")
    assert.strictEqual(namedTarget(flyTargetNames, "image/deployment-01"), "the image deployment-01")
  })
})

describe("the approval", () => {
  it.effect("keeps omitted inputs with their Fly GraphQL mutation, even for repeated fields", () =>
    Effect.gen(function* () {
      const sent = gql(`mutation {
        first: setSecrets(input: { appId: "${app}", secrets: [{ key: "FIRST", value: "fixture-a" }] }) { release { id } }
        second: setSecrets(input: { appId: "${app}", secrets: [{ key: "SECOND", value: "fixture-b" }], replaceAll: true }) { release { id } }
      }`)
      const call = authorize(sent)
      const actions = yield* actionsOf(sent)
      const decision = evaluateFly(flyDefaultPolicy, { agentId: call.agent_id, actions })
      const gathered = yield* gatherFlyIntent(call, decision)
      const unshown = gathered.facts.find((fact) => fact.key === "request:unshown")?.value ?? ""
      assert.include(unshown, "1. setSecrets.input.secrets")
      assert.include(unshown, "2. setSecrets.input.secrets")
      assert.include(unshown, "2. setSecrets.input.replaceAll")
      assert.notInclude(unshown, "input.appId")
      assert.notInclude(JSON.stringify(gathered), "fixture-")
    }),
  )

  it.effect("names the grouped fields whose quoted findings clip and leaves fully shown fields out of the warning", () =>
    Effect.gen(function* () {
      const exactKey = '"'.repeat(2047)
      const clippedKey = `${exactKey}x`
      const shortImage = "registry.example.test/fixture:v1"
      const clippedImage = `${shortImage}${"\u202e".repeat(512)}`
      const release = (image: string) => ({ appId: app, image, definition: {}, platformVersion: "machines", strategy: "ROLLING" })
      const sent = gql(`mutation($shown: UnsetSecretsInput!, $clipped: UnsetSecretsInput!, $long: CreateReleaseInput!, $short: CreateReleaseInput!) {
        first: unsetSecrets(input: $shown) { release { id } }
        second: unsetSecrets(input: $clipped) { release { id } }
        third: createRelease(input: $long) { release { id } }
        fourth: createRelease(input: $short) { release { id } }
      }`, { shown: { appId: app, keys: [exactKey] }, clipped: { appId: app, keys: [clippedKey] }, long: release(clippedImage), short: release(shortImage) })
      const call = authorize(sent)
      const actions = yield* actionsOf(sent)
      const decision = evaluateFly(flyDefaultPolicy, { agentId: call.agent_id, actions })
      const gathered = yield* gatherFlyIntent(call, decision)
      const intent = buildFlyIntent({ call, url: call.url, decision, gathered, credential: { id: credential }, bodyHmac: "1".repeat(64) })
      const [shown, keys, image, short] = intent.facts.filter((fact) => fact.key.startsWith("finding:"))
      assert.strictEqual(shown?.value.length, 4096)
      assert.strictEqual(shown?.value, quoteSuppliedText(exactKey))
      assert.match(keys?.value ?? "", /…$/u)
      assert.match(image?.value ?? "", /⟨U\+202E⟩.*…$/u)
      assert.strictEqual(short?.value, `the Machines run ${quoteSuppliedText(shortImage)}`)
      const unshown = intent.facts.find((fact) => fact.key === "request:unshown")?.value.split(", ") ?? []
      assert.include(unshown, "2. unsetSecrets.input.keys")
      assert.include(unshown, "3. createRelease.input.image")
      assert.notInclude(unshown, "1. unsetSecrets.input.keys")
      assert.notInclude(unshown, "4. createRelease.input.image")
      assert.strictEqual(flyPresenter.approval(intent)[0]?.items[0]?.label, "Not shown here")
      assert.deepStrictEqual(flyApprovalContext(flyDefaultPolicy, intent, null)[0], { label: "Not shown here", text: "Approving sends these fields unseen.", tone: "warning" })
    }),
  )

  it.effect("shows the image and warns about other Machine configuration before the tap", () =>
    Effect.gen(function* () {
      const sent = { ...onMachine(machine), body: { config: { image: "registry.example.test/image:v1", env: { SAMPLE: "fixture-only" } } } }
      const call = authorize(sent)
      const actions = yield* actionsOf(sent)
      const decision = evaluateFly(flyDefaultPolicy, { agentId: call.agent_id, actions })
      const gathered = yield* gatherFlyIntent(call, decision)
      const intent = buildFlyIntent({ call, url: call.url, decision, gathered, credential: { id: credential }, bodyHmac: "1".repeat(64) })
      assert.strictEqual(intent.facts.find((fact) => fact.key === "request:unshown")?.value, "config.env")
      assert.include(intent.facts.find((fact) => fact.label === "Finding: Image")?.value, "registry.example.test/image:v1")
      assert.notInclude(JSON.stringify(intent), "fixture-only")
      assert.strictEqual(flyPresenter.approval(intent)[0]?.items[0]?.label, "Not shown here")
      assert.deepStrictEqual(flyApprovalContext(flyDefaultPolicy, intent, null)[0], { label: "Not shown here", text: "Approving sends these fields unseen.", tone: "warning" })
    }),
  )
  it.effect("drafts app before machine resource, drops one-off image tags, and includes the whole org (#6)", () =>
    Effect.gen(function* () {
      const call = authorize(onMachine(machine))
      const actions = yield* actionsOf(onMachine(machine))
      const decision = evaluateFly(flyDefaultPolicy, { agentId: "laptop", actions })
      const intent = buildFlyIntent({ call, url: call.url, decision, gathered: { facts: [], agentText: [], unreviewable: [] }, credential: { id: credential }, bodyHmac: "0".repeat(64) })
      const drafts = flyStopAskingDrafts(flyDefaultPolicy, intent)
      assert.deepStrictEqual(
        drafts.map((d) => [d.reach, d.rule]),
        [
          ["app", { action: "machine.write", org, app, mode: "allow" }],
          ["resource", { action: "machine.write", org, app, resource: `machine/${machine}`, mode: "allow" }],
          ["org", { action: "machine.write", org, mode: "allow" }],
        ],
      )

      const manifestCall = authorize({ method: "PUT", url: `https://registry.fly.io/v2/${app}/manifests/deployment-01J`, body: {} })
      const manifestActions = yield* actionsOf({ method: "PUT", url: `https://registry.fly.io/v2/${app}/manifests/deployment-01J`, body: {} })
      const manifestDecision = evaluateFly(flyDefaultPolicy, { agentId: "laptop", actions: manifestActions })
      const manifestIntent = buildFlyIntent({
        call: manifestCall,
        url: manifestCall.url,
        decision: manifestDecision,
        gathered: { facts: [], agentText: [], unreviewable: [] },
        credential: { id: credential },
        bodyHmac: "0".repeat(64),
      })
      assert.deepStrictEqual(
        flyStopAskingDrafts(flyDefaultPolicy, manifestIntent).map((d) => d.reach),
        ["app", "org"],
      )
    }),
  )

  it("joins a rerun of a Machine change by leaving out the lease nonce", () => {
    const retry = flyRetryRequest(authorize(realRequests["machine.write"]))
    assert.isDefined(retry)
    assert.notProperty(retry?.headers ?? {}, "fly-machine-lease-nonce")
    assert.isUndefined(flyRetryRequest(authorize(realRequests.read)))
  })
})
