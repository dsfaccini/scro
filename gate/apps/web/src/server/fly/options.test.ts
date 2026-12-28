import { assert, describe, it } from "@effect/vitest"
import { sentenceText } from "@scro/core"
import {
  buildFlyIntent,
  classifyFlyWithLookups,
  evaluateFly,
  flyDefaultPolicy,
  FlyLookupFailed,
  FlyResolver,
  gatherFlyIntent,
  makeFlyAppCache,
} from "@scro/core/fly"
import { Effect } from "effect"
import { app, F, gql, M, machine, R, realRequests, type Sent } from "../../../../../packages/core/src/fly/requests.fixture"
import { flyCall, flyStamp } from "../../../test/fly-gate"
import { saidOf } from "../../../test/sentence"
import { flyApprovalPages } from "./pages"

const encode = (value: object) => ({ status: 200, stamp: flyStamp, body: new TextEncoder().encode(JSON.stringify(value)) })

const intentFor = (sent: Sent, extraAnswers: Readonly<Record<string, object>> = {}) =>
  Effect.gen(function* () {
    const call = flyCall(sent)
    const { actions } = yield* classifyFlyWithLookups(call)
    const decision = evaluateFly(flyDefaultPolicy, { agentId: call.agent_id, actions })
    const gathered = yield* gatherFlyIntent(call, decision)
    return buildFlyIntent({ call, url: call.url, decision, gathered, credential: { id: "fly-main" }, bodyHmac: "1".repeat(64) })
  }).pipe(
    Effect.provideService(
      FlyResolver,
      FlyResolver.of({
        apps: makeFlyAppCache(),
        now: () => 0,
        fetch: (_credentialId, url) => {
          const hit = extraAnswers[url]
          if (hit !== undefined) return Effect.succeed(encode(hit))
          if (url === `${M}/apps/${app}`) return Effect.succeed(encode({ id: app, name: app, organization: { slug: "acme" } }))
          return Effect.fail(new FlyLookupFailed({ detail: url }))
        },
      }),
    ),
  )

describe("Fly approval pages", () => {
  it.effect("populates non-empty app-reach chips in flyOptions", () =>
    Effect.gen(function* () {
      const intent = yield* intentFor(realRequests["machine.write"])
      const options = flyApprovalPages.options(flyDefaultPolicy, intent)
      assert.deepStrictEqual(
        options?.stopAsking?.reaches.map((r) => [r.reach, r.chip]),
        [
          ["app", `app ${app}`],
          ["resource", `machine/${machine}`],
          ["org", "whole org"],
        ],
      )
    }),
  )

  it.effect("deduplicates app target choices in formParts for app-level requests", () =>
    Effect.gen(function* () {
      for (const sent of [
        realRequests["secret.write"],
        { method: "POST", url: `${F}/api/v1/releases`, body: { app_name: app, image: `registry.fly.io/${app}:v1` } },
        { method: "POST", url: `${M}/apps/${app}/ip_assignments`, body: { type: "v6" } },
      ] satisfies ReadonlyArray<Sent>) {
        const intent = yield* intentFor(sent)
        const options = flyApprovalPages.options(flyDefaultPolicy, intent)
        if (options === null) return assert.fail(`no options for ${sent.url}`)
        const said = saidOf("fly", flyApprovalPages, intent, options)
        assert.deepStrictEqual(said.choices("exact", "target"), [], sent.url)
        assert.deepStrictEqual(said.choices("wholeApp", "target"), [], sent.url)
      }
    }),
  )

  it.effect("humanizes release, add-on, certificate, and image request sentences", () =>
    Effect.gen(function* () {
      const releaseCreate = yield* intentFor({ method: "POST", url: `${F}/api/v1/releases`, body: { app_name: app, image: `registry.fly.io/${app}:v1` } })
      assert.strictEqual(sentenceText(flyApprovalPages.requestSentence?.(releaseCreate) ?? []), `create release on app ${app}`)

      const certUpdate = yield* intentFor({ method: "PATCH", url: `${M}/apps/${app}/certificates/app.example.com`, body: { key_types: ["ecdsa"] } })
      assert.strictEqual(
        sentenceText(flyApprovalPages.requestSentence?.(certUpdate) ?? []),
        `run App certificates update on the certificate app.example.com (${app})`,
      )

      const manifestWrite = yield* intentFor({ method: "PUT", url: `${R}/v2/${app}/manifests/deployment-01`, body: {} })
      assert.strictEqual(
        sentenceText(flyApprovalPages.requestSentence?.(manifestWrite) ?? []),
        `write image manifest on the image deployment-01 (${app})`,
      )

      const manifestDelete = yield* intentFor({ method: "DELETE", url: `${R}/v2/${app}/manifests/deployment-01` })
      assert.strictEqual(
        sentenceText(flyApprovalPages.requestSentence?.(manifestDelete) ?? []),
        `delete image manifest on the image deployment-01 (${app})`,
      )

      const addOn = yield* intentFor(gql(`mutation { createAddOn(input: { appId: "${app}", type: upstash_redis }) { addOn { id } } }`))
      assert.strictEqual(sentenceText(flyApprovalPages.requestSentence?.(addOn) ?? []), `create add-on on app ${app}`)
    }),
  )

  it.effect("reads an app delete as deleting that app, with the snapshots it takes and an exact grant only", () =>
    Effect.gen(function* () {
      for (const sent of [realRequests["app.delete"], gql("mutation($a: ID!) { deleteApp(appId: $a) { organization { id } } }", { a: app })]) {
        const intent = yield* intentFor(sent, { [`${M}/apps/${app}/volumes`]: [] })
        assert.strictEqual(sentenceText(flyApprovalPages.requestSentence?.(intent) ?? []), `delete app ${app}`)
        assert.include(
          intent.facts.map((f) => [f.label, f.value].join(": ")),
          "Finding: Snapshots: Fly.io deletes every volume snapshot of the app too, so nothing restores a volume deleted earlier",
        )
        const options = flyApprovalPages.options(flyDefaultPolicy, intent)
        assert.deepStrictEqual(options?.forAWhile?.widths.map((w) => w.key), ["exact"])
        assert.isNull(options?.forAWhile?.preselected)
        assert.deepStrictEqual(
          options?.stopAsking?.reaches.map((r) => [r.reach, sentenceText(r.parts ?? [])]),
          [
            ["app", `delete app ${app} in org acme`],
            ["org", "delete any app with no volume in org acme"],
          ],
        )
      }
    }),
  )

  it.effect("does not preselect wholeApp on destructive or non-deploy machine.write operations", () =>
    Effect.gen(function* () {
      const del = yield* intentFor({ method: "DELETE", url: `${M}/apps/${app}/machines/${machine}` })
      const delOptions = flyApprovalPages.options(flyDefaultPolicy, del)
      assert.isNull(delOptions?.forAWhile?.preselected)

      const connect = yield* intentFor(gql(`mutation { saveDeploymentSource(input: { appId: "${app}", provider: "github", repositoryId: "repo-1" }) { app { id } } }`))
      const connectOptions = flyApprovalPages.options(flyDefaultPolicy, connect)
      assert.isNull(connectOptions?.forAWhile?.preselected)

      const manifestDel = yield* intentFor({ method: "DELETE", url: `${R}/v2/${app}/manifests/deployment-01` })
      const manifestDelOptions = flyApprovalPages.options(flyDefaultPolicy, manifestDel)
      assert.isNull(manifestDelOptions?.forAWhile?.preselected)
    }),
  )

  it.effect("offers exact-only for Apps_create when personal org resolves and explains the alias when unresolved", () =>
    Effect.gen(function* () {
      const resolved = yield* intentFor(realRequests["app.write"], { [`${M}/tokens/current`]: { tokens: [{ org_slug: "acme" }] } })
      const resolvedOptions = flyApprovalPages.options(flyDefaultPolicy, resolved)
      assert.deepStrictEqual(
        resolvedOptions?.forAWhile?.widths.map((w) => w.key),
        ["exact"],
      )
      assert.deepStrictEqual(
        resolvedOptions?.stopAsking?.reaches.map((r) => [r.reach, r.chip]),
        [
          ["app", `app ${app}`],
          ["org", "whole org"],
        ],
      )

      const unresolved = yield* intentFor(realRequests["app.write"])
      assert.isNull(flyApprovalPages.options(flyDefaultPolicy, unresolved))
      assert.include(flyApprovalPages.noGrantReason(flyDefaultPolicy, unresolved) ?? "", '"personal" org alias')
    }),
  )
})
