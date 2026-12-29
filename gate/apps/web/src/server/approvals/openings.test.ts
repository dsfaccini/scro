// What an approval opens on (C-sentence-approval-form): "just once", but for
// the openings a decision names. Every request kind the gates' fixtures hold
// is read here with its policy asking, so a kind or a service that opens
// wider without a decision fails.
import { assert, describe, it } from "@effect/vitest"
import { type AuthorizeRequest, type Sentence, sentenceText, sentenceVerbs } from "@scro/core"
import { azureActions, type AzurePolicy, AzureResolver, buildAzureIntent, classifyAzure, evaluateAzure, gatherAzureIntent } from "@scro/core/azure"
import { buildCloudflareIntent, classifyCloudflareWithLookups, cloudflareActions, type CloudflarePolicy, CloudflareResolver, evaluateCloudflare, gatherCloudflareIntent } from "@scro/core/cloudflare"
import { buildFlyIntent, classifyFlyWithLookups, evaluateFly, flyActions, FlyLookupFailed, type FlyPolicy, FlyResolver, gatherFlyIntent, makeFlyAppCache } from "@scro/core/fly"
import { buildRailwayIntent, classifyRailwayWithLookups, evaluateRailway, gatherRailwayIntent, railwayActions, type RailwayPolicy, RailwayResolver } from "@scro/core/railway"
import { Effect } from "effect"
import { readdirSync, readFileSync } from "node:fs"
import * as azureRequests from "../../../../../packages/core/src/azure/requests.fixture"
import * as cloudflareRequests from "../../../../../packages/core/src/cloudflare/requests.fixture"
import * as flyRequests from "../../../../../packages/core/src/fly/requests.fixture"
import * as railwayLookups from "../../../../../packages/core/src/railway/lookup.fixture"
import { realRequests as railwayRequests } from "../../../../../packages/core/src/railway/real-requests.fixture"
import { wrongSelections } from "../../../test/approval-picks"
import type { ApprovalOptions } from "../../lib/approval-api"
import { openingPick } from "../../ui-flows/approval"
import { azureApprovalPages } from "../azure/pages"
import { cloudflareApprovalPages } from "../cloudflare/pages"
import { flyApprovalPages } from "../fly/pages"
import { railwayApprovalPages } from "../railway/pages"

interface Opened {
  readonly kind: string
  readonly options: ApprovalOptions | null
  readonly once: Sentence | undefined
}

/** Every opening wider than "just once", with the decision that allows it. */
const allowed: Readonly<Record<string, { readonly width: string; readonly decision: string }>> = {
  "cloudflare worker.deploy": { width: "anyOperation", decision: "C351" },
  "cloudflare d1 export": { width: "exact", decision: "C351" },
  "cloudflare d1 import": { width: "exact", decision: "C351" },
  "cloudflare worker.tail": { width: "anyOperation", decision: "C379" },
  "cloudflare worker.settings_write": { width: "anyOperation", decision: "C519" },
  "cloudflare worker.route_write": { width: "anyOperation", decision: "C519" },
  "fly machine.write": { width: "wholeApp", decision: "C435" },
  "fly machine.exec": { width: "anyOperation", decision: "C435" },
  "railway service.deploy": { width: "exact", decision: "C407" },
}

const asking = <A extends string>(actions: Readonly<Record<A, { readonly locked: boolean }>>) =>
  Object.entries<{ readonly locked: boolean }>(actions).flatMap(([name, meta]) => (meta.locked ? [] : [name]))

const isIn = <A extends string>(actions: Readonly<Record<A, unknown>>, name: string): name is A => Object.hasOwn(actions, name)
const names = <A extends string>(actions: Readonly<Record<A, { readonly locked: boolean }>>): ReadonlyArray<A> => asking(actions).filter((name) => isIn(actions, name))

const cloudflarePolicy: CloudflarePolicy = { rules: names(cloudflareActions).map((action) => ({ action, mode: "ask" })), grantCaps: [] }
const flyPolicy: FlyPolicy = { rules: names(flyActions).map((action) => ({ action, mode: "ask" })), grantCaps: [] }
const railwayPolicy: RailwayPolicy = { rules: names(railwayActions).map((action) => ({ action, mode: "ask" })), grantCaps: [] }
const azurePolicy: AzurePolicy = { rules: names(azureActions).map((action) => ({ action, mode: "ask" })), grantCaps: [] }

const hmac = "1".repeat(64)
const stamp = "f1".repeat(16)
const { A, envelope, Z, zone, zoneAnswer, api } = cloudflareRequests

const cloudflare = (kind: string, sent: cloudflareRequests.Sent) =>
  Effect.gen(function* () {
    const call = cloudflareRequests.authorize(sent)
    const { actions } = yield* classifyCloudflareWithLookups(call)
    const decision = evaluateCloudflare(cloudflarePolicy, { agentId: "laptop", actions })
    const intent = buildCloudflareIntent({ call, url: call.url, decision, gathered: yield* gatherCloudflareIntent(call, decision), credential: { id: "cloudflare-main" }, bodyHmac: hmac })
    return { kind: `cloudflare ${kind}`, options: cloudflareApprovalPages.options(cloudflarePolicy, intent), once: cloudflareApprovalPages.requestSentence?.(intent) }
  }).pipe(
    Effect.provideService(
      CloudflareResolver,
      cloudflareRequests.fakeCloudflare((url) => {
        const record = /\/dns_records\/([0-9a-f]{32})$/.exec(url)
        if (record !== null) return envelope({ id: record[1], name: "api.example.com", type: "A", content: "198.51.100.4", proxied: true })
        const worker = /\/workers\/workers\/([^/]+)$/.exec(url)
        if (worker !== null) return envelope({ id: worker[1], name: "api" })
        if (url.endsWith("/settings")) return envelope({ bindings: [] })
        return url === `${api}/zones/${zone}` ? zoneAnswer : undefined
      }).resolver,
    ),
  )

const fly = (kind: string, sent: flyRequests.Sent) =>
  Effect.gen(function* () {
    const call: AuthorizeRequest = {
      ...flyRequests.call(sent),
      request_id: "req_fly_0001",
      gate: "fly",
      agent_id: "laptop",
      agent_addr: "192.0.2.10",
      credential_ids: ["fly"],
      credential_stamps: { fly: stamp },
      body_sha256: sent.streamed === true ? "" : "0".repeat(64),
      signing: null,
    }
    const { actions } = yield* classifyFlyWithLookups(call)
    const decision = evaluateFly(flyPolicy, { agentId: "laptop", actions })
    const intent = buildFlyIntent({ call, url: call.url, decision, gathered: yield* gatherFlyIntent(call, decision), credential: { id: "fly" }, bodyHmac: hmac })
    return { kind: `fly ${kind}`, options: flyApprovalPages.options(flyPolicy, intent), once: flyApprovalPages.requestSentence?.(intent) }
  }).pipe(
    Effect.provideService(FlyResolver, {
      apps: makeFlyAppCache(),
      now: () => 0,
      fetch: (_credentialId, url) =>
        url === `${flyRequests.M}/apps/${flyRequests.app}`
          ? Effect.succeed({ status: 200, stamp, body: new TextEncoder().encode(JSON.stringify({ id: "a", name: flyRequests.app, organization: { slug: "personal" } })) })
          : Effect.fail(new FlyLookupFailed({ detail: url })),
    }),
  )

const railway = (kind: string, sent: (typeof railwayRequests)[number][1]) =>
  Effect.gen(function* () {
    const call = railwayLookups.authorize(sent)
    const { actions } = yield* classifyRailwayWithLookups(call)
    const decision = evaluateRailway(railwayPolicy, { agentId: "laptop", actions })
    const intent = buildRailwayIntent({ call, url: call.url, decision, gathered: yield* gatherRailwayIntent(call, decision), credential: { id: "railway-main" }, bodyHmac: hmac })
    return { kind: `railway ${kind}`, options: railwayApprovalPages.options(railwayPolicy, intent), once: railwayApprovalPages.requestSentence?.(intent) }
  }).pipe(Effect.provideService(RailwayResolver, railwayLookups.fakeRailway().resolver))

const azure = (kind: string, sent: azureRequests.Sent) =>
  Effect.gen(function* () {
    const call = azureRequests.authorizeCall(sent)
    const { url, actions } = yield* classifyAzure(call)
    const decision = evaluateAzure(azurePolicy, { agentId: "laptop", actions })
    const intent = buildAzureIntent({ call, url, decision, gathered: yield* gatherAzureIntent(call, decision, azurePolicy), credential: { id: "azure-main" }, bodyHmac: hmac })
    return { kind: `azure ${kind}`, options: azureApprovalPages.options(azurePolicy, intent), once: azureApprovalPages.requestSentence?.(intent) }
  }).pipe(Effect.provideService(AzureResolver, azureRequests.fakeAzure().service))

const opened: Effect.Effect<ReadonlyArray<Opened>, unknown> = Effect.gen(function* () {
  const all: Array<Opened> = []
  for (const [kind, sent] of cloudflareRequests.realRequests) if (!cloudflareActions[kind].locked) all.push(yield* cloudflare(kind, sent))
  for (const step of ["export", "import"]) all.push(yield* cloudflare(`d1 ${step}`, { method: "POST", url: `${A}/d1/database/xxxx-db/${step}`, body: step === "export" ? { output_format: "polling" } : { action: "init", etag: "e" } }))
  all.push(yield* cloudflare("zone setting", { method: "PATCH", url: `${Z}/settings/brotli`, body: { value: "on" } }))
  for (const [kind, sent] of Object.entries(flyRequests.realRequests)) if (isIn(flyActions, kind) && !flyActions[kind].locked) all.push(yield* fly(kind, sent))
  for (const [kind, sent] of railwayRequests) if (!railwayActions[kind].locked) all.push(yield* railway(kind, sent))
  for (const [kind, sent] of azureRequests.realRequests) if (!azureActions[kind].locked) all.push(yield* azure(kind, sent))
  return all
})

describe("what an approval opens on", () => {
  it.effect("just once for every request kind, but for the openings a decision names, each at the cap", () =>
    Effect.gen(function* () {
      const wider: Record<string, string> = {}
      for (const { kind, options } of yield* opened) {
        const pick = openingPick(options)
        if (pick._tag === "Once") continue
        if (pick._tag !== "ForAWhile") return assert.fail(kind)
        wider[kind] = pick.key
        assert.strictEqual(pick.minutes, Math.max(...(options?.forAWhile?.durations ?? [])), kind)
      }
      assert.deepStrictEqual(wider, Object.fromEntries(Object.entries(allowed).map(([kind, { width }]) => [kind, width])))
    }),
  )

  it.effect("selects one choice of each word at every pick, and choosing it again changes nothing", () =>
    Effect.gen(function* () {
      for (const { kind, options, once } of yield* opened) {
        const detail = { agentId: "laptop", instanceId: null, options, summary: kind, view: [], ...(once === undefined ? {} : { parts: once }) }
        assert.deepStrictEqual(wrongSelections(detail), [], kind)
      }
    }),
  )

  it.effect("says what a wider yes covers in words that read on from the machine's name, with no action's id but one no words cover", () =>
    Effect.gen(function* () {
      const said = new Map<string, string>()
      // Short ReachChip opening verbs pending joint sync into core sentenceVerbs and Vault SENTENCE_VERBS.
      const shortChipVerbs = new Set(["control", "dispatch", "expose", "manage", "organize", "tail", "trash"])
      const details = new Map<string, string | undefined>()
      for (const { kind, options } of yield* opened) {
        const wider = [
          ...(options?.forAWhile?.widths ?? []).filter((w) => w.key !== "exact").map((w) => ({ key: w.key, parts: w.parts, scopeDetail: w.scopeDetail })),
          ...(options?.stopAsking?.reaches ?? []).map((r) => ({ key: `always ${r.reach}`, parts: r.parts, scopeDetail: r.scopeDetail })),
        ]
        for (const { key, parts, scopeDetail } of wider) {
          const text = sentenceText(parts ?? [])
          said.set(`${kind} ${key}`, text)
          details.set(`${kind} ${key}`, scopeDetail)
          assert.notMatch(text, / {2}| ,/, `${kind} ${key}`)
          if (kind.endsWith(" write.other")) continue
          assert.isFalse(text.includes(`${kind.split(" ")[1]} `) && kind.includes("."), `${kind} ${key}: ${text}`)
          const firstVerb = text.split(/[\s,]/, 1)[0] ?? ""
          assert.isTrue(sentenceVerbs.has(firstVerb) || shortChipVerbs.has(firstVerb), `${kind} ${key}: ${text}`)
        }
      }
      for (const [key, text, scope] of [
        ["cloudflare worker.deploy anyOperation", "deploy and manage the Worker api", "Covers code, settings, triggers, and deleting versions, deployments and previews."],
        ["fly machine.write wholeApp", "manage Machines in app you-proxy", "Covers creating, changing, starting, stopping or destroying any Machine, release, build or image, or connecting a repo whose pushes deploy."],
        ["fly machine.exec anyOperation", "run commands on the Machine e784079b449483 (you-proxy)", "Covers running any command on the Machine."],
        ["azure secret.read anyInGroup", "read any secret in vault web-dev", undefined],
      ] as const) {
        assert.strictEqual(said.get(key), text)
        assert.strictEqual(details.get(key), scope)
      }
    }),
  )

  it("no other service's page names a pick to open on", () => {
    const server = new URL("../", import.meta.url)
    const naming = readdirSync(server, { recursive: true, encoding: "utf8" }).filter(
      (file) => /\.tsx?$/.test(file) && !file.includes(".test.") && file !== "approvals/gate-options.ts" && /preselected: (?!undefined|null)/.test(readFileSync(new URL(file, server), "utf8")),
    )
    assert.deepStrictEqual(naming.toSorted(), ["cloudflare/pages.ts", "fly/pages.ts", "railway/pages.ts"])
  })
})
