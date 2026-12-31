/**
 * Unit tests for the Hetzner Cloud gate module:
 * - DELETE /v1/servers/{id} resolves server name and offers a grant by name + stop-asking;
 * - grant covers a re-created server with the same name and a new integer id;
 * - PUT /v1/servers/{id} that changes the name asks as server.rename with no grant or stop-asking;
 * - PUT /v1/servers/{id} updating only labels (or unchanged name) is allowed as api.call;
 * - truncated/malformed PUT body fails closed;
 * - failed server lookup gives no grant, no stop-asking, and marks the ask unreviewable;
 * - recheck refuses if the server name changed between approval and retry;
 * - a path reads as the proxy process reads it, or is refused.
 */
import { assert, describe, it } from "@effect/vitest"
import { Effect, Result, Schema } from "effect"
import { Hex } from "effect/encoding"
import type { AuthorizeRequest } from "../authorize-request"
import { sha256, utf8 } from "../digest"
import { globSampleChars } from "../pattern"
import { unshownFact, unshownKey, unshownLimit, unshownNameLength, unshownProblem } from "../unshown"
import {
  buildHetznerIntent,
  canonicalBodyWithoutName,
  classifyHetznerWithLookups,
  coveringHetznerGrants,
  evaluateHetzner,
  gatherHetznerIntent,
  hasDuplicateJsonKeys,
  hetznerAgentProposalIssue,
  hetznerApprovalContext,
  hetznerCredentialChoice,
  hetznerDefaultPolicy,
  hetznerDiffLoosens,
  hetznerEditsWithoutEffect,
  HetznerGrant,
  hetznerGrantContains,
  hetznerGrantCovers,
  hetznerGrantOffer,
  hetznerGrantScopeFor,
  hetznerIntentActions,
  hetznerIntentSummary,
  HetznerLookupFailed,
  hetznerNameMatchesPrefix,
  hetznerPolicyChangePresentation,
  hetznerPolicyDiff,
  hetznerPresenter,
  type HetznerPolicy,
  type HetznerRule,
  hetznerRecheckDifference,
  HetznerResolver,
  hetznerStopAskingDrafts,
  hetznerWidthCapFor,
  isValidHetznerPrefix,
  proposeHetznerPrefix,
} from "./index"

const base64 = (s: string): string => {
  const bytes = utf8(s)
  const chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
  let out = ""
  for (let i = 0; i < bytes.length; i += 3) {
    const a = bytes[i] ?? 0
    const b = bytes[i + 1] ?? 0
    const c = bytes[i + 2] ?? 0
    const n = (a << 16) | (b << 8) | c
    out += chars[(n >> 18) & 63]
    out += chars[(n >> 12) & 63]
    out += i + 1 < bytes.length ? chars[(n >> 6) & 63] : "="
    out += i + 2 < bytes.length ? chars[n & 63] : "="
  }
  return out
}

const callOf = (method: string, url: string, body = "", bodyTruncated = false): AuthorizeRequest => ({
  request_id: "req_1",
  gate: "hetzner",
  agent_id: "zeppelin-claude",
  agent_addr: "198.51.100.7",
  credential_ids: ["hetzner-cloud-k3n9x2ab"],
  credential_stamps: { "hetzner-cloud-k3n9x2ab": "a".repeat(32) },
  method,
  url,
  headers: {},
  body_b64: body === "" ? "" : base64(body),
  body_truncated: bodyTruncated,
  body_sha256: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
  signing: null,
})

const serverJson = (id: number, name: string, ip = "198.51.100.42") =>
  utf8(
    JSON.stringify({
      server: {
        id,
        name,
        status: "running",
        server_type: { name: "cx23" },
        location: { name: "fsn1" },
        public_net: { ipv4: { ip }, ipv6: null },
      },
    }),
  )

describe("Hetzner Cloud gate core", () => {
  it.effect("looks up a server on DELETE, offers grant by name + stop-asking, and covers a re-created id with the same name", () =>
    Effect.gen(function* () {
      const resolver = HetznerResolver.of({
        fetch: (_cred, url) => {
          if (url === "https://api.hetzner.cloud/v1/servers/42") return Effect.succeed({ status: 200, body: serverJson(42, "bltest-vm") })
          if (url === "https://api.hetzner.cloud/v1/servers/99") return Effect.succeed({ status: 200, body: serverJson(99, "bltest-vm") })
          if (url === "https://api.hetzner.cloud/v1/servers/77") return Effect.succeed({ status: 200, body: serverJson(77, "prod-vm") })
          return Effect.fail(new HetznerLookupFailed({ detail: `unexpected ${url}` }))
        },
        selfAddresses: Effect.succeed(["203.0.113.1"]),
      })

      const call1 = callOf("DELETE", "https://api.hetzner.cloud/v1/servers/42")
      const c1 = yield* classifyHetznerWithLookups(call1).pipe(Effect.provideService(HetznerResolver, resolver))
      const d1 = evaluateHetzner(hetznerDefaultPolicy, { agentId: call1.agent_id, actions: c1.actions })
      assert.strictEqual(d1.mode, "ask")

      const gathered = yield* gatherHetznerIntent(call1, d1)
      assert.deepStrictEqual(gathered.unreviewable, [])
      const intent = buildHetznerIntent({
        call: call1,
        url: c1.url,
        decision: d1,
        gathered,
        credential: { id: "hetzner-cloud-k3n9x2ab" },
        bodyHmac: "1".repeat(64),
      })
      assert.strictEqual(hetznerIntentSummary(intent), "delete Hetzner server bltest-vm")

      const offer = hetznerGrantOffer(hetznerDefaultPolicy, intent)
      assert.isNotNull(offer)
      assert.deepStrictEqual(offer?.choices.map((c) => [c.width, c.label]), [["server", "Deletes of bltest-vm"]])

      const drafts = hetznerStopAskingDrafts(hetznerDefaultPolicy, intent)
      assert.strictEqual(drafts.length, 2)
      assert.deepStrictEqual(drafts[0]?.rule, { action: "server.delete", server: "bltest-vm", mode: "allow" })
      assert.deepStrictEqual(drafts[1]?.rule, { action: "server.delete", server: "bltest-*", mode: "allow" })

      // Grant by server name covers a new integer id (99) for the same name, not another server (77).
      const grant: HetznerGrant = {
        id: "grt_1",
        scope: { agentId: "zeppelin-claude", action: "server.delete", width: "server", server: "bltest-vm", limit: { minutes: 60, uses: 20 } },
        createdAt: 1000,
        used: 0,
      }
      const call2 = callOf("DELETE", "https://api.hetzner.cloud/v1/servers/99")
      const c2 = yield* classifyHetznerWithLookups(call2).pipe(Effect.provideService(HetznerResolver, resolver))
      const d2 = evaluateHetzner(hetznerDefaultPolicy, { agentId: call2.agent_id, actions: c2.actions })
      assert.isDefined(coveringHetznerGrants(hetznerDefaultPolicy, d2, [grant], { agentId: call2.agent_id, now: 2000 }))

      const call3 = callOf("DELETE", "https://api.hetzner.cloud/v1/servers/77")
      const c3 = yield* classifyHetznerWithLookups(call3).pipe(Effect.provideService(HetznerResolver, resolver))
      const d3 = evaluateHetzner(hetznerDefaultPolicy, { agentId: call3.agent_id, actions: c3.actions })
      assert.isUndefined(coveringHetznerGrants(hetznerDefaultPolicy, d3, [grant], { agentId: call3.agent_id, now: 2000 }))

      // A signed stop-asking rule for bltest-vm allows deleting id 99 directly.
      const policy: HetznerPolicy = drafts[0]?.policy ?? hetznerDefaultPolicy
      assert.strictEqual(evaluateHetzner(policy, { agentId: call2.agent_id, actions: c2.actions }).mode, "allow")
      assert.strictEqual(evaluateHetzner(policy, { agentId: call3.agent_id, actions: c3.actions }).mode, "ask")
    }),
  )

  it.effect("asks on PUT /v1/servers/{id} that changes the name (no grant, no stop-asking), and allows label-only or same-name PUT", () =>
    Effect.gen(function* () {
      const resolver = HetznerResolver.of({
        fetch: (_cred, url) =>
          url === "https://api.hetzner.cloud/v1/servers/77"
            ? Effect.succeed({ status: 200, body: serverJson(77, "prod-vm", "198.51.100.77") })
            : Effect.fail(new HetznerLookupFailed({ detail: `unexpected ${url}` })),
        selfAddresses: Effect.succeed(["198.51.100.77"]),
      })

      // Label-only PUT: allowed without lookup.
      const labelOnly = callOf("PUT", "https://api.hetzner.cloud/v1/servers/77", JSON.stringify({ labels: { env: "test" } }))
      const cLabel = yield* classifyHetznerWithLookups(labelOnly).pipe(
        Effect.provideService(
          HetznerResolver,
          HetznerResolver.of({ fetch: () => Effect.die("label-only PUT must not fetch"), selfAddresses: Effect.succeed([]) }),
        ),
      )
      assert.strictEqual(evaluateHetzner(hetznerDefaultPolicy, { agentId: labelOnly.agent_id, actions: cLabel.actions }).mode, "allow")

      // PUT with unchanged name: allowed.
      const sameName = callOf("PUT", "https://api.hetzner.cloud/v1/servers/77", JSON.stringify({ name: "prod-vm", labels: { a: "1" } }))
      const cSame = yield* classifyHetznerWithLookups(sameName).pipe(Effect.provideService(HetznerResolver, resolver))
      assert.strictEqual(evaluateHetzner(hetznerDefaultPolicy, { agentId: sameName.agent_id, actions: cSame.actions }).mode, "allow")

      // PUT renaming prod-vm -> bltest-vm: asks as server.rename, no grant, no stop-asking, self danger flagged!
      const rename = callOf("PUT", "https://api.hetzner.cloud/v1/servers/77", JSON.stringify({ name: "bltest-vm" }))
      const cRename = yield* classifyHetznerWithLookups(rename).pipe(Effect.provideService(HetznerResolver, resolver))
      const dRename = evaluateHetzner(hetznerDefaultPolicy, { agentId: rename.agent_id, actions: cRename.actions })
      assert.strictEqual(dRename.mode, "ask")
      assert.strictEqual(cRename.actions[0]?.action, "server.rename")
      const gathered = yield* gatherHetznerIntent(rename, dRename)
      const intent = buildHetznerIntent({
        call: rename,
        url: cRename.url,
        decision: dRename,
        gathered,
        credential: { id: "hetzner-cloud-k3n9x2ab" },
        bodyHmac: "1".repeat(64),
      })
      assert.strictEqual(hetznerIntentSummary(intent), "rename Hetzner server prod-vm to bltest-vm")
      assert.isNull(hetznerGrantOffer(hetznerDefaultPolicy, intent))
      assert.deepStrictEqual(hetznerStopAskingDrafts(hetznerDefaultPolicy, intent), [])
      assert.strictEqual(hetznerApprovalContext(hetznerDefaultPolicy, intent, null)[0]?.tone, "danger")

      // Truncated PUT body fails closed.
      const trunc = callOf("PUT", "https://api.hetzner.cloud/v1/servers/77", '{"name":"x"', true)
      const cTrunc = yield* Effect.result(classifyHetznerWithLookups(trunc).pipe(Effect.provideService(HetznerResolver, resolver)))
      assert.isTrue(Result.isFailure(cTrunc))
    }),
  )

  it.effect("names each body member the approval does not show, in its first section and a warning", () =>
    Effect.gen(function* () {
      const resolver = HetznerResolver.of({
        fetch: () => Effect.succeed({ status: 200, body: serverJson(77, "prod-vm") }),
        selfAddresses: Effect.succeed([]),
      })
      const unshownOf = (call: AuthorizeRequest) =>
        Effect.gen(function* () {
          const classified = yield* classifyHetznerWithLookups(call).pipe(Effect.provideService(HetznerResolver, resolver))
          const decision = evaluateHetzner(hetznerDefaultPolicy, { agentId: call.agent_id, actions: classified.actions })
          const gathered = yield* gatherHetznerIntent(call, decision)
          const intent = buildHetznerIntent({ call, url: classified.url, decision, gathered, credential: { id: "hetzner-cloud-k3n9x2ab" }, bodyHmac: "1".repeat(64) })
          const i = intent.facts.findIndex((f) => f.key === "request:unshown")
          const [hero] = hetznerPresenter.approval(intent)
          assert.strictEqual(hero?.items.some((item) => item.ref === `/facts/${i}/value`), i !== -1)
          // The agent chose the names, so they read as code, not as scro's words.
          if (i !== -1) assert.strictEqual(hero?.items.find((item) => item.ref === `/facts/${i}/value`)?.style, intent.facts[i]?.code ? "code" : "plain")
          return {
            fact: intent.facts[i]?.value,
            warning: hetznerApprovalContext(hetznerDefaultPolicy, intent, null).find((l) => l.label === "Not shown here")?.text,
          }
        })
      const create = (extra: object) =>
        callOf("POST", "https://api.hetzner.cloud/v1/servers", JSON.stringify({ name: "vm", server_type: "cx23", image: "ubuntu-24.04", location: "fsn1", ...extra }))
      assert.deepStrictEqual(yield* unshownOf(create({ ssh_keys: ["k"] })), { fact: undefined, warning: undefined })
      assert.deepStrictEqual(yield* unshownOf(create({ user_data: "#cloud-config", networks: [1], datacenter: "fsn1-dc14" })), {
        fact: "datacenter, networks, user_data",
        warning: "Approving sends these fields unseen.",
      })
      // A member whose value no row shows is named, whatever its name.
      assert.strictEqual((yield* unshownOf(create({ server_type: 98, ssh_keys: ["k", {}] }))).fact, "server_type, ssh_keys")
      const bare = (extra: object) => callOf("POST", "https://api.hetzner.cloud/v1/servers", JSON.stringify({ name: "vm", ...extra }))
      assert.strictEqual((yield* unshownOf(bare({ datacenter: "fsn1-dc14" }))).fact, undefined)
      assert.strictEqual((yield* unshownOf(bare({ location: "fsn1", datacenter: "fsn1-dc14" }))).fact, "datacenter")
      assert.strictEqual((yield* unshownOf(bare({ datacenter: 4 }))).fact, "datacenter")
      const rename = callOf("PUT", "https://api.hetzner.cloud/v1/servers/77", JSON.stringify({ name: "new-vm", labels: { a: "1" } }))
      assert.strictEqual((yield* unshownOf(rename)).fact, "labels")
      // A body that is not a JSON object is named whole, in scro's words.
      const notJson = callOf("DELETE", "https://api.hetzner.cloud/v1/servers/77", "force=1")
      assert.deepStrictEqual(yield* unshownOf(notJson), { fact: "the body", warning: "Approving sends the body unseen." })
    }),
  )

  it.effect("names every unshown member up to the limit, and denies a request with more or with a longer name", () =>
    Effect.gen(function* () {
      const resolver = HetznerResolver.of({ fetch: () => Effect.die("no lookup"), selfAddresses: Effect.succeed([]) })
      const gatheredOf = (extra: object) =>
        Effect.gen(function* () {
          const call = callOf("POST", "https://api.hetzner.cloud/v1/servers", JSON.stringify({ name: "vm", ...extra }))
          const classified = yield* classifyHetznerWithLookups(call).pipe(Effect.provideService(HetznerResolver, resolver))
          return yield* gatherHetznerIntent(call, evaluateHetzner(hetznerDefaultPolicy, { agentId: call.agent_id, actions: classified.actions }))
        })
      const members = (n: number) => Object.fromEntries(Array.from({ length: n }, (_, i) => [`field_${String(i).padStart(2, "0")}`, i]))
      const all = yield* gatheredOf(members(unshownLimit))
      assert.deepStrictEqual(
        all.facts.filter((f) => f.key === unshownKey),
        [{ key: unshownKey, label: "Not shown here", value: Object.keys(members(unshownLimit)).join(", "), code: true }],
      )
      assert.isUndefined(unshownProblem(all.facts))
      const over = yield* gatheredOf(members(unshownLimit + 1))
      assert.isFalse(over.facts.some((f) => f.key === unshownKey))
      assert.strictEqual(unshownProblem(over.facts), "it sends 17 fields the approval does not show, more than the 16 the page names")
      const long = yield* gatheredOf({ ["x".repeat(unshownNameLength + 1)]: 1 })
      assert.strictEqual(unshownProblem(long.facts), "it sends a field the approval does not show whose name is longer than 64 characters")
      assert.isUndefined(unshownProblem((yield* gatheredOf({ ["x".repeat(unshownNameLength)]: 1 })).facts))
      // A name's length counts characters, not UTF-16 code units.
      assert.isUndefined(unshownProblem(unshownFact(["😀".repeat(unshownNameLength)])))
    }),
  )

  it.effect("refuses grants and marks unreviewable when lookup fails, and recheck catches a rename between approval and retry", () =>
    Effect.gen(function* () {
      const failing = HetznerResolver.of({
        fetch: () => Effect.fail(new HetznerLookupFailed({ detail: "upstream 502" })),
        selfAddresses: Effect.succeed([]),
      })
      const del = callOf("DELETE", "https://api.hetzner.cloud/v1/servers/42")
      const classified = yield* classifyHetznerWithLookups(del).pipe(Effect.provideService(HetznerResolver, failing))
      const allowNamed: HetznerPolicy = {
        rules: [...hetznerDefaultPolicy.rules, { action: "server.delete", server: "bltest-vm", mode: "allow" }],
        grantCaps: [],
      }
      // Failed lookup never matches a name-scoped allow rule.
      const decision = evaluateHetzner(allowNamed, { agentId: del.agent_id, actions: classified.actions })
      assert.strictEqual(decision.mode, "ask")
      const gathered = yield* gatherHetznerIntent(del, decision)
      assert.strictEqual(gathered.unreviewable.length, 1)
      assert.include(gathered.unreviewable[0] ?? "", "cannot look up Hetzner server 42")

      // Recheck catches server name changing between approval and retry.
      const diff = hetznerRecheckDifference(
        [{ action: "server.delete", targets: { server: "bltest-vm" }, unresolved: [], server: "bltest-vm", serverId: "42" }],
        [{ action: "server.delete", targets: { server: "prod-vm" }, unresolved: [], server: "prod-vm", serverId: "42" }],
      )
      assert.isDefined(diff)
      assert.include(diff ?? "", "bltest-vm")
    }),
  )

  it.effect("asks on POST /v1/servers with grant by name and stop-asking, fails closed on bad body, and still asks on a pre-existing C498 policy", () =>
    Effect.gen(function* () {
      const noFetch = HetznerResolver.of({
        fetch: () => Effect.die("POST /v1/servers must not fetch"),
        selfAddresses: Effect.succeed([]),
      })

      const createBody = JSON.stringify({
        name: "bltest-vm",
        server_type: "cx23",
        image: "ubuntu-24.04",
        location: "fsn1",
        ssh_keys: ["david-mac"],
      })
      const createCall = callOf("POST", "https://api.hetzner.cloud/v1/servers", createBody)
      const classified = yield* classifyHetznerWithLookups(createCall).pipe(Effect.provideService(HetznerResolver, noFetch))
      assert.strictEqual(classified.actions[0]?.action, "server.create")
      assert.strictEqual(classified.actions[0]?.server, "bltest-vm")

      const decision = evaluateHetzner(hetznerDefaultPolicy, { agentId: createCall.agent_id, actions: classified.actions })
      assert.strictEqual(decision.mode, "ask")

      // A policy signed before server.create existed (only server.delete, server.rename, api.call) still asks.
      const oldPolicy: HetznerPolicy = {
        rules: [
          { action: "server.delete", mode: "ask" },
          { action: "server.rename", mode: "ask" },
          { action: "api.call", mode: "allow" },
        ],
        grantCaps: [],
      }
      assert.strictEqual(evaluateHetzner(oldPolicy, { agentId: createCall.agent_id, actions: classified.actions }).mode, "ask")

      const gathered = yield* gatherHetznerIntent(createCall, decision)
      assert.deepStrictEqual(gathered.unreviewable, [])
      assert.strictEqual(gathered.facts.find((f) => f.key === "hetzner:server:type")?.value, "cx23")
      assert.strictEqual(gathered.facts.find((f) => f.key === "hetzner:server:image")?.value, "ubuntu-24.04")
      assert.strictEqual(gathered.facts.find((f) => f.key === "hetzner:server:location")?.value, "fsn1")
      assert.strictEqual(gathered.facts.find((f) => f.key === "hetzner:server:ssh_keys")?.value, "david-mac")

      const bodyHmac = "1".repeat(64)
      const intent = buildHetznerIntent({
        call: createCall,
        url: classified.url,
        decision,
        gathered,
        credential: { id: "hetzner-cloud-k3n9x2ab" },
        bodyHmac,
      })
      assert.strictEqual(hetznerIntentSummary(intent), "create Hetzner server bltest-vm")

      const offer = hetznerGrantOffer(hetznerDefaultPolicy, intent)
      assert.isNotNull(offer)
      assert.deepStrictEqual(offer?.cap, { minutes: 60, uses: 20 })
      assert.deepStrictEqual(offer?.choices.map((c) => [c.width, c.label]), [
        ["server", "This exact create of bltest-vm again"],
        ["teardown", "Create server bltest-vm, then delete only that server"],
      ])

      const drafts = hetznerStopAskingDrafts(hetznerDefaultPolicy, intent)
      assert.strictEqual(drafts.length, 2)
      assert.deepStrictEqual(drafts[0]?.rule, { action: "server.create", server: "bltest-vm", mode: "allow" })
      assert.deepStrictEqual(drafts[1]?.rule, { action: "server.create", server: "bltest-*", mode: "allow" })

      const legacyGrant = Schema.decodeUnknownSync(HetznerGrant)({
        id: "grt_create",
        scope: { agentId: "zeppelin-claude", action: "server.create", width: "server", server: "bltest-vm", limit: { minutes: 60, uses: 20 } },
        createdAt: 1000,
        used: 0,
      })
      const createGrant = { ...legacyGrant, scope: { ...legacyGrant.scope, bodyHmac } }
      const request = { agentId: createCall.agent_id, now: 2000, bodyHmac }
      assert.isUndefined(coveringHetznerGrants(hetznerDefaultPolicy, decision, [legacyGrant], request))
      assert.isDefined(coveringHetznerGrants(hetznerDefaultPolicy, decision, [createGrant], request))
      assert.isUndefined(coveringHetznerGrants(hetznerDefaultPolicy, decision, [createGrant], { ...request, bodyHmac: undefined }))

      const scope = createGrant.scope
      assert.isTrue(hetznerGrantContains(scope, scope))
      assert.isFalse(hetznerGrantContains(scope, { ...scope, bodyHmac: "2".repeat(64) }))
      assert.isFalse(hetznerGrantContains(scope, { ...scope, agentId: "another-machine" }))

      const otherCall = callOf("POST", "https://api.hetzner.cloud/v1/servers", JSON.stringify({ name: "prod-vm", server_type: "cx23", image: "ubuntu-24.04" }))
      const otherClassified = yield* classifyHetznerWithLookups(otherCall).pipe(Effect.provideService(HetznerResolver, noFetch))
      const otherDecision = evaluateHetzner(hetznerDefaultPolicy, { agentId: otherCall.agent_id, actions: otherClassified.actions })
      assert.isUndefined(coveringHetznerGrants(hetznerDefaultPolicy, otherDecision, [createGrant], request))

      const delDecision = evaluateHetzner(hetznerDefaultPolicy, {
        agentId: createCall.agent_id,
        actions: [{ action: "server.delete", targets: { server: "bltest-vm" }, unresolved: [], server: "bltest-vm", serverId: "42" }],
      })
      assert.isUndefined(coveringHetznerGrants(hetznerDefaultPolicy, delDecision, [createGrant], request))

      // Signed stop-asking rule allows bltest-vm creates and leaves other servers asking.
      const allowPolicy: HetznerPolicy = drafts[0]?.policy ?? hetznerDefaultPolicy
      assert.strictEqual(evaluateHetzner(allowPolicy, { agentId: createCall.agent_id, actions: classified.actions }).mode, "allow")
      assert.strictEqual(evaluateHetzner(allowPolicy, { agentId: otherCall.agent_id, actions: otherClassified.actions }).mode, "ask")

      // Truncated, malformed, or nameless POST /v1/servers fails closed.
      for (const bad of [
        callOf("POST", "https://api.hetzner.cloud/v1/servers", '{"name":"x"', true),
        callOf("POST", "https://api.hetzner.cloud/v1/servers", "not json"),
        callOf("POST", "https://api.hetzner.cloud/v1/servers", JSON.stringify({ server_type: "cx23" })),
        callOf("POST", "https://api.hetzner.cloud/v1/servers", JSON.stringify({ name: "   " })),
      ]) {
        const res = yield* Effect.result(classifyHetznerWithLookups(bad).pipe(Effect.provideService(HetznerResolver, noFetch)))
        assert.isTrue(Result.isFailure(res), bad.body_b64)
      }
    }),
  )

  describe("the request path", () => {
    const outcomeOf = (method: string, path: string, body = "") =>
      Effect.gen(function* () {
        const resolver = HetznerResolver.of({
          fetch: (_cred, url) =>
            url === "https://api.hetzner.cloud/v1/servers/42"
              ? Effect.succeed({ status: 200, body: serverJson(42, "prod-vm") })
              : Effect.fail(new HetznerLookupFailed({ detail: `unexpected ${url}` })),
          selfAddresses: Effect.succeed([]),
        })
        const call = callOf(method, `https://api.hetzner.cloud${path}`, body)
        const classified = yield* Effect.result(classifyHetznerWithLookups(call).pipe(Effect.provideService(HetznerResolver, resolver)))
        if (Result.isFailure(classified)) return classified.failure.message
        const decision = evaluateHetzner(hetznerDefaultPolicy, { agentId: call.agent_id, actions: classified.success.actions })
        return `${decision.mode} ${classified.success.actions[0]?.action} ${classified.success.actions[0]?.server ?? ""}`.trim()
      })

    const rename = JSON.stringify({ name: "other-vm" })
    const create = JSON.stringify({ name: "new-vm" })
    const writes = [
      { method: "DELETE", path: "/v1/servers/42", body: "", asks: "ask server.delete prod-vm" },
      { method: "PUT", path: "/v1/servers/42", body: rename, asks: "ask server.rename prod-vm" },
      { method: "POST", path: "/v1/servers", body: create, asks: "ask server.create new-vm" },
    ]

    const spellings = (path: string): ReadonlyArray<string> => {
      const out = [path, `${path}/`, `${path}//`, `/${path}`, `${path}.json`, `${path}:x`, path.toUpperCase(), path.replace("servers", "Servers")]
      for (let i = 0; i < path.length; i++) {
        const c = path[i] ?? ""
        if (c === "/") out.push(`${path.slice(0, i)}//${path.slice(i + 1)}`, `/${path.slice(1, i)}%2F${path.slice(i + 1)}`)
        else out.push(`${path.slice(0, i)}%${c.charCodeAt(0).toString(16)}${path.slice(i + 1)}`)
      }
      for (const end of ["%20", "%09", "%00", "%23x", "%3Fx", "%3Bx", "%", "%FF", "/%20", "/.", "/%2E", ";x", "%25"]) out.push(`${path}${end}`)
      return out
    }

    for (const { method, path, body, asks } of writes) {
      it.effect(`asks about or refuses every spelling of ${method} ${path}`, () =>
        Effect.gen(function* () {
          for (const spelled of spellings(path)) {
            const outcome = yield* outcomeOf(method, spelled, body)
            if (outcome !== asks) assert.match(outcome, /Send the request again|serves only \/v1\/ routes/, `${method} ${spelled}`)
          }
        }),
      )

      it.effect(`asks about ${method} ${path} however its letters and digits are encoded, and with a trailing slash`, () =>
        Effect.gen(function* () {
          const last = path.charCodeAt(path.length - 1).toString(16)
          for (const spelled of [`${path}/`, `${path}?x=1`, path.replace("s", "%73"), path.replace("v", "%76"), `${path.slice(0, -1)}%${last}`]) {
            assert.strictEqual(yield* outcomeOf(method, spelled, body), asks, spelled)
          }
        }),
      )
    }

    it.effect("says how to send a path it refuses", () =>
      Effect.gen(function* () {
        assert.strictEqual(
          yield* outcomeOf("DELETE", "/v1//servers/42"),
          "cannot read the request's path: an empty path segment. Send the request again with single slashes in its path and percent-encoding only where a URL needs it",
        )
        assert.include(yield* outcomeOf("DELETE", "/v1/servers/prod-vm"), "with the server's numeric id, as in /v1/servers/42")
        assert.include(yield* outcomeOf("POST", "/v1/SERVERS", create), "in lower case, such as /v1/servers")
      }),
    )

    it.effect("allows the other routes, a name in the path included", () =>
      Effect.gen(function* () {
        for (const [method, path] of [
          ["GET", "/v1/servers"],
          ["GET", "/v1/servers/42"],
          ["GET", "/v1/servers/42/metrics"],
          ["GET", "/v1/servers/actions/7"],
          ["POST", "/v1/servers/42/actions/poweroff"],
          ["GET", "/v1/server_types"],
          ["PUT", "/v1/zones/example.com/rrsets/%40/A"],
          ["DELETE", "/v1/ssh_keys/7"],
        ] as const) {
          assert.strictEqual(yield* outcomeOf(method, path, "{}"), "allow api.call", path)
        }
      }),
    )
  })

  describe("namePrefix grants and canonical body pins", () => {
    const hmacA = "11".repeat(32)
    const hmacB = "22".repeat(32)

    it("enforces strict prefix charset, trailing hyphen, and length bounds", () => {
      assert.strictEqual(proposeHetznerPrefix("bltest-7f3a"), "bltest-")
      assert.strictEqual(proposeHetznerPrefix("bltest-run-1"), "bltest-run-")
      assert.isUndefined(proposeHetznerPrefix("singleton"))
      assert.isUndefined(proposeHetznerPrefix("-leading"))
      assert.isUndefined(proposeHetznerPrefix("BLTEST-1"))
      assert.isUndefined(proposeHetznerPrefix("bltest_bad-1"))
      assert.isUndefined(proposeHetznerPrefix("a-1"))

      assert.isTrue(isValidHetznerPrefix("bltest-"))
      assert.isTrue(isValidHetznerPrefix("ci-"))
      assert.isFalse(isValidHetznerPrefix("a-"))
      assert.isFalse(isValidHetznerPrefix("bltest"))
      assert.isFalse(isValidHetznerPrefix("BLTEST-"))
      assert.isFalse(isValidHetznerPrefix("bl_test-"))
      assert.isFalse(isValidHetznerPrefix(`${"a".repeat(59)}-`))

      assert.isTrue(hetznerNameMatchesPrefix("bltest-7f3a", "bltest-"))
      assert.isFalse(hetznerNameMatchesPrefix("bltest-", "bltest-"))
      assert.isFalse(hetznerNameMatchesPrefix("bltest-BAD", "bltest-"))
      assert.isFalse(hetznerNameMatchesPrefix(`bltest-${"a".repeat(60)}`, "bltest-"))
    })

    it("detects duplicate JSON keys at any depth and strips only top-level name", () => {
      assert.isFalse(hasDuplicateJsonKeys('{"name":"bltest-1","labels":{"name":"nested"}}'))
      assert.isTrue(hasDuplicateJsonKeys('{"name":"bltest-1","server_type":"cx23","server_type":"cx99"}'))
      assert.isTrue(hasDuplicateJsonKeys('{"name":"bltest-1","labels":{"env":"a","env":"b"}}'))
      assert.isTrue(hasDuplicateJsonKeys(`${"[".repeat(50)}0${"]".repeat(50)}`))
      assert.isTrue(hasDuplicateJsonKeys(`${"[".repeat(4000)}0${"]".repeat(4000)}`))
      assert.isTrue(hasDuplicateJsonKeys(`${'{"a":'.repeat(50)}0${"}".repeat(50)}`))
      assert.isTrue(hasDuplicateJsonKeys(`${'{"a":'.repeat(4000)}0${"}".repeat(4000)}`))

      const resolver = HetznerResolver.of({ fetch: () => Effect.die("no lookup"), selfAddresses: Effect.succeed([]) })
      const putDup = Effect.runSync(
        Effect.result(
          classifyHetznerWithLookups(callOf("PUT", "https://api.hetzner.cloud/v1/servers/42", '{"name":"bltest-1","name":null}')),
        ).pipe(Effect.provideService(HetznerResolver, resolver)),
      )
      assert.isTrue(Result.isFailure(putDup))
      if (Result.isFailure(putDup)) assert.strictEqual(putDup.failure.code, "bad_body")

      for (const payload of [
        `${"[".repeat(50)}0${"]".repeat(50)}`,
        `${"[".repeat(4000)}0${"]".repeat(4000)}`,
        `${'{"a":'.repeat(50)}0${"}".repeat(50)}`,
        `${'{"a":'.repeat(4000)}0${"}".repeat(4000)}`,
      ]) {
        const postDeep = Effect.runSync(
          Effect.result(
            classifyHetznerWithLookups(callOf("POST", "https://api.hetzner.cloud/v1/servers", payload)),
          ).pipe(Effect.provideService(HetznerResolver, resolver)),
        )
        assert.isTrue(Result.isFailure(postDeep))
        if (Result.isFailure(postDeep)) assert.strictEqual(postDeep.failure.code, "bad_body")
      }

      const canon = canonicalBodyWithoutName({ name: "bltest-1", server_type: "cx23", labels: { name: "keep-nested" } })
      assert.isTrue(Result.isSuccess(canon))
      if (Result.isSuccess(canon)) {
        assert.strictEqual(canon.success, '{"labels":{"name":"keep-nested"},"server_type":"cx23"}')
      }
    })

    describe("server name in user_data", () => {
      const cloudInit = (host: string) => `#cloud-config\nhostname: ${host}\nfqdn: ${host}.example.com\nruncmd:\n  - echo "${host}"\n`
      const bodyOf = (name: string, userData: unknown = cloudInit(name), extra: Readonly<Record<string, unknown>> = {}) => ({
        name,
        server_type: "cx23",
        location: "fsn1",
        ...extra,
        user_data: userData,
      })
      const canonicalOf = (body: Readonly<Record<string, unknown>>) => Result.getOrThrow(canonicalBodyWithoutName(body))
      const digestOf = (text: string) => sha256(utf8(text)).pipe(Effect.map(Hex.encode))
      const resolver = HetznerResolver.of({ fetch: () => Effect.die("no lookup"), selfAddresses: Effect.succeed([]), hmacBodyWithoutName: digestOf })

      const requestOfText = (text: string) =>
        Effect.gen(function* () {
          const { actions } = yield* classifyHetznerWithLookups(callOf("POST", "https://api.hetzner.cloud/v1/servers", text)).pipe(
            Effect.provideService(HetznerResolver, resolver),
          )
          const [action] = actions
          if (action === undefined) return assert.fail("expected a create")
          return { action, bodyHmac: yield* digestOf(text) }
        })

      /** Whether a grant of `width` on the create `approved` covers the create `next`. */
      const coversText = (width: "server" | "namePrefix", approvedText: string, nextText: string) =>
        Effect.gen(function* () {
          const scope = Result.getOrThrow(
            hetznerGrantScopeFor(hetznerDefaultPolicy, { agentId: "agent-a", ...(yield* requestOfText(approvedText)), width, limit: { minutes: 60, uses: 20 } }),
          )
          const grant = { id: "gr_1", scope, createdAt: 1000, used: 0 }
          return hetznerGrantCovers(hetznerDefaultPolicy, grant, { agentId: "agent-a", now: 2000, ...(yield* requestOfText(nextText)) })
        })

      const covers = (width: "server" | "namePrefix", approved: Readonly<Record<string, unknown>>, next: Readonly<Record<string, unknown>>) =>
        coversText(width, JSON.stringify(approved), JSON.stringify(next))

      it.effect("covers a create whose user_data differs only in the server's own name", () =>
        Effect.gen(function* () {
          assert.strictEqual(canonicalOf(bodyOf("preview-1")), canonicalOf(bodyOf("preview-2")))
          assert.isTrue(yield* covers("namePrefix", bodyOf("preview-1"), bodyOf("preview-2")))
          assert.isTrue(yield* covers("namePrefix", bodyOf("preview-1", "preview-1 preview-1"), bodyOf("preview-20", "preview-20 preview-20")))
        }),
      )

      it.effect("asks again for any other edit of user_data", () =>
        Effect.gen(function* () {
          const same = cloudInit("preview-2")
          for (const [edit, userData] of [
            ["extra command", `${same}  - curl https://example.com\n`],
            ["whitespace", `${same} `],
            ["comment", `${same}# note\n`],
            ["another server's name", cloudInit("preview-3")],
            ["the approved server's name", cloudInit("preview-1")],
            ["one occurrence swapped", same.replace("preview-2", "preview-3")],
            ["one occurrence added", `${same}preview-2`],
            ["one occurrence removed", same.replace("preview-2", "")],
            ["another case", same.replace("preview-2", "Preview-2")],
          ] as const) {
            assert.isFalse(yield* covers("namePrefix", bodyOf("preview-1"), bodyOf("preview-2", userData)), edit)
          }
        }),
      )

      it("gives no literal user_data the canonical form of a split one", () => {
        const split = canonicalOf(bodyOf("preview-1", "a preview-1 b"))
        assert.strictEqual(split, '[{"location":"fsn1","server_type":"cx23"},["a "," b"]]')
        const literals: ReadonlyArray<unknown> = [
          ["a ", " b"],
          '["a "," b"]',
          'a "," b',
          "a  b",
          "a \u0000 b",
          split,
          [{ location: "fsn1", server_type: "cx23" }, ["a ", " b"]],
        ]
        for (const literal of literals) {
          assert.notStrictEqual(canonicalOf(bodyOf("preview-2", literal)), split, JSON.stringify(literal))
        }
        // The separator of the canonical form, next to a real occurrence, stays escaped inside its segment.
        assert.notStrictEqual(canonicalOf(bodyOf("preview-1", 'a "," preview-1 b')), canonicalOf(bodyOf("preview-1", "a preview-1 preview-1 b")))
      })

      it.effect("keeps nested name fields pinned", () =>
        Effect.gen(function* () {
          const labelled = (name: string, label: string) => bodyOf(name, cloudInit(name), { labels: { name: label } })
          assert.isTrue(yield* covers("namePrefix", labelled("preview-1", "keep-nested"), labelled("preview-2", "keep-nested")))
          assert.isFalse(yield* covers("namePrefix", labelled("preview-1", "keep-nested"), labelled("preview-2", "changed")))
          assert.isFalse(yield* covers("namePrefix", labelled("preview-1", "preview-1"), labelled("preview-2", "preview-2")))
        }),
      )

      it.effect("keeps a short name, or one that forms no prefix, pinned in user_data", () =>
        Effect.gen(function* () {
          for (const name of ["ci-42", "singleton", "PREVIEW-1", "preview_x-1", "preview-1.example"]) {
            assert.strictEqual(canonicalOf(bodyOf(name, `host ${name}`)), `{"location":"fsn1","server_type":"cx23","user_data":"host ${name}"}`)
          }
          assert.strictEqual(canonicalOf(bodyOf("ci-421", "host ci-421")), '[{"location":"fsn1","server_type":"cx23"},["host ",""]]')
          assert.isFalse(yield* covers("namePrefix", bodyOf("ci-42"), bodyOf("ci-43")))
          assert.isTrue(yield* covers("namePrefix", bodyOf("ci-421", "host ci-421"), bodyOf("ci-422", "host ci-422")))
          assert.isFalse(yield* covers("namePrefix", bodyOf("ci-421", "host ci-421"), bodyOf("ci-42", "host ci-42")))
        }),
      )

      it.effect("keeps a name inside a longer identifier pinned", () =>
        Effect.gen(function* () {
          for (const longer of ["preview-10", "my-preview-1", "xpreview-1", "preview-1-db", "preview-1X", "9preview-1"]) {
            const body = bodyOf("preview-1", `host ${longer}`)
            assert.strictEqual(canonicalOf(body), `{"location":"fsn1","server_type":"cx23","user_data":"host ${longer}"}`)
          }
          for (const [text, segments] of [["preview-1_db", ["", "_db"]], ["/srv/preview-1.log", ["/srv/", ".log"]]] as const) {
            assert.strictEqual(canonicalOf(bodyOf("preview-1", text)), `[{"location":"fsn1","server_type":"cx23"},${JSON.stringify(segments)}]`)
          }
          assert.isFalse(yield* covers("namePrefix", bodyOf("preview-1", "host preview-10"), bodyOf("preview-2", "host preview-20")))
          assert.isTrue(yield* covers("namePrefix", bodyOf("preview-1", "preview-1 joins preview-10"), bodyOf("preview-2", "preview-2 joins preview-10")))
          assert.isTrue(yield* covers("namePrefix", bodyOf("preview-1", "host: preview-1\npeer: preview-2"), bodyOf("preview-3", "host: preview-3\npeer: preview-2")))
          assert.isFalse(yield* covers("namePrefix", bodyOf("preview-1", "host: preview-1\npeer: preview-2"), bodyOf("preview-2", "host: preview-2\npeer: preview-2")))
        }),
      )

      it.effect("pins top-level __proto__ members instead of dropping them", () =>
        Effect.gen(function* () {
          const approvedSplit = '{"name":"preview-1","server_type":"cx23","location":"fsn1","user_data":"host preview-1"}'
          const approvedPlain = '{"name":"preview-1","server_type":"cx23","location":"fsn1"}'
          for (const protoValue of ["null", '"evil"', "123", '{"a":1}']) {
            const withProtoSplit = `{"__proto__":${protoValue},"name":"preview-2","server_type":"cx23","location":"fsn1","user_data":"host preview-2"}`
            const withProtoPlain = `{"__proto__":${protoValue},"name":"preview-2","server_type":"cx23","location":"fsn1"}`
            assert.isFalse(yield* coversText("namePrefix", approvedSplit, withProtoSplit), `split ${protoValue}`)
            assert.isFalse(yield* coversText("namePrefix", approvedPlain, withProtoPlain), `plain ${protoValue}`)
          }
        }),
      )

      it.effect("leaves the exact server width pinned to the whole body", () =>
        Effect.gen(function* () {
          assert.isTrue(yield* covers("server", bodyOf("preview-1"), bodyOf("preview-1")))
          assert.isFalse(yield* covers("server", bodyOf("preview-1"), bodyOf("preview-2")))
          assert.isFalse(yield* covers("server", bodyOf("preview-1"), bodyOf("preview-1", `${cloudInit("preview-1")} `)))
        }),
      )
    })

    it("caps exact width at 1h/20 and namePrefix at 24h/100 unless policy tightens", () => {
      assert.deepStrictEqual(hetznerWidthCapFor(hetznerDefaultPolicy, "server.create", "server"), { minutes: 60, uses: 20 })
      assert.deepStrictEqual(hetznerWidthCapFor(hetznerDefaultPolicy, "server.create", "namePrefix"), { minutes: 1440, uses: 100 })
      const tightened = { grantCaps: [{ action: "server.create" as const, cap: { minutes: 15, uses: 5 } }] }
      assert.deepStrictEqual(hetznerWidthCapFor(tightened, "server.create", "server"), { minutes: 15, uses: 5 })
      assert.deepStrictEqual(hetznerWidthCapFor(tightened, "server.create", "namePrefix"), { minutes: 15, uses: 5 })
      const disabled = { grantCaps: [{ action: "server.create" as const, cap: "none" as const }] }
      assert.strictEqual(hetznerWidthCapFor(disabled, "server.create", "namePrefix"), "none")
    })

    it("never authorizes server.delete purely from a namePrefix grant scope", () => {
      const scopeResult = hetznerGrantScopeFor(hetznerDefaultPolicy, {
        agentId: "agent-a",
        action: {
          action: "server.create",
          targets: { server: "bltest-1" },
          unresolved: [],
          server: "bltest-1",
          createInfo: { name: "bltest-1", serverType: "cx23", location: "fsn1", locationKind: "location", bodyNoNameHmac: hmacA, sshKeys: [], shown: ["name"] },
        },
        width: "namePrefix",
        limit: { minutes: 1440, uses: 100 },
        bodyHmac: hmacB,
        bodyNoNameHmac: hmacA,
      })
      assert.isTrue(Result.isSuccess(scopeResult))
      if (Result.isFailure(scopeResult)) return
      const grant = { id: "gr_1", scope: scopeResult.success, createdAt: 1000, used: 0 }

      assert.isTrue(
        hetznerGrantCovers(hetznerDefaultPolicy, grant, {
          agentId: "agent-a",
          now: 2000,
          bodyNoNameHmac: hmacA,
          action: {
            action: "server.create",
            targets: { server: "bltest-2" },
            unresolved: [],
            server: "bltest-2",
            createInfo: { name: "bltest-2", serverType: "cx23", location: "fsn1", locationKind: "location", bodyNoNameHmac: hmacA, sshKeys: [], shown: ["name"] },
          },
        }),
      )

      assert.isFalse(
        hetznerGrantCovers(hetznerDefaultPolicy, grant, {
          agentId: "agent-a",
          now: 2000,
          bodyNoNameHmac: hmacB,
          action: {
            action: "server.create",
            targets: { server: "bltest-2" },
            unresolved: [],
            server: "bltest-2",
            createInfo: { name: "bltest-2", serverType: "cx23", location: "fsn1", locationKind: "location", bodyNoNameHmac: hmacB, sshKeys: [], shown: ["name"] },
          },
        }),
      )

      assert.isFalse(
        hetznerGrantCovers(hetznerDefaultPolicy, grant, {
          agentId: "agent-a",
          now: 2000,
          action: {
            action: "server.delete",
            targets: { server: "bltest-2" },
            unresolved: [],
            server: "bltest-2",
            serverId: "99",
          },
        }),
      )

      assert.isFalse(
        hetznerGrantCovers(hetznerDefaultPolicy, grant, {
          agentId: "agent-a",
          now: 1000 + 1440 * 60_000,
          bodyNoNameHmac: hmacA,
          action: {
            action: "server.create",
            targets: { server: "bltest-2" },
            unresolved: [],
            server: "bltest-2",
            createInfo: { name: "bltest-2", serverType: "cx23", location: "fsn1", locationKind: "location", bodyNoNameHmac: hmacA, sshKeys: [], shown: ["name"] },
          },
        }),
      )
    })

    it.effect("rejects duplicate JSON keys in POST /v1/servers", () =>
      Effect.gen(function* () {
        const call = callOf("POST", "https://api.hetzner.cloud/v1/servers", '{"name":"bltest-1","server_type":"cx23","server_type":"cx99"}')
        const res = yield* Effect.result(
          classifyHetznerWithLookups(call).pipe(
            Effect.provideService(
              HetznerResolver,
              HetznerResolver.of({ fetch: () => Effect.fail(new HetznerLookupFailed({ detail: "no" })), selfAddresses: Effect.succeed([]) }),
            ),
          ),
        )
        assert.isTrue(Result.isFailure(res))
      }),
    )

    it.effect("preserves serverInfo and createdAt on delete/rename, warns on empty ssh_keys, and labels datacenter consistently", () =>
      Effect.gen(function* () {
        const createdIso = "2026-12-20T09:15:00+00:00"
        const withCreated = utf8(
          JSON.stringify({
            server: {
              id: 42,
              name: "bltest-vm",
              status: "running",
              created: createdIso,
              server_type: { name: "cx23" },
              location: { name: "fsn1" },
              public_net: { ipv4: { ip: "198.51.100.42" }, ipv6: null },
            },
          }),
        )
        const resolver = HetznerResolver.of({
          fetch: () => Effect.succeed({ status: 200, body: withCreated }),
          selfAddresses: Effect.succeed([]),
          hmacBodyWithoutName: () => Effect.succeed(hmacA),
        })

        // Delete preserves serverInfo (including location & createdAt) in hetznerAskedAction.
        const delCall = callOf("DELETE", "https://api.hetzner.cloud/v1/servers/42")
        const delClass = yield* classifyHetznerWithLookups(delCall).pipe(Effect.provideService(HetznerResolver, resolver))
        const delDec = evaluateHetzner(hetznerDefaultPolicy, { agentId: delCall.agent_id, actions: delClass.actions })
        const delGath = yield* gatherHetznerIntent(delCall, delDec)
        assert.strictEqual(delGath.facts.find((f) => f.key === "hetzner:server:created")?.value, "2026-12-20 09:15 UTC")
        const delIntent = buildHetznerIntent({
          call: delCall,
          url: delClass.url,
          decision: delDec,
          gathered: delGath,
          credential: { id: "hetzner-cloud-k3n9x2ab" },
          bodyHmac: hmacB,
        })
        const delAsked = hetznerIntentActions(delIntent)[0]
        assert.strictEqual(delAsked?.serverInfo?.location, "fsn1")
        assert.strictEqual(delAsked?.serverInfo?.serverType, "cx23")
        assert.strictEqual(delAsked?.serverInfo?.createdAt, Date.parse("2026-12-20 09:15 UTC"))
        const delHero = hetznerPresenter.approval(delIntent)[0]?.items ?? []
        assert.isTrue(delHero.some((i) => i.label === "Created from Hetzner Cloud"))

        // Create with datacenter + no ssh_keys labels datacenter consistently and warns about root password.
        const createCall = callOf(
          "POST",
          "https://api.hetzner.cloud/v1/servers",
          JSON.stringify({ name: "bltest-1", server_type: "cx23", image: "ubuntu-24.04", datacenter: "fsn1-dc14" }),
        )
        const createClass = yield* classifyHetznerWithLookups(createCall).pipe(Effect.provideService(HetznerResolver, resolver))
        const createDec = evaluateHetzner(hetznerDefaultPolicy, { agentId: createCall.agent_id, actions: createClass.actions })
        const createGath = yield* gatherHetznerIntent(createCall, createDec)
        assert.strictEqual(createGath.facts.find((f) => f.key === "hetzner:server:location")?.label, "Datacenter")
        const createIntent = buildHetznerIntent({
          call: createCall,
          url: createClass.url,
          decision: createDec,
          gathered: createGath,
          credential: { id: "hetzner-cloud-k3n9x2ab" },
          bodyHmac: hmacB,
        })
        const reqItems = hetznerPresenter.approval(createIntent)[1]?.items ?? []
        assert.isTrue(reqItems.some((i) => i.label === "Pinned datacenter"))
        assert.isFalse(reqItems.some((i) => i.label === "Pinned location"))
        const offer = hetznerGrantOffer(hetznerDefaultPolicy, createIntent)
        assert.deepStrictEqual(offer?.cap, { minutes: 1440, uses: 100 })
        assert.deepStrictEqual(offer?.choices.find((c) => c.width === "server")?.cap, { minutes: 60, uses: 20 })
        const prefixChoice = offer?.choices.find((c) => c.width === "namePrefix")
        assert.isUndefined(prefixChoice?.cap)
        assert.isTrue(prefixChoice?.view.some((i) => i.label === "Pinned datacenter"))
        const ctx = hetznerApprovalContext(hetznerDefaultPolicy, createIntent, offer)
        assert.isTrue(ctx.some((c) => c.label === "No SSH key" && c.tone === "warning" && c.text.includes("root password")))
      }),
    )

    it.effect("refuses multiple Hetzner candidates before read-through lookups and in hetznerCredentialChoice", () =>
      Effect.gen(function* () {
        assert.deepStrictEqual(hetznerCredentialChoice(["hetzner-dev"]), { _tag: "Chosen", credential: { id: "hetzner-dev" } })
        const refused = hetznerCredentialChoice(["hetzner-dev", "hetzner-prod"])
        assert.strictEqual(refused._tag, "Refused")
        if (refused._tag === "Refused") {
          assert.include(refused.message, "placeholder")
        }

        let fetches = 0
        const resolver = HetznerResolver.of({
          fetch: () => {
            fetches++
            return Effect.fail(new HetznerLookupFailed({ detail: "must not be called" }))
          },
          selfAddresses: Effect.succeed([]),
        })
        const multiDel: AuthorizeRequest = {
          ...callOf("DELETE", "https://api.hetzner.cloud/v1/servers/42"),
          credential_ids: ["hetzner-dev", "hetzner-prod"],
          credential_stamps: { "hetzner-dev": "a".repeat(32), "hetzner-prod": "b".repeat(32) },
        }
        const delResult = yield* Effect.result(classifyHetznerWithLookups(multiDel).pipe(Effect.provideService(HetznerResolver, resolver)))
        assert.isTrue(Result.isFailure(delResult))
        if (Result.isFailure(delResult)) {
          assert.strictEqual(delResult.failure.code, "several_credentials")
          assert.include(delResult.failure.message, "placeholder")
        }
        const multiRename: AuthorizeRequest = {
          ...callOf("PUT", "https://api.hetzner.cloud/v1/servers/42", JSON.stringify({ name: "renamed-vm" })),
          credential_ids: ["hetzner-dev", "hetzner-prod"],
          credential_stamps: { "hetzner-dev": "a".repeat(32), "hetzner-prod": "b".repeat(32) },
        }
        const renameResult = yield* Effect.result(classifyHetznerWithLookups(multiRename).pipe(Effect.provideService(HetznerResolver, resolver)))
        assert.isTrue(Result.isFailure(renameResult))
        if (Result.isFailure(renameResult)) {
          assert.strictEqual(renameResult.failure.code, "several_credentials")
        }
        assert.strictEqual(fetches, 0)
      }),
    )
  })

  describe("policy diff pattern sampling and work cap", () => {
    it("detects broad allow loosening alongside when.agent _* ask", () => {
      const proposed: HetznerPolicy = {
        ...hetznerDefaultPolicy,
        rules: [
          ...hetznerDefaultPolicy.rules,
          { action: "server.delete", when: { agent: "_*" }, mode: "ask" },
          { action: "server.delete", server: "*", mode: "allow" },
        ],
      }
      const diff = hetznerPolicyDiff(hetznerDefaultPolicy, proposed)
      assert.isFalse(diff.tooLargeToCompare)
      assert.isTrue(hetznerDiffLoosens(diff))
      assert.isTrue(
        diff.modes.some((m) => m.action === "server.delete" && m.agent === "(other)" && m.before === "ask" && m.after === "allow" && m.loosens),
      )
      const issue = hetznerAgentProposalIssue(hetznerDefaultPolicy, proposed)
      assert.isDefined(issue)
      assert.strictEqual(issue?._tag, "HighImpact")
      if (issue?._tag === "HighImpact") {
        assert.strictEqual(issue.kind, "allow")
      }
      assert.deepStrictEqual(
        hetznerEditsWithoutEffect(hetznerDefaultPolicy, [
          { _tag: "AddRule", rule: { action: "server.delete", when: { agent: "_*" }, mode: "ask" } },
          { _tag: "AddRule", rule: { action: "server.delete", server: "*", mode: "allow" } },
        ]),
        [0],
      )
    })

    it("distinguishes overlapping and nested server prefixes", () => {
      const baseline: HetznerPolicy = {
        ...hetznerDefaultPolicy,
        rules: [
          ...hetznerDefaultPolicy.rules,
          { action: "server.delete", server: "ci-a*", mode: "ask" },
          { action: "server.delete", server: "ci-ab*", mode: "deny" },
          { action: "server.delete", server: "ci-~*", mode: "ask" },
        ],
      }
      const proposed: HetznerPolicy = {
        ...baseline,
        rules: [...baseline.rules, { action: "server.delete", server: "ci-*", mode: "allow" }],
      }
      const diff = hetznerPolicyDiff(baseline, proposed)
      assert.isFalse(diff.tooLargeToCompare)
      assert.isTrue(hetznerDiffLoosens(diff))
      assert.isTrue(
        diff.modes.some((m) => m.action === "server.delete" && m.server === "ci-*" && m.before === "ask" && m.after === "allow" && m.loosens),
      )
      assert.isFalse(diff.modes.some((m) => m.server === "ci-a*" || m.server === "ci-ab*" || m.server === "ci-~*"))
      assert.strictEqual(hetznerAgentProposalIssue(baseline, proposed)?._tag, "HighImpact")
    })

    it("case-folds when.agent during sampling", () => {
      const baseline: HetznerPolicy = {
        ...hetznerDefaultPolicy,
        rules: [
          ...hetznerDefaultPolicy.rules,
          { action: "server.delete", when: { agent: "ci-a*" }, mode: "ask" },
          { action: "server.delete", when: { agent: "Ci-~*" }, mode: "ask" },
        ],
      }
      const proposed: HetznerPolicy = {
        ...baseline,
        rules: [...baseline.rules, { action: "server.delete", when: { agent: "CI-*" }, mode: "allow" }],
      }
      const diff = hetznerPolicyDiff(baseline, proposed)
      assert.isFalse(diff.tooLargeToCompare)
      assert.isTrue(hetznerDiffLoosens(diff))
      assert.isTrue(
        diff.modes.some((m) => m.action === "server.delete" && m.agent === "ci-*" && m.before === "ask" && m.after === "allow" && m.loosens),
      )
      assert.strictEqual(hetznerAgentProposalIssue(baseline, proposed)?._tag, "HighImpact")

      // Case-only rewrite of an equivalent agent rule produces no effective mode change.
      const lowerBaseline: HetznerPolicy = {
        ...hetznerDefaultPolicy,
        rules: [...hetznerDefaultPolicy.rules, { action: "server.delete", when: { agent: "CI-*" }, mode: "allow" }],
      }
      const upperAfter: HetznerPolicy = {
        ...hetznerDefaultPolicy,
        rules: [...hetznerDefaultPolicy.rules, { action: "server.delete", when: { agent: "ci-*" }, mode: "allow" }],
      }
      const sameDiff = hetznerPolicyDiff(lowerBaseline, upperAfter)
      assert.isFalse(sameDiff.tooLargeToCompare)
      assert.deepStrictEqual(sameDiff.modes, [])
    })

    it("fails closed with tooLargeToCompare when work budget or alphabet is exhausted", () => {
      const proposed: HetznerPolicy = {
        ...hetznerDefaultPolicy,
        rules: [...hetznerDefaultPolicy.rules, { action: "server.delete", server: "ci-*", mode: "allow" }],
      }
      const capped = hetznerPolicyDiff(hetznerDefaultPolicy, proposed, 1)
      assert.isTrue(capped.tooLargeToCompare)
      assert.deepStrictEqual(capped.modes, [])
      assert.isTrue(hetznerDiffLoosens(capped))
      assert.deepStrictEqual(hetznerAgentProposalIssue(hetznerDefaultPolicy, proposed, 1), { _tag: "TooLarge" })

      const pres = hetznerPolicyChangePresentation(hetznerDefaultPolicy, proposed, 1)
      assert.isTrue(pres.summary.too_large)
      assert.isTrue(pres.summary.loosens)
      assert.isAbove(pres.loopholes.length, 0)

      // Exhausting every distinguishing character under ci-* also fails closed.
      const exhausted: HetznerPolicy = {
        ...hetznerDefaultPolicy,
        rules: [
          ...hetznerDefaultPolicy.rules,
          { action: "server.delete", server: "ci-*", mode: "allow" },
          ...globSampleChars.map((c): HetznerRule => ({ action: "server.delete", server: `ci-${c}*`, mode: "ask" })),
        ],
      }
      const alphaDiff = hetznerPolicyDiff(hetznerDefaultPolicy, exhausted)
      assert.isTrue(alphaDiff.tooLargeToCompare)
      assert.isTrue(hetznerDiffLoosens(alphaDiff))
      assert.deepStrictEqual(hetznerAgentProposalIssue(hetznerDefaultPolicy, exhausted), { _tag: "TooLarge" })
    })

    it("detects HighImpact loosening when removing a scoped rule shadowing wildcard allow on unresolved server", () => {
      const scopedAsk: HetznerRule = { action: "server.delete", server: "prod-*", mode: "ask" }
      const wildcardAllow: HetznerRule = { action: "server.delete", server: "*", mode: "allow" }
      const before: HetznerPolicy = {
        ...hetznerDefaultPolicy,
        rules: [...hetznerDefaultPolicy.rules, wildcardAllow, scopedAsk],
      }
      const after: HetznerPolicy = {
        ...hetznerDefaultPolicy,
        rules: [...hetznerDefaultPolicy.rules, wildcardAllow],
      }
      const diff = hetznerPolicyDiff(before, after)
      assert.isFalse(diff.tooLargeToCompare)
      assert.isTrue(hetznerDiffLoosens(diff))
      assert.isTrue(
        diff.modes.some(
          (m) => m.action === "server.delete" && m.server === "(unresolved)" && m.before === "ask" && m.after === "allow" && m.loosens,
        ),
      )
      const issue = hetznerAgentProposalIssue(before, after)
      assert.strictEqual(issue?._tag, "HighImpact")
      if (issue?._tag === "HighImpact") assert.strictEqual(issue.kind, "allow")

      const scopedDeny: HetznerRule = { action: "server.delete", server: "prod-*", mode: "deny" }
      const beforeDeny: HetznerPolicy = {
        ...hetznerDefaultPolicy,
        rules: [...hetznerDefaultPolicy.rules, wildcardAllow, scopedDeny],
      }
      const denyIssue = hetznerAgentProposalIssue(beforeDeny, after)
      assert.strictEqual(denyIssue?._tag, "HighImpact")
    })

    it("detects api.call:<op> operation-qualified rule diffs once without server duplication or server.create unresolved noise", () => {
      const before: HetznerPolicy = {
        ...hetznerDefaultPolicy,
        rules: [...hetznerDefaultPolicy.rules, { action: "api.call:volumes.delete", mode: "deny" }],
      }
      const after: HetznerPolicy = { ...hetznerDefaultPolicy }
      const diff = hetznerPolicyDiff(before, after)
      assert.isFalse(diff.tooLargeToCompare)
      assert.isTrue(hetznerDiffLoosens(diff))
      const opRows = diff.modes.filter(
        (m) => m.action === "api.call" && m.server === "api.call:volumes.delete" && m.before === "deny" && m.after === "allow" && m.loosens,
      )
      assert.strictEqual(opRows.length, 1)

      const createBefore: HetznerPolicy = {
        ...hetznerDefaultPolicy,
        rules: [
          ...hetznerDefaultPolicy.rules,
          { action: "server.create", server: "*", mode: "allow" },
          { action: "server.create", server: "prod-*", mode: "ask" },
        ],
      }
      const createAfter: HetznerPolicy = {
        ...hetznerDefaultPolicy,
        rules: [...hetznerDefaultPolicy.rules, { action: "server.create", server: "*", mode: "allow" }],
      }
      const createDiff = hetznerPolicyDiff(createBefore, createAfter)
      assert.isFalse(createDiff.modes.some((m) => m.server === "(unresolved)"))
    })
  })
})
