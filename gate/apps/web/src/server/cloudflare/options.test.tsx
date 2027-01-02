// The approval options of a Cloudflare approval (docs/design/gate-parity.md
// G1 to G3): a D1 query's page offers this request, queries on the database
// until a time, and from now on on the database or the account; the grant
// picked there lets the next query through; "from now on" signs a version
// that settles the waiting query.
import { assert, beforeEach, describe, it } from "@effect/vitest"
import { canonicalJson, renderBounds, sentenceText, unshownKey, wholeBody } from "@scro/core"
import { CloudflareGrantScope } from "@scro/core/cloudflare"
import { Effect, Fiber, Option, Result, Schema } from "effect"
import { SqlClient } from "effect/sql"
import { renderToStaticMarkup } from "react-dom/server"
import { A, digest, form, formHeaders, metadata, module, R2, uploadId, Z, zone } from "../../../../../packages/core/src/cloudflare/requests.fixture"
import { cloudflareCall, testCloudflare, testCloudflareGate, withCloudflareGate } from "../../../test/cloudflare-gate"
import { approvalDetail, approve, newAuthenticator, pendingApprovals, setUp, signDraft, TestBrowser, TestWorld, worldLayer } from "../../../test/harness"
import { GateApprovalDeciding } from "../../components/GateApprovalView"
import { pickOnce } from "../../ui-flows/approval"
import { type ApprovalDetail, StopAskingReply } from "../../lib/approval-api"
import { chooseRoute, stopAskingRoute } from "../approvals/handlers"
import { handlerFor } from "../authorize/flow"
import { cloudflareStateJson, cloudflareStores } from "./pages"

const flow = handlerFor(testCloudflareGate)
const layer = () => worldLayer(new TestWorld(), undefined, withCloudflareGate)

const decide = (sql: string, db = "xxxx-db") =>
  Effect.gen(function* () {
    const call = cloudflareCall({ method: "POST", url: `${A}/d1/database/${db}/query`, body: { sql } })
    const { outcome } = yield* flow.decide(call, new AbortController().signal)
    return yield* flow.answer(call, outcome)
  })

const account = A.slice(A.lastIndexOf("/") + 1)

const signedIn = Effect.gen(function* () {
  const browser = new TestBrowser()
  const phone = newAuthenticator()
  assert.strictEqual((yield* setUp(browser, phone)).status, 200)
  return { browser, phone }
})

const noop = () => undefined

describe("a Cloudflare approval's options", () => {
  beforeEach(() => testCloudflare.reset())

  it.effect("offers this request, D1 queries on the database until a time, and from now on there or on the account; the page shows them", () =>
    Effect.gen(function* () {
      const { browser } = yield* signedIn
      yield* Effect.forkChild(decide("SELECT 1"))
      const [id = ""] = yield* pendingApprovals(browser)
      const detail = yield* approvalDetail(browser, id)
      const { options } = detail
      assert.strictEqual(options?.once, "This request only")
      assert.deepStrictEqual(
        options?.forAWhile?.widths.map((w) => [w.key, w.chip, w.reach]),
        [
          ["exact", "This operation", "do d1.query (d1-query-database) on d1/xxxx-db"],
          ["anyOperation", "Any operation", "do d1.query (any operation) on d1/xxxx-db"],
          ["anyResource", "Any D1 database", `do d1.query (any operation) on any D1 database in account ${account}`],
        ],
      )
      assert.deepStrictEqual([options?.forAWhile?.durations, options?.forAWhile?.uses, options?.forAWhile?.preselected], [[60, 15], 100, null])
      assert.deepStrictEqual(
        options?.stopAsking?.reaches.map((r) => [r.reach, r.chip, r.sentence, r.highImpact]),
        [
          [
            "resource",
            "the D1 database xxxx-db",
            `Changes your policy: every agent, not only laptop, may do d1.query on d1/xxxx-db in account ${account} until you change it back.`,
            false,
          ],
          ["account", "whole account", `Changes your policy: every agent, not only laptop, may do d1.query on anything in account ${account} until you change it back.`, false],
        ],
      )
      const html = renderToStaticMarkup(
        <GateApprovalDeciding detail={detail} busy={false} error={null} onApprove={noop} onDeny={noop} onLiftBlock={noop} pick={pickOnce} onPick={noop} />,
      )
      assert.match(html, /<option value="0" selected="">just once<\/option>/)
      assert.include(html, ">from now on (")
      assert.notInclude(html, "allow later")
    }).pipe(Effect.provide(layer())),
  )

  it.effect("offers an R2 part this request or the parts of its upload, and no rule; the grant covers the next part of that upload alone", () =>
    Effect.gen(function* () {
      const { browser, phone } = yield* signedIn
      const part = (n: number, upload = uploadId) => {
        const call = cloudflareCall({ method: "PUT", url: `${R2}/assets/big.iso?partNumber=${n}&uploadId=${upload}`, streamed: true, headers: { "x-amz-content-sha256": digest } })
        return Effect.flatMap(flow.decide(call, new AbortController().signal), ({ outcome }) => flow.answer(call, outcome))
      }
      const held = yield* Effect.forkChild(part(1))
      const [id = ""] = yield* pendingApprovals(browser)
      const { options } = yield* approvalDetail(browser, id)
      assert.deepStrictEqual(
        options?.forAWhile?.widths.map((w) => [w.key, w.chip, w.parts === undefined ? undefined : sentenceText(w.parts), w.scopeDetail]),
        [["exact", "This upload", "upload parts to the R2 bucket default/assets (object big.iso)", "Covers every part of this one upload, whatever its bytes."]],
      )
      assert.deepStrictEqual([options?.forAWhile?.preselected?.key, options?.forAWhile?.uses, options?.stopAsking?.reaches ?? []], ["exact", 1000, []])
      assert.strictEqual((yield* approve(browser, phone, id, { minutes: 60, uses: 1000, width: "exact" })).status, 200)
      assert.strictEqual((yield* Fiber.join(held)).decision, "allow")
      assert.strictEqual((yield* part(2)).decision, "allow")
      yield* Effect.forkChild(part(2, "another-upload"))
      assert.strictEqual((yield* pendingApprovals(browser)).length, 1)
    }).pipe(Effect.provide(layer())),
  )

  it.effect("the grant picked on the page lets the next query on the database through", () =>
    Effect.gen(function* () {
      const { browser, phone } = yield* signedIn
      const held = yield* Effect.forkChild(decide("CREATE TABLE IF NOT EXISTS d1_migrations (id INTEGER)"))
      const [id = ""] = yield* pendingApprovals(browser)
      const chosen = { width: "anyOperation", minutes: 60 }
      assert.strictEqual((yield* browser.post(chooseRoute, "/api/approvals/choose", { approvalId: id, chosen })).status, 200)
      assert.strictEqual((yield* approve(browser, phone, id, { minutes: 60, uses: 100, width: "anyOperation" })).status, 200)
      assert.strictEqual((yield* Fiber.join(held)).decision, "allow")
      assert.strictEqual((yield* decide("SELECT * FROM d1_migrations ORDER BY id")).decision, "allow")
    }).pipe(Effect.provide(layer())),
  )

  it.effect("from now on on the database signs a version that settles the waiting query and lets later ones through", () =>
    Effect.gen(function* () {
      const { browser, phone } = yield* signedIn
      const held = yield* Effect.forkChild(decide("SELECT 1", "yyyy-db"))
      const [id = ""] = yield* pendingApprovals(browser)
      const reply = yield* browser.post(stopAskingRoute, "/api/approvals/stop-asking", { approvalId: id, reach: "resource" })
      assert.strictEqual(reply.status, 200)
      const review = Schema.decodeUnknownSync(StopAskingReply)(reply.body)
      assert.isFalse(review.highImpact)
      assert.strictEqual((yield* signDraft(phone, reply, true)).status, 200)
      assert.strictEqual((yield* Fiber.join(held)).decision, "allow")
      const settled = yield* approvalDetail(browser, id)
      assert.strictEqual(settled.status, "settled")
      assert.strictEqual((yield* decide("SELECT 2", "yyyy-db")).decision, "allow")
      // Another database still asks.
      yield* Effect.forkChild(decide("SELECT 1", "zzzz-db"))
      assert.strictEqual((yield* pendingApprovals(browser)).length, 1)
    }).pipe(Effect.provide(layer())),
  )

  const zoneWidths = [
    [
      "a DNS record",
      { method: "POST", url: `${Z}/dns_records`, body: { name: "pr-12.example.com", type: "A", content: "198.51.100.4" } },
      [
        ["recordPrefix", "pr-*", "do dns.record_write (any operation) on any DNS name starting with pr- (example.com) of type A", "write any DNS name starting with pr- (example.com) of type A", undefined],
        ["anyInZone", "Any A record", "do dns.record_write (any operation) on any DNS record in zone example.com of type A", "write any DNS record in zone example.com of type A", "warning"],
      ],
    ],
    [
      "a security setting",
      { method: "PATCH", url: `${Z}/settings/ssl`, body: { value: "strict" } },
      [["anyInZone", "All security settings and rulesets", "do security.write (any operation) on every security setting and ruleset in zone example.com", "manage every security setting and ruleset in zone example.com", "warning"]],
    ],
    [
      "another zone setting",
      { method: "PATCH", url: `${Z}/settings/brotli`, body: { value: "on" } },
      [["anyInZone", "Any zone setting", "do zone.settings_write (any operation) on any zone setting in zone example.com", "change any zone setting in zone example.com", "warning"]],
    ],
    [
      "a ruleset",
      { method: "PATCH", url: `${Z}/rulesets/rs_1/rules/r_1`, body: { enabled: false } },
      [["anyInZone", "All security settings and rulesets", "do security.write (any operation) on every security setting and ruleset in zone example.com", "manage every security setting and ruleset in zone example.com", "warning"]],
    ],
  ] as const
  for (const [what, sent, expected] of zoneWidths) {
    it.effect(`says how far each wider grant on ${what} reaches in its zone`, () =>
      Effect.gen(function* () {
        const { browser } = yield* signedIn
        yield* Effect.forkChild(flow.decide(cloudflareCall(sent), new AbortController().signal))
        const [id = ""] = yield* pendingApprovals(browser)
        const { options } = yield* approvalDetail(browser, id)
        assert.deepStrictEqual(
          options?.forAWhile?.widths.slice(2).map((w) => [w.key, w.chip, w.reach, sentenceText(w.parts ?? []), w.tone]),
          expected.map((row) => [...row]),
        )
      }).pipe(Effect.provide(layer())),
    )
  }

  it.effect("says how far the wider grant on a DNS setting reaches, and its cap", () =>
    Effect.gen(function* () {
      const { browser } = yield* signedIn
      yield* Effect.forkChild(flow.decide(cloudflareCall({ method: "PATCH", url: `${Z}/dnssec`, body: { status: "disabled" } }), new AbortController().signal))
      const [id = ""] = yield* pendingApprovals(browser)
      const { options } = yield* approvalDetail(browser, id)
      assert.deepStrictEqual(
        options?.forAWhile?.widths.slice(1).map((w) => [w.key, w.chip, w.reach, sentenceText(w.parts ?? []), w.tone, w.cap]),
        [["anyInZone", "Any DNS setting", "do dns.settings_write (any operation) on any DNS setting in zone example.com", "change any DNS setting in zone example.com", "warning", { minutes: 15, uses: 5 }]],
      )
    }).pipe(Effect.provide(layer())),
  )

  it.effect("#223: exposes ruleset_phase resource chips and grant options on approval detail", () =>
    Effect.gen(function* () {
      const { browser } = yield* signedIn
      const rulesetCall = cloudflareCall({ method: "PUT", url: `${Z}/rulesets/phases/http_request_firewall_custom/entrypoint`, body: { rules: [] } })
      yield* Effect.forkChild(flow.decide(rulesetCall, new AbortController().signal))
      const [rulesetId = ""] = yield* pendingApprovals(browser)
      const rulesetDetail = yield* approvalDetail(browser, rulesetId)
      assert.isTrue((rulesetDetail.targetChips ?? []).some((c) => c.label === "Resource" && c.text === "ruleset-phase/http_request_firewall_custom"))
      assert.isTrue((rulesetDetail.targetChips ?? []).some((c) => c.label === "Zone" && c.text === "example.com"))
      assert.deepStrictEqual(
        rulesetDetail.options?.forAWhile?.widths.map((w) => w.key),
        ["exact", "anyOperation", "anyInZone"],
      )
      assert.strictEqual(
        rulesetDetail.options?.forAWhile?.widths.find((w) => w.key === "exact")?.reach,
        "do security.write (updateZoneEntrypointRuleset) on ruleset-phase/http_request_firewall_custom (example.com)",
      )
    }).pipe(Effect.provide(layer())),
  )

  it.effect("#223: omits verified zone chips and stopAsking drafts on unverified zone_name workers/domains calls", () =>
    Effect.gen(function* () {
      const { browser } = yield* signedIn
      const domainCall = cloudflareCall({
        method: "PUT",
        url: `${A}/workers/domains`,
        body: { zone_name: "example.com", hostname: "api.example.com" },
      })
      yield* Effect.forkChild(flow.decide(domainCall, new AbortController().signal))
      const [domainId = ""] = yield* pendingApprovals(browser)
      const domainDetail = yield* approvalDetail(browser, domainId)
      assert.isFalse((domainDetail.targetChips ?? []).some((c) => c.label === "Zone"))
      assert.isNull(domainDetail.options)
      assert.include(domainDetail.summary, "unverified zone example.com")
    }).pipe(Effect.provide(layer())),
  )

  it.effect("#330: keeps zone unverified on PUT /workers/domains with service + zone_name only", () =>
    Effect.gen(function* () {
      const { browser } = yield* signedIn
      const domainCall = cloudflareCall({
        method: "PUT",
        url: `${A}/workers/domains`,
        body: { zone_name: "example.com", hostname: "api.example.com", service: "api-worker" },
      })
      yield* Effect.forkChild(flow.decide(domainCall, new AbortController().signal))
      const [domainId = ""] = yield* pendingApprovals(browser)
      const domainDetail = yield* approvalDetail(browser, domainId)
      assert.isFalse((domainDetail.targetChips ?? []).some((c) => c.label === "Zone"))
      assert.isTrue((domainDetail.targetChips ?? []).some((c) => c.label === "Resource" && c.text === "worker/api-worker"))
      assert.strictEqual(domainDetail.summary, "worker.route_write on worker/api-worker (example.com, unverified)")
      const anyWidth = domainDetail.options?.forAWhile?.widths.find((w) => w.key === "anyOperation")
      assert.isDefined(anyWidth)
      assert.notInclude((anyWidth?.parts ?? []).map((p) => p.text).join(""), "example.com")
      assert.include((anyWidth?.parts ?? []).map((p) => p.text).join(""), "on any zone")
      assert.notInclude(anyWidth?.reach ?? "", "example.com")
      assert.include(anyWidth?.reach ?? "", "on any zone")
      const reaches = domainDetail.options?.stopAsking?.reaches ?? []
      assert.lengthOf(reaches, 2)
      for (const reach of reaches) {
        assert.include(reach.sentence, "any zone")
      }
    }).pipe(Effect.provide(layer())),
  )

  it.effect("#223: includes recordType in DNS record_write anyOperation options and sentence parts", () =>
    Effect.gen(function* () {
      const { browser } = yield* signedIn
      const dnsCall = cloudflareCall({
        method: "POST",
        url: `${Z}/dns_records`,
        body: { name: "preview.example.com", type: "A", content: "198.51.100.4", proxied: true },
      })
      yield* Effect.forkChild(flow.decide(dnsCall, new AbortController().signal))
      const [dnsId = ""] = yield* pendingApprovals(browser)
      const dnsDetail = yield* approvalDetail(browser, dnsId)
      const dnsAny = dnsDetail.options?.forAWhile?.widths.find((w) => w.key === "anyOperation")
      assert.strictEqual(dnsAny?.reach, "do dns.record_write (any operation) on record/preview.example.com (example.com) of type A")
      assert.include((dnsAny?.parts ?? []).map((p) => p.text).join(""), "of type A")
    }).pipe(Effect.provide(layer())),
  )

  it.effect("#223: omits unverified zone text from account-level Worker route grant sentence parts", () =>
    Effect.gen(function* () {
      const { browser } = yield* signedIn
      const routeCall = cloudflareCall({
        method: "PUT",
        url: `${A}/workers/scripts/api/routes`,
        body: [{ pattern: "api.staging.example.com/*", zone_name: "staging.example.com" }],
      })
      yield* Effect.forkChild(flow.decide(routeCall, new AbortController().signal))
      const [id = ""] = yield* pendingApprovals(browser)
      const detail = yield* approvalDetail(browser, id)
      const anyWidth = detail.options?.forAWhile?.widths.find((w) => w.key === "anyOperation")
      const sentence = (anyWidth?.parts ?? []).map((p) => p.text).join("")
      assert.include(sentence, "the Worker api")
      assert.include(sentence, "on any zone")
      assert.notInclude(sentence, "staging.example.com")
    }).pipe(Effect.provide(layer())),
  )

  it.effect("#223: decodes pre-PR DNS anyOperation approval rows lacking targets.recordType without crashing makeApprovalStore", () =>
    Effect.gen(function* () {
      const legacyGrant = {
        agentId: "laptop",
        action: "dns.record_write",
        width: "anyOperation",
        targets: { account, zoneId: zone, zone: "example.com", resource: "record/preview.example.com" },
        limit: { minutes: 60, uses: 20 },
      }
      // Live grant schema stays strictly fail-closed on legacy DNS anyOperation grants without recordType.
      assert.isTrue(Result.isFailure(Schema.decodeUnknownResult(CloudflareGrantScope)(legacyGrant)))

      const consumedJson = JSON.stringify({ _tag: "Consumed", createdAt: 1000, approvedAt: 2000, consumedAt: 3000, grant: legacyGrant })
      const approvedJson = JSON.stringify({ _tag: "Approved", createdAt: 1000, approvedAt: 2000, grant: legacyGrant })
      const decodedConsumed = Schema.decodeUnknownSync(cloudflareStateJson)(consumedJson)
      const decodedApproved = Schema.decodeUnknownSync(cloudflareStateJson)(approvedJson)
      assert.deepStrictEqual(decodedConsumed, { _tag: "Consumed", createdAt: 1000, approvedAt: 2000, consumedAt: 3000, grant: null })
      assert.deepStrictEqual(decodedApproved, { _tag: "Approved", createdAt: 1000, approvedAt: 2000, grant: null })

      // Verify SQLite queries on makeApprovalStore (listByAgent, lastApproved, listApproved) survive pre-PR rows.
      const sql = yield* SqlClient.SqlClient
      const store = yield* cloudflareStores.approvals
      const intentResult = canonicalJson({
        version: 3,
        agentId: "laptop",
        credential: { id: "cloudflare-main" },
        request: {
          method: "POST",
          url: `${Z}/dns_records`,
          sentUrl: `${Z}/dns_records`,
          bodyHmac: "1".repeat(64),
          bodyTruncated: false,
          operationId: "dns-records-for-a-zone-create-dns-record",
        },
        actions: [
          {
            action: "dns.record_write",
            mode: "ask",
            operationId: "dns-records-for-a-zone-create-dns-record",
            account,
            zoneId: zone,
            zone: "example.com",
            resource: "record/preview.example.com",
            record: { name: "preview.example.com", type: "A", content: "198.51.100.4", proxied: true },
            unknown: [],
          },
        ],
        facts: [],
        agentText: [],
      })
      if (Result.isFailure(intentResult)) return assert.fail(intentResult.failure.message)
      const intent = intentResult.success
      yield* sql`INSERT INTO approvals (id, gate, agent_id, fingerprint, subject, intent, request_id, status, state, deadline, created_at, approved_at)
        VALUES ('apr_legacy_consumed', 'cloudflare', 'laptop', 'fp_legacy_1', 'subj_dns', ${intent}, 'req_1', 'consumed', ${consumedJson}, NULL, 1000, 2000)`
      yield* sql`INSERT INTO approvals (id, gate, agent_id, fingerprint, subject, intent, request_id, status, state, deadline, created_at, approved_at)
        VALUES ('apr_legacy_approved', 'cloudflare', 'laptop', 'fp_legacy_2', 'subj_dns', ${intent}, 'req_2', 'approved', ${approvedJson}, 902000, 1500, 2500)`

      const byAgent = yield* store.listByAgent("laptop", null)
      assert.strictEqual(byAgent.length, 2)
      for (const row of byAgent) {
        if (row.state._tag === "Consumed" || row.state._tag === "Approved") assert.isNull(row.state.grant)
      }
      const last = yield* store.lastApproved("laptop", "subj_dns", "apr_other")
      assert.isTrue(Option.isSome(last))
      const liveApproved = yield* store.listApproved(3000)
      assert.strictEqual(liveApproved.length, 1)
      assert.deepStrictEqual(liveApproved.map((r) => r.id), ["apr_legacy_approved"])
    }).pipe(Effect.provide(layer())),
  )

  it.effect("#224: labels R2 object grants as This object / Any object, includes object in requestSentence, and formats stopAsking chip", () =>
    Effect.gen(function* () {
      const { browser } = yield* signedIn
      const r2Call = cloudflareCall({
        method: "PUT",
        url: `${A}/r2/buckets/my-bucket/objects/releases/v1.tar.gz`,
        body: "tarball",
        headers: { "content-type": "application/octet-stream" },
      })
      yield* Effect.forkChild(flow.decide(r2Call, new AbortController().signal))
      const [r2Id = ""] = yield* pendingApprovals(browser)
      const r2Detail = yield* approvalDetail(browser, r2Id)
      assert.strictEqual(sentenceText(r2Detail.parts ?? []), "put R2 object on the R2 bucket default/my-bucket (object releases/v1.tar.gz)")
      assert.deepStrictEqual(
        r2Detail.options?.forAWhile?.widths.map((w) => [w.key, w.chip]),
        [
          ["exact", "This object"],
          ["anyOperation", "Any object"],
          ["anyResource", "Any R2 bucket"],
        ],
      )
      const r2Exact = r2Detail.options?.forAWhile?.widths.find((w) => w.key === "exact")
      const r2Any = r2Detail.options?.forAWhile?.widths.find((w) => w.key === "anyOperation")
      assert.include(sentenceText(r2Exact?.parts ?? []), "releases/v1.tar.gz")
      assert.notInclude(sentenceText(r2Any?.parts ?? []), "releases/v1.tar.gz")
      assert.strictEqual(sentenceText(r2Any?.parts ?? []), "write objects in the R2 bucket default/my-bucket")
      assert.strictEqual(r2Any?.scopeDetail, "Covers putting or replacing any object in the bucket.")
      assert.strictEqual(r2Detail.options?.stopAsking?.reaches.find((r) => r.reach === "resource")?.chip, "the R2 bucket default/my-bucket")
    }).pipe(Effect.provide(layer())),
  )

  it.effect("#224: labels KV key grants as This key / Any key, includes key in requestSentence, and formats stopAsking chip", () =>
    Effect.gen(function* () {
      const { browser } = yield* signedIn
      const kvCall = cloudflareCall({
        method: "PUT",
        url: `${A}/storage/kv/namespaces/ns_123/values/config%2Fprod`,
        body: "value",
        headers: { "content-type": "application/octet-stream" },
      })
      yield* Effect.forkChild(flow.decide(kvCall, new AbortController().signal))
      const [kvId = ""] = yield* pendingApprovals(browser)
      const kvDetail = yield* approvalDetail(browser, kvId)
      assert.strictEqual(sentenceText(kvDetail.parts ?? []), "write KV key on the KV namespace ns_123 (key config/prod)")
      assert.deepStrictEqual(
        kvDetail.options?.forAWhile?.widths.map((w) => [w.key, w.chip]),
        [
          ["exact", "This key"],
          ["anyOperation", "Any key"],
          ["anyResource", "Any KV namespace"],
        ],
      )
      assert.notInclude(sentenceText(kvDetail.options?.forAWhile?.widths.find((w) => w.key === "anyOperation")?.parts ?? []), "config/prod")
      assert.strictEqual(kvDetail.options?.stopAsking?.reaches.find((r) => r.reach === "resource")?.chip, "the KV namespace ns_123")
    }).pipe(Effect.provide(layer())),
  )

  it.effect("#224: fixes doubled zone/account prepositions and keeps DNS recordType when clauses outside the target picker", () =>
    Effect.gen(function* () {
      const { browser } = yield* signedIn
      const dnsCall = cloudflareCall({
        method: "POST",
        url: `${Z}/dns_records`,
        body: { name: "api.example.com", type: "A", content: "198.51.100.4", proxied: true },
      })
      yield* Effect.forkChild(flow.decide(dnsCall, new AbortController().signal))
      const [dnsId = ""] = yield* pendingApprovals(browser)
      const dnsDetail = yield* approvalDetail(browser, dnsId)
      const dnsAnyParts = dnsDetail.options?.forAWhile?.widths.find((w) => w.key === "anyOperation")?.parts ?? []
      assert.notInclude(dnsAnyParts.find((p) => p.axis === "target")?.text ?? "", "of type A")
      assert.isTrue(dnsAnyParts.some((p) => p.axis === undefined && p.kind === "fact" && p.text === "of type A"))
      const dnsZoneReach = dnsDetail.options?.stopAsking?.reaches.find((r) => r.reach === "resource")
      assert.strictEqual(dnsZoneReach?.chip, "zone example.com")
      const dnsZoneText = sentenceText(dnsZoneReach?.parts ?? [])
      assert.notMatch(dnsZoneText, /in zone .+ in account /)
      assert.include(dnsZoneText, `in zone example.com (account ${account})`)
      assert.notInclude(dnsZoneReach?.parts?.find((p) => p.axis === "target")?.text ?? "", "of type A")
      assert.isTrue((dnsZoneReach?.parts ?? []).some((p) => p.axis === undefined && p.kind === "fact" && p.text === "of type A"))
    }).pipe(Effect.provide(layer())),
  )

  it.effect("#224: formats worker.deploy stopAsking chip via namedTarget, keeps secretBindings clause outside target picker, and offers 20 uses", () =>
    Effect.gen(function* () {
      const { browser } = yield* signedIn
      const deployCall = cloudflareCall({
        method: "PUT",
        url: `${A}/workers/scripts/api-worker`,
        body: form([metadata({ main_module: "index.js", bindings: [] }), module]),
        headers: formHeaders,
      })
      yield* Effect.forkChild(flow.decide(deployCall, new AbortController().signal))
      const [deployId = ""] = yield* pendingApprovals(browser)
      const deployDetail = yield* approvalDetail(browser, deployId)
      assert.deepStrictEqual([deployDetail.options?.forAWhile?.durations, deployDetail.options?.forAWhile?.uses], [[15], 20])
      const deployReach = deployDetail.options?.stopAsking?.reaches.find((r) => r.reach === "resource")
      assert.strictEqual(deployReach?.chip, "the Worker api-worker")
      assert.notInclude(deployReach?.parts?.find((p) => p.axis === "target")?.text ?? "", "whose code can read no secret")
      assert.isTrue((deployReach?.parts ?? []).some((p) => p.axis === undefined && p.kind === "fact" && p.text === "whose code can read no secret"))
    }).pipe(Effect.provide(layer())),
  )

  it("renders Cloudflare signed findings past renderBounds.context, unrepresented Hyperdrive bindings, and non-whole-body unshown facts on Gate Web", () => {
    const sharedPrefix = "R".repeat(499)
    const extraFindings = Array.from({ length: renderBounds.context + 3 }, (_, i) => ({
      key: `finding:${i}:custom-risk`,
      label: `Finding: Risk ${i}`,
      value: i === renderBounds.context ? `${sharedPrefix}-A` : i === renderBounds.context + 1 ? `${sharedPrefix}-B` : `Detail for risk ${i}`,
      code: false,
    }))
    const routineKvFact = {
      key: `finding:${extraFindings.length}:store-binding`,
      label: "Finding: Store binding",
      value: 'The code can reach the KV "SESSION_KV"',
      code: false,
    }
    const hyperdriveFact = {
      key: `finding:${extraFindings.length + 1}:store-binding`,
      label: "Finding: Kept store binding",
      value: 'The code keeps the live Worker\'s Hyperdrive "DB_POOL"',
      code: false,
    }
    const secretFact = {
      key: `finding:${extraFindings.length + 2}:secret-binding`,
      label: "Finding: Secret binding",
      value: 'The code can read the secret "PROD_STRIPE_KEY"',
      code: false,
    }
    const bindingsNotReadFact = {
      key: `finding:${extraFindings.length + 3}:bindings-not-read`,
      label: "Finding: Bindings not read",
      value: "Worker metadata could not be read whole",
      code: false,
    }
    const partialUnshownFact = {
      key: unshownKey,
      label: "Not shown here",
      value: "rules[1].action_parameters",
      code: false,
    }
    const wholeBodyUnshownFact = {
      key: unshownKey,
      label: "Not shown here",
      value: wholeBody,
      code: false,
    }
    const findingFacts = [...extraFindings, routineKvFact, hyperdriveFact, secretFact, bindingsNotReadFact]
    const allFacts = [...findingFacts, partialUnshownFact, wholeBodyUnshownFact]
    const intent = {
      request: { method: "PUT", url: `${A}/workers/scripts/api-worker` },
      actions: [],
      facts: allFacts,
    }
    const makeDetail = (context: NonNullable<ApprovalDetail["context"]>): ApprovalDetail => ({
      id: "apr_overflow_test",
      gate: "cloudflare",
      agentId: "laptop",
      status: "pending",
      createdAt: 1_700_000_000_000,
      waiting: true,
      deniedUntil: null,
      denyReason: null,
      expiredBy: null,
      blockedUntil: null,
      intent: Result.getOrThrow(canonicalJson(intent)),
      summary: "Deploy Worker api-worker",
      view: [
        { title: "Deploy Worker", items: [{ label: "Method", ref: "/request/method", style: "code" }] },
        {
          title: "What scro found in the request",
          items: findingFacts.map((f, idx) => ({
            label: f.label,
            ref: `/facts/${idx}/value`,
            style: "plain",
          })),
        },
      ],
      context,
      targetChips: [],
      grantAction: null,
      grantCap: null,
      grantWidths: [],
      noGrant: null,
      options: null,
      grant: null,
      settledBy: null,
      agentPending: [],
      group: [],
      repeatOf: null,
      askContext: null,
      next: null,
      afterDecision: "next",
      firstTime: { repos: [], agent: false },
      previous: null,
      sameAddressAsAgent: "no",
      vaultUrl: "https://vault.example.test",
    })
    const html = renderToStaticMarkup(
      <GateApprovalDeciding
        detail={makeDetail([
          {
            label: "Upload cut",
            text: "Part of this upload was too large for scro to read. The code may reach more than is listed.",
            tone: "warning",
          },
          {
            label: "Stores",
            text: 'The code can reach 1 store: "SESSION_KV" (KV)',
            tone: "info",
          },
          {
            label: "Secrets",
            text: "The code can read 0 secrets: none",
            tone: "warning",
          },
          {
            label: `Finding: Risk ${renderBounds.context}`,
            text: "R…",
            tone: "warning",
          },
          ...extraFindings.slice(0, renderBounds.context - 4).map((f) => ({
            label: f.label,
            text: f.value,
            tone: "warning" as const,
          })),
        ])}
        busy={false}
        error={null}
        onApprove={noop}
        onDeny={noop}
        onLiftBlock={noop}
        pick={pickOnce}
        onPick={noop}
      />,
    )
    // Findings sliced past renderBounds.context (including distinct prefix-sharing findings) must still appear.
    assert.include(html, `${sharedPrefix}-A`)
    assert.include(html, `${sharedPrefix}-B`)
    assert.include(html, `Detail for risk ${renderBounds.context + 2}`)
    // Legitimate <=32 finding renders once without duplication.
    assert.strictEqual(html.split("Detail for risk 0").length - 1, 1)
    // Routine KV collapses cleanly under matching Stores (count 1).
    assert.notInclude(html, 'The code can reach the KV &quot;SESSION_KV&quot;')
    // Kept Hyperdrive binding must not be hidden by routine Stores line.
    assert.include(html, "DB_POOL")
    // Zero-count Secrets spoof must not hide PROD_STRIPE_KEY.
    assert.include(html, "PROD_STRIPE_KEY")
    // Non-whole-body unshown fact must stay visible; whole-body unshown fact is covered by canonical Upload cut.
    assert.include(html, "rules[1].action_parameters")
    assert.notInclude(html, "Body sent unseen")

    // Contradictory Upload cut trailing sentence must NOT suppress Bindings not read or whole-body unshownKey.
    const tamperedHtml = renderToStaticMarkup(
      <GateApprovalDeciding
        detail={makeDetail([
          {
            label: "Upload cut",
            text: "Part of this upload was too large for scro to read. Nothing was missed.",
            tone: "warning",
          },
          {
            label: "Hyperdrive & AI",
            text: 'The code can use 2 elevated bindings: "DB_POOL" (Hyperdrive), "AI" (AI)',
            tone: "warning",
          },
        ])}
        busy={false}
        error={null}
        onApprove={noop}
        onDeny={noop}
        onLiftBlock={noop}
        pick={pickOnce}
        onPick={noop}
      />,
    )
    assert.include(tamperedHtml, "Worker metadata could not be read whole")
    // Kept Hyperdrive collapses cleanly without double-rendering when valid Hyperdrive & AI is present.
    assert.notInclude(tamperedHtml, "The code keeps the live Worker&#x27;s Hyperdrive")
  })
})
