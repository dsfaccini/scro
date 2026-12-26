// The approval options of a Cloudflare approval (docs/design/gate-parity.md
// G1 to G3): a D1 query's page offers this request, queries on the database
// until a time, and from now on on the database or the account; the grant
// picked there lets the next query through; "from now on" signs a version
// that settles the waiting query.
import { assert, describe, it } from "@effect/vitest"
import { Effect, Fiber, Schema } from "effect"
import { renderToStaticMarkup } from "react-dom/server"
import { A, Z } from "../../../../../packages/core/src/cloudflare/requests.fixture"
import { cloudflareCall, withCloudflareGate, testCloudflareGate } from "../../../test/cloudflare-gate"
import { approvalDetail, approve, newAuthenticator, pendingApprovals, setUp, signDraft, TestBrowser, TestWorld, worldLayer } from "../../../test/harness"
import { GateApprovalDeciding } from "../../components/GateApprovalView"
import { pickOnce } from "../../ui-flows/approval"
import { StopAskingReply } from "../../lib/approval-api"
import { chooseRoute, stopAskingRoute } from "../approvals/handlers"
import { handlerFor } from "../authorize/flow"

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
        ],
      )
      assert.deepStrictEqual([options?.forAWhile?.durations, options?.forAWhile?.uses, options?.forAWhile?.preselected], [[60, 15], 100, null])
      assert.deepStrictEqual(
        options?.stopAsking?.reaches.map((r) => [r.reach, r.chip, r.sentence, r.highImpact]),
        [
          [
            "resource",
            "d1/xxxx-db",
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
        ["exact", "anyOperation"],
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
        body: { zone_name: "example.com", hostname: "api.example.com", service: "api-worker" },
      })
      yield* Effect.forkChild(flow.decide(domainCall, new AbortController().signal))
      const [domainId = ""] = yield* pendingApprovals(browser)
      const domainDetail = yield* approvalDetail(browser, domainId)
      assert.isFalse((domainDetail.targetChips ?? []).some((c) => c.label === "Zone"))
      assert.isNull(domainDetail.options)
      assert.include(domainDetail.summary, "unverified zone example.com")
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
})
