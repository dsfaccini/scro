// The Cloudflare gate through the authorize flow (docs/design/cloudflare.md
// §7, §8): each row's default from a real request, an allow naming the one
// candidate; a held ask answered in Cloudflare's envelope with code 9428 past
// the hold, approved on the vault page with the deploy grant its approval page picks,
// which then lets the rerun and the deploy's other steps through; each lock
// denied under a signed policy that allows `*`; a failed lookup denied as
// unreviewable; an unclassified call and several candidates denied.
import type { AuthorizeRequest, AuthorizeResponse } from "@scro/core"
import { assert, beforeEach, describe, it } from "@effect/vitest"
import { cloudflareActions, r2S3Actions } from "@scro/core/cloudflare"
import { Effect, Fiber, Schema } from "effect"
import { A, form, formHeaders, metadata, module, realRequests, Z } from "../../../../../packages/core/src/cloudflare/requests.fixture"
import { cloudflareCall, testCloudflare, testCloudflareGate, withCloudflareGate } from "../../../test/cloudflare-gate"
import { approvalDetail, approve, begin, newAuthenticator, pendingApprovals, queue, runOutHold, setUp, signDraft, TestBrowser, TestWorld, vaultCall, worldLayer } from "../../../test/harness"
import { agentApprovalView } from "../agent/approvals"
import { findApprovalOn } from "../approvals/approvals"
import { chooseRoute } from "../approvals/handlers"
import { handlerFor } from "../authorize/flow"
import { createPolicyDraft } from "../policy/handlers"

const flow = handlerFor(testCloudflareGate)
const layer = () => worldLayer(new TestWorld(), undefined, withCloudflareGate)

const decide = (call: AuthorizeRequest, signal: AbortSignal = new AbortController().signal) =>
  Effect.gen(function* () {
    const { outcome } = yield* flow.decide(call, signal)
    return yield* flow.answer(call, outcome)
  })

const Envelope = Schema.fromJsonString(
  Schema.Struct({
    success: Schema.Literal(false),
    errors: Schema.Array(Schema.Struct({ code: Schema.Int, message: Schema.String, meta: Schema.optionalKey(Schema.Struct({ approval: Schema.String })) })),
    messages: Schema.Array(Schema.Struct({ code: Schema.Int, message: Schema.String })),
    result: Schema.Null,
  }),
)

const denied = (answer: AuthorizeResponse) => {
  if (answer.decision !== "deny") return assert.fail(`a deny, not ${answer.decision}`)
  assert.strictEqual(answer.content_type, "application/json")
  const body = Schema.decodeUnknownSync(Envelope)(answer.body)
  const [error] = body.errors
  if (error === undefined) return assert.fail("no error")
  for (const m of [error, ...body.messages]) assert.match(m.message, /^scro: /)
  return { status: answer.status, pending: answer.pending_approval, code: error.code, message: error.message, approval: error.meta?.approval, notes: body.messages.map((m) => m.message) }
}

const deploy = (script: string, path = "", method = "PUT") =>
  cloudflareCall({ method, url: `${A}/workers/scripts/${script}${path}`, body: form([metadata({ main_module: "index.js", bindings: [] }), module]), headers: formHeaders })

const signedIn = Effect.gen(function* () {
  const browser = new TestBrowser()
  const phone = newAuthenticator()
  assert.strictEqual((yield* setUp(browser, phone)).status, 200)
  return { browser, phone }
})

describe("the Cloudflare gate", () => {
  beforeEach(() => testCloudflare.reset())

  it.effect("decides each row's default from a real request: allow names the candidate, an ask opens an approval, a deny or lock answers 9403", () =>
    Effect.gen(function* () {
      for (const [i, [action, sent]] of realRequests.entries()) {
        const { defaultMode, locked } = cloudflareActions[action]
        // A distinct agent per ask, whose call stops waiting at once, keeps each under the pending caps.
        const aborted = new AbortController()
        if (locked || defaultMode !== "allow") aborted.abort()
        const answer = yield* decide(cloudflareCall(sent, { agentId: `agent-${i}` }), aborted.signal)
        const what = `${action}: ${sent.method} ${sent.url}`
        if (!locked && defaultMode === "allow") {
          assert.deepStrictEqual(answer.decision === "allow" ? answer.credential_id : answer, "cloudflare-main", what)
          continue
        }
        if (r2S3Actions.has(action)) {
          if (answer.decision !== "deny") return assert.fail(what)
          assert.deepStrictEqual([answer.status, answer.pending_approval, answer.content_type], [403, true, "application/xml"], what)
          assert.include(answer.body, "<Code>ScroApprovalPending</Code>", what)
          continue
        }
        const d = denied(answer)
        if (locked || defaultMode === "deny") {
          assert.deepStrictEqual([d.status, d.pending, d.code], [403, false, 9403], what)
          assert.include(d.message, locked ? "the action is locked and no policy can allow it" : "the policy denies it", what)
        } else {
          assert.deepStrictEqual([d.status, d.pending, d.code], [403, true, 9428], `${what}: ${d.message}`)
          assert.isDefined(d.approval, what)
        }
      }
    }).pipe(Effect.provide(layer())),
  )

  it.effect("holds a deploy's ask, answers 9428 past it, and the deploy grant the approval page picks lets the rerun and the other steps through", () =>
    Effect.gen(function* () {
      const { browser, phone } = yield* signedIn
      const held = yield* Effect.forkChild(decide(deploy("api")))
      const [id = ""] = yield* pendingApprovals(browser)
      yield* runOutHold()
      const refusal = denied(yield* Fiber.join(held))
      assert.deepStrictEqual([refusal.status, refusal.pending, refusal.code, refusal.approval], [403, true, 9428, id])
      assert.strictEqual(refusal.message, `scro: worker.deploy on worker/api is waiting for approval (approval ${id}); run scro approval wait ${id}, then send the request again`)
      // The agent reads it, as scro wait and scro approvals do, with the targets the intent keeps beside each action.
      const view = yield* findApprovalOn(id, (gate, record) => Effect.succeed(agentApprovalView(gate, "https://scro.test", record, 0)))
      if (view._tag !== "Some") return assert.fail("no approval for the agent")
      assert.deepStrictEqual(
        view.value.actions.map((a) => [a.action, a.mode, a.targets["account"], a.targets["resource"]]),
        [["worker.deploy", "ask", A.slice(A.lastIndexOf("/") + 1), "worker/api"]],
      )
      // The approval page opens with the deploy's grant picked at the cap; the vault page shows what the page stored (C287).
      const { options } = yield* approvalDetail(browser, id)
      assert.deepStrictEqual(options?.forAWhile?.preselected, { key: "anyOperation", minutes: 15, why: "A deploy sends several requests like this, so this covers those." })
      const unpicked = yield* begin("approval.begin", { approval_id: id })
      if (unpicked._tag !== "Success") return assert.fail("approval.begin refused")
      assert.isNull(unpicked.success.model.grant?.chosen ?? null)
      assert.strictEqual((yield* browser.post(chooseRoute, "/api/approvals/choose", { approvalId: id, chosen: { width: "anyOperation", minutes: 15 } })).status, 200)
      const begun = yield* begin("approval.begin", { approval_id: id })
      if (begun._tag !== "Success") return assert.fail("approval.begin refused")
      assert.deepStrictEqual(begun.success.model.grant?.chosen, { width: "anyOperation", minutes: 15 })
      assert.deepStrictEqual(begun.success.model.grant?.choices.map((c) => c.width), ["exact", "anyOperation"])
      assert.strictEqual((yield* approve(browser, phone, id, { minutes: 15, uses: 5, width: "anyOperation" })).status, 200)
      // The rerun's form boundary differs, so it rides the grant, not the approval.
      const rerun = yield* decide(deploy("api"))
      assert.strictEqual(rerun.decision, "allow", rerun.decision === "deny" ? rerun.body : "")
      const versions = yield* decide(deploy("api", "/versions", "POST"))
      assert.strictEqual(versions.decision, "allow", versions.decision === "deny" ? versions.body : "")
      const workflow = cloudflareCall({ method: "PUT", url: `${A}/workflows/jobs`, body: JSON.stringify({ class_name: "Jobs", script_name: "api" }), headers: { "content-type": "text/plain;charset=UTF-8" } })
      assert.strictEqual((yield* decide(workflow)).decision, "allow")
      const other = yield* Effect.forkChild(decide(deploy("web")))
      yield* runOutHold()
      assert.strictEqual(denied(yield* Fiber.join(other)).code, 9428)
    }).pipe(Effect.provide(layer())),
  )

  it.effect("denies each locked action with 9403 under a signed policy that allows *", () =>
    Effect.gen(function* () {
      const { browser, phone } = yield* signedIn
      const draft = yield* browser.post(createPolicyDraft, "/api/policy/drafts", { gate: "cloudflare", base: null, policy: { rules: [{ action: "*", mode: "allow" }], grantCaps: [] } })
      assert.strictEqual((yield* signDraft(phone, draft, true)).status, 200)
      assert.strictEqual((yield* decide(cloudflareCall({ method: "DELETE", url: `${Z}/dns_records/372e67954025e0ba6aaa6d586b9e0b59` }))).decision, "allow")
      for (const [action, sent] of realRequests) {
        if (!cloudflareActions[action].locked) continue
        const d = denied(yield* decide(cloudflareCall(sent)))
        assert.deepStrictEqual([d.status, d.code], [403, 9403], action)
        assert.include(d.message, "the action is locked and no policy can allow it", action)
      }
    }).pipe(Effect.provide(layer())),
  )

  it.effect("denies an ask whose lookup failed as unreviewable, opening no approval, and a delete whose settings failed as store.destroy", () =>
    Effect.gen(function* () {
      const { browser } = yield* signedIn
      testCloudflare.answer = () => undefined
      const d = denied(yield* decide(cloudflareCall({ method: "DELETE", url: `${Z}/dns_records/372e67954025e0ba6aaa6d586b9e0b59` })))
      assert.deepStrictEqual([d.status, d.pending, d.code], [403, false, 9403])
      assert.include(d.message, "scro could not read the zone's name on Cloudflare")
      assert.include(d.notes.join("\n"), "The token scro holds needs Zone Read.")
      assert.deepStrictEqual((yield* queue(browser)).agents.flatMap((a) => a.approvals), [])
      const remove = denied(yield* decide(cloudflareCall({ method: "DELETE", url: `${A}/workers/scripts/api` })))
      assert.include(remove.message, "scro could not tell whether it destroys a Durable Object")
      // A read on the zone still goes through: the default rule names no zone.
      assert.strictEqual((yield* decide(cloudflareCall({ method: "GET", url: `${Z}/dns_records` }))).decision, "allow")
    }).pipe(Effect.provide(layer())),
  )

  it.effect("denies an unclassified call and a call with several candidates", () =>
    Effect.gen(function* () {
      const unknown = denied(yield* decide(cloudflareCall({ method: "GET", url: `${A}/no-such-route` })))
      assert.deepStrictEqual([unknown.status, unknown.code], [403, 9403])
      assert.match(unknown.message, /^scro: denied GET api\.cloudflare\.com\/client\/v4\/accounts\/[0-9a-f]{32}\/no-such-route: /)
      const several = denied(yield* decide(cloudflareCall({ method: "GET", url: `${Z}/dns_records` }, { candidates: ["cloudflare-a", "cloudflare-b"] })))
      assert.include(several.message, "several Cloudflare credentials (cloudflare-a, cloudflare-b)")
      const account = denied(yield* decide(cloudflareCall({ method: "GET", url: `${A}/workers/scripts` }, { candidates: ["cloudflare-a", "cloudflare-b"] })))
      assert.include(account.message, "the proxy process chooses one by its placeholder")
      assert.deepStrictEqual(testCloudflare.seen, [])
    }).pipe(Effect.provide(layer())),
  )

  it.effect("gates anyResource and choice.cap behind supports_choice_cap, drops stored anyResource to null for legacy clients, and shows advisory D1 names", () =>
    Effect.gen(function* () {
      const { browser, phone } = yield* signedIn
      const dbId = "e2e0d1d1-0000-4000-8000-00000000d1d1"
      const acct = A.slice(A.lastIndexOf("/") + 1)
      testCloudflare.answer = (url) =>
        url.endsWith(`/accounts/${acct}/d1/database/${dbId}`)
          ? { status: 200, stamp: "c1".repeat(16), body: new TextEncoder().encode(JSON.stringify({ success: true, errors: [], messages: [], result: { uuid: dbId, name: "app-db" } })) }
          : undefined
      const query = (id: string) =>
        cloudflareCall({ method: "POST", url: `${A}/d1/database/${id}/query`, body: { sql: "SELECT 1" } })

      const held = yield* Effect.forkChild(decide(query(dbId)))
      const [id = ""] = yield* pendingApprovals(browser)
      yield* runOutHold()
      assert.strictEqual(denied(yield* Fiber.join(held)).code, 9428)

      // The approval page surfaces the D1 name in summary and hero view while keeping resource as d1/<uuid>.
      const detail = yield* approvalDetail(browser, id)
      assert.strictEqual(detail.summary, "d1.query on d1/app-db")
      const wideChoice = detail.options?.forAWhile?.widths.find((w) => w.key === "anyResource")
      assert.deepStrictEqual(wideChoice?.cap, { minutes: 15, uses: 25 })
      assert.strictEqual(wideChoice?.tone, "warning")

      // Pick anyResource on the approval page (15 min / 25 uses).
      assert.strictEqual((yield* browser.post(chooseRoute, "/api/approvals/choose", { approvalId: id, chosen: { width: "anyResource", minutes: 15, uses: 25 } })).status, 200)

      // Legacy approval.begin (without supports_choice_cap: true): omits anyResource and choice.cap, drops chosen to null, adds fallback info line.
      const legacy = yield* begin("approval.begin", { approval_id: id })
      if (legacy._tag !== "Success") return assert.fail("legacy approval.begin refused")
      assert.deepStrictEqual(legacy.success.model.grant?.choices.map((c) => c.width), ["exact", "anyOperation"])
      assert.isTrue(legacy.success.model.grant?.choices.every((c) => c.cap === undefined))
      assert.isNull(legacy.success.model.grant?.chosen ?? null)
      assert.isTrue(
        legacy.success.model.context.some(
          (line) => line.tone === "info" && line.text === "This version of the page cannot allow any database. It approves this request once.",
        ),
      )

      // Modern approval.begin (with supports_choice_cap: true): includes anyResource with its tighter cap and preserves chosen.
      const modernReply = yield* vaultCall("approval.begin", { approval_id: id, supports_choice_cap: true })
      assert.strictEqual(modernReply.status, 200)
      const modern = Schema.decodeUnknownSync(
        Schema.Struct({
          ceremony_id: Schema.String,
          model: Schema.Struct({
            view: Schema.Array(Schema.Struct({ items: Schema.Array(Schema.Struct({ label: Schema.String })) })),
            grant: Schema.NullOr(
              Schema.Struct({
                choices: Schema.Array(
                  Schema.Struct({
                    width: Schema.String,
                    cap: Schema.optionalKey(Schema.Struct({ minutes: Schema.Number, uses: Schema.Number })),
                  }),
                ),
                chosen: Schema.NullOr(Schema.Struct({ width: Schema.String, minutes: Schema.Number, uses: Schema.optionalKey(Schema.Number) })),
              }),
            ),
          }),
        }),
      )(modernReply.body)
      assert.deepStrictEqual(modern.model.grant?.choices.map((c) => c.width), ["exact", "anyOperation", "anyResource"])
      assert.deepStrictEqual(modern.model.grant?.choices.find((c) => c.width === "anyResource")?.cap, { minutes: 15, uses: 25 })
      assert.isUndefined(modern.model.grant?.choices.find((c) => c.width === "exact")?.cap)
      assert.deepStrictEqual(modern.model.grant?.chosen, { width: "anyResource", minutes: 15, uses: 25 })
      const heroItems = modern.model.view[0]?.items ?? []
      assert.isTrue(heroItems.some((item) => item.label === "Name from Cloudflare"))

      // Approve with anyResource; another D1 database in the same account passes.
      assert.strictEqual((yield* approve(browser, phone, id, { minutes: 15, uses: 25, width: "anyResource" }, { supportsChoiceCap: true })).status, 200)
      assert.strictEqual((yield* decide(query("other-db-uuid"))).decision, "allow")

      // Rename DB between approval and retry: recheck ignores advisory display name.
      testCloudflare.answer = (url) =>
        url.endsWith(`/accounts/${acct}/d1/database/${dbId}`)
          ? { status: 200, stamp: "c1".repeat(16), body: new TextEncoder().encode(JSON.stringify({ success: true, errors: [], messages: [], result: { uuid: dbId, name: "renamed-db" } })) }
          : undefined
      assert.strictEqual((yield* decide(query(dbId))).decision, "allow")
    }).pipe(Effect.provide(layer())),
  )
})
