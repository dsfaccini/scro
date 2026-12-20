// aws-gate.md §5, §7 and §10 step 2: a gate module whose asks do not hold
// (`holdMillis` 0) answers its ask refusal at once, and a retry with a fresh
// idempotency token rides the approval through the module's `retryRequest`.
// A join moves the approval to the latest call; `approval.finish` approves
// the text begin served while the approval keeps begin's fingerprint and its
// text differs in `request.bodyHmac` alone (C34).
// Every deny says whether it names a pending approval (`pending_approval`).
import { assert, describe, it } from "@effect/vitest"
import {
  AuthorizeRequest,
  type AuthorizeResponse,
  allowRequestHash,
  authorizeRequestBody,
  authorizeRequestFingerprint,
  bodyHmac,
  canonicalJson,
  challengeDigest,
  parseCanonicalJson,
  type RetryRequest,
  retryDigest,
  sha256,
  utf8,
} from "@scro/core"
import { Effect, Fiber, Option, Result, Schema } from "effect"
import { Base64Url, Hex } from "effect/encoding"
import { SqlClient } from "effect/sql"
import {
  type AgentRequest,
  type Answer,
  approvalDetail,
  approve,
  begin,
  brokerCall,
  brokerPost,
  brokerSecret,
  callFor,
  denyReason,
  holding,
  newAuthenticator,
  pendingApprovals,
  queue,
  runOutHold,
  setUp,
  tap,
  TestBrowser,
  TestWorld,
  vaultCall,
  worldLayer,
} from "../../../test/harness"
import { denyApprovalRoute } from "../approvals/handlers"
import { ApprovalStore } from "../approvals/store"
import { bodyKey, retryKey } from "../crypto"
import { type GithubGateServices, type GithubGateTypes, githubGate, githubModule } from "../github/gate"
import { handlerFor } from "./flow"
import type { ServedGate } from "./served-gate"

const shaA = "a".repeat(40)

const worldWithPr = () => {
  const world = new TestWorld()
  world.setPullRequest({ repo: "octo/hello", number: 12, base: "main", headSha: shaA, title: "Fix typo", labels: [] })
  return world
}

const signedIn = Effect.gen(function* () {
  const browser = new TestBrowser()
  const phone = newAuthenticator()
  assert.strictEqual((yield* setUp(browser, phone)).status, 200)
  return { browser, phone }
})

const JsonObject = Schema.fromJsonString(Schema.Record(Schema.String, Schema.Unknown))

/** The fake module's idempotency token: a body member its client fills afresh on each call. */
const retryRequest = (call: AuthorizeRequest): RetryRequest => {
  const body = Schema.decodeUnknownOption(JsonObject)(new TextDecoder().decode(authorizeRequestBody(call)))
  if (Option.isNone(body)) return { headers: call.headers, body: undefined }
  const { client_token: _, ...rest } = body.value
  return { headers: call.headers, body: new TextEncoder().encode(JSON.stringify(rest)) }
}

/** The GitHub module as a gate whose asks answer at once and whose retries carry a fresh token. */
const fakeGate: ServedGate<GithubGateTypes, GithubGateServices> = {
  ...githubGate,
  module: { ...githubModule, id: "fake", holdMillis: 0, retryRequest },
}
const fake = handlerFor(fakeGate)

const mergeOf = (body: string): AuthorizeRequest =>
  Schema.decodeUnknownSync(AuthorizeRequest)({
    ...callFor({ method: "PUT", url: "https://api.github.com/repos/octo/hello/pulls/12/merge", body }),
    gate: "fake",
  })

/** A merge that asks, with `token` as its idempotency token. */
const merge = (token: string) => mergeOf(JSON.stringify({ sha: shaA, merge_method: "squash", client_token: token }))

/** A merge whose intent reads the same and whose fingerprint is its own, so it joins `merge`'s approval and is not its retry. */
const equalMerge = (token: string) => mergeOf(JSON.stringify({ client_token: token, merge_method: "squash", sha: shaA }))

/** The fake gate's answer to `call`, as the proxy process would read it. */
const send = (call: AuthorizeRequest, signal = new AbortController().signal) =>
  Effect.gen(function* () {
    const { outcome } = yield* fake.decide(call, signal)
    return yield* fake.answer(call, outcome)
  })

const deny = (answer: AuthorizeResponse) => {
  if (answer.decision !== "deny") return assert.fail(`expected deny, got ${answer.decision}`)
  return answer
}

const onlyPending = (browser: TestBrowser) =>
  Effect.gen(function* () {
    const ids = (yield* queue(browser)).agents.flatMap((a) => a.approvals.map((x) => x.id))
    assert.strictEqual(ids.length, 1)
    return ids[0] ?? ""
  })

/** The vault page's tap over `change`, the intent text its begin served, and the finish. */
const finishOver = (phone: ReturnType<typeof newAuthenticator>, begun: { ceremony_id: string; change: string; nonce: string }) =>
  Effect.gen(function* () {
    const digest = yield* challengeDigest({
      intent: Result.getOrThrow(parseCanonicalJson(begun.change)),
      grantScope: null,
      nonce: Result.getOrThrow(Base64Url.decode(begun.nonce)),
    })
    const assertion = yield* tap(phone, Base64Url.encode(digest))
    return yield* vaultCall("approval.finish", { ceremony_id: begun.ceremony_id, grant: null, assertion })
  })

const begun = (id: string) =>
  Effect.gen(function* () {
    const reply = Result.getOrThrow(yield* begin("approval.begin", { approval_id: id }))
    return { ceremony_id: reply.ceremony_id, ...reply.model.signed }
  })

const approveAudits = Effect.gen(function* () {
  const sql = yield* SqlClient.SqlClient
  const rows = yield* sql`SELECT data FROM audit WHERE kind = 'approval.approve' ORDER BY id`
  return Schema.decodeUnknownSync(Schema.Array(Schema.Struct({ data: Schema.String })))(rows).map(
    (row) => Schema.decodeUnknownSync(Schema.fromJsonString(Schema.Struct({ intent: Schema.String })))(row.data).intent,
  )
})

/** The body HMAC of a call's body under the harness's seam secret. */
const hmacOf = (call: AuthorizeRequest) => bodyHmac(bodyKey(brokerSecret), call.body_sha256)

const ApproveHashes = Schema.Struct({ signedBodyHmac: Schema.String, requestId: Schema.String, requestBodyHmac: Schema.String })

/** The body HMACs and request each approve audit row names. */
const approveHashes = Effect.gen(function* () {
  const sql = yield* SqlClient.SqlClient
  const rows = yield* sql`SELECT data FROM audit WHERE kind = 'approval.approve' ORDER BY id`
  return Schema.decodeUnknownSync(Schema.Array(Schema.Struct({ data: Schema.String })))(rows).map((row) =>
    Schema.decodeUnknownSync(Schema.fromJsonString(ApproveHashes))(row.data),
  )
})

// The GitHub module stands in for a module whose asks do not hold; no AWS module is served here yet.
describe("the GitHub module as a fake gate with holdMillis 0 and a test retryRequest (aws-gate.md §5)", () => {
  it.effect("answers its ask refusal at once, then a retry with another token rides the approval", () =>
    Effect.gen(function* () {
      const { browser, phone } = yield* signedIn
      // No clock moves: a call that held would never answer.
      const refused = deny(yield* send(merge("token-1")))
      assert.strictEqual(refused.status, 403)
      assert.isTrue(refused.pending_approval)
      const id = yield* onlyPending(browser)
      assert.match(
        denyReason(refused),
        new RegExp(
          `^scro: .*pr\\.merge.* is waiting for approval \\(approval ${id}\\)\\nApprove it at http://localhost:3000/approvals/${id}, then run the same request again within 15 minutes\\.\\nIf the person wants such requests to stop asking, "Stop asking" on that page drafts the rule for them to sign; do not hand them rule JSON\\.$`,
        ),
      )
      assert.isFalse((yield* approvalDetail(browser, id)).waiting)

      assert.strictEqual((yield* approve(browser, phone, id)).status, 200)
      const retry = merge("token-2")
      assert.notStrictEqual(retry.body_sha256, merge("token-1").body_sha256)
      assert.deepStrictEqual(yield* send(retry), {
        decision: "allow",
        credential_id: "github-main",
        request_hash: yield* allowRequestHash(retry, "github-main"),
      })
      assert.strictEqual((yield* approvalDetail(browser, id)).status, "consumed")
    }).pipe(Effect.provide(worldLayer(worldWithPr()))),
  )

  it.effect("moves the approval to a joining retry and rebuilds request.bodyHmac from it (C21)", () =>
    Effect.gen(function* () {
      const { browser } = yield* signedIn
      const first = merge("token-1")
      yield* send(first)
      const id = yield* onlyPending(browser)
      const store = yield* ApprovalStore
      const opened = Option.getOrThrow(yield* store.find(id))
      assert.strictEqual(opened.requestId, first.request_id)

      const second = merge("token-2")
      const joined = deny(yield* send(second))
      assert.isTrue(joined.pending_approval)
      assert.include(denyReason(joined), `(approval ${id})`)
      assert.strictEqual(yield* onlyPending(browser), id)
      const moved = Option.getOrThrow(yield* store.find(id))
      assert.strictEqual(moved.requestId, second.request_id)
      assert.deepInclude(moved.intent.request, { bodyHmac: yield* hmacOf(second) })
      const expected = Result.getOrThrow(parseCanonicalJson(opened.intentText))
      const json = Schema.decodeUnknownSync(Schema.Record(Schema.String, Schema.Unknown))(expected)
      const request = Schema.decodeUnknownSync(Schema.Record(Schema.String, Schema.Unknown))(json.request)
      assert.strictEqual(
        moved.intentText,
        Result.getOrThrow(canonicalJson({ ...json, request: { ...request, bodyHmac: yield* hmacOf(second) } })),
      )
    }).pipe(Effect.provide(worldLayer(worldWithPr()))),
  )

  it.effect("approves the text the person signed when a retry joined between begin and finish, and audits both body HMACs", () =>
    Effect.gen(function* () {
      const { browser, phone } = yield* signedIn
      const first = merge("token-1")
      yield* send(first)
      const id = yield* onlyPending(browser)
      const signed = yield* begun(id)

      const second = merge("token-2")
      assert.isTrue(deny(yield* send(second)).pending_approval)
      const store = yield* ApprovalStore
      assert.notStrictEqual(Option.getOrThrow(yield* store.find(id)).intentText, signed.change)

      assert.strictEqual((yield* finishOver(phone, signed)).status, 200)
      const approved = Option.getOrThrow(yield* store.find(id))
      assert.strictEqual(approved.state._tag, "Approved")
      assert.strictEqual(approved.intentText, signed.change)
      assert.deepStrictEqual(yield* approveAudits, [signed.change])
      assert.notStrictEqual(first.body_sha256, second.body_sha256)
      assert.deepStrictEqual(yield* approveHashes, [
        { signedBodyHmac: yield* hmacOf(first), requestId: second.request_id, requestBodyHmac: yield* hmacOf(second) },
      ])
      assert.strictEqual((yield* send(merge("token-3"))).decision, "allow")
    }).pipe(Effect.provide(worldLayer(worldWithPr()))),
  )

  it.effect("refuses a finish whose intent moved in more than request.bodyHmac, and approves nothing", () =>
    Effect.gen(function* () {
      const { browser, phone } = yield* signedIn
      yield* send(merge("token-1"))
      const id = yield* onlyPending(browser)
      const signed = yield* begun(id)

      const store = yield* ApprovalStore
      const current = Option.getOrThrow(yield* store.find(id))
      const json = Schema.decodeUnknownSync(Schema.Record(Schema.String, Schema.Unknown))(
        Result.getOrThrow(parseCanonicalJson(current.intentText)),
      )
      const request = Schema.decodeUnknownSync(Schema.Record(Schema.String, Schema.Unknown))(json.request)
      const movedText = Result.getOrThrow(
        canonicalJson({ ...json, request: { ...request, bodyHmac: "0".repeat(64), bodyTruncated: true } }),
      )
      const sql = yield* SqlClient.SqlClient
      yield* sql`UPDATE approvals SET intent = ${movedText} WHERE id = ${id}`

      const refused = yield* finishOver(phone, signed)
      assert.strictEqual(refused.status, 409)
      assert.deepInclude(refused.body, { error: "intent_changed" })
      const after = Option.getOrThrow(yield* store.find(id))
      assert.strictEqual(after.state._tag, "Pending")
      assert.strictEqual(after.intentText, movedText)
      assert.deepStrictEqual(yield* approveAudits, [])
      assert.isTrue(deny(yield* send(merge("token-2"))).pending_approval)
    }).pipe(Effect.provide(worldLayer(worldWithPr()))),
  )

  it.effect("a tap approves only the request its page showed: one that joined since refuses it, and the next tap approves that one alone", () =>
    Effect.gen(function* () {
      const { browser, phone } = yield* signedIn
      yield* send(merge("token-1"))
      const id = yield* onlyPending(browser)
      const signed = yield* begun(id)

      assert.include(denyReason(yield* send(equalMerge("token-2"))), `(approval ${id})`)
      const refused = yield* finishOver(phone, signed)
      assert.strictEqual(refused.status, 409)
      assert.deepInclude(refused.body, { error: "intent_changed" })
      const store = yield* ApprovalStore
      assert.strictEqual(Option.getOrThrow(yield* store.find(id)).state._tag, "Pending")
      assert.deepStrictEqual(yield* approveAudits, [])

      const again = yield* begun(id)
      assert.notStrictEqual(again.change, signed.change)
      assert.strictEqual((yield* finishOver(phone, again)).status, 200)
      assert.isTrue(deny(yield* send(merge("token-3"))).pending_approval)
      assert.strictEqual((yield* send(equalMerge("token-4"))).decision, "allow")
    }).pipe(Effect.provide(worldLayer(worldWithPr()))),
  )

  it.effect("a request that joined and gave way to the page's own again leaves the tap good", () =>
    Effect.gen(function* () {
      const { browser, phone } = yield* signedIn
      yield* send(merge("token-1"))
      const id = yield* onlyPending(browser)
      const signed = yield* begun(id)
      yield* send(equalMerge("token-2"))
      yield* send(merge("token-3"))
      assert.strictEqual((yield* finishOver(phone, signed)).status, 200)
      assert.strictEqual((yield* send(merge("token-4"))).decision, "allow")
    }).pipe(Effect.provide(worldLayer(worldWithPr()))),
  )

  it.effect("a ceremony another version of scro began is gone", () =>
    Effect.gen(function* () {
      const { browser, phone } = yield* signedIn
      yield* send(merge("token-1"))
      const signed = yield* begun(yield* onlyPending(browser))
      const sql = yield* SqlClient.SqlClient
      yield* sql`UPDATE ceremonies SET data = json_remove(data, '$.fingerprint')`
      const refused = yield* finishOver(phone, signed)
      assert.strictEqual(refused.status, 410)
      assert.deepInclude(refused.body, { error: "ceremony_gone" })
    }).pipe(Effect.provide(worldLayer(worldWithPr()))),
  )

  it.effect("refuses a finish once the approval is no longer pending", () =>
    Effect.gen(function* () {
      const { browser, phone } = yield* signedIn
      yield* send(merge("token-1"))
      const id = yield* onlyPending(browser)
      const signed = yield* begun(id)
      assert.strictEqual((yield* browser.post(denyApprovalRoute, "/api/approvals/deny", { approvalId: id, standing: true })).status, 200)
      const refused = yield* finishOver(phone, signed)
      assert.strictEqual(refused.status, 409)
      assert.deepInclude(refused.body, { error: "not_pending" })
      assert.deepStrictEqual(yield* approveAudits, [])
    }).pipe(Effect.provide(worldLayer(worldWithPr()))),
  )
})

const githubMerge: AgentRequest = {
  method: "PUT",
  url: "https://api.github.com/repos/octo/hello/pulls/12/merge",
  body: JSON.stringify({ sha: shaA, merge_method: "squash" }),
}

const pendingOf = (answer: Answer) => {
  if (answer.decision !== "deny") return assert.fail(`expected deny, got ${answer.decision}`)
  return answer.pending_approval
}

describe("pending_approval on the GitHub gate's denies (aws-gate.md §5)", () => {
  it.effect("is true for a hold that ended pending or was abandoned pending, false once the person decided", () =>
    Effect.gen(function* () {
      const { browser } = yield* signedIn
      const held = yield* Effect.forkChild(brokerCall(githubMerge))
      const [id = ""] = yield* pendingApprovals(browser)
      yield* runOutHold()
      const waiting = yield* Fiber.join(held)
      assert.match(denyReason(waiting), /is waiting for approval/)
      assert.isTrue(pendingOf(waiting))

      const client = new AbortController()
      const abandoned = yield* Effect.forkChild(brokerCall(githubMerge, client.signal))
      yield* holding(1)
      client.abort()
      const gone = yield* Fiber.join(abandoned)
      assert.match(denyReason(gone), /the call ended/)
      assert.isTrue(pendingOf(gone))

      const decided = yield* Effect.forkChild(brokerCall(githubMerge))
      yield* pendingApprovals(browser)
      assert.strictEqual((yield* browser.post(denyApprovalRoute, "/api/approvals/deny", { approvalId: id, standing: true })).status, 200)
      const personDenied = yield* Fiber.join(decided)
      assert.match(denyReason(personDenied), /the person denied/)
      assert.isFalse(pendingOf(personDenied))
      // The standing deny names the denied approval, which is no longer pending.
      assert.isFalse(pendingOf(yield* brokerCall(githubMerge)))
    }).pipe(Effect.provide(worldLayer(worldWithPr()))),
  )

  it.effect("is false on a policy deny, a locked action, an unclassified call, no-gate and a malformed call", () =>
    Effect.gen(function* () {
      assert.isFalse(pendingOf(yield* brokerCall({ method: "PATCH", url: "https://api.github.com/repos/octo/hello", body: "{}" })))
      assert.isFalse(pendingOf(yield* brokerCall({ method: "DELETE", url: "https://api.github.com/repos/octo/hello" })))
      assert.isFalse(
        pendingOf(
          yield* brokerCall({ method: "POST", url: "https://api.github.com/graphql", body: JSON.stringify({ query: "mutation {" }) }),
        ),
      )
      const noGate = yield* brokerPost(JSON.stringify({ ...callFor({ method: "GET", url: "https://api.github.com/" }), gate: "nope" }))
      assert.deepInclude(noGate.body, { decision: "deny", pending_approval: false })
      const malformed = yield* brokerPost("{}", brokerSecret)
      assert.deepInclude(malformed.body, { decision: "deny", pending_approval: false })
    }).pipe(Effect.provide(worldLayer(new TestWorld()))),
  )
})

/** Every row of every table the gate stores, as one text. */
const storedText = Effect.gen(function* () {
  const sql = yield* SqlClient.SqlClient
  const tables = Schema.decodeUnknownSync(Schema.Array(Schema.Struct({ name: Schema.String })))(
    yield* sql`SELECT name FROM sqlite_master WHERE type = 'table'`,
  )
  const rows = yield* Effect.forEach(tables, ({ name }) => sql`SELECT * FROM ${sql.literal(`"${name}"`)}`)
  return JSON.stringify(rows)
})

const hexSha256 = (text: string) => Effect.map(sha256(utf8(text)), Hex.encode)

/** The GitHub module as a gate whose asks answer at once and whose fingerprint keeps `request_hash`. */
const plainGate: ServedGate<GithubGateTypes, GithubGateServices> = { ...fakeGate, module: { ...fakeGate.module, retryRequest: () => undefined } }
const plain = handlerFor(plainGate)

// spar-13 §4: a body can carry a secret, and a plain SHA-256 of it, or a
// hash over one, lets a reader of the database test guesses offline.
describe("C86: nothing stored or audited is an unkeyed hash of a body", () => {
  it.effect("keeps no body's SHA-256, request_hash or unkeyed fingerprint through an ask, a join, an approve and a consume", () =>
    Effect.gen(function* () {
      const { phone, browser } = yield* signedIn
      const first = merge("token-1")
      yield* send(first)
      const id = yield* onlyPending(browser)
      const signed = yield* begun(id)
      const second = merge("token-2")
      yield* send(second)
      assert.strictEqual((yield* finishOver(phone, signed)).status, 200)
      const third = merge("token-3")
      assert.strictEqual((yield* send(third)).decision, "allow")

      const stored = yield* storedText
      const key = retryKey(brokerSecret)
      for (const call of [first, second, third]) {
        const requestHash = yield* allowRequestHash(call, "github-main")
        const digest = yield* retryDigest(call, "github-main", retryRequest(call), key)
        for (const plainHash of [call.body_sha256, requestHash, yield* hexSha256(`laptop${requestHash}`), yield* hexSha256(`laptop${digest}`)]) {
          assert.notInclude(stored, plainHash)
        }
      }
      assert.include(stored, yield* hmacOf(first))
      assert.include(stored, yield* hmacOf(second))
    }).pipe(Effect.provide(worldLayer(worldWithPr()))),
  )

  it.effect("stores the fingerprint keyed with the retry key, which a restart derives again from the seam secret", () =>
    Effect.gen(function* () {
      const { browser } = yield* signedIn
      const call = merge("token-1")
      yield* Effect.gen(function* () {
        const { outcome } = yield* plain.decide(call, new AbortController().signal)
        return yield* plain.answer(call, outcome)
      })
      const id = yield* onlyPending(browser)
      const record = Option.getOrThrow(yield* (yield* ApprovalStore).find(id))
      const requestHash = yield* allowRequestHash(call, "github-main")
      assert.strictEqual(record.fingerprint, yield* authorizeRequestFingerprint(call, "github-main", retryKey(brokerSecret)))
      assert.notStrictEqual(record.fingerprint, yield* hexSha256(`laptop${requestHash}`))
      const stored = yield* storedText
      for (const plainHash of [call.body_sha256, requestHash, yield* hexSha256(`laptop${requestHash}`)]) assert.notInclude(stored, plainHash)
    }).pipe(Effect.provide(worldLayer(worldWithPr()))),
  )
})
