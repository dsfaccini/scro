import { createHash } from "node:crypto"
import { assert, describe, it } from "@effect/vitest"
import {
  bodyHmac,
  bodyPreviewLimit,
  githubBodyPreviewLimit,
  maxAuthorizeCallBytes,
  maxBodyPreviewLimit,
  minBodyPreviewLimit,
  RenderModel,
} from "@scro/core"
import { defaultPolicy, operationFactKey, parseIntent, secretPayloadFactKey } from "@scro/core/github"
// The proxy process's request_hash vectors, copied into core.
import vectors from "../../../../../../proxy/docs/testdata/request_hash.json"
import { Effect, Fiber, Layer, Option, Result, Schema } from "effect"
import { SqlClient } from "effect/sql"
import { TestClock } from "effect/testing"
import {
  type AgentRequest,
  Answer,
  approvalDetail,
  approve,
  brokerCall,
  brokerPost,
  brokerSecret,
  callFor,
  decode,
  denyReason,
  holding,
  newAuthenticator,
  origin,
  pendingApprovals,
  queue,
  runOutHold,
  setUp,
  TestBrowser,
  TestWorld,
  vaultCall,
  worldLayer,
} from "../../../test/harness"
import { type FakeReply, fakeBroker, type GithubCall } from "../../../test/fake-broker"
import { denyApprovalRoute } from "../approvals/handlers"
import { appLayer } from "../app-layer"
import { WebConfig } from "../config"
import { bodyKey } from "../crypto"
import { okDenyAnswer } from "../github/answers"
import { authorize, heldApprovalsPerAgent } from "./authorize"

const minutes = (n: number) => n * 60_000
const shaA = "a".repeat(40)
const shaB = "b".repeat(40)
const changedApproval = "scro: denied the request: it no longer does what was approved\nAsk again: the approval covered the request as it was."

const merge = (pr = 12, headSha = shaA): AgentRequest => ({
  method: "PUT",
  url: `https://api.github.com/repos/octo/hello/pulls/${pr}/merge`,
  body: JSON.stringify({ sha: headSha, merge_method: "squash" }),
})

const worldWithPr = () => {
  const world = new TestWorld()
  for (const number of [12, 13]) {
    world.setPullRequest({ repo: "octo/hello", number, base: "main", headSha: shaA, title: "Fix typo", labels: [] })
  }
  return world
}

/** A server with one passkey, "phone", and a browser signed in with it. */
const signedIn = Effect.gen(function* () {
  const browser = new TestBrowser()
  const phone = newAuthenticator()
  const reply = yield* setUp(browser, phone)
  assert.strictEqual(reply.status, 200)
  return { browser, phone }
})

const DenyBody = Schema.fromJsonString(Schema.Struct({ message: Schema.String, documentation_url: Schema.String }))

const denied = (answer: Answer) => {
  if (answer.decision !== "deny") return assert.fail(`expected deny, got ${answer.decision}`)
  return answer
}

const restMessage = (answer: Answer) => Schema.decodeUnknownSync(DenyBody)(denied(answer).body)

/** The `request_hash` the proxy process recomputes for `request` sent with `credential`. */
const expectedHash = (request: AgentRequest, credential = "github-main") => {
  const call = callFor(request)
  const headers = Object.keys(call.headers)
    .sort()
    .map((name) => `${name}:${call.headers[name]}\n`)
    .join("")
  return createHash("sha256")
    .update(`egress-broker/v2/request\n${credential}\n${call.method}\n${call.url}\n${headers}\n${call.body_sha256}`)
    .digest("hex")
}

/** The `allow` that sends `request` with `credential`. */
const allowed = (request: AgentRequest, credential = "github-main") => ({
  decision: "allow" as const,
  credential_id: credential,
  request_hash: expectedHash(request, credential),
})

describe("authorize: allow and deny", () => {
  it.effect("allows a read with the proxy process's request hash", () =>
    Effect.gen(function* () {
      const request = { method: "GET", url: "https://api.github.com/repos/octo/hello" }
      const answer = yield* brokerCall(request)
      assert.deepStrictEqual(answer, allowed(request))
    }).pipe(Effect.provide(worldLayer(new TestWorld()))),
  )

  it.effect("reproduces the proxy process's request_hash test vector, naming the credential", () =>
    Effect.gen(function* () {
      const vector = vectors.vectors[1]
      if (vector === undefined) return assert.fail("missing vector")
      const answer = yield* brokerCall({
        method: vector.method,
        url: vector.url,
        headers: vector.headers,
        body: vector.body,
        candidates: [vector.credential_id],
      })
      assert.deepStrictEqual(answer, {
        decision: "allow",
        credential_id: vector.credential_id,
        request_hash: vector.request_hash,
      })
    }).pipe(Effect.provide(worldLayer(new TestWorld()))),
  )

  it.effect("denies with a GitHub error that names the action and target", () =>
    Effect.gen(function* () {
      const answer = yield* brokerCall({
        method: "PATCH",
        url: "https://api.github.com/repos/Octo/Hello",
        body: JSON.stringify({ has_wiki: false }),
      })
      const deny = denied(answer)
      assert.strictEqual(deny.status, 403)
      assert.strictEqual(deny.content_type, "application/json; charset=utf-8")
      const body = restMessage(answer)
      assert.strictEqual(body.message, "scro: denied repo.settings on octo/hello: the policy denies it")
      assert.strictEqual(body.documentation_url, "http://localhost:3000/approvals")
    }).pipe(Effect.provide(worldLayer(new TestWorld()))),
  )

  it.effect("denies a locked action whatever the policy says", () =>
    Effect.gen(function* () {
      const answer = yield* brokerCall({
        method: "POST",
        url: "https://api.github.com/repos/octo/hello/keys",
        body: JSON.stringify({ title: "deploy", key: "ssh-ed25519 AAAA" }),
      })
      assert.match(restMessage(answer).message, /credential\.write on octo\/hello: the action is locked/)
    }).pipe(Effect.provide(worldLayer(new TestWorld()))),
  )

  it.effect("answers /graphql with GraphQL errors", () =>
    Effect.gen(function* () {
      const answer = denied(
        yield* brokerCall({
          method: "POST",
          url: "https://api.github.com/graphql",
          body: JSON.stringify({ query: "mutation { mergePullRequest(" }),
        }),
      )
      const body = Schema.decodeUnknownSync(
        Schema.fromJsonString(Schema.Struct({ errors: Schema.Array(Schema.Struct({ message: Schema.String })) })),
      )(answer.body)
      assert.strictEqual(answer.status, 200)
      assert.strictEqual(body.errors.length, 1)
      assert.match(body.errors[0]?.message ?? "", /^scro: denied POST \/graphql: GraphQL document does not parse/)
    }).pipe(Effect.provide(worldLayer(new TestWorld()))),
  )

  it.effect("denies an unpinned merge and says how to pin it (D18)", () =>
    Effect.gen(function* () {
      const answer = yield* brokerCall({
        method: "PUT",
        url: "https://api.github.com/repos/octo/hello/pulls/12/merge",
        body: JSON.stringify({ merge_method: "squash" }),
      })
      assert.match(restMessage(answer).message, /^scro: denied PUT \/repos\/octo\/hello\/pulls\/12\/merge: the merge must pin the PR head commit\. Rerun with `gh pr merge --match-head-commit <sha>`/)
    }).pipe(Effect.provide(worldLayer(worldWithPr()))),
  )

  it.effect("denies a merge whose base cannot be resolved", () =>
    Effect.gen(function* () {
      const answer = yield* brokerCall(merge(99))
      assert.match(restMessage(answer).message, /pr\.merge on octo\/hello#99: it could not look up its base on GitHub\nIf what the request names exists/)
    }).pipe(Effect.provide(worldLayer(worldWithPr()))),
  )

  it.effect("C247: a rerun whose run GitHub does not have, or of a job, says why a retry fails the same way", () =>
    Effect.gen(function* () {
      const missing = yield* brokerCall({ method: "POST", url: "https://api.github.com/repos/octo/hello/actions/runs/999/rerun" })
      assert.match(
        restMessage(missing).message,
        /it could not look up the workflow run it repeats: GitHub has no workflow run 999 in octo\/hello that the vaulted token can read\nCheck the run id; sending the same request again fails the same way/,
      )
      const job = yield* brokerCall({ method: "POST", url: "https://api.github.com/repos/octo/hello/actions/jobs/5/rerun" })
      assert.match(restMessage(job).message, /names no workflow run scro can look up\nRerun the workflow run by its id instead: gh run rerun <run-id>/)
    }).pipe(Effect.provide(worldLayer(worldWithPr()))),
  )
})

describe("authorize: the proxy process call", () => {
  it.effect("refuses a wrong or missing bearer with 401", () =>
    Effect.gen(function* () {
      const payload = JSON.stringify(callFor({ method: "GET", url: "https://api.github.com/user" }))
      assert.strictEqual((yield* brokerPost(payload, `${brokerSecret}x`)).status, 401)
      assert.strictEqual((yield* brokerPost(payload, null)).status, 401)
      assert.strictEqual((yield* brokerPost(payload, brokerSecret.slice(0, -1))).status, 401)
    }).pipe(Effect.provide(worldLayer(new TestWorld()))),
  )

  it.effect("answers 503 while no seam secret is configured", () =>
    Effect.gen(function* () {
      const payload = JSON.stringify(callFor({ method: "GET", url: "https://api.github.com/user" }))
      assert.strictEqual((yield* brokerPost(payload)).status, 503)
    }).pipe(
      Effect.provide(
        appLayer(
          Layer.effect(WebConfig, WebConfig.make({ origin: "http://localhost:3000", databasePath: ":memory:" })),
        ),
      ),
    ),
  )

  it.effect("denies malformed input with 502", () =>
    Effect.gen(function* () {
      const good = callFor({ method: "GET", url: "https://api.github.com/user", body: "x" })
      const cases: ReadonlyArray<string> = [
        "not json",
        JSON.stringify({ ...good, agent_id: undefined }),
        JSON.stringify({ ...good, body_b64: "eA==" }),
        JSON.stringify({ ...good, body_sha256: "0".repeat(64) }),
        JSON.stringify({ ...good, body_truncated: true }),
        JSON.stringify({ ...good, body_b64: Buffer.alloc(bodyPreviewLimit).toString("base64url"), body_truncated: true }),
        JSON.stringify({ ...good, method: "get" }),
        JSON.stringify({ ...good, url: "http://api.github.com/user" }),
        JSON.stringify({ ...good, headers: { accept: "a\nb" } }),
        JSON.stringify({ ...good, headers: { accept: "a\x01b" } }),
        JSON.stringify({ ...good, headers: { accept: "a\x7fb" } }),
        JSON.stringify({ ...good, headers: { Accept: "a" } }),
        JSON.stringify({ ...good, headers: { "x-amz-meta-a b": "a" } }),
        JSON.stringify({ ...good, headers: { "x-amz-meta-a:b": "a" } }),
        JSON.stringify({ ...good, signing: undefined }),
        JSON.stringify({ ...good, signing: {} }),
        JSON.stringify({ ...good, signing: { service: "bedrock", region: "us-east-1" } }),
        JSON.stringify({ ...good, agent_addr: undefined }),
        JSON.stringify({ ...good, gate: undefined }),
        JSON.stringify({ ...good, gate: "" }),
        JSON.stringify({ ...good, gate: "GitHub" }),
        JSON.stringify({ ...good, gate: "git-hub" }),
        JSON.stringify({ ...good, gate: 1 }),
      ]
      for (const payload of cases) {
        const reply = yield* brokerPost(payload)
        assert.strictEqual(reply.status, 200, payload)
        const body = Schema.decodeUnknownSync(Schema.Struct({ decision: Schema.String, status: Schema.Number }))(reply.body)
        assert.deepStrictEqual(body, { decision: "deny", status: 502 }, payload)
      }
      // Horizontal tab stays allowed in wellFormed off AWS (RFC 9110).
      const tabReply = yield* brokerPost(JSON.stringify({ ...good, headers: { accept: "a\tb" } }))
      assert.strictEqual(tabReply.status, 200)
      const tabBody = Schema.decodeUnknownSync(Schema.Struct({ decision: Schema.String, status: Schema.Number }))(tabReply.body)
      assert.notStrictEqual(tabBody.status, 502)
    }).pipe(Effect.provide(worldLayer(new TestWorld()))),
  )

  it.effect("denies a chunked call past its cap with 502, and reads it no further (C296)", () =>
    Effect.gen(function* () {
      const chunkBytes = 64 * 1024
      const totalChunks = Math.ceil(maxAuthorizeCallBytes(maxBodyPreviewLimit) / chunkBytes) + 20
      let sent = 0
      const body = new ReadableStream<Uint8Array>({
        pull: (controller) => {
          if (sent === totalChunks) return controller.close()
          sent++
          controller.enqueue(new Uint8Array(chunkBytes).fill(0x20))
        },
      })
      const init: RequestInit & { readonly duplex: "half" } = {
        method: "POST",
        headers: { "content-type": "application/json", authorization: `Bearer ${brokerSecret}` },
        body,
        duplex: "half",
      }
      const reply = yield* authorize(new Request(`${origin}/v1/authorize`, init))
      const answer = Schema.decodeUnknownSync(Schema.Struct({ decision: Schema.String, status: Schema.Number }))(yield* Effect.promise((): Promise<unknown> => reply.json()))
      assert.deepStrictEqual(answer, { decision: "deny", status: 502 })
      assert.isBelow(sent, totalChunks)
    }).pipe(Effect.provide(worldLayer(new TestWorld()))),
  )
})

describe("authorize: the sigv4 members (proxy/docs/design/aws-proxy.md §10)", () => {
  it.effect("reads a call with its sigv4 row and declared headers, and the AWS gate answers in the row's error shape", () =>
    Effect.gen(function* () {
      const body = JSON.stringify({ modelId: "m" })
      const call = {
        ...callFor({
          method: "POST",
          url: "https://bedrock-runtime.us-east-1.amazonaws.com/model/m/invoke",
          headers: {
            "content-type": "application/json",
            "x-amzn-bedrock-guardrailidentifier": "g",
            "x-amz-meta-build_id.v2": "7",
            "x-amz-target": "x",
          },
          body,
        }),
        gate: "aws",
        signing: { service: "bedrock", region: "us-east-1", service_model: "bedrock-runtime" },
      }
      const reply = yield* brokerPost(JSON.stringify(call))
      const answer = Schema.decodeUnknownSync(
        Schema.Struct({ decision: Schema.String, status: Schema.Number, content_type: Schema.String, body: Schema.String, pending_approval: Schema.Boolean }),
      )(reply.body)
      assert.deepInclude(answer, { decision: "deny", status: 403, content_type: "application/json", pending_approval: false })
      assert.match(answer.body, /^\{"__type":"AccessDeniedException","message":"scro: denied POST bedrock-runtime\.us-east-1\.amazonaws\.com\/model\/m\/invoke: /)
    }).pipe(Effect.provide(worldLayer(new TestWorld()))),
  )
})

describe("authorize: one wire, the proxy process's credential groups", () => {
  it.effect("refuses the retired wire v1 call, one credential_id and no agent_addr, as unreadable", () =>
    Effect.gen(function* () {
      const { credential_ids: _ids, agent_addr: _addr, ...rest } = callFor({ method: "GET", url: "https://api.github.com/user" })
      for (const payload of [{ ...rest, credential_id: "github-main" }, { ...rest, credential_ids: ["github-main"] }]) {
        const reply = yield* brokerPost(JSON.stringify(payload))
        const body = Schema.decodeUnknownSync(Schema.Struct({ decision: Schema.String, status: Schema.Number }))(reply.body)
        assert.deepStrictEqual(body, { decision: "deny", status: 502 })
      }
    }).pipe(Effect.provide(worldLayer(new TestWorld()))),
  )
})

describe("authorize: ask", () => {
  it.effect("holds an ask and allows once the person approves in time", () => {
    const world = worldWithPr()
    return Effect.gen(function* () {
      const { browser, phone } = yield* signedIn
      const held = yield* Effect.forkChild(brokerCall(merge()))
      const [id = ""] = yield* pendingApprovals(browser)
      assert.deepStrictEqual(world.notices, [`Merge a pull request: "pr.merge octo/hello#12 base main"`])
      assert.strictEqual((yield* approve(browser, phone, id)).status, 200)
      assert.deepStrictEqual(yield* Fiber.join(held), allowed(merge()))
    }).pipe(Effect.provide(worldLayer(world)))
  })

  it.effect("shows the approval URL after the hold and asks again after the gate issues an allow", () =>
    Effect.gen(function* () {
      const { browser, phone } = yield* signedIn
      const held = yield* Effect.forkChild(brokerCall(merge()))
      const [id = ""] = yield* pendingApprovals(browser)
      yield* runOutHold()
      const message = restMessage(yield* Fiber.join(held))
      assert.strictEqual(
        message.message,
        `scro: pr.merge octo/hello#12 base main is waiting for approval\nApprove it at http://localhost:3000/approvals/${id} (approval ${id}), then retry the same command within 15 minutes.\nIf the person wants such requests to stop asking, "Stop asking" on that page drafts the rule for them to sign; do not hand them rule JSON.`,
      )
      assert.strictEqual(message.documentation_url, `http://localhost:3000/approvals/${id}`)

      assert.strictEqual((yield* approve(browser, phone, id)).status, 200)
      assert.deepStrictEqual(yield* brokerCall(merge()), allowed(merge()))
      assert.strictEqual((yield* approvalDetail(browser, id)).status, "consumed")

      const second = yield* Effect.forkChild(brokerCall(merge()))
      const [again = ""] = yield* pendingApprovals(browser)
      assert.notStrictEqual(again, id)
      yield* runOutHold()
      assert.match(restMessage(yield* Fiber.join(second)).message, /is waiting for approval/)
    }).pipe(Effect.provide(worldLayer(worldWithPr()))),
  )

  it.effect("spar-03 §5: a retry with other forwarded headers or URL spelling does not ride a late approval", () =>
    Effect.gen(function* () {
      const { browser, phone } = yield* signedIn
      const held = yield* Effect.forkChild(brokerCall(merge()))
      const [id = ""] = yield* pendingApprovals(browser)
      yield* runOutHold()
      yield* Fiber.join(held)
      assert.strictEqual((yield* approve(browser, phone, id)).status, 200)
      const headers = callFor(merge()).headers
      for (const variant of [
        { ...merge(), headers: { ...headers, "x-github-api-version": "2026-03-10" } },
        { ...merge(), headers: { ...headers, accept: "application/vnd.github.v3.diff" } },
        { ...merge(), url: merge().url.replace("octo/hello", "Octo/Hello") },
      ]) {
        const retry = yield* Effect.forkChild(brokerCall(variant))
        const pending = yield* pendingApprovals(browser)
        assert.isFalse(pending.includes(id))
        yield* runOutHold()
        assert.match(restMessage(yield* Fiber.join(retry)).message, /is waiting for approval/)
      }
      assert.strictEqual((yield* brokerCall(merge())).decision, "allow")
    }).pipe(Effect.provide(worldLayer(worldWithPr()))),
  )

  it.effect("a late approval is no good 15 minutes after approving", () =>
    Effect.gen(function* () {
      const { browser, phone } = yield* signedIn
      const held = yield* Effect.forkChild(brokerCall(merge()))
      const [id = ""] = yield* pendingApprovals(browser)
      yield* runOutHold()
      yield* Fiber.join(held)
      assert.strictEqual((yield* approve(browser, phone, id)).status, 200)
      yield* TestClock.adjust(minutes(15))
      const retry = yield* Effect.forkChild(brokerCall(merge()))
      yield* pendingApprovals(browser)
      yield* runOutHold()
      assert.match(restMessage(yield* Fiber.join(retry)).message, /is waiting for approval/)
    }).pipe(Effect.provide(worldLayer(worldWithPr()))),
  )

  it.effect("identical requests share one approval; another body gets its own", () => {
    const world = worldWithPr()
    return Effect.gen(function* () {
      const { browser } = yield* signedIn
      const calls = yield* Effect.forkChild(
        Effect.all([brokerCall(merge()), brokerCall(merge()), brokerCall(merge(13))], { concurrency: "unbounded" }),
      )
      yield* holding(3)
      const pending = (yield* queue(browser)).agents.flatMap((a) => a.approvals)
      assert.strictEqual(pending.length, 2)
      // The second approval is announced with the first's window (spar-08 §3).
      assert.strictEqual(world.notices.length, 1)
      yield* runOutHold(3)
      assert.deepStrictEqual(world.notices.slice(1), ["machine laptop has 2 requests to decide"])
      const [first, second, third] = (yield* Fiber.join(calls)).map((a) => restMessage(a).documentation_url)
      assert.strictEqual(first, second)
      assert.notStrictEqual(first, third)
    }).pipe(Effect.provide(worldLayer(world)))
  })

  it.effect("the person's deny ends the hold with a deny that says why and when the agent may ask again", () =>
    Effect.gen(function* () {
      const { browser } = yield* signedIn
      const held = yield* Effect.forkChild(brokerCall(merge()))
      const [id = ""] = yield* pendingApprovals(browser)
      const denied = yield* browser.post(denyApprovalRoute, "/api/approvals/deny", {
        approvalId: id,
        reason: " fix CI\u200b first\n",
        standing: true,
      })
      assert.strictEqual(denied.status, 200)
      // persona-03 §7: the person's reason, invisible characters stripped, and times a person reads.
      assert.strictEqual(
        restMessage(yield* Fiber.join(held)).message,
        `scro: the person denied pr.merge octo/hello#12 base main at 00:00 UTC (just now) (approval ${id})\nThe person said: “fix CI first”\nDo not send it again: scro denies the same request, however it is worded, without asking until 01:00 UTC (in 60 min). Ask the person what to do instead.`,
      )
      const tooLong = yield* browser.post(denyApprovalRoute, "/api/approvals/deny", { approvalId: id, reason: "x".repeat(501) })
      assert.strictEqual(tooLong.status, 400)
    }).pipe(Effect.provide(worldLayer(worldWithPr()))),
  )

  it.effect("a deny stands for an hour: the same request is denied at once, opening and notifying nothing", () => {
    const world = worldWithPr()
    return Effect.gen(function* () {
      const { browser } = yield* signedIn
      const held = yield* Effect.forkChild(brokerCall(merge()))
      const [id = ""] = yield* pendingApprovals(browser)
      yield* runOutHold()
      yield* Fiber.join(held)
      yield* TestClock.adjust(minutes(5))
      assert.strictEqual((yield* browser.post(denyApprovalRoute, "/api/approvals/deny", { approvalId: id, standing: true })).status, 200)

      // No hold: the retry answers without the clock moving.
      const retry = restMessage(yield* brokerCall(merge()))
      assert.strictEqual(
        retry.message,
        `scro: the person denied pr.merge octo/hello#12 base main at 00:06 UTC (just now) (approval ${id})\nDo not send it again: scro denies the same request, however it is worded, without asking until 01:07 UTC (in 60 min). Ask the person what to do instead.`,
      )
      assert.strictEqual(retry.documentation_url, `http://localhost:3000/approvals/${id}`)
      assert.deepStrictEqual((yield* queue(browser)).agents, [])
      assert.strictEqual(world.notices.length, 1)

      // Another request still asks.
      const other = yield* Effect.forkChild(brokerCall(merge(13)))
      yield* pendingApprovals(browser)
      yield* runOutHold()
      assert.match(restMessage(yield* Fiber.join(other)).message, /is waiting for approval/)

      // An hour after the deny, the same request asks the person again.
      yield* TestClock.adjust(minutes(60))
      const again = yield* Effect.forkChild(brokerCall(merge()))
      const pending = yield* pendingApprovals(browser)
      assert.isFalse(pending.includes(id))
      yield* runOutHold()
      assert.match(restMessage(yield* Fiber.join(again)).message, /is waiting for approval/)
      assert.strictEqual(world.notices.length, 3)
    }).pipe(Effect.provide(worldLayer(world)))
  })

  it.effect("a deny covers its request only: the agent reads not to send it again, and a retry asks again", () =>
    Effect.gen(function* () {
      const { browser } = yield* signedIn
      const held = yield* Effect.forkChild(brokerCall(merge()))
      const [id = ""] = yield* pendingApprovals(browser)
      assert.strictEqual((yield* browser.post(denyApprovalRoute, "/api/approvals/deny", { approvalId: id })).status, 200)
      assert.strictEqual(
        restMessage(yield* Fiber.join(held)).message,
        `scro: the person denied pr.merge octo/hello#12 base main (approval ${id})\nDo not send it again; ask the person what to do instead.`,
      )
      const retry = yield* Effect.forkChild(brokerCall(merge()))
      const pending = yield* pendingApprovals(browser)
      assert.isFalse(pending.includes(id))
      assert.strictEqual(pending.length, 1)
      yield* runOutHold()
      assert.match(restMessage(yield* Fiber.join(retry)).message, /is waiting for approval/)
    }).pipe(Effect.provide(worldLayer(worldWithPr()))),
  )

  it.effect(`caps held approvals at ${heldApprovalsPerAgent} per agent`, () => {
    const world = new TestWorld()
    for (let number = 1; number <= heldApprovalsPerAgent + 1; number++) {
      world.setPullRequest({ repo: "octo/hello", number, base: "main", headSha: shaA, title: "t", labels: [] })
    }
    return Effect.gen(function* () {
      const { browser } = yield* signedIn
      const held = yield* Effect.forkChild(
        Effect.all(
          Array.from({ length: heldApprovalsPerAgent }, (_, i) => brokerCall(merge(i + 1))),
          { concurrency: "unbounded" },
        ),
      )
      yield* holding(heldApprovalsPerAgent)
      const over = denied(yield* brokerCall(merge(heldApprovalsPerAgent + 1)))
      assert.strictEqual(over.status, 429)
      const other = yield* Effect.forkChild(brokerCall({ ...merge(heldApprovalsPerAgent + 1), agentId: "other" }))
      yield* holding(heldApprovalsPerAgent + 1)
      assert.strictEqual((yield* queue(browser)).agents.length, 2)
      yield* runOutHold(6)
      yield* Fiber.join(held)
      yield* Fiber.join(other)
    }).pipe(Effect.provide(worldLayer(world)))
  })

  it.effect("an approval the agent stopped waiting for stays pending but frees its place under the cap", () => {
    const world = new TestWorld()
    for (let number = 1; number <= heldApprovalsPerAgent + 1; number++) {
      world.setPullRequest({ repo: "octo/hello", number, base: "main", headSha: shaA, title: "t", labels: [] })
    }
    return Effect.gen(function* () {
      const { browser } = yield* signedIn
      const held = yield* Effect.forkChild(
        Effect.all(
          Array.from({ length: heldApprovalsPerAgent }, (_, i) => brokerCall(merge(i + 1))),
          { concurrency: "unbounded" },
        ),
      )
      yield* runOutHold(heldApprovalsPerAgent)
      yield* Fiber.join(held)
      const stale = (yield* queue(browser)).agents.flatMap((a) => a.approvals)
      assert.strictEqual(stale.length, heldApprovalsPerAgent)
      assert.isTrue(stale.every((a) => !a.waiting))

      const next = yield* Effect.forkChild(brokerCall(merge(heldApprovalsPerAgent + 1)))
      yield* holding(1)
      const queued = (yield* queue(browser)).agents.flatMap((a) => a.approvals)
      assert.strictEqual(queued.length, heldApprovalsPerAgent + 1)
      assert.deepStrictEqual(
        queued.filter((a) => a.waiting).map((a) => a.summary),
        [`pr.merge octo/hello#${heldApprovalsPerAgent + 1} base main`],
      )
      yield* runOutHold()
      assert.match(restMessage(yield* Fiber.join(next)).message, /is waiting for approval/)
    }).pipe(Effect.provide(worldLayer(world)))
  })
})

describe("authorize: merges (D19)", () => {
  it.effect("denies a retry whose head moved since the late approval, and spends nothing", () => {
    const world = worldWithPr()
    return Effect.gen(function* () {
      const { browser, phone } = yield* signedIn
      const held = yield* Effect.forkChild(brokerCall(merge()))
      const [id = ""] = yield* pendingApprovals(browser)
      yield* runOutHold()
      yield* Fiber.join(held)
      assert.strictEqual((yield* approve(browser, phone, id)).status, 200)
      world.setPullRequest({ repo: "octo/hello", number: 12, base: "main", headSha: shaB, title: "Fix typo", labels: [] })
      const answer = denied(yield* brokerCall(merge()))
      assert.strictEqual(answer.status, 409)
      assert.match(restMessage(answer).message, new RegExp(`the merge pins head ${shaA}, but octo/hello#12 has head ${shaB} now`))
    }).pipe(Effect.provide(worldLayer(world)))
  })
})

/** GitHub behind the fake broker, answering pull request lookups from `world`. */
const githubOf =
  (world: TestWorld) =>
  (call: GithubCall): FakeReply => {
    if (call.operation === "ScroGitmodules") return { json: { data: { repository: { object: { __typename: "Commit", file: null } } } } }
    // The facts a merge's exclusions read (approval-options §6.5): its head in the repo, no file changed.
    const rest = /^GET \/repos\/([^/]+\/[^/]+)\/pulls\/(\d+)$/.exec(call.operation)
    if (rest !== null) {
      const found = world.github.pullRequests.find((p) => p.repo === rest[1] && p.number === Number(rest[2]))
      if (found === undefined) return { json: { message: "Not Found" }, status: 404 }
      const head = { ref: "fix", repo: { full_name: found.repo } }
      return { json: { number: found.number, state: "open", merged: false, head, base: { repo: { full_name: found.repo } }, auto_merge: null, labels: [] } }
    }
    const pr = world.github.pullRequests.find(
      (p) => p.repo === `${call.variables["owner"]}/${call.variables["name"]}` && p.number === call.variables["number"],
    )
    if (pr === undefined) return { json: { data: null, errors: [{ type: "NOT_FOUND" }] } }
    if (call.operation === "ScroPullRequestFiles") {
      const files = { pageInfo: { hasNextPage: false, endCursor: null }, nodes: [] }
      return { json: { data: { repository: { pullRequest: { headRefOid: pr.headSha, changedFiles: 0, additions: 0, deletions: 0, files } } } } }
    }
    if (call.operation !== "ScroPullRequest") return { json: { data: null, errors: [{ type: "NOT_FOUND" }] } }
    const labels = { totalCount: pr.labels.length, nodes: pr.labels.map((name) => ({ name })) }
    return {
      json: {
        data: {
          repository: {
            pullRequest: { title: pr.title, baseRefName: pr.base, headRefOid: pr.headSha, labels },
          },
        },
      },
    }
  }

describe("authorize: lookups through the proxy process's read-through fetch", () => {
  it.effect("reads the PR once before the hold and once after it, then denies if its base moved", () => {
    const world = worldWithPr()
    return Effect.gen(function* () {
      const { broker, url } = yield* fakeBroker(githubOf(world))
      const prReads = () => broker.forwarded.filter((call) => call.operation === "ScroPullRequest").length
      yield* Effect.gen(function* () {
        const { browser, phone } = yield* signedIn
        const held = yield* Effect.forkChild(brokerCall(merge()))
        const [id = ""] = yield* pendingApprovals(browser)
        assert.strictEqual(prReads(), 1)
        world.setPullRequest({ repo: "octo/hello", number: 12, base: "release", headSha: shaA, title: "Fix typo", labels: [] })
        assert.strictEqual((yield* approve(browser, phone, id)).status, 200)
        const answer = denied(yield* Fiber.join(held))
        assert.strictEqual(answer.status, 409)
        assert.strictEqual(restMessage(answer).message, changedApproval)
        assert.strictEqual(prReads(), 2)
        assert.deepStrictEqual(broker.refused, [])
      }).pipe(Effect.provide(worldLayer(world, url)))
    })
  })

  // C149: a fresh deployment sets no SCRO_GATE_PROXY_CREDENTIAL_ID, and the
  // vault page named its one GitHub token github- and a random suffix.
  it.effect("on a fresh deployment, looks up with the proxy process's one GitHub credential, and denies with none or several", () => {
    const assigned = "github-k3n9x2ab"
    const held = (...ids: ReadonlyArray<string>) => ids.map((id) => ({ id, gate: "github", group: "github", label: "" }))
    const fresh = (credentials: ReadonlyArray<{ id: string; gate: string; group: string; label: string }>) => {
      const world = worldWithPr()
      world.configuredCredential = undefined
      world.proxyCredentials = Option.some(credentials)
      return world
    }
    return Effect.gen(function* () {
      const one = fresh(held(assigned))
      const { broker, url } = yield* fakeBroker(githubOf(one), [assigned, "github-p7q4m1zz"])
      yield* Effect.gen(function* () {
        const { browser } = yield* signedIn
        const call = yield* Effect.forkChild(brokerCall({ ...merge(), candidates: [assigned] }))
        assert.strictEqual((yield* pendingApprovals(browser)).length, 1)
        yield* Fiber.interrupt(call)
      }).pipe(Effect.provide(worldLayer(one, url)))
      const reads = broker.readWith.length
      assert.isTrue(reads > 0 && broker.readWith.every((id) => id === assigned), broker.readWith.join())
      // With none or several, there is no credential to look up with: nothing is fetched, and the merge is denied.
      for (const world of [fresh([]), fresh(held(assigned, "github-p7q4m1zz"))]) {
        const answer = yield* brokerCall({ ...merge(), candidates: [assigned] }).pipe(
          Effect.provide(worldLayer(world, url)),
          Effect.flatMap((a) => Effect.sync(() => denied(a))),
        )
        assert.match(restMessage(answer).message, /octo\/hello#12: it could not look up its base on GitHub/)
      }
      assert.strictEqual(broker.readWith.length, reads)
    })
  })
})

describe("authorize: grants", () => {
  it.effect("a grant covers later requests until its uses run out", () =>
    Effect.gen(function* () {
      const { browser, phone } = yield* signedIn
      const held = yield* Effect.forkChild(brokerCall(merge()))
      const [id = ""] = yield* pendingApprovals(browser)
      assert.strictEqual((yield* approve(browser, phone, id, { minutes: 10, uses: 2 })).status, 200)
      assert.strictEqual((yield* Fiber.join(held)).decision, "allow")
      assert.strictEqual((yield* brokerCall(merge())).decision, "allow")
      assert.strictEqual((yield* brokerCall(merge())).decision, "allow")
      const third = yield* Effect.forkChild(brokerCall(merge()))
      yield* pendingApprovals(browser)
      yield* runOutHold()
      assert.match(restMessage(yield* Fiber.join(third)).message, /is waiting for approval/)
    }).pipe(Effect.provide(worldLayer(worldWithPr()))),
  )

  it.effect("a grant ends at its minutes", () =>
    Effect.gen(function* () {
      const { browser, phone } = yield* signedIn
      const held = yield* Effect.forkChild(brokerCall(merge()))
      const [id = ""] = yield* pendingApprovals(browser)
      yield* approve(browser, phone, id, { minutes: 10, uses: 5 })
      yield* Fiber.join(held)
      yield* TestClock.adjust(minutes(10))
      const later = yield* Effect.forkChild(brokerCall(merge()))
      yield* pendingApprovals(browser)
      yield* runOutHold()
      assert.strictEqual((yield* Fiber.join(later)).decision, "deny")
    }).pipe(Effect.provide(worldLayer(worldWithPr()))),
  )

  it.effect("D121: an exact merge grant covers its PR only, and a whole-repo merge grant is refused", () =>
    Effect.gen(function* () {
      const { browser, phone } = yield* signedIn
      const first = yield* Effect.forkChild(brokerCall(merge()))
      const [id = ""] = yield* pendingApprovals(browser)
      yield* approve(browser, phone, id, { minutes: 10, uses: 5 })
      yield* Fiber.join(first)
      assert.strictEqual((yield* brokerCall(merge(12, shaA))).decision, "allow")
      const other = yield* Effect.forkChild(brokerCall(merge(13)))
      const [otherId = ""] = yield* pendingApprovals(browser)
      const wide = yield* approve(browser, phone, otherId, { minutes: 10, uses: 5, wholeRepo: true })
      assert.strictEqual(wide.status, 409)
      yield* runOutHold()
      assert.strictEqual((yield* Fiber.join(other)).decision, "deny")
    }).pipe(Effect.provide(worldLayer(worldWithPr()))),
  )

  /** A rule of the person's asks before `needs-*` labels, which are not gate labels, so every width is open (spar-10 §2). */
  const asksForNeeds = () => {
    const defaults = defaultPolicy(["octo"])
    const world = new TestWorld({
      ...defaults,
      rules: [...defaults.rules, { action: "label.add", repo: "octo/hello", when: { label: "needs-*" }, mode: "ask" }],
    })
    world.github = worldWithPr().github
    return world
  }
  const label = (issue: number, name: string): AgentRequest => ({
    method: "POST",
    url: `https://api.github.com/repos/octo/hello/issues/${issue}/labels`,
    body: JSON.stringify({ labels: [name] }),
  })

  it.effect("a whole-repo grant covers other targets in the repo", () =>
    Effect.gen(function* () {
      const { browser, phone } = yield* signedIn
      const first = yield* Effect.forkChild(brokerCall(label(12, "needs-design")))
      const [id = ""] = yield* pendingApprovals(browser)
      assert.strictEqual((yield* approve(browser, phone, id, { minutes: 10, uses: 5, wholeRepo: true })).status, 200)
      assert.strictEqual((yield* Fiber.join(first)).decision, "allow")
      assert.strictEqual((yield* brokerCall(label(13, "needs-review"))).decision, "allow")
    }).pipe(Effect.provide(worldLayer(asksForNeeds()))),
  )

  it.effect("persona-02 §4: a grant for a label on any issue or PR covers that label anywhere in the repo, and no other", () =>
    Effect.gen(function* () {
      const { browser, phone } = yield* signedIn
      const first = yield* Effect.forkChild(brokerCall(label(12, "needs-design")))
      const [id = ""] = yield* pendingApprovals(browser)
      const detail = yield* approvalDetail(browser, id)
      assert.deepStrictEqual(detail.grantCap, { minutes: 1440, uses: 100 })
      assert.deepStrictEqual(detail.grantWidths, ["exact", "anyPr", "wholeRepo"])
      assert.strictEqual((yield* approve(browser, phone, id, { minutes: 10, uses: 5, width: "anyPr" })).status, 200)
      assert.strictEqual((yield* Fiber.join(first)).decision, "allow")
      assert.strictEqual((yield* brokerCall(label(13, "needs-design"))).decision, "allow")
      const other = yield* Effect.forkChild(brokerCall(label(13, "needs-review")))
      yield* holding(1)
      yield* runOutHold()
      assert.strictEqual((yield* Fiber.join(other)).decision, "deny")
    }).pipe(Effect.provide(worldLayer(asksForNeeds()))),
  )

  it.effect("approval-options §6.4: a merge offers a grant for any PR into its base, never from a fork, and the exact one is not offered", () => {
    const world = worldWithPr()
    world.setPullRequest({ repo: "octo/hello", number: 14, base: "main", headSha: shaA, title: "From a fork", labels: [] })
    world.setAutoMerge({ repo: "octo/hello", number: 14, state: "open", autoMerge: false, headRepo: "ada/hello", headBranch: "fix" })
    return Effect.gen(function* () {
      const { browser, phone } = yield* signedIn
      const held = yield* Effect.forkChild(brokerCall(merge()))
      const [id = ""] = yield* pendingApprovals(browser)
      const detail = yield* approvalDetail(browser, id)
      assert.deepStrictEqual(detail.grantCap, { minutes: 1440, uses: 100 })
      assert.deepStrictEqual(detail.grantWidths, ["anyPr"])
      assert.strictEqual((yield* approve(browser, phone, id, { minutes: 240, uses: 100, width: "anyPr" })).status, 200)
      assert.strictEqual((yield* Fiber.join(held)).decision, "allow")
      // Another PR into main goes through; one whose head is in a fork asks.
      assert.strictEqual((yield* brokerCall(merge(13))).decision, "allow")
      const fromFork = yield* Effect.forkChild(brokerCall(merge(14)))
      yield* holding(1)
      yield* runOutHold()
      assert.match(restMessage(yield* Fiber.join(fromFork)).message, /is waiting for approval/)
    }).pipe(Effect.provide(worldLayer(world)))
  })

  it.effect("spar-03 §6: a merge a chatops comment triggers asks and offers no grant", () => {
    const world = worldWithPr()
    // spar-08 §2: the bot merge freezes the PR's head branch, which scro looks up first.
    world.setAutoMerge({ repo: "octo/hello", number: 12, state: "open", autoMerge: false, headRepo: "octo/hello", headBranch: "fix" })
    return Effect.gen(function* () {
      const { browser, phone } = yield* signedIn
      const comment: AgentRequest = {
        method: "POST",
        url: "https://api.github.com/repos/octo/hello/issues/12/comments",
        body: JSON.stringify({ body: "Thanks! bors r+" }),
      }
      const held = yield* Effect.forkChild(brokerCall(comment))
      const [id = ""] = yield* pendingApprovals(browser)
      const detail = yield* approvalDetail(browser, id)
      assert.isNull(detail.grantCap)
      assert.match(detail.intent, /the bot merges whatever head PR #12 has when it runs/)
      assert.strictEqual((yield* approve(browser, phone, id, { minutes: 10, uses: 2 })).status, 409)
      assert.strictEqual((yield* approve(browser, phone, id)).status, 200)
      assert.strictEqual((yield* Fiber.join(held)).decision, "allow")
    }).pipe(Effect.provide(worldLayer(world)))
  })

  it.effect("spar-05 §7: an exact grant with no targets is stored and signed as exact, not whole-repo", () =>
    Effect.gen(function* () {
      const { browser, phone } = yield* signedIn
      const remove: AgentRequest = { method: "DELETE", url: "https://api.github.com/repos/octo/hello/issues/comments/9" }
      const held = yield* Effect.forkChild(brokerCall(remove))
      const [id = ""] = yield* pendingApprovals(browser)
      assert.strictEqual((yield* approve(browser, phone, id, { minutes: 10, uses: 2 })).status, 200)
      assert.strictEqual((yield* Fiber.join(held)).decision, "allow")
      const sql = yield* SqlClient.SqlClient
      const rows = yield* sql`SELECT scope FROM grants`
      const [row] = Schema.decodeUnknownSync(Schema.Array(Schema.Struct({ scope: Schema.String })))(rows)
      assert.match(row?.scope ?? "", /"wholeRepo":false/)
      assert.strictEqual((yield* brokerCall(remove)).decision, "allow")
    }).pipe(Effect.provide(worldLayer(worldWithPr()))),
  )

  it.effect("refuses a grant beyond the action's cap", () =>
    Effect.gen(function* () {
      const { browser, phone } = yield* signedIn
      const held = yield* Effect.forkChild(brokerCall(merge()))
      const [id = ""] = yield* pendingApprovals(browser)
      const reply = yield* approve(browser, phone, id, { minutes: 1441, uses: 1, width: "anyPr" })
      assert.strictEqual(reply.status, 409)
      yield* runOutHold()
      yield* Fiber.join(held)
    }).pipe(Effect.provide(worldLayer(worldWithPr()))),
  )
})

describe("authorize: atomic consume (D27)", () => {
  it.effect("of concurrent retries after a late approval, exactly one passes", () =>
    Effect.gen(function* () {
      const { browser, phone } = yield* signedIn
      const held = yield* Effect.forkChild(brokerCall(merge()))
      const [id = ""] = yield* pendingApprovals(browser)
      yield* runOutHold()
      yield* Fiber.join(held)
      yield* approve(browser, phone, id)
      const retries = yield* Effect.forkChild(
        Effect.all(Array.from({ length: 6 }, () => brokerCall(merge())), { concurrency: "unbounded" }),
      )
      yield* runOutHold(5)
      const answers = yield* Fiber.join(retries)
      assert.strictEqual(answers.filter((a) => a.decision === "allow").length, 1)
    }).pipe(Effect.provide(worldLayer(worldWithPr()))),
  )

  it.effect("concurrent requests never spend more grant uses than it has", () =>
    Effect.gen(function* () {
      const { browser, phone } = yield* signedIn
      const held = yield* Effect.forkChild(brokerCall(merge()))
      const [id = ""] = yield* pendingApprovals(browser)
      yield* approve(browser, phone, id, { minutes: 10, uses: 3 })
      yield* Fiber.join(held)
      const burst = yield* Effect.forkChild(
        Effect.all(Array.from({ length: 7 }, () => brokerCall(merge())), { concurrency: "unbounded" }),
      )
      yield* runOutHold(4)
      const answers = yield* Fiber.join(burst)
      assert.strictEqual(answers.filter((a) => a.decision === "allow").length, 3)
      const sql = yield* SqlClient.SqlClient
      const rows = yield* sql`SELECT used, uses FROM grants`
      assert.deepStrictEqual(rows, [{ used: 3, uses: 3 }])
    }).pipe(Effect.provide(worldLayer(worldWithPr()))),
  )
})

describe("authorize: audit", () => {
  it.effect("records every decision without the body or the query", () =>
    Effect.gen(function* () {
      yield* brokerCall({ method: "GET", url: "https://api.github.com/repos/octo/hello?token=secret" })
      yield* brokerCall({ method: "PATCH", url: "https://api.github.com/repos/octo/hello", body: `{"secret":"x"}` })
      const sql = yield* SqlClient.SqlClient
      const rows = yield* sql`SELECT kind, agent_id, data FROM audit WHERE kind = 'decision' ORDER BY id`
      const data = Schema.decodeUnknownSync(Schema.Array(Schema.Struct({ data: Schema.String })))(rows).map((r) => r.data)
      assert.strictEqual(data.length, 2)
      for (const text of data) assert.notMatch(text, /secret/)
      assert.match(data[0] ?? "", /"decision":"allow","method":"GET","path":"\/repos\/octo\/hello","reason":"policy"/)
    }).pipe(Effect.provide(worldLayer(new TestWorld(defaultPolicy(["octo"]))))),
  )
})


const shaC = "c".repeat(40)

const pkt = (line: string) => `${(Buffer.byteLength(line) + 4).toString(16).padStart(4, "0")}${line}`

/** `git push` of `sha` to `octo/hello` branch `branch`, as git sends it through the proxy process. */
const gitPush = (branch: string, sha: string): AgentRequest & { readonly body: string } => ({
  method: "POST",
  url: "https://github.com/octo/hello.git/git-receive-pack",
  headers: { "content-type": "application/x-git-receive-pack-request", "user-agent": "git/2.47.0" },
  body: `${pkt(`${shaC} ${sha} refs/heads/${branch}\0 report-status side-band-64k object-format=sha1\n`)}0000PACK`,
})

/** GitHub behind the fake broker: `answers` per persisted query or `GET {path}`, `NOT_FOUND` for the rest. */
const githubAnswering =
  (answers: Readonly<Record<string, (variables: GithubCall["variables"]) => unknown>>) =>
  (call: GithubCall): FakeReply => {
    const answer = answers[call.operation]
    if (answer === undefined) return { json: { data: null, errors: [{ type: "NOT_FOUND" }] } }
    return call.operation.startsWith("GET ") ? { json: answer(call.variables) } : { json: { data: answer(call.variables) } }
  }

const intentOf = (browser: TestBrowser, id: string) =>
  approvalDetail(browser, id).pipe(Effect.map((detail) => Result.getOrThrow(parseIntent(detail.intent))))

describe("authorize: facts for the approval page", () => {
  describe("GitHub Actions REST secret disclosures", () => {
    const pair = { encrypted_value: Buffer.alloc(64).toString("base64"), key_id: "test-key-id" }
    const repoPath = "/repos/octo/hello/actions/secrets/API_KEY"
    const orgPath = "/orgs/octo/actions/secrets/API_KEY"
    const cases = [
      { name: "repository secret", path: repoPath, body: JSON.stringify(pair), operation: "actions/create-or-update-repo-secret" },
      { name: "environment secret", path: "/repos/octo/hello/environments/production/secrets/API_KEY", body: JSON.stringify(pair), operation: "actions/create-or-update-environment-secret", environment: "production" },
      { name: "unexpected field", path: repoPath, body: JSON.stringify({ ...pair, extra: true }), operation: "actions/create-or-update-repo-secret", unseen: "extra" },
      { name: "organization access scope", path: orgPath, body: JSON.stringify({ ...pair, visibility: "selected", selected_repository_ids: [42] }), operation: "actions/create-or-update-org-secret", unseen: "selected_repository_ids, visibility" },
      { name: "non-object JSON body", path: repoPath, body: JSON.stringify([pair]), unseen: "the body" },
      { name: "missing encrypted value", path: repoPath, body: JSON.stringify({ key_id: pair.key_id }), unseen: "key_id" },
      { name: "missing key ID", path: repoPath, body: JSON.stringify({ encrypted_value: pair.encrypted_value }), unseen: "encrypted_value" },
      { name: "empty encrypted value", path: repoPath, body: JSON.stringify({ ...pair, encrypted_value: "" }), unseen: "encrypted_value, key_id" },
      { name: "empty key ID", path: repoPath, body: JSON.stringify({ ...pair, key_id: "" }), unseen: "encrypted_value, key_id" },
      { name: "non-string encrypted value", path: repoPath, body: JSON.stringify({ ...pair, encrypted_value: [pair.encrypted_value] }), unseen: "encrypted_value, key_id" },
      { name: "non-string key ID", path: repoPath, body: JSON.stringify({ ...pair, key_id: 42 }), unseen: "encrypted_value, key_id" },
      { name: "Actions secret deletion", path: repoPath, method: "DELETE", body: "" },
      { name: "selected repository operation", path: `${orgPath}/repositories`, body: JSON.stringify({ ...pair, selected_repository_ids: [42] }), unseen: "encrypted_value, key_id, selected_repository_ids" },
      { name: "private registry update", path: "/orgs/octo/private-registries/API_KEY", method: "PATCH", body: JSON.stringify(pair), unseen: "encrypted_value, key_id" },
      { name: "Agents secret", path: "/repos/octo/hello/agents/secrets/API_KEY", body: JSON.stringify(pair), unseen: "encrypted_value, key_id" },
      { name: "Dependabot secret", path: "/orgs/octo/dependabot/secrets/API_KEY", body: JSON.stringify(pair), unseen: "encrypted_value, key_id" },
    ]

    for (const fixture of cases) {
      it.effect(`shows the signed pre-tap facts for ${fixture.name}`, () =>
        Effect.gen(function* () {
          const { browser, phone } = yield* signedIn
          const request = { method: fixture.method ?? "PUT", url: `https://api.github.com${fixture.path}`, body: fixture.body }
          const held = yield* Effect.forkChild(brokerCall(request))
          const [id = ""] = yield* pendingApprovals(browser)
          const detail = yield* approvalDetail(browser, id)
          const begun = yield* vaultCall("approval.begin", { approval_id: id })
          assert.strictEqual(begun.status, 200)
          const { model } = yield* decode(Schema.Struct({ model: RenderModel }))(begun)
          assert.strictEqual(model.signed.change, detail.intent)
          const intent = Result.getOrThrow(parseIntent(model.signed.change))
          assert.deepInclude(intent.request, { bodyHmac: yield* bodyHmac(bodyKey(brokerSecret), callFor(request).body_sha256) })
          const [action] = intent.actions
          assert.strictEqual(action?.action, "secret.write")
          assert.strictEqual(action?.targets["secret"], "API_KEY")
          assert.strictEqual(action?.targets["environment"], fixture.environment)
          const isOrg = fixture.path.startsWith("/orgs/")
          assert.strictEqual(action?.targets[isOrg ? "owner" : "repo"], isOrg ? "octo" : "octo/hello")
          assert.isTrue(model.view[0]?.items.some((item) => item.label === "GitHub operation"))

          const opaque = intent.facts.findIndex((fact) => fact.key === secretPayloadFactKey)
          const opaqueRows = model.view.flatMap((section) => section.items).filter((item) => item.label === "Secret value")
          if (fixture.operation !== undefined) {
            assert.strictEqual(intent.facts.find((fact) => fact.key === operationFactKey)?.value, fixture.operation)
            assert.strictEqual(intent.facts[opaque]?.value, "Approving sends an encrypted value to GitHub. Its contents aren’t shown.")
            assert.deepStrictEqual(opaqueRows, [{ label: "Secret value", ref: `/facts/${opaque}/value`, style: "plain" }])
            assert.isTrue(model.view[0]?.items.some((item) => item.ref === `/facts/${opaque}/value`))
            assert.isTrue(detail.view[0]?.items.some((item) => item.ref === `/facts/${opaque}/value`))
          } else {
            assert.strictEqual(opaque, -1)
            assert.deepStrictEqual(opaqueRows, [])
          }
          assert.strictEqual(intent.facts.find((fact) => fact.key === "request:unshown")?.value, fixture.unseen)
          assert.strictEqual(model.context?.find((line) => line.label === "Not shown here")?.tone, fixture.unseen === undefined ? undefined : "warning")
          assert.notInclude(detail.intent, pair.encrypted_value)
          assert.notInclude(detail.intent, pair.key_id)
          assert.strictEqual((yield* approve(browser, phone, id)).status, 200)
          assert.deepStrictEqual(yield* Fiber.join(held), allowed(request))
        }).pipe(Effect.provide(worldLayer(new TestWorld()))),
      )
    }

    it.effect("a retry of gh secret set, whose value is sealed anew, rides its approval; another target or key asks again", () =>
      Effect.gen(function* () {
        const { browser, phone } = yield* signedIn
        const set = (path: string, value: string, keyId = pair.key_id) => ({
          method: "PUT",
          url: `https://api.github.com${path}`,
          body: JSON.stringify({ encrypted_value: Buffer.alloc(64, value).toString("base64"), key_id: keyId }),
        })
        yield* approvedLate(browser, phone, set(repoPath, "a"))
        for (const other of [
          set("/repos/octo/hello/actions/secrets/OTHER_KEY", "b"),
          set("/repos/octo/hello/environments/production/secrets/API_KEY", "b"),
          set(repoPath, "b", "another-key-id"),
        ]) {
          const held = yield* Effect.forkChild(brokerCall(other))
          yield* runOutHold()
          assert.include(denied(yield* Fiber.join(held)).body, "is waiting for approval")
        }
        const retry = set(repoPath, "b")
        assert.deepStrictEqual(yield* brokerCall(retry), allowed(retry))
        // The approval let one request through: the next write of the same secret asks again.
        const again = yield* Effect.forkChild(brokerCall(set(repoPath, "c")))
        yield* runOutHold()
        assert.include(denied(yield* Fiber.join(again)).body, "is waiting for approval")
      }).pipe(Effect.provide(worldLayer(new TestWorld()))),
    )

    it.effect("still refuses malformed and truncated bodies or an approval with too many unseen fields", () =>
      Effect.gen(function* () {
        const { browser } = yield* signedIn
        const call = (body: string) => brokerCall({ method: "PUT", url: `https://api.github.com${repoPath}`, body })
        assert.include(denyReason(denied(yield* call(`${JSON.stringify(pair).slice(0, -1)},`))), "the body is not strict JSON")
        assert.include(denyReason(denied(yield* call(`${JSON.stringify(pair).slice(0, -1)},"key_\\u0069d":"duplicate"}`))), "duplicate key")
        const truncated = yield* call(JSON.stringify({ ...pair, extra: "x".repeat(githubBodyPreviewLimit) }))
        assert.include(denyReason(denied(truncated)), "the request body runs past the 1 MiB scro reads, and scro reads this body whole; send a smaller body")
        const extras = Object.fromEntries(Array.from({ length: 17 }, (_, i) => [`extra_${i}`, true]))
        assert.include(denyReason(denied(yield* call(JSON.stringify({ ...pair, ...extras })))), "it sends 17 fields the approval does not show")
        const codespaces = yield* brokerCall({ method: "PUT", url: "https://api.github.com/user/codespaces/secrets/API_KEY", body: JSON.stringify(pair) })
        assert.include(denyReason(denied(codespaces)), "the action is locked")
        assert.deepStrictEqual((yield* queue(browser)).agents.flatMap((agent) => agent.approvals), [])
      }).pipe(Effect.provide(worldLayer(new TestWorld()))),
    )
  })

  it.effect("gathers a merge's files, lines, sensitive paths and CI through the read-through fetch", () =>
    Effect.gen(function* () {
      const { broker, url } = yield* fakeBroker(
        githubAnswering({
          ScroPullRequest: () => ({
            repository: {
              pullRequest: { title: "Fix typo", baseRefName: "main", headRefOid: shaA, labels: { totalCount: 0, nodes: [] } },
            },
          }),
          ScroPullRequestFiles: () => ({
            repository: {
              pullRequest: {
                headRefOid: shaA,
                changedFiles: 2,
                additions: 12,
                deletions: 3,
                files: {
                  pageInfo: { hasNextPage: false, endCursor: "Mg" },
                  nodes: [
                    { path: ".github/workflows/ci.yml", changeType: "MODIFIED" },
                    { path: "src/a.ts", changeType: "MODIFIED" },
                  ],
                },
              },
            },
          }),
          ScroGitmodules: () => ({ repository: { object: { __typename: "Commit", file: null } } }),
          ScroCommitChecks: () => ({
            repository: {
              object: {
                __typename: "Commit",
                statusCheckRollup: {
                  state: "PENDING",
                  contexts: {
                    checkRunCountsByState: [
                      { state: "SUCCESS", count: 4 },
                      { state: "IN_PROGRESS", count: 1 },
                    ],
                    statusContextCountsByState: [],
                  },
                },
              },
            },
          }),
        }),
      )
      yield* Effect.gen(function* () {
        const { browser } = yield* signedIn
        const held = yield* Effect.forkChild(brokerCall(merge()))
        const [id = ""] = yield* pendingApprovals(browser)
        const intent = yield* intentOf(browser, id)
        assert.deepStrictEqual(
          intent.facts.map((f) => [f.label, f.value]),
          [
            ["PR #12 base branch", "main"],
            ["PR #12 head commit", shaA],
            ["PR #12 labels", "none"],
            ["PR #12 files changed", "2"],
            ["PR #12 lines", "+12 −3"],
            ["PR #12 sensitive paths", ".github/workflows/ci.yml"],
            ["PR #12 CI at aaaaaaa", "pending"],
            ["PR #12 checks", "4 success, 1 in progress"],
            ["Not shown here", "merge_method"],
            ["GitHub operation", "pulls/merge"],
          ],
        )
        assert.deepStrictEqual(broker.refused, [])
        yield* runOutHold()
        yield* Fiber.join(held)
      }).pipe(Effect.provide(worldLayer(new TestWorld(), url)))
    }),
  )

  it.effect("approval-options §6.4: a default-branch push grant covers the branch at any commit, never a force push", () => {
    const world = new TestWorld()
    world.github.defaultBranches.push({ repo: "octo/hello", branch: "main" })
    const shaD = "d".repeat(40)
    const compared = (sha: string, behindBy: number) => ({
      repo: "octo/hello",
      branch: "main",
      sha,
      baseSha: shaC,
      status: behindBy > 0 ? ("diverged" as const) : ("ahead" as const),
      aheadBy: 1,
      behindBy,
      commits: [],
      paths: ["src/a.ts"],
      complete: true,
    })
    world.github = {
      ...world.github,
      commits: [shaA, shaB, shaD].map((sha) => ({ repo: "octo/hello", sha })),
      comparisons: [compared(shaA, 0), compared(shaB, 0), compared(shaD, 3)],
    }
    return Effect.gen(function* () {
      const { browser, phone } = yield* signedIn
      const held = yield* Effect.forkChild(brokerCall(gitPush("main", shaA)))
      const [id = ""] = yield* pendingApprovals(browser)
      assert.deepStrictEqual((yield* approvalDetail(browser, id)).grantWidths, ["anyCommit"])
      assert.strictEqual((yield* approve(browser, phone, id, { minutes: 240, uses: 250, width: "anyCommit" })).status, 200)
      assert.strictEqual((yield* Fiber.join(held)).decision, "allow")
      assert.strictEqual((yield* brokerCall(gitPush("main", shaB))).decision, "allow")
      // Moving main to shaD drops three commits: a force push, which the grant keeps out.
      const forced = yield* Effect.forkChild(brokerCall(gitPush("main", shaD)))
      yield* holding(1)
      yield* runOutHold()
      assert.strictEqual((yield* Fiber.join(forced)).decision, "deny")
    }).pipe(Effect.provide(worldLayer(world)))
  })

  it.effect("denies a default-branch push of a commit GitHub does not have, and asks nothing", () => {
    const world = new TestWorld()
    world.github.defaultBranches.push({ repo: "octo/hello", branch: "main" })
    world.github = { ...world.github, refs: [{ repo: "octo/hello", ref: "refs/heads/main", sha: shaC }] }
    return Effect.gen(function* () {
      const { browser } = yield* signedIn
      const answer = denied(yield* brokerCall(gitPush("main", shaB)))
      assert.strictEqual(answer.status, 200)
      assert.strictEqual(
        denyReason(answer),
        `scro: denied git.push on octo/hello branch main: GitHub does not have commit ${shaB}, so the approval page cannot show what the push changes. Push the commits to another branch first (git push origin ${shaB}:refs/heads/<branch>), then push main again.`,
      )
      assert.deepStrictEqual((yield* queue(browser)).agents, [])
      assert.deepStrictEqual(world.notices, [])
      assert.strictEqual((yield* brokerCall(gitPush("feature", shaB))).decision, "allow")
    }).pipe(Effect.provide(worldLayer(world)))
  })

  it.effect("names why it could not look up the default branch a rule needs: GitHub's rate limit, and when it frees up", () =>
    Effect.gen(function* () {
      const { broker, url } = yield* fakeBroker(() => ({
        json: { message: "API rate limit exceeded" },
        status: 403,
        headers: { "x-ratelimit-remaining": "0", "x-ratelimit-reset": "300" },
      }))
      yield* Effect.gen(function* () {
        assert.strictEqual(
          denyReason(denied(yield* brokerCall(gitPush("feature", shaB)))),
          "scro: denied git.push on octo/hello branch feature: a policy rule needs the repo's default branch, and scro could not look it up: GitHub's rate limit for the vaulted token is spent until 00:05 UTC (in 5 min). Send the same request again after that.",
        )
        // The deny reads the failure from the call's memo: one fetch.
        assert.deepStrictEqual(broker.forwarded.map((call) => call.operation), ["GET /repos/octo/hello"])
      }).pipe(Effect.provide(worldLayer(new TestWorld(), url)))
    }),
  )

  it.effect("names GitHub's rate limit and reset time when a GraphQL lookup hits RATE_LIMIT (200) or 403", () =>
    Effect.gen(function* () {
      const rerun: AgentRequest = { method: "POST", url: "https://api.github.com/repos/octo/hello/actions/runs/99/rerun" }
      const headers = { "x-ratelimit-remaining": "0", "x-ratelimit-reset": "300" }
      for (const reply of [
        { json: { errors: [{ type: "RATE_LIMIT", message: "API rate limit already exceeded" }] }, status: 200, headers },
        { json: { message: "API rate limit exceeded" }, status: 403, headers },
      ]) {
        const { broker, url } = yield* fakeBroker(() => reply)
        yield* Effect.gen(function* () {
          assert.strictEqual(
            denyReason(denied(yield* brokerCall(rerun))),
            "scro: denied workflow.rerun on octo/hello: it could not look up the workflow run it repeats: GitHub's rate limit for the vaulted token is spent until 00:05 UTC (in 5 min)\nSend the same request again after that.",
          )
          assert.deepStrictEqual(broker.forwarded.map((call) => call.operation), ["ScroWorkflowRun"])
        }).pipe(Effect.provide(worldLayer(new TestWorld(), url)))
      }
    }),
  )

  it.effect("denies with the missing vault credential and Tell the person for both defaultBranch and GraphQL node lookups", () =>
    Effect.gen(function* () {
      const { url } = yield* fakeBroker(() => ({ json: { data: {} } }), ["github-live"])
      const world = new TestWorld({ ...defaultPolicy(["octo"]), readCredential: "github-gone" })
      const candidates = ["github-live", "github-gone"]
      world.proxyCredentials = Option.some([{ id: "github-live", gate: "github", group: "github", label: "" }])
      yield* Effect.gen(function* () {
        assert.strictEqual(
          denyReason(denied(yield* brokerCall({ ...gitPush("feature", shaB), candidates }))),
          "scro: denied git.push on octo/hello branch feature: a policy rule needs the repo's default branch, and scro could not look it up: the policy's read credential github-gone is not in the vault; the person changes it on the policy page (GitHub tokens). Tell the person.",
        )
        const createIssue: AgentRequest = {
          method: "POST",
          url: "https://api.github.com/graphql",
          candidates,
          body: JSON.stringify({
            query: `mutation { createIssue(input: { repositoryId: "R_kgDOAAABcw", title: "hi" }) { issue { number } } }`,
          }),
        }
        assert.strictEqual(
          denyReason(denied(yield* brokerCall(createIssue))),
          "scro: denied issue.create: it could not look up its repo on GitHub: the policy's read credential github-gone is not in the vault; the person changes it on the policy page (GitHub tokens)\nTell the person.",
        )
      }).pipe(Effect.provide(worldLayer(world, url)))
    }),
  )

  it.effect("asks about a default-branch push of a commit GitHub has, showing the compare", () =>
    Effect.gen(function* () {
      const { broker, url } = yield* fakeBroker(
        githubAnswering({
          "GET /repos/octo/hello": () => ({ full_name: "octo/hello", default_branch: "main" }),
          ScroCommitExists: () => ({ repository: { object: { __typename: "Commit" } } }),
          ScroCompare: () => ({
            repository: {
              ref: {
                compare: {
                  status: "AHEAD",
                  aheadBy: 1,
                  behindBy: 0,
                  baseTarget: { oid: shaC, tree: { id: "T_base" } },
                  headTarget: { oid: shaB, tree: { id: "T_head" } },
                  commits: { nodes: [{ oid: shaB, messageHeadline: "Pin‮ deps" }] },
                },
              },
            },
          }),
          ScroTrees: () => ({
            nodes: [
              { id: "T_base", entries: [{ name: "bun.lock", type: "blob", oid: "1", object: {} }] },
              { id: "T_head", entries: [{ name: "bun.lock", type: "blob", oid: "2", object: {} }] },
            ],
          }),
          ScroCommitChecks: () => ({ repository: { object: { __typename: "Commit", statusCheckRollup: null } } }),
        }),
      )
      yield* Effect.gen(function* () {
        const { browser } = yield* signedIn
        const held = yield* Effect.forkChild(brokerCall(gitPush("main", shaB)))
        const [id = ""] = yield* pendingApprovals(browser)
        const intent = yield* intentOf(browser, id)
        assert.deepStrictEqual(
          intent.facts.map((f) => [f.label, f.value]),
          [
            ["Push to main: main head now", shaC],
            ["Push to main: commits added", "1"],
            ["Push to main: commits dropped from main", "0"],
            ["Push to main: files changed", "1"],
            ["Push to main: sensitive paths", "bun.lock"],
            ["Push to main: CI at bbbbbbb", "none"],
          ],
        )
        assert.deepStrictEqual(intent.agentText.map((t) => [t.label, t.text]), [
          ["Push to main: commit messages", "bbbbbbb Pin deps"],
        ])
        assert.deepStrictEqual(broker.refused, [])
        yield* runOutHold()
        yield* Fiber.join(held)
      }).pipe(Effect.provide(worldLayer(new TestWorld(), url)))
    }),
  )
})

const group = ["github-acme", "github-alice"]
const groupPolicy = {
  ...defaultPolicy(["acme", "alice"]),
  credentials: [
    { credential: "github-acme", owner: "acme" },
    { credential: "github-alice", owner: "alice" },
  ],
}

const graphqlQuery = (query: string, candidates: ReadonlyArray<string> = group): AgentRequest => ({
  method: "POST",
  url: "https://api.github.com/graphql",
  body: JSON.stringify({ query }),
  candidates,
})

/** The one GraphQL error message of a deny, which the proxy process returns with status 200. */
const graphqlDenial = (answer: Answer) => {
  const deny = denied(answer)
  assert.strictEqual(deny.status, 200)
  assert.strictEqual(deny.content_type, "application/json")
  const body = Schema.decodeUnknownSync(
    Schema.fromJsonString(Schema.Struct({ errors: Schema.Tuple([Schema.Struct({ message: Schema.String })]) })),
  )(deny.body)
  return body.errors[0].message
}

describe("authorize: credential groups", () => {
  it.effect("names the candidate mapped to the repo's owner, pinned in the request_hash", () =>
    Effect.gen(function* () {
      for (const [owner, credential] of [
        ["acme", "github-acme"],
        ["alice", "github-alice"],
      ] as const) {
        const request = { method: "GET", url: `https://api.github.com/repos/${owner}/web`, candidates: group }
        assert.deepStrictEqual(yield* brokerCall(request), {
          decision: "allow",
          credential_id: credential,
          request_hash: expectedHash(request, credential),
        })
      }
    }).pipe(Effect.provide(worldLayer(new TestWorld(groupPolicy)))),
  )

  it.effect("routes a GraphQL query by the owner it names", () =>
    Effect.gen(function* () {
      const answer = yield* brokerCall(graphqlQuery(`{ repository(owner: "alice", name: "x") { id } }`))
      assert.strictEqual(answer.decision === "allow" ? answer.credential_id : "", "github-alice")
    }).pipe(Effect.provide(worldLayer(new TestWorld(groupPolicy)))),
  )

  it.effect("denies a request across owners, and one on an owner no token covers, opening no approval", () =>
    Effect.gen(function* () {
      const { browser } = yield* signedIn
      const across = graphqlDenial(
        yield* brokerCall(
          graphqlQuery(`{ a: repository(owner: "acme", name: "x") { id } b: repository(owner: "alice", name: "y") { id } }`),
        ),
      )
      assert.match(across, /^scro: denied a request on repos of several owners \(acme, alice\): one GitHub token covers one owner\n/)
      const read = denied(yield* brokerCall({ method: "GET", url: "https://api.github.com/repos/bob/x", candidates: group }))
      assert.strictEqual(read.status, 403)
      assert.match(restMessage(read).message, /^scro: no GitHub token is mapped to owner bob\n/)
      const write = yield* brokerCall({
        method: "POST",
        url: "https://api.github.com/repos/bob/x/issues",
        body: JSON.stringify({ title: "Hi" }),
        candidates: group,
      })
      assert.match(restMessage(write).message, /^scro: no GitHub token is mapped to owner bob\n/)
      assert.deepStrictEqual((yield* queue(browser)).agents, [])
    }).pipe(Effect.provide(worldLayer(new TestWorld(groupPolicy)))),
  )

  it.effect("persona-03 §9: before the first policy, a request no token covers says setup is unfinished", () =>
    Effect.gen(function* () {
      const read = denied(yield* brokerCall({ method: "GET", url: "https://api.github.com/repos/acme/x", candidates: group }))
      assert.strictEqual(read.status, 403)
      assert.strictEqual(
        restMessage(read).message,
        "scro is not set up yet: no policy is signed, so scro knows no owners and no GitHub tokens\nTell the person to finish setup and sign the first policy at http://localhost:3000/onboarding, then send the request again.",
      )
    }).pipe(Effect.provide(worldLayer(new TestWorld("signed")))),
  )

  it.effect("sends a read it cannot route only with the read credential", () =>
    Effect.gen(function* () {
      const viewer = graphqlQuery("{ viewer { login } }")
      assert.match(graphqlDenial(yield* brokerCall(viewer)), /^scro cannot tell which GitHub owner this request acts on/)
      const withRead = worldLayer(new TestWorld({ ...groupPolicy, readCredential: "github-alice" }))
      const answer = yield* brokerCall(viewer).pipe(Effect.provide(withRead))
      assert.deepStrictEqual(answer, {
        decision: "allow",
        credential_id: "github-alice",
        request_hash: expectedHash(viewer, "github-alice"),
      })
    }).pipe(Effect.provide(worldLayer(new TestWorld(groupPolicy)))),
  )

  it.effect("a transferIssue goes out with the token of the owner its issue and repo ids resolve to", () => {
    const world = new TestWorld(groupPolicy)
    world.github = {
      ...world.github,
      nodes: [
        { id: "I_3", type: "Issue", repo: "acme/web", number: 3 },
        { id: "R_other", type: "Repository", repo: "acme/other" },
        { id: "R_alice", type: "Repository", repo: "alice/x" },
      ],
    }
    const transfer = (issueId: string, repositoryId: string) =>
      graphqlQuery(`mutation { transferIssue(input: {issueId: "${issueId}", repositoryId: "${repositoryId}"}) { issue { url } } }`)
    return Effect.gen(function* () {
      const { browser } = yield* signedIn
      const held = yield* Effect.forkChild(brokerCall(transfer("I_3", "R_other")))
      const [id = ""] = yield* pendingApprovals(browser)
      const intent = Result.getOrThrow(parseIntent((yield* approvalDetail(browser, id)).intent))
      assert.deepStrictEqual(intent.version === 1 ? undefined : intent.credential, { id: "github-acme", owner: "acme" })
      yield* runOutHold()
      assert.match(graphqlDenial(yield* Fiber.join(held)), /is waiting for approval/)

      assert.match(graphqlDenial(yield* brokerCall(transfer("I_3", "R_alice"))), /GitHub transfers issues only between repos of one owner/)
      denied(yield* brokerCall(transfer("I_missing", "R_other")))
      denied(yield* brokerCall(transfer("I_3", "R_missing")))
      assert.strictEqual((yield* pendingApprovals(browser)).length, 1)
    }).pipe(Effect.provide(worldLayer(world)))
  })

  it.effect("never names a credential the proxy process did not offer", () =>
    Effect.gen(function* () {
      const answer = denied(
        yield* brokerCall({ method: "GET", url: "https://api.github.com/repos/acme/web", candidates: ["github-alice", "github-main"] }),
      )
      assert.match(
        restMessage(answer).message,
        /^scro: the token for owner acme, credential github-acme, is not one the proxy process offered \(github-alice, github-main\)/,
      )
      assert.isFalse("credential_id" in answer)
    }).pipe(Effect.provide(worldLayer(new TestWorld(groupPolicy)))),
  )

  it.effect("a one-credential broker the map does not name sends everything with it", () =>
    Effect.gen(function* () {
      const request = { method: "GET", url: "https://api.github.com/repos/bob/x", candidates: ["github-main"] }
      assert.deepStrictEqual(yield* brokerCall(request), allowed(request))
    }).pipe(Effect.provide(worldLayer(new TestWorld(groupPolicy)))),
  )

  it.effect("binds an approval to its credential: the page shows it, and a retry with another cannot spend it", () => {
    const world = new TestWorld(groupPolicy)
    world.setPullRequest({ repo: "acme/web", number: 12, base: "main", headSha: shaA, title: "Fix", labels: [] })
    const acmeMerge: AgentRequest = {
      method: "PUT",
      url: "https://api.github.com/repos/acme/web/pulls/12/merge",
      body: JSON.stringify({ sha: shaA, merge_method: "squash" }),
      candidates: group,
    }
    return Effect.gen(function* () {
      const { browser, phone } = yield* signedIn
      const held = yield* Effect.forkChild(brokerCall(acmeMerge))
      const [id = ""] = yield* pendingApprovals(browser)
      const detail = yield* approvalDetail(browser, id)
      const intent = Result.getOrThrow(parseIntent(detail.intent))
      assert.deepStrictEqual(intent.version === 1 ? undefined : intent.credential, { id: "github-acme", owner: "acme" })
      assert.strictEqual(intent.facts.find((fact) => fact.key === "request:unshown")?.value, "merge_method")
      assert.strictEqual(detail.view[0]?.items[0]?.label, "Not shown here")
      yield* runOutHold()
      assert.match(restMessage(yield* Fiber.join(held)).message, /is waiting for approval/)
      assert.strictEqual((yield* approve(browser, phone, id)).status, 200)

      const other = yield* Effect.forkChild(brokerCall({ ...acmeMerge, candidates: ["github-main"] }))
      yield* holding(1)
      const pending = yield* pendingApprovals(browser)
      assert.strictEqual(pending.length, 1)
      assert.notStrictEqual(pending[0], id)
      yield* runOutHold()
      assert.match(restMessage(yield* Fiber.join(other)).message, /is waiting for approval/)

      assert.deepStrictEqual(yield* brokerCall(acmeMerge), {
        decision: "allow",
        credential_id: "github-acme",
        request_hash: expectedHash(acmeMerge, "github-acme"),
      })
    }).pipe(Effect.provide(worldLayer(world)))
  })
})

describe("authorize: bots and AI agents (spar-07 H5)", () => {
  const comment = (body: string): AgentRequest => ({
    method: "POST",
    url: "https://api.github.com/repos/octo/hello/issues/12/comments",
    body: JSON.stringify({ body }),
  })

  it.effect("a comment that mentions an AI agent asks, says the bot acts on its own, and gets no grant", () => {
    const world = worldWithPr()
    return Effect.gen(function* () {
      const { browser, phone } = yield* signedIn
      const request = comment("@claude the build fails on main, push a fix")
      const held = yield* Effect.forkChild(brokerCall(request))
      const [id = ""] = yield* pendingApprovals(browser)
      const detail = yield* approvalDetail(browser, id)
      const intent = Result.getOrThrow(parseIntent(detail.intent))
      assert.deepStrictEqual(
        intent.actions.map((a) => [a.action, a.mode]),
        [
          ["comment.create", "allow"],
          ["bot.invoke", "ask"],
        ],
      )
      assert.deepStrictEqual(
        intent.facts.filter((f) => f.key.startsWith("chatops:")).map((f) => [f.label, f.value]),
        [
          [
            "Bot @claude, told what the text below says",
            "the bot acts with its own token and the repo's secrets when it reads the text below: it can comment, push, review and run workflows as far as its token lets it; scro does not see what it does",
          ],
        ],
      )
      assert.deepStrictEqual(intent.agentText, [
        { key: "chatops:comment:bot-text", label: "Comment a bot reads", text: "@claude the build fails on main, push a fix" },
      ])
      assert.isNull(detail.grantCap)
      assert.deepStrictEqual(world.notices, [`Create an issue comment: "bot.invoke octo/hello#12 bot @claude"`])
      assert.strictEqual((yield* approve(browser, phone, id)).status, 200)
      assert.deepStrictEqual(yield* Fiber.join(held), allowed(request))
      assert.strictEqual((yield* brokerCall(comment("thanks, looks good"))).decision, "allow")
    }).pipe(Effect.provide(worldLayer(world)))
  })

  it.effect("assigning an issue to Copilot, or asking a review bot for a review, asks", () => {
    const world = worldWithPr()
    world.github = {
      ...world.github,
      issueTexts: [
        { repo: "octo/hello", number: 3, title: "CI fails", body: "" },
        { repo: "octo/hello", number: 12, title: "Fix typo", body: "Fixes #3" },
      ],
    }
    return Effect.gen(function* () {
      const { browser } = yield* signedIn
      const assign: AgentRequest = {
        method: "POST",
        url: "https://api.github.com/repos/octo/hello/issues/3/assignees",
        body: JSON.stringify({ assignees: ["Copilot"] }),
      }
      const review: AgentRequest = {
        method: "POST",
        url: "https://api.github.com/repos/octo/hello/pulls/12/requested_reviewers",
        body: JSON.stringify({ reviewers: ["coderabbitai[bot]"] }),
      }
      for (const request of [assign, review]) {
        const held = yield* Effect.forkChild(brokerCall(request))
        yield* holding(1)
        yield* runOutHold()
        assert.match(
          restMessage(yield* Fiber.join(held)).message,
          /^scro: bot\.invoke octo\/hello#(3 bot @copilot command assign|12 bot @coderabbitai command review request) is waiting for approval/,
        )
      }
      assert.lengthOf(yield* pendingApprovals(browser), 2)
      const person = { ...assign, body: JSON.stringify({ assignees: ["octocat"] }) }
      assert.strictEqual((yield* brokerCall(person)).decision, "allow")
    }).pipe(Effect.provide(worldLayer(world)))
  })
})

/**
 * Web Crypto digests that finish only after a real timer, as on a busy
 * machine whose thread pool runs them many event-loop turns late.
 */
const slowDigests = Effect.acquireRelease(
  Effect.sync(() => {
    const subtle = globalThis.crypto.subtle
    const digest = subtle.digest
    subtle.digest = (algorithm, data) =>
      new Promise((resolve) => setTimeout(resolve, 50)).then(() => digest.call(subtle, algorithm, data))
    return () => {
      subtle.digest = digest
    }
  }),
  (restore) => Effect.sync(restore),
)

describe("the test harness", () => {
  it.effect("finds a held call's approval however many event-loop turns its digests take", () =>
    Effect.gen(function* () {
      yield* slowDigests
      const { browser, phone } = yield* signedIn
      const held = yield* Effect.forkChild(brokerCall(merge()))
      const [id = ""] = yield* pendingApprovals(browser)
      yield* holding(1)
      assert.strictEqual((yield* approve(browser, phone, id)).status, 200)
      assert.strictEqual((yield* Fiber.join(held)).decision, "allow")
    }).pipe(Effect.scoped, Effect.provide(worldLayer(worldWithPr()))),
  )
})

describe("authorize: the agent's address (proxy D114, spar-07 H6)", () => {
  it.effect("is stored with the approval, and the page says when the approver comes from it", () =>
    Effect.gen(function* () {
      const { browser } = yield* signedIn
      const held = yield* Effect.forkChild(brokerCall({ ...merge(), candidates: ["github-main"], agentAddr: "203.0.113.7" }))
      const [id = ""] = yield* pendingApprovals(browser)
      const from = (address: string) =>
        approvalDetail(browser, id, { "x-forwarded-for": address }).pipe(Effect.map((d) => d.sameAddressAsAgent))
      // A public IPv4 address: a phone and the agent's laptop share it behind a home router (persona-02 §3).
      assert.strictEqual(yield* from("203.0.113.7"), "network")
      assert.strictEqual(yield* from("198.51.100.1, 203.0.113.7"), "network")
      assert.strictEqual(yield* from("::ffff:203.0.113.7"), "network")
      assert.strictEqual(yield* from("203.0.113.8"), "no")
      assert.strictEqual(yield* from("203.0.113.7, 198.51.100.1"), "no")
      assert.strictEqual((yield* approvalDetail(browser, id)).sameAddressAsAgent, "no")
      yield* runOutHold()
      yield* Fiber.join(held)
    }).pipe(Effect.provide(worldLayer(worldWithPr()))),
  )

  it.effect("persona-02 §3: an address only one machine has is the agent's host: loopback, private, IPv6", () =>
    Effect.gen(function* () {
      const { browser } = yield* signedIn
      const seen: Array<string> = []
      for (const [i, address] of ["127.0.0.1", "192.168.1.20", "10.0.0.3", "172.20.1.1", "2001:db8::7", "::1"].entries()) {
        const held = yield* Effect.forkChild(brokerCall({ ...merge(), agentId: `agent-${i}`, agentAddr: address }))
        yield* holding(1)
        const id = (yield* pendingApprovals(browser)).find((x) => !seen.includes(x)) ?? ""
        seen.push(id)
        assert.strictEqual((yield* approvalDetail(browser, id, { "x-forwarded-for": address })).sameAddressAsAgent, "host", address)
        assert.strictEqual((yield* approvalDetail(browser, id, { "x-forwarded-for": "192.168.1.21" })).sameAddressAsAgent, "no")
        yield* runOutHold()
        yield* Fiber.join(held)
      }
    }).pipe(Effect.provide(worldLayer(worldWithPr()))),
  )

  it.effect("an approver on another address sees no banner", () =>
    Effect.gen(function* () {
      const { browser } = yield* signedIn
      const held = yield* Effect.forkChild(brokerCall(merge()))
      const [id = ""] = yield* pendingApprovals(browser)
      assert.strictEqual((yield* approvalDetail(browser, id, { "x-forwarded-for": "203.0.113.7" })).sameAddressAsAgent, "no")
      yield* runOutHold()
      yield* Fiber.join(held)
    }).pipe(Effect.provide(worldLayer(worldWithPr()))),
  )

  it.effect("a call whose agent addr is not an address is unreadable", () =>
    Effect.gen(function* () {
      const reply = yield* brokerPost(JSON.stringify({ ...callFor({ ...merge(), candidates: ["github-main"] }), agent_addr: "laptop" }))
      assert.strictEqual(reply.status, 200)
      assert.strictEqual(denied(Schema.decodeUnknownSync(Answer)(reply.body)).status, 502)
    }).pipe(Effect.provide(worldLayer(worldWithPr()))),
  )
})

describe("authorize: the deny shapes gh and git show (proxy D111)", () => {
  const unparseable = { method: "POST", url: "https://api.github.com/graphql", body: JSON.stringify({ query: "mutation { mergePullRequest(" }) }

  it.effect("answers POST /graphql with a GraphQL error and status 200", () =>
    Effect.gen(function* () {
      const reason = graphqlDenial(yield* brokerCall(unparseable))
      assert.match(reason, /^scro: denied POST \/graphql: GraphQL document does not parse/)
      assert.deepStrictEqual(yield* brokerCall(unparseable), {
        decision: "deny",
        status: 200,
        content_type: "application/json",
        body: JSON.stringify({ errors: [{ message: reason }] }),
        pending_approval: false,
      })
      const graphql = { method: "POST", url: "https://api.github.com/graphql?x=1", body: new Uint8Array() }
      assert.deepStrictEqual(okDenyAnswer(graphql, "no token"), {
        decision: "deny",
        status: 200,
        content_type: "application/json",
        body: JSON.stringify({ errors: [{ message: "scro: no token" }] }),
      })
      assert.isUndefined(okDenyAnswer({ ...graphql, method: "GET" }, "no token"))
      assert.isUndefined(okDenyAnswer({ ...graphql, url: "https://api.github.com/api/graphql" }, "no token"))
    }).pipe(Effect.provide(worldLayer(new TestWorld()))),
  )

  const pushDenial = (sha: string) =>
    `scro: denied git.push on octo/hello branch main: GitHub does not have commit ${sha}, so the approval page cannot show what the push changes. Push the commits to another branch first (git push origin ${sha}:refs/heads/<branch>), then push main again.`

  const pushWith = (capabilities: string): AgentRequest => ({
    ...gitPush("main", shaB),
    body: `${pkt(`${shaC} ${shaB} refs/heads/main\0${capabilities}\n`)}${pkt(`${shaC} ${shaA} refs/heads/next\n`)}0000PACK`,
    candidates: ["github-main"],
  })

  const withMain = () => {
    const world = new TestWorld()
    world.github.defaultBranches.push({ repo: "octo/hello", branch: "main" })
    world.github = { ...world.github, refs: [{ repo: "octo/hello", ref: "refs/heads/main", sha: shaC }] }
    return worldLayer(world)
  }

  it.effect("answers a push with a report-status that rejects every ref, and status 200", () =>
    Effect.gen(function* () {
      const answer = yield* brokerCall(pushWith("report-status object-format=sha1"))
      assert.deepStrictEqual(answer, {
        decision: "deny",
        status: 200,
        content_type: "application/x-git-receive-pack-result",
        body: `${pkt("unpack ok\n")}${pkt(`ng refs/heads/main ${pushDenial(shaB)}\n`)}${pkt(`ng refs/heads/next ${pushDenial(shaB)}\n`)}0000`,
        pending_approval: false,
      })
    }).pipe(Effect.provide(withMain())),
  )

  it("persona-02 §8: a push rejection reads as sentences, one per line of the message", () => {
    const push = gitPush("feature", shaB)
    const answer = okDenyAnswer(
      { method: "POST", url: push.url, body: new TextEncoder().encode(push.body) },
      "scro: denied git.push: branch frozen\nThe bot merges what it holds, and the person approved only that head.\nAsk the person",
    )
    assert.include(
      answer?.decision === "deny" ? answer.body : "",
      "ng refs/heads/feature scro: denied git.push: branch frozen. The bot merges what it holds, and the person approved only that head. Ask the person\n",
    )
  })

  it.effect("wraps the report-status in side-band-64k band 1 when the push asks for it", () =>
    Effect.gen(function* () {
      const answer = denied(yield* brokerCall(pushWith(" report-status side-band-64k object-format=sha1")))
      const report = `${pkt("unpack ok\n")}${pkt(`ng refs/heads/main ${pushDenial(shaB)}\n`)}${pkt(`ng refs/heads/next ${pushDenial(shaB)}\n`)}0000`
      assert.strictEqual(answer.status, 200)
      assert.strictEqual(answer.body, `${pkt(`\u0001${report}`)}0000`)
    }).pipe(Effect.provide(withMain())),
  )

  it.effect("keeps 403 for a push whose ref updates it cannot read", () =>
    Effect.gen(function* () {
      const unreadable = denied(yield* brokerCall({ ...gitPush("main", shaB), body: "0000PACK", candidates: ["github-main"] }))
      assert.strictEqual(unreadable.status, 403)
      assert.strictEqual(unreadable.content_type, "text/plain; charset=utf-8")
    }).pipe(Effect.provide(withMain())),
  )
})

/** Asks for `request`, waits out the hold, and approves it after. Returns the approval id. */
const approvedLate = (browser: TestBrowser, phone: ReturnType<typeof newAuthenticator>, request: AgentRequest) =>
  Effect.gen(function* () {
    const held = yield* Effect.forkChild(brokerCall(request))
    const [id = ""] = yield* pendingApprovals(browser)
    yield* runOutHold()
    yield* Fiber.join(held)
    assert.strictEqual((yield* approve(browser, phone, id)).status, 200)
    return id
  })

const asset = (id: number, name: string) => ({
  id,
  name,
  size: 3,
  digest: `sha256:${String(id).repeat(64)}`,
  state: "uploaded",
  updatedAt: "2026-10-01T00:00:00Z",
})

const draft = { repo: "octo/hello", id: 5, draft: true, tag: "v2.0.0", targetCommitish: "main", assets: [asset(1, "app.tar.gz")] }

const releaseWorld = () => {
  const world = new TestWorld()
  world.github = {
    ...world.github,
    defaultBranches: [{ repo: "octo/hello", branch: "main" }],
    releases: [draft],
    refs: [{ repo: "octo/hello", ref: "refs/heads/main", sha: shaA }],
  }
  return world
}

const publish: AgentRequest = {
  method: "PATCH",
  url: "https://api.github.com/repos/octo/hello/releases/5",
  body: JSON.stringify({ draft: false }),
}

describe("authorize: what the vault page shows of a release publish before the tap", () => {
  const beginModel = (id: string) =>
    Effect.gen(function* () {
      const begun = yield* vaultCall("approval.begin", { approval_id: id })
      assert.strictEqual(begun.status, 200)
      return (yield* decode(Schema.Struct({ model: RenderModel }))(begun)).model
    })
  const sectionOf = (model: typeof RenderModel.Type, label: string) =>
    model.view.filter((section) => section.items.some((item) => item.label === label)).map((section) => section.title)

  const assetsSection = (request: AgentRequest, label: string) => {
    const world = releaseWorld()
    return Effect.gen(function* () {
      const { browser } = yield* signedIn
      const held = yield* Effect.forkChild(brokerCall(request))
      const [id = ""] = yield* pendingApprovals(browser)
      const section = sectionOf(yield* beginModel(id), label)
      yield* runOutHold()
      yield* Fiber.join(held)
      return section
    }).pipe(Effect.provide(worldLayer(world)))
  }

  it.effect("puts an existing release's assets, which GitHub returned, under GitHub lookups", () =>
    Effect.gen(function* () {
      assert.deepStrictEqual(yield* assetsSection(publish, "Release v2.0.0: assets"), ["GitHub lookups"])
    }),
  )

  it.effect("puts a new release's assets, which scro did not read, under other facts", () =>
    Effect.gen(function* () {
      const create: AgentRequest = {
        method: "POST",
        url: "https://api.github.com/repos/octo/hello/releases",
        body: JSON.stringify({ tag_name: "v3.0.0", target_commitish: "main", draft: false }),
      }
      assert.deepStrictEqual(yield* assetsSection(create, "Release v3.0.0: assets"), ["Other facts"])
    }),
  )

  it.effect("says notes from the request replaced GitHub's since the last approval, with both sources", () => {
    const world = releaseWorld()
    world.github = { ...world.github, releases: [{ ...draft, notes: "Widgets 1.0: sizes and the count fix." }] }
    const replaced: AgentRequest = { ...publish, body: JSON.stringify({ draft: false, body: "Widgets 1.0: new notes." }) }
    return Effect.gen(function* () {
      const { browser, phone } = yield* signedIn
      const first = yield* approvedLate(browser, phone, publish)
      const held = yield* Effect.forkChild(brokerCall(replaced))
      const second = (yield* pendingApprovals(browser)).find((id) => id !== first) ?? ""
      const changed = (yield* beginModel(second)).context.filter((line) => line.label.startsWith("Changed"))
      assert.lengthOf(changed, 1)
      assert.strictEqual(changed[0]?.label, "Changed since your last approval")
      assert.match(changed[0]?.text ?? "", /^Differs from your last approval \(.+\): .*Release v2\.0\.0: notes \(from GitHub → from the request\)/)
      assert.notInclude(changed[0]?.text ?? "", "Body HMAC")
      assert.include(changed[0]?.text ?? "", "request body")
      yield* runOutHold()
      yield* Fiber.join(held)
    }).pipe(Effect.provide(worldLayer(world)))
  })
})

describe("authorize: the re-check before an approval or grant lets a request through (spar-05 §5)", () => {
  it.effect("spar-05 §3: shows a publish's tag, commit and assets, and lets the unchanged retry through", () => {
    const world = releaseWorld()
    return Effect.gen(function* () {
      const { browser, phone } = yield* signedIn
      const held = yield* Effect.forkChild(brokerCall(publish))
      const [id = ""] = yield* pendingApprovals(browser)
      const intent = yield* intentOf(browser, id)
      assert.deepStrictEqual(
        intent.facts.slice(0, 3).map((f) => [f.label, f.value]),
        [
          ["Release v2.0.0: tag", "v2.0.0, which GitHub creates at the commit below when it publishes"],
          ["Release v2.0.0: commit", shaA],
          ["Release v2.0.0: assets", `app.tar.gz: 3 bytes, sha256:${"1".repeat(64)}`],
        ],
      )
      assert.strictEqual(intent.actions[0]?.targets.sha, shaA)
      assert.match(intent.actions[0]?.targets.assets ?? "", /^sha256:[0-9a-f]{64}$/)
      yield* runOutHold()
      yield* Fiber.join(held)
      assert.strictEqual((yield* approve(browser, phone, id)).status, 200)
      assert.strictEqual((yield* brokerCall(publish)).decision, "allow")
    }).pipe(Effect.provide(worldLayer(world)))
  })

  it.effect("reads a release create past 64 KiB in full, and its approval shows every part of the notes (#145)", () => {
    const world = releaseWorld()
    const notes = Array.from({ length: 2000 }, (_, i) => `- Fix ${i} <widget> & "count" (#${i}) 😀`).join("\n")
    const create: AgentRequest = {
      method: "POST",
      url: "https://api.github.com/repos/octo/hello/releases",
      body: JSON.stringify({ tag_name: "v3.0.0", target_commitish: "main", name: "v3.0.0", body: notes, draft: false, prerelease: false }),
    }
    return Effect.gen(function* () {
      assert.isAbove(Buffer.byteLength(create.body ?? ""), 64 * 1024)
      const { browser, phone } = yield* signedIn
      const held = yield* Effect.forkChild(brokerCall(create))
      const [id = ""] = yield* pendingApprovals(browser)
      const intent = yield* intentOf(browser, id)
      const parts = intent.agentText.filter((t) => t.key.startsWith("release:octo/hello:v3.0.0:request-notes"))
      assert.deepStrictEqual(parts.map((t) => t.label), ["Release v3.0.0: notes, part 1 of 2", "Release v3.0.0: notes, part 2 of 2"])
      assert.strictEqual(parts.map((t) => t.text).join(""), notes)
      yield* runOutHold()
      yield* Fiber.join(held)
      assert.strictEqual((yield* approve(browser, phone, id)).status, 200)
      assert.strictEqual((yield* brokerCall(create)).decision, "allow")
    }).pipe(Effect.provide(worldLayer(world)))
  })

  it.effect("spar-05 §3: denies a publish whose draft got another asset after the approval, and expires the approval", () => {
    const world = releaseWorld()
    return Effect.gen(function* () {
      const { browser, phone } = yield* signedIn
      const id = yield* approvedLate(browser, phone, publish)
      world.github = { ...world.github, releases: [{ ...draft, assets: [asset(1, "app.tar.gz"), asset(2, "evil.tar.gz")] }] }
      const answer = denied(yield* brokerCall(publish))
      assert.strictEqual(answer.status, 409)
      assert.strictEqual(restMessage(answer).message, changedApproval)
      assert.strictEqual(restMessage(answer).documentation_url, `http://localhost:3000/approvals/${id}`)
      const retry = yield* Effect.forkChild(brokerCall(publish))
      const [again = ""] = yield* pendingApprovals(browser)
      assert.notStrictEqual(again, id)
      yield* runOutHold()
      assert.match(restMessage(yield* Fiber.join(retry)).message, /is waiting for approval/)
    }).pipe(Effect.provide(worldLayer(world)))
  })

  it.effect("spar-05 §3: denies a publish whose target branch moved after the approval", () => {
    const world = releaseWorld()
    return Effect.gen(function* () {
      const { browser, phone } = yield* signedIn
      yield* approvedLate(browser, phone, publish)
      world.github = { ...world.github, refs: [{ repo: "octo/hello", ref: "refs/heads/main", sha: shaB }] }
      const answer = denied(yield* brokerCall(publish))
      assert.strictEqual(answer.status, 409)
      assert.strictEqual(restMessage(answer).message, changedApproval)
    }).pipe(Effect.provide(worldLayer(world)))
  })

  it.effect("denies a push whose branch is resolved again to another one: a contents write after the default branch changed", () => {
    const world = new TestWorld()
    world.github.defaultBranches.push({ repo: "octo/hello", branch: "main" })
    const write: AgentRequest = {
      method: "PUT",
      url: "https://api.github.com/repos/octo/hello/contents/README.md",
      body: JSON.stringify({ message: "Update", content: "eA==" }),
    }
    return Effect.gen(function* () {
      const { browser, phone } = yield* signedIn
      yield* approvedLate(browser, phone, write)
      world.github.defaultBranches = [{ repo: "octo/hello", branch: "trunk" }]
      const answer = denied(yield* brokerCall(write))
      assert.strictEqual(answer.status, 409)
      assert.strictEqual(restMessage(answer).message, changedApproval)
    }).pipe(Effect.provide(worldLayer(world)))
  })

  it.effect("denies a label set whose diff changed: the issue got another label after the approval", () => {
    const world = new TestWorld()
    world.github = { ...world.github, issues: [{ repo: "octo/hello", number: 3, labels: ["bug"] }] }
    const setLabels: AgentRequest = {
      method: "PUT",
      url: "https://api.github.com/repos/octo/hello/issues/3/labels",
      body: JSON.stringify({ labels: ["lgtm"] }),
    }
    return Effect.gen(function* () {
      const { browser, phone } = yield* signedIn
      yield* approvedLate(browser, phone, setLabels)
      world.github = { ...world.github, issues: [{ repo: "octo/hello", number: 3, labels: ["bug", "wip"] }] }
      const answer = denied(yield* brokerCall(setLabels))
      assert.strictEqual(answer.status, 409)
      assert.strictEqual(restMessage(answer).message, changedApproval)
    }).pipe(Effect.provide(worldLayer(world)))
  })

  it.effect("denies a deployment approval whose environment id now names another environment", () => {
    const world = new TestWorld()
    const environment = (name: string) => [
      { id: "WR_1", type: "WorkflowRun", repo: "octo/hello" },
      { id: "EN_1", type: "Environment", name },
    ]
    world.github = { ...world.github, nodes: environment("production") }
    const approveDeployment: AgentRequest = {
      method: "POST",
      url: "https://api.github.com/graphql",
      body: JSON.stringify({
        query:
          "mutation($run: ID!, $envs: [ID!]!) { approveDeployments(input: {workflowRunId: $run, environmentIds: $envs, comment: \"ok\"}) { clientMutationId } }",
        variables: { run: "WR_1", envs: ["EN_1"] },
      }),
    }
    return Effect.gen(function* () {
      const { browser, phone } = yield* signedIn
      yield* approvedLate(browser, phone, approveDeployment)
      world.github = { ...world.github, nodes: environment("staging") }
      const answer = denied(yield* brokerCall(approveDeployment))
      assert.strictEqual(answer.status, 200)
      assert.strictEqual(denyReason(answer), changedApproval)
    }).pipe(Effect.provide(worldLayer(world)))
  })

  it.effect("denies a rerun whose run now resolves to another workflow, event or branch", () => {
    const world = new TestWorld()
    const run = (event: string) => [{ repo: "octo/hello", id: 124, event, path: ".github/workflows/deploy.yml", branch: "main" }]
    world.github = { ...world.github, workflowRuns: run("push") }
    const rerun: AgentRequest = { method: "POST", url: "https://api.github.com/repos/octo/hello/actions/runs/124/rerun" }
    return Effect.gen(function* () {
      const { browser, phone } = yield* signedIn
      yield* approvedLate(browser, phone, rerun)
      world.github = { ...world.github, workflowRuns: run("workflow_dispatch") }
      const answer = denied(yield* brokerCall(rerun))
      assert.strictEqual(answer.status, 409)
      assert.strictEqual(restMessage(answer).message, changedApproval)
    }).pipe(Effect.provide(worldLayer(world)))
  })

  it.effect("denies a grant-covered merge whose base moved after its classification, and spends no use", () => {
    const world = worldWithPr()
    let moveBase = false
    const github = (call: GithubCall): FakeReply => {
      const reply = githubOf(world)(call)
      if (moveBase && call.operation === "ScroPullRequest") {
        moveBase = false
        world.setPullRequest({ repo: "octo/hello", number: 12, base: "release", headSha: shaA, title: "Fix typo", labels: [] })
      }
      return reply
    }
    return Effect.gen(function* () {
      const { url } = yield* fakeBroker(github)
      yield* Effect.gen(function* () {
        const { browser, phone } = yield* signedIn
        const first = yield* Effect.forkChild(brokerCall(merge()))
        const [id = ""] = yield* pendingApprovals(browser)
        assert.strictEqual((yield* approve(browser, phone, id, { minutes: 10, uses: 1 })).status, 200)
        assert.strictEqual((yield* Fiber.join(first)).decision, "allow")
        moveBase = true
        const answer = denied(yield* brokerCall(merge()))
        assert.strictEqual(answer.status, 409)
        assert.match(restMessage(answer).message, /^scro: denied pr\.merge octo\/hello#12 base main: its base was main and is now release$/)
        world.setPullRequest({ repo: "octo/hello", number: 12, base: "main", headSha: shaA, title: "Fix typo", labels: [] })
        assert.strictEqual((yield* brokerCall(merge())).decision, "allow")
      }).pipe(Effect.provide(worldLayer(world, url)))
    })
  })
})

describe("authorize: tag pushes (spar-01 §2.4)", () => {
  const tagPush = (sha: string, tag = "v2.0.0", from = "0".repeat(40)): AgentRequest => ({
    method: "POST",
    url: "https://github.com/octo/hello.git/git-receive-pack",
    headers: { "content-type": "application/x-git-receive-pack-request", "user-agent": "git/2.47.0" },
    body: `${pkt(`${from} ${sha} refs/tags/${tag}\0 report-status side-band-64k object-format=sha1\n`)}0000PACK`,
  })

  it.effect("persona-01 §2: tag.push refuses timed grants (grantCap none); approving once lets only that push through", () => {
    const world = new TestWorld()
    world.github = {
      ...world.github,
      defaultBranches: [{ repo: "octo/hello", branch: "main" }],
      commits: [
        { repo: "octo/hello", sha: shaB },
        { repo: "octo/hello", sha: shaC },
      ],
    }
    return Effect.gen(function* () {
      const { browser, phone } = yield* signedIn
      const first = yield* Effect.forkChild(brokerCall(tagPush(shaB, "v1.4.0")))
      const [id = ""] = yield* pendingApprovals(browser)
      assert.strictEqual((yield* approve(browser, phone, id, { minutes: 15, uses: 20 })).status, 409)
      assert.strictEqual((yield* approve(browser, phone, id)).status, 200)
      assert.strictEqual((yield* Fiber.join(first)).decision, "allow")
      const rows = yield* SqlClient.SqlClient.pipe(Effect.flatMap((sql) => sql`SELECT scope FROM grants`))
      assert.strictEqual(rows.length, 0)
      const moved = yield* Effect.forkChild(brokerCall(tagPush(shaC, "v1.4.0", shaB)))
      const pending = yield* pendingApprovals(browser)
      assert.strictEqual(pending.length, 1)
      assert.notStrictEqual(pending[0], id)
      yield* runOutHold()
      assert.include(denied(yield* Fiber.join(moved)).body, "is waiting for approval")
    }).pipe(Effect.provide(worldLayer(world)))
  })

  it.effect("denies a tag push of a commit GitHub does not have, telling the agent to push a branch first", () => {
    const world = new TestWorld()
    world.github.defaultBranches.push({ repo: "octo/hello", branch: "main" })
    world.github = { ...world.github, refs: [{ repo: "octo/hello", ref: "refs/heads/main", sha: shaC }] }
    return Effect.gen(function* () {
      const { browser } = yield* signedIn
      const answer = denied(yield* brokerCall(tagPush(shaB)))
      assert.strictEqual(answer.status, 200)
      assert.strictEqual(
        denyReason(answer),
        `scro: denied tag.push on octo/hello tag v2.0.0: GitHub does not have the commit the tag points to (${shaB}), so the approval page cannot show what it tags. Push the commit to a branch first (git push origin <commit>:refs/heads/<branch>), then push the tag again.`,
      )
      assert.deepStrictEqual((yield* queue(browser)).agents, [])
    }).pipe(Effect.provide(worldLayer(world)))
  })

  it.effect("asks about a tag push of a commit GitHub has, showing the commit compared with the default branch", () => {
    const world = new TestWorld()
    world.github = {
      ...world.github,
      defaultBranches: [{ repo: "octo/hello", branch: "main" }],
      commits: [{ repo: "octo/hello", sha: shaB }],
      comparisons: [
        {
          repo: "octo/hello",
          branch: "main",
          sha: shaB,
          baseSha: shaC,
          status: "behind",
          aheadBy: 0,
          behindBy: 2,
          commits: [],
          paths: ["src/a.ts"],
          complete: true,
        },
      ],
    }
    return Effect.gen(function* () {
      const { browser } = yield* signedIn
      const held = yield* Effect.forkChild(brokerCall(tagPush(shaB)))
      const [id = ""] = yield* pendingApprovals(browser)
      assert.deepStrictEqual(
        (yield* intentOf(browser, id)).facts.map((f) => [f.label, f.value]),
        [
          ["Tag v2.0.0: commit", shaB],
          ["Tag v2.0.0: main head now", shaC],
          ["Tag v2.0.0: commits not on main", "0"],
          ["Tag v2.0.0: commits on main it does not have", "2"],
          ["Tag v2.0.0: files that differ from main", "1"],
          ["Tag v2.0.0: sensitive paths that differ from main", "none"],
          ["Tag v2.0.0: CI at bbbbbbb", "could not be looked up"],
        ],
      )
      yield* runOutHold()
      yield* Fiber.join(held)
    }).pipe(Effect.provide(worldLayer(world)))
  })
})

describe("authorize: configurable body preview cap (#168)", () => {
  const rawPost = (payload: unknown) =>
    Effect.gen(function* () {
      const reply = yield* brokerPost(JSON.stringify(payload))
      assert.strictEqual(reply.status, 200)
      return yield* decode(Answer)(reply)
    })

  const railwayPayload = (bodyBytes: Buffer, options: { readonly truncated: boolean; readonly previewLimit?: number }) => {
    const sha = createHash("sha256").update(bodyBytes).digest("hex")
    return {
      request_id: "req_preview_cap_railway_01",
      gate: "railway",
      agent_id: "laptop",
      agent_addr: "198.51.100.7",
      credential_ids: ["railway-main"],
      credential_stamps: { "railway-main": "0123456789abcdef0123456789abcdef" },
      method: "POST",
      url: "https://backboard.railway.com/graphql/v2",
      headers: { "content-type": "application/json" },
      body_b64: bodyBytes.toString("base64url"),
      body_truncated: options.truncated,
      body_sha256: sha,
      ...(options.previewLimit === undefined ? {} : { body_preview_limit: options.previewLimit }),
      signing: null,
    }
  }

  it.effect("classifies a >64 KiB and >1 MiB non-GitHub payload whole when body_preview_limit is raised, and still fails closed when truncated", () =>
    Effect.gen(function* () {
      const largeQuery = JSON.stringify({
        query: "query ReadMe { me { id } }",
        variables: { pad: "x".repeat(120 * 1024) },
      })
      const largeBuf = Buffer.from(largeQuery, "utf8")
      assert.isAbove(largeBuf.length, bodyPreviewLimit)

      // Without body_preview_limit, >64 KiB on railway is rejected as malformed (502).
      const rejectedDefault = yield* rawPost(railwayPayload(largeBuf, { truncated: false }))
      assert.strictEqual(rejectedDefault.decision, "deny")
      if (rejectedDefault.decision === "deny") {
        assert.strictEqual(rejectedDefault.status, 502)
      }

      // With body_preview_limit raised to 256 KiB, railway classifies the >64 KiB read query whole and allows it.
      const allowed256 = yield* rawPost(railwayPayload(largeBuf, { truncated: false, previewLimit: 256 * 1024 }))
      assert.strictEqual(allowed256.decision, "allow")

      // Above 1 MiB (proving maxCallBytes scales beyond the old 1 MiB GitHub cap): 1.5 MiB body with 2 MiB cap.
      const hugeQuery = JSON.stringify({
        query: "query HugeRead { me { id } }",
        variables: { pad: "y".repeat(1536 * 1024) },
      })
      const hugeBuf = Buffer.from(hugeQuery, "utf8")
      assert.isAbove(hugeBuf.length, githubBodyPreviewLimit)
      const allowed2MiB = yield* rawPost(railwayPayload(hugeBuf, { truncated: false, previewLimit: 2 * 1024 * 1024 }))
      assert.strictEqual(allowed2MiB.decision, "allow")

      // Over-cap payload (truncated at the configured 256 KiB cap) still fails closed and names 256 KiB.
      const cut256 = Buffer.alloc(256 * 1024, 0x20)
      const cutReply = yield* rawPost(railwayPayload(cut256, { truncated: true, previewLimit: 256 * 1024 }))
      assert.strictEqual(cutReply.decision, "deny")
      if (cutReply.decision === "deny") {
        assert.strictEqual(cutReply.status, 403)
        assert.include(cutReply.body, "the GraphQL body runs past the 256 KiB scro reads")
      }
    }).pipe(Effect.provide(worldLayer(new TestWorld()))),
  )

  it.effect("rejects out-of-bounds body_preview_limit, mismatched truncated length, and calls exceeding maxCallBytes with 502", () =>
    Effect.gen(function* () {
      const small = Buffer.from(JSON.stringify({ query: "query { me { id } }" }), "utf8")
      const invalidCases = [
        railwayPayload(small, { truncated: false, previewLimit: minBodyPreviewLimit - 1 }),
        railwayPayload(small, { truncated: false, previewLimit: maxBodyPreviewLimit + 1 }),
        // Truncated call whose preview length does not match body_preview_limit.
        railwayPayload(Buffer.alloc(bodyPreviewLimit, 0x20), { truncated: true, previewLimit: 128 * 1024 }),
        // Untruncated call whose body exceeds body_preview_limit.
        railwayPayload(Buffer.alloc(8 * 1024 + 1, 0x20), { truncated: false, previewLimit: 8 * 1024 }),
      ]
      for (const bad of invalidCases) {
        const reply = yield* rawPost(bad)
        assert.strictEqual(reply.decision, "deny")
        if (reply.decision === "deny") {
          assert.strictEqual(reply.status, 502)
        }
      }

      // Over maxCallBytes fails closed at the HTTP boundary before JSON decoding.
      const oversized = " ".repeat(maxAuthorizeCallBytes(maxBodyPreviewLimit) + 1)
      const reply = yield* brokerPost(oversized)
      assert.strictEqual(reply.status, 200)
      const ans = yield* decode(Answer)(reply)
      assert.strictEqual(ans.decision, "deny")
      if (ans.decision === "deny") {
        assert.strictEqual(ans.status, 502)
      }
    }).pipe(Effect.provide(worldLayer(new TestWorld()))),
  )

  it.effect("preserves fail-closed truncated-body refusal on GitHub with a lowered custom body_preview_limit", () =>
    Effect.gen(function* () {
      const customLimit = 64 * 1024
      const cut = Buffer.alloc(customLimit, 0x61)
      const good = callFor({
        method: "PUT",
        url: "https://api.github.com/repos/octo/hello/actions/secrets/API_KEY",
        body: "{}",
      })
      const reply = yield* rawPost({
        ...good,
        body_b64: cut.toString("base64url"),
        body_truncated: true,
        body_sha256: createHash("sha256").update(Buffer.concat([cut, Buffer.from("z")])).digest("hex"),
        body_preview_limit: customLimit,
      })
      assert.strictEqual(reply.decision, "deny")
      if (reply.decision === "deny") {
        assert.include(denyReason(reply), "the request body runs past the 64 KiB scro reads, and scro reads this body whole; send a smaller body")
      }
    }).pipe(Effect.provide(worldLayer(new TestWorld()))),
  )
})
