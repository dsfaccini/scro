import { assert, describe, it } from "@effect/vitest"
import { Effect, Result, Schema } from "effect"
import { Hex } from "effect/encoding"
import {
  type ApprovalEvent,
  ApprovalState,
  approvalDeadline,
  approvedTtlMs,
  authorizeRequestFingerprint,
  pending,
  pendingTtlMs,
  requestFingerprint,
  transition,
} from "./approval"
import { type AuthorizeRequest, requestHash } from "../authorize-request"
import { hmacSha256, sha256, utf8 } from "../digest"
import type { GrantScope } from "./grant"

const grant: GrantScope = {
  agentId: "laptop",
  action: "pr.merge",
  repo: "acme/web",
  wholeRepo: false,
  targets: { pr: 12 },
  limit: { minutes: 10, uses: 1 },
}

const run = (state: ApprovalState, ...events: ReadonlyArray<ApprovalEvent>) =>
  events.reduce<Result.Result<ApprovalState, { readonly _tag: string }>>(
    (acc, event) => Result.flatMap(acc, (s) => transition(s, event)),
    Result.succeed(state),
  )

const tagOf = (r: Result.Result<ApprovalState, { readonly _tag: string }>) =>
  Result.isSuccess(r) ? r.success._tag : r.failure._tag

const events: ReadonlyArray<ApprovalEvent> = [
  { _tag: "Approve", at: 10, grant: null },
  { _tag: "Deny", at: 10 },
  { _tag: "Expire", at: 10 },
  { _tag: "Consume", at: 10 },
]

describe("transition", () => {
  it("approves, then consumes, carrying the grant", () => {
    const result = run(pending(0), { _tag: "Approve", at: 5, grant }, { _tag: "Consume", at: 6 })
    assert.deepStrictEqual(Result.getOrThrow(result), {
      _tag: "Consumed",
      createdAt: 0,
      approvedAt: 5,
      consumedAt: 6,
      grant,
    })
  })

  it("denies or expires a pending approval", () => {
    assert.strictEqual(tagOf(run(pending(0), { _tag: "Deny", at: 1 })), "Denied")
    assert.strictEqual(tagOf(run(pending(0), { _tag: "Expire", at: 1 })), "Expired")
  })

  it("keeps a restart's reason on the expired state, which the state codec reads back", () => {
    const expired = Result.getOrThrow(run(pending(0), { _tag: "Expire", at: 1, reason: "restart" }))
    assert.deepStrictEqual(expired, { _tag: "Expired", createdAt: 0, expiredAt: 1, reason: "restart" })
    const codec = Schema.fromJsonString(ApprovalState)
    assert.deepStrictEqual(Schema.decodeUnknownSync(codec)(Schema.encodeSync(codec)(expired)), expired)
    assert.deepStrictEqual(Result.getOrThrow(run(pending(0), { _tag: "Expire", at: 1 })), { _tag: "Expired", createdAt: 0, expiredAt: 1 })
  })

  it("expires an approved approval, early or at its deadline", () => {
    const approved = { _tag: "Approve", at: 0, grant: null } as const
    assert.strictEqual(tagOf(run(pending(0), approved, { _tag: "Expire", at: 1 })), "Expired")
    assert.strictEqual(tagOf(run(pending(0), approved, { _tag: "Expire", at: approvedTtlMs })), "Expired")
  })

  it("rejects consuming a pending approval", () => {
    assert.strictEqual(tagOf(run(pending(0), { _tag: "Consume", at: 1 })), "IllegalTransition")
  })

  it("rejects approving or denying an approved approval", () => {
    const approved = { _tag: "Approve", at: 0, grant: null } as const
    assert.strictEqual(tagOf(run(pending(0), approved, approved)), "IllegalTransition")
    assert.strictEqual(tagOf(run(pending(0), approved, { _tag: "Deny", at: 1 })), "IllegalTransition")
  })

  it("rejects every event on a final state", () => {
    const finals: ReadonlyArray<ApprovalState> = [
      { _tag: "Denied", createdAt: 0, deniedAt: 1 },
      { _tag: "Expired", createdAt: 0, expiredAt: 1 },
      { _tag: "Consumed", createdAt: 0, approvedAt: 1, consumedAt: 2, grant: null },
    ]
    for (const state of finals) {
      assert.isUndefined(approvalDeadline(state))
      for (const event of events) {
        const result = transition(state, event)
        assert.isTrue(Result.isFailure(result))
        if (Result.isFailure(result)) {
          assert.deepStrictEqual(
            { tag: result.failure._tag, from: result.failure.from, event: result.failure.event },
            { tag: "IllegalTransition", from: state._tag, event: event._tag },
          )
        }
      }
    }
  })

  it("rejects approving a pending approval past its deadline", () => {
    assert.strictEqual(approvalDeadline(pending(0)), pendingTtlMs)
    assert.strictEqual(tagOf(run(pending(0), { _tag: "Approve", at: pendingTtlMs - 1, grant: null })), "Approved")
    assert.strictEqual(tagOf(run(pending(0), { _tag: "Approve", at: pendingTtlMs, grant: null })), "DeadlinePassed")
    assert.strictEqual(tagOf(run(pending(0), { _tag: "Deny", at: pendingTtlMs })), "DeadlinePassed")
  })

  it("rejects a retry after the 15-minute window (D27)", () => {
    const approved = { _tag: "Approve", at: 100, grant: null } as const
    assert.strictEqual(tagOf(run(pending(0), approved, { _tag: "Consume", at: 100 + approvedTtlMs - 1 })), "Consumed")
    assert.strictEqual(tagOf(run(pending(0), approved, { _tag: "Consume", at: 100 + approvedTtlMs })), "DeadlinePassed")
  })

  it("decodes states and rejects unknown tags", () => {
    const decode = Schema.decodeUnknownSync(ApprovalState)
    assert.strictEqual(decode({ _tag: "Approved", createdAt: 0, approvedAt: 1, grant }).
      _tag, "Approved")
    assert.throws(() => decode({ _tag: "Revoked", createdAt: 0 }))
  })
})

describe("requestFingerprint (D122)", () => {
  // SHA-256 of `{"sha":"abc"}`.
  const bodySha256 = "eae5c1906ba8e1dc980771c67c405380909b9a2aa48023bdb63058796038d0e0"
  const call: AuthorizeRequest = {
    request_id: "req_1",
    gate: "github",
    agent_id: "laptop",
    agent_addr: "192.0.2.10",
    credential_ids: ["github-acme", "github-alice"],
    credential_stamps: { "github-acme": "1".repeat(32), "github-alice": "2".repeat(32) },
    method: "PUT",
    url: "https://api.github.com/repos/o/r/pulls/12/merge",
    headers: { accept: "application/vnd.github+json", "x-github-api-version": "2022-11-28" },
    body_b64: "eyJzaGEiOiJhYmMifQ",
    body_truncated: false,
    body_sha256: bodySha256,
    signing: null,
  }
  const fields = { method: call.method, url: call.url, headers: call.headers, bodySha256 }
  const key = utf8("test retry key")

  it.effect("is HMAC-SHA-256 under the retry key of the machine name followed by the request_hash the allow carries", () =>
    Effect.gen(function* () {
      const hash = yield* requestHash({ ...fields, credentialId: "github-acme" })
      const expected = Hex.encode(yield* hmacSha256(key, utf8(`laptop${hash}`)))
      assert.strictEqual(yield* requestFingerprint({ agentId: "laptop", requestHash: hash }, key), expected)
      assert.strictEqual(yield* authorizeRequestFingerprint(call, "github-acme", key), expected)
      assert.strictEqual(yield* authorizeRequestFingerprint({ ...call, request_id: "req_2" }, "github-acme", key), expected)
    }),
  )

  it.effect("spar-13 §4: is keyed, so a reader of the store cannot test guesses at the body against it", () =>
    Effect.gen(function* () {
      const hash = yield* requestHash({ ...fields, credentialId: "github-acme" })
      const fingerprint = yield* authorizeRequestFingerprint(call, "github-acme", key)
      assert.notStrictEqual(fingerprint, Hex.encode(yield* sha256(utf8(`laptop${hash}`))))
      assert.notStrictEqual(fingerprint, yield* authorizeRequestFingerprint(call, "github-acme", utf8("another retry key")))
    }),
  )

  it.effect("binds the credential the allow attaches", () =>
    Effect.gen(function* () {
      assert.notStrictEqual(
        yield* authorizeRequestFingerprint(call, "github-acme", key),
        yield* authorizeRequestFingerprint(call, "github-alice", key),
      )
    }),
  )

  it("withdraw transitions pending and approved approvals to withdrawn, and rejects terminal states or past deadlines", () => {
    const start = pending(1000)
    const fromPending = transition(start, { _tag: "Withdraw", at: 2000 })
    assert.deepStrictEqual(fromPending, Result.succeed({ _tag: "Withdrawn", createdAt: 1000, withdrawnAt: 2000 }))
    if (Result.isSuccess(fromPending)) {
      assert.isUndefined(approvalDeadline(fromPending.success))
      assert.isTrue(Result.isFailure(transition(fromPending.success, { _tag: "Withdraw", at: 3000 })))
      assert.isTrue(Result.isFailure(transition(fromPending.success, { _tag: "Approve", at: 3000, grant: null })))
    }
    const approved = transition(start, { _tag: "Approve", at: 2000, grant: null })
    assert.isTrue(Result.isSuccess(approved))
    if (Result.isSuccess(approved)) {
      const fromApproved = transition(approved.success, { _tag: "Withdraw", at: 3000 })
      assert.deepStrictEqual(
        fromApproved,
        Result.succeed({ _tag: "Withdrawn", createdAt: 1000, withdrawnAt: 3000, approvedAt: 2000 }),
      )
      const pastApproved = transition(approved.success, { _tag: "Withdraw", at: 2000 + approvedTtlMs })
      assert.isTrue(Result.isFailure(pastApproved) && pastApproved.failure._tag === "DeadlinePassed")
    }
    const pastPending = transition(start, { _tag: "Withdraw", at: 1000 + pendingTtlMs })
    assert.isTrue(Result.isFailure(pastPending) && pastPending.failure._tag === "DeadlinePassed")
  })

  it.effect("spar-03 §5: a retry that differs in any byte the proxy process sends gets another fingerprint", () =>
    Effect.gen(function* () {
      const fingerprint = yield* authorizeRequestFingerprint(call, "github-acme", key)
      for (const changed of [
        { ...call, agent_id: "other" },
        { ...call, method: "put" },
        { ...call, method: "POST" },
        { ...call, url: "https://api.github.com/repos/O/r/pulls/12/merge" },
        { ...call, url: `${call.url}?x=1` },
        { ...call, headers: { ...call.headers, "x-github-api-version": "2026-03-10" } },
        { ...call, headers: { ...call.headers, accept: "application/vnd.github.v3.diff" } },
        { ...call, headers: { ...call.headers, "content-encoding": "identity" } },
        { ...call, body_sha256: "0".repeat(64) },
      ]) {
        assert.notStrictEqual(yield* authorizeRequestFingerprint(changed, "github-acme", key), fingerprint, JSON.stringify(changed))
      }
    }),
  )
})
