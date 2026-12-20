// aws-gate.md §8 (5b step 9) through the authorize flow and the policy page,
// on the test AWS gate: an ask's lookups give its approval the documents, a
// failed lookup denies as unreviewable, the re-check denies a retry once AWS
// changed, and the policy page refuses a credential map entry in another
// account.
import type { AuthorizeRequest, AuthorizeResponse } from "@scro/core"
import type { AwsLookupAnswer, AwsLookupRequest } from "@scro/core/aws"
import { assert, beforeEach, describe, it } from "@effect/vitest"
import { Effect, Schema } from "effect"
import { awsCall, awsPolicy, awsStamp, callerIdentity, testAws, testAwsGate, withAwsGate } from "../../../test/aws-gate"
import { approve, approvalDetail, newAuthenticator, queue, setUp, signDraft, TestBrowser, TestWorld, worldLayer } from "../../../test/harness"
import { handlerFor } from "../authorize/flow"
import { createPolicyDraft } from "../policy/handlers"

const layer = () => worldLayer(new TestWorld(), undefined, withAwsGate)
const flow = handlerFor(testAwsGate)

const decide = (call: AuthorizeRequest) =>
  Effect.gen(function* () {
    const { outcome } = yield* flow.decide(call, new AbortController().signal)
    return yield* flow.answer(call, outcome)
  })

const signedIn = Effect.gen(function* () {
  const browser = new TestBrowser()
  const phone = newAuthenticator()
  assert.strictEqual((yield* setUp(browser, phone)).status, 200)
  return { browser, phone }
})

const draft = (browser: TestBrowser, policy: unknown, regions?: Record<string, string>) =>
  browser.post(createPolicyDraft, "/api/policy/drafts", { gate: "aws", base: null, policy, ...(regions === undefined ? {} : { regions }) })

const signPolicy = (browser: TestBrowser, phone: ReturnType<typeof newAuthenticator>) =>
  Effect.gen(function* () {
    const created = yield* draft(browser, awsPolicy, { "aws-main": "us-east-1" })
    assert.strictEqual(created.status, 200)
    assert.strictEqual((yield* signDraft(phone, created, true)).status, 200)
  })

const denyOf = (answer: AuthorizeResponse) => (answer.decision === "deny" ? { status: answer.status, pending: answer.pending_approval } : { status: 0, pending: false })

const bucketPolicy = (policy: object) => (_credential: string, request: AwsLookupRequest): AwsLookupAnswer | undefined =>
  request.operation === "s3:GetBucketPolicy" ? { status: 200, body: new TextEncoder().encode(JSON.stringify(policy)) } : undefined

const current = { Version: "2012-10-17", Statement: [{ Effect: "Allow", Principal: { AWS: "123456789012" }, Action: "s3:*", Resource: "*" }] }

describe("the AWS lookups in the authorize flow", () => {
  beforeEach(() => testAws.reset())

  it.effect("a failed lookup denies as unreviewable and opens no approval", () =>
    Effect.gen(function* () {
      const { browser, phone } = yield* signedIn
      yield* signPolicy(browser, phone)
      const answer = yield* decide(yield* awsCall("s3 PutBucketPolicy"))
      assert.deepStrictEqual(denyOf(answer), { status: 403, pending: false })
      assert.include(answer.decision === "deny" ? answer.body : "", "could not read on AWS what the action changes")
      assert.deepStrictEqual((yield* queue(browser)).agents.flatMap((a) => a.approvals), [])
      assert.deepStrictEqual(testAws.seen.filter((r) => r.operation.startsWith("s3:")).map((r) => r.url), ["https://s3.us-east-1.amazonaws.com/my-bucket?policy"])
    }).pipe(Effect.provide(layer())),
  )

  it.effect("the approval shows the current policy; the retry goes once AWS is unchanged, and is denied once it changed", () =>
    Effect.gen(function* () {
      const { browser, phone } = yield* signedIn
      yield* signPolicy(browser, phone)
      testAws.answer = bucketPolicy(current)
      const call = yield* awsCall("s3 PutBucketPolicy")
      assert.deepStrictEqual(denyOf(yield* decide(call)), { status: 403, pending: true })
      const [pending] = (yield* queue(browser)).agents.flatMap((a) => a.approvals)
      if (pending === undefined) return assert.fail("an approval")
      const detail = yield* approvalDetail(browser, pending.id)
      assert.include(JSON.stringify(detail.view), "Bucket policy of my-bucket, as S3 has it now")
      assert.strictEqual((yield* approve(browser, phone, pending.id)).status, 200)
      assert.strictEqual((yield* decide(call)).decision, "allow")

      // A second approval, then the bucket policy changes before the retry.
      assert.deepStrictEqual(denyOf(yield* decide(call)), { status: 403, pending: true })
      const [again] = (yield* queue(browser)).agents.flatMap((a) => a.approvals)
      if (again === undefined) return assert.fail("a second approval")
      assert.strictEqual((yield* approve(browser, phone, again.id)).status, 200)
      testAws.answer = bucketPolicy({ ...current, Statement: [{ ...current.Statement[0], Principal: "*" }] })
      const changed = yield* decide(call)
      assert.strictEqual(denyOf(changed).status, 409)
      assert.include(changed.decision === "deny" ? changed.body : "", "changed on AWS since the person approved it")
    }).pipe(Effect.provide(layer())),
  )
})

// spar-14 §3.3: a lookup answered with another key pair's stamp gave the approval that key pair's documents.
describe("a lookup answer's credential stamp", () => {
  beforeEach(() => testAws.reset())

  it.effect("a lookup answered with another stamp than the call's fails, so the ask is unreviewable", () =>
    Effect.gen(function* () {
      const { browser, phone } = yield* signedIn
      yield* signPolicy(browser, phone)
      testAws.answer = (credential, request) => {
        const answer = bucketPolicy(current)(credential, request)
        return answer === undefined ? undefined : { ...answer, stamp: "7c".repeat(16) }
      }
      const call = yield* awsCall("s3 PutBucketPolicy")
      assert.strictEqual(call.credential_stamps["aws-main"], awsStamp)
      const answer = yield* decide(call)
      assert.deepStrictEqual(denyOf(answer), { status: 403, pending: false })
      assert.include(answer.decision === "deny" ? answer.body : "", "another credential stamp")
      assert.deepStrictEqual((yield* queue(browser)).agents.flatMap((a) => a.approvals), [])
    }).pipe(Effect.provide(layer())),
  )

  it.effect("the re-check before an approval is consumed fails on an answer with another stamp", () =>
    Effect.gen(function* () {
      const { browser, phone } = yield* signedIn
      yield* signPolicy(browser, phone)
      testAws.answer = bucketPolicy(current)
      const call = yield* awsCall("s3 PutBucketPolicy")
      assert.deepStrictEqual(denyOf(yield* decide(call)), { status: 403, pending: true })
      const [pending] = (yield* queue(browser)).agents.flatMap((a) => a.approvals)
      if (pending === undefined) return assert.fail("an approval")
      assert.strictEqual((yield* approve(browser, phone, pending.id)).status, 200)
      testAws.answer = (credential, request) => {
        const answer = bucketPolicy(current)(credential, request)
        return answer === undefined ? undefined : { ...answer, stamp: "7c".repeat(16) }
      }
      const retried = yield* decide(call)
      assert.strictEqual(denyOf(retried).status, 409)
      assert.include(retried.decision === "deny" ? retried.body : "", "cannot re-check")
    }).pipe(Effect.provide(layer())),
  )
})

describe("the policy page's account check", () => {
  beforeEach(() => testAws.reset())

  const ApiError = Schema.Struct({ error: Schema.String })
  const message = (reply: { readonly body: unknown }) => Schema.decodeUnknownSync(ApiError)(reply.body).error

  it.effect("refuses a new entry in another account, or with no region, and stores one GetCallerIdentity confirms", () =>
    Effect.gen(function* () {
      const { browser } = yield* signedIn
      // The key pair sealed first is in another account; the person seals the right one, whose stamp differs, before the last draft.
      testAws.answer = (_credential, request) => (request.operation === "sts:GetCallerIdentity" ? callerIdentity("999999999999", "9f".repeat(16)) : undefined)
      const other = yield* draft(browser, awsPolicy, { "aws-main": "eu-west-1" })
      assert.strictEqual(other.status, 400)
      assert.strictEqual(message(other), "aws-main's key pair is in account 999999999999, not 123456789012.")
      assert.deepStrictEqual(testAws.seen.map((r) => r.url), ["https://sts.eu-west-1.amazonaws.com/"])
      const noRegion = yield* draft(browser, awsPolicy)
      assert.strictEqual(noRegion.status, 400)
      assert.match(message(noRegion), /^Name the region to check aws-main in/)
      testAws.reset()
      assert.strictEqual((yield* draft(browser, awsPolicy, { "aws-main": "eu-west-1" })).status, 200)
    }).pipe(Effect.provide(layer())),
  )
})
