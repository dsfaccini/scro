// C85: the credential stamp in the authorize flow. The policy page records
// the stamp of the key pair its account check read; an authorize call whose
// candidate carries another stamp checks the account again inline, and the
// candidate stays unmapped unless that check reads the mapped account with
// the call's own stamp. Unmapped, an account-scoped allow does not match it,
// and its ask is denied without an approval (spar-14 §2.1).
import { mkdtempSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import type { AuthorizeRequest, AuthorizeResponse } from "@scro/core"
import { accountCheckBackoffMillis, type AccountCheckEvent, type AwsPolicy, AwsResolver } from "@scro/core/aws"
import { assert, beforeEach, describe, it } from "@effect/vitest"
import { Deferred, Effect, Exit, Fiber, Layer, Option } from "effect"
import { TestClock } from "effect/testing"
import { SqlClient } from "effect/sql"
import { awsAccount, awsCall, awsPolicy, awsStamp, callerIdentity, testAws, testAwsGate, withAwsGate } from "../../../test/aws-gate"
import { approvalDetail, approve, newAuthenticator, queue, setUp, signDraft, TestBrowser, TestWorld, worldLayer } from "../../../test/harness"
import { handlerFor } from "../authorize/flow"
import { sqliteLayer } from "../db/sqlite"
import { createPolicyDraft } from "../policy/handlers"
import { accountCheckTimeout, awsPolicyForCall, makeAccountCheckStore } from "./account-checks"

const layer = () => worldLayer(new TestWorld(), undefined, withAwsGate)
const flow = handlerFor(testAwsGate)

/** The stamp of `aws-main` once its key pair is sealed again. */
const resealed = "6b".repeat(16)
const otherAccount = "999999999999"

/** The mapped account's secret `prod/db` is allowed; any other read of a secret asks. */
const policy: AwsPolicy = { ...awsPolicy, rules: [{ action: "secret.read", account: awsAccount, when: { secret: "prod/db" }, mode: "allow" }] }

const decide = (call: AuthorizeRequest) =>
  Effect.gen(function* () {
    const { outcome } = yield* flow.decide(call, new AbortController().signal)
    return yield* flow.answer(call, outcome)
  })

/** The decision, and for a deny whether it names a pending approval: `ask` is the ask refusal. */
const verdict = (answer: AuthorizeResponse) => (answer.decision === "allow" ? "allow" : answer.pending_approval ? "ask" : "deny")

/** Reads the mapped account's secret `prod/db` with `aws-main` sealed as `stamp`. */
const readSecret = (stamp: string) =>
  Effect.map(awsCall("secretsmanager GetSecretValue"), (call): AuthorizeRequest => ({ ...call, credential_stamps: { "aws-main": stamp } }))

/** Signs `signing` on the policy page over the version in force, `base`, with account checks in us-east-1. */
const signOn = (browser: TestBrowser, phone: ReturnType<typeof newAuthenticator>, signing: AwsPolicy, base: number | null) =>
  Effect.gen(function* () {
    const regions = Object.fromEntries((signing.credentials ?? []).map(({ credential }) => [credential, "us-east-1"]))
    const draft = yield* browser.post(createPolicyDraft, "/api/policy/drafts", { gate: "aws", base, policy: signing, regions })
    assert.strictEqual(draft.status, 200)
    assert.strictEqual((yield* signDraft(phone, draft, true)).status, 200)
    testAws.seen.length = 0
  })

/** Signs `policy` on the policy page, whose account check reads `aws-main` in `awsAccount` sealed as `awsStamp`, in us-east-1. */
const signed = Effect.gen(function* () {
  const browser = new TestBrowser()
  const phone = newAuthenticator()
  assert.strictEqual((yield* setUp(browser, phone)).status, 200)
  yield* signOn(browser, phone, policy, null)
  return { browser, phone }
})

const callerChecks = () => testAws.seen.filter((r) => r.operation === "sts:GetCallerIdentity").map((r) => r.url)

/** STS names `account` for `aws-main`, signed with the key pair sealed as `stamp`; every other lookup fails. */
const stsAnswers = (account: string, stamp: string) => (_credential: string, request: { readonly operation: string }) =>
  request.operation === "sts:GetCallerIdentity" ? callerIdentity(account, stamp) : undefined

describe("the credential stamp in the authorize flow", () => {
  beforeEach(() => testAws.reset())

  it.effect("the stamp the policy page's check read maps the candidate: its account-scoped allow matches, with no fetch", () =>
    Effect.gen(function* () {
      yield* signed
      assert.strictEqual(verdict(yield* decide(yield* readSecret(awsStamp))), "allow")
      assert.deepStrictEqual(callerChecks(), [])
    }).pipe(Effect.provide(layer())),
  )

  it.effect("a stamp that differs from the recorded one is unmapped when its check fails, and so is a candidate with no record", () =>
    Effect.gen(function* () {
      yield* signed
      testAws.answer = () => undefined
      assert.strictEqual(verdict(yield* decide(yield* readSecret(resealed))), "deny")
      assert.deepStrictEqual(callerChecks(), ["https://sts.us-east-1.amazonaws.com/"])

      const sql = yield* SqlClient.SqlClient
      yield* sql`DELETE FROM account_checks`
      testAws.seen.length = 0
      assert.strictEqual(verdict(yield* decide(yield* readSecret(awsStamp))), "deny")
      // With no record the check asks STS in the call's region.
      assert.deepStrictEqual(callerChecks(), ["https://sts.us-east-1.amazonaws.com/"])
    }).pipe(Effect.provide(layer())),
  )

  it.effect("a re-check that reads the mapped account with the call's stamp re-confirms it, once", () =>
    Effect.gen(function* () {
      yield* signed
      testAws.answer = stsAnswers(awsAccount, resealed)
      assert.strictEqual(verdict(yield* decide(yield* readSecret(resealed))), "allow")
      assert.strictEqual(verdict(yield* decide(yield* readSecret(resealed))), "allow")
      assert.deepStrictEqual(callerChecks(), ["https://sts.us-east-1.amazonaws.com/"])
      // The old key pair's stamp is no longer the one read.
      testAws.answer = () => undefined
      assert.strictEqual(verdict(yield* decide(yield* readSecret(awsStamp))), "deny")
    }).pipe(Effect.provide(layer())),
  )

  it.effect("a re-check that reads another account denies even a wildcard allow or default read", () =>
    Effect.gen(function* () {
      const { browser, phone } = yield* signed
      const second = "aws-second"
      const secondStamp = "7c".repeat(16)
      testAws.answer = (credential, request) =>
        request.operation === "sts:GetCallerIdentity" && credential === second ? callerIdentity(otherAccount, secondStamp) : undefined
      yield* signOn(browser, phone, {
        ...policy,
        credentials: [...(awsPolicy.credentials ?? []), { credential: second, account: otherAccount }],
        rules: [{ action: "secret.read", account: "*", when: { secret: "prod/db" }, mode: "allow" }],
      }, 1)

      const call = yield* readSecret(resealed)
      testAws.answer = () => undefined
      assert.strictEqual(verdict(yield* decide(call)), "allow")
      yield* TestClock.adjust(accountCheckBackoffMillis)
      testAws.answer = stsAnswers(otherAccount, resealed)
      const answer = yield* decide(call)
      assert.strictEqual(verdict(answer), "deny")
      assert.include(answer.decision === "deny" ? answer.body : "", `the key pair of aws-main is in account ${otherAccount}. The policy maps it to account ${awsAccount}.`)
      const identity = yield* awsCall("sts GetCallerIdentity")
      assert.strictEqual(verdict(yield* decide({ ...identity, credential_stamps: call.credential_stamps })), "deny")
      const allowed = yield* decide({ ...call, credential_ids: [second], credential_stamps: { [second]: secondStamp } })
      assert.strictEqual(allowed.decision === "allow" ? allowed.credential_id : "", second)
      assert.deepStrictEqual(callerChecks(), ["https://sts.us-east-1.amazonaws.com/", "https://sts.us-east-1.amazonaws.com/"])
    }).pipe(Effect.provide(layer())),
  )

  it.effect("a failed re-check stays unmapped, and the next call checks again", () =>
    Effect.gen(function* () {
      yield* signed
      testAws.answer = () => undefined
      assert.strictEqual(verdict(yield* decide(yield* readSecret(resealed))), "deny")
      testAws.answer = stsAnswers(awsAccount, resealed)
      yield* TestClock.adjust(accountCheckBackoffMillis)
      assert.strictEqual(verdict(yield* decide(yield* readSecret(resealed))), "allow")
      assert.deepStrictEqual(callerChecks(), ["https://sts.us-east-1.amazonaws.com/", "https://sts.us-east-1.amazonaws.com/"])
    }).pipe(Effect.provide(layer())),
  )

  it.effect("a fetch answer signed with another stamp than the call's stays unmapped", () =>
    Effect.gen(function* () {
      yield* signed
      testAws.answer = stsAnswers(awsAccount, "7c".repeat(16))
      assert.strictEqual(verdict(yield* decide(yield* readSecret(resealed))), "deny")
      testAws.answer = stsAnswers(awsAccount, awsStamp)
      yield* TestClock.adjust(accountCheckBackoffMillis)
      assert.strictEqual(verdict(yield* decide(yield* readSecret(resealed))), "deny")
      assert.strictEqual(callerChecks().length, 2)
    }).pipe(Effect.provide(layer())),
  )
})

describe("the account check records", () => {
  const failing = AwsResolver.of({ fetch: () => Effect.die("no fetch expected") })
  const record: AccountCheckEvent = { _tag: "Read", stamp: awsStamp, account: awsAccount, region: "us-east-1", at: 1 }

  it.effect("a restart keeps the recorded stamps: the candidate stays mapped without a fetch", () =>
    Effect.gen(function* () {
      const file = join(mkdtempSync(join(tmpdir(), "scro-")), "scro.db")
      yield* Effect.gen(function* () {
        assert.isTrue(Option.isSome(yield* (yield* makeAccountCheckStore).apply("aws-main", record)))
      }).pipe(Effect.provide(Layer.fresh(sqliteLayer(file))))
      const seen = yield* Effect.gen(function* () {
        return yield* awsPolicyForCall(yield* readSecret(awsStamp), policy)
      }).pipe(Effect.provideService(AwsResolver, failing), Effect.provide(Layer.fresh(sqliteLayer(file))))
      assert.deepStrictEqual(seen.credentials, policy.credentials)
    }),
  )

  it.effect("a check that does not answer within its bound leaves the candidate unmapped", () =>
    Effect.gen(function* () {
      yield* (yield* makeAccountCheckStore).apply("aws-main", record)
      const fiber = yield* Effect.forkChild(
        awsPolicyForCall(yield* readSecret(resealed), policy).pipe(Effect.provideService(AwsResolver, AwsResolver.of({ fetch: () => Effect.never }))),
      )
      yield* TestClock.adjust(accountCheckTimeout)
      assert.deepStrictEqual((yield* Fiber.join(fiber)).credentials, [])
    }).pipe(Effect.provide(sqliteLayer(":memory:"))),
  )
})

/** GetSecretValue of prod/db in `region`, with `aws-main` sealed as `stamp`. */
const readSecretIn = (region: string, stamp: string = awsStamp) =>
  Effect.map(
    awsCall("secretsmanager GetSecretValue", (c) => ({
      ...c,
      url: c.url.replace("us-east-1", region),
      signing: c.signing === null ? null : { ...c.signing, region },
    })),
    (call): AuthorizeRequest => ({ ...call, credential_stamps: { "aws-main": stamp } }),
  )

// spar-14 §3.1: a check that failed in the first call's region pinned every later check there.
describe("the account check's region", () => {
  beforeEach(() => testAws.reset())

  it.effect("runs in the region of the call that triggers it, whatever region the record names", () =>
    Effect.gen(function* () {
      yield* signed
      // A mapping signed before C85 has no record (0024 starts the table empty).
      const sql = yield* SqlClient.SqlClient
      yield* sql`DELETE FROM account_checks`
      // STS answers only in us-east-1, as for a credential whose hosts name only sts.us-east-1.
      testAws.answer = (_c, request) =>
        request.operation === "sts:GetCallerIdentity" && request.url === "https://sts.us-east-1.amazonaws.com/" ? callerIdentity(awsAccount) : undefined
      assert.strictEqual(verdict(yield* decide(yield* readSecretIn("eu-west-1"))), "deny")
      yield* TestClock.adjust(accountCheckBackoffMillis)
      assert.strictEqual(verdict(yield* decide(yield* readSecretIn("us-east-1"))), "allow")
      assert.strictEqual(verdict(yield* decide(yield* readSecretIn("eu-west-1"))), "allow")
      assert.deepStrictEqual(callerChecks(), ["https://sts.eu-west-1.amazonaws.com/", "https://sts.us-east-1.amazonaws.com/"])
    }).pipe(Effect.provide(layer())),
  )

  it.effect("checks a key pair sealed again in the call's region, not the region the policy page read in", () =>
    Effect.gen(function* () {
      yield* signed
      testAws.answer = stsAnswers(awsAccount, resealed)
      assert.strictEqual(verdict(yield* decide(yield* readSecretIn("eu-west-1", resealed))), "allow")
      assert.deepStrictEqual(callerChecks(), ["https://sts.eu-west-1.amazonaws.com/"])
    }).pipe(Effect.provide(layer())),
  )
})

// spar-14 §3.2: every call re-ran a failing check, each with its own fetch.
describe("single flight and backoff", () => {
  beforeEach(() => testAws.reset())

  it.effect("concurrent calls for the same stamp share one check, and calls in the backoff after it failed fetch nothing", () =>
    Effect.gen(function* () {
      yield* signed
      testAws.answer = () => undefined
      const call = yield* readSecret(resealed)
      const answers = yield* Effect.all(Array.from({ length: 5 }, () => decide(call)), { concurrency: 5 })
      assert.deepStrictEqual(answers.map(verdict), ["deny", "deny", "deny", "deny", "deny"])
      assert.strictEqual(callerChecks().length, 1)
      yield* TestClock.adjust(accountCheckBackoffMillis - 1)
      assert.strictEqual(verdict(yield* decide(call)), "deny")
      assert.strictEqual(callerChecks().length, 1)
      yield* TestClock.adjust(1)
      testAws.answer = stsAnswers(awsAccount, resealed)
      assert.strictEqual(verdict(yield* decide(call)), "allow")
      assert.strictEqual(callerChecks().length, 2)
    }).pipe(Effect.provide(layer())),
  )

  it.effect("calls that wait on one check in flight each take its outcome; a check for another stamp runs on its own", () =>
    Effect.gen(function* () {
      yield* (yield* makeAccountCheckStore).apply("aws-main", { _tag: "Read", stamp: awsStamp, account: awsAccount, region: "us-east-1", at: 0 })
      const release = yield* Deferred.make<void>()
      let fetches = 0
      const slow = AwsResolver.of({
        fetch: () =>
          Effect.gen(function* () {
            fetches++
            yield* Deferred.await(release)
            return callerIdentity(awsAccount, resealed)
          }),
      })
      const sealed = yield* readSecret(resealed)
      const fibers = yield* Effect.forEach(Array.from({ length: 5 }), () =>
        Effect.forkChild(awsPolicyForCall(sealed, policy).pipe(Effect.provideService(AwsResolver, slow))),
      )
      const other = yield* Effect.forkChild(awsPolicyForCall(yield* readSecret("7c".repeat(16)), policy).pipe(Effect.provideService(AwsResolver, slow)))
      yield* Effect.yieldNow
      assert.strictEqual(fetches, 2)
      yield* Deferred.succeed(release, undefined)
      for (const fiber of fibers) assert.deepStrictEqual((yield* Fiber.join(fiber)).credentials, policy.credentials)
      // Its answer names `resealed`, not its own stamp.
      assert.deepStrictEqual((yield* Fiber.join(other)).credentials, [])
      assert.strictEqual(fetches, 2)
    }).pipe(Effect.provide(sqliteLayer(":memory:"))),
  )

  // spar-15 §2.3: a check in flight that never completes left every later call for its stamp waiting with no bound.
  it.effect("an interrupted first caller leaves its waiter unmapped and clears the check in flight, so the next call checks again", () =>
    Effect.gen(function* () {
      yield* (yield* makeAccountCheckStore).apply("aws-main", { _tag: "Read", stamp: awsStamp, account: awsAccount, region: "us-east-1", at: 0 })
      const release = yield* Deferred.make<void>()
      let fetches = 0
      const slow = AwsResolver.of({
        fetch: () =>
          Effect.gen(function* () {
            fetches++
            yield* Deferred.await(release)
            return callerIdentity(awsAccount, resealed)
          }),
      })
      const sealed = yield* readSecret(resealed)
      const runner = yield* Effect.forkChild(awsPolicyForCall(sealed, policy).pipe(Effect.provideService(AwsResolver, slow)))
      yield* Effect.yieldNow
      const waiter = yield* Effect.forkChild(awsPolicyForCall(sealed, policy).pipe(Effect.provideService(AwsResolver, slow)))
      yield* Effect.yieldNow
      assert.strictEqual(fetches, 1)
      yield* Fiber.interrupt(runner)
      assert.deepStrictEqual((yield* Fiber.join(waiter)).credentials, [])
      yield* Deferred.succeed(release, undefined)
      assert.deepStrictEqual((yield* awsPolicyForCall(sealed, policy).pipe(Effect.provideService(AwsResolver, slow))).credentials, policy.credentials)
      assert.strictEqual(fetches, 2)
    }).pipe(Effect.provide(sqliteLayer(":memory:"))),
  )

  it.effect("a waiter on a check that never completes is unmapped at the check's deadline, and the next call checks again", () =>
    Effect.gen(function* () {
      yield* (yield* makeAccountCheckStore).apply("aws-main", { _tag: "Read", stamp: awsStamp, account: awsAccount, region: "us-east-1", at: 0 })
      const release = yield* Deferred.make<void>()
      // A fetch that ignores interruption, so the check's own bound cannot end it.
      const stuck = AwsResolver.of({ fetch: () => Effect.uninterruptible(Effect.as(Deferred.await(release), callerIdentity(awsAccount, resealed))) })
      const answers = AwsResolver.of({ fetch: () => Effect.succeed(callerIdentity(awsAccount, resealed)) })
      const sealed = yield* readSecret(resealed)
      const runner = yield* Effect.forkChild(awsPolicyForCall(sealed, policy).pipe(Effect.provideService(AwsResolver, stuck)))
      yield* Effect.yieldNow
      const waiter = yield* Effect.forkChild(awsPolicyForCall(sealed, policy).pipe(Effect.provideService(AwsResolver, stuck)))
      yield* Effect.yieldNow
      yield* TestClock.adjust(accountCheckTimeout)
      const waited = waiter.pollUnsafe()
      assert.isTrue(waited !== undefined && Exit.isSuccess(waited) && waited.value.credentials?.length === 0)
      assert.isUndefined(runner.pollUnsafe())
      assert.deepStrictEqual((yield* awsPolicyForCall(sealed, policy).pipe(Effect.provideService(AwsResolver, answers))).credentials, policy.credentials)
      yield* Deferred.succeed(release, undefined)
      yield* Fiber.join(runner)
    }).pipe(Effect.provide(sqliteLayer(":memory:"))),
  )
})

// spar-14 §2.1: an approval given while the credential mapped to one account let a retry through after its key pair moved to another.
describe("an approval and the credential's account", () => {
  beforeEach(() => testAws.reset())

  const asked = (browser: TestBrowser) =>
    Effect.gen(function* () {
      const [pending] = (yield* queue(browser)).agents.flatMap((a) => a.approvals)
      return pending === undefined ? yield* Effect.die("an approval") : pending.id
    })

  it.effect("a retry whose key pair moved to another account consumes nothing, and an unmapped call opens no approval", () =>
    Effect.gen(function* () {
      const { browser, phone } = yield* signed
      const call = yield* awsCall("bedrock CreateProvisionedModelThroughput")
      assert.strictEqual(verdict(yield* decide(call)), "ask")
      const id = yield* asked(browser)
      assert.include(String((yield* approvalDetail(browser, id)).intent), `"credential":{"account":"${awsAccount}"`)
      assert.strictEqual((yield* approve(browser, phone, id)).status, 200)

      // The person replaces the key pair with one in another account; STS says so.
      testAws.answer = stsAnswers(otherAccount, resealed)
      const answer = yield* decide({ ...call, credential_stamps: { "aws-main": resealed } })
      assert.strictEqual(callerChecks().length, 1)
      assert.strictEqual(verdict(answer), "deny")
      assert.include(answer.decision === "deny" ? answer.body : "", `in account ${otherAccount}. The policy maps it to account ${awsAccount}.`)
      assert.deepStrictEqual((yield* queue(browser)).agents.flatMap((a) => a.approvals), [])
      // The approval still lets the retry through with the key pair it was given for, once STS reads it again in the mapped account.
      testAws.answer = stsAnswers(awsAccount, awsStamp)
      assert.strictEqual(verdict(yield* decide(call)), "allow")
    }).pipe(Effect.provide(layer())),
  )

  // spar-15 §2.2: the deny said scro could not confirm the account when the check had read another one.
  it.effect("an account refusal explains a verified mismatch, a check that failed, or a missing map entry", () =>
    Effect.gen(function* () {
      const { browser, phone } = yield* signed
      const said = (answer: AuthorizeResponse) => (answer.decision === "deny" ? answer.body : "")
      testAws.answer = stsAnswers(otherAccount, resealed)
      const moved = said(yield* decide(yield* readSecret(resealed)))
      assert.include(moved, `the key pair of aws-main is in account ${otherAccount}. The policy maps it to account ${awsAccount}.`)
      assert.include(moved, `Map aws-main to account ${otherAccount} on the policy page`)
      assert.notInclude(moved, "not confirmed")
      testAws.answer = () => undefined
      const failed = said(yield* decide(yield* readSecret("7c".repeat(16))))
      assert.include(failed, `scro has not confirmed that aws-main is in account ${awsAccount}`)
      assert.include(failed, "Its account check failed or has not run")
      // spar-16 §1: the record of the moved key pair does not speak for a later one.
      assert.notInclude(failed, otherAccount)
      yield* signOn(browser, phone, { ...policy, credentials: [] }, 1)
      const none = said(yield* decide(yield* readSecret(awsStamp)))
      assert.include(none, "the policy maps aws-main to no account, so no approval can let it through")
      assert.deepStrictEqual((yield* queue(browser)).agents.flatMap((a) => a.approvals), [])
    }).pipe(Effect.provide(layer())),
  )

  it.effect("a call mapped to another account consumes nothing and joins nothing: it asks again, and the stale approval can no longer be approved", () =>
    Effect.gen(function* () {
      const { browser, phone } = yield* signed
      const call = yield* awsCall("bedrock CreateProvisionedModelThroughput")
      assert.strictEqual(verdict(yield* decide(call)), "ask")
      const approved = yield* asked(browser)
      assert.strictEqual((yield* approve(browser, phone, approved)).status, 200)
      assert.strictEqual(verdict(yield* decide(call)), "allow")
      assert.strictEqual(verdict(yield* decide(call)), "ask")
      const pending = yield* asked(browser)

      // The key pair moves to another account, and the person maps it there.
      testAws.answer = stsAnswers(otherAccount, resealed)
      yield* signOn(browser, phone, { ...policy, credentials: [{ credential: "aws-main", account: otherAccount }] }, 1)
      const moved = { ...call, credential_stamps: { "aws-main": resealed } }
      assert.strictEqual(verdict(yield* decide(moved)), "ask")
      const fresh = yield* asked(browser)
      assert.notStrictEqual(fresh, pending)
      assert.include(String((yield* approvalDetail(browser, fresh)).intent), `"credential":{"account":"${otherAccount}"`)
      // The approval asked in the old account expired; the vault page refuses it.
      assert.strictEqual((yield* approve(browser, phone, pending)).status, 409)
    }).pipe(Effect.provide(layer())),
  )

  it.effect("the vault page refuses to approve an approval whose credential the policy in force maps to another account", () =>
    Effect.gen(function* () {
      const { browser, phone } = yield* signed
      const call = yield* awsCall("bedrock CreateProvisionedModelThroughput")
      assert.strictEqual(verdict(yield* decide(call)), "ask")
      const id = yield* asked(browser)
      testAws.answer = stsAnswers(otherAccount, resealed)
      yield* signOn(browser, phone, { ...policy, credentials: [{ credential: "aws-main", account: otherAccount }] }, 1)
      assert.strictEqual((yield* approve(browser, phone, id)).status, 409)
      assert.deepStrictEqual((yield* queue(browser)).agents.flatMap((a) => a.approvals), [])
    }).pipe(Effect.provide(layer())),
  )
})
