// C85: the account check record's lifecycle and what an authorize call does with it.
import { assert, describe, it } from "@effect/vitest"
import { Result } from "effect"
import {
  accountCheckBackoffMillis,
  type AccountCheckEvent,
  accountCheckEvent,
  type AccountCheckState,
  accountCheckTransition,
  accountCheckVerdict,
  withoutCredentials,
} from "./account-check"
import { awsDefaultPolicy } from "./policy"

const a = "1".repeat(32)
const b = "2".repeat(32)
const account = "123456789012"
const other = "210987654321"
const read = (stamp: string, at: string): AccountCheckEvent => ({ _tag: "Read", stamp, account: at, region: "us-east-1", at: 1 })
const fail = (stamp: string): AccountCheckEvent => ({ _tag: "Fail", stamp, region: "us-east-1", at: 2 })
const after = (state: AccountCheckState | undefined, event: AccountCheckEvent) => Result.getOrUndefined(accountCheckTransition(state, event))

describe("accountCheckTransition", () => {
  it("records a read or a failure from no record, after a read and after a failure", () => {
    const first = after(undefined, read(a, account))
    assert.deepStrictEqual(first, { _tag: "Read", stamp: a, account, region: "us-east-1", at: 1 })
    assert.deepStrictEqual(after(first, read(b, other)), { _tag: "Read", stamp: b, account: other, region: "us-east-1", at: 1 })
    const failed = after(first, fail(b))
    assert.deepStrictEqual(failed, { _tag: "Failed", stamp: b, region: "us-east-1", at: 2 })
    assert.deepStrictEqual(after(failed, fail(b)), failed)
    assert.deepStrictEqual(after(failed, read(b, account))?._tag, "Read")
    assert.deepStrictEqual(after(undefined, fail(a))?._tag, "Failed")
    assert.deepStrictEqual(after(first, read(a, account)), first)
  })

  it("refuses another account for a stamp already read, and a failure of a stamp already read", () => {
    const first = after(undefined, read(a, account))
    for (const event of [read(a, other), fail(a)]) {
      const refused = accountCheckTransition(first, event)
      assert.isTrue(Result.isFailure(refused))
      assert.strictEqual(Result.isFailure(refused) ? refused.failure._tag : "", "IllegalTransition")
    }
  })
})

describe("accountCheckVerdict", () => {
  const later = 2 + accountCheckBackoffMillis
  it("maps only the stamp read in the mapped account, keeps another account's stamp unmapped, and checks anything else", () => {
    const first = after(undefined, read(a, account))
    assert.strictEqual(accountCheckVerdict(first, a, account, later), "Mapped")
    assert.strictEqual(accountCheckVerdict(first, a, other, later), "Unmapped")
    assert.strictEqual(accountCheckVerdict(first, b, account, later), "Check")
    assert.strictEqual(accountCheckVerdict(undefined, a, account, later), "Check")
    assert.strictEqual(accountCheckVerdict(after(first, fail(b)), b, account, later), "Check")
  })

  // spar-14 §3.2.
  it("leaves a stamp whose check failed unmapped without a check until the backoff ends, and checks another stamp at once", () => {
    const failed = after(after(undefined, read(a, account)), fail(b))
    assert.strictEqual(accountCheckVerdict(failed, b, account, 2), "Unmapped")
    assert.strictEqual(accountCheckVerdict(failed, b, account, later - 1), "Unmapped")
    assert.strictEqual(accountCheckVerdict(failed, b, account, later), "Check")
    assert.strictEqual(accountCheckVerdict(failed, a, account, 2), "Check")
  })
})

describe("accountCheckEvent", () => {
  it("is a read only when the answer was signed with the call's own stamp", () => {
    assert.strictEqual(accountCheckEvent(a, "us-east-1", 3, Result.succeed({ account, stamp: a }))._tag, "Read")
    assert.strictEqual(accountCheckEvent(a, "us-east-1", 3, Result.succeed({ account, stamp: b }))._tag, "Fail")
    assert.strictEqual(accountCheckEvent(a, "us-east-1", 3, Result.fail("timeout"))._tag, "Fail")
  })
})

describe("withoutCredentials", () => {
  it("drops only the unmapped candidates' entries", () => {
    const policy = { ...awsDefaultPolicy, credentials: [{ credential: "aws-main", account }, { credential: "aws-other", account: other }] }
    assert.deepStrictEqual(withoutCredentials(policy, new Set(["aws-main"])).credentials, [{ credential: "aws-other", account: other }])
    assert.strictEqual(withoutCredentials(policy, new Set()), policy)
  })
})
