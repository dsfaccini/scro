// The AWS gate's own answers (5b step 10): the deny messages of its module,
// and a call whose approval the vault page could not show, denied at once.
import type { AuthorizeRequest, AuthorizeResponse } from "@scro/core"
import type { AwsLookupAnswer, AwsLookupRequest } from "@scro/core/aws"
import { assert, beforeEach, describe, it } from "@effect/vitest"
import { createHash } from "node:crypto"
import { Effect, Schema } from "effect"
import { SqlClient } from "effect/sql"
import { withBody } from "../../../../../packages/core/src/aws/read/test-call"
import { awsAccount, awsCall, awsPolicy, testAws, testAwsGate, withAwsGate } from "../../../test/aws-gate"
import { approve, newAuthenticator, queue, setUp, signDraft, TestBrowser, TestWorld, worldLayer } from "../../../test/harness"
import { handlerFor } from "../authorize/flow"
import { createPolicyDraft } from "../policy/handlers"

const layer = () => worldLayer(new TestWorld(), undefined, withAwsGate)
const flow = handlerFor(testAwsGate)

const decide = (call: AuthorizeRequest) =>
  Effect.gen(function* () {
    const { outcome } = yield* flow.decide(call, new AbortController().signal)
    return yield* flow.answer(call, outcome)
  })

const denied = (answer: AuthorizeResponse) => (answer.decision === "deny" ? { pending: answer.pending_approval, body: answer.body } : assert.fail("a deny"))

const iam = (operation: string, result: string): AwsLookupAnswer => ({
  status: 200,
  body: new TextEncoder().encode(
    `<${operation}Response xmlns="https://iam.amazonaws.com/doc/2010-05-08/"><${operation}Result>${result}</${operation}Result><ResponseMetadata><RequestId>r</RequestId></ResponseMetadata></${operation}Response>`,
  ),
})

/** IAM answering a managed policy whose default version holds `doc`. */
const managedPolicy = (doc: object) => (_credential: string, request: AwsLookupRequest) => {
  if (request.operation === "iam:GetPolicy") return iam("GetPolicy", "<Policy><PolicyName>p</PolicyName><DefaultVersionId>v2</DefaultVersionId></Policy>")
  if (request.operation === "iam:GetPolicyVersion") {
    return iam("GetPolicyVersion", `<PolicyVersion><Document>${encodeURIComponent(JSON.stringify(doc))}</Document><VersionId>v2</VersionId></PolicyVersion>`)
  }
  return undefined
}

const denyDoc = { Version: "2012-10-17", Statement: [{ Effect: "Allow", Action: "*", Resource: "*" }, { Effect: "Deny", Action: "iam:*", Resource: "*" }] }

describe("the AWS gate's answers", () => {
  beforeEach(() => testAws.reset())

  it.effect("a revoke whose removed policy holds a Deny is denied as the locked iam.policy_grant, saying why", () =>
    Effect.gen(function* () {
      testAws.answer = managedPolicy(denyDoc)
      const answer = denied(yield* decide(yield* awsCall("iam DetachRolePolicy")))
      assert.isFalse(answer.pending)
      assert.include(answer.body, "<Code>AccessDenied</Code>")
      assert.include(
        answer.body,
        "scro: denied iam.policy_grant (iam:DetachRolePolicy) on policy ReadOnlyAccess, role ci: the policy document it removes holds a Deny",
      )
      assert.include(answer.body, "and the action is locked and no policy can allow it\nHand the step to the person.</Message>")
    }).pipe(Effect.provide(layer())),
  )

  it.effect("a revoke whose removed policy cannot be read is denied as the locked iam.policy_grant, with the lookup's next step", () =>
    Effect.gen(function* () {
      const answer = denied(yield* decide(yield* awsCall("iam DetachRolePolicy")))
      assert.include(answer.body, "scro: denied iam.policy_grant (iam:DetachRolePolicy) on policy ReadOnlyAccess, role ci: scro could not read the policy document it removes")
      assert.include(answer.body, "send the same request again in a minute")
    }).pipe(Effect.provide(layer())),
  )

  it.effect("a locked action and an unclassified call name what was denied", () =>
    Effect.gen(function* () {
      assert.include(denied(yield* decide(yield* awsCall("sts AssumeRole"))).body, "scro: denied sts.credential_mint (sts:AssumeRole) on role ")
      const unknown = yield* awsCall("sts GetCallerIdentity", (c) => withBody(c, "Action=NoSuchOperation&Version=2011-06-15"))
      assert.match(denied(yield* decide(unknown)).body, /<Message>scro: denied POST sts\.us-east-1\.amazonaws\.com\/: [^<]+<\/Message>/)
    }).pipe(Effect.provide(layer())),
  )

  it.effect("a call whose approval the vault page could not show is denied at once and opens no approval", () =>
    Effect.gen(function* () {
      const browser = new TestBrowser()
      const phone = newAuthenticator()
      assert.strictEqual((yield* setUp(browser, phone)).status, 200)
      const draft = yield* browser.post(createPolicyDraft, "/api/policy/drafts", { gate: "aws", base: null, policy: awsPolicy, regions: { "aws-main": "us-east-1" } })
      assert.strictEqual((yield* signDraft(phone, draft, true)).status, 200)
      const keys = Array.from({ length: 1000 }, (_, i) => `<Object><Key>logs/2026/11/object-${String(i).padStart(4, "0")}.json</Key></Object>`).join("")
      const call = yield* awsCall("s3 DeleteObjects", (c) => ({
        ...withBody(c, `<Delete xmlns="http://s3.amazonaws.com/doc/2006-03-01/">${keys}<Quiet>true</Quiet></Delete>`),
        headers: { ...c.headers, "x-amz-expected-bucket-owner": awsAccount },
      }))
      const answer = denied(yield* decide(call))
      assert.isFalse(answer.pending)
      assert.include(answer.body, "<Code>AccessDenied</Code>")
      assert.include(answer.body, "the vault page cannot show its approval (the model is over 256 KiB)\nSend it as several smaller requests.")
      assert.deepStrictEqual((yield* queue(browser)).agents.flatMap((a) => a.approvals), [])

      // The same delete of two keys opens its approval.
      assert.isTrue(denied(yield* decide(yield* awsCall("s3 DeleteObjects", (c) => ({ ...c, headers: { ...c.headers, "x-amz-expected-bucket-owner": awsAccount } })))).pending)
    }).pipe(Effect.provide(layer())),
  )
})

/** Every row of every table, as one text. */
const storedText = Effect.gen(function* () {
  const sql = yield* SqlClient.SqlClient
  const tables = Schema.decodeUnknownSync(Schema.Array(Schema.Struct({ name: Schema.String })))(yield* sql`SELECT name FROM sqlite_master WHERE type = 'table'`)
  const rows = yield* Effect.forEach(tables, ({ name }) => sql`SELECT * FROM ${sql.literal(`"${name}"`)}`)
  return JSON.stringify(rows)
})

// spar-14 §4.1: a checksum or Content-MD5 is a plain hash of the body, as C86 keeps none.
describe("body digests in what the gate stores", () => {
  beforeEach(() => testAws.reset())

  it.effect("keeps no checksum, Content-MD5 or ETag of an S3 PutObject through an ask, an approve and a consume", () =>
    Effect.gen(function* () {
      const browser = new TestBrowser()
      const phone = newAuthenticator()
      assert.strictEqual((yield* setUp(browser, phone)).status, 200)
      const draft = yield* browser.post(createPolicyDraft, "/api/policy/drafts", { gate: "aws", base: null, policy: awsPolicy, regions: { "aws-main": "us-east-1" } })
      assert.strictEqual((yield* signDraft(phone, draft, true)).status, 200)

      const secret = "AWS_SECRET_ACCESS_KEY=hunter2\n"
      const sha256 = createHash("sha256").update(secret).digest("base64")
      const md5 = createHash("md5").update(secret).digest("base64")
      const etag = `"${createHash("md5").update(secret).digest("hex")}"`
      const call = yield* awsCall("s3 PutObject", (c) => ({
        ...withBody(c, secret),
        headers: {
          ...c.headers,
          "x-amz-expected-bucket-owner": awsAccount,
          "x-amz-checksum-sha256": sha256,
          "x-amz-sdk-checksum-algorithm": "SHA256",
          "content-md5": md5,
          "if-match": etag,
        },
      }))
      assert.isTrue(denied(yield* decide(call)).pending)
      const [pending] = (yield* queue(browser)).agents.flatMap((a) => a.approvals)
      if (pending === undefined) return assert.fail("an approval")
      assert.strictEqual((yield* approve(browser, phone, pending.id)).status, 200)
      assert.strictEqual((yield* decide(call)).decision, "allow")

      const stored = yield* storedText
      for (const digest of [sha256, md5, etag, createHash("md5").update(secret).digest("hex")]) assert.notInclude(stored, digest)
    }).pipe(Effect.provide(layer())),
  )
})

// spar-14 §5: an AWS grant stored before C83 holds no facts, so its scope no longer decodes.
describe("a stored grant that no longer decodes", () => {
  beforeEach(() => testAws.reset())

  it.effect("is ignored with a warning: the ask path and the grants listing go on without it", () =>
    Effect.gen(function* () {
      const browser = new TestBrowser()
      const phone = newAuthenticator()
      assert.strictEqual((yield* setUp(browser, phone)).status, 200)
      const draft = yield* browser.post(createPolicyDraft, "/api/policy/drafts", { gate: "aws", base: null, policy: awsPolicy, regions: { "aws-main": "us-east-1" } })
      assert.strictEqual((yield* signDraft(phone, draft, true)).status, 200)
      const read = yield* awsCall("secretsmanager GetSecretValue")
      assert.isTrue(denied(yield* decide(read)).pending)
      const [pending] = (yield* queue(browser)).agents.flatMap((a) => a.approvals)
      if (pending === undefined) return assert.fail("an approval")
      assert.strictEqual((yield* approve(browser, phone, pending.id, { minutes: 30, uses: 5 })).status, 200)
      assert.strictEqual((yield* decide(read)).decision, "allow")
      assert.strictEqual((yield* decide(read)).decision, "allow")

      const sql = yield* SqlClient.SqlClient
      yield* sql`UPDATE grants SET scope = json_remove(scope, '$.facts') WHERE gate = 'aws'`
      assert.isTrue(denied(yield* decide(read)).pending)
      const grants = yield* (yield* testAwsGate.grants).live(Number.MAX_SAFE_INTEGER - 1)
      assert.deepStrictEqual(grants, [])
    }).pipe(Effect.provide(layer())),
  )
})
