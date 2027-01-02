import { assert, describe, it } from "@effect/vitest"
import { gateIdPattern } from "@scro/core"
import { Effect, Option, Schema } from "effect"
import { awsDefaultPolicy, type AwsPolicy, classifyAwsWithLookups } from "@scro/core/aws"
import { awsCall } from "../../test/aws-gate"
import { brokerPost, callFor, TestWorld, worldLayer } from "../../test/harness"
import { Audit } from "./audit"
import { withAwsLookups } from "./aws/read-through"
import { gateFor, gates } from "./gates"

const Deny = Schema.Struct({ decision: Schema.Literal("deny"), status: Schema.Number, content_type: Schema.String, body: Schema.String })

describe("gates", () => {
  it("keys each gate by an id the proxy process can build env names from", () => {
    assert.deepStrictEqual([...gates.keys()], ["github", "aws", "gcp", "googleworkspace", "azure", "cloudflare", "railway", "fly", "hetzner", "slack", "ssbroker", "polar", "llm", "mcp", "pg", "ssh", "route"])
    for (const id of gates.keys()) assert.match(id, gateIdPattern)
  })

  it("routes a call to the gate it names, whatever its URL's host", () => {
    for (const url of ["https://api.github.com/x", "https://example.com/x"]) {
      for (const gate of ["github", "aws", "gcp", "googleworkspace", "azure", "cloudflare", "railway", "fly", "hetzner", "slack", "ssbroker", "polar", "llm", "mcp", "pg", "ssh", "route"]) assert.isTrue(Option.isSome(gateFor({ ...callFor({ method: "GET", url }), gate })), `${gate} ${url}`)
    }
    for (const gate of ["awsx", "githubx", "other"]) {
      assert.isTrue(Option.isNone(gateFor({ ...callFor({ method: "GET", url: "https://api.github.com/x" }), gate })), gate)
    }
  })

  it.effect("denies a call for a gate this process does not run, in plain text, and records the decision", () =>
    Effect.gen(function* () {
      const reply = yield* brokerPost(JSON.stringify({ ...callFor({ method: "GET", url: "https://api.github.com/user" }), gate: "other" }))
      assert.strictEqual(reply.status, 200)
      assert.deepStrictEqual(Schema.decodeUnknownSync(Deny)(reply.body), {
        decision: "deny",
        status: 403,
        content_type: "text/plain",
        body: "scro: this gate process runs no gate other",
      })
      const [entry] = yield* (yield* Audit).list({ kinds: ["decision"], limit: 1 })
      assert.strictEqual(entry?.agent_id, "laptop")
      assert.deepInclude(JSON.parse(entry?.data ?? "{}"), { decision: "deny", reason: "no-gate", status: 403, method: "GET", path: "/user" })
    }).pipe(Effect.provide(worldLayer(new TestWorld()))),
  )

  it.effect("leaves a github call on a host the github gate does not serve to its classifier, which denies it", () =>
    Effect.gen(function* () {
      for (const url of ["https://example.com/v1/models", "https://api.github.com:8443/user", "https://api.github.com.evil.example/user"]) {
        const reply = yield* brokerPost(JSON.stringify(callFor({ method: "GET", url })))
        const answer = Schema.decodeUnknownSync(Deny)(reply.body)
        assert.strictEqual(answer.decision, "deny", url)
        assert.strictEqual(answer.status, 403, url)
        assert.notInclude(answer.body, "runs no gate", url)
      }
    }).pipe(Effect.provide(worldLayer(new TestWorld()))),
  )

  it.effect("serves the AWS gate: an ask answers at once in the protocol's error shape, and with no account check confirming the credential opens no approval", () =>
    Effect.gen(function* () {
      const reply = yield* brokerPost(JSON.stringify(yield* awsCall("secretsmanager GetSecretValue")))
      const answer = Schema.decodeUnknownSync(Schema.Struct({ ...Deny.fields, pending_approval: Schema.Boolean }))(reply.body)
      assert.deepInclude(answer, { decision: "deny", status: 403, content_type: "application/x-amz-json-1.1", pending_approval: false })
      const body = Schema.decodeUnknownSync(Schema.fromJsonString(Schema.Struct({ __type: Schema.String, message: Schema.String })))(answer.body)
      assert.match(body.message, /^scro: denied secret\.read \(secretsmanager:GetSecretValue\) on secret prod\/db: the policy maps aws-main to no account/)
    }).pipe(Effect.provide(worldLayer(new TestWorld()))),
  )

  it.effect("serves the AWS gate: without a proxy process to look up through, a lookup fails", () =>
    Effect.gen(function* () {
      const call = yield* awsCall("s3 PutBucketPolicy")
      const policy: AwsPolicy = { ...awsDefaultPolicy, credentials: [{ credential: "aws-main", account: "123456789012" }] }
      const { actions } = yield* withAwsLookups(classifyAwsWithLookups(call, policy))
      const [action] = actions
      assert.strictEqual(action?.lookup?._tag, "Failed")
      assert.include(action?.lookup?._tag === "Failed" ? action.lookup.message : "", "scro reads nothing through the proxy process")
    }).pipe(Effect.provide(worldLayer(new TestWorld()))),
  )
})
