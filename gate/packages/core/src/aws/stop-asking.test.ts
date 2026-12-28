/**
 * "From now on" on the AWS gate and what settles or ends a yes
 * (`docs/design/gate-parity.md` G2, G3): an S3 object's bucket, then the
 * whole account, each offered only when it allows the request; none for a
 * read whose bucket names no expected owner, nor for an unmapped call, whose
 * account scro cannot tell; settling and a version's end of a yes judged on
 * the stored intent.
 */
import { assert, describe, it } from "@effect/vitest"
import { Effect, Result, Schema } from "effect"
import { Hex } from "effect/encoding"
import { AuthorizeRequest, authorizeRequestBody } from "../authorize-request"
import { sha256 } from "../digest"
import { classifyAwsCall } from "./classify"
import { type AwsGrant, awsGrantScopeFor } from "./grant"
import { buildAwsIntent, gatherAwsIntent } from "./intent"
import { type AwsPolicy, type AwsRule, awsCallActions, awsCredentialChoice, awsDefaultPolicy, callAccount, callCredentialKey, evaluateAws } from "./policy"
import { awsAskedAction } from "./present"
import { call as testCall, type CallOptions } from "./read/test-call"
import type { ReadableCall } from "./read"
import { awsLetsThrough, awsPolicyEnds, awsRuleChip, awsRuleReach, awsStopAskingDrafts } from "./stop-asking"

const account = "123456789012"
const policy: AwsPolicy = { ...awsDefaultPolicy, credentials: [{ credential: "aws-main", account }] }

const intentFor = (c: ReadableCall, p: AwsPolicy = policy) =>
  Effect.gen(function* () {
    const hash = yield* sha256(authorizeRequestBody(c))
    const call = Schema.decodeUnknownSync(AuthorizeRequest)({
      ...c,
      request_id: "req_1",
      gate: "aws",
      agent_id: "laptop",
      agent_addr: "192.0.2.10",
      credential_ids: ["aws-main"],
      credential_stamps: { "aws-main": "5a".repeat(16) },
      body_sha256: Hex.encode(hash),
    })
    const credentialAccount = callAccount(p, call.credential_ids)
    const classified = Result.getOrThrow(classifyAwsCall(call, credentialAccount === undefined ? {} : { credentialAccount }))
    const decision = evaluateAws(p, { agentId: call.agent_id, actions: awsCallActions(classified, credentialAccount, callCredentialKey(p, call)) })
    const gathered = yield* gatherAwsIntent(call, decision, p)
    const choice = awsCredentialChoice(p, call.credential_ids, call.credential_stamps)
    if (choice._tag === "Refused") return assert.fail(choice.message)
    return buildAwsIntent({ call, url: classified.url, decision, gathered, credential: choice.credential, bodyHmac: "0".repeat(64) })
  })

const getObject = (options: CallOptions = {}) => testCall("s3", "GET", "https://logs.s3.amazonaws.com/2026/11/30/a.json", options)
const owned = { headers: { "x-amz-expected-bucket-owner": account } }

describe("from now on on AWS", () => {
  it.effect("drafts an object's bucket, then the whole account, each allowing the read", () =>
    Effect.gen(function* () {
      const drafts = awsStopAskingDrafts(policy, yield* intentFor(getObject(owned)))
      assert.deepStrictEqual(
        drafts.map((d) => [d.reach, d.rule]),
        [
          ["resource", { action: "object.read", account, region: "us-east-1", resource: "arn:aws:s3:::logs/*", when: { bucket: "logs" }, mode: "allow" }],
          ["account", { action: "object.read", account, mode: "allow" }],
        ],
      )
      const [bucket] = drafts
      if (bucket === undefined) return assert.fail("no draft")
      assert.strictEqual(awsRuleReach(bucket.rule), `do object.read on any object in bucket logs of account ${account}`)
      assert.strictEqual(awsRuleChip(bucket.rule), "bucket logs")
    }),
  )

  it.effect("offers none for a read that names no expected owner, whose bucket's account scro cannot tell", () =>
    Effect.gen(function* () {
      assert.deepStrictEqual(awsStopAskingDrafts(policy, yield* intentFor(getObject())), [])
    }),
  )

  it.effect("is not offered where an ask rule the person wrote ties with it", () =>
    Effect.gen(function* () {
      // Narrower in the key, wider in the region and the resource: neither outranks the bucket draft, and the account draft is outranked.
      const tie: AwsPolicy = { ...policy, rules: [...policy.rules, { action: "object.read", account, when: { bucket: "logs", key: "2026/*" }, mode: "ask" }] }
      const reaches = awsStopAskingDrafts(tie, yield* intentFor(getObject(owned), tie)).map((d) => d.reach)
      assert.deepStrictEqual(reaches, [])
    }),
  )

  it.effect("drafts nothing for an unmapped call, whose account scro cannot tell", () =>
    Effect.gen(function* () {
      const unmapped: AwsPolicy = { ...awsDefaultPolicy }
      assert.deepStrictEqual(awsStopAskingDrafts(unmapped, yield* intentFor(getObject(owned), unmapped)), [])
    }),
  )

  it.effect("#6: drafts a narrow named resource for secret.read, parameter.read and bedrock.async_invoke before the whole account", () =>
    Effect.gen(function* () {
      const getSecret = (id: string) =>
        testCall("secretsmanager", "POST", "https://secretsmanager.us-east-1.amazonaws.com/", {
          headers: { "content-type": "application/x-amz-json-1.1", "x-amz-target": "secretsmanager.GetSecretValue" },
          body: JSON.stringify({ SecretId: id }),
        })
      const secretDrafts = awsStopAskingDrafts(policy, yield* intentFor(getSecret("prod/db")))
      assert.deepStrictEqual(
        secretDrafts.map((d) => [d.reach, d.rule]),
        [
          ["resource", { action: "secret.read", account, region: "us-east-1", when: { secret: "prod/db" }, mode: "allow" }],
          ["account", { action: "secret.read", account, mode: "allow" }],
        ],
      )
      const [secretNarrow] = secretDrafts
      if (secretNarrow === undefined) return assert.fail("expected secret draft")
      assert.strictEqual(awsRuleChip(secretNarrow.rule), "secret prod/db")
      assert.strictEqual(awsRuleReach(secretNarrow.rule), `do secret.read on secret prod/db in account ${account}`)
      // Narrow draft allows reading prod/db again, while another secret still asks.
      assert.isTrue(awsLetsThrough(secretNarrow.policy, yield* intentFor(getSecret("prod/db")), [], 1))
      assert.isFalse(awsLetsThrough(secretNarrow.policy, yield* intentFor(getSecret("prod/other")), [], 1))

      const getParam = (name: string) =>
        testCall("ssm", "POST", "https://ssm.us-east-1.amazonaws.com/", {
          headers: { "content-type": "application/x-amz-json-1.1", "x-amz-target": "AmazonSSM.GetParameter" },
          body: JSON.stringify({ Name: name, WithDecryption: true }),
        })
      const paramDrafts = awsStopAskingDrafts(policy, yield* intentFor(getParam("/app/key")))
      assert.deepStrictEqual(
        paramDrafts.map((d) => [d.reach, d.rule]),
        [
          ["resource", { action: "parameter.read", account, region: "us-east-1", when: { parameter: "/app/key" }, mode: "allow" }],
          ["account", { action: "parameter.read", account, mode: "allow" }],
        ],
      )
      const [paramNarrow] = paramDrafts
      if (paramNarrow === undefined) return assert.fail("expected parameter draft")
      assert.isFalse(awsLetsThrough(paramNarrow.policy, yield* intentFor(getParam("/app/other")), [], 1))

      const asyncInvoke = (bucket: string, model: string, key: string) =>
        testCall("bedrock-runtime", "POST", "https://bedrock-runtime.us-east-1.amazonaws.com/async-invoke", {
          headers: { "content-type": "application/json" },
          body: JSON.stringify({
            modelId: model,
            modelInput: { prompt: "hi" },
            outputDataConfig: { s3OutputDataConfig: { s3Uri: `s3://${bucket}/${key}`, bucketOwner: account } },
          }),
        })
      const bedrockDrafts = awsStopAskingDrafts(policy, yield* intentFor(asyncInvoke("out-bucket", "amazon.nova-reel-v1:0", "runs/1/")))
      assert.deepStrictEqual(
        bedrockDrafts.map((d) => [d.reach, d.rule]),
        [
          ["exact", { action: "bedrock.async_invoke", account, region: "us-east-1", when: { bucket: "out-bucket", model: "amazon.nova-reel-v1:0" }, mode: "allow" }],
          ["exactAnyRegion", { action: "bedrock.async_invoke", account, when: { bucket: "out-bucket", model: "amazon.nova-reel-v1:0" }, mode: "allow" }],
          ["baseModel", { action: "bedrock.async_invoke", account, region: "us-east-1", when: { bucket: "out-bucket", baseModel: "amazon.nova-reel-v1:0" }, mode: "allow" }],
          ["baseModelAnyRegion", { action: "bedrock.async_invoke", account, when: { bucket: "out-bucket", baseModel: "amazon.nova-reel-v1:0" }, mode: "allow" }],
          ["anyModel", { action: "bedrock.async_invoke", account, region: "us-east-1", when: { bucket: "out-bucket" }, mode: "allow" }],
          ["anyModelAnyRegion", { action: "bedrock.async_invoke", account, when: { bucket: "out-bucket" }, mode: "allow" }],
        ],
      )
      const [bedrockNarrow] = bedrockDrafts
      if (bedrockNarrow === undefined) return assert.fail("expected bedrock draft")
      assert.isTrue(awsLetsThrough(bedrockNarrow.policy, yield* intentFor(asyncInvoke("out-bucket", "amazon.nova-reel-v1:0", "runs/2/")), [], 1))
      assert.isFalse(awsLetsThrough(bedrockNarrow.policy, yield* intentFor(asyncInvoke("other-bucket", "amazon.nova-reel-v1:0", "runs/2/")), [], 1))
    }),
  )

  it.effect("suppresses account-wide object.read drafts for unscoped bedrock-runtime escalations", () =>
    Effect.gen(function* () {
      const invokeModel = (body: string, bodyTruncated = false): ReadableCall => ({
        ...testCall("bedrock-runtime", "POST", "https://bedrock-runtime.us-east-1.amazonaws.com/model/us.anthropic.claude-sonnet-4-20250514-v1%3A0/invoke", {
          region: "us-east-1",
          headers: { "content-type": "application/json" },
          body,
        }),
        body_truncated: bodyTruncated,
      })
      const truncatedIntent = yield* intentFor(invokeModel('{"prompt":"truncated"}', true))
      assert.deepStrictEqual(awsStopAskingDrafts(policy, truncatedIntent), [])

      const s3PromptIntent = yield* intentFor(invokeModel(JSON.stringify({ prompt: "read s3://secret-bucket/key.txt" })))
      assert.deepStrictEqual(awsStopAskingDrafts(policy, s3PromptIntent), [])
    }),
  )

  it.effect("drafts a path-prefix parameter rule for ssm:GetParametersByPath before the whole account", () =>
    Effect.gen(function* () {
      const byPath = (path: string) =>
        testCall("ssm", "POST", "https://ssm.us-east-1.amazonaws.com/", {
          headers: { "content-type": "application/x-amz-json-1.1", "x-amz-target": "AmazonSSM.GetParametersByPath" },
          body: JSON.stringify({ Path: path, WithDecryption: true }),
        })
      const drafts = awsStopAskingDrafts(policy, yield* intentFor(byPath("/app")))
      assert.deepStrictEqual(
        drafts.map((d) => [d.reach, d.rule]),
        [
          ["resource", { action: "parameter.read", account, region: "us-east-1", when: { parameter: "/app/*" }, mode: "allow" }],
          ["account", { action: "parameter.read", account, mode: "allow" }],
        ],
      )
      const [prefixDraft] = drafts
      if (prefixDraft === undefined) return assert.fail("expected path-prefix draft")
      assert.strictEqual(awsRuleChip(prefixDraft.rule), "parameter /app/*")
      assert.isTrue(awsLetsThrough(prefixDraft.policy, yield* intentFor(byPath("/app/")), [], 1))
      assert.isTrue(awsLetsThrough(prefixDraft.policy, yield* intentFor(byPath("/app/sub/")), [], 1))
      assert.isFalse(awsLetsThrough(prefixDraft.policy, yield* intentFor(byPath("/app-prod/")), [], 1))
      assert.isFalse(awsLetsThrough(prefixDraft.policy, yield* intentFor(byPath("/other/")), [], 1))

      // Root, empty-segment, wildcard, and traversal paths must not emit a resource draft.
      for (const unsafePath of ["/", "//", "/app*", "/app/../prod", "/./app", "app"]) {
        const unsafeDrafts = awsStopAskingDrafts(policy, yield* intentFor(byPath(unsafePath)))
        assert.isFalse(
          unsafeDrafts.some((d) => d.reach === "resource"),
          `expected no resource draft for Path ${JSON.stringify(unsafePath)}`,
        )
      }
    }),
  )

  it("labels account-wide bedrock.invoke rules as 'any model or guardrail' while keeping async_invoke as 'any model'", () => {
    const invokeRule: AwsRule = { action: "bedrock.invoke", account, mode: "allow" }
    assert.strictEqual(awsRuleReach(invokeRule), `do bedrock.invoke on any model or guardrail in any region of account ${account}`)
    assert.strictEqual(awsRuleChip(invokeRule), "any model or guardrail, any region")

    const asyncRule: AwsRule = { action: "bedrock.async_invoke", account, when: { bucket: "out-bucket" }, mode: "allow" }
    assert.strictEqual(awsRuleReach(asyncRule), `do bedrock.async_invoke on any model writing to bucket out-bucket in any region of account ${account}`)
    assert.strictEqual(awsRuleChip(asyncRule), "any model, any region · bucket out-bucket")
  })
})

describe("settling and a version's end of a yes on AWS", () => {
  it.effect("lets a waiting read through by a grant on it or a version that allows it, and ends a yes a version denies", () =>
    Effect.gen(function* () {
      const intent = yield* intentFor(getObject(owned))
      const action = awsAskedAction(intent) ?? assert.fail("no action")
      const scope = awsGrantScopeFor(policy, { agentId: "laptop", action, width: "exact", limit: { minutes: 60, uses: 5 } })
      if (Result.isFailure(scope)) return assert.fail(scope.failure.message)
      const grant: AwsGrant = { id: "grt_1", scope: scope.success, createdAt: 0, used: 0 }
      assert.isFalse(awsLetsThrough(policy, intent, [], 1))
      assert.isTrue(awsLetsThrough(policy, intent, [grant], 1))
      const [draft] = awsStopAskingDrafts(policy, intent)
      assert.isTrue(awsLetsThrough(draft?.policy ?? policy, intent, [], 1))
      assert.isNull(awsPolicyEnds(policy, intent, grant, 1))
      assert.strictEqual(awsPolicyEnds(draft?.policy ?? policy, intent, null, 1), "policy")
      const denying: AwsPolicy = { ...policy, rules: [...policy.rules, { action: "object.read", account, mode: "deny" }] }
      assert.strictEqual(awsPolicyEnds(denying, intent, grant, 1), "forbidden")
    }),
  )
})
