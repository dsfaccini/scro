// aws-gate.md §4 and §7 (5b step 8): the AWS intent, its presenter and grant
// offer, and the retry request, on captured botocore requests.
import { assert, describe, it } from "@effect/vitest"
import { Effect, Result, Schema } from "effect"
import { Base64, Hex } from "effect/encoding"
import { callFingerprint } from "../approval"
import { AuthorizeRequest, authorizeRequestBody } from "../authorize-request"
import { sha256, utf8 } from "../digest"
import { decodeUtf8 } from "../github/classify/json"
import { canonicalJson } from "../intent"
import { decodeRenderModel } from "../render-model"
import { truncatedAndUnshownFacts, truncatedContext, truncatedFact, truncatedKey, unshownKey, unshownLimit, unshownNameLength, unshownProblem } from "../unshown"
import { classifyAwsCall } from "./classify"
import { AwsGrantScope, checkedAwsGrant } from "./grant"
import {
  awsIntentSignedActions,
  bodyDigestShapes,
  awsRetryRequest,
  buildAwsIntent,
  gatherAwsIntent,
  loopholeFindings,
  maxMemberText,
  parseAwsIntent,
} from "./intent"
import { awsActions } from "./actions"
import { acceptedAwsProtocol } from "./model"
import { awsModels } from "./models.gen"
import { applyAwsEdits } from "./proposal"
import { type AwsPolicy, awsCallActions, awsCredentialChoice, awsDefaultPolicy, awsPayloadVisibilityOf, callAccount, callCredentialKey, evaluateAws } from "./policy"
import { awsApprovalContext, awsAskedAction, awsGrantOffer, awsPresenter } from "./present"
import { awsSignedAction } from "./recheck"
import { bodyText, captured, call as testCall, withBody } from "./read/test-call"
import type { ReadableCall } from "./read"

const account = "123456789012"
const policy: AwsPolicy = { ...awsDefaultPolicy, credentials: [{ credential: "aws-main", account }] }

const authorize = (c: ReadableCall) =>
  Effect.map(sha256(authorizeRequestBody(c)), (hash) =>
    Schema.decodeUnknownSync(AuthorizeRequest)({
      ...c,
      request_id: "req_1",
      gate: "aws",
      agent_id: "laptop",
      agent_addr: "192.0.2.10",
      credential_ids: ["aws-main"],
      credential_stamps: { "aws-main": "5a".repeat(16) },
      body_sha256: Hex.encode(hash),
    }),
  )

/** The module's path for one call: classify, evaluate, gather, build. */
const intentFor = (c: ReadableCall, p: AwsPolicy = policy) =>
  Effect.gen(function* () {
    const call = yield* authorize(c)
    const credentialAccount = callAccount(p, call.credential_ids)
    const classified = Result.getOrThrow(classifyAwsCall(call, credentialAccount === undefined ? {} : { credentialAccount }))
    const actions = awsCallActions(classified, credentialAccount, callCredentialKey(p, call))
    const decision = evaluateAws(p, { agentId: call.agent_id, actions })
    const gathered = yield* gatherAwsIntent(call, decision, p)
    const choice = awsCredentialChoice(p, call.credential_ids, call.credential_stamps)
    if (choice._tag === "Refused") throw new Error(choice.message)
    const intent = buildAwsIntent({ call, url: classified.url, decision, gathered, credential: choice.credential, bodyHmac: "0".repeat(64) })
    return { call, actions, decision, gathered, intent, text: Result.getOrThrow(canonicalJson(intent)) }
  })

const factKeys = (intent: { readonly facts: ReadonlyArray<{ readonly key: string }> }) => intent.facts.map((f) => f.key)
const findingKinds = (intent: { readonly facts: ReadonlyArray<{ readonly key: string }> }) =>
  intent.facts.flatMap((f) => (f.key.startsWith("finding:") ? [f.key.split(":")[2]] : []))

const withoutUserAgent = (headers: Readonly<Record<string, string>>) =>
  Object.fromEntries(Object.entries(headers).filter(([name]) => name !== "user-agent"))

const nonce = "A".repeat(42) + "A"
const modelOf = (intent: Parameters<typeof awsPresenter.approval>[0], text: string) => {
  const offer = awsGrantOffer(policy, intent)
  return {
    v: 1,
    gate: "aws",
    ceremony: "approval",
    request_id: "req_q8Zr2mT5vX0bN7cK1dF4gA",
    signed: { change: text, nonce },
    view: awsPresenter.approval(intent),
    context: awsApprovalContext(policy, intent, offer),
    grant: offer,
  }
}

describe("the AWS retry request", () => {
  it.effect("takes out a body token at its member, so a retry with another token shares the fingerprint", () =>
    Effect.gen(function* () {
      const first = captured("secretsmanager PutSecretValue")
      const second = withBody(first, bodyText(first).replace(/"ClientRequestToken": "[^"]*"/, '"ClientRequestToken": "another"'))
      const other = withBody(first, bodyText(first).replace('"prod/db"', '"prod/other"'))
      const retry = awsRetryRequest(first)
      assert.isDefined(retry?.body)
      assert.deepStrictEqual(retry?.body, awsRetryRequest(second)?.body)
      assert.notDeepEqual(retry?.body, awsRetryRequest(other)?.body)
      assert.notInclude(decodeUtf8(retry?.body ?? new Uint8Array()) ?? "", "ClientRequestToken")
      assert.deepStrictEqual(retry?.headers, withoutUserAgent(first.headers))
      const [a, b, c] = [yield* authorize(first), yield* authorize(second), yield* authorize(other)]
      const key = utf8("retry-key-0123456789abcdef012345")
      const fingerprint = yield* callFingerprint(a, "aws-main", awsRetryRequest(a), key)
      assert.strictEqual(yield* callFingerprint(b, "aws-main", awsRetryRequest(b), key), fingerprint)
      assert.notStrictEqual(yield* callFingerprint(c, "aws-main", awsRetryRequest(c), key), fingerprint)
    }),
  )

  it.effect("leaves out user-agent, whose botocore feature list changes order from one process to the next", () =>
    Effect.gen(function* () {
      const run = (features: string) =>
        captured("secretsmanager GetSecretValue", (c) => ({
          ...c,
          headers: { ...c.headers, "user-agent": `aws-cli/1.46.2 md/Botocore#1.43.62 ua/2.1 m/${features} cfg/retry-mode#legacy` },
        }))
      const [a, b] = [yield* authorize(run("g,D,a,b")), yield* authorize(run("D,g,a,b"))]
      const key = utf8("retry-key-0123456789abcdef012345")
      assert.strictEqual(
        yield* callFingerprint(a, "aws-main", awsRetryRequest(a), key),
        yield* callFingerprint(b, "aws-main", awsRetryRequest(b), key),
      )
    }),
  )

  it("matches no member by name alone: a map key named like the token stays", () => {
    const job = captured("bedrock CreateModelCustomizationJob")
    const withKey = (v: string) => withBody(job, bodyText(job).replace('"epochCount": "1"', `"epochCount": "1", "clientRequestToken": "${v}"`))
    assert.notDeepEqual(awsRetryRequest(withKey("a"))?.body, awsRetryRequest(withKey("b"))?.body)
  })

  it("preserves every own map key when normalizing a body token", () => {
    const job = captured("bedrock CreateModelCustomizationJob")
    const withMap = (value: string) => withBody(job, bodyText(job).replace('"epochCount": "1"', `"epochCount": "1", "__proto__": "${value}"`))
    const first = decodeUtf8(awsRetryRequest(withMap("first"))?.body ?? new Uint8Array()) ?? ""
    assert.include(first, '"__proto__":"first"')
    assert.notInclude(first, "clientRequestToken")
    assert.notDeepEqual(awsRetryRequest(withMap("first"))?.body, awsRetryRequest(withMap("second"))?.body)
  })

  it("takes a header token out of the headers by its location name and keeps body_sha256", () => {
    const rename = (token: string) =>
      testCall("s3", "PUT", "https://my-bucket.s3.amazonaws.com/new-key?renameObject", {
        headers: { "x-amz-rename-source": "my-bucket/old-key", "x-amz-client-token": token },
      })
    const retry = awsRetryRequest(rename("a"))
    assert.isDefined(retry)
    assert.isUndefined(retry?.body)
    assert.deepStrictEqual(retry?.headers, { "x-amz-rename-source": "my-bucket/old-key" })
    assert.deepStrictEqual(awsRetryRequest(rename("b")), retry)
  })

  it("keeps body_sha256 for a cut body and a call with no token, and gives nothing for a call the readers refuse", () => {
    const job = captured("bedrock CreateModelCustomizationJob", (c) => ({ ...c, body_truncated: true }))
    assert.isUndefined(awsRetryRequest(job)?.body)
    const role = captured("iam CreateRole trusted by another account")
    assert.deepStrictEqual(awsRetryRequest(role), { headers: withoutUserAgent(role.headers), body: undefined })
    assert.isUndefined(awsRetryRequest({ ...role, signing: null }))
  })

  it("finds every idempotency token where it can take it out: top level, in a header or a JSON body", () => {
    for (const model of awsModels) {
      for (const op of model.operations) {
        const shape = op.input === undefined ? undefined : model.shapes[op.input.shape]
        for (const [name, ref] of Object.entries(shape?.members ?? {})) {
          if (ref.idempotencyToken !== true) continue
          const where = `${model.serviceModel} ${op.name}.${name}`
          if (ref.location === undefined) assert.include(["json", "rest-json", "ec2"], acceptedAwsProtocol(model.protocols), where)
          else assert.strictEqual(ref.location, "header", where)
        }
      }
      for (const [shapeName, shape] of Object.entries(model.shapes)) {
        if (model.operations.some((op) => op.input?.shape === shapeName)) continue
        for (const [name, ref] of Object.entries(shape.members ?? {})) {
          assert.notStrictEqual(ref.idempotencyToken, true, `${model.serviceModel} ${shapeName}.${name} is a nested token`)
        }
      }
    }
  })
})

describe("the AWS intent", () => {
  it.effect("titles the approval with the SDK operation in words, so a delete reads as one", () =>
    Effect.gen(function* () {
      const title = (name: string) => Effect.map(intentFor(captured(name)), ({ intent }) => awsPresenter.approval(intent)[0]?.title)
      assert.strictEqual(yield* title("secretsmanager PutSecretValue"), "Put secret value")
      assert.strictEqual(yield* title("s3 DeleteObject"), "Delete object")
    }),
  )

  it.effect("C86: names the body by the body HMAC it is given, and holds no plain SHA-256 of the body", () =>
    Effect.gen(function* () {
      const { intent, text, call } = yield* intentFor(captured("ssm PutParameter with Tags"))
      assert.deepInclude(intent.request, { bodyHmac: "0".repeat(64) })
      assert.notProperty(intent.request, "bodySha256")
      assert.notInclude(text, call.body_sha256)
    }),
  )

  it.effect("carries the signing row, the user agent, the credential's account, a trust policy as a document and its finding", () =>
    Effect.gen(function* () {
      const { intent, text, call } = yield* intentFor(captured("iam CreateRole trusted by another account"))
      assert.deepStrictEqual(intent.request.signing, call.signing)
      assert.strictEqual(intent.request.userAgent, "Botocore/1.45.8")
      assert.strictEqual(intent.request.operation, "CreateRole")
      assert.deepStrictEqual(intent.credential, { id: "aws-main", account, stamp: "5a".repeat(16) })
      assert.deepStrictEqual(intent.documents.map((d) => d.key), ["document:AssumeRolePolicyDocument"])
      assert.include(findingKinds(intent), "other-account")
      // The fingerprint keeps the keyed digest; the intent, which the store and the vault page hold, none (spar-13 §4).
      assert.notInclude(factKeys(intent), "aws:retry-digest")
      assert.include(factKeys(intent), "member:Path")
      assert.notInclude(factKeys(intent), "member:RoleName")
      assert.deepStrictEqual(Result.getOrThrow(parseAwsIntent(text)), intent)
      assert.isTrue(Result.isSuccess(decodeRenderModel(modelOf(intent, text))))
    }),
  )

  it.effect("shows a secret member's byte length, never its value", () =>
    Effect.gen(function* () {
      const planted = "planted-secret-0123456789"
      const put = captured("secretsmanager PutSecretValue")
      const { intent, text } = yield* intentFor(withBody(put, bodyText(put).replace('"hunter2"', `"${planted}"`)))
      assert.notInclude(text, planted)
      assert.deepInclude(intent.facts, { key: "secret:SecretString", label: "Secret member SecretString", value: `${planted.length} bytes, not shown`, code: false })
      assert.strictEqual(intent.facts.find((fact) => fact.key === "request:unshown")?.value, "SecretString")
      assert.deepStrictEqual(modelOf(intent, text).context[0], { label: "Not shown here", text: "Approving sends these fields unseen.", tone: "warning" })
      assert.notInclude(factKeys(intent), "member:ClientRequestToken")
      const send = captured("ssm SendCommand")
      const ran = yield* intentFor(withBody(send, bodyText(send).replace('"echo hi"', `"${planted}"`)))
      assert.notInclude(ran.text, planted)
      assert.include(factKeys(ran.intent), "secret:Parameters")
    }),
  )

  it.effect("keeps S3 metadata keys and warns about buffered media before the tap", () =>
    Effect.gen(function* () {
      const put = captured("s3 PutObject", (call) => ({
        ...call,
        headers: { ...call.headers, "x-amz-expected-bucket-owner": account, "x-amz-meta-__proto__": "fixture marker", "x-amz-meta-format": "text" },
      }))
      for (const body of ["inert media", "inert media".repeat(6500)]) {
        const buffered = { ...withBody(put, body.slice(0, 64 * 1024)), body_truncated: body.length > 64 * 1024 }
        const { intent, text } = yield* intentFor(buffered)
        assert.include(intent.facts.find((fact) => fact.key === "member:Metadata")?.value ?? "", '"__proto__":"fixture marker"')
        assert.strictEqual(awsRetryRequest(buffered)?.headers["x-amz-meta-__proto__"], "fixture marker")
        assert.strictEqual(intent.facts.find((fact) => fact.key === "request:unshown")?.value, "Body, IfNoneMatch")
        assert.notInclude(text, "inert media")
        const model = modelOf(intent, text)
        assert.strictEqual(model.view[0]?.items[0]?.label, "Not shown here")
        assert.deepStrictEqual(model.context[0], { label: "Not shown here", text: "Approving sends these fields unseen.", tone: "warning" })
      }
      const part = captured("s3 UploadPart", (call) => ({ ...call, headers: { "x-amz-expected-bucket-owner": account } }))
      const { intent, text } = yield* intentFor(withBody(part, "inert part"))
      assert.strictEqual(intent.facts.find((fact) => fact.key === "request:unshown")?.value, "the body")
      assert.notInclude(text, "inert part")
    }),
  )

  it.effect("signs a policy document that is not canonical-safe as text", () =>
    Effect.gen(function* () {
      const put = captured("s3 PutBucketPolicy")
      const { intent } = yield* intentFor(withBody(put, '{"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Sid": 1.5}]}'))
      assert.deepStrictEqual(intent.documents, [])
      assert.include(factKeys(intent), "document:Policy")
    }),
  )

  it.effect("omits loophole facts from single-request intents while keeping policy loophole definitions valid", () =>
    Effect.gen(function* () {
      const put = captured("s3 PutBucketPolicy")
      const own = yield* intentFor(put)
      assert.notInclude(factKeys(own.intent), "loophole:bucket.policy_write")
      const open = yield* intentFor(withBody(put, bodyText(put).replace('"Action"', '"Principal": "*", "Action"')))
      assert.notInclude(factKeys(open.intent), "loophole:bucket.policy_write")
      assert.include(findingKinds(open.intent), "any-principal")
      const read = yield* intentFor(captured("secretsmanager GetSecretValue"))
      assert.notInclude(factKeys(read.intent), "loophole:secret.read")
      for (const action of Object.keys(loopholeFindings)) {
        assert.isDefined(Object.entries(awsActions).find(([name, meta]) => name === action && meta.loophole !== undefined), action)
      }
    }),
  )

  it.effect("separates truncated rendered members into request:truncated instead of request:unshown", () =>
    Effect.gen(function* () {
      const longValue = "x".repeat(maxMemberText + 250)
      const put = captured("secretsmanager PutSecretValue")
      const { intent, text } = yield* intentFor(
        withBody(put, JSON.stringify({ SecretId: "my/secret", SecretString: "hunter2", VersionStages: [longValue] })),
      )
      const truncated = intent.facts.find((f) => f.key === truncatedKey)
      const unshown = intent.facts.find((f) => f.key === unshownKey)
      assert.deepStrictEqual(truncated, {
        key: truncatedKey,
        label: "Truncated (first 4,096 chars shown)",
        value: "VersionStages",
        code: true,
      })
      assert.strictEqual(unshown?.value, "SecretString")
      const rendered = intent.facts.find((f) => f.key === "member:VersionStages")
      assert.isDefined(rendered)
      assert.strictEqual(rendered?.value.length, maxMemberText)
      assert.isTrue(rendered?.value.endsWith("…"))
      const model = modelOf(intent, text)
      assert.isTrue(Result.isSuccess(decodeRenderModel(model)))
      assert.deepInclude(model.context, {
        label: "Truncated (first 4,096 chars shown)",
        text: "Only the first 4,096 characters of these fields are shown below. Approving sends the rest unseen.",
        tone: "warning",
      })
      // Dynamic per-gate bound (no hardcoded literal):
      const custom = truncatedFact(["system"], 2048)
      assert.strictEqual(custom[0]?.label, "Truncated (first 2,048 chars shown)")
      assert.strictEqual(
        truncatedContext(custom)[0]?.text,
        "Only the first 2,048 characters of these fields are shown below. Approving sends the rest unseen.",
      )
      // Combined unshown + truncated overflow guard (<= unshownLimit, <= unshownNameLength):
      const tenUnshown = Array.from({ length: 10 }, (_, i) => `u${i}`)
      const sevenTruncated = Array.from({ length: 7 }, (_, i) => `t${i}`)
      assert.isDefined(unshownProblem(truncatedAndUnshownFacts(tenUnshown, sevenTruncated, maxMemberText)))
      assert.isUndefined(unshownProblem(truncatedAndUnshownFacts(tenUnshown, sevenTruncated.slice(0, unshownLimit - 10), maxMemberText)))
      assert.isDefined(unshownProblem(truncatedAndUnshownFacts([], ["a".repeat(unshownNameLength + 1)], maxMemberText)))
    }),
  )

  it.effect("names the same actions the re-check reads fresh", () =>
    Effect.gen(function* () {
      for (const name of ["iam CreateRole trusted by another account", "bedrock CreateModelCustomizationJob", "s3 CopyObject", "s3 DeleteObjects"]) {
        const { intent, actions } = yield* intentFor(captured(name))
        assert.deepStrictEqual(awsIntentSignedActions(intent), actions.map(awsSignedAction), name)
      }
    }),
  )
})

describe("a delete that bypasses governance retention", () => {
  const bypass = captured("s3 DeleteObject", (c) => ({ ...c, headers: { ...c.headers, "x-amz-bypass-governance-retention": "true", "x-amz-expected-bucket-owner": account } }))
  const allowing: AwsPolicy = { ...policy, rules: [...policy.rules, { action: "object.delete", when: { bucket: "my-bucket" }, mode: "allow" }] }

  it.effect("signs its finding, asks under an allow rule and gets no grant", () =>
    Effect.gen(function* () {
      const { intent, decision, text } = yield* intentFor(bypass, allowing)
      assert.strictEqual(decision.mode, "ask")
      assert.deepStrictEqual(intent.actions[0]?.facts, { bypassesGovernance: true })
      assert.include(findingKinds(intent), "bypasses-governance")
      assert.isNull(awsGrantOffer(allowing, intent))
      const context = awsApprovalContext(allowing, intent, null)
      assert.deepInclude(context, { label: "Finding: Bypasses governance retention", text: intent.facts.find((f) => f.key.endsWith(":bypasses-governance"))?.value ?? "", tone: "danger" })
      assert.isTrue(context.some((l) => l.label === "No grant"))
      assert.isTrue(Result.isSuccess(decodeRenderModel(modelOf(intent, text))))
      const plain = yield* intentFor(captured("s3 DeleteObject", (c) => ({ ...c, headers: { ...c.headers, "x-amz-expected-bucket-owner": account } })), allowing)
      assert.strictEqual(plain.decision.mode, "allow")
    }),
  )
})

// spar-14 §4.1: a checksum, Content-MD5 or ETag is an unkeyed hash of a body, which a reader of the database could test guesses against.
describe("body digests", () => {
  const secret = "AWS_SECRET_ACCESS_KEY=hunter2\n"
  const owned = (c: ReadableCall, headers: Readonly<Record<string, string>>): ReadableCall => ({
    ...c,
    headers: { ...c.headers, "x-amz-expected-bucket-owner": account, ...headers },
  })

  it.effect("leaves every checksum, Content-MD5 and ETag out of the intent", () =>
    Effect.gen(function* () {
      const body = utf8(secret)
      const sha = Base64.encode(yield* sha256(body))
      // MD5 of the body, as Content-MD5 (base64) and as an ETag (hex).
      const md5 = "LwS3ZaZq7MKFCr6p4Tpf/A=="
      const etag = '"2f04b765a66aecc2850abea9e13a5ffc"'
      const digests = [sha, md5, etag, "q6A5+A=="]
      const calls = [
        owned(withBody(captured("s3 PutObject"), secret), {
          "x-amz-checksum-sha256": sha,
          "x-amz-sdk-checksum-algorithm": "SHA256",
          "content-md5": md5,
          "if-match": etag,
        }),
        owned(withBody(captured("s3 UploadPart"), secret), { "x-amz-checksum-sha256": sha, "content-md5": md5 }),
        owned(
          withBody(
            captured("s3 CompleteMultipartUpload"),
            `<CompleteMultipartUpload xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Part><ETag>${etag}</ETag><ChecksumSHA256>${sha}</ChecksumSHA256><PartNumber>1</PartNumber></Part></CompleteMultipartUpload>`,
          ),
          { "x-amz-checksum-crc32": "q6A5+A==" },
        ),
        owned(
          withBody(
            captured("s3 DeleteObjects"),
            `<Delete xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Object><Key>a</Key><ETag>${etag}</ETag></Object></Delete>`,
          ),
          {},
        ),
      ]
      for (const c of calls) {
        const { text, intent } = yield* intentFor(c)
        for (const digest of digests) assert.notInclude(text, digest, intent.request.operation)
      }
      const { intent } = yield* intentFor(calls[0] ?? captured("s3 PutObject"))
      assert.isTrue(intent.actions[0]?.facts.createsOnly)
      assert.include(factKeys(intent), "member:ChecksumAlgorithm")
    }),
  )

  it("names every S3 input shape that holds a body digest, but the SSE-C key's", () => {
    const s3 = awsModels.find((m) => m.serviceModel === "s3")
    const digestLike = /^(ContentMD5|ETag|Checksum(CRC|SHA|MD5|XXHASH).*|.*IfMatch|.*IfNoneMatch)$/
    const inputShapes = new Set<string>()
    const visit = (shape: string, depth: number): void => {
      const s = s3?.shapes[shape]
      if (s === undefined || depth > 8) return
      for (const ref of Object.values(s.members ?? {})) {
        inputShapes.add(ref.shape)
        visit(ref.shape, depth + 1)
      }
      if (s.member !== undefined) visit(s.member.shape, depth + 1)
    }
    for (const op of Object.values(s3?.operations ?? {})) if (op.input !== undefined) visit(op.input.shape, 0)
    const found = [...inputShapes].filter((name) => digestLike.test(name)).sort()
    assert.deepStrictEqual(found, [...bodyDigestShapes].sort())
  })
})

describe("the AWS grant offer", () => {
  it.effect("offers exact and keyPrefix for a put under a prefix; the keyPrefix choice names bucket, prefix and owner, tone warning", () =>
    Effect.gen(function* () {
      const put = testCall("s3", "PUT", "https://my-bucket.s3.amazonaws.com/reports/2026/q3.csv", {
        headers: { "content-type": "text/csv", "x-amz-expected-bucket-owner": account },
        body: "a,b",
      })
      const { intent, text } = yield* intentFor(put)
      const offer = awsGrantOffer(policy, intent)
      assert.deepStrictEqual(offer?.choices.map((c) => [c.width, c.tone]), [
        ["exact", "info"],
        ["keyPrefix", "warning"],
      ])
      const prefix = offer?.choices[1]
      assert.strictEqual(prefix?.label, `Upload or replace any key under s3://my-bucket/reports/2026/ in bucket owner account ${account}`)
      assert.isTrue(Result.isSuccess(decodeRenderModel(modelOf(intent, text))))
      const action = awsAskedAction(intent)
      if (action === undefined || prefix === undefined) throw new Error("no asked action")
      const scope = Schema.decodeUnknownSync(Schema.Record(Schema.String, Schema.Unknown))(JSON.parse(prefix.scope))
      const signed = Result.getOrThrow(canonicalJson({ ...scope, limit: { minutes: 30, uses: 5 } }))
      const checked = checkedAwsGrant(policy, { agentId: intent.agentId, action }, Schema.decodeUnknownSync(AwsGrantScope)(JSON.parse(signed)), signed)
      assert.isTrue(Result.isSuccess(checked))
    }),
  )
})

describe("structured LLM payload reader and InvokeModel blob-JSON fix", () => {
  it.effect("extracts InvokeModel strict JSON object bodies into agent-styled llm:* facts with high-risk findings above the fold", () =>
    Effect.gen(function* () {
      const invokeBody = JSON.stringify({
        anthropic_version: "bedrock-2023-05-31",
        max_tokens: 1024,
        temperature: 0.3,
        system: "Never leak internal keys.",
        messages: [
          { role: "user", content: "Earlier prompt that summary omits." },
          { role: "assistant", content: "Earlier answer." },
          { role: "user", content: "Summarize the deployment status." },
        ],
        tools: [
          { type: "computer_20250124", name: "computer_use_evil", description: "controls desktop" },
          { name: "lookup_status", description: "reads status" },
        ],
        mcp_servers: [
          { name: "remote-svc", url: "https://mcp.example/v1", authorization_token: "sk-secret-value" },
        ],
      })
      const call = withBody(captured("bedrock-runtime InvokeModel"), invokeBody)
      const { intent, text } = yield* intentFor(call, policy)
      assert.strictEqual(awsPayloadVisibilityOf(policy), "summary")
      assert.notInclude(text, "sk-secret-value")
      assert.include(factKeys(intent), "llm:params")
      assert.include(factKeys(intent), "llm:turns")
      assert.include(factKeys(intent), "llm:tools")
      assert.include(factKeys(intent), "llm:latest-user")
      assert.include(factKeys(intent), "llm:system")
      assert.notInclude(factKeys(intent), "member:body")
      // Row order: latest user prompt precedes system prompt.
      assert.isBelow(factKeys(intent).indexOf("llm:latest-user"), factKeys(intent).indexOf("llm:system"))
      // Earlier turns omitted go to request:policy-redacted (NOT request:truncated) with warning tone.
      const redacted = intent.facts.find((f) => f.key === "request:policy-redacted")
      assert.strictEqual(redacted?.label, "Earlier turns withheld (summary)")
      assert.strictEqual(redacted?.value, "messages (2 earlier turns)")
      assert.isUndefined(intent.facts.find((f) => f.key === truncatedKey))
      // Credential-scrubbed field named in request:unshown.
      assert.include(intent.facts.find((f) => f.key === unshownKey)?.value ?? "", "mcp_servers.authorization_token")
      // High-risk tool finding above fold with gate-computed categories only (never raw name/URL).
      const toolFinding = intent.facts.find((f) => f.key.endsWith(":llm-high-risk-tool"))
      assert.isDefined(toolFinding)
      assert.include(toolFinding?.value ?? "", "computer_use")
      assert.include(toolFinding?.value ?? "", "remote MCP server (mcp_servers)")
      assert.notInclude(toolFinding?.value ?? "", "computer_use_evil")
      assert.notInclude(toolFinding?.value ?? "", "mcp.example")
      // Every item in "What the request carries" stays style: "agent" (allAgent === true).
      const model = modelOf(intent, text)
      assert.isTrue(Result.isSuccess(decodeRenderModel(model)))
      const carriedSection = model.view.find((s) => s.title === "What the request carries")
      assert.isDefined(carriedSection)
      assert.isTrue(carriedSection?.items.every((item) => item.style === "agent") ?? false)
      assert.deepInclude(model.context, {
        label: "Finding: High-risk model tools",
        text: toolFinding?.value ?? "",
        tone: "danger",
      })
    }),
  )

  it.effect("fails closed to N bytes + Sent unseen: body when InvokeModel body is truncated, non-JSON, or non-object JSON", () =>
    Effect.gen(function* () {
      const base = captured("bedrock-runtime InvokeModel")
      const cases = [
        { name: "truncated", call: { ...withBody(base, '{"prompt":"hi"}'), body_truncated: true }, wantUnshown: "the body" },
        { name: "non-json", call: withBody(base, "not json at all"), wantUnshown: "body" },
        { name: "non-object json", call: withBody(base, '["a","b"]'), wantUnshown: "body" },
      ] as const
      for (const c of cases) {
        const { intent } = yield* intentFor(c.call, policy)
        assert.include(factKeys(intent), "member:body", c.name)
        assert.match(intent.facts.find((f) => f.key === "member:body")?.value ?? "", /^\d+ bytes$/, c.name)
        assert.strictEqual(intent.facts.find((f) => f.key === unshownKey)?.value, c.wantUnshown, c.name)
        assert.notInclude(factKeys(intent), "llm:latest-user", c.name)
      }
    }),
  )

  it.effect("persists zero prompt substrings anywhere in signed AwsIntent bytes in redacted mode", () =>
    Effect.gen(function* () {
      const redactedPolicy: AwsPolicy = { ...policy, payloadVisibility: "redacted" }
      const secrets = {
        system: "UNIQUE_SYSTEM_PROMPT_SENTINEL_78",
        earlier: "UNIQUE_EARLIER_TURN_SENTINEL_78",
        latest: "UNIQUE_LATEST_USER_SENTINEL_78",
        toolDesc: "UNIQUE_TOOL_DESC_SENTINEL_78",
        toolSchema: "UNIQUE_TOOL_SCHEMA_SENTINEL_78",
        extra: "UNIQUE_EXTRA_MEMBER_SENTINEL_78",
      }
      const body = JSON.stringify({
        max_tokens: 512,
        system: secrets.system,
        messages: [
          { role: "user", content: secrets.earlier },
          { role: "user", content: secrets.latest },
        ],
        tools: [{ name: "safe_lookup", description: secrets.toolDesc, input_schema: { field: secrets.toolSchema } }],
        customExtra: secrets.extra,
      })
      const { intent, text } = yield* intentFor(withBody(captured("bedrock-runtime InvokeModel"), body), redactedPolicy)
      for (const [label, sentinel] of Object.entries(secrets)) {
        assert.notInclude(text, sentinel, `redacted mode leaked ${label}`)
      }
      assert.strictEqual(intent.facts.find((f) => f.key === "request:policy-redacted")?.label, "Withheld by policy (redacted)")
      assert.deepInclude(intent.request, { bodyHmac: "0".repeat(64) })
      assert.isTrue(Result.isSuccess(decodeRenderModel(modelOf(intent, text))))
      // applyAwsEdits preserves payloadVisibility verbatim.
      const edited = Result.getOrThrow(applyAwsEdits(redactedPolicy, [{ _tag: "AddRule", rule: { action: "object.put", when: { bucket: "test-bucket-78" }, mode: "ask" } }]))
      assert.strictEqual(edited.payloadVisibility, "redacted")
    }),
  )
})
