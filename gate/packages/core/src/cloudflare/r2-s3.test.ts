/**
 * The R2 S3 hosts (`r2-s3.ts`, `docs/design/cloudflare.md` §7.8): the five
 * upload requests as S3 clients send them, each refusal, the grant that
 * covers the parts of one upload and nothing past it, and what the approval
 * signs.
 */
import { assert, describe, it } from "@effect/vitest"
import { Effect, Result, Schema } from "effect"
import headersFile from "../../../../../proxy/docs/testdata/r2_headers.json"
import type { AuthorizeRequest } from "../authorize-request"
import { canonicalJson } from "../intent"
import { asJson, resolvePointer } from "../render-model"
import { unshownKey } from "../unshown"
import type { CloudflareActionName } from "./actions"
import { classifyCloudflareCall } from "./classify"
import { CloudflareGrantScope, type CloudflareGrant, cloudflareGrantCovers, cloudflareGrantScopeFor, cloudflareGrantWidthsFor } from "./grant"
import { buildCloudflareIntent, cloudflareIntentActions, cloudflareIntentSummary, cloudflareRetryRequest, gatherCloudflareIntent, parseCloudflareIntent } from "./intent"
import type { CloudflareCallAction } from "./lookup"
import { cloudflareDefaultPolicy, evaluateCloudflare } from "./policy"
import { cloudflareGrantOffer, cloudflarePreselectedWidth, cloudflarePresenter } from "./present"
import { r2S3DeclaredHeaders, r2S3DeclaredPrefixes, r2S3Actions } from "./r2-s3"
import { cloudflareRecheckDifference, cloudflareSignedAction } from "./recheck"
import { cloudflareStopAskingDrafts } from "./stop-asking"
import { account, authorize, call, credential, digest, R2, type Sent, uploadId } from "./requests.fixture"

const object = `${R2}/assets/big/image.iso`
const put: Sent = { method: "PUT", url: object, streamed: true, headers: { "if-none-match": "*", "x-amz-content-sha256": digest } }
const start: Sent = { method: "POST", url: `${object}?uploads` }
const partOf = (n: number, upload = uploadId, url = object): Sent => ({
  method: "PUT",
  url: `${url}?partNumber=${n}&uploadId=${upload}`,
  streamed: true,
  headers: { "x-amz-content-sha256": digest },
})
const complete: Sent = { method: "POST", url: `${object}?uploadId=${uploadId}`, body: "<CompleteMultipartUpload/>", headers: { "if-none-match": "*" } }
const abort: Sent = { method: "DELETE", url: `${object}?uploadId=${uploadId}` }

const only = (sent: Sent): CloudflareCallAction => {
  const out = classifyCloudflareCall(call(sent))
  if (Result.isFailure(out)) throw new Error(`${sent.method} ${sent.url}: ${out.failure.message}`)
  const [action] = out.success.actions
  if (action === undefined || out.success.actions.length !== 1) throw new Error("expected one action")
  return action
}
const refusal = (sent: Sent) => {
  const out = classifyCloudflareCall(call(sent))
  if (Result.isSuccess(out)) throw new Error(`${sent.method} ${sent.url} classified`)
  return out.failure
}

describe("the five upload requests", () => {
  const cases: ReadonlyArray<readonly [string, Sent, CloudflareActionName, string, string | undefined]> = [
    ["PutObject", put, "r2.object_create", "scro:r2-s3-put-object", undefined],
    ["CreateMultipartUpload", start, "r2.upload_start", "scro:r2-s3-create-multipart-upload", undefined],
    ["UploadPart", partOf(1), "r2.upload_part", "scro:r2-s3-upload-part", uploadId],
    ["CompleteMultipartUpload", complete, "r2.object_create", "scro:r2-s3-complete-multipart-upload", uploadId],
    ["AbortMultipartUpload", abort, "r2.upload_abort", "scro:r2-s3-abort-multipart-upload", uploadId],
  ]
  for (const [name, sent, action, operationId, upload] of cases) {
    it(`${name} asks as ${action} on its account, bucket, object and upload`, () => {
      const got = only(sent)
      assert.deepStrictEqual(
        [got.action, got.operationId, got.account, got.resource, got.object, got.upload, got.unknown],
        [action, operationId, account, "bucket/default/assets", "big/image.iso", upload, []],
      )
      assert.strictEqual(evaluateCloudflare(cloudflareDefaultPolicy, { agentId: "laptop", actions: [got] }).mode, "ask")
      // The AWS SDKs for Go and JavaScript name the operation too.
      const named = `${sent.url}${sent.url.includes("?") ? "&" : "?"}x-id=`
      assert.deepStrictEqual(only({ ...sent, url: `${named}${name}` }), got)
      assert.strictEqual(refusal({ ...sent, url: `${named}DeleteObject` }).code, "bad-value")
    })
  }

  it("reads the jurisdiction from the host", () => {
    const at = (host: string) => only({ ...start, url: `https://${account}.${host}/assets/a?uploads=` }).resource
    assert.strictEqual(at("eu.r2.cloudflarestorage.com"), "bucket/eu/assets")
    assert.strictEqual(at("fedramp.r2.cloudflarestorage.com"), "bucket/fedramp/assets")
  })

  it("takes a buffered object and part, whose digest is the call's body_sha256", () => {
    assert.strictEqual(only({ ...put, streamed: false, body: "bytes", headers: { "if-none-match": "*" } }).action, "r2.object_create")
    assert.strictEqual(only({ ...partOf(1), streamed: false, body: "bytes", headers: {} }).action, "r2.upload_part")
  })

  it("declares the names and prefixes of the proxy process's r2_headers.json", () => {
    assert.deepStrictEqual([r2S3DeclaredHeaders, r2S3DeclaredPrefixes], [headersFile.names, headersFile.prefixes])
  })
})

describe("the refusals", () => {
  const cases: ReadonlyArray<readonly [string, Sent, string]> = [
    ["a PutObject without If-None-Match", { ...put, headers: { "x-amz-content-sha256": digest } }, "header"],
    ["a PutObject with If-None-Match of one ETag", { ...put, headers: { ...put.headers, "if-none-match": '"e1"' } }, "header"],
    ["a CompleteMultipartUpload without If-None-Match", { ...complete, headers: {} }, "header"],
    ["an R2 access key header", { ...put, headers: { ...put.headers, "r2-access-key-id": "id" } }, "header"],
    ["an R2 secret key header", { ...put, headers: { ...put.headers, "r2-secret-access-key": "key" } }, "header"],
    ["a server-side copy", { ...put, headers: { ...put.headers, "x-amz-copy-source": "/other/key" } }, "header"],
    ["an API header", { ...put, headers: { ...put.headers, "cf-r2-jurisdiction": "eu" } }, "header"],
    ["a streamed body without its digest", { ...put, headers: { "if-none-match": "*" } }, "streamed"],
    ["a streamed body with UNSIGNED-PAYLOAD", { ...partOf(1), headers: { "x-amz-content-sha256": "UNSIGNED-PAYLOAD" } }, "streamed"],
    ["a streamed CompleteMultipartUpload", { ...complete, body: "", streamed: true, headers: { "if-none-match": "*", "x-amz-content-sha256": digest } }, "streamed"],
    ["a digest header on a buffered body", { ...partOf(1), streamed: false, body: "bytes" }, "header"],
    ["an object delete", { method: "DELETE", url: object }, "no-operation"],
    ["a version delete", { method: "DELETE", url: `${object}?versionId=v1` }, "no-operation"],
    ["a batch delete", { method: "POST", url: `${R2}/assets?delete`, body: "<Delete/>" }, "no-operation"],
    ["an object read", { method: "GET", url: object }, "no-operation"],
    ["a listing", { method: "GET", url: `${R2}/assets?list-type=2` }, "no-operation"],
    ["a bucket delete", { method: "DELETE", url: `${R2}/assets` }, "no-operation"],
    ["an UploadPart without its number", { ...partOf(1), url: `${object}?uploadId=${uploadId}` }, "no-operation"],
    ["an operation with one more parameter", { ...start, url: `${object}?uploads&acl` }, "no-operation"],
    ["part 0", partOf(0), "bad-value"],
    ["part 10001", partOf(10_001), "bad-value"],
    ["an empty upload id", { ...abort, url: `${object}?uploadId=` }, "bad-value"],
    ["a value on uploads", { ...start, url: `${object}?uploads=1` }, "bad-value"],
    ["a second upload id", { ...abort, url: `${object}?uploadId=a&uploadId=b` }, "repeated-name"],
    ["a dot segment", { ...start, url: `${R2}/assets/../other/a?uploads` }, "bad-encoding"],
    ["a bucket that is no bucket name", { ...start, url: `${R2}/As*/a?uploads` }, "bad-value"],
    ["a body on an abort", { ...abort, body: "x" }, "unexpected-body"],
    ["a completion without its parts", { ...complete, body: "" }, "bad-value"],
    ["a bucket's own host", { ...start, url: `https://assets.${account}.r2.cloudflarestorage.com/a?uploads` }, "host"],
    ["a streamed body on the API host", { ...put, url: `https://api.cloudflare.com/client/v4/accounts/${account}/r2/buckets/assets/objects/a` }, "streamed"],
  ]
  for (const [name, sent, code] of cases) it(name, () => assert.strictEqual(refusal(sent).code, code, refusal(sent).message))

  it("say what to do instead", () => {
    assert.include(refusal({ ...put, headers: { "x-amz-content-sha256": digest } }).message, "Send it again with that header")
    assert.include(refusal({ method: "DELETE", url: object }).message, "wrangler r2 object delete")
  })
})

describe("the grant of an upload's parts", () => {
  const grantOf = (action: CloudflareCallAction): CloudflareGrant => {
    const scope = cloudflareGrantScopeFor(cloudflareDefaultPolicy, { agentId: "laptop", action, width: "exact", limit: { minutes: 60, uses: 1_000 } })
    if (Result.isFailure(scope)) throw new Error(scope.failure.message)
    return { id: "g1", scope: scope.success, createdAt: 0, used: 0 }
  }
  const covers = (grant: CloudflareGrant, sent: Sent) => cloudflareGrantCovers(cloudflareDefaultPolicy, grant, { agentId: "laptop", action: only(sent), now: 1 })

  it("covers each part of the upload the person approved, and nothing else", () => {
    const grant = grantOf(only(partOf(1)))
    assert.isTrue(covers(grant, partOf(1)))
    assert.isTrue(covers(grant, partOf(10_000)))
    const others: ReadonlyArray<Sent> = [
      partOf(2, "another-upload"),
      partOf(2, uploadId, `${R2}/assets/big/other.iso`),
      partOf(2, uploadId, `${R2}/other/big/image.iso`),
      partOf(2, uploadId, `https://${account}.eu.r2.cloudflarestorage.com/assets/big/image.iso`),
      partOf(2, uploadId, `https://${"a".repeat(32)}.r2.cloudflarestorage.com/assets/big/image.iso`),
      put,
      start,
      complete,
      abort,
    ]
    for (const sent of others) assert.isFalse(covers(grant, sent), `${sent.method} ${sent.url}`)
  })

  it("is the only grant: one width on a part, none on the other four, and no standing rule", () =>
    Effect.gen(function* () {
      for (const sent of [put, start, complete, abort, partOf(1)]) {
        const intent = yield* intentOf(sent)
        const isPart = only(sent).action === "r2.upload_part"
        assert.deepStrictEqual(cloudflareGrantWidthsFor(only(sent)), isPart ? ["exact"] : [], sent.url)
        assert.deepStrictEqual(cloudflareGrantOffer(cloudflareDefaultPolicy, intent)?.choices.map((c) => c.label), isPart ? ["Any part of this upload"] : undefined)
        assert.deepStrictEqual(cloudflareStopAskingDrafts(cloudflareDefaultPolicy, intent), [])
      }
      assert.strictEqual(cloudflarePreselectedWidth(only(partOf(1))), "exact")
    }).pipe(Effect.runPromise))

  it("has a scope no signer can widen to a bucket, an object or another action", () => {
    const { scope } = grantOf(only(partOf(1)))
    const ok = Schema.is(CloudflareGrantScope)
    assert.isTrue(ok(scope))
    const { upload: _upload, ...anyUpload } = scope.targets
    const { object: _object, ...anyObject } = scope.targets
    const { operationId: _operation, ...wide } = scope
    assert.isFalse(ok({ ...scope, targets: anyUpload }))
    assert.isFalse(ok({ ...scope, targets: anyObject }))
    assert.isFalse(ok({ ...scope, targets: { ...scope.targets, resource: "bucket/default/*" } }))
    assert.isFalse(ok({ ...wide, width: "anyOperation" }))
    assert.isFalse(ok({ ...wide, width: "anyResource", targets: { account, resource: "bucket/default/*" } }))
    for (const action of r2S3Actions) if (action !== "r2.upload_part") assert.isFalse(ok({ ...scope, action }), action)
  })

  it("is not read off an r2.object_write grant", () => {
    const wide = Schema.decodeUnknownSync(CloudflareGrantScope)({
      agentId: "laptop",
      action: "r2.object_write",
      width: "anyResource",
      targets: { account, resource: "bucket/default/*" },
      limit: { minutes: 15, uses: 25 },
    })
    const grant: CloudflareGrant = { id: "g2", scope: wide, createdAt: 0, used: 0 }
    for (const sent of [put, start, partOf(1), complete, abort]) assert.isFalse(covers(grant, sent), sent.url)
  })
})

const intentOf = (sent: Sent) =>
  Effect.gen(function* () {
    const request: AuthorizeRequest = authorize(sent)
    const decision = evaluateCloudflare(cloudflareDefaultPolicy, { agentId: "laptop", actions: [only(sent)] })
    const gathered = yield* gatherCloudflareIntent(request, decision)
    assert.deepStrictEqual(gathered.unreviewable, [])
    return buildCloudflareIntent({ call: request, url: request.url, decision, gathered, credential: { id: credential }, bodyHmac: "ab".repeat(32) })
  })

describe("the approval", () => {
  it.effect("signs the upload id, the part and the streamed body's SHA-256, and shows each", () =>
    Effect.gen(function* () {
      const intent = yield* intentOf(partOf(7))
      const sections = cloudflarePresenter.approval(intent)
      assert.strictEqual(sections[0]?.title, "Upload R2 part")
      const json = asJson(intent)
      if (json === undefined) throw new Error("not JSON")
      const shown = sections.flatMap((s) => s.items).map((i) => [i.label, resolvePointer(json, i.ref)])
      assert.deepInclude(shown, ["Object key", "big/image.iso"])
      assert.deepInclude(shown, ["Upload id", uploadId])
      assert.deepInclude(shown, ["Part", "7"])
      assert.deepInclude(shown, ["SHA-256", digest])
      assert.strictEqual(cloudflareIntentSummary(intent), "r2.upload_part on bucket/default/assets (object big/image.iso)")
      assert.deepStrictEqual(cloudflareIntentActions(intent).map((a) => a.upload), [uploadId])
      const text = yield* Effect.fromResult(canonicalJson(intent))
      assert.deepStrictEqual(yield* Effect.fromResult(parseCloudflareIntent(text)), intent)
    }),
  )

  it.effect("says the body is not shown, but where there is none", () =>
    Effect.gen(function* () {
      const unshown = (sent: Sent) => Effect.map(intentOf(sent), (i) => i.facts.some((f) => f.key === unshownKey))
      for (const sent of [put, partOf(1), complete]) assert.isTrue(yield* unshown(sent), sent.url)
      for (const sent of [start, abort]) assert.isFalse(yield* unshown(sent), sent.url)
    }),
  )

  it("titles each request", () =>
    Effect.gen(function* () {
      const titles: Array<string | undefined> = []
      for (const sent of [put, start, partOf(1), complete, abort]) titles.push(cloudflarePresenter.approval(yield* intentOf(sent))[0]?.title)
      assert.deepStrictEqual(titles, ["Create R2 object", "Start R2 upload", "Upload R2 part", "Complete R2 upload", "Abort R2 upload"])
    }).pipe(Effect.runPromise))

  it("keeps the headers and the body of a retry, so other bytes ask again", () => {
    const call = authorize(partOf(1))
    assert.deepStrictEqual(cloudflareRetryRequest(call), { headers: call.headers, body: undefined })
  })

  it("holds an abort to the upload the person approved", () => {
    assert.isUndefined(cloudflareRecheckDifference([cloudflareSignedAction(only(abort))], [only(abort)]))
    assert.include(cloudflareRecheckDifference([cloudflareSignedAction(only(abort))], [only({ ...abort, url: `${object}?uploadId=another` })]) ?? "", "upload")
  })
})
