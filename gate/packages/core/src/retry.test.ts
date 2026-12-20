// aws-gate.md §7: the retry digest a gate module's `retryRequest` feeds the
// fingerprint, keyed with the retry key, and the intent text a join rewrites
// (C21, C34).
import { assert, describe, it } from "@effect/vitest"
import { Effect, Result, Schema } from "effect"
import { Base64Url, Hex } from "effect/encoding"
import { authorizeRequestFingerprint, callFingerprint, retryDigest } from "./approval"
import { AuthorizeRequest } from "./authorize-request"
import { sha256, utf8 } from "./digest"
import { canonicalJson } from "./intent"
import { sameButBodyHmac, withRequestBodyHmac } from "./intent-schema"

const hex = (text: string) => Effect.map(sha256(utf8(text)), Hex.encode)

const callWith = (body: string, headers: Record<string, string> = { "x-amz-target": "AmazonSSM.SendCommand" }) =>
  Effect.map(hex(body), (bodySha256) =>
    Schema.decodeUnknownSync(AuthorizeRequest)({
    request_id: "req_1",
    gate: "aws",
    agent_id: "laptop",
    agent_addr: "192.0.2.10",
    credential_ids: ["aws-main"],
    credential_stamps: { "aws-main": "5a".repeat(16) },
    method: "POST",
    url: "https://ssm.us-east-1.amazonaws.com/",
    headers,
    body_b64: Base64Url.encode(utf8(body)),
    body_truncated: false,
    body_sha256: bodySha256,
    signing: { service: "ssm", region: "us-east-1", service_model: "ssm" },
  }),
  )

const withoutToken = (call: AuthorizeRequest) => ({ headers: call.headers, body: utf8(`{"Name":"x"}`) })

const key = utf8("retry-key-0123456789abcdef012345")
const otherKey = utf8("retry-key-0123456789abcdef012346")

describe("retryDigest", () => {
  it.effect("is HMAC-SHA-256 under the retry key of the retry request's lines under cram/v1/{gate}-retry", () =>
    Effect.gen(function* () {
      const call = yield* callWith(`{"ClientToken":"a","Name":"x"}`)
      assert.strictEqual(yield* retryDigest(call, "aws-main", withoutToken(call), key), "0d726e63f75fdb363111543a8550c0248d3ffdb0d9609bbbd31b025f19706584")
    }),
  )

  it.effect("differs under another key, so a reader of the intent, the store or the audit log cannot test a guessed secret (spar-13 §4)", () =>
    Effect.gen(function* () {
      const call = yield* callWith(`{"Name":"x","Value":"hunter2"}`)
      const retry = { headers: call.headers, body: undefined }
      assert.notStrictEqual(yield* retryDigest(call, "aws-main", retry, otherKey), yield* retryDigest(call, "aws-main", retry, key))
      assert.notStrictEqual(yield* callFingerprint(call, "aws-main", retry, otherKey), yield* callFingerprint(call, "aws-main", retry, key))
    }),
  )

  it.effect("gives two calls that differ only in what the module leaves out one fingerprint, and keeps the rest apart", () =>
    Effect.gen(function* () {
      const first = yield* callWith(`{"ClientToken":"a","Name":"x"}`)
      const second = yield* callWith(`{"ClientToken":"b","Name":"x"}`)
      const fingerprint = yield* callFingerprint(first, "aws-main", withoutToken(first), key)
      assert.strictEqual(yield* callFingerprint(second, "aws-main", withoutToken(second), key), fingerprint)
      assert.notStrictEqual(yield* callFingerprint(second, "aws-other", withoutToken(second), key), fingerprint)
      const otherHeader = yield* callWith(`{"ClientToken":"b","Name":"x"}`, { "x-amz-target": "AmazonSSM.StartSession" })
      assert.notStrictEqual(yield* callFingerprint(otherHeader, "aws-main", withoutToken(otherHeader), key), fingerprint)
      // A body the module cannot strip keeps body_sha256: another token, another fingerprint.
      const kept = yield* callFingerprint(first, "aws-main", { headers: first.headers, body: undefined }, key)
      assert.notStrictEqual(yield* callFingerprint(second, "aws-main", { headers: second.headers, body: undefined }, key), kept)
      // No retry request keeps request_hash.
      assert.strictEqual(yield* callFingerprint(first, "aws-main", undefined, key), yield* authorizeRequestFingerprint(first, "aws-main", key))
    }),
  )
})

const intent = (bodyHmac: string, extra: Record<string, unknown> = {}) =>
  Result.getOrThrow(
    canonicalJson({
      version: 3,
      agentId: "laptop",
      request: { method: "POST", url: "u", sentUrl: "u", bodyHmac, bodyTruncated: false },
      actions: [],
      facts: [],
      agentText: [],
      ...extra,
    }),
  )

/** An intent from before C86, which names its body by its plain SHA-256. */
const sha256Intent = (bodySha256: string) =>
  Result.getOrThrow(
    canonicalJson({
      version: 3,
      agentId: "laptop",
      request: { method: "POST", url: "u", sentUrl: "u", bodySha256, bodyTruncated: false },
      actions: [],
      facts: [],
      agentText: [],
    }),
  )

describe("the intent text a join writes", () => {
  it("sets request.bodyHmac and keeps every other byte", () => {
    assert.strictEqual(Result.getOrThrow(withRequestBodyHmac(intent("a".repeat(64)), "b".repeat(64))), intent("b".repeat(64)))
    assert.isTrue(Result.isFailure(withRequestBodyHmac(`{"request":{}}`, "b".repeat(64))))
    assert.isTrue(Result.isFailure(withRequestBodyHmac(`{ "request": 1 }`, "b".repeat(64))))
  })

  it("C86: refuses an intent that names its body by its plain SHA-256", () => {
    assert.isTrue(Result.isFailure(withRequestBodyHmac(sha256Intent("a".repeat(64)), "b".repeat(64))))
  })

  it("counts texts equal but for request.bodyHmac as the same, and nothing else (C34)", () => {
    const signed = intent("a".repeat(64))
    assert.isTrue(sameButBodyHmac(signed, signed))
    assert.isTrue(sameButBodyHmac(signed, intent("b".repeat(64))))
    assert.isFalse(sameButBodyHmac(signed, intent("b".repeat(64), { agentId: "other" })))
    assert.isFalse(sameButBodyHmac(signed, intent("a".repeat(64), { facts: [{ key: "k", label: "l", value: "v", code: false }] })))
    assert.isFalse(sameButBodyHmac(signed, signed.replace(`"bodyTruncated":false`, `"bodyTruncated":true`)))
    assert.isFalse(sameButBodyHmac(signed, `${signed} `))
  })

  it("C86: never compares across the two shapes of the body member", () => {
    const old = sha256Intent("a".repeat(64))
    assert.isFalse(sameButBodyHmac(old, old))
    assert.isFalse(sameButBodyHmac(old, intent("a".repeat(64))))
    assert.isFalse(sameButBodyHmac(intent("a".repeat(64)), old))
  })
})
