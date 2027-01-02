import { assert, describe, it } from "@effect/vitest"
import { Effect, Option, Schema } from "effect"
import { Base64Url, Hex } from "effect/encoding"
import {
  AuthorizeRequest,
  AuthorizeResponse,
  allowRequestHash,
  authorizeEnvelopeOverheadBytes,
  authorizeRequestBody,
  bodyPreviewLimit,
  bodyPreviewLimitOf,
  effectiveBodyPreviewLimit,
  formatBodyPreviewLimit,
  maxAuthorizeCallBytes,
  maxBodyPreviewLimit,
  minBodyPreviewLimit,
  requestHash,
  resolveBodyPreviewLimit,
} from "./authorize-request"
import { sha256, utf8 } from "./digest"
// The proxy process's vectors, read in place: layout egress-broker/v2/request.
import vectors from "../../../../proxy/docs/testdata/request_hash.json"
import bodyPreviewVectors from "../../../../proxy/docs/testdata/body_preview_limits.json"

const request = {
  request_id: "req_1",
  gate: "github",
  agent_id: "laptop-claude",
  agent_addr: "203.0.113.7",
  credential_ids: ["github-acme", "github-alice"],
  credential_stamps: { "github-acme": "0123456789abcdef0123456789abcdef", "github-alice": "fedcba9876543210fedcba9876543210" },
  method: "PUT",
  url: "https://api.github.com/repos/o/r/pulls/12/merge",
  headers: { "content-type": "application/json" },
  body_b64: "eyJzaGEiOiJhYmMifQ",
  body_truncated: false,
  body_sha256: "eae5c1906ba8e1dc980771c67c405380909b9a2aa48023bdb63058796038d0e0",
  signing: null,
}

const decodes = (call: unknown) => Option.isSome(Schema.decodeUnknownOption(AuthorizeRequest)(call))

describe("AuthorizeRequest", () => {
  it("decodes the proxy process's authorize payload with its candidates", () => {
    const decoded = Schema.decodeUnknownSync(AuthorizeRequest)(request)
    assert.strictEqual(decoded.agent_id, "laptop-claude")
    assert.strictEqual(decoded.agent_addr, "203.0.113.7")
    assert.deepStrictEqual(decoded.credential_ids, ["github-acme", "github-alice"])
    assert.deepStrictEqual(authorizeRequestBody(decoded), utf8(`{"sha":"abc"}`))
  })

  it("accepts an empty body", () => {
    assert.strictEqual(
      Schema.decodeUnknownSync(AuthorizeRequest)({ ...request, body_b64: "" }).body_b64,
      "",
    )
  })

  it("rejects a missing field, a non-string header, padded or standard base64, and a bad hash", () => {
    const { agent_id: _, ...withoutAgent } = request
    for (const bad of [
      withoutAgent,
      { ...request, headers: { accept: 1 } },
      { ...request, body_b64: "not base64!" },
      { ...request, body_b64: "eyJzaGEiOiJhYmMifQ==" },
      { ...request, body_b64: "a+/b" },
      { ...request, body_b64: "eyJzaGEiOiJhYmMifR" },
      { ...request, agent_id: "" },
      { ...request, body_sha256: request.body_sha256.toUpperCase() },
      { ...request, body_sha256: undefined },
    ]) {
      assert.isFalse(decodes(bad), JSON.stringify(bad))
    }
  })

  it("takes `signing` as null or the sigv4 row with its service model, and nothing else (aws-proxy.md §10)", () => {
    const signing = { service: "bedrock", region: "us-east-1", service_model: "bedrock-runtime" }
    const decoded = Schema.decodeUnknownSync(AuthorizeRequest)({ ...request, signing })
    assert.deepStrictEqual(decoded.signing, signing)
    assert.isNull(Schema.decodeUnknownSync(AuthorizeRequest)(request).signing)
    const { signing: _, ...withoutSigning } = request
    for (const bad of [
      withoutSigning,
      { ...request, signing: {} },
      { ...request, signing: { service: "bedrock", region: "us-east-1" } },
      { ...request, signing: { ...signing, service_model: "" } },
      { ...request, signing: { ...signing, region: "US-EAST-1" } },
      { ...request, signing: { ...signing, service: 1 } },
      { ...request, signing: "bedrock" },
    ]) {
      assert.isFalse(decodes(bad), JSON.stringify(bad))
    }
  })

  it("rejects a gate that is missing or not a gate id", () => {
    const { gate: _, ...withoutGate } = request
    assert.isTrue(decodes({ ...request, gate: "a2" }))
    assert.isTrue(decodes({ ...request, gate: `a${"0".repeat(31)}` }))
    for (const bad of [
      withoutGate,
      { ...request, gate: "" },
      { ...request, gate: "GitHub" },
      { ...request, gate: "git-hub" },
      { ...request, gate: "git_hub" },
      { ...request, gate: "2github" },
      { ...request, gate: `a${"0".repeat(32)}` },
      { ...request, gate: " github" },
      { ...request, gate: "github\n" },
      { ...request, gate: ["github"] },
      { ...request, gate: null },
    ]) {
      assert.isFalse(decodes(bad), JSON.stringify(bad))
    }
  })

  it("rejects candidates that are missing, empty, unsorted, repeated or blank", () => {
    const { credential_ids: _, ...withoutCandidates } = request
    for (const bad of [
      withoutCandidates,
      { ...request, credential_ids: [] },
      { ...request, credential_ids: ["github-alice", "github-acme"] },
      { ...request, credential_ids: ["github-acme", "github-acme"] },
      { ...request, credential_ids: [""] },
      { ...request, credential_ids: "github-acme" },
    ]) {
      assert.isFalse(decodes(bad), JSON.stringify(bad))
    }
  })

  it("takes each candidate's credential stamp, and rejects stamps missing, malformed, or for a credential that is no candidate (C80)", () => {
    assert.deepStrictEqual(Schema.decodeUnknownSync(AuthorizeRequest)(request).credential_stamps, request.credential_stamps)
    const { credential_stamps: _, ...withoutStamps } = request
    const acme = request.credential_stamps["github-acme"]
    for (const bad of [
      withoutStamps,
      { ...request, credential_stamps: { "github-acme": acme } },
      { ...request, credential_stamps: { ...request.credential_stamps, "github-other": acme } },
      { ...request, credential_stamps: { ...request.credential_stamps, "github-acme": acme.toUpperCase() } },
      { ...request, credential_stamps: { ...request.credential_stamps, "github-acme": acme.slice(2) } },
    ]) {
      assert.isFalse(decodes(bad), JSON.stringify(bad))
    }
  })

  it("rejects the retired wire v1 call: one credential_id, no agent_addr", () => {
    const { credential_ids: _ids, agent_addr: _addr, ...rest } = request
    assert.isFalse(decodes({ ...rest, credential_id: "github-main" }))
    assert.isFalse(decodes({ ...rest, credential_ids: ["github-main"] }))
    assert.isFalse(decodes({ ...request, agent_addr: "laptop" }))
  })
})

describe("AuthorizeResponse", () => {
  it("decodes allow with a credential and a request hash, and deny with 200 or 400 to 599 and `pending_approval`", () => {
    const decode = Schema.decodeUnknownSync(AuthorizeResponse)
    const allow = { decision: "allow" as const, credential_id: "github-acme", request_hash: "0".repeat(64) }
    assert.deepStrictEqual(decode(allow), allow)
    assert.throws(() => decode({ decision: "allow", request_hash: "0".repeat(64) }))
    assert.throws(() => decode({ decision: "allow", credential_id: "github-acme" }))
    const denied = { decision: "deny", status: 403, content_type: "application/json", body: "{}", pending_approval: false }
    assert.strictEqual(decode(denied).decision, "deny")
    assert.strictEqual(decode({ ...denied, status: 200, pending_approval: true }).decision, "deny")
    assert.throws(() => decode({ ...denied, status: 302 }))
    const { pending_approval: _, ...withoutPending } = denied
    assert.throws(() => decode(withoutPending))
    assert.throws(() => decode({ ...denied, pending_approval: "false" }))
  })
})

describe("requestHash", () => {
  it.effect("reproduces the proxy process's test vectors", () =>
    Effect.gen(function* () {
      assert.strictEqual(vectors.vectors.length, 2)
      for (const vector of vectors.vectors) {
        const bodySha256 = Hex.encode(yield* sha256(utf8(vector.body)))
        assert.strictEqual(bodySha256, vector.body_sha256)
        const hash = yield* requestHash({
          credentialId: vector.credential_id,
          method: vector.method,
          url: vector.url,
          headers: vector.headers,
          bodySha256,
        })
        assert.strictEqual(hash, vector.request_hash)
      }
    }),
  )

  it.effect("an allow hashes the credential it attaches", () =>
    Effect.gen(function* () {
      const call = Schema.decodeUnknownSync(AuthorizeRequest)(request)
      const fields = { method: request.method, url: request.url, headers: request.headers, bodySha256: request.body_sha256 }
      const acme = yield* allowRequestHash(call, "github-acme")
      assert.strictEqual(acme, yield* requestHash({ ...fields, credentialId: "github-acme" }))
      assert.notStrictEqual(acme, yield* allowRequestHash(call, "github-alice"))
    }),
  )
})

describe("the mail preview", () => {
  const { body_b64: _, ...rest } = request
  const mail = {
    label_ids: [],
    message: { from: [], to: [{ address: "ana@example.com" }], cc: [], bcc: [], reply_to: [], subject: "x", text: "hi", text_truncated: false, html_truncated: false, link_hosts: [], attachments: [] },
    fingerprint: "a".repeat(64),
  }
  const call = { ...rest, gate: "googleworkspace", google_account: "me@example.com", body_b64: "", body_truncated: true, mail }

  it("stands in for the body, with a fingerprint exactly when it holds a message", () => {
    assert.isTrue(decodes(call))
    assert.isTrue(decodes({ ...call, mail: { draft_id: "d1", label_ids: [], message: null, fingerprint: "" } }))
    assert.isFalse(decodes({ ...call, body_b64: "aGk" }))
    assert.isFalse(decodes({ ...call, body_truncated: false }))
    assert.isFalse(decodes({ ...call, mail: { ...mail, fingerprint: "" } }))
    assert.isFalse(decodes({ ...call, mail: { ...mail, message: { ...mail.message, to: [{ address: "ana" }] } } }))
  })
})

describe("configurable body preview limits", () => {
  it("matches the shared proxy/docs/testdata/body_preview_limits.json contract vectors", () => {
    assert.strictEqual(bodyPreviewLimit, bodyPreviewVectors.default_bytes)
    assert.strictEqual(minBodyPreviewLimit, bodyPreviewVectors.min_bytes)
    assert.strictEqual(maxBodyPreviewLimit, bodyPreviewVectors.max_bytes)
    assert.strictEqual(authorizeEnvelopeOverheadBytes, bodyPreviewVectors.envelope_overhead_bytes)
    assert.strictEqual(maxAuthorizeCallBytes(maxBodyPreviewLimit), bodyPreviewVectors.max_call_bytes_for_max_preview)
    for (const [gate, want] of Object.entries(bodyPreviewVectors.gate_defaults)) {
      assert.strictEqual(bodyPreviewLimitOf(gate), want, gate)
    }
    for (const tc of bodyPreviewVectors.cases) {
      assert.strictEqual(
        resolveBodyPreviewLimit(tc.gate, {
          ...(tc.default_override > 0 ? { defaultOverride: tc.default_override } : {}),
          perGate: tc.per_gate,
        }),
        tc.want,
        tc.name,
      )
    }
  })

  it("validates body_preview_limit bounds and decoded body_b64 length against the effective cap", () => {
    const oversizedForDefault = Base64Url.encode(new Uint8Array(bodyPreviewLimit + 1).fill(0x61))
    const nonGithub = { ...request, gate: "cloudflare", body_b64: oversizedForDefault, body_truncated: false }
    // Exceeds default 64 KiB cap without body_preview_limit -> rejected.
    assert.isFalse(decodes(nonGithub))
    // Accepted once body_preview_limit is raised above the payload size.
    const raised = Schema.decodeUnknownSync(AuthorizeRequest)({ ...nonGithub, body_preview_limit: 256 * 1024 })
    assert.strictEqual(effectiveBodyPreviewLimit(raised), 256 * 1024)
    // Rejected if payload exceeds the configured body_preview_limit.
    assert.isFalse(decodes({ ...nonGithub, body_preview_limit: bodyPreviewLimit }))
    // Boundary values: min and max accepted; out-of-range or non-integer rejected.
    assert.isTrue(decodes({ ...request, body_preview_limit: minBodyPreviewLimit }))
    assert.isTrue(decodes({ ...request, body_preview_limit: maxBodyPreviewLimit }))
    for (const bad of [0, -1, minBodyPreviewLimit - 1, maxBodyPreviewLimit + 1, 65536.5, "65536", null]) {
      assert.isFalse(decodes({ ...request, body_preview_limit: bad }), String(bad))
    }
  })

  it("formats byte caps into human-readable labels matching existing refusal text", () => {
    assert.strictEqual(formatBodyPreviewLimit(64 * 1024), "64 KiB")
    assert.strictEqual(formatBodyPreviewLimit(256 * 1024), "256 KiB")
    assert.strictEqual(formatBodyPreviewLimit(1024 * 1024), "1 MiB")
    assert.strictEqual(formatBodyPreviewLimit(4 * 1024 * 1024), "4 MiB")
    assert.strictEqual(formatBodyPreviewLimit(100_000), "100000 bytes")
  })
})

describe("optional workspace_id and actor wire seams", () => {
  it.effect("decodes omitted fields cleanly, validates present fields strictly, and keeps requestHash unchanged", () =>
    Effect.gen(function* () {
      const legacy = Schema.decodeUnknownSync(AuthorizeRequest)(request)
      assert.isUndefined(legacy.workspace_id)
      assert.isUndefined(legacy.actor)

      const withSeams = Schema.decodeUnknownSync(AuthorizeRequest)({
        ...request,
        workspace_id: "payments-prod",
        actor: {
          principal_id: "alice@example.com",
          subject: "sub-123",
          issuer: "https://idp.example.com",
          groups: ["platform-oncall"],
          auth_method: "oidc",
        },
      })
      assert.strictEqual(withSeams.workspace_id, "payments-prod")
      assert.strictEqual(withSeams.actor?.principal_id, "alice@example.com")

      assert.strictEqual(
        yield* allowRequestHash(legacy, "github-acme"),
        yield* allowRequestHash(withSeams, "github-acme"),
      )

      for (const bad of [
        { ...request, workspace_id: "" },
        { ...request, workspace_id: "has space" },
        { ...request, workspace_id: "w".repeat(65) },
        { ...request, actor: { principal_id: "alice smith" } },
        { ...request, actor: { issuer: "https://idp\n.example" } },
        { ...request, actor: { subject: "" } },
        { ...request, actor: { subject: "alice\u202ebob" } },
        { ...request, actor: { subject: "alice\u0085bob" } },
        { ...request, actor: { groups: [""] } },
      ]) {
        assert.isFalse(decodes(bad), JSON.stringify(bad))
      }
      assert.isTrue(
        Option.isNone(
          Schema.decodeUnknownOption(AuthorizeRequest, { onExcessProperty: "error" })({
            ...request,
            actor: { extra_untrusted: "x" },
          }),
        ),
      )
    }),
  )
})
